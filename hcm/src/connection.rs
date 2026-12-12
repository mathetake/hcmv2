//! One downstream connection: decodes requests, runs them through the filter chain, sends them
//! upstream and runs the responses back. It is sans-IO; the network filter applies the returned
//! [`Action`]s.

use crate::codec::http1::{ClientEvent, Http1Client, Http1Server};
use crate::codec::{reason_phrase, CodecError, ServerCodec, ServerEvent, StreamId};
use crate::filter::HttpFilterFactory;
use crate::filter_chain::{ChainOutput, FilterChain};
use crate::headers::HeaderMap;
use crate::stream::{LocalReplyRequest, StreamState};
use std::sync::Arc;

/// Time and identifiers, injectable for tests.
pub trait Environment: Send + Sync {
  fn now_millis(&self) -> u64;
  fn http_date(&self) -> String;
  fn request_id(&self) -> String;
}

pub struct SystemEnvironment;

impl Environment for SystemEnvironment {
  fn now_millis(&self) -> u64 {
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map_or(0, |d| d.as_millis() as u64)
  }

  fn http_date(&self) -> String {
    http_date(self.now_millis() / 1000)
  }

  fn request_id(&self) -> String {
    uuid::Uuid::new_v4().to_string()
  }
}

pub struct Settings {
  pub server_name: String,
  pub generate_request_id: bool,
  pub max_request_headers_count: usize,
  pub max_request_headers_bytes: usize,
}

impl Default for Settings {
  fn default() -> Self {
    Self {
      server_name: "envoy".to_string(),
      generate_request_id: true,
      max_request_headers_count: 100,
      max_request_headers_bytes: 60 * 1024,
    }
  }
}

pub struct Shared {
  pub settings: Settings,
  /// The cluster every request goes to.
  pub cluster: String,
  pub filters: Vec<Box<dyn HttpFilterFactory>>,
  pub env: Box<dyn Environment>,
}

/// Identifies an attempt to get an upstream connection, and the connection it gets.
pub type UpstreamId = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
  /// Get a connection to a host of the cluster. Report the outcome with
  /// [`Connection::on_upstream_ready`] or [`Connection::on_upstream_failure`].
  UpstreamConnect { id: UpstreamId, cluster: String },
  /// Bytes for the ready upstream connection.
  Upstream { id: UpstreamId, bytes: Vec<u8> },
  /// Return the idle upstream connection to the pool for reuse.
  UpstreamRelease(UpstreamId),
  /// Close the upstream connection, or stop getting it.
  UpstreamClose(UpstreamId),
  /// Bytes for the downstream connection.
  Downstream(Vec<u8>),
  /// Close the downstream connection after flushing. A `delayed` close, used after an error reply,
  /// also waits for the peer to close first, up to the delayed close timeout, so that it reads
  /// the reply instead of a reset.
  Close { delayed: bool },
}

/// Why an upstream connection could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamFailure {
  ClusterNotFound,
  NoHealthyUpstream,
  Overflow,
  LocalConnectionFailure,
  RemoteConnectionFailure,
  Timeout,
}

enum Upstream {
  None,
  /// The request bytes wait for the connection.
  Connecting {
    id: UpstreamId,
    buffered: Vec<u8>,
  },
  Ready {
    id: UpstreamId,
  },
}

/// The route timeout that Envoy's router advertises when none is configured.
const DEFAULT_ROUTE_TIMEOUT_MS: &[u8] = b"15000";

struct ActiveStream {
  id: StreamId,
  chain: FilterChain,
  sent_upstream: bool,
  request_sent: bool,
  upstream_response_done: bool,
  upstream_started_ms: u64,
}

pub struct Connection {
  shared: Arc<Shared>,
  codec: Http1Server,
  client: Http1Client,
  upstream: Upstream,
  next_upstream_id: UpstreamId,
  stream: Option<ActiveStream>,
  actions: Vec<Action>,
  closed: bool,
  /// Set by an error reply: the response says `connection: close` and the connection closes after.
  closing: bool,
}

impl Connection {
  pub fn new(shared: Arc<Shared>) -> Self {
    let codec = Http1Server::new(
      shared.settings.max_request_headers_count,
      shared.settings.max_request_headers_bytes,
    );
    Self {
      shared,
      codec,
      client: Http1Client::default(),
      upstream: Upstream::None,
      next_upstream_id: 0,
      stream: None,
      actions: Vec::new(),
      closed: false,
      closing: false,
    }
  }

  pub fn is_closed(&self) -> bool {
    self.closed
  }

  pub fn on_downstream_data(&mut self, data: &[u8], end_stream: bool) -> Vec<Action> {
    if !self.closed {
      self.codec.dispatch(data, end_stream);
      self.pump();
    }
    self.take_actions()
  }

  /// The upstream connection `id` is ready.
  pub fn on_upstream_ready(&mut self, id: UpstreamId) -> Vec<Action> {
    if matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id) {
      if let Upstream::Connecting { buffered, .. } =
        std::mem::replace(&mut self.upstream, Upstream::Ready { id })
      {
        self.send_upstream(buffered);
      }
    }
    self.take_actions()
  }

  /// The upstream connection `id` could not be had. Replies like Envoy's router.
  pub fn on_upstream_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport_failure_reason: &str,
  ) -> Vec<Action> {
    if !matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id) {
      return self.take_actions();
    }
    self.upstream = Upstream::None;
    self.client = Http1Client::default();
    if let Some(stream) = self.stream.as_mut() {
      stream.upstream_response_done = true;
      if !stream.chain.response_started() {
        stream
          .chain
          .state_mut()
          .request_local_reply(failure_reply(failure, transport_failure_reason));
        let out = stream.chain.poll();
        self.apply(out);
        self.maybe_finish();
        if self.stream.is_none() {
          self.pump();
        }
      }
    }
    self.take_actions()
  }

  /// Bytes read from the upstream connection `id`.
  pub fn on_upstream_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) -> Vec<Action> {
    if !self.closed && matches!(self.upstream, Upstream::Ready { id: current } if current == id) {
      self.client.dispatch(data, end_stream);
      self.read_upstream();
    }
    self.take_actions()
  }

  /// The upstream connection `id` closed.
  pub fn on_upstream_close(&mut self, id: UpstreamId) -> Vec<Action> {
    if !self.closed && matches!(self.upstream, Upstream::Ready { id: current } if current == id) {
      self.upstream = Upstream::None;
      self.client.dispatch(&[], true);
      self.read_upstream();
      if matches!(self.upstream, Upstream::None) {
        self.client = Http1Client::default();
      }
    }
    self.take_actions()
  }

  fn read_upstream(&mut self) {
    while !self.closed {
      let Some(event) = self.client.poll() else {
        break;
      };
      let Some(stream) = self.stream.as_mut() else {
        // A response with no request in flight; the upstream connection is out of sync.
        self.finish_upstream(false);
        break;
      };
      let out = match event {
        ClientEvent::Headers {
          mut headers,
          end_stream,
        } => {
          stream.upstream_response_done |= end_stream;
          let elapsed = self
            .shared
            .env
            .now_millis()
            .saturating_sub(stream.upstream_started_ms);
          headers.set_in_place(
            b"x-envoy-upstream-service-time",
            elapsed.to_string().as_bytes(),
          );
          stream.chain.state_mut().response_headers = Some(headers);
          stream.chain.encode_headers(end_stream)
        },
        ClientEvent::Data { data, end_stream } => {
          stream.upstream_response_done |= end_stream;
          stream.chain.encode_data(data, end_stream)
        },
        ClientEvent::Trailers(trailers) => {
          stream.upstream_response_done = true;
          stream.chain.state_mut().response_trailers = Some(trailers);
          stream.chain.encode_trailers()
        },
        ClientEvent::Error(e) => {
          stream.upstream_response_done = true;
          let reply = if stream.chain.response_started() {
            // Envoy's HTTP/1 codec reports any failure in a response body as a protocol error.
            router_reply(
              502,
              String::new(),
              "upstream_reset_after_response_started{protocol_error}".to_string(),
            )
          } else if e == CodecError::PrematureClose {
            upstream_reset_reply(503, "connection termination", "")
          } else {
            upstream_reset_reply(502, "protocol error", "")
          };
          stream.chain.state_mut().request_local_reply(reply);
          stream.chain.poll()
        },
      };
      self.apply(out);
      self.maybe_finish();
      if self.stream.is_none() {
        self.pump();
      }
    }
  }

  /// Runs filter work that happened outside of a data event (asynchronous continues).
  pub fn poll(&mut self) -> Vec<Action> {
    if let Some(stream) = self.stream.as_mut() {
      let out = stream.chain.poll();
      self.apply(out);
      self.maybe_finish();
      if self.stream.is_none() {
        self.pump();
      }
    }
    self.take_actions()
  }

  /// The downstream connection is gone; finish the stream.
  pub fn on_close(&mut self) -> Vec<Action> {
    self.closed = true;
    if let Some(mut stream) = self.stream.take() {
      stream.chain.complete();
    }
    self.finish_upstream(false);
    self.take_actions()
  }

  fn take_actions(&mut self) -> Vec<Action> {
    std::mem::take(&mut self.actions)
  }

  fn send_downstream(&mut self, bytes: Vec<u8>) {
    if bytes.is_empty() {
      return;
    }
    match self.actions.last_mut() {
      Some(Action::Downstream(b)) => b.extend_from_slice(&bytes),
      _ => self.actions.push(Action::Downstream(bytes)),
    }
  }

  /// Sends request bytes upstream, getting a connection first if there is none.
  fn send_upstream(&mut self, bytes: Vec<u8>) {
    if bytes.is_empty() {
      return;
    }
    match &mut self.upstream {
      Upstream::None => {
        self.next_upstream_id += 1;
        let id = self.next_upstream_id;
        self.actions.push(Action::UpstreamConnect {
          id,
          cluster: self.shared.cluster.clone(),
        });
        self.upstream = Upstream::Connecting {
          id,
          buffered: bytes,
        };
      },
      Upstream::Connecting { buffered, .. } => buffered.extend_from_slice(&bytes),
      Upstream::Ready { id } => {
        let id = *id;
        match self.actions.last_mut() {
          Some(Action::Upstream { id: last, bytes: b }) if *last == id => {
            b.extend_from_slice(&bytes)
          },
          _ => self.actions.push(Action::Upstream { id, bytes }),
        }
      },
    }
  }

  /// Lets go of the upstream connection after a stream: returns it to the pool if it can carry
  /// another request, closes it otherwise.
  fn finish_upstream(&mut self, reusable: bool) {
    match std::mem::replace(&mut self.upstream, Upstream::None) {
      Upstream::None => {},
      Upstream::Connecting { id, .. } => self.actions.push(Action::UpstreamClose(id)),
      Upstream::Ready { id } => self.actions.push(
        if reusable {
          Action::UpstreamRelease(id)
        } else {
          Action::UpstreamClose(id)
        },
      ),
    }
    self.client = Http1Client::default();
  }

  fn close(&mut self) {
    if !self.closed {
      self.closed = true;
      self.actions.push(Action::Close {
        delayed: self.closing,
      });
    }
    if let Some(mut stream) = self.stream.take() {
      stream.chain.complete();
    }
    self.finish_upstream(false);
  }

  fn pump(&mut self) {
    while !self.closed {
      let Some(event) = self.codec.poll() else {
        break;
      };
      match event {
        ServerEvent::Headers {
          stream,
          headers,
          end_stream,
        } => self.start_stream(stream, headers, end_stream),
        ServerEvent::Data {
          data, end_stream, ..
        } => {
          if let Some(s) = self.stream.as_mut() {
            let out = s.chain.decode_data(data, end_stream);
            self.apply(out);
          }
        },
        ServerEvent::Trailers { trailers, .. } => {
          if let Some(s) = self.stream.as_mut() {
            s.chain.state_mut().request_trailers = Some(trailers);
            let out = s.chain.decode_trailers();
            self.apply(out);
          }
        },
        ServerEvent::Error(e) => self.protocol_error(e),
      }
      self.maybe_finish();
    }
    if !self.closed && self.stream.is_none() && self.codec.saw_end_stream() && self.codec.is_idle()
    {
      self.close();
    }
  }

  fn new_stream(&self, id: StreamId, request_headers: Option<HeaderMap>) -> ActiveStream {
    let is_head = request_headers
      .as_ref()
      .is_some_and(|h| h.get(b":method") == Some(b"HEAD"));
    let state = StreamState {
      request_headers,
      ..Default::default()
    };
    let filters = self.shared.filters.iter().map(|f| f.create()).collect();
    let mut chain = FilterChain::new(state, filters);
    chain.set_head_request(is_head);
    ActiveStream {
      id,
      chain,
      sent_upstream: false,
      request_sent: false,
      upstream_response_done: false,
      upstream_started_ms: 0,
    }
  }

  fn start_stream(&mut self, id: StreamId, mut headers: HeaderMap, end_stream: bool) {
    if !headers.contains(b":authority") {
      self.stream = Some(self.new_stream(id, Some(headers)));
      self.error_reply(400, Vec::new(), "missing_host_header");
      return;
    }
    self.mutate_request_headers(&mut headers);
    let mut stream = self.new_stream(id, Some(headers));
    let out = stream.chain.decode_headers(end_stream);
    self.stream = Some(stream);
    self.apply(out);
  }

  /// `ConnectionManagerUtility::mutateRequestHeaders` for a non-edge HTTP/1 listener.
  fn mutate_request_headers(&self, h: &mut HeaderMap) {
    let is_upgrade = h.has_token(b"connection", b"upgrade") && h.contains(b"upgrade");
    if !is_upgrade {
      h.remove(b"connection");
      h.remove(b"upgrade");
      if h.contains(b"te") {
        if h.has_token(b"te", b"trailers") {
          h.set_in_place(b"te", b"trailers");
        } else {
          h.remove(b"te");
        }
      }
    }
    h.remove(b"x-envoy-internal");
    h.remove(b"keep-alive");
    h.remove(b"proxy-connection");
    h.remove(b"transfer-encoding");
    if !h.contains(b"x-forwarded-proto") {
      h.add(b"x-forwarded-proto", b"http");
    }
    if !h.contains(b":scheme") {
      let scheme: &[u8] = match h.get(b"x-forwarded-proto") {
        Some(p) if p.eq_ignore_ascii_case(b"https") => b"https",
        _ => b"http",
      };
      h.add(b":scheme", scheme);
    }
    if self.shared.settings.generate_request_id
      && h.get(b"x-request-id").is_none_or(|v| v.is_empty())
    {
      h.set_in_place(b"x-request-id", self.shared.env.request_id().as_bytes());
    }
  }

  /// `ActiveStream::encodeHeaders` and `mutateResponseHeaders`.
  fn finalize_response_headers(&self, h: &mut HeaderMap) {
    if !h.contains(b"date") {
      h.add(b"date", self.shared.env.http_date().as_bytes());
    }
    h.set_in_place(b"server", self.shared.settings.server_name.as_bytes());
    h.remove(b"connection");
    h.remove(b"upgrade");
    h.remove(b"transfer-encoding");
    h.remove(b"keep-alive");
    h.remove(b"proxy-connection");
    if self.closing || !self.codec.keep_alive() {
      h.add(b"connection", b"close");
    }
  }

  fn apply(&mut self, outputs: Vec<ChainOutput>) {
    for output in outputs {
      let Some(stream) = self.stream.as_mut() else {
        return;
      };
      let id = stream.id;
      let mut buf = Vec::new();
      let upstream = match output {
        ChainOutput::RequestHeaders { end_stream } => {
          let h = stream
            .chain
            .state_mut()
            .request_headers
            .get_or_insert_with(HeaderMap::new);
          if !h.contains(b"x-envoy-expected-rq-timeout-ms") {
            h.add(b"x-envoy-expected-rq-timeout-ms", DEFAULT_ROUTE_TIMEOUT_MS);
          }
          self.client.encode_request_headers(h, end_stream, &mut buf);
          stream.sent_upstream = true;
          stream.request_sent = end_stream;
          stream.upstream_started_ms = self.shared.env.now_millis();
          true
        },
        ChainOutput::RequestData { data, end_stream } => {
          self.client.encode_request_data(&data, end_stream, &mut buf);
          stream.request_sent |= end_stream;
          true
        },
        ChainOutput::RequestTrailers => {
          let trailers = stream
            .chain
            .state()
            .request_trailers
            .clone()
            .unwrap_or_default();
          self.client.encode_request_trailers(&trailers, &mut buf);
          stream.request_sent = true;
          true
        },
        ChainOutput::ResponseHeaders { end_stream } => {
          let mut h = stream
            .chain
            .state()
            .response_headers
            .clone()
            .unwrap_or_default();
          self.finalize_response_headers(&mut h);
          self.codec.encode_headers(id, &h, end_stream, &mut buf);
          false
        },
        ChainOutput::ResponseData { data, end_stream } => {
          self.codec.encode_data(id, &data, end_stream, &mut buf);
          false
        },
        ChainOutput::ResponseTrailers => {
          let trailers = stream
            .chain
            .state()
            .response_trailers
            .clone()
            .unwrap_or_default();
          self.codec.encode_trailers(id, &trailers, &mut buf);
          false
        },
        ChainOutput::Reset => {
          self.close();
          return;
        },
      };
      if upstream {
        // Nothing more goes upstream once the upstream response is over or failed.
        if !self
          .stream
          .as_ref()
          .is_some_and(|s| s.upstream_response_done)
        {
          self.send_upstream(buf);
        }
      } else {
        self.send_downstream(buf);
      }
    }
  }

  fn maybe_finish(&mut self) {
    let Some(stream) = self.stream.as_mut() else {
      return;
    };
    if stream.chain.is_reset() {
      self.close();
      return;
    }
    if !stream.chain.response_ended() {
      return;
    }
    stream.chain.complete();
    let reusable = stream.request_sent && stream.upstream_response_done && self.client.reusable();
    let id = stream.id;
    self.stream = None;
    self.codec.on_stream_complete(id);
    self.finish_upstream(reusable);
    if self.closing || self.codec.is_closed() {
      self.close();
    }
  }

  fn protocol_error(&mut self, e: CodecError) {
    let status = e.status();
    self.error_reply(
      status,
      reason_phrase(status).as_bytes().to_vec(),
      e.details(),
    );
  }

  /// Replies to a request that cannot be served, then closes the connection. Like
  /// `sendLocalReply` for a codec error, the reply runs through the stream's filters; an error
  /// before the request headers gets a stream without them.
  fn error_reply(&mut self, status: u32, body: Vec<u8>, details: &str) {
    self.closing = true;
    if self.stream.is_none() {
      self.stream = Some(self.new_stream(0, None));
    }
    let Some(stream) = self.stream.as_mut() else {
      return;
    };
    if stream.chain.response_started() {
      self.close();
      return;
    }
    stream
      .chain
      .state_mut()
      .request_local_reply(LocalReplyRequest {
        filter_index: usize::MAX,
        status,
        headers: vec![],
        body,
        details: details.to_string(),
      });
    let out = stream.chain.poll();
    self.apply(out);
    self.maybe_finish();
  }
}

/// A local reply from the router, which no filter sent, so every encoder filter sees it.
fn router_reply(status: u32, body: String, details: String) -> LocalReplyRequest {
  LocalReplyRequest {
    filter_index: usize::MAX,
    status,
    headers: vec![],
    body: body.into_bytes(),
    details,
  }
}

/// The router's reply to an upstream reset before the response started.
fn upstream_reset_reply(
  status: u32,
  reason: &str,
  transport_failure_reason: &str,
) -> LocalReplyRequest {
  let (transport_body, transport_details) = if transport_failure_reason.is_empty() {
    (String::new(), String::new())
  } else {
    (
      format!(", transport failure reason: {transport_failure_reason}"),
      format!("|{transport_failure_reason}"),
    )
  };
  router_reply(
    status,
    format!(
      "upstream connect error or disconnect/reset before headers. reset reason: \
       {reason}{transport_body}"
    ),
    format!("upstream_reset_before_response_started{{{reason}{transport_details}}}")
      .replace(char::is_whitespace, "_"),
  )
}

/// The router's reply when it cannot get an upstream connection.
fn failure_reply(failure: UpstreamFailure, transport_failure_reason: &str) -> LocalReplyRequest {
  let reason = match failure {
    UpstreamFailure::ClusterNotFound => {
      return router_reply(503, String::new(), "cluster_not_found".to_string())
    },
    UpstreamFailure::NoHealthyUpstream => {
      return router_reply(
        503,
        "no healthy upstream".to_string(),
        "no_healthy_upstream".to_string(),
      )
    },
    UpstreamFailure::Overflow => "overflow",
    UpstreamFailure::LocalConnectionFailure => "local connection failure",
    UpstreamFailure::RemoteConnectionFailure => "remote connection failure",
    UpstreamFailure::Timeout => "connection timeout",
  };
  upstream_reset_reply(503, reason, transport_failure_reason)
}

/// Formats seconds since the epoch as an IMF-fixdate (RFC 9110).
pub fn http_date(secs: u64) -> String {
  const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
  const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
  ];
  let days = secs / 86400;
  let rem = secs % 86400;
  // Howard Hinnant's civil_from_days.
  let z = days as i64 + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let day = doy - (153 * mp + 2) / 5 + 1;
  let month = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = yoe + era * 400 + i64::from(month <= 2);
  format!(
    "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
    DAYS[(days % 7) as usize],
    day,
    MONTHS[(month - 1) as usize],
    year,
    rem / 3600,
    rem % 3600 / 60,
    rem % 60
  )
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filter::{
    DataStatus,
    FilterCallbacks,
    HeaderKind,
    HeadersStatus,
    HttpFilter,
    LocalReply,
    LocalReplyStatus,
  };
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::Mutex;

  struct FixedEnvironment {
    millis: AtomicU64,
  }

  impl Environment for FixedEnvironment {
    fn now_millis(&self) -> u64 {
      self.millis.fetch_add(5, Ordering::Relaxed)
    }

    fn http_date(&self) -> String {
      "DATE".to_string()
    }

    fn request_id(&self) -> String {
      "RID".to_string()
    }
  }

  #[derive(Clone, Copy, Default)]
  enum Behavior {
    #[default]
    Pass,
    /// Adds a request header and a response header.
    Annotate,
    /// Sends a 403 when the request has `x-deny`.
    Deny,
  }

  struct TestFilter {
    behavior: Behavior,
    log: Arc<Mutex<Vec<String>>>,
  }

  impl TestFilter {
    fn log(&self, s: &str) {
      self.log.lock().unwrap().push(s.to_string());
    }
  }

  impl HttpFilter for TestFilter {
    fn on_request_headers(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      end_stream: bool,
    ) -> HeadersStatus {
      self.log(&format!("req_headers({end_stream})"));
      let headers = cb.headers_mut(HeaderKind::RequestHeaders).unwrap();
      match self.behavior {
        Behavior::Annotate => headers.add(b"x-filter", b"1"),
        Behavior::Deny if headers.contains(b"x-deny") => {
          cb.send_local_reply(LocalReply {
            status: 403,
            headers: vec![(b"x-denied".to_vec(), b"yes".to_vec())],
            body: b"denied".to_vec(),
            details: "test".to_string(),
          });
          return HeadersStatus::StopIteration;
        },
        _ => {},
      }
      HeadersStatus::Continue
    }

    fn on_request_body(&mut self, _cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
      self.log(&format!("req_body({end_stream})"));
      DataStatus::Continue
    }

    fn on_response_headers(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      end_stream: bool,
    ) -> HeadersStatus {
      self.log(&format!("resp_headers({end_stream})"));
      if let Behavior::Annotate = self.behavior {
        cb.headers_mut(HeaderKind::ResponseHeaders)
          .unwrap()
          .add(b"x-filter-resp", b"1");
      }
      HeadersStatus::Continue
    }

    fn on_response_body(&mut self, _cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
      self.log(&format!("resp_body({end_stream})"));
      DataStatus::Continue
    }

    fn on_local_reply(
      &mut self,
      _cb: &mut dyn FilterCallbacks,
      code: u32,
      _: &str,
      _: bool,
    ) -> LocalReplyStatus {
      self.log(&format!("local_reply({code})"));
      LocalReplyStatus::Continue
    }

    fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {
      self.log("complete");
    }
  }

  struct TestFactory {
    behavior: Behavior,
    log: Arc<Mutex<Vec<String>>>,
  }

  impl HttpFilterFactory for TestFactory {
    fn create(&self) -> Box<dyn HttpFilter> {
      Box::new(TestFilter {
        behavior: self.behavior,
        log: self.log.clone(),
      })
    }
  }

  fn connection(behavior: Behavior) -> (Connection, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::new(Shared {
      settings: Settings::default(),
      cluster: "backend".to_string(),
      filters: vec![Box::new(TestFactory {
        behavior,
        log: log.clone(),
      })],
      env: Box::new(FixedEnvironment {
        millis: AtomicU64::new(100),
      }),
    });
    (Connection::new(shared), log)
  }

  fn text(actions: &[Action]) -> Vec<String> {
    actions
      .iter()
      .map(|a| match a {
        Action::UpstreamConnect { id, cluster } => format!("CONNECT{id}:{cluster}"),
        Action::Upstream { id, bytes } => format!("UP{id}:{}", String::from_utf8_lossy(bytes)),
        Action::UpstreamRelease(id) => format!("RELEASE{id}"),
        Action::UpstreamClose(id) => format!("UPCLOSE{id}"),
        Action::Downstream(b) => format!("DOWN:{}", String::from_utf8_lossy(b)),
        Action::Close { delayed: false } => "CLOSE".to_string(),
        Action::Close { delayed: true } => "CLOSE_DELAYED".to_string(),
      })
      .collect()
  }

  /// Sends a request and makes its upstream connection ready; returns what went upstream.
  fn send(c: &mut Connection, request: &[u8], id: UpstreamId) -> Vec<String> {
    assert_eq!(
      text(&c.on_downstream_data(request, false)),
      vec![format!("CONNECT{id}:backend")]
    );
    text(&c.on_upstream_ready(id))
  }

  const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";

  #[test]
  fn get_round_trip() {
    let (mut c, log) = connection(Behavior::Annotate);
    assert_eq!(
      send(
        &mut c,
        b"GET /p HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\n\r\n",
        1
      ),
      vec![
        "UP1:GET /p HTTP/1.1\r\nhost: h\r\nx-forwarded-proto: http\r\nx-request-id: \
         RID\r\nx-filter: 1\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n"
      ]
    );
    let actions = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
    assert_eq!(
      text(&actions),
      vec![
        "DOWN:HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-envoy-upstream-service-time: \
         5\r\nx-filter-resp: 1\r\ndate: DATE\r\nserver: envoy\r\n\r\nok",
        "RELEASE1"
      ]
    );
    assert_eq!(
      *log.lock().unwrap(),
      vec![
        "req_headers(true)",
        "resp_headers(false)",
        "resp_body(false)",
        "resp_body(true)",
        "complete"
      ]
    );
    assert!(!c.is_closed());
  }

  #[test]
  fn request_bytes_wait_for_the_connection() {
    let (mut c, _) = connection(Behavior::Pass);
    assert_eq!(
      text(&c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
        false
      )),
      vec!["CONNECT1:backend"]
    );
    assert!(c.on_downstream_data(b"2\r\nab\r\n", false).is_empty());
    assert!(c.on_upstream_ready(7).is_empty(), "another connection");
    let up = send_ready(&mut c, 1);
    assert_eq!(up.len(), 1);
    assert!(up[0].starts_with("UP1:POST / "), "{up:?}");
    assert!(up[0].ends_with("\r\n\r\n2\r\nab\r\n"), "{up:?}");
    assert_eq!(
      text(&c.on_downstream_data(b"0\r\n\r\n", false)),
      vec!["UP1:0\r\n\r\n"]
    );
    assert!(c.on_upstream_ready(1).is_empty(), "ready twice");
  }

  fn send_ready(c: &mut Connection, id: UpstreamId) -> Vec<String> {
    text(&c.on_upstream_ready(id))
  }

  #[test]
  fn post_body_is_forwarded() {
    let (mut c, _) = connection(Behavior::Pass);
    let up = send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello",
      1,
    );
    assert_eq!(up.len(), 1);
    assert!(up[0].ends_with(
      "content-length: 5\r\nx-forwarded-proto: http\r\nx-request-id: \
       RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\nhello"
    ));
  }

  #[test]
  fn local_reply_is_not_forwarded() {
    let (mut c, log) = connection(Behavior::Deny);
    let actions = c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\nx-deny: 1\r\n\r\n", false);
    assert_eq!(
      text(&actions),
      vec![
        "DOWN:HTTP/1.1 403 Forbidden\r\nx-denied: yes\r\ncontent-length: 6\r\ncontent-type: \
         text/plain\r\ndate: DATE\r\nserver: envoy\r\n\r\ndenied"
      ]
    );
    assert_eq!(
      *log.lock().unwrap(),
      vec!["req_headers(true)", "local_reply(403)", "complete"]
    );
    assert!(!c.is_closed());
  }

  #[test]
  fn keep_alive_and_pipelining() {
    let (mut c, _) = connection(Behavior::Pass);
    let up = send(
      &mut c,
      b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nGET /2 HTTP/1.1\r\nhost: h\r\n\r\n",
      1,
    );
    assert_eq!(up.len(), 1);
    assert!(up[0].starts_with("UP1:GET /1 "));
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 204 No Content\r\n\r\n", false));
    assert_eq!(t.len(), 3, "{t:?}");
    assert!(t[0].starts_with("DOWN:HTTP/1.1 204 No Content\r\n"));
    assert_eq!(t[1], "RELEASE1");
    assert_eq!(t[2], "CONNECT2:backend");
    let up = send_ready(&mut c, 2);
    assert!(up[0].starts_with("UP2:GET /2 "), "{up:?}");
    let t = text(&c.on_upstream_data(2, OK, false));
    assert_eq!(t[1], "RELEASE2");
  }

  #[test]
  fn events_for_a_released_connection_are_ignored() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(1, OK, false);
    assert!(c.on_upstream_data(1, OK, false).is_empty());
    assert!(c.on_upstream_close(1).is_empty());
    assert!(c
      .on_upstream_failure(1, UpstreamFailure::Timeout, "")
      .is_empty());
    assert!(!c.is_closed());
    send(&mut c, GET, 2);
  }

  /// Sends a GET, answers it with `response`, and returns the action that ends the upstream.
  fn upstream_end(request: &[u8], response: &[u8]) -> String {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, request, 1);
    let t = text(&c.on_upstream_data(1, response, false));
    assert!(t[0].starts_with("DOWN:"), "{t:?}");
    t[1].clone()
  }

  #[test]
  fn connections_that_cannot_carry_another_request_are_closed() {
    assert_eq!(upstream_end(GET, OK), "RELEASE1");
    assert_eq!(
      upstream_end(
        GET,
        b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
      ),
      "UPCLOSE1"
    );
    assert_eq!(
      upstream_end(GET, b"HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n"),
      "UPCLOSE1"
    );
    assert_eq!(
      upstream_end(
        GET,
        b"HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n"
      ),
      "RELEASE1"
    );
    assert_eq!(
      upstream_end(GET, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\nextra"),
      "UPCLOSE1"
    );
  }

  #[test]
  fn response_before_the_request_is_sent_closes_the_upstream() {
    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nab",
      1,
    );
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 413 Payload Too Large\r\ncontent-length: 0\r\n\r\n",
      false,
    ));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 413 "), "{t:?}");
    assert_eq!(t[1], "UPCLOSE1");
    // The rest of the request body is not sent anywhere.
    assert!(!text(&c.on_downstream_data(b"cde", false))
      .iter()
      .any(|a| a.starts_with("UP") || a.starts_with("CONNECT")));
  }

  #[test]
  fn until_close_response_ends_with_the_upstream_connection() {
    let (mut c, log) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\n\r\nab", false));
    assert_eq!(t.len(), 1, "{t:?}");
    let t = text(&c.on_upstream_close(1));
    assert_eq!(t, vec!["DOWN:0\r\n\r\n"]);
    assert_eq!(log.lock().unwrap().last().unwrap(), "complete");
    assert!(!c.is_closed());
    send(&mut c, GET, 2);
  }

  #[test]
  fn connection_close_request() {
    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, OK, false));
    assert!(t[0].contains("connection: close\r\n"));
    assert_eq!(t[1 ..], ["RELEASE1", "CLOSE"]);
  }

  #[test]
  fn head_response_keeps_the_connection_open() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, b"HEAD / HTTP/1.1\r\nhost: h\r\n\r\n", 1);
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n", false));
    assert_eq!(t.len(), 2, "{t:?}");
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\ncontent-length: 2\r\n"));
    assert!(t[0].ends_with("\r\n\r\n"));
    assert_eq!(t[1], "RELEASE1");
    assert!(!c.is_closed());
    assert!(send(&mut c, GET, 2)[0].starts_with("UP2:GET / "));
  }

  #[test]
  fn malformed_request_gets_400_and_close() {
    let (mut c, log) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(b"BAD\r\n\r\n", false));
    assert_eq!(
      t,
      vec![
        "DOWN:HTTP/1.1 400 Bad Request\r\ncontent-length: 11\r\ncontent-type: text/plain\r\ndate: \
         DATE\r\nserver: envoy\r\nconnection: close\r\n\r\nBad Request",
        "CLOSE_DELAYED"
      ]
    );
    assert_eq!(
      *log.lock().unwrap(),
      vec![
        "local_reply(400)",
        "resp_headers(false)",
        "resp_body(true)",
        "complete"
      ]
    );
    assert!(c
      .on_downstream_data(b"GET / HTTP/1.1\r\n\r\n", false)
      .is_empty());
  }

  #[test]
  fn missing_host_gets_400() {
    let (mut c, log) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\n\r\n", false));
    assert_eq!(
      t[0],
      "DOWN:HTTP/1.1 400 Bad Request\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
       close\r\ncontent-length: 0\r\n\r\n"
    );
    assert_eq!(t[1], "CLOSE_DELAYED");
    assert_eq!(
      *log.lock().unwrap(),
      vec!["local_reply(400)", "resp_headers(true)", "complete"]
    );
  }

  #[test]
  fn protocol_error_in_request_body_replies_on_the_stream() {
    let (mut c, log) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      1,
    );
    let t = text(&c.on_downstream_data(b"1\r\nx\r\nzz\r\n", false));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n"),
      "{t:?}"
    );
    assert!(t[0].contains("connection: close\r\n"));
    assert_eq!(t[1 ..], ["UPCLOSE1", "CLOSE_DELAYED"]);
    assert_eq!(
      *log.lock().unwrap(),
      vec![
        "req_headers(false)",
        "local_reply(400)",
        "resp_headers(false)",
        "resp_body(true)",
        "complete"
      ]
    );
  }

  #[test]
  fn protocol_error_while_connecting_cancels_the_connect() {
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
      false,
    ));
    assert_eq!(t[0], "CONNECT1:backend");
    assert!(t[1].starts_with("DOWN:HTTP/1.1 400 "), "{t:?}");
    assert_eq!(t[2 ..], ["UPCLOSE1", "CLOSE_DELAYED"]);
    assert!(c.on_upstream_ready(1).is_empty());
  }

  #[test]
  fn protocol_error_after_the_response_started_closes() {
    let (mut c, log) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n", false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert_eq!(
      text(&c.on_downstream_data(b"zz\r\n", false)),
      vec!["CLOSE_DELAYED", "UPCLOSE1"]
    );
    assert!(!log
      .lock()
      .unwrap()
      .contains(&"local_reply(400)".to_string()));
    assert_eq!(log.lock().unwrap().last().unwrap(), "complete");
  }

  /// Sends a GET whose upstream fails, and returns the reply and what the filter saw.
  fn reply_to(fail: impl FnOnce(&mut Connection) -> Vec<Action>) -> (Vec<String>, Vec<String>) {
    let (mut c, log) = connection(Behavior::Pass);
    let t = fail(&mut c);
    let log = log.lock().unwrap().clone();
    assert!(!c.is_closed());
    (text(&t), log)
  }

  #[test]
  fn upstream_protocol_error_before_response_is_a_502() {
    let (t, log) = reply_to(|c| {
      send(c, GET, 1);
      c.on_upstream_data(1, b"garbage\r\n\r\n", false)
    });
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 502 Bad Gateway\r\n"),
      "{t:?}"
    );
    assert!(t[0].ends_with("reset reason: protocol error"));
    assert_eq!(t[1], "UPCLOSE1");
    assert!(log.contains(&"local_reply(502)".to_string()));
  }

  #[test]
  fn upstream_close_before_response_is_a_503() {
    let (t, _) = reply_to(|c| {
      send(c, GET, 1);
      c.on_upstream_close(1)
    });
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"));
    assert!(t[0].ends_with("reset reason: connection termination"));
  }

  #[test]
  fn connect_failures_reply_like_the_router() {
    let cases = [
      (
        UpstreamFailure::ClusterNotFound,
        "",
        "content-length: 0\r\n",
        "",
      ),
      (
        UpstreamFailure::NoHealthyUpstream,
        "",
        "content-length: 19\r\n",
        "no healthy upstream",
      ),
      (
        UpstreamFailure::Overflow,
        "",
        "",
        "upstream connect error or disconnect/reset before headers. reset reason: overflow",
      ),
      (
        UpstreamFailure::LocalConnectionFailure,
        "",
        "",
        "reset reason: local connection failure",
      ),
      (
        UpstreamFailure::RemoteConnectionFailure,
        "delayed connect error: Connection refused",
        "",
        "reset reason: remote connection failure, transport failure reason: delayed connect \
         error: Connection refused",
      ),
      (
        UpstreamFailure::Timeout,
        "",
        "",
        "reset reason: connection timeout",
      ),
    ];
    for (failure, transport, header, body) in cases {
      let (t, log) = reply_to(|c| {
        c.on_downstream_data(GET, false);
        c.on_upstream_failure(1, failure, transport)
      });
      assert_eq!(t.len(), 1, "{failure:?}: {t:?}");
      assert!(
        t[0].starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"),
        "{t:?}"
      );
      assert!(t[0].contains(header), "{failure:?}: {t:?}");
      assert!(t[0].ends_with(body), "{failure:?}: {t:?}");
      let encode: &[&str] = if body.is_empty() {
        &["resp_headers(true)"]
      } else {
        &["resp_headers(false)", "resp_body(true)"]
      };
      assert_eq!(
        log,
        [
          &["req_headers(true)", "local_reply(503)"],
          encode,
          &["complete"]
        ]
        .concat()
      );
    }
  }

  #[test]
  fn details_of_router_replies() {
    assert_eq!(
      failure_reply(UpstreamFailure::ClusterNotFound, "").details,
      "cluster_not_found"
    );
    assert_eq!(
      failure_reply(UpstreamFailure::NoHealthyUpstream, "").details,
      "no_healthy_upstream"
    );
    assert_eq!(
      failure_reply(UpstreamFailure::Timeout, "").details,
      "upstream_reset_before_response_started{connection_timeout}"
    );
    assert_eq!(
      failure_reply(UpstreamFailure::RemoteConnectionFailure, "a b\tc").details,
      "upstream_reset_before_response_started{remote_connection_failure|a_b_c}"
    );
  }

  #[test]
  fn failure_of_another_connection_is_ignored() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    assert!(c
      .on_upstream_failure(2, UpstreamFailure::Timeout, "")
      .is_empty());
    assert!(send_ready(&mut c, 1)[0].starts_with("UP1:GET "));
    assert!(c
      .on_upstream_failure(1, UpstreamFailure::Timeout, "")
      .is_empty());
  }

  #[test]
  fn next_request_after_a_failure_gets_a_new_connection() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    c.on_upstream_failure(1, UpstreamFailure::Overflow, "");
    assert!(send(&mut c, GET, 2)[0].starts_with("UP2:GET "));
  }

  #[test]
  fn failure_while_the_request_body_streams_drops_the_rest() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nab",
      false,
    );
    let t = text(&c.on_upstream_failure(1, UpstreamFailure::Overflow, ""));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    let t = text(&c.on_downstream_data(b"cd", false));
    assert!(
      !t.iter()
        .any(|a| a.starts_with("UP") || a.starts_with("CONNECT")),
      "{t:?}"
    );
  }

  #[test]
  fn upstream_close_mid_response_closes() {
    let (mut c, log) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE"]);
    assert_eq!(
      log.lock().unwrap()[2 ..],
      ["resp_body(false)", "local_reply(502)", "complete"]
    );
  }

  #[test]
  fn upstream_half_close_mid_response_closes_both() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    assert_eq!(
      text(&c.on_upstream_data(1, b"", true)),
      vec!["CLOSE", "UPCLOSE1"]
    );
  }

  #[test]
  fn local_reply_after_the_request_went_upstream_closes_only_the_upstream() {
    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert_eq!(t[1], "UPCLOSE1", "{t:?}");
  }

  #[test]
  fn unexpected_upstream_bytes_close_the_upstream() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
      false,
    ));
    assert_eq!(t[1], "UPCLOSE1", "{t:?}");
    assert_eq!(t.len(), 2);
    assert!(!c.is_closed());
  }

  #[test]
  fn downstream_half_close_when_idle_closes() {
    let (mut c, _) = connection(Behavior::Pass);
    assert_eq!(text(&c.on_downstream_data(b"", true)), vec!["CLOSE"]);
  }

  #[test]
  fn close_completes_the_stream_and_closes_the_upstream() {
    let (mut c, log) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    assert_eq!(text(&c.on_close()), vec!["UPCLOSE1"]);
    assert_eq!(log.lock().unwrap().last().unwrap(), "complete");
    assert!(c.on_upstream_data(1, b"x", false).is_empty());
    assert!(c.on_upstream_close(1).is_empty());
    assert!(c.poll().is_empty());
  }

  #[test]
  fn close_while_connecting_cancels_the_connect() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    assert_eq!(text(&c.on_close()), vec!["UPCLOSE1"]);
    assert!(c.on_upstream_ready(1).is_empty());
  }

  #[test]
  fn request_header_mutation() {
    let (c, _) = connection(Behavior::Pass);
    let mut h = HeaderMap::new();
    h.add(b":authority", b"h");
    h.add(b"connection", b"keep-alive");
    h.add(b"te", b"trailers, deflate");
    h.add(b"keep-alive", b"timeout=5");
    h.add(b"x-forwarded-proto", b"https");
    h.add(b"x-request-id", b"given");
    c.mutate_request_headers(&mut h);
    assert!(!h.contains(b"connection"));
    assert!(!h.contains(b"keep-alive"));
    assert_eq!(h.get(b"te"), Some(&b"trailers"[..]));
    assert_eq!(h.get(b":scheme"), Some(&b"https"[..]));
    assert_eq!(h.get(b"x-request-id"), Some(&b"given"[..]));

    let mut h = HeaderMap::new();
    h.add(b"te", b"gzip");
    h.add(b"connection", b"Upgrade");
    h.add(b"upgrade", b"websocket");
    c.mutate_request_headers(&mut h);
    assert!(h.contains(b"connection"));
    assert_eq!(h.get(b"te"), Some(&b"gzip"[..]));
    assert_eq!(h.get(b":scheme"), Some(&b"http"[..]));
  }

  #[test]
  fn formats_http_dates() {
    assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    assert_eq!(http_date(1_796_947_011), "Thu, 10 Dec 2026 23:56:51 GMT");
  }

  #[test]
  fn system_environment() {
    let env = SystemEnvironment;
    assert!(env.now_millis() > 0);
    assert!(env.http_date().ends_with(" GMT"));
    assert_eq!(env.request_id().len(), 36);
  }
}
