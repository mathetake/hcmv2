//! One downstream connection: decodes requests, runs them through the filter chain, sends them
//! upstream and runs the responses back. It is sans-IO; the network filter applies the returned
//! [`Action`]s.

use crate::codec::http1::{ClientEvent, Http1Client, Http1Server};
use crate::codec::{reason_phrase, CodecError, ServerCodec, ServerEvent, StreamId};
use crate::filter_chain::{ChainOutput, FilterChain, StreamFilter};
use crate::headers::HeaderMap;
use crate::stream::{LocalReplyRequest, StreamState};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// Creates one filter for each stream.
pub trait FilterFactory: Send + Sync {
  fn create(&self, state: &Rc<RefCell<StreamState>>, index: usize) -> Box<dyn StreamFilter>;
}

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
  pub filters: Vec<Box<dyn FilterFactory>>,
  pub env: Box<dyn Environment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
  /// Bytes for the upstream connection.
  Upstream(Vec<u8>),
  /// Bytes for the downstream connection.
  Downstream(Vec<u8>),
  /// Close the downstream connection after flushing. A `delayed` close, used after an error reply,
  /// also waits for the peer to close first, up to the delayed close timeout, so that it reads
  /// the reply instead of a reset.
  Close { delayed: bool },
}

/// The route timeout that Envoy's router advertises when none is configured.
const DEFAULT_ROUTE_TIMEOUT_MS: &[u8] = b"15000";

struct ActiveStream {
  id: StreamId,
  chain: FilterChain,
  sent_upstream: bool,
  upstream_response_done: bool,
  upstream_started_ms: u64,
}

pub struct Connection {
  shared: Arc<Shared>,
  codec: Http1Server,
  client: Http1Client,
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

  pub fn on_upstream_data(&mut self, data: &[u8], end_stream: bool) -> Vec<Action> {
    if self.closed {
      return self.take_actions();
    }
    self.client.dispatch(data, end_stream);
    while !self.closed {
      let Some(event) = self.client.poll() else {
        break;
      };
      let Some(stream) = self.stream.as_mut() else {
        // A response with no request in flight; the upstream connection is out of sync.
        self.close();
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
          stream.chain.state().borrow_mut().response_headers = Some(headers);
          stream.chain.encode_headers(end_stream)
        },
        ClientEvent::Data { data, end_stream } => {
          stream.upstream_response_done |= end_stream;
          stream.chain.encode_data(data, end_stream)
        },
        ClientEvent::Trailers(trailers) => {
          stream.upstream_response_done = true;
          stream.chain.state().borrow_mut().response_trailers = Some(trailers);
          stream.chain.encode_trailers()
        },
        ClientEvent::Error(e) => {
          stream.upstream_response_done = true;
          if stream.chain.response_started() {
            self.close();
            break;
          }
          let reason = if e == CodecError::PrematureClose {
            "connection termination"
          } else {
            "protocol error"
          };
          stream
            .chain
            .state()
            .borrow_mut()
            .request_local_reply(router_reply(503, reason));
          stream.chain.poll()
        },
      };
      self.apply(out);
      self.maybe_finish();
      if self.stream.is_none() {
        self.pump();
      }
    }
    self.take_actions()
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
  pub fn on_close(&mut self) {
    self.closed = true;
    if let Some(mut stream) = self.stream.take() {
      stream.chain.complete();
    }
  }

  fn take_actions(&mut self) -> Vec<Action> {
    std::mem::take(&mut self.actions)
  }

  fn push_bytes(&mut self, upstream: bool, bytes: Vec<u8>) {
    if bytes.is_empty() {
      return;
    }
    match (self.actions.last_mut(), upstream) {
      (Some(Action::Upstream(b)), true) | (Some(Action::Downstream(b)), false) => {
        b.extend_from_slice(&bytes)
      },
      _ => self.actions.push(
        if upstream {
          Action::Upstream(bytes)
        } else {
          Action::Downstream(bytes)
        },
      ),
    }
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
            s.chain.state().borrow_mut().request_trailers = Some(trailers);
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
    let state = Rc::new(RefCell::new(StreamState {
      request_headers,
      ..Default::default()
    }));
    let filters = self
      .shared
      .filters
      .iter()
      .enumerate()
      .map(|(i, f)| f.create(&state, i))
      .collect();
    let mut chain = FilterChain::new(state, filters);
    chain.set_head_request(is_head);
    ActiveStream {
      id,
      chain,
      sent_upstream: false,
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
      let state = stream.chain.state().clone();
      let id = stream.id;
      let mut buf = Vec::new();
      let upstream = match output {
        ChainOutput::RequestHeaders { end_stream } => {
          let mut state = state.borrow_mut();
          let h = state.request_headers.get_or_insert_with(HeaderMap::new);
          if !h.contains(b"x-envoy-expected-rq-timeout-ms") {
            h.add(b"x-envoy-expected-rq-timeout-ms", DEFAULT_ROUTE_TIMEOUT_MS);
          }
          self.client.encode_request_headers(h, end_stream, &mut buf);
          stream.sent_upstream = true;
          stream.upstream_started_ms = self.shared.env.now_millis();
          true
        },
        ChainOutput::RequestData { data, end_stream } => {
          self.client.encode_request_data(&data, end_stream, &mut buf);
          true
        },
        ChainOutput::RequestTrailers => {
          let trailers = state.borrow().request_trailers.clone().unwrap_or_default();
          self.client.encode_request_trailers(&trailers, &mut buf);
          true
        },
        ChainOutput::ResponseHeaders { end_stream } => {
          let mut h = state.borrow().response_headers.clone().unwrap_or_default();
          self.finalize_response_headers(&mut h);
          self.codec.encode_headers(id, &h, end_stream, &mut buf);
          false
        },
        ChainOutput::ResponseData { data, end_stream } => {
          self.codec.encode_data(id, &data, end_stream, &mut buf);
          false
        },
        ChainOutput::ResponseTrailers => {
          let trailers = state.borrow().response_trailers.clone().unwrap_or_default();
          self.codec.encode_trailers(id, &trailers, &mut buf);
          false
        },
        ChainOutput::Reset => {
          self.close();
          return;
        },
      };
      self.push_bytes(upstream, buf);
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
    let upstream_out_of_sync = stream.sent_upstream && !stream.upstream_response_done;
    let id = stream.id;
    self.stream = None;
    self.codec.on_stream_complete(id);
    if upstream_out_of_sync || self.closing || self.codec.is_closed() {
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
      .state()
      .borrow_mut()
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
fn router_reply(status: u32, reason: &str) -> LocalReplyRequest {
  LocalReplyRequest {
    filter_index: usize::MAX,
    status,
    headers: vec![],
    body: format!(
      "upstream connect error or disconnect/reset before headers. reset reason: {reason}"
    )
    .into_bytes(),
    details: format!(
      "upstream_reset_before_response_started{{{}}}",
      reason.replace(' ', "_")
    ),
  }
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
  use crate::filter_chain::{DataStatus, HeadersStatus, LocalReplyStatus, TrailersStatus};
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
    index: usize,
    state: Rc<RefCell<StreamState>>,
    log: Arc<Mutex<Vec<String>>>,
  }

  impl TestFilter {
    fn log(&self, s: &str) {
      self.log.lock().unwrap().push(s.to_string());
    }
  }

  impl StreamFilter for TestFilter {
    fn on_request_headers(&mut self, end_stream: bool) -> HeadersStatus {
      self.log(&format!("req_headers({end_stream})"));
      let mut s = self.state.borrow_mut();
      match self.behavior {
        Behavior::Annotate => s.request_headers.as_mut().unwrap().add(b"x-filter", b"1"),
        Behavior::Deny if s.request_headers.as_ref().unwrap().contains(b"x-deny") => {
          s.request_local_reply(LocalReplyRequest {
            filter_index: self.index,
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

    fn on_request_body(&mut self, end_stream: bool) -> DataStatus {
      self.log(&format!("req_body({end_stream})"));
      DataStatus::Continue
    }

    fn on_request_trailers(&mut self) -> TrailersStatus {
      TrailersStatus::Continue
    }

    fn on_response_headers(&mut self, end_stream: bool) -> HeadersStatus {
      self.log(&format!("resp_headers({end_stream})"));
      if let Behavior::Annotate = self.behavior {
        let mut s = self.state.borrow_mut();
        s.response_headers
          .as_mut()
          .unwrap()
          .add(b"x-filter-resp", b"1");
      }
      HeadersStatus::Continue
    }

    fn on_response_body(&mut self, end_stream: bool) -> DataStatus {
      self.log(&format!("resp_body({end_stream})"));
      DataStatus::Continue
    }

    fn on_response_trailers(&mut self) -> TrailersStatus {
      TrailersStatus::Continue
    }

    fn on_local_reply(&mut self, code: u32, _: &str, _: bool) -> LocalReplyStatus {
      self.log(&format!("local_reply({code})"));
      LocalReplyStatus::Continue
    }

    fn on_stream_complete(&mut self) {
      self.log("complete");
    }
  }

  struct TestFactory {
    behavior: Behavior,
    log: Arc<Mutex<Vec<String>>>,
  }

  impl FilterFactory for TestFactory {
    fn create(&self, state: &Rc<RefCell<StreamState>>, index: usize) -> Box<dyn StreamFilter> {
      Box::new(TestFilter {
        behavior: self.behavior,
        index,
        state: state.clone(),
        log: self.log.clone(),
      })
    }
  }

  fn connection(behavior: Behavior) -> (Connection, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::new(Shared {
      settings: Settings::default(),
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
        Action::Upstream(b) => format!("UP:{}", String::from_utf8_lossy(b)),
        Action::Downstream(b) => format!("DOWN:{}", String::from_utf8_lossy(b)),
        Action::Close { delayed: false } => "CLOSE".to_string(),
        Action::Close { delayed: true } => "CLOSE_DELAYED".to_string(),
      })
      .collect()
  }

  #[test]
  fn get_round_trip() {
    let (mut c, log) = connection(Behavior::Annotate);
    let actions = c.on_downstream_data(
      b"GET /p HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\n\r\n",
      false,
    );
    assert_eq!(
      text(&actions),
      vec![
        "UP:GET /p HTTP/1.1\r\nhost: h\r\nx-forwarded-proto: http\r\nx-request-id: \
         RID\r\nx-filter: 1\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n"
      ]
    );
    let actions = c.on_upstream_data(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
    assert_eq!(
      text(&actions),
      vec![
        "DOWN:HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-envoy-upstream-service-time: \
         5\r\nx-filter-resp: 1\r\ndate: DATE\r\nserver: envoy\r\n\r\nok"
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
  fn post_body_is_forwarded() {
    let (mut c, _) = connection(Behavior::Pass);
    let actions = c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello",
      false,
    );
    let up = text(&actions);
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
    let actions = c.on_downstream_data(
      b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nGET /2 HTTP/1.1\r\nhost: h\r\n\r\n",
      false,
    );
    assert_eq!(actions.len(), 1);
    assert!(text(&actions)[0].starts_with("UP:GET /1 "));
    let actions = c.on_upstream_data(b"HTTP/1.1 204 No Content\r\n\r\n", false);
    let t = text(&actions);
    assert_eq!(t.len(), 2);
    assert!(t[0].starts_with("DOWN:HTTP/1.1 204 No Content\r\n"));
    assert!(t[1].starts_with("UP:GET /2 "));
  }

  #[test]
  fn connection_close_request() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      false,
    );
    let t = text(&c.on_upstream_data(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert!(t[0].contains("connection: close\r\n"));
    assert_eq!(t[1], "CLOSE");
  }

  #[test]
  fn head_response_keeps_the_connection_open() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(b"HEAD / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    let t = text(&c.on_upstream_data(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n", false));
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\ncontent-length: 2\r\n"));
    assert!(t[0].ends_with("\r\n\r\n"));
    assert!(!c.is_closed());
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false));
    assert!(t[0].starts_with("UP:GET / "), "{t:?}");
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
    let t = text(&c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n1\r\nxzz",
      false,
    ));
    assert!(t[0].starts_with("UP:POST / "), "{t:?}");
    assert!(
      t[1].starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n"),
      "{t:?}"
    );
    assert!(t[1].contains("connection: close\r\n"));
    assert_eq!(t[2], "CLOSE_DELAYED");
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
  fn protocol_error_after_the_response_started_closes() {
    let (mut c, log) = connection(Behavior::Pass);
    c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      false,
    );
    let t = text(&c.on_upstream_data(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n", false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert_eq!(
      text(&c.on_downstream_data(b"zz\r\n", false)),
      vec!["CLOSE_DELAYED"]
    );
    assert!(!log
      .lock()
      .unwrap()
      .contains(&"local_reply(400)".to_string()));
    assert_eq!(log.lock().unwrap().last().unwrap(), "complete");
  }

  #[test]
  fn upstream_protocol_error_before_response_is_a_503() {
    let (mut c, log) = connection(Behavior::Pass);
    c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    let t = text(&c.on_upstream_data(b"garbage\r\n\r\n", false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"));
    assert!(t[0].ends_with("reset reason: protocol error"));
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(503)".to_string()));
  }

  #[test]
  fn upstream_close_mid_response_closes() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    c.on_upstream_data(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    let t = text(&c.on_upstream_data(b"", true));
    assert_eq!(t, vec!["CLOSE"]);
  }

  #[test]
  fn unexpected_upstream_bytes_close() {
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_upstream_data(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert_eq!(t, vec!["CLOSE"]);
  }

  #[test]
  fn downstream_half_close_when_idle_closes() {
    let (mut c, _) = connection(Behavior::Pass);
    assert_eq!(text(&c.on_downstream_data(b"", true)), vec!["CLOSE"]);
  }

  #[test]
  fn close_completes_the_stream() {
    let (mut c, log) = connection(Behavior::Pass);
    c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    c.on_close();
    assert_eq!(log.lock().unwrap().last().unwrap(), "complete");
    assert!(c.on_upstream_data(b"x", false).is_empty());
    assert!(c.poll().is_empty());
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
