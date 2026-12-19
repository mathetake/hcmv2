//! Filters' HTTP callouts and HTTP streams, as the cluster's async client sends them through its
//! router: each goes on its own upstream connection, and the response, or the router's local
//! reply, goes back to the filter that sent it unless its stream ended first, a callout's whole and
//! a stream's as it comes.

use super::router_stats::AsyncStats;
use super::{
  encode_upstream_headers,
  failure_reply,
  upstream_reset_reply,
  Action,
  ClusterStat,
  ConnectOptions,
  Connection,
  OutlierResult,
  Timer,
  UpstreamFailure,
  UpstreamId,
};
use crate::codec::http1::ClientEvent;
use crate::codec::upstream::UpstreamCodec;
use crate::codec::{CodecError, StreamId};
use crate::downstream::HttpProtocol;
use crate::filter::{FilterCallbacks, HttpCalloutResult, HttpFilter};
use crate::filter_chain::local_reply_headers;
use crate::headers::HeaderMap;
use crate::request_headers::append_node_xff;
use crate::response_flags::ResponseFlag;
use crate::router::{ResetReason, RetryPolicy, RetryState, RetryStatus, Timeouts};
use crate::stream::{CalloutRequest, HttpStreamOp, LocalReplyRequest};
use crate::tracing::AsyncSpan;

/// `AsyncClientImpl::kBufferLimitForResponse`: a longer response body fails the callout.
const RESPONSE_BUFFER_LIMIT: usize = 32 * 1024 * 1024;

/// `kDefaultDecoderBufferLimit`: how much of an HTTP stream's request the router keeps to send
/// again. A callout's request is whole from the start, and kept whole.
const STREAM_RETRY_BUFFER_LIMIT: usize = 1 << 16;

pub(super) struct Callout {
  id: UpstreamId,
  stream: StreamId,
  filter: usize,
  callout_id: u64,
  client: UpstreamCodec,
  /// The request head, until the connection is ready.
  pending: Option<Vec<u8>>,
  /// Why the codec refuses the request's headers, which a filter made: once the connection is
  /// ready, the router answers the callout `503` rather than send them.
  refused: Option<String>,
  /// The request body, whether the request is over and its trailers, until the connection is
  /// ready: the router holds them and then sends them at once.
  held_body: Vec<u8>,
  held_end: bool,
  held_trailers: Option<HeaderMap>,
  /// When the whole request went, from which the router measures the upstream service time.
  sent_ms: Option<u64>,
  /// The route timeout, which starts once the whole request went, and the per-try timeout, which
  /// starts once the try has a connection too; 0 for none.
  timeouts: Timeouts,
  /// What the router keeps to try the request again, while it may.
  retry: Option<Box<CalloutRetry>>,
  /// `is_retry_`: the request was tried again.
  retried: bool,
  is_head: bool,
  is_grpc: bool,
  /// An HTTP stream, whose response goes to its filter as it comes.
  streaming: bool,
  started: bool,
  /// A callout's response headers and body, until the response is complete.
  response: Option<HeaderMap>,
  body: Vec<u8>,
  /// The connection could not be had, or closed.
  gone: bool,
  stats: AsyncStats,
  span: Option<Box<CalloutSpanState>>,
  /// The HTTP stream is the connection's.
  detached: bool,
  /// The counter the close of a stream that is the connection's adds one to.
  closed: Option<crate::metrics::Counter>,
  /// How many times the try's upstream connection, or its HTTP/2 stream, went over its high
  /// watermark and not yet back under its low one.
  backed_up: u32,
}

/// The retries of the async client's router: `retry_state_`, and the request as far as it went,
/// `downstream_headers_`, the decoding buffer and `downstream_trailers_`.
struct CalloutRetry {
  state: RetryState,
  headers: HeaderMap,
  body: Vec<u8>,
  trailers: Option<HeaderMap>,
  /// A try ended and the next waits for its backoff, without a connection.
  waiting: bool,
  /// The cluster's retries resource, which the request holds from a retry on.
  lease: Option<crate::downstream::RetryLease>,
}

impl Callout {
  /// The try's connection is ready, so its host is known.
  fn host(&self) -> Option<UpstreamId> {
    (self.pending.is_none() && !self.waiting()).then_some(self.id)
  }

  fn waiting(&self) -> bool {
    self.retry.as_ref().is_some_and(|r| r.waiting)
  }
}

/// `child_span_` of a callout, the async client's request.
struct CalloutSpanState {
  span: AsyncSpan,
  ext_authz: bool,
  /// The request ended with a whole response, the upstream's or its router's.
  complete: bool,
}

/// The async client's request starts its span, a child of the stream's, and puts the span's
/// context into its headers.
fn callout_span(
  state: Option<&crate::stream::StreamState>,
  request: &mut CalloutRequest,
) -> Option<Box<CalloutSpanState>> {
  let s = request.span.as_ref()?;
  let active = state?.tracing.as_ref()?.span.as_ref()?;
  Some(Box::new(CalloutSpanState {
    span: AsyncSpan::start(active, &s.name, s.sampled, &mut request.headers)?,
    ext_authz: s.ext_authz,
    complete: false,
  }))
}

impl Connection {
  /// `sendNoHealthyUpstreamResponse` of the async client's router, for the callouts the stream's
  /// filters made for clusters that have no host.
  pub(super) fn charge_refused_callouts(
    actions: &mut Vec<Action>,
    state: &mut crate::stream::StreamState,
  ) {
    for (cluster, internal) in state.refused_callouts.drain(..) {
      AsyncStats::new(cluster, false, internal).code(actions, None, 503, false);
    }
  }

  /// Sends the callouts and starts the HTTP streams the stream's filters asked for, then does what
  /// they asked of their streams, as `AsyncClient::send` and `AsyncClient::start` do.
  pub(super) fn start_callouts(&mut self) {
    loop {
      let Some(s) = self.stream.as_mut() else {
        return;
      };
      let state = s.chain.state_mut();
      let requests = std::mem::take(&mut state.callouts);
      let ops = std::mem::take(&mut state.http_stream_ops);
      Self::charge_refused_callouts(&mut self.actions, state);
      let stream = s.id;
      if requests.is_empty() && ops.is_empty() {
        return;
      }
      for request in requests {
        self.start_callout(stream, request);
      }
      for op in ops {
        if !self.stream.as_ref().is_some_and(|s| s.id == stream) {
          return;
        }
        self.http_stream_op(stream, op);
      }
    }
  }

  /// What the filters of a stream that is over asked for in its last hooks: Envoy sends it, then
  /// resets what the stream's filters do not hand over.
  pub(super) fn start_last_callouts(&mut self, stream: &mut super::ActiveStream) {
    let state = stream.chain.state_mut();
    let requests = std::mem::take(&mut state.callouts);
    let ops = state.take_http_stream_ops();
    Self::charge_refused_callouts(&mut self.actions, state);
    for mut request in requests {
      let span = callout_span(Some(stream.chain.state()), &mut request);
      self.send_callout(stream.id, request, span);
    }
    for op in ops {
      self.http_stream_op(stream.id, op);
    }
  }

  fn start_callout(&mut self, stream: StreamId, mut request: CalloutRequest) {
    let state = self
      .stream
      .as_ref()
      .filter(|s| s.id == stream)
      .map(|s| s.chain.state());
    let span = callout_span(state, &mut request);
    self.send_callout(stream, request, span);
  }

  fn send_callout(
    &mut self,
    stream: StreamId,
    request: CalloutRequest,
    span: Option<Box<CalloutSpanState>>,
  ) {
    let mut headers = request.headers;
    // `AsyncStreamImpl::sendHeaders`, then the router, which the async client's configuration lets
    // add its headers.
    if !request.skip_internal {
      headers.set_in_place(b"x-envoy-internal", b"true");
    }
    if !request.skip_xff {
      let header_settings = &self.shared.settings.headers;
      append_node_xff(&mut headers, header_settings, self.downstream.local);
    }
    // `finalTimeout`, then `RetryStateImpl::create`: the request's headers add to the policy, and
    // do not go on.
    let per_try_ms = request.retry.as_ref().map_or(0, |r| r.per_try_timeout_ms());
    let timeouts = crate::router::async_timeouts(request.timeout_ms, per_try_ms, &mut headers);
    let state = match request.retry.as_ref() {
      Some(r) => RetryState::new(r.policy(), &headers),
      None => RetryState::new(&RetryPolicy::default(), &headers),
    };
    crate::router::remove_consumed_headers(&mut headers);
    let end_stream = request.stream.unwrap_or(true);
    let is_grpc = crate::router::is_grpc_request(&headers);
    // The async client's stream is HTTP/1.1 unless the request is gRPC, which the cluster's
    // protocol options then pick from.
    let protocol = if is_grpc {
      HttpProtocol::Http2
    } else {
      HttpProtocol::Http11
    };
    let mut client = super::upstream_codec(&request.cluster, protocol, &headers, false);
    let mut bytes = Vec::new();
    let headers_only = end_stream && request.body.is_empty();
    encode_upstream_headers(
      &mut client,
      &*self.shared.env,
      &headers,
      headers_only,
      None,
      &mut bytes,
    );
    self.next_upstream_id += 1;
    let id = self.next_upstream_id;
    self.actions.push(Action::UpstreamConnect {
      id,
      cluster: request.cluster.as_str().into(),
      options: super::boxed_connect_options(ConnectOptions {
        alpn: Some(client.alpn()),
        ..ConnectOptions::default()
      }),
    });
    let is_head = headers.get(b":method") == Some(b"HEAD");
    let refused = super::request_headers_refusal(&headers);
    let retry = state.map(|state| {
      Box::new(CalloutRetry {
        state,
        headers,
        body: request.body.clone(),
        trailers: None,
        waiting: false,
        lease: None,
      })
    });
    self.callouts.push(Callout {
      id,
      stream,
      filter: request.filter,
      callout_id: request.callout_id,
      client,
      pending: Some(bytes),
      refused,
      held_end: end_stream && !headers_only,
      held_body: request.body,
      held_trailers: None,
      sent_ms: None,
      timeouts,
      retry,
      retried: false,
      is_head,
      is_grpc,
      streaming: request.stream.is_some(),
      started: false,
      response: None,
      body: Vec::new(),
      gone: false,
      stats: AsyncStats::new(request.cluster, is_grpc, !request.skip_internal),
      span,
      detached: false,
      closed: None,
      backed_up: 0,
    });
    if end_stream {
      self.callout_request_done(id);
    }
  }

  /// The whole request went, which starts the router's timeout.
  fn callout_request_done(&mut self, id: UpstreamId) {
    let now = self.shared.env.now_millis();
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    c.sent_ms = Some(now);
    let (timeouts, connected) = (c.timeouts, c.host().is_some());
    if timeouts.global_ms > 0 {
      self.arm(Timer::Callout(id), timeouts.global_ms);
    }
    if timeouts.per_try_ms > 0 && connected {
      self.arm(Timer::CalloutPerTry(id), timeouts.per_try_ms);
    }
  }

  pub(super) fn http_stream_op(&mut self, stream: StreamId, op: HttpStreamOp) {
    match op {
      HttpStreamOp::Data {
        filter,
        stream_id,
        data,
        end_stream,
      } => self.http_stream_write(stream, filter, stream_id, &data, end_stream, None),
      HttpStreamOp::Trailers {
        filter,
        stream_id,
        trailers,
      } => self.http_stream_write(stream, filter, stream_id, &[], true, Some(trailers)),
      HttpStreamOp::Reset { filter, stream_id } => {
        if let Some(id) = self
          .callouts
          .iter()
          .find(|c| c.stream == stream && c.filter == filter && c.callout_id == stream_id)
          .map(|c| c.id)
        {
          self.end_callout(id, false);
        }
        self.filter_event(stream, filter, |f, cb| {
          f.on_http_stream_reset(cb, stream_id)
        });
      },
      HttpStreamOp::Detach {
        filter,
        stream_id,
        close_after_ms,
        closed,
      } => {
        let Some(c) = self
          .callouts
          .iter_mut()
          .find(|c| c.stream == stream && c.filter == filter && c.callout_id == stream_id)
        else {
          return;
        };
        (c.detached, c.closed) = (true, closed);
        let id = c.id;
        self.arm(Timer::DetachedStream(id), close_after_ms);
      },
    }
  }

  /// The downstream connection is gone, and the HTTP streams handed over with it, where Envoy
  /// keeps them until their timers.
  pub(super) fn close_detached_streams(&mut self) {
    let ids: Vec<UpstreamId> = self
      .callouts
      .iter()
      .filter(|c| c.detached)
      .map(|c| c.id)
      .collect();
    for id in ids {
      self.end_callout(id, false);
    }
  }

  /// `DeferredDeletableStream::closeStreamOnTimer`: `close`, which ends the request and resets the
  /// stream, of a stream whose filter is gone.
  pub(super) fn close_detached_stream(&mut self, id: UpstreamId) {
    let Some(c) = self.callouts.iter().find(|c| c.id == id) else {
      return;
    };
    let (stream, filter, stream_id, closed) = (c.stream, c.filter, c.callout_id, c.closed);
    self.http_stream_write(stream, filter, stream_id, &[], true, None);
    self.end_callout(id, false);
    if let Some(closed) = closed {
      closed.inc();
    }
  }

  /// Sends more of an HTTP stream's request, which the async stream drops once the request is
  /// over.
  fn http_stream_write(
    &mut self,
    stream: StreamId,
    filter: usize,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
    trailers: Option<HeaderMap>,
  ) {
    let Some(c) = self
      .callouts
      .iter_mut()
      .find(|c| c.stream == stream && c.filter == filter && c.callout_id == stream_id)
    else {
      return;
    };
    if c.sent_ms.is_some() {
      return;
    }
    let id = c.id;
    let end = end_stream || trailers.is_some();
    // `decodeData`: the router keeps what goes of the request while it may retry it, up to the
    // async stream's buffer limit.
    if let Some(r) = c.retry.as_mut() {
      if r.body.len() + data.len() > STREAM_RETRY_BUFFER_LIMIT {
        c.stats
          .cluster_stat(&mut self.actions, ClusterStat::RetryOrShadowAbandoned);
        let waiting = r.waiting;
        c.retry = None;
        if waiting {
          // No try is left to carry the request.
          let reply = super::router_reply(
            507,
            "exceeded request buffer limit while retrying upstream".to_string(),
            "request_payload_exceeded_retry_buffer_limit".to_string(),
          );
          self.callout_reply(id, reply);
          return;
        }
      } else {
        r.body.extend_from_slice(data);
        r.trailers.clone_from(&trailers);
      }
    }
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    if c.waiting() {
      // The next try takes what the router kept.
    } else if c.pending.is_some() {
      c.held_body.extend_from_slice(data);
      c.held_end |= end;
      c.held_trailers = trailers;
    } else {
      let mut bytes = Vec::new();
      match trailers {
        Some(t) => c.client.encode_request_trailers(&t, &mut bytes),
        None => c.client.encode_request_data(data, end_stream, &mut bytes),
      }
      let watermarks = c.client.take_send_watermarks();
      if !bytes.is_empty() && !c.gone {
        self.actions.push(Action::Upstream {
          id,
          bytes: bytes.into(),
        });
      }
      for above in watermarks {
        self.on_callout_watermark(id, above);
      }
    }
    if end {
      self.callout_request_done(id);
    }
  }

  /// The stream's filters are gone, and their callouts with them, without results, but for the
  /// HTTP streams they handed over.
  pub(super) fn cancel_callouts(&mut self, stream: StreamId) {
    let ids: Vec<UpstreamId> = self
      .callouts
      .iter()
      .filter(|c| c.stream == stream && !c.detached)
      .map(|c| c.id)
      .collect();
    for id in ids {
      // `AsyncRequestSharedImpl::cancel`.
      let c = self.callouts.iter().find(|c| c.id == id);
      if let Some(sp) = c.and_then(|c| c.span.as_ref()) {
        sp.span.tag("canceled", "true");
      }
      self.end_callout(id, false);
    }
  }

  /// The load balancer picked `host` for the callout's connection, if `id` is a callout's.
  pub(super) fn on_callout_host(
    &mut self,
    id: UpstreamId,
    host: &std::sync::Arc<crate::format::UpstreamHost>,
  ) -> bool {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return false;
    };
    if let Some(sp) = c.span.as_mut() {
      sp.span.host = Some(host.clone());
    }
    true
  }

  pub(super) fn is_callout(&self, id: UpstreamId) -> bool {
    self.callouts.iter().any(|c| c.id == id)
  }

  /// The callout `id` takes the HTTP version its connection negotiates.
  pub(super) fn callout_auto(&self, id: UpstreamId) -> bool {
    self
      .callouts
      .iter()
      .any(|c| c.id == id && c.client.is_auto())
  }

  /// The callout `id` goes over the HTTP version its connection negotiated.
  pub(super) fn settle_callout(&mut self, id: UpstreamId, http2: bool) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.client
        .settle(http2, c.pending.get_or_insert_with(Vec::new));
    }
  }

  /// The callout `id` goes over HTTP/2.
  pub(super) fn callout_http2(&self, id: UpstreamId) -> bool {
    self
      .callouts
      .iter()
      .any(|c| c.id == id && c.client.is_http2())
  }

  /// Sends the request head and what the router held, the body in one piece.
  pub(super) fn on_callout_ready(&mut self, id: UpstreamId) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let Some(mut bytes) = c.pending.take() else {
      return;
    };
    self.outlier(id, OutlierResult::ConnectSuccess, 0);
    let resumed = self.resumed.take().filter(|(r, _)| *r == id);
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let started = match resumed {
      Some((_, session)) => c.client.resume(session),
      None => c.client.start(),
    };
    if let Some(message) = c.refused.take() {
      // `UpstreamCodecFilter::decodeHeaders`: the codec's error is the router's reply, and the
      // try's connection is let go as for any reply before the response.
      let details = super::refused_details(&message);
      let reply = super::router_reply_with(503, message.into_bytes(), Vec::new(), &details);
      self.callout_reply(id, reply);
      return;
    }
    started.write_to(&mut bytes);
    let body = std::mem::take(&mut c.held_body);
    let trailers = c.held_trailers.take();
    let data_ends = c.held_end && trailers.is_none();
    if !body.is_empty() || data_ends {
      c.client.encode_request_data(&body, data_ends, &mut bytes);
    }
    if let Some(t) = trailers {
      c.client.encode_request_trailers(&t, &mut bytes);
    }
    let watermarks = c.client.take_send_watermarks();
    let per_try_ms = c.timeouts.per_try_ms;
    let complete = c.sent_ms.is_some();
    if !bytes.is_empty() {
      self.actions.push(Action::Upstream {
        id,
        bytes: bytes.into(),
      });
    }
    for above in watermarks {
      self.on_callout_watermark(id, above);
    }
    if per_try_ms > 0 && complete {
      self.arm(Timer::CalloutPerTry(id), per_try_ms);
    }
  }

  /// `shouldRetry`'s circuit breaker: gives back what the last retry held and, for another, takes
  /// the cluster's retries resource. The breaker is asked before `upstream.use_retry`.
  fn gate_callout_retry(c: &mut Callout, status: RetryStatus) -> RetryStatus {
    let Some(r) = c.retry.as_mut() else {
      return status;
    };
    r.lease = None;
    if !matches!(status, RetryStatus::Yes { .. } | RetryStatus::NoRuntime) {
      return status;
    }
    use crate::downstream::RetryBreaker;
    match crate::downstream::acquire_cluster_retry(c.stats.cluster(), false) {
      RetryBreaker::Closed(lease) => {
        if matches!(status, RetryStatus::Yes { .. }) {
          r.lease = lease;
        }
        status
      },
      RetryBreaker::Open => RetryStatus::Overflow,
    }
  }

  /// What the router does with the retry state's answer: the backoff of a retry, or none with its
  /// stats and the flag of the request's span.
  fn callout_retry_backoff(&mut self, id: UpstreamId, status: RetryStatus) -> Option<u64> {
    let c = self.callouts.iter_mut().find(|c| c.id == id)?;
    let status = Self::gate_callout_retry(c, status);
    let retried = c.retried;
    let (stat, flag) = match status {
      RetryStatus::Yes { backoff_ms } => return Some(backoff_ms),
      RetryStatus::No if retried => (ClusterStat::RetrySuccess, None),
      RetryStatus::LimitExceeded => (
        ClusterStat::RetryLimitExceeded,
        Some(ResponseFlag::UpstreamRetryLimitExceeded),
      ),
      RetryStatus::Overflow => (
        ClusterStat::RetryOverflow,
        Some(ResponseFlag::UpstreamOverflow),
      ),
      RetryStatus::No | RetryStatus::NoRuntime => return None,
    };
    c.stats.cluster_stat(&mut self.actions, stat);
    if let Some((sp, flag)) = c.span.as_mut().zip(flag) {
      sp.span.flags.set(flag);
    }
    None
  }

  /// `maybeRetryReset`: the try ended without a response for `reason`, and the router retries it
  /// if its policy says so. `host` is the try's, if it had one.
  fn retry_callout_on_reset(
    &mut self,
    id: UpstreamId,
    reason: ResetReason,
    host: Option<UpstreamId>,
  ) -> bool {
    let random = self.shared.env.random();
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return false;
    };
    if c.started {
      return false;
    }
    let sent = c.pending.is_none();
    let Some(r) = c.retry.as_mut() else {
      return false;
    };
    let would_retry = r.state.would_retry_reset(reason, sent);
    let status = r.state.should_retry(would_retry, random);
    let Some(backoff_ms) = self.callout_retry_backoff(id, status) else {
      return false;
    };
    if let Some((c, host)) = self.callouts.iter().find(|c| c.id == id).zip(host) {
      c.stats.retried_reset(&mut self.actions, host);
    }
    self.schedule_callout_retry(id, backoff_ms, false);
    true
  }

  /// `shouldRetryHeaders`: the router retries the try instead of taking its response, if its
  /// policy says so.
  fn retry_callout_on_headers(
    &mut self,
    id: UpstreamId,
    headers: &HeaderMap,
    end_stream: bool,
  ) -> bool {
    let random = self.shared.env.random();
    let env = &self.shared.env;
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return false;
    };
    let Some(r) = c.retry.as_mut() else {
      return false;
    };
    let now_secs = || env.now_millis() / 1000;
    let status = r.state.should_retry_headers(headers, now_secs, random);
    let Some(backoff_ms) = self.callout_retry_backoff(id, status) else {
      return false;
    };
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return false;
    };
    let code = super::status_code(headers).unwrap_or_default();
    c.stats.retried(&mut self.actions, id, code);
    let reusable = end_stream && c.sent_ms.is_some() && c.client.reusable();
    self.schedule_callout_retry(id, backoff_ms, reusable);
    true
  }

  /// The try on `id` is over and the next waits `backoff_ms`: its connection goes, and the
  /// callout takes the ID of the connection of its next try.
  fn schedule_callout_retry(&mut self, id: UpstreamId, backoff_ms: u64, reusable: bool) {
    let now = self.shared.env.now_millis();
    self.next_upstream_id += 1;
    let next = self.next_upstream_id;
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let gone = std::mem::replace(&mut c.gone, true);
    let mut client = std::mem::take(&mut c.client);
    let backed_up = std::mem::take(&mut c.backed_up);
    let cluster = c.stats.cluster_name();
    c.id = next;
    c.pending = None;
    c.held_body = Vec::new();
    c.held_trailers = None;
    c.response = None;
    c.body = Vec::new();
    c.stats.next_try();
    if let Some(r) = c.retry.as_mut() {
      r.waiting = true;
    }
    // The route timeout runs on from when the request was complete.
    let left = c
      .sent_ms
      .map(|sent| (sent + c.timeouts.global_ms).saturating_sub(now).max(1));
    self.drain_callout_backups(cluster.clone(), backed_up);
    self.release_callout_connection(id, cluster, gone, reusable, &mut client);
    self.disarm(Timer::CalloutPerTry(id));
    if self.is_armed(Timer::Callout(id)) {
      self.disarm(Timer::Callout(id));
      self.arm(Timer::Callout(next), left.unwrap_or(1));
    }
    self.arm(Timer::CalloutRetry(next), backoff_ms);
  }

  /// `doRetry`: sends the request again as far as it went, on a new connection.
  pub(super) fn retry_callout(&mut self, id: UpstreamId) {
    let now = self.shared.env.now_millis();
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let Some(r) = c.retry.as_mut() else {
      return;
    };
    if !std::mem::take(&mut r.waiting) {
      return;
    }
    c.retried = true;
    let backoff = if r.state.backoff_ratelimited() {
      ClusterStat::RetryBackoffRatelimited
    } else {
      ClusterStat::RetryBackoffExponential
    };
    c.stats.cluster_stat(&mut self.actions, ClusterStat::Retry);
    c.stats.cluster_stat(&mut self.actions, backoff);
    let elapsed = c.sent_ms.map_or(0, |sent| now.saturating_sub(sent));
    crate::router::set_async_timeout_headers(&c.timeouts, elapsed, &mut r.headers);
    let complete = c.sent_ms.is_some();
    // A callout's request has a decoding buffer, its body, even when that is empty: its headers
    // do not end a retry of it.
    let headers_only = c.streaming && complete && r.body.is_empty() && r.trailers.is_none();
    let protocol = if c.is_grpc {
      HttpProtocol::Http2
    } else {
      HttpProtocol::Http11
    };
    let mut client = super::upstream_codec(c.stats.cluster(), protocol, &r.headers, false);
    let mut bytes = Vec::new();
    encode_upstream_headers(
      &mut client,
      &*self.shared.env,
      &r.headers,
      headers_only,
      None,
      &mut bytes,
    );
    let alpn = client.alpn();
    c.client = client;
    c.pending = Some(bytes);
    c.held_body.clone_from(&r.body);
    c.held_trailers.clone_from(&r.trailers);
    c.held_end = complete && !headers_only;
    c.gone = false;
    self.actions.push(Action::UpstreamConnect {
      id,
      cluster: c.stats.cluster_name(),
      options: super::boxed_connect_options(ConnectOptions {
        alpn: Some(alpn),
        ..ConnectOptions::default()
      }),
    });
  }

  /// `onPerTryTimeout`: the try ends, and the router retries it or replies as for the route's
  /// timeout.
  pub(super) fn on_callout_per_try_timeout(&mut self, id: UpstreamId) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    if c.started {
      return;
    }
    let host = c.host();
    c.stats.per_try_timeout(&mut self.actions, host);
    if host.is_some() {
      self.outlier(id, OutlierResult::Timeout, 504);
    }
    if self.retry_callout_on_reset(id, ResetReason::LocalReset, host) {
      return;
    }
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    c.stats.abort(&mut self.actions, host, 504, false);
    if let Some(sp) = c.span.as_mut() {
      sp.span.flags.set(ResponseFlag::UpstreamRequestTimeout);
    }
    let reply = super::router_reply(
      504,
      "upstream request timeout".to_string(),
      "upstream_per_try_timeout".to_string(),
    );
    self.callout_reply(id, reply);
  }

  /// The callout's connection could not be had: the router replies.
  pub(super) fn on_callout_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport_failure_reason: &str,
  ) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    c.gone = true;
    // `onUpstreamReset`, for a failure with a host.
    let reason = match failure {
      UpstreamFailure::ClusterNotFound | UpstreamFailure::NoHealthyUpstream => None,
      UpstreamFailure::Overflow => Some(ResetReason::Overflow),
      UpstreamFailure::LocalConnectionFailure => Some(ResetReason::LocalConnectionFailure),
      UpstreamFailure::RemoteConnectionFailure => Some(ResetReason::RemoteConnectionFailure),
      UpstreamFailure::Timeout | UpstreamFailure::PendingTimeout => {
        Some(ResetReason::ConnectionTimeout)
      },
    };
    if let Some(reason) = reason {
      self.outlier_failure(id, failure);
      if self.retry_callout_on_reset(id, reason, Some(id)) {
        return;
      }
    }
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    c.stats.failure(&mut self.actions, id, failure);
    if let Some(sp) = c.span.as_mut() {
      sp.span.flags.set(match failure {
        UpstreamFailure::ClusterNotFound => ResponseFlag::NoClusterFound,
        UpstreamFailure::NoHealthyUpstream => ResponseFlag::NoHealthyUpstream,
        UpstreamFailure::Overflow => ResponseFlag::UpstreamOverflow,
        _ => ResponseFlag::UpstreamConnectionFailure,
      });
    }
    let retried = c.retried;
    if reason.is_none() {
      self.outlier_failure(id, failure);
    }
    let mut reply = failure_reply(failure, transport_failure_reason, 503, retried);
    if matches!(failure, UpstreamFailure::Overflow) {
      reply
        .headers
        .push((b"x-envoy-overloaded".to_vec(), b"true".to_vec()));
    }
    self.callout_reply(id, reply);
  }

  pub(super) fn on_callout_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.client.dispatch(data, end_stream);
      let bytes = c.client.take_output();
      let watermarks = c.client.take_send_watermarks();
      if !bytes.is_empty() {
        self.actions.push(Action::Upstream { id, bytes });
      }
      for above in watermarks {
        self.on_callout_watermark(id, above);
      }
    }
    self.read_callout(id);
  }

  /// The upstream connection of the callout `id`, or its HTTP/2 stream, went over its high
  /// watermark, or back under its low one: the async client's router charges the cluster's flow
  /// control stats, `UpstreamRequest::onAboveWriteBufferHighWatermark`.
  pub(super) fn on_callout_watermark(&mut self, id: UpstreamId, above: bool) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    if above {
      c.backed_up += 1;
    } else if c.backed_up > 0 {
      c.backed_up -= 1;
    } else {
      return;
    }
    let cluster = c.stats.cluster_name();
    self.flow_stat(
      cluster,
      if above {
        ClusterStat::FlowControlBackedUp
      } else {
        ClusterStat::FlowControlDrained
      },
    );
  }

  /// `UpstreamRequest::cleanUp` of the callout's try undoes its backups.
  fn drain_callout_backups(&mut self, cluster: std::sync::Arc<str>, backed_up: u32) {
    for _ in 0 .. backed_up {
      self.flow_stat(cluster.clone(), ClusterStat::FlowControlDrained);
    }
  }

  pub(super) fn on_callout_close(&mut self, id: UpstreamId) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.gone = true;
      c.client.dispatch(&[], true);
    }
    self.read_callout(id);
    if self.is_callout(id) {
      self.callout_reset(id, CodecError::PrematureClose);
    }
  }

  /// The router's route timeout: a 504 before the response starts, a reset after.
  pub(super) fn on_callout_timeout(&mut self, id: UpstreamId) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      // No try is in flight while the next waits for its backoff.
      if !c.waiting() {
        let host = c.pending.is_none().then_some(id);
        c.stats.timeout(&mut self.actions, host, c.started);
      }
      if let Some(sp) = c.span.as_mut() {
        sp.span.flags.set(ResponseFlag::UpstreamRequestTimeout);
      }
    }
    if self
      .callouts
      .iter()
      .any(|c| c.id == id && c.host().is_some() && !c.started)
    {
      self.outlier(id, OutlierResult::Timeout, 504);
    }
    if self.callouts.iter().any(|c| c.id == id && c.started) {
      self.reset_started_callout(id, "response_timeout".to_string());
    } else {
      let reply = super::router_reply(
        504,
        "upstream request timeout".to_string(),
        "response_timeout".to_string(),
      );
      self.callout_reply(id, reply);
    }
  }

  fn read_callout(&mut self, id: UpstreamId) {
    while let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      let Some(mut event) = c.client.poll() else {
        return;
      };
      if let ClientEvent::Headers {
        headers,
        end_stream,
      } = &mut event
      {
        let grpc = c.is_grpc;
        self.outlier_response(id, headers, grpc);
        if self.retry_callout_on_headers(id, headers, *end_stream) {
          return;
        }
        self.disarm(Timer::CalloutPerTry(id));
        let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
          return;
        };
        c.started = true;
        if let Some(sent) = c.sent_ms {
          let elapsed = self.shared.env.now_millis().saturating_sub(sent);
          headers.set_in_place(
            b"x-envoy-upstream-service-time",
            elapsed.to_string().as_bytes(),
          );
        }
      }
      let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
        return;
      };
      // `completeRetry`: the response is the request's, and nothing of the request is kept.
      if matches!(
        event,
        ClientEvent::Headers { .. } | ClientEvent::Informational(_)
      ) {
        c.retry = None;
      }
      match &event {
        ClientEvent::Headers {
          headers,
          end_stream,
        } => c.stats.headers(&mut self.actions, id, headers, *end_stream),
        ClientEvent::Informational(h) => c.stats.headers(&mut self.actions, id, h, false),
        ClientEvent::Trailers(t) => c.stats.trailers(&mut self.actions, id, t),
        ClientEvent::Data { .. } | ClientEvent::Error(_) => {},
      }
      if c.streaming {
        self.read_http_stream(id, event);
        continue;
      }
      match event {
        ClientEvent::Informational(_) => {},
        ClientEvent::Headers {
          headers,
          end_stream,
        } => {
          if let Some(sp) = c.span.as_mut() {
            sp.span.response_code = super::status_code(&headers);
          }
          c.response = Some(headers);
          if end_stream {
            self.callout_done(id);
            return;
          }
        },
        ClientEvent::Data { data, end_stream } => {
          if c.body.len() + data.len() > RESPONSE_BUFFER_LIMIT {
            // The async client resets its request.
            if let Some(sp) = c.span.as_ref() {
              sp.span.tag("error.reason", "Reset");
            }
            self.finish_callout(id, false, HttpCalloutResult::ExceedResponseBufferLimit);
            return;
          }
          c.body.extend_from_slice(&data);
          if end_stream {
            self.callout_done(id);
            return;
          }
        },
        ClientEvent::Trailers(_) => {
          self.callout_done(id);
          return;
        },
        ClientEvent::Error(e) => {
          self.callout_reset(id, e);
          return;
        },
      }
    }
  }

  /// Gives an HTTP stream's response event to its filter.
  fn read_http_stream(&mut self, id: UpstreamId, event: ClientEvent) {
    let Some(c) = self.callouts.iter().find(|c| c.id == id) else {
      return;
    };
    let (stream, filter, stream_id) = (c.stream, c.filter, c.callout_id);
    match event {
      ClientEvent::Informational(_) => {},
      ClientEvent::Headers {
        headers,
        end_stream,
      } => {
        self.set_http_stream_details(stream, filter, stream_id, "via_upstream".to_string());
        self.http_stream_event(stream, filter, stream_id, false, |f, cb| {
          f.on_http_stream_headers(cb, stream_id, &headers, end_stream)
        });
        if end_stream {
          self.http_stream_done(id);
        }
      },
      ClientEvent::Data { data, end_stream } => {
        if !data.is_empty() || end_stream {
          self.http_stream_event(stream, filter, stream_id, false, |f, cb| {
            f.on_http_stream_data(cb, stream_id, &data, end_stream)
          });
        }
        if end_stream {
          self.http_stream_done(id);
        }
      },
      ClientEvent::Trailers(trailers) => {
        self.http_stream_event(stream, filter, stream_id, false, |f, cb| {
          f.on_http_stream_trailers(cb, stream_id, &trailers)
        });
        self.http_stream_done(id);
      },
      ClientEvent::Error(e) => self.callout_reset(id, e),
    }
  }

  /// An HTTP stream's response is complete, which completes the async stream; the router resets
  /// the upstream request if the request is not.
  fn http_stream_done(&mut self, id: UpstreamId) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let reusable = c.sent_ms.is_some() && c.client.reusable();
    self.charge_callout_time(id);
    let Some(c) = self.end_callout(id, reusable) else {
      return;
    };
    let stream_id = c.callout_id;
    self.http_stream_event(c.stream, c.filter, stream_id, true, |f, cb| {
      f.on_http_stream_complete(cb, stream_id)
    });
  }

  /// The callout or HTTP stream was reset once its response started, with `details`.
  fn reset_started_callout(&mut self, id: UpstreamId, details: String) {
    let c = self.callouts.iter().find(|c| c.id == id);
    if let Some(sp) = c.and_then(|c| c.span.as_ref()) {
      sp.span.tag("error.reason", "Reset");
    }
    if !self.callouts.iter().any(|c| c.id == id && c.streaming) {
      self.finish_callout(id, false, HttpCalloutResult::Reset);
      return;
    }
    let Some(c) = self.end_callout(id, false) else {
      return;
    };
    let stream_id = c.callout_id;
    self.set_http_stream_details(c.stream, c.filter, stream_id, details);
    self.http_stream_event(c.stream, c.filter, stream_id, true, |f, cb| {
      f.on_http_stream_reset(cb, stream_id)
    });
  }

  /// The response is complete.
  fn callout_done(&mut self, id: UpstreamId) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let reusable = c.client.reusable();
    let headers = c.response.take().unwrap_or_default();
    let body = std::mem::take(&mut c.body);
    if let Some(sp) = c.span.as_mut() {
      sp.complete = true;
    }
    self.charge_callout_time(id);
    self.finish_callout(id, reusable, HttpCalloutResult::Success { headers, body });
  }

  /// `onUpstreamComplete`: the response ended, after the request if that ended.
  fn charge_callout_time(&mut self, id: UpstreamId) {
    let now = self.shared.env.now_millis();
    if let Some(c) = self.callouts.iter().find(|c| c.id == id) {
      if let Some(sent) = c.sent_ms {
        c.stats
          .complete(&mut self.actions, id, now.saturating_sub(sent));
      }
    }
  }

  /// The upstream reset the callout, which the router turns into a reply until the response
  /// starts.
  fn callout_reset(&mut self, id: UpstreamId, e: CodecError) {
    let (status, reason) = super::reset_status(e);
    let why = match e {
      CodecError::PrematureClose => ResetReason::ConnectionTermination,
      CodecError::RemoteReset => ResetReason::RemoteReset,
      CodecError::RemoteRefusedStreamReset => ResetReason::RemoteRefusedStreamReset,
      _ => ResetReason::ProtocolError,
    };
    if let Some(c) = self.callouts.iter().find(|c| c.id == id) {
      if let Some(reset) = c.client.stream_reset(Some(e)) {
        let cluster = c.stats.cluster_name();
        self.flow_stat(cluster, super::reset_stat(reset));
      }
    }
    if self.is_callout(id) {
      self.outlier(id, OutlierResult::ConnectFailed, 0);
      if self.retry_callout_on_reset(id, why, Some(id)) {
        return;
      }
    }
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.stats
        .abort(&mut self.actions, Some(id), status, c.started);
      if let Some(sp) = c.span.as_mut() {
        let http2 = c.client.is_http2();
        sp.span
          .flags
          .set(super::reset_flag(e, c.started, false, http2));
      }
    }
    if self.callouts.iter().any(|c| c.id == id && c.started) {
      let details = format!("upstream_reset_after_response_started{{{reason}}}");
      self.reset_started_callout(id, details.replace(char::is_whitespace, "_"));
      return;
    }
    let retried = self.callouts.iter().any(|c| c.id == id && c.retried);
    let reply = upstream_reset_reply(status, reason, "", retried, false);
    self.callout_reply(id, reply);
  }

  /// Ends the callout with the router's local reply, as the async stream's `sendLocalReply`
  /// builds it with the default local reply configuration.
  fn callout_reply(&mut self, id: UpstreamId, reply: LocalReplyRequest) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    if let Some(sp) = c.span.as_mut() {
      sp.span.response_code = Some(reply.status);
      sp.complete = true;
    }
    let grpc = c.is_grpc.then_some(c.is_head);
    let (headers, mut body) = local_reply_headers(
      &reply,
      grpc,
      &mut (),
      |_, _| {},
      |_, _| {},
      |_, _, _, _| b"text/plain".to_vec(),
    );
    if c.is_head || grpc.is_some() {
      body.clear();
    }
    if !c.streaming {
      self.finish_callout(id, false, HttpCalloutResult::Success { headers, body });
      return;
    }
    // `Utility::sendLocalReply`, through the async stream.
    let Some(c) = self.end_callout(id, false) else {
      return;
    };
    let (stream, filter, stream_id) = (c.stream, c.filter, c.callout_id);
    self.set_http_stream_details(stream, filter, stream_id, reply.details.clone());
    let headers_only = body.is_empty();
    self.http_stream_event(stream, filter, stream_id, false, |f, cb| {
      f.on_http_stream_headers(cb, stream_id, &headers, headers_only)
    });
    if !headers_only {
      self.http_stream_event(stream, filter, stream_id, false, |f, cb| {
        f.on_http_stream_data(cb, stream_id, &body, true)
      });
    }
    self.http_stream_event(stream, filter, stream_id, true, |f, cb| {
      f.on_http_stream_complete(cb, stream_id)
    });
  }

  /// Forgets the callout, letting go of its connection, and gives its result to the filter that
  /// sent it.
  fn finish_callout(&mut self, id: UpstreamId, reusable: bool, result: HttpCalloutResult) {
    let Some(c) = self.end_callout(id, reusable) else {
      return;
    };
    let callout_id = c.callout_id;
    self.filter_event(c.stream, c.filter, |f, cb| {
      f.on_http_callout_done(cb, callout_id, result)
    });
  }

  fn set_http_stream_details(
    &mut self,
    stream: StreamId,
    filter: usize,
    stream_id: u64,
    details: String,
  ) {
    if let Some(s) = self.stream.as_mut().filter(|s| s.id == stream) {
      s.chain
        .state_mut()
        .set_http_stream_details(filter, stream_id, details);
    }
  }

  /// Runs `hook` for an HTTP stream of the filter at `filter` if the filter has yet to hear the
  /// stream's end, which `end` says this is.
  fn http_stream_event(
    &mut self,
    stream: StreamId,
    filter: usize,
    stream_id: u64,
    end: bool,
    hook: impl FnOnce(&mut dyn HttpFilter, &mut dyn FilterCallbacks),
  ) {
    let Some(s) = self.stream.as_mut().filter(|s| s.id == stream) else {
      return;
    };
    let state = s.chain.state_mut();
    let live = if end {
      state.end_http_stream(filter, stream_id)
    } else {
      state.http_stream_live(filter, stream_id)
    };
    if live {
      self.filter_event(stream, filter, hook);
    }
  }

  /// Runs `hook` on the filter at `filter` for an event of its own, then whatever it asked for,
  /// including of its callouts.
  fn filter_event(
    &mut self,
    stream: StreamId,
    filter: usize,
    hook: impl FnOnce(&mut dyn HttpFilter, &mut dyn FilterCallbacks),
  ) {
    if self.closed {
      return;
    }
    let Some(s) = self.stream.as_mut().filter(|s| s.id == stream) else {
      return;
    };
    let out = s.chain.on_filter_event(filter, hook);
    self.apply(out);
    self.maybe_finish();
    if self.stream.is_none() {
      self.pump();
    }
    self.start_callouts();
  }

  /// Forgets the callout; its connection, unless gone, is released if `reusable` and closed
  /// otherwise.
  fn end_callout(&mut self, id: UpstreamId, reusable: bool) -> Option<Callout> {
    let i = self.callouts.iter().position(|c| c.id == id)?;
    let mut c = self.callouts.swap_remove(i);
    self.disarm(Timer::Callout(id));
    self.disarm(Timer::CalloutPerTry(id));
    self.disarm(Timer::CalloutRetry(id));
    self.disarm(Timer::DetachedStream(id));
    if let Some(sp) = c.span.take() {
      if let Some(status) = sp
        .span
        .response_code
        .filter(|_| sp.ext_authz && sp.complete)
      {
        crate::filter::CalloutSpan::tag_ext_authz(&sp.span, status);
      }
      // A gRPC request makes the async client's stream an HTTP/2 one.
      let protocol = if c.is_grpc { "HTTP/2" } else { "HTTP/1.1" };
      sp.span.finish(protocol, c.stats.cluster());
    }
    let gone = c.gone;
    let cluster = c.stats.cluster_name();
    self.drain_callout_backups(cluster.clone(), c.backed_up);
    self.release_callout_connection(id, cluster, gone, reusable, &mut c.client);
    Some(c)
  }

  /// Lets go of a try's connection: unless `gone`, it is released if `reusable` and closed
  /// otherwise. An HTTP/2 one resets a stream that is not over and goes back to the pool, as the
  /// async client's stream does.
  fn release_callout_connection(
    &mut self,
    id: UpstreamId,
    cluster: std::sync::Arc<str>,
    gone: bool,
    reusable: bool,
    client: &mut UpstreamCodec,
  ) {
    if gone {
    } else if client.is_http2() {
      if let Some(reset) = client.stream_reset(None) {
        self.flow_stat(cluster, super::reset_stat(reset));
      }
      self.park(id, client);
    } else {
      self.actions.push(
        if reusable {
          Action::UpstreamRelease(id)
        } else {
          Action::UpstreamClose(id)
        },
      );
    }
  }
}
