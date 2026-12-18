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
use crate::response_flags::ResponseFlag;
use crate::stream::{CalloutRequest, HttpStreamOp, LocalReplyRequest};
use crate::tracing::AsyncSpan;

/// `AsyncClientImpl::kBufferLimitForResponse`: a longer response body fails the callout.
const RESPONSE_BUFFER_LIMIT: usize = 32 * 1024 * 1024;

pub(super) struct Callout {
  id: UpstreamId,
  stream: StreamId,
  filter: usize,
  callout_id: u64,
  client: UpstreamCodec,
  /// The request head, until the connection is ready.
  pending: Option<Vec<u8>>,
  /// The request body, whether the request is over and its trailers, until the connection is
  /// ready: the router holds them and then sends them at once.
  held_body: Vec<u8>,
  held_end: bool,
  held_trailers: Option<HeaderMap>,
  /// When the whole request went, from which the router measures the upstream service time.
  sent_ms: Option<u64>,
  /// The route timeout, which starts once the whole request went; 0 for none.
  timeout_ms: u64,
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
}

/// `child_span_` of a callout, the async client's request.
struct CalloutSpanState {
  span: AsyncSpan,
  ext_authz: bool,
  /// The request ended with a whole response, the upstream's or its router's.
  complete: bool,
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

  fn start_callout(&mut self, stream: StreamId, request: CalloutRequest) {
    let mut headers = request.headers;
    // The async client's request starts its span and puts the span's context into its headers.
    let span = request.span.as_ref().and_then(|s| {
      let state = self
        .stream
        .as_ref()
        .filter(|s| s.id == stream)?
        .chain
        .state();
      let active = state.tracing.as_ref()?.span.as_ref()?;
      Some(Box::new(CalloutSpanState {
        span: AsyncSpan::start(active, &s.name, s.sampled, &mut headers)?,
        ext_authz: s.ext_authz,
        complete: false,
      }))
    });
    // `AsyncStreamImpl::sendHeaders`, then the router, which the async client's configuration lets
    // add its headers.
    if !request.skip_internal {
      headers.set_in_place(b"x-envoy-internal", b"true");
    }
    if let Some(local) = self.downstream.local.filter(|_| !request.skip_xff) {
      headers.append_value(b"x-forwarded-for", local.ip().to_string().as_bytes(), b",");
    }
    if request.timeout_ms > 0 {
      headers.set_in_place(
        b"x-envoy-expected-rq-timeout-ms",
        request.timeout_ms.to_string().as_bytes(),
      );
    }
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
      options: Default::default(),
    });
    self.callouts.push(Callout {
      id,
      stream,
      filter: request.filter,
      callout_id: request.callout_id,
      client,
      pending: Some(bytes),
      held_end: end_stream && !headers_only,
      held_body: request.body,
      held_trailers: None,
      sent_ms: None,
      timeout_ms: request.timeout_ms,
      is_head: headers.get(b":method") == Some(b"HEAD"),
      is_grpc,
      streaming: request.stream.is_some(),
      started: false,
      response: None,
      body: Vec::new(),
      gone: false,
      stats: AsyncStats::new(request.cluster, is_grpc, !request.skip_internal),
      span,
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
    let timeout_ms = c.timeout_ms;
    if timeout_ms > 0 {
      self.arm(Timer::Callout(id), timeout_ms);
    }
  }

  fn http_stream_op(&mut self, stream: StreamId, op: HttpStreamOp) {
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
    if c.pending.is_some() {
      c.held_body.extend_from_slice(data);
      c.held_end |= end;
      c.held_trailers = trailers;
    } else {
      let mut bytes = Vec::new();
      match trailers {
        Some(t) => c.client.encode_request_trailers(&t, &mut bytes),
        None => c.client.encode_request_data(data, end_stream, &mut bytes),
      }
      if !bytes.is_empty() && !c.gone {
        self.actions.push(Action::Upstream {
          id,
          bytes: bytes.into(),
        });
      }
    }
    if end {
      self.callout_request_done(id);
    }
  }

  /// The stream's filters are gone, and their callouts with them, without results.
  pub(super) fn cancel_callouts(&mut self, stream: StreamId) {
    let ids: Vec<UpstreamId> = self
      .callouts
      .iter()
      .filter(|c| c.stream == stream)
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
    match resumed {
      Some((_, session)) => c.client.resume(session),
      None => c.client.start(),
    }
    .write_to(&mut bytes);
    let body = std::mem::take(&mut c.held_body);
    let trailers = c.held_trailers.take();
    let data_ends = c.held_end && trailers.is_none();
    if !body.is_empty() || data_ends {
      c.client.encode_request_data(&body, data_ends, &mut bytes);
    }
    if let Some(t) = trailers {
      c.client.encode_request_trailers(&t, &mut bytes);
    }
    if !bytes.is_empty() {
      self.actions.push(Action::Upstream {
        id,
        bytes: bytes.into(),
      });
    }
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
    c.stats.failure(&mut self.actions, id, failure);
    if let Some(sp) = c.span.as_mut() {
      sp.span.flags.set(match failure {
        UpstreamFailure::ClusterNotFound => ResponseFlag::NoClusterFound,
        UpstreamFailure::NoHealthyUpstream => ResponseFlag::NoHealthyUpstream,
        UpstreamFailure::Overflow => ResponseFlag::UpstreamOverflow,
        _ => ResponseFlag::UpstreamConnectionFailure,
      });
    }
    self.outlier_failure(id, failure);
    let mut reply = failure_reply(failure, transport_failure_reason, 503, false);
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
      if !bytes.is_empty() {
        self.actions.push(Action::Upstream { id, bytes });
      }
    }
    self.read_callout(id);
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
      let host = c.pending.is_none().then_some(id);
      c.stats.timeout(&mut self.actions, host, c.started);
      if let Some(sp) = c.span.as_mut() {
        sp.span.flags.set(ResponseFlag::UpstreamRequestTimeout);
      }
    }
    if self
      .callouts
      .iter()
      .any(|c| c.id == id && c.pending.is_none() && !c.started)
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
      if let ClientEvent::Headers { headers, .. } = &mut event {
        c.started = true;
        if let Some(sent) = c.sent_ms {
          let elapsed = self.shared.env.now_millis().saturating_sub(sent);
          headers.set_in_place(
            b"x-envoy-upstream-service-time",
            elapsed.to_string().as_bytes(),
          );
        }
        let grpc = c.is_grpc;
        self.outlier_response(id, headers, grpc);
      }
      let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
        return;
      };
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
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.stats
        .abort(&mut self.actions, Some(id), status, c.started);
      if let Some(sp) = c.span.as_mut() {
        let http2 = c.client.is_http2();
        sp.span
          .flags
          .set(super::reset_flag(e, c.started, false, http2));
      }
      self.outlier(id, OutlierResult::ConnectFailed, 0);
    }
    if self.callouts.iter().any(|c| c.id == id && c.started) {
      let details = format!("upstream_reset_after_response_started{{{reason}}}");
      self.reset_started_callout(id, details.replace(char::is_whitespace, "_"));
      return;
    }
    let reply = upstream_reset_reply(status, reason, "", false, false);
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
    if c.gone {
    } else if reusable && c.client.is_http2() {
      self.park(id, &mut c.client);
    } else {
      self.actions.push(
        if reusable {
          Action::UpstreamRelease(id)
        } else {
          Action::UpstreamClose(id)
        },
      );
    }
    Some(c)
  }
}
