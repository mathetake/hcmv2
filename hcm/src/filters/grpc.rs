//! Filters' unary gRPC calls, as Envoy's `Grpc::AsyncClientImpl` sends them on an HTTP stream of
//! the cluster's async client and reads their response.

use crate::filter::{FilterCallbacks, HeaderKind, HttpCallout, HttpCalloutError};
use crate::filter_chain::http_to_grpc_status;
use crate::headers::HeaderMap;
use crate::router::mutation::HeaderMutations;
use crate::router::{grpc_timeout_value, millis};
use crate::tracing::{Span, SpanKind};
use envoy_types::pb::envoy::config::core::v3::grpc_service::TargetSpecifier;
use envoy_types::pb::envoy::config::core::v3::GrpcService;

pub(crate) const UNKNOWN: u32 = 2;
pub(crate) const UNAVAILABLE: u32 = 14;
pub(crate) const RESOURCE_EXHAUSTED: u32 = 8;
pub(crate) const INTERNAL: u32 = 13;
/// `Status::WellKnownGrpcStatus::InvalidCode`.
pub(crate) const INVALID_CODE: u32 = u32::MAX;
/// `Status::WellKnownGrpcStatus::MaximumKnown`.
const MAXIMUM_KNOWN: u64 = 16;

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

/// A `GrpcService` with an `envoy_grpc` target, as `Grpc::AsyncClientImpl` keeps it.
#[derive(Debug)]
pub(crate) struct GrpcClient {
  pub(crate) cluster: String,
  /// The target's `authority`, else the cluster's name.
  authority: String,
  /// 0 for none.
  timeout_ms: u64,
  initial_metadata: HeaderMutations,
  skip_envoy_headers: bool,
  /// 0 for no limit.
  max_receive_message_length: u32,
  /// The service's `retry_policy`, which every stream of the client has.
  retry: Option<crate::router::CalloutRetryPolicy>,
}

impl GrpcClient {
  /// A client of `s`, which waits `default_timeout_ms` if `s` has no `timeout`.
  pub(crate) fn new(s: &GrpcService, default_timeout_ms: u64) -> Result<Self, String> {
    let target = match &s.target_specifier {
      Some(TargetSpecifier::EnvoyGrpc(t)) => t,
      Some(_) => return Err("google_grpc is not supported".to_string()),
      None => {
        return Err(invalid(
          "GrpcService",
          "TargetSpecifier",
          "value is required",
        ))
      },
    };
    if target.cluster_name.is_empty() {
      return Err(format!(
        "GrpcServiceValidationError.EnvoyGrpc: embedded message failed validation | caused by {}",
        invalid(
          "EnvoyGrpc",
          "ClusterName",
          "value length must be at least 1 characters"
        )
      ));
    }
    // The target's own `retry_policy` is of xDS streams only.
    let retry = s
      .retry_policy
      .as_ref()
      .map(crate::router::CalloutRetryPolicy::new)
      .transpose()
      .map_err(|e| {
        if e.contains("ValidationError.") {
          format!(
            "GrpcServiceValidationError.RetryPolicy: embedded message failed validation | caused \
             by {e}"
          )
        } else {
          e
        }
      })?;
    Ok(Self {
      retry,
      cluster: target.cluster_name.clone(),
      authority: if target.authority.is_empty() {
        target.cluster_name.clone()
      } else {
        target.authority.clone()
      },
      timeout_ms: s.timeout.as_ref().map_or(default_timeout_ms, millis),
      initial_metadata: HeaderMutations::overwriting(&s.initial_metadata)?,
      skip_envoy_headers: target.skip_envoy_headers,
      max_receive_message_length: target.max_receive_message_length.map_or(0, |v| v.value),
    })
  }

  /// Waits `ms` for the response instead, 0 for no limit.
  pub(crate) fn set_timeout(&mut self, ms: u64) {
    self.timeout_ms = ms;
  }

  /// The request of a call of `path`, `/<service>/<method>`, with `message`: `prepareHeaders`, the
  /// `initial_metadata` evaluated against the stream's request headers, and `message` framed.
  #[cfg(test)]
  pub(crate) fn request(
    &self,
    cb: &dyn FilterCallbacks,
    path: &str,
    message: &[u8],
  ) -> HttpCallout {
    let mut callout = self.stream_request(cb, path);
    callout.body = frame(message);
    callout
  }

  /// The request head of a stream of `path`, whose messages follow as [`frame`]s.
  #[cfg(test)]
  pub(crate) fn stream_request(&self, cb: &dyn FilterCallbacks, path: &str) -> HttpCallout {
    self.traced_request(cb, path, None)
  }

  /// `current_span_` of a call or a stream of `path`, `/<service>/<method>`: a span under the
  /// stream's, if it has one, that names the method and the service it goes to.
  fn span(&self, cb: &dyn FilterCallbacks, path: &str) -> Option<Span> {
    let method = path.trim_start_matches('/').replacen('/', ".", 1);
    let span = cb.active_span()?.spawn_child(
      SpanKind {
        egress: true,
        spawn_upstream_span: false,
      },
      &format!("async {method} egress"),
      0,
    )?;
    span.tag("upstream_cluster", &self.cluster);
    span.tag("upstream_address", &self.authority);
    span.tag("component", "proxy");
    Some(span)
  }

  /// `AsyncClientImpl::sendRaw`: starts a call of `path` with `message` on an HTTP stream of
  /// its own, under a span of the stream's span. A call that cannot start closes as unavailable.
  pub(crate) fn send(
    &self,
    cb: &mut dyn FilterCallbacks,
    path: &str,
    message: &[u8],
  ) -> Result<Call, HttpCalloutError> {
    let span = self.span(cb, path);
    self.send_with(cb, path, message, span)
  }

  /// [`Self::send`] under `Tracing::NullSpan`: the call has no span.
  pub(crate) fn send_untraced(
    &self,
    cb: &mut dyn FilterCallbacks,
    path: &str,
    message: &[u8],
  ) -> Result<Call, HttpCalloutError> {
    self.send_with(cb, path, message, None)
  }

  fn send_with(
    &self,
    cb: &mut dyn FilterCallbacks,
    path: &str,
    message: &[u8],
    span: Option<Span>,
  ) -> Result<Call, HttpCalloutError> {
    let mut callout = self.traced_request(cb, path, span.as_ref());
    callout.body = frame(message);
    let mut call = Call {
      stream_id: 0,
      reader: self.reader(),
      message: None,
      span,
      closed: false,
    };
    match cb.start_http_stream(callout, true) {
      Ok(id) => {
        call.stream_id = id;
        Ok(call)
      },
      Err(e) => {
        let _ = call.finish(UNAVAILABLE);
        Err(e)
      },
    }
  }

  /// `AsyncClientImpl::startRaw`: the request head of a stream of `path` and the stream's span,
  /// sampled as `sampled` says if it does.
  pub(crate) fn start(
    &self,
    cb: &dyn FilterCallbacks,
    path: &str,
    sampled: Option<bool>,
  ) -> (HttpCallout, StreamSpan) {
    let span = self.span(cb, path);
    if let Some((span, sampled)) = span.as_ref().zip(sampled) {
      span.set_sampled(sampled);
    }
    let callout = self.traced_request(cb, path, span.as_ref());
    (callout, StreamSpan(span))
  }

  /// The request head of a call or a stream of `path`, with the context of its `span`.
  fn traced_request(
    &self,
    cb: &dyn FilterCallbacks,
    path: &str,
    span: Option<&Span>,
  ) -> HttpCallout {
    let mut headers = HeaderMap::new();
    headers.add(b":method", b"POST");
    headers.add(b":path", path.as_bytes());
    headers.add(b":authority", self.authority.as_bytes());
    headers.add(b"te", b"trailers");
    if self.timeout_ms > 0 {
      headers.add(
        b"grpc-timeout",
        grpc_timeout_value(self.timeout_ms).as_bytes(),
      );
    }
    headers.add(b"content-type", b"application/grpc");
    if let Some(info) = cb.stream_info() {
      let request = cb
        .headers(HeaderKind::RequestHeaders)
        .cloned()
        .unwrap_or_default();
      self
        .initial_metadata
        .apply_to_local_reply(&mut headers, &request, &info);
    }
    if let Some(span) = span {
      span.inject_context(&mut headers, None);
    }
    base64_escape_bin_headers(&mut headers);
    HttpCallout {
      cluster: self.cluster.clone(),
      headers: headers.pairs(),
      body: Vec::new(),
      timeout_ms: self.timeout_ms,
      skip_xff: self.skip_envoy_headers,
      skip_internal: self.skip_envoy_headers,
      span: None,
      retry: self.retry.clone(),
    }
  }

  /// How long a call waits for its answer; 0 waits without end.
  pub(crate) fn timeout_ms(&self) -> u64 {
    self.timeout_ms
  }

  /// A call of this client on the HTTP stream `stream_id`, without a span.
  #[cfg(test)]
  pub(crate) fn call(&self, stream_id: u64) -> Call {
    Call {
      stream_id,
      reader: self.reader(),
      message: None,
      span: None,
      closed: false,
    }
  }

  /// A reader of the response of a stream of this client.
  pub(crate) fn reader(&self) -> Reader {
    Reader {
      max_receive_message_length: self.max_receive_message_length,
      pending: Vec::new(),
    }
  }
}

/// `message` with the gRPC frame header, uncompressed.
pub(crate) fn frame(message: &[u8]) -> Vec<u8> {
  let mut body = Vec::with_capacity(5 + message.len());
  body.push(0);
  body.extend_from_slice(&(message.len() as u32).to_be_bytes());
  body.extend_from_slice(message);
  body
}

/// `Grpc::Common::getGrpcStatus`, for a stream that closes: none or empty is `Unknown`, and a
/// status that does not parse or is past the known ones is `InvalidCode`.
fn grpc_status(trailers: &HeaderMap) -> u32 {
  match trailers.get(b"grpc-status").filter(|v| !v.is_empty()) {
    None => UNKNOWN,
    Some(v) => std::str::from_utf8(v)
      .ok()
      .and_then(|v| v.parse::<u64>().ok())
      .filter(|s| *s <= MAXIMUM_KNOWN)
      .map_or(INVALID_CODE, |s| s as u32),
  }
}

/// How a stream closed: its gRPC status and message, and whether its HTTP stream is to be reset,
/// as `streamError` does while the response is not over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Closed {
  pub(crate) status: u32,
  pub(crate) message: String,
  pub(crate) reset: bool,
}

impl Closed {
  fn error(status: u32, over: bool) -> Self {
    Self {
      status,
      message: String::new(),
      reset: !over,
    }
  }
}

/// Reads a stream's response as `Grpc::AsyncStreamImpl` does: its messages as they come, then how
/// it closed.
#[derive(Debug)]
pub(crate) struct Reader {
  max_receive_message_length: u32,
  /// Response bytes that do not make a whole frame yet.
  pending: Vec<u8>,
}

impl Reader {
  /// `AsyncStreamImpl::onHeaders`: a status other than 200 fails the stream, unless the response
  /// is trailers-only with a `grpc-status`, which closes it as trailers do.
  pub(crate) fn on_headers(&mut self, headers: &HeaderMap, end_stream: bool) -> Option<Closed> {
    let status = headers
      .get(b":status")
      .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u32>().ok())
      .unwrap_or(0);
    if status != 200 && !(end_stream && headers.contains(b"grpc-status")) {
      return Some(Closed::error(http_to_grpc_status(status), end_stream));
    }
    end_stream.then(|| Self::on_trailers(headers))
  }

  /// `AsyncStreamImpl::onData`: the messages of the frames `Grpc::Decoder` decodes from `data`,
  /// and how the stream closed if it did. A frame that does not decode fails the stream before
  /// any message of `data`; a compressed message fails it after the messages before it.
  pub(crate) fn on_data(
    &mut self,
    data: &[u8],
    end_stream: bool,
  ) -> (Vec<Vec<u8>>, Option<Closed>) {
    self.pending.extend_from_slice(data);
    let mut frames = Vec::new();
    let mut at = 0;
    while let Some(&flags) = self.pending.get(at) {
      if flags & !1 != 0 {
        return (Vec::new(), Some(Closed::error(INTERNAL, end_stream)));
      }
      let Some(len) = self.pending.get(at + 1 .. at + 5) else {
        break;
      };
      let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]);
      if self.max_receive_message_length != 0 && len > self.max_receive_message_length {
        return (
          Vec::new(),
          Some(Closed::error(RESOURCE_EXHAUSTED, end_stream)),
        );
      }
      let end = at + 5 + len as usize;
      let Some(message) = self.pending.get(at + 5 .. end) else {
        break;
      };
      frames.push((flags, message.to_vec()));
      at = end;
    }
    self.pending.drain(.. at);
    let mut messages = Vec::new();
    for (flags, message) in frames {
      if !message.is_empty() && flags != 0 {
        return (messages, Some(Closed::error(INTERNAL, end_stream)));
      }
      messages.push(message);
    }
    (messages, end_stream.then(|| Closed::error(UNKNOWN, true)))
  }

  /// `AsyncStreamImpl::onTrailers`.
  pub(crate) fn on_trailers(trailers: &HeaderMap) -> Closed {
    Closed {
      status: grpc_status(trailers),
      message: String::from_utf8_lossy(trailers.get(b"grpc-message").unwrap_or_default())
        .into_owned(),
      reset: false,
    }
  }
}

/// `base64EscapeBinHeaders`: each `-bin` header's first value, base64-encoded, moves to the end.
fn base64_escape_bin_headers(headers: &mut HeaderMap) {
  use base64::Engine;
  let mut bin: Vec<(Vec<u8>, String)> = Vec::new();
  for (k, v) in headers.iter() {
    if k.ends_with(b"-bin") && !bin.iter().any(|(b, _)| b == k) {
      bin.push((
        k.to_vec(),
        base64::engine::general_purpose::STANDARD.encode(v),
      ));
    }
  }
  for (k, v) in bin {
    headers.remove(&k);
    headers.add(&k, v.as_bytes());
  }
}

/// How a call ended: its last message, or the gRPC status it failed with.
pub(crate) type Outcome = Result<Vec<u8>, u32>;

/// `std::to_string` of a gRPC status, of which `InvalidCode` is -1.
fn status_text(status: u32) -> String {
  if status == INVALID_CODE {
    "-1".to_string()
  } else {
    status.to_string()
  }
}

/// `current_span_` of a stream of the gRPC async client, which is finished once: as the service
/// closes the stream, or as the stream is closed here. A stream that is only reset reports none.
#[derive(Debug)]
pub(crate) struct StreamSpan(Option<Span>);

impl StreamSpan {
  /// `notifyRemoteClose`.
  pub(crate) fn remote_close(&mut self, status: u32) {
    if let Some(span) = self.0.take() {
      span.tag("grpc.status_code", status_text(status));
      if status != 0 {
        span.tag("error", "true");
      }
      span.finish();
    }
  }

  /// `closeStream`.
  pub(crate) fn close(&mut self) {
    if let Some(span) = self.0.take() {
      span.tag("status", "canceled");
      span.finish();
    }
  }
}

impl Drop for StreamSpan {
  fn drop(&mut self) {
    if let Some(span) = self.0.take() {
      span.abandon();
    }
  }
}

/// A call in flight, reading its response as `Grpc::AsyncRequestImpl` does.
#[derive(Debug)]
pub(crate) struct Call {
  pub(crate) stream_id: u64,
  reader: Reader,
  message: Option<Vec<u8>>,
  /// `current_span_`, which is finished as the call is let go of.
  span: Option<Span>,
  closed: bool,
}

impl Drop for Call {
  /// `AsyncRequestImpl::cancel`, for a call that did not end.
  fn drop(&mut self) {
    if let Some(span) = self.span.as_ref().filter(|_| !self.closed) {
      span.tag("status", "canceled");
    }
  }
}

impl Call {
  /// `AsyncStreamImpl::onHeaders`.
  pub(crate) fn on_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    headers: &HeaderMap,
    end_stream: bool,
  ) -> Option<Outcome> {
    let closed = self.reader.on_headers(headers, end_stream)?;
    Some(self.outcome(cb, closed))
  }

  /// `AsyncStreamImpl::onData`.
  pub(crate) fn on_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    data: &[u8],
    end_stream: bool,
  ) -> Option<Outcome> {
    let (messages, closed) = self.reader.on_data(data, end_stream);
    if let Some(m) = messages.into_iter().last() {
      self.message = Some(m);
    }
    Some(self.outcome(cb, closed?))
  }

  /// `AsyncStreamImpl::onTrailers`, then `AsyncRequestImpl::onRemoteClose`.
  pub(crate) fn close(&mut self, trailers: &HeaderMap) -> Outcome {
    let closed = Reader::on_trailers(trailers);
    self.finish(closed.status)
  }

  /// `AsyncStreamImpl::onReset`: the call's HTTP stream was reset once its response had started.
  pub(crate) fn reset(&mut self) -> Outcome {
    self.finish(INTERNAL)
  }

  /// `AsyncRequestImpl::onRemoteClose`.
  fn finish(&mut self, status: u32) -> Outcome {
    let outcome = match (status, self.message.take()) {
      (0, Some(message)) => Ok(message),
      (0, None) => Err(INTERNAL),
      (s, _) => Err(s),
    };
    self.closed = true;
    if let Some(span) = &self.span {
      span.tag("grpc.status_code", status_text(status));
      if outcome.is_err() {
        span.tag("error", "true");
      }
    }
    outcome
  }

  /// Tags the call's span, as the client of a service does with what its answer says.
  pub(crate) fn tag(&self, name: &str, value: &str) {
    if let Some(span) = &self.span {
      span.tag(name, value);
    }
  }

  /// `streamError` resets the stream unless it is over.
  fn outcome(&mut self, cb: &mut dyn FilterCallbacks, closed: Closed) -> Outcome {
    if closed.reset {
      cb.reset_http_stream(self.stream_id);
    }
    self.finish(closed.status)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filters::testing::FakeCallbacks;
  use envoy_types::pb::envoy::config::core::v3::grpc_service::EnvoyGrpc;
  use envoy_types::pb::envoy::config::core::v3::{HeaderValue, RetryPolicy};
  use envoy_types::pb::google::protobuf::{Duration, UInt32Value};

  fn service(f: impl FnOnce(&mut GrpcService, &mut EnvoyGrpc)) -> GrpcService {
    crate::with(|s: &mut GrpcService| {
      let mut target = crate::with(|t: &mut EnvoyGrpc| t.cluster_name = "authz".to_string());
      f(s, &mut target);
      s.target_specifier = Some(TargetSpecifier::EnvoyGrpc(target));
    })
  }

  fn header(k: &str, v: &str) -> HeaderValue {
    crate::with(|h: &mut HeaderValue| {
      h.key = k.to_string();
      h.value = v.to_string();
    })
  }

  fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn frame(flags: u8, message: &[u8]) -> Vec<u8> {
    let mut f = vec![flags];
    f.extend_from_slice(&(message.len() as u32).to_be_bytes());
    f.extend_from_slice(message);
    f
  }

  fn strs(c: &HttpCallout) -> Vec<(String, String)> {
    c.headers
      .iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect()
  }

  fn traced(f: impl FnOnce(&mut FakeCallbacks)) -> Vec<String> {
    crate::filters::testing::traced(&mut FakeCallbacks::with_request(&[(":path", "/")]), f)
  }

  const SPAN: [&str; 4] = [
    "child 2 of 1 \"async pkg.Service.Method egress\" egress",
    "tag 2 upstream_cluster=authz",
    "tag 2 upstream_address=auth.example",
    "tag 2 component=proxy",
  ];

  fn spanned(rest: &[&str]) -> Vec<String> {
    SPAN.iter().chain(rest).map(|s| s.to_string()).collect()
  }

  fn authority(_: &mut GrpcService, target: &mut EnvoyGrpc) {
    target.authority = "auth.example".to_string();
  }

  #[test]
  fn a_call_has_a_span_under_the_stream_s_with_its_status() {
    let client = GrpcClient::new(&service(authority), 200).unwrap();
    let calls = traced(|cb| {
      let mut call = client.send(cb, "/pkg.Service/Method", b"abc").unwrap();
      assert_eq!(cb.streams, [(1, true)]);
      let sent = strs(&cb.callouts[0]);
      let at = |k: &str| sent.iter().position(|(name, _)| name == k).unwrap();
      assert_eq!(sent[at("x-b3")].1, "ctx");
      assert!(at("content-type") < at("x-b3"), "{sent:?}");
      assert_eq!(cb.callouts[0].body, frame(0, b"abc"));
      call.on_headers(cb, &map(&[(":status", "200")]), false);
      call.on_data(cb, &frame(0, b"ok"), false);
      let outcome = call.close(&map(&[("grpc-status", "0")]));
      assert_eq!(outcome, Ok(b"ok".to_vec()));
      call.tag("answer", "ok");
    });
    assert_eq!(
      calls,
      spanned(&[
        "inject 2 /pkg.Service/Method upstream=None",
        "tag 2 grpc.status_code=0",
        "tag 2 answer=ok",
        "finish 2",
      ])
    );
  }

  #[test]
  fn a_call_that_fails_or_is_let_go_of_says_so_in_its_span() {
    let client = GrpcClient::new(&service(authority), 200).unwrap();
    // The service closes the call with a status.
    let calls = traced(|cb| {
      let mut call = client.send(cb, "/pkg.Service/Method", b"abc").unwrap();
      let trailers_only = map(&[(":status", "200"), ("grpc-status", "7")]);
      assert_eq!(call.on_headers(cb, &trailers_only, true), Some(Err(7)));
    });
    assert_eq!(
      calls[5 ..],
      ["tag 2 grpc.status_code=7", "tag 2 error=true", "finish 2"]
    );
    // It closes it without a message.
    let calls = traced(|cb| {
      let mut call = client.send(cb, "/pkg.Service/Method", b"abc").unwrap();
      call.on_headers(cb, &map(&[(":status", "200")]), false);
      assert_eq!(call.close(&map(&[("grpc-status", "0")])), Err(INTERNAL));
    });
    assert_eq!(
      calls[5 ..],
      ["tag 2 grpc.status_code=0", "tag 2 error=true", "finish 2"]
    );
    // The HTTP stream is reset.
    let calls = traced(|cb| {
      let mut call = client.send(cb, "/pkg.Service/Method", b"abc").unwrap();
      call.on_headers(cb, &map(&[(":status", "200")]), false);
      assert_eq!(call.reset(), Err(INTERNAL));
    });
    assert_eq!(
      calls[5 ..],
      ["tag 2 grpc.status_code=13", "tag 2 error=true", "finish 2"]
    );
    // The filter lets go of the call, as `cancel` does.
    let calls = traced(|cb| {
      client.send(cb, "/pkg.Service/Method", b"abc").unwrap();
    });
    assert_eq!(calls[5 ..], ["tag 2 status=canceled", "finish 2"]);
    // The stream cannot start.
    let calls = traced(|cb| {
      cb.callout_error = Some(HttpCalloutError::CannotCreateRequest);
      let started = client.send(cb, "/pkg.Service/Method", b"abc");
      assert_eq!(started.err(), Some(HttpCalloutError::CannotCreateRequest));
    });
    assert_eq!(
      calls[5 ..],
      ["tag 2 grpc.status_code=14", "tag 2 error=true", "finish 2"]
    );
  }

  #[test]
  fn a_call_of_a_stream_without_a_span_has_none() {
    use crate::downstream::tests::{FakeConnection, FakeTracer};
    let client = GrpcClient::new(&service(authority), 200).unwrap();
    let mut d = FakeConnection {
      tracer: Some(FakeTracer::default()),
      ..FakeConnection::default()
    };
    crate::downstream::scoped(&mut d, || {
      let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
      let mut call = client.send(&mut cb, "/pkg.Service/Method", b"abc").unwrap();
      assert_eq!(
        strs(&cb.callouts[0]),
        strs(&client.request(&cb, "/pkg.Service/Method", b"abc"))
      );
      call.reset().unwrap_err();
      let (_, mut span) = client.start(&cb, "/pkg.Service/Method", Some(false));
      span.remote_close(0);
    });
    assert_eq!(d.tracer.unwrap().calls, Vec::<String>::new());
  }

  #[test]
  fn a_stream_has_a_span_that_ends_as_the_stream_closes() {
    let client = GrpcClient::new(&service(authority), 200).unwrap();
    // The service closes the stream.
    let calls = traced(|cb| {
      let (callout, mut span) = client.start(cb, "/pkg.Service/Method", None);
      assert!(strs(&callout).contains(&("x-b3".to_string(), "ctx".to_string())));
      assert!(callout.body.is_empty());
      span.remote_close(0);
      span.close();
    });
    assert_eq!(
      calls,
      spanned(&[
        "inject 2 /pkg.Service/Method upstream=None",
        "tag 2 grpc.status_code=0",
        "finish 2",
      ])
    );
    let calls = traced(|cb| {
      let (_, mut span) = client.start(cb, "/pkg.Service/Method", None);
      span.remote_close(INVALID_CODE);
    });
    assert_eq!(
      calls[5 ..],
      ["tag 2 grpc.status_code=-1", "tag 2 error=true", "finish 2"]
    );
    // The stream is closed here, and its span is not sampled.
    let calls = traced(|cb| {
      let (_, mut span) = client.start(cb, "/pkg.Service/Method", Some(false));
      span.close();
      span.remote_close(0);
    });
    assert_eq!(
      calls[4 ..],
      [
        "sampled 2 false",
        "inject 2 /pkg.Service/Method upstream=None",
        "tag 2 status=canceled",
        "finish 2",
      ]
    );
    // The stream is let go of unclosed: Envoy does not report its span.
    let calls = traced(|cb| {
      client.start(cb, "/pkg.Service/Method", None);
    });
    assert_eq!(calls[5 ..], ["sampled 2 false", "finish 2"]);
  }

  #[test]
  fn requests_are_framed_with_the_grpc_headers() {
    let client = GrpcClient::new(&service(|_, _| {}), 200).unwrap();
    let cb = FakeCallbacks::with_request(&[(":path", "/")]);
    let c = client.request(&cb, "/pkg.Service/Method", b"abc");
    assert_eq!(c.cluster, "authz");
    assert_eq!(c.timeout_ms, 200);
    assert!(!c.skip_xff && !c.skip_internal);
    assert_eq!(c.body, frame(0, b"abc"));
    let expected: Vec<(String, String)> = [
      (":method", "POST"),
      (":path", "/pkg.Service/Method"),
      (":authority", "authz"),
      ("te", "trailers"),
      ("grpc-timeout", "200m"),
      ("content-type", "application/grpc"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(strs(&c), expected);
  }

  #[test]
  fn the_service_s_settings_shape_the_request() {
    let s = service(|s, t| {
      t.authority = "authz.example.com".to_string();
      t.skip_envoy_headers = true;
      s.timeout = Some(crate::with(|d: &mut Duration| d.seconds = 0));
      s.initial_metadata = vec![
        header("x-from", "%REQ(x-in)%"),
        header("x-token-bin", "ab"),
        header("te", "deflate"),
      ];
    });
    let client = GrpcClient::new(&s, 200).unwrap();
    let cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-in", "v")]);
    let c = client.request(&cb, "/p.S/M", b"");
    assert_eq!(c.timeout_ms, 0);
    assert!(c.skip_xff && c.skip_internal);
    assert_eq!(c.body, frame(0, b""));
    let h = strs(&c);
    assert!(h.contains(&(":authority".into(), "authz.example.com".into())));
    assert!(!h.iter().any(|(k, _)| k == "grpc-timeout"));
    assert!(h.contains(&("x-from".into(), "v".into())));
    assert!(h.contains(&("te".into(), "deflate".into())));
    assert_eq!(h.last().unwrap(), &("x-token-bin".into(), "YWI=".into()));
  }

  #[test]
  fn only_the_first_value_of_a_bin_header_is_kept() {
    let mut h = map(&[("a-bin", "x"), ("b", "1"), ("a-bin", "y")]);
    base64_escape_bin_headers(&mut h);
    assert_eq!(h, map(&[("b", "1"), ("a-bin", "eA==")]));
  }

  #[test]
  fn long_timeouts_change_unit() {
    let s =
      service(|s, _| s.timeout = Some(crate::with(|d: &mut Duration| d.seconds = 100_000_000)));
    let c = GrpcClient::new(&s, 200).unwrap();
    let cb = FakeCallbacks::default();
    let r = c.request(&cb, "/p.S/M", b"");
    assert!(strs(&r).contains(&("grpc-timeout".into(), "1666666M".into())));
  }

  #[test]
  fn invalid_services_are_rejected() {
    let none = crate::with(|_: &mut GrpcService| {});
    assert_eq!(
      GrpcClient::new(&none, 200).unwrap_err(),
      "GrpcServiceValidationError.TargetSpecifier: value is required"
    );
    let google = crate::with(|s: &mut GrpcService| {
      s.target_specifier = Some(TargetSpecifier::GoogleGrpc(Default::default()));
    });
    assert_eq!(
      GrpcClient::new(&google, 200).unwrap_err(),
      "google_grpc is not supported"
    );
    let empty = service(|_, t| t.cluster_name.clear());
    assert!(GrpcClient::new(&empty, 200).unwrap_err().ends_with(
      "EnvoyGrpcValidationError.ClusterName: value length must be at least 1 characters"
    ));
    // The target's retry policy is of xDS streams; the service's is every stream's.
    let target = service(|_, t| t.retry_policy = Some(RetryPolicy::default()));
    assert!(GrpcClient::new(&target, 200).unwrap().retry.is_none());
    let retried = service(|s, _| s.retry_policy = Some(RetryPolicy::default()));
    assert!(GrpcClient::new(&retried, 200).unwrap().retry.is_some());
    let bad = service(|s, _| {
      s.retry_policy = Some(crate::with(|r: &mut RetryPolicy| {
        r.retry_back_off = Some(Default::default());
      }))
    });
    assert_eq!(
      GrpcClient::new(&bad, 200).unwrap_err(),
      "GrpcServiceValidationError.RetryPolicy: embedded message failed validation | caused by \
       RetryPolicyValidationError.RetryBackOff: embedded message failed validation | caused by \
       BackoffStrategyValidationError.BaseInterval: value is required"
    );
    let host = service(|s, _| s.initial_metadata = vec![header("host", "x")]);
    assert!(GrpcClient::new(&host, 200).is_err());
  }

  fn call(max: u32) -> (Call, FakeCallbacks) {
    let s = service(|_, t| {
      t.max_receive_message_length =
        (max > 0).then(|| crate::with(|v: &mut UInt32Value| v.value = max));
    });
    (
      GrpcClient::new(&s, 200).unwrap().call(7),
      FakeCallbacks::default(),
    )
  }

  #[test]
  fn the_last_message_is_the_answer_once_the_status_is_ok() {
    let (mut c, mut cb) = call(0);
    assert_eq!(
      c.on_headers(&mut cb, &map(&[(":status", "200")]), false),
      None
    );
    let mut data = frame(0, b"first");
    data.extend(frame(0, b"second"));
    assert_eq!(c.on_data(&mut cb, &data[.. 3], false), None);
    assert_eq!(c.on_data(&mut cb, &data[3 ..], false), None);
    assert_eq!(
      c.close(&map(&[("grpc-status", "0")])),
      Ok(b"second".to_vec())
    );
    assert!(cb.reset_streams.is_empty());
  }

  #[test]
  fn an_empty_or_compressed_empty_message_counts() {
    let (mut c, mut cb) = call(0);
    assert_eq!(c.on_data(&mut cb, &frame(1, b""), false), None);
    assert_eq!(c.close(&map(&[("grpc-status", "0")])), Ok(Vec::new()));
  }

  #[test]
  fn a_status_without_a_message_or_a_failed_status_fails() {
    let (mut c, _) = call(0);
    assert_eq!(c.close(&map(&[("grpc-status", "0")])), Err(INTERNAL));
    let (mut c, mut cb) = call(0);
    c.on_data(&mut cb, &frame(0, b"m"), false);
    assert_eq!(
      c.close(&map(&[("grpc-status", "7"), ("grpc-message", "no")])),
      Err(7)
    );
    for (status, code) in [
      (None, UNKNOWN),
      (Some(""), UNKNOWN),
      (Some("17"), INVALID_CODE),
      (Some("x"), INVALID_CODE),
      (Some("16"), 16),
    ] {
      let (mut c, mut cb) = call(0);
      c.on_data(&mut cb, &frame(0, b"m"), false);
      let mut t = HeaderMap::new();
      if let Some(s) = status {
        t.add(b"grpc-status", s.as_bytes());
      }
      assert_eq!(c.close(&t), Err(code), "{status:?}");
    }
  }

  #[test]
  fn trailers_only_responses_end_the_call() {
    let (mut c, mut cb) = call(0);
    let h = map(&[(":status", "200"), ("grpc-status", "14")]);
    assert_eq!(c.on_headers(&mut cb, &h, true), Some(Err(14)));
    let (mut c, mut cb) = call(0);
    let h = map(&[(":status", "503"), ("grpc-status", "0")]);
    assert_eq!(c.on_headers(&mut cb, &h, true), Some(Err(INTERNAL)));
    let (mut c, mut cb) = call(0);
    assert_eq!(
      c.on_headers(&mut cb, &map(&[(":status", "200")]), true),
      Some(Err(UNKNOWN))
    );
    assert!(cb.reset_streams.is_empty());
  }

  #[test]
  fn other_http_statuses_fail_and_reset() {
    for (status, end, code) in [
      ("503", false, 14),
      ("401", false, 16),
      ("404", true, 12),
      ("", false, UNKNOWN),
    ] {
      let (mut c, mut cb) = call(0);
      let h = map(&[(":status", status)]);
      assert_eq!(c.on_headers(&mut cb, &h, end), Some(Err(code)), "{status}");
      assert_eq!(cb.reset_streams, if end { vec![] } else { vec![7] });
    }
  }

  #[test]
  fn bad_frames_fail_and_reset() {
    let (mut c, mut cb) = call(0);
    assert_eq!(c.on_data(&mut cb, &[2], false), Some(Err(INTERNAL)));
    assert_eq!(cb.reset_streams, vec![7]);
    let (mut c, mut cb) = call(0);
    assert_eq!(
      c.on_data(&mut cb, &frame(1, b"z"), false),
      Some(Err(INTERNAL))
    );
    let (mut c, mut cb) = call(4);
    assert_eq!(c.on_data(&mut cb, &frame(0, b"four"), false), None);
    assert_eq!(
      c.on_data(&mut cb, &frame(0, b"fives")[.. 5], false),
      Some(Err(RESOURCE_EXHAUSTED))
    );
    assert_eq!(cb.reset_streams, vec![7]);
    // A bad frame drops the good frames before it in the same data.
    let (mut c, mut cb) = call(0);
    let mut data = frame(0, b"good");
    data.push(4);
    assert_eq!(c.on_data(&mut cb, &data, true), Some(Err(INTERNAL)));
    assert!(cb.reset_streams.is_empty());
    assert_eq!(c.message, None);
  }

  #[test]
  fn a_body_that_ends_the_response_fails() {
    let (mut c, mut cb) = call(0);
    assert_eq!(
      c.on_data(&mut cb, &frame(0, b"m"), true),
      Some(Err(UNKNOWN))
    );
    assert!(cb.reset_streams.is_empty());
  }
}
