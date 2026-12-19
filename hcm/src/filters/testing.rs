//! A stream's callbacks for the tests of the filters ported from Envoy.

use crate::filter::{
  BodyKind,
  Direction,
  FilterCallbacks,
  FilterScheduler,
  HeaderKind,
  HeaderMap,
  HttpCallout,
  HttpCalloutError,
  LocalReply,
  ResponseFlag,
  ResponseFrame,
  Resume,
  RouteConfig,
  StreamInfo,
};
use crate::filter_state::FilterState;
use crate::request_headers::Certificates;
use envoy_types::pb::envoy::config::core::v3::Metadata;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Timers that only record what is scheduled, as (delay, event ID), and canceled, by handle; the
/// handle of a timer is its position in `scheduled`, from 1.
#[derive(Default)]
pub struct FakeTimers {
  pub scheduled: Mutex<Vec<(Duration, u64)>>,
  pub canceled: Mutex<Vec<u64>>,
}

impl crate::timers::Timers for FakeTimers {
  fn schedule(&self, after: Duration, _: Arc<dyn crate::timers::Wake>, event_id: u64) -> u64 {
    let mut s = self.scheduled.lock().unwrap();
    s.push((after, event_id));
    s.len() as u64
  }

  fn cancel(&self, handle: u64) {
    self.canceled.lock().unwrap().push(handle);
  }
}

/// Gives the stream of `cb` a span of the tracer of the connection being driven.
pub fn start_span(cb: &mut FakeCallbacks) {
  start_span_of(&mut cb.span);
}

/// Starts a span of the tracer of the connection being driven, for a stream to have as its own.
pub fn start_span_of(span: &mut Option<crate::tracing::Span>) {
  *span = crate::tracing::Span::start(
    &mut HeaderMap::new(),
    crate::tracing::SpanKind::default(),
    crate::tracing::Reason::Sampling,
    false,
    0,
  );
}

/// What `tracer` was asked to do for the spans under the stream's, the span 1, without the times.
pub fn span_calls(tracer: &crate::downstream::tests::FakeTracer) -> Vec<String> {
  tracer
    .calls
    .iter()
    .map(|c| c.split(" at=").next().unwrap().to_string())
    .filter(|c| !c.starts_with("start 1 ") && c != "finish 1")
    .collect()
}

/// Runs `f` with `cb` as a stream that has the span 1 of a tracer whose spans put a header `x-b3`
/// into requests. Gives [`span_calls`] of it, once the stream's span is finished too.
pub fn traced(cb: &mut FakeCallbacks, f: impl FnOnce(&mut FakeCallbacks)) -> Vec<String> {
  use crate::downstream::tests::{FakeConnection, FakeTracer};
  let mut d = FakeConnection {
    tracer: Some(FakeTracer {
      inject_changes: vec![(b"x-b3".to_vec(), Some(b"ctx".to_vec()))],
      ..FakeTracer::default()
    }),
    ..FakeConnection::default()
  };
  crate::downstream::scoped(&mut d, || {
    start_span(cb);
    f(cb);
    cb.span = None;
  });
  let tracer = d.tracer.unwrap();
  assert_eq!(tracer.open, Vec::<u64>::new(), "no span is left with Envoy");
  span_calls(&tracer)
}

#[derive(Default)]
pub struct FakeCallbacks {
  /// Where the events of the schedulers the filter gets go, if anywhere.
  pub events: Option<Arc<crate::scheduler::FilterEvents>>,
  pub request_headers: Option<HeaderMap>,
  pub request_trailers: Option<HeaderMap>,
  pub response_headers: Option<HeaderMap>,
  pub response_trailers: Option<HeaderMap>,
  /// The body chunk the running body hook got.
  pub received: Option<Vec<u8>>,
  pub route: Option<RouteConfig>,
  /// Every level's route configuration, least specific first.
  pub routes: Vec<RouteConfig>,
  pub buffer_limit: Option<u64>,
  /// The watermarks the filter raised, or lowered, in order.
  pub watermarks: Vec<(Direction, bool)>,
  pub replies: Vec<LocalReply>,
  pub sent: Vec<ResponseFrame>,
  pub continued: usize,
  /// The cluster of the route, if it forwards.
  pub cluster: Option<String>,
  /// The request has no route.
  pub no_route: bool,
  /// The response code details the stream's info shows.
  pub response_code_details: Option<String>,
  /// The status the stream's info has of its response.
  pub response_code: Option<u32>,
  /// The streams the filter recreated, by the response headers it gave for each.
  pub recreated: Vec<Option<HeaderMap>>,
  /// The mutations of the replies in `replies` that have some, by the index of the reply.
  pub reply_mutations: Vec<(usize, std::sync::Arc<crate::filter::HeaderMutations>)>,
  /// The monotonic clock of the stream's info, in nanoseconds.
  pub now_ns: u64,
  /// The wall clock of the stream's info, in milliseconds since the epoch.
  pub now_ms: u64,
  pub start_ms: u64,
  pub bytes_received: u64,
  pub http2: bool,
  pub flags: Vec<ResponseFlag>,
  /// The flags the stream's info shows.
  pub response_flags: crate::response_flags::ResponseFlags,
  /// The host the request went to, as the stream's info shows it.
  pub upstream_host: Option<crate::format::UpstreamHost>,
  /// The override host the filter set, and whether strictly.
  pub override_host: Option<(String, bool)>,
  pub health_check: bool,
  pub remote: Option<SocketAddr>,
  pub direct_remote: Option<SocketAddr>,
  pub connection_remote: Option<SocketAddr>,
  pub local: Option<SocketAddr>,
  pub requested_server_name: String,
  pub certificates: Option<Certificates>,
  pub dynamic_metadata: Metadata,
  pub filter_state: FilterState,
  pub route_metadata: Option<Metadata>,
  pub ignore_path_parameters: bool,
  /// The request body buffered so far, and whether the running body hook got it.
  pub buffered: Option<Vec<u8>>,
  pub received_buffered: bool,
  pub buffered_response: Option<Vec<u8>>,
  /// Whether `append_body` may start a buffered body.
  pub can_buffer: bool,
  pub callouts: Vec<HttpCallout>,
  /// The stream's span.
  pub span: Option<crate::tracing::Span>,
  /// What `http_callout` returns instead of the next ID.
  pub callout_error: Option<HttpCalloutError>,
  /// The responses charged to clusters, as (cluster, status).
  pub charged: Vec<(String, u32)>,
  /// The gRPC stats charged to clusters, and whether each is of gRPC-Web.
  pub grpc_charged: Vec<(crate::filter::GrpcStatNames, bool, crate::filter::GrpcStat)>,
  /// The counters charged to clusters, as (cluster, name).
  pub counters_charged: Vec<(String, String)>,
  /// The timings the stream's info shows.
  pub timing: crate::format::Timing,
  pub cleared_route_cache: usize,
  /// The IDs of the callouts that started HTTP streams, and whether their requests ended.
  pub streams: Vec<(u64, bool)>,
  pub reset_streams: Vec<u64>,
  /// The HTTP streams handed to the connection, with how long it keeps them and the counter
  /// their close adds to.
  pub detached_streams: Vec<(u64, u64, Option<crate::metrics::Counter>)>,
  /// What was sent on HTTP streams, as (ID, data, end of stream).
  pub stream_data: Vec<(u64, Vec<u8>, bool)>,
  /// The response code details of HTTP streams, by ID.
  pub stream_details: Vec<(u64, String)>,
  pub continued_decoding: usize,
  pub continued_encoding: usize,
  /// What the filter injected, in order.
  pub injected: Vec<(Direction, Resume)>,
  /// The running hook is a body hook that got the end of the stream, which may add trailers.
  pub ending_body: bool,
}

impl FakeCallbacks {
  pub fn with_request(pairs: &[(&str, &str)]) -> Self {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    Self {
      request_headers: Some(h),
      ..Self::default()
    }
  }
}

impl FilterCallbacks for FakeCallbacks {
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_ref(),
      HeaderKind::RequestTrailers => self.request_trailers.as_ref(),
      HeaderKind::ResponseHeaders => self.response_headers.as_ref(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_ref(),
    }
  }

  fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_mut(),
      HeaderKind::RequestTrailers => self.request_trailers.as_mut(),
      HeaderKind::ResponseHeaders => self.response_headers.as_mut(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_mut(),
    }
  }

  fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>> {
    match kind {
      BodyKind::BufferedRequest if !self.received_buffered => self.buffered.as_mut(),
      BodyKind::BufferedResponse => self.buffered_response.as_mut(),
      BodyKind::ReceivedRequest | BodyKind::ReceivedResponse | BodyKind::BufferedRequest => {
        self.received.as_mut()
      },
    }
  }

  fn body(&self, kind: BodyKind) -> Option<&[u8]> {
    match kind {
      BodyKind::BufferedRequest if !self.received_buffered => self.buffered.as_deref(),
      BodyKind::BufferedResponse => self.buffered_response.as_deref(),
      BodyKind::ReceivedRequest | BodyKind::ReceivedResponse | BodyKind::BufferedRequest => {
        self.received.as_deref()
      },
    }
  }

  fn append_body(&mut self, kind: BodyKind, data: &[u8]) -> bool {
    let body = match kind {
      BodyKind::BufferedRequest => &mut self.buffered,
      BodyKind::BufferedResponse => &mut self.buffered_response,
      _ => return false,
    };
    match body {
      Some(b) => b.extend_from_slice(data),
      None if self.can_buffer => *body = Some(data.to_vec()),
      None => return false,
    }
    true
  }

  fn received_buffered_body(&self, direction: Direction) -> bool {
    direction == Direction::Decode && self.received_buffered
  }

  fn send_local_reply(&mut self, reply: LocalReply) {
    self.replies.push(reply);
  }

  fn send_local_reply_with(
    &mut self,
    reply: LocalReply,
    mutations: std::sync::Arc<crate::filter::HeaderMutations>,
  ) {
    self.reply_mutations.push((self.replies.len(), mutations));
    self.replies.push(reply);
  }

  fn has_route(&mut self) -> bool {
    !self.no_route
  }

  fn continue_decoding(&mut self) {
    self.continued += 1;
    self.continued_decoding += 1;
  }

  fn continue_encoding(&mut self) {
    self.continued += 1;
    self.continued_encoding += 1;
  }

  fn add_trailers(&mut self, direction: Direction) -> bool {
    let trailers = match direction {
      Direction::Decode => &mut self.request_trailers,
      Direction::Encode => &mut self.response_trailers,
    };
    if trailers.is_some() || !self.ending_body {
      return false;
    }
    *trailers = Some(HeaderMap::new());
    true
  }

  fn inject_headers(&mut self, direction: Direction, end_stream: bool) {
    self.injected.push((direction, Resume::Headers(end_stream)));
  }

  fn inject_data(&mut self, direction: Direction, data: Vec<u8>, end_stream: bool) {
    self
      .injected
      .push((direction, Resume::Data(data.into(), end_stream)));
  }

  fn buffer_limit(&self) -> u64 {
    self.buffer_limit.unwrap_or(0)
  }

  fn set_buffer_limit(&mut self, limit: u64) {
    self.buffer_limit = Some(limit);
  }

  fn watermark(&mut self, direction: Direction, above: bool) {
    self.watermarks.push((direction, above));
  }

  fn route_config(&mut self) -> Option<RouteConfig> {
    self.route.clone()
  }

  fn route_configs(&mut self) -> Vec<RouteConfig> {
    self.routes.clone()
  }

  fn set_upstream_override_host(&mut self, host: &str, strict: bool) -> bool {
    self.override_host = Some((host.to_string(), strict));
    true
  }

  fn send_response(&mut self, frame: ResponseFrame) {
    self.sent.push(frame);
  }

  fn cluster_name(&mut self) -> Option<&str> {
    self.cluster.as_deref()
  }

  fn stream_info(&self) -> Option<StreamInfo<'_>> {
    Some(StreamInfo {
      now_ns: self.now_ns,
      now_ms: self.now_ms,
      start_ms: self.start_ms,
      bytes_received: self.bytes_received,
      http2: self.http2,
      remote: self.remote,
      direct_remote: self.direct_remote,
      connection_remote: self.connection_remote,
      local: self.local,
      requested_server_name: &self.requested_server_name,
      certificates: self.certificates.as_ref(),
      dynamic_metadata: Some(&self.dynamic_metadata),
      filter_state: Some(&self.filter_state),
      response_code: self.response_code,
      health_check: self.health_check,
      response_flags: Some(&self.response_flags),
      upstream_host: self.upstream_host.as_ref(),
      timing: self.timing,
      response_code_details: self.response_code_details.as_deref(),
      ..StreamInfo::default()
    })
  }

  fn dynamic_metadata(&self) -> Option<&Metadata> {
    Some(&self.dynamic_metadata)
  }

  fn dynamic_metadata_mut(&mut self) -> Option<&mut Metadata> {
    Some(&mut self.dynamic_metadata)
  }

  fn filter_state(&self) -> Option<&FilterState> {
    Some(&self.filter_state)
  }

  fn filter_state_mut(&mut self) -> Option<&mut FilterState> {
    Some(&mut self.filter_state)
  }

  fn route_metadata(&self) -> Option<&Metadata> {
    self.route_metadata.as_ref()
  }

  fn ignores_path_parameters(&self) -> bool {
    self.ignore_path_parameters
  }

  fn set_response_flag(&mut self, flag: ResponseFlag) {
    self.flags.push(flag);
  }

  fn set_health_check(&mut self) {
    self.health_check = true;
  }

  fn charge_cluster_response_code(&mut self, cluster: &str, status: u32) {
    self.charged.push((cluster.to_string(), status));
  }

  fn charge_cluster_counter(&mut self, cluster: &str, name: &std::sync::Arc<str>) {
    self
      .counters_charged
      .push((cluster.to_string(), name.to_string()));
  }

  fn charge_cluster_grpc_stat(
    &mut self,
    names: &std::sync::Arc<crate::filter::GrpcStatNames>,
    web: bool,
    stat: crate::filter::GrpcStat,
  ) {
    self.grpc_charged.push(((**names).clone(), web, stat));
  }

  fn clear_route_cache(&mut self) {
    self.cleared_route_cache += 1;
  }

  fn recreate_stream(&mut self, response: Option<HeaderMap>) -> bool {
    self.recreated.push(response);
    true
  }

  fn active_span(&self) -> Option<&crate::tracing::Span> {
    self.span.as_ref()
  }

  fn http_callout(&mut self, callout: HttpCallout) -> Result<u64, HttpCalloutError> {
    if let Some(e) = self.callout_error {
      return Err(e);
    }
    self.callouts.push(callout);
    Ok(self.callouts.len() as u64)
  }

  fn start_http_stream(
    &mut self,
    request: HttpCallout,
    end_stream: bool,
  ) -> Result<u64, HttpCalloutError> {
    let id = self.http_callout(request)?;
    self.streams.push((id, end_stream));
    Ok(id)
  }

  fn reset_http_stream(&mut self, stream_id: u64) {
    self.reset_streams.push(stream_id);
  }

  fn detach_http_stream(
    &mut self,
    stream_id: u64,
    close_after_ms: u64,
    closed: Option<crate::metrics::Counter>,
  ) -> bool {
    self
      .detached_streams
      .push((stream_id, close_after_ms, closed));
    true
  }

  fn http_stream_send_data(&mut self, stream_id: u64, data: &[u8], end_stream: bool) -> bool {
    self
      .stream_data
      .push((stream_id, data.to_vec(), end_stream));
    true
  }

  fn http_stream_details(&self, stream_id: u64) -> Option<String> {
    self
      .stream_details
      .iter()
      .find(|(id, _)| *id == stream_id)
      .map(|(_, d)| d.clone())
  }

  fn new_scheduler(&mut self) -> Option<FilterScheduler> {
    let events = self
      .events
      .as_ref()
      .map_or_else(std::sync::Weak::new, Arc::downgrade);
    Some(FilterScheduler::new(events, 0, 0))
  }
}
