//! Per-stream state, owned by the filter chain. Filters reach it through
//! [`crate::filter::FilterCallbacks`] while one of their hooks runs.

use crate::access_log::AccessLog;
use crate::body::Body;
use crate::codec::StreamId;
use crate::filter::{HttpCallout, HttpCalloutError};
use crate::filter_state::FilterState;
use crate::format::{Context, StreamInfo, Timing, UpstreamHost};
use crate::headers::{HeaderMap, NO_HEADERS};
use crate::local_reply::LocalReplyConfig;
use crate::metadata::Metadata;
use crate::request_headers::Certificates;
use crate::response_flags::{ResponseFlag, ResponseFlags};
use crate::router::scoped::Scopes;
use crate::router::{ConnectionMatch, RouteConfig, RouteTable, Selected, Snapshot, StreamMatch};
use crate::scheduler::FilterEvents;
use crate::tracing::AsyncSpan;
use envoy_types::pb::envoy::data::accesslog::v3::AccessLogType;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

/// The wall clock, in milliseconds since the epoch.
/// Gives a number each call: the time, or a random number.
pub type Numbers = Arc<dyn Fn() -> u64 + Send + Sync>;

/// What the stream's `StreamInfo` holds for formats to read.
#[derive(Clone, Default)]
pub struct Info {
  pub clock: Option<Numbers>,
  /// The monotonic clock in nanoseconds.
  pub monotonic: Option<Numbers>,
  pub random: Option<Numbers>,
  pub start_ms: u64,
  pub remote: Option<SocketAddr>,
  pub direct_remote: Option<SocketAddr>,
  pub connection_remote: Option<SocketAddr>,
  pub local: Option<SocketAddr>,
  pub direct_local: Option<SocketAddr>,
  pub connection_id: u64,
  pub requested_server_name: Arc<str>,
  pub certificates: Option<Arc<Certificates>>,
  /// The name of the filter chain the connection matched, empty if it has none.
  pub filter_chain_name: Arc<str>,
  /// The listener's `traffic_direction`.
  pub listener_direction: Option<i64>,
  /// Set once the router sends the request upstream.
  pub attempt_count: Option<u32>,
  /// The request is HTTP/1.0.
  pub http10: bool,
  /// The request is HTTP/2.
  pub http2: bool,
  /// The stream got past the HCM's checks of its request headers, where Envoy's stream info
  /// takes them.
  pub request_headers_set: bool,
  /// The route's cluster does not exist, so the stream has none.
  pub cluster_not_found: bool,
  /// The virtual cluster the router picked, unless it is the catch-all.
  pub virtual_cluster: Option<String>,
  pub response_code: Option<u32>,
  pub response_code_details: Option<std::borrow::Cow<'static, str>>,
  /// Filters' custom flags, comma-separated.
  pub custom_flags: String,
  /// `shouldDrainConnectionUponCompletion`, which a filter set.
  pub should_drain: bool,
  pub response_flags: ResponseFlags,
  pub bytes_received: u64,
  pub bytes_sent: u64,
  pub timing: Timing,
  /// `routeResolutionCount` and `routeResolutionTime`: how often the route was picked, and for
  /// how long, in nanoseconds.
  pub route_resolutions: u32,
  pub route_resolution_ns: u64,
  /// The router made an upstream request: a try had a host.
  pub upstream_info: bool,
  pub upstream_transport_failure_reason: Option<String>,
  /// The host the load balancer picked for the try's upstream connection.
  pub upstream_host: Option<Arc<UpstreamHost>>,
  /// The try's upstream connection is ready.
  pub upstream_ready: bool,
  /// The try's request goes over HTTP/2.
  pub upstream_http2: bool,
  /// The try goes over a TCP connection pool, which has no HTTP protocol.
  pub upstream_tcp: bool,
  pub upstream_local: Option<SocketAddr>,
  /// The stream's dynamic metadata, which filters set.
  pub dynamic_metadata: Metadata,
  pub filter_state: FilterState,
  /// What the router's upstream logs say of the current try, while it has upstream logs or a
  /// span.
  pub try_log: Option<Box<TryLog>>,
  /// The IDs of the stream's span, where a format reads them.
  pub trace_ids: Option<Box<crate::tracing::TraceIds>>,
  pub trace_reason: crate::tracing::Reason,
  /// A filter took the stream for a health check, as `StreamInfo::healthCheck` says.
  pub health_check: bool,
}

/// The boxes of try log records a worker keeps, as many as a burst of its tries may take.
const SPARE_TRY_LOGS: usize = 128;

thread_local! {
  /// The boxes of tries' log records that were written, for the next tries'.
  static TRY_LOGS: crate::spare::Spares<TryLog> =
    const { crate::spare::Spares::new(SPARE_TRY_LOGS) };
}

/// `log` in a box, one of those this worker kept if there is one.
pub fn boxed_try_log(log: TryLog) -> Box<TryLog> {
  TRY_LOGS.with(|s| s.boxed(log))
}

/// Drops `log`, whose box this worker keeps.
fn keep_try_log(log: Box<TryLog>) {
  TRY_LOGS.with(|s| s.keep(log));
}

/// What `UpstreamRequest::stream_info_` holds of a try for the router's upstream logs, and the
/// upstream request's span.
#[derive(Debug, Default)]
pub struct TryLog {
  /// `UpstreamRequest::span_`, where the upstream requests have spans of their own.
  pub span: Option<crate::tracing::Span>,
  /// The router has upstream logs, which read the response's headers and trailers.
  pub logged: bool,
  /// The upstream reset the try, or its connection failed.
  pub reset: bool,
  /// The load balancer picked a host for the try, as it did before the router's upstream request
  /// for it was made; a try without one is not logged.
  pub host: bool,
  pub start_ms: u64,
  pub start_ns: u64,
  pub response_code: Option<u32>,
  pub flags: ResponseFlags,
  /// The request body bytes the try's codec took.
  pub bytes_sent: u64,
  /// The response body bytes the try's codec gave.
  pub bytes_received: u64,
  pub response_headers: Option<HeaderMap>,
  pub response_trailers: Option<HeaderMap>,
  pub details: Option<std::borrow::Cow<'static, str>>,
  /// The route's name, metadata and cluster when the upstream request was made.
  pub route_name: Option<Arc<str>>,
  pub route_metadata: Option<Arc<crate::metadata::Metadata>>,
  pub cluster: Option<Arc<str>>,
  /// The try goes over a TCP connection pool, which has no HTTP protocol.
  pub tcp: bool,
}

impl TryLog {
  /// `UpstreamRequest::onResetStream` for a reset that says why.
  pub fn on_reset(&mut self, reason: &str) {
    self.reset = true;
    if let Some(span) = &self.span {
      span.tag("error", "true");
      span.tag("error.reason", reason);
    }
  }

  /// `UpstreamRequest::decodeHeaders` of the response's headers.
  pub fn on_response_headers(&mut self, headers: &HeaderMap) {
    self.response_code = crate::connection::status_code(headers);
    if let Some(span) = &self.span {
      crate::tracing::grpc_response_tags(span, Some(headers));
    }
    if self.logged {
      self.response_headers = Some(headers.clone());
    }
  }

  /// `UpstreamRequest::decodeTrailers`.
  pub fn on_response_trailers(&mut self, trailers: &HeaderMap) {
    if let Some(span) = &self.span {
      crate::tracing::grpc_response_tags(span, Some(trailers));
    }
    if self.logged {
      self.response_trailers = Some(trailers.clone());
    }
  }
}

/// A copy of a try's record is of the same try, whose span stays with the record it started in.
impl Clone for TryLog {
  fn clone(&self) -> Self {
    Self {
      span: None,
      logged: self.logged,
      reset: self.reset,
      host: self.host,
      start_ms: self.start_ms,
      start_ns: self.start_ns,
      response_code: self.response_code,
      flags: self.flags.clone(),
      bytes_sent: self.bytes_sent,
      bytes_received: self.bytes_received,
      response_headers: self.response_headers.clone(),
      response_trailers: self.response_trailers.clone(),
      details: self.details.clone(),
      route_name: self.route_name.clone(),
      route_metadata: self.route_metadata.clone(),
      cluster: self.cluster.clone(),
      tcp: self.tcp,
    }
  }
}

/// What the stream's info says of a try's upstream, kept aside while another try is the router's
/// current one.
#[derive(Clone, Default)]
pub struct UpstreamTry {
  host: Option<Arc<UpstreamHost>>,
  ready: bool,
  http2: bool,
  local: Option<SocketAddr>,
  timing: Timing,
  transport_failure_reason: Option<String>,
  log: Option<Box<TryLog>>,
}

impl Info {
  /// What the info says of the current try's upstream.
  pub fn upstream_try(&self) -> UpstreamTry {
    UpstreamTry {
      host: self.upstream_host.clone(),
      ready: self.upstream_ready,
      http2: self.upstream_http2,
      local: self.upstream_local,
      timing: self.timing,
      transport_failure_reason: self.upstream_transport_failure_reason.clone(),
      log: None,
    }
  }

  /// What the info says of the current try's upstream, which it no longer logs.
  pub fn take_upstream_try(&mut self) -> UpstreamTry {
    UpstreamTry {
      log: self.try_log.take(),
      ..self.upstream_try()
    }
  }

  /// The current try's upstream log record, if the try has one.
  pub fn try_log_mut(&mut self) -> Option<&mut TryLog> {
    self.try_log.as_deref_mut()
  }

  /// Drops the current try's upstream log record, whose box this worker keeps.
  pub fn drop_try_log(&mut self) {
    if let Some(record) = self.try_log.take() {
      keep_try_log(record);
    }
  }

  /// Trades what the info says of the current try's upstream with `other`.
  pub fn swap_upstream_try(&mut self, other: &mut UpstreamTry) {
    use std::mem::swap;
    swap(&mut self.upstream_host, &mut other.host);
    swap(&mut self.upstream_ready, &mut other.ready);
    swap(&mut self.upstream_http2, &mut other.http2);
    swap(&mut self.upstream_local, &mut other.local);
    self.timing.swap_upstream(&mut other.timing);
    swap(
      &mut self.upstream_transport_failure_reason,
      &mut other.transport_failure_reason,
    );
    swap(&mut self.try_log, &mut other.log);
  }

  /// What routes match of the stream besides its request headers.
  pub fn stream_match(&self) -> StreamMatch<'_> {
    StreamMatch {
      dynamic_metadata: &self.dynamic_metadata,
      filter_state: Some(&self.filter_state),
    }
  }
}

impl std::fmt::Debug for Info {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Info")
      .field("start_ms", &self.start_ms)
      .field("remote", &self.remote)
      .field("attempt_count", &self.attempt_count)
      .finish_non_exhaustive()
  }
}

impl Info {
  /// `shouldTraceRequest`: a health check is not traced.
  pub fn trace_decision(&self) -> crate::tracing::Reason {
    if self.health_check {
      crate::tracing::Reason::NotTraceable
    } else {
      self.trace_reason
    }
  }

  /// The values formats read, as of now.
  pub fn view(&self) -> StreamInfo<'_> {
    StreamInfo {
      start_ms: self.start_ms,
      trace_reason: self.trace_decision(),
      trace_ids: self.trace_ids.as_deref(),
      health_check: self.health_check,
      now_ms: self.clock.as_ref().map_or(self.start_ms, |c| c()),
      remote: self.remote,
      direct_remote: self.direct_remote,
      connection_remote: self.connection_remote,
      local: self.local,
      direct_local: self.direct_local,
      connection_id: self.connection_id,
      requested_server_name: &self.requested_server_name,
      request_headers_set: self.request_headers_set,
      certificates: self.certificates.as_deref(),
      filter_chain_name: &self.filter_chain_name,
      listener_direction: self.listener_direction,
      attempt_count: self.attempt_count,
      response_code: self.response_code,
      response_code_details: self.response_code_details.as_deref(),
      custom_flags: &self.custom_flags,
      response_flags: Some(&self.response_flags),
      bytes_received: self.bytes_received,
      bytes_sent: self.bytes_sent,
      timing: self.timing,
      now_ns: self.now_ns(),
      upstream_transport_failure_reason: self.upstream_transport_failure_reason.as_deref(),
      http10: self.http10,
      http2: self.http2,
      upstream_host: self.upstream_host.as_deref(),
      upstream_ready: self.upstream_ready,
      upstream_http2: self.upstream_http2,
      upstream_tcp: self.upstream_tcp,
      upstream_local: self.upstream_local,
      dynamic_metadata: Some(&self.dynamic_metadata),
      filter_state: Some(&self.filter_state),
      virtual_cluster_name: self.virtual_cluster.as_deref(),
      route_resolutions: self.route_resolutions,
      route_resolution_ns: self.route_resolution_ns,
      upstream_info: self.upstream_info,
      ..StreamInfo::default()
    }
  }

  /// `addRouteResolutionTime`: the route was picked, beginning at `begin`.
  pub fn add_route_resolution(&mut self, begin: u64) {
    self.route_resolutions += 1;
    self.route_resolution_ns += self.now_ns().saturating_sub(begin);
  }

  /// A try's upstream connection is asked for: what the last one had is gone.
  pub fn new_upstream_try(&mut self) {
    self.upstream_host = None;
    self.upstream_ready = false;
    self.upstream_http2 = false;
    self.upstream_tcp = false;
    self.upstream_local = None;
  }

  /// The monotonic clock, in nanoseconds.
  pub fn now_ns(&self) -> u64 {
    self.monotonic.as_ref().map_or(self.timing.start, |c| c())
  }

  pub fn set_flag(&mut self, flag: ResponseFlag) {
    self.response_flags.set(flag);
  }

  pub fn set_details(&mut self, details: &str) {
    self.response_code_details = Some(details.to_string().into());
  }

  /// [`Info::set_details`] with details that need no copy.
  pub fn set_static_details(&mut self, details: &'static str) {
    self.response_code_details = Some(details.into());
  }

  /// `addCustomFlag`.
  pub fn add_custom_flag(&mut self, flag: &str) {
    if !self.custom_flags.is_empty() {
      self.custom_flags.push(',');
    }
    self.custom_flags.push_str(flag);
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
  Decode,
  Encode,
}

/// What a filter asks of the frames it holds back in a direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resume {
  /// `continueDecoding`/`continueEncoding`.
  Continue,
  /// `injectDecodedHeadersToFilterChain`/`injectEncodedHeadersToFilterChain`.
  Headers(bool),
  /// `injectDecodedDataToFilterChain`/`injectEncodedDataToFilterChain`.
  Data(Body, bool),
}

/// A body a filter can read and change, as `envoy_dynamic_module_type_http_body_type` names them.
/// The received body is the chunk handed to the running body hook; the buffered body is what the
/// running filter holds back in the hook's direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
  ReceivedRequest,
  BufferedRequest,
  ReceivedResponse,
  BufferedResponse,
}

impl BodyKind {
  fn direction(self) -> Direction {
    match self {
      BodyKind::ReceivedRequest | BodyKind::BufferedRequest => Direction::Decode,
      BodyKind::ReceivedResponse | BodyKind::BufferedResponse => Direction::Encode,
    }
  }

  fn buffered(self) -> bool {
    matches!(self, BodyKind::BufferedRequest | BodyKind::BufferedResponse)
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderKind {
  RequestHeaders,
  RequestTrailers,
  ResponseHeaders,
  ResponseTrailers,
}

/// `HeaderParser::evaluateHeaders` as the `modify_headers` of a `sendLocalReply`: mutations of
/// the reply's headers, which are evaluated on them once the route's are added.
#[derive(Debug, Clone)]
pub struct ReplyMutations(pub std::sync::Arc<crate::router::mutation::HeaderMutations>);

impl PartialEq for ReplyMutations {
  fn eq(&self, other: &Self) -> bool {
    std::sync::Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for ReplyMutations {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalReplyRequest {
  /// Evaluated on the reply's headers after `headers` are added.
  pub mutations: Option<ReplyMutations>,
  pub status: u32,
  pub headers: Vec<(Vec<u8>, Vec<u8>)>,
  pub body: Vec<u8>,
  pub details: String,
  /// The `grpc-status` of the reply to a gRPC request; mapped from `status` when unset.
  pub grpc_status: Option<u32>,
  /// Removed from the reply's headers before `headers` are added.
  pub remove_headers: Vec<Vec<u8>>,
}

/// A part of a response that a filter sends itself, as `encodeHeaders`, `encodeData` and
/// `encodeTrailers` of its decoder callbacks do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseFrame {
  /// The headers, whether they end the response, and the response code details.
  Headers(HeaderMap, bool, &'static str),
  Data(Vec<u8>, bool),
  Trailers(HeaderMap),
}

/// The stream's route, picked when the request headers arrive and again after a filter clears
/// the route cache.
#[derive(Default)]
pub struct RouteCache {
  pub table: Option<Arc<RouteTable>>,
  /// The scopes that pick the table again when the route is picked again.
  pub scopes: Option<Arc<Scopes>>,
  /// Picks among weighted clusters and samples runtime fractions, as Envoy's stream ID does.
  pub random: u64,
  pub connection: ConnectionMatch,
  pub selected: Option<Selected>,
  /// The virtual host of the last pick, even if none of its routes matched.
  pub vhost: Option<usize>,
  pub cleared: bool,
  /// The weighted clusters of the route that refreshing its cluster has picked, which the next
  /// refresh skips. Picking the route again forgets them.
  pub tried: Vec<usize>,
}

impl std::fmt::Debug for RouteCache {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("RouteCache")
      .field("selected", &self.selected)
      .field("vhost", &self.vhost)
      .field("cleared", &self.cleared)
      .finish()
  }
}

/// A callout a filter sent, or an HTTP stream it started, with its request headers as Envoy
/// builds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalloutRequest {
  pub filter: usize,
  pub callout_id: u64,
  pub cluster: String,
  pub headers: HeaderMap,
  pub body: Vec<u8>,
  pub timeout_ms: u64,
  /// For an HTTP stream, whether the request ends with the body.
  pub stream: Option<bool>,
  pub skip_xff: bool,
  pub skip_internal: bool,
  /// A callout's span to start, if the stream has one.
  pub span: Option<crate::filter::CalloutSpan>,
  pub retry: Option<crate::router::CalloutRetryPolicy>,
}

/// What a filter asked of one of its HTTP streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpStreamOp {
  Data {
    filter: usize,
    stream_id: u64,
    data: Vec<u8>,
    end_stream: bool,
  },
  Trailers {
    filter: usize,
    stream_id: u64,
    trailers: HeaderMap,
  },
  Reset {
    filter: usize,
    stream_id: u64,
  },
  /// The connection keeps the stream once the filter is gone, see
  /// [`crate::filter::FilterCallbacks::detach_http_stream`].
  Detach {
    filter: usize,
    stream_id: u64,
    close_after_ms: u64,
    closed: Option<crate::metrics::Counter>,
  },
}

#[derive(Debug, Default)]
pub struct StreamState {
  pub request_headers: Option<HeaderMap>,
  pub request_trailers: Option<HeaderMap>,
  pub response_headers: Option<HeaderMap>,
  pub response_trailers: Option<HeaderMap>,
  /// The body chunk handed to the running body hook.
  pub current_body: Option<Body>,
  /// The direction of the running hook.
  pub hook_direction: Option<Direction>,
  /// What the running filter buffers in the hook's direction.
  pub buffered_body: Option<Body>,
  /// The running body hook was handed a buffered body, so its chunk is the buffered body.
  pub received_buffered: bool,
  /// The running hook may start a buffered body.
  pub can_buffer: bool,
  /// The running hook is a body hook that got the end of the stream.
  pub ending_body: bool,
  /// The running body hook gave the message trailers.
  pub trailers_added: bool,
  /// While a filter handles an event of its own, what it buffers in each direction, decoding
  /// first, and whether it may start a buffered body there.
  pub event_bodies: Option<[(Option<Body>, bool); 2]>,
  /// Set by a filter's `send_response`; the chain acts on it once the hook returns.
  pub local_reply: Option<LocalReplyRequest>,
  /// The response frames filters sent; the chain sends them once the hook returns.
  pub sent_response: Vec<ResponseFrame>,
  /// A filter reset the stream.
  pub reset_requested: bool,
  /// Set by a filter's `recreate_stream`, with the response headers to log.
  pub recreate: Option<Option<HeaderMap>>,
  /// A filter asked the connection to go away: gracefully, or at once.
  pub go_away: Option<bool>,
  /// The connection's `go_away_sent_`: a filter asked it to go away before.
  pub go_away_sent: bool,
  /// What filters asked of the frames they hold back, by filter index, in order.
  pub continue_requests: Vec<(Direction, usize, Resume)>,
  /// The watermarks filters raised, or lowered, in order.
  pub filter_watermarks: Vec<(Direction, bool)>,
  pub in_local_reply_hook: bool,
  pub completed: bool,
  pub route: RouteCache,
  /// How much a filter may buffer in either direction, the filter manager's `buffer_limit_`; 0
  /// for no limit.
  pub buffer_limit: u64,
  /// Where the stream's filter schedulers send their events.
  pub events: Weak<FilterEvents>,
  pub stream_id: StreamId,
  /// The configured names of the stream's filters, by chain position.
  pub filter_names: smallvec::SmallVec<[Arc<str>; 4]>,
  pub info: Info,
  pub local_reply_config: Option<Arc<LocalReplyConfig>>,
  /// The host a filter asked the first try to go to, and whether only that host will do.
  pub upstream_override_host: Option<(String, bool)>,
  /// The callouts filters sent; the connection sends them once the hook returns.
  pub callouts: Vec<CalloutRequest>,
  /// The clusters of callouts and HTTP streams that the async client's router answered at once
  /// for want of hosts, whose stats the connection charges, and whether each was internal.
  pub refused_callouts: Vec<(String, bool)>,
  /// The responses filters charged to clusters, as (cluster, status), whose stats the connection
  /// charges.
  pub charged_responses: Vec<(String, u32)>,
  /// The counters filters charged to clusters, as (cluster, name), which the connection charges.
  pub charged_counters: Vec<(Arc<str>, Arc<str>)>,
  /// A buffer of the request's and of the response's body went over the limit where it was not
  /// streaming, which the connection charges to `downstream_rq_too_large` and `rs_too_large`.
  pub too_large: [bool; 2],
  /// The gRPC stats filters charged to clusters, and whether each is of gRPC-Web, which the
  /// connection charges.
  pub charged_grpc: Vec<(
    Arc<crate::filter::GrpcStatNames>,
    bool,
    crate::filter::GrpcStat,
  )>,
  /// The last callout ID of each filter, by filter index.
  pub callout_ids: Vec<u64>,
  /// What filters asked of their HTTP streams; the connection acts on it once the hook returns.
  pub http_stream_ops: Vec<HttpStreamOp>,
  /// The HTTP streams whose filters have not heard their end, as (filter index, stream ID).
  pub http_streams: Vec<(usize, u64)>,
  /// The response code details of each HTTP stream's async stream, as (filter index, stream ID,
  /// details), as of its last response event.
  pub http_stream_details: Vec<(usize, u64, String)>,
  /// Set once the stream's span, the null tracer's, started.
  pub tracing: Option<crate::tracing::StreamTracing>,
}

/// Whether the cluster has a host at some priority. Without a connection to ask, it is taken to.
fn has_hosts(cluster: &str) -> bool {
  let mut priority = 0;
  while let Some((total, ..)) = crate::downstream::cluster_host_count(cluster, priority) {
    if total > 0 {
      return true;
    }
    priority += 1;
  }
  priority == 0
}

/// Whether `host` is an IP address with an optional port, as `Http::Utility::parseAuthority`
/// says: a port that does not parse is part of the host.
pub(crate) fn is_ip_authority(host: &str) -> bool {
  let host = match host.rsplit_once(':') {
    Some((h, port))
      if !host.ends_with(']')
        && crate::router::simple_atoi_u64(port.as_bytes()).is_some_and(|p| p <= 65535) =>
    {
      h
    },
    _ => host,
  };
  let host = host
    .strip_prefix('[')
    .and_then(|h| h.strip_suffix(']'))
    .unwrap_or(host);
  host.parse::<std::net::IpAddr>().is_ok()
}

impl StreamState {
  /// `addDecodedTrailers`/`addEncodedTrailers` from the running hook.
  pub fn add_trailers(&mut self, direction: Direction) -> bool {
    if self.hook_direction != Some(direction) || !self.ending_body {
      return false;
    }
    let trailers = match direction {
      Direction::Decode => &mut self.request_trailers,
      Direction::Encode => &mut self.response_trailers,
    };
    if trailers.is_some() {
      return false;
    }
    *trailers = Some(HeaderMap::new());
    self.trailers_added = true;
    true
  }

  pub fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_ref(),
      HeaderKind::RequestTrailers => self.request_trailers.as_ref(),
      HeaderKind::ResponseHeaders => self.response_headers.as_ref(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_ref(),
    }
  }

  pub fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_mut(),
      HeaderKind::RequestTrailers => self.request_trailers.as_mut(),
      HeaderKind::ResponseHeaders => self.response_headers.as_mut(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_mut(),
    }
  }

  /// Whether a filter may still change the stream's course (send a reply, continue iteration).
  pub fn stream_control_allowed(&self) -> bool {
    !self.in_local_reply_hook && !self.completed
  }

  pub fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>> {
    if let Some(bodies) = &mut self.event_bodies {
      return bodies[kind.direction() as usize]
        .0
        .as_mut()
        .filter(|_| kind.buffered())
        .map(Body::make_mut);
    }
    if self.hook_direction != Some(kind.direction()) {
      return None;
    }
    if kind.buffered() && !self.received_buffered {
      self.buffered_body.as_mut().map(Body::make_mut)
    } else {
      self.current_body.as_mut().map(Body::make_mut)
    }
  }

  /// The body of `kind` as [`StreamState::body_mut`] finds it, to read, which leaves a body that
  /// is shared with what a codec read as it is.
  pub fn body(&self, kind: BodyKind) -> Option<&[u8]> {
    if let Some(bodies) = &self.event_bodies {
      return bodies[kind.direction() as usize]
        .0
        .as_deref()
        .filter(|_| kind.buffered());
    }
    if self.hook_direction != Some(kind.direction()) {
      return None;
    }
    if kind.buffered() && !self.received_buffered {
      self.buffered_body.as_deref()
    } else {
      self.current_body.as_deref()
    }
  }

  /// Appends to the body of `kind`. A buffered body is started if there is none, except from
  /// `on_local_reply` or after the stream completed, as Envoy's `addDecodedData` does.
  pub fn append_body(&mut self, kind: BodyKind, data: &[u8]) -> bool {
    if kind.buffered() && !self.stream_control_allowed() {
      return false;
    }
    if let Some(body) = self.body_mut(kind) {
      body.extend_from_slice(data);
      return true;
    }
    if let Some(bodies) = &mut self.event_bodies {
      let (body, can_buffer) = &mut bodies[kind.direction() as usize];
      if !kind.buffered() || !*can_buffer {
        return false;
      }
      *body = Some(data.into());
      return true;
    }
    if !kind.buffered() || self.hook_direction != Some(kind.direction()) || !self.can_buffer {
      return false;
    }
    self.buffered_body = Some(data.into());
    true
  }

  pub fn received_buffered_body(&self, direction: Direction) -> bool {
    self.hook_direction == Some(direction) && self.current_body.is_some() && self.received_buffered
  }

  pub fn request_local_reply(&mut self, reply: LocalReplyRequest) {
    if self.stream_control_allowed() && self.local_reply.is_none() {
      self.local_reply = Some(reply);
    }
  }

  /// `http_callout` and `sendHttpCallout`: the request needs `:method`, `:path` and `host`, and its
  /// cluster a host for the load balancer to pick, as the router replies at once without one.
  pub fn http_callout(
    &mut self,
    filter: usize,
    callout: HttpCallout,
  ) -> Result<u64, HttpCalloutError> {
    self.callout_request(filter, callout, None)
  }

  /// `start_http_stream` and `startHttpStream`, which check the request as `http_callout` does but
  /// leave its framing to the codec.
  pub fn start_http_stream(
    &mut self,
    filter: usize,
    request: HttpCallout,
    end_stream: bool,
  ) -> Result<u64, HttpCalloutError> {
    let id = self.callout_request(filter, request, Some(end_stream))?;
    self.http_streams.push((filter, id));
    Ok(id)
  }

  /// `sendStreamData`: queued for a stream the filter has not heard the end of.
  pub fn http_stream_send_data(
    &mut self,
    filter: usize,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
  ) -> bool {
    if !self.http_streams.contains(&(filter, stream_id)) {
      return false;
    }
    self.http_stream_ops.push(HttpStreamOp::Data {
      filter,
      stream_id,
      data: data.to_vec(),
      end_stream,
    });
    true
  }

  /// `sendStreamTrailers`: queued for a stream the filter has not heard the end of.
  pub fn http_stream_send_trailers(
    &mut self,
    filter: usize,
    stream_id: u64,
    trailers: Vec<(Vec<u8>, Vec<u8>)>,
  ) -> bool {
    if !self.http_streams.contains(&(filter, stream_id)) {
      return false;
    }
    let mut map = HeaderMap::new();
    for (k, v) in &trailers {
      map.add(k, v);
    }
    self.http_stream_ops.push(HttpStreamOp::Trailers {
      filter,
      stream_id,
      trailers: map,
    });
    true
  }

  /// `resetHttpStream`: the stream is over for the filter at once, and its reset is reported once
  /// the hook returns.
  pub fn reset_http_stream(&mut self, filter: usize, stream_id: u64) {
    if self.end_http_stream(filter, stream_id) {
      self
        .http_stream_ops
        .push(HttpStreamOp::Reset { filter, stream_id });
    }
  }

  /// The stream is over for the filter at once, and the connection keeps it.
  pub fn detach_http_stream(
    &mut self,
    filter: usize,
    stream_id: u64,
    close_after_ms: u64,
    closed: Option<crate::metrics::Counter>,
  ) -> bool {
    if !self.end_http_stream(filter, stream_id) {
      return false;
    }
    self.http_stream_ops.push(HttpStreamOp::Detach {
      filter,
      stream_id,
      close_after_ms,
      closed,
    });
    true
  }

  /// What the filters asked of their streams in their last hooks, which goes before the streams
  /// are reset or handed to the connection: Envoy does each at once.
  pub fn take_http_stream_ops(&mut self) -> Vec<HttpStreamOp> {
    std::mem::take(&mut self.http_stream_ops)
  }

  /// Forgets the HTTP stream, returning whether its filter had yet to hear its end.
  pub fn end_http_stream(&mut self, filter: usize, stream_id: u64) -> bool {
    let before = self.http_streams.len();
    self.http_streams.retain(|s| *s != (filter, stream_id));
    self.http_streams.len() != before
  }

  pub fn set_http_stream_details(&mut self, filter: usize, stream_id: u64, details: String) {
    self
      .http_stream_details
      .retain(|(f, id, _)| (*f, *id) != (filter, stream_id));
    self.http_stream_details.push((filter, stream_id, details));
  }

  pub fn http_stream_details(&self, filter: usize, stream_id: u64) -> Option<&str> {
    self
      .http_stream_details
      .iter()
      .find(|(f, id, _)| (*f, *id) == (filter, stream_id))
      .map(|(_, _, d)| d.as_str())
  }

  pub fn http_stream_live(&self, filter: usize, stream_id: u64) -> bool {
    self.http_streams.contains(&(filter, stream_id))
  }

  fn callout_request(
    &mut self,
    filter: usize,
    callout: HttpCallout,
    stream: Option<bool>,
  ) -> Result<u64, HttpCalloutError> {
    let mut headers = HeaderMap::new();
    for (k, v) in &callout.headers {
      let k = k.to_ascii_lowercase();
      headers.add_request_header(if k == b"host" { b":authority" } else { &k }, v);
    }
    if ![&b":method"[..], b":path", b":authority"]
      .iter()
      .all(|k| headers.contains(k))
    {
      return Err(HttpCalloutError::MissingRequiredHeaders);
    }
    if stream.is_none() && !callout.body.is_empty() {
      headers.set_in_place_num(b"content-length", callout.body.len() as u64);
    }
    if !crate::downstream::cluster_exists(&callout.cluster) {
      return Err(HttpCalloutError::ClusterNotFound);
    }
    // An HTTP stream of the async client has no span of its own.
    let span = callout.span.filter(|_| stream.is_none());
    if !has_hosts(&callout.cluster) {
      // The async client's request is made, and its router answers it at once.
      let active = self.tracing.as_ref().and_then(|t| t.span.as_ref());
      if let Some((active, s)) = active.zip(span.as_ref()) {
        if let Some(mut sp) = AsyncSpan::start(active, &s.name, s.sampled, &mut headers) {
          sp.response_code = Some(503);
          sp.flags.set(ResponseFlag::NoHealthyUpstream);
          if s.ext_authz {
            crate::filter::CalloutSpan::tag_ext_authz(&sp, 503);
          }
          sp.finish("HTTP/1.1", &callout.cluster);
        }
      }
      self
        .refused_callouts
        .push((callout.cluster, !callout.skip_internal));
      return Err(HttpCalloutError::CannotCreateRequest);
    }
    if self.callout_ids.len() <= filter {
      self.callout_ids.resize(filter + 1, 0);
    }
    self.callout_ids[filter] += 1;
    let callout_id = self.callout_ids[filter];
    self.callouts.push(CalloutRequest {
      filter,
      callout_id,
      cluster: callout.cluster,
      headers,
      body: callout.body,
      timeout_ms: callout.timeout_ms,
      stream,
      skip_xff: callout.skip_xff,
      skip_internal: callout.skip_internal,
      span,
      retry: callout.retry,
    });
    Ok(callout_id)
  }

  /// `recreateStream`, which needs the whole request, and here also a response not yet started.
  pub fn recreate_stream(&mut self, response: Option<HeaderMap>) -> bool {
    if !self.stream_control_allowed()
      || self.recreate.is_some()
      || self.info.timing.last_downstream_rx.is_none()
      || self.info.timing.first_downstream_tx.is_some()
    {
      return false;
    }
    self.recreate = Some(response);
    true
  }

  /// `resetStream`, which a filter cannot call once the stream is complete or from
  /// `on_local_reply`.
  pub fn reset_stream(&mut self) {
    if self.stream_control_allowed() {
      self.reset_requested = true;
    }
  }

  /// `sendGoAwayAndClose`. Closing at once resets the stream, which a filter cannot do once it is
  /// complete or from `on_local_reply`; a graceful go away only starts a drain.
  pub fn send_go_away(&mut self, graceful: bool) {
    if self.go_away_sent || !(graceful || self.stream_control_allowed()) {
      return;
    }
    self.go_away_sent = true;
    self.go_away = Some(graceful);
    self.reset_requested |= !graceful;
  }

  pub fn send_response(&mut self, frame: ResponseFrame) {
    if self.stream_control_allowed() {
      self.sent_response.push(frame);
    }
  }

  /// Picks the route from the request headers.
  pub fn set_route_table(
    &mut self,
    table: Arc<RouteTable>,
    random: u64,
    connection: ConnectionMatch,
  ) {
    let begin = self.info.now_ns();
    let (vhost, selected) = self.request_headers.as_ref().map_or((None, None), |h| {
      table.pick(h, random, connection, self.info.stream_match())
    });
    if self.request_headers.is_some() {
      self.info.add_route_resolution(begin);
    }
    self.route = RouteCache {
      selected,
      vhost,
      table: Some(table),
      scopes: None,
      random,
      connection,
      cleared: false,
      tried: Vec::new(),
    };
    self.refresh_buffer_limit();
  }

  /// Picks the route from the request headers, in the scope they pick if the routes are scoped.
  pub fn set_routes(&mut self, routes: Snapshot, random: u64, connection: ConnectionMatch) {
    self.set_route_table(routes.table, random, connection);
    self.route.scopes = routes.scopes;
  }

  /// `snapScopedRouteConfig`: the scope is picked again, as a filter may have changed the
  /// headers that pick it.
  fn snap_scope(&mut self, headers: &HeaderMap) {
    if let Some(scopes) = &self.route.scopes {
      self.route.table = Some(scopes.table(headers));
    }
  }

  /// `refreshBufferLimit`: the route's request body buffer limit raises the stream's.
  fn refresh_buffer_limit(&mut self) {
    let (Some(table), Some(selected)) = (&self.route.table, &self.route.selected) else {
      return;
    };
    if let Some(limit) = table.request_body_buffer_limit(selected) {
      if limit != u64::MAX && limit > self.buffer_limit {
        self.buffer_limit = limit;
      }
    }
  }

  /// `filterDisabled` of the route picked when the request headers arrived.
  pub fn filter_disabled(&self, name: &str) -> Option<bool> {
    let (Some(table), Some(selected)) = (&self.route.table, &self.route.selected) else {
      return None;
    };
    table.filter_disabled(selected, name)
  }

  /// The route configuration of the filter at `filter_index`, from the current route.
  pub fn route_config(&mut self, filter_index: usize) -> Option<RouteConfig> {
    let name = self.filter_names.get(filter_index)?.clone();
    let table = self.route.table.clone()?;
    table.filter_config(self.route()?, &name).cloned()
  }

  /// The route configurations of the filter at `filter_index` from every level of the current
  /// route, least specific first.
  pub fn route_configs(&mut self, filter_index: usize) -> Vec<RouteConfig> {
    let (Some(name), Some(table)) = (
      self.filter_names.get(filter_index).cloned(),
      self.route.table.clone(),
    ) else {
      return Vec::new();
    };
    match self.route() {
      Some(s) => table
        .filter_configs(s, &name)
        .into_iter()
        .cloned()
        .collect(),
      None => Vec::new(),
    }
  }

  /// The stream's route, picked again if the cache was cleared.
  pub fn route(&mut self) -> Option<&Selected> {
    if self.route.cleared {
      self.route.cleared = false;
      self.route.tried.clear();
      if let Some(h) = self.request_headers.take() {
        self.snap_scope(&h);
        self.request_headers = Some(h);
      }
      let begin = self.info.now_ns();
      let resolves = self.route.table.is_some() && self.request_headers.is_some();
      (self.route.vhost, self.route.selected) = match (&self.route.table, &self.request_headers) {
        (Some(t), Some(h)) => t.pick(
          h,
          self.route.random,
          self.route.connection,
          self.info.stream_match(),
        ),
        _ => (None, None),
      };
      if resolves {
        self.info.add_route_resolution(begin);
      }
      self.refresh_buffer_limit();
    }
    self.route.selected.as_ref()
  }

  /// Picks the route again from `headers`, which the stream keeps.
  pub fn reroute(&mut self, headers: &HeaderMap) -> Option<Selected> {
    self.snap_scope(headers);
    let begin = self.info.now_ns();
    let route = &mut self.route;
    route.cleared = false;
    route.tried.clear();
    (route.vhost, route.selected) = route.table.as_ref().map_or((None, None), |t| {
      t.pick(
        headers,
        route.random,
        route.connection,
        self.info.stream_match(),
      )
    });
    if self.route.table.is_some() {
      self.info.add_route_resolution(begin);
    }
    self.refresh_buffer_limit();
    self.route.selected.clone()
  }

  /// The `modify_headers` of a local reply that evaluates a `HeaderParser` with the stream info
  /// alone: the values are formatted with the request's headers and not the reply's.
  pub fn apply_reply_mutations(
    &mut self,
    h: &mut HeaderMap,
    mutations: Option<&ReplyMutations>,
    details: &str,
  ) {
    let Some(ReplyMutations(mutations)) = mutations else {
      return;
    };
    self.route();
    let mut info = self.route_info();
    info.response_code_details = Some(details);
    let request = self.request_headers.as_ref().unwrap_or(&NO_HEADERS);
    mutations.apply_to_local_reply(h, request, &info);
  }

  /// `finalizeLocalReplyHeaders`: a local reply gets the response header changes of a route
  /// that forwards. A redirect or direct response adds its own.
  pub fn apply_route_response_headers(&mut self, h: &mut HeaderMap, details: &str) {
    let Some(table) = self.route.table.clone() else {
      return;
    };
    let Some(selected) = self.route().cloned() else {
      return;
    };
    if table.is_route_entry(&selected) {
      self.route();
      let mut info = self.route_info();
      info.response_code_details = Some(details);
      let request = self.request_headers.as_ref().unwrap_or(&NO_HEADERS);
      table.finalize_response_headers(&selected, h, request, &info);
    }
  }

  /// `DownstreamFilterManager::rewriteLocalReply`, giving the reply's content type.
  pub fn rewrite_local_reply(
    &mut self,
    h: &mut HeaderMap,
    code: &mut u32,
    body: &mut Vec<u8>,
    details: &str,
  ) -> Vec<u8> {
    // `LocalReply::rewrite` sets the stream's response code, which the encoder filters see.
    self.info.response_code = Some(*code);
    let Some(config) = self.local_reply_config.clone() else {
      return b"text/plain".to_vec();
    };
    let random = self.info.random.clone();
    let mut random = move || random.as_ref().map_or(0, |r| r());
    self.route();
    let mut info = self.route_info();
    info.response_code_details = Some(details);
    let request = self.request_headers.as_ref().unwrap_or(&NO_HEADERS);
    let content_type = config
      .rewrite(request, h, &info, code, body, &mut random)
      .content_type;
    self.info.response_code = Some(*code);
    content_type
  }

  /// What the stream's info says as of now, with its route as last picked: a cleared route cache
  /// is not picked again for it, as Envoy's `StreamInfo::route` is not.
  /// The metadata of the route of [`StreamState::route_info`], shared.
  pub fn shared_route_metadata(&self) -> Option<Arc<crate::metadata::Metadata>> {
    let (Some(t), Some(s)) = (&self.route.table, &self.route.selected) else {
      return None;
    };
    Some(
      t.shared_route_metadata(s)
        .unwrap_or_else(|| Arc::new(crate::metadata::Metadata::default())),
    )
  }

  /// The route name and cluster of [`StreamState::route_info`], shared.
  pub fn shared_route_names(&self) -> (Option<Arc<str>>, Option<Arc<str>>) {
    let (Some(t), Some(s)) = (&self.route.table, &self.route.selected) else {
      return (None, None);
    };
    let cluster = s.shared_cluster().filter(|_| !self.info.cluster_not_found);
    (Some(t.shared_route_name(s)), cluster)
  }

  pub fn route_info(&self) -> StreamInfo<'_> {
    let mut info = self.info.view();
    match (&self.route.table, &self.route.selected) {
      (Some(t), Some(s)) => t.add_route_info(s, &mut info),
      (Some(t), None) => {
        info.virtual_host_name = self.route.vhost.map(|v| t.virtual_host_name(v));
        info.virtual_host_metadata = self.route.vhost.map(|v| t.virtual_host_metadata(v));
      },
      _ => {},
    }
    if self.info.cluster_not_found {
      info.cluster = None;
    }
    info
  }

  /// What a span of the stream is finished with, `info` being the stream's.
  fn finish<'a>(
    &'a self,
    config: &'a crate::tracing::TracingConfig,
    info: &'a StreamInfo<'a>,
  ) -> crate::tracing::Finish<'a> {
    crate::tracing::Finish {
      config,
      route: self.tracing.as_ref().and_then(|t| t.route_tags.as_deref()),
      request_headers: self.request_headers.as_ref(),
      response_headers: self.response_headers.as_ref(),
      response_trailers: self.response_trailers.as_ref(),
      info,
      route_metadata: match (&self.route.table, &self.route.selected) {
        (Some(t), Some(s)) => Some(t.route_metadata(s)),
        _ => None,
      },
    }
  }

  /// `finalizeDownstreamSpan`, once the stream is complete.
  pub fn finish_span(&mut self, config: &crate::tracing::TracingConfig) {
    let Some(span) = self.tracing.as_mut().and_then(|t| t.span.take()) else {
      return;
    };
    self.route();
    let info = self.route_info();
    crate::tracing::finalize_downstream(span, &self.finish(config, &info));
  }

  /// Writes the stream's access logs, as of its end.
  pub fn log(
    &mut self,
    logs: &[Arc<AccessLog>],
    log_type: AccessLogType,
    random: &mut dyn FnMut() -> u64,
  ) {
    self.route();
    let mut info = self.route_info();
    info.log_type = log_type;
    let ctx = Context {
      request_headers: self.request_headers.as_ref(),
      request_trailers: self.request_trailers.as_ref(),
      response_headers: self.response_headers.as_ref(),
      response_trailers: self.response_trailers.as_ref(),
      local_reply_body: &[],
      info: &info,
    };
    for log in logs {
      log.log(&ctx, random);
    }
  }

  /// `UpstreamRequest::upstreamLog`: writes the router's upstream logs of the current try, as its
  /// upstream request's info has it. `remote` is the connection's remote address, which the
  /// upstream request takes rather than the stream's.
  ///
  /// At its end, the upstream request's span is finished, with `tracing` of the HCM.
  pub fn log_try(
    &mut self,
    logs: &[Arc<AccessLog>],
    log_type: AccessLogType,
    remote: Option<SocketAddr>,
    random: &mut dyn FnMut() -> u64,
    tracing: Option<&crate::tracing::TracingConfig>,
  ) {
    let Some(mut record) = self.info.try_log.take() else {
      return;
    };
    let ends = log_type == AccessLogType::UpstreamEnd;
    if logs.is_empty() && !(ends && record.span.is_some()) {
      if ends {
        keep_try_log(record);
      } else {
        self.info.try_log = Some(record);
      }
      return;
    }
    if !record.host {
      if log_type != AccessLogType::UpstreamEnd {
        self.info.try_log = Some(record);
      } else {
        keep_try_log(record);
      }
      return;
    }
    self.route();
    let mut info = self.route_info();
    let t = &self.info.timing;
    info.timing = Timing {
      start: record.start_ns,
      upstream_connect_start: t.upstream_connect_start,
      upstream_connect_complete: t.upstream_connect_complete,
      first_upstream_tx: t.first_upstream_tx,
      last_upstream_tx: t.last_upstream_tx,
      first_upstream_rx: t.first_upstream_rx,
      first_upstream_rx_body: t.first_upstream_rx_body,
      last_upstream_rx: t.last_upstream_rx,
      connection_pool_callback_latency: t.connection_pool_callback_latency,
      end: (log_type == AccessLogType::UpstreamEnd).then_some(info.now_ns),
      ..Timing::default()
    };
    info.start_ms = record.start_ms;
    info.route_resolutions = 0;
    info.route_resolution_ns = 0;
    info.http10 = false;
    info.http2 = self.info.upstream_http2;
    info.no_protocol = !self.info.upstream_ready || record.tcp;
    info.remote = remote;
    info.virtual_host_name = None;
    info.virtual_host_metadata = None;
    info.route_name = record.route_name.as_deref();
    info.route_metadata = record.route_metadata.as_deref();
    info.cluster = record.cluster.as_deref();
    info.attempt_count = None;
    info.response_code = record.response_code;
    info.response_code_details = record.details.as_deref();
    info.response_flags = Some(&record.flags);
    info.custom_flags = "";
    info.bytes_received = record.bytes_received;
    info.bytes_sent = if self.info.upstream_ready {
      record.bytes_sent
    } else {
      0
    };
    info.dynamic_metadata = None;
    info.filter_state = None;
    info.virtual_cluster_name = None;
    info.trace_ids = None;
    info.log_type = log_type;
    let ctx = Context {
      request_headers: self.request_headers.as_ref(),
      request_trailers: None,
      response_headers: record.response_headers.as_ref(),
      response_trailers: record.response_trailers.as_ref(),
      local_reply_body: &[],
      info: &info,
    };
    for log in logs {
      log.log(&ctx, random);
    }
    if let Some((span, config)) = record.span.take().filter(|_| ends).zip(tracing) {
      // `UpstreamRequest::resetStream`: the router lets go of a request that is not done.
      let t = &self.info.timing;
      if !record.reset && !(t.last_upstream_tx.is_some() && t.last_upstream_rx.is_some()) {
        span.tag("canceled", "true");
      }
      // `modifySpan` reads the stream, and not its upstream request.
      let stream = self.route_info();
      crate::tracing::finalize_upstream(span, &self.finish(config, &stream), &info);
    }
    if log_type != AccessLogType::UpstreamEnd {
      self.info.try_log = Some(record);
    } else {
      keep_try_log(record);
    }
  }

  pub fn clear_route_cache(&mut self) {
    if self.route.table.is_some() {
      self.route.cleared = true;
    }
  }

  /// `refreshRouteCluster`: picks the cluster of the picked route again, unless the route cache
  /// is cleared.
  pub fn refresh_route_cluster(&mut self) {
    let RouteCache {
      table: Some(table),
      random,
      connection,
      selected: Some(selected),
      cleared: false,
      tried,
      ..
    } = &mut self.route
    else {
      return;
    };
    let Some(h) = &self.request_headers else {
      return;
    };
    table.refresh_cluster(
      selected,
      h,
      *random,
      *connection,
      Some(&self.info.filter_state),
      tried,
    );
  }

  /// `setUpstreamOverrideHost`. A host that is none of the cluster's is not found, whatever it
  /// is.
  pub fn set_upstream_override_host(&mut self, host: &str, strict: bool) {
    self.upstream_override_host = Some((host.to_string(), strict));
  }

  pub fn request_continue(&mut self, direction: Direction, filter_index: usize) {
    self.request_resume(direction, filter_index, Resume::Continue);
  }

  pub fn request_resume(&mut self, direction: Direction, filter_index: usize, resume: Resume) {
    if self.stream_control_allowed() {
      self
        .continue_requests
        .push((direction, filter_index, resume));
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_health_check_is_not_traced() {
    let mut info = Info {
      trace_reason: crate::tracing::Reason::ServiceForced,
      ..Info::default()
    };
    assert_eq!(
      info.view().trace_reason,
      crate::tracing::Reason::ServiceForced
    );
    info.health_check = true;
    assert_eq!(
      info.view().trace_reason,
      crate::tracing::Reason::NotTraceable
    );
    assert!(info.view().health_check);
  }

  fn callout(cluster: &str, headers: &[(&str, &str)], body: &str) -> HttpCallout {
    HttpCallout {
      skip_xff: false,
      skip_internal: false,
      cluster: cluster.to_string(),
      headers: headers
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect(),
      body: body.as_bytes().to_vec(),
      timeout_ms: 7,
      span: None,
      retry: None,
    }
  }

  const REQUIRED: [(&str, &str); 3] = [(":method", "POST"), (":path", "/x"), ("Host", "a")];

  #[test]
  fn callouts_need_a_method_a_path_and_a_host() {
    let mut s = StreamState::default();
    for missing in 0 .. REQUIRED.len() {
      let mut headers = REQUIRED.to_vec();
      headers.remove(missing);
      assert_eq!(
        s.http_callout(0, callout("c", &headers, "")),
        Err(HttpCalloutError::MissingRequiredHeaders)
      );
    }
    let authority = [(":method", "GET"), (":path", "/"), (":authority", "b")];
    assert_eq!(s.http_callout(0, callout("c", &authority, "")), Ok(1));
    assert!(s.callouts[0].headers.get(b"content-length").is_none());
  }

  #[test]
  fn callout_requests_are_built_as_envoy_builds_them() {
    let mut s = StreamState::default();
    let mut headers = REQUIRED.to_vec();
    headers.extend([("X-A", "1"), ("host", "b"), ("x-a", "2")]);
    assert_eq!(s.http_callout(2, callout("c", &headers, "body")), Ok(1));
    let request = &s.callouts[0];
    assert_eq!((request.filter, request.callout_id), (2, 1));
    assert_eq!((request.cluster.as_str(), request.timeout_ms), ("c", 7));
    assert_eq!(request.body, b"body");
    let entries: Vec<_> = request
      .headers
      .iter()
      .map(|(k, v)| {
        format!(
          "{}={}",
          String::from_utf8_lossy(k),
          String::from_utf8_lossy(v)
        )
      })
      .collect();
    assert_eq!(
      entries,
      vec![
        ":method=POST",
        ":path=/x",
        ":authority=a,b",
        "x-a=1",
        "x-a=2",
        "content-length=4"
      ]
    );
  }

  #[test]
  fn callout_ids_count_up_per_filter() {
    let mut s = StreamState::default();
    let ids: Vec<_> = [0, 1, 0, 0, 1]
      .into_iter()
      .map(|filter| s.http_callout(filter, callout("c", &REQUIRED, "")).unwrap())
      .collect();
    assert_eq!(ids, vec![1, 1, 2, 3, 2]);
  }

  #[test]
  fn http_streams_share_callout_ids_and_leave_framing_to_the_codec() {
    let mut s = StreamState::default();
    assert_eq!(s.http_callout(0, callout("c", &REQUIRED, "")), Ok(1));
    assert_eq!(
      s.start_http_stream(0, callout("c", &REQUIRED, "body"), false),
      Ok(2)
    );
    assert_eq!(
      s.start_http_stream(1, callout("c", &REQUIRED, ""), true),
      Ok(1)
    );
    assert_eq!(
      (s.callouts[0].stream, s.callouts[1].stream),
      (None, Some(false))
    );
    assert_eq!(s.callouts[2].stream, Some(true));
    assert!(s.callouts[1].headers.get(b"content-length").is_none());
    assert_eq!(s.callouts[1].body, b"body");
    assert_eq!(s.http_streams, vec![(0, 2), (1, 1)]);
    let missing = [(":method", "GET"), ("host", "h")];
    assert_eq!(
      s.start_http_stream(0, callout("c", &missing, ""), true),
      Err(HttpCalloutError::MissingRequiredHeaders)
    );
    assert_eq!(s.http_streams.len(), 2);
  }

  #[test]
  fn only_live_http_streams_of_the_filter_take_data_trailers_and_resets() {
    let mut s = StreamState::default();
    let id = s
      .start_http_stream(0, callout("c", &REQUIRED, ""), false)
      .unwrap();
    assert!(s.http_stream_send_data(0, id, b"a", false));
    assert!(s.http_stream_send_data(0, id, b"", true));
    assert!(s.http_stream_send_trailers(0, id, vec![(b"X-T".to_vec(), b"1".to_vec())]));
    // Another filter's stream with the same ID, and an unknown ID.
    assert!(!s.http_stream_send_data(1, id, b"a", false));
    assert!(!s.http_stream_send_trailers(0, id + 1, Vec::new()));
    s.reset_http_stream(1, id);
    s.reset_http_stream(0, id);
    s.reset_http_stream(0, id);
    assert!(!s.http_stream_send_data(0, id, b"a", false));
    assert!(!s.http_stream_live(0, id));
    let mut trailers = HeaderMap::new();
    trailers.add(b"x-t", b"1");
    assert_eq!(
      s.http_stream_ops,
      vec![
        HttpStreamOp::Data {
          filter: 0,
          stream_id: id,
          data: b"a".to_vec(),
          end_stream: false
        },
        HttpStreamOp::Data {
          filter: 0,
          stream_id: id,
          data: Vec::new(),
          end_stream: true
        },
        HttpStreamOp::Trailers {
          filter: 0,
          stream_id: id,
          trailers
        },
        HttpStreamOp::Reset {
          filter: 0,
          stream_id: id
        },
      ]
    );
    // A stream that ended is no longer live.
    let id = s
      .start_http_stream(0, callout("c", &REQUIRED, ""), true)
      .unwrap();
    assert!(s.end_http_stream(0, id));
    assert!(!s.end_http_stream(0, id));
    s.reset_http_stream(0, id);
    assert_eq!(s.http_stream_ops.len(), 4);
  }

  #[test]
  fn callouts_need_a_cluster_with_hosts() {
    use crate::downstream::tests::FakeConnection;
    let mut connection = FakeConnection {
      missing_clusters: vec!["gone".to_string()],
      host_counts: [
        ("empty".to_string(), vec![(0, 0, 0), (0, 0, 0)]),
        ("backup".to_string(), vec![(0, 0, 0), (2, 0, 0)]),
        ("unhealthy".to_string(), vec![(1, 0, 0)]),
      ]
      .into(),
      ..Default::default()
    };
    crate::downstream::scoped(&mut connection, || {
      let mut s = StreamState::default();
      let mut send = |cluster| s.http_callout(0, callout(cluster, &REQUIRED, ""));
      assert_eq!(send("gone"), Err(HttpCalloutError::ClusterNotFound));
      assert_eq!(send("empty"), Err(HttpCalloutError::CannotCreateRequest));
      assert_eq!(send("backup"), Ok(1));
      assert_eq!(send("unhealthy"), Ok(2));
      // A cluster without priorities to count is left to the connection.
      assert_eq!(send("unknown"), Ok(3));
      let mut start = |cluster| {
        let mut c = callout(cluster, &REQUIRED, "");
        c.skip_internal = true;
        s.start_http_stream(0, c, true)
      };
      assert_eq!(start("gone"), Err(HttpCalloutError::ClusterNotFound));
      assert_eq!(start("empty"), Err(HttpCalloutError::CannotCreateRequest));
      assert_eq!(start("backup"), Ok(4));
      assert_eq!(s.http_streams, vec![(0, 4)]);
      assert_eq!(
        s.refused_callouts,
        [("empty".to_string(), true), ("empty".to_string(), false)],
        "the async client's router answers them, charging the cluster"
      );
    });
  }

  #[test]
  fn override_hosts_are_ip_addresses_with_optional_ports() {
    for host in [
      "10.0.0.1",
      "10.0.0.1:80",
      "10.0.0.1: 80",
      "10.0.0.1:+80",
      "[::1]",
      "[::1]:443",
      "::",
      "2001:db8::ff",
    ] {
      assert!(is_ip_authority(host), "{host}");
    }
    for host in [
      "",
      "example.com",
      "example.com:80",
      "10.0.0.1:",
      "10.0.0.1:65536",
      "10.0.0.1:x",
      "010.0.0.1",
      "10.0.0",
      "[10.0.0.1]:80:80",
      "[::1",
      // The `1` is taken as a port, as Envoy takes it.
      "::1",
    ] {
      assert!(!is_ip_authority(host), "{host}");
    }
    let mut state = StreamState::default();
    state.set_upstream_override_host("10.0.0.1:80", true);
    state.set_upstream_override_host("backend:80", false);
    assert_eq!(
      state.upstream_override_host,
      Some(("backend:80".to_string(), false))
    );
  }

  fn reply(status: u32) -> LocalReplyRequest {
    LocalReplyRequest {
      mutations: None,
      remove_headers: Vec::new(),
      status,
      headers: vec![],
      body: vec![],
      details: String::new(),
      grpc_status: None,
    }
  }

  #[test]
  fn header_maps_by_kind() {
    let mut s = StreamState::default();
    assert!(s.headers(HeaderKind::RequestHeaders).is_none());
    s.request_headers = Some(HeaderMap::new());
    s.response_trailers = Some(HeaderMap::new());
    assert!(s.headers(HeaderKind::RequestHeaders).is_some());
    assert!(s.headers(HeaderKind::RequestTrailers).is_none());
    assert!(s.headers(HeaderKind::ResponseHeaders).is_none());
    assert!(s.headers_mut(HeaderKind::ResponseTrailers).is_some());
    assert!(s.headers_mut(HeaderKind::RequestTrailers).is_none());
  }

  #[test]
  fn first_local_reply_wins() {
    let mut s = StreamState::default();
    s.request_local_reply(reply(403));
    s.request_local_reply(reply(500));
    assert_eq!(s.local_reply.as_ref().unwrap().status, 403);
  }

  #[test]
  fn stream_control_blocked_in_local_reply_hook_and_after_completion() {
    let mut s = StreamState {
      in_local_reply_hook: true,
      ..Default::default()
    };
    s.request_local_reply(reply(403));
    s.request_continue(Direction::Decode, 0);
    assert!(s.local_reply.is_none());
    assert!(s.continue_requests.is_empty());

    let mut s = StreamState {
      completed: true,
      ..Default::default()
    };
    s.request_continue(Direction::Encode, 1);
    assert!(s.continue_requests.is_empty());

    let mut s = StreamState::default();
    s.request_continue(Direction::Encode, 1);
    s.request_resume(
      Direction::Decode,
      0,
      Resume::Data(b"a".to_vec().into(), true),
    );
    assert_eq!(
      s.continue_requests,
      vec![
        (Direction::Encode, 1, Resume::Continue),
        (
          Direction::Decode,
          0,
          Resume::Data(b"a".to_vec().into(), true)
        ),
      ]
    );
  }

  #[test]
  fn only_a_graceful_go_away_is_allowed_once_the_stream_cannot_be_reset() {
    for blocked in [
      StreamState {
        in_local_reply_hook: true,
        ..Default::default()
      },
      StreamState {
        completed: true,
        ..Default::default()
      },
    ] {
      let mut s = blocked;
      s.reset_stream();
      s.send_go_away(false);
      s.send_response(ResponseFrame::Data(Vec::new(), true));
      assert!(!s.reset_requested && s.go_away.is_none() && s.sent_response.is_empty());
      s.send_go_away(true);
      assert_eq!(s.go_away, Some(true));
      assert!(!s.reset_requested);
    }
  }

  #[test]
  fn a_stream_is_recreated_only_once_the_request_is_in_and_before_the_response() {
    let mut s = StreamState::default();
    assert!(!s.recreate_stream(None));
    s.info.timing.last_downstream_rx = Some(1);
    let mut response = HeaderMap::new();
    response.add(b":status", b"302");
    assert!(s.recreate_stream(Some(response.clone())));
    assert!(!s.recreate_stream(None));
    assert_eq!(s.recreate, Some(Some(response)));
    for mut blocked in [
      StreamState {
        completed: true,
        ..Default::default()
      },
      StreamState {
        in_local_reply_hook: true,
        ..Default::default()
      },
      StreamState::default(),
    ] {
      blocked.info.timing.last_downstream_rx = Some(1);
      if !blocked.completed && !blocked.in_local_reply_hook {
        blocked.info.timing.first_downstream_tx = Some(2);
      }
      assert!(!blocked.recreate_stream(None));
      assert!(blocked.recreate.is_none());
    }
  }

  #[test]
  fn the_first_go_away_wins_and_one_at_once_resets_the_stream() {
    let mut s = StreamState::default();
    s.send_go_away(false);
    s.send_go_away(true);
    assert_eq!((s.go_away, s.reset_requested), (Some(false), true));

    let mut s = StreamState {
      go_away_sent: true,
      ..Default::default()
    };
    s.send_go_away(false);
    assert_eq!((s.go_away, s.reset_requested), (None, false));
  }

  #[test]
  fn the_route_only_raises_the_buffer_limit() {
    use envoy_types::pb::envoy::config::route::v3::route::Action;
    use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
    use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
    use envoy_types::pb::envoy::config::route::v3::{
      Route,
      RouteAction,
      RouteConfiguration,
      RouteMatch,
      VirtualHost,
    };
    use envoy_types::pb::google::protobuf::UInt64Value;
    let route = |path: &str, limit: Option<u64>| {
      crate::with(|r: &mut Route| {
        r.r#match = Some(crate::with(|m: &mut RouteMatch| {
          m.path_specifier = Some(PathSpecifier::Path(path.to_string()))
        }));
        r.action = Some(Action::Route(crate::with(|a: &mut RouteAction| {
          a.cluster_specifier = Some(ClusterSpecifier::Cluster("c".to_string()))
        })));
        r.request_body_buffer_limit = limit.map(|v| crate::with(|w: &mut UInt64Value| w.value = v));
      })
    };
    let rc = crate::with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
        vh.name = "vh".to_string();
        vh.domains = vec!["*".to_string()];
        vh.routes = vec![
          route("/big", Some(5000)),
          route("/small", Some(10)),
          route("/max", Some(u64::MAX)),
          route("/none", None),
        ];
      })];
    });
    let table = Arc::new(RouteTable::new(&rc).unwrap());
    let limit = |path: &str, initial: u64| {
      let mut h = HeaderMap::new();
      h.add(b":authority", b"a");
      h.add(b":path", path.as_bytes());
      h.add(b":method", b"GET");
      h.add(b"x-forwarded-proto", b"http");
      let mut s = StreamState {
        request_headers: Some(h),
        buffer_limit: initial,
        ..Default::default()
      };
      s.set_route_table(table.clone(), 0, ConnectionMatch::default());
      s.buffer_limit
    };
    assert_eq!(limit("/big", 1024), 5000);
    assert_eq!(limit("/small", 1024), 1024);
    assert_eq!(limit("/small", 0), 10);
    assert_eq!(limit("/max", 1024), 1024);
    assert_eq!(limit("/none", 1024), 1024);
    assert_eq!(limit("/nothing", 1024), 1024);

    let mut h = HeaderMap::new();
    h.add(b":authority", b"a");
    h.add(b":path", b"/none");
    h.add(b"x-forwarded-proto", b"http");
    let mut s = StreamState {
      request_headers: Some(h),
      buffer_limit: 1024,
      ..Default::default()
    };
    s.set_route_table(table, 0, ConnectionMatch::default());
    s.request_headers.as_mut().unwrap().set(b":path", b"/big");
    s.clear_route_cache();
    assert_eq!(s.buffer_limit, 1024);
    s.route();
    assert_eq!(s.buffer_limit, 5000);
  }

  #[test]
  fn each_pick_of_the_route_is_counted_and_timed() {
    use envoy_types::pb::envoy::config::route::v3::{RouteConfiguration, VirtualHost};
    use std::sync::atomic::{AtomicU64, Ordering};
    let rc = crate::with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
        vh.name = "vh".to_string();
        vh.domains = vec!["*".to_string()];
      })];
    });
    let table = Arc::new(RouteTable::new(&rc).unwrap());
    let state = |headers: bool| {
      let ticks = Arc::new(AtomicU64::new(0));
      let mut h = HeaderMap::new();
      h.add(b":authority", b"a");
      h.add(b":path", b"/");
      StreamState {
        request_headers: headers.then_some(h),
        info: Info {
          monotonic: Some(Arc::new(move || ticks.fetch_add(1_500, Ordering::Relaxed))),
          ..Default::default()
        },
        ..Default::default()
      }
    };
    let resolutions = |s: &StreamState| {
      let view = s.info.view();
      (view.route_resolutions, view.route_resolution_ns)
    };

    let mut s = state(true);
    s.set_route_table(table.clone(), 0, ConnectionMatch::default());
    assert_eq!(resolutions(&s), (1, 1_500));
    s.route();
    assert_eq!(resolutions(&s), (1, 1_500), "a cached route is not picked");
    s.clear_route_cache();
    assert_eq!(
      resolutions(&s),
      (1, 1_500),
      "a cleared route is picked when asked for"
    );
    s.route();
    assert_eq!(resolutions(&s), (2, 3_000));
    let headers = s.request_headers.clone().unwrap();
    s.reroute(&headers);
    assert_eq!(resolutions(&s), (3, 4_500));

    let mut s = state(false);
    s.set_route_table(table, 0, ConnectionMatch::default());
    s.clear_route_cache();
    s.route();
    assert_eq!(
      resolutions(&s),
      (0, 0),
      "without request headers nothing is picked"
    );

    let mut s = state(true);
    s.clear_route_cache();
    s.route();
    assert_eq!(
      resolutions(&s),
      (0, 0),
      "without a route table nothing is picked"
    );
  }

  #[test]
  fn refreshing_the_cluster_skips_those_picked_until_the_route_is_picked_again() {
    use envoy_types::pb::envoy::config::route::v3::route::Action;
    use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
    use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
    use envoy_types::pb::envoy::config::route::v3::weighted_cluster::ClusterWeight;
    use envoy_types::pb::envoy::config::route::v3::{
      Route,
      RouteAction,
      RouteConfiguration,
      RouteMatch,
      VirtualHost,
      WeightedCluster,
    };
    use envoy_types::pb::google::protobuf::UInt32Value;
    let route = |path: &str, clusters: ClusterSpecifier| {
      crate::with(|r: &mut Route| {
        r.r#match = Some(crate::with(|m: &mut RouteMatch| {
          m.path_specifier = Some(PathSpecifier::Prefix(path.to_string()))
        }));
        r.action = Some(Action::Route(crate::with(|a: &mut RouteAction| {
          a.cluster_specifier = Some(clusters)
        })));
      })
    };
    let weighted = ClusterSpecifier::WeightedClusters(crate::with(|w: &mut WeightedCluster| {
      w.clusters = ["a", "b", "c"]
        .iter()
        .map(|n| {
          crate::with(|c: &mut ClusterWeight| {
            c.name = n.to_string();
            c.weight = Some(crate::with(|v: &mut UInt32Value| v.value = 1));
          })
        })
        .collect();
    }));
    let rc = crate::with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
        vh.name = "vh".to_string();
        vh.domains = vec!["*".to_string()];
        vh.routes = vec![
          route(
            "/header",
            ClusterSpecifier::ClusterHeader("x-cluster".to_string()),
          ),
          route("/", weighted),
        ];
      })];
    });
    let table = Arc::new(RouteTable::new(&rc).unwrap());
    let stream = |path: &[u8]| {
      let mut h = HeaderMap::new();
      h.add(b":authority", b"a");
      h.add(b":path", path);
      h.add(b"x-forwarded-proto", b"http");
      h.add(b"x-cluster", b"first");
      let mut s = StreamState {
        request_headers: Some(h),
        ..Default::default()
      };
      s.set_route_table(table.clone(), 0, ConnectionMatch::default());
      s
    };
    let cluster = |s: &mut StreamState| s.route().and_then(|r| r.cluster()).map(str::to_string);

    let mut s = stream(b"/");
    let mut picks = vec![cluster(&mut s)];
    for _ in 0 .. 3 {
      s.refresh_route_cluster();
      picks.push(cluster(&mut s));
    }
    assert_eq!(picks, ["a", "b", "c", "a"].map(|c| Some(c.to_string())));
    s.refresh_route_cluster();
    s.clear_route_cache();
    s.refresh_route_cluster();
    assert_eq!(cluster(&mut s).as_deref(), Some("a"));
    s.refresh_route_cluster();
    assert_eq!(cluster(&mut s).as_deref(), Some("b"));

    let mut s = stream(b"/header");
    s.request_headers
      .as_mut()
      .unwrap()
      .set(b"x-cluster", b"second");
    assert_eq!(cluster(&mut s).as_deref(), Some("first"));
    s.refresh_route_cluster();
    assert_eq!(cluster(&mut s).as_deref(), Some("second"));

    let mut s = StreamState::default();
    s.refresh_route_cluster();
    assert!(s.route().is_none());
  }

  #[test]
  fn a_local_reply_sets_the_response_code_its_rewrite_ends_with() {
    use envoy_types::pb::envoy::config::accesslog::v3::access_log_filter::FilterSpecifier;
    use envoy_types::pb::envoy::config::accesslog::v3::{AccessLogFilter, NotHealthCheckFilter};
    use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
      LocalReplyConfig as LocalReplyConfigProto,
      ResponseMapper,
    };
    use envoy_types::pb::google::protobuf::UInt32Value;
    let mut s = StreamState::default();
    let (mut code, mut body) = (503, Vec::new());
    s.rewrite_local_reply(&mut HeaderMap::new(), &mut code, &mut body, "d");
    assert_eq!(s.info.response_code, Some(503));

    let config = crate::with(|c: &mut LocalReplyConfigProto| {
      c.mappers = vec![crate::with(|m: &mut ResponseMapper| {
        m.filter = Some(crate::with(|f: &mut AccessLogFilter| {
          f.filter_specifier = Some(FilterSpecifier::NotHealthCheckFilter(
            NotHealthCheckFilter::default(),
          ))
        }));
        m.status_code = Some(crate::with(|v: &mut UInt32Value| v.value = 410));
      })]
    });
    s.local_reply_config = Some(Arc::new(LocalReplyConfig::new(&config).unwrap()));
    s.rewrite_local_reply(&mut HeaderMap::new(), &mut code, &mut body, "d");
    assert_eq!((code, s.info.response_code), (410, Some(410)));
  }

  #[test]
  fn the_virtual_host_stays_known_when_none_of_its_routes_match() {
    use envoy_types::pb::envoy::config::route::v3::route::Action;
    use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
    use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
    use envoy_types::pb::envoy::config::route::v3::{
      Route,
      RouteAction,
      RouteConfiguration,
      RouteMatch,
      VirtualHost,
    };
    let rc = crate::with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
        vh.name = "vh".to_string();
        vh.domains = vec!["a".to_string()];
        vh.routes = vec![crate::with(|r: &mut Route| {
          r.name = "r".to_string();
          r.r#match = Some(crate::with(|m: &mut RouteMatch| {
            m.path_specifier = Some(PathSpecifier::Prefix("/x".to_string()))
          }));
          r.action = Some(Action::Route(crate::with(|a: &mut RouteAction| {
            a.cluster_specifier = Some(ClusterSpecifier::Cluster("c".to_string()))
          })));
        })];
      })];
    });
    let table = Arc::new(RouteTable::new(&rc).unwrap());
    let stream = |authority: &[u8], path: &[u8]| {
      let mut h = HeaderMap::new();
      h.add(b":authority", authority);
      h.add(b":path", path);
      h.add(b"x-forwarded-proto", b"http");
      let mut s = StreamState {
        request_headers: Some(h),
        ..Default::default()
      };
      s.set_route_table(table.clone(), 0, ConnectionMatch::default());
      s
    };
    let names = |s: &StreamState| {
      let info = s.route_info();
      // The shared names are the info's.
      let (route, cluster) = s.shared_route_names();
      assert_eq!(route.as_deref(), info.route_name);
      assert_eq!(cluster.as_deref(), info.cluster);
      (
        info.virtual_host_name.map(str::to_string),
        info.route_name.map(str::to_string),
      )
    };
    let mut s = stream(b"a", b"/x");
    assert_eq!(names(&s), (Some("vh".to_string()), Some("r".to_string())));
    assert_eq!(s.shared_route_names().1.as_deref(), Some("c"));
    s.info.cluster_not_found = true;
    assert_eq!(names(&s), (Some("vh".to_string()), Some("r".to_string())));
    assert_eq!(s.shared_route_names().1, None);
    s.info.cluster_not_found = false;
    s.request_headers.as_mut().unwrap().set(b":path", b"/y");
    s.clear_route_cache();
    assert!(s.route().is_none());
    assert_eq!(names(&s), (Some("vh".to_string()), None));
    s.request_headers.as_mut().unwrap().set(b":authority", b"b");
    s.reroute(&s.request_headers.clone().unwrap());
    assert_eq!(names(&s), (None, None));
    assert_eq!(names(&StreamState::default()), (None, None));
  }
}
