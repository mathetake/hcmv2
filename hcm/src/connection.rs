//! One downstream connection: decodes requests, runs them through the filter chain, sends them
//! upstream and runs the responses back. It is sans-IO; the network filter applies the returned
//! [`Action`]s.

use crate::access_log::AccessLog;
use crate::body::Body;
use crate::codec::http1::{ClientEvent, Http1Client, Http1Server, Http1Settings};
use crate::codec::http2::{Http2Session, Http2Settings, StreamEnd};
use crate::codec::stream::{DownstreamCodec, StreamCodec};
use crate::codec::upstream::UpstreamCodec;
use crate::codec::{
  reason_phrase,
  request_line,
  CodecError,
  ServerEvent,
  StreamId,
  UnderscoreAction,
};
use crate::config::{AccessLogFlush, ServerHeader, TimeoutSettings};
use crate::downstream::HttpProtocol;
use crate::filter::HttpFilterFactory;
use crate::filter_chain::{ChainOutput, FilterChain};
use crate::format::{StreamInfo, UpstreamHost};
use crate::headers::{HeaderMap, NO_HEADERS};
use crate::local_reply::LocalReplyConfig;
use crate::path::{self, PathAction, PathSettings};
use crate::request_headers::{self, DownstreamConnection, HeaderSettings};
use crate::response_flags::ResponseFlag;
use crate::router::hash::HashInput;
use crate::router::internal_redirect::RedirectState;
use crate::router::{
  self,
  ConnectionMatch,
  Decision,
  ResetReason,
  RetryHostSelection,
  RetryState,
  RetryStatus,
  RouteTable,
  RouterSettings,
  Routes,
  Selected,
  StatNames,
  StreamDuration,
  Timeouts,
};
use crate::scheduler::{FilterEvent, FilterEvents};
use crate::spare::Kept;
use crate::stats::{Stat, Stats};
use crate::stream::{Info, LocalReplyRequest, StreamState, TryLog, UpstreamTry};
use crate::timers::Wake;
use crate::upgrade::{self, UpgradeConfig};
use envoy_types::pb::envoy::data::accesslog::v3::AccessLogType;
use std::net::SocketAddr;
use std::sync::Arc;

mod callout;
mod flow;
mod router_stats;
mod shadow;
pub use router_stats::{ClusterStat, HostStat, RouteStat, RouterStat};
use shadow::ShadowRequest;

/// The HCM's `DrainCloseRampFactor`: a response drains the connection with a probability that
/// grows over this part of the drain time.
pub const DRAIN_CLOSE_RAMP_FACTOR: f64 = 0.5;
/// The HCM's `ProactiveDrainWindowStart`: the part of the drain time after which a connection
/// drains on its own.
pub const PROACTIVE_DRAIN_WINDOW_START: f64 = 2.0 / 3.0;
/// How many responses Envoy's HTTP/1 codec lets wait to be written as a request begins
/// (`kMaxOutboundResponses`).
const MAX_OUTBOUND_RESPONSES: usize = 2;
/// The details of a stream that began with too many responses waiting to be written.
const RESPONSE_FLOOD_DETAILS: &str = "codec_error:Too_many_responses_queued.";
/// The details `handleCodecOverloadError` gives at `http2_server_go_away_and_close_on_dispatch`.
pub const GO_AWAY_AND_CLOSE_DETAILS: &str =
  "overload_error:Load_shed_point_http2_server_go_away_and_close_on_dispatch_triggered";

/// Time and identifiers, injectable for tests.
pub trait Environment: Send + Sync {
  fn now_millis(&self) -> u64;
  /// A monotonic clock in milliseconds, for timers.
  fn monotonic_millis(&self) -> u64;
  /// The monotonic clock in nanoseconds, for the timings of access logs.
  fn monotonic_nanos(&self) -> u64 {
    self.monotonic_millis().saturating_mul(1_000_000)
  }
  fn http_date(&self) -> Text;
  fn request_id(&self) -> Text;
  /// A random value for each stream, as Envoy's stream ID.
  fn random(&self) -> u64;
}

/// A short text, such as a date or a request ID, which needs no allocation.
pub type Text = smallvec::SmallVec<[u8; 40]>;

pub struct SystemEnvironment;

impl Environment for SystemEnvironment {
  fn now_millis(&self) -> u64 {
    crate::clock::wall_millis()
  }

  fn monotonic_millis(&self) -> u64 {
    crate::clock::monotonic().as_millis() as u64
  }

  fn monotonic_nanos(&self) -> u64 {
    crate::clock::monotonic().as_nanos() as u64
  }

  fn http_date(&self) -> Text {
    cached_http_date(self.now_millis() / 1000)
  }

  fn request_id(&self) -> Text {
    let mut id = [0; uuid::fmt::Hyphenated::LENGTH];
    uuid::Builder::from_random_bytes(random_bytes())
      .into_uuid()
      .hyphenated()
      .encode_lower(&mut id);
    Text::from_slice(&id)
  }

  fn random(&self) -> u64 {
    u64::from_ne_bytes(random_bytes::<8>())
  }
}

/// `N` random bytes from a buffer a thread fills with 1 KiB at a time, as Envoy's
/// `RandomGeneratorImpl` does, so that a request does not make a system call for them.
fn random_bytes<const N: usize>() -> [u8; N] {
  const POOL: usize = 1024;
  struct Pool {
    bytes: [u8; POOL],
    used: usize,
  }
  thread_local! {
    static POOL_OF_THREAD: std::cell::RefCell<Pool> =
      const { std::cell::RefCell::new(Pool { bytes: [0; POOL], used: POOL }) };
  }
  POOL_OF_THREAD.with_borrow_mut(|p| {
    if p.used + N > POOL {
      ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut p.bytes)
        .expect("the system's random source");
      p.used = 0;
    }
    let mut out = [0; N];
    out.copy_from_slice(&p.bytes[p.used .. p.used + N]);
    p.used += N;
    out
  })
}


#[derive(Clone)]
pub struct Settings {
  pub server_name: String,
  pub server_header: ServerHeader,
  pub headers: HeaderSettings,
  pub path: PathSettings,
  pub max_request_headers_count: usize,
  pub max_request_headers_bytes: usize,
  pub headers_with_underscores: UnderscoreAction,
  /// 0 for no limit.
  pub max_requests_per_connection: u32,
  pub router: RouterSettings,
  pub timeouts: TimeoutSettings,
  /// `upgrade_configs`.
  pub upgrades: Vec<UpgradeConfig>,
  pub tracing: Option<crate::tracing::TracingConfig>,
  pub local_reply: Option<Arc<LocalReplyConfig>>,
  pub access_logs: Vec<Arc<AccessLog>>,
  /// The router's `upstream_log`.
  pub upstream_logs: Vec<Arc<AccessLog>>,
  /// The upstream logs of the routers of `upgrade_filters`, in its order.
  pub upgrade_upstream_logs: Vec<Vec<Arc<AccessLog>>>,
  /// `http_protocol_options`.
  pub http1: Http1Settings,
  /// `http2_protocol_options`.
  pub http2: crate::codec::http2::Http2Settings,
  pub codec_type: crate::multiplex::CodecType,
  pub proxy_100_continue: bool,
  pub proxy_status: Option<crate::proxy_status::ProxyStatus>,
  /// `early_header_mutation_extensions`.
  pub early_header_mutations: router::mutation::HeaderMutationRules,
  pub access_log_flush: AccessLogFlush,
  pub stats: Stats,
  pub overload: crate::overload::Overload,
}

impl Default for Settings {
  fn default() -> Self {
    Self {
      server_name: "envoy".to_string(),
      server_header: ServerHeader::default(),
      headers: HeaderSettings::default(),
      path: PathSettings::default(),
      max_request_headers_count: 100,
      max_request_headers_bytes: 60 * 1024,
      headers_with_underscores: UnderscoreAction::Allow,
      max_requests_per_connection: 0,
      router: RouterSettings::default(),
      timeouts: TimeoutSettings::default(),
      upgrades: Vec::new(),
      tracing: None,
      local_reply: None,
      access_logs: Vec::new(),
      upstream_logs: Vec::new(),
      upgrade_upstream_logs: Vec::new(),
      http1: Http1Settings::default(),
      http2: Default::default(),
      codec_type: Default::default(),
      proxy_100_continue: false,
      proxy_status: None,
      early_header_mutations: Default::default(),
      access_log_flush: AccessLogFlush::default(),
      stats: Stats::default(),
      overload: Default::default(),
    }
  }
}

/// A write this big is kept as it is rather than copied into the one before it.
const MERGE_LIMIT: usize = 4096;

/// Whether `bytes` is copied into the write `into` before it: a small write goes into one that is
/// small too, or that has the room for it, so that a big write is never grown.
pub(crate) fn merges(into: &[u8], capacity: usize, bytes: &[u8]) -> bool {
  bytes.len() < MERGE_LIMIT && (into.len() < MERGE_LIMIT || capacity - into.len() >= bytes.len())
}


pub struct Shared {
  pub settings: Settings,
  pub routes: Routes,
  pub filters: Vec<ConfiguredFilter>,
  /// The filters that upgrade configs have for their types instead of `filters`.
  pub upgrade_filters: Vec<(String, Vec<ConfiguredFilter>)>,
  pub env: Arc<dyn Environment>,
  /// The clocks and random numbers of `env`, which every connection shares.
  pub numbers: std::sync::OnceLock<[crate::stream::Numbers; 3]>,
}

/// An entry of `http_filters`.
pub struct ConfiguredFilter {
  /// The filter's configured name, which routes refer to it by.
  pub name: Arc<str>,
  /// Created only for the routes that enable it.
  pub disabled: bool,
  pub factory: Box<dyn HttpFilterFactory>,
}

/// Identifies an attempt to get an upstream connection, and the connection it gets.
pub type UpstreamId = u64;

/// The boxes of connect options a worker keeps, as many as a burst of its streams may ask for.
const SPARE_CONNECT_OPTIONS: usize = 128;

thread_local! {
  /// The boxes of connect options that were carried out or dropped, for the next ones.
  static CONNECT_OPTIONS: crate::spare::Spares<ConnectOptions> =
    const { crate::spare::Spares::new(SPARE_CONNECT_OPTIONS) };
}

/// The boxes of HTTP/1 connections a worker keeps, as many as a burst of new connections takes.
const SPARE_CONNECTIONS: usize = 32;

thread_local! {
  /// The boxes of HTTP/1 connections that went, or that HTTP/2 took over, for the next ones.
  static CONNECTION_BOXES: crate::spare::Spares<Connection> =
    const { crate::spare::Spares::new(SPARE_CONNECTIONS) };
}

impl crate::spare::Spare for Connection {
  fn spares() -> &'static std::thread::LocalKey<crate::spare::Spares<Self>> {
    &CONNECTION_BOXES
  }
}

impl crate::spare::Spare for ConnectOptions {
  fn spares() -> &'static std::thread::LocalKey<crate::spare::Spares<Self>> {
    &CONNECT_OPTIONS
  }
}

/// `options` in a box, one of those this worker kept if there is one.
pub fn boxed_connect_options(options: ConnectOptions) -> Kept<ConnectOptions> {
  Kept::new(options)
}

/// The options of `options`, whose box this worker keeps.
pub fn unboxed_connect_options(options: Kept<ConnectOptions>) -> ConnectOptions {
  options.into_inner()
}

/// How an upstream connection is had: how the load balancer picks the host, as the router's load
/// balancer context does, and from which connection pool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectOptions {
  /// The hash key for load balancers that hash.
  pub hash_key: Option<u64>,
  /// The hosts of a retry's earlier tries to skip, and whether to skip canary hosts.
  pub retry: RetryHostSelection,
  /// The serialized `envoy.lb` metadata the subset load balancer matches hosts with.
  pub metadata_match: Option<Vec<u8>>,
  /// Whether to use the high priority connection pools.
  pub high_priority: bool,
  /// The serialized `envoy.lb` metadata of the request's dynamic metadata, which merges over the
  /// downstream connection's.
  pub request_metadata_match: Option<Vec<u8>>,
  /// The host a filter asked the first try to go to, and whether only that host will do.
  pub override_host: Option<(String, bool)>,
  /// Whether the upstream's end of stream half-closes the connection, as a TCP tunnel's does.
  pub half_close: bool,
  /// The ALPN protocol an upstream TLS handshake offers unless the cluster sets its own, as an
  /// HTTP connection pool offers its protocol's; none for a tunnel. It also keeps the connections
  /// of the two HTTP versions apart in the cluster's pool.
  pub alpn: Option<&'static str>,
  /// The server name (SNI) of the upstream TLS handshake, and the name its certificate is verified
  /// against, which the cluster's `auto_sni` and `auto_san_validation` take from the request.
  pub server_name: Option<String>,
  pub verify_san: Option<String>,
  /// The retry priority of the request, which determines the priority load the load balancer
  /// picks the host of a retry with.
  pub retry_priority: Option<u64>,
}

impl ConnectOptions {
  /// Streams of one HTTP/2 connection can share an upstream connection got with these options.
  pub fn shareable(&self) -> bool {
    self.retry == RetryHostSelection::default()
      && self.override_host.is_none()
      && !self.half_close
      && self.retry_priority.is_none()
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
  /// Get a connection to a host of the cluster. Report the host with
  /// [`Connection::on_upstream_host`], and the outcome with [`Connection::on_upstream_ready`],
  /// [`Connection::on_upstream_pending`] or [`Connection::on_upstream_failure`].
  UpstreamConnect {
    id: UpstreamId,
    cluster: Arc<str>,
    options: Kept<ConnectOptions>,
  },
  /// Bytes for the ready upstream connection.
  Upstream { id: UpstreamId, bytes: Body },
  /// Return the idle upstream connection to the pool for reuse.
  UpstreamRelease(UpstreamId),
  /// Return the idle HTTP/2 upstream connection to the pool with its session, which
  /// [`Connection::take_parked`] gives, for the next stream to resume with
  /// [`Connection::on_upstream_ready_with`]. Close it if the session cannot go with it.
  UpstreamPark(UpstreamId),
  /// Close the upstream connection, or stop getting it.
  UpstreamClose(UpstreamId),
  /// Close the writing side of the ready upstream connection after the bytes before.
  UpstreamHalfClose(UpstreamId),
  /// Bytes for the downstream connection.
  Downstream(Body),
  /// Close the downstream connection after flushing. A `delayed` close, used after an error reply,
  /// also waits for the peer to close first, up to the delayed close timeout, so that it reads
  /// the reply instead of a reset.
  Close { delayed: bool },
  /// Close the downstream connection at once, without flushing, for `reason`.
  Abort { reason: &'static str },
  /// Call [`Connection::on_timer`] with `token` after `ms` milliseconds.
  SetTimer { token: u64, ms: u64 },
  /// The timer `token` no longer matters; it need not fire.
  CancelTimer(u64),
  /// Report a result to the outlier detection of the upstream connection's host, as the router
  /// reports each try's. `status` is the HTTP status of the result, or 0 for none.
  Outlier {
    id: UpstreamId,
    result: OutlierResult,
    status: u32,
  },
  /// Fail the active health check of the upstream connection's host at once, as the router does
  /// for a response with `x-envoy-immediate-health-check-fail`.
  HostUnhealthy(UpstreamId),
  /// Charge the router's stats that Envoy keeps.
  RouterStat(RouterStat),
  /// Stop reading from the ready upstream connection, or undo a stop. Releasing or closing the
  /// connection undoes them all.
  UpstreamReadDisable { id: UpstreamId, disable: bool },
  /// Stop reading from the downstream connection, or undo a stop.
  DownstreamReadDisable(bool),
}

/// The results the router reports to outlier detection, `Upstream::Outlier::Result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutlierResult {
  /// `LocalOriginTimeout`.
  Timeout,
  /// `LocalOriginConnectFailed`: the connection failed, or broke before the response ended.
  ConnectFailed,
  /// `LocalOriginConnectSuccess`.
  ConnectSuccess,
  /// `ExtOriginRequestFailed`: a 5xx response.
  RequestFailed,
  /// `ExtOriginRequestSuccess`.
  RequestSuccess,
  /// `ExtOriginRequestDegraded`: a response with `x-envoy-degraded`.
  RequestDegraded,
}

/// The timers a connection runs, as Envoy's router and HCM do with dispatcher timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Timer {
  /// The router's route timeout, `response_timeout_`.
  Route,
  /// The per-try timeout of the try on the upstream connection.
  PerTry(UpstreamId),
  /// The per-try idle timeout of the try on the upstream connection, which each read from it
  /// restarts.
  PerTryIdle(UpstreamId),
  /// The backoff before a retry.
  Retry,
  /// The HCM's stream idle timeout, `stream_idle_timer_`.
  StreamIdle,
  /// `request_timer_`, until the request is complete.
  Request,
  /// `request_header_timer_`, until the request headers are complete.
  RequestHeaders,
  /// `max_stream_duration_timer_`.
  StreamDuration,
  /// `connection_idle_timer_`, while the connection has no stream.
  ConnectionIdle,
  /// `connection_duration_timer_`.
  ConnectionDuration,
  /// `drain_timer_`: how long a draining connection stays open.
  Drain,
  /// `proactive_drain_timer_`: the connection drains on its own late in a drain sequence.
  ProactiveDrain,
  /// The route timeout of a mirror request.
  Shadow(UpstreamId),
  /// The route timeout of a filter's callout.
  Callout(UpstreamId),
  /// The per-try timeout of a filter's callout.
  CalloutPerTry(UpstreamId),
  /// The backoff of a filter's callout before its next try.
  CalloutRetry(UpstreamId),
  /// How long the connection keeps an HTTP stream its filter handed over.
  DetachedStream(UpstreamId),
  /// The `max_stream_duration_timer_` of the try on the upstream connection, from its connection
  /// on.
  UpstreamDuration(UpstreamId),
  /// `access_log_flush_timer_`: the stream is logged each time it fires.
  AccessLogFlush,
  /// `upstream_log_flush_timer_` of the try on the upstream connection: the try is logged each
  /// time it fires.
  UpstreamLog(UpstreamId),
}

/// Timers whose deadline moves with activity. Moving the deadline later leaves the armed timer
/// alone; when it fires early it is armed again for the rest.
const MOVING: [Timer; 2] = [Timer::StreamIdle, Timer::ConnectionIdle];

/// What the router does with a try's response headers, as `shouldRetryHeaders` decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadersRetry {
  No,
  Retried,
  /// The response would be retried, but the try was retried already or no retries are left.
  CouldNot,
}

/// The runtime key of the seconds in which a stream that ends with no response ended early.
pub const PREMATURE_RESET_MIN_STREAM_LIFETIME_SECONDS: &str =
  "overload.premature_reset_min_stream_lifetime_seconds";

/// Why an upstream connection could not be had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamFailure {
  ClusterNotFound,
  NoHealthyUpstream,
  Overflow,
  LocalConnectionFailure,
  RemoteConnectionFailure,
  Timeout,
  /// The request waited in the pool's pending queue past the cluster's `pending_rq_timeout`,
  /// which says nothing of the host.
  PendingTimeout,
}

enum Upstream {
  None,
  /// The request bytes wait for the connection.
  Connecting {
    id: UpstreamId,
    buffered: Vec<u8>,
    /// What waits after `buffered` from the first body piece on, and whether each is body.
    rest: Vec<(Body, bool)>,
    /// When the connection was asked for.
    asked: u64,
  },
  Ready {
    id: UpstreamId,
  },
}

impl Upstream {
  fn id(&self) -> Option<UpstreamId> {
    match self {
      Upstream::None => None,
      Upstream::Connecting { id, .. } | Upstream::Ready { id } => Some(*id),
    }
  }
}

/// A try the router keeps after its per-try timeout while it retries, as it does when it hedges:
/// the first good response of any try is the one forwarded. While a kept try's event is handled,
/// the try takes the current try's place, which is `parked` here meanwhile.
struct Hedge {
  upstream: Upstream,
  client: UpstreamCodec,
  info: UpstreamTry,
  upstream_try: Option<UpstreamId>,
  parked: bool,
}

/// The most boxes of ended streams a worker keeps for the next ones.
const SPARE_ACTIVE_STREAMS: usize = 128;

thread_local! {
  static ACTIVE_STREAM_BOXES: crate::spare::Spares<ActiveStream> =
    const { crate::spare::Spares::new(SPARE_ACTIVE_STREAMS) };
}

impl crate::spare::Spare for ActiveStream {
  fn spares() -> &'static std::thread::LocalKey<crate::spare::Spares<Self>> {
    &ACTIVE_STREAM_BOXES
  }
}

struct ActiveStream {
  id: StreamId,
  /// Which of the connection's streams this is, the one a filter recreates and the one that
  /// replaces it apart.
  serial: u64,
  /// The route table the stream started with, `snapped_route_config_`.
  routes: Arc<RouteTable>,
  chain: FilterChain,
  sent_upstream: bool,
  request_sent: bool,
  upstream_response_done: bool,
  /// The route and cluster the router forwarded the request with.
  forwarded: Option<(Selected, Arc<str>)>,
  /// The connect whose try has a host, [`Connection::begin_try`].
  upstream_try: Option<UpstreamId>,
  /// The request's headers changed since its head was encoded for the try's connection.
  head_stale: bool,
  /// The retry gave the request its first `x-envoy-is-timeout-retry`.
  timeout_retry_header_added: bool,
  /// The last retry picked a cluster of another name.
  cluster_changed: bool,
  /// The cluster that the last retry's refresh left, which the router keeps if the new one is
  /// missing.
  refreshed_from: Option<Arc<str>>,
  /// The `set-cookie` values of the cookies the hash policy generated, `downstream_set_cookies_`.
  set_cookies: Vec<Vec<u8>>,
  timeouts: Timeouts,
  /// The request's retries, until the router gives up on retrying, `retry_state_`.
  retry: Option<RetryState>,
  /// The retry priority of the request's retries, which Envoy keeps, `retry_priority_`.
  retry_priority: Option<crate::downstream::RetryPriority>,
  /// The router set `:scheme` to that of the request's host, as `match_upstream` has it do once.
  scheme_matched: bool,
  /// The cluster's retries resource, held while a retry is in progress.
  retry_lease: Option<crate::downstream::RetryLease>,
  /// The cluster's requests resource, held while the request's try is on an upstream connection.
  request_lease: Option<crate::downstream::RetryLease>,
  /// The request body kept for retries, while the router may retry, and whether the request had
  /// a body frame at all, as the router's decoding buffer does.
  kept_body: Option<Body>,
  kept_frames: bool,
  buffer_limit: u64,
  /// The stream's buffer limit as the router leaves it, the high watermark of the request body
  /// its upstream request holds; 0 for none.
  upstream_buffer_limit: u64,
  /// The router's `attempt_count_`.
  attempt: u32,
  /// A retry waits for its backoff; the request has no upstream meanwhile.
  retry_pending: bool,
  /// The pending retry follows a per-try timeout.
  timeout_retry: bool,
  /// Some of the request went upstream, on any try, `upstream_request_started_`.
  upstream_request_started: bool,
  /// When the request was complete, `downstream_request_complete_time_`.
  request_complete_ms: Option<u64>,
  /// The request bytes held until the upstream accepts the upgrade, while the router's upstream
  /// request is `paused_for_websocket_` or `paused_for_generic_upgrade_`.
  held: Option<Vec<u8>>,
  /// The request body bytes in `held`, which the try's upstream request counts once they go.
  held_body: u64,
  /// The stream's filters are those of the upgrade config at this index of `upgrade_filters`.
  upgrade_chain: Option<usize>,
  /// The forwarded request is a WebSocket upgrade.
  websocket: bool,
  /// The port stripped from a `CONNECT` authority, which goes back on it upstream.
  original_connect_port: Option<u64>,
  /// The try is a TCP tunnel that needs its upstream connection, even with nothing to write yet.
  tunnel_connect: bool,
  /// The try is a TCP tunnel, which ends the request by half-closing the connection.
  tunnel: bool,
  tunnel_half_closed: bool,
  /// An informational response came, which starts the response for the router.
  informational: bool,
  /// The tries whose timeouts outlier detection has, `outlierDetectionTimeoutRecorded`.
  outlier_timeouts: Vec<UpstreamId>,
  /// The names of the router's stats of the forwarded request.
  stat_names: Arc<StatNames>,
  /// The forwarded response says its host is a canary, `upstreamCanary`.
  canary: bool,
  /// The host's success waits for the `grpc-status` of the response trailers,
  /// `grpcRqSuccessDeferred`.
  grpc_deferred: bool,
}

/// What [`Connection::hand_over`] hands over.
pub struct HandOver {
  pub began: Option<u64>,
  pub downstream: DownstreamConnection,
  pub buffer_limit: u32,
  /// The armed max connection duration timer's token.
  pub duration: Option<u64>,
  /// The armed proactive drain timer's token.
  pub proactive_drain: Option<u64>,
  /// The first timer token not used yet.
  pub next_token: u64,
  /// What stops the timers.
  pub actions: Vec<Action>,
  /// The filter events of the connection's streams.
  pub events: Arc<FilterEvents>,
}

/// What a stream of a multiplexed connection asks of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRequest {
  /// Drain the connection: a filter's graceful go away, or `shouldDrainConnectionUponCompletion`.
  Drain,
  /// Close the connection at once: a filter's go away that is not graceful.
  Close,
}

pub struct Connection {
  shared: Arc<Shared>,
  /// The objects of HCM v2's own filters that live as long as the connection.
  objects: crate::filter_state::ConnectionObjects,
  /// How many streams the connection made.
  streams_made: std::cell::Cell<u64>,
  /// The device the user agent stats count the connection under.
  user_agent: Arc<crate::user_agent::UserAgent>,
  /// What each stream's info reads time and randomness through.
  numbers: [crate::stream::Numbers; 3],
  codec: DownstreamCodec,
  /// What this connection, a stream of a multiplexed one, asks of it.
  connection_request: Option<ConnectionRequest>,
  /// How the multiplexed connection resets the stream if it ends before completing.
  reset_code: crate::codec::http2::ResetCode,
  client: UpstreamCodec,
  upstream: Upstream,
  next_upstream_id: UpstreamId,
  /// The last write to the upstream is a body piece, which bytes go into only where it has room.
  upstream_tail_body: bool,
  /// Request body pieces for the ready upstream that go out as one chunk, and their length: what
  /// the codec reads of the body at once is one chunk, rather than a chunk a piece, which would
  /// take many more writes.
  chunk: smallvec::SmallVec<[Body; 4]>,
  chunk_len: usize,
  /// The codec passes on data, which joins the chunk until the read is over, unlike data a
  /// filter adds, a chunk of its own as in Envoy.
  joining: bool,
  /// The frame the codec passed on data of last has more of it to read.
  frame_open: bool,
  /// What came of that frame's data so far, decoded with the rest of it, as Envoy's codec decodes
  /// the data of a frame at once.
  frame_data: Body,
  /// The same for the last write to the downstream.
  downstream_tail_body: bool,
  /// Boxed, as it is large and changes hands as the stream's events are handled.
  stream: Option<Kept<ActiveStream>>,
  actions: Vec<Action>,
  closed: bool,
  /// Set by an error reply: the response says `connection: close` and the connection closes after.
  closing: bool,
  downstream: DownstreamConnection,
  buffer_limit: u32,
  events: Arc<FilterEvents>,
  /// The armed timers and their tokens.
  timers: smallvec::SmallVec<[(Timer, u64); 4]>,
  next_timer_token: u64,
  /// The deadlines of the moving timers on the monotonic clock, and when their armed timers fire.
  deadlines: smallvec::SmallVec<[(Timer, Option<u64>, u64); MOVING.len()]>,
  /// The current stream started with its first byte, before its headers, as Envoy's HTTP/1 codec
  /// makes the stream on message begin; its timers run from then.
  stream_begun: bool,
  /// When the downstream connection began, on the monotonic clock.
  began: Option<u64>,
  /// When the stream began on the monotonic clock, when a max stream duration may need it.
  stream_began_ms: u64,
  /// When the stream began, on the wall clock in milliseconds and on the monotonic clock in
  /// nanoseconds, as its `StreamInfo` records it.
  stream_start: (u64, u64),
  /// What a stream that follows an internal redirect keeps of the stream it replaces.
  inherited: Option<Inherited>,
  /// The stream idle timeout, which the route may change.
  stream_idle_ms: u64,
  /// The HTTP/2 stream flush timeout, which the route may change.
  flush_timeout_ms: u64,
  /// The stream has a max duration timer, armed or not.
  duration_timer: bool,
  /// The max stream duration the armed timer stands for.
  duration_ms: u64,
  /// Bytes arrived, so Envoy would have made the codec.
  saw_data: bool,
  /// The drain sequence started: responses say `connection: close`, and the connection closes
  /// when the drain timeout fires.
  draining: bool,
  /// Downstream bytes are being processed. A connection that closes after a stream meanwhile
  /// waits for the client, as Envoy's `onData` closes it again with a delay before its first close
  /// flushes.
  dispatching: bool,
  /// The upstream connection a stream asked for has not begun, and whether downstream bytes were
  /// being processed. Processing waits for it, as Envoy's router picks the host before the codec
  /// reads on.
  awaiting_connect: Option<(UpstreamId, bool)>,
  /// The sessions of HTTP/2 upstream connections that go back to the pool.
  parked: smallvec::SmallVec<[(UpstreamId, Http2Session); 1]>,
  /// The session the connection that is getting ready resumes.
  resumed: Option<(UpstreamId, Http2Session)>,
  /// The try that is getting ready joins a shared HTTP/2 connection, which no pool handed out.
  joined: bool,
  /// The connection had no stream when draining started.
  idle_since_drain_start: bool,
  /// `proactive_drain_`: the connection drained on its own late in a drain sequence.
  proactive_drain: bool,
  /// The multiplexed connection the stream is on drains.
  connection_draining: bool,
  /// The max connection duration passed with `http1_safe_max_connection_duration`: the next
  /// stream is the last.
  soft_drain: bool,
  requests: u32,
  /// The stream is the connection's last, and the connection closes without delay after it.
  last_stream: bool,
  /// A filter asked the connection to go away.
  go_away_sent: bool,
  /// The internal redirects of the request, kept across the streams that follow them.
  redirects: RedirectState,
  /// The mirror requests in flight, which can outlive the stream they mirror.
  shadows: Vec<shadow::Shadow>,
  /// The callouts in flight of the stream's filters.
  callouts: Vec<callout::Callout>,
  /// The tries kept after their per-try timeouts, which await their responses.
  hedges: Vec<Hedge>,
  /// The kept try whose event is being handled in the current try's place.
  focused: Option<UpstreamId>,
  /// Bytes were read, so Envoy would have made the codec, even with none.
  codec_made: bool,
  /// When the stream the stats count as active began.
  counted_stream: Option<u64>,
  /// The stats count the active stream as an upgrade.
  counted_upgrade: bool,
  /// The stream being completed is replaced by one that follows it, so it is not reset.
  recreating: bool,
  /// The stats count the connection as destroyed.
  destroyed: bool,
  /// Why HCM v2 closed the connection itself, which its stream's details name.
  local_close_reason: Option<&'static str>,
  /// What the HTTP/2 codec made of the end of the stream's response.
  codec_end: Option<StreamEnd>,
  /// How many bytes the connection has written downstream.
  downstream_written: u64,
  /// Where each HTTP/1 response ended in what was written downstream, while the connection may
  /// not have written it yet, with the run of [`Connection::pump`] it ended in if its request
  /// began in that run too.
  response_ends: std::collections::VecDeque<(u64, Option<u64>)>,
  /// The runs of [`Connection::pump`], and whether one is going on.
  pump_runs: u64,
  pumping: bool,
  /// The run of [`Connection::pump`] the stream's request began in.
  stream_run: u64,
  /// The stream is over but for its codec stream, as Envoy's zombie streams are, until the codec
  /// writes its end or resets it.
  awaiting_codec: bool,
  /// The details the codec gave the stream this multiplexed connection serves, which it ends
  /// with when its connection ends on what the codec read.
  codec_details: Option<&'static str>,
  /// The details of the error the HTTP/1 codec refused the request with, which the stream
  /// ends with whatever replies to it.
  refused_details: Option<&'static str>,
  /// Whether the stream that ended last did so early and with no response.
  premature_end: bool,
  /// The downstream connection's write buffer is over its high watermark.
  downstream_above: bool,
  /// The stream's response body waiting for the HTTP/2 client's windows is over its high
  /// watermark.
  send_above: bool,
  /// The flow control of the tries' upstream connections.
  flows: smallvec::SmallVec<[flow::Flow; 1]>,
  held_request: flow::HeldRequest,
  /// The read disables of the request watermarks the filters and their buffers raised.
  filter_read_disables: u32,
  /// The response watermarks the filters and their buffers raised,
  /// `encoder_filter_high_watermark_count_`.
  encoder_filter_aboves: u32,
}

/// `setFromForRecreateStream`: the start, the downstream timings and the bytes received, but not
/// the trace reason. `recreateStream` also keeps the filter state of the request's life span.
#[derive(Debug, Clone)]
struct Inherited {
  start_ms: u64,
  timing: crate::format::Timing,
  bytes_received: u64,
  filter_state: crate::filter_state::FilterState,
}

impl ActiveStream {
  /// The router's `is_retry_`.
  fn is_retry(&self) -> bool {
    self.attempt > 1
  }
}

/// The clock, the monotonic clock and the random numbers that a connection's streams read.
pub fn numbers_of(shared: &Arc<Shared>) -> [crate::stream::Numbers; 3] {
  shared
    .numbers
    .get_or_init(|| {
      let env = [shared.env.clone(), shared.env.clone(), shared.env.clone()];
      let [now, monotonic, random] = env;
      [
        Arc::new(move || now.now_millis()),
        Arc::new(move || monotonic.monotonic_nanos()),
        Arc::new(move || random.random()),
      ]
    })
    .clone()
}

impl Connection {
  pub fn new(shared: Arc<Shared>) -> Self {
    let mut codec = Http1Server::new(
      shared.settings.max_request_headers_count,
      shared.settings.max_request_headers_bytes,
    );
    codec.set_underscore_action(shared.settings.headers_with_underscores);
    codec.set_settings(shared.settings.http1.clone());
    let numbers = numbers_of(&shared);
    Self::with_codec(
      shared,
      DownstreamCodec::Http1(codec),
      numbers,
      Arc::default(),
    )
  }

  /// One stream of a multiplexed connection, which opened at `began` (monotonic nanoseconds). Its
  /// upstream ids and timer tokens start after `id_base`.
  /// A stream of a multiplexed connection, whose filter events go to the connection's `events`.
  pub fn multiplexed(
    shared: Arc<Shared>,
    numbers: [crate::stream::Numbers; 3],
    id_base: u64,
    began: Option<u64>,
    events: Arc<FilterEvents>,
  ) -> Self {
    let mut c = Self::with_codec(
      shared,
      DownstreamCodec::Stream(StreamCodec::default()),
      numbers,
      events,
    );
    c.next_upstream_id = id_base;
    c.next_timer_token = id_base;
    c.began = began;
    c.codec_made = true;
    c
  }

  fn with_codec(
    shared: Arc<Shared>,
    codec: DownstreamCodec,
    numbers: [crate::stream::Numbers; 3],
    events: Arc<FilterEvents>,
  ) -> Self {
    Self {
      numbers,
      shared,
      objects: Default::default(),
      streams_made: std::cell::Cell::new(0),
      user_agent: Default::default(),
      codec,
      connection_request: None,
      reset_code: Default::default(),
      client: UpstreamCodec::default(),
      upstream: Upstream::None,
      next_upstream_id: 0,
      upstream_tail_body: false,
      chunk: smallvec::SmallVec::new(),
      chunk_len: 0,
      joining: false,
      frame_open: false,
      frame_data: Body::default(),
      downstream_tail_body: false,
      stream: None,
      actions: Vec::new(),
      closed: false,
      closing: false,
      downstream: DownstreamConnection::default(),
      buffer_limit: DEFAULT_BUFFER_LIMIT,
      events,
      timers: smallvec::SmallVec::new(),
      next_timer_token: 0,
      deadlines: smallvec::SmallVec::new(),
      stream_begun: false,
      began: None,
      stream_began_ms: 0,
      stream_start: (0, 0),
      inherited: None,
      stream_idle_ms: 0,
      flush_timeout_ms: 0,
      duration_timer: false,
      duration_ms: 0,
      saw_data: false,
      draining: false,
      dispatching: false,
      awaiting_connect: None,
      parked: smallvec::SmallVec::new(),
      resumed: None,
      joined: false,
      idle_since_drain_start: false,
      proactive_drain: false,
      connection_draining: false,
      soft_drain: false,
      requests: 0,
      last_stream: false,
      go_away_sent: false,
      redirects: RedirectState::default(),
      shadows: Vec::new(),
      callouts: Vec::new(),
      hedges: Vec::new(),
      focused: None,
      codec_made: false,
      counted_stream: None,
      counted_upgrade: false,
      recreating: false,
      destroyed: false,
      local_close_reason: None,
      codec_end: None,
      downstream_written: 0,
      response_ends: std::collections::VecDeque::new(),
      pump_runs: 0,
      pumping: false,
      stream_run: 0,
      awaiting_codec: false,
      codec_details: None,
      refused_details: None,
      premature_end: false,
      downstream_above: false,
      send_above: false,
      filter_read_disables: 0,
      encoder_filter_aboves: 0,
      flows: smallvec::SmallVec::new(),
      held_request: flow::HeldRequest::default(),
    }
  }

  /// The connection is open: its idle and duration timers start.
  pub fn start(&mut self) -> Vec<Action> {
    self.began = Some(self.shared.env.monotonic_nanos());
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamCxTotal);
    stats.inc(Stat::DownstreamCxActive);
    if self.downstream.ssl {
      stats.inc(Stat::DownstreamCxSslTotal);
      stats.inc(Stat::DownstreamCxSslActive);
    }
    let t = self.shared.settings.timeouts;
    if t.idle_ms > 0 {
      self.set_deadline(Timer::ConnectionIdle, t.idle_ms);
    }
    if t.max_connection_duration_ms > 0 {
      let ms = self.jittered(
        t.max_connection_duration_ms,
        t.max_connection_duration_jitter_ms,
      );
      self.arm(Timer::ConnectionDuration, ms);
    }
    self.take_actions()
  }

  /// The downstream connection's addresses and TLS state, which request headers depend on.
  /// What wakes the worker thread when a filter scheduler commits an event: `wake(FILTER_EVENTS)`,
  /// upon which [`Connection::on_filter_events`] runs them.
  pub fn set_waker(&mut self, waker: Arc<dyn Wake>) {
    self.events.set_waker(waker);
  }

  /// Whether a filter has a scheduler that the network filter has no waker for yet.
  pub fn wants_waker(&self) -> bool {
    self.events.wants_waker()
  }

  /// Runs the filter events committed since the last call.
  pub fn on_filter_events(&mut self) -> Vec<Action> {
    for event in self.events.take() {
      self.run_filter_event(event);
    }
    self.pump();
    self.take_actions()
  }

  /// Runs a filter event of this stream, which the multiplexed connection it is of took.
  pub fn on_filter_event(&mut self, event: FilterEvent) -> Vec<Action> {
    self.run_filter_event(event);
    self.pump();
    self.take_actions()
  }

  fn run_filter_event(&mut self, (stream, filter, event_id): FilterEvent) {
    if self.closed {
      return;
    }
    if let Some(s) = self.stream.as_deref_mut().filter(|s| s.id == stream) {
      let out = s.chain.on_scheduled(filter, event_id);
      self.apply(out);
      self.maybe_finish();
    }
  }

  /// The filter events of the connection, which its multiplexed streams share.
  pub fn filter_events(&self) -> &Arc<FilterEvents> {
    &self.events
  }

  /// The connection's buffer limit, which each stream's filters start with; 0 for none.
  /// The multiplexed connection this one is a stream of is over its write buffer's high
  /// watermark as the stream opens.
  pub fn set_downstream_above(&mut self, above: bool) {
    self.downstream_above = above;
  }

  /// The device of the multiplexed connection this one is a stream of.
  pub fn set_user_agent(&mut self, user_agent: Arc<crate::user_agent::UserAgent>) {
    self.user_agent = user_agent;
  }

  pub fn set_buffer_limit(&mut self, limit: u32) {
    self.buffer_limit = limit;
  }

  pub fn set_downstream(&mut self, downstream: DownstreamConnection) {
    if let DownstreamCodec::Http1(codec) = &mut self.codec {
      codec.set_tls(downstream.ssl);
    }
    self.downstream = downstream;
  }

  pub fn downstream(&self) -> &DownstreamConnection {
    &self.downstream
  }

  pub fn is_closed(&self) -> bool {
    self.closed
  }

  fn is_multiplexed(&self) -> bool {
    matches!(self.codec, DownstreamCodec::Stream(_))
  }

  fn downstream_protocol(&self) -> HttpProtocol {
    if self.is_multiplexed() {
      HttpProtocol::Http2
    } else if self.codec.http10() {
      HttpProtocol::Http10
    } else {
      HttpProtocol::Http11
    }
  }

  /// An event of the stream this multiplexed connection serves, which a stream over but for its
  /// codec stream takes no more of.
  pub fn on_stream_event(&mut self, event: ServerEvent) -> Vec<Action> {
    if self.awaiting_codec {
      return self.take_actions();
    }
    if let (DownstreamCodec::Stream(s), false) = (&mut self.codec, self.closed) {
      self.joining = matches!(event, ServerEvent::Data { .. });
      s.push(event);
      self.dispatching = true;
      self.pump();
      self.dispatching = false;
      // What the read passed on waits for the end of it.
      self.joining &= !self.chunk.is_empty();
    }
    self.take_actions()
  }

  /// What the stream this multiplexed connection serves sends downstream, and the tries whose
  /// responses ended meanwhile, each with the number of outputs from before its end.
  pub fn take_stream_output(
    &mut self,
  ) -> (
    crate::codec::stream::StreamOutputs,
    crate::codec::stream::EndedTries,
  ) {
    match &mut self.codec {
      DownstreamCodec::Stream(s) => (s.take_output(), s.take_ended()),
      DownstreamCodec::Http1(_) => Default::default(),
    }
  }

  /// Whether [`Connection::take_stream_output`] has anything to take.
  pub fn has_stream_output(&self) -> bool {
    matches!(&self.codec, DownstreamCodec::Stream(s) if s.has_output())
  }

  pub fn take_connection_request(&mut self) -> Option<ConnectionRequest> {
    self.connection_request.take()
  }

  pub fn reset_code(&self) -> crate::codec::http2::ResetCode {
    self.reset_code
  }

  /// Whether the stream is over, with nothing of it left going: no upstream, mirror or callout.
  /// The stream's HTTP/2 flush timeout, which its codec stream has.
  pub fn flush_timeout_ms(&self) -> u64 {
    self.flush_timeout_ms
  }

  pub fn is_done(&self) -> bool {
    (self.closed || (self.requests > 0 && self.stream.is_none() && !self.stream_begun))
      && matches!(self.upstream, Upstream::None)
      && self.shadows.is_empty()
      && self.callouts.is_empty()
      && self.hedges.is_empty()
  }

  /// Whether the stream waits for its upstream connection to begin before it takes more.
  pub fn is_awaiting_connect(&self) -> bool {
    !self.closed && self.awaiting_connect.is_some()
  }

  /// Whether a stream is going: begun, and not yet over.
  pub fn has_stream(&self) -> bool {
    self.stream.is_some() || self.stream_begun
  }

  /// The multiplexed connection this one is a stream of closed on its own: the stream is over.
  pub fn on_connection_close(&mut self) -> Vec<Action> {
    self.on_downstream_connection_end();
    self.close_with(false);
    self.on_close()
  }

  /// `onDownstreamConnectionEnd`: the downstream connection closes with the stream in it.
  pub fn on_downstream_connection_end(&mut self) {
    let now = self.shared.env.monotonic_nanos();
    if let Some(s) = self.stream.as_deref_mut() {
      let timing = &mut s.chain.state_mut().info.timing;
      timing.downstream_connection_end.get_or_insert(now);
    }
  }

  /// The connection is to speak another protocol before it serves anything: its timers stop,
  /// except its max duration's, whose token is handed over. The stats count it as it was.
  pub fn hand_over(&mut self) -> HandOver {
    let mut take = |timer| {
      self
        .timers
        .iter()
        .position(|(t, _)| *t == timer)
        .map(|i| self.timers.swap_remove(i).1)
    };
    let duration = take(Timer::ConnectionDuration);
    let proactive_drain = take(Timer::ProactiveDrain);
    self.stop_all_timers();
    self.closed = true;
    self.destroyed = true;
    HandOver {
      began: self.began,
      downstream: self.downstream.clone(),
      buffer_limit: self.buffer_limit,
      duration,
      proactive_drain,
      next_token: self.next_timer_token,
      actions: self.take_actions(),
      events: self.events.clone(),
    }
  }

  /// `onDrain`: the connection drains on its own after `ms`.
  pub fn on_drain(&mut self, ms: u64) -> Vec<Action> {
    if !self.closed {
      self.arm(Timer::ProactiveDrain, ms);
    }
    self.take_actions()
  }

  /// The multiplexed connection the stream is on drains.
  pub fn set_connection_draining(&mut self) {
    self.connection_draining = true;
  }

  /// `is_tunneling_`: the stream's response made it an upgrade or a `CONNECT` tunnel.
  pub fn is_tunneling(&self) -> bool {
    self.stream.as_deref().is_some_and(|s| {
      let state = s.chain.state();
      state.info.timing.first_downstream_tx.is_some()
        && state
          .response_headers
          .as_ref()
          .is_some_and(|h| upgrade::is_tunnel(h, state.request_headers.as_ref()))
    })
  }

  /// `resetTunnelingStreams`: a tunnel that would keep the drained connection open is reset.
  pub fn reset_tunnel(&mut self) -> Vec<Action> {
    self.reset_tunnel_for_drain();
    self.take_actions()
  }

  fn reset_tunnel_for_drain(&mut self) {
    if !self.is_tunneling() {
      return;
    }
    if let Some(s) = self.stream.as_deref_mut() {
      s.chain.state_mut().info.set_details("on_drain_deadline");
    }
    self.shared.settings.stats.inc(Stat::DownstreamRqTxReset);
    if self.is_multiplexed() {
      self.close();
    } else {
      self.close_reset_http1();
    }
  }

  /// The HCM's `DrainState::Closing` of an HTTP/1 connection: it closes after its stream.
  fn http1_closing(&self) -> bool {
    self.closing
      || self.last_stream
      || (self
        .stream
        .as_ref()
        .is_some_and(|s| s.chain.state().info.timing.first_downstream_tx.is_some())
        && !self.last_byte_received())
  }

  /// `encodeHeaders`: a connection that does not drain yet starts its drain sequence when Envoy
  /// asks it to. The HCM asks before the response itself closes an HTTP/1 connection.
  fn check_drain_close(&mut self) {
    let draining = if self.is_multiplexed() {
      self.connection_draining
    } else {
      self.draining || self.last_stream
    };
    if draining {
      return;
    }
    let overload = crate::overload::bernoulli(
      crate::downstream::overload_action_state(crate::overload::DISABLE_HTTP_KEEPALIVE),
      || self.shared.env.random(),
    );
    if overload {
      self
        .shared
        .settings
        .stats
        .inc(Stat::DownstreamCxOverloadDisableKeepalive);
    }
    if overload || crate::downstream::should_drain_close(DRAIN_CLOSE_RAMP_FACTOR) {
      self.shared.settings.stats.inc(Stat::DownstreamCxDrainClose);
      self.start_drain();
    }
  }

  /// `onProactiveDrainTimeout`: the drain sequence starts, or the tunnels that keep a closing
  /// connection open are reset.
  fn on_proactive_drain_timeout(&mut self) {
    self.proactive_drain = true;
    if !self.saw_data {
      self.shared.settings.stats.inc(Stat::DownstreamCxDrainClose);
      self.close_with(false);
    } else if self.http1_closing() {
      self.shared.settings.stats.inc(Stat::DownstreamCxDrainClose);
      self.reset_tunnel_for_drain();
    } else if !self.draining {
      self.shared.settings.stats.inc(Stat::DownstreamCxDrainClose);
      self.start_drain();
    }
  }

  /// The peer reset the stream this multiplexed connection serves, or, not `remote`, the codec did
  /// as the peer broke the protocol on it; `onResetStream`.
  pub fn on_stream_reset(&mut self, remote: bool) -> Vec<Action> {
    self.headerless();
    if let Some(s) = self.stream.as_deref_mut() {
      let info = &mut s.chain.state_mut().info;
      info.set_flag(
        if remote {
          ResponseFlag::DownstreamRemoteReset
        } else {
          ResponseFlag::DownstreamProtocolError
        },
      );
      info.set_details(self.codec_details.unwrap_or("http2.remote_reset"));
    }
    self.closed = true;
    self.on_close()
  }

  /// The stream this multiplexed connection serves began, with its headers still to come:
  /// `newStream`, at which its timers start and it counts.
  pub fn on_stream_begin(&mut self) -> Vec<Action> {
    if self.stream.is_none() && !self.stream_begun {
      self.begin_stream(false);
    }
    self.take_actions()
  }

  /// The stream began and ends with none of its headers: it is a stream without them, as
  /// Envoy's is, of which no filter hears.
  fn headerless(&mut self) {
    if self.stream.is_none() && self.stream_begun {
      let mut stream = self.new_stream(
        0,
        None,
        false,
        false,
        None,
        self.shared.routes.snapshot().into(),
      );
      stream.chain.without_filters();
      self.stream = Some(stream);
      self.count_stream();
    }
  }

  /// The details the codec gives the stream this multiplexed connection serves, which it ends
  /// with whatever ends it; `StreamImpl::setDetails`, which keeps the first it is given.
  pub fn set_codec_details(&mut self, details: &'static str) {
    self.codec_details.get_or_insert(details);
  }

  /// The multiplexed connection this one is a stream of ends on what its codec read;
  /// `resetAllStreams` after `handleCodecError`: the stream is reset with a protocol error for its
  /// flag, and with `details` unless the codec gave it its own.
  pub fn on_codec_error(&mut self, details: &str) -> Vec<Action> {
    self.on_connection_termination(Some(ResponseFlag::DownstreamProtocolError), details)
  }

  /// The multiplexed connection this one is a stream of closes its streams, `resetAllStreams`:
  /// the stream is reset with `flag`, and with `details` unless the codec gave it its own.
  pub fn on_connection_termination(
    &mut self,
    flag: Option<ResponseFlag>,
    details: &str,
  ) -> Vec<Action> {
    self.headerless();
    self.on_downstream_connection_end();
    let details = self.codec_details.unwrap_or(details);
    if let Some(s) = self.stream.as_deref_mut() {
      let info = &mut s.chain.state_mut().info;
      if let Some(flag) = flag {
        info.set_flag(flag);
      }
      info.set_details(details);
    }
    self.closed = true;
    self.on_close()
  }

  /// Whether the stream that ended last did so early and with no response, `isPrematureRstStream`,
  /// which is told once.
  pub fn take_premature_end(&mut self) -> bool {
    std::mem::take(&mut self.premature_end)
  }

  pub fn on_downstream_data(&mut self, data: &[u8], end_stream: bool) -> Vec<Action> {
    self.on_downstream_reads(&[data], end_stream)
  }

  /// What Envoy read at once, in the pieces it has it in, which go through as one dispatch does
  /// in Envoy's codec.
  pub fn on_downstream_reads(&mut self, reads: &[&[u8]], end_stream: bool) -> Vec<Action> {
    let data = reads.iter().any(|r| !r.is_empty());
    for r in reads {
      self.receive(r);
    }
    if reads.is_empty() {
      self.receive(&[]);
    }
    if !self.closed {
      self.saw_data |= data;
      if data && crate::overload::sheds(&self.shared.settings.overload.abort_dispatch) {
        self.overload_error();
        return self.take_actions();
      }
      let last = reads.len().saturating_sub(1);
      for i in 0 ..= last {
        let read = reads.get(i).copied().unwrap_or_default();
        self.codec.dispatch(read, end_stream && i == last);
      }
      self.dispatching = true;
      self.joining = true;
      self.pump();
      self.joining = false;
      self.dispatching = false;
      self.codec.settle();
    }
    self.take_actions()
  }

  /// The downstream HTTP/1 codec's `http1.*` stats.
  fn charge_http1_codec(&mut self) {
    let counts = self.codec.take_http1_counts();
    let stats = &self.shared.settings.stats;
    for (stat, n) in [
      (
        Stat::Http1DroppedHeadersWithUnderscores,
        counts.dropped_headers_with_underscores,
      ),
      (
        Stat::Http1RequestsRejectedWithUnderscoresInHeaders,
        counts.requests_rejected_with_underscores_in_headers,
      ),
      (Stat::Http1ObsoleteLineFolding, counts.obsolete_line_folding),
    ] {
      if n > 0 {
        stats.add(stat, n);
      }
    }
  }

  /// The load balancer picked `host` for the upstream connection `id`.
  pub fn on_upstream_host(&mut self, id: UpstreamId, host: impl Into<Arc<UpstreamHost>>) {
    self.on_upstream_host_of(id, host, id);
  }

  /// [`Connection::on_upstream_host`] for the try `id` that is on the upstream connection
  /// `carrier`, which another try asked for.
  pub fn on_upstream_host_of(
    &mut self,
    id: UpstreamId,
    host: impl Into<Arc<UpstreamHost>>,
    carrier: UpstreamId,
  ) {
    let host = host.into();
    if self.on_shadow_host(id, &host) || self.on_callout_host(id, &host) {
      return;
    }
    if !matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id) {
      return;
    }
    self.begin_try(id);
    if let Some(s) = self.stream.as_deref_mut() {
      if let Some(retry) = s.retry.as_mut() {
        retry.on_host_attempted(host.id);
      }
      if let Some(priority) = &s.retry_priority {
        priority.on_host_attempted(carrier);
      }
      // `setUpstreamScheme`, which the router does once, with the host it picks first.
      if self.shared.settings.headers.match_upstream_scheme
        && !std::mem::replace(&mut s.scheme_matched, true)
      {
        let scheme: &[u8] = if host.tls { b"https" } else { b"http" };
        if let Some(h) = s.chain.state_mut().request_headers.as_mut() {
          if h.get(b":scheme") != Some(scheme) {
            h.set_in_place(b":scheme", scheme);
            s.head_stale = true;
          }
        }
      }
      s.chain.state_mut().info.upstream_host = Some(host);
    }
  }

  /// The connect `id` has a host: the router's upstream request for it replaces the upstream info
  /// of the try before, which a try without a host keeps.
  fn begin_try(&mut self, id: UpstreamId) {
    if let Some(s) = self.stream.as_deref_mut() {
      if s.upstream_try != Some(id) {
        s.upstream_try = Some(id);
        let info = &mut s.chain.state_mut().info;
        info.new_upstream_try();
        info.upstream_info = true;
        info.timing.reset_upstream();
        info.upstream_transport_failure_reason = None;
        let state = s.chain.state_mut();
        if state.info.try_log.is_some() {
          let (route_name, cluster) = state.shared_route_names();
          let route_metadata = state.shared_route_metadata();
          if let Some(r) = state.info.try_log_mut() {
            r.host = true;
            r.route_name = route_name;
            r.route_metadata = route_metadata;
            r.cluster = cluster;
          }
        }
        trace_try(&self.shared, s, id, self.downstream.outbound);
      }
    }
  }

  /// The trace context went into the request's headers once its try had a host, after its head
  /// was encoded: the head that waits for the connection is encoded again.
  fn rewrite_traced_head(&mut self, buffered: &mut Vec<u8>) {
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    // A tunnel to a TCP upstream sends no head.
    if !std::mem::take(&mut stream.head_stale) || stream.tunnel {
      return;
    }
    if let Some(h) = stream.chain.state().request_headers.as_ref() {
      self.client.rewrite_head(h, buffered);
    }
  }

  /// The local address of the ready upstream connection `id`.
  pub fn on_upstream_local_address(&mut self, id: UpstreamId, address: SocketAddr) {
    if self.on_shadow_local_address(id, address) {
      return;
    }
    if !matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id) {
      return;
    }
    if let Some(s) = self.stream.as_deref_mut() {
      s.chain.state_mut().info.upstream_local = Some(address);
    }
  }

  /// `auto_host_rewrite` once the connection is ready, as `UpstreamRequest::onPoolReady` does:
  /// the request head waiting for the connection is encoded again.
  fn auto_host_rewrite(&mut self, buffered: &mut Vec<u8>) {
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    let Some((selected, _)) = stream.forwarded.as_ref() else {
      return;
    };
    let state = stream.chain.state_mut();
    let hostname = state
      .info
      .upstream_host
      .as_ref()
      .map(|h| h.hostname.clone())
      .unwrap_or_default();
    let h = state.request_headers.get_or_insert_with(HeaderMap::new);
    if !stream
      .routes
      .auto_host_rewrite(selected, h, &hostname, &self.shared.settings.router)
    {
      return;
    }
    self.client.rewrite_head(h, buffered);
  }

  /// Returns the HTTP/2 connection `id` to the pool with its session, or closes it if its session
  /// cannot carry another stream.
  fn park(&mut self, id: UpstreamId, client: &mut UpstreamCodec) {
    let mut out = Body::default();
    let session = client.park(&mut out);
    if !out.is_empty() {
      self.actions.push(Action::Upstream { id, bytes: out });
    }
    match session {
      Some(session) => {
        self.parked.push((id, session));
        self.actions.push(Action::UpstreamPark(id));
      },
      None => self.actions.push(Action::UpstreamClose(id)),
    }
  }

  /// The upstream connection `id` is ready.
  /// Like [`Connection::on_upstream_ready`], for a pooled HTTP/2 connection that kept `session`.
  pub fn on_upstream_ready_with(
    &mut self,
    id: UpstreamId,
    session: Option<Http2Session>,
  ) -> Vec<Action> {
    self.resumed = session.map(|s| (id, s));
    let actions = self.on_upstream_ready(id);
    self.resumed = None;
    actions
  }

  /// Like [`Connection::on_upstream_ready_with`], for a try that joins the shared HTTP/2 connection
  /// whose session is `session`.
  pub fn on_upstream_joined(&mut self, id: UpstreamId, session: Http2Session) -> Vec<Action> {
    self.joined = true;
    let actions = self.on_upstream_ready_with(id, Some(session));
    self.joined = false;
    actions
  }

  /// The session of the HTTP/2 connection `id`, which the try on it runs on.
  pub fn upstream_session(&self, id: UpstreamId) -> Option<Http2Session> {
    match self.upstream {
      Upstream::Ready { id: current } if current == id => self.client.session(),
      _ => None,
    }
  }

  /// The request's own try that awaits the connection `id` goes over HTTP/2.
  pub fn try_http2(&self, id: UpstreamId) -> bool {
    matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id)
      && self.client.is_http2()
  }

  /// The request's own try that awaits the connection `id` goes over the HTTP version the
  /// connection negotiates.
  pub fn try_auto(&self, id: UpstreamId) -> bool {
    matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id)
      && self.client.is_auto()
  }

  /// The try, mirror or callout that awaits the connection `id` goes over the HTTP version the
  /// connection negotiates.
  pub fn upstream_auto(&self, id: UpstreamId) -> bool {
    matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id)
      && self.client.is_auto()
      || self.shadow_auto(id)
      || self.callout_auto(id)
  }

  /// The connection `id` negotiated HTTP/2, or HTTP/1.1 if `http2` is false: the try, mirror or
  /// callout that awaits it goes over that, as Envoy's mixed connection pool picks the codec.
  pub fn settle_upstream(&mut self, id: UpstreamId, http2: bool) {
    if let Upstream::Connecting {
      id: current,
      buffered,
      ..
    } = &mut self.upstream
    {
      if *current == id {
        self.client.settle(http2, buffered);
        return;
      }
    }
    self.settle_shadow(id, http2);
    self.settle_callout(id, http2);
  }

  /// The try that awaits the connection `id` goes over HTTP/2.
  pub fn upstream_http2(&self, id: UpstreamId) -> bool {
    matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id)
      && self.client.is_http2()
      || self.shadow_http2(id)
      || self.callout_http2(id)
  }

  /// The session of the HTTP/2 connection `id` that [`Action::UpstreamPark`] returns to the pool.
  pub fn take_parked(&mut self, id: UpstreamId) -> Option<Http2Session> {
    let i = self.parked.iter().position(|(p, _)| *p == id)?;
    Some(self.parked.swap_remove(i).1)
  }

  pub fn take_all_parked(&mut self) -> smallvec::SmallVec<[(UpstreamId, Http2Session); 1]> {
    std::mem::take(&mut self.parked)
  }

  pub fn on_upstream_ready(&mut self, id: UpstreamId) -> Vec<Action> {
    if self.is_shadow(id) {
      self.on_shadow_ready(id);
    } else if self.is_callout(id) {
      self.on_callout_ready(id);
    } else if matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id) {
      if self.gate_request(id) {
        return self.take_actions();
      }
      if self.joined {
        self.charge_cluster(ClusterStat::RqTotal);
      }
      self.begin_try(id);
      self.flow_begin(id);
      self.outlier(id, OutlierResult::ConnectSuccess, 0);
      self.charge_route(RouteStat::Total);
      if let Upstream::Connecting {
        mut buffered,
        rest,
        asked,
        ..
      } = std::mem::replace(&mut self.upstream, Upstream::Ready { id })
      {
        let now = self.shared.env.monotonic_nanos();
        if let Some(s) = self.stream.as_deref_mut() {
          let info = &mut s.chain.state_mut().info;
          info.upstream_ready = true;
          info.upstream_http2 = self.client.is_http2();
          info.upstream_tcp = s.tunnel;
          // `onPoolReady` takes both from the connection.
          info.timing.upstream_connect_start = Some(asked);
          info.timing.upstream_connect_complete = Some(now);
          info.timing.connection_pool_callback_latency = Some(now.saturating_sub(asked));
        }
        self.auto_host_rewrite(&mut buffered);
        self.rewrite_traced_head(&mut buffered);
        if self.shared.settings.router.upstream_log_on_stream {
          self.log_try(AccessLogType::UpstreamPoolReady);
        }
        let refusal = self
          .stream
          .as_deref()
          .filter(|s| !s.tunnel)
          .and_then(|s| s.chain.state().request_headers.as_ref())
          .and_then(request_headers_refusal);
        if let Some(message) = refusal {
          self.refuse_request_headers(id, message);
          self.connect_began(id);
          return self.take_actions();
        }
        let started = match self.resumed.take().filter(|(r, _)| *r == id) {
          Some((_, session)) => self.client.resume(session),
          None => self.client.start(),
        };
        if let Some(s) = self.stream.as_deref_mut() {
          s.upstream_request_started |=
            !buffered.is_empty() || !started.is_empty() || !rest.is_empty();
        }
        self.send_upstream(buffered);
        let is_body = !matches!(started, Body::Owned(_));
        self.send_upstream_piece(started, is_body);
        for (piece, is_body) in rest {
          self.send_upstream_piece(piece, is_body);
        }
        // `UpstreamCodecFilter::decodeHeaders` times a tunnel's head, which can be no bytes.
        if self.stream.as_deref().is_some_and(|s| s.tunnel) {
          self.upstream_written();
        }
        self.half_close_tunnel();
      }
      let duration_ms = self
        .stream
        .as_ref()
        .filter(|s| !s.upstream_response_done)
        .map_or(0, |s| {
          s.timeouts.upstream_stream_duration_ms.unwrap_or_else(|| {
            s.forwarded.as_ref().map_or(0, |(_, cluster)| {
              crate::downstream::cluster_upstream_http_protocol_options(cluster)
                .map_or(0, |o| o.max_stream_duration_ms)
            })
          })
        });
      if duration_ms > 0 {
        self.arm(Timer::UpstreamDuration(id), duration_ms);
      }
      if self.stream.as_deref().is_some_and(|s| s.request_sent) {
        self.start_per_try_timer();
      }
      if !self.client.is_idle() {
        // A TCP tunnel's 200.
        let focused = self.focus(id);
        self.read_upstream();
        if focused {
          self.unfocus();
        }
      }
    }
    self.connect_began(id);
    self.take_actions()
  }

  /// `UpstreamCodecFilter::decodeHeaders` when the codec refuses the request's headers, which a
  /// filter left without one it needs or gave a name or value that cannot be sent: the router
  /// replies `503` rather than send them, and the try on the connection `id` ends.
  fn refuse_request_headers(&mut self, id: UpstreamId, message: String) {
    match self.resumed.take() {
      Some((_, session)) => {
        self.parked.push((id, session));
        self.actions.push(Action::UpstreamPark(id));
      },
      None => self.actions.push(Action::UpstreamClose(id)),
    }
    self.upstream = Upstream::None;
    self.disarm(Timer::UpstreamLog(id));
    self.client = UpstreamCodec::default();
    self.stop_router_timers();
    let details = refused_details(&message);
    self.flag_try(ResponseFlag::DownstreamProtocolError);
    let remote = self.downstream.remote;
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    stream.upstream_response_done = true;
    stream.retry = None;
    // The upstream filter chain makes the reply, which comes back up to the router as the
    // response of the upstream request: the route's response headers are added as to one, and
    // the downstream filters hear of no local reply.
    let reply = router_reply_with(503, message.into_bytes(), Vec::new(), &details);
    let (grpc, head) = stream.chain.reply_shape();
    let (mut headers, body) = crate::filter_chain::local_reply_headers(
      &reply,
      grpc,
      &mut (),
      |_, _| {},
      |_, _| {},
      |_, _, _, _| b"text/plain".to_vec(),
    );
    let code = status_code(&headers);
    let info = &mut stream.chain.state_mut().info;
    info.response_code = code;
    info.set_flag(ResponseFlag::DownstreamProtocolError);
    info.set_details(&details);
    if let Some((selected, _)) = &stream.forwarded {
      let state = stream.chain.state();
      let request = state.request_headers.as_ref().unwrap_or(&NO_HEADERS);
      let mut info = state.info.view();
      stream.routes.add_route_info(selected, &mut info);
      info.response_code = code;
      info.response_code_details = Some(&details);
      stream
        .routes
        .finalize_response_headers(selected, &mut headers, request, &info);
      if stream.routes.attempt_count_in_response(selected) {
        headers.set_in_place_num(router::ATTEMPT_COUNT, stream.attempt);
      }
    }
    let state = stream.chain.state_mut();
    if let Some(r) = state.info.try_log_mut() {
      r.response_code = code;
      r.details = Some(details.into());
      r.response_headers = Some(headers.clone());
    }
    state.response_headers = Some(headers);
    log_try_of(&self.shared, stream, AccessLogType::UpstreamEnd, remote);
    let headers_only = grpc.is_some() || head || body.is_empty();
    let mut out = stream.chain.encode_headers(headers_only);
    if !headers_only {
      self.apply(out);
      let Some(stream) = self.stream.as_deref_mut() else {
        return;
      };
      out = stream.chain.encode_data(body, true);
    }
    self.apply(out);
    self.maybe_finish();
    if self.stream.is_none() {
      self.pump();
    }
  }

  /// The upstream connection `id` is pending.
  pub fn on_upstream_pending(&mut self, id: UpstreamId) -> Vec<Action> {
    if matches!(self.upstream, Upstream::Connecting { id: current, .. } if current == id) {
      self.begin_try(id);
      self.hold_request_pending(id);
    } else {
      self.on_shadow_pending(id);
    }
    self.connect_began(id);
    self.take_actions()
  }

  /// Downstream bytes waiting for the upstream connection `id` to begin are processed.
  fn connect_began(&mut self, id: UpstreamId) {
    if let Some((awaited, dispatching)) = self.awaiting_connect {
      if awaited == id {
        self.awaiting_connect = None;
        self.dispatching = dispatching;
        self.pump();
        self.dispatching = false;
      }
    }
  }

  /// The upstream connection `id` could not be had. Replies like Envoy's router.
  pub fn on_upstream_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport_failure_reason: &str,
  ) -> Vec<Action> {
    if self.is_shadow(id) {
      self.on_shadow_failure(id, failure, transport_failure_reason);
    } else if self.is_callout(id) {
      self.on_callout_failure(id, failure, transport_failure_reason);
    } else {
      self.upstream_failure(id, failure, transport_failure_reason);
      self.connect_began(id);
    }
    self.take_actions()
  }

  fn upstream_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport_failure_reason: &str,
  ) {
    let asked = match self.upstream {
      Upstream::Connecting {
        id: current, asked, ..
      } if current == id => asked,
      _ => return,
    };
    let has_host = !matches!(
      failure,
      UpstreamFailure::ClusterNotFound | UpstreamFailure::NoHealthyUpstream
    );
    if has_host {
      self.begin_try(id);
      let now = self.shared.env.monotonic_nanos();
      if let Some(s) = self.stream.as_deref_mut() {
        let timing = &mut s.chain.state_mut().info.timing;
        timing.connection_pool_callback_latency = Some(now.saturating_sub(asked));
      }
      self.outlier_failure(id, failure);
      self.flag_try(match failure {
        UpstreamFailure::Overflow => ResponseFlag::UpstreamOverflow,
        _ => ResponseFlag::UpstreamConnectionFailure,
      });
      // `UpstreamRequest::onPoolFailure` resets the request with the reason of the failure.
      let reason = match failure {
        UpstreamFailure::Overflow => "overflow",
        UpstreamFailure::LocalConnectionFailure => "local connection failure",
        UpstreamFailure::Timeout | UpstreamFailure::PendingTimeout => "connection timeout",
        _ => "remote connection failure",
      };
      if let Some(r) = self
        .stream
        .as_mut()
        .and_then(|s| s.chain.state_mut().info.try_log_mut())
      {
        r.on_reset(reason);
      }
    }
    self.upstream = Upstream::None;
    self.disarm(Timer::UpstreamLog(id));
    self.client = UpstreamCodec::default();
    let missing = failure == UpstreamFailure::ClusterNotFound;
    let mut failure = failure;
    if let Some(s) = self.stream.as_deref_mut() {
      let (retry, cluster_changed) = (s.is_retry(), s.cluster_changed);
      let info = &mut s.chain.state_mut().info;
      if has_host {
        info.upstream_transport_failure_reason = Some(transport_failure_reason.to_string());
      } else {
        info.drop_try_log();
      }
      // `UpstreamRequest::onPoolFailure` keeps a wait in the pool's queue from the host: only the
      // retry, which heard of the host as it was picked, learns it.
      if failure == UpstreamFailure::PendingTimeout {
        info.upstream_host = None;
      }
      // A retry's cluster may be gone; the stream keeps the info of the cluster it had, unless the
      // retry picked another.
      if missing && retry {
        failure = UpstreamFailure::NoHealthyUpstream;
        info.cluster_not_found |= cluster_changed;
      }
    }
    self.log_try(AccessLogType::UpstreamEnd);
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
      if self.retry_on_reset(reason, false) {
        return;
      }
      // The router does not charge the host for a wait in its pool's queue.
      let charged = has_host && failure != UpstreamFailure::PendingTimeout;
      self.charge_abort(charged.then_some(id), 503);
      if self.others_pending() {
        return;
      }
    } else if failure == UpstreamFailure::NoHealthyUpstream {
      // `doRetry` keeps the cluster it had when the refreshed one is missing.
      let kept = self
        .stream
        .as_mut()
        .and_then(|s| s.refreshed_from.take())
        .filter(|_| missing);
      self.charge_code_in(kept, None, 503, false);
    }
    self.stop_router_timers();
    if let Some(stream) = self.stream.as_deref_mut() {
      stream.upstream_response_done = true;
      if !stream.chain.response_started() {
        let cluster_not_found_status = stream
          .forwarded
          .as_ref()
          .map_or(503, |(s, _)| stream.routes.cluster_not_found_status(s));
        let attempted = !matches!(failure, UpstreamFailure::ClusterNotFound);
        let info = &mut stream.chain.state_mut().info;
        if !attempted {
          info.cluster_not_found = true;
          info.attempt_count = None;
        }
        info.set_flag(match failure {
          UpstreamFailure::ClusterNotFound => ResponseFlag::NoClusterFound,
          UpstreamFailure::NoHealthyUpstream => ResponseFlag::NoHealthyUpstream,
          UpstreamFailure::Overflow => ResponseFlag::UpstreamOverflow,
          UpstreamFailure::LocalConnectionFailure
          | UpstreamFailure::RemoteConnectionFailure
          | UpstreamFailure::Timeout
          | UpstreamFailure::PendingTimeout => ResponseFlag::UpstreamConnectionFailure,
        });
        let mut reply = failure_reply(
          failure,
          transport_failure_reason,
          cluster_not_found_status,
          stream.is_retry(),
        );
        if matches!(failure, UpstreamFailure::Overflow)
          && !self.shared.settings.router.suppress_envoy_headers
        {
          reply
            .headers
            .push((b"x-envoy-overloaded".to_vec(), b"true".to_vec()));
        }
        if attempted {
          add_attempt_count(&stream.routes, stream, &mut reply);
        }
        stream.chain.state_mut().request_local_reply(reply);
        let out = stream.chain.poll();
        self.apply(out);
        self.maybe_finish();
        if self.stream.is_none() {
          self.pump();
        }
      }
    }
  }

  /// Bytes read from the upstream connection `id`.
  pub fn on_upstream_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) -> Vec<Action> {
    self.on_upstream_reads(id, &[data], end_stream)
  }

  /// What one read of the upstream connection `id` got, in the pieces Envoy has it in: the codec
  /// takes them all in before the response goes on, so that a body read at once goes on at once.
  pub fn on_upstream_reads(
    &mut self,
    id: UpstreamId,
    reads: &[&[u8]],
    end_stream: bool,
  ) -> Vec<Action> {
    let last = reads.len().saturating_sub(1);
    if self.is_shadow(id) || self.is_callout(id) {
      for i in 0 ..= last {
        let data = reads.get(i).copied().unwrap_or_default();
        let end_stream = end_stream && i == last;
        if self.is_shadow(id) {
          self.on_shadow_data(id, data, end_stream);
        } else if self.is_callout(id) {
          self.on_callout_data(id, data, end_stream);
        }
      }
    } else if !self.closed {
      let focused = self.focus(id);
      if matches!(self.upstream, Upstream::Ready { id: current } if current == id) {
        for i in 0 ..= last {
          let data = reads.get(i).copied().unwrap_or_default();
          self.client.dispatch(data, end_stream && i == last);
        }
        let out = self.client.take_output();
        self.write_upstream(id, out);
        self.read_upstream();
      }
      if focused {
        self.unfocus();
      }
    }
    self.take_actions()
  }

  /// The upstream connection `id` closed.
  pub fn on_upstream_close(&mut self, id: UpstreamId) -> Vec<Action> {
    self.flow_end(id);
    if self.is_shadow(id) {
      self.on_shadow_gone(id, true);
    } else if self.is_callout(id) {
      self.on_callout_close(id);
    } else if !self.closed {
      let focused = self.focus(id);
      if matches!(self.upstream, Upstream::Ready { id: current } if current == id) {
        self.upstream = Upstream::None;
        self.disarm(Timer::UpstreamDuration(id));
        self.client.dispatch(&[], true);
        self.read_upstream();
        if self
          .stream
          .as_ref()
          .is_some_and(|s| s.upstream_try == Some(id))
        {
          self.disarm(Timer::UpstreamLog(id));
          self.log_try(AccessLogType::UpstreamEnd);
        }
        if matches!(self.upstream, Upstream::None) {
          self.client = UpstreamCodec::default();
        }
      }
      if focused {
        self.unfocus();
      }
    }
    self.take_actions()
  }

  fn read_upstream(&mut self) {
    while !self.closed {
      let Some(mut event) = self.client.poll() else {
        break;
      };
      if self.stream.is_none() {
        // A response with no request in flight; the upstream connection is out of sync.
        self.close_upstream();
        break;
      }
      let now = self.shared.env.monotonic_nanos();
      let started = self.response_started();
      let (upgraded, http2) = (self.client.upgraded(), self.client.is_http2());
      if let Some(r) = self
        .stream
        .as_mut()
        .and_then(|s| s.chain.state_mut().info.try_log_mut())
      {
        match &event {
          ClientEvent::Headers { headers, .. } => r.on_response_headers(headers),
          ClientEvent::Data { data, .. } => r.bytes_received += data.len() as u64,
          ClientEvent::Trailers(trailers) => r.on_response_trailers(trailers),
          ClientEvent::Error(e) => {
            r.flags.set(reset_flag(*e, started, upgraded, http2));
            r.on_reset(reset_status(*e).1);
          },
          _ => {},
        }
      }
      if let Some(s) = self.stream.as_deref_mut() {
        let t = &mut s.chain.state_mut().info.timing;
        match &event {
          ClientEvent::Headers { end_stream, .. } => {
            t.first_upstream_rx.get_or_insert(now);
            if *end_stream {
              t.last_upstream_rx = Some(now);
            }
          },
          ClientEvent::Data { end_stream, .. } => {
            t.first_upstream_rx_body.get_or_insert(now);
            if *end_stream {
              t.last_upstream_rx = Some(now);
            }
          },
          ClientEvent::Trailers(_) => t.last_upstream_rx = Some(now),
          _ => {},
        }
      }
      if matches!(
        event,
        ClientEvent::Headers {
          end_stream: false,
          ..
        } | ClientEvent::Data {
          end_stream: false,
          ..
        }
      ) {
        self.restart_per_try_idle_timer();
      }
      let mut handshake_failed = false;
      if let ClientEvent::Headers {
        headers,
        end_stream,
      } = &mut event
      {
        if self.upgrade_response(headers) {
          *end_stream = true;
          handshake_failed = true;
        }
      }
      let try_id = self.stream.as_deref().and_then(|s| s.upstream_try);
      if let (ClientEvent::Headers { .. } | ClientEvent::Informational(_), Some(id)) =
        (&event, try_id)
      {
        self.flow_started(id);
      }
      match (&event, try_id) {
        // The upstream codec's local reply for a failed handshake says nothing of the host.
        (ClientEvent::Headers { .. }, _) if handshake_failed => {},
        (ClientEvent::Headers { headers, .. }, Some(id)) => {
          let grpc = self
            .stream
            .as_ref()
            .and_then(|s| s.chain.state().request_headers.as_ref())
            .is_some_and(router::is_grpc_request);
          self.outlier_response(id, headers, grpc);
        },
        (ClientEvent::Error(_), Some(id)) => self.outlier(id, OutlierResult::ConnectFailed, 0),
        _ => {},
      }
      if let ClientEvent::Error(e) = &event {
        if let Some(reset) = self.client.stream_reset(Some(*e)) {
          self.charge_cluster(reset_stat(reset));
        }
      }
      match &event {
        ClientEvent::Headers {
          headers,
          end_stream,
        } => {
          let retry = self.retry_on_headers(headers, *end_stream);
          if retry == HeadersRetry::Retried
            || (!handshake_failed && self.internal_redirect(headers, *end_stream))
          {
            break;
          }
          if retry == HeadersRetry::CouldNot && self.others_pending() {
            if let Some(id) = try_id {
              self.charge_host(id, HostStat::Error);
            }
            self.drop_try_for_others();
            break;
          }
          self.reset_other_tries();
          if !handshake_failed {
            self.charge_response_headers(try_id, headers, *end_stream);
          }
        },
        ClientEvent::Error(e) => {
          let reason = match e {
            CodecError::PrematureClose => ResetReason::ConnectionTermination,
            CodecError::RemoteReset => ResetReason::RemoteReset,
            CodecError::RemoteRefusedStreamReset => ResetReason::RemoteRefusedStreamReset,
            _ => ResetReason::ProtocolError,
          };
          let started = self.response_started();
          if !started && self.retry_on_reset(reason, false) {
            break;
          }
          let status = if reason == ResetReason::ProtocolError {
            502
          } else {
            503
          };
          self.charge_abort(try_id, status);
          if !started && self.drop_try_for_others() {
            break;
          }
        },
        // `CodecBridge::decode1xxHeaders` gives the router only the first.
        ClientEvent::Informational(headers)
          if !self.stream.as_deref().is_some_and(|s| s.informational) =>
        {
          let canary = headers.get(b"x-envoy-upstream-canary") == Some(&b"true"[..]);
          self.charge_code(try_id, status_code(headers).unwrap_or_default(), canary);
        },
        ClientEvent::Trailers(trailers) => self.charge_trailers(try_id, trailers),
        _ => {},
      }
      let response_ends = matches!(
        event,
        ClientEvent::Headers {
          end_stream: true,
          ..
        } | ClientEvent::Data {
          end_stream: true,
          ..
        } | ClientEvent::Trailers(_)
      );
      if let (true, Some(id)) = (response_ends, try_id) {
        self.flow_done(id);
      }

      let Some(stream) = self.stream.as_deref_mut() else {
        break;
      };
      let out = match event {
        ClientEvent::Headers {
          mut headers,
          end_stream,
        } => {
          stream.upstream_response_done |= end_stream;
          // Once the response starts, the router retries no more.
          stream.retry = None;
          // The router measures from the end of the request, so a response that comes before it
          // has no service time.
          if let Some(complete_ms) = stream
            .request_complete_ms
            .filter(|_| !self.shared.settings.router.suppress_envoy_headers)
          {
            let elapsed = self.shared.env.now_millis().saturating_sub(complete_ms);
            headers.set_in_place_num(b"x-envoy-upstream-service-time", elapsed);
          }
          for cookie in &stream.set_cookies {
            headers.add(b"set-cookie", cookie);
          }
          let code = status_code(&headers);
          let info = &mut stream.chain.state_mut().info;
          info.response_code = code;
          info.set_static_details(
            if handshake_failed {
              "websocket_handshake_unsuccessful"
            } else {
              "via_upstream"
            },
          );
          // The router removes the upstream's `keep-alive`; one a filter sets later stays.
          headers.remove(b"keep-alive");
          if let Some((selected, _)) = &stream.forwarded {
            let state = stream.chain.state();
            let request = state.request_headers.as_ref().unwrap_or(&NO_HEADERS);
            let mut info = state.info.view();
            stream.routes.add_route_info(selected, &mut info);
            info.response_code = code;
            info.response_code_details = Some("via_upstream");
            stream
              .routes
              .finalize_response_headers(selected, &mut headers, request, &info);
            if stream.routes.attempt_count_in_response(selected) {
              headers.set_in_place_num(router::ATTEMPT_COUNT, stream.attempt);
            }
          }
          stream.chain.state_mut().response_headers = Some(headers);
          if end_stream {
            log_completed_try(&self.shared, stream, self.downstream.remote);
          }
          stream.chain.encode_headers(end_stream)
        },
        ClientEvent::Data { data, end_stream } => {
          stream.upstream_response_done |= end_stream;
          if end_stream {
            log_completed_try(&self.shared, stream, self.downstream.remote);
          }
          stream.chain.encode_data(data, end_stream)
        },
        ClientEvent::Trailers(trailers) => {
          stream.upstream_response_done = true;
          stream.chain.state_mut().response_trailers = Some(trailers);
          log_completed_try(&self.shared, stream, self.downstream.remote);
          stream.chain.encode_trailers()
        },
        ClientEvent::Informational(headers) => {
          self.informational_response(headers);
          continue;
        },
        ClientEvent::Error(e) => {
          stream.upstream_response_done = true;
          // `onUpstreamReset` lets go of the upstream request, which logs its end and finishes
          // its span, before the router answers for it.
          log_try_of(
            &self.shared,
            stream,
            AccessLogType::UpstreamEnd,
            self.downstream.remote,
          );
          let mut reply = if stream.chain.response_started() {
            // Envoy's HTTP/1 codec reports any failure in a response body as a protocol error,
            // but a closed tunnel as the connection's termination.
            let (status, reason, flag) = match e {
              _ if self.client.upgraded() => (
                503,
                "connection_termination",
                ResponseFlag::UpstreamConnectionTermination,
              ),
              CodecError::PrematureClose if self.client.is_http2() => (
                503,
                "connection_termination",
                ResponseFlag::UpstreamConnectionTermination,
              ),
              CodecError::RemoteReset => (503, "remote_reset", ResponseFlag::UpstreamRemoteReset),
              CodecError::RemoteRefusedStreamReset => (
                503,
                "remote_refused_stream_reset",
                ResponseFlag::UpstreamRemoteReset,
              ),
              _ => (502, "protocol_error", ResponseFlag::UpstreamProtocolError),
            };
            stream.chain.state_mut().info.set_flag(flag);
            router_reply(
              status,
              String::new(),
              format!("upstream_reset_after_response_started{{{reason}}}"),
            )
          } else if let Some(reason) = match e {
            CodecError::RemoteReset => Some("remote reset"),
            CodecError::RemoteRefusedStreamReset => Some("remote refused stream reset"),
            _ => None,
          } {
            let info = &mut stream.chain.state_mut().info;
            info.set_flag(ResponseFlag::UpstreamRemoteReset);
            upstream_reset_reply(503, reason, "", stream.is_retry(), stream.informational)
          } else if e == CodecError::PrematureClose {
            let info = &mut stream.chain.state_mut().info;
            info.set_flag(ResponseFlag::UpstreamConnectionTermination);
            upstream_reset_reply(
              503,
              "connection termination",
              "",
              stream.is_retry(),
              stream.informational,
            )
          } else {
            let info = &mut stream.chain.state_mut().info;
            info.set_flag(ResponseFlag::UpstreamProtocolError);
            upstream_reset_reply(
              502,
              "protocol error",
              "",
              stream.is_retry(),
              stream.informational,
            )
          };
          add_attempt_count(&stream.routes, stream, &mut reply);
          stream.chain.state_mut().request_local_reply(reply);
          stream.chain.poll()
        },
      };
      if response_ends && !handshake_failed {
        self.charge_response_time(try_id);
      }
      if self
        .stream
        .as_ref()
        .is_some_and(|s| s.upstream_response_done)
      {
        self.stop_router_timers();
      }
      self.apply(out);
      self.maybe_finish();
      if response_ends
        && self
          .stream
          .as_ref()
          .is_some_and(|s| s.upstream_try == try_id)
      {
        self.log_try(AccessLogType::UpstreamEnd);
      }
      if handshake_failed {
        self.close_upstream();
      }
      if self.stream.is_none() {
        self.pump();
      }
      if handshake_failed {
        break;
      }
    }
  }

  /// Runs filter work that happened outside of a data event (asynchronous continues).
  pub fn poll(&mut self) -> Vec<Action> {
    if let Some(stream) = self.stream.as_deref_mut() {
      let out = stream.chain.poll();
      self.apply(out);
      self.maybe_finish();
      if self.stream.is_none() {
        self.pump();
      }
    }
    self.take_actions()
  }

  /// Envoy closed the downstream connection, `local`ly or not: the stats count how, then
  /// [`Connection::on_close`].
  pub fn on_close_event(&mut self, local: bool) -> Vec<Action> {
    if !self.destroyed {
      let stats = &self.shared.settings.stats;
      stats.inc(
        if local {
          Stat::DownstreamCxDestroyLocal
        } else {
          Stat::DownstreamCxDestroyRemote
        },
      );
      // As in `doConnectionClose`, a stream still active when Envoy says so counts as remotely
      // closed. A stream ends before HCM v2 closes the connection itself, as Envoy resets it first.
      if self.stream.is_some() || self.stream_begun {
        stats.inc(Stat::DownstreamCxDestroyRemoteActiveRq);
        stats.inc(Stat::DownstreamCxDestroyActiveRq);
        self.user_agent.on_destroy_with_active_streams(stats);
      }
    }
    self.on_close()
  }

  /// The downstream connection is gone; finish the stream.
  /// `onEvent` for a close HCM v2 made itself for `reason`, without ending the stream first: it
  /// ends as for a remote close, with the reason in its details.
  pub fn on_local_close(&mut self, reason: &'static str) -> Vec<Action> {
    self.local_close_reason = Some(reason);
    self.on_close()
  }

  pub fn on_close(&mut self) -> Vec<Action> {
    let remote = !self.closed;
    self.closed = true;
    if remote && self.stream.is_none() && self.stream_begun {
      // A stream that began ends with its connection before its headers were all in: Envoy's
      // HTTP/1 codec makes the stream with the request's first byte, its HTTP/2 codec with
      // the head of its first frame, and its filters come with the headers.
      self.headerless();
      self.on_downstream_connection_end();
    }
    if !self.is_multiplexed() {
      self.on_downstream_connection_end();
    }
    if let Some(mut stream) = self.stream.take() {
      self.log_ended_tries(&mut stream);
      // `onResetStream` of a zombie stream, which the connection manager did not reset.
      if std::mem::take(&mut self.awaiting_codec) {
        self.shared.settings.stats.inc(Stat::DownstreamRqRxReset);
      }
      if remote {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::DownstreamConnectionTermination);
        match (self.codec_details, self.local_close_reason) {
          (Some(details), _) => info.set_details(details),
          (None, Some(reason)) => {
            info.set_details(&format!("downstream_local_disconnect({reason})"))
          },
          (None, None) => info.set_details("downstream_remote_disconnect"),
        }
      }
      self.complete(&mut stream);
      self.log_stream(&mut stream);
    }
    self.stop_all_timers();
    self.finish_upstream(false);
    self.close_hedges();
    self.close_shadows();
    self.close_detached_streams();
    self.destroy();
    self.take_actions()
  }

  /// `~ConnectionManagerImpl`: the stats count the connection as destroyed, once.
  fn destroy(&mut self) {
    if std::mem::replace(&mut self.destroyed, true) {
      return;
    }
    self.uncount_stream();
    if self.is_multiplexed() {
      return;
    }
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamCxDestroy);
    stats.dec(Stat::DownstreamCxActive);
    if self.downstream.ssl {
      stats.dec(Stat::DownstreamCxSslActive);
    }
    if self.codec_made {
      stats.dec(Stat::DownstreamCxHttp1Active);
    }
    if self.soft_drain {
      stats.dec(Stat::DownstreamCxHttp1SoftDrain);
    }
    if let Some(began) = self.began {
      let nanos = self.shared.env.monotonic_nanos().saturating_sub(began);
      stats.record(Stat::DownstreamCxLengthMs, nanos / 1_000_000);
      self
        .user_agent
        .on_connection_length(stats, nanos / 1_000_000);
    }
  }

  /// The `ActiveStream` constructor: the stats count a stream, unless one is counted.
  fn count_stream(&mut self) {
    if self.counted_stream.is_some() || self.destroyed {
      return;
    }
    self.counted_stream = Some(self.shared.env.monotonic_nanos());
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamRqTotal);
    stats.inc(Stat::DownstreamRqActive);
    stats.inc(
      if self.is_multiplexed() {
        Stat::DownstreamRqHttp2Total
      } else {
        Stat::DownstreamRqHttp1Total
      },
    );
  }

  /// `completeRequest` and the `ActiveStream` destructor: the counted stream is over.
  fn uncount_stream(&mut self) {
    if let Some(began) = self.counted_stream.take() {
      let stats = &self.shared.settings.stats;
      stats.dec(Stat::DownstreamRqActive);
      if std::mem::take(&mut self.counted_upgrade) {
        stats.dec(Stat::DownstreamCxUpgradesActive);
      }
      let nanos = self.shared.env.monotonic_nanos().saturating_sub(began);
      stats.record(Stat::DownstreamRqTime, nanos / 1_000_000);
    }
  }

  /// A filter took the stream for a health check.
  fn health_check(&self) -> bool {
    self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.state().info.health_check)
  }

  /// `chargeTracingStats`.
  fn charge_tracing(&self, reason: crate::tracing::Reason) {
    use crate::tracing::Reason;
    if self.shared.settings.tracing.is_some() {
      self.shared.settings.stats.inc(match reason {
        Reason::ClientForced => Stat::TracingClientEnabled,
        Reason::Sampling => Stat::TracingRandomSampling,
        Reason::ServiceForced => Stat::TracingServiceForced,
        Reason::NotTraceable => Stat::TracingNotTraceable,
      });
    }
  }

  /// `chargeStats`: the response headers with `status` went to the client.
  fn charge_response(&self, status: Option<u32>) {
    self.charge_tracing(
      self
        .stream
        .as_ref()
        .map_or_else(Default::default, |s| s.chain.state().info.trace_decision()),
    );
    if self.health_check() {
      return;
    }
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamRqCompleted);
    let class = match status.unwrap_or(0) / 100 {
      1 => Stat::DownstreamRq1xx,
      2 => Stat::DownstreamRq2xx,
      3 => Stat::DownstreamRq3xx,
      4 => Stat::DownstreamRq4xx,
      5 => Stat::DownstreamRq5xx,
      _ => return,
    };
    stats.inc(class);
  }

  /// Charges the responses the stream's filters charged to clusters.
  fn charge_filter_responses(&mut self) {
    let Some(s) = self.stream.as_deref_mut() else {
      return;
    };
    let state = s.chain.state_mut();
    for (charged, stat) in state
      .too_large
      .iter_mut()
      .zip([Stat::DownstreamRqTooLarge, Stat::RsTooLarge])
    {
      if std::mem::take(charged) {
        self.shared.settings.stats.inc(stat);
      }
    }
    for (names, web, stat) in state.charged_grpc.drain(..) {
      self
        .actions
        .push(Action::RouterStat(RouterStat::Grpc { names, web, stat }));
    }
    for (cluster, name) in state.charged_counters.drain(..) {
      self
        .actions
        .push(Action::RouterStat(RouterStat::Counter { cluster, name }));
    }
    for (cluster, status) in std::mem::take(&mut state.charged_responses) {
      router_stats::AsyncStats::new(cluster, false, true).code(
        &mut self.actions,
        None,
        status,
        false,
      );
    }
  }

  /// Takes back a buffer of actions that were carried out, for the next actions, if the connection
  /// has none.
  pub fn recycle_actions(&mut self, mut actions: Vec<Action>) {
    if self.actions.capacity() == 0 {
      actions.clear();
      self.actions = actions;
    }
  }

  /// The buffer of actions, empty, for another connection once this one is done.
  pub fn take_action_buffer(&mut self) -> Vec<Action> {
    let mut actions = std::mem::take(&mut self.actions);
    actions.clear();
    actions
  }

  fn take_actions(&mut self) -> Vec<Action> {
    if !self.joining {
      self.send_chunk();
    }
    self.start_callouts();
    if self.client.is_http2() {
      self.take_send_backups();
    }
    self.settle_held_request();
    self.end_flows();
    self.charge_http1_codec();
    std::mem::take(&mut self.actions)
  }

  fn send_downstream(&mut self, bytes: Vec<u8>) {
    self.push_downstream(Body::Owned(bytes));
  }

  /// Writes `bytes` downstream. Bytes of the module's own go into the write before them when they
  /// fit, without growing a body piece shared with what was read, which is never copied and is a
  /// write of its own.
  fn push_downstream(&mut self, bytes: Body) {
    if bytes.is_empty() {
      return;
    }
    self
      .shared
      .settings
      .stats
      .add(Stat::DownstreamCxTxBytesTotal, bytes.len() as u64);
    self.downstream_written += bytes.len() as u64;
    let shared = !matches!(bytes, Body::Owned(_));
    let after_shared = std::mem::replace(&mut self.downstream_tail_body, shared);
    match self.actions.last_mut() {
      Some(Action::Downstream(Body::Owned(b))) if !shared => {
        let spare = b.capacity() - b.len();
        if bytes.len() < MERGE_LIMIT
          && (spare >= bytes.len() || (!after_shared && b.len() < MERGE_LIMIT))
        {
          b.extend_from_slice(&bytes);
          bytes.recycle();
          self.downstream_tail_body = after_shared;
          return;
        }
      },
      // Body pieces next to each other go in one write, each as it is.
      Some(Action::Downstream(last)) if shared && !matches!(last, Body::Owned(_)) => {
        last.append(bytes);
        return;
      },
      _ => {},
    }
    self.actions.push(Action::Downstream(bytes));
  }

  /// Sends request bytes upstream, getting a connection first if there is none.
  /// Sends bytes of the module's own, such as heads and framing, which go with the bytes next to
  /// them.
  fn send_upstream(&mut self, bytes: Vec<u8>) {
    self.send_upstream_piece(Body::Owned(bytes), false);
  }

  /// Sends a piece of the body, which goes to Envoy as it is, never copied.
  fn send_upstream_body(&mut self, body: Body) {
    self.send_upstream_piece(body, true);
  }

  /// Whether request body pieces wait to go as a chunk when the read is over.
  pub fn holds_chunk(&self) -> bool {
    !self.chunk.is_empty()
  }

  /// The read is over: the request body pieces that wait go as a chunk, unless the frame they are
  /// of has more of its data to read, which joins them then.
  pub fn end_read(&mut self) -> Vec<Action> {
    self.joining = false;
    if self.frame_open {
      return Vec::new();
    }
    self.take_actions()
  }

  fn send_chunk(&mut self) {
    if self.chunk.is_empty() {
      return;
    }
    let pieces = std::mem::take(&mut self.chunk);
    let len = std::mem::take(&mut self.chunk_len);
    let live = matches!(self.upstream, Upstream::Ready { .. })
      && self
        .stream
        .as_ref()
        .is_some_and(|s| !s.upstream_response_done && s.held.is_none() && !s.retry_pending);
    // What waited for an upstream that is gone is dropped: a retry replays the body it kept.
    if !live {
      return;
    }
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    self
      .client
      .frame_request_chunk(len, false, &mut head, &mut tail);
    self.send_upstream(head);
    for piece in pieces {
      self.send_upstream_body(piece);
    }
    self.send_upstream(tail);
  }

  fn send_upstream_piece(&mut self, bytes: Body, is_body: bool) {
    // What waits to go as a chunk goes before anything else.
    if !bytes.is_empty() {
      self.send_chunk();
    }
    let tunnel_connect = matches!(self.upstream, Upstream::None)
      && self
        .stream
        .as_mut()
        .is_some_and(|s| std::mem::take(&mut s.tunnel_connect));
    let held = matches!(self.upstream, Upstream::None) && self.client.awaits_connection();
    if bytes.is_empty() && !tunnel_connect && !held {
      return;
    }
    match &mut self.upstream {
      Upstream::None => {
        let Some(stream) = self.stream.as_deref_mut() else {
          return;
        };
        let Some((selected, cluster)) = stream.forwarded.as_ref() else {
          return;
        };
        let state = stream.chain.state_mut();
        let empty = HeaderMap::new();
        let hash = stream.routes.hash(
          selected,
          state.request_headers.as_ref().unwrap_or(&empty),
          &HashInput {
            remote: state.info.remote,
            connection: self.downstream.remote.zip(self.downstream.local),
            filter_state: Some(&state.info.filter_state),
          },
        );
        let request_metadata_match = state
          .info
          .dynamic_metadata
          .filter_metadata
          .get("envoy.lb")
          .map(prost::Message::encode_to_vec);
        let override_host = state.upstream_override_host.clone();
        let cluster = cluster.clone();
        stream.set_cookies.extend(hash.set_cookies);
        let retry = match &stream.retry {
          Some(r) if stream.is_retry() => r.host_selection(),
          _ => RetryHostSelection::default(),
        };
        let override_host = override_host.filter(|_| !stream.is_retry());
        // `Filter::determinePriorityLoad` asks the retry state on retries only.
        let retry_priority = stream
          .retry_priority
          .as_ref()
          .filter(|_| stream.is_retry())
          .map(crate::downstream::RetryPriority::id);
        let state = stream.chain.state();
        let (server_name, verify_san) = request_tls_names(
          &cluster,
          state.request_headers.as_ref(),
          &state.info.filter_state,
        );
        self.next_upstream_id += 1;
        let id = self.next_upstream_id;
        let asked = self.shared.env.monotonic_nanos();
        let flush_ms = self.shared.settings.router.upstream_log_flush_interval_ms;
        let logged = !upstream_logs(&self.shared, stream.upgrade_chain).is_empty();
        if logged || spans_tries(&self.shared, stream) {
          stream.chain.state_mut().info.try_log = Some(crate::stream::boxed_try_log(TryLog {
            logged,
            start_ms: self.shared.env.now_millis(),
            start_ns: asked,
            tcp: stream.tunnel,
            ..TryLog::default()
          }));
        }
        self.actions.push(Action::UpstreamConnect {
          id,
          cluster,
          options: boxed_connect_options(ConnectOptions {
            hash_key: hash.key,
            retry,
            metadata_match: stream.routes.metadata_match(selected).map(<[u8]>::to_vec),
            high_priority: stream.routes.high_priority(selected),
            request_metadata_match,
            override_host,
            half_close: stream.tunnel,
            alpn: (!stream.tunnel).then(|| self.client.alpn()),
            server_name,
            verify_san,
            retry_priority,
          }),
        });
        let dispatching = self.awaiting_connect.map_or(self.dispatching, |(_, d)| d);
        self.awaiting_connect = Some((id, dispatching));
        self.upstream = match (bytes, is_body) {
          (Body::Owned(bytes), false) => Upstream::Connecting {
            id,
            buffered: bytes,
            rest: Vec::new(),
            asked,
          },
          (bytes, _) => Upstream::Connecting {
            id,
            buffered: Vec::new(),
            rest: vec![(bytes, true)],
            asked,
          },
        };
        if logged && flush_ms > 0 {
          self.arm(Timer::UpstreamLog(id), flush_ms);
        }
      },
      Upstream::Connecting { buffered, rest, .. } => match (bytes, is_body) {
        (Body::Owned(bytes), false) if rest.is_empty() => {
          buffered.extend_from_slice(&bytes);
          crate::spare::keep_buffer(bytes);
        },
        (bytes, _) if !bytes.is_empty() => rest.push((bytes, is_body)),
        _ => {},
      },
      Upstream::Ready { id } => {
        let id = *id;
        self.push_upstream(id, bytes, is_body);
        self.upstream_written();
      },
    }
  }

  /// Writes `bytes` to the ready connection `id`. Bytes of the module's own go into the write
  /// before them when they fit, without growing a body piece, which is never copied; a body piece
  /// is a write of its own.
  fn push_upstream(&mut self, id: UpstreamId, bytes: Body, is_body: bool) {
    if bytes.is_empty() {
      return;
    }
    let after_body = std::mem::replace(&mut self.upstream_tail_body, is_body);
    match self.actions.last_mut() {
      Some(Action::Upstream {
        id: last,
        bytes: Body::Owned(b),
      }) if !is_body && *last == id => {
        let spare = b.capacity() - b.len();
        if bytes.len() < MERGE_LIMIT
          && (spare >= bytes.len() || (!after_body && b.len() < MERGE_LIMIT))
        {
          b.extend_from_slice(&bytes);
          bytes.recycle();
          self.upstream_tail_body = after_body;
          return;
        }
      },
      // Body pieces next to each other go in one write, each as it is.
      Some(Action::Upstream { id: last, bytes: b })
        if is_body && after_body && *last == id && !matches!(b, Body::Owned(_)) =>
      {
        b.append(bytes);
        return;
      },
      _ => {},
    }
    self.actions.push(Action::Upstream { id, bytes });
  }

  /// Writes what the upstream codec wrote on its own to the ready connection `id`.
  fn write_upstream(&mut self, id: UpstreamId, bytes: Body) {
    let is_body = !matches!(bytes, Body::Owned(_));
    self.push_upstream(id, bytes, is_body);
  }

  /// `TcpUpstream::encodeData`: the end of a tunneled request half-closes the ready connection.
  fn half_close_tunnel(&mut self) {
    let Upstream::Ready { id } = self.upstream else {
      return;
    };
    if let Some(s) = self
      .stream
      .as_mut()
      .filter(|s| s.tunnel && s.request_sent && !s.tunnel_half_closed && s.held.is_none())
    {
      s.tunnel_half_closed = true;
      self.actions.push(Action::UpstreamHalfClose(id));
      self.upstream_written();
    }
  }

  /// The upstream codec took request bytes: the try's first, and its last once the request is
  /// whole.
  fn upstream_written(&mut self) {
    let now = self.shared.env.monotonic_nanos();
    if let Some(s) = self.stream.as_deref_mut() {
      let request_sent = s.request_sent;
      let t = &mut s.chain.state_mut().info.timing;
      t.first_upstream_tx.get_or_insert(now);
      if request_sent {
        t.last_upstream_tx.get_or_insert(now);
      }
    }
  }

  /// Lets go of the upstream connection after a stream: returns it to the pool if it can carry
  /// another request, closes it otherwise.
  fn finish_upstream(&mut self, reusable: bool) {
    self.let_go_upstream(reusable, false);
  }

  /// Closes the upstream connection after a stream, even one whose HTTP/2 session could carry
  /// another.
  fn close_upstream(&mut self) {
    self.let_go_upstream(false, true);
  }

  fn let_go_upstream(&mut self, reusable: bool, close: bool) {
    if let Some(id) = self.upstream.id() {
      self.disarm(Timer::UpstreamDuration(id));
      self.disarm(Timer::UpstreamLog(id));
    }
    self.log_try(AccessLogType::UpstreamEnd);
    if matches!(self.upstream, Upstream::Ready { .. }) {
      if let Some(reset) = self.client.stream_reset(None) {
        self.charge_cluster(reset_stat(reset));
      }
    }
    match std::mem::replace(&mut self.upstream, Upstream::None) {
      Upstream::None => {},
      Upstream::Connecting { id, .. } => self.actions.push(Action::UpstreamClose(id)),
      // An HTTP/2 try that ends early resets its stream, and the connection goes on.
      Upstream::Ready { id } if !close && self.client.is_http2() => {
        let mut client = std::mem::take(&mut self.client);
        self.park(id, &mut client);
      },
      Upstream::Ready { id } => self.actions.push(
        if reusable {
          Action::UpstreamRelease(id)
        } else {
          Action::UpstreamClose(id)
        },
      ),
    }
    self.client = UpstreamCodec::default();
  }

  fn close(&mut self) {
    self.close_with(self.closing);
  }

  /// `doEndStream` drains an HTTP/1 connection whose stream is reset, and `checkForDeferredClose`
  /// closes it with a delay, unless the response said `connection: close` and the request was
  /// read, or an HTTP/1.0 response has no length (`shouldSkipDeferredCloseDelay`).
  fn close_reset_http1(&mut self) {
    let drain = self.closing || self.draining || self.last_stream || !self.codec.keep_alive();
    let http10_sans_length = self.codec.http10()
      && !self
        .stream
        .as_ref()
        .and_then(|s| s.chain.state().response_headers.as_ref())
        .is_some_and(|h| h.contains(b"content-length"));
    let skip_delay = drain && (self.last_byte_received() || http10_sans_length);
    self.close_with(!skip_delay || self.dispatching);
  }

  /// `handleCodecOverloadError`: the connection closes before it has a codec, as Envoy is
  /// overloaded.
  pub fn close_for_overload(&mut self, data: &[u8]) -> Vec<Action> {
    let stats = &self.shared.settings.stats;
    stats.add(Stat::DownstreamCxRxBytesTotal, data.len() as u64);
    self.close_with(true);
    self.take_actions()
  }

  /// The bytes `data` arrived, for the codec, which the first of them makes.
  fn receive(&mut self, data: &[u8]) {
    let stats = &self.shared.settings.stats;
    stats.add(Stat::DownstreamCxRxBytesTotal, data.len() as u64);
    if !self.closed && !std::mem::replace(&mut self.codec_made, true) {
      stats.inc(Stat::DownstreamCxHttp1Total);
      stats.inc(Stat::DownstreamCxHttp1Active);
    }
  }

  /// `sendGoAwayAndClose(graceful)` at `http2_server_go_away_on_dispatch`: the connection
  /// drains, unless it went away before.
  pub fn go_away_on_dispatch(&mut self) {
    if !std::mem::replace(&mut self.go_away_sent, true) && !self.draining && !self.closing {
      self.start_drain();
    }
  }

  /// `http2_server_go_away_and_close_on_dispatch`: `sendGoAwayAndClose`, then
  /// `handleCodecOverloadError`, without dispatching `data`.
  pub fn go_away_and_close(&mut self, data: &[u8]) -> Vec<Action> {
    self.receive(data);
    if !self.closed {
      let sent = std::mem::replace(&mut self.go_away_sent, true);
      self.reset_going_away(sent);
      self.close_going_away();
    }
    self.take_actions()
  }

  /// `resetAllStreams` as the connection goes away and closes at a load shed point: with
  /// `forced_goaway`, or once it `went_away` before, as the overload error closes it.
  pub fn reset_going_away(&mut self, went_away: bool) {
    if let Some(s) = self.stream.as_deref_mut() {
      let info = &mut s.chain.state_mut().info;
      if went_away {
        info.set_flag(ResponseFlag::OverloadManager);
        info.set_details(GO_AWAY_AND_CLOSE_DETAILS);
      } else {
        info.set_details("forced_goaway");
      }
    }
  }

  /// `sendOverloadError` at `http1_server_abort_dispatch`, then `handleCodecOverloadError`: the
  /// stream, made if there is none, gets a 500, and the connection closes.
  fn overload_error(&mut self) {
    self
      .shared
      .settings
      .stats
      .inc(Stat::DownstreamRqOverloadClose);
    if self.stream.is_none() {
      self.stream = Some(self.new_stream(
        0,
        None,
        false,
        false,
        None,
        self.shared.routes.snapshot().into(),
      ));
      self.count_stream();
    }
    let request_done = self.last_byte_received();
    if let Some(s) = self.stream.as_deref_mut() {
      let started = s.chain.response_started();
      let info = &mut s.chain.state_mut().info;
      if started {
        info.set_flag(ResponseFlag::OverloadManager);
        info.set_details("overload");
      } else if !request_done {
        // The codec resets the stream its reply ended before the request.
        info.set_flag(ResponseFlag::DownstreamProtocolError);
      }
    }
    self.error_reply(500, b"Internal Server Error".to_vec(), "overload");
  }

  fn close_with(&mut self, delayed: bool) {
    if !self.closed {
      self.closed = true;
      self.actions.push(Action::Close { delayed });
    }
    if let Some(s) = self.stream.as_deref().filter(|_| self.is_multiplexed()) {
      use crate::codec::http2::ResetCode;
      let state = s.chain.state();
      let flags = &state.info.response_flags;
      // `requestWasConnect`: HTTP/2 upgrades were extended `CONNECT`s.
      let tunnel = state
        .request_headers
        .as_ref()
        .is_some_and(|h| upgrade::is_connect(h) || upgrade::is_upgrade(h));
      self.reset_code = if tunnel
        && (flags.has(ResponseFlag::UpstreamConnectionFailure)
          || flags.has(ResponseFlag::UpstreamConnectionTermination))
      {
        ResetCode::Connect
      } else if flags.has(ResponseFlag::DownstreamProtocolError) {
        ResetCode::Protocol
      } else {
        ResetCode::Internal
      };
    }
    if let Some(mut stream) = self.stream.take() {
      self.log_ended_tries(&mut stream);
      self.complete(&mut stream);
      self.log_stream(&mut stream);
    }
    self.stop_all_timers();
    self.finish_upstream(false);
    self.close_hedges();
    self.cancel_streaming_shadows();
  }

  fn pump(&mut self) {
    self.pump_runs += 1;
    let pumping = std::mem::replace(&mut self.pumping, true);
    // A request read before the stream it waited for ended is dispatched as Envoy's HTTP/1 codec
    // resumes: the connection reads again, and `onData` dispatches what it buffered.
    let dispatching = self.dispatching;
    self.dispatching |= self.stream.is_none();
    self.pump_events();
    self.dispatching = dispatching;
    self.pumping = pumping;
  }

  fn pump_events(&mut self) {
    while !self.closed && self.awaiting_connect.is_none() {
      self.maybe_begin_stream();
      if self.closed {
        break;
      }
      let Some(event) = self.codec.poll() else {
        break;
      };
      if let ServerEvent::Data { more, .. } = &event {
        self.frame_open = *more;
      }
      match event {
        ServerEvent::Headers {
          stream,
          headers,
          end_stream,
        } => self.start_stream(stream, headers, end_stream),
        ServerEvent::Data {
          data, more: true, ..
        } => self.frame_data.append(data),
        ServerEvent::Data {
          mut data,
          end_stream,
          ..
        } => {
          if !self.frame_data.is_empty() {
            let rest = std::mem::replace(&mut data, std::mem::take(&mut self.frame_data));
            data.append(rest);
          }
          self.touch_stream();
          let now = self.shared.env.monotonic_nanos();
          if let Some(s) = self.stream.as_deref_mut() {
            let info = &mut s.chain.state_mut().info;
            info.bytes_received += data.len() as u64;
            if end_stream {
              info.timing.last_downstream_rx.get_or_insert(now);
            }
            let out = s.chain.decode_data(data, end_stream);
            self.apply(out);
          }
        },
        ServerEvent::Trailers { trailers, .. } => {
          self.touch_stream();
          let now = self.shared.env.monotonic_nanos();
          if let Some(s) = self.stream.as_deref_mut() {
            let info = &mut s.chain.state_mut().info;
            info.timing.last_downstream_rx.get_or_insert(now);
            s.chain.state_mut().request_trailers = Some(trailers);
            let out = s.chain.decode_trailers();
            self.apply(out);
          }
        },
        ServerEvent::Error(e) => self.protocol_error(e),
      }
      self.settle_request_timeout();
      self.maybe_finish();
    }
    if !self.closed && self.stream.is_none() && self.codec.saw_end_stream() && self.codec.is_idle()
    {
      self.close();
    }
  }

  /// A stream with the filters its route enables, routed from `request_headers` if `route`.
  /// `end_stream` says the request ended with its headers.
  /// A stream; `remote` is its downstream remote address, if not the connection's.
  fn new_stream(
    &self,
    id: StreamId,
    request_headers: Option<HeaderMap>,
    route: bool,
    end_stream: bool,
    remote: Option<SocketAddr>,
    routes: router::Snapshot,
  ) -> Kept<ActiveStream> {
    self.new_stream_with(id, request_headers, route, end_stream, remote, routes, true)
  }

  /// The HCM drops a new request as soon as it has its headers while Envoy is overloaded.
  fn overloaded(&self) -> bool {
    crate::overload::sheds(&self.shared.settings.overload.decode_headers)
      || crate::overload::bernoulli(
        crate::downstream::overload_action_state(crate::overload::STOP_ACCEPTING_REQUESTS),
        || self.shared.env.random(),
      )
  }

  #[allow(clippy::too_many_arguments)]
  fn new_stream_with(
    &self,
    id: StreamId,
    request_headers: Option<HeaderMap>,
    route: bool,
    end_stream: bool,
    remote: Option<SocketAddr>,
    routes: router::Snapshot,
    filters: bool,
  ) -> Kept<ActiveStream> {
    let remote = remote.or(self.downstream.remote);
    let is_head = request_headers
      .as_ref()
      .is_some_and(|h| h.get(b":method") == Some(b"HEAD"));
    let now_ns = self.shared.env.monotonic_nanos();
    let (start_ms, start_ns) = if self.stream_begun {
      self.stream_start
    } else {
      (self.shared.env.now_millis(), now_ns)
    };
    let mut timing = crate::format::Timing {
      start: start_ns,
      downstream_connection_begin: self.began,
      ..Default::default()
    };
    if request_headers.is_some() {
      timing.last_downstream_header_rx = Some(now_ns);
    }
    if end_stream {
      timing.last_downstream_rx = Some(now_ns);
    }
    let mut state = StreamState {
      request_headers,
      go_away_sent: self.go_away_sent,
      buffer_limit: u64::from(self.buffer_limit),
      events: Arc::downgrade(&self.events),
      stream_id: id,
      info: Info {
        clock: Some(self.numbers[0].clone()),
        monotonic: Some(self.numbers[1].clone()),
        random: Some(self.numbers[2].clone()),
        start_ms,
        remote,
        direct_remote: self.downstream.direct_remote.or(self.downstream.remote),
        connection_remote: self.downstream.remote,
        direct_local: self.downstream.direct_local.or(self.downstream.local),
        local: self.downstream.local,
        connection_id: self.downstream.id,
        requested_server_name: self.downstream.requested_server_name.clone(),
        certificates: self.downstream.certificates.clone(),
        filter_chain_name: self.downstream.filter_chain_name.clone(),
        listener_direction: self.downstream.listener_direction,
        timing,
        http10: self.codec.http10(),
        http2: self.is_multiplexed(),
        ..Default::default()
      },
      local_reply_config: self.shared.settings.local_reply.clone(),
      ..Default::default()
    };
    state
      .info
      .filter_state
      .set_connection_objects(self.objects.clone());
    if let Some(inherited) = self.inherited.clone() {
      state.info.start_ms = inherited.start_ms;
      state.info.timing = inherited.timing;
      state.info.bytes_received = inherited.bytes_received;
      state.info.filter_state = inherited.filter_state;
    }
    if route {
      state.set_routes(
        routes.clone(),
        self.shared.env.random(),
        ConnectionMatch {
          peer_certificate_presented: self.downstream.peer_certificate_presented,
          remote,
        },
      );
    }
    // `FilterManager::requestHeadersInitialized`: local replies are gRPC's only for a POST, as
    // gRPC over HTTP/2 requires.
    let is_grpc = state
      .request_headers
      .as_ref()
      .is_some_and(|h| router::is_grpc_request(h) && h.get(b":method") == Some(b"POST".as_slice()));
    let (configured, upgrade_chain): (&[ConfiguredFilter], _) = if filters {
      self.chain_filters(&mut state)
    } else {
      (&[], None)
    };
    let mut filters = crate::filter_chain::Filters::with_capacity(configured.len());
    let mut names = smallvec::SmallVec::with_capacity(configured.len());
    for f in configured {
      if !state.filter_disabled(&f.name).unwrap_or(f.disabled) {
        names.push(f.name.clone());
        filters.push(f.factory.create_in(&mut state.info.filter_state));
      }
    }
    state.filter_names = names;
    // The stream is large: it is built as it goes in its box, and set up there.
    self.streams_made.set(self.streams_made.get() + 1);
    let mut stream = Kept::new(ActiveStream {
      id,
      serial: self.streams_made.get(),
      routes: routes.table,
      chain: FilterChain::new(state, filters),
      sent_upstream: false,
      request_sent: false,
      upstream_response_done: false,
      forwarded: None,
      upstream_try: None,
      head_stale: false,
      retry_priority: None,
      scheme_matched: false,
      timeout_retry_header_added: false,
      cluster_changed: false,
      refreshed_from: None,
      set_cookies: Vec::new(),
      timeouts: Timeouts::default(),
      retry: None,
      retry_lease: None,
      request_lease: None,
      kept_body: None,
      kept_frames: false,
      buffer_limit: 0,
      upstream_buffer_limit: 0,
      attempt: 1,
      retry_pending: false,
      timeout_retry: false,
      upstream_request_started: false,
      request_complete_ms: None,
      held: None,
      held_body: 0,
      upgrade_chain,
      websocket: false,
      original_connect_port: None,
      tunnel_connect: false,
      tunnel: false,
      tunnel_half_closed: false,
      informational: false,
      outlier_timeouts: Vec::new(),
      stat_names: StatNames::default().shared(),
      canary: false,
      grpc_deferred: false,
    });
    stream.chain.set_head_request(is_head);
    stream.chain.set_grpc_request(is_grpc);
    stream
  }

  /// `createUpgradeFilterChain`: an upgrade that its route or the connection manager allows gets
  /// the filters of its upgrade config, if it has any.
  fn chain_filters(&self, state: &mut StreamState) -> (&[ConfiguredFilter], Option<usize>) {
    let upgrade_type = state.request_headers.as_ref().and_then(|h| {
      if upgrade::is_upgrade(h) {
        h.get(b"upgrade").map(<[u8]>::to_vec)
      } else {
        upgrade::is_connect(h).then(|| b"CONNECT".to_vec())
      }
    });
    let Some(upgrade_type) = upgrade_type.filter(|_| !self.shared.upgrade_filters.is_empty())
    else {
      return (&self.shared.filters, None);
    };
    let table = state.route.table.clone();
    let route = state
      .route()
      .and_then(|s| table.as_ref()?.upgrade_enabled(s, &upgrade_type));
    if !upgrade::accepted(&upgrade_type, route, &self.shared.settings.upgrades) {
      return (&self.shared.filters, None);
    }
    let upgrades = &self.shared.upgrade_filters;
    match upgrades
      .iter()
      .position(|(t, _)| t.as_bytes().eq_ignore_ascii_case(&upgrade_type))
    {
      Some(i) => (&upgrades[i].1, Some(i)),
      None => (&self.shared.filters, None),
    }
  }

  fn start_stream(&mut self, id: StreamId, headers: HeaderMap, end_stream: bool) {
    self.redirects = RedirectState::default();
    self.start_stream_with(id, headers, end_stream, false);
  }

  /// `decodeHeaders`; an internally created stream, which follows a redirect, has its headers
  /// mutated already.
  fn start_stream_with(
    &mut self,
    id: StreamId,
    mut headers: HeaderMap,
    end_stream: bool,
    internal: bool,
  ) {
    let routes = self.shared.routes.snapshot_for(&headers);
    self.disarm(Timer::RequestHeaders);
    if self.overloaded() {
      // The stream gets no filters, as memory may be short.
      self
        .shared
        .settings
        .stats
        .inc(Stat::DownstreamRqOverloadClose);
      // `sendLocalReply` picks the route, which is none without `x-forwarded-proto`.
      let stream = self.new_stream_with(id, Some(headers), true, end_stream, None, routes, false);
      self.stream = Some(stream);
      let headers = if self.shared.settings.overload.append_local_overload {
        vec![(b"x-envoy-local-overloaded".to_vec(), b"true".to_vec())]
      } else {
        Vec::new()
      };
      self.reply_without_decoding(503, b"envoy overloaded".to_vec(), headers, "overload");
      return;
    }
    if !self.shared.settings.proxy_100_continue
      && headers
        .get(b"expect")
        .is_some_and(|v| v.eq_ignore_ascii_case(b"100-continue"))
    {
      self.charge_response(Some(100));
      if self.is_multiplexed() {
        let mut h = HeaderMap::new();
        h.add(b":status", b"100");
        self.codec.encode_informational(&h, &mut Vec::new());
      } else {
        self.send_downstream(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec());
      }
      headers.remove(b"expect");
    }
    self
      .user_agent
      .on_request(&headers, &self.shared.settings.stats);
    if let Some((status, details)) = early_rejection(&headers) {
      if details == "absolute_path_rejected" {
        self
          .shared
          .settings
          .stats
          .inc(Stat::DownstreamRqNonRelativePath);
      }
      self.stream =
        Some(self.new_stream(id, Some(headers), true, end_stream, None, routes.clone()));
      self.reply_without_decoding(status, Vec::new(), Vec::new(), details);
      return;
    }
    let settings = &self.shared.settings.path;
    let rejection = match path::normalize_path(&mut headers, settings) {
      PathAction::Continue => None,
      PathAction::Redirect if !router::is_grpc_request(&headers) => {
        let location = headers.get(b":path").unwrap_or_default().to_vec();
        Some((
          307,
          vec![(b"location".to_vec(), location)],
          Stat::DownstreamRqRedirectedWithNormalizedPath,
        ))
      },
      PathAction::Reject | PathAction::Redirect => {
        Some((400, Vec::new(), Stat::DownstreamRqFailedPathNormalization))
      },
    };
    if let Some((status, reply_headers, stat)) = rejection {
      self.shared.settings.stats.inc(stat);
      self.stream =
        Some(self.new_stream(id, Some(headers), true, end_stream, None, routes.clone()));
      self.reply_without_decoding(
        status,
        Vec::new(),
        reply_headers,
        "path_normalization_failed",
      );
      return;
    }
    let listener_port = self.downstream.local.map(|a| a.port());
    let stripped_port = path::normalize_host(&mut headers, settings, listener_port)
      .filter(|_| upgrade::is_connect(&headers));
    let remote = if internal {
      None
    } else {
      match self.mutate_request_headers(&mut headers, routes.table.internal_only_headers()) {
        Ok(origin) => origin.remote_address,
        Err(status) => {
          self
            .shared
            .settings
            .stats
            .inc(Stat::DownstreamRqRejectedViaIpDetection);
          self.stream =
            Some(self.new_stream(id, Some(headers), true, end_stream, None, routes.clone()));
          self.reply_without_decoding(
            status,
            Vec::new(),
            Vec::new(),
            "rejecting_because_detection_failed",
          );
          return;
        },
      }
    };
    // `CONNECT` is an upgrade of its own.
    let upgrade_type = if upgrade::is_upgrade(&headers) {
      Some(headers.get(b"upgrade").unwrap_or_default().to_vec())
    } else {
      upgrade::is_connect(&headers).then(|| b"CONNECT".to_vec())
    };
    let mut stream = self.new_stream(id, Some(headers), true, end_stream, remote, routes.clone());
    stream.original_connect_port = stripped_port;
    stream.chain.state_mut().info.request_headers_set = true;
    self.refresh_route_timeouts(stream.chain.state_mut());
    if !internal {
      self.decide_trace(stream.chain.state_mut());
    }
    if self.shared.settings.access_log_flush.on_new_request {
      log_state(
        &self.shared,
        stream.chain.state_mut(),
        AccessLogType::DownstreamStart,
      );
    }
    if let Some(upgrade_type) = upgrade_type {
      let selected = stream.chain.state_mut().route().cloned();
      let route = selected
        .as_ref()
        .and_then(|s| stream.routes.upgrade_enabled(s, &upgrade_type));
      let stats = &self.shared.settings.stats;
      if upgrade::accepted(&upgrade_type, route, &self.shared.settings.upgrades) {
        stats.inc(Stat::DownstreamCxUpgradesTotal);
        stats.inc(Stat::DownstreamCxUpgradesActive);
        self.counted_upgrade = true;
      } else if selected.is_some() {
        // Without a route, the router replies 404 instead. The rest of the connection could be
        // anything; it is not read as requests.
        stats.inc(Stat::DownstreamRqWsOnNonWsRoute);
        self.closing = true;
        stream.chain.state_mut().info.should_drain = true;
        self.stream = Some(stream);
        self.reply_without_decoding(403, Vec::new(), Vec::new(), "upgrade_failed");
        return;
      }
    }
    self.start_tracing(stream.chain.state_mut());
    let out = stream.chain.decode_headers(end_stream);
    self.stream = Some(stream);
    self.apply(out);
    self.touch_stream();
  }

  /// `mutateTracingRequestHeader` under the stream's route; the stream info keeps the reason.
  fn decide_trace(&self, state: &mut StreamState) {
    let Some(config) = &self.shared.settings.tracing else {
      return;
    };
    let selected = state.route().cloned();
    let sampling = selected
      .zip(state.route.table.clone())
      .and_then(|(s, t)| t.tracing(&s).0.cloned());
    let Some(h) = state.request_headers.as_mut() else {
      return;
    };
    let env = &self.shared.env;
    state.info.trace_reason = crate::tracing::decide(
      h,
      config,
      sampling.as_ref(),
      self.shared.settings.headers.pack_trace_reason,
      &mut || env.random(),
    );
  }

  /// `traceRequest`: the tracer's span starts, and the route's decorator applies.
  fn start_tracing(&self, state: &mut StreamState) {
    let Some(config) = &self.shared.settings.tracing else {
      return;
    };
    let mut tracing = crate::tracing::StreamTracing::default();
    if config.provider.is_some() {
      let Some(h) = state.request_headers.as_mut() else {
        return;
      };
      let span = crate::tracing::Span::start(
        h,
        self.span_kind(config),
        state.info.trace_reason,
        state.info.health_check,
        state.info.start_ms * 1_000_000,
      );
      // Without a span, the request is not decorated either.
      let Some(span) = span else {
        return;
      };
      state.info.trace_ids = span.ids();
      tracing.span = Some(span);
    }
    state.tracing = Some(tracing);
    self.decorate_request(state);
  }

  /// What the tracer reads of the HCM's `tracing` when it starts a span.
  fn span_kind(&self, config: &crate::tracing::TracingConfig) -> crate::tracing::SpanKind {
    crate::tracing::SpanKind {
      egress: self.downstream.outbound,
      spawn_upstream_span: config.spawn_upstream_span,
    }
  }

  /// `refreshTracing`, once the stream's route changed.
  fn refresh_tracing(&self, state: &mut StreamState) {
    if state.tracing.is_some() && state.request_headers.is_some() {
      self.decide_trace(state);
      if let Some(span) = state.tracing.as_ref().and_then(|t| t.span.as_ref()) {
        if span.use_local_decision() {
          span.set_sampled(!state.info.health_check && state.info.trace_reason.traced());
        }
      }
      self.decorate_request(state);
    }
  }

  /// `finalizeDownstreamSpan` of a stream that is complete.
  fn finish_span(&self, stream: &mut ActiveStream) {
    if let Some(config) = &self.shared.settings.tracing {
      stream.chain.state_mut().finish_span(config);
    }
  }

  /// `setRequestDecorator` with the route's decorator; without a route, the last one stays.
  fn decorate_request(&self, state: &mut StreamState) {
    let Some(config) = &self.shared.settings.tracing else {
      return;
    };
    let selected = state.route().cloned();
    let found = selected.zip(state.route.table.clone()).map(|(s, t)| {
      let (sampling, decorator) = t.tracing(&s);
      (
        decorator.cloned(),
        sampling.is_some_and(|s| s.operation),
        t.span_tags(&s).cloned(),
      )
    });
    let (Some(t), Some(h)) = (state.tracing.as_mut(), state.request_headers.as_mut()) else {
      return;
    };
    let (decorator, operation) = match found {
      Some((decorator, route_operation, route_tags)) => {
        t.route_tags = route_tags;
        (decorator, config.sampling.operation || route_operation)
      },
      None => (t.decorator.clone(), t.operation),
    };
    t.decorate_request(h, self.downstream.outbound, decorator, operation);
  }

  /// `ConnectionManagerUtility::mutateRequestHeaders`.
  fn mutate_request_headers(
    &self,
    h: &mut HeaderMap,
    internal_only_headers: &[Vec<u8>],
  ) -> Result<request_headers::RequestOrigin, u32> {
    let env = &self.shared.env;
    let early = &self.shared.settings.early_header_mutations;
    if !early.is_empty() {
      let now = env.now_millis();
      let info = StreamInfo {
        start_ms: if self.stream_begun {
          self.stream_start.0
        } else {
          now
        },
        now_ms: now,
        http10: self.codec.http10(),
        http2: self.is_multiplexed(),
        remote: self.downstream.remote,
        direct_remote: self.downstream.direct_remote.or(self.downstream.remote),
        connection_remote: self.downstream.remote,
        direct_local: self.downstream.direct_local.or(self.downstream.local),
        local: self.downstream.local,
        connection_id: self.downstream.id,
        requested_server_name: &self.downstream.requested_server_name,
        certificates: self.downstream.certificates.as_deref(),
        filter_chain_name: &self.downstream.filter_chain_name,
        listener_direction: self.downstream.listener_direction,
        ..StreamInfo::default()
      };
      early.apply(h, &info);
    }
    request_headers::mutate_request_headers(
      h,
      &self.downstream,
      &self.shared.settings.headers,
      internal_only_headers,
      || env.request_id(),
    )
  }

  /// `onUpstream1xxHeaders`: the router retries no more, and with `proxy_100_continue`, the first
  /// informational response reaches the client.
  fn informational_response(&mut self, mut headers: HeaderMap) {
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    if std::mem::replace(&mut stream.informational, true) {
      return;
    }
    stream.retry = None;
    self.reset_other_tries();
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    if !self.shared.settings.proxy_100_continue {
      return;
    }
    if let Some((selected, _)) = stream.forwarded.as_ref() {
      stream
        .routes
        .remove_response_headers(selected, &mut headers);
    }
    request_headers::mutate_response_headers(
      &mut headers,
      stream.chain.state().request_headers.as_ref(),
      &self.shared.settings.headers,
    );
    if let Some(p) = &self.shared.settings.proxy_status {
      let info = &stream.chain.state().info;
      p.apply(
        &mut headers,
        &info.response_flags,
        info.response_code_details.as_deref(),
      );
    }
    self.charge_response(status_code(&headers));
    let mut out = Vec::new();
    self.codec.encode_informational(&headers, &mut out);
    self.send_downstream(out);
  }

  /// `ActiveStream::encodeHeaders` and `mutateResponseHeaders`.
  fn finalize_response_headers(&self, h: &mut HeaderMap, request: Option<&HeaderMap>) {
    if !h.contains(b"date") {
      h.add(b"date", &self.shared.env.http_date());
    }
    let server = self.shared.settings.server_name.as_bytes();
    match self.shared.settings.server_header {
      ServerHeader::Overwrite => h.set_in_place(b"server", server),
      ServerHeader::AppendIfAbsent if !h.contains(b"server") => h.add(b"server", server),
      ServerHeader::AppendIfAbsent | ServerHeader::PassThrough => {},
    }
    request_headers::mutate_response_headers(h, request, &self.shared.settings.headers);
    if let (Some(p), Some(s)) = (&self.shared.settings.proxy_status, &self.stream) {
      let info = &s.chain.state().info;
      p.apply(
        h,
        &info.response_flags,
        info.response_code_details.as_deref(),
      );
    }
    if !self.is_multiplexed() {
      self.add_connection_header(h, request);
    }
    if let Some(t) = self
      .stream
      .as_ref()
      .and_then(|s| s.chain.state().tracing.as_ref())
    {
      t.decorate_response(h, self.downstream.outbound);
    }
  }

  /// The `connection` header of an HTTP/1 response.
  fn add_connection_header(&self, h: &mut HeaderMap, request: Option<&HeaderMap>) {
    // A tunnel's connection closes with it, and is no longer HTTP to say so.
    let tunneling = upgrade::is_tunnel(h, request);
    // An HTTP/1.0 response without a length ends with the connection.
    let http10 = self.codec.http10();
    let close = self.closing
      || self.draining
      || self.last_stream
      || !self.codec.keep_alive()
      || (http10 && !h.contains(b"content-length"));
    if close && !tunneling {
      h.add(b"connection", b"close");
    } else if http10 && !close {
      h.add(b"connection", b"keep-alive");
    }
  }

  /// `sendGoAwayAndClose` from a filter: a graceful go away starts a drain, and otherwise the
  /// connection closes at once, resetting the stream with `forced_goaway`.
  fn go_away(&mut self) -> bool {
    let Some(graceful) = self
      .stream
      .as_mut()
      .and_then(|s| s.chain.state_mut().go_away.take())
    else {
      return false;
    };
    self.go_away_sent = true;
    if graceful {
      if !self.draining && !self.closing {
        self.start_drain();
      }
      return false;
    }
    if let Some(s) = self.stream.as_deref_mut() {
      s.chain.state_mut().info.set_details("forced_goaway");
    }
    if self.is_multiplexed() {
      self.connection_request = Some(ConnectionRequest::Close);
      self.close_with(true);
      return true;
    }
    self.close_going_away();
    true
  }

  /// `sendGoAwayAndClose` closes the connection with the stream still in it.
  fn close_going_away(&mut self) {
    self.on_downstream_connection_end();
    if self.stream.is_some() || self.stream_begun {
      let stats = &self.shared.settings.stats;
      stats.inc(Stat::DownstreamCxDestroyLocalActiveRq);
      stats.inc(Stat::DownstreamCxDestroyActiveRq);
    }
    self.close_with(true);
  }

  fn apply(&mut self, outputs: crate::filter_chain::Outputs) {
    self.apply_outputs(outputs);
    // The request is decoded before its timer stops.
    self.settle_request_timeout();
  }

  fn apply_outputs(&mut self, outputs: crate::filter_chain::Outputs) {
    self.charge_filter_responses();
    if self.go_away() {
      return;
    }
    let serial = self.stream.as_deref().map(|s| s.serial);
    for output in outputs {
      // What a stream's filters put out is the stream's alone: once the stream is gone, as when
      // a reply ended it or a filter recreated it, the rest is not for the stream after it.
      if self.stream.as_deref().map(|s| s.serial) != serial {
        return;
      }
      if let ChainOutput::Watermark { direction, above } = output {
        self.on_filter_watermark(direction, above);
        continue;
      }
      if matches!(output, ChainOutput::RequestHeaders { .. })
        && self
          .stream
          .as_ref()
          .is_some_and(|s| s.chain.state().route.cleared)
      {
        if let Some(mut s) = self.stream.take() {
          self.refresh_route_timeouts(s.chain.state_mut());
          self.refresh_tracing(s.chain.state_mut());
          self.stream = Some(s);
        }
      }
      if !matches!(
        output,
        ChainOutput::RequestHeaders { .. }
          | ChainOutput::RequestData { .. }
          | ChainOutput::RequestTrailers
      ) {
        self.touch_stream();
      }
      if matches!(output, ChainOutput::ResponseHeaders { .. }) {
        self.disarm(Timer::Request);
        // A response before the whole request ends the HTTP/1 connection: the rest of the request
        // cannot be skipped to get to the next one.
        if !self.last_byte_received() && !self.is_multiplexed() {
          self.closing = true;
        }
      }
      let multiplexed = self.is_multiplexed();
      let downstream_protocol = self.downstream_protocol();
      let Some(stream) = self.stream.as_deref_mut() else {
        return;
      };
      let id = stream.id;
      let request_was_complete = stream.request_sent;
      let retry_pending = stream.retry_pending;
      let is_headers = matches!(output, ChainOutput::RequestHeaders { .. });
      // A stream of a multiplexed connection queues its response for the connection's codec.
      // What the head was written into goes back to the worker if nothing took it, as a request
      // to an HTTP/2 cluster or a reply does not.
      let mut buf = match output {
        ChainOutput::RequestHeaders { .. } => crate::spare::Buffer::head(),
        ChainOutput::ResponseHeaders { .. } if !multiplexed => crate::spare::Buffer::head(),
        _ => crate::spare::Buffer::default(),
      };
      let mut shadows = None;
      let mut shadow_write = None;
      let mut body_len = 0;
      let mut pieces: Option<(smallvec::SmallVec<[Body; 4]>, Vec<u8>)> = None;
      let upstream = match output {
        ChainOutput::RequestHeaders { end_stream } => {
          let state = stream.chain.state_mut();
          let selected = state.route().cloned();
          // The router keeps the route table of the route it forwards with.
          if let Some(table) = &state.route.table {
            stream.routes = table.clone();
          }
          let h = state.request_headers.get_or_insert_with(HeaderMap::new);
          let mut virtual_cluster = None;
          let stats = &self.shared.settings.stats;
          stats.inc(Stat::RqTotal);
          let decision = stream.routes.decide(
            selected.as_ref(),
            h,
            &self.shared.settings.router,
            state.info.view(),
            &mut virtual_cluster,
          );
          state.info.virtual_cluster = virtual_cluster;
          match decision {
            Decision::Reply {
              status,
              body,
              headers,
              details,
            } => {
              stream.upstream_response_done = true;
              let state = stream.chain.state_mut();
              if details == "route_not_found" {
                stats.inc(Stat::NoRoute);
                state.info.set_flag(ResponseFlag::NoRouteFound);
              } else if details == "direct_response" {
                stats.inc(Stat::RqDirectResponse);
              } else if details == "cluster_not_found" {
                stats.inc(Stat::NoCluster);
                state.info.set_flag(ResponseFlag::NoClusterFound);
                state.info.cluster_not_found = true;
              } else if details.starts_with("request_headers_failed_strict_check") {
                state
                  .info
                  .set_flag(ResponseFlag::InvalidEnvoyRequestHeaders);
              }
              state.request_local_reply(router_reply_with(status, body, headers, details));
              let out = stream.chain.poll();
              self.apply(out);
              continue;
            },
            Decision::Forward {
              cluster,
              timeouts,
              retry,
              buffer_limit,
              stat_names,
            } => {
              if let (Some(port), Some(h)) = (
                stream.original_connect_port,
                stream.chain.state_mut().request_headers.as_mut(),
              ) {
                path::restore_connect_port(h, port);
              }
              let redirects = selected
                .as_ref()
                .is_some_and(|s| stream.routes.internal_redirect_policy(s).is_some());
              stream.forwarded = selected.map(|s| (s, cluster));
              stream.stat_names = stat_names;
              stream.chain.state_mut().info.attempt_count = Some(stream.attempt);
              stream.timeouts = timeouts;
              // `shouldLoadShed`, which the router asks once it has an upstream to forward to.
              if crate::overload::sheds(&self.shared.settings.overload.filter_check) {
                stats.inc(Stat::RqOverloadLocalReply);
                stream.upstream_response_done = true;
                let mut reply =
                  router_reply(503, "envoy overloaded".to_string(), "overload".to_string());
                add_attempt_count(&stream.routes, stream, &mut reply);
                stream.chain.state_mut().request_local_reply(reply);
                let out = stream.chain.poll();
                self.apply(out);
                continue;
              }
              stream.kept_body =
                (redirects || retry.as_ref().is_some_and(|r| r.enabled())).then(Body::default);
              stream.retry_priority = retry
                .as_ref()
                .and_then(RetryState::retry_priority)
                .and_then(|(config, retries)| {
                  crate::downstream::RetryPriority::new(config, retries)
                });
              stream.retry = retry;
              let limit = stream.chain.state().buffer_limit;
              stream.buffer_limit = buffer_limit.unwrap_or(match limit {
                0 => u64::MAX,
                limit => limit,
              });
              // The router raises the stream's buffer limit to the route's.
              stream.upstream_buffer_limit = buffer_limit.map_or(limit, |route| route.max(limit));
            },
          }
          let requests = shadow_requests(&stream.routes, stream);
          if !requests.is_empty() {
            shadows = Some((requests, end_stream, stream.timeouts.global_ms));
          }
          let h = stream
            .chain
            .state_mut()
            .request_headers
            .get_or_insert_with(HeaderMap::new);
          // `acceptHeadersFromRouter`: the request body waits for the upstream to accept an
          // upgrade.
          stream.websocket = upgrade::is_websocket(h);
          if stream.websocket || upgrade::is_connect(h) || (!end_stream && upgrade::is_upgrade(h)) {
            stream.held = Some(Vec::new());
          }
          let tunnel = tunnel_head(
            &stream.routes,
            stream.forwarded.as_ref().map(|(s, _)| s),
            h,
            self.downstream.remote.zip(self.downstream.local),
          );
          stream.tunnel_connect = tunnel.is_some();
          stream.tunnel = tunnel.is_some();
          stream.tunnel_half_closed = false;
          if let Some((_, cluster)) = &stream.forwarded {
            self.client = upstream_codec(cluster, downstream_protocol, h, tunnel.is_some());
          }
          encode_upstream_headers(
            &mut self.client,
            &*self.shared.env,
            h,
            end_stream,
            tunnel.as_deref(),
            &mut buf,
          );
          stream.sent_upstream = true;
          stream.request_sent = end_stream;
          true
        },
        ChainOutput::RequestData {
          mut data,
          end_stream,
        } => {
          // `isEarlyConnectData`: a `CONNECT` request's data before its response started.
          if self
            .shared
            .settings
            .router
            .reject_connect_request_early_data
            && !data.is_empty()
            && !stream.chain.response_started()
            && stream
              .chain
              .state()
              .request_headers
              .as_ref()
              .is_some_and(upgrade::is_connect)
          {
            stream.upstream_response_done = true;
            let reply = router_reply_with(400, Vec::new(), Vec::new(), "early_connect_data");
            stream.chain.state_mut().request_local_reply(reply);
            let out = stream.chain.poll();
            self.apply(out);
            continue;
          }
          stream.request_sent |= end_stream;
          if !self.shadows.is_empty() {
            shadow_write = Some((data.share(), end_stream, None));
          }
          let redirects = stream
            .forwarded
            .as_ref()
            .is_some_and(|(s, _)| stream.routes.internal_redirect_policy(s).is_some());
          if !redirects && !stream.retry.as_ref().is_some_and(|r| r.enabled()) {
            stream.kept_body = None;
          }
          if let Some(kept) = stream.kept_body.as_mut() {
            if (kept.len() + data.len()) as u64 > stream.buffer_limit {
              // The router gives up on retries rather than buffer more.
              stream.kept_body = None;
              stream.retry = None;
              if let Some((_, cluster)) = &stream.forwarded {
                self.actions.push(Action::RouterStat(RouterStat::Cluster {
                  cluster: cluster.clone(),
                  stat: ClusterStat::RetryOrShadowAbandoned,
                }));
              }
              if retry_pending {
                self.retry_buffer_overflow();
                continue;
              }
            } else {
              // The kept body shares the pieces that go upstream.
              kept.append(data.share());
              stream.kept_frames = true;
            }
          }
          if !retry_pending {
            let len = data.len() as u64;
            body_len = len;
            if stream.held.is_some() {
              self
                .client
                .encode_request_data_owned(data.into_vec(), end_stream, &mut buf);
            } else if self.client.request_chunked()
              && matches!(self.upstream, Upstream::Ready { .. })
            {
              if !data.is_empty() {
                self.chunk_len += data.len();
                self.chunk.push(data);
              }
              if end_stream || !self.joining {
                let mut tail = Vec::new();
                self.client.frame_request_chunk(
                  std::mem::take(&mut self.chunk_len),
                  end_stream,
                  &mut buf,
                  &mut tail,
                );
                pieces = Some((std::mem::take(&mut self.chunk), tail));
              }
            } else {
              // The framing goes around the piece, which is not copied for it.
              let mut tail = Vec::new();
              let piece = self
                .client
                .encode_request_body(data, end_stream, &mut buf, &mut tail);
              pieces = Some((piece.into_iter().collect(), tail));
            }
            if stream.held.is_some() {
              stream.held_body += len;
            } else if let Some(r) = stream.chain.state_mut().info.try_log_mut() {
              r.bytes_sent += len;
            }
          }
          true
        },
        ChainOutput::RequestTrailers => {
          let trailers = stream
            .chain
            .state()
            .request_trailers
            .clone()
            .unwrap_or_default();
          if !retry_pending {
            self.client.encode_request_trailers(&trailers, &mut buf);
          }
          if !self.shadows.is_empty() {
            shadow_write = Some((Body::default(), true, Some(trailers)));
          }
          stream.request_sent = true;
          true
        },
        ChainOutput::ResponseHeaders { end_stream } => {
          // `ActiveStream::onLocalReply`: a 400 means a messaging error, so the HTTP/1 connection
          // closes once the stream completes.
          if stream.chain.local_reply_status() == Some(400)
            && !multiplexed
            && !self
              .shared
              .settings
              .http1
              .stream_error_on_invalid_http_message
          {
            stream.chain.state_mut().info.should_drain = true;
          }
          let mut h = stream
            .chain
            .state_mut()
            .response_headers
            .take()
            .unwrap_or_default();
          let request = stream.chain.state_mut().request_headers.take();
          let request_ended = stream
            .chain
            .state()
            .info
            .timing
            .last_downstream_rx
            .is_some();
          let should_drain = stream.chain.state().info.should_drain;
          self.check_drain_close();
          // `shouldDrainConnectionUponCompletion` closes an HTTP/1 connection after the stream.
          if should_drain {
            if multiplexed {
              self
                .connection_request
                .get_or_insert(ConnectionRequest::Drain);
            } else {
              self.last_stream = true;
            }
          }
          self.finalize_response_headers(&mut h, request.as_ref());
          self.charge_response(status_code(&h));
          if !request_ended {
            self
              .shared
              .settings
              .stats
              .inc(Stat::DownstreamRqResponseBeforeRqComplete);
          }
          self.codec.encode_headers(id, &h, end_stream, &mut buf);
          let now = self.shared.env.monotonic_nanos();
          let Some(stream) = self.stream.as_deref_mut() else {
            return;
          };
          let state = stream.chain.state_mut();
          state.request_headers = request;
          state.info.response_code = status_code(&h);
          let tunnel = upgrade::is_tunnel(&h, state.request_headers.as_ref());
          state.response_headers = Some(h);
          if tunnel && self.shared.settings.access_log_flush.on_tunnel_established {
            log_state(
              &self.shared,
              state,
              AccessLogType::DownstreamTunnelSuccessfullyEstablished,
            );
          }
          state.info.timing.first_downstream_tx = Some(now);
          if end_stream && !multiplexed {
            state.info.timing.last_downstream_tx = Some(now);
          }
          false
        },
        ChainOutput::ResponseData { data, end_stream } => {
          let len = data.len() as u64;
          // The framing goes around the piece, which is not copied for it.
          let mut tail = Vec::new();
          let piece = self
            .codec
            .encode_body(id, data, end_stream, &mut buf, &mut tail);
          pieces = Some((piece.into_iter().collect(), tail));
          let info = &mut stream.chain.state_mut().info;
          info.bytes_sent += len;
          if end_stream && !multiplexed {
            info.timing.last_downstream_tx = Some(self.shared.env.monotonic_nanos());
          }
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
          if !multiplexed {
            let info = &mut stream.chain.state_mut().info;
            info.timing.last_downstream_tx = Some(self.shared.env.monotonic_nanos());
          }
          false
        },
        ChainOutput::Reset => {
          self.shared.settings.stats.inc(Stat::DownstreamRqTxReset);
          if multiplexed {
            self.close();
          } else {
            self.close_reset_http1();
          }
          return;
        },
        ChainOutput::Recreate { response, body } => {
          self.recreate_from_filter(response.map(|r| *r), body);
          return;
        },
        ChainOutput::Watermark { .. } => continue,
      };
      if upstream {
        // Nothing more goes upstream once the upstream response is over or failed.
        if let Some(s) = self
          .stream
          .as_deref_mut()
          .filter(|s| !s.upstream_response_done)
        {
          match s.held.as_mut().filter(|_| !is_headers) {
            Some(held) => held.extend_from_slice(&buf),
            None => {
              let bytes = if buf.is_empty() {
                Vec::new()
              } else {
                buf.take()
              };
              self.send_upstream(bytes);
              if let Some((body, tail)) = pieces.take() {
                for piece in body {
                  self.send_upstream_body(piece);
                }
                self.send_upstream(tail);
              }
            },
          }
          self.half_close_tunnel();
          self.hold_request_body(body_len);
        }
        if let Some((requests, end_stream, timeout_ms)) = shadows {
          self.start_shadows(requests, end_stream, timeout_ms);
        }
        match shadow_write {
          Some((_, _, Some(trailers))) => self.shadow_trailers(&trailers),
          Some((data, end_stream, None)) => self.shadow_data(&data, end_stream),
          None => {},
        }
        if is_headers && self.stream.as_deref().is_some_and(|s| s.websocket) {
          // A WebSocket handshake is timed from its headers, as its request never ends.
          self.start_per_try_timer();
          let global_ms = self.stream.as_deref().map_or(0, |s| s.timeouts.global_ms);
          if global_ms > 0 {
            self.arm(Timer::Route, global_ms);
          }
        }
        if !request_was_complete && self.stream.as_deref().is_some_and(|s| s.request_sent) {
          if matches!(self.upstream, Upstream::Ready { .. }) {
            // The end of a body with a length has no bytes of its own.
            self.upstream_written();
          }
          self.on_request_complete();
        }
      } else {
        if !buf.is_empty() {
          self.send_downstream(buf.take());
        }
        if let Some((body, tail)) = pieces {
          for piece in body {
            self.push_downstream(piece);
          }
          self.send_downstream(tail);
        }
      }
    }
  }

  /// The router's `onRequestComplete`: the route timeout starts when the request is complete, and
  /// the per-try timeout once the request also has its upstream connection.
  fn on_request_complete(&mut self) {
    let now = self.shared.env.now_millis();
    if let Some(s) = self.stream.as_deref_mut() {
      s.request_complete_ms = Some(now);
    }
    let Some(s) = self.stream.as_deref() else {
      return;
    };
    if s.forwarded.is_none() || s.upstream_response_done {
      return;
    }
    let global_ms = s.timeouts.global_ms;
    if global_ms > 0 {
      self.arm(Timer::Route, global_ms);
    }
    if matches!(self.upstream, Upstream::Ready { .. }) {
      self.start_per_try_timer();
    }
  }

  fn start_per_try_timer(&mut self) {
    let Some(s) = self.stream.as_deref() else {
      return;
    };
    if s.forwarded.is_none() || s.upstream_response_done {
      return;
    }
    let (per_try_ms, idle_ms) = (s.timeouts.per_try_ms, s.timeouts.per_try_idle_ms);
    let Some(id) = self.upstream.id() else {
      return;
    };
    if per_try_ms > 0 && !self.is_armed(Timer::PerTry(id)) {
      self.arm(Timer::PerTry(id), per_try_ms);
    }
    if idle_ms > 0 && !self.is_armed(Timer::PerTryIdle(id)) {
      self.arm(Timer::PerTryIdle(id), idle_ms);
    }
  }

  /// `resetPerTryIdleTimer`, for a read from the upstream that does not end the response.
  fn restart_per_try_idle_timer(&mut self) {
    let (Some(s), Some(id)) = (self.stream.as_deref(), self.upstream.id()) else {
      return;
    };
    if self.is_armed(Timer::PerTryIdle(id)) {
      self.arm(Timer::PerTryIdle(id), s.timeouts.per_try_idle_ms);
    }
  }

  /// Only the current try has per-try timers: a kept try's ended with its per-try timeout.
  fn disarm_per_try_timers(&mut self) {
    let actions = &mut self.actions;
    self.timers.retain(|(t, token)| {
      let per_try = matches!(t, Timer::PerTry(_) | Timer::PerTryIdle(_));
      if per_try {
        actions.push(Action::CancelTimer(*token));
      }
      !per_try
    });
  }

  fn disarm_try_timers(&mut self, id: UpstreamId) {
    self.disarm(Timer::PerTry(id));
    self.disarm(Timer::PerTryIdle(id));
    self.disarm(Timer::UpstreamDuration(id));
    self.disarm(Timer::UpstreamLog(id));
  }

  fn stop_router_timers(&mut self) {
    self.disarm(Timer::Route);
    self.disarm_per_try_timers();
    self.disarm(Timer::Retry);
  }

  fn is_armed(&self, timer: Timer) -> bool {
    self.timers.iter().any(|(t, _)| *t == timer)
  }

  fn arm(&mut self, timer: Timer, ms: u64) {
    self.disarm(timer);
    self.next_timer_token += 1;
    let token = self.next_timer_token;
    self.timers.push((timer, token));
    self.actions.push(Action::SetTimer { token, ms });
  }

  fn disarm(&mut self, timer: Timer) {
    if let Some(i) = self.timers.iter().position(|(t, _)| *t == timer) {
      let (_, token) = self.timers.swap_remove(i);
      self.actions.push(Action::CancelTimer(token));
    }
  }

  /// The timer `token` fired. A timer that was disarmed or replaced does nothing.
  pub fn on_timer(&mut self, token: u64) -> Vec<Action> {
    if let Some(i) = self.timers.iter().position(|(_, t)| *t == token) {
      let (timer, _) = self.timers.swap_remove(i);
      if !self.closed {
        match timer {
          Timer::Route => {
            self.outlier_timeout_of_awaiting_tries();
            self.charge_route_timeout(self.timeout_status());
            self.on_upstream_timeout("response_timeout");
          },
          Timer::PerTry(id) if self.upstream.id() == Some(id) => {
            // The per-try idle timer goes too, so that reads do not restart it. Once the response
            // started, it runs on up to the route timeout.
            self.disarm(Timer::PerTryIdle(id));
            if !self.response_started() {
              self.flag_try(ResponseFlag::UpstreamRequestTimeout);
              self.on_per_try_timeout("upstream_per_try_timeout", ClusterStat::PerTryTimeout);
            }
          },
          Timer::PerTryIdle(id) if self.upstream.id() == Some(id) => {
            self.disarm(Timer::PerTry(id));
            self.flag_try(ResponseFlag::StreamIdleTimeout);
            self.on_per_try_timeout(
              "upstream_per_try_idle_timeout",
              ClusterStat::PerTryIdleTimeout,
            );
          },
          Timer::PerTry(_) | Timer::PerTryIdle(_) => {},
          Timer::Retry => self.do_retry(),
          Timer::StreamIdle => {
            if self.deadline_passed(timer) {
              self.stream_timeout(
                Stat::DownstreamRqIdleTimeout,
                "stream timeout",
                "stream_idle_timeout",
                None,
                Some(ResponseFlag::StreamIdleTimeout),
              );
            }
          },
          Timer::Request => self.stream_timeout(
            Stat::DownstreamRqTimeout,
            "request timeout",
            "request_overall_timeout",
            None,
            None,
          ),
          Timer::RequestHeaders => self.stream_timeout(
            Stat::DownstreamRqHeaderTimeout,
            "request header timeout",
            "request_header_timeout",
            None,
            None,
          ),
          Timer::StreamDuration => self.stream_timeout(
            Stat::DownstreamRqMaxDurationReached,
            "downstream duration timeout",
            "max_duration_timeout",
            Some(GRPC_DEADLINE_EXCEEDED),
            None,
          ),
          Timer::ConnectionIdle => {
            if self.deadline_passed(timer) {
              self.on_connection_idle();
            }
          },
          Timer::ConnectionDuration => self.on_connection_duration(),
          Timer::Drain => self.on_drain_timeout(),
          Timer::ProactiveDrain => self.on_proactive_drain_timeout(),
          Timer::AccessLogFlush => self.on_access_log_flush(),
          Timer::UpstreamLog(id) => self.on_upstream_log_flush(id),
          Timer::Shadow(id) => self.on_shadow_timeout(id),
          Timer::Callout(id) => self.on_callout_timeout(id),
          Timer::CalloutPerTry(id) => self.on_callout_per_try_timeout(id),
          Timer::CalloutRetry(id) => self.retry_callout(id),
          Timer::DetachedStream(id) => self.close_detached_stream(id),
          Timer::UpstreamDuration(id) => {
            let focused = self.focus(id);
            if self.upstream.id() == Some(id) {
              self.on_upstream_max_duration();
            }
            if focused {
              self.unfocus();
            }
          },
        }
      }
    }
    self.take_actions()
  }

  /// The tokens of the timers still armed, which stop with the stream that is done.
  pub fn take_timers(&mut self) -> impl Iterator<Item = u64> {
    std::mem::take(&mut self.timers)
      .into_iter()
      .map(|(_, token)| token)
  }

  fn stop_all_timers(&mut self) {
    for (_, token) in std::mem::take(&mut self.timers) {
      self.actions.push(Action::CancelTimer(token));
    }
    self.deadlines.clear();
    self.stream_begun = false;
  }

  /// Moves a moving timer's deadline to `ms` from now, arming the timer only if it would fire
  /// after the deadline.
  fn set_deadline(&mut self, timer: Timer, ms: u64) {
    debug_assert!(MOVING.contains(&timer));
    let at = self.shared.env.monotonic_millis().saturating_add(ms);
    let i = self.deadlines.iter().position(|(t, ..)| *t == timer);
    let fires = match i.map(|i| self.deadlines[i].2) {
      Some(fires) if fires <= at && self.is_armed(timer) => fires,
      _ => {
        self.arm(timer, ms);
        at
      },
    };
    match i {
      Some(i) => self.deadlines[i] = (timer, Some(at), fires),
      None => self.deadlines.push((timer, Some(at), fires)),
    }
  }

  /// Takes away a moving timer's deadline; its armed timer does nothing when it fires.
  fn clear_deadline(&mut self, timer: Timer) {
    if let Some(d) = self.deadlines.iter_mut().find(|(t, ..)| *t == timer) {
      d.1 = None;
    }
  }

  /// A moving timer fired: whether its deadline passed. A timer that fired before its deadline is
  /// armed again for the rest.
  fn deadline_passed(&mut self, timer: Timer) -> bool {
    let Some(i) = self.deadlines.iter().position(|(t, ..)| *t == timer) else {
      return false;
    };
    let Some(at) = self.deadlines[i].1 else {
      return false;
    };
    let now = self.shared.env.monotonic_millis();
    if now < at {
      self.arm(timer, at - now);
      self.deadlines[i].2 = at;
      return false;
    }
    self.deadlines[i].1 = None;
    true
  }

  /// `newStream`: the stream's timers start with its first byte, and the connection is no
  /// longer idle.
  fn maybe_begin_stream(&mut self) {
    if self.stream.is_some() || self.stream_begun || self.codec.is_idle() || self.codec.is_closed()
    {
      return;
    }
    self.begin_stream(false);
    self.stream_run = self.pump_runs;
    if !self.is_multiplexed() && self.unwritten_responses() >= MAX_OUTBOUND_RESPONSES {
      self.response_flood();
    }
  }

  /// How many responses the connection has not written all of to its socket as a request begins.
  /// Envoy's codec reads a request after the one before it in the same dispatch when that one's
  /// response was made at once, and the connection writes the response only when its event loop
  /// comes to it: such responses have not been written. A response that took longer was written
  /// before the codec read on, if the connection was writing what it was given.
  fn unwritten_responses(&mut self) -> usize {
    let run = self.pump_runs;
    // Too few for a flood, or enough of them made at once: what the connection wrote need not
    // be asked.
    if self.response_ends.len() < MAX_OUTBOUND_RESPONSES
      || self
        .response_ends
        .iter()
        .filter(|(_, at_once)| *at_once == Some(run))
        .count()
        >= MAX_OUTBOUND_RESPONSES
    {
      return self.response_ends.len();
    }
    let pending: u64 = self
      .actions
      .iter()
      .map(|a| match a {
        Action::Downstream(b) => b.len() as u64,
        _ => 0,
      })
      .sum();
    let handed = self.downstream_written - pending;
    let sent = crate::downstream::with_connection(|c| c.sent())
      .flatten()
      .unwrap_or(handed);
    let written = if sent < handed { sent } else { u64::MAX };
    self
      .response_ends
      .retain(|(end, at_once)| *at_once == Some(run) || *end > written);
    self.response_ends.len()
  }

  /// `doFloodProtectionChecks` as a request begins with as many responses waiting to be written
  /// as Envoy's HTTP/1 codec lets wait: the stream the request began is reset, and the connection
  /// closes without a reply.
  fn response_flood(&mut self) {
    self.shared.settings.stats.inc(Stat::Http1ResponseFlood);
    // The codec fails the request before it has its headers, so it has no filters.
    let mut stream = self.new_stream_with(
      0,
      None,
      false,
      false,
      None,
      self.shared.routes.snapshot().into(),
      false,
    );
    let info = &mut stream.chain.state_mut().info;
    info.set_flag(ResponseFlag::DownstreamProtocolError);
    info.set_details(RESPONSE_FLOOD_DETAILS);
    self.stream = Some(stream);
    // `doConnectionClose` with the stream still in the connection, which it ends.
    self.on_downstream_connection_end();
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamCxDestroyLocalActiveRq);
    stats.inc(Stat::DownstreamCxDestroyActiveRq);
    self.close_with(true);
  }

  /// The timers and counts of a new stream. A recreated stream has its request already, and keeps
  /// the start time of the stream it replaces.
  fn begin_stream(&mut self, recreated: bool) {
    self.stream_begun = true;
    self.codec_end = None;
    self.awaiting_codec = false;
    self.count_stream();
    self.idle_since_drain_start = false;
    self.clear_deadline(Timer::ConnectionIdle);
    if !recreated {
      self.stream_start = (
        self.shared.env.now_millis(),
        self.shared.env.monotonic_nanos(),
      );
    }
    let t = self.shared.settings.timeouts;
    if !recreated && (t.max_stream_duration_ms > 0 || self.shared.routes.has_max_stream_durations())
    {
      self.stream_began_ms = self.shared.env.monotonic_millis();
    }
    self.stream_idle_ms = t.stream_idle_ms;
    self.flush_timeout_ms = t.stream_flush_ms;
    if t.stream_idle_ms > 0 {
      self.set_deadline(Timer::StreamIdle, t.stream_idle_ms);
    }
    if t.request_ms > 0 && !recreated {
      self.arm(Timer::Request, t.request_ms);
    }
    if t.request_headers_ms > 0 && !recreated {
      self.arm(Timer::RequestHeaders, t.request_headers_ms);
    }
    if t.max_stream_duration_ms > 0 {
      self.arm(Timer::StreamDuration, t.max_stream_duration_ms);
      self.duration_timer = true;
      self.duration_ms = t.max_stream_duration_ms;
    }
    let interval_ms = self.shared.settings.access_log_flush.interval_ms;
    if interval_ms > 0 {
      self.arm(Timer::AccessLogFlush, interval_ms);
    }
    self.requests += 1;
    if self.is_multiplexed() {
      return;
    }
    let max = self.shared.settings.max_requests_per_connection;
    if max > 0 && self.requests >= max {
      self
        .shared
        .settings
        .stats
        .inc(Stat::DownstreamCxMaxRequestsReached);
    }
    self.last_stream |= self.soft_drain || (max > 0 && self.requests >= max);
  }

  /// The stream is over: its timers stop, and the connection idle timer starts.
  fn end_stream_timers(&mut self) {
    self.stream_begun = false;
    self.duration_timer = false;
    self.clear_deadline(Timer::StreamIdle);
    self.disarm(Timer::Request);
    self.disarm(Timer::RequestHeaders);
    self.disarm(Timer::StreamDuration);
    self.disarm(Timer::AccessLogFlush);
    let idle_ms = self.shared.settings.timeouts.idle_ms;
    if !self.closed && idle_ms > 0 && !self.is_multiplexed() {
      self.set_deadline(Timer::ConnectionIdle, idle_ms);
    }
  }

  /// `resetIdleTimer`: activity on the stream moves its idle deadline.
  fn touch_stream(&mut self) {
    if self.stream_begun && self.stream_idle_ms > 0 {
      self.set_deadline(Timer::StreamIdle, self.stream_idle_ms);
    }
  }

  /// `refreshDurationTimeout` and `refreshIdleAndFlushTimeouts`, once the stream has a route.
  fn refresh_route_timeouts(&mut self, state: &mut StreamState) {
    let Some(selected) = state.route().cloned() else {
      return;
    };
    let Some(routes) = state.route.table.clone() else {
      return;
    };
    if let Some(ms) = routes.stream_idle_timeout(&selected) {
      self.stream_idle_ms = ms;
      if ms == 0 {
        self.clear_deadline(Timer::StreamIdle);
      }
    }
    // The HCM sets a stream flush timeout at all times, so the route's idle timeout never stands in
    // for it.
    if let Some(ms) = routes.flush_timeout(&selected) {
      self.flush_timeout_ms = ms;
    }
    let hcm_max_ms = self.shared.settings.timeouts.max_stream_duration_ms;
    let h = state.request_headers.get_or_insert_with(HeaderMap::new);
    match routes.stream_duration(&selected, h, hcm_max_ms, self.duration_timer) {
      StreamDuration::Keep => {},
      StreamDuration::Disable => self.disarm(Timer::StreamDuration),
      StreamDuration::Arm(ms) if ms == self.duration_ms && self.is_armed(Timer::StreamDuration) => {
      },
      StreamDuration::Arm(ms) => {
        self.duration_ms = ms;
        let used = self
          .shared
          .env
          .monotonic_millis()
          .saturating_sub(self.stream_began_ms);
        self.arm(Timer::StreamDuration, ms.saturating_sub(used));
        self.duration_timer = true;
      },
    }
  }

  /// `hasLastDownstreamByteReceived`.
  /// Stops the request timeout once the whole request is read and its end has got as far through
  /// the filters as Envoy's filter manager has it get.
  fn settle_request_timeout(&mut self) {
    if self.shared.settings.timeouts.request_ms == 0 {
      return;
    }
    let awaited = self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.request_end_awaited());
    if !awaited && self.last_byte_received() {
      self.disarm(Timer::Request);
    }
  }

  fn last_byte_received(&self) -> bool {
    self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.state().request_headers.is_some())
      && self.codec.request_complete()
  }

  /// The HCM's local reply when a stream timer fires: 504 once the request is complete and 408
  /// before, as `maybeRequestTimeoutCode` says; a reset if the response started.
  fn stream_timeout(
    &mut self,
    stat: Stat,
    body: &str,
    details: &str,
    grpc_status: Option<u32>,
    flag: Option<ResponseFlag>,
  ) {
    if !self.stream_begun {
      return;
    }
    self.shared.settings.stats.inc(stat);
    let status = if self.last_byte_received() { 504 } else { 408 };
    self.stop_router_timers();
    self.finish_upstream(false);
    self.close_hedges();
    if self.stream.is_none() {
      self.stream = Some(self.new_stream(
        0,
        None,
        false,
        false,
        None,
        self.shared.routes.snapshot().into(),
      ));
    }
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    stream.upstream_response_done = true;
    stream.retry_pending = false;
    if let Some(flag) = flag {
      stream.chain.state_mut().info.set_flag(flag);
    }
    // Unlike a codec error, the filters hear of the reply even if the response started, and the
    // stream is reset then.
    let mut reply = router_reply(status, body.to_string(), details.to_string());
    reply.grpc_status = grpc_status;
    stream.chain.state_mut().request_local_reply(reply);
    let out = stream.chain.poll();
    self.apply(out);
    self.maybe_finish();
    if self.stream.is_none() {
      self.pump();
    }
  }

  /// `onIdleTimeout`: an idle connection drains, or closes if it never had a byte.
  fn on_connection_idle(&mut self) {
    self
      .shared
      .settings
      .stats
      .inc(Stat::DownstreamCxIdleTimeout);
    if !self.saw_data {
      self.close_with(false);
    } else if !self.draining && !self.closing {
      self.start_drain();
    }
  }

  /// `onConnectionDurationTimeout`.
  fn on_connection_duration(&mut self) {
    self
      .shared
      .settings
      .stats
      .inc(Stat::DownstreamCxMaxDurationReached);
    if !self.saw_data {
      self.close_with(false);
    } else if !self.draining && !self.closing {
      if self
        .shared
        .settings
        .timeouts
        .http1_safe_max_connection_duration
      {
        self.soft_drain = true;
        self
          .shared
          .settings
          .stats
          .inc(Stat::DownstreamCxHttp1SoftDrain);
      } else {
        self.start_drain();
      }
    }
  }

  /// `startDrainSequence`.
  fn start_drain(&mut self) {
    if self.is_multiplexed() {
      self
        .connection_request
        .get_or_insert(ConnectionRequest::Drain);
      return;
    }
    self.draining = true;
    self.idle_since_drain_start = !self.stream_begun;
    let t = self.shared.settings.timeouts;
    let ms = self.jittered(t.drain_ms, t.drain_jitter_ms);
    self.arm(Timer::Drain, ms);
  }

  /// `ms` plus a random part of `max_jitter`, picked anew each time as v1 does.
  fn jittered(&self, ms: u64, max_jitter: u64) -> u64 {
    match max_jitter {
      0 => ms,
      max => ms + self.shared.env.random() % max,
    }
  }

  /// `onDrainTimeout`: the connection closes once it has no stream, right away if it had none
  /// all along the drain.
  fn on_drain_timeout(&mut self) {
    self.closing = true;
    if !self.stream_begun {
      self.close_with(!self.idle_since_drain_start);
    } else if self.proactive_drain {
      self.reset_tunnel_for_drain();
    }
  }

  /// The router's `onResponseTimeout` and `onPerTryTimeout` without retries: resets the upstream
  /// request and replies 504, or resets the stream if the response started.
  /// `onPerTryTimeoutCommon`: unless the router would hedge, the try ends and is retried, or the
  /// request fails as on a route timeout.
  /// `onPerTryTimeoutCommon`: `stat` counts the timeout unless the try is kept for hedging.
  fn on_per_try_timeout(&mut self, details: &str, stat: ClusterStat) {
    let id = match self.upstream {
      Upstream::Ready { id } => Some(id),
      _ => None,
    };
    if let Some(id) = id {
      self.outlier_timeout(id);
    }
    if self
      .stream
      .as_ref()
      .is_some_and(|s| s.timeouts.hedge_on_per_try_timeout)
    {
      self.hedge();
      return;
    }
    self.charge_cluster(stat);
    if let Some(id) = id {
      self.charge_host(id, HostStat::Timeout);
    }
    self.finish_upstream(false);
    if !self.retry_on_reset(ResetReason::LocalReset, true) {
      self.charge_abort(id, self.timeout_status());
      self.on_upstream_timeout(details);
    }
  }

  /// The router's `timeout_response_code_`.
  fn timeout_status(&self) -> u32 {
    if self
      .stream
      .as_ref()
      .is_some_and(|s| s.timeouts.alt_response)
    {
      204
    } else {
      504
    }
  }

  fn outlier(&mut self, id: UpstreamId, result: OutlierResult, status: u32) {
    self.actions.push(Action::Outlier { id, result, status });
  }

  /// A connection that could not be had, which `onUpstreamReset` reports unless the failure says
  /// nothing of the host.
  fn outlier_failure(&mut self, id: UpstreamId, failure: UpstreamFailure) {
    if matches!(
      failure,
      UpstreamFailure::LocalConnectionFailure
        | UpstreamFailure::RemoteConnectionFailure
        | UpstreamFailure::Timeout
    ) {
      self.outlier(id, OutlierResult::ConnectFailed, 0);
    }
  }

  /// The router's result for the response on `id`: its status, or that of its `grpc-status` for a
  /// gRPC request, says whether it failed.
  fn outlier_response(&mut self, id: UpstreamId, headers: &HeaderMap, grpc: bool) {
    let mut status = status_code(headers).unwrap_or_default();
    if grpc {
      if let Some(grpc_status) = headers.get(b"grpc-status").filter(|v| !v.is_empty()) {
        status = grpc_to_http_status(grpc_status);
      }
    }
    let result = if status >= 500 {
      OutlierResult::RequestFailed
    } else if headers.contains(b"x-envoy-degraded") {
      OutlierResult::RequestDegraded
    } else {
      OutlierResult::RequestSuccess
    };
    self.outlier(id, result, status);
    if headers.contains(b"x-envoy-immediate-health-check-fail") {
      self.actions.push(Action::HostUnhealthy(id));
    }
  }

  /// A timeout of the try on `id`, which outlier detection gets once.
  fn outlier_timeout(&mut self, id: UpstreamId) {
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    if stream.outlier_timeouts.contains(&id) {
      return;
    }
    stream.outlier_timeouts.push(id);
    let status = if stream.timeouts.alt_response {
      204
    } else {
      504
    };
    self.outlier(id, OutlierResult::Timeout, status);
  }

  /// `onResponseTimeout`: each try with a host that awaits its response headers timed out.
  fn outlier_timeout_of_awaiting_tries(&mut self) {
    let awaiting = self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.state().info.timing.first_upstream_rx.is_none());
    if let (Upstream::Ready { id }, true) = (&self.upstream, awaiting) {
      self.outlier_timeout(*id);
    }
    let kept: Vec<UpstreamId> = self
      .hedges
      .iter()
      .filter_map(|h| match h.upstream {
        Upstream::Ready { id } => Some(id),
        _ => None,
      })
      .collect();
    for id in kept {
      self.outlier_timeout(id);
    }
  }

  /// `onSoftPerTryTimeout`: the try is kept, and a retry goes out too if the request has retries
  /// left, whatever the policy retries on.
  fn hedge(&mut self) {
    let random = self.shared.env.random();
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    if stream.chain.response_started() || !matches!(self.upstream, Upstream::Ready { .. }) {
      return;
    }
    let Some(retry) = stream.retry.as_mut() else {
      return;
    };
    let status = retry.should_retry(true, random);
    let status = self.gate_retry(status);
    self.charge_no_retry(&status);
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    match status {
      RetryStatus::Yes { backoff_ms } => {
        let hedge = Hedge {
          upstream: std::mem::replace(&mut self.upstream, Upstream::None),
          client: std::mem::take(&mut self.client),
          info: stream.chain.state_mut().info.take_upstream_try(),
          upstream_try: stream.upstream_try,
          parked: false,
        };
        self.hedges.push(hedge);
        self.schedule_retry(backoff_ms, true);
      },
      RetryStatus::LimitExceeded => {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::UpstreamRetryLimitExceeded);
      },
      RetryStatus::Overflow => {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::UpstreamOverflow);
      },
      RetryStatus::No | RetryStatus::NoRuntime => {},
    }
  }

  /// Puts the kept try on the upstream connection `id` in the current try's place, for an event of
  /// it; [`Self::unfocus`] puts them back.
  fn focus(&mut self, id: UpstreamId) -> bool {
    let Some(i) = self
      .hedges
      .iter()
      .position(|h| !h.parked && h.upstream.id() == Some(id))
    else {
      return false;
    };
    self.trade_with(i);
    self.hedges[i].parked = true;
    self.focused = Some(id);
    true
  }

  /// After the event of the focused try: the parked try is the current one again, unless the
  /// focused one won and the others were reset. A focused try that ended is let go of.
  fn unfocus(&mut self) {
    let Some(id) = self.focused.take() else {
      return;
    };
    let Some(i) = self.hedges.iter().position(|h| h.parked) else {
      return;
    };
    let alive = self.upstream.id() == Some(id);
    self.trade_with(i);
    if alive {
      self.hedges[i].parked = false;
    } else {
      self.hedges.remove(i);
    }
  }

  fn trade_with(&mut self, i: usize) {
    let h = &mut self.hedges[i];
    std::mem::swap(&mut self.upstream, &mut h.upstream);
    std::mem::swap(&mut self.client, &mut h.client);
    if let Some(s) = self.stream.as_deref_mut() {
      std::mem::swap(&mut s.upstream_try, &mut h.upstream_try);
      s.chain.state_mut().info.swap_upstream_try(&mut h.info);
    }
  }

  /// Other tries may still answer: kept ones, the current one while a kept one's event is handled,
  /// or a retry that waits for its backoff.
  fn others_pending(&self) -> bool {
    self.stream.as_deref().is_some_and(|s| s.retry_pending)
      || self
        .hedges
        .iter()
        .any(|h| !matches!(h.upstream, Upstream::None))
  }

  /// Ends a try that failed while other tries may still answer, as the router does without
  /// replying.
  fn drop_try_for_others(&mut self) -> bool {
    if !self.others_pending() {
      return false;
    }
    self.finish_upstream(false);
    true
  }

  /// `resetOtherUpstreams` and `completeRetry`, once a try's response starts.
  fn reset_other_tries(&mut self) {
    self.close_hedges();
    let pending = self
      .stream
      .as_mut()
      .is_some_and(|s| std::mem::take(&mut s.retry_pending));
    if pending {
      self.disarm(Timer::Retry);
    }
  }

  fn close_hedges(&mut self) {
    let remote = self.downstream.remote;
    for mut h in std::mem::take(&mut self.hedges) {
      if let Some(id) = h.upstream.id() {
        self.disarm_try_timers(id);
        self.actions.push(Action::UpstreamClose(id));
      }
      if let Some(s) = self.stream.as_deref_mut() {
        log_hedge(&self.shared, s, &mut h, remote);
      }
    }
  }

  /// `UpstreamRequest::upstreamLog` of the current try. Once a try logs its end, it logs no more.
  fn log_try(&mut self, log_type: AccessLogType) {
    let remote = self.downstream.remote;
    if let Some(s) = self.stream.as_deref_mut() {
      log_try_of(&self.shared, s, log_type, remote);
    }
  }

  /// Sets a response flag in the current try's upstream request info.
  fn flag_try(&mut self, flag: ResponseFlag) {
    if let Some(r) = self
      .stream
      .as_mut()
      .and_then(|s| s.chain.state_mut().info.try_log_mut())
    {
      r.flags.set(flag);
    }
  }

  /// The upstream requests of an ending stream's tries are destroyed, and log their end.
  fn log_ended_tries(&mut self, stream: &mut ActiveStream) {
    // A callout that the stream's last filter run made for a cluster without a host is charged
    // even though the stream ends before its callouts would start.
    Self::charge_refused_callouts(&mut self.actions, stream.chain.state_mut());
    let remote = self.downstream.remote;
    log_try_of(&self.shared, stream, AccessLogType::UpstreamEnd, remote);
    for h in &mut self.hedges {
      log_hedge(&self.shared, stream, h, remote);
    }
  }

  /// `upstream_log_flush_timer_` of the try on the upstream connection `id` fired: the try is
  /// logged, unless it logged its end.
  fn on_upstream_log_flush(&mut self, id: UpstreamId) {
    if self.is_shadow(id) {
      self.on_shadow_log_flush(id);
      return;
    }
    let focused = self.focus(id);
    if self.upstream.id() == Some(id) {
      self.log_try(AccessLogType::UpstreamPeriodic);
      if self
        .stream
        .as_mut()
        .is_some_and(|s| s.chain.state_mut().info.try_log_mut().is_some())
      {
        let ms = self.shared.settings.router.upstream_log_flush_interval_ms;
        self.arm(Timer::UpstreamLog(id), ms);
      }
    }
    if focused {
      self.unfocus();
    }
  }

  /// `onStreamMaxDurationReached`: the try ends, and the router retries or replies.
  fn on_upstream_max_duration(&mut self) {
    self.charge_cluster(ClusterStat::MaxDurationReached);
    self.finish_upstream(false);
    if self.retry_on_reset(ResetReason::LocalReset, false) {
      return;
    }
    let status = if self.last_byte_received() { 504 } else { 408 };
    self.upstream_timeout_reply(
      status,
      "upstream max stream duration reached",
      "upstream_max_stream_duration_reached",
      ResponseFlag::UpstreamMaxStreamDurationReached,
      None,
    );
  }

  fn on_upstream_timeout(&mut self, details: &str) {
    let (status, body) = if self
      .stream
      .as_ref()
      .is_some_and(|s| s.timeouts.alt_response)
    {
      (204, "")
    } else {
      (504, "upstream request timeout")
    };
    let grpc = self
      .stream
      .as_ref()
      .and_then(|s| s.chain.state().request_headers.as_ref())
      .is_some_and(router::is_grpc_request);
    let deadline_exceeded = grpc
      && crate::runtime_feature!(
        "envoy.reloadable_features.grpc_timeout_returns_deadline_exceeded",
      );
    self.upstream_timeout_reply(
      status,
      body,
      details,
      ResponseFlag::UpstreamRequestTimeout,
      deadline_exceeded.then_some(4),
    );
  }

  fn upstream_timeout_reply(
    &mut self,
    status: u32,
    body: &str,
    details: &str,
    flag: ResponseFlag,
    grpc_status: Option<u32>,
  ) {
    if !self
      .stream
      .as_ref()
      .is_some_and(|s| !s.upstream_response_done)
    {
      return;
    }
    self.stop_router_timers();
    self.finish_upstream(false);
    self.close_hedges();
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    stream.upstream_response_done = true;
    stream.retry_pending = false;
    stream.chain.state_mut().info.set_flag(flag);
    let mut reply = router_reply(status, body.to_string(), details.to_string());
    reply.grpc_status = grpc_status;
    add_attempt_count(&stream.routes, stream, &mut reply);
    stream.chain.state_mut().request_local_reply(reply);
    let out = stream.chain.poll();
    self.apply(out);
    self.maybe_finish();
    if self.stream.is_none() {
      self.pump();
    }
  }

  /// `UpstreamCodecFilter::CodecBridge::decodeHeaders` for a request waiting for the upstream to
  /// accept its upgrade. A 101 sends what was held. A WebSocket handshake answered with anything
  /// but an error fails: the router's upstream filters reply with the response's status and
  /// headers and no body, so `headers` become that reply and this returns true.
  fn upgrade_response(&mut self, headers: &mut HeaderMap) -> bool {
    let Some(stream) = self.stream.as_deref_mut() else {
      return false;
    };
    if stream.held.is_none() || stream.chain.response_started() {
      return false;
    }
    let status = headers
      .get(b":status")
      .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u32>().ok())
      .unwrap_or(0);
    let connect = stream
      .chain
      .state()
      .request_headers
      .as_ref()
      .is_some_and(upgrade::is_connect);
    if connect {
      // `paused_for_connect_`: the request's bytes go only into a tunnel.
      if (200 .. 300).contains(&status) {
        let held = release_held(stream);
        self.send_upstream(held);
      }
      return false;
    }
    if status == 101 {
      let held = release_held(stream);
      let websocket = stream.websocket;
      self.send_upstream(held);
      if websocket {
        self.disarm(Timer::Route);
        self.disarm_per_try_timers();
      }
      return false;
    }
    if stream.websocket
      && status >= 400
      && crate::runtime_feature!(
        "envoy.reloadable_features.strip_upgrade_header_on_failed_websocket_upgrades",
      )
    {
      headers.remove(b"upgrade");
      upgrade::remove_connection_tokens(headers, &[b"upgrade"]);
    }
    if !stream.websocket || status >= 400 {
      return false;
    }
    stream.held = None;
    stream.held_body = 0;
    headers.remove(b"content-length");
    headers.remove(b"content-type");
    if let Some(r) = stream.chain.state_mut().info.try_log_mut() {
      r.response_headers = Some(headers.clone());
      r.details = Some("websocket_handshake_unsuccessful".into());
    }
    true
  }

  fn response_started(&self) -> bool {
    self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.response_started())
  }

  /// `shouldRetryHeaders`: retries instead of forwarding the response if the policy says so. A kept
  /// try is not retried again, but says whether it would have been.
  fn retry_on_headers(&mut self, headers: &HeaderMap, end_stream: bool) -> HeadersRetry {
    let random = self.shared.env.random();
    let env = &self.shared.env;
    let Some(stream) = self.stream.as_deref_mut() else {
      return HeadersRetry::No;
    };
    if stream.chain.response_started() {
      return HeadersRetry::No;
    }
    let Some(retry) = stream.retry.as_mut() else {
      return HeadersRetry::No;
    };
    if self.focused.is_some() {
      return if retry.would_retry_headers(headers) {
        HeadersRetry::CouldNot
      } else {
        HeadersRetry::No
      };
    }
    let now_secs = || env.now_millis() / 1000;
    let status = retry.should_retry_headers(headers, now_secs, random);
    let status = self.gate_retry(status);
    self.charge_no_retry(&status);
    let Some(stream) = self.stream.as_deref_mut() else {
      return HeadersRetry::No;
    };
    let backoff_ms = match status {
      RetryStatus::Yes { backoff_ms } => backoff_ms,
      RetryStatus::LimitExceeded => {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::UpstreamRetryLimitExceeded);
        return HeadersRetry::CouldNot;
      },
      RetryStatus::Overflow => {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::UpstreamOverflow);
        return HeadersRetry::CouldNot;
      },
      RetryStatus::No | RetryStatus::NoRuntime => return HeadersRetry::No,
    };
    let try_id = stream.upstream_try;
    let reusable = end_stream && stream.request_sent && self.client.reusable();
    self.charge_retried(try_id, status_code(headers).unwrap_or_default());
    self.finish_upstream(reusable);
    self.schedule_retry(backoff_ms, false);
    HeadersRetry::Retried
  }

  /// `setupRedirect` and `convertRequestHeadersForInternalRedirect`: follows the upstream's
  /// redirect with a new stream, if the route's policy allows it.
  fn internal_redirect(&mut self, response: &HeaderMap, end_stream: bool) -> bool {
    let Some(stream) = self.stream.as_deref() else {
      return false;
    };
    let Some((selected, _)) = stream.forwarded.clone() else {
      return false;
    };
    let routes = stream.routes.clone();
    let Some(policy) = routes.internal_redirect_policy(&selected) else {
      return false;
    };
    let status = response
      .get(b":status")
      .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u32>().ok())
      .unwrap_or(0);
    if !policy.redirects(status) {
      return false;
    }
    // The request must be whole and kept, as redirects are not supported for streaming requests.
    if stream.chain.response_started() || !stream.request_sent || stream.kept_body.is_none() {
      return self.redirect_failed();
    }
    let Some(location) = response
      .get(b"location")
      .filter(|l| request_line::url_is_valid(l, false))
    else {
      return self.redirect_failed();
    };
    let Some(url) = request_line::parse_absolute_url(location) else {
      return self.redirect_failed();
    };
    let Some(request) = stream
      .chain
      .state()
      .request_headers
      .as_ref()
      .filter(|h| h.contains(b":path"))
    else {
      return self.redirect_failed();
    };
    let scheme_is_http = request
      .get(b":scheme")
      .is_some_and(|s| s.eq_ignore_ascii_case(b"http"))
      || !self.downstream.ssl;
    let target_is_http = url.scheme.eq_ignore_ascii_case(b"http");
    if (!policy.allow_cross_scheme_redirect && scheme_is_http != target_is_http)
      || self.redirects.count >= policy.max_internal_redirects
    {
      return self.redirect_failed();
    }
    let original_url = [
      if scheme_is_http {
        &b"http"[..]
      } else {
        b"https"
      },
      b"://",
      request.get(b":authority").unwrap_or_default(),
      request.get(b":path").unwrap_or_default(),
    ]
    .concat();
    let mut headers = request.clone();
    let mut body = stream.kept_body.clone().unwrap_or_default();
    for name in &policy.response_headers_to_copy {
      headers.remove(name);
      for value in response.get_all(name) {
        headers.add_request_header(name, value);
      }
    }
    headers.set_in_place(b":scheme", url.scheme);
    headers.set_in_place(b":authority", url.host_and_port);
    let path = url.path_and_query;
    let path = match path.iter().position(|c| *c == b'#') {
      Some(i) => &path[.. i],
      None => path,
    };
    headers.set_in_place(b":path", path);
    // `clearRouteCache`: the stream keeps the target's route even if the redirect then fails.
    let Some((target, target_routes)) = self.stream.as_deref_mut().and_then(|s| {
      let state = s.chain.state_mut();
      Some((state.reroute(&headers)?, state.route.table.clone()?))
    }) else {
      return self.redirect_failed();
    };
    let empty = crate::filter_state::FilterState::default();
    let filter_state = self
      .stream
      .as_deref()
      .map_or(&empty, |s| &s.chain.state().info.filter_state);
    if !policy.accepts(
      &mut self.redirects,
      filter_state,
      routes.route_name(&selected),
      target_routes.route_name(&target),
      !scheme_is_http,
      !target_is_http,
    ) {
      return self.redirect_failed();
    }
    if status == 303 && !matches!(headers.get(b":method"), Some(b"GET" | b"HEAD")) {
      headers.set_in_place(b":method", b"GET");
      headers.remove(b"content-length");
      body = Body::default();
    }
    self.redirects.count += 1;
    headers.set_in_place(b"x-envoy-original-url", &original_url);
    let reusable = end_stream && self.client.reusable();
    self.charge_cluster(ClusterStat::InternalRedirectSucceeded);
    // The upstream request logs the request headers the redirect rewrote, and its span is
    // finished once the stream has the redirect for its response.
    let original = self.stream.as_mut().map(|s| {
      let state = s.chain.state_mut();
      (
        state.request_headers.replace(headers.clone()),
        state.info.response_code.replace(status),
      )
    });
    self.log_try(AccessLogType::UpstreamEnd);
    if let (Some(s), Some((request_headers, response_code))) =
      (self.stream.as_deref_mut(), original)
    {
      let state = s.chain.state_mut();
      state.request_headers = request_headers;
      state.info.response_code = response_code;
    }
    self.finish_upstream(reusable);
    self.recreate_stream(headers, body, Some(response.clone()));
    true
  }

  /// `setupRedirect` could not follow the redirect, which the router then forwards.
  fn redirect_failed(&mut self) -> bool {
    self.charge_cluster(ClusterStat::InternalRedirectFailed);
    false
  }

  /// A filter's `recreateStream`: the stream starts over with the request's headers and the
  /// request body that filters, or else the router, buffered.
  fn recreate_from_filter(&mut self, response: Option<HeaderMap>, body: Vec<u8>) {
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    let headers = stream
      .chain
      .state()
      .request_headers
      .clone()
      .unwrap_or_default();
    let body = if body.is_empty() {
      stream.kept_body.clone().unwrap_or_default()
    } else {
      Body::Owned(body)
    };
    let reusable = stream.request_sent && stream.upstream_response_done && self.client.reusable();
    self.finish_upstream(reusable);
    self.recreate_stream(headers, body, response);
  }

  /// `recreateStream`: the stream ends, and a new one takes over its codec stream with the
  /// redirected request and the request body.
  fn recreate_stream(&mut self, headers: HeaderMap, body: Body, response: Option<HeaderMap>) {
    let Some(mut old) = self.stream.take() else {
      return;
    };
    // The upstream requests log the request headers the redirect rewrote.
    let original = old
      .chain
      .state_mut()
      .request_headers
      .replace(headers.clone());
    self.log_ended_tries(&mut old);
    old.chain.state_mut().request_headers = original;
    self.close_hedges();
    self.recreating = true;
    self.complete(&mut old);
    self.recreating = false;
    let state = old.chain.state_mut();
    state.info.set_details("internal_redirect");
    state.request_headers = Some(headers.clone());
    let redirected = response.is_some();
    if let Some(response) = response {
      state.info.response_code = status_code(&response);
      state.response_headers = Some(response);
    }
    // `chargeStats` of the redirect response charges only the tracing stats.
    if redirected {
      self.charge_tracing(old.chain.state().info.trace_decision());
    }
    self.log_stream(&mut old);
    let info = &mut old.chain.state_mut().info;
    let mut timing = info.timing;
    timing.reset_upstream();
    timing.end = None;
    self.inherited = Some(Inherited {
      start_ms: info.start_ms,
      timing,
      bytes_received: info.bytes_received,
      filter_state: info.filter_state.take_for_recreated_stream(),
    });
    self.cancel_streaming_shadows();
    self.stop_router_timers();
    self.clear_deadline(Timer::StreamIdle);
    self.disarm(Timer::StreamDuration);
    self.duration_timer = false;
    self.begin_stream(true);
    let serial = self.streams_made.get() + 1;
    self.start_stream_with(old.id, headers, body.is_empty(), true);
    self.inherited = None;
    if !body.is_empty() {
      // A stream that was answered at once is gone, and the next request may have begun: the
      // body is the recreated stream's only.
      if let Some(s) = self.stream.as_deref_mut().filter(|s| s.serial == serial) {
        s.chain.state_mut().info.bytes_received += body.len() as u64;
        let out = s.chain.decode_data(body, true);
        self.apply(out);
      }
    }
    self.maybe_finish();
    if self.stream.is_none() {
      self.pump();
    }
  }

  /// `maybeRetryReset`: retries after the upstream request failed without a response, if the
  /// policy says so.
  fn retry_on_reset(&mut self, reason: ResetReason, timeout_retry: bool) -> bool {
    let random = self.shared.env.random();
    let Some(stream) = self.stream.as_deref_mut() else {
      return false;
    };
    if self.focused.is_some() {
      return false;
    }
    if stream.chain.response_started() || stream.upstream_response_done {
      return false;
    }
    let started = stream.upstream_request_started;
    let Some(retry) = stream.retry.as_mut() else {
      return false;
    };
    let would_retry = retry.would_retry_reset(reason, started);
    let status = retry.should_retry(would_retry, random);
    let status = self.gate_retry(status);
    self.charge_no_retry(&status);
    let Some(stream) = self.stream.as_deref_mut() else {
      return false;
    };
    let backoff_ms = match status {
      RetryStatus::Yes { backoff_ms } => backoff_ms,
      RetryStatus::LimitExceeded => {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::UpstreamRetryLimitExceeded);
        return false;
      },
      RetryStatus::Overflow => {
        let info = &mut stream.chain.state_mut().info;
        info.set_flag(ResponseFlag::UpstreamOverflow);
        return false;
      },
      RetryStatus::No | RetryStatus::NoRuntime => return false,
    };
    self.finish_upstream(false);
    self.schedule_retry(backoff_ms, timeout_retry);
    true
  }

  fn schedule_retry(&mut self, backoff_ms: u64, timeout_retry: bool) {
    if let Some(s) = self.stream.as_deref_mut() {
      s.retry_pending = true;
      s.timeout_retry = timeout_retry;
    }
    self.disarm_per_try_timers();
    self.arm(Timer::Retry, backoff_ms);
  }

  /// `doRetry`: sends the request again, with what the router kept of it, on a new connection.
  fn do_retry(&mut self) {
    let now = self.shared.env.now_millis();
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    if !std::mem::take(&mut stream.retry_pending) {
      return;
    }
    stream.attempt += 1;
    let info = &mut stream.chain.state_mut().info;
    info.attempt_count = Some(stream.attempt);
    let Some((mut selected, cluster)) = stream.forwarded.clone() else {
      return;
    };
    if stream.retry.as_ref().is_some_and(|r| r.refresh_cluster())
      && !stream.timeouts.hedge_on_per_try_timeout
    {
      let state = stream.chain.state_mut();
      if let Some(h) = state.request_headers.as_ref() {
        let (random, connection) = (state.route.random, state.route.connection);
        stream.routes.refresh_cluster(
          &mut selected,
          h,
          random,
          connection,
          Some(&state.info.filter_state),
          &mut state.route.tried,
        );
      }
      let refreshed: Arc<str> = selected.cluster().unwrap_or_default().into();
      stream.cluster_changed = refreshed != cluster;
      stream.refreshed_from = Some(cluster.clone());
      state.route.selected = Some(selected.clone());
      stream.forwarded = Some((selected.clone(), refreshed));
    }
    let ratelimited = stream
      .retry
      .as_ref()
      .is_some_and(|r| r.backoff_ratelimited());
    self.charge_do_retry(ratelimited);
    let downstream_protocol = self.downstream_protocol();
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    let elapsed = stream
      .request_complete_ms
      .map_or(0, |t| now.saturating_sub(t));
    let complete = stream.request_sent;
    let attempt = stream.attempt;
    let timeout_retry = stream.timeout_retry;
    let timeouts = stream.timeouts;
    let body = stream.kept_body.clone().unwrap_or_default();
    let kept_frames = stream.kept_frames;
    let state = stream.chain.state_mut();
    let trailers = state.request_trailers.clone().filter(|_| complete);
    let h = state.request_headers.get_or_insert_with(HeaderMap::new);
    let attempt = router::Attempt {
      count: attempt,
      timeout_retry,
      elapsed_ms: elapsed,
    };
    stream.timeout_retry_header_added = stream.routes.prepare_retry(
      &selected,
      h,
      &attempt,
      &timeouts,
      &self.shared.settings.router,
    );
    let mut buf = Vec::new();
    let body_end = complete && trailers.is_none();
    let headers_end = body_end && !kept_frames;
    let tunnel = tunnel_head(
      &stream.routes,
      Some(&selected),
      h,
      self.downstream.remote.zip(self.downstream.local),
    );
    stream.tunnel_connect = tunnel.is_some();
    stream.tunnel = tunnel.is_some();
    stream.tunnel_half_closed = false;
    self.client = match &stream.forwarded {
      Some((_, cluster)) => upstream_codec(cluster, downstream_protocol, h, tunnel.is_some()),
      None => UpstreamCodec::default(),
    };
    encode_upstream_headers(
      &mut self.client,
      &*self.shared.env,
      h,
      headers_end,
      tunnel.as_deref(),
      &mut buf,
    );
    let websocket = stream.websocket;
    let body_len = if kept_frames { body.len() as u64 } else { 0 };
    let held = stream.held.is_some();
    // The kept body goes again as the pieces it is in, between its framing.
    let (mut piece, mut tail) = (None, Vec::new());
    if held {
      let mut body_buf = Vec::new();
      if kept_frames {
        self
          .client
          .encode_request_data_owned(body.into_vec(), body_end, &mut body_buf);
      }
      if let Some(t) = trailers {
        self.client.encode_request_trailers(&t, &mut body_buf);
      }
      stream.held = Some(body_buf);
      stream.held_body = body_len;
    } else {
      if kept_frames {
        piece = self
          .client
          .encode_request_body(body, body_end, &mut buf, &mut tail);
      }
      if let Some(t) = trailers {
        self.client.encode_request_trailers(&t, &mut tail);
      }
    }
    self.send_upstream(buf);
    if let Some(piece) = piece {
      self.send_upstream_body(piece);
    }
    self.send_upstream(tail);
    self.hold_request_body(body_len);
    if !held {
      if let Some(r) = self
        .stream
        .as_mut()
        .and_then(|s| s.chain.state_mut().info.try_log_mut())
      {
        r.bytes_sent += body_len;
      }
    }
    if websocket {
      self.start_per_try_timer();
    }
  }

  /// The request body outgrew the retry buffer while a retry waited: the router replies 507.
  fn retry_buffer_overflow(&mut self) {
    self.disarm(Timer::Retry);
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    stream.retry_pending = false;
    stream.upstream_response_done = true;
    let mut reply = router_reply(
      507,
      "exceeded request buffer limit while retrying upstream".to_string(),
      "request_payload_exceeded_retry_buffer_limit".to_string(),
    );
    add_attempt_count(&stream.routes, stream, &mut reply);
    stream.chain.state_mut().request_local_reply(reply);
    let out = stream.chain.poll();
    self.apply(out);
  }

  fn maybe_finish(&mut self) {
    let Some(stream) = self.stream.as_deref_mut() else {
      return;
    };
    if stream.chain.is_reset() {
      if self.is_multiplexed() {
        self.close();
      } else {
        self.close_reset_http1();
      }
      return;
    }
    if !stream.chain.response_ended() {
      return;
    }
    if self.is_multiplexed() && self.codec_end.is_none() {
      self.await_codec();
      return;
    }
    self.awaiting_codec = false;
    let Some(mut stream) = self.stream.take() else {
      return;
    };
    self.log_ended_tries(&mut stream);
    self.complete(&mut stream);
    if stream.chain.state_mut().go_away.take() == Some(true) {
      self.go_away_sent = true;
      if !self.draining && !self.closing {
        self.start_drain();
      }
    }
    // `onResetStream`: a stream that ends for what the codec refused has the details the codec
    // gave its encoder, whatever a filter's reply to it said since.
    if let Some(details) = self.refused_details.take() {
      stream.chain.state_mut().info.set_static_details(details);
    }
    self.log_stream(&mut stream);
    let reusable = stream.request_sent && stream.upstream_response_done && self.client.reusable();
    let id = stream.id;
    self.cancel_streaming_shadows();
    self.stop_router_timers();
    self.end_stream_timers();
    if !self.is_multiplexed() {
      let at_once = (self.pumping && self.stream_run == self.pump_runs).then_some(self.pump_runs);
      self
        .response_ends
        .push_back((self.downstream_written, at_once));
    }
    self.codec.on_stream_complete(id);
    self.finish_upstream(reusable);
    self.close_hedges();
    if self.closing || self.last_stream || self.codec.is_closed() {
      self.close_with(self.closing || self.dispatching);
    }
  }

  /// `doDeferredStreamDestroy` of a stream whose codec stream has not told it of its end: its
  /// timers stop and its upstream is done with, and the rest waits for
  /// [`Connection::on_codec_end`].
  fn await_codec(&mut self) {
    if std::mem::replace(&mut self.awaiting_codec, true) {
      return;
    }
    self.end_stream_timers();
    let Some(mut stream) = self.stream.take() else {
      return;
    };
    self.log_ended_tries(&mut stream);
    let reusable = stream.request_sent && stream.upstream_response_done && self.client.reusable();
    self.stream = Some(stream);
    self.cancel_streaming_shadows();
    self.stop_router_timers();
    self.finish_upstream(reusable);
    self.close_hedges();
  }

  /// What the HTTP/2 codec made of the end of the stream's response. Its last byte is sent once
  /// the end is written; a stream whose end is held back stays until it is written or reset,
  /// unless its request is still going, which the connection manager reset the stream for.
  ///
  /// While the codec reads the client's frames, it writes nothing, so the end of a response made
  /// meanwhile to a request still going is written after `doEndStream` reset the stream, which
  /// then no longer hears of it.
  pub fn on_codec_end(&mut self, end: StreamEnd, dispatching: bool) -> Vec<Action> {
    let request_open = self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.state().info.timing.last_downstream_rx.is_none());
    match end {
      StreamEnd::Written if request_open && dispatching => {},
      StreamEnd::Written => {
        let now = self.shared.env.monotonic_nanos();
        if let Some(s) = self.stream.as_deref_mut() {
          s.chain.state_mut().info.timing.last_downstream_tx = Some(now);
        }
      },
      StreamEnd::Held if !request_open => return self.take_actions(),
      StreamEnd::Held | StreamEnd::Reset => {},
    }
    self.codec_end = Some(end);
    if self.awaiting_codec {
      self.maybe_finish();
    }
    self.take_actions()
  }

  /// `completeRequest`, then the filters' `onStreamComplete`.
  fn complete(&mut self, stream: &mut ActiveStream) {
    // `doEndStream` resets the codec's stream unless both its request and response are complete,
    // and the codec tells the stream of it.
    let request_complete = stream
      .chain
      .state()
      .info
      .timing
      .last_downstream_rx
      .is_some();
    if self.counted_stream.is_some()
      && !self.recreating
      && !(request_complete && stream.chain.response_ended())
    {
      self.shared.settings.stats.inc(Stat::DownstreamRqRxReset);
    }
    if self.counted_stream.is_some() && stream.chain.state().info.health_check {
      self.shared.settings.stats.inc(Stat::TracingHealthCheck);
    }
    self.uncount_stream();
    self.end_filter_backpressure();
    let now = self.shared.env.monotonic_nanos();
    // `isPrematureRstStream`: a stream that ends with no response, in its first seconds. One
    // that a filter recreates is not looked at.
    let info = &stream.chain.state().info;
    self.premature_end = !self.recreating && info.response_code.is_none() && {
      let lifetime = now.saturating_sub(info.timing.start) / 1_000_000_000;
      lifetime <= crate::runtime::integer(PREMATURE_RESET_MIN_STREAM_LIFETIME_SECONDS, 1)
    };
    stream.chain.state_mut().info.timing.end.get_or_insert(now);
    stream.chain.complete();
    self.start_last_callouts(stream);
    self.cancel_callouts(stream.id);
  }

  /// `finalizeDownstreamSpan` and `ActiveStream::log(DownstreamEnd)`, when the stream is done.
  fn log_stream(&self, stream: &mut ActiveStream) {
    self.finish_span(stream);
    if self.shared.settings.access_logs.is_empty() {
      return;
    }
    let state = stream.chain.state_mut();
    state
      .info
      .timing
      .end
      .get_or_insert(self.shared.env.monotonic_nanos());
    log_state(&self.shared, state, AccessLogType::DownstreamEnd);
  }

  /// `access_log_flush_timer_` fired: the stream is logged, unless its headers are not in yet.
  fn on_access_log_flush(&mut self) {
    if let Some(s) = self.stream.as_deref_mut() {
      log_state(
        &self.shared,
        s.chain.state_mut(),
        AccessLogType::DownstreamPeriodic,
      );
    } else if self.stream_begun {
      // The stream's headers are still coming: it is logged as it is, without them, as Envoy
      // logs the stream its codec made with the request's first byte.
      let mut stream = self.new_stream(
        0,
        None,
        false,
        false,
        None,
        self.shared.routes.snapshot().into(),
      );
      stream.chain.without_filters();
      log_state(
        &self.shared,
        stream.chain.state_mut(),
        AccessLogType::DownstreamPeriodic,
      );
    }
    self.arm(
      Timer::AccessLogFlush,
      self.shared.settings.access_log_flush.interval_ms,
    );
  }

  fn protocol_error(&mut self, e: CodecError) {
    self
      .shared
      .settings
      .stats
      .inc(Stat::DownstreamCxProtocolError);
    if self.stream.is_none() {
      self.stream = Some(self.new_stream(
        0,
        None,
        false,
        false,
        None,
        self.shared.routes.snapshot().into(),
      ));
      self.count_stream();
    }
    if let Some(s) = self.stream.as_deref_mut() {
      let info = &mut s.chain.state_mut().info;
      info.set_flag(ResponseFlag::DownstreamProtocolError);
      info.set_details(e.details());
    }
    self.refused_details = Some(e.details());
    // `handleCodecError` closes the connection with a stream whose response started still in it.
    if self
      .stream
      .as_ref()
      .is_some_and(|s| s.chain.response_started())
    {
      self.on_downstream_connection_end();
    }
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
      self.stream = Some(self.new_stream(
        0,
        None,
        false,
        false,
        None,
        self.shared.routes.snapshot().into(),
      ));
      self.count_stream();
    }
    self.reply_without_decoding(status, body, Vec::new(), details);
  }

  /// A local reply on the current stream before its filters decoded anything.
  fn reply_without_decoding(
    &mut self,
    status: u32,
    body: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    details: &str,
  ) {
    let Some(stream) = self.stream.as_deref_mut() else {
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
        mutations: None,
        remove_headers: Vec::new(),
        status,
        headers,
        body,
        details: details.to_string(),
        grpc_status: None,
      });
    let out = stream.chain.poll();
    self.apply(out);
    self.maybe_finish();
  }
}

/// The upstream requests of the stream have spans of their own, `spawn_upstream_span` of a
/// stream whose span is not the null tracer's.
fn spans_tries(shared: &Shared, stream: &ActiveStream) -> bool {
  let config = shared.settings.tracing.as_ref();
  config.is_some_and(|c| c.spawn_upstream_span)
    && stream
      .chain
      .state()
      .tracing
      .as_ref()
      .is_some_and(|t| t.span.is_some())
}

/// What the router's `UpstreamRequest` does with the stream's span when it is made, for the try
/// on the connection `id`: its own span starts, and the trace context goes into the request's
/// headers.
fn trace_try(shared: &Shared, stream: &mut ActiveStream, id: UpstreamId, egress: bool) {
  let Some(config) = &shared.settings.tracing else {
    return;
  };
  let attempt = stream.attempt;
  let state = stream.chain.state_mut();
  let Some(active) = state.tracing.as_ref().and_then(|t| t.span.as_ref()) else {
    return;
  };
  let mut child = None;
  if config.spawn_upstream_span {
    let cluster = state.shared_route_names().1;
    child = active.spawn_child(
      crate::tracing::SpanKind {
        egress,
        spawn_upstream_span: true,
      },
      &format!("router {} egress", cluster.as_deref().unwrap_or_default()),
      shared.env.now_millis() * 1_000_000,
    );
    if let Some(child) = child.as_ref().filter(|_| attempt > 1) {
      child.tag("retry.count", (attempt - 1).to_string());
    }
  }
  let timeout_retry_header_added = std::mem::take(&mut stream.timeout_retry_header_added);
  if !config.no_context_propagation {
    if let Some(h) = state.request_headers.as_mut() {
      let span = child.as_ref().unwrap_or(active);
      if span.inject_context(h, Some(id)) {
        stream.head_stale = true;
        // The router adds the header once the upstream request is made, which is when the
        // context goes into the headers.
        let name = router::IS_TIMEOUT_RETRY;
        let value = h.get(name).filter(|_| timeout_retry_header_added);
        if let Some(value) = value.map(<[u8]>::to_vec) {
          h.set(name, &value);
        }
      }
    }
  }
  // Without a record the span ends here.
  if let Some(r) = state.info.try_log_mut() {
    r.span = child;
  }
}

/// `ActiveStream::log`.
fn log_try_of(
  shared: &Shared,
  stream: &mut ActiveStream,
  log_type: AccessLogType,
  remote: Option<SocketAddr>,
) {
  let logs = upstream_logs(shared, stream.upgrade_chain);
  let state = stream.chain.state_mut();
  if state.info.try_log.is_some() {
    state.log_try(
      logs,
      log_type,
      remote,
      &mut || shared.env.random(),
      shared.settings.tracing.as_ref(),
    );
  }
}

/// `onUpstreamComplete`: the upstream request of a try whose response is complete is let go of,
/// and logs its end before the filters get the last of the response, with the request's headers
/// as they are then. A tunnel's stays until the stream ends.
fn log_completed_try(shared: &Shared, stream: &mut ActiveStream, remote: Option<SocketAddr>) {
  if !stream.tunnel {
    log_try_of(shared, stream, AccessLogType::UpstreamEnd, remote);
  }
}

/// The router's upstream logs for a stream with the filters of `upgrade_chain`.
fn upstream_logs(shared: &Shared, upgrade_chain: Option<usize>) -> &[Arc<AccessLog>] {
  let settings = &shared.settings;
  match upgrade_chain {
    Some(i) => settings
      .upgrade_upstream_logs
      .get(i)
      .map_or(&[], Vec::as_slice),
    None => &settings.upstream_logs,
  }
}

/// Logs the end of a kept try, whose upstream info takes the current try's place meanwhile.
fn log_hedge(
  shared: &Shared,
  stream: &mut ActiveStream,
  h: &mut Hedge,
  remote: Option<SocketAddr>,
) {
  stream.chain.state_mut().info.swap_upstream_try(&mut h.info);
  log_try_of(shared, stream, AccessLogType::UpstreamEnd, remote);
  stream.chain.state_mut().info.swap_upstream_try(&mut h.info);
}

/// The held request bytes go upstream, and the try's upstream request counts their body.
fn release_held(stream: &mut ActiveStream) -> Vec<u8> {
  let body = std::mem::take(&mut stream.held_body);
  if let Some(r) = stream.chain.state_mut().info.try_log_mut() {
    r.bytes_sent += body;
  }
  stream.held.take().unwrap_or_default()
}

/// The response flag the router sets in a try's upstream request info for a reset the codec
/// reports, as the stream gets for it.
fn reset_flag(e: CodecError, started: bool, upgraded: bool, http2: bool) -> ResponseFlag {
  match e {
    _ if started && upgraded => ResponseFlag::UpstreamConnectionTermination,
    CodecError::RemoteReset | CodecError::RemoteRefusedStreamReset => {
      ResponseFlag::UpstreamRemoteReset
    },
    CodecError::PrematureClose if !started || http2 => ResponseFlag::UpstreamConnectionTermination,
    _ => ResponseFlag::UpstreamProtocolError,
  }
}

fn log_state(shared: &Shared, state: &mut StreamState, log_type: AccessLogType) {
  let logs = &shared.settings.access_logs;
  if !logs.is_empty() {
    state.log(logs, log_type, &mut || shared.env.random());
  }
}

/// The HCM's checks of request headers before any filter sees them, in the order of
/// `ActiveStream::decodeHeaders`.
fn early_rejection(h: &HeaderMap) -> Option<(u32, &'static str)> {
  if !h.contains(b":authority") {
    return Some((400, "missing_host_header"));
  }
  let method = h.get(b":method").unwrap_or_default();
  let path = h.get(b":path").unwrap_or_default();
  if method != b"CONNECT" {
    if path.is_empty() {
      return Some((404, "missing_path_rejected"));
    }
    if path[0] != b'/' {
      return Some((404, "absolute_path_rejected"));
    }
  }
  if method == b"QUERY" && h.get(b"content-type").is_none_or(<[u8]>::is_empty) {
    return Some((400, "query_missing_content_type"));
  }
  None
}

const GRPC_DEADLINE_EXCEEDED: u32 = 4;

/// The default `per_connection_buffer_limit_bytes` of a listener.
const DEFAULT_BUFFER_LIMIT: u32 = 1024 * 1024;

/// A local reply from the router, which no filter sent, so every encoder filter sees it.
/// `Grpc::Utility::grpcToHttpStatus` of `Grpc::Common::getGrpcStatus`.
fn grpc_to_http_status(value: &[u8]) -> u32 {
  let code = std::str::from_utf8(value)
    .ok()
    .map(str::trim)
    .and_then(|v| v.strip_prefix('+').unwrap_or(v).parse::<u64>().ok());
  match code {
    Some(0) => 200,
    Some(1) => 499,
    Some(3 | 9 | 11) => 400,
    Some(4) => 504,
    Some(5) => 404,
    Some(6 | 10) => 409,
    Some(7) => 403,
    Some(8) => 429,
    Some(12) => 501,
    Some(14) => 503,
    Some(16) => 401,
    _ => 500,
  }
}

pub(crate) fn status_code(h: &HeaderMap) -> Option<u32> {
  match *h.get(b":status")? {
    [a @ b'0' ..= b'9', b @ b'0' ..= b'9', c @ b'0' ..= b'9'] => {
      Some(u32::from(a - b'0') * 100 + u32::from(b - b'0') * 10 + u32::from(c - b'0'))
    },
    ref v => std::str::from_utf8(v).ok()?.parse().ok(),
  }
}

fn router_reply(status: u32, body: String, details: String) -> LocalReplyRequest {
  router_reply_with(status, body.into_bytes(), vec![], &details)
}

/// The shadows of the request the router forwards, with its random value for sampling, as the
/// router's `decodeHeaders` starts them. Upgrades and `CONNECT` are not mirrored.
fn shadow_requests(routes: &RouteTable, stream: &ActiveStream) -> Vec<ShadowRequest> {
  let Some((selected, _)) = &stream.forwarded else {
    return Vec::new();
  };
  let state = stream.chain.state();
  let Some(h) = state.request_headers.as_ref() else {
    return Vec::new();
  };
  let policies = routes.mirror_policies(selected);
  if policies.is_empty() || upgrade::is_upgrade(h) || h.get(b":method") == Some(b"CONNECT") {
    return Vec::new();
  }
  let info = routes.route_info(selected, &state.info.view());
  policies
    .iter()
    .filter(|p| p.sampled(state.route.random))
    .filter_map(|p| {
      let (cluster, headers) = p.request(h, &info)?;
      Some(ShadowRequest {
        cluster,
        headers,
        trace_sampled: p.trace_sampled(),
      })
    })
    .collect()
}

/// The PROXY protocol header, possibly empty, that starts a TCP tunnel if the route ends the
/// request at the proxy: a `CONNECT`, or a `POST` it allows, on a route with `connect_config`.
fn tunnel_head(
  routes: &RouteTable,
  selected: Option<&Selected>,
  h: &HeaderMap,
  downstream: Option<(SocketAddr, SocketAddr)>,
) -> Option<Vec<u8>> {
  let c = routes.connect_config(selected?)?;
  // Without UDP upstreams, a CONNECT-UDP goes to the upstream as an upgrade.
  if h
    .get(b"upgrade")
    .is_some_and(|u| u.eq_ignore_ascii_case(b"connect-udp"))
  {
    return None;
  }
  let method = h.get(b":method");
  if method != Some(b"CONNECT") && !(c.allow_post && method == Some(b"POST")) {
    return None;
  }
  Some(match (c.proxy_protocol, downstream) {
    (Some(version), Some((remote, local))) => crate::proxy_protocol::header(version, remote, local),
    _ => Vec::new(),
  })
}

/// `MultiplexedActiveClientBase::onStreamReset`: the count of Envoy's HTTP/2 pool for a stream
/// that was reset.
fn reset_stat(reset: crate::codec::upstream::StreamReset) -> ClusterStat {
  match reset {
    crate::codec::upstream::StreamReset::Received => ClusterStat::RxReset,
    crate::codec::upstream::StreamReset::Sent => ClusterStat::TxReset,
  }
}

/// The codec for a try to `cluster`: HTTP/2 if the cluster's HTTP protocol options ask for it
/// alone, and the version the connection negotiates if they ask for HTTP/2 and HTTP/1.1, as
/// `auto_config` without HTTP/3 does. Upgrades and tunnels go over HTTP/1.1.
fn upstream_codec(
  cluster: &str,
  downstream: HttpProtocol,
  h: &HeaderMap,
  tunnel: bool,
) -> UpstreamCodec {
  if tunnel || upgrade::is_upgrade(h) || upgrade::is_connect(h) {
    return UpstreamCodec::default();
  }
  match crate::downstream::cluster_upstream_http_protocols(cluster, downstream).as_deref() {
    Some([HttpProtocol::Http2]) => UpstreamCodec::http2(&Http2Settings::default()),
    Some([HttpProtocol::Http2, HttpProtocol::Http11]) => UpstreamCodec::auto(),
    _ => UpstreamCodec::default(),
  }
}

/// The authority split into its host, without the brackets of an IPv6 address, and whether that is
/// an IP address, as `Http::Utility::parseAuthority` does.
fn parse_authority(authority: &str) -> (&str, bool) {
  let host = match authority.strip_prefix('[') {
    Some(rest) => rest.split(']').next().unwrap_or(rest),
    None => match authority.rsplit_once(':') {
      Some((host, port)) if !host.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => host,
      _ => authority,
    },
  };
  (host, host.parse::<std::net::IpAddr>().is_ok())
}

/// The server name and the name to verify the certificate against that the router sets for a try
/// to `cluster` if the cluster's `auto_sni` and `auto_san_validation` say so: the authority, or
/// the value of `override_auto_sni_header`.
fn upstream_tls_names(cluster: &str, h: &HeaderMap) -> (Option<String>, Option<String>) {
  let Some(options) = crate::downstream::cluster_upstream_http_protocol_options(cluster) else {
    return (None, None);
  };
  if !options.auto_sni && !options.auto_san_validation {
    return (None, None);
  }
  let mut value = h.get(b":authority").unwrap_or_default();
  if !options.override_auto_sni_header.is_empty() {
    if let Some(overridden) = h
      .get(
        options
          .override_auto_sni_header
          .to_ascii_lowercase()
          .as_bytes(),
      )
      .filter(|v| !v.is_empty())
    {
      value = overridden;
    }
  }
  let authority = String::from_utf8_lossy(value);
  let (host, is_ip) = parse_authority(&authority);
  (
    (options.auto_sni && !is_ip).then(|| host.to_string()),
    options.auto_san_validation.then(|| host.to_string()),
  )
}

const UPSTREAM_SERVER_NAME: &str = "envoy.network.upstream_server_name";
const UPSTREAM_SUBJECT_ALT_NAMES: &str = "envoy.network.upstream_subject_alt_names";

/// The server name and the names to verify the certificate against of a try: the request's own
/// filter state objects, or else [`upstream_tls_names`] unless the connection's filter state
/// holds them, which Envoy reads itself, as the router sets the names only where none are.
fn request_tls_names(
  cluster: &str,
  h: Option<&HeaderMap>,
  filter_state: &crate::filter_state::FilterState,
) -> (Option<String>, Option<String>) {
  let own = |key: &str| {
    filter_state
      .get(key)
      .and_then(|o| o.serialized())
      .map(|b| String::from_utf8_lossy(b).into_owned())
  };
  let (own_sni, own_san) = (own(UPSTREAM_SERVER_NAME), own(UPSTREAM_SUBJECT_ALT_NAMES));
  let (auto_sni, auto_san) = match (&own_sni, &own_san, h) {
    (Some(_), Some(_), _) | (_, _, None) => (None, None),
    (_, _, Some(h)) => upstream_tls_names(cluster, h),
  };
  (
    own_sni.or_else(|| auto_sni.filter(|_| !filter_state.has(UPSTREAM_SERVER_NAME))),
    own_san.or_else(|| auto_san.filter(|_| !filter_state.has(UPSTREAM_SUBJECT_ALT_NAMES))),
  )
}

/// `CharTables::kGenericHeaderName`: the bytes of a token.
static TOKEN: [bool; 256] = {
  let mut table = [false; 256];
  let mut c = 0;
  while c < 256 {
    let b = c as u8;
    table[c] = b.is_ascii_alphanumeric()
      || matches!(
        b,
        b'!'
          | b'#'
          | b'$'
          | b'%'
          | b'&'
          | b'\''
          | b'*'
          | b'+'
          | b'-'
          | b'.'
          | b'^'
          | b'_'
          | b'`'
          | b'|'
          | b'~'
      );
    c += 1;
  }
  table
};

/// `checkRequiredRequestHeaders` and `checkValidRequestHeaders`, which Envoy's codecs run on a
/// request before they encode it: what keeps the request from being sent, if anything.
fn request_headers_refusal(h: &HeaderMap) -> Option<String> {
  let missing = |name: &str| Some(format!("missing required header: {name}"));
  if !h.contains(b":method") {
    return missing(":method");
  }
  if upgrade::is_connect(h) {
    let (path, protocol) = (h.contains(b":path"), h.contains(b":protocol"));
    if !h.contains(b":authority") {
      return missing(":authority");
    }
    if path && !protocol {
      return missing(":protocol");
    }
    if !path && protocol {
      return missing(":path");
    }
  } else if !h.contains(b":path") {
    return missing(":path");
  }
  // Each runs on every header of every request, so neither leaves its loop early, which lets the
  // compiler vectorize it.
  let token = |n: &[u8]| n.iter().fold(true, |ok, &c| ok & TOKEN[c as usize]);
  let name_is_valid = |n: &[u8]| match n {
    [b':'] => false,
    [b':', rest @ ..] => token(rest),
    _ => token(n),
  };
  // A tab or a byte from a space on, but DEL: `c ^ 0x16` puts the tab next to the space.
  let value_is_valid = |v: &[u8]| {
    v.iter()
      .fold(true, |ok, &c| ok & ((c ^ 0x16) >= 0x1f) & (c != 0x7f))
  };
  let (name, bad_name) = h.iter().find_map(|(name, value)| {
    if !name_is_valid(name) {
      Some((name, true))
    } else if !value_is_valid(value) {
      Some((name, false))
    } else {
      None
    }
  })?;
  // The name may have bytes that cannot be shown, so it is escaped as JSON.
  let mut escaped = Vec::with_capacity(name.len());
  for &c in name {
    match c {
      b'"' => escaped.extend_from_slice(b"\\\""),
      b'\\' => escaped.extend_from_slice(b"\\\\"),
      0x08 => escaped.extend_from_slice(b"\\b"),
      0x0c => escaped.extend_from_slice(b"\\f"),
      b'\n' => escaped.extend_from_slice(b"\\n"),
      b'\r' => escaped.extend_from_slice(b"\\r"),
      b'\t' => escaped.extend_from_slice(b"\\t"),
      0 ..= 0x1f => escaped.extend_from_slice(format!("\\u{c:04x}").as_bytes()),
      c => escaped.push(c),
    }
  }
  Some(format!(
    "invalid header {}{}",
    if bad_name { "name: " } else { "value for: " },
    String::from_utf8_lossy(&escaped)
  ))
}

/// The details of the router's reply to a request whose headers the codec refuses.
fn refused_details(message: &str) -> String {
  format!(
    "filter_removed_required_request_headers{{{}}}",
    message.replace([' ', '\t', '\x0c', '\x0b', '\n', '\r'], "_")
  )
}

fn encode_upstream_headers(
  client: &mut UpstreamCodec,
  env: &dyn Environment,
  h: &HeaderMap,
  end_stream: bool,
  tunnel: Option<&[u8]>,
  out: &mut Vec<u8>,
) {
  match (client, tunnel) {
    (UpstreamCodec::Http1(c), Some(head)) => c.encode_tunnel(head, out),
    (UpstreamCodec::Http1(c), None) => encode_http1_headers(c, env, h, end_stream, out),
    (c, _) => c.encode_request_headers(h, end_stream, out),
  }
}

fn encode_http1_headers(
  client: &mut Http1Client,
  env: &dyn Environment,
  h: &HeaderMap,
  end_stream: bool,
  out: &mut Vec<u8>,
) {
  if upgrade::is_websocket(h) && !h.contains(b"sec-websocket-key") {
    client.set_websocket_nonce([env.random(), env.random()]);
  }
  client.encode_request_headers(h, end_stream, out);
}

fn router_reply_with(
  status: u32,
  body: Vec<u8>,
  headers: Vec<(Vec<u8>, Vec<u8>)>,
  details: &str,
) -> LocalReplyRequest {
  LocalReplyRequest {
    mutations: None,
    remove_headers: Vec::new(),
    status,
    headers,
    body,
    details: details.to_string(),
    grpc_status: None,
  }
}

/// The router's `modify_headers_`: its replies after it tried an upstream carry the attempt count.
fn add_attempt_count(routes: &RouteTable, stream: &ActiveStream, reply: &mut LocalReplyRequest) {
  if stream
    .forwarded
    .as_ref()
    .is_some_and(|(s, _)| routes.attempt_count_in_response(s))
  {
    reply.headers.push((
      router::ATTEMPT_COUNT.to_vec(),
      stream.attempt.to_string().into_bytes(),
    ));
  }
}

/// The router's reply to an upstream reset before the response started.
/// The status and reset reason of the router's reply to a request reset before its response.
fn reset_status(e: CodecError) -> (u32, &'static str) {
  match e {
    CodecError::PrematureClose => (503, "connection termination"),
    CodecError::RemoteReset => (503, "remote reset"),
    CodecError::RemoteRefusedStreamReset => (503, "remote refused stream reset"),
    _ => (502, "protocol error"),
  }
}

fn upstream_reset_reply(
  status: u32,
  reason: &str,
  transport_failure_reason: &str,
  retried: bool,
  response_started: bool,
) -> LocalReplyRequest {
  let transport_details = if transport_failure_reason.is_empty() {
    String::new()
  } else {
    format!("|{transport_failure_reason}")
  };
  router_reply(
    status,
    format!(
      "upstream connect error or disconnect/reset before headers. {}reset reason: {reason}",
      if retried {
        "retried and the latest "
      } else {
        ""
      },
    ),
    format!(
      "upstream_reset_{}_response_started{{{reason}{transport_details}}}",
      if response_started { "after" } else { "before" }
    )
    .replace(char::is_whitespace, "_"),
  )
}

/// The router's reply when it cannot get an upstream connection.
fn failure_reply(
  failure: UpstreamFailure,
  transport_failure_reason: &str,
  cluster_not_found_status: u32,
  retried: bool,
) -> LocalReplyRequest {
  let reason = match failure {
    UpstreamFailure::ClusterNotFound => {
      return router_reply(
        cluster_not_found_status,
        String::new(),
        "cluster_not_found".to_string(),
      )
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
    UpstreamFailure::Timeout | UpstreamFailure::PendingTimeout => "connection timeout",
  };
  upstream_reset_reply(503, reason, transport_failure_reason, retried, false)
}

/// The length of an IMF-fixdate, such as `Thu, 01 Jan 1970 00:00:00 GMT`.
const HTTP_DATE_LEN: usize = 29;

/// Formats seconds since the epoch as an IMF-fixdate (RFC 9110).
#[cfg(test)]
pub fn http_date(secs: u64) -> String {
  let mut date = [0; HTTP_DATE_LEN];
  write_http_date(secs, &mut date);
  String::from_utf8(date.to_vec()).unwrap()
}

/// The date of the second `secs`, which a worker formats once for each second, as Envoy's
/// `TlsCachingDateProviderImpl`.
fn cached_http_date(secs: u64) -> Text {
  thread_local! {
    static CACHED: std::cell::Cell<(u64, [u8; HTTP_DATE_LEN])> =
      const { std::cell::Cell::new((u64::MAX, [0; HTTP_DATE_LEN])) };
  }
  CACHED.with(|c| {
    let (at, mut date) = c.get();
    if at != secs {
      write_http_date(secs, &mut date);
      c.set((secs, date));
    }
    Text::from_slice(&date)
  })
}

/// Writes seconds since the epoch as an IMF-fixdate (RFC 9110), for years up to 9999.
fn write_http_date(secs: u64, out: &mut [u8; HTTP_DATE_LEN]) {
  const DAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
  const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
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
  let year = (yoe + era * 400 + i64::from(month <= 2)).clamp(0, 9999) as u64;
  let two = |n: u64| [b'0' + (n / 10) as u8, b'0' + (n % 10) as u8];
  let [d0, d1] = two(day as u64);
  let [y0, y1] = two(year / 100);
  let [y2, y3] = two(year % 100);
  let [h0, h1] = two(rem / 3600);
  let [m0, m1] = two(rem % 3600 / 60);
  let [s0, s1] = two(rem % 60);
  let [w0, w1, w2] = *DAYS[(days % 7) as usize];
  let [n0, n1, n2] = *MONTHS[(month - 1) as usize];
  *out = [
    w0, w1, w2, b',', b' ', d0, d1, b' ', n0, n1, n2, b' ', y0, y1, y2, y3, b' ', h0, h1, b':', m0,
    m1, b':', s0, s1, b' ', b'G', b'M', b'T',
  ];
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
  use crate::stream::Direction;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::Mutex;

  /// The retry policy a test asks its callout to have, with `x-callout-retry: <retry_on>`, then
  /// `;<retries>` and `;<per-try timeout in ms>` if it sets them.
  fn test_retry_policy(h: &HeaderMap) -> Option<crate::router::CalloutRetryPolicy> {
    use envoy_types::pb::envoy::config::core::v3::RetryPolicy;
    use envoy_types::pb::google::protobuf::{Duration, UInt32Value};
    let v = std::str::from_utf8(h.get(b"x-callout-retry")?).ok()?;
    let mut parts = v.split(';');
    let policy = crate::with(|p: &mut RetryPolicy| {
      p.retry_on = parts.next().unwrap_or_default().to_string();
      p.num_retries = parts
        .next()
        .and_then(|n| n.parse().ok())
        .map(|n| crate::with(|v: &mut UInt32Value| v.value = n));
      p.per_try_timeout = parts.next().and_then(|n| n.parse::<i64>().ok()).map(|ms| {
        crate::with(|d: &mut Duration| {
          d.seconds = ms / 1000;
          d.nanos = (ms % 1000) as i32 * 1_000_000;
        })
      });
    });
    Some(crate::router::CalloutRetryPolicy::new(&policy).unwrap())
  }

  #[test]
  fn status_codes_are_read_as_decimal_numbers() {
    let code = |v: &[u8]| {
      let mut h = HeaderMap::new();
      h.add(b":status", v);
      status_code(&h)
    };
    assert_eq!(code(b"200"), Some(200));
    assert_eq!(code(b"099"), Some(99));
    assert_eq!(code(b"999"), Some(999));
    assert_eq!(code(b"1000"), Some(1000));
    assert_eq!(code(b"20"), Some(20));
    assert_eq!(code(b"+20"), Some(20));
    assert_eq!(code(b"2:0"), None);
    assert_eq!(code(b"/00"), None);
    assert_eq!(code(b" 200"), None);
    assert_eq!(code(b""), None);
    assert_eq!(code(b"\xff00"), None);
    assert_eq!(status_code(&HeaderMap::new()), None);
  }

  #[test]
  fn connect_options_that_are_carried_out_or_dropped_leave_their_box_for_the_next() {
    let kept = || CONNECT_OPTIONS.with(|s| s.kept());
    let before = kept();
    let connect = |id| Action::UpstreamConnect {
      id,
      cluster: "backend".into(),
      options: boxed_connect_options(ConnectOptions::default()),
    };
    // A stream that shares a connection drops the connect it asked for.
    drop(connect(1));
    assert_eq!(kept(), before + 1);
    let Action::UpstreamConnect { options, .. } = connect(2) else {
      unreachable!()
    };
    assert_eq!(kept(), before);
    assert_eq!(unboxed_connect_options(options), ConnectOptions::default());
    assert_eq!(kept(), before + 1);
  }

  struct FixedEnvironment {
    millis: AtomicU64,
    /// The monotonic clock, which only the test moves.
    mono: Arc<AtomicU64>,
  }

  impl Environment for FixedEnvironment {
    fn now_millis(&self) -> u64 {
      self.millis.fetch_add(5, Ordering::Relaxed)
    }

    fn monotonic_millis(&self) -> u64 {
      self.mono.load(Ordering::Relaxed)
    }

    fn http_date(&self) -> Text {
      Text::from_slice(b"DATE")
    }

    fn request_id(&self) -> Text {
      Text::from_slice(b"RID")
    }

    fn random(&self) -> u64 {
      RANDOM.get()
    }
  }

  thread_local! {
    static RANDOM: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
  enum Behavior {
    #[default]
    Pass,
    /// Adds a request header and a response header; takes a request with `x-health-check` for a
    /// health check.
    Annotate,
    /// Sends a 403 when the request has `x-deny`.
    Deny,
    /// Buffers whole bodies, as Envoy's buffer filter does.
    Buffer,
    /// Stops the request headers and keeps a scheduler in `SCHEDULERS`; event 1 continues the
    /// request and event 2 replies with a 429. With `x-hold-trailers` it stops the request's
    /// trailers instead of its headers, and with `x-stop-all` every frame from the headers on.
    Async,
    /// Sends the request to the host of `x-override`, strictly with `x-strict`, and sets the
    /// `zone` key of the request's `envoy.lb` metadata.
    Steer,
    /// With `x-recreate: request` or `x-recreate: response` removes the header and recreates the
    /// stream in that hook, logging the response headers as `x-recreated` ones; with
    /// `x-reply-on-response: <status>` it replies with that status to the response headers; with
    /// `x-drain` drains the connection upon completion, with `x-reset` resets the stream, and
    /// with `x-go-away: graceful` or `x-go-away: now` sends a go away; with `x-go-away: complete`
    /// a graceful one and one at once when the stream completes.
    Control,
    /// Stops the request headers for a callout to `auth` for the path in `x-callout`, without
    /// `:path` for `missing`, with the timeout in `x-callout-timeout`; a 200 continues the
    /// request, any other result replies with a 403.
    Callout,
    /// Stops the request headers for an HTTP stream to `auth` for the path in `x-stream`, with the
    /// timeout in `x-stream-timeout`. With `x-stream-open: send` the request is a POST of `a`, `b`
    /// and trailers; with `x-stream-open: hold` it stays open. With `x-stream-late` the filter
    /// ends the request with `late` once the response starts. `x-stream-reset` resets the stream
    /// at its `start` or on its `headers`. The stream's completion continues the request, its
    /// reset replies with a 403. With `x-stream-detach: <ms>` the request goes on at once, the
    /// filter sends `r` on the response headers, and hands the stream to the connection for `ms`
    /// as the request completes.
    Stream,
    /// Holds bodies with `StopIterationAndWatermark` until they end, and the request's end too
    /// with `x-hold`. With `x-raise` it raises the request watermark itself on the request headers
    /// and lowers it at the request's end, unless `x-raise: keep`; with `x-raise-resp` it raises
    /// the response watermark on the response headers and lowers it on the first response chunk.
    Watermark,
  }

  thread_local! {
    static SCHEDULERS: std::cell::RefCell<Vec<crate::filter::FilterScheduler>> =
      const { std::cell::RefCell::new(Vec::new()) };
  }

  fn take_scheduler() -> crate::filter::FilterScheduler {
    SCHEDULERS.with(|s| s.borrow_mut().remove(0))
  }

  #[derive(Default)]
  struct Wakes(Mutex<Vec<u64>>);

  impl Wake for Wakes {
    fn wake(&self, event_id: u64) {
      self.0.lock().unwrap().push(event_id);
    }
  }

  struct TestFilter {
    behavior: Behavior,
    log: Arc<Mutex<Vec<String>>>,
    /// The response watermark it raised is lowered.
    lowered: bool,
    /// It stops the request's trailers.
    hold_trailers: bool,
    /// The stream it hands over as the request completes, and for how long.
    detach: Option<(u64, u64)>,
  }

  impl TestFilter {
    fn log(&self, s: &str) {
      self.log.lock().unwrap().push(s.to_string());
    }

    fn log_details(&self, cb: &dyn FilterCallbacks, stream_id: u64) {
      let asked = cb
        .headers(HeaderKind::RequestHeaders)
        .is_some_and(|h| h.contains(b"x-stream-details"));
      if asked {
        let details = cb.http_stream_details(stream_id);
        self.log(&format!("stream_details({stream_id}, {details:?})"));
      }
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
        Behavior::Annotate => {
          headers.add(b"x-filter", b"1");
          if headers.contains(b"x-health-check") {
            cb.set_health_check();
          }
        },
        Behavior::Deny if headers.contains(b"x-deny") => {
          if headers.contains(b"x-deny-charge") {
            cb.charge_cluster_counter("auth", &"ext_authz.denied".into());
            cb.charge_cluster_response_code("auth", 401);
          }
          cb.send_local_reply(LocalReply {
            remove_headers: Vec::new(),
            status: 403,
            headers: vec![(b"x-denied".to_vec(), b"yes".to_vec())],
            body: b"denied".to_vec(),
            details: "test".to_string(),
            grpc_status: None,
          });
          return HeadersStatus::StopIteration;
        },
        Behavior::Buffer if !end_stream => return HeadersStatus::StopIteration,
        Behavior::Async => {
          let hold_trailers = headers.contains(b"x-hold-trailers");
          let stop_all = headers.contains(b"x-stop-all");
          SCHEDULERS.with(|s| s.borrow_mut().push(cb.new_scheduler().unwrap()));
          if hold_trailers {
            self.hold_trailers = true;
            return HeadersStatus::Continue;
          }
          if stop_all {
            return HeadersStatus::StopAllIterationAndBuffer;
          }
          return HeadersStatus::StopIteration;
        },
        Behavior::Callout if headers.contains(b"x-callout") => {
          let path = headers.get(b"x-callout").unwrap_or_default().to_vec();
          let timeout_ms = headers
            .get(b"x-callout-timeout")
            .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
            .unwrap_or(0);
          let mut callout_headers = vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b"Host".to_vec(), b"auth".to_vec()),
          ];
          if path != b"missing" {
            callout_headers.push((b":path".to_vec(), path));
          }
          if headers.contains(b"x-callout-grpc") {
            callout_headers.push((b"content-type".to_vec(), b"application/grpc".to_vec()));
          }
          // `x-callout-add: <name>=<value>` is a header of the callout.
          for (name, value) in headers.iter() {
            let Some((k, v)) = std::str::from_utf8(value)
              .ok()
              .filter(|_| name == b"x-callout-add")
              .and_then(|v| v.split_once('='))
            else {
              continue;
            };
            callout_headers.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
          }
          let deny = headers.contains(b"x-callout-deny");
          let skip_xff = headers.contains(b"x-callout-skip-xff");
          let skip_internal = headers.contains(b"x-callout-skip-internal");
          let span = headers
            .get(b"x-callout-span")
            .map(|name| crate::filter::CalloutSpan {
              name: String::from_utf8_lossy(name).into_owned(),
              sampled: headers
                .get(b"x-callout-sampled")
                .map(|sampled| sampled == b"true"),
              ext_authz: headers.contains(b"x-callout-authz"),
            });
          let body = headers
            .get(b"x-callout-body")
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let retry = test_retry_policy(headers);
          let sent = cb.http_callout(crate::filter::HttpCallout {
            skip_xff,
            skip_internal,
            cluster: "auth".to_string(),
            headers: callout_headers,
            body,
            timeout_ms,
            span,
            retry,
          });
          self.log(&format!("callout({sent:?})"));
          if sent.is_ok() {
            return HeadersStatus::StopIteration;
          }
          if deny {
            cb.send_local_reply(LocalReply {
              remove_headers: Vec::new(),
              status: 403,
              headers: Vec::new(),
              body: Vec::new(),
              details: "test".to_string(),
              grpc_status: None,
            });
            return HeadersStatus::StopIteration;
          }
        },
        Behavior::Watermark if headers.contains(b"x-raise") => {
          cb.watermark(Direction::Decode, true);
        },
        Behavior::Stream if headers.contains(b"x-stream") => {
          let path = headers.get(b"x-stream").unwrap_or_default().to_vec();
          let open = headers.get(b"x-stream-open").map(<[u8]>::to_vec);
          let reset_at_start = headers.get(b"x-stream-reset") == Some(b"start");
          let detach = headers
            .get(b"x-stream-detach")
            .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok());
          let timeout_ms = headers
            .get(b"x-stream-timeout")
            .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
            .unwrap_or(0);
          let send = open.as_deref() == Some(b"send");
          let retry = test_retry_policy(headers);
          let started = cb.start_http_stream(
            crate::filter::HttpCallout {
              skip_xff: false,
              skip_internal: false,
              span: None,
              retry,
              cluster: "auth".to_string(),
              headers: vec![
                (
                  b":method".to_vec(),
                  if open.is_some() {
                    b"POST".to_vec()
                  } else {
                    b"GET".to_vec()
                  },
                ),
                (b"Host".to_vec(), b"auth".to_vec()),
                (b":path".to_vec(), path),
              ],
              body: if send { b"a".to_vec() } else { Vec::new() },
              timeout_ms,
            },
            open.is_none(),
          );
          self.log(&format!("stream({started:?})"));
          let Ok(id) = started else {
            return HeadersStatus::Continue;
          };
          if send {
            let data = cb.http_stream_send_data(id, b"b", false);
            let trailers = cb.http_stream_send_trailers(id, vec![(b"X-T".to_vec(), b"1".to_vec())]);
            self.log(&format!("sent({data}, {trailers})"));
          }
          if reset_at_start {
            cb.reset_http_stream(id);
            let after = cb.http_stream_send_data(id, b"c", true);
            self.log(&format!("sent_after_reset({after})"));
          }
          if let Some(ms) = detach {
            self.detach = Some((id, ms));
            return HeadersStatus::Continue;
          }
          return HeadersStatus::StopIteration;
        },
        Behavior::Control => {
          let (drain, reset) = (headers.contains(b"x-drain"), headers.contains(b"x-reset"));
          let go_away = headers
            .get(b"x-go-away")
            .filter(|v| *v != b"complete")
            .map(|v| v == b"graceful");
          let recreate = headers.get(b"x-recreate") == Some(&b"request"[..]);
          if recreate {
            headers.remove(b"x-recreate");
          }
          if drain {
            cb.drain_connection_upon_completion();
          }
          if recreate {
            let recreated = cb.recreate_stream(None);
            self.log(&format!("recreate({recreated})"));
            return HeadersStatus::Continue;
          }
          if reset {
            cb.reset_stream();
          }
          if let Some(graceful) = go_away {
            cb.send_go_away_and_close(graceful);
            cb.send_go_away_and_close(!graceful);
          }
        },
        Behavior::Steer => {
          let strict = headers.contains(b"x-strict");
          let host = headers
            .get(b"x-override")
            .map(|h| String::from_utf8_lossy(h).into_owned());
          if let Some(host) = host {
            let accepted = cb.set_upstream_override_host(&host, strict);
            self.log(&format!("override({accepted})"));
          }
          crate::metadata::set(
            cb.dynamic_metadata_mut().unwrap(),
            "envoy.lb",
            "zone",
            envoy_types::pb::google::protobuf::value::Kind::StringValue("a".into()),
          );
        },
        _ => {},
      }
      HeadersStatus::Continue
    }

    fn on_request_trailers(
      &mut self,
      _: &mut dyn FilterCallbacks,
    ) -> crate::filter::TrailersStatus {
      use crate::filter::TrailersStatus;
      if self.hold_trailers {
        self.log("req_trailers");
        TrailersStatus::StopIteration
      } else {
        TrailersStatus::Continue
      }
    }

    fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
      self.log(&format!("scheduled({event_id})"));
      match event_id {
        1 => cb.continue_decoding(),
        2 => cb.send_local_reply(LocalReply {
          status: 429,
          body: b"later".to_vec(),
          details: "test".to_string(),
          ..Default::default()
        }),
        _ => {},
      }
    }

    fn on_http_callout_done(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      callout_id: u64,
      result: crate::filter::HttpCalloutResult,
    ) {
      let ok = match &result {
        crate::filter::HttpCalloutResult::Success { headers, body } => {
          let names: Vec<_> = headers
            .iter()
            .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
            .collect();
          self.log(&format!("callout_headers({names:?})"));
          self.log(&format!(
            "callout_done({callout_id}, {} {})",
            String::from_utf8_lossy(headers.get(b":status").unwrap_or_default()),
            String::from_utf8_lossy(body)
          ));
          headers.get(b":status") == Some(b"200")
        },
        other => {
          self.log(&format!("callout_done({callout_id}, {other:?})"));
          false
        },
      };
      if ok {
        cb.continue_decoding();
      } else {
        cb.send_local_reply(LocalReply {
          status: 403,
          details: "callout".to_string(),
          ..Default::default()
        });
      }
    }

    fn on_http_stream_headers(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      stream_id: u64,
      headers: &HeaderMap,
      end_stream: bool,
    ) {
      let names: Vec<_> = headers
        .iter()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect();
      self.log(&format!(
        "stream_headers({stream_id}, {}, {end_stream}, {names:?})",
        String::from_utf8_lossy(headers.get(b":status").unwrap_or_default())
      ));
      self.log_details(cb, stream_id);
      let request = cb.headers(HeaderKind::RequestHeaders).unwrap();
      let reset = request.get(b"x-stream-reset") == Some(b"headers");
      let late = request.contains(b"x-stream-late");
      if reset {
        cb.reset_http_stream(stream_id);
      }
      if late {
        let late = cb.http_stream_send_data(stream_id, b"late", true);
        self.log(&format!("sent_late({late})"));
      }
    }

    fn on_http_stream_data(
      &mut self,
      _cb: &mut dyn FilterCallbacks,
      stream_id: u64,
      data: &[u8],
      end_stream: bool,
    ) {
      self.log(&format!(
        "stream_data({stream_id}, {}, {end_stream})",
        String::from_utf8_lossy(data)
      ));
    }

    fn on_http_stream_trailers(
      &mut self,
      _cb: &mut dyn FilterCallbacks,
      stream_id: u64,
      trailers: &HeaderMap,
    ) {
      self.log(&format!("stream_trailers({stream_id}, {})", trailers.len()));
    }

    fn on_http_stream_complete(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
      let after = cb.http_stream_send_data(stream_id, b"x", true);
      self.log(&format!("stream_complete({stream_id}, {after})"));
      cb.continue_decoding();
    }

    fn on_http_stream_reset(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
      self.log(&format!("stream_reset({stream_id})"));
      self.log_details(cb, stream_id);
      cb.send_local_reply(LocalReply {
        status: 403,
        details: "stream".to_string(),
        ..Default::default()
      });
    }

    fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
      self.log(&format!("req_body({end_stream})"));
      // `x-stream-more: <n>` sends `n` more bytes on the filter's stream for each piece of the
      // request's body.
      let more = cb
        .headers(HeaderKind::RequestHeaders)
        .and_then(|h| h.get(b"x-stream-more"))
        .and_then(|v| std::str::from_utf8(v).ok()?.parse::<usize>().ok());
      if let (Behavior::Stream, Some(n)) = (self.behavior, more) {
        let sent = cb.http_stream_send_data(1, &vec![b'm'; n], false);
        self.log(&format!("more({sent})"));
        return DataStatus::StopIterationNoBuffer;
      }
      if self.behavior == Behavior::Buffer && !end_stream {
        return DataStatus::StopIterationAndBuffer;
      }
      let request = cb.headers_mut(HeaderKind::RequestHeaders);
      let raised = request
        .as_ref()
        .and_then(|h| h.get(b"x-raise"))
        .map(<[u8]>::to_vec);
      let hold = request.is_some_and(|h| h.get(b"x-hold").is_some());
      if self.behavior == Behavior::Watermark && end_stream && raised.is_some_and(|v| v != b"keep")
      {
        cb.watermark(Direction::Decode, false);
      }
      if self.behavior == Behavior::Watermark && (!end_stream || hold) {
        return DataStatus::StopIterationAndWatermark;
      }
      DataStatus::Continue
    }

    fn on_response_headers(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      end_stream: bool,
    ) -> HeadersStatus {
      self.log(&format!("resp_headers({end_stream})"));
      if let Some((id, _)) = self.detach {
        cb.http_stream_send_data(id, b"r", false);
      }
      match self.behavior {
        Behavior::Annotate => cb
          .headers_mut(HeaderKind::ResponseHeaders)
          .unwrap()
          .add(b"x-filter-resp", b"1"),
        Behavior::Buffer if !end_stream => return HeadersStatus::StopIteration,
        Behavior::Watermark
          if cb
            .headers_mut(HeaderKind::RequestHeaders)
            .is_some_and(|h| h.contains(b"x-raise-resp")) =>
        {
          cb.watermark(Direction::Encode, true);
        },
        Behavior::Control => {
          // A reply to a request that never had its headers has none.
          let Some(request) = cb.headers_mut(HeaderKind::RequestHeaders) else {
            return HeadersStatus::Continue;
          };
          if let Some(status) = request
            .get(b"x-reply-on-response")
            .and_then(|s| std::str::from_utf8(s).ok()?.parse().ok())
          {
            cb.send_local_reply(LocalReply {
              remove_headers: Vec::new(),
              status,
              headers: Vec::new(),
              body: Vec::new(),
              details: "test".to_string(),
              grpc_status: None,
            });
            return HeadersStatus::StopIteration;
          }
          if request.get(b"x-recreate") == Some(&b"response"[..]) {
            request.remove(b"x-recreate");
            let mut logged = HeaderMap::new();
            logged.add(b":status", b"302");
            logged.add(b"x-recreated", b"1");
            let recreated = cb.recreate_stream(Some(logged));
            self.log(&format!("recreate({recreated})"));
          }
        },
        _ => {},
      }
      HeadersStatus::Continue
    }

    fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
      self.log(&format!("resp_body({end_stream})"));
      if self.behavior == Behavior::Buffer && !end_stream {
        return DataStatus::StopIterationAndBuffer;
      }
      if self.behavior == Behavior::Watermark
        && !std::mem::replace(&mut self.lowered, true)
        && cb
          .headers_mut(HeaderKind::RequestHeaders)
          .is_some_and(|h| h.contains(b"x-raise-resp"))
      {
        cb.watermark(Direction::Encode, false);
      }
      if self.behavior == Behavior::Watermark && !end_stream {
        return DataStatus::StopIterationAndWatermark;
      }
      DataStatus::Continue
    }

    fn on_local_reply(
      &mut self,
      _cb: &mut dyn FilterCallbacks,
      code: u32,
      _: &str,
      _: &[u8],
      _: bool,
    ) -> LocalReplyStatus {
      self.log(&format!("local_reply({code})"));
      LocalReplyStatus::Continue
    }

    fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
      self.log("complete");
      if let Some((id, ms)) = self.detach {
        let kept = cb.detach_http_stream(id, ms, None);
        let again = cb.detach_http_stream(id, ms, None);
        let sent = cb.http_stream_send_data(id, b"x", false);
        self.log(&format!("stream_detached({kept}, {again}, {sent})"));
      }
      let headers = cb.headers(HeaderKind::RequestHeaders);
      if self.behavior == Behavior::Control
        && headers.is_some_and(|h| h.get(b"x-go-away") == Some(&b"complete"[..]))
      {
        cb.send_go_away_and_close(false);
        cb.send_go_away_and_close(true);
      }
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
        lowered: false,
        hold_trailers: false,
        detach: None,
      })
    }
  }

  /// The default settings without the HCM's timeouts, which most tests do not look at.
  fn test_settings() -> Settings {
    Settings {
      timeouts: TimeoutSettings::none(),
      ..Default::default()
    }
  }

  fn connection(behavior: Behavior) -> (Connection, Arc<Mutex<Vec<String>>>) {
    connection_with_routes(behavior, route_to("backend"))
  }

  #[test]
  fn bytes_that_join_the_write_before_them_leave_their_buffer_to_the_worker() {
    let (mut c, _) = connection(Behavior::Pass);
    let bytes = |capacity, b: &[u8]| {
      let mut v = Vec::with_capacity(capacity);
      v.extend_from_slice(b);
      v
    };
    let kept = crate::spare::kept_buffers();
    c.push_downstream(Body::Owned(bytes(4096, b"a")));
    c.push_downstream(Body::Owned(bytes(crate::spare::HEAD_BUFFER, b"b")));
    assert_eq!(crate::spare::kept_buffers(), kept + 1);
    c.push_upstream(1, Body::Owned(bytes(4096, b"c")), false);
    c.push_upstream(
      1,
      Body::Owned(bytes(crate::spare::HEAD_BUFFER, b"d")),
      false,
    );
    assert_eq!(crate::spare::kept_buffers(), kept + 2);
    assert_eq!(text(&c.take_actions()), ["DOWN:ab", "UP1:cd"]);
    c.upstream = Upstream::Connecting {
      id: 2,
      buffered: bytes(4096, b"e"),
      rest: Vec::new(),
      asked: 0,
    };
    c.send_upstream(bytes(crate::spare::HEAD_BUFFER, b"f"));
    assert_eq!(crate::spare::kept_buffers(), kept + 3);
    assert!(matches!(&c.upstream, Upstream::Connecting { buffered, .. } if buffered == b"ef"));
  }

  #[test]
  fn a_connection_reuses_a_buffer_of_actions_it_is_given_back() {
    let (mut c, _) = connection(Behavior::Pass);
    let mut spent = Vec::with_capacity(8);
    spent.push(Action::RouterStat(RouterStat::Cluster {
      cluster: "c".into(),
      stat: ClusterStat::RetrySuccess,
    }));
    let buffer = spent.as_ptr();
    c.recycle_actions(spent);
    assert!(
      c.actions.is_empty(),
      "the spent actions are not carried out again"
    );
    assert_eq!(c.actions.as_ptr(), buffer);
    // A connection with a buffer keeps its own.
    c.recycle_actions(Vec::with_capacity(16));
    assert_eq!((c.actions.as_ptr(), c.actions.capacity()), (buffer, 8));
    c.actions.push(Action::DownstreamReadDisable(true));
    let taken = c.take_actions();
    assert_eq!(taken.as_ptr(), buffer);
    assert_eq!(c.actions.capacity(), 0);
  }

  fn connection_with_routes(
    behavior: Behavior,
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
  ) -> (Connection, Arc<Mutex<Vec<String>>>) {
    connection_with_settings(behavior, routes, test_settings())
  }

  fn connection_with_settings(
    behavior: Behavior,
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    settings: Settings,
  ) -> (Connection, Arc<Mutex<Vec<String>>>) {
    let (c, log, _) = connection_with_clock(behavior, routes, settings);
    (c, log)
  }

  /// A connection and its monotonic clock.
  fn connection_with_clock(
    behavior: Behavior,
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    settings: Settings,
  ) -> (Connection, Arc<Mutex<Vec<String>>>, Arc<AtomicU64>) {
    connection_with_chain(vec![behavior], routes, settings)
  }

  /// A connection whose filters, which share a log, behave as `behaviors` say.
  fn connection_with_filters(behaviors: Vec<Behavior>) -> (Connection, Arc<Mutex<Vec<String>>>) {
    let (c, log, _) = connection_with_chain(behaviors, route_to("backend"), test_settings());
    (c, log)
  }

  fn connection_with_chain(
    behaviors: Vec<Behavior>,
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    settings: Settings,
  ) -> (Connection, Arc<Mutex<Vec<String>>>, Arc<AtomicU64>) {
    let (shared, log, mono) = shared_with_chain(behaviors, routes, settings);
    (Connection::new(shared), log, mono)
  }

  fn shared_with_chain(
    behaviors: Vec<Behavior>,
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    settings: Settings,
  ) -> (Arc<Shared>, Arc<Mutex<Vec<String>>>, Arc<AtomicU64>) {
    let mono = Arc::new(AtomicU64::new(0));
    let log = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::new(Shared {
      settings,
      routes: Routes::new(RouteTable::new(&routes).unwrap()),
      filters: behaviors
        .into_iter()
        .map(|behavior| ConfiguredFilter {
          name: "test".into(),
          disabled: false,
          factory: Box::new(TestFactory {
            behavior,
            log: log.clone(),
          }),
        })
        .collect(),
      upgrade_filters: Vec::new(),
      numbers: Default::default(),
      env: Arc::new(FixedEnvironment {
        millis: AtomicU64::new(100),
        mono: mono.clone(),
      }),
    });
    (shared, log, mono)
  }

  #[test]
  fn the_connections_of_a_config_share_its_clocks_and_random_numbers() {
    let (shared, _, mono) = shared_with_chain(vec![], route_to("backend"), test_settings());
    let (a, b) = (numbers_of(&shared), numbers_of(&shared));
    for (a, b) in a.iter().zip(&b) {
      assert!(Arc::ptr_eq(a, b));
    }
    mono.store(7, Ordering::SeqCst);
    assert_eq!(a[1](), 7_000_000);
    assert_eq!(a[2](), shared.env.random());
    let now = a[0]();
    assert!(shared.env.now_millis() > now, "the same advancing clock");
  }

  fn route_to(cluster: &str) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    use envoy_types::pb::envoy::config::route::v3::*;
    crate::with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
        vh.domains = vec!["*".to_string()];
        vh.routes = vec![crate::with(|r: &mut Route| {
          r.r#match = Some(crate::with(|m: &mut RouteMatch| {
            m.path_specifier = Some(route_match::PathSpecifier::Prefix("/".to_string()));
          }));
          r.action = Some(route::Action::Route(crate::with(|a: &mut RouteAction| {
            a.cluster_specifier =
              Some(route_action::ClusterSpecifier::Cluster(cluster.to_string()));
          })));
        })];
      })];
    })
  }

  /// The actions as text, back-to-back writes to an upstream connection as one: a body piece is
  /// a write of its own.
  fn text(actions: &[Action]) -> Vec<String> {
    let mut joined: Vec<Action> = Vec::with_capacity(actions.len());
    for a in actions {
      match (joined.last_mut(), a) {
        (Some(Action::Upstream { id: last, bytes: b }), Action::Upstream { id, bytes })
          if last == id =>
        {
          b.make_mut().extend_from_slice(bytes)
        },
        _ => joined.push(a.clone()),
      }
    }
    joined
      .iter()
      .map(|a| match a {
        Action::UpstreamConnect {
          id,
          cluster,
          options,
        } => {
          let mut s = format!("CONNECT{id}:{cluster}");
          if let Some(key) = options.hash_key {
            s += &format!("#{key}");
          }
          if let Some(m) = &options.metadata_match {
            let m = <envoy_types::pb::google::protobuf::Struct as prost::Message>::decode(&m[..])
              .unwrap();
            let mut keys: Vec<_> = m.fields.keys().cloned().collect();
            keys.sort();
            s += &format!(" meta{keys:?}");
          }
          if options.high_priority {
            s += " high";
          }
          if let Some(m) = &options.request_metadata_match {
            let m = <envoy_types::pb::google::protobuf::Struct as prost::Message>::decode(&m[..])
              .unwrap();
            let mut keys: Vec<_> = m.fields.keys().cloned().collect();
            keys.sort();
            s += &format!(" request_meta{keys:?}");
          }
          if let Some((host, strict)) = &options.override_host {
            s += &format!(" override={host}{}", if *strict { "!" } else { "" });
          }
          let retry = &options.retry;
          if !retry.skipped_hosts.is_empty() || retry.skip_canary_hosts || retry.retry_count != 1 {
            s += &format!(
              " skip{:?}{} x{}",
              retry.skipped_hosts,
              if retry.skip_canary_hosts {
                "+canary"
              } else {
                ""
              },
              retry.retry_count
            );
          }
          if let Some(priority) = options.retry_priority {
            s += &format!(" priority{priority}");
          }
          s
        },
        Action::Upstream { id, bytes } => format!("UP{id}:{}", String::from_utf8_lossy(bytes)),
        Action::UpstreamRelease(id) => format!("RELEASE{id}"),
        Action::UpstreamPark(id) => format!("PARK{id}"),
        Action::UpstreamClose(id) => format!("UPCLOSE{id}"),
        Action::UpstreamHalfClose(id) => format!("UPEOF{id}"),
        Action::Downstream(b) => format!("DOWN:{}", String::from_utf8_lossy(b)),
        Action::Close { delayed: false } => "CLOSE".to_string(),
        Action::Close { delayed: true } => "CLOSE_DELAYED".to_string(),
        Action::Abort { reason } => format!("ABORT:{reason}"),
        Action::UpstreamReadDisable { id, disable: true } => format!("UPDISABLE{id}"),
        Action::UpstreamReadDisable { id, disable: false } => format!("UPENABLE{id}"),
        Action::DownstreamReadDisable(true) => "DISABLE".to_string(),
        Action::DownstreamReadDisable(false) => "ENABLE".to_string(),
        Action::SetTimer { .. }
        | Action::CancelTimer(_)
        | Action::Outlier { .. }
        | Action::HostUnhealthy(_)
        | Action::RouterStat(_) => String::new(),
      })
      .filter(|s| !s.is_empty())
      .collect()
  }

  /// What the actions report to outlier detection.
  fn outliers(actions: &[Action]) -> Vec<String> {
    actions
      .iter()
      .filter_map(|a| match a {
        Action::Outlier { id, result, status } => Some(format!("{id}:{result:?}:{status}")),
        Action::HostUnhealthy(id) => Some(format!("{id}:Unhealthy")),
        _ => None,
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
  fn streams_keep_the_route_table_they_started_with() {
    use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
    let tagged = |cluster: &str, tag: &str| {
      let mut rc = route_to(cluster);
      rc.response_headers_to_add = vec![crate::with(|o: &mut HeaderValueOption| {
        o.header = Some(crate::with(|h: &mut HeaderValue| {
          h.key = "x-table".to_string();
          h.value = tag.to_string();
        }));
      })];
      rc
    };
    let (mut c, _) = connection_with_routes(Behavior::Pass, tagged("backend", "old"));
    let request = b"GET / HTTP/1.1\r\nhost: h\r\nx-secret: s\r\n\r\n";
    assert_eq!(
      text(&c.on_downstream_data(request, false)),
      vec!["CONNECT1:backend"]
    );
    let mut updated = tagged("other", "new");
    updated.internal_only_headers = vec!["X-Secret".to_string()];
    c.shared.routes.replace(RouteTable::new(&updated).unwrap());
    let up = text(&c.on_upstream_ready(1));
    assert!(up[0].contains("x-secret: s\r\n"), "{up:?}");
    let down = text(&c.on_upstream_data(1, OK, false));
    assert!(down[0].contains("x-table: old\r\n"), "{down:?}");

    assert_eq!(
      text(&c.on_downstream_data(request, false)),
      vec!["CONNECT2:other"]
    );
    let up = text(&c.on_upstream_ready(2));
    assert!(!up[0].contains("x-secret"), "{up:?}");
    let down = text(&c.on_upstream_data(2, OK, false));
    assert!(down[0].contains("x-table: new\r\n"), "{down:?}");
  }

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
  fn a_response_body_read_at_once_goes_through_the_filters_and_out_as_one_without_a_copy() {
    let (mut c, log) = connection(Behavior::Annotate);
    send(&mut c, b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n", 1);
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\nabcd".to_vec();
    let (efgh, ijkl) = (b"efgh".to_vec(), b"ijkl".to_vec());
    let reads: [&[u8]; 3] = [&head, &efgh, &ijkl];
    let source = crate::body::ReadSource::Upstream(7);
    let mut envoy = crate::downstream::tests::FakeConnection {
      read: Some((
        source,
        reads
          .iter()
          .map(|r| (r.as_ptr() as usize, r.len()))
          .collect(),
      )),
      ..Default::default()
    };
    let spans: Vec<(*const u8, usize)> = reads.iter().map(|r| (r.as_ptr(), r.len())).collect();
    let joins = crate::body::joins();
    let actions = crate::downstream::scoped(&mut envoy, || {
      crate::body::lend(source, &spans, || c.on_upstream_reads(1, &reads, false))
    });
    assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
    let mut pieces = Vec::new();
    let body_writes = actions
      .iter()
      .filter(|a| matches!(a, Action::Downstream(b) if !matches!(b, Body::Owned(_))))
      .count();
    // The pieces go to Envoy in one write.
    assert_eq!(body_writes, 1);
    for action in &actions {
      if let Action::Downstream(bytes) = action {
        for part in bytes.parts() {
          let read = reads
            .iter()
            .position(|r| r.as_ptr_range().contains(&part.as_ptr()));
          if read.is_some() {
            pieces.push((String::from_utf8_lossy(part).into_owned(), read));
          }
        }
      }
    }
    assert_eq!(
      pieces,
      [
        ("abcd".to_string(), Some(0)),
        ("efgh".to_string(), Some(1)),
        ("ijkl".to_string(), Some(2))
      ]
    );
    assert!(text(&actions).iter().any(|a| a == "RELEASE1"));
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

    // With no pieces, the end of the upstream is still the end of a read.
    let (mut c, _) = connection(Behavior::Annotate);
    send(&mut c, b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n", 1);
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\n\r\nab", false);
    let actions = c.on_upstream_reads(1, &[], true);
    let t = text(&actions);
    assert!(t.iter().any(|a| a.starts_with("DOWN:")), "{t:?}");
  }

  #[test]
  fn a_request_body_read_at_once_goes_through_the_filters_and_up_as_one_without_a_copy() {
    let (mut c, log) = connection(Behavior::Annotate);
    send(
      &mut c,
      b"POST /p HTTP/1.1\r\nHost: h\r\ncontent-length: 12\r\n\r\n",
      1,
    );
    let (abcd, efgh, ijkl) = (b"abcd".to_vec(), b"efgh".to_vec(), b"ijkl".to_vec());
    let reads: [&[u8]; 3] = [&abcd, &efgh, &ijkl];
    let source = crate::body::ReadSource::Downstream;
    let mut envoy = crate::downstream::tests::FakeConnection {
      read: Some((
        source,
        reads
          .iter()
          .map(|r| (r.as_ptr() as usize, r.len()))
          .collect(),
      )),
      ..Default::default()
    };
    let spans: Vec<(*const u8, usize)> = reads.iter().map(|r| (r.as_ptr(), r.len())).collect();
    let joins = crate::body::joins();
    let actions = crate::downstream::scoped(&mut envoy, || {
      crate::body::lend(source, &spans, || c.on_downstream_reads(&reads, false))
    });
    assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
    let writes: Vec<&Body> = actions
      .iter()
      .filter_map(|a| match a {
        Action::Upstream { id: 1, bytes } if !matches!(bytes, Body::Owned(_)) => Some(bytes),
        _ => None,
      })
      .collect();
    // The pieces go to Envoy in one write.
    assert_eq!(writes.len(), 1, "{:?}", text(&actions));
    let pieces: Vec<(String, Option<usize>)> = writes[0]
      .parts()
      .map(|part| {
        let read = reads
          .iter()
          .position(|r| r.as_ptr_range().contains(&part.as_ptr()));
        (String::from_utf8_lossy(part).into_owned(), read)
      })
      .collect();
    assert_eq!(
      pieces,
      [
        ("abcd".to_string(), Some(0)),
        ("efgh".to_string(), Some(1)),
        ("ijkl".to_string(), Some(2))
      ]
    );
    assert_eq!(
      *log.lock().unwrap(),
      vec!["req_headers(false)", "req_body(false)", "req_body(true)"]
    );

    // With no pieces, the end of the downstream is still the end of a read.
    let ended = |reads: bool| {
      let (mut c, _) = connection(Behavior::Annotate);
      send(&mut c, b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n", 1);
      let mut actions = text(
        &if reads {
          c.on_downstream_reads(&[], true)
        } else {
          c.on_downstream_data(&[], true)
        },
      );
      actions.extend(text(&c.on_upstream_data(1, OK, false)));
      (actions, c.is_closed())
    };
    assert_eq!(ended(true), ended(false));
    assert!(
      ended(true).1,
      "the half close ends the connection after the response"
    );
  }

  /// The HCM stats `f` changes on a connection: counters and gauges by their sums, and histograms
  /// by how many values they got.
  fn stats_of(
    c: &mut Connection,
    f: impl FnOnce(&mut Connection),
  ) -> std::collections::BTreeMap<&'static str, i64> {
    stats_with(
      &mut crate::downstream::tests::FakeConnection::default(),
      c,
      f,
    )
  }

  /// [`stats_of`], with `d` as the downstream connection.
  fn stats_with(
    d: &mut crate::downstream::tests::FakeConnection,
    c: &mut Connection,
    f: impl FnOnce(&mut Connection),
  ) -> std::collections::BTreeMap<&'static str, i64> {
    crate::downstream::scoped(d, || f(c));
    tally(d)
  }

  /// A connection whose route answers each request at once with a direct response.
  fn answering_at_once() -> Connection {
    let mut rc = route_to("backend");
    rc.virtual_hosts[0].routes[0].action = Some(
      envoy_types::pb::envoy::config::route::v3::route::Action::DirectResponse(crate::with(
        |d: &mut envoy_types::pb::envoy::config::route::v3::DirectResponseAction| d.status = 200,
      )),
    );
    connection_with_settings(Behavior::Pass, rc, stats_settings()).0
  }

  #[test]
  fn a_third_request_after_two_responses_made_at_once_floods_the_connection() {
    const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
    let responses = |t: &[String]| {
      t.iter()
        .map(|t| t.matches("HTTP/1.1 200 OK").count())
        .sum::<usize>()
    };
    let mut c = answering_at_once();
    let mut t = Vec::new();
    let stats = stats_of(&mut c, |c| {
      c.start();
      t = text(&c.on_downstream_data(&GET.repeat(3), false));
      c.on_close_event(false);
      c.on_close();
    });
    assert_eq!(responses(&t), 2, "{t:?}");
    assert_eq!(t.last().map(String::as_str), Some("CLOSE_DELAYED"));
    for (name, n) in [
      ("http1.response_flood", 1),
      ("downstream_rq_total", 3),
      ("downstream_rq_completed", 2),
      ("downstream_rq_rx_reset", 1),
      ("downstream_cx_destroy_local_active_rq", 1),
    ] {
      assert_eq!(stats.get(name), Some(&n), "{name} {stats:?}");
    }

    // Two in a read are no flood, and neither is one in a read of its own, once the connection
    // has written the others.
    let mut c = answering_at_once();
    let sent = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut d = crate::downstream::tests::FakeConnection {
      sent: Some(sent.clone()),
      ..Default::default()
    };
    let mut written = 0;
    let stats = stats_with(&mut d, &mut c, |c| {
      c.start();
      for read in [GET.repeat(2), GET.to_vec(), GET.to_vec()] {
        for a in c.on_downstream_data(&read, false) {
          if let Action::Downstream(b) = a {
            written += b.len() as u64;
          }
        }
        sent.store(written, std::sync::atomic::Ordering::Relaxed);
      }
    });
    assert_eq!(stats.get("http1.response_flood"), None, "{stats:?}");
    assert_eq!(stats.get("downstream_rq_completed"), Some(&4), "{stats:?}");

    // Responses the connection still holds count, whenever they were made.
    let mut c = answering_at_once();
    let mut d = crate::downstream::tests::FakeConnection {
      sent: Some(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0))),
      ..Default::default()
    };
    let stats = stats_with(&mut d, &mut c, |c| {
      c.start();
      c.on_downstream_data(GET, false);
      c.on_downstream_data(GET, false);
      assert_eq!(
        text(&c.on_downstream_data(GET, false))
          .last()
          .map(String::as_str),
        Some("CLOSE_DELAYED")
      );
    });
    assert_eq!(stats.get("http1.response_flood"), Some(&1), "{stats:?}");
  }

  /// The stats changes `d` holds, by name.
  fn tally(
    d: &mut crate::downstream::tests::FakeConnection,
  ) -> std::collections::BTreeMap<&'static str, i64> {
    use crate::metrics::Update;
    let mut out = std::collections::BTreeMap::new();
    for (id, update) in std::mem::take(&mut d.metrics) {
      let change = match update {
        Update::Increment(v) | Update::Increase(v) => v as i64,
        Update::Decrease(v) => -(v as i64),
        Update::Set(_) => unreachable!(),
        Update::Record(_) => 1,
      };
      *out.entry(Stat::ALL[id].name()).or_insert(0) += change;
    }
    out.retain(|_, v| *v != 0);
    out
  }

  fn stats_settings() -> Settings {
    Settings {
      stats: Stats::indexed(),
      ..test_settings()
    }
  }

  #[test]
  fn stats_count_the_connection_and_its_streams() {
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    c.set_downstream(DownstreamConnection {
      ssl: true,
      ..Default::default()
    });
    let mut down = 0;
    let stats = stats_of(&mut c, |c| {
      c.start();
      send(c, GET, 1);
      for a in c.on_upstream_data(1, OK, false) {
        if let Action::Downstream(b) = a {
          down += b.len();
        }
      }
      c.on_close_event(false);
      c.on_close();
    });
    assert_eq!(
      stats,
      [
        ("downstream_cx_destroy", 1),
        ("downstream_cx_destroy_remote", 1),
        ("downstream_cx_http1_total", 1),
        ("downstream_cx_length_ms", 1),
        ("downstream_cx_rx_bytes_total", GET.len() as i64),
        ("downstream_cx_ssl_total", 1),
        ("downstream_cx_total", 1),
        ("downstream_cx_tx_bytes_total", down as i64),
        ("downstream_rq_2xx", 1),
        ("downstream_rq_completed", 1),
        ("downstream_rq_http1_total", 1),
        ("downstream_rq_time", 1),
        ("downstream_rq_total", 1),
        ("rq_total", 1),
      ]
      .into_iter()
      .collect()
    );
  }

  #[test]
  fn stats_count_stream_timeouts() {
    let settings = Settings {
      timeouts: TimeoutSettings {
        request_headers_ms: 500,
        ..TimeoutSettings::none()
      },
      ..stats_settings()
    };
    let (mut c, _, clock) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
    let stats = stats_of(&mut c, |c| {
      c.start();
      c.on_downstream_data(b"GET / HTTP/1.1\r\nhost", false);
      fire(c, &clock, 500, 1);
    });
    assert_eq!(stats.get("downstream_rq_header_timeout"), Some(&1));
    assert_eq!(stats.get("downstream_rq_4xx"), Some(&1));
    assert_eq!(
      stats.get("downstream_rq_response_before_rq_complete"),
      Some(&1)
    );
    assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&1));
    assert_eq!(stats.get("rq_total"), None);
    assert_eq!(stats.get("downstream_rq_active"), None);
  }

  #[test]
  fn stats_count_protocol_errors_in_the_request_body_as_early_responses() {
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    let stats = stats_of(&mut c, |c| {
      send(
        c,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n1\r\nx\r\n",
        1,
      );
      c.on_downstream_data(b"zz\r\n", false);
    });
    assert_eq!(stats.get("downstream_cx_protocol_error"), Some(&1));
    assert_eq!(stats.get("downstream_rq_4xx"), Some(&1));
    assert_eq!(
      stats.get("downstream_rq_response_before_rq_complete"),
      Some(&1)
    );
    assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&1));
  }

  #[test]
  fn stats_count_router_replies() {
    use envoy_types::pb::envoy::config::route::v3::*;
    let mut routes = route_to("backend");
    routes.virtual_hosts[0].domains = vec!["elsewhere".to_string()];
    let (mut c, _) = connection_with_settings(Behavior::Pass, routes, stats_settings());
    let stats = stats_of(&mut c, |c| {
      c.on_downstream_data(GET, false);
    });
    assert_eq!(stats.get("rq_total"), Some(&1));
    assert_eq!(stats.get("no_route"), Some(&1));
    assert_eq!(stats.get("downstream_rq_4xx"), Some(&1));
    assert_eq!(stats.get("downstream_rq_rx_reset"), None);

    let mut routes = route_to("backend");
    routes.virtual_hosts[0].routes[0].action = Some(route::Action::DirectResponse(crate::with(
      |d: &mut DirectResponseAction| {
        d.status = 200;
      },
    )));
    let (mut c, _) = connection_with_settings(Behavior::Pass, routes, stats_settings());
    let stats = stats_of(&mut c, |c| {
      c.on_downstream_data(GET, false);
    });
    assert_eq!(stats.get("rq_direct_response"), Some(&1));
    assert_eq!(stats.get("downstream_rq_2xx"), Some(&1));
  }

  #[test]
  fn stats_count_resets_after_the_response_started() {
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    let stats = stats_of(&mut c, |c| {
      send(c, GET, 1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc",
        false,
      );
      c.on_upstream_close(1);
    });
    assert_eq!(stats.get("downstream_rq_tx_reset"), Some(&1));
    assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&1));
    assert_eq!(stats.get("downstream_rq_2xx"), Some(&1));
    assert_eq!(stats.get("downstream_rq_active"), None);
  }

  #[test]
  fn stats_count_streams_active_when_the_connection_closes() {
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    let stats = stats_of(&mut c, |c| {
      c.start();
      c.on_downstream_data(b"GET / HTTP/1.1\r\n", false);
      c.on_close_event(true);
    });
    assert_eq!(stats.get("downstream_cx_destroy_local"), Some(&1));
    assert_eq!(
      stats.get("downstream_cx_destroy_remote_active_rq"),
      Some(&1)
    );
    assert_eq!(stats.get("downstream_cx_destroy_active_rq"), Some(&1));
    assert_eq!(stats.get("downstream_rq_total"), Some(&1));
    assert_eq!(stats.get("downstream_rq_completed"), None);
    assert_eq!(stats.get("downstream_rq_active"), None);
  }

  /// The user agent stats of a connection whose requests have `user_agents`, each answered, and
  /// then one more whose response is still to come as the client closes the connection.
  fn user_agent_stats(user_agents: &[&str]) -> std::collections::BTreeMap<&'static str, i64> {
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    let mut stats = stats_of(&mut c, |c| {
      c.start();
      for (i, ua) in user_agents.iter().enumerate() {
        let request = format!("GET / HTTP/1.1\r\nhost: h\r\nuser-agent: {ua}\r\n\r\n");
        if i + 1 == user_agents.len() {
          c.on_downstream_data(request.as_bytes(), false);
        } else {
          send(c, request.as_bytes(), i as u64 + 1);
          c.on_upstream_data(i as u64 + 1, OK, false);
        }
      }
      c.on_close_event(false);
    });
    stats.retain(|name, _| name.starts_with("user_agent."));
    stats
  }

  #[test]
  fn user_agent_stats_count_the_connections_of_ios_and_android_devices() {
    let of = |device: &str, counts: [i64; 4]| -> std::collections::BTreeMap<&'static str, i64> {
      [
        ("downstream_cx_destroy_remote_active_rq", counts[0]),
        ("downstream_cx_length_ms", counts[1]),
        ("downstream_cx_total", counts[2]),
        ("downstream_rq_total", counts[3]),
      ]
      .into_iter()
      .filter(|(_, n)| *n > 0)
      .map(|(name, n)| {
        let name: &'static str = Stat::ALL
          .iter()
          .map(|s| s.name())
          .find(|s| *s == format!("user_agent.{device}.{name}"))
          .unwrap();
        (name, n)
      })
      .collect()
    };
    assert_eq!(
      user_agent_stats(&["App/1 (iOS 17.2)", "x", "y"]),
      of("ios", [1, 1, 1, 3])
    );
    assert_eq!(
      user_agent_stats(&["okhttp android", "App/1 (iOS 17.2)"]),
      of("android", [1, 1, 1, 2])
    );
    // The first request names the device, and the names are matched as they are spelled.
    assert_eq!(user_agent_stats(&["curl", "App (iOS)"]), of("ios", [0; 4]));
    assert_eq!(
      user_agent_stats(&["Mozilla/5.0 (Linux; Android 14)", "IOS"]),
      of("ios", [0; 4])
    );
    assert_eq!(user_agent_stats(&[""]), of("ios", [0; 4]));
  }

  #[test]
  fn stats_count_error_replies_and_continues() {
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    let stats = stats_of(&mut c, |c| {
      c.start();
      let actions = text(&c.on_downstream_data(b"BAD\r\n\r\n", false));
      assert!(
        actions.iter().any(|a| a.starts_with("CLOSE")),
        "{actions:?}"
      );
      c.on_close_event(true);
    });
    assert_eq!(stats.get("downstream_rq_4xx"), Some(&1));
    assert_eq!(stats.get("downstream_rq_total"), Some(&1));
    assert_eq!(stats.get("downstream_cx_destroy_local"), Some(&1));
    assert_eq!(stats.get("downstream_cx_destroy_active_rq"), None);

    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
    let stats = stats_of(&mut c, |c| {
      c.start();
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\nexpect: 100-continue\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
    });
    assert_eq!(stats.get("downstream_rq_completed"), Some(&2));
    assert_eq!(stats.get("downstream_rq_1xx"), Some(&1));
    assert_eq!(stats.get("downstream_rq_2xx"), Some(&1));
    assert_eq!(stats.get("downstream_rq_total"), Some(&1));
  }

  #[test]
  fn the_upstream_service_time_needs_the_whole_request() {
    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nab",
      1,
    );
    let t = text(&c.on_upstream_data(1, OK, false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert!(!t[0].contains("x-envoy-upstream-service-time"), "{t:?}");

    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nab",
      1,
    );
    let t = text(&c.on_upstream_data(1, OK, false));
    assert!(
      t[0].contains("\r\nx-envoy-upstream-service-time: "),
      "{t:?}"
    );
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
  fn local_reply_runs_the_senders_response_hooks_and_is_not_forwarded() {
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
      vec![
        "req_headers(true)",
        "local_reply(403)",
        "resp_headers(false)",
        "resp_body(true)",
        "complete"
      ]
    );
    assert!(!c.is_closed());
  }

  /// `onLocalReply`: a 400 drains the connection upon completion, which closes without a delay as
  /// the request was read; it is the same 400 whether a filter sends it as the request or as the
  /// response arrives.
  #[test]
  fn a_400_on_the_response_closes_the_connection_at_once() {
    let (mut c, _) = connection(Behavior::Control);
    send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nx-reply-on-response: 400\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n", false));
    assert_eq!(
      t[0],
      "DOWN:HTTP/1.1 400 Bad Request\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
       close\r\ncontent-length: 0\r\n\r\n"
    );
    assert_eq!(t[1 ..], ["UPCLOSE1", "CLOSE"]);
  }

  #[test]
  fn a_filter_drains_the_connection_upon_completion() {
    let (mut c, _) = connection(Behavior::Control);
    send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nx-drain: 1\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert!(t[0].contains("\r\nconnection: close\r\n"), "{t:?}");
    assert_eq!(t[1 ..], ["RELEASE1", "CLOSE"]);
  }

  #[test]
  fn a_filter_recreates_the_stream_from_the_request() {
    let (mut c, log) = connection_with_filters(vec![Behavior::Control, Behavior::Annotate]);
    let up = send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nx-recreate: request\r\n\r\n",
      1,
    );
    assert!(!up[0].contains("x-recreate"), "{up:?}");
    assert_eq!(
      *log.lock().unwrap(),
      [
        "req_headers(true)",
        "recreate(true)",
        "complete",
        "complete",
        "req_headers(true)",
        "req_headers(true)",
      ]
    );
  }

  #[test]
  fn a_filter_recreates_the_stream_from_the_response() {
    let (mut c, log) = connection(Behavior::Control);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\nx-recreate: response\r\ncontent-length: 2\r\n\r\nab",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 302 Found\r\ncontent-length: 0\r\n\r\n", false));
    assert_eq!(t, ["RELEASE1", "CONNECT2:backend"], "{t:?}");
    let up = send_ready(&mut c, 2);
    assert!(up[0].starts_with("UP2:POST / "), "{up:?}");
    assert!(!up[0].contains("x-recreate"), "{up:?}");
    let t = text(&c.on_upstream_data(2, OK, false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    let log = log.lock().unwrap();
    assert!(log.contains(&"recreate(true)".to_string()), "{log:?}");
  }

  #[test]
  fn a_filter_recreates_the_stream_with_the_body_the_router_kept() {
    let (mut c, _) = connection_with_routes(Behavior::Control, retry_routes("5xx", |_| {}));
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\nx-recreate: response\r\ncontent-length: 2\r\n\r\nab",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert_eq!(t, ["RELEASE1", "CONNECT2:backend"], "{t:?}");
    let up = send_ready(&mut c, 2);
    assert!(up[0].starts_with("UP2:POST / "), "{up:?}");
    assert!(up.concat().ends_with("\r\n\r\nab"), "{up:?}");
  }

  #[test]
  fn the_router_drops_the_kept_body_on_the_first_frame_after_the_response_started() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nab",
      1,
    );
    let kept = |c: &Connection| {
      c.stream
        .as_ref()
        .unwrap()
        .kept_body
        .clone()
        .map(Body::into_vec)
    };
    assert_eq!(kept(&c).as_deref(), Some(&b"ab"[..]));
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n", false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert_eq!(kept(&c).as_deref(), Some(&b"ab"[..]));
    text(&c.on_downstream_data(b"cd", false));
    assert_eq!(kept(&c), None);
  }

  #[test]
  fn a_filter_resets_the_stream_before_the_filters_after_it() {
    let (mut c, log) = connection_with_filters(vec![Behavior::Control, Behavior::Annotate]);
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\nx-reset: 1\r\n\r\n", false));
    assert_eq!(t, ["CLOSE_DELAYED"]);
    assert_eq!(
      *log.lock().unwrap(),
      ["req_headers(true)", "complete", "complete"]
    );
  }

  #[test]
  fn a_graceful_go_away_drains_the_connection_until_the_drain_timeout() {
    let (mut c, _) = connection(Behavior::Control);
    send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nx-go-away: graceful\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert!(t[0].contains("\r\nconnection: close\r\n"), "{t:?}");
    assert!(!c.is_closed(), "{t:?}");
  }

  #[test]
  fn a_graceful_go_away_when_the_stream_completes_drains_the_connection() {
    let (mut c, _) = connection(Behavior::Control);
    send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nx-go-away: complete\r\n\r\n",
      1,
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert!(!t[0].contains("connection: close"), "{t:?}");
    assert!(!c.is_closed(), "{t:?}");
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false));
    assert!(t.iter().any(|a| a.starts_with("CONNECT")), "{t:?}");
    let t = send_ready(&mut c, 2);
    assert!(t[0].starts_with("UP2:GET / "), "{t:?}");
    let t = text(&c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert!(t[0].contains("\r\nconnection: close\r\n"), "{t:?}");
  }

  #[test]
  fn going_away_at_once_closes_the_connection_and_the_go_away_after_is_ignored() {
    let (mut c, log) = connection(Behavior::Control);
    let t = text(&c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nx-go-away: now\r\n\r\n",
      false,
    ));
    assert_eq!(t, ["CLOSE_DELAYED"]);
    assert_eq!(*log.lock().unwrap(), ["req_headers(true)", "complete"]);
  }

  #[test]
  fn upstream_keep_alive_headers_stop_at_the_router() {
    let (mut c, _) = connection_with_routes(
      Behavior::Pass,
      routes_with(|a| a.max_stream_duration = None),
    );
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 200 OK\r\nkeep-alive: timeout=5\r\ncontent-length: 0\r\n\r\n",
      false,
    ));
    assert!(!t[0].contains("keep-alive"), "{t:?}");

    let added = |c: &mut Connection| {
      send(c, GET, 1);
      text(&c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\nkeep-alive: timeout=5\r\ncontent-length: 0\r\n\r\n",
        false,
      ))
    };
    let mut rc = route_to("backend");
    rc.response_headers_to_add = vec![crate::with(
      |o: &mut envoy_types::pb::envoy::config::core::v3::HeaderValueOption| {
        o.header = Some(crate::with(
          |h: &mut envoy_types::pb::envoy::config::core::v3::HeaderValue| {
            h.key = "keep-alive".to_string();
            h.value = "timeout=9".to_string();
          },
        ));
      },
    )];
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    let t = added(&mut c);
    assert!(
      t[0].contains("\r\nkeep-alive: timeout=9\r\n") && !t[0].contains("timeout=5"),
      "the route's stays: {t:?}"
    );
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

  fn http10_connection() -> Connection {
    let settings = Settings {
      http1: Http1Settings {
        accept_http_10: true,
        ..Default::default()
      },
      ..test_settings()
    };
    connection_with_settings(Behavior::Pass, route_to("backend"), settings).0
  }

  #[test]
  fn http10_requests_are_answered_in_http10() {
    let mut c = http10_connection();
    let up = send(&mut c, b"GET / HTTP/1.0\r\nhost: h\r\n\r\n", 1);
    assert!(
      up[0].starts_with("UP1:GET / HTTP/1.1\r\nhost: h\r\n"),
      "{up:?}"
    );
    let t = text(&c.on_upstream_data(1, OK, false));
    assert_eq!(
      t,
      [
        "DOWN:HTTP/1.0 200 OK\r\ncontent-length: 0\r\nx-envoy-upstream-service-time: 5\r\ndate: \
         DATE\r\nserver: envoy\r\nconnection: close\r\n\r\n",
        "RELEASE1",
        "CLOSE"
      ]
    );
  }

  #[test]
  fn http10_requests_can_keep_the_connection_alive() {
    let mut c = http10_connection();
    let keep_alive = b"GET / HTTP/1.0\r\nhost: h\r\nconnection: keep-alive\r\n\r\n";
    send(&mut c, keep_alive, 1);
    let t = text(&c.on_upstream_data(1, OK, false));
    assert!(
      t[0].ends_with("server: envoy\r\nconnection: keep-alive\r\n\r\n"),
      "{t:?}"
    );
    assert_eq!(t[1 ..], ["RELEASE1"]);
    assert!(!c.is_closed());

    send(&mut c, keep_alive, 2);
    let t = text(&c.on_upstream_data(
      2,
      b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
      false,
    ));
    assert_eq!(
      t,
      [
        "DOWN:HTTP/1.0 200 OK\r\nx-envoy-upstream-service-time: 5\r\ndate: DATE\r\nserver: \
         envoy\r\nconnection: close\r\n\r\nab",
        "RELEASE2",
        "CLOSE"
      ],
      "a response without a length ends with the connection"
    );
  }

  #[test]
  fn http10_needs_accept_http_10() {
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.0\r\nhost: h\r\n\r\n", false));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 426 Upgrade Required\r\n"),
      "{t:?}"
    );
  }

  #[test]
  fn a_local_reply_to_a_connection_close_request_waits_for_the_client() {
    let mut rc = route_to("backend");
    rc.virtual_hosts[0].domains = vec!["elsewhere".to_string()];
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    let t = text(&c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      false,
    ));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 404 Not Found\r\n"), "{t:?}");
    assert!(t[0].contains("connection: close\r\n"), "{t:?}");
    assert_eq!(
      t[1 ..],
      ["CLOSE_DELAYED"],
      "Envoy closes again with a delay before the reply is flushed"
    );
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

  fn proxying_100_continue(
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
  ) -> Connection {
    let settings = Settings {
      proxy_100_continue: true,
      ..test_settings()
    };
    connection_with_settings(Behavior::Pass, routes, settings).0
  }

  #[test]
  fn proxy_100_continue_leaves_expect_to_the_upstream() {
    let mut c = proxying_100_continue(route_to("backend"));
    let up = send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\nexpect: 100-continue\r\ncontent-length: 1\r\n\r\nx",
      1,
    );
    assert!(up[0].contains("\r\nexpect: 100-continue\r\n"), "{up:?}");
  }

  #[test]
  fn the_first_informational_response_is_proxied() {
    let mut rc = route_to("backend");
    rc.response_headers_to_remove = vec!["x-internal".to_string()];
    let mut c = proxying_100_continue(rc);
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 100 Continue\r\nx-a: 1\r\nx-internal: 1\r\nconnection: x-a\r\nkeep-alive: \
        timeout=1\r\nproxy-connection: x\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\n",
      false,
    ));
    assert_eq!(
      t,
      vec!["DOWN:HTTP/1.1 100 Continue\r\nx-a: 1\r\nkeep-alive: timeout=1\r\n\r\n"]
    );
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert!(c.codec.keep_alive());
  }

  #[test]
  fn informational_responses_are_dropped_without_proxy_100_continue() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 103 Early Hints\r\n\r\n", false));
    assert!(t.is_empty(), "{t:?}");
  }

  #[test]
  fn no_retry_after_an_informational_response() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 503 Service Unavailable\r\ncontent-length: \
        0\r\n\r\n",
      false,
    ));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"),
      "{t:?}"
    );
  }

  #[test]
  fn expect_100_continue_is_answered_and_removed() {
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\nexpect: 100-CONTINUE\r\ncontent-length: 1\r\n\r\nx",
      false,
    ));
    assert_eq!(
      t,
      vec!["DOWN:HTTP/1.1 100 Continue\r\n\r\n", "CONNECT1:backend"]
    );
    let t = text(&c.on_upstream_ready(1));
    assert!(!t[0].contains("\r\nexpect:"), "{t:?}");
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\nexpect: 100-continue-ish\r\ncontent-length: 0\r\n\r\n",
      false,
    ));
    assert_eq!(t, vec!["CONNECT1:backend"]);
  }

  #[test]
  fn early_rejections_skip_the_filters_decoding() {
    let (mut c, log) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(b"OPTIONS * HTTP/1.1\r\nhost: h\r\n\r\n", false));
    assert_eq!(
      t,
      vec![
        "DOWN:HTTP/1.1 404 Not Found\r\ndate: DATE\r\nserver: envoy\r\ncontent-length: 0\r\n\r\n"
      ],
      "a 404 keeps the connection"
    );
    assert_eq!(
      *log.lock().unwrap(),
      vec!["local_reply(404)", "resp_headers(true)", "complete"]
    );
    assert_eq!(send(&mut c, GET, 1).len(), 1, "the next request is served");

    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(b"QUERY / HTTP/1.1\r\nhost: h\r\n\r\n", false));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n"),
      "{t:?}"
    );
    assert!(t[0].contains("connection: close"), "{t:?}");
    assert_eq!(t[1], "CLOSE_DELAYED");
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(
      b"QUERY / HTTP/1.1\r\nhost: h\r\ncontent-type: a\r\n\r\n",
      false,
    ));
    assert_eq!(t, vec!["CONNECT1:backend"]);
  }

  #[test]
  fn early_rejection_order() {
    let mut h = HeaderMap::new();
    h.add(b":method", b"QUERY");
    h.add(b":path", b"x");
    assert_eq!(early_rejection(&h), Some((400, "missing_host_header")));
    h.add(b":authority", b"a");
    assert_eq!(early_rejection(&h), Some((404, "absolute_path_rejected")));
    h.set(b":path", b"");
    assert_eq!(early_rejection(&h), Some((404, "missing_path_rejected")));
    h.set(b":path", b"/");
    assert_eq!(
      early_rejection(&h),
      Some((400, "query_missing_content_type"))
    );
    h.add(b"content-type", b"");
    assert_eq!(
      early_rejection(&h),
      Some((400, "query_missing_content_type"))
    );
    h.set(b":method", b"CONNECT");
    h.set(b":path", b"a:443");
    assert_eq!(early_rejection(&h), None);
  }

  fn path_connection(path: PathSettings) -> Connection {
    let settings = Settings {
      path,
      ..stats_settings()
    };
    connection_with_settings(Behavior::Pass, route_to("backend"), settings).0
  }

  #[test]
  fn normalized_paths_are_forwarded() {
    let mut c = path_connection(PathSettings {
      normalize_path: true,
      merge_slashes: true,
      ..Default::default()
    });
    let t = send(&mut c, b"GET /a/..//b/%2e/c HTTP/1.1\r\nhost: h\r\n\r\n", 1);
    assert!(t[0].starts_with("UP1:GET /b/c HTTP/1.1\r\n"), "{t:?}");
  }

  #[test]
  fn path_normalization_redirects() {
    let redirect = PathSettings {
      escaped_slashes: path::EscapedSlashes::UnescapeAndRedirect,
      ..Default::default()
    };
    let mut c = path_connection(redirect.clone());
    let mut a = Vec::new();
    let stats = stats_of(&mut c, |c| {
      a = c.on_downstream_data(b"GET /a%2Fb?q HTTP/1.1\r\nhost: h\r\n\r\n", false)
    });
    assert_eq!(
      stats.get("downstream_rq_redirected_with_normalized_path"),
      Some(&1),
      "{stats:?}"
    );
    let t = text(&a);
    assert_eq!(
      t,
      vec![
        "DOWN:HTTP/1.1 307 Temporary Redirect\r\nlocation: /a/b?q\r\ndate: DATE\r\nserver: \
         envoy\r\ncontent-length: 0\r\n\r\n"
      ],
      "a redirect keeps the connection"
    );
    assert_eq!(send(&mut c, GET, 1).len(), 1);

    let mut c = path_connection(redirect);
    let mut a = Vec::new();
    let stats = stats_of(&mut c, |c| {
      a = c.on_downstream_data(
        b"POST /a%2fb HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\n\r\n",
        false,
      )
    });
    assert_eq!(
      stats.get("downstream_rq_failed_path_normalization"),
      Some(&1),
      "a gRPC request that would be redirected fails: {stats:?}"
    );
    let t = text(&a);
    assert_eq!(
      t,
      [
        "DOWN:HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\ngrpc-status: 13\r\ndate: \
         DATE\r\nserver: envoy\r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
        "CLOSE_DELAYED"
      ],
      "a gRPC request gets a 400 as a gRPC reply instead of a redirect"
    );
  }

  #[test]
  fn upstream_failures_keep_their_transport_failure_reason_out_of_the_body() {
    let reply = failure_reply(
      UpstreamFailure::RemoteConnectionFailure,
      "refused",
      404,
      true,
    );
    assert_eq!(
      String::from_utf8(reply.body).unwrap(),
      "upstream connect error or disconnect/reset before headers. retried and the latest reset \
       reason: remote connection failure"
    );
  }

  #[test]
  fn path_normalization_rejects() {
    for (settings, request) in [
      (
        PathSettings::default(),
        &b"GET /a#f HTTP/1.1\r\nhost: h\r\n\r\n"[..],
      ),
      (
        PathSettings {
          escaped_slashes: path::EscapedSlashes::Reject,
          ..Default::default()
        },
        b"GET /a%5cb HTTP/1.1\r\nhost: h\r\n\r\n",
      ),
      (
        PathSettings {
          normalize_path: true,
          ..Default::default()
        },
        b"GET /a%00 HTTP/1.1\r\nhost: h\r\n\r\n",
      ),
    ] {
      let (mut c, log) = connection_with_settings(
        Behavior::Pass,
        route_to("backend"),
        Settings {
          path: settings,
          ..stats_settings()
        },
      );
      let mut a = Vec::new();
      let stats = stats_of(&mut c, |c| a = c.on_downstream_data(request, false));
      assert_eq!(
        stats.get("downstream_rq_failed_path_normalization"),
        Some(&1),
        "{stats:?}"
      );
      let t = text(&a);
      assert!(
        t[0].starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n"),
        "{t:?}"
      );
      assert_eq!(t[1], "CLOSE_DELAYED");
      assert_eq!(
        *log.lock().unwrap(),
        vec!["local_reply(400)", "resp_headers(true)", "complete"]
      );
    }
  }

  #[test]
  fn a_failed_original_ip_detection_rejects_the_request() {
    let mut settings = test_settings();
    settings.headers.ip_detection = vec![request_headers::IpDetection::CustomHeader {
      name: b"x-real-ip".to_vec(),
      allow_trusted_address_checks: false,
      reject_status: Some(401),
    }];
    let (mut c, log) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    let t = text(&c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nx-real-ip: 1.2.3.4\r\n\r\n",
      false,
    ));
    assert_eq!(t, vec!["CONNECT1:backend"]);
    let t = text(&c.on_upstream_ready(1));
    assert!(t[0].contains("x-real-ip: 1.2.3.4\r\n"), "{t:?}");
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
    log.lock().unwrap().clear();

    let t = text(&c.on_downstream_data(GET, false));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 401 Unauthorized\r\n"),
      "{t:?}"
    );
    assert_eq!(t.len(), 1, "{t:?}");
    assert_eq!(
      *log.lock().unwrap(),
      vec!["local_reply(401)", "resp_headers(true)", "complete"]
    );
  }

  #[test]
  fn hosts_are_normalized_before_routing() {
    let local: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let downstream = DownstreamConnection {
      local: Some(local),
      ..Default::default()
    };
    let mut c = path_connection(PathSettings {
      strip_trailing_host_dot: true,
      strip_port: path::StripPort::Matching,
      ..Default::default()
    });
    c.set_downstream(downstream.clone());
    let t = send(&mut c, b"GET / HTTP/1.1\r\nhost: h.:8080\r\n\r\n", 1);
    assert!(t[0].contains("\r\nhost: h\r\n"), "{t:?}");
    c.on_upstream_data(1, OK, false);
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h:81\r\n\r\n", false));
    assert_eq!(t, vec!["CONNECT2:backend"]);
    let t = text(&c.on_upstream_ready(2));
    assert!(t[0].contains("\r\nhost: h:81\r\n"), "{t:?}");
  }

  #[test]
  fn request_headers_the_codec_refuses() {
    let refusal = |pairs: &[(&[u8], &[u8])]| {
      let mut h = HeaderMap::new();
      for (k, v) in pairs {
        h.add(k, v);
      }
      super::request_headers_refusal(&h)
    };
    let get: &[(&[u8], &[u8])] = &[
      (b":method", b"GET"),
      (b":path", b"/"),
      (b":authority", b"h"),
    ];
    assert_eq!(refusal(get), None);
    assert_eq!(
      refusal(&get[1 ..]).as_deref(),
      Some("missing required header: :method")
    );
    assert_eq!(
      refusal(&[(b":method", b"GET"), (b":authority", b"h")]).as_deref(),
      Some("missing required header: :path")
    );
    let connect: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT")];
    assert_eq!(
      refusal(connect).as_deref(),
      Some("missing required header: :authority")
    );
    assert_eq!(
      refusal(&[connect[0], (b":authority", b"h:443"), (b":path", b"/")]).as_deref(),
      Some("missing required header: :protocol")
    );
    assert_eq!(
      refusal(&[
        connect[0],
        (b":authority", b"h:443"),
        (b":protocol", b"websocket")
      ])
      .as_deref(),
      Some("missing required header: :path")
    );
    assert_eq!(refusal(&[connect[0], (b":authority", b"h:443")]), None);
    let with = |k: &'static [u8], v: &'static [u8]| {
      let mut pairs = get.to_vec();
      pairs.push((k, v));
      refusal(&pairs)
    };
    assert_eq!(
      with(b"x", b"a\r\nb").as_deref(),
      Some("invalid header value for: x")
    );
    assert_eq!(
      with(b"x", b"a\x7f").as_deref(),
      Some("invalid header value for: x")
    );
    assert_eq!(with(b"x", b"a\tb\x80\xff"), None);
    assert_eq!(
      with(b"x y", b"v").as_deref(),
      Some("invalid header name: x y")
    );
    assert_eq!(
      with(b"x\n\"\x01", b"v").as_deref(),
      Some("invalid header name: x\\n\\\"\\u0001")
    );
    assert_eq!(with(b":", b"v").as_deref(), Some("invalid header name: :"));
    assert_eq!(with(b"X-Mixed_Case", b"v"), None);
  }

  #[test]
  fn a_400_local_reply_closes_the_connection() {
    use envoy_types::pb::envoy::config::route::v3::*;
    let mut rc = route_to("backend");
    rc.virtual_hosts[0].routes.insert(
      0,
      crate::with(|r: &mut Route| {
        r.r#match = Some(crate::with(|m: &mut RouteMatch| {
          m.path_specifier = Some(route_match::PathSpecifier::Prefix("/bad".to_string()));
        }));
        r.action = Some(route::Action::DirectResponse(crate::with(
          |d: &mut DirectResponseAction| d.status = 400,
        )));
      }),
    );
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    let t = text(&c.on_downstream_data(b"GET /bad HTTP/1.1\r\nhost: h\r\n\r\n", false));
    assert_eq!(
      t,
      vec![
        "DOWN:HTTP/1.1 400 Bad Request\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
         close\r\ncontent-length: 0\r\n\r\n",
        "CLOSE_DELAYED"
      ]
    );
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
  fn early_header_mutations_run_before_the_connection_headers_go() {
    use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::Action;
    use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutation;
    use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
    let rule = |action| crate::with(|m: &mut HeaderMutation| m.action = Some(action));
    let settings = Settings {
      early_header_mutations: router::mutation::HeaderMutationRules::new(&[
        rule(Action::Append(crate::with(|o: &mut HeaderValueOption| {
          o.header = Some(crate::with(|h: &mut HeaderValue| {
            h.key = "x-early".to_string();
            h.value = "%REQ(connection)%".to_string();
          }));
        }))),
        rule(Action::Remove("x-drop".to_string())),
      ])
      .unwrap(),
      ..test_settings()
    };
    let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    let up = send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: keep-alive\r\nx-drop: 1\r\n\r\n",
      1,
    );
    assert!(up[0].contains("x-early: keep-alive\r\n"), "{up:?}");
    assert!(
      !up[0].contains("x-drop") && !up[0].contains("connection:"),
      "{up:?}"
    );
  }

  #[test]
  fn proxy_status_names_a_local_reply_error_and_can_change_its_status() {
    use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3 as hcm;
    use hcm::http_connection_manager::ProxyStatusConfig;
    let mut no_routes = route_to("backend");
    no_routes.virtual_hosts[0].domains = vec!["elsewhere".to_string()];
    let with_status = |set_recommended_response_code| Settings {
      proxy_status: Some(crate::proxy_status::ProxyStatus::new(
        &crate::with(|c: &mut ProxyStatusConfig| {
          c.set_recommended_response_code = set_recommended_response_code;
        }),
        "envoy",
        "node",
      )),
      ..test_settings()
    };
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, no_routes.clone(), with_status(false));
    assert_eq!(
      text(&c.on_downstream_data(GET, false)),
      [
        "DOWN:HTTP/1.1 404 Not Found\r\ndate: DATE\r\nserver: envoy\r\nproxy-status: envoy; \
         error=destination_not_found; details=\"route_not_found; NR\"\r\ncontent-length: 0\r\n\r\n"
      ]
    );
    let (mut c, _) = connection_with_settings(Behavior::Pass, no_routes, with_status(true));
    assert!(text(&c.on_downstream_data(GET, false))[0].starts_with("DOWN:HTTP/1.1 500 Internal"),);
    let (mut c, _) =
      connection_with_settings(Behavior::Pass, route_to("backend"), with_status(true));
    send(&mut c, GET, 1);
    assert_eq!(
      text(&c.on_upstream_data(1, OK, false)),
      [OK_RESPONSE, "RELEASE1"]
    );
  }

  #[test]
  fn a_400_keeps_the_connection_if_invalid_messages_are_stream_errors() {
    let settings = Settings {
      http1: Http1Settings {
        stream_error_on_invalid_http_message: true,
        ..Default::default()
      },
      ..test_settings()
    };
    let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\n\r\n", false));
    assert_eq!(
      t,
      ["DOWN:HTTP/1.1 400 Bad Request\r\ndate: DATE\r\nserver: envoy\r\ncontent-length: 0\r\n\r\n"]
    );
    send(&mut c, GET, 1);
    assert_eq!(
      text(&c.on_upstream_data(1, OK, false)),
      [OK_RESPONSE, "RELEASE1"]
    );

    let t = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: a/b\r\n\r\n", false));
    assert_eq!(t[1 ..], ["CLOSE_DELAYED"], "a codec error still closes");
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
    assert_eq!(t, ["CONNECT1:backend"], "the body waits for the host");
    let t = text(&c.on_upstream_pending(1));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 400 "), "{t:?}");
    assert_eq!(t[1 ..], ["UPCLOSE1", "CLOSE_DELAYED"]);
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
        "content-length: 98\r\n",
        "upstream connect error or disconnect/reset before headers. reset reason: remote \
         connection failure",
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
  fn attempt_count_in_responses() {
    let mut rc = route_to("backend");
    rc.virtual_hosts[0].include_attempt_count_in_response = true;
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc.clone());
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(1, OK, false));
    assert!(t[0].contains("\r\nx-envoy-attempt-count: 1\r\n"), "{t:?}");

    for (failure, expected) in [
      (UpstreamFailure::NoHealthyUpstream, true),
      (UpstreamFailure::Timeout, true),
      (UpstreamFailure::ClusterNotFound, false),
    ] {
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc.clone());
      c.on_downstream_data(GET, false);
      let t = text(&c.on_upstream_failure(1, failure, ""));
      assert_eq!(
        t[0].contains("\r\nx-envoy-attempt-count: 1\r\n"),
        expected,
        "{failure:?}: {t:?}"
      );
    }

    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_close(1));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    assert!(t[0].contains("\r\nx-envoy-attempt-count: 1\r\n"), "{t:?}");

    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(1, OK, false));
    assert!(!t[0].contains("x-envoy-attempt-count"), "{t:?}");
  }

  fn timers(actions: &[Action]) -> Vec<Action> {
    actions
      .iter()
      .filter(|a| matches!(a, Action::SetTimer { .. } | Action::CancelTimer(_)))
      .cloned()
      .collect()
  }

  fn routes_with(
    f: impl FnOnce(&mut envoy_types::pb::envoy::config::route::v3::RouteAction),
  ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    use envoy_types::pb::envoy::config::route::v3::route;
    let mut rc = route_to("backend");
    if let Some(route::Action::Route(a)) = &mut rc.virtual_hosts[0].routes[0].action {
      f(a);
    }
    rc
  }

  fn duration(ms: i64) -> Option<envoy_types::pb::google::protobuf::Duration> {
    Some(crate::with(
      |d: &mut envoy_types::pb::google::protobuf::Duration| {
        d.seconds = ms / 1000;
        d.nanos = (ms % 1000 * 1_000_000) as i32;
      },
    ))
  }

  fn per_try(ms: i64) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    routes_with(|a| {
      a.retry_policy = Some(crate::with(
        |p: &mut envoy_types::pb::envoy::config::route::v3::RetryPolicy| {
          p.per_try_timeout = duration(ms)
        },
      ))
    })
  }

  #[test]
  fn the_route_timeout_starts_when_the_request_is_complete() {
    let (mut c, log) = connection(Behavior::Pass);
    let a = c.on_downstream_data(GET, false);
    assert_eq!(
      timers(&a),
      [Action::SetTimer {
        token: 1,
        ms: 15000
      }]
    );
    assert_eq!(timers(&c.on_upstream_ready(1)), []);
    let t = text(&c.on_timer(1));
    assert_eq!(
      t,
      vec![
        "UPCLOSE1",
        "DOWN:HTTP/1.1 504 Gateway Timeout\r\ncontent-length: 24\r\ncontent-type: \
         text/plain\r\ndate: DATE\r\nserver: envoy\r\n\r\nupstream request timeout"
      ]
    );
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(504)".to_string()));
    assert_eq!(c.on_upstream_data(1, OK, false), []);
    assert_eq!(c.on_timer(1), [], "a timer fires once");
    assert_eq!(send(&mut c, GET, 2).len(), 1, "the connection stays open");
  }

  #[test]
  fn a_grpc_route_timeout_is_deadline_exceeded_only_if_runtime_says_so() {
    let grpc_timeout = || {
      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(
        b"POST /svc/M HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ncontent-length: \
          0\r\n\r\n",
        false,
      );
      c.on_upstream_ready(1);
      text(&c.on_timer(1))
    };
    let t = grpc_timeout();
    assert!(t[1].contains("\r\ngrpc-status: 14\r\n"), "{t:?}");
    let deadline = [(
      "envoy.reloadable_features.grpc_timeout_returns_deadline_exceeded",
      crate::runtime::tests::Value::Bool(true),
    )];
    crate::runtime::tests::with_values(&deadline, || {
      let t = grpc_timeout();
      assert!(t[1].contains("\r\ngrpc-status: 4\r\n"), "{t:?}");
      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      let t = text(&c.on_timer(1));
      assert!(t[1].starts_with("DOWN:HTTP/1.1 504"), "not gRPC: {t:?}");
    });
  }

  #[test]
  fn the_route_timeout_ends_with_the_response() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    c.on_upstream_ready(1);
    let a = c.on_upstream_data(1, OK, false);
    assert_eq!(timers(&a), [Action::CancelTimer(1)], "{a:?}");
    assert_eq!(c.on_timer(1), []);

    let (mut c, _) = connection(Behavior::Pass);
    let a = c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\na",
      false,
    );
    assert_eq!(timers(&a), [], "the request is not complete");
    c.on_upstream_ready(1);
    let a = c.on_downstream_data(b"b", false);
    assert_eq!(
      timers(&a),
      [Action::SetTimer {
        token: 1,
        ms: 15000
      }]
    );
    let a = c.on_upstream_close(1);
    assert_eq!(timers(&a), [Action::CancelTimer(1)]);

    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    let a = c.on_upstream_failure(1, UpstreamFailure::Timeout, "");
    assert_eq!(timers(&a), [Action::CancelTimer(1)]);

    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    assert_eq!(timers(&c.on_close()), [Action::CancelTimer(1)]);
    assert_eq!(c.on_timer(1), []);

    let (mut c, _) =
      connection_with_routes(Behavior::Pass, routes_with(|a| a.timeout = duration(0)));
    assert_eq!(timers(&c.on_downstream_data(GET, false)), []);
  }

  #[test]
  fn a_timeout_after_the_response_started_resets_the_stream() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(
      1,
      b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n",
      false,
    );
    let t = text(&c.on_timer(1));
    assert_eq!(t, vec!["UPCLOSE1", "CLOSE_DELAYED"]);
  }

  #[test]
  fn the_alt_response_header_makes_a_timeout_204() {
    let mut settings = test_settings();
    settings.headers.internal_addresses = Some(Default::default());
    let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\n\
        x-envoy-upstream-rq-timeout-alt-response: 1\r\n\r\n",
      false,
    );
    let t = text(&c.on_timer(1));
    assert_eq!(
      t,
      vec![
        "UPCLOSE1",
        "DOWN:HTTP/1.1 204 No Content\r\ndate: DATE\r\nserver: envoy\r\n\r\n"
      ]
    );
  }

  #[test]
  fn the_per_try_timeout_starts_with_the_upstream_connection() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, per_try(1000));
    let a = c.on_downstream_data(GET, false);
    assert_eq!(
      timers(&a),
      [Action::SetTimer {
        token: 1,
        ms: 15000
      }]
    );
    let a = c.on_upstream_ready(1);
    assert_eq!(timers(&a), [Action::SetTimer { token: 2, ms: 1000 }]);
    let t = text(&c.on_timer(2));
    assert_eq!(t[0], "UPCLOSE1");
    assert!(
      t[1].starts_with("DOWN:HTTP/1.1 504 Gateway Timeout\r\n"),
      "{t:?}"
    );
    assert_eq!(c.on_timer(1), [], "the route timeout stopped too");

    let (mut c, _) = connection_with_routes(Behavior::Pass, per_try(1000));
    c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 1\r\n\r\n",
      false,
    );
    assert_eq!(timers(&c.on_upstream_ready(1)), []);
    let a = c.on_downstream_data(b"x", false);
    assert_eq!(
      timers(&a),
      [
        Action::SetTimer {
          token: 1,
          ms: 15000
        },
        Action::SetTimer { token: 2, ms: 1000 }
      ]
    );
    let a = c.on_upstream_data(1, OK, false);
    assert_eq!(timers(&a), [Action::CancelTimer(1), Action::CancelTimer(2)]);
  }

  fn per_try_idle(
    f: impl FnOnce(&mut RetryPolicyProto),
  ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    routes_with(|a| {
      a.retry_policy = Some(crate::with(|p: &mut RetryPolicyProto| {
        p.per_try_idle_timeout = duration(500);
        f(p);
      }))
    })
  }

  fn last_timer(actions: &[Action]) -> u64 {
    actions
      .iter()
      .rev()
      .find_map(|a| match a {
        Action::SetTimer { token, ms: 500 } => Some(*token),
        _ => None,
      })
      .unwrap_or_else(|| panic!("no per-try idle timer in {actions:?}"))
  }

  #[test]
  fn the_per_try_idle_timeout_restarts_with_each_upstream_read() {
    let (mut c, log) = connection_with_routes(Behavior::Pass, per_try_idle(|_| {}));
    assert_eq!(
      timers(&c.on_downstream_data(GET, false)),
      [Action::SetTimer {
        token: 1,
        ms: 15000
      }]
    );
    let a = c.on_upstream_ready(1);
    assert_eq!(timers(&a), [Action::SetTimer { token: 2, ms: 500 }]);
    let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
    assert!(a.contains(&Action::CancelTimer(2)), "{a:?}");
    assert_eq!(c.on_timer(2), [], "the read restarted it");
    let a = c.on_upstream_data(1, b"c", false);
    let idle = last_timer(&a);
    let t = text(&c.on_timer(idle));
    assert_eq!(
      t,
      vec!["UPCLOSE1", "CLOSE_DELAYED"],
      "a started response is reset"
    );
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(504)".to_string()));
  }

  #[test]
  fn the_per_try_idle_timeout_before_a_response_is_a_504_or_a_retry() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, per_try_idle(|_| {}));
    c.on_downstream_data(GET, false);
    c.on_upstream_ready(1);
    let t = text(&c.on_timer(2));
    assert_eq!(t[0], "UPCLOSE1");
    assert!(
      t[1].starts_with("DOWN:HTTP/1.1 504 Gateway Timeout\r\n")
        && t[1].ends_with("upstream request timeout"),
      "{t:?}"
    );
    assert_eq!(c.on_timer(1), [], "the route timeout stopped too");

    let mut rc = per_try_idle(|p| p.retry_on = "5xx".to_string());
    rc.virtual_hosts[0].include_is_timeout_retry_header = true;
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    send(&mut c, GET, 1);
    let a = c.on_timer(2);
    assert_eq!(text(&a), vec!["UPCLOSE1"]);
    assert_eq!(timers(&a), [Action::SetTimer { token: 3, ms: 0 }]);
    c.on_timer(3);
    let a = c.on_upstream_ready(2);
    assert!(
      text(&a)[0].contains("\r\nx-envoy-is-timeout-retry: true\r\n"),
      "{a:?}"
    );
    assert_eq!(timers(&a), [Action::SetTimer { token: 4, ms: 500 }]);
  }

  #[test]
  fn the_per_try_idle_timeout_stops_with_the_response_or_the_per_try_timeout() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, per_try_idle(|_| {}));
    send(&mut c, GET, 1);
    let a = c.on_upstream_data(1, OK, false);
    assert!(a.contains(&Action::CancelTimer(2)), "{a:?}");
    assert!(
      !timers(&a)
        .iter()
        .any(|t| matches!(t, Action::SetTimer { .. })),
      "{a:?}"
    );

    let mut rc = per_try_idle(|p| p.per_try_timeout = duration(1000));
    rc.virtual_hosts[0].hedge_policy = Some(crate::with(
      |p: &mut envoy_types::pb::envoy::config::route::v3::HedgePolicy| {
        p.hedge_on_per_try_timeout = true
      },
    ));
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    c.on_downstream_data(GET, false);
    let a = c.on_upstream_ready(1);
    assert_eq!(
      timers(&a),
      [
        Action::SetTimer { token: 2, ms: 1000 },
        Action::SetTimer { token: 3, ms: 500 }
      ]
    );
    let a = c.on_timer(2);
    assert_eq!(
      a,
      [
        Action::CancelTimer(3),
        Action::Outlier {
          id: 1,
          result: OutlierResult::Timeout,
          status: 504
        }
      ],
      "the hedged try has no idle timer"
    );
    let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n", false);
    assert!(
      !timers(&a)
        .iter()
        .any(|t| matches!(t, Action::SetTimer { .. })),
      "{a:?}"
    );
  }

  #[test]
  fn hedging_on_per_try_timeouts_keeps_the_try() {
    let mut rc = per_try(1000);
    rc.virtual_hosts[0].hedge_policy = Some(crate::with(
      |p: &mut envoy_types::pb::envoy::config::route::v3::HedgePolicy| {
        p.hedge_on_per_try_timeout = true
      },
    ));
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    c.on_downstream_data(GET, false);
    c.on_upstream_ready(1);
    assert_eq!(text(&c.on_timer(2)), Vec::<String>::new());
    assert_eq!(text(&c.on_upstream_data(1, OK, false)).len(), 2);
  }

  type RetryPolicyProto = envoy_types::pb::envoy::config::route::v3::RetryPolicy;

  fn retry_routes(
    retry_on: &str,
    f: impl FnOnce(&mut RetryPolicyProto),
  ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    let mut rc = routes_with(|a| {
      a.retry_policy = Some(crate::with(|p: &mut RetryPolicyProto| {
        p.retry_on = retry_on.to_string();
        f(p);
      }))
    });
    rc.virtual_hosts[0].include_request_attempt_count = true;
    rc.virtual_hosts[0].include_attempt_count_in_response = true;
    rc
  }

  const UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n";

  fn host_predicates(
    predicates: &[&str],
    max_attempts: i64,
  ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    use envoy_types::pb::envoy::config::route::v3::retry_policy::retry_host_predicate::ConfigType;
    use envoy_types::pb::envoy::config::route::v3::retry_policy::RetryHostPredicate;
    use envoy_types::pb::google::protobuf::Any;
    retry_routes("connect-failure,5xx", |p| {
      p.retry_host_predicate = predicates
        .iter()
        .map(|t| {
          crate::with(|h: &mut RetryHostPredicate| {
            h.config_type = Some(ConfigType::TypedConfig(crate::with(|a: &mut Any| {
              a.type_url = format!("type.googleapis.com/envoy.extensions.retry.host.{t}")
            })))
          })
        })
        .collect();
      p.host_selection_retry_max_attempts = max_attempts;
      p.num_retries = Some(crate::with(
        |n: &mut envoy_types::pb::google::protobuf::UInt32Value| n.value = 2,
      ));
    })
  }

  fn host_id(id: u64) -> UpstreamHost {
    UpstreamHost::new(format!("10.0.0.{id}:80"), String::new(), id)
  }

  #[test]
  fn retries_skip_the_hosts_tried_before() {
    let routes = host_predicates(&["previous_hosts.v3.PreviousHostsPredicate"], 3);
    let (mut c, _) = connection_with_routes(Behavior::Pass, routes);
    assert_eq!(
      text(&c.on_downstream_data(GET, false)),
      ["CONNECT1:backend"]
    );
    c.on_upstream_host(1, host_id(7));
    c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
    assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend skip[7] x3"]);
    c.on_upstream_host(2, host_id(8));
    c.on_upstream_ready(2);
    let a = c.on_upstream_data(2, UNAVAILABLE, false);
    assert_eq!(timers(&a), [Action::SetTimer { token: 3, ms: 0 }]);
    assert_eq!(text(&c.on_timer(3)), ["CONNECT3:backend skip[7, 8] x3"]);
  }

  fn retry_priority_routes() -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    use envoy_types::pb::envoy::config::route::v3::retry_policy::retry_priority::ConfigType;
    use envoy_types::pb::envoy::config::route::v3::retry_policy::RetryPriority;
    use envoy_types::pb::envoy::extensions::retry::priority::previous_priorities::v3 as previous;
    use envoy_types::pb::google::protobuf::{Any, UInt32Value};
    retry_routes("connect-failure,5xx", |p| {
      p.retry_priority = Some(crate::with(|r: &mut RetryPriority| {
        r.name = "envoy.retry_priorities.previous_priorities".to_string();
        r.config_type = Some(ConfigType::TypedConfig(crate::with(|a: &mut Any| {
          a.type_url = "type.googleapis.com/envoy.extensions.retry.priority.previous_priorities.\
                        v3.PreviousPrioritiesConfig"
            .to_string();
          a.value = prost::Message::encode_to_vec(&crate::with(
            |c: &mut previous::PreviousPrioritiesConfig| c.update_frequency = 2,
          ));
        })));
      }));
      p.num_retries = Some(crate::with(|n: &mut UInt32Value| n.value = 3));
    })
  }

  #[test]
  fn retries_pick_their_hosts_by_the_retry_priority() {
    use envoy_types::pb::envoy::config::route::v3::retry_policy::RetryPriority;
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_priority_routes());
    let mut envoy = crate::downstream::tests::FakeConnection::default();
    crate::downstream::scoped(&mut envoy, || {
      // The host of the first try is picked as ever, and the retry priority is told of it.
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        ["CONNECT1:backend"]
      );
      c.on_upstream_host(1, host_id(7));
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend priority1"]);
    });
    // Envoy made it of the policy's `retry_priority` and retries.
    let [(1, config, 3)] = &envoy.retry_priorities[..] else {
      panic!("{:?}", envoy.retry_priorities);
    };
    let config = <RetryPriority as prost::Message>::decode(&config[..]).unwrap();
    assert_eq!(config.name, "envoy.retry_priorities.previous_priorities");
    crate::downstream::scoped(&mut envoy, || {
      // A try on a connection that another try asked for tells of the host by that connection.
      c.on_upstream_host_of(2, host_id(8), 9);
      c.on_upstream_ready(2);
      let a = c.on_upstream_data(2, UNAVAILABLE, false);
      assert_eq!(timers(&a), [Action::SetTimer { token: 3, ms: 0 }]);
      assert_eq!(text(&c.on_timer(3)), ["CONNECT3:backend priority1"]);
      c.on_upstream_host(3, host_id(7));
      c.on_upstream_ready(3);
    });
    assert_eq!(envoy.retry_priority_hosts, [(1, 1), (1, 9), (1, 3)]);
    assert_eq!(envoy.retry_priorities.len(), 1);
    // The retry priority goes with the request.
    crate::downstream::scoped(&mut envoy, || c.on_upstream_data(3, OK, false));
    assert!(envoy.retry_priorities.is_empty());
    // The next request has its own.
    crate::downstream::scoped(&mut envoy, || {
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        ["CONNECT4:backend"]
      );
    });
    assert_eq!(envoy.retry_priorities.len(), 1);
    assert_eq!(envoy.retry_priorities[0].0, 2);

    // Without a retry priority from Envoy, the retries are as they are without the policy's.
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_priority_routes());
    let mut envoy = crate::downstream::tests::FakeConnection {
      no_retry_priority: true,
      ..Default::default()
    };
    crate::downstream::scoped(&mut envoy, || {
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host_id(7));
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
    });
    assert!(envoy.retry_priority_hosts.is_empty());
  }

  #[test]
  fn the_scheme_matches_the_host_that_the_request_goes_to_first() {
    let scheme = |c: &Connection| {
      let h = c.stream.as_ref().unwrap().chain.state();
      h.request_headers
        .as_ref()
        .and_then(|h| h.get(b":scheme"))
        .map(|s| String::from_utf8_lossy(s).into_owned())
    };
    let matching = || {
      let mut settings = test_settings();
      settings.headers.match_upstream_scheme = true;
      let routes = retry_routes("connect-failure", |_| {});
      connection_with_settings(Behavior::Pass, routes, settings).0
    };
    // The host takes TLS: the request that came over `http` goes on as `https`.
    let mut c = matching();
    c.on_downstream_data(GET, false);
    assert_eq!(scheme(&c).as_deref(), Some("http"));
    c.on_upstream_host(1, host_id(7).with_tls(true));
    assert_eq!(scheme(&c).as_deref(), Some("https"));
    // A retry leaves it, whatever its host takes.
    c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
    assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
    c.on_upstream_host(2, host_id(8));
    assert_eq!(scheme(&c).as_deref(), Some("https"));

    // The host takes none: `https` becomes `http`.
    let mut c = matching();
    c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-proto: https\r\n\r\n",
      false,
    );
    c.on_upstream_host(1, host_id(7));
    assert_eq!(scheme(&c).as_deref(), Some("http"));

    // Without the setting, the scheme is the request's.
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    c.on_downstream_data(GET, false);
    c.on_upstream_host(1, host_id(7).with_tls(true));
    assert_eq!(scheme(&c).as_deref(), Some("http"));
  }

  #[test]
  fn retries_pick_the_cluster_again_if_the_policy_says_so() {
    use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
    use envoy_types::pb::envoy::config::route::v3::weighted_cluster::ClusterWeight;
    use envoy_types::pb::envoy::config::route::v3::{HedgePolicy, WeightedCluster};
    use envoy_types::pb::google::protobuf::UInt32Value;
    let routes = |refresh: bool, hedge: bool| {
      let mut rc = retry_routes("connect-failure", |p| {
        p.refresh_cluster_on_retry = refresh;
        p.num_retries = Some(crate::with(|n: &mut UInt32Value| n.value = 3));
      });
      if let Some(envoy_types::pb::envoy::config::route::v3::route::Action::Route(a)) =
        &mut rc.virtual_hosts[0].routes[0].action
      {
        a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(crate::with(
          |w: &mut WeightedCluster| {
            w.clusters = ["one", "two"]
              .iter()
              .map(|n| {
                crate::with(|c: &mut ClusterWeight| {
                  c.name = n.to_string();
                  c.weight = Some(crate::with(|v: &mut UInt32Value| v.value = 1));
                })
              })
              .collect();
          },
        )));
      }
      if hedge {
        rc.virtual_hosts[0].hedge_policy = Some(crate::with(|p: &mut HedgePolicy| {
          p.hedge_on_per_try_timeout = true
        }));
      }
      rc
    };
    let connects = |rc| {
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      let mut connects = text(&c.on_downstream_data(GET, false));
      for (id, timer) in [(1, 2), (2, 3)] {
        c.on_upstream_failure(id, UpstreamFailure::RemoteConnectionFailure, "");
        connects.extend(text(&c.on_timer(timer)));
      }
      connects
    };
    assert_eq!(
      connects(routes(true, false)),
      ["CONNECT1:one", "CONNECT2:two", "CONNECT3:one"]
    );
    assert_eq!(
      connects(routes(false, false)),
      ["CONNECT1:one", "CONNECT2:one", "CONNECT3:one"]
    );
    assert_eq!(
      connects(routes(true, true)),
      ["CONNECT1:one", "CONNECT2:one", "CONNECT3:one"]
    );
  }

  #[test]
  fn a_retry_without_its_cluster_has_no_healthy_upstream() {
    let (mut c, _) =
      connection_with_routes(Behavior::Pass, retry_routes("connect-failure", |_| {}));
    c.on_downstream_data(GET, false);
    c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
    assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
    let t = text(&c.on_upstream_failure(2, UpstreamFailure::ClusterNotFound, ""));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 503 ") && t[0].ends_with("\r\n\r\nno healthy upstream"),
      "{t:?}"
    );
    assert!(t[0].contains("\r\nx-envoy-attempt-count: 2\r\n"), "{t:?}");
  }

  #[test]
  fn reset_headers_of_the_response_set_the_retry_backoff() {
    use envoy_types::pb::envoy::config::route::v3::retry_policy::{
      RateLimitedRetryBackOff,
      ResetHeader,
    };
    let routes = retry_routes("5xx", |p| {
      p.rate_limited_retry_back_off = Some(crate::with(|r: &mut RateLimitedRetryBackOff| {
        r.reset_headers = vec![crate::with(|h: &mut ResetHeader| {
          h.name = "retry-after".to_string()
        })];
      }));
    });
    let (mut c, _) = connection_with_routes(Behavior::Pass, routes);
    send(&mut c, GET, 1);
    let a = c.on_upstream_data(
      1,
      b"HTTP/1.1 503 Service Unavailable\r\nretry-after: 2\r\ncontent-length: 0\r\n\r\n",
      false,
    );
    assert_eq!(timers(&a), [Action::SetTimer { token: 2, ms: 2000 }]);
  }

  #[test]
  fn retries_skip_canary_hosts() {
    let routes = host_predicates(
      &[
        "omit_canary_hosts.v3.OmitCanaryHostsPredicate",
        "omit_host_metadata.v3.OmitHostMetadataConfig",
      ],
      0,
    );
    let (mut c, _) = connection_with_routes(Behavior::Pass, routes);
    c.on_downstream_data(GET, false);
    c.on_upstream_host(1, host_id(7));
    c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
    assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend skip[]+canary x1"]);
  }

  #[test]
  fn retries_without_predicates_pick_any_host() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, host_predicates(&[], 5));
    c.on_downstream_data(GET, false);
    c.on_upstream_host(1, host_id(7));
    c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
    assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend skip[] x5"]);
  }

  #[test]
  fn a_5xx_response_is_retried() {
    let (mut c, log) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    let up = send(&mut c, GET, 1);
    assert!(up[0].contains("\r\nx-envoy-attempt-count: 1\r\n"), "{up:?}");
    let a = c.on_upstream_data(1, UNAVAILABLE, false);
    assert_eq!(text(&a), vec!["RELEASE1"], "the response is not forwarded");
    assert_eq!(timers(&a), [Action::SetTimer { token: 2, ms: 0 }]);
    assert_eq!(text(&c.on_timer(2)), vec!["CONNECT2:backend"]);
    let up = text(&c.on_upstream_ready(2));
    assert!(up[0].starts_with("UP2:GET / HTTP/1.1\r\n"), "{up:?}");
    assert!(up[0].contains("\r\nx-envoy-attempt-count: 2\r\n"), "{up:?}");
    let t = text(&c.on_upstream_data(2, OK, false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert!(t[0].contains("\r\nx-envoy-attempt-count: 2\r\n"), "{t:?}");
    assert_eq!(t[1], "RELEASE2");
    assert_eq!(
      log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("resp_headers"))
        .count(),
      1,
      "the filters see only the response they get"
    );
  }

  #[test]
  fn retries_run_out() {
    let (mut c, _) = connection_with_routes(
      Behavior::Pass,
      retry_routes("5xx", |p| {
        p.num_retries = Some(crate::with(
          |n: &mut envoy_types::pb::google::protobuf::UInt32Value| n.value = 2,
        ))
      }),
    );
    send(&mut c, GET, 1);
    c.on_upstream_data(1, UNAVAILABLE, false);
    c.on_timer(2);
    c.on_upstream_ready(2);
    let a = c.on_upstream_data(2, UNAVAILABLE, false);
    assert_eq!(timers(&a), [Action::SetTimer { token: 3, ms: 0 }]);
    c.on_timer(3);
    let up = text(&c.on_upstream_ready(3));
    assert!(up[0].contains("\r\nx-envoy-attempt-count: 3\r\n"), "{up:?}");
    let t = text(&c.on_upstream_data(3, UNAVAILABLE, false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    assert!(t[0].contains("\r\nx-envoy-attempt-count: 3\r\n"), "{t:?}");
  }

  #[test]
  fn responses_the_policy_does_not_name_are_forwarded() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("gateway-error", |_| {}));
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n",
      false,
    ));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 500 "), "{t:?}");
    assert!(t[0].contains("\r\nx-envoy-attempt-count: 1\r\n"), "{t:?}");
  }

  #[test]
  fn a_retried_response_with_a_body_closes_its_connection() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(
      1,
      b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\nab",
      false,
    ));
    assert_eq!(t, vec!["UPCLOSE1"]);
    assert_eq!(c.on_upstream_data(1, b"cd", false), []);
  }

  fn hashing(
    policies: Vec<envoy_types::pb::envoy::config::route::v3::route_action::HashPolicy>,
  ) -> Connection {
    let (mut c, _) =
      connection_with_routes(Behavior::Pass, routes_with(|a| a.hash_policy = policies));
    c.set_downstream(DownstreamConnection {
      remote: Some("10.0.0.1:1234".parse().unwrap()),
      local: Some("10.0.0.2:80".parse().unwrap()),
      ..DownstreamConnection::default()
    });
    c
  }

  fn cookie_policy(
    ttl_s: Option<i64>,
  ) -> envoy_types::pb::envoy::config::route::v3::route_action::HashPolicy {
    use envoy_types::pb::envoy::config::route::v3::route_action::hash_policy::{
      Cookie,
      PolicySpecifier,
    };
    use envoy_types::pb::envoy::config::route::v3::route_action::HashPolicy;
    crate::with(|p: &mut HashPolicy| {
      p.policy_specifier = Some(PolicySpecifier::Cookie(crate::with(|c: &mut Cookie| {
        c.name = "session".to_string();
        c.ttl = duration(ttl_s.unwrap_or(0) * 1000).filter(|_| ttl_s.is_some());
        c.path = "/".to_string();
      })));
    })
  }

  #[test]
  fn the_hash_key_goes_with_the_connect() {
    use crate::router::hash::xxh64;
    let mut c = hashing(vec![cookie_policy(None)]);
    let t = text(&c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\ncookie: session=abc\r\n\r\n",
      false,
    ));
    assert_eq!(t, [format!("CONNECT1:backend#{}", xxh64(b"abc", 0))]);
    // Without a cookie or a TTL, there is no key.
    let mut c = hashing(vec![cookie_policy(None)]);
    assert_eq!(
      text(&c.on_downstream_data(GET, false)),
      ["CONNECT1:backend"]
    );
  }

  #[test]
  fn the_metadata_match_and_priority_go_with_the_connect() {
    use envoy_types::pb::envoy::config::core::v3::{Metadata, RoutingPriority};
    use envoy_types::pb::google::protobuf::Struct;
    let rc = routes_with(|a| {
      a.metadata_match = Some(crate::with(|m: &mut Metadata| {
        m.filter_metadata.insert(
          "envoy.lb".to_string(),
          crate::with(|s: &mut Struct| {
            s.fields.insert("version".to_string(), Default::default());
          }),
        );
      }));
      a.priority = RoutingPriority::High as i32;
    });
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    assert_eq!(
      text(&c.on_downstream_data(GET, false)),
      ["CONNECT1:backend meta[\"version\"] high"]
    );
  }

  #[test]
  fn filters_steer_the_first_try_and_the_request_metadata_all_tries() {
    let (mut c, log) = connection_with_routes(Behavior::Steer, retry_routes("5xx", |_| {}));
    let t = text(&c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: example.com\r\nx-override: 10.0.0.9:80\r\nx-strict: 1\r\n\r\n",
      false,
    ));
    assert_eq!(
      t,
      ["CONNECT1:backend request_meta[\"zone\"] override=10.0.0.9:80!"]
    );
    assert!(log.lock().unwrap().contains(&"override(true)".to_string()));
    c.on_upstream_ready(1);
    let a = c.on_upstream_data(
      1,
      b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
      false,
    );
    assert_eq!(timers(&a).len(), 1);
    // Retries leave the host to the load balancer, as the router's `overrideHostToSelect` does.
    let t = text(&c.on_timer(2));
    assert_eq!(t, ["CONNECT2:backend request_meta[\"zone\"]"]);
  }

  #[test]
  fn override_hosts_need_not_be_addresses() {
    let (mut c, log) = connection(Behavior::Steer);
    let t = text(&c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: example.com\r\nx-override: backend:80\r\n\r\n",
      false,
    ));
    assert_eq!(
      t,
      ["CONNECT1:backend request_meta[\"zone\"] override=backend:80"]
    );
    assert!(log.lock().unwrap().contains(&"override(true)".to_string()));
  }

  #[test]
  fn generated_cookies_are_set_on_upstream_responses() {
    use crate::router::hash::xxh64;
    let value = format!("{:016x}", xxh64(b"10.0.0.1:123410.0.0.2:80", 0));
    let mut rc = retry_routes("5xx", |_| {});
    if let Some(envoy_types::pb::envoy::config::route::v3::route::Action::Route(a)) =
      &mut rc.virtual_hosts[0].routes[0].action
    {
      a.hash_policy = vec![cookie_policy(Some(60))];
    }
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    c.set_downstream(DownstreamConnection {
      remote: Some("10.0.0.1:1234".parse().unwrap()),
      local: Some("10.0.0.2:80".parse().unwrap()),
      ..DownstreamConnection::default()
    });
    let t = text(&c.on_downstream_data(GET, false));
    assert_eq!(
      t,
      [format!("CONNECT1:backend#{}", xxh64(value.as_bytes(), 0))]
    );
    c.on_upstream_ready(1);
    let a = c.on_upstream_data(
      1,
      b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
      false,
    );
    assert_eq!(timers(&a).len(), 1);
    // Each try generates the cookie again, as the router does.
    c.on_timer(2);
    c.on_upstream_ready(2);
    let t = text(&c.on_upstream_data(
      2,
      b"HTTP/1.1 200 OK\r\nset-cookie: a=b\r\ncontent-length: 0\r\n\r\n",
      false,
    ));
    let cookie = format!("set-cookie: session=\"{value}\"; Max-Age=60; Path=/; HttpOnly\r\n");
    assert!(t[0].contains("set-cookie: a=b\r\n"), "{t:?}");
    assert!(
      t[0].contains(&format!(
        "x-envoy-upstream-service-time: 10\r\n{cookie}{cookie}"
      )),
      "{t:?}"
    );
  }

  #[test]
  fn generated_cookies_are_not_set_on_local_replies() {
    let mut c = hashing(vec![cookie_policy(Some(60))]);
    c.on_downstream_data(GET, false);
    let t = text(&c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, ""));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503"), "{t:?}");
    assert!(!t[0].contains("set-cookie"), "{t:?}");
  }

  fn auto_host_rewrite(append_xfh: bool) -> Connection {
    use envoy_types::pb::envoy::config::route::v3::route_action::HostRewriteSpecifier;
    let (c, _) = connection_with_routes(
      Behavior::Pass,
      routes_with(|a| {
        a.host_rewrite_specifier = Some(HostRewriteSpecifier::AutoHostRewrite(crate::with(
          |b: &mut envoy_types::pb::google::protobuf::BoolValue| b.value = true,
        )));
        a.append_x_forwarded_host = append_xfh;
      }),
    );
    c
  }

  #[test]
  fn auto_host_rewrite_changes_the_waiting_request() {
    let mut c = auto_host_rewrite(true);
    let t = text(&c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nhi",
      false,
    ));
    assert_eq!(t, ["CONNECT1:backend"]);
    c.on_upstream_host(
      1,
      UpstreamHost::new("10.0.0.1:80".to_string(), "backend.local".to_string(), 0),
    );
    let t = text(&c.on_upstream_ready(1));
    assert_eq!(t.len(), 1, "{t:?}");
    assert!(
      t[0].starts_with("UP1:POST / HTTP/1.1\r\nhost: backend.local\r\n"),
      "{t:?}"
    );
    assert!(t[0].contains("\r\nx-forwarded-host: h\r\n"), "{t:?}");
    assert!(t[0].contains("\r\nx-envoy-original-host: h\r\n"), "{t:?}");
    assert!(t[0].contains("\r\ncontent-length: 2\r\n"), "{t:?}");
    assert!(t[0].ends_with("\r\n\r\nhi"), "{t:?}");
  }

  #[test]
  fn auto_host_rewrite_needs_a_hostname() {
    let mut c = auto_host_rewrite(false);
    c.on_downstream_data(GET, false);
    c.on_upstream_host(
      1,
      UpstreamHost::new("10.0.0.1:80".to_string(), String::new(), 0),
    );
    let t = text(&c.on_upstream_ready(1));
    assert!(
      t[0].starts_with("UP1:GET / HTTP/1.1\r\nhost: h\r\n"),
      "{t:?}"
    );
    assert!(!t[0].contains("x-envoy-original-host"), "{t:?}");
  }

  #[test]
  fn connect_failures_are_retried() {
    let (mut c, _) =
      connection_with_routes(Behavior::Pass, retry_routes("connect-failure", |_| {}));
    c.on_downstream_data(GET, false);
    let a = c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
    assert_eq!(text(&a), Vec::<String>::new());
    assert_eq!(timers(&a), [Action::SetTimer { token: 2, ms: 0 }]);
    assert_eq!(text(&c.on_timer(2)), vec!["CONNECT2:backend"]);
    let t = text(&c.on_upstream_failure(2, UpstreamFailure::Timeout, ""));
    assert_eq!(
      t,
      vec![
        "DOWN:HTTP/1.1 503 Service Unavailable\r\nx-envoy-attempt-count: 2\r\ncontent-length: \
         114\r\ncontent-type: text/plain\r\ndate: DATE\r\nserver: envoy\r\n\r\nupstream connect \
         error or disconnect/reset before headers. retried and the latest reset reason: \
         connection timeout"
      ]
    );
  }

  #[test]
  fn some_failures_are_never_retried() {
    for failure in [
      UpstreamFailure::Overflow,
      UpstreamFailure::NoHealthyUpstream,
      UpstreamFailure::ClusterNotFound,
    ] {
      let (mut c, _) = connection_with_routes(
        Behavior::Pass,
        retry_routes("connect-failure,reset,5xx", |_| {}),
      );
      c.on_downstream_data(GET, false);
      let t = text(&c.on_upstream_failure(1, failure, ""));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 50"), "{failure:?}: {t:?}");
    }
  }

  #[test]
  fn resets_before_the_request_went_upstream() {
    let routes = retry_routes("reset-before-request", |_| {});
    let (mut c, _) = connection_with_routes(Behavior::Pass, routes.clone());
    c.on_downstream_data(GET, false);
    c.on_upstream_failure(1, UpstreamFailure::LocalConnectionFailure, "");
    c.on_timer(2);
    send_ready(&mut c, 2);
    let t = text(&c.on_upstream_close(2));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    assert!(
      t[0].ends_with("retried and the latest reset reason: connection termination"),
      "{t:?}"
    );
  }

  #[test]
  fn upstream_resets_are_retried() {
    for retry_on in ["reset", "5xx", "gateway-error"] {
      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes(retry_on, |_| {}));
      send(&mut c, GET, 1);
      let a = c.on_upstream_close(1);
      assert_eq!(text(&a), Vec::<String>::new(), "{retry_on}");
      assert_eq!(timers(&a), [Action::SetTimer { token: 2, ms: 0 }]);
      c.on_timer(2);
      send_ready(&mut c, 2);
      let t = text(&c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\nbad header\r\n\r\n", false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 502 "), "{t:?}");
      assert!(
        t[0].ends_with("retried and the latest reset reason: protocol error"),
        "{t:?}"
      );
    }
  }

  #[test]
  fn no_retry_once_the_response_started() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("reset", |_| {}));
    send(&mut c, GET, 1);
    let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false));
    assert_eq!(t.len(), 1);
    assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE_DELAYED"]);
  }

  /// What outlier detection gets of a request whose upstream connection becomes ready and answers
  /// with `response`.
  fn outliers_of_response(request: &[u8], response: &[u8]) -> Vec<String> {
    let (mut c, _) = connection(Behavior::Pass);
    let mut got = outliers(&c.on_downstream_data(request, false));
    got.extend(outliers(&c.on_upstream_ready(1)));
    got.extend(outliers(&c.on_upstream_data(1, response, false)));
    got
  }

  #[test]
  fn outliers_get_the_connection_and_the_response_status() {
    let response = |status: &str, headers: &str| {
      outliers_of_response(
        GET,
        format!("HTTP/1.1 {status}\r\n{headers}content-length: 0\r\n\r\n").as_bytes(),
      )
    };
    assert_eq!(
      response("200 OK", ""),
      ["1:ConnectSuccess:0", "1:RequestSuccess:200"]
    );
    assert_eq!(
      response("503 Service Unavailable", ""),
      ["1:ConnectSuccess:0", "1:RequestFailed:503"]
    );
    assert_eq!(
      response("404 Not Found", "x-envoy-degraded: 1\r\n"),
      ["1:ConnectSuccess:0", "1:RequestDegraded:404"]
    );
    assert_eq!(
      response("500 Internal Server Error", "x-envoy-degraded: 1\r\n"),
      ["1:ConnectSuccess:0", "1:RequestFailed:500"],
      "a failure is not degraded"
    );
    assert_eq!(
      response("200 OK", "x-envoy-immediate-health-check-fail: true\r\n"),
      ["1:ConnectSuccess:0", "1:RequestSuccess:200", "1:Unhealthy"]
    );
    let early_hints = outliers_of_response(
      GET,
      b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
    );
    assert_eq!(
      early_hints,
      ["1:ConnectSuccess:0", "1:RequestSuccess:200"],
      "an informational response is not a result"
    );
  }

  #[test]
  fn outliers_get_the_grpc_status_of_a_grpc_request() {
    let grpc = b"POST /s/m HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\n\
                 content-length: 0\r\n\r\n";
    let response = |request: &[u8], grpc_status: &str| {
      outliers_of_response(
        request,
        format!("HTTP/1.1 200 OK\r\n{grpc_status}content-length: 0\r\n\r\n").as_bytes(),
      )
      .pop()
      .unwrap()
    };
    assert_eq!(response(grpc, "grpc-status: 14\r\n"), "1:RequestFailed:503");
    assert_eq!(response(grpc, "grpc-status: 0\r\n"), "1:RequestSuccess:200");
    assert_eq!(response(grpc, "grpc-status: 4\r\n"), "1:RequestFailed:504");
    assert_eq!(response(grpc, "grpc-status: 1\r\n"), "1:RequestSuccess:499");
    assert_eq!(
      response(grpc, "grpc-status: 16\r\n"),
      "1:RequestSuccess:401"
    );
    assert_eq!(
      response(grpc, "grpc-status: 17\r\n"),
      "1:RequestFailed:500",
      "an unknown status"
    );
    assert_eq!(response(grpc, "grpc-status: x\r\n"), "1:RequestFailed:500");
    assert_eq!(response(grpc, "grpc-status:\r\n"), "1:RequestSuccess:200");
    assert_eq!(response(grpc, ""), "1:RequestSuccess:200");
    assert_eq!(
      response(GET, "grpc-status: 14\r\n"),
      "1:RequestSuccess:200",
      "not a gRPC request"
    );
  }

  #[test]
  fn outliers_get_connect_failures_but_not_overflows() {
    for (failure, expected) in [
      (
        UpstreamFailure::RemoteConnectionFailure,
        vec!["1:ConnectFailed:0"],
      ),
      (
        UpstreamFailure::LocalConnectionFailure,
        vec!["1:ConnectFailed:0"],
      ),
      (UpstreamFailure::Timeout, vec!["1:ConnectFailed:0"]),
      (UpstreamFailure::Overflow, vec![]),
      (UpstreamFailure::NoHealthyUpstream, vec![]),
      (UpstreamFailure::ClusterNotFound, vec![]),
    ] {
      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(GET, false);
      assert_eq!(
        outliers(&c.on_upstream_failure(1, failure, "")),
        expected,
        "{failure:?}"
      );
    }
  }

  #[test]
  fn outliers_get_resets_before_the_response_ends() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    assert_eq!(outliers(&c.on_upstream_close(1)), ["1:ConnectFailed:0"]);

    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
    assert_eq!(outliers(&a), ["1:RequestSuccess:200"]);
    assert_eq!(outliers(&c.on_upstream_close(1)), ["1:ConnectFailed:0"]);

    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: x\r\n\r\n", false);
    assert_eq!(outliers(&a), ["1:ConnectFailed:0"], "a protocol error");

    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(
      1,
      b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
      false,
    );
    assert_eq!(outliers(&c.on_upstream_close(1)), Vec::<String>::new());
  }

  #[test]
  fn outliers_get_timeouts_of_tries_that_await_their_response() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, per_try(100));
    send(&mut c, GET, 1);
    assert_eq!(outliers(&c.on_timer(2)), ["1:Timeout:504"]);

    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    assert_eq!(outliers(&c.on_timer(1)), ["1:Timeout:504"]);

    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    assert_eq!(
      outliers(&c.on_timer(1)),
      Vec::<String>::new(),
      "a try without a connection has no host"
    );

    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
    assert_eq!(
      outliers(&c.on_timer(1)),
      Vec::<String>::new(),
      "the try has its response"
    );

    let mut settings = test_settings();
    settings.headers.internal_addresses = Some(Default::default());
    let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    c.on_downstream_data(
      b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\n\
        x-envoy-upstream-rq-timeout-alt-response: 1\r\n\r\n",
      false,
    );
    c.on_upstream_ready(1);
    assert_eq!(outliers(&c.on_timer(1)), ["1:Timeout:204"]);
  }

  #[test]
  fn outliers_get_the_timeout_of_a_hedged_try_once() {
    let mut c = hedging(|p| {
      p.num_retries = Some(crate::with(
        |n: &mut envoy_types::pb::google::protobuf::UInt32Value| n.value = 2,
      ))
    });
    assert_eq!(outliers(&c.on_timer(1)), ["2:Timeout:504"]);
  }

  #[test]
  fn per_try_timeouts_after_the_response_started_are_ignored() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, per_try(100));
    send(&mut c, GET, 1);
    let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
    assert!(text(&a)[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{a:?}");
    assert_eq!(c.on_timer(2), []);
    let a = text(&c.on_upstream_data(1, b"cd", false));
    assert_eq!(a[0], "DOWN:cd", "{a:?}");
    assert!(!a.contains(&"CLOSE".to_string()), "{a:?}");
  }

  #[test]
  fn per_try_timeouts_are_retried() {
    let mut rc = retry_routes("5xx", |p| p.per_try_timeout = duration(100));
    rc.virtual_hosts[0].include_is_timeout_retry_header = true;
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    let up = send(&mut c, GET, 1);
    assert!(
      up[0].contains("\r\nx-envoy-expected-rq-timeout-ms: 100\r\n"),
      "{up:?}"
    );
    assert!(!up[0].contains("x-envoy-is-timeout-retry"), "{up:?}");
    let a = c.on_timer(2);
    assert_eq!(text(&a), vec!["UPCLOSE1"]);
    assert_eq!(timers(&a), [Action::SetTimer { token: 3, ms: 0 }]);
    c.on_timer(3);
    let a = c.on_upstream_ready(2);
    let up = text(&a);
    assert!(
      up[0].contains("\r\nx-envoy-is-timeout-retry: true\r\n"),
      "{up:?}"
    );
    assert!(up[0].contains("\r\nx-envoy-attempt-count: 2\r\n"), "{up:?}");
    assert_eq!(timers(&a), [Action::SetTimer { token: 4, ms: 100 }]);
    let t = text(&c.on_timer(4));
    assert!(
      t[1].starts_with("DOWN:HTTP/1.1 504 Gateway Timeout\r\n"),
      "{t:?}"
    );
  }

  #[test]
  fn the_route_timeout_ends_a_waiting_retry() {
    let (mut c, log) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    send(&mut c, GET, 1);
    c.on_upstream_data(1, UNAVAILABLE, false);
    let a = c.on_timer(1);
    assert!(text(&a)[0].starts_with("DOWN:HTTP/1.1 504 "), "{a:?}");
    assert!(a.contains(&Action::CancelTimer(2)), "{a:?}");
    assert_eq!(c.on_timer(2), []);
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(504)".to_string()));
  }

  fn hedged(
    f: impl FnOnce(&mut RetryPolicyProto),
  ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    let mut rc = retry_routes("5xx", |p| {
      p.per_try_timeout = duration(100);
      f(p);
    });
    rc.virtual_hosts[0].hedge_policy = Some(crate::with(
      |p: &mut envoy_types::pb::envoy::config::route::v3::HedgePolicy| {
        p.hedge_on_per_try_timeout = true
      },
    ));
    rc
  }

  /// A request whose first try timed out, and whose hedged retry went out on connection 2.
  fn hedging(f: impl FnOnce(&mut RetryPolicyProto)) -> Connection {
    let (mut c, _) = connection_with_routes(Behavior::Pass, hedged(f));
    send(&mut c, GET, 1);
    let a = c.on_timer(2);
    assert_eq!(text(&a), Vec::<String>::new(), "the try is kept");
    assert_eq!(timers(&a), [Action::SetTimer { token: 3, ms: 0 }]);
    assert_eq!(text(&c.on_timer(3)), ["CONNECT2:backend"]);
    let up = text(&c.on_upstream_ready(2));
    assert!(up[0].contains("\r\nx-envoy-attempt-count: 2\r\n"), "{up:?}");
    c
  }

  fn forwarded(actions: &[Action]) -> bool {
    text(actions)
      .iter()
      .any(|t| t.starts_with("DOWN:HTTP/1.1 200 OK\r\n"))
  }

  #[test]
  fn a_hedged_retry_that_answers_first_resets_the_kept_try() {
    let mut c = hedging(|_| {});
    let a = c.on_upstream_data(2, OK, false);
    assert!(forwarded(&a), "{a:?}");
    assert!(text(&a).contains(&"UPCLOSE1".to_string()), "{a:?}");
    assert!(text(&a).contains(&"RELEASE2".to_string()), "{a:?}");
    assert_eq!(c.on_upstream_data(1, OK, false), []);
  }

  #[test]
  fn a_kept_try_that_answers_first_resets_the_retry() {
    let mut c = hedging(|_| {});
    let a = c.on_upstream_data(1, OK, false);
    assert!(forwarded(&a), "{a:?}");
    let t = text(&a);
    assert!(t.contains(&"UPCLOSE2".to_string()), "{a:?}");
    assert!(t.contains(&"RELEASE1".to_string()), "{a:?}");
    assert!(
      a.contains(&Action::CancelTimer(4)),
      "the retry's per-try timer: {a:?}"
    );
    assert_eq!(c.on_upstream_data(2, OK, false), []);
    assert_eq!(c.on_timer(4), []);
  }

  #[test]
  fn a_kept_try_that_answers_during_the_backoff_cancels_the_retry() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, hedged(|_| {}));
    send(&mut c, GET, 1);
    c.on_timer(2);
    let a = c.on_upstream_data(1, OK, false);
    assert!(forwarded(&a), "{a:?}");
    assert!(a.contains(&Action::CancelTimer(3)), "{a:?}");
    assert_eq!(c.on_timer(3), []);
  }

  #[test]
  fn a_kept_try_that_fails_while_the_retry_runs_is_dropped() {
    let mut c = hedging(|_| {});
    assert_eq!(
      text(&c.on_upstream_data(1, UNAVAILABLE, false)),
      ["UPCLOSE1"]
    );
    let a = c.on_upstream_data(2, OK, false);
    assert!(forwarded(&a), "{a:?}");
    let mut c = hedging(|_| {});
    assert_eq!(text(&c.on_upstream_close(1)), Vec::<String>::new());
    assert!(forwarded(&c.on_upstream_data(2, OK, false)));
  }

  #[test]
  fn a_retry_without_retries_left_that_fails_waits_for_the_kept_try() {
    let mut c = hedging(|_| {});
    assert_eq!(
      text(&c.on_upstream_data(2, UNAVAILABLE, false)),
      ["UPCLOSE2"]
    );
    let a = c.on_upstream_data(1, OK, false);
    assert!(forwarded(&a), "{a:?}");
    assert!(
      text(&a)[0].contains("\r\nx-envoy-attempt-count: 2\r\n"),
      "{a:?}"
    );
    let mut c = hedging(|_| {});
    assert_eq!(text(&c.on_upstream_close(2)), Vec::<String>::new());
    assert!(forwarded(&c.on_upstream_data(1, OK, false)));
  }

  #[test]
  fn the_last_try_to_fail_is_answered() {
    let mut c = hedging(|_| {});
    c.on_upstream_data(1, UNAVAILABLE, false);
    let t = text(&c.on_upstream_data(2, UNAVAILABLE, false));
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"),
      "{t:?}"
    );
    let mut c = hedging(|_| {});
    c.on_upstream_data(2, UNAVAILABLE, false);
    let t = text(&c.on_upstream_close(1));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    assert!(
      t[0].ends_with("reset reason: connection termination"),
      "{t:?}"
    );
  }

  #[test]
  fn a_retry_that_times_out_without_retries_left_is_kept_too() {
    let mut c = hedging(|_| {});
    assert_eq!(outliers(&c.on_timer(4)), ["2:Timeout:504"]);
    let mut c = hedging(|p| {
      p.num_retries = Some(crate::with(
        |n: &mut envoy_types::pb::google::protobuf::UInt32Value| n.value = 2,
      ))
    });
    assert_eq!(
      timers(&c.on_timer(4)),
      [Action::SetTimer { token: 5, ms: 0 }]
    );
    assert_eq!(text(&c.on_timer(5)), ["CONNECT3:backend"]);
    c.on_upstream_ready(3);
    let a = c.on_upstream_data(2, OK, false);
    assert!(forwarded(&a), "{a:?}");
    let t = text(&a);
    assert!(t.contains(&"UPCLOSE1".to_string()) && t.contains(&"UPCLOSE3".to_string()));
  }

  #[test]
  fn the_route_timeout_or_a_close_resets_every_try() {
    let mut c = hedging(|_| {});
    let a = c.on_timer(1);
    let t = text(&a);
    assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
    assert!(t.contains(&"UPCLOSE2".to_string()), "{t:?}");
    assert!(
      t.iter().any(|t| t.starts_with("DOWN:HTTP/1.1 504 ")),
      "{t:?}"
    );
    assert_eq!(c.on_upstream_data(1, OK, false), []);
    let mut c = hedging(|_| {});
    let t = text(&c.on_close());
    assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
    assert!(t.contains(&"UPCLOSE2".to_string()), "{t:?}");
  }

  #[test]
  fn without_retries_a_timed_out_try_is_only_kept() {
    let mut rc = hedged(|_| {});
    if let Some(envoy_types::pb::envoy::config::route::v3::route::Action::Route(a)) =
      &mut rc.virtual_hosts[0].routes[0].action
    {
      a.retry_policy.as_mut().unwrap().retry_on = String::new();
    }
    let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
    send(&mut c, GET, 1);
    assert_eq!(outliers(&c.on_timer(2)), ["1:Timeout:504"]);
    assert!(forwarded(&c.on_upstream_data(1, OK, false)));
  }

  #[test]
  fn closing_cancels_a_waiting_retry() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    send(&mut c, GET, 1);
    c.on_upstream_data(1, UNAVAILABLE, false);
    let a = c.on_close();
    assert!(a.contains(&Action::CancelTimer(2)), "{a:?}");
    assert_eq!(c.on_timer(2), []);
  }

  #[test]
  fn retry_headers_ask_for_retries() {
    let mut settings = test_settings();
    settings.headers.internal_addresses = Some(Default::default());
    let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    let up = send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-retry-on: \
        5xx\r\nx-envoy-max-retries: 1\r\n\r\n",
      1,
    );
    assert!(!up[0].contains("x-envoy-retry-on"), "{up:?}");
    assert!(!up[0].contains("x-envoy-max-retries"), "{up:?}");
    assert_eq!(
      text(&c.on_upstream_data(1, UNAVAILABLE, false)),
      vec!["RELEASE1"]
    );
    c.on_timer(2);
    let up = text(&c.on_upstream_ready(2));
    assert!(!up[0].contains("x-envoy-attempt-count"), "{up:?}");
  }

  const POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\n";

  #[test]
  fn the_request_body_is_kept_for_retries() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    assert_eq!(
      text(&c.on_downstream_data(POST, false)),
      vec!["CONNECT1:backend"]
    );
    c.on_downstream_data(b"ab", false);
    c.on_upstream_ready(1);
    // The upstream answers before the request body is complete.
    assert_eq!(
      text(&c.on_upstream_data(1, UNAVAILABLE, false)),
      vec!["UPCLOSE1"]
    );
    assert_eq!(c.on_downstream_data(b"c", false), []);
    assert_eq!(text(&c.on_timer(1)), vec!["CONNECT2:backend"]);
    let up = text(&c.on_upstream_ready(2));
    assert!(up[0].contains("\r\ncontent-length: 4\r\n"), "{up:?}");
    assert!(up[0].ends_with("\r\n\r\nabc"), "{up:?}");
    let a = c.on_downstream_data(b"d", false);
    assert_eq!(text(&a), vec!["UP2:d"]);
    assert_eq!(
      timers(&a),
      [Action::SetTimer {
        token: 2,
        ms: 15000
      }]
    );
    let t = text(&c.on_upstream_data(2, OK, false));
    assert_eq!(t[1], "RELEASE2", "{t:?}");
  }

  #[test]
  fn a_chunked_request_is_sent_again_whole() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    let request =
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n";
    send(&mut c, request, 1);
    c.on_upstream_data(1, UNAVAILABLE, false);
    c.on_timer(2);
    let up = text(&c.on_upstream_ready(2));
    assert!(
      up[0].ends_with("transfer-encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n"),
      "{up:?}"
    );
    let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
    let request = b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n";
    send(&mut c, request, 1);
    c.on_upstream_data(1, UNAVAILABLE, false);
    c.on_timer(2);
    let up = text(&c.on_upstream_ready(2));
    assert!(
      up[0].ends_with("transfer-encoding: chunked\r\n\r\n0\r\n\r\n"),
      "{up:?}"
    );
  }

  fn buffer_limited(limit: u32) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    let mut rc = retry_routes("5xx", |_| {});
    rc.virtual_hosts[0].routes[0].request_body_buffer_limit = Some(crate::with(
      |v: &mut envoy_types::pb::google::protobuf::UInt64Value| v.value = limit.into(),
    ));
    rc
  }

  #[test]
  fn a_body_over_the_buffer_limit_ends_retries() {
    let (mut c, _) = connection_with_routes(Behavior::Pass, buffer_limited(3));
    c.on_downstream_data(POST, false);
    c.on_downstream_data(b"abcd", false);
    c.on_upstream_ready(1);
    let t = text(&c.on_upstream_data(1, UNAVAILABLE, false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    let (mut c, _) = connection_with_routes(Behavior::Pass, buffer_limited(4));
    c.on_downstream_data(POST, false);
    c.on_downstream_data(b"abcd", false);
    c.on_upstream_ready(1);
    assert_eq!(
      text(&c.on_upstream_data(1, UNAVAILABLE, false)),
      vec!["RELEASE1"]
    );
  }

  #[test]
  fn the_waker_is_wanted_once_a_filter_has_a_scheduler_and_wakes_for_what_came_before() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    assert!(!c.wants_waker(), "no filter has a scheduler");
    let (mut c, log) = connection(Behavior::Async);
    assert!(!c.wants_waker());
    c.on_downstream_data(GET, false);
    assert!(c.wants_waker());
    let scheduler = take_scheduler();
    std::thread::spawn(move || scheduler.commit(1))
      .join()
      .unwrap();
    let wakes = Arc::new(Wakes::default());
    c.set_waker(wakes.clone());
    assert!(!c.wants_waker());
    assert_eq!(*wakes.0.lock().unwrap(), [crate::scheduler::FILTER_EVENTS]);
    let a = c.on_filter_events();
    assert!(
      a.iter()
        .any(|a| matches!(a, Action::UpstreamConnect { .. })),
      "{a:?}"
    );
    assert!(log.lock().unwrap().contains(&"scheduled(1)".to_string()));
  }

  #[test]
  fn a_filter_continues_a_request_from_another_thread() {
    let (mut c, log) = connection(Behavior::Async);
    let wakes = Arc::new(Wakes::default());
    c.set_waker(wakes.clone());
    let a = c.on_downstream_data(GET, false);
    assert!(
      !a.iter()
        .any(|a| matches!(a, Action::UpstreamConnect { .. })),
      "{a:?}"
    );
    let scheduler = take_scheduler();
    std::thread::spawn(move || scheduler.commit(1))
      .join()
      .unwrap();
    assert_eq!(*wakes.0.lock().unwrap(), [crate::scheduler::FILTER_EVENTS]);
    let a = c.on_filter_events();
    assert!(
      a.iter()
        .any(|a| matches!(a, Action::UpstreamConnect { .. })),
      "{a:?}"
    );
    assert!(log.lock().unwrap().contains(&"scheduled(1)".to_string()));
    assert_eq!(c.on_filter_events(), vec![]);
  }

  #[test]
  fn a_filter_replies_from_another_thread_and_later_events_are_dropped() {
    let (mut c, log) = connection(Behavior::Async);
    c.on_downstream_data(GET, false);
    let first = take_scheduler();
    first.commit(2);
    let t = text(&c.on_filter_events());
    assert!(
      t[0].starts_with("DOWN:HTTP/1.1 429 Too Many Requests\r\n"),
      "{t:?}"
    );
    c.on_downstream_data(GET, false);
    let second = take_scheduler();
    first.commit(1);
    assert_eq!(c.on_filter_events(), vec![]);
    second.commit(1);
    let a = c.on_filter_events();
    assert!(
      a.iter()
        .any(|a| matches!(a, Action::UpstreamConnect { .. })),
      "{a:?}"
    );
    let scheduled: Vec<_> = log
      .lock()
      .unwrap()
      .iter()
      .filter(|l| l.starts_with("scheduled"))
      .cloned()
      .collect();
    assert_eq!(scheduled, ["scheduled(2)", "scheduled(1)"]);
  }

  #[test]
  fn the_connection_buffer_limit_bounds_the_retry_buffer() {
    let run = |connection_limit: u32, routes| {
      let (mut c, _) = connection_with_routes(Behavior::Pass, routes);
      c.set_buffer_limit(connection_limit);
      c.on_downstream_data(POST, false);
      c.on_downstream_data(b"abcd", false);
      c.on_upstream_ready(1);
      text(&c.on_upstream_data(1, UNAVAILABLE, false))
    };
    let t = run(3, retry_routes("5xx", |_| {}));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    assert_eq!(run(4, retry_routes("5xx", |_| {})), vec!["RELEASE1"]);
    assert_eq!(run(0, retry_routes("5xx", |_| {})), vec!["RELEASE1"]);
    assert_eq!(run(3, buffer_limited(4)), vec!["RELEASE1"]);
    let t = run(4, buffer_limited(3));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
  }

  #[test]
  fn a_buffered_request_body_over_the_buffer_limit_is_a_413() {
    let (mut c, log) =
      connection_with_settings(Behavior::Buffer, route_to("backend"), stats_settings());
    c.set_buffer_limit(3);
    c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      false,
    );
    assert_eq!(
      text(&c.on_downstream_data(b"abc", false)),
      Vec::<String>::new()
    );
    let mut a = Vec::new();
    let stats = stats_of(&mut c, |c| a = c.on_downstream_data(b"d", false));
    assert_eq!(stats.get("downstream_rq_too_large"), Some(&1), "{stats:?}");
    assert_eq!(stats.get("rs_too_large"), None, "{stats:?}");
    assert_eq!(
      text(&a),
      vec![
        "DOWN:HTTP/1.1 413 Payload Too Large\r\ncontent-length: 17\r\ncontent-type: \
         text/plain\r\ndate: DATE\r\nserver: envoy\r\nconnection: close\r\n\r\nPayload Too Large",
        "CLOSE_DELAYED"
      ]
    );
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(413)".to_string()));
  }

  #[test]
  fn a_body_over_the_buffer_limit_in_the_packet_of_its_end_closes_the_connection() {
    let (mut c, log) = connection(Behavior::Buffer);
    c.set_buffer_limit(3);
    let a = c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nabcde",
      false,
    );
    assert_eq!(
      text(&a),
      vec![
        "DOWN:HTTP/1.1 413 Payload Too Large\r\ncontent-length: 17\r\ncontent-type: \
         text/plain\r\ndate: DATE\r\nserver: envoy\r\nconnection: close\r\n\r\nPayload Too Large",
        "CLOSE_DELAYED"
      ]
    );
    let log = log.lock().unwrap();
    assert_eq!(
      log.iter().filter(|l| l.starts_with("req_headers")).count(),
      1,
      "{log:?}"
    );
  }

  #[test]
  fn a_buffered_request_body_at_the_buffer_limit_goes_upstream() {
    let (mut c, _) = connection(Behavior::Buffer);
    c.set_buffer_limit(4);
    c.on_downstream_data(POST, false);
    let a = c.on_downstream_data(b"abcd", false);
    assert!(
      a.iter()
        .any(|a| matches!(a, Action::UpstreamConnect { .. })),
      "{a:?}"
    );
  }

  #[test]
  fn a_buffered_response_body_over_the_buffer_limit_is_a_500() {
    let (mut c, log) =
      connection_with_settings(Behavior::Buffer, route_to("backend"), stats_settings());
    c.set_buffer_limit(3);
    c.on_downstream_data(GET, false);
    c.on_upstream_ready(1);
    let mut a = Vec::new();
    let stats = stats_of(&mut c, |c| {
      a = c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nabcd",
        false,
      )
    });
    assert_eq!(stats.get("rs_too_large"), Some(&1), "{stats:?}");
    assert_eq!(stats.get("downstream_rq_too_large"), None, "{stats:?}");
    let t = text(&a);
    assert!(
      t[0].starts_with(
        "DOWN:HTTP/1.1 500 Internal Server Error\r\ncontent-length: 21\r\ncontent-type: \
         text/plain\r\n"
      ),
      "{t:?}"
    );
    assert!(t[0].ends_with("\r\n\r\nInternal Server Error"), "{t:?}");
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(500)".to_string()));
  }

  #[test]
  fn a_body_over_the_buffer_limit_while_a_retry_waits_is_a_507() {
    let (mut c, log) = connection_with_routes(Behavior::Pass, buffer_limited(3));
    c.on_downstream_data(POST, false);
    c.on_downstream_data(b"ab", false);
    c.on_upstream_ready(1);
    c.on_upstream_data(1, UNAVAILABLE, false);
    let a = c.on_downstream_data(b"cd", false);
    assert!(a.contains(&Action::CancelTimer(1)), "{a:?}");
    assert!(
      !a.iter()
        .any(|a| matches!(a, Action::UpstreamConnect { .. })),
      "{a:?}"
    );
    assert_eq!(
      text(&a),
      vec![
        "DOWN:HTTP/1.1 507 Insufficient Storage\r\nx-envoy-attempt-count: 1\r\ncontent-length: \
         53\r\ncontent-type: text/plain\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
         close\r\n\r\nexceeded request buffer limit while retrying upstream",
        "CLOSE_DELAYED"
      ],
      "the end of the body had not reached the connection manager"
    );
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(507)".to_string()));
    assert_eq!(c.on_timer(1), []);
  }

  #[test]
  fn details_of_router_replies() {
    assert_eq!(
      failure_reply(UpstreamFailure::ClusterNotFound, "", 503, false).details,
      "cluster_not_found"
    );
    assert_eq!(
      failure_reply(UpstreamFailure::NoHealthyUpstream, "", 503, false).details,
      "no_healthy_upstream"
    );
    assert_eq!(
      failure_reply(UpstreamFailure::Timeout, "", 503, false).details,
      "upstream_reset_before_response_started{connection_timeout}"
    );
    assert_eq!(
      failure_reply(
        UpstreamFailure::RemoteConnectionFailure,
        "a b\tc",
        503,
        false
      )
      .details,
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
  fn overflow_replies_say_envoy_is_overloaded() {
    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    let t = text(&c.on_upstream_failure(1, UpstreamFailure::Overflow, ""));
    assert!(t[0].contains("\r\nx-envoy-overloaded: true\r\n"), "{t:?}");

    let (mut c, _) = connection(Behavior::Pass);
    c.on_downstream_data(GET, false);
    let t = text(&c.on_upstream_failure(1, UpstreamFailure::Timeout, ""));
    assert!(!t[0].contains("x-envoy-overloaded"), "{t:?}");

    let mut settings = test_settings();
    settings.router.suppress_envoy_headers = true;
    let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    c.on_downstream_data(GET, false);
    let t = text(&c.on_upstream_failure(1, UpstreamFailure::Overflow, ""));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    assert!(!t[0].contains("x-envoy-overloaded"), "{t:?}");
  }

  #[test]
  fn upstream_close_mid_response_closes() {
    let (mut c, log) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE_DELAYED"]);
    assert_eq!(
      log.lock().unwrap()[2 ..],
      ["resp_body(false)", "local_reply(502)", "complete"]
    );
  }

  #[test]
  fn a_reset_closes_at_once_when_the_connection_was_to_close_after_the_whole_request() {
    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      1,
    );
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE"]);
  }

  #[test]
  fn a_reset_before_the_whole_request_closes_with_a_delay() {
    let (mut c, _) = connection(Behavior::Pass);
    send(
      &mut c,
      b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\nab",
      1,
    );
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE_DELAYED"]);
  }

  #[test]
  fn a_reset_of_an_http10_response_without_a_length_closes_at_once() {
    let mut c = http10_connection();
    send(
      &mut c,
      b"POST / HTTP/1.0\r\nhost: h\r\ncontent-length: 5\r\n\r\nab",
      1,
    );
    c.on_upstream_data(
      1,
      b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n",
      false,
    );
    assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE"]);
  }

  #[test]
  fn upstream_half_close_mid_response_closes_both() {
    let (mut c, _) = connection(Behavior::Pass);
    send(&mut c, GET, 1);
    c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
    assert_eq!(
      text(&c.on_upstream_data(1, b"", true)),
      vec!["CLOSE_DELAYED", "UPCLOSE1"]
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
    c.mutate_request_headers(&mut h, &[]).unwrap();
    assert!(!h.contains(b"connection"));
    assert!(!h.contains(b"keep-alive"));
    assert_eq!(h.get(b"te"), Some(&b"trailers"[..]));
    assert_eq!(h.get(b":scheme"), Some(&b"https"[..]));
    assert_eq!(h.get(b"x-request-id"), Some(&b"given"[..]));

    let mut h = HeaderMap::new();
    h.add(b"te", b"gzip");
    h.add(b"connection", b"Upgrade");
    h.add(b"upgrade", b"websocket");
    c.mutate_request_headers(&mut h, &[]).unwrap();
    assert!(h.contains(b"connection"));
    assert_eq!(h.get(b"te"), Some(&b"gzip"[..]));
    assert_eq!(h.get(b":scheme"), Some(&b"http"[..]));
  }

  #[test]
  fn formats_http_dates() {
    assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    assert_eq!(http_date(1_796_947_011), "Thu, 10 Dec 2026 23:56:51 GMT");
    assert_eq!(http_date(253_402_300_799), "Fri, 31 Dec 9999 23:59:59 GMT");
    assert_eq!(http_date(86_399), "Thu, 01 Jan 1970 23:59:59 GMT");
  }

  #[test]
  fn the_date_of_a_second_is_formatted_once_and_follows_the_clock() {
    let date = |secs| String::from_utf8(cached_http_date(secs).to_vec()).unwrap();
    assert_eq!(date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(date(1), "Thu, 01 Jan 1970 00:00:01 GMT");
    // A clock that goes back is followed too.
    assert_eq!(date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert!(!cached_http_date(u64::MAX / 2).spilled());
    let now = SystemEnvironment.now_millis() / 1000;
    let system = SystemEnvironment.http_date();
    assert!(system == cached_http_date(now) || system == cached_http_date(now + 1));
  }

  #[test]
  fn system_environment() {
    let env = SystemEnvironment;
    assert!(env.now_millis() > 0);
    assert!(env.http_date().ends_with(b" GMT"));
    assert_eq!(env.http_date().len(), HTTP_DATE_LEN);
    assert_eq!(env.request_id().len(), 36);
  }


  fn timed(
    t: TimeoutSettings,
    routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
  ) -> (Connection, Arc<AtomicU64>) {
    let settings = Settings {
      timeouts: t,
      ..test_settings()
    };
    let (c, _, clock) = connection_with_clock(Behavior::Pass, routes, settings);
    (c, clock)
  }

  /// Moves the monotonic clock to `ms` and fires the timer `token`.
  fn fire(c: &mut Connection, clock: &AtomicU64, ms: u64, token: u64) -> Vec<Action> {
    clock.store(ms, Ordering::Relaxed);
    c.on_timer(token)
  }

  fn set(token: u64, ms: u64) -> Action {
    Action::SetTimer { token, ms }
  }

  fn reply(status: &str, body: &str, close: bool) -> String {
    format!(
      "DOWN:HTTP/1.1 {status}\r\ncontent-length: {}\r\ncontent-type: text/plain\r\ndate: \
       DATE\r\nserver: envoy\r\n{}\r\n{body}",
      body.len(),
      if close { "connection: close\r\n" } else { "" }
    )
  }

  const PARTIAL_POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nab";
  const OK_RESPONSE: &str = "DOWN:HTTP/1.1 200 OK\r\ncontent-length: \
                             0\r\nx-envoy-upstream-service-time: 5\r\ndate: DATE\r\nserver: \
                             envoy\r\n\r\n";

  #[test]
  fn timeout_settings_default_as_the_hcm_does() {
    let t = TimeoutSettings::default();
    assert_eq!(t.idle_ms, 3_600_000);
    assert_eq!(t.stream_idle_ms, 300_000);
    assert_eq!(t.drain_ms, 5000);
    assert_eq!(
      (t.request_ms, t.request_headers_ms, t.max_stream_duration_ms),
      (0, 0, 0)
    );
    assert_eq!(t.max_connection_duration_ms, 0);
    let (mut c, _) = timed(t, route_to("backend"));
    assert_eq!(timers(&c.start()), [set(1, 3_600_000)]);
    let a = c.on_downstream_data(GET, false);
    assert_eq!(timers(&a), [set(2, 300_000), set(3, 15000)]);
  }

  #[test]
  fn a_connection_without_a_byte_closes_when_idle() {
    let t = TimeoutSettings {
      idle_ms: 1000,
      max_connection_duration_ms: 5000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    assert_eq!(timers(&c.start()), [set(1, 1000), set(2, 5000)]);
    let a = fire(&mut c, &clock, 1000, 1);
    assert_eq!(text(&a), ["CLOSE"]);
    assert_eq!(timers(&a), [Action::CancelTimer(2)]);

    let (mut c, clock) = timed(t, route_to("backend"));
    c.start();
    assert_eq!(text(&fire(&mut c, &clock, 5000, 2)), ["CLOSE"]);
  }

  #[test]
  fn an_idle_connection_drains_then_closes() {
    let t = TimeoutSettings {
      idle_ms: 1000,
      drain_ms: 500,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.start();
    send(&mut c, GET, 1);
    clock.store(300, Ordering::Relaxed);
    let a = c.on_upstream_data(1, OK, false);
    assert_eq!(text(&a), [OK_RESPONSE, "RELEASE1"]);
    assert_eq!(
      timers(&a),
      [Action::CancelTimer(2)],
      "the armed idle timer fires before the new deadline"
    );
    let a = fire(&mut c, &clock, 1000, 1);
    assert_eq!((text(&a), timers(&a)), (vec![], vec![set(3, 300)]));
    let a = fire(&mut c, &clock, 1300, 3);
    assert_eq!((text(&a), timers(&a)), (vec![], vec![set(4, 500)]));
    assert_eq!(text(&fire(&mut c, &clock, 1800, 4)), ["CLOSE"]);
  }

  #[test]
  fn a_drain_is_extended_by_its_random_jitter() {
    let t = TimeoutSettings {
      max_connection_duration_ms: 1000,
      drain_ms: 500,
      drain_jitter_ms: 13,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    RANDOM.set(20);
    let started = c.start();
    send(&mut c, GET, 1);
    let a = fire(&mut c, &clock, 1000, 1);
    RANDOM.set(0);
    assert_eq!(timers(&started), [set(1, 1000)], "no jitter is configured");
    assert_eq!(timers(&a), [set(3, 507)], "20 % 13 more milliseconds");

    let t = TimeoutSettings {
      max_connection_duration_jitter_ms: 7,
      ..t
    };
    let (mut c, _) = timed(t, route_to("backend"));
    RANDOM.set(20);
    let started = c.start();
    RANDOM.set(0);
    assert_eq!(timers(&started), [set(1, 1006)]);
  }

  #[test]
  fn a_draining_connection_says_it_closes() {
    let t = TimeoutSettings {
      idle_ms: 1000,
      drain_ms: 500,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.start();
    c.on_downstream_data(GET, false);
    c.on_upstream_ready(1);
    c.on_upstream_data(1, OK, false);
    assert_eq!(timers(&fire(&mut c, &clock, 1000, 1)), [set(3, 500)]);
    send(&mut c, GET, 2);
    let a = c.on_upstream_data(2, OK, false);
    assert_eq!(
      text(&a),
      [
        "DOWN:HTTP/1.1 200 OK\r\ncontent-length: 0\r\nx-envoy-upstream-service-time: 5\r\ndate: \
         DATE\r\nserver: envoy\r\nconnection: close\r\n\r\n",
        "RELEASE2"
      ],
      "the connection stays open until the drain timeout"
    );
    assert_eq!(text(&fire(&mut c, &clock, 1500, 3)), ["CLOSE_DELAYED"]);
  }

  #[test]
  fn a_stream_keeps_the_connection_from_idling() {
    let t = TimeoutSettings {
      idle_ms: 1000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.start();
    send(&mut c, GET, 1);
    assert_eq!(fire(&mut c, &clock, 5000, 1), []);
    let a = c.on_upstream_data(1, OK, false);
    assert_eq!(timers(&a), [Action::CancelTimer(2), set(3, 1000)]);
  }

  #[test]
  fn the_drain_timeout_waits_for_the_stream() {
    let t = TimeoutSettings {
      max_connection_duration_ms: 1000,
      drain_ms: 500,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    assert_eq!(timers(&c.start()), [set(1, 1000)]);
    send(&mut c, GET, 1);
    assert_eq!(timers(&fire(&mut c, &clock, 1000, 1)), [set(3, 500)]);
    assert_eq!(fire(&mut c, &clock, 1500, 3), []);
    let a = c.on_upstream_data(1, OK, false);
    assert!(text(&a)[0].contains("connection: close"), "{a:?}");
    assert_eq!(text(&a)[1 ..], ["RELEASE1", "CLOSE_DELAYED"]);
  }

  #[test]
  fn an_http1_safe_max_connection_duration_ends_the_next_stream() {
    let t = TimeoutSettings {
      max_connection_duration_ms: 1000,
      http1_safe_max_connection_duration: true,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.start();
    send(&mut c, GET, 1);
    assert_eq!(fire(&mut c, &clock, 1000, 1), []);
    let a = c.on_upstream_data(1, OK, false);
    assert_eq!(
      text(&a),
      [OK_RESPONSE, "RELEASE1"],
      "the stream was not the last"
    );
    send(&mut c, GET, 2);
    let a = c.on_upstream_data(2, OK, false);
    assert!(text(&a)[0].contains("connection: close"), "{a:?}");
    assert_eq!(text(&a)[1 ..], ["RELEASE2", "CLOSE"]);
  }

  fn limited(max_requests_per_connection: u32) -> Connection {
    let settings = Settings {
      max_requests_per_connection,
      ..test_settings()
    };
    connection_with_settings(Behavior::Pass, route_to("backend"), settings).0
  }

  #[test]
  fn the_last_request_a_connection_may_carry_closes_it() {
    let mut c = limited(2);
    send(&mut c, GET, 1);
    let a = text(&c.on_upstream_data(1, OK, false));
    assert!(!a[0].contains("connection: close"), "{a:?}");
    assert_eq!(a[1 ..], ["RELEASE1"]);
    send(&mut c, GET, 2);
    let a = text(&c.on_upstream_data(2, OK, false));
    assert!(a[0].contains("connection: close"), "{a:?}");
    assert_eq!(
      a[1 ..],
      ["RELEASE2", "CLOSE"],
      "without a delay: the request was complete"
    );
  }

  #[test]
  fn a_pipelined_request_past_the_limit_is_not_served() {
    let mut c = limited(1);
    let a = text(&c.on_downstream_data(&[GET, GET].concat(), false));
    assert_eq!(a, ["CONNECT1:backend"]);
    c.on_upstream_ready(1);
    let a = text(&c.on_upstream_data(1, OK, false));
    assert!(a[0].contains("connection: close"), "{a:?}");
    assert_eq!(a[1 ..], ["RELEASE1", "CLOSE"]);
  }

  /// The 400 of a request read with the one before it is sent as Envoy's `onData` dispatches the
  /// request again, so the connection waits for the client as after any read, though the request
  /// was read whole.
  #[test]
  fn the_400_of_a_pipelined_request_closes_with_a_delay() {
    let mut c = limited(0);
    let a = text(&c.on_downstream_data(&[GET, b"GET / HTTP/1.1\r\n\r\n"].concat(), false));
    assert_eq!(a, ["CONNECT1:backend"]);
    c.on_upstream_ready(1);
    let a = text(&c.on_upstream_data(1, OK, false));
    assert!(a[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{a:?}");
    assert_eq!(a[1], "RELEASE1");
    assert!(
      a[2].starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n"),
      "{a:?}"
    );
    assert_eq!(a[3 ..], ["CLOSE_DELAYED"]);
  }

  #[test]
  fn no_request_limit_by_default() {
    let mut c = limited(0);
    for id in 1 .. 4 {
      send(&mut c, GET, id);
      let a = text(&c.on_upstream_data(id, OK, false));
      assert!(!a[0].contains("connection: close"), "{a:?}");
    }
  }

  #[test]
  fn a_header_with_an_underscore_can_be_rejected() {
    let settings = Settings {
      headers_with_underscores: UnderscoreAction::Reject,
      ..test_settings()
    };
    let (mut c, log) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
    let a = text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\nx_a: 1\r\n\r\n", false));
    assert!(
      a[0].starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n"),
      "{a:?}"
    );
    assert!(a[0].contains("connection: close"), "{a:?}");
    assert_eq!(a[1], "CLOSE_DELAYED");
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(400)".to_string()));
  }

  #[test]
  fn the_stream_idle_timeout_before_the_request_is_complete_is_a_408() {
    let t = TimeoutSettings {
      stream_idle_ms: 1000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    let a = c.on_downstream_data(PARTIAL_POST, false);
    assert_eq!(timers(&a), [set(1, 1000)]);
    assert_eq!(
      text(&fire(&mut c, &clock, 1000, 1)),
      [
        "UPCLOSE1".to_string(),
        reply("408 Request Timeout", "stream timeout", true),
        "CLOSE_DELAYED".to_string()
      ]
    );
  }

  #[test]
  fn the_stream_idle_timeout_after_the_request_is_a_504() {
    let t = TimeoutSettings {
      stream_idle_ms: 1000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    send(&mut c, GET, 1);
    let a = fire(&mut c, &clock, 1000, 1);
    assert_eq!(
      text(&a),
      [
        "UPCLOSE1".to_string(),
        reply("504 Gateway Timeout", "stream timeout", false)
      ]
    );
    assert!(
      timers(&a).contains(&Action::CancelTimer(2)),
      "the route timer stops"
    );
    assert_eq!(c.on_upstream_data(1, OK, false), []);
    assert_eq!(send(&mut c, GET, 2).len(), 1, "the connection stays open");
  }

  #[test]
  fn activity_moves_the_stream_idle_deadline() {
    let t = TimeoutSettings {
      stream_idle_ms: 1000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.on_downstream_data(PARTIAL_POST, false);
    c.on_upstream_pending(1);
    clock.store(600, Ordering::Relaxed);
    assert_eq!(timers(&c.on_downstream_data(b"c", false)), []);
    let a = fire(&mut c, &clock, 1000, 1);
    assert_eq!((text(&a), timers(&a)), (vec![], vec![set(2, 600)]));
    let a = fire(&mut c, &clock, 1600, 2);
    assert!(text(&a)[1].contains("408"), "{a:?}");

    let settings = Settings {
      timeouts: t,
      ..test_settings()
    };
    let (mut c, log, clock) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
    send(&mut c, GET, 1);
    clock.store(600, Ordering::Relaxed);
    c.on_upstream_data(
      1,
      b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n",
      false,
    );
    assert_eq!(timers(&fire(&mut c, &clock, 1000, 1)), [set(3, 600)]);
    let a = fire(&mut c, &clock, 1600, 3);
    assert_eq!(
      text(&a),
      ["UPCLOSE1", "CLOSE_DELAYED"],
      "a started response is reset"
    );
    assert!(log
      .lock()
      .unwrap()
      .contains(&"local_reply(504)".to_string()));
  }

  fn idle_route(ms: i64) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    routes_with(|a| a.idle_timeout = duration(ms))
  }

  #[test]
  fn the_route_idle_timeout_takes_the_place_of_the_stream_idle_timeout() {
    let t = TimeoutSettings {
      stream_idle_ms: 1000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, idle_route(300));
    let a = c.on_downstream_data(GET, false);
    assert_eq!(
      timers(&a),
      [
        set(1, 1000),
        set(2, 15000),
        Action::CancelTimer(1),
        set(3, 300)
      ]
    );
    let a = fire(&mut c, &clock, 300, 3);
    assert!(text(&a)[1].contains("504"), "{a:?}");

    let (mut c, clock) = timed(t, idle_route(0));
    c.on_downstream_data(GET, false);
    assert_eq!(
      fire(&mut c, &clock, 1000, 1),
      [],
      "a route idle timeout of 0 turns it off"
    );

    let (mut c, _) = timed(TimeoutSettings::none(), idle_route(300));
    let a = c.on_downstream_data(GET, false);
    assert_eq!(timers(&a), [set(1, 15000), set(2, 300)]);
  }

  #[test]
  fn the_request_headers_timeout() {
    let t = TimeoutSettings {
      request_headers_ms: 500,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    assert_eq!(c.start(), []);
    let a = c.on_downstream_data(b"GET / HTTP/1.1\r\nhost", false);
    assert_eq!(a, [set(1, 500)]);
    assert_eq!(
      text(&fire(&mut c, &clock, 500, 1)),
      [
        reply("408 Request Timeout", "request header timeout", true),
        "CLOSE_DELAYED".to_string()
      ]
    );

    let (mut c, _) = timed(t, route_to("backend"));
    c.on_downstream_data(b"GET / HTTP/1.1\r\nhost", false);
    let a = c.on_downstream_data(b": h\r\n\r\n", false);
    assert_eq!(timers(&a)[0], Action::CancelTimer(1));
  }

  #[test]
  fn the_request_timeout() {
    let t = TimeoutSettings {
      request_ms: 500,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    let a = c.on_downstream_data(PARTIAL_POST, false);
    assert_eq!(timers(&a), [set(1, 500)]);
    assert_eq!(
      text(&fire(&mut c, &clock, 500, 1)),
      [
        "UPCLOSE1".to_string(),
        reply("408 Request Timeout", "request timeout", true),
        "CLOSE_DELAYED".to_string()
      ]
    );

    let (mut c, _) = timed(t, route_to("backend"));
    c.on_downstream_data(PARTIAL_POST, false);
    c.on_upstream_pending(1);
    let a = c.on_downstream_data(b"cd", false);
    assert_eq!(
      timers(&a),
      [set(2, 15000), Action::CancelTimer(1)],
      "the request is decoded before its timer stops, as for headers"
    );
    let (mut c, _) = timed(t, route_to("backend"));
    let a = c.on_downstream_data(GET, false);
    assert_eq!(
      timers(&a),
      [set(1, 500), set(2, 15000), Action::CancelTimer(1)]
    );
  }

  #[test]
  fn the_request_timeout_runs_while_a_filter_holds_the_end_of_the_request() {
    let t = TimeoutSettings {
      request_ms: 500,
      ..TimeoutSettings::none()
    };
    let with = |behavior: Behavior, request: &[u8]| {
      let settings = Settings {
        timeouts: t,
        ..test_settings()
      };
      let (mut c, _, clock) = connection_with_clock(behavior, route_to("backend"), settings);
      let a = c.on_downstream_data(request, false);
      (c, clock, a)
    };
    let held = |request: &[u8]| with(Behavior::Async, request);
    // Headers that end the request stop the timeout once they have passed the filters.
    let (mut c, clock, a) = held(GET);
    assert_eq!(timers(&a), [set(1, 500)]);
    drop(take_scheduler());
    assert_eq!(
      text(&fire(&mut c, &clock, 500, 1)),
      [reply("504 Gateway Timeout", "request timeout", false)],
      "the request was complete"
    );
    let (mut c, ..) = held(GET);
    take_scheduler().commit(1);
    let a = c.on_filter_events();
    assert_eq!(timers(&a), [set(2, 15000), Action::CancelTimer(1)], "{a:?}");

    // Data that ends it stops the timeout once the filters have it, though one holds it.
    const POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\nx-hold: 1\r\ncontent-length: 4\r\n\r\nab";
    let (mut c, _, a) = with(Behavior::Watermark, POST);
    assert_eq!(timers(&a), [set(1, 500)]);
    c.on_upstream_pending(1);
    let a = c.on_downstream_data(b"cd", false);
    assert_eq!(timers(&a), [Action::CancelTimer(1)], "{a:?}");

    // A filter that stopped every frame keeps the data from its own hook, and the timeout on.
    const STOPPED: &[u8] =
      b"POST / HTTP/1.1\r\nhost: h\r\nx-stop-all: 1\r\ncontent-length: 2\r\n\r\nab";
    let (mut c, _, a) = held(STOPPED);
    assert_eq!(timers(&a), [set(1, 500)]);
    take_scheduler().commit(1);
    let a = c.on_filter_events();
    assert!(a.contains(&Action::CancelTimer(1)), "{a:?}");
  }

  #[test]
  fn the_request_timeout_runs_while_a_filter_holds_the_trailers() {
    const POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\nx-hold-trailers: 1\r\ntransfer-encoding: \
                          chunked\r\n\r\n2\r\nab\r\n0\r\nx-t: 1\r\n\r\n";
    let t = TimeoutSettings {
      request_ms: 500,
      ..TimeoutSettings::none()
    };
    let settings = || {
      let mut settings = Settings {
        timeouts: t,
        ..test_settings()
      };
      settings.http1.enable_trailers = true;
      settings
    };
    // The whole request is in, and its timeout goes on: the trailers have not passed the filters.
    let (mut c, _, clock) = connection_with_clock(Behavior::Async, route_to("backend"), settings());
    let a = c.on_downstream_data(POST, false);
    assert_eq!(timers(&a), [set(1, 500)]);
    drop(take_scheduler());
    c.on_upstream_ready(1);
    // The request is complete, so the reply is the gateway's.
    assert_eq!(
      text(&fire(&mut c, &clock, 500, 1)),
      [
        "UPCLOSE1".to_string(),
        reply("504 Gateway Timeout", "request timeout", false)
      ]
    );
    // Once the filter lets the trailers on, the timeout stops.
    let (mut c, ..) = connection_with_clock(Behavior::Async, route_to("backend"), settings());
    c.on_downstream_data(POST, false);
    c.on_upstream_ready(1);
    let scheduler = take_scheduler();
    scheduler.commit(1);
    let a = c.on_filter_events();
    assert!(a.contains(&Action::CancelTimer(1)), "{a:?}");
    // The upstream's codec drops the trailers, as Envoy's does without `enable_trailers`.
    assert_eq!(text(&a), ["UP1:0\r\n\r\n"]);
  }

  fn max_duration_route(
    f: impl FnOnce(&mut envoy_types::pb::envoy::config::route::v3::route_action::MaxStreamDuration),
  ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
    routes_with(|a| a.max_stream_duration = Some(crate::with(f)))
  }

  #[test]
  fn the_max_stream_duration() {
    let t = TimeoutSettings {
      max_stream_duration_ms: 2000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    let a = c.on_downstream_data(GET, false);
    assert_eq!(timers(&a), [set(1, 2000), set(2, 15000)]);
    c.on_upstream_ready(1);
    let a = fire(&mut c, &clock, 2000, 1);
    assert_eq!(
      text(&a),
      [
        "UPCLOSE1".to_string(),
        reply("504 Gateway Timeout", "downstream duration timeout", false)
      ]
    );
  }

  #[test]
  fn the_route_max_stream_duration_counts_from_the_start_of_the_stream() {
    let (mut c, clock) = timed(
      TimeoutSettings::none(),
      max_duration_route(|d| d.max_stream_duration = duration(300)),
    );
    c.on_downstream_data(b"GET / HTTP/1.1\r\n", false);
    clock.store(100, Ordering::Relaxed);
    let a = c.on_downstream_data(b"host: h\r\n\r\n", false);
    assert_eq!(timers(&a), [set(1, 200)], "and the route timeout is off");
    let a = fire(&mut c, &clock, 300, 1);
    assert!(text(&a)[1].contains("downstream duration timeout"), "{a:?}");

    let t = TimeoutSettings {
      max_stream_duration_ms: 2000,
      ..TimeoutSettings::none()
    };
    let (mut c, _) = timed(
      t,
      max_duration_route(|d| d.max_stream_duration = duration(0)),
    );
    let a = c.on_downstream_data(GET, false);
    assert_eq!(timers(&a), [set(1, 2000), Action::CancelTimer(1)]);

    let (mut c, _) = timed(t, max_duration_route(|_| {}));
    let a = c.on_downstream_data(GET, false);
    assert_eq!(timers(&a), [set(1, 2000)], "the HCM's applies");
  }

  #[test]
  fn the_grpc_timeout_header_sets_the_max_stream_duration() {
    let (mut c, _) = timed(
      TimeoutSettings::none(),
      max_duration_route(|d| d.grpc_timeout_header_max = duration(1000)),
    );
    let a = c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ngrpc-timeout: \
        5S\r\ncontent-length: 0\r\n\r\n",
      false,
    );
    assert_eq!(timers(&a), [set(1, 1000)]);
    let up = text(&c.on_upstream_ready(1));
    assert!(up[0].contains("grpc-timeout: 1000m\r\n"), "{up:?}");
  }

  const GRPC_DENY: &[u8] =
    b"POST /svc/M HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\nx-deny: \
    1\r\ncontent-length: 0\r\n\r\n";

  #[test]
  fn a_local_reply_to_a_grpc_request_is_trailers_only() {
    let (mut c, log) = connection(Behavior::Deny);
    let t = text(&c.on_downstream_data(GRPC_DENY, false));
    assert_eq!(
      t,
      [
        "DOWN:HTTP/1.1 200 OK\r\nx-denied: yes\r\ncontent-type: application/grpc\r\ngrpc-status: \
         7\r\ngrpc-message: denied\r\ndate: DATE\r\nserver: envoy\r\ncontent-length: 0\r\n\r\n"
      ]
    );
    assert!(
      log
        .lock()
        .unwrap()
        .contains(&"local_reply(403)".to_string()),
      "the filters hear the HTTP status"
    );
    assert_eq!(send(&mut c, GET, 1).len(), 1, "the connection is kept");
  }

  #[test]
  fn a_grpc_request_with_another_content_type_gets_an_http_reply() {
    let (mut c, _) = connection(Behavior::Deny);
    let req =
      String::from_utf8_lossy(GRPC_DENY).replace("application/grpc", "application/grpc-web");
    let t = text(&c.on_downstream_data(req.as_bytes(), false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 403 Forbidden\r\n"), "{t:?}");
    assert!(t[0].ends_with("\r\n\r\ndenied"), "{t:?}");
  }

  #[test]
  fn a_grpc_request_that_is_not_a_post_gets_an_http_reply() {
    let (mut c, _) = connection(Behavior::Deny);
    let req = String::from_utf8_lossy(GRPC_DENY).replace("POST ", "GET ");
    let t = text(&c.on_downstream_data(req.as_bytes(), false));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 403 Forbidden\r\n"), "{t:?}");
    assert!(t[0].ends_with("\r\n\r\ndenied"), "{t:?}");
  }

  #[test]
  fn an_early_rejection_of_a_grpc_request_is_trailers_only_and_closes() {
    let (mut c, _) = connection(Behavior::Pass);
    let t = text(&c.on_downstream_data(
      b"POST /svc/M HTTP/1.1\r\ncontent-type: application/grpc+proto\r\ncontent-length: 0\r\n\r\n",
      false,
    ));
    assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
    assert!(t[0].contains("\r\ngrpc-status: 13\r\n"), "{t:?}");
    assert!(!t[0].contains("grpc-message"), "{t:?}");
    assert!(
      t[0].contains("connection: close"),
      "a 400 still drains: {t:?}"
    );
    assert_eq!(t[1], "CLOSE_DELAYED");
  }

  #[test]
  fn the_max_stream_duration_of_a_grpc_request_is_deadline_exceeded() {
    let t = TimeoutSettings {
      max_stream_duration_ms: 2000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.on_downstream_data(
      b"POST /svc/M HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ncontent-length: \
        0\r\n\r\n",
      false,
    );
    c.on_upstream_ready(1);
    let a = text(&fire(&mut c, &clock, 2000, 1));
    assert!(a[1].contains("\r\ngrpc-status: 4\r\n"), "{a:?}");
    assert!(
      a[1].contains("\r\ngrpc-message: downstream duration timeout\r\n"),
      "{a:?}"
    );
  }

  #[test]
  fn a_grpc_stream_idle_timeout_maps_the_http_status() {
    let t = TimeoutSettings {
      stream_idle_ms: 1000,
      ..TimeoutSettings::none()
    };
    let (mut c, clock) = timed(t, route_to("backend"));
    c.on_downstream_data(
      b"POST /svc/M HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ncontent-length: \
        0\r\n\r\n",
      false,
    );
    c.on_upstream_ready(1);
    let a = text(&fire(&mut c, &clock, 1000, 1));
    assert!(a[1].contains("\r\ngrpc-status: 14\r\n"), "a 504: {a:?}");
  }

  #[test]
  fn a_response_before_the_request_is_complete_closes_the_connection() {
    let (mut c, _) = connection(Behavior::Deny);
    let t = text(&c.on_downstream_data(
      b"POST / HTTP/1.1\r\nhost: h\r\nx-deny: 1\r\ncontent-length: 4\r\n\r\nab",
      false,
    ));
    assert_eq!(
      t,
      [
        "DOWN:HTTP/1.1 403 Forbidden\r\nx-denied: yes\r\ncontent-length: 6\r\ncontent-type: \
         text/plain\r\ndate: DATE\r\nserver: envoy\r\nconnection: close\r\n\r\ndenied",
        "CLOSE_DELAYED"
      ]
    );
  }

  #[test]
  fn a_pipelined_request_starts_its_timers_after_the_first() {
    let t = TimeoutSettings {
      request_headers_ms: 500,
      ..TimeoutSettings::none()
    };
    let (mut c, _) = timed(t, route_to("backend"));
    let a = c.on_downstream_data(&[GET, b"GET / HTTP/1.1\r\n".as_slice()].concat(), false);
    assert_eq!(
      timers(&a),
      [set(1, 500), Action::CancelTimer(1), set(2, 15000)]
    );
    c.on_upstream_ready(1);
    let a = c.on_upstream_data(1, OK, false);
    assert_eq!(timers(&a), [Action::CancelTimer(2), set(3, 500)]);
  }

  #[test]
  fn closing_stops_every_timer() {
    let (mut c, _) = timed(TimeoutSettings::default(), route_to("backend"));
    c.start();
    c.on_downstream_data(GET, false);
    let mut cancelled: Vec<_> = timers(&c.on_close())
      .into_iter()
      .map(|a| match a {
        Action::CancelTimer(t) => t,
        a => panic!("{a:?}"),
      })
      .collect();
    cancelled.sort_unstable();
    assert_eq!(cancelled, [1, 2, 3]);
  }

  mod per_route_filters {
    use super::*;
    use crate::router::RouteConfig;
    use envoy_types::pb::envoy::config::route::v3::*;
    use envoy_types::pb::google::protobuf::Any;
    use prost::Message;

    /// Logs its hooks with its name and the route configuration it sees. `x-reroute` makes it
    /// change the path to the header's value and clear the route cache.
    struct Named {
      name: &'static str,
      log: Arc<Mutex<Vec<String>>>,
    }

    impl HttpFilterFactory for Named {
      fn create(&self) -> Box<dyn HttpFilter> {
        Box::new(Named {
          name: self.name,
          log: self.log.clone(),
        })
      }
    }

    impl HttpFilter for Named {
      fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
        let headers = cb.headers_mut(HeaderKind::RequestHeaders).unwrap();
        if let Some(path) = headers.get(b"x-reroute").map(<[u8]>::to_vec) {
          headers.set_in_place(b":path", &path);
          headers.remove(b"x-reroute");
          cb.clear_route_cache();
        }
        let config = cb.route_config().map_or("-".to_string(), |c| {
          c.downcast_ref::<String>().unwrap().clone()
        });
        self
          .log
          .lock()
          .unwrap()
          .push(format!("{}:req_headers config={config}", self.name));
        HeadersStatus::Continue
      }

      fn on_local_reply(
        &mut self,
        _: &mut dyn FilterCallbacks,
        code: u32,
        _: &str,
        _: &[u8],
        _: bool,
      ) -> LocalReplyStatus {
        self
          .log
          .lock()
          .unwrap()
          .push(format!("{}:local_reply({code})", self.name));
        LocalReplyStatus::Continue
      }
    }

    fn any(type_url: &str, value: Vec<u8>) -> Any {
      crate::with(|a: &mut Any| {
        a.type_url = type_url.to_string();
        a.value = value;
      })
    }

    fn known(value: &str) -> Any {
      any("test.Known", value.as_bytes().to_vec())
    }

    fn filter_config(disabled: bool, config: Option<Any>) -> Any {
      any(
        "type.googleapis.com/envoy.config.route.v3.FilterConfig",
        crate::with(|f: &mut FilterConfig| {
          f.disabled = disabled;
          f.config = config;
        })
        .encode_to_vec(),
      )
    }

    fn route(prefix: &str, configs: Vec<(&str, Any)>) -> Route {
      crate::with(|r: &mut Route| {
        r.r#match = Some(crate::with(|m: &mut RouteMatch| {
          m.path_specifier = Some(route_match::PathSpecifier::Prefix(prefix.to_string()));
        }));
        r.action = Some(route::Action::Route(crate::with(|a: &mut RouteAction| {
          a.cluster_specifier = Some(route_action::ClusterSpecifier::Cluster("c".to_string()));
        })));
        r.typed_per_filter_config = configs
          .into_iter()
          .map(|(k, v)| (k.to_string(), v))
          .collect();
      })
    }

    /// Filter `a` is enabled and `b` disabled by default, but the virtual host configures `b`,
    /// which enables it. `/swap` disables `a` and enables `b` again; `/config` configures `a` and
    /// disables `b`.
    fn connection() -> (Connection, Arc<Mutex<Vec<String>>>) {
      let rc = crate::with(|rc: &mut RouteConfiguration| {
        rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
          vh.domains = vec!["*".to_string()];
          vh.routes = vec![
            route(
              "/swap",
              vec![
                ("a", filter_config(true, None)),
                ("b", filter_config(false, Some(Any::default()))),
              ],
            ),
            route(
              "/config",
              vec![("a", known("route")), ("b", filter_config(true, None))],
            ),
            route("/", vec![]),
          ];
          vh.typed_per_filter_config = [("b".to_string(), known("vhost"))].into();
        })];
      });
      let new_config = |t: &str, v: &[u8]| {
        (t == "test.Known")
          .then(|| Ok(Arc::new(String::from_utf8_lossy(v).into_owned()) as RouteConfig))
      };
      let log = Arc::new(Mutex::new(Vec::new()));
      let filter = |name: &'static str, disabled: bool| ConfiguredFilter {
        name: name.into(),
        disabled,
        factory: Box::new(Named {
          name,
          log: log.clone(),
        }),
      };
      let shared = Arc::new(Shared {
        settings: test_settings(),
        routes: Routes::new(RouteTable::with_filter_configs(&rc, &new_config).unwrap()),
        filters: vec![filter("a", false), filter("b", true)],
        upgrade_filters: Vec::new(),
        numbers: Default::default(),
        env: Arc::new(FixedEnvironment {
          millis: AtomicU64::new(100),
          mono: Arc::new(AtomicU64::new(0)),
        }),
      });
      (Connection::new(shared), log)
    }

    fn take(log: &Mutex<Vec<String>>) -> Vec<String> {
      std::mem::take(&mut *log.lock().unwrap())
    }

    #[test]
    fn routes_enable_and_disable_filters_and_configure_them() {
      let (mut c, log) = connection();
      c.on_downstream_data(GET, false);
      assert_eq!(
        take(&log),
        ["a:req_headers config=-", "b:req_headers config=vhost"]
      );
      let (mut c, log) = connection();
      c.on_downstream_data(b"GET /swap HTTP/1.1\r\nhost: h\r\n\r\n", false);
      assert_eq!(take(&log), ["b:req_headers config=vhost"]);
      let (mut c, log) = connection();
      c.on_downstream_data(b"GET /config HTTP/1.1\r\nhost: h\r\n\r\n", false);
      assert_eq!(take(&log), ["a:req_headers config=route"]);
    }

    #[test]
    fn the_filters_are_those_of_the_first_route_but_configs_follow_the_route() {
      let (mut c, log) = connection();
      c.on_downstream_data(
        b"GET / HTTP/1.1\r\nhost: h\r\nx-reroute: /config\r\n\r\n",
        false,
      );
      assert_eq!(
        take(&log),
        ["a:req_headers config=route", "b:req_headers config=vhost"]
      );
      let (mut c, log) = connection();
      c.on_downstream_data(
        b"GET /config HTTP/1.1\r\nhost: h\r\nx-reroute: /swap\r\n\r\n",
        false,
      );
      assert_eq!(take(&log), ["a:req_headers config=-"]);
    }

    #[test]
    fn a_stream_without_a_route_has_the_filters_enabled_by_default() {
      let (mut c, log) = connection();
      c.on_downstream_data(b"GET /swap HTTP/1.1\r\n\r\n", false);
      assert_eq!(take(&log), ["a:local_reply(400)"]);
      let (mut c, log) = connection();
      c.on_downstream_data(b"OPTIONS * HTTP/1.1\r\nhost: h\r\n\r\n", false);
      assert_eq!(take(&log), ["a:local_reply(404)"]);
    }
  }

  mod upgrades {
    use super::*;
    use crate::upgrade::UpgradeConfig;

    const WS: &[u8] = b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
      websocket\r\nsec-websocket-key: k\r\n\r\n";
    const SWITCH: &[u8] =
      b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n";
    const FORWARDED_WS: &str = "UP1:GET /ws HTTP/1.1\r\nhost: h\r\nconnection: \
                                Upgrade\r\nupgrade: websocket\r\nsec-websocket-key: \
                                k\r\nx-forwarded-proto: http\r\nx-request-id: \
                                RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n";

    fn websocket_enabled() -> Settings {
      Settings {
        upgrades: vec![UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        ..test_settings()
      }
    }

    fn upgrading(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> (Connection, Arc<Mutex<Vec<String>>>) {
      connection_with_settings(Behavior::Pass, routes, websocket_enabled())
    }

    /// A connection whose `WebSocket` upgrade config has its own filter, which annotates.
    fn chained(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      settings: Settings,
    ) -> Connection {
      let log = Arc::new(Mutex::new(Vec::new()));
      let filter = |name: &str, behavior| ConfiguredFilter {
        name: name.into(),
        disabled: false,
        factory: Box::new(TestFactory {
          behavior,
          log: log.clone(),
        }),
      };
      Connection::new(Arc::new(Shared {
        settings,
        routes: Routes::new(RouteTable::new(&routes).unwrap()),
        filters: vec![filter("main", Behavior::Pass)],
        upgrade_filters: vec![("WebSocket".into(), vec![filter("ws", Behavior::Annotate)])],
        numbers: Default::default(),
        env: Arc::new(FixedEnvironment {
          millis: AtomicU64::new(100),
          mono: Arc::new(AtomicU64::new(0)),
        }),
      }))
    }

    #[test]
    fn an_upgrade_config_s_filters_serve_the_upgrades_it_allows() {
      let mut c = chained(route_to("backend"), websocket_enabled());
      assert!(
        send(&mut c, WS, 1)[0].contains("x-filter: 1"),
        "the upgrade's own filter"
      );
      let mut c = chained(route_to("backend"), websocket_enabled());
      assert!(!send(&mut c, GET, 1)[0].contains("x-filter"));

      let mut c = chained(route_upgrades(&[("websocket", true)]), test_settings());
      assert!(
        send(&mut c, WS, 1)[0].contains("x-filter: 1"),
        "allowed by its route"
      );
      let mut c = chained(route_upgrades(&[("websocket", false)]), websocket_enabled());
      let a = text(&c.on_downstream_data(WS, false));
      assert!(
        a[0].starts_with("DOWN:HTTP/1.1 403 Forbidden") && !a[0].contains("x-filter"),
        "a rejected upgrade gets the main filters: {a:?}"
      );
      let mut c = chained(route_to("backend"), test_settings());
      let a = text(&c.on_downstream_data(WS, false));
      assert!(a[0].starts_with("DOWN:HTTP/1.1 403 Forbidden"), "{a:?}");
    }

    fn route_upgrades(
      upgrades: &[(&str, bool)],
    ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
      use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig;
      routes_with(|a| {
        a.upgrade_configs = upgrades
          .iter()
          .map(|(name, enabled)| {
            crate::with(|u: &mut UpgradeConfig| {
              u.upgrade_type = name.to_string();
              u.enabled = Some(crate::with(
                |v: &mut envoy_types::pb::google::protobuf::BoolValue| v.value = *enabled,
              ));
            })
          })
          .collect();
      })
    }

    #[test]
    fn websocket_round_trip() {
      let (mut c, log) = upgrading(route_to("backend"));
      let mut request = WS.to_vec();
      request.extend_from_slice(b"early");
      assert_eq!(send(&mut c, &request, 1), vec![FORWARDED_WS]);
      assert_eq!(
        text(&c.on_downstream_data(b"more", false)),
        Vec::<String>::new(),
        "the request waits for the handshake"
      );
      assert_eq!(
        text(&c.on_upstream_data(1, SWITCH, false)),
        vec![
          "UP1:earlymore",
          "DOWN:HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: \
           websocket\r\ndate: DATE\r\nserver: envoy\r\n\r\n"
        ]
      );
      assert_eq!(
        text(&c.on_downstream_data(b"ping", false)),
        vec!["UP1:ping"]
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"pong", false)),
        vec!["DOWN:pong"]
      );
      assert_eq!(text(&c.on_close()), vec!["UPCLOSE1"]);
      assert_eq!(
        *log.lock().unwrap(),
        vec![
          "req_headers(false)",
          "req_body(false)",
          "req_body(false)",
          "resp_headers(false)",
          "resp_body(false)",
          "req_body(false)",
          "resp_body(false)",
          "complete"
        ]
      );
    }

    #[test]
    fn an_upstream_close_after_the_switch_resets_the_stream() {
      let (mut c, log) = upgrading(route_to("backend"));
      send(&mut c, WS, 1);
      c.on_upstream_data(1, SWITCH, false);
      assert_eq!(
        text(&c.on_upstream_data(1, b"bye", true)),
        vec!["DOWN:bye", "CLOSE_DELAYED", "UPCLOSE1"]
      );
      assert!(c.is_closed());
      assert!(
        log
          .lock()
          .unwrap()
          .contains(&"local_reply(503)".to_string()),
        "a terminated connection is a 503 like in the router: {:?}",
        log.lock().unwrap()
      );

      let (mut c, _) = upgrading(route_to("backend"));
      send(&mut c, WS, 1);
      c.on_upstream_data(1, SWITCH, false);
      assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE_DELAYED"]);
    }

    const CONNECT: &[u8] = b"CONNECT a.com:443 HTTP/1.1\r\nhost: b.com\r\n\r\n";

    fn connect_enabled() -> Settings {
      Settings {
        upgrades: vec![UpgradeConfig {
          upgrade_type: "CONNECT".to_string(),
          enabled: true,
        }],
        ..test_settings()
      }
    }

    fn connect_routes() -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
      use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].routes[0]
        .r#match
        .as_mut()
        .unwrap()
        .path_specifier = Some(PathSpecifier::ConnectMatcher(Default::default()));
      rc
    }

    #[test]
    fn connect_tunnels_after_a_200_and_holds_the_early_bytes_until_then() {
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, connect_routes(), connect_enabled());
      let mut request = CONNECT.to_vec();
      request.extend_from_slice(b"early");
      assert_eq!(
        send(&mut c, &request, 1),
        vec![
          "UP1:CONNECT a.com:443 HTTP/1.1\r\nhost: a.com:443\r\nx-forwarded-proto: \
           http\r\nx-request-id: RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n"
        ]
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\n\r\nhi", false)),
        vec![
          "UP1:early",
          "DOWN:HTTP/1.1 200 OK\r\ndate: DATE\r\nserver: envoy\r\n\r\nhi"
        ]
      );
      assert_eq!(
        text(&c.on_downstream_data(b"ping", false)),
        vec!["UP1:ping"]
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"bye", true)),
        vec!["DOWN:bye", "CLOSE_DELAYED", "UPCLOSE1"]
      );
    }

    #[test]
    fn connect_has_no_route_timeout() {
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, connect_routes(), connect_enabled());
      let a = c.on_downstream_data(CONNECT, false);
      assert_eq!(timers(&a), []);
    }

    #[test]
    fn a_connect_answered_with_another_2xx_tunnels_but_closes_the_connection() {
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, connect_routes(), connect_enabled());
      send(&mut c, CONNECT, 1);
      assert_eq!(
        text(&c.on_upstream_data(1, b"HTTP/1.1 202 Accepted\r\n\r\nhi", false)),
        vec![
          "DOWN:HTTP/1.1 202 Accepted\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
           close\r\n\r\nhi"
        ]
      );
      assert_eq!(text(&c.on_downstream_data(b"x", false)), vec!["UP1:x"]);
    }

    #[test]
    fn a_refused_connect_keeps_the_early_bytes_from_the_upstream() {
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, connect_routes(), connect_enabled());
      let mut request = CONNECT.to_vec();
      request.extend_from_slice(b"early");
      send(&mut c, &request, 1);
      assert_eq!(
        text(&c.on_upstream_data(
          1,
          b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno",
          false
        )),
        vec![
          "DOWN:HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\ndate: DATE\r\nserver: \
           envoy\r\nconnection: close\r\n\r\nno",
          "UPCLOSE1",
          "CLOSE_DELAYED"
        ]
      );
    }

    #[test]
    fn connect_needs_a_config_that_enables_it() {
      let (mut c, log) = connection_with_routes(Behavior::Pass, connect_routes());
      assert_eq!(
        text(&c.on_downstream_data(CONNECT, false)),
        vec![
          "DOWN:HTTP/1.1 403 Forbidden\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
           close\r\ncontent-length: 0\r\n\r\n",
          "CLOSE_DELAYED"
        ]
      );
      assert_eq!(
        *log.lock().unwrap(),
        vec!["local_reply(403)", "resp_headers(true)", "complete"]
      );
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, route_to("backend"), connect_enabled());
      assert!(
        text(&c.on_downstream_data(CONNECT, false))[0].starts_with("DOWN:HTTP/1.1 404 Not Found"),
        "a prefix route does not match a CONNECT"
      );
    }

    #[test]
    fn a_stripped_connect_port_goes_back_upstream() {
      let settings = Settings {
        path: crate::path::PathSettings {
          strip_port: crate::path::StripPort::Any,
          ..Default::default()
        },
        ..connect_enabled()
      };
      let (mut c, _) = connection_with_settings(Behavior::Pass, connect_routes(), settings);
      assert!(send(&mut c, CONNECT, 1)[0]
        .starts_with("UP1:CONNECT a.com:443 HTTP/1.1\r\nhost: a.com:443\r\n"));
    }

    /// Routes with a `connect_config`, from CONNECT requests and from any path.
    fn tunneling(
      upgrade_type: &str,
      allow_post: bool,
      proxy_protocol: Option<
        envoy_types::pb::envoy::config::core::v3::proxy_protocol_config::Version,
      >,
    ) -> Connection {
      use envoy_types::pb::envoy::config::core::v3::ProxyProtocolConfig;
      use envoy_types::pb::envoy::config::route::v3::route_action::upgrade_config::ConnectConfig;
      use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig;
      let mut rc = connect_routes();
      let mut any = rc.virtual_hosts[0].routes[0].clone();
      any.r#match = route_to("backend").virtual_hosts[0].routes[0]
        .r#match
        .clone();
      rc.virtual_hosts[0].routes.push(any);
      for r in &mut rc.virtual_hosts[0].routes {
        let Some(envoy_types::pb::envoy::config::route::v3::route::Action::Route(a)) =
          r.action.as_mut()
        else {
          unreachable!()
        };
        a.upgrade_configs = vec![crate::with(|u: &mut UpgradeConfig| {
          u.upgrade_type = upgrade_type.into();
          u.connect_config = Some(crate::with(|c: &mut ConnectConfig| {
            c.allow_post = allow_post;
            c.proxy_protocol_config = proxy_protocol
              .map(|v| crate::with(|p: &mut ProxyProtocolConfig| p.version = v as i32));
          }));
        })];
      }
      let (mut c, _) = connection_with_settings(Behavior::Pass, rc, connect_enabled());
      c.set_downstream(DownstreamConnection {
        remote: Some("10.0.0.1:1234".parse().unwrap()),
        local: Some("10.0.0.2:80".parse().unwrap()),
        ..DownstreamConnection::default()
      });
      c
    }

    #[test]
    fn a_connect_config_ends_connect_at_the_proxy_and_tunnels_over_tcp() {
      let mut c = tunneling("CONNECT", false, None);
      let mut request = CONNECT.to_vec();
      request.extend_from_slice(b"early");
      let a = c.on_downstream_data(&request, false);
      assert_eq!(text(&a), vec!["CONNECT1:backend"]);
      assert_eq!(timers(&a), [], "no route timeout");
      assert!(
        matches!(&a[..], [Action::UpstreamConnect { options, .. }]
          if options.half_close && options.alpn.is_none()),
        "{a:?}"
      );
      assert_eq!(text(&c.on_upstream_pending(1)), Vec::<String>::new());
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec![
          "UP1:early",
          "DOWN:HTTP/1.1 200 OK\r\ndate: DATE\r\nserver: envoy\r\n\r\n"
        ]
      );
      assert_eq!(
        text(&c.on_downstream_data(b"ping", false)),
        vec!["UP1:ping"]
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"pong", false)),
        vec!["DOWN:pong"]
      );
      assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE_DELAYED"]);

      let mut c = tunneling("CONNECT", false, None);
      send(&mut c, CONNECT, 1);
      assert_eq!(
        text(&c.on_upstream_data(1, b"bye", true)),
        vec!["DOWN:bye", "UPCLOSE1", "CLOSE_DELAYED"]
      );
    }

    #[test]
    fn a_tcp_tunnel_starts_with_the_proxy_protocol_header() {
      use envoy_types::pb::envoy::config::core::v3::proxy_protocol_config::Version;
      let mut c = tunneling("CONNECT", false, Some(Version::V1));
      assert_eq!(
        send(&mut c, CONNECT, 1),
        vec![
          "UP1:PROXY TCP4 10.0.0.1 10.0.0.2 1234 80\r\n",
          "DOWN:HTTP/1.1 200 OK\r\ndate: DATE\r\nserver: envoy\r\n\r\n"
        ]
      );
      let mut c = tunneling("CONNECT", false, Some(Version::V2));
      let a = send(&mut c, CONNECT, 1);
      assert!(
        a[0].starts_with("UP1:\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"),
        "{a:?}"
      );
    }

    #[test]
    fn posts_are_tunneled_only_when_allowed_and_end_by_half_closing() {
      const CHUNKED_200: &str = "DOWN:HTTP/1.1 200 OK\r\ndate: DATE\r\nserver: \
                                 envoy\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n";
      let mut c = tunneling("CONNECT", true, None);
      assert_eq!(
        text(&c.on_downstream_data(
          b"POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhel",
          false
        )),
        vec!["CONNECT1:backend"]
      );
      c.on_upstream_pending(1);
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec!["UP1:hel", CHUNKED_200],
        "a response before the whole request closes the connection"
      );
      assert_eq!(
        text(&c.on_downstream_data(b"lo", false)),
        vec!["UP1:lo", "UPEOF1"]
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"olleh", true)),
        vec!["DOWN:5\r\nolleh\r\n0\r\n\r\n", "UPCLOSE1", "CLOSE_DELAYED"]
      );

      let mut c = tunneling("CONNECT", true, None);
      c.on_downstream_data(
        b"POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nhi",
        false,
      );
      c.on_upstream_pending(1);
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec![
          "UP1:hi",
          "UPEOF1",
          "DOWN:HTTP/1.1 200 OK\r\nx-envoy-upstream-service-time: 5\r\ndate: DATE\r\nserver: \
           envoy\r\ntransfer-encoding: chunked\r\n\r\n"
        ]
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"ih", true)),
        vec!["DOWN:2\r\nih\r\n0\r\n\r\n", "UPCLOSE1"],
        "the downstream connection stays"
      );
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        vec!["CONNECT2:backend"]
      );

      let mut c = tunneling("CONNECT", true, None);
      c.on_downstream_data(
        b"POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      c.on_upstream_pending(1);
      assert_eq!(text(&c.on_upstream_ready(1))[0], "UPEOF1");
      let timing = &c.stream.as_ref().unwrap().chain.state().info.timing;
      assert!(
        timing.first_upstream_tx.is_some() && timing.last_upstream_tx.is_some(),
        "a request without bytes is sent too"
      );

      let mut c = tunneling("CONNECT", false, None);
      let a = c.on_downstream_data(
        b"POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nhi",
        false,
      );
      assert!(
        matches!(&a[..], [Action::UpstreamConnect { options, .. }]
          if !options.half_close && options.alpn == Some("http/1.1")),
        "{a:?}"
      );
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec![
          "UP1:POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\nx-forwarded-proto: \
           http\r\nx-request-id: RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\nhi"
        ]
      );
    }

    #[test]
    fn a_tcp_tunnel_that_cannot_connect_is_a_503() {
      let mut c = tunneling("CONNECT", false, None);
      c.on_downstream_data(CONNECT, false);
      assert_eq!(
        text(&c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "")),
        vec![
          "DOWN:HTTP/1.1 503 Service Unavailable\r\ncontent-length: 98\r\ncontent-type: \
           text/plain\r\ndate: DATE\r\nserver: envoy\r\nconnection: close\r\n\r\nupstream connect \
           error or disconnect/reset before headers. reset reason: remote connection failure",
          "CLOSE_DELAYED"
        ]
      );
    }

    #[test]
    fn a_connect_udp_config_tunnels_connect_but_not_connect_udp() {
      let mut c = tunneling("CONNECT-UDP", false, None);
      assert_eq!(
        send(&mut c, CONNECT, 1),
        vec!["DOWN:HTTP/1.1 200 OK\r\ndate: DATE\r\nserver: envoy\r\n\r\n"]
      );
      let mut c = tunneling("CONNECT-UDP", false, None);
      let a = send(
        &mut c,
        b"GET /p HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: connect-udp\r\n\r\n",
        1,
      );
      assert!(a[0].starts_with("UP1:GET /p HTTP/1.1\r\n"), "{a:?}");
    }

    #[test]
    fn upgrades_need_a_config_that_enables_them() {
      let forbidden = vec![
        "DOWN:HTTP/1.1 403 Forbidden\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
         close\r\ncontent-length: 0\r\n\r\n"
          .to_string(),
        "CLOSE_DELAYED".to_string(),
      ];
      let (mut c, log) = connection(Behavior::Pass);
      assert_eq!(text(&c.on_downstream_data(WS, false)), forbidden);
      assert_eq!(
        *log.lock().unwrap(),
        vec!["local_reply(403)", "resp_headers(true)", "complete"],
        "no decoding"
      );

      let (mut c, _) = upgrading(route_upgrades(&[("WebSocket", false)]));
      assert_eq!(text(&c.on_downstream_data(WS, false)), forbidden);

      let (mut c, _) =
        connection_with_routes(Behavior::Pass, route_upgrades(&[("websocket", true)]));
      assert_eq!(
        text(&c.on_downstream_data(WS, false)),
        vec!["CONNECT1:backend"]
      );

      let (mut c, _) = upgrading(route_upgrades(&[("other", false)]));
      assert_eq!(
        text(&c.on_downstream_data(WS, false)),
        vec!["CONNECT1:backend"]
      );

      let (mut c, _) = upgrading(route_to("backend"));
      assert_eq!(
        text(&c.on_downstream_data(
          b"GET / HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: other\r\n\r\n",
          false
        )),
        forbidden
      );
    }

    #[test]
    fn an_upgrade_without_a_route_gets_the_router_s_404() {
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].domains = vec!["elsewhere".to_string()];
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      assert_eq!(
        text(&c.on_downstream_data(WS, false)),
        vec![
          "DOWN:HTTP/1.1 404 Not Found\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
           close\r\ncontent-length: 0\r\n\r\n",
          "CLOSE_DELAYED"
        ]
      );
    }

    #[test]
    fn h2c_upgrades_are_ordinary_requests() {
      let (mut c, _) = connection(Behavior::Pass);
      assert_eq!(
        send(
          &mut c,
          b"GET / HTTP/1.1\r\nhost: h\r\nconnection: upgrade, http2-settings\r\nupgrade: \
            h2c\r\nhttp2-settings: x\r\n\r\n",
          1
        ),
        vec![
          "UP1:GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-proto: http\r\nx-request-id: \
           RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n"
        ]
      );
    }

    #[test]
    fn a_failed_websocket_handshake_is_answered_without_its_body() {
      let (mut c, log) = upgrading(route_to("backend"));
      let mut request = WS.to_vec();
      request.extend_from_slice(b"early");
      send(&mut c, &request, 1);
      assert_eq!(
        text(&c.on_upstream_data(
          1,
          b"HTTP/1.1 200 OK\r\nx-a: 1\r\ncontent-type: text/html\r\ncontent-length: 2\r\n\r\nok",
          false
        )),
        vec![
          "DOWN:HTTP/1.1 200 OK\r\nx-a: 1\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
           close\r\ncontent-length: 0\r\n\r\n",
          "UPCLOSE1",
          "CLOSE_DELAYED"
        ]
      );
      assert_eq!(
        *log.lock().unwrap(),
        vec![
          "req_headers(false)",
          "req_body(false)",
          "resp_headers(true)",
          "complete"
        ],
        "the router's upstream filters reply, so this stream's filters see a response"
      );
    }

    #[test]
    fn a_websocket_error_response_keeps_its_upgrade_unless_runtime_strips_it() {
      let respond = || {
        let (mut c, _) = upgrading(route_to("backend"));
        send(&mut c, WS, 1);
        text(&c.on_upstream_data(
          1,
          b"HTTP/1.1 403 Forbidden\r\nconnection: keep-alive, Upgrade\r\nupgrade: \
            websocket\r\ncontent-length: 0\r\n\r\n",
          false,
        ))
      };
      let t = respond();
      assert!(
        t[0].contains("\r\nconnection: keep-alive, Upgrade\r\nupgrade: websocket\r\n"),
        "{t:?}"
      );
      let strip = [(
        "envoy.reloadable_features.strip_upgrade_header_on_failed_websocket_upgrades",
        crate::runtime::tests::Value::Bool(true),
      )];
      crate::runtime::tests::with_values(&strip, || {
        let t = respond();
        assert!(!t[0].contains("pgrade"), "{t:?}");
      });
    }

    #[test]
    fn a_websocket_error_response_is_forwarded() {
      let (mut c, _) = upgrading(route_to("backend"));
      let mut request = WS.to_vec();
      request.extend_from_slice(b"early");
      send(&mut c, &request, 1);
      assert_eq!(
        text(&c.on_upstream_data(
          1,
          b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno",
          false
        )),
        vec![
          "DOWN:HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\ndate: DATE\r\nserver: \
           envoy\r\nconnection: close\r\n\r\nno",
          "UPCLOSE1",
          "CLOSE_DELAYED"
        ]
      );

      // With upgrade headers, the codec passes the rest through, and the held bytes stay held.
      let (mut c, _) = upgrading(route_to("backend"));
      send(&mut c, &request, 1);
      assert_eq!(
        text(&c.on_upstream_data(
          1,
          b"HTTP/1.1 426 Upgrade Required\r\nconnection: upgrade\r\nupgrade: \
            websocket\r\ncontent-length: 2\r\n\r\nno",
          false
        )),
        vec![
          "DOWN:HTTP/1.1 426 Upgrade Required\r\nconnection: upgrade\r\nupgrade: \
           websocket\r\ncontent-length: 2\r\ndate: DATE\r\nserver: envoy\r\n\r\nno"
        ]
      );
      assert_eq!(
        text(&c.on_downstream_data(b"more", false)),
        Vec::<String>::new()
      );
      assert_eq!(text(&c.on_upstream_close(1)), vec!["CLOSE_DELAYED"]);
    }

    #[test]
    fn a_generic_upgrade_waits_for_101_and_forwards_other_responses() {
      let settings = Settings {
        upgrades: vec![UpgradeConfig {
          upgrade_type: "foo".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let request =
        b"GET / HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\nearly";
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, route_to("backend"), settings.clone());
      let a = c.on_downstream_data(request, false);
      assert_eq!(timers(&a), [], "no route timeout for a generic upgrade");
      let up = text(&c.on_upstream_ready(1));
      assert!(
        up[0].ends_with(
          "upgrade: foo\r\nx-forwarded-proto: http\r\nx-request-id: \
           RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n"
        ),
        "{up:?}"
      );
      assert_eq!(
        text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false)),
        vec![
          "DOWN:HTTP/1.1 200 OK\r\ncontent-length: 2\r\ndate: DATE\r\nserver: \
           envoy\r\nconnection: close\r\n\r\nok",
          "UPCLOSE1",
          "CLOSE_DELAYED"
        ]
      );

      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      c.on_downstream_data(request, false);
      c.on_upstream_ready(1);
      assert_eq!(
        text(&c.on_upstream_data(
          1,
          b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: foo\r\n\r\nhi",
          false
        )),
        vec![
          "UP1:early",
          "DOWN:HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: foo\r\ndate: \
           DATE\r\nserver: envoy\r\n\r\nhi"
        ]
      );
    }

    #[test]
    fn websocket_timeouts_run_until_the_switch() {
      let (mut c, _) = upgrading(per_try(1000));
      let a = c.on_downstream_data(WS, false);
      assert_eq!(
        timers(&a),
        [
          Action::SetTimer { token: 1, ms: 1000 },
          Action::SetTimer {
            token: 2,
            ms: 15000
          }
        ]
      );
      c.on_upstream_ready(1);
      let a = c.on_upstream_data(1, SWITCH, false);
      assert_eq!(timers(&a), [Action::CancelTimer(2), Action::CancelTimer(1)]);

      let (mut c, _) = upgrading(route_to("backend"));
      c.on_downstream_data(WS, false);
      let t = text(&c.on_timer(1));
      assert_eq!(t[0], "UPCLOSE1");
      assert!(
        t[1].starts_with("DOWN:HTTP/1.1 504 Gateway Timeout\r\n"),
        "{t:?}"
      );
    }

    #[test]
    fn a_websocket_handshake_is_retried_with_what_it_held() {
      let rc = retry_routes("5xx", |_| {});
      let (mut c, _) = connection_with_settings(Behavior::Pass, rc, websocket_enabled());
      let mut request = WS.to_vec();
      request.extend_from_slice(b"early");
      let up = send(&mut c, &request, 1);
      assert!(!up[0].ends_with("early"), "{up:?}");
      let a = c.on_upstream_data(
        1,
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(text(&a), vec!["UPCLOSE1"]);
      let token = timers(&a)
        .iter()
        .find_map(|t| match t {
          Action::SetTimer { token, .. } => Some(*token),
          _ => None,
        })
        .unwrap();
      assert_eq!(text(&c.on_timer(token)), vec!["CONNECT2:backend"]);
      let up = text(&c.on_upstream_ready(2));
      assert!(up[0].starts_with("UP2:GET /ws HTTP/1.1\r\n"), "{up:?}");
      assert!(!up[0].ends_with("early"), "{up:?}");
      assert_eq!(text(&c.on_upstream_data(2, SWITCH, false))[0], "UP2:early");
    }

    #[test]
    fn a_generated_websocket_key_must_be_answered() {
      let (mut c, _) = upgrading(route_to("backend"));
      let up = send(
        &mut c,
        b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n",
        1,
      );
      assert!(
        up[0].ends_with("\r\nsec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"),
        "{up:?}"
      );
      let t = text(&c.on_upstream_data(1, SWITCH, false));
      assert!(
        t[0].starts_with("DOWN:HTTP/1.1 502 Bad Gateway\r\n"),
        "{t:?}"
      );
    }

    #[test]
    fn a_direct_response_to_an_accepted_upgrade_closes_the_connection() {
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].routes[0].action = Some(
        envoy_types::pb::envoy::config::route::v3::route::Action::DirectResponse(crate::with(
          |d: &mut envoy_types::pb::envoy::config::route::v3::DirectResponseAction| d.status = 200,
        )),
      );
      let (mut c, _) = upgrading(rc.clone());
      assert_eq!(
        text(&c.on_downstream_data(WS, false)),
        vec![
          "DOWN:HTTP/1.1 200 OK\r\ndate: DATE\r\nserver: envoy\r\nconnection: \
           close\r\ncontent-length: 0\r\n\r\n",
          "CLOSE_DELAYED"
        ]
      );
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      assert!(text(&c.on_downstream_data(WS, false))[0].starts_with("DOWN:HTTP/1.1 403 "));
    }
  }

  mod upstream_stream_duration {
    use super::*;

    const LIMITED: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: \
      10.0.0.1\r\nx-envoy-upstream-stream-duration-ms: 300\r\n\r\n";

    /// A connection whose requests are internal, so that they keep their Envoy headers.
    fn connection(behavior: Behavior) -> (Connection, Arc<Mutex<Vec<String>>>) {
      let mut settings = test_settings();
      settings.headers.internal_addresses = Some(Default::default());
      connection_with_settings(behavior, route_to("backend"), settings)
    }

    fn duration_timer(actions: &[Action]) -> Option<u64> {
      actions.iter().find_map(|a| match a {
        Action::SetTimer { token, ms: 300 } => Some(*token),
        _ => None,
      })
    }

    #[test]
    fn each_try_is_limited_from_its_connection() {
      let (mut c, _) = connection(Behavior::Pass);
      assert_eq!(
        text(&c.on_downstream_data(LIMITED, false)),
        vec!["CONNECT1:backend"]
      );
      let ready = c.on_upstream_ready(1);
      let up = text(&ready);
      assert!(
        !up[0].contains("stream-duration"),
        "the header is consumed: {up:?}"
      );
      let token = duration_timer(&ready).expect("armed with the connection");
      let t = text(&c.on_timer(token));
      assert_eq!(t[0], "UPCLOSE1");
      assert!(
        t[1].starts_with("DOWN:HTTP/1.1 504 Gateway Timeout\r\n"),
        "{t:?}"
      );
      assert!(
        t[1].ends_with("upstream max stream duration reached"),
        "{t:?}"
      );
    }

    #[test]
    fn a_cluster_s_max_stream_duration_limits_a_request_without_the_header() {
      use crate::downstream::UpstreamHttpOptions;
      const PLAIN: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
      const ZERO: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: \
        10.0.0.1\r\nx-envoy-upstream-stream-duration-ms: 0\r\n\r\n";
      let armed = |request: &[u8], limit: u64| {
        let (mut c, _) = connection(Behavior::Pass);
        let mut d = crate::downstream::tests::FakeConnection::default();
        d.upstream_http_options.insert(
          "backend".to_string(),
          UpstreamHttpOptions {
            max_stream_duration_ms: limit,
            ..Default::default()
          },
        );
        crate::downstream::scoped(&mut d, || {
          c.on_downstream_data(request, false);
          c.on_upstream_ready(1)
        })
        .iter()
        .any(|a| matches!(a, Action::SetTimer { ms: 1500, .. }))
      };
      assert!(armed(PLAIN, 1500));
      assert!(!armed(PLAIN, 0));
      // The header, even zero, replaces the cluster's limit.
      assert!(!armed(ZERO, 1500));
      assert!(!armed(LIMITED, 1500));
    }

    #[test]
    fn an_incomplete_request_gets_a_408_and_a_started_response_a_reset() {
      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\ncontent-length: \
          4\r\nx-envoy-upstream-stream-duration-ms: 300\r\n\r\nbo",
        false,
      );
      let token = duration_timer(&c.on_upstream_ready(1)).unwrap();
      let t = text(&c.on_timer(token));
      assert!(
        t[1].starts_with("DOWN:HTTP/1.1 408 Request Timeout\r\n"),
        "{t:?}"
      );

      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(LIMITED, false);
      let token = duration_timer(&c.on_upstream_ready(1)).unwrap();
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
      assert_eq!(text(&c.on_timer(token)), vec!["UPCLOSE1", "CLOSE_DELAYED"]);
    }

    #[test]
    fn the_timer_stops_with_the_try_and_bad_values_are_ignored() {
      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(LIMITED, false);
      let token = duration_timer(&c.on_upstream_ready(1)).unwrap();
      let done = c.on_upstream_data(1, OK, false);
      assert!(done.contains(&Action::CancelTimer(token)), "{done:?}");

      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(
        b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\n\
          x-envoy-upstream-stream-duration-ms: x\r\n\r\n",
        false,
      );
      let ready = c.on_upstream_ready(1);
      assert!(!text(&ready)[0].contains("stream-duration"), "{ready:?}");
      assert!(timers(&ready).is_empty(), "{ready:?}");
    }
  }

  mod callouts {
    use super::*;

    fn calling_out(extra: &str) -> (Connection, Arc<Mutex<Vec<String>>>, Vec<String>) {
      let (mut c, log) = connection(Behavior::Callout);
      let request = format!("GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\n{extra}\r\n");
      let t = text(&c.on_downstream_data(request.as_bytes(), false));
      (c, log, t)
    }

    fn logged(log: &Arc<Mutex<Vec<String>>>, prefix: &str) -> Vec<String> {
      log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with(prefix))
        .cloned()
        .collect()
    }

    #[test]
    fn a_callout_goes_on_its_own_connection_and_its_response_goes_to_the_filter() {
      let (mut c, log, t) = calling_out("");
      assert_eq!(t, vec!["CONNECT1:auth"]);
      assert_eq!(logged(&log, "callout("), vec!["callout(Ok(1))"]);
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec!["UP1:GET /check HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\n\r\n"]
      );
      let t =
        text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false));
      assert_eq!(t, vec!["RELEASE1", "CONNECT2:backend"]);
      assert_eq!(
        logged(&log, "callout_done"),
        vec!["callout_done(1, 200 ok)"]
      );
      c.on_upstream_ready(2);
      let t = text(&c.on_upstream_data(2, OK, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK"), "{t:?}");
    }

    #[test]
    fn a_callout_can_leave_out_the_envoy_headers() {
      for (extra, internal, xff) in [
        (
          "",
          "x-envoy-internal: true\r\n",
          "x-forwarded-for: 10.0.0.2\r\n",
        ),
        (
          "x-callout-skip-xff: 1\r\n",
          "x-envoy-internal: true\r\n",
          "",
        ),
        (
          "x-callout-skip-internal: 1\r\n",
          "",
          "x-forwarded-for: 10.0.0.2\r\n",
        ),
      ] {
        let (mut c, _) = connection(Behavior::Callout);
        c.set_downstream(DownstreamConnection {
          remote: Some("10.0.0.1:1234".parse().unwrap()),
          local: Some("10.0.0.2:80".parse().unwrap()),
          ..DownstreamConnection::default()
        });
        let request = format!("GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\n{extra}\r\n");
        c.on_downstream_data(request.as_bytes(), false);
        assert_eq!(
          text(&c.on_upstream_ready(1)),
          vec![format!(
            "UP1:GET /check HTTP/1.1\r\nhost: auth\r\n{internal}{xff}\r\n"
          )]
        );
      }
    }

    #[test]
    fn a_callout_response_carries_the_upstream_service_time() {
      let (mut c, log, _) = calling_out("");
      c.on_upstream_ready(1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\nx-a: 1\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(
        logged(&log, "callout_headers"),
        vec![
          "callout_headers([\":status\", \"x-a\", \"content-length\", \
           \"x-envoy-upstream-service-time\"])"
        ]
      );
    }

    #[test]
    fn a_callout_whose_connection_fails_gets_the_router_reply() {
      let (mut c, log, _) = calling_out("");
      let t = text(&c.on_upstream_failure(
        1,
        UpstreamFailure::RemoteConnectionFailure,
        "delayed connect error: 111",
      ));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 403 Forbidden"), "{t:?}");
      assert!(!t.iter().any(|a| a.contains("UPCLOSE1")), "{t:?}");
      assert_eq!(
        logged(&log, "callout_done"),
        vec![
          "callout_done(1, 503 upstream connect error or disconnect/reset before headers. reset \
           reason: remote connection failure)"
        ]
      );
    }

    #[test]
    fn an_overflowing_callout_is_marked_overloaded() {
      let (mut c, log, _) = calling_out("");
      c.on_upstream_failure(1, UpstreamFailure::Overflow, "");
      assert_eq!(
        logged(&log, "callout_done"),
        vec![
          "callout_done(1, 503 upstream connect error or disconnect/reset before headers. reset \
           reason: overflow)"
        ]
      );
    }

    #[test]
    fn a_callout_times_out_with_a_504_before_its_response_and_a_reset_after() {
      let (mut c, log, actions) = calling_out_actions("x-callout-timeout: 50\r\n");
      let token = actions
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 50 } => Some(*token),
          _ => None,
        })
        .unwrap();
      let t = text(&c.on_timer(token));
      assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
      assert_eq!(
        logged(&log, "callout_done"),
        vec!["callout_done(1, 504 upstream request timeout)"]
      );

      let (mut c, log, actions) = calling_out_actions("x-callout-timeout: 50\r\n");
      let token = actions
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 50 } => Some(*token),
          _ => None,
        })
        .unwrap();
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      let t = text(&c.on_timer(token));
      assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
      assert_eq!(logged(&log, "callout_done"), vec!["callout_done(1, Reset)"]);
    }

    #[test]
    fn outliers_get_the_results_of_a_callout() {
      let (mut c, ..) = calling_out("");
      assert_eq!(outliers(&c.on_upstream_ready(1)), ["1:ConnectSuccess:0"]);
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      assert_eq!(outliers(&a), ["1:RequestFailed:503"]);

      let (mut c, ..) = calling_out("");
      c.on_upstream_ready(1);
      assert_eq!(outliers(&c.on_upstream_close(1)), ["1:ConnectFailed:0"]);

      let (mut c, ..) = calling_out("");
      c.on_upstream_ready(1);
      let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
      assert_eq!(outliers(&a), ["1:RequestSuccess:200"]);
      assert_eq!(outliers(&c.on_upstream_close(1)), ["1:ConnectFailed:0"]);

      for (failure, expected) in [
        (UpstreamFailure::Timeout, vec!["1:ConnectFailed:0"]),
        (UpstreamFailure::Overflow, vec![]),
        (UpstreamFailure::NoHealthyUpstream, vec![]),
      ] {
        let (mut c, ..) = calling_out("");
        assert_eq!(
          outliers(&c.on_upstream_failure(1, failure, "")),
          expected,
          "{failure:?}"
        );
      }
    }

    #[test]
    fn outliers_get_the_timeout_of_a_callout_that_awaits_its_response() {
      let timed_out = |ready: bool, response: &[u8]| {
        let (mut c, _, actions) = calling_out_actions("x-callout-timeout: 50\r\n");
        let token = actions
          .iter()
          .find_map(|a| match a {
            Action::SetTimer { token, ms: 50 } => Some(*token),
            _ => None,
          })
          .unwrap();
        if ready {
          c.on_upstream_ready(1);
          c.on_upstream_data(1, response, false);
        }
        outliers(&c.on_timer(token))
      };
      assert_eq!(timed_out(true, b""), ["1:Timeout:504"]);
      assert_eq!(timed_out(false, b""), Vec::<String>::new());
      assert_eq!(
        timed_out(true, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab"),
        Vec::<String>::new()
      );
    }

    fn calling_out_actions(extra: &str) -> (Connection, Arc<Mutex<Vec<String>>>, Vec<Action>) {
      let (mut c, log) = connection(Behavior::Callout);
      let request = format!("GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\n{extra}\r\n");
      let actions = c.on_downstream_data(request.as_bytes(), false);
      (c, log, actions)
    }

    #[test]
    fn a_callout_closed_before_or_during_its_response() {
      let (mut c, log, _) = calling_out("");
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_close(1));
      assert!(!t.iter().any(|a| a.contains("UPCLOSE1")), "{t:?}");
      assert_eq!(
        logged(&log, "callout_done"),
        vec![
          "callout_done(1, 503 upstream connect error or disconnect/reset before headers. reset \
           reason: connection termination)"
        ]
      );

      let (mut c, log, _) = calling_out("");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      c.on_upstream_close(1);
      assert_eq!(logged(&log, "callout_done"), vec!["callout_done(1, Reset)"]);

      let (mut c, log, _) = calling_out("");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\n\r\nuntil close", false);
      let t = text(&c.on_upstream_close(1));
      assert_eq!(t, vec!["CONNECT2:backend"]);
      assert_eq!(
        logged(&log, "callout_done"),
        vec!["callout_done(1, 200 until close)"]
      );
    }

    #[test]
    fn a_callout_with_a_bad_response_gets_a_502() {
      let (mut c, log, _) = calling_out("");
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(1, b"garbage\r\n\r\n", false));
      assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
      assert_eq!(
        logged(&log, "callout_done"),
        vec![
          "callout_done(1, 502 upstream connect error or disconnect/reset before headers. reset \
           reason: protocol error)"
        ]
      );
    }

    #[test]
    fn a_callout_without_required_headers_is_not_sent() {
      let (mut c, log) = connection(Behavior::Callout);
      let t = text(&c.on_downstream_data(
        b"GET / HTTP/1.1\r\nhost: h\r\nx-callout: missing\r\n\r\n",
        false,
      ));
      assert_eq!(t, vec!["CONNECT1:backend"]);
      assert_eq!(
        logged(&log, "callout("),
        vec!["callout(Err(MissingRequiredHeaders))"]
      );
    }

    #[test]
    fn callouts_end_with_their_stream_without_results() {
      let (mut c, log, _) = calling_out("");
      c.on_upstream_ready(1);
      let t = text(&c.on_close());
      assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
      assert!(
        text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false))
          .is_empty()
      );
      assert!(logged(&log, "callout_done").is_empty());
    }
  }

  mod http_streams {
    use super::*;

    fn streaming(extra: &str) -> (Connection, Arc<Mutex<Vec<String>>>, Vec<Action>) {
      let (mut c, log) = connection(Behavior::Stream);
      let request = format!("GET / HTTP/1.1\r\nhost: h\r\nx-stream: /s\r\n{extra}\r\n");
      let actions = c.on_downstream_data(request.as_bytes(), false);
      (c, log, actions)
    }

    fn logged(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
      log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("stream") || l.starts_with("sent"))
        .cloned()
        .collect()
    }

    fn timer(actions: &[Action], ms: u64) -> Option<u64> {
      actions.iter().find_map(|a| match a {
        Action::SetTimer { token, ms: m } if *m == ms => Some(*token),
        _ => None,
      })
    }

    #[test]
    fn a_stream_goes_on_its_own_connection_and_its_response_goes_to_the_filter_as_it_comes() {
      let (mut c, log, actions) = streaming("");
      assert_eq!(text(&actions), vec!["CONNECT1:auth"]);
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec!["UP1:GET /s HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\n\r\n"]
      );
      let t = text(&c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n",
        false,
      ));
      assert!(t.is_empty(), "{t:?}");
      let t = text(&c.on_upstream_data(1, b"2\r\nde\r\n0\r\n\r\n", false));
      assert_eq!(t, vec!["RELEASE1", "CONNECT2:backend"]);
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "stream_headers(1, 200, false, [\":status\", \"transfer-encoding\", \
           \"x-envoy-upstream-service-time\"])",
          "stream_data(1, abc, false)",
          "stream_data(1, de, false)",
          "stream_data(1, , true)",
          "stream_complete(1, false)",
        ]
      );
    }

    #[test]
    fn a_stream_sends_its_request_as_the_filter_does_until_it_ends() {
      let (mut c, log, actions) =
        streaming("x-stream-open: send\r\nx-stream-timeout: 50\r\nx-stream-late: 1\r\n");
      let token = timer(&actions, 50).unwrap();
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec![
          "UP1:POST /s HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: \
           true\r\nx-envoy-expected-rq-timeout-ms: 50\r\ntransfer-encoding: \
           chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n"
        ]
      );
      let actions = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      assert_eq!(text(&actions), vec!["RELEASE1", "CONNECT2:backend"]);
      assert!(
        timers(&actions)
          .iter()
          .any(|a| matches!(a, Action::CancelTimer(t) if *t == token)),
        "{actions:?}"
      );
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "sent(true, true)",
          "stream_headers(1, 200, false, [\":status\", \"content-length\", \
           \"x-envoy-upstream-service-time\"])",
          "sent_late(true)",
          "stream_data(1, ok, false)",
          "stream_data(1, , true)",
          "stream_complete(1, false)",
        ]
      );
    }

    #[test]
    fn a_stream_still_sending_has_no_timeout_and_its_connection_closes_with_the_response() {
      let (mut c, log, actions) = streaming("x-stream-open: hold\r\nx-stream-timeout: 50\r\n");
      assert!(timer(&actions, 50).is_none(), "{actions:?}");
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        vec![
          "UP1:POST /s HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: \
           true\r\nx-envoy-expected-rq-timeout-ms: 50\r\ntransfer-encoding: chunked\r\n\r\n"
        ]
      );
      let t = text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false));
      assert_eq!(t, vec!["UPCLOSE1", "CONNECT2:backend"]);
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "stream_headers(1, 200, true, [\":status\", \"content-length\"])",
          "stream_complete(1, false)",
        ]
      );
    }

    #[test]
    fn what_a_stream_sends_once_its_connection_is_ready_goes_at_once_and_starts_its_timeout() {
      let (mut c, log, actions) =
        streaming("x-stream-open: hold\r\nx-stream-timeout: 50\r\nx-stream-late: 1\r\n");
      assert!(timer(&actions, 50).is_none(), "{actions:?}");
      c.on_upstream_ready(1);
      let actions = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n", false);
      assert_eq!(text(&actions), vec!["UP1:4\r\nlate\r\n0\r\n\r\n"]);
      assert!(timer(&actions, 50).is_some(), "{actions:?}");
      let t = text(&c.on_upstream_data(1, b"ok", false));
      assert_eq!(t, vec!["RELEASE1", "CONNECT2:backend"]);
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "stream_headers(1, 200, false, [\":status\", \"content-length\"])",
          "sent_late(true)",
          "stream_data(1, ok, false)",
          "stream_data(1, , true)",
          "stream_complete(1, false)",
        ]
      );
    }

    #[test]
    fn a_stream_its_filter_hands_over_outlives_the_request_until_its_timer() {
      let (mut c, log, actions) = streaming("x-stream-open: hold\r\nx-stream-detach: 300\r\n");
      assert_eq!(text(&actions), vec!["CONNECT1:backend", "CONNECT2:auth"]);
      c.on_upstream_ready(1);
      let actions = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      // The response is out and the request complete, but the stream's connection is not let go.
      let t = text(&actions);
      assert!(
        t.iter().any(|t| t.starts_with("DOWN:HTTP/1.1 200 OK")),
        "{t:?}"
      );
      assert!(!t.iter().any(|t| t.ends_with("2")), "{t:?}");
      let token = timer(&actions, 300).unwrap();
      // What the filter sent goes once the connection is ready, what it sent in the hooks of the
      // response that completed the request included.
      assert_eq!(
        text(&c.on_upstream_ready(2)),
        vec![
          "UP2:POST /s HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\ntransfer-encoding: \
           chunked\r\n\r\n1\r\nr\r\n"
        ]
      );
      // The timer ends the request and closes the stream.
      assert_eq!(text(&c.on_timer(token)), vec!["UP2:0\r\n\r\n", "UPCLOSE2"]);
      assert_eq!(
        logged(&log),
        vec!["stream(Ok(1))", "stream_detached(true, false, false)"]
      );
    }

    #[test]
    fn a_stream_handed_over_ends_with_its_response_and_tells_no_one() {
      let (mut c, log, _) = streaming("x-stream-open: hold\r\nx-stream-detach: 300\r\n");
      c.on_upstream_ready(1);
      let actions = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      let token = timer(&actions, 300).unwrap();
      c.on_upstream_ready(2);
      // The response ends the stream, whose request did not end, so its connection closes.
      let actions = c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
      assert_eq!(text(&actions), vec!["UPCLOSE2"]);
      assert!(
        timers(&actions)
          .iter()
          .any(|a| matches!(a, Action::CancelTimer(t) if *t == token)),
        "{actions:?}"
      );
      assert!(text(&c.on_timer(token)).is_empty());
      assert_eq!(
        logged(&log),
        vec!["stream(Ok(1))", "stream_detached(true, false, false)"]
      );
    }

    #[test]
    fn a_stream_handed_over_ends_with_the_downstream_connection() {
      let (mut c, ..) = streaming("x-stream-open: hold\r\nx-stream-detach: 300\r\n");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      let t = text(&c.on_close_event(false));
      assert!(t.contains(&"UPCLOSE2".to_string()), "{t:?}");
    }

    #[test]
    fn a_stream_the_filter_resets_is_reported_once_its_hook_returns() {
      let (_, log, actions) = streaming("x-stream-reset: start\r\n");
      let t = text(&actions);
      assert_eq!(t[.. 2], ["CONNECT1:auth", "UPCLOSE1"], "{t:?}");
      assert!(t[2].starts_with("DOWN:HTTP/1.1 403 Forbidden"), "{t:?}");
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "sent_after_reset(false)",
          "stream_reset(1)"
        ]
      );

      let (mut c, log, _) = streaming("x-stream-reset: headers\r\n");
      c.on_upstream_ready(1);
      let t =
        text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false));
      assert_eq!(t[0], "UPCLOSE1", "{t:?}");
      assert!(t[1].starts_with("DOWN:HTTP/1.1 403 Forbidden"), "{t:?}");
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "stream_headers(1, 200, false, [\":status\", \"content-length\", \
           \"x-envoy-upstream-service-time\"])",
          "stream_reset(1)",
        ]
      );
    }

    #[test]
    fn a_stream_whose_connection_fails_gets_the_router_reply_as_a_response() {
      let (mut c, log, _) = streaming("");
      let t = text(&c.on_upstream_failure(1, UpstreamFailure::Overflow, ""));
      assert_eq!(t, vec!["CONNECT2:backend"]);
      assert_eq!(
        logged(&log),
        vec![
          "stream(Ok(1))",
          "stream_headers(1, 503, false, [\":status\", \"x-envoy-overloaded\", \
           \"content-length\", \"content-type\"])",
          "stream_data(1, upstream connect error or disconnect/reset before headers. reset \
           reason: overflow, true)",
          "stream_complete(1, false)",
        ]
      );
    }

    #[test]
    fn a_stream_times_out_with_a_504_before_its_response_and_a_reset_after() {
      let (mut c, log, actions) = streaming("x-stream-timeout: 50\r\n");
      let t = text(&c.on_timer(timer(&actions, 50).unwrap()));
      assert_eq!(t[.. 2], ["UPCLOSE1", "CONNECT2:backend"], "{t:?}");
      assert_eq!(
        logged(&log)[1 ..],
        [
          "stream_headers(1, 504, false, [\":status\", \"content-length\", \"content-type\"])",
          "stream_data(1, upstream request timeout, true)",
          "stream_complete(1, false)",
        ]
      );

      let (mut c, log, actions) = streaming("x-stream-timeout: 50\r\n");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      let t = text(&c.on_timer(timer(&actions, 50).unwrap()));
      assert_eq!(t[0], "UPCLOSE1", "{t:?}");
      assert_eq!(
        logged(&log)[2 ..],
        ["stream_data(1, ab, false)", "stream_reset(1)"]
      );
    }

    #[test]
    fn a_stream_s_details_say_who_answered() {
      let details = |log: &Arc<Mutex<Vec<String>>>| -> Vec<String> {
        logged(log)
          .into_iter()
          .filter(|l| l.starts_with("stream_details"))
          .collect()
      };
      let (mut c, log, _) = streaming("x-stream-details: 1\r\n");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      c.on_upstream_close(1);
      assert_eq!(
        details(&log),
        [
          "stream_details(1, Some(\"via_upstream\"))",
          "stream_details(1, \
           Some(\"upstream_reset_after_response_started{connection_termination}\"))",
        ]
      );

      let (mut c, log, _) = streaming("x-stream-details: 1\r\n");
      c.on_upstream_failure(1, UpstreamFailure::Overflow, "");
      assert_eq!(
        details(&log),
        ["stream_details(1, Some(\"upstream_reset_before_response_started{overflow}\"))"]
      );

      let (mut c, log, actions) = streaming("x-stream-details: 1\r\nx-stream-timeout: 50\r\n");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      c.on_timer(timer(&actions, 50).unwrap());
      assert_eq!(
        details(&log)[1 ..],
        ["stream_details(1, Some(\"response_timeout\"))"]
      );
    }

    #[test]
    fn a_stream_closed_before_or_during_its_response() {
      let (mut c, log, _) = streaming("");
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_close(1));
      assert!(!t.iter().any(|a| a.contains("UPCLOSE1")), "{t:?}");
      assert_eq!(
        logged(&log)[1 ..],
        [
          "stream_headers(1, 503, false, [\":status\", \"content-length\", \"content-type\"])",
          "stream_data(1, upstream connect error or disconnect/reset before headers. reset \
           reason: connection termination, true)",
          "stream_complete(1, false)",
        ]
      );

      let (mut c, log, _) = streaming("");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      let t = text(&c.on_upstream_close(1));
      assert!(!t.iter().any(|a| a.contains("UPCLOSE1")), "{t:?}");
      assert_eq!(
        logged(&log)[2 ..],
        ["stream_data(1, ab, false)", "stream_reset(1)"]
      );

      let (mut c, log, _) = streaming("");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\n\r\nuntil", false);
      c.on_upstream_close(1);
      assert_eq!(
        logged(&log)[2 ..],
        [
          "stream_data(1, until, false)",
          "stream_data(1, , true)",
          "stream_complete(1, false)"
        ]
      );
    }

    #[test]
    fn streams_that_cannot_start_and_streams_that_end_with_their_stream() {
      let (mut c, log) = connection(Behavior::Stream);
      let t =
        text(&c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\nx-stream: /s\r\n\r\n", false));
      assert_eq!(t, vec!["CONNECT1:auth"]);
      c.on_upstream_ready(1);
      let t = text(&c.on_close());
      assert!(t.contains(&"UPCLOSE1".to_string()), "{t:?}");
      assert!(
        text(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false))
          .is_empty()
      );
      assert_eq!(logged(&log), vec!["stream(Ok(1))"]);
    }
  }

  mod mirror {
    use super::*;
    use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;

    fn mirrored(
      f: impl FnOnce(&mut envoy_types::pb::envoy::config::route::v3::RouteAction),
    ) -> (Connection, Arc<Mutex<Vec<String>>>) {
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
        f(a);
      });
      connection_with_routes(Behavior::Pass, rc)
    }

    #[test]
    fn a_mirror_goes_on_its_own_connection_and_its_response_is_dropped() {
      let (mut c, _) = mirrored(|_| {});
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        vec!["CONNECT1:backend", "CONNECT2:mirror"]
      );
      let up = text(&c.on_upstream_ready(2));
      assert_eq!(up.len(), 1, "{up:?}");
      assert!(
        up[0].starts_with("UP2:GET / HTTP/1.1\r\nhost: h-shadow\r\n"),
        "{up:?}"
      );
      assert!(
        up[0]
          .ends_with("\r\nx-envoy-expected-rq-timeout-ms: 15000\r\nx-envoy-internal: true\r\n\r\n"),
        "{up:?}"
      );
      assert_eq!(
        timers(&c.on_upstream_data(2, OK, false)).len(),
        1,
        "the mirror's timer stops"
      );
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(1, OK, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK"), "{t:?}");
      assert_eq!(
        text(&c.on_upstream_data(2, OK, false)),
        Vec::<String>::new()
      );
    }

    #[test]
    fn a_mirror_outlives_the_stream_and_releases_its_connection() {
      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      c.on_upstream_ready(2);
      let t = text(&c.on_upstream_data(1, OK, false));
      assert_eq!(t.last().map(String::as_str), Some("RELEASE1"), "{t:?}");
      assert_eq!(text(&c.on_upstream_data(2, OK, false)), vec!["RELEASE2"]);
    }

    #[test]
    fn the_request_body_streams_to_the_mirror() {
      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
        false,
      );
      c.on_upstream_pending(1);
      let up = text(&c.on_upstream_ready(2));
      assert!(
        up[0].ends_with("transfer-encoding: chunked\r\n\r\n"),
        "{up:?}"
      );
      let up = text(&c.on_downstream_data(b"4\r\nbody\r\n0\r\n\r\n", false));
      assert!(
        up.contains(&"UP2:4\r\nbody\r\n0\r\n\r\n".to_string()),
        "{up:?}"
      );
    }

    #[test]
    fn a_mirror_still_streaming_is_cancelled_with_the_stream() {
      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbo",
        false,
      );
      c.on_upstream_ready(1);
      c.on_upstream_ready(2);
      let t = text(&c.on_upstream_data(1, OK, false));
      assert!(t.contains(&"UPCLOSE2".to_string()), "{t:?}");
    }

    #[test]
    fn a_mirror_times_out_with_the_route_timeout() {
      let (mut c, _) = mirrored(|a| a.timeout = duration(300));
      let actions = c.on_downstream_data(GET, false);
      // The mirror's timer comes before the route timer.
      let token = actions
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 300 } => Some(*token),
          _ => None,
        })
        .unwrap();
      c.on_upstream_ready(2);
      assert_eq!(text(&c.on_timer(token)), vec!["UPCLOSE2"]);
      assert_eq!(
        text(&c.on_upstream_data(2, OK, false)),
        Vec::<String>::new()
      );
    }

    #[test]
    fn outliers_get_the_results_of_a_mirror() {
      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(GET, false);
      assert_eq!(outliers(&c.on_upstream_ready(2)), ["2:ConnectSuccess:0"]);
      assert_eq!(
        outliers(&c.on_upstream_data(2, UNAVAILABLE, false)),
        ["2:RequestFailed:503"]
      );

      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      assert_eq!(outliers(&c.on_upstream_close(2)), ["2:ConnectFailed:0"]);

      for (failure, expected) in [
        (
          UpstreamFailure::RemoteConnectionFailure,
          vec!["2:ConnectFailed:0"],
        ),
        (UpstreamFailure::Overflow, vec![]),
      ] {
        let (mut c, _) = mirrored(|_| {});
        c.on_downstream_data(GET, false);
        assert_eq!(
          outliers(&c.on_upstream_failure(2, failure, "")),
          expected,
          "{failure:?}"
        );
      }
    }

    #[test]
    fn outliers_get_the_timeout_of_a_mirror_that_awaits_its_response() {
      let timed_out = |ready: bool, response: &[u8]| {
        let (mut c, _) = mirrored(|a| a.timeout = duration(300));
        let actions = c.on_downstream_data(GET, false);
        let token = actions
          .iter()
          .find_map(|a| match a {
            Action::SetTimer { token, ms: 300 } => Some(*token),
            _ => None,
          })
          .unwrap();
        if ready {
          c.on_upstream_ready(2);
          c.on_upstream_data(2, response, false);
        }
        outliers(&c.on_timer(token))
      };
      assert_eq!(timed_out(true, b""), ["2:Timeout:504"]);
      assert_eq!(timed_out(false, b""), Vec::<String>::new());
      assert_eq!(
        timed_out(true, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab"),
        Vec::<String>::new()
      );
    }

    #[test]
    fn a_mirror_that_cannot_connect_or_is_not_sampled_changes_nothing() {
      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(GET, false);
      assert!(text(&c.on_upstream_failure(2, UpstreamFailure::ClusterNotFound, "")).is_empty());
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(1, OK, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK"), "{t:?}");

      let (mut c, _) =
        mirrored(|a| a.request_mirror_policies[0].runtime_fraction = Some(Default::default()));
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        vec!["CONNECT1:backend"]
      );
    }

    #[test]
    fn mirrors_end_with_the_downstream_connection() {
      let (mut c, _) = mirrored(|_| {});
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      assert_eq!(text(&c.on_close()), vec!["UPCLOSE1", "UPCLOSE2"]);
    }
  }

  mod scoped_routes {
    use super::*;
    use crate::router::scoped::{
      Extract,
      HeaderValueExtractor,
      ScopeConfig,
      ScopedRoutesConfig,
      Scopes,
    };
    use envoy_types::pb::envoy::config::route::v3::RouteConfiguration;

    /// Sets `x-scope` to the value of `x-scope-to` and clears the route cache.
    struct Rescope;

    impl HttpFilterFactory for Rescope {
      fn create(&self) -> Box<dyn HttpFilter> {
        Box::new(Rescope)
      }
    }

    impl HttpFilter for Rescope {
      fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
        let headers = cb.headers_mut(HeaderKind::RequestHeaders).unwrap();
        if let Some(to) = headers.get(b"x-scope-to").map(<[u8]>::to_vec) {
          headers.set_in_place(b"x-scope", &to);
          headers.remove(b"x-scope-to");
          cb.clear_route_cache();
        }
        HeadersStatus::Continue
      }
    }

    fn scope(name: &str, key: &str, routes: RouteConfiguration) -> ScopeConfig {
      ScopeConfig {
        name: name.to_string(),
        key: vec![key.to_string()],
        route_configuration: routes,
      }
    }

    fn connection(key: HeaderValueExtractor, scopes: Vec<ScopeConfig>) -> Connection {
      let config = ScopedRoutesConfig {
        key: vec![key],
        scopes,
      };
      Connection::new(Arc::new(Shared {
        settings: test_settings(),
        routes: Routes::scoped(Scopes::new(&config).unwrap()),
        filters: vec![ConfiguredFilter {
          name: "rescope".into(),
          disabled: false,
          factory: Box::new(Rescope),
        }],
        upgrade_filters: Vec::new(),
        numbers: Default::default(),
        env: Arc::new(FixedEnvironment {
          millis: AtomicU64::new(100),
          mono: Arc::new(AtomicU64::new(0)),
        }),
      }))
    }

    /// Scopes `a` and `b` for the `s` element of `x-scope`, as in `x-scope: t=1;s=b`.
    fn two_scopes() -> Connection {
      connection(
        HeaderValueExtractor {
          name: "x-scope".to_string(),
          element_separator: ";".to_string(),
          extract: Extract::Element {
            separator: "=".to_string(),
            key: "s".to_string(),
          },
        },
        vec![
          scope("a", "a", route_to("ca")),
          scope("b", "b", route_to("cb")),
        ],
      )
    }

    fn get(headers: &str) -> Vec<u8> {
      format!("GET / HTTP/1.1\r\nhost: h\r\n{headers}\r\n").into_bytes()
    }

    fn not_found(t: &[String]) -> bool {
      t[0].starts_with("DOWN:HTTP/1.1 404 Not Found\r\n")
    }

    #[test]
    fn the_scope_key_picks_the_route_configuration() {
      for (scope, cluster) in [("s=a", "ca"), ("t=1;s=b", "cb"), ("s=b;s=a", "cb")] {
        let mut c = two_scopes();
        assert_eq!(
          text(&c.on_downstream_data(&get(&format!("x-scope: {scope}\r\n")), false)),
          vec![format!("CONNECT1:{cluster}")],
          "{scope}"
        );
      }
    }

    #[test]
    fn a_request_whose_key_picks_no_scope_has_no_route() {
      for headers in ["", "x-scope: s=c\r\n", "x-scope: t=a\r\n"] {
        let mut c = two_scopes();
        let t = text(&c.on_downstream_data(&get(headers), false));
        assert!(not_found(&t), "{headers}: {t:?}");
      }
    }

    #[test]
    fn clearing_the_route_cache_picks_the_scope_again() {
      let mut c = two_scopes();
      assert_eq!(
        text(&c.on_downstream_data(&get("x-scope: s=a\r\nx-scope-to: s=b\r\n"), false)),
        vec!["CONNECT1:cb"]
      );
      let mut c = two_scopes();
      let t = text(&c.on_downstream_data(&get("x-scope-to: s=a\r\n"), false));
      assert_eq!(t, vec!["CONNECT1:ca"]);
      let mut c = two_scopes();
      let t = text(&c.on_downstream_data(&get("x-scope: s=a\r\nx-scope-to: s=c\r\n"), false));
      assert!(not_found(&t), "{t:?}");
    }

    /// Scopes for `:authority`: `h` follows redirects to `backend`, `other.example.com` goes to
    /// `other`.
    fn by_authority() -> Connection {
      connection(
        HeaderValueExtractor {
          name: ":authority".to_string(),
          element_separator: String::new(),
          extract: Extract::Index(0),
        },
        vec![
          scope(
            "h",
            "h",
            routes_with(|a| a.internal_redirect_policy = Some(Default::default())),
          ),
          scope("other", "other.example.com", route_to("other")),
        ],
      )
    }

    const POST: &[u8] = b"POST /first HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody";

    fn found(location: &str) -> Vec<u8> {
      format!("HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n")
        .into_bytes()
    }

    #[test]
    fn an_internal_redirect_takes_the_route_of_the_scope_of_its_target() {
      let mut c = by_authority();
      assert_eq!(
        text(&c.on_downstream_data(POST, false)),
        vec!["CONNECT1:backend"]
      );
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(1, &found("http://other.example.com/next"), false));
      assert_eq!(t.last().unwrap(), "CONNECT2:other", "{t:?}");
      let up = text(&c.on_upstream_ready(2));
      assert!(
        up[0].starts_with("UP2:POST /next HTTP/1.1\r\nhost: other.example.com\r\n"),
        "{up:?}"
      );
    }

    #[test]
    fn a_redirect_to_a_host_of_no_scope_reaches_the_client() {
      let mut c = by_authority();
      assert_eq!(
        text(&c.on_downstream_data(POST, false)),
        vec!["CONNECT1:backend"]
      );
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(1, &found("http://elsewhere/next"), false));
      assert!(
        t.iter()
          .any(|a| a.starts_with("DOWN:HTTP/1.1 302 Found\r\n")),
        "{t:?}"
      );
      assert!(!t.iter().any(|a| a.starts_with("CONNECT")), "{t:?}");
    }

    #[test]
    fn streams_of_a_connection_each_pick_their_scope() {
      let mut c = two_scopes();
      let first = get("x-scope: s=a\r\n");
      assert_eq!(
        text(&c.on_downstream_data(&first, false)),
        vec!["CONNECT1:ca"]
      );
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(1, OK, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
      let t = text(&c.on_downstream_data(&get("x-scope: s=b\r\n"), false));
      assert_eq!(t, vec!["CONNECT2:cb"]);
    }
  }

  mod internal_redirect {
    use super::*;
    use envoy_types::pb::envoy::config::route::v3::InternalRedirectPolicy as PolicyProto;

    fn redirecting(f: impl FnOnce(&mut PolicyProto)) -> (Connection, Arc<Mutex<Vec<String>>>) {
      let rc = routes_with(|a| a.internal_redirect_policy = Some(crate::with(f)));
      connection_with_routes(Behavior::Pass, rc)
    }

    const FOUND: &[u8] =
      b"HTTP/1.1 302 Found\r\nlocation: http://other.example.com/next?q=1#frag\r\ncontent-length: \
      3\r\n\r\nabc";

    #[test]
    fn a_302_is_followed_as_a_new_stream() {
      let (mut c, log) = redirecting(|_| {});
      send(
        &mut c,
        b"POST /first HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody",
        1,
      );
      let t = text(&c.on_upstream_data(1, FOUND, false));
      assert_eq!(t, vec!["UPCLOSE1", "CONNECT2:backend"], "{t:?}");
      let up = text(&c.on_upstream_ready(2));
      assert!(
        up[0].starts_with("UP2:POST /next?q=1 HTTP/1.1\r\nhost: other.example.com\r\n"),
        "{up:?}"
      );
      assert!(
        up[0].contains("\r\nx-envoy-original-url: http://h/first\r\n"),
        "{up:?}"
      );
      assert!(
        up[0].ends_with("\r\n\r\nbody"),
        "the body goes again: {up:?}"
      );
      let t = text(&c.on_upstream_data(2, OK, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
      assert_eq!(
        *log.lock().unwrap(),
        vec![
          "req_headers(false)",
          "req_body(false)",
          "req_body(true)",
          "complete",
          "req_headers(false)",
          "req_body(true)",
          "resp_headers(true)",
          "complete"
        ]
      );
    }

    #[test]
    fn a_303_turns_the_request_into_a_get() {
      let (mut c, _) = redirecting(|p| p.redirect_response_codes = vec![303]);
      send(
        &mut c,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody",
        1,
      );
      c.on_upstream_data(
        1,
        b"HTTP/1.1 303 See Other\r\nlocation: http://h/get\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      let up = text(&c.on_upstream_ready(2));
      assert!(up[0].starts_with("UP2:GET /get HTTP/1.1\r\n"), "{up:?}");
      assert!(!up[0].contains("content-length"), "{up:?}");
      assert!(up[0].ends_with("\r\n\r\n"), "{up:?}");
    }

    #[test]
    fn redirects_that_cannot_be_followed_reach_the_client() {
      let passes = |c: &mut Connection, response: &[u8]| {
        let t = text(&c.on_upstream_data(1, response, false));
        assert!(t[0].starts_with("DOWN:HTTP/1.1 30"), "{t:?}");
      };
      // Not a redirect code of the policy, no location, a relative or bad location, or another
      // scheme.
      for response in [
        &b"HTTP/1.1 301 Moved Permanently\r\nlocation: http://h/x\r\ncontent-length: 0\r\n\r\n"[..],
        b"HTTP/1.1 302 Found\r\ncontent-length: 0\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nlocation: /relative\r\ncontent-length: 0\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nlocation: http://a b/\r\ncontent-length: 0\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nlocation: https://h/x\r\ncontent-length: 0\r\n\r\n",
      ] {
        let (mut c, _) = redirecting(|_| {});
        send(&mut c, GET, 1);
        passes(&mut c, response);
      }
      // The request is not complete.
      let (mut c, _) = redirecting(|_| {});
      send(
        &mut c,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbo",
        1,
      );
      passes(&mut c, FOUND);
      // The body is over the buffer limit.
      let mut rc = routes_with(|a| a.internal_redirect_policy = Some(Default::default()));
      rc.virtual_hosts[0].request_body_buffer_limit = Some(crate::with(
        |v: &mut envoy_types::pb::google::protobuf::UInt64Value| v.value = 2,
      ));
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      send(
        &mut c,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody",
        1,
      );
      passes(&mut c, FOUND);
    }

    #[test]
    fn redirects_stop_at_the_limit() {
      let (mut c, _) = redirecting(|p| {
        p.max_internal_redirects = Some(crate::with(
          |v: &mut envoy_types::pb::google::protobuf::UInt32Value| v.value = 1,
        ))
      });
      send(&mut c, GET, 1);
      let again = b"HTTP/1.1 302 Found\r\nlocation: http://h/again\r\ncontent-length: 0\r\n\r\n";
      c.on_upstream_data(1, again, false);
      c.on_upstream_ready(2);
      let t = text(&c.on_upstream_data(2, again, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 302 Found\r\n"), "{t:?}");

      // The next request on the connection has its own count.
      let up = send(&mut c, GET, 3);
      assert!(up[0].starts_with("UP3:GET / HTTP/1.1\r\n"), "{up:?}");
      assert_eq!(
        text(&c.on_upstream_data(3, again, false)),
        vec!["RELEASE3", "CONNECT4:backend"]
      );
    }

    #[test]
    fn a_redirect_needs_a_route_and_the_predicates() {
      use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
      use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
      // No route for the target.
      let mut rc = routes_with(|a| a.internal_redirect_policy = Some(Default::default()));
      rc.virtual_hosts[0].routes[0]
        .r#match
        .as_mut()
        .unwrap()
        .path_specifier = Some(PathSpecifier::Prefix("/first".to_string()));
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      send(&mut c, b"GET /first HTTP/1.1\r\nhost: h\r\n\r\n", 1);
      let elsewhere = b"HTTP/1.1 302 Found\r\nlocation: http://h/x\r\ncontent-length: 0\r\n\r\n";
      let t = text(&c.on_upstream_data(1, elsewhere, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 302 Found\r\n"), "{t:?}");

      // A route redirecting to itself is followed once with `previous_routes`.
      let (mut c, _) = redirecting(|p| {
        p.max_internal_redirects = Some(crate::with(
          |v: &mut envoy_types::pb::google::protobuf::UInt32Value| v.value = 5,
        ));
        p.predicates = vec![crate::with(|t: &mut TypedExtensionConfig| {
          t.name = "previous".to_string();
          t.typed_config = Some(crate::with(
            |a: &mut envoy_types::pb::google::protobuf::Any| {
              a.type_url = "type.googleapis.com/envoy.extensions.internal_redirect.previous_routes.\
                            v3.PreviousRoutesConfig"
                .to_string()
            },
          ));
        })];
      });
      send(&mut c, GET, 1);
      let again = b"HTTP/1.1 302 Found\r\nlocation: http://h/again\r\ncontent-length: 0\r\n\r\n";
      c.on_upstream_data(1, again, false);
      c.on_upstream_ready(2);
      let t = text(&c.on_upstream_data(2, again, false));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 302 Found\r\n"), "{t:?}");
    }

    #[test]
    fn cross_scheme_redirects_can_be_allowed() {
      let (mut c, _) = redirecting(|p| p.allow_cross_scheme_redirect = true);
      send(&mut c, b"GET /a HTTP/1.1\r\nhost: h\r\n\r\n", 1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 302 Found\r\nlocation: https://s.example:8443\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      let up = text(&c.on_upstream_ready(2));
      assert!(
        up[0].starts_with("UP2:GET / HTTP/1.1\r\nhost: s.example:8443\r\n"),
        "{up:?}"
      );
      assert!(
        up[0].contains("x-envoy-original-url: http://h/a\r\n"),
        "{up:?}"
      );
    }

    #[test]
    fn copied_response_headers_replace_the_request_headers() {
      let (mut c, _) =
        redirecting(|p| p.response_headers_to_copy = vec!["x-a".to_string(), "x-b".to_string()]);
      send(
        &mut c,
        b"GET / HTTP/1.1\r\nhost: h\r\nx-a: old\r\nx-b: old\r\n\r\n",
        1,
      );
      c.on_upstream_data(
      1,
      b"HTTP/1.1 302 Found\r\nlocation: http://h/x\r\nx-a: 1\r\nx-a: 2\r\ncontent-length: 0\r\n\r\n",
      false,
    );
      let up = text(&c.on_upstream_ready(2));
      assert!(up[0].contains("\r\nx-a: 1\r\nx-a: 2\r\n"), "{up:?}");
      assert!(!up[0].contains("x-b"), "{up:?}");
    }
  }

  mod upstream_logs {
    use super::access_logs::{config_with, lines};
    use super::*;

    const FORMAT: &str = "%ACCESS_LOG_TYPE% %RESPONSE_CODE% %RESPONSE_FLAGS% %BYTES_RECEIVED% \
                          %BYTES_SENT% %PROTOCOL% %UPSTREAM_HOST% \
                          %UPSTREAM_REQUEST_ATTEMPT_COUNT% %RESPONSE_CODE_DETAILS% \
                          %UPSTREAM_CLUSTER% %DURATION% %REQUEST_DURATION% %RESPONSE_DURATION% \
                          %REQ(x-envoy-attempt-count)% %RESP(x-up)% %TRAILER(t)%\n";

    fn logged_with(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      router: RouterSettings,
    ) -> (Connection, Arc<AtomicU64>, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let log = AccessLog::with_sink(&config_with(None, FORMAT), sink.clone()).unwrap();
      let settings = Settings {
        upstream_logs: vec![Arc::new(log)],
        router,
        ..test_settings()
      };
      let (c, _, mono) = connection_with_clock(Behavior::Pass, routes, settings);
      (c, mono, sink)
    }

    fn logged(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> (Connection, Arc<AtomicU64>, Arc<Mutex<Vec<u8>>>) {
      logged_with(routes, RouterSettings::default())
    }

    #[test]
    fn a_try_logs_what_its_upstream_said_once_its_response_ends() {
      let (mut c, mono, sink) = logged(route_to("backend"));
      mono.store(5, Ordering::Relaxed);
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\nabc",
        false,
      );
      mono.store(10, Ordering::Relaxed);
      c.on_upstream_host(1, host_id(1));
      c.on_upstream_ready(1);
      mono.store(50, Ordering::Relaxed);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\nx-up: 1\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n",
        false,
      );
      assert!(lines(&sink).is_empty(), "the response goes on");
      mono.store(60, Ordering::Relaxed);
      // The upstream HTTP/1 codec drops trailers, as Envoy's does without `enable_trailers`.
      c.on_upstream_data(1, b"0\r\nt: v\r\n\r\n", false);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 200 - 2 3 HTTP/1.1 10.0.0.1:80 0 - backend 55 - 45 - 1 -"]
      );
    }

    #[test]
    fn without_upstream_logs_tries_keep_no_record() {
      let (mut c, ..) = connection_with_clock(Behavior::Pass, route_to("backend"), test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      let s = c.stream.as_mut().unwrap();
      assert!(s.chain.state_mut().info.try_log_mut().is_none());
    }

    #[test]
    fn each_try_is_logged_with_the_request_it_sent() {
      let (mut c, _, sink) = logged(retry_routes("5xx", |_| {}));
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 503 - 0 0 HTTP/1.1 - 0 - backend 0 - 0 1 - -"]
      );
      let retry = timers(&a)
        .iter()
        .find_map(|t| match t {
          Action::SetTimer { token, .. } => Some(*token),
          _ => None,
        })
        .unwrap();
      c.on_timer(retry);
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 200 - 0 0 HTTP/1.1 - 0 - backend 0 - 0 2 - -"]
      );
    }

    #[test]
    fn a_failed_connection_is_logged_only_if_it_had_a_host() {
      let (mut c, _, sink) = logged(route_to("backend"));
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\nabc",
        false,
      );
      c.on_upstream_host(1, host_id(1));
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 0 UF 0 0 - 10.0.0.1:80 0 - backend 0 - - - - -"]
      );

      let (mut c, _, sink) = logged(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::Overflow, "");
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 0 UO 0 0 - - 0 - backend 0 - - - - -"]
      );

      let (mut c, _, sink) = logged(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::NoHealthyUpstream, "");
      assert!(lines(&sink).is_empty());
    }

    #[test]
    fn timeouts_and_resets_flag_the_try() {
      let (mut c, _, sink) = logged(per_try(100));
      send(&mut c, GET, 1);
      c.on_timer(2);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 0 UT 0 0 HTTP/1.1 - 0 - backend 0 - - - - -"]
      );

      let mut rc = per_try(0);
      if let Some(envoy_types::pb::envoy::config::route::v3::route::Action::Route(a)) =
        rc.virtual_hosts[0].routes[0].action.as_mut()
      {
        a.retry_policy.as_mut().unwrap().per_try_idle_timeout = duration(100);
      }
      let (mut c, _, sink) = logged(rc);
      send(&mut c, GET, 1);
      c.on_timer(2);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 0 SI 0 0 HTTP/1.1 - 0 - backend 0 - - - - -"]
      );

      let (mut c, _, sink) = logged(route_to("backend"));
      send(&mut c, GET, 1);
      c.on_upstream_close(1);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 0 UC 0 0 HTTP/1.1 - 0 - backend 0 - - - - -"]
      );

      let (mut c, _, sink) = logged(route_to("backend"));
      send(&mut c, GET, 1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      c.on_upstream_close(1);
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 200 UPE 2 0 HTTP/1.1 - 0 - backend 0 - 0 - - -"]
      );
    }

    #[test]
    fn a_stream_that_ends_first_ends_its_try_unflagged() {
      let (mut c, _, sink) = logged(route_to("backend"));
      send(&mut c, GET, 1);
      c.on_close();
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 0 - 0 0 HTTP/1.1 - 0 - backend 0 - - - - -"]
      );
    }

    #[test]
    fn tries_are_logged_when_ready_and_periodically_if_asked() {
      let (mut c, mono, sink) = logged_with(
        route_to("backend"),
        RouterSettings {
          upstream_log_on_stream: true,
          upstream_log_flush_interval_ms: 100,
          ..Default::default()
        },
      );
      let flush = |a: &[Action]| {
        a.iter().find_map(|t| match t {
          Action::SetTimer { token, ms: 100 } => Some(*token),
          _ => None,
        })
      };
      let first = flush(&c.on_downstream_data(GET, false)).expect("the try arms its timer");
      let second = flush(&c.on_timer(first)).expect("the timer is armed again");
      assert!(
        lines(&sink).is_empty(),
        "a try without a host is not logged"
      );
      mono.store(20, Ordering::Relaxed);
      c.on_upstream_ready(1);
      assert_eq!(
        lines(&sink),
        ["UpstreamPoolReady 0 - 0 0 HTTP/1.1 - 0 - backend 20 - - - - -"]
      );
      mono.store(30, Ordering::Relaxed);
      let third = flush(&c.on_timer(second)).unwrap();
      assert_eq!(
        lines(&sink),
        ["UpstreamPeriodic 0 - 0 0 HTTP/1.1 - 0 - backend 30 - - - - -"]
      );
      let a = c.on_upstream_data(1, OK, false);
      assert!(a.contains(&Action::CancelTimer(third)), "{a:?}");
      assert_eq!(
        lines(&sink),
        ["UpstreamEnd 200 - 0 0 HTTP/1.1 - 0 - backend 30 - 30 - - -"]
      );
    }

    #[test]
    fn a_kept_try_is_logged_when_another_answers() {
      let (mut c, _, sink) = logged(hedged(|_| {}));
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host_id(1));
      c.on_upstream_ready(1);
      c.on_timer(2);
      assert!(lines(&sink).is_empty(), "the try is kept");
      c.on_timer(3);
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        [
          // The request headers are as the retry left them.
          "UpstreamEnd 0 UT 0 0 HTTP/1.1 10.0.0.1:80 0 - backend 0 - - 2 - -",
          "UpstreamEnd 200 - 0 0 HTTP/1.1 10.0.0.2:80 0 - backend 0 - 0 2 - -",
        ]
      );

      let (mut c, _, sink) = logged(hedged(|_| {}));
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host_id(1));
      c.on_upstream_ready(1);
      c.on_timer(2);
      c.on_timer(3);
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      c.on_upstream_data(1, OK, false);
      assert_eq!(
        lines(&sink),
        [
          "UpstreamEnd 0 - 0 0 HTTP/1.1 10.0.0.2:80 0 - backend 0 - - 2 - -",
          "UpstreamEnd 200 UT 0 0 HTTP/1.1 10.0.0.1:80 0 - backend 0 - 0 2 - -",
        ]
      );
    }

    const WHO: &str = "%RESPONSE_CODE% %RESPONSE_FLAGS% %REQ(:path)% %ROUTE_NAME% \
                       %UPSTREAM_CLUSTER% %PROTOCOL% %BYTES_SENT% %RESPONSE_CODE_DETAILS% \
                       %RESP(content-type)% %UPSTREAM_TRANSPORT_FAILURE_REASON% \
                       %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%\n";

    fn sink_log() -> (Arc<AccessLog>, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let log = AccessLog::with_sink(&config_with(None, WHO), sink.clone()).unwrap();
      (Arc::new(log), sink)
    }

    fn logging(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      settings: Settings,
    ) -> (Connection, Arc<Mutex<Vec<u8>>>) {
      let (log, sink) = sink_log();
      let settings = Settings {
        upstream_logs: vec![log],
        ..settings
      };
      let (mut c, ..) = connection_with_clock(Behavior::Pass, routes, settings);
      c.set_downstream(DownstreamConnection {
        remote: Some("10.9.9.9:1234".parse().unwrap()),
        ..DownstreamConnection::default()
      });
      (c, sink)
    }

    #[test]
    fn mirrors_log_their_tries_without_a_downstream_address() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = ["mirror", "dead", "gone"]
          .iter()
          .map(|cluster| crate::with(|p: &mut RequestMirrorPolicy| p.cluster = cluster.to_string()))
          .collect();
      });
      let (mut c, sink) = logging(rc, test_settings());
      assert_eq!(
        text(&c.on_downstream_data(
          b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\nabc",
          false
        )),
        [
          "CONNECT1:backend",
          "CONNECT2:mirror",
          "CONNECT3:dead",
          "CONNECT4:gone"
        ]
      );
      c.on_upstream_host(1, host_id(1));
      c.on_upstream_ready(1);
      c.on_upstream_host(3, host_id(3));
      c.on_upstream_failure(3, UpstreamFailure::RemoteConnectionFailure, "refused");
      c.on_upstream_failure(4, UpstreamFailure::NoHealthyUpstream, "");
      assert_eq!(
        lines(&sink),
        ["0 UF / - dead - 0 - - refused -"],
        "a mirror logs only once it has a host"
      );
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      c.on_upstream_data(
        2,
        b"HTTP/1.1 201 Created\r\ncontent-type: a/b\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(lines(&sink), ["201 - / - mirror HTTP/1.1 3 - a/b - -"]);
      c.on_upstream_data(1, OK, false);
      assert_eq!(
        lines(&sink),
        ["200 - / - backend HTTP/1.1 3 - - - 10.9.9.9"]
      );
    }

    #[test]
    fn a_mirror_the_pool_overflows_logs_its_try() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (mut c, sink) = logging(rc, test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(2, UpstreamFailure::Overflow, "");
      assert_eq!(lines(&sink), ["0 UO / - mirror - 0 - - - -"]);
    }

    #[test]
    fn a_mirror_cut_short_logs_its_end() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (mut c, sink) = logging(rc, test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      c.on_upstream_close(2);
      assert_eq!(lines(&sink), ["200 UPE / - mirror HTTP/1.1 0 - - - -"]);

      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (mut c, sink) = logging(rc, test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_host(2, host_id(2));
      c.on_close();
      assert_eq!(lines(&sink), ["0 - / - mirror - 0 - - - -"]);
    }

    #[test]
    fn mirrors_log_when_ready_and_periodically_if_asked() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let router = RouterSettings {
        upstream_log_on_stream: true,
        upstream_log_flush_interval_ms: 1000,
        ..RouterSettings::default()
      };
      let (mut c, sink) = logging(
        rc,
        Settings {
          router,
          ..test_settings()
        },
      );
      let a = c.on_downstream_data(GET, false);
      let flushes: Vec<u64> = timers(&a)
        .iter()
        .filter_map(|t| match t {
          Action::SetTimer { token, ms: 1000 } => Some(*token),
          _ => None,
        })
        .collect();
      assert_eq!(flushes.len(), 2, "the try's and the mirror's: {a:?}");
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      assert_eq!(lines(&sink), ["0 - / - mirror HTTP/1.1 0 - - - -"]);
      c.on_timer(flushes[1]);
      assert_eq!(lines(&sink), ["0 - / - mirror HTTP/1.1 0 - - - -"]);
      c.on_upstream_data(2, OK, false);
      assert_eq!(lines(&sink), ["200 - / - mirror HTTP/1.1 0 - - - -"]);
      c.on_timer(flushes[1]);
      assert!(lines(&sink).is_empty(), "an ended mirror logs no more");
    }

    #[test]
    fn a_redirected_try_logs_the_rewritten_request_with_its_own_route() {
      use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
      let mut rc = routes_with(|a| a.internal_redirect_policy = Some(Default::default()));
      rc.virtual_hosts[0].routes[0].name = "follow".into();
      let mut target = route_to("other").virtual_hosts[0].routes[0].clone();
      target.name = "target".into();
      target.r#match.as_mut().unwrap().path_specifier = Some(PathSpecifier::Prefix("/next".into()));
      rc.virtual_hosts[0].routes.insert(0, target);
      let (mut c, sink) = logging(rc, test_settings());
      c.on_downstream_data(b"GET /first HTTP/1.1\r\nhost: h\r\n\r\n", false);
      c.on_upstream_ready(1);
      let t = text(&c.on_upstream_data(
        1,
        b"HTTP/1.1 302 Found\r\nlocation: http://h/next\r\ncontent-length: 0\r\n\r\n",
        false,
      ));
      assert_eq!(t.last().unwrap(), "CONNECT2:other", "{t:?}");
      assert_eq!(
        lines(&sink),
        ["302 - /next follow backend HTTP/1.1 0 - - - 10.9.9.9"]
      );
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        ["200 - /next target other HTTP/1.1 0 - - - 10.9.9.9"]
      );
    }

    fn websocket_settings() -> Settings {
      Settings {
        upgrades: vec![UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        ..test_settings()
      }
    }

    const WS: &[u8] = b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
      websocket\r\nsec-websocket-key: k\r\n\r\nearly";

    #[test]
    fn held_upgrade_bytes_count_once_they_go() {
      let (mut c, sink) = logging(route_to("backend"), websocket_settings());
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(
        lines(&sink),
        ["403 - /ws - backend HTTP/1.1 0 - - - 10.9.9.9"]
      );

      let (mut c, sink) = logging(route_to("backend"), websocket_settings());
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n",
        false,
      );
      c.on_downstream_data(b"more", false);
      c.on_upstream_data(1, b"", true);
      assert_eq!(
        lines(&sink),
        ["101 UC /ws - backend HTTP/1.1 9 - - - 10.9.9.9"]
      );
    }

    #[test]
    fn a_failed_websocket_handshake_logs_the_reply_the_upstream_codec_made() {
      let (mut c, sink) = logging(route_to("backend"), websocket_settings());
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 2\r\n\r\nok",
        false,
      );
      assert_eq!(
        lines(&sink),
        ["200 - /ws - backend HTTP/1.1 0 websocket_handshake_unsuccessful - - 10.9.9.9"]
      );
    }

    #[test]
    fn an_upgrade_s_own_router_has_its_own_upstream_logs() {
      let routes = route_to("backend");
      let make = |upstream: bool, upgrade: bool| {
        let (log, sink) = sink_log();
        let settings = Settings {
          upstream_logs: if upstream {
            vec![log.clone()]
          } else {
            Vec::new()
          },
          upgrade_upstream_logs: vec![if upgrade { vec![log] } else { Vec::new() }],
          ..websocket_settings()
        };
        let (shared, ..) = shared_with_chain(vec![Behavior::Pass], routes.clone(), settings);
        let mut shared = Arc::into_inner(shared).unwrap();
        shared.upgrade_filters = vec![("WebSocket".into(), Vec::new())];
        (Connection::new(Arc::new(shared)), sink)
      };
      let (mut c, sink) = make(true, false);
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert!(lines(&sink).is_empty());
      let (mut c, sink) = make(true, false);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(lines(&sink), ["200 - / - backend HTTP/1.1 0 - - - -"]);

      let (mut c, sink) = make(false, true);
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(lines(&sink), ["403 - /ws - backend HTTP/1.1 0 - - - -"]);
    }

    #[test]
    fn a_tcp_tunnel_has_no_protocol() {
      use envoy_types::pb::envoy::config::route::v3::route_action::upgrade_config::ConnectConfig;
      use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig as Upgrade;
      use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
      let mut rc = routes_with(|a| {
        a.upgrade_configs = vec![crate::with(|u: &mut Upgrade| {
          u.upgrade_type = "CONNECT".into();
          u.connect_config = Some(ConnectConfig::default());
        })];
      });
      rc.virtual_hosts[0].routes[0]
        .r#match
        .as_mut()
        .unwrap()
        .path_specifier = Some(PathSpecifier::ConnectMatcher(Default::default()));
      let settings = Settings {
        upgrades: vec![UpgradeConfig {
          upgrade_type: "CONNECT".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let (mut c, sink) = logging(rc, settings);
      c.on_downstream_data(
        b"CONNECT a.com:443 HTTP/1.1\r\nhost: a.com:443\r\n\r\nhi",
        false,
      );
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"pong", false);
      c.on_upstream_data(1, b"", true);
      c.on_upstream_close(1);
      assert_eq!(lines(&sink), ["200 - - - backend - 2 - - - 10.9.9.9"]);
    }

    fn protocol_logged(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      settings: Settings,
    ) -> (Connection, Arc<AtomicU64>, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = config_with(
        None,
        "%UPSTREAM_PROTOCOL% %COMMON_DURATION(DS_RX_BEG:DS_CX_END)% \
         %COMMON_DURATION(US_CX_BEG:US_CX_END)%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..settings
      };
      let (c, _, mono) = connection_with_clock(Behavior::Pass, routes, settings);
      (c, mono, sink)
    }

    #[test]
    fn the_upstream_protocol_is_the_ready_try_s() {
      let (mut c, mono, sink) = protocol_logged(route_to("backend"), test_settings());
      c.on_downstream_data(GET, false);
      mono.store(3, Ordering::Relaxed);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(lines(&sink), ["HTTP/1.1 - 3"]);

      let (mut c, _, sink) = protocol_logged(route_to("backend"), test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
      assert_eq!(
        lines(&sink),
        ["- - -"],
        "a try without a connection has none"
      );
    }

    fn pool_logged(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> (Connection, Arc<AtomicU64>, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = config_with(
        None,
        "%UPSTREAM_CONNECTION_POOL_READY_DURATION% %ROUTE_RESOLUTION_COUNT% \
         %ROUTE_RESOLUTION_TIME_US%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..test_settings()
      };
      let (c, _, mono) = connection_with_clock(Behavior::Pass, routes, settings);
      (c, mono, sink)
    }

    #[test]
    fn the_pool_ready_duration_is_the_last_try_s_wait_for_its_connection() {
      let (mut c, mono, sink) = pool_logged(route_to("backend"));
      mono.store(1, Ordering::Relaxed);
      c.on_downstream_data(GET, false);
      mono.store(4, Ordering::Relaxed);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(lines(&sink), ["3 1 0"]);

      let (mut c, mono, sink) = pool_logged(route_to("backend"));
      mono.store(1, Ordering::Relaxed);
      c.on_downstream_data(GET, false);
      mono.store(3, Ordering::Relaxed);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
      assert_eq!(lines(&sink), ["2 1 0"], "a failed connection answers too");

      let (mut c, _, sink) = pool_logged(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::NoHealthyUpstream, "");
      assert_eq!(lines(&sink), ["- 1 0"], "without a host there is no try");

      let (mut c, mono, sink) = pool_logged(retry_routes("connect-failure", |_| {}));
      c.on_downstream_data(GET, false);
      mono.store(2, Ordering::Relaxed);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      mono.store(5, Ordering::Relaxed);
      assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
      mono.store(9, Ordering::Relaxed);
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(lines(&sink), ["4 1 0"], "a retry has a wait of its own");
    }

    #[test]
    fn a_stream_has_an_upstream_close_type_once_a_try_had_a_host() {
      let logged = |routes| {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let config = config_with(None, "%UPSTREAM_DETECTED_CLOSE_TYPE%\n");
        let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
        let settings = Settings {
          access_logs: vec![Arc::new(log)],
          ..test_settings()
        };
        let (c, ..) = connection_with_clock(Behavior::Pass, routes, settings);
        (c, sink)
      };
      let (mut c, sink) = logged(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::NoHealthyUpstream, "");
      assert_eq!(
        lines(&sink),
        ["-"],
        "without a host the router made no request"
      );

      let (mut c, sink) = logged(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::Overflow, "");
      assert_eq!(lines(&sink), ["Normal"], "the pool refused a host it had");

      let (mut c, sink) = logged(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(lines(&sink), ["Normal"]);

      let (mut c, sink) = logged(retry_routes("connect-failure", |_| {}));
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
      c.on_upstream_failure(2, UpstreamFailure::NoHealthyUpstream, "");
      assert_eq!(
        lines(&sink),
        ["Normal"],
        "a try without a host keeps the one before"
      );
    }

    #[test]
    fn a_mirror_logs_its_own_wait_for_its_connection() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = ["mirror", "dead"]
          .iter()
          .map(|cluster| crate::with(|p: &mut RequestMirrorPolicy| p.cluster = cluster.to_string()))
          .collect();
      });
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = config_with(
        None,
        "%UPSTREAM_CLUSTER% %UPSTREAM_CONNECTION_POOL_READY_DURATION% %ROUTE_RESOLUTION_COUNT%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        upstream_logs: vec![Arc::new(log)],
        ..test_settings()
      };
      let (mut c, _, mono) = connection_with_clock(Behavior::Pass, rc, settings);
      mono.store(1, Ordering::Relaxed);
      c.on_downstream_data(GET, false);
      mono.store(3, Ordering::Relaxed);
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      mono.store(6, Ordering::Relaxed);
      c.on_upstream_failure(3, UpstreamFailure::RemoteConnectionFailure, "refused");
      assert_eq!(lines(&sink), ["dead 5 0"]);
      c.on_upstream_data(2, OK, false);
      assert_eq!(lines(&sink), ["mirror 2 0"]);
    }

    #[test]
    fn a_stream_the_connection_s_close_ends_has_its_end() {
      let (mut c, mono, sink) = protocol_logged(route_to("backend"), test_settings());
      mono.store(5, Ordering::Relaxed);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      mono.store(45, Ordering::Relaxed);
      c.on_close_event(false);
      assert_eq!(lines(&sink), ["HTTP/1.1 40 0"]);

      let (mut c, mono, sink) = protocol_logged(route_to("backend"), test_settings());
      mono.store(5, Ordering::Relaxed);
      c.on_downstream_data(b"GET / HTTP/1.1\r\n", false);
      mono.store(8, Ordering::Relaxed);
      c.on_close_event(false);
      assert_eq!(
        lines(&sink),
        ["- 3 -"],
        "a request cut short ends with the connection too"
      );
    }

    #[test]
    fn a_codec_error_after_the_response_started_ends_the_stream_with_the_connection() {
      let (mut c, mono, sink) = protocol_logged(route_to("backend"), test_settings());
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
        false,
      );
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n", false);
      mono.store(7, Ordering::Relaxed);
      c.on_downstream_data(b"zz\r\n", false);
      mono.store(9, Ordering::Relaxed);
      c.on_close_event(true);
      assert_eq!(lines(&sink), ["HTTP/1.1 7 0"]);

      let (mut c, mono, sink) = protocol_logged(route_to("backend"), test_settings());
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
        false,
      );
      c.on_downstream_data(b"zz\r\n", false);
      mono.store(7, Ordering::Relaxed);
      c.on_upstream_pending(1);
      mono.store(8, Ordering::Relaxed);
      c.on_close_event(true);
      assert_eq!(
        lines(&sink),
        ["- - -"],
        "the codec's reply ends the stream before the connection"
      );
    }

    #[test]
    fn a_tcp_tunnel_has_no_upstream_protocol() {
      use envoy_types::pb::envoy::config::route::v3::route_action::upgrade_config::ConnectConfig;
      use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig as Upgrade;
      use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
      let mut rc = routes_with(|a| {
        a.upgrade_configs = vec![crate::with(|u: &mut Upgrade| {
          u.upgrade_type = "CONNECT".into();
          u.connect_config = Some(ConnectConfig::default());
        })];
      });
      rc.virtual_hosts[0].routes[0]
        .r#match
        .as_mut()
        .unwrap()
        .path_specifier = Some(PathSpecifier::ConnectMatcher(Default::default()));
      let settings = Settings {
        upgrades: vec![UpgradeConfig {
          upgrade_type: "CONNECT".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let (mut c, _, sink) = protocol_logged(rc, settings);
      c.on_downstream_data(
        b"CONNECT a.com:443 HTTP/1.1\r\nhost: a.com:443\r\n\r\n",
        false,
      );
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"pong", false);
      c.on_downstream_data(b"", true);
      c.on_upstream_data(1, b"", true);
      c.on_upstream_close(1);
      c.on_close_event(false);
      assert_eq!(
        lines(&sink),
        ["- - 0"],
        "the stream ends with its tunnel, before the connection"
      );
    }
  }

  mod access_logs {
    use super::*;
    use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
    use envoy_types::pb::envoy::config::accesslog::v3::access_log_filter::FilterSpecifier;
    use envoy_types::pb::envoy::config::accesslog::v3::{
      AccessLog as AccessLogConfig,
      AccessLogFilter,
      ResponseFlagFilter,
    };
    use envoy_types::pb::envoy::extensions::access_loggers::file::v3 as file;
    use file::file_access_log::AccessLogFormat;
    use file::FileAccessLog;
    use prost::Name;

    const FORMAT: &str =
      "%RESPONSE_CODE% %RESPONSE_FLAGS% %BYTES_RECEIVED% %BYTES_SENT% %RESPONSE_CODE_DETAILS% \
       %UPSTREAM_CLUSTER% %DURATION% %REQUEST_DURATION% %REQUEST_TX_DURATION% %RESPONSE_DURATION% \
       %RESPONSE_TX_DURATION% %UPSTREAM_TRANSPORT_FAILURE_REASON% %REQ(:PATH)%\n";

    fn config(filter: Option<AccessLogFilter>) -> AccessLogConfig {
      config_with(filter, FORMAT)
    }

    pub(super) fn config_with(filter: Option<AccessLogFilter>, format: &str) -> AccessLogConfig {
      let file = crate::with(|f: &mut FileAccessLog| {
        f.path = "unused".to_string();
        use envoy_types::pb::envoy::config::core::v3 as core;
        f.access_log_format = Some(AccessLogFormat::LogFormat(crate::with(
          |s: &mut core::SubstitutionFormatString| {
            s.format = Some(core::substitution_format_string::Format::TextFormatSource(
              crate::with(|d: &mut core::DataSource| {
                d.specifier = Some(core::data_source::Specifier::InlineString(
                  format.to_string(),
                ));
              }),
            ));
          },
        )));
      });
      crate::with(|c: &mut AccessLogConfig| {
        c.name = "log".to_string();
        c.filter = filter;
        c.config_type = Some(ConfigType::TypedConfig(crate::with(
          |a: &mut envoy_types::pb::google::protobuf::Any| {
            a.type_url = FileAccessLog::type_url();
            a.value = prost::Message::encode_to_vec(&file);
          },
        )));
      })
    }

    fn logged(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      filter: Option<AccessLogFilter>,
    ) -> (Connection, Arc<AtomicU64>, Arc<Mutex<Vec<u8>>>) {
      logged_with(routes, filter, test_settings())
    }

    fn logged_with(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      filter: Option<AccessLogFilter>,
      settings: Settings,
    ) -> (Connection, Arc<AtomicU64>, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let log = AccessLog::with_sink(&config(filter), sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..settings
      };
      let (c, _, mono) = connection_with_clock(Behavior::Pass, routes, settings);
      (c, mono, sink)
    }

    fn no_routes() -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].domains = vec!["elsewhere".to_string()];
      rc
    }

    pub(super) fn lines(sink: &Mutex<Vec<u8>>) -> Vec<String> {
      String::from_utf8(std::mem::take(&mut *sink.lock().unwrap()))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
    }

    fn flushing(flush: AccessLogFlush, upgrades: bool) -> (Connection, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = config_with(None, "%ACCESS_LOG_TYPE% %RESPONSE_CODE% %REQ(:PATH)%\n");
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        access_log_flush: flush,
        upgrades: if upgrades {
          vec![crate::upgrade::UpgradeConfig {
            upgrade_type: "websocket".to_string(),
            enabled: true,
          }]
        } else {
          Vec::new()
        },
        ..test_settings()
      };
      let (c, ..) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      (c, sink)
    }

    fn flush_timer(a: &[Action]) -> Option<u64> {
      a.iter().find_map(|a| match a {
        Action::SetTimer { token, ms: 100 } => Some(*token),
        _ => None,
      })
    }

    #[test]
    fn streams_are_logged_at_their_start_and_periodically_if_asked() {
      let (mut c, sink) = flushing(
        AccessLogFlush {
          on_new_request: true,
          interval_ms: 100,
          ..Default::default()
        },
        false,
      );
      let a = c.on_downstream_data(b"GET /p HTTP/1.1\r\n", false);
      let first = flush_timer(&a).expect("the stream arms the flush timer");
      assert_eq!(
        c.on_timer(first),
        [Action::SetTimer {
          token: first + 1,
          ms: 100
        }]
      );
      // Before its headers are in, the stream is logged without them.
      assert_eq!(lines(&sink), ["DownstreamPeriodic 0 -"]);
      c.on_downstream_data(b"host: h\r\n\r\n", false);
      assert_eq!(lines(&sink), ["DownstreamStart 0 /p"]);
      let next = flush_timer(&c.on_timer(first + 1)).unwrap();
      assert_eq!(lines(&sink), ["DownstreamPeriodic 0 /p"]);
      c.on_upstream_ready(1);
      let a = c.on_upstream_data(1, OK, false);
      assert!(a.contains(&Action::CancelTimer(next)), "{a:?}");
      assert_eq!(lines(&sink), ["DownstreamEnd 200 /p"]);

      let (mut c, sink) = flushing(AccessLogFlush::default(), false);
      let a = c.on_downstream_data(GET, false);
      assert_eq!(flush_timer(&a), None);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(lines(&sink), ["DownstreamEnd 200 /"]);
    }

    #[test]
    fn a_stream_is_logged_when_its_tunnel_opens_if_asked() {
      const WS: &[u8] = b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
        websocket\r\nsec-websocket-key: k\r\n\r\n";
      const SWITCH: &[u8] =
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n";
      let tunnel = AccessLogFlush {
        on_tunnel_established: true,
        ..Default::default()
      };
      let (mut c, sink) = flushing(tunnel, true);
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, SWITCH, false);
      assert_eq!(
        lines(&sink),
        ["DownstreamTunnelSuccessfullyEstablished 101 /ws"]
      );

      let (mut c, sink) = flushing(tunnel, false);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(lines(&sink), ["DownstreamEnd 200 /"], "no tunnel");

      let (mut c, sink) = flushing(AccessLogFlush::default(), true);
      c.on_downstream_data(WS, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, SWITCH, false);
      assert_eq!(lines(&sink), Vec::<String>::new());
    }

    #[test]
    fn a_hedged_stream_logs_the_try_whose_response_it_forwarded() {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = config_with(None, "%UPSTREAM_HOST% %RESPONSE_FLAGS% %RESPONSE_CODE%\n");
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..test_settings()
      };
      let logged = |winner: UpstreamId| {
        let (mut c, ..) =
          connection_with_clock(Behavior::Pass, super::hedged(|_| {}), settings.clone());
        c.on_downstream_data(GET, false);
        c.on_upstream_host(1, host_id(1));
        c.on_upstream_ready(1);
        c.on_timer(2);
        c.on_timer(3);
        c.on_upstream_host(2, host_id(2));
        c.on_upstream_ready(2);
        c.on_upstream_data(winner, OK, false);
        lines(&sink)
      };
      assert_eq!(logged(1), ["10.0.0.1:80 - 200"]);
      assert_eq!(logged(2), ["10.0.0.2:80 - 200"]);
      let (mut c, ..) =
        connection_with_clock(Behavior::Pass, super::hedged(|_| {}), settings.clone());
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host_id(1));
      c.on_upstream_ready(1);
      c.on_timer(2);
      c.on_timer(3);
      c.on_upstream_host(2, host_id(2));
      c.on_upstream_ready(2);
      c.on_upstream_data(2, UNAVAILABLE, false);
      c.on_upstream_data(1, UNAVAILABLE, false);
      assert_eq!(lines(&sink), ["10.0.0.1:80 URX 503"]);
    }

    #[test]
    fn a_forwarded_stream_with_its_timings() {
      let (mut c, mono, sink) = logged(route_to("backend"), None);
      c.on_downstream_data(
        b"POST /p HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\n",
        false,
      );
      mono.store(10, Ordering::Relaxed);
      c.on_upstream_ready(1);
      mono.store(20, Ordering::Relaxed);
      c.on_downstream_data(b"abc", false);
      assert!(lines(&sink).is_empty());
      mono.store(50, Ordering::Relaxed);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      assert_eq!(
        lines(&sink),
        ["200 - 3 2 via_upstream backend 50 20 20 50 0 - /p"]
      );
    }

    #[test]
    fn the_stream_starts_with_its_first_byte() {
      let (mut c, mono, sink) = logged(route_to("backend"), None);
      c.on_downstream_data(b"GET /p HTTP/1.1\r\n", false);
      mono.store(7, Ordering::Relaxed);
      c.on_downstream_data(b"host: h\r\n\r\n", false);
      c.on_upstream_ready(1);
      mono.store(9, Ordering::Relaxed);
      c.on_upstream_data(1, OK, false);
      assert_eq!(
        lines(&sink),
        ["200 - 0 0 via_upstream backend 9 7 7 9 0 - /p"]
      );
    }

    #[test]
    fn local_replies_have_no_upstream_timings() {
      let (mut c, _, sink) = logged(no_routes(), None);
      c.on_downstream_data(GET, false);
      assert_eq!(lines(&sink), ["404 NR 0 0 route_not_found - 0 0 - - - - /"]);
    }

    const HOSTS: &str = "%UPSTREAM_HOST% %UPSTREAM_HOST_NAME% %UPSTREAM_HOST_NAME_WITHOUT_PORT% \
                         %UPSTREAM_HOSTS_ATTEMPTED% %UPSTREAM_HOST_NAMES_ATTEMPTED% \
                         %UPSTREAM_REMOTE_ADDRESS% %UPSTREAM_REMOTE_PORT% \
                         %UPSTREAM_LOCAL_ADDRESS% %UPSTREAM_LOCAL_PORT%\n";

    fn logging_hosts(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> (Connection, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let log = AccessLog::with_sink(&config_with(None, HOSTS), sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..test_settings()
      };
      let (c, ..) = connection_with_clock(Behavior::Pass, routes, settings);
      (c, sink)
    }

    fn host(address: &str, hostname: &str) -> UpstreamHost {
      UpstreamHost::new(address.to_string(), hostname.to_string(), 0)
    }

    #[test]
    fn a_wait_in_the_pool_queue_leaves_the_try_without_a_host() {
      for (failure, expected) in [
        (
          UpstreamFailure::Timeout,
          "10.0.0.1:80 backend.local:8080 backend.local - - - - - -",
        ),
        (UpstreamFailure::PendingTimeout, "- - - - - - - - -"),
      ] {
        let (mut c, sink) = logging_hosts(route_to("backend"));
        c.on_downstream_data(GET, false);
        c.on_upstream_host(1, host("10.0.0.1:80", "backend.local:8080"));
        c.on_upstream_pending(1);
        c.on_upstream_failure(1, failure, "");
        assert_eq!(lines(&sink), [expected], "{failure:?}");
      }
    }

    #[test]
    fn upstream_hosts() {
      let (mut c, sink) = logging_hosts(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host("10.0.0.1:80", "backend.local:8080"));
      c.on_upstream_local_address(1, "10.0.0.2:5000".parse().unwrap());
      c.on_upstream_ready(1);
      c.on_upstream_data(1, OK, false);
      assert_eq!(
        lines(&sink),
        [
          "10.0.0.1:80 backend.local:8080 backend.local 10.0.0.1:80 backend.local:8080 \
           10.0.0.1:80 80 10.0.0.2:5000 5000"
        ]
      );
      // A host without a hostname goes by its address.
      c.on_downstream_data(GET, false);
      c.on_upstream_host(2, host("[::1]:80", ""));
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        ["[::1]:80 [::1]:80 [::1] [::1]:80 [::1]:80 [::1]:80 80 - -"]
      );
    }

    #[test]
    fn the_host_of_a_failed_connection() {
      let (mut c, sink) = logging_hosts(route_to("backend"));
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host("10.0.0.1:80", ""));
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(
        lines(&sink),
        ["10.0.0.1:80 10.0.0.1:80 10.0.0.1 - - - - - -"]
      );
    }

    #[test]
    fn the_host_of_a_stream_whose_body_is_bad() {
      let (mut c, sink) = logging_hosts(route_to("backend"));
      c.on_downstream_data(
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
        false,
      );
      c.on_upstream_host(1, host("10.0.0.1:80", ""));
      c.on_upstream_pending(1);
      assert_eq!(
        lines(&sink),
        ["10.0.0.1:80 10.0.0.1:80 10.0.0.1 - - - - - -"]
      );
    }

    #[test]
    fn each_try_has_its_own_host() {
      let (mut c, sink) = logging_hosts(retry_routes("connect-failure", |_| {}));
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host("10.0.0.1:80", ""));
      c.on_upstream_local_address(1, "10.0.0.9:1".parse().unwrap());
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
      // A host for a connection that is not the try's is not its host.
      c.on_upstream_host(1, host("10.0.0.3:80", ""));
      c.on_upstream_host(2, host("10.0.0.2:80", ""));
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        ["10.0.0.2:80 10.0.0.2:80 10.0.0.2 10.0.0.2:80 10.0.0.2:80 10.0.0.2:80 80 - -"]
      );
    }

    #[test]
    fn a_try_without_a_host_keeps_the_upstream_info_of_the_try_before() {
      for failure in [
        UpstreamFailure::NoHealthyUpstream,
        UpstreamFailure::ClusterNotFound,
      ] {
        let (mut c, _, sink) = logged(retry_routes("connect-failure", |_| {}), None);
        c.on_downstream_data(GET, false);
        c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
        c.on_timer(2);
        c.on_upstream_failure(2, failure, "");
        assert_eq!(
          lines(&sink),
          ["503 UH 0 19 no_healthy_upstream backend 0 0 - - - refused /"]
        );
      }
      let (mut c, sink) = logging_hosts(retry_routes("connect-failure", |_| {}));
      c.on_downstream_data(GET, false);
      c.on_upstream_host(1, host("10.0.0.1:80", ""));
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      c.on_timer(2);
      c.on_upstream_failure(2, UpstreamFailure::NoHealthyUpstream, "");
      assert_eq!(
        lines(&sink),
        ["10.0.0.1:80 10.0.0.1:80 10.0.0.1 - - - - - -"]
      );
      // A try with a host but no connection has its own upstream info.
      let (mut c, _, sink) = logged(retry_routes("connect-failure", |_| {}), None);
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
      c.on_timer(2);
      c.on_upstream_failure(2, UpstreamFailure::Overflow, "");
      assert_eq!(
        lines(&sink),
        ["503 UO 0 104 upstream_reset_before_response_started{overflow} backend 0 0 - - - - /"]
      );
    }

    #[test]
    fn a_reset_after_an_informational_response_is_late() {
      let (mut c, _, sink) = logged(route_to("backend"), None);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 100 Continue\r\n\r\n", false);
      c.on_upstream_close(1);
      assert_eq!(
        lines(&sink),
        [
          "503 UC 0 95 upstream_reset_after_response_started{connection_termination} backend 0 0 \
           0 - - - /"
        ]
      );
    }

    #[test]
    fn connect_failures() {
      let (mut c, _, sink) = logged(route_to("backend"), None);
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(
        1,
        UpstreamFailure::RemoteConnectionFailure,
        "delayed connect error: 111",
      );
      assert_eq!(
        lines(&sink),
        ["503 UF 0 98 \
          upstream_reset_before_response_started{remote_connection_failure|delayed_connect_error:\
          _111} backend 0 0 - - - delayed_connect_error:_111 /"]
      );
      for (failure, flag) in [
        (UpstreamFailure::ClusterNotFound, "NC"),
        (UpstreamFailure::NoHealthyUpstream, "UH"),
        (UpstreamFailure::Overflow, "UO"),
        (UpstreamFailure::Timeout, "UF"),
      ] {
        let (mut c, _, sink) = logged(route_to("backend"), None);
        c.on_downstream_data(GET, false);
        c.on_upstream_failure(1, failure, "");
        let line = lines(&sink).join("\n");
        assert_eq!(line.split(' ').nth(1), Some(flag), "{line}");
      }
    }

    #[test]
    fn exhausted_retries_come_first() {
      let routes = retry_routes("connect-failure", |p| {
        p.num_retries = Some(crate::with(
          |v: &mut envoy_types::pb::google::protobuf::UInt32Value| v.value = 0,
        ));
      });
      let (mut c, _, sink) = logged(routes, None);
      c.on_downstream_data(GET, false);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      let line = lines(&sink).join("\n");
      assert!(line.starts_with("503 URX,UF 0 "), "{line}");

      let routes = retry_routes("5xx", |p| {
        p.num_retries = Some(crate::with(
          |v: &mut envoy_types::pb::google::protobuf::UInt32Value| v.value = 0,
        ));
      });
      let (mut c, _, sink) = logged(routes, None);
      send(&mut c, GET, 1);
      c.on_upstream_data(1, UNAVAILABLE, false);
      let line = lines(&sink).join("\n");
      assert!(line.starts_with("503 URX 0 0 via_upstream "), "{line}");
    }

    #[test]
    fn a_retry_has_upstream_timings_of_its_own() {
      let (mut c, mono, sink) = logged(retry_routes("5xx", |_| {}), None);
      send(&mut c, GET, 1);
      mono.store(5, Ordering::Relaxed);
      c.on_upstream_data(1, UNAVAILABLE, false);
      mono.store(8, Ordering::Relaxed);
      c.on_timer(2);
      mono.store(9, Ordering::Relaxed);
      c.on_upstream_ready(2);
      mono.store(12, Ordering::Relaxed);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        ["200 - 0 0 via_upstream backend 12 0 9 12 0 - /"]
      );
    }

    #[test]
    fn upstream_resets() {
      for (response, flags) in [
        (&b""[..], "503 UC"),
        (b"HTTP/1.1 200 OK\r\nbad header\r\n\r\n", "502 UPE"),
        (b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", "200 UPE"),
      ] {
        let (mut c, _, sink) = logged(route_to("backend"), None);
        send(&mut c, GET, 1);
        if !response.is_empty() {
          c.on_upstream_data(1, response, false);
        }
        c.on_upstream_close(1);
        let line = lines(&sink).join("\n");
        assert!(line.starts_with(flags), "{line}");
      }
    }

    #[test]
    fn upstream_timeouts() {
      let (mut c, _, sink) = logged(per_try(10), None);
      send(&mut c, GET, 1);
      let timer = c
        .timers
        .iter()
        .find(|(t, _)| matches!(t, Timer::PerTry(_)))
        .map(|(_, token)| *token)
        .unwrap();
      c.on_timer(timer);
      let line = lines(&sink).join("\n");
      assert!(
        line.starts_with("504 UT 0 24 upstream_per_try_timeout "),
        "{line}"
      );
    }

    #[test]
    fn downstream_disconnects() {
      let (mut c, _, sink) = logged(route_to("backend"), None);
      send(&mut c, GET, 1);
      c.on_close();
      assert_eq!(
        lines(&sink),
        ["0 DC 0 0 downstream_remote_disconnect backend 0 0 0 - - - /"]
      );

      let (mut c, _, sink) = logged(route_to("backend"), None);
      c.on_downstream_data(b"GET / HT", false);
      c.on_close();
      assert_eq!(
        lines(&sink),
        ["0 DC 0 0 downstream_remote_disconnect - 0 - - - - - -"]
      );

      let (mut c, _, sink) = logged(route_to("backend"), None);
      c.on_close();
      assert!(lines(&sink).is_empty(), "a connection without a request");
    }

    #[test]
    fn downstream_protocol_errors() {
      let (mut c, _, sink) = logged(route_to("backend"), None);
      c.on_downstream_data(b"BAD\r\n\r\n", false);
      c.on_close();
      let line = lines(&sink).join("\n");
      assert!(
        line.starts_with("400 DPE 0 11 http1.codec_error - "),
        "{line}"
      );
    }

    #[test]
    fn an_internal_redirect_logs_both_streams() {
      use envoy_types::pb::envoy::config::route::v3::InternalRedirectPolicy;
      let routes =
        routes_with(|a| a.internal_redirect_policy = Some(InternalRedirectPolicy::default()));
      let (mut c, _, sink) = logged(routes, None);
      send(
        &mut c,
        b"POST /first HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody",
        1,
      );
      c.on_upstream_data(
        1,
        b"HTTP/1.1 302 Found\r\nlocation: http://h/next\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      c.on_upstream_ready(2);
      c.on_upstream_data(2, OK, false);
      assert_eq!(
        lines(&sink),
        [
          "302 - 4 0 internal_redirect backend 0 0 0 0 - - /next",
          "200 - 8 0 via_upstream backend 0 0 0 0 0 - /next"
        ],
        "the first stream is logged with the redirect's status and the request it became"
      );
    }

    #[test]
    fn a_redirect_without_a_route_leaves_the_stream_without_one() {
      use envoy_types::pb::envoy::config::route::v3::{route_match, InternalRedirectPolicy};
      let mut routes =
        routes_with(|a| a.internal_redirect_policy = Some(InternalRedirectPolicy::default()));
      routes.virtual_hosts[0].routes[0]
        .r#match
        .as_mut()
        .unwrap()
        .path_specifier = Some(route_match::PathSpecifier::Prefix("/first".to_string()));
      let (mut c, _, sink) = logged(routes, None);
      send(&mut c, b"GET /first HTTP/1.1\r\nhost: h\r\n\r\n", 1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 302 Found\r\nlocation: http://h/next\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(
        lines(&sink),
        ["302 - 0 0 via_upstream - 0 0 0 0 0 - /first"],
        "the redirect is not followed, but the route cache was cleared for it"
      );
    }

    #[test]
    fn a_failed_websocket_handshake_has_its_own_details() {
      let settings = Settings {
        upgrades: vec![crate::upgrade::UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let (mut c, _, sink) = logged_with(route_to("backend"), None, settings);
      send(
        &mut c,
        b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
          websocket\r\nsec-websocket-key: k\r\n\r\n",
        1,
      );
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      assert_eq!(
        lines(&sink),
        ["200 - 0 0 websocket_handshake_unsuccessful backend 0 - - 0 0 - /ws"]
      );
    }

    #[test]
    fn response_flag_filters() {
      let filter = |flags: &[&str]| {
        Some(crate::with(|f: &mut AccessLogFilter| {
          f.filter_specifier = Some(FilterSpecifier::ResponseFlagFilter(crate::with(
            |r: &mut ResponseFlagFilter| r.flags = flags.iter().map(|s| s.to_string()).collect(),
          )))
        }))
      };
      for (flags, logged_ok, logged_nr) in [
        (&[][..], false, true),
        (&["NR"][..], false, true),
        (&["UF", "UH"][..], false, false),
      ] {
        let (mut c, _, sink) = logged(no_routes(), filter(flags));
        c.on_downstream_data(GET, false);
        assert_eq!(!lines(&sink).is_empty(), logged_nr, "{flags:?}");
        let (mut c, _, sink) = logged(route_to("backend"), filter(flags));
        send(&mut c, GET, 1);
        c.on_upstream_data(1, OK, false);
        assert_eq!(!lines(&sink).is_empty(), logged_ok, "{flags:?}");
      }
    }
  }

  mod router_stats {
    use super::*;

    #[test]
    fn filters_charge_counters_and_response_codes_of_internal_requests() {
      let (mut c, _) = connection(Behavior::Deny);
      let a = c.on_downstream_data(
        b"GET / HTTP/1.1\r\nhost: h\r\nx-deny: 1\r\nx-deny-charge: 1\r\n\r\n",
        false,
      );
      assert_eq!(charged(&a), ["auth:ext_authz.denied", "auth:401"]);
      let names = a.iter().find_map(|a| match a {
        Action::RouterStat(RouterStat::Code { names, .. }) => Some(names.clone()),
        _ => None,
      });
      assert!(names.unwrap().internal);
      let a = c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\nx-deny: 1\r\n\r\n", false);
      assert!(charged(&a).is_empty());
    }

    /// What the actions charge of the router's stats that Envoy keeps.
    fn charged(actions: &[Action]) -> Vec<String> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::RouterStat(s) => Some(s),
          _ => None,
        })
        .map(|s| match s {
          RouterStat::Counter { cluster, name } => format!("{cluster}:{name}"),
          RouterStat::Grpc { names, web, stat } => {
            format!(
              "{}:grpc{}:{stat:?}",
              names.cluster,
              if *web { "-web" } else { "" }
            )
          },
          RouterStat::Code {
            cluster,
            id,
            status,
            canary,
            ..
          } => format!(
            "{cluster}:{status}{}{}",
            id.map_or(String::new(), |id| format!("@{id}")),
            if *canary { "+canary" } else { "" }
          ),
          RouterStat::RetriedCode {
            cluster,
            status,
            exclude,
          } => format!(
            "{cluster}:retry.{status}{}",
            if *exclude { "!" } else { "" }
          ),
          RouterStat::Time { cluster, id, .. } => format!(
            "{cluster}:time{}",
            id.map_or(String::new(), |id| format!("@{id}"))
          ),
          RouterStat::Cluster { cluster, stat } => format!("{cluster}:{stat:?}"),
          RouterStat::Route { names, stat } => format!(
            "{}|{}|{}:{stat:?}",
            names.virtual_host, names.virtual_cluster, names.route
          ),
          RouterStat::Host { id, stat } => format!("host{id}:{stat:?}"),
        })
        .collect()
    }

    fn with_stat_prefix(
      mut rc: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
      rc.virtual_hosts[0].name = "vh".to_string();
      rc.virtual_hosts[0].routes[0].stat_prefix = "rt".to_string();
      rc
    }

    #[test]
    fn a_forwarded_response_charges_its_code_host_and_time() {
      let (mut c, _) =
        connection_with_routes(Behavior::Pass, with_stat_prefix(route_to("backend")));
      let mut got = charged(&c.on_downstream_data(GET, false));
      got.extend(charged(&c.on_upstream_ready(1)));
      got.extend(charged(&c.on_upstream_data(1, OK, false)));
      assert_eq!(
        got,
        [
          "vh||rt:Total",
          "backend:200@1",
          "host1:Success",
          "backend:time@1"
        ]
      );

      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      let got = charged(&c.on_upstream_data(
        1,
        b"HTTP/1.1 503 Service Unavailable\r\nx-envoy-upstream-canary: true\r\n\
          content-length: 0\r\n\r\n",
        false,
      ));
      assert_eq!(
        got,
        ["backend:503@1+canary", "host1:Error", "backend:time@1"],
        "no route stats without a virtual cluster or a stat prefix"
      );
    }

    #[test]
    fn a_health_check_charges_no_code_or_time() {
      const HC: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\nx-health-check: 1\r\n\r\n";
      let (mut c, _) =
        connection_with_routes(Behavior::Annotate, with_stat_prefix(route_to("backend")));
      let mut got = charged(&c.on_downstream_data(HC, false));
      got.extend(charged(&c.on_upstream_ready(1)));
      got.extend(charged(&c.on_upstream_data(1, OK, false)));
      assert_eq!(got, ["vh||rt:Total", "host1:Success"]);

      let (mut c, _) = connection(Behavior::Annotate);
      send(&mut c, HC, 1);
      let got = charged(&c.on_upstream_data(
        1,
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
        false,
      ));
      assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    fn a_health_check_is_charged_to_tracing_but_not_to_the_downstream_codes() {
      for (request, health_check) in [
        (
          &b"GET / HTTP/1.1\r\nhost: h\r\nx-health-check: 1\r\n\r\n"[..],
          true,
        ),
        (GET, false),
      ] {
        let settings = Settings {
          stats: Stats::indexed(),
          tracing: Some(crate::tracing::TracingConfig::default()),
          ..test_settings()
        };
        let (mut c, _) =
          connection_with_settings(Behavior::Annotate, route_to("backend"), settings);
        let mut d = crate::downstream::tests::FakeConnection::default();
        crate::downstream::scoped(&mut d, || {
          send(&mut c, request, 1);
          c.on_upstream_data(1, OK, false);
        });
        let stats = tally(&mut d);
        let counted = |name| stats.get(name).copied();
        let (yes, no) = if health_check {
          (Some(1), None)
        } else {
          (None, Some(1))
        };
        assert_eq!(counted("tracing.health_check"), yes, "{stats:?}");
        assert_eq!(counted("tracing.not_traceable"), yes, "{stats:?}");
        assert_eq!(counted("tracing.random_sampling"), no, "{stats:?}");
        assert_eq!(counted("downstream_rq_completed"), no, "{stats:?}");
        assert_eq!(counted("downstream_rq_2xx"), no, "{stats:?}");
        assert_eq!(counted("downstream_rq_total"), Some(1), "{stats:?}");
      }
    }

    #[test]
    fn the_time_needs_the_whole_request_and_response() {
      let (mut c, _) = connection(Behavior::Pass);
      send(
        &mut c,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nab",
        1,
      );
      let got =
        charged(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nx", false));
      assert_eq!(got, ["backend:200@1", "host1:Success"]);
      assert!(charged(&c.on_upstream_data(1, b"y", false)).is_empty());
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nx", false);
      let a = c.on_upstream_data(1, b"y", false);
      let time = a.iter().find_map(|a| match a {
        Action::RouterStat(RouterStat::Time { ms, .. }) => Some(*ms),
        _ => None,
      });
      assert!(time.is_some_and(|ms| ms > 0), "{a:?}");
    }

    #[test]
    fn retries_charge_the_retried_code_and_the_retry_stats() {
      let (mut c, _) = connection_with_routes(
        Behavior::Pass,
        with_stat_prefix(retry_routes("5xx", |_| {})),
      );
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_upstream_data(1, UNAVAILABLE, false)),
        ["host1:Error", "backend:retry.503"]
      );
      assert_eq!(
        charged(&c.on_timer(2)),
        [
          "backend:Retry",
          "vh||rt:Retry",
          "backend:RetryBackoffExponential"
        ]
      );
      assert_eq!(charged(&c.on_upstream_ready(2)), ["vh||rt:Total"]);
      assert_eq!(
        charged(&c.on_upstream_data(2, OK, false)),
        [
          "backend:RetrySuccess",
          "vh||rt:RetrySuccess",
          "backend:200@2",
          "host2:Success",
          "backend:time@2"
        ]
      );
    }

    #[test]
    fn a_retry_after_a_reset_header_backs_off_as_ratelimited() {
      use envoy_types::pb::envoy::config::route::v3::retry_policy::{
        RateLimitedRetryBackOff,
        ResetHeader,
      };
      let (mut c, _) = connection_with_routes(
        Behavior::Pass,
        retry_routes("5xx", |p| {
          p.rate_limited_retry_back_off = Some(crate::with(|r: &mut RateLimitedRetryBackOff| {
            r.reset_headers = vec![crate::with(|h: &mut ResetHeader| {
              h.name = "retry-after".to_string()
            })];
          }));
        }),
      );
      send(&mut c, GET, 1);
      c.on_upstream_data(
        1,
        b"HTTP/1.1 503 Service Unavailable\r\nretry-after: 2\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert_eq!(
        charged(&c.on_timer(2)),
        ["backend:Retry", "backend:RetryBackoffRatelimited"]
      );
    }

    #[test]
    fn retries_that_run_out_charge_the_limit() {
      let (mut c, _) = connection_with_routes(
        Behavior::Pass,
        retry_routes("5xx", |p| {
          p.num_retries = Some(crate::with(
            |n: &mut envoy_types::pb::google::protobuf::UInt32Value| n.value = 1,
          ));
        }),
      );
      send(&mut c, GET, 1);
      c.on_upstream_data(1, UNAVAILABLE, false);
      c.on_timer(2);
      c.on_upstream_ready(2);
      assert_eq!(
        charged(&c.on_upstream_data(2, UNAVAILABLE, false)),
        [
          "backend:RetryLimitExceeded",
          "backend:503@2",
          "host2:Error",
          "backend:time@2"
        ]
      );
    }

    #[test]
    fn a_retry_waits_for_the_clusters_retries_circuit_breaker() {
      use std::sync::atomic::Ordering;
      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      let mut d = crate::downstream::tests::FakeConnection::default();
      let held = d.retries_held.clone();
      crate::downstream::scoped(&mut d, || {
        send(&mut c, GET, 1);
        c.on_upstream_data(1, UNAVAILABLE, false);
        assert_eq!(held.load(Ordering::SeqCst), 1);
        c.on_timer(2);
        c.on_upstream_ready(2);
        // The request holds its retry until it is retried again or ends.
        assert_eq!(held.load(Ordering::SeqCst), 1);
        c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
        assert_eq!(held.load(Ordering::SeqCst), 0);
      });

      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      let mut d = crate::downstream::tests::FakeConnection::default();
      d.open_retry_breakers.push("backend".to_string());
      let held = d.retries_held.clone();
      let charged_all = crate::downstream::scoped(&mut d, || {
        send(&mut c, GET, 1);
        charged(&c.on_upstream_data(1, UNAVAILABLE, false))
      });
      assert_eq!(held.load(Ordering::SeqCst), 0);
      assert_eq!(
        charged_all,
        [
          "backend:RetryOverflow",
          "backend:503@1",
          "host1:Error",
          "backend:time@1"
        ]
      );

      // The circuit breaker is asked before `upstream.use_retry`: an open one overflows a retry
      // that the runtime turns down, and a closed one is not held for it.
      use crate::runtime::tests::{with_values, Value};
      for open in [true, false] {
        let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
        let mut d = crate::downstream::tests::FakeConnection::default();
        if open {
          d.open_retry_breakers.push("backend".to_string());
        }
        let held = d.retries_held.clone();
        let charged_all = with_values(&[("upstream.use_retry", Value::Int(0))], || {
          crate::downstream::scoped(&mut d, || {
            send(&mut c, GET, 1);
            charged(&c.on_upstream_data(1, UNAVAILABLE, false))
          })
        });
        assert_eq!(held.load(Ordering::SeqCst), 0);
        assert_eq!(
          charged_all.contains(&"backend:RetryOverflow".to_string()),
          open,
          "{charged_all:?}"
        );
      }
    }

    #[test]
    fn a_request_takes_the_cluster_s_requests_circuit_breaker_while_it_is_on_a_connection() {
      use std::sync::atomic::Ordering;
      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      let mut d = crate::downstream::tests::FakeConnection::default();
      let held = d.requests_held.clone();
      crate::downstream::scoped(&mut d, || {
        send(&mut c, GET, 1);
        assert_eq!(held.load(Ordering::SeqCst), 1);
        c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
      });
      assert_eq!(held.load(Ordering::SeqCst), 0);

      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      let mut d = crate::downstream::tests::FakeConnection::default();
      d.open_request_breakers.push("backend".to_string());
      let held = d.requests_held.clone();
      let t = crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(GET, false);
        text(&c.on_upstream_ready(1))
      });
      assert_eq!(held.load(Ordering::SeqCst), 0);
      assert_eq!(t[0], "UPCLOSE1", "{t:?}");
      assert!(t[1].starts_with("DOWN:HTTP/1.1 503 "), "{t:?}");
    }

    #[test]
    fn upstream_failures_charge_the_router_s_reply() {
      for (failure, expected) in [
        (
          UpstreamFailure::RemoteConnectionFailure,
          &["backend:503@1", "host1:Error"][..],
        ),
        (UpstreamFailure::Overflow, &["backend:503@1", "host1:Error"]),
        (UpstreamFailure::NoHealthyUpstream, &["backend:503"]),
        (UpstreamFailure::ClusterNotFound, &[]),
      ] {
        let (mut c, _) = connection(Behavior::Pass);
        c.on_downstream_data(GET, false);
        let got = charged(&c.on_upstream_failure(1, failure, ""));
        assert_eq!(got, expected, "{failure:?}");
      }
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      assert!(
        charged(&c.on_upstream_close(1)).is_empty(),
        "the response started"
      );
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_upstream_data(1, b"bogus\r\n\r\n", false)),
        ["backend:502@1", "host1:Error"]
      );
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_upstream_close(1)),
        ["backend:503@1", "host1:Error"]
      );
    }

    #[test]
    fn timeouts_charge_the_cluster_host_and_reply() {
      let (mut c, _) =
        connection_with_routes(Behavior::Pass, with_stat_prefix(route_to("backend")));
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_timer(1)),
        [
          "backend:Timeout",
          "vh||rt:Timeout",
          "host1:Timeout",
          "backend:504@1",
          "host1:Error"
        ]
      );

      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(GET, false);
      assert_eq!(
        charged(&c.on_timer(1)),
        ["backend:Timeout", "backend:504"],
        "a try without a connection has no host"
      );

      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab", false);
      assert_eq!(
        charged(&c.on_timer(1)),
        ["backend:Timeout", "host1:Timeout"],
        "the response started"
      );

      let mut settings = test_settings();
      settings.headers.internal_addresses = Some(Default::default());
      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      c.on_downstream_data(
        b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\n\
          x-envoy-upstream-rq-timeout-alt-response: 1\r\n\r\n",
        false,
      );
      c.on_upstream_ready(1);
      assert_eq!(
        charged(&c.on_timer(1)),
        [
          "backend:Timeout",
          "host1:Timeout",
          "backend:204@1",
          "host1:Error"
        ]
      );

      let (mut c, _) = connection_with_routes(Behavior::Pass, per_try(100));
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_timer(2)),
        [
          "backend:PerTryTimeout",
          "host1:Timeout",
          "backend:504@1",
          "host1:Error"
        ]
      );
    }

    #[test]
    fn a_hedged_per_try_timeout_charges_no_timeout() {
      let (mut c, _) = connection_with_routes(Behavior::Pass, hedged(|_| {}));
      send(&mut c, GET, 1);
      assert!(charged(&c.on_timer(2)).is_empty());
      assert_eq!(
        charged(&c.on_timer(3)),
        ["backend:Retry", "backend:RetryBackoffExponential"]
      );
    }

    #[test]
    fn grpc_responses_charge_the_host_by_their_grpc_status() {
      const GRPC: &[u8] =
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ncontent-length: 0\r\n\r\n";
      let host = |actions: &[Action]| {
        charged(actions)
          .into_iter()
          .filter(|s| s.starts_with("host"))
          .collect::<Vec<_>>()
      };
      for (response, expected) in [
        (
          &b"HTTP/1.1 200 OK\r\ngrpc-status: 0\r\ncontent-length: 0\r\n\r\n"[..],
          "host1:Success",
        ),
        (
          b"HTTP/1.1 200 OK\r\ngrpc-status: 14\r\ncontent-length: 0\r\n\r\n",
          "host1:Error",
        ),
        (
          b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
          "host1:Error",
        ),
      ] {
        let (mut c, _) = connection(Behavior::Pass);
        send(&mut c, GRPC, 1);
        assert_eq!(host(&c.on_upstream_data(1, response, false)), [expected]);
      }
      const STREAMED: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
      for (trailers, expected) in [
        (&b"0\r\ngrpc-status: 0\r\n\r\n"[..], "host1:Success"),
        (b"0\r\ngrpc-status: 2\r\n\r\n", "host1:Error"),
      ] {
        let (mut c, _) = connection(Behavior::Pass);
        send(&mut c, GRPC, 1);
        c.client.set_enable_trailers(true);
        assert!(host(&c.on_upstream_data(1, STREAMED, false)).is_empty());
        assert_eq!(host(&c.on_upstream_data(1, trailers, false)), [expected]);
      }
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GRPC, 1);
      c.on_upstream_data(1, STREAMED, false);
      assert!(
        host(&c.on_upstream_data(1, b"0\r\ngrpc-status: 0\r\n\r\n", false)).is_empty(),
        "dropped trailers decide nothing"
      );
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
      send(&mut c, GRPC, 1);
      c.on_upstream_data(1, STREAMED, false);
      let mut got = Vec::new();
      let stats = stats_of(&mut c, |c| got = host(&c.on_upstream_close(1)));
      assert_eq!(got, ["host1:Error"]);
      assert_eq!(
        stats.get("rq_reset_after_downstream_response_started"),
        Some(&1)
      );
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
      send(&mut c, GET, 1);
      c.on_upstream_data(1, STREAMED, false);
      let stats = stats_of(&mut c, |c| {
        c.on_upstream_close(1);
      });
      assert_eq!(
        stats.get("rq_reset_after_downstream_response_started"),
        None
      );
    }

    #[test]
    fn without_dynamic_stats_no_codes_or_times_are_charged() {
      let mut settings = test_settings();
      settings.router.dynamic_stats_disabled = true;
      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_upstream_data(1, OK, false)),
        ["host1:Success"]
      );
      let mut settings = test_settings();
      settings.router.dynamic_stats_disabled = true;
      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_timer(1)),
        ["backend:Timeout", "host1:Timeout"]
      );
    }

    #[test]
    fn informational_responses_charge_their_code() {
      let mut c = proxying_100_continue(route_to("backend"));
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_upstream_data(
          1,
          b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n",
          false
        )),
        ["backend:103@1"],
        "the upstream codec gives the router only the first"
      );
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, GET, 1);
      c.on_upstream_data(1, b"HTTP/1.1 100 Continue\r\n\r\n", false);
      assert_eq!(
        charged(&c.on_upstream_close(1)),
        Vec::<String>::new(),
        "an informational response starts the response for the router"
      );
    }

    #[test]
    fn max_stream_durations_and_abandoned_buffers_charge_the_cluster() {
      let mut settings = test_settings();
      settings.headers.internal_addresses = Some(Default::default());
      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      let a = c.on_downstream_data(
        b"GET / HTTP/1.1\r\nhost: h\r\nx-forwarded-for: 10.0.0.1\r\n\
          x-envoy-upstream-stream-duration-ms: 100\r\n\r\n",
        false,
      );
      let a = [a, c.on_upstream_ready(1)].concat();
      let token = a
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 100 } => Some(*token),
          _ => None,
        })
        .unwrap();
      assert_eq!(charged(&c.on_timer(token)), ["backend:MaxDurationReached"]);

      let (mut c, _) = connection_with_routes(Behavior::Pass, buffer_limited(3));
      c.on_downstream_data(POST, false);
      let a = [c.on_downstream_data(b"abcd", false), c.on_upstream_ready(1)].concat();
      assert_eq!(charged(&a), ["backend:RetryOrShadowAbandoned"]);
    }

    #[test]
    fn internal_redirects_charge_whether_they_are_followed() {
      use envoy_types::pb::envoy::config::route::v3::InternalRedirectPolicy;
      let redirecting = || {
        let rc =
          routes_with(|a| a.internal_redirect_policy = Some(InternalRedirectPolicy::default()));
        connection_with_routes(Behavior::Pass, rc).0
      };
      let mut c = redirecting();
      send(&mut c, GET, 1);
      assert_eq!(
        charged(&c.on_upstream_data(
          1,
          b"HTTP/1.1 302 Found\r\nlocation: http://h/next\r\ncontent-length: 0\r\n\r\n",
          false
        )),
        ["backend:InternalRedirectSucceeded"]
      );
      let mut c = redirecting();
      send(&mut c, GET, 1);
      let got =
        charged(&c.on_upstream_data(1, b"HTTP/1.1 302 Found\r\ncontent-length: 0\r\n\r\n", false));
      assert_eq!(got[0], "backend:InternalRedirectFailed");
      assert_eq!(got[1], "backend:302@1");
      let mut c = redirecting();
      send(&mut c, GET, 1);
      let got = charged(&c.on_upstream_data(
        1,
        b"HTTP/1.1 301 Moved Permanently\r\nlocation: http://h/x\r\ncontent-length: 0\r\n\r\n",
        false,
      ));
      assert_eq!(got[0], "backend:301@1", "not a redirect code of the policy");
    }

    #[test]
    fn an_internal_redirect_charges_its_trace_and_the_new_stream_starts_untraced() {
      use envoy_types::pb::envoy::config::route::v3::InternalRedirectPolicy;
      let rc =
        routes_with(|a| a.internal_redirect_policy = Some(InternalRedirectPolicy::default()));
      let settings = Settings {
        stats: Stats::indexed(),
        tracing: Some(crate::tracing::TracingConfig {
          request_id_sampling: true,
          ..Default::default()
        }),
        ..test_settings()
      };
      let (mut c, _) = connection_with_settings(Behavior::Pass, rc, settings);
      let mut d = crate::downstream::tests::FakeConnection::default();
      let up = crate::downstream::scoped(&mut d, || {
        send(
          &mut c,
          b"GET / HTTP/1.1\r\nhost: h\r\nx-request-id: 12345678-1234-4234-1234-123456789012\r\n\r\n",
          1,
        );
        c.on_upstream_data(
          1,
          b"HTTP/1.1 302 Found\r\nlocation: http://h/next\r\ncontent-length: 0\r\n\r\n",
          false,
        );
        let up = text(&c.on_upstream_ready(2));
        c.on_upstream_data(2, OK, false);
        up
      });
      assert!(
        up[0].contains("\r\nx-request-id: 12345678-1234-9234-1234-123456789012\r\n"),
        "{up:?}"
      );
      let stats = tally(&mut d);
      assert_eq!(stats.get("tracing.random_sampling"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("tracing.not_traceable"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("downstream_rq_3xx"), None, "{stats:?}");
      assert_eq!(stats.get("downstream_rq_2xx"), Some(&1), "{stats:?}");
    }

    #[test]
    fn an_internal_redirect_of_a_health_check_is_not_traced() {
      use envoy_types::pb::envoy::config::route::v3::InternalRedirectPolicy;
      let rc =
        routes_with(|a| a.internal_redirect_policy = Some(InternalRedirectPolicy::default()));
      let settings = Settings {
        stats: Stats::indexed(),
        tracing: Some(crate::tracing::TracingConfig::default()),
        ..test_settings()
      };
      let (mut c, _) = connection_with_settings(Behavior::Annotate, rc, settings);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        send(
          &mut c,
          b"GET / HTTP/1.1\r\nhost: h\r\nx-health-check: 1\r\n\r\n",
          1,
        );
        c.on_upstream_data(
          1,
          b"HTTP/1.1 302 Found\r\nlocation: http://h/next\r\ncontent-length: 0\r\n\r\n",
          false,
        );
        c.on_upstream_ready(2);
        c.on_upstream_data(2, OK, false);
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("tracing.not_traceable"), Some(&2), "{stats:?}");
      assert_eq!(stats.get("tracing.random_sampling"), None, "{stats:?}");
      assert_eq!(stats.get("downstream_rq_2xx"), None, "{stats:?}");
    }

    fn mirrored(settings: Settings) -> Connection {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      connection_with_settings(Behavior::Pass, rc, settings).0
    }

    #[test]
    fn mirrors_charge_the_async_client_s_stats() {
      let mut settings = test_settings();
      settings.router.dynamic_stats_disabled = true;
      let mut c = mirrored(settings);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      let a = c.on_upstream_data(2, OK, false);
      assert_eq!(
        charged(&a),
        ["mirror:200@2", "host2:Success", "mirror:time@2"],
        "the async client's router charges dynamic stats"
      );
      let names = a.iter().find_map(|a| match a {
        Action::RouterStat(RouterStat::Code { names, .. }) => Some(names.clone()),
        _ => None,
      });
      assert_eq!(
        names.as_deref(),
        Some(&StatNames {
          internal: true,
          ..StatNames::default()
        }),
        "the async client's requests are internal, with no virtual host"
      );
      assert_eq!(charged(&c.on_upstream_ready(1)), Vec::<String>::new());
      assert_eq!(
        charged(&c.on_upstream_data(1, OK, false)),
        ["host1:Success"],
        "the stream's own stats are not dynamic"
      );

      for (response, expected) in [
        (
          &b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n"[..],
          &["mirror:503@2", "host2:Error", "mirror:time@2"][..],
        ),
        (
          b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n",
          &["mirror:100@2"],
        ),
        (
          b"HTTP/1.1 200 OK\r\nx-envoy-upstream-canary: true\r\ncontent-length: 0\r\n\r\n",
          &["mirror:200@2+canary", "host2:Success", "mirror:time@2"],
        ),
        (b"bogus\r\n\r\n", &["mirror:502@2", "host2:Error"]),
      ] {
        let mut c = mirrored(test_settings());
        c.on_downstream_data(GET, false);
        c.on_upstream_ready(2);
        assert_eq!(charged(&c.on_upstream_data(2, response, false)), expected);
      }
    }

    #[test]
    fn mirrors_that_end_without_a_response_charge_the_router_s() {
      for (failure, expected) in [
        (
          UpstreamFailure::RemoteConnectionFailure,
          &["mirror:503@2", "host2:Error"][..],
        ),
        (UpstreamFailure::Overflow, &["mirror:503@2", "host2:Error"]),
        (UpstreamFailure::NoHealthyUpstream, &["mirror:503"]),
        (UpstreamFailure::ClusterNotFound, &[]),
      ] {
        let mut c = mirrored(test_settings());
        c.on_downstream_data(GET, false);
        assert_eq!(
          charged(&c.on_upstream_failure(2, failure, "")),
          expected,
          "{failure:?}"
        );
      }

      let mut c = mirrored(test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      assert_eq!(
        charged(&c.on_upstream_close(2)),
        ["mirror:503@2", "host2:Error"]
      );
      let mut c = mirrored(test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      c.on_upstream_data(2, b"HTTP/1.1 100 Continue\r\n\r\n", false);
      assert_eq!(
        charged(&c.on_upstream_close(2)),
        Vec::<String>::new(),
        "an informational response starts the response for the router"
      );

      let mut c = mirrored(test_settings());
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      assert!(
        charged(&c.on_upstream_close(2)).is_empty(),
        "the response started"
      );
    }

    #[test]
    fn mirror_timeouts_charge_the_cluster_and_the_host() {
      let shadow_timer = |c: &mut Connection| {
        c.on_downstream_data(GET, false)
          .iter()
          .filter_map(|a| match a {
            Action::SetTimer { token, .. } => Some(*token),
            _ => None,
          })
          .next()
          .unwrap()
      };
      let mut c = mirrored(test_settings());
      let token = shadow_timer(&mut c);
      assert_eq!(
        charged(&c.on_timer(token)),
        ["mirror:Timeout", "mirror:504"],
        "no host yet"
      );

      let mut c = mirrored(test_settings());
      let token = shadow_timer(&mut c);
      c.on_upstream_ready(2);
      assert_eq!(
        charged(&c.on_timer(token)),
        [
          "mirror:Timeout",
          "host2:Timeout",
          "mirror:504@2",
          "host2:Error"
        ]
      );

      let mut c = mirrored(test_settings());
      let token = shadow_timer(&mut c);
      c.on_upstream_ready(2);
      c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      assert_eq!(
        charged(&c.on_timer(token)),
        ["mirror:Timeout", "host2:Timeout"],
        "the response started"
      );
    }

    #[test]
    fn grpc_mirrors_charge_the_host_by_their_grpc_status() {
      const GRPC: &[u8] =
        b"POST /s/m HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ncontent-length: 0\r\n\r\n";
      for (response, expected) in [
        (
          &b"HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\ngrpc-status: 14\r\ncontent-length: 0\r\n\r\n"[..],
          &["mirror:200@2", "host2:Error", "mirror:time@2"][..],
        ),
        (
          b"HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\ngrpc-status: 0\r\ncontent-length: 0\r\n\r\n",
          &["mirror:200@2", "host2:Success", "mirror:time@2"],
        ),
      ] {
        let mut c = mirrored(test_settings());
        c.on_downstream_data(GRPC, false);
        c.on_upstream_ready(2);
        assert_eq!(charged(&c.on_upstream_data(2, response, false)), expected);
      }
      let mut c = mirrored(test_settings());
      c.on_downstream_data(GRPC, false);
      c.on_upstream_ready(2);
      assert_eq!(
        charged(&c.on_upstream_data(
          2,
          b"HTTP/1.1 200 OK\r\ncontent-type: application/grpc\r\ntransfer-encoding: chunked\r\n\r\n",
          false
        )),
        ["mirror:200@2"],
        "the trailers decide"
      );
      assert_eq!(
        charged(&c.on_upstream_close(2)),
        ["host2:Error"],
        "a reset after the headers fails the host"
      );
    }

    fn calling_out(extra: &str) -> (Connection, Vec<Action>) {
      let (mut c, _) = connection(Behavior::Callout);
      let request = format!("GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\n{extra}\r\n");
      let a = c.on_downstream_data(request.as_bytes(), false);
      (c, a)
    }

    #[test]
    fn callouts_charge_the_async_client_s_stats() {
      for (response, expected) in [
        (
          &b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"[..],
          &["auth:200@1", "host1:Success", "auth:time@1"][..],
        ),
        (
          b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n\
            HTTP/1.1 204 No Content\r\n\r\n",
          &["auth:100@1", "auth:204@1", "host1:Success", "auth:time@1"],
        ),
        (
          b"HTTP/1.1 504 Gateway Timeout\r\ncontent-length: 0\r\n\r\n",
          &["auth:504@1", "host1:Error", "auth:time@1"],
        ),
        (b"bogus\r\n\r\n", &["auth:502@1", "host1:Error"]),
      ] {
        let (mut c, _) = calling_out("");
        c.on_upstream_ready(1);
        assert_eq!(charged(&c.on_upstream_data(1, response, false)), expected);
      }

      let (mut c, _) = calling_out("");
      c.on_upstream_ready(1);
      assert_eq!(
        charged(&c.on_upstream_close(1)),
        ["auth:503@1", "host1:Error"]
      );
      let (mut c, _) = calling_out("");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 100 Continue\r\n\r\n", false);
      assert_eq!(
        charged(&c.on_upstream_close(1)),
        Vec::<String>::new(),
        "an informational response starts the response for the router"
      );
      let (mut c, _) = calling_out("");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      assert!(
        charged(&c.on_upstream_close(1)).is_empty(),
        "the response started"
      );

      for (failure, expected) in [
        (
          UpstreamFailure::LocalConnectionFailure,
          &["auth:503@1", "host1:Error"][..],
        ),
        (UpstreamFailure::NoHealthyUpstream, &["auth:503"]),
        (UpstreamFailure::ClusterNotFound, &[]),
      ] {
        let (mut c, _) = calling_out("");
        assert_eq!(
          charged(&c.on_upstream_failure(1, failure, "")),
          expected,
          "{failure:?}"
        );
      }
    }

    /// The token of the timer the actions set last.
    fn last_timer(actions: &[Action]) -> u64 {
      actions
        .iter()
        .rev()
        .find_map(|a| match a {
          Action::SetTimer { token, .. } => Some(*token),
          _ => None,
        })
        .unwrap()
    }

    const UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n";

    #[test]
    fn a_callout_is_retried_as_its_policy_says() {
      let (mut c, _) = calling_out("x-callout-retry: 5xx;2\r\n");
      c.on_upstream_ready(1);
      // The try is over, its connection goes back, and the next waits for its backoff.
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      assert_eq!(charged(&a), ["host1:Error", "auth:retry.503"]);
      assert_eq!(text(&a), ["RELEASE1"]);
      let a = c.on_timer(last_timer(&a));
      assert_eq!(charged(&a), ["auth:Retry", "auth:RetryBackoffExponential"]);
      assert_eq!(text(&a), ["CONNECT2:auth"]);
      // The retry of a callout has the callout's body, empty as it is.
      assert_eq!(
        text(&c.on_upstream_ready(2)),
        [
          "UP2:GET /check HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\ntransfer-encoding: \
           chunked\r\n\r\n0\r\n\r\n"
        ]
      );
      let a = c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
      assert_eq!(
        charged(&a),
        [
          "auth:RetrySuccess",
          "auth:200@2",
          "host2:Success",
          "auth:time@2"
        ]
      );
      assert!(text(&a).contains(&"RELEASE2".to_string()));
    }

    #[test]
    fn a_callout_gives_up_after_its_retries() {
      let (mut c, log) = connection(Behavior::Callout);
      let request = "GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\nx-callout-retry: \
                     5xx,connect-failure;1\r\n\r\n";
      c.on_downstream_data(request.as_bytes(), false);
      // A connection that cannot be had is retried too, and charges its host.
      let a = c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(charged(&a), ["host1:Error"]);
      assert_eq!(outliers(&a), ["1:ConnectFailed:0"]);
      assert_eq!(text(&a), Vec::<String>::new());
      let a = c.on_timer(last_timer(&a));
      assert_eq!(text(&a), ["CONNECT2:auth"]);
      let a = c.on_upstream_failure(2, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(
        charged(&a),
        ["auth:RetryLimitExceeded", "auth:503@2", "host2:Error"]
      );
      let done: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("callout_done"))
        .cloned()
        .collect();
      assert_eq!(
        done,
        [
          "callout_done(1, 503 upstream connect error or disconnect/reset before headers. retried \
           and the latest reset reason: remote connection failure)"
        ]
      );
    }

    #[test]
    fn a_callout_s_headers_ask_for_retries_and_do_not_go_on() {
      let (mut c, _) = connection(Behavior::Callout);
      let request = "GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\nx-callout-add: \
                     x-envoy-retry-on=5xx\r\nx-callout-add: \
                     x-envoy-max-retries=3\r\nx-callout-add: \
                     x-envoy-upstream-rq-per-try-timeout-ms=40\r\nx-callout-add: \
                     x-envoy-upstream-rq-timeout-ms=90\r\n\r\n";
      c.on_downstream_data(request.as_bytes(), false);
      let a = c.on_upstream_ready(1);
      assert_eq!(
        text(&a),
        [
          "UP1:GET /check HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: \
           true\r\nx-envoy-expected-rq-timeout-ms: 40\r\n\r\n"
        ]
      );
      // The per-try timeout starts with the connection, the request being whole.
      let per_try = a
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 40 } => Some(*token),
          _ => None,
        })
        .unwrap();
      let a = c.on_timer(per_try);
      assert_eq!(
        charged(&a),
        ["auth:PerTryTimeout", "host1:Timeout", "host1:Error"]
      );
      assert_eq!(outliers(&a), ["1:Timeout:504"]);
      assert_eq!(text(&a), ["UPCLOSE1"]);
    }

    #[test]
    fn a_callout_s_route_timeout_spans_its_retries() {
      let (mut c, log) = connection(Behavior::Callout);
      let request = "GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\nx-callout-timeout: \
                     50\r\nx-callout-retry: 5xx;2\r\n\r\n";
      let a = c.on_downstream_data(request.as_bytes(), false);
      let first = last_timer(&a);
      c.on_upstream_ready(1);
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      // The route timeout moves to the next try, with what is left of it, and ends the request
      // while that try waits for its backoff: no try is there to charge.
      assert!(a.contains(&Action::CancelTimer(first)), "{a:?}");
      let timers: Vec<u64> = a
        .iter()
        .filter_map(|a| match a {
          Action::SetTimer { token, .. } => Some(*token),
          _ => None,
        })
        .collect();
      assert_eq!(timers.len(), 2, "{a:?}");
      let a = c.on_timer(timers[0]);
      assert_eq!(charged(&a), Vec::<String>::new());
      assert_eq!(outliers(&a), Vec::<String>::new());
      assert!(a.contains(&Action::CancelTimer(timers[1])), "{a:?}");
      let done: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("callout_done"))
        .cloned()
        .collect();
      assert_eq!(done, ["callout_done(1, 504 upstream request timeout)"]);
    }

    #[test]
    fn an_http_stream_is_retried_with_what_went_of_it() {
      let (mut c, log) = connection(Behavior::Stream);
      let request = "POST / HTTP/1.1\r\nhost: h\r\nx-stream: /s\r\nx-stream-open: \
                     hold\r\nx-stream-more: 3\r\nx-callout-retry: \
                     5xx,reset;2\r\ntransfer-encoding: chunked\r\n\r\n1\r\nx\r\n";
      c.on_downstream_data(request.as_bytes(), false);
      assert_eq!(
        text(&c.on_upstream_ready(1)),
        [
          "UP1:POST /s HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\ntransfer-encoding: \
           chunked\r\n\r\n3\r\nmmm\r\n"
        ]
      );
      let a = c.on_upstream_close(1);
      assert_eq!(charged(&a), ["host1:Error"]);
      // What the filter sends while the next try waits goes with that try.
      c.on_downstream_data(b"1\r\ny\r\n", false);
      let a = c.on_timer(last_timer(&a));
      assert_eq!(text(&a), ["CONNECT2:auth"]);
      assert_eq!(
        text(&c.on_upstream_ready(2)),
        [
          "UP2:POST /s HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\ntransfer-encoding: \
           chunked\r\n\r\n6\r\nmmmmmm\r\n"
        ]
      );
      // Once the response starts, nothing of the request is kept, and a reset ends the stream.
      c.on_upstream_data(
        2,
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
        false,
      );
      let a = c.on_upstream_close(2);
      assert_eq!(charged(&a), Vec::<String>::new());
      let log = log.lock().unwrap();
      assert!(log.iter().any(|l| l.starts_with("stream_reset")), "{log:?}");
    }

    #[test]
    fn an_http_stream_that_outgrows_the_retry_buffer_is_not_retried() {
      let run = |waiting: bool| {
        let (mut c, log) = connection(Behavior::Stream);
        let request = "POST / HTTP/1.1\r\nhost: h\r\nx-stream: /s\r\nx-stream-open: \
                       hold\r\nx-stream-more: 40000\r\nx-callout-retry: \
                       5xx,reset;2\r\ntransfer-encoding: chunked\r\n\r\n1\r\nx\r\n";
        c.on_downstream_data(request.as_bytes(), false);
        c.on_upstream_ready(1);
        if waiting {
          c.on_upstream_close(1);
        }
        let a = c.on_downstream_data(b"1\r\ny\r\n", false);
        let log = log.lock().unwrap().clone();
        (c, a, log)
      };
      // With a try in flight, the request goes on without retries.
      let (mut c, a, _) = run(false);
      assert_eq!(charged(&a), ["auth:RetryOrShadowAbandoned"]);
      assert_eq!(text(&a).len(), 1, "{:?}", text(&a));
      let a = c.on_upstream_close(1);
      assert_eq!(charged(&a), ["auth:503@1", "host1:Error"]);
      // With none, the router answers for the upstream.
      let (_, a, log) = run(true);
      assert_eq!(charged(&a), ["auth:RetryOrShadowAbandoned"]);
      assert!(log.iter().any(|l| l.contains("507")), "{log:?}");
    }

    #[test]
    fn callouts_without_the_internal_header_charge_external_stats() {
      let internal = |a: &[Action]| {
        a.iter()
          .filter_map(|a| match a {
            Action::RouterStat(RouterStat::Code { names, .. } | RouterStat::Time { names, .. }) => {
              Some(names.internal)
            },
            _ => None,
          })
          .collect::<Vec<_>>()
      };
      for (extra, expected) in [("", true), ("x-callout-skip-internal: 1\r\n", false)] {
        let (mut c, _) = calling_out(extra);
        c.on_upstream_ready(1);
        let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
        assert_eq!(internal(&a), [expected, expected], "{extra}");
        let (mut c, _) = calling_out(extra);
        let a = c.on_upstream_failure(1, UpstreamFailure::NoHealthyUpstream, "");
        assert_eq!(internal(&a), [expected], "{extra}");
      }
    }

    #[test]
    fn callout_timeouts_charge_the_cluster_and_the_host() {
      let token = |a: &[Action]| {
        a.iter()
          .find_map(|a| match a {
            Action::SetTimer { token, ms: 100 } => Some(*token),
            _ => None,
          })
          .unwrap()
      };
      let (mut c, a) = calling_out("x-callout-timeout: 100\r\n");
      assert_eq!(
        charged(&c.on_timer(token(&a))),
        ["auth:Timeout", "auth:504"],
        "no host yet"
      );
      let (mut c, a) = calling_out("x-callout-timeout: 100\r\n");
      c.on_upstream_ready(1);
      assert_eq!(
        charged(&c.on_timer(token(&a))),
        ["auth:Timeout", "host1:Timeout", "auth:504@1", "host1:Error"]
      );
      let (mut c, a) = calling_out("x-callout-timeout: 100\r\n");
      c.on_upstream_ready(1);
      c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      assert_eq!(
        charged(&c.on_timer(token(&a))),
        ["auth:Timeout", "host1:Timeout"],
        "the response started"
      );
    }

    #[test]
    fn a_retry_to_a_missing_cluster_charges_the_cluster_it_had() {
      use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
      use envoy_types::pb::envoy::config::route::v3::weighted_cluster::ClusterWeight;
      use envoy_types::pb::envoy::config::route::v3::WeightedCluster;
      use envoy_types::pb::google::protobuf::UInt32Value;
      let mut rc = retry_routes("connect-failure", |p| p.refresh_cluster_on_retry = true);
      if let Some(envoy_types::pb::envoy::config::route::v3::route::Action::Route(a)) =
        &mut rc.virtual_hosts[0].routes[0].action
      {
        a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(crate::with(
          |w: &mut WeightedCluster| {
            w.clusters = ["one", "two"]
              .iter()
              .map(|n| {
                crate::with(|c: &mut ClusterWeight| {
                  c.name = n.to_string();
                  c.weight = Some(crate::with(|v: &mut UInt32Value| v.value = 1));
                })
              })
              .collect();
          },
        )));
      }
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      assert_eq!(text(&c.on_downstream_data(GET, false)), ["CONNECT1:one"]);
      c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      assert_eq!(text(&c.on_timer(2)), ["CONNECT2:two"]);
      assert_eq!(
        charged(&c.on_upstream_failure(2, UpstreamFailure::ClusterNotFound, "")),
        ["one:503"]
      );
    }

    #[test]
    fn a_failed_websocket_handshake_charges_nothing_of_the_upstream() {
      let settings = Settings {
        upgrades: vec![crate::upgrade::UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      send(
        &mut c,
        b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
          websocket\r\nsec-websocket-key: k\r\n\r\n",
        1,
      );
      let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
      assert_eq!(
        charged(&a),
        Vec::<String>::new(),
        "the upstream codec's local reply"
      );
      assert!(
        !a.iter().any(|a| matches!(a, Action::Outlier { .. })),
        "{a:?}"
      );
    }

    #[test]
    fn callouts_to_a_cluster_without_hosts_charge_the_router_s_reply() {
      let mut d = crate::downstream::tests::FakeConnection {
        host_counts: [("auth".to_string(), vec![(0, 0, 0)])].into(),
        ..Default::default()
      };
      let a = crate::downstream::scoped(&mut d, || calling_out("").1);
      assert_eq!(charged(&a), ["auth:503"]);
      // The filter answers the request for want of the callout, and the stream is over before
      // its callouts would start.
      let a = crate::downstream::scoped(&mut d, || calling_out("x-callout-deny: 1\r\n").1);
      assert!(
        text(&a)[0].starts_with("DOWN:HTTP/1.1 403 Forbidden"),
        "{a:?}"
      );
      assert_eq!(charged(&a), ["auth:503"]);
    }
  }

  mod listener_drain {
    use super::*;
    use crate::downstream::tests::FakeConnection;

    fn draining(drain_close: bool) -> FakeConnection {
      FakeConnection {
        drain_close,
        ..FakeConnection::default()
      }
    }

    fn drained(t: TimeoutSettings) -> (Connection, Arc<AtomicU64>) {
      let settings = Settings {
        timeouts: t,
        stats: Stats::indexed(),
        upgrades: vec![crate::upgrade::UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let (c, _, clock) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      (c, clock)
    }

    fn drain() -> TimeoutSettings {
      TimeoutSettings {
        drain_ms: 500,
        ..TimeoutSettings::none()
      }
    }
    const WEBSOCKET: &[u8] = b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
                               websocket\r\nsec-websocket-key: k\r\n\r\n";

    /// The token of the timer `actions` set for `ms`.
    fn token(actions: &[Action], ms: u64) -> u64 {
      actions
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: m } if *m == ms => Some(*token),
          _ => None,
        })
        .unwrap_or_else(|| panic!("no {ms}ms timer in {actions:?}"))
    }

    fn switched() -> Vec<u8> {
      format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: \
         upgrade\r\nsec-websocket-accept: {}\r\n\r\n",
        crate::upgrade::compute_accept(b"k")
      )
      .into_bytes()
    }

    #[test]
    fn a_response_drains_the_connection_envoy_asks_to() {
      let (mut c, clock) = drained(drain());
      let mut d = draining(true);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, GET, 1);
        a = c.on_upstream_data(1, OK, false);
      });
      assert_eq!(
        text(&a),
        [reply_close(), "RELEASE1".to_string()],
        "the connection stays open until the drain timeout"
      );
      let drain = token(&a, 500);
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
      assert_eq!(
        text(&fire(&mut c, &clock, 500, drain)),
        ["CLOSE_DELAYED"],
        "the drain started with a stream"
      );
    }

    fn reply_close() -> String {
      "DOWN:HTTP/1.1 200 OK\r\ncontent-length: 0\r\nx-envoy-upstream-service-time: 5\r\ndate: \
       DATE\r\nserver: envoy\r\nconnection: close\r\n\r\n"
        .to_string()
    }

    #[test]
    fn a_connection_asks_envoy_on_each_response_until_it_drains() {
      let (mut c, _) = drained(drain());
      let mut d = draining(false);
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, GET, 1);
        assert_eq!(
          text(&c.on_upstream_data(1, OK, false)),
          [OK_RESPONSE, "RELEASE1"]
        );
        send(c, GET, 2);
        c.on_upstream_data(2, OK, false);
      });
      assert_eq!(d.drain_close_asks, 2);
      assert_eq!(stats.get("downstream_cx_drain_close"), None);

      d.drain_close = true;
      stats_with(&mut d, &mut c, |c| {
        send(c, GET, 3);
        c.on_upstream_data(3, OK, false);
        send(c, GET, 4);
        let a = c.on_upstream_data(4, OK, false);
        assert_eq!(text(&a)[0], reply_close());
      });
      assert_eq!(d.drain_close_asks, 3, "a draining connection does not ask");
    }

    #[test]
    fn a_connection_closing_after_its_stream_does_not_ask() {
      let settings = Settings {
        timeouts: drain(),
        stats: Stats::indexed(),
        max_requests_per_connection: 1,
        ..test_settings()
      };
      let (mut c, ..) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      let mut d = draining(true);
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, GET, 1);
        c.on_upstream_data(1, OK, false);
      });
      assert_eq!(d.drain_close_asks, 0);
      assert_eq!(stats.get("downstream_cx_drain_close"), None);
    }

    #[test]
    fn an_upgrade_drains_the_connection_envoy_asks_to_without_closing_it() {
      let (mut c, _) = drained(drain());
      let mut d = draining(true);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, WEBSOCKET, 1);
        a = c.on_upstream_data(1, &switched(), false);
      });
      let response = &text(&a)[0];
      assert!(response.starts_with("DOWN:HTTP/1.1 101"), "{a:?}");
      assert!(!response.contains("connection: close"), "{response}");
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
    }

    #[test]
    fn an_error_reply_drains_the_connection_envoy_asks_to() {
      let (mut c, _) = drained(drain());
      let mut d = draining(true);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        a = c.on_downstream_data(b"GET / HTTP/1.0\r\n\r\n", false);
      });
      assert!(text(&a)[0].starts_with("DOWN:HTTP/1.1 426"), "{a:?}");
      assert_eq!(d.drain_close_asks, 1);
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
    }

    #[test]
    fn without_envoy_a_connection_does_not_drain() {
      let (mut c, _) = drained(drain());
      c.start();
      send(&mut c, GET, 1);
      assert_eq!(
        text(&c.on_upstream_data(1, OK, false)),
        [OK_RESPONSE, "RELEASE1"]
      );
    }

    #[test]
    fn a_connection_without_a_byte_closes_at_its_proactive_drain() {
      let (mut c, clock) = drained(drain());
      let mut d = draining(false);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        assert_eq!(timers(&c.on_drain(2000)), [set(1, 2000)]);
        a = fire(c, &clock, 2000, 1);
      });
      assert_eq!(text(&a), ["CLOSE"]);
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
    }

    #[test]
    fn an_idle_connection_starts_its_drain_at_its_proactive_drain() {
      let (mut c, clock) = drained(drain());
      let mut d = draining(false);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, GET, 1);
        c.on_upstream_data(1, OK, false);
        let proactive = token(&c.on_drain(2000), 2000);
        a = fire(c, &clock, 2000, proactive);
      });
      let drain = token(&a, 500);
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
      assert_eq!(text(&fire(&mut c, &clock, 2500, drain)), ["CLOSE"]);
    }

    #[test]
    fn a_draining_connection_waits_for_its_drain_at_its_proactive_drain() {
      let t = TimeoutSettings {
        idle_ms: 1000,
        ..drain()
      };
      let (mut c, clock) = drained(t);
      let mut d = draining(false);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        c.on_downstream_data(GET, false);
        c.on_upstream_ready(1);
        c.on_upstream_data(1, OK, false);
        assert_eq!(timers(&fire(c, &clock, 1000, 1)), [set(3, 500)]);
        let proactive = token(&c.on_drain(100), 100);
        a = fire(c, &clock, 1100, proactive);
      });
      assert_eq!(a, []);
      assert_eq!(stats.get("downstream_cx_drain_close"), None);
    }

    #[test]
    fn a_tunnel_is_reset_at_the_proactive_drain() {
      let (mut c, clock) = drained(drain());
      let mut d = draining(false);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, WEBSOCKET, 1);
        let switched = c.on_upstream_data(1, &switched(), false);
        assert!(
          text(&switched)[0].starts_with("DOWN:HTTP/1.1 101"),
          "{switched:?}"
        );
        let proactive = token(&c.on_drain(2000), 2000);
        a = fire(c, &clock, 2000, proactive);
      });
      assert!(text(&a).iter().any(|t| t.starts_with("CLOSE")), "{a:?}");
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
      assert_eq!(stats.get("downstream_rq_tx_reset"), Some(&1));
    }

    #[test]
    fn a_tunnel_opened_while_draining_is_reset_at_the_drain_timeout_after_a_proactive_drain() {
      let t = TimeoutSettings {
        idle_ms: 1000,
        ..drain()
      };
      let (mut c, clock) = drained(t);
      let mut d = draining(false);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        c.on_downstream_data(GET, false);
        c.on_upstream_ready(1);
        c.on_upstream_data(1, OK, false);
        assert_eq!(timers(&fire(c, &clock, 1000, 1)), [set(3, 500)]);
        let proactive = token(&c.on_drain(100), 100);
        fire(c, &clock, 1100, proactive);
        send(c, WEBSOCKET, 2);
        c.on_upstream_data(2, &switched(), false);
        a = fire(c, &clock, 1500, 3);
      });
      assert!(text(&a).iter().any(|t| t.starts_with("CLOSE")), "{a:?}");
      assert_eq!(stats.get("downstream_rq_tx_reset"), Some(&1));
      assert_eq!(stats.get("downstream_cx_drain_close"), None);
    }

    #[test]
    fn a_closed_connection_arms_no_proactive_drain() {
      let (mut c, _) = drained(drain());
      c.start();
      c.on_close();
      assert_eq!(timers(&c.on_drain(2000)), []);
    }
  }

  mod overload {
    use super::*;
    use crate::downstream::tests::FakeConnection;
    use crate::multiplex::ConnectionManager;
    use crate::overload::tests::FakePoint;
    use crate::overload::{Overload, DISABLE_HTTP_KEEPALIVE, STOP_ACCEPTING_REQUESTS};

    fn overloaded(action: &str, state: f64) -> FakeConnection {
      FakeConnection {
        overload_actions: [(action.to_string(), state)].into(),
        ..FakeConnection::default()
      }
    }

    fn settings(overload: Overload) -> Settings {
      Settings {
        stats: Stats::indexed(),
        overload,
        ..test_settings()
      }
    }

    fn with_overload(overload: Overload) -> (Connection, Arc<Mutex<Vec<String>>>) {
      let (c, log, _) =
        connection_with_clock(Behavior::Pass, route_to("backend"), settings(overload));
      (c, log)
    }

    fn shedding(shed: bool) -> Arc<FakePoint> {
      Arc::new(FakePoint {
        shed,
        ..FakePoint::default()
      })
    }

    /// What the connection did with a request while `d` is the downstream connection, and the
    /// stats it changed.
    fn request(
      c: &mut Connection,
      d: &mut FakeConnection,
    ) -> (String, std::collections::BTreeMap<&'static str, i64>) {
      let mut a = Vec::new();
      let stats = stats_with(d, c, |c| {
        c.start();
        a = c.on_downstream_data(GET, false);
      });
      (text(&a).concat(), stats)
    }

    #[test]
    fn a_request_shed_under_overload_names_no_device() {
      let (mut c, _) = with_overload(Overload::default());
      let stats = stats_with(&mut overloaded(STOP_ACCEPTING_REQUESTS, 1.0), &mut c, |c| {
        c.start();
        c.on_downstream_data(
          b"GET / HTTP/1.1\r\nhost: h\r\nuser-agent: iOS\r\n\r\n",
          false,
        );
      });
      assert_eq!(stats.get("downstream_rq_overload_close"), Some(&1));
      assert_eq!(c.user_agent.device(), None);
      // Without the overload, the same request names the device.
      let (mut c, _) = with_overload(Overload::default());
      let stats = stats_with(&mut overloaded(STOP_ACCEPTING_REQUESTS, 0.0), &mut c, |c| {
        c.start();
        c.on_downstream_data(
          b"GET / HTTP/1.1\r\nhost: h\r\nuser-agent: iOS\r\n\r\n",
          false,
        );
      });
      assert_eq!(stats.get("downstream_rq_overload_close"), None);
      assert_eq!(c.user_agent.device(), Some(crate::user_agent::Device::Ios));
    }

    #[test]
    fn a_request_gets_a_503_without_filters_while_envoy_stops_accepting_requests() {
      let (mut c, log) = with_overload(Overload::default());
      let (t, stats) = request(&mut c, &mut overloaded(STOP_ACCEPTING_REQUESTS, 1.0));
      assert!(
        t.starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"),
        "{t}"
      );
      assert!(t.ends_with("\r\n\r\nenvoy overloaded"), "{t}");
      assert!(!t.contains("overloaded:"), "{t}");
      assert!(!t.contains("CONNECT"), "{t}");
      assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
      assert_eq!(stats.get("downstream_rq_overload_close"), Some(&1));
      assert_eq!(stats.get("downstream_rq_5xx"), Some(&1));
    }

    #[test]
    fn a_refused_request_picked_its_route_once_without_finding_one() {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%ROUTE_RESOLUTION_COUNT% %UPSTREAM_CLUSTER% %RESPONSE_CODE_DETAILS%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..settings(Overload::default())
      };
      let (mut c, ..) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      request(&mut c, &mut overloaded(STOP_ACCEPTING_REQUESTS, 1.0));
      assert_eq!(super::access_logs::lines(&sink), ["1 - overload"]);
    }

    #[test]
    fn append_local_overload_marks_the_reply() {
      let (mut c, _) = with_overload(Overload {
        append_local_overload: true,
        ..Overload::default()
      });
      let (t, _) = request(&mut c, &mut overloaded(STOP_ACCEPTING_REQUESTS, 1.0));
      assert!(t.contains("\r\nx-envoy-local-overloaded: true\r\n"), "{t}");
    }

    #[test]
    fn a_load_shed_point_that_sheds_refuses_a_request() {
      let point = shedding(true);
      let (mut c, _) = with_overload(Overload {
        decode_headers: Some(point.clone()),
        ..Overload::default()
      });
      let (t, stats) = request(&mut c, &mut FakeConnection::default());
      assert!(t.starts_with("DOWN:HTTP/1.1 503"), "{t}");
      assert_eq!(stats.get("downstream_rq_overload_close"), Some(&1));
      assert_eq!(point.checks.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn requests_go_on_while_nothing_sheds() {
      let point = shedding(false);
      let (mut c, _) = with_overload(Overload {
        decode_headers: Some(point.clone()),
        ..Overload::default()
      });
      let (t, stats) = request(&mut c, &mut overloaded(STOP_ACCEPTING_REQUESTS, 0.0));
      assert_eq!(t, "CONNECT1:backend");
      assert_eq!(stats.get("downstream_rq_overload_close"), None);
      assert_eq!(point.checks.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn without_envoy_requests_are_not_refused() {
      let (mut c, _) = with_overload(Overload::default());
      c.start();
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        ["CONNECT1:backend"]
      );
    }

    #[test]
    fn a_response_drains_the_connection_while_envoy_disables_keep_alive() {
      let (mut c, _) = with_overload(Overload::default());
      let mut d = FakeConnection {
        drain_close: true,
        ..overloaded(DISABLE_HTTP_KEEPALIVE, 1.0)
      };
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, GET, 1);
        a = c.on_upstream_data(1, OK, false);
      });
      let t = text(&a).concat();
      assert!(t.contains("\r\nconnection: close\r\n"), "{t}");
      assert_eq!(
        stats.get("downstream_cx_overload_disable_keepalive"),
        Some(&1)
      );
      assert_eq!(stats.get("downstream_cx_drain_close"), Some(&1));
      assert_eq!(d.drain_close_asks, 0, "the overload decides first");
    }

    #[test]
    fn an_inactive_keep_alive_action_leaves_the_connection_open() {
      let (mut c, _) = with_overload(Overload::default());
      let mut d = overloaded(DISABLE_HTTP_KEEPALIVE, 0.0);
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, GET, 1);
        a = c.on_upstream_data(1, OK, false);
      });
      assert_eq!(text(&a), [OK_RESPONSE, "RELEASE1"]);
      assert_eq!(stats.get("downstream_cx_overload_disable_keepalive"), None);
      assert_eq!(d.drain_close_asks, 1);
    }

    #[test]
    fn a_connection_closes_before_its_codec_while_the_codec_load_shed_point_sheds() {
      let (shared, log, _) = shared_with_chain(
        vec![Behavior::Pass],
        route_to("backend"),
        settings(Overload {
          codec_creation: Some(shedding(true)),
          ..Overload::default()
        }),
      );
      let mut m = ConnectionManager::new(shared);
      let mut d = FakeConnection::default();
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        m.start();
        a = m.on_downstream_data(GET, false);
        a.extend(m.on_downstream_data(GET, false));
      });
      assert_eq!(text(&a), ["CLOSE_DELAYED"]);
      assert!(log.lock().unwrap().is_empty());
      let rx = |id: Stat| d.metrics.iter().filter(|(i, _)| *i == id as usize).count();
      assert_eq!(rx(Stat::DownstreamRqOverloadClose), 1);
      assert_eq!(rx(Stat::DownstreamCxHttp1Total), 0, "no codec is made");
      assert_eq!(rx(Stat::DownstreamCxRxBytesTotal), 2);
    }

    #[test]
    fn a_connection_gets_its_codec_while_the_codec_load_shed_point_does_not_shed() {
      let point = shedding(false);
      let (shared, ..) = shared_with_chain(
        vec![Behavior::Pass],
        route_to("backend"),
        settings(Overload {
          codec_creation: Some(point.clone()),
          ..Overload::default()
        }),
      );
      let mut m = ConnectionManager::new(shared);
      m.start();
      assert_eq!(
        text(&m.on_downstream_data(GET, false)),
        ["CONNECT1:backend"]
      );
      m.on_downstream_data(b"", false);
      assert_eq!(point.checks.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn authorities_split_into_hosts() {
      use crate::connection::parse_authority;
      for (authority, host, is_ip) in [
        ("example.com", "example.com", false),
        ("example.com:8080", "example.com", false),
        ("10.0.0.1", "10.0.0.1", true),
        ("10.0.0.1:80", "10.0.0.1", true),
        ("[::1]:80", "::1", true),
        ("[::1]", "::1", true),
        ("::1", "::1", true),
        ("", "", false),
        ("a:b", "a:b", false),
      ] {
        assert_eq!(parse_authority(authority), (host, is_ip), "{authority}");
      }
    }

    #[test]
    fn a_cluster_s_auto_sni_and_auto_san_validation_name_the_upstream_tls_handshake() {
      use crate::connection::upstream_tls_names;
      use crate::downstream::UpstreamHttpOptions;
      let headers = |pairs: &[(&str, &str)]| {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
          h.add(k.as_bytes(), v.as_bytes());
        }
        h
      };
      let mut d = FakeConnection::default();
      for (name, auto_sni, auto_san_validation, header) in [
        ("both", true, true, ""),
        ("sni", true, false, ""),
        ("san", false, true, ""),
        ("none", false, false, ""),
        ("override", true, true, "X-Sni"),
      ] {
        d.upstream_http_options.insert(
          name.to_string(),
          UpstreamHttpOptions {
            auto_sni,
            auto_san_validation,
            override_auto_sni_header: header.to_string(),
            max_stream_duration_ms: 0,
          },
        );
      }
      let some = |s: &str| Some(s.to_string());
      crate::downstream::scoped(&mut d, || {
        let h = headers(&[(":authority", "a.example:8443"), ("x-sni", "b.example")]);
        assert_eq!(
          upstream_tls_names("both", &h),
          (some("a.example"), some("a.example"))
        );
        assert_eq!(upstream_tls_names("sni", &h), (some("a.example"), None));
        assert_eq!(upstream_tls_names("san", &h), (None, some("a.example")));
        assert_eq!(upstream_tls_names("none", &h), (None, None));
        assert_eq!(upstream_tls_names("unknown", &h), (None, None));
        assert_eq!(
          upstream_tls_names("override", &h),
          (some("b.example"), some("b.example"))
        );
        // No header, or an empty one, leaves the authority.
        let h = headers(&[(":authority", "a.example"), ("x-sni", "")]);
        assert_eq!(
          upstream_tls_names("override", &h),
          (some("a.example"), some("a.example"))
        );
        // An IP address is no server name, but is a name to verify.
        let h = headers(&[(":authority", "10.1.2.3:80")]);
        assert_eq!(upstream_tls_names("both", &h), (None, some("10.1.2.3")));
        assert_eq!(upstream_tls_names("sni", &h), (None, None));
      });
    }

    #[test]
    fn a_request_s_filter_state_names_the_upstream_tls_handshake_over_auto_sni() {
      use crate::connection::{
        request_tls_names,
        UPSTREAM_SERVER_NAME,
        UPSTREAM_SUBJECT_ALT_NAMES,
      };
      use crate::downstream::UpstreamHttpOptions;
      use crate::filter_state::{FilterState, LifeSpan, Object};
      let mut h = HeaderMap::new();
      h.add(b":authority", b"a.example");
      let some = |s: &str| Some(s.to_string());
      let mut d = FakeConnection::default();
      d.upstream_http_options.insert(
        "both".to_string(),
        UpstreamHttpOptions {
          auto_sni: true,
          auto_san_validation: true,
          ..Default::default()
        },
      );
      crate::downstream::scoped(&mut d, || {
        let mut fs = FilterState::default();
        assert_eq!(
          request_tls_names("both", Some(&h), &fs),
          (some("a.example"), some("a.example"))
        );
        assert_eq!(request_tls_names("both", None, &fs), (None, None));
        // The request's own objects win, whatever the cluster asks.
        fs.set(
          UPSTREAM_SERVER_NAME,
          Object::Typed(b"own.example".to_vec()),
          LifeSpan::FilterChain,
        );
        assert_eq!(
          request_tls_names("both", Some(&h), &fs),
          (some("own.example"), some("a.example"))
        );
        fs.set(
          UPSTREAM_SUBJECT_ALT_NAMES,
          Object::Typed(b"x.example,y.example".to_vec()),
          LifeSpan::FilterChain,
        );
        assert_eq!(
          request_tls_names("none", Some(&h), &fs),
          (some("own.example"), some("x.example,y.example"))
        );
      });
      // The connection's objects stop the cluster's names, so Envoy uses them.
      d.typed
        .insert(UPSTREAM_SERVER_NAME.to_string(), b"conn.example".to_vec());
      crate::downstream::scoped(&mut d, || {
        assert_eq!(
          request_tls_names("both", Some(&h), &FilterState::default()),
          (None, some("a.example"))
        );
      });
    }

    #[test]
    fn the_negotiated_protocol_picks_the_codec_of_auto_before_the_preface_does() {
      for (alpn, first, http2) in [
        ("", &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], true),
        ("", GET, false),
        ("h2", GET, true),
        ("http/1.1", &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], false),
      ] {
        // The preface is looked for in the read, whatever pieces Envoy has it in.
        for pieces in [false, true] {
          let (shared, ..) = shared_with_chain(
            vec![Behavior::Pass],
            route_to("backend"),
            settings(Overload::default()),
          );
          let mut m = ConnectionManager::new(shared);
          let mut d = FakeConnection::default();
          crate::downstream::scoped(&mut d, || {
            m.start();
            m.set_downstream(crate::request_headers::DownstreamConnection {
              negotiated_protocol: alpn.into(),
              ..Default::default()
            });
            if pieces {
              m.on_downstream_reads(&[b"", &first[.. 5], &first[5 ..]], false);
            } else {
              m.on_downstream_data(first, false);
            }
          });
          let total = |id: Stat| d.metrics.iter().filter(|(i, _)| *i == id as usize).count();
          assert_eq!(
            total(Stat::DownstreamCxHttp2Total),
            usize::from(http2),
            "{alpn:?} {first:?} {pieces}"
          );
        }
      }
    }

    #[test]
    fn a_read_in_pieces_goes_through_the_codec_as_one_dispatch() {
      let (shared, log, _) = shared_with_chain(
        vec![Behavior::Annotate],
        route_to("backend"),
        settings(Overload::default()),
      );
      let mut m = ConnectionManager::new(shared);
      let mut d = FakeConnection::default();
      let (mut connect, mut ready) = (Vec::new(), Vec::new());
      crate::downstream::scoped(&mut d, || {
        m.start();
        connect = text(&m.on_downstream_reads(&[POST, b"cd"], false));
        ready = text(&m.on_upstream_ready(1));
      });
      assert_eq!(connect, ["CONNECT1:backend"]);
      assert!(
        ready.iter().any(|a| a.ends_with("\r\n\r\nabcd")),
        "the body goes up whole: {ready:?}"
      );
      assert_eq!(
        *log.lock().unwrap(),
        ["req_headers(false)", "req_body(false)", "req_body(true)"]
      );
      let rx: u64 = d
        .metrics
        .iter()
        .filter_map(|(i, u)| match u {
          crate::metrics::Update::Increment(n) if *i == Stat::DownstreamCxRxBytesTotal as usize => {
            Some(*n)
          },
          _ => None,
        })
        .sum();
      assert_eq!(rx, (POST.len() + 2) as u64);
    }

    #[test]
    fn a_read_in_pieces_is_checked_piece_by_piece_by_a_go_away_load_shed_point() {
      let point = shedding(false);
      let (shared, ..) = shared_with_chain(
        vec![Behavior::Pass],
        route_to("backend"),
        settings(Overload {
          go_away: Some(point.clone()),
          ..Overload::default()
        }),
      );
      let mut m = ConnectionManager::new(shared);
      let mut d = FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        m.start();
        assert_eq!(
          text(&m.on_downstream_reads(&[POST, b"cd"], false)),
          ["CONNECT1:backend"]
        );
      });
      assert_eq!(point.checks.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    fn shedding_from(check: u32) -> Arc<FakePoint> {
      Arc::new(FakePoint {
        shed_from: Some(check),
        ..FakePoint::default()
      })
    }

    const LOGGED: &str = "%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%\n";

    fn logged_settings(overload: Overload) -> (Settings, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(None, LOGGED);
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..settings(overload)
      };
      (settings, sink)
    }

    fn logged_manager(overload: Overload) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let (settings, sink) = logged_settings(overload);
      let (shared, ..) = shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
      (ConnectionManager::new(shared), sink)
    }

    const POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nab";

    #[test]
    fn the_abort_dispatch_point_replies_500_to_what_it_reads_and_closes() {
      let point = shedding(true);
      let (settings, sink) = logged_settings(Overload {
        abort_dispatch: Some(point.clone()),
        ..Overload::default()
      });
      let (mut c, log, _) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      let (t, stats) = request(&mut c, &mut FakeConnection::default());
      assert!(
        t.starts_with("DOWN:HTTP/1.1 500 Internal Server Error\r\n"),
        "{t}"
      );
      assert!(
        t.ends_with("\r\n\r\nInternal Server ErrorCLOSE_DELAYED"),
        "{t}"
      );
      assert!(!t.contains("CONNECT"), "{t}");
      assert_eq!(
        *log.lock().unwrap(),
        [
          "local_reply(500)",
          "resp_headers(false)",
          "resp_body(true)",
          "complete"
        ],
        "the filters see the reply only"
      );
      assert_eq!(point.checked(), 1);
      assert_eq!(stats.get("downstream_rq_overload_close"), Some(&1));
      assert_eq!(stats.get("downstream_rq_total"), Some(&1));
      assert_eq!(stats.get("downstream_rq_5xx"), Some(&1));
      assert_eq!(stats.get("downstream_cx_protocol_error"), None);
      assert_eq!(super::access_logs::lines(&sink), ["500 DPE overload"]);
    }

    #[test]
    fn the_abort_dispatch_point_after_the_response_started_closes_with_the_overload_flag() {
      let point = shedding_from(1);
      let (settings, sink) = logged_settings(Overload {
        abort_dispatch: Some(point.clone()),
        ..Overload::default()
      });
      let (mut c, ..) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      let mut d = FakeConnection::default();
      let mut a = Vec::new();
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        send(c, POST, 1);
        c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nok", false);
        a = c.on_downstream_data(b"cd", false);
        a.extend(c.on_close_event(true));
      });
      let t = text(&a);
      assert!(t.contains(&"CLOSE_DELAYED".to_string()), "{t:?}");
      assert!(!t.concat().contains(" 500 "), "{t:?}");
      assert!(
        !t.concat().contains("UP1:cd"),
        "nothing is dispatched: {t:?}"
      );
      assert_eq!(point.checked(), 2);
      assert_eq!(stats.get("downstream_rq_overload_close"), Some(&1));
      assert_eq!(super::access_logs::lines(&sink), ["200 OM overload"]);
    }

    #[test]
    fn the_abort_dispatch_point_replies_500_after_a_100_continue() {
      let (settings, sink) = logged_settings(Overload {
        abort_dispatch: Some(shedding_from(1)),
        ..Overload::default()
      });
      let (mut c, ..) = connection_with_clock(Behavior::Pass, route_to("backend"), settings);
      let mut d = FakeConnection::default();
      let (mut first, mut second) = (Vec::new(), Vec::new());
      let stats = stats_with(&mut d, &mut c, |c| {
        c.start();
        first = c.on_downstream_data(
          b"POST / HTTP/1.1\r\nhost: h\r\nexpect: 100-continue\r\ncontent-length: 4\r\n\r\n",
          false,
        );
        second = c.on_downstream_data(b"abcd", false);
      });
      assert!(
        text(&first).concat().contains("HTTP/1.1 100 Continue\r\n"),
        "{:?}",
        text(&first)
      );
      let t = text(&second).concat();
      assert!(
        t.starts_with("DOWN:HTTP/1.1 500 Internal Server Error\r\n"),
        "a 1xx does not start the response: {t}"
      );
      assert_eq!(stats.get("downstream_rq_overload_close"), Some(&1));
      assert_eq!(super::access_logs::lines(&sink), ["500 DPE overload"]);
    }

    fn filter_checked(
      rc: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      point: &Arc<FakePoint>,
    ) -> (
      String,
      std::collections::BTreeMap<&'static str, i64>,
      Vec<String>,
    ) {
      let (settings, sink) = logged_settings(Overload {
        filter_check: Some(point.clone()),
        ..Overload::default()
      });
      let (mut c, ..) = connection_with_clock(Behavior::Pass, rc, settings);
      let (t, stats) = request(&mut c, &mut FakeConnection::default());
      (t, stats, super::access_logs::lines(&sink))
    }

    #[test]
    fn the_filter_check_point_makes_the_router_reply_503() {
      let point = shedding(true);
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].include_attempt_count_in_response = true;
      let (t, stats, logs) = filter_checked(rc, &point);
      assert!(
        t.starts_with("DOWN:HTTP/1.1 503 Service Unavailable\r\n"),
        "{t}"
      );
      assert!(t.contains("\r\nx-envoy-attempt-count: 1\r\n"), "{t}");
      assert!(t.ends_with("\r\n\r\nenvoy overloaded"), "{t}");
      assert!(!t.contains("CONNECT"), "{t}");
      assert_eq!(point.checked(), 1);
      assert_eq!(stats.get("rq_overload_local_reply"), Some(&1));
      assert_eq!(stats.get("rq_total"), Some(&1));
      assert_eq!(stats.get("downstream_rq_overload_close"), None);
      assert_eq!(logs, ["503 - overload"]);
    }

    #[test]
    fn the_filter_check_point_is_not_asked_for_a_request_the_router_does_not_forward() {
      let point = shedding(true);
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].domains = vec!["elsewhere".to_string()];
      let (t, stats, _) = filter_checked(rc, &point);
      assert!(t.starts_with("DOWN:HTTP/1.1 404 Not Found\r\n"), "{t}");
      assert_eq!(point.checked(), 0);
      assert_eq!(stats.get("rq_overload_local_reply"), None);
    }

    #[test]
    fn requests_are_forwarded_while_the_filter_check_point_does_not_shed() {
      let point = shedding(false);
      let (t, stats, _) = filter_checked(route_to("backend"), &point);
      assert_eq!(t, "CONNECT1:backend");
      assert_eq!(point.checked(), 1);
      assert_eq!(stats.get("rq_overload_local_reply"), None);
    }

    #[test]
    fn the_abort_dispatch_point_is_checked_only_with_bytes() {
      let point = shedding(true);
      let (mut c, _) = with_overload(Overload {
        abort_dispatch: Some(point.clone()),
        ..Overload::default()
      });
      c.start();
      c.on_downstream_data(b"", false);
      assert_eq!(point.checked(), 0);
    }

    #[test]
    fn the_go_away_point_drains_an_http1_connection_once() {
      let point = shedding(true);
      let (mut m, _) = logged_manager(Overload {
        go_away: Some(point.clone()),
        ..Overload::default()
      });
      let mut d = FakeConnection::default();
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        m.start();
        a = m.on_downstream_data(POST, false);
        a.extend(m.on_downstream_data(b"cd", false));
        m.on_upstream_ready(1);
        a.extend(m.on_upstream_data(1, OK, false));
      });
      let t = text(&a);
      assert_eq!(point.checked(), 2);
      assert_eq!(t[0], "CONNECT1:backend", "the request goes on: {t:?}");
      let drains = a
        .iter()
        .filter(
          |a| matches!(a, Action::SetTimer { ms, .. } if *ms == test_settings().timeouts.drain_ms),
        )
        .count();
      assert_eq!(drains, 1, "{t:?}");
      assert!(t.concat().contains("\r\nconnection: close\r\n"), "{t:?}");
    }

    #[test]
    fn the_go_away_and_close_point_closes_an_http1_connection_without_dispatching() {
      let point = shedding(true);
      let (mut m, sink) = logged_manager(Overload {
        go_away_and_close: Some(point.clone()),
        go_away: Some(shedding(true)),
        ..Overload::default()
      });
      let mut d = FakeConnection::default();
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        m.start();
        a = m.on_downstream_data(GET, false);
        a.extend(m.on_close_event(true));
      });
      assert_eq!(text(&a), ["CLOSE_DELAYED"]);
      assert!(super::access_logs::lines(&sink).is_empty());
      let stats = tally(&mut d);
      assert_eq!(stats.get("downstream_cx_http1_total"), Some(&1));
      assert_eq!(stats.get("downstream_rq_overload_close"), None);
      assert_eq!(stats.get("downstream_rq_total"), None);
    }

    #[test]
    fn going_away_and_closing_ends_the_stream_with_the_connection() {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE_DETAILS% %COMMON_DURATION(DS_RX_BEG:DS_CX_END)%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..settings(Overload {
          go_away_and_close: Some(shedding_from(1)),
          ..Overload::default()
        })
      };
      let (shared, _, mono) =
        shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
      let mut m = ConnectionManager::new(shared);
      let mut d = FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        m.start();
        m.on_downstream_data(POST, false);
        mono.store(6, Ordering::Relaxed);
        m.on_downstream_data(b"cd", false);
        mono.store(9, Ordering::Relaxed);
        m.on_close_event(true);
      });
      assert_eq!(super::access_logs::lines(&sink), ["forced_goaway 6"]);
    }

    #[test]
    fn going_away_and_closing_resets_the_stream_with_forced_goaway() {
      let (mut m, sink) = logged_manager(Overload {
        go_away_and_close: Some(shedding_from(1)),
        ..Overload::default()
      });
      let mut d = FakeConnection::default();
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        m.start();
        m.on_downstream_data(POST, false);
        a = m.on_downstream_data(b"cd", false);
        a.extend(m.on_close_event(true));
      });
      let t = text(&a);
      assert!(t.contains(&"CLOSE_DELAYED".to_string()), "{t:?}");
      assert!(!t.concat().contains("UP1:cd"), "{t:?}");
      assert_eq!(super::access_logs::lines(&sink), ["0 - forced_goaway"]);
      let stats = tally(&mut d);
      assert_eq!(stats.get("downstream_cx_destroy_local_active_rq"), Some(&1));
    }

    #[test]
    fn going_away_and_closing_after_going_away_closes_as_an_overload_error() {
      let (mut m, sink) = logged_manager(Overload {
        go_away_and_close: Some(shedding_from(1)),
        go_away: Some(shedding(true)),
        ..Overload::default()
      });
      let mut d = FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        m.start();
        m.on_downstream_data(POST, false);
        m.on_downstream_data(b"cd", false);
        m.on_close_event(true);
      });
      assert_eq!(
        super::access_logs::lines(&sink),
        [format!("0 OM {GO_AWAY_AND_CLOSE_DETAILS}")]
      );
    }
  }

  mod http2 {
    use super::*;
    use crate::codec::http2::TestClient;
    use crate::multiplex::{CodecType, ConnectionManager};
    use bytes::Bytes;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    const S1: UpstreamId = (1 << 32) + 1;
    const S2: UpstreamId = (2 << 32) + 1;

    fn manager_with(
      behaviors: Vec<Behavior>,
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      settings: Settings,
    ) -> (ConnectionManager, Arc<Mutex<Vec<String>>>) {
      let (shared, log, _) = shared_with_chain(behaviors, routes, settings);
      (ConnectionManager::new(shared), log)
    }

    fn manager() -> ConnectionManager {
      manager_with(vec![Behavior::Pass], route_to("backend"), http2_settings()).0
    }

    fn http2_settings() -> Settings {
      Settings {
        codec_type: CodecType::Http2,
        ..test_settings()
      }
    }

    fn get(path: &str) -> http::Request<()> {
      http::Request::builder()
        .uri(format!("http://h{path}"))
        .body(())
        .unwrap()
    }

    /// Sends what the client wrote to `c`; what `c` wrote back goes to the client, and the rest
    /// of what `c` did is returned.
    fn exchange(c: &mut ConnectionManager, client: &mut TestClient) -> Vec<Action> {
      let out = client.output();
      let actions = c.on_downstream_data(&out, false);
      deliver(actions, client)
    }

    /// `exchange`, with what the client sent lent as Envoy lends what it reads.
    fn exchange_lent(c: &mut ConnectionManager, client: &mut TestClient) -> Vec<Action> {
      // The pieces kept of the read outlive the exchange.
      let out: &'static [u8] = client.output().leak();
      let source = crate::body::ReadSource::Downstream;
      let mut connection = crate::downstream::tests::FakeConnection {
        read: Some((source, vec![(out.as_ptr() as usize, out.len())])),
        ..Default::default()
      };
      let actions = crate::downstream::scoped(&mut connection, || {
        crate::body::lend(source, &[(out.as_ptr(), out.len())], || {
          c.on_downstream_data(out, false)
        })
      });
      deliver(actions, client)
    }

    /// What `c` does as Envoy tells it that the upstream connections `actions` asked for are
    /// pending, as it does before the codec decodes more.
    fn pending(c: &mut ConnectionManager, actions: Vec<Action>) -> Vec<Action> {
      let mut out = Vec::new();
      for a in actions {
        let id = match &a {
          Action::UpstreamConnect { id, .. } => Some(*id),
          _ => None,
        };
        out.push(a);
        if let Some(id) = id {
          let more = c.on_upstream_pending(id);
          out.extend(pending(c, more));
        }
      }
      out
    }

    fn deliver(actions: Vec<Action>, client: &mut TestClient) -> Vec<Action> {
      let mut rest = Vec::new();
      for a in actions {
        match a {
          Action::Downstream(b) => client.input(&b),
          a => rest.push(a),
        }
      }
      rest
    }

    fn poll<F: Future + Unpin>(f: &mut F) -> Poll<F::Output> {
      Pin::new(f).poll(&mut Context::from_waker(Waker::noop()))
    }

    fn response(f: &mut h2::client::ResponseFuture) -> (u16, Vec<(String, String)>, Vec<u8>, bool) {
      let Poll::Ready(Ok(r)) = poll(f) else {
        panic!("no response");
      };
      let status = r.status().as_u16();
      let headers = r
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
        .collect();
      let mut recv = r.into_body();
      let mut data = Vec::new();
      let mut cx = Context::from_waker(Waker::noop());
      while let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) {
        data.extend_from_slice(&d);
      }
      (status, headers, data, recv.is_end_stream())
    }

    /// The read disables of upstream connections that the actions carry out.
    fn upstream_reads(actions: &[Action]) -> Vec<String> {
      text(actions)
        .into_iter()
        .filter(|t| t.starts_with("UPDISABLE") || t.starts_with("UPENABLE"))
        .collect()
    }

    const PARTIAL: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nok";

    fn websocket_over_http2(allow_connect: bool) -> ConnectionManager {
      let settings = Settings {
        upgrades: vec![crate::upgrade::UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        http2: crate::codec::http2::Http2Settings {
          allow_connect,
          ..Default::default()
        },
        ..http2_settings()
      };
      manager_with(vec![Behavior::Pass], route_to("backend"), settings).0
    }

    fn extended_connect(protocol: &'static str) -> http::Request<()> {
      let mut r = http::Request::builder()
        .method("CONNECT")
        .uri("http://h/ws?q=1")
        .header("sec-websocket-version", "13")
        .body(())
        .unwrap();
      r.extensions_mut()
        .insert(h2::ext::Protocol::from_static(protocol));
      r
    }

    fn sent_upstream(actions: &[Action], id: UpstreamId) -> String {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::Upstream { id: i, bytes } if *i == id => Some(String::from_utf8_lossy(bytes)),
          _ => None,
        })
        .collect()
    }

    /// The upstream's 101 to `request`, accepting the WebSocket key HTTP/1 made up for it, then
    /// `hello`.
    fn switched(request: &str) -> Vec<u8> {
      let key = request
        .split("\r\n")
        .find_map(|l| l.strip_prefix("sec-websocket-key: "))
        .unwrap();
      format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: \
         upgrade\r\nsec-websocket-accept: {}\r\n\r\nhello",
        crate::upgrade::compute_accept(key.as_bytes())
      )
      .into_bytes()
    }

    #[test]
    fn a_filter_event_runs_on_its_own_stream_of_the_connection() {
      let (mut c, log) = manager_with(vec![Behavior::Async], route_to("backend"), http2_settings());
      let wakes = Arc::new(Wakes::default());
      c.set_waker(wakes.clone());
      c.start();
      let mut client = TestClient::new();
      exchange(&mut c, &mut client);
      let _first_response = client.request(get("/a"), true);
      let _second_response = client.request(get("/b"), true);
      assert_eq!(text(&exchange(&mut c, &mut client)), Vec::<String>::new());
      let first = take_scheduler();
      let second = take_scheduler();
      std::thread::spawn(move || second.commit(1)).join().unwrap();
      assert_eq!(*wakes.0.lock().unwrap(), [crate::scheduler::FILTER_EVENTS]);
      assert_eq!(
        text(&c.on_filter_events()),
        [format!("CONNECT{S2}:backend")]
      );
      first.commit(7);
      first.commit(1);
      assert_eq!(
        text(&c.on_filter_events()),
        [format!("CONNECT{S1}:backend")]
      );
      assert_eq!(text(&c.on_filter_events()), Vec::<String>::new());
      let log = log.lock().unwrap();
      let scheduled: Vec<_> = log.iter().filter(|l| l.starts_with("scheduled")).collect();
      assert_eq!(scheduled, ["scheduled(1)", "scheduled(7)", "scheduled(1)"]);
    }

    #[test]
    fn an_extended_connect_goes_upstream_as_an_http1_upgrade() {
      let mut c = websocket_over_http2(true);
      c.start();
      let mut client = TestClient::new();
      exchange(&mut c, &mut client);
      let (mut f, mut send) = client.request(extended_connect("websocket"), false);
      assert_eq!(
        text(&exchange(&mut c, &mut client)),
        [format!("CONNECT{S1}:backend")]
      );
      let up = sent_upstream(&c.on_upstream_ready(S1), S1);
      assert!(
        up.starts_with("GET /ws?q=1 HTTP/1.1\r\nhost: h\r\n"),
        "{up}"
      );
      assert!(
        up.contains("\r\nupgrade: websocket\r\nconnection: upgrade\r\n"),
        "{up}"
      );
      assert!(!up.contains("protocol"), "{up}");
      deliver(c.on_upstream_data(S1, &switched(&up), false), &mut client);
      let (status, headers, data, end) = response(&mut f);
      assert_eq!(
        status,
        200,
        "{headers:?} {}",
        String::from_utf8_lossy(&data)
      );
      assert!(
        !headers
          .iter()
          .any(|(k, _)| k == "upgrade" || k == "connection"),
        "{headers:?}"
      );
      assert_eq!(data, b"hello");
      assert!(!end);
      send.send_data(Bytes::from_static(b"ping"), false).unwrap();
      assert_eq!(sent_upstream(&exchange(&mut c, &mut client), S1), "ping");
      send.send_data(Bytes::from_static(b"more"), false).unwrap();
      assert_eq!(sent_upstream(&exchange(&mut c, &mut client), S1), "more");
    }

    #[test]
    fn a_refused_extended_connect_gets_its_response() {
      let mut c = websocket_over_http2(true);
      c.start();
      let mut client = TestClient::new();
      exchange(&mut c, &mut client);
      let (mut f, _send) = client.request(extended_connect("websocket"), false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      deliver(
        c.on_upstream_data(
          S1,
          b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno",
          false,
        ),
        &mut client,
      );
      let (status, _, data, end) = response(&mut f);
      assert_eq!((status, &data[..], end), (403, &b"no"[..], true));
    }

    #[test]
    fn an_upgraded_stream_whose_upstream_closes_is_reset_with_connect_error() {
      let mut c = websocket_over_http2(true);
      c.start();
      let mut client = TestClient::new();
      exchange(&mut c, &mut client);
      let (mut f, _send) = client.request(extended_connect("websocket"), false);
      exchange(&mut c, &mut client);
      let up = sent_upstream(&c.on_upstream_ready(S1), S1);
      deliver(c.on_upstream_data(S1, &switched(&up), false), &mut client);
      deliver(c.on_upstream_close(S1), &mut client);
      let Poll::Ready(Ok(r)) = poll(&mut f) else {
        panic!("no response");
      };
      let mut recv = r.into_body();
      let mut cx = Context::from_waker(Waker::noop());
      assert!(matches!(recv.poll_data(&mut cx), Poll::Ready(Some(Ok(_)))));
      let Poll::Ready(Some(Err(e))) = recv.poll_data(&mut cx) else {
        panic!("not reset");
      };
      assert_eq!(e.reason(), Some(h2::Reason::CONNECT_ERROR));
      assert!(!c.is_closed());
    }

    /// A connection that takes WebSocket over HTTP/2 and counts its stats by index.
    fn drained_manager() -> ConnectionManager {
      let settings = Settings {
        upgrades: vec![crate::upgrade::UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        http2: crate::codec::http2::Http2Settings {
          allow_connect: true,
          ..Default::default()
        },
        timeouts: TimeoutSettings {
          drain_ms: 10,
          ..TimeoutSettings::none()
        },
        stats: Stats::indexed(),
        ..http2_settings()
      };
      manager_with(vec![Behavior::Pass], route_to("backend"), settings).0
    }

    fn charged(d: &crate::downstream::tests::FakeConnection, stat: Stat) -> usize {
      d.metrics
        .iter()
        .filter(|(id, _)| *id == stat as usize)
        .count()
    }

    fn timer(actions: &[Action], ms: u64) -> Option<u64> {
      actions.iter().find_map(|a| match a {
        Action::SetTimer { token, ms: m } if *m == ms => Some(*token),
        _ => None,
      })
    }

    #[test]
    fn a_stream_parks_the_session_of_its_http2_upstream_with_the_connection() {
      use crate::codec::http2::{Http2Server, Http2Settings};
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut server = Http2Server::new(&Http2Settings::default());
      let (mut f, mut a) = (None, Vec::new());
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        f = Some(client.request(get("/1"), true).0);
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S1}:backend")]
        );
        assert!(c.upstream_http2(S1));
        for a in c.on_upstream_ready(S1) {
          if let Action::Upstream { bytes, .. } = a {
            server.dispatch(&bytes, false);
          }
        }
        while server.poll().is_some() {}
        let mut status = HeaderMap::new();
        status.add(b":status", b"200");
        server.encode_headers(1, &status, true);
        a = deliver(
          c.on_upstream_data(S1, &server.take_output(), false),
          &mut client,
        );
      });
      let t = text(&a);
      assert_eq!(t.last(), Some(&format!("PARK{S1}")), "{t:?}");
      assert!(c.take_parked(S1).is_some());
      assert!(c.take_parked(S1).is_none());
      assert!(!c.upstream_http2(S1), "the stream is gone");
      assert_eq!(response(f.as_mut().unwrap()).0, 200);
    }

    #[test]
    fn streams_of_a_connection_share_its_http2_upstream_connection() {
      use crate::codec::http2::{Http2Event, Http2Server, Http2Settings};
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut server = Http2Server::new(&Http2Settings::default());
      let (mut f1, mut f2) = (None, None);
      let mut done = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        f1 = Some(client.request(get("/1"), true).0);
        let first = exchange(&mut c, &mut client);
        assert_eq!(text(&first), [format!("CONNECT{S1}:backend")]);
        assert!(
          first
            .iter()
            .any(|a| matches!(a, Action::UpstreamConnect { options, .. }
            if options.alpn == Some("h2"))),
          "{first:?}"
        );
        for a in c.on_upstream_ready(S1) {
          if let Action::Upstream { bytes, .. } = a {
            server.dispatch(&bytes, false);
          }
        }
        f2 = Some(client.request(get("/2"), true).0);
        let a = exchange(&mut c, &mut client);
        assert!(
          !text(&a).iter().any(|t| t.starts_with("CONNECT")),
          "the second stream takes the first's connection: {:?}",
          text(&a)
        );
        for a in a {
          if let Action::Upstream { id, bytes } = a {
            assert_eq!(id, S1, "on the connection's id");
            server.dispatch(&bytes, false);
          }
        }
        let mut streams = Vec::new();
        while let Some(e) = server.poll() {
          if let Http2Event::Headers { stream, .. } = e {
            streams.push(stream);
          }
        }
        assert_eq!(streams, [1, 3], "both requests are on the one connection");
        let mut status = HeaderMap::new();
        status.add(b":status", b"200");
        // The second stream's response comes first, and the connection stays for the first.
        server.encode_headers(3, &status, true);
        done.push(deliver(
          c.on_upstream_data(S1, &server.take_output(), false),
          &mut client,
        ));
        server.encode_headers(1, &status, true);
        done.push(deliver(
          c.on_upstream_data(S1, &server.take_output(), false),
          &mut client,
        ));
      });
      let first = text(&done[0]);
      assert!(
        !first
          .iter()
          .any(|t| t.starts_with("PARK") || t.starts_with("CLOSE")),
        "{first:?}"
      );
      let last = text(&done[1]);
      assert_eq!(last.last(), Some(&format!("PARK{S1}")), "{last:?}");
      assert!(c.take_parked(S1).is_some());
      assert_eq!(response(f1.as_mut().unwrap()).0, 200);
      assert_eq!(response(f2.as_mut().unwrap()).0, 200);
    }

    /// The paths of the requests an upstream HTTP/2 server got, by their streams.
    fn requests_of(server: &mut crate::codec::http2::Http2Server) -> Vec<(u64, String)> {
      let mut requests = Vec::new();
      while let Some(e) = server.poll() {
        if let crate::codec::http2::Http2Event::Headers {
          stream, headers, ..
        } = e
        {
          let path = String::from_utf8_lossy(headers.get(b":path").unwrap_or_default());
          requests.push((stream, path.into_owned()));
        }
      }
      requests
    }

    #[test]
    fn streams_wait_for_the_http2_upstream_connection_that_is_being_made() {
      use crate::codec::http2::{Http2Server, Http2Settings};
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut server = Http2Server::new(&Http2Settings::default());
      let mut responses = Vec::new();
      let mut last = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        responses.push(client.request(get("/1"), true).0);
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S1}:backend")]
        );
        assert_eq!(text(&c.on_upstream_pending(S1)), Vec::<String>::new());
        // Envoy's pool makes one connection for the streams that come while it is made.
        responses.push(client.request(get("/2"), true).0);
        responses.push(client.request(get("/3"), true).0);
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          Vec::<String>::new(),
          "the streams wait for the first's connection"
        );
        for a in c.on_upstream_ready(S1) {
          if let Action::Upstream { id, bytes } = a {
            assert_eq!(id, S1, "on the connection's id");
            server.dispatch(&bytes, false);
          }
        }
        assert_eq!(
          requests_of(&mut server),
          [
            (1, "/1".to_string()),
            (3, "/2".to_string()),
            (5, "/3".to_string())
          ],
          "the requests go in the order they came"
        );
        let mut status = HeaderMap::new();
        status.add(b":status", b"200");
        for stream in [1, 3, 5] {
          server.encode_headers(stream, &status, true);
          last = deliver(
            c.on_upstream_data(S1, &server.take_output(), false),
            &mut client,
          );
        }
      });
      assert_eq!(text(&last).last(), Some(&format!("PARK{S1}")));
      for f in &mut responses {
        assert_eq!(response(f).0, 200);
      }
    }

    #[test]
    fn streams_that_waited_for_a_connection_fail_as_the_first_does() {
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut responses = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        responses.push(client.request(get("/1"), true).0);
        exchange(&mut c, &mut client);
        c.on_upstream_pending(S1);
        responses.push(client.request(get("/2"), true).0);
        responses.push(client.request(get("/3"), true).0);
        exchange(&mut c, &mut client);
        let failed = c.on_upstream_failure(S1, UpstreamFailure::RemoteConnectionFailure, "");
        let outliers: Vec<UpstreamId> = failed
          .iter()
          .filter_map(|a| match a {
            Action::Outlier { id, .. } => Some(*id),
            _ => None,
          })
          .collect();
        assert_eq!(
          outliers,
          [S1, S1, S1],
          "each tells of the host of the connection"
        );
        let rest = deliver(failed, &mut client);
        assert_eq!(
          text(&rest),
          Vec::<String>::new(),
          "there is nothing to close"
        );
        // The next stream finds no connection being made.
        responses.push(client.request(get("/4"), true).0);
        let next: UpstreamId = (4 << 32) + 1;
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{next}:backend")]
        );
      });
      for f in &mut responses[.. 3] {
        assert_eq!(response(f).0, 503);
      }
    }

    #[test]
    fn a_stream_that_waited_asks_for_a_connection_when_the_first_gives_its_up() {
      use crate::codec::http2::{Http2Server, Http2Settings};
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut server = Http2Server::new(&Http2Settings::default());
      let mut responses = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let (_, mut first) = client.request(get("/1"), false);
        exchange(&mut c, &mut client);
        c.on_upstream_pending(S1);
        responses.push(client.request(get("/2"), true).0);
        responses.push(client.request(get("/3"), true).0);
        exchange(&mut c, &mut client);
        // The client gives the first stream up: its connect goes with it, and the oldest of
        // those that waited asks for a connection, which the other waits for.
        first.send_reset(h2::Reason::CANCEL);
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("UPCLOSE{S1}"), format!("CONNECT{S2}:backend")]
        );
        assert_eq!(text(&c.on_upstream_pending(S2)), Vec::<String>::new());
        for a in c.on_upstream_ready(S2) {
          if let Action::Upstream { id, bytes } = a {
            assert_eq!(id, S2);
            server.dispatch(&bytes, false);
          }
        }
        assert_eq!(
          requests_of(&mut server),
          [(1, "/2".to_string()), (3, "/3".to_string())]
        );
        let mut status = HeaderMap::new();
        status.add(b":status", b"200");
        for stream in [1, 3] {
          server.encode_headers(stream, &status, true);
          deliver(
            c.on_upstream_data(S2, &server.take_output(), false),
            &mut client,
          );
        }
      });
      for f in &mut responses {
        assert_eq!(response(f).0, 200);
      }
    }

    #[test]
    fn a_stream_that_waited_and_is_given_up_leaves_the_connection_to_the_others() {
      use crate::codec::http2::{Http2Server, Http2Settings};
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut server = Http2Server::new(&Http2Settings::default());
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let _f1 = client.request(get("/1"), true).0;
        exchange(&mut c, &mut client);
        c.on_upstream_pending(S1);
        let (_, mut second) = client.request(get("/2"), false);
        let _f3 = client.request(get("/3"), true).0;
        exchange(&mut c, &mut client);
        second.send_reset(h2::Reason::CANCEL);
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          Vec::<String>::new(),
          "it had no connection to close"
        );
        for a in c.on_upstream_ready(S1) {
          if let Action::Upstream { bytes, .. } = a {
            server.dispatch(&bytes, false);
          }
        }
        assert_eq!(
          requests_of(&mut server),
          [(1, "/1".to_string()), (3, "/3".to_string())]
        );
      });
    }

    #[test]
    fn a_stream_waits_for_the_connection_being_made_to_the_host_picked_for_it() {
      let host =
        |id: u64| crate::format::UpstreamHost::new(format!("10.0.0.{id}:80"), String::new(), id);
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      d.chosen_hosts.insert(
        "backend".to_string(),
        [
          (2, "10.0.0.2:80".to_string()),
          (1, "10.0.0.1:80".to_string()),
        ]
        .into(),
      );
      let mut client = TestClient::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let _f1 = client.request(get("/1"), true).0;
        exchange(&mut c, &mut client);
        c.on_upstream_host(S1, host(1));
        c.on_upstream_pending(S1);
        // The load balancer picks host 2, which no connection is being made to.
        let _f2 = client.request(get("/2"), true).0;
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S2}:backend override=10.0.0.2:80!")]
        );
        c.on_upstream_host(S2, host(2));
        c.on_upstream_pending(S2);
        // And then host 1, whose connection the third stream waits for.
        let _f3 = client.request(get("/3"), true).0;
        assert_eq!(text(&exchange(&mut c, &mut client)), Vec::<String>::new());
        let ready = text(&c.on_upstream_ready(S1));
        let prefix = format!("UP{S1}:");
        assert!(ready.iter().all(|t| t.starts_with(&prefix)), "{ready:?}");
        let ready = ready.concat();
        // The paths as HPACK has them, behind their length.
        let has = |path: &str| ready.contains(&format!("\u{2}{path}"));
        assert!(has("/1") && has("/3") && !has("/2"), "{ready:?}");
      });
    }

    #[test]
    fn an_auto_config_try_shares_a_connection_that_negotiated_h2_and_waits_for_none() {
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        auto_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let _f1 = client.request(get("/1"), true).0;
        let first = exchange(&mut c, &mut client);
        assert_eq!(text(&first), [format!("CONNECT{S1}:backend")]);
        assert!(
          first
            .iter()
            .any(|a| matches!(a, Action::UpstreamConnect { options, .. }
            if options.alpn == Some("h2,http/1.1"))),
          "{first:?}"
        );
        c.on_upstream_pending(S1);
        // The connection being made may negotiate HTTP/1.1: the second stream takes its own.
        let _f2 = client.request(get("/2"), true).0;
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S2}:backend")]
        );
        c.on_upstream_pending(S2);
        c.settle_upstream(S2, false);
        let second = text(&c.on_upstream_ready(S2)).concat();
        assert!(second.contains("GET /2 HTTP/1.1"), "{second:?}");
        c.settle_upstream(S1, true);
        let first = text(&c.on_upstream_ready(S1)).concat();
        assert!(first.contains("\u{2}/1"), "{first:?}");
        // The third shares the connection that negotiated HTTP/2, not the HTTP/1.1 one.
        let _f3 = client.request(get("/3"), true).0;
        let third = text(&exchange(&mut c, &mut client));
        let prefix = format!("UP{S1}:");
        assert!(
          !third.is_empty() && third.iter().all(|t| t.starts_with(&prefix)),
          "{third:?}"
        );
        assert!(third.concat().contains("\u{2}/3"), "{third:?}");
      });
    }

    #[test]
    fn a_shared_http2_upstream_connection_that_the_pool_drains_takes_no_new_streams() {
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        draining_upstreams: vec![S1],
        ..Default::default()
      };
      let mut client = TestClient::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let _f1 = client.request(get("/1"), true).0;
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S1}:backend")]
        );
        c.on_upstream_ready(S1);
        let _f2 = client.request(get("/2"), true).0;
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S2}:backend")],
          "the second stream gets a connection of its own"
        );
      });
    }

    #[test]
    fn each_stream_shares_the_connection_to_the_host_the_load_balancer_picks_for_it() {
      let host =
        |id: u64| crate::format::UpstreamHost::new(format!("10.0.0.{id}:80"), String::new(), id);
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      d.chosen_hosts.insert(
        "backend".to_string(),
        [
          (2, "10.0.0.2:80".to_string()),
          (1, "10.0.0.1:80".to_string()),
        ]
        .into(),
      );
      let mut client = TestClient::new();
      let mut connects = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let _f1 = client.request(get("/1"), true).0;
        assert_eq!(
          text(&exchange(&mut c, &mut client)),
          [format!("CONNECT{S1}:backend")]
        );
        c.on_upstream_host(S1, host(1));
        c.on_upstream_ready(S1);
        // The load balancer picks host 2, which no shared connection goes to.
        let _f2 = client.request(get("/2"), true).0;
        connects = exchange(&mut c, &mut client);
        // And then host 1, whose connection the third stream shares.
        let _f3 = client.request(get("/3"), true).0;
        let third = exchange(&mut c, &mut client);
        assert!(
          !text(&third).iter().any(|t| t.starts_with("CONNECT")),
          "{:?}",
          text(&third)
        );
      });
      let Some((id, options)) = connects.iter().find_map(|a| match a {
        Action::UpstreamConnect { id, options, .. } => Some((id, options)),
        _ => None,
      }) else {
        panic!("{connects:?}");
      };
      assert_eq!(*id, S2);
      assert_eq!(
        options.override_host,
        Some(("10.0.0.2:80".to_string(), true)),
        "the connection goes to the host picked"
      );
    }

    #[test]
    fn a_stream_that_joins_a_shared_http2_upstream_connection_counts_as_an_upstream_request() {
      let rq_total = |actions: &[Action]| {
        actions
          .iter()
          .filter(|a| {
            matches!(
              a,
              Action::RouterStat(RouterStat::Cluster { cluster, stat: ClusterStat::RqTotal })
                if &**cluster == "backend"
            )
          })
          .count()
      };
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let _f1 = client.request(get("/1"), true).0;
        exchange(&mut c, &mut client);
        // The pool counted the stream it handed the connection to.
        assert_eq!(rq_total(&c.on_upstream_ready(S1)), 0);
        let _f2 = client.request(get("/2"), true).0;
        let second = exchange(&mut c, &mut client);
        assert!(
          !text(&second).iter().any(|t| t.starts_with("CONNECT")),
          "{:?}",
          text(&second)
        );
        assert_eq!(rq_total(&second), 1);
      });
    }

    #[test]
    fn the_close_of_a_shared_http2_upstream_connection_ends_its_streams() {
      use crate::codec::http2::{Http2Server, Http2Settings};
      let mut c = manager();
      let mut d = crate::downstream::tests::FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..Default::default()
      };
      let mut client = TestClient::new();
      let mut server = Http2Server::new(&Http2Settings::default());
      let (mut f1, mut f2) = (None, None);
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        f1 = Some(client.request(get("/1"), true).0);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        f2 = Some(client.request(get("/2"), true).0);
        exchange(&mut c, &mut client);
        let _ = &mut server;
        deliver(c.on_upstream_close(S1), &mut client);
      });
      assert_eq!(response(f1.as_mut().unwrap()).0, 503);
      assert_eq!(response(f2.as_mut().unwrap()).0, 503);
    }

    #[test]
    fn a_response_drains_an_http2_connection_envoy_asks_to_once() {
      let mut c = drained_manager();
      let mut d = crate::downstream::tests::FakeConnection {
        drain_close: true,
        ..Default::default()
      };
      let mut client = TestClient::new();
      let (mut f1, mut f2, mut drain) = (None, None, None);
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        f1 = Some(client.request(get("/1"), true).0);
        f2 = Some(client.request(get("/2"), true).0);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        c.on_upstream_ready(S2);
        let a = deliver(c.on_upstream_data(S1, OK, false), &mut client);
        drain = timer(&a, 10);
        deliver(c.on_upstream_data(S2, OK, false), &mut client);
      });
      assert!(drain.is_some(), "the drain sequence started");
      assert_eq!(d.drain_close_asks, 1, "a draining connection does not ask");
      assert_eq!(charged(&d, Stat::DownstreamCxDrainClose), 1);
      assert_eq!(response(f1.as_mut().unwrap()).0, 200);
      assert_eq!(
        response(f2.as_mut().unwrap()).0,
        200,
        "a stream open before the GOAWAY completes"
      );
    }

    #[test]
    fn a_proactive_drain_armed_before_the_preface_drains_the_http2_connection() {
      let mut c = drained_manager();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let mut drain = None;
      crate::downstream::scoped(&mut d, || {
        c.start();
        let proactive = timer(&c.on_drain(2000), 2000).unwrap();
        exchange(&mut c, &mut client);
        drain = timer(&c.on_timer(proactive), 10);
      });
      assert!(drain.is_some(), "the drain sequence started");
      assert_eq!(charged(&d, Stat::DownstreamCxDrainClose), 1);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        let a = text(&c.on_timer(drain.unwrap()));
        assert_eq!(a.last().map(String::as_str), Some("CLOSE_DELAYED"), "{a:?}");
        assert!(a[0].starts_with("DOWN:"), "the last GOAWAY");
      });
    }

    #[test]
    fn a_tunnel_is_reset_when_the_proactive_drain_sequence_ends() {
      let mut c = drained_manager();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let mut f = None;
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        let (r, send) = client.request(extended_connect("websocket"), false);
        f = Some((r, send));
        exchange(&mut c, &mut client);
        let up = sent_upstream(&c.on_upstream_ready(S1), S1);
        deliver(c.on_upstream_data(S1, &switched(&up), false), &mut client);
        let proactive = timer(&c.on_drain(2000), 2000).unwrap();
        let drain = timer(&c.on_timer(proactive), 10).unwrap();
        deliver(c.on_timer(drain), &mut client);
      });
      assert_eq!(charged(&d, Stat::DownstreamCxDrainClose), 1);
      assert_eq!(charged(&d, Stat::DownstreamRqTxReset), 1);
      let Poll::Ready(Ok(r)) = poll(&mut f.as_mut().unwrap().0) else {
        panic!("no response");
      };
      let mut recv = r.into_body();
      let mut cx = Context::from_waker(Waker::noop());
      assert!(matches!(recv.poll_data(&mut cx), Poll::Ready(Some(Ok(_)))));
      assert!(
        matches!(recv.poll_data(&mut cx), Poll::Ready(Some(Err(_)))),
        "the tunnel is reset"
      );
    }

    #[test]
    fn a_tunnel_is_reset_at_the_proactive_drain_of_a_closing_http2_connection() {
      let mut c = drained_manager();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let (mut f, mut proactive) = (None, 0);
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        f = Some(client.request(extended_connect("websocket"), false));
        exchange(&mut c, &mut client);
        let up = sent_upstream(&c.on_upstream_ready(S1), S1);
        deliver(c.on_upstream_data(S1, &switched(&up), false), &mut client);
        proactive = timer(&c.on_drain(2000), 2000).unwrap();
        // A response drained the connection before.
        let drain = {
          let mut d = crate::downstream::tests::FakeConnection {
            drain_close: true,
            ..Default::default()
          };
          crate::downstream::scoped(&mut d, || {
            let (_f, _) = client.request(get("/"), true);
            exchange(&mut c, &mut client);
            c.on_upstream_ready(S2);
            timer(&deliver(c.on_upstream_data(S2, OK, false), &mut client), 10).unwrap()
          })
        };
        deliver(c.on_timer(drain), &mut client);
      });
      assert_eq!(
        charged(&d, Stat::DownstreamRqTxReset),
        0,
        "the tunnel stays"
      );
      assert!(f.is_some());
      crate::downstream::scoped(&mut d, || {
        deliver(c.on_timer(proactive), &mut client);
      });
      assert_eq!(charged(&d, Stat::DownstreamCxDrainClose), 1);
      assert_eq!(charged(&d, Stat::DownstreamRqTxReset), 1);
    }

    #[test]
    fn an_extended_connect_of_an_upgrade_not_allowed_gets_a_403_and_drains_the_connection() {
      let settings = Settings {
        http2: crate::codec::http2::Http2Settings {
          allow_connect: true,
          ..Default::default()
        },
        timeouts: TimeoutSettings {
          drain_ms: 10,
          ..TimeoutSettings::none()
        },
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), settings);
      c.start();
      let mut client = TestClient::new();
      exchange(&mut c, &mut client);
      let (mut f, _send) = client.request(extended_connect("websocket"), false);
      let a = exchange(&mut c, &mut client);
      assert!(
        a.iter()
          .any(|a| matches!(a, Action::SetTimer { ms: 10, .. })),
        "a drain: {:?}",
        text(&a)
      );
      let (status, _, _, end) = response(&mut f);
      assert_eq!((status, end), (403, true));
    }

    #[test]
    fn a_bytestream_extended_connect_stays_a_connect() {
      let mut c = websocket_over_http2(true);
      c.start();
      let mut client = TestClient::new();
      exchange(&mut c, &mut client);
      let (mut f, _send) = client.request(extended_connect("bytestream"), false);
      exchange(&mut c, &mut client);
      let (status, _, _, end) = response(&mut f);
      assert_eq!(
        (status, end),
        (403, true),
        "CONNECT is not an allowed upgrade"
      );
    }

    #[test]
    fn the_boxes_of_connections_that_went_hold_the_next_ones() {
      use crate::spare::{Spare, Spares};
      let http1 = || Connection::spares().with(Spares::kept);
      let http2 = || crate::multiplex::Http2Connection::spares().with(Spares::kept);
      for round in 0 .. 2 {
        let mut c = manager();
        assert_eq!((http1(), http2()), (0, round), "{round}");
        c.start();
        exchange(&mut c, &mut TestClient::new());
        assert_eq!(
          (http1(), http2()),
          (1, 0),
          "HTTP/2 took over the HTTP/1 connection"
        );
        drop(c);
        assert_eq!((http1(), http2()), (1, 1));
      }
    }

    #[test]
    fn a_backed_up_connection_pauses_its_many_streams_in_the_order_they_opened() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let ids: Vec<UpstreamId> = (1 ..= 24u64).map(|i| (i << 32) + 1).collect();
      let mut responses = Vec::new();
      for (i, id) in ids.iter().enumerate() {
        responses.push(client.request(get(&format!("/{i}")), true));
        exchange(&mut c, &mut client);
        c.on_upstream_ready(*id);
        deliver(c.on_upstream_data(*id, PARTIAL, false), &mut client);
      }
      let a = deliver(c.on_downstream_watermark(true), &mut client);
      let disables: Vec<String> = ids.iter().map(|id| format!("UPDISABLE{id}")).collect();
      assert_eq!(upstream_reads(&a), disables);
      let a = deliver(c.on_downstream_watermark(false), &mut client);
      let enables: Vec<String> = ids.iter().map(|id| format!("UPENABLE{id}")).collect();
      assert_eq!(upstream_reads(&a), enables);
    }

    /// The upstream read disables the actions carry out, and the flow control stats they charge.
    fn send_flow(actions: &[Action]) -> Vec<String> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::UpstreamReadDisable { id, disable: true } => Some(format!("UPDISABLE{id}")),
          Action::UpstreamReadDisable { id, disable: false } => Some(format!("UPENABLE{id}")),
          Action::RouterStat(RouterStat::Cluster { cluster, stat })
            if matches!(
              stat,
              ClusterStat::FlowControlPausedReading | ClusterStat::FlowControlResumedReading
            ) =>
          {
            Some(format!("{cluster}:{stat:?}"))
          },
          _ => None,
        })
        .collect()
    }

    /// A manager whose streams' initial window, the high watermark of a response waiting for the
    /// client's windows, is `window`, with a connection buffer limit far under it.
    fn send_window_manager(window: u32) -> ConnectionManager {
      let settings = Settings {
        http2: crate::codec::http2::Http2Settings {
          initial_stream_window_size: window,
          ..Default::default()
        },
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), settings);
      c.set_buffer_limit(1);
      c
    }

    /// A response the client's window holds back pauses its upstream once more than the initial
    /// stream window waits, and lets it go on once half of that is left, as the pending data of a
    /// stream of Envoy's codec does.
    #[test]
    fn a_response_backed_up_on_its_window_pauses_its_upstream_until_half_of_it_goes() {
      let mut c = send_window_manager(16);
      c.start();
      let mut client = TestClient::windowed(4);
      let (mut f, _) = client.request(get("/"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let head = b"HTTP/1.1 200 OK\r\ncontent-length: 64\r\n\r\n0123456789abcdef";
      let a = deliver(c.on_upstream_data(S1, head, false), &mut client);
      assert!(send_flow(&a).is_empty(), "12 bytes wait: {:?}", text(&a));
      let a = deliver(c.on_upstream_data(S1, b"0123", false), &mut client);
      assert!(send_flow(&a).is_empty(), "16 bytes wait: {:?}", text(&a));
      let a = deliver(c.on_upstream_data(S1, b"4567", false), &mut client);
      assert_eq!(
        send_flow(&a),
        [
          "backend:FlowControlPausedReading".to_string(),
          format!("UPDISABLE{S1}")
        ],
        "20 bytes wait"
      );
      let Poll::Ready(Ok(r)) = poll(&mut f) else {
        panic!("no response");
      };
      let mut body = r.into_body();
      let mut cx = Context::from_waker(Waker::noop());
      let mut reads = Vec::new();
      for _ in 0 .. 3 {
        let Poll::Ready(Some(Ok(d))) = body.poll_data(&mut cx) else {
          panic!("no more body");
        };
        body.flow_control().release_capacity(d.len()).unwrap();
        reads.push(send_flow(&exchange(&mut c, &mut client)));
      }
      assert_eq!(
        reads,
        [
          vec![],
          vec![],
          vec![
            "backend:FlowControlResumedReading".to_string(),
            format!("UPENABLE{S1}")
          ]
        ],
        "16 and then 12 bytes wait, and then 8"
      );
    }

    /// A body that goes over the high watermark in the read that ends the response pauses the
    /// upstream still, as Envoy's codec takes the body before the router hears of the end.
    #[test]
    fn a_response_backed_up_in_the_read_that_ends_it_pauses_its_upstream() {
      let mut c = send_window_manager(16);
      c.start();
      let mut client = TestClient::windowed(4);
      let (_f, _) = client.request(get("/"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let response = b"HTTP/1.1 200 OK\r\ncontent-length: 20\r\n\r\n0123456789abcdefghij";
      let a = deliver(c.on_upstream_data(S1, response, false), &mut client);
      assert_eq!(
        send_flow(&a),
        ["backend:FlowControlPausedReading"],
        "{:?}",
        text(&a)
      );
    }

    /// The body of an HTTP/2 upstream's last frame reaches the codec after the router let go of the
    /// try, as it hears of the end first, so that going over the high watermark pauses nothing;
    /// the body of a frame before the end does.
    #[test]
    fn a_response_backed_up_by_the_body_of_its_last_http2_frame_pauses_nothing() {
      use crate::codec::http2::{Http2Server, Http2Settings};
      for (frames, paused) in [
        (vec![(&b"0123456789abcdefghij"[..], true)], false),
        (
          vec![(&b"0123456789abcdefghij"[..], false), (&b""[..], true)],
          true,
        ),
      ] {
        let mut c = send_window_manager(16);
        let mut d = crate::downstream::tests::FakeConnection {
          http2_clusters: vec!["backend".to_string()],
          ..Default::default()
        };
        let mut client = TestClient::windowed(4);
        let mut server = Http2Server::new(&Http2Settings::default());
        let mut a = Vec::new();
        crate::downstream::scoped(&mut d, || {
          c.start();
          exchange(&mut c, &mut client);
          let _f = client.request(get("/1"), true).0;
          exchange(&mut c, &mut client);
          for a in c.on_upstream_ready(S1) {
            if let Action::Upstream { bytes, .. } = a {
              server.dispatch(&bytes, false);
            }
          }
          while server.poll().is_some() {}
          let mut status = HeaderMap::new();
          status.add(b":status", b"200");
          server.encode_headers(1, &status, false);
          // One read of frames apart, as the server joins an empty end with the frame before it.
          let mut read = server.take_output();
          for (data, end) in &frames {
            server.encode_data(1, data, *end);
            read.extend(server.take_output());
          }
          a = deliver(c.on_upstream_data(S1, &read, false), &mut client);
        });
        let expected: &[&str] = if paused {
          &["backend:FlowControlPausedReading"]
        } else {
          &[]
        };
        assert_eq!(send_flow(&a), expected, "{frames:?}: {:?}", text(&a));
      }
    }

    /// A body a filter lets go only once the response ended reaches the codec after the router let
    /// go of the try, so that it pauses no upstream.
    #[test]
    fn a_response_backed_up_by_what_comes_after_its_end_pauses_no_upstream() {
      let settings = Settings {
        http2: crate::codec::http2::Http2Settings {
          initial_stream_window_size: 16,
          ..Default::default()
        },
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Buffer], route_to("backend"), settings);
      c.start();
      let mut client = TestClient::windowed(4);
      let (_f, _) = client.request(get("/"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let response = b"HTTP/1.1 200 OK\r\ncontent-length: 20\r\n\r\n0123456789abcdefghij";
      let a = deliver(c.on_upstream_data(S1, response, false), &mut client);
      assert!(send_flow(&a).is_empty(), "{:?}", text(&a));
    }

    /// Neither the connection's buffer limit nor an initial stream window of 0 is a high watermark
    /// for a response waiting for the client's windows.
    #[test]
    fn a_response_under_the_initial_stream_window_never_pauses_its_upstream_for_its_window() {
      for window in [0, 4096] {
        let mut c = send_window_manager(window);
        c.start();
        let mut client = TestClient::windowed(4);
        let (_f, _) = client.request(get("/"), true);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        let head = b"HTTP/1.1 200 OK\r\ncontent-length: 8192\r\n\r\n";
        let mut a = deliver(c.on_upstream_data(S1, head, false), &mut client);
        a.extend(deliver(
          c.on_upstream_data(S1, &[b'x'; 4096], false),
          &mut client,
        ));
        assert!(send_flow(&a).is_empty(), "window {window}: {:?}", text(&a));
      }
    }

    /// A body over the high watermark that the windows let go at once pauses the upstream and lets
    /// it go on, as Envoy's codec moves it into the stream's pending data before writing it.
    #[test]
    fn a_response_over_the_initial_stream_window_that_goes_at_once_pauses_its_upstream_for_no_time()
    {
      let mut c = send_window_manager(16);
      c.start();
      let mut client = TestClient::new();
      let (_f, _) = client.request(get("/"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let head = b"HTTP/1.1 200 OK\r\ncontent-length: 64\r\n\r\n0123456789abcdef";
      let a = deliver(c.on_upstream_data(S1, head, false), &mut client);
      assert!(send_flow(&a).is_empty(), "{:?}", text(&a));
      let a = deliver(c.on_upstream_data(S1, &[b'x'; 17], false), &mut client);
      assert_eq!(
        send_flow(&a),
        [
          "backend:FlowControlPausedReading".to_string(),
          format!("UPDISABLE{S1}"),
          "backend:FlowControlResumedReading".to_string(),
          format!("UPENABLE{S1}")
        ]
      );
    }

    /// The router takes its watermark callbacks off a mirror before it sends it the frame that
    /// ends the request, so a body that goes over the high watermark of the mirror's HTTP/2 stream
    /// in that frame only counts.
    #[test]
    fn a_mirrors_body_backed_up_by_the_frame_that_ends_it_only_counts() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let limit = crate::codec::http2::Http2Settings::default().initial_stream_window_size as usize;
      let mirror: UpstreamId = (1 << 32) + 2;
      let backed_up = |end: bool| {
        let settings = Settings {
          http2: crate::codec::http2::Http2Settings {
            initial_stream_window_size: 1 << 25,
            initial_connection_window_size: 1 << 25,
            ..Default::default()
          },
          stats: Stats::indexed(),
          ..http2_settings()
        };
        let rc = routes_with(|a| {
          a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
            p.cluster = "mirror".to_string()
          })];
        });
        let (mut c, _) = manager_with(vec![Behavior::Pass], rc, settings);
        let mut d = crate::downstream::tests::FakeConnection {
          http2_clusters: vec!["mirror".to_string()],
          ..Default::default()
        };
        let flow = crate::downstream::scoped(&mut d, || {
          c.start();
          let mut client = TestClient::new();
          let post = http::Request::builder()
            .method("POST")
            .uri("http://h/")
            .body(())
            .unwrap();
          let (_f, mut body) = client.request(post, false);
          let a = exchange(&mut c, &mut client);
          assert_eq!(
            text(&a),
            [
              format!("CONNECT{S1}:backend"),
              format!("CONNECT{mirror}:mirror")
            ]
          );
          c.on_upstream_ready(S1);
          c.on_upstream_ready(mirror);
          // All but the initial window of the mirror's stream waits, a byte over its limit.
          body
            .send_data(Bytes::from(vec![b'a'; limit + 65_536]), end)
            .unwrap();
          let mut flow = Vec::new();
          for _ in 0 .. 64 {
            let a = exchange(&mut c, &mut client);
            if a.is_empty() {
              break;
            }
            flow.extend(a.iter().filter_map(|a| match a {
              Action::RouterStat(RouterStat::Cluster { cluster, stat }) => {
                Some(format!("{cluster}:{stat:?}"))
              },
              _ => None,
            }));
          }
          flow
        });
        let stats = tally(&mut d);
        let paused = stats
          .get("downstream_flow_control_paused_reading_total")
          .copied();
        let resumed = stats
          .get("downstream_flow_control_resumed_reading_total")
          .copied();
        (flow, paused, resumed)
      };
      let backup = vec!["mirror:FlowControlBackedUp".to_string()];
      assert_eq!(backed_up(false), (backup.clone(), Some(1), None));
      assert_eq!(backed_up(true), (backup, None, None));
    }

    #[test]
    fn the_tunnels_a_drain_ends_are_reset_the_newest_first() {
      let mut c = drained_manager();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let ids: Vec<UpstreamId> = (1 ..= 12u64).map(|i| (i << 32) + 1).collect();
      let mut tunnels = Vec::new();
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
        for id in &ids {
          tunnels.push(client.request(extended_connect("websocket"), false));
          exchange(&mut c, &mut client);
          let up = sent_upstream(&c.on_upstream_ready(*id), *id);
          deliver(c.on_upstream_data(*id, &switched(&up), false), &mut client);
        }
        let proactive = timer(&c.on_drain(2000), 2000).unwrap();
        let drain = timer(&c.on_timer(proactive), 10).unwrap();
        a = c.on_timer(drain);
      });
      let closes: Vec<String> = text(&a)
        .into_iter()
        .filter(|t| t.starts_with("UPCLOSE"))
        .collect();
      let newest_first: Vec<String> = ids.iter().rev().map(|id| format!("UPCLOSE{id}")).collect();
      assert_eq!(closes, newest_first, "{:?}", text(&a));
    }

    #[test]
    fn a_backed_up_connection_pauses_its_streams_and_the_streams_that_open_meanwhile() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let (_f1, _) = client.request(get("/1"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      deliver(c.on_upstream_data(S1, PARTIAL, false), &mut client);
      let a = deliver(c.on_downstream_watermark(true), &mut client);
      assert_eq!(upstream_reads(&a), [format!("UPDISABLE{S1}")]);
      let (_f2, _) = client.request(get("/2"), true);
      assert_eq!(
        text(&exchange(&mut c, &mut client)),
        [format!("CONNECT{S2}:backend")]
      );
      assert_eq!(
        upstream_reads(&c.on_upstream_ready(S2)),
        Vec::<String>::new()
      );
      let a = deliver(c.on_upstream_data(S2, PARTIAL, false), &mut client);
      assert_eq!(upstream_reads(&a), [format!("UPDISABLE{S2}")]);
      let a = deliver(c.on_downstream_watermark(false), &mut client);
      assert_eq!(
        upstream_reads(&a),
        [format!("UPENABLE{S1}"), format!("UPENABLE{S2}")]
      );
    }

    #[test]
    fn a_backed_up_upstream_holds_the_body_and_window_of_its_stream_only() {
      let settings = Settings {
        http2: crate::codec::http2::Http2Settings {
          initial_stream_window_size: 65_535,
          initial_connection_window_size: 1 << 20,
          ..Default::default()
        },
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), settings);
      c.start();
      let mut client = TestClient::new();
      let post = || {
        http::Request::builder()
          .method("POST")
          .uri("http://h/")
          .body(())
          .unwrap()
      };
      let (_f1, mut send1) = client.request(post(), false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let (_f2, mut send2) = client.request(post(), false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S2);
      let a = deliver(c.on_upstream_watermark(S1, true), &mut client);
      assert!(
        !a.iter()
          .any(|a| matches!(a, Action::DownstreamReadDisable(_))),
        "the codec's to do"
      );
      for send in [&mut send1, &mut send2] {
        send
          .send_data(Bytes::from(vec![b'a'; 40000]), false)
          .unwrap();
      }
      let a = exchange(&mut c, &mut client);
      assert!(!text(&a).iter().any(|t| t.starts_with(&format!("UP{S1}:"))));
      assert!(text(&a).iter().any(|t| t.starts_with(&format!("UP{S2}:"))));
      for send in [&mut send1, &mut send2] {
        send.reserve_capacity(65535);
      }
      assert_eq!(send1.capacity(), 65535 - 40000);
      // A window opens once half of it was taken, as Envoy's codec opens it.
      assert_eq!(send2.capacity(), 65535 - (40000 - 2 * 16384));
      let a = deliver(c.on_upstream_watermark(S1, false), &mut client);
      let sent: String = text(&a)
        .iter()
        .filter_map(|t| t.strip_prefix(&format!("UP{S1}:")))
        .collect();
      // What waited goes on as one chunk.
      assert_eq!(sent, format!("9c40\r\n{}\r\n", "a".repeat(40000)));
      send1.reserve_capacity(65535);
      assert_eq!(send1.capacity(), 65535);
    }

    #[test]
    fn a_request_body_a_filter_holds_over_the_limit_holds_the_window_of_its_stream_only() {
      let settings = Settings {
        http2: crate::codec::http2::Http2Settings {
          initial_stream_window_size: 65_535,
          initial_connection_window_size: 1 << 20,
          ..Default::default()
        },
        stats: Stats::indexed(),
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Watermark], route_to("backend"), settings);
      // The limit of a stream is its initial window, not the connection's limit.
      c.set_buffer_limit(40000);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        let mut client = TestClient::new();
        let post = || {
          http::Request::builder()
            .method("POST")
            .uri("http://h/")
            .body(())
            .unwrap()
        };
        let (_f1, mut send1) = client.request(post(), false);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        let (_f2, mut send2) = client.request(post(), false);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S2);
        send1
          .send_data(Bytes::from(vec![b'a'; 80000]), false)
          .unwrap();
        send2
          .send_data(Bytes::from(vec![b'b'; 35000]), false)
          .unwrap();
        let a = exchange(&mut c, &mut client);
        assert!(
          !a.iter()
            .any(|a| matches!(a, Action::DownstreamReadDisable(_))),
          "the codec's to do"
        );
        for send in [&mut send1, &mut send2] {
          send.reserve_capacity(65535);
        }
        // A window of data, which is the limit, was taken before the pause, and the window got
        // it back, as it opens once half of it was taken. What went over the limit it keeps.
        assert_eq!(send1.capacity(), 65535 - (80000 - 65535));
        assert_eq!(send2.capacity(), 65535 - (35000 - 2 * 16384));
        // The end waits for the stream to read on, which the filter waits for the end to let.
        send1.send_data(Bytes::from_static(b"!"), true).unwrap();
        let a = exchange(&mut c, &mut client);
        assert!(!text(&a).iter().any(|t| t.starts_with(&format!("UP{S1}:"))));
      });
      let stats = tally(&mut d);
      assert_eq!(stats["downstream_flow_control_paused_reading_total"], 1);
      assert!(!stats.contains_key("downstream_flow_control_resumed_reading_total"));
    }

    #[test]
    fn a_request_round_trips_over_http2() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let (mut f, _) = client.request(get("/a?b=1"), true);
      assert_eq!(
        text(&exchange(&mut c, &mut client)),
        [format!("CONNECT{S1}:backend")]
      );
      assert_eq!(
        text(&c.on_upstream_ready(S1)),
        [format!(
          "UP{S1}:GET /a?b=1 HTTP/1.1\r\nhost: h\r\nx-forwarded-proto: http\r\nx-request-id: \
           RID\r\nx-envoy-expected-rq-timeout-ms: 15000\r\n\r\n"
        )]
      );
      let a = c.on_upstream_data(
        S1,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok",
        false,
      );
      assert_eq!(text(&deliver(a, &mut client)), [format!("RELEASE{S1}")]);
      let (status, headers, data, ended) = response(&mut f);
      assert_eq!(status, 200);
      assert_eq!(data, b"ok");
      assert!(ended);
      let names: Vec<_> = headers.iter().map(|(k, _)| k.as_str()).collect();
      assert_eq!(
        names,
        [
          "content-length",
          "x-envoy-upstream-service-time",
          "date",
          "server"
        ]
      );
    }

    #[test]
    fn streams_are_served_at_once() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let (mut first, _) = client.request(get("/1"), true);
      let (mut second, _) = client.request(get("/2"), true);
      let a = exchange(&mut c, &mut client);
      assert_eq!(text(&a), [format!("CONNECT{S1}:backend")]);
      assert_eq!(
        text(&pending(&mut c, a)),
        [
          format!("CONNECT{S1}:backend"),
          format!("CONNECT{S2}:backend")
        ]
      );
      c.on_upstream_ready(S2);
      c.on_upstream_ready(S1);
      let a = c.on_upstream_data(
        S2,
        b"HTTP/1.1 201 Created\r\ncontent-length: 1\r\n\r\n2",
        false,
      );
      deliver(a, &mut client);
      assert_eq!(response(&mut second).0, 201);
      assert!(poll(&mut first).is_pending());
      let a = c.on_upstream_data(S1, b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n1", false);
      deliver(a, &mut client);
      assert_eq!(response(&mut first).2, b"1");
    }

    #[test]
    fn request_bodies_and_trailers_go_upstream_chunked() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap();
      let (_, mut body) = client.request(request, false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      body.send_data(Bytes::from_static(b"abc"), false).unwrap();
      let a = exchange_lent(&mut c, &mut client);
      assert_eq!(text(&a), [format!("UP{S1}:3\r\nabc\r\n")]);
      assert!(
        a.iter()
          .any(|a| matches!(a, Action::Upstream { bytes: Body::Shared(b), .. } if b == "abc")),
        "{a:?}"
      );
      let mut trailers = http::HeaderMap::new();
      trailers.insert("x-t", "1".parse().unwrap());
      body.send_trailers(trailers).unwrap();
      let a = exchange(&mut c, &mut client);
      assert_eq!(text(&a), [format!("UP{S1}:0\r\n\r\n")]);
    }

    #[test]
    fn the_request_body_of_a_frame_read_in_pieces_goes_upstream_as_one_chunk() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap();
      let (_, mut body) = client.request(request, false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      body.send_data(Bytes::from_static(b"abcde"), false).unwrap();
      let out = client.output();
      // The frame's head and part of its data come in one read, and the rest in the next.
      let a = deliver(c.on_downstream_data(&out[.. 11], false), &mut client);
      assert!(
        !text(&a).iter().any(|t| t.starts_with(&format!("UP{S1}:"))),
        "{:?}",
        text(&a)
      );
      let a = deliver(c.on_downstream_data(&out[11 ..], false), &mut client);
      assert_eq!(text(&a).concat(), format!("UP{S1}:5\r\nabcde\r\n"));
      // The frames of a read are one chunk too.
      body.send_data(Bytes::from_static(b"ab"), false).unwrap();
      body.send_data(Bytes::from_static(b"cd"), false).unwrap();
      let a = exchange_lent(&mut c, &mut client);
      assert_eq!(text(&a).concat(), format!("UP{S1}:4\r\nabcd\r\n"));
      // The trailers (dropped, as in v1) end the body after the next frame.
      body.send_data(Bytes::from_static(b"f"), false).unwrap();
      let mut trailers = http::HeaderMap::new();
      trailers.insert("x-t", "1".parse().unwrap());
      body.send_trailers(trailers).unwrap();
      let a = exchange(&mut c, &mut client);
      let sent: String = text(&a)
        .iter()
        .filter_map(|t| t.strip_prefix(&format!("UP{S1}:")))
        .collect();
      assert_eq!(sent, "1\r\nf\r\n0\r\n\r\n");
    }

    #[test]
    fn a_request_body_waiting_to_go_as_a_chunk_is_dropped_with_its_upstream() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap();
      let (_, mut body) = client.request(request, false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      body.send_data(Bytes::from_static(b"abcde"), false).unwrap();
      let out = client.output();
      deliver(c.on_downstream_data(&out[.. 11], false), &mut client);
      let a = deliver(c.on_upstream_close(S1), &mut client);
      let a = [
        a,
        deliver(c.on_downstream_data(&out[11 ..], false), &mut client),
      ]
      .concat();
      assert!(
        !text(&a).iter().any(|t| t.starts_with("UP")),
        "{:?}",
        text(&a)
      );
    }

    #[test]
    fn a_request_body_waiting_to_go_as_a_chunk_does_not_go_to_the_retry() {
      let routes = super::retry_routes("reset", |_| {});
      let mut c = manager_with(vec![Behavior::Pass], routes, http2_settings()).0;
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap();
      let (_, mut body) = client.request(request, false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      body.send_data(Bytes::from_static(b"abcde"), false).unwrap();
      let out = client.output();
      deliver(c.on_downstream_data(&out[.. 11], false), &mut client);
      let a = deliver(c.on_upstream_close(S1), &mut client);
      let token = a
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 0 } => Some(*token),
          _ => None,
        })
        .expect("a retry");
      let a = deliver(c.on_timer(token), &mut client);
      let retry = a
        .iter()
        .find_map(|a| match a {
          Action::UpstreamConnect { id, .. } => Some(*id),
          _ => None,
        })
        .expect("a connection for the retry");
      let mut a = deliver(c.on_upstream_ready(retry), &mut client);
      a.extend(deliver(
        c.on_downstream_data(&out[11 ..], false),
        &mut client,
      ));
      let sent: String = text(&a)
        .iter()
        .filter_map(|t| t.strip_prefix(&format!("UP{retry}:")))
        .collect();
      let mut chunks = &sent[sent.find("\r\n\r\n").expect("the head") + 4 ..];
      let mut body = String::new();
      while let Some((size, rest)) = chunks.split_once("\r\n") {
        let n = usize::from_str_radix(size, 16).unwrap();
        body.push_str(&rest[.. n]);
        chunks = &rest[n + 2 ..];
      }
      // What waited for the attempt that failed goes once, with what the retry replays.
      assert_eq!(body, "abcde", "{sent:?}");
    }

    #[test]
    fn a_request_body_waiting_to_go_as_a_chunk_is_dropped_with_its_stream() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap();
      let (_, mut body) = client.request(request, false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      body.send_data(Bytes::from_static(b"ab"), false).unwrap();
      body.send_reset(h2::Reason::CANCEL);
      let a = exchange(&mut c, &mut client);
      assert!(
        !text(&a).iter().any(|t| t.starts_with(&format!("UP{S1}:"))),
        "{:?}",
        text(&a)
      );
    }

    #[test]
    fn request_body_pieces_go_upstream_as_the_codec_read_them_with_framing_around_them() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap();
      let (_, mut body) = client.request(request, false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let long = vec![b'x'; 20000];
      body.send_data(Bytes::from(long.clone()), true).unwrap();
      let a = exchange_lent(&mut c, &mut client);
      let mut sent = Vec::new();
      let mut shared = Vec::new();
      let mut writes = 0;
      for action in &a {
        if let Action::Upstream { bytes, .. } = action {
          bytes.copy_to(&mut sent);
          if !matches!(bytes, Body::Owned(_)) {
            writes += 1;
            shared.extend(bytes.parts().map(<[u8]>::len));
          }
        }
      }
      // The peer's frames are 16384 bytes at most, so the data is two pieces of what the codec
      // read, not copied, which go as one chunk, in one write, as they were one read.
      assert_eq!(shared, [16384, 20000 - 16384]);
      assert_eq!(writes, 1);
      let mut expected = b"4e20\r\n".to_vec();
      expected.extend_from_slice(&long);
      expected.extend_from_slice(b"\r\n0\r\n\r\n");
      assert_eq!(sent, expected);
    }

    #[test]
    fn local_replies_go_out_on_the_stream() {
      let (mut c, _) = manager_with(vec![Behavior::Deny], route_to("backend"), http2_settings());
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .uri("http://h/")
        .header("x-deny", "1")
        .body(())
        .unwrap();
      let (mut f, _) = client.request(request, true);
      assert!(text(&exchange(&mut c, &mut client)).is_empty());
      let (status, headers, data, ended) = response(&mut f);
      assert_eq!(status, 403);
      assert!(ended);
      assert!(!data.is_empty());
      assert!(!headers.iter().any(|(k, _)| k == "connection"));
      assert!(!c.is_closed());
    }

    #[test]
    fn a_response_ends_after_a_local_reply_on_another_stream() {
      let (mut c, _) = manager_with(vec![Behavior::Deny], route_to("backend"), http2_settings());
      c.start();
      let mut client = TestClient::new();
      let (mut first, _) = client.request(get("/1"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let denied = http::Request::builder()
        .uri("http://h/2")
        .header("x-deny", "1")
        .body(())
        .unwrap();
      let (mut second, _) = client.request(denied, true);
      exchange(&mut c, &mut client);
      assert_eq!(response(&mut second).0, 403);
      let a = c.on_upstream_data(
        S1,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok",
        false,
      );
      deliver(a, &mut client);
      let (status, _, data, ended) = response(&mut first);
      assert_eq!((status, data.as_slice(), ended), (200, &b"ok"[..], true));
    }

    /// The type, flags and stream of each frame in `bytes`.
    fn frames(bytes: &[u8]) -> Vec<(u8, u8, u32)> {
      let mut out = Vec::new();
      let mut rest = bytes;
      while rest.len() >= 9 {
        let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
        let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
        out.push((rest[3], rest[4], stream));
        rest = &rest[9 + len ..];
      }
      out
    }

    #[test]
    fn a_response_ends_for_a_client_that_never_acks_settings() {
      let (mut c, _) = manager_with(vec![Behavior::Deny], route_to("backend"), http2_settings());
      c.start();
      let mut client = TestClient::new();
      let _first = client.request(get("/1"), true);
      let mut wire = Vec::new();
      let a = c.on_downstream_data(&client.output(), false);
      for a in a {
        if let Action::Downstream(b) = a {
          wire.extend_from_slice(&b);
        }
      }
      c.on_upstream_ready(S1);
      let denied = http::Request::builder()
        .uri("http://h/2")
        .header("x-deny", "1")
        .body(())
        .unwrap();
      let _second = client.request(denied, true);
      for a in c.on_downstream_data(&client.output(), false) {
        if let Action::Downstream(b) = a {
          wire.extend_from_slice(&b);
        }
      }
      for a in c.on_upstream_data(
        S1,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok",
        false,
      ) {
        if let Action::Downstream(b) = a {
          wire.extend_from_slice(&b);
        }
      }
      let on_first: Vec<_> = frames(&wire)
        .into_iter()
        .filter(|f| f.2 == 1)
        .map(|f| (f.0, f.1 & 1))
        .collect();
      assert_eq!(on_first.last(), Some(&(0, 1)), "{on_first:?}");
    }

    /// `resetAllStreams` takes the newest stream first.
    #[test]
    fn a_closed_connection_ends_its_newest_stream_first() {
      for local in [false, true] {
        let mut c = manager();
        c.start();
        let mut client = TestClient::new();
        let (_f1, _) = client.request(get("/1"), true);
        let (_f2, _) = client.request(get("/2"), true);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        c.on_upstream_ready(S2);
        let a = if local {
          c.on_downstream_data(b"garbage that is no frame", false)
        } else {
          c.on_close_event(false)
        };
        let closed: Vec<_> = text(&a)
          .into_iter()
          .filter(|t| t.starts_with("UPCLOSE"))
          .collect();
        assert_eq!(
          closed,
          [format!("UPCLOSE{S2}"), format!("UPCLOSE{S1}")],
          "local: {local}"
        );
      }
    }

    #[test]
    fn the_codec_stats_count_what_the_codec_does() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          ..http2_settings()
        },
      );
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        let (_, mut body) = client.request(get("/"), false);
        let a = exchange(&mut c, &mut client);
        pending(&mut c, a);
        body.send_reset(h2::Reason::CANCEL);
        exchange(&mut c, &mut client);
        let request = http::Request::builder()
          .method("POST")
          .uri("http://h/")
          .header("content-length", "1")
          .body(())
          .unwrap();
        let (_, mut body) = client.request(request, false);
        let a = exchange(&mut c, &mut client);
        pending(&mut c, a);
        body.send_data(Bytes::from_static(b"ab"), true).unwrap();
        exchange(&mut c, &mut client);
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.rx_reset"), Some(&1));
      assert_eq!(stats.get("http2.tx_reset"), Some(&1));
      assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&2), "{stats:?}");
      assert_eq!(stats.get("http2.goaway_sent"), None);
    }

    /// A connection manager that logs each stream's response code, flags, path and details, and
    /// what it logged.
    fn logging(
      http2: crate::codec::http2::Http2Settings,
    ) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% %RESPONSE_FLAGS% %REQ(:PATH)% %RESPONSE_CODE_DETAILS%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let (c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          access_logs: vec![Arc::new(log)],
          http2,
          ..http2_settings()
        },
      );
      (c, sink)
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
      let mut f = (payload.len() as u32).to_be_bytes()[1 ..].to_vec();
      f.extend([kind, flags]);
      f.extend(stream.to_be_bytes());
      f.extend(payload);
      f
    }

    /// The frames of a client that begins, and then a `GET` for `/` on the stream 1 with
    /// `fields` after its pseudo-headers, each a name and a value of under 127 bytes.
    fn hello_and_get(fields: &[(&str, &str)]) -> Vec<u8> {
      hello_and_request(fields, true)
    }

    /// `hello_and_get`, of a request that ends with its headers or goes on.
    fn hello_and_request(fields: &[(&str, &str)], end_stream: bool) -> Vec<u8> {
      let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
      bytes.extend(frame(4, 0, 0, &[]));
      let mut block = vec![0x82, 0x86, 0x84, 0x01, 0x01, b'h'];
      for (name, value) in fields {
        block.extend([0x00, name.len() as u8]);
        block.extend(name.as_bytes());
        block.push(value.len() as u8);
        block.extend(value.as_bytes());
      }
      bytes.extend(frame(1, 0x4 | u8::from(end_stream), 1, &block));
      bytes
    }

    /// What the frames `out` has are: each one's type, stream and, of a `RST_STREAM` or a
    /// `GOAWAY`, its error code.
    fn frames_of(actions: &[Action]) -> Vec<(u8, u32, Option<u32>)> {
      let mut out = Vec::new();
      for a in actions {
        if let Action::Downstream(b) = a {
          out.extend_from_slice(b);
        }
      }
      let mut frames = Vec::new();
      let mut rest = &out[..];
      while rest.len() >= 9 {
        let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
        let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]);
        let payload = &rest[9 .. 9 + len];
        let code = match rest[3] {
          3 => Some(u32::from_be_bytes(payload[.. 4].try_into().unwrap())),
          7 => Some(u32::from_be_bytes(payload[4 .. 8].try_into().unwrap())),
          _ => None,
        };
        frames.push((rest[3], stream, code));
        rest = &rest[9 + len ..];
      }
      frames
    }

    #[test]
    fn a_request_the_codec_refuses_for_a_limit_is_a_stream_without_headers_that_the_client_reset() {
      let (mut c, sink) = logging(crate::codec::http2::Http2Settings {
        max_headers_count: 4,
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || {
        c.start();
        c.on_downstream_data(&hello_and_get(&[("x-a", "1")]), false)
      });
      // An internal error for the client, and the connection goes on.
      assert!(
        frames_of(&a).contains(&(3, 1, Some(2))),
        "{:?}",
        frames_of(&a)
      );
      assert!(!c.is_closed());
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DR - http2.too_many_headers"]
      );
      let stats = tally(&mut d);
      for (name, n) in [
        ("downstream_rq_total", 1),
        ("downstream_rq_http2_total", 1),
        ("downstream_rq_rx_reset", 1),
        ("http2.header_overflow", 1),
        ("http2.tx_reset", 1),
      ] {
        assert_eq!(stats.get(name), Some(&n), "{name} {stats:?}");
      }
      assert_eq!(stats.get("downstream_rq_active"), None, "{stats:?}");
      assert_eq!(stats.get("downstream_cx_protocol_error"), None);
    }

    /// `logging`, with a request headers timeout of 5 ms.
    fn logging_with_a_headers_timeout() -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% %RESPONSE_FLAGS% %REQ(:PATH)% %RESPONSE_CODE_DETAILS%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let (c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          access_logs: vec![Arc::new(log)],
          timeouts: TimeoutSettings {
            request_headers_ms: 5,
            ..TimeoutSettings::none()
          },
          ..http2_settings()
        },
      );
      (c, sink)
    }

    /// The frames of a client that begins, and then the first frame of a `GET` on the stream 1
    /// whose header block goes on.
    fn hello_and_open_block() -> Vec<u8> {
      let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
      bytes.extend(frame(4, 0, 0, &[]));
      bytes.extend(frame(1, 0x1, 1, &[0x82, 0x86, 0x84, 0x01, 0x01, b'h']));
      bytes
    }

    #[test]
    fn a_stream_begins_with_its_first_frame_and_its_headers_have_their_timeout() {
      let (mut c, sink) = logging_with_a_headers_timeout();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let (answer, later) = crate::downstream::scoped(&mut d, || {
        c.start();
        let a = c.on_downstream_data(&hello_and_open_block(), false);
        // The stream counts, with none of its headers, and its headers are timed.
        let timer = a
          .iter()
          .find_map(|a| match a {
            Action::SetTimer { token, ms: 5 } => Some(*token),
            _ => None,
          })
          .expect("the request headers timer");
        let answer = c.on_timer(timer);
        // What is left of the block is read, and the next request is served.
        let mut more = frame(9, 0x4, 1, &[0x00, 0x01, b'a', 0x01, b'1']);
        more.extend(frame(1, 0x5, 3, &[0x82, 0x86, 0x84, 0x01, 0x01, b'h']));
        (answer, c.on_downstream_data(&more, false))
      });
      // A 408 with its body, then a reset that says the request need not go on.
      let frames = frames_of(&answer);
      assert_eq!(
        frames,
        [(1, 1, None), (0, 1, None), (3, 1, Some(0))],
        "{frames:?}"
      );
      assert!(!c.is_closed());
      assert!(
        text(&later).iter().any(|a| a.starts_with("CONNECT")),
        "{:?}",
        text(&later)
      );
      assert_eq!(
        super::access_logs::lines(&sink),
        ["408 - - request_header_timeout"]
      );
      let stats = tally(&mut d);
      for (name, n) in [
        ("downstream_rq_total", 2),
        ("downstream_rq_4xx", 1),
        ("downstream_rq_header_timeout", 1),
      ] {
        assert_eq!(stats.get(name), Some(&n), "{name} {stats:?}");
      }
    }

    #[test]
    fn a_stream_whose_headers_never_all_came_ends_with_its_connection() {
      // The client leaves.
      let (mut c, sink) = logging(Default::default());
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        c.on_downstream_data(&hello_and_open_block(), false);
        c.on_close_event(false)
      });
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DC - downstream_remote_disconnect"]
      );
      let stats = tally(&mut d);
      for name in [
        "downstream_rq_total",
        "downstream_rq_rx_reset",
        "downstream_cx_destroy_remote_active_rq",
        "downstream_cx_destroy_active_rq",
      ] {
        assert_eq!(stats.get(name), Some(&1), "{name} {stats:?}");
      }
      // Another frame comes where the block was to go on.
      let (mut c, sink) = logging(Default::default());
      let mut d = crate::downstream::tests::FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || {
        c.start();
        let mut bytes = hello_and_open_block();
        bytes.extend(frame(6, 0, 0, &[0; 8]));
        c.on_downstream_data(&bytes, false)
      });
      assert!(
        frames_of(&a).contains(&(7, 0, Some(1))),
        "{:?}",
        frames_of(&a)
      );
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DPE - codec_error:The_user_callback_function_failed"]
      );
      // More frames than nghttp2 reads of one block: not a word to the client.
      let (mut c, sink) = logging(Default::default());
      let mut d = crate::downstream::tests::FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || {
        c.start();
        // A value of 513 bytes, one in each frame.
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame(4, 0, 0, &[]));
        let mut block = vec![0x82, 0x86, 0x84, 0x01, 0x01, b'h'];
        block.extend([0x00, 0x01, b'a', 0x7f, 0x82, 0x03]);
        bytes.extend(frame(1, 0x1, 1, &block));
        for _ in 0 .. 513 {
          bytes.extend(frame(9, 0, 1, b"a"));
        }
        c.on_downstream_data(&bytes, false)
      });
      assert!(
        frames_of(&a).iter().all(|f| f.0 == 4),
        "{:?}",
        frames_of(&a)
      );
      assert!(c.is_closed());
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DPE - codec_error:Too_many_CONTINUATION_frames_following_a_HEADER_frame"]
      );
      let stats = tally(&mut d);
      for name in [
        "downstream_rq_total",
        "downstream_rq_rx_reset",
        "downstream_cx_protocol_error",
        "downstream_cx_destroy_active_rq",
      ] {
        assert_eq!(stats.get(name), Some(&1), "{name} {stats:?}");
      }
    }

    #[test]
    fn a_request_that_is_not_http_ends_the_connection_with_not_a_word_or_its_stream() {
      // The connection, which Envoy closes after its delay with nothing written.
      let (mut c, sink) = logging(Default::default());
      let mut d = crate::downstream::tests::FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || {
        c.start();
        c.on_downstream_data(&hello_and_get(&[("X-A", "1")]), false)
      });
      assert!(
        frames_of(&a).iter().all(|f| f.0 == 4),
        "{:?}",
        frames_of(&a)
      );
      assert_eq!(text(&a).last().map(String::as_str), Some("CLOSE_DELAYED"));
      assert!(c.is_closed());
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DPE - http2.invalid.header.field"]
      );
      let stats = tally(&mut d);
      for name in [
        "downstream_rq_total",
        "downstream_rq_rx_reset",
        "downstream_cx_protocol_error",
        "downstream_cx_destroy_active_rq",
        "http2.rx_messaging_error",
      ] {
        assert_eq!(stats.get(name), Some(&1), "{name} {stats:?}");
      }
      // Its stream, where the configuration says so.
      let (mut c, sink) = logging(crate::codec::http2::Http2Settings {
        stream_error_on_invalid_http_message: true,
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || {
        c.start();
        c.on_downstream_data(&hello_and_get(&[("X-A", "1")]), false)
      });
      assert!(
        frames_of(&a).contains(&(3, 1, Some(1))),
        "{:?}",
        frames_of(&a)
      );
      assert!(!c.is_closed());
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DPE - http2.invalid.header.field"]
      );
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.rx_messaging_error"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("downstream_cx_protocol_error"), None, "{stats:?}");
    }

    #[test]
    fn a_stream_keeps_what_the_codec_said_of_a_header_it_dropped() {
      let (mut c, sink) = logging(crate::codec::http2::Http2Settings {
        underscores: crate::codec::UnderscoreAction::Drop,
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        // A request that goes on, which the client resets.
        let a = c.on_downstream_data(&hello_and_request(&[("x_a", "1")], false), false);
        pending(&mut c, a);
        c.on_downstream_data(&frame(3, 0, 1, &8u32.to_be_bytes()), false);
      });
      assert_eq!(
        super::access_logs::lines(&sink),
        ["0 DR / http2.unexpected_underscore"]
      );
      let stats = tally(&mut d);
      assert_eq!(
        stats.get("http2.dropped_headers_with_underscores"),
        Some(&1),
        "{stats:?}"
      );
    }

    #[test]
    fn the_client_resetting_a_stream_ends_it() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let (_, mut body) = client.request(get("/"), false);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      body.send_reset(h2::Reason::CANCEL);
      assert_eq!(
        text(&exchange(&mut c, &mut client)),
        [format!("UPCLOSE{S1}")]
      );
      assert!(text(&c.on_upstream_data(S1, OK, false)).is_empty());
      assert!(!c.is_closed());
    }

    #[test]
    fn an_upstream_reset_after_the_response_started_resets_the_stream() {
      let mut c = manager();
      c.start();
      let mut client = TestClient::new();
      let (mut f, _) = client.request(get("/"), true);
      exchange(&mut c, &mut client);
      c.on_upstream_ready(S1);
      let a = c.on_upstream_data(S1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", false);
      deliver(a, &mut client);
      let a = c.on_upstream_close(S1);
      assert!(!a.iter().any(|a| matches!(a, Action::Close { .. })));
      deliver(a, &mut client);
      let Poll::Ready(Ok(r)) = poll(&mut f) else {
        panic!("no response");
      };
      let mut recv = r.into_body();
      let mut cx = Context::from_waker(Waker::noop());
      assert!(matches!(recv.poll_data(&mut cx), Poll::Ready(Some(Ok(_)))));
      let Poll::Ready(Some(Err(e))) = recv.poll_data(&mut cx) else {
        panic!("not reset");
      };
      assert_eq!(e.reason(), Some(h2::Reason::INTERNAL_ERROR));
      assert!(!c.is_closed());
    }

    #[test]
    fn auto_picks_the_protocol_from_the_first_bytes() {
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), test_settings());
      c.start();
      let mut client = TestClient::new();
      let _kept = client.request(get("/"), true);
      assert_eq!(
        text(&exchange(&mut c, &mut client)),
        [format!("CONNECT{S1}:backend")]
      );
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), test_settings());
      c.start();
      assert_eq!(
        text(&c.on_downstream_data(GET, false)),
        ["CONNECT1:backend"]
      );
    }

    #[test]
    fn http1_bytes_on_an_http2_connection_are_a_protocol_error() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          ..http2_settings()
        },
      );
      let mut d = crate::downstream::tests::FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || {
        c.start();
        c.on_downstream_data(GET, false)
      });
      assert_eq!(text(&a).last().map(String::as_str), Some("CLOSE_DELAYED"));
      assert!(c.is_closed());
      let names: Vec<_> = d
        .metrics
        .iter()
        .map(|(id, _)| Stat::ALL[*id].name())
        .collect();
      assert!(names.contains(&"downstream_cx_protocol_error"), "{names:?}");
    }

    #[test]
    fn the_first_stream_names_the_device_of_an_http2_connection() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          ..http2_settings()
        },
      );
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let with_agent = |agent: &str| {
        http::Request::builder()
          .uri("http://h/")
          .header("user-agent", agent)
          .body(())
          .unwrap()
      };
      crate::downstream::scoped(&mut d, || {
        c.start();
        let _kept = client.request(with_agent("App (iOS 17)"), true);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        let a = c.on_upstream_data(S1, OK, false);
        deliver(a, &mut client);
        let _kept = client.request(with_agent("android"), true);
        exchange(&mut c, &mut client);
        c.on_close_event(false);
        c.on_close();
      });
      let mut stats = tally(&mut d);
      stats.retain(|name, _| name.starts_with("user_agent."));
      assert_eq!(
        stats,
        [
          ("user_agent.ios.downstream_cx_destroy_remote_active_rq", 1),
          ("user_agent.ios.downstream_cx_length_ms", 1),
          ("user_agent.ios.downstream_cx_total", 1),
          ("user_agent.ios.downstream_rq_total", 2),
        ]
        .into_iter()
        .collect()
      );
    }

    #[test]
    fn an_http2_connection_counts_its_streams_and_whether_it_is_idle() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          ..http2_settings()
        },
      );
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      // The idle connections and the active streams.
      let gauges = |d: &mut crate::downstream::tests::FakeConnection| {
        use crate::metrics::Update;
        let sum = |stat: Stat| {
          d.metrics
            .iter()
            .filter(|(id, _)| *id == stat as usize)
            .map(|(_, u)| match u {
              Update::Increment(v) | Update::Increase(v) => *v as i64,
              Update::Decrease(v) => -(*v as i64),
              _ => unreachable!(),
            })
            .sum::<i64>()
        };
        (
          sum(Stat::DownstreamCxHttp2Idle),
          sum(Stat::Http2StreamsActive),
        )
      };
      crate::downstream::scoped(&mut d, || {
        c.start();
        exchange(&mut c, &mut client);
      });
      assert_eq!(gauges(&mut d), (1, 0), "a connection starts idle");
      crate::downstream::scoped(&mut d, || {
        let _kept = client.request(get("/"), true);
        exchange(&mut c, &mut client);
      });
      assert_eq!(gauges(&mut d), (0, 1), "a stream makes it busy");
      crate::downstream::scoped(&mut d, || {
        c.on_upstream_ready(S1);
        let a = c.on_upstream_data(S1, OK, false);
        deliver(a, &mut client);
      });
      assert_eq!(
        gauges(&mut d),
        (1, 0),
        "its last stream's end makes it idle"
      );
      crate::downstream::scoped(&mut d, || {
        let _kept = client.request(get("/"), false);
        exchange(&mut c, &mut client);
      });
      assert_eq!(gauges(&mut d), (0, 1), "a request still coming");
      crate::downstream::scoped(&mut d, || {
        c.on_close_event(false);
        c.on_close();
      });
      assert_eq!(gauges(&mut d), (0, 0), "the end of the connection");
    }

    #[test]
    fn stats_count_http2_connections_and_streams() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          stats: Stats::indexed(),
          ..http2_settings()
        },
      );
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        let _kept = client.request(get("/"), true);
        exchange(&mut c, &mut client);
        c.on_upstream_ready(S1);
        let a = c.on_upstream_data(S1, OK, false);
        deliver(a, &mut client);
        c.on_close_event(false);
        c.on_close();
      });
      let mut stats = std::collections::BTreeMap::new();
      for (id, update) in d.metrics {
        use crate::metrics::Update;
        let change = match update {
          Update::Increment(v) | Update::Increase(v) => v as i64,
          Update::Decrease(v) => -(v as i64),
          Update::Set(_) => unreachable!(),
          Update::Record(_) => 1,
        };
        *stats.entry(Stat::ALL[id].name()).or_insert(0) += change;
      }
      stats.retain(|_, v| *v != 0);
      for name in [
        "downstream_cx_rx_bytes_total",
        "downstream_cx_tx_bytes_total",
      ] {
        assert!(stats.remove(name).is_some_and(|v| v > 0), "{name}");
      }
      assert_eq!(
        stats,
        [
          ("downstream_cx_destroy", 1),
          ("downstream_cx_destroy_remote", 1),
          ("downstream_cx_http2_total", 1),
          ("downstream_cx_length_ms", 1),
          ("downstream_cx_total", 1),
          ("downstream_rq_2xx", 1),
          ("downstream_rq_completed", 1),
          ("downstream_rq_http2_total", 1),
          ("downstream_rq_time", 1),
          ("downstream_rq_total", 1),
          ("rq_total", 1),
        ]
        .into_iter()
        .collect()
      );
    }

    #[test]
    fn a_filter_going_away_at_once_closes_the_connection() {
      let (mut c, _) = manager_with(
        vec![Behavior::Control],
        route_to("backend"),
        http2_settings(),
      );
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .uri("http://h/")
        .header("x-go-away", "now")
        .body(())
        .unwrap();
      let _kept = client.request(request, true);
      let a = exchange(&mut c, &mut client);
      assert!(
        text(&a).contains(&"CLOSE_DELAYED".to_string()),
        "{:?}",
        text(&a)
      );
      assert!(c.is_closed());
    }

    fn shed_manager(
      overload: crate::overload::Overload,
    ) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        overload,
        access_logs: vec![Arc::new(log)],
        stats: Stats::indexed(),
        timeouts: TimeoutSettings {
          drain_ms: 10,
          ..TimeoutSettings::none()
        },
        ..http2_settings()
      };
      let (c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), settings);
      (c, sink)
    }

    fn shedding_from(check: u32) -> Arc<crate::overload::tests::FakePoint> {
      Arc::new(crate::overload::tests::FakePoint {
        shed_from: Some(check),
        ..Default::default()
      })
    }

    fn wire(actions: &[Action]) -> Vec<u8> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::Downstream(b) => Some(&b[..]),
          _ => None,
        })
        .collect::<Vec<_>>()
        .concat()
    }

    /// The last stream ids of the `GOAWAY` frames in `bytes`.
    fn go_aways(bytes: &[u8]) -> Vec<u32> {
      let mut out = Vec::new();
      let mut rest = bytes;
      while rest.len() >= 9 {
        let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
        if rest[3] == 7 {
          out.push(u32::from_be_bytes([rest[9], rest[10], rest[11], rest[12]]) & 0x7fff_ffff);
        }
        rest = &rest[9 + len ..];
      }
      out
    }

    fn connects(actions: &[Action]) -> usize {
      text(actions)
        .iter()
        .filter(|t| t.starts_with("CONNECT"))
        .count()
    }

    #[test]
    fn the_go_away_and_close_point_goes_away_and_closes_before_the_preface_is_read() {
      let point = shedding_from(0);
      let (mut c, sink) = shed_manager(crate::overload::Overload {
        go_away_and_close: Some(point.clone()),
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let mut f = client.request(get("/"), true).0;
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        a = c.on_downstream_data(&client.output(), false);
        a.extend(c.on_close_event(true));
      });
      assert_eq!(text(&a).last().map(String::as_str), Some("CLOSE_DELAYED"));
      assert_eq!(go_aways(&wire(&a)), [0x7fff_ffff, 0]);
      assert_eq!(connects(&a), 0);
      assert_eq!(point.checked(), 1);
      assert_eq!(charged(&d, Stat::DownstreamCxHttp2Total), 1);
      assert_eq!(charged(&d, Stat::DownstreamRqOverloadClose), 0);
      assert_eq!(charged(&d, Stat::DownstreamRqTotal), 0);
      assert!(super::access_logs::lines(&sink).is_empty());
      deliver(a, &mut client);
      assert!(
        matches!(poll(&mut f), Poll::Ready(Err(_))),
        "the client hears the GOAWAY"
      );
    }

    #[test]
    fn going_away_and_closing_resets_the_open_streams_with_forced_goaway() {
      let (mut c, sink) = shed_manager(crate::overload::Overload {
        go_away_and_close: Some(shedding_from(1)),
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let mut a = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.start();
        let _f1 = client.request(get("/1"), true);
        assert_eq!(connects(&exchange(&mut c, &mut client)), 1);
        let _f2 = client.request(get("/2"), true);
        a = c.on_downstream_data(&client.output(), false);
        a.extend(c.on_close_event(true));
      });
      assert_eq!(go_aways(&wire(&a)), [0x7fff_ffff, 1]);
      assert_eq!(connects(&a), 0);
      assert_eq!(super::access_logs::lines(&sink), ["0 - forced_goaway"]);
    }

    #[test]
    fn the_go_away_point_drains_an_http2_connection_once() {
      let point = shedding_from(0);
      let (mut c, _) = shed_manager(crate::overload::Overload {
        go_away: Some(point.clone()),
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let (mut first, mut second) = (Vec::new(), Vec::new());
      crate::downstream::scoped(&mut d, || {
        c.start();
        let _f1 = client.request(get("/1"), true);
        first = c.on_downstream_data(&client.output(), false);
        let _f2 = client.request(get("/2"), true);
        second = c.on_downstream_data(&client.output(), false);
      });
      assert!(timer(&first, 10).is_some(), "the drain sequence starts");
      assert_eq!(go_aways(&wire(&first)), [0x7fff_ffff]);
      assert_eq!(connects(&first), 1, "the stream goes on");
      assert!(timer(&second, 10).is_none());
      assert!(go_aways(&wire(&second)).is_empty());
      assert_eq!(point.checked(), 2);
    }

    #[test]
    fn the_reset_on_begin_headers_point_refuses_new_streams() {
      let point = shedding_from(1);
      let (mut c, sink) = shed_manager(crate::overload::Overload {
        reset_on_begin_headers: Some(point.clone()),
        ..Default::default()
      });
      let mut d = crate::downstream::tests::FakeConnection::default();
      let mut client = TestClient::new();
      let mut a = Vec::new();
      let mut f2 = None;
      crate::downstream::scoped(&mut d, || {
        c.start();
        let _f1 = client.request(get("/1"), true);
        f2 = Some(client.request(get("/2"), true).0);
        a = exchange(&mut c, &mut client);
      });
      assert_eq!(text(&a), [format!("CONNECT{S1}:backend")]);
      assert_eq!(point.checked(), 2);
      let Poll::Ready(Err(e)) = poll(f2.as_mut().unwrap()) else {
        panic!("the second stream is refused");
      };
      assert_eq!(e.reason(), Some(h2::Reason::REFUSED_STREAM));
      assert_eq!(charged(&d, Stat::DownstreamRqTotal), 1);
      assert!(super::access_logs::lines(&sink).is_empty());
    }

    #[test]
    fn max_requests_drain_the_connection() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          max_requests_per_connection: 1,
          timeouts: TimeoutSettings {
            drain_ms: 10,
            ..TimeoutSettings::none()
          },
          ..http2_settings()
        },
      );
      c.start();
      let mut client = TestClient::new();
      let (mut f, _) = client.request(get("/"), true);
      let a = exchange(&mut c, &mut client);
      let drain = a
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 10 } => Some(*token),
          _ => None,
        })
        .expect("a drain timer");
      c.on_upstream_ready(S1);
      deliver(c.on_upstream_data(S1, OK, false), &mut client);
      assert_eq!(response(&mut f).0, 200);
      assert!(!c.is_closed());
      let a = c.on_timer(drain);
      assert!(
        text(&a).contains(&"CLOSE_DELAYED".to_string()),
        "{:?}",
        text(&a)
      );
    }

    fn keepalive_manager(jitter_ms: u64) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        stats: Stats::indexed(),
        access_logs: vec![Arc::new(log)],
        http2: crate::codec::http2::Http2Settings {
          keepalive: Some(crate::codec::http2::Keepalive {
            interval_ms: 7,
            jitter_ms,
            timeout_ms: 5,
          }),
          ..Default::default()
        },
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), settings);
      c.start();
      (c, sink)
    }

    fn timer_of(actions: &[Action], ms: u64) -> u64 {
      actions
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: m } if *m == ms => Some(*token),
          _ => None,
        })
        .unwrap_or_else(|| panic!("no {ms}ms timer: {:?}", text(actions)))
    }

    fn written(actions: &[Action]) -> Vec<u8> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::Downstream(b) => Some(b.to_vec()),
          _ => None,
        })
        .flatten()
        .collect()
    }

    #[test]
    fn an_unanswered_keepalive_ping_closes_the_connection_at_once() {
      let (mut c, sink) = keepalive_manager(0);
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        let _kept = client.request(get("/"), false);
        let a = exchange(&mut c, &mut client);
        let send = timer_of(&pending(&mut c, a), 7);
        let a = c.on_timer(send);
        let ping = written(&a);
        assert_eq!(ping.len(), 17, "{ping:?}");
        assert_eq!(&ping[.. 9], &[0, 0, 8, 6, 0, 0, 0, 0, 0]);
        let timeout = timer_of(&a, 5);
        let a = c.on_timer(timeout);
        assert!(
          a.iter().any(|a| matches!(
            a,
            Action::Abort {
              reason: "http2_ping_timeout"
            }
          )),
          "{:?}",
          text(&a)
        );
        assert!(written(&a).is_empty(), "nothing is flushed");
        assert!(c.on_timer(timeout).is_empty());
        c.on_close_event(true);
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.keepalive_timeout"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("downstream_cx_destroy_local"), Some(&1));
      assert_eq!(
        stats.get("downstream_cx_destroy_remote_active_rq"),
        Some(&1)
      );
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "0 DC downstream_local_disconnect(http2_ping_timeout)\n"
      );
    }

    /// An HTTP/2 manager that logs each stream's response code, flags and details, with its
    /// clock, whose streams go to `backend` except those of `/direct`, which get a response.
    fn logging_manager() -> (ConnectionManager, Arc<Mutex<Vec<u8>>>, Arc<AtomicU64>) {
      logging_manager_with(|_| {})
    }

    /// `logging_manager`, with HTTP/2 settings that `set` changed.
    fn logging_manager_with(
      set: impl FnOnce(&mut crate::codec::http2::Http2Settings),
    ) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>, Arc<AtomicU64>) {
      use envoy_types::pb::envoy::config::route::v3::{
        route,
        route_match,
        DirectResponseAction,
        Route,
        RouteMatch,
      };
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let mut settings = Settings {
        stats: Stats::indexed(),
        access_logs: vec![Arc::new(log)],
        ..http2_settings()
      };
      set(&mut settings.http2);
      let mut routes = route_to("backend");
      routes.virtual_hosts[0].routes.insert(
        0,
        crate::with(|r: &mut Route| {
          r.r#match = Some(crate::with(|m: &mut RouteMatch| {
            m.path_specifier = Some(route_match::PathSpecifier::Prefix("/direct".to_string()));
          }));
          r.action = Some(route::Action::DirectResponse(crate::with(
            |d: &mut DirectResponseAction| d.status = 200,
          )));
        }),
      );
      let (shared, _, mono) = shared_with_chain(vec![Behavior::Pass], routes, settings);
      let mut c = ConnectionManager::new(shared);
      c.start();
      (c, sink, mono)
    }

    /// Sends a request and resets it at once, and returns what the connection did.
    fn reset_at_once(c: &mut ConnectionManager, client: &mut TestClient) -> Vec<Action> {
      let (_, mut body) = client.request(get("/"), false);
      let a = exchange(c, client);
      let mut a = pending(c, a);
      body.send_reset(h2::Reason::CANCEL);
      a.extend(exchange(c, client));
      a
    }

    fn aborted(actions: &[Action]) -> Option<&'static str> {
      actions.iter().find_map(|a| match a {
        Action::Abort { reason } => Some(*reason),
        _ => None,
      })
    }

    fn pings(n: usize) -> Vec<u8> {
      [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8].repeat(n)
    }

    /// A connection that tells how much it wrote to its socket: what a test sets.
    fn counting_connection() -> (crate::downstream::tests::FakeConnection, Arc<AtomicU64>) {
      let sent = Arc::new(AtomicU64::new(0));
      let d = crate::downstream::tests::FakeConnection {
        sent: Some(sent.clone()),
        ..Default::default()
      };
      (d, sent)
    }

    fn closes_after_a_delay(actions: &[Action]) -> bool {
      actions
        .iter()
        .any(|a| matches!(a, Action::Close { delayed: true }))
    }

    #[test]
    fn a_connection_that_holds_too_many_answers_to_its_client_is_over() {
      let (mut c, sink, _) = logging_manager_with(|h2| h2.max_outbound_control_frames = 4);
      let mut client = TestClient::new();
      let (mut d, _) = counting_connection();
      crate::downstream::scoped(&mut d, || {
        // The acknowledgement of the client's settings is an answer, and a request goes on.
        let _kept = client.request(get("/kept"), false);
        let a = exchange(&mut c, &mut client);
        pending(&mut c, a);
        // Three more make four, which the connection may hold.
        let a = c.on_downstream_data(&pings(3), false);
        assert!(!closes_after_a_delay(&a), "{:?}", text(&a));
        // One more is too many: Envoy's codec fails what it was dispatching, and the connection
        // closes once it has written what it holds, the answer included.
        let a = c.on_downstream_data(&pings(1), false);
        assert!(closes_after_a_delay(&a), "{:?}", text(&a));
        assert_eq!(aborted(&a), None);
        assert_eq!(written(&a).len(), 17, "the answer is written");
        assert!(c.is_closed());
        c.on_close_event(true);
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.outbound_control_flood"), Some(&1));
      assert_eq!(stats.get("http2.outbound_flood"), None);
      // A flood is no protocol error to Envoy's connection manager.
      assert_eq!(stats.get("downstream_cx_protocol_error"), None);
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "0 DPE codec_error:Too_many_control_frames_in_the_outbound_queue.\n"
      );
    }

    #[test]
    fn what_the_connection_wrote_to_its_socket_does_not_wait() {
      let (mut c, ..) = logging_manager_with(|h2| h2.max_outbound_control_frames = 4);
      let mut client = TestClient::new();
      let (mut d, sent) = counting_connection();
      crate::downstream::scoped(&mut d, || {
        let a = c.on_downstream_data(&client.output(), false);
        let mut handed = written(&a).len() as u64;
        for round in 0 .. 50 {
          // All that was written before is on its way.
          sent.store(handed, Ordering::Relaxed);
          let a = c.on_downstream_data(&pings(4), false);
          assert!(!closes_after_a_delay(&a), "round {round}: {:?}", text(&a));
          handed += written(&a).len() as u64;
        }
        // A write waits until all of it is written: the last four answers and four more are too
        // many.
        sent.store(handed - 17, Ordering::Relaxed);
        let a = c.on_downstream_data(&pings(4), false);
        assert!(closes_after_a_delay(&a), "{:?}", text(&a));
      });
      assert_eq!(tally(&mut d).get("http2.outbound_control_flood"), Some(&1));
    }

    #[test]
    fn nothing_waits_where_nothing_tells_what_the_connection_wrote() {
      let (mut c, ..) = logging_manager_with(|h2| {
        h2.max_outbound_control_frames = 1;
        h2.max_outbound_frames = 1;
      });
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        let a = c.on_downstream_data(&client.output(), false);
        assert!(!closes_after_a_delay(&a));
        let a = c.on_downstream_data(&pings(100), false);
        assert!(!closes_after_a_delay(&a));
        assert_eq!(written(&a).len(), 1700);
      });
    }

    #[test]
    fn a_connection_that_holds_too_many_frames_of_a_response_is_reset() {
      let (mut c, sink, _) = logging_manager_with(|h2| h2.max_outbound_frames = 4);
      let mut client = TestClient::new();
      let (mut d, sent) = counting_connection();
      let mut first = None;
      crate::downstream::scoped(&mut d, || {
        let mut handed = 0;
        let _kept = client.request(get("/kept"), false);
        first = Some(client.request(get("/"), true));
        let out = client.output();
        let a = c.on_downstream_data(&out, false);
        handed += written(&a).len() as u64;
        let a = pending(&mut c, deliver(a, &mut client));
        handed += written(&a).len() as u64;
        // The second request's connection is the one that answers.
        let (kept, answering) = (S1, S2);
        for id in [kept, answering] {
          let a = c.on_upstream_ready(id);
          handed += written(&a).len() as u64;
        }
        sent.store(handed, Ordering::Relaxed);
        // A response's headers and the four frames of data that the client's window takes are
        // five frames at once. They do not come of the client's frames, so Envoy's codec resets
        // the connection.
        let mut response = b"HTTP/1.1 200 OK\r\ncontent-length: 80000\r\n\r\n".to_vec();
        response.resize(response.len() + 80000, b'x');
        let a = c.on_upstream_data(answering, &response, false);
        assert_eq!(aborted(&a), Some("http2_connection_protocol_violation"));
        assert!(!closes_after_a_delay(&a));
        assert!(c.is_closed());
        c.on_close_event(true);
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.outbound_flood"), Some(&1));
      assert_eq!(stats.get("http2.outbound_control_flood"), None);
      // The stream whose data was past the limit has the codec's details, and the other the
      // close's.
      let log = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
      let mut lines: Vec<&str> = log.lines().collect();
      lines.sort_unstable();
      assert_eq!(
        lines,
        [
          "0 DC downstream_local_disconnect(http2_connection_protocol_violation)",
          "200 DC http2.outbound_frames_flood",
        ]
      );
    }

    #[test]
    fn a_connection_whose_streams_are_reset_early_too_often_is_reset() {
      use crate::runtime::tests::{with_values, Value};
      let (mut c, sink, _) = logging_manager();
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let limit = [(
        crate::multiplex::PREMATURE_RESET_TOTAL_STREAM_COUNT,
        Value::Int(6),
      )];
      with_values(&limit, || {
        crate::downstream::scoped(&mut d, || {
          // A stream that goes on, and ends with the connection.
          let _kept = client.request(get("/kept"), false);
          let a = exchange(&mut c, &mut client);
          pending(&mut c, a);
          // Half of the limit is too many, before as many streams ended.
          for _ in 0 .. 2 {
            let a = reset_at_once(&mut c, &mut client);
            assert_eq!(aborted(&a), None, "{:?}", text(&a));
          }
          let a = reset_at_once(&mut c, &mut client);
          assert_eq!(aborted(&a), Some("too_many_premature_resets"));
          assert!(written(&a).is_empty(), "nothing is written");
          assert!(c.is_closed());
          c.on_close_event(true);
        })
      });
      let stats = tally(&mut d);
      for (stat, n) in [
        ("downstream_rq_too_many_premature_resets", 1),
        // Envoy's codec finds the connection closed as it dispatches.
        ("downstream_cx_protocol_error", 1),
        ("downstream_cx_destroy_local", 1),
        ("downstream_cx_destroy_local_active_rq", 1),
        ("downstream_cx_destroy_active_rq", 1),
        ("downstream_rq_rx_reset", 4),
      ] {
        assert_eq!(stats.get(stat), Some(&n), "{stat}: {stats:?}");
      }
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "0 DR http2.remote_reset\n".repeat(3) + "0 - too_many_premature_resets\n"
      );
    }

    #[test]
    fn streams_that_got_a_response_or_lived_long_are_not_reset_early() {
      use crate::runtime::tests::{with_values, Value};
      let (mut c, _, mono) = logging_manager();
      let mut client = TestClient::new();
      let mut d = crate::downstream::tests::FakeConnection::default();
      let limit = [(
        crate::multiplex::PREMATURE_RESET_TOTAL_STREAM_COUNT,
        Value::Int(6),
      )];
      with_values(&limit, || {
        crate::downstream::scoped(&mut d, || {
          // Streams that are reset after their response.
          for _ in 0 .. 8 {
            let (mut f, mut body) = client.request(get("/direct"), false);
            let a = exchange(&mut c, &mut client);
            assert_eq!(response(&mut f).0, 200);
            body.send_reset(h2::Reason::CANCEL);
            let a = [a, exchange(&mut c, &mut client)].concat();
            assert_eq!(aborted(&a), None, "{:?}", text(&a));
          }
          // And streams that are reset with none, once they lived two seconds: a second and a
          // part of one is no more than a second.
          for _ in 0 .. 8 {
            let (_, mut body) = client.request(get("/"), false);
            let a = exchange(&mut c, &mut client);
            pending(&mut c, a);
            mono.fetch_add(2_000, Ordering::SeqCst);
            body.send_reset(h2::Reason::CANCEL);
            let a = exchange(&mut c, &mut client);
            assert_eq!(aborted(&a), None, "{:?}", text(&a));
          }
          // Sixteen streams ended: half of them reset early is too many.
          for i in 0 .. 16 {
            let (_, mut body) = client.request(get("/"), false);
            let a = exchange(&mut c, &mut client);
            pending(&mut c, a);
            mono.fetch_add(1_900, Ordering::SeqCst);
            body.send_reset(h2::Reason::CANCEL);
            let a = exchange(&mut c, &mut client);
            assert_eq!(
              aborted(&a),
              (i == 15).then_some("too_many_premature_resets"),
              "after {i}"
            );
          }
        })
      });
      let stats = tally(&mut d);
      assert_eq!(
        stats.get("downstream_rq_too_many_premature_resets"),
        Some(&1)
      );
    }

    #[test]
    fn an_answered_ping_schedules_the_next_and_other_frames_extend_the_wait() {
      let (mut c, _) = keepalive_manager(0);
      let mut client = TestClient::new();
      let a = exchange(&mut c, &mut client);
      let send = timer_of(&a, 7);
      let a = c.on_timer(send);
      let timeout = timer_of(&a, 5);
      deliver(a, &mut client);
      let a = exchange(&mut c, &mut client);
      assert!(
        a.iter()
          .any(|a| matches!(a, Action::CancelTimer(t) if *t == timeout)),
        "{:?}",
        text(&a)
      );
      let send = timer_of(&a, 7);
      assert!(c.on_timer(timeout).is_empty(), "the ack stopped it");

      let a = c.on_timer(send);
      let timeout = timer_of(&a, 5);
      let _kept = client.request(get("/"), false);
      let a = exchange(&mut c, &mut client);
      assert!(
        a.iter()
          .any(|a| matches!(a, Action::CancelTimer(t) if *t == timeout)),
        "{:?}",
        text(&a)
      );
      let extended = timer_of(&a, 5);
      assert!(c.on_timer(timeout).is_empty());
      let a = c.on_timer(extended);
      assert!(a.iter().any(|a| matches!(a, Action::Abort { .. })));
    }

    #[test]
    fn keepalive_pings_wait_for_the_interval_and_its_jitter() {
      let (mut c, _) = keepalive_manager(3);
      let mut client = TestClient::new();
      let a = exchange(&mut c, &mut client);
      let ms = a
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { ms, .. } if (7 .. 10).contains(ms) => Some(*ms),
          _ => None,
        })
        .unwrap_or_else(|| panic!("{:?}", text(&a)));
      assert!((7 .. 10).contains(&ms));
    }

    #[test]
    fn without_an_interval_no_ping_goes() {
      let settings = Settings {
        http2: crate::codec::http2::Http2Settings {
          keepalive: Some(crate::codec::http2::Keepalive {
            interval_ms: 0,
            jitter_ms: 0,
            timeout_ms: 5,
          }),
          ..Default::default()
        },
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Pass], route_to("backend"), settings);
      c.start();
      let mut client = TestClient::new();
      let a = exchange(&mut c, &mut client);
      assert!(
        !a.iter().any(|a| matches!(a, Action::SetTimer { .. })),
        "{:?}",
        text(&a)
      );
    }

    #[test]
    fn the_idle_timeout_starts_a_drain() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          timeouts: TimeoutSettings {
            idle_ms: 7,
            drain_ms: 9,
            ..TimeoutSettings::none()
          },
          ..http2_settings()
        },
      );
      c.start();
      let mut client = TestClient::new();
      let a = exchange(&mut c, &mut client);
      let idle = a
        .iter()
        .find_map(|a| match a {
          Action::SetTimer { token, ms: 7 } => Some(*token),
          _ => None,
        })
        .expect("an idle timer");
      let a = c.on_timer(idle);
      assert!(a
        .iter()
        .any(|a| matches!(a, Action::SetTimer { ms: 9, .. })));
      assert!(!c.is_closed());
    }

    #[test]
    fn the_idle_timeout_waits_for_the_streams_to_end() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          timeouts: TimeoutSettings {
            idle_ms: 7,
            drain_ms: 9,
            ..TimeoutSettings::none()
          },
          ..http2_settings()
        },
      );
      // Whether the idle timer is set after `a`, given whether it was before.
      let mut set = None;
      let mut idle = |a: &[Action]| {
        for a in a {
          match a {
            Action::SetTimer { token, ms: 7 } => set = Some(*token),
            Action::CancelTimer(token) if set == Some(*token) => set = None,
            _ => {},
          }
        }
        set.is_some()
      };
      // The connection has no stream as it begins.
      assert!(idle(&c.start()));
      // A request that goes on: no timer while it does.
      let a = c.on_downstream_data(&hello_and_request(&[], false), false);
      assert!(!idle(&pending(&mut c, a)));
      assert!(!idle(&c.on_downstream_data(&frame(0, 0, 1, b"hi"), false)));
      // The client resets it, and the connection is idle again.
      assert!(idle(
        &c.on_downstream_data(&frame(3, 0, 1, &[0, 0, 0, 8]), false)
      ));
    }

    fn flush_manager(
      stream_flush_ms: u64,
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS% %RESPONSE_TX_DURATION%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        stats: Stats::indexed(),
        access_logs: vec![Arc::new(log)],
        timeouts: TimeoutSettings {
          stream_flush_ms,
          ..TimeoutSettings::none()
        },
        ..http2_settings()
      };
      let (c, _) = manager_with(vec![Behavior::Pass], routes, settings);
      (c, sink)
    }

    /// A response of ten bytes, of which the client's window of four leaves six waiting, and what
    /// else `c` did as the response came.
    fn waiting_response(
      c: &mut ConnectionManager,
      client: &mut TestClient,
    ) -> (h2::client::ResponseFuture, Vec<Action>) {
      c.start();
      let (f, _kept) = client.request(get("/"), true);
      let a = exchange(c, client);
      pending(c, a);
      c.on_upstream_ready(S1);
      let a = c.on_upstream_data(
        S1,
        b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n0123456789",
        false,
      );
      (f, deliver(a, client))
    }

    const INTERNAL_ERROR_RESET: [u8; 13] = [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 2];

    #[test]
    fn a_response_left_waiting_for_the_window_is_reset_at_the_flush_timeout() {
      let (mut c, sink) = flush_manager(9, route_to("backend"));
      let mut client = TestClient::windowed(4);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        let (_f, a) = waiting_response(&mut c, &mut client);
        let flush = timer_of(&a, 9);
        assert!(
          sink.lock().unwrap().is_empty(),
          "the stream waits for its codec stream"
        );
        let a = c.on_timer(flush);
        assert!(
          written(&a).ends_with(&INTERNAL_ERROR_RESET),
          "{:?}",
          text(&a)
        );
        assert_eq!(
          String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
          "200 - via_upstream -\n",
          "its last byte never went"
        );
        assert!(c.on_timer(flush).is_empty());
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.tx_flush_timeout"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("http2.tx_reset"), Some(&1));
      assert_eq!(stats.get("downstream_rq_tx_reset"), None);
      assert_eq!(stats.get("downstream_rq_rx_reset"), None);
      assert_eq!(stats.get("downstream_rq_active"), None);
    }

    #[test]
    fn a_held_response_is_logged_once_written() {
      let (mut c, sink) = flush_manager(0, route_to("backend"));
      let mut client = TestClient::windowed(4);
      let (mut f, _) = waiting_response(&mut c, &mut client);
      assert!(sink.lock().unwrap().is_empty());
      let Poll::Ready(Ok(r)) = poll(&mut f) else {
        panic!("no response");
      };
      let mut body = r.into_body();
      let mut cx = Context::from_waker(Waker::noop());
      while !body.is_end_stream() {
        let Poll::Ready(Some(Ok(d))) = body.poll_data(&mut cx) else {
          panic!("no more body");
        };
        body.flow_control().release_capacity(d.len()).unwrap();
        exchange(&mut c, &mut client);
      }
      let log = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
      assert!(log.starts_with("200 - via_upstream "), "{log}");
      assert!(!log.ends_with(" -\n"), "{log}");
    }

    fn timing_manager(
      routes: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
    ) -> (ConnectionManager, Arc<Mutex<Vec<u8>>>) {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(
        None,
        "%RESPONSE_CODE% tx=%COMMON_DURATION(DS_RX_BEG:DS_TX_END)% \
         cx=%COMMON_DURATION(DS_RX_BEG:DS_CX_END)%\n",
      );
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..http2_settings()
      };
      let (c, _) = manager_with(vec![Behavior::Pass], routes, settings);
      (c, sink)
    }

    fn direct_ok() -> envoy_types::pb::envoy::config::route::v3::RouteConfiguration {
      use envoy_types::pb::envoy::config::route::v3::{route, DirectResponseAction};
      let mut routes = route_to("backend");
      routes.virtual_hosts[0].routes[0].action = Some(route::Action::DirectResponse(crate::with(
        |d: &mut DirectResponseAction| d.status = 200,
      )));
      routes
    }

    fn post() -> http::Request<()> {
      http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .body(())
        .unwrap()
    }

    fn logged(sink: &Mutex<Vec<u8>>) -> String {
      String::from_utf8(std::mem::take(&mut *sink.lock().unwrap())).unwrap()
    }

    #[test]
    fn a_response_made_as_a_request_still_going_is_read_never_hears_its_end_was_written() {
      let (mut c, sink) = timing_manager(direct_ok());
      let mut client = TestClient::new();
      c.start();
      let (_f, _kept) = client.request(post(), false);
      exchange(&mut c, &mut client);
      assert_eq!(logged(&sink), "200 tx=- cx=-\n");

      let (mut c, sink) = timing_manager(direct_ok());
      let mut client = TestClient::new();
      c.start();
      let (_f, _kept) = client.request(get("/"), true);
      exchange(&mut c, &mut client);
      assert_eq!(
        logged(&sink),
        "200 tx=0 cx=-\n",
        "a complete request waits for the codec"
      );
    }

    #[test]
    fn a_response_from_upstream_to_a_request_still_going_hears_its_end_was_written() {
      let (mut c, sink) = timing_manager(route_to("backend"));
      let mut client = TestClient::new();
      c.start();
      let (_f, _kept) = client.request(post(), false);
      let a = exchange(&mut c, &mut client);
      pending(&mut c, a);
      c.on_upstream_ready(S1);
      let a = c.on_upstream_data(S1, OK, false);
      deliver(a, &mut client);
      assert_eq!(logged(&sink), "200 tx=0 cx=-\n");
    }

    #[test]
    fn only_the_connection_s_close_ends_a_stream_with_the_connection() {
      let (mut c, sink) = timing_manager(route_to("backend"));
      let mut client = TestClient::new();
      c.start();
      let (_, mut body) = client.request(post(), false);
      let a = exchange(&mut c, &mut client);
      pending(&mut c, a);
      body.send_reset(h2::Reason::CANCEL);
      exchange(&mut c, &mut client);
      assert_eq!(logged(&sink), "0 tx=- cx=-\n");

      let (_, _kept) = client.request(post(), false);
      let a = exchange(&mut c, &mut client);
      pending(&mut c, a);
      c.on_close_event(false);
      assert_eq!(logged(&sink), "0 tx=- cx=0\n");
    }

    #[test]
    fn a_held_response_whose_request_is_still_going_is_reset_and_logged_at_once() {
      let (mut c, sink) = flush_manager(9, routes_with(|a| a.timeout = duration(0)));
      let mut client = TestClient::windowed(4);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        let request = http::Request::builder()
          .method("POST")
          .uri("http://h/")
          .body(())
          .unwrap();
        let (_f, _kept) = client.request(request, false);
        let a = exchange(&mut c, &mut client);
        pending(&mut c, a);
        c.on_upstream_ready(S1);
        let a = c.on_upstream_data(
          S1,
          b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n0123456789",
          false,
        );
        assert!(
          written(&a).ends_with(&INTERNAL_ERROR_RESET),
          "{:?}",
          text(&a)
        );
        assert!(
          !a.iter()
            .any(|a| matches!(a, Action::SetTimer { ms: 9, .. })),
          "{:?}",
          text(&a)
        );
      });
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "200 - via_upstream -\n"
      );
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.tx_flush_timeout"), None, "{stats:?}");
      assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&1));
    }

    #[test]
    fn a_body_that_comes_after_the_reply_to_a_request_still_going_is_not_taken() {
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = super::access_logs::config_with(None, "%RESPONSE_CODE% %BYTES_RECEIVED%\n");
      let log = AccessLog::with_sink(&config, sink.clone()).unwrap();
      let settings = Settings {
        access_logs: vec![Arc::new(log)],
        ..http2_settings()
      };
      let (mut c, _) = manager_with(vec![Behavior::Deny], route_to("backend"), settings);
      c.start();
      let mut client = TestClient::new();
      let request = http::Request::builder()
        .method("POST")
        .uri("http://h/")
        .header("x-deny", "1")
        .body(())
        .unwrap();
      let (_f, mut body) = client.request(request, false);
      body.send_data(Bytes::from_static(b"ab"), false).unwrap();
      exchange(&mut c, &mut client);
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "403 0\n"
      );
    }

    #[test]
    fn a_held_response_ends_with_its_connection() {
      let (mut c, sink) = flush_manager(0, route_to("backend"));
      let mut client = TestClient::windowed(4);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        let _kept = waiting_response(&mut c, &mut client);
        c.on_close_event(false);
      });
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "200 DC downstream_remote_disconnect -\n"
      );
      let stats = tally(&mut d);
      assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("downstream_cx_destroy_active_rq"), Some(&1));
    }

    #[test]
    fn the_client_resetting_a_held_response_ends_it() {
      let (mut c, sink) = flush_manager(9, route_to("backend"));
      let mut client = TestClient::windowed(4);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        c.start();
        let (_f, mut kept) = client.request(get("/"), true);
        let a = exchange(&mut c, &mut client);
        pending(&mut c, a);
        c.on_upstream_ready(S1);
        let a = c.on_upstream_data(
          S1,
          b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n0123456789",
          false,
        );
        let flush = timer_of(&deliver(a, &mut client), 9);
        kept.send_reset(h2::Reason::CANCEL);
        let a = exchange(&mut c, &mut client);
        assert!(
          a.iter()
            .any(|a| matches!(a, Action::CancelTimer(t) if *t == flush)),
          "{:?}",
          text(&a)
        );
      });
      assert_eq!(
        String::from_utf8(sink.lock().unwrap().clone()).unwrap(),
        "200 DR http2.remote_reset -\n"
      );
      let stats = tally(&mut d);
      assert_eq!(stats.get("downstream_rq_rx_reset"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("http2.rx_reset"), Some(&1));
    }

    #[test]
    fn a_response_written_before_the_flush_timeout_stops_it() {
      let (mut c, _) = flush_manager(9, route_to("backend"));
      let mut client = TestClient::windowed(4);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        let (mut f, a) = waiting_response(&mut c, &mut client);
        let flush = timer_of(&a, 9);
        let Poll::Ready(Ok(r)) = poll(&mut f) else {
          panic!("no response");
        };
        let mut body = r.into_body();
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(Ok(d))) = body.poll_data(&mut cx) else {
          panic!("no body");
        };
        assert_eq!(&d[..], b"0123");
        let mut a = Vec::new();
        let mut released = d.len();
        while !body.is_end_stream() {
          body.flow_control().release_capacity(released).unwrap();
          a.extend(exchange(&mut c, &mut client));
          let Poll::Ready(Some(Ok(d))) = body.poll_data(&mut cx) else {
            panic!("no more body");
          };
          released = d.len();
        }
        assert!(
          a.iter()
            .any(|a| matches!(a, Action::CancelTimer(t) if *t == flush)),
          "{:?}",
          text(&a)
        );
        assert!(c.on_timer(flush).is_empty());
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("http2.tx_flush_timeout"), None, "{stats:?}");
      assert_eq!(stats.get("http2.tx_reset"), None);
    }

    #[test]
    fn the_route_s_flush_timeout_takes_the_place_of_the_connection_manager_s() {
      let (mut c, _) = flush_manager(9, routes_with(|a| a.flush_timeout = duration(5)));
      let mut client = TestClient::windowed(4);
      let (_f, a) = waiting_response(&mut c, &mut client);
      let flush = timer_of(&a, 5);
      assert!(
        !a.iter()
          .any(|a| matches!(a, Action::SetTimer { ms: 9, .. })),
        "{:?}",
        text(&a)
      );
      assert!(written(&c.on_timer(flush)).ends_with(&INTERNAL_ERROR_RESET));
    }

    #[test]
    fn without_a_flush_timeout_a_response_waits_for_the_window() {
      let (mut c, _) = flush_manager(0, routes_with(|a| a.idle_timeout = duration(5)));
      let mut client = TestClient::windowed(4);
      let (mut f, a) = waiting_response(&mut c, &mut client);
      assert!(
        !a.iter().any(|a| matches!(a, Action::SetTimer { .. })),
        "{:?}",
        text(&a)
      );
      let (status, _, data, end) = response(&mut f);
      assert_eq!((status, &data[..], end), (200, &b"0123"[..], false));
    }

    #[test]
    fn stream_timers_fire_on_their_stream() {
      let (mut c, _) = manager_with(
        vec![Behavior::Pass],
        route_to("backend"),
        Settings {
          timeouts: TimeoutSettings {
            request_ms: 3,
            ..TimeoutSettings::none()
          },
          ..http2_settings()
        },
      );
      c.start();
      let mut client = TestClient::new();
      let _kept = client.request(get("/1"), false);
      let (mut second, _) = client.request(get("/2"), false);
      let a = exchange(&mut c, &mut client);
      let a = pending(&mut c, a);
      let tokens: Vec<u64> = a
        .iter()
        .filter_map(|a| match a {
          Action::SetTimer { token, ms: 3 } => Some(*token),
          _ => None,
        })
        .collect();
      assert_eq!(tokens.len(), 2);
      assert_eq!(tokens[1] >> 32, 2);
      let a = c.on_timer(tokens[1]);
      deliver(a, &mut client);
      assert_eq!(response(&mut second).0, 408);
    }
  }

  mod flow_control {
    use super::*;

    /// The read disables the actions carry out, and the flow control stats they charge.
    fn flow(actions: &[Action]) -> Vec<String> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::UpstreamReadDisable { id, disable: true } => Some(format!("UPDISABLE{id}")),
          Action::UpstreamReadDisable { id, disable: false } => Some(format!("UPENABLE{id}")),
          Action::DownstreamReadDisable(true) => Some("DISABLE".to_string()),
          Action::DownstreamReadDisable(false) => Some("ENABLE".to_string()),
          Action::RouterStat(RouterStat::Cluster { cluster, stat })
            if matches!(
              stat,
              ClusterStat::FlowControlPausedReading
                | ClusterStat::FlowControlResumedReading
                | ClusterStat::FlowControlBackedUp
                | ClusterStat::FlowControlDrained
            ) =>
          {
            Some(format!("{cluster}:{stat:?}"))
          },
          _ => None,
        })
        .collect()
    }

    const NONE: [&str; 0] = [];
    const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nok";
    const POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\nhello";

    fn ready(request: &[u8]) -> Connection {
      let (mut c, _) = connection(Behavior::Pass);
      send(&mut c, request, 1);
      c
    }

    #[test]
    fn a_backed_up_downstream_pauses_the_try_once_its_response_begins() {
      let mut c = ready(GET);
      assert_eq!(flow(&c.on_downstream_watermark(true)), NONE);
      assert_eq!(
        flow(&c.on_upstream_data(1, HEAD, false)),
        ["backend:FlowControlPausedReading", "UPDISABLE1"]
      );
      assert_eq!(
        flow(&c.on_downstream_watermark(false)),
        ["backend:FlowControlResumedReading", "UPENABLE1"]
      );
      let a = c.on_upstream_data(1, b"!!", false);
      assert_eq!(flow(&a), NONE);
      assert!(text(&a).contains(&"RELEASE1".to_string()), "{:?}", text(&a));
    }

    #[test]
    fn a_started_response_pauses_at_once_and_repeated_watermarks_are_ignored() {
      let mut c = ready(GET);
      c.on_upstream_data(1, HEAD, false);
      assert_eq!(
        flow(&c.on_downstream_watermark(true)),
        ["backend:FlowControlPausedReading", "UPDISABLE1"]
      );
      assert_eq!(flow(&c.on_downstream_watermark(true)), NONE);
      assert_eq!(
        flow(&c.on_downstream_watermark(false)),
        ["backend:FlowControlResumedReading", "UPENABLE1"]
      );
      assert_eq!(flow(&c.on_downstream_watermark(false)), NONE);
    }

    #[test]
    fn a_downstream_that_drains_before_the_response_begins_cancels_the_pause() {
      let mut c = ready(GET);
      c.on_downstream_watermark(true);
      assert_eq!(flow(&c.on_downstream_watermark(false)), NONE);
      assert_eq!(flow(&c.on_upstream_data(1, HEAD, false)), NONE);
    }

    #[test]
    fn an_informational_response_begins_the_response_for_the_pause() {
      let mut c = ready(GET);
      c.on_downstream_watermark(true);
      assert_eq!(
        flow(&c.on_upstream_data(1, b"HTTP/1.1 100 Continue\r\n\r\n", false)),
        ["backend:FlowControlPausedReading", "UPDISABLE1"]
      );
      assert_eq!(flow(&c.on_upstream_data(1, HEAD, false)), NONE);
    }

    #[test]
    fn a_try_that_begins_while_the_downstream_is_backed_up_waits_for_its_response() {
      let (mut c, _) = connection(Behavior::Pass);
      assert_eq!(flow(&c.on_downstream_watermark(true)), NONE);
      assert_eq!(flow(&c.on_downstream_data(GET, false)), NONE);
      assert_eq!(flow(&c.on_upstream_ready(1)), NONE);
      assert_eq!(
        flow(&c.on_upstream_data(1, HEAD, false)),
        ["backend:FlowControlPausedReading", "UPDISABLE1"]
      );
    }

    #[test]
    fn a_complete_response_hears_no_more_and_the_next_stream_starts_backed_up() {
      let mut c = ready(GET);
      assert!(text(&c.on_upstream_data(1, OK, false)).contains(&"RELEASE1".to_string()));
      assert_eq!(flow(&c.on_downstream_watermark(true)), NONE);
      send(&mut c, GET, 2);
      assert_eq!(
        flow(&c.on_upstream_data(2, HEAD, false)),
        ["backend:FlowControlPausedReading", "UPDISABLE2"]
      );
    }

    #[test]
    fn a_retry_waits_for_its_own_response() {
      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      send(&mut c, GET, 1);
      c.on_downstream_watermark(true);
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      assert_eq!(flow(&a), ["backend:FlowControlPausedReading", "UPDISABLE1"]);
      let [Action::SetTimer { token, .. }] = timers(&a)[..] else {
        panic!("no backoff: {:?}", text(&a));
      };
      assert_eq!(text(&c.on_timer(token)), ["CONNECT2:backend"]);
      assert_eq!(flow(&c.on_upstream_ready(2)), NONE);
      assert_eq!(
        flow(&c.on_upstream_data(2, HEAD, false)),
        ["backend:FlowControlPausedReading", "UPDISABLE2"]
      );
      assert_eq!(
        flow(&c.on_downstream_watermark(false)),
        ["backend:FlowControlResumedReading", "UPENABLE2"]
      );
    }

    #[test]
    fn a_backed_up_upstream_pauses_the_downstream_until_it_drains() {
      let mut c = ready(POST);
      assert_eq!(
        flow(&c.on_upstream_watermark(1, true)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(1, false)),
        ["backend:FlowControlDrained", "ENABLE"]
      );
      assert_eq!(flow(&c.on_upstream_watermark(1, false)), NONE);
    }

    #[test]
    fn watermarks_of_unknown_upstreams_are_ignored() {
      let mut c = ready(POST);
      assert_eq!(flow(&c.on_upstream_watermark(9, true)), NONE);
      assert_eq!(flow(&c.on_upstream_watermark(9, false)), NONE);
    }

    #[test]
    fn a_backed_up_upstream_that_closes_resumes_the_downstream() {
      let mut c = ready(POST);
      c.on_upstream_watermark(1, true);
      assert_eq!(
        flow(&c.on_upstream_close(1)),
        ["ENABLE", "backend:FlowControlDrained"]
      );
      assert_eq!(flow(&c.on_upstream_watermark(1, false)), NONE);
    }

    #[test]
    fn a_backed_up_upstream_of_a_closing_downstream_counts_the_resume_only() {
      let mut c = ready(POST);
      c.on_upstream_watermark(1, true);
      let a = c.on_upstream_data(1, OK, false);
      let t = text(&a);
      assert!(
        t.contains(&"UPCLOSE1".to_string()) && t.contains(&"CLOSE_DELAYED".to_string()),
        "{t:?}"
      );
      assert_eq!(flow(&a), ["backend:FlowControlDrained"]);
    }

    #[test]
    fn a_backed_up_try_that_is_retried_resumes_the_downstream() {
      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      send(&mut c, GET, 1);
      assert_eq!(
        flow(&c.on_upstream_watermark(1, true)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      assert_eq!(flow(&a), ["ENABLE", "backend:FlowControlDrained"]);
      assert!(!c.is_closed());
    }

    #[test]
    fn a_closed_downstream_is_not_read_enabled_but_counts_the_resume() {
      let (mut c, _) =
        connection_with_settings(Behavior::Pass, route_to("backend"), stats_settings());
      let stats = stats_of(&mut c, |c| {
        send(c, POST, 1);
        assert_eq!(
          flow(&c.on_upstream_watermark(1, true)),
          ["backend:FlowControlBackedUp", "DISABLE"]
        );
        let mut a = c.on_close_event(false);
        a.extend(c.on_close());
        assert!(text(&a).contains(&"UPCLOSE1".to_string()), "{:?}", text(&a));
        assert_eq!(flow(&a), ["backend:FlowControlDrained"]);
      });
      assert_eq!(stats["downstream_flow_control_paused_reading_total"], 1);
      assert_eq!(stats["downstream_flow_control_resumed_reading_total"], 1);
    }

    fn mirrored() -> Connection {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      c.on_downstream_data(POST, false);
      c.on_upstream_ready(1);
      c.on_upstream_ready(2);
      c
    }

    /// A mirror's backed up upstream counts on the mirror's cluster, and stops reads from the
    /// downstream through the stream's sidestream watermark callbacks while its request streams.
    #[test]
    fn a_backed_up_mirror_pauses_the_downstream_while_its_request_streams() {
      let mut c = mirrored();
      assert_eq!(
        flow(&c.on_upstream_watermark(2, true)),
        ["mirror:FlowControlBackedUp", "DISABLE"]
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(2, false)),
        ["mirror:FlowControlDrained", "ENABLE"]
      );
      assert_eq!(flow(&c.on_upstream_watermark(2, false)), NONE);
      assert_eq!(
        flow(&c.on_upstream_watermark(1, true)),
        ["backend:FlowControlBackedUp", "DISABLE"],
        "the try's backups are its own"
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(2, true)),
        ["mirror:FlowControlBackedUp", "DISABLE"]
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(2, false)),
        ["mirror:FlowControlDrained", "ENABLE"]
      );
    }

    /// The router takes its watermark callbacks off a mirror whose request is complete: the
    /// downstream goes on, and later backups only count.
    #[test]
    fn a_mirror_whose_request_ends_lets_go_of_the_downstream() {
      let mut c = mirrored();
      c.on_upstream_watermark(2, true);
      c.on_upstream_watermark(2, true);
      assert_eq!(
        flow(&c.on_downstream_data(b"world", false)),
        ["ENABLE", "ENABLE"]
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(2, false)),
        ["mirror:FlowControlDrained"]
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(2, true)),
        ["mirror:FlowControlBackedUp"]
      );
      let a = c.on_upstream_data(2, OK, false);
      assert!(text(&a).contains(&"RELEASE2".to_string()), "{:?}", text(&a));
      assert_eq!(
        flow(&a),
        ["mirror:FlowControlDrained", "mirror:FlowControlDrained"],
        "the mirror's end undoes its backups"
      );
    }

    #[test]
    fn a_header_only_mirror_counts_its_backups_only() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      c.on_downstream_data(GET, false);
      c.on_upstream_ready(2);
      assert_eq!(
        flow(&c.on_upstream_watermark(2, true)),
        ["mirror:FlowControlBackedUp"]
      );
      assert_eq!(
        flow(&c.on_upstream_watermark(2, false)),
        ["mirror:FlowControlDrained"]
      );
    }

    /// `UpstreamRequest::cleanUp` of a mirror cut short while its request streams undoes its
    /// backups, which still reach the downstream.
    #[test]
    fn a_backed_up_mirror_that_closes_resumes_the_downstream() {
      let mut c = mirrored();
      c.on_upstream_watermark(2, true);
      assert_eq!(
        flow(&c.on_upstream_close(2)),
        ["ENABLE", "mirror:FlowControlDrained"]
      );
      assert_eq!(flow(&c.on_upstream_watermark(2, false)), NONE);
      assert_eq!(flow(&c.on_downstream_data(b"world", false)), NONE);
    }

    #[test]
    fn a_backed_up_mirror_cancelled_with_its_stream_resumes_the_downstream() {
      let mut c = mirrored();
      c.on_upstream_watermark(2, true);
      let a = c.on_upstream_data(1, OK, false);
      assert!(text(&a).contains(&"UPCLOSE2".to_string()), "{:?}", text(&a));
      assert_eq!(flow(&a), ["ENABLE", "mirror:FlowControlDrained"]);
    }

    const BODY_POST: &[u8] = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 20\r\n\r\n";

    /// A connection with a buffer limit of `limit` bytes and a request whose body waits for its
    /// connection.
    fn connecting(
      rc: envoy_types::pb::envoy::config::route::v3::RouteConfiguration,
      limit: u32,
    ) -> Connection {
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      c.set_buffer_limit(limit);
      assert_eq!(
        text(&c.on_downstream_data(BODY_POST, false)),
        ["CONNECT1:backend"]
      );
      c.on_upstream_pending(1);
      c
    }

    /// The upstream request holds the body that comes before its connection is ready, as the
    /// upstream filter manager buffers it: over the stream's buffer limit, its backup stops reads
    /// from the downstream until the connection takes the body.
    #[test]
    fn a_request_body_waiting_for_its_connection_over_the_limit_stops_reads_until_it_goes() {
      let mut c = connecting(route_to("backend"), 8);
      assert_eq!(flow(&c.on_downstream_data(b"12345678", false)), NONE);
      assert_eq!(
        flow(&c.on_downstream_data(b"9", false)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
      assert_eq!(flow(&c.on_downstream_data(b"ab", false)), NONE);
      let a = c.on_upstream_ready(1);
      assert_eq!(flow(&a), ["backend:FlowControlDrained", "ENABLE"]);
      assert!(text(&a)[0].ends_with("123456789ab"), "{:?}", text(&a));
      assert_eq!(
        flow(&c.on_downstream_data(b"cdefghijk", false)),
        NONE,
        "the connection takes the rest at once"
      );
    }

    /// The router gets a connection the pool has at hand before it sends any of the body, so a
    /// body that a filter lets go with the headers it stopped is held only once the pool has the
    /// try wait.
    #[test]
    fn a_body_that_comes_with_its_headers_is_held_once_the_pool_has_the_try_wait() {
      let continued = || {
        let (mut c, _) = connection_with_routes(Behavior::Async, route_to("backend"));
        c.set_buffer_limit(8);
        let a = c.on_downstream_data(&[BODY_POST, b"123456789"].concat(), false);
        assert!(
          text(&a).contains(&"CONNECT1:backend".to_string()),
          "{:?}",
          text(&a)
        );
        assert!(
          !flow(&a).iter().any(|f| f.starts_with("backend:")),
          "not held yet: {:?}",
          flow(&a)
        );
        c
      };
      let mut c = continued();
      assert_eq!(flow(&c.on_upstream_ready(1)), NONE);

      let mut c = continued();
      assert_eq!(
        flow(&c.on_upstream_pending(1)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
      assert_eq!(
        flow(&c.on_upstream_ready(1)),
        ["backend:FlowControlDrained", "ENABLE"]
      );
    }

    #[test]
    fn a_request_body_held_for_a_connection_that_fails_lets_reads_go_on() {
      let mut c = connecting(route_to("backend"), 8);
      c.on_downstream_data(b"123456789", false);
      let a = c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
      let t = text(&a);
      assert!(
        t[0].starts_with("DOWN:HTTP/1.1 503 ") && t.contains(&"CLOSE_DELAYED".to_string()),
        "{t:?}"
      );
      assert_eq!(
        flow(&a),
        ["backend:FlowControlDrained"],
        "the closing downstream counts the resume only"
      );
    }

    /// The router raises the stream's buffer limit to the route's, but never lowers it, and with
    /// neither the held body has no limit.
    #[test]
    fn the_held_body_s_limit_is_the_route_s_when_it_is_higher() {
      let mut c = connecting(buffer_limited(16), 8);
      assert_eq!(
        flow(&c.on_downstream_data(b"123456789abcdefg", false)),
        NONE
      );
      assert_eq!(
        flow(&c.on_downstream_data(b"h", false)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );

      let mut c = connecting(buffer_limited(4), 8);
      assert_eq!(flow(&c.on_downstream_data(b"12345678", false)), NONE);
      assert_eq!(
        flow(&c.on_downstream_data(b"9", false)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );

      let mut c = connecting(route_to("backend"), 0);
      assert_eq!(flow(&c.on_downstream_data(&[b'x'; 20], false)), NONE);
      let mut c = connecting(buffer_limited(4), 0);
      assert_eq!(
        flow(&c.on_downstream_data(b"12345", false)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
    }

    /// A retry's upstream request holds the body the router replays to it, as it holds what comes
    /// after.
    #[test]
    fn a_retry_holds_the_body_it_replays() {
      let (mut c, _) = connection_with_routes(Behavior::Pass, retry_routes("5xx", |_| {}));
      c.set_buffer_limit(8);
      c.on_downstream_data(BODY_POST, false);
      c.on_upstream_ready(1);
      c.on_downstream_data(b"123456", false);
      let a = c.on_upstream_data(1, UNAVAILABLE, false);
      let [Action::SetTimer { token, .. }] = timers(&a)[..] else {
        panic!("no backoff: {:?}", text(&a));
      };
      assert_eq!(text(&c.on_timer(token)), ["CONNECT2:backend"]);
      c.on_upstream_pending(2);
      assert_eq!(
        flow(&c.on_downstream_data(b"abc", false)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
    }

    /// What comes after an upgrade request waits for the upstream to accept it, held as a body
    /// is: over the buffer limit, reads from the downstream stop until then.
    #[test]
    fn what_waits_for_an_upgrade_over_the_limit_stops_reads_until_it_is_accepted() {
      let settings = Settings {
        upgrades: vec![crate::upgrade::UpgradeConfig {
          upgrade_type: "websocket".to_string(),
          enabled: true,
        }],
        ..test_settings()
      };
      let (mut c, _) = connection_with_settings(Behavior::Pass, route_to("backend"), settings);
      c.set_buffer_limit(8);
      c.on_downstream_data(
        b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\
          sec-websocket-key: k\r\n\r\n",
        false,
      );
      c.on_upstream_ready(1);
      assert_eq!(flow(&c.on_downstream_data(b"12345678", false)), NONE);
      assert_eq!(
        flow(&c.on_downstream_data(b"9", false)),
        ["backend:FlowControlBackedUp", "DISABLE"]
      );
      let switched =
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\r\n";
      let a = c.on_upstream_data(1, switched, false);
      assert_eq!(flow(&a), ["backend:FlowControlDrained", "ENABLE"]);
      assert!(
        text(&a).contains(&"UP1:123456789".to_string()),
        "{:?}",
        text(&a)
      );
    }

    /// A connection with a buffer limit of 8 bytes whose request streams to a mirror waiting for
    /// its connection, with the route's buffer limit `route` if any.
    fn mirror_connecting(route: Option<u32>) -> Connection {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let mut rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      if let Some(limit) = route {
        rc.virtual_hosts[0].routes[0].request_body_buffer_limit = Some(crate::with(
          |v: &mut envoy_types::pb::google::protobuf::UInt64Value| v.value = limit.into(),
        ));
      }
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      c.set_buffer_limit(8);
      assert_eq!(
        text(&c.on_downstream_data(BODY_POST, false)),
        ["CONNECT1:backend", "CONNECT2:mirror"]
      );
      c.on_upstream_ready(1);
      c
    }

    /// The async client's router holds a mirror's body until its connection is ready as the
    /// router holds a try's: over the limit, the backup counts and stops reads from the downstream
    /// while the request streams.
    #[test]
    fn a_mirrors_body_waiting_for_its_connection_over_the_limit_pauses_the_downstream() {
      let mut c = mirror_connecting(None);
      c.on_upstream_pending(2);
      assert_eq!(flow(&c.on_downstream_data(b"12345678", false)), NONE);
      assert_eq!(
        flow(&c.on_downstream_data(b"9", false)),
        ["mirror:FlowControlBackedUp", "DISABLE"]
      );
      assert_eq!(flow(&c.on_downstream_data(b"ab", false)), NONE);
      assert_eq!(
        flow(&c.on_upstream_ready(2)),
        ["mirror:FlowControlDrained", "ENABLE"]
      );

      let mut c = mirror_connecting(None);
      c.on_upstream_pending(2);
      c.on_downstream_data(b"123456789", false);
      assert_eq!(
        flow(&c.on_downstream_data(b"abcdefghijk", false)),
        ["ENABLE"],
        "the request's end lets go of the downstream"
      );
      assert_eq!(flow(&c.on_upstream_ready(2)), ["mirror:FlowControlDrained"]);
    }

    #[test]
    fn a_mirrors_body_sent_before_the_pool_answers_is_held_once_it_has_the_mirror_wait() {
      let mut c = mirror_connecting(None);
      assert_eq!(flow(&c.on_downstream_data(b"123456789", false)), NONE);
      assert_eq!(flow(&c.on_upstream_ready(2)), NONE);

      let mut c = mirror_connecting(None);
      c.on_downstream_data(b"123456789", false);
      assert_eq!(
        flow(&c.on_upstream_pending(2)),
        ["mirror:FlowControlBackedUp", "DISABLE"]
      );
    }

    /// The router gives the async client the route's buffer limit, or else the stream's.
    #[test]
    fn a_mirrors_held_body_has_the_route_s_limit_or_else_the_stream_s() {
      let mut c = mirror_connecting(Some(4));
      c.on_upstream_pending(2);
      assert_eq!(flow(&c.on_downstream_data(b"1234", false)), NONE);
      assert_eq!(
        flow(&c.on_downstream_data(b"5", false)),
        ["mirror:FlowControlBackedUp", "DISABLE"]
      );

      let mut c = mirror_connecting(Some(16));
      c.on_upstream_pending(2);
      assert_eq!(
        flow(&c.on_downstream_data(b"123456789abcdefg", false)),
        NONE
      );
      assert_eq!(
        flow(&c.on_downstream_data(b"h", false)),
        ["mirror:FlowControlBackedUp", "DISABLE"]
      );
    }

    const LONG_POST: &[u8] = b"POST / HTTP/1.1
host: h
content-length: 10

";

    fn watermarked(limit: u32) -> Connection {
      let (mut c, _) =
        connection_with_settings(Behavior::Watermark, route_to("backend"), stats_settings());
      c.set_buffer_limit(limit);
      c
    }

    #[test]
    fn a_request_body_a_filter_holds_over_the_limit_pauses_the_downstream_until_released() {
      let mut c = watermarked(4);
      let stats = stats_of(&mut c, |c| {
        send(c, LONG_POST, 1);
        assert_eq!(flow(&c.on_downstream_data(b"abc", false)), NONE);
        assert_eq!(flow(&c.on_downstream_data(b"de", false)), ["DISABLE"]);
        assert_eq!(flow(&c.on_downstream_data(b"fgh", false)), NONE);
        let a = c.on_downstream_data(b"ij", false);
        assert_eq!(flow(&a), ["ENABLE"]);
        assert!(
          text(&a).contains(&"UP1:abcdefghij".to_string()),
          "{:?}",
          text(&a)
        );
      });
      assert_eq!(stats["downstream_flow_control_paused_reading_total"], 1);
      assert_eq!(stats["downstream_flow_control_resumed_reading_total"], 1);
    }

    #[test]
    fn a_request_body_at_the_limit_does_not_pause_the_downstream() {
      let mut c = watermarked(4);
      let stats = stats_of(&mut c, |c| {
        send(c, LONG_POST, 1);
        assert_eq!(flow(&c.on_downstream_data(b"abcd", false)), NONE);
      });
      assert!(!stats.contains_key("downstream_flow_control_paused_reading_total"));
    }

    #[test]
    fn a_stream_that_ends_paused_by_its_filter_reads_on_without_counting_the_resume() {
      let mut c = watermarked(4);
      let stats = stats_of(&mut c, |c| {
        send(
          c,
          b"POST / HTTP/1.1\r\nhost: h\r\nx-hold: 1\r\ncontent-length: 5\r\n\r\n",
          1,
        );
        assert_eq!(flow(&c.on_downstream_data(b"abcde", false)), ["DISABLE"]);
        let a = c.on_upstream_data(1, OK, false);
        assert!(
          text(&a)[0].starts_with("DOWN:HTTP/1.1 200 OK"),
          "{:?}",
          text(&a)
        );
        assert_eq!(flow(&a), ["ENABLE"]);
        assert!(!c.is_closed());
      });
      assert_eq!(stats["downstream_flow_control_paused_reading_total"], 1);
      assert!(!stats.contains_key("downstream_flow_control_resumed_reading_total"));
    }

    #[test]
    fn a_closed_downstream_paused_by_its_filter_is_not_read_enabled() {
      let mut c = watermarked(4);
      send(&mut c, LONG_POST, 1);
      assert_eq!(flow(&c.on_downstream_data(b"abcde", false)), ["DISABLE"]);
      let mut a = c.on_close_event(false);
      a.extend(c.on_close());
      assert_eq!(flow(&a), NONE);
    }

    #[test]
    fn a_response_body_a_filter_holds_over_the_limit_pauses_the_try_until_its_response_ends() {
      let mut c = watermarked(4);
      send(&mut c, GET, 1);
      assert_eq!(
        flow(&c.on_upstream_data(
          1,
          b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nabcde",
          false
        )),
        ["backend:FlowControlPausedReading", "UPDISABLE1"]
      );
      // The release undoes the pause, as the router let go of the try before the end went through.
      let a = c.on_upstream_data(1, b"f", false);
      assert_eq!(flow(&a), NONE);
      assert!(text(&a).contains(&"RELEASE1".to_string()), "{:?}", text(&a));
      assert_eq!(flow(&c.on_downstream_watermark(true)), NONE);
    }

    #[test]
    fn a_filter_s_own_request_watermark_pauses_the_downstream_until_it_lowers_it() {
      let mut c = watermarked(100);
      let stats = stats_of(&mut c, |c| {
        let a = c.on_downstream_data(
          b"POST / HTTP/1.1\r\nhost: h\r\nx-raise: 1\r\ncontent-length: 3\r\n\r\n",
          false,
        );
        assert_eq!(flow(&a), ["DISABLE"]);
        c.on_upstream_ready(1);
        assert_eq!(flow(&c.on_downstream_data(b"abc", false)), ["ENABLE"]);
        // A lowering with no raise left is not a resume.
        c.on_filter_watermark(Direction::Decode, false);
        assert_eq!(flow(&c.take_actions()), NONE);
      });
      assert_eq!(stats["downstream_flow_control_paused_reading_total"], 1);
      assert_eq!(stats["downstream_flow_control_resumed_reading_total"], 1);
    }

    #[test]
    fn a_filter_s_watermark_and_its_buffer_s_count_apart() {
      let mut c = watermarked(4);
      let stats = stats_of(&mut c, |c| {
        let a = c.on_downstream_data(
          b"POST / HTTP/1.1\r\nhost: h\r\nx-raise: keep\r\nx-hold: 1\r\n\
            content-length: 5\r\n\r\n",
          false,
        );
        assert_eq!(flow(&a), ["DISABLE"]);
        c.on_upstream_ready(1);
        assert_eq!(flow(&c.on_downstream_data(b"abcde", false)), ["DISABLE"]);
        // The stream ends with both: the codec undoes both read disables, counting neither.
        assert_eq!(
          flow(&c.on_upstream_data(1, OK, false)),
          ["ENABLE", "ENABLE"]
        );
      });
      assert_eq!(stats["downstream_flow_control_paused_reading_total"], 2);
      assert!(!stats.contains_key("downstream_flow_control_resumed_reading_total"));
    }

    #[test]
    fn a_filter_s_own_response_watermark_pauses_the_try_until_it_lowers_it() {
      let mut c = watermarked(100);
      send(
        &mut c,
        b"GET / HTTP/1.1\r\nhost: h\r\nx-raise-resp: 1\r\n\r\n",
        1,
      );
      assert_eq!(
        flow(&c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nabc", false)),
        [
          "backend:FlowControlPausedReading",
          "UPDISABLE1",
          "backend:FlowControlResumedReading",
          "UPENABLE1"
        ]
      );
    }
  }

  mod tracing {
    use super::*;
    use crate::downstream::tests::{FakeConnection, FakeTracer};
    use envoy_types::pb::envoy::config::route::v3::{Decorator, RouteConfiguration};

    const ID: &str = "x-request-id: 12345678-1234-4234-1234-123456789012\r\n";
    const DECORATED: &[u8] =
      b"HTTP/1.1 200 OK\r\nx-envoy-decorator-operation: upstream-op\r\ncontent-length: 0\r\n\r\n";

    fn decorated(propagate: bool) -> RouteConfiguration {
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].routes[0].decorator = Some(crate::with(|d: &mut Decorator| {
        d.operation = "op".to_string();
        if !propagate {
          d.propagate = Some(Default::default());
        }
      }));
      rc
    }

    fn traced(rc: RouteConfiguration, outbound: bool, tracing: bool) -> Connection {
      let settings = Settings {
        stats: Stats::indexed(),
        tracing: tracing.then(|| crate::tracing::TracingConfig {
          request_id_sampling: true,
          ..Default::default()
        }),
        ..test_settings()
      };
      let (mut c, _) = connection_with_settings(Behavior::Pass, rc, settings);
      c.set_downstream(DownstreamConnection {
        outbound,
        ..Default::default()
      });
      c
    }

    /// The upstream request and the downstream response of a request with `extra` headers.
    fn round_trip(c: &mut Connection, extra: &str, response: &[u8]) -> (String, String) {
      let up = send(
        c,
        format!("GET / HTTP/1.1\r\nhost: h\r\n{ID}{extra}\r\n").as_bytes(),
        1,
      );
      let down = text(&c.on_upstream_data(1, response, false));
      (up.concat(), down.concat())
    }

    const OPERATION: &str = "\r\nx-envoy-decorator-operation: ";

    #[test]
    fn ingress_responses_carry_the_decorator_operation() {
      let mut c = traced(decorated(true), false, true);
      let (up, down) = round_trip(&mut c, "", DECORATED);
      assert!(!up.contains(OPERATION), "{up}");
      assert!(up.contains("-9234-"), "sampled: {up}");
      assert!(down.contains(&format!("{OPERATION}op\r\n")), "{down}");
      assert!(!down.contains("upstream-op"), "{down}");
    }

    #[test]
    fn an_ingress_request_can_override_the_operation() {
      let mut c = traced(decorated(true), false, true);
      let (up, down) = round_trip(&mut c, "x-envoy-decorator-operation: client-op\r\n", OK);
      assert!(!up.contains(OPERATION), "{up}");
      assert!(!down.contains(OPERATION), "{down}");
      let mut c = traced(decorated(true), false, true);
      let (_, down) = round_trip(&mut c, "x-envoy-decorator-operation:\r\n", OK);
      assert!(
        down.contains(&format!("{OPERATION}op\r\n")),
        "an empty one does not: {down}"
      );
    }

    #[test]
    fn an_operation_not_propagated_leaves_the_response_alone() {
      let mut c = traced(decorated(false), false, true);
      let (_, down) = round_trip(&mut c, "", DECORATED);
      assert!(
        down.contains(&format!("{OPERATION}upstream-op\r\n")),
        "{down}"
      );
    }

    #[test]
    fn egress_sends_the_operation_upstream_but_not_back() {
      let mut c = traced(decorated(true), true, true);
      let (up, down) = round_trip(
        &mut c,
        "x-envoy-decorator-operation: client-op\r\n",
        DECORATED,
      );
      assert!(up.contains(&format!("{OPERATION}op\r\n")), "{up}");
      assert!(!up.contains("client-op"), "{up}");
      assert!(!down.contains(OPERATION), "{down}");
      let mut c = traced(decorated(false), true, true);
      let (up, _) = round_trip(&mut c, "x-envoy-decorator-operation: client-op\r\n", OK);
      assert!(
        up.contains(&format!("{OPERATION}client-op\r\n")),
        "not propagated: {up}"
      );
    }

    #[test]
    fn without_tracing_decorators_and_trace_reasons_are_left_alone() {
      let mut c = traced(decorated(true), false, false);
      let (up, down) = round_trip(
        &mut c,
        "x-envoy-decorator-operation: client-op\r\n",
        DECORATED,
      );
      assert!(up.contains(&format!("{OPERATION}client-op\r\n")), "{up}");
      assert!(up.contains("-4234-"), "{up}");
      assert!(
        down.contains(&format!("{OPERATION}upstream-op\r\n")),
        "{down}"
      );
    }

    /// A connection whose HCM has a tracing provider, as `config` changes it.
    fn spanned(
      rc: RouteConfiguration,
      config: impl FnOnce(&mut crate::tracing::TracingConfig),
    ) -> Connection {
      spanned_with(Behavior::Pass, rc, config)
    }

    /// [`spanned`], with a filter of `behavior`.
    fn spanned_with(
      behavior: Behavior,
      rc: RouteConfiguration,
      config: impl FnOnce(&mut crate::tracing::TracingConfig),
    ) -> Connection {
      let mut tracing = crate::tracing::TracingConfig {
        request_id_sampling: true,
        provider: Some(Vec::new()),
        ..Default::default()
      };
      config(&mut tracing);
      let settings = Settings {
        tracing: Some(tracing),
        ..test_settings()
      };
      connection_with_settings(behavior, rc, settings).0
    }

    fn with_tracer(tracer: FakeTracer) -> FakeConnection {
      FakeConnection {
        tracer: Some(tracer),
        ..FakeConnection::default()
      }
    }

    /// What the tracer was asked to do, without the times.
    fn calls(d: &FakeConnection) -> Vec<String> {
      let calls = &d.tracer.as_ref().unwrap().calls;
      calls
        .iter()
        .map(|c| c.split(" at=").next().unwrap().to_string())
        .collect()
    }

    fn host() -> crate::format::UpstreamHost {
      crate::format::UpstreamHost::new("10.0.0.1:80".to_string(), String::new(), 7)
    }

    const REQUEST: &[u8] =
      b"GET /p HTTP/1.1\r\nhost: h\r\nx-request-id: 12345678-1234-4234-1234-123456789012\r\n\r\n";

    /// Routes whose requests are mirrored to `mirror`, with `trace_sampled` for the policy.
    fn mirrored(trace_sampled: Option<bool>) -> RouteConfiguration {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string();
          p.trace_sampled = trace_sampled.map(|value| {
            crate::with(|b: &mut envoy_types::pb::google::protobuf::BoolValue| b.value = value)
          });
        })];
      })
    }

    /// The tracer's calls for the span `id`.
    fn calls_of(d: &FakeConnection, id: u64) -> Vec<String> {
      let of = [format!(" {id} "), format!("child {id} of ")];
      calls(d)
        .into_iter()
        .filter(|c| of.iter().any(|of| c.contains(of.as_str())) || c.ends_with(&format!(" {id}")))
        .collect()
    }

    /// A request whose filter calls out to `auth` under a span named `check`, as `extra` says.
    fn calling_out(extra: &str) -> Vec<u8> {
      format!(
        "GET /p HTTP/1.1\r\nhost: h\r\nx-request-id: \
         12345678-1234-4234-1234-123456789012\r\nx-callout: /check\r\nx-callout-span: \
         check\r\n{extra}\r\n"
      )
      .into_bytes()
    }

    #[test]
    fn a_callout_has_a_span_under_the_stream_s() {
      let mut c = spanned_with(Behavior::Callout, route_to("backend"), |_| {});
      let mut d = with_tracer(FakeTracer {
        inject_changes: vec![(b"x-b3".to_vec(), Some(b"ctx".to_vec()))],
        ..FakeTracer::default()
      });
      crate::downstream::scoped(&mut d, || {
        let request = calling_out("x-callout-authz: 1\r\nx-callout-sampled: false\r\n");
        assert_eq!(
          text(&c.on_downstream_data(&request, false)),
          ["CONNECT1:auth"]
        );
        c.on_upstream_host(1, host());
        let up = text(&c.on_upstream_ready(1)).concat();
        assert!(
          up.contains("\r\nx-b3: ctx\r\nx-envoy-internal: true\r\n"),
          "the context goes in before the async client's own headers: {up}"
        );
        c.on_upstream_data(
          1,
          b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n",
          false,
        );
      });
      assert_eq!(
        calls_of(&d, 2),
        [
          "child 2 of 1 \"check\" egress",
          "sampled 2 false",
          "inject 2 /check upstream=None",
          "tag 2 ext_authz_http_status=Forbidden",
          "tag 2 ext_authz_status=ext_authz_unauthorized",
          "tag 2 http.protocol=HTTP/1.1",
          "tag 2 upstream_address=10.0.0.1:80",
          "tag 2 peer.address=10.0.0.1:80",
          "tag 2 component=proxy",
          "tag 2 upstream_cluster=auth",
          "tag 2 upstream_cluster.name=auth",
          "tag 2 http.status_code=403",
          "tag 2 response_flags=-",
          "finish 2",
        ]
      );
    }

    #[test]
    fn a_callout_without_a_span_or_a_stream_without_one_has_none() {
      // The filter asks for no span.
      let mut c = spanned_with(Behavior::Callout, route_to("backend"), |_| {});
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        let request = String::from_utf8(calling_out("")).unwrap();
        let request = request.replace("x-callout-span: check\r\n", "");
        c.on_downstream_data(request.as_bytes(), false);
        c.on_upstream_ready(1);
      });
      assert!(calls_of(&d, 2).is_empty(), "{:?}", calls(&d));

      // The stream has no span: nothing traces it.
      let (mut c, _) = connection(Behavior::Callout);
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(&calling_out(""), false);
        let up = text(&c.on_upstream_ready(1)).concat();
        assert!(up.starts_with("UP1:GET /check HTTP/1.1\r\n"), "{up}");
      });
      assert!(calls(&d).is_empty(), "{:?}", calls(&d));
    }

    #[test]
    fn a_callout_that_fails_ends_its_span_as_the_async_client_s_router_answers() {
      let ends = |extra: &str, fail: &dyn Fn(&mut Connection, Vec<Action>)| {
        let mut c = spanned_with(Behavior::Callout, route_to("backend"), |_| {});
        let mut d = with_tracer(FakeTracer::default());
        crate::downstream::scoped(&mut d, || {
          let actions = c.on_downstream_data(&calling_out(extra), false);
          fail(&mut c, actions);
        });
        let calls = calls_of(&d, 2);
        assert_eq!(
          calls[.. 2],
          [
            "child 2 of 1 \"check\" egress",
            "inject 2 /check upstream=None"
          ],
          "the stream's own decision stands"
        );
        calls
          .into_iter()
          .filter(|c| {
            ["status", "flags", "error", "canceled", "finish"]
              .iter()
              .any(|t| c.contains(t))
          })
          .map(|c| c.split_once(" 2").unwrap().1.trim().to_string())
          .collect::<Vec<_>>()
          .join(", ")
      };
      const AUTHZ: &str = "x-callout-authz: 1\r\n";
      assert_eq!(
        ends(AUTHZ, &|c, _| {
          c.on_upstream_host(1, host());
          c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "refused");
        }),
        "ext_authz_http_status=Service Unavailable, ext_authz_status=ext_authz_unauthorized, \
         http.status_code=503, response_flags=UF, error=true, ",
        "the router's reply is the response the client of the service reads"
      );
      assert_eq!(
        ends("", &|c, _| {
          c.on_upstream_failure(1, UpstreamFailure::Overflow, "");
        }),
        "http.status_code=503, response_flags=UO, error=true, "
      );
      assert_eq!(
        ends("", &|c, _| {
          c.on_upstream_ready(1);
          c.on_upstream_close(1);
        }),
        "http.status_code=503, response_flags=UC, error=true, "
      );
      assert_eq!(
        ends(
          "x-callout-authz: 1\r\nx-callout-timeout: 50\r\n",
          &|c, actions| {
            let token = actions
              .iter()
              .find_map(|a| match a {
                Action::SetTimer { token, ms: 50 } => Some(*token),
                _ => None,
              })
              .unwrap();
            c.on_upstream_ready(1);
            c.on_timer(token);
          }
        ),
        "ext_authz_http_status=Gateway Timeout, ext_authz_status=ext_authz_unauthorized, \
         http.status_code=504, response_flags=UT, error=true, "
      );
      // A close in the middle of the response's body resets the request, which has no response
      // then.
      assert_eq!(
        ends(AUTHZ, &|c, _| {
          c.on_upstream_ready(1);
          c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n", false);
          c.on_upstream_close(1);
        }),
        "error.reason=Reset, http.status_code=200, response_flags=UPE, "
      );
      // The stream ends with its connection, and cancels the request.
      assert_eq!(
        ends(AUTHZ, &|c, _| {
          c.on_upstream_ready(1);
          c.on_close();
        }),
        "canceled=true, http.status_code=0, response_flags=-, error=true, "
      );
    }

    #[test]
    fn a_mirror_has_a_span_under_the_stream_s() {
      let mut c = spanned(mirrored(Some(false)), |_| {});
      let mut d = with_tracer(FakeTracer {
        inject_changes: vec![(b"x-b3".to_vec(), Some(b"ctx".to_vec()))],
        ..FakeTracer::default()
      });
      crate::downstream::scoped(&mut d, || {
        assert_eq!(
          text(&c.on_downstream_data(REQUEST, false)),
          ["CONNECT1:backend", "CONNECT2:mirror"]
        );
        c.on_upstream_host(2, host());
        let up = text(&c.on_upstream_ready(2)).concat();
        assert!(
          up.contains("\r\nx-b3: ctx\r\nx-envoy-internal: true\r\n"),
          "the context goes in before the async client's own headers: {up}"
        );
        c.on_upstream_data(
          2,
          b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n",
          false,
        );
      });
      assert_eq!(
        calls_of(&d, 2),
        [
          "child 2 of 1 \"mirror\" egress",
          "sampled 2 false",
          "inject 2 /p upstream=None",
          "tag 2 http.protocol=HTTP/1.1",
          "tag 2 upstream_address=10.0.0.1:80",
          "tag 2 peer.address=10.0.0.1:80",
          "tag 2 component=proxy",
          "tag 2 upstream_cluster=mirror",
          "tag 2 upstream_cluster.name=mirror",
          "tag 2 http.status_code=500",
          "tag 2 response_flags=-",
          "tag 2 error=true",
          "finish 2",
        ]
      );
    }

    #[test]
    fn a_mirror_that_fails_ends_its_span_as_the_async_client_s_router_answers() {
      let ends = |fail: &dyn Fn(&mut Connection)| {
        let mut c = spanned(mirrored(None), |_| {});
        let mut d = with_tracer(FakeTracer::default());
        crate::downstream::scoped(&mut d, || {
          c.on_downstream_data(REQUEST, false);
          fail(&mut c);
        });
        let calls = calls_of(&d, 2);
        assert_eq!(
          calls[.. 2],
          [
            "child 2 of 1 \"mirror\" egress",
            "inject 2 /p upstream=None"
          ],
          "the stream's own decision stands"
        );
        calls
          .into_iter()
          .filter(|c| {
            ["status_code", "flags", "error", "canceled", "finish"]
              .iter()
              .any(|t| c.contains(t))
          })
          .map(|c| c.split_once(' ').unwrap().1.to_string())
          .collect::<Vec<_>>()
          .join(", ")
      };
      assert_eq!(
        ends(&|c| {
          c.on_upstream_host(2, host());
          c.on_upstream_failure(2, UpstreamFailure::RemoteConnectionFailure, "refused");
        }),
        "2 http.status_code=503, 2 response_flags=UF, 2 error=true, 2"
      );
      assert_eq!(
        ends(&|c| {
          c.on_upstream_failure(2, UpstreamFailure::NoHealthyUpstream, "");
        }),
        "2 http.status_code=503, 2 response_flags=UH, 2 error=true, 2"
      );
      assert_eq!(
        ends(&|c| {
          c.on_upstream_failure(2, UpstreamFailure::Overflow, "");
        }),
        "2 http.status_code=503, 2 response_flags=UO, 2 error=true, 2"
      );
      assert_eq!(
        ends(&|c| {
          c.on_upstream_failure(2, UpstreamFailure::ClusterNotFound, "");
        }),
        "2",
        "without the cluster there is no request, and its span is not reported"
      );
      // A reset before the response is answered with a 503, one after it resets the request.
      assert_eq!(
        ends(&|c| {
          c.on_upstream_ready(2);
          c.on_upstream_close(2);
        }),
        "2 http.status_code=503, 2 response_flags=UC, 2 error=true, 2"
      );
      assert_eq!(
        ends(&|c| {
          c.on_upstream_ready(2);
          c.on_upstream_data(2, b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n", false);
          c.on_upstream_close(2);
        }),
        "2 error.reason=Reset, 2 http.status_code=200, 2 response_flags=UPE, 2"
      );
      // The downstream connection takes its mirrors with it.
      assert_eq!(
        ends(&|c| {
          c.on_upstream_ready(2);
          c.on_close();
        }),
        "2 canceled=true, 2 http.status_code=0, 2 response_flags=-, 2 error=true, 2"
      );
    }

    #[test]
    fn a_stream_has_a_span_that_ends_with_it() {
      let mut c = spanned(decorated(true), |_| {});
      let mut d = with_tracer(FakeTracer {
        start_changes: vec![(b"x-started".to_vec(), Some(b"1".to_vec()))],
        inject_changes: vec![
          (b"x-b3".to_vec(), Some(b"ctx".to_vec())),
          (b"x-request-id".to_vec(), None),
        ],
        ..FakeTracer::default()
      });
      crate::downstream::scoped(&mut d, || {
        assert_eq!(
          text(&c.on_downstream_data(REQUEST, false)),
          ["CONNECT1:backend"]
        );
        c.on_upstream_host(1, host());
        let up = text(&c.on_upstream_ready(1)).concat();
        assert!(up.contains("\r\nx-started: 1\r\n"), "{up}");
        assert!(up.contains("\r\nx-b3: ctx\r\n"), "{up}");
        assert!(!up.contains("x-request-id"), "{up}");
        assert_eq!(up.matches("GET /p HTTP/1.1").count(), 1, "{up}");
        c.on_upstream_data(1, OK, false);
      });
      assert_eq!(
        calls(&d),
        [
          "start 1 /p Sampling",
          "operation 1 op",
          "inject 1 /p upstream=Some(1)",
          "tag 1 http.url=http://h/p",
          "tag 1 http.method=GET",
          "tag 1 downstream_cluster=-",
          "tag 1 user_agent=-",
          "tag 1 http.protocol=HTTP/1.1",
          "tag 1 request_size=0",
          "tag 1 response_size=0",
          "tag 1 component=proxy",
          "tag 1 upstream_cluster=backend",
          "tag 1 upstream_cluster.name=backend",
          "tag 1 http.status_code=200",
          "tag 1 response_flags=-",
          "finish 1"
        ]
      );
      assert!(d.tracer.unwrap().open.is_empty());
    }

    #[test]
    fn upstream_requests_have_spans_of_their_own() {
      let mut c = spanned(route_to("backend"), |t| t.spawn_upstream_span = true);
      let mut d = with_tracer(FakeTracer {
        inject_changes: vec![(b"x-b3".to_vec(), Some(b"ctx".to_vec()))],
        ..FakeTracer::default()
      });
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        let up = text(&c.on_upstream_ready(1)).concat();
        assert!(up.contains("\r\nx-b3: ctx\r\n"), "{up}");
        c.on_upstream_data(
          1,
          b"HTTP/1.1 200 OK\r\ngrpc-status: 0\r\ncontent-length: 0\r\n\r\n",
          false,
        );
      });
      let calls = calls(&d);
      assert_eq!(
        calls[.. 14],
        [
          "start 1 /p spawn Sampling",
          "child 2 of 1 \"router backend egress\" spawn",
          "inject 2 /p upstream=Some(1)",
          "tag 2 grpc.status_code=0",
          "tag 2 http.protocol=HTTP/1.1",
          "tag 2 upstream_address=10.0.0.1:80",
          "tag 2 peer.address=10.0.0.1:80",
          "tag 2 component=proxy",
          "tag 2 upstream_cluster=backend",
          "tag 2 upstream_cluster.name=backend",
          "tag 2 http.status_code=200",
          "tag 2 response_flags=-",
          "finish 2",
          "tag 1 guid:x-request-id=12345678-1234-9234-1234-123456789012",
        ],
        "{calls:#?}"
      );
      // The response's status is the stream's too.
      assert_eq!(
        calls[calls.len() - 2 ..],
        ["tag 1 grpc.status_code=0", "finish 1"]
      );
      assert!(d.tracer.unwrap().open.is_empty());
    }

    #[test]
    fn the_context_stays_out_of_requests_that_do_not_propagate_it() {
      let mut c = spanned(route_to("backend"), |t| {
        t.spawn_upstream_span = true;
        t.no_context_propagation = true;
      });
      let mut d = with_tracer(FakeTracer {
        inject_changes: vec![(b"x-b3".to_vec(), Some(b"ctx".to_vec()))],
        ..FakeTracer::default()
      });
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        let up = text(&c.on_upstream_ready(1)).concat();
        assert!(!up.contains("x-b3"), "{up}");
        c.on_upstream_data(1, OK, false);
      });
      let calls = calls(&d);
      assert!(calls.iter().any(|c| c.starts_with("child 2")), "{calls:?}");
      assert!(!calls.iter().any(|c| c.starts_with("inject")), "{calls:?}");
    }

    #[test]
    fn a_failed_try_and_its_retry_have_a_span_each() {
      let rc = retry_routes("connect-failure", |_| {});
      let mut c = spanned(rc, |t| t.spawn_upstream_span = true);
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        c.on_upstream_failure(1, UpstreamFailure::RemoteConnectionFailure, "");
        assert_eq!(text(&c.on_timer(2)), ["CONNECT2:backend"]);
        c.on_upstream_host(2, host());
        c.on_upstream_ready(2);
        c.on_upstream_data(2, OK, false);
      });
      let calls = calls(&d);
      let of = |span: &str| -> Vec<&str> {
        calls
          .iter()
          .map(String::as_str)
          .filter(|c| c.split(' ').nth(1) == Some(span))
          .collect()
      };
      assert_eq!(
        of("2"),
        [
          "child 2 of 1 \"router backend egress\" spawn",
          "inject 2 /p upstream=Some(1)",
          "tag 2 error=true",
          "tag 2 error.reason=remote connection failure",
          "tag 2 http.protocol=-",
          "tag 2 upstream_address=10.0.0.1:80",
          "tag 2 peer.address=10.0.0.1:80",
          "tag 2 component=proxy",
          "tag 2 upstream_cluster=backend",
          "tag 2 upstream_cluster.name=backend",
          "tag 2 http.status_code=0",
          "tag 2 response_flags=UF",
          "tag 2 error=true",
          "finish 2"
        ],
        "{calls:#?}"
      );
      assert_eq!(
        of("3")[.. 4],
        [
          "child 3 of 1 \"router backend egress\" spawn",
          "tag 3 retry.count=1",
          "inject 3 /p upstream=Some(2)",
          "tag 3 http.protocol=HTTP/1.1",
        ],
        "{calls:#?}"
      );
      assert!(d.tracer.unwrap().open.is_empty());
    }

    #[test]
    fn a_try_the_router_lets_go_of_is_canceled() {
      let mut c = spanned(route_to("backend"), |t| t.spawn_upstream_span = true);
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        c.on_upstream_ready(1);
        c.on_close_event(false);
      });
      let calls = calls(&d);
      assert!(
        calls.contains(&"tag 2 canceled=true".to_string()),
        "{calls:#?}"
      );
      assert!(
        !calls.contains(&"tag 2 error.reason".to_string()),
        "{calls:#?}"
      );
      assert!(calls.contains(&"finish 2".to_string()), "{calls:#?}");
      assert_eq!(calls.last().unwrap(), "finish 1", "{calls:#?}");
      assert!(calls.contains(&"tag 1 http.status_code=0".to_string()));
      assert!(d.tracer.unwrap().open.is_empty());
    }

    #[test]
    fn an_upstream_reset_says_why_in_the_span_of_its_try() {
      let mut c = spanned(route_to("backend"), |t| t.spawn_upstream_span = true);
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        c.on_upstream_ready(1);
        c.on_upstream_close(1);
      });
      let calls = calls(&d);
      let at = calls.iter().position(|c| c == "tag 2 error=true").unwrap();
      assert_eq!(calls[at + 1], "tag 2 error.reason=connection termination");
      assert!(
        !calls.contains(&"tag 2 canceled=true".to_string()),
        "{calls:#?}"
      );
      assert!(calls.contains(&"tag 1 http.status_code=503".to_string()));
    }

    #[test]
    fn without_a_span_of_the_tracer_the_request_is_not_decorated() {
      let mut c = spanned(decorated(true), |t| t.spawn_upstream_span = true);
      let mut d = with_tracer(FakeTracer {
        no_span: true,
        ..FakeTracer::default()
      });
      let mut down = Vec::new();
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        c.on_upstream_ready(1);
        down = text(&c.on_upstream_data(1, DECORATED, false));
      });
      assert_eq!(calls(&d), ["start none"]);
      assert!(down.concat().contains("upstream-op"), "{down:?}");
    }

    #[test]
    fn a_route_change_refreshes_the_spans_sampling_and_tags() {
      use envoy_types::pb::envoy::config::route::v3::Tracing;
      use envoy_types::pb::envoy::r#type::tracing::v3::custom_tag::{Literal, Type};
      use envoy_types::pb::envoy::r#type::tracing::v3::CustomTag;
      let mut rc = route_to("backend");
      rc.virtual_hosts[0].routes[0].tracing = Some(crate::with(|t: &mut Tracing| {
        t.operation = "route %REQ(:method)%".to_string();
        t.custom_tags = vec![crate::with(|c: &mut CustomTag| {
          c.tag = "of".to_string();
          c.r#type = Some(Type::Literal(crate::with(|l: &mut Literal| {
            l.value = "route".to_string();
          })));
        })];
      }));
      let mut c = spanned(rc, |t| {
        t.tags = crate::tracing::SpanTags::new(&[], "hcm", "").unwrap();
      });
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        c.on_upstream_host(1, host());
        c.on_upstream_ready(1);
        c.on_upstream_data(1, OK, false);
      });
      let calls = calls(&d);
      let n = calls.len();
      assert_eq!(
        calls[n - 3 ..],
        ["tag 1 of=route", "operation 1 route GET", "finish 1"],
        "{calls:#?}"
      );
    }

    #[test]
    fn formats_read_the_ids_of_the_span() {
      let format = crate::format::Format::parse("%TRACE_ID%/%SPAN_ID%", false).unwrap();
      let mut c = spanned(route_to("backend"), |_| {});
      let mut d = with_tracer(FakeTracer::default());
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(REQUEST, false);
        let state = c.stream.as_ref().unwrap().chain.state();
        let info = state.route_info();
        let ctx = crate::format::Context {
          request_headers: None,
          request_trailers: None,
          response_headers: None,
          response_trailers: None,
          local_reply_body: &[],
          info: &info,
        };
        assert_eq!(format.format(&ctx), b"trace-of-1/span-1");
      });
      // Without a span, as with the null tracer, there are none.
      let (mut c, _) = connection(Behavior::Pass);
      c.on_downstream_data(REQUEST, false);
      let state = c.stream.as_ref().unwrap().chain.state();
      let info = state.route_info();
      let ctx = crate::format::Context {
        request_headers: None,
        request_trailers: None,
        response_headers: None,
        response_trailers: None,
        local_reply_body: &[],
        info: &info,
      };
      assert_eq!(format.format(&ctx), b"-/-");
    }

    #[test]
    fn responses_charge_the_trace_reason() {
      let mut c = traced(route_to("backend"), false, true);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        round_trip(&mut c, "x-client-trace-id: c\r\n", OK);
        let up = send(
          &mut c,
          b"GET / HTTP/1.1\r\nhost: h\r\nx-request-id: zzz\r\n\r\n",
          2,
        );
        assert!(up.concat().contains("x-request-id: zzz"), "{up:?}");
        c.on_upstream_data(2, OK, false);
      });
      let stats = tally(&mut d);
      assert_eq!(stats.get("tracing.client_enabled"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("tracing.not_traceable"), Some(&1), "{stats:?}");
      assert_eq!(stats.get("tracing.random_sampling"), None, "{stats:?}");

      let mut c = traced(route_to("backend"), false, false);
      let mut d = crate::downstream::tests::FakeConnection::default();
      crate::downstream::scoped(&mut d, || {
        round_trip(&mut c, "", OK);
      });
      let stats = tally(&mut d);
      assert!(
        !stats.keys().any(|k| k.starts_with("tracing.")),
        "{stats:?}"
      );
    }
  }

  mod upstream_http2 {
    use super::*;
    use crate::codec::http2::{Http2Event, Http2Server};
    use crate::downstream::tests::FakeConnection;

    fn http2_backend() -> FakeConnection {
      FakeConnection {
        http2_clusters: vec!["backend".to_string()],
        ..FakeConnection::default()
      }
    }

    fn upstream_bytes(actions: &[Action], id: UpstreamId) -> Vec<u8> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::Upstream { id: i, bytes } if *i == id => Some(bytes.to_vec()),
          _ => None,
        })
        .flatten()
        .collect()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
      let mut h = HeaderMap::new();
      for (k, v) in pairs {
        h.add(k.as_bytes(), v.as_bytes());
      }
      h
    }

    /// Sends `request` to the HTTP/2 cluster, and gives the upstream server what came on the
    /// ready connection 1.
    fn forward(c: &mut Connection, d: &mut FakeConnection, request: &[u8]) -> Http2Server {
      let a = crate::downstream::scoped(d, || c.on_downstream_data(request, false));
      assert_eq!(text(&a), ["CONNECT1:backend"]);
      let a = crate::downstream::scoped(d, || c.on_upstream_ready(1));
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&upstream_bytes(&a, 1), false);
      server
    }

    fn events(server: &mut Http2Server) -> Vec<Http2Event> {
      std::iter::from_fn(|| server.poll()).collect()
    }

    /// The downstream read disables the actions carry out, and the backup stats they charge.
    fn backups(actions: &[Action]) -> Vec<String> {
      actions
        .iter()
        .filter_map(|a| match a {
          Action::DownstreamReadDisable(true) => Some("DISABLE".to_string()),
          Action::DownstreamReadDisable(false) => Some("ENABLE".to_string()),
          Action::RouterStat(RouterStat::Cluster { cluster, stat })
            if matches!(
              stat,
              ClusterStat::FlowControlBackedUp | ClusterStat::FlowControlDrained
            ) =>
          {
            Some(format!("{cluster}:{stat:?}"))
          },
          _ => None,
        })
        .collect()
    }

    /// A request body the HTTP/2 upstream's windows hold back stops reads from the client once
    /// more than the initial stream window waits, and lets them go on once half of that is left,
    /// as the pending data of a stream of Envoy's codec does.
    #[test]
    fn a_request_body_backed_up_on_the_upstreams_windows_stops_reads_until_half_of_it_goes() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let limit = Http2Settings::default().initial_stream_window_size as usize;
      let head = format!(
        "POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {}\r\n\r\n",
        limit + 1
      );
      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(head.as_bytes(), false));
      assert_eq!(text(&a), ["CONNECT1:backend"]);
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(1));
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&upstream_bytes(&a, 1), false);
      let body = vec![b'a'; limit + 1];
      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(&body, false));
      assert_eq!(
        backups(&a),
        ["backend:FlowControlBackedUp", "DISABLE"],
        "all but the default window waits"
      );
      // The server's settings and window let all but a byte go.
      let read = server.take_output();
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_data(1, &read, false));
      assert_eq!(backups(&a), ["backend:FlowControlDrained", "ENABLE"]);
    }

    /// A mirror's request body the HTTP/2 upstream's windows hold back stops reads from the client
    /// as a try's does, until the request ends.
    #[test]
    fn a_mirrors_request_body_backed_up_on_its_windows_stops_reads_while_it_streams() {
      let limit = Http2Settings::default().initial_stream_window_size as usize;
      let mirror = |end: bool| {
        let (mut c, mut d) = mirrored_to_http2();
        let length = limit + 1 + usize::from(!end);
        let head = format!("POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {length}\r\n\r\n");
        let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(head.as_bytes(), false));
        assert_eq!(text(&a), ["CONNECT1:backend", "CONNECT2:mirror"]);
        crate::downstream::scoped(&mut d, || c.on_upstream_ready(1));
        let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(2));
        let mut server = Http2Server::new(&Http2Settings::default());
        server.dispatch(&upstream_bytes(&a, 2), false);
        let body = vec![b'a'; limit + 1];
        let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(&body, false));
        (c, d, server, backups(&a))
      };
      let (mut c, mut d, mut server, backed_up) = mirror(false);
      assert_eq!(backed_up, ["mirror:FlowControlBackedUp", "DISABLE"]);
      let read = server.take_output();
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_data(2, &read, false));
      assert_eq!(backups(&a), ["mirror:FlowControlDrained", "ENABLE"]);

      let (mut c, mut d, mut server, backed_up) = mirror(true);
      assert_eq!(
        backed_up,
        ["mirror:FlowControlBackedUp", "DISABLE", "ENABLE"],
        "the end of an HTTP/1 request comes after its body"
      );
      let read = server.take_output();
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_data(2, &read, false));
      assert_eq!(backups(&a), ["mirror:FlowControlDrained"]);
    }

    #[test]
    fn a_request_goes_to_an_http2_cluster_over_http2() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(
        &mut c,
        &mut d,
        b"POST /a?b=1 HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\nx-a: 1\r\n\r\nhi",
      );
      assert!(c.stream.as_ref().unwrap().chain.state().info.upstream_http2);
      assert_eq!(
        events(&mut server),
        [
          Http2Event::Headers {
            stream: 1,
            // In the order of the request's map, as Envoy's codec sends them.
            headers: headers(&[
              (":authority", "h"),
              (":path", "/a?b=1"),
              (":method", "POST"),
              (":scheme", "http"),
              ("content-length", "2"),
              ("x-a", "1"),
              ("x-forwarded-proto", "http"),
              ("x-request-id", "RID"),
              ("x-envoy-expected-rq-timeout-ms", "15000"),
            ]),
            end_stream: false,
          },
          // The body and its end come apart, as the downstream codec decodes them.
          Http2Event::Data {
            stream: 1,
            data: b"hi".to_vec().into(),
            end_stream: false,
            more: false,
          },
          Http2Event::Data {
            stream: 1,
            data: Body::default(),
            end_stream: true,
            more: false,
          },
        ]
      );
      server.encode_headers(1, &headers(&[(":status", "200"), ("x-r", "1")]), false);
      server.encode_data(1, b"ok", false);
      server.encode_trailers(1, &headers(&[("x-t", "2")]));
      // Envoy lends what it read, which the body piece is.
      let read = server.take_output();
      let source = crate::body::ReadSource::Upstream(1);
      d.read = Some((source, vec![(read.as_ptr() as usize, read.len())]));
      let a = crate::downstream::scoped(&mut d, || {
        crate::body::lend(source, &[(read.as_ptr(), read.len())], || {
          c.on_upstream_data(1, &read, false)
        })
      });
      let t = text(&a);
      // The client acknowledges the server's settings first.
      assert!(t[0].starts_with("UP1:"), "{t:?}");
      assert!(
        t[1].starts_with("DOWN:HTTP/1.1 200 OK\r\nx-r: 1\r\n"),
        "{t:?}"
      );
      // The body piece the codec read goes down as it is, between its framing.
      assert!(
        t.concat().contains("2\r\nDOWN:okDOWN:\r\nDOWN:0\r\n\r\n"),
        "{t:?}"
      );
      // The connection goes back to the pool with its session.
      assert_eq!(t.last().map(String::as_str), Some("PARK1"));
    }

    #[test]
    fn a_request_to_an_auto_config_cluster_goes_over_the_version_its_connection_negotiated() {
      const REQUEST: &[u8] =
        b"POST /a HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\nx-a: 1\r\n\r\nhi";
      // What a request to a cluster of one version writes once the connection is ready.
      let written = |d: &mut FakeConnection, negotiated: Option<bool>| {
        let (mut c, _) = connection(Behavior::Pass);
        let a = crate::downstream::scoped(d, || c.on_downstream_data(REQUEST, false));
        assert_eq!(text(&a), ["CONNECT1:backend"]);
        let alpn = a.iter().find_map(|a| match a {
          Action::UpstreamConnect { options, .. } => options.alpn,
          _ => None,
        });
        assert_eq!(c.upstream_auto(1), negotiated.is_some());
        if let Some(http2) = negotiated {
          c.settle_upstream(1, http2);
          assert!(!c.upstream_auto(1));
        }
        let a = crate::downstream::scoped(d, || c.on_upstream_ready(1));
        let http2 = c.stream.as_ref().unwrap().chain.state().info.upstream_http2;
        (alpn, http2, upstream_bytes(&a, 1))
      };
      let auto = || FakeConnection {
        auto_clusters: vec!["backend".to_string()],
        ..FakeConnection::default()
      };
      let (alpn, http2, h2) = written(&mut http2_backend(), None);
      assert_eq!((alpn, http2), (Some("h2"), true));
      assert_eq!(
        written(&mut auto(), Some(true)),
        (Some("h2,http/1.1"), true, h2)
      );
      let (alpn, http2, h1) = written(&mut FakeConnection::default(), None);
      assert_eq!((alpn, http2), (Some("http/1.1"), false));
      assert!(
        h1.ends_with(b"\r\n\r\nhi"),
        "{:?}",
        String::from_utf8_lossy(&h1)
      );
      assert_eq!(
        written(&mut auto(), Some(false)),
        (Some("h2,http/1.1"), false, h1)
      );
    }

    #[test]
    fn an_auto_config_try_whose_connection_negotiated_http11_gets_its_response() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = FakeConnection {
        auto_clusters: vec!["backend".to_string()],
        ..FakeConnection::default()
      };
      crate::downstream::scoped(&mut d, || {
        let a = c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
        assert_eq!(text(&a), ["CONNECT1:backend"]);
        c.settle_upstream(1, false);
        let a = c.on_upstream_ready(1);
        assert!(upstream_bytes(&a, 1).starts_with(b"GET / HTTP/1.1\r\n"));
        let a = c.on_upstream_data(1, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
        let t = text(&a);
        assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
        assert!(t[0].ends_with("\r\n\r\nok"), "{t:?}");
        // The HTTP/1.1 connection goes back to the pool as one would for an HTTP/1.1 cluster.
        assert_eq!(t[1 ..], ["RELEASE1"]);
      });
    }

    #[test]
    fn every_buffer_a_request_to_an_http2_cluster_takes_comes_back() {
      let before = crate::spare::buffers_out();
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut actions = crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false)
      });
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(1));
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&upstream_bytes(&a, 1), false);
      actions.extend(a);
      assert_eq!(events(&mut server).len(), 1);
      server.encode_headers(1, &headers(&[(":status", "200")]), true);
      let read = server.take_output();
      actions.extend(crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &read, false)
      }));
      assert!(
        text(&actions)
          .iter()
          .any(|t| t.starts_with("DOWN:HTTP/1.1 200 OK")),
        "{:?}",
        text(&actions)
      );
      // Envoy copies the writes of the module's own bytes, whose buffers go back to the worker.
      for action in actions {
        if let Action::Downstream(Body::Owned(bytes))
        | Action::Upstream {
          bytes: Body::Owned(bytes),
          ..
        } = action
        {
          crate::spare::keep_buffer(bytes);
        }
      }
      drop((c, server, read));
      assert_eq!(crate::spare::buffers_out(), before);
    }

    #[test]
    fn a_request_body_goes_to_an_http2_cluster_as_the_piece_it_was_read_in() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(
        &mut c,
        &mut d,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 8\r\n\r\n",
      );
      assert_eq!(events(&mut server).len(), 1);
      // Envoy lends what it read, which the body piece is.
      let read: &'static [u8] = b"abcdefgh";
      let source = crate::body::ReadSource::Downstream;
      d.read = Some((source, vec![(read.as_ptr() as usize, read.len())]));
      let a = crate::downstream::scoped(&mut d, || {
        crate::body::lend(source, &[(read.as_ptr(), read.len())], || {
          c.on_downstream_data(read, false)
        })
      });
      assert!(
        a.iter()
          .any(|a| matches!(a, Action::Upstream { id: 1, bytes }
          if bytes.parts().any(|p| std::ptr::eq(p.as_ptr(), read.as_ptr())
            && p.len() == read.len()))),
        "{:?}",
        text(&a)
      );
      server.dispatch(&upstream_bytes(&a, 1), false);
      let data: Vec<u8> = events(&mut server)
        .into_iter()
        .filter_map(|e| match e {
          Http2Event::Data { data, .. } => Some(data.into_vec()),
          _ => None,
        })
        .flatten()
        .collect();
      assert_eq!(data, read);
    }

    /// Answers the one request on stream `stream` with a 200, and gives what the client did.
    fn answer(
      c: &mut Connection,
      d: &mut FakeConnection,
      server: &mut Http2Server,
      id: UpstreamId,
      stream: StreamId,
    ) -> Vec<String> {
      server.encode_headers(stream, &headers(&[(":status", "200")]), true);
      let a = crate::downstream::scoped(d, || c.on_upstream_data(id, &server.take_output(), false));
      text(&a)
    }

    fn mirrored_to_http2() -> (Connection, FakeConnection) {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (c, _) = connection_with_routes(Behavior::Pass, rc);
      let d = FakeConnection {
        http2_clusters: vec!["mirror".to_string()],
        ..FakeConnection::default()
      };
      (c, d)
    }

    const GRPC: &[u8] =
      b"POST /s/m HTTP/1.1\r\nhost: h\r\ncontent-type: application/grpc\r\ncontent-length: 2\r\n\r\nhi";

    #[test]
    fn a_grpc_mirror_goes_to_an_http2_cluster_over_http2_and_is_pooled() {
      let (mut c, mut d) = mirrored_to_http2();
      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(GRPC, false));
      assert_eq!(text(&a), ["CONNECT1:backend", "CONNECT2:mirror"]);
      assert!(c.upstream_http2(2));
      assert!(!c.upstream_http2(1));
      crate::downstream::scoped(&mut d, || c.on_upstream_pending(1));
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(2));
      let up = upstream_bytes(&a, 2);
      assert!(up.starts_with(b"PRI * HTTP/2.0"), "{up:?}");
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&up, false);
      let e = events(&mut server);
      match &e[0] {
        Http2Event::Headers {
          stream: 1,
          headers: h,
          end_stream: false,
        } => {
          assert_eq!(h.get(b":authority"), Some(&b"h-shadow"[..]), "{h:?}");
          assert_eq!(h.get(b":path"), Some(&b"/s/m"[..]), "{h:?}");
        },
        other => panic!("{other:?}"),
      }
      assert!(
        e[1 ..]
          .iter()
          .any(|e| matches!(e, Http2Event::Data { data, .. } if data == b"hi")),
        "{e:?}"
      );
      assert!(
        matches!(
          e.last(),
          Some(Http2Event::Data {
            end_stream: true,
            ..
          })
        ),
        "{e:?}"
      );
      server.encode_headers(1, &headers(&[(":status", "200")]), false);
      server.encode_data(1, b"dropped", true);
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(2, &server.take_output(), false)
      }));
      assert!(
        t[0].starts_with("UP2:"),
        "the client acknowledges the settings: {t:?}"
      );
      assert!(!t.iter().any(|t| t.starts_with("DOWN:")), "{t:?}");
      assert_eq!(t.last().map(String::as_str), Some("PARK2"), "{t:?}");
      assert!(c.take_parked(2).is_some());
      assert!(!c.upstream_http2(2));
    }

    #[test]
    fn a_mirror_over_http2_is_logged_with_its_protocol() {
      use super::access_logs::{config_with, lines};
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let sink = Arc::new(Mutex::new(Vec::new()));
      let config = config_with(None, "%UPSTREAM_CLUSTER% %PROTOCOL% %UPSTREAM_PROTOCOL%\n");
      let settings = Settings {
        upstream_logs: vec![Arc::new(
          AccessLog::with_sink(&config, sink.clone()).unwrap(),
        )],
        ..test_settings()
      };
      let (mut c, _) = connection_with_settings(Behavior::Pass, rc, settings);
      let mut d = FakeConnection {
        http2_clusters: vec!["mirror".to_string()],
        ..FakeConnection::default()
      };
      crate::downstream::scoped(&mut d, || c.on_downstream_data(GET, false));
      crate::downstream::scoped(&mut d, || c.on_upstream_pending(1));
      crate::downstream::scoped(&mut d, || c.on_upstream_host(2, host_id(2)));
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(2));
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&upstream_bytes(&a, 2), false);
      events(&mut server);
      server.encode_headers(1, &headers(&[(":status", "200")]), true);
      crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(2, &server.take_output(), false)
      });
      assert_eq!(lines(&sink), ["mirror HTTP/2 HTTP/2"]);
    }

    #[test]
    fn a_mirror_resumes_the_session_of_a_pooled_connection() {
      let (mut c, mut d) = mirrored_to_http2();
      crate::downstream::scoped(&mut d, || c.on_downstream_data(GRPC, false));
      crate::downstream::scoped(&mut d, || c.on_upstream_pending(1));
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(2));
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&upstream_bytes(&a, 2), false);
      events(&mut server);
      server.encode_headers(1, &headers(&[(":status", "200")]), true);
      crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(2, &server.take_output(), false)
      });
      let session = c.take_parked(2).expect("parked");
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(1));
      assert!(!upstream_bytes(&a, 1).is_empty());
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_data(1, OK, false));
      assert!(
        text(&a)[0].starts_with("DOWN:HTTP/1.1 200 OK"),
        "{:?}",
        text(&a)
      );

      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(GRPC, false));
      assert_eq!(text(&a), ["CONNECT3:backend", "CONNECT4:mirror"]);
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready_with(4, Some(session)));
      let up = upstream_bytes(&a, 4);
      assert!(!up.starts_with(b"PRI * HTTP/2.0"), "no new preface");
      server.dispatch(&up, false);
      assert!(
        matches!(
          events(&mut server).first(),
          Some(Http2Event::Headers { stream: 3, .. })
        ),
        "the mirror goes on the session's next stream"
      );
    }

    #[test]
    fn a_mirror_is_http2_only_when_grpc_to_a_cluster_using_the_downstream_protocol() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      let rc = routes_with(|a| {
        a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
          p.cluster = "mirror".to_string()
        })];
      });
      let (mut c, _) = connection_with_routes(Behavior::Pass, rc);
      let mut d = FakeConnection {
        downstream_protocol_clusters: vec!["mirror".to_string()],
        ..FakeConnection::default()
      };
      crate::downstream::scoped(&mut d, || c.on_downstream_data(GET, false));
      assert!(!c.upstream_http2(2));
      crate::downstream::scoped(&mut d, || c.on_upstream_pending(1));
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_ready(2)
      }));
      assert!(
        t[0].starts_with("UP2:GET / HTTP/1.1\r\nhost: h-shadow\r\n"),
        "{t:?}"
      );
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(2, OK, false)
      }));
      assert_eq!(t, ["RELEASE2"]);

      crate::downstream::scoped(&mut d, || c.on_upstream_ready(1));
      crate::downstream::scoped(&mut d, || c.on_upstream_data(1, OK, false));
      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(GRPC, false));
      assert_eq!(text(&a), ["CONNECT3:backend", "CONNECT4:mirror"]);
      assert!(c.upstream_http2(4));
    }

    #[test]
    fn a_mirror_the_http2_upstream_resets_is_not_pooled() {
      let (mut c, mut d) = mirrored_to_http2();
      crate::downstream::scoped(&mut d, || c.on_downstream_data(GRPC, false));
      crate::downstream::scoped(&mut d, || c.on_upstream_pending(1));
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(2));
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&upstream_bytes(&a, 2), false);
      events(&mut server);
      server.reset(1);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(2, &server.take_output(), false)
      });
      let codes: Vec<u32> = a
        .iter()
        .filter_map(|a| match a {
          Action::RouterStat(RouterStat::Code { status, .. }) => Some(*status),
          _ => None,
        })
        .collect();
      assert_eq!(codes, [503], "a reset is charged as the router's reply");
      let t = text(&a);
      assert!(!t.iter().any(|t| t.starts_with("PARK")), "{t:?}");
      assert!(c.take_parked(2).is_none());
    }

    const CALLOUT: &[u8] = b"GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\n\r\n";

    fn calling_out_to_http2(
      d: &mut FakeConnection,
    ) -> (Connection, Arc<Mutex<Vec<String>>>, Http2Server) {
      let (mut c, log) = connection(Behavior::Callout);
      let a = crate::downstream::scoped(d, || c.on_downstream_data(CALLOUT, false));
      assert_eq!(text(&a), ["CONNECT1:auth"]);
      assert!(c.upstream_http2(1));
      let a = crate::downstream::scoped(d, || c.on_upstream_ready(1));
      let up = upstream_bytes(&a, 1);
      assert!(up.starts_with(b"PRI * HTTP/2.0"), "{up:?}");
      let mut server = Http2Server::new(&Http2Settings::default());
      server.dispatch(&up, false);
      (c, log, server)
    }

    fn auth_http2() -> FakeConnection {
      FakeConnection {
        http2_clusters: vec!["auth".to_string()],
        ..FakeConnection::default()
      }
    }

    #[test]
    fn a_callout_goes_to_an_http2_cluster_over_http2_and_is_pooled() {
      let mut d = auth_http2();
      let (mut c, log, mut server) = calling_out_to_http2(&mut d);
      assert_eq!(
        events(&mut server),
        [Http2Event::Headers {
          stream: 1,
          headers: headers(&[
            (":method", "GET"),
            (":authority", "auth"),
            (":path", "/check"),
            (":scheme", "http"),
            ("x-envoy-internal", "true"),
          ]),
          end_stream: true,
        }]
      );
      server.encode_headers(1, &headers(&[(":status", "200")]), false);
      server.encode_data(1, b"ok", true);
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      }));
      assert!(
        t[0].starts_with("UP1:"),
        "the client acknowledges the settings: {t:?}"
      );
      assert_eq!(t[1 ..], ["PARK1", "CONNECT2:backend"], "{t:?}");
      let done: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("callout_done"))
        .cloned()
        .collect();
      assert_eq!(done, ["callout_done(1, 200 ok)"]);
      assert!(c.take_parked(1).is_some());
      assert!(!c.upstream_http2(1));
    }

    #[test]
    fn a_callout_or_mirror_to_an_auto_config_cluster_goes_over_the_version_negotiated() {
      use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
      // What a callout to `auth`, or a mirror to `mirror`, writes once its connection is ready,
      // with its ALPN offer.
      let written =
        |clusters: (Vec<String>, Vec<String>), negotiated: Option<bool>, mirror: bool| {
          let mut d = FakeConnection {
            http2_clusters: clusters.0,
            auto_clusters: clusters.1,
            ..FakeConnection::default()
          };
          let (mut c, request, id) = if mirror {
            let rc = routes_with(|a| {
              a.request_mirror_policies = vec![crate::with(|p: &mut RequestMirrorPolicy| {
                p.cluster = "mirror".to_string()
              })];
            });
            (connection_with_routes(Behavior::Pass, rc).0, GRPC, 2)
          } else {
            (connection(Behavior::Callout).0, CALLOUT, 1)
          };
          let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(request, false));
          let alpn = a.iter().find_map(|a| match a {
            Action::UpstreamConnect { id: i, options, .. } if *i == id => options.alpn,
            _ => None,
          });
          assert_eq!(c.upstream_auto(id), negotiated.is_some());
          if let Some(http2) = negotiated {
            c.settle_upstream(id, http2);
          }
          let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(id));
          (alpn, upstream_bytes(&a, id))
        };
      for (mirror, name) in [(false, "auth"), (true, "mirror")] {
        let one = || vec![name.to_string()];
        let (alpn, h2) = written((one(), vec![]), None, mirror);
        assert_eq!(alpn, Some("h2"));
        assert!(h2.starts_with(b"PRI * HTTP/2.0"), "{h2:?}");
        assert_eq!(
          written((vec![], one()), Some(true), mirror),
          (Some("h2,http/1.1"), h2)
        );
        let (alpn, h1) = written((vec![], vec![]), None, mirror);
        assert_eq!(alpn, Some("http/1.1"));
        assert!(!h1.is_empty());
        assert_eq!(
          written((vec![], one()), Some(false), mirror),
          (Some("h2,http/1.1"), h1)
        );
      }
    }

    #[test]
    fn a_callout_whose_connection_backs_up_charges_the_flow_control_stats() {
      let stats = |a: &[Action]| -> Vec<String> {
        a.iter()
          .filter_map(|a| match a {
            Action::RouterStat(RouterStat::Cluster { cluster, stat })
              if matches!(
                stat,
                ClusterStat::FlowControlBackedUp | ClusterStat::FlowControlDrained
              ) =>
            {
              Some(format!("{cluster}:{stat:?}"))
            },
            Action::DownstreamReadDisable(d) => Some(format!("READ_DISABLE:{d}")),
            _ => None,
          })
          .collect()
      };
      let mut d = FakeConnection::default();
      let (mut c, _) = connection(Behavior::Callout);
      crate::downstream::scoped(&mut d, || {
        assert_eq!(
          text(&c.on_downstream_data(CALLOUT, false)),
          ["CONNECT1:auth"]
        );
        c.on_upstream_ready(1);
        let backed_up = ["auth:FlowControlBackedUp"];
        assert_eq!(stats(&c.on_upstream_watermark(1, true)), backed_up);
        assert_eq!(stats(&c.on_upstream_watermark(1, true)), backed_up);
        let drained = ["auth:FlowControlDrained"];
        assert_eq!(stats(&c.on_upstream_watermark(1, false)), drained);
        // The callout's end undoes the backup left, as `UpstreamRequest::cleanUp` does.
        assert_eq!(stats(&c.on_upstream_data(1, OK, false)), drained);
        assert!(stats(&c.on_upstream_watermark(1, false)).is_empty());
      });
    }

    #[test]
    fn a_callout_resumes_the_session_of_a_pooled_connection() {
      let mut d = auth_http2();
      let (mut c, _, mut server) = calling_out_to_http2(&mut d);
      events(&mut server);
      server.encode_headers(1, &headers(&[(":status", "200")]), true);
      crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      let session = c.take_parked(1).expect("parked");
      crate::downstream::scoped(&mut d, || c.on_upstream_ready(2));
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(2, OK, false)
      }));
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK"), "{t:?}");

      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(CALLOUT, false));
      assert_eq!(text(&a), ["CONNECT3:auth"]);
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready_with(3, Some(session)));
      let up = upstream_bytes(&a, 3);
      assert!(!up.starts_with(b"PRI * HTTP/2.0"), "no new preface");
      server.dispatch(&up, false);
      assert!(
        matches!(
          &events(&mut server)[..],
          [Http2Event::Headers {
            stream: 3,
            end_stream: true,
            ..
          }]
        ),
        "the callout goes on the session's next stream"
      );
    }

    #[test]
    fn a_callout_the_http2_upstream_resets_keeps_its_connection() {
      let mut d = auth_http2();
      let (mut c, log, mut server) = calling_out_to_http2(&mut d);
      events(&mut server);
      server.reset(1);
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      }));
      assert!(t.contains(&"PARK1".to_string()), "{t:?}");
      assert!(!t.contains(&"UPCLOSE1".to_string()), "{t:?}");
      assert!(c.take_parked(1).is_some());
      assert!(
        log.lock().unwrap().iter().any(|l| l
          == "callout_done(1, 503 upstream connect error or disconnect/reset before headers. \
              reset reason: remote reset)"),
        "{:?}",
        log.lock().unwrap()
      );
    }

    #[test]
    fn a_callout_is_http2_only_when_grpc_to_a_cluster_using_the_downstream_protocol() {
      let mut d = FakeConnection {
        downstream_protocol_clusters: vec!["auth".to_string()],
        ..FakeConnection::default()
      };
      let (mut c, _) = connection(Behavior::Callout);
      crate::downstream::scoped(&mut d, || c.on_downstream_data(CALLOUT, false));
      assert!(!c.upstream_http2(1));
      let t = text(&crate::downstream::scoped(&mut d, || {
        c.on_upstream_ready(1)
      }));
      assert_eq!(
        t,
        ["UP1:GET /check HTTP/1.1\r\nhost: auth\r\nx-envoy-internal: true\r\n\r\n"]
      );

      let (mut c, _) = connection(Behavior::Callout);
      crate::downstream::scoped(&mut d, || {
        c.on_downstream_data(
          b"GET / HTTP/1.1\r\nhost: h\r\nx-callout: /check\r\nx-callout-grpc: 1\r\n\r\n",
          false,
        )
      });
      assert!(c.upstream_http2(1));
    }

    #[test]
    fn the_next_request_resumes_the_session_of_a_pooled_connection() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      assert_eq!(events(&mut server).len(), 1);
      let t = answer(&mut c, &mut d, &mut server, 1, 1);
      assert_eq!(t.last().map(String::as_str), Some("PARK1"), "{t:?}");
      let session = c
        .take_parked(1)
        .expect("the session goes with the connection");
      assert!(c.take_parked(1).is_none());

      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(GET, false));
      assert_eq!(text(&a), ["CONNECT2:backend"]);
      assert!(c.upstream_http2(2));
      assert!(!c.upstream_http2(1));
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready_with(2, Some(session)));
      let up = upstream_bytes(&a, 2);
      assert!(!up.starts_with(b"PRI * HTTP/2.0"), "no new preface");
      server.dispatch(&up, false);
      assert!(
        matches!(
          &events(&mut server)[..],
          [Http2Event::Headers {
            stream: 3,
            end_stream: true,
            ..
          }]
        ),
        "the request goes on the session's next stream"
      );
      let t = answer(&mut c, &mut d, &mut server, 2, 3);
      assert!(t[0].starts_with("DOWN:HTTP/1.1 200 OK\r\n"), "{t:?}");
      assert_eq!(t.last().map(String::as_str), Some("PARK2"), "{t:?}");
    }

    #[test]
    fn a_connection_the_upstream_goes_away_from_is_not_pooled() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      assert_eq!(events(&mut server).len(), 1);
      server.go_away_now();
      let t = answer(&mut c, &mut d, &mut server, 1, 1);
      assert_eq!(t.last().map(String::as_str), Some("UPCLOSE1"), "{t:?}");
      assert!(c.take_parked(1).is_none());
    }

    #[test]
    fn a_reset_stream_keeps_its_connection() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      assert_eq!(events(&mut server).len(), 1);
      server.reset(1);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      let t = text(&a);
      assert!(t.contains(&"PARK1".to_string()), "{t:?}");
      assert!(!t.contains(&"UPCLOSE1".to_string()), "{t:?}");
    }

    /// A try that ends before its response resets its stream, and its connection goes back to the
    /// pool, as Envoy's router resets the upstream stream of a local reply.
    #[test]
    fn a_local_reply_resets_the_stream_and_keeps_its_connection() {
      let (mut c, _) = connection(Behavior::Control);
      let mut d = http2_backend();
      let mut server = forward(
        &mut c,
        &mut d,
        b"GET / HTTP/1.1\r\nhost: h\r\nx-reply-on-response: 400\r\n\r\n",
      );
      assert_eq!(events(&mut server).len(), 1);
      server.encode_headers(1, &headers(&[(":status", "200")]), false);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      let t = text(&a);
      assert!(
        t.iter()
          .any(|t| t.starts_with("DOWN:HTTP/1.1 400 Bad Request\r\n")),
        "{t:?}"
      );
      assert!(t.contains(&"PARK1".to_string()), "{t:?}");
      server.dispatch(&upstream_bytes(&a, 1), false);
      assert!(
        events(&mut server)
          .iter()
          .any(|e| matches!(e, Http2Event::Reset { stream: 1, .. })),
        "the stream is reset"
      );
    }

    #[test]
    fn a_body_on_a_head_response_closes_with_a_delay() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, b"HEAD / HTTP/1.1\r\nhost: h\r\n\r\n");
      assert_eq!(events(&mut server).len(), 1);
      server.encode_headers(
        1,
        &headers(&[(":status", "200"), ("content-length", "2")]),
        false,
      );
      server.encode_data(1, b"ok", true);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      let t = text(&a);
      assert!(
        t.iter().any(|t| t.starts_with("DOWN:HTTP/1.1 200 OK\r\n")),
        "{t:?}"
      );
      assert!(t.contains(&"CLOSE_DELAYED".to_string()), "{t:?}");
    }

    #[test]
    fn a_reset_after_the_headers_closes_with_a_delay() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      assert_eq!(events(&mut server).len(), 1);
      server.encode_headers(
        1,
        &headers(&[(":status", "200"), ("content-length", "2")]),
        false,
      );
      server.reset(1);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      let t = text(&a);
      assert!(t.contains(&"CLOSE_DELAYED".to_string()), "{t:?}");
    }

    #[test]
    fn a_cluster_without_http2_gets_http1() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = FakeConnection::default();
      let a = crate::downstream::scoped(&mut d, || c.on_downstream_data(GET, false));
      assert_eq!(text(&a), ["CONNECT1:backend"]);
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_ready(1));
      assert!(text(&a)[0].starts_with("UP1:GET / HTTP/1.1\r\n"));
      assert!(!c.stream.as_ref().unwrap().chain.state().info.upstream_http2);
    }

    #[test]
    fn upgrades_tunnels_and_unknown_clusters_go_over_http1() {
      let mut d = http2_backend();
      let get = headers(&[(":method", "GET"), (":path", "/")]);
      let mut upgrade = get.clone();
      upgrade.add(b"connection", b"upgrade");
      upgrade.add(b"upgrade", b"websocket");
      let connect = headers(&[(":method", "CONNECT"), (":authority", "h:443")]);
      let http2 = |cluster: &str, h: &HeaderMap, tunnel: bool| {
        upstream_codec(cluster, HttpProtocol::Http11, h, tunnel).is_http2()
      };
      crate::downstream::scoped(&mut d, || {
        assert!(http2("backend", &get, false));
        assert!(!http2("backend", &get, true));
        assert!(!http2("backend", &upgrade, false));
        assert!(!http2("backend", &connect, false));
        assert!(!http2("other", &get, false));
      });
      // Without a connection, the cluster cannot be asked.
      assert!(!http2("backend", &get, false));
    }

    #[test]
    fn window_updates_go_upstream() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      events(&mut server);
      server.encode_headers(1, &headers(&[(":status", "200")]), false);
      // More than half the stream window: the client gives it back.
      server.encode_data(1, &vec![b'a'; 9 * 1024 * 1024], false);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      assert!(!upstream_bytes(&a, 1).is_empty());
    }

    #[test]
    fn an_upstream_reset_gets_the_routers_reply() {
      let (mut c, _) = connection(Behavior::Pass);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      events(&mut server);
      server.reset(1);
      let a = crate::downstream::scoped(&mut d, || {
        c.on_upstream_data(1, &server.take_output(), false)
      });
      let t = text(&a).concat();
      assert!(
        t.contains("DOWN:HTTP/1.1 503 Service Unavailable\r\n"),
        "{t}"
      );
      assert!(
        t.contains(
          "upstream connect error or disconnect/reset before headers. reset reason: remote reset"
        ),
        "{t}"
      );
    }

    #[test]
    fn a_refused_stream_is_retried_on_refused_stream() {
      let routes = routes_with(|a| {
        a.retry_policy = Some(crate::with(|p: &mut RetryPolicyProto| {
          p.retry_on = "refused-stream".to_string();
        }))
      });
      let (mut c, _) = connection_with_routes(Behavior::Pass, routes);
      let mut d = http2_backend();
      let mut server = forward(&mut c, &mut d, GET);
      events(&mut server);
      // RST_STREAM(1, REFUSED_STREAM).
      let mut bytes = server.take_output();
      bytes.extend_from_slice(&[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7]);
      let a = crate::downstream::scoped(&mut d, || c.on_upstream_data(1, &bytes, false));
      let t = text(&a);
      assert!(t.contains(&"PARK1".to_string()), "{t:?}");
      assert!(!t.concat().contains("DOWN:"), "{t:?}");
    }
  }

  /// The cost of a request in the connection alone, with no I/O: run with
  /// `cargo test --release -p hcm_v2 --lib -- --ignored --nocapture --test-threads=1 perf::`.
  #[test]
  fn random_values_do_not_repeat_across_refills_of_the_pool() {
    let env = SystemEnvironment;
    let values: std::collections::HashSet<u64> = (0 .. 5000).map(|_| env.random()).collect();
    assert_eq!(values.len(), 5000);
    let ids: std::collections::HashSet<Text> = (0 .. 500).map(|_| env.request_id()).collect();
    assert_eq!(ids.len(), 500);
    for id in ids {
      let id = String::from_utf8(id.to_vec()).unwrap();
      let b = id.as_bytes();
      assert_eq!(b.len(), 36, "{id}");
      assert_eq!(b[14], b'4', "{id}");
      assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "{id}");
      assert!(id
        .bytes()
        .all(|c| c == b'-' || c.is_ascii_digit() || (b'a' ..= b'f').contains(&c)));
    }
    assert_eq!(random_bytes::<1>().len(), 1);
    assert_eq!(random_bytes::<1024>().len(), 1024);
  }

  mod perf {
    use super::*;
    use crate::alloc_count;
    use std::time::Instant;

    fn measure(name: &str, behaviors: Vec<Behavior>, request: &[u8], response: &[u8]) {
      let (mut c, ..) = connection_with_chain(behaviors, route_to("backend"), test_settings());
      c.start();
      let mut id = 0;
      let chunk: usize = std::env::var("PERF_CHUNK")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);
      let mut round = |c: &mut Connection| {
        id += 1;
        let mut pieces = request.chunks(chunk);
        let a = c.on_downstream_data(pieces.next().unwrap(), false);
        assert!(!a.is_empty());
        c.on_upstream_ready(id);
        for piece in pieces {
          c.on_downstream_data(piece, false);
        }
        let a = c.on_upstream_data(id, response, false);
        assert!(!a.is_empty());
      };
      for _ in 0 .. 2000 {
        round(&mut c);
      }
      let n: u64 = std::env::var("PERF_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20000);
      let (allocs, bytes) = alloc_count::snapshot();
      let start = Instant::now();
      if std::env::var("PERF_ONLY").is_ok_and(|o| name != o) {
        return;
      }
      profiled(|| {
        for _ in 0 .. n {
          round(&mut c);
        }
      });
      let elapsed = start.elapsed();
      let (a, b) = alloc_count::snapshot();
      println!(
        "{name:<28} {:>7} ns/req {:>5} allocs/req {:>7} bytes/req",
        elapsed.as_nanos() as u64 / n,
        (a - allocs) / n,
        (b - bytes) / n
      );
    }

    /// Runs `f` under `pprof` when `PERF_PROFILE` is set, and prints where the samples were: by
    /// function alone and with what it called.
    fn profiled(f: impl FnOnce()) {
      if std::env::var_os("PERF_PROFILE").is_none() {
        return f();
      }
      let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(2000)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .unwrap();
      f();
      let report = guard.report().build().unwrap();
      let mut own = std::collections::HashMap::<String, isize>::new();
      let mut total = std::collections::HashMap::<String, isize>::new();
      let mut samples = 0;
      let mut callers =
        std::collections::HashMap::<String, std::collections::HashMap<String, isize>>::new();
      for (frames, count) in &report.data {
        let names: Vec<String> = frames.frames.iter().flatten().map(|s| s.name()).collect();
        let Some(first) = names.first() else {
          continue;
        };
        samples += count;
        *own.entry(first.clone()).or_default() += count;
        let chain = names[1 ..]
          .iter()
          .take(3)
          .cloned()
          .collect::<Vec<_>>()
          .join(" < ");
        *callers
          .entry(first.clone())
          .or_default()
          .entry(chain)
          .or_default() += count;
        let mut seen = std::collections::HashSet::new();
        for n in &names {
          if seen.insert(n) {
            *total.entry(n.clone()).or_default() += count;
          }
        }
      }
      let mut top: Vec<_> = own.iter().collect();
      top.sort_by_key(|r| -*r.1);
      for (name, _) in top.into_iter().take(10) {
        let mut c: Vec<_> = callers[name].iter().collect();
        c.sort_by_key(|r| -*r.1);
        println!("== {}", &name[.. name.len().min(100)]);
        for (chain, n) in c.into_iter().take(3) {
          println!("   {n:>4} {}", &chain[.. chain.len().min(200)]);
        }
      }
      for (title, table) in [("self", own), ("with callees", total)] {
        let mut rows: Vec<_> = table.into_iter().collect();
        rows.sort_by_key(|r| -r.1);
        println!("-- {title} ({samples} samples)");
        for (name, n) in rows
          .into_iter()
          .filter(|r| !r.0.contains("std::") && !r.0.contains("test::") && !r.0.contains("core::"))
          .take(70)
        {
          println!(
            "{:>5.1}% {}",
            n as f64 * 100.0 / samples as f64,
            &name[.. name.len().min(150)]
          );
        }
      }
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
      let mut f = vec![
        (payload.len() >> 16) as u8,
        (payload.len() >> 8) as u8,
        payload.len() as u8,
      ];
      f.extend_from_slice(&[kind, flags]);
      f.extend_from_slice(&stream.to_be_bytes());
      f.extend_from_slice(payload);
      f
    }

    /// The request `stream` of a client's connection as frames written ahead, so that the codec's
    /// cost is all that is measured. The headers are literals, so no frame depends on another.
    fn h2_request(stream: u32, extra: usize, body: usize, window: usize) -> Vec<u8> {
      let literal = |name: &str, value: &str| {
        let mut b = vec![0, name.len() as u8];
        b.extend_from_slice(name.as_bytes());
        b.push(value.len() as u8);
        b.extend_from_slice(value.as_bytes());
        b
      };
      let mut block = vec![if body > 0 { 0x83 } else { 0x82 }, 0x86, 0x84, 0x01, 17];
      block.extend_from_slice(b"bench.example.com");
      block.extend(literal("user-agent", "bench"));
      block.extend(literal("accept", "*/*"));
      for i in 0 .. extra {
        block.extend(literal(&format!("x-header-{i}"), &format!("value-{i}")));
      }
      let mut out = frame(8, 0, 0, &(window as u32).to_be_bytes());
      out.extend(frame(1, if body > 0 { 4 } else { 5 }, stream, &block));
      if body > 0 {
        let chunks = body.div_ceil(16384);
        for i in 0 .. chunks {
          let len = (body - i * 16384).min(16384);
          out.extend(frame(
            0,
            u8::from(i + 1 == chunks),
            stream,
            &vec![b'x'; len],
          ));
        }
      }
      out
    }

    /// The HTTP/1 request in `up`: its head, and the body of its chunks; it fails on bytes past
    /// the last chunk.
    fn chunked_request(up: &[u8]) -> (String, usize) {
      let head_end = up.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
      let head = String::from_utf8_lossy(&up[.. head_end]).into_owned();
      let mut at = head_end;
      let mut body = 0;
      loop {
        let line = up[at ..].windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&up[at .. at + line]).unwrap(), 16)
          .unwrap_or_else(|_| panic!("a chunk size at {at}: {:?}", &up[at .. at + line]));
        at += line + 2;
        if size == 0 {
          assert_eq!(&up[at ..], b"\r\n", "nothing follows the last chunk");
          return (head, body);
        }
        body += size;
        at += size;
        assert_eq!(&up[at .. at + 2], b"\r\n");
        at += 2;
      }
    }

    #[test]
    fn an_http2_request_body_goes_upstream_framed_once_however_it_is_read() {
      use crate::multiplex::{CodecType, ConnectionManager};
      let request = h2_request(1, 0, 65536, 1 << 20);
      let cuts: Vec<usize> = (1 .. request.len()).step_by(4093).collect();
      for (i, &a) in cuts.iter().enumerate() {
        for &b in &cuts[i ..] {
          for pieces in [false, true] {
            let settings = Settings {
              codec_type: CodecType::Http2,
              ..test_settings()
            };
            let (shared, ..) =
              shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
            let mut c = ConnectionManager::new(shared);
            c.start();
            let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
            hello.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
            hello.extend(frame(4, 1, 0, &[]));
            c.on_downstream_data(&hello, false);
            let reads: Vec<&[u8]> = if b > a {
              vec![&request[.. a], &request[a .. b], &request[b ..]]
            } else {
              vec![&request[.. a], &request[a ..]]
            };
            let mut up = Vec::new();
            let mut run = |c: &mut ConnectionManager, actions: Vec<Action>| {
              let mut queue = std::collections::VecDeque::from(actions);
              while let Some(a) = queue.pop_front() {
                match a {
                  Action::UpstreamConnect { id, .. } => queue.extend(c.on_upstream_ready(id)),
                  Action::Upstream { bytes, .. } => up.extend_from_slice(&bytes),
                  _ => {},
                }
              }
            };
            if pieces {
              let actions = c.on_downstream_reads(&reads, false);
              run(&mut c, actions);
            } else {
              for r in &reads {
                let actions = c.on_downstream_data(r, false);
                run(&mut c, actions);
              }
            }
            let (head, body) = chunked_request(&up);
            assert!(head.contains("transfer-encoding: chunked"), "{head}");
            assert_eq!(body, 65536, "cut at {a} and {b}, pieces {pieces}");
          }
        }
      }
    }

    #[test]
    fn an_http2_request_body_goes_upstream_in_order_when_its_connection_comes_late() {
      use crate::multiplex::{CodecType, ConnectionManager};
      let request = h2_request(1, 0, 65536, 1 << 20);
      let cuts: Vec<usize> = (1 .. request.len()).step_by(4093).collect();
      for (i, &a) in cuts.iter().enumerate() {
        for &b in &cuts[i ..] {
          for ready_after in 0 .. 3 {
            for pieces in [false, true] {
              let settings = Settings {
                codec_type: CodecType::Http2,
                ..test_settings()
              };
              let (shared, ..) =
                shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
              let mut c = ConnectionManager::new(shared);
              c.start();
              let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
              hello.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
              hello.extend(frame(4, 1, 0, &[]));
              c.on_downstream_data(&hello, false);
              let reads: Vec<&[u8]> = if b > a {
                vec![&request[.. a], &request[a .. b], &request[b ..]]
              } else {
                vec![&request[.. a], &request[a ..]]
              };
              let mut up = Vec::new();
              let mut connects = Vec::new();
              let mut run = |c: &mut ConnectionManager,
                             actions: Vec<Action>,
                             connects: &mut Vec<UpstreamId>,
                             ready: bool| {
                let mut queue = std::collections::VecDeque::from(actions);
                if ready {
                  for id in connects.drain(..) {
                    queue.extend(c.on_upstream_ready(id));
                  }
                }
                while let Some(a) = queue.pop_front() {
                  match a {
                    Action::UpstreamConnect { id, .. } if ready => {
                      queue.extend(c.on_upstream_ready(id))
                    },
                    Action::UpstreamConnect { id, .. } => connects.push(id),
                    Action::Upstream { bytes, .. } => up.extend_from_slice(&bytes),
                    _ => {},
                  }
                }
              };
              if pieces {
                let actions = c.on_downstream_reads(&reads, false);
                run(&mut c, actions, &mut connects, false);
              } else {
                for (n, r) in reads.iter().enumerate() {
                  let actions = c.on_downstream_data(r, false);
                  run(&mut c, actions, &mut connects, n > ready_after);
                }
              }
              run(&mut c, Vec::new(), &mut connects, true);
              let (head, body) = chunked_request(&up);
              assert!(head.contains("transfer-encoding: chunked"), "{head}");
              assert_eq!(
                body, 65536,
                "cut at {a} and {b}, ready after {ready_after}, pieces {pieces}"
              );
            }
          }
        }
      }
    }

    #[test]
    fn a_request_body_goes_upstream_in_order_when_another_stream_gets_its_connection_at_once() {
      use crate::multiplex::{CodecType, ConnectionManager};
      let settings = Settings {
        codec_type: CodecType::Http2,
        ..test_settings()
      };
      let (shared, ..) = shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
      let mut c = ConnectionManager::new(shared);
      c.start();
      let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
      hello.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
      hello.extend(frame(4, 1, 0, &[]));
      c.on_downstream_data(&hello, false);
      let post = h2_request(1, 0, 65536, 1 << 20);
      let frame_end = |at: usize| {
        at + 9
          + (usize::from(post[at]) << 16
            | usize::from(post[at + 1]) << 8
            | usize::from(post[at + 2]))
      };
      let head_end = frame_end(frame_end(0));
      let first_data_end = frame_end(head_end);
      // The pool has a connection for each stream at once, as Envoy's gives an idle one inline.
      let mut up: std::collections::HashMap<UpstreamId, Vec<u8>> = Default::default();
      let mut run = |c: &mut ConnectionManager, actions: Vec<Action>| {
        let mut queue = std::collections::VecDeque::from(actions);
        while let Some(a) = queue.pop_front() {
          match a {
            Action::UpstreamConnect { id, .. } => {
              let more = c.on_upstream_ready(id);
              crate::follow_up(&mut queue, more);
            },
            Action::Upstream { id, bytes } => up.entry(id).or_default().extend_from_slice(&bytes),
            _ => {},
          }
        }
      };
      let actions = c.on_downstream_data(&post[.. head_end], false);
      run(&mut c, actions);
      // A stream begins between the frames of the body, whose first frame waits for the end of the
      // read when the new stream asks for its connection.
      let mut read = post[head_end .. first_data_end].to_vec();
      read.extend(h2_request(3, 0, 0, 1));
      read.extend_from_slice(&post[first_data_end ..]);
      let actions = c.on_downstream_data(&read, false);
      run(&mut c, actions);
      let posted = up
        .values()
        .find(|b| b.starts_with(b"POST"))
        .expect("the POST went upstream");
      let (head, body) = chunked_request(posted);
      assert!(head.contains("transfer-encoding: chunked"), "{head}");
      assert_eq!(body, 65536);
    }

    #[test]
    fn the_timers_of_finished_http2_streams_stop() {
      use crate::multiplex::{CodecType, ConnectionManager};
      let settings = Settings {
        codec_type: CodecType::Http2,
        timeouts: TimeoutSettings {
          stream_idle_ms: 1000,
          ..TimeoutSettings::none()
        },
        ..test_settings()
      };
      let (shared, ..) = shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
      let mut c = ConnectionManager::new(shared);
      let mut live = std::collections::HashSet::new();
      let mut asked = Vec::new();
      let run = |c: &mut ConnectionManager,
                 actions: Vec<Action>,
                 asked: &mut Vec<UpstreamId>,
                 live: &mut std::collections::HashSet<u64>| {
        let mut queue = std::collections::VecDeque::from(actions);
        while let Some(a) = queue.pop_front() {
          match a {
            Action::UpstreamConnect { id, .. } => {
              let more = c.on_upstream_ready(id);
              crate::follow_up(&mut queue, more);
            },
            Action::Upstream { id, bytes } if bytes.starts_with(b"GET") => asked.push(id),
            Action::SetTimer { token, .. } => assert!(live.insert(token)),
            Action::CancelTimer(token) => {
              live.remove(&token);
            },
            _ => {},
          }
        }
      };
      let actions = c.start();
      run(&mut c, actions, &mut asked, &mut live);
      let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
      hello.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
      hello.extend(frame(4, 1, 0, &[]));
      let actions = c.on_downstream_data(&hello, false);
      run(&mut c, actions, &mut asked, &mut live);
      for stream in (1 ..= 9).step_by(2) {
        let actions = c.on_downstream_data(&h2_request(stream, 0, 0, 1), false);
        run(&mut c, actions, &mut asked, &mut live);
        let id = asked.pop().expect("the request went upstream");
        let actions = c.on_upstream_data(id, OK, false);
        run(&mut c, actions, &mut asked, &mut live);
        assert!(
          live.iter().all(|token| token >> 32 == 0),
          "after stream {stream}: {live:?}"
        );
      }
    }

    #[test]
    fn an_http2_response_body_goes_out_with_its_frames_in_one_write_without_a_copy() {
      use crate::multiplex::{CodecType, ConnectionManager};
      let settings = Settings {
        codec_type: CodecType::Http2,
        ..test_settings()
      };
      let (shared, ..) = shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
      let mut c = ConnectionManager::new(shared);
      c.start();
      let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
      hello.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
      hello.extend(frame(4, 1, 0, &[]));
      c.on_downstream_data(&hello, false);
      let actions = c.on_downstream_data(&h2_request(1, 0, 0, 1 << 20), false);
      let id = actions
        .iter()
        .find_map(|a| match a {
          Action::UpstreamConnect { id, .. } => Some(*id),
          _ => None,
        })
        .unwrap();
      c.on_upstream_ready(id);
      let head = b"HTTP/1.1 200 OK\r\ncontent-length: 40000\r\n\r\n".to_vec();
      let mut first = head.clone();
      first.extend(vec![b'a'; 16384 - head.len()]);
      let (second, third) = (
        vec![b'b'; 16384],
        vec![b'c'; 40000 - 2 * 16384 + head.len()],
      );
      let reads: [&[u8]; 3] = [&first, &second, &third];
      let source = crate::body::ReadSource::Upstream(id);
      let mut envoy = crate::downstream::tests::FakeConnection {
        read: Some((
          source,
          reads
            .iter()
            .map(|r| (r.as_ptr() as usize, r.len()))
            .collect(),
        )),
        ..Default::default()
      };
      let spans: Vec<(*const u8, usize)> = reads.iter().map(|r| (r.as_ptr(), r.len())).collect();
      let joins = crate::body::joins();
      let actions = crate::downstream::scoped(&mut envoy, || {
        crate::body::lend(source, &spans, || c.on_upstream_reads(id, &reads, false))
      });
      assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
      let writes: Vec<&Body> = actions
        .iter()
        .filter_map(|a| match a {
          Action::Downstream(b) => Some(b),
          _ => None,
        })
        .collect();
      // The response's frames and the body in them go to Envoy in one write.
      assert_eq!(writes.len(), 1, "{writes:?}");
      let shared: Vec<(usize, usize)> = writes[0]
        .parts()
        .filter_map(|p| {
          let read = reads
            .iter()
            .position(|r| r.as_ptr_range().contains(&p.as_ptr()))?;
          Some((read, p.len()))
        })
        .collect();
      assert_eq!(
        shared,
        [(0, 16384 - head.len()), (1, 16384), (2, third.len())]
      );
    }

    /// `depth` streams are open at once: a request goes in as the oldest one is answered.
    fn measure_h2(name: &str, extra: usize, body: usize, depth: usize, response: &[u8]) {
      use crate::multiplex::{CodecType, ConnectionManager};
      let scale = (body / 16384 + 1) as u32;
      let warmup = (2000 / scale).max(50);
      let n: u32 = std::env::var("PERF_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20000 / scale)
        .max(300);
      if std::env::var("PERF_ONLY").is_ok_and(|o| name != o) {
        return;
      }
      if std::env::var_os("PERF_ROUNDS").is_some() {
        // Lets a sampler attach: `scripts/sample.sh`.
        extern "C" {
          fn prctl(option: i32, arg2: u64, ...) -> i32;
        }
        // SAFETY: `PR_SET_PTRACER` takes the pid of who may attach, here any.
        unsafe { prctl(0x5961_6d61, u64::MAX) };
      }
      let settings = Settings {
        codec_type: CodecType::Http2,
        ..test_settings()
      };
      let (shared, ..) = shared_with_chain(vec![Behavior::Pass], route_to("backend"), settings);
      let mut c = ConnectionManager::new(shared);
      c.start();
      let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
      // `INITIAL_WINDOW_SIZE`: 16 MiB, so that a response is not held for the window.
      hello.extend(frame(4, 0, 0, &[0, 4, 1, 0, 0, 0]));
      // The server's own settings, which it applies once they are acked.
      hello.extend(frame(4, 1, 0, &[]));
      c.on_downstream_data(&hello, false);
      let requests: Vec<Vec<u8>> = (0 .. warmup + n)
        .map(|i| h2_request(2 * i + 1, extra, body, response.len()))
        .collect();
      let pending = std::env::var_os("PERF_PENDING").is_some();
      let mut open = std::collections::VecDeque::new();
      let mut round = |c: &mut ConnectionManager, i: u32| {
        let mut actions = c.on_downstream_data(&requests[i as usize], false);
        let mut id = None;
        let mut i = 0;
        while i < actions.len() {
          if let Action::UpstreamConnect { id: u, .. } = &actions[i] {
            id = Some(*u);
            if pending {
              let more = c.on_upstream_pending(*u);
              actions.extend(more);
            }
          }
          i += 1;
        }
        let id = id.unwrap_or_else(|| panic!("no upstream connection: {actions:?}"));
        let ready = c.on_upstream_ready(id);
        if std::env::var_os("PERF_ACTIONS").is_some() && i < 3 {
          let kinds = |a: &[Action]| {
            a.iter()
              .map(|a| format!("{a:?}").chars().take(28).collect::<String>())
              .collect::<Vec<_>>()
          };
          println!(
            "round {i}: {:?} | ready {:?}",
            kinds(&actions),
            kinds(&ready)
          );
        }
        open.push_back(id);
        if open.len() >= depth {
          let id = open.pop_front().unwrap();
          let a = c.on_upstream_data(id, response, false);
          assert!(!a.is_empty(), "{ready:?} {actions:?}");
        }
      };
      for i in 0 .. warmup {
        round(&mut c, i);
      }
      if std::env::var_os("PERF_TRACE").is_some() {
        println!("== {name}");
        alloc_count::trace(100, || {
          for i in warmup + n - 100 .. warmup + n {
            round(&mut c, i);
          }
        });
        return;
      }
      let (allocs, bytes) = alloc_count::snapshot();
      let start = Instant::now();
      profiled(|| {
        for i in warmup .. warmup + n - 100 {
          round(&mut c, i);
        }
      });
      let elapsed = start.elapsed();
      let (a, b) = alloc_count::snapshot();
      println!(
        "{name:<28} {:>7} ns/req {:>5} allocs/req {:>7} bytes/req",
        elapsed.as_nanos() as u64 / u64::from(n - 100),
        (a - allocs) / u64::from(n - 100),
        (b - bytes) / u64::from(n - 100)
      );
    }

    /// `h2_get` and the like are this codec's counterparts of `per_request_cost`.
    #[test]
    #[ignore]
    fn per_request_cost_h2() {
      measure_h2("h2_get", 0, 0, 1, OK);
      measure_h2("h2_get_100_open", 0, 0, 100, OK);
      measure_h2("h2_get_30_headers", 30, 0, 1, OK);
      measure_h2("h2_resp_64k", 0, 0, 1, &body_response(65536));
      measure_h2("h2_post_1k", 0, 1024, 1, &body_response(1024));
      measure_h2("h2_post_16k", 0, 16384, 1, &body_response(16384));
      measure_h2("h2_post_64k", 0, 65536, 1, &body_response(65536));
      measure_h2("h2_post_256k", 0, 262144, 1, &body_response(262144));
      measure_h2("h2_post_1m", 0, 1 << 20, 1, &body_response(1 << 20));
    }

    fn body_response(n: usize) -> Vec<u8> {
      let mut r = format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n").into_bytes();
      r.extend(std::iter::repeat_n(b'y', n));
      r
    }

    /// Where a plain GET and a GET with 30 headers allocate: `PERF_TRACE=1` with the benchmark.
    #[test]
    #[ignore]
    fn allocation_sites() {
      for (name, request) in [
        ("get", GET.to_vec()),
        (
          "30 headers",
          format!(
            "GET / HTTP/1.1\r\nhost: h\r\n{}\r\n",
            (0 .. 30)
              .map(|i| format!("x-header-{i}: value-{i}\r\n"))
              .collect::<String>()
          )
          .into_bytes(),
        ),
        ("post 64k", {
          let mut r = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 65536\r\n\r\n".to_vec();
          r.extend(std::iter::repeat_n(b'x', 65536));
          r
        }),
      ] {
        let response = if name == "post 64k" {
          body_response(65536)
        } else {
          OK.to_vec()
        };
        let (mut c, ..) =
          connection_with_chain(vec![Behavior::Pass], route_to("backend"), test_settings());
        c.start();
        let mut id = 0;
        let mut round = |c: &mut Connection| {
          id += 1;
          c.on_downstream_data(&request, false);
          c.on_upstream_ready(id);
          c.on_upstream_data(id, &response, false);
        };
        for _ in 0 .. 50 {
          round(&mut c);
        }
        println!("== {name}");
        alloc_count::trace(100, || {
          for _ in 0 .. 100 {
            round(&mut c);
          }
        });
      }
    }

    #[test]
    #[ignore]
    fn per_request_cost() {
      let many: String = (0 .. 30)
        .map(|i| format!("x-header-{i}: value-{i}\r\n"))
        .collect();
      let many = format!("GET / HTTP/1.1\r\nhost: h\r\n{many}\r\n");
      let post = |n: usize| {
        let mut r =
          format!("POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {n}\r\n\r\n").into_bytes();
        r.extend(std::iter::repeat_n(b'x', n));
        r
      };
      measure("get", vec![Behavior::Pass], GET, OK);
      measure("get_5_filters", vec![Behavior::Pass; 5], GET, OK);
      measure("get_30_headers", vec![Behavior::Pass], many.as_bytes(), OK);
      measure(
        "post_1k",
        vec![Behavior::Pass],
        &post(1024),
        &body_response(1024),
      );
      measure(
        "post_64k",
        vec![Behavior::Pass],
        &post(65536),
        &body_response(65536),
      );
      measure(
        "post_1m",
        vec![Behavior::Pass],
        &post(1 << 20),
        &body_response(1 << 20),
      );
    }
  }

  /// A request that the client sent while the upstream was not ready for the body before it is
  /// served before what the client sends after it.
  #[test]
  fn a_pipelined_request_is_read_before_what_comes_after_it() {
    let (mut c, _log) = connection(Behavior::Pass);
    c.on_downstream_data(
      b"POST /1 HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody",
      false,
    );
    c.on_downstream_data(b"GET /2 HTTP/1.1\r\nhost: h\r\n\r\n", false);
    c.on_upstream_ready(1);
    c.on_downstream_data(b"GET /3 HTTP/1.1\r\n", false);
    let t = text(&c.on_upstream_data(1, OK, false));
    assert_eq!(
      t.last().map(String::as_str),
      Some("CONNECT2:backend"),
      "{t:?}"
    );
    let t = text(&c.on_upstream_ready(2));
    assert!(t[0].starts_with("UP2:GET /2 HTTP/1.1\r\n"), "{t:?}");
    c.on_downstream_data(b"host: h\r\n\r\n", false);
    let t = text(&c.on_upstream_data(2, OK, false));
    assert_eq!(
      t.last().map(String::as_str),
      Some("CONNECT3:backend"),
      "{t:?}"
    );
    let t = text(&c.on_upstream_ready(3));
    assert!(t[0].starts_with("UP3:GET /3 HTTP/1.1\r\n"), "{t:?}");
  }

  /// The body that a recreated stream replays is its own: when the stream is answered at once,
  /// as by a direct response, the body does not go to the request the client sent after it.
  #[test]
  fn a_recreated_streams_body_does_not_go_to_the_next_request() {
    use envoy_types::pb::envoy::config::route::v3::{route, DirectResponseAction};
    let mut routes = route_to("backend");
    let mut direct = routes.virtual_hosts[0].routes[0].clone();
    direct.r#match.as_mut().unwrap().path_specifier = Some(
      envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier::Path(
        "/direct".to_string(),
      ),
    );
    direct.action = Some(route::Action::DirectResponse(crate::with(
      |d: &mut DirectResponseAction| d.status = 200,
    )));
    routes.virtual_hosts[0].routes.insert(0, direct);
    let (mut c, ..) = connection_with_chain(
      vec![Behavior::Buffer, Behavior::Control],
      routes,
      test_settings(),
    );
    let t = text(&c.on_downstream_data(
      b"POST /direct HTTP/1.1\r\nhost: h\r\nx-recreate: response\r\ncontent-length: 5\r\n\r\nfirst\
        POST /next HTTP/1.1\r\nhost: h\r\ncontent-length: 6\r\n\r\nsecond",
      false,
    ));
    assert!(
      t.iter().any(|l| l.starts_with("DOWN:HTTP/1.1 200 OK")),
      "{t:?}"
    );
    assert_eq!(
      t.last().map(String::as_str),
      Some("CONNECT1:backend"),
      "{t:?}"
    );
    let t = text(&c.on_upstream_ready(1));
    assert!(t[0].starts_with("UP1:POST /next HTTP/1.1\r\n"), "{t:?}");
    assert!(t.concat().ends_with("\r\n\r\nsecond"), "{t:?}");
  }

  /// Whole connections at random.
  mod at_random {
    use super::*;
    use crate::codec::random::{any_rest, damaged, fair_rest, one};
    use envoy_types::pb::envoy::config::route::v3::*;
    use envoy_types::pb::google::protobuf::UInt32Value;
    use std::collections::{HashMap, VecDeque};

    /// Routes of many kinds, told apart by how the path starts.
    fn routes() -> RouteConfiguration {
      use route::Action as A;
      let prefix = |p: &str, action: A| {
        crate::with(|r: &mut Route| {
          r.r#match = Some(crate::with(|m: &mut RouteMatch| {
            m.path_specifier = Some(route_match::PathSpecifier::Prefix(p.to_string()));
          }));
          r.action = Some(action);
        })
      };
      let to = |f: &dyn Fn(&mut RouteAction)| {
        A::Route(crate::with(|a: &mut RouteAction| {
          a.cluster_specifier = Some(route_action::ClusterSpecifier::Cluster(
            "backend".to_string(),
          ));
          f(a);
        }))
      };
      crate::with(|rc: &mut RouteConfiguration| {
        rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
          vh.domains = vec!["*".to_string()];
          vh.include_request_attempt_count = true;
          vh.include_attempt_count_in_response = true;
          vh.routes = vec![
            prefix(
              "/retry",
              to(&|a| {
                a.retry_policy = Some(crate::with(|p: &mut RetryPolicy| {
                  p.retry_on = "5xx,reset,connect-failure,refused-stream,retriable-4xx,\
                                gateway-error"
                    .to_string();
                  p.num_retries = Some(crate::with(|n: &mut UInt32Value| n.value = 2));
                  p.per_try_timeout = duration(50);
                }));
              }),
            ),
            prefix(
              "/redirect",
              A::Redirect(crate::with(|r: &mut RedirectAction| {
                r.host_redirect = "other".to_string();
              })),
            ),
            prefix(
              "/direct",
              A::DirectResponse(crate::with(|d: &mut DirectResponseAction| d.status = 200)),
            ),
            prefix(
              "/rewrite",
              to(&|a| {
                a.prefix_rewrite = "/new".to_string();
                a.timeout = duration(0);
                a.idle_timeout = duration(20);
              }),
            ),
            prefix(
              "/mirror",
              to(&|a| {
                a.request_mirror_policies =
                  vec![crate::with(|p: &mut route_action::RequestMirrorPolicy| {
                    p.cluster = "shadow".to_string();
                  })];
              }),
            ),
            prefix(
              "/follow",
              to(&|a| a.internal_redirect_policy = Some(Default::default())),
            ),
            prefix("/quick", to(&|a| a.timeout = duration(5))),
            prefix("/", to(&|_| {})),
          ];
        })];
      })
    }

    /// A request at random to one of the routes: mostly one a client sends, with headers the
    /// connection manager, the router and the test filters act on. Its method comes with one a
    /// client sends.
    fn any_request(rnd: &mut impl FnMut() -> u64) -> (Vec<u8>, Option<&'static str>) {
      let paths = [
        "/",
        "/",
        "/retry",
        "/retry",
        "/redirect",
        "/direct",
        "/rewrite/a",
        "/mirror",
        "/follow",
        "/quick",
        "/a/../b//c",
        "/%2e%2e/x",
        "/q?a=b&c",
      ];
      let path = one(rnd, &paths);
      if rnd().is_multiple_of(8) {
        // One no client sends.
        let eol = one(rnd, &["\r\n", "\r\n", "\n"]);
        let method = one(rnd, &["GET", "POST", "CONNECT", "get", "G ET", ""]);
        let version = one(rnd, &["HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/2.0", ""]);
        let mut request = format!("{method} {path} {version}{eol}").into_bytes();
        any_rest(rnd, eol, &mut request);
        return (damaged(rnd, request), None);
      }
      let method = one(
        rnd,
        &[
          "GET", "GET", "GET", "POST", "POST", "HEAD", "PUT", "OPTIONS",
        ],
      );
      let mut request = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
      for _ in 0 .. rnd() % 4 {
        let headers = [
          "x-envoy-retry-on: 5xx,reset",
          "x-envoy-max-retries: 3",
          "x-envoy-max-retries: abc",
          "x-envoy-upstream-rq-timeout-ms: 5",
          "x-envoy-upstream-rq-timeout-ms: 0",
          "x-envoy-upstream-rq-timeout-ms: x",
          "x-envoy-upstream-rq-per-try-timeout-ms: 2",
          "x-envoy-hedge-on-per-try-timeout: true",
          "x-envoy-retry-grpc-on: unavailable",
          "x-envoy-retriable-status-codes: 404,418",
          "x-envoy-retriable-header-names: x-retry",
          "x-envoy-upstream-stream-duration-ms: 3",
          "x-envoy-expected-rq-timeout-ms: 9",
          "x-envoy-attempt-count: 7",
          "x-envoy-original-path: /o",
          "x-envoy-force-trace: 1",
          "x-envoy-internal: true",
          "x-client-trace-id: t",
          "x-forwarded-for: 1.2.3.4, garbage",
          "x-forwarded-proto: https",
          "x-request-id: not-a-uuid",
          "grpc-timeout: 1S",
          "grpc-timeout: 99999999999H",
          "content-type: application/grpc",
          "te: trailers",
          "expect: 100-continue",
          "connection: close",
          "connection: upgrade\r\nupgrade: websocket",
          "range: bytes=0-1",
          "cookie: a=b; c=d",
          "x-deny: 1",
          "x-health-check: 1",
          "x-recreate: request",
          "x-recreate: response",
          "x-drain: 1",
          "x-reset: 1",
          "x-go-away: graceful",
          "x-go-away: now",
          "x-go-away: complete",
          "x-hold: 1",
          "x-raise: 1",
          "x-raise: keep",
          "x-raise-resp: 1",
          "x-override: 10.0.0.9:80",
          "x-strict: 1",
          "x-callout: /check",
          "x-callout: missing",
          "x-callout-timeout: 5",
          "x-stream: /s",
          "x-stream-timeout: 5",
          "x-stream-open: send",
          "x-stream-open: hold",
          "x-stream-late: 1",
          "x-stream-reset: start",
          "x-stream-reset: headers",
          "x-stream-details: 1",
        ];
        request.extend_from_slice(one(rnd, &headers).as_bytes());
        request.extend_from_slice(b"\r\n");
      }
      fair_rest(rnd, &mut request);
      (request, Some(method))
    }

    /// A response at random: mostly one an upstream sends, with headers the router acts on.
    fn any_response(rnd: &mut impl FnMut() -> u64) -> Vec<u8> {
      if rnd().is_multiple_of(10) {
        // One no upstream sends.
        let eol = one(rnd, &["\r\n", "\r\n", "\n"]);
        let version = one(rnd, &["HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/2.0", ""]);
        let status = one(rnd, &["200", "100", "101", "99", "1000", "abc", ""]);
        let mut response = format!("{version} {status} OK{eol}").into_bytes();
        any_rest(rnd, eol, &mut response);
        return damaged(rnd, response);
      }
      let statuses = [
        "200 OK",
        "200 OK",
        "200 OK",
        "200 OK",
        "204 No Content",
        "304 Not Modified",
        "404 Not Found",
        "500 Internal Server Error",
        "503 Service Unavailable",
        "503 Service Unavailable",
        "302 Found\r\nlocation: http://h/direct",
        "302 Found\r\nlocation: /relative",
        "302 Found\r\nlocation: http://h/follow",
        "100 Continue\r\n\r\nHTTP/1.1 200 OK",
        "101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket",
      ];
      let mut response = format!("HTTP/1.1 {}\r\n", one(rnd, &statuses)).into_bytes();
      for _ in 0 .. rnd() % 3 {
        let headers = [
          "x-envoy-immediate-health-check-fail: 1",
          "x-envoy-degraded: 1",
          "x-envoy-upstream-service-time: 3",
          "x-envoy-ratelimited: 1",
          "x-envoy-overloaded: true",
          "x-retry: 1",
          "connection: close",
          "keep-alive: timeout=5",
          "grpc-status: 14",
          "set-cookie: a=b",
          "retry-after: 1",
        ];
        response.extend_from_slice(one(rnd, &headers).as_bytes());
        response.extend_from_slice(b"\r\n");
      }
      // Mostly with a length, so that the connection can carry another.
      if rnd().is_multiple_of(6) {
        fair_rest(rnd, &mut response);
      } else {
        let length = one(rnd, &[0usize, 0, 3, 100, 5000]);
        response.extend_from_slice(format!("content-length: {length}\r\n\r\n").as_bytes());
        response.extend(vec![b'r'; length]);
      }
      response
    }

    /// What of a response a client is still to read.
    #[derive(Default)]
    enum Rest {
      #[default]
      Head,
      Length(usize),
      ChunkSize,
      Chunk(usize),
      ChunkEnd,
      Trailers,
      UntilClose,
    }

    /// A peer that reads what a connection writes to it, to say what no peer can read: a client
    /// that reads responses, or an upstream that reads requests.
    #[derive(Default)]
    struct Reader {
      /// It reads requests, as an upstream does.
      requests: bool,
      /// What is not read yet.
      bytes: Vec<u8>,
      /// The methods of the requests that are not answered yet, `None` for a request that no
      /// client sends, whose answer and what follows it are not read.
      methods: VecDeque<Option<&'static str>>,
      rest: Rest,
      /// Nothing more is read: the connection was upgraded, or answered what no client sends.
      done: bool,
      /// The responses to what a client sends, or the requests, that were read.
      messages: usize,
    }

    impl Reader {
      fn read(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.done {
          return Ok(());
        }
        self.bytes.extend_from_slice(bytes);
        let find = |bytes: &[u8], what: &[u8]| bytes.windows(what.len()).position(|w| w == what);
        loop {
          match self.rest {
            Rest::Head => {
              let Some(end) = find(&self.bytes, b"\r\n\r\n") else {
                let n = self.bytes.len().min(9);
                if !self.requests && self.bytes[.. n] != b"HTTP/1.1 "[.. n] {
                  return Err(format!(
                    "not a response: {:?}",
                    String::from_utf8_lossy(&self.bytes[.. self.bytes.len().min(60)])
                  ));
                }
                return Ok(());
              };
              let head = String::from_utf8_lossy(&self.bytes[.. end]).to_ascii_lowercase();
              self.bytes.drain(.. end + 4);
              let mut lines = head.split("\r\n");
              let first = lines.next().unwrap_or_default();
              let (mut status, mut tunnel) = (0u32, false);
              if self.requests {
                let parts: Vec<&str> = first.split(' ').collect();
                let whole =
                  |part: &&str| !part.is_empty() && part.bytes().all(|b| b > b' ' && b < 0x7f);
                if parts.len() != 3
                  || !parts.iter().all(whole)
                  || !parts[0].bytes().all(|b| b.is_ascii_alphabetic())
                  || parts[2] != "http/1.1"
                {
                  return Err(format!("not a request line: {first:?}"));
                }
                if self.messages > 0 {
                  return Err(format!(
                    "another request, {first:?}, on a connection in use"
                  ));
                }
                tunnel = parts[0] == "connect";
              } else {
                // Any status of 16 bits goes on in as many digits as it takes, as Envoy sends it
                // on.
                status = first
                  .strip_prefix("http/1.1 ")
                  .and_then(|r| r.split(' ').next())
                  .and_then(|code| code.parse::<u16>().ok())
                  .map(u32::from)
                  .ok_or_else(|| format!("not a status line: {first:?}"))?;
              }
              let (mut length, mut chunked) = (None, false);
              for line in lines {
                let (name, value) = line
                  .split_once(':')
                  .ok_or_else(|| format!("not a header: {line:?}"))?;
                if name.is_empty() || name.bytes().any(|b| b <= b' ' || b >= 0x7f) {
                  return Err(format!("not a header name: {line:?}"));
                }
                if value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                  return Err(format!("not a header value: {line:?}"));
                }
                match name {
                  "content-length" => {
                    let n = value
                      .trim()
                      .parse::<usize>()
                      .map_err(|_| format!("not a length: {line:?}"))?;
                    if length.replace(n).is_some() {
                      return Err("two lengths".to_string());
                    }
                  },
                  "transfer-encoding" => chunked = value.trim() == "chunked",
                  "upgrade" => tunnel |= self.requests,
                  _ => {},
                }
              }
              if length.is_some() && chunked {
                return Err("a length and chunks".to_string());
              }
              if self.requests {
                self.messages += 1;
                // What follows a request to upgrade or to connect is not read.
                self.done = tunnel;
                self.rest = if chunked {
                  Rest::ChunkSize
                } else {
                  length.map_or(Rest::Head, Rest::Length)
                };
                if self.done {
                  return Ok(());
                }
                continue;
              }
              if status == 101 {
                self.done = true;
                return Ok(());
              }
              if (100 .. 200).contains(&status) {
                continue;
              }
              let Some(method) = self.methods.pop_front() else {
                return Err(format!("a response {status} to no request"));
              };
              let Some(method) = method else {
                self.done = true;
                return Ok(());
              };
              self.messages += 1;
              self.rest = if method == "HEAD" || status == 204 || status == 304 {
                Rest::Head
              } else if status < 100 {
                // Envoy frames no body of a status under 200, and writes one as it comes.
                Rest::UntilClose
              } else if chunked {
                Rest::ChunkSize
              } else {
                length.map_or(Rest::UntilClose, Rest::Length)
              };
            },
            Rest::Length(n) | Rest::Chunk(n) => {
              let chunk = matches!(self.rest, Rest::Chunk(_));
              let take = n.min(self.bytes.len());
              self.bytes.drain(.. take);
              self.rest = match (n - take, chunk) {
                (0, false) => Rest::Head,
                (0, true) => Rest::ChunkEnd,
                (left, false) => Rest::Length(left),
                (left, true) => Rest::Chunk(left),
              };
              if take < n {
                return Ok(());
              }
            },
            Rest::ChunkSize => {
              let Some(end) = find(&self.bytes, b"\r\n") else {
                return Ok(());
              };
              let line = String::from_utf8_lossy(&self.bytes[.. end]).into_owned();
              self.bytes.drain(.. end + 2);
              let size = usize::from_str_radix(line.split(';').next().unwrap_or_default(), 16)
                .map_err(|_| format!("not a chunk size: {line:?}"))?;
              self.rest = if size == 0 {
                Rest::Trailers
              } else {
                Rest::Chunk(size)
              };
            },
            Rest::ChunkEnd => {
              if self.bytes.len() < 2 {
                return Ok(());
              }
              if &self.bytes[.. 2] != b"\r\n" {
                return Err("a chunk that does not end".to_string());
              }
              self.bytes.drain(.. 2);
              self.rest = Rest::ChunkSize;
            },
            Rest::Trailers => {
              let Some(end) = find(&self.bytes, b"\r\n") else {
                return Ok(());
              };
              if end > 0 && !self.bytes[.. end].contains(&b':') {
                return Err("not a trailer".to_string());
              }
              self.bytes.drain(.. end + 2);
              if end == 0 {
                self.rest = Rest::Head;
              }
            },
            Rest::UntilClose => {
              self.bytes.clear();
              return Ok(());
            },
          }
        }
      }
    }

    /// `text` with each long run of one character as the character and how many there were.
    fn brief(text: &str) -> String {
      let mut out = String::new();
      let mut chars = text.chars().peekable();
      while let Some(c) = chars.next() {
        let mut run = 1;
        while chars.next_if_eq(&c).is_some() {
          run += 1;
        }
        if run > 8 {
          out += &format!("{c}*{run}");
        } else {
          out.extend(std::iter::repeat_n(c, run));
        }
      }
      out
    }

    /// What Envoy has for a connection, as its actions left it.
    #[derive(Default)]
    struct World {
      connecting: Vec<UpstreamId>,
      ready: Vec<UpstreamId>,
      timers: Vec<u64>,
      /// The connection asked to be closed.
      closing: bool,
      connects: usize,
      releases: usize,
      upstream_writes: usize,
      downstream_writes: usize,
      /// The client, reading what is written to it.
      client: Reader,
      /// The upstreams, each reading what is written to it, and the requests those that are gone
      /// read.
      upstreams: HashMap<UpstreamId, Reader>,
      requests: usize,
      /// What happened, for when something is wrong.
      trace: Vec<String>,
    }

    impl World {
      fn apply(&mut self, event: String, actions: &[Action]) {
        if !event.is_empty() {
          self
            .trace
            .push(brief(&format!("{event} -> {:?}", text(actions))));
        }
        for a in actions {
          match a {
            Action::UpstreamConnect { id, .. } => {
              assert!(
                !self.connecting.contains(id) && !self.ready.contains(id),
                "connection {id} is asked for twice"
              );
              self.connects += 1;
              self.connecting.push(*id);
            },
            Action::UpstreamRelease(id) | Action::UpstreamPark(id) => {
              assert!(
                self.ready.contains(id),
                "connection {id} is given back but not ready"
              );
              // The next request on it is not to be read as the rest of this one.
              let whole = self.upstreams.remove(id).is_none_or(|upstream| {
                self.requests += upstream.messages;
                upstream.done || (matches!(upstream.rest, Rest::Head) && upstream.bytes.is_empty())
              });
              assert!(
                whole,
                "connection {id} is given back with part of a request, after\n{}",
                self.trace.join("\n")
              );
              self.releases += 1;
              self.ready.retain(|c| c != id);
            },
            Action::UpstreamClose(id) => {
              self.requests += self
                .upstreams
                .remove(id)
                .map_or(0, |upstream| upstream.messages);
              self.connecting.retain(|c| c != id);
              self.ready.retain(|c| c != id);
            },
            Action::Upstream { id, .. } | Action::UpstreamHalfClose(id) => {
              assert!(
                self.ready.contains(id),
                "connection {id} is written to but not ready"
              );
              self.upstream_writes += 1;
              if let Action::Upstream { bytes, .. } = a {
                let upstream = self.upstreams.entry(*id).or_insert_with(|| Reader {
                  requests: true,
                  ..Default::default()
                });
                if let Err(e) = upstream.read(bytes) {
                  panic!("to upstream {id}: {e}, after\n{}", self.trace.join("\n"));
                }
              }
            },
            Action::SetTimer { token, .. } => self.timers.push(*token),
            Action::CancelTimer(token) => self.timers.retain(|t| t != token),
            Action::Close { .. } | Action::Abort { .. } => self.closing = true,
            Action::Downstream(b) => {
              self.downstream_writes += 1;
              if let Err(e) = self.client.read(b) {
                panic!("{e}, after\n{}", self.trace.join("\n"));
              }
            },
            _ => {},
          }
        }
      }
    }

    /// Takes one of `of` out at random.
    fn take<T>(rnd: &mut impl FnMut() -> u64, of: &mut Vec<T>) -> Option<T> {
      (!of.is_empty()).then(|| of.swap_remove((rnd() % of.len() as u64) as usize))
    }

    /// Connections of requests at random through filters and routes of many kinds, with what
    /// Envoy tells a connection in any order: upstream connections that come, fail, answer and
    /// close, timers that fire, drains and the client going away. Each is served or closed.
    #[test]
    fn connections_at_random_are_served_or_closed() {
      // More connections, from another seed, for a run that looks for what is not found yet.
      let number = |name: &str, default: u64| {
        std::env::var(name)
          .ok()
          .and_then(|v| v.parse().ok())
          .unwrap_or(default)
      };
      let mut seed = number("RANDOM_SEED", 0x2545_F491_4F6C_DD1D) | 1;
      let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
      };
      let rnd = &mut rnd;
      let behaviors = [
        Behavior::Pass,
        Behavior::Annotate,
        Behavior::Deny,
        Behavior::Buffer,
        Behavior::Steer,
        Behavior::Control,
        Behavior::Callout,
        Behavior::Stream,
        Behavior::Watermark,
      ];
      let failures = [
        UpstreamFailure::ClusterNotFound,
        UpstreamFailure::NoHealthyUpstream,
        UpstreamFailure::Overflow,
        UpstreamFailure::LocalConnectionFailure,
        UpstreamFailure::RemoteConnectionFailure,
        UpstreamFailure::Timeout,
      ];
      let (mut connects, mut releases, mut requests, mut responses) = (0, 0, 0, 0);
      let (mut upstream_writes, mut downstream_writes, mut closed) = (0, 0, 0);
      for _ in 0 .. number("RANDOM_CONNECTIONS", 3000) {
        let chain: Vec<Behavior> = (0 .. rnd() % 3).map(|_| one(rnd, &behaviors)).collect();
        let mut settings = if rnd().is_multiple_of(2) {
          test_settings()
        } else {
          Settings::default()
        };
        settings.proxy_100_continue = rnd().is_multiple_of(2);
        settings.max_requests_per_connection = one(rnd, &[0, 0, 0, 2]);
        settings.path.normalize_path = rnd().is_multiple_of(2);
        settings.path.merge_slashes = rnd().is_multiple_of(2);
        let (mut c, _log, mono) = connection_with_chain(chain.clone(), routes(), settings);
        let mut world = World::default();
        world.apply(format!("start {chain:?}"), &c.start());
        // What of the client's requests is not read yet.
        let mut incoming: Vec<u8> = Vec::new();
        for _ in 0 .. rnd() % 120 {
          if c.is_closed() {
            break;
          }
          let nothing = || (String::new(), Vec::new());
          let (event, actions) = match rnd() % 16 {
            0 ..= 4 if !world.closing => {
              if incoming.is_empty() {
                let (request, method) = any_request(rnd);
                world.client.methods.push_back(method);
                incoming = request;
              }
              let n = if rnd().is_multiple_of(3) {
                (rnd() % (incoming.len() as u64 + 1)) as usize
              } else {
                incoming.len()
              };
              let read: Vec<u8> = incoming.drain(.. n).collect();
              let mut actions = c.on_downstream_data(&read, false);
              actions.extend(c.end_read());
              (
                format!("read {:?}", String::from_utf8_lossy(&read)),
                actions,
              )
            },
            5 | 6 => match take(rnd, &mut world.connecting) {
              Some(id) => {
                if rnd().is_multiple_of(2) {
                  c.on_upstream_host(
                    id,
                    UpstreamHost::new("10.0.0.1:80".into(), "h".into(), rnd() % 3),
                  );
                }
                match rnd() % 8 {
                  0 => {
                    let failure = one(rnd, &failures);
                    (
                      format!("upstream {id} {failure:?}"),
                      c.on_upstream_failure(id, failure, "reason"),
                    )
                  },
                  1 => {
                    world.connecting.push(id);
                    (format!("upstream {id} pending"), c.on_upstream_pending(id))
                  },
                  _ => {
                    world.ready.push(id);
                    (format!("upstream {id} ready"), c.on_upstream_ready(id))
                  },
                }
              },
              None => nothing(),
            },
            7 ..= 10 => match take(rnd, &mut world.ready) {
              Some(id) => {
                let response = any_response(rnd);
                let end = rnd().is_multiple_of(8);
                let cut = if rnd().is_multiple_of(3) {
                  (rnd() % (response.len() as u64 + 1)) as usize
                } else {
                  response.len()
                };
                let mut actions = c.on_upstream_data(id, &response[.. cut], false);
                actions.extend(c.on_upstream_data(id, &response[cut ..], end));
                world.ready.push(id);
                (
                  format!(
                    "upstream {id} data {:?} at {cut} end {end}",
                    String::from_utf8_lossy(&response)
                  ),
                  actions,
                )
              },
              None => nothing(),
            },
            11 => match take(rnd, &mut world.ready) {
              Some(id) => (format!("upstream {id} closed"), c.on_upstream_close(id)),
              None => nothing(),
            },
            12 => match take(rnd, &mut world.timers) {
              Some(token) => {
                mono.fetch_add(rnd() % 100, Ordering::SeqCst);
                (format!("timer {token}"), c.on_timer(token))
              },
              None => nothing(),
            },
            13 => match rnd() % 4 {
              0 => ("poll".to_string(), c.poll()),
              1 => ("drain".to_string(), c.on_drain(rnd() % 100)),
              2 => ("filter events".to_string(), c.on_filter_events()),
              _ => ("end of read".to_string(), c.end_read()),
            },
            14 if !world.closing && rnd().is_multiple_of(4) => {
              ("client's end".to_string(), c.on_downstream_data(&[], true))
            },
            _ => nothing(),
          };
          world.apply(event, &actions);
          // Envoy closes the connection it was asked to, at once or after more comes.
          if world.closing && rnd().is_multiple_of(2) {
            break;
          }
        }
        closed += usize::from(world.closing);
        // The connection closes, as it asked to or as the client did, and leaves nothing.
        world.apply("closed".to_string(), &c.on_close_event(world.closing));
        assert!(
          world.connecting.is_empty() && world.ready.is_empty(),
          "upstream connections {:?} and {:?} are left, after\n{}",
          world.connecting,
          world.ready,
          world.trace.join("\n")
        );
        responses += world.client.messages;
        requests += world.requests;
        connects += world.connects;
        releases += world.releases;
        upstream_writes += world.upstream_writes;
        downstream_writes += world.downstream_writes;
      }
      // Requests went upstream and their responses to the client, and connections were reused
      // and closed.
      assert!(
        connects > 3000
          && releases > 700
          && requests > 1500
          && responses > 3000
          && upstream_writes > 3000
          && downstream_writes > 4000
          && closed > 1500,
        "{connects} {releases} {requests} {responses} {upstream_writes} {downstream_writes} \
         {closed}"
      );
    }

    /// An upstream of an HTTP/2 connection's streams: one that reads requests over HTTP/1.1, or
    /// an HTTP/2 server with the streams it has not answered, each with whether its response
    /// began.
    enum Peer {
      Http1(Reader),
      Http2(Box<crate::codec::http2::Http2Server>, Vec<(u64, bool)>),
    }

    use crate::multiplex::ConnectionManager;

    /// What Envoy has for an HTTP/2 connection, as its actions left it.
    #[derive(Default)]
    struct Http2World {
      connecting: Vec<UpstreamId>,
      ready: Vec<UpstreamId>,
      peers: HashMap<UpstreamId, Peer>,
      timers: Vec<u64>,
      /// The connection asked to be closed.
      closing: bool,
      connects: usize,
      parks: usize,
      /// The requests the HTTP/2 upstreams read.
      requests: usize,
      /// What happened, for when something is wrong.
      trace: Vec<String>,
    }

    impl Http2World {
      fn apply(
        &mut self,
        event: String,
        actions: Vec<Action>,
        c: &mut ConnectionManager,
        client: &mut crate::codec::http2::TestClient,
      ) {
        use crate::codec::http2::Http2Event;
        if !event.is_empty() {
          let did: Vec<String> = text(&actions)
            .into_iter()
            .map(|t| t.chars().take(60).collect())
            .collect();
          self.trace.push(brief(&format!("{event} -> {did:?}")));
        }
        let after = |trace: &[String]| trace.join("\n");
        for a in actions {
          match a {
            Action::UpstreamConnect { id, .. } => {
              assert!(
                !self.connecting.contains(&id) && !self.ready.contains(&id),
                "connection {id} is asked for twice, after\n{}",
                after(&self.trace)
              );
              self.connects += 1;
              self.connecting.push(id);
            },
            Action::UpstreamRelease(id) | Action::UpstreamPark(id) => {
              assert!(
                self.ready.contains(&id),
                "connection {id} is given back but not ready, after\n{}",
                after(&self.trace)
              );
              if let Some(Peer::Http2(_, streams)) = self.peers.remove(&id) {
                assert!(
                  streams.is_empty(),
                  "connection {id} is given back with the streams {streams:?}, after\n{}",
                  after(&self.trace)
                );
              }
              c.take_parked(id);
              self.parks += 1;
              self.ready.retain(|c| *c != id);
            },
            Action::UpstreamClose(id) => {
              self.peers.remove(&id);
              self.connecting.retain(|c| *c != id);
              self.ready.retain(|c| *c != id);
            },
            Action::Upstream { id, bytes } => {
              assert!(
                self.ready.contains(&id),
                "connection {id} is written to but not ready, after\n{}",
                after(&self.trace)
              );
              match self.peers.get_mut(&id) {
                Some(Peer::Http2(server, streams)) => {
                  server.dispatch(&bytes, false);
                  while let Some(e) = server.poll() {
                    match e {
                      Http2Event::Headers { stream, .. } => {
                        streams.push((stream, false));
                        self.requests += 1;
                      },
                      Http2Event::Reset { stream, .. } => streams.retain(|s| s.0 != stream),
                      Http2Event::Error { .. } | Http2Event::Flood { .. } => panic!(
                        "upstream {id} cannot read what is written to it: {e:?}, after\n{}",
                        after(&self.trace)
                      ),
                      _ => {},
                    }
                  }
                },
                Some(Peer::Http1(reader)) => {
                  if let Err(e) = reader.read(&bytes) {
                    panic!("to upstream {id}: {e}, after\n{}", after(&self.trace));
                  }
                },
                None => {},
              }
            },
            Action::UpstreamHalfClose(id) => assert!(
              self.ready.contains(&id),
              "connection {id} is ended but not ready, after\n{}",
              after(&self.trace)
            ),
            Action::SetTimer { token, .. } => self.timers.push(token),
            Action::CancelTimer(token) => self.timers.retain(|t| *t != token),
            Action::Close { .. } | Action::Abort { .. } => self.closing = true,
            Action::Downstream(b) => client.input(&b),
            _ => {},
          }
        }
      }
    }

    /// Streams at random on HTTP/2 connections, through filters and routes of many kinds to a
    /// cluster that takes HTTP/2, with what Envoy tells a connection in any order: upstream
    /// connections that come while others are made, fail, answer and close, timers that fire,
    /// drains and the client going away. The streams share the upstream connections, each of
    /// which reads what is written to it, and none is left when the connection is over.
    #[test]
    fn http2_streams_at_random_share_their_upstreams_or_end() {
      use crate::codec::http2::{Http2Server, Http2Settings, TestClient};
      use crate::multiplex::CodecType;
      use bytes::Bytes;
      let number = |name: &str, default: u64| {
        std::env::var(name)
          .ok()
          .and_then(|v| v.parse().ok())
          .unwrap_or(default)
      };
      let mut seed = number("RANDOM_SEED", 0x9E37_79B9_7F4A_7C15) | 1;
      let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
      };
      let rnd = &mut rnd;
      let behaviors = [
        Behavior::Pass,
        Behavior::Annotate,
        Behavior::Deny,
        Behavior::Buffer,
        Behavior::Steer,
        Behavior::Control,
        Behavior::Callout,
        Behavior::Stream,
        Behavior::Watermark,
      ];
      let failures = [
        UpstreamFailure::ClusterNotFound,
        UpstreamFailure::NoHealthyUpstream,
        UpstreamFailure::Overflow,
        UpstreamFailure::LocalConnectionFailure,
        UpstreamFailure::RemoteConnectionFailure,
        UpstreamFailure::Timeout,
      ];
      let paths = [
        "/",
        "/",
        "/",
        "/",
        "/retry",
        "/retry",
        "/direct",
        "/rewrite/a",
        "/mirror",
        "/quick",
      ];
      let (mut connects, mut parks, mut requests, mut closed) = (0, 0, 0, 0);
      for _ in 0 .. number("RANDOM_CONNECTIONS", 1500) {
        let chain: Vec<Behavior> = (0 .. rnd() % 3).map(|_| one(rnd, &behaviors)).collect();
        // The connection manager's timeouts, for one connection in three.
        let timeouts = if rnd().is_multiple_of(3) {
          TimeoutSettings {
            request_headers_ms: one(rnd, &[0, 5]),
            request_ms: one(rnd, &[0, 50]),
            stream_idle_ms: one(rnd, &[0, 30]),
            idle_ms: one(rnd, &[0, 200]),
            drain_ms: 10,
            ..TimeoutSettings::none()
          }
        } else {
          TimeoutSettings::none()
        };
        let settings = Settings {
          codec_type: CodecType::Http2,
          timeouts,
          ..test_settings()
        };
        let (shared, _log, mono) = shared_with_chain(chain.clone(), routes(), settings);
        let mut c = ConnectionManager::new(shared);
        // For one connection in three, the cluster takes the HTTP version its connections
        // negotiate, at random.
        let backend = vec!["backend".to_string()];
        let auto = rnd().is_multiple_of(3);
        let mut d = crate::downstream::tests::FakeConnection {
          http2_clusters: if auto { Vec::new() } else { backend.clone() },
          auto_clusters: if auto { backend } else { Vec::new() },
          ..Default::default()
        };
        // The hosts the load balancer picks for the first streams that could share a
        // connection, of two; it picks none for the rest, which share any.
        d.chosen_hosts.insert(
          "backend".to_string(),
          (0 .. rnd() % 8)
            .map(|_| {
              let id = 1 + rnd() % 2;
              (id, format!("10.0.0.{id}:80"))
            })
            .collect(),
        );
        let mut client = TestClient::new();
        let mut world = Http2World::default();
        // The responses awaited, and the requests whose bodies go on.
        let (mut awaited, mut bodies) = (Vec::new(), Vec::new());
        // What the client wrote that the connection has not read: a read ends anywhere now
        // and then, in a frame's head or in a header, and the rest comes with a later one.
        let mut unread: Vec<u8> = Vec::new();
        let mut read =
          |rnd: &mut dyn FnMut() -> u64, c: &mut ConnectionManager, client: &mut TestClient| {
            unread.extend(client.output());
            let n = if rnd().is_multiple_of(4) {
              (rnd() % (unread.len() as u64 + 1)) as usize
            } else {
              unread.len()
            };
            let bytes: Vec<u8> = unread.drain(.. n).collect();
            c.on_downstream_data(&bytes, false)
          };
        crate::downstream::scoped(&mut d, || {
          let started = c.start();
          world.apply(format!("start {chain:?}"), started, &mut c, &mut client);
          for _ in 0 .. rnd() % 150 {
            if c.is_closed() {
              break;
            }
            let nothing = || (String::new(), Vec::new());
            let (event, actions) = match rnd() % 16 {
              0 ..= 3 if !world.closing => {
                let path = one(rnd, &paths);
                let end = !rnd().is_multiple_of(3);
                let request = http::Request::builder()
                  .method(if end { "GET" } else { "POST" })
                  .uri(format!("http://h{path}"))
                  .body(())
                  .unwrap();
                if let Some((response, body)) = client.try_request(request, end) {
                  awaited.push(response);
                  if !end {
                    bodies.push(body);
                  }
                }
                (
                  format!("request {path} end {end}"),
                  read(rnd, &mut c, &mut client),
                )
              },
              4 => match take(rnd, &mut bodies) {
                Some(mut body) => {
                  let what = one(rnd, &["reset", "end", "more", "more"]);
                  match what {
                    "reset" => body.send_reset(h2::Reason::CANCEL),
                    "end" => drop(body.send_data(Bytes::from_static(b"the end"), true)),
                    _ => {
                      let _ = body.send_data(Bytes::from_static(b"more"), false);
                      bodies.push(body);
                    },
                  }
                  (format!("body {what}"), read(rnd, &mut c, &mut client))
                },
                None => nothing(),
              },
              // The client gives a request up.
              5 if rnd().is_multiple_of(3) => match take(rnd, &mut awaited) {
                Some(response) => {
                  drop(response);
                  ("given up".to_string(), read(rnd, &mut c, &mut client))
                },
                None => nothing(),
              },
              6 | 7 => match take(rnd, &mut world.connecting) {
                Some(id) => {
                  if !rnd().is_multiple_of(4) {
                    let host = 1 + rnd() % 2;
                    c.on_upstream_host(
                      id,
                      UpstreamHost::new(format!("10.0.0.{host}:80"), "h".into(), host),
                    );
                  }
                  match rnd() % 8 {
                    0 => {
                      let failure = one(rnd, &failures);
                      (
                        format!("upstream {id} {failure:?}"),
                        c.on_upstream_failure(id, failure, "reason"),
                      )
                    },
                    1 | 2 => {
                      world.connecting.push(id);
                      (format!("upstream {id} pending"), c.on_upstream_pending(id))
                    },
                    _ => {
                      if c.upstream_auto(id) {
                        c.settle_upstream(id, rnd().is_multiple_of(2));
                      }
                      let peer = if c.upstream_http2(id) {
                        let server = Http2Server::new(&Http2Settings::default());
                        Peer::Http2(Box::new(server), Vec::new())
                      } else {
                        Peer::Http1(Reader {
                          requests: true,
                          ..Default::default()
                        })
                      };
                      world.peers.insert(id, peer);
                      world.ready.push(id);
                      (format!("upstream {id} ready"), c.on_upstream_ready(id))
                    },
                  }
                },
                None => nothing(),
              },
              8 ..= 11 => match take(rnd, &mut world.ready) {
                Some(id) => {
                  world.ready.push(id);
                  match world.peers.get_mut(&id) {
                    Some(Peer::Http2(server, streams)) => {
                      let mut did = "nothing".to_string();
                      if !streams.is_empty() {
                        let i = (rnd() % streams.len() as u64) as usize;
                        let (stream, began) = streams[i];
                        let mut over = true;
                        match rnd() % 8 {
                          0 => {
                            did = format!("reset {stream}");
                            server.reset(stream);
                          },
                          _ if !began => {
                            let status = one(rnd, &["200", "200", "200", "404", "500", "503"]);
                            over = rnd().is_multiple_of(2);
                            did = format!("{status} on {stream} end {over}");
                            let mut headers = HeaderMap::new();
                            headers.add(b":status", status.as_bytes());
                            server.encode_headers(stream, &headers, over);
                          },
                          1 => {
                            did = format!("trailers on {stream}");
                            let mut trailers = HeaderMap::new();
                            trailers.add(b"x-t", b"1");
                            server.encode_trailers(stream, &trailers);
                          },
                          _ => {
                            over = rnd().is_multiple_of(3);
                            did = format!("data on {stream} end {over}");
                            server.encode_data(stream, b"hello", over);
                          },
                        }
                        if over {
                          streams.swap_remove(i);
                        } else {
                          streams[i].1 = true;
                        }
                      }
                      let out = server.take_output();
                      let cut = if rnd().is_multiple_of(3) {
                        (rnd() % (out.len() as u64 + 1)) as usize
                      } else {
                        out.len()
                      };
                      let mut actions = c.on_upstream_data(id, &out[.. cut], false);
                      actions.extend(c.on_upstream_data(id, &out[cut ..], false));
                      (format!("upstream {id} {did} at {cut}"), actions)
                    },
                    Some(Peer::Http1(_)) => {
                      let response = any_response(rnd);
                      let end = rnd().is_multiple_of(8);
                      (
                        format!(
                          "upstream {id} data {:?} end {end}",
                          String::from_utf8_lossy(&response)
                        ),
                        c.on_upstream_data(id, &response, end),
                      )
                    },
                    None => nothing(),
                  }
                },
                None => nothing(),
              },
              12 => match take(rnd, &mut world.ready) {
                Some(id) => {
                  world.peers.remove(&id);
                  (format!("upstream {id} closed"), c.on_upstream_close(id))
                },
                None => nothing(),
              },
              13 => match take(rnd, &mut world.timers) {
                Some(token) => {
                  mono.fetch_add(rnd() % 100, Ordering::SeqCst);
                  (format!("timer {token}"), c.on_timer(token))
                },
                None => nothing(),
              },
              14 => match rnd() % 12 {
                0 => ("poll".to_string(), c.poll()),
                1 => ("drain".to_string(), c.on_drain(rnd() % 100)),
                2 => ("filter events".to_string(), c.on_filter_events()),
                3 if !world.closing => {
                  ("client's end".to_string(), c.on_downstream_data(&[], true))
                },
                4 ..= 7 => ("read".to_string(), read(rnd, &mut c, &mut client)),
                _ => nothing(),
              },
              _ => nothing(),
            };
            world.apply(event, actions, &mut c, &mut client);
            // Envoy closes the connection it was asked to, at once or after more comes.
            if world.closing && rnd().is_multiple_of(2) {
              break;
            }
          }
          // The connection closes, as it asked to or as the client did, and leaves nothing.
          let over = c.on_close_event(world.closing);
          world.apply("closed".to_string(), over, &mut c, &mut client);
        });
        assert!(
          world.connecting.is_empty() && world.ready.is_empty(),
          "upstream connections {:?} and {:?} are left, after\n{}",
          world.connecting,
          world.ready,
          world.trace.join("\n")
        );
        closed += usize::from(world.closing);
        connects += world.connects;
        parks += world.parks;
        requests += world.requests;
      }
      // Connections were made and given back, more requests went upstream than connections were
      // made for, and connections closed.
      assert!(
        connects > 4000 && parks > 300 && requests > connects && closed > 200,
        "{connects} {parks} {requests} {closed}"
      );
    }
  }
}
