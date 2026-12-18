//! Envoy's fault injection filter (`envoy.filters.http.fault`): delays and aborts requests and
//! limits the rate of responses by the most specific configuration of the route, or the filter's.

use super::stream_rate_limiter::{Clock, StreamRateLimiter, TokenBucket, DEFAULT_FILL_INTERVAL};
use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  Direction,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  ResponseFlag,
  TrailersStatus,
};
use crate::headers::HeaderMap;
use crate::metrics::{Counter, Gauge};
use crate::router::matcher::HeaderMatcher;
use crate::router::mutation::HeaderMutations;
use crate::router::{fractional_percent, simple_atoi_u64, RouteConfig};
use crate::timers::{TimerService, Timers};
use crate::{runtime, with};
use envoy_types::pb::envoy::config::core::v3::HeaderValueOption;
use envoy_types::pb::envoy::extensions::filters::common::fault::v3::fault_delay::FaultDelaySecifier;
use envoy_types::pb::envoy::extensions::filters::common::fault::v3::fault_rate_limit::LimitType;
use envoy_types::pb::envoy::extensions::filters::common::fault::v3::{FaultDelay, FaultRateLimit};
use envoy_types::pb::envoy::extensions::filters::http::fault::v3::fault_abort::ErrorType;
use envoy_types::pb::envoy::extensions::filters::http::fault::v3::{FaultAbort, HttpFault};
use envoy_types::pb::envoy::r#type::v3::FractionalPercent;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Value};
use prost::Message;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault";
/// Route configurations are of the filter's own type.
pub const ROUTE_TYPE_URL: &str = TYPE_URL;

const DELAY_PERCENT_KEY: &str = "fault.http.delay.fixed_delay_percent";
const ABORT_PERCENT_KEY: &str = "fault.http.abort.abort_percent";
const DELAY_DURATION_KEY: &str = "fault.http.delay.fixed_duration_ms";
const ABORT_HTTP_STATUS_KEY: &str = "fault.http.abort.http_status";
const ABORT_GRPC_STATUS_KEY: &str = "fault.http.abort.grpc_status";
const MAX_ACTIVE_FAULTS_KEY: &str = "fault.http.max_active_faults";
const RESPONSE_RATE_LIMIT_PERCENT_KEY: &str = "fault.http.rate_limit.response_percent";

const ABORT_REQUEST: &[u8] = b"x-envoy-fault-abort-request";
const ABORT_REQUEST_PERCENTAGE: &[u8] = b"x-envoy-fault-abort-request-percentage";
const ABORT_GRPC_REQUEST: &[u8] = b"x-envoy-fault-abort-grpc-request";
const DELAY_REQUEST: &[u8] = b"x-envoy-fault-delay-request";
const DELAY_REQUEST_PERCENTAGE: &[u8] = b"x-envoy-fault-delay-request-percentage";
const THROUGHPUT_RESPONSE: &[u8] = b"x-envoy-fault-throughput-response";
const THROUGHPUT_RESPONSE_PERCENTAGE: &[u8] = b"x-envoy-fault-throughput-response-percentage";
const DOWNSTREAM_SERVICE_CLUSTER: &[u8] = b"x-envoy-downstream-service-cluster";
const DOWNSTREAM_SERVICE_NODE: &[u8] = b"x-envoy-downstream-service-node";

/// `FaultAbort.response_headers_to_add`, field 8, which the generated types do not have yet.
#[derive(Clone, PartialEq, Message)]
struct WithAbortHeaders {
  #[prost(message, optional, tag = "2")]
  abort: Option<AbortHeaders>,
}

#[derive(Clone, PartialEq, Message)]
struct AbortHeaders {
  #[prost(message, repeated, tag = "8")]
  response_headers_to_add: Vec<HeaderValueOption>,
}

/// The event of the delay timer.
const DELAY_ELAPSED: u64 = 1;
/// The event of the response limiter's token timer.
const RESPONSE_TOKENS: u64 = 2;

/// A validation error as Envoy reports it.
fn pgv(e: String) -> String {
  if e.contains("ValidationError.") {
    format!("Proto constraint validation failed ({e})")
  } else {
    e
  }
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  format!(
    "{message}ValidationError.{field}: embedded message failed validation | caused by {cause}"
  )
}

/// `HeaderPercentageProvider` for the header providers, the configured percentage for the fixed.
#[derive(Debug, Clone, Copy)]
struct Percentage {
  numerator: u64,
  denominator: u64,
  /// The header that may lower the numerator.
  header: Option<&'static [u8]>,
}

impl Percentage {
  fn new(p: Option<&FractionalPercent>, header: Option<&'static [u8]>) -> Self {
    let (numerator, denominator) = p.map_or((0, 100), fractional_percent);
    Self {
      numerator,
      denominator,
      header,
    }
  }

  fn of(&self, h: &HeaderMap) -> (u64, u64) {
    let from_header = self
      .header
      .and_then(|name| h.get(name))
      .and_then(simple_atoi_u64);
    // A value over `uint32_t`, which Envoy does not parse, is over the numerator too.
    match from_header {
      Some(v) => (v.min(self.numerator), self.denominator),
      None => (self.numerator, self.denominator),
    }
  }
}

#[derive(Debug)]
enum AbortKind {
  Http(u32),
  Grpc(u32),
  Header,
}

/// `FaultAbortConfig`.
#[derive(Debug)]
struct Abort {
  kind: AbortKind,
  percentage: Percentage,
  body: Vec<u8>,
  dry_run: bool,
  headers: HeaderMutations,
}

impl Abort {
  fn new(a: &FaultAbort, response_headers_to_add: &[HeaderValueOption]) -> Result<Self, String> {
    let kind = match &a.error_type {
      None => return Err(invalid("FaultAbort", "ErrorType", "value is required")),
      Some(ErrorType::HttpStatus(s)) if !(200 .. 600).contains(s) => {
        return Err(invalid(
          "FaultAbort",
          "HttpStatus",
          "value must be inside range [200, 600)",
        ))
      },
      Some(ErrorType::HttpStatus(s)) => AbortKind::Http(*s),
      Some(ErrorType::GrpcStatus(s)) => AbortKind::Grpc(*s),
      Some(ErrorType::HeaderAbort(_)) => AbortKind::Header,
      Some(_) => return Err(invalid("FaultAbort", "ErrorType", "value is required")),
    };
    if response_headers_to_add.len() > 10 {
      return Err(invalid(
        "FaultAbort",
        "ResponseHeadersToAdd",
        "value must contain no more than 10 item(s)",
      ));
    }
    if matches!(kind, AbortKind::Grpc(_))
      && response_headers_to_add.iter().any(|o| {
        o.header
          .as_ref()
          .is_some_and(|h| h.key.eq_ignore_ascii_case("grpc-status"))
      })
    {
      return Err(
        "grpc-status cannot be set in response_headers_to_add when abort.grpc_status is configured"
          .to_string(),
      );
    }
    let header = matches!(kind, AbortKind::Header).then_some(ABORT_REQUEST_PERCENTAGE);
    Ok(Self {
      kind,
      percentage: Percentage::new(a.percentage.as_ref(), header),
      body: a.response_body.clone().into_bytes(),
      dry_run: a.dry_run,
      headers: HeaderMutations::new(response_headers_to_add, &[])?,
    })
  }

  fn http_status(&self, h: &HeaderMap) -> Option<u64> {
    match self.kind {
      AbortKind::Http(s) => Some(u64::from(s)),
      AbortKind::Grpc(_) => None,
      AbortKind::Header => h
        .get(ABORT_REQUEST)
        .and_then(simple_atoi_u64)
        .filter(|c| (200 .. 600).contains(c)),
    }
  }

  fn grpc_status(&self, h: &HeaderMap) -> Option<u64> {
    match self.kind {
      AbortKind::Http(_) => None,
      AbortKind::Grpc(s) => Some(u64::from(s)),
      AbortKind::Header => h.get(ABORT_GRPC_REQUEST).and_then(simple_atoi_u64),
    }
  }
}

/// `FaultDelayConfig`.
#[derive(Debug)]
struct Delay {
  /// The fixed delay in milliseconds, or `None` for the header's.
  fixed_ms: Option<u64>,
  percentage: Percentage,
}

impl Delay {
  fn new(d: &FaultDelay) -> Result<Self, String> {
    let fixed_ms = match &d.fault_delay_secifier {
      Some(FaultDelaySecifier::FixedDelay(t)) => {
        if t.seconds < 0 || (t.seconds == 0 && t.nanos <= 0) {
          return Err(invalid(
            "FaultDelay",
            "FixedDelay",
            "value must be greater than 0s",
          ));
        }
        Some(t.seconds as u64 * 1000 + (t.nanos.max(0) as u64) / 1_000_000)
      },
      Some(FaultDelaySecifier::HeaderDelay(_)) => None,
      _ => {
        return Err(invalid(
          "FaultDelay",
          "FaultDelaySecifier",
          "value is required",
        ))
      },
    };
    let header = fixed_ms.is_none().then_some(DELAY_REQUEST_PERCENTAGE);
    Ok(Self {
      fixed_ms,
      percentage: Percentage::new(d.percentage.as_ref(), header),
    })
  }

  fn duration_ms(&self, h: &HeaderMap) -> Option<u64> {
    self
      .fixed_ms
      .or_else(|| h.get(DELAY_REQUEST).and_then(simple_atoi_u64))
  }
}

/// `FaultRateLimitConfig`: the rate responses are limited to.
#[derive(Debug)]
struct RateLimit {
  /// The fixed limit in KiB a second, or `None` for the header's.
  fixed_kbps: Option<u64>,
  percentage: Percentage,
}

impl RateLimit {
  fn new(r: &FaultRateLimit) -> Result<Self, String> {
    let fixed_kbps = match &r.limit_type {
      Some(LimitType::FixedLimit(f)) => {
        if f.limit_kbps < 1 {
          return Err(embedded(
            "FaultRateLimit",
            "FixedLimit",
            invalid(
              "FaultRateLimit_FixedLimit",
              "LimitKbps",
              "value must be greater than or equal to 1",
            ),
          ));
        }
        Some(f.limit_kbps)
      },
      Some(LimitType::HeaderLimit(_)) => None,
      _ => return Err(invalid("FaultRateLimit", "LimitType", "value is required")),
    };
    let header = fixed_kbps
      .is_none()
      .then_some(THROUGHPUT_RESPONSE_PERCENTAGE);
    Ok(Self {
      fixed_kbps,
      percentage: Percentage::new(r.percentage.as_ref(), header),
    })
  }

  /// The limit of a request with the headers `h`, which a header's value of 0 does not set.
  fn kbps(&self, h: &HeaderMap) -> Option<u64> {
    self.fixed_kbps.or_else(|| {
      h.get(THROUGHPUT_RESPONSE)
        .and_then(simple_atoi_u64)
        .filter(|v| *v != 0)
    })
  }
}

/// `FaultSettings`: the filter's or a route's.
#[derive(Debug)]
struct Settings {
  headers: Vec<HeaderMatcher>,
  delay_percent_runtime: String,
  abort_percent_runtime: String,
  delay_duration_runtime: String,
  abort_http_status_runtime: String,
  abort_grpc_status_runtime: String,
  max_active_faults_runtime: String,
  response_rate_limit_percent_runtime: String,
  filter_metadata: Struct,
  abort: Option<Abort>,
  delay: Option<Delay>,
  response_rate_limit: Option<RateLimit>,
  upstream_cluster: String,
  downstream_nodes: HashSet<String>,
  max_active_faults: Option<u32>,
}

fn or_default(value: &str, default: &str) -> String {
  if value.is_empty() { default } else { value }.to_string()
}

impl Settings {
  /// Declares the runtime keys, so it must be called on the main thread.
  fn new(c: &HttpFault, abort_headers: &[HeaderValueOption]) -> Result<Self, String> {
    let response_rate_limit = c
      .response_rate_limit
      .as_ref()
      .map(RateLimit::new)
      .transpose()
      .map_err(|e| embedded("HTTPFault", "ResponseRateLimit", e))?;
    let delay = c
      .delay
      .as_ref()
      .map(Delay::new)
      .transpose()
      .map_err(|e| embedded("HTTPFault", "Delay", e))?;
    let abort = c
      .abort
      .as_ref()
      .map(|a| Abort::new(a, abort_headers))
      .transpose()
      .map_err(|e| {
        if e.contains("ValidationError.") {
          embedded("HTTPFault", "Abort", e)
        } else {
          e
        }
      })?;
    let headers = c
      .headers
      .iter()
      .map(HeaderMatcher::new)
      .collect::<Result<Vec<_>, _>>()?;
    let s = Self {
      headers,
      delay_percent_runtime: or_default(&c.delay_percent_runtime, DELAY_PERCENT_KEY),
      abort_percent_runtime: or_default(&c.abort_percent_runtime, ABORT_PERCENT_KEY),
      delay_duration_runtime: or_default(&c.delay_duration_runtime, DELAY_DURATION_KEY),
      abort_http_status_runtime: or_default(&c.abort_http_status_runtime, ABORT_HTTP_STATUS_KEY),
      abort_grpc_status_runtime: or_default(&c.abort_grpc_status_runtime, ABORT_GRPC_STATUS_KEY),
      max_active_faults_runtime: or_default(&c.max_active_faults_runtime, MAX_ACTIVE_FAULTS_KEY),
      response_rate_limit_percent_runtime: or_default(
        &c.response_rate_limit_percent_runtime,
        RESPONSE_RATE_LIMIT_PERCENT_KEY,
      ),
      filter_metadata: c.filter_metadata.clone().unwrap_or_default(),
      abort,
      delay,
      response_rate_limit,
      upstream_cluster: c.upstream_cluster.clone(),
      downstream_nodes: c.downstream_nodes.iter().cloned().collect(),
      max_active_faults: c.max_active_faults.map(|v| v.value),
    };
    for key in [
      &s.delay_percent_runtime,
      &s.abort_percent_runtime,
      &s.delay_duration_runtime,
      &s.abort_http_status_runtime,
      &s.abort_grpc_status_runtime,
      &s.max_active_faults_runtime,
      &s.response_rate_limit_percent_runtime,
    ] {
      runtime::declare_integer(key);
    }
    Ok(s)
  }

  fn matches(&self, cb: &mut dyn FilterCallbacks) -> bool {
    if !self.upstream_cluster.is_empty() && cb.cluster_name() != Some(&self.upstream_cluster) {
      return false;
    }
    let empty = HeaderMap::new();
    let h = cb.headers(HeaderKind::RequestHeaders).unwrap_or(&empty);
    if !self.downstream_nodes.is_empty() {
      let node = h
        .get(DOWNSTREAM_SERVICE_NODE)
        .and_then(|v| std::str::from_utf8(v).ok());
      if !node.is_some_and(|n| self.downstream_nodes.contains(n)) {
        return false;
      }
    }
    self.headers.iter().all(|m| m.matches(h))
  }
}

#[derive(Debug)]
struct Stats {
  aborts_dry_run: Counter,
  aborts_injected: Counter,
  delays_injected: Counter,
  faults_overflow: Counter,
  response_rl_injected: Counter,
  active_faults: Gauge,
}

impl Stats {
  /// `<stat_prefix>fault.<stat>`.
  fn new(ctx: &FactoryContext) -> Self {
    let counter = |name: &str| ctx.counter(&format!("fault.{name}"));
    Self {
      aborts_dry_run: counter("aborts_dry_run"),
      aborts_injected: counter("aborts_injected"),
      delays_injected: counter("delays_injected"),
      faults_overflow: counter("faults_overflow"),
      response_rl_injected: counter("response_rl_injected"),
      active_faults: ctx.gauge("fault.active_faults"),
    }
  }
}

/// The values of the `active_faults` gauges, by name, which every filter of the name shares as
/// Envoy's stats scope does.
fn active_faults(name: &str) -> Arc<AtomicU64> {
  static ACTIVE: LazyLock<Mutex<HashMap<String, Arc<AtomicU64>>>> = LazyLock::new(Default::default);
  let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
  active.entry(name.to_string()).or_default().clone()
}

/// `FaultFilterConfig`.
struct Config {
  /// The filter's configured name, the namespace of its dynamic metadata.
  name: String,
  settings: Settings,
  stats: Stats,
  active: Arc<AtomicU64>,
  timers: Arc<dyn Timers>,
  clock: Clock,
  random: Arc<dyn Fn() -> u64 + Send + Sync>,
}

fn settings(config: &[u8]) -> Result<Settings, String> {
  let c = HttpFault::decode(config).map_err(|e| e.to_string())?;
  let extra = WithAbortHeaders::decode(config).map_err(|e| e.to_string())?;
  let abort_headers = extra.abort.unwrap_or_default().response_headers_to_add;
  Settings::new(&c, &abort_headers).map_err(pgv)
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let settings = settings(config)?;
  Ok(Box::new(Factory(Arc::new(Config {
    name: ctx.filter_name.to_string(),
    settings,
    stats: Stats::new(ctx),
    active: active_faults(&format!("http.{}.fault.active_faults", ctx.stat_prefix)),
    timers: TimerService::global().clone(),
    clock: Arc::new(crate::clock::monotonic),
    random: Arc::new(|| uuid::Uuid::new_v4().as_u64_pair().0),
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  Ok(Arc::new(settings(config)?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter::new(self.0.clone()))
  }
}

/// The runtime keys of the request's downstream cluster, which take the place of the settings'.
struct DownstreamCluster {
  delay_percent: String,
  abort_percent: String,
  delay_duration: String,
  abort_http_status: String,
  abort_grpc_status: String,
}

impl DownstreamCluster {
  fn new(name: &str) -> Self {
    Self {
      delay_percent: format!("fault.http.{name}.delay.fixed_delay_percent"),
      abort_percent: format!("fault.http.{name}.abort.abort_percent"),
      delay_duration: format!("fault.http.{name}.delay.fixed_duration_ms"),
      abort_http_status: format!("fault.http.{name}.abort.http_status"),
      abort_grpc_status: format!("fault.http.{name}.abort.grpc_status"),
    }
  }
}

struct Filter {
  config: Arc<Config>,
  /// The route's settings, which take the place of the filter's.
  route: Option<RouteConfig>,
  downstream_cluster: Option<DownstreamCluster>,
  /// The pending delay timer.
  timer: Option<u64>,
  /// What limits the rate of the response.
  response_limiter: Option<StreamRateLimiter>,
  /// Whether the stream counts in `active_faults`, once whatever its faults are.
  fault_active: bool,
}

/// An abort's HTTP status, and gRPC status if it is a gRPC abort.
type AbortStatus = (u32, Option<u32>);

impl Filter {
  fn new(config: Arc<Config>) -> Self {
    Self {
      config,
      route: None,
      downstream_cluster: None,
      timer: None,
      response_limiter: None,
      fault_active: false,
    }
  }

  fn settings(&self) -> &Settings {
    self
      .route
      .as_ref()
      .and_then(|r| r.downcast_ref::<Settings>())
      .unwrap_or(&self.config.settings)
  }

  fn random(&self) -> u64 {
    (self.config.random)()
  }

  /// `maybeSetupResponseRateLimit`.
  fn maybe_setup_response_rate_limit(&mut self, cb: &mut dyn FilterCallbacks, h: &HeaderMap) {
    let s = self.settings();
    let Some(limit) = s.response_rate_limit.as_ref() else {
      return;
    };
    // No key of the downstream cluster takes this one's place, as in Envoy.
    let key = &s.response_rate_limit_percent_runtime;
    if !runtime::fraction_enabled(key, limit.percentage.of(h), self.random()) {
      return;
    }
    let Some(kbps) = limit.kbps(h) else {
      return;
    };
    let config = self.config.clone();
    // The stream's own bucket, of a second's worth of the limit.
    let bucket = TokenBucket::shared(kbps, DEFAULT_FILL_INTERVAL, (config.clock)());
    let Some(limiter) = StreamRateLimiter::new(
      cb,
      Direction::Encode,
      RESPONSE_TOKENS,
      bucket,
      DEFAULT_FILL_INTERVAL,
      config.clock.clone(),
      config.timers.clone(),
    ) else {
      return;
    };
    if !self.try_inc_active_faults() {
      return;
    }
    self.record(|s| &s.response_rl_injected);
    self.response_limiter = Some(limiter);
  }

  fn delay_ms(&self, h: &HeaderMap) -> Option<u64> {
    let s = self.settings();
    let delay = s.delay.as_ref()?;
    let ds = self.downstream_cluster.as_ref();
    let key = ds.map_or(&s.delay_percent_runtime, |d| &d.delay_percent);
    if !runtime::fraction_enabled(key, delay.percentage.of(h), self.random()) {
      return None;
    }
    let configured = delay.duration_ms(h)?;
    let mut ms = runtime::integer(&s.delay_duration_runtime, configured);
    if let Some(d) = ds {
      ms = runtime::integer(&d.delay_duration, ms);
    }
    (ms > 0).then_some(ms)
  }

  fn abort_status(&self, h: &HeaderMap) -> Option<AbortStatus> {
    let s = self.settings();
    let abort = s.abort.as_ref()?;
    let ds = self.downstream_cluster.as_ref();
    let key = ds.map_or(&s.abort_percent_runtime, |d| &d.abort_percent);
    if !runtime::fraction_enabled(key, abort.percentage.of(h), self.random()) {
      return None;
    }
    if let Some(default) = abort.http_status(h) {
      let mut status = runtime::integer(&s.abort_http_status_runtime, default);
      if let Some(d) = ds {
        status = runtime::integer(&d.abort_http_status, default);
      }
      // `Http::Code` is a `uint16_t`.
      return Some((u32::from(status as u16), None));
    }
    let default = abort.grpc_status(h)?;
    let mut status = runtime::integer(&s.abort_grpc_status_runtime, default);
    if let Some(d) = ds {
      status = runtime::integer(&d.abort_grpc_status, default);
    }
    Some((200, Some(status as u32)))
  }

  fn dry_run(&self) -> bool {
    self.settings().abort.as_ref().is_some_and(|a| a.dry_run)
  }

  fn try_inc_active_faults(&mut self) -> bool {
    if self.fault_active {
      return true;
    }
    let s = self.settings();
    let max = runtime::integer(
      &s.max_active_faults_runtime,
      s.max_active_faults.map_or(u64::MAX, u64::from),
    );
    let config = &self.config;
    if config.active.load(Ordering::Relaxed) >= max {
      config.stats.faults_overflow.inc();
      return false;
    }
    config.stats.active_faults.inc();
    config.active.fetch_add(1, Ordering::Relaxed);
    self.fault_active = true;
    true
  }

  fn dec_active_faults(&mut self) {
    if std::mem::take(&mut self.fault_active) {
      self.config.stats.active_faults.dec();
      self.config.active.fetch_sub(1, Ordering::Relaxed);
    }
  }

  fn record(&self, counter: impl Fn(&Stats) -> &Counter) {
    counter(&self.config.stats).inc();
  }

  fn set_filter_metadata(&self, cb: &mut dyn FilterCallbacks) {
    let metadata = self.settings().filter_metadata.clone();
    if let Some(m) = cb.dynamic_metadata_mut() {
      m.filter_metadata.insert(self.config.name.clone(), metadata);
    }
  }

  fn maybe_setup_delay(&mut self, cb: &mut dyn FilterCallbacks, h: &HeaderMap) -> bool {
    let Some(ms) = self.delay_ms(h) else {
      return false;
    };
    let Some(scheduler) = cb.new_scheduler() else {
      return false;
    };
    if !self.try_inc_active_faults() {
      return false;
    }
    let after = Duration::from_millis(ms);
    self.timer = Some(
      self
        .config
        .timers
        .schedule(after, Arc::new(scheduler), DELAY_ELAPSED),
    );
    self.record(|s| &s.delays_injected);
    cb.set_response_flag(ResponseFlag::DelayInjected);
    self.set_filter_metadata(cb);
    true
  }

  fn maybe_do_abort(&mut self, cb: &mut dyn FilterCallbacks, h: &HeaderMap) -> bool {
    let Some(status) = self.abort_status(h) else {
      return false;
    };
    if self.dry_run() {
      self.on_abort_dry_run(cb, status);
      return false;
    }
    if self.try_inc_active_faults() {
      self.abort_with_status(cb, status);
      return true;
    }
    false
  }

  fn abort_with_status(&self, cb: &mut dyn FilterCallbacks, (status, grpc_status): AbortStatus) {
    self.record(|s| &s.aborts_injected);
    cb.set_response_flag(ResponseFlag::FaultInjected);
    self.set_filter_metadata(cb);
    let abort = self.settings().abort.as_ref();
    let body = match abort {
      Some(a) if !a.body.is_empty() => a.body.clone(),
      _ => b"fault filter abort".to_vec(),
    };
    let mut headers = HeaderMap::new();
    headers.add(b":status", status.to_string().as_bytes());
    if let Some(a) = abort {
      let request = cb
        .headers(HeaderKind::RequestHeaders)
        .cloned()
        .unwrap_or_default();
      let info = cb.stream_info().unwrap_or_default();
      a.headers
        .apply_to_local_reply(&mut headers, &request, &info);
    }
    cb.send_local_reply(LocalReply {
      remove_headers: Vec::new(),
      status,
      headers: headers
        .iter()
        .filter(|(k, _)| *k != b":status")
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect(),
      body,
      details: "fault_filter_abort".to_string(),
      grpc_status,
    });
  }

  fn on_abort_dry_run(&self, cb: &mut dyn FilterCallbacks, (status, grpc_status): AbortStatus) {
    self.record(|s| &s.aborts_dry_run);
    let (field, value) = match grpc_status {
      Some(g) => ("grpc_status", g),
      None => ("http_status", status),
    };
    let number = with(|v: &mut Value| v.kind = Some(Kind::NumberValue(f64::from(value))));
    let fields = with(|s: &mut Struct| {
      s.fields.insert(field.to_string(), number);
    });
    let dry_run_abort = with(|v: &mut Value| v.kind = Some(Kind::StructValue(fields)));
    if let Some(m) = cb.dynamic_metadata_mut() {
      m.filter_metadata
        .entry(self.config.name.clone())
        .or_default()
        .fields
        .insert("dry_run_abort".to_string(), dry_run_abort);
    }
  }

  fn post_delay_injection(&mut self, cb: &mut dyn FilterCallbacks) {
    let h = cb
      .headers(HeaderKind::RequestHeaders)
      .cloned()
      .unwrap_or_default();
    if let Some(status) = self.abort_status(&h) {
      if !self.dry_run() {
        self.abort_with_status(cb, status);
        return;
      }
      self.on_abort_dry_run(cb, status);
    }
    // With a response rate limit configured, whether or not it limits this response, the fault
    // counts as active until the stream is over.
    if self.settings().response_rate_limit.is_none() {
      self.dec_active_faults();
    }
    cb.continue_decoding();
  }

  fn cancel_timer(&mut self) {
    if let Some(handle) = self.timer.take() {
      self.config.timers.cancel(handle);
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    self.route = cb.route_config();
    if !self.settings().matches(cb) {
      return HeadersStatus::Continue;
    }
    let h = cb
      .headers(HeaderKind::RequestHeaders)
      .cloned()
      .unwrap_or_default();
    if let Some(name) = h.get(DOWNSTREAM_SERVICE_CLUSTER) {
      let name = String::from_utf8_lossy(name);
      self.downstream_cluster = Some(DownstreamCluster::new(&name));
    }
    self.maybe_setup_response_rate_limit(cb, &h);
    if self.maybe_setup_delay(cb, &h) || self.maybe_do_abort(cb, &h) {
      return HeadersStatus::StopIteration;
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, _: &mut dyn FilterCallbacks, _: bool) -> DataStatus {
    if self.timer.is_some() {
      DataStatus::StopIterationAndWatermark
    } else {
      DataStatus::Continue
    }
  }

  fn on_request_trailers(&mut self, _: &mut dyn FilterCallbacks) -> TrailersStatus {
    if self.timer.is_some() {
      TrailersStatus::StopIteration
    } else {
      TrailersStatus::Continue
    }
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(limiter) = &mut self.response_limiter else {
      return DataStatus::Continue;
    };
    let data = cb
      .body_mut(BodyKind::ReceivedResponse)
      .map(std::mem::take)
      .unwrap_or_default();
    limiter.write_data(cb, data, end_stream, false);
    DataStatus::StopIterationNoBuffer
  }

  fn on_response_trailers(&mut self, _: &mut dyn FilterCallbacks) -> TrailersStatus {
    let held = self
      .response_limiter
      .as_mut()
      .is_some_and(|limiter| limiter.on_trailers());
    if held {
      TrailersStatus::StopIteration
    } else {
      TrailersStatus::Continue
    }
  }

  fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
    if event_id == DELAY_ELAPSED && self.timer.take().is_some() {
      self.post_delay_injection(cb);
    }
    if let Some(limiter) = self
      .response_limiter
      .as_mut()
      .filter(|l| l.expects(event_id))
    {
      if limiter.on_timer(cb).continue_iteration {
        cb.continue_encoding();
      }
    }
  }

  fn on_stream_complete(&mut self, _: &mut dyn FilterCallbacks) {
    self.cancel_timer();
    if let Some(limiter) = &mut self.response_limiter {
      limiter.destroy();
    }
    self.dec_active_faults();
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;
  use crate::filters::testing::{FakeCallbacks, FakeTimers};
  use crate::metrics::Update;
  use crate::runtime::tests::{with_values, Value as RuntimeValue};
  use envoy_types::pb::envoy::config::core::v3::HeaderValue;
  use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
  use envoy_types::pb::envoy::config::route::v3::HeaderMatcher as HeaderMatcherProto;
  use envoy_types::pb::envoy::extensions::filters::common::fault::v3::fault_delay::HeaderDelay;
  use envoy_types::pb::envoy::extensions::filters::common::fault::v3::FaultRateLimit;
  use envoy_types::pb::envoy::extensions::filters::http::fault::v3::fault_abort::HeaderAbort;
  use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::{RegexMatcher, StringMatcher};
  use envoy_types::pb::google::protobuf::{Duration as ProtoDuration, UInt32Value};

  fn percent(numerator: u32) -> Option<FractionalPercent> {
    Some(with(|p: &mut FractionalPercent| p.numerator = numerator))
  }

  fn http_abort(status: u32, numerator: u32) -> Option<FaultAbort> {
    Some(with(|a: &mut FaultAbort| {
      a.error_type = Some(ErrorType::HttpStatus(status));
      a.percentage = percent(numerator);
    }))
  }

  fn fixed_delay(ms: i32, numerator: u32) -> Option<FaultDelay> {
    Some(with(|d: &mut FaultDelay| {
      d.fault_delay_secifier = Some(FaultDelaySecifier::FixedDelay(with(
        |t: &mut ProtoDuration| t.nanos = ms * 1_000_000,
      )));
      d.percentage = percent(numerator);
    }))
  }

  fn header(key: &str, value: &str) -> HeaderValueOption {
    with(|o: &mut HeaderValueOption| {
      o.header = Some(with(|h: &mut HeaderValue| {
        h.key = key.to_string();
        h.value = value.to_string();
      }))
    })
  }

  fn encode(f: impl FnOnce(&mut HttpFault), abort_headers: Vec<HeaderValueOption>) -> Vec<u8> {
    let mut b = with(f).encode_to_vec();
    if !abort_headers.is_empty() {
      let extra = WithAbortHeaders {
        abort: Some(AbortHeaders {
          response_headers_to_add: abort_headers,
        }),
      };
      b.extend(extra.encode_to_vec());
    }
    b
  }

  struct Harness {
    config: Arc<Config>,
    timers: Arc<FakeTimers>,
    /// The clock, in milliseconds.
    now: Arc<AtomicU64>,
  }

  fn harness_with(
    ctx: &FactoryContext,
    random: u64,
    f: impl FnOnce(&mut HttpFault),
    abort_headers: Vec<HeaderValueOption>,
  ) -> Harness {
    let timers = Arc::new(FakeTimers::default());
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let config = Arc::new(Config {
      name: ctx.filter_name.to_string(),
      settings: settings(&encode(f, abort_headers)).unwrap(),
      stats: Stats::new(ctx),
      active: Arc::new(AtomicU64::new(0)),
      timers: timers.clone(),
      clock: Arc::new(move || Duration::from_millis(clock.load(Ordering::Relaxed))),
      random: Arc::new(move || random),
    });
    Harness {
      config,
      timers,
      now,
    }
  }

  fn harness(f: impl FnOnce(&mut HttpFault)) -> Harness {
    let ctx = FactoryContext {
      local_cluster: "",
      stat_prefix: "p",
      filter_name: "fault",
    };
    harness_with(&ctx, 0, f, Vec::new())
  }

  impl Harness {
    fn filter(&self) -> Filter {
      Filter::new(self.config.clone())
    }

    fn advance(&self, ms: u64) {
      self.now.fetch_add(ms, Ordering::Relaxed);
    }

    fn active(&self) -> u64 {
      self.config.active.load(Ordering::Relaxed)
    }
  }

  fn fixed_limit(kbps: u64, numerator: u32) -> Option<FaultRateLimit> {
    use envoy_types::pb::envoy::extensions::filters::common::fault::v3::fault_rate_limit as rl;
    type FixedLimit = rl::FixedLimit;
    Some(with(|r: &mut FaultRateLimit| {
      r.limit_type = Some(LimitType::FixedLimit(with(|f: &mut FixedLimit| {
        f.limit_kbps = kbps
      })));
      r.percentage = percent(numerator);
    }))
  }

  fn header_limit(numerator: u32) -> Option<FaultRateLimit> {
    Some(with(|r: &mut FaultRateLimit| {
      r.limit_type = Some(LimitType::HeaderLimit(Default::default()));
      r.percentage = percent(numerator);
    }))
  }

  fn response_body(f: &mut Filter, cb: &mut FakeCallbacks, n: usize, end: bool) -> DataStatus {
    cb.received = Some(vec![b'a'; n]);
    f.on_response_body(cb, end)
  }

  /// What the filter let on of the response since the last call: the bytes and whether they
  /// ended the stream.
  fn injected(cb: &mut FakeCallbacks) -> Vec<(usize, bool)> {
    std::mem::take(&mut cb.injected)
      .into_iter()
      .map(|(direction, resume)| match resume {
        crate::stream::Resume::Data(data, end) if direction == Direction::Encode => {
          (data.len(), end)
        },
        other => panic!("{other:?}"),
      })
      .collect()
  }

  #[test]
  fn responses_are_limited_to_the_rate() {
    let h = harness(|c| c.response_rate_limit = fixed_limit(1, 100));
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert!(f.fault_active);
    assert_eq!(h.active(), 1);
    assert!(cb.flags.is_empty());
    assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
    // The stream's bucket starts with a fill interval's worth and fills to a second's.
    h.advance(5000);
    assert_eq!(
      response_body(&mut f, &mut cb, 1100, false),
      DataStatus::StopIterationNoBuffer
    );
    assert!(cb.received.as_ref().unwrap().is_empty());
    assert!(injected(&mut cb).is_empty(), "the timer lets the data on");
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(1024, false)]);
    assert_eq!(
      *h.timers.scheduled.lock().unwrap(),
      [(Duration::from_millis(50), RESPONSE_TOKENS)]
    );
    assert_eq!(
      response_body(&mut f, &mut cb, 30, true),
      DataStatus::StopIterationNoBuffer
    );
    h.advance(50);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(51, false)]);
    h.advance(50);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(51, false)]);
    h.advance(50);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(4, true)]);
    assert_eq!(h.timers.scheduled.lock().unwrap().len(), 3);
    assert_eq!(cb.continued_encoding, 0);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert!(injected(&mut cb).is_empty(), "the timer is not enabled");
    f.on_stream_complete(&mut cb);
    assert!(!f.fault_active);
    assert_eq!(h.active(), 0);
    assert!(h.timers.canceled.lock().unwrap().is_empty());

    // A stream that ends with data held stops the timer.
    let mut f = h.filter();
    let mut cb = stream(&[]);
    f.on_request_headers(&mut cb, true);
    response_body(&mut f, &mut cb, 500, true);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(51, false)]);
    f.on_stream_complete(&mut cb);
    assert_eq!(*h.timers.canceled.lock().unwrap(), [4]);
  }

  #[test]
  fn response_trailers_wait_for_the_limited_data() {
    let h = harness(|c| c.response_rate_limit = fixed_limit(1, 100));
    let mut f = h.filter();
    let mut cb = stream(&[]);
    f.on_request_headers(&mut cb, true);
    response_body(&mut f, &mut cb, 60, false);
    assert_eq!(
      f.on_response_trailers(&mut cb),
      TrailersStatus::StopIteration
    );
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(51, false)]);
    assert_eq!(cb.continued_encoding, 0);
    h.advance(50);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(
      injected(&mut cb),
      [(9, false)],
      "the trailers end the stream"
    );
    assert_eq!(cb.continued_encoding, 1);

    // Trailers that find nothing held go on.
    let mut f = h.filter();
    let mut cb = stream(&[]);
    f.on_request_headers(&mut cb, true);
    response_body(&mut f, &mut cb, 20, false);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
    assert_eq!(injected(&mut cb), [(20, false)]);
    assert_eq!(f.on_response_trailers(&mut cb), TrailersStatus::Continue);
    assert_eq!(cb.continued_encoding, 0);
  }

  #[test]
  fn response_rate_limits_take_the_request_s_rate_and_percentage() {
    let h = harness(|c| c.response_rate_limit = header_limit(100));
    for (headers, tokens) in [
      (vec![("x-envoy-fault-throughput-response", "2")], Some(102)),
      (vec![], None),
      (vec![("x-envoy-fault-throughput-response", "0")], None),
      (vec![("x-envoy-fault-throughput-response", "x")], None),
      (
        vec![
          ("x-envoy-fault-throughput-response", "2"),
          ("x-envoy-fault-throughput-response-percentage", "0"),
        ],
        None,
      ),
      (
        vec![
          ("x-envoy-fault-throughput-response", "1"),
          ("x-envoy-fault-throughput-response-percentage", "100"),
        ],
        Some(51),
      ),
    ] {
      let mut f = h.filter();
      let mut cb = stream(&headers);
      assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
      assert_eq!(f.fault_active, tokens.is_some(), "{headers:?}");
      let status = response_body(&mut f, &mut cb, 5000, true);
      match tokens {
        Some(n) => {
          assert_eq!(status, DataStatus::StopIterationNoBuffer);
          f.on_scheduled(&mut cb, RESPONSE_TOKENS);
          assert_eq!(injected(&mut cb), [(n, false)], "{headers:?}");
        },
        None => {
          assert_eq!(status, DataStatus::Continue, "{headers:?}");
          assert_eq!(cb.received.as_ref().unwrap().len(), 5000);
          assert_eq!(f.on_response_trailers(&mut cb), TrailersStatus::Continue);
        },
      }
      f.on_stream_complete(&mut cb);
    }
    assert_eq!(h.active(), 0);

    // A fixed limit does not read the headers.
    let h = harness(|c| c.response_rate_limit = fixed_limit(1, 100));
    let mut f = h.filter();
    let mut cb = stream(&[
      ("x-envoy-fault-throughput-response", "9"),
      ("x-envoy-fault-throughput-response-percentage", "0"),
    ]);
    f.on_request_headers(&mut cb, true);
    assert!(f.fault_active);

    // The percentage and its runtime key decide.
    let h = harness(|c| c.response_rate_limit = fixed_limit(1, 0));
    let mut f = h.filter();
    f.on_request_headers(&mut stream(&[]), true);
    assert!(!f.fault_active);
    let values = [(RESPONSE_RATE_LIMIT_PERCENT_KEY, RuntimeValue::Int(100))];
    with_values(&values, || {
      let mut f = h.filter();
      f.on_request_headers(&mut stream(&[]), true);
      assert!(f.fault_active);
    });
    let h = harness(|c| {
      c.response_rate_limit = fixed_limit(1, 100);
      c.response_rate_limit_percent_runtime = "rl.key".to_string();
    });
    with_values(&[("rl.key", RuntimeValue::Int(0))], || {
      let mut f = h.filter();
      f.on_request_headers(&mut stream(&[]), true);
      assert!(!f.fault_active);
    });
  }

  #[test]
  fn a_response_rate_limit_counts_as_an_active_fault() {
    let h = harness(|c| {
      c.response_rate_limit = fixed_limit(1, 100);
      c.max_active_faults = Some(with(|v: &mut UInt32Value| v.value = 1));
    });
    let mut first = h.filter();
    let mut cb = stream(&[]);
    first.on_request_headers(&mut cb, true);
    assert_eq!(h.active(), 1);
    // One over the most is not limited.
    let mut second = h.filter();
    let mut cb2 = stream(&[]);
    second.on_request_headers(&mut cb2, true);
    assert!(!second.fault_active);
    assert_eq!(
      response_body(&mut second, &mut cb2, 5000, true),
      DataStatus::Continue
    );
    first.on_stream_complete(&mut cb);
    assert_eq!(h.active(), 0);

    // With a limit configured, a delay's fault stays active until the stream is over, whether
    // or not the response is limited.
    let h = harness(|c| {
      c.delay = fixed_delay(30, 100);
      c.response_rate_limit = fixed_limit(1, 0);
    });
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    f.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(cb.continued, 1);
    assert!(f.fault_active);
    assert_eq!(
      response_body(&mut f, &mut cb, 5000, true),
      DataStatus::Continue
    );
    f.on_stream_complete(&mut cb);
    assert_eq!(h.active(), 0);
  }

  fn stream(headers: &[(&str, &str)]) -> FakeCallbacks {
    FakeCallbacks::with_request(headers)
  }

  #[test]
  fn aborts_reply_with_the_configured_status() {
    let h = harness(|c| c.abort = http_abort(503, 100));
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    assert_eq!(cb.replies.len(), 1);
    let r = &cb.replies[0];
    assert_eq!(r.status, 503);
    assert_eq!(r.body, b"fault filter abort");
    assert_eq!(r.details, "fault_filter_abort");
    assert_eq!(r.grpc_status, None);
    assert!(r.headers.is_empty());
    assert_eq!(cb.flags, [ResponseFlag::FaultInjected]);
    assert!(f.fault_active);
    assert!(cb.dynamic_metadata.filter_metadata.contains_key("fault"));
    f.on_stream_complete(&mut cb);
    assert!(!f.fault_active);
  }

  #[test]
  fn aborts_take_the_configured_body_headers_and_grpc_status() {
    let ctx = FactoryContext {
      local_cluster: "",
      stat_prefix: "p",
      filter_name: "fault",
    };
    let h = harness_with(
      &ctx,
      0,
      |c| {
        c.abort = http_abort(429, 100);
        c.abort.as_mut().unwrap().response_body = "slow down".to_string();
      },
      vec![header("x-fault", "%REQ(x-in)%"), header("x-static", "s")],
    );
    let mut cb = stream(&[("x-in", "v")]);
    h.filter().on_request_headers(&mut cb, true);
    let r = &cb.replies[0];
    assert_eq!(r.status, 429);
    assert_eq!(r.body, b"slow down");
    assert_eq!(
      r.headers,
      [
        (b"x-fault".to_vec(), b"v".to_vec()),
        (b"x-static".to_vec(), b"s".to_vec()),
      ]
    );

    let h = harness(|c| {
      c.abort = Some(with(|a: &mut FaultAbort| {
        a.error_type = Some(ErrorType::GrpcStatus(14));
        a.percentage = percent(100);
      }))
    });
    let mut cb = stream(&[]);
    h.filter().on_request_headers(&mut cb, true);
    assert_eq!(cb.replies[0].status, 200);
    assert_eq!(cb.replies[0].grpc_status, Some(14));
  }

  #[test]
  fn percentages_decide_whether_to_inject() {
    for (numerator, random, aborted) in [
      (0, 0, false),
      (100, 99, true),
      (50, 49, true),
      (50, 50, false),
    ] {
      let ctx = FactoryContext {
        local_cluster: "",
        stat_prefix: "p",
        filter_name: "fault",
      };
      let h = harness_with(
        &ctx,
        random,
        |c| c.abort = http_abort(503, numerator),
        Vec::new(),
      );
      let mut cb = stream(&[]);
      h.filter().on_request_headers(&mut cb, true);
      assert_eq!(
        cb.replies.len(),
        usize::from(aborted),
        "{numerator} {random}"
      );
    }
    let h = harness(|c| {
      c.abort = http_abort(503, 1);
      c.abort.as_mut().unwrap().percentage = Some(with(|p: &mut FractionalPercent| {
        p.numerator = 1;
        p.denominator = 2;
      }));
    });
    let mut cb = stream(&[]);
    h.filter().on_request_headers(&mut cb, true);
    assert_eq!(cb.replies.len(), 1, "0 % 1000000 < 1");
    let h = harness(|c| {
      c.abort = Some(with(|a: &mut FaultAbort| {
        a.error_type = Some(ErrorType::HttpStatus(503))
      }))
    });
    let mut cb = stream(&[]);
    h.filter().on_request_headers(&mut cb, true);
    assert!(cb.replies.is_empty(), "no percentage is 0%");
  }

  fn header_abort(numerator: u32) -> Option<FaultAbort> {
    Some(with(|a: &mut FaultAbort| {
      a.error_type = Some(ErrorType::HeaderAbort(HeaderAbort::default()));
      a.percentage = percent(numerator);
    }))
  }

  #[test]
  fn header_aborts_take_the_request_s_status_and_percentage() {
    let h = harness(|c| c.abort = header_abort(100));
    let abort = |headers: &[(&str, &str)]| {
      let mut cb = stream(headers);
      h.filter().on_request_headers(&mut cb, true);
      cb.replies.first().map(|r| (r.status, r.grpc_status))
    };
    assert_eq!(abort(&[]), None);
    assert_eq!(
      abort(&[("x-envoy-fault-abort-request", "404")]),
      Some((404, None))
    );
    assert_eq!(
      abort(&[("x-envoy-fault-abort-request", " +200 ")]),
      Some((200, None))
    );
    for invalid in ["199", "600", "abc", "-500", ""] {
      assert_eq!(
        abort(&[("x-envoy-fault-abort-request", invalid)]),
        None,
        "{invalid}"
      );
    }
    assert_eq!(
      abort(&[("x-envoy-fault-abort-grpc-request", "5")]),
      Some((200, Some(5)))
    );
    assert_eq!(abort(&[("x-envoy-fault-abort-grpc-request", "x")]), None);
    assert_eq!(
      abort(&[
        ("x-envoy-fault-abort-request", "500"),
        ("x-envoy-fault-abort-grpc-request", "5")
      ]),
      Some((500, None)),
      "an HTTP status comes first"
    );
    assert_eq!(
      abort(&[
        ("x-envoy-fault-abort-request", "500"),
        ("x-envoy-fault-abort-request", "404")
      ]),
      Some((500, None)),
      "the first value counts"
    );
    for (pct, aborted) in [
      ("0", false),
      ("1", true),
      ("200", true),
      ("x", true),
      ("4294967296", true),
    ] {
      let got = abort(&[
        ("x-envoy-fault-abort-request", "500"),
        ("x-envoy-fault-abort-request-percentage", pct),
      ]);
      assert_eq!(got.is_some(), aborted, "{pct}");
    }
    let h = harness(|c| c.abort = header_abort(0));
    let mut cb = stream(&[
      ("x-envoy-fault-abort-request", "500"),
      ("x-envoy-fault-abort-request-percentage", "100"),
    ]);
    h.filter().on_request_headers(&mut cb, true);
    assert!(
      cb.replies.is_empty(),
      "the header only lowers the percentage"
    );
    let h = harness(|c| c.abort = http_abort(503, 100));
    let mut cb = stream(&[("x-envoy-fault-abort-request-percentage", "0")]);
    h.filter().on_request_headers(&mut cb, true);
    assert_eq!(cb.replies.len(), 1, "fixed aborts ignore the header");
  }

  #[test]
  fn delays_stop_the_request_until_the_timer_fires() {
    let h = harness(|c| c.delay = fixed_delay(30, 100));
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(
      f.on_request_headers(&mut cb, false),
      HeadersStatus::StopIteration
    );
    assert_eq!(
      *h.timers.scheduled.lock().unwrap(),
      [(Duration::from_millis(30), DELAY_ELAPSED)]
    );
    assert_eq!(cb.flags, [ResponseFlag::DelayInjected]);
    assert!(cb.dynamic_metadata.filter_metadata.contains_key("fault"));
    assert_eq!(
      f.on_request_body(&mut cb, false),
      DataStatus::StopIterationAndWatermark
    );
    assert_eq!(
      f.on_request_trailers(&mut cb),
      TrailersStatus::StopIteration
    );
    f.on_scheduled(&mut cb, DELAY_ELAPSED + 1);
    assert_eq!(cb.continued, 0);
    f.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(cb.continued, 1);
    assert!(!f.fault_active);
    assert!(cb.replies.is_empty());
    assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
    assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
    f.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(cb.continued, 1, "a timer fires once");
    f.on_stream_complete(&mut cb);
    assert!(h.timers.canceled.lock().unwrap().is_empty());
  }

  #[test]
  fn a_stream_that_ends_first_cancels_its_delay() {
    let h = harness(|c| c.delay = fixed_delay(30, 100));
    let mut f = h.filter();
    let mut cb = stream(&[]);
    f.on_request_headers(&mut cb, true);
    assert!(f.fault_active);
    f.on_stream_complete(&mut cb);
    assert_eq!(*h.timers.canceled.lock().unwrap(), [1]);
    assert!(!f.fault_active);
    f.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(cb.continued, 0);
  }

  #[test]
  fn a_delay_is_followed_by_the_abort() {
    let h = harness(|c| {
      c.delay = fixed_delay(30, 100);
      c.abort = http_abort(503, 100);
    });
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    assert!(cb.replies.is_empty());
    f.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(cb.replies[0].status, 503);
    assert_eq!(cb.continued, 0);
    assert_eq!(
      cb.flags,
      [ResponseFlag::DelayInjected, ResponseFlag::FaultInjected]
    );
    assert!(f.fault_active, "the abort keeps the fault active");
    f.on_stream_complete(&mut cb);
    assert!(!f.fault_active);
  }

  #[test]
  fn header_delays_take_the_request_s_duration() {
    let h = harness(|c| {
      c.delay = Some(with(|d: &mut FaultDelay| {
        d.fault_delay_secifier = Some(FaultDelaySecifier::HeaderDelay(HeaderDelay::default()));
        d.percentage = percent(100);
      }))
    });
    let delay = |headers: &[(&str, &str)]| {
      let mut f = h.filter();
      let mut cb = stream(headers);
      let status = f.on_request_headers(&mut cb, true);
      (status == HeadersStatus::StopIteration)
        .then(|| h.timers.scheduled.lock().unwrap().last().unwrap().0)
    };
    assert_eq!(delay(&[]), None);
    assert_eq!(delay(&[("x-envoy-fault-delay-request", "0")]), None);
    assert_eq!(delay(&[("x-envoy-fault-delay-request", "x")]), None);
    assert_eq!(
      delay(&[("x-envoy-fault-delay-request", "75")]),
      Some(Duration::from_millis(75))
    );
    assert_eq!(
      delay(&[
        ("x-envoy-fault-delay-request", "75"),
        ("x-envoy-fault-delay-request-percentage", "0")
      ]),
      None
    );
    let h = harness(|c| c.delay = fixed_delay(30, 100));
    let mut cb = stream(&[("x-envoy-fault-delay-request-percentage", "0")]);
    assert_eq!(
      h.filter().on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration,
      "fixed delays ignore the header"
    );
  }

  #[test]
  fn faults_apply_only_to_matching_requests() {
    let h = harness(|c| {
      c.abort = http_abort(503, 100);
      c.upstream_cluster = "c".to_string();
      c.downstream_nodes = vec!["n1".to_string(), "n2".to_string()];
      c.headers = ["x-match", "x-also"]
        .map(|name| {
          with(|m: &mut HeaderMatcherProto| {
            m.name = name.to_string();
            m.header_match_specifier = Some(HeaderMatchSpecifier::PresentMatch(true));
          })
        })
        .to_vec();
    });
    let aborted = |cluster: Option<&str>, headers: &[(&str, &str)]| {
      let mut cb = stream(headers);
      cb.cluster = cluster.map(str::to_string);
      h.filter().on_request_headers(&mut cb, true);
      !cb.replies.is_empty()
    };
    let all = [
      ("x-envoy-downstream-service-node", "n2"),
      ("x-match", "1"),
      ("x-also", "1"),
    ];
    assert!(aborted(Some("c"), &all));
    assert!(
      !aborted(Some("c"), &all[.. 2]),
      "every header matcher must match"
    );
    assert!(!aborted(Some("d"), &all));
    assert!(!aborted(None, &all));
    assert!(!aborted(
      Some("c"),
      &[
        ("x-envoy-downstream-service-node", "n3"),
        ("x-match", "1"),
        ("x-also", "1")
      ]
    ));
    assert!(!aborted(Some("c"), &all[1 ..]));
  }

  #[test]
  fn runtime_overrides_the_percentages_statuses_and_durations() {
    let h = harness(|c| {
      c.abort = http_abort(503, 100);
      c.delay = fixed_delay(30, 100);
    });
    let run = |values: &[(&str, RuntimeValue)], headers: &[(&str, &str)]| {
      with_values(values, || {
        let mut f = h.filter();
        let mut cb = stream(headers);
        f.on_request_headers(&mut cb, true);
        f.on_scheduled(&mut cb, DELAY_ELAPSED);
        let delay = (cb.flags.first() == Some(&ResponseFlag::DelayInjected)).then(|| {
          h.timers
            .scheduled
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .0
            .as_millis()
        });
        (delay, cb.replies.first().map(|r| r.status))
      })
    };
    use RuntimeValue::Int;
    assert_eq!(run(&[], &[]), (Some(30), Some(503)));
    assert_eq!(
      run(
        &[
          ("fault.http.delay.fixed_delay_percent", Int(0)),
          ("fault.http.abort.abort_percent", Int(0))
        ],
        &[]
      ),
      (None, None)
    );
    assert_eq!(
      run(
        &[
          ("fault.http.delay.fixed_duration_ms", Int(5)),
          ("fault.http.abort.http_status", Int(418))
        ],
        &[]
      ),
      (Some(5), Some(418))
    );
    assert_eq!(
      run(&[("fault.http.delay.fixed_duration_ms", Int(0))], &[]),
      (None, Some(503)),
      "a 0ms delay is none"
    );
    assert_eq!(
      run(&[("fault.http.abort.http_status", Int(65536 + 404))], &[]),
      (Some(30), Some(404)),
      "Http::Code is 16 bits"
    );
    let cluster = [("x-envoy-downstream-service-cluster", "ds")];
    assert_eq!(
      run(
        &[
          ("fault.http.ds.delay.fixed_delay_percent", Int(0)),
          ("fault.http.delay.fixed_delay_percent", Int(100)),
          ("fault.http.abort.http_status", Int(418)),
          ("fault.http.ds.abort.http_status", Int(429))
        ],
        &cluster
      ),
      (None, Some(429))
    );
    assert_eq!(
      run(
        &[
          ("fault.http.abort.http_status", Int(418)),
          ("fault.http.ds.abort.abort_percent", Int(100)),
          ("fault.http.abort.abort_percent", Int(0)),
          ("fault.http.delay.fixed_duration_ms", Int(5)),
          ("fault.http.ds.delay.fixed_duration_ms", Int(7))
        ],
        &cluster
      ),
      (Some(7), Some(503)),
      "a downstream cluster's status key falls back to the configured status"
    );
  }

  #[test]
  fn runtime_keys_can_be_renamed_and_grpc_statuses_overridden() {
    let h = harness(|c| {
      c.abort = Some(with(|a: &mut FaultAbort| {
        a.error_type = Some(ErrorType::GrpcStatus(14));
        a.percentage = percent(100);
      }));
      c.abort_percent_runtime = "my.abort".to_string();
      c.abort_grpc_status_runtime = "my.grpc".to_string();
    });
    let run = |values: &[(&str, RuntimeValue)], headers: &[(&str, &str)]| {
      with_values(values, || {
        let mut cb = stream(headers);
        h.filter().on_request_headers(&mut cb, true);
        cb.replies.first().map(|r| r.grpc_status)
      })
    };
    use RuntimeValue::Int;
    assert_eq!(
      run(&[("fault.http.abort.abort_percent", Int(0))], &[]),
      Some(Some(14))
    );
    assert_eq!(run(&[("my.abort", Int(0))], &[]), None);
    assert_eq!(run(&[("my.grpc", Int(4))], &[]), Some(Some(4)));
    assert_eq!(
      run(&[("fault.http.abort.grpc_status", Int(4))], &[]),
      Some(Some(14))
    );
    let cluster = [("x-envoy-downstream-service-cluster", "ds")];
    assert_eq!(
      run(
        &[
          ("my.grpc", Int(4)),
          ("fault.http.ds.abort.grpc_status", Int(8))
        ],
        &cluster
      ),
      Some(Some(8))
    );
    assert_eq!(
      run(&[("my.grpc", Int(4))], &cluster),
      Some(Some(14)),
      "a downstream cluster's status key falls back to the configured status"
    );
  }

  #[test]
  fn max_active_faults_limits_concurrent_faults() {
    let h = harness(|c| {
      c.delay = fixed_delay(30, 100);
      c.max_active_faults = Some(with(|v: &mut UInt32Value| v.value = 1));
    });
    let mut first = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(
      first.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    let mut second = h.filter();
    let mut cb2 = stream(&[]);
    assert_eq!(
      second.on_request_headers(&mut cb2, true),
      HeadersStatus::Continue
    );
    assert!(cb2.flags.is_empty());
    first.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(
      second.on_request_headers(&mut cb2, true),
      HeadersStatus::StopIteration
    );
    with_values(
      &[("fault.http.max_active_faults", RuntimeValue::Int(2))],
      || {
        assert_eq!(
          h.filter().on_request_headers(&mut stream(&[]), true),
          HeadersStatus::StopIteration
        );
      },
    );
    let h = harness(|c| {
      c.abort = http_abort(503, 100);
      c.max_active_faults = Some(UInt32Value::default());
    });
    let mut cb = stream(&[]);
    assert_eq!(
      h.filter().on_request_headers(&mut cb, true),
      HeadersStatus::Continue
    );
    assert!(cb.replies.is_empty());
  }

  #[test]
  fn dry_run_aborts_only_record_what_they_would_do() {
    let h = harness(|c| {
      c.abort = http_abort(503, 100);
      c.abort.as_mut().unwrap().dry_run = true;
    });
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert!(cb.replies.is_empty());
    assert!(cb.flags.is_empty());
    assert!(!f.fault_active);
    let ns = &cb.dynamic_metadata.filter_metadata["fault"];
    let Some(Kind::StructValue(s)) = &ns.fields["dry_run_abort"].kind else {
      panic!("{ns:?}");
    };
    assert_eq!(s.fields["http_status"].kind, Some(Kind::NumberValue(503.0)));
    assert_eq!(s.fields.len(), 1);

    let h = harness(|c| {
      c.delay = fixed_delay(30, 100);
      c.abort = Some(with(|a: &mut FaultAbort| {
        a.error_type = Some(ErrorType::GrpcStatus(14));
        a.percentage = percent(100);
        a.dry_run = true;
      }));
      c.filter_metadata = Some(with(|s: &mut Struct| {
        s.fields.insert(
          "k".to_string(),
          with(|v: &mut Value| v.kind = Some(Kind::BoolValue(true))),
        );
      }));
    });
    let mut f = h.filter();
    let mut cb = stream(&[]);
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    f.on_scheduled(&mut cb, DELAY_ELAPSED);
    assert_eq!(cb.continued, 1);
    assert!(cb.replies.is_empty());
    assert!(!f.fault_active);
    let ns = &cb.dynamic_metadata.filter_metadata["fault"];
    assert_eq!(ns.fields["k"].kind, Some(Kind::BoolValue(true)));
    let Some(Kind::StructValue(s)) = &ns.fields["dry_run_abort"].kind else {
      panic!("{ns:?}");
    };
    assert_eq!(s.fields["grpc_status"].kind, Some(Kind::NumberValue(14.0)));
  }

  #[test]
  fn injected_faults_set_the_filter_metadata() {
    let h = harness(|c| {
      c.abort = http_abort(503, 100);
      c.filter_metadata = Some(with(|s: &mut Struct| {
        s.fields.insert(
          "k".to_string(),
          with(|v: &mut Value| v.kind = Some(Kind::BoolValue(true))),
        );
      }));
    });
    let mut cb = stream(&[]);
    cb.dynamic_metadata.filter_metadata.insert(
      "fault".to_string(),
      with(|s: &mut Struct| {
        s.fields.insert("old".to_string(), Value::default());
      }),
    );
    h.filter().on_request_headers(&mut cb, true);
    let ns = &cb.dynamic_metadata.filter_metadata["fault"];
    assert_eq!(ns.fields.len(), 1, "the namespace is replaced");
    assert_eq!(ns.fields["k"].kind, Some(Kind::BoolValue(true)));
  }

  #[test]
  fn a_route_s_configuration_takes_the_place_of_the_filter_s() {
    let h = harness(|c| c.abort = http_abort(503, 100));
    let route = new_route_config(&encode(|c| c.abort = http_abort(404, 100), Vec::new())).unwrap();
    let mut cb = stream(&[]);
    cb.route = Some(route);
    h.filter().on_request_headers(&mut cb, true);
    assert_eq!(cb.replies[0].status, 404);
    let mut cb = stream(&[]);
    cb.route = Some(new_route_config(&encode(|_| {}, Vec::new())).unwrap());
    h.filter().on_request_headers(&mut cb, true);
    assert!(cb.replies.is_empty());
    let mut cb = stream(&[]);
    cb.route = Some(Arc::new(1u32));
    h.filter().on_request_headers(&mut cb, true);
    assert_eq!(
      cb.replies[0].status, 503,
      "another filter's configuration is ignored"
    );
  }

  #[test]
  fn stats_count_under_the_connection_manager_s_prefix() {
    let mut env = FakeConfigEnv::default();
    let ctx = FactoryContext {
      local_cluster: "",
      stat_prefix: "ingress",
      filter_name: "fault",
    };
    let h = scoped(&mut env, || {
      harness_with(
        &ctx,
        0,
        |c| {
          c.delay = fixed_delay(30, 100);
          c.abort = http_abort(503, 100);
          c.max_active_faults = Some(with(|v: &mut UInt32Value| v.value = 1));
        },
        Vec::new(),
      )
    });
    let names: Vec<_> = env.defined.iter().map(|(k, n)| (*k, n.as_str())).collect();
    use crate::metrics::Kind as MetricKind;
    assert_eq!(
      names,
      [
        (MetricKind::Counter, "http.ingress.fault.aborts_dry_run"),
        (MetricKind::Counter, "http.ingress.fault.aborts_injected"),
        (MetricKind::Counter, "http.ingress.fault.delays_injected"),
        (MetricKind::Counter, "http.ingress.fault.faults_overflow"),
        (
          MetricKind::Counter,
          "http.ingress.fault.response_rl_injected"
        ),
        (MetricKind::Gauge, "http.ingress.fault.active_faults"),
      ]
    );
    let mut conn = FakeConnection::default();
    crate::downstream::scoped(&mut conn, || {
      let mut f = h.filter();
      let mut cb = stream(&[]);
      f.on_request_headers(&mut cb, true);
      h.filter().on_request_headers(&mut stream(&[]), true);
      f.on_scheduled(&mut cb, DELAY_ELAPSED);
      f.on_stream_complete(&mut cb);
    });
    let dry_run = scoped(&mut env, || {
      harness_with(
        &ctx,
        0,
        |c| {
          c.abort = http_abort(503, 100);
          c.abort.as_mut().unwrap().dry_run = true;
        },
        Vec::new(),
      )
    });
    crate::downstream::scoped(&mut conn, || {
      dry_run.filter().on_request_headers(&mut stream(&[]), true);
    });
    let named: Vec<(&str, Update)> = conn
      .metrics
      .iter()
      .map(|(id, u)| {
        let name = env
          .defined
          .iter()
          .filter(|(k, _)| *k == u.kind())
          .nth(id - 10)
          .unwrap();
        (name.1.as_str(), *u)
      })
      .collect();
    assert_eq!(
      named,
      [
        ("http.ingress.fault.active_faults", Update::Increase(1)),
        ("http.ingress.fault.delays_injected", Update::Increment(1)),
        ("http.ingress.fault.faults_overflow", Update::Increment(1)),
        ("http.ingress.fault.faults_overflow", Update::Increment(1)),
        ("http.ingress.fault.aborts_injected", Update::Increment(1)),
        ("http.ingress.fault.active_faults", Update::Decrease(1)),
        ("http.ingress.fault.aborts_dry_run", Update::Increment(1)),
      ]
    );
  }

  #[test]
  fn active_faults_are_shared_by_name() {
    let a = active_faults("http.shared.fault.active_faults");
    a.fetch_add(1, Ordering::Relaxed);
    assert_eq!(
      active_faults("http.shared.fault.active_faults").load(Ordering::Relaxed),
      1
    );
    assert_eq!(
      active_faults("http.other.fault.active_faults").load(Ordering::Relaxed),
      0
    );
  }

  #[test]
  fn factories_name_their_metadata_after_the_filter() {
    let ctx = FactoryContext {
      local_cluster: "",
      stat_prefix: "p",
      filter_name: "my-fault",
    };
    let f = new_factory(
      &ctx,
      &encode(|c| c.abort = http_abort(503, 100), Vec::new()),
    )
    .unwrap();
    let mut cb = stream(&[]);
    f.create().on_request_headers(&mut cb, true);
    assert_eq!(cb.replies[0].status, 503);
    assert!(cb.dynamic_metadata.filter_metadata.contains_key("my-fault"));
  }

  #[test]
  fn invalid_configurations_are_rejected() {
    #[track_caller]
    fn err(f: fn(&mut HttpFault), headers: Vec<HeaderValueOption>) -> String {
      settings(&encode(f, headers)).err().unwrap()
    }
    assert_eq!(
      err(|c| c.abort = Some(FaultAbort::default()), Vec::new()),
      "Proto constraint validation failed (HTTPFaultValidationError.Abort: embedded message \
       failed validation | caused by FaultAbortValidationError.ErrorType: value is required)"
    );
    assert_eq!(
      err(|c| c.abort = http_abort(199, 100), Vec::new()),
      "Proto constraint validation failed (HTTPFaultValidationError.Abort: embedded message \
       failed validation | caused by FaultAbortValidationError.HttpStatus: value must be inside \
       range [200, 600))"
    );
    assert!(err(|c| c.abort = http_abort(600, 100), Vec::new()).contains("HttpStatus"));
    assert!(settings(&encode(|c| c.abort = http_abort(200, 100), Vec::new())).is_ok());
    assert!(settings(&encode(|c| c.abort = http_abort(599, 100), Vec::new())).is_ok());
    assert_eq!(
      err(
        |c| c.abort = http_abort(503, 100),
        (0 .. 11).map(|i| header(&format!("x-{i}"), "v")).collect()
      ),
      "Proto constraint validation failed (HTTPFaultValidationError.Abort: embedded message \
       failed validation | caused by FaultAbortValidationError.ResponseHeadersToAdd: value must \
       contain no more than 10 item(s))"
    );
    assert!(settings(&encode(
      |c| c.abort = http_abort(503, 100),
      (0 .. 10).map(|i| header(&format!("x-{i}"), "v")).collect()
    ))
    .is_ok());
    let grpc = |c: &mut HttpFault| {
      c.abort = Some(with(|a: &mut FaultAbort| {
        a.error_type = Some(ErrorType::GrpcStatus(14))
      }))
    };
    assert_eq!(
      err(grpc, vec![header("Grpc-Status", "1")]),
      "grpc-status cannot be set in response_headers_to_add when abort.grpc_status is configured"
    );
    assert!(settings(&encode(grpc, vec![header("grpc-message", "m")])).is_ok());
    assert!(settings(&encode(
      |c| c.abort = http_abort(503, 100),
      vec![header("grpc-status", "1")]
    ))
    .is_ok());
    assert_eq!(
      err(
        |c| c.abort = http_abort(503, 100),
        vec![header(":status", "1")]
      ),
      ":-prefixed or host headers may not be modified"
    );
    assert_eq!(
      err(|c| c.delay = Some(FaultDelay::default()), Vec::new()),
      "Proto constraint validation failed (HTTPFaultValidationError.Delay: embedded message \
       failed validation | caused by FaultDelayValidationError.FaultDelaySecifier: value is \
       required)"
    );
    assert_eq!(
      err(|c| c.delay = fixed_delay(0, 100), Vec::new()),
      "Proto constraint validation failed (HTTPFaultValidationError.Delay: embedded message \
       failed validation | caused by FaultDelayValidationError.FixedDelay: value must be greater \
       than 0s)"
    );
    assert!(err(
      |c| {
        c.delay = fixed_delay(0, 100);
        if let Some(FaultDelaySecifier::FixedDelay(t)) =
          &mut c.delay.as_mut().unwrap().fault_delay_secifier
        {
          t.seconds = -1;
          t.nanos = 999_999_999;
        }
      },
      Vec::new()
    )
    .contains("FixedDelay"));
    assert!(settings(&encode(|c| c.delay = fixed_delay(1, 100), Vec::new())).is_ok());
    assert_eq!(
      err(
        |c| c.response_rate_limit = Some(FaultRateLimit::default()),
        Vec::new()
      ),
      "Proto constraint validation failed (HTTPFaultValidationError.ResponseRateLimit: embedded \
       message failed validation | caused by FaultRateLimitValidationError.LimitType: value is \
       required)"
    );
    assert_eq!(
      err(|c| c.response_rate_limit = fixed_limit(0, 100), Vec::new()),
      "Proto constraint validation failed (HTTPFaultValidationError.ResponseRateLimit: embedded \
       message failed validation | caused by FaultRateLimitValidationError.FixedLimit: embedded \
       message failed validation | caused by FaultRateLimit_FixedLimitValidationError.LimitKbps: \
       value must be greater than or equal to 1)"
    );
    assert!(settings(&encode(
      |c| c.response_rate_limit = header_limit(100),
      Vec::new()
    ))
    .is_ok());
    assert!(err(
      |c| c.headers = vec![with(|m: &mut HeaderMatcherProto| {
        m.name = "x".to_string();
        m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(with(
          |s: &mut StringMatcher| {
            s.match_pattern = Some(MatchPattern::SafeRegex(with(|r: &mut RegexMatcher| {
              r.regex = "(".to_string()
            })));
          },
        )));
      })],
      Vec::new()
    )
    .contains("regex"));
    assert!(settings(b"\xff").is_err());
    assert!(new_route_config(b"\xff").is_err());
    assert!(new_factory(&FactoryContext::default(), b"\xff").is_err());
  }

  #[test]
  fn fixed_delays_are_in_milliseconds() {
    let d = Delay::new(&with(|d: &mut FaultDelay| {
      d.fault_delay_secifier = Some(FaultDelaySecifier::FixedDelay(with(
        |t: &mut ProtoDuration| {
          t.seconds = 2;
          t.nanos = 5_999_999;
        },
      )));
    }))
    .unwrap();
    assert_eq!(d.duration_ms(&HeaderMap::new()), Some(2005));
  }
}
