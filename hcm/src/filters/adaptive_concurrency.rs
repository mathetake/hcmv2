//! Envoy's adaptive concurrency filter (`envoy.filters.http.adaptive_concurrency`): lets through
//! as many requests at once as a gradient controller allows, which it adjusts from the latencies
//! of the requests it let through, and answers the others with a local reply.

use super::compressor::{embedded, failed, invalid, validate_flag};
use super::FactoryContext;
use crate::filter::{
  DataStatus,
  FilterCallbacks,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  TrailersStatus,
};
use crate::metrics::{Counter, Gauge};
use crate::runtime;
use crate::timers::{TimerService, Timers, Wake};
use envoy_types::pb::envoy::extensions::filters::http::adaptive_concurrency::v3 as proto;
use envoy_types::pb::envoy::r#type::v3::{Percent, StatusCode};
use envoy_types::pb::google::protobuf::Duration as ProtoDuration;
use prost::Message;
use proto::adaptive_concurrency::ConcurrencyControllerConfig;
use proto::gradient_controller_config::{
  ConcurrencyLimitCalculationParams,
  MinimumRttCalculationParams,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.adaptive_concurrency.v3.AdaptiveConcurrency";

const KEYS: &str = "adaptive_concurrency.gradient_controller.";

/// The controller's timers, by their event IDs.
const MIN_RTT_TIMER: u64 = 0;
const SAMPLE_RESET_TIMER: u64 = 1;

/// `GradientControllerConfig`: the configured values, which runtime keys override.
#[derive(Debug)]
struct Settings {
  min_rtt_calc_interval_ms: u64,
  sample_rtt_calc_interval_ms: u64,
  jitter_pct: f64,
  max_concurrency_limit: u64,
  min_rtt_aggregate_request_count: u64,
  sample_aggregate_percentile: f64,
  min_concurrency: u64,
  min_concurrency_limit: u64,
  min_concurrency_limit_configured: bool,
  fixed_value: Duration,
  min_rtt_buffer_pct: f64,
}

/// A runtime value in percent, as the fraction it is clamped to.
fn fraction(key: &str, default: f64) -> f64 {
  let v = runtime::number(&format!("{KEYS}{key}"), default);
  // `std::max(0.0, std::min(v, 100.0))`, which keeps a NaN as 100.
  let v = if v < 100.0 { v } else { 100.0 };
  (if 0.0 < v { v } else { 0.0 }) / 100.0
}

fn integer(key: &str, default: u64) -> u64 {
  runtime::integer(&format!("{KEYS}{key}"), default)
}

impl Settings {
  fn min_rtt_calc_interval(&self) -> Duration {
    Duration::from_millis(integer(
      "min_rtt_calc_interval_ms",
      self.min_rtt_calc_interval_ms,
    ))
  }

  fn sample_rtt_calc_interval(&self) -> Duration {
    Duration::from_millis(integer(
      "sample_rtt_calc_interval_ms",
      self.sample_rtt_calc_interval_ms,
    ))
  }

  fn max_concurrency_limit(&self) -> u32 {
    integer("max_concurrency_limit", self.max_concurrency_limit) as u32
  }

  fn min_rtt_aggregate_request_count(&self) -> u32 {
    integer(
      "min_rtt_aggregate_request_count",
      self.min_rtt_aggregate_request_count,
    ) as u32
  }

  fn sample_aggregate_percentile(&self) -> f64 {
    fraction(
      "sample_aggregate_percentile",
      self.sample_aggregate_percentile,
    )
  }

  fn jitter_percent(&self) -> f64 {
    fraction("jitter", self.jitter_pct)
  }

  fn min_rtt_calc_concurrency(&self) -> u32 {
    integer("min_concurrency", self.min_concurrency) as u32
  }

  fn min_concurrency_limit(&self) -> u32 {
    if !self.min_concurrency_limit_configured {
      return self.min_rtt_calc_concurrency();
    }
    integer("min_concurrency_limit", self.min_concurrency_limit) as u32
  }

  fn sampling_enabled(&self) -> bool {
    self.fixed_value.is_zero()
  }

  fn min_rtt_buffer_percent(&self) -> f64 {
    fraction("min_rtt_buffer", self.min_rtt_buffer_pct)
  }

  fn declare_runtime() {
    for key in [
      "min_rtt_calc_interval_ms",
      "sample_rtt_calc_interval_ms",
      "max_concurrency_limit",
      "min_rtt_aggregate_request_count",
      "min_concurrency",
      "min_concurrency_limit",
    ] {
      runtime::declare_integer(&format!("{KEYS}{key}"));
    }
    for key in ["sample_aggregate_percentile", "jitter", "min_rtt_buffer"] {
      runtime::declare_number(&format!("{KEYS}{key}"));
    }
  }
}

/// The latencies of a sample window in microseconds, in the buckets of a circllhist: values with
/// the same first two significant digits share one.
#[derive(Debug, Default)]
struct Histogram {
  /// The counts by bucket, which order as their values do: (exponent, two digits), and (-1, 0)
  /// for zero.
  buckets: BTreeMap<(i16, u8), u64>,
}

const POWERS_OF_TEN: [f64; 20] = [
  1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17,
  1e18, 1e19,
];

impl Histogram {
  fn insert(&mut self, value: u64) {
    let key = match value {
      0 => (-1, 0),
      1 ..= 9 => (0, value as u8 * 10),
      _ => {
        let exp = value.ilog10();
        (exp as i16, (value / 10u64.pow(exp - 1)) as u8)
      },
    };
    *self.buckets.entry(key).or_default() += 1;
  }

  fn count(&self) -> u64 {
    self.buckets.values().sum()
  }

  fn clear(&mut self) {
    self.buckets.clear();
  }

  /// `hist_approx_quantile` of one quantile `q`, with at least one value.
  fn quantile(&self, q: f64) -> f64 {
    let total = self.count() as f64;
    let qn = total * q;
    // The left edge, width and count of each bucket.
    let mut buckets = self.buckets.iter().map(|(&(exp, val), &n)| match exp {
      -1 => (0.0, 0.0, n),
      _ => {
        let power = POWERS_OF_TEN[exp as usize];
        (f64::from(val) / 10.0 * power, power / 10.0, n)
      },
    });
    let Some((mut left, mut width, mut n)) = buckets.next() else {
      return f64::NAN;
    };
    let (mut lower, mut upper) = (0.0, n as f64);
    for next in buckets {
      if upper >= qn {
        break;
      }
      (left, width, n) = next;
      lower = upper;
      upper = lower + n as f64;
    }
    if width == 0.0 {
      return left;
    }
    let k = if qn == lower {
      1.0
    } else {
      (qn - lower).ceil()
    };
    left + k / (n + 1) as f64 * width
  }
}

/// A gauge that the timer thread sets too: its value reaches Envoy from the next stream that
/// reaches the controller.
#[derive(Debug, Default)]
struct SharedGauge {
  gauge: Gauge,
  value: AtomicU64,
  dirty: AtomicBool,
}

impl SharedGauge {
  fn new(prefix: &str, name: &str) -> Self {
    Self {
      gauge: Gauge::define(&format!("{prefix}{name}")),
      ..Default::default()
    }
  }

  fn set(&self, value: u64) {
    self.value.store(value, Ordering::Relaxed);
    self.dirty.store(true, Ordering::Release);
    self.publish();
  }

  fn publish(&self) {
    if self.dirty.swap(false, Ordering::AcqRel)
      && !self
        .gauge
        .set_where_possible(self.value.load(Ordering::Relaxed))
    {
      self.dirty.store(true, Ordering::Release);
    }
  }
}

/// `ALL_GRADIENT_CONTROLLER_STATS`.
#[derive(Debug)]
struct Stats {
  rq_blocked: Counter,
  burst_queue_size: SharedGauge,
  concurrency_limit: SharedGauge,
  gradient: SharedGauge,
  min_rtt_calculation_active: SharedGauge,
  min_rtt_msecs: SharedGauge,
  sample_rtt_msecs: SharedGauge,
}

impl Stats {
  fn gauges(&self) -> [&SharedGauge; 6] {
    [
      &self.burst_queue_size,
      &self.concurrency_limit,
      &self.gradient,
      &self.min_rtt_calculation_active,
      &self.min_rtt_msecs,
      &self.sample_rtt_msecs,
    ]
  }
}

/// What the sample window's lock guards.
#[derive(Debug, Default)]
struct Window {
  min_rtt: Duration,
  sample_rtt: Duration,
  latencies: Histogram,
  consecutive_min_concurrency_set: u32,
}

type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;
type Random = Arc<dyn Fn() -> u64 + Send + Sync>;

/// `GradientController`, shared by every worker. Its timers fire on the module's timer thread.
struct Controller {
  settings: Settings,
  stats: Stats,
  timers: Arc<dyn Timers>,
  clock: Clock,
  random: Random,
  /// The limit to go back to once the minimum RTT is measured, and 0 outside of that window.
  deferred_limit_value: AtomicU32,
  num_rq_outstanding: AtomicU32,
  concurrency_limit: AtomicU32,
  /// When the minimum RTT window started, in nanoseconds of the clock.
  min_rtt_epoch: AtomicU64,
  window: Mutex<Window>,
  /// The handles of the timers that are armed, by event ID.
  armed: Mutex<[Option<u64>; 2]>,
  /// The controller itself, for the wakers of its timers.
  this: Weak<Controller>,
}

impl std::fmt::Debug for Controller {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Controller")
      .field("settings", &self.settings)
      .finish_non_exhaustive()
  }
}

struct Waker(Weak<Controller>);

impl Wake for Waker {
  fn wake(&self, event_id: u64) {
    if let Some(controller) = self.0.upgrade() {
      controller.on_timer(event_id);
    }
  }
}

impl Drop for Controller {
  fn drop(&mut self) {
    let armed = self.armed.get_mut().unwrap_or_else(|e| e.into_inner());
    for handle in armed.iter_mut().filter_map(Option::take) {
      self.timers.cancel(handle);
    }
  }
}

/// `std::min` and `std::max` of doubles, as their NaNs go.
fn std_min(a: f64, b: f64) -> f64 {
  if b < a {
    b
  } else {
    a
  }
}

fn std_max(a: f64, b: f64) -> f64 {
  if a < b {
    b
  } else {
    a
  }
}

impl Controller {
  fn new(
    settings: Settings,
    stats: Stats,
    timers: Arc<dyn Timers>,
    clock: Clock,
    random: Random,
  ) -> Arc<Self> {
    let initial = match settings.sampling_enabled() {
      true => settings.min_rtt_calc_concurrency(),
      false => settings.min_concurrency_limit(),
    };
    let controller = Arc::new_cyclic(|this| Controller {
      settings,
      stats,
      timers,
      clock,
      random,
      deferred_limit_value: AtomicU32::new(0),
      num_rq_outstanding: AtomicU32::new(0),
      concurrency_limit: AtomicU32::new(initial),
      min_rtt_epoch: AtomicU64::new(0),
      window: Mutex::new(Window::default()),
      armed: Mutex::new([None, None]),
      this: this.clone(),
    });
    let c = &controller;
    if c.settings.sampling_enabled() {
      c.enter_min_rtt_sampling_window();
    } else {
      let mut w = c.lock();
      w.min_rtt = c.settings.fixed_value;
      c.stats
        .min_rtt_msecs
        .set(c.settings.fixed_value.as_millis() as u64);
      c.update_concurrency_limit(&mut w, c.settings.min_concurrency_limit());
    }
    c.enable_timer(SAMPLE_RESET_TIMER, c.settings.sample_rtt_calc_interval());
    c.stats
      .concurrency_limit
      .set(u64::from(c.concurrency_limit()));
    controller
  }

  fn lock(&self) -> std::sync::MutexGuard<'_, Window> {
    self.window.lock().unwrap_or_else(|e| e.into_inner())
  }

  fn concurrency_limit(&self) -> u32 {
    self.concurrency_limit.load(Ordering::Acquire)
  }

  fn in_min_rtt_sampling_window(&self) -> bool {
    self.deferred_limit_value.load(Ordering::Acquire) > 0
  }

  /// Arms the timer `event_id` to fire after `delay`, in place of when it was to fire.
  fn enable_timer(&self, event_id: u64, delay: Duration) {
    let mut armed = self.armed.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(handle) = armed[event_id as usize].take() {
      self.timers.cancel(handle);
    }
    let waker = Arc::new(Waker(self.this.clone()));
    armed[event_id as usize] = Some(self.timers.schedule(delay, waker, event_id));
  }

  fn on_timer(&self, event_id: u64) {
    match event_id {
      MIN_RTT_TIMER => self.enter_min_rtt_sampling_window(),
      _ => {
        // Once the minimum RTT window starts, the window's end arms this timer again.
        if self.in_min_rtt_sampling_window() {
          return;
        }
        self.reset_sample_window(&mut self.lock());
        self.enable_timer(SAMPLE_RESET_TIMER, self.settings.sample_rtt_calc_interval());
      },
    }
  }

  fn enter_min_rtt_sampling_window(&self) {
    // Setting the minimum concurrency again and again may arm the timer while the window is
    // open; the window is measured once.
    if self.in_min_rtt_sampling_window() {
      return;
    }
    let mut w = self.lock();
    self.stats.min_rtt_calculation_active.set(1);
    // Samples stop resetting until enough requests measured the minimum RTT.
    let limit = self.concurrency_limit();
    self.deferred_limit_value.store(limit, Ordering::Release);
    let calc = self.settings.min_rtt_calc_concurrency();
    self.update_concurrency_limit(&mut w, limit.min(calc));
    // Latencies from before the window may not be the minimum's.
    w.latencies.clear();
    self
      .min_rtt_epoch
      .store((self.clock)().as_nanos() as u64, Ordering::Release);
  }

  fn update_min_rtt(&self, w: &mut Window) {
    if !self.settings.sampling_enabled()
      || !self.in_min_rtt_sampling_window()
      || w.latencies.count() < u64::from(self.settings.min_rtt_aggregate_request_count())
    {
      return;
    }
    w.min_rtt = self.process_latency_samples_and_clear(w);
    self.stats.min_rtt_msecs.set(w.min_rtt.as_millis() as u64);
    let deferred = self.deferred_limit_value.load(Ordering::Acquire);
    self.update_concurrency_limit(w, deferred);
    self.deferred_limit_value.store(0, Ordering::Release);
    self.stats.min_rtt_calculation_active.set(0);
    let interval = self.settings.min_rtt_calc_interval();
    self.enable_timer(
      MIN_RTT_TIMER,
      self.apply_jitter(interval, self.settings.jitter_percent()),
    );
    self.enable_timer(SAMPLE_RESET_TIMER, self.settings.sample_rtt_calc_interval());
  }

  fn apply_jitter(&self, interval: Duration, jitter_pct: f64) -> Duration {
    if jitter_pct == 0.0 {
      return interval;
    }
    let ms = interval.as_millis() as u64;
    let range = (ms as f64 * jitter_pct).ceil() as u32;
    if range == 0 {
      return interval;
    }
    Duration::from_millis(ms + (self.random)() % u64::from(range))
  }

  fn reset_sample_window(&self, w: &mut Window) {
    if w.latencies.count() == 0 {
      return;
    }
    w.sample_rtt = self.process_latency_samples_and_clear(w);
    self
      .stats
      .sample_rtt_msecs
      .set(w.sample_rtt.as_millis() as u64);
    let limit = self.calculate_new_limit(w);
    self.update_concurrency_limit(w, limit);
  }

  fn process_latency_samples_and_clear(&self, w: &mut Window) -> Duration {
    let q = w
      .latencies
      .quantile(self.settings.sample_aggregate_percentile());
    w.latencies.clear();
    // `static_cast<int>` of the microseconds.
    Duration::from_micros((q as i32).max(0) as u64)
  }

  fn calculate_new_limit(&self, w: &Window) -> u32 {
    let min_rtt = w.min_rtt.as_nanos() as f64;
    let buffered_min_rtt = min_rtt + min_rtt * self.settings.min_rtt_buffer_percent();
    let raw_gradient = buffered_min_rtt / w.sample_rtt.as_nanos() as f64;
    // The gradient is kept between 0.5 and 2 so that a window changes the limit little.
    let gradient = std_max(0.5, std_min(2.0, raw_gradient));
    // In thousandths, for its detail.
    self.stats.gradient.set((gradient * 1000.0) as u64);
    let limit = f64::from(self.concurrency_limit()) * gradient;
    let burst_headroom = limit.sqrt();
    self.stats.burst_queue_size.set(burst_headroom as u64);
    let new_limit = (limit + burst_headroom) as u32;
    let max = self.settings.max_concurrency_limit();
    self
      .settings
      .min_concurrency_limit()
      .max(max.min(new_limit))
  }

  /// `forwardingDecision`: whether a request goes on, which then counts as outstanding.
  fn forward(&self) -> bool {
    let limit = self.concurrency_limit();
    let mut current = self.num_rq_outstanding.load(Ordering::Relaxed);
    while current < limit {
      match self.num_rq_outstanding.compare_exchange_weak(
        current,
        current + 1,
        Ordering::Release,
        Ordering::Relaxed,
      ) {
        Ok(_) => return true,
        Err(actual) => current = actual,
      }
    }
    self.stats.rq_blocked.inc();
    false
  }

  /// A request that started at `sent` was answered.
  fn record_latency_sample(&self, sent: Duration) {
    self.num_rq_outstanding.fetch_sub(1, Ordering::AcqRel);
    // A request from before the minimum RTT window does not count.
    if (sent.as_nanos() as u64) < self.min_rtt_epoch.load(Ordering::Acquire) {
      return;
    }
    let latency = (self.clock)().saturating_sub(sent).as_micros() as u64;
    let mut w = self.lock();
    w.latencies.insert(latency);
    self.update_min_rtt(&mut w);
  }

  fn cancel_latency_sample(&self) {
    self.num_rq_outstanding.fetch_sub(1, Ordering::AcqRel);
  }

  fn update_concurrency_limit(&self, w: &mut Window, new_limit: u32) {
    let old_limit = self.concurrency_limit.swap(new_limit, Ordering::AcqRel);
    self.stats.concurrency_limit.set(u64::from(new_limit));
    let min = self.settings.min_concurrency_limit();
    if !self.in_min_rtt_sampling_window() && old_limit == min && new_limit == min {
      w.consecutive_min_concurrency_set += 1;
    } else {
      w.consecutive_min_concurrency_set = 0;
    }
    // A limit at its minimum for the 5th window in a row may come of a minimum RTT that was
    // measured wrong, so it is measured again.
    if w.consecutive_min_concurrency_set >= 5 && self.settings.sampling_enabled() {
      self.enable_timer(MIN_RTT_TIMER, Duration::ZERO);
    }
  }

  /// Gives Envoy the values of gauges that the timer thread set, from a stream.
  fn publish(&self) {
    for gauge in self.stats.gauges() {
      gauge.publish();
    }
  }
}

#[derive(Debug)]
struct Config {
  /// The runtime key and default of `enabled`.
  enabled: (String, bool),
  status: u32,
  controller: Arc<Controller>,
}

fn millis(d: &ProtoDuration) -> u64 {
  (d.seconds.saturating_mul(1000) + i64::from(d.nanos / 1_000_000)).max(0) as u64
}

fn nanos(d: &ProtoDuration) -> i128 {
  i128::from(d.seconds) * 1_000_000_000 + i128::from(d.nanos)
}

/// The constraints Envoy's validation checks, in its order: the fields, then the oneof. Returns
/// the gradient controller's configuration.
fn validate(c: &proto::AdaptiveConcurrency) -> Result<&proto::GradientControllerConfig, String> {
  const M: &str = "AdaptiveConcurrency";
  if let Some(flag) = &c.enabled {
    validate_flag(flag).map_err(|cause| failed(embedded(M, "Enabled", cause)))?;
  }
  if let Some(s) = &c.concurrency_limit_exceeded_status {
    let reason = match s.code {
      0 => Some("value must not be in list [Empty]"),
      c if StatusCode::try_from(c).is_err() => Some("value must be one of the defined enum values"),
      _ => None,
    };
    if let Some(reason) = reason {
      let cause = invalid("HttpStatus", "Code", reason);
      return Err(failed(embedded(M, "ConcurrencyLimitExceededStatus", cause)));
    }
  }
  let Some(ConcurrencyControllerConfig::GradientControllerConfig(g)) =
    &c.concurrency_controller_config
  else {
    return Err(failed(
      "field: \"concurrency_controller_config\", reason: is required".to_string(),
    ));
  };
  validate_gradient(g).map_err(|cause| failed(embedded(M, "GradientControllerConfig", cause)))?;
  Ok(g)
}

fn validate_percent(message: &str, field: &str, p: Option<&Percent>) -> Result<(), String> {
  match p {
    Some(p) if !(0.0 ..= 100.0).contains(&p.value) => {
      let cause = invalid("Percent", "Value", "value must be inside range [0, 100]");
      Err(embedded(message, field, cause))
    },
    _ => Ok(()),
  }
}

fn validate_gradient(g: &proto::GradientControllerConfig) -> Result<(), String> {
  const M: &str = "GradientControllerConfig";
  const GT_0: &str = "value must be greater than 0";
  validate_percent(
    M,
    "SampleAggregatePercentile",
    g.sample_aggregate_percentile.as_ref(),
  )?;
  let Some(limit) = &g.concurrency_limit_params else {
    return Err(invalid(M, "ConcurrencyLimitParams", "value is required"));
  };
  let limit_cause = |limit: &ConcurrencyLimitCalculationParams| -> Option<String> {
    const L: &str = "ConcurrencyLimitCalculationParams";
    if limit.max_concurrency_limit.is_some_and(|v| v.value == 0) {
      return Some(invalid(L, "MaxConcurrencyLimit", GT_0));
    }
    match &limit.concurrency_update_interval {
      None => return Some(invalid(L, "ConcurrencyUpdateInterval", "value is required")),
      Some(d) if nanos(d) <= 0 => {
        return Some(invalid(
          L,
          "ConcurrencyUpdateInterval",
          "value must be greater than 0s",
        ))
      },
      Some(_) => {},
    }
    if limit.min_concurrency_limit.is_some_and(|v| v.value == 0) {
      return Some(invalid(L, "MinConcurrencyLimit", GT_0));
    }
    None
  };
  if let Some(cause) = limit_cause(limit) {
    return Err(embedded(M, "ConcurrencyLimitParams", cause));
  }
  let Some(rtt) = &g.min_rtt_calc_params else {
    return Err(invalid(M, "MinRttCalcParams", "value is required"));
  };
  let rtt_cause = |rtt: &MinimumRttCalculationParams| -> Result<(), String> {
    const R: &str = "MinimumRTTCalculationParams";
    if rtt.interval.as_ref().is_some_and(|d| nanos(d) < 1_000_000) {
      return Err(invalid(
        R,
        "Interval",
        "value must be greater than or equal to 1ms",
      ));
    }
    if rtt.fixed_value.as_ref().is_some_and(|d| nanos(d) <= 0) {
      return Err(invalid(R, "FixedValue", "value must be greater than 0s"));
    }
    if rtt.request_count.is_some_and(|v| v.value == 0) {
      return Err(invalid(R, "RequestCount", GT_0));
    }
    validate_percent(R, "Jitter", rtt.jitter.as_ref())?;
    if rtt.min_concurrency.is_some_and(|v| v.value == 0) {
      return Err(invalid(R, "MinConcurrency", GT_0));
    }
    validate_percent(R, "Buffer", rtt.buffer.as_ref())
  };
  rtt_cause(rtt).map_err(|cause| embedded(M, "MinRttCalcParams", cause))
}

/// What the controller runs on: its timers, clock and random numbers.
struct Deps {
  timers: Arc<dyn Timers>,
  clock: Clock,
  random: Random,
}

impl Default for Deps {
  fn default() -> Self {
    Self {
      timers: TimerService::global().clone(),
      clock: Arc::new(crate::clock::monotonic),
      random: Arc::new(|| uuid::Uuid::new_v4().as_u64_pair().0),
    }
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::AdaptiveConcurrency::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(build(
    ctx,
    &c,
    Deps::default(),
  )?))))
}

fn build(
  ctx: &FactoryContext,
  c: &proto::AdaptiveConcurrency,
  deps: Deps,
) -> Result<Config, String> {
  let g = validate(c)?;
  let (limit, rtt) = (
    g.concurrency_limit_params.as_ref().unwrap(),
    g.min_rtt_calc_params.as_ref().unwrap(),
  );
  let percent = |p: Option<&Percent>, default: f64| p.map_or(default, |p| p.value);
  let min_concurrency = rtt.min_concurrency.map_or(3, |v| u64::from(v.value));
  let settings = Settings {
    min_rtt_calc_interval_ms: rtt.interval.as_ref().map_or(0, millis),
    sample_rtt_calc_interval_ms: limit.concurrency_update_interval.as_ref().map_or(0, millis),
    jitter_pct: percent(rtt.jitter.as_ref(), 15.0),
    max_concurrency_limit: limit
      .max_concurrency_limit
      .map_or(1000, |v| u64::from(v.value)),
    min_rtt_aggregate_request_count: rtt.request_count.map_or(50, |v| u64::from(v.value)),
    sample_aggregate_percentile: percent(g.sample_aggregate_percentile.as_ref(), 50.0),
    min_concurrency,
    min_concurrency_limit: limit
      .min_concurrency_limit
      .map_or(min_concurrency, |v| u64::from(v.value)),
    min_concurrency_limit_configured: limit.min_concurrency_limit.is_some(),
    fixed_value: Duration::from_millis(rtt.fixed_value.as_ref().map_or(0, millis)),
    min_rtt_buffer_pct: percent(rtt.buffer.as_ref(), 25.0),
  };
  if settings.min_rtt_calc_interval_ms < 1 && settings.fixed_value.is_zero() {
    return Err(
      "adaptive_concurrency: neither `concurrency_update_interval` nor `fixed_value` set"
        .to_string(),
    );
  }
  Settings::declare_runtime();
  let enabled = match &c.enabled {
    Some(f) => {
      runtime::declare_boolean(&f.runtime_key);
      (
        f.runtime_key.clone(),
        f.default_value.as_ref().is_none_or(|v| v.value),
      )
    },
    None => (String::new(), true),
  };
  let prefix = format!(
    "http.{}.adaptive_concurrency.gradient_controller.",
    ctx.stat_prefix
  );
  let gauge = |name: &str| SharedGauge::new(&prefix, name);
  let stats = Stats {
    rq_blocked: Counter::define(&format!("{prefix}rq_blocked")),
    burst_queue_size: gauge("burst_queue_size"),
    concurrency_limit: gauge("concurrency_limit"),
    gradient: gauge("gradient"),
    min_rtt_calculation_active: gauge("min_rtt_calculation_active"),
    min_rtt_msecs: gauge("min_rtt_msecs"),
    sample_rtt_msecs: gauge("sample_rtt_msecs"),
  };
  let status = c
    .concurrency_limit_exceeded_status
    .as_ref()
    .map_or(0, |s| s.code as u32);
  Ok(Config {
    enabled,
    // `toErrorCode`: a status that is no error is a 503.
    status: if status >= 400 { status } else { 503 },
    controller: Controller::new(settings, stats, deps.timers, deps.clock, deps.random),
  })
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      sent: None,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// When the request went on, until its latency is sampled.
  sent: Option<Duration>,
}

impl Filter {
  /// `encodeComplete`: the response went through this filter whole.
  fn encode_complete(&mut self, end_stream: bool) {
    if !end_stream {
      return;
    }
    if let Some(sent) = self.sent.take() {
      let controller = &self.config.controller;
      controller.record_latency_sample(sent);
      controller.publish();
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let config = &self.config;
    // Health checks are not sampled, as their latencies may be lower than the requests'.
    let health_check = cb.stream_info().is_some_and(|i| i.health_check);
    if !runtime::boolean(&config.enabled.0, config.enabled.1) || health_check {
      return HeadersStatus::Continue;
    }
    let controller = &config.controller;
    let forward = controller.forward();
    controller.publish();
    if !forward {
      cb.send_local_reply(LocalReply {
        status: config.status,
        body: b"reached concurrency limit".to_vec(),
        details: "reached_concurrency_limit".to_string(),
        ..Default::default()
      });
      return HeadersStatus::StopIteration;
    }
    self.sent = Some((controller.clock)());
    HeadersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.encode_complete(end_stream);
    HeadersStatus::Continue
  }

  fn on_response_body(&mut self, _cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    self.encode_complete(end_stream);
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, _cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.encode_complete(true);
    TrailersStatus::Continue
  }

  fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {
    // A response that did not end takes no sample.
    if self.sent.take().is_some() {
      self.config.controller.cancel_latency_sample();
    }
  }
}

#[cfg(test)]
mod tests;
