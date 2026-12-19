//! Envoy's admission control filter (`envoy.filters.http.admission_control`): rejects requests
//! with a 503, with a probability that grows as the success rate of the responses each worker
//! saw over the sampling window falls below the threshold.

use super::compressor::{embedded, failed, invalid, validate_flag};
use super::FactoryContext;
use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  TrailersStatus,
};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::runtime;
use envoy_types::pb::envoy::config::core::v3::{RuntimeDouble, RuntimePercent, RuntimeUInt32};
use envoy_types::pb::envoy::extensions::filters::http::admission_control::v3 as proto;
use prost::Message;
use proto::admission_control::success_criteria::{GrpcCriteria, HttpCriteria};
use proto::admission_control::{EvaluationCriteria, SuccessCriteria};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.admission_control.v3.AdmissionControl";

const DEFAULT_SUCCESS_RATE_THRESHOLD: f64 = 95.0;
const DEFAULT_MAX_REJECTION_PROBABILITY: f64 = 80.0;
const DEFAULT_SAMPLING_WINDOW: Duration = Duration::from_secs(30);
/// How long a sample of the history counts requests for.
const GRANULARITY: Duration = Duration::from_secs(1);

/// The gRPC statuses of success when the criteria name none: those that are no fault of the
/// service.
const DEFAULT_GRPC_SUCCESSES: &[u32] = &[6, 1, 9, 3, 5, 0, 11, 7, 16, 12, 2];

#[derive(Debug, Clone, Copy)]
struct Stats {
  rq_rejected: Counter,
  rq_success: Counter,
  rq_failure: Counter,
}

/// `SuccessCriteriaEvaluator`.
#[derive(Debug)]
struct Criteria {
  /// The ranges of HTTP statuses of success, from the first to before the second.
  http: Vec<(u64, u64)>,
  grpc: Vec<u32>,
}

impl Criteria {
  fn new(http: Option<&HttpCriteria>, grpc: Option<&GrpcCriteria>) -> Result<Self, String> {
    let http = match http {
      Some(h) => {
        let mut ranges = Vec::new();
        for r in &h.http_success_status {
          let valid =
            r.start <= r.end && (100 .. 600).contains(&r.start) && (100 ..= 600).contains(&r.end);
          if !valid {
            return Err(format!("invalid HTTP range: [{}, {})", r.start, r.end));
          }
          ranges.push((r.start as u64, r.end as u64));
        }
        ranges
      },
      None => vec![(0, 500)],
    };
    let grpc = match grpc {
      Some(g) => {
        if let Some(code) = g.grpc_success_status.iter().find(|c| **c > 16) {
          return Err(format!("invalid gRPC code {code}"));
        }
        g.grpc_success_status.clone()
      },
      None => DEFAULT_GRPC_SUCCESSES.to_vec(),
    };
    Ok(Self { http, grpc })
  }

  fn http_success(&self, status: u64) -> bool {
    self
      .http
      .iter()
      .any(|(start, end)| (*start .. *end).contains(&status))
  }

  fn grpc_success(&self, status: u32) -> bool {
    self.grpc.contains(&status)
  }
}

/// The requests and the successes among them.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Counts {
  requests: u32,
  successes: u32,
}

/// `ThreadLocalControllerImpl`: a worker's history of requests over the sampling window, in
/// samples of a second.
#[derive(Debug, Default)]
struct Controller {
  history: VecDeque<(Duration, Counts)>,
  total: Counts,
}

impl Controller {
  /// `maybeUpdateHistoricalData`.
  fn update(&mut self, window: Duration, now: Duration) {
    while let Some((at, counts)) = self.history.front() {
      if now.saturating_sub(*at) < window {
        break;
      }
      self.total.requests -= counts.requests;
      self.total.successes -= counts.successes;
      self.history.pop_front();
    }
    let newest = self.history.back().map(|(at, _)| *at);
    if newest.is_none_or(|at| now.saturating_sub(at) >= GRANULARITY) {
      self.history.push_back((now, Counts::default()));
    }
  }

  fn record(&mut self, window: Duration, now: Duration, success: bool) {
    self.update(window, now);
    let (_, newest) = self.history.back_mut().expect("a sample was just made");
    newest.requests += 1;
    self.total.requests += 1;
    if success {
      newest.successes += 1;
      self.total.successes += 1;
    }
  }

  /// `requestCounts`.
  fn counts(&mut self, window: Duration, now: Duration) -> Counts {
    self.update(window, now);
    self.total
  }

  /// `averageRps`: the requests over the window, or over the age of the oldest sample if more,
  /// in whole seconds.
  fn average_rps(&self, window: Duration, now: Duration) -> u32 {
    let Some((oldest, _)) = self.history.front() else {
      return 0;
    };
    if self.total.requests == 0 {
      return 0;
    }
    let seconds = window.as_secs().max(now.saturating_sub(*oldest).as_secs());
    self.total.requests / seconds.max(1) as u32
  }
}

/// A runtime value and its default.
#[derive(Debug, Clone)]
struct Runtime<T> {
  key: String,
  default: T,
}

struct Config {
  enabled: (String, bool),
  aggression: Option<Runtime<f64>>,
  success_rate_threshold: Option<Runtime<f64>>,
  rps_threshold: Option<Runtime<u32>>,
  max_rejection_probability: Option<Runtime<f64>>,
  window: Duration,
  criteria: Criteria,
  stats: Stats,
  /// The controllers of the workers.
  controllers: Mutex<HashMap<ThreadId, Controller>>,
  clock: Arc<dyn Fn() -> Duration + Send + Sync>,
  random: Arc<dyn Fn() -> u64 + Send + Sync>,
}

fn double(d: &RuntimeDouble) -> Runtime<f64> {
  runtime::declare_number(&d.runtime_key);
  Runtime {
    key: d.runtime_key.clone(),
    default: d.default_value,
  }
}

fn percent(p: &RuntimePercent) -> Runtime<f64> {
  runtime::declare_number(&p.runtime_key);
  Runtime {
    key: p.runtime_key.clone(),
    default: p.default_value.as_ref().map_or(0.0, |v| v.value),
  }
}

fn uint32(u: &RuntimeUInt32) -> Runtime<u32> {
  runtime::declare_integer(&u.runtime_key);
  Runtime {
    key: u.runtime_key.clone(),
    default: u.default_value,
  }
}

/// `Runtime::Percentage::value`: the runtime's value if it is a percentage, else the default.
fn percentage(p: &Runtime<f64>) -> f64 {
  let v = runtime::number(&p.key, p.default);
  if (0.0 ..= 100.0).contains(&v) {
    v
  } else {
    p.default
  }
}

impl Config {
  fn aggression(&self) -> f64 {
    let v = self
      .aggression
      .as_ref()
      .map_or(1.0, |a| runtime::number(&a.key, a.default));
    v.max(1.0)
  }

  fn success_rate_threshold(&self) -> f64 {
    let pct = self
      .success_rate_threshold
      .as_ref()
      .map_or(DEFAULT_SUCCESS_RATE_THRESHOLD, percentage);
    pct.min(100.0) / 100.0
  }

  fn rps_threshold(&self) -> u32 {
    self.rps_threshold.as_ref().map_or(0, |r| {
      match runtime::integer(&r.key, u64::from(r.default)) {
        v if v > u64::from(u32::MAX) => r.default,
        v => v as u32,
      }
    })
  }

  fn max_rejection_probability(&self) -> f64 {
    let pct = self
      .max_rejection_probability
      .as_ref()
      .map_or(DEFAULT_MAX_REJECTION_PROBABILITY, percentage);
    pct / 100.0
  }

  fn with_controller<R>(&self, f: impl FnOnce(&mut Controller, Duration, Duration) -> R) -> R {
    let now = (self.clock)();
    let mut controllers = self.controllers.lock().unwrap();
    let controller = controllers.entry(std::thread::current().id()).or_default();
    f(controller, self.window, now)
  }

  fn record(&self, success: bool) {
    let counter = match success {
      true => self.stats.rq_success,
      false => self.stats.rq_failure,
    };
    counter.inc();
    self.with_controller(|c, window, now| c.record(window, now, success));
  }

  /// `shouldRejectRequest`.
  fn reject(&self) -> bool {
    let counts = self.with_controller(|c, window, now| c.counts(window, now));
    let total = f64::from(counts.requests);
    let successes = f64::from(counts.successes);
    let mut probability = total - successes / self.success_rate_threshold();
    probability /= total + 1.0;
    let aggression = self.aggression();
    if aggression != 1.0 {
      probability = probability.powf(1.0 / aggression);
    }
    probability = probability.min(self.max_rejection_probability());
    const ACCURACY: u64 = 10_000;
    ACCURACY as f64 * probability.max(0.0) > ((self.random)() % ACCURACY) as f64
  }
}

/// The constraints Envoy's validation checks, in its order: the fields, then the oneof. Returns
/// the success criteria.
fn validate(c: &proto::AdmissionControl) -> Result<&SuccessCriteria, String> {
  const M: &str = "AdmissionControl";
  if let Some(flag) = &c.enabled {
    validate_flag(flag).map_err(|cause| failed(embedded(M, "Enabled", cause)))?;
  }
  let percents = [
    ("SrThreshold", &c.sr_threshold),
    ("MaxRejectionProbability", &c.max_rejection_probability),
  ];
  for (field, p) in percents {
    let value = p.as_ref().and_then(|p| p.default_value.as_ref());
    if value.is_some_and(|v| !(0.0 ..= 100.0).contains(&v.value)) {
      let cause = invalid("Percent", "Value", "value must be inside range [0, 100]");
      let cause = embedded("RuntimePercent", "DefaultValue", cause);
      return Err(failed(embedded(M, field, cause)));
    }
  }
  let Some(EvaluationCriteria::SuccessCriteria(criteria)) = &c.evaluation_criteria else {
    return Err(failed(
      "field: \"evaluation_criteria\", reason: is required".to_string(),
    ));
  };
  const S: &str = "SuccessCriteria";
  const MIN_ITEMS: &str = "value must contain at least 1 item(s)";
  let cause = if criteria
    .http_criteria
    .as_ref()
    .is_some_and(|h| h.http_success_status.is_empty())
  {
    let cause = invalid("HttpCriteria", "HttpSuccessStatus", MIN_ITEMS);
    Some(embedded(S, "HttpCriteria", cause))
  } else if criteria
    .grpc_criteria
    .as_ref()
    .is_some_and(|g| g.grpc_success_status.is_empty())
  {
    let cause = invalid("GrpcCriteria", "GrpcSuccessStatus", MIN_ITEMS);
    Some(embedded(S, "GrpcCriteria", cause))
  } else {
    None
  };
  match cause {
    Some(cause) => Err(failed(embedded(M, "SuccessCriteria", cause))),
    None => Ok(criteria),
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::AdmissionControl::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(build(ctx, &c)?))))
}

fn build(ctx: &FactoryContext, c: &proto::AdmissionControl) -> Result<Config, String> {
  let criteria = validate(c)?;
  if c
    .sr_threshold
    .as_ref()
    .is_some_and(|s| s.default_value.as_ref().map_or(0.0, |v| v.value) < 1.0)
  {
    return Err("Success rate threshold cannot be less than 1.0%.".to_string());
  }
  let criteria = Criteria::new(
    criteria.http_criteria.as_ref(),
    criteria.grpc_criteria.as_ref(),
  )?;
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
  let window = c
    .sampling_window
    .as_ref()
    .map_or(DEFAULT_SAMPLING_WINDOW, |d| {
      let ms = d.seconds.saturating_mul(1000) + i64::from(d.nanos / 1_000_000);
      Duration::from_secs((ms / 1000).max(0) as u64)
    });
  let prefix = format!("http.{}.admission_control.", ctx.stat_prefix);
  let counter = |name: &str| Counter::define(&format!("{prefix}{name}"));
  let config = Config {
    enabled,
    aggression: c.aggression.as_ref().map(double),
    success_rate_threshold: c.sr_threshold.as_ref().map(percent),
    rps_threshold: c.rps_threshold.as_ref().map(uint32),
    max_rejection_probability: c.max_rejection_probability.as_ref().map(percent),
    window,
    criteria,
    stats: Stats {
      rq_rejected: counter("rq_rejected"),
      rq_success: counter("rq_success"),
      rq_failure: counter("rq_failure"),
    },
    controllers: Mutex::new(HashMap::new()),
    clock: Arc::new(crate::clock::monotonic),
    random: Arc::new(|| uuid::Uuid::new_v4().as_u64_pair().0),
  };
  Ok(config)
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      record: true,
      grpc_status_in_trailers: false,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// Whether the response's success is to be recorded.
  record: bool,
  grpc_status_in_trailers: bool,
}

/// `Grpc::Common::getGrpcStatus`: the status, or `u32::MAX` for one that is not a known number.
fn grpc_status(h: &HeaderMap) -> Option<u32> {
  let v = h.get(b"grpc-status").filter(|v| !v.is_empty())?;
  let status = std::str::from_utf8(v)
    .ok()
    .and_then(crate::cel::program::simple_atou)
    .filter(|s| *s <= 16);
  Some(status.map_or(u32::MAX, |s| s as u32))
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let config = &self.config;
    let health_check = cb.stream_info().is_some_and(|i| i.health_check);
    if !runtime::boolean(&config.enabled.0, config.enabled.1) || health_check {
      self.record = false;
      return HeadersStatus::Continue;
    }
    let rps = config.with_controller(|c, window, now| c.average_rps(window, now));
    if rps < config.rps_threshold() {
      return HeadersStatus::Continue;
    }
    if config.reject() {
      self.record = false;
      config.stats.rq_rejected.inc();
      cb.send_local_reply(LocalReply {
        status: 503,
        details: "denied_by_admission_control".to_string(),
        ..Default::default()
      });
      return HeadersStatus::StopIteration;
    }
    HeadersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if !self.record {
      return HeadersStatus::Continue;
    }
    let Some(h) = cb.headers(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    let config = &self.config;
    let success = if super::grpc_web::is_grpc_response(h, end_stream) {
      match grpc_status(h) {
        Some(status) => config.criteria.grpc_success(status),
        None => {
          self.grpc_status_in_trailers = true;
          return HeadersStatus::Continue;
        },
      }
    } else {
      let status = h
        .get(b":status")
        .and_then(|s| std::str::from_utf8(s).ok()?.parse().ok())
        .unwrap_or(0);
      config.criteria.http_success(status)
    };
    config.record(success);
    HeadersStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if self.grpc_status_in_trailers {
      let status = cb
        .headers(HeaderKind::ResponseTrailers)
        .and_then(grpc_status);
      let success = status.is_some_and(|s| self.config.criteria.grpc_success(s));
      self.config.record(success);
    }
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
