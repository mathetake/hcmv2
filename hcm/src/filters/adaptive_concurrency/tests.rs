use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::testing::{FakeCallbacks, FakeTimers};
use crate::metrics::{Kind, Update};
use crate::runtime::tests::{with_values, Value};
use envoy_types::pb::envoy::config::core::v3::RuntimeFeatureFlag;
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::google::protobuf::{BoolValue, UInt32Value};
use std::collections::BTreeMap;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "adaptive_concurrency",
  local_cluster: "",
};

fn duration(ms: i64) -> Option<ProtoDuration> {
  Some(crate::with(|d: &mut ProtoDuration| {
    d.seconds = ms / 1000;
    d.nanos = (ms % 1000) as i32 * 1_000_000;
  }))
}

fn uint32(value: u32) -> Option<UInt32Value> {
  Some(crate::with(|v: &mut UInt32Value| v.value = value))
}

fn percent(value: f64) -> Option<Percent> {
  Some(crate::with(|p: &mut Percent| p.value = value))
}

/// A configuration whose limit is updated each second, and whose minimum RTT is measured each
/// second from 2 requests at once.
fn config(
  set: impl FnOnce(
    &mut proto::GradientControllerConfig,
    &mut ConcurrencyLimitCalculationParams,
    &mut MinimumRttCalculationParams,
  ),
) -> proto::AdaptiveConcurrency {
  let mut limit = crate::with(|l: &mut ConcurrencyLimitCalculationParams| {
    l.concurrency_update_interval = duration(1000);
  });
  let mut rtt = crate::with(|r: &mut MinimumRttCalculationParams| {
    r.interval = duration(1000);
    r.request_count = uint32(2);
    r.min_concurrency = uint32(2);
  });
  let mut g = crate::with(|_: &mut proto::GradientControllerConfig| {});
  set(&mut g, &mut limit, &mut rtt);
  g.concurrency_limit_params = Some(limit);
  g.min_rtt_calc_params = Some(rtt);
  crate::with(|c: &mut proto::AdaptiveConcurrency| {
    c.concurrency_controller_config =
      Some(ConcurrencyControllerConfig::GradientControllerConfig(g));
  })
}

/// A minimum RTT fixed at 10ms, and a limit of 1.
fn fixed() -> proto::AdaptiveConcurrency {
  config(|_, l, r| {
    l.min_concurrency_limit = uint32(1);
    r.interval = None;
    r.fixed_value = duration(10);
  })
}

/// A filter whose clock, in microseconds, and timers the test drives.
struct Harness {
  config: Arc<Config>,
  env: FakeConfigEnv,
  conn: FakeConnection,
  now: Arc<AtomicU64>,
  timers: Arc<FakeTimers>,
}

impl Harness {
  fn new(c: &proto::AdaptiveConcurrency) -> Self {
    let mut env = FakeConfigEnv::default();
    let now = Arc::new(AtomicU64::new(1_000_000));
    let timers = Arc::new(FakeTimers::default());
    let n = now.clone();
    let deps = Deps {
      timers: timers.clone(),
      clock: Arc::new(move || Duration::from_micros(n.load(Ordering::Relaxed))),
      random: Arc::new(|| 9999),
    };
    let config = scoped(&mut env, || build(&CTX, c, deps).unwrap());
    Self {
      config: Arc::new(config),
      env,
      conn: FakeConnection::default(),
      now,
      timers,
    }
  }

  fn controller(&self) -> &Controller {
    &self.config.controller
  }

  fn advance(&self, us: u64) {
    self.now.fetch_add(us, Ordering::Relaxed);
  }

  fn name(&self, kind: Kind, id: usize) -> String {
    let (_, name) = self
      .env
      .defined
      .iter()
      .filter(|(k, _)| *k == kind)
      .nth(id - 10)
      .unwrap();
    name
      .strip_prefix("http.ingress.adaptive_concurrency.gradient_controller.")
      .unwrap()
      .to_string()
  }

  /// The metrics updated while the configuration was created, by name.
  fn at_config(&self) -> BTreeMap<String, u64> {
    self.named(self.env.updated.clone())
  }

  /// The metrics the streams updated since the last call, by name: counters summed, and the last
  /// value of each gauge.
  fn updated(&mut self) -> BTreeMap<String, u64> {
    let updates = std::mem::take(&mut self.conn.metrics);
    self.named(updates)
  }

  fn named(&self, updates: Vec<(usize, Update)>) -> BTreeMap<String, u64> {
    let mut named = BTreeMap::new();
    for (id, update) in updates {
      match update {
        Update::Increment(n) => *named.entry(self.name(Kind::Counter, id)).or_default() += n,
        Update::Set(v) => {
          named.insert(self.name(Kind::Gauge, id), v);
        },
        other => panic!("unexpected {other:?}"),
      }
    }
    named
  }

  fn filter(&self) -> Filter {
    Filter {
      config: self.config.clone(),
      sent: None,
    }
  }

  /// Starts a request; returns the filter and its callbacks if it went on, and the reply if not.
  fn start(&mut self) -> Result<(Filter, FakeCallbacks), LocalReply> {
    let mut filter = self.filter();
    let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
    let status =
      crate::downstream::scoped(&mut self.conn, || filter.on_request_headers(&mut cb, true));
    match status {
      HeadersStatus::StopIteration => Err(cb.replies.pop().unwrap()),
      _ => Ok((filter, cb)),
    }
  }

  /// Ends the response of a request that went on.
  fn finish(&mut self, (mut filter, mut cb): (Filter, FakeCallbacks)) {
    crate::downstream::scoped(&mut self.conn, || {
      filter.on_response_headers(&mut cb, false);
      filter.on_response_body(&mut cb, true);
      filter.on_stream_complete(&mut cb);
    });
  }

  /// A request answered after `us` microseconds.
  fn request(&mut self, us: u64) {
    let started = self.start().unwrap();
    self.advance(us);
    self.finish(started);
  }

  /// The timers armed so far, as (delay in ms, event ID).
  fn armed(&self) -> Vec<(u128, u64)> {
    let scheduled = std::mem::take(&mut *self.timers.scheduled.lock().unwrap());
    scheduled
      .into_iter()
      .map(|(d, id)| (d.as_millis(), id))
      .collect()
  }
}

fn map(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
  entries.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

#[test]
fn quantiles_are_those_of_a_circllhist() {
  let quantile = |values: &[u64], q: f64| {
    let mut h = Histogram::default();
    for v in values {
      h.insert(*v);
    }
    h.quantile(q)
  };
  let close = |a: f64, b: f64| assert!((a - b).abs() < 1e-6, "{a} != {b}");
  // One value is in the middle of its bucket, of values with the same two first digits.
  assert_eq!(quantile(&[1_003_000], 0.5), 1_050_000.0);
  close(
    quantile(&[1_003_000, 1_099_999], 0.5),
    1_000_000.0 + 100_000.0 / 3.0,
  );
  assert_eq!(quantile(&[100, 200, 300], 0.5), 205.0);
  assert_eq!(quantile(&[100, 100, 100, 100], 1.0), 108.0);
  assert_eq!(quantile(&[100, 100, 100, 100], 0.0), 102.0);
  assert_eq!(quantile(&[0, 0, 5], 0.5), 0.0);
  close(quantile(&[0, 0, 5], 1.0), 5.05);
  assert_eq!(quantile(&[9, 10, 99, 100], 0.75), 99.5);
}

#[test]
fn requests_over_the_limit_are_answered_locally() {
  let mut h = Harness::new(&fixed());
  assert_eq!(
    h.at_config(),
    map(&[("concurrency_limit", 1), ("min_rtt_msecs", 10)])
  );
  let first = h.start().unwrap();
  let reply = h.start().err().unwrap();
  assert_eq!(
    (reply.status, reply.body.as_slice(), reply.details.as_str()),
    (
      503,
      &b"reached concurrency limit"[..],
      "reached_concurrency_limit"
    )
  );
  assert_eq!(h.updated(), map(&[("rq_blocked", 1)]));
  h.finish(first);
  // Its response ended, so the next request goes on.
  let second = h.start().unwrap();
  h.finish(second);
  assert!(h.updated().is_empty());
}

#[test]
fn a_stream_that_ends_early_is_no_longer_outstanding() {
  let mut h = Harness::new(&fixed());
  let (mut filter, mut cb) = h.start().unwrap();
  crate::downstream::scoped(&mut h.conn, || filter.on_stream_complete(&mut cb));
  assert_eq!(h.controller().num_rq_outstanding.load(Ordering::Relaxed), 0);
  h.start().unwrap();
}

#[test]
fn the_status_of_the_reply_is_an_error_status() {
  for (code, status) in [(429, 429), (200, 503)] {
    let mut c = fixed();
    c.concurrency_limit_exceeded_status = Some(crate::with(|s: &mut HttpStatus| s.code = code));
    let mut h = Harness::new(&c);
    let _first = h.start().unwrap();
    assert_eq!(h.start().err().unwrap().status, status);
  }
}

#[test]
fn health_checks_and_a_disabled_filter_let_everything_through() {
  let mut c = fixed();
  c.enabled = Some(crate::with(|f: &mut RuntimeFeatureFlag| {
    f.runtime_key = "on".to_string();
    f.default_value = Some(crate::with(|b: &mut BoolValue| b.value = false));
  }));
  let mut h = Harness::new(&c);
  let _first = h.start().unwrap();
  let _second = h.start().unwrap();
  with_values(&[("on", Value::Bool(true))], || {
    // The requests that went on while it was off are not outstanding.
    let _third = h.start().unwrap();
    assert!(h.start().is_err());
  });

  let mut h = Harness::new(&fixed());
  let _first = h.start().unwrap();
  let mut filter = h.filter();
  let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
  cb.health_check = true;
  let status = crate::downstream::scoped(&mut h.conn, || filter.on_request_headers(&mut cb, true));
  assert_eq!(status, HeadersStatus::Continue);
}

#[test]
fn the_minimum_rtt_is_measured_at_the_minimum_concurrency() {
  let mut h = Harness::new(&config(|_, _, _| {}));
  assert_eq!(
    h.at_config(),
    map(&[("concurrency_limit", 2), ("min_rtt_calculation_active", 1)])
  );
  assert_eq!(h.armed(), [(1000, SAMPLE_RESET_TIMER)]);
  let first = h.start().unwrap();
  let second = h.start().unwrap();
  assert!(h.start().is_err());
  h.advance(1_003_000);
  h.finish(first);
  h.advance(1_000);
  assert_eq!(h.updated(), map(&[("rq_blocked", 1)]));
  h.finish(second);
  // Two latencies in [1s, 1.1s) put the median a third into it.
  assert_eq!(
    h.updated(),
    map(&[
      ("concurrency_limit", 2),
      ("min_rtt_calculation_active", 0),
      ("min_rtt_msecs", 1033)
    ])
  );
  assert!(!h.controller().in_min_rtt_sampling_window());
  // The next window starts after the interval and up to 15% of it more: 9999 % 150 = 99.
  assert_eq!(
    h.armed(),
    [(1099, MIN_RTT_TIMER), (1000, SAMPLE_RESET_TIMER)]
  );
}

/// A harness whose minimum RTT measured 1,033,333us, after the window of `c`.
fn measured(c: &proto::AdaptiveConcurrency) -> Harness {
  let mut h = Harness::new(c);
  let first = h.start().unwrap();
  let second = h.start().unwrap();
  h.advance(1_003_000);
  h.finish(first);
  h.finish(second);
  h.updated();
  h.armed();
  h
}

#[test]
fn the_limit_follows_the_gradient_of_each_window() {
  let mut h = measured(&config(|_, _, _| {}));
  // A median of 505,000us: (1,033,333us * 1.25) / 505,000us is over 2, so the gradient is 2, and
  // the limit 2 * 2 + sqrt(4).
  h.request(500_000);
  h.controller().on_timer(SAMPLE_RESET_TIMER);
  assert_eq!(h.armed(), [(1000, SAMPLE_RESET_TIMER)]);
  assert!(h.updated().is_empty());
  // The timer thread set the gauges, which the next stream gives Envoy.
  h.request(0);
  assert_eq!(
    h.updated(),
    map(&[
      ("burst_queue_size", 2),
      ("concurrency_limit", 6),
      ("gradient", 2000),
      ("sample_rtt_msecs", 505)
    ])
  );
  // A window with no requests changes nothing; this one had the request of 0us.
  h.controller().on_timer(SAMPLE_RESET_TIMER);
  h.controller().on_timer(SAMPLE_RESET_TIMER);
  h.request(1);
  let updated = h.updated();
  // A gradient of 2 again: 6 * 2 and sqrt(12) more.
  assert_eq!(updated["concurrency_limit"], 15);
  assert_eq!(updated["sample_rtt_msecs"], 0);
}

#[test]
fn a_limit_at_its_minimum_five_times_measures_the_minimum_rtt_again() {
  let mut h = measured(&config(|_, _, _| {}));
  for _ in 0 .. 5 {
    // A latency 10 times the minimum RTT halves the limit, which stays at its minimum, 2.
    h.request(10_000_000);
    h.controller().on_timer(SAMPLE_RESET_TIMER);
  }
  let armed = h.armed();
  assert_eq!(armed.last(), Some(&(1000, SAMPLE_RESET_TIMER)));
  assert!(armed.contains(&(0, MIN_RTT_TIMER)), "{armed:?}");
  h.controller().on_timer(MIN_RTT_TIMER);
  assert!(h.controller().in_min_rtt_sampling_window());
  // In the window, the sample reset timer neither resets nor arms itself.
  h.request(5);
  h.controller().on_timer(SAMPLE_RESET_TIMER);
  assert!(h.armed().is_empty());
}

#[test]
fn requests_from_before_the_window_take_no_sample() {
  let mut h = measured(&config(|_, _, _| {}));
  let early = h.start().unwrap();
  h.advance(10);
  h.controller().on_timer(MIN_RTT_TIMER);
  h.finish(early);
  assert_eq!(h.controller().lock().latencies.count(), 0);
  assert_eq!(h.controller().num_rq_outstanding.load(Ordering::Relaxed), 0);
}

#[test]
fn runtime_keys_override_the_configuration() {
  let min = format!("{KEYS}min_concurrency");
  let interval = format!("{KEYS}sample_rtt_calc_interval_ms");
  let values = [
    (min.as_str(), Value::Int(4)),
    (interval.as_str(), Value::Int(250)),
  ];
  with_values(&values, || {
    let h = Harness::new(&config(|_, _, _| {}));
    assert_eq!(h.at_config()["concurrency_limit"], 4);
    assert_eq!(h.armed(), [(250, SAMPLE_RESET_TIMER)]);
  });
}

#[test]
fn timers_are_canceled_with_the_configuration() {
  let h = Harness::new(&config(|_, _, _| {}));
  let timers = h.timers.clone();
  drop(h);
  assert_eq!(*timers.canceled.lock().unwrap(), [1]);
}

#[test]
fn bad_configurations_are_rejected() {
  let error = |c: proto::AdaptiveConcurrency| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  let gradient = "Proto constraint validation failed \
                  (AdaptiveConcurrencyValidationError.GradientControllerConfig: embedded message \
                  failed validation | caused by ";
  let limit = "GradientControllerConfigValidationError.ConcurrencyLimitParams: embedded message \
               failed validation | caused by ConcurrencyLimitCalculationParamsValidationError.";
  let rtt = "GradientControllerConfigValidationError.MinRttCalcParams: embedded message failed \
             validation | caused by MinimumRTTCalculationParamsValidationError.";
  let cases: Vec<(proto::AdaptiveConcurrency, String)> = vec![
    (
      crate::with(|_: &mut proto::AdaptiveConcurrency| {}),
      "Proto constraint validation failed (field: \"concurrency_controller_config\", reason: is \
       required)"
        .to_string(),
    ),
    (
      {
        let mut c = config(|_, _, _| {});
        c.enabled = Some(crate::with(|f: &mut RuntimeFeatureFlag| {
          f.runtime_key = "k".into()
        }));
        c
      },
      "Proto constraint validation failed (AdaptiveConcurrencyValidationError.Enabled: embedded \
       message failed validation | caused by RuntimeFeatureFlagValidationError.DefaultValue: \
       value is required)"
        .to_string(),
    ),
    (
      {
        let mut c = config(|_, _, _| {});
        c.concurrency_limit_exceeded_status = Some(crate::with(|_: &mut HttpStatus| {}));
        c
      },
      "Proto constraint validation failed \
       (AdaptiveConcurrencyValidationError.ConcurrencyLimitExceededStatus: embedded message \
       failed validation | caused by HttpStatusValidationError.Code: value must not be in list \
       [Empty])"
        .to_string(),
    ),
    (
      {
        let mut c = config(|_, _, _| {});
        c.concurrency_limit_exceeded_status = Some(crate::with(|s: &mut HttpStatus| s.code = 299));
        c
      },
      "Proto constraint validation failed \
       (AdaptiveConcurrencyValidationError.ConcurrencyLimitExceededStatus: embedded message \
       failed validation | caused by HttpStatusValidationError.Code: value must be one of the \
       defined enum values)"
        .to_string(),
    ),
    (
      config(|g, _, _| g.sample_aggregate_percentile = percent(200.0)),
      format!(
        "{gradient}GradientControllerConfigValidationError.SampleAggregatePercentile: embedded \
         message failed validation | caused by PercentValidationError.Value: value must be inside \
         range [0, 100])"
      ),
    ),
    (
      config(|_, l, _| l.concurrency_update_interval = None),
      format!("{gradient}{limit}ConcurrencyUpdateInterval: value is required)"),
    ),
    (
      config(|_, l, _| l.concurrency_update_interval = duration(0)),
      format!("{gradient}{limit}ConcurrencyUpdateInterval: value must be greater than 0s)"),
    ),
    (
      config(|_, l, _| {
        l.max_concurrency_limit = uint32(0);
        l.concurrency_update_interval = None;
      }),
      format!("{gradient}{limit}MaxConcurrencyLimit: value must be greater than 0)"),
    ),
    (
      config(|_, l, _| l.min_concurrency_limit = uint32(0)),
      format!("{gradient}{limit}MinConcurrencyLimit: value must be greater than 0)"),
    ),
    (
      config(|_, _, r| r.interval = Some(crate::with(|d: &mut ProtoDuration| d.nanos = 500_000))),
      format!("{gradient}{rtt}Interval: value must be greater than or equal to 1ms)"),
    ),
    (
      config(|_, _, r| r.fixed_value = duration(0)),
      format!("{gradient}{rtt}FixedValue: value must be greater than 0s)"),
    ),
    (
      config(|_, _, r| r.request_count = uint32(0)),
      format!("{gradient}{rtt}RequestCount: value must be greater than 0)"),
    ),
    (
      config(|_, _, r| r.jitter = percent(101.0)),
      format!(
        "{gradient}{rtt}Jitter: embedded message failed validation | caused by \
         PercentValidationError.Value: value must be inside range [0, 100])"
      ),
    ),
    (
      config(|_, _, r| r.min_concurrency = uint32(0)),
      format!("{gradient}{rtt}MinConcurrency: value must be greater than 0)"),
    ),
    (
      config(|_, _, r| r.buffer = percent(-1.0)),
      format!(
        "{gradient}{rtt}Buffer: embedded message failed validation | caused by \
         PercentValidationError.Value: value must be inside range [0, 100])"
      ),
    ),
    (
      config(|_, _, r| r.interval = None),
      "adaptive_concurrency: neither `concurrency_update_interval` nor `fixed_value` set"
        .to_string(),
    ),
  ];
  for (c, expected) in cases {
    assert_eq!(error(c), expected);
  }
  let mut gradient_missing = config(|_, _, _| {});
  if let Some(ConcurrencyControllerConfig::GradientControllerConfig(g)) =
    &mut gradient_missing.concurrency_controller_config
  {
    g.min_rtt_calc_params = None;
  }
  assert_eq!(
    error(gradient_missing),
    format!(
      "{gradient}GradientControllerConfigValidationError.MinRttCalcParams: value is required)"
    )
  );
}
