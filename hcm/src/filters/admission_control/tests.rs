use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::testing::FakeCallbacks;
use crate::metrics::Update;
use crate::runtime::tests::{with_values, Value};
use envoy_types::pb::envoy::config::core::v3::RuntimeFeatureFlag;
use envoy_types::pb::envoy::r#type::v3::{Int32Range, Percent};
use envoy_types::pb::google::protobuf::{BoolValue, Duration as ProtoDuration};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "admission_control",
  local_cluster: "",
};

fn criteria(set: impl FnOnce(&mut SuccessCriteria)) -> Option<EvaluationCriteria> {
  Some(EvaluationCriteria::SuccessCriteria(crate::with(set)))
}

fn config(set: impl FnOnce(&mut proto::AdmissionControl)) -> proto::AdmissionControl {
  crate::with(|c: &mut proto::AdmissionControl| {
    c.evaluation_criteria = criteria(|_| {});
    set(c);
  })
}

fn percent(key: &str, value: f64) -> Option<RuntimePercent> {
  Some(crate::with(|p: &mut RuntimePercent| {
    p.runtime_key = key.to_string();
    p.default_value = Some(crate::with(|v: &mut Percent| v.value = value));
  }))
}

/// A filter whose clock and random numbers the test sets, and what it counts.
struct Harness {
  config: Arc<Config>,
  env: FakeConfigEnv,
  conn: FakeConnection,
  now: Arc<AtomicU64>,
  random: Arc<AtomicU64>,
}

impl Harness {
  fn new(c: &proto::AdmissionControl) -> Self {
    let mut env = FakeConfigEnv::default();
    let mut config = scoped(&mut env, || build(&CTX, c).unwrap());
    let now = Arc::new(AtomicU64::new(1_000_000));
    // A random number that no probability under the maximum's reaches.
    let random = Arc::new(AtomicU64::new(9999));
    let (n, r) = (now.clone(), random.clone());
    config.clock = Arc::new(move || Duration::from_millis(n.load(Ordering::Relaxed)));
    config.random = Arc::new(move || r.load(Ordering::Relaxed));
    Self {
      config: Arc::new(config),
      env,
      conn: FakeConnection::default(),
      now,
      random,
    }
  }

  fn advance(&self, ms: u64) {
    self.now.fetch_add(ms, Ordering::Relaxed);
  }

  fn counted(&mut self) -> BTreeMap<String, u64> {
    let mut counted = BTreeMap::new();
    for (id, update) in std::mem::take(&mut self.conn.metrics) {
      let name = &self.env.defined[id - 10].1;
      let name = name
        .strip_prefix("http.ingress.admission_control.")
        .unwrap();
      let Update::Increment(n) = update else {
        panic!("{name} is not a counter");
      };
      *counted.entry(name.to_string()).or_default() += n;
    }
    counted
  }

  /// A request answered with `response` and `trailers`, if it is let through. Returns whether it
  /// was rejected.
  fn request(&mut self, response: &[(&str, &str)], trailers: Option<&[(&str, &str)]>) -> bool {
    let mut filter = Filter {
      config: self.config.clone(),
      record: true,
      grpc_status_in_trailers: false,
    };
    let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
    crate::downstream::scoped(&mut self.conn, || {
      if filter.on_request_headers(&mut cb, true) == HeadersStatus::StopIteration {
        let reply = cb.replies.pop().unwrap();
        assert_eq!(
          (reply.status, reply.details.as_str()),
          (503, "denied_by_admission_control")
        );
        return true;
      }
      let mut h = HeaderMap::new();
      for (k, v) in response {
        h.add(k.as_bytes(), v.as_bytes());
      }
      cb.response_headers = Some(h);
      filter.on_response_headers(&mut cb, trailers.is_none());
      if let Some(trailers) = trailers {
        let mut t = HeaderMap::new();
        for (k, v) in trailers {
          t.add(k.as_bytes(), v.as_bytes());
        }
        cb.response_trailers = Some(t);
        filter.on_response_trailers(&mut cb);
      }
      false
    })
  }
}

const OK: &[(&str, &str)] = &[(":status", "200")];
const FAIL: &[(&str, &str)] = &[(":status", "503")];

#[test]
fn rejections_follow_the_success_rate_of_the_window() {
  let mut h = Harness::new(&config(|_| {}));
  // Successes alone never reject, whatever the random number.
  h.random.store(0, Ordering::Relaxed);
  for _ in 0 .. 10 {
    assert!(!h.request(OK, None));
  }
  assert_eq!(h.counted(), [("rq_success".to_string(), 10)].into());
  h.random.store(9999, Ordering::Relaxed);
  // 10 successes and 10 failures: (20 - 10 / 0.95) / 21 is about 0.451, under the maximum of
  // 0.8, so a random number up to 4511 of 10000 rejects.
  for _ in 0 .. 10 {
    h.request(FAIL, None);
  }
  assert_eq!(h.counted(), [("rq_failure".to_string(), 10)].into());
  h.random.store(4511, Ordering::Relaxed);
  assert!(h.request(OK, None));
  h.random.store(14_512, Ordering::Relaxed);
  assert!(!h.request(OK, None));
  assert_eq!(
    h.counted(),
    [
      ("rq_rejected".to_string(), 1),
      ("rq_success".to_string(), 1)
    ]
    .into()
  );
  // Once the window has passed, the history is gone.
  h.advance(30_000);
  h.random.store(0, Ordering::Relaxed);
  assert!(!h.request(OK, None));
}

#[test]
fn samples_leave_the_window_a_second_at_a_time() {
  let mut h = Harness::new(&config(|c| {
    c.sampling_window = Some(crate::with(|d: &mut ProtoDuration| d.seconds = 2));
  }));
  for _ in 0 .. 4 {
    h.request(FAIL, None);
  }
  h.advance(1000);
  h.request(OK, None);
  let counts = |h: &Harness| {
    let now = (h.config.clock)();
    h.config
      .with_controller(|c, window, _| c.counts(window, now))
  };
  assert_eq!(
    counts(&h),
    Counts {
      requests: 5,
      successes: 1
    }
  );
  h.advance(1000);
  // The first sample is two seconds old.
  assert_eq!(
    counts(&h),
    Counts {
      requests: 1,
      successes: 1
    }
  );
  h.advance(1000);
  assert_eq!(counts(&h), Counts::default());
}

#[test]
fn the_rate_threshold_and_maximum_bound_rejections() {
  let c = config(|c| {
    c.max_rejection_probability = percent("max", 10.0);
    c.rps_threshold = Some(crate::with(|r: &mut RuntimeUInt32| r.default_value = 1));
    c.sampling_window = Some(crate::with(|d: &mut ProtoDuration| d.seconds = 5));
  });
  let mut h = Harness::new(&c);
  h.random.store(0, Ordering::Relaxed);
  // Under 1 request a second on average, nothing is rejected.
  for _ in 0 .. 4 {
    assert!(!h.request(FAIL, None));
  }
  assert!(!h.request(FAIL, None));
  // 5 requests over 5 seconds reach the threshold; the probability is at most 10%.
  assert!(h.request(FAIL, None));
  h.random.store(1000, Ordering::Relaxed);
  assert!(!h.request(FAIL, None));
  with_values(&[("max", Value::Number(50.0))], || {
    h.random.store(4999, Ordering::Relaxed);
    assert!(h.request(FAIL, None));
  });
  // A runtime value that is not a percentage leaves the default.
  with_values(&[("max", Value::Number(150.0))], || {
    h.random.store(1000, Ordering::Relaxed);
    assert!(!h.request(FAIL, None));
  });
}

#[test]
fn aggression_raises_low_probabilities() {
  let c = config(|c| {
    c.aggression = Some(crate::with(|d: &mut RuntimeDouble| d.default_value = 2.0));
  });
  let mut h = Harness::new(&c);
  // 1 failure of 1: (1 - 0) / 2 = 0.5, whose square root is about 0.707.
  h.request(FAIL, None);
  h.random.store(7070, Ordering::Relaxed);
  assert!(h.request(OK, None));
  h.random.store(7072, Ordering::Relaxed);
  assert!(!h.request(OK, None));
}

#[test]
fn grpc_responses_are_judged_by_their_status() {
  let grpc = [(":status", "200"), ("content-type", "application/grpc")];
  let mut h = Harness::new(&config(|_| {}));
  // The status of the trailers, then of a response of headers alone.
  h.request(&grpc, Some(&[("grpc-status", "0")]));
  h.request(&grpc, Some(&[("grpc-status", "14")]));
  h.request(&grpc, Some(&[("grpc-status", "99")]));
  h.request(&grpc, Some(&[]));
  h.request(&[(":status", "200"), ("grpc-status", "5")], None);
  h.request(&[(":status", "200"), ("grpc-status", "13")], None);
  assert_eq!(
    h.counted(),
    [("rq_success".to_string(), 2), ("rq_failure".to_string(), 4)].into()
  );
  let c = config(|c| {
    c.evaluation_criteria = criteria(|s| {
      s.grpc_criteria = Some(crate::with(|g: &mut GrpcCriteria| {
        g.grpc_success_status = vec![14];
      }));
      s.http_criteria = Some(crate::with(|g: &mut HttpCriteria| {
        g.http_success_status = vec![crate::with(|r: &mut Int32Range| {
          r.start = 500;
          r.end = 504;
        })];
      }));
    });
  });
  let mut h = Harness::new(&c);
  h.request(&grpc, Some(&[("grpc-status", "14")]));
  h.request(&grpc, Some(&[("grpc-status", "0")]));
  h.request(&[(":status", "503")], None);
  h.request(&[(":status", "504")], None);
  h.request(&[(":status", "200")], None);
  assert_eq!(
    h.counted(),
    [("rq_success".to_string(), 2), ("rq_failure".to_string(), 3)].into()
  );
}

#[test]
fn a_disabled_filter_or_a_health_check_is_not_recorded() {
  let c = config(|c| {
    c.enabled = Some(crate::with(|f: &mut RuntimeFeatureFlag| {
      f.runtime_key = "on".to_string();
      f.default_value = Some(crate::with(|b: &mut BoolValue| b.value = false));
    }));
  });
  let mut h = Harness::new(&c);
  h.request(FAIL, None);
  assert!(h.counted().is_empty());
  with_values(&[("on", Value::Bool(true))], || {
    h.request(FAIL, None);
  });
  assert_eq!(h.counted(), [("rq_failure".to_string(), 1)].into());
}

#[test]
fn bad_configurations_are_rejected() {
  let error = |c: proto::AdmissionControl| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  assert_eq!(
    error(crate::with(|_: &mut proto::AdmissionControl| {})),
    "Proto constraint validation failed (field: \"evaluation_criteria\", reason: is required)"
  );
  assert_eq!(
    error(config(|c| c.sr_threshold = percent("", 101.0))),
    "Proto constraint validation failed (AdmissionControlValidationError.SrThreshold: embedded \
     message failed validation | caused by RuntimePercentValidationError.DefaultValue: embedded \
     message failed validation | caused by PercentValidationError.Value: value must be inside \
     range [0, 100])"
  );
  assert_eq!(
    error(config(|c| c.sr_threshold = percent("k", 0.5))),
    "Success rate threshold cannot be less than 1.0%."
  );
  assert_eq!(
    error(config(|c| {
      c.evaluation_criteria = criteria(|s| s.http_criteria = Some(HttpCriteria::default()));
    })),
    "Proto constraint validation failed (AdmissionControlValidationError.SuccessCriteria: \
     embedded message failed validation | caused by SuccessCriteriaValidationError.HttpCriteria: \
     embedded message failed validation | caused by \
     HttpCriteriaValidationError.HttpSuccessStatus: value must contain at least 1 item(s))"
  );
  assert_eq!(
    error(config(|c| {
      c.evaluation_criteria = criteria(|s| {
        s.http_criteria = Some(crate::with(|g: &mut HttpCriteria| {
          g.http_success_status = vec![crate::with(|r: &mut Int32Range| {
            r.start = 100;
            r.end = 601;
          })];
        }));
      });
    })),
    "invalid HTTP range: [100, 601)"
  );
  assert_eq!(
    error(config(|c| {
      c.evaluation_criteria = criteria(|s| {
        s.grpc_criteria = Some(crate::with(|g: &mut GrpcCriteria| {
          g.grpc_success_status = vec![17];
        }));
      });
    })),
    "invalid gRPC code 17"
  );
  assert_eq!(
    error(config(|c| {
      c.enabled = Some(crate::with(|f: &mut RuntimeFeatureFlag| {
        f.runtime_key = "k".to_string();
      }));
    })),
    "Proto constraint validation failed (AdmissionControlValidationError.Enabled: embedded \
     message failed validation | caused by RuntimeFeatureFlagValidationError.DefaultValue: value \
     is required)"
  );
}
