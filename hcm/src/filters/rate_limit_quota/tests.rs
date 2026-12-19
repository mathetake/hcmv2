use super::*;
use crate::access_log::grpc::testing::{Call, FakeThreads};
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::filters::testing::FakeCallbacks;
use crate::router::match_tree::tests::{exact, header, list, typed};
use crate::with;
use envoy_types::pb::envoy::config::core::v3::grpc_service::{EnvoyGrpc, TargetSpecifier};
use envoy_types::pb::envoy::config::core::v3::{
  GrpcService,
  HeaderValue,
  RuntimeFractionalPercent,
  TypedExtensionConfig as CoreTypedExtensionConfig,
};
use envoy_types::pb::google::protobuf::{BytesValue, UInt32Value};
use envoy_types::pb::google::rpc::Status;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::{on_match, OnMatch};
use envoy_types::pb::xds::r#type::matcher::v3::Matcher;
use proto::rate_limit_quota_bucket_settings::bucket_id_builder::ValueBuilder;
use proto::rate_limit_quota_bucket_settings::{
  BucketIdBuilder,
  DenyResponseSettings,
  ExpiredAssignmentBehavior,
  NoAssignmentBehavior,
};
use proto::{RateLimitQuotaBucketSettings, RateLimitQuotaFilterConfig};
use service::rate_limit_quota_response::bucket_action::{AbandonAction, QuotaAssignmentAction};
use service::rate_limit_quota_response::BucketAction;
use service::{RateLimitQuotaResponse, RateLimitQuotaUsageReports};
use std::sync::atomic::Ordering;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "envoy.filters.http.rate_limit_quota",
  local_cluster: "",
};

fn seconds(seconds: i64) -> DurationProto {
  with(|d: &mut DurationProto| d.seconds = seconds)
}

fn value(v: ValueSpecifier) -> ValueBuilder {
  with(|b: &mut ValueBuilder| b.value_specifier = Some(v))
}

fn fixed(v: &str) -> ValueBuilder {
  value(ValueSpecifier::StringValue(v.to_string()))
}

/// The value of request header `name`.
fn from_header(name: &str) -> ValueBuilder {
  let h = header(name);
  value(ValueSpecifier::CustomValue(with(
    |t: &mut CoreTypedExtensionConfig| {
      t.name = h.name;
      t.typed_config = h.typed_config;
    },
  )))
}

fn strategy(s: Strategy) -> RateLimitStrategy {
  with(|r: &mut RateLimitStrategy| r.strategy = Some(s))
}

fn blanket(rule: BlanketRule) -> RateLimitStrategy {
  strategy(Strategy::BlanketRule(rule as i32))
}

fn token_bucket(max_tokens: u32, tokens_per_fill: u32, fill_seconds: i64) -> RateLimitStrategy {
  strategy(Strategy::TokenBucket(with(|t: &mut TokenBucketProto| {
    t.max_tokens = max_tokens;
    t.tokens_per_fill = Some(with(|v: &mut UInt32Value| v.value = tokens_per_fill));
    t.fill_interval = Some(seconds(fill_seconds));
  })))
}

/// Settings of a bucket of `entries`, reported every 1 s.
fn bucket_settings(entries: &[(&str, ValueBuilder)]) -> RateLimitQuotaBucketSettings {
  with(|s: &mut RateLimitQuotaBucketSettings| {
    s.bucket_id_builder = Some(with(|b: &mut BucketIdBuilder| {
      for (k, v) in entries {
        b.bucket_id_builder.insert(k.to_string(), v.clone());
      }
    }));
    s.reporting_interval = Some(seconds(1));
  })
}

fn action(s: &RateLimitQuotaBucketSettings) -> OnMatch {
  with(|o: &mut OnMatch| {
    o.on_match = Some(on_match::OnMatch::Action(typed(
      "bucket",
      SETTINGS_TYPE_URL.to_string(),
      s.encode_to_vec(),
    )))
  })
}

/// A tree that puts every request in the bucket of `s`.
fn every_request(s: &RateLimitQuotaBucketSettings) -> Matcher {
  with(|m: &mut Matcher| m.on_no_match = Some(Box::new(action(s))))
}

fn rlqs(set: impl FnOnce(&mut RateLimitQuotaFilterConfig)) -> RateLimitQuotaFilterConfig {
  with(|c: &mut RateLimitQuotaFilterConfig| {
    c.rlqs_server = Some(with(|g: &mut GrpcService| {
      g.target_specifier = Some(TargetSpecifier::EnvoyGrpc(with(|e: &mut EnvoyGrpc| {
        e.cluster_name = "rlqs".to_string()
      })))
    }));
    c.domain = "d".to_string();
    c.bucket_matchers = Some(every_request(&bucket_settings(&[("name", fixed("all"))])));
    set(c)
  })
}

fn error(set: impl FnOnce(&mut RateLimitQuotaFilterConfig)) -> String {
  match new_factory(&CTX, &rlqs(set).encode_to_vec()) {
    Ok(_) => panic!("the configuration is valid"),
    Err(e) => e,
  }
}

fn settings_error(set: impl FnOnce(&mut RateLimitQuotaBucketSettings)) -> String {
  let mut s = bucket_settings(&[("name", fixed("all"))]);
  set(&mut s);
  error(|c| c.bucket_matchers = Some(every_request(&s)))
}

#[test]
fn configurations_are_validated() {
  let failed = |e: &str| format!("Proto constraint validation failed ({e})");
  assert_eq!(
    error(|c| c.rlqs_server = None),
    failed("RateLimitQuotaFilterConfigValidationError.RlqsServer: value is required")
  );
  assert_eq!(
    error(|c| c.domain.clear()),
    failed(
      "RateLimitQuotaFilterConfigValidationError.Domain: value length must be at least 1 \
       characters"
    )
  );
  assert_eq!(
    error(|c| c.bucket_matchers = None),
    failed("RateLimitQuotaFilterConfigValidationError.BucketMatchers: value is required")
  );
  assert_eq!(
    error(|c| c.filter_enabled = Some(RuntimeFractionalPercent::default())),
    failed(
      "RateLimitQuotaFilterConfigValidationError.FilterEnabled: embedded message failed \
       validation | caused by RuntimeFractionalPercentValidationError.DefaultValue: value is \
       required"
    )
  );
  let option = |key: &str| {
    with(|o: &mut HeaderValueOption| {
      o.header = Some(with(|h: &mut HeaderValue| h.key = key.to_string()))
    })
  };
  assert_eq!(
    error(|c| c.request_headers_to_add_when_not_enforced = vec![option("k"); 11]),
    failed(
      "RateLimitQuotaFilterConfigValidationError.RequestHeadersToAddWhenNotEnforced: value must \
       contain no more than 10 item(s)"
    )
  );
  assert_eq!(
    error(|c| c.request_headers_to_add_when_not_enforced = vec![option("k"), option("")]),
    failed(
      "RateLimitQuotaFilterConfigValidationError.RequestHeadersToAddWhenNotEnforced[1]: embedded \
       message failed validation | caused by HeaderValueOptionValidationError.Header: embedded \
       message failed validation | caused by HeaderValueValidationError.Key: value length must be \
       at least 1 characters"
    )
  );
  let other = with(|o: &mut OnMatch| {
    o.on_match = Some(on_match::OnMatch::Action(typed(
      "other",
      "type.googleapis.com/google.protobuf.Empty".to_string(),
      vec![],
    )))
  });
  assert_eq!(
    error(
      |c| c.bucket_matchers = Some(with(|m: &mut Matcher| m.on_no_match = Some(Box::new(other))))
    ),
    "Didn't find a registered implementation for 'other' with type URL: 'google.protobuf.Empty'"
  );
}

#[test]
fn bucket_settings_are_validated() {
  let failed = |e: &str| {
    format!("Proto constraint validation failed (RateLimitQuotaBucketSettingsValidationError.{e})")
  };
  assert_eq!(
    settings_error(|s| s.reporting_interval = None),
    failed("ReportingInterval: value is required")
  );
  assert_eq!(
    settings_error(|s| {
      s.reporting_interval = Some(with(|d: &mut DurationProto| d.nanos = 100_000_000))
    }),
    failed("ReportingInterval: value must be greater than 100ms")
  );
  assert_eq!(
    settings_error(|s| s.bucket_id_builder = Some(BucketIdBuilder::default())),
    failed(
      "BucketIdBuilder: embedded message failed validation | caused by \
       BucketIdBuilderValidationError.BucketIdBuilder: value must contain at least 1 pair(s)"
    )
  );
  assert_eq!(
    settings_error(|s| {
      let b = s.bucket_id_builder.as_mut().unwrap();
      b.bucket_id_builder
        .insert("x".to_string(), ValueBuilder::default());
    }),
    failed(
      "BucketIdBuilder: embedded message failed validation | caused by \
       BucketIdBuilderValidationError.BucketIdBuilder[x]: embedded message failed validation | \
       caused by field: \"value_specifier\", reason: is required"
    )
  );
  assert_eq!(
    settings_error(|s| s.no_assignment_behavior = Some(NoAssignmentBehavior::default())),
    failed(
      "NoAssignmentBehavior: embedded message failed validation | caused by field: \
       \"no_assignment_behavior\", reason: is required"
    )
  );
  assert_eq!(
    settings_error(|s| {
      s.no_assignment_behavior = Some(with(|n: &mut NoAssignmentBehavior| {
        n.no_assignment_behavior = Some(NoAssignment::FallbackRateLimit(token_bucket(0, 1, 1)))
      }))
    }),
    failed(
      "NoAssignmentBehavior: embedded message failed validation | caused by \
       NoAssignmentBehaviorValidationError.FallbackRateLimit: embedded message failed validation \
       | caused by RateLimitStrategyValidationError.TokenBucket: embedded message failed \
       validation | caused by TokenBucketValidationError.MaxTokens: value must be greater than 0"
    )
  );
  assert_eq!(
    settings_error(|s| {
      s.expired_assignment_behavior = Some(with(|x: &mut ExpiredAssignmentBehavior| {
        x.expired_assignment_behavior_timeout = Some(seconds(0));
        x.expired_assignment_behavior =
          Some(Expired::FallbackRateLimit(blanket(BlanketRule::DenyAll)));
      }))
    }),
    failed(
      "ExpiredAssignmentBehavior: embedded message failed validation | caused by \
       ExpiredAssignmentBehaviorValidationError.ExpiredAssignmentBehaviorTimeout: value must be \
       greater than 0s"
    )
  );
  assert_eq!(
    settings_error(|s| {
      s.deny_response_settings = Some(with(|d: &mut DenyResponseSettings| {
        d.http_status = Some(HttpStatus::default())
      }))
    }),
    failed(
      "DenyResponseSettings: embedded message failed validation | caused by \
       DenyResponseSettingsValidationError.HttpStatus: embedded message failed validation | \
       caused by HttpStatusValidationError.Code: value must not be in list [Empty]"
    )
  );
}

/// A filter of `c` on its own, without a main thread: buckets are created as requests see them.
fn filter(c: &RateLimitQuotaFilterConfig) -> (Box<dyn HttpFilterFactory>, Arc<Config>) {
  let factory = new_factory(&CTX, &c.encode_to_vec()).unwrap();
  let config = config_of(&*factory);
  (factory, config)
}

fn config_of(factory: &dyn HttpFilterFactory) -> Arc<Config> {
  // SAFETY: the factories of this module are `Factory`s.
  let factory = unsafe { &*(factory as *const dyn HttpFilterFactory as *const Factory) };
  factory.0.clone()
}

/// Runs a request with `headers`: whether it went on, and the callbacks.
fn run(factory: &dyn HttpFilterFactory, headers: &[(&str, &str)]) -> (bool, FakeCallbacks) {
  let mut cb = FakeCallbacks::with_request(headers);
  let mut f = factory.create();
  let status = f.on_request_headers(&mut cb, true);
  f.on_stream_complete(&mut cb);
  (status == HeadersStatus::Continue, cb)
}

fn bucket_metadata(cb: &FakeCallbacks) -> Vec<(String, String)> {
  let mut entries: Vec<_> = cb.dynamic_metadata.filter_metadata[BUCKET_NAMESPACE]
    .fields
    .iter()
    .map(|(k, v)| match &v.kind {
      Some(Kind::StringValue(s)) => (k.clone(), s.clone()),
      other => panic!("{other:?}"),
    })
    .collect();
  entries.sort();
  entries
}

#[test]
fn requests_go_in_the_buckets_their_ids_name() {
  let settings = bucket_settings(&[("name", fixed("web")), ("user", from_header("x-user"))]);
  let (factory, config) = filter(&rlqs(|c| {
    c.bucket_matchers = Some(list(
      vec![(exact("x-limited", "yes"), action(&settings))],
      None,
    ))
  }));
  // A request that matches no bucket goes on, without one.
  let (allowed, cb) = run(&*factory, &[("x-user", "a")]);
  assert!(allowed);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  let (allowed, cb) = run(&*factory, &[("x-limited", "yes"), ("x-user", "a")]);
  assert!(allowed);
  let id = |user: Option<&str>| {
    let mut id = vec![("name".to_string(), "web".to_string())];
    if let Some(u) = user {
      id.push(("user".to_string(), u.to_string()));
    }
    id
  };
  assert_eq!(bucket_metadata(&cb), id(Some("a")));
  // An empty value leaves its entry out; a missing one fails open, without a bucket.
  let (allowed, cb) = run(&*factory, &[("x-limited", "yes"), ("x-user", "")]);
  assert!(allowed);
  assert_eq!(bucket_metadata(&cb), id(None));
  let (allowed, cb) = run(&*factory, &[("x-limited", "yes")]);
  assert!(allowed);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  let cache = config.client.cache.read().unwrap().clone();
  let mut ids: Vec<_> = cache.keys().map(|k| k.to_vec()).collect();
  ids.sort();
  assert_eq!(ids, vec![id(None), id(Some("a"))]);
}

#[test]
fn buckets_without_an_assignment_take_their_default() {
  let deny = |set: fn(&mut DenyResponseSettings)| {
    let mut s = bucket_settings(&[("name", fixed("all"))]);
    s.no_assignment_behavior = Some(with(|n: &mut NoAssignmentBehavior| {
      n.no_assignment_behavior = Some(NoAssignment::FallbackRateLimit(blanket(
        BlanketRule::DenyAll,
      )))
    }));
    s.deny_response_settings = Some(with(set));
    let (factory, _) = filter(&rlqs(|c| c.bucket_matchers = Some(every_request(&s))));
    let (allowed, cb) = run(&*factory, &[]);
    assert!(!allowed);
    assert_eq!(cb.flags, vec![ResponseFlag::ResponseFromCacheFilter]);
    let (allowed, cb) = run(&*factory, &[]);
    assert!(!allowed);
    cb.replies.into_iter().next().unwrap()
  };
  let reply = deny(|_| {});
  assert_eq!(
    (
      reply.status,
      &reply.body[..],
      &reply.details[..],
      reply.grpc_status
    ),
    (429, &b""[..], "rate_limited_by_quota", None)
  );
  let reply = deny(|d| {
    d.http_status = Some(with(|s: &mut HttpStatus| s.code = 503));
    d.http_body = Some(with(|b: &mut BytesValue| b.value = b"slow down".to_vec()));
    d.response_headers_to_add = vec![with(|o: &mut HeaderValueOption| {
      o.header = Some(with(|h: &mut HeaderValue| {
        h.key = "X-Quota".to_string();
        h.value = "100%".to_string();
      }))
    })];
  });
  assert_eq!(
    (reply.status, &reply.body[..], reply.headers),
    (
      503,
      &b"slow down"[..],
      vec![(b"x-quota".to_vec(), b"100%".to_vec())]
    )
  );
  // A gRPC status's message is the body.
  let reply = deny(|d| {
    d.http_body = Some(with(|b: &mut BytesValue| b.value = b"ignored".to_vec()));
    d.grpc_status = Some(with(|s: &mut Status| {
      s.code = 8;
      s.message = "out of quota".to_string();
    }));
  });
  assert_eq!(
    (&reply.body[..], reply.grpc_status),
    (&b"out of quota"[..], Some(8))
  );
  // A token bucket default limits the requests with a bucket of its own.
  let mut s = bucket_settings(&[("name", fixed("all"))]);
  s.no_assignment_behavior = Some(with(|n: &mut NoAssignmentBehavior| {
    n.no_assignment_behavior = Some(NoAssignment::FallbackRateLimit(token_bucket(2, 1, 3600)))
  }));
  let (factory, _) = filter(&rlqs(|c| c.bucket_matchers = Some(every_request(&s))));
  let allowed: Vec<bool> = (0 .. 4).map(|_| run(&*factory, &[]).0).collect();
  assert_eq!(allowed, [true, true, true, false]);
}

/// A filter of `c` whose configuration has a main thread, as Envoy runs it.
struct Main {
  factory: Box<dyn HttpFilterFactory>,
  config: Arc<Config>,
  events: Arc<ConfigEvents>,
  threads: Arc<FakeThreads>,
}

impl Main {
  fn new(c: &RateLimitQuotaFilterConfig) -> Self {
    let events = Arc::new(ConfigEvents::new(|| {}));
    let mut env = FakeConfigEnv {
      events: Some(events.clone()),
      ..Default::default()
    };
    let factory = scoped(&mut env, || new_factory(&CTX, &c.encode_to_vec())).unwrap();
    assert_eq!(env.listeners.len(), 1);
    let config = config_of(&*factory);
    Self {
      factory,
      config,
      events,
      threads: env.threads.unwrap(),
    }
  }

  /// Runs requests with `headers` on a worker, then the main thread's events: whether each went
  /// on.
  fn requests(&self, headers: &[&[(&str, &str)]]) -> Vec<bool> {
    let allowed = headers.iter().map(|h| run(&*self.factory, h).0).collect();
    self.events.run();
    allowed
  }

  /// The reports sent so far, with their buckets sorted, and the other calls.
  fn calls(&self) -> (Vec<RateLimitQuotaUsageReports>, Vec<Call>) {
    let (mut reports, mut others) = (Vec::new(), Vec::new());
    for call in self.threads.take() {
      match call {
        Call::Send(_, message, false) => {
          let mut r = RateLimitQuotaUsageReports::decode(&message[..]).unwrap();
          r.bucket_quota_usages.sort_by_key(|u| {
            u.bucket_id
              .as_ref()
              .map(|i| format!("{:?}", bucket_id(i.bucket.clone())))
          });
          reports.push(r);
        },
        c => others.push(c),
      }
    }
    (reports, others)
  }

  fn respond(&self, stream_id: u64, actions: Vec<BucketAction>) {
    let response = with(|r: &mut RateLimitQuotaResponse| r.bucket_action = actions);
    assert!(self
      .config
      .client
      .on_stream_message(stream_id, &response.encode_to_vec()));
  }
}

/// A report's usages: each bucket's `user`, and what it allowed and denied.
fn usages(r: &RateLimitQuotaUsageReports) -> Vec<(String, u64, u64)> {
  r.bucket_quota_usages
    .iter()
    .map(|u| {
      let id = &u.bucket_id.as_ref().unwrap().bucket;
      (
        id.get("user").cloned().unwrap_or_default(),
        u.num_requests_allowed,
        u.num_requests_denied,
      )
    })
    .collect()
}

fn assign(user: &str, s: RateLimitStrategy, ttl: i64) -> BucketAction {
  with(|a: &mut BucketAction| {
    a.bucket_id = Some(with(|i: &mut service::BucketId| {
      i.bucket.insert("user".to_string(), user.to_string());
    }));
    a.bucket_action = Some(Assignment::QuotaAssignmentAction(with(
      |q: &mut QuotaAssignmentAction| {
        q.rate_limit_strategy = Some(s);
        q.assignment_time_to_live = Some(seconds(ttl));
      },
    )));
  })
}

fn abandon(user: &str) -> BucketAction {
  with(|a: &mut BucketAction| {
    a.bucket_id = Some(with(|i: &mut service::BucketId| {
      i.bucket.insert("user".to_string(), user.to_string());
    }));
    a.bucket_action = Some(Assignment::AbandonAction(AbandonAction::default()));
  })
}

fn per_user(set: impl FnOnce(&mut RateLimitQuotaBucketSettings)) -> RateLimitQuotaFilterConfig {
  let mut s = bucket_settings(&[("user", from_header("x-user"))]);
  set(&mut s);
  rlqs(|c| c.bucket_matchers = Some(every_request(&s)))
}

#[test]
fn the_main_thread_reports_buckets_and_takes_their_assignments() {
  let m = Main::new(&per_user(|_| {}));
  let a: &[(&str, &str)] = &[("x-user", "a")];
  let b: &[(&str, &str)] = &[("x-user", "b")];
  // The first bucket starts the reports and the stream; each new bucket is reported at once.
  assert_eq!(m.requests(&[a, a, b]), [true, true, true]);
  let (reports, calls) = m.calls();
  assert_eq!(
    calls,
    vec![
      Call::NewTimer(1),
      Call::EnableTimer(1, 5000),
      Call::Start(format!("{SERVICE}/{METHOD}")),
    ]
  );
  assert_eq!(reports.len(), 2);
  assert!(reports.iter().all(|r| r.domain == "d"));
  // The second request of a bucket being created is counted after its first report.
  assert_eq!(usages(&reports[0]), [("a".to_string(), 1, 0)]);
  assert_eq!(usages(&reports[1]), [("b".to_string(), 1, 0)]);
  assert_eq!(
    reports[0].bucket_quota_usages[0].time_elapsed,
    Some(seconds(0))
  );
  let stream = 2;
  m.respond(
    stream,
    vec![
      assign("a", blanket(BlanketRule::DenyAll), 3600),
      assign("b", token_bucket(1, 1, 3600), 3600),
      // Buckets that are not there are left alone.
      assign("c", blanket(BlanketRule::DenyAll), 3600),
    ],
  );
  assert_eq!(
    m.calls().1,
    vec![Call::NewTimer(3), Call::EnableTimer(3, 3_600_000)]
  );
  assert_eq!(m.requests(&[a, b, b]), [false, true, false]);
  // The report timer reports every bucket and starts again.
  assert!(m.config.client.on_timer(1));
  let (reports, calls) = m.calls();
  assert_eq!(calls, vec![Call::EnableTimer(1, 5000)]);
  assert_eq!(
    usages(&reports[0]),
    [("a".to_string(), 1, 1), ("b".to_string(), 1, 1)]
  );
  // The same token bucket is kept; an abandoned bucket starts over as a new one.
  m.respond(
    stream,
    vec![assign("b", token_bucket(1, 1, 3600), 3600), abandon("a")],
  );
  m.calls();
  assert_eq!(m.requests(&[a, b]), [true, false]);
  let (reports, calls) = m.calls();
  assert!(calls.is_empty());
  assert_eq!(usages(&reports[0]), [("a".to_string(), 1, 0)]);
  // A closed stream starts again with the next report.
  assert!(!m.config.client.on_stream_close(99, 0));
  assert!(m.config.client.on_stream_close(stream, 14));
  assert!(m.config.client.on_timer(1));
  let (reports, calls) = m.calls();
  assert_eq!(
    calls,
    vec![
      Call::Start(format!("{SERVICE}/{METHOD}")),
      Call::EnableTimer(1, 5000),
    ]
  );
  assert_eq!(
    usages(&reports[0]),
    [("a".to_string(), 0, 0), ("b".to_string(), 0, 1)]
  );
  assert!(!m.config.client.on_timer(99));
}

#[test]
fn expired_assignments_fall_back() {
  let m = Main::new(&per_user(|s| {
    s.expired_assignment_behavior = Some(with(|x: &mut ExpiredAssignmentBehavior| {
      x.expired_assignment_behavior_timeout = Some(seconds(60));
      x.expired_assignment_behavior =
        Some(Expired::FallbackRateLimit(blanket(BlanketRule::DenyAll)));
    }))
  }));
  let a: &[(&str, &str)] = &[("x-user", "a")];
  m.requests(&[a]);
  m.calls();
  // An assignment that lives 0 s expires as the expiry timer fires, to the fallback, which
  // expires to the default.
  m.respond(2, vec![assign("a", blanket(BlanketRule::DenyAll), 0)]);
  assert_eq!(
    m.calls().1,
    vec![Call::NewTimer(3), Call::EnableTimer(3, 0)]
  );
  assert_eq!(m.requests(&[a]), [false]);
  let bucket = |m: &Main| {
    m.config
      .client
      .bucket(&bucket_id([("user".to_string(), "a".to_string())]))
      .unwrap()
  };
  assert!(m.config.client.on_timer(3));
  assert_eq!(bucket(&m).assigned, Some(Rule::Deny));
  assert_eq!(m.calls().1, vec![Call::EnableTimer(3, 60_000)]);
  {
    let mut main = lock(&m.config.client.main);
    let now = crate::clock::monotonic() + Duration::from_secs(61);
    m.config.client.expire(&mut main, now);
  }
  assert_eq!(bucket(&m).assigned, None);
  assert_eq!(m.requests(&[a]), [true]);
  // Without a fallback, an assignment expires to the default.
  let m = Main::new(&per_user(|_| {}));
  m.requests(&[a]);
  m.respond(2, vec![assign("a", blanket(BlanketRule::DenyAll), 0)]);
  assert!(m.config.client.on_timer(3));
  assert_eq!(bucket(&m).assigned, None);
  let usage = &bucket(&m).usage;
  assert_eq!(usage.allowed.load(Ordering::Relaxed), 0);
}

#[test]
fn token_buckets_fill_by_whole_seconds() {
  let t = |max: u32, per_fill: u32, interval: DurationProto| {
    with(|t: &mut TokenBucketProto| {
      t.max_tokens = max;
      t.tokens_per_fill = Some(with(|v: &mut UInt32Value| v.value = per_fill));
      t.fill_interval = Some(interval);
    })
  };
  let b = TokenBucket::new(&t(2, 1, seconds(1)), None, 100.0);
  assert!(b.consume(100.0) && b.consume(100.0) && !b.consume(100.0));
  assert!(b.consume(101.0) && !b.consume(101.0));
  // A fill interval under a second fills at once.
  let half = with(|d: &mut DurationProto| d.nanos = 500_000_000);
  let b = TokenBucket::new(&t(1, 1, half), None, 100.0);
  assert!((0 .. 5).all(|_| b.consume(100.0)));
  // A new bucket keeps the share of the tokens of the one it replaces.
  let old = TokenBucket::new(&t(4, 1, seconds(1)), None, 100.0);
  assert!(old.consume(100.0) && old.consume(100.0));
  let b = TokenBucket::new(&t(10, 1, seconds(1)), Some(&old), 100.0);
  assert_eq!(b.remaining(100.0), 5.0);
}
