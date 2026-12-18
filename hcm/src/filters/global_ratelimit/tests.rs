use super::*;
use crate::filter::HttpCalloutError;
use crate::filter_state::{LifeSpan, Object};
use crate::filters::testing::FakeCallbacks;
use crate::runtime::tests::{with_values, Value as RuntimeValue};
use crate::with;
use envoy_types::pb::envoy::config::core::v3::grpc_service::{
  EnvoyGrpc,
  GoogleGrpc,
  TargetSpecifier,
};
use envoy_types::pb::envoy::config::core::v3::{GrpcService, HeaderValueOption};
use envoy_types::pb::envoy::config::ratelimit::v3::RateLimitServiceConfig;
use envoy_types::pb::envoy::config::route::v3::rate_limit::action::{
  self as action,
  ActionSpecifier,
};
use envoy_types::pb::envoy::config::route::v3::rate_limit::r#override::{
  OverrideSpecifier,
  RateLimitOverride,
};
use envoy_types::pb::envoy::config::route::v3::rate_limit::{Action, HitsAddend, Override};
use envoy_types::pb::envoy::config::route::v3::RateLimit as Limit;
use envoy_types::pb::envoy::r#type::v3::FractionalPercent;
use envoy_types::pb::envoy::service::ratelimit::v3::rate_limit_response::RateLimit as CurrentLimit;
use envoy_types::pb::envoy::service::ratelimit::v3::RateLimitRequest;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Duration, Struct, UInt32Value, UInt64Value};

fn grpc_service(cluster: &str) -> GrpcService {
  with(|s: &mut GrpcService| {
    s.target_specifier = Some(TargetSpecifier::EnvoyGrpc(with(|t: &mut EnvoyGrpc| {
      t.cluster_name = cluster.to_string()
    })));
  })
}

fn service(cluster: &str) -> RateLimitServiceConfig {
  with(|s: &mut RateLimitServiceConfig| s.grpc_service = Some(grpc_service(cluster)))
}

fn encode(f: impl FnOnce(&mut RateLimit)) -> Vec<u8> {
  let mut c = with(|c: &mut RateLimit| {
    c.domain = "d".to_string();
    c.rate_limit_service = Some(service("rls"));
  });
  f(&mut c);
  c.encode_to_vec()
}

fn error(f: impl FnOnce(&mut RateLimit)) -> String {
  Config::new(&encode(f)).err().unwrap()
}

fn filter(f: impl FnOnce(&mut RateLimit)) -> Box<dyn HttpFilter> {
  new_factory(
    &FactoryContext {
      local_cluster: "",
      stat_prefix: "p",
      filter_name: "rl",
    },
    &encode(f),
  )
  .unwrap()
  .create()
}

fn route_config(f: impl FnOnce(&mut RateLimitPerRoute)) -> Result<RouteConfig, String> {
  new_route_config(&with(f).encode_to_vec())
}

fn act(a: ActionSpecifier) -> Action {
  with(|x: &mut Action| x.action_specifier = Some(a))
}

fn generic(value: &str) -> Limit {
  with(|r: &mut Limit| {
    r.actions = vec![act(ActionSpecifier::GenericKey(with(
      |g: &mut action::GenericKey| g.descriptor_value = value.to_string(),
    )))]
  })
}

fn header(name: &str, key: &str) -> Limit {
  with(|r: &mut Limit| {
    r.actions = vec![act(ActionSpecifier::RequestHeaders(with(
      |h: &mut action::RequestHeaders| {
        h.header_name = name.to_string();
        h.descriptor_key = key.to_string();
      },
    )))]
  })
}

fn fraction(numerator: u32) -> Option<RuntimeFractionalPercent> {
  Some(with(|f: &mut RuntimeFractionalPercent| {
    f.default_value = Some(with(|p: &mut FractionalPercent| p.numerator = numerator));
  }))
}

fn status_code(code: i32) -> Option<HttpStatus> {
  Some(with(|s: &mut HttpStatus| s.code = code))
}

fn value(k: &str, v: &str) -> HeaderValue {
  with(|h: &mut HeaderValue| {
    h.key = k.to_string();
    h.value = v.to_string();
  })
}

fn stream() -> FakeCallbacks {
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-user", "u1")]);
  cb.cluster = Some("backend".to_string());
  cb
}

/// The request message of the stream's call `id`.
fn sent(cb: &FakeCallbacks, id: usize) -> RateLimitRequest {
  RateLimitRequest::decode(&cb.callouts[id - 1].body[5 ..]).unwrap()
}

fn entries(r: &RateLimitRequest) -> Vec<Vec<(String, String)>> {
  r.descriptors
    .iter()
    .map(|d| {
      d.entries
        .iter()
        .map(|e| (e.key.clone(), e.value.clone()))
        .collect()
    })
    .collect()
}

fn frame(message: &[u8]) -> Vec<u8> {
  let mut f = vec![0];
  f.extend_from_slice(&(message.len() as u32).to_be_bytes());
  f.extend_from_slice(message);
  f
}

fn map(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

/// The service answers call `id` with `r`.
fn answer(f: &mut dyn HttpFilter, cb: &mut FakeCallbacks, id: u64, r: &RateLimitResponse) {
  f.on_http_stream_headers(cb, id, &map(&[(":status", "200")]), false);
  f.on_http_stream_data(cb, id, &frame(&r.encode_to_vec()), false);
  f.on_http_stream_trailers(cb, id, &map(&[("grpc-status", "0")]));
}

fn response(code: Code, f: impl FnOnce(&mut RateLimitResponse)) -> RateLimitResponse {
  with(|r: &mut RateLimitResponse| {
    r.overall_code = code as i32;
    f(r)
  })
}

fn descriptor_status(
  code: Code,
  remaining: u32,
  limit: Option<(u32, Unit, &str, u32)>,
  reset: i64,
) -> DescriptorStatus {
  with(|s: &mut DescriptorStatus| {
    s.code = code as i32;
    s.limit_remaining = remaining;
    s.current_limit = limit.map(|(requests_per_unit, unit, name, multiplier)| {
      with(|l: &mut CurrentLimit| {
        l.requests_per_unit = requests_per_unit;
        l.unit = unit as i32;
        l.name = name.to_string();
        l.unit_multiplier =
          (multiplier != 0).then(|| with(|m: &mut UInt32Value| m.value = multiplier));
      })
    });
    s.duration_until_reset = Some(with(|d: &mut Duration| d.seconds = reset));
  })
}

fn strs(headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, String)> {
  headers
    .iter()
    .map(|(k, v)| {
      (
        String::from_utf8_lossy(k).into_owned(),
        String::from_utf8_lossy(v).into_owned(),
      )
    })
    .collect()
}

fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
  p.iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// The response headers once the upstream's response passes the filter.
fn upstream_response(f: &mut dyn HttpFilter, cb: &mut FakeCallbacks) -> Vec<(String, String)> {
  cb.response_headers = Some(map(&[(":status", "200"), ("content-type", "text/html")]));
  assert_eq!(f.on_response_headers(cb, false), HeadersStatus::Continue);
  strs(&cb.response_headers.as_ref().unwrap().pairs())
}

#[test]
fn validates_proto_constraints() {
  assert_eq!(
    error(|c| c.domain.clear()),
    "Proto constraint validation failed (RateLimitValidationError.Domain: value length must be at \
     least 1 characters)"
  );
  assert!(error(|c| c.request_type = "bad".to_string()).contains(
    "RateLimitValidationError.RequestType: value must be in list [internal external both ]"
  ));
  assert_eq!(
    error(|c| c.rate_limit_service = None),
    "Proto constraint validation failed (RateLimitValidationError.RateLimitService: value is \
     required)"
  );
  assert_eq!(
    error(|c| c.rate_limit_service = Some(RateLimitServiceConfig::default())),
    "Proto constraint validation failed (RateLimitValidationError.RateLimitService: embedded \
     message failed validation | caused by RateLimitServiceConfigValidationError.GrpcService: \
     value is required)"
  );
  assert_eq!(
    error(|c| c.rate_limit_service = Some(service(""))),
    "Proto constraint validation failed (RateLimitValidationError.RateLimitService: embedded \
     message failed validation | caused by RateLimitServiceConfigValidationError.GrpcService: \
     embedded message failed validation | caused by GrpcServiceValidationError.EnvoyGrpc: \
     embedded message failed validation | caused by EnvoyGrpcValidationError.ClusterName: value \
     length must be at least 1 characters)"
  );
  assert_eq!(
    error(|c| {
      c.rate_limit_service = Some(with(|s: &mut RateLimitServiceConfig| {
        s.grpc_service = Some(with(|g: &mut GrpcService| {
          g.target_specifier = Some(TargetSpecifier::GoogleGrpc(GoogleGrpc::default()))
        }))
      }))
    }),
    "google_grpc is not supported"
  );
  let version = |v: i32| {
    error(|c| {
      c.rate_limit_service = Some(with(|s: &mut RateLimitServiceConfig| {
        *s = service("rls");
        s.transport_api_version = v;
      }))
    })
  };
  assert_eq!(
    version(7),
    "Proto constraint validation failed (RateLimitValidationError.RateLimitService: embedded \
     message failed validation | caused by \
     RateLimitServiceConfigValidationError.TransportApiVersion: value must be one of the defined \
     enum values)"
  );
  assert!(version(crate::deprecated::testing::API_V2).starts_with(
    "V2 xDS transport protocol version is deprecated in the rate limit filter's \
     rate_limit_service."
  ));
  assert!(error(|c| c.enable_x_ratelimit_headers = 5)
    .contains("EnableXRatelimitHeaders: value must be one of the defined enum values"));
  assert!(error(|c| c.rate_limited_status = status_code(0)).contains(
    "RateLimitValidationError.RateLimitedStatus: embedded message failed validation | caused by \
     HttpStatusValidationError.Code: value must not be in list [Empty]"
  ));
  assert!(error(|c| c.status_on_error = status_code(1)).contains(
    "RateLimitValidationError.StatusOnError: embedded message failed validation | caused by \
     HttpStatusValidationError.Code: value must be one of the defined enum values"
  ));
  assert!(
    error(|c| { c.response_headers_to_add = vec![HeaderValueOption::default(); 11] })
      .contains("ResponseHeadersToAdd: value must contain no more than 10 item(s)")
  );
  assert_eq!(
    error(|c| c.response_headers_to_add = vec![HeaderValueOption::default()]),
    "header value option without a header"
  );
  for (field, f) in [
    (
      "FilterEnabled",
      (|c: &mut RateLimit| c.filter_enabled = Some(Default::default())) as fn(&mut RateLimit),
    ),
    ("FilterEnforced", |c| {
      c.filter_enforced = Some(Default::default())
    }),
    ("FailureModeDenyPercent", |c| {
      c.failure_mode_deny_percent = Some(Default::default())
    }),
  ] {
    assert!(error(f).contains(&format!(
      "RateLimitValidationError.{field}: embedded message failed validation | caused by \
       RuntimeFractionalPercentValidationError.DefaultValue: value is required"
    )));
  }
  assert_eq!(
    error(|c| c.rate_limits = vec![generic("v"), Limit::default()]),
    "Proto constraint validation failed (RateLimitValidationError.RateLimits[1]: embedded message \
     failed validation | caused by RateLimitValidationError.Actions: value must contain at least \
     1 item(s))"
  );
  assert_eq!(
    error(|c| {
      c.rate_limits = vec![with(|r: &mut Limit| {
        *r = generic("v");
        r.disable_key = "k".to_string();
      })]
    }),
    "'stage' field and 'disable_key' field are not supported"
  );
  assert!(error(|c| c.rate_limits_override_option = 9).contains(
    "RateLimitValidationError.RateLimitsOverrideOption: value must be one of the defined"
  ));
  assert!(Config::new(b"\xff").is_err());
}

#[test]
fn route_configs_validate_their_enums_and_rate_limits() {
  assert!(route_config(|c| c.rate_limits_override_option = 9)
    .err()
    .unwrap()
    .contains("RateLimitPerRouteValidationError.RateLimitsOverrideOption"));
  assert!(route_config(|c| c.rate_limits = vec![Limit::default()])
    .err()
    .unwrap()
    .contains(
      "RateLimitPerRouteValidationError.RateLimits[0]: embedded message failed validation"
    ));
  assert!(new_route_config(b"\xff").is_err());
  assert!(route_config(|c| c.domain = "x".to_string()).is_ok());
}

#[test]
fn requests_wait_for_the_service_with_their_descriptors() {
  let mut f = filter(|c| {
    c.rate_limits = vec![
      with(|r: &mut Limit| {
        *r = header("x-user", "user");
        r.actions.push(act(ActionSpecifier::GenericKey(with(
          |g: &mut action::GenericKey| g.descriptor_value = "v".to_string(),
        ))));
        r.hits_addend = Some(with(|h: &mut HitsAddend| {
          h.number = Some(with(|n: &mut UInt64Value| n.value = 3));
          h.is_negative_hits = true;
        }));
        r.limit = Some(with(|o: &mut Override| {
          o.override_specifier = Some(OverrideSpecifier::RateLimit(with(
            |l: &mut RateLimitOverride| {
              l.requests_per_unit = 9;
              l.unit = 2;
            },
          )))
        }));
      }),
      header("x-absent", "absent"),
      generic("plain"),
    ]
  });
  let mut cb = stream();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"x-user", b"\xffu2");
  assert!(cb.filter_state.set(
    HITS_ADDEND,
    Object::Typed(b"5".to_vec()),
    LifeSpan::FilterChain
  ));
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.streams, vec![(1, true)]);
  let callout = &cb.callouts[0];
  assert_eq!(callout.cluster, "rls");
  assert_eq!(callout.timeout_ms, 20);
  assert_eq!(
    strs(&callout.headers),
    pairs(&[
      (":method", "POST"),
      (":path", SHOULD_RATE_LIMIT),
      (":authority", "rls"),
      ("te", "trailers"),
      ("grpc-timeout", "20m"),
      ("content-type", "application/grpc"),
    ])
  );
  let r = sent(&cb, 1);
  assert_eq!(r.domain, "d");
  assert_eq!(r.hits_addend, 5);
  assert_eq!(
    entries(&r),
    [
      pairs(&[("user", "u1"), ("generic_key", "v")]),
      pairs(&[("generic_key", "plain")]),
    ]
  );
  let first = &r.descriptors[0];
  assert_eq!(first.hits_addend.map(|h| h.value), Some(3));
  assert!(first.is_negative_hits);
  let limit = first.limit.unwrap();
  assert_eq!((limit.requests_per_unit, limit.unit), (9, 2));
  assert_eq!(limit.unit_multiplier, None);
  assert_eq!(r.descriptors[1].hits_addend, None);
  assert!(r.descriptors[1].limit.is_none());
  assert!(!r.descriptors[1].is_negative_hits);
  cb.received = Some(b"body".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndWatermark
  );
  assert_eq!(
    f.on_request_trailers(&mut cb),
    TrailersStatus::StopIteration
  );
  answer(
    &mut *f,
    &mut cb,
    1,
    &response(Code::Ok, |r| {
      r.request_headers_to_add = vec![value("X-Added", "a"), value("x-user", "u3")];
    }),
  );
  assert_eq!(cb.continued, 1);
  assert!(cb.replies.is_empty());
  let request = cb.request_headers.as_ref().unwrap();
  assert_eq!(request.get(b"x-added"), Some(&b"a"[..]));
  assert_eq!(request.get_all(b"x-user").len(), 3);
  assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
  assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
  assert_eq!(
    upstream_response(&mut *f, &mut cb),
    pairs(&[(":status", "200"), ("content-type", "text/html")])
  );
}

#[test]
fn entry_values_keep_their_bytes() {
  let descriptors = [Descriptor {
    entries: vec![("k".to_string(), b"\xff\x00".to_vec())],
    ..Descriptor::default()
  }];
  let message = request_message("d", &descriptors, 0);
  // Field 2 (descriptors), field 1 (entries), key "k" and the value's raw bytes.
  assert!(message.ends_with(&[0x12, 0x09, 0x0a, 0x07, 0x0a, 0x01, b'k', 0x12, 0x02, 0xff, 0x00]));
}

#[test]
fn timeouts_come_from_the_filter_rather_than_the_service() {
  let headers = |f: &mut dyn HttpFilter| {
    let mut cb = stream();
    f.on_request_headers(&mut cb, true);
    (cb.callouts[0].timeout_ms, cb.callouts[0].headers.clone())
  };
  let (ms, h) = headers(&mut *filter(|c| {
    c.rate_limits = vec![generic("v")];
    c.rate_limit_service = Some(with(|s: &mut RateLimitServiceConfig| {
      *s = service("rls");
      s.grpc_service.as_mut().unwrap().timeout = Some(with(|d: &mut Duration| d.seconds = 5));
    }));
  }));
  assert_eq!(ms, 20);
  assert!(h.contains(&(b"grpc-timeout".to_vec(), b"20m".to_vec())));
  let (ms, h) = headers(&mut *filter(|c| {
    c.rate_limits = vec![generic("v")];
    c.timeout = Some(Duration::default());
  }));
  assert_eq!(ms, 0);
  assert!(!h.iter().any(|(k, _)| k == b"grpc-timeout"));
  let (ms, _) = headers(&mut *filter(|c| {
    c.rate_limits = vec![generic("v")];
    c.timeout = Some(with(|d: &mut Duration| d.seconds = 1));
  }));
  assert_eq!(ms, 1000);
}

#[test]
fn requests_need_a_route_to_a_cluster_that_exists() {
  let mut f = filter(|c| c.rate_limits = vec![generic("v")]);
  let mut cb = stream();
  cb.cluster = None;
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert!(cb.callouts.is_empty());
  let mut conn = crate::downstream::tests::FakeConnection {
    missing_clusters: vec!["backend".to_string()],
    ..Default::default()
  };
  let mut cb = stream();
  crate::downstream::scoped(&mut conn, || {
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  });
  assert!(cb.callouts.is_empty());
}

#[test]
fn request_types_pick_internal_or_external_requests() {
  let called = |request_type: &str, internal: Option<&str>| {
    let mut f = filter(|c| {
      c.rate_limits = vec![generic("v")];
      c.request_type = request_type.to_string();
    });
    let mut cb = stream();
    if let Some(v) = internal {
      cb.request_headers
        .as_mut()
        .unwrap()
        .add(b"x-envoy-internal", v.as_bytes());
    }
    f.on_request_headers(&mut cb, true);
    !cb.callouts.is_empty()
  };
  assert!(called("", None));
  assert!(called("both", Some("true")));
  assert!(called("internal", Some("true")));
  assert!(!called("internal", None));
  assert!(!called("internal", Some("yes")));
  assert!(called("external", None));
  assert!(called("external", Some("false")));
  assert!(!called("external", Some("true")));
}

#[test]
fn disabled_filters_and_requests_without_descriptors_go_on() {
  let called = |f: &mut dyn HttpFilter| {
    let mut cb = stream();
    let status = f.on_request_headers(&mut cb, true);
    assert_eq!(
      status,
      if cb.callouts.is_empty() {
        HeadersStatus::Continue
      } else {
        HeadersStatus::StopIteration
      }
    );
    !cb.callouts.is_empty()
  };
  assert!(!called(&mut *filter(|c| {
    c.rate_limits = vec![generic("v")];
    c.filter_enabled = fraction(0);
  })));
  assert!(called(&mut *filter(|c| {
    c.rate_limits = vec![generic("v")];
    c.filter_enabled = fraction(100);
  })));
  with_values(&[(ENABLED, RuntimeValue::Int(0))], || {
    assert!(!called(
      &mut *filter(|c| c.rate_limits = vec![generic("v")])
    ));
  });
  assert!(!called(&mut *filter(|c| {
    c.rate_limits = vec![header("x-absent", "a")]
  })));
  // Without rate limits anywhere, nothing is asked.
  assert!(!called(&mut *filter(|_| {})));
}

#[test]
fn route_configs_pick_the_domain_and_rate_limits() {
  let per_route = |domain: &str, limit: Option<&str>, option: RateLimitsOverrideOption| {
    route_config(|c| {
      c.domain = domain.to_string();
      c.rate_limits = limit.map(generic).into_iter().collect();
      c.rate_limits_override_option = option as i32;
    })
    .unwrap()
  };
  let ask = |f: &mut dyn HttpFilter, routes: Vec<RouteConfig>| {
    let mut cb = stream();
    cb.routes = routes;
    f.on_request_headers(&mut cb, true);
    let r = sent(&cb, 1);
    let values: Vec<String> = entries(&r).iter().map(|e| e[0].1.clone()).collect();
    (r.domain, values)
  };
  let mut f = filter(|c| c.rate_limits = vec![generic("filter")]);
  use RateLimitsOverrideOption::{AllLevels, Unspecified};
  assert_eq!(
    ask(&mut *f, vec![]),
    ("d".to_string(), vec!["filter".to_string()])
  );
  // The most specific configuration's rate limits and domain win.
  assert_eq!(
    ask(
      &mut *f,
      vec![
        per_route("vhost", Some("vhost"), Unspecified),
        per_route("route", Some("route"), Unspecified),
      ]
    ),
    ("route".to_string(), vec!["route".to_string()])
  );
  // An empty domain is the filter's; rate limits of a less specific level are not used.
  assert_eq!(
    ask(
      &mut *f,
      vec![
        per_route("vhost", Some("vhost"), Unspecified),
        per_route("", None, Unspecified),
      ]
    ),
    ("d".to_string(), vec!["filter".to_string()])
  );
  // Every level applies with ALL_LEVELS, which the most specific level that sets an option sets.
  assert_eq!(
    ask(
      &mut *f,
      vec![
        per_route("", Some("vhost"), AllLevels),
        per_route("", Some("route"), Unspecified),
      ]
    ),
    (
      "d".to_string(),
      vec![
        "route".to_string(),
        "vhost".to_string(),
        "filter".to_string()
      ]
    )
  );
  assert_eq!(
    ask(
      &mut *f,
      vec![
        per_route("", Some("vhost"), AllLevels),
        per_route(
          "",
          Some("route"),
          RateLimitsOverrideOption::MostSpecificOnly
        ),
      ]
    ),
    ("d".to_string(), vec!["route".to_string()])
  );
  let mut all = filter(|c| {
    c.rate_limits = vec![generic("filter")];
    c.rate_limits_override_option = AllLevels as i32;
  });
  assert_eq!(
    ask(&mut *all, vec![per_route("", Some("route"), Unspecified)]),
    (
      "d".to_string(),
      vec!["route".to_string(), "filter".to_string()]
    )
  );
  // Other filters' configurations are not this filter's.
  let other: RouteConfig = Arc::new(5u8);
  assert_eq!(
    ask(&mut *f, vec![per_route("route", None, Unspecified), other]),
    ("route".to_string(), vec!["filter".to_string()])
  );
}

#[test]
fn a_filter_without_rate_limits_sends_nothing() {
  let mut f = filter(|_| {});
  let mut cb = stream();
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert!(cb.callouts.is_empty());
}

fn over_limit_filter(f: impl FnOnce(&mut RateLimit)) -> (Box<dyn HttpFilter>, FakeCallbacks) {
  let mut filter = filter(|c| {
    c.rate_limits = vec![generic("v")];
    f(c)
  });
  let mut cb = stream();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::StopIteration
  );
  (filter, cb)
}

#[test]
fn answers_over_the_limit_are_replied_to_in_the_upstreams_place() {
  let (mut f, mut cb) = over_limit_filter(|c| {
    c.enable_retry_after_header = true;
    c.rate_limited_as_resource_exhausted = true;
    c.response_headers_to_add = vec![with(|o: &mut HeaderValueOption| {
      o.header = Some(value("x-config", "%RESP(x-service)%"))
    })];
  });
  answer(
    &mut *f,
    &mut cb,
    1,
    &response(Code::OverLimit, |r| {
      r.response_headers_to_add = vec![
        value("X-Service", "s"),
        value("content-type", "application/json"),
      ];
      r.request_headers_to_add = vec![value("x-dropped", "d")];
      r.raw_body = b"{\"limited\":true}".to_vec();
      r.statuses = vec![descriptor_status(Code::OverLimit, 0, None, 7)];
    }),
  );
  assert_eq!(cb.continued, 0);
  assert_eq!(cb.flags, vec![ResponseFlag::RateLimited]);
  assert_eq!(cb.charged, vec![("backend".to_string(), 429)]);
  let reply = &cb.replies[0];
  assert_eq!(reply.status, 429);
  assert_eq!(reply.body, b"{\"limited\":true}");
  assert_eq!(reply.details, "request_rate_limited");
  assert_eq!(reply.grpc_status, Some(8));
  assert_eq!(reply.remove_headers, vec![b"content-type".to_vec()]);
  assert_eq!(
    strs(&reply.headers),
    pairs(&[
      ("x-service", "s"),
      ("content-type", "application/json"),
      ("x-envoy-ratelimited", "true"),
      ("retry-after", "7"),
      ("x-config", "s"),
    ])
  );
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .get(b"x-dropped")
    .is_none());
  // The reply passes the filter without its headers again.
  assert_eq!(
    upstream_response(&mut *f, &mut cb),
    pairs(&[(":status", "200"), ("content-type", "text/html")])
  );
}

#[test]
fn replies_over_the_limit_take_the_configured_status() {
  let reply = |f: &dyn Fn(&mut RateLimit)| {
    let (mut filter, mut cb) = over_limit_filter(f);
    answer(
      &mut *filter,
      &mut cb,
      1,
      &response(Code::OverLimit, |r| {
        r.statuses = vec![descriptor_status(Code::OverLimit, 0, None, 7)];
      }),
    );
    cb.replies.remove(0)
  };
  let r = reply(&|c| c.rate_limited_status = status_code(503));
  assert_eq!(r.status, 503);
  assert_eq!(r.grpc_status, None);
  assert!(r.remove_headers.is_empty());
  assert!(r.body.is_empty());
  assert_eq!(strs(&r.headers), pairs(&[("x-envoy-ratelimited", "true")]));
  // Only 429 replies tell when to retry.
  let r = reply(&|c| {
    c.rate_limited_status = status_code(503);
    c.enable_retry_after_header = true;
  });
  assert_eq!(strs(&r.headers), pairs(&[("x-envoy-ratelimited", "true")]));
  assert_eq!(
    reply(&|c| c.rate_limited_status = status_code(200)).status,
    429
  );
  assert_eq!(
    reply(&|c| c.rate_limited_status = status_code(400)).status,
    400
  );
  let r = reply(&|c| c.disable_x_envoy_ratelimited_header = true);
  assert!(r.headers.is_empty());
}

#[test]
fn replies_over_the_limit_say_so_in_place_of_the_services_header() {
  let reply = |headers: Vec<HeaderValue>| {
    let (mut f, mut cb) = over_limit_filter(|_| {});
    answer(
      &mut *f,
      &mut cb,
      1,
      &response(Code::OverLimit, |r| r.response_headers_to_add = headers),
    );
    cb.replies.remove(0)
  };
  let r = reply(vec![value("x-envoy-ratelimited", "no"), value("x-a", "1")]);
  assert_eq!(
    strs(&r.headers),
    pairs(&[("x-envoy-ratelimited", "true"), ("x-a", "1")])
  );
  // Only a content type with a value replaces the reply's.
  let r = reply(vec![value("content-type", "")]);
  assert!(r.remove_headers.is_empty());
  let r = reply(vec![value("content-type", "text/csv")]);
  assert_eq!(r.remove_headers, vec![b"content-type".to_vec()]);
}

#[test]
fn answers_of_an_unknown_code_go_on() {
  let (mut f, mut cb) = over_limit_filter(|_| {});
  answer(&mut *f, &mut cb, 1, &response(Code::Unknown, |_| {}));
  assert!(cb.replies.is_empty());
  assert!(cb.charged.is_empty());
  assert_eq!(cb.continued, 1);
}

#[test]
fn answers_are_counted_in_the_stats_of_the_requests_cluster() {
  let counted = |f: &dyn Fn(&mut RateLimit), r: Option<RateLimitResponse>| {
    let (mut filter, mut cb) = over_limit_filter(f);
    match r {
      Some(r) => answer(&mut *filter, &mut cb, 1, &r),
      None => {
        let unavailable = map(&[(":status", "200"), ("grpc-status", "14")]);
        filter.on_http_stream_headers(&mut cb, 1, &unavailable, true);
      },
    }
    cb.counters_charged
      .iter()
      .map(|(cluster, name)| format!("{cluster}:{name}"))
      .collect::<Vec<_>>()
  };
  let plain = |code: Code| Some(response(code, |_| {}));
  assert_eq!(counted(&|_| {}, plain(Code::Ok)), ["backend:ratelimit.ok"]);
  assert_eq!(
    counted(&|_| {}, plain(Code::Unknown)),
    ["backend:ratelimit.ok"]
  );
  assert_eq!(
    counted(&|_| {}, plain(Code::OverLimit)),
    ["backend:ratelimit.over_limit"]
  );
  // A limit that is only watched.
  let shadow = response(Code::Ok, |r| {
    let mut status = descriptor_status(Code::Ok, 0, None, 7);
    status.shadow_over_limit = true;
    r.statuses = vec![descriptor_status(Code::Ok, 0, None, 7), status];
  });
  assert_eq!(
    counted(&|_| {}, Some(shadow)),
    [
      "backend:ratelimit.shadow_over_limit",
      "backend:ratelimit.ok"
    ]
  );
  assert_eq!(
    counted(&|_| {}, None),
    [
      "backend:ratelimit.error",
      "backend:ratelimit.failure_mode_allowed"
    ]
  );
  assert_eq!(
    counted(&|c| c.failure_mode_deny = true, None),
    ["backend:ratelimit.error"]
  );
  // The filter's prefix names them too.
  assert_eq!(
    counted(
      &|c| c.stat_prefix = "waf".to_string(),
      plain(Code::OverLimit)
    ),
    ["backend:ratelimit.waf.over_limit"]
  );
}

#[test]
fn answers_over_the_limit_go_on_unless_enforced() {
  let check = |f: &dyn Fn(&mut RateLimit), expected: &[(&str, &str)]| {
    let (mut filter, mut cb) = over_limit_filter(f);
    answer(
      &mut *filter,
      &mut cb,
      1,
      &response(Code::OverLimit, |r| {
        r.response_headers_to_add = vec![value("x-service", "s")];
        r.request_headers_to_add = vec![value("x-added", "a")];
      }),
    );
    assert!(cb.replies.is_empty());
    assert!(cb.flags.is_empty());
    assert_eq!(cb.continued, 1);
    assert_eq!(cb.charged, vec![("backend".to_string(), 429)]);
    assert!(cb.request_headers.as_ref().unwrap().contains(b"x-added"));
    assert_eq!(upstream_response(&mut *filter, &mut cb), pairs(expected));
  };
  let response_headers = [
    (":status", "200"),
    ("content-type", "text/html"),
    ("x-service", "s"),
    ("x-envoy-ratelimited", "true"),
  ];
  check(&|c| c.filter_enforced = fraction(0), &response_headers);
  with_values(&[(ENFORCING, RuntimeValue::Int(0))], || {
    check(&|_| {}, &response_headers);
  });
  check(
    &|c| {
      c.filter_enforced = fraction(0);
      c.disable_x_envoy_ratelimited_header = true;
    },
    &response_headers[.. 3],
  );
}

#[test]
fn service_headers_join_inline_ones() {
  let (mut f, mut cb) = over_limit_filter(|_| {});
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"user-agent", b"old");
  answer(
    &mut *f,
    &mut cb,
    1,
    &response(Code::Ok, |r| {
      r.response_headers_to_add = vec![
        value("content-type", "a"),
        value("content-type", "b"),
        value("x-envoy-ratelimited", "no"),
      ];
      r.request_headers_to_add = vec![value("user-agent", "x"), value("user-agent", "y")];
    }),
  );
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"user-agent"),
    Some(&b"old,x,y"[..])
  );
  assert_eq!(
    upstream_response(&mut *f, &mut cb),
    pairs(&[
      (":status", "200"),
      ("content-type", "text/html,a,b"),
      ("x-envoy-ratelimited", "no"),
    ])
  );
}

#[test]
fn x_ratelimit_headers_tell_the_least_remaining_limit() {
  let statuses = || {
    vec![
      descriptor_status(Code::Ok, 5, Some((10, Unit::Minute, "per-user", 0)), 30),
      descriptor_status(Code::Ok, 1, Some((2, Unit::Second, "", 3)), 2),
      descriptor_status(Code::Ok, 0, None, 9),
      descriptor_status(Code::Ok, 4, Some((7, Unit::Unknown, "", 0)), 1),
    ]
  };
  let headers = |f: &dyn Fn(&mut RateLimit), options: [i32; 3], statuses: Vec<DescriptorStatus>| {
    let mut filter = filter(|c| {
      c.rate_limits = options
        .iter()
        .map(|o| {
          with(|r: &mut Limit| {
            *r = generic("v");
            r.x_ratelimit_option = *o;
          })
        })
        .collect();
      f(c)
    });
    let mut cb = stream();
    filter.on_request_headers(&mut cb, true);
    answer(
      &mut *filter,
      &mut cb,
      1,
      &response(Code::Ok, |r| r.statuses = statuses),
    );
    let all = upstream_response(&mut *filter, &mut cb);
    all[2 ..].to_vec()
  };
  let draft = |c: &mut RateLimit| {
    c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32
  };
  assert_eq!(
    headers(&draft, [0; 3], statuses()),
    pairs(&[
      ("x-ratelimit-limit", "2, 10;w=60;name=\"per-user\", 2;w=3"),
      ("x-ratelimit-remaining", "1"),
      ("x-ratelimit-reset", "2"),
    ])
  );
  assert_eq!(headers(&|_| {}, [0; 3], statuses()), []);
  let (off, on) = (
    XRateLimitOption::Off as i32,
    XRateLimitOption::DraftVersion03 as i32,
  );
  // The deciding descriptor's own option wins; the others leave out their quota policy.
  assert_eq!(
    headers(&|_| {}, [0, on, 0], statuses()),
    pairs(&[
      ("x-ratelimit-limit", "2, 2;w=3"),
      ("x-ratelimit-remaining", "1"),
      ("x-ratelimit-reset", "2"),
    ])
  );
  assert_eq!(headers(&draft, [0, off, 0], statuses()), []);
  assert_eq!(
    headers(&draft, [off, 0, 0], statuses()),
    pairs(&[
      ("x-ratelimit-limit", "2, 2;w=3"),
      ("x-ratelimit-remaining", "1"),
      ("x-ratelimit-reset", "2"),
    ])
  );
  // Statuses past the descriptors take the filter's option.
  let mut more = statuses();
  more.push(descriptor_status(
    Code::Ok,
    0,
    Some((1, Unit::Hour, "", 0)),
    3,
  ));
  assert_eq!(
    headers(&draft, [0; 3], more),
    pairs(&[
      (
        "x-ratelimit-limit",
        "1, 10;w=60;name=\"per-user\", 2;w=3, 1;w=3600"
      ),
      ("x-ratelimit-remaining", "0"),
      ("x-ratelimit-reset", "3"),
    ])
  );
  // A multiplier of 0 counts as 1.
  let mut zero = descriptor_status(Code::Ok, 0, Some((4, Unit::Minute, "", 0)), 3);
  zero.current_limit.as_mut().unwrap().unit_multiplier =
    Some(with(|m: &mut UInt32Value| m.value = 0));
  assert_eq!(
    headers(&draft, [0; 3], vec![zero]),
    pairs(&[
      ("x-ratelimit-limit", "4, 4;w=60"),
      ("x-ratelimit-remaining", "0"),
      ("x-ratelimit-reset", "3"),
    ])
  );
  // Without a current limit, there are no headers.
  assert_eq!(
    headers(
      &draft,
      [0; 3],
      vec![descriptor_status(Code::Ok, 0, None, 1)]
    ),
    []
  );
  // The first of equal remaining limits decides.
  assert_eq!(
    headers(
      &draft,
      [0; 3],
      vec![
        descriptor_status(Code::Ok, 1, Some((5, Unit::Day, "", 0)), 1),
        descriptor_status(Code::Ok, 1, Some((6, Unit::Week, "", 0)), 2),
        descriptor_status(Code::Ok, 1, Some((7, Unit::Month, "", 0)), 2),
        descriptor_status(Code::Ok, 1, Some((8, Unit::Year, "", 0)), 2),
      ]
    ),
    pairs(&[
      (
        "x-ratelimit-limit",
        "5, 5;w=86400, 6;w=604800, 7;w=2592000, 8;w=31536000"
      ),
      ("x-ratelimit-remaining", "1"),
      ("x-ratelimit-reset", "1"),
    ])
  );
}

#[test]
fn retry_after_takes_the_longest_reset_over_the_limit() {
  let retry_after = |statuses: Vec<DescriptorStatus>, service: Option<&str>| {
    let (mut f, mut cb) = over_limit_filter(|c| c.enable_retry_after_header = true);
    answer(
      &mut *f,
      &mut cb,
      1,
      &response(Code::OverLimit, |r| {
        r.statuses = statuses;
        r.response_headers_to_add = service
          .map(|v| value("retry-after", v))
          .into_iter()
          .collect();
      }),
    );
    let reply = cb.replies.remove(0);
    strs(&reply.headers)
      .into_iter()
      .filter(|(k, _)| k == "retry-after")
      .map(|(_, v)| v)
      .collect::<Vec<_>>()
  };
  assert_eq!(
    retry_after(
      vec![
        descriptor_status(Code::Ok, 0, None, 100),
        descriptor_status(Code::OverLimit, 0, None, 5),
        descriptor_status(Code::OverLimit, 0, None, 0),
      ],
      None
    ),
    ["5"]
  );
  assert_eq!(
    retry_after(vec![descriptor_status(Code::OverLimit, 0, None, 0)], None),
    ["1"]
  );
  assert_eq!(
    retry_after(
      vec![descriptor_status(Code::OverLimit, 0, None, 9)],
      Some("60")
    ),
    ["60"]
  );
  assert_eq!(
    retry_after(vec![descriptor_status(Code::Ok, 0, None, 9)], None),
    Vec::<String>::new()
  );
  assert_eq!(retry_after(vec![], None), Vec::<String>::new());
}

#[test]
fn errors_fail_open_or_closed() {
  let fail = |f: &dyn Fn(&mut RateLimit), end: &dyn Fn(&mut dyn HttpFilter, &mut FakeCallbacks)| {
    let (mut filter, mut cb) = over_limit_filter(f);
    end(&mut *filter, &mut cb);
    cb
  };
  let unavailable = |f: &mut dyn HttpFilter, cb: &mut FakeCallbacks| {
    f.on_http_stream_headers(
      cb,
      1,
      &map(&[(":status", "200"), ("grpc-status", "14")]),
      true,
    );
  };
  let cb = fail(&|_| {}, &unavailable);
  assert_eq!(cb.continued, 1);
  assert!(cb.replies.is_empty());
  assert!(cb.flags.is_empty());
  assert!(cb.charged.is_empty());
  let cb = fail(&|c| c.failure_mode_deny = true, &unavailable);
  assert_eq!(cb.continued, 0);
  assert_eq!(cb.flags, vec![ResponseFlag::RateLimitServiceError]);
  assert_eq!(
    cb.replies,
    vec![LocalReply {
      status: 500,
      details: "rate_limiter_error".to_string(),
      ..LocalReply::default()
    }]
  );
  let cb = fail(
    &|c| {
      c.failure_mode_deny = true;
      c.status_on_error = status_code(StatusCode::ServiceUnavailable as i32);
    },
    &unavailable,
  );
  assert_eq!(cb.replies[0].status, 503);
  for code in [
    StatusCode::Continue,
    StatusCode::NetworkAuthenticationRequired,
  ] {
    let cb = fail(
      &|c| {
        c.failure_mode_deny = true;
        c.status_on_error = status_code(code as i32);
      },
      &unavailable,
    );
    assert_eq!(cb.replies[0].status, code as u32);
  }
  let cb = fail(
    &|c| c.failure_mode_deny_percent = fraction(100),
    &unavailable,
  );
  assert_eq!(cb.replies[0].status, 500);
  let cb = fail(
    &|c| {
      c.failure_mode_deny = true;
      c.failure_mode_deny_percent = fraction(0);
    },
    &unavailable,
  );
  assert_eq!(cb.continued, 1);
  // Undecodable answers, resets and HTTP errors are errors too.
  let deny = |c: &mut RateLimit| c.failure_mode_deny = true;
  for end in [
    (|f: &mut dyn HttpFilter, cb: &mut FakeCallbacks| {
      f.on_http_stream_headers(cb, 1, &map(&[(":status", "200")]), false);
      f.on_http_stream_data(cb, 1, &frame(b"\xff\xff"), false);
      f.on_http_stream_trailers(cb, 1, &map(&[("grpc-status", "0")]));
    }) as fn(&mut dyn HttpFilter, &mut FakeCallbacks),
    |f, cb| f.on_http_stream_reset(cb, 1),
    |f, cb| f.on_http_stream_headers(cb, 1, &map(&[(":status", "503")]), false),
    |f, cb| {
      f.on_http_stream_headers(cb, 1, &map(&[(":status", "200")]), false);
      f.on_http_stream_data(cb, 1, &frame(b""), true);
    },
  ] {
    let cb = fail(&deny, &end);
    assert_eq!(cb.replies.len(), 1);
    assert_eq!(cb.replies[0].details, "rate_limiter_error");
  }
  // Events of other streams are not the call's.
  let cb = fail(&deny, &|f, cb| {
    f.on_http_stream_reset(cb, 2);
    f.on_http_stream_headers(cb, 2, &map(&[(":status", "503")]), true);
    f.on_http_stream_data(cb, 2, b"", true);
    f.on_http_stream_trailers(cb, 2, &map(&[("grpc-status", "0")]));
  });
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued, 0);
}

#[test]
fn calls_that_cannot_start_fail_at_once() {
  let start = |deny: bool| {
    let mut f = filter(|c| {
      c.rate_limits = vec![generic("v")];
      c.failure_mode_deny = deny;
    });
    let mut cb = stream();
    cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
    let status = f.on_request_headers(&mut cb, true);
    (status, cb)
  };
  let (status, cb) = start(false);
  assert_eq!(status, HeadersStatus::Continue);
  assert_eq!(cb.continued, 0);
  assert!(cb.replies.is_empty());
  let (status, cb) = start(true);
  assert_eq!(status, HeadersStatus::StopIteration);
  assert_eq!(cb.replies[0].details, "rate_limiter_error");
  assert_eq!(cb.continued, 0);
}

#[test]
fn answers_set_dynamic_metadata_in_the_namespace() {
  let metadata = |f: &dyn Fn(&mut RateLimit), fields: &[(&str, &str)]| {
    let (mut filter, mut cb) = over_limit_filter(f);
    answer(
      &mut *filter,
      &mut cb,
      1,
      &response(Code::Ok, |r| {
        r.dynamic_metadata = Some(with(|s: &mut Struct| {
          for (k, v) in fields {
            s.fields.insert(
              k.to_string(),
              crate::metadata::value(Kind::StringValue(v.to_string())),
            );
          }
        }));
      }),
    );
    cb.dynamic_metadata
  };
  let m = metadata(&|_| {}, &[("a", "1")]);
  assert!(m.filter_metadata[DEFAULT_METADATA_NAMESPACE]
    .fields
    .contains_key("a"));
  let m = metadata(&|c| c.metadata_namespace = "ns".to_string(), &[("a", "1")]);
  assert!(m.filter_metadata["ns"].fields.contains_key("a"));
  let m = metadata(&|_| {}, &[]);
  assert!(m.filter_metadata.is_empty());
}

#[test]
fn hits_addends_read_as_unsigned_32_bit_numbers() {
  assert_eq!(parse_hits_addend(b"7"), Some(7));
  assert_eq!(parse_hits_addend(b" 7 "), Some(7));
  assert_eq!(parse_hits_addend(b"+3"), Some(3));
  assert_eq!(parse_hits_addend(b"4294967295"), Some(u32::MAX));
  assert_eq!(parse_hits_addend(b"4294967296"), None);
  assert_eq!(parse_hits_addend(b"-1"), None);
  assert_eq!(parse_hits_addend(b"x"), None);
  assert_eq!(parse_hits_addend(b""), None);
  assert_eq!(parse_hits_addend(b"\xff"), None);
  let mut cb = stream();
  assert_eq!(hits_addend(&cb), 0);
  cb.filter_state
    .set(HITS_ADDEND, Object::Typed(b"x".to_vec()), LifeSpan::Request);
  assert_eq!(hits_addend(&cb), 0);
}

#[test]
fn the_call_s_span_says_whether_the_request_is_over_the_limit() {
  use crate::filters::testing::traced;
  let ends = |end: &dyn Fn(&mut dyn HttpFilter, &mut FakeCallbacks)| {
    let mut f = filter(|c| c.rate_limits = vec![generic("v")]);
    let calls = traced(&mut stream(), move |cb| {
      f.on_request_headers(cb, true);
      end(&mut *f, cb);
    });
    assert_eq!(
      calls[.. 5],
      [
        "child 2 of 1 \"async envoy.service.ratelimit.v3.RateLimitService.ShouldRateLimit \
         egress\" egress",
        "tag 2 upstream_cluster=rls",
        "tag 2 upstream_address=rls",
        "tag 2 component=proxy",
        "inject 2 /envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit upstream=None",
      ]
    );
    calls[5 ..].join(", ")
  };
  assert_eq!(
    ends(&|f, cb| answer(f, cb, 1, &response(Code::Ok, |_| {}))),
    "tag 2 grpc.status_code=0, tag 2 ratelimit_status=ok, finish 2"
  );
  assert_eq!(
    ends(&|f, cb| answer(f, cb, 1, &response(Code::OverLimit, |_| {}))),
    "tag 2 grpc.status_code=0, tag 2 ratelimit_status=over_limit, finish 2"
  );
  assert_eq!(
    ends(&|f, cb| f.on_http_stream_trailers(cb, 1, &map(&[("grpc-status", "14")]))),
    "tag 2 grpc.status_code=14, tag 2 error=true, finish 2"
  );
  assert_eq!(
    ends(&|f, cb| {
      f.on_http_stream_headers(cb, 1, &map(&[(":status", "200")]), false);
      f.on_http_stream_reset(cb, 1);
    }),
    "tag 2 grpc.status_code=13, tag 2 error=true, finish 2"
  );
  assert_eq!(ends(&|_, _| {}), "tag 2 status=canceled, finish 2");
}

/// A rate limit of `limit` that applies once the stream is done, whose cost is the response's
/// `x-tokens`.
fn on_stream_done(limit: Limit) -> Limit {
  with(|r: &mut Limit| {
    *r = limit;
    r.apply_on_stream_done = true;
    r.hits_addend = Some(with(|h: &mut HitsAddend| {
      h.format = "%RESP(x-tokens)%".to_string()
    }));
  })
}

#[test]
fn sends_the_descriptors_of_the_stream_done_on_a_call_that_outlives_it() {
  let limits = || vec![generic("req"), on_stream_done(header("x-user", "user"))];
  let mut f = filter(|c| c.rate_limits = limits());
  let mut cb = stream();
  assert_eq!(
    f.on_request_headers(&mut cb, true),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.callouts.len(), 1);
  assert_eq!(
    entries(&sent(&cb, 1)),
    vec![vec![("generic_key".to_string(), "req".to_string())]]
  );
  answer(&mut *f, &mut cb, 1, &response(Code::Ok, |_| {}));
  cb.response_headers = Some(map(&[(":status", "200"), ("x-tokens", "7")]));
  f.on_response_headers(&mut cb, true);
  f.on_stream_complete(&mut cb);
  assert_eq!(cb.callouts.len(), 2);
  let done = sent(&cb, 2);
  assert_eq!(done.domain, "d");
  assert_eq!(
    entries(&done),
    vec![vec![("user".to_string(), "u1".to_string())]]
  );
  assert_eq!(done.descriptors[0].hits_addend.as_ref().unwrap().value, 7);
  // The call is left to end on its own, within the client's timeout.
  let detached: Vec<_> = cb
    .detached_streams
    .iter()
    .map(|(id, ms, _)| (*id, *ms))
    .collect();
  assert_eq!(detached, vec![(2, 20)]);

  // Without a call still going: a call still going is cancelled.
  let mut f = filter(|c| c.rate_limits = limits());
  let mut cb = stream();
  f.on_request_headers(&mut cb, true);
  f.on_stream_complete(&mut cb);
  assert_eq!(cb.callouts.len(), 1);
  assert!(cb.detached_streams.is_empty());

  // Only descriptors of the stream done: the request goes on at once.
  let mut f = filter(|c| c.rate_limits = vec![on_stream_done(header("x-user", "user"))]);
  let mut cb = stream();
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert!(cb.callouts.is_empty());
  cb.response_headers = Some(map(&[(":status", "200"), ("x-tokens", "3")]));
  f.on_stream_complete(&mut cb);
  assert_eq!(cb.callouts.len(), 1);
  // A cost that is not a number drops the descriptor, and a call with none is not made.
  let mut f = filter(|c| c.rate_limits = vec![on_stream_done(header("x-user", "user"))]);
  let mut cb = stream();
  f.on_request_headers(&mut cb, true);
  cb.response_headers = Some(map(&[(":status", "200"), ("x-tokens", "many")]));
  f.on_stream_complete(&mut cb);
  assert!(cb.callouts.is_empty());

  // Not for a request the filter does not limit.
  let mut f = filter(|c| {
    c.rate_limits = vec![on_stream_done(header("x-user", "user"))];
    c.request_type = "internal".to_string();
  });
  let mut cb = stream();
  f.on_request_headers(&mut cb, true);
  f.on_stream_complete(&mut cb);
  assert!(cb.callouts.is_empty());
}
