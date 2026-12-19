use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filter::HttpCalloutError;
use crate::filters::testing::FakeCallbacks;
use crate::metrics::Update;
use crate::runtime::tests::{with_values, Value as RuntimeValue};
use crate::with;
use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutationRules;
use envoy_types::pb::envoy::config::core::v3::{
  GrpcService,
  HeaderValue,
  Metadata,
  RetryPolicy,
  RuntimeFeatureFlag,
  RuntimeFractionalPercent,
};
use envoy_types::pb::envoy::extensions::filters::http::ext_authz::v3::{
  AuthorizationRequest,
  AuthorizationResponse,
  CheckSettings,
};
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  MetadataMatcher as MetadataMatcherProto,
  RegexMatcher,
  StringMatcher as StringMatcherProto,
  ValueMatcher,
};
use envoy_types::pb::envoy::r#type::v3::{FractionalPercent, HttpStatus};
use envoy_types::pb::google::protobuf::{BoolValue, Duration as ProtoDuration};
use proto::check_settings::ServiceOverride;
use proto::ext_authz::Services;
use proto::ext_authz_per_route::Override;

fn yes() -> BoolValue {
  with(|b: &mut BoolValue| b.value = true)
}

fn no() -> BoolValue {
  BoolValue::default()
}

fn uri(cluster: &str) -> HttpUri {
  with(|u: &mut HttpUri| {
    u.uri = "http://authz".to_string();
    u.http_upstream_type = Some(HttpUpstreamType::Cluster(cluster.to_string()));
    u.timeout = Some(with(|d: &mut ProtoDuration| d.nanos = 300_000_000));
  })
}

fn service(f: impl FnOnce(&mut HttpService)) -> HttpService {
  with(|s: &mut HttpService| {
    s.server_uri = Some(uri("authz"));
    f(s)
  })
}

fn response(f: impl FnOnce(&mut AuthorizationResponse)) -> Option<AuthorizationResponse> {
  Some(with(f))
}

fn pattern(p: MatchPattern) -> StringMatcherProto {
  with(|m: &mut StringMatcherProto| m.match_pattern = Some(p))
}

fn exact(s: &str) -> StringMatcherProto {
  pattern(MatchPattern::Exact(s.to_string()))
}

fn prefix(s: &str) -> StringMatcherProto {
  pattern(MatchPattern::Prefix(s.to_string()))
}

fn list(patterns: Vec<StringMatcherProto>) -> Option<ListStringMatcher> {
  Some(with(|l: &mut ListStringMatcher| l.patterns = patterns))
}

fn exacts(names: &[&str]) -> Option<ListStringMatcher> {
  list(names.iter().map(|n| exact(n)).collect())
}

fn encode(f: impl FnOnce(&mut ExtAuthz)) -> Vec<u8> {
  with(|c: &mut ExtAuthz| {
    c.services = Some(Services::HttpService(service(|_| {})));
    f(c)
  })
  .encode_to_vec()
}

fn with_service(c: &mut ExtAuthz, f: impl FnOnce(&mut HttpService)) {
  c.services = Some(Services::HttpService(service(f)));
}

fn ctx() -> FactoryContext<'static> {
  FactoryContext {
    local_cluster: "",
    stat_prefix: "p",
    filter_name: "authz",
  }
}

fn config(f: impl FnOnce(&mut ExtAuthz)) -> Result<Config, String> {
  Config::new(&ctx(), &encode(f))
}

fn error(f: impl FnOnce(&mut ExtAuthz)) -> String {
  config(f).err().unwrap()
}

fn filter(f: impl FnOnce(&mut ExtAuthz)) -> Filter {
  Filter::new(Arc::new(config(f).unwrap()))
}

fn body(max: u32, partial: bool) -> Option<BufferSettings> {
  Some(with(|b: &mut BufferSettings| {
    b.max_request_bytes = max;
    b.allow_partial_message = partial;
  }))
}

/// A routed request to the cluster `backend`.
fn stream(headers: &[(&str, &str)]) -> FakeCallbacks {
  let mut cb = FakeCallbacks::with_request(headers);
  cb.route_metadata = Some(Metadata::default());
  cb.cluster = Some("backend".to_string());
  cb
}

fn get() -> FakeCallbacks {
  stream(&[
    (":method", "GET"),
    (":path", "/a?b"),
    (":authority", "host"),
  ])
}

fn route(per_route: PerRoute) -> RouteConfig {
  Arc::new(per_route)
}

fn route_config(f: impl FnOnce(&mut ExtAuthzPerRoute)) -> Result<RouteConfig, String> {
  new_route_config(&with(f).encode_to_vec())
}

fn check_settings(f: impl FnOnce(&mut CheckSettings)) -> RouteConfig {
  route_config(|r| r.r#override = Some(Override::CheckSettings(with(f)))).unwrap()
}

fn set_route(cb: &mut FakeCallbacks, r: RouteConfig) {
  cb.route = Some(r.clone());
  cb.routes = vec![r];
}

fn answer(headers: &[(&str, &str)], body: &str) -> HttpCalloutResult {
  let mut h = HeaderMap::new();
  for (k, v) in headers {
    h.add(k.as_bytes(), v.as_bytes());
  }
  HttpCalloutResult::Success {
    headers: h,
    body: body.as_bytes().to_vec(),
  }
}

fn pairs(h: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, String)> {
  h.iter()
    .map(|(k, v)| {
      (
        String::from_utf8_lossy(k).into_owned(),
        String::from_utf8_lossy(v).into_owned(),
      )
    })
    .collect()
}

fn expect(h: &[(&str, &str)]) -> Vec<(String, String)> {
  h.iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn request_headers(cb: &FakeCallbacks) -> Vec<(String, String)> {
  pairs(&cb.request_headers.as_ref().unwrap().pairs())
}

/// Sends `cb`'s request to `f` with no body, which answers it with `result`.
fn check(f: &mut Filter, cb: &mut FakeCallbacks, result: HttpCalloutResult) {
  assert_eq!(
    f.on_request_headers(cb, true),
    HeadersStatus::StopAllIterationAndWatermark
  );
  let id = cb.callouts.len() as u64;
  f.on_http_callout_done(cb, id, result);
}

fn shadow(cb: &FakeCallbacks) -> String {
  String::from_utf8(cb.filter_state.bytes("authz.shadow").unwrap()).unwrap()
}

#[test]
fn needs_a_service() {
  assert_eq!(
    error(|c| c.services = None),
    "ext_authz needs a grpc_service or an http_service"
  );
  assert_eq!(
    error(|c| c.services = Some(Services::GrpcService(GrpcService::default()))),
    "Proto constraint validation failed (ExtAuthzValidationError.GrpcService: embedded message \
     failed validation | caused by GrpcServiceValidationError.TargetSpecifier: value is required)"
  );
  assert_eq!(
    error(|c| {
      with_service(c, |s| {
        s.retry_policy = Some(with(|r: &mut RetryPolicy| {
          r.retry_back_off = Some(Default::default());
        }))
      })
    }),
    "Proto constraint validation failed (ExtAuthzValidationError.HttpService: embedded message \
     failed validation | caused by HttpServiceValidationError.RetryPolicy: embedded message \
     failed validation | caused by RetryPolicyValidationError.RetryBackOff: embedded message \
     failed validation | caused by BackoffStrategyValidationError.BaseInterval: value is required)"
  );
}

#[test]
fn added_request_headers_cannot_be_host_or_pseudo_headers() {
  for name in ["host", "Host", ":path"] {
    let e = error(|c| {
      with_service(c, |s| {
        s.authorization_request = Some(with(|r: &mut AuthorizationRequest| {
          r.headers_to_add = vec![with(|h: &mut HeaderValue| {
            h.key = name.to_string();
            h.value = "v".to_string();
          })];
        }))
      })
    });
    assert_eq!(
      e, ":-prefixed or host headers may not be modified",
      "{name}"
    );
  }
}

#[test]
fn paths_start_with_a_slash_and_are_not_both_set() {
  assert_eq!(
    error(|c| with_service(c, |s| s.path_prefix = "authz".to_string())),
    "path_prefix should start with \"/\"."
  );
  assert_eq!(
    error(|c| with_service(c, |s| s.path_override = "authz".to_string())),
    "path_override should start with \"/\"."
  );
  assert_eq!(
    error(|c| with_service(c, |s| {
      s.path_prefix = "/a".to_string();
      s.path_override = "/b".to_string();
    })),
    "Only one of path_prefix or path_override may be set, not both."
  );
}

#[test]
fn validates_proto_constraints() {
  assert_eq!(
    error(|c| c.with_request_body = body(0, false)),
    "Proto constraint validation failed (ExtAuthzValidationError.WithRequestBody: embedded \
     message failed validation | caused by BufferSettingsValidationError.MaxRequestBytes: value \
     must be greater than 0)"
  );
  assert_eq!(
    error(|c| c.status_on_error = Some(HttpStatus::default())),
    "Proto constraint validation failed (ExtAuthzValidationError.StatusOnError: embedded message \
     failed validation | caused by HttpStatusValidationError.Code: value must not be in list \
     [Empty])"
  );
  assert!(
    error(|c| c.status_on_error = Some(with(|s: &mut HttpStatus| s.code = 1)))
      .contains("HttpStatusValidationError.Code: value must be one of the defined enum values")
  );
  assert!(
    error(|c| c.transport_api_version = 7).contains("ExtAuthzValidationError.TransportApiVersion")
  );
  assert!(error(|c| c.clear_route_cache_headers = vec![String::new()])
    .contains("ClearRouteCacheHeaders[0]: value length must be at least 1 characters"));
  assert!(
    error(|c| c.clear_route_cache_headers = vec!["a\nb".to_string()])
      .contains("ClearRouteCacheHeaders[0]: value does not match regex pattern")
  );
  assert!(error(|c| c.allowed_headers = list(Vec::new())).contains(
    "ExtAuthzValidationError.AllowedHeaders: embedded message failed validation | caused by \
     ListStringMatcherValidationError.Patterns: value must contain at least 1 item(s)"
  ));
  assert!(
    error(|c| c.filter_enabled = Some(RuntimeFractionalPercent::default())).contains(
      "FilterEnabled: embedded message failed validation | caused by \
       RuntimeFractionalPercentValidationError.DefaultValue: value is required"
    )
  );
  assert!(
    error(|c| c.deny_at_disable = Some(RuntimeFeatureFlag::default()))
      .contains("RuntimeFeatureFlagValidationError.DefaultValue: value is required")
  );
  assert!(
    error(|c| with_service(c, |s| s.server_uri.as_mut().unwrap().timeout = None)).contains(
      "ExtAuthzValidationError.HttpService: embedded message failed validation | caused by \
       HttpServiceValidationError.ServerUri: embedded message failed validation | caused by \
       HttpUriValidationError.Timeout: value is required"
    )
  );
  assert!(
    error(|c| with_service(c, |s| s.server_uri.as_mut().unwrap().uri = String::new()))
      .contains("HttpUriValidationError.Uri: value length must be at least 1 characters")
  );
  assert!(error(|c| with_service(c, |s| {
    s.server_uri.as_mut().unwrap().http_upstream_type = None
  }))
  .contains("HttpUriValidationError.HttpUpstreamType: value is required"));
  assert!(error(|c| with_service(c, |s| {
    s.server_uri.as_mut().unwrap().http_upstream_type =
      Some(HttpUpstreamType::Cluster(String::new()))
  }))
  .contains("HttpUriValidationError.Cluster: value length must be at least 1 characters"));
  assert!(error(|c| with_service(c, |s| {
    s.server_uri.as_mut().unwrap().timeout = Some(with(|d: &mut ProtoDuration| d.seconds = -1))
  }))
  .contains("HttpUriValidationError.Timeout: value must be inside range [0s, 1193046h28m16s)"));
  assert!(error(|c| with_service(c, |s| {
    s.server_uri.as_mut().unwrap().timeout = Some(with(|d: &mut ProtoDuration| d.nanos = -1))
  }))
  .contains("HttpUriValidationError.Timeout: value must be inside range [0s, 1193046h28m16s)"));
  assert!(error(|c| with_service(c, |s| {
    s.server_uri.as_mut().unwrap().timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 1 << 32))
  }))
  .contains("HttpUriValidationError.Timeout: value must be inside range [0s, 1193046h28m16s)"));
  assert!(config(|c| with_service(c, |s| {
    s.server_uri.as_mut().unwrap().timeout = Some(with(|d: &mut ProtoDuration| {
      d.seconds = 1;
      d.nanos = -1;
    }))
  }))
  .is_ok());
  assert!(error(|c| with_service(c, |s| {
    s.authorization_response = response(|r| r.allowed_upstream_headers = list(Vec::new()))
  }))
  .contains(
    "HttpServiceValidationError.AuthorizationResponse: embedded message failed validation | \
     caused by AuthorizationResponseValidationError.AllowedUpstreamHeaders"
  ));
  assert!(error(|c| c.disallowed_headers = list(Vec::new()))
    .contains("ExtAuthzValidationError.DisallowedHeaders"));
  assert!(error(
    |c| c.allowed_headers = list(vec![pattern(MatchPattern::SafeRegex(with(
      |r: &mut RegexMatcher| r.regex = "(".to_string()
    )))])
  )
  .contains("("));
}

#[test]
fn status_on_error_outside_the_known_codes_is_403() {
  assert_eq!(error_code(0), 403);
  assert_eq!(error_code(99), 403);
  assert_eq!(error_code(100), 100);
  assert_eq!(error_code(511), 511);
  assert_eq!(error_code(512), 403);
  assert_eq!(error_code(-1), 403);
  let c = config(|c| c.status_on_error = Some(with(|s: &mut HttpStatus| s.code = 503))).unwrap();
  assert_eq!(c.status_on_error, 503);
  assert_eq!(config(|_| {}).unwrap().status_on_error, 403);
}

#[test]
fn route_configs_disable_or_change_the_check() {
  let disabled = route_config(|r| r.r#override = Some(Override::Disabled(true))).unwrap();
  assert!(disabled.downcast_ref::<PerRoute>().unwrap().disabled);
  let enabled = route_config(|r| r.r#override = Some(Override::Disabled(false))).unwrap();
  assert!(!enabled.downcast_ref::<PerRoute>().unwrap().disabled);
  assert_eq!(
    route_config(|_| {}).err().unwrap(),
    "Proto constraint validation failed (ExtAuthzPerRouteValidationError.Override: value is \
     required)"
  );
  assert_eq!(
    route_config(|r| {
      r.r#override = Some(Override::CheckSettings(with(|s: &mut CheckSettings| {
        s.disable_request_body_buffering = true;
        s.with_request_body = body(10, false);
      })))
    })
    .err()
    .unwrap(),
    "Invalid configuration for check_settings. Only one of disable_request_body_buffering or \
     with_request_body can be set."
  );
  assert!(route_config(|r| {
    r.r#override = Some(Override::CheckSettings(with(|s: &mut CheckSettings| {
      s.with_request_body = body(0, false);
    })))
  })
  .err()
  .unwrap()
  .contains(
    "ExtAuthzPerRouteValidationError.CheckSettings: embedded message failed validation | caused \
     by CheckSettingsValidationError.WithRequestBody"
  ));
  assert_eq!(
    route_config(|r| {
      r.r#override = Some(Override::CheckSettings(with(|s: &mut CheckSettings| {
        s.service_override = Some(ServiceOverride::GrpcService(GrpcService::default()));
      })))
    })
    .err()
    .unwrap(),
    "Proto constraint validation failed (ExtAuthzPerRouteValidationError.CheckSettings: embedded \
     message failed validation | caused by CheckSettingsValidationError.GrpcService: embedded \
     message failed validation | caused by GrpcServiceValidationError.TargetSpecifier: value is \
     required)"
  );
  assert!(route_config(|r| {
    r.r#override = Some(Override::CheckSettings(with(|s: &mut CheckSettings| {
      s.service_override = Some(ServiceOverride::HttpService(service(|s| {
        s.server_uri.as_mut().unwrap().timeout = None
      })));
    })))
  })
  .err()
  .unwrap()
  .contains("CheckSettingsValidationError.HttpService"));
  assert_eq!(
    route_config(|r| {
      r.r#override = Some(Override::CheckSettings(with(|s: &mut CheckSettings| {
        s.service_override = Some(ServiceOverride::HttpService(service(|s| {
          s.path_prefix = "x".to_string()
        })));
      })))
    })
    .err()
    .unwrap(),
    "path_prefix should start with \"/\"."
  );
}

#[test]
fn requests_without_a_route_or_on_disabled_routes_go_unchecked() {
  let mut f = filter(|_| {});
  let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
  assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
  let mut cb = get();
  set_route(
    &mut cb,
    route(PerRoute {
      disabled: true,
      ..PerRoute::default()
    }),
  );
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert!(cb.callouts.is_empty());
}

#[test]
fn asks_the_service_with_the_allowed_request_headers() {
  let mut f = filter(|c| with_service(c, |s| s.path_prefix = "/authz".to_string()));
  let mut cb = stream(&[
    (":method", "GET"),
    (":path", "/a?b"),
    (":authority", "host"),
    ("authorization", "token"),
    ("x-other", "o"),
  ]);
  assert_eq!(
    f.on_request_headers(&mut cb, true),
    HeadersStatus::StopAllIterationAndWatermark
  );
  assert_eq!(cb.callouts.len(), 1);
  let c = &cb.callouts[0];
  assert_eq!(c.cluster, "authz");
  assert_eq!(c.timeout_ms, 300);
  assert!(c.skip_xff);
  assert!(c.body.is_empty());
  assert_eq!(
    pairs(&c.headers),
    expect(&[
      (":method", "GET"),
      (":path", "/authz/a?b"),
      (":authority", "host"),
      ("content-length", "0"),
      ("authorization", "token"),
    ])
  );
  assert_eq!(cb.continued, 0);
}

#[test]
fn allowed_headers_are_merged_and_sanitized_unless_raw() {
  let configure = |raw: bool| {
    move |c: &mut ExtAuthz| {
      c.allowed_headers = list(vec![prefix("x-"), exact("content-length")]);
      c.disallowed_headers = exacts(&["x-secret"]);
      c.encode_raw_headers = raw;
    }
  };
  let mut cb = get();
  let h = cb.request_headers.as_mut().unwrap();
  h.add(b"x-a", b"1");
  h.add(b"x-secret", b"s");
  h.add(b"x-a", b"\xff2\xc3");
  h.add(b"content-length", b"9");
  h.add(b"x-envoy-auth-partial-body", b"true");
  let mut raw_cb = FakeCallbacks {
    request_headers: cb.request_headers.clone(),
    route_metadata: cb.route_metadata.clone(),
    ..FakeCallbacks::default()
  };
  filter(configure(false)).on_request_headers(&mut cb, true);
  assert_eq!(
    cb.callouts[0].headers,
    [
      (b":method".to_vec(), b"GET".to_vec()),
      (b":path".to_vec(), b"/a?b".to_vec()),
      (b":authority".to_vec(), b"host".to_vec()),
      (b"content-length".to_vec(), b"0".to_vec()),
      (b"x-a".to_vec(), b"1,!2!".to_vec()),
    ]
  );
  filter(configure(true)).on_request_headers(&mut raw_cb, true);
  assert_eq!(
    raw_cb.callouts[0].headers[4 ..],
    [
      (b"x-a".to_vec(), b"1".to_vec()),
      (b"x-a".to_vec(), b"\xff2\xc3".to_vec()),
    ]
  );
}

#[test]
fn sanitizes_invalid_utf8_like_envoy() {
  assert_eq!(sanitize_utf8(b"ok"), b"ok");
  assert_eq!(sanitize_utf8(b"\xff\xfe"), b"!!");
  assert_eq!(sanitize_utf8(b"\xc3\xa9\xe2\x82"), "é!!".as_bytes());
  assert_eq!(sanitize_utf8(b""), b"");
}

#[test]
fn the_service_path_can_be_overridden_and_headers_added() {
  let mut f = filter(|c| {
    with_service(c, |s| {
      s.path_override = "/check".to_string();
      s.authorization_request = Some(with(|r: &mut AuthorizationRequest| {
        r.headers_to_add = vec![
          with(|h: &mut HeaderValue| {
            h.key = "x-from".to_string();
            h.value = "%REQ(x-in)%".to_string();
          }),
          with(|h: &mut HeaderValue| {
            h.key = "x-authz".to_string();
            h.value = "1".to_string();
          }),
        ];
      }));
    })
  });
  let mut cb = get();
  cb.request_headers.as_mut().unwrap().add(b"x-in", b"v");
  f.on_request_headers(&mut cb, true);
  assert_eq!(
    pairs(&cb.callouts[0].headers),
    expect(&[
      (":method", "GET"),
      (":path", "/check"),
      (":authority", "host"),
      ("content-length", "0"),
      ("x-from", "v"),
      ("x-authz", "1"),
    ])
  );
}

#[test]
fn buffers_the_whole_body_up_to_the_limit() {
  let mut f = filter(|c| c.with_request_body = body(4, false));
  let mut cb = get();
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.buffer_limit, Some(4));
  cb.received = Some(b"ab".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndBuffer
  );
  assert!(cb.callouts.is_empty());
  cb.buffered = Some(b"ab".to_vec());
  cb.received = Some(b"cd".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, true),
    DataStatus::StopIterationAndWatermark
  );
  let c = &cb.callouts[0];
  assert_eq!(c.body, b"abcd");
  assert_eq!(c.headers[3], (b"content-length".to_vec(), b"4".to_vec()));
  assert_eq!(
    c.headers.last().unwrap(),
    &(PARTIAL_BODY.to_vec(), b"false".to_vec())
  );
}

#[test]
fn partial_messages_send_the_first_bytes_once_the_buffer_is_full() {
  let mut f = filter(|c| c.with_request_body = body(3, true));
  let mut cb = get();
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.buffer_limit, None);
  cb.received = Some(b"ab".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndBuffer
  );
  cb.buffered = Some(b"ab".to_vec());
  cb.received = Some(b"cdef".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndWatermark
  );
  assert_eq!(cb.callouts[0].body, b"abc");
  assert_eq!(
    cb.callouts[0].headers.last().unwrap(),
    &(PARTIAL_BODY.to_vec(), b"true".to_vec())
  );
  assert_eq!(
    f.on_request_body(&mut cb, true),
    DataStatus::StopIterationAndWatermark
  );
  assert_eq!(cb.callouts.len(), 1);
}

#[test]
fn a_received_buffered_body_is_the_whole_body() {
  let mut f = filter(|c| c.with_request_body = body(10, false));
  let mut cb = get();
  f.on_request_headers(&mut cb, false);
  cb.buffered = Some(b"stale".to_vec());
  cb.received = Some(b"all".to_vec());
  cb.received_buffered = true;
  f.on_request_body(&mut cb, true);
  assert_eq!(cb.callouts[0].body, b"all");
}

#[test]
fn ends_of_stream_and_upgrades_are_not_buffered() {
  let mut f = filter(|c| c.with_request_body = body(4, false));
  let mut cb = get();
  f.on_request_headers(&mut cb, true);
  assert!(cb.callouts[0].body.is_empty());
  assert!(!cb.callouts[0]
    .headers
    .iter()
    .any(|(k, _)| k == PARTIAL_BODY));
  for upgrade in [
    &[
      (":method", "GET"),
      ("connection", "upgrade"),
      ("upgrade", "websocket"),
    ][..],
    &[(":method", "CONNECT"), (":protocol", "websocket")],
  ] {
    let mut f = filter(|c| c.with_request_body = body(4, false));
    let mut cb = stream(upgrade);
    cb.request_headers.as_mut().unwrap().add(b":path", b"/");
    assert_eq!(
      f.on_request_headers(&mut cb, false),
      HeadersStatus::StopAllIterationAndWatermark,
      "{upgrade:?}"
    );
    assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
  }
  let mut f = filter(|c| c.with_request_body = body(4, false));
  let mut cb = stream(&[(":method", "CONNECT"), (":protocol", "bytestream")]);
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
}

#[test]
fn routes_change_the_body_settings() {
  let mut f = filter(|_| {});
  let mut cb = get();
  set_route(
    &mut cb,
    check_settings(|s| s.with_request_body = body(2, true)),
  );
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  cb.received = Some(b"abc".to_vec());
  f.on_request_body(&mut cb, false);
  assert_eq!(cb.callouts[0].body, b"ab");
  let mut f = filter(|c| c.with_request_body = body(4, false));
  let mut cb = get();
  set_route(
    &mut cb,
    check_settings(|s| s.disable_request_body_buffering = true),
  );
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopAllIterationAndWatermark
  );
  assert!(cb.callouts[0].body.is_empty());
  assert!(cb.callouts[0]
    .headers
    .iter()
    .all(|(k, _)| k != PARTIAL_BODY));
}

#[test]
fn trailers_end_the_buffering() {
  let mut f = filter(|c| c.with_request_body = body(10, false));
  let mut cb = get();
  f.on_request_headers(&mut cb, false);
  cb.received = Some(b"ab".to_vec());
  f.on_request_body(&mut cb, false);
  cb.buffered = Some(b"ab".to_vec());
  assert_eq!(
    f.on_request_trailers(&mut cb),
    TrailersStatus::StopIteration
  );
  assert_eq!(cb.callouts[0].body, b"ab");
  assert_eq!(
    f.on_request_trailers(&mut cb),
    TrailersStatus::StopIteration
  );
  assert_eq!(cb.callouts.len(), 1);
  f.on_http_callout_done(&mut cb, 1, answer(&[(":status", "200")], ""));
  assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
}

#[test]
fn routes_can_ask_another_service() {
  let mut f = filter(|_| {});
  let mut cb = get();
  set_route(
    &mut cb,
    check_settings(|s| {
      s.service_override = Some(ServiceOverride::HttpService(service(|s| {
        s.server_uri = Some(uri("other"));
        s.path_prefix = "/o".to_string();
        s.authorization_response = response(|r| r.allowed_upstream_headers = exacts(&["x-o"]));
      })));
    }),
  );
  check(
    &mut f,
    &mut cb,
    answer(&[(":status", "200"), ("x-o", "1")], ""),
  );
  assert_eq!(cb.callouts[0].cluster, "other");
  assert_eq!(cb.callouts[0].headers[1].1, b"/o/a?b");
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"x-o"),
    Some(&b"1"[..])
  );
  let mut cb = get();
  let less_specific = check_settings(|s| {
    s.service_override = Some(ServiceOverride::HttpService(service(|s| {
      s.server_uri = Some(uri("other"))
    })));
  });
  let most_specific = check_settings(|_| {});
  cb.route = Some(most_specific.clone());
  cb.routes = vec![less_specific, most_specific];
  filter(|_| {}).on_request_headers(&mut cb, true);
  assert_eq!(cb.callouts[0].cluster, "authz");
}

#[test]
fn allowed_requests_take_the_service_headers() {
  let mut f = filter(|c| {
    with_service(c, |s| {
      s.authorization_response = response(|r| {
        r.allowed_upstream_headers = exacts(&["x-set", "host"]);
        r.allowed_upstream_headers_to_append = exacts(&["x-add"]);
        r.allowed_client_headers_on_success = exacts(&["x-client"]);
        r.dynamic_metadata_from_headers = exacts(&["x-meta"]);
      })
    })
  });
  let mut cb = get();
  let h = cb.request_headers.as_mut().unwrap();
  h.add(b"x-set", b"old");
  h.add(b"x-add", b"old");
  h.add(b"x-gone", b"1");
  h.add(b"x-gone2", b"1");
  h.add(b"x-kept", b"1");
  cb.now_ns = 1_000_000_000;
  f.on_request_headers(&mut cb, true);
  cb.now_ns = 1_007_500_000;
  f.on_http_callout_done(
    &mut cb,
    1,
    answer(
      &[
        (":status", "200"),
        ("x-set", "new"),
        ("host", "elsewhere"),
        ("x-add", "more"),
        ("x-client", "c"),
        ("x-meta", "m"),
        ("x-envoy-auth-headers-to-remove", " x-gone , ,:path"),
        ("x-envoy-auth-headers-to-remove", "x-gone2"),
      ],
      "ignored",
    ),
  );
  assert_eq!(
    request_headers(&cb),
    expect(&[
      (":method", "GET"),
      (":path", "/a?b"),
      (":authority", "host"),
      ("x-add", "old"),
      ("x-kept", "1"),
      ("x-set", "new"),
      ("host", "elsewhere"),
      ("x-add", "more"),
    ])
  );
  assert_eq!(cb.continued, 1);
  assert!(cb.replies.is_empty());
  let ns = &cb.dynamic_metadata.filter_metadata[METADATA_NAMESPACE];
  assert_eq!(
    ns.fields["x-meta"].kind,
    Some(Kind::StringValue("m".to_string()))
  );
  assert_eq!(
    ns.fields["ext_authz_duration"].kind,
    Some(Kind::NumberValue(7.0))
  );
  cb.response_headers = Some(HeaderMap::new());
  cb.response_headers
    .as_mut()
    .unwrap()
    .add(b":status", b"200");
  assert_eq!(
    f.on_response_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  assert_eq!(
    pairs(&cb.response_headers.as_ref().unwrap().pairs()),
    expect(&[(":status", "200"), ("x-client", "c")])
  );
  assert_eq!(cb.cleared_route_cache, 0);
}

#[test]
fn route_cache_is_cleared_by_listed_header_mutations() {
  let run = |clear_headers: &[&str], answer_headers: &[(&str, &str)]| {
    let mut f = filter(|c| {
      c.clear_route_cache = true;
      c.clear_route_cache_headers = clear_headers.iter().map(|h| h.to_string()).collect();
      with_service(c, |s| {
        s.authorization_response = response(|r| {
          r.allowed_upstream_headers = exacts(&["x-route"]);
          r.allowed_upstream_headers_to_append = exacts(&["x-add"]);
        })
      })
    });
    let mut cb = get();
    let mut headers = vec![(":status", "200")];
    headers.extend_from_slice(answer_headers);
    check(&mut f, &mut cb, answer(&headers, ""));
    cb.cleared_route_cache
  };
  assert_eq!(run(&[], &[]), 0);
  assert_eq!(run(&[], &[("x-add", "1")]), 0);
  assert_eq!(run(&[], &[("x-route", "1")]), 1);
  assert_eq!(run(&["X-Route"], &[("x-route", "1")]), 1);
  assert_eq!(run(&["x-other"], &[("x-route", "1")]), 0);
  assert_eq!(
    run(&["x-gone"], &[("x-envoy-auth-headers-to-remove", "X-Gone")]),
    1
  );
  assert_eq!(run(&[], &[("x-envoy-auth-headers-to-remove", "x-gone")]), 1);
  let mut f = filter(|c| {
    with_service(c, |s| {
      s.authorization_response = response(|r| r.allowed_upstream_headers = exacts(&["x-route"]))
    })
  });
  let mut cb = get();
  check(
    &mut f,
    &mut cb,
    answer(&[(":status", "200"), ("x-route", "1")], ""),
  );
  assert_eq!(cb.cleared_route_cache, 0);
}

fn rules(f: impl FnOnce(&mut HeaderMutationRules)) -> Option<HeaderMutationRules> {
  Some(with(f))
}

/// The request headers once the service allowed the request with `answer_headers`, all of which
/// but `:status` it may set, or the reply.
fn mutate(
  f: impl FnOnce(&mut ExtAuthz),
  answer_headers: &[(&str, &str)],
) -> Result<Vec<(String, String)>, LocalReply> {
  let mut f = filter(|c| {
    with_service(c, |s| {
      s.authorization_response = response(|r| {
        r.allowed_upstream_headers = list(vec![pattern(MatchPattern::SafeRegex(with(
          |m: &mut RegexMatcher| m.regex = "[^:].*|:(method|path|authority|scheme)".to_string(),
        )))]);
        r.allowed_client_headers_on_success = exacts(&["x-client"]);
      })
    });
    f(c)
  });
  let mut cb = get();
  let mut headers = vec![(":status", "200")];
  headers.extend_from_slice(answer_headers);
  check(&mut f, &mut cb, answer(&headers, ""));
  match cb.replies.pop() {
    Some(r) => {
      assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
      assert_eq!(cb.continued, 0);
      Err(r)
    },
    None => Ok(request_headers(&cb)),
  }
}

fn invalid_mutation() -> LocalReply {
  LocalReply {
    status: 500,
    details: INVALID.to_string(),
    ..LocalReply::default()
  }
}

#[test]
fn mutation_rules_decide_which_headers_change() {
  let plain = &[
    (":method", "GET"),
    (":path", "/a?b"),
    (":authority", "host"),
  ];
  let with_plain = |extra: &[(&str, &str)]| {
    let mut h = expect(plain);
    h.extend(expect(extra));
    h
  };
  assert_eq!(
    mutate(|_| {}, &[("x-envoy-a", "1"), (":method", "POST")]),
    Ok(expect(&[
      (":path", "/a?b"),
      (":authority", "host"),
      (":method", "POST"),
      ("x-envoy-a", "1"),
    ]))
  );
  let r = |c: &mut ExtAuthz| c.decoder_header_mutation_rules = rules(|_| {});
  assert_eq!(
    mutate(
      r,
      &[
        ("x-envoy-a", "1"),
        (":method", "POST"),
        ("host", "h"),
        (":scheme", "https"),
        ("x-ok", "1"),
        ("x-envoy-auth-headers-to-remove", ":path,x-ok"),
      ]
    ),
    Ok(with_plain(&[])),
  );
  let r = |c: &mut ExtAuthz| {
    c.decoder_header_mutation_rules = rules(|r| {
      r.allow_all_routing = Some(yes());
      r.allow_envoy = Some(yes());
    })
  };
  assert_eq!(
    mutate(
      r,
      &[("x-envoy-a", "1"), (":authority", "h"), (":scheme", "ftp")]
    ),
    Ok(expect(&[
      (":method", "GET"),
      (":path", "/a?b"),
      (":authority", "h"),
      ("x-envoy-a", "1"),
    ]))
  );
  let r = |c: &mut ExtAuthz| {
    c.decoder_header_mutation_rules = rules(|r| {
      r.disallow_system = Some(yes());
      r.disallow_expression = Some(with(|m: &mut RegexMatcher| m.regex = "x-no.*".to_string()));
      r.allow_expression = Some(with(|m: &mut RegexMatcher| {
        m.regex = "x-(no|yes)".to_string()
      }));
    })
  };
  assert_eq!(
    mutate(
      r,
      &[
        (":path", "/b"),
        ("x-no", "1"),
        ("x-yes", "1"),
        ("x-maybe", "1")
      ]
    ),
    Ok(with_plain(&[("x-yes", "1"), ("x-maybe", "1")]))
  );
  let r = |c: &mut ExtAuthz| {
    c.decoder_header_mutation_rules = rules(|r| {
      r.disallow_all = Some(yes());
      r.allow_expression = Some(with(|m: &mut RegexMatcher| m.regex = "x-yes".to_string()));
    })
  };
  assert_eq!(
    mutate(r, &[("x-maybe", "1"), ("x-yes", "1")]),
    Ok(with_plain(&[("x-yes", "1")]))
  );
  let r = |c: &mut ExtAuthz| {
    c.decoder_header_mutation_rules = rules(|r| {
      r.disallow_is_error = Some(yes());
    })
  };
  assert_eq!(
    mutate(r, &[("x-ok", "1"), ("x-envoy-a", "1")]),
    Err(invalid_mutation())
  );
  assert_eq!(
    mutate(r, &[("x-envoy-auth-headers-to-remove", "x-envoy-a")]),
    Err(invalid_mutation())
  );
}

#[test]
fn mutation_rules_check_values() {
  let r = |c: &mut ExtAuthz| {
    c.decoder_header_mutation_rules = rules(|r| {
      r.allow_all_routing = Some(yes());
      r.disallow_is_error = Some(yes());
    })
  };
  for (k, v) in [(":authority", "a b"), ("host", "a\"b"), (":scheme", "ftp")] {
    assert_eq!(mutate(r, &[(k, v)]), Err(invalid_mutation()), "{k}: {v}");
  }
  for (k, v) in [(":authority", "user@a:80"), (":scheme", "HTTPS")] {
    assert!(mutate(r, &[(k, v)]).is_ok(), "{k}: {v}");
  }
  assert!(MutationRules::valid_value(b":status", b"200"));
  assert!(!MutationRules::valid_value(b":status", b"199"));
  assert!(!MutationRules::valid_value(b":status", b"x"));
  assert!(MutationRules::valid_value(b":path", b"\x01"));
  assert!(MutationRules::valid_value(b"x", b"a\tb\x80"));
  assert!(!MutationRules::valid_value(b"x", b"a\x7f"));
  assert!(!MutationRules::valid_value(b"x", b"a\x01"));
}

#[test]
fn validated_mutations_reject_invalid_headers() {
  let v = |c: &mut ExtAuthz| c.validate_mutations = true;
  let mut f = filter(|c| {
    v(c);
    with_service(c, |s| {
      s.authorization_response = response(|r| r.allowed_upstream_headers = list(vec![prefix("")]))
    })
  });
  let mut cb = get();
  let mut h = HeaderMap::new();
  h.add(b":status", b"200");
  h.add(b"x-bad", b"a\x01");
  check(
    &mut f,
    &mut cb,
    HttpCalloutResult::Success {
      headers: h,
      body: Vec::new(),
    },
  );
  assert_eq!(cb.replies, [invalid_mutation()]);
  assert_eq!(
    mutate(v, &[("x-envoy-auth-headers-to-remove", "x bad,x-ok,:path")]),
    Ok(expect(&[
      (":method", "GET"),
      (":path", "/a?b"),
      (":authority", "host"),
    ]))
  );
  assert_eq!(mutate(v, &[("x-client", "a\x7f")]), Err(invalid_mutation()));
  assert!(mutate(|_| {}, &[("x-client", "a\x7f")]).is_ok());
}

#[test]
fn header_names_are_valid_tokens() {
  assert!(name_is_valid(b"x-a"));
  assert!(name_is_valid(b":path"));
  assert!(name_is_valid(b"X~!#$%&'*+-.^_`|"));
  assert!(!name_is_valid(b":"));
  assert!(!name_is_valid(b"a b"));
  assert!(!name_is_valid(b"a:b"));
  assert!(!name_is_valid(b"a\"b"));
  assert!(name_is_valid(b""));
}

#[test]
fn denials_answer_with_the_service_response() {
  let mut f = filter(|c| {
    c.max_denied_response_body_bytes = 4;
    with_service(c, |s| {
      s.authorization_response = response(|r| {
        r.allowed_client_headers = exacts(&["x-reason"]);
        r.dynamic_metadata_from_headers = exacts(&["x-meta"]);
      })
    })
  });
  let mut cb = get();
  check(
    &mut f,
    &mut cb,
    answer(
      &[
        (":status", "401"),
        ("x-reason", "r"),
        ("x-meta", "m"),
        ("www-authenticate", "Basic"),
        ("x-other", "o"),
        ("x-envoy-auth-headers-to-remove", "x-other"),
      ],
      "denied!",
    ),
  );
  assert_eq!(cb.replies.len(), 1);
  let r = &cb.replies[0];
  assert_eq!(r.status, 401);
  assert_eq!(r.body, b"deni");
  assert_eq!(r.details, DENIED);
  assert_eq!(
    pairs(&r.headers),
    expect(&[
      (":status", "401"),
      ("x-reason", "r"),
      ("www-authenticate", "Basic")
    ])
  );
  assert_eq!(
    r.remove_headers,
    [&b":status"[..], b"x-reason", b"www-authenticate"]
  );
  assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
  assert_eq!(cb.charged, [("backend".to_string(), 401)]);
  assert_eq!(cb.continued, 0);
  let ns = &cb.dynamic_metadata.filter_metadata[METADATA_NAMESPACE];
  assert!(ns.fields.contains_key("x-meta"));
  assert!(!ns.fields.contains_key("ext_authz_duration"));
  assert_eq!(cb.request_headers.as_ref().unwrap().len(), 3);
}

#[test]
fn denials_pass_all_but_the_authority_by_default() {
  let mut f = filter(|_| {});
  let mut cb = get();
  cb.cluster = None;
  check(
    &mut f,
    &mut cb,
    answer(
      &[(":status", "302"), (":authority", "a"), ("location", "/l")],
      "",
    ),
  );
  assert_eq!(
    pairs(&cb.replies[0].headers),
    expect(&[(":status", "302"), ("location", "/l")])
  );
  assert!(cb.charged.is_empty());
  let mut f = filter(|c| c.charge_cluster_response_stats = Some(no()));
  let mut cb = get();
  check(&mut f, &mut cb, answer(&[(":status", "403")], ""));
  assert!(cb.charged.is_empty());
  assert_eq!(cb.replies[0].status, 403);
}

#[test]
fn checks_are_counted_in_the_stats_of_the_requests_cluster() {
  let counted = |f: &dyn Fn(&mut ExtAuthz), cluster: bool, result: HttpCalloutResult| {
    let mut filter = filter(f);
    let mut cb = get();
    if !cluster {
      cb.cluster = None;
    }
    check(&mut filter, &mut cb, result);
    cb.counters_charged
      .iter()
      .map(|(cluster, name)| format!("{cluster}:{name}"))
      .collect::<Vec<_>>()
  };
  let ok = || answer(&[(":status", "200")], "");
  let denied = || answer(&[(":status", "403")], "");
  assert_eq!(counted(&|_| {}, true, ok()), ["backend:ext_authz.ok"]);
  assert_eq!(
    counted(&|_| {}, true, denied()),
    ["backend:ext_authz.denied"]
  );
  assert_eq!(
    counted(&|_| {}, true, HttpCalloutResult::Reset),
    ["backend:ext_authz.error"]
  );
  assert_eq!(
    counted(
      &|c| c.failure_mode_allow = true,
      true,
      HttpCalloutResult::Reset
    ),
    [
      "backend:ext_authz.error",
      "backend:ext_authz.failure_mode_allowed"
    ]
  );
  // The filter's prefix names them too.
  assert_eq!(
    counted(&|c| c.stat_prefix = "waf".to_string(), true, denied()),
    ["backend:ext_authz.waf.denied"]
  );
  // An answer that is rejected.
  let mut h = HeaderMap::new();
  h.add(b":status", b"403");
  h.add(b"x-bad", b"\x01");
  let invalid = HttpCalloutResult::Success {
    headers: h,
    body: Vec::new(),
  };
  assert_eq!(
    counted(&|c| c.validate_mutations = true, true, invalid),
    ["backend:ext_authz.denied", "backend:ext_authz.invalid"]
  );
  // A request that is not routed to a cluster has none to count in.
  assert!(counted(&|_| {}, false, ok()).is_empty());
  assert!(counted(&|_| {}, false, denied()).is_empty());
}

#[test]
fn validated_denials_reject_invalid_headers() {
  let mut f = filter(|c| c.validate_mutations = true);
  let mut cb = get();
  let mut h = HeaderMap::new();
  h.add(b":status", b"403");
  h.add(b"x-bad", b"\x01");
  check(
    &mut f,
    &mut cb,
    HttpCalloutResult::Success {
      headers: h,
      body: Vec::new(),
    },
  );
  assert_eq!(cb.replies, [invalid_mutation()]);
}

#[test]
fn errors_answer_with_status_on_error() {
  for result in [
    answer(&[(":status", "503"), ("x-a", "1")], "down"),
    HttpCalloutResult::Reset,
    HttpCalloutResult::ExceedResponseBufferLimit,
  ] {
    let mut f = filter(|c| c.status_on_error = Some(with(|s: &mut HttpStatus| s.code = 504)));
    let mut cb = get();
    check(&mut f, &mut cb, result);
    assert_eq!(
      cb.replies,
      [LocalReply {
        status: 504,
        details: ERROR.to_string(),
        ..LocalReply::default()
      }]
    );
    assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
    assert!(cb.charged.is_empty());
  }
}

#[test]
fn callout_failures_are_errors() {
  for e in [
    HttpCalloutError::ClusterNotFound,
    HttpCalloutError::CannotCreateRequest,
    HttpCalloutError::MissingRequiredHeaders,
  ] {
    let mut f = filter(|_| {});
    let mut cb = get();
    cb.callout_error = Some(e);
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopAllIterationAndWatermark
    );
    assert_eq!(cb.replies[0].status, 403);
    assert_eq!(cb.replies[0].details, ERROR);
  }
}

#[test]
fn failure_mode_allow_lets_errors_through() {
  let mut f = filter(|c| {
    c.failure_mode_allow = true;
    c.failure_mode_allow_header_add = true;
  });
  let mut cb = get();
  check(&mut f, &mut cb, HttpCalloutResult::Reset);
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued, 1);
  assert_eq!(
    cb.request_headers
      .as_ref()
      .unwrap()
      .get(FAILURE_MODE_ALLOWED),
    Some(&b"true"[..])
  );
  let mut f = filter(|c| c.failure_mode_allow = true);
  let mut cb = get();
  cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert_eq!(cb.continued, 0);
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .get(FAILURE_MODE_ALLOWED)
    .is_none());
}

#[test]
fn stale_or_unexpected_answers_are_ignored() {
  let mut f = filter(|_| {});
  let mut cb = get();
  f.on_http_callout_done(&mut cb, 1, HttpCalloutResult::Reset);
  assert!(cb.replies.is_empty());
  f.on_request_headers(&mut cb, true);
  f.on_http_callout_done(&mut cb, 2, HttpCalloutResult::Reset);
  assert!(cb.replies.is_empty());
  f.on_http_callout_done(&mut cb, 1, answer(&[(":status", "200")], ""));
  f.on_http_callout_done(&mut cb, 1, HttpCalloutResult::Reset);
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued, 1);
}

#[test]
fn shadow_mode_records_the_decision_and_lets_requests_through() {
  let shadowed = |result: HttpCalloutResult| {
    let mut f = filter(|c| c.shadow_mode = true);
    let mut cb = get();
    check(&mut f, &mut cb, result);
    assert!(cb.replies.is_empty());
    assert_eq!(cb.continued, 1);
    cb
  };
  let cb = shadowed(answer(&[(":status", "200")], ""));
  assert_eq!(shadow(&cb), r#"{"check_result":"OK","status_code":200}"#);
  let mut h = HeaderMap::new();
  h.add(b":status", b"403");
  h.add(b"x-r", b"\"q\"");
  h.add(b"x-raw", b"\xff");
  let cb = shadowed(HttpCalloutResult::Success {
    headers: h,
    body: b"no".to_vec(),
  });
  assert_eq!(
    shadow(&cb),
    r#"{"check_result":"DENIED","status_code":403,"response_headers":[{"key":":status","value":"403"},{"key":"x-r","value":"\"q\""},{"key":"x-raw","raw_value":"/w=="}]}"#
  );
  assert!(cb.flags.is_empty());
  assert_eq!(cb.charged, [("backend".to_string(), 403)]);
  let cb = shadowed(HttpCalloutResult::Reset);
  assert_eq!(shadow(&cb), r#"{"check_result":"ERROR","status_code":403}"#);
}

#[test]
fn disabled_filters_skip_the_check_or_deny() {
  let off = Some(with(|f: &mut RuntimeFractionalPercent| {
    f.default_value = Some(FractionalPercent::default());
    f.runtime_key = "authz.enabled".to_string();
  }));
  let deny = Some(with(|f: &mut RuntimeFeatureFlag| {
    f.default_value = Some(yes());
    f.runtime_key = "authz.deny".to_string();
  }));
  let mut f = filter(|c| c.filter_enabled = off.clone());
  let mut cb = get();
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert!(cb.callouts.is_empty());
  with_values(&[("authz.enabled", RuntimeValue::Int(100))], || {
    let mut cb = get();
    assert_eq!(
      filter(|c| c.filter_enabled = off.clone()).on_request_headers(&mut cb, true),
      HeadersStatus::StopAllIterationAndWatermark
    );
  });
  let mut f = filter(|c| {
    c.filter_enabled = off.clone();
    c.deny_at_disable = deny.clone();
    c.status_on_error = Some(with(|s: &mut HttpStatus| s.code = 429));
  });
  let mut cb = get();
  assert_eq!(
    f.on_request_headers(&mut cb, true),
    HeadersStatus::StopIteration
  );
  assert_eq!(
    cb.replies,
    [LocalReply {
      status: 429,
      details: ERROR.to_string(),
      ..LocalReply::default()
    }]
  );
  assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
  with_values(&[("authz.deny", RuntimeValue::Bool(false))], || {
    let mut cb = get();
    let mut f = filter(|c| {
      c.filter_enabled = off.clone();
      c.deny_at_disable = deny.clone();
    });
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert!(cb.replies.is_empty());
  });
  let mut f = filter(|c| {
    c.filter_enabled = off.clone();
    c.deny_at_disable = deny.clone();
    c.shadow_mode = true;
  });
  let mut cb = get();
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert!(cb.replies.is_empty());
  assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
  assert_eq!(
    shadow(&cb),
    r#"{"check_result":"DENIED","status_code":403}"#
  );
}

#[test]
fn metadata_can_enable_the_filter() {
  let matcher = Some(with(|m: &mut MetadataMatcherProto| {
    m.filter = "f".to_string();
    m.path = vec![with(
      |s: &mut envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::PathSegment| {
        s.segment = Some(
          envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::path_segment::Segment::Key(
            "on".to_string(),
          ),
        )
      },
    )];
    m.value = Some(with(|v: &mut ValueMatcher| {
      v.match_pattern = Some(
        envoy_types::pb::envoy::r#type::matcher::v3::value_matcher::MatchPattern::PresentMatch(
          true,
        ),
      )
    }));
  }));
  let mut cb = get();
  filter(|c| c.filter_enabled_metadata = matcher.clone()).on_request_headers(&mut cb, true);
  assert!(cb.callouts.is_empty());
  let mut cb = get();
  metadata::set(&mut cb.dynamic_metadata, "f", "on", Kind::BoolValue(true));
  filter(|c| c.filter_enabled_metadata = matcher.clone()).on_request_headers(&mut cb, true);
  assert_eq!(cb.callouts.len(), 1);
}

#[test]
fn metadata_ingestion_can_be_disabled() {
  let mut f = filter(|c| {
    c.enable_dynamic_metadata_ingestion = Some(no());
    with_service(c, |s| {
      s.authorization_response = response(|r| r.dynamic_metadata_from_headers = exacts(&["x-m"]))
    })
  });
  let mut cb = get();
  check(
    &mut f,
    &mut cb,
    answer(&[(":status", "200"), ("x-m", "1")], ""),
  );
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  assert_eq!(cb.continued, 1);
}

#[test]
fn counts_decisions() {
  let ctx = FactoryContext {
    local_cluster: "",
    stat_prefix: "ingress",
    filter_name: "authz",
  };
  let mut env = FakeConfigEnv::default();
  let mut conn = FakeConnection::default();
  let configs: Vec<Arc<Config>> = scoped(&mut env, || {
    let encode_with =
      |f: &dyn Fn(&mut ExtAuthz)| Arc::new(Config::new(&ctx, &encode(|c| f(c))).unwrap());
    vec![
      encode_with(&|c| c.stat_prefix = "s".to_string()),
      encode_with(&|c| c.failure_mode_allow = true),
      encode_with(&|c| c.shadow_mode = true),
      encode_with(&|c| {
        c.enable_dynamic_metadata_ingestion = Some(no());
        c.validate_mutations = true;
        with_service(c, |s| {
          s.authorization_response = response(|r| {
            r.dynamic_metadata_from_headers = exacts(&["x-m"]);
            r.allowed_upstream_headers = exacts(&["x-bad"]);
          })
        })
      }),
      encode_with(&|c| {
        c.filter_enabled = Some(with(|f: &mut RuntimeFractionalPercent| {
          f.default_value = Some(FractionalPercent::default())
        }))
      }),
    ]
  });
  crate::downstream::scoped(&mut conn, || {
    let run = |config: &Arc<Config>, result: HttpCalloutResult| {
      let mut f = Filter::new(config.clone());
      let mut cb = get();
      if f.on_request_headers(&mut cb, true) != HeadersStatus::Continue {
        f.on_http_callout_done(&mut cb, 1, result);
      }
    };
    run(&configs[0], answer(&[(":status", "200")], ""));
    run(&configs[0], answer(&[(":status", "403")], ""));
    run(&configs[1], HttpCalloutResult::Reset);
    run(&configs[2], answer(&[(":status", "403")], ""));
    run(&configs[2], HttpCalloutResult::Reset);
    run(
      &configs[3],
      answer(&[(":status", "200"), ("x-m", "1"), ("x-bad", "\x01")], ""),
    );
    run(&configs[4], HttpCalloutResult::Reset);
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
      ("http.ingress.ext_authz.s.ok", Update::Increment(1)),
      ("http.ingress.ext_authz.s.denied", Update::Increment(1)),
      ("http.ingress.ext_authz.error", Update::Increment(1)),
      (
        "http.ingress.ext_authz.failure_mode_allowed",
        Update::Increment(1)
      ),
      ("http.ingress.ext_authz.denied", Update::Increment(1)),
      ("http.ingress.ext_authz.shadow_denied", Update::Increment(1)),
      ("http.ingress.ext_authz.error", Update::Increment(1)),
      ("http.ingress.ext_authz.shadow_error", Update::Increment(1)),
      (
        "http.ingress.ext_authz.ignored_dynamic_metadata",
        Update::Increment(1)
      ),
      ("http.ingress.ext_authz.invalid", Update::Increment(1)),
      ("http.ingress.ext_authz.disabled", Update::Increment(1)),
    ]
  );
  for name in [
    "http.ingress.ext_authz.s.filter_state_name_collision",
    "http.ingress.ext_authz.s.omitted_response_headers",
    "http.ingress.ext_authz.s.request_header_limits_reached",
    "http.ingress.ext_authz.s.response_header_limits_reached",
  ] {
    assert!(env.defined.iter().any(|(_, n)| n == name), "{name}");
  }
}

#[test]
fn registers_with_the_filters() {
  let filter = crate::filters::HttpFilter {
    name: "authz".to_string(),
    type_url: TYPE_URL.to_string(),
    config: encode(|_| {}),
    is_optional: false,
    disabled: false,
  };
  assert!(crate::filters::new_factory(&ctx(), &filter)
    .unwrap()
    .is_some());
  let route = crate::filters::new_route_config(
    "envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
    &with(|r: &mut ExtAuthzPerRoute| r.r#override = Some(Override::Disabled(true))).encode_to_vec(),
  );
  assert!(route.unwrap().is_ok());
}

#[test]
fn only_200_allows_and_only_5xx_fails() {
  let run = |status: &str| {
    let mut f = filter(|_| {});
    let mut cb = get();
    check(&mut f, &mut cb, answer(&[(":status", status)], ""));
    (
      cb.continued,
      cb.replies.pop().map(|r| (r.status, r.details)),
    )
  };
  assert_eq!(run("200"), (1, None));
  assert_eq!(run("201"), (0, Some((201, DENIED.to_string()))));
  assert_eq!(run("499"), (0, Some((499, DENIED.to_string()))));
  assert_eq!(run("500"), (0, Some((403, ERROR.to_string()))));
  assert_eq!(run("599"), (0, Some((403, ERROR.to_string()))));
  assert_eq!(run("600"), (0, Some((600, DENIED.to_string()))));
}

#[test]
fn empty_names_to_remove_are_no_mutation() {
  let mut f = filter(|c| c.clear_route_cache = true);
  let mut cb = get();
  check(
    &mut f,
    &mut cb,
    answer(
      &[
        (":status", "200"),
        ("x-envoy-auth-headers-to-remove", " , ,"),
      ],
      "",
    ),
  );
  assert_eq!(cb.cleared_route_cache, 0);
  assert_eq!(cb.continued, 1);
}

#[test]
fn host_and_pseudo_headers_are_never_removed() {
  let run = |f: &dyn Fn(&mut ExtAuthz)| {
    let mut filter = filter(f);
    let mut cb = get();
    cb.request_headers.as_mut().unwrap().add(b"host", b"h");
    check(
      &mut filter,
      &mut cb,
      answer(
        &[
          (":status", "200"),
          ("x-envoy-auth-headers-to-remove", "host,:authority"),
        ],
        "",
      ),
    );
    request_headers(&cb)
  };
  let all = expect(&[
    (":method", "GET"),
    (":path", "/a?b"),
    (":authority", "host"),
    ("host", "h"),
  ]);
  assert_eq!(run(&|_| {}), all);
  assert_eq!(
    run(&|c| { c.decoder_header_mutation_rules = rules(|r| r.allow_all_routing = Some(yes())) }),
    all
  );
}

#[test]
fn shadow_denials_without_a_status_leave_it_out() {
  let mut f = filter(|c| c.shadow_mode = true);
  let mut cb = get();
  check(&mut f, &mut cb, answer(&[("x-r", "1")], ""));
  assert_eq!(
    shadow(&cb),
    r#"{"check_result":"DENIED","response_headers":[{"key":"x-r","value":"1"}]}"#
  );
}

#[test]
fn a_buffer_exactly_full_is_full() {
  let mut f = filter(|c| c.with_request_body = body(4, true));
  let mut cb = get();
  f.on_request_headers(&mut cb, false);
  cb.buffered = Some(b"ab".to_vec());
  cb.received = Some(b"c".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndBuffer
  );
  cb.buffered = Some(b"abc".to_vec());
  cb.received = Some(b"d".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndWatermark
  );
  assert_eq!(cb.callouts[0].body, b"abcd");
  assert_eq!(
    cb.callouts[0].headers.last().unwrap(),
    &(PARTIAL_BODY.to_vec(), b"false".to_vec())
  );
}

mod grpc;

#[test]
fn http_checks_have_a_span_that_is_not_sampled_unless_client_spans_are_emitted() {
  use crate::filter::CalloutSpan;
  let span = |f: &mut Filter, cb: &mut FakeCallbacks| {
    f.on_request_headers(cb, true);
    cb.callouts[0].span.clone().unwrap()
  };
  let named = |sampled| CalloutSpan {
    name: "async authz egress".to_string(),
    sampled,
    ext_authz: true,
  };
  assert_eq!(span(&mut filter(|_| {}), &mut get()), named(None));
  let quiet = |c: &mut ExtAuthz| c.emit_client_span = Some(no());
  assert_eq!(span(&mut filter(quiet), &mut get()), named(Some(false)));
  // The most specific route that says so decides.
  let mut cb = get();
  set_route(
    &mut cb,
    check_settings(|s| s.emit_client_span = Some(yes())),
  );
  assert_eq!(span(&mut filter(quiet), &mut cb), named(None));
  let mut cb = get();
  cb.routes = vec![
    check_settings(|s| s.emit_client_span = Some(no())),
    check_settings(|_| {}),
  ];
  cb.route = cb.routes.last().cloned();
  assert_eq!(span(&mut filter(|_| {}), &mut cb), named(Some(false)));
}
