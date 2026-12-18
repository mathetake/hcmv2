use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filter::Resume;
use crate::filters::testing::{FakeCallbacks, FakeTimers};
use crate::metrics::{Kind, Update};
use crate::with;
use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutationRules;
use envoy_types::pb::envoy::config::core::v3::grpc_service::{
  EnvoyGrpc,
  GoogleGrpc,
  TargetSpecifier,
};
use envoy_types::pb::envoy::config::core::v3::{
  HeaderMap as ProtoHeaderMap,
  HeaderValueOption,
  HttpService,
  TypedExtensionConfig,
};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::{
  ExtProcHttpService,
  ExtProcOverrides,
  HeaderForwardingRules,
};
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{ListStringMatcher, StringMatcher};
use envoy_types::pb::envoy::service::ext_proc::v3::{
  BodyResponse,
  GrpcStatus,
  StreamedImmediateResponse,
};
use envoy_types::pb::google::protobuf::value::Kind as ValueKind;
use envoy_types::pb::google::protobuf::{Any, BoolValue, Struct, UInt32Value, Value};

const CTX: FactoryContext = FactoryContext {
  local_cluster: "",
  stat_prefix: "in",
  filter_name: "ext_proc",
};

fn grpc_service(cluster: &str) -> GrpcService {
  with(|s: &mut GrpcService| {
    s.target_specifier = Some(TargetSpecifier::EnvoyGrpc(with(|t: &mut EnvoyGrpc| {
      t.cluster_name = cluster.to_string()
    })));
  })
}

fn config(f: impl FnOnce(&mut ExternalProcessor)) -> ExternalProcessor {
  let mut c = with(|c: &mut ExternalProcessor| c.grpc_service = Some(grpc_service("ext")));
  f(&mut c);
  c
}

fn error(f: impl FnOnce(&mut ExternalProcessor)) -> String {
  Config::new(&CTX, &config(f).encode_to_vec()).err().unwrap()
}

fn mode(f: impl FnOnce(&mut ProcessingMode)) -> Option<ProcessingMode> {
  Some(with(f))
}

/// A gRPC service's `initial_metadata` entry, whose `value` is a format.
fn md(key: &str, value: &str) -> HeaderValue {
  with(|h: &mut HeaderValue| {
    h.key = key.to_string();
    h.value = value.to_string();
  })
}

fn header_value(key: &str, value: &str) -> HeaderValue {
  with(|h: &mut HeaderValue| {
    h.key = key.to_string();
    h.raw_value = value.as_bytes().to_vec();
  })
}

/// A header to set, with the deprecated `append` if any.
fn set(key: &str, value: &str, append: Option<bool>) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| {
    o.header = Some(header_value(key, value));
    if let Some(append) = append {
      crate::deprecated::testing::append(o, append);
    }
  })
}

fn mutation(sets: Vec<HeaderValueOption>, removes: &[&str]) -> HeaderMutation {
  with(|m: &mut HeaderMutation| {
    m.set_headers = sets;
    m.remove_headers = removes.iter().map(|s| s.to_string()).collect();
  })
}

fn response(r: Response) -> ProcessingResponse {
  with(|p: &mut ProcessingResponse| p.response = Some(r))
}

fn common(f: impl FnOnce(&mut CommonResponse)) -> HeadersResponse {
  with(|h: &mut HeadersResponse| h.response = Some(with(f)))
}

fn request_headers(f: impl FnOnce(&mut CommonResponse)) -> ProcessingResponse {
  response(Response::RequestHeaders(common(f)))
}

fn response_headers(f: impl FnOnce(&mut CommonResponse)) -> ProcessingResponse {
  response(Response::ResponseHeaders(common(f)))
}

fn trailers_response(d: usize, m: Option<HeaderMutation>) -> ProcessingResponse {
  let t = with(|t: &mut TrailersResponse| t.header_mutation = m);
  response(
    if d == DEC {
      Response::RequestTrailers(t)
    } else {
      Response::ResponseTrailers(t)
    },
  )
}

fn immediate(f: impl FnOnce(&mut ImmediateResponse)) -> ProcessingResponse {
  response(Response::ImmediateResponse(with(f)))
}

fn status(code: i32) -> Option<HttpStatus> {
  Some(with(|s: &mut HttpStatus| s.code = code))
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

fn get_request() -> FakeCallbacks {
  FakeCallbacks::with_request(&[
    (":method", "GET"),
    (":path", "/a"),
    (":authority", "host"),
    ("x-a", "1"),
  ])
}

fn sent(cb: &FakeCallbacks) -> Vec<ProcessingRequest> {
  cb.stream_data
    .iter()
    .filter(|(_, d, _)| !d.is_empty())
    .map(|(_, d, _)| ProcessingRequest::decode(&d[5 ..]).unwrap())
    .collect()
}

fn sent_headers(r: &ProcessingRequest) -> Vec<(String, String)> {
  let h = match &r.request {
    Some(Request::RequestHeaders(h) | Request::ResponseHeaders(h)) => h.headers.as_ref(),
    Some(Request::RequestTrailers(t) | Request::ResponseTrailers(t)) => t.trailers.as_ref(),
    _ => None,
  };
  h.into_iter()
    .flat_map(|h| &h.headers)
    .map(|h| {
      assert!(h.value.is_empty());
      (
        h.key.clone(),
        String::from_utf8_lossy(&h.raw_value).into_owned(),
      )
    })
    .collect()
}

/// Whether the side stream was half-closed: an empty last message.
fn half_closed(cb: &FakeCallbacks) -> bool {
  cb.stream_data
    .iter()
    .any(|(_, d, end)| d.is_empty() && *end)
}

fn pairs(h: Option<&HeaderMap>) -> Vec<(String, String)> {
  h.unwrap()
    .iter()
    .map(|(k, v)| {
      (
        String::from_utf8(k.to_vec()).unwrap(),
        String::from_utf8(v.to_vec()).unwrap(),
      )
    })
    .collect()
}

fn owned(p: &[(&str, &str)]) -> Vec<(String, String)> {
  p.iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

struct T {
  config: Arc<Config>,
  timers: Arc<FakeTimers>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

impl T {
  fn new(f: impl FnOnce(&mut ExternalProcessor)) -> Self {
    let mut env = FakeConfigEnv::default();
    let bytes = config(f).encode_to_vec();
    let mut c = scoped(&mut env, || Config::new(&CTX, &bytes)).unwrap();
    let timers = Arc::new(FakeTimers::default());
    c.timers = timers.clone();
    Self {
      config: Arc::new(c),
      timers,
      env,
      conn: FakeConnection::default(),
    }
  }

  fn filter(&self) -> Filter {
    Filter::new(self.config.clone())
  }

  fn run<R>(&mut self, f: impl FnOnce() -> R) -> R {
    crate::downstream::scoped(&mut self.conn, f)
  }

  fn count(&self, name: &str) -> u64 {
    let full = format!("http.in.ext_proc.{name}");
    let counters: Vec<&str> = self
      .env
      .defined
      .iter()
      .filter(|(k, _)| *k == Kind::Counter)
      .map(|(_, n)| n.as_str())
      .collect();
    assert!(counters.contains(&full.as_str()), "{full}");
    self
      .conn
      .metrics
      .iter()
      .filter(|(id, _)| counters.get(id - 10) == Some(&full.as_str()))
      .map(|(_, u)| match u {
        Update::Increment(n) => *n,
        _ => 0,
      })
      .sum()
  }

  /// The counters that moved, by name without the prefix.
  fn counts(&self) -> Vec<(String, u64)> {
    let counters: Vec<&str> = self
      .env
      .defined
      .iter()
      .filter(|(k, _)| *k == Kind::Counter)
      .map(|(_, n)| n.trim_start_matches("http.in.ext_proc."))
      .collect();
    let mut out: Vec<(String, u64)> = Vec::new();
    for (id, u) in &self.conn.metrics {
      let name = counters[id - 10].to_string();
      let n = match u {
        Update::Increment(n) => *n,
        _ => 0,
      };
      match out.iter_mut().find(|(k, _)| *k == name) {
        Some((_, v)) => *v += n,
        None => out.push((name, n)),
      }
    }
    out.sort();
    out
  }

  fn respond(&mut self, f: &mut Filter, cb: &mut FakeCallbacks, r: ProcessingResponse) {
    self.run(|| f.on_http_stream_data(cb, 1, &grpc::frame(&r.encode_to_vec()), false));
  }

  fn request_headers(
    &mut self,
    f: &mut Filter,
    cb: &mut FakeCallbacks,
    end: bool,
  ) -> HeadersStatus {
    self.run(|| f.on_request_headers(cb, end))
  }

  fn response_headers(
    &mut self,
    f: &mut Filter,
    cb: &mut FakeCallbacks,
    end: bool,
  ) -> HeadersStatus {
    cb.response_headers
      .get_or_insert_with(|| headers(&[(":status", "200"), ("x-r", "1")]));
    self.run(|| f.on_response_headers(cb, end))
  }

  fn scheduled(&self) -> Vec<(Duration, u64)> {
    self.timers.scheduled.lock().unwrap().clone()
  }

  fn canceled(&self) -> Vec<u64> {
    self.timers.canceled.lock().unwrap().clone()
  }
}

fn counts(p: &[(&str, u64)]) -> Vec<(String, u64)> {
  let mut v: Vec<_> = p.iter().map(|(k, n)| (k.to_string(), *n)).collect();
  v.sort();
  v
}

// Configuration.

#[test]
fn a_service_of_one_kind_is_required() {
  assert_eq!(
    error(|c| c.grpc_service = None),
    "One and only one of grpc_service or http_service must be configured"
  );
  assert_eq!(
    error(|c| c.http_service = Some(ExtProcHttpService::default())),
    "One and only one of grpc_service or http_service must be configured"
  );
  assert_eq!(
    error(|c| {
      c.grpc_service = None;
      c.http_service = Some(with(|s: &mut ExtProcHttpService| {
        s.http_service = Some(HttpService::default())
      }));
    }),
    "ext_proc: http_service is not supported"
  );
}

#[test]
fn load_time_checks_run_in_envoy_s_order() {
  assert_eq!(
    error(|c| {
      c.disable_clear_route_cache = true;
      c.route_cache_action = RouteCacheAction::Clear as i32;
    }),
    "disable_clear_route_cache and route_cache_action can not be set to none-default at the same \
     time."
  );
  assert_eq!(
    error(|c| {
      c.grpc_service = None;
      c.http_service = Some(ExtProcHttpService::default());
      c.processing_mode = mode(|m| m.request_trailer_mode = SEND);
    }),
    "If the ext_proc filter is configured with http_service instead of gRPC service, then the \
     processing modes of this filter can not be configured to send body or trailer."
  );
  assert_eq!(
    error(|c| c.processing_mode = mode(|m| m.request_body_mode = FULL_DUPLEX)),
    "If the ext_proc filter has the request_body_mode set to FULL_DUPLEX_STREAMED, then the \
     request_trailer_mode has to be set to SEND"
  );
  assert_eq!(
    error(|c| c.processing_mode = mode(|m| m.response_body_mode = FULL_DUPLEX)),
    "If the ext_proc filter has the response_body_mode set to FULL_DUPLEX_STREAMED, then the \
     response_trailer_mode has to be set to SEND"
  );
}

#[test]
fn what_is_not_ported_yet_is_rejected() {
  let ext = || {
    Some(with(|e: &mut TypedExtensionConfig| {
      e.name = "x".to_string()
    }))
  };
  for (f, what) in [
    (
      Box::new(move |c: &mut ExternalProcessor| c.processing_request_modifier = ext())
        as Box<dyn FnOnce(&mut ExternalProcessor)>,
      "processing_request_modifier",
    ),
    (
      Box::new(move |c: &mut ExternalProcessor| c.on_processing_response = ext()),
      "on_processing_response",
    ),
    (
      Box::new(|c: &mut ExternalProcessor| {
        c.processing_mode = mode(|m| m.response_body_mode = BodySendMode::Grpc as i32)
      }),
      "a GRPC response_body_mode",
    ),
    (
      Box::new(|c: &mut ExternalProcessor| {
        c.processing_mode = mode(|m| {
          m.response_body_mode = STREAMED;
          m.request_body_mode = BodySendMode::Grpc as i32;
        })
      }),
      "a GRPC request_body_mode",
    ),
    (
      Box::new(|c: &mut ExternalProcessor| {
        c.metadata_options = Some(with(|o: &mut MetadataOptions| {
          o.cluster_metadata_forwarding_namespaces = Some(with(|n: &mut MetadataNamespaces| {
            n.typed = vec!["a".into()]
          }))
        }))
      }),
      "cluster_metadata_forwarding_namespaces",
    ),
  ] {
    assert_eq!(error(f), format!("ext_proc: {what} is not supported"));
  }
  assert_eq!(
    error(|c| {
      c.grpc_service = Some(with(|s: &mut GrpcService| {
        s.target_specifier = Some(TargetSpecifier::GoogleGrpc(GoogleGrpc::default()))
      }))
    }),
    "google_grpc is not supported"
  );
  assert!(Config::new(
    &CTX,
    &config(
      |c| c.metadata_options = Some(with(|o: &mut MetadataOptions| {
        o.cluster_metadata_forwarding_namespaces = Some(MetadataNamespaces::default())
      }))
    )
    .encode_to_vec()
  )
  .is_ok());
}

#[test]
fn proto_constraints_are_checked() {
  let pgv =
    |s: &str| format!("Proto constraint validation failed (ExternalProcessorValidationError.{s})");
  assert_eq!(
    error(|c| c.message_timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 3601))),
    pgv("MessageTimeout: value must be inside range [0s, 1h0m0s]")
  );
  assert_eq!(
    error(|c| {
      c.max_message_timeout = Some(with(|d: &mut ProtoDuration| {
        d.seconds = 3600;
        d.nanos = 1;
      }))
    }),
    pgv("MaxMessageTimeout: value must be inside range [0s, 1h0m0s]")
  );
  assert_eq!(
    error(|c| c.message_timeout = Some(with(|d: &mut ProtoDuration| d.nanos = -1))),
    pgv("MessageTimeout: value must be inside range [0s, 1h0m0s]")
  );
  assert_eq!(
    error(|c| c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1023))),
    pgv("MaxStreamedBodyChunkSize: value must be greater than or equal to 1024")
  );
  assert_eq!(
    error(|c| c.status_on_error = status(0)),
    pgv(
      "StatusOnError: embedded message failed validation | caused by \
       HttpStatusValidationError.Code: value must not be in list [Empty]"
    )
  );
  assert_eq!(
    error(|c| c.status_on_error = status(299)),
    pgv(
      "StatusOnError: embedded message failed validation | caused by \
       HttpStatusValidationError.Code: value must be one of the defined enum values"
    )
  );
  assert_eq!(
    error(|c| c.processing_mode = mode(|m| m.response_trailer_mode = 3)),
    pgv(
      "ProcessingMode: embedded message failed validation | caused by \
       ProcessingModeValidationError.ResponseTrailerMode: value must be one of the defined enum \
       values"
    )
  );
  assert_eq!(
    error(
      |c| c.allowed_override_modes = vec![with(|m: &mut ProcessingMode| m.request_body_mode = 6)]
    ),
    pgv(
      "AllowedOverrideModes[0]: embedded message failed validation | caused by \
       ProcessingModeValidationError.RequestBodyMode: value must be one of the defined enum values"
    )
  );
  assert_eq!(
    error(|c| {
      c.forward_rules = Some(with(|r: &mut HeaderForwardingRules| {
        r.allowed_headers = Some(ListStringMatcher::default())
      }))
    }),
    pgv(
      "ForwardRules: embedded message failed validation | caused by \
       HeaderForwardingRulesValidationError.AllowedHeaders: embedded message failed validation | \
       caused by ListStringMatcherValidationError.Patterns: value must contain at least 1 item(s)"
    )
  );
  assert_eq!(
    error(|c| c.grpc_service = Some(grpc_service(""))),
    pgv(
      "GrpcService: embedded message failed validation | caused by \
       GrpcServiceValidationError.EnvoyGrpc: embedded message failed validation | caused by \
       EnvoyGrpcValidationError.ClusterName: value length must be at least 1 characters"
    )
  );
  assert!(Config::new(
    &CTX,
    &config(|c| {
      c.message_timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 3600));
      c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024));
      c.status_on_error = status(503);
    })
    .encode_to_vec()
  )
  .is_ok());
}

#[test]
fn only_4xx_and_5xx_error_statuses_are_kept() {
  assert_eq!(error_code(&None), 500);
  assert_eq!(error_code(&status(200)), 500);
  assert_eq!(error_code(&status(302)), 500);
  assert_eq!(error_code(&status(400)), 400);
  assert_eq!(error_code(&status(599)), 599);
}

#[test]
fn per_route_configs_take_one_override() {
  let pgv =
    |s: &str| format!("Proto constraint validation failed (ExtProcPerRouteValidationError.{s})");
  let route = |c: ExtProcPerRoute| new_route_config(&c.encode_to_vec());
  assert_eq!(
    route(ExtProcPerRoute::default()).err().unwrap(),
    "Proto constraint validation failed (field: \"override\", reason: is required)"
  );
  assert_eq!(
    route(with(
      |c: &mut ExtProcPerRoute| c.r#override = Some(Override::Disabled(false))
    ))
    .err()
    .unwrap(),
    pgv("Disabled: value must equal true")
  );
  let overrides = |f: fn(&mut ExtProcOverrides)| {
    route(with(|c: &mut ExtProcPerRoute| {
      c.r#override = Some(Override::Overrides(with(f)))
    }))
  };
  assert_eq!(
    overrides(|o| o.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1)))
      .err()
      .unwrap(),
    pgv(
      "Overrides: embedded message failed validation | caused by \
       ExtProcOverridesValidationError.MaxStreamedBodyChunkSize: value must be greater than or \
       equal to 1024"
    )
  );
  assert_eq!(
    overrides(|o| o.processing_mode = mode(|m| m.request_header_mode = 7))
      .err()
      .unwrap(),
    pgv(
      "Overrides: embedded message failed validation | caused by \
       ExtProcOverridesValidationError.ProcessingMode: embedded message failed validation | \
       caused by ProcessingModeValidationError.RequestHeaderMode: value must be one of the \
       defined enum values"
    )
  );
  assert_eq!(
    overrides(|o| o.processing_mode = mode(|m| m.response_body_mode = FULL_DUPLEX)).err(),
    None
  );
  assert_eq!(
    overrides(|o| o.processing_mode = mode(|m| m.response_body_mode = BodySendMode::Grpc as i32))
      .err()
      .unwrap(),
    "ext_proc: a GRPC response_body_mode is not supported"
  );
  assert_eq!(
    overrides(|o| o.grpc_service = Some(grpc_service("")))
      .err()
      .unwrap()
      .split(" | caused by ")
      .nth(1)
      .unwrap(),
    "ExtProcOverridesValidationError.GrpcService: embedded message failed validation"
  );
  assert_eq!(
    overrides(|o| o.grpc_initial_metadata = vec![md("a", "b"), md("", "")])
      .err()
      .unwrap(),
    pgv(
      "Overrides: embedded message failed validation | caused by \
       ExtProcOverridesValidationError.GrpcInitialMetadata[1]: embedded message failed validation \
       | caused by HeaderValueValidationError.Key: value length must be at least 1 characters"
    )
  );
  assert!(overrides(|o| o.grpc_initial_metadata = vec![md("a", "%REQ(x)%")]).is_ok());
  // Envoy leaves the filter-level checks out of per-route configurations.
  assert!(overrides(|o| o.processing_mode = mode(|m| m.request_trailer_mode = SKIP)).is_ok());
  assert!(overrides(|_| {}).is_ok());
  assert!(route(with(
    |c: &mut ExtProcPerRoute| c.r#override = Some(Override::Disabled(true))
  ))
  .is_ok());
}

#[test]
fn stats_are_named_under_the_filter_s_prefix() {
  for (prefix, name) in [
    ("", "http.in.ext_proc.streams_started"),
    ("p", "http.in.ext_proc.p.streams_started"),
    ("p.", "http.in.ext_proc.p.streams_started"),
  ] {
    let mut env = FakeConfigEnv::default();
    let bytes = config(|c| c.stat_prefix = prefix.to_string()).encode_to_vec();
    scoped(&mut env, || Config::new(&CTX, &bytes)).unwrap();
    assert_eq!(env.defined.len(), 18);
    assert!(env.defined.iter().all(|(k, _)| *k == Kind::Counter));
    assert!(env.defined.iter().any(|(_, n)| n == name), "{prefix}");
  }
}

// The headers of each direction.

#[test]
fn request_headers_go_to_the_service_on_a_new_stream() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers.as_mut().unwrap().add(b"x-bin", b"\xff");
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.streams, [(1, false)]);
  let callout = &cb.callouts[0];
  assert_eq!(callout.cluster, "ext");
  assert_eq!(callout.timeout_ms, 0);
  let h: Vec<_> = callout.headers.iter().map(|(k, _)| k.as_slice()).collect();
  assert!(!h.contains(&&b"grpc-timeout"[..]));
  assert!(callout
    .headers
    .contains(&(b":path".to_vec(), PROCESS_PATH.as_bytes().to_vec())));
  let messages = sent(&cb);
  assert_eq!(messages.len(), 1);
  let m = &messages[0];
  assert_eq!(m.metadata_context, Some(Metadata::default()));
  let p = m.protocol_config.as_ref().unwrap();
  assert_eq!(
    (
      p.request_body_mode,
      p.response_body_mode,
      p.send_body_without_waiting_for_header_response
    ),
    (NONE, NONE, false)
  );
  let Some(Request::RequestHeaders(h)) = &m.request else {
    panic!("{m:?}");
  };
  assert!(h.end_of_stream);
  let raw: Vec<_> = h
    .headers
    .as_ref()
    .unwrap()
    .headers
    .iter()
    .map(|h| h.raw_value.clone())
    .collect();
  assert_eq!(raw.last().unwrap(), b"\xff");
  assert_eq!(
    sent_headers(m)[.. 4],
    owned(&[
      (":method", "GET"),
      (":path", "/a"),
      (":authority", "host"),
      ("x-a", "1")
    ])
  );
  assert_eq!(t.scheduled(), [(Duration::from_millis(200), 2)]);
  assert_eq!(
    t.counts(),
    counts(&[("streams_started", 1), ("stream_msgs_sent", 1)])
  );
}

#[test]
fn attributes_go_with_the_first_message_of_a_direction() {
  let attributes = |m: &ProcessingRequest| -> Vec<(String, String)> {
    assert!(m.attributes.len() <= 1, "{m:?}");
    let Some(s) = m.attributes.get("envoy.filters.http.ext_proc") else {
      return Vec::new();
    };
    let mut fields: Vec<_> = s
      .fields
      .iter()
      .map(|(k, v)| (k.clone(), format!("{:?}", v.kind.as_ref().unwrap())))
      .collect();
    fields.sort();
    fields
  };
  let mut t = T::new(|c| {
    c.request_attributes = [
      "request.path",
      "request.path",
      "size(request.path)",
      "2u",
      "1.5",
      "true",
      "null",
      "1 / 0",
      "response.headers['x-r']",
      "request.headers",
    ]
    .map(String::from)
    .to_vec();
    c.response_attributes = ["response.headers['x-r']", "request.path == '/a'"]
      .map(String::from)
      .to_vec();
    c.processing_mode = mode(|m| {
      m.request_trailer_mode = HeaderSendMode::Send as i32;
      m.response_trailer_mode = HeaderSendMode::Send as i32;
    });
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  let messages = sent(&cb);
  assert_eq!(
    attributes(&messages[0]),
    owned(&[
      ("1.5", "StringValue(\"1.5\")"),
      ("2u", "NumberValue(2.0)"),
      ("null", "StringValue(\"NULL\")"),
      ("request.headers", "StringValue(\"CelMap value\")"),
      ("request.path", "StringValue(\"/a\")"),
      ("size(request.path)", "NumberValue(2.0)"),
      ("true", "BoolValue(true)"),
    ])
  );
  // Only the first message of the request has them; the response's go with its first.
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, trailers_response(DEC, None));
  t.response_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  cb.response_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_response_trailers(&mut cb));
  let messages = sent(&cb);
  assert_eq!(messages.len(), 4);
  assert_eq!(attributes(&messages[1]), []);
  assert_eq!(
    attributes(&messages[2]),
    owned(&[
      ("request.path == '/a'", "BoolValue(true)"),
      ("response.headers['x-r']", "StringValue(\"1\")"),
    ])
  );
  assert_eq!(attributes(&messages[3]), []);

  assert!(error(|c| c.request_attributes = vec!["1 +".to_string()])
    .starts_with("Unable to parse descriptor expression: "));
  assert_eq!(
    error(|c| c.response_attributes = vec!["nope(1)".to_string()]),
    "failed to create an expression: No overload found in reference resolve step for nope"
  );
}

#[test]
fn a_headers_response_mutates_the_headers_and_continues() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers.as_mut().unwrap().add(b"x-b", b"2");
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| {
      c.header_mutation = Some(mutation(
        vec![
          set("x-a", "new", None),
          set("X-B", "more", None),
          set("x-c", "3", None),
          with(|o: &mut HeaderValueOption| o.header = None),
        ],
        &["x-gone", "x-b-not-there"],
      ));
    }),
  );
  assert_eq!(
    pairs(cb.request_headers.as_ref()),
    owned(&[
      (":method", "GET"),
      (":path", "/a"),
      (":authority", "host"),
      ("x-a", "new"),
      ("x-b", "more"),
      ("x-c", "3"),
    ])
  );
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(t.canceled(), [1]);
  assert!(cb.replies.is_empty());
  assert!(!half_closed(&cb), "the response headers are still to go");
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("stream_msgs_received", 1)
    ])
  );
}

#[test]
fn only_raw_values_are_read() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  let mut only_value = set("x-v", "", None);
  only_value.header.as_mut().unwrap().value = "ignored".to_string();
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.header_mutation = Some(mutation(vec![only_value], &[]))),
  );
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"x-v"),
    Some(&b""[..])
  );
}

#[test]
fn the_stream_closes_after_the_last_response_it_owes() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(!half_closed(&cb));
  assert_eq!(
    t.response_headers(&mut f, &mut cb, false),
    HeadersStatus::StopIteration
  );
  let messages = sent(&cb);
  assert_eq!(messages.len(), 2);
  assert!(
    messages[1].protocol_config.is_none(),
    "only on the first message"
  );
  assert_eq!(
    sent_headers(&messages[1]),
    owned(&[(":status", "200"), ("x-r", "1")])
  );
  let Some(Request::ResponseHeaders(h)) = &messages[1].request else {
    panic!();
  };
  assert!(!h.end_of_stream);
  t.respond(
    &mut f,
    &mut cb,
    response_headers(|c| c.header_mutation = Some(mutation(vec![set("x-r", "2", None)], &[]))),
  );
  assert_eq!(
    cb.response_headers.as_ref().unwrap().get(b"x-r"),
    Some(&b"2"[..])
  );
  assert_eq!(cb.continued_encoding, 1);
  assert!(half_closed(&cb));
  assert!(cb.reset_streams.is_empty());
  assert_eq!(t.count("streams_closed"), 1);
  // The stream waits for the service's close without the filter, for a second at most.
  assert_eq!(cb.detached_streams, [(1, 1000, None)]);
  // The service's close is not waited for, and its later messages go nowhere.
  t.run(|| f.on_http_stream_trailers(&mut cb, 1, &headers(&[("grpc-status", "13")])));
  t.run(|| f.on_stream_complete(&mut cb));
  assert!(cb.replies.is_empty());
  assert_eq!(t.count("streams_failed"), 0);
  assert_eq!(t.count("streams_closed"), 1);
}

#[test]
fn observability_mode_sends_everything_and_waits_for_nothing() {
  let mut t = T::new(|c| {
    c.observability_mode = true;
    c.processing_mode = mode(|m| {
      m.request_body_mode = STREAMED;
      m.response_body_mode = STREAMED;
      m.request_trailer_mode = SEND;
      m.response_trailer_mode = SEND;
    });
  });
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  cb.received = Some(b"abc".to_vec());
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, false)),
    DataStatus::Continue
  );
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  // The answers are ignored: nothing changes and nothing is counted.
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.header_mutation = Some(mutation(vec![set("x-a", "2", None)], &[]))),
  );
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"x-a"),
    Some(&b"1"[..])
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  cb.received = Some(b"def".to_vec());
  assert_eq!(
    t.run(|| f.on_response_body(&mut cb, true)),
    DataStatus::Continue
  );
  let messages = sent(&cb);
  let kinds: Vec<_> = messages
    .iter()
    .map(|m| match &m.request {
      Some(Request::RequestHeaders(h)) => format!("request_headers {}", h.end_of_stream),
      Some(Request::RequestBody(b)) => format!(
        "request_body {:?} {}",
        String::from_utf8_lossy(&b.body),
        b.end_of_stream
      ),
      Some(Request::RequestTrailers(_)) => "request_trailers".to_string(),
      Some(Request::ResponseHeaders(h)) => format!("response_headers {}", h.end_of_stream),
      Some(Request::ResponseBody(b)) => format!(
        "response_body {:?} {}",
        String::from_utf8_lossy(&b.body),
        b.end_of_stream
      ),
      r => format!("{r:?}"),
    })
    .collect();
  assert_eq!(
    kinds,
    [
      "request_headers false",
      "request_body \"abc\" false",
      "request_trailers",
      "response_headers false",
      "response_body \"def\" true",
    ]
  );
  for m in &messages {
    assert!(m.observability_mode, "{m:?}");
    assert!(m.protocol_config.is_none(), "{m:?}");
  }
  assert_eq!(sent_headers(&messages[2]), owned(&[("x-t", "1")]));
  // No message is waited for.
  assert_eq!(t.scheduled(), []);
  assert_eq!(cb.continued_decoding + cb.continued_encoding, 0);
  assert_eq!(
    t.counts(),
    counts(&[("streams_started", 1), ("stream_msgs_sent", 5)])
  );
  // The stream stays open, and the connection closes it once the filter is gone.
  t.run(|| f.on_stream_complete(&mut cb));
  assert!(!half_closed(&cb));
  assert!(cb.reset_streams.is_empty());
  assert_eq!(cb.detached_streams.len(), 1);
  let (id, ms, closed) = cb.detached_streams[0];
  assert_eq!((id, ms), (1, 5000));
  assert_eq!(closed, Some(t.config.stats.streams_closed));
  assert_eq!(t.count("streams_closed"), 0);
}

#[test]
fn observability_mode_skips_what_its_modes_skip() {
  let mut t = T::new(|c| {
    c.observability_mode = true;
    c.deferred_close_timeout = Some(with(|d: &mut ProtoDuration| d.nanos = 250_000_000));
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.request_body_mode = BUFFERED;
    });
  });
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  // A buffered body is not observed, and not held either.
  cb.received = Some(b"abc".to_vec());
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, true)),
    DataStatus::Continue
  );
  assert!(cb.streams.is_empty());
  t.response_headers(&mut f, &mut cb, true);
  assert_eq!(sent(&cb).len(), 1);
  t.run(|| f.on_stream_complete(&mut cb));
  assert_eq!(cb.detached_streams[0].1, 250);
}

#[test]
fn observability_mode_still_fails_a_stream_that_cannot_open() {
  let mut t = T::new(|c| c.observability_mode = true);
  let mut f = t.filter();
  let mut cb = get_request();
  cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.replies.len(), 1);
  // A stream that never opened has nothing to hand over.
  t.run(|| f.on_stream_complete(&mut cb));
  assert!(cb.detached_streams.is_empty());
}

#[test]
fn request_only_processing_closes_after_the_request_headers() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.response_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(half_closed(&cb));
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1);
}

#[test]
fn response_only_processing_opens_the_stream_on_the_response() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.request_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert!(cb.streams.is_empty());
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
  assert!(sent(&cb)[0].protocol_config.is_some());
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert!(half_closed(&cb));
}

#[test]
fn skipping_everything_never_opens_a_stream() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.response_header_mode = SKIP;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  t.run(|| f.on_stream_complete(&mut cb));
  assert!(cb.streams.is_empty());
  assert!(cb.stream_data.is_empty());
  assert!(t.counts().is_empty());
}

#[test]
fn forward_rules_pick_the_headers_sent() {
  let list = |exact: &[&str]| {
    Some(with(|l: &mut ListStringMatcher| {
      l.patterns = exact
        .iter()
        .map(|e| {
          with(|m: &mut StringMatcher| m.match_pattern = Some(MatchPattern::Exact(e.to_string())))
        })
        .collect()
    }))
  };
  let mut t = T::new(|c| {
    c.forward_rules = Some(with(|r: &mut HeaderForwardingRules| {
      r.allowed_headers = list(&[":path", "x-a", "x-b"]);
      r.disallowed_headers = list(&["x-b"]);
    }))
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers.as_mut().unwrap().add(b"x-b", b"2");
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(
    sent_headers(&sent(&cb)[0]),
    owned(&[(":path", "/a"), ("x-a", "1")])
  );
}

#[test]
fn data_waits_for_the_headers_response() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, false)),
    DataStatus::StopIterationAndWatermark
  );
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, true)),
    DataStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1, "no body goes to the service");
}

// Trailers.

#[test]
fn held_trailers_go_after_the_headers_response() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_trailer_mode = SEND;
      m.response_header_mode = SKIP;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert_eq!(sent(&cb).len(), 1, "trailers wait for the headers response");
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 0);
  let messages = sent(&cb);
  assert_eq!(messages.len(), 2);
  assert_eq!(sent_headers(&messages[1]), owned(&[("x-t", "1")]));
  assert!(matches!(
    messages[1].request,
    Some(Request::RequestTrailers(_))
  ));
  assert!(!half_closed(&cb));
  t.respond(
    &mut f,
    &mut cb,
    trailers_response(DEC, Some(mutation(vec![set("x-t", "2", None)], &[]))),
  );
  assert_eq!(pairs(cb.request_trailers.as_ref()), owned(&[("x-t", "2")]));
  assert_eq!(cb.continued_decoding, 1);
  assert!(half_closed(&cb));
  assert_eq!(t.scheduled().len(), 2);
  assert_eq!(t.canceled(), [1, 2]);
}

#[test]
fn trailers_go_when_the_direction_is_idle() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.response_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert!(!half_closed(&cb), "trailers may follow");
  assert_eq!(
    t.run(|| f.on_response_body(&mut cb, false)),
    DataStatus::Continue
  );
  cb.response_trailers = Some(headers(&[("grpc-status", "0")]));
  assert_eq!(
    t.run(|| f.on_response_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::ResponseTrailers(_))
  ));
  // Trailers that may not change are still answered by an empty mutation.
  t.respond(&mut f, &mut cb, trailers_response(ENC, None));
  assert_eq!(cb.continued_encoding, 2);
  assert!(half_closed(&cb));
}

#[test]
fn trailers_are_not_made_up() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.response_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  t.run(|| f.on_response_body(&mut cb, true));
  assert_eq!(sent(&cb).len(), 2);
  t.run(|| f.on_stream_complete(&mut cb));
  assert!(half_closed(&cb));
}

#[test]
fn trailers_that_are_not_sent_pass() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1);
}

// Mutation failures.

fn failed_mutation(t: &mut T, m: HeaderMutation) -> (FakeCallbacks, Filter) {
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.header_mutation = Some(m)),
  );
  (cb, f)
}

#[test]
fn routing_and_system_headers_are_ignored_by_default() {
  let mut t = T::new(|_| {});
  let (cb, _) = failed_mutation(
    &mut t,
    mutation(
      vec![
        set(":method", "POST", None),
        set(":authority", "other", None),
        set("host", "other", None),
        set(":scheme", "https", None),
        set("x-envoy-foo", "1", None),
        set(":path", "/b", None),
      ],
      &[":path", "host"],
    ),
  );
  assert_eq!(
    pairs(cb.request_headers.as_ref()),
    owned(&[
      (":method", "GET"),
      (":authority", "host"),
      (":path", "/b"),
      ("x-a", "1")
    ])
  );
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(t.count("rejected_header_mutations"), 7);
}

#[test]
fn a_rejected_mutation_fails_the_stream_when_it_is_an_error() {
  let mut t = T::new(|c| {
    c.mutation_rules = Some(with(|r: &mut HeaderMutationRules| {
      r.disallow_is_error = Some(with(|b: &mut BoolValue| b.value = true))
    }));
    c.status_on_error = status(503);
  });
  let (cb, _) = failed_mutation(
    &mut t,
    mutation(
      vec![set("x-z", "1", None), set(":method", "POST", None)],
      &[],
    ),
  );
  assert_eq!(cb.replies.len(), 1);
  assert_eq!(cb.replies[0].status, 503);
  assert_eq!(cb.replies[0].details, "header_mutation_set_headers_failed");
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"x-z"),
    Some(&b"1"[..]),
    "kept"
  );
  assert_eq!(cb.reset_streams, [1]);
  assert_eq!(cb.continued_decoding, 0);
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("stream_msgs_received", 1),
      ("rejected_header_mutations", 1),
      ("streams_closed", 1),
      ("immediate_responses_sent", 1),
    ])
  );
  let mut t = T::new(|c| {
    c.mutation_rules = Some(with(|r: &mut HeaderMutationRules| {
      r.disallow_is_error = Some(with(|b: &mut BoolValue| b.value = true))
    }));
    c.failure_mode_allow = true;
  });
  let (cb, _) = failed_mutation(&mut t, mutation(vec![], &[":path"]));
  assert_eq!(
    cb.replies[0].details, "header_mutation_remove_headers_failed",
    "never fails open"
  );
}

#[test]
fn invalid_mutations_fail_the_stream() {
  for (m, details) in [
    (
      mutation(vec![set("x-a", "a\nb", None)], &[]),
      "header_mutation_set_contains_invalid_character",
    ),
    (
      mutation(vec![set("x a", "1", None)], &[]),
      "header_mutation_set_contains_invalid_character",
    ),
    (
      mutation(vec![], &["x\u{1}"]),
      "header_mutation_remove_contains_invalid_character",
    ),
    (
      mutation(vec![set("x", "1", None); 101], &[]),
      "header_mutation_operation_count_exceeds_limit",
    ),
    (
      mutation(vec![], &["x"; 101]),
      "header_mutation_operation_count_exceeds_limit",
    ),
    (
      mutation(
        (0 .. 100)
          .map(|i| set(&format!("x-{i}"), "1", None))
          .collect(),
        &[],
      ),
      "header_mutation_result_exceeds_limit",
    ),
    (
      mutation(vec![set("x-big", &"a".repeat(60 * 1024), None)], &[]),
      "header_mutation_result_exceeds_limit",
    ),
  ] {
    let mut t = T::new(|c| c.failure_mode_allow = true);
    let (cb, _) = failed_mutation(&mut t, m);
    assert_eq!(cb.replies.len(), 1, "{details}");
    assert_eq!(cb.replies[0].status, 500);
    assert_eq!(cb.replies[0].details, details);
    assert_eq!(t.count("rejected_header_mutations"), 1);
  }
  let mut t = T::new(|_| {});
  let (cb, _) = failed_mutation(
    &mut t,
    mutation(
      (0 .. 100)
        .map(|i| set(&format!("x-{i}"), "1", None))
        .collect(),
      &[],
    ),
  );
  assert_eq!(
    cb.request_headers.as_ref().unwrap().len(),
    104,
    "left mutated"
  );
  let (cb, _) = failed_mutation(
    &mut t,
    mutation(vec![set("x-a", "", None), set("", "", None)], &[]),
  );
  assert!(cb.replies.is_empty(), "an empty name and value are valid");
}

#[test]
fn replacing_the_message_may_change_the_method() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| {
      c.status = ResponseStatus::ContinueAndReplace as i32;
      c.header_mutation = Some(mutation(vec![set(":method", "POST", None)], &[]));
    }),
  );
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b":method"),
    Some(&b"POST"[..])
  );
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(sent(&cb).len(), 1, "nothing more of the request goes");
  assert_eq!(t.count("rejected_header_mutations"), 0);
}

// Route cache.

#[test]
fn the_route_cache_clears_as_the_action_says() {
  let with_mutation = |clear: bool| {
    request_headers(move |c| {
      c.clear_route_cache = clear;
      c.header_mutation = Some(HeaderMutation::default());
    })
  };
  for (action, disable, r, cleared, stat) in [
    (
      RouteCacheAction::Default,
      false,
      with_mutation(true),
      1,
      None,
    ),
    (
      RouteCacheAction::Default,
      false,
      with_mutation(false),
      0,
      None,
    ),
    (
      RouteCacheAction::Default,
      false,
      request_headers(|c| c.clear_route_cache = true),
      0,
      Some("clear_route_cache_ignored"),
    ),
    (
      RouteCacheAction::Clear,
      false,
      with_mutation(false),
      1,
      None,
    ),
    (
      RouteCacheAction::Clear,
      false,
      request_headers(|c| c.clear_route_cache = true),
      0,
      Some("clear_route_cache_ignored"),
    ),
    (
      RouteCacheAction::Retain,
      false,
      with_mutation(true),
      0,
      Some("clear_route_cache_disabled"),
    ),
    (
      RouteCacheAction::Default,
      true,
      with_mutation(true),
      0,
      Some("clear_route_cache_disabled"),
    ),
  ] {
    let mut t = T::new(|c| {
      c.route_cache_action = action as i32;
      c.disable_clear_route_cache = disable;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, true);
    t.respond(&mut f, &mut cb, r);
    assert_eq!(cb.cleared_route_cache, cleared, "{action:?} {disable}");
    if let Some(stat) = stat {
      assert_eq!(t.count(stat), 1, "{action:?} {disable}");
    }
  }
  let mut t = T::new(|c| c.route_cache_action = RouteCacheAction::Clear as i32);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    response_headers(|c| {
      c.clear_route_cache = true;
      c.header_mutation = Some(HeaderMutation::default());
    }),
  );
  assert_eq!(
    cb.cleared_route_cache, 0,
    "only the request's responses clear it"
  );
  assert_eq!(t.count("clear_route_cache_ignored"), 0);
}

// Responses out of turn.

#[test]
fn a_spurious_message_fails_closed() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(cb.replies.len(), 1);
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(cb.replies[0].details, "spurious_message");
  assert_eq!(cb.reset_streams, [1]);
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("spurious_msgs_received", 1),
      ("streams_closed", 1),
      ("immediate_responses_sent", 1),
    ])
  );
  // Later messages are dropped without a count.
  t.run(|| {
    f.on_http_stream_data(
      &mut cb,
      1,
      &grpc::frame(&request_headers(|_| {}).encode_to_vec()),
      false,
    )
  });
  assert_eq!(t.count("spurious_msgs_received"), 1);
}

#[test]
fn a_spurious_message_fails_open_if_allowed() {
  let mut t = T::new(|c| c.failure_mode_allow = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    response(Response::RequestBody(BodyResponse::default())),
  );
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(cb.reset_streams, [1]);
  assert_eq!(t.count("failure_mode_allowed"), 1);
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1, "processing is over");
}

#[test]
fn unhandled_messages_are_spurious() {
  for r in [
    ProcessingResponse::default(),
    response(Response::StreamedImmediateResponse(
      StreamedImmediateResponse::default(),
    )),
    trailers_response(DEC, None),
  ] {
    let mut t = T::new(|_| {});
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, true);
    let expected = if matches!(r.response, Some(Response::RequestTrailers(_))) {
      "spurious_message"
    } else {
      "unhandled_message"
    };
    t.respond(&mut f, &mut cb, r);
    assert_eq!(cb.replies[0].details, expected);
  }
}

#[test]
fn an_undecodable_message_is_an_internal_error() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| f.on_http_stream_data(&mut cb, 1, &grpc::frame(b"\xff\xff"), false));
  assert_eq!(cb.replies[0].details, "ext_proc_error_gRPC_error_13{}");
  assert_eq!(cb.reset_streams, [1]);
  assert_eq!(t.count("streams_failed"), 1);
}

// Immediate responses.

#[test]
fn an_immediate_response_replies_in_the_stream_s_place() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  let r = immediate(|i| {
    i.status = status(403);
    i.body = b"no".to_vec();
    i.details = "not\tallowed here".to_string();
    i.grpc_status = Some(with(|g: &mut GrpcStatus| g.status = 999));
    i.headers = Some(mutation(
      vec![set("x-a", "1", None), set("x-envoy-z", "1", None)],
      &["x-r"],
    ));
  });
  let mut frame = grpc::frame(&r.encode_to_vec());
  frame.extend(grpc::frame(&trailers_response(DEC, None).encode_to_vec()));
  t.run(|| f.on_http_stream_data(&mut cb, 1, &frame, false));
  assert_eq!(
    cb.replies,
    [LocalReply {
      status: 403,
      headers: vec![(b"x-a".to_vec(), b"1".to_vec())],
      body: b"no".to_vec(),
      details: "not_allowed_here".to_string(),
      grpc_status: Some(999),
      remove_headers: vec![b"x-r".to_vec(), b"x-a".to_vec(), b"x-envoy-z".to_vec()],
    }]
  );
  assert!(half_closed(&cb));
  assert!(cb.reset_streams.is_empty());
  assert_eq!(cb.continued_decoding, 0);
  assert_eq!(t.canceled(), [1]);
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("stream_msgs_received", 1),
      ("streams_closed", 1),
      ("immediate_responses_sent", 1),
      ("rejected_header_mutations", 1),
    ])
  );
}

#[test]
fn an_immediate_response_status_is_at_least_200() {
  for (s, expected) in [
    (None, 200),
    (status(100), 200),
    (status(0), 200),
    (status(600), 600),
  ] {
    let mut t = T::new(|_| {});
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, true);
    t.respond(&mut f, &mut cb, immediate(|i| i.status = s));
    assert_eq!(cb.replies[0].status, expected);
    assert_eq!(cb.replies[0].grpc_status, None);
  }
}

#[test]
fn an_immediate_response_may_set_its_status_header() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    immediate(|i| {
      i.status = status(403);
      i.headers = Some(mutation(
        vec![
          set(":status", "401", None),
          set("x-a", "1", None),
          set("x\n", "1", None),
          set("x-b", "1", None),
        ],
        &[],
      ));
    }),
  );
  let r = &cb.replies[0];
  assert_eq!(r.status, 401);
  assert_eq!(
    r.headers,
    [(b"x-a".to_vec(), b"1".to_vec())],
    "an error only ends the mutation"
  );
}

#[test]
fn an_immediate_response_comes_in_any_state() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.respond(&mut f, &mut cb, immediate(|i| i.status = status(429)));
  assert_eq!(cb.replies[0].status, 429);
}

#[test]
fn a_disabled_immediate_response_is_spurious() {
  let mut t = T::new(|c| {
    c.disable_immediate_response = true;
    c.metadata_options = Some(with(|o: &mut MetadataOptions| {
      o.receiving_namespaces = Some(with(|n: &mut MetadataNamespaces| {
        n.untyped = vec!["ns".into()]
      }))
    }));
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  let mut r = immediate(|i| i.status = status(429));
  r.dynamic_metadata = Some(metadata_struct("ns", "k", "v"));
  t.respond(&mut f, &mut cb, r);
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(
    cb.replies[0].details,
    "unhandled_immediate_response_due_to_config_disabled_it"
  );
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  let mut t = T::new(|c| {
    c.disable_immediate_response = true;
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, immediate(|i| i.status = status(429)));
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued_decoding, 1);
}

// Metadata.

fn string_value(s: &str) -> Value {
  with(|v: &mut Value| v.kind = Some(ValueKind::StringValue(s.to_string())))
}

fn fields(k: &str, v: &str) -> Struct {
  with(|s: &mut Struct| {
    s.fields.insert(k.to_string(), string_value(v));
  })
}

/// `{ns: {k: v}}`.
fn metadata_struct(ns: &str, k: &str, v: &str) -> Struct {
  with(|s: &mut Struct| {
    s.fields.insert(
      ns.to_string(),
      with(|x: &mut Value| x.kind = Some(ValueKind::StructValue(fields(k, v)))),
    );
  })
}

fn any(type_url: &str) -> Any {
  with(|a: &mut Any| a.type_url = type_url.to_string())
}

#[test]
fn forwarding_namespaces_pick_the_metadata_sent() {
  let mut t = T::new(|c| {
    c.metadata_options = Some(with(|o: &mut MetadataOptions| {
      o.forwarding_namespaces = Some(with(|n: &mut MetadataNamespaces| {
        n.untyped = vec!["a".into(), "missing".into()];
        n.typed = vec!["t".into()];
      }))
    }))
  });
  let mut f = t.filter();
  let mut cb = get_request();
  let m = &mut cb.dynamic_metadata;
  m.filter_metadata.insert("a".into(), fields("k", "v"));
  m.filter_metadata.insert("b".into(), fields("k", "v"));
  m.typed_filter_metadata.insert("t".into(), any("x"));
  m.typed_filter_metadata.insert("a".into(), any("y"));
  t.request_headers(&mut f, &mut cb, true);
  let sent_metadata = sent(&cb)[0].metadata_context.clone().unwrap();
  assert_eq!(
    sent_metadata.filter_metadata.keys().collect::<Vec<_>>(),
    ["a"]
  );
  assert_eq!(
    sent_metadata
      .typed_filter_metadata
      .keys()
      .collect::<Vec<_>>(),
    ["t"]
  );
}

#[test]
fn receiving_namespaces_merge_the_metadata_taken() {
  let mut t = T::new(|c| {
    c.metadata_options = Some(with(|o: &mut MetadataOptions| {
      o.receiving_namespaces = Some(with(|n: &mut MetadataNamespaces| {
        n.untyped = vec!["a".into(), "s".into()];
        n.typed = vec!["t".into()];
      }))
    }))
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.dynamic_metadata
    .filter_metadata
    .insert("a".into(), fields("old", "1"));
  t.request_headers(&mut f, &mut cb, true);
  // A spurious message still sets it.
  let mut r = response_headers(|_| {});
  let mut s = metadata_struct("a", "new", "2");
  s.fields.insert("s".into(), string_value("not a struct"));
  s.fields.insert(
    "other".into(),
    with(|x: &mut Value| x.kind = Some(ValueKind::StructValue(fields("k", "v")))),
  );
  r.dynamic_metadata = Some(s);
  r.typed_dynamic_metadata.insert("t".into(), any("x"));
  r.typed_dynamic_metadata.insert("u".into(), any("y"));
  t.respond(&mut f, &mut cb, r);
  let m = &cb.dynamic_metadata;
  assert_eq!(m.filter_metadata["a"].fields.len(), 2);
  assert_eq!(m.filter_metadata["s"], Struct::default());
  assert!(!m.filter_metadata.contains_key("other"));
  assert_eq!(m.typed_filter_metadata.keys().collect::<Vec<_>>(), ["t"]);
  assert_eq!(cb.replies[0].details, "spurious_message");
}

// Timeouts.

#[test]
fn a_message_timeout_replies_504() {
  let mut t = T::new(|c| {
    c.message_timeout = Some(with(|d: &mut ProtoDuration| d.nanos = 50_000_000));
    c.status_on_error = status(503);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(t.scheduled(), [(Duration::from_millis(50), 2)]);
  t.run(|| f.on_scheduled(&mut cb, 3));
  assert!(cb.replies.is_empty(), "another event");
  t.run(|| f.on_scheduled(&mut cb, 2));
  assert_eq!(cb.replies[0].status, 504);
  assert_eq!(
    cb.replies[0].details,
    "ext_proc_error_per-message_timeout_exceeded"
  );
  assert_eq!(cb.reset_streams, [1]);
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("message_timeouts", 1),
      ("streams_closed", 1),
      ("immediate_responses_sent", 1),
    ])
  );
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 0, "a late answer is dropped");
}

#[test]
fn a_message_timeout_fails_open_if_allowed() {
  let mut t = T::new(|c| c.failure_mode_allow = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| f.on_scheduled(&mut cb, 2));
  t.run(|| f.on_scheduled(&mut cb, 2));
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(t.count("message_timeouts"), 1);
  assert_eq!(t.count("failure_mode_allowed"), 1);
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
}

#[test]
fn the_service_may_extend_a_message_timeout_once() {
  let timeout = |ms: i32| {
    with(|r: &mut ProcessingResponse| {
      r.override_message_timeout = Some(with(|d: &mut ProtoDuration| d.nanos = ms * 1_000_000));
      r.response = Some(Response::RequestHeaders(common(|c| {
        c.header_mutation = Some(mutation(vec![set("x-a", "changed", None)], &[]))
      })));
    })
  };
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, timeout(100));
  assert_eq!(
    t.count("override_message_timeout_ignored"),
    1,
    "no max by default"
  );
  let mut t = T::new(|c| c.max_message_timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 1)));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, timeout(0));
  t.respond(&mut f, &mut cb, timeout(1001));
  assert_eq!(t.count("override_message_timeout_ignored"), 2);
  t.respond(&mut f, &mut cb, timeout(1000));
  assert_eq!(t.count("override_message_timeout_received"), 1);
  assert_eq!(
    t.scheduled(),
    [
      (Duration::from_millis(200), 2),
      (Duration::from_millis(1000), 4)
    ]
  );
  assert_eq!(t.canceled(), [1]);
  t.respond(&mut f, &mut cb, timeout(500));
  assert_eq!(t.count("override_message_timeout_ignored"), 3);
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"x-a"),
    Some(&b"1"[..])
  );
  assert_eq!(t.count("stream_msgs_received"), 0);
  t.run(|| f.on_scheduled(&mut cb, 2));
  assert!(cb.replies.is_empty(), "the first timer is gone");
  t.run(|| f.on_scheduled(&mut cb, 4));
  assert_eq!(cb.replies[0].status, 504);

  let mut t = T::new(|c| c.max_message_timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 1)));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.respond(&mut f, &mut cb, timeout(100));
  assert_eq!(
    t.count("override_message_timeout_ignored"),
    1,
    "nothing is waited for"
  );
}

// gRPC errors and closes.

#[test]
fn a_grpc_error_fails_closed_with_its_details() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  cb.stream_details.push((1, "via_upstream".to_string()));
  t.run(|| f.on_http_stream_headers(&mut cb, 1, &headers(&[(":status", "200")]), false));
  t.run(|| {
    f.on_http_stream_trailers(
      &mut cb,
      1,
      &headers(&[("grpc-status", "13"), ("grpc-message", "bo om")]),
    )
  });
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(
    cb.replies[0].details,
    "ext_proc_error_gRPC_error_13{bo_om{via_upstream}}"
  );
  assert!(cb.reset_streams.is_empty(), "the stream is over");
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("streams_failed", 1),
      ("server_half_closed", 1),
      ("immediate_responses_sent", 1),
    ])
  );
}

#[test]
fn a_grpc_error_fails_open_if_allowed() {
  let mut t = T::new(|c| c.failure_mode_allow = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| f.on_http_stream_trailers(&mut cb, 1, &headers(&[("grpc-status", "14")])));
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("streams_failed", 1),
      ("server_half_closed", 2),
      ("streams_closed", 1),
      ("failure_mode_allowed", 1),
    ])
  );
}

#[test]
fn a_clean_close_passes_the_stream_unprocessed() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| {
    f.on_http_stream_headers(
      &mut cb,
      1,
      &headers(&[(":status", "200"), ("grpc-status", "0")]),
      true,
    )
  });
  assert!(cb.replies.is_empty());
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(t.canceled(), [1]);
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_started", 1),
      ("stream_msgs_sent", 1),
      ("streams_closed", 1),
      ("server_half_closed", 1),
    ])
  );
}

#[test]
fn http_failures_of_the_stream_are_grpc_errors() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  cb.stream_details.push((1, "via_upstream".to_string()));
  t.run(|| f.on_http_stream_headers(&mut cb, 1, &headers(&[(":status", "503")]), false));
  assert_eq!(
    cb.replies[0].details,
    "ext_proc_error_gRPC_error_14{via_upstream}"
  );
  assert_eq!(cb.reset_streams, [1]);

  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  cb.stream_details.push((
    1,
    "upstream_reset_after_response_started{remote_reset}".to_string(),
  ));
  t.run(|| f.on_http_stream_reset(&mut cb, 1));
  assert_eq!(
    cb.replies[0].details,
    "ext_proc_error_gRPC_error_13{upstream_reset_after_response_started{remote_reset}}"
  );
  assert!(cb.reset_streams.is_empty());

  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| f.on_http_stream_data(&mut cb, 1, b"", true));
  assert_eq!(cb.replies[0].details, "ext_proc_error_gRPC_error_2{}");
  t.run(|| f.on_http_stream_reset(&mut cb, 2));
  assert_eq!(cb.replies.len(), 1, "another stream");
}

#[test]
fn a_stream_that_cannot_start_is_unavailable() {
  for (e, details) in [
    (
      HttpCalloutError::ClusterNotFound,
      "ext_proc_error_gRPC_error_14{Cluster_not_available}",
    ),
    (
      HttpCalloutError::CannotCreateRequest,
      "ext_proc_error_gRPC_error_14{no_healthy_upstream{no_healthy_upstream}}",
    ),
  ] {
    let mut t = T::new(|_| {});
    let mut f = t.filter();
    let mut cb = get_request();
    cb.callout_error = Some(e);
    assert_eq!(
      t.request_headers(&mut f, &mut cb, true),
      HeadersStatus::StopIteration
    );
    assert_eq!(cb.replies[0].details, details);
    assert_eq!(
      t.counts(),
      counts(&[
        ("streams_failed", 1),
        ("server_half_closed", 1),
        ("immediate_responses_sent", 1),
      ])
    );
    let mut t = T::new(|c| c.failure_mode_allow = true);
    let mut f = t.filter();
    let mut cb = get_request();
    cb.callout_error = Some(e);
    assert_eq!(
      t.request_headers(&mut f, &mut cb, true),
      HeadersStatus::Continue
    );
    assert!(cb.replies.is_empty());
    assert_eq!(
      t.response_headers(&mut f, &mut cb, true),
      HeadersStatus::Continue
    );
    assert_eq!(cb.callouts.len(), 0, "never again");
    assert_eq!(t.count("failure_mode_allowed"), 1);
  }
}

#[test]
fn the_end_of_the_stream_closes_the_side_stream() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| f.on_stream_complete(&mut cb));
  assert!(half_closed(&cb));
  assert_eq!(t.canceled(), [1]);
  assert_eq!(t.count("streams_closed"), 1);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 0);
}

// Mode overrides.

fn override_mode(f: impl FnOnce(&mut ProcessingMode)) -> ProcessingResponse {
  let mut r = request_headers(|_| {});
  r.mode_override = Some(with(f));
  r
}

#[test]
fn a_mode_override_needs_the_filter_s_leave() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| m.response_header_mode = SKIP),
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );

  let mut t = T::new(|c| c.allow_mode_override = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| m.response_header_mode = SKIP),
  );
  assert!(half_closed(&cb));
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
}

#[test]
fn allowed_override_modes_match_exactly() {
  let allowed = |c: &mut ExternalProcessor| {
    c.allow_mode_override = true;
    c.allowed_override_modes = vec![with(|m: &mut ProcessingMode| {
      m.response_header_mode = SKIP;
      m.request_header_mode = SEND;
    })];
  };
  for (m, sent_response) in [
    (
      Box::new(|m: &mut ProcessingMode| m.response_header_mode = SKIP)
        as Box<dyn FnOnce(&mut ProcessingMode)>,
      false,
    ),
    (
      Box::new(|m: &mut ProcessingMode| {
        m.response_header_mode = SKIP;
        m.request_header_mode = SKIP;
      }),
      false,
    ),
    (
      Box::new(|m: &mut ProcessingMode| m.response_header_mode = SEND),
      true,
    ),
    (
      Box::new(|m: &mut ProcessingMode| {
        m.response_header_mode = SKIP;
        m.response_trailer_mode = SKIP;
      }),
      true,
    ),
    (
      Box::new(|m: &mut ProcessingMode| {
        m.response_header_mode = SKIP;
        m.response_body_mode = STREAMED;
      }),
      true,
    ),
  ] {
    let mut t = T::new(allowed);
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, true);
    t.respond(&mut f, &mut cb, override_mode(m));
    t.response_headers(&mut f, &mut cb, true);
    assert_eq!(sent(&cb).len() == 2, sent_response);
  }
}

#[test]
fn an_override_alone_is_unhandled_after_it_applies() {
  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  let mut r = ProcessingResponse::default();
  r.mode_override = Some(with(|m: &mut ProcessingMode| m.response_header_mode = SKIP));
  t.respond(&mut f, &mut cb, r);
  assert_eq!(t.count("spurious_msgs_received"), 1);
  assert_eq!(cb.continued_decoding, 1);
}

// Route configurations.

fn per_route(f: impl FnOnce(&mut ExtProcOverrides)) -> RouteConfig {
  new_route_config(
    &with(|c: &mut ExtProcPerRoute| c.r#override = Some(Override::Overrides(with(f))))
      .encode_to_vec(),
  )
  .unwrap()
}

fn disabled() -> RouteConfig {
  new_route_config(
    &with(|c: &mut ExtProcPerRoute| c.r#override = Some(Override::Disabled(true))).encode_to_vec(),
  )
  .unwrap()
}

#[test]
fn a_route_may_disable_processing() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![disabled(), Arc::new(1u32)];
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert!(cb.streams.is_empty());
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![disabled(), per_route(|_| {})];
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration,
    "a more specific override enables it again"
  );
}

#[test]
fn a_route_s_mode_replaces_the_filter_s_whole() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![
    per_route(|o| o.processing_mode = mode(|m| m.request_header_mode = SKIP)),
    per_route(|o| o.failure_mode_allow = Some(with(|b: &mut BoolValue| b.value = true))),
  ];
  assert_eq!(
    t.request_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  cb.request_trailers = Some(headers(&[]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
  let p = sent(&cb)[0].protocol_config.unwrap();
  assert_eq!(p.request_body_mode, NONE);
  t.run(|| f.on_scheduled(&mut cb, 3));
  assert!(cb.replies.is_empty(), "the route allows failing open");
  assert_eq!(cb.continued_encoding, 1);
}

#[test]
fn a_route_may_change_the_service() {
  let mut t = T::new(|c| {
    c.grpc_service.as_mut().unwrap().initial_metadata = vec![md("x-m", "filter"), md("x-f", "1")];
  });
  let metadata = |cb: &FakeCallbacks| -> Vec<(String, String)> {
    cb.callouts[0]
      .headers
      .iter()
      .filter(|(k, _)| k.starts_with(b"x-"))
      .map(|(k, v)| {
        (
          String::from_utf8(k.clone()).unwrap(),
          String::from_utf8(v.clone()).unwrap(),
        )
      })
      .collect()
  };
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![
    per_route(|o| o.grpc_initial_metadata = vec![md("x-m", "less"), md("x-l", "1")]),
    per_route(|o| o.grpc_initial_metadata = vec![md("x-m", "more")]),
  ];
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(cb.callouts[0].cluster, "ext");
  assert_eq!(
    metadata(&cb),
    owned(&[("x-m", "more"), ("x-f", "1"), ("x-l", "1")])
  );
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![
    per_route(|o| o.grpc_service = Some(grpc_service("other"))),
    per_route(|o| o.grpc_initial_metadata = vec![md("x-r", "1")]),
  ];
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(cb.callouts[0].cluster, "other");
  assert_eq!(
    metadata(&cb),
    owned(&[("x-r", "1")]),
    "the filter's metadata is not inherited"
  );
}

#[test]
fn a_route_s_namespaces_replace_the_filter_s_by_message() {
  let options = |forward: &[&str], receive: Option<&[&str]>| {
    let forward: Vec<String> = forward.iter().map(|s| s.to_string()).collect();
    let receive: Option<Vec<String>> = receive.map(|r| r.iter().map(|s| s.to_string()).collect());
    Some(with(move |o: &mut MetadataOptions| {
      o.forwarding_namespaces = Some(with(|n: &mut MetadataNamespaces| n.untyped = forward));
      o.receiving_namespaces = receive.map(|r| with(|n: &mut MetadataNamespaces| n.untyped = r));
    }))
  };
  let mut t = T::new(|c| c.metadata_options = options(&["a"], Some(&["a"])));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.dynamic_metadata
    .filter_metadata
    .insert("a".into(), fields("k", "v"));
  cb.dynamic_metadata
    .filter_metadata
    .insert("b".into(), fields("k", "v"));
  cb.routes = vec![per_route(move |o| {
    o.metadata_options = options(&["b"], None)
  })];
  t.request_headers(&mut f, &mut cb, true);
  let m = sent(&cb)[0].metadata_context.clone().unwrap();
  assert_eq!(m.filter_metadata.keys().collect::<Vec<_>>(), ["b"]);
  let mut r = request_headers(|_| {});
  r.dynamic_metadata = Some(metadata_struct("a", "new", "1"));
  t.respond(&mut f, &mut cb, r);
  assert_eq!(
    cb.dynamic_metadata.filter_metadata["a"].fields.len(),
    2,
    "still the filter's"
  );

  let mut f = t.filter();
  let mut cb = get_request();
  cb.dynamic_metadata
    .filter_metadata
    .insert("a".into(), fields("k", "v"));
  cb.routes = vec![per_route(|_| {})];
  t.request_headers(&mut f, &mut cb, true);
  let m = sent(&cb)[0].metadata_context.clone().unwrap();
  assert_eq!(m.filter_metadata.keys().collect::<Vec<_>>(), ["a"]);
}

#[test]
fn the_route_merges_once_per_stream() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.routes = vec![disabled()];
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![disabled()];
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue,
    "merged on the response if not on the request"
  );
}

#[test]
fn merging_keeps_the_most_specific_values() {
  let less = PerRoute {
    mode: Some(Mode {
      request_header: SKIP,
      ..Mode::default()
    }),
    grpc_service: Some(grpc_service("less")),
    failure_mode_allow: Some(true),
    initial_metadata: vec![md("a", "1"), md("a", "2"), md("b", "1")],
    ..PerRoute::default()
  };
  let more = PerRoute {
    initial_metadata: vec![md("a", "3"), md("A", "4")],
    ..PerRoute::default()
  };
  let m = PerRoute::merged(&less, &more);
  assert_eq!(m.mode, less.mode);
  assert_eq!(m.grpc_service, less.grpc_service);
  assert_eq!(m.failure_mode_allow, Some(true));
  assert_eq!(
    m.initial_metadata,
    [md("a", "3"), md("a", "3"), md("b", "1"), md("A", "4")]
  );
  let off = PerRoute {
    disabled: true,
    ..PerRoute::default()
  };
  let m = PerRoute::merged(&less, &off);
  assert!(m.disabled);
  assert_eq!(m.mode, None);
  assert!(!PerRoute::merged(&off, &more).disabled);
}

#[test]
fn whitespace_in_details_becomes_underscores() {
  assert_eq!(
    replace_all_empty_space("a b\tc\nd\re\x0bf\x0cg"),
    "a_b_c_d_e_f_g"
  );
  assert_eq!(replace_all_empty_space("ü"), "ü");
}

#[test]
fn the_override_key_leaves_out_the_request_header_mode() {
  let a = Mode {
    request_header: SKIP,
    response_header: SEND,
    ..Mode::default()
  };
  let b = Mode {
    response_header: SEND,
    ..Mode::default()
  };
  assert_eq!(a.key(), b.key());
  assert_ne!(
    b.key(),
    Mode {
      response_header: DEFAULT_MODE,
      ..b
    }
    .key()
  );
  assert_eq!(
    Mode {
      response_header: 1,
      request_body: 2,
      response_body: 3,
      request_trailer: 1,
      response_trailer: 2,
      request_header: 2,
    }
    .key(),
    213_210
  );
}

#[test]
fn proto_headers_stay_in_map_order() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("b", "1"), ("a", "2"), ("b", "3")]);
  t.request_headers(&mut f, &mut cb, true);
  let h: ProtoHeaderMap = match &sent(&cb)[0].request {
    Some(Request::RequestHeaders(h)) => h.headers.clone().unwrap(),
    _ => panic!(),
  };
  let keys: Vec<_> = h.headers.iter().map(|h| h.key.as_str()).collect();
  assert_eq!(keys, [":path", "b", "a", "b"]);
}

// Gaps found by mutating the filter.

#[test]
fn every_mode_field_is_validated() {
  let pgv =
    |s: &str| format!("Proto constraint validation failed (ExternalProcessorValidationError.{s})");
  for (f, field) in [
    (
      Box::new(|m: &mut ProcessingMode| m.response_header_mode = 3)
        as Box<dyn FnOnce(&mut ProcessingMode)>,
      "ResponseHeaderMode",
    ),
    (
      Box::new(|m: &mut ProcessingMode| m.request_trailer_mode = 3),
      "RequestTrailerMode",
    ),
  ] {
    assert_eq!(
      error(|c| c.processing_mode = mode(f)),
      pgv(&format!(
        "ProcessingMode: embedded message failed validation | caused by \
         ProcessingModeValidationError.{field}: value must be one of the defined enum values"
      ))
    );
  }
  assert_eq!(
    error(|c| {
      c.forward_rules = Some(with(|r: &mut HeaderForwardingRules| {
        r.disallowed_headers = Some(ListStringMatcher::default())
      }))
    }),
    pgv(
      "ForwardRules: embedded message failed validation | caused by \
       HeaderForwardingRulesValidationError.DisallowedHeaders: embedded message failed validation \
       | caused by ListStringMatcherValidationError.Patterns: value must contain at least 1 \
       item(s)"
    )
  );
}

#[test]
fn every_conflicting_setting_is_rejected() {
  assert_eq!(
    error(|c| {
      c.disable_clear_route_cache = true;
      c.route_cache_action = RouteCacheAction::Retain as i32;
    }),
    "disable_clear_route_cache and route_cache_action can not be set to none-default at the same \
     time."
  );
  for f in [
    Box::new(|m: &mut ProcessingMode| m.response_body_mode = BUFFERED)
      as Box<dyn FnOnce(&mut ProcessingMode)>,
    Box::new(|m: &mut ProcessingMode| m.response_trailer_mode = SEND),
  ] {
    assert_eq!(
      error(|c| {
        c.grpc_service = None;
        c.http_service = Some(ExtProcHttpService::default());
        c.processing_mode = mode(f);
      }),
      "If the ext_proc filter is configured with http_service instead of gRPC service, then the \
       processing modes of this filter can not be configured to send body or trailer."
    );
  }
  let ext = Some(with(|e: &mut TypedExtensionConfig| {
    e.name = "x".to_string()
  }));
  assert_eq!(
    new_route_config(
      &with(|c: &mut ExtProcPerRoute| {
        c.r#override = Some(Override::Overrides(with(|o: &mut ExtProcOverrides| {
          o.processing_request_modifier = ext
        })))
      })
      .encode_to_vec()
    )
    .err()
    .unwrap(),
    "ext_proc: processing_request_modifier is not supported"
  );
}

#[test]
fn streams_never_time_out() {
  let timeout = |s: &mut GrpcService| s.timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 5));
  let mut t = T::new(|c| timeout(c.grpc_service.as_mut().unwrap()));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(cb.callouts[0].timeout_ms, 0);
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![per_route(|o| {
    let mut s = grpc_service("other");
    timeout(&mut s);
    o.grpc_service = Some(s);
  })];
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(cb.callouts[0].cluster, "other");
  assert_eq!(cb.callouts[0].timeout_ms, 0);
}

#[test]
fn sending_bodies_without_waiting_is_told_and_blocks_overrides() {
  let mut t = T::new(|c| {
    c.send_body_without_waiting_for_header_response = true;
    c.allow_mode_override = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  assert!(
    sent(&cb)[0]
      .protocol_config
      .unwrap()
      .send_body_without_waiting_for_header_response
  );
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| m.response_header_mode = SKIP),
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
}

#[test]
fn initial_metadata_that_cannot_be_sent_fails_each_stream() {
  let details = "ext_proc_error_gRPC_error_13{:-prefixed_or_host_headers_may_not_be_modified}";
  let mut t = T::new(|c| {
    c.grpc_service.as_mut().unwrap().initial_metadata = vec![md(":path", "/x")];
  });
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration
  );
  assert!(cb.streams.is_empty());
  assert_eq!(cb.replies[0].details, details);
  assert_eq!(
    t.counts(),
    counts(&[
      ("streams_failed", 1),
      ("server_half_closed", 1),
      ("immediate_responses_sent", 1),
    ])
  );

  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![per_route(|o| {
    o.grpc_initial_metadata = vec![md("host", "x")]
  })];
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(cb.replies[0].details, details);
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![per_route(|o| {
    let mut s = grpc_service("other");
    s.initial_metadata = vec![md(":authority", "x")];
    o.grpc_service = Some(s);
  })];
  t.request_headers(&mut f, &mut cb, true);
  assert_eq!(cb.replies[0].details, details);

  let mut t = T::new(|c| {
    c.failure_mode_allow = true;
    c.grpc_service.as_mut().unwrap().initial_metadata = vec![md(":path", "/x")];
  });
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert!(cb.replies.is_empty());
  assert_eq!(t.count("failure_mode_allowed"), 1);
}

#[test]
fn an_override_keeps_the_modes_it_leaves_default() {
  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.processing_mode = mode(|m| m.response_trailer_mode = SEND);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| m.response_header_mode = SKIP),
  );
  assert!(!half_closed(&cb), "the response trailers are still owed");
  assert_eq!(
    t.response_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  cb.response_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_response_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert!(matches!(
    sent(&cb)[1].request,
    Some(Request::ResponseTrailers(_))
  ));
}

#[test]
fn an_override_of_the_request_header_mode_keeps_the_stream_open() {
  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.processing_mode = mode(|m| m.request_header_mode = SKIP);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.response_headers(&mut f, &mut cb, true);
  let mut r = response_headers(|_| {});
  r.mode_override = Some(with(|m: &mut ProcessingMode| m.request_header_mode = SEND));
  t.respond(&mut f, &mut cb, r);
  assert_eq!(cb.continued_encoding, 1);
  assert!(!half_closed(&cb));
}

#[test]
fn overrides_with_a_body_or_out_of_turn_are_ignored() {
  let mut t = T::new(|c| c.allow_mode_override = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| {
      m.response_header_mode = SKIP;
      m.request_body_mode = BodySendMode::Grpc as i32;
    }),
  );
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration,
    "GRPC bodies are not processed"
  );

  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.processing_mode = mode(|m| m.request_trailer_mode = SEND);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  let mut r = trailers_response(DEC, None);
  r.mode_override = Some(with(|m: &mut ProcessingMode| m.response_header_mode = SKIP));
  t.respond(&mut f, &mut cb, r);
  assert_eq!(cb.continued_decoding, 2);
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::StopIteration,
    "no headers were waited for"
  );
}

#[test]
fn the_more_specific_route_wins_each_field() {
  let namespaces = |n: &str| {
    Some(Namespaces {
      untyped: vec![n.to_string()],
      typed: Vec::new(),
    })
  };
  let less = PerRoute {
    mode: Some(Mode {
      request_header: SKIP,
      ..Mode::default()
    }),
    grpc_service: Some(grpc_service("less")),
    failure_mode_allow: Some(true),
    metadata: MetadataSettingsPerRoute {
      forwarding: namespaces("f"),
      receiving: namespaces("r"),
    },
    ..PerRoute::default()
  };
  let more = PerRoute {
    mode: Some(Mode {
      response_header: SKIP,
      ..Mode::default()
    }),
    grpc_service: Some(grpc_service("more")),
    failure_mode_allow: Some(false),
    ..PerRoute::default()
  };
  let m = PerRoute::merged(&less, &more);
  assert_eq!(m.mode, more.mode);
  assert_eq!(m.grpc_service, more.grpc_service);
  assert_eq!(m.failure_mode_allow, Some(false));
  assert_eq!(m.metadata.forwarding, namespaces("f"));
  assert_eq!(m.metadata.receiving, namespaces("r"));
}

#[test]
fn a_route_s_receiving_namespaces_apply() {
  let options = |receive: &str| {
    let receive = receive.to_string();
    Some(with(move |o: &mut MetadataOptions| {
      o.receiving_namespaces = Some(with(|n: &mut MetadataNamespaces| n.untyped = vec![receive]));
    }))
  };
  let mut t = T::new(|c| c.metadata_options = options("a"));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.routes = vec![per_route(move |o| o.metadata_options = options("b"))];
  t.request_headers(&mut f, &mut cb, true);
  let mut r = request_headers(|_| {});
  let mut s = metadata_struct("a", "k", "1");
  s.fields.extend(metadata_struct("b", "k", "1").fields);
  r.dynamic_metadata = Some(s);
  t.respond(&mut f, &mut cb, r);
  assert_eq!(
    cb.dynamic_metadata
      .filter_metadata
      .keys()
      .collect::<Vec<_>>(),
    ["b"]
  );
}

#[test]
fn trailers_carry_the_metadata_context() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.request_trailer_mode = SEND;
    });
    c.metadata_options = Some(with(|o: &mut MetadataOptions| {
      o.forwarding_namespaces = Some(with(|n: &mut MetadataNamespaces| {
        n.untyped = vec!["a".into()]
      }))
    }));
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.dynamic_metadata
    .filter_metadata
    .insert("a".into(), fields("k", "v"));
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  let m = sent(&cb)[0].metadata_context.clone().unwrap();
  assert_eq!(m.filter_metadata.keys().collect::<Vec<_>>(), ["a"]);
}

fn applied(t: &mut T, cb: FakeCallbacks, m: HeaderMutation) -> FakeCallbacks {
  let mut cb = cb;
  let mut f = t.filter();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.header_mutation = Some(m)),
  );
  cb
}

#[test]
fn mutations_lower_case_names_before_checking_them() {
  let mut t = T::new(|_| {});
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"x-envoy-foo", b"1");
  let cb = applied(
    &mut t,
    cb,
    mutation(
      vec![set("X-Envoy-Bar", "1", None), set("Host", "other", None)],
      &["X-A", "X-Envoy-Foo"],
    ),
  );
  assert_eq!(
    pairs(cb.request_headers.as_ref()),
    owned(&[
      (":method", "GET"),
      (":path", "/a"),
      (":authority", "host"),
      ("x-envoy-foo", "1")
    ])
  );
  assert_eq!(t.count("rejected_header_mutations"), 3);
}

#[test]
fn a_mutation_that_sets_the_deprecated_append_fails_as_a_whole() {
  for append in [true, false] {
    let mut t = T::new(|c| c.status_on_error = status(503));
    let (cb, _) = failed_mutation(
      &mut t,
      mutation(
        vec![set("x-z", "1", None), set("x-a", "2", Some(append))],
        &["x-a"],
      ),
    );
    assert_eq!(cb.replies.len(), 1);
    assert_eq!(cb.replies[0].status, 503);
    assert_eq!(
      cb.replies[0].details,
      "header_mutation_set_uses_deprecated_append"
    );
    assert_eq!(
      pairs(cb.request_headers.as_ref()),
      owned(&[
        (":method", "GET"),
        (":path", "/a"),
        (":authority", "host"),
        ("x-a", "1")
      ]),
      "nothing of it is applied"
    );
    assert_eq!(t.count("rejected_header_mutations"), 1);
  }

  // Of an immediate response, the reply goes without the headers of such a mutation.
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  let r = immediate(|i| {
    i.status = status(403);
    i.headers = Some(mutation(
      vec![set("x-a", "1", None), set("x-a", "2", Some(true))],
      &["x-r"],
    ));
  });
  t.run(|| f.on_http_stream_data(&mut cb, 1, &grpc::frame(&r.encode_to_vec()), false));
  assert_eq!(cb.replies.len(), 1);
  assert_eq!(cb.replies[0].status, 403);
  assert!(cb.replies[0].headers.is_empty());
}

#[test]
fn mutation_limits_count_names_and_allow_exactly_100() {
  let mut t = T::new(|_| {});
  let cb = applied(&mut t, get_request(), mutation(vec![], &["x"; 100]));
  assert!(cb.replies.is_empty());
  let cb = applied(
    &mut t,
    get_request(),
    mutation(vec![set(&"k".repeat(60 * 1024), "", None)], &[]),
  );
  assert_eq!(
    cb.replies[0].details,
    "header_mutation_result_exceeds_limit"
  );
}

#[test]
fn a_failed_remove_counts_as_rejected() {
  let mut t = T::new(|c| {
    c.mutation_rules = Some(with(|r: &mut HeaderMutationRules| {
      r.disallow_is_error = Some(with(|b: &mut BoolValue| b.value = true))
    }));
  });
  let (cb, _) = failed_mutation(&mut t, mutation(vec![], &[":path"]));
  assert_eq!(
    cb.replies[0].details,
    "header_mutation_remove_headers_failed"
  );
  assert_eq!(t.count("rejected_header_mutations"), 1);
}

#[test]
fn immediate_response_edges() {
  for (s, expected) in [(status(199), 200), (status(-1), 200), (status(200), 200)] {
    let mut t = T::new(|_| {});
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, true);
    t.respond(&mut f, &mut cb, immediate(|i| i.status = s));
    assert_eq!(cb.replies[0].status, expected);
  }
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    immediate(|i| {
      i.headers = Some(mutation(
        vec![set("X-B", "1", None), set("content-length", "5", None)],
        &["X-R"],
      ))
    }),
  );
  assert_eq!(
    cb.replies[0].headers,
    [
      (b"x-b".to_vec(), b"1".to_vec()),
      (b"content-length".to_vec(), b"5".to_vec())
    ]
  );
  assert_eq!(
    cb.replies[0].remove_headers,
    [b"x-r".to_vec(), b"x-b".to_vec(), b"content-length".to_vec()]
  );
}

#[test]
fn retaining_the_route_cache_counts_only_asked_clears() {
  let mut t = T::new(|c| c.route_cache_action = RouteCacheAction::Retain as i32);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.header_mutation = Some(HeaderMutation::default())),
  );
  assert_eq!(t.count("clear_route_cache_disabled"), 0);
}

#[test]
fn a_headers_response_to_trailers_is_spurious() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.request_trailer_mode = SEND;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.replies[0].details, "spurious_message");
}

#[test]
fn trailers_after_a_replace_are_not_sent() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.status = ResponseStatus::ContinueAndReplace as i32),
  );
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1);
}

#[test]
fn every_kind_of_response_may_carry_metadata() {
  let receiving = |c: &mut ExternalProcessor| {
    c.processing_mode = mode(|m| m.request_trailer_mode = SEND);
    c.metadata_options = Some(with(|o: &mut MetadataOptions| {
      o.receiving_namespaces = Some(with(|n: &mut MetadataNamespaces| {
        n.untyped = vec!["a".into()]
      }))
    }));
  };
  let with_metadata = |mut r: ProcessingResponse| {
    r.dynamic_metadata = Some(metadata_struct("a", "k", "v"));
    r
  };
  for (r, trailers) in [
    (with_metadata(trailers_response(DEC, None)), true),
    (
      with_metadata(response(Response::RequestBody(BodyResponse::default()))),
      false,
    ),
    (
      with_metadata(response(Response::StreamedImmediateResponse(
        StreamedImmediateResponse::default(),
      ))),
      false,
    ),
    (with_metadata(immediate(|_| {})), false),
  ] {
    let mut t = T::new(receiving);
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, false);
    if trailers {
      t.respond(&mut f, &mut cb, request_headers(|_| {}));
      cb.request_trailers = Some(headers(&[("x-t", "1")]));
      t.run(|| f.on_request_trailers(&mut cb));
    }
    t.respond(&mut f, &mut cb, r);
    assert!(
      cb.dynamic_metadata.filter_metadata.contains_key("a"),
      "{trailers}"
    );
  }
}

#[test]
fn trailers_alone_keep_the_stream_open() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.response_header_mode = SKIP;
      m.response_trailer_mode = SEND;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(!half_closed(&cb));
  assert_eq!(
    t.response_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  assert!(!half_closed(&cb));
  cb.response_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_response_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert_eq!(sent(&cb).len(), 2);
}

#[test]
fn a_body_that_ended_lets_the_stream_close_after_the_headers_response() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.response_header_mode = SKIP;
      m.request_trailer_mode = SEND;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.run(|| f.on_request_body(&mut cb, true));
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(half_closed(&cb));
}

#[test]
fn the_request_s_pending_trailers_keep_the_stream_open() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.response_header_mode = SKIP;
      m.request_trailer_mode = SEND;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue
  );
  assert!(!half_closed(&cb));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  assert_eq!(sent(&cb).len(), 2);
}

#[test]
fn trailers_that_cannot_open_the_stream_stop() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.response_header_mode = SKIP;
      m.request_trailer_mode = SEND;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert_eq!(cb.replies.len(), 1);
}

#[test]
fn a_continued_direction_is_not_continued_again() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, true);
  t.run(|| f.on_http_stream_trailers(&mut cb, 1, &headers(&[("grpc-status", "0")])));
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(cb.continued_encoding, 1);
}

#[test]
fn timer_edges() {
  let mut t = T::new(|c| c.max_message_timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 5)));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  let mut r = ProcessingResponse::default();
  r.override_message_timeout = Some(with(|d: &mut ProtoDuration| {
    d.seconds = 1;
    d.nanos = -1;
  }));
  t.respond(&mut f, &mut cb, r);
  assert_eq!(t.count("override_message_timeout_ignored"), 1);

  // An error reply stops the timer.
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(t.canceled(), [1]);

  // A timeout stops the other direction's timer.
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.response_headers(&mut f, &mut cb, true);
  assert_eq!(t.scheduled().len(), 2);
  t.run(|| f.on_scheduled(&mut cb, 2));
  assert_eq!(cb.replies[0].status, 504);
  assert_eq!(t.canceled(), [2]);

  // The stream's end stops the response's timer.
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, true);
  t.run(|| f.on_stream_complete(&mut cb));
  assert_eq!(t.canceled(), [1, 2]);
}

#[test]
fn an_error_reply_ends_processing() {
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(cb.replies.len(), 1);
  assert_eq!(
    t.response_headers(&mut f, &mut cb, true),
    HeadersStatus::Continue,
    "the reply's own headers pass"
  );
  assert_eq!(cb.streams.len(), 1);
}

#[test]
fn grpc_error_details_edges() {
  for (trailers, details) in [
    (vec![("grpc-status", "x")], "ext_proc_error_gRPC_error_-1{}"),
    (
      vec![("grpc-status", "13"), ("grpc-message", "boom")],
      "ext_proc_error_gRPC_error_13{boom}",
    ),
  ] {
    let mut t = T::new(|c| c.status_on_error = status(503));
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, true);
    t.run(|| f.on_http_stream_trailers(&mut cb, 1, &headers(&trailers)));
    assert_eq!(cb.replies[0].status, 503);
    assert_eq!(cb.replies[0].details, details);
  }
  let mut t = T::new(|_| {});
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.run(|| f.on_http_stream_data(&mut cb, 1, &grpc::frame(b"\xff\xff"), true));
  assert_eq!(cb.replies[0].details, "ext_proc_error_gRPC_error_13{}");
  assert!(cb.reset_streams.is_empty(), "the stream ended");
}

// Buffered bodies.

fn buffered(f: impl FnOnce(&mut ProcessingMode)) -> impl FnOnce(&mut ExternalProcessor) {
  |c: &mut ExternalProcessor| {
    c.processing_mode = mode(|m| {
      m.request_body_mode = BUFFERED;
      f(m);
    })
  }
}

fn body_response(d: usize, f: impl FnOnce(&mut CommonResponse)) -> ProcessingResponse {
  let b = with(|b: &mut BodyResponse| b.response = Some(with(f)));
  response(
    if d == DEC {
      Response::RequestBody(b)
    } else {
      Response::ResponseBody(b)
    },
  )
}

fn new_body(b: &str) -> Option<BodyMutation> {
  let b = b.as_bytes().to_vec();
  Some(with(|m: &mut BodyMutation| {
    m.mutation = Some(BodyMutationKind::Body(b))
  }))
}

fn clear_body(clear: bool) -> Option<BodyMutation> {
  Some(with(|m: &mut BodyMutation| {
    m.mutation = Some(BodyMutationKind::ClearBody(clear))
  }))
}

fn sent_body(r: &ProcessingRequest) -> (&str, bool) {
  match &r.request {
    Some(Request::RequestBody(b) | Request::ResponseBody(b)) => {
      (std::str::from_utf8(&b.body).unwrap(), b.end_of_stream)
    },
    r => panic!("{r:?}"),
  }
}

impl T {
  /// Runs a body chunk through the filter, and buffers it as the filter chain does on a stop.
  fn body(
    &mut self,
    f: &mut Filter,
    cb: &mut FakeCallbacks,
    d: usize,
    chunk: &str,
    end: bool,
  ) -> DataStatus {
    cb.received = Some(chunk.as_bytes().to_vec());
    let status = self.run(|| {
      if d == DEC {
        f.on_request_body(cb, end)
      } else {
        f.on_response_body(cb, end)
      }
    });
    let chunk = cb.received.take().unwrap();
    if matches!(
      status,
      DataStatus::StopIterationAndBuffer | DataStatus::StopIterationAndWatermark
    ) {
      let buffered = if d == DEC {
        &mut cb.buffered
      } else {
        &mut cb.buffered_response
      };
      buffered.get_or_insert_with(Vec::new).extend(chunk);
    }
    status
  }
}

#[test]
fn a_buffered_request_body_goes_to_the_service_whole() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 0, "the headers wait for the body");
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", false),
    DataStatus::StopIterationAndBuffer
  );
  assert_eq!(sent(&cb).len(), 1);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "c", true),
    DataStatus::StopIterationAndBuffer
  );
  let body = &sent(&cb)[1];
  assert_eq!(sent_body(body), ("abc", true));
  assert!(body.metadata_context.is_some());
  assert!(body.protocol_config.is_none());
  assert_eq!(t.scheduled().len(), 2);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| {
      c.header_mutation = Some(mutation(vec![set("x-b", "1", None)], &[]));
      c.body_mutation = new_body("xyz");
    }),
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b"xyz"[..]));
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"x-b"),
    Some(&b"1"[..])
  );
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(t.canceled(), [1, 2]);
  assert_eq!(t.count("stream_msgs_received"), 2);
  assert!(!half_closed(&cb), "a buffered body never says it ended");
}

#[test]
fn the_protocol_configuration_tells_the_body_modes() {
  let mut t = T::new(buffered(|m| m.response_body_mode = BUFFERED));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  let p = sent(&cb)[0].protocol_config.unwrap();
  assert_eq!(
    (p.request_body_mode, p.response_body_mode),
    (BUFFERED, BUFFERED)
  );
}

#[test]
fn a_body_that_came_while_the_headers_were_out_follows_their_response() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "abc", true),
    DataStatus::StopIterationAndBuffer
  );
  assert_eq!(sent(&cb).len(), 1);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent_body(&sent(&cb)[1]), ("abc", true));
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.buffered.as_deref(), Some(&b"abc"[..]));
  assert_eq!(cb.continued_decoding, 1);

  // With trailers, the body did not end the stream.
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn trailers_complete_a_buffered_body() {
  let mut t = T::new(buffered(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::RequestTrailers(_))
  ));
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, trailers_response(DEC, None));
  assert_eq!(cb.continued_decoding, 1);

  // Trailers the service does not want leave the body its last answer.
  let mut t = T::new(buffered(|m| m.response_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.continued_decoding, 1);
  assert!(half_closed(&cb));
}

#[test]
fn trailers_without_a_body_go_on() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1);

  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent(&cb).len(), 1);
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_request_without_a_body_does_not_wait_for_one() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(sent(&cb).len(), 1);
}

#[test]
fn a_new_body_must_be_as_long_as_the_content_length_says() {
  for (length, body, error) in [
    ("3", new_body("abc"), false),
    ("3", new_body("toolong"), true),
    ("3", clear_body(true), true),
    ("3", clear_body(false), true),
    (" +3", new_body("toolong"), true),
    ("x", new_body("toolong"), false),
  ] {
    let mut t = T::new(|c| {
      buffered(|_| {})(c);
      c.failure_mode_allow = true;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.request_headers
      .as_mut()
      .unwrap()
      .add(b"content-length", length.as_bytes());
    t.request_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    t.body(&mut f, &mut cb, DEC, "abc", true);
    t.respond(
      &mut f,
      &mut cb,
      body_response(DEC, |c| c.body_mutation = body),
    );
    if error {
      assert_eq!(cb.replies[0].status, 500, "{length}");
      assert_eq!(
        cb.replies[0].details,
        "mismatch_between_content_length_and_the_length_of_the_mutated_body"
      );
      assert_eq!(cb.buffered.as_deref(), Some(&b"abc"[..]));
      assert_eq!(t.count("stream_msgs_received"), 2);
    } else {
      assert!(cb.replies.is_empty(), "{length}");
    }
  }
}

#[test]
fn skipped_headers_lose_their_content_length() {
  let skip = |allow: bool| {
    move |c: &mut ExternalProcessor| {
      buffered(|m| {
        m.request_header_mode = SKIP;
        m.response_header_mode = SKIP;
        m.response_body_mode = BUFFERED;
      })(c);
      c.allow_content_length_header = allow;
    }
  };
  let mut t = T::new(skip(false));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"3");
  assert_eq!(
    t.request_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  assert!(!cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));
  cb.response_headers = Some(headers(&[(":status", "200"), ("content-length", "2")]));
  t.response_headers(&mut f, &mut cb, false);
  assert!(!cb
    .response_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  assert_eq!(sent_body(&sent(&cb)[0]), ("abc", true));
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| {
      c.header_mutation = Some(mutation(vec![set("x-b", "1", None)], &[]));
      c.body_mutation = new_body("abcd");
    }),
  );
  assert!(cb.replies.is_empty());
  assert!(
    !cb.request_headers.as_ref().unwrap().contains(b"x-b"),
    "the headers went on"
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b"abcd"[..]));
  assert_eq!(cb.continued_decoding, 1);

  let mut t = T::new(skip(true));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"3");
  t.request_headers(&mut f, &mut cb, false);
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));

  // Sent headers keep theirs, and so do a stream's after processing ended.
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"3");
  t.request_headers(&mut f, &mut cb, false);
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));
  let mut t = T::new(|c| {
    skip(false)(c);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "abc", true),
    DataStatus::Continue
  );
  cb.response_headers = Some(headers(&[(":status", "200"), ("content-length", "2")]));
  t.response_headers(&mut f, &mut cb, false);
  assert!(cb
    .response_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));

  // Without a body to buffer, skipped headers keep theirs.
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.request_trailer_mode = SEND;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"3");
  t.request_headers(&mut f, &mut cb, false);
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));
}

#[test]
fn a_content_length_only_binds_headers_still_held() {
  let mut t = T::new(|c| {
    buffered(|m| m.request_header_mode = SKIP)(c);
    c.allow_content_length_header = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"3");
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("toolong")),
  );
  assert!(cb.replies.is_empty());
  assert_eq!(cb.buffered.as_deref(), Some(&b"toolong"[..]));
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_body_mutation_that_does_not_clear_leaves_the_body() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = clear_body(false)),
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b"abc"[..]));
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_body_response_replacing_the_message_may_change_the_method() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| {
      c.status = ResponseStatus::ContinueAndReplace as i32;
      c.header_mutation = Some(mutation(vec![set(":method", "POST", None)], &[]));
    }),
  );
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b":method"),
    Some(&b"POST"[..])
  );
  assert_eq!(t.count("rejected_header_mutations"), 0);
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn the_side_stream_closes_after_the_last_body_answer() {
  // A buffered body never says it ended, so its answer is not the last.
  let mut t = T::new(buffered(|m| m.response_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.continued_decoding, 1);
  assert!(!half_closed(&cb));

  // Trailers the service wants are still to go.
  let mut t = T::new(buffered(|m| {
    m.response_header_mode = SKIP;
    m.request_trailer_mode = SEND;
  }));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::RequestTrailers(_))
  ));
  assert!(!half_closed(&cb));
  t.respond(&mut f, &mut cb, trailers_response(DEC, None));
  assert!(half_closed(&cb));
}

#[test]
fn a_body_that_ends_the_stream_sends_no_trailers() {
  let mut t = T::new(buffered(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(sent(&cb).len(), 2);
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_replacement_body_takes_the_place_of_the_request_s() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.can_buffer = true;
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"5");
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| {
      c.status = ResponseStatus::ContinueAndReplace as i32;
      c.body_mutation = new_body("new");
    }),
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b"new"[..]));
  assert!(!cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));
  assert_eq!(cb.continued_decoding, 1);

  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "old", false);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| {
      c.status = ResponseStatus::ContinueAndReplace as i32;
      c.body_mutation = clear_body(true);
    }),
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b""[..]));
  cb.received = Some(b"more".to_vec());
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, true)),
    DataStatus::Continue
  );
  assert_eq!(cb.received.as_deref(), Some(&b""[..]), "dropped");
  assert_eq!(sent(&cb).len(), 1);

  // Without a body mutation, the body passes untouched.
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.status = ResponseStatus::ContinueAndReplace as i32),
  );
  cb.received = Some(b"more".to_vec());
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, true)),
    DataStatus::Continue
  );
  assert_eq!(cb.received.as_deref(), Some(&b"more"[..]));
}

#[test]
fn a_body_response_out_of_turn_is_spurious() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.replies[0].details, "spurious_message");
}

#[test]
fn a_buffered_body_times_out() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  let (after, event) = t.scheduled()[1];
  assert_eq!(after, Duration::from_millis(DEFAULT_MESSAGE_TIMEOUT_MS));
  t.run(|| f.on_scheduled(&mut cb, event));
  assert_eq!(cb.replies[0].status, 504);
}

#[test]
fn a_buffer_an_earlier_filter_hands_on_is_the_whole_body() {
  let mut t = T::new(buffered(|m| m.request_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  cb.received = Some(b"abc".to_vec());
  cb.received_buffered = true;
  cb.buffered = Some(b"stale".to_vec());
  assert_eq!(
    t.run(|| f.on_request_body(&mut cb, true)),
    DataStatus::StopIterationAndBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[0]), ("abc", true));
}

#[test]
fn a_body_that_cannot_open_the_stream() {
  for allow in [false, true] {
    let mut t = T::new(|c| {
      buffered(|m| m.request_header_mode = SKIP)(c);
      c.failure_mode_allow = allow;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
    t.request_headers(&mut f, &mut cb, false);
    assert_eq!(
      t.body(&mut f, &mut cb, DEC, "ab", false),
      DataStatus::StopIterationAndBuffer
    );
    assert_eq!(t.count("streams_started"), 0);
    let expected = if allow {
      DataStatus::Continue
    } else {
      DataStatus::StopIterationNoBuffer
    };
    assert_eq!(t.body(&mut f, &mut cb, DEC, "c", true), expected);
    assert_eq!(cb.replies.len(), usize::from(!allow));

    // Trailers that complete the body try to open it too.
    let mut t = T::new(|c| {
      buffered(|m| m.request_header_mode = SKIP)(c);
      c.failure_mode_allow = allow;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
    t.request_headers(&mut f, &mut cb, false);
    t.body(&mut f, &mut cb, DEC, "ab", false);
    cb.request_trailers = Some(headers(&[("x-t", "1")]));
    let expected = if allow {
      TrailersStatus::Continue
    } else {
      TrailersStatus::StopIteration
    };
    assert_eq!(t.run(|| f.on_request_trailers(&mut cb)), expected);
    assert_eq!(cb.replies.len(), usize::from(!allow));
  }
}

#[test]
fn a_buffered_response_body_goes_to_the_service_whole() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.response_body_mode = BUFFERED));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(cb.continued_encoding, 0);
  assert_eq!(
    t.body(&mut f, &mut cb, ENC, "ok", true),
    DataStatus::StopIterationAndBuffer
  );
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::ResponseBody(_))
  ));
  assert_eq!(sent_body(&sent(&cb)[2]), ("ok", true));
  t.respond(
    &mut f,
    &mut cb,
    body_response(ENC, |c| {
      c.header_mutation = Some(mutation(vec![set("x-rb", "1", None)], &[]));
      c.body_mutation = new_body("changed");
      c.clear_route_cache = true;
    }),
  );
  assert_eq!(cb.buffered_response.as_deref(), Some(&b"changed"[..]));
  assert_eq!(
    cb.response_headers.as_ref().unwrap().get(b"x-rb"),
    Some(&b"1"[..])
  );
  assert_eq!(cb.continued_encoding, 1);
  assert_eq!(
    cb.cleared_route_cache, 0,
    "only the request's answers clear it"
  );
}

#[test]
fn a_request_body_response_may_clear_the_route_cache() {
  let mut t = T::new(buffered(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| {
      c.header_mutation = Some(HeaderMutation::default());
      c.clear_route_cache = true;
    }),
  );
  assert_eq!(cb.cleared_route_cache, 1);
}

#[test]
fn a_mode_override_may_buffer_a_body() {
  let mut t = T::new(|c| c.allow_mode_override = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| m.response_body_mode = BUFFERED),
  );
  t.response_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(
    t.body(&mut f, &mut cb, ENC, "ok", true),
    DataStatus::StopIterationAndBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[2]), ("ok", true));
}

// Streamed bodies.

fn streamed(f: impl FnOnce(&mut ProcessingMode)) -> impl FnOnce(&mut ExternalProcessor) {
  |c: &mut ExternalProcessor| {
    c.processing_mode = mode(|m| {
      m.request_body_mode = STREAMED;
      f(m);
    })
  }
}

fn injected(d: Direction, data: &str, end_stream: bool) -> (Direction, Resume) {
  (d, Resume::Data(data.as_bytes().to_vec().into(), end_stream))
}

const HEADERS_ON: (Direction, Resume) = (Direction::Decode, Resume::Headers(false));

#[test]
fn a_streamed_body_goes_chunk_by_chunk() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.injected, [HEADERS_ON]);
  assert_eq!(cb.continued_decoding, 0);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", false),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "c", true),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[2]), ("c", true));
  assert_eq!(t.scheduled().len(), 3, "each chunk restarts the timer");
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("AB")),
  );
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Decode, "AB", false)]
  );
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected[2 ..], [injected(Direction::Decode, "c", true)]);
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(t.count("stream_msgs_received"), 3);
  assert!(!half_closed(&cb), "the response is still to go");
}

#[test]
fn an_empty_chunk_that_does_not_end_the_body_stays() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "", false),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent(&cb).len(), 1);
  t.body(&mut f, &mut cb, DEC, "", true);
  assert_eq!(sent_body(&sent(&cb)[1]), ("", true));
}

#[test]
fn the_last_streamed_answer_may_close_the_side_stream() {
  let mut t = T::new(streamed(|m| m.response_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.body(&mut f, &mut cb, DEC, "c", true);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert!(!half_closed(&cb));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert!(half_closed(&cb));
}

#[test]
fn a_body_that_came_while_the_headers_were_out_streams_after_them() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", false),
    DataStatus::StopIterationAndWatermark
  );
  assert_eq!(sent(&cb).len(), 1);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  assert_eq!(cb.buffered.as_deref(), Some(&b""[..]));
  assert_eq!(cb.injected, [HEADERS_ON]);
  t.body(&mut f, &mut cb, DEC, "c", true);
  assert_eq!(sent_body(&sent(&cb)[2]), ("c", true));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(
    cb.injected[1 ..],
    [
      injected(Direction::Decode, "ab", false),
      injected(Direction::Decode, "c", true)
    ]
  );
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_whole_streamed_body_that_came_with_the_headers_out_goes_buffered() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent_body(&sent(&cb)[1]), ("abc", true));
  assert!(cb.injected.is_empty());
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("x")),
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b"x"[..]));
  assert_eq!(cb.continued_decoding, 1);
  assert!(cb.injected.is_empty());

  // With a chunk size, it goes as streamed chunks.
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024));
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  let body = "x".repeat(1500);
  t.body(&mut f, &mut cb, DEC, &body, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  let lengths: Vec<_> = sent(&cb)[1 ..]
    .iter()
    .map(|r| (sent_body(r).0.len(), sent_body(r).1))
    .collect();
  assert_eq!(lengths, [(1024, false), (476, true)]);
  assert!(cb.injected.is_empty(), "the headers wait for the chunks");
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(
    cb.injected,
    [
      injected(Direction::Decode, &body[.. 1024], false),
      injected(Direction::Decode, &body[1024 ..], true)
    ]
  );
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn chunks_over_the_size_limit_go_in_pieces() {
  for route in [false, true] {
    let mut t = T::new(|c| {
      streamed(|_| {})(c);
      if !route {
        c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024));
      }
    });
    let mut f = t.filter();
    let mut cb = get_request();
    if route {
      // A more specific route without a chunk size keeps the less specific one's.
      cb.routes = vec![
        per_route(|o| {
          o.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024))
        }),
        per_route(|o| o.failure_mode_allow = Some(with(|v: &mut BoolValue| v.value = true))),
      ];
    }
    t.request_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    t.body(&mut f, &mut cb, DEC, &"y".repeat(2500), true);
    let lengths: Vec<_> = sent(&cb)[1 ..]
      .iter()
      .map(|r| (sent_body(r).0.len(), sent_body(r).1))
      .collect();
    assert_eq!(lengths, [(1024, false), (1024, false), (452, true)]);
    t.body(&mut f, &mut cb, DEC, &"z".repeat(1024), false);
    assert_eq!(sent(&cb).len(), 5, "a chunk at the limit goes whole");
  }
}

#[test]
fn trailers_wait_for_the_streamed_chunks() {
  let mut t = T::new(streamed(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert_eq!(sent(&cb).len(), 2);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Decode, "ab", false)]
  );
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::RequestTrailers(_))
  ));
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, trailers_response(DEC, None));
  assert_eq!(cb.continued_decoding, 1);

  // Trailers the service does not want go on after the last chunk.
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.body(&mut f, &mut cb, DEC, "c", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(sent(&cb).len(), 3);

  // Trailers after the chunks were answered go on at once.
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
}

#[test]
fn a_streamed_answer_with_a_streamed_response_is_spurious() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| {
      c.body_mutation = Some(with(|m: &mut BodyMutation| {
        m.mutation = Some(BodyMutationKind::StreamedResponse(Default::default()))
      }))
    }),
  );
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(
    cb.replies[0].details,
    "spurious_message:_streamed_response_is_received_while_body_mode__is_not_FULL_DUPLEX_STREAMED"
  );
  assert_eq!(cb.injected, [HEADERS_ON]);
}

#[test]
fn unanswered_chunks_go_on_when_processing_fails_open() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.body(&mut f, &mut cb, DEC, "c", true);
  let (_, event) = *t.scheduled().last().unwrap();
  t.run(|| f.on_scheduled(&mut cb, event));
  assert!(cb.replies.is_empty());
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Decode, "abc", true)]
  );
  assert_eq!(cb.continued_decoding, 1);

  // Failing closed, they are dropped.
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  let (_, event) = *t.scheduled().last().unwrap();
  t.run(|| f.on_scheduled(&mut cb, event));
  assert_eq!(cb.replies[0].status, 504);
  assert_eq!(cb.injected, [HEADERS_ON]);
}

#[test]
fn streamed_headers_lose_their_content_length() {
  for allow in [false, true] {
    let mut t = T::new(|c| {
      streamed(|_| {})(c);
      c.allow_content_length_header = allow;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.request_headers
      .as_mut()
      .unwrap()
      .add(b"content-length", b"3");
    t.request_headers(&mut f, &mut cb, false);
    let has = |cb: &FakeCallbacks| {
      cb.request_headers
        .as_ref()
        .unwrap()
        .get(b"content-length")
        .map(|v| v.to_vec())
    };
    assert_eq!(has(&cb), allow.then(|| b"3".to_vec()));
    t.respond(
      &mut f,
      &mut cb,
      request_headers(|c| {
        c.header_mutation = Some(mutation(
          vec![set("content-length", "9", None), set("x-a", "1", None)],
          &[],
        ))
      }),
    );
    assert_eq!(has(&cb), allow.then(|| b"9".to_vec()), "{allow}");
    assert_eq!(
      cb.request_headers.as_ref().unwrap().get(b"x-a"),
      Some(&b"1"[..])
    );
  }
}

#[test]
fn chunks_may_go_before_the_headers_are_answered() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", false),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  // A chunk's answer before the headers' is out of turn.
  let mut early = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f2 = early.filter();
  let mut cb2 = get_request();
  early.request_headers(&mut f2, &mut cb2, false);
  early.body(&mut f2, &mut cb2, DEC, "ab", false);
  early.respond(&mut f2, &mut cb2, body_response(DEC, |_| {}));
  assert_eq!(cb2.replies[0].details, "spurious_message");

  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.injected, [HEADERS_ON]);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Decode, "ab", false)]
  );

  // A whole body sent early is answered as chunks, which take the headers along.
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abc", true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(cb.injected.is_empty());
  assert_eq!(sent(&cb).len(), 2);
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected, [injected(Direction::Decode, "abc", true)]);
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn replacing_the_message_drops_the_chunks_out() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.status = ResponseStatus::ContinueAndReplace as i32),
  );
  assert_eq!(cb.continued_decoding, 1);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.replies[0].details, "spurious_message");
  assert!(cb.injected.is_empty());

  // Failing open later does not bring them back.
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.status = ResponseStatus::ContinueAndReplace as i32),
  );
  t.run(|| f.on_http_stream_trailers(&mut cb, 1, &headers(&[("grpc-status", "14")])));
  assert!(cb.replies.is_empty());
  assert!(cb.injected.is_empty());
}

#[test]
fn a_streamed_response_body_goes_chunk_by_chunk() {
  let mut t = T::new(|c| c.processing_mode = mode(|m| m.response_body_mode = STREAMED));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.response_headers = Some(headers(&[(":status", "200"), ("content-length", "2")]));
  t.response_headers(&mut f, &mut cb, false);
  assert!(!cb
    .response_headers
    .as_ref()
    .unwrap()
    .contains(b"content-length"));
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(cb.injected, [(Direction::Encode, Resume::Headers(false))]);
  assert_eq!(
    t.body(&mut f, &mut cb, ENC, "ok", true),
    DataStatus::StopIterationNoBuffer
  );
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::ResponseBody(_))
  ));
  t.respond(
    &mut f,
    &mut cb,
    body_response(ENC, |c| c.body_mutation = new_body("OK!")),
  );
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Encode, "OK!", true)]
  );
  assert_eq!(cb.continued_encoding, 1);
  assert!(half_closed(&cb));
}

#[test]
fn a_streamed_chunk_that_cannot_open_the_stream() {
  for allow in [false, true] {
    let mut t = T::new(|c| {
      streamed(|m| m.request_header_mode = SKIP)(c);
      c.failure_mode_allow = allow;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
    t.request_headers(&mut f, &mut cb, false);
    let expected = if allow {
      DataStatus::Continue
    } else {
      DataStatus::StopIterationNoBuffer
    };
    assert_eq!(t.body(&mut f, &mut cb, DEC, "ab", false), expected);
    assert_eq!(cb.replies.len(), usize::from(!allow));
  }
}

#[test]
fn a_streamed_request_without_a_body_does_not_wait_for_one() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 1);
  assert!(cb.injected.is_empty());
}

#[test]
fn a_chunk_size_does_not_split_a_buffered_body() {
  let mut t = T::new(|c| {
    buffered(|_| {})(c);
    c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024));
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, &"x".repeat(1500), true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent(&cb).len(), 2);
  assert_eq!(sent_body(&sent(&cb)[1]).0.len(), 1500);
}

#[test]
fn an_empty_end_that_came_with_the_headers_out_still_goes() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024));
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "", true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent(&cb).len(), 2);
  assert_eq!(sent_body(&sent(&cb)[1]), ("", true));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected, [injected(Direction::Decode, "", true)]);
}

#[test]
fn an_empty_body_held_after_the_end_went_out_is_not_sent() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abc", true);
  cb.buffered = Some(Vec::new());
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent(&cb).len(), 2);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected, [injected(Direction::Decode, "abc", true)]);
}

#[test]
fn streamed_response_headers_lose_their_content_length() {
  let mut t = T::new(streamed(|m| {
    m.request_header_mode = SKIP;
    m.response_body_mode = STREAMED;
  }));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  cb.response_headers = Some(headers(&[(":status", "200"), ("content-length", "3")]));
  t.response_headers(&mut f, &mut cb, false);
  t.respond(
    &mut f,
    &mut cb,
    response_headers(|c| {
      c.header_mutation = Some(mutation(
        vec![set("content-length", "9", None), set("x-a", "1", None)],
        &[],
      ))
    }),
  );
  let h = cb.response_headers.as_ref().unwrap();
  assert_eq!(h.get(b"content-length"), None);
  assert_eq!(h.get(b"x-a"), Some(&b"1"[..]));
}

#[test]
fn trailers_go_at_once_when_no_chunk_went_early() {
  let mut t = T::new(|c| {
    streamed(|m| m.request_trailer_mode = SEND)(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.injected, [HEADERS_ON]);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  assert!(matches!(
    sent(&cb)[1].request,
    Some(Request::RequestTrailers(_))
  ));
}

#[test]
fn sent_trailers_wait_for_every_chunk() {
  let mut t = T::new(streamed(|m| m.request_trailer_mode = SEND));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.body(&mut f, &mut cb, DEC, "c", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(sent(&cb).len(), 3);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert!(matches!(
    sent(&cb)[3].request,
    Some(Request::RequestTrailers(_))
  ));
}

#[test]
fn a_streamed_body_after_skipped_headers_goes_on_at_its_end() {
  let mut t = T::new(streamed(|m| m.request_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  assert_eq!(
    t.request_headers(&mut f, &mut cb, false),
    HeadersStatus::Continue
  );
  t.body(&mut f, &mut cb, DEC, "ab", true);
  assert_eq!(sent_body(&sent(&cb)[0]), ("ab", true));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected, [injected(Direction::Decode, "ab", true)]);
  assert_eq!(cb.continued_decoding, 1);
}

// Full-duplex streamed bodies.

fn duplex(f: impl FnOnce(&mut ProcessingMode)) -> impl FnOnce(&mut ExternalProcessor) {
  |c: &mut ExternalProcessor| {
    c.processing_mode = mode(|m| {
      m.request_body_mode = FULL_DUPLEX;
      m.request_trailer_mode = SEND;
      f(m);
    })
  }
}

fn duplex_answer(d: usize, body: &str, end_of_stream: bool) -> ProcessingResponse {
  let body = body.as_bytes().to_vec();
  body_response(d, |c| {
    c.body_mutation = Some(with(|m: &mut BodyMutation| {
      m.mutation = Some(BodyMutationKind::StreamedResponse(with(
        |r: &mut envoy_types::pb::envoy::service::ext_proc::v3::StreamedBodyResponse| {
          r.body = body;
          r.end_of_stream = end_of_stream;
        },
      )))
    }))
  })
}

fn standalone_override(f: impl FnOnce(&mut ProcessingMode)) -> ProcessingResponse {
  with(|r: &mut ProcessingResponse| r.mode_override = Some(with(f)))
}

#[test]
fn a_full_duplex_body_goes_on_as_the_service_answers() {
  let mut t = T::new(duplex(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"4");
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"content-length"),
    None
  );
  // Chunks go even while the headers are with the service.
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", false),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  assert_eq!(cb.buffered, None);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.injected, [HEADERS_ON]);
  t.body(&mut f, &mut cb, DEC, "cd", true);
  assert_eq!(sent_body(&sent(&cb)[2]), ("cd", true));
  // The answers need not match the chunks.
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "A", false));
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "BCD", false));
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "!", true));
  assert_eq!(
    cb.injected[1 ..],
    [
      injected(Direction::Decode, "A", false),
      injected(Direction::Decode, "BCD", false),
      injected(Direction::Decode, "!", true)
    ]
  );
  assert_eq!(cb.continued_decoding, 1);
  assert!(t.scheduled().is_empty(), "no message timer");
  assert!(cb.replies.is_empty());
  assert!(f.dirs[DEC].chunks.is_empty(), "nothing is kept");
}

#[test]
fn an_empty_end_is_a_full_duplex_body() {
  let mut t = T::new(duplex(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "", true);
  assert_eq!(sent_body(&sent(&cb)[1]), ("", true));
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(cb.injected.is_empty());
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "", true));
  assert_eq!(cb.injected, [injected(Direction::Decode, "", true)]);
  assert!(cb.replies.is_empty());
}

#[test]
fn a_full_duplex_answer_must_be_streamed() {
  let mut t = T::new(duplex(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("x")),
  );
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(
    cb.replies[0].details,
    "spurious_message:\
     _Normal_body_mutation_response_is_received_while_body_mode__is_FULL_DUPLEX_STREAMED"
  );
  assert_eq!(cb.injected, [HEADERS_ON]);
}

#[test]
fn full_duplex_trailers_go_while_the_body_is_out() {
  let mut t = T::new(duplex(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::RequestTrailers(_))
  ));
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "AB", false));
  assert_eq!(cb.continued_decoding, 0);
  assert_eq!(sent(&cb).len(), 3);
  t.respond(
    &mut f,
    &mut cb,
    trailers_response(DEC, Some(mutation(vec![set("x-t", "2", None)], &[]))),
  );
  assert_eq!(
    cb.request_trailers.as_ref().unwrap().get(b"x-t"),
    Some(&b"2"[..])
  );
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Decode, "AB", false)]
  );
  assert!(cb.replies.is_empty());
}

#[test]
fn full_duplex_trailers_during_the_headers_call_hold_the_headers() {
  let mut t = T::new(duplex(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert!(matches!(
    sent(&cb)[1].request,
    Some(Request::RequestTrailers(_))
  ));
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(cb.injected.is_empty());
  assert_eq!(cb.continued_decoding, 0);
  t.respond(&mut f, &mut cb, trailers_response(DEC, None));
  assert_eq!(cb.continued_decoding, 1);
  assert!(cb.replies.is_empty());
}

#[test]
fn a_full_duplex_body_the_service_took_cannot_fail_open() {
  let fail = |t: &mut T, f: &mut Filter, cb: &mut FakeCallbacks| {
    t.run(|| f.on_http_stream_trailers(cb, 1, &headers(&[("grpc-status", "14")])));
  };
  let config = |c: &mut ExternalProcessor| {
    duplex(|_| {})(c);
    c.failure_mode_allow = true;
  };
  let mut t = T::new(config);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "ab", false);
  fail(&mut t, &mut f, &mut cb);
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(cb.continued_decoding, 0);
  assert_eq!(t.count("failure_mode_allowed"), 0);

  // Before any body, or with only an empty chunk that does not end it, it can.
  for chunk in [None, Some("")] {
    let mut t = T::new(config);
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, false);
    if let Some(chunk) = chunk {
      t.body(&mut f, &mut cb, DEC, chunk, false);
    }
    fail(&mut t, &mut f, &mut cb);
    assert!(cb.replies.is_empty(), "{chunk:?}");
    assert_eq!(cb.continued_decoding, 1);
    assert_eq!(t.count("failure_mode_allowed"), 1);
  }

  // Nor a response body.
  let mut t = T::new(|c| {
    duplex(|m| {
      m.request_body_mode = NONE;
      m.response_body_mode = FULL_DUPLEX;
      m.response_trailer_mode = SEND;
    })(c);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, ENC, "ab", false);
  fail(&mut t, &mut f, &mut cb);
  assert_eq!(cb.replies[0].status, 500);
  assert_eq!(t.count("failure_mode_allowed"), 0);
}

#[test]
fn an_empty_chunk_is_not_a_full_duplex_body() {
  let mut t = T::new(duplex(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "", false);
  assert_eq!(sent(&cb).len(), 1);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.injected, [HEADERS_ON]);
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "x", true));
  assert_eq!(cb.replies[0].details, "spurious_message");
}

#[test]
fn the_last_full_duplex_answer_may_close_the_side_stream() {
  let mut t = T::new(duplex(|m| m.response_header_mode = SKIP));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "ab", true);
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "AB", false));
  assert!(!half_closed(&cb));
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "", true));
  assert!(half_closed(&cb));
}

#[test]
fn a_full_duplex_response_body_goes_on_as_the_service_answers() {
  let mut t = T::new(duplex(|m| {
    m.request_header_mode = SKIP;
    m.request_body_mode = NONE;
    m.request_trailer_mode = SKIP;
    m.response_body_mode = FULL_DUPLEX;
    m.response_trailer_mode = SEND;
  }));
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, true);
  t.response_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  assert_eq!(cb.injected, [(Direction::Encode, Resume::Headers(false))]);
  t.body(&mut f, &mut cb, ENC, "ab", true);
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", true));
  t.respond(&mut f, &mut cb, duplex_answer(ENC, "AB", true));
  assert_eq!(cb.injected[1 ..], [injected(Direction::Encode, "AB", true)]);
  assert_eq!(cb.continued_encoding, 1);
}

#[test]
fn an_override_alone_may_turn_the_request_body_full_duplex() {
  let to_duplex = |m: &mut ProcessingMode| {
    m.request_body_mode = FULL_DUPLEX;
    m.request_trailer_mode = SEND;
  };
  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.processing_mode = mode(|m| m.request_body_mode = STREAMED);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", true),
    DataStatus::StopIterationAndWatermark
  );
  t.respond(&mut f, &mut cb, standalone_override(to_duplex));
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", true));
  assert_eq!(t.canceled(), [1], "no message timer from now on");
  assert_eq!(t.count("stream_msgs_received"), 0);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert!(cb.injected.is_empty());
  assert_eq!(sent(&cb).len(), 2);
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "AB", true));
  assert_eq!(cb.injected, [injected(Direction::Decode, "AB", true)]);
  assert!(cb.replies.is_empty());

  // From no request body, held trailers follow what the chain holds.
  let mut t = T::new(|c| c.allow_mode_override = true);
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "ab", false);
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  t.run(|| f.on_request_trailers(&mut cb));
  assert_eq!(sent(&cb).len(), 1);
  t.respond(&mut f, &mut cb, standalone_override(to_duplex));
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  assert!(matches!(
    sent(&cb)[2].request,
    Some(Request::RequestTrailers(_))
  ));

  // An override with the headers' answer streams what came in full duplex.
  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.processing_mode = mode(|m| m.request_body_mode = STREAMED);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "ab", false);
  t.respond(&mut f, &mut cb, override_mode(to_duplex));
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
  assert_eq!(cb.injected, [HEADERS_ON]);
  t.respond(&mut f, &mut cb, duplex_answer(DEC, "AB", false));
  assert_eq!(
    cb.injected[1 ..],
    [injected(Direction::Decode, "AB", false)]
  );
}

#[test]
fn an_override_alone_otherwise_is_unhandled() {
  let check = |before: i32, to: fn(&mut ProcessingMode)| {
    let mut t = T::new(|c| {
      c.allow_mode_override = true;
      c.processing_mode = mode(|m| m.request_body_mode = before);
    });
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, standalone_override(to));
    assert_eq!(cb.replies[0].status, 500, "{before}");
    assert_eq!(cb.replies[0].details, "unhandled_message");
  };
  check(BUFFERED, |m| {
    m.request_body_mode = FULL_DUPLEX;
    m.request_trailer_mode = SEND;
  });
  check(STREAMED, |m| m.request_body_mode = FULL_DUPLEX);
  check(STREAMED, |m| {
    m.request_body_mode = BUFFERED;
    m.request_trailer_mode = SEND;
  });

  // Nor once the request headers were answered, while the response headers are out.
  let mut t = T::new(|c| {
    c.allow_mode_override = true;
    c.processing_mode = mode(|m| m.request_body_mode = STREAMED);
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.response_headers(&mut f, &mut cb, false);
  t.respond(
    &mut f,
    &mut cb,
    standalone_override(|m| {
      m.request_body_mode = FULL_DUPLEX;
      m.request_trailer_mode = SEND;
    }),
  );
  assert_eq!(cb.replies[0].details, "unhandled_message");
}

#[test]
fn an_override_alone_sends_an_empty_chunk_only_if_it_ends_the_body() {
  for end in [false, true] {
    let mut t = T::new(|c| {
      c.allow_mode_override = true;
      c.processing_mode = mode(|m| m.request_body_mode = STREAMED);
    });
    let mut f = t.filter();
    let mut cb = get_request();
    t.request_headers(&mut f, &mut cb, false);
    t.body(&mut f, &mut cb, DEC, "", end);
    assert_eq!(cb.buffered.as_deref(), Some(&b""[..]));
    t.respond(
      &mut f,
      &mut cb,
      standalone_override(|m| {
        m.request_body_mode = FULL_DUPLEX;
        m.request_trailer_mode = SEND;
      }),
    );
    if end {
      assert_eq!(sent_body(&sent(&cb)[1]), ("", true));
    } else {
      assert_eq!(sent(&cb).len(), 1);
    }
  }
}

fn partial(limit: u64, f: impl FnOnce(&mut ProcessingMode)) -> (T, Filter, FakeCallbacks) {
  let t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_body_mode = BUFFERED_PARTIAL;
      f(m);
    })
  });
  let f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(limit);
  (t, f, cb)
}

fn is_trailers(r: &ProcessingRequest) -> bool {
  matches!(r.request, Some(Request::RequestTrailers(_)))
}

#[test]
fn partial_chunks_are_kept_until_the_body_ends() {
  let (mut t, mut f, mut cb) = partial(10, |_| {});
  cb.request_headers
    .as_mut()
    .unwrap()
    .add(b"content-length", b"4");
  t.request_headers(&mut f, &mut cb, false);
  assert_eq!(
    cb.request_headers.as_ref().unwrap().get(b"content-length"),
    None
  );
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.continued_decoding, 0, "the headers wait for the body");
  assert!(cb.injected.is_empty());
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "ab", false),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent(&cb).len(), 1);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "cd", true),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(sent_body(&sent(&cb)[1]), ("abcd", true));
  assert_eq!(
    t.scheduled().len(),
    2,
    "the partial body has a message timer"
  );
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("X")),
  );
  assert_eq!(cb.injected, [injected(Direction::Decode, "X", true)]);
  assert_eq!(cb.continued_decoding, 1);
  assert!(f.dirs[DEC].chunks.is_empty());
  assert!(cb.replies.is_empty());
}

#[test]
fn partial_chunks_over_the_limit_go_before_the_end() {
  let (mut t, mut f, mut cb) = partial(4, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  assert_eq!(sent(&cb).len(), 1, "at the limit is not over it");
  t.body(&mut f, &mut cb, DEC, "d", false);
  assert_eq!(sent(&cb).len(), 1);
  t.body(&mut f, &mut cb, DEC, "e", false);
  assert_eq!(sent_body(&sent(&cb)[1]), ("abcde", false));
  // What comes while the service has the chunks waits for its answer.
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "f", false),
    DataStatus::StopIterationNoBuffer
  );
  t.body(&mut f, &mut cb, DEC, "g", true);
  assert_eq!(sent(&cb).len(), 2);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("ABCDE")),
  );
  assert_eq!(
    cb.injected,
    [
      injected(Direction::Decode, "ABCDE", false),
      injected(Direction::Decode, "fg", true)
    ]
  );
  assert_eq!(cb.continued_decoding, 1);
  assert!(f.dirs[DEC].chunks.is_empty());
}

#[test]
fn the_rest_of_a_partial_body_passes() {
  let (mut t, mut f, mut cb) = partial(2, |m| m.request_trailer_mode = SEND);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected, [injected(Direction::Decode, "abc", false)]);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "defg", false),
    DataStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 2);
  // With nothing left over, trailers go to the service as usual.
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert!(is_trailers(&sent(&cb)[2]));
}

#[test]
fn leftovers_make_later_trailers_send_an_empty_body_first() {
  let (mut t, mut f, mut cb) = partial(2, |m| m.request_trailer_mode = SEND);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  t.body(&mut f, &mut cb, DEC, "d", false);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(
    cb.injected,
    [
      injected(Direction::Decode, "abc", false),
      injected(Direction::Decode, "d", false)
    ]
  );
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "e", false),
    DataStatus::Continue
  );
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::StopIteration
  );
  assert_eq!(sent_body(&sent(&cb)[2]), ("", false));
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected.len(), 2, "an empty chunk is not injected");
  assert!(is_trailers(&sent(&cb)[3]));
}

#[test]
fn held_trailers_pass_unprocessed_after_leftovers() {
  for leftover in [false, true] {
    let (mut t, mut f, mut cb) = partial(2, |m| m.request_trailer_mode = SEND);
    t.request_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    t.body(&mut f, &mut cb, DEC, "abc", false);
    if leftover {
      t.body(&mut f, &mut cb, DEC, "d", false);
    }
    cb.request_trailers = Some(headers(&[("x-t", "1")]));
    assert_eq!(
      t.run(|| f.on_request_trailers(&mut cb)),
      TrailersStatus::StopIteration
    );
    assert_eq!(sent(&cb).len(), 2);
    t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
    if leftover {
      assert_eq!(sent(&cb).len(), 2);
      assert_eq!(cb.continued_decoding, 1);
    } else {
      assert!(is_trailers(&sent(&cb)[2]));
      assert_eq!(cb.continued_decoding, 0);
    }
  }
}

#[test]
fn trailers_send_the_kept_chunks() {
  for send in [false, true] {
    let (mut t, mut f, mut cb) = partial(10, |m| {
      if send {
        m.request_trailer_mode = SEND;
      }
    });
    t.request_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    t.body(&mut f, &mut cb, DEC, "ab", false);
    cb.request_trailers = Some(headers(&[("x-t", "1")]));
    assert_eq!(
      t.run(|| f.on_request_trailers(&mut cb)),
      TrailersStatus::StopIteration
    );
    assert_eq!(sent_body(&sent(&cb)[1]), ("ab", false));
    t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
    assert_eq!(cb.injected, [injected(Direction::Decode, "ab", false)]);
    if send {
      assert!(is_trailers(&sent(&cb)[2]));
      assert_eq!(cb.continued_decoding, 0);
      t.respond(&mut f, &mut cb, trailers_response(DEC, None));
    }
    assert_eq!(cb.continued_decoding, 1);
  }
  // Without kept chunks, the trailers do not make up a body.
  let (mut t, mut f, mut cb) = partial(10, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1);
}

#[test]
fn the_headers_answer_moves_held_data_into_the_kept_chunks() {
  for (more, sends) in [("", false), ("cde", true)] {
    let (mut t, mut f, mut cb) = partial(4, |_| {});
    t.request_headers(&mut f, &mut cb, false);
    assert_eq!(
      t.body(&mut f, &mut cb, DEC, "ab", false),
      DataStatus::StopIterationAndWatermark
    );
    if !more.is_empty() {
      t.body(&mut f, &mut cb, DEC, more, false);
    }
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    assert_eq!(cb.buffered.as_deref(), Some(&b""[..]));
    assert_eq!(cb.continued_decoding, 0);
    if sends {
      assert_eq!(sent_body(&sent(&cb)[1]), ("abcde", false));
      continue;
    }
    assert_eq!(sent(&cb).len(), 1);
    t.body(&mut f, &mut cb, DEC, "c", true);
    assert_eq!(sent_body(&sent(&cb)[1]), ("abc", true));
  }
}

#[test]
fn a_whole_body_during_the_headers_call_goes_buffered() {
  let (mut t, mut f, mut cb) = partial(4, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abcdef", true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent_body(&sent(&cb)[1]), ("abcdef", true));
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = new_body("X")),
  );
  assert_eq!(cb.buffered.as_deref(), Some(&b"X"[..]));
  assert!(cb.injected.is_empty());
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_partial_answer_mutates_only_held_headers() {
  for skip in [false, true] {
    let (mut t, mut f, mut cb) = partial(2, |m| {
      if skip {
        m.request_header_mode = SKIP;
      }
    });
    t.request_headers(&mut f, &mut cb, false);
    if !skip {
      t.respond(&mut f, &mut cb, request_headers(|_| {}));
    }
    t.body(&mut f, &mut cb, DEC, "abc", false);
    t.respond(
      &mut f,
      &mut cb,
      body_response(DEC, |c| {
        c.header_mutation = Some(mutation(vec![set("x-new", "1", None)], &[]))
      }),
    );
    let h = cb.request_headers.as_ref().unwrap().get(b"x-new");
    assert_eq!(h.is_some(), !skip);
    assert_eq!(cb.injected, [injected(Direction::Decode, "abc", false)]);
  }
}

#[test]
fn an_emptied_partial_chunk_is_not_injected() {
  let (mut t, mut f, mut cb) = partial(2, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  t.body(&mut f, &mut cb, DEC, "d", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| c.body_mutation = clear_body(true)),
  );
  assert_eq!(cb.injected, [injected(Direction::Decode, "d", true)]);
  assert_eq!(cb.continued_decoding, 1);
}

#[test]
fn a_partial_body_fails_open_with_its_kept_chunks() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| m.request_body_mode = BUFFERED_PARTIAL);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(2);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  t.body(&mut f, &mut cb, DEC, "d", false);
  let (_, event) = t.scheduled()[1];
  t.run(|| f.on_scheduled(&mut cb, event));
  assert!(cb.replies.is_empty());
  assert_eq!(cb.injected, [injected(Direction::Decode, "abcd", false)]);
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "e", true),
    DataStatus::Continue
  );
}

#[test]
fn a_partial_body_times_out_closed() {
  let (mut t, mut f, mut cb) = partial(2, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  let (after, event) = t.scheduled()[1];
  assert_eq!(after, Duration::from_millis(DEFAULT_MESSAGE_TIMEOUT_MS));
  t.run(|| f.on_scheduled(&mut cb, event));
  assert_eq!(cb.replies[0].status, 504);
  assert!(cb.injected.is_empty());
}

#[test]
fn a_kept_chunk_that_cannot_open_the_stream() {
  for allow in [false, true] {
    let mut t = T::new(|c| {
      c.processing_mode = mode(|m| {
        m.request_header_mode = SKIP;
        m.request_body_mode = BUFFERED_PARTIAL;
      });
      c.failure_mode_allow = allow;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.buffer_limit = Some(10);
    cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
    t.request_headers(&mut f, &mut cb, false);
    t.body(&mut f, &mut cb, DEC, "ab", false);
    assert_eq!(
      t.body(&mut f, &mut cb, DEC, "c", true),
      DataStatus::StopIterationNoBuffer
    );
    assert_eq!(cb.replies.len(), usize::from(!allow));
    if allow {
      // The kept chunks go on in order, and then what the chain holds for this filter.
      assert_eq!(cb.injected, [injected(Direction::Decode, "abc", true)]);
      assert_eq!(cb.continued_decoding, 1);
    } else {
      assert!(cb.injected.is_empty());
      assert_eq!(cb.continued_decoding, 0);
      assert!(!f.dirs[DEC].paused);
    }
  }
}

#[test]
fn trailers_that_cannot_open_the_stream_for_kept_chunks() {
  for allow in [false, true] {
    let mut t = T::new(|c| {
      c.processing_mode = mode(|m| {
        m.request_header_mode = SKIP;
        m.request_body_mode = BUFFERED_PARTIAL;
      });
      c.failure_mode_allow = allow;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.buffer_limit = Some(10);
    cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
    t.request_headers(&mut f, &mut cb, false);
    t.body(&mut f, &mut cb, DEC, "ab", false);
    cb.request_trailers = Some(headers(&[("x-t", "1")]));
    assert_eq!(
      t.run(|| f.on_request_trailers(&mut cb)),
      TrailersStatus::StopIteration
    );
    assert_eq!(cb.replies.len(), usize::from(!allow));
    if allow {
      assert_eq!(cb.injected, [injected(Direction::Decode, "ab", false)]);
      assert_eq!(cb.continued_decoding, 1);
    } else {
      assert!(cb.injected.is_empty());
      assert!(!f.dirs[DEC].paused);
    }
  }
}

#[test]
fn an_override_may_make_a_body_partial() {
  let mut t = T::new(|c| c.allow_mode_override = true);
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(10);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(
    &mut f,
    &mut cb,
    override_mode(|m| m.request_body_mode = BUFFERED_PARTIAL),
  );
  assert_eq!(cb.continued_decoding, 0);
  t.body(&mut f, &mut cb, DEC, "ab", true);
  assert_eq!(sent_body(&sent(&cb)[1]), ("ab", true));
}

#[test]
fn a_partial_response_body_goes_the_same_way() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| {
      m.request_header_mode = SKIP;
      m.response_body_mode = BUFFERED_PARTIAL;
    })
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(2);
  t.request_headers(&mut f, &mut cb, true);
  cb.response_headers = Some(headers(&[(":status", "200"), ("content-length", "4")]));
  t.response_headers(&mut f, &mut cb, false);
  assert_eq!(
    cb.response_headers.as_ref().unwrap().get(b"content-length"),
    None
  );
  t.respond(&mut f, &mut cb, response_headers(|_| {}));
  t.body(&mut f, &mut cb, ENC, "abc", false);
  assert_eq!(sent_body(&sent(&cb)[1]), ("abc", false));
  t.body(&mut f, &mut cb, ENC, "d", true);
  t.respond(
    &mut f,
    &mut cb,
    body_response(ENC, |c| c.body_mutation = new_body("X")),
  );
  assert_eq!(
    cb.injected,
    [
      injected(Direction::Encode, "X", false),
      injected(Direction::Encode, "d", true)
    ]
  );
  assert_eq!(cb.continued_encoding, 1);
}

fn injected_data(cb: &FakeCallbacks) -> usize {
  cb.injected
    .iter()
    .filter(|i| matches!(i.1, Resume::Data(..)))
    .count()
}

#[test]
fn an_empty_streamed_end_that_fails_open_is_released_not_injected() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  let continued = cb.continued_decoding;
  t.body(&mut f, &mut cb, DEC, "", true);
  assert_eq!(sent_body(&sent(&cb)[1]), ("", true));
  let (_, event) = t.scheduled()[1];
  t.run(|| f.on_scheduled(&mut cb, event));
  assert!(cb.replies.is_empty());
  assert_eq!(injected_data(&cb), 0);
  assert_eq!(cb.continued_decoding, continued + 1);
}

#[test]
fn the_chunk_envoy_keeps_after_leftovers_is_not_injected_on_failing_open() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| m.request_body_mode = BUFFERED_PARTIAL);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(2);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  t.body(&mut f, &mut cb, DEC, "d", false);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(injected_data(&cb), 2);
  t.body(&mut f, &mut cb, DEC, "e", true);
  t.response_headers(&mut f, &mut cb, false);
  let (_, event) = *t.scheduled().last().unwrap();
  t.run(|| f.on_scheduled(&mut cb, event));
  assert!(cb.replies.is_empty());
  assert_eq!(injected_data(&cb), 2);
}

#[test]
fn an_empty_chunk_held_during_the_headers_call_is_not_kept() {
  let (mut t, mut f, mut cb) = partial(10, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "", false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  cb.request_trailers = Some(headers(&[("x-t", "1")]));
  assert_eq!(
    t.run(|| f.on_request_trailers(&mut cb)),
    TrailersStatus::Continue
  );
  assert_eq!(sent(&cb).len(), 1);
}

#[test]
fn an_empty_end_during_the_partial_call_is_released_not_injected() {
  let (mut t, mut f, mut cb) = partial(2, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  assert_eq!(
    t.body(&mut f, &mut cb, DEC, "", true),
    DataStatus::StopIterationNoBuffer
  );
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.injected, [injected(Direction::Decode, "abc", false)]);
  assert_eq!(cb.continued_decoding, 1);
}

const RAISED: (Direction, bool) = (Direction::Decode, true);
const LOWERED: (Direction, bool) = (Direction::Decode, false);

#[test]
fn streamed_chunks_over_the_limit_raise_the_watermark_until_half_drained() {
  let mut t = T::new(streamed(|_| {}));
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(4);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  assert!(cb.watermarks.is_empty(), "at the limit is not over it");
  t.body(&mut f, &mut cb, DEC, "de", false);
  t.body(&mut f, &mut cb, DEC, "f", false);
  assert_eq!(cb.watermarks, [RAISED], "raised once");
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(
    cb.watermarks,
    [RAISED],
    "3 kept is not under half the limit"
  );
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
}

#[test]
fn a_streamed_response_raises_the_response_watermark() {
  // Under half of a limit of 1 is nothing kept below none.
  for (limit, lowers) in [(2, true), (1, false)] {
    let mut t = T::new(|c| {
      c.processing_mode = mode(|m| {
        m.request_header_mode = SKIP;
        m.response_body_mode = STREAMED;
      })
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.buffer_limit = Some(limit);
    t.request_headers(&mut f, &mut cb, true);
    cb.response_headers = Some(headers(&[(":status", "200")]));
    t.response_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, response_headers(|_| {}));
    t.body(&mut f, &mut cb, ENC, "abc", true);
    assert_eq!(cb.watermarks, [(Direction::Encode, true)]);
    t.respond(&mut f, &mut cb, body_response(ENC, |_| {}));
    assert_eq!(cb.watermarks.len(), 1 + usize::from(lowers));
  }
}

#[test]
fn a_partial_body_lowers_the_watermark_once_answered() {
  for leftover in [false, true] {
    let (mut t, mut f, mut cb) = partial(4, |_| {});
    t.request_headers(&mut f, &mut cb, false);
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    t.body(&mut f, &mut cb, DEC, "abcde", false);
    assert_eq!(cb.watermarks, [RAISED]);
    if leftover {
      t.body(&mut f, &mut cb, DEC, "fghij", false);
      assert_eq!(cb.watermarks, [RAISED]);
    }
    t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
    assert_eq!(cb.watermarks, [RAISED, LOWERED]);
  }
}

#[test]
fn chunks_moved_from_the_chain_may_raise_the_watermark() {
  let (mut t, mut f, mut cb) = partial(4, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abcde", false);
  assert!(cb.watermarks.is_empty(), "the chain holds it");
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.watermarks, [RAISED]);
  assert_eq!(sent_body(&sent(&cb)[1]), ("abcde", false));
}

#[test]
fn failing_open_lowers_the_watermark() {
  let mut t = T::new(|c| {
    c.processing_mode = mode(|m| m.request_body_mode = BUFFERED_PARTIAL);
    c.failure_mode_allow = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(2);
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abc", false);
  let (_, event) = t.scheduled()[1];
  t.run(|| f.on_scheduled(&mut cb, event));
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
}

#[test]
fn replacing_the_message_lowers_the_watermark() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.send_body_without_waiting_for_header_response = true;
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(2);
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abc", false);
  assert_eq!(cb.watermarks, [RAISED]);
  t.respond(
    &mut f,
    &mut cb,
    request_headers(|c| c.status = ResponseStatus::ContinueAndReplace as i32),
  );
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
}

#[test]
fn trailers_after_the_body_lower_the_watermark() {
  let (mut t, mut f, mut cb) = partial(2, |m| m.request_trailer_mode = SEND);
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abc", false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(cb.watermarks, [RAISED]);
  t.respond(&mut f, &mut cb, body_response(DEC, |_| {}));
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
}

#[test]
fn a_whole_body_sent_in_streamed_chunks_lowers_the_watermark_at_once() {
  let mut t = T::new(|c| {
    streamed(|_| {})(c);
    c.max_streamed_body_chunk_size = Some(with(|v: &mut UInt32Value| v.value = 1024));
  });
  let mut f = t.filter();
  let mut cb = get_request();
  cb.buffer_limit = Some(4);
  t.request_headers(&mut f, &mut cb, false);
  t.body(&mut f, &mut cb, DEC, "abcde", true);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  assert_eq!(sent_body(&sent(&cb)[1]), ("abcde", true));
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
}

#[test]
fn a_raised_limit_lowers_the_watermark_when_the_headers_are_answered() {
  for (limit, lowers) in [(100, true), (6, false)] {
    let mut t = T::new(|c| {
      streamed(|_| {})(c);
      c.send_body_without_waiting_for_header_response = true;
    });
    let mut f = t.filter();
    let mut cb = get_request();
    cb.buffer_limit = Some(2);
    t.request_headers(&mut f, &mut cb, false);
    t.body(&mut f, &mut cb, DEC, "abc", false);
    assert_eq!(cb.watermarks, [RAISED]);
    cb.buffer_limit = Some(limit);
    t.respond(&mut f, &mut cb, request_headers(|_| {}));
    assert_eq!(
      cb.watermarks.len(),
      1 + usize::from(lowers),
      "limit {limit}"
    );
  }
}

#[test]
fn a_rejected_partial_answer_still_lowers_the_watermark() {
  let (mut t, mut f, mut cb) = partial(4, |_| {});
  t.request_headers(&mut f, &mut cb, false);
  t.respond(&mut f, &mut cb, request_headers(|_| {}));
  t.body(&mut f, &mut cb, DEC, "abcde", false);
  assert_eq!(cb.watermarks, [RAISED]);
  t.respond(
    &mut f,
    &mut cb,
    body_response(DEC, |c| {
      c.header_mutation = Some(mutation(vec![], &["bad name"]))
    }),
  );
  assert_eq!(cb.replies.len(), 1);
  assert_eq!(cb.watermarks, [RAISED, LOWERED]);
}

#[test]
fn the_stream_to_the_service_has_a_span_that_ends_as_it_closes() {
  use crate::downstream::tests::FakeTracer;
  use crate::filters::testing::{span_calls, start_span};
  let ends = |emit: Option<bool>,
              route: Option<bool>,
              end: &dyn Fn(&mut T, &mut Filter, &mut FakeCallbacks)| {
    let mut t =
      T::new(|c| c.emit_client_span = emit.map(|v| with(|b: &mut BoolValue| b.value = v)));
    t.conn.tracer = Some(FakeTracer::default());
    let mut f = t.filter();
    let mut cb = get_request();
    if let Some(route) = route {
      let r = new_route_config(
        &with(|c: &mut ExtProcPerRoute| {
          c.r#override = Some(Override::Overrides(with(|o: &mut ExtProcOverrides| {
            o.emit_client_span = Some(with(|b: &mut BoolValue| b.value = route))
          })))
        })
        .encode_to_vec(),
      )
      .unwrap();
      cb.route = Some(r.clone());
      cb.routes = vec![r];
    }
    t.run(|| start_span(&mut cb));
    t.request_headers(&mut f, &mut cb, true);
    end(&mut t, &mut f, &mut cb);
    t.run(|| {
      drop(f);
      cb.span = None;
    });
    let tracer = t.conn.tracer.take().unwrap();
    assert_eq!(tracer.open, Vec::<u64>::new(), "no span is left with Envoy");
    let calls = span_calls(&tracer);
    assert_eq!(
      calls[.. 4],
      [
        "child 2 of 1 \"async envoy.service.ext_proc.v3.ExternalProcessor.Process egress\" egress",
        "tag 2 upstream_cluster=ext",
        "tag 2 upstream_address=ext",
        "tag 2 component=proxy",
      ]
    );
    calls[4 ..].join(", ")
  };
  const INJECT: &str =
    "inject 2 /envoy.service.ext_proc.v3.ExternalProcessor/Process upstream=None";
  // The stream is closed here once the request's stream is complete.
  assert_eq!(
    ends(None, None, &|t, f, cb| t.run(|| f.on_stream_complete(cb))),
    format!("{INJECT}, tag 2 status=canceled, finish 2")
  );
  // The service closes it, with a status.
  let closes = |status: &'static str| {
    move |t: &mut T, f: &mut Filter, cb: &mut FakeCallbacks| {
      t.run(|| f.on_http_stream_trailers(cb, 1, &headers(&[("grpc-status", status)])))
    }
  };
  assert_eq!(
    ends(None, None, &closes("0")),
    format!("{INJECT}, tag 2 grpc.status_code=0, finish 2")
  );
  assert_eq!(
    ends(Some(true), None, &closes("13")),
    format!("{INJECT}, tag 2 grpc.status_code=13, tag 2 error=true, finish 2")
  );
  // The span is not sampled unless client spans are emitted, which the route may say.
  assert_eq!(
    ends(Some(false), None, &closes("0")),
    format!("sampled 2 false, {INJECT}, tag 2 grpc.status_code=0, finish 2")
  );
  assert_eq!(
    ends(Some(false), Some(true), &closes("0")),
    format!("{INJECT}, tag 2 grpc.status_code=0, finish 2")
  );
  assert_eq!(
    ends(None, Some(false), &closes("0")),
    format!("sampled 2 false, {INJECT}, tag 2 grpc.status_code=0, finish 2")
  );
}
