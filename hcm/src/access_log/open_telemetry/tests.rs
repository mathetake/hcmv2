use super::*;
use crate::access_log::grpc::testing::{Call as Did, FakeThreads};
use crate::access_log::AccessLog;
use crate::config_env::tests::FakeConfigEnv;
use crate::format::StreamInfo;
use crate::headers::HeaderMap;
use crate::metrics::Kind;
use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
use envoy_types::pb::envoy::config::accesslog::v3::AccessLog as AccessLogConfig;
use envoy_types::pb::envoy::config::core::v3::grpc_service::{EnvoyGrpc, TargetSpecifier};
use envoy_types::pb::envoy::config::core::v3::{GrpcService, HttpService, Locality};
use envoy_types::pb::envoy::r#type::tracing::v3::{custom_tag, CustomTag as CustomTagConfig};
use envoy_types::pb::google::protobuf::Any;
use prost::Name;

fn service() -> GrpcService {
  with(|s: &mut GrpcService| {
    s.target_specifier = Some(TargetSpecifier::EnvoyGrpc(with(|e: &mut EnvoyGrpc| {
      e.cluster_name = "collector".to_string()
    })))
  })
}

fn string(s: &str) -> AnyValue {
  string_value(s.to_string())
}

fn kvlist(pairs: Vec<(&str, AnyValue)>) -> KeyValueList {
  with(|l: &mut KeyValueList| l.values = pairs.into_iter().map(|(k, v)| key_value(k, v)).collect())
}

fn otel(change: impl FnOnce(&mut OpenTelemetryAccessLogConfig)) -> OpenTelemetryAccessLogConfig {
  with(|c: &mut OpenTelemetryAccessLogConfig| {
    c.grpc_service = Some(service());
    c.log_name = "otel".to_string();
    change(c);
  })
}

#[test]
fn a_configuration_needs_one_grpc_service_and_formats_of_strings_lists_and_maps() {
  let error = |change: fn(&mut OpenTelemetryAccessLogConfig)| check(&otel(change)).unwrap_err();
  assert!(error(|c| c.grpc_service = None).starts_with("OpenTelemetry access logger requires one"));
  assert!(error(|c| c.http_service = Some(HttpService::default()))
    .starts_with("OpenTelemetry access logger can only have one transport"));
  assert!(error(|c| {
    c.grpc_service = None;
    c.http_service = Some(HttpService::default());
  })
  .contains("http_service of the OpenTelemetry access logger is not supported yet"));
  assert!(error(|c| c.grpc_service = Some(GrpcService::default()))
    .starts_with("OpenTelemetryAccessLogConfigValidationError.GrpcService: embedded message"));
  assert!(error(|c| c.resource_detectors = vec![Default::default()])
    .contains("resource_detectors of the OpenTelemetry access logger are not supported yet"));
  let int = with(|v: &mut AnyValue| v.value = Some(Value::IntValue(1)));
  let only = |c: &OpenTelemetryAccessLogConfig| check(c).unwrap_err() == ONLY;
  assert!(only(&otel(|c| c.body = Some(int.clone()))));
  assert!(only(&otel(
    |c| c.attributes = Some(kvlist(vec![("a", int.clone())]))
  )));
  assert!(error(|c| c.attributes = Some(kvlist(vec![("a", string("%NOPE%"))]))).contains("NOPE"));
  // A body without a value is no body.
  check(&otel(|c| c.body = Some(AnyValue::default()))).unwrap();
}

fn access_log(c: &OpenTelemetryAccessLogConfig, newer: &Newer) -> AccessLogConfig {
  with(|l: &mut AccessLogConfig| {
    l.name = "envoy.access_loggers.open_telemetry".to_string();
    l.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
      a.type_url = OpenTelemetryAccessLogConfig::type_url();
      a.value = [c.encode_to_vec(), newer.encode_to_vec()].concat();
    })));
  })
}

fn logger(
  c: &OpenTelemetryAccessLogConfig,
  max_length: u32,
) -> (AccessLog, Arc<FakeThreads>, Vec<(Kind, String)>) {
  let newer = Newer {
    max_formatted_value_length: max_length,
  };
  let mut env = FakeConfigEnv::default();
  let log = crate::config_env::scoped(&mut env, || AccessLog::new(&access_log(c, &newer))).unwrap();
  (log, env.threads.take().unwrap(), env.defined)
}

#[test]
fn the_stats_are_under_the_stat_prefix() {
  let names = |prefix: &str| {
    let c = otel(|c| c.stat_prefix = prefix.to_string());
    logger(&c, 0)
      .2
      .into_iter()
      .map(|(_, n)| n)
      .collect::<Vec<_>>()
  };
  assert_eq!(
    names(""),
    [
      "access_logs.open_telemetry_access_log.logs_written",
      "access_logs.open_telemetry_access_log.logs_dropped",
      "access_logs.open_telemetry_access_log.grpc_entries_flushed",
      "access_logs.open_telemetry_access_log.grpc_entries_flush_failed"
    ]
  );
  assert_eq!(
    names("p")[0],
    "access_logs.open_telemetry_access_log.p.logs_written"
  );
  assert_eq!(
    names("q.")[0],
    "access_logs.open_telemetry_access_log.q.logs_written"
  );
}

/// The records of the call that the flush timer makes.
fn records(log: &AccessLog, threads: &FakeThreads) -> Vec<LogRecord> {
  assert!(log.grpc_logger().unwrap().on_timer(timer(threads)));
  threads
    .take()
    .into_iter()
    .filter_map(|c| match c {
      Did::Send(_, m, true) => Some(m),
      _ => None,
    })
    .flat_map(|m| request(&m).1)
    .collect()
}

/// The timer the logger made on this thread.
fn timer(threads: &FakeThreads) -> u64 {
  threads
    .calls
    .lock()
    .unwrap()
    .iter()
    .find_map(|c| match c {
      Did::NewTimer(id) => Some(*id),
      _ => None,
    })
    .unwrap()
}

/// The resource's attributes and the records of an `ExportLogsServiceRequest`.
fn request(m: &[u8]) -> (Vec<KeyValue>, Vec<LogRecord>) {
  #[derive(Clone, PartialEq, prost::Message)]
  struct Request {
    #[prost(message, repeated, tag = "1")]
    resource_logs: Vec<ResourceLogs>,
  }
  #[derive(Clone, PartialEq, prost::Message)]
  struct ResourceLogs {
    #[prost(message, optional, tag = "1")]
    resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    scope_logs: Vec<ScopeLogs>,
  }
  #[derive(Clone, PartialEq, prost::Message)]
  struct ScopeLogs {
    #[prost(message, repeated, tag = "2")]
    log_records: Vec<LogRecord>,
  }
  let r = Request::decode(m).unwrap();
  let logs = &r.resource_logs[0];
  (
    logs.resource.clone().unwrap().attributes,
    logs.scope_logs[0].log_records.clone(),
  )
}

fn text(v: &AnyValue) -> &str {
  match &v.value {
    Some(Value::StringValue(s)) => s,
    other => panic!("{other:?}"),
  }
}

#[test]
fn a_record_has_the_formatted_body_and_attributes_the_ids_and_the_start() {
  let c = otel(|c| {
    c.body = Some(string("%REQ(:METHOD)% %RESPONSE_CODE% %REQ(x-missing)%"));
    c.attributes = Some(kvlist(vec![
      ("path", string("%REQ(:PATH)%")),
      (
        "nested",
        with(|v: &mut AnyValue| {
          v.value = Some(Value::KvlistValue(kvlist(vec![(
            "list",
            with(|v: &mut AnyValue| {
              v.value = Some(Value::ArrayValue(with(|a: &mut ArrayValue| {
                a.values = vec![string("a"), string("%RESPONSE_CODE%")]
              })))
            }),
          )])))
        }),
      ),
    ]));
    c.custom_tags = vec![
      with(|t: &mut CustomTagConfig| {
        t.tag = "lit".to_string();
        t.r#type = Some(custom_tag::Type::Literal(with(
          |l: &mut custom_tag::Literal| l.value = "v".to_string(),
        )));
      }),
      with(|t: &mut CustomTagConfig| {
        t.tag = "lit".to_string();
        t.r#type = Some(custom_tag::Type::Literal(with(
          |l: &mut custom_tag::Literal| l.value = "w".to_string(),
        )));
      }),
    ];
  });
  let (log, threads, _) = logger(&c, 0);
  let mut request = HeaderMap::new();
  request.add(b":method", b"GET");
  request.add(b":path", b"/p\xff");
  let ids = crate::tracing::TraceIds {
    trace: "0123456789abcdef".to_string(),
    span: "00000000000000ff".to_string(),
  };
  let info = StreamInfo {
    start_ms: 1_709_618_828_009,
    response_code: Some(200),
    trace_ids: Some(&ids),
    ..StreamInfo::default()
  };
  let ctx = Context {
    info: &info,
    request_headers: Some(&request),
    ..Context::default()
  };
  log.log(&ctx, &mut || 0);
  let r = &records(&log, &threads)[0];
  assert_eq!(r.time_unix_nano, 1_709_618_828_009_000_000);
  assert_eq!(text(r.body.as_ref().unwrap()), "GET 200 -");
  let keys: Vec<_> = r.attributes.iter().map(|a| a.key.as_str()).collect();
  assert_eq!(keys, ["path", "nested", "lit"]);
  assert_eq!(text(r.attributes[0].value.as_ref().unwrap()), "/p!");
  let Some(Value::KvlistValue(nested)) = &r.attributes[1].value.as_ref().unwrap().value else {
    panic!()
  };
  let Some(Value::ArrayValue(list)) = &nested.values[0].value.as_ref().unwrap().value else {
    panic!()
  };
  assert_eq!(text(&list.values[1]), "200");
  assert_eq!(text(r.attributes[2].value.as_ref().unwrap()), "v");
  assert_eq!(
    r.trace_id,
    [0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
  );
  assert_eq!(r.span_id, [0, 0, 0, 0, 0, 0, 0, 0xff]);
}

#[test]
fn the_resource_has_the_built_in_labels_unless_they_are_disabled() {
  super::super::http_grpc::set_local_node(
    with(|n: &mut Node| {
      n.id = "node-1".to_string();
      n.cluster = "cluster-1".to_string();
      n.locality = Some(with(|l: &mut Locality| l.zone = "zone-1".to_string()));
    })
    .encode_to_vec(),
  );
  let attributes = |c: &OpenTelemetryAccessLogConfig| {
    Resource::decode(&resource(c)[..])
      .unwrap()
      .attributes
      .into_iter()
      .map(|kv| format!("{}={}", kv.key, text(kv.value.as_ref().unwrap())))
      .collect::<Vec<_>>()
  };
  let extra = kvlist(vec![
    ("cluster_name", string("mine")),
    ("region", string("r")),
  ]);
  assert_eq!(
    attributes(&otel(|c| c.resource_attributes = Some(extra.clone()))),
    [
      "log_name=otel",
      "zone_name=zone-1",
      "cluster_name=mine",
      "node_name=node-1",
      "region=r"
    ]
  );
  assert_eq!(
    attributes(&otel(|c| {
      c.resource_attributes = Some(extra);
      c.disable_builtin_labels = true;
    })),
    ["cluster_name=mine", "region=r"]
  );
}

#[test]
fn a_value_is_cut_short_of_a_character_that_does_not_fit() {
  let cut = |v: &[u8], max| String::from_utf8(sanitize_and_truncate_utf8(v, max)).unwrap();
  assert_eq!(cut(b"abcdef", 3), "abc");
  assert_eq!(cut(b"abc", 3), "abc");
  assert_eq!(cut("ab\u{e9}".as_bytes(), 3), "ab");
  assert_eq!(cut("a\u{e9}cd".as_bytes(), 3), "a\u{e9}");
  assert_eq!(cut(b"a\xffcdef", 3), "a!c");
  assert_eq!(cut(b"ab\xff", 2), "ab");
  assert_eq!(cut(b"\xff\xfe", 5), "!!");
}

#[test]
fn values_are_truncated_to_the_maximum_length() {
  let c = otel(|c| c.body = Some(string("%REQ(:PATH)%")));
  let (log, threads, _) = logger(&c, 4);
  let mut request = HeaderMap::new();
  request.add(b":path", b"/abcdef");
  let info = StreamInfo::default();
  let ctx = Context {
    info: &info,
    request_headers: Some(&request),
    ..Context::default()
  };
  log.log(&ctx, &mut || 0);
  assert_eq!(
    text(records(&log, &threads)[0].body.as_ref().unwrap()),
    "/abc"
  );
}
