use super::*;
use crate::access_log::grpc::testing::{Call as Did, FakeThreads};
use crate::access_log::AccessLog;
use crate::config_env::tests::FakeConfigEnv;
use crate::format::{StreamInfo, Timing, UpstreamHost};
use crate::metrics::Kind;
use crate::response_flags::ResponseFlags;
use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
use envoy_types::pb::envoy::config::accesslog::v3::AccessLog as AccessLogConfig;
use envoy_types::pb::envoy::config::core::v3::grpc_service::EnvoyGrpc;
use envoy_types::pb::envoy::data::accesslog::v3::AccessLogType;
use envoy_types::pb::envoy::service::accesslog::v3::stream_access_logs_message::LogEntries;
use envoy_types::pb::envoy::service::accesslog::v3::StreamAccessLogsMessage;
use envoy_types::pb::google::protobuf::Duration as ProtoDuration;

fn service(cluster: &str) -> GrpcService {
  with(|s: &mut GrpcService| {
    s.target_specifier = Some(TargetSpecifier::EnvoyGrpc(with(|e: &mut EnvoyGrpc| {
      e.cluster_name = cluster.to_string()
    })))
  })
}

fn common(change: impl FnOnce(&mut CommonGrpcAccessLogConfig)) -> CommonGrpcAccessLogConfig {
  with(|c: &mut CommonGrpcAccessLogConfig| {
    c.log_name = "als".to_string();
    c.grpc_service = Some(service("collector"));
    c.transport_api_version = ApiVersion::V3 as i32;
    change(c);
  })
}

fn http_grpc(change: impl FnOnce(&mut HttpGrpcAccessLogConfig)) -> HttpGrpcAccessLogConfig {
  with(|c: &mut HttpGrpcAccessLogConfig| {
    c.common_config = Some(common(|_| {}));
    change(c);
  })
}

#[test]
fn configurations_are_checked() {
  let error = |change: fn(&mut HttpGrpcAccessLogConfig)| check(&http_grpc(change)).unwrap_err();
  assert!(check(&http_grpc(|_| {})).is_ok());
  assert_eq!(
    error(|c| c.common_config = None),
    "HttpGrpcAccessLogConfigValidationError.CommonConfig: value is required"
  );
  let common_error =
    |change: fn(&mut CommonGrpcAccessLogConfig)| error_of(check_common(&common(change)));
  fn error_of(r: Result<(), String>) -> String {
    r.unwrap_err()
  }
  assert_eq!(
    common_error(|c| c.log_name.clear()),
    "CommonGrpcAccessLogConfigValidationError.LogName: value length must be at least 1 characters"
  );
  assert_eq!(
    error(|c| c.common_config.as_mut().unwrap().log_name.clear()),
    "HttpGrpcAccessLogConfigValidationError.CommonConfig: embedded message failed validation | \
     caused by CommonGrpcAccessLogConfigValidationError.LogName: value length must be at least 1 \
     characters"
  );
  assert_eq!(
    common_error(|c| c.grpc_service = None),
    "CommonGrpcAccessLogConfigValidationError.GrpcService: value is required"
  );
  assert!(
    common_error(|c| c.grpc_service = Some(service(""))).ends_with(
      "caused by EnvoyGrpcValidationError.ClusterName: value length must be at least 1 characters"
    )
  );
  assert!(
    common_error(|c| c.grpc_service = Some(GrpcService::default()))
      .ends_with("caused by GrpcServiceValidationError.TargetSpecifier: value is required")
  );
  assert_eq!(
    common_error(|c| c.transport_api_version = 7),
    "CommonGrpcAccessLogConfigValidationError.TransportApiVersion: value must be one of the \
     defined enum values"
  );
  assert!(
    common_error(|c| c.transport_api_version = crate::deprecated::testing::API_V2)
      .starts_with("V2 xDS transport protocol version is deprecated in the gRPC access log.")
  );
  assert!(check_common(&common(|c| c.transport_api_version = 0)).is_ok());
  assert_eq!(
    common_error(|c| c.buffer_flush_interval = Some(ProtoDuration::default())),
    "CommonGrpcAccessLogConfigValidationError.BufferFlushInterval: value must be greater than 0s"
  );
}

fn access_log(c: &HttpGrpcAccessLogConfig) -> AccessLogConfig {
  with(|l: &mut AccessLogConfig| {
    l.name = "envoy.access_loggers.http_grpc".to_string();
    l.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
      a.type_url = HttpGrpcAccessLogConfig::type_url();
      a.value = c.encode_to_vec();
    })));
  })
}

/// A logger made where Envoy creates the configuration, with its threads and metrics.
fn logger(c: &HttpGrpcAccessLogConfig) -> (AccessLog, Arc<FakeThreads>, Vec<(Kind, String)>) {
  let mut env = FakeConfigEnv::default();
  let log = crate::config_env::scoped(&mut env, || AccessLog::new(&access_log(c))).unwrap();
  (log, env.threads.take().unwrap(), env.defined)
}

#[test]
fn a_logger_counts_in_the_stats_of_envoy_s_grpc_access_logs() {
  let (log, _, defined) = logger(&http_grpc(|_| {}));
  assert!(log.grpc_logger().is_some());
  let names: Vec<_> = defined.iter().map(|(_, n)| n.as_str()).collect();
  assert_eq!(
    names,
    [
      "access_logs.grpc_access_log.logs_written",
      "access_logs.grpc_access_log.logs_dropped",
      "access_logs.grpc_access_log.grpc_entries_flushed",
      "access_logs.grpc_access_log.grpc_entries_flush_failed"
    ]
  );
  // Outside where Envoy creates the configuration, there are no threads.
  assert!(AccessLog::new(&access_log(&http_grpc(|_| {})))
    .unwrap_err()
    .contains("needs the threads"));
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

/// The entries of the messages sent.
fn entries(threads: &FakeThreads) -> Vec<HttpAccessLogEntry> {
  threads
    .take()
    .into_iter()
    .filter_map(|c| match c {
      Did::Send(_, m, _) => Some(m),
      _ => None,
    })
    .flat_map(
      |m| match StreamAccessLogsMessage::decode(&m[..]).unwrap().log_entries {
        Some(LogEntries::HttpLogs(h)) => h.log_entry,
        _ => Vec::new(),
      },
    )
    .collect()
}

#[test]
fn an_entry_has_what_envoy_logs_of_the_stream() {
  let c = http_grpc(|c| {
    c.common_config.as_mut().unwrap().buffer_size_bytes =
      Some(with(|v: &mut UInt32Value| v.value = 1));
    c.additional_request_headers_to_log = vec!["X-A".to_string(), "x-missing".to_string()];
    c.additional_response_headers_to_log = vec!["x-r".to_string()];
    c.additional_response_trailers_to_log = vec!["grpc-status".to_string()];
  });
  let (log, threads, _) = logger(&c);
  let request = headers(&[
    (":method", "POST"),
    (":path", "/p?q"),
    (":authority", "example.com"),
    (":scheme", "http"),
    ("user-agent", "curl"),
    ("x-forwarded-for", "10.0.0.1"),
    ("x-request-id", "rid"),
    ("x-envoy-original-path", "/o"),
    ("x-a", "1"),
    ("x-a", "2"),
  ]);
  let mut request = request;
  request.add(b"referer", b"r\xff");
  let response = headers(&[(":status", "200"), ("x-r", "v")]);
  let trailers = headers(&[("grpc-status", "0")]);
  let mut flags = ResponseFlags::default();
  flags.set(ResponseFlag::UpstreamRetryLimitExceeded);
  flags.set(ResponseFlag::UnauthorizedExternalService);
  flags.set(ResponseFlag::DropOverLoad);
  let host = UpstreamHost::new("10.0.0.9:8080".to_string(), String::new(), 1);
  let info = StreamInfo {
    start_ms: 1_709_618_828_009,
    remote: Some("10.0.0.1:5000".parse().unwrap()),
    direct_remote: Some("127.0.0.1:5000".parse().unwrap()),
    local: Some("[::1]:10000".parse().unwrap()),
    requested_server_name: "sni.example",
    route_name: Some("r1"),
    cluster: Some("backend"),
    attempt_count: Some(2),
    response_code: Some(200),
    response_code_details: Some("via_upstream"),
    response_flags: Some(&flags),
    bytes_received: 3,
    bytes_sent: 19,
    timing: Timing {
      start: 1_000,
      last_downstream_rx: Some(2_000),
      first_upstream_tx: Some(3_000),
      end: Some(1_500_001_000),
      ..Default::default()
    },
    upstream_info: true,
    upstream_host: Some(&host),
    upstream_local: Some("127.0.0.1:6000".parse().unwrap()),
    upstream_transport_failure_reason: Some("tls"),
    log_type: AccessLogType::DownstreamEnd,
    http2: true,
    ..StreamInfo::default()
  };
  let ctx = Context {
    request_headers: Some(&request),
    response_headers: Some(&response),
    response_trailers: Some(&trailers),
    info: &info,
    ..Context::default()
  };
  log.log(&ctx, &mut || 0);
  let entries = entries(&threads);
  assert_eq!(entries.len(), 1);
  let e = &entries[0];
  assert_eq!(e.protocol_version, HttpVersion::Http2 as i32);
  let r = e.request.as_ref().unwrap();
  assert_eq!(r.request_method, RequestMethod::Post as i32);
  assert_eq!(
    (r.scheme.as_str(), r.authority.as_str(), r.path.as_str()),
    ("http", "example.com", "/p?q")
  );
  assert_eq!(r.user_agent, "curl");
  assert_eq!(r.referer, "r!", "invalid UTF-8 is replaced");
  assert_eq!(
    (
      r.forwarded_for.as_str(),
      r.request_id.as_str(),
      r.original_path.as_str()
    ),
    ("10.0.0.1", "rid", "/o")
  );
  assert_eq!(r.request_headers_bytes, byte_size(&request));
  assert_eq!(r.request_body_bytes, 3);
  assert_eq!(
    r.request_headers,
    [("x-a".to_string(), "1,2".to_string())].into()
  );
  let p = e.response.as_ref().unwrap();
  assert_eq!(p.response_code.as_ref().unwrap().value, 200);
  assert_eq!(p.response_code_details, "via_upstream");
  assert_eq!(p.response_body_bytes, 19);
  assert_eq!(p.response_headers_bytes, 14);
  assert_eq!(
    p.response_headers,
    [("x-r".to_string(), "v".to_string())].into()
  );
  assert_eq!(
    p.response_trailers,
    [("grpc-status".to_string(), "0".to_string())].into()
  );
  let c = e.common_properties.as_ref().unwrap();
  let socket = |a: &Option<Address>| match &a.as_ref().unwrap().address {
    Some(address::Address::SocketAddress(s)) => format!("{} {:?}", s.address, s.port_specifier),
    _ => String::new(),
  };
  assert_eq!(
    socket(&c.downstream_remote_address),
    "10.0.0.1 Some(PortValue(5000))"
  );
  assert_eq!(
    socket(&c.downstream_direct_remote_address),
    "127.0.0.1 Some(PortValue(5000))"
  );
  assert_eq!(
    socket(&c.downstream_local_address),
    "::1 Some(PortValue(10000))"
  );
  assert_eq!(
    socket(&c.upstream_remote_address),
    "10.0.0.9 Some(PortValue(8080))"
  );
  assert_eq!(
    socket(&c.upstream_local_address),
    "127.0.0.1 Some(PortValue(6000))"
  );
  assert_eq!(c.upstream_cluster, "backend");
  assert_eq!(c.upstream_transport_failure_reason, "tls");
  assert_eq!(
    c.tls_properties.as_ref().unwrap().tls_sni_hostname,
    "sni.example"
  );
  let start = c.start_time.as_ref().unwrap();
  assert_eq!((start.seconds, start.nanos), (1_709_618_828, 9_000_000));
  let d = c.duration.as_ref().unwrap();
  assert_eq!((d.seconds, d.nanos), (1, 500_000_000));
  assert_eq!(c.time_to_last_rx_byte.as_ref().unwrap().nanos, 1_000);
  assert_eq!(
    c.time_to_first_upstream_tx_byte.as_ref().unwrap().nanos,
    2_000
  );
  assert!(c.time_to_last_upstream_tx_byte.is_none());
  assert_eq!(c.route_name, "r1");
  assert_eq!(c.upstream_request_attempt_count, 2);
  let f = c.response_flags.as_ref().unwrap();
  assert!(f.upstream_retry_limit_exceeded);
  assert_eq!(
    f.unauthorized_details.as_ref().unwrap().reason,
    unauthorized::Reason::ExternalService as i32
  );
  assert_eq!(c.stream_id, "rid");
  assert_eq!(c.access_log_type, AccessLogType::DownstreamEnd as i32);
  assert!(c.metadata.is_none());
}

#[test]
fn an_entry_of_a_stream_without_much_leaves_the_rest_out() {
  let (log, threads, _) = logger(&http_grpc(|c| {
    c.common_config.as_mut().unwrap().buffer_size_bytes =
      Some(with(|v: &mut UInt32Value| v.value = 1));
  }));
  let info = StreamInfo {
    http10: true,
    upstream_info: false,
    upstream_local: Some("127.0.0.1:6000".parse().unwrap()),
    ..StreamInfo::default()
  };
  let ctx = Context {
    info: &info,
    ..Context::default()
  };
  log.log(&ctx, &mut || 0);
  let e = &entries(&threads)[0];
  assert_eq!(e.protocol_version, HttpVersion::Http10 as i32);
  let c = e.common_properties.as_ref().unwrap();
  assert!(c.response_flags.is_none() && c.tls_properties.is_none());
  assert!(c.upstream_local_address.is_none() && c.duration.is_none());
  let r = e.request.as_ref().unwrap();
  assert_eq!((r.request_method, r.request_headers_bytes), (0, 0));
  assert!(e.response.as_ref().unwrap().response_code.is_none());
}

#[test]
fn custom_tags_and_filter_state_objects_are_logged() {
  use crate::filter_state::{FilterState, LifeSpan, Object};
  use envoy_types::pb::envoy::r#type::tracing::v3::custom_tag::{Header, Literal, Type};
  use envoy_types::pb::envoy::r#type::tracing::v3::CustomTag as CustomTagProto;
  let tag = |name: &str, t: Type| {
    with(|c: &mut CustomTagProto| {
      c.tag = name.to_string();
      c.r#type = Some(t);
    })
  };
  let (log, threads, _) = logger(&http_grpc(|c| {
    let common = c.common_config.as_mut().unwrap();
    common.buffer_size_bytes = Some(with(|v: &mut UInt32Value| v.value = 1));
    common.custom_tags = vec![
      tag(
        "lit",
        Type::Literal(with(|l: &mut Literal| l.value = "v".to_string())),
      ),
      tag(
        "hdr",
        Type::RequestHeader(with(|h: &mut Header| {
          h.name = "x-tag".to_string();
          h.default_value = "d".to_string();
        })),
      ),
      tag(
        "lit",
        Type::Literal(with(|l: &mut Literal| l.value = "second".to_string())),
      ),
    ];
    common.filter_state_objects_to_log = vec!["s".to_string(), "b".to_string(), "x".to_string()];
  }));
  let mut state = FilterState::default();
  state.set("s", Object::Bytes(b"str".to_vec()), LifeSpan::Request);
  state.set("b", Object::Bool(true), LifeSpan::Request);
  let info = StreamInfo {
    filter_state: Some(&state),
    ..StreamInfo::default()
  };
  let request = headers(&[("x-tag", "t")]);
  let ctx = Context {
    request_headers: Some(&request),
    info: &info,
    ..Context::default()
  };
  log.log(&ctx, &mut || 0);
  let c = entries(&threads)[0].common_properties.clone().unwrap();
  assert_eq!(
    c.custom_tags,
    [
      ("lit".to_string(), "v".to_string()),
      ("hdr".to_string(), "t".to_string())
    ]
    .into()
  );
  let s = &c.filter_state_objects["s"];
  assert_eq!(s.type_url, StringValue::type_url());
  assert_eq!(StringValue::decode(&s.value[..]).unwrap().value, "str");
  let b = &c.filter_state_objects["b"];
  assert!(BoolValue::decode(&b.value[..]).unwrap().value);
  assert!(!c.filter_state_objects.contains_key("x"));
}

#[test]
fn a_tcp_logger_sends_tcp_entries_on_its_own_logger() {
  let tcp = with(|c: &mut TcpGrpcAccessLogConfig| {
    c.common_config = Some(common(|c| {
      c.buffer_size_bytes = Some(with(|v: &mut UInt32Value| v.value = 1))
    }))
  });
  assert_eq!(
    check_tcp(&TcpGrpcAccessLogConfig::default()).unwrap_err(),
    "TcpGrpcAccessLogConfigValidationError.CommonConfig: value is required"
  );
  let config = with(|l: &mut AccessLogConfig| {
    l.name = "envoy.access_loggers.tcp_grpc".to_string();
    l.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
      a.type_url = TcpGrpcAccessLogConfig::type_url();
      a.value = tcp.encode_to_vec();
    })));
  });
  let http = http_grpc(|c| c.common_config = tcp.common_config.clone());
  let mut env = FakeConfigEnv::default();
  let (tcp_log, http_log) = crate::config_env::scoped(&mut env, || {
    (
      AccessLog::new(&config).unwrap(),
      AccessLog::new(&access_log(&http)).unwrap(),
    )
  });
  let threads = env.threads.take().unwrap();
  // The same `common_config` makes a logger of each type, as Envoy's cache keys them by both.
  assert!(!Arc::ptr_eq(
    tcp_log.grpc_logger().unwrap(),
    http_log.grpc_logger().unwrap()
  ));
  let info = StreamInfo {
    bytes_received: 3,
    bytes_sent: 19,
    route_name: Some("r1"),
    ..StreamInfo::default()
  };
  let ctx = Context {
    info: &info,
    ..Context::default()
  };
  tcp_log.log(&ctx, &mut || 0);
  let sent: Vec<_> = threads
    .take()
    .into_iter()
    .filter_map(|c| match c {
      Did::Send(_, m, _) => Some(m),
      _ => None,
    })
    .collect();
  let message = StreamAccessLogsMessage::decode(&sent[0][..]).unwrap();
  assert_eq!(message.identifier.unwrap().log_name, "als");
  let Some(LogEntries::TcpLogs(logs)) = message.log_entries else {
    panic!("not TCP entries");
  };
  let e = &logs.log_entry[0];
  let p = e.connection_properties.as_ref().unwrap();
  assert_eq!((p.received_bytes, p.sent_bytes), (3, 19));
  assert_eq!(e.common_properties.as_ref().unwrap().route_name, "r1");
}
