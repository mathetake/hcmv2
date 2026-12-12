use super::*;
use crate::format::StreamInfo;
use crate::headers::HeaderMap;
use crate::response_flags::{ResponseFlag, ResponseFlags};
use envoy_types::pb::envoy::config::accesslog::v3::access_log_filter::FilterSpecifier;
use envoy_types::pb::envoy::config::accesslog::v3::{
  AccessLogFilter,
  LogTypeFilter,
  ResponseFlagFilter,
};
use envoy_types::pb::envoy::config::core::v3::{
  substitution_format_string,
  SubstitutionFormatString,
};
use envoy_types::pb::envoy::data::accesslog::v3::AccessLogType;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Any, Struct, Value};

fn any(type_url: String, value: Vec<u8>) -> Any {
  crate::with(|a: &mut Any| {
    a.type_url = type_url;
    a.value = value;
  })
}

fn config(typed: Any, filter: Option<AccessLogFilter>) -> AccessLogConfig {
  crate::with(|c: &mut AccessLogConfig| {
    c.name = "log".to_string();
    c.filter = filter;
    c.config_type = Some(ConfigType::TypedConfig(typed));
  })
}

fn file(path: &str, format: Option<AccessLogFormat>) -> Any {
  let f = crate::with(|f: &mut FileAccessLog| {
    f.path = path.to_string();
    f.access_log_format = format;
  });
  any(FileAccessLog::type_url(), f.encode_to_vec())
}

fn text(format: &str) -> SubstitutionFormatString {
  #[allow(deprecated)]
  crate::with(|s: &mut SubstitutionFormatString| {
    s.format = Some(substitution_format_string::Format::TextFormat(
      format.to_string(),
    ))
  })
}

fn json(fields: &[(&str, &str)]) -> Struct {
  crate::with(|s: &mut Struct| {
    s.fields = fields
      .iter()
      .map(|(k, v)| {
        (
          k.to_string(),
          crate::with(|x: &mut Value| x.kind = Some(Kind::StringValue(v.to_string()))),
        )
      })
      .collect()
  })
}

fn run(log: &AccessLogConfig, ctx: &Context) -> String {
  let sink = Arc::new(Mutex::new(Vec::new()));
  AccessLog::with_sink(log, sink.clone())
    .unwrap()
    .log(ctx, &mut || 0);
  let out = sink.lock().unwrap().clone();
  String::from_utf8(out).unwrap()
}

fn context<'a>(request: &'a HeaderMap, flags: &'a ResponseFlags) -> Context<'a> {
  Context {
    request_headers: Some(request),
    info: StreamInfo {
      start_ms: 1_709_618_828_009,
      response_code: Some(503),
      response_flags: Some(flags),
      bytes_received: 3,
      bytes_sent: 19,
      timing: crate::format::Timing {
        start: 0,
        end: Some(42_000_000),
        ..Default::default()
      },
      log_type: AccessLogType::DownstreamEnd,
      ..StreamInfo::default()
    },
    ..Context::default()
  }
}

fn request() -> HeaderMap {
  let mut h = HeaderMap::new();
  h.add(b":method", b"GET");
  h.add(b":path", b"/p");
  h.add(b":authority", b"example.com");
  h.add(b"user-agent", b"curl");
  h.add(b"x-request-id", b"rid");
  h
}

#[test]
fn formats() {
  let h = request();
  let mut flags = ResponseFlags::default();
  flags.set(ResponseFlag::NoHealthyUpstream);
  let ctx = context(&h, &flags);
  assert_eq!(
    run(&config(file("p", None), None), &ctx),
    "[2024-03-05T06:07:08.009Z] \"GET /p HTTP/1.1\" 503 UH 3 19 42 - \"-\" \"curl\" \"rid\" \
     \"example.com\" \"-\"\n"
  );
  #[allow(deprecated)]
  let cases = [
    (AccessLogFormat::Format(String::new()), None),
    (
      AccessLogFormat::Format("%RESPONSE_FLAGS_LONG% %ACCESS_LOG_TYPE%".to_string()),
      Some("NoHealthyUpstream DownstreamEnd"),
    ),
    (
      AccessLogFormat::JsonFormat(json(&[
        ("code", "%RESPONSE_CODE%"),
        ("up", "%UPSTREAM_HOST%"),
      ])),
      Some("{\"code\":503,\"up\":null}\n"),
    ),
    (
      AccessLogFormat::TypedJsonFormat(json(&[("bytes", "%BYTES_SENT%")])),
      Some("{\"bytes\":19}\n"),
    ),
    (
      AccessLogFormat::LogFormat(text("%DURATION%|%REQUEST_DURATION%\n")),
      Some("42|-\n"),
    ),
  ];
  for (format, want) in cases {
    let got = run(&config(file("p", Some(format.clone())), None), &ctx);
    match want {
      Some(want) => assert_eq!(got, want, "{format:?}"),
      None => assert!(got.starts_with("[2024-03-05T06:07:08.009Z] \"GET"), "{got}"),
    }
  }
  let stdout = crate::with(|s: &mut StdoutAccessLog| {
    s.access_log_format = Some(stdout_access_log::AccessLogFormat::LogFormat(text(
      "%RESPONSE_CODE%",
    )))
  });
  assert_eq!(
    parse(&config(
      any(StdoutAccessLog::type_url(), stdout.encode_to_vec()),
      None
    ))
    .unwrap()
    .2,
    Destination::Stdout
  );
  let stderr = StderrAccessLog::default();
  let (_, formatter, destination) = parse(&config(
    any(StderrAccessLog::type_url(), stderr.encode_to_vec()),
    None,
  ))
  .unwrap();
  assert_eq!(destination, Destination::Stderr);
  assert_eq!(
    formatter,
    Formatter::Text(Format::parse(DEFAULT_FORMAT, false).unwrap())
  );
}

#[test]
fn filters() {
  let h = request();
  let mut flags = ResponseFlags::default();
  let log = |specifier| {
    config(
      file("p", Some(AccessLogFormat::LogFormat(text("x")))),
      Some(crate::with(|f: &mut AccessLogFilter| {
        f.filter_specifier = Some(specifier)
      })),
    )
  };
  let response_flags = |names: &[&str]| {
    log(FilterSpecifier::ResponseFlagFilter(crate::with(
      |r: &mut ResponseFlagFilter| r.flags = names.iter().map(|s| s.to_string()).collect(),
    )))
  };
  let log_types = |types: Vec<i32>, exclude: bool| {
    log(FilterSpecifier::LogTypeFilter(crate::with(
      |l: &mut LogTypeFilter| {
        l.types = types;
        l.exclude = exclude;
      },
    )))
  };
  assert_eq!(run(&response_flags(&[]), &context(&h, &flags)), "");
  flags.set(ResponseFlag::UpstreamRetryLimitExceeded);
  assert_eq!(run(&response_flags(&[]), &context(&h, &flags)), "x");
  assert_eq!(run(&response_flags(&["URX"]), &context(&h, &flags)), "x");
  assert_eq!(
    run(&response_flags(&["UF", "UH"]), &context(&h, &flags)),
    ""
  );
  let down_end = AccessLogType::DownstreamEnd as i32;
  assert_eq!(
    run(&log_types(vec![down_end], false), &context(&h, &flags)),
    "x"
  );
  assert_eq!(
    run(&log_types(vec![down_end], true), &context(&h, &flags)),
    ""
  );
  assert_eq!(run(&log_types(vec![0], false), &context(&h, &flags)), "");
  assert_eq!(
    parse(&response_flags(&["URX", "XX"])).unwrap_err(),
    "response_flag_filter flag 'XX' is invalid"
  );
}

#[test]
fn errors() {
  let no_config = crate::with(|c: &mut AccessLogConfig| c.name = "n".to_string());
  assert_eq!(
    parse(&no_config).unwrap_err(),
    "access log 'n' has no typed_config"
  );
  assert_eq!(
    parse(&config(
      any("type.googleapis.com/x.Y".to_string(), vec![]),
      None
    ))
    .unwrap_err(),
    "access log 'log' of type 'type.googleapis.com/x.Y' is not supported yet"
  );
  assert_eq!(
    parse(&config(file("", None), None)).unwrap_err(),
    "FileAccessLog path must not be empty"
  );
  assert!(
    parse(&config(any(FileAccessLog::type_url(), vec![0xff]), None))
      .unwrap_err()
      .starts_with(
        "invalid type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog"
      )
  );
  #[allow(deprecated)]
  let bad = AccessLogFormat::Format("%NOPE%".to_string());
  assert_eq!(
    parse(&config(file("p", Some(bad)), None)).unwrap_err(),
    "Not supported field in StreamInfo: NOPE"
  );
  assert_eq!(
    AccessLog::new(&config(file("/nonexistent-dir/x.log", None), None)).unwrap_err(),
    "unable to open file '/nonexistent-dir/x.log': No such file or directory (os error 2)"
  );
}

#[test]
fn files_get_whole_lines_and_are_shared_by_path() {
  let dir = std::env::temp_dir().join(format!("hcm_v2_access_log_{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  let path = dir.join("a.log");
  let path_str = path.display().to_string();
  let log = |format: &str| {
    AccessLog::new(&config(
      file(&path_str, Some(AccessLogFormat::LogFormat(text(format)))),
      None,
    ))
    .unwrap()
  };
  std::fs::write(&path, "before\n").unwrap();
  let (a, b) = (log("a %RESPONSE_CODE%\n"), log("b\n"));
  assert!(matches!((&a.sink, &b.sink), (Sink::Writer(x), Sink::Writer(y)) if Arc::ptr_eq(x, y)));
  let h = request();
  let flags = ResponseFlags::default();
  for _ in 0 .. 100 {
    a.log(&context(&h, &flags), &mut || 0);
    b.log(&context(&h, &flags), &mut || 0);
  }
  let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
  let mut text = String::new();
  while std::time::Instant::now() < deadline {
    text = std::fs::read_to_string(&path).unwrap();
    if text.lines().count() == 201 {
      break;
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
  }
  let lines: Vec<&str> = text.lines().collect();
  assert_eq!(lines.len(), 201, "{text}");
  assert_eq!(lines[0], "before");
  assert_eq!(lines.iter().filter(|l| **l == "a 503").count(), 100);
  assert_eq!(lines.iter().filter(|l| **l == "b").count(), 100);
  drop((a, b));
  let c = log("c\n");
  assert!(matches!(&c.sink, Sink::Writer(_)));
  let _ = std::fs::remove_dir_all(&dir);
}
