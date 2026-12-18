use super::*;
use crate::format::StreamInfo;
use crate::headers::HeaderMap;
use crate::response_flags::{ResponseFlag, ResponseFlags};
use crate::tracing::Reason;
use envoy_types::pb::envoy::config::accesslog::v3::access_log_filter::FilterSpecifier;
use envoy_types::pb::envoy::config::accesslog::v3::{
  AccessLogFilter,
  LogTypeFilter,
  ResponseFlagFilter,
};
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::{
  substitution_format_string,
  DataSource,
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
  crate::with(|s: &mut SubstitutionFormatString| {
    s.format = Some(substitution_format_string::Format::TextFormatSource(
      crate::with(|d: &mut DataSource| {
        d.specifier = Some(Specifier::InlineString(format.to_string()))
      }),
    ))
  })
}

fn json_format(fields: &[(&str, &str)]) -> SubstitutionFormatString {
  crate::with(|s: &mut SubstitutionFormatString| {
    s.format = Some(substitution_format_string::Format::JsonFormat(json(fields)))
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
    // A context borrows its stream's values, which a test has nowhere to keep.
    info: Box::leak(Box::new(StreamInfo {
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
    })),
    ..Context::default()
  }
}

/// `ctx` of a stream that `change` changed.
fn with_info<'a>(ctx: &Context<'a>, change: impl FnOnce(&mut StreamInfo<'a>)) -> Context<'a> {
  let mut info = *ctx.info;
  change(&mut info);
  Context {
    info: Box::leak(Box::new(info)),
    ..*ctx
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
  let cases = [
    (
      text("%RESPONSE_FLAGS_LONG% %ACCESS_LOG_TYPE%"),
      "NoHealthyUpstream DownstreamEnd",
    ),
    (
      json_format(&[("code", "%RESPONSE_CODE%"), ("up", "%UPSTREAM_HOST%")]),
      "{\"code\":503,\"up\":null}\n",
    ),
    (text("%DURATION%|%REQUEST_DURATION%\n"), "42|-\n"),
  ];
  for (format, want) in cases {
    let format = AccessLogFormat::LogFormat(format);
    let got = run(&config(file("p", Some(format.clone())), None), &ctx);
    assert_eq!(got, want, "{format:?}");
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
    .1,
    Output::Text(
      Formatter::Text(Format::parse("%RESPONSE_CODE%", false).unwrap()),
      Destination::Stdout
    )
  );
  let stderr = StderrAccessLog::default();
  let (_, output) = parse(&config(
    any(StderrAccessLog::type_url(), stderr.encode_to_vec()),
    None,
  ))
  .unwrap();
  assert_eq!(
    output,
    Output::Text(
      Formatter::Text(Format::parse(DEFAULT_FORMAT, false).unwrap()),
      Destination::Stderr
    )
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
  let traceable = log(FilterSpecifier::TraceableFilter(Default::default()));
  assert_eq!(run(&traceable, &context(&h, &flags)), "");
  for (reason, logged) in [
    (Reason::ServiceForced, "x"),
    (Reason::Sampling, ""),
    (Reason::ClientForced, ""),
  ] {
    let traced = with_info(&context(&h, &flags), |info| info.trace_reason = reason);
    assert_eq!(run(&traceable, &traced), logged, "{reason:?}");
  }
  let not_health_check = log(FilterSpecifier::NotHealthCheckFilter(Default::default()));
  assert_eq!(run(&not_health_check, &context(&h, &flags)), "x");
  let health_check = with_info(&context(&h, &flags), |info| info.health_check = true);
  assert_eq!(run(&not_health_check, &health_check), "");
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
  let bad = AccessLogFormat::LogFormat(text("%NOPE%"));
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
  assert!(matches!(
    (&a.output, &b.output),
    (Written::Text(_, Sink::Writer(x)), Written::Text(_, Sink::Writer(y))) if Arc::ptr_eq(x, y)
  ));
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
  assert!(matches!(&c.output, Written::Text(_, Sink::Writer(_))));
  let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn metadata_filters() {
  use envoy_types::pb::envoy::config::accesslog::v3::MetadataFilter;
  use envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::{path_segment, PathSegment};
  use envoy_types::pb::envoy::r#type::matcher::v3::value_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::{
    string_matcher,
    MetadataMatcher,
    StringMatcher,
    ValueMatcher,
  };
  use envoy_types::pb::google::protobuf::BoolValue;
  let h = request();
  let flags = ResponseFlags::default();
  let metadata = crate::format::tests::sample_metadata();
  let ctx = with_info(&context(&h, &flags), |info| {
    info.dynamic_metadata = Some(&metadata)
  });
  let matcher = |path: &[&str], exact: &str, invert: bool| {
    crate::with(|m: &mut MetadataMatcher| {
      m.filter = "ns".into();
      m.path = path
        .iter()
        .map(|k| {
          crate::with(|s: &mut PathSegment| {
            s.segment = Some(path_segment::Segment::Key(k.to_string()))
          })
        })
        .collect();
      m.value = Some(crate::with(|v: &mut ValueMatcher| {
        v.match_pattern = Some(MatchPattern::StringMatch(crate::with(
          |s: &mut StringMatcher| {
            s.match_pattern = Some(string_matcher::MatchPattern::Exact(exact.into()))
          },
        )))
      }));
      m.invert = invert;
    })
  };
  let log = |matcher: Option<MetadataMatcher>, if_missing: Option<bool>| {
    config(
      file("p", Some(AccessLogFormat::LogFormat(text("x")))),
      Some(crate::with(|f: &mut AccessLogFilter| {
        f.filter_specifier = Some(FilterSpecifier::MetadataFilter(crate::with(
          |m: &mut MetadataFilter| {
            m.matcher = matcher;
            m.match_if_key_not_found =
              if_missing.map(|value| crate::with(|b: &mut BoolValue| b.value = value));
          },
        )))
      })),
    )
  };
  let cases = [
    (Some(matcher(&["s"], "hello", false)), None, "x"),
    (Some(matcher(&["s"], "bye", false)), None, ""),
    // The matcher's invert is ignored.
    (Some(matcher(&["s"], "hello", true)), None, "x"),
    (Some(matcher(&["st", "a"], "x\"", false)), Some(false), "x"),
    // A number is present, so it does not match the string.
    (Some(matcher(&["n"], "2", false)), Some(true), ""),
    (Some(matcher(&["missing"], "x", false)), None, "x"),
    (Some(matcher(&["missing"], "x", false)), Some(false), ""),
    (Some(matcher(&["s", "deeper"], "x", false)), Some(true), "x"),
    (None, None, "x"),
    (None, Some(false), ""),
  ];
  for (i, (m, if_missing, want)) in cases.into_iter().enumerate() {
    assert_eq!(run(&log(m, if_missing), &ctx), want, "case {i}");
  }
  let ctx = with_info(&ctx, |info| info.dynamic_metadata = None);
  assert_eq!(
    run(
      &log(Some(matcher(&["s"], "hello", false)), Some(false)),
      &ctx
    ),
    ""
  );
  let mut no_path = matcher(&["s"], "hello", false);
  no_path.path.clear();
  assert_eq!(
    parse(&log(Some(no_path), None)).unwrap_err(),
    "metadata matcher has no path"
  );
}

#[test]
fn a_writer_keeps_every_line_in_order_through_bursts_and_quiet() {
  struct Shared(Arc<Mutex<Vec<u8>>>);
  impl Write for Shared {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(b);
      Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }
  let out = Arc::new(Mutex::new(Vec::new()));
  let w = Writer::spawn(Shared(out.clone()));
  let mut want = Vec::new();
  for burst in 0 .. 3 {
    for i in 0 .. 500 {
      let line = format!("{burst}-{i}\n").into_bytes();
      want.extend_from_slice(&line);
      w.lines.send((line, spare_sender())).unwrap();
    }
    // A quiet time longer than the writer's interval, after which it has to wake again.
    std::thread::sleep(std::time::Duration::from_millis(40));
    assert_eq!(*out.lock().unwrap(), want);
  }
}

#[test]
fn a_written_line_gives_its_buffer_back_to_its_thread() {
  struct Shared(Arc<Mutex<Vec<u8>>>);
  impl Write for Shared {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(b);
      Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }
  let out = Arc::new(Mutex::new(Vec::new()));
  let sink = Sink::Writer(Writer::spawn(Shared(out.clone())));
  let written = |len: usize| {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while out.lock().unwrap().len() < len {
      assert!(std::time::Instant::now() < deadline);
      std::thread::sleep(std::time::Duration::from_millis(1));
    }
  };
  let mut line = spare_line();
  assert_eq!(line.capacity(), 0);
  line.extend_from_slice(b"one\n");
  let at = line.as_ptr();
  sink.write(line);
  written(4);
  let back = spare_line();
  assert_eq!((back.as_ptr(), back.len()), (at, 0));
  // None is left, so the next is new; a big one comes back smaller.
  assert_eq!(spare_line().capacity(), 0);
  let mut big = back;
  big.resize(SPARE_CAPACITY + 1, b'x');
  assert!(big.capacity() > SPARE_CAPACITY);
  sink.write(big);
  written(4 + SPARE_CAPACITY + 1);
  let big = spare_line();
  assert_eq!((big.len(), big.capacity()), (0, SPARE_CAPACITY));
  // Another thread has its own buffers.
  let mut line = spare_line();
  line.extend_from_slice(b"two\n");
  sink.write(line);
  written(4 + SPARE_CAPACITY + 1 + 4);
  assert_eq!(
    std::thread::spawn(|| spare_line().capacity())
      .join()
      .unwrap(),
    0
  );
  assert!(spare_line().capacity() >= 4);
  assert_eq!(spare_line().capacity(), 0);
}

#[test]
fn a_thread_keeps_no_more_spare_lines_than_it_may() {
  // The lines of a burst that waited for a slow writer, which gives them back all at once.
  let lines: Vec<_> = (0 .. SPARE_LINES + 10).map(|_| spare_line()).collect();
  assert_eq!(LINES.get(), SPARE_LINES + 10);
  let back = spare_sender();
  for line in lines {
    back.send(line).unwrap();
  }
  // Each line taken drops one more while there are too many.
  for i in 1 ..= 20 {
    back.send(spare_line()).unwrap();
    assert_eq!(LINES.get(), SPARE_LINES + 10 - i.min(10));
  }
}
