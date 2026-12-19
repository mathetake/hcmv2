use super::*;
use crate::filters::testing::FakeCallbacks;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::grpc_method_list::Service;
use envoy_types::pb::envoy::config::core::v3::GrpcMethodList;
use envoy_types::pb::google::protobuf::BoolValue;

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

fn all_methods() -> FilterConfig {
  with(|c: &mut FilterConfig| {
    c.per_method_stat_specifier = Some(PerMethodStatSpecifier::StatsForAllMethods(with(
      |b: &mut BoolValue| b.value = true,
    )));
  })
}

fn allowlist(services: &[(&str, &[&str])]) -> FilterConfig {
  with(|c: &mut FilterConfig| {
    let list = with(|l: &mut GrpcMethodList| {
      l.services = services
        .iter()
        .map(|(name, methods)| {
          with(|s: &mut Service| {
            s.name = name.to_string();
            s.method_names = methods.iter().map(|m| m.to_string()).collect();
          })
        })
        .collect();
    });
    c.per_method_stat_specifier =
      Some(PerMethodStatSpecifier::IndividualMethodStatsAllowlist(list));
  })
}

/// A gRPC message of `len` bytes, framed.
fn message(len: usize) -> Vec<u8> {
  let mut frame = vec![0];
  frame.extend_from_slice(&(len as u32).to_be_bytes());
  frame.resize(5 + len, b'x');
  frame
}

/// A Connect stream's last message.
fn end_message(json: &str) -> Vec<u8> {
  let mut frame = vec![CONNECT_END_STREAM];
  frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
  frame.extend_from_slice(json.as_bytes());
  frame
}

struct Stream {
  filter: Box<dyn HttpFilter>,
  cb: FakeCallbacks,
}

impl Stream {
  fn new(config: &FilterConfig, request: &[(&str, &str)]) -> Self {
    let mut filter = new_factory(&config.encode_to_vec()).unwrap().create();
    let mut cb = FakeCallbacks::with_request(request);
    cb.cluster = Some("backend".to_string());
    assert_eq!(
      filter.on_request_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    Self { filter, cb }
  }

  fn grpc(config: &FilterConfig, path: &str) -> Self {
    Self::new(
      config,
      &[(":path", path), ("content-type", "application/grpc")],
    )
  }

  fn request_body(&mut self, data: &[u8], end_stream: bool) {
    self.cb.received = Some(data.to_vec());
    assert_eq!(
      self.filter.on_request_body(&mut self.cb, end_stream),
      DataStatus::Continue
    );
  }

  fn response_headers(&mut self, h: &[(&str, &str)], end_stream: bool) {
    self.cb.response_headers = Some(headers(h));
    assert_eq!(
      self.filter.on_response_headers(&mut self.cb, end_stream),
      HeadersStatus::Continue
    );
  }

  fn response_body(&mut self, data: &[u8], end_stream: bool) {
    self.cb.received = Some(data.to_vec());
    assert_eq!(
      self.filter.on_response_body(&mut self.cb, end_stream),
      DataStatus::Continue
    );
  }

  fn response_trailers(&mut self, h: &[(&str, &str)]) {
    self.cb.response_trailers = Some(headers(h));
    assert_eq!(
      self.filter.on_response_trailers(&mut self.cb),
      TrailersStatus::Continue
    );
  }

  /// What was charged, as the stat's name after the cluster's prefix and what it was charged.
  fn charged(&mut self) -> Vec<String> {
    std::mem::take(&mut self.cb.grpc_charged)
      .into_iter()
      .map(|(names, web, stat)| {
        assert_eq!(names.cluster, "backend");
        assert!(!web);
        let method = names.method.map_or(String::new(), |(s, m)| {
          format!(
            "{}.{}.",
            String::from_utf8_lossy(&s),
            String::from_utf8_lossy(&m)
          )
        });
        let configured = if names.configured { "!" } else { "" };
        match stat {
          GrpcStat::Status(s) => {
            format!("{method}{configured}status {}", String::from_utf8_lossy(&s))
          },
          GrpcStat::Completed { success: true } => format!("{method}{configured}success"),
          GrpcStat::Completed { success: false } => format!("{method}{configured}failure"),
          GrpcStat::RequestMessages(n) => format!("{method}{configured}requests +{n}"),
          GrpcStat::ResponseMessages(n) => format!("{method}{configured}responses +{n}"),
          GrpcStat::UpstreamTime(ms) => format!("{method}{configured}time {ms}"),
        }
      })
      .collect()
  }

  /// The filter state's object, as its string and as the JSON of its message in a text format.
  /// A typed format has the same with the fields as the message names them.
  fn state(&self) -> Option<(String, String)> {
    match self.cb.filter_state.get(FILTER_STATE)? {
      Object::Message {
        plain, json, value, ..
      } => {
        let json = String::from_utf8(json.clone()).unwrap();
        let mut typed = Vec::new();
        crate::format::json::value_json(value, &mut typed);
        let named = json
          .replace("requestMessageCount", "request_message_count")
          .replace("responseMessageCount", "response_message_count");
        assert_eq!(String::from_utf8(typed).unwrap(), named);
        Some((String::from_utf8(plain.clone()).unwrap(), json))
      },
      _ => panic!("the object has a message"),
    }
  }
}

const GRPC_OK: &[(&str, &str)] = &[(":status", "200"), ("content-type", "application/grpc")];

#[test]
fn the_messages_and_the_status_of_a_grpc_request_are_charged() {
  let mut s = Stream::grpc(&all_methods(), "/pkg.Service/Method?x=1");
  assert!(s.charged().is_empty());
  let mut body = message(3);
  body.extend(message(0));
  s.request_body(&body, false);
  assert_eq!(s.charged(), ["pkg.Service.Method.requests +2"]);
  // A frame counts when it starts, wherever the pieces of the body end.
  let frame = message(10);
  s.request_body(&frame[.. 2], false);
  assert_eq!(s.charged(), ["pkg.Service.Method.requests +1"]);
  s.request_body(&frame[2 .. 9], false);
  s.request_body(&frame[9 ..], true);
  assert!(s.charged().is_empty());

  s.response_headers(GRPC_OK, false);
  assert!(s.charged().is_empty(), "the status comes with the trailers");
  s.response_body(&message(1), false);
  s.response_body(&[], false);
  assert_eq!(s.charged(), ["pkg.Service.Method.responses +1"]);
  s.response_trailers(&[("grpc-status", "7")]);
  assert_eq!(s.charged(), ["pkg.Service.Method.status 7"]);
  assert_eq!(s.state(), None, "the filter state is asked for");
}

#[test]
fn a_response_of_only_headers_is_charged_by_its_status() {
  let mut s = Stream::grpc(&all_methods(), "/s/m");
  s.response_headers(&[(":status", "200"), ("grpc-status", "0")], true);
  assert_eq!(s.charged(), ["s.m.status 0"]);

  // Without a status nothing tells how the request ended.
  let mut s = Stream::grpc(&all_methods(), "/s/m");
  s.response_headers(&[(":status", "503")], true);
  assert!(s.charged().is_empty());
  s.response_trailers(&[]);
  assert!(s.charged().is_empty());

  // A response that is not gRPC has no messages to count.
  let mut s = Stream::grpc(&all_methods(), "/s/m");
  s.response_headers(
    &[(":status", "200"), ("content-type", "application/grpc-web")],
    false,
  );
  s.response_body(&message(1), true);
  assert!(s.charged().is_empty());
}

#[test]
fn only_requests_of_a_service_and_a_method_to_a_cluster_are_charged() {
  for path in ["/", "/s", "/s/m/x", "//", "/s//"] {
    let mut s = Stream::grpc(&all_methods(), path);
    s.request_body(&message(1), true);
    s.response_headers(&[(":status", "200"), ("grpc-status", "0")], true);
    assert!(s.charged().is_empty(), "{path}");
  }
  let mut s = Stream::grpc(&all_methods(), "s/m");
  s.response_headers(&[(":status", "200"), ("grpc-status", "0")], true);
  assert_eq!(s.charged(), ["s.m.status 0"]);

  // A request that is not gRPC or Connect, or that no route forwards.
  let mut s = Stream::new(
    &all_methods(),
    &[(":path", "/s/m"), ("content-type", "text/plain")],
  );
  s.request_body(&message(1), true);
  s.response_headers(&[(":status", "200"), ("grpc-status", "0")], true);
  assert!(s.charged().is_empty());
  let mut filter = new_factory(&all_methods().encode_to_vec())
    .unwrap()
    .create();
  let mut cb =
    FakeCallbacks::with_request(&[(":path", "/s/m"), ("content-type", "application/grpc")]);
  filter.on_request_headers(&mut cb, false);
  cb.received = Some(message(1));
  filter.on_request_body(&mut cb, true);
  assert!(cb.grpc_charged.is_empty());
  for content_type in ["application/grpc+proto", "application/grpc"] {
    let mut s = Stream::new(
      &all_methods(),
      &[(":path", "/s/m"), ("content-type", content_type)],
    );
    s.request_body(&message(1), true);
    assert_eq!(s.charged(), ["s.m.requests +1"]);
  }
  let mut s = Stream::new(
    &all_methods(),
    &[(":path", "/s/m"), ("content-type", "application/grpcx")],
  );
  s.request_body(&message(1), true);
  assert!(s.charged().is_empty());
}

#[test]
fn which_methods_have_stats_of_their_own_is_configured() {
  // By default none has.
  let mut s = Stream::grpc(&FilterConfig::default(), "/s/m");
  s.request_body(&message(1), true);
  assert_eq!(s.charged(), ["requests +1"]);
  let none = with(|c: &mut FilterConfig| {
    c.per_method_stat_specifier = Some(PerMethodStatSpecifier::StatsForAllMethods(
      BoolValue::default(),
    ));
  });
  let mut s = Stream::grpc(&none, "/s/m");
  s.request_body(&message(1), true);
  assert_eq!(s.charged(), ["requests +1"]);
  let mut s = Stream::grpc(&none, "/s");
  s.request_body(&message(1), true);
  assert!(s.charged().is_empty());

  // The listed ones have, under the names of the list.
  let listed = allowlist(&[("pkg.A", &["Get", "Put"]), ("B", &["Get"])]);
  for (path, expected) in [
    ("/pkg.A/Get", "pkg.A.Get.!requests +1"),
    ("/pkg.A/Put", "pkg.A.Put.!requests +1"),
    ("/B/Get", "B.Get.!requests +1"),
    ("/B/Put", "requests +1"),
    ("/pkg_A/Get", "requests +1"),
  ] {
    let mut s = Stream::grpc(&listed, path);
    s.request_body(&message(1), true);
    assert_eq!(s.charged(), [expected], "{path}");
  }

  // Dots in the name of a service can be replaced, in a list too.
  let mut replaced = all_methods();
  replaced.replace_dots_in_grpc_service_name = true;
  let mut s = Stream::grpc(&replaced, "/a.b.C/d.e");
  s.request_body(&message(1), true);
  assert_eq!(s.charged(), ["a_b_C.d.e.requests +1"]);
  let mut listed = allowlist(&[("pkg.A", &["Get"])]);
  listed.replace_dots_in_grpc_service_name = true;
  let mut s = Stream::grpc(&listed, "/pkg.A/Get");
  s.request_body(&message(1), true);
  assert_eq!(s.charged(), ["pkg_A.Get.!requests +1"]);
}

#[test]
fn a_list_of_methods_needs_names() {
  let error = |c: FilterConfig| new_factory(&c.encode_to_vec()).err().unwrap();
  assert_eq!(
    error(allowlist(&[("s", &["m"]), ("", &["m"])])),
    "Proto constraint validation failed \
     (FilterConfigValidationError.IndividualMethodStatsAllowlist: embedded message failed \
     validation | caused by GrpcMethodListValidationError.Services[1]: embedded message failed \
     validation | caused by ServiceValidationError.Name: value length must be at least 1 \
     characters)"
  );
  assert_eq!(
    error(allowlist(&[("s", &[])])),
    "Proto constraint validation failed \
     (FilterConfigValidationError.IndividualMethodStatsAllowlist: embedded message failed \
     validation | caused by GrpcMethodListValidationError.Services[0]: embedded message failed \
     validation | caused by ServiceValidationError.MethodNames: value must contain at least 1 \
     item(s))"
  );
  assert!(new_factory(&allowlist(&[]).encode_to_vec()).is_ok());
  assert!(new_factory(&allowlist(&[("s", &[""])]).encode_to_vec()).is_ok());
  assert!(new_factory(b"\xff").is_err());
}

#[test]
fn a_connect_unary_request_is_charged_by_the_status_of_its_response() {
  let unary = &[
    (":path", "/s/m"),
    ("content-type", "application/json"),
    ("connect-protocol-version", "1"),
  ];
  let mut config = all_methods();
  config.emit_filter_state = true;
  let mut s = Stream::new(&config, unary);
  s.request_body(b"{", false);
  assert!(s.charged().is_empty(), "the body is one message");
  assert_eq!(s.state(), None);
  s.request_body(b"}", true);
  assert_eq!(s.charged(), ["s.m.requests +1"]);
  assert_eq!(
    s.state(),
    Some((
      "1,0".to_string(),
      r#"{"requestMessageCount":"1"}"#.to_string()
    ))
  );
  s.response_headers(
    &[(":status", "200"), ("content-type", "application/json")],
    false,
  );
  assert_eq!(s.charged(), ["s.m.success"]);
  s.response_body(b"{}", false);
  assert!(s.charged().is_empty());
  s.response_body(b"", true);
  assert_eq!(s.charged(), ["s.m.responses +1"]);
  assert_eq!(
    s.state(),
    Some((
      "1,1".to_string(),
      r#"{"requestMessageCount":"1","responseMessageCount":"1"}"#.to_string()
    ))
  );

  let mut s = Stream::new(&config, unary);
  s.response_headers(&[(":status", "404")], true);
  assert_eq!(s.charged(), ["s.m.failure"]);
  assert_eq!(s.state(), None);
}

#[test]
fn a_connect_stream_is_charged_by_its_last_message() {
  let streaming = &[
    (":path", "/s/m"),
    ("content-type", "application/connect+proto"),
  ];
  let ok = &[
    (":status", "200"),
    ("content-type", "application/connect+proto"),
  ];
  let ended = |end: &[u8]| {
    let mut s = Stream::new(&all_methods(), streaming);
    s.request_body(&message(2), true);
    assert_eq!(s.charged(), ["s.m.requests +1"]);
    s.response_headers(ok, false);
    assert!(s.charged().is_empty(), "the last message tells");
    let mut body = message(4);
    body.extend(message(0));
    body.extend_from_slice(end);
    // What follows the last message is not counted.
    body.extend(message(1));
    s.response_body(&body[.. 12], false);
    assert_eq!(s.charged(), ["s.m.responses +2"]);
    s.response_body(&body[12 ..], true);
    s.charged()
  };
  assert_eq!(ended(&end_message("{}")), ["s.m.success"]);
  assert_eq!(
    ended(&end_message(r#"{"metadata":{"a":["b"]}}"#)),
    ["s.m.success"]
  );
  for failed in [
    r#"{"error":{"code":"unavailable","message":"x"}}"#,
    r#"{"error":{}}"#,
    r#"{"error":null}"#,
    "",
    "[]",
    "{",
  ] {
    assert_eq!(ended(&end_message(failed)), ["s.m.failure"], "{failed}");
  }
  // A last message that is cut short, and none at all.
  assert_eq!(ended(&end_message("{}")[.. 6]), ["s.m.failure"]);
  let mut s = Stream::new(&all_methods(), streaming);
  s.response_headers(ok, false);
  s.response_body(&message(1), true);
  assert_eq!(s.charged(), ["s.m.responses +1", "s.m.failure"]);

  // The response of a Connect stream is read as one whatever it says it is, short of gRPC.
  let mut s = Stream::new(&all_methods(), streaming);
  s.response_headers(&[(":status", "500"), ("grpc-status", "3")], false);
  assert_eq!(s.charged(), ["s.m.status 3"]);
  s.response_body(&end_message("{}"), true);
  assert_eq!(s.charged(), ["s.m.success"]);
  let mut s = Stream::new(&all_methods(), streaming);
  s.response_headers(GRPC_OK, false);
  s.response_body(&message(1), true);
  assert_eq!(s.charged(), ["s.m.responses +1"]);
}

#[test]
fn a_last_message_too_long_to_keep_fails_the_stream() {
  let mut frames = Frames::default();
  let json = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_END_MESSAGE));
  assert_eq!(frames.inspect(&end_message(&json), true), 0);
  assert_eq!(frames.connect_end, ConnectEnd::Failure);
  assert!(frames.end_message.is_empty());

  let mut frames = Frames::default();
  let json = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_END_MESSAGE - 8));
  assert_eq!(frames.inspect(&end_message(&json), true), 0);
  assert_eq!(frames.connect_end, ConnectEnd::Success);
}

#[test]
fn the_counts_of_messages_go_to_the_filter_state() {
  let mut config = FilterConfig::default();
  config.emit_filter_state = true;
  // Without a cluster too, and for a path that names no method.
  let mut filter = new_factory(&config.encode_to_vec()).unwrap().create();
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("content-type", "application/grpc")]);
  filter.on_request_headers(&mut cb, false);
  let mut s = Stream { filter, cb };
  assert_eq!(s.state(), None);
  let mut body = message(1);
  body.extend(message(1));
  s.request_body(&body, true);
  assert_eq!(
    s.state(),
    Some((
      "2,0".to_string(),
      r#"{"requestMessageCount":"2"}"#.to_string()
    ))
  );
  s.response_headers(GRPC_OK, false);
  s.response_body(&message(1), false);
  s.response_body(&message(1), false);
  s.response_body(&message(1), true);
  assert_eq!(
    s.state(),
    Some((
      "2,3".to_string(),
      r#"{"requestMessageCount":"2","responseMessageCount":"3"}"#.to_string()
    ))
  );
  assert!(s.charged().is_empty());
}

#[test]
fn the_time_of_the_upstream_request_is_charged_when_asked_for() {
  let timed = |config: &FilterConfig, tx: Option<u64>, rx: Option<u64>| {
    let mut s = Stream::grpc(config, "/s/m");
    s.cb.timing.last_upstream_tx = tx;
    s.cb.timing.last_upstream_rx = rx;
    s.response_headers(GRPC_OK, false);
    s.response_trailers(&[("grpc-status", "0")]);
    s.charged()
  };
  let mut config = all_methods();
  assert_eq!(
    timed(&config, Some(1_000_000), Some(13_500_000)),
    ["s.m.status 0"]
  );
  config.enable_upstream_stats = true;
  assert_eq!(
    timed(&config, Some(1_000_000), Some(13_500_000)),
    ["s.m.status 0", "s.m.time 12"]
  );
  assert_eq!(timed(&config, None, Some(13_500_000)), ["s.m.status 0"]);
  assert_eq!(timed(&config, Some(1_000_000), None), ["s.m.status 0"]);

  // A response of only headers, and one whose body ends it.
  let mut s = Stream::grpc(&config, "/s/m");
  s.cb.timing.last_upstream_tx = Some(0);
  s.cb.timing.last_upstream_rx = Some(5_000_000);
  s.response_headers(&[(":status", "200"), ("grpc-status", "0")], true);
  assert_eq!(s.charged(), ["s.m.status 0", "s.m.time 5"]);
  let unary = &[(":path", "/s/m"), ("connect-protocol-version", "1")];
  let mut s = Stream::new(&config, unary);
  s.cb.timing.last_upstream_tx = Some(0);
  s.cb.timing.last_upstream_rx = Some(5_000_000);
  s.response_headers(&[(":status", "200")], false);
  s.response_body(b"{}", true);
  assert_eq!(
    s.charged(),
    ["s.m.success", "s.m.responses +1", "s.m.time 5"]
  );
}
