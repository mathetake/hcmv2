use super::*;
use crate::filters::testing::FakeCallbacks;

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

fn entries(h: &HeaderMap) -> Vec<(String, String)> {
  h.iter()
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

struct Stream {
  filter: Box<dyn HttpFilter>,
  cb: FakeCallbacks,
}

impl Stream {
  fn new(request: &[(&str, &str)]) -> Self {
    let mut filter = new_factory(&[]).unwrap().create();
    let mut cb = FakeCallbacks::with_request(request);
    cb.can_buffer = true;
    assert_eq!(
      filter.on_request_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    Self { filter, cb }
  }

  /// A gRPC-Web request with `content_type`, asking for responses of `accept`.
  fn web(content_type: &str, accept: &str) -> Self {
    Self::new(&[
      (":path", "/s/m"),
      ("content-type", content_type),
      ("accept", accept),
    ])
  }

  fn request(&self) -> Vec<(String, String)> {
    entries(self.cb.request_headers.as_ref().unwrap())
  }

  fn request_body(&mut self, data: &[u8], end_stream: bool) -> (DataStatus, Vec<u8>) {
    self.cb.received = Some(data.to_vec());
    let status = self.filter.on_request_body(&mut self.cb, end_stream);
    (status, self.cb.received.take().unwrap())
  }

  fn respond(&mut self, response: &[(&str, &str)], end_stream: bool) -> HeadersStatus {
    self.cb.response_headers = Some(headers(response));
    self.filter.on_response_headers(&mut self.cb, end_stream)
  }

  fn response(&self) -> Vec<(String, String)> {
    entries(self.cb.response_headers.as_ref().unwrap())
  }

  fn response_body(&mut self, data: &[u8], end_stream: bool) -> (DataStatus, Vec<u8>) {
    self.cb.received = Some(data.to_vec());
    let status = self.filter.on_response_body(&mut self.cb, end_stream);
    (status, self.cb.received.take().unwrap())
  }

  fn trailers(&mut self, trailers: &[(&str, &str)]) -> (TrailersStatus, Vec<(String, String)>) {
    self.cb.response_trailers = Some(headers(trailers));
    let status = self.filter.on_response_trailers(&mut self.cb);
    (status, entries(self.cb.response_trailers.as_ref().unwrap()))
  }

  fn replies(&self) -> Vec<(u32, String, String)> {
    self
      .cb
      .replies
      .iter()
      .map(|r| {
        (
          r.status,
          String::from_utf8_lossy(&r.body).into_owned(),
          r.details.clone(),
        )
      })
      .collect()
  }
}

fn frame(flags: u8, data: &[u8]) -> Vec<u8> {
  let mut f = vec![flags];
  f.extend_from_slice(&(data.len() as u32).to_be_bytes());
  f.extend_from_slice(data);
  f
}

fn b64(data: &[u8]) -> Vec<u8> {
  STANDARD.encode(data).into_bytes()
}

#[test]
fn configs_must_decode() {
  assert!(new_factory(&[]).is_ok());
  assert!(new_factory(&[0xff]).is_err());
}

#[test]
fn other_requests_and_their_responses_pass() {
  for request in [
    &[(":path", "/s/m")][..],
    &[(":path", "/s/m"), ("content-type", "application/grpc")],
    &[
      (":path", "/s/m"),
      ("content-type", "application/grpc-web; charset=utf-8"),
    ],
    &[(":path", "/s/m"), ("content-type", "Application/grpc-web")],
    &[
      (":path", "/s/m"),
      ("content-type", "application/grpc-web-text+json"),
    ],
    &[("content-type", "application/grpc-web")],
  ] {
    let mut s = Stream::new(request);
    assert_eq!(s.request(), pairs(request));
    s.cb.received = Some(b"QUJD".to_vec());
    assert_eq!(
      s.request_body(b"QUJD", true),
      (DataStatus::Continue, b"QUJD".to_vec())
    );
    let response = [
      (":status", "503"),
      ("content-length", "1"),
      ("content-type", "text/plain"),
    ];
    assert_eq!(s.respond(&response, false), HeadersStatus::Continue);
    assert_eq!(s.response(), pairs(&response));
    assert_eq!(
      s.response_body(b"x", false),
      (DataStatus::Continue, b"x".to_vec())
    );
    assert_eq!(
      s.trailers(&[("grpc-status", "0")]),
      (TrailersStatus::Continue, pairs(&[("grpc-status", "0")]))
    );
  }
}

#[test]
fn requests_become_grpc() {
  for content_type in [GRPC_WEB, GRPC_WEB_PROTO, GRPC_WEB_TEXT, GRPC_WEB_TEXT_PROTO] {
    let s = Stream::new(&[
      (":path", "/s/m"),
      ("content-length", "5"),
      ("te", "gzip"),
      ("content-type", std::str::from_utf8(content_type).unwrap()),
      ("x-a", "1"),
    ]);
    assert_eq!(
      s.request(),
      pairs(&[
        (":path", "/s/m"),
        ("te", "trailers"),
        ("content-type", "application/grpc"),
        ("x-a", "1"),
        ("grpc-accept-encoding", "identity"),
      ])
    );
  }
  let s = Stream::new(&[
    (":path", "/s/m"),
    ("grpc-accept-encoding", "gzip"),
    ("content-type", "application/grpc-web"),
  ]);
  assert_eq!(
    s.request(),
    pairs(&[
      (":path", "/s/m"),
      ("grpc-accept-encoding", "gzip"),
      ("content-type", "application/grpc"),
      ("te", "trailers"),
    ])
  );
}

#[test]
fn binary_requests_keep_their_bodies() {
  let mut s = Stream::web("application/grpc-web", "application/grpc-web-text");
  assert_eq!(
    s.request_body(b"Q", false),
    (DataStatus::Continue, b"Q".to_vec())
  );
  assert_eq!(
    s.request_body(b"!", true),
    (DataStatus::Continue, b"!".to_vec())
  );
  assert!(s.replies().is_empty());
}

#[test]
fn text_requests_are_decoded_by_whole_quanta() {
  let mut s = Stream::web("application/grpc-web-text", "");
  assert_eq!(
    s.request_body(b"QU", false),
    (DataStatus::StopIterationNoBuffer, Vec::new())
  );
  assert_eq!(
    s.request_body(b"J", false),
    (DataStatus::StopIterationNoBuffer, Vec::new())
  );
  assert_eq!(
    s.request_body(b"DQUJ", false),
    (DataStatus::Continue, b"ABC".to_vec())
  );
  assert_eq!(
    s.request_body(b"DQQ==", false),
    (DataStatus::Continue, b"ABCA".to_vec())
  );
  // Padding may end any decoded chunk, as Envoy decodes each on its own.
  assert_eq!(
    s.request_body(b"QUI=", false),
    (DataStatus::Continue, b"AB".to_vec())
  );
  assert_eq!(
    s.request_body(b"", true),
    (DataStatus::Continue, Vec::new())
  );
  assert!(s.replies().is_empty());

  let mut s = Stream::web("application/grpc-web-text+proto", "");
  assert_eq!(
    s.request_body(b"QUJDQUJD", true),
    (DataStatus::Continue, b"ABCABC".to_vec())
  );
}

#[test]
fn text_requests_must_end_on_a_whole_quantum() {
  let mut s = Stream::web("application/grpc-web-text", "");
  assert_eq!(
    s.request_body(b"QU", false).0,
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(
    s.request_body(b"JDQ", true).0,
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(
    s.replies(),
    [(
      400,
      "Bad gRPC-web request, invalid base64 data.".to_string(),
      "grpc_base_64_decode_failed_bad_size".to_string()
    )]
  );
}

#[test]
fn text_requests_must_be_canonical_base64() {
  for (chunk, end_stream) in [
    (&b"QR=="[..], true),
    (b"QUJ!", false),
    (b"QQ==QUJD", true),
    (b"Q===", true),
    (b"====", false),
    (b"QU D", true),
    (b"QUJD\n", true),
    (b"QUI-QUJD", false),
  ] {
    let mut s = Stream::web("application/grpc-web-text", "");
    let available = chunk.len() / 4 * 4;
    let (status, _) = s.request_body(chunk, end_stream);
    let details = if end_stream && available != chunk.len() {
      "grpc_base_64_decode_failed_bad_size"
    } else {
      "grpc_base_64_decode_failed"
    };
    assert_eq!(status, DataStatus::StopIterationNoBuffer, "{chunk:?}");
    assert_eq!(s.replies()[0].2, details, "{chunk:?}");
  }
}

#[test]
fn grpc_responses_go_out_as_grpc_web() {
  for (accept, content_type) in [
    (
      "application/grpc-web-text",
      "application/grpc-web-text+proto",
    ),
    (
      "application/grpc-web-text+proto",
      "application/grpc-web-text+proto",
    ),
    ("application/grpc-web", "application/grpc-web+proto"),
    (
      "application/grpc-web-text,application/grpc-web",
      "application/grpc-web+proto",
    ),
    ("", "application/grpc-web+proto"),
  ] {
    let mut s = Stream::web("application/grpc-web", accept);
    let status = s.respond(
      &[
        (":status", "200"),
        ("content-type", "application/grpc+proto"),
        ("content-length", "7"),
      ],
      false,
    );
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      s.response(),
      pairs(&[(":status", "200"), ("content-type", content_type)])
    );
  }
}

#[test]
fn trailers_only_responses_pass_whole() {
  let mut s = Stream::web("application/grpc-web", "");
  let status = s.respond(
    &[
      (":status", "200"),
      ("grpc-status", "5"),
      ("content-type", "application/grpc"),
    ],
    true,
  );
  assert_eq!(status, HeadersStatus::Continue);
  assert_eq!(
    s.response(),
    pairs(&[
      (":status", "200"),
      ("grpc-status", "5"),
      ("content-type", "application/grpc-web+proto")
    ])
  );
  // A response without a body is not given a `grpc-status`, as in Envoy.
  let mut s = Stream::web("application/grpc-web", "");
  assert_eq!(
    s.respond(&[(":status", "503")], true),
    HeadersStatus::Continue
  );
  assert_eq!(
    s.response(),
    pairs(&[
      (":status", "503"),
      ("content-type", "application/grpc-web+proto")
    ])
  );
}

#[test]
fn grpc_web_responses_are_not_transformed() {
  for content_type in [
    "application/grpc-web",
    "application/grpc-web+proto",
    "Application/GRPC-Web+Proto ; charset=utf-8",
    "application/grpc-web  ",
    "application/grpc-web+proto\t\x0b\x0c\n\r;",
    "application/grpc",
    "application/grpc+json",
  ] {
    let mut s = Stream::web("application/grpc-web", "");
    let status = s.respond(&[(":status", "200"), ("content-type", content_type)], false);
    assert_eq!(status, HeadersStatus::Continue, "{content_type}");
    assert_eq!(
      s.response_body(b"x", true),
      (DataStatus::Continue, b"x".to_vec())
    );
  }
}

#[test]
fn other_responses_become_a_grpc_message() {
  for (response, grpc_status) in [
    (
      &[(":status", "503"), ("content-type", "application/grpc")][..],
      "14",
    ),
    (&[(":status", "200"), ("content-type", "text/plain")], "2"),
    (
      &[(":status", "200"), ("content-type", "application/grpcx")],
      "2",
    ),
    (
      &[
        (":status", "200"),
        ("content-type", "application/grpc-web-text"),
      ],
      "2",
    ),
    (&[(":status", "200")], "2"),
    (
      &[(":status", "404"), ("content-type", "application/grpc-web")],
      "12",
    ),
  ] {
    let mut s = Stream::web("application/grpc-web", "application/grpc-web-text");
    assert_eq!(s.respond(response, false), HeadersStatus::StopIteration);
    assert_eq!(
      s.response_body(b"no %", false),
      (DataStatus::StopIterationAndBuffer, b"no %".to_vec())
    );
    s.cb.buffered_response = Some(b"no %".to_vec());
    assert_eq!(
      s.response_body(b"\n\xff~", true),
      (DataStatus::Continue, Vec::new())
    );
    assert_eq!(s.cb.buffered_response.as_deref(), Some(&b""[..]));
    let mut expected = pairs(response);
    expected.retain(|(k, _)| k != "content-type");
    expected.push((
      "content-type".to_string(),
      "application/grpc-web-text+proto".to_string(),
    ));
    expected.extend(pairs(&[
      ("grpc-message", "no %25%0A%FF%7E"),
      ("grpc-status", grpc_status),
      ("content-length", "0"),
    ]));
    let mut got = s.response();
    got.sort();
    expected.sort();
    assert_eq!(got, expected);
  }
}

#[test]
fn grpc_messages_have_a_limit() {
  let mut s = Stream::web("application/grpc-web", "");
  assert_eq!(
    s.respond(&[(":status", "500")], false),
    HeadersStatus::StopIteration
  );
  s.cb.buffered_response = Some(vec![b'a'; MAX_MESSAGE - 1]);
  assert_eq!(
    s.response_body(b"bb", false).0,
    DataStatus::StopIterationAndBuffer
  );
  s.cb.buffered_response = Some(vec![b'a'; MAX_MESSAGE]);
  assert_eq!(
    s.response_body(b"bb", false).0,
    DataStatus::StopIterationNoBuffer
  );
  s.cb.buffered_response = Some(vec![b'a'; MAX_MESSAGE - 1]);
  assert_eq!(
    s.response_body(b"bb", true),
    (DataStatus::Continue, Vec::new())
  );
  let message = s.cb.response_headers.as_ref().unwrap().get(b"grpc-message");
  let mut expected = vec![b'a'; MAX_MESSAGE - 1];
  expected.push(b'b');
  assert_eq!(message, Some(&expected[..]));
}

#[test]
fn a_body_alone_becomes_a_grpc_message() {
  let mut s = Stream::web("application/grpc-web", "");
  assert_eq!(
    s.respond(&[(":status", "502")], false),
    HeadersStatus::StopIteration
  );
  assert_eq!(
    s.response_body(b"oops", true),
    (DataStatus::Continue, Vec::new())
  );
  let h = s.cb.response_headers.as_ref().unwrap();
  assert_eq!(h.get(b"grpc-message"), Some(&b"oops"[..]));
  assert_eq!(h.get(b"grpc-status"), Some(&b"14"[..]));
  assert_eq!(h.get(b"content-length"), Some(&b"0"[..]));
  // A later body is not taken again.
  assert_eq!(
    s.response_body(b"more", true),
    (DataStatus::Continue, b"more".to_vec())
  );
}

#[test]
fn trailers_end_a_grpc_message_untouched() {
  let mut s = Stream::web("application/grpc-web", "");
  assert_eq!(
    s.respond(&[(":status", "429")], false),
    HeadersStatus::StopIteration
  );
  s.cb.buffered_response = Some(b"slow down".to_vec());
  assert_eq!(
    s.trailers(&[("x-t", "1")]),
    (TrailersStatus::Continue, pairs(&[("x-t", "1")]))
  );
  assert_eq!(s.cb.buffered_response.as_deref(), Some(&b""[..]));
  let h = s.cb.response_headers.as_ref().unwrap();
  assert_eq!(h.get(b"grpc-message"), Some(&b"slow down"[..]));
  assert_eq!(h.get(b"grpc-status"), Some(&b"14"[..]));

  let mut s = Stream::web("application/grpc-web", "");
  assert_eq!(
    s.respond(&[(":status", "401")], false),
    HeadersStatus::StopIteration
  );
  assert_eq!(s.trailers(&[]).0, TrailersStatus::Continue);
  let h = s.cb.response_headers.as_ref().unwrap();
  assert_eq!(h.get(b"grpc-message"), Some(&b""[..]));
  assert_eq!(h.get(b"grpc-status"), Some(&b"16"[..]));
}

#[test]
fn binary_responses_keep_their_bodies() {
  let mut s = Stream::web("application/grpc-web-text", "application/grpc-web");
  assert_eq!(
    s.respond(
      &[(":status", "200"), ("content-type", "application/grpc")],
      false
    ),
    HeadersStatus::Continue
  );
  assert_eq!(
    s.response_body(b"\x02junk", false),
    (DataStatus::Continue, b"\x02junk".to_vec())
  );
}

#[test]
fn text_responses_encode_each_whole_frame() {
  let mut s = Stream::web("application/grpc-web", "application/grpc-web-text");
  s.respond(
    &[(":status", "200"), ("content-type", "application/grpc")],
    false,
  );
  let first = frame(0, b"hello");
  let second = frame(1, b"");
  let third = frame(0, b"world!");
  let mut wire = first.clone();
  wire.extend_from_slice(&second);
  wire.extend_from_slice(&third);
  assert_eq!(
    s.response_body(&wire[.. 3], false),
    (DataStatus::StopIterationNoBuffer, Vec::new())
  );
  assert_eq!(
    s.response_body(&wire[3 .. 9], false),
    (DataStatus::StopIterationNoBuffer, Vec::new())
  );
  let mut expected = b64(&first);
  expected.extend(b64(&second));
  assert_eq!(
    s.response_body(&wire[9 .. 16], false),
    (DataStatus::Continue, expected)
  );
  assert_eq!(
    s.response_body(&wire[16 ..], true),
    (DataStatus::Continue, b64(&third))
  );
  assert_eq!(
    s.response_body(b"", true),
    (DataStatus::StopIterationNoBuffer, Vec::new())
  );
}

#[test]
fn text_responses_stop_at_a_frame_that_is_not_grpc() {
  let mut s = Stream::web("application/grpc-web", "application/grpc-web-text");
  s.respond(
    &[(":status", "200"), ("content-type", "application/grpc")],
    false,
  );
  let mut wire = frame(0, b"ok");
  wire.extend_from_slice(&frame(2, b"bad"));
  let mut expected = wire.clone();
  expected.extend(b64(&frame(0, b"ok")));
  assert_eq!(
    s.response_body(&wire, false),
    (DataStatus::Continue, expected)
  );
  assert_eq!(
    s.response_body(&frame(0x80, b""), false),
    (DataStatus::StopIterationNoBuffer, Vec::new())
  );
  // The decoder starts over at the next chunk.
  assert_eq!(
    s.response_body(&frame(0, b"z"), true),
    (DataStatus::Continue, b64(&frame(0, b"z")))
  );
}

#[test]
fn trailers_go_into_the_body() {
  let mut s = Stream::web("application/grpc-web", "");
  s.respond(
    &[(":status", "200"), ("content-type", "application/grpc")],
    false,
  );
  let (status, trailers) = s.trailers(&[("grpc-status", "0"), ("grpc-message", "ok")]);
  assert_eq!((status, trailers), (TrailersStatus::Continue, Vec::new()));
  assert_eq!(
    s.cb.buffered_response,
    Some(frame(0x80, b"grpc-status:0\r\ngrpc-message:ok\r\n"))
  );

  let mut s = Stream::web("application/grpc-web", "application/grpc-web-text+proto");
  s.respond(
    &[(":status", "200"), ("content-type", "application/grpc")],
    false,
  );
  s.cb.buffered_response = Some(b"held".to_vec());
  assert_eq!(s.trailers(&[]), (TrailersStatus::Continue, Vec::new()));
  let mut expected = b"held".to_vec();
  expected.extend(b64(&frame(0x80, b"")));
  assert_eq!(s.cb.buffered_response, Some(expected));
}

#[test]
fn responses_are_binary_without_an_accept_header() {
  let mut s = Stream::new(&[(":path", "/s/m"), ("content-type", "application/grpc-web")]);
  s.respond(
    &[(":status", "200"), ("content-type", "application/grpc")],
    false,
  );
  assert_eq!(
    s.response(),
    pairs(&[
      (":status", "200"),
      ("content-type", "application/grpc-web+proto")
    ])
  );
}

#[test]
fn grpc_messages_stop_at_16384_bytes() {
  assert_eq!(MAX_MESSAGE, 16384);
  let mut s = Stream::web("application/grpc-web", "");
  s.respond(&[(":status", "500")], false);
  s.cb.buffered_response = Some(vec![b'a'; 16383]);
  assert_eq!(s.response_body(b"bb", true).0, DataStatus::Continue);
  let m = s.cb.response_headers.as_ref().unwrap().get(b"grpc-message");
  assert_eq!(m.map(<[u8]>::len), Some(16384));
}

#[test]
fn the_statuses_of_responses_are_charged_to_the_cluster() {
  let charged = |s: &mut Stream| -> Vec<String> {
    std::mem::take(&mut s.cb.grpc_charged)
      .into_iter()
      .map(|(names, web, stat)| {
        assert!(web && !names.configured);
        let (service, method) = names.method.unwrap();
        format!(
          "{}.{}.{}: {stat:?}",
          names.cluster,
          String::from_utf8_lossy(&service),
          String::from_utf8_lossy(&method)
        )
      })
      .collect()
  };
  let request = |path: &str, cluster: Option<&str>| {
    let mut filter = new_factory(&[]).unwrap().create();
    let mut cb =
      FakeCallbacks::with_request(&[(":path", path), ("content-type", "application/grpc-web")]);
    cb.cluster = cluster.map(str::to_string);
    cb.can_buffer = true;
    filter.on_request_headers(&mut cb, false);
    Stream { filter, cb }
  };
  let ok = &[(":status", "200"), ("content-type", "application/grpc")];

  // The status comes in the trailers, or in the headers of a response that is only headers.
  let mut s = request("/pkg.S/M?a=b", Some("backend"));
  s.respond(ok, false);
  assert!(charged(&mut s).is_empty());
  s.trailers(&[("grpc-status", "7")]);
  assert_eq!(charged(&mut s), [r#"backend.pkg.S.M: Status([55])"#]);
  let mut s = request("/pkg.S/M", Some("backend"));
  s.respond(&[(":status", "200"), ("grpc-status", "0")], true);
  assert_eq!(charged(&mut s), [r#"backend.pkg.S.M: Status([48])"#]);

  // Not without a status, a cluster, or a service and a method.
  let mut s = request("/pkg.S/M", Some("backend"));
  s.respond(ok, false);
  s.trailers(&[("x", "y")]);
  assert!(charged(&mut s).is_empty());
  for (path, cluster) in [("/pkg.S/M", None), ("/pkg.S", Some("backend"))] {
    let mut s = request(path, cluster);
    s.respond(&[(":status", "200"), ("grpc-status", "0")], true);
    assert!(charged(&mut s).is_empty(), "{path}");
  }

  // Nor for a request that is not gRPC-Web.
  let mut s = Stream::new(&[(":path", "/pkg.S/M"), ("content-type", "application/grpc")]);
  s.cb.cluster = Some("backend".to_string());
  s.respond(&[(":status", "200"), ("grpc-status", "0")], true);
  assert!(charged(&mut s).is_empty());
}
