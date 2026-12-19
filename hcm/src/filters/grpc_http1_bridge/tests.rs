use super::*;
use crate::filters::testing::FakeCallbacks;
use crate::headers::HeaderMap;

fn config(upgrade: bool, ignore_query: bool) -> Vec<u8> {
  crate::with(|c: &mut Config| {
    c.upgrade_protobuf_to_grpc = upgrade;
    c.ignore_query_parameters = ignore_query;
  })
  .encode_to_vec()
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

fn get(h: &HeaderMap, name: &str) -> Option<String> {
  h.get(name.as_bytes())
    .map(|v| String::from_utf8_lossy(v).into_owned())
}

fn framed(data: &[u8]) -> Vec<u8> {
  let mut f = vec![0];
  f.extend_from_slice(&(data.len() as u32).to_be_bytes());
  f.extend_from_slice(data);
  f
}

struct Stream {
  filter: Box<dyn HttpFilter>,
  cb: FakeCallbacks,
}

impl Stream {
  fn new(config: &[u8], http2: bool, request: &[(&str, &str)]) -> Self {
    let mut filter = new_factory(config).unwrap().create();
    let mut cb = FakeCallbacks::with_request(request);
    cb.http2 = http2;
    cb.can_buffer = true;
    assert_eq!(
      filter.on_request_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    Self { filter, cb }
  }

  fn request(&self, name: &str) -> Option<String> {
    get(self.cb.request_headers.as_ref().unwrap(), name)
  }

  /// Sends `data` of the request's body, buffering it as the connection manager would.
  fn request_body(&mut self, data: &[u8], end_stream: bool) -> DataStatus {
    self.cb.received = Some(data.to_vec());
    let status = self.filter.on_request_body(&mut self.cb, end_stream);
    if status == DataStatus::StopIterationAndBuffer {
      let received = self.cb.received.take().unwrap();
      self.cb.buffered.get_or_insert_default().extend(received);
    }
    status
  }

  fn respond(&mut self, response: &[(&str, &str)], end_stream: bool) -> HeadersStatus {
    self.cb.response_headers = Some(headers(response));
    self.filter.on_response_headers(&mut self.cb, end_stream)
  }

  fn response(&self, name: &str) -> Option<String> {
    get(self.cb.response_headers.as_ref().unwrap(), name)
  }

  fn response_body(&mut self, data: &[u8], end_stream: bool) -> DataStatus {
    self.cb.received = Some(data.to_vec());
    let status = self.filter.on_response_body(&mut self.cb, end_stream);
    if status == DataStatus::StopIterationAndBuffer {
      let received = self.cb.received.take().unwrap();
      self
        .cb
        .buffered_response
        .get_or_insert_default()
        .extend(received);
    }
    status
  }

  fn trailers(&mut self, trailers: &[(&str, &str)]) -> TrailersStatus {
    self.cb.response_trailers = Some(headers(trailers));
    self.filter.on_response_trailers(&mut self.cb)
  }
}

const GRPC: &[(&str, &str)] = &[(":path", "/s/m?x=1"), ("content-type", "application/grpc")];

#[test]
fn a_grpc_response_over_http1_has_its_status_in_its_headers() {
  let mut s = Stream::new(&config(false, false), false, GRPC);
  assert_eq!(s.request("te").as_deref(), Some("trailers"));
  assert_eq!(s.request(":path").as_deref(), Some("/s/m?x=1"));
  let response = &[(":status", "200"), ("content-type", "application/grpc")];
  assert_eq!(s.respond(response, false), HeadersStatus::StopIteration);
  let message = framed(b"reply");
  assert_eq!(
    s.response_body(&message, false),
    DataStatus::StopIterationAndBuffer
  );
  assert_eq!(
    s.trailers(&[("grpc-status", "0"), ("grpc-message", "fine")]),
    TrailersStatus::Continue
  );
  assert_eq!(s.response(":status").as_deref(), Some("200"));
  assert_eq!(s.response("grpc-status").as_deref(), Some("0"));
  assert_eq!(s.response("grpc-message").as_deref(), Some("fine"));
  assert_eq!(s.response("content-length").as_deref(), Some("10"));
  assert_eq!(s.cb.buffered_response.as_deref(), Some(message.as_slice()));
}

#[test]
fn a_failed_or_unreadable_status_is_a_503() {
  for status in ["2", "x", "-0", ""] {
    let mut s = Stream::new(&config(false, false), false, GRPC);
    s.respond(&[(":status", "200")], false);
    s.trailers(&[("grpc-status", status)]);
    assert_eq!(s.response(":status").as_deref(), Some("503"), "{status}");
    assert_eq!(s.response("grpc-status").as_deref(), Some(status));
    assert_eq!(s.response("content-length").as_deref(), Some("0"));
  }
  let mut s = Stream::new(&config(false, false), false, GRPC);
  s.respond(&[(":status", "200")], false);
  s.trailers(&[("grpc-status", " +0 ")]);
  assert_eq!(s.response(":status").as_deref(), Some("200"));
  // Without a status, the response's is kept.
  let mut s = Stream::new(&config(false, false), false, GRPC);
  s.respond(&[(":status", "200")], false);
  s.trailers(&[]);
  assert_eq!(s.response(":status").as_deref(), Some("200"));
  assert_eq!(s.response("grpc-status"), None);
}

#[test]
fn http2_and_other_requests_pass() {
  let mut s = Stream::new(&config(false, false), true, GRPC);
  assert_eq!(s.request("te"), None);
  assert_eq!(
    s.respond(&[(":status", "200")], false),
    HeadersStatus::Continue
  );
  let web = &[(":path", "/s/m"), ("content-type", "application/grpc-web")];
  let mut s = Stream::new(&config(false, false), false, web);
  assert_eq!(
    s.respond(&[(":status", "200")], false),
    HeadersStatus::Continue
  );
  let plus = &[
    (":path", "/s/m"),
    ("content-type", "application/grpc+proto"),
  ];
  let mut s = Stream::new(&config(false, false), false, plus);
  assert_eq!(
    s.respond(&[(":status", "200")], false),
    HeadersStatus::StopIteration
  );
  // A response that ends with its headers goes on at once.
  let mut s = Stream::new(&config(false, false), false, GRPC);
  assert_eq!(
    s.respond(&[(":status", "200")], true),
    HeadersStatus::Continue
  );
}

#[test]
fn query_parameters_can_be_dropped() {
  let s = Stream::new(&config(false, true), false, GRPC);
  assert_eq!(s.request(":path").as_deref(), Some("/s/m"));
  let s = Stream::new(&config(false, true), true, GRPC);
  assert_eq!(s.request(":path").as_deref(), Some("/s/m?x=1"));
}

#[test]
fn protobuf_requests_are_framed_and_their_responses_unframed() {
  let protobuf = &[
    (":path", "/s/m"),
    ("content-type", "application/x-protobuf"),
    ("content-length", "6"),
  ];
  let mut s = Stream::new(&config(true, false), false, protobuf);
  assert_eq!(
    s.request("content-type").as_deref(),
    Some("application/grpc")
  );
  assert_eq!(s.request("content-length"), None);
  assert_eq!(s.cb.cleared_route_cache, 1);
  // The body is framed whole, however it comes.
  assert_eq!(
    s.request_body(b"abc", false),
    DataStatus::StopIterationAndBuffer
  );
  assert_eq!(s.request_body(b"def", true), DataStatus::Continue);
  assert_eq!(s.cb.buffered.as_deref(), Some(framed(b"abcdef").as_slice()));
  assert_eq!(s.cb.received.as_deref(), Some(b"".as_slice()));
  let mut s = Stream::new(&config(true, false), false, protobuf);
  assert_eq!(s.request_body(b"abcdef", true), DataStatus::Continue);
  assert_eq!(s.cb.received.as_deref(), Some(framed(b"abcdef").as_slice()));

  // The first frame header of the response is taken off, and only it.
  s.respond(&[(":status", "200")], false);
  let mut body = framed(b"rep");
  body.extend(framed(b"ly"));
  s.response_body(&body[.. 6], false);
  s.response_body(&body[6 ..], false);
  s.trailers(&[("grpc-status", "0")]);
  let mut expected = b"r".to_vec();
  expected.extend(&body[6 ..]);
  assert_eq!(s.cb.buffered_response.as_deref(), Some(expected.as_slice()));
  assert_eq!(s.response("content-length").as_deref(), Some("10"));

  // Without the upgrade, or over HTTP/2, the body is not framed.
  let mut s = Stream::new(&config(false, false), false, protobuf);
  assert_eq!(
    s.request("content-type").as_deref(),
    Some("application/x-protobuf")
  );
  assert_eq!(s.request_body(b"abc", true), DataStatus::Continue);
  assert_eq!(s.cb.received.as_deref(), Some(b"abc".as_slice()));
  let mut s = Stream::new(&config(true, false), true, protobuf);
  assert_eq!(
    s.request("content-type").as_deref(),
    Some("application/grpc")
  );
  assert_eq!(s.request_body(b"abc", true), DataStatus::Continue);
  assert_eq!(s.cb.received.as_deref(), Some(b"abc".as_slice()));
}
