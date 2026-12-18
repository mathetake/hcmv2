//! The backend's `hcmv2.test.Library` service (`transcoder/library.proto`), on its HTTP/2 port,
//! which the gRPC-JSON transcoder's requests reach.
//!
//! It answers by the request's `x-answer` header: by default, or with `echo`, its body back and
//! `grpc-status: 0`; `repeat-<n>` the body `n` times, each in its own DATA frame; `split` the body
//! in two DATA frames cut in the middle; `empty` no body; `trailers-only-<s>` a trailers-only
//! response with `grpc-status: <s>` and a message; `status-<s>` no body and trailers with
//! `grpc-status: <s>` and a message; `echo-status-<s>` the body and those trailers; `details` a
//! trailers-only `grpc-status: 3` with a `grpc-status-details-bin`; `raw-<hex>` the bytes of the
//! hex as the body; `http-<s>` the HTTP status `<s>` with a text body; `no-status` the body and
//! trailers without a `grpc-status`.

use base64::Engine as _;
use envoy_types::pb::google::protobuf::Any;
use envoy_types::pb::google::rpc::Status;
use prost::Message;

pub(crate) const PREFIX: &str = "/hcmv2.test.Library/";

/// What the service answers.
pub(crate) struct Answer {
  pub status: u16,
  pub headers: Vec<(&'static str, String)>,
  /// The DATA frames of the body.
  pub data: Vec<Vec<u8>>,
  pub trailers: Option<Vec<(&'static str, String)>>,
}

fn header<'a>(raw: &'a [u8], name: &str) -> Option<&'a str> {
  let text = std::str::from_utf8(raw).ok()?;
  text.lines().find_map(|l| {
    let (k, v) = l.split_once(": ")?;
    k.eq_ignore_ascii_case(name).then_some(v)
  })
}

fn grpc() -> Vec<(&'static str, String)> {
  vec![("content-type", "application/grpc".to_string())]
}

fn status_trailers(status: &str) -> Vec<(&'static str, String)> {
  vec![
    ("grpc-status", status.to_string()),
    ("grpc-message", "it%20failed: ~".to_string()),
  ]
}

pub(crate) fn answer(raw: &[u8], body: &[u8]) -> Answer {
  let how = header(raw, "x-answer").unwrap_or("echo");
  let ok = || Some(vec![("grpc-status", "0".to_string())]);
  let mut a = Answer {
    status: 200,
    headers: grpc(),
    data: vec![body.to_vec()],
    trailers: ok(),
  };
  if let Some(n) = how.strip_prefix("repeat-") {
    a.data = vec![body.to_vec(); n.parse().unwrap_or(1)];
  } else if how == "split" {
    let (x, y) = body.split_at(body.len() / 2);
    a.data = vec![x.to_vec(), y.to_vec()];
  } else if how == "empty" {
    a.data.clear();
  } else if let Some(s) = how.strip_prefix("trailers-only-") {
    a.headers.extend(status_trailers(s));
    a.data.clear();
    a.trailers = None;
  } else if let Some(s) = how.strip_prefix("status-") {
    a.data.clear();
    a.trailers = Some(status_trailers(s));
  } else if let Some(s) = how.strip_prefix("echo-status-") {
    a.trailers = Some(status_trailers(s));
  } else if how == "details" {
    let mut any = Any::default();
    any.type_url = "type.googleapis.com/hcmv2.test.Book".to_string();
    any.value = vec![0x08, 0x07, 0x12, 0x01, b'x'];
    let mut status = Status::default();
    status.code = 3;
    status.message = "detailed <bad>".to_string();
    status.details = vec![any];
    let details = base64::engine::general_purpose::STANDARD_NO_PAD.encode(status.encode_to_vec());
    a.headers.push(("grpc-status", "3".to_string()));
    a.headers.push(("grpc-message", "ignored".to_string()));
    a.headers.push(("grpc-status-details-bin", details));
    a.data.clear();
    a.trailers = None;
  } else if let Some(hex) = how.strip_prefix("raw-") {
    a.data = vec![(0 .. hex.len() / 2)
      .filter_map(|i| u8::from_str_radix(&hex[2 * i .. 2 * i + 2], 16).ok())
      .collect()];
  } else if let Some(s) = how.strip_prefix("http-") {
    a.status = s.parse().unwrap_or(500);
    a.headers = vec![("content-type", "text/plain".to_string())];
    a.data = vec![b"plain ~".to_vec()];
    a.trailers = None;
  } else if how == "no-status" {
    a.trailers = Some(vec![("x-t", "1".to_string())]);
  }
  a
}
