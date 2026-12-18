//! The backend's gRPC rate limit service, on its HTTP/2 port.
//!
//! It logs each `RateLimitRequest` as text in place of the body, and answers by what the values
//! of its descriptors' entries contain: `over-plain` gets OVER_LIMIT alone, `over` OVER_LIMIT with
//! statuses, headers, a body and metadata, `fail` `grpc-status: 14` without a message, `http503`
//! 503, `bad` a message that does not decode and `reset` resets the stream; anything else (after a
//! half a second when it contains `slow`) gets OK with a status, headers and metadata.

use crate::authz::Answer;
use envoy_types::pb::envoy::config::core::v3::HeaderValue;
use envoy_types::pb::envoy::service::ratelimit::v3::rate_limit_response::rate_limit::Unit;
use envoy_types::pb::envoy::service::ratelimit::v3::rate_limit_response::{
  Code,
  DescriptorStatus,
  RateLimit,
};
use envoy_types::pb::envoy::service::ratelimit::v3::{RateLimitRequest, RateLimitResponse};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Duration, Struct, UInt32Value, Value};
use prost::Message;

pub(crate) const SHOULD_RATE_LIMIT: &str =
  "/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit";

fn with<T: Default>(f: impl FnOnce(&mut T)) -> T {
  let mut t = T::default();
  f(&mut t);
  t
}

fn header(k: &str, v: &str) -> HeaderValue {
  with(|h: &mut HeaderValue| {
    h.key = k.to_string();
    h.value = v.to_string();
  })
}

fn status(
  code: Code,
  limit: Option<(u32, Unit, &str, u32)>,
  remaining: u32,
  reset: i64,
) -> DescriptorStatus {
  with(|s: &mut DescriptorStatus| {
    s.code = code as i32;
    s.current_limit = limit.map(|(requests_per_unit, unit, name, multiplier)| {
      with(|l: &mut RateLimit| {
        l.requests_per_unit = requests_per_unit;
        l.unit = unit as i32;
        l.name = name.to_string();
        l.unit_multiplier =
          (multiplier > 0).then(|| with(|m: &mut UInt32Value| m.value = multiplier));
      })
    });
    s.limit_remaining = remaining;
    s.duration_until_reset = Some(with(|d: &mut Duration| d.seconds = reset));
  })
}

fn metadata(value: &str) -> Option<Struct> {
  Some(with(|s: &mut Struct| {
    s.fields.insert(
      "rls".to_string(),
      with(|v: &mut Value| v.kind = Some(Kind::StringValue(value.to_string()))),
    );
  }))
}

/// Describes the framed `RateLimitRequest` and picks the answer.
pub(crate) fn should_rate_limit(framed: &[u8]) -> (String, Answer) {
  let Ok(r) = RateLimitRequest::decode(framed.get(5 ..).unwrap_or_default()) else {
    return (format!("undecodable {framed:?}"), Answer::Status(3));
  };
  let mut lines = vec![format!(
    "rls domain={} hits_addend={}",
    r.domain, r.hits_addend
  )];
  let mut values = String::new();
  for d in &r.descriptors {
    let entries: Vec<String> = d
      .entries
      .iter()
      .map(|e| format!("{}={}", e.key, e.value))
      .collect();
    for e in &d.entries {
      values.push_str(&e.value);
      values.push(' ');
    }
    lines.push(format!(
      "descriptor [{}] limit={:?} hits={:?} negative={}",
      entries.join(", "),
      d.limit.as_ref().map(|l| (
        l.requests_per_unit,
        l.unit,
        l.unit_multiplier.map(|m| m.value)
      )),
      d.hits_addend.map(|h| h.value),
      d.is_negative_hits
    ));
  }
  let description = lines.join("\n");
  let has = |s: &str| values.contains(s);
  let answer = if has("late-reset") {
    Answer::LateReset
  } else if has("reset") {
    Answer::Reset
  } else if has("fail") {
    Answer::Status(14)
  } else if has("http503") {
    Answer::Http(503)
  } else if has("bad") {
    Answer::Message(vec![0xff, 0xff])
  } else if has("over-plain") {
    Answer::Message(
      with(|a: &mut RateLimitResponse| a.overall_code = Code::OverLimit as i32).encode_to_vec(),
    )
  } else if has("over") {
    Answer::Message(
      with(|a: &mut RateLimitResponse| {
        a.overall_code = Code::OverLimit as i32;
        a.statuses = vec![
          status(
            Code::OverLimit,
            Some((10, Unit::Minute, "per-path", 0)),
            0,
            7,
          ),
          status(Code::Ok, Some((100, Unit::Second, "", 60)), 50, 600),
        ];
        a.response_headers_to_add = vec![
          header("X-Rls", "limited"),
          header("content-type", "application/json"),
        ];
        a.request_headers_to_add = vec![header("x-rls-req", "dropped")];
        a.raw_body = b"{\"limited\":true}".to_vec();
        a.dynamic_metadata = metadata("over");
      })
      .encode_to_vec(),
    )
  } else {
    let message = with(|a: &mut RateLimitResponse| {
      a.overall_code = Code::Ok as i32;
      a.statuses = vec![status(Code::Ok, Some((10, Unit::Minute, "", 0)), 9, 30)];
      a.response_headers_to_add = vec![header("x-rls", "ok")];
      a.request_headers_to_add = vec![header("x-rls-req", "r"), header("x-rls-req", "r2")];
      a.dynamic_metadata = metadata("ok");
    })
    .encode_to_vec();
    match has("slow") {
      true => Answer::Late(std::time::Duration::from_millis(500), message),
      false => Answer::Message(message),
    }
  };
  (description, answer)
}
