//! The backend's gRPC authorization service, on its HTTP/2 port.
//!
//! It logs each `CheckRequest` as text in place of the body, with the ports, the time and the
//! request ID masked and the maps sorted, and answers by what the checked path contains:
//! `reset` resets the stream, `fail` answers `grpc-status: 14` without a message, `http503` 503,
//! `bad` a message that does not decode, `plain-deny` code 7 alone, `deny` code 7 with a 401,
//! headers and a body, `error` code 13 with a 502, headers and a body, `query` an OK that changes
//! the query, `invalid-append` an OK with an unknown append action, `bad-header` an OK with a
//! header value that is not valid; anything else (after a second when it contains `slow`) gets an
//! OK that changes the request and the response headers. With `flaky-<how>-<n>`, the first `n`
//! tries of a request, which share its ID, get instead `grpc-status: <s>` for `g<s>`, the HTTP
//! status `<s>` for `h<s>`, a reset for `drop`, or no answer for `wait`.

use crate::masked_request_id;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::{
  address,
  Address,
  HeaderValue,
  HeaderValueOption,
  Metadata,
  QueryParameter,
};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::envoy::service::auth::v3 as auth;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Value};
use envoy_types::pb::google::rpc::Status;
use prost::Message;

pub(crate) const CHECK: &str = "/envoy.service.auth.v3.Authorization/Check";

pub(crate) enum Answer {
  /// 200 with this message and `grpc-status: 0`.
  Message(Vec<u8>),
  /// `Message`, this long after the request is logged: Envoy may have given up by then, and
  /// which case's requests the request is among must not depend on that.
  Late(std::time::Duration, Vec<u8>),
  /// 200 with this `grpc-status` and nothing else.
  Status(u32),
  Http(u16),
  Reset,
  /// The response's headers, then a reset.
  LateReset,
  /// Nothing, while other streams of the connection go on.
  Never,
}

fn with<T: Default>(f: impl FnOnce(&mut T)) -> T {
  let mut t = T::default();
  f(&mut t);
  t
}

fn address(a: &Option<Address>) -> String {
  match a.as_ref().and_then(|a| a.address.as_ref()) {
    Some(address::Address::SocketAddress(s)) => format!("{}:*", s.address),
    Some(other) => format!("{other:?}"),
    None => "none".to_string(),
  }
}

fn value(v: &Value) -> String {
  match &v.kind {
    Some(Kind::StringValue(s)) => format!("{s:?}"),
    Some(Kind::NumberValue(n)) => n.to_string(),
    Some(Kind::BoolValue(b)) => b.to_string(),
    Some(Kind::StructValue(s)) => structure(s),
    Some(Kind::ListValue(l)) => format!(
      "[{}]",
      l.values.iter().map(value).collect::<Vec<_>>().join(", ")
    ),
    _ => "null".to_string(),
  }
}

fn structure(s: &Struct) -> String {
  let mut fields: Vec<String> = s
    .fields
    .iter()
    .map(|(k, v)| format!("{k}: {}", value(v)))
    .collect();
  fields.sort();
  format!("{{{}}}", fields.join(", "))
}

fn metadata(m: &Option<Metadata>) -> String {
  let Some(m) = m else {
    return "none".to_string();
  };
  let mut fields: Vec<String> = m
    .filter_metadata
    .iter()
    .map(|(k, v)| format!("{k}={}", structure(v)))
    .collect();
  fields.sort();
  let mut typed: Vec<String> = m
    .typed_filter_metadata
    .iter()
    .map(|(k, v)| format!("{k}={}:{:?}", v.type_url, String::from_utf8_lossy(&v.value)))
    .collect();
  typed.sort();
  format!("[{}] typed [{}]", fields.join(", "), typed.join(", "))
}

fn masked(key: &str, value: &str) -> String {
  if key == "x-request-id" {
    masked_request_id(value)
  } else {
    value.to_string()
  }
}

fn sorted<'a>(map: impl Iterator<Item = (&'a String, &'a String)>, prefix: &str) -> Vec<String> {
  let mut lines: Vec<String> = map
    .map(|(k, v)| format!("{prefix}{k}: {}", masked(k, v)))
    .collect();
  lines.sort();
  lines
}

/// Describes the framed `CheckRequest` and picks the answer.
pub(crate) fn check(framed: &[u8]) -> (String, Answer) {
  let Ok(c) = auth::CheckRequest::decode(framed.get(5 ..).unwrap_or_default()) else {
    return (format!("undecodable {framed:?}"), Answer::Status(3));
  };
  let a = c.attributes.unwrap_or_default();
  let mut lines = Vec::new();
  for (name, peer) in [("source", &a.source), ("destination", &a.destination)] {
    lines.push(match peer {
      Some(p) => format!(
        "{name} {} principal={} service={} certificate={} labels=[{}]",
        address(&p.address),
        p.principal,
        p.service,
        p.certificate,
        sorted(p.labels.iter(), "").join(", ")
      ),
      None => format!("{name} none"),
    });
  }
  let request = a.request.unwrap_or_default();
  lines.push(format!(
    "time {}",
    if request.time.is_some() {
      "set"
    } else {
      "none"
    }
  ));
  let http = request.http.unwrap_or_default();
  lines.push(format!(
    "http id={} method={} path={} host={} scheme={} query={} fragment={} size={} protocol={}",
    if http.id.is_empty() { "none" } else { "set" },
    http.method,
    http.path,
    http.host,
    http.scheme,
    http.query,
    http.fragment,
    http.size,
    http.protocol
  ));
  lines.extend(sorted(http.headers.iter(), "header "));
  for h in http.header_map.iter().flat_map(|m| &m.headers) {
    let v = if h.raw_value.is_empty() {
      h.value.clone()
    } else {
      String::from_utf8_lossy(&h.raw_value).into_owned()
    };
    lines.push(format!("header_map {}: {}", h.key, masked(&h.key, &v)));
  }
  lines.push(format!(
    "body {:?} raw_body {:?}",
    http.body,
    String::from_utf8_lossy(&http.raw_body)
  ));
  lines.extend(sorted(a.context_extensions.iter(), "context_extension "));
  lines.push(format!(
    "metadata_context {}",
    metadata(&a.metadata_context)
  ));
  lines.push(format!(
    "route_metadata_context {}",
    metadata(&a.route_metadata_context)
  ));
  lines.push(format!(
    "tls_session {}",
    a.tls_session
      .map_or("none".to_string(), |t| format!("sni={}", t.sni))
  ));
  let has = |s: &str| http.path.contains(s);
  let flaky = crate::flaky(&http.path, &http.id);
  let number = |prefix: char| {
    flaky
      .as_deref()
      .and_then(|how| how.strip_prefix(prefix)?.parse::<u32>().ok())
  };
  let answer = if let Some(status) = number('g') {
    Answer::Status(status)
  } else if let Some(status) = number('h') {
    Answer::Http(status as u16)
  } else if flaky.as_deref() == Some("drop") {
    Answer::Reset
  } else if flaky.as_deref() == Some("wait") {
    Answer::Never
  } else if has("late-reset") {
    Answer::LateReset
  } else if has("reset") {
    Answer::Reset
  } else if has("fail") {
    Answer::Status(14)
  } else if has("http503") {
    Answer::Http(503)
  } else if has("bad-header") {
    Answer::Message(ok(|o| o.headers = vec![set("x-authz-up", "a\nb")]).encode_to_vec())
  } else if has("bad") {
    Answer::Message(vec![0xff, 0xff])
  } else if has("slow") {
    Answer::Late(
      std::time::Duration::from_secs(1),
      response(&http.path).encode_to_vec(),
    )
  } else {
    Answer::Message(response(&http.path).encode_to_vec())
  };
  (lines.join("\r\n"), answer)
}

fn header(k: &str, v: &str) -> Option<HeaderValue> {
  Some(with(|h: &mut HeaderValue| {
    h.key = k.to_string();
    h.value = v.to_string();
  }))
}

fn set(k: &str, v: &str) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| o.header = header(k, v))
}

fn action(k: &str, v: &str, action: i32) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| {
    o.header = header(k, v);
    o.append_action = action;
  })
}

fn strings(fields: &[(&str, &str)]) -> Option<Struct> {
  Some(with(|s: &mut Struct| {
    for (k, v) in fields {
      s.fields.insert(
        k.to_string(),
        with(|x: &mut Value| x.kind = Some(Kind::StringValue(v.to_string()))),
      );
    }
  }))
}

fn status(code: i32) -> Option<Status> {
  Some(with(|s: &mut Status| s.code = code))
}

fn http_status(code: i32) -> Option<HttpStatus> {
  Some(with(|s: &mut HttpStatus| s.code = code))
}

fn ok(f: impl FnOnce(&mut auth::OkHttpResponse)) -> auth::CheckResponse {
  use auth::check_response::HttpResponse;
  with(|r: &mut auth::CheckResponse| r.http_response = Some(HttpResponse::OkResponse(with(f))))
}

fn response(path: &str) -> auth::CheckResponse {
  use auth::check_response::HttpResponse;
  let has = |s: &str| path.contains(s);
  if has("plain-deny") {
    with(|r: &mut auth::CheckResponse| r.status = status(7))
  } else if has("deny") {
    with(|r: &mut auth::CheckResponse| {
      r.status = status(7);
      r.http_response = Some(HttpResponse::DeniedResponse(with(
        |d: &mut auth::DeniedHttpResponse| {
          d.status = http_status(401);
          d.headers = vec![set("x-authz-reason", "denied"), set("x-authz-more", "m")];
          d.body = "not allowed".to_string();
        },
      )));
      r.dynamic_metadata = strings(&[("x-authz-meta", "d")]);
    })
  } else if has("error") {
    with(|r: &mut auth::CheckResponse| {
      r.status = status(13);
      r.http_response = Some(HttpResponse::ErrorResponse(with(
        |e: &mut auth::DeniedHttpResponse| {
          e.status = http_status(502);
          e.headers = vec![set("x-authz-reason", "error")];
          e.body = "down".to_string();
        },
      )));
    })
  } else if has("query") {
    ok(|o| {
      o.query_parameters_to_set = ["q", "new"]
        .iter()
        .map(|k| {
          with(|q: &mut QueryParameter| {
            q.key = k.to_string();
            q.value = "2".to_string();
          })
        })
        .collect();
      o.query_parameters_to_remove = vec!["r".to_string()];
    })
  } else if has("invalid-append") {
    ok(|o| {
      o.response_headers_to_add = vec![
        action("x-r-bad", "1", 99),
        action(
          "x-r-add",
          "1",
          HeaderAppendAction::AppendIfExistsOrAdd as i32,
        ),
      ];
    })
  } else {
    with(|r: &mut auth::CheckResponse| {
      r.status = status(0);
      r.http_response = ok(|o| {
        o.headers = vec![set("x-authz-up", "up"), set("x-authz-set", "s")];
        o.headers_to_remove = vec!["x-strip".to_string()];
        o.response_headers_to_add = vec![
          action(
            "x-r-add",
            "1",
            HeaderAppendAction::AppendIfExistsOrAdd as i32,
          ),
          action(
            "x-r-set",
            "1",
            HeaderAppendAction::OverwriteIfExistsOrAdd as i32,
          ),
          action("x-backend", "2", HeaderAppendAction::AddIfAbsent as i32),
          action(
            "x-backend",
            "3",
            HeaderAppendAction::OverwriteIfExists as i32,
          ),
          action("x-r-absent", "1", HeaderAppendAction::AddIfAbsent as i32),
        ];
      })
      .http_response;
      r.dynamic_metadata = strings(&[("x-authz-meta", "outer")]);
    })
  }
}
