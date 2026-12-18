//! The backend's gRPC external processor, on its HTTP/2 port.
//!
//! A `Process` stream gets each `ProcessingRequest` logged as text and answered as soon as it is
//! whole, picked by what the downstream path of the stream's request headers contains:
//! - for request headers: `spurious` answers response headers, `silent` and `slow` nothing (`slow`
//!   then extends the message's timeout and answers late), `fail` `grpc-status: 13`, `close`
//!   `grpc-status: 0`, `http503` 503, `reset` resets the stream, `bad` sends a message that does
//!   not decode, `immediate` an immediate response, `invalid` a header value that is not valid,
//!   `clear` a new path and a cleared route cache, `body-replace` CONTINUE_AND_REPLACE with a body,
//!   `replace` without, `metadata` dynamic metadata, `override` a mode override and `mutate` header
//!   mutations;
//! - for response headers: `resp-immediate` an immediate response, `resp-silent` nothing,
//!   `resp-fail` `grpc-status: 13`, `resp-invalid` a header value that is not valid and `mutate`
//!   header mutations;
//! - for trailers: `trailers` trailer mutations;
//! - for request bodies: `body-new` a new body with a `content-length` to match, `body-mismatch`
//!   one without, `body-empty` a cleared body, `body-silent` nothing and `body-immediate` an
//!   immediate response, as well as a new body for the body `change me`, whose path the processor
//!   may not have seen, and `stream-upper` the body in upper case with a header mutation; for
//!   response bodies, `resp-body` a new body and `resp-upper` the body in upper case;
//! - for full-duplex bodies, on paths with `duplex`: each chunk in upper case as a streamed
//!   response, in two halves for `split`, and as a body response that is not streamed for `normal`;
//!
//! and CONTINUE otherwise. A stream the client ends gets `grpc-status: 0`, 100 ms later on paths
//! with `linger`, which log whether the client reset the stream meanwhile. With `flaky-<how>-<n>`
//! in the path, the first `n` streams of a request, which share its `x-request-id`, get instead
//! `grpc-status: <s>` for `g<s>`, the HTTP status `<s>` for `h<s>` or a reset for `drop`.

use crate::masked_request_id;
use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue, HeaderValueOption};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3 as config;
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::envoy::service::ext_proc::v3::body_mutation::Mutation;
use envoy_types::pb::envoy::service::ext_proc::v3::common_response::ResponseStatus;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response;
use envoy_types::pb::envoy::service::ext_proc::v3::{
  BodyMutation,
  BodyResponse,
  CommonResponse,
  GrpcStatus,
  HeaderMutation,
  HeadersResponse,
  ImmediateResponse,
  ProcessingRequest,
  ProcessingResponse,
  StreamedBodyResponse,
  TrailersResponse,
};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Duration, Struct, Value};
use prost::Message;

pub(crate) const PROCESS: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";

pub(crate) enum Action {
  /// A message, after the response headers when they have not gone yet.
  Message(Vec<u8>),
  /// `grpc-status` with this code and message: trailers, or trailers only before any message.
  Close(u32, &'static str),
  Http(u16),
  Reset,
  /// Waits this long, with all sent so far flushed.
  Wait(std::time::Duration),
}

#[derive(Default)]
pub(crate) struct Session {
  buf: Vec<u8>,
  path: String,
  /// What the stream gets for its request headers instead of an answer, on a flaky path.
  flaky: Option<String>,
}

fn with<T: Default>(f: impl FnOnce(&mut T)) -> T {
  let mut t = T::default();
  f(&mut t);
  t
}

fn set(key: &str, value: &str) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| {
    o.header = Some(with(|h: &mut HeaderValue| {
      h.key = key.to_string();
      h.raw_value = value.as_bytes().to_vec();
    }));
  })
}

fn mutation(sets: Vec<HeaderValueOption>, removes: &[&str]) -> Option<HeaderMutation> {
  Some(with(|m: &mut HeaderMutation| {
    m.set_headers = sets;
    m.remove_headers = removes.iter().map(|r| r.to_string()).collect();
  }))
}

fn common(f: impl FnOnce(&mut CommonResponse)) -> Option<CommonResponse> {
  Some(with(f))
}

fn new_body(body: &str) -> Option<BodyMutation> {
  let body = body.as_bytes().to_vec();
  Some(with(|m: &mut BodyMutation| {
    m.mutation = Some(Mutation::Body(body))
  }))
}

fn headers_response(response: Option<CommonResponse>) -> HeadersResponse {
  with(|h: &mut HeadersResponse| h.response = response)
}

fn message(f: impl FnOnce(&mut ProcessingResponse)) -> Action {
  Action::Message(with(f).encode_to_vec())
}

/// The streamed responses to a full-duplex chunk: in upper case, in two halves when `split`.
fn duplex(body: &[u8], end_of_stream: bool, split: bool, request: bool) -> Vec<Action> {
  let upper = body.to_ascii_uppercase();
  let parts = if split {
    let (a, b) = upper.split_at(upper.len() / 2);
    vec![(a.to_vec(), false), (b.to_vec(), end_of_stream)]
  } else {
    vec![(upper, end_of_stream)]
  };
  parts
    .into_iter()
    .map(|(body, eos)| {
      let streamed = with(|r: &mut StreamedBodyResponse| {
        r.body = body;
        r.end_of_stream = eos;
      });
      let mutation =
        with(|m: &mut BodyMutation| m.mutation = Some(Mutation::StreamedResponse(streamed)));
      let b =
        with(|b: &mut BodyResponse| b.response = common(|c| c.body_mutation = Some(mutation)));
      message(|m| {
        m.response = Some(
          if request {
            Response::RequestBody(b)
          } else {
            Response::ResponseBody(b)
          },
        )
      })
    })
    .collect()
}

fn immediate(code: i32, grpc: bool) -> Action {
  message(|m| {
    m.response = Some(Response::ImmediateResponse(with(
      |i: &mut ImmediateResponse| {
        i.status = Some(with(|s: &mut HttpStatus| s.code = code));
        i.headers = mutation(
          vec![
            set("x-ep", "deny"),
            set("x-ep-app", "1"),
            set("x-ep-value-only", ""),
          ],
          &["x-not-there"],
        );
        i.body = b"denied by ep".to_vec();
        i.grpc_status = grpc.then(|| with(|g: &mut GrpcStatus| g.status = 7));
        i.details = "ep said\tno".to_string();
      },
    )))
  })
}

fn header_lines(map: &Option<HeaderMap>, prefix: &str) -> Vec<String> {
  map
    .iter()
    .flat_map(|m| &m.headers)
    .map(|h| {
      let raw = String::from_utf8_lossy(&h.raw_value);
      let value = match h.key.as_str() {
        "x-request-id" => masked_request_id(&raw),
        "x-envoy-upstream-service-time" => "*".to_string(),
        _ => raw.to_string(),
      };
      let extra = if h.value.is_empty() {
        String::new()
      } else {
        format!(" (value {:?})", h.value)
      };
      format!("{prefix}{}: {value}{extra}", h.key)
    })
    .collect()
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
    Some(_) => "other".to_string(),
    None => "none".to_string(),
  }
}

fn structure(s: &Struct) -> String {
  let mut fields: Vec<String> = s
    .fields
    .iter()
    .map(|(k, v)| format!("{k}={}", value(v)))
    .collect();
  fields.sort();
  format!("{{{}}}", fields.join(", "))
}

/// The request as lines: its kind and end of stream, the headers, then the rest.
fn describe(r: &ProcessingRequest) -> Vec<String> {
  let mut lines = match &r.request {
    Some(Request::RequestHeaders(h)) | Some(Request::ResponseHeaders(h)) => {
      let kind = if matches!(r.request, Some(Request::RequestHeaders(_))) {
        "request_headers"
      } else {
        "response_headers"
      };
      let mut lines = vec![format!(
        "ext_proc {kind} eos={} attributes={}",
        h.end_of_stream,
        h.attributes.len()
      )];
      lines.extend(header_lines(&h.headers, ""));
      lines
    },
    Some(Request::RequestTrailers(t)) | Some(Request::ResponseTrailers(t)) => {
      let kind = if matches!(r.request, Some(Request::RequestTrailers(_))) {
        "request_trailers"
      } else {
        "response_trailers"
      };
      let mut lines = vec![format!("ext_proc {kind}")];
      lines.extend(header_lines(&t.trailers, ""));
      lines
    },
    Some(Request::RequestBody(b)) | Some(Request::ResponseBody(b)) => vec![format!(
      "ext_proc body eos={} {:?}",
      b.end_of_stream,
      String::from_utf8_lossy(&b.body)
    )],
    Some(_) => vec!["ext_proc unknown request".to_string()],
    None => vec!["ext_proc no request".to_string()],
  };
  if let Some(m) = &r.metadata_context {
    let mut fields: Vec<String> = m
      .filter_metadata
      .iter()
      .map(|(k, v)| format!("{k}={}", structure(v)))
      .collect();
    fields.sort();
    let mut typed: Vec<String> = m
      .typed_filter_metadata
      .iter()
      .map(|(k, v)| format!("{k}={}", v.type_url))
      .collect();
    typed.sort();
    lines.push(format!(
      "metadata [{}] typed [{}]",
      fields.join(", "),
      typed.join(", ")
    ));
  }
  let mut attributes: Vec<String> = r
    .attributes
    .iter()
    .map(|(k, v)| format!("{k}={}", structure(v)))
    .collect();
  attributes.sort();
  lines.push(format!(
    "attributes [{}] observability={}",
    attributes.join(", "),
    r.observability_mode
  ));
  if let Some(p) = &r.protocol_config {
    lines.push(format!(
      "protocol_config request_body={} response_body={} without_waiting={}",
      p.request_body_mode, p.response_body_mode, p.send_body_without_waiting_for_header_response
    ));
  }
  lines
}

impl Session {
  /// The stream's close waits a while after its client ends it.
  pub(crate) fn lingers(&self) -> bool {
    self.path.contains("linger")
  }

  /// Takes what the client sent: for each whole message, its description and the answers.
  pub(crate) fn feed(&mut self, data: &[u8]) -> Vec<(String, Vec<Action>)> {
    self.buf.extend_from_slice(data);
    let mut out = Vec::new();
    while self.buf.len() >= 5 {
      let len = u32::from_be_bytes(self.buf[1 .. 5].try_into().unwrap()) as usize;
      if self.buf.len() < 5 + len {
        break;
      }
      let framed: Vec<u8> = self.buf.drain(.. 5 + len).collect();
      let Ok(r) = ProcessingRequest::decode(&framed[5 ..]) else {
        out.push((
          format!("ext_proc undecodable {framed:?}"),
          vec![Action::Close(3, "")],
        ));
        continue;
      };
      if let Some(Request::RequestHeaders(h)) = &r.request {
        if self.path.is_empty() {
          let header = |name: &str| {
            h.headers
              .iter()
              .flat_map(|m| &m.headers)
              .find(|h| h.key == name)
              .map(|h| String::from_utf8_lossy(&h.raw_value).to_string())
              .unwrap_or_default()
          };
          self.path = header(":path");
          self.flaky = crate::flaky(&self.path, &header("x-request-id"));
        }
      }
      out.push((describe(&r).join("\r\n"), self.answer(&r)));
    }
    out
  }

  fn answer(&self, r: &ProcessingRequest) -> Vec<Action> {
    let p = self.path.as_str();
    let has = |s: &str| p.contains(s);
    match &r.request {
      Some(Request::RequestHeaders(_)) => {
        if let Some(how) = self.flaky.as_deref() {
          let number = |prefix: char| how.strip_prefix(prefix)?.parse::<u32>().ok();
          if let Some(status) = number('g') {
            return vec![Action::Close(status, "flaky")];
          }
          if let Some(status) = number('h') {
            return vec![Action::Http(status as u16)];
          }
          if how == "drop" {
            return vec![Action::Reset];
          }
        }
        if has("spurious") {
          return vec![message(|m| {
            m.response = Some(Response::ResponseHeaders(headers_response(None)))
          })];
        }
        if has("slow") {
          return vec![
            message(|m| {
              m.override_message_timeout = Some(with(|d: &mut Duration| d.nanos = 800_000_000))
            }),
            Action::Wait(std::time::Duration::from_millis(500)),
            message(|m| m.response = Some(Response::RequestHeaders(headers_response(None)))),
          ];
        }
        if has("silent") && !has("resp-silent") {
          return Vec::new();
        }
        if has("fail") && !has("resp-fail") {
          return vec![Action::Close(13, "boom")];
        }
        if has("close") {
          return vec![Action::Close(0, "")];
        }
        if has("http503") {
          return vec![Action::Http(503)];
        }
        if has("reset") {
          return vec![Action::Reset];
        }
        if has("bad") {
          return vec![Action::Message(vec![0xff, 0xff, 0xff])];
        }
        if has("immediate") && !has("resp-immediate") {
          return vec![immediate(403, has("grpc"))];
        }
        let response = if has("invalid") && !has("resp-invalid") {
          common(|c| c.header_mutation = mutation(vec![set("x-ep-bad", "a\nb")], &[]))
        } else if has("clear") {
          common(|c| {
            c.header_mutation = mutation(vec![set(":path", "/ep/cleared")], &[]);
            c.clear_route_cache = true;
          })
        } else if has("body-replace") {
          common(|c| {
            c.status = ResponseStatus::ContinueAndReplace as i32;
            c.header_mutation = mutation(vec![set(":method", "POST")], &[]);
            c.body_mutation = new_body("a new body");
          })
        } else if has("replace") {
          common(|c| {
            c.status = ResponseStatus::ContinueAndReplace as i32;
            c.header_mutation =
              mutation(vec![set("x-ep-replaced", "1"), set(":method", "PUT")], &[]);
          })
        } else if has("mutate") {
          common(|c| {
            c.header_mutation = mutation(
              vec![
                set("x-ep-set", "1"),
                set("x-in", "replaced"),
                set("x-ep-app", "a"),
                set("x-ep-value-only", ""),
                set(":authority", "other.example.com"),
                set("x-envoy-ep", "1"),
              ],
              &["x-remove-me", ":path", "x-envoy-original-path"],
            );
          })
        } else {
          None
        };
        vec![message(|m| {
          m.response = Some(Response::RequestHeaders(headers_response(response)));
          if has("metadata") {
            m.dynamic_metadata = Some(with(|s: &mut Struct| {
              for ns in ["ep", "ignored"] {
                s.fields.insert(
                  ns.to_string(),
                  with(|v: &mut Value| {
                    v.kind = Some(Kind::StructValue(with(|f: &mut Struct| {
                      f.fields.insert(
                        "k".to_string(),
                        with(|v: &mut Value| v.kind = Some(Kind::StringValue("v".to_string()))),
                      );
                    })))
                  }),
                );
              }
            }));
          }
          if has("override") {
            m.mode_override = Some(with(|o: &mut config::ProcessingMode| {
              o.response_header_mode = config::processing_mode::HeaderSendMode::Skip as i32;
              o.response_trailer_mode = config::processing_mode::HeaderSendMode::Send as i32;
            }));
          }
        })]
      },
      Some(Request::ResponseHeaders(_)) => {
        if has("resp-immediate") {
          return vec![immediate(502, false)];
        }
        if has("resp-silent") {
          return Vec::new();
        }
        if has("resp-fail") {
          return vec![Action::Close(13, "late")];
        }
        let response = if has("resp-invalid") {
          common(|c| c.header_mutation = mutation(vec![set("x-ep-bad", "a\rb")], &[]))
        } else if has("mutate") {
          common(|c| {
            c.header_mutation = mutation(
              vec![set("x-ep-resp", "1"), set(":status", "201")],
              &["x-backend"],
            );
          })
        } else {
          None
        };
        vec![message(|m| {
          m.response = Some(Response::ResponseHeaders(headers_response(response)))
        })]
      },
      Some(Request::RequestTrailers(_)) | Some(Request::ResponseTrailers(_)) => {
        let header_mutation = if has("trailers") {
          mutation(vec![set("x-t", "2"), set("x-ep-t", "1")], &["x-gone"])
        } else {
          None
        };
        let t = with(|t: &mut TrailersResponse| t.header_mutation = header_mutation);
        vec![message(|m| {
          m.response = Some(
            if matches!(r.request, Some(Request::RequestTrailers(_))) {
              Response::RequestTrailers(t)
            } else {
              Response::ResponseTrailers(t)
            },
          )
        })]
      },
      Some(Request::RequestBody(b)) => {
        if has("body-silent") {
          return Vec::new();
        }
        if has("body-immediate") {
          return vec![immediate(403, false)];
        }
        if has("duplex") && !has("normal") {
          return duplex(&b.body, b.end_of_stream, has("split"), true);
        }
        let response = if b.body == b"change me" {
          common(|c| c.body_mutation = new_body("changed unseen"))
        } else if has("body-new") {
          common(|c| {
            c.header_mutation =
              mutation(vec![set("content-length", "8"), set("x-ep-body", "1")], &[]);
            c.body_mutation = new_body("mutated!");
          })
        } else if has("stream-upper") {
          common(|c| {
            c.header_mutation = mutation(vec![set("x-ep-ignored", "1")], &[]);
            c.body_mutation = new_body(&String::from_utf8_lossy(&b.body).to_uppercase());
          })
        } else if has("body-mismatch") {
          common(|c| c.body_mutation = new_body("too long for it"))
        } else if has("body-empty") {
          common(|c| {
            c.header_mutation = mutation(vec![set("content-length", "0")], &[]);
            c.body_mutation = Some(with(|m: &mut BodyMutation| {
              m.mutation = Some(Mutation::ClearBody(true))
            }));
          })
        } else {
          None
        };
        let b = with(|b: &mut BodyResponse| b.response = response);
        vec![message(|m| m.response = Some(Response::RequestBody(b)))]
      },
      Some(Request::ResponseBody(b)) => {
        if has("duplex") {
          return duplex(&b.body, b.end_of_stream, false, false);
        }
        let response = if has("resp-upper") {
          common(|c| c.body_mutation = new_body(&String::from_utf8_lossy(&b.body).to_uppercase()))
        } else if has("resp-body") {
          common(|c| {
            c.header_mutation = mutation(
              vec![set("content-length", "12"), set("x-ep-rbody", "1")],
              &[],
            );
            c.body_mutation = new_body("new response");
          })
        } else {
          None
        };
        let b = with(|b: &mut BodyResponse| b.response = response);
        vec![message(|m| m.response = Some(Response::ResponseBody(b)))]
      },
      _ => vec![Action::Close(12, "unexpected")],
    }
  }
}
