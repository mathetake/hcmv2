//! Envoy's gRPC-Web filter (`envoy.filters.http.grpc_web`): turns gRPC-Web requests into gRPC
//! ones, decoding base64 text, and their responses back, the trailers going into the body as a
//! last frame. A response that is not gRPC becomes headers whose `grpc-message` is its body. The
//! statuses of the responses are counted in the stats of the route's cluster.

use crate::filter::{
  BodyKind,
  DataStatus,
  FilterCallbacks,
  GrpcStat,
  GrpcStatNames,
  HeaderKind,
  HeaderMap,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  TrailersStatus,
};
use crate::filter_chain::{http_to_grpc_status, percent_encode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use envoy_types::pb::envoy::extensions::filters::http::grpc_web::v3::GrpcWeb;
use prost::Message;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb";

const GRPC_WEB: &[u8] = b"application/grpc-web";
const GRPC_WEB_PROTO: &[u8] = b"application/grpc-web+proto";
const GRPC_WEB_TEXT: &[u8] = b"application/grpc-web-text";
const GRPC_WEB_TEXT_PROTO: &[u8] = b"application/grpc-web-text+proto";
/// How much of a response that is not gRPC goes into its `grpc-message`.
const MAX_MESSAGE: usize = 16384;
const TRAILERS_FRAME: u8 = 0x80;
const BAD_BASE64: &[u8] = b"Bad gRPC-web request, invalid base64 data.";

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  GrpcWeb::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory))
}

struct Factory;

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::<Filter>::default()
  }
}

#[derive(Default)]
struct Filter {
  grpc_web: bool,
  text_request: bool,
  text_response: bool,
  /// The request's base64 text short of a whole quantum.
  pending: Vec<u8>,
  /// The response is not gRPC, so its body is held for the `grpc-message`.
  transform: bool,
  frames: Frames,
  /// What names the stats of the request, if its path names a service and a method and its
  /// route a cluster.
  names: Option<std::sync::Arc<GrpcStatNames>>,
}

fn is_text(v: &[u8]) -> bool {
  v == GRPC_WEB_TEXT || v == GRPC_WEB_TEXT_PROTO
}

fn status(h: &HeaderMap) -> u32 {
  h.get(b":status")
    .and_then(|s| std::str::from_utf8(s).ok()?.parse().ok())
    .unwrap_or(0)
}

/// `Grpc::Common::isGrpcResponseHeaders`.
/// `Grpc::Common::isGrpcResponseHeaders`.
pub(crate) fn is_grpc_response(h: &HeaderMap, end_stream: bool) -> bool {
  if end_stream {
    return h.contains(b"grpc-status");
  }
  status(h) == 200
    && h
      .get(b"content-type")
      .and_then(|ct| ct.strip_prefix(b"application/grpc"))
      .is_some_and(|rest| rest.is_empty() || rest[0] == b'+')
}

/// `isProtoEncodedGrpcWebResponseHeaders`.
fn is_grpc_web_response(h: &HeaderMap) -> bool {
  let Some(ct) = h.get(b"content-type").filter(|_| status(h) == 200) else {
    return false;
  };
  let mut ct = ct.split(|&b| b == b';').next().unwrap_or_default();
  while let [rest @ .., b' ' | b'\t' | b'\x0b' | b'\x0c' | b'\n' | b'\r'] = ct {
    ct = rest;
  }
  ct.eq_ignore_ascii_case(GRPC_WEB_PROTO) || ct.eq_ignore_ascii_case(GRPC_WEB)
}

fn bad_request(cb: &mut dyn FilterCallbacks, details: &str) {
  cb.send_local_reply(LocalReply {
    status: 400,
    body: BAD_BASE64.to_vec(),
    details: details.to_string(),
    ..Default::default()
  });
}

impl Filter {
  /// Charges the `grpc-status` of the response's headers or trailers, if they have one, to the
  /// gRPC-Web stats of the cluster.
  fn charge(&self, cb: &mut dyn FilterCallbacks, kind: HeaderKind) {
    let Some(names) = &self.names else {
      return;
    };
    let status = cb.headers(kind).and_then(|h| h.get(b"grpc-status"));
    if let Some(status) = status.map(<[u8]>::to_vec) {
      cb.charge_cluster_grpc_stat(names, true, GrpcStat::Status(status));
    }
  }

  /// Gives the held response headers the `grpc-message` made of the body, up to its limit, and
  /// the `grpc-status` of their `:status`, dropping the body.
  fn set_message(&mut self, cb: &mut dyn FilterCallbacks, chunk: bool) {
    self.transform = false;
    let mut message = cb
      .body_mut(BodyKind::BufferedResponse)
      .map(std::mem::take)
      .unwrap_or_default();
    if chunk {
      if let Some(b) = cb.body_mut(BodyKind::ReceivedResponse) {
        message.append(b);
      }
    }
    message.truncate(MAX_MESSAGE);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return;
    };
    let grpc_status = http_to_grpc_status(status(h)).to_string();
    h.set_in_place(b"grpc-message", &percent_encode(&message));
    h.set_in_place(b"grpc-status", grpc_status.as_bytes());
    h.set_in_place(b"content-length", b"0");
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    let Some(ct) = h.get(b"content-type").filter(|_| h.contains(b":path")) else {
      return HeadersStatus::Continue;
    };
    if !(ct == GRPC_WEB || ct == GRPC_WEB_PROTO || is_text(ct)) {
      return HeadersStatus::Continue;
    }
    self.grpc_web = true;
    self.text_request = is_text(ct);
    h.remove(b"content-length");
    h.set_in_place(b"content-type", b"application/grpc");
    self.text_response = h.get(b"accept").is_some_and(is_text);
    h.set_in_place(b"te", b"trailers");
    if !h.contains(b"grpc-accept-encoding") {
      h.set_in_place(b"grpc-accept-encoding", b"identity");
    }
    let method = h
      .get(b":path")
      .and_then(super::grpc_stats::service_and_method)
      .map(|(service, method)| (service.to_vec(), method.to_vec()));
    if let (Some(method), Some(cluster)) = (method, cb.cluster_name()) {
      self.names = Some(std::sync::Arc::new(GrpcStatNames {
        cluster: cluster.to_string(),
        method: Some(method),
        configured: false,
      }));
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if !self.text_request {
      return DataStatus::Continue;
    }
    let Some(body) = cb.body_mut(BodyKind::ReceivedRequest) else {
      return DataStatus::Continue;
    };
    let available = body.len() + self.pending.len();
    if end_stream {
      if available == 0 {
        return DataStatus::Continue;
      }
      if !available.is_multiple_of(4) {
        bad_request(cb, "grpc_base_64_decode_failed_bad_size");
        return DataStatus::StopIterationNoBuffer;
      }
    } else if available < 4 {
      self.pending.append(body);
      return DataStatus::StopIterationNoBuffer;
    }
    let needed = available / 4 * 4 - self.pending.len();
    self.pending.extend(body.drain(.. needed));
    match STANDARD.decode(&self.pending) {
      Ok(decoded) => {
        self.pending = std::mem::replace(body, decoded);
        DataStatus::Continue
      },
      Err(_) => {
        bad_request(cb, "grpc_base_64_decode_failed");
        DataStatus::StopIterationNoBuffer
      },
    }
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if !self.grpc_web {
      return HeadersStatus::Continue;
    }
    self.charge(cb, HeaderKind::ResponseHeaders);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    self.transform = !is_grpc_response(h, end_stream) && !is_grpc_web_response(h);
    h.remove(b"content-length");
    let ct = if self.text_response {
      GRPC_WEB_TEXT_PROTO
    } else {
      GRPC_WEB_PROTO
    };
    h.set_in_place(b"content-type", ct);
    if end_stream || !self.transform {
      return HeadersStatus::Continue;
    }
    HeadersStatus::StopIteration
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if !self.grpc_web {
      return DataStatus::Continue;
    }
    if self.transform {
      if end_stream {
        self.set_message(cb, true);
        return DataStatus::Continue;
      }
      if cb
        .body_mut(BodyKind::BufferedResponse)
        .is_some_and(|b| b.len() >= MAX_MESSAGE)
      {
        return DataStatus::StopIterationNoBuffer;
      }
      return DataStatus::StopIterationAndBuffer;
    }
    if !self.text_response {
      return DataStatus::Continue;
    }
    let Some(body) = cb.body_mut(BodyKind::ReceivedResponse) else {
      return DataStatus::Continue;
    };
    let (frames, drained) = self.frames.decode(body);
    if frames.is_empty() {
      body.clear();
      return DataStatus::StopIterationNoBuffer;
    }
    // Envoy's decoder leaves its input be on an error, after the frames before it.
    if drained {
      body.clear();
    }
    for frame in frames {
      body.extend_from_slice(STANDARD.encode(frame).as_bytes());
    }
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if !self.grpc_web {
      return TrailersStatus::Continue;
    }
    self.charge(cb, HeaderKind::ResponseTrailers);
    if self.transform {
      self.set_message(cb, false);
      return TrailersStatus::Continue;
    }
    let Some(trailers) = cb.headers_mut(HeaderKind::ResponseTrailers) else {
      return TrailersStatus::Continue;
    };
    let mut block = Vec::new();
    for (k, v) in trailers.iter() {
      block.extend_from_slice(k);
      block.push(b':');
      block.extend_from_slice(v);
      block.extend_from_slice(b"\r\n");
    }
    *trailers = HeaderMap::new();
    let mut frame = vec![TRAILERS_FRAME];
    frame.extend_from_slice(&(block.len() as u32).to_be_bytes());
    frame.append(&mut block);
    if self.text_response {
      frame = STANDARD.encode(frame).into_bytes();
    }
    cb.append_body(BodyKind::BufferedResponse, &frame);
    TrailersStatus::Continue
  }
}

/// `Grpc::Decoder`: splits a body into gRPC frames, keeping one cut short for the next chunk.
#[derive(Default)]
struct Frames {
  /// The frame so far, its five byte header included.
  frame: Vec<u8>,
  /// How much of the frame's data is yet to come, once its header is whole.
  remaining: usize,
}

impl Frames {
  /// The whole frames in `input`, and whether it was all taken: a frame whose flags have a bit
  /// other than compression's stops the decoding.
  fn decode(&mut self, mut input: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut frames = Vec::new();
    while let Some((&c, rest)) = input.split_first() {
      if self.frame.len() < 5 {
        if self.frame.is_empty() && c & !1 != 0 {
          return (frames, false);
        }
        self.frame.push(c);
        input = rest;
        if self.frame.len() < 5 {
          continue;
        }
        let len = u32::from_be_bytes([self.frame[1], self.frame[2], self.frame[3], self.frame[4]]);
        self.remaining = len as usize;
      } else {
        let n = self.remaining.min(input.len());
        self.frame.extend_from_slice(&input[.. n]);
        input = &input[n ..];
        self.remaining -= n;
      }
      if self.remaining == 0 {
        frames.push(std::mem::take(&mut self.frame));
      }
    }
    (frames, true)
  }
}

#[cfg(test)]
mod tests;
