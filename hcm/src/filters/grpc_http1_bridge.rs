//! Envoy's gRPC HTTP/1.1 bridge filter (`envoy.filters.http.grpc_http1_bridge`): lets an
//! HTTP/1.1 client that cannot read trailers call a gRPC service, by buffering the response and
//! moving its `grpc-status` and `grpc-message` into the response headers. With
//! `upgrade_protobuf_to_grpc`, a request of `application/x-protobuf` is framed as one gRPC
//! message, and the response's first frame header is taken off again.

use crate::filter::{
  BodyKind,
  DataStatus,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use envoy_types::pb::envoy::extensions::filters::http::grpc_http1_bridge::v3::Config;
use prost::Message;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.grpc_http1_bridge.v3.Config";

/// The size of a gRPC frame's header: a flags byte and the message's length.
const FRAME_HEADER: usize = 5;

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = Config::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory {
    upgrade_protobuf: c.upgrade_protobuf_to_grpc,
    ignore_query_parameters: c.ignore_query_parameters,
  }))
}

#[derive(Clone, Copy)]
struct Factory {
  upgrade_protobuf: bool,
  ignore_query_parameters: bool,
}

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: *self,
      bridging: false,
      framing: false,
      buffering: false,
    })
  }
}

struct Filter {
  config: Factory,
  /// The request is gRPC over HTTP/1.
  bridging: bool,
  /// The request was upgraded from protobuf: its body is to be framed, and the response's first
  /// frame header taken off.
  framing: bool,
  /// The request's body is being buffered to be framed whole.
  buffering: bool,
}

/// `Grpc::Common::hasGrpcContentType`: `application/grpc`, or it and a `+` suffix.
fn is_grpc(content_type: &[u8]) -> bool {
  content_type
    .strip_prefix(b"application/grpc")
    .is_some_and(|rest| rest.is_empty() || rest[0] == b'+')
}

/// `Grpc::Common::prependGrpcFrameHeader`.
fn frame(body: &mut Vec<u8>) {
  let mut header = vec![0];
  header.extend_from_slice(&(body.len() as u32).to_be_bytes());
  body.splice(0 .. 0, header);
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let http2 = cb.stream_info().is_some_and(|i| i.http2);
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    let path = h.contains(b":path");
    let protobuf = path && h.get(b"content-type") == Some(b"application/x-protobuf".as_slice());
    let mut clear_route_cache = false;
    if self.config.upgrade_protobuf && protobuf {
      self.framing = true;
      h.set_in_place(b"content-type", b"application/grpc");
      h.remove(b"content-length");
      clear_route_cache = true;
    }
    let grpc = path && h.get(b"content-type").is_some_and(is_grpc);
    self.bridging = !http2 && grpc;
    if self.bridging {
      h.set_in_place(b"te", b"trailers");
      if self.config.ignore_query_parameters {
        let stripped = h
          .get(b":path")
          .and_then(|p| Some(p[.. p.iter().position(|b| *b == b'?')?].to_vec()));
        if let Some(path) = stripped {
          h.set_in_place(b":path", &path);
        }
      }
    }
    if clear_route_cache {
      cb.clear_route_cache();
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if !self.bridging || !self.framing {
      return DataStatus::Continue;
    }
    if end_stream && !self.buffering {
      // The whole body is here: it is framed as it is.
      if let Some(body) = cb.body_mut(BodyKind::ReceivedRequest) {
        frame(body);
      }
      return DataStatus::Continue;
    }
    if end_stream {
      let mut received = cb
        .body_mut(BodyKind::ReceivedRequest)
        .map(std::mem::take)
        .unwrap_or_default();
      if let Some(buffered) = cb.body_mut(BodyKind::BufferedRequest) {
        buffered.append(&mut received);
        frame(buffered);
      }
      return DataStatus::Continue;
    }
    self.buffering = true;
    DataStatus::StopIterationAndBuffer
  }

  fn on_response_headers(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if !self.bridging || end_stream {
      return HeadersStatus::Continue;
    }
    HeadersStatus::StopIteration
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if !self.bridging || end_stream {
      return DataStatus::Continue;
    }
    if self.framing {
      if let Some(body) = cb.body_mut(BodyKind::ReceivedResponse) {
        body.drain(.. FRAME_HEADER.min(body.len()));
      }
      self.framing = false;
    }
    DataStatus::StopIterationAndBuffer
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if !self.bridging {
      return TrailersStatus::Continue;
    }
    let (status, message) = match cb.headers(HeaderKind::ResponseTrailers) {
      Some(t) => (
        t.get(b"grpc-status").map(<[u8]>::to_vec),
        t.get(b"grpc-message").map(<[u8]>::to_vec),
      ),
      None => (None, None),
    };
    let length = cb.body(BodyKind::BufferedResponse).map_or(0, <[u8]>::len);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return TrailersStatus::Continue;
    };
    if let Some(status) = status {
      let ok = std::str::from_utf8(&status)
        .ok()
        .and_then(crate::cel::program::simple_atou)
        == Some(0);
      if !ok {
        h.set_in_place(b":status", b"503");
      }
      h.set_in_place(b"grpc-status", &status);
    }
    if let Some(message) = message {
      h.set_in_place(b"grpc-message", &message);
    }
    // The whole response is buffered, so its length is known for an HTTP/1.1 client, which the
    // trailers then never reach.
    h.set_in_place(b"content-length", length.to_string().as_bytes());
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
