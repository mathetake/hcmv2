//! The upstream codec of a try: HTTP/1.1, or HTTP/2 when the cluster asks for it.

use super::http1::{ClientEvent, Http1Client};
use super::http2::{Http2Client, Http2Session, Http2Settings};
use crate::body::Body;
use crate::headers::HeaderMap;

pub enum UpstreamCodec {
  Http1(Http1Client),
  Http2(Box<Http2Client>),
}

impl Default for UpstreamCodec {
  fn default() -> Self {
    UpstreamCodec::Http1(Http1Client::default())
  }
}

impl UpstreamCodec {
  pub fn http2(settings: &Http2Settings) -> Self {
    UpstreamCodec::Http2(Box::new(Http2Client::new(settings)))
  }

  pub fn is_http2(&self) -> bool {
    matches!(self, UpstreamCodec::Http2(_))
  }

  #[cfg(test)]
  pub fn set_enable_trailers(&mut self, enabled: bool) {
    if let UpstreamCodec::Http1(c) = self {
      c.set_enable_trailers(enabled);
    }
  }

  pub fn set_websocket_nonce(&mut self, nonce: [u64; 2]) {
    if let UpstreamCodec::Http1(c) = self {
      c.set_websocket_nonce(nonce);
    }
  }

  pub fn encode_request_headers(
    &mut self,
    headers: &HeaderMap,
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    match self {
      UpstreamCodec::Http1(c) => c.encode_request_headers(headers, end_stream, out),
      UpstreamCodec::Http2(c) => c.encode_request_headers(headers, end_stream, out),
    }
  }

  /// A TCP tunnel's head; tunnels are not HTTP, so they always have an HTTP/1 codec.
  pub fn encode_tunnel(&mut self, head: &[u8], out: &mut Vec<u8>) {
    if let UpstreamCodec::Http1(c) = self {
      c.encode_tunnel(head, out);
    }
  }

  pub fn encode_request_data(&mut self, data: &[u8], end_stream: bool, out: &mut Vec<u8>) {
    match self {
      UpstreamCodec::Http1(c) => c.encode_request_data(data, end_stream, out),
      UpstreamCodec::Http2(c) => c.encode_request_data(data, end_stream, out),
    }
  }

  /// Whether the request body goes out as HTTP/1 chunks, whose framing can be written around the
  /// data without copying it.
  pub fn request_chunked(&self) -> bool {
    matches!(self, UpstreamCodec::Http1(c) if c.request_chunked())
  }

  /// Encodes a request body piece without a copy of it: what goes before it into `out`, and after
  /// it into `tail`. Returns the piece if it is written as it is, after `out`.
  pub fn encode_request_body(
    &mut self,
    data: Body,
    end_stream: bool,
    out: &mut Vec<u8>,
    tail: &mut Vec<u8>,
  ) -> Option<Body> {
    match self {
      UpstreamCodec::Http1(c) => c
        .frame_request_data(data.len(), end_stream, out, tail)
        .then_some(data),
      UpstreamCodec::Http2(c) => {
        c.encode_request_body(data, end_stream, out);
        None
      },
    }
  }

  /// The framing of a chunk of `len` bytes of the request body, which goes around its pieces:
  /// before them into `out`, and after them into `tail`. Only for a body that goes in chunks.
  pub fn frame_request_chunk(
    &self,
    len: usize,
    end_stream: bool,
    out: &mut Vec<u8>,
    tail: &mut Vec<u8>,
  ) {
    if let UpstreamCodec::Http1(c) = self {
      c.frame_request_data(len, end_stream, out, tail);
    }
  }

  pub fn encode_request_data_owned(&mut self, data: Vec<u8>, end_stream: bool, out: &mut Vec<u8>) {
    match self {
      UpstreamCodec::Http1(c) => c.encode_request_data_owned(data, end_stream, out),
      UpstreamCodec::Http2(c) => c.encode_request_data(&data, end_stream, out),
    }
  }

  pub fn encode_request_trailers(&mut self, trailers: &HeaderMap, out: &mut Vec<u8>) {
    match self {
      UpstreamCodec::Http1(c) => c.encode_request_trailers(trailers, out),
      UpstreamCodec::Http2(c) => c.encode_request_trailers(trailers, out),
    }
  }

  /// Rewrites the request headers that wait for the connection: the head at the start of
  /// `buffered` for HTTP/1, the held headers for HTTP/2.
  pub fn rewrite_head(&mut self, headers: &HeaderMap, buffered: &mut Vec<u8>) {
    match self {
      UpstreamCodec::Http1(c) => {
        if let Some(end) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
          let mut head = Vec::new();
          c.reencode_request_head(headers, &mut head);
          buffered.splice(.. end + 4, head);
        }
      },
      UpstreamCodec::Http2(c) => c.rewrite_head(headers),
    }
  }

  /// The codec holds a request for a connection it does not have yet.
  pub fn awaits_connection(&self) -> bool {
    match self {
      UpstreamCodec::Http1(_) => false,
      UpstreamCodec::Http2(c) => c.awaits_connection(),
    }
  }

  /// The connection is ready: what the codec held goes to `out`.
  pub fn start(&mut self, out: &mut Vec<u8>) {
    if let UpstreamCodec::Http2(c) = self {
      c.start(out);
    }
  }

  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    match self {
      UpstreamCodec::Http1(c) => c.dispatch(data, end_stream),
      UpstreamCodec::Http2(c) => c.dispatch(data, end_stream),
    }
  }

  /// What the codec wrote on its own while decoding, such as HTTP/2 window updates.
  pub fn take_output(&mut self) -> Vec<u8> {
    match self {
      UpstreamCodec::Http1(_) => Vec::new(),
      UpstreamCodec::Http2(c) => c.take_output(),
    }
  }

  pub fn upgraded(&self) -> bool {
    match self {
      UpstreamCodec::Http1(c) => c.upgraded(),
      UpstreamCodec::Http2(_) => false,
    }
  }

  pub fn is_idle(&self) -> bool {
    match self {
      UpstreamCodec::Http1(c) => c.is_idle(),
      UpstreamCodec::Http2(c) => c.is_idle(),
    }
  }

  /// The connection can carry another request. An HTTP/2 connection goes back to the TCP
  /// connection pool with its session, which [`UpstreamCodec::park`] gives.
  pub fn reusable(&mut self) -> bool {
    match self {
      UpstreamCodec::Http1(c) => c.reusable(),
      UpstreamCodec::Http2(c) => c.reusable(),
    }
  }

  /// The session of the HTTP/2 connection the codec runs on, for other streams to share.
  pub fn session(&self) -> Option<Http2Session> {
    match self {
      UpstreamCodec::Http1(_) => None,
      UpstreamCodec::Http2(c) => c.session(),
    }
  }

  /// The session an HTTP/2 connection keeps for its next stream, with what the codec still has to
  /// write in `out`.
  pub fn park(&mut self, out: &mut Vec<u8>) -> Option<Http2Session> {
    match self {
      UpstreamCodec::Http1(_) => None,
      UpstreamCodec::Http2(c) => c.park(out),
    }
  }

  /// Starts an HTTP/2 connection on the session of its stream before.
  pub fn resume(&mut self, session: Http2Session, out: &mut Vec<u8>) {
    if let UpstreamCodec::Http2(c) = self {
      c.resume(session, out);
    }
  }

  pub fn poll(&mut self) -> Option<ClientEvent> {
    match self {
      UpstreamCodec::Http1(c) => c.poll(),
      UpstreamCodec::Http2(c) => c.poll(),
    }
  }
}
