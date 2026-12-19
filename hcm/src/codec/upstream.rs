//! The upstream codec of a try: HTTP/1.1, or HTTP/2 when the cluster asks for it, or the one the
//! connection negotiates with ALPN when the cluster leaves it to that.

use super::http1::{ClientEvent, Http1Client};
use super::http2::{Held, Http2Client, Http2Session, Http2Settings};
use super::CodecError;
use crate::body::Body;
use crate::headers::HeaderMap;
use crate::spare::{Kept, Spare, Spares};

/// The boxes of HTTP/2 clients a worker keeps.
const SPARE_CLIENTS: usize = 64;

thread_local! {
  /// The boxes of the HTTP/2 clients of tries that ended, for the next tries.
  static CLIENT_BOXES: Spares<Http2Client> = const { Spares::new(SPARE_CLIENTS) };
}

impl Spare for Http2Client {
  fn spares() -> &'static std::thread::LocalKey<Spares<Self>> {
    &CLIENT_BOXES
  }
}

/// Who reset an HTTP/2 upstream stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamReset {
  Received,
  Sent,
}

// Boxing the HTTP/1 codec would cost each try an allocation.
#[allow(clippy::large_enum_variant)]
pub enum UpstreamCodec {
  Http1(Http1Client),
  Http2(Kept<Http2Client>),
  /// The version is the one the connection negotiates, which [`UpstreamCodec::settle`] takes.
  /// Until then the request is held, as an HTTP/2 client that has not started holds it.
  Auto(Kept<Http2Client>),
}

impl Default for UpstreamCodec {
  fn default() -> Self {
    UpstreamCodec::Http1(Http1Client::default())
  }
}

impl UpstreamCodec {
  pub fn http2(settings: &Http2Settings) -> Self {
    UpstreamCodec::Http2(Kept::new(Http2Client::new(settings)))
  }

  /// A codec for a connection that negotiates HTTP/2 or HTTP/1.1 with ALPN.
  pub fn auto() -> Self {
    UpstreamCodec::Auto(Kept::new(Http2Client::new(&Http2Settings::default())))
  }

  pub fn is_http2(&self) -> bool {
    matches!(self, UpstreamCodec::Http2(_))
  }

  /// The HTTP version is the one the connection will negotiate.
  pub fn is_auto(&self) -> bool {
    matches!(self, UpstreamCodec::Auto(_))
  }

  /// The ALPN protocols the connection offers, as an HTTP connection pool offers its protocols'.
  pub fn alpn(&self) -> &'static str {
    match self {
      UpstreamCodec::Http1(_) => "http/1.1",
      UpstreamCodec::Http2(_) => "h2",
      UpstreamCodec::Auto(_) => "h2,http/1.1",
    }
  }

  /// Takes the HTTP version the connection negotiated: HTTP/2 sends what the codec held once it
  /// starts, and HTTP/1.1 writes it into `out` now.
  pub fn settle(&mut self, http2: bool, out: &mut Vec<u8>) {
    match std::mem::take(self) {
      UpstreamCodec::Auto(c) if http2 => *self = UpstreamCodec::Http2(c),
      UpstreamCodec::Auto(mut c) => {
        let mut client = Http1Client::default();
        for held in c.take_held() {
          match held {
            Held::Headers(h, end_stream) => client.encode_request_headers(&h, end_stream, out),
            Held::Data(data, end_stream) => client.encode_request_data(&data, end_stream, out),
            Held::Trailers(t) => client.encode_request_trailers(&t, out),
          }
        }
        *self = UpstreamCodec::Http1(client);
      },
      codec => *self = codec,
    }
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
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => {
        c.encode_request_headers(headers, end_stream, out)
      },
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
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => {
        c.encode_request_data(data, end_stream, out)
      },
    }
  }

  /// Whether the request body goes out as HTTP/1 chunks, whose framing can be written around the
  /// data without copying it.
  pub fn request_chunked(&self) -> bool {
    matches!(self, UpstreamCodec::Http1(c) if c.request_chunked())
  }

  /// Encodes a request body piece without a copy of it: what goes before it into `out`, and after
  /// it into `tail`. Returns what is written after `out`: the piece as it is, or for HTTP/2 the
  /// frames with the piece in them.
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
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => {
        let written = c.encode_request_body(data, end_stream);
        (!written.is_empty()).then_some(written)
      },
    }
  }

  /// The framing of a chunk of `len` bytes of the request body, which goes around its pieces:
  /// before them into `out`, and after them into `tail`. Only for a body that goes in chunks.
  pub fn frame_request_chunk(
    &mut self,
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
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => c
        .encode_request_body(Body::Owned(data), end_stream)
        .write_to(out),
    }
  }

  pub fn encode_request_trailers(&mut self, trailers: &HeaderMap, out: &mut Vec<u8>) {
    match self {
      UpstreamCodec::Http1(c) => c.encode_request_trailers(trailers, out),
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => c.encode_request_trailers(trailers, out),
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
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => c.rewrite_head(headers),
    }
  }

  /// The codec holds a request for a connection it does not have yet.
  pub fn awaits_connection(&self) -> bool {
    match self {
      UpstreamCodec::Http1(_) => false,
      UpstreamCodec::Http2(c) | UpstreamCodec::Auto(c) => c.awaits_connection(),
    }
  }

  /// The connection is ready: returns what the codec held, to write.
  pub fn start(&mut self) -> Body {
    match self {
      UpstreamCodec::Http1(_) | UpstreamCodec::Auto(_) => Body::default(),
      UpstreamCodec::Http2(c) => c.start(),
    }
  }

  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    match self {
      UpstreamCodec::Http1(c) => c.dispatch(data, end_stream),
      UpstreamCodec::Http2(c) => c.dispatch(data, end_stream),
      UpstreamCodec::Auto(_) => {},
    }
  }

  /// What the codec wrote on its own while decoding, such as HTTP/2 window updates.
  pub fn take_output(&mut self) -> Body {
    match self {
      UpstreamCodec::Http1(_) | UpstreamCodec::Auto(_) => Body::default(),
      UpstreamCodec::Http2(c) => c.take_output(),
    }
  }

  pub fn upgraded(&self) -> bool {
    match self {
      UpstreamCodec::Http1(c) => c.upgraded(),
      UpstreamCodec::Http2(_) | UpstreamCodec::Auto(_) => false,
    }
  }

  /// How the HTTP/2 stream that ended with `error` was reset, or how letting go of the codec now
  /// resets it if `error` is `None`. A refused stream is not counted, as Envoy's pool counts none.
  pub fn stream_reset(&self, error: Option<CodecError>) -> Option<StreamReset> {
    let UpstreamCodec::Http2(c) = self else {
      return None;
    };
    match error {
      Some(CodecError::RemoteReset) => Some(StreamReset::Received),
      Some(_) if c.reset_sent() => Some(StreamReset::Sent),
      None if c.resets_on_release() => Some(StreamReset::Sent),
      _ => None,
    }
  }

  pub fn is_idle(&self) -> bool {
    match self {
      UpstreamCodec::Http1(c) => c.is_idle(),
      UpstreamCodec::Http2(c) => c.is_idle(),
      UpstreamCodec::Auto(_) => true,
    }
  }

  /// The connection can carry another request. An HTTP/2 connection goes back to the TCP
  /// connection pool with its session, which [`UpstreamCodec::park`] gives.
  pub fn reusable(&mut self) -> bool {
    match self {
      UpstreamCodec::Http1(c) => c.reusable(),
      UpstreamCodec::Http2(c) => c.reusable(),
      UpstreamCodec::Auto(_) => false,
    }
  }

  /// The session of the HTTP/2 connection the codec runs on, for other streams to share.
  pub fn session(&self) -> Option<Http2Session> {
    match self {
      UpstreamCodec::Http1(_) | UpstreamCodec::Auto(_) => None,
      UpstreamCodec::Http2(c) => c.session(),
    }
  }

  /// The session an HTTP/2 connection keeps for its next stream, with what the codec still has to
  /// write in `out`.
  pub fn park(&mut self, out: &mut Body) -> Option<Http2Session> {
    match self {
      UpstreamCodec::Http1(_) | UpstreamCodec::Auto(_) => None,
      UpstreamCodec::Http2(c) => c.park(out),
    }
  }

  /// Starts an HTTP/2 connection on the session of its stream before: returns what the codec held,
  /// to write.
  pub fn resume(&mut self, session: Http2Session) -> Body {
    match self {
      UpstreamCodec::Http1(_) | UpstreamCodec::Auto(_) => Body::default(),
      UpstreamCodec::Http2(c) => c.resume(session),
    }
  }

  pub fn poll(&mut self) -> Option<ClientEvent> {
    match self {
      UpstreamCodec::Http1(c) => c.poll(),
      UpstreamCodec::Http2(c) => c.poll(),
      UpstreamCodec::Auto(_) => None,
    }
  }

  /// What the HTTP/2 stream's request body waiting for the windows went over or back under: `true`
  /// for the high watermark, `false` for the low one.
  pub fn take_send_watermarks(&mut self) -> smallvec::SmallVec<[bool; 2]> {
    match self {
      UpstreamCodec::Http1(_) | UpstreamCodec::Auto(_) => smallvec::SmallVec::new(),
      UpstreamCodec::Http2(c) => c.take_send_watermarks(),
    }
  }
}
