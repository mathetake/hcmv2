//! The downstream HTTP/2 codec: the `h2` crate's server, driven sans-IO over in-memory buffers.
//! Every call drives the connection until it can't progress, so a no-op waker is enough.

mod client;
mod server;

#[cfg(test)]
use super::http1::ClientEvent;
#[cfg(test)]
use super::CodecError;
use super::StreamId;
use crate::body::Body;
use crate::headers::HeaderMap;
#[cfg(test)]
use bytes::Bytes;
pub use client::{Held, Http2Client, Http2Session};
#[cfg(test)]
use h2::{Reason, RecvStream, SendStream};
pub use server::Http2Server;
#[cfg(test)]
use std::cell::RefCell;
#[cfg(test)]
use std::future::Future;
#[cfg(test)]
use std::io;
#[cfg(test)]
use std::pin::Pin;
#[cfg(test)]
use std::rc::Rc;
#[cfg(test)]
use std::task::{Context, Poll, Waker};
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Why a stream that has not completed is reset: `CONNECT_ERROR` for a tunnel whose upstream
/// connection failed or ended, `PROTOCOL_ERROR` for the downstream's protocol error, and otherwise
/// `INTERNAL_ERROR`, as `doEndStream` and `reasonToReset` pick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResetCode {
  #[default]
  Internal,
  Connect,
  Protocol,
}

/// The runtime key of what the `cookie` headers of a request, joined, may come to, in KiB.
pub const MAX_COOKIES_SIZE_IN_KB: &str = "envoy.reloadable_features.http2_max_cookies_size_in_kb";

/// `http2_protocol_options`, as the downstream codec applies them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Settings {
  pub max_concurrent_streams: u32,
  pub initial_stream_window_size: u32,
  pub initial_connection_window_size: u32,
  pub hpack_table_size: u32,
  /// `max_request_headers_kb`, in bytes: what the names and values of a request's headers, or of
  /// its trailers, may come to.
  pub max_header_list_size: u32,
  /// `max_headers_count`: how many headers a request may have, and how many trailers.
  pub max_headers_count: u32,
  /// `headers_with_underscores_action`.
  pub underscores: super::UnderscoreAction,
  /// `override_stream_error_on_invalid_http_message`, or else the connection manager's
  /// `stream_error_on_invalid_http_message`: a request that is not valid HTTP has its stream
  /// reset, where it otherwise ends the connection.
  pub stream_error_on_invalid_http_message: bool,
  pub allow_connect: bool,
  pub keepalive: Option<Keepalive>,
  /// `max_consecutive_inbound_frames_with_empty_payload`.
  pub max_empty_frames: u32,
  /// `max_inbound_priority_frames_per_stream`.
  pub max_priority_frames_per_stream: u32,
  /// `max_inbound_window_update_frames_per_data_frame_sent`.
  pub max_window_updates_per_data_frame: u32,
  /// How many frames may wait for the connection to write them to its socket.
  pub max_outbound_frames: u32,
  /// How many of them may be answers to the client: `PING` and `SETTINGS` acknowledgements and
  /// `RST_STREAM` frames.
  pub max_outbound_control_frames: u32,
  /// `enable_huffman_encoding` is off: header names and values are written as they are.
  pub plain_strings: bool,
  /// `stream_reset_burst` and `stream_reset_rate`: the `RST_STREAM` frames a client may send at
  /// once, and how many more each second.
  pub stream_reset_burst: u64,
  pub stream_reset_rate: u64,
  /// `max_header_field_size_kb`, in bytes: the most a header's name, or its value, may take in a
  /// block. nghttp2's own limit unless set.
  pub max_header_field: usize,
  /// `custom_settings_parameters`, the first of each identifier, in their order: they go out
  /// before the named parameters, as Envoy's codec sends them.
  pub custom_settings: Vec<(u16, u32)>,
}

/// `connection_keepalive`: a `PING` goes every `interval_ms`, if set, plus up to `jitter_ms` at
/// random, and the connection closes once one waits `timeout_ms` with no frame from the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
  pub interval_ms: u64,
  pub jitter_ms: u64,
  pub timeout_ms: u64,
}

impl Default for Http2Settings {
  fn default() -> Self {
    Self {
      max_concurrent_streams: 1024,
      initial_stream_window_size: 16 * 1024 * 1024,
      initial_connection_window_size: 24 * 1024 * 1024,
      hpack_table_size: 4096,
      max_header_list_size: 60 * 1024,
      max_headers_count: 100,
      underscores: super::UnderscoreAction::Allow,
      stream_error_on_invalid_http_message: false,
      allow_connect: false,
      keepalive: None,
      max_empty_frames: 1,
      max_priority_frames_per_stream: 100,
      max_window_updates_per_data_frame: 10,
      max_outbound_frames: 10000,
      max_outbound_control_frames: 1000,
      plain_strings: false,
      stream_reset_burst: 1000,
      stream_reset_rate: 33,
      max_header_field: 65536,
      custom_settings: Vec::new(),
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Http2Event {
  Headers {
    stream: StreamId,
    headers: HeaderMap,
    end_stream: bool,
  },
  Data {
    stream: StreamId,
    data: Body,
    end_stream: bool,
    /// The rest of the frame's data follows, in pieces of what was read.
    more: bool,
  },
  Trailers {
    stream: StreamId,
    trailers: HeaderMap,
  },
  /// The peer reset `stream`, or, not `remote`, the codec did as the peer broke the protocol on
  /// it. Envoy's codec takes its own reset for the peer's where the reset says no protocol error,
  /// which is `remote` too.
  Reset { stream: StreamId, remote: bool },
  /// The peer began `stream`, whose headers are still coming: the connection manager has it from
  /// here, as Envoy's has a stream from the head of its first frame, `newStream`. A stream whose
  /// headers come at once has no such event before them.
  Begin { stream: StreamId },
  /// What the codec says of `stream`, which it ends with whatever ends it, as
  /// `StreamImpl::setDetails` has it. A `new` stream is one the connection manager has not heard
  /// of: none of its headers are passed on and it has the stream without them, and a reset of
  /// the stream or an error of the connection follows.
  Details {
    stream: StreamId,
    new: bool,
    details: Option<&'static str>,
  },
  /// The connection failed, and is going away. A `protocol` error is the peer breaking HTTP/2;
  /// otherwise the peer closed the connection or went away with an error.
  Error { protocol: bool },
  /// The peer broke HTTP/2 in a way nghttp2 gives up reading for, and the connection is over
  /// with no word to the peer. `details` is what Envoy's codec says of it.
  Unreadable { details: &'static str },
  /// The peer sent a frame nghttp2 hands to Envoy's codec as invalid, which ends the connection
  /// before nghttp2 has a `GOAWAY` for it: the connection is over with no word to the peer.
  /// `stream` is the stream the frame names, if it is open.
  Invalid { stream: Option<StreamId> },
  /// The peer sent more frames of a kind than Envoy's codec takes, and the connection is over
  /// with no word to the peer. `stream` is the stream the last of the frames came on, if it is
  /// open.
  Flood {
    flood: Flood,
    stream: Option<StreamId>,
  },
}

/// The limits of Envoy's `ProtocolConstraints` on what a peer sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flood {
  /// Frames of headers or data with no payload and no end of their stream, one after another.
  EmptyFrames,
  PriorityFrames,
  WindowUpdateFrames,
  /// Too many frames wait for the connection to write them.
  OutboundFrames,
  /// Too many answers to the client's frames do.
  OutboundControlFrames,
}

impl Flood {
  /// The details of the streams the connection ends with: what Envoy's codec says of the flood.
  pub fn details(self) -> &'static str {
    match self {
      Flood::EmptyFrames => "codec_error:Too_many_consecutive_frames_with_an_empty_payload",
      Flood::PriorityFrames => "codec_error:Too_many_PRIORITY_frames",
      Flood::WindowUpdateFrames => "codec_error:Too_many_WINDOW_UPDATE_frames",
      Flood::OutboundFrames => "codec_error:Too_many_frames_in_the_outbound_queue.",
      Flood::OutboundControlFrames => "codec_error:Too_many_control_frames_in_the_outbound_queue.",
    }
  }
}

/// Bytes written to the connection and not read yet, as the chunks they came in, so that more of
/// them never moves those before.
#[cfg(test)]
#[derive(Default)]
struct Input {
  chunks: std::collections::VecDeque<Vec<u8>>,
  /// How much of the first chunk was read.
  read: usize,
  len: usize,
}

#[cfg(test)]
impl Input {
  fn is_empty(&self) -> bool {
    self.len == 0
  }

  fn extend_from_slice(&mut self, data: &[u8]) {
    if data.is_empty() {
      return;
    }
    self.len += data.len();
    if let Some(last) = self.chunks.back_mut() {
      if last.capacity() - last.len() >= data.len() {
        last.extend_from_slice(data);
        return;
      }
    }
    self.chunks.push_back(data.to_vec());
  }

  /// Moves the first of what is there, as much as `buf` has room for, into `buf`.
  fn read_into(&mut self, buf: &mut ReadBuf<'_>) {
    let Some(first) = self.chunks.front() else {
      return;
    };
    let n = buf.remaining().min(first.len() - self.read);
    buf.put_slice(&first[self.read .. self.read + n]);
    self.read += n;
    self.len -= n;
    if self.read == first.len() {
      self.chunks.pop_front();
      self.read = 0;
    }
  }

  #[cfg(test)]
  fn extend(&mut self, data: impl IntoIterator<Item = u8>) {
    let data: Vec<u8> = data.into_iter().collect();
    self.extend_from_slice(&data);
  }

  #[cfg(test)]
  fn to_vec(&self) -> Vec<u8> {
    let mut all = Vec::new();
    for (i, c) in self.chunks.iter().enumerate() {
      all.extend_from_slice(&c[if i == 0 { self.read } else { 0 } ..]);
    }
    all
  }
}

#[cfg(test)]
#[derive(Default)]
struct Pipe {
  /// What was written to the connection and not read.
  input: Input,
  /// Bytes that come after `input` and are lent for the one [`MemIo::feed`] call, so that the
  /// codec reads them where they are instead of from a copy. Empty outside that call.
  lent: &'static [u8],
  lent_read: usize,
  output: Vec<u8>,
  eof: bool,
}

#[cfg(test)]
impl Pipe {
  /// Whether there is nothing to read.
  fn drained(&self) -> bool {
    self.input.is_empty() && self.lent_read == self.lent.len()
  }
}

#[cfg(test)]
#[derive(Clone, Default)]
struct MemIo(Rc<RefCell<Pipe>>);

#[cfg(test)]
impl MemIo {
  fn pipe(&self) -> std::cell::RefMut<'_, Pipe> {
    self.0.borrow_mut()
  }

  /// Makes `data` readable to `drive`, which reads what it can of it from where it is. What it does
  /// not read is copied for later, as it must be if the codec is not reading.
  fn feed(&self, data: &[u8], end_stream: bool, drive: impl FnOnce()) {
    {
      let mut p = self.pipe();
      p.eof |= end_stream;
      if p.input.is_empty() {
        // SAFETY: the slice is dropped from the pipe before `data` goes out of scope, below, and
        // nothing keeps it: reads copy out of it.
        p.lent = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(data) };
        p.lent_read = 0;
      } else {
        p.input.extend_from_slice(data);
      }
    }
    drive();
    let mut p = self.pipe();
    let (lent, read) = (p.lent, p.lent_read);
    p.lent = &[];
    p.lent_read = 0;
    if read < lent.len() {
      p.input.extend_from_slice(&lent[read ..]);
    }
  }
}

#[cfg(test)]
impl AsyncRead for MemIo {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let mut p = self.pipe();
    if p.drained() {
      return if p.eof {
        Poll::Ready(Ok(()))
      } else {
        Poll::Pending
      };
    }
    if p.input.is_empty() {
      let (lent, at) = (p.lent, p.lent_read);
      let n = buf.remaining().min(lent.len() - at);
      buf.put_slice(&lent[at .. at + n]);
      p.lent_read += n;
    } else {
      p.input.read_into(buf);
    }
    Poll::Ready(Ok(()))
  }
}

#[cfg(test)]
impl AsyncWrite for MemIo {
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.pipe().output.extend_from_slice(buf);
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

/// What became of the end of a stream whose response ended in the codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
  /// The end was written: `onCodecEncodeComplete`.
  Written,
  /// The end waits for the client's window.
  Held,
  /// The codec reset the stream before its end was written: `onCodecLowLevelReset`.
  Reset,
}

/// Headers HTTP/2 forbids, as they are about the HTTP/1 connection.
const CONNECTION_HEADERS: [&[u8]; 5] = [
  b"connection",
  b"keep-alive",
  b"proxy-connection",
  b"transfer-encoding",
  b"upgrade",
];

/// What Envoy's codec counts in its `http2.*` stats, since they were last taken.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Http2Counts {
  pub rx_reset: u64,
  pub tx_reset: u64,
  pub trailers: u64,
  pub stream_refused_errors: u64,
  pub goaway_sent: u64,
  pub tx_flush_timeout: u64,
  pub inbound_empty_frames_flood: u64,
  pub inbound_priority_frames_flood: u64,
  pub inbound_window_update_frames_flood: u64,
  pub rx_messaging_error: u64,
  pub header_overflow: u64,
  pub header_list_size_too_large: u64,
  pub dropped_headers_with_underscores: u64,
  pub requests_rejected_with_underscores_in_headers: u64,
  pub cookies_total_bytes_too_large: u64,
}


/// An `h2` client that talks through bytes, for tests.
#[cfg(test)]
pub(crate) struct TestClient {
  io: MemIo,
  send: Option<h2::client::SendRequest<Bytes>>,
  conn: Option<h2::client::Connection<MemIo, Bytes>>,
}

#[cfg(test)]
mod memio_tests {
  use super::*;

  fn read(io: &mut MemIo, room: usize) -> Vec<u8> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut storage = vec![0u8; room];
    let mut buf = ReadBuf::new(&mut storage);
    match Pin::new(io).poll_read(&mut cx, &mut buf) {
      Poll::Ready(Ok(())) => buf.filled().to_vec(),
      _ => panic!("not ready"),
    }
  }

  #[test]
  fn lent_bytes_are_read_where_they_are_and_the_rest_is_kept_in_order() {
    let mut io = MemIo::default();
    let mut seen = Vec::new();
    io.clone().feed(b"abcdef", false, || {
      seen.extend(read(&mut io, 4));
    });
    assert_eq!(seen, b"abcd");
    assert_eq!(io.pipe().input.to_vec(), b"ef");
    assert!(io.pipe().lent.is_empty());

    // Bytes still waiting come first, and new ones go behind them.
    let mut seen = Vec::new();
    io.clone().feed(b"gh", false, || {
      seen.extend(read(&mut io, 3));
      seen.extend(read(&mut io, 3));
    });
    assert_eq!(seen, b"efgh");
    assert!(io.pipe().drained());
  }

  #[test]
  fn lent_bytes_all_read_are_not_copied_and_eof_follows() {
    let mut io = MemIo::default();
    io.clone().feed(b"xyz", true, || {
      assert_eq!(read(&mut io, 8), b"xyz");
      assert!(read(&mut io, 8).is_empty());
    });
    assert!(io.pipe().input.is_empty());
    assert!(io.pipe().eof);
  }

  #[test]
  fn lent_bytes_not_read_at_all_are_kept() {
    let io = MemIo::default();
    io.feed(b"later", false, || {});
    assert_eq!(io.pipe().input.to_vec(), b"later");
  }
}

#[cfg(test)]
type ClientHandshake = dyn Future<
  Output = Result<
    (
      h2::client::SendRequest<Bytes>,
      h2::client::Connection<MemIo, Bytes>,
    ),
    h2::Error,
  >,
>;

#[cfg(test)]
impl TestClient {
  pub fn new() -> Self {
    Self::with(&h2::client::Builder::new())
  }

  /// A client that gives each stream a window of `window` bytes, and opens it again only for what
  /// it releases.
  pub fn windowed(window: u32) -> Self {
    let mut client = h2::client::Builder::new();
    client.initial_window_size(window);
    Self::with(&client)
  }

  fn with(client: &h2::client::Builder) -> Self {
    Self {
      io: MemIo::default(),
      send: None,
      conn: None,
    }
    .start(client)
  }

  fn start(mut self, client: &h2::client::Builder) -> Self {
    let mut hs: Pin<Box<ClientHandshake>> = Box::pin(client.handshake(self.io.clone()));
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(Ok((send, conn))) = hs.as_mut().poll(&mut cx) {
      self.send = Some(send);
      self.conn = Some(conn);
    } else {
      panic!("the client handshake needs no peer");
    }
    self
  }

  /// Bytes for the server.
  pub fn output(&mut self) -> Vec<u8> {
    self.drive();
    std::mem::take(&mut self.io.pipe().output)
  }

  /// Bytes from the server.
  pub fn input(&mut self, data: &[u8]) {
    self.io.pipe().input.extend_from_slice(data);
    self.drive();
  }

  fn drive(&mut self) {
    let mut cx = Context::from_waker(Waker::noop());
    if let Some(c) = self.conn.as_mut() {
      for _ in 0 .. 4 {
        let _ = Pin::new(&mut *c).poll(&mut cx);
      }
    }
  }

  /// [`TestClient::request`], or nothing from a connection that takes no more requests.
  pub fn try_request(
    &mut self,
    request: http::Request<()>,
    end_stream: bool,
  ) -> Option<(h2::client::ResponseFuture, SendStream<Bytes>)> {
    let r = self.send.as_mut()?.send_request(request, end_stream).ok();
    self.drive();
    r
  }

  pub fn request(
    &mut self,
    request: http::Request<()>,
    end_stream: bool,
  ) -> (h2::client::ResponseFuture, SendStream<Bytes>) {
    let r = self
      .send
      .as_mut()
      .unwrap()
      .send_request(request, end_stream)
      .unwrap();
    self.drive();
    r
  }
}

#[cfg(test)]
mod tests {
  use super::server::{PING, RST_STREAM};
  use super::*;

  #[test]
  fn a_pipe_is_read_in_pieces_and_refilled_in_between() {
    let mut io = MemIo::default();
    let data: Vec<u8> = (0 .. 300_000u32).map(|i| i as u8).collect();
    io.pipe().input.extend_from_slice(&data);
    let mut got = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    let mut extra = 0;
    loop {
      let mut chunk = [0u8; 8192];
      let mut buf = ReadBuf::new(&mut chunk);
      match Pin::new(&mut io).poll_read(&mut cx, &mut buf) {
        Poll::Ready(Ok(())) if !buf.filled().is_empty() => got.extend_from_slice(buf.filled()),
        _ => break,
      }
      if got.len() > 100_000 && extra == 0 {
        extra = 5;
        io.pipe().input.extend_from_slice(b"tail!");
      }
    }
    assert_eq!(got.len(), data.len() + extra);
    assert_eq!(&got[.. data.len()], &data[..]);
    assert_eq!(&got[data.len() ..], b"tail!");
    assert!(io.pipe().input.is_empty());
  }

  fn poll<F: Future + Unpin>(f: &mut F) -> Poll<F::Output> {
    Pin::new(f).poll(&mut Context::from_waker(Waker::noop()))
  }

  /// An `h2` client talking to an [`Http2Server`] through memory.
  struct Peer {
    server: Http2Server,
    io: MemIo,
    send: h2::client::SendRequest<Bytes>,
    conn: h2::client::Connection<MemIo, Bytes>,
  }

  impl Peer {
    fn new() -> Self {
      Self::with(&Http2Settings::default())
    }

    fn with(settings: &Http2Settings) -> Self {
      Self::build(settings, &h2::client::Builder::new())
    }

    /// A peer whose client gives each stream a window of `window` bytes, and opens it again only
    /// for what it releases.
    fn windowed(window: u32) -> Self {
      let mut client = h2::client::Builder::new();
      client.initial_window_size(window);
      Self::build(&Http2Settings::default(), &client)
    }

    fn build(settings: &Http2Settings, client: &h2::client::Builder) -> Self {
      let mut server = Http2Server::new(settings);
      let io = MemIo::default();
      let mut handshake = Box::pin(client.handshake(io.clone()));
      for _ in 0 .. 10 {
        if let Poll::Ready(r) = poll(&mut handshake) {
          let (send, conn) = r.unwrap();
          let mut peer = Self {
            server,
            io,
            send,
            conn,
          };
          peer.shuttle();
          return peer;
        }
        let out = std::mem::take(&mut io.pipe().output);
        server.dispatch(&out, false);
        io.pipe().input.extend(server.take_output());
      }
      panic!("no handshake");
    }

    fn shuttle(&mut self) {
      for _ in 0 .. 10 {
        let _ = poll(&mut self.conn);
        let out = std::mem::take(&mut self.io.pipe().output);
        self.server.dispatch(&out, false);
        let back = self.server.take_output();
        if out.is_empty() && back.is_empty() {
          return;
        }
        self.io.pipe().input.extend(back);
      }
    }

    fn request(
      &mut self,
      request: http::Request<()>,
      end_stream: bool,
    ) -> (h2::client::ResponseFuture, SendStream<Bytes>) {
      let r = self.send.send_request(request, end_stream).unwrap();
      self.shuttle();
      r
    }

    fn events(&mut self) -> Vec<Http2Event> {
      std::iter::from_fn(|| self.server.poll()).collect()
    }
  }

  fn get(uri: &str) -> http::Request<()> {
    http::Request::builder().uri(uri).body(()).unwrap()
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn body(peer: &mut Peer, response: &mut h2::client::ResponseFuture) -> (u16, Vec<u8>) {
    let Poll::Ready(Ok(r)) = poll(response) else {
      panic!("no response");
    };
    let status = r.status().as_u16();
    let mut recv = r.into_body();
    let mut data = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    while let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) {
      data.extend_from_slice(&d);
    }
    peer.shuttle();
    (status, data)
  }

  #[test]
  fn requests_become_headers_with_pseudo_headers_and_joined_cookies() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .uri("https://example.com/x?y=1")
      .header("cookie", "a=1")
      .header("x-b", "2")
      .header("cookie", "b=2")
      .body(())
      .unwrap();
    let _ = p.request(request, true);
    assert_eq!(
      p.events(),
      vec![Http2Event::Headers {
        stream: 1,
        headers: headers(&[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "/x?y=1"),
          ("x-b", "2"),
          ("cookie", "a=1; b=2"),
        ]),
        end_stream: true,
      }]
    );
  }

  #[test]
  fn request_bodies_and_trailers_become_events() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    send.send_data(Bytes::from_static(b"ab"), false).unwrap();
    p.shuttle();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-t", "1".parse().unwrap());
    send.send_trailers(trailers).unwrap();
    p.shuttle();
    let events = p.events();
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(matches!(
      &events[0],
      Http2Event::Headers {
        end_stream: false,
        ..
      }
    ));
    assert_eq!(
      events[1],
      Http2Event::Data {
        stream: 1,
        data: b"ab".to_vec().into(),
        end_stream: false,
        more: false
      }
    );
    assert_eq!(
      events[2],
      Http2Event::Trailers {
        stream: 1,
        trailers: headers(&[("x-t", "1")]),
      }
    );
    assert_eq!(
      p.server.take_counts(),
      Http2Counts {
        trailers: 1,
        ..Http2Counts::default()
      }
    );
    assert_eq!(p.server.take_counts(), Http2Counts::default());
  }

  #[test]
  fn a_body_ending_with_an_empty_frame_ends_the_request() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    send.send_data(Bytes::from_static(b"ab"), false).unwrap();
    p.shuttle();
    send.send_data(Bytes::new(), true).unwrap();
    p.shuttle();
    let events = p.events();
    assert_eq!(
      events[2 ..],
      [Http2Event::Data {
        stream: 1,
        data: Body::default(),
        end_stream: true,
        more: false
      }]
    );
  }

  #[test]
  fn responses_go_out_without_connection_headers() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.encode_headers(
      1,
      &headers(&[
        (":status", "200"),
        ("connection", "close"),
        ("transfer-encoding", "chunked"),
        ("x-a", "1"),
      ]),
      false,
    );
    p.server.encode_data(1, b"hello", true);
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().len(), 1, "{:?}", r.headers());
    assert_eq!(r.headers()["x-a"], "1");
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) else {
      panic!("no data");
    };
    assert_eq!(&d[..], b"hello");
    assert!(recv.is_end_stream());
    assert!(!p.server.has_stream(1));
  }

  #[test]
  fn trailers_and_informational_headers_go_out() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_informational(1, &headers(&[(":status", "100")]));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server
      .encode_trailers(1, &headers(&[("grpc-status", "0")]));
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    assert_eq!(r.status(), 200);
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(recv.poll_data(&mut cx), Poll::Ready(None)));
    let Poll::Ready(Ok(Some(t))) = recv.poll_trailers(&mut cx) else {
      panic!("no trailers");
    };
    assert_eq!(t["grpc-status"], "0");
  }

  #[test]
  fn empty_trailers_go_out_as_the_end_of_the_body() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.encode_data(1, b"x", false);
    p.server.encode_trailers(1, &HeaderMap::new());
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    let mut data = Vec::new();
    while let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) {
      data.extend_from_slice(&d);
    }
    assert_eq!(data, b"x");
    assert!(matches!(recv.poll_trailers(&mut cx), Poll::Ready(Ok(None))));
    assert!(!p.server.has_stream(1));
  }

  #[test]
  fn a_response_with_its_headers_only_ends_the_stream() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "204")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut response), (204, Vec::new()));
    assert!(!p.server.has_stream(1));
  }

  #[test]
  fn responses_without_a_valid_status_reset_the_stream() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "x")]), false);
    p.shuttle();
    let Poll::Ready(Err(e)) = poll(&mut response) else {
      panic!("not reset");
    };
    assert_eq!(e.reason(), Some(Reason::INTERNAL_ERROR));
  }

  #[test]
  fn the_peer_resetting_a_stream_is_an_event() {
    let mut p = Peer::new();
    let (_, mut send) = p.request(get("http://h/"), false);
    p.events();
    send.send_reset(Reason::CANCEL);
    p.shuttle();
    assert_eq!(
      p.events(),
      vec![Http2Event::Reset {
        stream: 1,
        remote: true
      }]
    );
    assert_eq!(
      p.server.take_counts(),
      Http2Counts {
        rx_reset: 1,
        ..Http2Counts::default()
      }
    );
    assert!(!p.server.has_stream(1));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    assert!(p.events().is_empty());
  }

  #[test]
  fn a_body_longer_than_its_content_length_is_reset_by_the_codec_not_the_peer() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .header("content-length", "3")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    p.events();
    send.send_data(Bytes::from_static(b"hello"), true).unwrap();
    p.shuttle();
    assert_eq!(
      p.events(),
      vec![Http2Event::Reset {
        stream: 1,
        remote: false
      }]
    );
    assert_eq!(
      p.server.take_counts(),
      Http2Counts {
        tx_reset: 1,
        ..Http2Counts::default()
      }
    );
  }

  #[test]
  fn resetting_a_stream_tells_the_peer() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.reset(1);
    p.shuttle();
    assert_eq!(
      p.server.take_counts(),
      Http2Counts {
        tx_reset: 1,
        ..Http2Counts::default()
      }
    );
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Err(e))) = recv.poll_data(&mut cx) else {
      panic!("not reset");
    };
    assert_eq!(e.reason(), Some(Reason::INTERNAL_ERROR));
  }

  #[test]
  fn streams_are_multiplexed() {
    let mut p = Peer::new();
    let (mut first, _) = p.request(get("http://h/1"), true);
    let (mut second, _) = p.request(get("http://h/2"), true);
    let ids: Vec<_> = p
      .events()
      .into_iter()
      .map(|e| match e {
        Http2Event::Headers { stream, .. } => stream,
        e => panic!("{e:?}"),
      })
      .collect();
    assert_eq!(ids, [1, 3]);
    p.server
      .encode_headers(3, &headers(&[(":status", "201")]), true);
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut second).0, 201);
    assert_eq!(body(&mut p, &mut first).0, 200);
  }

  #[test]
  fn large_responses_wait_for_window_updates() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    let data = vec![b'x'; 200_000];
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.encode_data(1, &data, true);
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    let mut recv = r.into_body();
    let mut got = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0 .. 100 {
      while let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) {
        recv.flow_control().release_capacity(d.len()).unwrap();
        got.extend_from_slice(&d);
      }
      if recv.is_end_stream() {
        break;
      }
      p.shuttle();
    }
    assert_eq!(got.len(), data.len());
  }

  /// The send window the client has for a new stream, which the connection's window limits.
  fn connection_window(p: &mut Peer) -> usize {
    let (_, mut send) = p.request(get("http://h/w"), false);
    send.reserve_capacity(65535);
    send.capacity()
  }

  fn small_windows() -> Peer {
    Peer::with(&Http2Settings {
      initial_stream_window_size: 65_535,
      initial_connection_window_size: 65_535,
      ..Http2Settings::default()
    })
  }

  fn received(p: &mut Peer) -> usize {
    p.events()
      .iter()
      .map(|e| match e {
        Http2Event::Data { data, .. } => data.len(),
        _ => 0,
      })
      .sum()
  }

  #[test]
  fn a_stream_read_disabled_between_two_frames_defers_the_later_ones_and_holds_their_window() {
    let mut p = small_windows();
    let (_response, mut send) = p.request(get("http://h/"), false);
    p.events();
    send
      .send_data(Bytes::from(vec![b'a'; 40000]), false)
      .unwrap();
    p.shuttle();
    for _ in 0 .. 2 {
      assert!(matches!(p.server.poll(), Some(Http2Event::Data { .. })));
    }
    p.server.read_disable(1, true);
    assert_eq!(received(&mut p), 0);
    p.shuttle();
    send.reserve_capacity(65535);
    assert_eq!(send.capacity(), 65535 - (40000 - 2 * 16384));
    p.server.read_disable(1, false);
    assert_eq!(received(&mut p), 40000 - 2 * 16384);
  }

  #[test]
  fn a_read_disabled_stream_gets_what_it_deferred_as_it_came_then_its_trailers() {
    let mut p = small_windows();
    let (_response, mut send) = p.request(get("http://h/"), false);
    p.events();
    p.server.read_disable(1, true);
    send.send_data(Bytes::from_static(b"ab"), false).unwrap();
    p.shuttle();
    send.send_data(Bytes::from_static(b"cd"), false).unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-t", http::HeaderValue::from_static("1"));
    send.send_trailers(trailers).unwrap();
    p.shuttle();
    assert!(p.events().is_empty());
    p.server.read_disable(1, false);
    assert_eq!(
      p.events(),
      [
        Http2Event::Data {
          stream: 1,
          data: b"ab".to_vec().into(),
          end_stream: false,
          more: false,
        },
        Http2Event::Data {
          stream: 1,
          data: b"cd".to_vec().into(),
          end_stream: false,
          more: false,
        },
        Http2Event::Trailers {
          stream: 1,
          trailers: headers(&[("x-t", "1")]),
        },
      ]
    );
  }

  #[test]
  fn a_read_disabled_stream_opens_no_window_until_each_disable_is_undone() {
    let mut p = small_windows();
    let (_response, mut send) = p.request(get("http://h/"), false);
    p.events();
    p.server.read_disable(1, true);
    p.server.read_disable(1, true);
    send
      .send_data(Bytes::from(vec![b'a'; 40000]), false)
      .unwrap();
    p.shuttle();
    assert_eq!(received(&mut p), 0);
    send.reserve_capacity(65535);
    assert_eq!(send.capacity(), 65535 - 40000);
    p.server.read_disable(1, false);
    p.shuttle();
    assert_eq!(received(&mut p), 0);
    assert_eq!(send.capacity(), 65535 - 40000);
    p.server.read_disable(1, false);
    p.shuttle();
    assert_eq!(received(&mut p), 40000);
    assert_eq!(send.capacity(), 65535);
    p.server.read_disable(1, false);
    send
      .send_data(Bytes::from(vec![b'a'; 40000]), false)
      .unwrap();
    p.shuttle();
    assert_eq!(received(&mut p), 40000);
    p.shuttle();
    send.reserve_capacity(65535);
    // The window opens once half of it was taken, as Envoy's codec opens it.
    assert_eq!(send.capacity(), 65535 - (40000 - 2 * 16384));
  }

  #[test]
  fn what_a_read_disabled_stream_got_before_its_end_opens_the_connection_window_when_enabled() {
    let mut p = small_windows();
    let (_response, mut send) = p.request(get("http://h/"), false);
    p.server.read_disable(1, true);
    send
      .send_data(Bytes::from(vec![b'a'; 40000]), true)
      .unwrap();
    p.shuttle();
    assert!(!p
      .events()
      .iter()
      .any(|e| matches!(e, Http2Event::Data { .. })));
    assert_eq!(connection_window(&mut p), 65535 - 40000);
    p.server.read_disable(1, false);
    p.shuttle();
    assert_eq!(connection_window(&mut p), 65535);
    let (data, ends): (Vec<Vec<u8>>, Vec<bool>) = p
      .events()
      .into_iter()
      .filter_map(|e| match e {
        Http2Event::Data {
          data, end_stream, ..
        } => Some((data.to_vec(), end_stream)),
        _ => None,
      })
      .unzip();
    assert_eq!(data.concat(), vec![b'a'; 40000]);
    assert_eq!(ends, [false, false, true]);
  }

  #[test]
  fn read_disables_of_unknown_streams_are_ignored() {
    let mut p = small_windows();
    p.server.read_disable(7, true);
    p.server.read_disable(7, false);
    assert!(p.events().is_empty());
    assert_eq!(connection_window(&mut p), 65535);
  }

  #[test]
  fn large_requests_get_window_updates() {
    let mut p = Peer::with(&Http2Settings {
      initial_stream_window_size: 65_535,
      initial_connection_window_size: 65_535,
      ..Http2Settings::default()
    });
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    send
      .send_data(Bytes::from(vec![b'x'; 200_000]), true)
      .unwrap();
    let mut got = 0;
    for _ in 0 .. 100 {
      p.shuttle();
      for e in p.events() {
        if let Http2Event::Data { data, .. } = e {
          got += data.len();
        }
      }
    }
    assert_eq!(got, 200_000);
  }

  #[test]
  fn garbage_fails_the_connection() {
    let mut s = Http2Server::new(&Http2Settings::default());
    s.dispatch(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    assert_eq!(s.poll(), Some(Http2Event::Error { protocol: true }));
    assert!(s.is_closed());
  }

  #[test]
  fn the_peer_going_away_closes_the_connection_with_its_streams() {
    let mut p = Peer::new();
    let _ = p.request(get("http://h/"), false);
    p.events();
    p.server.dispatch(b"", true);
    let events = p.events();
    assert!(
      events.contains(&Http2Event::Reset {
        stream: 1,
        remote: true
      }),
      "{events:?}"
    );
    assert!(p.server.is_closed());
  }

  /// The frames in `bytes`: their types and stream ids, with a `GOAWAY`'s last stream id.
  fn frames(mut bytes: &[u8]) -> Vec<(u8, u32)> {
    let mut out = Vec::new();
    while bytes.len() >= 9 {
      let len = usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]);
      let kind = bytes[3];
      let mut id = u32::from_be_bytes(bytes[5 .. 9].try_into().unwrap());
      if kind == 7 {
        id = u32::from_be_bytes(bytes[9 .. 13].try_into().unwrap());
      }
      out.push((kind, id));
      bytes = &bytes[9 + len ..];
    }
    out
  }

  #[test]
  fn a_shutdown_notice_lets_streams_go_on() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.shutdown_notice();
    let out = p.server.take_output();
    assert_eq!(frames(&out), [(7, 0x7fff_ffff)]);
    p.io.pipe().input.extend(out);
    p.shuttle();
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut response).0, 200);
  }

  #[test]
  fn after_going_away_new_streams_are_refused() {
    let mut p = Peer::new();
    let (mut first, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.go_away_now();
    let out = p.server.take_output();
    assert_eq!(frames(&out), [(7, 1)]);
    let (mut late, _) = p.send.send_request(get("http://h/late"), true).unwrap();
    let _ = poll(&mut p.conn);
    let late_bytes = std::mem::take(&mut p.io.pipe().output);
    p.io.pipe().input.extend(out);
    p.server.dispatch(&late_bytes, false);
    assert!(p.events().is_empty());
    let back = p.server.take_output();
    assert_eq!(frames(&back), [(3, 3)]);
    assert_eq!(
      p.server.take_counts(),
      Http2Counts {
        tx_reset: 1,
        stream_refused_errors: 1,
        goaway_sent: 1,
        ..Http2Counts::default()
      }
    );
    p.io.pipe().input.extend(back);
    p.shuttle();
    assert!(matches!(poll(&mut late), Poll::Ready(Err(_))));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut first).0, 200);
  }

  #[test]
  fn going_away_follows_the_settings_until_the_connection_closes() {
    let mut s = Http2Server::new(&Http2Settings::default());
    assert_eq!(s.take_output()[3], 4, "the SETTINGS come first");
    s.shutdown_notice();
    assert_eq!(
      s.take_output(),
      [0, 0, 8, 7, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0]
    );
    assert_eq!(s.take_counts(), Http2Counts::default());
    s.dispatch(b"not a preface at all, so the connection fails", false);
    assert!(s.is_closed());
    s.take_output();
    s.go_away_now();
    assert!(s.take_output().is_empty());
    assert_eq!(s.take_counts(), Http2Counts::default());
  }

  /// What came of `body`, released if `release` says so, until nothing more comes: the data, and
  /// whether the body ended or the reason it was reset.
  fn read(
    peer: &mut Peer,
    body: &mut RecvStream,
    release: bool,
  ) -> (Vec<u8>, Option<Result<(), Reason>>) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut data = Vec::new();
    loop {
      match body.poll_data(&mut cx) {
        Poll::Ready(Some(Ok(d))) => {
          data.extend_from_slice(&d);
          if release {
            let _ = body.flow_control().release_capacity(d.len());
            peer.shuttle();
          }
        },
        Poll::Ready(Some(Err(e))) => return (data, Some(Err(e.reason().unwrap()))),
        Poll::Ready(None) => return (data, Some(Ok(()))),
        Poll::Pending => return (data, None),
      }
    }
  }

  /// A windowed peer's response to its first request, ten bytes of body after the headers and
  /// ending with `end`, which `ms` is the flush timeout of.
  fn waiting_response(
    request_ends: bool,
    ms: u64,
    end: impl FnOnce(&mut Http2Server),
  ) -> (Peer, RecvStream, SendStream<Bytes>) {
    let mut p = Peer::windowed(4);
    let (mut response, request) = p.request(get("http://h/"), request_ends);
    assert_eq!(p.events().len(), 1);
    p.server.set_flush_timeout(1, ms);
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    end(&mut p.server);
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    (p, r.into_body(), request)
  }

  #[test]
  fn a_response_waiting_for_the_window_has_a_flush_timer_until_its_end_is_written() {
    let (mut p, mut body, _request) =
      waiting_response(true, 50, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_flush_timers(), (vec![(1, 50)], vec![]));
    assert_eq!(read(&mut p, &mut body, false), (b"0123".to_vec(), None));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    let _ = body.flow_control().release_capacity(4);
    p.shuttle();
    assert_eq!(
      read(&mut p, &mut body, true),
      (b"456789".to_vec(), Some(Ok(())))
    );
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![1]));
    assert!(p.server.ending() == 0);
    assert_eq!(p.server.take_counts(), Http2Counts::default());
  }

  #[test]
  fn a_flush_timeout_resets_what_is_left_of_the_response() {
    let (mut p, mut body, _request) = waiting_response(true, 50, |s| {
      s.encode_data(1, b"0123456789", false);
      s.encode_trailers(1, &headers(&[("x-t", "1")]));
    });
    assert_eq!(p.server.take_flush_timers(), (vec![(1, 50)], vec![]));
    p.server.take_counts();
    p.server.flush_timeout(1);
    p.server.flush_timeout(1);
    p.shuttle();
    assert_eq!(
      p.server.take_counts(),
      Http2Counts {
        tx_reset: 1,
        tx_flush_timeout: 1,
        ..Default::default()
      }
    );
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    let (data, end) = read(&mut p, &mut body, true);
    assert!(b"0123".starts_with(&data), "{data:?}");
    assert_eq!(end, Some(Err(Reason::INTERNAL_ERROR)));
  }

  #[test]
  fn a_response_written_at_once_needs_no_flush_timer() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.set_flush_timeout(1, 50);
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.encode_data(1, b"0123456789", true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut response), (200, b"0123456789".to_vec()));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert!(p.server.ending() == 0);
    p.server.flush_timeout(1);
    assert_eq!(p.server.take_counts().tx_flush_timeout, 0);
  }

  #[test]
  fn without_a_flush_timeout_a_response_waits_for_the_window() {
    let (mut p, mut body, _request) =
      waiting_response(true, 0, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert_eq!(read(&mut p, &mut body, false), (b"0123".to_vec(), None));
    assert_eq!(p.server.ending(), 1);
    let _ = body.flow_control().release_capacity(4);
    p.shuttle();
    assert_eq!(
      read(&mut p, &mut body, true),
      (b"456789".to_vec(), Some(Ok(())))
    );
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert!(p.server.ending() == 0);
  }

  #[test]
  fn a_held_response_whose_request_is_still_going_is_reset_at_once() {
    let (mut p, mut body, _request) =
      waiting_response(false, 50, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert_eq!(p.server.take_stream_ends()[..], [(1, StreamEnd::Held)]);
    assert_eq!(p.server.take_counts().tx_reset, 1);
    let (data, end) = read(&mut p, &mut body, true);
    assert!(b"0123".starts_with(&data), "{data:?}");
    assert_eq!(end, Some(Err(Reason::INTERNAL_ERROR)));
    assert!(p.server.ending() == 0);
  }

  #[test]
  fn a_written_response_whose_request_is_still_going_is_reset_after_its_end() {
    let mut p = Peer::new();
    let (mut response, mut request) = p.request(get("http://h/"), false);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.encode_data(1, b"0123456789", true);
    let out = p.server.take_output();
    assert!(
      out.ends_with(&[0, 0, 4, RST_STREAM, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
      "{out:?}"
    );
    assert_eq!(p.server.take_stream_ends()[..], [(1, StreamEnd::Written)]);
    assert_eq!(p.server.take_counts().tx_reset, 1);
    p.io.pipe().input.extend(out);
    p.shuttle();
    assert_eq!(body(&mut p, &mut response), (200, b"0123456789".to_vec()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
      request.poll_reset(&mut cx),
      Poll::Ready(Ok(Reason::NO_ERROR))
    ));
  }

  #[test]
  fn streams_learn_what_became_of_their_end() {
    let (mut p, mut body, _request) =
      waiting_response(true, 50, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_stream_ends()[..], [(1, StreamEnd::Held)]);
    let _ = read(&mut p, &mut body, false);
    assert_eq!(
      p.server.take_stream_ends()[..],
      [],
      "the window is not opened"
    );
    let _ = body.flow_control().release_capacity(4);
    p.shuttle();
    let _ = read(&mut p, &mut body, true);
    assert_eq!(p.server.take_stream_ends()[..], [(1, StreamEnd::Written)]);

    let (mut p, _body, _request) =
      waiting_response(true, 50, |s| s.encode_data(1, b"0123456789", true));
    p.server.take_stream_ends();
    p.server.flush_timeout(1);
    assert_eq!(p.server.take_stream_ends()[..], [(1, StreamEnd::Reset)]);

    let mut p = Peer::new();
    let _kept = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "204")]), true);
    p.shuttle();
    assert_eq!(p.server.take_stream_ends()[..], [(1, StreamEnd::Written)]);
  }

  #[test]
  fn the_client_resetting_a_held_response_ends_it() {
    let (mut p, _body, mut request) =
      waiting_response(true, 50, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_flush_timers(), (vec![(1, 50)], vec![]));
    p.server.take_stream_ends();
    p.server.take_counts();
    request.send_reset(Reason::CANCEL);
    p.shuttle();
    assert!(matches!(
      p.events()[..],
      [Http2Event::Reset {
        stream: 1,
        remote: true
      }]
    ));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![1]));
    assert_eq!(p.server.take_stream_ends()[..], []);
    assert_eq!(p.server.take_counts().rx_reset, 1);
    assert!(p.server.ending() == 0);
  }

  #[test]
  fn a_ping_goes_after_what_h2_wrote_and_its_ack_is_found() {
    let mut p = Peer::new();
    assert_eq!(
      p.server.take_received(),
      (true, false),
      "the client's SETTINGS"
    );
    assert_eq!(p.server.take_received(), (false, false));
    p.server.ping(0x0102_0304_0506_0708);
    let out = p.server.take_output();
    assert!(
      out.ends_with(&[0, 0, 8, PING, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]),
      "{out:?}"
    );
    p.io.pipe().input.extend(out);
    p.shuttle();
    assert_eq!(p.server.take_received(), (false, true));
    let (mut response, _) = p.request(get("http://h/"), true);
    assert!(
      matches!(p.events()[..], [Http2Event::Headers { stream: 1, .. }]),
      "h2 takes an ack it did not ask for"
    );
    assert_eq!(p.server.take_received(), (true, false));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert!(matches!(poll(&mut response), Poll::Ready(Ok(_))));
  }
}

#[cfg(test)]
mod client_tests {
  use super::*;

  /// An [`Http2Client`] talking to an [`Http2Server`] through memory.
  struct Upstream {
    client: Http2Client,
    server: Http2Server,
  }

  impl Upstream {
    fn new() -> Self {
      Self::with(&Http2Settings::default())
    }

    fn with(settings: &Http2Settings) -> Self {
      Self {
        client: Http2Client::new(settings),
        server: Http2Server::new(&Http2Settings::default()),
      }
    }

    /// Starts the client with the request it holds, and moves bytes until neither side writes.
    fn start(&mut self) {
      let out = self.client.start().into_vec();
      self.server.dispatch(&out, false);
      self.shuttle();
    }

    fn shuttle(&mut self) {
      for _ in 0 .. 100 {
        let to_client = self.server.take_output();
        let to_server = self.client.take_output().into_vec();
        if to_client.is_empty() && to_server.is_empty() {
          return;
        }
        self.client.dispatch(&to_client, false);
        self.server.dispatch(&to_server, false);
      }
      panic!("the peers keep writing");
    }

    fn server_events(&mut self) -> Vec<Http2Event> {
      std::iter::from_fn(|| self.server.poll()).collect()
    }

    fn client_events(&mut self) -> Vec<ClientEvent> {
      std::iter::from_fn(|| self.client.poll()).collect()
    }
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn get() -> HeaderMap {
    headers(&[
      (":method", "GET"),
      (":scheme", "http"),
      (":authority", "h"),
      (":path", "/p?q=1"),
    ])
  }

  const S1: StreamId = 1;

  #[test]
  fn the_request_waits_for_the_connection() {
    let mut u = Upstream::new();
    let mut out = Vec::new();
    let mut h = headers(&[
      (":method", "POST"),
      (":scheme", "http"),
      (":authority", "h"),
      (":path", "/p"),
      ("host", "h"),
      ("connection", "keep-alive"),
      ("te", "trailers"),
      ("x-a", "1"),
    ]);
    u.client.encode_request_headers(&h, false, &mut out);
    u.client.encode_request_data(b"ab", false, &mut out);
    u.client
      .encode_request_trailers(&headers(&[("x-t", "2")]), &mut out);
    assert!(out.is_empty());
    assert!(u.client.awaits_connection());
    h.set_in_place(b":authority", b"rewritten");
    u.client.rewrite_head(&h);
    u.start();
    assert!(!u.client.awaits_connection());
    assert_eq!(
      u.server_events(),
      [
        Http2Event::Headers {
          stream: S1,
          headers: headers(&[
            (":method", "POST"),
            (":scheme", "http"),
            (":authority", "rewritten"),
            (":path", "/p"),
            ("te", "trailers"),
            ("x-a", "1"),
          ]),
          end_stream: false,
        },
        Http2Event::Data {
          stream: S1,
          data: b"ab".to_vec().into(),
          end_stream: false,
          more: false,
        },
        Http2Event::Trailers {
          stream: S1,
          trailers: headers(&[("x-t", "2")]),
        },
      ]
    );
  }

  #[test]
  fn empty_request_trailers_go_out_as_the_end_of_the_body() {
    let mut u = Upstream::new();
    let mut out = Vec::new();
    u.client.encode_request_headers(&get(), false, &mut out);
    u.start();
    u.server_events();
    u.client.encode_request_data(b"x", false, &mut out);
    u.client
      .encode_request_trailers(&HeaderMap::new(), &mut out);
    u.server.dispatch(&out, false);
    assert_eq!(
      u.server_events(),
      [
        Http2Event::Data {
          stream: S1,
          data: b"x".to_vec().into(),
          end_stream: false,
          more: false,
        },
        Http2Event::Data {
          stream: S1,
          data: Body::default(),
          end_stream: true,
          more: false,
        },
      ]
    );
  }

  #[test]
  fn empty_request_trailers_held_for_the_connection_end_the_body() {
    let mut u = Upstream::new();
    let mut out = Vec::new();
    u.client.encode_request_headers(&get(), false, &mut out);
    u.client
      .encode_request_trailers(&HeaderMap::new(), &mut out);
    u.start();
    let events = u.server_events();
    assert_eq!(
      events[1 ..],
      [Http2Event::Data {
        stream: S1,
        data: Body::default(),
        end_stream: true,
        more: false,
      }]
    );
  }

  #[test]
  fn the_request_goes_at_once_after_the_start() {
    let mut u = Upstream::new();
    let mut out = Vec::new();
    u.client.encode_request_headers(&get(), false, &mut out);
    u.start();
    u.server_events();
    u.client.encode_request_data(b"x", true, &mut out);
    assert!(!out.is_empty());
    u.server.dispatch(&out, false);
    assert_eq!(
      u.server_events(),
      [Http2Event::Data {
        stream: S1,
        data: b"x".to_vec().into(),
        end_stream: true,
        more: false,
      }]
    );
  }

  #[test]
  fn responses_come_as_events() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    u.server_events();
    u.server
      .encode_informational(S1, &headers(&[(":status", "103"), ("link", "</a>")]));
    u.server.encode_headers(
      S1,
      &headers(&[(":status", "200"), ("x-r", "1"), ("connection", "close")]),
      false,
    );
    u.server.encode_data(S1, b"ok", false);
    u.server
      .encode_trailers(S1, &headers(&[("grpc-status", "0")]));
    u.shuttle();
    assert_eq!(
      u.client_events(),
      [
        ClientEvent::Informational(headers(&[(":status", "103"), ("link", "</a>")])),
        ClientEvent::Headers {
          headers: headers(&[(":status", "200"), ("x-r", "1")]),
          end_stream: false,
        },
        ClientEvent::Data {
          data: b"ok".to_vec().into(),
          end_stream: false,
        },
        ClientEvent::Trailers(headers(&[("grpc-status", "0")])),
      ]
    );
    assert!(u.client.is_idle());
  }

  #[test]
  fn a_response_can_end_with_its_headers_or_an_empty_frame() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    u.server
      .encode_headers(S1, &headers(&[(":status", "204")]), true);
    u.shuttle();
    assert_eq!(
      u.client_events(),
      [ClientEvent::Headers {
        headers: headers(&[(":status", "204")]),
        end_stream: true,
      }]
    );

    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    u.server
      .encode_headers(S1, &headers(&[(":status", "200")]), false);
    u.server.encode_data(S1, b"", true);
    u.shuttle();
    assert_eq!(
      u.client_events(),
      [
        ClientEvent::Headers {
          headers: headers(&[(":status", "200")]),
          end_stream: false,
        },
        ClientEvent::Data {
          data: Body::default(),
          end_stream: true,
        },
      ]
    );
  }

  #[test]
  fn a_reset_stream_is_a_remote_reset() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    u.server.reset(S1);
    u.shuttle();
    assert_eq!(
      u.client_events(),
      [ClientEvent::Error(CodecError::RemoteReset)]
    );
  }

  #[test]
  fn a_refused_stream_is_told_apart() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    // RST_STREAM(1, REFUSED_STREAM).
    u.client
      .dispatch(&[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7], false);
    assert_eq!(
      u.client_events(),
      [ClientEvent::Error(CodecError::RemoteRefusedStreamReset)]
    );
  }

  #[test]
  fn a_closed_connection_ends_the_response_early() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    u.server
      .encode_headers(S1, &headers(&[(":status", "200")]), false);
    u.shuttle();
    u.client_events();
    u.client.dispatch(&[], true);
    assert_eq!(
      u.client_events(),
      [ClientEvent::Error(CodecError::PrematureClose)]
    );
  }

  #[test]
  fn an_upstream_that_does_not_speak_http2_is_a_protocol_error() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.client.start();
    u.client
      .dispatch(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
    assert_eq!(
      u.client_events(),
      [ClientEvent::Error(CodecError::BadRequest(
        "http2.protocol_error"
      ))]
    );
  }

  #[test]
  fn a_request_without_a_method_cannot_be_sent() {
    let mut u = Upstream::new();
    u.client
      .encode_request_headers(&headers(&[(":path", "/")]), true, &mut Vec::new());
    u.client.start();
    assert_eq!(
      u.client_events(),
      [ClientEvent::Error(CodecError::BadRequest(
        "http2.invalid_request"
      ))]
    );
  }

  #[test]
  fn a_large_response_opens_the_windows() {
    let small = Http2Settings {
      initial_stream_window_size: 65_535,
      initial_connection_window_size: 65_535,
      ..Http2Settings::default()
    };
    let mut u = Upstream::with(&small);
    u.client
      .encode_request_headers(&get(), true, &mut Vec::new());
    u.start();
    u.server
      .encode_headers(S1, &headers(&[(":status", "200")]), false);
    u.server.encode_data(S1, &vec![b'a'; 300_000], true);
    u.shuttle();
    let mut body = 0;
    let mut ended = false;
    for e in u.client_events() {
      if let ClientEvent::Data { data, end_stream } = e {
        body += data.len();
        ended |= end_stream;
      }
    }
    assert_eq!((body, ended), (300_000, true));
  }
}
