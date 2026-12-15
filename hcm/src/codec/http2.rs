//! The downstream HTTP/2 codec: the `h2` crate's server, driven sans-IO over in-memory buffers.
//! Every call drives the connection until it can't progress, so a no-op waker is enough.

use super::http1::ClientEvent;
use super::wake::{Wake, Wakes};
use super::{CodecError, StreamId};
use crate::body::Body;
use crate::headers::HeaderMap;
use bytes::Bytes;
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyLoadShedPoint;
use h2::server::{Connection, Handshake, SendResponse};
use h2::{FlowControl, Reason, RecvStream, SendStream};
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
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

/// `http2_protocol_options`, as the downstream codec applies them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Settings {
  pub max_concurrent_streams: u32,
  pub initial_stream_window_size: u32,
  pub initial_connection_window_size: u32,
  pub hpack_table_size: u32,
  pub max_header_list_size: u32,
  pub allow_connect: bool,
  pub keepalive: Option<Keepalive>,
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
      allow_connect: false,
      keepalive: None,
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
  },
  Trailers {
    stream: StreamId,
    trailers: HeaderMap,
  },
  /// The peer reset `stream`, or, not `remote`, the codec did as the peer broke the protocol on
  /// it.
  Reset { stream: StreamId, remote: bool },
  /// The connection failed, and is going away. A `protocol` error is the peer breaking HTTP/2;
  /// otherwise the peer closed the connection or went away with an error.
  Error { protocol: bool },
}

/// Bytes written to the connection and not read yet, as the chunks they came in, so that more of
/// them never moves those before.
#[derive(Default)]
struct Input {
  chunks: std::collections::VecDeque<Vec<u8>>,
  /// How much of the first chunk was read.
  read: usize,
  len: usize,
}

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

impl Pipe {
  /// Whether there is nothing to read.
  fn drained(&self) -> bool {
    self.input.is_empty() && self.lent_read == self.lent.len()
  }
}

#[derive(Clone, Default)]
struct MemIo(Rc<RefCell<Pipe>>);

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

enum State {
  Handshaking(Handshake<MemIo, Bytes>),
  Open(Connection<MemIo, Bytes>),
  Closed,
}

struct Stream {
  recv: Option<RecvStream>,
  respond: SendResponse<Bytes>,
  send: Option<SendStream<Bytes>>,
  /// What releases the stream's received bytes, which opens the peer's windows again.
  flow: Option<FlowControl>,
  /// While the stream is read disabled, the bytes it received are not released.
  read_disabled: u32,
  unreleased: usize,
  /// The body and trailers the stream received while read disabled.
  deferred: Vec<Http2Event>,
  /// `setFlushTimeout`.
  flush_timeout_ms: u64,
  wake: Arc<Wake>,
  waker: Waker,
}

/// A stream whose response ended in the codec, until its end is written.
struct Ending {
  /// What sends the body, which a response of headers alone has none of.
  send: Option<SendStream<Bytes>>,
  flush_timeout_ms: u64,
  /// The request was still going when the response ended.
  request_open: bool,
  /// Whether its end was found held back, after which it was told.
  held: bool,
  /// Whether its flush timer was asked for.
  timed: bool,
  waker: Waker,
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

pub struct Http2Server {
  io: MemIo,
  state: State,
  streams: BTreeMap<StreamId, Stream>,
  events: VecDeque<Http2Event>,
  /// The largest id of a stream the peer opened.
  last_stream: u32,
  /// Whether new streams are refused, after the last `GOAWAY`.
  refusing: bool,
  /// `http2_server_reset_stream_on_begin_headers`: a new stream is refused while it sheds load.
  refuse_point: Option<Arc<dyn EnvoyLoadShedPoint>>,
  /// Bodies were released since the codec last ran, so it owes the peer window updates.
  released: bool,
  /// What streams that were enabled again had deferred, which comes before the other events.
  resumed: VecDeque<Http2Event>,
  counts: Http2Counts,
  /// Where the frames written so far leave off.
  written: FrameScanner,
  /// Where the frames read so far leave off, after the client's connection preface.
  read: FrameScanner,
  /// Frames other than a `PING` ack were read since [`Http2Server::take_received`].
  received_frames: bool,
  /// A `PING` ack was read since [`Http2Server::take_received`].
  received_ping_ack: bool,
  /// The streams whose response ended but is not all written.
  ending: BTreeMap<StreamId, Ending>,
  /// The flush timers to start, with their timeouts, and to stop, since they were last taken.
  flush_timers: (Vec<(StreamId, u64)>, Vec<StreamId>),
  /// What became of the ends of streams, since it was last taken.
  stream_ends: Vec<(StreamId, StreamEnd)>,
  /// The streams `h2` has news of, which are all that is polled.
  wakes: Arc<Wakes>,
  ready: Vec<u32>,
}

impl Drop for Http2Server {
  fn drop(&mut self) {
    self.wakes.close();
  }
}

/// What Envoy's codec counts in its `http2.*` stats, since they were last taken.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Http2Counts {
  pub rx_reset: u64,
  pub tx_reset: u64,
  pub trailers: u64,
  pub stream_refused_errors: u64,
  pub goaway_sent: u64,
  pub tx_flush_timeout: u64,
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const PING: u8 = 6;
const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const CLIENT_PREFACE_LEN: usize = 24;

/// A frame a [`FrameScanner`] read through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
  kind: u8,
  flags: u8,
  stream: u32,
  /// The error code of a `RST_STREAM` frame.
  code: Option<u32>,
}

impl Frame {
  /// Whether the frame ends its stream on the sender's side.
  fn ends_stream(&self) -> bool {
    self.kind == RST_STREAM || (matches!(self.kind, DATA | HEADERS) && self.flags & END_STREAM != 0)
  }
}

/// Follows the frames of a byte stream across the chunks it comes in.
#[derive(Debug, Default)]
struct FrameScanner {
  /// The bytes before the frames, such as the client's connection preface, still to come.
  skip: usize,
  header: [u8; 9],
  header_len: usize,
  /// The payload bytes of the frame being read that are still to come.
  left: usize,
  /// The type, flags and stream of the frame being read, and the error code of a `RST_STREAM`
  /// frame as far as it has come.
  current: Option<(u8, u8, u32, Option<RstCode>)>,
}

/// The error code of a `RST_STREAM` frame as far as it has come, and how many of its bytes.
type RstCode = ([u8; 4], usize);

impl FrameScanner {
  fn after(skip: usize) -> Self {
    Self {
      skip,
      ..Self::default()
    }
  }

  /// The frames that `bytes` completes.
  fn frames(&mut self, mut bytes: &[u8]) -> SmallVec<[Frame; 4]> {
    let skipped = self.skip.min(bytes.len());
    self.skip -= skipped;
    bytes = &bytes[skipped ..];
    let mut frames = SmallVec::new();
    loop {
      if self.left == 0 {
        if let Some((kind, flags, stream, code)) = self.current.take() {
          let code = code
            .filter(|(_, n)| *n == 4)
            .map(|(c, _)| u32::from_be_bytes(c));
          frames.push(Frame {
            kind,
            flags,
            stream,
            code,
          });
        }
        if bytes.is_empty() {
          break;
        }
        let n = (9 - self.header_len).min(bytes.len());
        self.header[self.header_len .. self.header_len + n].copy_from_slice(&bytes[.. n]);
        self.header_len += n;
        bytes = &bytes[n ..];
        if self.header_len < 9 {
          break;
        }
        self.header_len = 0;
        let h = self.header;
        self.left = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
        let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
        self.current = Some((
          h[3],
          h[4],
          stream,
          (h[3] == RST_STREAM).then_some(([0; 4], 0)),
        ));
        continue;
      }
      if bytes.is_empty() {
        break;
      }
      let n = self.left.min(bytes.len());
      if let Some((_, _, _, Some((code, have)))) = self.current.as_mut() {
        let wanted = 4usize.saturating_sub(*have).min(n);
        code[*have .. *have + wanted].copy_from_slice(&bytes[.. wanted]);
        *have += wanted;
      }
      self.left -= n;
      bytes = &bytes[n ..];
    }
    frames
  }
}

impl Http2Server {
  pub fn new(settings: &Http2Settings) -> Self {
    let io = MemIo::default();
    let mut builder = h2::server::Builder::new();
    builder
      .max_concurrent_streams(settings.max_concurrent_streams)
      .initial_window_size(settings.initial_stream_window_size)
      .initial_connection_window_size(settings.initial_connection_window_size)
      .header_table_size(settings.hpack_table_size)
      .max_header_list_size(settings.max_header_list_size);
    if settings.allow_connect {
      builder.enable_connect_protocol();
    }
    let mut server = Self {
      state: State::Handshaking(builder.handshake(io.clone())),
      io,
      streams: BTreeMap::new(),
      events: VecDeque::new(),
      last_stream: 0,
      refusing: false,
      refuse_point: None,
      released: false,
      resumed: VecDeque::new(),
      counts: Http2Counts::default(),
      written: FrameScanner::default(),
      read: FrameScanner::after(CLIENT_PREFACE_LEN),
      received_frames: false,
      received_ping_ack: false,
      ending: BTreeMap::new(),
      flush_timers: Default::default(),
      stream_ends: Vec::new(),
      wakes: Wakes::new(),
      ready: Vec::new(),
    };
    server.drive();
    server
  }

  pub fn refuse_streams_at(&mut self, point: Option<Arc<dyn EnvoyLoadShedPoint>>) {
    self.refuse_point = point;
  }

  /// Feeds downstream bytes. `end_stream` reports that the downstream half-closed.
  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    let mut resets = Vec::new();
    for frame in self.read.frames(data) {
      if frame.kind == PING && frame.flags & ACK != 0 {
        self.received_ping_ack = true;
      } else {
        self.received_frames = true;
      }
      if frame.kind == RST_STREAM {
        resets.push(StreamId::from(frame.stream));
      }
    }
    let io = self.io.clone();
    io.feed(data, end_stream, || self.drive());
    // `h2` drops a reset of a stream whose response ended, though the response waits for the
    // window, where Envoy's codec closes the stream.
    for id in resets {
      let Some(e) = self.ending.remove(&id) else {
        continue;
      };
      if e.timed {
        self.flush_timers.1.push(id);
      }
      self.counts.rx_reset += 1;
      self.events.push_back(Http2Event::Reset {
        stream: id,
        remote: true,
      });
    }
  }

  pub fn poll(&mut self) -> Option<Http2Event> {
    if let Some(event) = self.resumed.pop_front() {
      return Some(event);
    }
    while let Some(event) = self.events.pop_front() {
      let event = self.take(event);
      if self.events.is_empty() && std::mem::take(&mut self.released) {
        self.drive();
      }
      if event.is_some() {
        return event;
      }
    }
    None
  }

  /// A body is released as it is taken, as Envoy's codec consumes a `DATA` frame before it decodes
  /// the next one. A read disabled stream's body is not released, and it and the trailers wait for
  /// the stream to be enabled again, as `decodeData` buffers them.
  fn take(&mut self, event: Http2Event) -> Option<Http2Event> {
    let (Http2Event::Data { stream, .. } | Http2Event::Trailers { stream, .. }) = &event else {
      return Some(event);
    };
    let Some(s) = self.streams.get_mut(stream) else {
      return Some(event);
    };
    if s.read_disabled == 0 {
      if let (Http2Event::Data { data, .. }, Some(flow)) = (&event, s.flow.as_mut()) {
        let _ = flow.release_capacity(data.len());
        self.released = true;
      }
      return Some(event);
    }
    if let Http2Event::Data { data, .. } = &event {
      s.unreleased += data.len();
    }
    match (s.deferred.last_mut(), event) {
      (
        Some(Http2Event::Data {
          data: held,
          end_stream: held_end,
          ..
        }),
        Http2Event::Data {
          data, end_stream, ..
        },
      ) => {
        held.make_mut().extend_from_slice(&data);
        *held_end |= end_stream;
      },
      (_, event) => s.deferred.push(event),
    }
    None
  }

  /// The bytes to write downstream, after which the streams whose response ended learn what
  /// became of their end. One held back gets a flush timer, as Envoy's codec's `onLocalEndStream`
  /// does with pending data, unless its request is still going: Envoy's codec then resets it at its
  /// next write, as the connection manager asked.
  pub fn take_output(&mut self) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
      let chunk = std::mem::take(&mut self.io.pipe().output);
      let mut ended = false;
      for f in self.written.frames(&chunk) {
        if f.kind == RST_STREAM {
          self.counts.tx_reset += 1;
          if f.code == Some(u32::from(Reason::REFUSED_STREAM)) {
            self.counts.stream_refused_errors += 1;
          }
        }
        if !f.ends_stream() {
          continue;
        }
        let id = StreamId::from(f.stream);
        if let Some(e) = self.ending.remove(&id) {
          ended = true;
          if e.timed {
            self.flush_timers.1.push(id);
          }
          self.stream_ends.push((id, StreamEnd::Written));
        }
      }
      if out.is_empty() {
        out = chunk;
      } else {
        out.extend_from_slice(&chunk);
      }
      let mut reset = Vec::new();
      for (id, e) in self.ending.iter_mut().filter(|(_, e)| !e.held) {
        e.held = true;
        self.stream_ends.push((*id, StreamEnd::Held));
        if e.request_open {
          reset.push(*id);
        } else if e.flush_timeout_ms > 0 {
          e.timed = true;
          self.flush_timers.0.push((*id, e.flush_timeout_ms));
        }
      }
      for id in reset {
        if let Some(send) = self.ending.remove(&id).and_then(|e| e.send) {
          ended = true;
          let mut send = send;
          send.send_reset(Reason::INTERNAL_ERROR);
        }
      }
      // Once the last handle of a stream whose request is still going drops, `h2` resets it.
      if !ended {
        break;
      }
      self.drive();
    }
    out
  }

  /// What became of the ends of streams whose response ended, since this was last called.
  pub fn take_stream_ends(&mut self) -> Vec<(StreamId, StreamEnd)> {
    std::mem::take(&mut self.stream_ends)
  }

  /// `setFlushTimeout`: how long the rest of `stream`'s response may wait for the client's window
  /// once it ended; 0 is for ever.
  pub fn set_flush_timeout(&mut self, stream: StreamId, ms: u64) {
    if let Some(s) = self.streams.get_mut(&stream) {
      s.flush_timeout_ms = ms;
    }
  }

  /// The flush timers to start, with their timeouts, and to stop, since they were last taken.
  pub fn take_flush_timers(&mut self) -> (Vec<(StreamId, u64)>, Vec<StreamId>) {
    std::mem::take(&mut self.flush_timers)
  }

  /// `onPendingFlushTimer`: what is left of `stream`'s response is dropped for a reset.
  pub fn flush_timeout(&mut self, stream: StreamId) {
    let Some(e) = self.ending.remove(&stream) else {
      return;
    };
    self.counts.tx_flush_timeout += 1;
    if let Some(mut send) = e.send {
      send.send_reset(Reason::INTERNAL_ERROR);
    }
    self.stream_ends.push((stream, StreamEnd::Reset));
    self.drive();
  }

  /// What the `http2.*` stats count since they were last taken, the bytes written included once
  /// they are taken.
  pub fn take_counts(&mut self) -> Http2Counts {
    std::mem::take(&mut self.counts)
  }

  pub fn is_closed(&self) -> bool {
    matches!(self.state, State::Closed)
  }

  /// Whether `stream` is open on the codec, with a response to send.
  pub fn has_stream(&self, stream: StreamId) -> bool {
    self.streams.contains_key(&stream)
  }

  pub fn encode_informational(&mut self, stream: StreamId, headers: &HeaderMap) {
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    if let Some(response) = response(headers) {
      let _ = s.respond.send_informational(response);
    }
    self.drive();
  }

  pub fn encode_headers(&mut self, stream: StreamId, headers: &HeaderMap, end_stream: bool) {
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    // `transformUpgradeResponseFromH1toH2`.
    let upgraded;
    let headers = if crate::upgrade::is_upgrade(headers) {
      let mut h = headers.clone();
      if h.get(b":status") == Some(b"101") {
        h.set_in_place(b":status", b"200");
      }
      h.remove(b"upgrade");
      h.remove(b"connection");
      if h.get(b"content-length") == Some(b"0") {
        h.remove(b"content-length");
      }
      upgraded = h;
      &upgraded
    } else {
      headers
    };
    s.wake.queue();
    match response(headers).map(|r| s.respond.send_response(r, end_stream)) {
      Some(Ok(send)) if !end_stream => s.send = Some(send),
      Some(Ok(_)) => self.finish(stream),
      _ => self.reset(stream),
    }
    self.drive();
  }

  pub fn encode_data(&mut self, stream: StreamId, data: &[u8], end_stream: bool) {
    self.send_data(stream, Bytes::copy_from_slice(data), end_stream);
  }

  /// `encode_data`, which keeps `data` as it is instead of copying it.
  pub fn encode_data_owned(&mut self, stream: StreamId, data: impl Into<Body>, end_stream: bool) {
    self.send_data(stream, data.into().into_bytes(), end_stream);
  }

  fn send_data(&mut self, stream: StreamId, data: Bytes, end_stream: bool) {
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    s.wake.queue();
    let Some(send) = s.send.as_mut() else {
      return;
    };
    if send.send_data(data, end_stream).is_err() {
      self.reset(stream);
    } else if end_stream {
      self.finish(stream);
    }
    self.drive();
  }

  /// Empty trailers end the body instead, as Envoy's codec does.
  pub fn encode_trailers(&mut self, stream: StreamId, trailers: &HeaderMap) {
    if trailers.is_empty() {
      return self.encode_data(stream, &[], true);
    }
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    s.wake.queue();
    let Some(send) = s.send.as_mut() else {
      return;
    };
    if send.send_trailers(header_map(trailers)).is_err() {
      self.reset(stream);
    } else {
      self.finish(stream);
    }
    self.drive();
  }

  /// Stops opening the peer's windows for what `stream` receives, as Envoy's codec does for a read
  /// disabled stream, or undoes a stop. The stop ends with the stream.
  pub fn read_disable(&mut self, stream: StreamId, disable: bool) {
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    if disable {
      s.read_disabled += 1;
      return;
    }
    s.read_disabled = s.read_disabled.saturating_sub(1);
    if s.read_disabled > 0 {
      return;
    }
    self.resumed.extend(s.deferred.drain(..));
    if s.unreleased == 0 {
      return;
    }
    let unreleased = std::mem::take(&mut s.unreleased);
    if let Some(flow) = s.flow.as_mut() {
      let _ = flow.release_capacity(unreleased);
    }
    s.wake.queue();
    self.drive();
  }

  /// Resets `stream`, whose response is not complete, with `INTERNAL_ERROR` as Envoy's codec
  /// resets a stream locally.
  pub fn reset(&mut self, stream: StreamId) {
    self.reset_with(stream, ResetCode::Internal);
  }

  /// `reset`, with the error code `reasonToReset` gives for why the stream ends.
  pub fn reset_with(&mut self, stream: StreamId, code: ResetCode) {
    let reason = match code {
      ResetCode::Internal => Reason::INTERNAL_ERROR,
      ResetCode::Connect => Reason::CONNECT_ERROR,
      ResetCode::Protocol => Reason::PROTOCOL_ERROR,
    };
    if let Some(mut s) = self.streams.remove(&stream) {
      match s.send.as_mut() {
        Some(send) => send.send_reset(reason),
        None => s.respond.send_reset(reason),
      }
    }
    self.drive();
  }

  /// `shutdownNotice`: a `GOAWAY` with the largest stream id, so that the peer opens no more.
  /// Whether frames other than a `PING` ack, and whether a `PING` ack, were read since this was
  /// last called.
  pub fn take_received(&mut self) -> (bool, bool) {
    (
      std::mem::take(&mut self.received_frames),
      std::mem::take(&mut self.received_ping_ack),
    )
  }

  /// `sendKeepalive`: a `PING` with `opaque` after what `h2` wrote, which acks the peer's but sends
  /// its own only for its users.
  pub fn ping(&mut self, opaque: u64) {
    if matches!(self.state, State::Closed) {
      return;
    }
    self.drive();
    let mut frame = vec![0, 0, 8, PING, 0, 0, 0, 0, 0];
    frame.extend_from_slice(&opaque.to_be_bytes());
    self.io.pipe().output.extend_from_slice(&frame);
  }

  pub fn shutdown_notice(&mut self) {
    self.go_away(0x7fff_ffff);
  }

  /// `goAway`: a `GOAWAY` with the last stream the peer opened, after which its new streams are
  /// refused.
  pub fn go_away_now(&mut self) {
    self.refusing = true;
    if self.go_away(self.last_stream) {
      self.counts.goaway_sent += 1;
    }
  }

  /// Writes a `GOAWAY` frame with no error after what `h2` wrote, which sends one only with a
  /// `PING` or with every stream reset.
  fn go_away(&mut self, last_stream: u32) -> bool {
    // While the client's preface is awaited, `h2` already wrote the `SETTINGS` a `GOAWAY` follows.
    if matches!(self.state, State::Closed) {
      return false;
    }
    self.drive();
    let mut frame = vec![0, 0, 8, 7, 0, 0, 0, 0, 0];
    frame.extend_from_slice(&(last_stream & 0x7fff_ffff).to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    self.io.pipe().output.extend_from_slice(&frame);
    true
  }

  /// The response to `stream` is complete. Once it is written, `h2` resets the stream if its
  /// request is still going, as `doEndStream` does.
  fn finish(&mut self, stream: StreamId) {
    if let Some(s) = self.streams.remove(&stream) {
      s.wake.queue();
      self.ending.insert(
        stream,
        Ending {
          send: s.send,
          flush_timeout_ms: s.flush_timeout_ms,
          request_open: s.recv.is_some(),
          held: false,
          timed: false,
          waker: s.waker,
        },
      );
    }
  }

  fn drive(&mut self) {
    let mut cx = Context::from_waker(Waker::noop());
    loop {
      let mut progress = false;
      if let State::Handshaking(h) = &mut self.state {
        match Pin::new(h).poll(&mut cx) {
          Poll::Ready(Ok(c)) => self.state = State::Open(c),
          Poll::Ready(Err(e)) => self.fail(&e),
          Poll::Pending => return,
        }
      }
      let State::Open(c) = &mut self.state else {
        return;
      };
      match c.poll_accept(&mut cx) {
        Poll::Ready(Some(Ok((request, respond)))) => {
          progress = true;
          self.accept(request, respond);
        },
        Poll::Ready(Some(Err(e))) => {
          self.fail(&e);
          return;
        },
        Poll::Ready(None) => {
          self.close_streams();
          self.state = State::Closed;
          return;
        },
        Poll::Pending => {},
      }
      progress |= self.read_streams();
      if !progress {
        return;
      }
    }
  }

  fn fail(&mut self, e: &h2::Error) {
    self.close_streams();
    self.state = State::Closed;
    self.events.push_back(Http2Event::Error {
      protocol: e.is_library(),
    });
  }

  /// The connection is over: its streams are reset, the newest first, as `resetAllStreams` takes
  /// them.
  fn close_streams(&mut self) {
    for (stream, _) in std::mem::take(&mut self.streams).into_iter().rev() {
      self.events.push_back(Http2Event::Reset {
        stream,
        remote: true,
      });
    }
  }

  fn accept(&mut self, request: http::Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let id = respond.stream_id().as_u32();
    if self.refusing && id > self.last_stream {
      respond.send_reset(Reason::REFUSED_STREAM);
      return;
    }
    self.last_stream = self.last_stream.max(id);
    if crate::overload::sheds(&self.refuse_point) {
      respond.send_reset(Reason::REFUSED_STREAM);
      return;
    }
    let stream = StreamId::from(id);
    let (parts, mut recv) = request.into_parts();
    // `h2` keeps no order of pseudo-headers, so they are in the order clients send them.
    // `transformUpgradeRequestFromH2toH1`: an extended `CONNECT` is an HTTP/1.1 upgrade.
    let protocol = parts.extensions.get::<h2::ext::Protocol>();
    let upgrade = protocol
      .map(|p| p.as_str())
      .filter(|p| parts.method == http::Method::CONNECT && *p != "bytestream");
    let bytes = parts.uri.path().len()
      + parts
        .headers
        .iter()
        .map(|(n, v)| n.as_str().len() + v.len())
        .sum::<usize>()
      + 64;
    let mut headers = HeaderMap::with_capacity(parts.headers.len() + 5, bytes);
    headers.add(
      b":method",
      match upgrade {
        Some(_) => b"GET",
        None => parts.method.as_str().as_bytes(),
      },
    );
    if let Some(s) = parts.uri.scheme_str() {
      headers.add(b":scheme", s.as_bytes());
    }
    let authority = parts.uri.authority().map(|a| a.as_str().as_bytes());
    if let Some(a) = authority {
      headers.add(b":authority", a);
    }
    if let Some(p) = protocol.filter(|_| upgrade.is_none()) {
      headers.add(b":protocol", p.as_str().as_bytes());
    }
    if let Some(pq) = parts.uri.path_and_query() {
      if upgrade.is_some() || parts.method != http::Method::CONNECT || pq.as_str() != "/" {
        headers.add(b":path", pq.as_str().as_bytes());
      }
    }
    let mut cookies: Vec<&[u8]> = Vec::new();
    for (name, value) in &parts.headers {
      let (name, value) = (name.as_str().as_bytes(), value.as_bytes());
      if name == b"cookie" {
        cookies.push(value);
      } else if name == b"host" && authority.is_none() {
        headers.add(b":authority", value);
      } else {
        headers.add(name, value);
      }
    }
    if !cookies.is_empty() {
      headers.add(b"cookie", &cookies.join(&b"; "[..]));
    }
    if let Some(p) = upgrade {
      headers.set_in_place(b"upgrade", p.as_bytes());
      headers.set_in_place(b"connection", b"upgrade");
    }
    let end_stream = recv.is_end_stream();
    let (wake, waker) = Wake::new(id, &self.wakes);
    wake.queue();
    self.events.push_back(Http2Event::Headers {
      stream,
      headers,
      end_stream,
    });
    self.streams.insert(
      stream,
      Stream {
        flow: (!end_stream).then(|| recv.flow_control().clone()),
        recv: (!end_stream).then_some(recv),
        respond,
        send: None,
        read_disabled: 0,
        unreleased: 0,
        deferred: Vec::new(),
        flush_timeout_ms: 0,
        wake,
        waker,
      },
    );
  }

  /// Reads the bodies, trailers and resets of the streams `h2` woke, in the order of their ids. A
  /// stream that had news is read again.
  fn read_streams(&mut self) -> bool {
    self.wakes.take(&mut self.ready);
    if self.ready.is_empty() {
      return false;
    }
    let mut progress = false;
    let mut reset = Vec::new();
    for &id in &self.ready {
      let id = StreamId::from(id);
      let Some(e) = self.ending.get_mut(&id) else {
        continue;
      };
      let mut cx = Context::from_waker(&e.waker);
      let Some(Poll::Ready(r)) = e.send.as_mut().map(|s| s.poll_reset(&mut cx)) else {
        continue;
      };
      progress = true;
      reset.push((id, e.timed));
      if r.is_ok() {
        self.counts.rx_reset += 1;
        self.events.push_back(Http2Event::Reset {
          stream: id,
          remote: true,
        });
      } else {
        self.stream_ends.push((id, StreamEnd::Reset));
      }
    }
    for (id, timed) in reset {
      self.ending.remove(&id);
      if timed {
        self.flush_timers.1.push(id);
      }
    }
    let mut gone = Vec::new();
    for &id in &self.ready {
      let id = StreamId::from(id);
      let Some(s) = self.streams.get_mut(&id) else {
        continue;
      };
      let waker = s.waker.clone();
      let mut cx = Context::from_waker(&waker);
      let cx = &mut cx;
      let mut moved = false;
      // While the request goes on, its body tells whether the peer or `h2` reset the stream, after
      // what came before the reset.
      if s.recv.is_none() {
        let reset = match s.send.as_mut() {
          Some(send) => send.poll_reset(cx),
          None => s.respond.poll_reset(cx),
        };
        if let Poll::Ready(r) = reset {
          progress = true;
          if r.is_ok() {
            self.counts.rx_reset += 1;
          }
          gone.push(id);
          self.events.push_back(Http2Event::Reset {
            stream: id,
            remote: r.is_ok(),
          });
        }
        continue;
      }
      while let Some(recv) = s.recv.as_mut() {
        match recv.poll_data(cx) {
          Poll::Ready(Some(Ok(data))) => {
            progress = true;
            moved = true;
            let end_stream = recv.is_end_stream();
            self.events.push_back(Http2Event::Data {
              stream: id,
              data: data.into(),
              end_stream,
            });
            if end_stream {
              s.recv = None;
            }
          },
          Poll::Ready(Some(Err(e))) => {
            progress = true;
            moved = true;
            gone.push(id);
            self.counts.rx_reset += u64::from(e.is_reset() && e.is_remote());
            self.events.push_back(Http2Event::Reset {
              stream: id,
              remote: e.is_remote(),
            });
            break;
          },
          Poll::Ready(None) => match recv.poll_trailers(cx) {
            Poll::Ready(Ok(trailers)) => {
              progress = true;
              moved = true;
              self.counts.trailers += u64::from(trailers.is_some());
              self.events.push_back(match trailers {
                Some(t) => Http2Event::Trailers {
                  stream: id,
                  trailers: headers_of(&t),
                },
                None => Http2Event::Data {
                  stream: id,
                  data: Body::default(),
                  end_stream: true,
                },
              });
              s.recv = None;
            },
            Poll::Ready(Err(e)) => {
              progress = true;
              moved = true;
              gone.push(id);
              self.counts.rx_reset += u64::from(e.is_reset() && e.is_remote());
              self.events.push_back(Http2Event::Reset {
                stream: id,
                remote: e.is_remote(),
              });
              break;
            },
            Poll::Pending => break,
          },
          Poll::Pending => break,
        }
      }
      if moved {
        s.wake.queue();
      }
    }
    for id in gone {
      self.streams.remove(&id);
    }
    progress
  }
}

/// What the client holds until its connection is ready.
enum Held {
  Headers(HeaderMap, bool),
  Data(Body, bool),
  Trailers(HeaderMap),
}

/// The upstream HTTP/2 codec: the `h2` crate's client, sending one request on its connection.
/// Until the connection is ready, it holds the request, which it starts once [`Self::start`] is
/// called.
pub struct Http2Client {
  settings: Http2Settings,
  io: MemIo,
  /// The connection, which other streams can share.
  core: Option<Rc<RefCell<Core>>>,
  response: Option<h2::client::ResponseFuture>,
  body: Option<SendStream<Bytes>>,
  recv: Option<RecvStream>,
  held: Vec<Held>,
  started: bool,
  events: VecDeque<ClientEvent>,
  /// The response ended, or the stream failed: nothing more comes.
  done: bool,
  failed: bool,
}

/// An HTTP/2 upstream connection: the `h2` client, which runs on the bytes of `io`.
struct Core {
  conn: Option<h2::client::Connection<MemIo, Bytes>>,
  /// Kept while a stream is in flight: dropping it can close the connection.
  send: h2::client::SendRequest<Bytes>,
  /// The streams the connection opened, on earlier tries included.
  streams: u32,
}

/// The session of an HTTP/2 upstream connection: what the connection keeps in the TCP connection
/// pool between streams, and what streams that share the connection hold.
#[derive(Clone)]
pub struct Http2Session {
  io: MemIo,
  core: Rc<RefCell<Core>>,
}

impl Http2Session {
  /// The connection can take another stream now.
  pub fn can_open(&self) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut core = self.core.borrow_mut();
    core.conn.is_some()
      && core.streams < MAX_STREAMS_PER_CONNECTION
      && matches!(core.send.poll_ready(&mut cx), Poll::Ready(Ok(())))
  }

  /// Runs the connection, and gives what it has to write.
  pub fn flush(&self) -> Vec<u8> {
    let mut cx = Context::from_waker(Waker::noop());
    if let Some(conn) = self.core.borrow_mut().conn.as_mut() {
      let _ = Pin::new(conn).poll(&mut cx);
    }
    std::mem::take(&mut self.io.pipe().output)
  }
}

/// A connection stops taking streams well before it runs out of stream IDs.
const MAX_STREAMS_PER_CONNECTION: u32 = 1 << 29;

type ClientHandshakeFuture = dyn Future<
  Output = Result<
    (
      h2::client::SendRequest<Bytes>,
      h2::client::Connection<MemIo, Bytes>,
    ),
    h2::Error,
  >,
>;

impl Http2Client {
  pub fn new(settings: &Http2Settings) -> Self {
    Self {
      settings: settings.clone(),
      io: MemIo::default(),
      core: None,
      response: None,
      body: None,
      recv: None,
      held: Vec::new(),
      started: false,
      events: VecDeque::new(),
      done: false,
      failed: false,
    }
  }

  /// The session of the connection, for streams to share it.
  pub fn session(&self) -> Option<Http2Session> {
    Some(Http2Session {
      io: self.io.clone(),
      core: self.core.clone()?,
    })
  }

  /// The client holds a request for a connection it does not have yet.
  pub fn awaits_connection(&self) -> bool {
    !self.started && !self.held.is_empty()
  }

  /// Replaces the held request headers, as a host rewrite does once the host is known.
  pub fn rewrite_head(&mut self, headers: &HeaderMap) {
    for held in &mut self.held {
      if let Held::Headers(h, _) = held {
        *h = headers.clone();
      }
    }
  }

  pub fn encode_request_headers(
    &mut self,
    headers: &HeaderMap,
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    if !self.started {
      self.held.push(Held::Headers(headers.clone(), end_stream));
      return;
    }
    self.send_headers(headers, end_stream);
    self.flush(out);
  }

  pub fn encode_request_data(&mut self, data: &[u8], end_stream: bool, out: &mut Vec<u8>) {
    if !self.started {
      self.held.push(Held::Data(data.into(), end_stream));
      return;
    }
    if let Some(body) = self.body.as_mut() {
      let _ = body.send_data(Bytes::copy_from_slice(data), end_stream);
    }
    self.flush(out);
  }

  /// [`Http2Client::encode_request_data`] of a body piece, which `h2` takes as it is.
  pub fn encode_request_body(&mut self, data: Body, end_stream: bool, out: &mut Vec<u8>) {
    if !self.started {
      self.held.push(Held::Data(data, end_stream));
      return;
    }
    if let Some(body) = self.body.as_mut() {
      let _ = body.send_data(data.into_bytes(), end_stream);
    }
    self.flush(out);
  }

  pub fn encode_request_trailers(&mut self, trailers: &HeaderMap, out: &mut Vec<u8>) {
    if !self.started {
      self.held.push(Held::Trailers(trailers.clone()));
      return;
    }
    if let Some(body) = self.body.as_mut() {
      send_request_trailers(body, trailers);
    }
    self.flush(out);
  }

  /// The connection is ready: the client starts it and sends what it held.
  pub fn start(&mut self, out: &mut Vec<u8>) {
    if self.started {
      return;
    }
    self.started = true;
    let mut builder = h2::client::Builder::new();
    builder
      .enable_push(false)
      .initial_window_size(self.settings.initial_stream_window_size)
      .initial_connection_window_size(self.settings.initial_connection_window_size)
      .header_table_size(self.settings.hpack_table_size)
      .max_header_list_size(self.settings.max_header_list_size);
    let mut handshake: Pin<Box<ClientHandshakeFuture>> =
      Box::pin(builder.handshake(self.io.clone()));
    let mut cx = Context::from_waker(Waker::noop());
    match handshake.as_mut().poll(&mut cx) {
      Poll::Ready(Ok((send, conn))) => {
        self.core = Some(Rc::new(RefCell::new(Core {
          conn: Some(conn),
          send,
          streams: 0,
        })));
      },
      _ => {
        self.fail(CodecError::BadRequest("http2.handshake_failed"));
        return;
      },
    }
    self.send_held(out);
  }

  /// The connection is ready with the session of its stream before: the client sends what it
  /// held on it.
  pub fn resume(&mut self, session: Http2Session, out: &mut Vec<u8>) {
    if self.started {
      return;
    }
    self.started = true;
    self.io = session.io;
    self.core = Some(session.core);
    self.send_held(out);
  }

  /// The stream ended well, and the connection can take another.
  pub fn reusable(&mut self) -> bool {
    if !self.done || self.failed {
      return false;
    }
    let mut cx = Context::from_waker(Waker::noop());
    let Some(core) = self.core.as_ref() else {
      return false;
    };
    let mut core = core.borrow_mut();
    // A connection at its limit of streams still takes another once one ends.
    core.conn.is_some()
      && core.streams < MAX_STREAMS_PER_CONNECTION
      && !matches!(core.send.poll_ready(&mut cx), Poll::Ready(Err(_)))
  }

  /// Gives the session for the connection's next stream once its stream ended well, with what the
  /// codec still has to write in `out`.
  pub fn park(&mut self, out: &mut Vec<u8>) -> Option<Http2Session> {
    if !self.reusable() {
      return None;
    }
    self.body = None;
    self.drive();
    out.append(&mut self.io.pipe().output);
    if !self.reusable() {
      return None;
    }
    Some(Http2Session {
      io: self.io.clone(),
      core: self.core.take()?,
    })
  }

  fn send_held(&mut self, out: &mut Vec<u8>) {
    for held in std::mem::take(&mut self.held) {
      match held {
        Held::Headers(h, end_stream) => self.send_headers(&h, end_stream),
        Held::Data(data, end_stream) => {
          if let Some(body) = self.body.as_mut() {
            let _ = body.send_data(data.into_bytes(), end_stream);
          }
        },
        Held::Trailers(t) => {
          if let Some(body) = self.body.as_mut() {
            send_request_trailers(body, &t);
          }
        },
      }
    }
    self.flush(out);
  }

  fn send_headers(&mut self, headers: &HeaderMap, end_stream: bool) {
    let Some(core) = self.core.clone() else {
      return;
    };
    let Some(request) = request(headers) else {
      self.fail(CodecError::BadRequest("http2.invalid_request"));
      return;
    };
    let sent = core.borrow_mut().send.send_request(request, end_stream);
    match sent {
      Ok((response, body)) => {
        core.borrow_mut().streams += 1;
        self.response = Some(response);
        self.body = (!end_stream).then_some(body);
      },
      Err(e) => self.fail(stream_error(&e)),
    }
  }

  fn flush(&mut self, out: &mut Vec<u8>) {
    self.drive();
    out.append(&mut self.io.pipe().output);
  }

  /// Bytes from the upstream; `end_stream` says the connection closed.
  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    let io = self.io.clone();
    io.feed(data, end_stream, || self.drive());
  }

  /// What the codec wrote that the upstream still has to get, such as window updates.
  pub fn take_output(&mut self) -> Vec<u8> {
    std::mem::take(&mut self.io.pipe().output)
  }

  pub fn poll(&mut self) -> Option<ClientEvent> {
    self.events.pop_front()
  }

  pub fn is_idle(&self) -> bool {
    self.events.is_empty()
  }

  fn drive(&mut self) {
    let mut cx = Context::from_waker(Waker::noop());
    loop {
      if let Some(core) = self.core.clone() {
        let mut core = core.borrow_mut();
        if let Some(conn) = core.conn.as_mut() {
          match Pin::new(conn).poll(&mut cx) {
            Poll::Ready(Ok(())) => core.conn = None,
            Poll::Ready(Err(e)) => {
              core.conn = None;
              if !self.done {
                self.fail(connection_error(&e));
              }
            },
            Poll::Pending => {},
          }
        }
      }
      if !self.read_response(&mut cx) {
        break;
      }
    }
    let open = self
      .core
      .as_ref()
      .is_some_and(|c| c.borrow().conn.is_some());
    if !open && self.started && !self.done {
      self.fail(CodecError::PrematureClose);
    }
  }

  fn read_response(&mut self, cx: &mut Context<'_>) -> bool {
    if self.done {
      return false;
    }
    let mut progress = false;
    if let Some(f) = self.response.as_mut() {
      while let Poll::Ready(Some(Ok(r))) = f.poll_informational(cx) {
        progress = true;
        self
          .events
          .push_back(ClientEvent::Informational(response_headers(&r)));
      }
      match Pin::new(f).poll(cx) {
        Poll::Ready(Ok(r)) => {
          progress = true;
          self.response = None;
          let headers = response_headers(&r);
          let recv = r.into_body();
          let end_stream = recv.is_end_stream();
          self.events.push_back(ClientEvent::Headers {
            headers,
            end_stream,
          });
          if end_stream {
            self.done = true;
            return true;
          }
          self.recv = Some(recv);
        },
        Poll::Ready(Err(e)) => {
          self.fail(stream_error(&e));
          return true;
        },
        Poll::Pending => return progress,
      }
    }
    while let Some(recv) = self.recv.as_mut() {
      match recv.poll_data(cx) {
        Poll::Ready(Some(Ok(data))) => {
          progress = true;
          let _ = recv.flow_control().release_capacity(data.len());
          let end_stream = recv.is_end_stream();
          self.events.push_back(ClientEvent::Data {
            data: data.into(),
            end_stream,
          });
          if end_stream {
            self.recv = None;
            self.done = true;
          }
        },
        Poll::Ready(Some(Err(e))) => {
          self.fail(stream_error(&e));
          return true;
        },
        Poll::Ready(None) => match recv.poll_trailers(cx) {
          Poll::Ready(Ok(trailers)) => {
            progress = true;
            self.events.push_back(match trailers {
              Some(t) => ClientEvent::Trailers(headers_of(&t)),
              None => ClientEvent::Data {
                data: Body::default(),
                end_stream: true,
              },
            });
            self.recv = None;
            self.done = true;
          },
          Poll::Ready(Err(e)) => {
            self.fail(stream_error(&e));
            return true;
          },
          Poll::Pending => break,
        },
        Poll::Pending => break,
      }
    }
    progress
  }

  fn fail(&mut self, error: CodecError) {
    self.done = true;
    self.failed = true;
    self.response = None;
    self.recv = None;
    self.body = None;
    self.events.push_back(ClientEvent::Error(error));
  }
}

/// What a failed stream tells the router.
fn stream_error(e: &h2::Error) -> CodecError {
  match e.reason() {
    Some(Reason::REFUSED_STREAM) if e.is_remote() => CodecError::RemoteRefusedStreamReset,
    Some(_) if e.is_reset() && e.is_remote() => CodecError::RemoteReset,
    _ => connection_error(e),
  }
}

/// What a failed connection tells the router.
fn connection_error(e: &h2::Error) -> CodecError {
  if e.is_library() || (e.is_go_away() && e.reason() != Some(Reason::NO_ERROR)) {
    CodecError::BadRequest("http2.protocol_error")
  } else {
    CodecError::PrematureClose
  }
}

fn response_headers<T>(r: &http::Response<T>) -> HeaderMap {
  let mut headers = HeaderMap::new();
  headers.add(b":status", r.status().as_str().as_bytes());
  for (name, value) in r.headers() {
    headers.add(name.as_str().as_bytes(), value.as_bytes());
  }
  headers
}

/// The request for `h2`, with the pseudo-headers in the URI.
fn request(h: &HeaderMap) -> Option<http::Request<()>> {
  let method = http::Method::from_bytes(h.get(b":method")?).ok()?;
  let authority = h.get(b":authority").or_else(|| h.get(b"host"));
  let path = h.get(b":path").unwrap_or(b"/");
  let mut uri = http::Uri::builder();
  if let Some(a) = authority {
    uri = uri
      .scheme(h.get(b":scheme").unwrap_or(b"http"))
      .authority(a);
  }
  let mut request = http::Request::new(());
  *request.method_mut() = method;
  *request.uri_mut() = uri.path_and_query(path).build().ok()?;
  *request.headers_mut() = header_map_with(h, true);
  Some(request)
}

fn headers_of(h: &http::HeaderMap) -> HeaderMap {
  let mut out = HeaderMap::new();
  for (name, value) in h {
    out.add(name.as_str().as_bytes(), value.as_bytes());
  }
  out
}

/// Empty trailers end the body instead, as Envoy's codec does.
fn send_request_trailers(body: &mut SendStream<Bytes>, trailers: &HeaderMap) {
  let _ = if trailers.is_empty() {
    body.send_data(Bytes::new(), true)
  } else {
    body.send_trailers(header_map(trailers))
  };
}

fn header_map(h: &HeaderMap) -> http::HeaderMap {
  header_map_with(h, false)
}

/// The `h2` headers of `h`, without its pseudo headers or the connection ones, and without `host`
/// if `without_host`, which `:authority` replaces.
fn header_map_with(h: &HeaderMap, without_host: bool) -> http::HeaderMap {
  let skipped = |k: &[u8], v: &[u8]| {
    (without_host && k.eq_ignore_ascii_case(b"host"))
      || k.starts_with(b":")
      || CONNECTION_HEADERS.contains(&k)
      || (k == b"te" && v != b"trailers")
  };
  // The values share one allocation, which each value's `Bytes` slices.
  let total: usize = h
    .iter()
    .filter(|(k, v)| !skipped(k, v))
    .map(|(_, v)| v.len())
    .sum();
  let mut values = Vec::with_capacity(total);
  let mut spans = SmallVec::<[(usize, usize); 16]>::new();
  for (k, v) in h.iter() {
    if skipped(k, v) {
      continue;
    }
    spans.push((values.len(), v.len()));
    values.extend_from_slice(v);
  }
  let values = Bytes::from(values);
  let mut out = http::HeaderMap::with_capacity(spans.len());
  let mut spans = spans.into_iter();
  for (k, v) in h.iter() {
    if skipped(k, v) {
      continue;
    }
    let Some((at, len)) = spans.next() else {
      break;
    };
    if let (Ok(k), Ok(v)) = (
      http::HeaderName::from_bytes(k),
      http::HeaderValue::from_maybe_shared(values.slice(at .. at + len)),
    ) {
      out.append(k, v);
    }
  }
  out
}

fn response(h: &HeaderMap) -> Option<http::Response<()>> {
  let status = std::str::from_utf8(h.get(b":status")?)
    .ok()?
    .parse::<u16>()
    .ok()?;
  let mut response = http::Response::new(());
  *response.status_mut() = http::StatusCode::from_u16(status).ok()?;
  *response.headers_mut() = header_map(h);
  Some(response)
}

#[cfg(test)]
impl Http2Session {
  /// The session of a connection that carried no stream yet.
  pub(crate) fn idle() -> Self {
    let mut client = Http2Client::new(&Http2Settings::default());
    client.start(&mut Vec::new());
    Http2Session {
      io: client.io.clone(),
      core: client.core.take().unwrap(),
    }
  }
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
        end_stream: false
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
        end_stream: true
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
    assert_eq!(
      p.server.take_counts(),
      Http2Counts::default(),
      "not until it is written"
    );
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
  fn a_read_disabled_stream_gets_what_it_deferred_as_one_body_then_its_trailers() {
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
          data: b"abcd".to_vec().into(),
          end_stream: false,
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
    assert_eq!(send.capacity(), 65535);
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
    assert_eq!(
      p.events()
        .into_iter()
        .filter(|e| matches!(e, Http2Event::Data { .. }))
        .collect::<Vec<_>>(),
      [Http2Event::Data {
        stream: 1,
        data: Body::from(vec![b'a'; 40000]),
        end_stream: true,
      }]
    );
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

  #[test]
  fn resets_and_stream_ends_are_found_in_frames_however_they_are_split() {
    let mut bytes = Vec::new();
    // SETTINGS, whose payload looks like the head of a RST_STREAM.
    bytes.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 0, 4, 3, 0, 0]);
    bytes.extend_from_slice(&[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7]);
    // An empty DATA frame that ends its stream, then a RST_STREAM too short to carry an error code.
    bytes.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0, 3]);
    bytes.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 0, 5]);
    bytes.extend_from_slice(&[0, 0, 4, 3, 0, 0, 0, 0, 7, 0, 0, 0, 3]);
    // HEADERS that do not end their stream, with the reserved bit of its id set.
    bytes.extend_from_slice(&[0, 0, 0, 1, 4, 0x80, 0, 0, 9]);
    let seen = |frames: Vec<Frame>| -> Vec<(u8, u32, Option<u32>, bool)> {
      frames
        .into_iter()
        .map(|f| (f.kind, f.stream, f.code, f.ends_stream()))
        .collect()
    };
    let expected = vec![
      (4, 0, None, false),
      (RST_STREAM, 1, Some(7), true),
      (DATA, 3, None, true),
      (RST_STREAM, 5, None, true),
      (RST_STREAM, 7, Some(3), true),
      (HEADERS, 9, None, false),
    ];
    for at in 0 ..= bytes.len() {
      let mut scanner = FrameScanner::default();
      let mut frames = scanner.frames(&bytes[.. at]);
      frames.extend(scanner.frames(&bytes[at ..]));
      assert_eq!(seen(frames.to_vec()), expected, "split at {at}");
    }
    let mut scanner = FrameScanner::default();
    let frames: Vec<Frame> = bytes.iter().flat_map(|b| scanner.frames(&[*b])).collect();
    assert_eq!(seen(frames), expected);
    assert!(FrameScanner::default().frames(&[]).is_empty());
  }

  #[test]
  fn frames_are_found_after_the_preface_however_it_is_split() {
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    let expected = [
      Frame {
        kind: 4,
        flags: 0,
        stream: 0,
        code: None,
      },
      Frame {
        kind: PING,
        flags: ACK,
        stream: 0,
        code: None,
      },
    ];
    for at in 0 ..= bytes.len() {
      let mut scanner = FrameScanner::after(CLIENT_PREFACE_LEN);
      let mut frames = scanner.frames(&bytes[.. at]);
      frames.extend(scanner.frames(&bytes[at ..]));
      assert_eq!(frames.as_slice(), expected, "split at {at}");
    }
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
    assert!(p.server.ending.is_empty());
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
    assert!(p.server.ending.is_empty());
    p.server.flush_timeout(1);
    assert_eq!(p.server.take_counts().tx_flush_timeout, 0);
  }

  #[test]
  fn without_a_flush_timeout_a_response_waits_for_the_window() {
    let (mut p, mut body, _request) =
      waiting_response(true, 0, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert_eq!(read(&mut p, &mut body, false), (b"0123".to_vec(), None));
    assert_eq!(p.server.ending.len(), 1);
    let _ = body.flow_control().release_capacity(4);
    p.shuttle();
    assert_eq!(
      read(&mut p, &mut body, true),
      (b"456789".to_vec(), Some(Ok(())))
    );
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert!(p.server.ending.is_empty());
  }

  #[test]
  fn a_held_response_whose_request_is_still_going_is_reset_at_once() {
    let (mut p, mut body, _request) =
      waiting_response(false, 50, |s| s.encode_data(1, b"0123456789", true));
    assert_eq!(p.server.take_flush_timers(), (vec![], vec![]));
    assert_eq!(p.server.take_stream_ends(), [(1, StreamEnd::Held)]);
    assert_eq!(p.server.take_counts().tx_reset, 1);
    let (data, end) = read(&mut p, &mut body, true);
    assert!(b"0123".starts_with(&data), "{data:?}");
    assert_eq!(end, Some(Err(Reason::INTERNAL_ERROR)));
    assert!(p.server.ending.is_empty());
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
    assert_eq!(p.server.take_stream_ends(), [(1, StreamEnd::Written)]);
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
    assert_eq!(p.server.take_stream_ends(), [(1, StreamEnd::Held)]);
    let _ = read(&mut p, &mut body, false);
    assert_eq!(p.server.take_stream_ends(), [], "the window is not opened");
    let _ = body.flow_control().release_capacity(4);
    p.shuttle();
    let _ = read(&mut p, &mut body, true);
    assert_eq!(p.server.take_stream_ends(), [(1, StreamEnd::Written)]);

    let (mut p, _body, _request) =
      waiting_response(true, 50, |s| s.encode_data(1, b"0123456789", true));
    p.server.take_stream_ends();
    p.server.flush_timeout(1);
    assert_eq!(p.server.take_stream_ends(), [(1, StreamEnd::Reset)]);

    let mut p = Peer::new();
    let _kept = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "204")]), true);
    p.shuttle();
    assert_eq!(p.server.take_stream_ends(), [(1, StreamEnd::Written)]);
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
    assert_eq!(p.server.take_stream_ends(), []);
    assert_eq!(p.server.take_counts().rx_reset, 1);
    assert!(p.server.ending.is_empty());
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
      let mut out = Vec::new();
      self.client.start(&mut out);
      self.server.dispatch(&out, false);
      self.shuttle();
    }

    fn shuttle(&mut self) {
      for _ in 0 .. 100 {
        let to_client = self.server.take_output();
        let to_server = self.client.take_output();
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
        },
        Http2Event::Data {
          stream: S1,
          data: Body::default(),
          end_stream: true,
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
    u.client.start(&mut Vec::new());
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
    u.client.start(&mut Vec::new());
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
