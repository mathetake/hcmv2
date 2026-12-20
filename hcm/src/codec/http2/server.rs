//! The downstream HTTP/2 codec: an HTTP/2 server (RFC 9113) on the bytes Envoy reads and writes.
//! A request body goes up as the very bytes Envoy read, and a response body goes down as the very
//! bytes it is given, with the frames written around them.

use super::{
  Flood,
  Http2Counts,
  Http2Event,
  Http2Settings,
  ResetCode,
  StreamEnd,
  CONNECTION_HEADERS,
};
use crate::body::Body;
use crate::codec::hpack::{check_partial, field_needs, Checked, Decoder, Encoder};
use crate::codec::{StreamId, UnderscoreAction};
use crate::headers::HeaderMap;
use crate::queue::Queue;
use bytes::BytesMut;
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyLoadShedPoint;
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::sync::Arc;

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(super) const DATA: u8 = 0;
pub(super) const HEADERS: u8 = 1;
pub(super) const PRIORITY: u8 = 2;
pub(super) const RST_STREAM: u8 = 3;
pub(super) const SETTINGS: u8 = 4;
pub(super) const PUSH_PROMISE: u8 = 5;
pub(super) const PING: u8 = 6;
pub(super) const GOAWAY: u8 = 7;
pub(super) const WINDOW_UPDATE: u8 = 8;
pub(super) const CONTINUATION: u8 = 9;

pub(super) const END_STREAM: u8 = 0x1;
pub(super) const ACK: u8 = 0x1;
pub(super) const END_HEADERS: u8 = 0x4;
pub(super) const PADDED: u8 = 0x8;
pub(super) const PRIORITY_FLAG: u8 = 0x20;

pub(super) const NO_ERROR: u32 = 0x0;
pub(super) const PROTOCOL_ERROR: u32 = 0x1;
const INTERNAL_ERROR: u32 = 0x2;
pub(super) const FLOW_CONTROL_ERROR: u32 = 0x3;
pub(super) const STREAM_CLOSED: u32 = 0x5;
pub(super) const FRAME_SIZE_ERROR: u32 = 0x6;
pub(super) const REFUSED_STREAM: u32 = 0x7;
pub(super) const COMPRESSION_ERROR: u32 = 0x9;
const CONNECT_ERROR: u32 = 0xa;
pub(super) const ENHANCE_YOUR_CALM: u32 = 0xb;

/// The most parameters nghttp2 takes in a `SETTINGS` frame: `NGHTTP2_DEFAULT_MAX_SETTINGS`.
pub(super) const MAX_SETTINGS: usize = 32;

/// The largest frame the codec takes: the default `SETTINGS_MAX_FRAME_SIZE`, which it keeps unless
/// `custom_settings_parameters` name another.
pub(super) const MAX_FRAME: usize = 16_384;
pub(super) const MAX_WINDOW: i64 = (1 << 31) - 1;
/// The window every connection and stream starts with.
pub(super) const DEFAULT_WINDOW: i64 = 65_535;
/// Of how many of the streams that the peer closed last it is kept how they closed.
const GONE: usize = 32;
/// How many runs of stream ids that the peer passed over are kept.
const SKIPPED: usize = 8;

#[derive(Debug, Clone, Copy)]
pub(super) struct Head {
  pub(super) len: usize,
  pub(super) kind: u8,
  pub(super) flags: u8,
  pub(super) stream: u32,
}

impl Head {
  pub(super) fn parse(b: &[u8]) -> Self {
    Self {
      len: usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]),
      kind: b[3],
      flags: b[4],
      stream: u32::from_be_bytes([b[5], b[6], b[7], b[8]]) & 0x7fff_ffff,
    }
  }
}

/// What the codec reads next.
enum Read {
  /// The client's connection preface, of which this many bytes came.
  Preface(usize),
  /// A frame header, the start of which may wait in `buf`.
  Head,
  /// The payload of a frame other than `DATA`, `HEADERS` or `CONTINUATION`, the start of which
  /// may wait in `buf`.
  Payload(Head),
  /// The payload of a `DATA` frame, which goes on to its stream as it comes.
  Data(DataIn),
  /// The payload of a `HEADERS` or `CONTINUATION` frame, whose block is read as it comes, as
  /// nghttp2 reads it.
  Block(BlockIn),
  /// A `PUSH_PROMISE` frame, which nghttp2 reads up to its promised stream id, its pad length
  /// first if it is padded, the start of which may wait in `buf`.
  Promise(Head),
}

#[derive(Clone, Copy)]
struct BlockIn {
  head: Head,
  /// The bytes of the pad length and the priority still to come, which wait in `buf` until all of
  /// them are in.
  fixed_left: usize,
  /// The bytes of the block still to come, or `None` once it is read.
  block_left: Option<usize>,
  /// The bytes of padding still to come.
  pad_left: usize,
}

struct DataIn {
  stream: u32,
  /// The bytes of the frame still to come.
  left: usize,
  /// The frame is padded, and its pad length still to come.
  pad_len_pending: bool,
  /// The bytes of data still to come; the rest of `left` is padding.
  data_left: usize,
  end_stream: bool,
  /// Whether the stream takes the data, or it is dropped.
  deliver: bool,
}

/// What ends a response the codec has not all written.
enum End {
  /// Its body, or `END_STREAM` on its own.
  Data,
  Trailers(HeaderMap),
}

struct Stream {
  /// The peer has not ended the request.
  recv_open: bool,
  /// What the peer may still send on the stream.
  recv_window: i64,
  /// What was taken and not yet given back to the peer's window.
  unacked: usize,
  /// What is left of the request's `content-length`.
  content_left: Option<u64>,
  /// The bytes of the request's body so far.
  received: u64,
  /// How many `cookie` headers the request had, which Envoy's codec counts with its trailers.
  cookies: u32,
  /// The request had a `host` header, which nghttp2 takes no second of.
  host: bool,
  /// While the stream is read disabled, what it takes is not given back.
  read_disabled: u32,
  unreleased: usize,
  /// The body and trailers the stream received while read disabled.
  deferred: Vec<Http2Event>,
  /// What the stream may still send.
  send_window: i64,
  /// The response's body waiting for the windows.
  queue: Queue<[Option<Body>; 2]>,
  /// The bytes of `queue`.
  queued: usize,
  /// `queued` went over the high watermark and not yet back to the low one.
  above: bool,
  /// The response ended in the codec: once the queue goes, this goes.
  end: Option<End>,
  /// `setFlushTimeout`.
  flush_timeout_ms: u64,
  /// Its end was found waiting for the window, after which it was told.
  held: bool,
  /// It is in the list of streams whose end waits for the window.
  listed: bool,
  /// Its flush timer was asked for.
  timed: bool,
  /// It is in the line of streams waiting for the windows.
  blocked: bool,
}

/// The room for frames a connection takes at first: once what was written of it is gone, the next
/// frames go in it again. The heads of a batch of its streams' messages, each taken while those
/// before it wait to go, fit, rather than taking another buffer while the first is held.
const WIRE_BUFFER: usize = 4096;

/// The bytes going to the peer: frames, and body pieces as they are.
pub(super) struct Wire {
  /// The frames since the last write, after those of the writes before, which share the buffer
  /// until they go.
  pub(super) out: BytesMut,
  /// The bodies to write, each after the bytes of `out` up to where it is.
  pieces: Vec<(usize, Body)>,
  /// Where the head of the last frame starts in `out`, and its stream, while it is a `DATA` frame
  /// that only its data follows.
  data: Option<(usize, u32)>,
  /// How many `DATA` frames were asked for, each of which Envoy's codec writes as a frame.
  pub(super) data_frames: u64,
  /// How many other frames were written, a block of headers being one whatever frames it takes,
  /// as Envoy's codec counts what it writes.
  frames: u64,
  /// How many of them answer the peer's: `PING` and `SETTINGS` acknowledgements and `RST_STREAM`
  /// frames.
  control_frames: u64,
  /// `data_frames` plus `frames`, and `control_frames`, when they were last taken.
  taken: (u64, u64),
  /// How many frames, `data_frames` plus `frames`, there are once too many of them wait to be
  /// written, and the streams that wrote `DATA` frames past it.
  flood_at: u64,
  flooded: SmallVec<[u32; 2]>,
}

impl Default for Wire {
  fn default() -> Self {
    Self {
      out: BytesMut::with_capacity(WIRE_BUFFER),
      pieces: Vec::new(),
      data: None,
      data_frames: 0,
      frames: 0,
      control_frames: 0,
      taken: (0, 0),
      flood_at: u64::MAX,
      flooded: SmallVec::new(),
    }
  }
}

impl Wire {
  pub(super) fn head(&mut self, len: usize, kind: u8, flags: u8, stream: u32) {
    self.data = None;
    // A write starts at the front of the buffer once nothing refers to the writes before it, so
    // that its frames stay in the memory the last ones were in.
    if self.out.is_empty() && self.out.capacity() < WIRE_BUFFER {
      let _ = self.out.try_reclaim(WIRE_BUFFER);
    }
    if kind != DATA && kind != CONTINUATION {
      self.frames += 1;
      let answers = kind == RST_STREAM || (flags & ACK != 0 && (kind == PING || kind == SETTINGS));
      self.control_frames += u64::from(answers);
    }
    let [_, a, b, c] = (len as u32).to_be_bytes();
    let [d, e, f, g] = stream.to_be_bytes();
    self
      .out
      .extend_from_slice(&[a, b, c, kind, flags, d, e, f, g]);
  }

  /// How many frames were written since this was last asked, as Envoy's codec counts them, and how
  /// many of them answer the peer's frames.
  pub(super) fn take_frames(&mut self) -> (u64, u64) {
    let now = (self.frames + self.data_frames, self.control_frames);
    let before = std::mem::replace(&mut self.taken, now);
    (now.0 - before.0, now.1 - before.1)
  }

  /// The head of a `DATA` frame of `len` bytes on `stream`, which instead adds them to the frame
  /// before it if that is the stream's, has not ended it, and only its data follows, as far as
  /// frames of `max` bytes let it: where frames start means nothing to the peer.
  pub(super) fn data(&mut self, len: usize, flags: u8, stream: u32, max: usize) {
    self.data_frames += 1;
    if self.frames + self.data_frames > self.flood_at && self.flooded.last() != Some(&stream) {
      self.flooded.push(stream);
    }
    if let Some((at, s)) = self.data.filter(|&(at, _)| self.out.len() == at + 9) {
      let head = &mut self.out[at .. at + 9];
      let before = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
      if s == stream && head[4] & END_STREAM == 0 && before + len <= max {
        let [_, a, b, c] = ((before + len) as u32).to_be_bytes();
        head[.. 3].copy_from_slice(&[a, b, c]);
        head[4] |= flags;
        return;
      }
    }
    let at = self.out.len();
    self.head(len, DATA, flags, stream);
    self.data = Some((at, stream));
  }

  pub(super) fn piece(&mut self, piece: Body) {
    if !piece.is_empty() {
      self.pieces.push((self.out.len(), piece));
    }
  }

  /// Drops what is not written yet.
  fn clear(&mut self) {
    self.out.clear();
    self.pieces.clear();
    self.data = None;
  }

  /// Where the frames written so far end, to drop those after it with [`Self::truncate`].
  pub(super) fn mark(&self) -> (usize, usize) {
    (self.out.len(), self.pieces.len())
  }

  /// Drops the frames written since `mark`, which nothing has taken since.
  pub(super) fn truncate(&mut self, mark: (usize, usize)) {
    self.out.truncate(mark.0);
    self.pieces.truncate(mark.1);
    self.data = None;
  }

  fn is_empty(&self) -> bool {
    self.out.is_empty() && self.pieces.is_empty()
  }

  /// What to write: the frames and the bodies in them go out as one write, which shares the
  /// bodies and the frames' heads in one buffer.
  pub(super) fn take(&mut self) -> SmallVec<[Body; 1]> {
    self.data = None;
    if self.out.is_empty() && self.pieces.is_empty() {
      return SmallVec::new();
    }
    let out = self.out.split().freeze();
    if self.pieces.is_empty() {
      return smallvec::smallvec![Body::Shared(out)];
    }
    let mut parts = crate::body::parts_with_capacity(2 * self.pieces.len() + 1);
    let mut at = 0;
    for (end, piece) in self.pieces.drain(..) {
      parts.push(out.slice(at .. end));
      at = end;
      piece.put_parts(&mut parts);
    }
    parts.push(out.slice(at ..));
    smallvec::smallvec![Body::from_parts(parts)]
  }
}

/// The first `n` bytes of `body`, which keeps the rest; neither is copied.
pub(super) fn split_front(body: &mut Body, n: usize) -> Body {
  body.split_to(n)
}

pub struct Http2Server {
  max_concurrent_streams: usize,
  initial_stream_window: i64,
  initial_connection_window: i64,
  max_header_list_size: usize,
  max_headers_count: usize,
  underscores: UnderscoreAction,
  /// What the `cookie` headers of a request, joined, may come to, if anything:
  /// `envoy.reloadable_features.http2_max_cookies_size_in_kb` as the connection began.
  max_cookie_bytes: usize,
  /// A request that is not valid HTTP has its stream reset, and otherwise ends the connection.
  stream_error: bool,
  allow_connect: bool,
  read: Read,
  /// The start of a frame header or payload that came in pieces.
  buf: Vec<u8>,
  /// The header block whose frames are coming.
  block: Option<Block>,
  decoder: Decoder,
  /// `hpack_table_size`: the `SETTINGS_HEADER_TABLE_SIZE` the client was sent.
  table_size: usize,
  /// The client acknowledged the `SETTINGS` it was sent.
  settings_acked: bool,
  /// The largest frame the client may send: 16384 until it acknowledges a
  /// `SETTINGS_MAX_FRAME_SIZE` of `custom_settings_parameters`.
  max_frame: usize,
  /// That `SETTINGS_MAX_FRAME_SIZE`.
  sent_max_frame: usize,
  /// The client's `SETTINGS_NO_RFC7540_PRIORITIES`, once it sent a `SETTINGS`.
  no_priorities: Option<u32>,
  /// The last stream the client's last `GOAWAY` named.
  peer_last_stream: u32,
  /// The client sent a `GOAWAY`.
  peer_went_away: bool,
  /// The head of the client's first frame is read.
  first_frame_read: bool,
  /// How long this side's `SETTINGS` is while it waits to be written at the start of the output.
  settings_unwritten: usize,
  /// The `RST_STREAM` frames that are counted and not written yet.
  unwritten_resets: u64,
  encoder: Encoder,
  /// Scratch for the pseudo-headers and cookies of a request.
  pseudo: Vec<u8>,
  cookies: Vec<u8>,
  closed: bool,
  streams: crate::id_map::IdMap<u32, Stream>,
  events: VecDeque<Http2Event>,
  /// What streams that were enabled again had deferred, which comes before the other events.
  resumed: VecDeque<Http2Event>,
  /// The largest id of a stream the peer opened.
  last_stream: u32,
  /// The largest stream id the peer used: those above are idle.
  highest_seen: u32,
  /// The streams that the peer closed last, each as its id and a bit below it that is set when a
  /// reset closed it and not the end of its request. A `DATA` or `HEADERS` frame for one of them
  /// is the peer's error, where one for a stream that only this side closed is what the peer sent
  /// before it learned, and is dropped.
  gone: [u32; GONE],
  /// Where the next of `gone` goes.
  gone_next: usize,
  /// The runs of stream ids that the peer passed over as it opened one above them, the first and
  /// the last of each: a stream may not be opened with one of them.
  skipped: Vec<(u32, u32)>,
  /// Envoy's `ProtocolConstraints` on what the peer sends: how many frames of headers or data with
  /// no payload and no end of their stream came one after another, and how many `PRIORITY` and
  /// `WINDOW_UPDATE` frames came, less what each stream that closed takes off them.
  empty_frames: u32,
  priority_frames: u64,
  window_update_frames: u64,
  max_empty_frames: u32,
  max_priority_frames_per_stream: u64,
  max_window_updates_per_data_frame: u64,
  /// Whether new streams are refused, after the last `GOAWAY`.
  refusing: bool,
  /// A `GOAWAY` was written.
  went_away: bool,
  /// How many `RST_STREAM` frames the client may still send.
  resets: RateLimit,
  /// The client sent more `RST_STREAM` frames than that, when the last stream it had opened was
  /// this one: what it sent with them is read still, and then the connection is over.
  reset_flood: Option<u32>,
  /// `http2_server_reset_stream_on_begin_headers`: a new stream is refused while it sheds load.
  refuse_point: Option<Arc<dyn EnvoyLoadShedPoint>>,
  recv_window: i64,
  /// What was taken on the connection and not yet given back to the peer's window.
  unacked: usize,
  send_window: i64,
  /// The window the peer gives each stream it did not open, by its `SETTINGS`.
  peer_initial_window: i64,
  peer_max_frame: usize,
  /// The streams waiting for the windows, in turn.
  blocked: VecDeque<u32>,
  /// The streams whose end waits for the windows, which are not told yet.
  unwritten_ends: SmallVec<[u32; 4]>,
  wire: Wire,
  counts: Http2Counts,
  /// Frames other than a `PING` ack were read since [`Http2Server::take_received`].
  received_frames: bool,
  /// A `PING` ack was read since [`Http2Server::take_received`].
  received_ping_ack: bool,
  /// The flush timers to start, with their timeouts, and to stop, since they were last taken.
  flush_timers: (Vec<(StreamId, u64)>, Vec<StreamId>),
  /// What became of the ends of streams, since it was last taken.
  stream_ends: SmallVec<[(StreamId, StreamEnd); 4]>,
  /// The high watermark of a stream's body waiting for the windows, which Envoy's codec sets
  /// `pending_send_data_`'s to the initial stream window, or 0 for none.
  stream_limit: usize,
  /// The streams whose waiting body went over the high watermark, or back to the low one, since
  /// this was last taken.
  watermarks: SmallVec<[(StreamId, bool); 2]>,
}

impl Http2Server {
  pub fn new(settings: &Http2Settings) -> Self {
    let mut server = Self {
      max_concurrent_streams: settings.max_concurrent_streams as usize,
      initial_stream_window: i64::from(settings.initial_stream_window_size),
      initial_connection_window: i64::from(settings.initial_connection_window_size)
        .max(DEFAULT_WINDOW),
      max_header_list_size: settings.max_header_list_size as usize,
      max_headers_count: settings.max_headers_count as usize,
      underscores: settings.underscores,
      max_cookie_bytes: usize::try_from(
        crate::runtime::integer(super::MAX_COOKIES_SIZE_IN_KB, 0).saturating_mul(1024),
      )
      .unwrap_or(usize::MAX),
      stream_error: settings.stream_error_on_invalid_http_message,
      allow_connect: settings.allow_connect,
      read: Read::Preface(0),
      buf: Vec::new(),
      block: None,
      // The table is the size both sides start with until the client acknowledges another.
      decoder: Decoder::new(4096),
      table_size: settings.hpack_table_size as usize,
      settings_acked: false,
      max_frame: MAX_FRAME,
      sent_max_frame: settings
        .custom_settings
        .iter()
        .find(|(id, _)| *id == 0x5)
        .map_or(MAX_FRAME, |(_, v)| *v as usize),
      no_priorities: None,
      peer_last_stream: 0x7fff_ffff,
      peer_went_away: false,
      first_frame_read: false,
      settings_unwritten: 0,
      unwritten_resets: 0,
      encoder: {
        let mut encoder = Encoder::default();
        encoder.set_huffman(!settings.plain_strings);
        // Envoy's nghttp2 starts the encoder that does no Huffman coding
        // (`nghttp2_hd_deflate_init3`) with a table of the usual size, whatever it is told.
        if !settings.plain_strings {
          encoder.set_cap(settings.hpack_table_size as usize);
        }
        encoder
      },
      pseudo: Vec::new(),
      cookies: Vec::new(),
      closed: false,
      streams: Default::default(),
      events: VecDeque::new(),
      resumed: VecDeque::new(),
      last_stream: 0,
      highest_seen: 0,
      gone: [0; GONE],
      gone_next: 0,
      skipped: Vec::new(),
      empty_frames: 0,
      priority_frames: 0,
      window_update_frames: 0,
      max_empty_frames: settings.max_empty_frames,
      max_priority_frames_per_stream: u64::from(settings.max_priority_frames_per_stream),
      max_window_updates_per_data_frame: u64::from(settings.max_window_updates_per_data_frame),
      refusing: false,
      went_away: false,
      resets: RateLimit::new(settings.stream_reset_burst, settings.stream_reset_rate),
      reset_flood: None,
      refuse_point: None,
      recv_window: 0,
      unacked: 0,
      send_window: DEFAULT_WINDOW,
      peer_initial_window: DEFAULT_WINDOW,
      peer_max_frame: MAX_FRAME,
      blocked: VecDeque::new(),
      unwritten_ends: SmallVec::new(),
      wire: Wire::default(),
      counts: Http2Counts::default(),
      received_frames: false,
      received_ping_ack: false,
      flush_timers: Default::default(),
      stream_ends: SmallVec::new(),
      stream_limit: settings.initial_stream_window_size as usize,
      watermarks: SmallVec::new(),
    };
    server.recv_window = server.initial_connection_window;
    server.wire.flood_at = u64::from(settings.max_outbound_frames);
    server.decoder.set_max_string(settings.max_header_field);
    // `sendSettingsHelper`: the custom parameters go first, and the named ones after them have
    // the last word on what they name.
    let custom = |id| settings.custom_settings.iter().any(|(i, _)| *i == id);
    let mut params: SmallVec<[(u16, u32); 6]> = settings.custom_settings.iter().copied().collect();
    if settings.hpack_table_size != 4096 || custom(0x1) {
      params.push((0x1, settings.hpack_table_size));
    }
    params.push((0x3, settings.max_concurrent_streams));
    params.push((0x4, settings.initial_stream_window_size));
    if !custom(0x6) {
      params.push((0x6, settings.max_header_list_size));
    }
    if settings.allow_connect {
      params.push((0x8, 1));
    }
    server.wire.head(params.len() * 6, SETTINGS, 0, 0);
    server.settings_unwritten = 9 + params.len() * 6;
    for (id, value) in params {
      server.wire.out.extend_from_slice(&id.to_be_bytes());
      server.wire.out.extend_from_slice(&value.to_be_bytes());
    }
    let more = server.initial_connection_window - DEFAULT_WINDOW;
    if more > 0 {
      server.window_update(0, more as u32);
    }
    server
  }

  pub fn refuse_streams_at(&mut self, point: Option<Arc<dyn EnvoyLoadShedPoint>>) {
    self.refuse_point = point;
  }

  /// `session_is_closing`: the client went away and has no stream left, and nothing waits to be
  /// written, so nghttp2 acknowledges none of its `PING` or `SETTINGS` frames.
  fn closing(&self) -> bool {
    self.peer_went_away && self.streams.is_empty() && self.wire.is_empty()
  }

  /// Feeds downstream bytes. `end_stream` reports that the downstream half-closed.
  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    // `nghttp2_session_want_read`: nghttp2 reads no more from a client that went away once it
    // has no stream left, and looks when it is given something to read.
    let mut input = if self.peer_went_away && self.streams.is_empty() {
      &[]
    } else {
      data
    };
    while !input.is_empty() && !self.closed {
      input = match self.read {
        Read::Preface(n) => self.read_preface(n, input),
        Read::Head => self.read_head(input),
        Read::Payload(head) => self.read_payload(head, input),
        Read::Promise(head) => self.read_promise(head, input),
        Read::Data(_) => self.read_data(input),
        Read::Block(b) => self.read_block(b, input),
      };
    }
    // nghttp2 has a `GOAWAY` for the client that sent too many `RST_STREAM` frames, and reads on;
    // Envoy's codec ends the connection as it writes the `GOAWAY`, after all it was given is read.
    if let Some(last_stream) = self.reset_flood.take() {
      self.fail_from(last_stream, INTERNAL_ERROR);
    }
    if end_stream && !self.closed {
      self.close_streams();
      self.closed = true;
    }
  }

  fn read_preface<'a>(&mut self, n: usize, input: &'a [u8]) -> &'a [u8] {
    let k = (PREFACE.len() - n).min(input.len());
    if input[.. k] != PREFACE[n .. n + k] {
      self.broken();
      return &[];
    }
    self.read = if n + k == PREFACE.len() {
      Read::Head
    } else {
      Read::Preface(n + k)
    };
    &input[k ..]
  }

  fn read_head<'a>(&mut self, input: &'a [u8]) -> &'a [u8] {
    if let Some(block) = &mut self.block {
      // nghttp2 counts each time it reads on for the head of a `CONTINUATION` frame, a head
      // that comes in pieces more than once.
      block.continuations += 1;
      if block.continuations > MAX_CONTINUATIONS {
        self.unreadable("codec_error:Too_many_CONTINUATION_frames_following_a_HEADER_frame");
        return &[];
      }
    }
    let (head, rest) = if self.buf.is_empty() && input.len() >= 9 {
      (Head::parse(input), &input[9 ..])
    } else {
      let k = (9 - self.buf.len()).min(input.len());
      self.buf.extend_from_slice(&input[.. k]);
      if self.buf.len() < 9 {
        return &input[k ..];
      }
      let head = Head::parse(&self.buf);
      self.buf.clear();
      (head, &input[k ..])
    };
    self.on_head(head, rest.len());
    rest
  }

  /// The head of a frame is read, with `available` bytes after it in hand.
  fn on_head(&mut self, head: Head, available: usize) {
    // nghttp2's `NGHTTP2_IB_READ_FIRST_SETTINGS`: the preface goes on with the client's
    // `SETTINGS`, or nghttp2 ends the session with "SETTINGS expected".
    if !std::mem::replace(&mut self.first_frame_read, true)
      && (head.kind != SETTINGS || head.flags & ACK != 0)
    {
      return self.fail(PROTOCOL_ERROR);
    }
    if head.kind == PING && head.flags & ACK != 0 {
      self.received_ping_ack = true;
    } else {
      self.received_frames = true;
    }
    // `NGHTTP2_IB_EXPECT_CONTINUATION`: while a block is open, what comes is its `CONTINUATION`
    // whatever its size, or the session ends.
    if let Some(block) = &self.block {
      if head.kind != CONTINUATION || head.stream != block.stream {
        return self.fail(PROTOCOL_ERROR);
      }
    }
    if head.len > self.max_frame {
      return self.fail(FRAME_SIZE_ERROR);
    }
    // nghttp2 checks the size of a frame as it reads its head.
    let ack = head.flags & ACK != 0;
    let sized = match head.kind {
      PRIORITY => head.len == 5,
      RST_STREAM | WINDOW_UPDATE => head.len == 4,
      SETTINGS => head.len.is_multiple_of(6) && !(ack && head.len > 0),
      // One that is padded is too short for its pad length and promised stream id once its pad
      // length is in.
      PUSH_PROMISE => head.flags & PADDED != 0 || head.len >= 4,
      PING => head.len == 8,
      GOAWAY => head.len >= 8,
      _ => true,
    };
    if !sized {
      return self.fail(FRAME_SIZE_ERROR);
    }
    if head.kind == SETTINGS && head.len / 6 > MAX_SETTINGS {
      return self.fail(ENHANCE_YOUR_CALM);
    }
    match head.kind {
      DATA => return self.data_head(head),
      HEADERS => {
        // nghttp2 reads no further, and Envoy's codec does not count, a frame too short for its
        // pad length, which breaks the protocol, or for its priority alone, which is of a wrong
        // size.
        let fixed = fixed_len(head.flags);
        let padded = head.flags & PADDED != 0;
        if padded && head.len == 0 {
          return self.fail(PROTOCOL_ERROR);
        }
        if !padded && head.len < fixed {
          return self.fail(FRAME_SIZE_ERROR);
        }
        self.count_payload(head.stream, head.len == 0, head.flags & END_STREAM != 0);
        if self.closed {
          return;
        }
        if head.stream == 0 {
          return self.invalid(0);
        }
        if fixed == 0 {
          self.begin_block(head, &[], available >= head.len);
          if self.closed {
            return;
          }
        }
      },
      CONTINUATION => {
        // nghttp2 ends the session for one with no block open as it reads its head, before
        // Envoy's codec counts it.
        if self.block.is_none() {
          return self.fail(PROTOCOL_ERROR);
        }
        self.count_payload(head.stream, head.len == 0, false);
        if self.closed {
          return;
        }
      },
      _ => {},
    }
    if head.kind == PUSH_PROMISE {
      if head.len == 0 {
        return self.fail(PROTOCOL_ERROR);
      }
      self.read = Read::Promise(head);
      return;
    }
    self.read = if head.len == 0 {
      Read::Head
    } else if matches!(head.kind, HEADERS | CONTINUATION) {
      let fixed = if head.kind == HEADERS {
        fixed_len(head.flags)
      } else {
        0
      };
      // A padded frame too short for what comes before its block fails at its pad length.
      Read::Block(BlockIn {
        head,
        fixed_left: fixed,
        block_left: Some(head.len.saturating_sub(fixed)),
        pad_left: 0,
      })
    } else {
      Read::Payload(head)
    };
    if head.len == 0 {
      self.frame(head, &[]);
    }
  }

  /// Reads on in the payload of a `HEADERS` or `CONTINUATION` frame: what comes before the block,
  /// then the block, a piece at a time, then the padding.
  fn read_block<'a>(&mut self, mut b: BlockIn, mut input: &'a [u8]) -> &'a [u8] {
    let head = b.head;
    if b.fixed_left > 0 {
      // nghttp2 begins a stream once it has read what a `HEADERS` frame has before its block.
      let k = b.fixed_left.min(input.len());
      self.buf.extend_from_slice(&input[.. k]);
      input = &input[k ..];
      b.fixed_left -= k;
      // nghttp2 looks at the pad length as soon as it is read: the padding and what else comes
      // before the block must fit the frame.
      let pad = self.buf.first().filter(|_| head.flags & PADDED != 0);
      if pad.is_some_and(|&pad| usize::from(pad) + fixed_len(head.flags) > head.len) {
        self.buf.clear();
        self.fail(PROTOCOL_ERROR);
        return &[];
      }
      if b.fixed_left > 0 {
        self.read = Read::Block(b);
        return input;
      }
      let fixed = std::mem::take(&mut self.buf);
      let rest = head.len - fixed.len();
      let pad = if head.flags & PADDED != 0 {
        usize::from(fixed[0])
      } else {
        0
      };
      self.begin_block(head, &fixed, input.len() >= rest);
      self.buf = fixed;
      self.buf.clear();
      if self.closed {
        return &[];
      }
      b.block_left = Some(rest - pad);
      b.pad_left = pad;
    }
    if let Some(left) = b.block_left {
      let k = left.min(input.len());
      let end = k == left;
      self.block_fragment(&input[.. k], end && head.flags & END_HEADERS != 0);
      if self.closed {
        return &[];
      }
      input = &input[k ..];
      b.block_left = (!end).then_some(left - k);
    }
    if b.block_left.is_none() {
      let k = b.pad_left.min(input.len());
      input = &input[k ..];
      b.pad_left -= k;
    }
    if b.block_left.is_some() || b.pad_left > 0 {
      self.read = Read::Block(b);
      return input;
    }
    self.read = Read::Head;
    self.block_frame_over(head);
    input
  }

  /// A `HEADERS` or `CONTINUATION` frame is all in, padding and all: nghttp2 is done with the
  /// block it ends then, and not before.
  fn block_frame_over(&mut self, head: Head) {
    if head.flags & END_HEADERS == 0 {
      return;
    }
    if let Some(mut block) = self.block.take() {
      self.forget_if_over(&mut block);
      self.end_block(block);
    }
  }

  /// Reads on in a `PUSH_PROMISE` frame, which a server is never sent: nghttp2 hands it to
  /// Envoy's codec as an invalid one once its promised stream id is read, unless its pad length
  /// leaves no room for that.
  fn read_promise<'a>(&mut self, head: Head, input: &'a [u8]) -> &'a [u8] {
    let fixed = if head.flags & PADDED != 0 { 5 } else { 4 };
    let k = (fixed - self.buf.len()).min(input.len());
    self.buf.extend_from_slice(&input[.. k]);
    let pad = (fixed == 5).then(|| self.buf.first().copied()).flatten();
    if pad.is_some_and(|pad| usize::from(pad) + 5 > head.len) {
      self.buf.clear();
      self.fail(PROTOCOL_ERROR);
      return &[];
    }
    if self.buf.len() < fixed {
      self.read = Read::Promise(head);
      return &input[k ..];
    }
    self.buf.clear();
    self.invalid(head.stream);
    &[]
  }

  fn read_payload<'a>(&mut self, head: Head, input: &'a [u8]) -> &'a [u8] {
    if self.buf.is_empty() && input.len() >= head.len {
      self.read = Read::Head;
      self.frame(head, &input[.. head.len]);
      return &input[head.len ..];
    }
    let k = (head.len - self.buf.len()).min(input.len());
    self.buf.extend_from_slice(&input[.. k]);
    if self.buf.len() == head.len {
      self.read = Read::Head;
      let payload = std::mem::take(&mut self.buf);
      self.frame(head, &payload);
      self.buf = payload;
      self.buf.clear();
    }
    &input[k ..]
  }

  /// A `DATA` frame begins: the connection's window takes all of it at once, as does the stream's
  /// if it takes the data.
  fn data_head(&mut self, head: Head) {
    let id = head.stream;
    // `session_detect_idle_stream`: a stream the client has yet to open, or one that would be this
    // side's to open.
    if id == 0 || self.idle(id) {
      return self.fail(PROTOCOL_ERROR);
    }
    let len = head.len as i64;
    if len > self.recv_window {
      return self.fail(FLOW_CONTROL_ERROR);
    }
    self.recv_window -= len;
    let padded = head.flags & PADDED != 0;
    let mut ignored = false;
    let verdict = match self.streams.get_mut(&id) {
      Some(s) if s.recv_open && s.end.is_none() => {
        if len > s.recv_window {
          Err(FLOW_CONTROL_ERROR)
        } else {
          s.recv_window -= len;
          Ok(true)
        }
      },
      // The response ended while the request goes on: the rest of the request is dropped.
      Some(s) if s.recv_open => {
        s.recv_open &= head.flags & END_STREAM == 0;
        Ok(false)
      },
      // The peer ended its request, and its stream waits for the response: nghttp2 ends the
      // session for "DATA: stream in half-closed(remote)".
      Some(_) => return self.fail(STREAM_CLOSED),
      None => match self.how_gone(id) {
        // The peer ended the stream and sends on it still.
        Some(false) => return self.fail(STREAM_CLOSED),
        // nghttp2 has nothing of the stream, and skips all of the frame, its padding as well,
        // with no callback that Envoy's codec counts it in. One the peer reset is told so first.
        Some(true) => {
          ignored = true;
          Err(STREAM_CLOSED)
        },
        None => {
          ignored = true;
          Ok(false)
        },
      },
    };
    if padded && head.len == 0 && !ignored {
      return self.fail(PROTOCOL_ERROR);
    }
    let deliver = match verdict {
      Ok(deliver) => deliver,
      Err(code) => {
        self.stream_error(id, code);
        false
      },
    };
    if !deliver {
      self.release(None, head.len);
    }
    if ignored {
      self.read = if head.len == 0 {
        Read::Head
      } else {
        Read::Data(DataIn {
          stream: id,
          left: head.len,
          pad_len_pending: false,
          data_left: 0,
          end_stream: false,
          deliver: false,
        })
      };
      return;
    }
    self.read = Read::Data(DataIn {
      stream: id,
      left: head.len,
      pad_len_pending: padded,
      data_left: if padded { 0 } else { head.len },
      end_stream: head.flags & END_STREAM != 0,
      deliver,
    });
    if !padded {
      self.data_started();
    }
  }

  /// The length of a `DATA` frame's data is known: a frame of no data and no padding is all
  /// there already.
  fn data_started(&mut self) {
    let Read::Data(d) = &mut self.read else {
      return;
    };
    let (id, n, end_stream, deliver) = (d.stream, d.data_left, d.end_stream, d.deliver);
    if d.left == 0 {
      self.read = Read::Head;
    }
    self.count_payload(id, n == 0, end_stream);
    if !deliver || self.closed {
      return;
    }
    // A frame of no data is decoded like any other, as Envoy's codec does, once its padding is in
    // too.
    if n == 0 && !matches!(&self.read, Read::Data(_)) {
      self.take_data(id, Body::default(), end_stream, false);
    }
  }

  /// Passes on `data` of the frame being read for `id`, as the request's `content-length` allows:
  /// nghttp2 resets the stream once more bytes came than it says (`nghttp2_http_on_data_chunk`),
  /// or fewer when the stream ends (`nghttp2_http_on_remote_end_stream`).
  fn take_data(&mut self, id: u32, data: Body, end_stream: bool, more: bool) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    let n = data.len() as u64;
    s.received += n;
    if let Some(left) = s.content_left {
      if n > left || (end_stream && n < left) {
        if let Read::Data(d) = &mut self.read {
          d.deliver = false;
        }
        self.stream_error(id, PROTOCOL_ERROR);
        self.release(None, data.len());
        self.release_dropped_frame();
        return;
      }
      s.content_left = Some(left - n);
    }
    self.deliver_data(id, data, end_stream, more);
  }

  /// The data of the frame being read was charged to the connection's window for a stream that
  /// no longer takes it, so it goes back to the connection now, as its padding already went.
  fn release_dropped_frame(&mut self) {
    if let Read::Data(d) = &self.read {
      let n = d.data_left;
      self.release(None, n);
    }
  }

  fn read_data<'a>(&mut self, mut input: &'a [u8]) -> &'a [u8] {
    let Read::Data(d) = &mut self.read else {
      return input;
    };
    if d.pad_len_pending {
      let pad = usize::from(input[0]);
      input = &input[1 ..];
      d.left -= 1;
      d.pad_len_pending = false;
      if pad > d.left {
        self.fail(PROTOCOL_ERROR);
        return &[];
      }
      d.data_left = d.left - pad;
      let (id, deliver) = (d.stream, d.deliver);
      // The pad length and the padding go back to the windows at once.
      if deliver {
        self.release(Some(id), 1 + pad);
      }
      self.data_started();
      if self.closed {
        return &[];
      }
    }
    self.read_data_rest(input)
  }

  fn read_data_rest<'a>(&mut self, mut input: &'a [u8]) -> &'a [u8] {
    let Read::Data(d) = &mut self.read else {
      return input;
    };
    let n = d.data_left.min(input.len());
    let data = &input[.. n];
    input = &input[n ..];
    d.data_left -= n;
    d.left -= n;
    if d.data_left == 0 {
      let skip = d.left.min(input.len());
      d.left -= skip;
      input = &input[skip ..];
    }
    // Envoy's codec decodes the data of a frame once all of the frame is in, padding and all, as
    // nghttp2 tells it the padding then.
    let more = d.left > 0;
    let end_stream = d.end_stream && !more;
    let (id, deliver) = (d.stream, d.deliver);
    if !more {
      self.read = Read::Head;
    }
    if deliver && (n > 0 || !more) {
      self.take_data(id, Body::lent(data), end_stream, more);
    }
    input
  }

  /// Passes on data of `id`'s request. The rest of a frame read in pieces goes with what came of
  /// it before, as Envoy's codec decodes the data of a frame at once.
  fn deliver_data(&mut self, id: u32, data: Body, end_stream: bool, more: bool) {
    if end_stream {
      if let Some(s) = self.streams.get_mut(&id) {
        s.recv_open = false;
      }
    }
    match self.events.back_mut() {
      Some(Http2Event::Data {
        stream,
        data: before,
        end_stream: e,
        more: m,
      }) if *m && *stream == StreamId::from(id) => {
        before.append(data);
        (*e, *m) = (end_stream, more);
      },
      _ => self.events.push_back(Http2Event::Data {
        stream: StreamId::from(id),
        data,
        end_stream,
        more,
      }),
    }
  }

  fn frame(&mut self, head: Head, payload: &[u8]) {
    match head.kind {
      PRIORITY => {
        self.priority_frames += 1;
        self.check_flood(head.stream);
      },
      WINDOW_UPDATE => {
        self.window_update_frames += 1;
        self.check_flood(head.stream);
      },
      _ => {},
    }
    if self.closed {
      return;
    }
    match head.kind {
      HEADERS => self.headers_frame(head, payload),
      CONTINUATION => self.continuation_frame(head, payload),
      // nghttp2 reads nothing of a priority. One of no stream is an error of the connection all
      // the same, as RFC 9113 §6.3 has it.
      PRIORITY => {
        if head.stream == 0 {
          self.fail(PROTOCOL_ERROR);
        }
      },
      RST_STREAM => self.rst_frame(head),
      SETTINGS => self.settings_frame(head, payload),
      PUSH_PROMISE => self.invalid(head.stream),
      PING => {
        if head.stream != 0 {
          return self.invalid(head.stream);
        }
        if head.flags & ACK == 0 && !self.closing() {
          self.wire.head(8, PING, ACK, 0);
          self.wire.out.extend_from_slice(payload);
        }
      },
      GOAWAY => self.goaway_frame(head, payload),
      WINDOW_UPDATE => self.window_update_frame(head, payload),
      _ => {},
    }
  }

  fn settings_frame(&mut self, head: Head, payload: &[u8]) {
    if head.stream != 0 {
      return self.invalid(head.stream);
    }
    if head.flags & ACK != 0 {
      // nghttp2 takes an acknowledgement for each `SETTINGS` it sent, which is one.
      if std::mem::replace(&mut self.settings_acked, true) {
        return self.invalid(0);
      }
      self.decoder.set_limit(self.table_size);
      self.max_frame = self.sent_max_frame;
      return;
    }
    // `inbound_frame_set_settings_entry`: of a parameter the frame has more than once, the last
    // value is the one nghttp2 reads, where the first was; but of the table size, each one.
    let entries = payload.as_chunks::<6>().0.iter().map(|p| {
      (
        u16::from_be_bytes([p[0], p[1]]),
        u32::from_be_bytes([p[2], p[3], p[4], p[5]]),
      )
    });
    let mut read: SmallVec<[(u16, u32); 8]> = SmallVec::new();
    for (id, value) in entries {
      match (id, read.iter_mut().find(|(i, _)| *i == id)) {
        (0x1, _) => self.encoder.set_limit(value as usize),
        (_, Some(entry)) => entry.1 = value,
        (0x2 ..= 0x6 | 0x8 | 0x9, None) => read.push((id, value)),
        _ => {},
      }
    }
    let mut opened = false;
    for (id, value) in read {
      match id {
        0x2 | 0x8 if value > 1 => return self.invalid(0),
        0x4 => {
          if i64::from(value) > MAX_WINDOW {
            return self.invalid(0);
          }
          let delta = i64::from(value) - self.peer_initial_window;
          self.peer_initial_window = i64::from(value);
          // `update_remote_initial_window_size_func`: a stream whose window this takes past the
          // largest one is reset.
          let mut over: SmallVec<[u32; 4]> = SmallVec::new();
          for (id, s) in self.streams.iter_mut() {
            s.send_window += delta;
            if s.send_window > MAX_WINDOW {
              over.push(*id);
            }
          }
          over.sort_unstable();
          for id in over {
            self.reset_stream(id, FLOW_CONTROL_ERROR, true);
          }
          opened |= delta > 0;
        },
        0x5 => {
          if !(16_384 ..= 16_777_215).contains(&value) {
            return self.invalid(0);
          }
          self.peer_max_frame = value as usize;
        },
        // `SETTINGS_NO_RFC7540_PRIORITIES`, which stays what the first `SETTINGS` made it.
        0x9 => {
          if value > 1 || self.no_priorities.is_some_and(|was| was != value) {
            return self.invalid(0);
          }
          self.no_priorities = Some(value);
        },
        _ => {},
      }
    }
    self.no_priorities.get_or_insert(0);
    if !self.closing() {
      self.wire.head(0, SETTINGS, ACK, 0);
    }
    if opened {
      let ids: SmallVec<[u32; 8]> = self
        .streams
        .iter()
        .filter(|(_, s)| !s.queue.is_empty() || s.end.is_some())
        .map(|(id, _)| *id)
        .collect();
      for id in ids {
        self.send_stream(id);
      }
    }
  }

  /// The client's `GOAWAY`, which Envoy's connection manager does nothing with.
  fn goaway_frame(&mut self, head: Head, payload: &[u8]) {
    if head.stream != 0 {
      return self.invalid(head.stream);
    }
    // `nghttp2_session_on_goaway_received`: the last stream it names is one of this side's, and
    // no later than the one it named before.
    let last = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
    if !last.is_multiple_of(2) || last > self.peer_last_stream {
      return self.invalid(0);
    }
    self.peer_last_stream = last;
    self.peer_went_away = true;
  }

  fn window_update_frame(&mut self, head: Head, payload: &[u8]) {
    let increment =
      i64::from(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff);
    let id = head.stream;
    if id == 0 {
      if increment == 0 {
        return self.invalid(0);
      }
      self.send_window += increment;
      if self.send_window > MAX_WINDOW {
        // RFC 9113 §6.9.1, where Envoy's codec ends the connection with no word.
        return self.fail(FLOW_CONTROL_ERROR);
      }
      return self.send_blocked();
    }
    if self.idle(id) {
      return self.invalid(id);
    }
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if increment == 0 {
      return self.invalid(id);
    }
    s.send_window += increment;
    if s.send_window > MAX_WINDOW {
      // An error of the stream, as RFC 9113 §6.9.1 has it, where Envoy's codec ends the
      // connection.
      return self.stream_error(id, FLOW_CONTROL_ERROR);
    }
    self.send_stream(id);
  }

  /// `session_detect_idle_stream`: whether no stream of this id was opened yet, which is so of
  /// all the streams that would be this side's to open.
  fn idle(&self, id: u32) -> bool {
    id > self.highest_seen || id.is_multiple_of(2)
  }

  fn rst_frame(&mut self, head: Head) {
    let id = head.stream;
    if id == 0 || self.idle(id) {
      return self.invalid(id);
    }
    // `session_update_stream_reset_ratelim`: each one counts, whether its stream is still there
    // or not, until a `GOAWAY` is written.
    if !self.went_away
      && self.reset_flood.is_none()
      && !self.resets.take(crate::clock::monotonic().as_secs())
    {
      self.reset_flood = Some(self.last_stream);
    }
    let Some(s) = self.streams.remove(&id) else {
      return;
    };
    self.note_gone(id, s.recv_open);
    self.uncount_stream();
    self.counts.rx_reset += 1;
    if s.timed {
      self.flush_timers.1.push(StreamId::from(id));
    }
    self.release(None, s.unreleased);
    self.events.push_back(Http2Event::Reset {
      stream: StreamId::from(id),
      remote: true,
    });
  }

  /// A `HEADERS` frame is all in: what it has of its block, which began with its head.
  fn headers_frame(&mut self, head: Head, payload: &[u8]) {
    let pad = if head.flags & PADDED != 0 {
      usize::from(payload[0])
    } else {
      0
    };
    let fragment = &payload[fixed_len(head.flags) .. payload.len() - pad];
    self.block_fragment(fragment, head.flags & END_HEADERS != 0);
    if !self.closed {
      self.block_frame_over(head);
    }
  }

  fn continuation_frame(&mut self, head: Head, payload: &[u8]) {
    self.block_fragment(payload, head.flags & END_HEADERS != 0);
    if !self.closed {
      self.block_frame_over(head);
    }
  }

  /// `on_begin_headers`: the head of a `HEADERS` frame is read, and `fixed`, the pad length and
  /// the priority it has before its block. What the block is read for is settled here, and a
  /// request's stream begins. `whole`: all of the frame is in hand.
  fn begin_block(&mut self, head: Head, fixed: &[u8], whole: bool) {
    let mut p = fixed;
    let mut pad = 0;
    if head.flags & PADDED != 0 {
      pad = usize::from(p[0]);
      p = &p[1 ..];
    }
    // A new stream that depends on itself is an error to nghttp2.
    let own = head.flags & PRIORITY_FLAG != 0
      && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff == head.stream;
    if pad > head.len - fixed.len() {
      return self.fail(PROTOCOL_ERROR);
    }
    let id = head.stream;
    let end_stream = head.flags & END_STREAM != 0;
    let mut told = false;
    let to = match self.streams.get_mut(&id) {
      // The response ended and the request goes on: the block is read for the table alone.
      Some(s) if s.recv_open && s.end.is_some() => To::Table(After::Nothing),
      Some(s) if s.recv_open => {
        self.counts.trailers += 1;
        To::Trailers(TrailerSink {
          headers: HeaderMap::with_capacity(4, head.len * 2),
          cookies: Vec::new(),
          refusal: None,
          limits: Limits::new(
            self.max_header_list_size,
            self.max_headers_count,
            self.underscores,
            self.max_cookie_bytes,
          ),
          cookie_count: s.cookies as usize,
          host: s.host,
          declared: s.content_left.is_some(),
          content_length: s.content_left.map(|left| left + s.received),
        })
      },
      // The peer ended its request, and its stream waits for the response: nghttp2 hands the
      // frame to Envoy's codec as an invalid one, for "HEADERS: stream closed".
      Some(_) => return self.invalid(id),
      None if id <= self.highest_seen => match self.how_gone(id) {
        // The peer ended the stream and sends on it still.
        Some(false) => return self.fail(STREAM_CLOSED),
        Some(true) => To::Table(After::Reset(STREAM_CLOSED)),
        // A stream that would be this side's to open.
        None if id.is_multiple_of(2) => return self.invalid(id),
        // A stream the peer never opened, below one it did.
        None if self.skipped.iter().any(|&(a, b)| a <= id && id <= b) => {
          return self.fail(PROTOCOL_ERROR);
        },
        // A stream this side closed: what the peer sent before it learned is dropped.
        None => To::Table(After::Nothing),
      },
      None => {
        if id.is_multiple_of(2) {
          return self.invalid(id);
        }
        // `nghttp2_session_on_request_headers_received`: more streams than the settings the
        // client acknowledged allow are an error of the connection, and so is a stream that
        // depends on itself. Until the client acknowledges them, such a stream is refused.
        let over = self.settings_acked && self.streams.len() >= self.max_concurrent_streams;
        if over || (own && !(self.refusing && id > self.last_stream)) {
          self.highest_seen = id;
          return self.invalid(id);
        }
        let next = self.highest_seen + if self.highest_seen == 0 { 1 } else { 2 };
        if id > next {
          if self.skipped.len() == SKIPPED {
            self.skipped.remove(0);
          }
          self.skipped.push((next, id - 2));
        }
        self.highest_seen = id;
        if self.admit(id) {
          self.streams.insert(
            id,
            Stream {
              recv_open: true,
              recv_window: self.initial_stream_window,
              unacked: 0,
              content_left: None,
              received: 0,
              cookies: 0,
              host: false,
              read_disabled: 0,
              unreleased: 0,
              deferred: Vec::new(),
              send_window: self.peer_initial_window,
              queue: Queue::new(),
              queued: 0,
              above: false,
              end: None,
              flush_timeout_ms: 0,
              held: false,
              listed: false,
              timed: false,
              blocked: false,
            },
          );
          // The connection manager has the stream from here, and hears of it now unless its
          // headers, or what they are refused for, follow at once.
          told = !(whole && head.flags & END_HEADERS != 0);
          if told {
            self.events.push_back(Http2Event::Begin {
              stream: StreamId::from(id),
            });
          }
          let mut pseudo = std::mem::take(&mut self.pseudo);
          let mut cookies = std::mem::take(&mut self.cookies);
          pseudo.clear();
          cookies.clear();
          To::Request(RequestSink {
            headers: HeaderMap::with_capacity(16, head.len * 2 + 64),
            pseudo,
            cookies,
            spans: [None; 5],
            order: SmallVec::new(),
            regular: false,
            refusal: None,
            limits: Limits::new(
              self.max_header_list_size,
              self.max_headers_count,
              self.underscores,
              self.max_cookie_bytes,
            ),
            cookie_count: 0,
            content_length: None,
            host: false,
            upgrade: None,
            allow_connect: self.allow_connect,
          })
        } else {
          To::Table(After::Nothing)
        }
      },
    };
    self.block = Some(Block {
      stream: id,
      end_stream,
      continuations: 0,
      rest: Vec::new(),
      need: 0,
      checked: Checked::default(),
      headers: false,
      told,
      to,
    });
  }

  /// A frame of the block that is open is all in, with `fragment` of the block, which it ends
  /// if `end`. The fields that are whole are read, and the first the block is refused for ends
  /// its stream or the connection at once, as with nghttp2, which reads each as it comes.
  fn block_fragment(&mut self, fragment: &[u8], end: bool) {
    let Some(mut block) = self.block.take() else {
      return self.fail(PROTOCOL_ERROR);
    };
    let id = block.stream;
    self.forget_if_over(&mut block);
    let mut rest = std::mem::take(&mut block.rest);
    let joined = !rest.is_empty();
    if joined {
      rest.extend_from_slice(fragment);
      // A field that comes a few bytes a frame is read once all of it is in, not for each
      // frame again: its name may be long to decode.
      if !end && rest.len() < block.need {
        if check_partial(&rest, &mut block.checked).is_err() {
          return self.compression_error(&block);
        }
        block.rest = rest;
        self.block = Some(block);
        return;
      }
    }
    let bytes = if joined { &rest[..] } else { fragment };
    let headers = &mut block.headers;
    let read = match &mut block.to {
      To::Request(sink) => self
        .decoder
        .decode_part(bytes, headers, |n, v| sink.field(n, v)),
      To::Trailers(sink) => self
        .decoder
        .decode_part(bytes, headers, |n, v| sink.field(n, v)),
      To::Table(_) => self.decoder.decode_part(bytes, headers, |_, _| {}),
    };
    let len = bytes.len();
    let refused = match &mut block.to {
      To::Request(sink) => sink
        .refusal
        .map(|r| (r, std::mem::take(&mut sink.limits), !block.told)),
      To::Trailers(sink) => sink
        .refusal
        .map(|r| (r, std::mem::take(&mut sink.limits), false)),
      To::Table(_) => None,
    };
    if let Some((refusal, limits, new)) = refused {
      self.keep_scratch(&mut block.to);
      block.to = To::Table(After::Nothing);
      self.counts.dropped_headers_with_underscores += limits.dropped;
      self.refuse(id, new, refusal, limits.underscored);
      if self.closed {
        return;
      }
    }
    let read = match read {
      // A field the block's end cuts short is an error of the block as well.
      Ok(read) if !end || read == len => read,
      _ => return self.compression_error(&block),
    };
    if end {
      self.block = Some(block);
      return;
    }
    // The start of a field goes before what the next frame brings.
    if joined {
      rest.drain(.. read);
    } else {
      rest.extend_from_slice(&fragment[read ..]);
    }
    if read > 0 || !joined {
      block.checked = Checked::default();
    }
    if rest.is_empty() {
      block.need = 0;
    } else {
      block.need = field_needs(&rest);
      if check_partial(&rest, &mut block.checked).is_err() {
        return self.compression_error(&block);
      }
    }
    block.rest = rest;
    self.block = Some(block);
  }

  /// The block of a stream that is over is read on for the table alone: one a timeout answered
  /// meanwhile, or one that was reset.
  fn forget_if_over(&mut self, block: &mut Block) {
    if !matches!(block.to, To::Table(_))
      && !self
        .streams
        .get(&block.stream)
        .is_some_and(|s| s.end.is_none())
    {
      self.keep_scratch(&mut block.to);
      block.to = To::Table(After::Nothing);
    }
  }

  /// The block cannot be read: the connection ends, as the stream it began was told of.
  fn compression_error(&mut self, block: &Block) {
    if let To::Request(_) = block.to {
      if !block.told {
        self.events.push_back(Http2Event::Details {
          stream: StreamId::from(block.stream),
          new: true,
          details: None,
        });
      }
    }
    self.fail(COMPRESSION_ERROR);
  }

  /// Takes back the buffers a request's block was read with.
  fn keep_scratch(&mut self, to: &mut To) {
    if let To::Request(sink) = to {
      self.pseudo = std::mem::take(&mut sink.pseudo);
      self.cookies = std::mem::take(&mut sink.cookies);
    }
  }

  /// The block ended: what it was read for comes of it.
  fn end_block(&mut self, block: Block) {
    let id = block.stream;
    match block.to {
      To::Request(sink) => self.end_request(id, block.end_stream, block.told, sink),
      To::Trailers(sink) => self.end_trailers(id, block.end_stream, sink),
      To::Table(after) => {
        match after {
          After::Nothing => {},
          After::Reset(code) => self.write_rst(id, code),
        }
        // The request of a stream whose response ended is over with its block.
        if block.end_stream {
          if let Some(s) = self.streams.get_mut(&id) {
            if s.end.is_some() {
              s.recv_open = false;
            }
          }
        }
      },
    }
  }

  /// Keeps that the peer closed `id`, with a reset or with the end of its request.
  fn note_gone(&mut self, id: u32, reset: bool) {
    self.gone[self.gone_next] = id << 1 | u32::from(reset);
    self.gone_next = (self.gone_next + 1) % GONE;
  }

  /// Whether a reset closed `id`, if the peer closed it and it is among the last it closed. A
  /// stream the peer reset is forgotten with this: the first frame for it is answered with a
  /// reset and those after it are dropped, so that the peer cannot have a reset for each.
  fn how_gone(&mut self, id: u32) -> Option<bool> {
    let gone = self
      .gone
      .iter_mut()
      .find(|gone| **gone != 0 && **gone >> 1 == id)?;
    let reset = *gone & 1 == 1;
    if reset {
      *gone = 0;
    }
    Some(reset)
  }

  /// Takes `id` out of the streams, and keeps that the peer closed it if it ended its request.
  fn remove(&mut self, id: u32) -> Option<Stream> {
    let s = self.streams.remove(&id)?;
    if !s.recv_open {
      self.note_gone(id, false);
    }
    self.uncount_stream();
    Some(s)
  }

  /// `ProtocolConstraints::trackInboundFrame` of a frame of headers or data.
  fn count_payload(&mut self, stream: u32, empty: bool, end_stream: bool) {
    if empty && !end_stream {
      self.empty_frames += 1;
    } else {
      self.empty_frames = 0;
    }
    self.check_flood(stream);
  }

  /// `ProtocolConstraints::decrementActiveStreamCount`: a stream that closes takes what it
  /// allowed off the counts.
  fn uncount_stream(&mut self) {
    self.priority_frames = self
      .priority_frames
      .saturating_sub(self.max_priority_frames_per_stream);
    self.window_update_frames = self.window_update_frames.saturating_sub(2);
  }

  /// `ProtocolConstraints::checkInboundFrameLimits`, after a frame on `stream` was counted: a
  /// peer over one of them gets no word, and the connection is over.
  fn check_flood(&mut self, stream: u32) {
    if self.closed {
      return;
    }
    let active = self.streams.len() as u64;
    let flood = if self.empty_frames > self.max_empty_frames {
      self.counts.inbound_empty_frames_flood += 1;
      Flood::EmptyFrames
    } else if self.priority_frames > self.max_priority_frames_per_stream * (1 + active) {
      self.counts.inbound_priority_frames_flood += 1;
      Flood::PriorityFrames
    } else if self.window_update_frames
      > 5 + 2 * (active + self.max_window_updates_per_data_frame * self.wire.data_frames)
    {
      self.counts.inbound_window_update_frames_flood += 1;
      Flood::WindowUpdateFrames
    } else {
      return;
    };
    let stream = self
      .streams
      .contains_key(&stream)
      .then_some(StreamId::from(stream));
    self.streams.clear();
    self.closed = true;
    // Envoy's codec writes what it has for the peer once it has read all there is to read, and
    // after a flood it writes nothing.
    self.wire.clear();
    self.events.push_back(Http2Event::Flood { flood, stream });
  }

  /// A request's block ended with nothing it is refused for so far: whether it is a request, and
  /// if so its headers go to the connection manager.
  fn end_request(&mut self, id: u32, end_stream: bool, told: bool, sink: RequestSink) {
    let request = sink.finish(end_stream);
    self.pseudo = request.pseudo;
    self.cookies = request.cookie_bytes;
    self.counts.dropped_headers_with_underscores += request.dropped;
    if let Some(refusal) = request.refusal {
      return self.refuse(id, !told, refusal, request.underscored);
    }
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    s.recv_open = !end_stream;
    s.content_left = request.content_length;
    s.cookies = request.cookies;
    s.host = request.host;
    self.events.push_back(Http2Event::Headers {
      stream: StreamId::from(id),
      headers: request.headers,
      end_stream,
    });
    if request.underscored {
      self.events.push_back(Http2Event::Details {
        stream: StreamId::from(id),
        new: false,
        details: Some(UNDERSCORE),
      });
    }
  }

  /// Whether the stream `id` begins: one over what the connection takes is refused, as nghttp2
  /// and Envoy's codec refuse it before any of its headers.
  fn admit(&mut self, id: u32) -> bool {
    if self.streams.len() >= self.max_concurrent_streams || (self.refusing && id > self.last_stream)
    {
      self.write_rst(id, REFUSED_STREAM);
      return false;
    }
    self.last_stream = self.last_stream.max(id);
    if crate::overload::sheds(&self.refuse_point) {
      self.write_rst(id, REFUSED_STREAM);
      return false;
    }
    true
  }

  /// Ends the stream `id` for a header block the codec does not take, as nghttp2 and Envoy's
  /// codec do. `new`: the connection manager has not heard of the stream. `underscored`: a
  /// header before what the block is refused for was dropped for its underscore, which the
  /// stream's details stay.
  fn refuse(&mut self, id: u32, new: bool, refusal: Refusal, underscored: bool) {
    let stream = StreamId::from(id);
    self.events.push_back(Http2Event::Details {
      stream,
      new,
      details: Some(
        if underscored {
          UNDERSCORE
        } else {
          refusal.details()
        },
      ),
    });
    let (code, remote) = match refusal {
      Refusal::Field | Refusal::Message => {
        self.counts.rx_messaging_error += 1;
        if !self.stream_error {
          // Envoy's codec fails nghttp2's callback, after which it writes nothing, not what
          // nghttp2 had for the peer either.
          self.streams.clear();
          self.closed = true;
          self.wire.clear();
          self.events.push_back(Http2Event::Error { protocol: true });
          return;
        }
        (PROTOCOL_ERROR, false)
      },
      Refusal::Underscore => {
        self.counts.requests_rejected_with_underscores_in_headers += 1;
        (INTERNAL_ERROR, true)
      },
      Refusal::TooLarge => {
        self.counts.header_list_size_too_large += 1;
        (INTERNAL_ERROR, true)
      },
      Refusal::TooMany => {
        self.counts.header_overflow += 1;
        (INTERNAL_ERROR, true)
      },
      Refusal::Cookies => {
        self.counts.cookies_total_bytes_too_large += 1;
        (INTERNAL_ERROR, true)
      },
    };
    self.reset_stream(id, code, remote);
  }

  /// nghttp2 gives up reading what the peer sent, and Envoy's codec says `details` of it: the
  /// connection is over, with no word to the peer.
  fn unreadable(&mut self, details: &'static str) {
    self.streams.clear();
    self.closed = true;
    self.drop_unwritten();
    self.events.push_back(Http2Event::Unreadable { details });
  }

  /// nghttp2 hands the frame to Envoy's codec as an invalid one, and the codec ends the
  /// connection before nghttp2 has a `GOAWAY` for it: the connection is over, with no word to
  /// the peer. `stream` is the stream the frame names.
  fn invalid(&mut self, stream: u32) {
    if self.closed {
      return;
    }
    let stream = self
      .streams
      .contains_key(&stream)
      .then(|| StreamId::from(stream));
    self.streams.clear();
    self.closed = true;
    self.drop_unwritten();
    self.events.push_back(Http2Event::Invalid { stream });
  }

  /// Drops what is not written yet, as Envoy's codec does not write what nghttp2 has for the
  /// client once reading the client's frames fails. A reset counts once it is written.
  fn drop_unwritten(&mut self) {
    self.wire.clear();
    self.counts.tx_reset = self
      .counts
      .tx_reset
      .saturating_sub(std::mem::take(&mut self.unwritten_resets));
  }

  /// The trailers' block ended with nothing it is refused for so far: whether they end the
  /// request as it said it would end, and if so they go to the connection manager.
  fn end_trailers(&mut self, id: u32, end_stream: bool, mut sink: TrailerSink) {
    self.counts.dropped_headers_with_underscores += sink.limits.dropped;
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    // `nghttp2_http_on_trailer_headers` and `nghttp2_http_on_remote_end_stream`: trailers end
    // their stream, whose body is as long as its `content-length`, the trailers' own if the
    // request had none.
    let short = match sink.content_length {
      Some(_) if sink.declared => s.content_left.is_some_and(|left| left > 0),
      Some(n) => n != s.received,
      None => false,
    };
    if !end_stream || short {
      return self.refuse(id, false, Refusal::Message, sink.limits.underscored);
    }
    s.recv_open = false;
    if sink.limits.underscored {
      self.events.push_back(Http2Event::Details {
        stream: StreamId::from(id),
        new: false,
        details: Some(UNDERSCORE),
      });
    }
    if !sink.cookies.is_empty() {
      sink.headers.add(b"cookie", &sink.cookies);
    }
    self.events.push_back(Http2Event::Trailers {
      stream: StreamId::from(id),
      trailers: sink.headers,
    });
  }

  /// A connection error, as nghttp2 ends the session for it: a `GOAWAY` with `code`, and the
  /// connection is over. nghttp2 then writes no other frame it has for the client but a
  /// `SETTINGS` that is no ack, and Envoy's codec has written nothing since it read.
  fn fail(&mut self, code: u32) {
    if self.closed {
      return;
    }
    let settings = self.wire.out[.. self.settings_unwritten].to_vec();
    self.drop_unwritten();
    self.wire.out.extend_from_slice(&settings);
    self.fail_from(self.last_stream, code);
  }

  /// A `GOAWAY` with `code` that names `last_stream`, after what is still to be written, and the
  /// connection is over.
  fn fail_from(&mut self, last_stream: u32, code: u32) {
    if self.closed {
      return;
    }
    self.wire.head(8, GOAWAY, 0, 0);
    self.wire.out.extend_from_slice(&last_stream.to_be_bytes());
    self.wire.out.extend_from_slice(&code.to_be_bytes());
    self.broken();
  }

  /// The peer broke the protocol and the connection is over. The streams get no event each: the
  /// connection's error ends them all, as `resetAllStreams` does after a codec error.
  fn broken(&mut self) {
    self.streams.clear();
    self.closed = true;
    self.events.push_back(Http2Event::Error { protocol: true });
  }

  /// A stream error: the codec resets the stream with `code`.
  fn stream_error(&mut self, id: u32, code: u32) {
    self.reset_stream(id, code, false);
  }

  /// The codec resets the stream with `code`. `remote`: Envoy's codec takes the reset for the
  /// peer's own, as it does one that says no protocol error.
  fn reset_stream(&mut self, id: u32, code: u32, remote: bool) {
    self.write_rst(id, code);
    let Some(s) = self.remove(id) else {
      return;
    };
    self.release(None, s.unreleased);
    if s.end.is_some() {
      if s.timed {
        self.flush_timers.1.push(StreamId::from(id));
      }
      self
        .stream_ends
        .push((StreamId::from(id), StreamEnd::Reset));
    } else {
      self.events.push_back(Http2Event::Reset {
        stream: StreamId::from(id),
        remote,
      });
    }
  }

  fn write_rst(&mut self, id: u32, code: u32) {
    self.wire.head(4, RST_STREAM, 0, id);
    self.wire.out.extend_from_slice(&code.to_be_bytes());
    self.counts.tx_reset += 1;
    self.unwritten_resets += 1;
    if code == REFUSED_STREAM {
      self.counts.stream_refused_errors += 1;
    }
  }

  fn window_update(&mut self, id: u32, increment: u32) {
    self.wire.head(4, WINDOW_UPDATE, 0, id);
    self.wire.out.extend_from_slice(&increment.to_be_bytes());
  }

  /// `n` bytes of `stream`, or of a stream gone, were consumed: once half a window is, the peer
  /// gets it back.
  fn release(&mut self, stream: Option<u32>, n: usize) {
    if n == 0 {
      return;
    }
    self.unacked += n;
    if self.unacked as i64 >= self.initial_connection_window / 2 {
      let n = std::mem::take(&mut self.unacked);
      self.recv_window += n as i64;
      self.window_update(0, n as u32);
    }
    let Some(id) = stream else {
      return;
    };
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if !s.recv_open {
      return;
    }
    s.unacked += n;
    if s.unacked as i64 >= self.initial_stream_window / 2 {
      let n = std::mem::take(&mut s.unacked);
      s.recv_window += n as i64;
      self.window_update(id, n as u32);
    }
  }

  /// The connection is over: its open streams are reset, the newest first, as `resetAllStreams`
  /// takes them.
  fn close_streams(&mut self) {
    let mut open: SmallVec<[u32; 8]> = self
      .streams
      .drain()
      .filter(|(_, s)| s.end.is_none())
      .map(|(id, _)| id)
      .collect();
    open.sort_unstable_by(|a, b| b.cmp(a));
    for id in open {
      self.events.push_back(Http2Event::Reset {
        stream: StreamId::from(id),
        remote: true,
      });
    }
  }

  pub fn poll(&mut self) -> Option<Http2Event> {
    if let Some(event) = self.resumed.pop_front() {
      return Some(event);
    }
    while let Some(event) = self.events.pop_front() {
      if let Some(event) = self.take(event) {
        return Some(event);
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
    let id = *stream as u32;
    let Some(s) = self.streams.get_mut(&id) else {
      if let Http2Event::Data { data, .. } = &event {
        self.release(None, data.len());
      }
      return Some(event);
    };
    if s.read_disabled == 0 {
      if let Http2Event::Data { data, .. } = &event {
        let n = data.len();
        self.release(Some(id), n);
      }
      return Some(event);
    }
    if let Http2Event::Data { data, .. } = &event {
      s.unreleased += data.len();
    }
    s.deferred.push(event);
    None
  }

  /// The pieces to write downstream, after which the streams whose response ended learn what
  /// became of their end. One held back gets a flush timer, as Envoy's codec's `onLocalEndStream`
  /// does with pending data, unless its request is still going: Envoy's codec then resets it at its
  /// next write, as the connection manager asked.
  /// How many frames `take_pieces` gave since this was last asked, as Envoy's codec counts them
  /// for its limits on what waits to be written, and how many of them answer the client's frames.
  pub fn take_frames(&mut self) -> (u64, u64) {
    self.wire.take_frames()
  }

  /// Too many frames wait to be written once `room` more are: the streams that write `DATA`
  /// frames past them are kept for `take_flooded`, as Envoy's codec gives the stream of such a
  /// frame its details.
  pub fn set_frame_room(&mut self, room: u64) {
    self.wire.flood_at = (self.wire.frames + self.wire.data_frames).saturating_add(room);
  }

  pub fn take_flooded(&mut self) -> SmallVec<[StreamId; 2]> {
    self.wire.flooded.drain(..).map(StreamId::from).collect()
  }

  pub fn take_pieces(&mut self) -> SmallVec<[Body; 1]> {
    for id in std::mem::take(&mut self.unwritten_ends) {
      let Some(s) = self
        .streams
        .get_mut(&id)
        .filter(|s| s.end.is_some() && !s.held)
      else {
        continue;
      };
      s.held = true;
      self.stream_ends.push((StreamId::from(id), StreamEnd::Held));
      if s.recv_open {
        if let Some(s) = self.remove(id) {
          self.release(None, s.unreleased);
        }
        self.write_rst(id, INTERNAL_ERROR);
      } else if s.flush_timeout_ms > 0 {
        s.timed = true;
        self
          .flush_timers
          .0
          .push((StreamId::from(id), s.flush_timeout_ms));
      }
    }
    self.unwritten_resets = 0;
    self.settings_unwritten = 0;
    self.wire.take()
  }

  /// [`Http2Server::take_pieces`] as one buffer.
  #[cfg(test)]
  pub fn take_output(&mut self) -> Vec<u8> {
    self
      .take_pieces()
      .iter()
      .flat_map(|p| p.iter().copied())
      .collect()
  }

  /// The streams whose response ended but is not all written.
  #[cfg(test)]
  pub(super) fn ending(&self) -> usize {
    self.streams.values().filter(|s| s.end.is_some()).count()
  }

  /// What became of the ends of streams whose response ended, since this was last called.
  pub fn take_stream_ends(&mut self) -> SmallVec<[(StreamId, StreamEnd); 4]> {
    std::mem::take(&mut self.stream_ends)
  }

  /// `setFlushTimeout`: how long the rest of `stream`'s response may wait for the client's window
  /// once it ended; 0 is for ever.
  pub fn set_flush_timeout(&mut self, stream: StreamId, ms: u64) {
    if let Some(s) = self.stream_mut(stream) {
      s.flush_timeout_ms = ms;
    }
  }

  /// The flush timers to start, with their timeouts, and to stop, since they were last taken.
  pub fn take_flush_timers(&mut self) -> (Vec<(StreamId, u64)>, Vec<StreamId>) {
    std::mem::take(&mut self.flush_timers)
  }

  /// `onPendingFlushTimer`: what is left of `stream`'s response is dropped for a reset.
  pub fn flush_timeout(&mut self, stream: StreamId) {
    let Ok(id) = u32::try_from(stream) else {
      return;
    };
    if !self.streams.get(&id).is_some_and(|s| s.end.is_some()) {
      return;
    }
    if let Some(s) = self.remove(id) {
      self.release(None, s.unreleased);
    }
    self.counts.tx_flush_timeout += 1;
    self.write_rst(id, INTERNAL_ERROR);
    self.stream_ends.push((stream, StreamEnd::Reset));
  }

  /// What the `http2.*` stats count since they were last taken.
  pub fn take_counts(&mut self) -> Http2Counts {
    std::mem::take(&mut self.counts)
  }

  /// The streams the codec keeps, which `http2.streams_active` counts.
  pub fn open_streams(&self) -> usize {
    self.streams.len()
  }

  pub fn is_closed(&self) -> bool {
    self.closed
  }

  /// Whether `stream` is open on the codec, with a response to send.
  pub fn has_stream(&self, stream: StreamId) -> bool {
    u32::try_from(stream)
      .ok()
      .and_then(|id| self.streams.get(&id))
      .is_some_and(|s| s.end.is_none())
  }

  /// The stream with a response still to send.
  fn stream_mut(&mut self, stream: StreamId) -> Option<&mut Stream> {
    let id = u32::try_from(stream).ok()?;
    self.streams.get_mut(&id).filter(|s| s.end.is_none())
  }

  pub fn encode_informational(&mut self, stream: StreamId, headers: &HeaderMap) {
    let Some(status) = status(headers).filter(|s| s.starts_with(b"1")) else {
      return;
    };
    if self.stream_mut(stream).is_some() {
      self.write_headers(stream as u32, 0, Some(status), headers);
    }
  }

  pub fn encode_headers(&mut self, stream: StreamId, headers: &HeaderMap, end_stream: bool) {
    if self.stream_mut(stream).is_none() {
      return;
    }
    let id = stream as u32;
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
    let Some(status) = status(headers) else {
      return self.reset(stream);
    };
    let status: SmallVec<[u8; 3]> = SmallVec::from_slice(status);
    if end_stream {
      if let Some(s) = self.streams.get_mut(&id) {
        s.end = Some(End::Data);
      }
    }
    self.write_headers(
      id,
      if end_stream { END_STREAM } else { 0 },
      Some(&status),
      headers,
    );
    if end_stream {
      self.end_written(id);
    }
  }

  pub fn encode_data(&mut self, stream: StreamId, data: &[u8], end_stream: bool) {
    self.encode_data_owned(stream, data.to_vec(), end_stream);
  }

  /// `encode_data`, which keeps `data` as it is instead of copying it.
  pub fn encode_data_owned(&mut self, stream: StreamId, data: impl Into<Body>, end_stream: bool) {
    let limit = self.stream_limit;
    let Some(s) = self.stream_mut(stream) else {
      return;
    };
    let data = data.into();
    if !data.is_empty() {
      s.queued += data.len();
      s.queue.push_back(data);
    }
    // As Envoy's codec moves the data into the stream's pending data before it writes what the
    // windows let it, the watermark is checked before the body goes.
    let above = limit > 0 && !s.above && s.queued > limit;
    s.above |= above;
    if end_stream {
      s.end = Some(End::Data);
    }
    if above {
      self.watermarks.push((stream, true));
    }
    self.send_stream(stream as u32);
  }

  /// The streams whose body waiting for the windows went over the high watermark, or back to the
  /// low one, in order, since this was last called.
  pub fn take_watermarks(&mut self) -> SmallVec<[(StreamId, bool); 2]> {
    std::mem::take(&mut self.watermarks)
  }

  /// Empty trailers end the body instead, as Envoy's codec does.
  pub fn encode_trailers(&mut self, stream: StreamId, trailers: &HeaderMap) {
    if trailers.is_empty() {
      return self.encode_data_owned(stream, Body::default(), true);
    }
    let Some(s) = self.stream_mut(stream) else {
      return;
    };
    s.end = Some(End::Trailers(trailers.clone()));
    self.send_stream(stream as u32);
  }

  /// Writes what `id` has to send as far as the windows let it, and its end once all its body is
  /// written.
  fn send_stream(&mut self, id: u32) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    while let Some(front) = s.queue.front_mut() {
      let room = s
        .send_window
        .min(self.send_window)
        .min(self.peer_max_frame as i64);
      if room <= 0 {
        if !s.blocked {
          s.blocked = true;
          self.blocked.push_back(id);
        }
        if s.end.is_some() && !s.listed {
          s.listed = true;
          self.unwritten_ends.push(id);
        }
        return;
      }
      // The parts of a body in pieces that each fit go as frames of their own at once, rather
      // than each split off the front of those left.
      let mut budget = s.send_window.min(self.send_window);
      let max = self.peer_max_frame;
      let fit = match front {
        Body::Pieces(_) => front
          .parts()
          .take_while(|part| {
            let fits = part.len() <= max && part.len() as i64 <= budget;
            budget -= if fits { part.len() as i64 } else { 0 };
            fits
          })
          .count(),
        _ => 0,
      };
      if fit > 1 {
        let (wire, watermarks, window) =
          (&mut self.wire, &mut self.watermarks, &mut self.send_window);
        let limit = self.stream_limit;
        front.split_parts_to(fit, |part| {
          let n = part.len();
          s.send_window -= n as i64;
          *window -= n as i64;
          s.queued -= n;
          if s.above && s.queued <= limit / 2 {
            s.above = false;
            watermarks.push((StreamId::from(id), false));
          }
          wire.data(n, 0, id, max);
          wire.piece(Body::Shared(part));
        });
        continue;
      }
      let first = front.parts().next().map_or(0, <[u8]>::len);
      let n = (room as usize).min(first);
      let piece = if n == front.len() {
        s.queue.pop_front().unwrap_or_default()
      } else {
        split_front(front, n)
      };
      s.send_window -= n as i64;
      self.send_window -= n as i64;
      s.queued -= n;
      if s.above && s.queued <= self.stream_limit / 2 {
        s.above = false;
        self.watermarks.push((StreamId::from(id), false));
      }
      let last = s.queue.is_empty() && matches!(s.end, Some(End::Data));
      self.wire.data(
        n,
        if last { END_STREAM } else { 0 },
        id,
        self.peer_max_frame,
      );
      self.wire.piece(piece);
      if last {
        return self.end_written(id);
      }
    }
    match s.end.take() {
      Some(End::Data) => {
        s.end = Some(End::Data);
        self.wire.data(0, END_STREAM, id, self.peer_max_frame);
        self.end_written(id);
      },
      Some(End::Trailers(t)) => {
        s.end = Some(End::Data);
        self.write_headers(id, END_STREAM, None, &t);
        self.end_written(id);
      },
      None => {},
    }
  }

  /// The streams waiting for the connection's window get their turns while it lasts.
  fn send_blocked(&mut self) {
    let mut turns = self.blocked.len();
    while turns > 0 && self.send_window > 0 {
      turns -= 1;
      let Some(id) = self.blocked.pop_front() else {
        break;
      };
      let Some(s) = self.streams.get_mut(&id) else {
        continue;
      };
      s.blocked = false;
      self.send_stream(id);
    }
  }

  /// `END_STREAM` went out on `id`: the stream is over unless its request goes on, which a reset
  /// then ends, as `h2` and Envoy's codec do.
  fn end_written(&mut self, id: u32) {
    let Some(s) = self.remove(id) else {
      return;
    };
    self
      .stream_ends
      .push((StreamId::from(id), StreamEnd::Written));
    if s.timed {
      self.flush_timers.1.push(StreamId::from(id));
    }
    if s.recv_open {
      self.write_rst(id, NO_ERROR);
    }
    self.release(None, s.unreleased);
  }

  /// Writes a `HEADERS` frame, with `CONTINUATION` frames if the block needs them.
  fn write_headers(&mut self, id: u32, flags: u8, status: Option<&[u8]>, headers: &HeaderMap) {
    let start = self.wire.out.len();
    self.wire.head(0, HEADERS, flags | END_HEADERS, id);
    let block_start = self.wire.out.len();
    self.encoder.begin(&mut self.wire.out);
    if let Some(status) = status {
      self.encoder.encode(b":status", status, &mut self.wire.out);
    }
    let mut lower = Vec::new();
    for (k, v) in headers.iter() {
      let k = if k.iter().any(u8::is_ascii_uppercase) {
        lower.clear();
        lower.extend(k.iter().map(u8::to_ascii_lowercase));
        &lower[..]
      } else {
        k
      };
      if k.first() == Some(&b':')
        || CONNECTION_HEADERS.contains(&k)
        || (k == b"te" && v != b"trailers")
        || !valid_name(k)
        || !valid_value(v)
      {
        continue;
      }
      self.encoder.encode(k, v, &mut self.wire.out);
    }
    let len = self.wire.out.len() - block_start;
    if len <= self.peer_max_frame {
      let [_, a, b, c] = (len as u32).to_be_bytes();
      self.wire.out[start .. start + 3].copy_from_slice(&[a, b, c]);
      return;
    }
    // The block is cut into frames of the largest size the peer takes.
    let block = self.wire.out[block_start ..].to_vec();
    self.wire.out.truncate(start);
    let mut chunks = block.chunks(self.peer_max_frame).peekable();
    let mut kind = HEADERS;
    let mut first_flags = flags;
    while let Some(chunk) = chunks.next() {
      let end = if chunks.peek().is_none() {
        END_HEADERS
      } else {
        0
      };
      self.wire.head(chunk.len(), kind, first_flags | end, id);
      self.wire.out.extend_from_slice(chunk);
      kind = CONTINUATION;
      first_flags = 0;
    }
  }

  /// Stops opening the peer's windows for what `stream` receives, as Envoy's codec does for a read
  /// disabled stream, or undoes a stop. The stop ends with the stream.
  pub fn read_disable(&mut self, stream: StreamId, disable: bool) {
    let Ok(id) = u32::try_from(stream) else {
      return;
    };
    let Some(s) = self.streams.get_mut(&id) else {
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
    let unreleased = std::mem::take(&mut s.unreleased);
    self.release(Some(id), unreleased);
  }

  /// Resets `stream`, whose response is not complete, with `INTERNAL_ERROR` as Envoy's codec
  /// resets a stream locally.
  pub fn reset(&mut self, stream: StreamId) {
    self.reset_with(stream, ResetCode::Internal);
  }

  /// `reset`, with the error code `reasonToReset` gives for why the stream ends.
  pub fn reset_with(&mut self, stream: StreamId, code: ResetCode) {
    if self.stream_mut(stream).is_none() {
      return;
    }
    let id = stream as u32;
    if let Some(s) = self.remove(id) {
      self.release(None, s.unreleased);
    }
    self.write_rst(
      id,
      match code {
        ResetCode::Internal => INTERNAL_ERROR,
        ResetCode::Connect => CONNECT_ERROR,
        ResetCode::Protocol => PROTOCOL_ERROR,
      },
    );
  }

  /// Whether frames other than a `PING` ack, and whether a `PING` ack, were read since this was
  /// last called.
  pub fn take_received(&mut self) -> (bool, bool) {
    (
      std::mem::take(&mut self.received_frames),
      std::mem::take(&mut self.received_ping_ack),
    )
  }

  /// `sendKeepalive`: a `PING` with `opaque`.
  pub fn ping(&mut self, opaque: u64) {
    if self.closed {
      return;
    }
    self.wire.head(8, PING, 0, 0);
    self.wire.out.extend_from_slice(&opaque.to_be_bytes());
  }

  /// `shutdownNotice`: a `GOAWAY` with the largest stream id, so that the peer opens no more.
  /// `nghttp2_submit_shutdown_notice` has none for a connection either side went away from.
  pub fn shutdown_notice(&mut self) {
    if !self.went_away && !self.peer_went_away {
      self.go_away(0x7fff_ffff);
    }
  }

  /// `goAway`: a `GOAWAY` with the last stream the peer opened, after which its new streams are
  /// refused.
  pub fn go_away_now(&mut self) {
    self.refusing = true;
    if self.go_away(self.last_stream) {
      self.counts.goaway_sent += 1;
    }
  }

  /// Writes a `GOAWAY` frame with no error.
  fn go_away(&mut self, last_stream: u32) -> bool {
    if self.closed {
      return false;
    }
    self.wire.head(8, GOAWAY, 0, 0);
    self
      .wire
      .out
      .extend_from_slice(&(last_stream & 0x7fff_ffff).to_be_bytes());
    self.wire.out.extend_from_slice(&NO_ERROR.to_be_bytes());
    self.went_away = true;
    true
  }
}

/// nghttp2's `nghttp2_ratelim`: `burst` tokens to begin with and at most, and `rate` more each
/// second.
struct RateLimit {
  tokens: u64,
  burst: u64,
  rate: u64,
  /// The second the tokens were last added to.
  at: u64,
}

impl RateLimit {
  fn new(burst: u64, rate: u64) -> Self {
    Self {
      tokens: burst,
      burst,
      rate,
      at: 0,
    }
  }

  /// Takes a token at the second `now`, if there is one.
  fn take(&mut self, now: u64) -> bool {
    if now != self.at {
      // A clock that went back is taken for a second gone by.
      let seconds = now.checked_sub(self.at).unwrap_or(1);
      self.at = now;
      self.tokens = self
        .rate
        .checked_mul(seconds)
        .and_then(|gain| self.tokens.checked_add(gain))
        .map_or(self.burst, |tokens| tokens.min(self.burst));
    }
    if self.tokens == 0 {
      return false;
    }
    self.tokens -= 1;
    true
  }
}

/// The `:status` of response headers, if it is one HTTP knows the form of.
fn status(headers: &HeaderMap) -> Option<&[u8]> {
  let s = headers.get(b":status")?;
  (s.len() == 3 && s.iter().all(u8::is_ascii_digit) && s[0] != b'0').then_some(s)
}

/// A header name as HTTP/2 has it: a token, in lower case.
pub(super) fn valid_name(name: &[u8]) -> bool {
  // Every byte is looked up, whatever the ones before it are: nearly all names are valid, and
  // this takes no branch for a byte.
  !name.is_empty()
    && name
      .iter()
      .fold(true, |ok, &b| ok & NAME_BYTES[usize::from(b)])
}

/// The bytes of a token in lower case.
static NAME_BYTES: [bool; 256] = {
  let mut bytes = [false; 256];
  let mut b = 0;
  while b < 256 {
    bytes[b] = matches!(
      b as u8,
      b'a' ..= b'z'
        | b'0' ..= b'9'
        | b'!'
        | b'#'
        | b'$'
        | b'%'
        | b'&'
        | b'\''
        | b'*'
        | b'+'
        | b'-'
        | b'.'
        | b'^'
        | b'_'
        | b'`'
        | b'|'
        | b'~'
    );
    b += 1;
  }
  bytes
};

/// A header value as the `http` crate takes it: no control characters but tab.
pub(super) fn valid_value(value: &[u8]) -> bool {
  let valid = |b: u8| (b >= 0x20 && b != 0x7f) || b == b'\t';
  // A chunk is checked whole rather than up to its first bad byte, which the compiler does with
  // vector instructions, as values such as cookies are long; so is what is left, which is the
  // whole of a short value.
  let (chunks, rest) = value.as_chunks::<32>();
  chunks
    .iter()
    .all(|chunk| chunk.iter().fold(true, |ok, &b| ok & valid(b)))
    && rest.iter().fold(true, |ok, &b| ok & valid(b))
}

/// A method as nghttp2 takes one: a token.
fn valid_method(m: &[u8]) -> bool {
  !m.is_empty()
    && m
      .iter()
      .all(|&b| b.is_ascii_uppercase() || NAME_BYTES[usize::from(b)])
}

/// A scheme as nghttp2 takes one: a letter, then letters, digits, `+`, `-` and `.`.
fn valid_scheme(s: &[u8]) -> bool {
  s.first().is_some_and(u8::is_ascii_alphabetic)
    && s
      .iter()
      .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// The bytes nghttp2 takes in `:authority` and in `host`, which leave out `@`.
fn valid_authority(s: &[u8]) -> bool {
  s.iter().all(|&b| {
    b.is_ascii_alphanumeric()
      || matches!(
        b,
        b'!'
          | b'$'
          | b'%'
          | b'&'
          | b'\''
          | b'('
          | b')'
          | b'*'
          | b'+'
          | b','
          | b'-'
          | b'.'
          | b':'
          | b';'
          | b'='
          | b'['
          | b']'
          | b'_'
          | b'~'
      )
  })
}

/// The bytes nghttp2 takes in `:path`: all but spaces and control characters.
fn valid_path(p: &[u8]) -> bool {
  p.iter().all(|&b| b > 0x20 && b != 0x7f)
}

/// What Envoy's codec says of a stream that had a header with an underscore in its name, where
/// `headers_with_underscores_action` allows none.
const UNDERSCORE: &str = "http2.unexpected_underscore";

/// Why the codec does not take a header block it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
  /// A field that HTTP/2 does not allow: nghttp2's `NGHTTP2_ERR_HTTP_HEADER`.
  Field,
  /// The block is no request, or no trailers: nghttp2's `NGHTTP2_ERR_HTTP_MESSAGING`.
  Message,
  /// A name with an underscore, which `headers_with_underscores_action` rejects.
  Underscore,
  /// More bytes of names and values than `max_request_headers_kb`.
  TooLarge,
  /// More headers than `max_headers_count`.
  TooMany,
  /// More bytes of `cookie` values, joined, than `http2_max_cookies_size_in_kb`.
  Cookies,
}

impl Refusal {
  /// What Envoy's codec says of the stream.
  fn details(self) -> &'static str {
    match self {
      Refusal::Field => "http2.invalid.header.field",
      Refusal::Message => "http2.violation.of.messaging.rule",
      Refusal::Underscore => UNDERSCORE,
      Refusal::TooLarge => "http2.header_list_size_too_large",
      Refusal::TooMany => "http2.too_many_headers",
      Refusal::Cookies => "http2.cookies_total_bytes_too_large",
    }
  }
}

/// What Envoy's codec limits in a header block, `checkHeaderLimits`, and how far the block is
/// toward it.
#[derive(Default)]
struct Limits {
  max_bytes: usize,
  max_count: usize,
  underscores: UnderscoreAction,
  /// What the cookies' values, joined, may come to; none is no limit.
  max_cookie_bytes: usize,
  /// The bytes of the names and values taken, the cookies' apart.
  bytes: usize,
  /// How many headers were taken, the cookies apart; one that joined another is none.
  count: usize,
  /// A name had an underscore where none is allowed.
  underscored: bool,
  /// How many headers were dropped for one.
  dropped: u64,
}

impl Limits {
  fn new(
    max_bytes: usize,
    max_count: usize,
    underscores: UnderscoreAction,
    max_cookie_bytes: usize,
  ) -> Self {
    Self {
      max_bytes,
      max_count,
      underscores,
      max_cookie_bytes,
      bytes: 0,
      count: 0,
      underscored: false,
      dropped: 0,
    }
  }

  /// `checkHeaderNameForUnderscores`: whether the header `name` is taken.
  fn underscore(&mut self, name: &[u8]) -> Result<bool, Refusal> {
    if self.underscores == UnderscoreAction::Allow || !name.contains(&b'_') {
      return Ok(true);
    }
    self.underscored = true;
    if self.underscores == UnderscoreAction::Reject {
      return Err(Refusal::Underscore);
    }
    self.dropped += 1;
    Ok(false)
  }

  /// The limit of the cookies' bytes, then `checkHeaderLimits`, with the cookies that were joined,
  /// which count each and for their values alone.
  fn check(&self, cookies: usize, cookie_bytes: usize) -> Result<(), Refusal> {
    if self.max_cookie_bytes > 0 && cookie_bytes > self.max_cookie_bytes {
      return Err(Refusal::Cookies);
    }
    if self.bytes + cookie_bytes > self.max_bytes {
      return Err(Refusal::TooLarge);
    }
    if self.count + cookies > self.max_count {
      return Err(Refusal::TooMany);
    }
    Ok(())
  }
}

/// What nghttp2's `http_request_on_header` makes of a header that is no pseudo-header, of a
/// request or of its trailers, once its name and its value are valid. `host` and
/// `content_length` are what the stream has of them.
fn check_regular(
  name: &[u8],
  value: &[u8],
  host: &mut bool,
  content_length: &mut Option<u64>,
) -> Result<(), Refusal> {
  match name {
    b"host" => {
      if *host || value.is_empty() {
        return Err(Refusal::Field);
      }
      *host = true;
    },
    b"content-length" => {
      if content_length.is_some() {
        return Err(Refusal::Field);
      }
      *content_length = Some(parse_u64(value).ok_or(Refusal::Field)?);
    },
    b"te" if !value.eq_ignore_ascii_case(b"trailers") => return Err(Refusal::Field),
    _ if CONNECTION_HEADERS.contains(&name) => return Err(Refusal::Field),
    _ => {},
  }
  Ok(())
}

const METHOD: usize = 0;
const SCHEME: usize = 1;
const AUTHORITY: usize = 2;
const PATH: usize = 3;
const PROTOCOL: usize = 4;

/// How many times nghttp2 reads on for the head of a `CONTINUATION` frame of one block, as
/// Envoy's codec sets its `max_continuations`.
const MAX_CONTINUATIONS: u32 = 512;

/// How many bytes a `HEADERS` frame has before its block: a pad length and a priority.
pub(super) fn fixed_len(flags: u8) -> usize {
  usize::from(flags & PADDED != 0) + if flags & PRIORITY_FLAG != 0 { 5 } else { 0 }
}

/// A header block, from the head of its `HEADERS` frame to the end of the frame that ends it.
struct Block {
  stream: u32,
  end_stream: bool,
  /// How many times the head of a `CONTINUATION` frame was read on for.
  continuations: u32,
  /// The start of a field whose end is in a frame to come.
  rest: Vec<u8>,
  /// How many bytes of `rest` the field takes at least, before which it is not read again.
  need: usize,
  /// How far the strings of the field in `rest` were checked as they came.
  checked: Checked,
  /// The block had a header, after which it may not resize the table.
  headers: bool,
  /// The connection manager heard that the stream began.
  told: bool,
  to: To,
}

/// What a header block is read for. A request's is not boxed: each request has one.
#[allow(clippy::large_enum_variant)]
enum To {
  /// The headers of a request, whose stream began with the block.
  Request(RequestSink),
  /// The trailers of a request.
  Trailers(TrailerSink),
  /// The table alone.
  Table(After),
}

/// What follows a block that was read for the table alone.
#[derive(Clone, Copy)]
enum After {
  Nothing,
  /// A reset with this code, of a stream that is gone.
  Reset(u32),
}

/// What a request's header block came to.
struct Request {
  headers: HeaderMap,
  refusal: Option<Refusal>,
  underscored: bool,
  dropped: u64,
  content_length: Option<u64>,
  cookies: u32,
  host: bool,
  /// The buffers the block was read with, for the next.
  pseudo: Vec<u8>,
  cookie_bytes: Vec<u8>,
}

/// Builds a request's headers as its block is read: the pseudo-headers in the order the
/// connection manager expects, then the rest as they came, with the cookies joined at the end.
/// Each field is checked as nghttp2 checks it and then as Envoy's codec does, and what the first
/// of them the block is refused for is kept: nothing after it counts.
struct RequestSink {
  headers: HeaderMap,
  /// The values of the pseudo-headers, until the first regular header puts them in `headers`.
  pseudo: Vec<u8>,
  /// The cookies, joined.
  cookies: Vec<u8>,
  /// Where each pseudo-header's value is in `pseudo`.
  spans: [Option<(usize, usize)>; 5],
  /// The pseudo-headers in the order they came, which they keep in `headers`.
  order: SmallVec<[usize; 5]>,
  /// A regular header came, so the pseudo-headers are in `headers`.
  regular: bool,
  refusal: Option<Refusal>,
  limits: Limits,
  cookie_count: usize,
  content_length: Option<u64>,
  /// A `host` header came.
  host: bool,
  /// The protocol an extended `CONNECT` upgrades to.
  upgrade: Option<(usize, usize)>,
  allow_connect: bool,
}

impl RequestSink {
  fn field(&mut self, name: &[u8], value: &[u8]) {
    if self.refusal.is_none() {
      self.refusal = self.take(name, value).err();
    }
  }

  fn take(&mut self, name: &[u8], value: &[u8]) -> Result<(), Refusal> {
    if name.first() == Some(&b':') {
      // `nghttp2_http_on_header`: its value, and that it comes once, with a value, before the
      // regular headers.
      let (slot, valid) = match name {
        b":method" => (METHOD, valid_method(value)),
        b":scheme" => (SCHEME, valid_scheme(value)),
        b":authority" => (AUTHORITY, valid_authority(value)),
        b":path" => (PATH, valid_path(value)),
        b":protocol" => (
          PROTOCOL,
          self.allow_connect && valid_value(value) && value.iter().any(|b| !b" \t".contains(b)),
        ),
        _ => return Err(Refusal::Field),
      };
      if !valid || self.regular || self.spans[slot].is_some() || value.is_empty() {
        return Err(Refusal::Field);
      }
      self.spans[slot] = Some((self.pseudo.len(), value.len()));
      self.order.push(slot);
      self.pseudo.extend_from_slice(value);
      self.limits.count += 1;
      self.limits.bytes += name.len() + value.len();
      return self.limits.check(self.cookie_count, self.cookies.len());
    }
    let valid = if name == b"host" {
      valid_authority(value)
    } else {
      valid_value(value)
    };
    if !valid_name(name) || !valid {
      return Err(Refusal::Field);
    }
    if !self.regular {
      self.regular = true;
      self.place_pseudo();
    }
    check_regular(name, value, &mut self.host, &mut self.content_length)?;
    if name == b"host" {
      if self.spans[AUTHORITY].is_some() {
        // Envoy's codec drops a `host` beside `:authority`, and counts it still.
        self.limits.count += 1;
        self.limits.bytes += name.len() + value.len();
      } else {
        self.headers.add(b":authority", value);
        self.limits.count += 1;
        self.limits.bytes += b":authority".len() + value.len();
      }
    } else if !self.limits.underscore(name)? {
      return Ok(());
    } else if name == b"cookie" {
      if !self.cookies.is_empty() {
        self.cookies.extend_from_slice(b"; ");
      }
      self.cookies.extend_from_slice(value);
      self.cookie_count += 1;
    } else {
      let before = self.headers.len();
      self.limits.bytes += self.headers.add_request_header_sized(name, value);
      self.limits.count += self.headers.len() - before;
    }
    self.limits.check(self.cookie_count, self.cookies.len())
  }

  fn span(&self, slot: usize) -> Option<&[u8]> {
    self.spans[slot].map(|(at, len)| &self.pseudo[at .. at + len])
  }

  /// Puts the pseudo-headers first in `headers`, in the order they came, as Envoy's codec has
  /// them.
  fn place_pseudo(&mut self) {
    let connect = self.span(METHOD) == Some(b"CONNECT");
    let upgrade = self
      .span(PROTOCOL)
      .filter(|p| *p != b"bytestream")
      .is_some();
    if upgrade {
      self.upgrade = self.spans[PROTOCOL];
    }
    let pseudo = std::mem::take(&mut self.pseudo);
    let get = |slot: usize| self.spans[slot].map(|(at, len)| &pseudo[at .. at + len]);
    let headers = &mut self.headers;
    for &slot in &self.order {
      let Some(value) = get(slot) else {
        continue;
      };
      match slot {
        METHOD => headers.add(b":method", if upgrade { b"GET" } else { value }),
        SCHEME => headers.add(b":scheme", value),
        AUTHORITY => headers.add(b":authority", value),
        PROTOCOL if !upgrade => headers.add(b":protocol", value),
        PATH if upgrade || !connect || value != b"/" => headers.add(b":path", value),
        _ => {},
      }
    }
    self.pseudo = pseudo;
  }

  /// `nghttp2_http_on_request_headers`: whether the block is a request.
  fn is_request(&self) -> bool {
    let has = |slot: usize| self.spans[slot].is_some();
    let method = self.span(METHOD);
    let connect = method == Some(b"CONNECT");
    if connect && !has(PROTOCOL) {
      return !has(SCHEME) && !has(PATH) && has(AUTHORITY);
    }
    let http = self
      .span(SCHEME)
      .is_some_and(|s| s.eq_ignore_ascii_case(b"http") || s.eq_ignore_ascii_case(b"https"));
    let path = self.span(PATH).unwrap_or_default();
    has(METHOD)
      && has(SCHEME)
      && has(PATH)
      && (has(AUTHORITY) || self.host)
      && (!has(PROTOCOL) || (connect && has(AUTHORITY)))
      && (!http || path.first() == Some(&b'/') || (method == Some(b"OPTIONS") && path == b"*"))
  }

  fn finish(mut self, end_stream: bool) -> Request {
    if self.refusal.is_none() {
      let connect = self.span(METHOD) == Some(b"CONNECT") && self.spans[PROTOCOL].is_none();
      if connect {
        // nghttp2 holds a `CONNECT` to no `content-length`.
        self.content_length = None;
      }
      // `nghttp2_http_on_remote_end_stream`: a request that ends with its headers has no body.
      if !self.is_request() || (end_stream && self.content_length.is_some_and(|n| n > 0)) {
        self.refusal = Some(Refusal::Message);
      }
    }
    if self.refusal.is_none() {
      if !self.regular {
        self.place_pseudo();
      }
      if !self.cookies.is_empty() {
        self.headers.add(b"cookie", &self.cookies);
      }
      if let Some((at, len)) = self.upgrade {
        self
          .headers
          .set_in_place(b"upgrade", &self.pseudo[at .. at + len]);
        self.headers.set_in_place(b"connection", b"upgrade");
      }
    }
    Request {
      headers: self.headers,
      refusal: self.refusal,
      underscored: self.limits.underscored,
      dropped: self.limits.dropped,
      content_length: self.content_length,
      cookies: self.cookie_count as u32,
      host: self.host,
      pseudo: self.pseudo,
      cookie_bytes: self.cookies,
    }
  }
}

fn parse_u64(v: &[u8]) -> Option<u64> {
  if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
    return None;
  }
  Some(v.iter().fold(0u64, |n, d| n * 10 + u64::from(d - b'0')))
}

/// Builds the trailers of a request as their block is read, each field checked as a request's
/// headers are.
struct TrailerSink {
  headers: HeaderMap,
  cookies: Vec<u8>,
  refusal: Option<Refusal>,
  limits: Limits,
  /// The `cookie` headers of the request and of its trailers: Envoy's codec counts both.
  cookie_count: usize,
  /// The request had a `host` header, or the trailers have one.
  host: bool,
  /// The request had a `content-length`.
  declared: bool,
  /// The request's `content-length`, or the trailers'.
  content_length: Option<u64>,
}

impl TrailerSink {
  fn field(&mut self, name: &[u8], value: &[u8]) {
    if self.refusal.is_none() {
      self.refusal = self.take(name, value).err();
    }
  }

  fn take(&mut self, name: &[u8], value: &[u8]) -> Result<(), Refusal> {
    let valid = if name == b"host" {
      valid_authority(value)
    } else {
      valid_value(value)
    };
    if !valid_name(name) || !valid {
      return Err(Refusal::Field);
    }
    check_regular(name, value, &mut self.host, &mut self.content_length)?;
    if !self.limits.underscore(name)? {
      return Ok(());
    }
    if name == b"cookie" {
      if !self.cookies.is_empty() {
        self.cookies.extend_from_slice(b"; ");
      }
      self.cookies.extend_from_slice(value);
      self.cookie_count += 1;
    } else {
      self.headers.add(name, value);
      self.limits.count += 1;
      self.limits.bytes += name.len() + value.len();
    }
    self.limits.check(self.cookie_count, self.cookies.len())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::codec::random::one;

  #[test]
  fn a_value_is_valid_without_control_characters_but_tab_wherever_they_are() {
    assert!(valid_value(b""));
    for len in [1, 31, 32, 33, 64, 100] {
      let mut value: Vec<u8> = (0 .. len)
        .map(|i| [b'a', b'\t', b' ', 0x80, 0xff][i % 5])
        .collect();
      assert!(valid_value(&value), "{len}");
      for at in [0, len / 2, len - 1] {
        for bad in [0x00, 0x1f, 0x7f, b'\n'] {
          let good = std::mem::replace(&mut value[at], bad);
          assert!(!valid_value(&value), "{len} {at} {bad}");
          value[at] = good;
        }
      }
    }
  }

  /// A frame as the peer reads or writes it.
  #[derive(Debug, Clone, PartialEq, Eq)]
  struct F {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
  }

  fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut w = Wire::default();
    w.head(payload.len(), kind, flags, stream);
    w.out.extend_from_slice(payload);
    w.out.to_vec()
  }

  fn frames(mut b: &[u8]) -> Vec<F> {
    let mut out = Vec::new();
    while b.len() >= 9 {
      let h = Head::parse(b);
      out.push(F {
        kind: h.kind,
        flags: h.flags,
        stream: h.stream,
        payload: b[9 .. 9 + h.len].to_vec(),
      });
      b = &b[9 + h.len ..];
    }
    assert!(b.is_empty(), "a partial frame");
    out
  }

  fn code(f: &F) -> u32 {
    let p = &f.payload[f.payload.len() - 4 ..];
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
  }

  fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::with_capacity(pairs.len(), 64);
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn written(w: &mut Wire) -> Vec<F> {
    frames(
      &w.take()
        .iter()
        .flat_map(|b| b.to_vec())
        .collect::<Vec<u8>>(),
    )
  }

  fn data(flags: u8, stream: u32, payload: &[u8]) -> F {
    F {
      kind: DATA,
      flags,
      stream,
      payload: payload.to_vec(),
    }
  }

  #[test]
  fn data_frames_of_a_stream_one_after_another_are_one_frame() {
    let mut w = Wire::default();
    w.data(3, 0, 1, 16_384);
    w.piece(Body::from(&b"abc"[..]));
    w.data(2, 0, 1, 16_384);
    w.piece(Body::from(&b"de"[..]));
    w.data(0, END_STREAM, 1, 16_384);
    assert_eq!(written(&mut w), vec![data(END_STREAM, 1, b"abcde")]);
  }

  #[test]
  fn data_frames_stay_apart_past_the_frame_size_across_streams_frames_ends_and_writes() {
    let mut w = Wire::default();
    w.data(3, 0, 1, 4);
    w.piece(Body::from(&b"abc"[..]));
    w.data(2, 0, 1, 4);
    w.piece(Body::from(&b"de"[..]));
    w.data(1, 0, 3, 4);
    w.piece(Body::from(&b"f"[..]));
    w.data(1, 0, 1, 4);
    w.piece(Body::from(&b"g"[..]));
    w.head(8, PING, ACK, 0);
    w.out.extend_from_slice(&[0; 8]);
    w.data(1, 0, 1, 4);
    w.piece(Body::from(&b"h"[..]));
    w.data(1, END_STREAM, 1, 4);
    w.piece(Body::from(&b"i"[..]));
    w.data(1, 0, 1, 4);
    w.piece(Body::from(&b"j"[..]));
    assert_eq!(
      written(&mut w),
      vec![
        data(0, 1, b"abc"),
        data(0, 1, b"de"),
        data(0, 3, b"f"),
        data(0, 1, b"g"),
        F {
          kind: PING,
          flags: ACK,
          stream: 0,
          payload: vec![0; 8],
        },
        data(END_STREAM, 1, b"hi"),
        data(0, 1, b"j"),
      ]
    );
    w.data(1, 0, 1, 4);
    w.piece(Body::from(&b"k"[..]));
    assert_eq!(written(&mut w), vec![data(0, 1, b"k")]);
  }

  const GET: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "http"),
    (":authority", "h"),
    (":path", "/"),
  ];
  const POST: &[(&str, &str)] = &[
    (":method", "POST"),
    (":scheme", "http"),
    (":authority", "h"),
    (":path", "/"),
  ];

  const FIELD: &str = "http2.invalid.header.field";
  const MESSAGE: &str = "http2.violation.of.messaging.rule";

  /// A codec that resets the stream of a request that is not valid HTTP.
  fn lenient() -> Raw {
    Raw::with(&Http2Settings {
      stream_error_on_invalid_http_message: true,
      ..Default::default()
    })
  }

  /// What the codec says of a header block it refuses: the details, then the stream's reset.
  fn refused(stream: u32, new: bool, details: &'static str, remote: bool) -> [Http2Event; 2] {
    [
      Http2Event::Details {
        stream: StreamId::from(stream),
        new,
        details: Some(details),
      },
      Http2Event::Reset {
        stream: StreamId::from(stream),
        remote,
      },
    ]
  }

  /// A client that writes raw frames.
  struct Raw {
    server: Http2Server,
    encoder: Encoder,
  }

  impl Raw {
    fn with(settings: &Http2Settings) -> Self {
      let mut raw = Raw {
        server: Http2Server::new(settings),
        encoder: Encoder::default(),
      };
      let mut hello = PREFACE.to_vec();
      hello.extend(frame(SETTINGS, 0, 0, &[]));
      raw.server.dispatch(&hello, false);
      raw.out();
      raw
    }

    fn new() -> Self {
      Self::with(&Http2Settings::default())
    }

    /// Windows of the protocol's default size.
    fn small() -> Self {
      Self::with(&Http2Settings {
        initial_stream_window_size: 65_535,
        initial_connection_window_size: 65_535,
        ..Default::default()
      })
    }

    fn block(&mut self, pairs: &[(&str, &str)]) -> Vec<u8> {
      let mut b = Vec::new();
      self.encoder.begin(&mut b);
      for (k, v) in pairs {
        self.encoder.encode(k.as_bytes(), v.as_bytes(), &mut b);
      }
      b
    }

    fn headers(&mut self, stream: u32, pairs: &[(&str, &str)], end_stream: bool) -> Vec<u8> {
      let b = self.block(pairs);
      frame(
        HEADERS,
        END_HEADERS | if end_stream { END_STREAM } else { 0 },
        stream,
        &b,
      )
    }

    fn send(&mut self, bytes: &[u8]) {
      self.server.dispatch(bytes, false);
    }

    fn request(&mut self, stream: u32, pairs: &[(&str, &str)], end_stream: bool) {
      let f = self.headers(stream, pairs, end_stream);
      self.send(&f);
    }

    fn events(&mut self) -> Vec<Http2Event> {
      std::iter::from_fn(|| self.server.poll()).collect()
    }

    fn out(&mut self) -> Vec<F> {
      frames(&self.server.take_output())
    }
  }

  fn data_of(events: &[Http2Event]) -> (Vec<u8>, Vec<bool>) {
    let mut body = Vec::new();
    let mut ends = Vec::new();
    for e in events {
      if let Http2Event::Data {
        data, end_stream, ..
      } = e
      {
        body.extend_from_slice(data);
        ends.push(*end_stream);
      }
    }
    (body, ends)
  }

  fn window_updates(out: &[F], stream: u32) -> u32 {
    out
      .iter()
      .filter(|f| f.kind == WINDOW_UPDATE && f.stream == stream)
      .map(code)
      .sum()
  }

  fn goaway(out: &[F]) -> Option<u32> {
    out.iter().find(|f| f.kind == GOAWAY).map(code)
  }

  fn rst(out: &[F], stream: u32) -> Option<u32> {
    out
      .iter()
      .find(|f| f.kind == RST_STREAM && f.stream == stream)
      .map(code)
  }

  /// Whether the connection ended as Envoy's codec ends it for a frame nghttp2 calls invalid:
  /// with no word to the peer. `stream` is the stream of the frame, if it is open.
  fn ended_invalid(r: &mut Raw, stream: Option<StreamId>) -> bool {
    let told = r.events().last() == Some(&Http2Event::Invalid { stream });
    told && r.out().is_empty() && r.server.is_closed()
  }

  #[test]
  fn the_server_starts_with_its_settings_and_connection_window() {
    let mut s = Http2Server::new(&Http2Settings {
      allow_connect: true,
      hpack_table_size: 100,
      ..Default::default()
    });
    let out = frames(&s.take_output());
    assert_eq!(out[0].kind, SETTINGS);
    let params: Vec<(u16, u32)> = out[0]
      .payload
      .chunks(6)
      .map(|p| {
        (
          u16::from_be_bytes([p[0], p[1]]),
          u32::from_be_bytes([p[2], p[3], p[4], p[5]]),
        )
      })
      .collect();
    assert_eq!(
      params,
      [(1, 100), (3, 1024), (4, 16 << 20), (6, 60 << 10), (8, 1)]
    );
    assert_eq!(window_updates(&out, 0), (24 << 20) - 65_535);
  }

  #[test]
  fn a_bad_preface_ends_the_connection() {
    let mut s = Http2Server::new(&Http2Settings::default());
    s.take_output();
    s.dispatch(b"PRI * HTTP/2.0\r\n\r\nXX", false);
    assert!(s.is_closed());
    assert_eq!(s.poll(), Some(Http2Event::Error { protocol: true }));
    assert!(s.take_output().is_empty());
  }

  /// nghttp2 ends the session with a `GOAWAY` when the client's first frame is no `SETTINGS`, or
  /// one that is an ack, and as soon as its head is read.
  #[test]
  fn the_first_frame_must_be_settings() {
    let mut enc = Raw::new();
    for first in [
      enc.headers(1, POST, true),
      frame(PING, 0, 0, &[0; 8]),
      frame(SETTINGS, ACK, 0, &[]),
      frame(0x23, 0, 0, b"xx"),
    ] {
      let mut s = Http2Server::new(&Http2Settings::default());
      s.take_output();
      let bytes = [PREFACE, &first[.. 9]].concat();
      s.dispatch(&bytes[.. bytes.len() - 1], false);
      assert!(!s.is_closed());
      s.dispatch(&bytes[bytes.len() - 1 ..], false);
      assert!(s.is_closed(), "{first:?}");
      assert_eq!(s.poll(), Some(Http2Event::Error { protocol: true }));
      assert_eq!(
        s.take_output(),
        frame(GOAWAY, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 1])
      );
    }
  }

  #[test]
  fn the_preface_and_frames_are_read_however_they_are_split() {
    let mut bytes = PREFACE.to_vec();
    bytes.extend(frame(SETTINGS, 0, 0, &[]));
    let mut enc = Raw::new();
    let head = bytes.len();
    bytes.extend(enc.headers(1, POST, false));
    let payload = bytes.len();
    bytes.extend(frame(DATA, PADDED, 1, &[3, b'a', b'b', 0, 0, 0]));
    bytes.extend(frame(DATA, END_STREAM, 1, b"cd"));
    for at in 0 ..= bytes.len() {
      let mut s = Http2Server::new(&Http2Settings::default());
      s.dispatch(&bytes[.. at], false);
      s.dispatch(&bytes[at ..], false);
      let mut events: Vec<_> = std::iter::from_fn(|| s.poll()).collect();
      // The stream begins before its headers if the frame they are in comes in two pieces.
      let cut = head + 9 <= at && at < payload;
      assert_eq!(
        events[0] == Http2Event::Begin { stream: 1 },
        cut,
        "split at {at}: {events:?}"
      );
      if cut {
        events.remove(0);
      }
      assert!(
        matches!(
          events[0],
          Http2Event::Headers {
            stream: 1,
            end_stream: false,
            ..
          }
        ),
        "split at {at}: {events:?}"
      );
      let (body, ends) = data_of(&events);
      assert_eq!(body, b"abcd", "split at {at}");
      assert_eq!(ends.last(), Some(&true), "split at {at}");
      assert!(ends[.. ends.len() - 1].iter().all(|e| !e), "split at {at}");
    }
    let mut s = Http2Server::new(&Http2Settings::default());
    for b in &bytes {
      s.dispatch(std::slice::from_ref(b), false);
    }
    let events: Vec<_> = std::iter::from_fn(|| s.poll()).collect();
    assert_eq!(data_of(&events).0, b"abcd");
  }

  #[test]
  fn padding_goes_back_to_the_windows_at_once_and_data_once_taken() {
    let mut r = Raw::small();
    r.request(1, POST, false);
    r.events();
    let mut payload = vec![200u8];
    payload.extend(vec![b'x'; 16_000 - 201]);
    payload.extend(vec![0; 200]);
    for _ in 0 .. 3 {
      r.send(&frame(DATA, PADDED, 1, &payload));
    }
    // Only the padding of the first two frames went back, which is not half a window.
    let out = r.out();
    assert_eq!(window_updates(&out, 0), 0);
    let (body, _) = data_of(&r.events());
    assert_eq!(body.len(), 3 * (16_000 - 201));
    let out = r.out();
    assert_eq!(window_updates(&out, 0), 48_000);
    assert_eq!(window_updates(&out, 1), 48_000);
  }

  #[test]
  fn padding_longer_than_its_frame_ends_the_connection() {
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, PADDED, 1, &[5, b'a']));
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    assert!(r.server.is_closed());
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, PADDED, 1, &[]));
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
  }

  #[test]
  fn custom_settings_go_before_the_named_ones() {
    let params = |custom: Vec<(u16, u32)>| {
      let mut s = Http2Server::new(&Http2Settings {
        custom_settings: custom,
        ..Default::default()
      });
      let out = frames(&s.take_output());
      out[0]
        .payload
        .chunks(6)
        .map(|p| {
          (
            u16::from_be_bytes([p[0], p[1]]),
            u32::from_be_bytes([p[2], p[3], p[4], p[5]]),
          )
        })
        .collect::<Vec<_>>()
    };
    assert_eq!(
      params(vec![(0x99, 7), (0x5, 32_768)]),
      [
        (0x99, 7),
        (5, 32_768),
        (3, 1024),
        (4, 16 << 20),
        (6, 60 << 10)
      ]
    );
    // The named table size has the last word, and a custom list size stands alone.
    assert_eq!(
      params(vec![(0x1, 8192), (0x6, 100)]),
      [(1, 8192), (6, 100), (1, 4096), (3, 1024), (4, 16 << 20)]
    );
  }

  #[test]
  fn a_custom_max_frame_size_counts_once_it_is_acknowledged() {
    let settings = Http2Settings {
      custom_settings: vec![(0x5, 32_768)],
      ..Default::default()
    };
    let mut r = Raw::with(&settings);
    r.request(1, POST, false);
    r.send(&frame(DATA, 0, 1, &vec![0; MAX_FRAME + 1]));
    assert_eq!(goaway(&r.out()), Some(FRAME_SIZE_ERROR));
    let mut r = Raw::with(&settings);
    r.send(&frame(SETTINGS, ACK, 0, &[]));
    r.request(1, POST, false);
    r.send(&frame(DATA, 0, 1, &vec![0; 32_768]));
    assert_eq!(goaway(&r.out()), None);
    r.send(&frame(DATA, 0, 1, &vec![0; 32_769]));
    assert_eq!(goaway(&r.out()), Some(FRAME_SIZE_ERROR));
  }

  #[test]
  fn frames_too_large_end_the_connection() {
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, 0, 1, &vec![0; MAX_FRAME + 1]));
    assert_eq!(goaway(&r.out()), Some(FRAME_SIZE_ERROR));
    assert!(r.events().contains(&Http2Event::Error { protocol: true }));
  }

  /// An even stream is idle to nghttp2 whatever the client opened, as only this side would open
  /// one; and it says so at the head of the frame.
  #[test]
  fn data_on_an_idle_stream_or_stream_zero_ends_the_connection() {
    for stream in [0, 2, 5] {
      let mut r = Raw::new();
      r.request(1, POST, false);
      r.request(3, POST, false);
      r.send(&frame(DATA, 0, stream, b"a")[.. 9]);
      assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR), "stream {stream}");
      assert_eq!(
        r.events().last(),
        Some(&Http2Event::Error { protocol: true })
      );
    }
  }

  #[test]
  fn data_over_the_stream_window_resets_the_stream() {
    let mut r = Raw::with(&Http2Settings {
      initial_stream_window_size: 100,
      initial_connection_window_size: 65_535,
      ..Default::default()
    });
    r.request(1, POST, false);
    r.events();
    r.send(&frame(DATA, 0, 1, &[b'a'; 101]));
    assert_eq!(rst(&r.out(), 1), Some(FLOW_CONTROL_ERROR));
    assert_eq!(
      r.events(),
      [Http2Event::Reset {
        stream: 1,
        remote: false
      }]
    );
    assert!(!r.server.is_closed());
  }

  #[test]
  fn data_over_the_connection_window_ends_the_connection() {
    let mut r = Raw::small();
    for id in [1, 3, 5, 7, 9] {
      r.request(id, POST, false);
    }
    for id in [1, 3, 5, 7] {
      r.send(&frame(DATA, 0, id, &[b'a'; 16_384]));
    }
    r.send(&frame(DATA, 0, 9, &[b'a'; 1000]));
    assert_eq!(goaway(&r.out()), Some(FLOW_CONTROL_ERROR));
  }

  /// A request on `stream` that the peer ended and that was answered: the stream is closed.
  fn answered(r: &mut Raw, stream: u32) {
    r.request(stream, GET, true);
    r.server
      .encode_headers(StreamId::from(stream), &map(&[(":status", "200")]), true);
    r.events();
    r.out();
    assert!(!r.server.has_stream(StreamId::from(stream)));
  }

  #[test]
  fn data_or_headers_for_a_stream_the_peer_ended_end_the_connection() {
    for headers in [false, true] {
      let mut r = Raw::new();
      answered(&mut r, 1);
      let late = if headers {
        r.headers(1, GET, true)
      } else {
        frame(DATA, END_STREAM, 1, b"late")
      };
      r.send(&late);
      assert_eq!(goaway(&r.out()), Some(STREAM_CLOSED), "{headers}");
      assert!(r.server.is_closed());
    }
    // So do they for a stream that this side reset after the peer ended its request.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.server.reset(1);
    r.events();
    r.out();
    r.send(&frame(DATA, 0, 1, b"late"));
    assert_eq!(goaway(&r.out()), Some(STREAM_CLOSED));
  }

  #[test]
  fn data_or_headers_for_a_stream_the_peer_reset_get_a_reset() {
    let request: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "http"),
      (":authority", "h"),
      (":path", "/"),
      ("x-new", "kept in the table"),
    ];
    for headers in [false, true] {
      let mut r = Raw::new();
      r.request(1, POST, false);
      r.send(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()));
      r.events();
      r.out();
      for answered in [true, false] {
        let late = if headers {
          r.headers(1, request, true)
        } else {
          frame(DATA, END_STREAM, 1, b"late")
        };
        r.send(&late);
        let out = r.out();
        // One reset answers the first, and the rest is dropped.
        assert_eq!(rst(&out, 1), answered.then_some(STREAM_CLOSED), "{headers}");
        assert_eq!(goaway(&out), None);
        assert!(r.events().is_empty());
      }
      // The block of a `HEADERS` frame was read for the table, which the next request leans on.
      r.request(3, request, true);
      let events = r.events();
      let [Http2Event::Headers { headers, .. }] = &events[..] else {
        panic!("{events:?}");
      };
      assert_eq!(headers.get(b"x-new"), Some(&b"kept in the table"[..]));
      // What the peer may send for a closed stream is taken still.
      r.send(&frame(WINDOW_UPDATE, 0, 1, &1u32.to_be_bytes()));
      r.send(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()));
      r.send(&frame(PRIORITY, 0, 1, &[0, 0, 0, 0, 15]));
      assert!(r.out().is_empty());
      assert!(!r.server.is_closed());
    }
    // `DATA` for it is passed over before its padding is looked at, as nghttp2 has it.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()));
    r.out();
    r.send(&frame(DATA, PADDED, 1, &[]));
    let out = r.out();
    assert_eq!(rst(&out, 1), Some(STREAM_CLOSED));
    assert_eq!(goaway(&out), None);
    r.send(&frame(DATA, PADDED, 1, &[9, b'a']));
    assert!(r.out().is_empty());
    assert!(!r.server.is_closed());
  }

  #[test]
  fn what_comes_for_a_stream_only_this_side_closed_is_dropped() {
    // A reset of this side, the end of a response before its request's, and a stream refused.
    let mut r = Raw::with(&Http2Settings {
      max_concurrent_streams: 2,
      ..Default::default()
    });
    r.request(1, POST, false);
    r.server.reset(1);
    r.request(3, POST, false);
    r.server
      .encode_headers(3, &map(&[(":status", "200")]), true);
    r.request(5, POST, false);
    r.request(7, POST, false);
    r.request(9, POST, false);
    assert_eq!(rst(&r.out(), 9), Some(REFUSED_STREAM));
    r.events();
    for stream in [1, 3, 9] {
      r.send(&frame(DATA, 0, stream, b"late"));
      let trailers = r.headers(stream, &[("x-t", "1")], true);
      r.send(&trailers);
      assert!(r.out().is_empty(), "stream {stream}");
      assert!(r.events().is_empty(), "stream {stream}");
    }
    assert!(!r.server.is_closed());
  }

  #[test]
  fn a_stream_id_the_peer_passed_over_opens_no_stream() {
    let mut r = Raw::new();
    r.request(5, GET, true);
    r.events();
    r.out();
    let late = r.headers(3, GET, true);
    r.send(&late);
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    assert!(r.server.is_closed());
    // Nor does an even one below what the peer opened.
    let mut r = Raw::new();
    r.request(5, GET, true);
    r.out();
    let late = r.headers(2, GET, true);
    r.send(&late);
    assert!(ended_invalid(&mut r, None));
    // The first id a peer may open is 1, and the ids between two runs were opened.
    let mut r = Raw::new();
    r.request(3, GET, true);
    r.request(5, GET, true);
    r.request(11, GET, true);
    assert_eq!(r.server.skipped, [(1, 1), (7, 9)]);
    // Of more runs than are kept, the first are forgotten, and their ids are dropped as before.
    let mut r = Raw::new();
    for run in 0 .. SKIPPED as u32 + 1 {
      r.request(3 + 4 * run, GET, true);
    }
    r.events();
    r.out();
    assert_eq!(r.server.skipped.len(), SKIPPED);
    let late = r.headers(1, GET, true);
    r.send(&late);
    assert!(r.out().is_empty());
    assert!(r.events().is_empty());
    let late = r.headers(5, GET, true);
    r.send(&late);
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
  }

  #[test]
  fn how_a_stream_closed_is_kept_for_the_last_of_them() {
    let mut r = Raw::new();
    for stream in 0 .. GONE as u32 + 1 {
      answered(&mut r, 1 + 2 * stream);
    }
    // The first is forgotten, and what comes for it is dropped.
    r.send(&frame(DATA, END_STREAM, 1, b"late"));
    assert!(r.out().is_empty());
    assert!(!r.server.is_closed());
    r.send(&frame(DATA, END_STREAM, 3, b"late"));
    assert_eq!(goaway(&r.out()), Some(STREAM_CLOSED));
  }

  /// The flood the connection ended on, with no `GOAWAY`.
  fn flood(r: &mut Raw) -> Option<(Flood, Option<StreamId>)> {
    let out = r.out();
    let events = r.events();
    let flood = events.iter().find_map(|e| match e {
      Http2Event::Flood { flood, stream } => Some((*flood, *stream)),
      _ => None,
    });
    assert_eq!(flood.is_some(), r.server.is_closed());
    if flood.is_some() {
      assert_eq!(goaway(&out), None);
      assert!(events
        .iter()
        .all(|e| !matches!(e, Http2Event::Error { .. })));
    }
    flood
  }

  #[test]
  fn frames_with_no_payload_one_after_another_are_a_flood() {
    // Two `DATA` frames with no data, on a stream that is open.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, 0, 1, &[]));
    assert_eq!(flood(&mut r), None);
    r.send(&frame(DATA, 0, 1, &[]));
    assert_eq!(flood(&mut r), Some((Flood::EmptyFrames, Some(1))));
    assert_eq!(r.server.take_counts().inbound_empty_frames_flood, 1);
    // What comes after is not read.
    r.send(&frame(PING, 0, 0, &[0; 8]));
    assert!(r.out().is_empty());

    // A frame with a payload, or one that ends its stream, between them starts the count again,
    // and frames that are neither headers nor data do not.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.request(3, POST, false);
    for _ in 0 .. 5 {
      r.send(&frame(DATA, 0, 1, &[]));
      r.send(&frame(PING, 0, 0, &[0; 8]));
      r.send(&frame(DATA, 0, 3, b"a"));
    }
    r.send(&frame(DATA, 0, 1, &[]));
    r.send(&frame(DATA, END_STREAM, 3, &[]));
    r.send(&frame(DATA, 0, 1, &[]));
    assert_eq!(flood(&mut r), None);
    r.send(&frame(PING, 0, 0, &[0; 8]));
    r.send(&frame(DATA, 0, 1, &[]));
    assert_eq!(flood(&mut r), Some((Flood::EmptyFrames, Some(1))));

    // A `DATA` frame that is all padding has no data, and a `HEADERS` frame and its
    // `CONTINUATION` with nothing in them are two frames with no payload, of a stream that
    // began with the first.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, PADDED, 1, &[3, 0, 0, 0]));
    r.send(&frame(DATA, PADDED, 1, &[0]));
    assert_eq!(flood(&mut r), Some((Flood::EmptyFrames, Some(1))));
    let mut r = Raw::new();
    r.send(&frame(HEADERS, 0, 1, &[]));
    assert_eq!(flood(&mut r), None);
    r.send(&frame(CONTINUATION, 0, 1, &[]));
    assert_eq!(flood(&mut r), Some((Flood::EmptyFrames, Some(1))));
    // A `HEADERS` frame too short for its priority is of a wrong size before it is counted.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, 0, 1, &[]));
    r.send(&frame(HEADERS, PRIORITY_FLAG, 3, &[]));
    assert_eq!(goaway(&r.out()), Some(FRAME_SIZE_ERROR));
    assert!(!r
      .events()
      .iter()
      .any(|e| matches!(e, Http2Event::Flood { .. })));
    // A `CONTINUATION` frame with no block open breaks the protocol before it is counted.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.send(&frame(DATA, 0, 1, &[]));
    r.send(&frame(CONTINUATION, END_STREAM, 1, &[]));
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    assert!(!r
      .events()
      .iter()
      .any(|e| matches!(e, Http2Event::Flood { .. })));

    // The limit is the configuration's.
    let mut r = Raw::with(&Http2Settings {
      max_empty_frames: 3,
      ..Default::default()
    });
    r.request(1, POST, false);
    for _ in 0 .. 3 {
      r.send(&frame(DATA, 0, 1, &[]));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&frame(DATA, 0, 1, &[]));
    assert_eq!(flood(&mut r), Some((Flood::EmptyFrames, Some(1))));
  }

  /// Envoy's codec decodes the end of the stream once all of the frame that ends it is read, its
  /// padding as well.
  #[test]
  fn a_request_ends_with_the_padding_of_its_last_frame() {
    for data in [&b"abcd"[..], b""] {
      let mut payload = vec![3];
      payload.extend(data);
      payload.extend([0; 3]);
      let input = frame(DATA, PADDED | END_STREAM, 1, &payload);
      let mut r = Raw::new();
      r.request(1, POST, false);
      r.events();
      r.send(&input[.. input.len() - 1]);
      let (body, ends) = data_of(&r.events());
      assert_eq!(body, data);
      assert!(!ends.contains(&true), "{ends:?}");
      r.send(&input[input.len() - 1 ..]);
      let (body, ends) = data_of(&r.events());
      assert_eq!(body, b"");
      assert_eq!(ends.last(), Some(&true));
      // All at once, it is one event.
      let mut r = Raw::new();
      r.request(1, POST, false);
      r.events();
      r.send(&input);
      assert!(matches!(
        &r.events()[..],
        [Http2Event::Data { data: d, end_stream: true, more: false, .. }] if d.to_vec() == data
      ));
    }
  }

  /// nghttp2 skips all of a `DATA` frame for a stream it has nothing of: its padding is not read,
  /// and Envoy's codec has no callback for it, to count it as empty or not.
  #[test]
  fn data_for_a_stream_long_gone_is_skipped_whole() {
    let mut r = Raw::new();
    r.request(3, POST, false);
    r.events();
    for payload in [&[][..], &[9, b'a']] {
      r.send(&frame(DATA, PADDED, 1, payload));
      assert!(r.out().is_empty());
      assert!(!r.server.is_closed());
    }
    // The empty frames before and after it are one after the other.
    r.send(&frame(DATA, 0, 3, &[]));
    r.send(&frame(DATA, 0, 1, b"abc"));
    assert_eq!(flood(&mut r), None);
    r.send(&frame(DATA, 0, 3, &[]));
    assert_eq!(flood(&mut r), Some((Flood::EmptyFrames, Some(3))));
  }

  #[test]
  fn priority_frames_are_a_flood_beyond_a_hundred_for_the_connection_and_each_open_stream() {
    let priority = |stream: u32| frame(PRIORITY, 0, stream, &[0, 0, 0, 0, 15]);
    let mut r = Raw::new();
    for _ in 0 .. 100 {
      r.send(&priority(1));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&priority(1));
    assert_eq!(flood(&mut r), Some((Flood::PriorityFrames, None)));
    assert_eq!(r.server.take_counts().inbound_priority_frames_flood, 1);

    // Each open stream allows a hundred more, and takes a hundred off the count as it closes.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.request(3, POST, false);
    for _ in 0 .. 300 {
      r.send(&priority(5));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&frame(RST_STREAM, 0, 3, &8u32.to_be_bytes()));
    r.send(&priority(5));
    assert_eq!(flood(&mut r), Some((Flood::PriorityFrames, None)));
    let mut r = Raw::new();
    r.request(1, POST, false);
    for _ in 0 .. 150 {
      r.send(&priority(5));
    }
    r.send(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()));
    for _ in 0 .. 50 {
      r.send(&priority(5));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&priority(5));
    assert_eq!(flood(&mut r), Some((Flood::PriorityFrames, None)));
  }

  #[test]
  fn window_updates_are_a_flood_beyond_what_the_streams_and_the_data_sent_allow() {
    let update = |stream: u32| frame(WINDOW_UPDATE, 0, stream, &1u32.to_be_bytes());
    let mut r = Raw::new();
    for _ in 0 .. 5 {
      r.send(&update(0));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&update(0));
    assert_eq!(flood(&mut r), Some((Flood::WindowUpdateFrames, None)));
    assert_eq!(r.server.take_counts().inbound_window_update_frames_flood, 1);

    // Each open stream allows two more, and takes two off the count as it closes.
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.request(3, POST, false);
    for _ in 0 .. 9 {
      r.send(&update(1));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&frame(RST_STREAM, 0, 3, &8u32.to_be_bytes()));
    // Seven came that count still, and seven are allowed.
    assert_eq!(flood(&mut r), None);
    r.send(&update(1));
    assert_eq!(flood(&mut r), Some((Flood::WindowUpdateFrames, Some(1))));

    // Each `DATA` frame that Envoy's codec would have written allows twenty more: a body in two
    // pieces is two frames to it, and so is a body and its end apart.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    r.server.encode_data(1, b"a", false);
    r.server.encode_data(1, b"b", false);
    r.server.encode_data(1, b"", true);
    r.out();
    for _ in 0 .. 5 + 2 * 10 * 3 {
      r.send(&update(0));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&update(0));
    assert_eq!(flood(&mut r), Some((Flood::WindowUpdateFrames, None)));

    // The limit is the configuration's.
    let mut r = Raw::with(&Http2Settings {
      max_window_updates_per_data_frame: 1,
      ..Default::default()
    });
    r.request(1, GET, true);
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    // A body that ends with its data is one frame, as it is to Envoy's codec.
    r.server.encode_data(1, b"a", true);
    r.out();
    for _ in 0 .. 7 {
      r.send(&update(0));
    }
    assert_eq!(flood(&mut r), None);
    r.send(&update(0));
    assert_eq!(flood(&mut r), Some((Flood::WindowUpdateFrames, None)));
  }

  /// nghttp2 writes nothing it has for the client once it ends the session but the `GOAWAY` and
  /// its own `SETTINGS`, and Envoy's codec wrote nothing while it read.
  #[test]
  fn a_connection_error_drops_what_the_read_had_for_the_client() {
    let mut r = Raw::with(&Http2Settings {
      initial_stream_window_size: 100,
      initial_connection_window_size: 65_535,
      ..Default::default()
    });
    let request = r.headers(1, POST, false);
    r.send(
      &[
        &request[..],
        &frame(PING, 0, 0, &[0; 8]),
        // Over the stream's window, which nghttp2 resets the stream for.
        &frame(DATA, 0, 1, &[b'a'; 101]),
        &frame(DATA, 0, 0, b"a"),
      ]
      .concat(),
    );
    let kinds: Vec<u8> = r.out().iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [GOAWAY]);
    assert_eq!(r.server.take_counts().tx_reset, 0);

    let mut s = Http2Server::new(&Http2Settings::default());
    s.dispatch(&[PREFACE, &frame(PING, 0, 0, &[0; 8])[..]].concat(), false);
    let kinds: Vec<u8> = frames(&s.take_output()).iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [SETTINGS, GOAWAY]);
  }

  /// nghttp2 ends the session for `DATA` on a stream whose request ended and that waits for its
  /// response, and hands a `HEADERS` on it to Envoy's codec as an invalid frame.
  #[test]
  fn data_or_headers_on_a_half_closed_stream_end_the_connection() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.events();
    r.send(&frame(DATA, 0, 1, b"a"));
    let out = r.out();
    assert_eq!(goaway(&out), Some(STREAM_CLOSED));
    assert_eq!(rst(&out, 1), None);
    assert_eq!(r.events(), [Http2Event::Error { protocol: true }]);
    assert!(r.server.is_closed());

    let mut r = Raw::new();
    r.request(1, GET, true);
    r.events();
    let trailers = r.headers(1, &[("x-t", "1")], true);
    r.send(&trailers);
    assert!(r.out().is_empty());
    assert_eq!(r.events(), [Http2Event::Invalid { stream: Some(1) }]);
    assert!(r.server.is_closed());
  }

  #[test]
  fn data_of_a_stream_gone_is_dropped_and_its_window_given_back() {
    let mut r = Raw::small();
    r.request(1, POST, false);
    r.events();
    r.server.reset(1);
    r.out();
    for _ in 0 .. 3 {
      r.send(&frame(DATA, 0, 1, &[b'a'; 16_000]));
    }
    assert!(r.events().is_empty());
    assert_eq!(window_updates(&r.out(), 0), 48_000);
  }

  /// Envoy's codec decodes the data of a frame once all of the frame is in, padding and all, as
  /// nghttp2 tells it the padding then: what comes of it before is passed on as having more.
  #[test]
  fn the_data_of_a_frame_is_over_once_its_padding_is_in() {
    let data = |d: &[u8], more| Http2Event::Data {
      stream: 1,
      data: d.to_vec().into(),
      end_stream: false,
      more,
    };
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.events();
    let padded = frame(DATA, PADDED, 1, &[2, b'a', b'b', 0, 0]);
    r.send(&padded[.. padded.len() - 1]);
    assert_eq!(r.events(), [data(b"ab", true)]);
    r.send(&padded[padded.len() - 1 ..]);
    assert_eq!(r.events(), [data(b"", false)]);
    let empty = frame(DATA, PADDED, 1, &[1, 0]);
    r.send(&empty[.. empty.len() - 1]);
    assert_eq!(r.events(), []);
    r.send(&empty[empty.len() - 1 ..]);
    assert_eq!(r.events(), [data(b"", false)]);
  }

  #[test]
  fn a_data_frame_of_no_data_is_body_too() {
    let empty = |end_stream: bool| Http2Event::Data {
      stream: 1,
      data: Body::default(),
      end_stream,
      more: false,
    };
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.events();
    r.send(&frame(DATA, 0, 1, b""));
    assert_eq!(r.events(), [empty(false)]);
    r.send(&frame(DATA, 0, 1, b"ab"));
    assert_eq!(data_of(&r.events()).0, b"ab");
    // With only padding in it too.
    r.send(&frame(DATA, PADDED, 1, &[2, 0, 0]));
    assert_eq!(r.events(), [empty(false)]);
    r.send(&frame(DATA, END_STREAM, 1, b""));
    assert_eq!(r.events(), [empty(true)]);
  }

  #[test]
  fn content_length_must_match_the_data() {
    let cl = |n: &'static str| {
      let mut h = POST.to_vec();
      h.push(("content-length", n));
      h
    };
    // More than it says.
    let mut r = Raw::new();
    r.request(1, &cl("3"), false);
    r.events();
    r.send(&frame(DATA, 0, 1, b"ab"));
    r.send(&frame(DATA, 0, 1, b"cd"));
    assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
    let events = r.events();
    assert_eq!(data_of(&events).0, b"ab");
    assert_eq!(
      events.last(),
      Some(&Http2Event::Reset {
        stream: 1,
        remote: false
      })
    );
    // More than it says, but only once the bytes past it come: a frame's length is not looked
    // at, and what came of the frame waits for the rest of it.
    let mut r = Raw::new();
    r.request(1, &cl("2"), false);
    r.events();
    let three = frame(DATA, 0, 1, b"abc");
    r.send(&three[.. three.len() - 1]);
    assert_eq!(rst(&r.out(), 1), None);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Data { more: true, .. }]
    ));
    r.send(&three[three.len() - 1 ..]);
    assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
    assert_eq!(
      r.events(),
      [Http2Event::Reset {
        stream: 1,
        remote: false
      }]
    );
    // Less than it says.
    let mut r = Raw::new();
    r.request(1, &cl("3"), false);
    r.events();
    r.send(&frame(DATA, END_STREAM, 1, b"ab"));
    assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
    assert_eq!(
      r.events(),
      [Http2Event::Reset {
        stream: 1,
        remote: false
      }]
    );
    // None at all.
    let mut r = lenient();
    r.request(1, &cl("3"), true);
    assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
    assert_eq!(r.events(), refused(1, true, MESSAGE, false));
    // Trailers before all of it.
    let mut r = lenient();
    r.request(1, &cl("3"), false);
    r.send(&frame(DATA, 0, 1, b"ab"));
    r.events();
    r.request(1, &[("x-t", "1")], true);
    assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
    assert_eq!(r.events(), refused(1, false, MESSAGE, false));
    // Two, which nghttp2 takes neither the same nor different.
    for second in ["3", "4"] {
      let mut h = cl("3");
      h.push(("content-length", second));
      let mut r = lenient();
      r.request(1, &h, false);
      assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
      assert_eq!(r.events(), refused(1, true, FIELD, false));
    }
    // Not a number.
    for bad in ["x", "", "+3", "3,3", "99999999999999999999"] {
      let mut r = lenient();
      r.request(1, &cl(bad), false);
      assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR), "{bad}");
      assert_eq!(r.events(), refused(1, true, FIELD, false), "{bad}");
    }
    // The trailers' own, of a request that had none.
    for (length, ok) in [("2", true), ("3", false)] {
      let mut r = lenient();
      r.request(1, POST, false);
      r.send(&frame(DATA, 0, 1, b"ab"));
      r.events();
      r.request(1, &[("content-length", length)], true);
      assert_eq!(rst(&r.out(), 1).is_none(), ok, "{length}");
      if !ok {
        assert_eq!(r.events(), refused(1, false, MESSAGE, false));
      }
    }
    // A second in the trailers.
    let mut r = lenient();
    r.request(1, &cl("2"), false);
    r.send(&frame(DATA, 0, 1, b"ab"));
    r.events();
    r.request(1, &[("content-length", "2")], true);
    assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR));
    assert_eq!(r.events(), refused(1, false, FIELD, false));
    // All of it.
    let mut r = Raw::new();
    r.request(1, &cl("3"), false);
    r.send(&frame(DATA, 0, 1, b"ab"));
    r.send(&frame(DATA, END_STREAM, 1, b"c"));
    assert_eq!(rst(&r.out(), 1), None);
    assert_eq!(data_of(&r.events()).0, b"abc");
  }

  #[test]
  fn a_request_that_is_not_http_ends_its_connection_or_its_stream() {
    let cases: &[(&[(&str, &str)], &str)] = &[
      (
        &[(":scheme", "http"), (":authority", "h"), (":path", "/")],
        MESSAGE,
      ),
      (
        &[(":method", "GET"), (":authority", "h"), (":path", "/")],
        MESSAGE,
      ),
      (
        &[(":method", "GET"), (":scheme", "http"), (":authority", "h")],
        MESSAGE,
      ),
      (
        &[(":method", "GET"), (":scheme", "http"), (":path", "/")],
        MESSAGE,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "a"),
        ],
        MESSAGE,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "HTTPS"),
          (":authority", "h"),
          (":path", "*"),
        ],
        MESSAGE,
      ),
      (
        &[
          (":method", "CONNECT"),
          (":authority", "h:1"),
          (":path", "/"),
        ],
        MESSAGE,
      ),
      (
        &[
          (":method", "CONNECT"),
          (":scheme", "http"),
          (":authority", "h:1"),
        ],
        MESSAGE,
      ),
      (&[(":method", "CONNECT")], MESSAGE),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", ""),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", ""),
          (":path", "/"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          (":status", "200"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          (":method", "GET"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          ("a", "b"),
          (":path", "/"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("A", "b"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("a b", "c"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("connection", "close"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("upgrade", "x"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("te", "gzip"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("a", "b\nc"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("host", "h"),
          ("host", "h"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
          ("host", "a@h"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/a b"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "ht tp"),
          (":authority", "h"),
          (":path", "/"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "a/b"),
          (":path", "/"),
        ],
        FIELD,
      ),
      (
        &[
          (":method", "G T"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
        ],
        FIELD,
      ),
      // No peer is told that `:protocol` is taken.
      (
        &[
          (":method", "CONNECT"),
          (":protocol", "websocket"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/"),
        ],
        FIELD,
      ),
    ];
    for (i, (case, details)) in cases.iter().enumerate() {
      // Its connection, of which the peer is told nothing: Envoy's codec writes no `GOAWAY`.
      let mut r = Raw::new();
      r.request(1, case, true);
      assert!(r.out().is_empty(), "case {i}");
      assert_eq!(
        r.events(),
        [
          Http2Event::Details {
            stream: 1,
            new: true,
            details: Some(details)
          },
          Http2Event::Error { protocol: true },
        ],
        "case {i}"
      );
      assert!(r.server.is_closed(), "case {i}");
      assert_eq!(r.server.take_counts().rx_messaging_error, 1, "case {i}");
      // Its stream, if the configuration says so, and the connection goes on.
      let mut r = lenient();
      r.request(1, case, true);
      assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR), "case {i}");
      assert_eq!(r.events(), refused(1, true, details, false), "case {i}");
      assert_eq!(r.server.take_counts().rx_messaging_error, 1, "case {i}");
      r.request(3, GET, true);
      assert!(
        matches!(r.events()[..], [Http2Event::Headers { stream: 3, .. }]),
        "case {i}"
      );
    }
  }

  #[test]
  fn a_request_is_taken_as_nghttp2_takes_one() {
    let cases: &[&[(&str, &str)]] = &[
      &[
        (":method", "get"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/"),
      ],
      &[
        (":method", "GET"),
        (":scheme", "ftp"),
        (":authority", "h"),
        (":path", "a"),
      ],
      &[
        (":method", "OPTIONS"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "*"),
      ],
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/a#b\u{e9}"),
      ],
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/"),
        ("te", "Trailers"),
      ],
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/"),
        ("a", " b\tc\u{e9} "),
      ],
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/"),
        ("a", ""),
      ],
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        ("host", "h"),
      ],
      &[
        (":method", "POST"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/"),
        ("content-length", "0"),
      ],
      // A `CONNECT` is held to no `content-length`.
      &[
        (":method", "CONNECT"),
        (":authority", "h:1"),
        ("content-length", "3"),
      ],
    ];
    for (i, case) in cases.iter().enumerate() {
      let mut r = Raw::new();
      r.request(1, case, true);
      assert!(
        matches!(r.events()[..], [Http2Event::Headers { stream: 1, .. }]),
        "case {i}"
      );
    }
  }

  #[test]
  fn what_a_block_is_refused_for_first_is_what_ends_it() {
    let settings = Http2Settings {
      max_headers_count: 5,
      ..Default::default()
    };
    // A header too many, then a field that is not HTTP: the stream's own error.
    let mut r = Raw::with(&settings);
    let mut h = GET.to_vec();
    h.extend([("a", "1"), ("b", "2"), ("C", "3")]);
    r.request(1, &h, true);
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
    assert_eq!(r.events(), refused(1, true, "http2.too_many_headers", true));
    // The field first: the connection's.
    let mut r = Raw::with(&settings);
    let mut h = GET.to_vec();
    h.extend([("C", "3"), ("a", "1"), ("b", "2")]);
    r.request(1, &h, true);
    assert!(r.out().is_empty());
    assert!(r.server.is_closed());
    // A header too many of a request that is none: the header's.
    let mut r = Raw::with(&settings);
    r.request(
      1,
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "h"),
        ("a", "1"),
        ("b", "2"),
        ("c", "3"),
      ],
      true,
    );
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
  }

  #[test]
  fn requests_come_up_with_their_pseudo_headers_first_in_the_order_they_came() {
    let mut r = Raw::new();
    r.request(
      1,
      &[
        (":path", "/a?b#frag"),
        (":authority", "h"),
        (":scheme", "https"),
        (":method", "GET"),
        ("cookie", "a=1"),
        ("x", "1"),
        ("cookie", "b=2"),
        ("te", "trailers"),
      ],
      true,
    );
    let events = r.events();
    let [Http2Event::Headers {
      headers,
      end_stream: true,
      ..
    }] = &events[..]
    else {
      panic!("{events:?}");
    };
    let got: Vec<(String, String)> = headers
      .iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into(),
          String::from_utf8_lossy(v).into(),
        )
      })
      .collect();
    let want: Vec<(String, String)> = [
      (":path", "/a?b#frag"),
      (":authority", "h"),
      (":scheme", "https"),
      (":method", "GET"),
      ("x", "1"),
      ("te", "trailers"),
      ("cookie", "a=1; b=2"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(got, want);
  }

  #[test]
  fn host_stands_in_for_a_missing_authority() {
    let mut r = Raw::new();
    r.request(
      1,
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        ("host", "h:8"),
      ],
      true,
    );
    let events = r.events();
    let [Http2Event::Headers { headers, .. }] = &events[..] else {
      panic!("{events:?}");
    };
    assert_eq!(headers.get(b":authority"), Some(&b"h:8"[..]));
    assert_eq!(headers.get(b"host"), None);
  }

  #[test]
  fn connect_and_extended_connect_come_up_as_envoy_has_them() {
    let mut r = Raw::with(&Http2Settings {
      allow_connect: true,
      ..Default::default()
    });
    r.request(1, &[(":method", "CONNECT"), (":authority", "h:443")], false);
    r.request(
      3,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/ws"),
      ],
      false,
    );
    r.request(
      5,
      &[
        (":method", "CONNECT"),
        (":protocol", "bytestream"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/"),
      ],
      false,
    );
    let pairs = |h: &HeaderMap| -> Vec<(String, String)> {
      h.iter()
        .map(|(k, v)| {
          (
            String::from_utf8_lossy(k).into(),
            String::from_utf8_lossy(v).into(),
          )
        })
        .collect()
    };
    let events = r.events();
    let heads: Vec<_> = events
      .iter()
      .filter_map(|e| match e {
        Http2Event::Headers { headers, .. } => Some(pairs(headers)),
        _ => None,
      })
      .collect();
    let s = |v: &[(&str, &str)]| -> Vec<(String, String)> {
      v.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
    };
    assert_eq!(
      heads,
      [
        s(&[(":method", "CONNECT"), (":authority", "h:443")]),
        s(&[
          (":method", "GET"),
          (":scheme", "http"),
          (":authority", "h"),
          (":path", "/ws"),
          ("upgrade", "websocket"),
          ("connection", "upgrade")
        ]),
        s(&[
          (":method", "CONNECT"),
          (":protocol", "bytestream"),
          (":scheme", "http"),
          (":authority", "h")
        ]),
      ]
    );
  }

  #[test]
  fn header_blocks_go_on_in_continuation_frames() {
    let mut r = Raw::new();
    let block = r.block(GET);
    let (a, b) = block.split_at(block.len() / 2);
    r.send(&frame(HEADERS, END_STREAM, 1, a));
    // The stream is the connection manager's from its first frame.
    assert_eq!(r.events(), [Http2Event::Begin { stream: 1 }]);
    r.send(&frame(CONTINUATION, END_HEADERS, 1, b));
    assert!(matches!(
      r.events()[..],
      [Http2Event::Headers {
        stream: 1,
        end_stream: true,
        ..
      }]
    ));
    // A field goes on from one frame to the next, wherever the frames part.
    let mut h = POST.to_vec();
    h.extend([
      ("x-a", "one"),
      ("cookie", "a=b"),
      ("x-b", "two"),
      ("cookie", "c=d"),
    ]);
    let whole = {
      let mut r = Raw::new();
      r.request(1, &h, false);
      r.events()
    };
    let mut r = Raw::new();
    let block = r.block(&h);
    for cut in 1 .. block.len() {
      let mut r = Raw::new();
      let mut frames = Vec::new();
      for (i, piece) in block.chunks(cut).enumerate() {
        let last = (i + 1) * cut >= block.len();
        frames.extend(frame(
          if i == 0 { HEADERS } else { CONTINUATION },
          if last { END_HEADERS } else { 0 },
          1,
          piece,
        ));
      }
      r.send(&frames);
      let mut events = r.events();
      assert_eq!(events.remove(0), Http2Event::Begin { stream: 1 }, "{cut}");
      assert_eq!(events, whole, "{cut}");
    }
    // Any other frame in between ends the connection.
    let mut r = Raw::new();
    let block = r.block(GET);
    r.send(&frame(HEADERS, END_STREAM, 1, &block[.. 2]));
    r.send(&frame(PING, 0, 0, &[0; 8]));
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    // As does a continuation of another stream, or of none.
    let mut r = Raw::new();
    r.send(&frame(HEADERS, END_STREAM, 1, &block[.. 2]));
    r.send(&frame(CONTINUATION, END_HEADERS, 3, &block[2 ..]));
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    let mut r = Raw::new();
    r.send(&frame(CONTINUATION, END_HEADERS, 1, &block));
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
  }

  #[test]
  fn headers_with_padding_and_priority_are_read() {
    let mut r = Raw::new();
    let block = r.block(GET);
    let mut p = vec![2u8, 0, 0, 0, 0, 16];
    p.extend_from_slice(&block);
    p.extend_from_slice(&[0, 0]);
    r.send(&frame(
      HEADERS,
      END_HEADERS | END_STREAM | PADDED | PRIORITY_FLAG,
      1,
      &p,
    ));
    assert!(matches!(
      r.events()[..],
      [Http2Event::Headers { stream: 1, .. }]
    ));
    // A stream that depends on itself is an error.
    let mut r = Raw::new();
    let block = r.block(GET);
    let mut p = vec![0u8, 0, 0, 1, 16];
    p.extend_from_slice(&block);
    r.send(&frame(HEADERS, END_HEADERS | PRIORITY_FLAG, 1, &p));
    assert!(ended_invalid(&mut r, None));
    // One too short for its priority is of a wrong size, and for its pad length too it breaks
    // the protocol.
    for (flags, code) in [
      (PRIORITY_FLAG, FRAME_SIZE_ERROR),
      (PRIORITY_FLAG | PADDED, PROTOCOL_ERROR),
    ] {
      let mut r = Raw::new();
      r.send(&frame(HEADERS, END_HEADERS | flags, 1, &[0; 4]));
      assert_eq!(goaway(&r.out()), Some(code));
    }
    // A pad length is looked at as soon as it comes, and the rest of the frame need not: a frame
    // too short for what comes before its block, or whose padding leaves no room for it, breaks
    // the protocol at its pad length.
    for payload in [&[0u8; 4][..], &[2, 0, 0, 0, 0, 16, 0x82][..]] {
      let input = frame(HEADERS, END_HEADERS | PRIORITY_FLAG | PADDED, 1, payload);
      let mut r = Raw::new();
      r.send(&input[.. 9]);
      r.send(&[]);
      assert_eq!(goaway(&r.out()), None);
      r.send(&input[9 .. 10]);
      assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    }
  }

  #[test]
  fn bad_header_blocks_and_stream_ids_end_the_connection() {
    let mut r = Raw::new();
    r.send(&frame(HEADERS, END_HEADERS, 1, &[0xff, 0xff, 0xff, 0xff]));
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
    // nghttp2 has no `GOAWAY` for a stream that is not the peer's to open, nor for a promise.
    let mut r = Raw::new();
    r.request(2, GET, true);
    assert!(ended_invalid(&mut r, None));
    let mut r = Raw::new();
    r.request(0, GET, true);
    assert!(ended_invalid(&mut r, None));
    let mut r = Raw::new();
    r.send(&frame(PUSH_PROMISE, END_HEADERS, 1, &[0, 0, 0, 2]));
    assert!(ended_invalid(&mut r, None));
    let mut r = Raw::new();
    r.request(1, GET, false);
    r.send(&frame(PUSH_PROMISE, END_HEADERS, 1, &[0, 0, 0, 2]));
    assert!(ended_invalid(&mut r, Some(1)));
    // A promise is read up to its promised stream id, its pad length first.
    let mut promise = frame(PUSH_PROMISE, PADDED, 1, &[2, 0, 0, 0, 2, 0x82, 0, 0]);
    let mut r = Raw::new();
    r.send(&promise[.. 9 + 4]);
    assert!(!r.server.is_closed());
    r.send(&promise[9 + 4 .. 9 + 5]);
    assert!(ended_invalid(&mut r, None));
    // One whose pad length leaves no room for the promised stream id breaks the protocol, at
    // once; one too short for even its pad length, at its head.
    promise[9] = 4;
    let mut r = Raw::new();
    r.send(&promise[.. 9 + 1]);
    assert_eq!(goaway(&r.out()), Some(PROTOCOL_ERROR));
    for len in [0, 3] {
      let mut r = Raw::new();
      r.send(&frame(PUSH_PROMISE, PADDED, 1, &vec![0; len])[.. 9]);
      assert_eq!(goaway(&r.out()), (len == 0).then_some(PROTOCOL_ERROR));
    }
  }

  #[test]
  fn cookies_over_their_runtime_limit_reset_their_stream() {
    use crate::runtime::tests::{with_values, Value};
    let limit = [(super::super::MAX_COOKIES_SIZE_IN_KB, Value::Int(1))];
    // The cookies joined with `; `: 1022, 1024 and 1026 bytes.
    for (sizes, ok) in [
      (&[506, 507][..], true),
      (&[507, 508], true),
      (&[508, 509], false),
    ] {
      let mut r = with_values(&limit, || Raw::with(&Http2Settings::default()));
      let cookies: Vec<String> = sizes
        .iter()
        .enumerate()
        .map(|(i, n)| format!("c{i}={}", "v".repeat(*n)))
        .collect();
      let mut h = GET.to_vec();
      h.extend(cookies.iter().map(|c| ("cookie", c.as_str())));
      r.request(1, &h, true);
      assert_eq!(
        rst(&r.out(), 1),
        (!ok).then_some(INTERNAL_ERROR),
        "{sizes:?}"
      );
      let events = r.events();
      if ok {
        assert!(matches!(events[..], [Http2Event::Headers { .. }]));
        continue;
      }
      assert_eq!(
        events,
        refused(1, true, "http2.cookies_total_bytes_too_large", true)
      );
      assert_eq!(r.server.take_counts().cookies_total_bytes_too_large, 1);
    }
    // Without the key, there is no limit but that of the headers.
    let mut r = Raw::with(&Http2Settings::default());
    let big = format!("c={}", "v".repeat(5000));
    let mut h = GET.to_vec();
    h.push(("cookie", &big));
    r.request(1, &h, true);
    assert!(matches!(r.events()[..], [Http2Event::Headers { .. }]));
  }

  #[test]
  fn headers_over_a_limit_reset_their_stream() {
    let settings = Http2Settings {
      max_header_list_size: 1000,
      max_headers_count: 6,
      ..Default::default()
    };
    // The bytes of the names and the values: `GET`'s are 43.
    let own = GET.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
    for (extra, ok) in [(1000, true), (1001, false)] {
      let mut r = Raw::with(&settings);
      let big = "a".repeat(extra - own - 1);
      let mut h = GET.to_vec();
      h.push(("x", &big));
      r.request(1, &h, true);
      assert_eq!(rst(&r.out(), 1), (!ok).then_some(INTERNAL_ERROR), "{extra}");
      let events = r.events();
      if ok {
        assert!(matches!(events[..], [Http2Event::Headers { .. }]));
        continue;
      }
      assert_eq!(
        events,
        refused(1, true, "http2.header_list_size_too_large", true)
      );
      assert_eq!(r.server.take_counts().header_list_size_too_large, 1);
      // The connection goes on.
      r.request(3, GET, true);
      assert!(matches!(r.events()[..], [Http2Event::Headers { .. }]));
    }
    // How many there are, the pseudo-headers too.
    for (extra, ok) in [(2, true), (3, false)] {
      let mut r = Raw::with(&settings);
      let mut h = GET.to_vec();
      h.extend([("a", "1"), ("b", "2"), ("c", "3")].iter().take(extra));
      r.request(1, &h, true);
      assert_eq!(rst(&r.out(), 1), (!ok).then_some(INTERNAL_ERROR), "{extra}");
      if !ok {
        assert_eq!(r.events(), refused(1, true, "http2.too_many_headers", true));
        assert_eq!(r.server.take_counts().header_overflow, 1);
      }
    }
    // A cookie counts though it joins the others, for its value alone, and one of a header
    // Envoy keeps a single value of counts once.
    for (pairs, ok) in [
      (&[("cookie", "a"), ("cookie", "b")][..], true),
      (
        &[("cookie", "a"), ("cookie", "b"), ("cookie", "c")][..],
        false,
      ),
      (
        &[
          ("accept", "a"),
          ("accept", "b"),
          ("accept", "c"),
          ("x", "1"),
        ][..],
        true,
      ),
      (&[("x", "a"), ("x", "b"), ("x", "c")][..], false),
    ] {
      let mut r = Raw::with(&settings);
      let mut h = GET.to_vec();
      h.extend(pairs);
      r.request(1, &h, true);
      assert_eq!(
        rst(&r.out(), 1),
        (!ok).then_some(INTERNAL_ERROR),
        "{pairs:?}"
      );
    }
    let mut r = Raw::with(&settings);
    let big = "a".repeat(1000 - own);
    let mut h = GET.to_vec();
    h.push(("cookie", &big));
    r.request(1, &h, true);
    assert_eq!(rst(&r.out(), 1), None);
    // A `host` beside `:authority` is dropped, and counts.
    let mut r = Raw::with(&settings);
    let mut h = GET.to_vec();
    h.extend([("host", "other"), ("a", "1")]);
    r.request(1, &h, true);
    let events = r.events();
    let [Http2Event::Headers { headers, .. }] = &events[..] else {
      panic!("{events:?}");
    };
    assert_eq!(headers.get(b":authority"), Some(&b"h"[..]));
    assert_eq!(headers.get(b"host"), None);
    let mut h = GET.to_vec();
    h.extend([("host", "other"), ("a", "1"), ("b", "2")]);
    r.request(3, &h, true);
    assert_eq!(rst(&r.out(), 3), Some(INTERNAL_ERROR));
    // Trailers have the limits to themselves, but for the request's cookies.
    for (request, trailers, ok) in [
      (&[][..], 6, true),
      (&[][..], 7, false),
      (&[("cookie", "a")][..], 5, false),
    ] {
      let mut r = Raw::with(&settings);
      let mut h = POST.to_vec();
      h.extend(request);
      r.request(1, &h, false);
      r.events();
      let names = ["a", "b", "c", "d", "e", "f"];
      let mut t: Vec<(&str, &str)> = names.iter().take(trailers).map(|n| (*n, "1")).collect();
      if trailers > names.len() || !request.is_empty() {
        t.push(("cookie", "z"));
      }
      r.request(1, &t, true);
      assert_eq!(
        rst(&r.out(), 1),
        (!ok).then_some(INTERNAL_ERROR),
        "{trailers}"
      );
      if !ok {
        assert_eq!(
          r.events(),
          refused(1, false, "http2.too_many_headers", true)
        );
      }
    }
  }

  #[test]
  fn a_name_with_an_underscore_is_dropped_or_ends_its_stream_if_the_configuration_says_so() {
    let with = |underscores| {
      Raw::with(&Http2Settings {
        underscores,
        ..Default::default()
      })
    };
    let mut h = GET.to_vec();
    h.extend([("x_a", "1"), ("x-b", "2"), ("x_c", "3")]);
    let trailers = [("t_a", "1"), ("t-b", "2")];
    // Allowed.
    let mut r = with(UnderscoreAction::Allow);
    r.request(1, &h, true);
    let events = r.events();
    let [Http2Event::Headers { headers, .. }] = &events[..] else {
      panic!("{events:?}");
    };
    assert_eq!(headers.get(b"x_a"), Some(&b"1"[..]));
    // Dropped, of which the stream keeps the details.
    let mut r = with(UnderscoreAction::Drop);
    r.request(1, &h, false);
    let events = r.events();
    let [Http2Event::Headers { headers, .. }, details] = &events[..] else {
      panic!("{events:?}");
    };
    assert_eq!(headers.get(b"x_a"), None);
    assert_eq!(headers.get(b"x_c"), None);
    assert_eq!(headers.get(b"x-b"), Some(&b"2"[..]));
    assert_eq!(
      *details,
      Http2Event::Details {
        stream: 1,
        new: false,
        details: Some(UNDERSCORE)
      }
    );
    assert_eq!(r.server.take_counts().dropped_headers_with_underscores, 2);
    r.request(1, &trailers, true);
    assert_eq!(
      r.events(),
      [
        Http2Event::Details {
          stream: 1,
          new: false,
          details: Some(UNDERSCORE)
        },
        Http2Event::Trailers {
          stream: 1,
          trailers: map(&[("t-b", "2")])
        },
      ]
    );
    assert_eq!(r.server.take_counts().dropped_headers_with_underscores, 1);
    // One that is dropped counts toward no limit.
    let mut r = Raw::with(&Http2Settings {
      underscores: UnderscoreAction::Drop,
      max_headers_count: 5,
      ..Default::default()
    });
    r.request(1, &h, true);
    assert_eq!(rst(&r.out(), 1), None);
    // The stream ends.
    let mut r = with(UnderscoreAction::Reject);
    r.request(1, &h, true);
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
    assert_eq!(r.events(), refused(1, true, UNDERSCORE, true));
    assert_eq!(
      r.server
        .take_counts()
        .requests_rejected_with_underscores_in_headers,
      1
    );
    r.request(3, POST, false);
    r.events();
    r.request(3, &trailers, true);
    assert_eq!(rst(&r.out(), 3), Some(INTERNAL_ERROR));
    assert_eq!(r.events(), refused(3, false, UNDERSCORE, true));
  }

  #[test]
  fn a_name_or_a_value_longer_than_nghttp2_takes_ends_the_connection() {
    let settings = Http2Settings {
      max_header_list_size: 1 << 20,
      ..Default::default()
    };
    let sized = |settings: &Http2Settings, n: usize| {
      let mut r = Raw::with(settings);
      // Of a byte that Huffman coding makes longer: it is the bytes in the block that count.
      let big = "~".repeat(n);
      let mut h = GET.to_vec();
      h.push(("x", &big));
      let block = r.block(&h);
      assert!(block.len() > n);
      let mut frames = Vec::new();
      for (i, piece) in block.chunks(16_384).enumerate() {
        let last = (i + 1) * 16_384 >= block.len();
        frames.extend(frame(
          if i == 0 { HEADERS } else { CONTINUATION },
          if last { END_HEADERS } else { 0 } | if i == 0 { END_STREAM } else { 0 },
          1,
          piece,
        ));
      }
      r.send(&frames);
      r
    };
    let value = |n: usize| sized(&settings, n);
    // `max_header_field_size_kb` is how long it may be.
    let larger = Http2Settings {
      max_header_field: 128 * 1024,
      ..settings.clone()
    };
    assert_eq!(goaway(&sized(&larger, 131_072).out()), None);
    assert_eq!(
      goaway(&sized(&larger, 131_073).out()),
      Some(COMPRESSION_ERROR)
    );
    let mut r = value(65_536);
    assert_eq!(goaway(&r.out()), None);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Begin { stream: 1 }, Http2Event::Headers { .. }]
    ));
    // The stream is the connection manager's, with none of its headers.
    let mut r = value(65_537);
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
    assert_eq!(
      r.events(),
      [
        Http2Event::Begin { stream: 1 },
        Http2Event::Error { protocol: true }
      ]
    );
    // In one frame, the stream begins with what is said of it.
    let mut r = Raw::new();
    let mut block = r.block(GET);
    block.extend([0x00, 0x01, b'x', 0x7f, 0x82, 0xfe, 0x03]);
    r.send(&frame(HEADERS, END_STREAM | END_HEADERS, 1, &block));
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
    assert_eq!(
      r.events(),
      [
        Http2Event::Details {
          stream: 1,
          new: true,
          details: None
        },
        Http2Event::Error { protocol: true }
      ]
    );
  }

  #[test]
  fn a_stream_begins_with_the_head_of_its_first_frame() {
    // With no more than the head.
    let mut r = Raw::new();
    let block = r.block(GET);
    let bytes = frame(HEADERS, END_STREAM | END_HEADERS, 1, &block);
    r.send(&bytes[.. 9]);
    assert_eq!(r.events(), [Http2Event::Begin { stream: 1 }]);
    // It can be answered, after which the rest of its block is read for the table alone.
    r.server
      .encode_headers(1, &map(&[(":status", "408")]), true);
    assert_eq!(rst(&r.out(), 1), Some(NO_ERROR));
    r.send(&bytes[9 ..]);
    assert!(r.events().is_empty());
    r.request(3, GET, true);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Headers { stream: 3, .. }]
    ));
    // A pad length and a priority come before the stream begins.
    let mut r = Raw::new();
    let block = r.block(GET);
    let mut payload = vec![0, 0, 0, 0, 0, 16];
    payload.extend_from_slice(&block);
    let bytes = frame(
      HEADERS,
      END_STREAM | END_HEADERS | PADDED | PRIORITY_FLAG,
      1,
      &payload,
    );
    for at in 9 .. 15 {
      let mut r = Raw::new();
      r.send(&bytes[.. at]);
      assert!(r.events().is_empty(), "{at}");
      r.send(&bytes[at .. 15]);
      assert_eq!(r.events(), [Http2Event::Begin { stream: 1 }], "{at}");
      r.send(&bytes[15 ..]);
      assert!(
        matches!(r.events()[..], [Http2Event::Headers { .. }]),
        "{at}"
      );
    }
    // A stream the connection takes no more of is refused at its head, and its block read.
    let mut r = Raw::with(&Http2Settings {
      max_concurrent_streams: 1,
      ..Default::default()
    });
    r.request(1, POST, false);
    r.events();
    let block = r.block(GET);
    let bytes = frame(HEADERS, END_STREAM, 3, &block);
    r.send(&bytes[.. 9]);
    assert_eq!(rst(&r.out(), 3), Some(REFUSED_STREAM));
    r.send(&bytes[9 ..]);
    r.send(&frame(CONTINUATION, END_HEADERS, 3, &[]));
    assert!(r.events().is_empty());
    assert!(r.out().is_empty());
  }

  #[test]
  fn a_field_a_block_is_refused_for_ends_it_before_the_rest_comes() {
    let settings = Http2Settings {
      max_headers_count: 5,
      ..Default::default()
    };
    // One header too many resets the stream at once, and the rest is read for the table.
    let mut r = Raw::with(&settings);
    let mut h = GET.to_vec();
    h.extend([("a", "1"), ("b", "2")]);
    let block = r.block(&h);
    r.send(&frame(HEADERS, END_STREAM, 1, &block));
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
    assert_eq!(
      r.events(),
      [
        Http2Event::Begin { stream: 1 },
        Http2Event::Details {
          stream: 1,
          new: false,
          details: Some("http2.too_many_headers")
        },
        Http2Event::Reset {
          stream: 1,
          remote: true
        },
      ]
    );
    let more = r.block(&[("X-Not-Looked-At", "1"), ("c", "3")]);
    r.send(&frame(CONTINUATION, END_HEADERS, 1, &more));
    assert!(r.events().is_empty());
    assert!(r.out().is_empty());
    r.request(3, GET, true);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Headers { stream: 3, .. }]
    ));
    // A field that is not HTTP ends the connection at once.
    let mut r = Raw::new();
    let mut h = GET.to_vec();
    h.push(("X-Upper", "1"));
    let block = r.block(&h);
    r.send(&frame(HEADERS, END_STREAM, 1, &block));
    assert!(r.server.is_closed());
    assert!(r.out().is_empty());
    assert_eq!(
      r.events(),
      [
        Http2Event::Begin { stream: 1 },
        Http2Event::Details {
          stream: 1,
          new: false,
          details: Some(FIELD)
        },
        Http2Event::Error { protocol: true },
      ]
    );
    // And of trailers.
    let mut r = Raw::with(&settings);
    r.request(1, POST, false);
    r.events();
    let block = r.block(&[
      ("a", "1"),
      ("b", "2"),
      ("c", "3"),
      ("d", "4"),
      ("e", "5"),
      ("f", "6"),
    ]);
    r.send(&frame(HEADERS, END_STREAM, 1, &block));
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
    assert_eq!(
      r.events(),
      refused(1, false, "http2.too_many_headers", true)
    );
    assert_eq!(r.server.take_counts().trailers, 1);
    // A block far longer than a request may be is read to its end.
    let mut r = Raw::with(&Http2Settings {
      max_header_list_size: 1000,
      ..Default::default()
    });
    let values: Vec<String> = (0 .. 400)
      .map(|i| format!("{i}{}", "a".repeat(900)))
      .collect();
    let mut h = GET.to_vec();
    h.extend(values.iter().map(|v| ("x", &v[..])));
    let block = r.block(&h);
    let mut frames = Vec::new();
    for (i, piece) in block.chunks(16_384).enumerate() {
      let last = (i + 1) * 16_384 >= block.len();
      frames.extend(frame(
        if i == 0 { HEADERS } else { CONTINUATION },
        if last { END_HEADERS } else { 0 } | if i == 0 { END_STREAM } else { 0 },
        1,
        piece,
      ));
    }
    assert!(block.len() > 100_000);
    r.send(&frames);
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
    assert!(!r.server.is_closed());
    r.events();
    r.request(3, GET, true);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Headers { stream: 3, .. }]
    ));
  }

  #[test]
  fn response_headers_are_not_huffman_coded_if_the_configuration_says_so() {
    let headers = map(&[
      (":status", "200"),
      ("x-custom", "a value that is shorter coded"),
    ]);
    let written = |plain_strings: bool| {
      let mut r = Raw::with(&Http2Settings {
        plain_strings,
        ..Default::default()
      });
      r.request(1, GET, true);
      r.events();
      r.out();
      r.server.encode_headers(1, &headers, true);
      r.server.take_output()
    };
    let has = |out: &[u8], s: &[u8]| out.windows(s.len()).any(|w| w == s);
    assert!(!has(&written(false), b"a value that is shorter coded"));
    assert!(has(&written(true), b"a value that is shorter coded"));
    assert!(has(&written(true), b"x-custom"));
  }

  #[test]
  fn the_table_response_headers_are_coded_with_is_no_larger_than_the_configuration_says() {
    let headers = map(&[(":status", "200"), ("x-custom", "some value")]);
    // The sizes of what two responses in a row take.
    let written = |hpack_table_size: u32, plain_strings: bool| {
      let mut r = Raw::with(&Http2Settings {
        hpack_table_size,
        plain_strings,
        ..Default::default()
      });
      // The client keeps no larger a table than the server's settings say.
      r.encoder.set_limit(hpack_table_size as usize);
      r.request(1, GET, true);
      r.request(3, GET, true);
      assert_eq!(r.events().len(), 2);
      r.out();
      [1, 3].map(|stream| {
        r.server.encode_headers(stream, &headers, true);
        r.server.take_output().len()
      })
    };
    // With a table, the second has the header's place in it.
    let [first, second] = written(4096, false);
    assert!(second < first);
    let [first, second] = written(65536, false);
    assert!(second < first);
    // With none, which the first says, it has the header again.
    let [first, second] = written(0, false);
    assert_eq!(first, second + 1);
    let [first, second] = written(30, false);
    assert_eq!(first, second + 1);
    // Envoy's nghttp2 gives the encoder that does no Huffman coding the usual table.
    let [first, second] = written(0, true);
    assert!(second < first);
  }

  /// While a block is open, nghttp2 looks at what a frame is before how long it is: anything but
  /// the block's `CONTINUATION` ends the connection with `PROTOCOL_ERROR`, however long.
  #[test]
  fn a_frame_in_a_block_is_a_continuation_before_it_is_too_long() {
    for (kind, stream, code) in [
      (DATA, 1, PROTOCOL_ERROR),
      (CONTINUATION, 3, PROTOCOL_ERROR),
      // RFC 9113 §4.2, which nghttp2 skips for a `CONTINUATION`.
      (CONTINUATION, 1, FRAME_SIZE_ERROR),
    ] {
      let mut r = Raw::new();
      let block = r.block(GET);
      let mut input = frame(HEADERS, END_STREAM, 1, &block);
      input.extend(&frame(kind, 0, stream, &[0; 16_385])[.. 9]);
      r.send(&input);
      assert_eq!(goaway(&r.out()), Some(code), "{kind} {stream}");
    }
  }

  /// nghttp2 is done with a block once the frame that ends it is, padding and all: a request
  /// whose padding has not all come is not one yet.
  #[test]
  fn a_block_is_over_with_the_frame_that_ends_it() {
    let mut r = Raw::new();
    let block = r.block(GET);
    let payload = [&[3][..], &block, &[0; 3]].concat();
    let input = frame(HEADERS, PADDED | END_HEADERS | END_STREAM, 1, &payload);
    r.send(&input[.. input.len() - 1]);
    assert!(matches!(r.events()[..], [Http2Event::Begin { .. }]));
    r.send(&input[input.len() - 1 ..]);
    assert!(matches!(r.events()[..], [Http2Event::Headers { .. }]));
  }

  /// nghttp2 reads a block as its bytes come, not once its frame is all in.
  #[test]
  fn a_block_is_read_as_it_comes() {
    // A padded `HEADERS` frame with a priority and a `CONTINUATION` frame, a byte a read, are
    // what they are all at once.
    let mut h = POST.to_vec();
    h.push(("x-a", "one"));
    let input = {
      let mut r = Raw::new();
      let block = r.block(&h);
      let (first, second) = block.split_at(block.len() / 2);
      let mut payload = vec![3, 0, 0, 0, 0, 15];
      payload.extend(first);
      payload.extend([0; 3]);
      let mut input = frame(HEADERS, PADDED | PRIORITY_FLAG, 1, &payload);
      input.extend(frame(CONTINUATION, END_HEADERS, 1, second));
      input
    };
    let mut r = Raw::new();
    r.send(&input);
    let whole = r.events();
    assert!(matches!(
      whole[..],
      [Http2Event::Begin { .. }, Http2Event::Headers { .. }]
    ));
    let mut r = Raw::new();
    for byte in &input {
      r.send(&[*byte]);
    }
    assert_eq!(r.events(), whole);
    assert!(!r.server.is_closed());

    // An index past the tables ends the connection before the rest of its frame comes.
    let mut r = Raw::new();
    let mut input = frame(HEADERS, END_HEADERS, 1, &[0x82; 100]);
    input[9 + 1] = 0x80 | 70;
    r.send(&input[.. 9 + 2]);
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
    assert!(r.server.is_closed());

    // So does the end-of-string code in a Huffman coded value, in a read or in a frame of its own.
    let mut field = vec![0x01, 0xff, 0x30];
    field.extend([0xff; 4]);
    let payload = |r: &mut Raw| {
      let mut payload = r.block(POST);
      let at = payload.len();
      payload.extend(&field);
      payload.extend([b'a'; 171]);
      (payload, at + field.len())
    };
    let mut r = Raw::new();
    let (block, cut) = payload(&mut r);
    let input = frame(HEADERS, END_HEADERS, 1, &block);
    r.send(&input[.. 9 + cut - 1]);
    assert_eq!(goaway(&r.out()), None);
    r.send(&input[9 + cut - 1 .. 9 + cut]);
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
    let mut r = Raw::new();
    let (block, cut) = payload(&mut r);
    r.send(&frame(HEADERS, 0, 1, &block[.. cut - 4]));
    assert_eq!(goaway(&r.out()), None);
    r.send(&frame(CONTINUATION, 0, 1, &block[cut - 4 .. cut]));
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
  }

  #[test]
  fn a_field_that_comes_a_byte_a_frame_is_the_field() {
    // A name that is long to decode, and a value a byte of which comes in each frame.
    let name = "x-".to_string() + &"a".repeat(100_000);
    let value = "v".repeat(400);
    let mut h = GET.to_vec();
    h.push((&name[..], &value[..]));
    h.push(("x-after", "1"));
    let settings = Http2Settings {
      max_header_list_size: 1 << 20,
      ..Default::default()
    };
    // The block in frames as long as they may be but for its last `slow` bytes, which come a
    // byte a frame.
    let frames = |r: &mut Raw, slow: usize| {
      let block = r.block(&h);
      let at = block.len() - slow;
      let mut frames = Vec::new();
      for (i, piece) in block[.. at].chunks(16_384).enumerate() {
        let last = slow == 0 && (i + 1) * 16_384 >= at;
        frames.extend(frame(
          if i == 0 { HEADERS } else { CONTINUATION },
          if i == 0 { END_STREAM } else { 0 } | if last { END_HEADERS } else { 0 },
          1,
          piece,
        ));
      }
      for (i, b) in block[at ..].iter().enumerate() {
        frames.extend(frame(
          CONTINUATION,
          if i + 1 == slow { END_HEADERS } else { 0 },
          1,
          std::slice::from_ref(b),
        ));
      }
      frames
    };
    let mut r = Raw::with(&settings);
    let bytes = frames(&mut r, 0);
    r.send(&bytes);
    let whole = r.events();
    assert!(
      matches!(
        whole[..],
        [Http2Event::Begin { stream: 1 }, Http2Event::Headers { .. }]
      ),
      "{:?}",
      r.out()
    );
    let mut r = Raw::with(&settings);
    let bytes = frames(&mut r, 420);
    crate::codec::hpack::HUFFMAN_DECODED.with(|n| n.set(0));
    r.send(&bytes);
    assert_eq!(r.events(), whole);
    // The name is not decoded again for each frame that brings a byte of the value: once
    // for each byte of the value's length, and once with all of the value.
    let decoded = crate::codec::hpack::HUFFMAN_DECODED.with(|n| n.get());
    assert!(
      decoded > 60_000 && decoded < 8 * bytes.len(),
      "{decoded} of {}",
      bytes.len()
    );
  }

  #[test]
  fn a_block_of_more_continuation_frames_than_nghttp2_reads_ends_the_connection() {
    // A value a byte of which comes in each frame.
    let frames = |r: &mut Raw, n: usize| {
      let mut block = r.block(GET);
      block.extend([0x00, 0x01, b'x']);
      block.extend([
        0x7f,
        ((n - 127) % 128) as u8 | 0x80,
        ((n - 127) / 128) as u8,
      ]);
      let mut frames = frame(HEADERS, END_STREAM, 1, &block);
      for i in 0 .. n {
        frames.extend(frame(
          CONTINUATION,
          if i + 1 == n { END_HEADERS } else { 0 },
          1,
          b"a",
        ));
      }
      frames
    };
    let mut r = Raw::new();
    let bytes = frames(&mut r, 512);
    r.send(&bytes);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Begin { stream: 1 }, Http2Event::Headers { .. }]
    ));
    let mut r = Raw::new();
    let bytes = frames(&mut r, 513);
    r.send(&bytes);
    assert!(r.out().is_empty());
    assert!(r.server.is_closed());
    assert_eq!(
      r.events(),
      [
        Http2Event::Begin { stream: 1 },
        Http2Event::Unreadable {
          details: "codec_error:Too_many_CONTINUATION_frames_following_a_HEADER_frame"
        }
      ]
    );
    // nghttp2 counts each time it reads on for a head: one that comes in two pieces is two.
    let mut r = Raw::new();
    let bytes = frames(&mut r, 400);
    let first = bytes.len() - 400 * 10;
    r.send(&bytes[.. first]);
    for i in 0 .. 400 {
      let f = &bytes[first + i * 10 .. first + (i + 1) * 10];
      r.send(&f[.. 4]);
      if r.server.is_closed() {
        assert_eq!(i, 256);
        return;
      }
      r.send(&f[4 ..]);
    }
    panic!("the connection goes on");
  }


  #[test]
  fn trailers_must_end_the_stream_without_pseudo_headers() {
    for (trailers, end, details) in [
      (&[("x-t", "1")][..], false, MESSAGE),
      (&[(":path", "/")][..], true, FIELD),
      (&[("connection", "x")][..], true, FIELD),
      (&[("X", "x")][..], true, FIELD),
    ] {
      // The connection ends, with not a word for the peer.
      let mut r = Raw::new();
      r.request(1, POST, false);
      r.events();
      r.request(1, trailers, end);
      assert!(r.out().is_empty(), "{trailers:?}");
      assert_eq!(
        r.events(),
        [
          Http2Event::Details {
            stream: 1,
            new: false,
            details: Some(details)
          },
          Http2Event::Error { protocol: true },
        ],
        "{trailers:?}"
      );
      // Or the stream.
      let mut r = lenient();
      r.request(1, POST, false);
      r.events();
      r.request(1, trailers, end);
      assert_eq!(rst(&r.out(), 1), Some(PROTOCOL_ERROR), "{trailers:?}");
      assert_eq!(
        r.events(),
        refused(1, false, details, false),
        "{trailers:?}"
      );
    }
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.request(1, &[("x-t", "1")], true);
    let events = r.events();
    assert_eq!(
      events.last(),
      Some(&Http2Event::Trailers {
        stream: 1,
        trailers: map(&[("x-t", "1")])
      })
    );
    assert_eq!(r.server.take_counts().trailers, 1);
  }

  #[test]
  fn settings_errors_end_the_connection() {
    // A frame of a wrong size gets a `GOAWAY`, whatever its stream, and so do a window past the
    // largest and a priority of no stream.
    let sizes: &[(Vec<u8>, u32)] = &[
      (frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0]), FRAME_SIZE_ERROR),
      (
        frame(SETTINGS, ACK, 0, &[0, 4, 0, 0, 0, 0]),
        FRAME_SIZE_ERROR,
      ),
      (
        frame(SETTINGS, 0, 0, &[0, 0x99, 0, 0, 0, 0].repeat(33)),
        ENHANCE_YOUR_CALM,
      ),
      (frame(PING, 0, 0, &[0; 7]), FRAME_SIZE_ERROR),
      (frame(PING, 0, 1, &[0; 7]), FRAME_SIZE_ERROR),
      (frame(WINDOW_UPDATE, 0, 0, &[0, 0, 1]), FRAME_SIZE_ERROR),
      (
        frame(WINDOW_UPDATE, 0, 0, &[0x7f, 0xff, 0xff, 0xff]),
        FLOW_CONTROL_ERROR,
      ),
      (frame(PRIORITY, 0, 0, &[0; 5]), PROTOCOL_ERROR),
      (frame(RST_STREAM, 0, 0, &[0, 0, 0]), FRAME_SIZE_ERROR),
      (frame(PRIORITY, 0, 1, &[0; 4]), FRAME_SIZE_ERROR),
      (frame(PRIORITY, 0, 0, &[0; 6]), FRAME_SIZE_ERROR),
      (frame(PUSH_PROMISE, 0, 1, &[0; 3]), FRAME_SIZE_ERROR),
      (frame(GOAWAY, 0, 0, &[0; 4]), FRAME_SIZE_ERROR),
    ];
    for (i, (bytes, want)) in sizes.iter().enumerate() {
      let mut r = Raw::new();
      r.send(bytes);
      assert_eq!(goaway(&r.out()), Some(*want), "case {i}");
      assert!(r.server.is_closed(), "case {i}");
    }
    // One that is invalid to nghttp2 ends the connection with no word.
    let invalid = [
      frame(SETTINGS, 0, 0, &[0, 2, 0, 0, 0, 2]),
      frame(SETTINGS, 0, 0, &[0, 5, 0, 0, 0x3f, 0xff]),
      frame(SETTINGS, 0, 0, &[0, 5, 1, 0, 0, 0]),
      frame(SETTINGS, 0, 0, &[0, 4, 0x80, 0, 0, 0]),
      frame(SETTINGS, 0, 0, &[0, 8, 0, 0, 0, 2]),
      frame(SETTINGS, 0, 0, &[0, 9, 0, 0, 0, 2]),
      frame(SETTINGS, 0, 1, &[]),
      frame(PING, 0, 1, &[0; 8]),
      frame(WINDOW_UPDATE, 0, 0, &[0, 0, 0, 0]),
      frame(WINDOW_UPDATE, 0, 29, &[0, 0, 0, 1]),
      frame(WINDOW_UPDATE, 0, 2, &[0, 0, 0, 1]),
      frame(RST_STREAM, 0, 0, &[0, 0, 0, 0]),
      frame(RST_STREAM, 0, 29, &[0, 0, 0, 0]),
      frame(RST_STREAM, 0, 2, &[0, 0, 0, 0]),
      frame(GOAWAY, 0, 1, &[0; 8]),
      frame(GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]),
    ];
    for (i, bytes) in invalid.iter().enumerate() {
      let mut r = Raw::new();
      r.request(21, GET, true);
      r.request(23, GET, true);
      r.send(bytes);
      assert!(ended_invalid(&mut r, None), "case {i}");
    }
    // The stream such a frame names has the error to itself.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.send(&frame(PING, 0, 1, &[0; 8]));
    assert!(ended_invalid(&mut r, Some(1)));
  }

  #[test]
  fn a_setting_is_what_the_last_of_its_values_in_a_frame_says() {
    // Push is off by the last value: the first is not read.
    let mut r = Raw::new();
    r.send(&frame(
      SETTINGS,
      0,
      0,
      &[0, 2, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1],
    ));
    assert!(!r.server.is_closed());
    let mut r = Raw::new();
    r.send(&frame(
      SETTINGS,
      0,
      0,
      &[0, 2, 0, 0, 0, 1, 0, 2, 0, 0, 0, 2],
    ));
    assert!(ended_invalid(&mut r, None));
    // As many parameters as nghttp2 takes.
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 0x99, 0, 0, 0, 0].repeat(32)));
    assert!(!r.server.is_closed());
    // What the client says of RFC 7540's priorities, it says in its first `SETTINGS`.
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 9, 0, 0, 0, 0]));
    assert!(!r.server.is_closed());
    r.send(&frame(SETTINGS, 0, 0, &[0, 9, 0, 0, 0, 1]));
    assert!(ended_invalid(&mut r, None));
  }

  #[test]
  fn priorities_are_not_read() {
    let mut r = Raw::new();
    r.send(&frame(PRIORITY, 0, 9, &[0, 0, 0, 9, 0]));
    r.send(&frame(PRIORITY, 0, 2, &[0, 0, 0, 0, 0]));
    r.request(1, GET, true);
    assert!(matches!(
      r.events()[..],
      [Http2Event::Headers { stream: 1, .. }]
    ));
    assert_eq!(goaway(&r.out()), None);
  }

  #[test]
  fn a_window_a_setting_takes_past_the_largest_resets_its_stream() {
    let mut r = Raw::new();
    r.request(1, GET, false);
    r.request(3, GET, false);
    r.events();
    r.out();
    r.send(&frame(WINDOW_UPDATE, 0, 3, &[0x7f, 0xff, 0, 0]));
    r.send(&frame(SETTINGS, 0, 0, &[0, 4, 0x7f, 0xff, 0xff, 0xff]));
    assert_eq!(
      r.events(),
      [Http2Event::Reset {
        stream: 3,
        remote: true
      }]
    );
    let out = r.out();
    assert_eq!(rst(&out, 3), Some(FLOW_CONTROL_ERROR));
    assert_eq!(rst(&out, 1), None);
    assert!(!r.server.is_closed());
  }

  #[test]
  fn more_streams_than_the_client_agreed_to_end_the_connection() {
    let settings = Http2Settings {
      max_concurrent_streams: 1,
      ..Default::default()
    };
    // Until the client acknowledges the limit, a stream over it is refused.
    let mut r = Raw::with(&settings);
    r.request(1, GET, false);
    r.request(3, GET, true);
    assert_eq!(rst(&r.out(), 3), Some(REFUSED_STREAM));
    assert!(!r.server.is_closed());
    // Once it did, the stream is an error of the connection.
    r.send(&frame(SETTINGS, ACK, 0, &[]));
    r.request(5, GET, true);
    assert!(ended_invalid(&mut r, None));
  }

  #[test]
  fn a_reset_that_is_not_written_is_not_counted() {
    let mut r = Raw::with(&Http2Settings {
      max_concurrent_streams: 1,
      ..Default::default()
    });
    r.request(1, GET, false);
    r.request(3, GET, true);
    r.out();
    assert_eq!(r.server.take_counts().tx_reset, 1);
    // The reset of the stream refused and the frame that ends the connection came together.
    let mut bytes = r.headers(5, GET, true);
    bytes.extend(frame(PING, 0, 1, &[0; 8]));
    r.send(&bytes);
    assert!(ended_invalid(&mut r, Some(1)));
    assert_eq!(r.server.take_counts().tx_reset, 0);
  }

  #[test]
  fn resets_faster_than_the_limit_end_the_connection() {
    let mut r = Raw::with(&Http2Settings {
      stream_reset_burst: 2,
      stream_reset_rate: 0,
      ..Default::default()
    });
    for id in [1, 3, 5, 7] {
      r.request(id, GET, false);
    }
    r.events();
    r.out();
    // A reset of a stream that is gone counts as well.
    r.send(&frame(RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    r.send(&frame(RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    assert!(!r.server.is_closed());
    // The one over the limit: the frames that came with it are still read, and the `GOAWAY`
    // names the last stream of before them.
    let mut bytes = frame(RST_STREAM, 0, 3, &[0, 0, 0, 8]);
    bytes.extend(r.headers(9, GET, true));
    r.send(&bytes);
    let out = r.out();
    let away = out.iter().find(|f| f.kind == GOAWAY).unwrap();
    assert_eq!(code(away), INTERNAL_ERROR);
    assert_eq!(away.payload[.. 4], [0, 0, 0, 7]);
    assert!(r.server.is_closed());
    assert!(r
      .events()
      .iter()
      .any(|e| matches!(e, Http2Event::Headers { stream: 9, .. })));
    // None is over it once the codec went away.
    let mut r = Raw::with(&Http2Settings {
      stream_reset_burst: 0,
      stream_reset_rate: 0,
      ..Default::default()
    });
    r.request(1, GET, false);
    r.server.shutdown_notice();
    r.out();
    r.send(&frame(RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    assert_eq!(goaway(&r.out()), None);
    assert!(!r.server.is_closed());
  }

  #[test]
  fn the_tokens_of_a_rate_limit_come_back_by_the_second() {
    let mut limit = RateLimit::new(3, 2);
    assert!((0 .. 3).all(|_| limit.take(10)));
    assert!(!limit.take(10));
    // Two more a second later, and no more than the burst however long after.
    assert!(limit.take(11) && limit.take(11));
    assert!(!limit.take(11));
    assert!((0 .. 3).all(|_| limit.take(1000)));
    assert!(!limit.take(1000));
    // A clock that went back is a second gone by.
    assert!(limit.take(999) && limit.take(999));
    assert!(!limit.take(999));
    // A rate too large to count is the burst.
    let mut limit = RateLimit::new(2, u64::MAX);
    assert!(limit.take(0) && limit.take(0) && !limit.take(0));
    assert!(limit.take(5) && limit.take(5) && !limit.take(5));
  }

  #[test]
  fn the_table_request_headers_are_read_with_is_the_usual_one_until_the_client_acknowledges_another(
  ) {
    let with_x: &[(&str, &str)] = &[
      (":method", "GET"),
      (":scheme", "http"),
      (":authority", "h"),
      (":path", "/"),
      ("x-a", "1"),
    ];
    let ack = frame(SETTINGS, ACK, 0, &[]);
    let headers = |r: &mut Raw| {
      r.events()
        .iter()
        .filter(|e| matches!(e, Http2Event::Headers { .. }))
        .count()
    };
    let start = || {
      let mut r = Raw::with(&Http2Settings {
        hpack_table_size: 0,
        ..Default::default()
      });
      // The client has a header from its table before it knows of the server's settings.
      r.request(1, with_x, true);
      r.request(3, with_x, true);
      assert_eq!(headers(&mut r), 2);
      r.out();
      r
    };
    // Once it acknowledges them, its next block begins with the size of its table.
    let mut r = start();
    r.send(&ack);
    r.request(5, with_x, true);
    assert_eq!(headers(&mut r), 0);
    assert_eq!(goaway(&r.out()), Some(COMPRESSION_ERROR));
    let mut r = start();
    r.send(&ack);
    r.encoder.set_limit(0);
    r.request(5, with_x, true);
    r.request(7, with_x, true);
    assert_eq!(headers(&mut r), 2);
    assert_eq!(goaway(&r.out()), None);

    // A second acknowledgement is of nothing: Envoy's codec ends the connection with no word.
    r.send(&ack);
    assert!(ended_invalid(&mut r, None));
  }

  #[test]
  fn settings_and_pings_are_acked() {
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 1]));
    r.send(&frame(PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
    r.send(&frame(PING, ACK, 0, &[0; 8]));
    r.send(&frame(0xfa, 0, 0, b"unknown"));
    let out = r.out();
    assert_eq!(
      out,
      [
        F {
          kind: SETTINGS,
          flags: ACK,
          stream: 0,
          payload: vec![]
        },
        F {
          kind: PING,
          flags: ACK,
          stream: 0,
          payload: vec![1, 2, 3, 4, 5, 6, 7, 8]
        },
      ]
    );
    assert_eq!(r.server.take_received(), (true, true));
    assert_eq!(r.server.take_received(), (false, false));
  }

  #[test]
  fn an_update_of_a_stream_window_by_nothing_ends_the_connection() {
    // An error of the stream to nghttp2, which Envoy's codec ends the connection for.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.request(3, GET, true);
    r.events();
    r.send(&frame(WINDOW_UPDATE, 0, 3, &[0, 0, 0, 0]));
    assert!(ended_invalid(&mut r, Some(3)));
    // An update of a stream that is gone is not read.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), true);
    r.events();
    r.out();
    r.send(&frame(WINDOW_UPDATE, 0, 1, &[0, 0, 0, 0]));
    assert!(r.events().is_empty() && r.out().is_empty());
    assert!(!r.server.is_closed());
  }

  #[test]
  fn a_stream_window_past_the_largest_resets_only_the_stream() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.events();
    r.send(&frame(WINDOW_UPDATE, 0, 1, &[0x7f, 0xff, 0xff, 0xff]));
    assert_eq!(rst(&r.out(), 1), Some(FLOW_CONTROL_ERROR));
    assert_eq!(
      r.events(),
      [Http2Event::Reset {
        stream: 1,
        remote: false
      }]
    );
    assert!(!r.server.is_closed());
  }

  #[test]
  fn a_response_goes_out_as_the_windows_and_frame_size_let_it() {
    let mut r = Raw::new();
    // The peer's stream windows are 10 bytes.
    r.send(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 10]));
    r.request(1, GET, true);
    r.events();
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    r.server.set_flush_timeout(1, 50);
    r.server
      .encode_data_owned(1, b"0123456789abcdefghijklmno".to_vec(), true);
    let out = r.out();
    assert_eq!(out.len(), 2);
    assert_eq!((out[1].kind, out[1].flags), (DATA, 0));
    assert_eq!(out[1].payload, b"0123456789");
    assert_eq!(r.server.take_stream_ends()[..], [(1, StreamEnd::Held)]);
    assert_eq!(r.server.take_flush_timers(), (vec![(1, 50)], vec![]));
    assert!(!r.server.has_stream(1));
    r.send(&frame(WINDOW_UPDATE, 0, 1, &[0, 0, 0, 10]));
    let out = r.out();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload, b"abcdefghij");
    r.send(&frame(WINDOW_UPDATE, 0, 1, &[0, 0, 0, 100]));
    let out = r.out();
    assert_eq!((out[0].kind, out[0].flags), (DATA, END_STREAM));
    assert_eq!(out[0].payload, b"klmno");
    assert_eq!(r.server.take_stream_ends()[..], [(1, StreamEnd::Written)]);
    assert_eq!(r.server.take_flush_timers(), (vec![], vec![1]));
    assert_eq!(r.server.ending(), 0);
  }

  #[test]
  fn the_connection_window_is_shared_by_the_streams_in_turn() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.request(3, GET, true);
    r.events();
    r.out();
    for id in [1, 3] {
      r.server
        .encode_headers(id, &map(&[(":status", "200")]), false);
      r.server.encode_data_owned(id, vec![b'a'; 40_000], true);
    }
    let sent = |out: &[F], id: u32| -> usize {
      out
        .iter()
        .filter(|f| f.kind == DATA && f.stream == id)
        .map(|f| f.payload.len())
        .sum()
    };
    let ended = |out: &[F]| -> Vec<u32> {
      out
        .iter()
        .filter(|f| f.flags & END_STREAM != 0)
        .map(|f| f.stream)
        .collect()
    };
    let out = r.out();
    assert_eq!((sent(&out, 1), sent(&out, 3)), (40_000, 65_535 - 40_000));
    assert_eq!(ended(&out), [1]);
    r.send(&frame(WINDOW_UPDATE, 0, 0, &[0, 0, 0x80, 0]));
    let out = r.out();
    assert_eq!(sent(&out, 3), 80_000 - 65_535);
    assert_eq!(ended(&out), [3]);
  }

  #[test]
  fn a_larger_frame_size_from_the_peer_makes_larger_frames() {
    let mut r = Raw::new();
    r.send(&frame(
      SETTINGS,
      0,
      0,
      &[0, 5, 0, 1, 0, 0, 0, 4, 0, 1, 0, 0],
    ));
    r.send(&frame(WINDOW_UPDATE, 0, 0, &[0, 1, 0, 0]));
    r.request(1, GET, true);
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    r.server.encode_data_owned(1, vec![b'a'; 50_000], true);
    let out = r.out();
    let data: Vec<usize> = out
      .iter()
      .filter(|f| f.kind == DATA)
      .map(|f| f.payload.len())
      .collect();
    assert_eq!(data, [50_000]);
  }

  #[test]
  fn large_header_blocks_go_out_in_continuation_frames() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.out();
    let big = "b".repeat(60_000);
    r.server
      .encode_headers(1, &map(&[(":status", "200"), ("x-big", &big)]), true);
    let out = r.out();
    let kinds: Vec<(u8, u8)> = out.iter().map(|f| (f.kind, f.flags)).collect();
    assert_eq!(
      kinds,
      [
        (HEADERS, END_STREAM),
        (CONTINUATION, 0),
        (CONTINUATION, END_HEADERS)
      ]
    );
    let block: Vec<u8> = out.iter().flat_map(|f| f.payload.clone()).collect();
    let mut got = Vec::new();
    Decoder::new(4096)
      .decode(&block, |k, v| got.push((k.to_vec(), v.len())))
      .unwrap();
    assert_eq!(got, [(b":status".to_vec(), 3), (b"x-big".to_vec(), 60_000)]);
  }

  #[test]
  fn response_headers_drop_what_http2_forbids() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.out();
    r.server.encode_headers(
      1,
      &map(&[
        (":status", "200"),
        ("Content-Type", "text/plain"),
        ("connection", "close"),
        ("transfer-encoding", "chunked"),
        ("te", "gzip"),
        ("bad name", "x"),
        ("x-bad", "a\rb"),
      ]),
      true,
    );
    let out = r.out();
    let mut got = Vec::new();
    Decoder::new(4096)
      .decode(&out[0].payload, |k, v| {
        got.push((
          String::from_utf8_lossy(k).to_string(),
          String::from_utf8_lossy(v).to_string(),
        ))
      })
      .unwrap();
    assert_eq!(
      got,
      [
        (":status".to_string(), "200".to_string()),
        ("content-type".to_string(), "text/plain".to_string())
      ]
    );
  }

  #[test]
  fn a_bad_status_resets_the_stream() {
    for status in ["", "20", "2000", "abc", "099"] {
      let mut r = Raw::new();
      r.request(1, GET, true);
      r.out();
      r.server
        .encode_headers(1, &map(&[(":status", status)]), true);
      assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR), "{status:?}");
      assert!(!r.server.has_stream(1));
    }
  }

  #[test]
  fn the_end_of_a_response_resets_a_request_that_goes_on() {
    let mut r = Raw::new();
    r.request(1, POST, false);
    r.events();
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), true);
    let out = r.out();
    assert_eq!(out[0].flags, END_STREAM | END_HEADERS);
    assert_eq!(rst(&out, 1), Some(NO_ERROR));
    assert_eq!(r.server.take_stream_ends()[..], [(1, StreamEnd::Written)]);
    // What comes on the stream after is dropped.
    r.send(&frame(DATA, END_STREAM, 1, b"late"));
    assert!(r.events().is_empty());
  }

  #[test]
  fn a_held_end_with_the_request_going_on_is_reset() {
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1]));
    r.request(1, POST, false);
    r.events();
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    r.server.encode_data_owned(1, b"ab".to_vec(), true);
    let out = r.out();
    assert_eq!(rst(&out, 1), Some(INTERNAL_ERROR));
    assert_eq!(r.server.take_stream_ends()[..], [(1, StreamEnd::Held)]);
    assert_eq!(r.server.ending(), 0);
  }

  #[test]
  fn a_flush_timeout_resets_what_is_left() {
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1]));
    r.request(1, GET, true);
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    r.server.set_flush_timeout(1, 10);
    r.server.encode_data_owned(1, b"ab".to_vec(), true);
    r.out();
    r.server.take_stream_ends();
    r.server.flush_timeout(1);
    assert_eq!(rst(&r.out(), 1), Some(INTERNAL_ERROR));
    assert_eq!(r.server.take_stream_ends()[..], [(1, StreamEnd::Reset)]);
    assert_eq!(r.server.take_counts().tx_flush_timeout, 1);
    // Not twice.
    r.server.flush_timeout(1);
    assert!(r.out().is_empty());
  }

  #[test]
  fn a_peer_reset_of_a_held_end_stops_its_timer() {
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1]));
    r.request(1, GET, true);
    r.events();
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    r.server.set_flush_timeout(1, 10);
    r.server.encode_data_owned(1, b"ab".to_vec(), true);
    r.out();
    r.server.take_flush_timers();
    r.send(&frame(RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    assert_eq!(
      r.events(),
      [Http2Event::Reset {
        stream: 1,
        remote: true
      }]
    );
    assert_eq!(r.server.take_flush_timers(), (vec![], vec![1]));
    assert_eq!(r.server.take_counts().rx_reset, 1);
  }

  /// `session_is_closing`: once a client that went away has no stream left and nothing waits to
  /// be written, nghttp2 acknowledges none of its frames, those that came with its `GOAWAY`
  /// included.
  #[test]
  fn a_client_that_went_away_with_no_stream_gets_no_acknowledgement() {
    let goaway = frame(GOAWAY, 0, 0, &[0; 8]);
    let ping = frame(PING, 0, 0, &[7; 8]);
    let settings = frame(SETTINGS, 0, 0, &[]);
    let mut r = Raw::new();
    r.out();
    r.send(&[&goaway[..], &ping, &settings].concat());
    assert!(r.out().is_empty());
    // With something to write still, it is not closing.
    let mut r = Raw::new();
    r.out();
    r.send(&[&ping[..], &goaway, &ping, &settings].concat());
    let kinds: Vec<u8> = r.out().iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [PING, PING, SETTINGS]);
    // Nor with a stream open.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.out();
    r.send(&[&goaway[..], &ping].concat());
    let kinds: Vec<u8> = r.out().iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [PING]);
  }

  #[test]
  fn a_client_that_went_away_is_read_while_it_has_streams() {
    // Envoy's connection manager does nothing for a client's `GOAWAY`, whatever its code.
    for code in [0, 2] {
      let mut r = Raw::new();
      r.request(1, GET, true);
      r.events();
      r.out();
      r.send(&frame(GOAWAY, 0, 0, &[0, 0, 0, 0, 0, 0, 0, code]));
      assert!(r.events().is_empty());
      assert!(!r.server.is_closed());
      // nghttp2 reads on, a new stream too, as long as a stream is open.
      r.request(3, GET, true);
      assert!(matches!(
        r.events()[..],
        [Http2Event::Headers { stream: 3, .. }]
      ));
      for id in [1, 3] {
        r.server
          .encode_headers(id, &map(&[(":status", "200")]), true);
      }
      r.out();
      assert!(!r.server.is_closed());
      // With none open it reads no more.
      r.request(5, GET, true);
      assert!(r.events().is_empty());
      // And nghttp2 has no notice of a shutdown for it.
      r.server.shutdown_notice();
      assert!(r.out().is_empty());
    }
    // The last stream a later `GOAWAY` names is no later than the one before.
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.send(&frame(GOAWAY, 0, 0, &[0, 0, 0, 2, 0, 0, 0, 0]));
    r.send(&frame(GOAWAY, 0, 0, &[0, 0, 0, 2, 0, 0, 0, 0]));
    assert!(!r.server.is_closed());
    r.send(&frame(GOAWAY, 0, 0, &[0, 0, 0, 4, 0, 0, 0, 0]));
    assert!(ended_invalid(&mut r, None));
  }

  #[test]
  fn the_streams_a_connection_ends_are_reset_the_newest_first() {
    let mut r = Raw::new();
    let ids: Vec<u32> = (0 .. 20).map(|i| 2 * i + 1).collect();
    for &id in &ids {
      r.request(id, GET, true);
    }
    r.server
      .encode_headers(5, &map(&[(":status", "200")]), true);
    r.events();
    // The client closed the connection.
    r.server.dispatch(&[], true);
    let resets: Vec<u32> = r
      .events()
      .into_iter()
      .filter_map(|e| match e {
        Http2Event::Reset { stream, .. } => Some(stream as u32),
        _ => None,
      })
      .collect();
    let newest_first: Vec<u32> = ids.into_iter().rev().filter(|&id| id != 5).collect();
    assert_eq!(resets, newest_first);
  }

  #[test]
  fn new_streams_past_the_last_goaway_or_the_limit_are_refused() {
    let mut r = Raw::with(&Http2Settings {
      max_concurrent_streams: 1,
      ..Default::default()
    });
    r.request(1, GET, true);
    r.request(3, GET, true);
    assert_eq!(rst(&r.out(), 3), Some(REFUSED_STREAM));
    r.server.go_away_now();
    let out = r.out();
    assert_eq!(goaway(&out), Some(NO_ERROR));
    // A refused stream was not opened.
    assert_eq!(out[0].payload[.. 4], 1u32.to_be_bytes());
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), true);
    r.request(5, GET, true);
    assert_eq!(rst(&r.out(), 5), Some(REFUSED_STREAM));
    let counts = r.server.take_counts();
    assert_eq!(counts.stream_refused_errors, 2);
    assert_eq!(counts.goaway_sent, 1);
    let events = r.events();
    assert_eq!(events.len(), 1, "{events:?}");
  }

  #[test]
  fn the_peers_header_table_size_is_followed() {
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0]));
    r.request(1, GET, true);
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200"), ("x-a", "b")]), true);
    let out = r.out();
    // A table of 0 bytes, then nothing indexed.
    let mut d = Decoder::new(4096);
    d.decode(&out[0].payload, |_, _| {}).unwrap();
    assert_eq!(out[0].payload[0], 0x20);
  }

  #[test]
  fn a_shared_body_goes_out_as_it_is() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    let body = bytes::Bytes::from(vec![b'z'; 20_000]);
    let at = body.as_ptr() as usize;
    r.server
      .encode_data_owned(1, Body::Shared(body.clone()), true);
    let pieces = r.server.take_pieces();
    // The frames and the body go out in one write.
    assert_eq!(pieces.len(), 1);
    let range = body.as_ptr_range();
    let shared: Vec<(usize, usize)> = pieces
      .iter()
      .flat_map(|p| p.parts())
      .filter(|b| range.contains(&b.as_ptr()))
      .map(|b| (b.as_ptr() as usize - at, b.len()))
      .collect();
    assert_eq!(shared, [(0, 16_384), (16_384, 20_000 - 16_384)]);
    let wire: Vec<u8> = pieces.iter().flat_map(|p| p.iter().copied()).collect();
    let out = frames(&wire);
    assert_eq!(out.last().map(|f| f.flags), Some(END_STREAM));
  }

  #[test]
  fn bodies_wait_for_the_window_as_they_are_without_an_allocation() {
    let mut r = Raw::new();
    r.send(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]));
    r.request(1, GET, true);
    r.out();
    for _ in 0 .. 2 {
      let mut body = Body::Shared(bytes::Bytes::from_static(b"ab"));
      body.append(Body::Shared(bytes::Bytes::from_static(b"cd")));
      r.server.encode_data_owned(1, body, false);
    }
    r.server.encode_data_owned(1, Body::default(), true);
    let queue = &r.server.streams[&1].queue;
    assert_eq!((queue.len(), queue.spilled()), (2, false));
    assert!(queue.iter().all(|b| b.parts().count() == 2));
  }

  #[test]
  fn the_frames_of_a_write_go_where_those_of_the_writes_before_were_once_they_are_gone() {
    let mut w = Wire::default();
    let start = w.out.as_ptr() as usize;
    let room = start .. start + WIRE_BUFFER;
    for i in 0 .. 3 * WIRE_BUFFER / 17 {
      w.head(8, PING, 0, 0);
      w.out.extend_from_slice(&(i as u64).to_be_bytes());
      let out = w.take();
      assert_eq!(out.len(), 1);
      assert!(room.contains(&(out[0].as_ptr() as usize)), "write {i}");
      assert_eq!(out[0][9 ..], (i as u64).to_be_bytes());
    }
    assert!(w.take().is_empty());
  }

  #[test]
  fn a_write_starts_at_the_front_of_the_buffer_once_those_before_it_are_gone() {
    let mut w = Wire::default();
    let start = w.out.as_ptr() as usize;
    let ping = |w: &mut Wire| {
      w.head(8, PING, 0, 0);
      w.out.extend_from_slice(&[1; 8]);
      w.take()
    };
    for i in 0 .. 3 {
      assert_eq!(ping(&mut w)[0].as_ptr() as usize, start, "write {i}");
    }
    // While a write is held, the next goes after it, in the same buffer.
    let held = ping(&mut w);
    let after = ping(&mut w);
    assert_eq!(after[0].as_ptr() as usize, start + 17);
    drop(after);
    assert_eq!(ping(&mut w)[0].as_ptr() as usize, start + 34);
    drop(held);
    assert_eq!(ping(&mut w)[0].as_ptr() as usize, start);
  }

  #[test]
  fn the_writes_of_a_connections_streams_held_at_once_share_its_first_buffer() {
    let mut w = Wire::default();
    let start = w.out.as_ptr() as usize;
    let room = start .. start + w.out.capacity();
    // The heads of eight streams' requests, each with a few headers no table indexes, taken one
    // by one before any goes.
    let held: Vec<_> = (0 .. 8u32)
      .map(|i| {
        w.head(160, HEADERS, END_HEADERS, 2 * i + 1);
        w.out.extend_from_slice(&[b'h'; 160]);
        w.data(64, END_STREAM, 2 * i + 1, 16384);
        w.piece(Body::Shared(bytes::Bytes::from_static(&[b'd'; 64])));
        w.take()
      })
      .collect();
    for (i, write) in held.iter().enumerate() {
      let head = write[0].parts().next().unwrap();
      assert!(room.contains(&(head.as_ptr() as usize)), "write {i}");
    }
  }

  #[test]
  fn the_frames_of_a_write_still_held_stay_as_they_are() {
    let mut w = Wire::default();
    w.head(8, PING, 0, 0);
    w.out.extend_from_slice(&[7; 8]);
    let held = w.take();
    let before = held[0].to_vec();
    for _ in 0 .. 3 * WIRE_BUFFER / 17 {
      w.head(8, PING, 0, 0);
      w.out.extend_from_slice(&[1; 8]);
      drop(w.take());
    }
    assert_eq!(held[0].to_vec(), before);
  }

  #[test]
  fn a_body_in_pieces_goes_out_piece_by_piece_without_joining_them() {
    let mut r = Raw::new();
    r.request(1, GET, true);
    r.out();
    r.server
      .encode_headers(1, &map(&[(":status", "200")]), false);
    let (a, b) = (
      bytes::Bytes::from(vec![b'a'; 10_000]),
      bytes::Bytes::from(vec![b'b'; 20_000]),
    );
    let mut body = Body::Shared(a.clone());
    body.append(Body::Shared(b.clone()));
    let joins = crate::body::joins();
    r.server.encode_data_owned(1, body, true);
    assert_eq!(crate::body::joins(), joins);
    let pieces = r.server.take_pieces();
    assert_eq!(pieces.len(), 1);
    let shared: Vec<(usize, usize)> = pieces
      .iter()
      .flat_map(|p| p.parts())
      .filter_map(|s| {
        if s.as_ptr() == a.as_ptr() {
          Some((0, s.len()))
        } else if b.as_ptr_range().contains(&s.as_ptr()) {
          Some((s.as_ptr() as usize - b.as_ptr() as usize + 1, s.len()))
        } else {
          None
        }
      })
      .collect();
    // Each piece is its own frames, at most a frame's size each.
    assert_eq!(
      shared,
      [(0, 10_000), (1, 16_384), (16_385, 20_000 - 16_384)]
    );
    let wire: Vec<u8> = pieces.iter().flat_map(|p| p.iter().copied()).collect();
    let out = frames(&wire);
    let data: Vec<usize> = out
      .iter()
      .filter(|f| f.kind == DATA)
      .map(|f| f.payload.len())
      .collect();
    assert_eq!(data, [10_000, 16_384, 20_000 - 16_384]);
    assert_eq!(out.last().map(|f| f.flags), Some(END_STREAM));
  }

  #[test]
  fn a_body_in_many_pieces_goes_out_as_the_windows_and_the_frame_size_let_it() {
    let mut r = Raw::small();
    // The connection's window is larger than a stream's.
    r.send(&frame(WINDOW_UPDATE, 0, 0, &34_465u32.to_be_bytes()));
    let mut parts = Vec::new();
    let mut respond = |r: &mut Raw, id: u32, sizes: &[usize]| {
      r.request(id, GET, true);
      r.server
        .encode_headers(StreamId::from(id), &map(&[(":status", "200")]), false);
      let mut body = Body::default();
      for &n in sizes {
        let part = bytes::Bytes::from(vec![b'a' + parts.len() as u8; n]);
        parts.push((id, part.clone()));
        body.append(Body::Shared(part));
      }
      let joins = crate::body::joins();
      r.server.encode_data_owned(StreamId::from(id), body, true);
      assert_eq!(crate::body::joins(), joins);
    };
    respond(
      &mut r,
      1,
      &[100, 200, 16_000, 16_000, 16_000, 17_000, 4_700],
    );
    // The body is over the stream's limit until more than half of it is gone.
    assert_eq!(r.server.take_watermarks().to_vec(), [(1, true), (1, false)]);
    respond(&mut r, 3, &[16_000; 4]);
    assert!(r.server.take_watermarks().is_empty());
    let mut wire = Vec::new();
    let mut data = |pieces: SmallVec<[Body; 1]>| -> Vec<(u32, usize, u8)> {
      let shared: usize = pieces
        .iter()
        .flat_map(|p| p.parts())
        .filter(|s| {
          parts
            .iter()
            .any(|(_, p)| p.as_ptr_range().contains(&s.as_ptr()))
        })
        .map(<[u8]>::len)
        .sum();
      let bytes: Vec<u8> = pieces.iter().flat_map(|p| p.iter().copied()).collect();
      wire.extend_from_slice(&bytes);
      let data: Vec<(u32, usize, u8)> = frames(&bytes)
        .iter()
        .filter(|f| f.kind == DATA)
        .map(|f| (f.stream, f.payload.len(), f.flags))
        .collect();
      assert_eq!(shared, data.iter().map(|d| d.1).sum::<usize>(), "no copies");
      data
    };
    // The first pieces go in frames as large as they can be, the next one is split to fill a frame
    // and the windows: the stream's, then the connection's.
    assert_eq!(
      data(r.server.take_pieces()),
      [
        (1, 16_300, 0),
        (1, 16_000, 0),
        (1, 16_000, 0),
        (1, 16_384, 0),
        (1, 851, 0),
        (3, 16_000, 0),
        (3, 16_000, 0),
        (3, 2_465, 0),
      ]
    );
    r.send(&frame(WINDOW_UPDATE, 0, 1, &10_000u32.to_be_bytes()));
    r.send(&frame(WINDOW_UPDATE, 0, 0, &10_000u32.to_be_bytes()));
    assert_eq!(
      data(r.server.take_pieces()),
      [(1, 4_465, END_STREAM), (3, 5_535, 0)]
    );
    // All of the first body went, and as much of the second as the windows let go.
    for (id, len) in [(1, 70_000), (3, 40_000)] {
      let sent: Vec<u8> = frames(&wire)
        .iter()
        .filter(|f| f.kind == DATA && f.stream == id)
        .flat_map(|f| f.payload.clone())
        .collect();
      let body: Vec<u8> = parts
        .iter()
        .filter(|(i, _)| *i == id)
        .flat_map(|(_, p)| p.to_vec())
        .collect();
      assert_eq!(sent, body[.. len], "stream {id}");
    }
  }

  #[test]
  fn data_in_a_lent_read_comes_up_shared() {
    let mut raw = Raw::new();
    raw.request(1, POST, false);
    raw.events();
    let mut read = frame(DATA, 0, 1, b"hello");
    read.extend(frame(DATA, PADDED | END_STREAM, 1, &[1, b'!', 0]));
    let source = crate::body::ReadSource::Downstream;
    let mut connection = crate::downstream::tests::FakeConnection {
      read: Some((source, vec![(read.as_ptr() as usize, read.len())])),
      ..Default::default()
    };
    let events = crate::downstream::scoped(&mut connection, || {
      crate::body::lend(source, &[(read.as_ptr(), read.len())], || {
        raw.send(&read);
        raw.events()
      })
    });
    let range = read.as_ptr_range();
    let pieces: Vec<(Vec<u8>, bool, bool)> = events
      .iter()
      .filter_map(|e| match e {
        Http2Event::Data {
          data, end_stream, ..
        } => Some((
          data.to_vec(),
          matches!(data, Body::Shared(b) if range.contains(&b.as_ptr())),
          *end_stream,
        )),
        _ => None,
      })
      .collect();
    assert_eq!(
      pieces,
      [
        (b"hello".to_vec(), true, false),
        (b"!".to_vec(), true, true)
      ]
    );
    assert_eq!(connection.reads_taken, 1);
  }

  #[test]
  fn a_frame_read_in_pieces_comes_up_as_one_as_envoy_decodes_a_frame_at_once() {
    let mut raw = Raw::new();
    raw.request(1, POST, false);
    raw.events();
    let whole = frame(DATA, 0, 1, b"helloworld");
    let mut tail = whole[whole.len() - 3 ..].to_vec();
    tail.extend(frame(DATA, END_STREAM, 1, b"!"));
    let reads: [&[u8]; 3] = [&whole[.. 12], &whole[12 .. whole.len() - 3], &tail];
    let source = crate::body::ReadSource::Downstream;
    let spans: Vec<(*const u8, usize)> = reads.iter().map(|r| (r.as_ptr(), r.len())).collect();
    let mut connection = crate::downstream::tests::FakeConnection {
      read: Some((
        source,
        spans.iter().map(|&(p, n)| (p as usize, n)).collect(),
      )),
      ..Default::default()
    };
    let joins = crate::body::joins();
    let events = crate::downstream::scoped(&mut connection, || {
      crate::body::lend(source, &spans, || {
        for r in reads {
          raw.server.dispatch(r, false);
        }
        raw.events()
      })
    });
    assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
    let data: Vec<(Vec<Option<usize>>, String, bool, bool)> = events
      .iter()
      .filter_map(|e| match e {
        Http2Event::Data {
          data,
          end_stream,
          more,
          ..
        } => Some((
          data
            .parts()
            .map(|p| {
              reads
                .iter()
                .position(|r| r.as_ptr_range().contains(&p.as_ptr()))
            })
            .collect(),
          String::from_utf8_lossy(data).into_owned(),
          *end_stream,
          *more,
        )),
        _ => None,
      })
      .collect();
    // The frames stay apart, each whole, in the pieces they were read in.
    assert_eq!(
      data,
      [
        (
          vec![Some(0), Some(1), Some(2)],
          "helloworld".to_string(),
          false,
          false
        ),
        (vec![Some(2)], "!".to_string(), true, false)
      ]
    );

    // What came of a frame before is passed on as it was, and the rest of the frame after it.
    let mut raw = Raw::new();
    raw.request(1, POST, false);
    raw.events();
    let whole = frame(DATA, END_STREAM, 1, b"helloworld");
    raw.send(&whole[.. 12]);
    let first = raw.events();
    raw.send(&whole[12 ..]);
    let second = raw.events();
    let pieces = |events: &[Http2Event]| -> Vec<(String, bool, bool)> {
      events
        .iter()
        .filter_map(|e| match e {
          Http2Event::Data {
            data,
            end_stream,
            more,
            ..
          } => Some((
            String::from_utf8_lossy(data).into_owned(),
            *end_stream,
            *more,
          )),
          _ => None,
        })
        .collect()
    };
    assert_eq!(pieces(&first), [("hel".to_string(), false, true)]);
    assert_eq!(pieces(&second), [("loworld".to_string(), true, false)]);
  }

  #[test]
  fn a_name_is_a_token_in_lower_case() {
    let token =
      |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b);
    for b in 0 ..= 255u8 {
      assert_eq!(valid_name(&[b]), token(b), "{b:#x}");
      // Wherever the byte is in a name.
      for name in [&[b, b'a'][..], &[b'a', b], &[b'x', b'-', b, b'-', b'y']] {
        assert_eq!(valid_name(name), token(b), "{b:#x}");
      }
    }
    assert!(!valid_name(b""));
    assert!(valid_name(b"x-custom-header-12"));
    assert!(!valid_name(b"X-Custom"));
  }

  #[test]
  fn a_pseudo_header_is_taken_as_nghttp2_takes_its_bytes() {
    // `nghttp2_check_path`: all but spaces and control characters, a fragment's `#` too.
    for b in 0 ..= 255u8 {
      assert_eq!(valid_path(&[b'/', b]), b > 0x20 && b != 0x7f, "{b:#x}");
    }
    assert!(valid_path(b""));
    // `nghttp2_check_authority`, which leaves `@` and `/` out.
    for b in 0 ..= 255u8 {
      let taken = b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&b);
      assert_eq!(valid_authority(&[b'a', b]), taken, "{b:#x}");
    }
    // `nghttp2_check_method`: a token, of either case.
    for b in 0 ..= 255u8 {
      let taken = b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
      assert_eq!(valid_method(&[b'G', b]), taken, "{b:#x}");
    }
    assert!(!valid_method(b""));
    // RFC 3986's scheme.
    for scheme in [&b"http"[..], b"HTTPS", b"a+b-c.1"] {
      assert!(valid_scheme(scheme));
    }
    for scheme in [&b""[..], b"1http", b"ht tp", b"http:", b"+a"] {
      assert!(!valid_scheme(scheme));
    }
  }

  /// A header block at random: mostly a request's, well formed or nearly.
  fn any_block(rnd: &mut impl FnMut() -> u64, raw: &mut Raw) -> Vec<u8> {
    let long = "v".repeat((rnd() % 70_000) as usize);
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if !rnd().is_multiple_of(8) {
      let methods = [
        "GET", "POST", "CONNECT", "HEAD", "OPTIONS", "get", "", "G T",
      ];
      pairs.push((":method", one(rnd, &methods)));
    }
    if !rnd().is_multiple_of(8) {
      pairs.push((":scheme", one(rnd, &["http", "https", "", "ht tp"])));
    }
    if !rnd().is_multiple_of(8) {
      let authorities = ["h", "h:80", "[::1]:80", "", "a b", "u@h", "h:"];
      pairs.push((":authority", one(rnd, &authorities)));
    }
    if !rnd().is_multiple_of(8) {
      let paths = [
        "/", "/a?b=c", "*", "", "/a#f", "/\u{e9}", "a", "/ a", "/a/../b",
      ];
      pairs.push((":path", one(rnd, &paths)));
    }
    if rnd().is_multiple_of(8) {
      pairs.push((":protocol", one(rnd, &["websocket", "bytestream", ""])));
    }
    if rnd().is_multiple_of(16) {
      pairs.push(one(
        rnd,
        &[(":status", "200"), (":unknown", "x"), (":", "")],
      ));
    }
    for _ in 0 .. rnd() % 6 {
      pairs.push(one(
        rnd,
        &[
          ("content-length", "5"),
          ("content-length", "0"),
          ("content-length", "abc"),
          ("content-length", "99999999999999999999"),
          ("content-length", "5, 5"),
          ("te", "trailers"),
          ("te", "gzip"),
          ("connection", "close"),
          ("upgrade", "websocket"),
          ("transfer-encoding", "chunked"),
          ("host", "other"),
          ("cookie", "a=b"),
          ("cookie", "c=d"),
          ("x-a", "b"),
          ("X-Upper", "b"),
          ("x a", "b"),
          ("x-nl", "a\nb"),
          ("", "b"),
          ("x-empty", ""),
          ("expect", "100-continue"),
        ],
      ));
    }
    if rnd().is_multiple_of(16) {
      pairs.push(("x-long", &long));
    }
    // Pseudo-headers after the others, and one twice, now and then.
    if rnd().is_multiple_of(10) {
      pairs.reverse();
    }
    if rnd().is_multiple_of(10) && !pairs.is_empty() {
      pairs.push(one(rnd, &pairs));
    }
    let mut block = raw.block(&pairs);
    // A block that does not decode, or decodes as something else.
    if rnd().is_multiple_of(10) && !block.is_empty() {
      let at = (rnd() % block.len() as u64) as usize;
      block[at] ^= 1 << (rnd() % 8);
    }
    block
  }

  /// A frame at random, of a kind, on a stream and with a payload that mostly make sense.
  fn any_frame(rnd: &mut impl FnMut() -> u64, raw: &mut Raw) -> Vec<u8> {
    let numbers = [
      0u32,
      1,
      2,
      100,
      16_383,
      16_384,
      65_535,
      65_536,
      0x7fff_ffff,
      0x8000_0000,
      0xffff_ffff,
    ];
    let stream = one(
      rnd,
      &[0u32, 1, 1, 1, 3, 3, 5, 7, 2, 0x7fff_ffff, 0x8000_0001],
    );
    let kinds = [
      DATA,
      DATA,
      HEADERS,
      HEADERS,
      HEADERS,
      HEADERS,
      PRIORITY,
      RST_STREAM,
      SETTINGS,
      PUSH_PROMISE,
      PING,
      GOAWAY,
      WINDOW_UPDATE,
      CONTINUATION,
      10,
      0xff,
    ];
    let kind = one(rnd, &kinds);
    let flags = [
      0,
      END_STREAM,
      END_HEADERS,
      END_HEADERS,
      END_HEADERS | END_STREAM,
      END_HEADERS | END_STREAM,
      END_HEADERS | PADDED,
      END_HEADERS | PRIORITY_FLAG,
      0xff,
      rnd() as u8,
    ];
    let flags = one(rnd, &flags);
    let mut payload = Vec::new();
    let padded = flags & PADDED != 0 && matches!(kind, DATA | HEADERS | PUSH_PROMISE);
    let padding = if padded { rnd() as u8 % 32 } else { 0 };
    if padded {
      payload.push(padding);
    }
    if kind == HEADERS && flags & PRIORITY_FLAG != 0 {
      payload.extend(one(rnd, &numbers).to_be_bytes());
      payload.push(rnd() as u8);
    }
    match kind {
      DATA => payload.extend(vec![b'd'; (rnd() % 3000) as usize]),
      HEADERS | CONTINUATION => payload.extend(any_block(rnd, raw)),
      PUSH_PROMISE => {
        payload.extend(one(rnd, &numbers).to_be_bytes());
        payload.extend(any_block(rnd, raw));
      },
      PRIORITY => {
        payload.extend(one(rnd, &[stream, 0, 1, 0x8000_0001]).to_be_bytes());
        payload.push(rnd() as u8);
      },
      RST_STREAM | WINDOW_UPDATE => payload.extend(one(rnd, &numbers).to_be_bytes()),
      SETTINGS => {
        for _ in 0 .. rnd() % 4 {
          payload.extend((rnd() as u16 % 9).to_be_bytes());
          payload.extend(one(rnd, &numbers).to_be_bytes());
        }
      },
      PING => payload.extend(rnd().to_be_bytes()),
      GOAWAY => {
        payload.extend(one(rnd, &numbers).to_be_bytes());
        payload.extend(one(rnd, &numbers).to_be_bytes());
        payload.extend_from_slice(b"debug");
      },
      _ => payload.extend(vec![0; (rnd() % 20) as usize]),
    }
    payload.extend(vec![0; usize::from(padding)]);
    // A payload that is not as long as its kind's, and a length that is not the payload's.
    if rnd().is_multiple_of(12) {
      payload.truncate((rnd() % (payload.len() as u64 + 1)) as usize);
    }
    if rnd().is_multiple_of(24) {
      payload.push(rnd() as u8);
    }
    let len = if rnd().is_multiple_of(40) {
      one(rnd, &[0, 1, 9, 16_384, 16_385, 0xff_ffff])
    } else {
      payload.len()
    };
    let mut frame = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
  }

  /// What a client has going, as far as it knows.
  struct Client {
    /// The stream of its next request.
    next: u32,
    /// The streams whose request has not ended.
    open: Vec<u32>,
    /// The stream whose header block it has not ended, and the rest of the block.
    block: Option<(u32, Vec<u8>)>,
  }

  /// A header block of `stream` as a client may frame it: in a `HEADERS` frame, with padding
  /// or a priority now and then, and in `CONTINUATION` frames after it now and then, the last
  /// of which it may keep for later.
  fn block_frames(
    rnd: &mut impl FnMut() -> u64,
    client: &mut Client,
    stream: u32,
    end_stream: u8,
    block: &[u8],
  ) -> Vec<u8> {
    let at = if rnd().is_multiple_of(5) {
      (rnd() % (block.len() as u64 + 1)) as usize
    } else {
      block.len()
    };
    let mut flags = end_stream;
    let mut payload = Vec::new();
    let pad = if rnd().is_multiple_of(8) {
      flags |= PADDED;
      let pad = (rnd() % 4) as u8;
      payload.push(pad);
      pad
    } else {
      0
    };
    if rnd().is_multiple_of(8) {
      flags |= PRIORITY_FLAG;
      payload.extend([0, 0, 0, 0, 16]);
    }
    payload.extend_from_slice(&block[.. at]);
    payload.extend(std::iter::repeat_n(0, usize::from(pad)));
    if at == block.len() && !rnd().is_multiple_of(16) {
      return frame(HEADERS, flags | END_HEADERS, stream, &payload);
    }
    let mut frames = frame(HEADERS, flags, stream, &payload);
    client.block = Some((stream, block[at ..].to_vec()));
    // The rest at once, more often than not.
    while client.block.is_some() && !rnd().is_multiple_of(3) {
      frames.extend(continuation(rnd, client));
    }
    frames
  }

  /// A `CONTINUATION` frame with some of the block the client has not ended, or all of it.
  fn continuation(rnd: &mut impl FnMut() -> u64, client: &mut Client) -> Vec<u8> {
    let Some((stream, rest)) = client.block.take() else {
      return Vec::new();
    };
    let n = if rnd().is_multiple_of(2) {
      rest.len()
    } else {
      (rnd() % (rest.len() as u64 + 1)) as usize
    };
    if n == rest.len() && !rnd().is_multiple_of(8) {
      return frame(CONTINUATION, END_HEADERS, stream, &rest);
    }
    let out = frame(CONTINUATION, 0, stream, &rest[.. n]);
    client.block = Some((stream, rest[n ..].to_vec()));
    out
  }

  /// A frame that a client may well send next.
  fn fair_frame(rnd: &mut impl FnMut() -> u64, raw: &mut Raw, client: &mut Client) -> Vec<u8> {
    // A block that is open goes on, but for the client that forgets it now and then.
    if client.block.is_some() && !rnd().is_multiple_of(12) {
      return continuation(rnd, client);
    }
    let open = (!client.open.is_empty()).then(|| (rnd() % client.open.len() as u64) as usize);
    match (rnd() % 12, open) {
      (5 ..= 7, Some(i)) => {
        let stream = client.open[i];
        let end = rnd().is_multiple_of(3);
        if end {
          client.open.swap_remove(i);
        }
        if end && rnd().is_multiple_of(4) {
          let block = raw.block(&[("x-trailer", "1"), ("x-more", "of them")]);
          return block_frames(rnd, client, stream, END_STREAM, &block);
        }
        let data = vec![b'd'; one(rnd, &[0, 1, 10, 100, 100, 1000, 5000, 16_384])];
        frame(DATA, if end { END_STREAM } else { 0 }, stream, &data)
      },
      (8, _) => {
        let stream = open.map_or(0, |i| client.open[i]);
        let by = one(rnd, &[1u32, 1000, 65_535]);
        frame(WINDOW_UPDATE, 0, one(rnd, &[0, stream]), &by.to_be_bytes())
      },
      (9, _) => frame(PING, one(rnd, &[0, ACK]), 0, &rnd().to_be_bytes()),
      (10, _) => {
        let mut payload = Vec::new();
        for _ in 0 .. rnd() % 3 {
          let (id, value) = one(
            rnd,
            &[
              (1u16, 0u32),
              (1, 4096),
              (2, 0),
              (3, 100),
              (4, 0),
              (4, 65_535),
              (4, 1 << 20),
              (5, 16_384),
              (5, 65_536),
              (6, 100),
            ],
          );
          payload.extend(id.to_be_bytes());
          payload.extend(value.to_be_bytes());
        }
        frame(SETTINGS, 0, 0, &payload)
      },
      (11, Some(i)) => {
        let stream = client.open.swap_remove(i);
        frame(RST_STREAM, 0, stream, &one(rnd, &[0u32, 8]).to_be_bytes())
      },
      (11, None) => frame(PRIORITY, 0, client.next, &[0, 0, 0, 0, 16]),
      _ => {
        let stream = client.next;
        client.next += 2;
        let end = rnd().is_multiple_of(2);
        if !end {
          client.open.push(stream);
        }
        let mut pairs = vec![
          (":method", one(rnd, &["GET", "POST", "HEAD", "PUT"])),
          (":scheme", "http"),
          (":authority", "h"),
          (
            ":path",
            one(rnd, &["/", "/a?b=c", "/a/long/path/of/segments"]),
          ),
        ];
        for _ in 0 .. rnd() % 4 {
          pairs.push(one(
            rnd,
            &[
              ("x-a", "b"),
              ("cookie", "a=b"),
              ("cookie", "c=d"),
              ("te", "trailers"),
              ("accept", "*/*"),
              ("content-type", "application/grpc"),
            ],
          ));
        }
        if !end && rnd().is_multiple_of(4) {
          pairs.push(("content-length", one(rnd, &["0", "5", "5000"])));
        }
        let block = raw.block(&pairs);
        let end = if end { END_STREAM } else { 0 };
        block_frames(rnd, client, stream, end, &block)
      },
    }
  }

  /// Connections of frames at random, most of them what a client sends or nearly, with what a
  /// connection manager does to their streams in between: the codec fails or resets what it must,
  /// and what it writes is frames.
  #[test]
  fn frames_at_random_are_read_or_refused() {
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut rnd = move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    };
    let rnd = &mut rnd;
    let headers = |pairs: &[(&str, &str)]| {
      let mut h = HeaderMap::new();
      for (k, v) in pairs {
        h.add(k.as_bytes(), v.as_bytes());
      }
      h
    };
    let responses = [
      headers(&[(":status", "200"), ("x-a", "b")]),
      headers(&[
        (":status", "101"),
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
      ]),
      headers(&[(":status", "204"), ("content-length", "0")]),
      headers(&[("x-no-status", "1")]),
    ];
    let informational = headers(&[(":status", "100")]);
    let trailers = [headers(&[("grpc-status", "0")]), HeaderMap::new()];
    let (mut requests, mut bodies, mut errors, mut resets) = (0, 0, 0, 0);
    let (mut begun, mut trailers_read) = (0, 0);
    for round in 0 .. 10_000 {
      let mut raw = Raw::with(&Http2Settings {
        max_concurrent_streams: one(rnd, &[1, 2, 1024, 1024, 1024, 1024]),
        initial_stream_window_size: one(rnd, &[100, 65_535, 65_535, 16 << 20, 16 << 20, 16 << 20]),
        initial_connection_window_size: one(rnd, &[1000, 65_535, 24 << 20, 24 << 20, 24 << 20]),
        hpack_table_size: one(rnd, &[0, 100, 4096, 4096]),
        max_header_list_size: one(rnd, &[100, 60 * 1024, 60 * 1024]),
        max_headers_count: one(rnd, &[3, 100, 100]),
        underscores: one(
          rnd,
          &[
            UnderscoreAction::Allow,
            UnderscoreAction::Allow,
            UnderscoreAction::Drop,
            UnderscoreAction::Reject,
          ],
        ),
        stream_error_on_invalid_http_message: round % 2 == 0,
        allow_connect: round % 3 == 0,
        keepalive: None,
        max_empty_frames: one(rnd, &[1, 1, 100]),
        max_priority_frames_per_stream: one(rnd, &[2, 100, 100]),
        max_window_updates_per_data_frame: one(rnd, &[1, 10, 10]),
        max_outbound_frames: one(rnd, &[3, 10000, 10000]),
        max_outbound_control_frames: one(rnd, &[2, 1000, 1000]),
        plain_strings: round % 5 == 0,
        stream_reset_burst: if round % 7 == 0 { 2 } else { 1000 },
        stream_reset_rate: if round % 2 == 0 { 0 } else { 33 },
        max_header_field: one(rnd, &[40, 65536, 65536]),
        custom_settings: if round % 11 == 0 {
          vec![(0x99, 1), (0x5, 20_000)]
        } else {
          Vec::new()
        },
      });
      let mut client = Client {
        next: 1,
        open: Vec::new(),
        block: None,
      };
      let mut streams: Vec<StreamId> = vec![1];
      for _ in 0 .. 1 + rnd() % 40 {
        let mut bytes = Vec::new();
        for _ in 0 .. 1 + rnd() % 3 {
          // One frame in forty is one no client sends.
          let hostile = rnd().is_multiple_of(40);
          bytes.extend(
            if hostile {
              any_frame(rnd, &mut raw)
            } else {
              fair_frame(rnd, &mut raw, &mut client)
            },
          );
        }
        if rnd().is_multiple_of(100) {
          let at = (rnd() % bytes.len() as u64) as usize;
          bytes[at] = rnd() as u8;
        }
        // In the pieces a connection reads them in.
        let mut rest = &bytes[..];
        while !rest.is_empty() {
          let n = if rnd().is_multiple_of(4) {
            1 + (rnd() % rest.len() as u64) as usize
          } else {
            rest.len()
          };
          raw.server.dispatch(&rest[.. n], false);
          rest = &rest[n ..];
        }
        for event in raw.events() {
          match event {
            Http2Event::Headers { stream, .. } => {
              requests += 1;
              streams.push(stream);
            },
            // A stream whose headers are still coming can be answered, or reset.
            Http2Event::Begin { stream } => {
              begun += 1;
              streams.push(stream);
            },
            Http2Event::Data { .. } => bodies += 1,
            Http2Event::Reset { .. } => resets += 1,
            Http2Event::Error { .. }
            | Http2Event::Flood { .. }
            | Http2Event::Unreadable { .. }
            | Http2Event::Invalid { .. } => errors += 1,
            Http2Event::Trailers { .. } => trailers_read += 1,
            Http2Event::Details { .. } => {},
          }
        }
        // What a connection manager does, to a stream that may be gone by now.
        let stream = one(rnd, &streams);
        let body = vec![b'r'; one(rnd, &[0, 1, 100, 20_000, 100_000])];
        match rnd() % 16 {
          0 => raw.server.encode_headers(
            stream,
            one(rnd, &responses.each_ref()),
            rnd().is_multiple_of(2),
          ),
          1 => raw
            .server
            .encode_data(stream, &body, rnd().is_multiple_of(2)),
          2 => raw
            .server
            .encode_trailers(stream, one(rnd, &trailers.each_ref())),
          3 => {
            raw.server.encode_headers(stream, &responses[0], false);
            raw
              .server
              .encode_data(stream, &body, rnd().is_multiple_of(2));
          },
          4 => raw.server.reset(stream),
          5 => raw.server.read_disable(stream, rnd().is_multiple_of(2)),
          6 => raw.server.flush_timeout(stream),
          7 => raw.server.set_flush_timeout(stream, rnd() % 1000),
          8 => raw.server.ping(rnd()),
          9 => raw.server.encode_informational(stream, &informational),
          10 if rnd().is_multiple_of(8) => raw.server.shutdown_notice(),
          11 if rnd().is_multiple_of(8) => raw.server.go_away_now(),
          _ => {},
        }
        // What the codec wrote is whole frames.
        frames(&raw.server.take_output());
        raw.server.take_stream_ends();
        raw.server.take_flush_timers();
        raw.server.take_watermarks();
        raw.server.take_counts();
        raw.server.take_received();
      }
      raw.server.dispatch(&[], rnd().is_multiple_of(2));
      raw.events();
      frames(&raw.server.take_output());
    }
    // Requests were read whole, and connections failed.
    assert!(
      requests > 20_000 && bodies > 4000 && errors > 1000 && resets > 1000,
      "{requests} {bodies} {errors} {resets}"
    );
    // Streams began before their headers were all in, and trailers were read.
    assert!(
      begun > 5000 && trailers_read > 300,
      "{begun} {trailers_read}"
    );
  }

  #[test]
  fn the_end_of_the_input_resets_the_open_streams() {
    let mut r = Raw::new();
    r.request(1, GET, false);
    r.request(3, GET, false);
    r.events();
    r.server.dispatch(&[], true);
    assert!(r.server.is_closed());
    assert_eq!(
      r.events(),
      [
        Http2Event::Reset {
          stream: 3,
          remote: true
        },
        Http2Event::Reset {
          stream: 1,
          remote: true
        }
      ]
    );
  }
}
