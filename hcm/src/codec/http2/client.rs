//! The upstream HTTP/2 codec: the client end of an HTTP/2 connection (RFC 9113) on the bytes Envoy
//! reads and writes. Each stream that shares the connection sends one request on it. A response
//! body comes up as the very bytes Envoy read, and a request body goes out as the very bytes it is
//! given, with the frames written around them.

use super::server::{
  fixed_len,
  split_front,
  valid_name,
  valid_value,
  Head,
  Wire,
  ACK,
  COMPRESSION_ERROR,
  CONTINUATION,
  DATA,
  DEFAULT_WINDOW,
  END_HEADERS,
  END_STREAM,
  ENHANCE_YOUR_CALM,
  FLOW_CONTROL_ERROR,
  FRAME_SIZE_ERROR,
  GOAWAY,
  HEADERS,
  MAX_FRAME,
  MAX_SETTINGS,
  MAX_WINDOW,
  PADDED,
  PING,
  PRIORITY,
  PROTOCOL_ERROR,
  PUSH_PROMISE,
  REFUSED_STREAM,
  RST_STREAM,
  SETTINGS,
  STREAM_CLOSED,
  WINDOW_UPDATE,
};
use super::{Http2Settings, CONNECTION_HEADERS};
use crate::body::Body;
use crate::codec::hpack::{check_partial, field_needs, Checked, Decoder, Encoder};
use crate::codec::http1::ClientEvent;
use crate::codec::CodecError;
use crate::headers::HeaderMap;
use crate::queue::Queue;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const CANCEL: u32 = 0x8;

/// A connection stops taking streams well before it runs out of stream IDs.
const MAX_STREAMS_PER_CONNECTION: u32 = 1 << 29;

/// How many times nghttp2 reads on for the head of a `CONTINUATION` frame of one block, as
/// Envoy's codec sets its client's `max_continuations`.
const MAX_CONTINUATIONS: u32 = 1024;

/// An RST_STREAM error code.
const INTERNAL_ERROR: u32 = 0x2;

/// What the codec reads next.
enum Read {
  /// A frame header, the start of which may wait in `buf`.
  Head,
  /// The payload of a frame other than `DATA`, the start of which may wait in `buf`.
  Payload(Head),
  /// The payload of a `HEADERS` or `CONTINUATION` frame.
  Block(BlockIn),
  /// A `PUSH_PROMISE` frame, until its promised stream id is in.
  Promise(Head),
  /// The payload of a `DATA` frame, which goes on to its stream as it comes.
  Data(DataIn),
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

/// A header block, from the head of its `HEADERS` frame to the end of the frame that ends it.
struct Block {
  stream: u32,
  end_stream: bool,
  /// The start of a field whose end is in a frame to come.
  rest: Vec<u8>,
  /// How many bytes of `rest` the field takes at least, before which it is not read again.
  need: usize,
  /// How far the strings of the field in `rest` were checked as they came.
  checked: Checked,
  /// The block had a header, after which it may not resize the table.
  headers: bool,
  /// What the block's headers go to, or `None` once it is read for the table alone.
  sink: Option<ResponseSink>,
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

/// What ends a request the codec has not all written.
enum End {
  /// Its body, or `END_STREAM` on its own.
  Data,
  Trailers(HeaderMap),
}

/// What the stream reads next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recv {
  /// The response headers, after any informational ones.
  Headers,
  /// The body, then maybe trailers.
  Body,
  /// Nothing: the response ended, or the stream failed.
  Done,
}

/// The request line of a request, as `h2` sends it.
struct Pseudo {
  method: SmallVec<[u8; 8]>,
  scheme: SmallVec<[u8; 8]>,
  authority: Option<SmallVec<[u8; 32]>>,
  path: SmallVec<[u8; 64]>,
}

/// Whether `name`, lower-cased, is one the `http` crate takes, without the copy it makes of a name
/// it does not know.
fn header_name(name: &[u8]) -> bool {
  name.len() < 1 << 16 && valid_name(name)
}

/// Why a response's header block, or its trailers', ends for its stream before its last header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
  /// nghttp2 refused a header, and resets the stream with `PROTOCOL_ERROR`.
  Malformed,
  /// A header went past Envoy's limits of a response's headers.
  Overflow,
}

/// nghttp2's `content_length` of a stream, as a block sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Length {
  None,
  Some(u64),
  /// Trailers come after the response set one, or after it took none: whether it did.
  Taken(bool),
}

/// Reads a response's header block, or its trailers', as nghttp2 checks each header and then as
/// Envoy's codec saves it: the cookies joined, and the headers Envoy keeps inline joined after
/// `,`, within the limits of a response's headers. The first header that fails ends the block for
/// the stream.
struct ResponseSink {
  headers: HeaderMap,
  trailers: bool,
  length: Length,
  status: Option<u16>,
  /// A regular header came, after which no pseudo-header may.
  regular: bool,
  cookies: Vec<u8>,
  cookie_count: usize,
  /// What Envoy's `byteSize` of the headers is.
  bytes: usize,
  max_bytes: usize,
  max_count: usize,
  stop: Option<Stop>,
}

impl ResponseSink {
  fn field(&mut self, name: &[u8], value: &[u8]) {
    if self.stop.is_none() {
      self.stop = self.take(name, value).err();
    }
  }

  fn take(&mut self, name: &[u8], value: &[u8]) -> Result<(), Stop> {
    // `nghttp2_http_on_header`, then `http_response_on_header`.
    if let Some(pseudo) = name.strip_prefix(b":") {
      if self.trailers
        || self.regular
        || pseudo != b"status"
        || self.status.is_some()
        || !valid_value(value)
        || value.len() != 3
      {
        return Err(Stop::Malformed);
      }
      let code = parse_uint(value).ok_or(Stop::Malformed)?;
      if code == 101 {
        return Err(Stop::Malformed);
      }
      self.status = Some(code as u16);
    } else {
      if !valid_name(name) || !valid_value(value) {
        return Err(Stop::Malformed);
      }
      self.regular = true;
      if CONNECTION_HEADERS.contains(&name)
        || (name == b"te" && !value.eq_ignore_ascii_case(b"trailers"))
      {
        return Err(Stop::Malformed);
      }
      if name == b"content-length" && !self.content_length(value)? {
        // nghttp2 takes out the length of nothing of a `204`.
        return Ok(());
      }
    }
    // Envoy's `saveHeader`, then `checkHeaderLimits`.
    if name == b"cookie" {
      if !self.cookies.is_empty() {
        self.cookies.extend_from_slice(b"; ");
      }
      self.cookies.extend_from_slice(value);
      self.cookie_count += 1;
    } else {
      self.bytes += if self.trailers {
        self.headers.add_response_trailer_sized(name, value)
      } else {
        self.headers.add_response_header_sized(name, value)
      };
    }
    if self.bytes + self.cookies.len() > self.max_bytes
      || self.headers.len() + self.cookie_count > self.max_count
    {
      return Err(Stop::Overflow);
    }
    Ok(())
  }

  /// nghttp2's `content-length` of a response, or of its trailers with the status of the response:
  /// whether the header stays.
  fn content_length(&mut self, value: &[u8]) -> Result<bool, Stop> {
    let taken = match self.length {
      Length::None => false,
      Length::Some(_) => true,
      Length::Taken(taken) => taken,
    };
    if !self.trailers {
      match self.status {
        Some(204) => {
          if taken || value != b"0" {
            return Err(Stop::Malformed);
          }
          self.length = Length::Some(0);
          return Ok(false);
        },
        Some(100 ..= 199) => return Err(Stop::Malformed),
        _ => {},
      }
    }
    if taken {
      return Err(Stop::Malformed);
    }
    self.length = Length::Some(parse_uint(value).ok_or(Stop::Malformed)?);
    Ok(true)
  }
}

/// nghttp2's `parse_uint`: digits, leading zeros and all, of a value that fits an `int64_t`.
fn parse_uint(v: &[u8]) -> Option<u64> {
  if v.is_empty() {
    return None;
  }
  v.iter()
    .try_fold(0i64, |n, &d| {
      if !d.is_ascii_digit() {
        return None;
      }
      n.checked_mul(10)?.checked_add(i64::from(d - b'0'))
    })
    .map(|n| n as u64)
}

/// Whether the URI parser takes `path` as it is: a path and query that starts with `/`, of bytes
/// it needs no check of, and no fragment to cut.
fn plain_path(path: &[u8]) -> bool {
  path.first() == Some(&b'/')
    && path.len() < 1 << 15
    && path.iter().all(
      |&b| matches!(b, 0x21 | 0x24 ..= 0x3B | 0x3D | 0x3F ..= 0x5F | 0x61 ..= 0x7A | 0x7C | 0x7E),
    )
}

/// Whether the URI parser takes `authority` as it is: a host name or IPv4 address, and maybe a
/// port.
fn plain_authority(authority: &[u8]) -> bool {
  let (host, port) = match authority.iter().position(|&b| b == b':') {
    Some(i) => (&authority[.. i], Some(&authority[i + 1 ..])),
    None => (authority, None),
  };
  !host.is_empty()
    && host
      .iter()
      .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    && port.is_none_or(|p| (1 ..= 5).contains(&p.len()) && p.iter().all(u8::is_ascii_digit))
}

impl Pseudo {
  /// The pseudo-headers of `h`, or `None` if they do not make a request: `h2` sends the URI it is
  /// given, which must be valid.
  fn of(h: &HeaderMap) -> Option<Self> {
    let method = http::Method::from_bytes(h.get(b":method")?).ok()?;
    let authority = h.get(b":authority").or_else(|| h.get(b"host"));
    let path = h.get(b":path").unwrap_or(b"/");
    let scheme = h.get(b":scheme").unwrap_or(b"http");
    // What the parser takes as it is goes as it is, without the copies the parser makes.
    if plain_path(path)
      && authority.is_none_or(|a| plain_authority(a) && matches!(scheme, b"http" | b"https"))
    {
      return Some(Self {
        method: SmallVec::from_slice(method.as_str().as_bytes()),
        scheme: SmallVec::from_slice(if authority.is_some() { scheme } else { b"http" }),
        authority: authority.map(SmallVec::from_slice),
        path: SmallVec::from_slice(path),
      });
    }
    Self::parsed(method, authority, scheme, path)
  }

  /// [`Pseudo::of`] by the URI parser.
  fn parsed(
    method: http::Method,
    authority: Option<&[u8]>,
    scheme: &[u8],
    path: &[u8],
  ) -> Option<Self> {
    let mut uri = http::Uri::builder();
    if let Some(a) = authority {
      uri = uri.scheme(scheme).authority(a);
    }
    let uri = uri.path_and_query(path).build().ok()?;
    let mut path: SmallVec<[u8; 64]> = SmallVec::from_slice(
      uri
        .path_and_query()
        .map_or(&b""[..], |p| p.as_str().as_bytes()),
    );
    if path.is_empty() && method != http::Method::OPTIONS && method != http::Method::CONNECT {
      path = SmallVec::from_slice(b"/");
    }
    Some(Self {
      method: SmallVec::from_slice(method.as_str().as_bytes()),
      // A request without an authority goes as `h2` forwards an HTTP/1 one: over `http`.
      scheme: SmallVec::from_slice(uri.scheme_str().unwrap_or("http").as_bytes()),
      authority: uri
        .authority()
        .map(|a| SmallVec::from_slice(a.as_str().as_bytes())),
      path,
    })
  }
}

struct Stream {
  /// The request headers, while the stream waits for the peer's limit of streams to open.
  waiting: Option<(Pseudo, HeaderMap, bool)>,
  /// Its `HEADERS` went, and it counts against the peer's limit until it closes.
  open: bool,
  /// What the stream may still send.
  send_window: i64,
  /// The request's body waiting for the windows.
  queue: Queue<[Option<Body>; 2]>,
  /// The bytes of `queue`.
  queued: usize,
  /// `queued` went over the high watermark and not yet back to the low one.
  above: bool,
  /// What `queued` went over or back under since the stream's client last took it: `true` for
  /// the high watermark, `false` for the low one.
  watermarks: SmallVec<[bool; 2]>,
  /// The request ended in the codec: once the queue goes, this goes.
  end: Option<End>,
  /// `END_STREAM` went, or the stream was reset: nothing more goes.
  send_done: bool,
  /// It is in the line of streams waiting for the connection's window.
  blocked: bool,
  recv: Recv,
  /// What the peer may still send.
  recv_window: i64,
  /// What was taken and not yet given back to the peer's window.
  unacked: usize,
  /// What is left of the response's `content-length`; a `HEAD` request's response has none.
  content_left: Option<u64>,
  /// The bytes of data the response had.
  received: u64,
  head: bool,
  events: VecDeque<ClientEvent>,
  failed: bool,
  /// It no longer counts against the peer's limit.
  closed: bool,
  /// The last data event is of a frame that is not over, and waits for the rest of it: Envoy's
  /// codec decodes the data of a frame once all of the frame is in, padding and all, as nghttp2
  /// tells it the padding then.
  frame_open: bool,
  /// The codec reset the stream for an error of the peer's.
  reset_sent: bool,
}

/// An HTTP/2 upstream connection, which the streams sharing it hold.
struct Core {
  read: Read,
  /// The start of a frame header or payload that came in pieces.
  buf: Vec<u8>,
  /// The header block being read, from its `HEADERS` frame to the end of its last frame.
  block: Option<Block>,
  /// Where the frames written before the read being dispatched end.
  read_mark: Option<(usize, usize)>,
  /// The streams the codec reset in the read being dispatched.
  reset_in_read: SmallVec<[u32; 2]>,
  /// The last stream the peer's `GOAWAY` named.
  remote_last_stream: u32,
  decoder: Decoder,
  encoder: Encoder,
  max_header_list_size: usize,
  /// `max_headers_count`: how many headers a response may have, and how many trailers.
  max_headers_count: usize,
  /// How many times the head of a `CONTINUATION` frame of the block was read on for.
  continuations: u32,
  /// The client's `SETTINGS` the peer has yet to acknowledge.
  settings_unacked: u32,
  /// The peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL`, which it may not take back.
  connect_protocol: bool,
  /// The peer's `SETTINGS_NO_RFC7540_PRIORITIES`, which it may not change once its first
  /// `SETTINGS` set it, or left it 0.
  no_rfc7540_priorities: Option<u32>,
  /// `ProtocolConstraints`' counts of what the peer sent, and of the streams that count for it:
  /// those begun and not closed.
  empty_frames: u32,
  priority_frames: u64,
  window_update_frames: u64,
  constrained_streams: u64,
  max_empty_frames: u32,
  max_priority_frames_per_stream: u64,
  max_window_updates_per_data_frame: u64,
  /// The peer's first `SETTINGS` came, which must come first.
  settled: bool,
  /// Nothing more is read or written.
  closed: bool,
  /// The peer went away: no stream opens on the connection again.
  gone: bool,
  streams: crate::id_map::IdMap<u32, Stream>,
  next_id: u32,
  /// The streams the connection opened, on earlier tries included.
  opened: u32,
  /// The open streams, which the peer's limit counts.
  active: usize,
  /// The streams waiting for the peer's limit, in order.
  waiting: VecDeque<u32>,
  peer_max_streams: usize,
  recv_window: i64,
  initial_connection_window: i64,
  initial_stream_window: i64,
  /// What was taken on the connection and not yet given back to the peer's window.
  unacked: usize,
  send_window: i64,
  /// The window the peer gives each stream, by its `SETTINGS`.
  peer_initial_window: i64,
  peer_max_frame: usize,
  /// The streams waiting for the connection's window, in turn.
  blocked: VecDeque<u32>,
  wire: Wire,
  /// The high watermark of a stream's body waiting for the windows, which Envoy's codec sets
  /// `pending_send_data_`'s to the initial stream window, or 0 for none.
  stream_limit: usize,
  /// The watermarks the streams' clients have yet to take.
  watermarked: usize,
}

/// The event queues of streams that went a worker keeps, as many as the streams in flight on its
/// connections may take.
const SPARE_EVENTS: usize = 64;

/// The most events a kept queue has room for, as many as a response of a few messages read at once
/// queues, so that the queue of a long stream does not stay.
const MOST_EVENTS: usize = 16;

thread_local! {
  /// The event queues of streams that went, for the next streams.
  static EVENT_QUEUES: std::cell::RefCell<Vec<VecDeque<ClientEvent>>> =
    const { std::cell::RefCell::new(Vec::new()) };
}

/// An empty event queue, one this worker kept if there is one.
fn event_queue() -> VecDeque<ClientEvent> {
  EVENT_QUEUES
    .try_with(|queues| queues.borrow_mut().pop())
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// Keeps the queue of a stream that went, for the next stream, unless it is long.
fn keep_event_queue(mut events: VecDeque<ClientEvent>) {
  if events.capacity() == 0 || events.capacity() > MOST_EVENTS {
    return;
  }
  // The events go before the queues are borrowed, as their maps go back to the worker too.
  events.clear();
  let _ = EVENT_QUEUES.try_with(|queues| {
    let mut queues = queues.borrow_mut();
    if queues.capacity() == 0 {
      queues.reserve_exact(SPARE_EVENTS);
    }
    if queues.len() < SPARE_EVENTS {
      queues.push(events);
    }
  });
}

/// How many event queues this worker keeps.
#[cfg(test)]
fn kept_event_queues() -> usize {
  EVENT_QUEUES.with_borrow(Vec::len)
}

impl Core {
  /// A connection, which begins with the preface and the client's `SETTINGS`, as Envoy's codec
  /// begins one with these settings.
  fn new(settings: &Http2Settings) -> Self {
    let mut core = Self {
      read: Read::Head,
      buf: Vec::new(),
      block: None,
      read_mark: None,
      reset_in_read: SmallVec::new(),
      remote_last_stream: 0x7fff_ffff,
      decoder: {
        let mut d = Decoder::new(settings.hpack_table_size as usize);
        d.set_max_string(settings.max_header_field);
        d
      },
      encoder: Encoder::default(),
      max_header_list_size: settings.max_header_list_size as usize,
      max_headers_count: settings.max_headers_count as usize,
      continuations: 0,
      settings_unacked: 1,
      connect_protocol: false,
      no_rfc7540_priorities: None,
      empty_frames: 0,
      priority_frames: 0,
      window_update_frames: 0,
      constrained_streams: 0,
      max_empty_frames: settings.max_empty_frames,
      max_priority_frames_per_stream: u64::from(settings.max_priority_frames_per_stream),
      max_window_updates_per_data_frame: u64::from(settings.max_window_updates_per_data_frame),
      settled: false,
      closed: false,
      gone: false,
      streams: Default::default(),
      next_id: 1,
      opened: 0,
      active: 0,
      waiting: VecDeque::new(),
      peer_max_streams: usize::MAX,
      recv_window: DEFAULT_WINDOW,
      initial_connection_window: i64::from(settings.initial_connection_window_size)
        .max(DEFAULT_WINDOW),
      initial_stream_window: i64::from(settings.initial_stream_window_size),
      unacked: 0,
      send_window: DEFAULT_WINDOW,
      peer_initial_window: DEFAULT_WINDOW,
      peer_max_frame: MAX_FRAME,
      blocked: VecDeque::new(),
      wire: Wire::default(),
      stream_limit: settings.initial_stream_window_size as usize,
      watermarked: 0,
    };
    core.wire.out.extend_from_slice(PREFACE);
    // `sendSettingsHelper`: push off, then the named parameters, in its order.
    let params = [
      (0x2u16, 0),
      (0x1, settings.hpack_table_size),
      (0x8, 0),
      (0x3, settings.max_concurrent_streams),
      (0x4, settings.initial_stream_window_size),
    ];
    core.wire.head(params.len() * 6, SETTINGS, 0, 0);
    for (id, value) in params {
      core.wire.out.extend_from_slice(&id.to_be_bytes());
      core.wire.out.extend_from_slice(&value.to_be_bytes());
    }
    let more = core.initial_connection_window - DEFAULT_WINDOW;
    if more > 0 {
      core.recv_window += more;
      core.window_update(0, more as u32);
    }
    core
  }

  fn alive(&self) -> bool {
    !self.closed && !self.gone
  }

  fn can_open(&self) -> bool {
    self.alive() && self.opened < MAX_STREAMS_PER_CONNECTION && self.waiting.is_empty()
  }

  /// What to write: the frames, with the body pieces in them as they are.
  fn take_output(&mut self) -> Body {
    self.wire.take().pop().unwrap_or_default()
  }

  /// Opens a stream for a request, which waits if the peer's limit of streams is reached.
  fn start_stream(&mut self, pseudo: Pseudo, headers: &HeaderMap, end_stream: bool) -> Option<u32> {
    if !self.alive()
      || self.opened >= MAX_STREAMS_PER_CONNECTION
      || self.next_id > MAX_WINDOW as u32
    {
      return None;
    }
    let id = self.next_id;
    self.next_id += 2;
    self.opened += 1;
    let head = pseudo.method[..] == b"HEAD"[..];
    self.streams.insert(
      id,
      Stream {
        waiting: None,
        open: false,
        send_window: self.peer_initial_window,
        queue: Queue::new(),
        queued: 0,
        above: false,
        watermarks: SmallVec::new(),
        end: end_stream.then_some(End::Data),
        send_done: false,
        blocked: false,
        recv: Recv::Headers,
        recv_window: self.initial_stream_window,
        unacked: 0,
        content_left: head.then_some(0),
        received: 0,
        head,
        events: event_queue(),
        failed: false,
        closed: false,
        frame_open: false,
        reset_sent: false,
      },
    );
    self.constrained_streams += 1;
    if self.active >= self.peer_max_streams || !self.waiting.is_empty() {
      if let Some(s) = self.streams.get_mut(&id) {
        s.waiting = Some((pseudo, headers.clone(), end_stream));
      }
      self.waiting.push_back(id);
    } else {
      self.open(id, &pseudo, headers, end_stream);
    }
    Some(id)
  }

  fn open(&mut self, id: u32, pseudo: &Pseudo, headers: &HeaderMap, end_stream: bool) {
    self.active += 1;
    if let Some(s) = self.streams.get_mut(&id) {
      s.open = true;
    }
    self.write_request_headers(id, pseudo, headers, end_stream);
    if end_stream {
      self.end_written(id);
    } else {
      self.send_stream(id);
    }
  }

  /// The streams that waited for the peer's limit open while it allows.
  fn open_waiting(&mut self) {
    while self.active < self.peer_max_streams && self.alive() {
      let Some(id) = self.waiting.pop_front() else {
        return;
      };
      let Some((pseudo, headers, end_stream)) =
        self.streams.get_mut(&id).and_then(|s| s.waiting.take())
      else {
        continue;
      };
      self.open(id, &pseudo, &headers, end_stream);
    }
  }

  /// The stream no longer counts against the peer's limit.
  fn close_stream(&mut self, id: u32) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if std::mem::replace(&mut s.closed, true) {
      return;
    }
    s.send_done = true;
    s.queue.clear();
    s.queued = 0;
    s.above = false;
    self.watermarked -= s.watermarks.len();
    s.watermarks.clear();
    s.end = None;
    if s.open {
      self.active -= 1;
    }
    s.unacked = 0;
    // `ProtocolConstraints::decrementActiveStreamCount`: a stream that closes takes what it
    // allowed off the counts.
    self.constrained_streams = self.constrained_streams.saturating_sub(1);
    self.priority_frames = self
      .priority_frames
      .saturating_sub(self.max_priority_frames_per_stream);
    self.window_update_frames = self.window_update_frames.saturating_sub(2);
    self.open_waiting();
  }

  /// The stream is over on both sides once the response and the request ended.
  fn maybe_closed(&mut self, id: u32) {
    if self
      .streams
      .get(&id)
      .is_some_and(|s| s.send_done && s.recv == Recv::Done)
    {
      self.close_stream(id);
    }
  }

  /// The stream fails with `error`, unless it is over.
  fn fail_stream(&mut self, id: u32, error: CodecError) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.recv != Recv::Done {
      // The data of a frame that never ended is never decoded.
      if std::mem::take(&mut s.frame_open) {
        s.events.pop_back();
      }
      s.recv = Recv::Done;
      s.failed = true;
      s.events.push_back(ClientEvent::Error(error));
    }
    self.close_stream(id);
  }

  /// Letting go of the stream `id` now resets it, as it is not over.
  fn resets_on_release(&self, id: u32) -> bool {
    self
      .streams
      .get(&id)
      .is_some_and(|s| !s.closed && s.open && !self.closed)
  }

  /// The client of `id` is gone: the stream is forgotten, and reset if it is not over.
  fn release(&mut self, id: u32) {
    if !self.streams.contains_key(&id) {
      return;
    }
    if self.resets_on_release(id) {
      self.write_rst(id, CANCEL);
    }
    self.close_stream(id);
    self.waiting.retain(|w| *w != id);
    self.blocked.retain(|b| *b != id);
    if let Some(s) = self.streams.remove(&id) {
      keep_event_queue(s.events);
    }
  }

  fn send_data(&mut self, id: u32, data: Body, end_stream: bool) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.send_done || s.end.is_some() {
      return;
    }
    if !data.is_empty() {
      s.queued += data.len();
      s.queue.push_back(data);
    }
    // As Envoy's codec moves the data into the stream's pending data before it writes what the
    // windows let it, the watermark is checked before the body goes.
    if self.stream_limit > 0 && !s.above && s.queued > self.stream_limit {
      s.above = true;
      s.watermarks.push(true);
      self.watermarked += 1;
    }
    if end_stream {
      s.end = Some(End::Data);
    }
    if s.open {
      self.send_stream(id);
    }
  }

  fn send_trailers(&mut self, id: u32, trailers: &HeaderMap) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.send_done || s.end.is_some() {
      return;
    }
    // Empty trailers end the body instead, as Envoy's codec does.
    s.end = Some(
      if trailers.is_empty() {
        End::Data
      } else {
        End::Trailers(trailers.clone())
      },
    );
    if s.open {
      self.send_stream(id);
    }
  }

  fn send_stream(&mut self, id: u32) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.send_done || !s.open {
      return;
    }
    while let Some(front) = s.queue.front_mut() {
      let room = s
        .send_window
        .min(self.send_window)
        .min(self.peer_max_frame as i64);
      if room <= 0 {
        if !s.blocked && self.send_window <= 0 {
          s.blocked = true;
          self.blocked.push_back(id);
        }
        return;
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
        s.watermarks.push(false);
        self.watermarked += 1;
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
        self.wire.data(0, END_STREAM, id, self.peer_max_frame);
        self.end_written(id);
      },
      Some(End::Trailers(t)) => {
        self.write_header_block(id, END_STREAM, &[], &t);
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

  /// `END_STREAM` went out on `id`.
  fn end_written(&mut self, id: u32) {
    if let Some(s) = self.streams.get_mut(&id) {
      s.send_done = true;
      s.end = None;
    }
    self.maybe_closed(id);
  }

  fn write_request_headers(
    &mut self,
    id: u32,
    pseudo: &Pseudo,
    headers: &HeaderMap,
    end_stream: bool,
  ) {
    let value = |name: &[u8]| -> Option<&[u8]> {
      match name {
        b":method" => Some(&pseudo.method),
        b":scheme" => Some(&pseudo.scheme),
        b":authority" => pseudo.authority.as_deref(),
        b":path" => Some(&pseudo.path),
        _ => None,
      }
    };
    // In the order the request has them, as Envoy's codec sends its header map, and then any it
    // does not have.
    let mut fields: smallvec::SmallVec<[(&[u8], &[u8]); 4]> = smallvec::SmallVec::new();
    let names = headers
      .iter()
      .map(|(k, _)| k)
      .filter(|k| k.first() == Some(&b':'))
      .chain([&b":method"[..], b":scheme", b":authority", b":path"]);
    for name in names {
      if let Some(v) = value(name) {
        if !fields.iter().any(|(k, _)| *k == name) {
          fields.push((name, v));
        }
      }
    }
    let flags = if end_stream { END_STREAM } else { 0 };
    self.write_header_block(id, flags, &fields, headers);
  }

  /// Writes a `HEADERS` frame of `pseudo` and `headers`, with `CONTINUATION` frames if the block
  /// needs them. Headers HTTP/2 does not carry, or that are not valid, are left out, as `h2` leaves
  /// them out of the request it is given.
  fn write_header_block(
    &mut self,
    id: u32,
    flags: u8,
    pseudo: &[(&[u8], &[u8])],
    headers: &HeaderMap,
  ) {
    let start = self.wire.out.len();
    self.wire.head(0, HEADERS, flags | END_HEADERS, id);
    let block_start = self.wire.out.len();
    self.encoder.begin(&mut self.wire.out);
    for (k, v) in pseudo {
      self.encoder.encode(k, v, &mut self.wire.out);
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
        || k == b"host"
        || CONNECTION_HEADERS.contains(&k)
        || (k == b"te" && v != b"trailers")
        || !header_name(k)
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

  fn write_rst(&mut self, id: u32, code: u32) {
    self.wire.head(4, RST_STREAM, 0, id);
    self.wire.out.extend_from_slice(&code.to_be_bytes());
  }

  fn window_update(&mut self, id: u32, increment: u32) {
    self.wire.head(4, WINDOW_UPDATE, 0, id);
    self.wire.out.extend_from_slice(&increment.to_be_bytes());
  }

  /// `n` bytes of `stream`, or of a stream gone, were taken: once half a window is, the peer gets
  /// it back, as `h2` gives back what is released.
  fn release_window(&mut self, stream: Option<u32>, n: usize) {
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
    let initial = self.initial_stream_window;
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.recv == Recv::Done {
      return;
    }
    s.unacked += n;
    if s.unacked as i64 >= initial / 2 {
      let n = std::mem::take(&mut s.unacked);
      s.recv_window += n as i64;
      self.window_update(id, n as u32);
    }
  }

  /// A connection error: the codec goes away with `code`, and its streams fail.
  fn fail(&mut self, code: u32) {
    if self.closed {
      return;
    }
    self.drop_read();
    self.wire.head(8, GOAWAY, 0, 0);
    self.wire.out.extend_from_slice(&0u32.to_be_bytes());
    self.wire.out.extend_from_slice(&code.to_be_bytes());
    self.close_all(CodecError::BadRequest("http2.protocol_error"));
  }

  /// The connection is over: the streams whose responses have not ended fail with `error`.
  fn close_all(&mut self, error: CodecError) {
    self.closed = true;
    let ids: SmallVec<[u32; 8]> = self.streams.keys().copied().collect();
    for id in ids {
      self.fail_stream(id, error);
    }
    self.waiting.clear();
    self.blocked.clear();
  }

  /// The connection ends in the read being dispatched: nghttp2 writes nothing else of the read,
  /// and Envoy's codec, which hears of a reset of its own as it writes it, has the streams it
  /// reset in the read fail with the connection.
  fn drop_read(&mut self) {
    if let Some(mark) = self.read_mark {
      self.wire.truncate(mark);
    }
    for id in std::mem::take(&mut self.reset_in_read) {
      if let Some(s) = self.streams.get_mut(&id) {
        s.reset_sent = false;
        if let Some(ClientEvent::Error(error)) = s.events.back_mut() {
          *error = CodecError::BadRequest("http2.protocol_error");
        }
      }
    }
  }

  /// A stream error: the codec resets the stream with `code`, and it fails as `h2` fails it.
  fn stream_error(&mut self, id: u32, code: u32) {
    self.reset_for(id, code, CodecError::BadRequest("http2.protocol_error"));
  }

  /// The codec resets the stream with `code` for what the peer sent, and it fails with `error`.
  fn reset_for(&mut self, id: u32, code: u32, error: CodecError) {
    self.write_rst(id, code);
    if let Some(s) = self.streams.get_mut(&id) {
      s.reset_sent = true;
      if s.recv != Recv::Done {
        self.reset_in_read.push(id);
      }
    }
    self.fail_stream(id, error);
  }

  /// Feeds upstream bytes; `end_stream` says the connection closed.
  fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    self.read_mark = Some(self.wire.mark());
    self.reset_in_read.clear();
    let mut input = data;
    while !input.is_empty() && !self.closed {
      input = match self.read {
        Read::Head => self.read_head(input),
        Read::Payload(head) => self.read_payload(head, input),
        Read::Block(b) => self.read_block(b, input),
        Read::Promise(head) => self.read_promise(head, input),
        Read::Data(_) => self.read_data(input),
      };
    }
    self.read_mark = None;
    if end_stream && !self.closed {
      self.close_all(CodecError::PrematureClose);
    }
  }

  fn read_head<'a>(&mut self, input: &'a [u8]) -> &'a [u8] {
    if self.block.is_some() {
      // nghttp2 counts each time it reads on for the head of a `CONTINUATION` frame, a head
      // that comes in pieces more than once, and gives up reading the connection past its limit.
      self.continuations += 1;
      if self.continuations > MAX_CONTINUATIONS {
        self.close_all(CodecError::BadRequest("http2.protocol_error"));
        return &[];
      }
    } else {
      self.continuations = 0;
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
    self.on_head(head);
    rest
  }

  fn on_head(&mut self, head: Head) {
    // `NGHTTP2_IB_READ_FIRST_SETTINGS`: the connection begins with the server's `SETTINGS`.
    if !self.settled && (head.kind != SETTINGS || head.flags & ACK != 0) {
      return self.fail(PROTOCOL_ERROR);
    }
    // `NGHTTP2_IB_EXPECT_CONTINUATION`: while a block is open, what comes is its `CONTINUATION`,
    // or the connection ends. One longer than a frame may be ends it too, as RFC 9113 §4.2 has
    // it, where nghttp2 reads it.
    if let Some(block) = &self.block {
      if head.kind != CONTINUATION || head.stream != block.stream {
        return self.fail(PROTOCOL_ERROR);
      }
      if head.len > MAX_FRAME {
        return self.fail(FRAME_SIZE_ERROR);
      }
      // nghttp2 tells Envoy's codec, which counts it, only of one whose block is read for its
      // stream.
      if block.sink.is_some() {
        self.track_inbound(head.kind, head.len == 0, false);
        if self.closed {
          return;
        }
      }
      return self.block_frame(head);
    }
    if head.len > MAX_FRAME {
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
        // pad length or its priority.
        let fixed = fixed_len(head.flags);
        let padded = head.flags & PADDED != 0;
        if padded && head.len == 0 {
          return self.fail(PROTOCOL_ERROR);
        }
        if !padded && head.len < fixed {
          return self.fail(FRAME_SIZE_ERROR);
        }
        self.track_inbound(head.kind, head.len == 0, head.flags & END_STREAM != 0);
        if self.closed {
          return;
        }
        if fixed == 0 {
          self.begin_block(head);
          if self.closed {
            return;
          }
        }
        return self.block_frame(head);
      },
      // nghttp2 ends the connection for one with no block open as it reads its head.
      CONTINUATION => return self.fail(PROTOCOL_ERROR),
      PUSH_PROMISE => {
        if head.len == 0 {
          return self.fail(PROTOCOL_ERROR);
        }
        self.read = Read::Promise(head);
        return;
      },
      _ => self.track_inbound(head.kind, head.len == 0, false),
    }
    if self.closed {
      return;
    }
    if head.len == 0 {
      self.read = Read::Head;
      self.frame(head, &[]);
    } else {
      self.read = Read::Payload(head);
    }
  }

  /// A `HEADERS` or `CONTINUATION` frame begins, whose payload is read as it comes.
  fn block_frame(&mut self, head: Head) {
    let fixed = if head.kind == HEADERS {
      fixed_len(head.flags)
    } else {
      0
    };
    let b = BlockIn {
      head,
      fixed_left: fixed,
      block_left: Some(head.len.saturating_sub(fixed)),
      pad_left: 0,
    };
    if head.len == 0 {
      self.read_block(b, &[]);
    } else {
      self.read = Read::Block(b);
    }
  }

  /// Reads on in the payload of a `HEADERS` or `CONTINUATION` frame: what comes before the block,
  /// then the block, a piece at a time, then the padding.
  fn read_block<'a>(&mut self, mut b: BlockIn, mut input: &'a [u8]) -> &'a [u8] {
    let head = b.head;
    if b.fixed_left > 0 {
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
      let pad = if head.flags & PADDED != 0 {
        usize::from(self.buf[0])
      } else {
        0
      };
      let rest = head.len - self.buf.len();
      self.buf.clear();
      self.begin_block(head);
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
    // nghttp2 is done with a block once the frame that ends it is, padding and all.
    if head.flags & END_HEADERS != 0 {
      if let Some(block) = self.block.take() {
        self.end_block(block);
      }
    }
    input
  }

  /// Reads on in a `PUSH_PROMISE` frame: nghttp2 refuses one once its promised stream id is in,
  /// as Envoy's client takes no pushes, or once its pad length leaves no room for that id.
  fn read_promise<'a>(&mut self, head: Head, input: &'a [u8]) -> &'a [u8] {
    let fixed = if head.flags & PADDED != 0 { 5 } else { 4 };
    let k = (fixed - self.buf.len()).min(input.len());
    self.buf.extend_from_slice(&input[.. k]);
    let pad = (fixed == 5).then(|| self.buf.first().copied()).flatten();
    if pad.is_some_and(|pad| usize::from(pad) + 5 > head.len) || self.buf.len() == fixed {
      self.buf.clear();
      self.fail(PROTOCOL_ERROR);
      return &[];
    }
    self.read = Read::Promise(head);
    &input[k ..]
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

  /// The largest stream id the codec used: those above are idle.
  fn highest_opened(&self) -> u32 {
    self.next_id.saturating_sub(2)
  }

  /// A `DATA` frame begins: the connection's window takes all of it at once, as does the stream's
  /// if it takes the data.
  fn data_head(&mut self, head: Head) {
    let id = head.stream;
    if id == 0 || id > self.highest_opened() || id.is_multiple_of(2) {
      return self.fail(PROTOCOL_ERROR);
    }
    let len = head.len as i64;
    if len > self.recv_window {
      return self.fail(FLOW_CONTROL_ERROR);
    }
    self.recv_window -= len;
    let padded = head.flags & PADDED != 0;
    if padded && head.len == 0 {
      return self.fail(PROTOCOL_ERROR);
    }
    let verdict = match self.streams.get_mut(&id) {
      Some(s) if s.recv == Recv::Body => {
        if len > s.recv_window {
          Err(FLOW_CONTROL_ERROR)
        } else {
          s.recv_window -= len;
          Ok(true)
        }
      },
      Some(s) if s.recv == Recv::Headers => Err(PROTOCOL_ERROR),
      Some(s) if !s.closed => Err(STREAM_CLOSED),
      _ => Ok(false),
    };
    let deliver = match verdict {
      Ok(deliver) => deliver,
      Err(code) => {
        self.stream_error(id, code);
        false
      },
    };
    if !deliver {
      self.release_window(None, head.len);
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
    self.track_inbound(DATA, n == 0, end_stream);
    if !deliver || self.closed {
      return;
    }
    // A frame of no data is decoded like any other, as Envoy's codec does, once its padding is in
    // too.
    if n == 0 && !matches!(&self.read, Read::Data(_)) {
      self.take_data(id, &[], end_stream, false);
    }
  }

  /// Passes on `data` of the frame being read for `id`, as the response's `content-length` allows:
  /// nghttp2 resets the stream once more bytes came than it says (`nghttp2_http_on_data_chunk`),
  /// or fewer when the stream ends (`nghttp2_http_on_remote_end_stream`). What came of a frame
  /// waits for the rest of it while `more` says there is some.
  fn take_data(&mut self, id: u32, data: &[u8], end_stream: bool, more: bool) {
    let n = data.len();
    if let Some(s) = self.streams.get_mut(&id) {
      s.received += n as u64;
      if let Some(left) = s.content_left {
        if n as u64 > left || (end_stream && (n as u64) < left) {
          if let Read::Data(d) = &mut self.read {
            d.deliver = false;
          }
          self.stream_error(id, PROTOCOL_ERROR);
          self.release_window(None, n);
          self.release_dropped_frame();
          return;
        }
        s.content_left = Some(left - n as u64);
      }
      let open = s.frame_open;
      match s.events.back_mut() {
        // The rest of a frame read in pieces goes with what came of it before.
        Some(ClientEvent::Data {
          data: before,
          end_stream: e,
        }) if open => {
          before.append(Body::lent(data));
          *e = end_stream;
        },
        // What a frame has, or its end when it had nothing before.
        _ if n > 0 || !more => s.events.push_back(ClientEvent::Data {
          data: Body::lent(data),
          end_stream,
        }),
        _ => {},
      }
      s.frame_open = more && (open || n > 0);
      if end_stream {
        s.recv = Recv::Done;
      }
    }
    // `h2` releases what the stream reads as it reads it.
    self.release_window(Some(id), n);
    if end_stream {
      self.maybe_closed(id);
    }
  }

  /// The data of the frame being read was charged to the connection's window for a stream that
  /// no longer takes it, so it goes back to the connection now.
  fn release_dropped_frame(&mut self) {
    if let Read::Data(d) = &self.read {
      let n = d.data_left;
      self.release_window(None, n);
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
      if deliver {
        self.release_window(Some(id), 1 + pad);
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
    // Envoy's codec decodes the data of a frame once all of the frame is in.
    let more = d.left > 0;
    let end_stream = d.end_stream && !more;
    let (id, deliver) = (d.stream, d.deliver);
    if !more {
      self.read = Read::Head;
    }
    if deliver && (n > 0 || !more) {
      self.take_data(id, data, end_stream, more);
    }
    input
  }

  fn frame(&mut self, head: Head, payload: &[u8]) {
    match head.kind {
      PRIORITY => {
        if head.stream == 0 {
          self.fail(PROTOCOL_ERROR);
        }
      },
      RST_STREAM => self.rst_frame(head, payload),
      SETTINGS => self.settings_frame(head, payload),
      PING => {
        if head.stream != 0 {
          return self.fail(PROTOCOL_ERROR);
        }
        if head.flags & ACK == 0 {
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
      return self.fail(PROTOCOL_ERROR);
    }
    if head.flags & ACK != 0 {
      if !payload.is_empty() {
        return self.fail(FRAME_SIZE_ERROR);
      }
      // nghttp2 takes an ack only of settings it sent.
      if self.settings_unacked == 0 {
        return self.fail(PROTOCOL_ERROR);
      }
      self.settings_unacked -= 1;
      return;
    }
    self.settled = true;
    // `inbound_frame_set_settings_entry`: nghttp2 keeps one entry of each setting it knows, with
    // the last value the frame gives it, where its first was.
    // The least header table size of the frame goes first, as the peer's encoder may have used it.
    let mut entries: SmallVec<[(u16, u32); 8]> = SmallVec::new();
    let mut least_table = u32::MAX;
    for p in payload.as_chunks::<6>().0 {
      let id = u16::from_be_bytes([p[0], p[1]]);
      let value = u32::from_be_bytes([p[2], p[3], p[4], p[5]]);
      if id == 0x1 {
        least_table = least_table.min(value);
      }
      match entries.iter_mut().find(|e| e.0 == id) {
        Some(entry) => entry.1 = value,
        None => entries.push((id, value)),
      }
    }
    let mut opened = false;
    for (id, value) in entries {
      match id {
        0x1 => {
          self.encoder.set_limit(least_table as usize);
          self.encoder.set_limit(value as usize);
        },
        // A server may not push to a client of nghttp2's.
        0x2 if value != 0 => return self.fail(PROTOCOL_ERROR),
        0x3 => self.peer_max_streams = value as usize,
        0x8 => {
          if value > 1 || (self.connect_protocol && value == 0) {
            return self.fail(PROTOCOL_ERROR);
          }
          self.connect_protocol = value == 1;
        },
        0x9 => {
          if value > 1 || self.no_rfc7540_priorities.is_some_and(|v| v != value) {
            return self.fail(PROTOCOL_ERROR);
          }
          self.no_rfc7540_priorities = Some(value);
        },
        0x4 => {
          if i64::from(value) > MAX_WINDOW {
            return self.fail(FLOW_CONTROL_ERROR);
          }
          let delta = i64::from(value) - self.peer_initial_window;
          self.peer_initial_window = i64::from(value);
          for s in self.streams.values_mut() {
            s.send_window += delta;
            if s.send_window > MAX_WINDOW {
              return self.fail(FLOW_CONTROL_ERROR);
            }
          }
          opened |= delta > 0;
        },
        0x5 => {
          if !(16_384 ..= 16_777_215).contains(&value) {
            return self.fail(PROTOCOL_ERROR);
          }
          self.peer_max_frame = value as usize;
        },
        _ => {},
      }
    }
    self.no_rfc7540_priorities.get_or_insert(0);
    self.wire.head(0, SETTINGS, ACK, 0);
    self.open_waiting();
    if opened {
      let ids: smallvec::SmallVec<[u32; 8]> = self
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

  /// The peer goes away: the streams it did not take fail, the others go on, and the connection
  /// takes no more, as `h2` lets them.
  fn goaway_frame(&mut self, head: Head, payload: &[u8]) {
    if head.stream != 0 {
      return self.fail(PROTOCOL_ERROR);
    }
    if payload.len() < 8 {
      return self.fail(FRAME_SIZE_ERROR);
    }
    let last = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
    // `nghttp2_session_on_goaway_received`: the last stream is one of this side's, and no later
    // than one a `GOAWAY` before named.
    if (last > 0 && last.is_multiple_of(2)) || last > self.remote_last_stream {
      return self.fail(PROTOCOL_ERROR);
    }
    self.remote_last_stream = last;
    self.gone = true;
    // `session_close_stream_on_goaway`: nghttp2 closes the streams the peer did not get to with
    // `REFUSED_STREAM`, whatever the code of the `GOAWAY`.
    let above: SmallVec<[u32; 8]> = self
      .streams
      .keys()
      .copied()
      .filter(|&id| id > last)
      .collect();
    for id in above {
      self.fail_stream(id, CodecError::RemoteRefusedStreamReset);
    }
  }

  fn window_update_frame(&mut self, head: Head, payload: &[u8]) {
    if payload.len() != 4 {
      return self.fail(FRAME_SIZE_ERROR);
    }
    let increment =
      i64::from(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff);
    let id = head.stream;
    if id == 0 {
      if increment == 0 {
        return self.fail(PROTOCOL_ERROR);
      }
      self.send_window += increment;
      if self.send_window > MAX_WINDOW {
        return self.fail(FLOW_CONTROL_ERROR);
      }
      return self.send_blocked();
    }
    if id > self.highest_opened() {
      return self.fail(PROTOCOL_ERROR);
    }
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.closed {
      return;
    }
    if increment == 0 {
      return self.stream_error(id, PROTOCOL_ERROR);
    }
    s.send_window += increment;
    if s.send_window > MAX_WINDOW {
      return self.stream_error(id, FLOW_CONTROL_ERROR);
    }
    self.send_stream(id);
  }

  fn rst_frame(&mut self, head: Head, payload: &[u8]) {
    let id = head.stream;
    if id == 0 || id > self.highest_opened() {
      return self.fail(PROTOCOL_ERROR);
    }
    if payload.len() != 4 {
      return self.fail(FRAME_SIZE_ERROR);
    }
    let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    self.fail_stream(
      id,
      if code == REFUSED_STREAM {
        CodecError::RemoteRefusedStreamReset
      } else {
        CodecError::RemoteReset
      },
    );
  }

  /// `session_process_headers_frame`: once what a `HEADERS` frame has before its block is in,
  /// nghttp2 looks at its stream, and reads the block for it or for the table alone.
  fn begin_block(&mut self, head: Head) {
    let id = head.stream;
    // A stream that is idle, of this side or of the server, which may not push.
    if id == 0 || id.is_multiple_of(2) || id > self.highest_opened() {
      return self.fail(PROTOCOL_ERROR);
    }
    let stream = self
      .streams
      .get(&id)
      .filter(|s| !s.closed || s.recv != Recv::Done);
    let sink = match stream {
      // A stream that is over: what the peer sent before it learned is read for the table alone.
      None => None,
      Some(s) if s.recv == Recv::Done => {
        self.stream_error(id, STREAM_CLOSED);
        None
      },
      Some(s) => {
        let trailers = s.recv == Recv::Body;
        Some(ResponseSink {
          headers: HeaderMap::new(),
          trailers,
          length: if trailers {
            Length::Taken(s.content_left.is_some())
          } else {
            Length::None
          },
          status: None,
          regular: false,
          cookies: Vec::new(),
          cookie_count: 0,
          bytes: 0,
          max_bytes: self.max_header_list_size,
          max_count: self.max_headers_count,
          stop: None,
        })
      },
    };
    self.block = Some(Block {
      stream: id,
      end_stream: head.flags & END_STREAM != 0,
      rest: Vec::new(),
      need: 0,
      checked: Checked::default(),
      headers: false,
      sink,
    });
  }

  /// Reads `fragment` of the open block, which it ends if `end`. The fields that are whole are
  /// read, and the first header the stream refuses resets it at once, as with nghttp2, which reads
  /// each as it comes; the rest of the block is read for the table alone.
  fn block_fragment(&mut self, fragment: &[u8], end: bool) {
    let Some(mut block) = self.block.take() else {
      return;
    };
    let id = block.stream;
    // The stream failed, or its client let it go, since the block began.
    if !self.streams.get(&id).is_some_and(|s| s.recv != Recv::Done) {
      block.sink = None;
    }
    let mut rest = std::mem::take(&mut block.rest);
    let joined = !rest.is_empty();
    if joined {
      rest.extend_from_slice(fragment);
      // A field that comes a few bytes a frame is read once all of it is in, not for each
      // frame again: its name may be long to decode.
      if !end && rest.len() < block.need {
        if check_partial(&rest, &mut block.checked).is_err() {
          return self.fail(COMPRESSION_ERROR);
        }
        block.rest = rest;
        self.block = Some(block);
        return;
      }
    }
    let bytes = if joined { &rest[..] } else { fragment };
    let read = match &mut block.sink {
      Some(sink) => self
        .decoder
        .decode_part(bytes, &mut block.headers, |n, v| sink.field(n, v)),
      None => self
        .decoder
        .decode_part(bytes, &mut block.headers, |_, _| {}),
    };
    let len = bytes.len();
    if let Some(stop) = block.sink.as_ref().and_then(|sink| sink.stop) {
      block.sink = None;
      match stop {
        Stop::Malformed => self.stream_error(id, PROTOCOL_ERROR),
        Stop::Overflow => self.overflow(id),
      }
      if self.closed {
        return;
      }
    }
    let read = match read {
      // A field the block's end cuts short is an error of the block as well.
      Ok(read) if !end || read == len => read,
      _ => return self.fail(COMPRESSION_ERROR),
    };
    if !end {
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
          return self.fail(COMPRESSION_ERROR);
        }
      }
      block.rest = rest;
    }
    self.block = Some(block);
  }

  /// The block is over: what it was read for comes of it, as nghttp2 checks a response's headers
  /// or its trailers once all of them are in.
  fn end_block(&mut self, block: Block) {
    let id = block.stream;
    let Some(sink) = block.sink else {
      return;
    };
    // The stream failed, or its client let it go, while the padding came.
    if !self.streams.get(&id).is_some_and(|s| s.recv != Recv::Done) {
      return;
    }
    let end_stream = block.end_stream;
    let mut headers = sink.headers;
    if !sink.cookies.is_empty() {
      headers.add(b"cookie", &sink.cookies);
    }
    if !sink.trailers {
      let Some(status) = sink.status else {
        return self.stream_error(id, PROTOCOL_ERROR);
      };
      let length = match sink.length {
        Length::Some(n) => Some(n),
        _ => None,
      };
      return self.response(id, status, length, headers, end_stream);
    }
    // `nghttp2_http_on_trailer_headers`, then `nghttp2_http_on_remote_end_stream`.
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    let length_kept = match sink.length {
      Length::Some(n) => n == s.received,
      _ => s.content_left.is_none_or(|left| left == 0),
    };
    if !end_stream || !length_kept {
      return self.stream_error(id, PROTOCOL_ERROR);
    }
    s.recv = Recv::Done;
    s.events.push_back(ClientEvent::Trailers(headers));
    self.maybe_closed(id);
  }

  /// `ProtocolConstraints::trackInboundFrame`, then `checkInboundFrameLimits`: past one of them,
  /// Envoy's codec reads no more, and its client ends the connection with no word to the peer.
  fn track_inbound(&mut self, kind: u8, empty: bool, end_stream: bool) {
    match kind {
      HEADERS | CONTINUATION | DATA => {
        if empty && !end_stream {
          self.empty_frames += 1;
        } else {
          self.empty_frames = 0;
        }
      },
      PRIORITY => self.priority_frames += 1,
      WINDOW_UPDATE => self.window_update_frames += 1,
      _ => return,
    }
    let streams = self.constrained_streams;
    if self.empty_frames > self.max_empty_frames
      || self.priority_frames > self.max_priority_frames_per_stream * (1 + streams)
      || self.window_update_frames
        > 5 + 2 * (streams + self.max_window_updates_per_data_frame * self.wire.data_frames)
    {
      self.drop_read();
      self.close_all(CodecError::BadRequest("http2.protocol_error"));
    }
  }

  /// Envoy's codec refuses a header past the limits of the response's: nghttp2 resets the stream
  /// with `INTERNAL_ERROR`, which the codec takes for a reset of the peer's.
  fn overflow(&mut self, id: u32) {
    self.reset_for(id, INTERNAL_ERROR, CodecError::RemoteReset);
  }

  /// `nghttp2_http_on_response_headers`, then the end of the stream if the block ends it.
  fn response(&mut self, id: u32, code: u16, length: Option<u64>, headers: HeaderMap, end: bool) {
    if (100 .. 200).contains(&code) {
      if end {
        return self.stream_error(id, PROTOCOL_ERROR);
      }
      if let Some(s) = self.streams.get_mut(&id) {
        s.events.push_back(ClientEvent::Informational(headers));
      }
      return;
    }
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    s.content_left = if s.head || code == 204 || code == 304 {
      Some(0)
    } else {
      length
    };
    if end && s.content_left.is_some_and(|left| left > 0) {
      return self.stream_error(id, PROTOCOL_ERROR);
    }
    s.recv = if end { Recv::Done } else { Recv::Body };
    s.events.push_back(ClientEvent::Headers {
      headers,
      end_stream: end,
    });
    if end {
      self.maybe_closed(id);
    }
  }
}

/// What the client holds until its connection is ready.
pub enum Held {
  Headers(HeaderMap, bool),
  Data(Body, bool),
  Trailers(HeaderMap),
}

/// The upstream HTTP/2 codec of one stream, which sends its request on a connection other streams
/// can share. Until the connection is ready, it holds the request, which it starts once
/// [`Self::start`] is called.
pub struct Http2Client {
  settings: Http2Settings,
  core: Option<Rc<RefCell<Core>>>,
  /// The stream, once its request started.
  id: u32,
  /// What the stream sent before the connection was ready: mostly its headers, and maybe all of
  /// its body.
  held: SmallVec<[Held; 2]>,
  started: bool,
  /// What failed before the stream could start.
  events: VecDeque<ClientEvent>,
  failed: bool,
}

/// The session of an HTTP/2 upstream connection: what the connection keeps in the TCP connection
/// pool between streams, and what streams that share the connection hold.
#[derive(Clone)]
pub struct Http2Session {
  core: Rc<RefCell<Core>>,
}

impl Http2Session {
  /// The connection can take another stream now.
  pub fn can_open(&self) -> bool {
    self.core.borrow().can_open()
  }

  /// What the connection has to write.
  pub fn flush(&self) -> Body {
    self.core.borrow_mut().take_output()
  }

  /// The session of a connection that carried no stream yet.
  #[cfg(test)]
  pub(crate) fn idle() -> Self {
    let mut core = Core::new(&Http2Settings::default());
    core.take_output();
    Self {
      core: Rc::new(RefCell::new(core)),
    }
  }
}

impl Http2Client {
  pub fn new(settings: &Http2Settings) -> Self {
    Self {
      settings: settings.clone(),
      core: None,
      id: 0,
      held: SmallVec::new(),
      started: false,
      events: VecDeque::new(),
      failed: false,
    }
  }

  /// The session of the connection, for streams to share it.
  pub fn session(&self) -> Option<Http2Session> {
    Some(Http2Session {
      core: self.core.clone()?,
    })
  }

  /// The client holds a request for a connection it does not have yet.
  pub fn awaits_connection(&self) -> bool {
    !self.started && !self.held.is_empty()
  }

  /// What the client holds for a connection it does not have yet, which it gives up.
  pub fn take_held(&mut self) -> smallvec::SmallVec<[Held; 2]> {
    std::mem::take(&mut self.held)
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
    self
      .encode_request_body(data.into(), end_stream)
      .write_to(out);
  }

  /// [`Http2Client::encode_request_data`] of a body piece, which goes out as it is: returns what to
  /// write, the piece in it not copied.
  pub fn encode_request_body(&mut self, data: Body, end_stream: bool) -> Body {
    if !self.started {
      self.held.push(Held::Data(data, end_stream));
      return Body::default();
    }
    if let Some(core) = self.core.as_ref() {
      core.borrow_mut().send_data(self.id, data, end_stream);
    }
    self.take_output()
  }

  pub fn encode_request_trailers(&mut self, trailers: &HeaderMap, out: &mut Vec<u8>) {
    if !self.started {
      self.held.push(Held::Trailers(trailers.clone()));
      return;
    }
    if let Some(core) = self.core.as_ref() {
      core.borrow_mut().send_trailers(self.id, trailers);
    }
    self.flush(out);
  }

  /// The connection is ready: the client starts it and sends what it held, which it returns.
  pub fn start(&mut self) -> Body {
    if self.started {
      return Body::default();
    }
    self.started = true;
    self.core = Some(Rc::new(RefCell::new(Core::new(&self.settings))));
    self.send_held()
  }

  /// The connection is ready with the session of its stream before: the client sends what it
  /// held on it, which it returns.
  pub fn resume(&mut self, session: Http2Session) -> Body {
    if self.started {
      return Body::default();
    }
    self.started = true;
    self.core = Some(session.core);
    self.send_held()
  }

  /// Whether the response ended, and whether the stream failed.
  fn ended(&self) -> (bool, bool) {
    if self.failed {
      return (true, true);
    }
    let Some(core) = self.core.as_ref() else {
      return (false, false);
    };
    let core = core.borrow();
    match core.streams.get(&self.id) {
      Some(s) => (s.recv == Recv::Done, s.failed),
      None => (false, false),
    }
  }

  /// The stream ended well, and the connection can take another.
  pub fn reusable(&mut self) -> bool {
    let (done, failed) = self.ended();
    done && !failed && self.can_take_another()
  }

  /// The session is alive and can open another stream.
  fn can_take_another(&self) -> bool {
    self.core.as_ref().is_some_and(|core| {
      let core = core.borrow();
      core.alive() && core.opened < MAX_STREAMS_PER_CONNECTION
    })
  }

  /// Gives the session for the connection's next stream, with what the codec still has to write in
  /// `out`. A stream that is not over is reset, as Envoy's codec resets the stream of a try that
  /// ends early and keeps its connection in the pool.
  pub fn park(&mut self, out: &mut Body) -> Option<Http2Session> {
    if !self.can_take_another() {
      return None;
    }
    let core = self.core.take()?;
    {
      let mut c = core.borrow_mut();
      c.release(std::mem::take(&mut self.id));
      out.append(c.take_output());
      if !c.alive() {
        return None;
      }
    }
    Some(Http2Session { core })
  }

  fn send_held(&mut self) -> Body {
    for held in std::mem::take(&mut self.held) {
      match held {
        Held::Headers(h, end_stream) => self.send_headers(&h, end_stream),
        Held::Data(data, end_stream) => {
          if let Some(core) = self.core.as_ref() {
            core.borrow_mut().send_data(self.id, data, end_stream);
          }
        },
        Held::Trailers(t) => {
          if let Some(core) = self.core.as_ref() {
            core.borrow_mut().send_trailers(self.id, &t);
          }
        },
      }
    }
    self.take_output()
  }

  fn send_headers(&mut self, headers: &HeaderMap, end_stream: bool) {
    if self.id != 0 || self.failed {
      return;
    }
    let Some(core) = self.core.clone() else {
      return;
    };
    let Some(pseudo) = Pseudo::of(headers) else {
      return self.fail(CodecError::BadRequest("http2.invalid_request"));
    };
    let id = core.borrow_mut().start_stream(pseudo, headers, end_stream);
    match id {
      Some(id) => self.id = id,
      None => self.fail(CodecError::PrematureClose),
    }
  }

  fn flush(&mut self, out: &mut Vec<u8>) {
    self.take_output().write_to(out);
  }

  /// Bytes from the upstream; `end_stream` says the connection closed.
  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    if let Some(core) = self.core.as_ref() {
      core.borrow_mut().dispatch(data, end_stream);
    }
  }

  /// What the codec wrote that the upstream still has to get, such as window updates and the body
  /// pieces the windows let go.
  pub fn take_output(&mut self) -> Body {
    self
      .core
      .as_ref()
      .map(|core| core.borrow_mut().take_output())
      .unwrap_or_default()
  }

  pub fn poll(&mut self) -> Option<ClientEvent> {
    if let Some(e) = self.events.pop_front() {
      return Some(e);
    }
    let core = self.core.as_ref()?;
    let mut core = core.borrow_mut();
    let s = core.streams.get_mut(&self.id)?;
    if s.frame_open && s.events.len() == 1 {
      return None;
    }
    s.events.pop_front()
  }

  /// What the stream's body waiting for the windows went over or back under since this was last
  /// called, in order: `true` for the high watermark, `false` for the low one.
  pub fn take_send_watermarks(&mut self) -> SmallVec<[bool; 2]> {
    let Some(core) = self.core.as_ref() else {
      return SmallVec::new();
    };
    let mut core = core.borrow_mut();
    let core = &mut *core;
    if core.watermarked == 0 {
      return SmallVec::new();
    }
    let Some(s) = core.streams.get_mut(&self.id) else {
      return SmallVec::new();
    };
    core.watermarked -= s.watermarks.len();
    std::mem::take(&mut s.watermarks)
  }

  /// Letting go of the codec now resets its stream, which is not over.
  pub fn resets_on_release(&self) -> bool {
    self.core.as_ref().is_some_and(|core| {
      core
        .try_borrow()
        .is_ok_and(|c| c.resets_on_release(self.id))
    })
  }

  /// The codec reset its stream for an error of the peer's.
  pub fn reset_sent(&self) -> bool {
    self.core.as_ref().is_some_and(|core| {
      core
        .try_borrow()
        .is_ok_and(|c| c.streams.get(&self.id).is_some_and(|s| s.reset_sent))
    })
  }

  pub fn is_idle(&self) -> bool {
    self.events.is_empty()
      && self.core.as_ref().is_none_or(|core| {
        core
          .borrow()
          .streams
          .get(&self.id)
          .is_none_or(|s| s.events.len() <= usize::from(s.frame_open))
      })
  }

  fn fail(&mut self, error: CodecError) {
    self.failed = true;
    self.events.push_back(ClientEvent::Error(error));
  }
}

impl Drop for Http2Client {
  fn drop(&mut self) {
    if let Some(core) = self.core.take() {
      if let Ok(mut core) = core.try_borrow_mut() {
        core.release(self.id);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::super::server::{NO_ERROR, PRIORITY_FLAG};
  use super::*;
  use crate::codec::random::one;

  const BAD: ClientEvent = ClientEvent::Error(CodecError::BadRequest("http2.protocol_error"));

  fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut w = Wire::default();
    w.head(payload.len(), kind, flags, stream);
    w.out.extend_from_slice(payload);
    w.out.to_vec()
  }

  fn settings(params: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in params {
      payload.extend_from_slice(&id.to_be_bytes());
      payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
  }

  fn u32_frame(kind: u8, stream: u32, value: u32) -> Vec<u8> {
    frame(kind, 0, stream, &value.to_be_bytes())
  }

  fn goaway(last: u32, code: u32) -> Vec<u8> {
    let mut payload = last.to_be_bytes().to_vec();
    payload.extend_from_slice(&code.to_be_bytes());
    frame(GOAWAY, 0, 0, &payload)
  }

  /// The server end, whose header blocks share one table.
  struct Peer {
    encoder: Encoder,
  }

  impl Peer {
    fn new() -> Self {
      Self {
        encoder: Encoder::default(),
      }
    }

    fn block(&mut self, fields: &[(&str, &str)]) -> Vec<u8> {
      let mut b = Vec::new();
      self.encoder.begin(&mut b);
      for (k, v) in fields {
        self.encoder.encode(k.as_bytes(), v.as_bytes(), &mut b);
      }
      b
    }

    fn headers(&mut self, stream: u32, flags: u8, fields: &[(&str, &str)]) -> Vec<u8> {
      let b = self.block(fields);
      frame(HEADERS, flags | END_HEADERS, stream, &b)
    }
  }

  fn request(method: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in [
      (":method", method),
      (":scheme", "http"),
      (":authority", "h"),
      (":path", "/p"),
    ] {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  /// A client whose request went on a connection whose peer sent its settings.
  fn started(
    method: &str,
    end_stream: bool,
    peer_settings: &[(u16, u32)],
  ) -> (Http2Client, Vec<u8>) {
    let mut c = Http2Client::new(&Http2Settings::default());
    let mut out = Vec::new();
    c.encode_request_headers(&request(method), end_stream, &mut out);
    c.start().write_to(&mut out);
    c.dispatch(&settings(peer_settings), false);
    out.append(&mut c.take_output().into_vec());
    (c, out)
  }

  fn events(c: &mut Http2Client) -> Vec<ClientEvent> {
    std::iter::from_fn(|| c.poll()).collect()
  }

  /// The frames of `bytes`: their kinds, flags, streams and payloads.
  fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    if let Some(rest) = bytes.strip_prefix(PREFACE) {
      bytes = rest;
    }
    let mut out = Vec::new();
    while bytes.len() >= 9 {
      let h = Head::parse(bytes);
      out.push((h.kind, h.flags, h.stream, bytes[9 .. 9 + h.len].to_vec()));
      bytes = &bytes[9 + h.len ..];
    }
    assert!(bytes.is_empty(), "a frame is cut short");
    out
  }

  fn kinds(bytes: &[u8]) -> Vec<(u8, u32)> {
    frames(bytes)
      .into_iter()
      .map(|(k, _, s, _)| (k, s))
      .collect()
  }

  fn rst(bytes: &[u8]) -> Option<(u32, u32)> {
    frames(bytes)
      .into_iter()
      .find(|(k, ..)| *k == RST_STREAM)
      .map(|(_, _, s, p)| (s, u32::from_be_bytes([p[0], p[1], p[2], p[3]])))
  }

  fn status(code: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.add(b":status", code.as_bytes());
    h
  }

  #[test]
  fn the_connection_begins_with_the_preface_and_the_settings_of_the_client() {
    let (_, out) = started("GET", true, &[]);
    assert!(out.starts_with(PREFACE));
    let f = frames(&out);
    assert_eq!(f[0].0, SETTINGS);
    let params: Vec<(u16, u32)> = f[0]
      .3
      .as_chunks::<6>()
      .0
      .iter()
      .map(|p| {
        (
          u16::from_be_bytes([p[0], p[1]]),
          u32::from_be_bytes([p[2], p[3], p[4], p[5]]),
        )
      })
      .collect();
    let s = Http2Settings::default();
    assert_eq!(
      params,
      [
        (0x2, 0),
        (0x1, s.hpack_table_size),
        (0x8, 0),
        (0x3, s.max_concurrent_streams),
        (0x4, s.initial_stream_window_size),
      ]
    );
    // The connection's window, then the request, then the ack of the peer's settings.
    assert_eq!(
      kinds(&out)[1 ..],
      [(WINDOW_UPDATE, 0), (HEADERS, 1), (SETTINGS, 0)]
    );
  }

  #[test]
  fn a_response_read_in_any_pieces_comes_up_a_frame_at_a_time() {
    let mut peer = Peer::new();
    let mut response = peer.headers(1, 0, &[(":status", "200"), ("x-r", "1")]);
    response.extend(frame(DATA, 0, 1, b"hello"));
    // Frames of no data are frames too, one at a time.
    response.extend(frame(DATA, 0, 1, b""));
    response.extend(frame(DATA, PADDED, 1, &[2, b'!', 0, 0]));
    response.extend(frame(DATA, PADDED, 1, &[2, 0, 0]));
    response.extend(peer.headers(1, END_STREAM, &[("grpc-status", "0")]));
    let empty = || ClientEvent::Data {
      data: Body::default(),
      end_stream: false,
    };
    for step in [1, 2, 7, 13, response.len()] {
      let (mut c, _) = started("GET", true, &[]);
      for piece in response.chunks(step) {
        c.dispatch(piece, false);
      }
      let mut headers = status("200");
      headers.add(b"x-r", b"1");
      let mut trailers = HeaderMap::new();
      trailers.add(b"grpc-status", b"0");
      assert_eq!(
        events(&mut c),
        [
          ClientEvent::Headers {
            headers,
            end_stream: false
          },
          ClientEvent::Data {
            data: b"hello".to_vec().into(),
            end_stream: false
          },
          empty(),
          ClientEvent::Data {
            data: b"!".to_vec().into(),
            end_stream: false
          },
          empty(),
          ClientEvent::Trailers(trailers),
        ]
      );
      assert!(c.reusable(), "read in pieces of {step}");
    }
  }

  /// Envoy's codec decodes the data of a frame once all of the frame is in, padding and all, as
  /// nghttp2 tells it the padding then: what came of a frame that never ends is never decoded.
  #[test]
  fn the_data_of_a_frame_comes_up_once_the_frame_is_in() {
    let data = |d: &[u8], end_stream| ClientEvent::Data {
      data: d.to_vec().into(),
      end_stream,
    };
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&Peer::new().headers(1, 0, &[(":status", "200")]), false);
    assert!(matches!(events(&mut c)[..], [ClientEvent::Headers { .. }]));
    let hello = frame(DATA, 0, 1, b"hello");
    c.dispatch(&hello[.. hello.len() - 1], false);
    assert_eq!(events(&mut c), []);
    c.dispatch(&hello[hello.len() - 1 ..], false);
    assert_eq!(events(&mut c), [data(b"hello", false)]);
    // The padding is waited for too.
    let padded = frame(DATA, PADDED, 1, &[3, b'a', b'b', 0, 0, 0]);
    c.dispatch(&padded[.. padded.len() - 1], false);
    assert_eq!(events(&mut c), []);
    c.dispatch(&padded[padded.len() - 1 ..], false);
    assert_eq!(events(&mut c), [data(b"ab", false)]);
    let empty = frame(DATA, PADDED, 1, &[1, 0]);
    c.dispatch(&empty[.. empty.len() - 1], false);
    assert_eq!(events(&mut c), []);
    c.dispatch(&empty[empty.len() - 1 ..], false);
    assert_eq!(events(&mut c), [data(b"", false)]);
    let last = frame(DATA, PADDED | END_STREAM, 1, &[2, b'c', 0, 0]);
    c.dispatch(&last[.. last.len() - 1], false);
    assert_eq!(events(&mut c), []);
    c.dispatch(&last[last.len() - 1 ..], false);
    assert_eq!(events(&mut c), [data(b"c", true)]);
    assert!(c.reusable());

    // A length is checked against the bytes that come, not the length of their frame.
    let (mut c, _) = started("GET", true, &[]);
    let head = Peer::new().headers(1, 0, &[(":status", "200"), ("content-length", "4")]);
    c.dispatch(&head, false);
    assert!(matches!(events(&mut c)[..], [ClientEvent::Headers { .. }]));
    c.dispatch(&hello[.. hello.len() - 1], false);
    assert_eq!(rst(&c.take_output().into_vec()), None);
    assert_eq!(events(&mut c), []);
    c.dispatch(&hello[hello.len() - 1 ..], false);
    assert_eq!(rst(&c.take_output().into_vec()), Some((1, PROTOCOL_ERROR)));
    assert_eq!(events(&mut c), [BAD]);

    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&Peer::new().headers(1, 0, &[(":status", "200")]), false);
    c.dispatch(&hello[.. hello.len() - 1], false);
    c.dispatch(&[], true);
    assert!(
      matches!(
        events(&mut c)[..],
        [ClientEvent::Headers { .. }, ClientEvent::Error(_)]
      ),
      "the data of a cut frame comes up"
    );
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&Peer::new().headers(1, 0, &[(":status", "200")]), false);
    c.dispatch(
      &frame(DATA, PADDED | END_STREAM, 1, &[2, 0, 0])[.. 11],
      false,
    );
    assert!(matches!(events(&mut c)[..], [ClientEvent::Headers { .. }]));
    c.dispatch(&[], true);
    assert!(
      matches!(events(&mut c)[..], [ClientEvent::Error(_)]),
      "the end of a stream whose frame was cut comes up"
    );
  }

  #[test]
  fn the_peer_must_begin_with_its_settings() {
    let mut c = Http2Client::new(&Http2Settings::default());
    let mut out = Vec::new();
    c.encode_request_headers(&request("GET"), true, &mut out);
    c.start().write_to(&mut out);
    c.dispatch(&frame(PING, 0, 0, &[0; 8]), false);
    assert_eq!(events(&mut c), [BAD]);
    assert_eq!(kinds(&c.take_output().into_vec()), [(GOAWAY, 0)]);
    assert!(!c.reusable());
    assert!(!c.session().unwrap().can_open());
  }

  #[test]
  fn pings_are_acked_and_acks_are_not() {
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&frame(PING, 0, 0, b"12345678"), false);
    c.dispatch(&frame(PING, ACK, 0, b"12345678"), false);
    assert_eq!(
      frames(&c.take_output().into_vec()),
      [(PING, ACK, 0, b"12345678".to_vec())]
    );
    for bad in [frame(PING, 0, 1, b"12345678"), frame(PING, 0, 0, b"1234")] {
      let (mut c, _) = started("GET", true, &[]);
      c.dispatch(&bad, false);
      assert_eq!(events(&mut c), [BAD]);
    }
  }

  #[test]
  fn broken_settings_fail_the_connection() {
    for bad in [
      settings(&[(0x5, 100)]),
      settings(&[(0x4, 1 << 31)]),
      settings(&[(0x2, 2)]),
      frame(SETTINGS, 0, 0, &[0; 5]),
      frame(SETTINGS, ACK, 0, &[0; 6]),
      frame(SETTINGS, 0, 1, &[]),
    ] {
      let (mut c, _) = started("GET", true, &[]);
      c.dispatch(&bad, false);
      assert_eq!(events(&mut c), [BAD], "{bad:?}");
    }
  }

  #[test]
  fn streams_beyond_the_peers_limit_wait_for_one_to_close() {
    let (mut first, _) = started("GET", true, &[(0x3, 1)]);
    let session = first.session().unwrap();
    assert!(session.can_open());
    let mut second = Http2Client::new(&Http2Settings::default());
    let mut out = Vec::new();
    second.encode_request_headers(&request("GET"), true, &mut out);
    second.resume(session.clone()).write_to(&mut out);
    assert!(kinds(&out).is_empty(), "the second request waits");
    assert!(!session.can_open());
    let mut peer = Peer::new();
    first.dispatch(&peer.headers(1, END_STREAM, &[(":status", "204")]), false);
    assert_eq!(kinds(&second.take_output().into_vec()), [(HEADERS, 3)]);
    assert!(session.can_open());
    second.dispatch(&peer.headers(3, END_STREAM, &[(":status", "200")]), false);
    assert_eq!(
      events(&mut second),
      [ClientEvent::Headers {
        headers: status("200"),
        end_stream: true
      }]
    );
  }

  #[test]
  fn a_waiting_stream_whose_client_goes_never_opens() {
    let (first, _) = started("GET", true, &[(0x3, 1)]);
    let session = first.session().unwrap();
    let mut second = Http2Client::new(&Http2Settings::default());
    second.encode_request_headers(&request("GET"), true, &mut Vec::new());
    second.resume(session.clone());
    drop(second);
    assert!(session.can_open());
    drop(first);
    assert_eq!(kinds(&session.flush().into_vec()), [(RST_STREAM, 1)]);
  }

  #[test]
  fn a_request_body_waits_for_the_windows_and_goes_as_it_is() {
    let (mut c, _) = started("POST", false, &[(0x4, 10)]);
    let body = Body::Shared(bytes::Bytes::from_static(
      b"0123456789abcdefghijklmnopqrstuvwxy",
    ));
    let out = c.encode_request_body(body, true).into_vec();
    assert_eq!(frames(&out), [(DATA, 0, 1, b"0123456789".to_vec())]);
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 20), false);
    assert_eq!(
      frames(&c.take_output().into_vec()),
      [(DATA, 0, 1, b"abcdefghijklmnopqrst".to_vec())]
    );
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 100), false);
    assert_eq!(
      frames(&c.take_output().into_vec()),
      [(DATA, END_STREAM, 1, b"uvwxy".to_vec())]
    );
  }

  /// A client whose streams' body waiting for the windows has a high watermark of `limit`, with
  /// its request on a connection whose peer gives each stream a window of 4.
  fn watermarked(limit: u32) -> Http2Client {
    let mut c = Http2Client::new(&Http2Settings {
      initial_stream_window_size: limit,
      ..Default::default()
    });
    c.encode_request_headers(&request("POST"), false, &mut Vec::new());
    c.start();
    c.dispatch(&settings(&[(0x4, 4)]), false);
    c.take_output();
    c
  }

  /// A request body waiting for the windows goes over the high watermark once more than the
  /// initial stream window waits, and back under the low one once half of that is left, as the
  /// pending data of a stream of Envoy's codec does.
  #[test]
  fn a_request_body_backed_up_on_the_windows_goes_over_the_high_watermark_until_half_goes() {
    let mut c = watermarked(16);
    let mut out = Vec::new();
    c.encode_request_data(&[b'a'; 16], false, &mut out);
    assert!(c.take_send_watermarks().is_empty(), "12 bytes wait");
    c.encode_request_data(b"bcde", false, &mut out);
    assert!(c.take_send_watermarks().is_empty(), "16 bytes wait");
    c.encode_request_data(b"f", false, &mut out);
    assert_eq!(c.take_send_watermarks().into_vec(), [true], "17 bytes wait");
    assert!(c.take_send_watermarks().is_empty(), "taken");
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 8), false);
    assert!(c.take_send_watermarks().is_empty(), "9 bytes wait");
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 1), false);
    assert_eq!(c.take_send_watermarks().into_vec(), [false], "8 bytes wait");
  }

  /// A body over the high watermark that the windows let go at once goes over it and back.
  #[test]
  fn a_request_body_over_the_high_watermark_that_goes_at_once_goes_over_it_and_back() {
    let mut c = watermarked(16);
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 100), false);
    c.encode_request_data(&[b'a'; 17], false, &mut Vec::new());
    assert_eq!(c.take_send_watermarks().into_vec(), [true, false]);
  }

  #[test]
  fn a_request_body_with_no_high_watermark_never_goes_over_it() {
    let mut c = watermarked(0);
    c.encode_request_data(&[b'a'; 4096], false, &mut Vec::new());
    assert!(c.take_send_watermarks().is_empty());
  }

  /// The watermarks of a stream go to its own client, and those of a reset stream are dropped.
  #[test]
  fn a_streams_watermarks_go_to_its_client_until_it_is_reset() {
    let mut first = watermarked(16);
    let mut second = Http2Client::new(&Http2Settings::default());
    second.encode_request_headers(&request("POST"), false, &mut Vec::new());
    second.resume(first.session().unwrap());
    second.encode_request_data(&[b'b'; 21], false, &mut Vec::new());
    assert!(first.take_send_watermarks().is_empty());
    assert_eq!(second.take_send_watermarks().into_vec(), [true]);
    first.encode_request_data(&[b'a'; 21], false, &mut Vec::new());
    first.dispatch(&u32_frame(RST_STREAM, 1, 8), false);
    second.dispatch(&u32_frame(WINDOW_UPDATE, 3, 100), false);
    assert!(first.take_send_watermarks().is_empty());
    assert_eq!(second.take_send_watermarks().into_vec(), [false]);
  }

  /// Whether one of the pieces of `out` is `piece` itself, not a copy of it.
  fn shares(out: &Body, piece: &[u8]) -> bool {
    out
      .parts()
      .any(|p| std::ptr::eq(p.as_ptr(), piece.as_ptr()) && p.len() == piece.len())
  }

  #[test]
  fn a_request_body_goes_out_in_the_pieces_it_came_in() {
    static BODY: &[u8] = b"0123456789abcdefghij";
    let (mut c, _) = started("POST", false, &[(0x4, 10)]);
    let out = c.encode_request_body(Body::Shared(bytes::Bytes::from_static(BODY)), true);
    assert!(shares(&out, &BODY[.. 10]));
    assert_eq!(
      frames(&out.into_vec()),
      [(DATA, 0, 1, BODY[.. 10].to_vec())]
    );
    // What the windows let go later is not copied either.
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 20), false);
    let out = c.take_output();
    assert!(shares(&out, &BODY[10 ..]));
    assert_eq!(
      frames(&out.into_vec()),
      [(DATA, END_STREAM, 1, BODY[10 ..].to_vec())]
    );
  }

  #[test]
  fn a_request_body_in_pieces_goes_in_frames_without_joining_them() {
    let (mut c, _) = started("POST", false, &[]);
    let (a, b) = (
      bytes::Bytes::from(vec![b'a'; 10_000]),
      bytes::Bytes::from(vec![b'b'; 10_000]),
    );
    let mut body = Body::Shared(a.clone());
    body.append(Body::Shared(b.clone()));
    let joins = crate::body::joins();
    let out = c.encode_request_body(body, true);
    assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
    assert!(shares(&out, &a) && shares(&out, &b));
    let data: Vec<(u8, usize)> = frames(&out.into_vec())
      .into_iter()
      .map(|(kind, flags, _, payload)| (kind | flags, payload.len()))
      .collect();
    assert_eq!(data, [(DATA, 10_000), (DATA | END_STREAM, 10_000)]);
    let (mut c, _) = started("POST", false, &[]);
    let (a, b) = (
      bytes::Bytes::from(vec![b'a'; 20_000]),
      bytes::Bytes::from(vec![b'b'; 10]),
    );
    let mut body = Body::Shared(a.clone());
    body.append(Body::Shared(b.clone()));
    let joins = crate::body::joins();
    let out = c.encode_request_body(body, true);
    assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
    assert!(shares(&out, &a[.. 16_384]) && shares(&out, &a[16_384 ..]) && shares(&out, &b));
    let data: Vec<(u8, usize)> = frames(&out.into_vec())
      .into_iter()
      .map(|(kind, flags, _, payload)| (kind | flags, payload.len()))
      .collect();
    assert_eq!(data, [(DATA, 16_384), (DATA | END_STREAM, 3_626)]);
  }

  #[test]
  fn an_empty_end_of_a_request_body_is_a_frame_of_its_own() {
    let (mut c, _) = started("POST", false, &[]);
    let out = c.encode_request_body(Body::default(), true);
    assert_eq!(out.parts().count(), 1);
    assert_eq!(frames(&out.into_vec()), [(DATA, END_STREAM, 1, Vec::new())]);
    assert!(c.take_output().is_empty());
  }

  #[test]
  fn a_held_request_body_goes_out_as_it_is_once_the_connection_is_ready() {
    static BODY: &[u8] = b"held body";
    let mut c = Http2Client::new(&Http2Settings::default());
    c.encode_request_headers(&request("POST"), false, &mut Vec::new());
    let held = c.encode_request_body(Body::Shared(bytes::Bytes::from_static(BODY)), true);
    assert!(held.is_empty());
    let out = c.start();
    assert!(shares(&out, BODY));
    let f = frames(&out.into_vec());
    assert_eq!(f.last(), Some(&(DATA, END_STREAM, 1, BODY.to_vec())));
    // Starting again writes nothing.
    assert!(c.start().is_empty());
  }

  #[test]
  fn a_bigger_initial_window_lets_waiting_bodies_go() {
    let (mut c, _) = started("POST", false, &[(0x4, 0)]);
    let mut out = Vec::new();
    c.encode_request_data(b"abc", false, &mut out);
    c.encode_request_trailers(&status("x"), &mut out);
    assert!(kinds(&out).is_empty());
    c.dispatch(&settings(&[(0x4, 100)]), false);
    assert_eq!(
      kinds(&c.take_output().into_vec()),
      [(SETTINGS, 0), (DATA, 1), (HEADERS, 1)]
    );
  }

  #[test]
  fn streams_take_turns_at_the_connections_window() {
    let (mut first, _) = started("POST", false, &[(0x4, 1 << 20)]);
    let session = first.session().unwrap();
    let mut second = Http2Client::new(&Http2Settings::default());
    second.encode_request_headers(&request("POST"), false, &mut Vec::new());
    second.resume(session.clone());
    let mut out = Vec::new();
    first.encode_request_data(&vec![b'a'; 65_535], false, &mut out);
    second.encode_request_data(b"b", true, &mut out);
    first.encode_request_data(b"c", true, &mut out);
    assert_eq!(
      frames(&out).iter().map(|f| f.3.len()).sum::<usize>(),
      65_535
    );
    first.dispatch(&u32_frame(WINDOW_UPDATE, 0, 10), false);
    assert_eq!(
      frames(&session.flush().into_vec()),
      [
        (DATA, END_STREAM, 3, b"b".to_vec()),
        (DATA, END_STREAM, 1, b"c".to_vec())
      ]
    );
  }

  #[test]
  fn a_client_gone_before_its_stream_ended_resets_it() {
    let (c, _) = started("POST", false, &[]);
    let session = c.session().unwrap();
    drop(c);
    assert_eq!(rst(&session.flush().into_vec()), Some((1, CANCEL)));

    let (mut c, _) = started("GET", true, &[]);
    let session = c.session().unwrap();
    c.dispatch(
      &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
      false,
    );
    drop(c);
    assert_eq!(kinds(&session.flush().into_vec()), []);
  }

  #[test]
  fn parking_a_stream_whose_request_goes_on_resets_it() {
    let (mut c, _) = started("POST", false, &[]);
    c.dispatch(
      &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
      false,
    );
    let mut out = Body::default();
    let session = c.park(&mut out).expect("the connection goes on");
    assert_eq!(rst(&out.into_vec()), Some((1, CANCEL)));
    assert!(session.can_open());
  }

  /// Envoy's codec resets the stream of a try that ends early, and the connection stays in the
  /// pool.
  #[test]
  fn a_stream_not_over_is_reset_as_its_session_is_parked() {
    let (mut c, _) = started("GET", true, &[]);
    let mut out = Body::default();
    assert!(c.park(&mut out).is_some());
    let mut bytes = Vec::new();
    out.write_to(&mut bytes);
    assert_eq!(rst(&bytes), Some((1, CANCEL)));

    // A stream the upstream reset needs no reset of its own.
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&u32_frame(RST_STREAM, 1, 2), false);
    assert_eq!(
      events(&mut c),
      [ClientEvent::Error(CodecError::RemoteReset)]
    );
    let mut out = Body::default();
    assert!(c.park(&mut out).is_some());
    let mut bytes = Vec::new();
    out.write_to(&mut bytes);
    assert_eq!(rst(&bytes), None);
  }

  /// What Envoy's HTTP/2 pool counts of a stream's reset: one that the codec sends, to a stream
  /// not over or for an error of the peer's, and one that the peer sends.
  #[test]
  fn the_codec_tells_who_reset_its_stream() {
    use crate::codec::upstream::{StreamReset, UpstreamCodec};
    let codec = |c: Http2Client| UpstreamCodec::Http2(crate::spare::Kept::new(c));
    let (c, _) = started("GET", true, &[]);
    assert_eq!(codec(c).stream_reset(None), Some(StreamReset::Sent));

    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(
      &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
      false,
    );
    events(&mut c);
    assert_eq!(codec(c).stream_reset(None), None);

    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&u32_frame(RST_STREAM, 1, 2), false);
    assert_eq!(
      events(&mut c),
      [ClientEvent::Error(CodecError::RemoteReset)]
    );
    let c = codec(c);
    assert_eq!(
      c.stream_reset(Some(CodecError::RemoteReset)),
      Some(StreamReset::Received)
    );
    assert_eq!(c.stream_reset(None), None);

    // Envoy's pool counts no refused stream.
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&u32_frame(RST_STREAM, 1, REFUSED_STREAM), false);
    let error = CodecError::RemoteRefusedStreamReset;
    assert_eq!(events(&mut c), [ClientEvent::Error(error)]);
    assert_eq!(codec(c).stream_reset(Some(error)), None);

    // A malformed response, which the codec resets the stream for.
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(
      &Peer::new().headers(1, END_STREAM, &[(":status", "abc")]),
      false,
    );
    assert_eq!(events(&mut c), [BAD]);
    let ClientEvent::Error(error) = BAD else {
      unreachable!()
    };
    assert_eq!(codec(c).stream_reset(Some(error)), Some(StreamReset::Sent));

    // An error of the connection resets no stream: it goes away.
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&u32_frame(RST_STREAM, 0, 2), false);
    assert_eq!(events(&mut c), [BAD]);
    assert_eq!(codec(c).stream_reset(Some(error)), None);

    // Nor does an HTTP/1 codec.
    assert_eq!(UpstreamCodec::default().stream_reset(Some(error)), None);
  }

  #[test]
  fn a_reset_after_the_response_ended_changes_nothing() {
    let (mut c, _) = started("POST", false, &[]);
    c.dispatch(
      &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
      false,
    );
    c.dispatch(&u32_frame(RST_STREAM, 1, 0), false);
    assert_eq!(
      events(&mut c),
      [ClientEvent::Headers {
        headers: status("200"),
        end_stream: true
      }]
    );
    let mut out = Vec::new();
    c.encode_request_data(b"late", true, &mut out);
    assert!(kinds(&out).is_empty(), "nothing goes on a reset stream");
  }

  /// nghttp2 closes the streams a `GOAWAY` leaves out with `REFUSED_STREAM`, whatever its code.
  #[test]
  fn going_away_fails_the_streams_the_peer_did_not_take() {
    for code in [NO_ERROR, PROTOCOL_ERROR, 0xbee7] {
      let error = ClientEvent::Error(CodecError::RemoteRefusedStreamReset);
      let (mut first, _) = started("GET", true, &[]);
      let session = first.session().unwrap();
      let mut second = Http2Client::new(&Http2Settings::default());
      second.encode_request_headers(&request("GET"), true, &mut Vec::new());
      second.resume(session.clone());
      first.dispatch(&goaway(1, code), false);
      assert_eq!(events(&mut second), [error]);
      assert!(!session.can_open());
      first.dispatch(
        &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
        false,
      );
      assert_eq!(events(&mut first).len(), 1);
      assert!(!first.reusable(), "the connection takes no more streams");
    }
  }

  /// What the client sent since it started: the streams it reset with their codes, and the code
  /// it went away with, if it did.
  fn ends(c: &mut Http2Client) -> (Vec<(u32, u32)>, Option<u32>) {
    let mut resets = Vec::new();
    let mut away = None;
    for (kind, _, stream, payload) in frames(&c.take_output().into_vec()) {
      let code = |at: usize| u32::from_be_bytes(payload[at .. at + 4].try_into().unwrap());
      match kind {
        RST_STREAM => resets.push((stream, code(0))),
        GOAWAY => away = Some(code(4)),
        _ => {},
      }
    }
    (resets, away)
  }

  /// nghttp2 looks at a frame as its parts come: its size with its head, the stream of a
  /// `HEADERS` frame once what comes before its block is in, and each header of the block as it
  /// comes. What it finds then ends the connection or resets the stream, whether or not the rest
  /// of the frame ever comes.
  #[test]
  fn a_frame_is_refused_for_what_of_it_came() {
    let head = |len: usize, kind: u8, flags: u8, stream: u32| {
      let mut w = Wire::default();
      w.head(len, kind, flags, stream);
      w.out.to_vec()
    };
    let mut peer = Peer::new();
    let upper = peer.block(&[(":status", "200"), ("X-A", "1")]);
    let mut peer = Peer::new();
    // Huffman coded in more than 64 KiB.
    let long = peer.block(&[(":status", "200"), ("x-a", &"a".repeat(120_000))]);
    let padded_priority = PADDED | PRIORITY_FLAG;
    // What came, the streams reset, and the code of the end of the connection; `None` for one
    // that waits for the rest.
    type Cut = (&'static str, Vec<u8>, Vec<(u32, u32)>, Option<u32>);
    let cases: Vec<Cut> = vec![
      (
        "settings of 7 bytes",
        head(7, SETTINGS, 0, 0),
        vec![],
        Some(FRAME_SIZE_ERROR),
      ),
      (
        "settings of 33 entries",
        head(6 * 33, SETTINGS, 0, 0),
        vec![],
        Some(ENHANCE_YOUR_CALM),
      ),
      (
        "settings of 32 entries",
        head(6 * 32, SETTINGS, 0, 0),
        vec![],
        None,
      ),
      (
        "a ping of 9 bytes",
        head(9, PING, 0, 0),
        vec![],
        Some(FRAME_SIZE_ERROR),
      ),
      (
        "a goaway of 4 bytes",
        head(4, GOAWAY, 0, 0),
        vec![],
        Some(FRAME_SIZE_ERROR),
      ),
      (
        "a reset of 5 bytes",
        head(5, RST_STREAM, 0, 1),
        vec![],
        Some(FRAME_SIZE_ERROR),
      ),
      (
        "headers on stream 0",
        head(100, HEADERS, 0, 0),
        vec![],
        Some(PROTOCOL_ERROR),
      ),
      (
        "headers on stream 2",
        head(100, HEADERS, 0, 2),
        vec![],
        Some(PROTOCOL_ERROR),
      ),
      (
        "headers on stream 3",
        head(100, HEADERS, 0, 3),
        vec![],
        Some(PROTOCOL_ERROR),
      ),
      (
        "headers on stream 1",
        head(100, HEADERS, 0, 1),
        vec![],
        None,
      ),
      (
        "headers on stream 2 before its priority",
        [head(100, HEADERS, padded_priority, 2), vec![0; 5]].concat(),
        vec![],
        None,
      ),
      (
        "headers on stream 2 after its priority",
        [head(100, HEADERS, padded_priority, 2), vec![0; 6]].concat(),
        vec![],
        Some(PROTOCOL_ERROR),
      ),
      (
        "padding past the frame",
        [head(10, HEADERS, PADDED, 1), vec![10]].concat(),
        vec![],
        Some(PROTOCOL_ERROR),
      ),
      (
        "a promise before its stream",
        [head(100, PUSH_PROMISE, END_HEADERS, 1), vec![0; 3]].concat(),
        vec![],
        None,
      ),
      (
        "a promise with its stream",
        [head(100, PUSH_PROMISE, END_HEADERS, 1), vec![0, 0, 0, 2]].concat(),
        vec![],
        Some(PROTOCOL_ERROR),
      ),
      (
        "a header in upper case",
        [head(100, HEADERS, END_HEADERS, 1), upper].concat(),
        vec![(1, PROTOCOL_ERROR)],
        None,
      ),
      (
        "a value past what a string may take",
        [head(16_384, HEADERS, 0, 1), long[.. 16_000].to_vec()].concat(),
        vec![],
        Some(COMPRESSION_ERROR),
      ),
      (
        "a continuation longer than a frame may be",
        [
          frame(HEADERS, 0, 1, &[0x88]),
          head(16_385, CONTINUATION, 0, 1),
        ]
        .concat(),
        vec![],
        Some(FRAME_SIZE_ERROR),
      ),
      (
        "an index past the table",
        [head(100, HEADERS, END_HEADERS, 1), vec![0xff, 0x7f]].concat(),
        vec![],
        Some(COMPRESSION_ERROR),
      ),
    ];
    for (name, bytes, resets, away) in cases {
      for whole in [true, false] {
        let (mut c, _) = started("GET", true, &[]);
        let _ = c.take_output();
        if whole {
          c.dispatch(&bytes, false);
        } else {
          for b in &bytes {
            c.dispatch(std::slice::from_ref(b), false);
          }
        }
        let failed = !events(&mut c).is_empty();
        assert_eq!(ends(&mut c), (resets.clone(), away), "{name}");
        assert_eq!(failed, away.is_some() || !resets.is_empty(), "{name}");
      }
    }
  }

  /// nghttp2 writes nothing else of a read in which it ends the connection: a stream the codec
  /// reset in that read fails with the connection, as Envoy's codec hears of a reset of its own as
  /// it writes it. One reset in a read before is the peer's to Envoy's codec.
  #[test]
  fn a_reset_goes_with_the_read_that_ends_the_connection() {
    let names: Vec<String> = (0 .. 100).map(|i| format!("x-{i}")).collect();
    let mut fields = vec![(":status", "200")];
    fields.extend(names.iter().map(|n| (n.as_str(), "")));
    let headers = Peer::new().headers(1, END_STREAM, &fields);
    let long_ping = frame(PING, 0, 0, &[0; 9]);
    let (mut c, _) = started("GET", true, &[]);
    let _ = c.take_output();
    c.dispatch(&[&headers[..], &long_ping].concat(), false);
    assert_eq!(events(&mut c), [BAD]);
    assert_eq!(ends(&mut c), (vec![], Some(FRAME_SIZE_ERROR)));
    assert!(!c.reset_sent());

    let (mut c, _) = started("GET", true, &[]);
    let _ = c.take_output();
    c.dispatch(&headers, false);
    c.dispatch(&long_ping, false);
    assert_eq!(
      events(&mut c),
      [ClientEvent::Error(CodecError::RemoteReset)]
    );
    assert_eq!(
      ends(&mut c),
      (vec![(1, INTERNAL_ERROR)], Some(FRAME_SIZE_ERROR))
    );
  }

  /// `nghttp2_session_on_goaway_received`: a `GOAWAY` names one of the client's streams, and no
  /// later one than a `GOAWAY` before it.
  #[test]
  fn a_goaway_names_a_stream_of_the_client_no_later_than_before() {
    for (frames, away) in [
      (goaway(2, NO_ERROR), Some(PROTOCOL_ERROR)),
      (goaway(3, NO_ERROR), None),
      (
        [goaway(1, NO_ERROR), goaway(3, NO_ERROR)].concat(),
        Some(PROTOCOL_ERROR),
      ),
      ([goaway(3, NO_ERROR), goaway(1, NO_ERROR)].concat(), None),
      (goaway(0x8000_0001, NO_ERROR), None),
    ] {
      let (mut c, _) = started("GET", true, &[]);
      let _ = c.take_output();
      c.dispatch(&frames, false);
      assert_eq!(ends(&mut c).1, away, "{frames:?}");
    }
  }

  /// nghttp2 is done with a header block once the frame that ends it is, padding and all.
  #[test]
  fn a_block_is_over_with_the_frame_that_ends_it() {
    let mut peer = Peer::new();
    let block = peer.block(&[(":status", "200")]);
    let payload = [&[3][..], &block, &[0; 3]].concat();
    let bytes = frame(HEADERS, PADDED | END_HEADERS | END_STREAM, 1, &payload);
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&bytes[.. bytes.len() - 1], false);
    assert_eq!(events(&mut c), []);
    c.dispatch(&bytes[bytes.len() - 1 ..], false);
    assert!(matches!(
      events(&mut c)[..],
      [ClientEvent::Headers {
        end_stream: true,
        ..
      }]
    ));

    // A stream let go while the padding came reads its block for the table alone: one with no
    // status resets it no more.
    let mut peer = Peer::new();
    let block = peer.block(&[("x-a", "1")]);
    let payload = [&[3][..], &block, &[0; 3]].concat();
    let bytes = frame(HEADERS, PADDED | END_HEADERS, 1, &payload);
    let (mut first, _) = started("GET", true, &[]);
    let session = first.session().unwrap();
    let mut second = Http2Client::new(&Http2Settings::default());
    second.encode_request_headers(&request("GET"), true, &mut Vec::new());
    second.resume(session.clone());
    let _ = session.flush();
    first.dispatch(&bytes[.. bytes.len() - 1], false);
    drop(first);
    second.dispatch(&bytes[bytes.len() - 1 ..], false);
    let resets: Vec<_> = frames(&session.flush().into_vec())
      .into_iter()
      .filter(|f| f.0 == RST_STREAM)
      .map(|f| (f.2, f.3))
      .collect();
    assert_eq!(resets, [(1, CANCEL.to_be_bytes().to_vec())]);
    assert_eq!(events(&mut second), []);
  }

  /// A case: what it is, the header fields, and the frame's flags.
  type Case = (&'static str, Vec<(&'static str, &'static str)>, u8);

  #[test]
  fn broken_responses_reset_the_stream() {
    let cases: Vec<Case> = vec![
      ("no status", vec![("x", "1")], 0),
      ("a bad status", vec![(":status", "2x0")], 0),
      ("a status of two digits", vec![(":status", "99")], 0),
      ("a status of four digits", vec![(":status", "0200")], 0),
      (
        "an upper-case name",
        vec![(":status", "200"), ("X-A", "1")],
        0,
      ),
      ("an empty name", vec![(":status", "200"), ("", "1")], 0),
      (
        "two content-lengths",
        vec![
          (":status", "200"),
          ("content-length", "0"),
          ("content-length", "0"),
        ],
        0,
      ),
      (
        "a content-length of an interim response",
        vec![(":status", "100"), ("content-length", "0")],
        0,
      ),
      (
        "a content-length of a 204 other than 0",
        vec![(":status", "204"), ("content-length", "00")],
        0,
      ),
      (
        "a bad header before more than the limit",
        std::iter::once((":status", "200"))
          .chain(std::iter::once(("Bad", "1")))
          .chain(std::iter::repeat_n(("x", ""), 100))
          .collect(),
        0,
      ),
      (
        "a request pseudo-header",
        vec![(":status", "200"), (":path", "/")],
        0,
      ),
      (
        "a pseudo-header after a field",
        vec![("x", "1"), (":status", "200")],
        0,
      ),
      (
        "two statuses",
        vec![(":status", "200"), (":status", "200")],
        0,
      ),
      (
        "a connection header",
        vec![(":status", "200"), ("connection", "close")],
        0,
      ),
      (
        "transfer-encoding",
        vec![(":status", "200"), ("transfer-encoding", "chunked")],
        0,
      ),
      (
        "te other than trailers",
        vec![(":status", "200"), ("te", "gzip")],
        0,
      ),
      ("a bad value", vec![(":status", "200"), ("x", "a\x01b")], 0),
      (
        "informational headers that end the stream",
        vec![(":status", "103")],
        END_STREAM,
      ),
      ("a switch of protocols", vec![(":status", "101")], 0),
      (
        "a bad content-length",
        vec![(":status", "200"), ("content-length", "x")],
        0,
      ),
      (
        "a content-length on an ended response",
        vec![(":status", "200"), ("content-length", "3")],
        END_STREAM,
      ),
    ];
    for (name, fields, flags) in cases {
      let (mut c, _) = started("GET", true, &[]);
      c.dispatch(&Peer::new().headers(1, flags, &fields), false);
      assert_eq!(events(&mut c), [BAD], "{name}");
      assert_eq!(
        rst(&c.take_output().into_vec()),
        Some((1, PROTOCOL_ERROR)),
        "{name}"
      );
      assert!(!c.reusable());
    }
  }

  #[test]
  fn broken_trailers_reset_the_stream() {
    for (fields, flags) in [
      (vec![("x", "1")], 0),
      (vec![(":status", "200")], END_STREAM),
      (vec![("X", "1")], END_STREAM),
      // The response took no length, and the trailers give one the body is not.
      (vec![("content-length", "5")], END_STREAM),
    ] {
      let (mut c, _) = started("GET", true, &[]);
      let mut peer = Peer::new();
      c.dispatch(&peer.headers(1, 0, &[(":status", "200")]), false);
      c.dispatch(&peer.headers(1, flags, &fields), false);
      assert_eq!(events(&mut c)[1 ..], [BAD]);
    }
  }

  #[test]
  fn informational_headers_come_before_the_response() {
    let (mut c, _) = started("GET", true, &[]);
    let mut peer = Peer::new();
    c.dispatch(&peer.headers(1, 0, &[(":status", "100")]), false);
    c.dispatch(
      &peer.headers(
        1,
        END_STREAM,
        &[(":status", "304"), ("content-length", "3")],
      ),
      false,
    );
    let mut final_headers = status("304");
    final_headers.add(b"content-length", b"3");
    assert_eq!(
      events(&mut c),
      [
        ClientEvent::Informational(status("100")),
        ClientEvent::Headers {
          headers: final_headers,
          end_stream: true
        },
      ]
    );
  }

  /// A header block in a `HEADERS` frame and as many `CONTINUATION` frames as it takes.
  fn split_block(stream: u32, flags: u8, block: &[u8]) -> Vec<u8> {
    let chunks: Vec<&[u8]> = block.chunks(MAX_FRAME).collect();
    let mut out = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
      let end = if i + 1 == chunks.len() {
        END_HEADERS
      } else {
        0
      };
      out.extend(
        if i == 0 {
          frame(HEADERS, flags | end, stream, chunk)
        } else {
          frame(CONTINUATION, end, stream, chunk)
        },
      );
    }
    out
  }

  /// Envoy's codec refuses a response of more than `max_headers_count` headers, the status and
  /// each cookie counted, or whose names and values come to more than `max_header_list_size`
  /// bytes: nghttp2 resets the stream with `INTERNAL_ERROR`, which the codec takes for a reset of
  /// the peer's. Trailers are counted apart.
  #[test]
  fn headers_past_envoys_limits_reset_the_stream() {
    let named = |prefix: &str, n: usize, value: &str| -> Vec<(String, String)> {
      (0 .. n)
        .map(|i| (format!("{prefix}{i:03}"), value.to_string()))
        .collect()
    };
    let with = |extra: &[(&str, &str)]| -> Vec<(String, String)> {
      extra
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    };
    let status = || with(&[(":status", "200")]);
    type Fields = Vec<(String, String)>;
    let cases: Vec<(&str, Fields, bool)> = vec![
      ("a hundred", [status(), named("x", 99, "")].concat(), true),
      (
        "a hundred and one",
        [status(), named("x", 100, "")].concat(),
        false,
      ),
      (
        "two cookies past a hundred",
        [
          status(),
          named("x", 98, ""),
          with(&[("cookie", "a"), ("cookie", "b")]),
        ]
        .concat(),
        false,
      ),
      (
        "an inline header twice, joined",
        [
          status(),
          named("x", 98, ""),
          with(&[("content-type", "a"), ("content-type", "b")]),
        ]
        .concat(),
        true,
      ),
      (
        "bytes under the limit that HPACK's overhead would put over",
        [status(), named("x", 50, &"a".repeat(1197))].concat(),
        true,
      ),
      (
        "bytes at the limit",
        [status(), with(&[("x", &"a".repeat(60 * 1024 - 11))])].concat(),
        true,
      ),
      (
        "bytes past the limit",
        [status(), with(&[("x", &"a".repeat(60 * 1024 - 10))])].concat(),
        false,
      ),
    ];
    for (name, fields, taken) in cases {
      let (mut c, _) = started("GET", true, &[]);
      let fields: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
      let block = Peer::new().block(&fields);
      c.dispatch(&split_block(1, END_STREAM, &block), false);
      let events = events(&mut c);
      if taken {
        assert!(
          matches!(events[..], [ClientEvent::Headers { .. }]),
          "{name}: {events:?}"
        );
      } else {
        assert_eq!(
          events,
          [ClientEvent::Error(CodecError::RemoteReset)],
          "{name}"
        );
        assert_eq!(
          rst(&c.take_output().into_vec()),
          Some((1, INTERNAL_ERROR)),
          "{name}"
        );
        assert!(c.reset_sent(), "{name}");
      }
    }
    for (n, taken) in [(100, true), (101, false)] {
      let (mut c, _) = started("GET", true, &[]);
      let mut peer = Peer::new();
      c.dispatch(
        &peer.headers(
          1,
          0,
          &[status(), named("x", 99, "")]
            .concat()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>(),
        ),
        false,
      );
      let trailers = named("t", n, "");
      let trailers: Vec<(&str, &str)> = trailers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
      c.dispatch(&peer.headers(1, END_STREAM, &trailers), false);
      let events = events(&mut c);
      assert_eq!(
        matches!(events[1 ..], [ClientEvent::Trailers(_)]),
        taken,
        "{n} trailers: {events:?}"
      );
    }
  }

  /// Headers are kept as Envoy's codec keeps them: the cookies joined last, the inline headers
  /// joined after `,`, and the length of nothing of a `204` taken out. A status nghttp2 reads as
  /// three digits is a final one under 100 too, and trailers may give the length the body was.
  #[test]
  fn headers_are_kept_as_envoys_codec_keeps_them() {
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(
      &Peer::new().headers(
        1,
        END_STREAM,
        &[
          (":status", "200"),
          ("cookie", "a"),
          ("cache-control", "x"),
          ("x", "1"),
          ("cookie", "b"),
          ("cache-control", "y"),
        ],
      ),
      false,
    );
    let mut want = status("200");
    want.add(b"cache-control", b"x,y");
    want.add(b"x", b"1");
    want.add(b"cookie", b"a; b");
    assert_eq!(
      events(&mut c),
      [ClientEvent::Headers {
        headers: want,
        end_stream: true
      }]
    );
    for (code, cl) in [("204", Some("0")), ("000", None), ("099", None)] {
      let (mut c, _) = started("GET", true, &[]);
      let mut fields = vec![(":status", code)];
      fields.extend(cl.map(|v| ("content-length", v)));
      c.dispatch(&Peer::new().headers(1, END_STREAM, &fields), false);
      assert_eq!(
        events(&mut c),
        [ClientEvent::Headers {
          headers: status(code),
          end_stream: true
        }],
        "{code}"
      );
    }
    let (mut c, _) = started("GET", true, &[]);
    let mut peer = Peer::new();
    c.dispatch(&peer.headers(1, 0, &[(":status", "200")]), false);
    c.dispatch(&frame(DATA, 0, 1, b"hi"), false);
    c.dispatch(
      &peer.headers(1, END_STREAM, &[("content-length", "2")]),
      false,
    );
    assert!(matches!(
      events(&mut c)[..],
      [_, ClientEvent::Data { .. }, ClientEvent::Trailers(_)]
    ));
  }

  /// What Envoy's `ProtocolConstraints` take of the peer: two frames of headers or data in a
  /// row with nothing in them and no end, more `PRIORITY` frames than a hundred a stream and a
  /// hundred more, or more `WINDOW_UPDATE` frames than it allows, end the connection.
  #[test]
  fn floods_of_frames_end_the_connection() {
    let mut peer = Peer::new();
    let headers = peer.headers(1, 0, &[(":status", "200")]);
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
      (
        "empty data",
        vec![frame(DATA, 0, 1, b""), frame(DATA, 0, 1, b"")],
      ),
      (
        "empty padded data",
        vec![frame(DATA, 0, 1, b""), frame(DATA, PADDED, 1, &[1, 0])],
      ),
      (
        "priority",
        vec![frame(PRIORITY, 0, 3, &[0, 0, 0, 0, 16]); 201],
      ),
      (
        "window updates",
        vec![frame(WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes()); 8],
      ),
    ];
    for (name, frames) in cases {
      let (mut c, _) = started("GET", true, &[]);
      c.dispatch(&headers, false);
      let (last, taken) = frames.split_last().unwrap();
      c.dispatch(&taken.concat(), false);
      assert!(
        !events(&mut c)
          .iter()
          .any(|e| matches!(e, ClientEvent::Error(_))),
        "{name}: before the last"
      );
      c.dispatch(last, false);
      assert_eq!(events(&mut c), [BAD], "{name}");
      assert!(!c.reusable(), "{name}");
    }
  }

  /// nghttp2 ends the connection for settings a server may not send to its client: push turned
  /// on, extended `CONNECT` above 1 or taken back, RFC 7540's priorities above 1 or changed after
  /// the first `SETTINGS`, and an ack of settings the client did not send.
  #[test]
  fn settings_a_server_may_not_send_end_the_connection() {
    let ack = frame(SETTINGS, ACK, 0, &[]);
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
      ("push off", settings(&[(0x2, 0)]), true),
      ("push on", settings(&[(0x2, 1)]), false),
      ("extended CONNECT of 2", settings(&[(0x8, 2)]), false),
      (
        "extended CONNECT taken back",
        [settings(&[(0x8, 1)]), settings(&[(0x8, 0)])].concat(),
        false,
      ),
      (
        "extended CONNECT given",
        [settings(&[(0x8, 0)]), settings(&[(0x8, 1)])].concat(),
        true,
      ),
      ("priorities of 2", settings(&[(0x9, 2)]), false),
      (
        "priorities turned off after the first",
        settings(&[(0x9, 1)]),
        false,
      ),
      (
        "priorities left on after the first",
        settings(&[(0x9, 0)]),
        true,
      ),
      // nghttp2 takes the last value of a setting a frame repeats.
      ("push on, then off", settings(&[(0x2, 1), (0x2, 0)]), true),
      ("push off, then on", settings(&[(0x2, 0), (0x2, 1)]), false),
      (
        "priorities turned off, then left on",
        settings(&[(0x9, 1), (0x9, 0)]),
        true,
      ),
      (
        "a window too large, then one that fits",
        settings(&[(0x4, u32::MAX), (0x4, 100)]),
        true,
      ),
      ("an ack", ack.clone(), true),
      ("two acks", [ack.clone(), ack].concat(), false),
    ];
    for (name, frames, taken) in cases {
      let (mut c, _) = started("GET", true, &[]);
      c.dispatch(&frames, false);
      c.dispatch(
        &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
        false,
      );
      let events = events(&mut c);
      assert_eq!(
        matches!(events[..], [ClientEvent::Headers { .. }]),
        taken,
        "{name}: {events:?}"
      );
    }

    // The first settings may give a setting twice, of which the last counts.
    let (mut c, _) = started("GET", true, &[(0x9, 0), (0x9, 1)]);
    c.dispatch(
      &Peer::new().headers(1, END_STREAM, &[(":status", "200")]),
      false,
    );
    assert!(matches!(events(&mut c)[..], [ClientEvent::Headers { .. }]));
  }

  #[test]
  fn the_body_must_match_its_content_length() {
    for (body, end) in [(&b"abcd"[..], false), (&b"ab"[..], true)] {
      let (mut c, _) = started("GET", true, &[]);
      let mut peer = Peer::new();
      c.dispatch(
        &peer.headers(1, 0, &[(":status", "200"), ("content-length", "3")]),
        false,
      );
      c.dispatch(
        &frame(DATA, if end { END_STREAM } else { 0 }, 1, body),
        false,
      );
      assert_eq!(events(&mut c)[1 ..], [BAD]);
      assert_eq!(rst(&c.take_output().into_vec()), Some((1, PROTOCOL_ERROR)));
    }
    let (mut c, _) = started("GET", true, &[]);
    let mut peer = Peer::new();
    c.dispatch(
      &peer.headers(1, 0, &[(":status", "200"), ("content-length", "3")]),
      false,
    );
    c.dispatch(&peer.headers(1, END_STREAM, &[("x", "1")]), false);
    assert_eq!(
      events(&mut c)[1 ..],
      [BAD],
      "trailers before all of the body"
    );
  }

  #[test]
  fn a_head_response_has_no_body_whatever_its_content_length() {
    let (mut c, _) = started("HEAD", true, &[]);
    let mut peer = Peer::new();
    c.dispatch(
      &peer.headers(
        1,
        END_STREAM,
        &[(":status", "200"), ("content-length", "10")],
      ),
      false,
    );
    assert!(matches!(
      events(&mut c)[..],
      [ClientEvent::Headers {
        end_stream: true,
        ..
      }]
    ));
    let (mut c, _) = started("HEAD", true, &[]);
    c.dispatch(&peer.headers(1, 0, &[(":status", "200")]), false);
    c.dispatch(&frame(DATA, END_STREAM, 1, b"x"), false);
    assert_eq!(events(&mut c)[1 ..], [BAD]);
  }

  #[test]
  fn data_must_follow_the_headers_and_fit_the_windows() {
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&frame(DATA, 0, 1, b"x"), false);
    assert_eq!(events(&mut c), [BAD]);
    assert_eq!(rst(&c.take_output().into_vec()), Some((1, PROTOCOL_ERROR)));

    let small = Http2Settings {
      initial_stream_window_size: 4,
      ..Http2Settings::default()
    };
    let mut c = Http2Client::new(&small);
    c.encode_request_headers(&request("GET"), true, &mut Vec::new());
    c.start();
    c.dispatch(&settings(&[]), false);
    c.dispatch(&Peer::new().headers(1, 0, &[(":status", "200")]), false);
    c.dispatch(&frame(DATA, 0, 1, b"12345"), false);
    assert_eq!(events(&mut c)[1 ..], [BAD]);
    assert!(rst(&c.take_output().into_vec()).is_some_and(|r| r == (1, FLOW_CONTROL_ERROR)));
  }

  #[test]
  fn frames_on_streams_never_opened_fail_the_connection() {
    for bad in [
      frame(DATA, 0, 3, b"x"),
      frame(DATA, 0, 0, b"x"),
      Peer::new().headers(3, 0, &[(":status", "200")]),
      Peer::new().headers(2, 0, &[(":status", "200")]),
      u32_frame(WINDOW_UPDATE, 5, 1),
      u32_frame(RST_STREAM, 5, 0),
      frame(PUSH_PROMISE, END_HEADERS, 1, &[0, 0, 0, 2]),
      frame(CONTINUATION, END_HEADERS, 1, &[]),
      frame(PRIORITY, 0, 0, &[0; 5]),
      frame(DATA, PADDED, 1, &[]),
      vec![0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 1],
    ] {
      let (mut c, _) = started("GET", true, &[]);
      c.dispatch(&Peer::new().headers(1, 0, &[(":status", "200")]), false);
      c.dispatch(&bad, false);
      assert_eq!(events(&mut c)[1 ..], [BAD], "{bad:?}");
      assert!(kinds(&c.take_output().into_vec()).contains(&(GOAWAY, 0)));
    }
  }

  #[test]
  fn what_comes_for_a_stream_that_is_over_is_dropped_and_its_window_given_back() {
    let small = Http2Settings {
      initial_connection_window_size: 65_535,
      ..Http2Settings::default()
    };
    let mut c = Http2Client::new(&small);
    c.encode_request_headers(&request("GET"), true, &mut Vec::new());
    c.start();
    c.dispatch(&settings(&[]), false);
    c.take_output().into_vec();
    c.dispatch(&u32_frame(RST_STREAM, 1, 8), false);
    let mut peer = Peer::new();
    c.dispatch(&peer.headers(1, 0, &[(":status", "200")]), false);
    for _ in 0 .. 3 {
      c.dispatch(&frame(DATA, 0, 1, &[b'x'; 16_384]), false);
    }
    assert_eq!(
      events(&mut c),
      [ClientEvent::Error(CodecError::RemoteReset)]
    );
    assert_eq!(kinds(&c.take_output().into_vec()), [(WINDOW_UPDATE, 0)]);
  }

  #[test]
  fn header_blocks_go_in_continuations_both_ways() {
    let (mut c, _) = started("GET", false, &[]);
    let mut peer = Peer::new();
    let block = peer.block(&[(":status", "200"), ("x-long", &"v".repeat(100))]);
    let (a, b) = block.split_at(10);
    c.dispatch(&frame(HEADERS, 0, 1, a), false);
    c.dispatch(&frame(CONTINUATION, END_HEADERS, 1, b), false);
    assert!(matches!(events(&mut c)[..], [ClientEvent::Headers { .. }]));

    let mut big = request("POST");
    big.add(b"x-big", "v".repeat(20_000).as_bytes());
    let mut c = Http2Client::new(&Http2Settings::default());
    let mut out = Vec::new();
    c.encode_request_headers(&big, true, &mut out);
    c.start().write_to(&mut out);
    let k = kinds(&out);
    assert_eq!(k[2 ..], [(HEADERS, 1), (CONTINUATION, 1)]);
  }

  #[test]
  fn a_closed_connection_fails_the_streams_not_over() {
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&[], true);
    assert_eq!(
      events(&mut c),
      [ClientEvent::Error(CodecError::PrematureClose)]
    );
    assert!(!c.reusable());
  }

  #[test]
  fn requests_go_as_h2_sends_them() {
    let mut h = HeaderMap::new();
    for (k, v) in [
      (":method", "GET"),
      ("host", "example.com"),
      ("Connection", "keep-alive"),
      ("te", "trailers"),
      ("X-Upper", "1"),
      ("bad name", "x"),
      ("x-bad-value", "a\nb"),
    ] {
      h.add(k.as_bytes(), v.as_bytes());
    }
    let mut c = Http2Client::new(&Http2Settings::default());
    let mut out = Vec::new();
    c.encode_request_headers(&h, true, &mut out);
    c.start().write_to(&mut out);
    let block = frames(&out).into_iter().find(|f| f.0 == HEADERS).unwrap().3;
    let mut fields = Vec::new();
    Decoder::new(4096)
      .decode(&block, |k, v| {
        fields.push((
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        ))
      })
      .unwrap();
    let fields: Vec<(&str, &str)> = fields
      .iter()
      .map(|(k, v)| (k.as_str(), v.as_str()))
      .collect();
    assert_eq!(
      fields,
      [
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "example.com"),
        (":path", "/"),
        ("te", "trailers"),
        ("x-upper", "1"),
      ]
    );

    for bad in [
      vec![(":path", "/")],
      vec![(":method", "G ET")],
      vec![(":method", "GET"), (":authority", "a b")],
      vec![(":method", "GET"), (":path", "/a b")],
    ] {
      let mut h = HeaderMap::new();
      for (k, v) in bad {
        h.add(k.as_bytes(), v.as_bytes());
      }
      let mut c = Http2Client::new(&Http2Settings::default());
      c.encode_request_headers(&h, true, &mut Vec::new());
      c.start();
      assert_eq!(
        events(&mut c),
        [ClientEvent::Error(CodecError::BadRequest(
          "http2.invalid_request"
        ))]
      );
    }
  }

  type Fields = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, Vec<u8>);

  fn fields(p: Option<Pseudo>) -> Option<Fields> {
    p.map(|p| {
      (
        p.method.to_vec(),
        p.scheme.to_vec(),
        p.authority.map(|a| a.to_vec()),
        p.path.to_vec(),
      )
    })
  }

  /// [`Pseudo::of`] and what the URI parser makes of the same request line.
  fn both(
    method: &[u8],
    scheme: &[u8],
    authority: Option<&[u8]>,
    path: &[u8],
  ) -> [Option<Fields>; 2] {
    let mut h = HeaderMap::new();
    h.add(b":method", method);
    h.add(b":scheme", scheme);
    if let Some(a) = authority {
      h.add(b":authority", a);
    }
    h.add(b":path", path);
    let parsed = http::Method::from_bytes(method)
      .ok()
      .and_then(|m| Pseudo::parsed(m, authority, scheme, path));
    [fields(Pseudo::of(&h)), fields(parsed)]
  }

  #[test]
  fn a_request_line_the_parser_takes_as_it_is_goes_as_the_parser_would_send_it() {
    let mut plain = 0;
    for b in 0 ..= 255u8 {
      for path in [
        vec![b'/', b],
        vec![b'/', b'a', b'?', b],
        vec![b'/', b'x', b, b'y'],
      ] {
        let [of, parsed] = both(b"GET", b"https", Some(b"example.com:8443"), &path);
        assert_eq!(of, parsed, "path {path:?}");
        plain += usize::from(plain_path(&path));
        assert!(!plain_path(&path) || of.as_ref().is_some_and(|f| f.3 == path));
      }
      for authority in [
        vec![b],
        vec![b'a', b],
        vec![b'a', b':', b],
        vec![b, b'.', b'c', b':', b'1'],
      ] {
        for scheme in [&b"http"[..], b"https", b"ftp", b"HTTP", b"h t", b""] {
          let [of, parsed] = both(b"POST", scheme, Some(&authority), b"/p");
          assert_eq!(of, parsed, "authority {authority:?} over {scheme:?}");
        }
      }
    }
    assert!(plain > 3 * 70, "most paths of a byte are plain: {plain}");
    for (method, scheme, authority, path) in [
      (&b"GET"[..], &b"http"[..], None, &b"/a/b?c=d&e"[..]),
      (b"GET", b"https", None, b"/x"),
      (b"OPTIONS", b"http", Some(&b"h"[..]), b"*"),
      (b"CONNECT", b"http", Some(b"h:443"), b""),
      (b"GET", b"http", Some(b"h"), b""),
      (b"GET", b"http", Some(b"h:65535"), b"/a#frag"),
      (b"GET", b"http", Some(b"h:123456"), b"/"),
      (b"GET", b"http", Some(b"[::1]:80"), b"/"),
      (b"GET", b"http", Some(b"user@h"), b"/"),
      (b"GET", b"http", Some(b"h:"), b"/"),
      (b"get", b"http", Some(b"h"), b"/{\"json\"}"),
      (b"BREW", b"http", Some(b"h"), b"/pot"),
      (b"G T", b"http", Some(b"h"), b"/"),
    ] {
      let [of, parsed] = both(method, scheme, authority, path);
      assert_eq!(of, parsed, "{method:?} {scheme:?} {authority:?} {path:?}");
    }
    let long = [&b"/"[..], &[b'a'; 1 << 15]].concat();
    let [of, parsed] = both(b"GET", b"http", Some(b"h"), &long);
    assert!(!plain_path(&long) && of == parsed);
  }

  #[test]
  fn a_header_name_is_taken_as_the_http_crate_takes_it() {
    for b in 0 ..= 255u8 {
      for name in [
        vec![b.to_ascii_lowercase()],
        vec![b'x', b.to_ascii_lowercase(), b'y'],
      ] {
        assert_eq!(
          header_name(&name),
          http::HeaderName::from_bytes(&name).is_ok(),
          "{name:?}"
        );
      }
    }
    for len in [0, (1 << 16) - 1, 1 << 16] {
      let name = vec![b'a'; len];
      assert_eq!(
        header_name(&name),
        http::HeaderName::from_bytes(&name).is_ok(),
        "{len}"
      );
    }
  }

  #[test]
  fn a_stream_takes_the_event_queue_of_one_that_went() {
    let mut core = Core::new(&Http2Settings::default());
    let mut h = HeaderMap::new();
    h.add(b":method", b"GET");
    h.add(b":path", b"/");
    let first = core
      .start_stream(Pseudo::of(&h).unwrap(), &h, true)
      .unwrap();
    let events = &mut core.streams.get_mut(&first).unwrap().events;
    events.push_back(ClientEvent::Error(CodecError::PrematureClose));
    let at = events.as_slices().0.as_ptr() as usize;
    core.release(first);
    assert_eq!(kept_event_queues(), 1);
    // A stream of another connection of the worker takes it.
    let mut other = Core::new(&Http2Settings::default());
    let next = other
      .start_stream(Pseudo::of(&h).unwrap(), &h, true)
      .unwrap();
    let events = &other.streams[&next].events;
    assert!(kept_event_queues() == 0 && events.is_empty());
    assert_eq!(events.as_slices().0.as_ptr() as usize, at);
    // The queue goes back each time its stream goes, as long as it is short and few are kept.
    other.release(next);
    let empty = core
      .start_stream(Pseudo::of(&h).unwrap(), &h, true)
      .unwrap();
    core.release(empty);
    assert_eq!(kept_event_queues(), 1);
    let long = core
      .start_stream(Pseudo::of(&h).unwrap(), &h, true)
      .unwrap();
    let events = &mut core.streams.get_mut(&long).unwrap().events;
    for _ in 0 .. MOST_EVENTS + 1 {
      events.push_back(ClientEvent::Error(CodecError::PrematureClose));
    }
    core.release(long);
    assert_eq!(kept_event_queues(), 0, "a long queue is not kept");
    for _ in 0 .. SPARE_EVENTS {
      keep_event_queue(VecDeque::with_capacity(1));
    }
    let more = core
      .start_stream(Pseudo::of(&h).unwrap(), &h, true)
      .unwrap();
    core.release(more);
    assert_eq!(kept_event_queues(), SPARE_EVENTS);
    keep_event_queue(VecDeque::with_capacity(1));
    assert_eq!(kept_event_queues(), SPARE_EVENTS, "no more are kept");
  }

  #[test]
  fn a_request_without_an_authority_goes_over_http() {
    let mut h = HeaderMap::new();
    h.add(b":method", b"GET");
    h.add(b":scheme", b"https");
    h.add(b":path", b"/x");
    let pseudo = Pseudo::of(&h).unwrap();
    assert_eq!(
      (
        pseudo.scheme.as_slice(),
        pseudo.authority,
        pseudo.path.as_slice()
      ),
      (&b"http"[..], None, &b"/x"[..])
    );
  }

  #[test]
  fn a_connection_that_went_away_opens_no_stream() {
    let (mut c, _) = started("GET", true, &[]);
    c.dispatch(&goaway(1, NO_ERROR), false);
    let mut next = Http2Client::new(&Http2Settings::default());
    next.encode_request_headers(&request("GET"), true, &mut Vec::new());
    next.resume(c.session().unwrap());
    assert_eq!(
      events(&mut next),
      [ClientEvent::Error(CodecError::PrematureClose)]
    );
  }

  #[test]
  fn window_updates_that_break_flow_control_are_errors() {
    let (mut c, _) = started("POST", false, &[]);
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 0), false);
    assert_eq!(events(&mut c), [BAD]);
    assert_eq!(rst(&c.take_output().into_vec()), Some((1, PROTOCOL_ERROR)));
    let (mut c, _) = started("POST", false, &[]);
    c.dispatch(&u32_frame(WINDOW_UPDATE, 1, 0x7fff_ffff), false);
    assert_eq!(
      rst(&c.take_output().into_vec()),
      Some((1, FLOW_CONTROL_ERROR))
    );
    for bad in [
      u32_frame(WINDOW_UPDATE, 0, 0),
      u32_frame(WINDOW_UPDATE, 0, 0x7fff_ffff),
    ] {
      let (mut c, _) = started("POST", false, &[]);
      c.dispatch(&bad, false);
      assert_eq!(events(&mut c), [BAD]);
      assert!(kinds(&c.take_output().into_vec()).contains(&(GOAWAY, 0)));
    }
  }

  /// How far a server is with a stream's response.
  #[derive(Clone, Copy, PartialEq, Eq)]
  enum Sent {
    Nothing,
    Headers,
    End,
  }

  /// A frame that a server may well send next: of the response of one of `streams`, as far as the
  /// server is with it, or of the connection.
  fn fair_frame(
    rnd: &mut impl FnMut() -> u64,
    peer: &mut Peer,
    streams: &mut [(u32, Sent)],
  ) -> Vec<u8> {
    let at = (rnd() % streams.len() as u64) as usize;
    let (stream, sent) = streams[at];
    match (rnd() % 16, sent) {
      (0 ..= 9, Sent::Nothing) => {
        let status = one(
          rnd,
          &[
            "200", "200", "200", "200", "204", "404", "503", "100", "103",
          ],
        );
        let informational = status.starts_with('1');
        let mut fields = vec![(":status", status)];
        for _ in 0 .. rnd() % 4 {
          fields.push(one(
            rnd,
            &[
              ("content-type", "text/plain"),
              ("server", "s"),
              ("set-cookie", "a=b"),
              ("x-a", "b"),
              ("grpc-status", "0"),
            ],
          ));
        }
        let end = !informational && rnd().is_multiple_of(3);
        if !informational {
          streams[at].1 = if end { Sent::End } else { Sent::Headers };
        }
        let end = if end { END_STREAM } else { 0 };
        let block = peer.block(&fields);
        // In a `HEADERS` frame and a `CONTINUATION` frame now and then.
        if rnd().is_multiple_of(6) {
          let cut = (rnd() % block.len() as u64) as usize;
          let mut two = frame(HEADERS, end, stream, &block[.. cut]);
          two.extend(frame(CONTINUATION, END_HEADERS, stream, &block[cut ..]));
          return two;
        }
        frame(HEADERS, END_HEADERS | end, stream, &block)
      },
      (0 ..= 8, Sent::Headers) => {
        let data = vec![b'd'; one(rnd, &[0, 1, 5, 100, 1000, 5000, 16_384])];
        let end = rnd().is_multiple_of(3);
        if end {
          streams[at].1 = Sent::End;
        }
        frame(DATA, if end { END_STREAM } else { 0 }, stream, &data)
      },
      (9, Sent::Headers) => {
        streams[at].1 = Sent::End;
        peer.headers(stream, END_STREAM, &[("grpc-status", "0")])
      },
      (10, Sent::Nothing | Sent::Headers) => {
        streams[at].1 = Sent::End;
        u32_frame(RST_STREAM, stream, one(rnd, &[0, 7, 8]))
      },
      (11, Sent::Nothing | Sent::Headers) => {
        u32_frame(WINDOW_UPDATE, stream, one(rnd, &[1u32, 1000, 65_535]))
      },
      (12, _) => u32_frame(WINDOW_UPDATE, 0, one(rnd, &[1u32, 1000, 65_535])),
      (13, _) => frame(PING, one(rnd, &[0, ACK]), 0, &rnd().to_be_bytes()),
      (14, _) => {
        let params = [
          (1u16, 0u32),
          (1, 4096),
          (3, 1),
          (3, 100),
          (4, 0),
          (4, 65_535),
          (4, 1 << 20),
          (5, 16_384),
          (5, 65_536),
          (6, 100),
        ];
        settings(&[one(rnd, &params)])
      },
      _ if rnd().is_multiple_of(8) => {
        goaway(one(rnd, &[0, stream, 0x7fff_ffff]), one(rnd, &[0, 0, 2]))
      },
      _ => frame(SETTINGS, ACK, 0, &[]),
    }
  }

  /// A frame at random, of a kind, on a stream and with a payload that no server sends.
  fn any_frame(rnd: &mut impl FnMut() -> u64, peer: &mut Peer, streams: &[(u32, Sent)]) -> Vec<u8> {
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
    let open = one(rnd, streams).0;
    let stream = one(rnd, &[0, open, open, 2, 99, 0x8000_0001]);
    let kinds = [
      DATA,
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
    let any = rnd() as u8;
    let flags = [
      0,
      END_STREAM,
      END_HEADERS,
      END_HEADERS | END_STREAM,
      END_HEADERS | PADDED,
      END_HEADERS | PRIORITY_FLAG,
      0xff,
      any,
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
      DATA => payload.extend(vec![b'd'; (rnd() % 70_000) as usize]),
      HEADERS | CONTINUATION | PUSH_PROMISE => {
        if kind == PUSH_PROMISE {
          payload.extend(one(rnd, &numbers).to_be_bytes());
        }
        let long = "v".repeat((rnd() % 70_000) as usize);
        let mut fields: Vec<(&str, &str)> = Vec::new();
        for _ in 0 .. rnd() % 6 {
          fields.push(one(
            rnd,
            &[
              (":status", "200"),
              (":status", "200"),
              (":status", "abc"),
              (":status", "99"),
              (":status", "1000"),
              (":status", "101"),
              (":status", ""),
              (":method", "GET"),
              (":path", "/"),
              (":unknown", "x"),
              ("content-length", "abc"),
              ("content-length", "5, 6"),
              ("content-length", "99999999999999999999"),
              ("connection", "close"),
              ("transfer-encoding", "chunked"),
              ("upgrade", "websocket"),
              ("X-Upper", "b"),
              ("x a", "b"),
              ("x-nl", "a\nb"),
              ("", "b"),
            ],
          ));
        }
        if rnd().is_multiple_of(8) {
          fields.push(("x-long", &long));
        }
        let mut block = peer.block(&fields);
        if rnd().is_multiple_of(4) && !block.is_empty() {
          let at = (rnd() % block.len() as u64) as usize;
          block[at] ^= 1 << (rnd() % 8);
        }
        payload.extend(block);
      },
      PRIORITY => {
        payload.extend(one(rnd, &numbers).to_be_bytes());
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
    if rnd().is_multiple_of(8) {
      payload.truncate((rnd() % (payload.len() as u64 + 1)) as usize);
    }
    if rnd().is_multiple_of(16) {
      payload.push(rnd() as u8);
    }
    let len = if rnd().is_multiple_of(20) {
      one(rnd, &[0, 1, 9, 16_384, 16_385, 0xff_ffff])
    } else {
      payload.len()
    };
    let mut frame = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
  }

  /// Connections of frames at random, most of them what a server sends or nearly, to the streams a
  /// router opens, writes to and drops meanwhile: the codec fails or resets what it must, and what
  /// it writes is frames.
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
    let mut trailers = HeaderMap::new();
    trailers.add(b"x-trailer", b"1");
    let (mut responses, mut bodies, mut ends, mut errors, mut parked) = (0, 0, 0, 0, 0);
    for _ in 0 .. 10_000 {
      let config = Http2Settings {
        max_concurrent_streams: one(rnd, &[1, 100, 1024]),
        initial_stream_window_size: one(
          rnd,
          &[
            100,
            65_535,
            65_535,
            16 << 20,
            16 << 20,
            16 << 20,
            16 << 20,
            16 << 20,
          ],
        ),
        initial_connection_window_size: one(
          rnd,
          &[
            1000,
            65_535,
            65_535,
            24 << 20,
            24 << 20,
            24 << 20,
            24 << 20,
            24 << 20,
          ],
        ),
        hpack_table_size: one(rnd, &[0, 100, 4096, 4096]),
        max_header_list_size: one(
          rnd,
          &[100, 60 * 1024, 60 * 1024, 60 * 1024, 60 * 1024, 60 * 1024],
        ),
        allow_connect: false,
        keepalive: None,
        ..Default::default()
      };
      let mut peer = Peer::new();
      let mut out = Vec::new();
      // Each stream, and whether its request ended.
      let mut clients: Vec<(Http2Client, bool)> = Vec::new();
      let mut first = Http2Client::new(&config);
      let end = rnd().is_multiple_of(2);
      first.encode_request_headers(&request(one(rnd, &["GET", "POST", "HEAD"])), end, &mut out);
      first.start().write_to(&mut out);
      frames(&out);
      let Some(session) = first.session() else {
        continue;
      };
      clients.push((first, end));
      session.core.borrow_mut().dispatch(&settings(&[]), false);
      let mut streams = vec![(1, Sent::Nothing)];
      for _ in 0 .. rnd() % 40 {
        let mut bytes = Vec::new();
        for _ in 0 .. 1 + rnd() % 3 {
          // One frame in forty is one no server sends.
          let hostile = rnd().is_multiple_of(40);
          bytes.extend(
            if hostile {
              any_frame(rnd, &mut peer, &streams)
            } else {
              fair_frame(rnd, &mut peer, &mut streams)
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
          session.core.borrow_mut().dispatch(&rest[.. n], false);
          rest = &rest[n ..];
        }
        for (client, _) in &mut clients {
          while let Some(event) = client.poll() {
            match event {
              ClientEvent::Headers { end_stream, .. } => {
                responses += 1;
                ends += usize::from(end_stream);
              },
              ClientEvent::Data { end_stream, .. } => {
                bodies += 1;
                ends += usize::from(end_stream);
              },
              ClientEvent::Trailers(_) => ends += 1,
              ClientEvent::Informational(_) => {},
              ClientEvent::Error(_) => errors += 1,
            }
          }
          client.take_send_watermarks();
          client.is_idle();
        }
        // What a router does meanwhile, to a stream that may be over by now.
        let at = (!clients.is_empty()).then(|| (rnd() % clients.len() as u64) as usize);
        match (rnd() % 8, at) {
          (0 | 1, _) if session.can_open() => {
            let mut next = Http2Client::new(&config);
            let end = rnd().is_multiple_of(2);
            let method = one(rnd, &["GET", "POST", "HEAD"]);
            next.encode_request_headers(&request(method), end, &mut out);
            next.resume(session.clone()).write_to(&mut out);
            if next.id != 0 {
              streams.push((next.id, Sent::Nothing));
            }
            clients.push((next, end));
          },
          (2, Some(at)) if !clients[at].1 => {
            let end = rnd().is_multiple_of(2);
            let data = vec![b'q'; one(rnd, &[0, 1, 100, 20_000, 100_000])];
            clients[at].0.encode_request_data(&data, end, &mut out);
            clients[at].1 = end;
          },
          (3, Some(at)) if !clients[at].1 => {
            clients[at].0.encode_request_trailers(&trailers, &mut out);
            clients[at].1 = true;
          },
          (4, Some(at)) => drop(clients.swap_remove(at)),
          (5, Some(at)) => {
            let mut left = Body::default();
            if clients[at].0.park(&mut left).is_some() {
              parked += 1;
              clients.swap_remove(at);
            }
            left.write_to(&mut out);
          },
          _ => {},
        }
        // What the codec wrote is whole frames.
        session.flush().write_to(&mut out);
        frames(&out);
        out.clear();
      }
      session
        .core
        .borrow_mut()
        .dispatch(&[], rnd().is_multiple_of(2));
      for (client, _) in &mut clients {
        while client.poll().is_some() {}
      }
      session.flush().write_to(&mut out);
      frames(&out);
    }
    // Responses were read whole, streams shared connections, and connections failed.
    assert!(
      responses > 8000 && bodies > 3000 && ends > 4000 && errors > 1000 && parked > 500,
      "{responses} {bodies} {ends} {errors} {parked}"
    );
  }
}
