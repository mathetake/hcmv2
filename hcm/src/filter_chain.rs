//! The HTTP filter chain: runs request hooks in configuration order and response hooks in reverse,
//! with the iteration semantics of Envoy's `FilterManager`. A filter that stops iteration holds the
//! frames that reach it until it continues; a local reply aborts decoding and runs the encoder
//! chain from the start, skipping the filter that sent it.

use crate::body::Body;
use crate::filter::{
  DataStatus,
  FilterCallbacks,
  FilterScheduler,
  FilterState,
  HeadersStatus,
  HttpCallout,
  HttpCalloutError,
  HttpFilter,
  LocalReply,
  LocalReplyStatus,
  Metadata,
  ResponseFrame,
  RouteConfig,
  StreamInfo,
  TrailersStatus,
};
use crate::headers::HeaderMap;
use crate::stream::{
  BodyKind,
  Direction,
  HeaderKind,
  LocalReplyRequest,
  ReplyMutations,
  Resume,
  StreamState,
};

/// What a chain call produced, most often one output, which it holds without allocating.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outputs(smallvec::SmallVec<[ChainOutput; 2]>);

impl Outputs {
  pub fn new() -> Self {
    Self::default()
  }
}

impl std::ops::Deref for Outputs {
  type Target = smallvec::SmallVec<[ChainOutput; 2]>;

  fn deref(&self) -> &Self::Target {
    &self.0
  }
}

impl std::ops::DerefMut for Outputs {
  fn deref_mut(&mut self) -> &mut Self::Target {
    &mut self.0
  }
}

impl IntoIterator for Outputs {
  type Item = ChainOutput;
  type IntoIter = smallvec::IntoIter<[ChainOutput; 2]>;

  fn into_iter(self) -> Self::IntoIter {
    self.0.into_iter()
  }
}

impl PartialEq<Vec<ChainOutput>> for Outputs {
  fn eq(&self, other: &Vec<ChainOutput>) -> bool {
    self.0.as_slice() == other.as_slice()
  }
}

/// What reached the end of the chain, for the connection to send on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainOutput {
  RequestHeaders {
    end_stream: bool,
  },
  RequestData {
    data: Body,
    end_stream: bool,
  },
  RequestTrailers,
  ResponseHeaders {
    end_stream: bool,
  },
  ResponseData {
    data: Body,
    end_stream: bool,
  },
  ResponseTrailers,
  /// The stream must be reset; for HTTP/1 the connection is closed.
  Reset,
  /// A filter recreated the stream, with the response headers to log and the request body
  /// filters buffered.
  Recreate {
    response: Option<Box<HeaderMap>>,
    body: Vec<u8>,
  },
  /// A buffer a filter streams in `direction` went over the limit, or drained to half of it after.
  Watermark {
    direction: Direction,
    above: bool,
  },
}

#[derive(Debug)]
enum Frame {
  Headers(bool),
  Data(Body, bool),
  Trailers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
  Continue,
  /// A filter asked for a local reply.
  Abort,
}

#[derive(Debug, Default)]
struct Held {
  headers: Option<bool>,
  data: Option<(Body, bool)>,
  trailers: bool,
  /// The filter returned StopAll*, so held data has not been through its body hook yet.
  stop_all: bool,
  /// The filter returned StopAllIterationAndWatermark.
  watermark: bool,
}

impl Held {
  fn is_empty(&self) -> bool {
    self.headers.is_none() && self.data.is_none() && !self.trailers
  }

  fn data_len(&self) -> u64 {
    self.data.as_ref().map_or(0, |(d, _)| d.len() as u64)
  }

  fn append_data(&mut self, data: Body, end_stream: bool) {
    match &mut self.data {
      Some((buffered, eos)) => {
        buffered.make_mut().extend_from_slice(&data);
        *eos |= end_stream;
      },
      None => self.data = Some((data, end_stream)),
    }
  }
}

#[derive(Debug, Default)]
struct DirState {
  held: smallvec::SmallVec<[Held; 4]>,
  /// Envoy's `end_stream_` of each filter: it saw the end of the stream in a body.
  ended: Flags,
  started: bool,
  headers_emitted: bool,
  end_emitted: bool,
  aborted: bool,
  /// Envoy's `decoder_filters_streaming_`/`encoder_filters_streaming_`: a buffer over the limit
  /// calls for backpressure rather than a local reply.
  streaming: bool,
  /// The buffer went over the limit, its watermark buffer's `above_high_watermark_called_`.
  above_limit: bool,
  /// `request_buffer_backpressure_applied_`/`response_buffer_backpressure_applied_`.
  backpressure: bool,
}

/// One flag per filter, kept inline for the first 64 filters.
#[derive(Debug, Default)]
struct Flags {
  inline: u64,
  spill: Vec<bool>,
}

impl Flags {
  fn get(&self, i: usize) -> bool {
    if i < 64 {
      self.inline >> i & 1 == 1
    } else {
      self.spill.get(i - 64).copied().unwrap_or(false)
    }
  }

  fn set(&mut self, i: usize, v: bool) {
    if i < 64 {
      self.inline = self.inline & !(1 << i) | u64::from(v) << i;
    } else {
      if self.spill.len() <= i - 64 {
        self.spill.resize(i - 63, false);
      }
      self.spill[i - 64] = v;
    }
  }
}

impl DirState {
  fn new(n: usize) -> Self {
    Self {
      held: (0 .. n).map(|_| Held::default()).collect(),
      streaming: true,
      ..Default::default()
    }
  }
}

/// A stream's filters, held without allocating for the first few.
pub type Filters = smallvec::SmallVec<[Box<dyn HttpFilter>; 4]>;

pub struct FilterChain {
  state: StreamState,
  filters: Filters,
  decode: DirState,
  encode: DirState,
  local_reply_status: Option<u32>,
  is_head_request: bool,
  is_grpc_request: bool,
  reset: bool,
  /// Data being delivered is a filter's buffered body, which Envoy hands on as the buffer itself.
  releasing: bool,
  /// A filter sent its own response headers, and whether its response has ended since.
  own_response: Option<bool>,
  /// The watermarks of the filters' buffers, for the next output.
  watermarks: Vec<ChainOutput>,
}

impl FilterChain {
  pub fn new(state: StreamState, filters: impl Into<Filters>) -> Self {
    let filters = filters.into();
    let n = filters.len();
    Self {
      state,
      filters,
      decode: DirState::new(n),
      encode: DirState::new(n),
      local_reply_status: None,
      is_head_request: false,
      is_grpc_request: false,
      reset: false,
      releasing: false,
      own_response: None,
      watermarks: Vec::new(),
    }
  }

  pub fn state(&self) -> &StreamState {
    &self.state
  }

  pub fn state_mut(&mut self) -> &mut StreamState {
    &mut self.state
  }

  pub fn set_head_request(&mut self, is_head: bool) {
    self.is_head_request = is_head;
  }

  /// Local replies to a gRPC request are trailers-only gRPC responses.
  pub fn set_grpc_request(&mut self, is_grpc: bool) {
    self.is_grpc_request = is_grpc;
  }

  pub fn request_ended(&self) -> bool {
    self.decode.end_emitted || self.decode.aborted
  }

  /// Whether the end of the request, once read, has yet to get where Envoy's filter manager stops
  /// the request timeout (`disarmRequestTimeout`). Headers that end the request stop it when they
  /// have passed every filter, as trailers do. Data that ends it stops it once the filters have
  /// it, whichever holds it, unless a filter that stopped all iteration keeps it from its own
  /// hook. A response that has begun stops it too.
  pub fn request_end_awaited(&self) -> bool {
    if self.encode.started || self.decode.end_emitted || self.decode.aborted {
      return false;
    }
    self.state.request_trailers.is_some()
      || self.decode.held.iter().any(|h| {
        h.headers == Some(true) || (h.stop_all && h.data.as_ref().is_some_and(|(_, end)| *end))
      })
  }

  pub fn response_started(&self) -> bool {
    self.encode.headers_emitted
  }

  pub fn response_ended(&self) -> bool {
    self.encode.end_emitted
  }

  pub fn is_reset(&self) -> bool {
    self.reset
  }

  /// The status of the last local reply sent on the stream.
  pub fn local_reply_status(&self) -> Option<u32> {
    self.local_reply_status
  }

  /// Runs the request headers, already in the stream state, through the chain.
  pub fn decode_headers(&mut self, end_stream: bool) -> Outputs {
    self.decode.started = true;
    self.run(Direction::Decode, Frame::Headers(end_stream))
  }

  pub fn decode_data(&mut self, data: impl Into<Body>, end_stream: bool) -> Outputs {
    self.run(Direction::Decode, Frame::Data(data.into(), end_stream))
  }

  /// Runs the request trailers, already in the stream state, through the chain.
  pub fn decode_trailers(&mut self) -> Outputs {
    self.run(Direction::Decode, Frame::Trailers)
  }

  /// What a local reply to the request is shaped by: whether it is a gRPC request, and if so
  /// whether it is a `HEAD` one; and whether it is a `HEAD` request.
  pub fn reply_shape(&self) -> (Option<bool>, bool) {
    (
      self.is_grpc_request.then_some(self.is_head_request),
      self.is_head_request,
    )
  }

  pub fn encode_headers(&mut self, end_stream: bool) -> Outputs {
    self.encode.started = true;
    self.run(Direction::Encode, Frame::Headers(end_stream))
  }

  pub fn encode_data(&mut self, data: impl Into<Body>, end_stream: bool) -> Outputs {
    self.run(Direction::Encode, Frame::Data(data.into(), end_stream))
  }

  pub fn encode_trailers(&mut self) -> Outputs {
    self.run(Direction::Encode, Frame::Trailers)
  }

  /// Runs pending continue requests and local replies that filters made outside of a chain call.
  pub fn poll(&mut self) -> Outputs {
    let mut out = Outputs::new();
    if !self.reset {
      self.settle(Flow::Continue, &mut out);
    }
    out
  }

  /// Runs the `on_scheduled` hook of the filter at `filter` for an event committed to one of its
  /// schedulers, and whatever it asks for.
  pub fn on_scheduled(&mut self, filter: usize, event_id: u64) -> Outputs {
    let mut out = Outputs::new();
    if self.reset || self.state.completed || filter >= self.filters.len() {
      return out;
    }
    self.enter_event(filter);
    self.filters[filter].on_scheduled(
      &mut StreamCallbacks {
        state: &mut self.state,
        index: filter,
      },
      event_id,
    );
    self.leave_event(filter);
    self.settle(Flow::Continue, &mut out);
    out
  }

  /// Runs `hook` on the filter at `filter` for an event of its own, such as the result of one of
  /// its callouts, and whatever it asks for.
  pub fn on_filter_event(
    &mut self,
    filter: usize,
    hook: impl FnOnce(&mut dyn HttpFilter, &mut dyn FilterCallbacks),
  ) -> Outputs {
    let mut out = Outputs::new();
    if self.reset || self.state.completed || filter >= self.filters.len() {
      return out;
    }
    self.enter_event(filter);
    hook(
      &mut *self.filters[filter],
      &mut StreamCallbacks {
        state: &mut self.state,
        index: filter,
      },
    );
    self.leave_event(filter);
    self.settle(Flow::Continue, &mut out);
    out
  }

  /// The stream has no request headers and gets no response: Envoy makes no filter chain for it,
  /// so no filter learns that it completes.
  pub fn without_filters(&mut self) {
    self.state.completed = true;
  }

  /// Calls every filter's stream-complete hook once.
  pub fn complete(&mut self) {
    if self.state.completed {
      return;
    }
    self.state.completed = true;
    for (index, f) in self.filters.iter_mut().enumerate() {
      f.on_stream_complete(&mut StreamCallbacks {
        state: &mut self.state,
        index,
      });
    }
  }

  fn run(&mut self, dir: Direction, frame: Frame) -> Outputs {
    let mut out = Outputs::new();
    if self.reset || self.dir(dir).aborted || self.dir(dir).end_emitted {
      return out;
    }
    if dir == Direction::Encode && self.own_response.is_some() {
      return out;
    }
    let flow = self.deliver(dir, 0, frame, &mut out);
    self.settle(flow, &mut out);
    out
  }

  fn settle(&mut self, mut flow: Flow, out: &mut Outputs) {
    loop {
      if self.reset {
        return;
      }
      self.flush_watermarks(out);
      if std::mem::take(&mut self.state.reset_requested) {
        self.reset = true;
        out.push(ChainOutput::Reset);
        return;
      }
      if let Some(response) = self.state.recreate.take() {
        self.decode.aborted = true;
        self.encode.aborted = true;
        let body = self
          .decode
          .held
          .iter_mut()
          .filter_map(|h| h.data.take())
          .flat_map(|(data, _)| data.into_vec())
          .collect();
        out.push(ChainOutput::Recreate {
          response: response.map(Box::new),
          body,
        });
        return;
      }
      if flow == Flow::Abort || self.state.local_reply.is_some() {
        flow = self.handle_local_reply(out);
        continue;
      }
      if !self.state.sent_response.is_empty() {
        flow = self.process_sent_response(out);
        continue;
      }
      if !self.state.continue_requests.is_empty() {
        flow = self.process_continues(out);
        continue;
      }
      return;
    }
  }

  fn dir(&self, dir: Direction) -> &DirState {
    match dir {
      Direction::Decode => &self.decode,
      Direction::Encode => &self.encode,
    }
  }

  fn dir_mut(&mut self, dir: Direction) -> &mut DirState {
    match dir {
      Direction::Decode => &mut self.decode,
      Direction::Encode => &mut self.encode,
    }
  }

  /// Maps an iteration position to a filter index; encoding runs in reverse.
  fn index(&self, dir: Direction, pos: usize) -> usize {
    match dir {
      Direction::Decode => pos,
      Direction::Encode => self.filters.len() - 1 - pos,
    }
  }

  /// A filter asked for a local reply or a reset, which ends the hooks' iteration.
  fn local_reply_pending(&self) -> bool {
    self.state.local_reply.is_some() || self.state.reset_requested || self.state.recreate.is_some()
  }

  /// The watermark callback of Envoy's buffer for the filter at `pos`: a buffer over the limit
  /// that is not streaming ends the stream with `requestDataTooLarge`'s 413, or
  /// `responseDataTooLarge`'s 500, and a streaming one applies backpressure.
  fn check_buffer(&mut self, dir: Direction, pos: usize) {
    let limit = self.state.buffer_limit;
    let d = self.dir_mut(dir);
    if limit == 0 || d.above_limit || d.held[pos].data_len() <= limit {
      return;
    }
    d.above_limit = true;
    if d.streaming {
      d.backpressure = true;
      self.watermarks.push(ChainOutput::Watermark {
        direction: dir,
        above: true,
      });
      return;
    }
    let (status, body, details) = match dir {
      Direction::Decode => (413, "Payload Too Large", "request_payload_too_large"),
      Direction::Encode => (500, "Internal Server Error", "response_payload_too_large"),
    };
    self.state.too_large[dir as usize] = true;
    // The filter manager sends the reply, so every encoder filter sees it.
    self.state.request_local_reply(LocalReplyRequest {
      mutations: None,
      remove_headers: Vec::new(),
      status,
      headers: Vec::new(),
      body: body.as_bytes().to_vec(),
      details: details.to_string(),
      grpc_status: None,
    });
  }

  /// The low watermark callback of Envoy's buffer for the filter at `pos`, once it holds half the
  /// limit or less: `requestDataDrained` and `responseDataDrained` release the backpressure.
  fn check_drained(&mut self, dir: Direction, pos: usize) {
    let limit = self.state.buffer_limit;
    let d = self.dir_mut(dir);
    if !d.above_limit || d.held.get(pos).is_some_and(|h| h.data_len() > limit / 2) {
      return;
    }
    d.above_limit = false;
    if std::mem::take(&mut d.backpressure) {
      self.watermarks.push(ChainOutput::Watermark {
        direction: dir,
        above: false,
      });
    }
  }

  /// Hands the filter at `filter` the bodies it buffers, for an event of its own. As Envoy's
  /// `addDecodedData` and `addEncodedData` outside a hook do, it may start one where it holds
  /// frames back.
  fn enter_event(&mut self, filter: usize) {
    let bodies = [Direction::Decode, Direction::Encode].map(|dir| {
      let pos = self.index(dir, filter);
      let held = &mut self.dir_mut(dir).held[pos];
      let can_buffer = !held.is_empty();
      (
        held.data.as_mut().map(|(b, _)| std::mem::take(b)),
        can_buffer,
      )
    });
    self.state.event_bodies = Some(bodies);
  }

  /// Takes back the bodies the filter at `filter` buffers after an event. A body it started
  /// follows the held headers, which no longer end the stream.
  fn leave_event(&mut self, filter: usize) {
    let Some(bodies) = self.state.event_bodies.take() else {
      return;
    };
    for (dir, (body, _)) in [Direction::Decode, Direction::Encode]
      .into_iter()
      .zip(bodies)
    {
      let pos = self.index(dir, filter);
      let held = &mut self.dir_mut(dir).held[pos];
      match (&mut held.data, body) {
        (Some((b, _)), Some(body)) => *b = body,
        (None, Some(body)) => {
          let eos = held.headers == Some(true);
          if eos {
            held.headers = Some(false);
          }
          held.data = Some((body, eos));
        },
        _ => {},
      }
      self.check_buffer(dir, pos);
      self.check_drained(dir, pos);
    }
  }

  /// Hands the filter at `pos` the body it buffers in `dir`, for the hook about to run.
  fn enter_hook(&mut self, dir: Direction, pos: usize, can_buffer: bool) {
    let held = match dir {
      Direction::Decode => &mut self.decode.held[pos],
      Direction::Encode => &mut self.encode.held[pos],
    };
    self.state.buffered_body = held.data.as_mut().map(|(b, _)| std::mem::take(b));
    self.state.hook_direction = Some(dir);
    self.state.can_buffer = can_buffer;
  }

  /// Takes back the body the filter at `pos` buffers, and returns one the hook started.
  fn leave_hook(&mut self, dir: Direction, pos: usize) -> Option<Body> {
    self.state.hook_direction = None;
    self.state.can_buffer = false;
    self.state.received_buffered = false;
    let body = self.state.buffered_body.take();
    let held = match dir {
      Direction::Decode => &mut self.decode.held[pos],
      Direction::Encode => &mut self.encode.held[pos],
    };
    match (&mut held.data, body) {
      (Some((b, _)), Some(body)) => {
        *b = body;
        None
      },
      (_, body) => body,
    }
  }

  /// Delivers a buffered body from `start` on.
  fn deliver_buffered(
    &mut self,
    dir: Direction,
    start: usize,
    data: Body,
    end_stream: bool,
    out: &mut Outputs,
  ) -> Flow {
    let releasing = std::mem::replace(&mut self.releasing, true);
    let flow = self.deliver(dir, start, Frame::Data(data, end_stream), out);
    self.releasing = releasing;
    flow
  }

  fn call_headers(&mut self, dir: Direction, idx: usize, end_stream: bool) -> HeadersStatus {
    let cb = &mut StreamCallbacks {
      state: &mut self.state,
      index: idx,
    };
    match dir {
      Direction::Decode => self.filters[idx].on_request_headers(cb, end_stream),
      Direction::Encode => self.filters[idx].on_response_headers(cb, end_stream),
    }
  }

  fn call_body(
    &mut self,
    dir: Direction,
    idx: usize,
    data: Body,
    end_stream: bool,
  ) -> (DataStatus, Body) {
    self.state.current_body = Some(data);
    self.state.received_buffered = self.releasing;
    self.state.ending_body = end_stream;
    let cb = &mut StreamCallbacks {
      state: &mut self.state,
      index: idx,
    };
    let status = match dir {
      Direction::Decode => self.filters[idx].on_request_body(cb, end_stream),
      Direction::Encode => self.filters[idx].on_response_body(cb, end_stream),
    };
    let data = self.state.current_body.take().unwrap_or_default();
    self.state.ending_body = false;
    (status, data)
  }

  fn call_trailers(&mut self, dir: Direction, idx: usize) -> TrailersStatus {
    let cb = &mut StreamCallbacks {
      state: &mut self.state,
      index: idx,
    };
    match dir {
      Direction::Decode => self.filters[idx].on_request_trailers(cb),
      Direction::Encode => self.filters[idx].on_response_trailers(cb),
    }
  }

  fn deliver(&mut self, dir: Direction, start: usize, frame: Frame, out: &mut Outputs) -> Flow {
    let n = self.filters.len();
    let mut frame = frame;
    let mut pos = start;
    while pos < n {
      let idx = self.index(dir, pos);
      frame = match frame {
        Frame::Headers(eos) => {
          self.enter_hook(dir, pos, eos);
          let status = self.call_headers(dir, idx, eos);
          let added = self.leave_hook(dir, pos);
          if self.local_reply_pending() {
            return Flow::Abort;
          }
          if let Some(body) = added {
            // Envoy's `continue_data_entry`: a body a filter adds to a headers-only message
            // follows the headers, which no longer end the stream.
            let held = &mut self.dir_mut(dir).held[pos];
            match status {
              HeadersStatus::Continue | HeadersStatus::ContinueAndDontEndStream => {
                if self.deliver(dir, pos + 1, Frame::Headers(false), out) == Flow::Abort {
                  return Flow::Abort;
                }
                return self.deliver_buffered(dir, pos + 1, body, true, out);
              },
              HeadersStatus::StopIteration => {
                held.headers = Some(false);
                held.data = Some((body, true));
              },
              HeadersStatus::StopAllIterationAndBuffer
              | HeadersStatus::StopAllIterationAndWatermark => {
                held.headers = Some(false);
                held.data = Some((body, true));
                held.stop_all = true;
                held.watermark = status == HeadersStatus::StopAllIterationAndWatermark;
              },
            }
            return Flow::Continue;
          }
          match status {
            HeadersStatus::Continue => Frame::Headers(eos),
            HeadersStatus::ContinueAndDontEndStream if eos => {
              if self.deliver(dir, pos + 1, Frame::Headers(false), out) == Flow::Abort {
                return Flow::Abort;
              }
              return self.deliver(dir, pos + 1, Frame::Data(Body::default(), true), out);
            },
            HeadersStatus::ContinueAndDontEndStream => Frame::Headers(eos),
            HeadersStatus::StopIteration => {
              self.dir_mut(dir).held[pos].headers = Some(eos);
              return Flow::Continue;
            },
            HeadersStatus::StopAllIterationAndBuffer
            | HeadersStatus::StopAllIterationAndWatermark => {
              let held = &mut self.dir_mut(dir).held[pos];
              held.headers = Some(eos);
              held.stop_all = true;
              held.watermark = status == HeadersStatus::StopAllIterationAndWatermark;
              return Flow::Continue;
            },
          }
        },
        Frame::Data(data, eos) => {
          let d = self.dir_mut(dir);
          let held = &mut d.held[pos];
          if held.stop_all {
            d.streaming = held.watermark;
            held.append_data(data, eos);
            self.check_buffer(dir, pos);
            return if self.local_reply_pending() {
              Flow::Abort
            } else {
              Flow::Continue
            };
          }
          // Data after the end of the stream the filter saw is not for it, nor the filters after.
          if d.ended.get(pos) {
            return Flow::Continue;
          }
          d.ended.set(pos, eos);
          let had_held = !d.held[pos].is_empty();
          self.enter_hook(dir, pos, true);
          let (status, data) = self.call_body(dir, idx, data, eos);
          let started = self.leave_hook(dir, pos);
          // Trailers the hook added end the stream in place of its data.
          let trailers_added = std::mem::take(&mut self.state.trailers_added);
          let eos = eos && !trailers_added;
          let had_held = had_held || started.is_some();
          if let Some(body) = started {
            // Envoy's `addDecodedData` from a module streams.
            self.dir_mut(dir).streaming = true;
            self.dir_mut(dir).held[pos].data = Some((body, false));
          }
          self.check_buffer(dir, pos);
          self.check_drained(dir, pos);
          if self.local_reply_pending() {
            return Flow::Abort;
          }
          match status {
            DataStatus::Continue if had_held => {
              // Envoy buffers the chunk before it continues, so the buffer is checked first.
              let held = &mut self.dir_mut(dir).held[pos];
              held.append_data(data, eos);
              held.trailers |= trailers_added;
              self.check_buffer(dir, pos);
              if self.local_reply_pending() {
                return Flow::Abort;
              }
              return self.release(dir, pos, out);
            },
            DataStatus::Continue if trailers_added => {
              if self.deliver(dir, pos + 1, Frame::Data(data, false), out) == Flow::Abort {
                return Flow::Abort;
              }
              return self.deliver(dir, pos + 1, Frame::Trailers, out);
            },
            DataStatus::Continue => Frame::Data(data, eos),
            DataStatus::StopIterationAndBuffer | DataStatus::StopIterationAndWatermark => {
              let d = self.dir_mut(dir);
              d.streaming = status == DataStatus::StopIterationAndWatermark;
              d.held[pos].append_data(data, eos);
              d.held[pos].trailers |= trailers_added;
              self.check_buffer(dir, pos);
              return if self.local_reply_pending() {
                Flow::Abort
              } else {
                Flow::Continue
              };
            },
            DataStatus::StopIterationNoBuffer => {
              let held = &mut self.dir_mut(dir).held[pos];
              if eos {
                held.append_data(Body::default(), true);
              }
              held.trailers |= trailers_added;
              return Flow::Continue;
            },
          }
        },
        Frame::Trailers => {
          let held = &mut self.dir_mut(dir).held[pos];
          if held.stop_all {
            held.trailers = true;
            return Flow::Continue;
          }
          let had_held = !held.is_empty();
          self.enter_hook(dir, pos, true);
          let status = self.call_trailers(dir, idx);
          let started = self.leave_hook(dir, pos);
          if self.local_reply_pending() {
            return Flow::Abort;
          }
          // Envoy's `addDecodedData` from the trailers hook of a filter that has not stopped hands
          // the data to the filters after it, before the trailers; a stopped filter buffers it.
          if let Some(body) = started {
            if had_held {
              self.dir_mut(dir).streaming = true;
              self.dir_mut(dir).held[pos].data = Some((body, false));
            } else if self.deliver(dir, pos + 1, Frame::Data(body, false), out) == Flow::Abort {
              return Flow::Abort;
            }
          }
          self.check_buffer(dir, pos);
          self.check_drained(dir, pos);
          if self.local_reply_pending() {
            return Flow::Abort;
          }
          match status {
            TrailersStatus::Continue if had_held => {
              self.dir_mut(dir).held[pos].trailers = true;
              return self.release(dir, pos, out);
            },
            TrailersStatus::Continue => Frame::Trailers,
            TrailersStatus::StopIteration => {
              self.dir_mut(dir).held[pos].trailers = true;
              return Flow::Continue;
            },
          }
        },
      };
      pos += 1;
    }
    if matches!(frame, Frame::Data(..)) && self.dir(dir).end_emitted {
      return Flow::Continue;
    }
    self.emit(dir, frame, out);
    Flow::Continue
  }

  /// Sends the frames held at `pos` on, in order.
  fn release(&mut self, dir: Direction, pos: usize, out: &mut Outputs) -> Flow {
    let held = std::mem::take(&mut self.dir_mut(dir).held[pos]);
    self.check_drained(dir, pos);
    // Data held by StopAll* has not been through this filter's body hook yet.
    let body_start = if held.stop_all { pos } else { pos + 1 };
    if let Some(eos) = held.headers {
      if self.deliver(dir, pos + 1, Frame::Headers(eos), out) == Flow::Abort {
        return Flow::Abort;
      }
    }
    if let Some((data, eos)) = held.data {
      if self.deliver_buffered(dir, body_start, data, eos, out) == Flow::Abort {
        return Flow::Abort;
      }
    }
    if held.trailers && self.deliver(dir, body_start, Frame::Trailers, out) == Flow::Abort {
      return Flow::Abort;
    }
    Flow::Continue
  }

  fn process_continues(&mut self, out: &mut Outputs) -> Flow {
    let requests = std::mem::take(&mut self.state.continue_requests);
    for (dir, idx, resume) in requests {
      if self.dir(dir).aborted || idx >= self.filters.len() {
        continue;
      }
      let pos = self.index(dir, idx);
      let flow = match resume {
        Resume::Continue if self.dir(dir).held[pos].is_empty() => continue,
        Resume::Continue => self.release(dir, pos, out),
        Resume::Headers(end_stream) => self.inject_headers(dir, pos, end_stream, out),
        Resume::Data(data, end_stream) => {
          if self.inject_headers(dir, pos, false, out) == Flow::Abort {
            return Flow::Abort;
          }
          self.deliver(dir, pos + 1, Frame::Data(data, end_stream), out)
        },
      };
      if flow == Flow::Abort {
        return Flow::Abort;
      }
    }
    Flow::Continue
  }

  /// Sends on the headers the filter at `pos` holds back, once, without what else it holds.
  fn inject_headers(
    &mut self,
    dir: Direction,
    pos: usize,
    end_stream: bool,
    out: &mut Outputs,
  ) -> Flow {
    if self.dir_mut(dir).held[pos].headers.take().is_none() {
      return Flow::Continue;
    }
    self.deliver(dir, pos + 1, Frame::Headers(end_stream), out)
  }

  /// Runs the frames of a filter's own response through the encoder filters, as Envoy's
  /// `encodeHeaders(nullptr, ...)` does, the sender's included. Headers once the response has
  /// started, and frames after the end of the filter's response or a local reply, are dropped.
  fn process_sent_response(&mut self, out: &mut Outputs) -> Flow {
    let frames = std::mem::take(&mut self.state.sent_response);
    for frame in frames {
      if self.reset {
        break;
      }
      let sending = self.own_response == Some(false) && self.local_reply_status.is_none();
      let frame = match frame {
        ResponseFrame::Headers(headers, end_stream, details) => {
          if self.encode.started {
            continue;
          }
          self.state.response_headers = Some(headers);
          self.state.info.set_details(details);
          self.encode.started = true;
          self.own_response = Some(end_stream);
          Frame::Headers(end_stream)
        },
        ResponseFrame::Data(data, end_stream) if sending => {
          self.own_response = Some(end_stream);
          Frame::Data(data.into(), end_stream)
        },
        ResponseFrame::Trailers(trailers) if sending => {
          self.state.response_trailers = Some(trailers);
          self.own_response = Some(true);
          Frame::Trailers
        },
        ResponseFrame::Data(..) | ResponseFrame::Trailers(_) => continue,
      };
      if self.deliver(Direction::Encode, 0, frame, out) == Flow::Abort {
        return Flow::Abort;
      }
    }
    Flow::Continue
  }

  fn flush_watermarks(&mut self, out: &mut Outputs) {
    out.extend(self.watermarks.drain(..));
    let raised = self.state.filter_watermarks.drain(..);
    out.extend(raised.map(|(direction, above)| ChainOutput::Watermark { direction, above }));
  }

  fn emit(&mut self, dir: Direction, frame: Frame, out: &mut Outputs) {
    // `checkRequiredResponseHeaders` on what the encoder filters leave: without a `:status` that is
    // a number the response is replaced by a `502`, which the filters do not see.
    if dir == Direction::Encode
      && matches!(frame, Frame::Headers(_))
      && !self
        .state
        .response_headers
        .as_ref()
        .and_then(|h| h.get(b":status"))
        .is_some_and(|v| {
          std::str::from_utf8(v).is_ok_and(|v| v.trim_ascii().parse::<u64>().is_ok())
        })
    {
      self.state.local_reply = Some(LocalReplyRequest {
        mutations: None,
        status: 502,
        headers: Vec::new(),
        body: b"missing required header: :status".to_vec(),
        details: "filter_removed_required_response_headers{missing_required_header:_:status}"
          .to_string(),
        grpc_status: None,
        remove_headers: Vec::new(),
      });
      return;
    }
    self.flush_watermarks(out);
    let d = self.dir_mut(dir);
    let output = match (dir, frame) {
      (Direction::Decode, Frame::Headers(eos)) => {
        d.headers_emitted = true;
        d.end_emitted |= eos;
        ChainOutput::RequestHeaders { end_stream: eos }
      },
      (Direction::Decode, Frame::Data(data, eos)) => {
        d.end_emitted |= eos;
        ChainOutput::RequestData {
          data,
          end_stream: eos,
        }
      },
      (Direction::Decode, Frame::Trailers) => {
        d.end_emitted = true;
        ChainOutput::RequestTrailers
      },
      (Direction::Encode, Frame::Headers(eos)) => {
        d.headers_emitted = true;
        d.end_emitted |= eos;
        ChainOutput::ResponseHeaders { end_stream: eos }
      },
      (Direction::Encode, Frame::Data(data, eos)) => {
        d.end_emitted |= eos;
        ChainOutput::ResponseData {
          data,
          end_stream: eos,
        }
      },
      (Direction::Encode, Frame::Trailers) => {
        d.end_emitted = true;
        ChainOutput::ResponseTrailers
      },
    };
    out.push(output);
  }

  fn handle_local_reply(&mut self, out: &mut Outputs) -> Flow {
    let Some(reply) = self.state.local_reply.take() else {
      return Flow::Continue;
    };
    self.decode.aborted = true;
    self.local_reply_status = Some(reply.status);
    self.state.info.set_details(&reply.details);
    self.state.in_local_reply_hook = true;
    let mut reset = false;
    for (index, f) in self.filters.iter_mut().enumerate() {
      let cb = &mut StreamCallbacks {
        state: &mut self.state,
        index,
      };
      reset |= f.on_local_reply(cb, reply.status, &reply.details, &reply.body, false)
        == LocalReplyStatus::ContinueAndResetStream;
    }
    self.state.in_local_reply_hook = false;
    // Once response headers are out, a reply cannot be sent, only the stream reset.
    if reset || self.encode.headers_emitted {
      self.reset = true;
      out.push(ChainOutput::Reset);
      return Flow::Continue;
    }

    let grpc = self.is_grpc_request.then_some(self.is_head_request);
    let (headers, body) = local_reply_headers(
      &reply,
      grpc,
      &mut self.state,
      |state, h| state.apply_route_response_headers(h, &reply.details),
      |state, h| state.apply_reply_mutations(h, reply.mutations.as_ref(), &reply.details),
      |state, h, code, body| state.rewrite_local_reply(h, code, body, &reply.details),
    );
    let headers_only = self.is_grpc_request || body.is_empty() || self.is_head_request;
    self.state.response_headers = Some(headers);
    // Upstream trailers already in stay for the access log, as Envoy's response trailers map does.
    self
      .state
      .continue_requests
      .retain(|(d, ..)| *d != Direction::Encode);
    let direct = self.encode.started;
    self.encode = DirState::new(self.filters.len());
    self.encode.started = true;
    if direct {
      // Envoy's sendDirectLocalReply: the response was already being encoded, so the reply
      // bypasses the encoder filters.
      self.emit(Direction::Encode, Frame::Headers(headers_only), out);
      if !headers_only {
        self.emit(Direction::Encode, Frame::Data(body.into(), true), out);
      }
      return Flow::Continue;
    }
    if self.deliver(Direction::Encode, 0, Frame::Headers(headers_only), out) == Flow::Abort {
      return Flow::Abort;
    }
    if !headers_only {
      return self.deliver(Direction::Encode, 0, Frame::Data(body.into(), true), out);
    }
    Flow::Continue
  }
}

/// The callbacks of the filter at `index`, valid while one of its hooks runs.
struct StreamCallbacks<'a> {
  state: &'a mut StreamState,
  index: usize,
}

impl StreamCallbacks<'_> {
  fn request_local_reply(&mut self, reply: LocalReply, mutations: Option<ReplyMutations>) {
    self.state.request_local_reply(LocalReplyRequest {
      mutations,
      status: reply.status,
      headers: reply.headers,
      body: reply.body,
      details: reply.details,
      grpc_status: reply.grpc_status,
      remove_headers: reply.remove_headers,
    });
  }
}

impl FilterCallbacks for StreamCallbacks<'_> {
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    self.state.headers(kind)
  }

  fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
    self.state.headers_mut(kind)
  }

  fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>> {
    self.state.body_mut(kind)
  }

  fn body(&self, kind: BodyKind) -> Option<&[u8]> {
    self.state.body(kind)
  }

  fn append_body(&mut self, kind: BodyKind, data: &[u8]) -> bool {
    self.state.append_body(kind, data)
  }

  fn received_buffered_body(&self, direction: Direction) -> bool {
    self.state.received_buffered_body(direction)
  }

  fn send_response(&mut self, frame: ResponseFrame) {
    self.state.send_response(frame);
  }

  fn reset_stream(&mut self) {
    self.state.reset_stream();
  }

  fn send_go_away_and_close(&mut self, graceful: bool) {
    self.state.send_go_away(graceful);
  }

  fn drain_connection_upon_completion(&mut self) {
    self.state.info.should_drain = true;
  }

  fn recreate_stream(&mut self, response: Option<HeaderMap>) -> bool {
    self.state.recreate_stream(response)
  }

  fn send_local_reply(&mut self, reply: LocalReply) {
    self.request_local_reply(reply, None);
  }

  fn send_local_reply_with(
    &mut self,
    reply: LocalReply,
    mutations: std::sync::Arc<crate::router::mutation::HeaderMutations>,
  ) {
    self.request_local_reply(reply, Some(ReplyMutations(mutations)));
  }

  fn continue_decoding(&mut self) {
    self.state.request_continue(Direction::Decode, self.index);
  }

  fn continue_encoding(&mut self) {
    self.state.request_continue(Direction::Encode, self.index);
  }

  fn inject_headers(&mut self, direction: Direction, end_stream: bool) {
    self
      .state
      .request_resume(direction, self.index, Resume::Headers(end_stream));
  }

  fn inject_data(&mut self, direction: Direction, data: Vec<u8>, end_stream: bool) {
    self
      .state
      .request_resume(direction, self.index, Resume::Data(data.into(), end_stream));
  }

  fn watermark(&mut self, direction: Direction, above: bool) {
    self.state.filter_watermarks.push((direction, above));
  }

  fn add_trailers(&mut self, direction: Direction) -> bool {
    self.state.add_trailers(direction)
  }

  fn clear_route_cache(&mut self) {
    self.state.clear_route_cache();
  }

  fn has_route(&mut self) -> bool {
    self.state.route().is_some()
  }

  fn refresh_route_cluster(&mut self) {
    self.state.refresh_route_cluster();
  }

  fn cluster_name(&mut self) -> Option<&str> {
    self.state.route().and_then(|s| s.cluster())
  }

  fn buffer_limit(&self) -> u64 {
    self.state.buffer_limit
  }

  fn set_buffer_limit(&mut self, limit: u64) {
    self.state.buffer_limit = limit;
  }

  fn new_scheduler(&mut self) -> Option<FilterScheduler> {
    let events = self.state.events.clone();
    (events.strong_count() > 0)
      .then(|| FilterScheduler::new(events, self.state.stream_id, self.index))
  }

  fn route_config(&mut self) -> Option<RouteConfig> {
    self.state.route_config(self.index)
  }

  fn route_configs(&mut self) -> Vec<RouteConfig> {
    self.state.route_configs(self.index)
  }

  fn set_upstream_override_host(&mut self, host: &str, strict: bool) -> bool {
    self.state.set_upstream_override_host(host, strict);
    true
  }

  fn dynamic_metadata(&self) -> Option<&Metadata> {
    Some(&self.state.info.dynamic_metadata)
  }

  fn dynamic_metadata_mut(&mut self) -> Option<&mut Metadata> {
    Some(&mut self.state.info.dynamic_metadata)
  }

  fn active_span(&self) -> Option<&crate::tracing::Span> {
    self.state.tracing.as_ref()?.span.as_ref()
  }

  fn http_callout(&mut self, callout: HttpCallout) -> Result<u64, HttpCalloutError> {
    self.state.http_callout(self.index, callout)
  }

  fn start_http_stream(
    &mut self,
    request: HttpCallout,
    end_stream: bool,
  ) -> Result<u64, HttpCalloutError> {
    self
      .state
      .start_http_stream(self.index, request, end_stream)
  }

  fn http_stream_send_data(&mut self, stream_id: u64, data: &[u8], end_stream: bool) -> bool {
    self
      .state
      .http_stream_send_data(self.index, stream_id, data, end_stream)
  }

  fn http_stream_send_trailers(
    &mut self,
    stream_id: u64,
    trailers: Vec<(Vec<u8>, Vec<u8>)>,
  ) -> bool {
    self
      .state
      .http_stream_send_trailers(self.index, stream_id, trailers)
  }

  fn reset_http_stream(&mut self, stream_id: u64) {
    self.state.reset_http_stream(self.index, stream_id);
  }

  fn detach_http_stream(
    &mut self,
    stream_id: u64,
    close_after_ms: u64,
    closed: Option<crate::metrics::Counter>,
  ) -> bool {
    self
      .state
      .detach_http_stream(self.index, stream_id, close_after_ms, closed)
  }

  fn http_stream_details(&self, stream_id: u64) -> Option<String> {
    self
      .state
      .http_stream_details(self.index, stream_id)
      .map(str::to_string)
  }

  fn filter_state(&self) -> Option<&FilterState> {
    Some(&self.state.info.filter_state)
  }

  fn filter_state_mut(&mut self) -> Option<&mut FilterState> {
    Some(&mut self.state.info.filter_state)
  }

  fn stream_info(&self) -> Option<StreamInfo<'_>> {
    Some(self.state.route_info())
  }

  fn add_custom_flag(&mut self, flag: &str) {
    self.state.info.add_custom_flag(flag);
  }

  fn charge_cluster_response_code(&mut self, cluster: &str, status: u32) {
    self
      .state
      .charged_responses
      .push((cluster.to_string(), status));
  }

  fn charge_cluster_counter(&mut self, cluster: &str, name: &std::sync::Arc<str>) {
    self
      .state
      .charged_counters
      .push((cluster.into(), name.clone()));
  }

  fn charge_cluster_grpc_stat(
    &mut self,
    names: &std::sync::Arc<crate::filter::GrpcStatNames>,
    web: bool,
    stat: crate::filter::GrpcStat,
  ) {
    self.state.charged_grpc.push((names.clone(), web, stat));
  }

  fn set_response_flag(&mut self, flag: crate::response_flags::ResponseFlag) {
    self.state.info.set_flag(flag);
  }

  fn set_health_check(&mut self) {
    self.state.info.health_check = true;
    // The health check filter's `activeSpan().setSampled(false)`.
    if let Some(span) = self.state.tracing.as_ref().and_then(|t| t.span.as_ref()) {
      span.set_sampled(false);
    }
  }

  fn route_metadata(&self) -> Option<&Metadata> {
    let route = &self.state.route;
    Some(
      route
        .table
        .as_ref()?
        .route_metadata(route.selected.as_ref()?),
    )
  }

  fn ignores_path_parameters(&self) -> bool {
    let route = &self.state.route;
    route.selected.is_some()
      && route
        .table
        .as_ref()
        .is_some_and(|t| t.ignores_path_parameters())
  }
}

/// The response headers and body of a local reply, as `Http::Utility::prepareLocalReply` builds
/// them. `route` changes the headers as the stream's route says, before the sender's headers are
/// added; `rewrite` then applies `local_reply_config`, giving the body's content type. `grpc` is
/// set for a gRPC request, to whether it is a HEAD request: the reply is then a trailers-only gRPC
/// response carrying the body as its message.
pub fn local_reply_headers<S>(
  reply: &LocalReplyRequest,
  grpc: Option<bool>,
  state: &mut S,
  route: impl FnOnce(&mut S, &mut HeaderMap),
  mutate: impl FnOnce(&mut S, &mut HeaderMap),
  rewrite: impl FnOnce(&mut S, &mut HeaderMap, &mut u32, &mut Vec<u8>) -> Vec<u8>,
) -> (HeaderMap, Vec<u8>) {
  let mut h = HeaderMap::new();
  h.add_num(b":status", reply.status);
  route(state, &mut h);
  for k in &reply.remove_headers {
    h.remove(k);
  }
  for (k, v) in &reply.headers {
    h.add(k, v);
  }
  mutate(state, &mut h);
  let mut code = reply.status;
  let mut body = reply.body.clone();
  let content_type_before = h.get(b"content-type").map(<[u8]>::to_vec);
  let content_type = rewrite(state, &mut h, &mut code, &mut body);
  let custom_content_type = h.get(b"content-type") != content_type_before.as_deref();
  if let Some(is_head) = grpc {
    h.set_in_place(b":status", b"200");
    h.set_in_place(b"content-type", b"application/grpc");
    if h.get(b"grpc-status").is_none_or(<[u8]>::is_empty) {
      let status = reply
        .grpc_status
        .unwrap_or_else(|| http_to_grpc_status(code));
      h.set_in_place(b"grpc-status", status.to_string().as_bytes());
    }
    if !body.is_empty() && !is_head {
      let mut message = &body[..];
      if content_type == b"application/json" && message.ends_with(b"\n") {
        message = &message[.. message.len() - 1];
      }
      h.set_in_place(b"grpc-message", &percent_encode(message));
    }
    h.remove(b"content-length");
    return (h, body);
  }
  if body.is_empty() {
    h.remove(b"content-length");
    h.remove(b"content-type");
  } else {
    h.set_in_place_num(b"content-length", body.len() as u64);
    if !h.contains(b"content-type") || (body != reply.body && !custom_content_type) {
      h.set_in_place(b"content-type", &content_type);
    }
  }
  (h, body)
}

/// `Grpc::Utility::httpToGrpcStatus`.
pub(crate) fn http_to_grpc_status(status: u32) -> u32 {
  match status {
    400 => 13,
    401 => 16,
    403 => 7,
    404 => 12,
    429 | 502 | 503 | 504 => 14,
    _ => 2,
  }
}

/// `Http::Utility::PercentEncoding::encode`, which escapes what a `grpc-message` cannot carry.
pub(crate) fn percent_encode(value: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(value.len());
  for &b in value {
    if !(b' ' .. b'~').contains(&b) || b == b'%' {
      out.extend_from_slice(format!("%{b:02X}").as_bytes());
    } else {
      out.push(b);
    }
  }
  out
}

#[cfg(test)]
mod tests {
  #[test]
  fn flags_hold_one_bit_per_filter_beyond_64() {
    let mut f = Flags::default();
    for i in [0, 1, 63, 64, 65, 200] {
      assert!(!f.get(i));
      f.set(i, true);
      assert!(f.get(i), "{i}");
    }
    assert!(!f.get(2) && !f.get(62) && !f.get(66) && !f.get(199));
    f.set(63, false);
    f.set(200, false);
    assert!(!f.get(63) && !f.get(200) && f.get(1) && f.get(64));
  }

  use super::*;
  use std::cell::RefCell;
  use std::rc::Rc;

  type Log = Rc<RefCell<Vec<String>>>;

  #[derive(Default, Clone)]
  struct Script {
    request_headers: Vec<HeadersStatus>,
    request_body: Vec<DataStatus>,
    request_trailers: Vec<TrailersStatus>,
    response_headers: Vec<HeadersStatus>,
    response_body: Vec<DataStatus>,
    local_reply: Option<LocalReplyStatus>,
    /// Sends a local reply from the request-headers hook.
    reply_on_request_headers: Option<(u32, &'static str)>,
    reply_on_response_headers: Option<(u32, &'static str)>,
    /// Calls continue_decoding from the request-body hook.
    continue_on_request_body: bool,
    continue_on_request_headers: bool,
    /// Runs in the request hooks and the response body hook, with the hook's name and
    /// `end_stream`.
    hook: Option<Hook>,
  }

  type Hook = Rc<dyn Fn(&mut dyn FilterCallbacks, &str, bool)>;

  struct TestFilter {
    name: &'static str,
    log: Log,
    script: Script,
  }

  fn pop<T: Copy>(v: &mut Vec<T>, default: T) -> T {
    if v.is_empty() {
      default
    } else {
      v.remove(0)
    }
  }

  impl TestFilter {
    fn record(&self, what: String) {
      self
        .log
        .borrow_mut()
        .push(format!("{}:{}", self.name, what));
    }

    fn reply(&self, cb: &mut dyn FilterCallbacks, status: u32, body: &str) {
      cb.send_local_reply(LocalReply {
        status,
        headers: vec![(b"x-reply".to_vec(), self.name.as_bytes().to_vec())],
        body: body.as_bytes().to_vec(),
        details: "test".to_string(),
        ..Default::default()
      });
    }
  }

  fn body_of(cb: &mut dyn FilterCallbacks, kind: BodyKind) -> String {
    String::from_utf8_lossy(cb.body_mut(kind).map(|b| &b[..]).unwrap_or_default()).into_owned()
  }

  impl HttpFilter for TestFilter {
    fn on_request_headers(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      end_stream: bool,
    ) -> HeadersStatus {
      self.record(format!("req_headers({end_stream})"));
      if let Some(hook) = &self.script.hook {
        hook(cb, "req_headers", end_stream);
      }
      if let Some((s, b)) = self.script.reply_on_request_headers {
        self.reply(cb, s, b);
      }
      if self.script.continue_on_request_headers {
        cb.continue_decoding();
      }
      pop(&mut self.script.request_headers, HeadersStatus::Continue)
    }

    fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
      let body = body_of(cb, BodyKind::ReceivedRequest);
      self.record(format!("req_body({body},{end_stream})"));
      if let Some(hook) = &self.script.hook {
        hook(cb, "req_body", end_stream);
      }
      if self.script.continue_on_request_body {
        cb.continue_decoding();
      }
      pop(&mut self.script.request_body, DataStatus::Continue)
    }

    fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
      self.record("req_trailers".to_string());
      if let Some(hook) = &self.script.hook {
        hook(cb, "req_trailers", true);
      }
      pop(&mut self.script.request_trailers, TrailersStatus::Continue)
    }

    fn on_response_headers(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      end_stream: bool,
    ) -> HeadersStatus {
      self.record(format!("resp_headers({end_stream})"));
      if let Some((s, b)) = self.script.reply_on_response_headers {
        self.reply(cb, s, b);
      }
      pop(&mut self.script.response_headers, HeadersStatus::Continue)
    }

    fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
      let body = body_of(cb, BodyKind::ReceivedResponse);
      self.record(format!("resp_body({body},{end_stream})"));
      if let Some(hook) = &self.script.hook {
        hook(cb, "resp_body", end_stream);
      }
      pop(&mut self.script.response_body, DataStatus::Continue)
    }

    fn on_response_trailers(&mut self, _cb: &mut dyn FilterCallbacks) -> TrailersStatus {
      self.record("resp_trailers".to_string());
      TrailersStatus::Continue
    }

    fn on_local_reply(
      &mut self,
      cb: &mut dyn FilterCallbacks,
      code: u32,
      details: &str,
      _body: &[u8],
      reset: bool,
    ) -> LocalReplyStatus {
      self.record(format!("local_reply({code},{details},{reset})"));
      // Blocked while the local reply hooks run.
      self.reply(cb, 500, "nested");
      self
        .script
        .local_reply
        .unwrap_or(LocalReplyStatus::Continue)
    }

    fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
      self.record(format!("scheduled({event_id})"));
      if let Some(hook) = &self.script.hook {
        hook(cb, "scheduled", false);
      }
    }

    fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {
      self.record("complete".to_string());
    }
  }

  fn chain(scripts: Vec<Script>) -> (FilterChain, Log) {
    let log: Log = Rc::default();
    // The codec gives a response its `:status`.
    let state = StreamState {
      request_headers: Some(HeaderMap::new()),
      response_headers: Some(status_headers("200")),
      ..Default::default()
    };
    let names = ["a", "b", "c", "d"];
    let filters: Filters = scripts
      .into_iter()
      .enumerate()
      .map(|(i, script)| {
        Box::new(TestFilter {
          name: names[i],
          log: log.clone(),
          script,
        }) as Box<dyn HttpFilter>
      })
      .collect();
    (FilterChain::new(state, filters), log)
  }

  fn take(log: &Log) -> Vec<String> {
    std::mem::take(&mut *log.borrow_mut())
  }

  fn data(d: &str, end_stream: bool) -> ChainOutput {
    ChainOutput::RequestData {
      data: d.as_bytes().to_vec().into(),
      end_stream,
    }
  }

  fn watermark(above: bool) -> ChainOutput {
    ChainOutput::Watermark {
      direction: Direction::Decode,
      above,
    }
  }

  fn seen(cb: &mut dyn FilterCallbacks, kind: BodyKind) -> String {
    match cb.body_mut(kind) {
      Some(b) => String::from_utf8_lossy(b).into_owned(),
      None => "-".to_string(),
    }
  }

  fn hook(f: impl Fn(&mut dyn FilterCallbacks, &str, bool) + 'static) -> Option<Hook> {
    Some(Rc::new(f))
  }

  fn limited(scripts: Vec<Script>, limit: u64) -> (FilterChain, Log) {
    let (mut c, log) = chain(scripts);
    c.state_mut().buffer_limit = limit;
    (c, log)
  }

  fn reply(body: &str) -> Vec<ChainOutput> {
    vec![
      ChainOutput::ResponseHeaders { end_stream: false },
      ChainOutput::ResponseData {
        data: body.as_bytes().to_vec().into(),
        end_stream: true,
      },
    ]
  }

  fn status(c: &FilterChain) -> String {
    let h = c.state().response_headers.as_ref().unwrap();
    String::from_utf8_lossy(h.get(b":status").unwrap()).into_owned()
  }

  fn buffering(statuses: Vec<DataStatus>) -> Script {
    Script {
      request_body: statuses,
      ..Default::default()
    }
  }

  fn status_headers(status: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.add(b":status", status.as_bytes());
    h
  }

  /// A filter that answers the request itself: headers from the request headers hook and each
  /// request chunk echoed back.
  fn echo() -> Script {
    Script {
      request_headers: vec![HeadersStatus::StopIteration],
      request_body: vec![DataStatus::StopIterationNoBuffer; 4],
      hook: hook(|cb, name, end_stream| match name {
        "req_headers" => cb.send_response(ResponseFrame::Headers(status_headers("200"), false, "")),
        "req_body" => {
          let body = seen(cb, BodyKind::ReceivedRequest).into_bytes();
          cb.send_response(ResponseFrame::Data(body, end_stream));
        },
        _ => {},
      }),
      ..Default::default()
    }
  }

  #[test]
  fn a_filter_streams_its_own_response_through_every_encoder_filter() {
    let (mut c, log) = chain(vec![Script::default(), echo(), Script::default()]);
    assert_eq!(
      c.decode_headers(false),
      vec![ChainOutput::ResponseHeaders { end_stream: false }]
    );
    assert_eq!(status(&c), "200");
    assert_eq!(
      take(&log),
      vec![
        "a:req_headers(false)",
        "b:req_headers(false)",
        "c:resp_headers(false)",
        "b:resp_headers(false)",
        "a:resp_headers(false)",
      ]
    );
    assert_eq!(
      c.decode_data(b"x".to_vec(), false),
      vec![ChainOutput::ResponseData {
        data: b"x".to_vec().into(),
        end_stream: false
      }]
    );
    assert_eq!(
      c.decode_data(b"y".to_vec(), true),
      vec![ChainOutput::ResponseData {
        data: b"y".to_vec().into(),
        end_stream: true
      }]
    );
    assert_eq!(
      take(&log),
      vec![
        "a:req_body(x,false)",
        "b:req_body(x,false)",
        "c:resp_body(x,false)",
        "b:resp_body(x,false)",
        "a:resp_body(x,false)",
        "a:req_body(y,true)",
        "b:req_body(y,true)",
        "c:resp_body(y,true)",
        "b:resp_body(y,true)",
        "a:resp_body(y,true)",
      ]
    );
    assert!(c.response_ended());
    assert!(!c.request_ended());
    assert_eq!(c.state().info.response_code_details.as_deref(), Some(""));
  }

  #[test]
  fn an_upstream_response_after_a_filter_answered_is_dropped() {
    let (mut c, _log) = chain(vec![echo()]);
    c.decode_headers(false);
    c.state_mut().response_headers = Some(status_headers("503"));
    assert!(c.encode_headers(true).is_empty());
    assert!(c.encode_data(b"upstream".to_vec(), true).is_empty());
    assert!(!c.response_ended());
    assert_eq!(
      c.decode_data(b"x".to_vec(), true),
      vec![ChainOutput::ResponseData {
        data: b"x".to_vec().into(),
        end_stream: true
      }]
    );
  }

  #[test]
  fn a_filter_ends_its_response_with_trailers() {
    let (mut c, _log) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "req_headers" {
          cb.send_response(ResponseFrame::Headers(status_headers("200"), false, ""));
          cb.send_response(ResponseFrame::Data(b"a".to_vec(), false));
          let mut t = HeaderMap::new();
          t.add(b"grpc-status", b"0");
          cb.send_response(ResponseFrame::Trailers(t));
        }
      }),
      request_headers: vec![HeadersStatus::StopIteration],
      ..Default::default()
    }]);
    assert_eq!(
      c.decode_headers(true),
      vec![
        ChainOutput::ResponseHeaders { end_stream: false },
        ChainOutput::ResponseData {
          data: b"a".to_vec().into(),
          end_stream: false
        },
        ChainOutput::ResponseTrailers,
      ]
    );
    let trailers = c.state().response_trailers.as_ref().unwrap();
    assert_eq!(trailers.get(b"grpc-status"), Some(&b"0"[..]));
    assert!(c.response_ended());
  }

  #[test]
  fn frames_out_of_order_or_after_the_end_are_dropped() {
    let (mut c, _log) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "req_headers" {
          cb.send_response(ResponseFrame::Data(b"early".to_vec(), false));
          cb.send_response(ResponseFrame::Trailers(HeaderMap::new()));
          cb.send_response(ResponseFrame::Headers(status_headers("201"), true, "first"));
          cb.send_response(ResponseFrame::Headers(
            status_headers("202"),
            false,
            "second",
          ));
          cb.send_response(ResponseFrame::Data(b"late".to_vec(), true));
        }
      }),
      request_headers: vec![HeadersStatus::StopIteration],
      ..Default::default()
    }]);
    assert_eq!(
      c.decode_headers(true),
      vec![ChainOutput::ResponseHeaders { end_stream: true }]
    );
    assert_eq!(status(&c), "201");
    assert_eq!(
      c.state().info.response_code_details.as_deref(),
      Some("first")
    );
  }

  #[test]
  fn headers_are_dropped_once_the_upstream_response_started() {
    let (mut c, _log) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "resp_body" {
          cb.send_response(ResponseFrame::Headers(status_headers("299"), true, ""));
        }
      }),
      ..Default::default()
    }]);
    c.decode_headers(true);
    c.state_mut().response_headers = Some(status_headers("200"));
    c.encode_headers(false);
    assert_eq!(
      c.encode_data(b"up".to_vec(), true),
      vec![ChainOutput::ResponseData {
        data: b"up".to_vec().into(),
        end_stream: true
      }]
    );
    assert_eq!(status(&c), "200");
  }

  #[test]
  fn a_local_reply_after_a_filter_answered_resets_the_stream() {
    let (mut c, _log) = chain(vec![Script {
      hook: hook(|cb, name, _| match name {
        "req_headers" => cb.send_response(ResponseFrame::Headers(status_headers("200"), false, "")),
        "req_body" => cb.send_local_reply(LocalReply {
          status: 500,
          ..Default::default()
        }),
        _ => {},
      }),
      request_headers: vec![HeadersStatus::StopIteration],
      request_body: vec![DataStatus::StopIterationNoBuffer],
      ..Default::default()
    }]);
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"x".to_vec(), true), vec![ChainOutput::Reset]);
  }

  #[test]
  fn a_filter_answers_from_a_scheduled_event() {
    let (mut c, log) = chain(vec![
      Script::default(),
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        hook: hook(|cb, name, _| {
          if name == "scheduled" {
            cb.send_response(ResponseFrame::Headers(status_headers("204"), true, ""));
          }
        }),
        ..Default::default()
      },
    ]);
    c.decode_headers(true);
    take(&log);
    assert_eq!(
      c.on_scheduled(1, 7),
      vec![ChainOutput::ResponseHeaders { end_stream: true }]
    );
    assert_eq!(
      take(&log),
      vec![
        "b:scheduled(7)",
        "b:resp_headers(true)",
        "a:resp_headers(true)"
      ]
    );
    c.complete();
    c.state_mut()
      .send_response(ResponseFrame::Data(b"x".to_vec(), true));
    assert!(c.state().sent_response.is_empty());
  }

  #[test]
  fn a_scheduled_filter_continues_or_replies_until_the_stream_completes() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        hook: hook(|cb, name, _| {
          if name == "scheduled" {
            assert!(cb.new_scheduler().is_none());
            cb.continue_decoding();
          }
        }),
        ..Default::default()
      },
      Script::default(),
    ]);
    assert_eq!(c.decode_headers(true), vec![]);
    take(&log);
    assert_eq!(
      c.on_scheduled(0, 4),
      vec![ChainOutput::RequestHeaders { end_stream: true }]
    );
    assert_eq!(take(&log), ["a:scheduled(4)", "b:req_headers(true)"]);
    assert_eq!(c.on_scheduled(9, 1), vec![]);
    c.complete();
    take(&log);
    assert_eq!(c.on_scheduled(0, 5), vec![]);
    assert_eq!(take(&log), Vec::<String>::new());

    let (mut c, log) = chain(vec![Script {
      request_headers: vec![HeadersStatus::StopIteration],
      reply_on_request_headers: None,
      hook: hook(|cb, name, _| {
        if name == "scheduled" {
          cb.send_local_reply(LocalReply {
            status: 503,
            ..Default::default()
          });
        }
      }),
      ..Default::default()
    }]);
    c.decode_headers(true);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![ChainOutput::ResponseHeaders { end_stream: true }]
    );
    assert!(take(&log).contains(&"a:local_reply(503,,false)".to_string()));
  }

  /// A hook that runs `f` with the number of the event, from 1.
  fn on_events(f: impl Fn(&mut dyn FilterCallbacks, u32) + 'static) -> Option<Hook> {
    let n = std::cell::Cell::new(0);
    hook(move |cb, name, _| {
      if name == "scheduled" {
        n.set(n.get() + 1);
        f(cb, n.get());
      }
    })
  }

  #[test]
  fn injected_data_follows_the_held_headers() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationNoBuffer; 2],
        hook: on_events(|cb, n| match n {
          1 => cb.inject_data(Direction::Decode, b"X".to_vec(), false),
          _ => {
            cb.inject_data(Direction::Decode, b"Y".to_vec(), true);
            cb.continue_decoding();
          },
        }),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"x".to_vec(), false), vec![]);
    take(&log);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("X", false)
      ]
    );
    assert_eq!(
      take(&log),
      [
        "a:scheduled(1)",
        "b:req_headers(false)",
        "b:req_body(X,false)"
      ]
    );
    assert_eq!(c.decode_data(b"y".to_vec(), true), vec![]);
    take(&log);
    // What the filter holds after the end of the stream it injected is dropped.
    assert_eq!(c.on_scheduled(0, 2), vec![data("Y", true)]);
    assert_eq!(take(&log), ["a:scheduled(2)", "b:req_body(Y,true)"]);
  }

  #[test]
  fn data_injected_by_the_last_filter_ends_the_stream_once() {
    let (mut c, _) = chain(vec![Script {
      request_headers: vec![HeadersStatus::StopIteration],
      request_body: vec![DataStatus::StopIterationNoBuffer],
      hook: on_events(|cb, _| {
        cb.inject_data(Direction::Decode, b"Y".to_vec(), true);
        cb.continue_decoding();
      }),
      ..Default::default()
    }]);
    c.decode_headers(false);
    c.decode_data(b"y".to_vec(), true);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("Y", true)
      ]
    );
  }

  #[test]
  fn injected_headers_leave_the_held_body() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationAndBuffer],
        hook: on_events(|cb, n| match n {
          1 => {
            cb.inject_headers(Direction::Decode, false);
            cb.inject_headers(Direction::Decode, true);
          },
          _ => cb.continue_decoding(),
        }),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    c.decode_data(b"ab".to_vec(), false);
    take(&log);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![ChainOutput::RequestHeaders { end_stream: false }]
    );
    assert_eq!(take(&log), ["a:scheduled(1)", "b:req_headers(false)"]);
    assert_eq!(c.on_scheduled(0, 2), vec![data("ab", false)]);

    // Headers injected with the end of the stream end it.
    let (mut c, _) = chain(vec![Script {
      request_headers: vec![HeadersStatus::StopIteration],
      hook: on_events(|cb, _| cb.inject_headers(Direction::Decode, true)),
      ..Default::default()
    }]);
    c.decode_headers(false);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![ChainOutput::RequestHeaders { end_stream: true }]
    );
  }

  #[test]
  fn data_injected_after_the_headers_went_on_goes_alone() {
    let (mut c, log) = chain(vec![
      Script {
        request_body: vec![DataStatus::StopIterationNoBuffer],
        hook: on_events(|cb, _| cb.inject_data(Direction::Decode, b"X".to_vec(), true)),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    c.decode_data(b"x".to_vec(), true);
    take(&log);
    assert_eq!(c.on_scheduled(0, 1), vec![data("X", true)]);
    assert_eq!(take(&log), ["a:scheduled(1)", "b:req_body(X,true)"]);
  }

  /// A hook that adds trailers to the response from the body hook that ends it.
  fn adds_trailers() -> Option<Hook> {
    hook(|cb, name, end_stream| match name {
      "resp_body" => {
        assert_eq!(cb.add_trailers(Direction::Encode), end_stream);
        assert!(!cb.add_trailers(Direction::Encode));
        assert!(!cb.add_trailers(Direction::Decode));
      },
      "scheduled" => {
        cb.inject_data(Direction::Encode, b"R".to_vec(), false);
        cb.continue_encoding();
      },
      _ => assert!(!cb.add_trailers(Direction::Encode)),
    })
  }

  #[test]
  fn trailers_a_body_hook_adds_follow_its_data() {
    let (mut c, log) = chain(vec![
      Script::default(),
      Script {
        hook: adds_trailers(),
        ..Default::default()
      },
    ]);
    c.decode_headers(true);
    c.encode_headers(false);
    assert_eq!(
      c.encode_data(b"r".to_vec(), false),
      vec![ChainOutput::ResponseData {
        data: b"r".to_vec().into(),
        end_stream: false
      }]
    );
    take(&log);
    // The data does not end the stream for the filters after: the trailers do.
    assert_eq!(
      c.encode_data(b"s".to_vec(), true),
      vec![
        ChainOutput::ResponseData {
          data: b"s".to_vec().into(),
          end_stream: false
        },
        ChainOutput::ResponseTrailers
      ]
    );
    assert_eq!(
      take(&log),
      [
        "b:resp_body(s,true)",
        "a:resp_body(s,false)",
        "a:resp_trailers"
      ]
    );
    assert!(c.state().response_trailers.is_some());
    assert!(c.response_ended());
  }

  #[test]
  fn trailers_a_body_hook_adds_wait_with_what_it_holds() {
    for status in [
      DataStatus::StopIterationNoBuffer,
      DataStatus::StopIterationAndBuffer,
    ] {
      let (mut c, log) = chain(vec![
        Script::default(),
        Script {
          response_body: vec![status],
          hook: adds_trailers(),
          ..Default::default()
        },
      ]);
      c.decode_headers(true);
      c.encode_headers(false);
      assert_eq!(c.encode_data(b"s".to_vec(), true), vec![]);
      take(&log);
      let held = if status == DataStatus::StopIterationAndBuffer {
        vec![ChainOutput::ResponseData {
          data: b"s".to_vec().into(),
          end_stream: false,
        }]
      } else {
        vec![]
      };
      let mut expected = vec![ChainOutput::ResponseData {
        data: b"R".to_vec().into(),
        end_stream: false,
      }];
      expected.extend(held);
      expected.push(ChainOutput::ResponseTrailers);
      assert_eq!(c.on_scheduled(1, 1), expected, "{status:?}");
      assert_eq!(take(&log).last().unwrap(), "a:resp_trailers");
    }
  }

  #[test]
  fn a_message_with_trailers_takes_none_from_a_body_hook() {
    let (mut c, _) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "resp_body" {
          assert!(!cb.add_trailers(Direction::Encode));
        }
      }),
      ..Default::default()
    }]);
    c.decode_headers(true);
    c.encode_headers(false);
    // Not the last data of the message.
    c.encode_data(b"r".to_vec(), false);
    c.state_mut().response_trailers = Some(HeaderMap::new());
    assert_eq!(c.encode_trailers(), vec![ChainOutput::ResponseTrailers]);
  }

  #[test]
  fn injected_response_data_runs_through_the_encoders_after() {
    let (mut c, log) = chain(vec![
      Script::default(),
      Script {
        response_headers: vec![HeadersStatus::StopIteration],
        response_body: vec![DataStatus::StopIterationNoBuffer],
        hook: on_events(|cb, _| cb.inject_data(Direction::Encode, b"R".to_vec(), true)),
        ..Default::default()
      },
    ]);
    c.decode_headers(true);
    c.encode_headers(false);
    c.encode_data(b"r".to_vec(), true);
    take(&log);
    assert_eq!(
      c.on_scheduled(1, 1),
      vec![
        ChainOutput::ResponseHeaders { end_stream: false },
        ChainOutput::ResponseData {
          data: b"R".to_vec().into(),
          end_stream: true
        }
      ]
    );
    assert_eq!(
      take(&log),
      [
        "b:scheduled(1)",
        "a:resp_headers(false)",
        "a:resp_body(R,true)"
      ]
    );
  }

  #[test]
  fn a_local_reply_drops_response_injections() {
    let (mut c, _) = chain(vec![
      Script {
        hook: on_events(|cb, _| {
          cb.inject_data(Direction::Encode, b"R".to_vec(), true);
          cb.send_local_reply(LocalReply {
            status: 503,
            headers: vec![],
            body: vec![],
            details: "x".to_string(),
            grpc_status: None,
            remove_headers: vec![],
          });
        }),
        ..Default::default()
      },
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        response_headers: vec![HeadersStatus::StopIteration],
        ..Default::default()
      },
    ]);
    c.decode_headers(true);
    let out = c.on_scheduled(0, 1);
    assert!(
      out.is_empty(),
      "the reply is held, and the data dropped: {out:?}"
    );
  }

  #[test]
  fn an_event_changes_what_its_filter_buffers() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationAndBuffer; 2],
        hook: hook(|cb, name, _| {
          if name == "scheduled" {
            let seen = format!(
              "{} {} {}",
              seen(cb, BodyKind::BufferedRequest),
              seen(cb, BodyKind::ReceivedRequest),
              seen(cb, BodyKind::BufferedResponse)
            );
            assert_eq!(seen, "ab - -");
            assert!(!cb.received_buffered_body(Direction::Decode));
            assert!(!cb.append_body(BodyKind::ReceivedRequest, b"x"));
            assert!(!cb.append_body(BodyKind::BufferedResponse, b"x"));
            let b = cb.body_mut(BodyKind::BufferedRequest).unwrap();
            b.clear();
            b.extend_from_slice(b"new");
            assert!(cb.append_body(BodyKind::BufferedRequest, b"!"));
            cb.continue_decoding();
          }
        }),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    c.decode_data(b"a".to_vec(), false);
    c.decode_data(b"b".to_vec(), true);
    take(&log);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("new!", true)
      ]
    );
    assert_eq!(
      take(&log),
      [
        "a:scheduled(1)",
        "b:req_headers(false)",
        "b:req_body(new!,true)"
      ]
    );
  }

  #[test]
  fn an_event_adds_a_body_only_where_its_filter_holds_frames() {
    let adding = || {
      hook(|cb, name, _| {
        if name == "scheduled" {
          assert_eq!(seen(cb, BodyKind::BufferedRequest), "-");
          assert!(cb.append_body(BodyKind::BufferedRequest, b"x"));
          assert!(!cb.append_body(BodyKind::BufferedResponse, b"y"));
          cb.continue_decoding();
        }
      })
    };
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        hook: adding(),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(true);
    take(&log);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("x", true)
      ]
    );
    assert_eq!(
      take(&log),
      [
        "a:scheduled(1)",
        "b:req_headers(false)",
        "b:req_body(x,true)"
      ]
    );

    let (mut c, _) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_trailers: vec![TrailersStatus::StopIteration],
        hook: adding(),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    c.decode_trailers();
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("x", false),
        ChainOutput::RequestTrailers
      ]
    );

    let (mut c, _) = chain(vec![Script {
      request_headers: vec![HeadersStatus::StopIteration],
      hook: adding(),
      ..Default::default()
    }]);
    c.decode_headers(false);
    assert_eq!(
      c.on_scheduled(0, 1),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("x", false)
      ]
    );

    let (mut c, _) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "scheduled" {
          assert!(!cb.append_body(BodyKind::BufferedRequest, b"x"));
          assert!(cb.body_mut(BodyKind::BufferedRequest).is_none());
        }
      }),
      ..Default::default()
    }]);
    c.decode_headers(false);
    assert_eq!(c.on_scheduled(0, 1), vec![]);
  }

  #[test]
  fn an_event_reaches_the_response_its_filter_buffers() {
    let (mut c, _) = chain(vec![
      Script::default(),
      Script {
        response_body: vec![DataStatus::StopIterationAndBuffer],
        ..Default::default()
      },
    ]);
    c.state_mut().response_headers = Some(status_headers("200"));
    c.decode_headers(true);
    c.encode_headers(false);
    assert_eq!(c.encode_data(b"ab".to_vec(), true), vec![]);
    let outputs = c.on_filter_event(1, |_, cb| {
      assert!(cb.body_mut(BodyKind::BufferedRequest).is_none());
      cb.body_mut(BodyKind::BufferedResponse).unwrap().push(b'c');
      cb.continue_encoding();
    });
    assert_eq!(
      outputs,
      vec![ChainOutput::ResponseData {
        data: b"abc".to_vec().into(),
        end_stream: true
      }]
    );
  }

  #[test]
  fn a_body_an_event_grows_over_the_limit_is_a_413() {
    let (mut c, _) = limited(
      vec![Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationAndBuffer],
        hook: hook(|cb, name, _| {
          if name == "scheduled" {
            cb.body_mut(BodyKind::BufferedRequest)
              .unwrap()
              .extend_from_slice(b"cdef");
          }
        }),
        ..Default::default()
      }],
      4,
    );
    c.decode_headers(false);
    c.decode_data(b"ab".to_vec(), true);
    assert_eq!(c.on_scheduled(0, 1), reply("Payload Too Large"));
    assert_eq!(status(&c), "413");
  }

  #[test]
  fn a_body_an_event_drains_releases_the_backpressure() {
    let (mut c, _) = limited(
      vec![Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationAndWatermark],
        hook: hook(|cb, name, _| {
          if name == "scheduled" {
            cb.body_mut(BodyKind::BufferedRequest).unwrap().clear();
          }
        }),
        ..Default::default()
      }],
      4,
    );
    c.decode_headers(false);
    assert_eq!(
      c.decode_data(b"abcde".to_vec(), false),
      vec![watermark(true)]
    );
    assert_eq!(c.on_scheduled(0, 1), vec![watermark(false)]);
  }

  #[test]
  fn a_buffered_request_body_over_the_limit_is_a_413() {
    let (mut c, log) = limited(
      vec![
        buffering(vec![DataStatus::StopIterationAndBuffer; 3]),
        Script::default(),
      ],
      4,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"ab".to_vec(), false), vec![]);
    assert_eq!(c.decode_data(b"cd".to_vec(), false), vec![]);
    take(&log);
    assert_eq!(
      c.decode_data(b"e".to_vec(), false),
      reply("Payload Too Large")
    );
    assert_eq!(status(&c), "413");
    assert_eq!(
      take(&log),
      [
        "a:req_body(e,false)",
        "a:local_reply(413,request_payload_too_large,false)",
        "b:local_reply(413,request_payload_too_large,false)",
        "b:resp_headers(false)",
        "a:resp_headers(false)",
        "b:resp_body(Payload Too Large,true)",
        "a:resp_body(Payload Too Large,true)",
      ]
    );
    assert_eq!(c.decode_data(b"f".to_vec(), true), vec![]);
  }

  #[test]
  fn the_chunk_a_stopped_filter_continues_with_counts_toward_the_limit() {
    let run = |chunk: &str| {
      let (mut c, _) = limited(
        vec![buffering(vec![
          DataStatus::StopIterationAndBuffer,
          DataStatus::Continue,
        ])],
        4,
      );
      c.decode_headers(false);
      assert_eq!(c.decode_data(b"abc".to_vec(), false), vec![]);
      c.decode_data(chunk.as_bytes().to_vec(), true)
    };
    assert_eq!(run("d"), vec![data("abcd", true)]);
    assert_eq!(run("de"), reply("Payload Too Large"));
  }

  #[test]
  fn there_is_no_buffer_limit_at_zero() {
    let (mut c, _) = limited(
      vec![buffering(vec![
        DataStatus::StopIterationAndBuffer,
        DataStatus::Continue,
      ])],
      0,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(vec![b'x'; 1 << 20], false), vec![]);
    assert_eq!(c.decode_data(b"y".to_vec(), true).len(), 1);
    assert!(c.state().local_reply.is_none());
  }

  #[test]
  fn a_watermark_buffer_over_the_limit_carries_on() {
    let (mut c, _) = limited(
      vec![buffering(vec![
        DataStatus::StopIterationAndWatermark,
        DataStatus::StopIterationAndWatermark,
        DataStatus::Continue,
      ])],
      2,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"abc".to_vec(), false), vec![watermark(true)]);
    assert_eq!(c.decode_data(b"def".to_vec(), false), vec![]);
    assert_eq!(
      c.decode_data(b"g".to_vec(), true),
      vec![watermark(false), data("abcdefg", true)]
    );
  }

  #[test]
  fn data_held_by_stop_all_counts_toward_the_limit() {
    let run = |status: HeadersStatus| {
      let (mut c, log) = limited(
        vec![Script {
          request_headers: vec![status],
          ..Default::default()
        }],
        4,
      );
      c.decode_headers(false);
      assert_eq!(c.decode_data(b"abc".to_vec(), false), vec![]);
      let out = c.decode_data(b"de".to_vec(), false);
      (out, take(&log))
    };
    let (out, log) = run(HeadersStatus::StopAllIterationAndBuffer);
    assert_eq!(out, reply("Payload Too Large"));
    assert!(!log.iter().any(|l| l.contains("req_body")), "{log:?}");
    let (out, _) = run(HeadersStatus::StopAllIterationAndWatermark);
    assert_eq!(out, vec![watermark(true)]);
  }

  #[test]
  fn a_buffered_response_body_over_the_limit_is_a_500_until_headers_are_out() {
    let respond = |headers: HeadersStatus| {
      let (mut c, log) = limited(
        vec![Script {
          response_headers: vec![headers],
          response_body: vec![DataStatus::StopIterationAndBuffer; 2],
          ..Default::default()
        }],
        3,
      );
      c.decode_headers(true);
      c.state_mut().response_headers = Some(status_headers("200"));
      let mut out = c.encode_headers(false);
      out.extend(c.encode_data(b"abc".to_vec(), false));
      out.extend(c.encode_data(b"d".to_vec(), false));
      (c, out, take(&log))
    };
    let (c, out, log) = respond(HeadersStatus::StopIteration);
    assert_eq!(out, reply("Internal Server Error"));
    assert_eq!(status(&c), "500");
    assert!(log.contains(&"a:local_reply(500,response_payload_too_large,false)".to_string()));
    let (c, out, _) = respond(HeadersStatus::Continue);
    assert_eq!(
      out,
      vec![
        ChainOutput::ResponseHeaders { end_stream: false },
        ChainOutput::Reset
      ]
    );
    assert!(c.is_reset());
  }

  #[test]
  fn appending_past_the_limit_to_a_buffer_is_a_413() {
    let (mut c, log) = limited(
      vec![Script {
        request_body: vec![DataStatus::StopIterationAndBuffer; 2],
        hook: hook(|cb, name, _| {
          if name == "req_body" && cb.body_mut(BodyKind::BufferedRequest).is_some() {
            assert!(cb.append_body(BodyKind::BufferedRequest, b"xxx"));
          }
        }),
        ..Default::default()
      }],
      4,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"ab".to_vec(), false), vec![]);
    take(&log);
    assert_eq!(
      c.decode_data(b"c".to_vec(), false),
      reply("Payload Too Large")
    );
    assert_eq!(
      take(&log)[.. 2],
      [
        "a:req_body(c,false)",
        "a:local_reply(413,request_payload_too_large,false)"
      ]
    );
  }

  #[test]
  fn a_buffer_a_module_starts_streams() {
    let (mut c, _) = limited(
      vec![Script {
        hook: hook(|cb, name, _| {
          if name == "req_body" {
            assert!(cb.append_body(BodyKind::BufferedRequest, b"xxxxx"));
          }
        }),
        ..Default::default()
      }],
      4,
    );
    c.decode_headers(false);
    assert_eq!(
      c.decode_data(b"ab".to_vec(), false),
      vec![watermark(true), watermark(false), data("xxxxxab", false)]
    );
    assert!(c.state().local_reply.is_none());
  }

  #[test]
  fn a_filter_reads_and_raises_the_buffer_limit() {
    let limits: Log = Rc::default();
    let l = limits.clone();
    let (mut c, _) = limited(
      vec![Script {
        request_body: vec![DataStatus::StopIterationAndBuffer, DataStatus::Continue],
        hook: hook(move |cb, name, _| {
          if name == "req_headers" {
            l.borrow_mut().push(cb.buffer_limit().to_string());
            cb.set_buffer_limit(100);
            l.borrow_mut().push(cb.buffer_limit().to_string());
          }
        }),
        ..Default::default()
      }],
      4,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"abcdefgh".to_vec(), false), vec![]);
    assert_eq!(
      c.decode_data(b"i".to_vec(), true),
      vec![data("abcdefghi", true)]
    );
    assert_eq!(take(&limits), ["4", "100"]);
  }

  #[test]
  fn a_filter_s_watermarks_go_out_before_what_it_lets_on() {
    let (mut c, _) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "req_headers" {
          cb.watermark(Direction::Decode, true);
          cb.watermark(Direction::Encode, true);
        }
        if name == "req_body" {
          cb.watermark(Direction::Decode, false);
        }
      }),
      ..Default::default()
    }]);
    assert_eq!(
      c.decode_headers(false),
      vec![
        watermark(true),
        ChainOutput::Watermark {
          direction: Direction::Encode,
          above: true
        },
        ChainOutput::RequestHeaders { end_stream: false }
      ]
    );
    assert_eq!(
      c.decode_data(b"a".to_vec(), true),
      vec![watermark(false), data("a", true)]
    );
  }

  #[test]
  fn lowering_the_limit_below_a_buffer_is_a_413() {
    let (mut c, _) = limited(
      vec![Script {
        request_body: vec![DataStatus::StopIterationAndBuffer; 2],
        hook: hook(|cb, name, eos| {
          if name == "req_body" && eos {
            cb.set_buffer_limit(2);
          }
        }),
        ..Default::default()
      }],
      100,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"abc".to_vec(), false), vec![]);
    assert_eq!(
      c.decode_data(b"d".to_vec(), true),
      reply("Payload Too Large")
    );
  }

  #[test]
  fn a_released_buffer_is_checked_afresh() {
    let (mut c, _) = limited(
      vec![buffering(vec![
        DataStatus::StopIterationAndWatermark,
        DataStatus::Continue,
        DataStatus::StopIterationAndBuffer,
        DataStatus::StopIterationAndBuffer,
      ])],
      2,
    );
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"abc".to_vec(), false), vec![watermark(true)]);
    assert_eq!(
      c.decode_data(b"d".to_vec(), false),
      vec![watermark(false), data("abcd", false)]
    );
    assert_eq!(c.decode_data(b"ef".to_vec(), false), vec![]);
    assert_eq!(
      c.decode_data(b"g".to_vec(), false),
      reply("Payload Too Large")
    );
  }

  #[test]
  fn a_filter_reads_and_rewrites_the_body_it_buffers() {
    let notes: Log = Rc::default();
    let n = notes.clone();
    let (mut c, _) = chain(vec![
      Script {
        request_body: vec![DataStatus::StopIterationAndBuffer, DataStatus::Continue],
        hook: hook(move |cb, name, eos| {
          if name != "req_body" {
            return;
          }
          n.borrow_mut().push(format!(
            "buffered={} received={} response={} from_buffer={}",
            seen(cb, BodyKind::BufferedRequest),
            seen(cb, BodyKind::ReceivedRequest),
            seen(cb, BodyKind::ReceivedResponse),
            cb.received_buffered_body(Direction::Decode),
          ));
          if eos {
            let buffered = cb.body_mut(BodyKind::BufferedRequest).unwrap();
            buffered.drain(..);
            *cb.body_mut(BodyKind::ReceivedRequest).unwrap() = b"XYZ".to_vec();
          }
        }),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"ab".to_vec(), false), vec![]);
    assert_eq!(c.decode_data(b"c".to_vec(), true), vec![data("XYZ", true)]);
    assert_eq!(
      take(&notes),
      [
        "buffered=- received=ab response=- from_buffer=false",
        "buffered=ab received=c response=- from_buffer=false",
      ]
    );
  }

  #[test]
  fn a_released_buffer_reaches_the_next_filter_as_the_buffered_body() {
    let notes: Log = Rc::default();
    let n = notes.clone();
    let (mut c, log) = chain(vec![
      Script {
        request_body: vec![DataStatus::StopIterationAndBuffer, DataStatus::Continue],
        ..Default::default()
      },
      Script {
        hook: hook(move |cb, name, _| {
          if name == "req_body" {
            n.borrow_mut().push(format!(
              "buffered={} from_buffer={}",
              seen(cb, BodyKind::BufferedRequest),
              cb.received_buffered_body(Direction::Decode),
            ));
            cb.append_body(BodyKind::BufferedRequest, b"!");
          }
        }),
        ..Default::default()
      },
    ]);
    c.decode_headers(false);
    c.decode_data(b"ab".to_vec(), false);
    assert_eq!(c.decode_data(b"c".to_vec(), true), vec![data("abc!", true)]);
    assert_eq!(take(&notes), ["buffered=abc from_buffer=true"]);
    assert!(take(&log).contains(&"b:req_body(abc,true)".to_string()));
  }

  #[test]
  fn a_body_added_to_a_headers_only_request_follows_the_headers() {
    let notes: Log = Rc::default();
    let n = notes.clone();
    let (mut c, log) = chain(vec![
      Script {
        hook: hook(|cb, name, _| {
          if name == "req_headers" {
            assert!(cb.append_body(BodyKind::BufferedRequest, b"made"));
            assert!(cb.append_body(BodyKind::BufferedRequest, b"-up"));
            assert!(!cb.append_body(BodyKind::ReceivedRequest, b"x"));
            assert!(!cb.append_body(BodyKind::BufferedResponse, b"x"));
          }
        }),
        ..Default::default()
      },
      Script {
        hook: hook(move |cb, name, _| {
          if name == "req_body" {
            n.borrow_mut()
              .push(cb.received_buffered_body(Direction::Decode).to_string());
          }
        }),
        ..Default::default()
      },
    ]);
    assert_eq!(
      c.decode_headers(true),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("made-up", true)
      ]
    );
    assert_eq!(
      take(&log),
      [
        "a:req_headers(true)",
        "b:req_headers(false)",
        "b:req_body(made-up,true)"
      ]
    );
    assert_eq!(take(&notes), ["true"]);
  }

  #[test]
  fn a_stopped_filter_holds_the_body_it_adds_to_a_headers_only_request() {
    for (status, from_self) in [
      (HeadersStatus::StopIteration, false),
      (HeadersStatus::StopAllIterationAndBuffer, true),
    ] {
      let (mut c, log) = chain(vec![
        Script {
          request_headers: vec![status],
          hook: hook(|cb, name, _| {
            if name == "req_headers" {
              cb.append_body(BodyKind::BufferedRequest, b"made");
            }
          }),
          ..Default::default()
        },
        Script::default(),
      ]);
      assert_eq!(c.decode_headers(true), vec![]);
      take(&log);
      c.state_mut().request_continue(Direction::Decode, 0);
      assert_eq!(
        c.poll(),
        vec![
          ChainOutput::RequestHeaders { end_stream: false },
          data("made", true)
        ]
      );
      assert_eq!(
        take(&log).contains(&"a:req_body(made,true)".to_string()),
        from_self,
        "{status:?}"
      );
    }
  }

  #[test]
  fn no_body_can_be_added_to_headers_that_a_body_follows() {
    let (mut c, _) = chain(vec![Script {
      hook: hook(|cb, name, _| {
        if name == "req_headers" {
          assert!(!cb.append_body(BodyKind::BufferedRequest, b"x"));
        }
      }),
      ..Default::default()
    }]);
    assert_eq!(
      c.decode_headers(false),
      vec![ChainOutput::RequestHeaders { end_stream: false }]
    );
  }

  #[test]
  fn data_added_in_the_trailers_hook() {
    let add = |cb: &mut dyn FilterCallbacks, name: &str, _: bool| {
      if name == "req_trailers" {
        assert!(cb.append_body(BodyKind::BufferedRequest, b"t"));
      }
    };
    // A filter that has not stopped hands the data on before the trailers.
    let (mut c, _) = chain(vec![
      Script {
        hook: hook(add),
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    c.decode_data(b"a".to_vec(), false);
    assert_eq!(
      c.decode_trailers(),
      vec![data("t", false), ChainOutput::RequestTrailers]
    );
    // A filter that buffers adds it to its buffer.
    let (mut c, _) = chain(vec![Script {
      request_body: vec![DataStatus::StopIterationAndBuffer],
      hook: hook(add),
      ..Default::default()
    }]);
    c.decode_headers(false);
    c.decode_data(b"a".to_vec(), false);
    assert_eq!(
      c.decode_trailers(),
      vec![data("at", false), ChainOutput::RequestTrailers]
    );
  }

  #[test]
  fn bodies_are_out_of_reach_outside_their_hooks() {
    let notes: Log = Rc::default();
    let n = notes.clone();
    let (mut c, _) = chain(vec![Script {
      hook: hook(move |cb, name, _| {
        n.borrow_mut().push(format!(
          "{name}: {} {} {}",
          seen(cb, BodyKind::ReceivedRequest),
          seen(cb, BodyKind::BufferedRequest),
          seen(cb, BodyKind::ReceivedResponse),
        ));
        if name == "resp_body" {
          assert!(!cb.received_buffered_body(Direction::Decode));
          assert!(cb.append_body(BodyKind::ReceivedResponse, b"+"));
          cb.body_mut(BodyKind::ReceivedResponse).unwrap().drain(.. 1);
        }
      }),
      ..Default::default()
    }]);
    c.decode_headers(false);
    c.decode_data(b"q".to_vec(), true);
    c.encode_headers(false);
    assert_eq!(
      c.encode_data(b"rs".to_vec(), true),
      vec![ChainOutput::ResponseData {
        data: b"s+".to_vec().into(),
        end_stream: true
      }]
    );
    assert_eq!(
      take(&notes),
      ["req_headers: - - -", "req_body: q - -", "resp_body: - - rs",]
    );
  }

  #[test]
  fn a_response_left_without_a_status_is_replaced_by_a_502() {
    for status in [None, Some("abc")] {
      let (mut c, _) = chain(vec![Script::default()]);
      c.decode_headers(true);
      let mut h = HeaderMap::new();
      if let Some(s) = status {
        h.add(b":status", s.as_bytes());
      }
      h.add(b"x-up", b"1");
      c.state_mut().response_headers = Some(h);
      assert_eq!(
        c.encode_headers(true),
        vec![
          ChainOutput::ResponseHeaders { end_stream: false },
          ChainOutput::ResponseData {
            data: b"missing required header: :status".to_vec().into(),
            end_stream: true,
          },
        ],
        "{status:?}"
      );
      let h = c.state().response_headers.as_ref().unwrap();
      assert_eq!(h.get(b":status"), Some(&b"502"[..]));
      assert_eq!(h.get(b"x-up"), None);
      assert_eq!(
        c.state().info.response_code_details.as_deref(),
        Some("filter_removed_required_response_headers{missing_required_header:_:status}")
      );
    }
  }

  #[test]
  fn decode_in_order_encode_in_reverse() {
    let (mut c, log) = chain(vec![Script::default(), Script::default()]);
    assert_eq!(
      c.decode_headers(false),
      vec![ChainOutput::RequestHeaders { end_stream: false }]
    );
    assert_eq!(c.decode_data(b"x".to_vec(), true), vec![data("x", true)]);
    assert!(c.request_ended());
    assert_eq!(
      c.encode_headers(false),
      vec![ChainOutput::ResponseHeaders { end_stream: false }]
    );
    assert_eq!(
      c.encode_data(b"y".to_vec(), true),
      vec![ChainOutput::ResponseData {
        data: b"y".to_vec().into(),
        end_stream: true
      }]
    );
    assert!(c.response_ended());
    c.complete();
    c.complete();
    assert_eq!(
      take(&log),
      vec![
        "a:req_headers(false)",
        "b:req_headers(false)",
        "a:req_body(x,true)",
        "b:req_body(x,true)",
        "b:resp_headers(false)",
        "a:resp_headers(false)",
        "b:resp_body(y,true)",
        "a:resp_body(y,true)",
        "a:complete",
        "b:complete",
      ]
    );
  }

  #[test]
  fn empty_chain_passes_through() {
    let (mut c, _) = chain(vec![]);
    assert_eq!(
      c.decode_headers(true),
      vec![ChainOutput::RequestHeaders { end_stream: true }]
    );
    assert_eq!(c.encode_trailers(), vec![ChainOutput::ResponseTrailers]);
    assert_eq!(c.poll(), vec![]);
  }

  #[test]
  fn stop_iteration_then_body_continue_releases_headers_and_body() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationAndBuffer, DataStatus::Continue],
        ..Default::default()
      },
      Script::default(),
    ]);
    assert_eq!(c.decode_headers(false), vec![]);
    assert_eq!(c.decode_data(b"he".to_vec(), false), vec![]);
    assert_eq!(
      c.decode_data(b"llo".to_vec(), true),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("hello", true)
      ]
    );
    assert_eq!(
      take(&log),
      vec![
        "a:req_headers(false)",
        "a:req_body(he,false)",
        "a:req_body(llo,true)",
        "b:req_headers(false)",
        "b:req_body(hello,true)",
      ]
    );
  }

  #[test]
  fn continue_decoding_from_a_later_hook_releases() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopIteration],
        request_body: vec![DataStatus::StopIterationAndBuffer],
        continue_on_request_body: true,
        ..Default::default()
      },
      Script::default(),
    ]);
    assert_eq!(c.decode_headers(false), vec![]);
    assert_eq!(
      c.decode_data(b"x".to_vec(), true),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("x", true)
      ]
    );
    assert_eq!(take(&log).len(), 4);
  }

  #[test]
  fn continue_requested_inside_the_stopping_hook() {
    let (mut c, _) = chain(vec![Script {
      request_headers: vec![HeadersStatus::StopIteration],
      continue_on_request_headers: true,
      ..Default::default()
    }]);
    assert_eq!(
      c.decode_headers(true),
      vec![ChainOutput::RequestHeaders { end_stream: true }]
    );
  }

  #[test]
  fn asynchronous_continue_is_picked_up_by_poll() {
    let (mut c, _) = chain(vec![Script {
      request_headers: vec![HeadersStatus::StopIteration],
      ..Default::default()
    }]);
    assert_eq!(c.decode_headers(true), vec![]);
    c.state_mut().request_continue(Direction::Decode, 0);
    assert_eq!(
      c.poll(),
      vec![ChainOutput::RequestHeaders { end_stream: true }]
    );
    // Continuing when nothing is held, or for an unknown filter, does nothing.
    c.state_mut().request_continue(Direction::Decode, 0);
    c.state_mut().request_continue(Direction::Decode, 9);
    assert_eq!(c.poll(), vec![]);
  }

  #[test]
  fn stop_all_buffers_body_without_calling_hook() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::StopAllIterationAndBuffer],
        ..Default::default()
      },
      Script::default(),
    ]);
    assert_eq!(c.decode_headers(false), vec![]);
    assert_eq!(c.decode_data(b"ab".to_vec(), false), vec![]);
    assert_eq!(c.decode_data(b"c".to_vec(), true), vec![]);
    c.state_mut().request_trailers = Some(HeaderMap::new());
    assert_eq!(c.decode_trailers(), vec![]);
    assert_eq!(take(&log), vec!["a:req_headers(false)"]);
    c.state_mut().request_continue(Direction::Decode, 0);
    assert_eq!(
      c.poll(),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("abc", true),
        ChainOutput::RequestTrailers
      ]
    );
    assert_eq!(
      take(&log),
      vec![
        "b:req_headers(false)",
        "a:req_body(abc,true)",
        "b:req_body(abc,true)",
        "a:req_trailers",
        "b:req_trailers",
      ]
    );
  }

  #[test]
  fn trailers_stop_and_continue() {
    let (mut c, log) = chain(vec![
      Script {
        request_trailers: vec![TrailersStatus::StopIteration],
        ..Default::default()
      },
      Script::default(),
    ]);
    c.decode_headers(false);
    c.state_mut().request_trailers = Some(HeaderMap::new());
    assert_eq!(c.decode_trailers(), vec![]);
    c.state_mut().request_continue(Direction::Decode, 0);
    assert_eq!(c.poll(), vec![ChainOutput::RequestTrailers]);
    assert_eq!(take(&log).last().unwrap(), "b:req_trailers");
  }

  #[test]
  fn trailers_continue_releases_held_body() {
    let (mut c, _) = chain(vec![Script {
      request_body: vec![DataStatus::StopIterationAndBuffer],
      ..Default::default()
    }]);
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"x".to_vec(), false), vec![]);
    assert_eq!(
      c.decode_trailers(),
      vec![data("x", false), ChainOutput::RequestTrailers]
    );
  }

  #[test]
  fn no_buffer_drops_data_but_keeps_end_stream() {
    let (mut c, _) = chain(vec![Script {
      request_body: vec![
        DataStatus::StopIterationNoBuffer,
        DataStatus::StopIterationNoBuffer,
      ],
      ..Default::default()
    }]);
    c.decode_headers(false);
    assert_eq!(c.decode_data(b"x".to_vec(), false), vec![]);
    assert_eq!(c.decode_data(b"y".to_vec(), true), vec![]);
    c.state_mut().request_continue(Direction::Decode, 0);
    assert_eq!(c.poll(), vec![data("", true)]);
  }

  #[test]
  fn continue_and_dont_end_stream_adds_empty_end() {
    let (mut c, log) = chain(vec![
      Script {
        request_headers: vec![HeadersStatus::ContinueAndDontEndStream],
        ..Default::default()
      },
      Script::default(),
    ]);
    assert_eq!(
      c.decode_headers(true),
      vec![
        ChainOutput::RequestHeaders { end_stream: false },
        data("", true)
      ]
    );
    assert_eq!(
      take(&log),
      vec![
        "a:req_headers(true)",
        "b:req_headers(false)",
        "b:req_body(,true)"
      ]
    );
    // Without end_stream it is a plain continue.
    let (mut c, _) = chain(vec![Script {
      request_headers: vec![HeadersStatus::ContinueAndDontEndStream],
      ..Default::default()
    }]);
    assert_eq!(
      c.decode_headers(false),
      vec![ChainOutput::RequestHeaders { end_stream: false }]
    );
  }

  #[test]
  fn local_reply_runs_every_encoder_from_the_start() {
    let (mut c, log) = chain(vec![
      Script::default(),
      Script {
        reply_on_request_headers: Some((403, "denied")),
        request_headers: vec![HeadersStatus::StopIteration],
        ..Default::default()
      },
      Script::default(),
    ]);
    let out = c.decode_headers(true);
    assert_eq!(
      out,
      vec![
        ChainOutput::ResponseHeaders { end_stream: false },
        ChainOutput::ResponseData {
          data: b"denied".to_vec().into(),
          end_stream: true
        }
      ]
    );
    assert_eq!(
      take(&log),
      vec![
        "a:req_headers(true)",
        "b:req_headers(true)",
        "a:local_reply(403,test,false)",
        "b:local_reply(403,test,false)",
        "c:local_reply(403,test,false)",
        "c:resp_headers(false)",
        "b:resp_headers(false)",
        "a:resp_headers(false)",
        "c:resp_body(denied,true)",
        "b:resp_body(denied,true)",
        "a:resp_body(denied,true)",
      ]
    );
    let state = c.state();
    let h = state.response_headers.as_ref().unwrap();
    assert_eq!(h.get(b":status"), Some(&b"403"[..]));
    assert_eq!(h.get(b"x-reply"), Some(&b"b"[..]));
    assert_eq!(h.get(b"content-length"), Some(&b"6"[..]));
    assert_eq!(h.get(b"content-type"), Some(&b"text/plain"[..]));
    assert!(c.request_ended());
    assert!(c.response_ended());
    // Decoding is over.
    assert_eq!(c.decode_data(b"late".to_vec(), true), vec![]);
  }

  #[test]
  fn local_reply_for_head_request_is_headers_only() {
    let (mut c, _) = chain(vec![Script {
      reply_on_request_headers: Some((403, "denied")),
      ..Default::default()
    }]);
    c.set_head_request(true);
    assert_eq!(
      c.decode_headers(true),
      vec![ChainOutput::ResponseHeaders { end_stream: true }]
    );
  }

  #[test]
  fn local_reply_to_a_grpc_request_is_trailers_only() {
    let (mut c, _) = chain(vec![Script {
      reply_on_request_headers: Some((403, "denied")),
      ..Default::default()
    }]);
    c.set_grpc_request(true);
    assert_eq!(
      c.decode_headers(true),
      vec![ChainOutput::ResponseHeaders { end_stream: true }]
    );
    let h = c.state().response_headers.clone().unwrap();
    assert_eq!(h.get(b":status"), Some(&b"200"[..]));
    assert_eq!(h.get(b"grpc-status"), Some(&b"7"[..]));
    assert_eq!(h.get(b"grpc-message"), Some(&b"denied"[..]));
    assert_eq!(c.local_reply_status(), Some(403));
  }

  #[test]
  fn local_reply_reset_by_a_filter() {
    let (mut c, _) = chain(vec![
      Script {
        reply_on_request_headers: Some((403, "")),
        ..Default::default()
      },
      Script {
        local_reply: Some(LocalReplyStatus::ContinueAndResetStream),
        ..Default::default()
      },
    ]);
    assert_eq!(c.decode_headers(true), vec![ChainOutput::Reset]);
    assert!(c.is_reset());
    assert_eq!(c.encode_headers(true), vec![]);
    assert_eq!(c.poll(), vec![]);
  }

  #[test]
  fn local_reply_during_encoding_bypasses_encoders() {
    let (mut c, log) = chain(vec![
      Script::default(),
      Script {
        reply_on_response_headers: Some((500, "")),
        ..Default::default()
      },
    ]);
    c.decode_headers(true);
    take(&log);
    assert_eq!(
      c.encode_headers(false),
      vec![ChainOutput::ResponseHeaders { end_stream: true }]
    );
    assert_eq!(
      take(&log),
      vec![
        "b:resp_headers(false)",
        "a:local_reply(500,test,false)",
        "b:local_reply(500,test,false)"
      ]
    );
    // The rest of the upstream response is not sent on.
    assert_eq!(c.encode_data(b"x".to_vec(), true), vec![]);
  }

  #[test]
  fn local_reply_after_response_started_resets() {
    let (mut c, log) = chain(vec![Script::default(), Script::default()]);
    c.decode_headers(true);
    c.encode_headers(false);
    take(&log);
    c.state_mut().request_local_reply(LocalReplyRequest {
      mutations: None,
      remove_headers: Vec::new(),
      status: 502,
      headers: vec![],
      body: b"ignored".to_vec(),
      details: "late".to_string(),
      grpc_status: None,
    });
    assert_eq!(c.poll(), vec![ChainOutput::Reset]);
    assert_eq!(
      take(&log),
      vec![
        "a:local_reply(502,late,false)",
        "b:local_reply(502,late,false)"
      ]
    );
    assert!(c.is_reset());
  }

  /// `local_reply_headers` without `local_reply_config`.
  fn prepare(
    reply: &LocalReplyRequest,
    grpc: Option<bool>,
    route: impl FnOnce(&mut HeaderMap),
  ) -> HeaderMap {
    let rewrite =
      |_: &mut (), _: &mut HeaderMap, _: &mut u32, _: &mut Vec<u8>| b"text/plain".to_vec();
    local_reply_headers(reply, grpc, &mut (), |_, h| route(h), |_, _| {}, rewrite).0
  }

  #[test]
  fn local_reply_mutations_follow_the_route_s_and_the_reply_s_own_headers() {
    let reply = LocalReplyRequest {
      mutations: None,
      remove_headers: Vec::new(),
      status: 503,
      headers: vec![(b"x-own".to_vec(), b"1".to_vec())],
      body: b"body".to_vec(),
      details: String::new(),
      grpc_status: None,
    };
    // The local reply configuration rewrites the reply as the mutations left it, and a content
    // type that they set stays.
    let rewrite = |_: &mut (), h: &mut HeaderMap, _: &mut u32, _: &mut Vec<u8>| {
      assert!(h.contains(b"x-mutated"));
      b"text/plain".to_vec()
    };
    let (h, body) = local_reply_headers(
      &reply,
      None,
      &mut (),
      |_, h| h.add(b"x-route", b"1"),
      |_, h| {
        assert!(h.contains(b"x-route") && h.contains(b"x-own"));
        h.add(b"x-mutated", b"1");
        h.add(b"content-type", b"application/json");
      },
      rewrite,
    );
    assert_eq!(body, b"body");
    let expected: Vec<(String, String)> = [
      (":status", "503"),
      ("x-route", "1"),
      ("x-own", "1"),
      ("x-mutated", "1"),
      ("content-type", "application/json"),
      ("content-length", "4"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(entries(&h), expected);
  }

  #[test]
  fn local_reply_headers_follow_prepare_local_reply() {
    let mut reply = LocalReplyRequest {
      mutations: None,
      remove_headers: Vec::new(),
      status: 200,
      headers: vec![
        (b"content-length".to_vec(), b"99".to_vec()),
        (b"content-type".to_vec(), b"application/json".to_vec()),
      ],
      body: b"{}".to_vec(),
      details: String::new(),
      grpc_status: None,
    };
    let h = prepare(&reply, None, |_| {});
    assert_eq!(h.get(b"content-length"), Some(&b"2"[..]));
    assert_eq!(h.get(b"content-type"), Some(&b"application/json"[..]));
    reply.body.clear();
    let h = prepare(&reply, None, |_| {});
    assert!(!h.contains(b"content-length"));
    assert!(!h.contains(b"content-type"));
  }

  #[test]
  fn local_reply_headers_are_removed_before_the_filters_are_added() {
    let reply = LocalReplyRequest {
      mutations: None,
      remove_headers: vec![
        b":status".to_vec(),
        b"x-route".to_vec(),
        b"x-absent".to_vec(),
      ],
      status: 403,
      headers: vec![
        (b":status".to_vec(), b"401".to_vec()),
        (b"x-route".to_vec(), b"filter".to_vec()),
      ],
      body: Vec::new(),
      details: String::new(),
      grpc_status: None,
    };
    let h = prepare(&reply, None, |h| {
      h.add(b"x-route", b"route");
      h.add(b"x-kept", b"1");
    });
    let expected: Vec<(String, String)> =
      [(":status", "401"), ("x-kept", "1"), ("x-route", "filter")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(entries(&h), expected);
  }

  fn grpc_reply(status: u32, body: &[u8]) -> LocalReplyRequest {
    LocalReplyRequest {
      mutations: None,
      remove_headers: Vec::new(),
      status,
      headers: vec![],
      body: body.to_vec(),
      details: String::new(),
      grpc_status: None,
    }
  }

  fn entries(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect()
  }

  #[test]
  fn grpc_local_reply_headers_follow_prepare_local_reply() {
    let mut reply = grpc_reply(503, b"no healthy upstream");
    reply.headers = vec![(b"content-type".to_vec(), b"text/html".to_vec())];
    let h = prepare(&reply, Some(false), |h| {
      h.add(b"x-route", b"1");
      h.add(b"content-length", b"7");
    });
    assert_eq!(
      entries(&h),
      [
        (":status", "200"),
        ("x-route", "1"),
        ("content-type", "application/grpc"),
        ("grpc-status", "14"),
        ("grpc-message", "no healthy upstream"),
      ]
      .map(|(k, v)| (k.to_string(), v.to_string()))
    );
  }

  #[test]
  fn local_reply_headers_after_a_rewrite() {
    let run = |reply: &LocalReplyRequest,
               grpc,
               new_code,
               new_body: &[u8],
               header: Option<&[u8]>,
               content_type: &[u8]| {
      let rewrite = |_: &mut (), h: &mut HeaderMap, code: &mut u32, body: &mut Vec<u8>| {
        *code = new_code;
        h.set_in_place_num(b":status", new_code);
        *body = new_body.to_vec();
        if let Some(v) = header {
          h.set_in_place(b"content-type", v);
        }
        content_type.to_vec()
      };
      local_reply_headers(reply, grpc, &mut (), |_, _| {}, |_, _| {}, rewrite)
    };
    let mut reply = grpc_reply(404, b"");
    reply.headers = vec![(b"content-type".to_vec(), b"text/html".to_vec())];
    // A changed body takes the format's content type.
    let (h, body) = run(&reply, None, 410, b"{}\n", None, b"application/json");
    assert_eq!(body, b"{}\n");
    assert_eq!(h.get(b":status"), Some(&b"410"[..]));
    assert_eq!(h.get(b"content-length"), Some(&b"3"[..]));
    assert_eq!(h.get(b"content-type"), Some(&b"application/json"[..]));
    // Unless the mapper set one.
    let (h, _) = run(&reply, None, 404, b"x", Some(b"text/custom"), b"text/plain");
    assert_eq!(h.get(b"content-type"), Some(&b"text/custom"[..]));
    // An unchanged body keeps the sender's.
    let mut same = grpc_reply(404, b"x");
    same.headers = reply.headers.clone();
    let (h, _) = run(&same, None, 404, b"x", None, b"application/json");
    assert_eq!(h.get(b"content-type"), Some(&b"text/html"[..]));
    // An emptied body has neither.
    let (h, body) = run(&same, None, 404, b"", None, b"text/plain");
    assert!(body.is_empty());
    assert!(!h.contains(b"content-type") && !h.contains(b"content-length"));
    // gRPC: the status follows the new code, and JSON loses its trailing newline.
    let (h, _) = run(
      &grpc_reply(404, b""),
      Some(false),
      503,
      b"{\"a\":1}\n",
      None,
      b"application/json",
    );
    assert_eq!(h.get(b"grpc-status"), Some(&b"14"[..]));
    assert_eq!(h.get(b"grpc-message"), Some(&b"{\"a\":1}"[..]));
    let (h, _) = run(
      &grpc_reply(404, b""),
      Some(false),
      404,
      b"text\n",
      None,
      b"text/plain",
    );
    assert_eq!(h.get(b"grpc-message"), Some(&b"text%0A"[..]));
  }

  #[test]
  fn grpc_local_reply_status_sources() {
    let mut reply = grpc_reply(504, b"");
    reply.grpc_status = Some(4);
    let h = prepare(&reply, Some(false), |_| {});
    assert_eq!(h.get(b"grpc-status"), Some(&b"4"[..]));
    assert!(!h.contains(b"grpc-message"));
    // A grpc-status the sender or the route set is kept; an empty one is not.
    reply.headers = vec![(b"grpc-status".to_vec(), b"9".to_vec())];
    let h = prepare(&reply, Some(false), |_| {});
    assert_eq!(h.get(b"grpc-status"), Some(&b"9"[..]));
    reply.headers = vec![(b"grpc-status".to_vec(), b"".to_vec())];
    let h = prepare(&reply, Some(false), |_| {});
    assert_eq!(h.get(b"grpc-status"), Some(&b"4"[..]));
    reply.headers.clear();
    let h = prepare(&reply, Some(false), |h| h.add(b"grpc-status", b"3"));
    assert_eq!(h.get(b"grpc-status"), Some(&b"3"[..]));
  }

  #[test]
  fn grpc_local_reply_to_a_head_request_has_no_message() {
    let h = prepare(&grpc_reply(404, b"gone"), Some(true), |_| {});
    assert_eq!(h.get(b"grpc-status"), Some(&b"12"[..]));
    assert!(!h.contains(b"grpc-message"));
  }

  #[test]
  fn http_statuses_map_to_grpc_statuses() {
    for (http, grpc) in [
      (400, 13),
      (401, 16),
      (403, 7),
      (404, 12),
      (429, 14),
      (502, 14),
      (503, 14),
      (504, 14),
      (200, 2),
      (408, 2),
      (500, 2),
    ] {
      assert_eq!(http_to_grpc_status(http), grpc, "{http}");
    }
  }

  #[test]
  fn percent_encoding_escapes_what_a_grpc_message_cannot_carry() {
    assert_eq!(percent_encode(b""), b"");
    assert_eq!(percent_encode(b"plain text }|"), b"plain text }|");
    assert_eq!(percent_encode(b"100%"), b"100%25");
    assert_eq!(percent_encode(b"a\nb\t~"), b"a%0Ab%09%7E");
    assert_eq!(percent_encode(&[0x7f, 0xc3, 0xa9, 0x00]), b"%7F%C3%A9%00");
  }
}
