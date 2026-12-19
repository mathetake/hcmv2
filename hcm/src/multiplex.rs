//! HTTP/2 downstream connections. The codec multiplexes streams, and a [`Connection`] serves each
//! stream as it serves an HTTP/1 connection, with what is about the connection done here.

use crate::body::Body;
use crate::codec::http2::{Flood, Http2Event, Http2Server, Http2Session};
use crate::codec::stream::StreamOutput;
use crate::codec::{ServerEvent, StreamId};
use crate::connection::{
  merges,
  Action,
  ConnectOptions,
  Connection,
  ConnectionRequest,
  HandOver,
  Shared,
  UpstreamFailure,
  UpstreamId,
};
use crate::format::UpstreamHost;
use crate::id_map::IdMap;
use crate::request_headers::DownstreamConnection;
use crate::spare::Kept;
use crate::stats::Stat;
use crate::timers::Wake;
use smallvec::SmallVec;
use std::mem::MaybeUninit;
use std::sync::Arc;

/// The upstream ids and timer tokens of a stream start at its index shifted by this.
const INDEX_SHIFT: u32 = 32;

/// The prefix that starts an HTTP/2 connection, which `codec_type: AUTO` looks for.
pub const CLIENT_MAGIC_PREFIX: &[u8] = b"PRI * HTTP/2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Timer {
  Idle,
  Duration,
  Drain,
  ProactiveDrain,
  KeepaliveSend,
  KeepaliveTimeout,
  /// The stream's flush timer.
  Flush(StreamId),
}

struct Stream {
  connection: Connection,
  id: StreamId,
  /// What `refresh` last counted of the stream.
  awaiting: bool,
  active: bool,
}

/// How many allocations of ended streams a worker keeps for the streams that start next on its
/// connections, as many as a burst of them on a connection may take.
const SPARE_STREAMS: usize = 128;

/// The allocation of a stream that ended, with its buffer of actions.
type SpareStream = (Box<MaybeUninit<Stream>>, Vec<Action>);

thread_local! {
  /// The allocations of streams that ended on this worker, for those that start next.
  static SPARE_STREAMS_POOL: std::cell::RefCell<Vec<SpareStream>> =
    const { std::cell::RefCell::new(Vec::new()) };
}

/// The allocation of a stream that ended on this worker, if one is kept.
fn spare_stream() -> Option<SpareStream> {
  SPARE_STREAMS_POOL.with_borrow_mut(Vec::pop)
}

/// Keeps the allocation of a stream that ended, unless the worker keeps as many as it may.
fn keep_spare_stream(spare: SpareStream) {
  SPARE_STREAMS_POOL.with_borrow_mut(|pool| {
    if pool.capacity() == 0 {
      pool.reserve_exact(SPARE_STREAMS);
    }
    if pool.len() < SPARE_STREAMS {
      pool.push(spare);
    }
  });
}

/// The runtime key of the streams of a connection among which half that ended early close it.
pub const PREMATURE_RESET_TOTAL_STREAM_COUNT: &str = "overload.premature_reset_total_stream_count";

/// The tries a stream's connects claimed, with the shared connections they start on, or with
/// the tries whose connections they wait for.
type Claimed = SmallVec<[(UpstreamId, UpstreamId, bool); 2]>;

/// A try that waits for the connection another stream's try asked for, as the streams of Envoy's
/// pool wait for the connection it makes for the first of them.
struct Waiter {
  id: UpstreamId,
  /// The try whose connection it waits for.
  on: UpstreamId,
  /// What it would have asked for, and asks for if that try gives its connection up.
  cluster: Arc<str>,
  options: ConnectOptions,
  /// The host it was told the connection goes to, by its id.
  host: Option<u64>,
}

/// An HTTP/2 upstream connection that the connection's streams share, as Envoy's pool has its
/// streams share one. It carries the id of the stream that got it from the pool, and each stream
/// on it goes by an id of its own.
struct Hub {
  cluster: Arc<str>,
  options: ConnectOptions,
  host: Option<Arc<UpstreamHost>>,
  local: Option<std::net::SocketAddr>,
  session: Http2Session,
  users: SmallVec<[UpstreamId; 8]>,
  /// The users that read disabled the connection.
  read_disabled: Vec<UpstreamId>,
}

pub struct Http2Connection {
  shared: Arc<Shared>,
  codec: Http2Server,
  /// The streams' connections by index, boxed, as they are large, for the map to move pointers. A
  /// map that keeps its table, as a tree allocates and frees nodes while streams come and go.
  streams: IdMap<u64, Box<Stream>>,
  /// The streams by the codec's id.
  by_id: IdMap<StreamId, u64>,
  /// How many streams wait for their upstream connection, and how many are going.
  awaiting: usize,
  active: usize,
  /// How many streams ended, and how many of them early and with no response;
  /// `closed_non_internally_destroyed_requests_` and `number_premature_stream_resets_`.
  ended: u64,
  premature: u64,
  /// What the codec read is being handled, as in a dispatch of Envoy's codec.
  in_event: bool,
  /// The bytes written that `downstream_cx_tx_bytes_total` does not count yet.
  tx_held: u64,
  /// The streams whose request body pieces wait to go upstream as one chunk when the read is
  /// over.
  reading: SmallVec<[u64; 4]>,
  /// The sessions of the streams' HTTP/2 upstream connections that go back to the pool.
  parked: Vec<(UpstreamId, Http2Session)>,
  /// The shared upstream connections by their id, and the one each stream's id is on.
  numbers: [crate::stream::Numbers; 3],
  hubs: IdMap<UpstreamId, Hub>,
  user_hub: IdMap<UpstreamId, UpstreamId>,
  /// What the HTTP/2 tries that await a connection asked for, and its host once it is known.
  asked: IdMap<UpstreamId, (Arc<str>, ConnectOptions)>,
  hosts: IdMap<UpstreamId, Arc<UpstreamHost>>,
  locals: IdMap<UpstreamId, std::net::SocketAddr>,
  /// The tries that wait for a connection one of those asked for, the oldest first.
  waiting: Vec<Waiter>,
  /// Hubs whose connection has bytes to write after a stream left it.
  dirty: Vec<UpstreamId>,
  next_index: u64,
  /// The stream the codec said began, whose headers were still to come.
  begun: Option<StreamId>,
  actions: Vec<Action>,
  /// A buffer of a stream's actions that were kept, for the next stream's actions.
  spare: Vec<Action>,
  downstream: DownstreamConnection,
  buffer_limit: u32,
  /// The filter events of every stream, which wake the worker as the connection handed over set.
  events: Arc<crate::scheduler::FilterEvents>,
  began: Option<u64>,
  /// The device the user agent stats count the connection under, which its streams name.
  user_agent: Arc<crate::user_agent::UserAgent>,
  timers: Vec<(Timer, u64)>,
  next_token: u64,
  requests: u32,
  draining: bool,
  closing: bool,
  closed: bool,
  destroyed: bool,
  /// The connection has no stream, which `downstream_cx_http2_idle` counts.
  idle: bool,
  /// The codec's streams that `http2.streams_active` counts.
  counted_streams: usize,
  /// The codec is reading the client's frames, as Envoy's `dispatching_`.
  dispatching: bool,
  /// The connection's write buffer is over its high watermark.
  downstream_above: bool,
  /// `proactive_drain_`: the connection drained on its own late in a drain sequence.
  proactive_drain: bool,
  /// `go_away_sent_`: a load shed point made the connection go away.
  go_away_sent: bool,
  /// Why HCM v2 closed the connection at once, which its streams' details name.
  abort_reason: Option<&'static str>,
  /// What the client sent is being handled, of which a stream that waits for its upstream
  /// connection may hold the rest back: Envoy's codec is still dispatching it.
  in_read: bool,
  /// All the bytes written for the client.
  written: u64,
  /// The writes that the connection may not have written to its socket yet, oldest first: where
  /// each ends among all the bytes written, how many frames it is as Envoy's codec counts them,
  /// and how many of those answer the client's frames.
  unsent: std::collections::VecDeque<(u64, u64, u64)>,
  /// The frames of `unsent`, and those of them that answer the client's.
  unsent_frames: (u64, u64),
}

/// How many writes are kept for the frames that wait before the connection is asked what it wrote
/// to its socket.
const UNSENT_WRITES: usize = 32;

impl Http2Connection {
  /// The connection `handed_over` turns into, which the stats already count.
  pub fn new(shared: Arc<Shared>, handed_over: HandOver) -> Self {
    let stats = &shared.settings.stats;
    stats.inc(Stat::DownstreamCxHttp2Total);
    stats.inc(Stat::DownstreamCxHttp2Active);
    let numbers = crate::connection::numbers_of(&shared);
    let mut c = Self {
      codec: Http2Server::new(&shared.settings.http2),
      shared,
      streams: IdMap::default(),
      by_id: IdMap::default(),
      awaiting: 0,
      active: 0,
      ended: 0,
      premature: 0,
      in_event: false,
      tx_held: 0,
      reading: SmallVec::new(),
      parked: Vec::new(),
      numbers,
      hubs: IdMap::default(),
      user_hub: IdMap::default(),
      waiting: Vec::new(),
      asked: IdMap::default(),
      hosts: IdMap::default(),
      locals: IdMap::default(),
      dirty: Vec::new(),
      next_index: 1,
      begun: None,
      actions: handed_over.actions,
      spare: Vec::new(),
      downstream: handed_over.downstream,
      buffer_limit: handed_over.buffer_limit,
      events: handed_over.events,
      began: handed_over.began,
      user_agent: Default::default(),
      timers: Vec::new(),
      next_token: handed_over.next_token,
      requests: 0,
      draining: false,
      closing: false,
      closed: false,
      destroyed: false,
      idle: false,
      counted_streams: 0,
      dispatching: false,
      downstream_above: false,
      proactive_drain: false,
      go_away_sent: false,
      abort_reason: None,
      in_read: false,
      written: 0,
      unsent: Default::default(),
      unsent_frames: (0, 0),
    };
    c.set_idle(true);
    c.codec
      .refuse_streams_at(c.shared.settings.overload.reset_on_begin_headers.clone());
    if let Some(token) = handed_over.duration {
      c.timers.push((Timer::Duration, token));
    }
    if let Some(token) = handed_over.proactive_drain {
      c.timers.push((Timer::ProactiveDrain, token));
    }
    c.arm_idle();
    c.on_keepalive_response();
    c
  }

  pub fn set_waker(&mut self, waker: Arc<dyn Wake>) {
    self.events.set_waker(waker);
  }

  pub fn wants_waker(&self) -> bool {
    self.events.wants_waker()
  }

  pub fn set_buffer_limit(&mut self, limit: u32) {
    self.buffer_limit = limit;
  }

  pub fn set_downstream(&mut self, downstream: DownstreamConnection) {
    for s in self.streams.values_mut() {
      s.connection.set_downstream(downstream.clone());
    }
    self.downstream = downstream;
  }

  pub fn downstream(&self) -> &DownstreamConnection {
    &self.downstream
  }

  pub fn is_closed(&self) -> bool {
    self.closed
  }

  pub fn on_downstream_data(&mut self, data: &[u8], end_stream: bool) -> Vec<Action> {
    self.on_downstream_reads(&[data], end_stream)
  }

  /// What Envoy read at once, in the pieces it has it in.
  pub fn on_downstream_reads(&mut self, reads: &[&[u8]], end_stream: bool) -> Vec<Action> {
    let len: usize = reads.iter().map(|r| r.len()).sum();
    self
      .shared
      .settings
      .stats
      .add(Stat::DownstreamCxRxBytesTotal, len as u64);
    if !self.closed {
      self.dispatching = true;
      let last = reads.len().saturating_sub(1);
      for i in 0 ..= last {
        let read = reads.get(i).copied().unwrap_or_default();
        self.codec.dispatch(read, end_stream && i == last);
      }
      self.on_frames_received();
      self.in_read = true;
      self.pump();
      self.dispatching = false;
    }
    self.take_actions()
  }

  pub fn on_upstream_host(&mut self, id: UpstreamId, host: impl Into<Arc<UpstreamHost>>) {
    let host = host.into();
    if self.asked.contains_key(&id) {
      self.hosts.insert(id, host.clone());
    }
    if let Some(s) = self.streams.get_mut(&index_of(id)) {
      s.connection.on_upstream_host(id, host);
    }
  }

  pub fn on_upstream_local_address(&mut self, id: UpstreamId, address: std::net::SocketAddr) {
    if self.asked.contains_key(&id) {
      self.locals.insert(id, address);
    }
    if let Some(s) = self.streams.get_mut(&index_of(id)) {
      s.connection.on_upstream_local_address(id, address);
    }
  }

  pub fn on_upstream_ready(&mut self, id: UpstreamId) -> Vec<Action> {
    self.on_stream_ready(id, |c| c.on_upstream_ready(id))
  }

  pub fn on_upstream_ready_with(
    &mut self,
    id: UpstreamId,
    session: Option<Http2Session>,
  ) -> Vec<Action> {
    self.on_stream_ready(id, |c| c.on_upstream_ready_with(id, session))
  }

  /// The connection `id` of a stream is ready: if it is HTTP/2, the connection's other streams
  /// can share it from now on.
  fn on_stream_ready(
    &mut self,
    id: UpstreamId,
    f: impl FnOnce(&mut Connection) -> Vec<Action>,
  ) -> Vec<Action> {
    let index = index_of(id);
    if let Some(s) = self.streams.get_mut(&index) {
      let actions = f(&mut s.connection);
      if let Some((cluster, options)) = self.asked.remove(&id) {
        let session = s.connection.upstream_session(id);
        let host = self.hosts.remove(&id);
        let local = self.locals.remove(&id);
        if let Some(session) = session {
          self.hubs.insert(
            id,
            Hub {
              cluster,
              options,
              host,
              local,
              session,
              users: smallvec::smallvec![id],
              read_disabled: Vec::new(),
            },
          );
          self.user_hub.insert(id, id);
        }
      }
      self.settle(index, actions);
      self.admit(id);
      self.pump();
    } else {
      self.asked.remove(&id);
      self.orphaned(id);
    }
    self.take_actions()
  }

  /// The connection the try `on` asked for is ready: the tries that waited for it start on it,
  /// the oldest first, as the pending streams of Envoy's pool do, and those it has no room for
  /// get another.
  fn admit(&mut self, on: UpstreamId) {
    while let Some(i) = self.waiting.iter().position(|w| w.on == on) {
      if !self.hubs.get(&on).is_some_and(|h| h.session.can_open()) {
        break;
      }
      let waiter = self.waiting.remove(i);
      let index = index_of(waiter.id);
      self.attach(index, waiter.id, on, waiter.host);
      self.refresh(index);
    }
    self.flush_dirty();
    self.orphaned(on);
  }

  /// The tries that wait for the connection of the try `on` get none from it: the oldest asks
  /// for one itself, and the others wait for that one.
  fn orphaned(&mut self, on: UpstreamId) {
    let Some(i) = self.waiting.iter().position(|w| w.on == on) else {
      return;
    };
    let first = self.waiting.remove(i);
    for w in self.waiting.iter_mut().filter(|w| w.on == on) {
      w.on = first.id;
    }
    self
      .asked
      .insert(first.id, (first.cluster.clone(), first.options.clone()));
    self.actions.push(Action::UpstreamConnect {
      id: first.id,
      cluster: first.cluster,
      options: crate::connection::boxed_connect_options(first.options),
    });
  }

  pub fn upstream_http2(&self, id: UpstreamId) -> bool {
    self
      .streams
      .get(&index_of(id))
      .is_some_and(|s| s.connection.upstream_http2(id))
  }

  pub fn upstream_auto(&self, id: UpstreamId) -> bool {
    self
      .streams
      .get(&index_of(id))
      .is_some_and(|s| s.connection.upstream_auto(id))
  }

  pub fn settle_upstream(&mut self, id: UpstreamId, http2: bool) {
    if let Some(s) = self.streams.get_mut(&index_of(id)) {
      s.connection.settle_upstream(id, http2);
    }
  }

  pub fn take_parked(&mut self, id: UpstreamId) -> Option<Http2Session> {
    let i = self.parked.iter().position(|(p, _)| *p == id)?;
    Some(self.parked.swap_remove(i).1)
  }

  pub fn on_upstream_pending(&mut self, id: UpstreamId) -> Vec<Action> {
    self.on_stream(index_of(id), |c| c.on_upstream_pending(id))
  }

  pub fn on_upstream_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport: &str,
  ) -> Vec<Action> {
    self.asked.remove(&id);
    self.hosts.remove(&id);
    self.locals.remove(&id);
    self.run_stream(index_of(id), |c| {
      c.on_upstream_failure(id, failure, transport)
    });
    // The tries that waited for the connection fail as the first did, the oldest first, as the
    // pending streams of Envoy's pool do.
    while let Some(waiter) = self.waiting.iter().find(|w| w.on == id).map(|w| w.id) {
      self.run_stream(index_of(waiter), |c| {
        c.on_upstream_failure(waiter, failure, transport)
      });
      self.waiting.retain(|w| w.id != waiter);
    }
    self.take_actions()
  }

  /// The streams on the shared connection `hub`, those that heard of an event before.
  fn users_of(&self, hub: UpstreamId) -> SmallVec<[UpstreamId; 32]> {
    self
      .hubs
      .get(&hub)
      .map(|h| h.users.iter().copied().collect())
      .unwrap_or_default()
  }

  pub fn on_upstream_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) -> Vec<Action> {
    self.on_upstream_reads(id, &[data], end_stream)
  }

  /// What one read of the upstream connection `id` got, in the pieces Envoy has it in.
  pub fn on_upstream_reads(
    &mut self,
    id: UpstreamId,
    reads: &[&[u8]],
    end_stream: bool,
  ) -> Vec<Action> {
    if !self.hubs.contains_key(&id) {
      return self.on_stream(index_of(id), |c| c.on_upstream_reads(id, reads, end_stream));
    }
    // The first stream's codec takes the bytes in, and every stream's reads what came for it.
    let mut first = true;
    for user in self.users_of(id) {
      if !self.user_hub.contains_key(&user) {
        continue;
      }
      let (reads, end_stream) = if std::mem::take(&mut first) {
        (reads, end_stream)
      } else {
        (&[][..], false)
      };
      self.run_stream(index_of(user), |c| {
        c.on_upstream_reads(user, reads, end_stream)
      });
    }
    self.take_actions()
  }

  pub fn on_upstream_close(&mut self, id: UpstreamId) -> Vec<Action> {
    let Some(hub) = self.hubs.remove(&id) else {
      return self.on_stream(index_of(id), |c| c.on_upstream_close(id));
    };
    for user in hub.users {
      self.run_stream(index_of(user), |c| c.on_upstream_close(user));
      self.user_hub.remove(&user);
    }
    self.take_actions()
  }

  pub fn on_upstream_watermark(&mut self, id: UpstreamId, above: bool) -> Vec<Action> {
    if !self.hubs.contains_key(&id) {
      return self.on_stream(index_of(id), |c| c.on_upstream_watermark(id, above));
    }
    for user in self.users_of(id) {
      self.run_stream(index_of(user), |c| c.on_upstream_watermark(user, above));
    }
    self.take_actions()
  }

  /// `onUnderlyingConnectionAboveWriteBufferHighWatermark` and its low counterpart: every stream
  /// hears of it, and the streams that open meanwhile hear of it as they open.
  pub fn on_downstream_watermark(&mut self, above: bool) -> Vec<Action> {
    self.downstream_above = above;
    for index in self.indexes() {
      if let Some(s) = self.streams.get_mut(&index) {
        let actions = s.connection.on_downstream_watermark(above);
        self.settle(index, actions);
      }
    }
    self.pump();
    self.take_actions()
  }

  pub fn on_filter_events(&mut self) -> Vec<Action> {
    for event in self.events.take() {
      let Some(index) = self.index_of_stream(event.0) else {
        continue;
      };
      if let Some(s) = self.streams.get_mut(&index) {
        let actions = s.connection.on_filter_event(event);
        self.settle(index, actions);
      }
    }
    self.pump();
    self.take_actions()
  }

  pub fn poll(&mut self) -> Vec<Action> {
    for i in self.indexes() {
      if let Some(s) = self.streams.get_mut(&i) {
        let actions = s.connection.poll();
        self.settle(i, actions);
      }
    }
    self.pump();
    self.take_actions()
  }

  pub fn on_timer(&mut self, token: u64) -> Vec<Action> {
    let index = index_of(token);
    if index != 0 {
      return self.on_stream(index, |c| c.on_timer(token));
    }
    if let Some(i) = self.timers.iter().position(|(_, t)| *t == token) {
      let (timer, _) = self.timers.swap_remove(i);
      if !self.closed {
        match timer {
          Timer::Idle => {
            self
              .shared
              .settings
              .stats
              .inc(Stat::DownstreamCxIdleTimeout);
            self.start_drain();
          },
          Timer::Duration => {
            self
              .shared
              .settings
              .stats
              .inc(Stat::DownstreamCxMaxDurationReached);
            self.start_drain();
          },
          Timer::Drain => {
            self.closing = true;
            self.codec.go_away_now();
            if self.proactive_drain {
              self.reset_tunnels();
            }
          },
          Timer::KeepaliveSend => self.send_keepalive(),
          Timer::Flush(stream) => self.codec.flush_timeout(stream),
          Timer::KeepaliveTimeout => {
            self.shared.settings.stats.inc(Stat::Http2KeepaliveTimeout);
            self.abort("http2_ping_timeout");
          },
          Timer::ProactiveDrain => {
            self.proactive_drain = true;
            if !self.draining {
              self.shared.settings.stats.inc(Stat::DownstreamCxDrainClose);
              self.start_drain();
            } else if self.closing {
              self.shared.settings.stats.inc(Stat::DownstreamCxDrainClose);
              self.reset_tunnels();
            }
          },
        }
        self.pump();
      }
    }
    self.take_actions()
  }

  /// Envoy closed the downstream connection, `local`ly or not: the stats count how, then
  /// [`Http2Connection::on_close`].
  pub fn on_close_event(&mut self, local: bool) -> Vec<Action> {
    if !self.destroyed {
      let stats = &self.shared.settings.stats;
      stats.inc(
        if local {
          Stat::DownstreamCxDestroyLocal
        } else {
          Stat::DownstreamCxDestroyRemote
        },
      );
      if self.active_streams() > 0 {
        stats.inc(Stat::DownstreamCxDestroyRemoteActiveRq);
        stats.inc(Stat::DownstreamCxDestroyActiveRq);
        self.user_agent.on_destroy_with_active_streams(stats);
      }
    }
    self.on_close()
  }

  /// The downstream connection is gone; its streams end.
  pub fn on_close(&mut self) -> Vec<Action> {
    self.closed = true;
    // `resetAllStreams` takes the newest stream first.
    for (_, mut s) in self.clear_streams() {
      s.connection.on_downstream_connection_end();
      let actions = match self.abort_reason {
        Some(reason) => s.connection.on_local_close(reason),
        None => s.connection.on_close(),
      };
      self.parked.extend(s.connection.take_all_parked());
      self.keep(None, actions);
    }
    for (_, token) in std::mem::take(&mut self.timers) {
      self.actions.push(Action::CancelTimer(token));
    }
    self.user_hub.clear();
    for (hub, _) in std::mem::take(&mut self.hubs) {
      self.actions.push(Action::UpstreamClose(hub));
    }
    self.destroy();
    self.take_actions()
  }

  fn destroy(&mut self) {
    if std::mem::replace(&mut self.destroyed, true) {
      return;
    }
    self.set_idle(false);
    self.charge_codec();
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamCxDestroy);
    stats.dec(Stat::DownstreamCxActive);
    stats.dec(Stat::DownstreamCxHttp2Active);
    if self.downstream.ssl {
      stats.dec(Stat::DownstreamCxSslActive);
    }
    if let Some(began) = self.began {
      let nanos = self.shared.env.monotonic_nanos().saturating_sub(began);
      stats.record(Stat::DownstreamCxLengthMs, nanos / 1_000_000);
      self
        .user_agent
        .on_connection_length(stats, nanos / 1_000_000);
    }
  }

  fn on_stream(
    &mut self,
    index: u64,
    f: impl FnOnce(&mut Connection) -> Vec<Action>,
  ) -> Vec<Action> {
    self.run_stream(index, f);
    self.take_actions()
  }

  fn run_stream(&mut self, index: u64, f: impl FnOnce(&mut Connection) -> Vec<Action>) {
    if let Some(s) = self.streams.get_mut(&index) {
      let actions = f(&mut s.connection);
      self.settle(index, actions);
      self.pump();
    }
  }

  /// Drops what the codec read for a connection that closed, as Envoy's codec reads no frame more
  /// for a connection that closed while it dispatched what was read.
  fn drop_events(&mut self) {
    while self.codec.poll().is_some() {}
  }

  /// Handles the codec's events until it has none, or a stream waits for its upstream connection
  /// to begin, which Envoy's codec would have made before it decoded more.
  fn pump(&mut self) {
    while self.awaiting == 0 {
      if self.closed {
        self.drop_events();
        break;
      }
      let Some(event) = self.codec.poll() else {
        break;
      };
      self.in_event = true;
      match event {
        Http2Event::Headers {
          stream,
          headers,
          end_stream,
        } => self.start_stream(stream, headers, end_stream),
        Http2Event::Data {
          stream,
          data,
          end_stream,
          more,
        } => self.stream_event(
          stream,
          ServerEvent::Data {
            stream,
            data,
            end_stream,
            more,
          },
        ),
        Http2Event::Trailers { stream, trailers } => {
          self.stream_event(stream, ServerEvent::Trailers { stream, trailers })
        },
        Http2Event::Reset { stream, remote } => {
          if let Some(i) = self.index_of_stream(stream) {
            if let Some(s) = self.streams.get_mut(&i) {
              let actions = s.connection.on_stream_reset(remote);
              self.settle(i, actions);
            }
          }
        },
        Http2Event::Begin { stream } => {
          self.begun = Some(stream);
          self.begin_stream(stream);
          self.stream_begins(stream);
        },
        Http2Event::Details {
          stream,
          new,
          details,
        } => {
          if new {
            self.begin_stream(stream);
            self.stream_begins(stream);
          }
          if let Some(details) = details {
            if let Some(s) = self
              .index_of_stream(stream)
              .and_then(|i| self.streams.get_mut(&i))
            {
              s.connection.set_codec_details(details);
            }
          }
        },
        Http2Event::Unreadable { details } => {
          self
            .shared
            .settings
            .stats
            .inc(Stat::DownstreamCxProtocolError);
          self.codec_error(details);
        },
        Http2Event::Invalid { stream } => {
          self
            .shared
            .settings
            .stats
            .inc(Stat::DownstreamCxProtocolError);
          // `Http2ResponseCodeDetails::errorDetails`, which `onInvalidFrame` gives the stream of
          // the frame.
          if let Some(s) = stream
            .and_then(|stream| self.index_of_stream(stream))
            .and_then(|i| self.streams.get_mut(&i))
          {
            s.connection
              .set_codec_details("http2.unknown.nghttp2.error");
          }
          self.codec_error("codec_error:The_user_callback_function_failed");
        },
        Http2Event::Error { protocol: true } => {
          self
            .shared
            .settings
            .stats
            .inc(Stat::DownstreamCxProtocolError);
          // What Envoy's codec says of a frame its callbacks refuse.
          self.codec_error("codec_error:The_user_callback_function_failed");
        },
        Http2Event::Error { protocol: false } => self.close(false),
        // A flood is no `downstream_cx_protocol_error` to Envoy's connection manager.
        Http2Event::Flood { flood, stream } => {
          if let Some(s) = stream
            .filter(|_| flood == Flood::EmptyFrames)
            .and_then(|stream| self.index_of_stream(stream))
            .and_then(|i| self.streams.get_mut(&i))
          {
            s.connection
              .set_codec_details("http2.inbound_empty_frames_flood");
          }
          self.codec_error(flood.details());
        },
      }
      self.in_event = false;
    }
    let mut reading = std::mem::take(&mut self.reading);
    for &index in &reading {
      if let Some(s) = self.streams.get_mut(&index) {
        let actions = s.connection.end_read();
        self.settle(index, actions);
      }
    }
    if self.reading.is_empty() {
      reading.clear();
      self.reading = reading;
    }
    // A codec that closed with events still to handle, behind a stream that waits for its
    // upstream connection, closes the connection once they are handled.
    if !self.closed && self.codec.is_closed() && self.awaiting == 0 {
      self.close(true);
    }
    if !self.closed && self.closing && self.active_streams() == 0 {
      self.close(true);
    }
    self.flush();
    // Envoy's codec checks what waits to be written once it has written what dispatching the
    // client's frames led to, and whenever it writes otherwise.
    if self.awaiting == 0 {
      let in_read = std::mem::take(&mut self.in_read);
      self.check_unsent(in_read);
    }
  }

  fn start_stream(&mut self, id: StreamId, headers: crate::headers::HeaderMap, end_stream: bool) {
    // The stream began before its headers were all in, or begins with them.
    if self.begun.take() != Some(id) {
      self.begin_stream(id);
    }
    self.stream_event(
      id,
      ServerEvent::Headers {
        stream: id,
        headers,
        end_stream,
      },
    );
  }

  /// The stream `id` began with none of its headers in hand: its timers start, and it counts.
  fn stream_begins(&mut self, id: StreamId) {
    let Some(index) = self.index_of_stream(id) else {
      return;
    };
    if let Some(s) = self.streams.get_mut(&index) {
      let actions = s.connection.on_stream_begin();
      self.settle(index, actions);
    }
  }

  /// `newStream`: the connection manager has the stream `id`, which Envoy's has from the first
  /// frame of its headers.
  fn begin_stream(&mut self, id: StreamId) {
    let index = self.next_index;
    self.next_index += 1;
    let (spare, actions) = spare_stream().unzip();
    // The stream is large: it is built as it goes in its box, and set up there.
    let stream = Stream {
      connection: Connection::multiplexed(
        self.shared.clone(),
        self.numbers.clone(),
        index << INDEX_SHIFT,
        self.began,
        self.events.clone(),
      ),
      id,
      awaiting: false,
      active: false,
    };
    let mut stream = match spare {
      Some(spare) => Box::write(spare, stream),
      None => Box::new(stream),
    };
    let connection = &mut stream.connection;
    connection.set_downstream(self.downstream.clone());
    // An HTTP/2 stream's buffer limit is its initial window, as that of Envoy's codec is, and not
    // the connection's.
    connection.set_buffer_limit(self.shared.settings.http2.initial_stream_window_size);
    connection.set_downstream_above(self.downstream_above);
    connection.set_user_agent(self.user_agent.clone());
    if self.draining {
      connection.set_connection_draining();
    }
    match actions.filter(|a| a.capacity() > 0) {
      Some(actions) => connection.recycle_actions(actions),
      None => connection.recycle_actions(std::mem::take(&mut self.spare)),
    }
    self.by_id.insert(id, index);
    self.streams.insert(index, stream);
    self.set_idle(false);
    self.disarm(Timer::Idle);
    self.requests += 1;
    let max = self.shared.settings.max_requests_per_connection;
    if max > 0 && self.requests >= max {
      self
        .shared
        .settings
        .stats
        .inc(Stat::DownstreamCxMaxRequestsReached);
      self.start_drain();
    }
  }

  fn stream_event(&mut self, id: StreamId, event: ServerEvent) {
    let Some(index) = self.index_of_stream(id) else {
      return;
    };
    if let Some(s) = self.streams.get_mut(&index) {
      let actions = s.connection.on_stream_event(event);
      if s.connection.holds_chunk() && !self.reading.contains(&index) {
        self.reading.push(index);
      }
      self.settle(index, actions);
    }
  }

  fn index_of_stream(&self, id: StreamId) -> Option<u64> {
    let index = *self.by_id.get(&id)?;
    let s = self.streams.get(&index)?;
    (!s.connection.is_closed()).then_some(index)
  }

  /// Counts what the stream at `index` is now.
  fn refresh(&mut self, index: u64) {
    let Some(s) = self.streams.get_mut(&index) else {
      return;
    };
    let awaiting = s.connection.is_awaiting_connect();
    let active = s.connection.has_stream();
    if awaiting != s.awaiting {
      s.awaiting = awaiting;
      if awaiting {
        self.awaiting += 1;
      } else {
        self.awaiting -= 1;
      }
    }
    if active != s.active {
      s.active = active;
      if active {
        self.active += 1;
      } else {
        self.active -= 1;
      }
    }
  }

  fn remove_stream(&mut self, index: u64) {
    if let Some(mut s) = self.streams.remove(&index) {
      self.awaiting -= usize::from(s.awaiting);
      self.active -= usize::from(s.active);
      self.ended += 1;
      self.premature += u64::from(s.connection.take_premature_end());
      if self.by_id.get(&s.id) == Some(&index) {
        self.by_id.remove(&s.id);
      }
      // A stream's idle timer stays armed past its end, as an HTTP/1 connection's next stream
      // takes it over.
      for token in s.connection.take_timers() {
        self.actions.push(Action::CancelTimer(token));
      }
      let actions = s.connection.take_action_buffer();
      keep_spare_stream((crate::spare::emptied(s), actions));
    }
    self.set_idle(self.streams.is_empty() && !self.destroyed);
  }

  /// Counts the connection in `downstream_cx_http2_idle` while it has no stream, as the HCM does
  /// from its codec's start until its end.
  fn set_idle(&mut self, idle: bool) {
    if std::mem::replace(&mut self.idle, idle) != idle {
      let stats = &self.shared.settings.stats;
      if idle {
        stats.inc(Stat::DownstreamCxHttp2Idle);
      } else {
        stats.dec(Stat::DownstreamCxHttp2Idle);
      }
    }
  }

  /// The streams, which the connection forgets, the newest first.
  fn clear_streams(&mut self) -> Vec<(u64, Box<Stream>)> {
    self.by_id.clear();
    self.waiting.clear();
    self.awaiting = 0;
    self.active = 0;
    let mut streams: Vec<_> = self.streams.drain().collect();
    streams.sort_unstable_by_key(|s| std::cmp::Reverse(s.0));
    self.set_idle(!self.destroyed);
    streams
  }

  /// The indexes of the streams, the oldest first.
  fn indexes(&self) -> SmallVec<[u64; 16]> {
    let mut indexes: SmallVec<[u64; 16]> = self.streams.keys().copied().collect();
    indexes.sort_unstable();
    indexes
  }

  /// Takes what the stream at `index` did: its response goes to the codec, and a stream that
  /// closed is reset.
  fn settle(&mut self, index: u64, actions: Vec<Action>) {
    self.settle_stream(index, actions);
    self.refresh(index);
    self.flush_dirty();
  }

  /// Writes what the shared connections have after streams left them: the resets of the streams.
  fn flush_dirty(&mut self) {
    let mut dirty = std::mem::take(&mut self.dirty);
    for hub in dirty.drain(..) {
      if let Some(h) = self.hubs.get(&hub) {
        let bytes = h.session.flush();
        if !bytes.is_empty() {
          self.actions.push(Action::Upstream { id: hub, bytes });
        }
      }
    }
    if self.dirty.is_empty() {
      self.dirty = dirty;
    }
  }

  /// Takes the connects of HTTP/2 tries that a shared connection can serve out of `actions`, and
  /// remembers what the others ask for, to share the connection they get. A try whose connection
  /// negotiates its HTTP version shares one that negotiated HTTP/2, but waits for none being made,
  /// which may negotiate HTTP/1.1.
  fn claim(&mut self, index: u64, actions: Vec<Action>, claimed: &mut Claimed) -> Vec<Action> {
    let stream = self.streams.get(&index);
    let shares = |id: &UpstreamId, options: &ConnectOptions| {
      options.shareable()
        && stream.is_some_and(|s| s.connection.try_http2(*id) || s.connection.try_auto(*id))
    };
    if !actions
      .iter()
      .any(|a| matches!(a, Action::UpstreamConnect { id, options, .. } if shares(id, options)))
    {
      return actions;
    }
    let mut actions = actions;
    actions.retain_mut(|a| {
      let Action::UpstreamConnect {
        id,
        cluster,
        options,
      } = a
      else {
        return true;
      };
      let Some(s) = self.streams.get(&index) else {
        return true;
      };
      let auto = s.connection.try_auto(*id);
      if !options.shareable() || !(auto || s.connection.try_http2(*id)) {
        return true;
      }
      // The connections that can take a stream, and the tries whose connections are still being
      // made, which a stream waits for as it does in Envoy's pool.
      let host_of = |host: Option<&Arc<UpstreamHost>>| host.map_or(0, |h| h.id);
      let open: SmallVec<[(UpstreamId, usize, u64, bool); 4]> = self
        .hubs
        .iter()
        .filter(|(hub, h)| {
          h.cluster == *cluster
            && h.options == **options
            && h.session.can_open()
            && !crate::downstream::upstream_is_draining(**hub)
        })
        .map(|(hub, h)| (*hub, h.users.len(), host_of(h.host.as_ref()), true))
        .chain(
          self
            .asked
            .iter()
            .filter(|(asker, (c, o))| !auto && *asker != id && c == cluster && *o == **options)
            .map(|(asker, _)| (*asker, 0, host_of(self.hosts.get(asker)), false)),
        )
        .collect();
      if !open.is_empty() {
        // The router picks a host for each request; the stream shares a connection to it.
        let hosts: SmallVec<[u64; 4]> = open.iter().map(|o| o.2).collect();
        let picked = match crate::downstream::cluster_choose_host(cluster, options, &hosts) {
          None => Ok(None),
          Some(Ok(host)) => Ok(Some(host)),
          Some(Err(address)) => Err(address),
        };
        match picked {
          Ok(host) => {
            let to = |ready: bool| {
              open
                .iter()
                .filter(move |o| o.3 == ready && host.is_none_or(|h| o.2 == h))
            };
            if let Some(hub) = to(true).min_by_key(|o| o.1).map(|o| o.0) {
              claimed.push((*id, hub, true));
              return false;
            }
            // The oldest of the tries a connection is being made for.
            if let Some(on) = to(false).map(|o| o.0).min() {
              self.waiting.push(Waiter {
                id: *id,
                on,
                cluster: cluster.clone(),
                options: (**options).clone(),
                host: None,
              });
              claimed.push((*id, on, false));
              return false;
            }
          },
          Err(address) => {
            // A host no shared connection goes to: a connection of its own to that host.
            self
              .asked
              .insert(*id, (cluster.clone(), (**options).clone()));
            options.override_host = Some((address, true));
            return true;
          },
        }
      }
      self
        .asked
        .insert(*id, (cluster.clone(), (**options).clone()));
      true
    });
    actions
  }

  /// The stream `id` starts on the shared connection `hub`, as on a pooled connection that is
  /// ready at once.
  fn attach(&mut self, index: u64, id: UpstreamId, hub: UpstreamId, told: Option<u64>) {
    if !self.streams.contains_key(&index) {
      return;
    }
    let Some(h) = self.hubs.get_mut(&hub) else {
      return;
    };
    h.users.push(id);
    let (session, host, local) = (h.session.clone(), h.host.clone(), h.local);
    self.user_hub.insert(id, hub);
    let Some(s) = self.streams.get_mut(&index) else {
      return;
    };
    if let Some(host) = host.filter(|h| told != Some(h.id)) {
      s.connection.on_upstream_host_of(id, host, hub);
    }
    if let Some(local) = local {
      s.connection.on_upstream_local_address(id, local);
    }
    // A try whose connection negotiates its HTTP version goes over HTTP/2 on a shared connection.
    if s.connection.try_auto(id) {
      s.connection.settle_upstream(id, true);
    }
    let actions = s.connection.on_upstream_joined(id, session);
    self.settle_stream(index, actions);
  }

  /// The try `id` of the stream at `index` waits for the connection the try `on` asked for, as
  /// a stream that is pending in the pool that makes it.
  fn pend(&mut self, index: u64, id: UpstreamId, on: UpstreamId) {
    let host = self.hosts.get(&on).cloned();
    let Some(w) = self.waiting.iter_mut().find(|w| w.id == id) else {
      return;
    };
    w.host = host.as_ref().map(|h| h.id);
    let Some(s) = self.streams.get_mut(&index) else {
      return;
    };
    if let Some(host) = host {
      s.connection.on_upstream_host_of(id, host, on);
    }
    let actions = s.connection.on_upstream_pending(id);
    self.settle_stream(index, actions);
  }

  /// What a stream did with its upstream connection `id`, when the connection is shared: the
  /// actions go to the connection's id, and a stream that leaves it leaves the connection to the
  /// others.
  fn push_action(&mut self, a: Action) {
    let id = match &a {
      Action::Upstream { id, .. }
      | Action::UpstreamHalfClose(id)
      | Action::UpstreamRelease(id)
      | Action::UpstreamPark(id)
      | Action::UpstreamClose(id)
      | Action::UpstreamReadDisable { id, .. }
      | Action::Outlier { id, .. }
      | Action::HostUnhealthy(id) => *id,
      _ => return self.actions.push(a),
    };
    let Some(&hub) = self.user_hub.get(&id) else {
      // A try that waits for another's connection has none of its own: what it tells of the
      // host is told of that connection, and there is nothing to close.
      let on = self.waiting.iter().find(|w| w.id == id).map(|w| w.on);
      return match (a, on) {
        (Action::UpstreamClose(_), Some(_)) => self.waiting.retain(|w| w.id != id),
        (Action::Outlier { result, status, .. }, Some(on)) => self.actions.push(Action::Outlier {
          id: on,
          result,
          status,
        }),
        (Action::HostUnhealthy(_), Some(on)) => self.actions.push(Action::HostUnhealthy(on)),
        (a @ Action::UpstreamClose(_), None) => {
          let asked = self.asked.remove(&id).is_some();
          self.hosts.remove(&id);
          self.locals.remove(&id);
          self.actions.push(a);
          if asked {
            self.orphaned(id);
          }
        },
        (a, _) => self.actions.push(a),
      };
    };
    match a {
      Action::Upstream { bytes, .. } => self.actions.push(Action::Upstream { id: hub, bytes }),
      Action::UpstreamHalfClose(_) => self.actions.push(Action::UpstreamHalfClose(hub)),
      Action::Outlier { result, status, .. } => self.actions.push(Action::Outlier {
        id: hub,
        result,
        status,
      }),
      Action::HostUnhealthy(_) => self.actions.push(Action::HostUnhealthy(hub)),
      Action::UpstreamReadDisable { disable, .. } => {
        let Some(h) = self.hubs.get_mut(&hub) else {
          return;
        };
        let before = !h.read_disabled.is_empty();
        h.read_disabled.retain(|u| *u != id);
        if disable {
          h.read_disabled.push(id);
        }
        let after = !h.read_disabled.is_empty();
        if before != after {
          self.actions.push(Action::UpstreamReadDisable {
            id: hub,
            disable: after,
          });
        }
      },
      Action::UpstreamPark(_) => self.leave(id, hub, true),
      _ => self.leave(id, hub, false),
    }
  }

  /// The stream `id` is done with the shared connection `hub`, which goes back to the pool with
  /// its session if the stream `park`s it and it was the last, and closes otherwise.
  fn leave(&mut self, id: UpstreamId, hub: UpstreamId, park: bool) {
    self.user_hub.remove(&id);
    let session = self
      .parked
      .iter()
      .position(|(p, _)| *p == id)
      .map(|i| self.parked.swap_remove(i).1);
    let Some(h) = self.hubs.get_mut(&hub) else {
      return;
    };
    h.users.retain(|u| *u != id);
    let was_disabled = !h.read_disabled.is_empty();
    h.read_disabled.retain(|u| *u != id);
    if h.users.is_empty() {
      self.hubs.remove(&hub);
      match session {
        Some(session) if park => {
          self.parked.push((hub, session));
          self.actions.push(Action::UpstreamPark(hub));
        },
        _ => self.actions.push(Action::UpstreamClose(hub)),
      }
      return;
    }
    if was_disabled && h.read_disabled.is_empty() {
      self.actions.push(Action::UpstreamReadDisable {
        id: hub,
        disable: false,
      });
    }
    if !self.dirty.contains(&hub) {
      self.dirty.push(hub);
    }
  }

  fn settle_stream(&mut self, index: u64, actions: Vec<Action>) {
    // The stream can end before its parked sessions go to the pool.
    if let Some(s) = self.streams.get_mut(&index) {
      self.parked.extend(s.connection.take_all_parked());
    }
    let Some(id) = self.streams.get(&index).map(|s| s.id) else {
      self.keep(None, actions);
      return;
    };
    let mut claimed = Claimed::new();
    let actions = self.claim(index, actions, &mut claimed);
    let closed = self.keep(Some(id), actions);
    let Some(s) = self.streams.get_mut(&index) else {
      return;
    };
    s.connection
      .recycle_actions(std::mem::take(&mut self.spare));
    self
      .codec
      .set_flush_timeout(id, s.connection.flush_timeout_ms());
    let mut watermarked = Vec::new();
    // Most settles have nothing to send, and the outputs are large to move.
    if s.connection.has_stream_output() {
      let (outputs, ended) = s.connection.take_stream_output();
      for (i, output) in outputs.into_iter().enumerate() {
        match output {
          StreamOutput::Informational(h) => self.codec.encode_informational(id, &h),
          StreamOutput::Headers {
            headers,
            end_stream,
          } => self.codec.encode_headers(id, &headers, end_stream),
          StreamOutput::Data { data, end_stream } => {
            self.codec.encode_data_owned(id, data, end_stream)
          },
          StreamOutput::Trailers(t) => self.codec.encode_trailers(id, &t),
        }
        // Envoy's codec raises the watermark as it takes the output, which the tries that ended
        // only after it was queued still hear of.
        for (_, above) in self.codec.take_watermarks() {
          if let Some(s) = self.streams.get_mut(&index) {
            watermarked.extend(s.connection.on_send_watermark(above, &ended, i));
          }
        }
      }
    }
    if !watermarked.is_empty() {
      self.keep(Some(id), watermarked);
    }
    let Some(s) = self.streams.get_mut(&index) else {
      return;
    };
    let request = s.connection.take_connection_request();
    if closed {
      let code = self
        .streams
        .get(&index)
        .map(|s| s.connection.reset_code())
        .unwrap_or_default();
      self.codec.reset_with(id, code);
      if let Some(s) = self.streams.get_mut(&index) {
        let actions = s.connection.on_close();
        self.parked.extend(s.connection.take_all_parked());
        self.keep(None, actions);
      }
    }
    if self
      .streams
      .get(&index)
      .is_some_and(|s| s.connection.is_done())
    {
      self.remove_stream(index);
    }
    match request {
      Some(ConnectionRequest::Drain) => self.start_drain(),
      Some(ConnectionRequest::Close) => self.close(true),
      None => {},
    }
    self.check_premature_resets();
    // The connection is idle once it has no stream, and the stream may have begun or ended
    // with what it just did.
    self.refresh(index);
    if !self.closed && self.active_streams() == 0 {
      self.arm_idle();
    }
    for (stream, to, ready) in claimed {
      if ready {
        self.attach(index, stream, to, None);
      } else {
        self.pend(index, stream, to);
      }
    }
  }

  /// Keeps what a stream's connection did, except what is the codec's to do, which a read disable
  /// of the codec's `stream` is. Returns whether the stream's connection closed.
  fn keep(&mut self, stream: Option<StreamId>, mut actions: Vec<Action>) -> bool {
    let mut closed = false;
    for a in actions.drain(..) {
      match a {
        Action::Downstream(_) => {},
        Action::Close { .. } => closed = true,
        Action::DownstreamReadDisable(disable) => {
          if let Some(stream) = stream {
            self.codec.read_disable(stream, disable);
          }
        },
        a => self.push_action(a),
      }
    }
    if actions.capacity() > self.spare.capacity() {
      self.spare = actions;
    }
    closed
  }

  fn active_streams(&self) -> usize {
    self.active
  }

  /// `startDrainSequence`: a graceful `GOAWAY`, and the connection closes once its streams are
  /// over after the drain timeout.
  fn start_drain(&mut self) {
    if std::mem::replace(&mut self.draining, true) || self.closed {
      return;
    }
    for s in self.streams.values_mut() {
      s.connection.set_connection_draining();
    }
    self.codec.shutdown_notice();
    let t = self.shared.settings.timeouts;
    let ms = match t.drain_jitter_ms {
      0 => t.drain_ms,
      max => t.drain_ms + self.shared.env.random() % max,
    };
    self.arm(Timer::Drain, ms);
  }

  /// `onDrain`: the connection drains on its own after `ms`.
  pub fn on_drain(&mut self, ms: u64) -> Vec<Action> {
    if !self.closed {
      self.arm(Timer::ProactiveDrain, ms);
    }
    self.take_actions()
  }

  /// `sendGoAwayAndClose(graceful)` at `http2_server_go_away_on_dispatch`: the connection
  /// drains, unless it went away before.
  pub fn go_away_on_dispatch(&mut self) {
    if !std::mem::replace(&mut self.go_away_sent, true) {
      self.start_drain();
    }
  }

  /// `http2_server_go_away_and_close_on_dispatch`: `sendGoAwayAndClose`, then
  /// `handleCodecOverloadError`, without dispatching `data`.
  pub fn go_away_and_close(&mut self, data: &[u8]) -> Vec<Action> {
    self
      .shared
      .settings
      .stats
      .add(Stat::DownstreamCxRxBytesTotal, data.len() as u64);
    if !self.closed {
      let went_away = std::mem::replace(&mut self.go_away_sent, true);
      if !went_away {
        self.codec.shutdown_notice();
        self.codec.go_away_now();
      }
      for s in self.streams.values_mut() {
        s.connection.reset_going_away(went_away);
      }
      self.close(true);
    }
    self.take_actions()
  }

  /// `resetTunnelingStreams`: the upgraded and `CONNECT` streams, which a `GOAWAY` does not end,
  /// are reset, the newest first.
  fn reset_tunnels(&mut self) {
    let mut tunnels: SmallVec<[u64; 8]> = self
      .streams
      .iter()
      .filter(|(_, s)| s.connection.is_tunneling())
      .map(|(i, _)| *i)
      .collect();
    tunnels.sort_unstable_by(|a, b| b.cmp(a));
    for index in tunnels {
      if let Some(s) = self.streams.get_mut(&index) {
        let actions = s.connection.reset_tunnel();
        self.settle(index, actions);
      }
    }
  }

  /// `onKeepaliveResponse`: the next `PING` is due after the interval and its jitter, and the last
  /// one is answered.
  fn on_keepalive_response(&mut self) {
    let Some(k) = self.shared.settings.http2.keepalive else {
      return;
    };
    self.disarm(Timer::KeepaliveTimeout);
    if k.interval_ms > 0 {
      let jitter = match k.jitter_ms {
        0 => 0,
        j => self.shared.env.random() % j,
      };
      self.arm(Timer::KeepaliveSend, k.interval_ms + jitter);
    }
  }

  /// `sendKeepalive`, unless a `PING` awaits its ack: a `PING` with the time, which must be
  /// answered, or any other frame come, before the timeout.
  fn send_keepalive(&mut self) {
    let Some(k) = self.shared.settings.http2.keepalive else {
      return;
    };
    if self.armed(Timer::KeepaliveTimeout) {
      return;
    }
    self.codec.ping(self.shared.env.now_millis());
    self.arm(Timer::KeepaliveTimeout, k.timeout_ms);
  }

  /// A `PING` ack answers the keepalive; any other frame extends its wait, as it may come behind
  /// them.
  fn on_frames_received(&mut self) {
    let Some(k) = self.shared.settings.http2.keepalive else {
      return;
    };
    match self.codec.take_received() {
      (_, true) => self.on_keepalive_response(),
      (true, false) if self.armed(Timer::KeepaliveTimeout) => {
        self.arm(Timer::KeepaliveTimeout, k.timeout_ms)
      },
      _ => {},
    }
  }

  fn armed(&self, timer: Timer) -> bool {
    self.timers.iter().any(|(t, _)| *t == timer)
  }

  /// Closes the downstream connection at once for `reason`; its streams end when Envoy reports the
  /// close, as for a remote close.
  fn abort(&mut self, reason: &'static str) {
    if std::mem::replace(&mut self.closed, true) {
      return;
    }
    self.abort_reason = Some(reason);
    let _ = self.codec.take_pieces();
    self.charge_codec();
    self.actions.push(Action::Abort { reason });
    for (_, token) in std::mem::take(&mut self.timers) {
      self.actions.push(Action::CancelTimer(token));
    }
  }

  /// `maybeDrainDueToPrematureResets`: a connection of whose streams too many ended early and
  /// with no response, as those a client resets as soon as it opens them do, is closed at once.
  /// Half the streams is too many, among a number of streams that the runtime gives, and so is
  /// half that number before as many ended.
  fn check_premature_resets(&mut self) {
    if self.closed || self.premature == 0 {
      return;
    }
    let limit = crate::runtime::integer(PREMATURE_RESET_TOTAL_STREAM_COUNT, 500);
    if self.premature * 2 < limit.max(self.ended) {
      return;
    }
    self.closed = true;
    let stats = &self.shared.settings.stats;
    stats.inc(Stat::DownstreamRqTooManyPrematureResets);
    // Envoy's codec finds the connection closed after the frame that ended the stream, "Connection
    // was closed while dispatching frames", which is a protocol error to its connection manager.
    if self.in_event {
      stats.inc(Stat::DownstreamCxProtocolError);
    }
    if self.active_streams() > 0 {
      stats.inc(Stat::DownstreamCxDestroyLocalActiveRq);
      stats.inc(Stat::DownstreamCxDestroyActiveRq);
    }
    const DETAILS: &str = "too_many_premature_resets";
    for (_, mut s) in self.clear_streams() {
      let actions = s.connection.on_connection_termination(None, DETAILS);
      self.parked.extend(s.connection.take_all_parked());
      self.keep(None, actions);
    }
    // Envoy resets the connection with what it was to write, which it wrote nothing of yet.
    let _ = self.codec.take_pieces();
    self.tx_held = 0;
    self.charge_codec();
    self.actions.push(Action::Abort { reason: DETAILS });
    for (_, token) in std::mem::take(&mut self.timers) {
      self.actions.push(Action::CancelTimer(token));
    }
  }

  /// Keeps the frames of a write of `len` bytes as waiting for the connection to write them to
  /// its socket.
  fn note_unsent(&mut self, len: u64) {
    self.written += len;
    let (frames, control) = self.codec.take_frames();
    if frames == 0 {
      if let Some(last) = self.unsent.back_mut() {
        last.0 = self.written;
      }
      return;
    }
    self.unsent.push_back((self.written, frames, control));
    self.unsent_frames.0 += frames;
    self.unsent_frames.1 += control;
  }

  /// `ProtocolConstraints::checkOutboundFrameLimits`: a client that does not read what it asks
  /// for has the connection hold it, so a connection that holds more than `max_outbound_frames`
  /// frames for its socket, or more than `max_outbound_control_frames` answers to the client's
  /// frames, is over. Envoy's codec counts each frame until the connection has written it; here
  /// the frames of a write count until the connection has written all of it.
  ///
  /// What handling the client's frames led to is a codec error, after which the connection
  /// closes once it has written what it holds. Anything else, such as a response's data from
  /// upstream, has Envoy's codec close the connection at once, and its streams end as with any
  /// close of the connection that Envoy made.
  fn check_unsent(&mut self, in_read: bool) {
    let h2 = &self.shared.settings.http2;
    let max = (
      u64::from(h2.max_outbound_frames),
      u64::from(h2.max_outbound_control_frames),
    );
    let over = |frames: (u64, u64)| frames.0 > max.0 || frames.1 > max.1;
    if self.closed || (!over(self.unsent_frames) && self.unsent.len() < UNSENT_WRITES) {
      return;
    }
    // What the connection has written to its socket does not wait, which is all of it where the
    // connection does not tell what it holds.
    let sent = crate::downstream::with_connection(|c| c.sent()).flatten();
    while let Some(&(end, frames, control)) = self.unsent.front() {
      if sent.is_some_and(|sent| end > sent) {
        break;
      }
      self.unsent.pop_front();
      self.unsent_frames.0 -= frames;
      self.unsent_frames.1 -= control;
    }
    self
      .codec
      .set_frame_room(max.0.saturating_sub(self.unsent_frames.0));
    let flooded = self.codec.take_flooded();
    if !over(self.unsent_frames) {
      return;
    }
    let (flood, stat) = if self.unsent_frames.0 > max.0 {
      (Flood::OutboundFrames, Stat::Http2OutboundFlood)
    } else {
      (
        Flood::OutboundControlFrames,
        Stat::Http2OutboundControlFlood,
      )
    };
    self.shared.settings.stats.inc(stat);
    // The streams whose `DATA` frames were written past the limit have the codec's details.
    for stream in flooded {
      if let Some(s) = self
        .index_of_stream(stream)
        .and_then(|i| self.streams.get_mut(&i))
      {
        s.connection
          .set_codec_details("http2.outbound_frames_flood");
      }
    }
    if in_read {
      self.codec_error(flood.details());
    } else {
      self.abort("http2_connection_protocol_violation");
    }
  }

  /// Closes the downstream connection, ending its streams.
  fn close(&mut self, delayed: bool) {
    if std::mem::replace(&mut self.closed, true) {
      return;
    }
    self.flush();
    self.actions.push(Action::Close { delayed });
    for (_, mut s) in self.clear_streams() {
      let actions = s.connection.on_connection_close();
      self.parked.extend(s.connection.take_all_parked());
      self.keep(None, actions);
    }
    for (_, token) in std::mem::take(&mut self.timers) {
      self.actions.push(Action::CancelTimer(token));
    }
  }

  /// `handleCodecError`: the connection closes once what is written is flushed, and its streams
  /// end, the newest first, with a protocol error for their flag and `details` for what the
  /// codec gave none of its own.
  fn codec_error(&mut self, details: &'static str) {
    if std::mem::replace(&mut self.closed, true) {
      return;
    }
    self.flush();
    if self.active_streams() > 0 {
      let stats = &self.shared.settings.stats;
      stats.inc(Stat::DownstreamCxDestroyLocalActiveRq);
      stats.inc(Stat::DownstreamCxDestroyActiveRq);
    }
    for (_, mut s) in self.clear_streams() {
      let actions = s.connection.on_codec_error(details);
      self.parked.extend(s.connection.take_all_parked());
      self.keep(None, actions);
    }
    self.actions.push(Action::Close { delayed: true });
    for (_, token) in std::mem::take(&mut self.timers) {
      self.actions.push(Action::CancelTimer(token));
    }
  }

  /// Writes what the codec has for the client, then tells the streams whose response ended what
  /// became of their end.
  fn flush(&mut self) {
    let pieces = self.codec.take_pieces();
    self.charge_codec();
    let (start, stop) = self.codec.take_flush_timers();
    for (stream, ms) in start {
      self.arm(Timer::Flush(stream), ms);
    }
    for stream in stop {
      self.disarm(Timer::Flush(stream));
    }
    let len = pieces.iter().map(|p| p.len() as u64).sum::<u64>();
    self.note_unsent(len);
    // Envoy's codec writes what it has once it has dispatched all that was read, of which a
    // stream that waits for its upstream connection holds the rest back here: what is written
    // meanwhile counts once the rest is handled, and never if the connection is reset first.
    self.tx_held += len;
    if self.tx_held > 0 && (self.awaiting == 0 || self.closed) {
      let written = std::mem::take(&mut self.tx_held);
      self
        .shared
        .settings
        .stats
        .add(Stat::DownstreamCxTxBytesTotal, written);
    }
    // The frames go into the write before them when they are small, the bodies as they are.
    for piece in pieces {
      if let (Some(Action::Downstream(Body::Owned(b))), Body::Owned(p)) =
        (self.actions.last_mut(), &piece)
      {
        if merges(b, b.capacity(), p) {
          b.extend_from_slice(p);
          continue;
        }
      }
      self.actions.push(Action::Downstream(piece));
    }
    let watermarks = self.codec.take_watermarks();
    let ends = self.codec.take_stream_ends();
    if watermarks.is_empty() && ends.is_empty() {
      return;
    }
    for (stream, above) in watermarks {
      if let Some(i) = self.index_of_stream(stream) {
        if let Some(s) = self.streams.get_mut(&i) {
          let actions = s
            .connection
            .on_send_watermark(above, &Default::default(), 0);
          self.settle(i, actions);
        }
      }
    }
    for (stream, end) in ends {
      if let Some(i) = self.index_of_stream(stream) {
        if let Some(s) = self.streams.get_mut(&i) {
          let actions = s.connection.on_codec_end(end, self.dispatching);
          self.settle(i, actions);
        }
      }
    }
    if !self.closed && self.closing && self.active_streams() == 0 {
      self.close(true);
    }
    self.flush();
  }

  /// The downstream codec's `http2.*` stats.
  fn charge_codec(&mut self) {
    let counts = self.codec.take_counts();
    let stats = &self.shared.settings.stats;
    let open = if self.destroyed {
      0
    } else {
      self.codec.open_streams()
    };
    match open.cmp(&self.counted_streams) {
      std::cmp::Ordering::Greater => stats.add(
        Stat::Http2StreamsActive,
        (open - self.counted_streams) as u64,
      ),
      std::cmp::Ordering::Less => stats.sub(
        Stat::Http2StreamsActive,
        (self.counted_streams - open) as u64,
      ),
      std::cmp::Ordering::Equal => {},
    }
    self.counted_streams = open;
    for (stat, n) in [
      (Stat::Http2RxReset, counts.rx_reset),
      (Stat::Http2TxReset, counts.tx_reset),
      (Stat::Http2Trailers, counts.trailers),
      (Stat::Http2StreamRefusedErrors, counts.stream_refused_errors),
      (Stat::Http2GoawaySent, counts.goaway_sent),
      (Stat::Http2TxFlushTimeout, counts.tx_flush_timeout),
      (
        Stat::Http2InboundEmptyFramesFlood,
        counts.inbound_empty_frames_flood,
      ),
      (
        Stat::Http2InboundPriorityFramesFlood,
        counts.inbound_priority_frames_flood,
      ),
      (
        Stat::Http2InboundWindowUpdateFramesFlood,
        counts.inbound_window_update_frames_flood,
      ),
      (Stat::Http2RxMessagingError, counts.rx_messaging_error),
      (Stat::Http2HeaderOverflow, counts.header_overflow),
      (
        Stat::Http2HeaderListSizeTooLarge,
        counts.header_list_size_too_large,
      ),
      (
        Stat::Http2DroppedHeadersWithUnderscores,
        counts.dropped_headers_with_underscores,
      ),
      (
        Stat::Http2RequestsRejectedWithUnderscoresInHeaders,
        counts.requests_rejected_with_underscores_in_headers,
      ),
      (
        Stat::Http2CookiesTotalBytesTooLarge,
        counts.cookies_total_bytes_too_large,
      ),
    ] {
      if n > 0 {
        stats.add(stat, n);
      }
    }
  }

  fn arm_idle(&mut self) {
    let ms = self.shared.settings.timeouts.idle_ms;
    if ms > 0 && !self.timers.iter().any(|(t, _)| *t == Timer::Idle) {
      self.arm(Timer::Idle, ms);
    }
  }

  fn arm(&mut self, timer: Timer, ms: u64) {
    self.disarm(timer);
    self.next_token += 1;
    let token = self.next_token;
    self.timers.push((timer, token));
    self.actions.push(Action::SetTimer { token, ms });
  }

  fn disarm(&mut self, timer: Timer) {
    if let Some(i) = self.timers.iter().position(|(t, _)| *t == timer) {
      let (_, token) = self.timers.swap_remove(i);
      self.actions.push(Action::CancelTimer(token));
    }
  }

  fn take_actions(&mut self) -> Vec<Action> {
    std::mem::take(&mut self.actions)
  }

  /// [`Connection::recycle_actions`].
  pub fn recycle_actions(&mut self, mut actions: Vec<Action>) {
    if self.actions.capacity() == 0 {
      actions.clear();
      self.actions = actions;
    }
  }

  /// The buffer of actions, empty, for another connection once this one is done.
  pub fn take_action_buffer(&mut self) -> Vec<Action> {
    let mut actions = std::mem::take(&mut self.actions);
    actions.clear();
    actions
  }
}

fn index_of(id: u64) -> u64 {
  id >> INDEX_SHIFT
}

/// `codec_type`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CodecType {
  /// HTTP/2 if the connection starts with its prefix, and HTTP/1 otherwise.
  #[default]
  Auto,
  Http1,
  Http2,
}

enum Protocol {
  Http1(Kept<Connection>),
  Http2(Kept<Http2Connection>),
}

/// The boxes of HTTP/2 connections a worker keeps, as many as a burst of new connections takes.
const SPARE_HTTP2_CONNECTIONS: usize = 32;

thread_local! {
  /// The boxes of HTTP/2 connections that went, for the next ones.
  static HTTP2_CONNECTION_BOXES: crate::spare::Spares<Http2Connection> =
    const { crate::spare::Spares::new(SPARE_HTTP2_CONNECTIONS) };
}

impl crate::spare::Spare for Http2Connection {
  fn spares() -> &'static std::thread::LocalKey<crate::spare::Spares<Self>> {
    &HTTP2_CONNECTION_BOXES
  }
}

/// A downstream connection, which speaks the protocol `codec_type` picks with its first bytes.
pub struct ConnectionManager {
  protocol: Protocol,
  shared: Arc<Shared>,
  picked: bool,
}

macro_rules! each {
  ($self:ident, $c:ident => $e:expr) => {
    match &mut $self.protocol {
      Protocol::Http1($c) => $e,
      Protocol::Http2($c) => $e,
    }
  };
}

impl ConnectionManager {
  pub fn new(shared: Arc<Shared>) -> Self {
    Self {
      protocol: Protocol::Http1(Kept::new(Connection::new(shared.clone()))),
      shared,
      picked: false,
    }
  }

  pub fn start(&mut self) -> Vec<Action> {
    match &mut self.protocol {
      Protocol::Http1(c) => c.start(),
      Protocol::Http2(_) => Vec::new(),
    }
  }

  /// [`Connection::recycle_actions`].
  pub fn recycle_actions(&mut self, actions: Vec<Action>) {
    each!(self, c => c.recycle_actions(actions))
  }

  /// The buffer of actions, empty, for another connection once this one is done.
  pub fn take_action_buffer(&mut self) -> Vec<Action> {
    each!(self, c => c.take_action_buffer())
  }

  pub fn set_waker(&mut self, waker: Arc<dyn Wake>) {
    each!(self, c => c.set_waker(waker))
  }

  pub fn wants_waker(&self) -> bool {
    match &self.protocol {
      Protocol::Http1(c) => c.wants_waker(),
      Protocol::Http2(c) => c.wants_waker(),
    }
  }

  pub fn set_buffer_limit(&mut self, limit: u32) {
    each!(self, c => c.set_buffer_limit(limit))
  }

  pub fn set_downstream(&mut self, downstream: DownstreamConnection) {
    each!(self, c => c.set_downstream(downstream))
  }

  pub fn downstream(&self) -> &DownstreamConnection {
    match &self.protocol {
      Protocol::Http1(c) => c.downstream(),
      Protocol::Http2(c) => c.downstream(),
    }
  }

  pub fn is_closed(&self) -> bool {
    match &self.protocol {
      Protocol::Http1(c) => c.is_closed(),
      Protocol::Http2(c) => c.is_closed(),
    }
  }

  /// What Envoy read at once, in the pieces it has it in: they go through the codec as one
  /// dispatch, unless a load shed point checks each.
  pub fn on_downstream_reads(&mut self, reads: &[&[u8]], end_stream: bool) -> Vec<Action> {
    let overload = &self.shared.settings.overload;
    let checked = overload.go_away.is_some()
      || overload.go_away_and_close.is_some()
      || overload.codec_creation.is_some();
    if reads.len() <= 1 || checked {
      let last = reads.len().saturating_sub(1);
      let first = reads.first().copied().unwrap_or_default();
      let mut actions = self.on_downstream_data(first, end_stream && last == 0);
      for (i, read) in reads.iter().enumerate().skip(1) {
        actions.extend(self.on_downstream_data(read, end_stream && i == last));
      }
      return actions;
    }
    if !self.picked && reads.iter().any(|r| !r.is_empty()) {
      self.picked = true;
      let mut first: SmallVec<[u8; 16]> = SmallVec::new();
      for r in reads {
        let n = (CLIENT_MAGIC_PREFIX.len() - first.len()).min(r.len());
        first.extend_from_slice(&r[.. n]);
      }
      self.pick_protocol(&first);
    }
    each!(self, c => c.on_downstream_reads(reads, end_stream))
  }

  pub fn on_downstream_data(&mut self, data: &[u8], end_stream: bool) -> Vec<Action> {
    if self.picked && !data.is_empty() && !self.is_closed() {
      if let Some(actions) = self.shed_on_dispatch(data) {
        return actions;
      }
    }
    if !self.picked && !data.is_empty() {
      self.picked = true;
      if crate::overload::sheds(&self.shared.settings.overload.codec_creation) {
        self
          .shared
          .settings
          .stats
          .inc(Stat::DownstreamRqOverloadClose);
        if let Protocol::Http1(c) = &mut self.protocol {
          return c.close_for_overload(data);
        }
      }
      self.pick_protocol(data);
      if !self.is_closed() {
        if let Some(actions) = self.shed_on_dispatch(data) {
          return actions;
        }
      }
    }
    each!(self, c => c.on_downstream_data(data, end_stream))
  }

  /// The codec for the connection, by the first bytes read on it.
  fn pick_protocol(&mut self, data: &[u8]) {
    let http2 = match self.shared.settings.codec_type {
      CodecType::Http2 => true,
      CodecType::Http1 => false,
      // `ConnectionManagerUtility::determineNextProtocol`: the negotiated protocol, if any, else
      // the preface.
      CodecType::Auto => match &*self.downstream().negotiated_protocol {
        "" => data.starts_with(CLIENT_MAGIC_PREFIX),
        protocol => protocol == "h2",
      },
    };
    if let (true, Protocol::Http1(c)) = (http2, &mut self.protocol) {
      if !c.is_closed() {
        let handed_over = c.hand_over();
        self.protocol = Protocol::Http2(Kept::new(Http2Connection::new(
          self.shared.clone(),
          handed_over,
        )));
      }
    }
  }

  /// The HCM's `onData` checks the go away load shed points before each dispatch, of either
  /// codec. Returns the actions when the connection closed.
  fn shed_on_dispatch(&mut self, data: &[u8]) -> Option<Vec<Action>> {
    use crate::overload::sheds;
    let overload = &self.shared.settings.overload;
    if overload.go_away.is_none() && overload.go_away_and_close.is_none() {
      return None;
    }
    if sheds(&overload.go_away_and_close) {
      return Some(match &mut self.protocol {
        Protocol::Http1(c) => c.go_away_and_close(data),
        Protocol::Http2(c) => c.go_away_and_close(data),
      });
    }
    if sheds(&overload.go_away) {
      each!(self, c => c.go_away_on_dispatch());
    }
    None
  }

  pub fn on_upstream_host(&mut self, id: UpstreamId, host: impl Into<Arc<UpstreamHost>>) {
    let host = host.into();
    each!(self, c => c.on_upstream_host(id, host))
  }

  pub fn on_upstream_local_address(&mut self, id: UpstreamId, address: std::net::SocketAddr) {
    each!(self, c => c.on_upstream_local_address(id, address))
  }

  pub fn on_upstream_ready(&mut self, id: UpstreamId) -> Vec<Action> {
    each!(self, c => c.on_upstream_ready(id))
  }

  pub fn on_upstream_ready_with(
    &mut self,
    id: UpstreamId,
    session: Option<Http2Session>,
  ) -> Vec<Action> {
    each!(self, c => c.on_upstream_ready_with(id, session))
  }

  /// The try that awaits the connection `id` goes over HTTP/2.
  pub fn upstream_http2(&self, id: UpstreamId) -> bool {
    match &self.protocol {
      Protocol::Http1(c) => c.upstream_http2(id),
      Protocol::Http2(c) => c.upstream_http2(id),
    }
  }

  /// What awaits the connection `id` takes the HTTP version the connection negotiates.
  pub fn upstream_auto(&self, id: UpstreamId) -> bool {
    match &self.protocol {
      Protocol::Http1(c) => c.upstream_auto(id),
      Protocol::Http2(c) => c.upstream_auto(id),
    }
  }

  /// The connection `id` negotiated HTTP/2, or HTTP/1.1 if `http2` is false.
  pub fn settle_upstream(&mut self, id: UpstreamId, http2: bool) {
    each!(self, c => c.settle_upstream(id, http2))
  }

  /// The session that [`Action::UpstreamPark`] returns to the pool with the connection `id`.
  pub fn take_parked(&mut self, id: UpstreamId) -> Option<Http2Session> {
    each!(self, c => c.take_parked(id))
  }

  pub fn on_upstream_pending(&mut self, id: UpstreamId) -> Vec<Action> {
    each!(self, c => c.on_upstream_pending(id))
  }

  pub fn on_upstream_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport: &str,
  ) -> Vec<Action> {
    each!(self, c => c.on_upstream_failure(id, failure, transport))
  }

  pub fn on_upstream_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) -> Vec<Action> {
    each!(self, c => c.on_upstream_data(id, data, end_stream))
  }

  pub fn on_upstream_reads(
    &mut self,
    id: UpstreamId,
    reads: &[&[u8]],
    end_stream: bool,
  ) -> Vec<Action> {
    each!(self, c => c.on_upstream_reads(id, reads, end_stream))
  }

  pub fn on_upstream_close(&mut self, id: UpstreamId) -> Vec<Action> {
    each!(self, c => c.on_upstream_close(id))
  }

  pub fn on_upstream_watermark(&mut self, id: UpstreamId, above: bool) -> Vec<Action> {
    each!(self, c => c.on_upstream_watermark(id, above))
  }

  pub fn on_downstream_watermark(&mut self, above: bool) -> Vec<Action> {
    each!(self, c => c.on_downstream_watermark(above))
  }

  pub fn on_drain(&mut self, ms: u64) -> Vec<Action> {
    each!(self, c => c.on_drain(ms))
  }

  pub fn on_filter_events(&mut self) -> Vec<Action> {
    each!(self, c => c.on_filter_events())
  }

  pub fn poll(&mut self) -> Vec<Action> {
    each!(self, c => c.poll())
  }

  pub fn on_timer(&mut self, token: u64) -> Vec<Action> {
    each!(self, c => c.on_timer(token))
  }

  pub fn on_close_event(&mut self, local: bool) -> Vec<Action> {
    each!(self, c => c.on_close_event(local))
  }

  pub fn on_close(&mut self) -> Vec<Action> {
    each!(self, c => c.on_close())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_worker_keeps_no_more_spare_streams_than_it_may() {
    assert!(spare_stream().is_none());
    let mut kept = Vec::new();
    for _ in 0 .. SPARE_STREAMS + 3 {
      let spare: Box<MaybeUninit<Stream>> = Box::new_uninit();
      kept.push(std::ptr::from_ref(&*spare) as usize);
      keep_spare_stream((spare, Vec::with_capacity(kept.len())));
    }
    let capacity = SPARE_STREAMS_POOL.with_borrow(Vec::capacity);
    assert_eq!(capacity, SPARE_STREAMS);
    // The last kept goes first, with its buffer of actions.
    for (i, at) in kept[.. SPARE_STREAMS].iter().enumerate().rev() {
      let (spare, actions) = spare_stream().unwrap();
      assert_eq!(std::ptr::from_ref(&*spare) as usize, *at);
      assert!(actions.capacity() > i);
    }
    assert!(spare_stream().is_none());
  }
}
