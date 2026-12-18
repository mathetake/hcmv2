//! The gRPC access loggers' batches, as Envoy's `GrpcAccessLogger` keeps one for each thread:
//! entries gather until they reach the buffer's size or its flush interval passes, and then go in
//! one message on a gRPC stream of Envoy's own gRPC client.

use crate::metrics::Kind;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

/// What the loggers reach Envoy through: the gRPC streams and timers of the calling thread, which
/// outlive its connections, and the configuration's counters.
pub trait Threads: Send + Sync {
  /// Starts a stream of `method` of `service` for a serialized `GrpcService`, whose start is
  /// retried with a serialized `RetryPolicy`, if there is one. `None` if it failed at once.
  fn start_grpc_stream(
    &self,
    grpc_service: &[u8],
    service: &str,
    method: &str,
    retry_policy: &[u8],
  ) -> Option<u64>;
  /// False if the stream is not open.
  fn send_grpc_stream_message(&self, stream_id: u64, message: &[u8], end_stream: bool) -> bool;
  fn grpc_stream_above_high_watermark(&self, stream_id: u64) -> bool;
  fn new_timer(&self) -> Option<u64>;
  fn enable_timer(&self, timer_id: u64, delay: Duration);
  fn increment_counter(&self, id: usize, value: u64);
}

/// The counters of `ALL_GRPC_ACCESS_LOGGER_STATS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
  logs_written: Option<usize>,
  logs_dropped: Option<usize>,
  grpc_entries_flushed: Option<usize>,
  grpc_entries_flush_failed: Option<usize>,
}

impl Stats {
  /// Defines the counters under `prefix`, which ends with a dot.
  pub fn define(prefix: &str) -> Self {
    let define = |name: &str| {
      crate::config_env::define_root_metric(Kind::Counter, &format!("{prefix}{name}")).ok()
    };
    Self {
      logs_written: define("logs_written"),
      logs_dropped: define("logs_dropped"),
      grpc_entries_flushed: define("grpc_entries_flushed"),
      grpc_entries_flush_failed: define("grpc_entries_flush_failed"),
    }
  }
}

/// How a batch goes to the service.
pub enum Call {
  /// On a stream that stays open, `StreamingGrpcAccessLogClient`. The first message of a stream
  /// identifies the server with these bytes, field 1 of the message, before the entries, which
  /// are field `entries_field` of it, each field 1 of that.
  Streaming {
    identifier: Vec<u8>,
    entries_field: u32,
  },
  /// In a call of its own, `UnaryGrpcAccessLogClient`, whose response counts the entries written
  /// and dropped in `stats`. Each message is an OpenTelemetry `ExportLogsServiceRequest` of one
  /// `ResourceLogs`, of `resource` and `schema_url`, whose one `ScopeLogs` has the entries.
  Unary {
    resource: Vec<u8>,
    schema_url: String,
    stats: Stats,
  },
}

/// A logger of a configuration, which each thread has a batch of.
pub struct Logger {
  /// Tells its batches apart from other loggers'.
  id: u64,
  threads: Arc<dyn Threads>,
  grpc_service: Vec<u8>,
  service: &'static str,
  method: &'static str,
  retry_policy: Vec<u8>,
  call: Call,
  flush_interval: Duration,
  max_buffer_bytes: u64,
  checked: bool,
  stats: Stats,
}

impl std::fmt::Debug for Logger {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Logger")
      .field("service", &self.service)
      .finish_non_exhaustive()
  }
}

/// A thread's batch of a logger.
#[derive(Default)]
struct Batch {
  /// The entries, each serialized.
  entries: Vec<Vec<u8>>,
  /// The sum of the entries' sizes since the batch was last sent.
  approximate_bytes: u64,
  /// The stream of a streaming logger, while it is open.
  stream: Option<u64>,
  timer: Option<u64>,
  /// The unary calls under way, with the entries each sent and those its response says the
  /// service rejected.
  calls: HashMap<u64, (u64, Option<u64>)>,
}

thread_local! {
  /// This thread's batches, by their loggers' IDs.
  static BATCHES: RefCell<HashMap<u64, (Weak<Logger>, Batch)>> = RefCell::default();
}

/// What a logger is made of.
pub struct Settings {
  pub grpc_service: Vec<u8>,
  pub service: &'static str,
  pub method: &'static str,
  pub retry_policy: Vec<u8>,
  pub call: Call,
  pub flush_interval: Duration,
  pub max_buffer_bytes: u64,
  /// Whether an entry is dropped while the buffer is full, and counted in `logs_written` or
  /// `logs_dropped`: `log` of an HTTP entry checks `canLogMore`, and that of a TCP entry does not.
  pub checked: bool,
  pub stats: Stats,
}

impl Logger {
  /// `GrpcAccessLoggerCache::getOrCreateLogger`: the loggers of a configuration share one for a
  /// `key`, as Envoy's share one for a hash of their configuration.
  pub fn shared(
    threads: Arc<dyn Threads>,
    key: Vec<u8>,
    settings: impl FnOnce() -> Settings,
  ) -> Arc<Self> {
    type Loggers = Mutex<HashMap<(usize, Vec<u8>), Weak<Logger>>>;
    static LOGGERS: OnceLock<Loggers> = OnceLock::new();
    let mut loggers = LOGGERS.get_or_init(Mutex::default).lock().unwrap();
    loggers.retain(|_, l| l.strong_count() > 0);
    let owner = Arc::as_ptr(&threads) as *const () as usize;
    if let Some(l) = loggers.get(&(owner, key.clone())).and_then(Weak::upgrade) {
      return l;
    }
    let logger = Arc::new(Self::new(threads, settings()));
    loggers.insert((owner, key), Arc::downgrade(&logger));
    logger
  }

  pub fn new(threads: Arc<dyn Threads>, s: Settings) -> Self {
    static IDS: AtomicU64 = AtomicU64::new(1);
    Self {
      id: IDS.fetch_add(1, Ordering::Relaxed),
      threads,
      grpc_service: s.grpc_service,
      service: s.service,
      method: s.method,
      retry_policy: s.retry_policy,
      call: s.call,
      flush_interval: s.flush_interval,
      max_buffer_bytes: s.max_buffer_bytes,
      checked: s.checked,
      stats: s.stats,
    }
  }

  fn count(&self, id: Option<usize>, n: u64) {
    if let (Some(id), true) = (id, n > 0) {
      self.threads.increment_counter(id, n);
    }
  }

  /// Runs `f` with this thread's batch, which starts with the logger's flush timer.
  fn with_batch<R>(self: &Arc<Self>, f: impl FnOnce(&mut Batch) -> R) -> R {
    BATCHES.with(|b| {
      let mut batches = b.borrow_mut();
      if !batches.contains_key(&self.id) {
        // What is left of loggers that are gone goes with them, without a word to Envoy, which
        // ended their streams and timers.
        batches.retain(|_, (l, _)| l.strong_count() > 0);
        let batch = Batch {
          timer: self.threads.new_timer(),
          ..Batch::default()
        };
        if let Some(t) = batch.timer {
          self.threads.enable_timer(t, self.flush_interval);
        }
        batches.insert(self.id, (Arc::downgrade(self), batch));
      }
      f(&mut batches.get_mut(&self.id).unwrap().1)
    })
  }

  /// Runs `f` with this thread's batch if it has one.
  fn with_existing_batch<R>(&self, f: impl FnOnce(&mut Batch) -> R) -> Option<R> {
    BATCHES.with(|b| b.borrow_mut().get_mut(&self.id).map(|(_, batch)| f(batch)))
  }

  /// `GrpcAccessLogger::log`: adds a serialized entry to this thread's batch.
  pub fn log(self: &Arc<Self>, entry: Vec<u8>) {
    self.with_batch(|b| {
      if self.checked && !self.can_log_more(b) {
        return;
      }
      b.approximate_bytes += entry.len() as u64;
      b.entries.push(entry);
      if b.approximate_bytes >= self.max_buffer_bytes {
        self.flush(b);
      }
    })
  }

  /// `canLogMore`.
  fn can_log_more(&self, b: &mut Batch) -> bool {
    if self.max_buffer_bytes == 0 || b.approximate_bytes < self.max_buffer_bytes {
      self.count(self.stats.logs_written, 1);
      return true;
    }
    self.flush(b);
    if b.approximate_bytes < self.max_buffer_bytes {
      self.count(self.stats.logs_written, 1);
      return true;
    }
    self.count(self.stats.logs_dropped, 1);
    false
  }

  /// `GrpcAccessLogger::flush`.
  fn flush(&self, b: &mut Batch) {
    if b.entries.is_empty() {
      return;
    }
    let count = b.entries.len() as u64;
    let sent = match &self.call {
      Call::Streaming { .. } => self.send_streaming(b),
      Call::Unary { stats, .. } => {
        let message = self.message(b, false);
        match self.start() {
          Some(id) => {
            self.threads.send_grpc_stream_message(id, &message, true);
            b.calls.insert(id, (count, None));
          },
          // `onFailure`, from the call that failed as it started.
          None => self.count(stats.logs_dropped, count),
        }
        true
      },
    };
    if sent {
      b.approximate_bytes = 0;
      b.entries.clear();
      self.count(self.stats.grpc_entries_flushed, count);
    } else {
      self.count(self.stats.grpc_entries_flush_failed, count);
    }
  }

  fn start(&self) -> Option<u64> {
    self.threads.start_grpc_stream(
      &self.grpc_service,
      self.service,
      self.method,
      &self.retry_policy,
    )
  }

  /// `StreamingGrpcAccessLogClient::log`: the first message of a stream identifies the server.
  fn send_streaming(&self, b: &mut Batch) -> bool {
    // A stream that closed while its close waits to be told is started again, as Envoy's would be
    // once it had been told.
    for _ in 0 .. 2 {
      let identify = b.stream.is_none();
      let message = self.message(b, identify);
      let Some(stream) = b.stream.or_else(|| self.start()) else {
        return false;
      };
      b.stream = Some(stream);
      if self.threads.grpc_stream_above_high_watermark(stream) {
        return false;
      }
      if self
        .threads
        .send_grpc_stream_message(stream, &message, false)
      {
        return true;
      }
      b.stream = None;
    }
    false
  }

  /// The message of the batch.
  fn message(&self, b: &Batch, identify: bool) -> Vec<u8> {
    let mut entries = Vec::with_capacity(b.approximate_bytes as usize + 8 * b.entries.len());
    for e in &b.entries {
      put_bytes(&mut entries, 1, e);
    }
    let mut message = Vec::new();
    match &self.call {
      Call::Streaming {
        identifier,
        entries_field,
      } => {
        if identify {
          put_bytes(&mut message, 1, identifier);
        }
        put_bytes(&mut message, *entries_field, &entries);
      },
      Call::Unary {
        resource,
        schema_url,
        ..
      } => {
        // `ResourceLogs`: the resource, its one `ScopeLogs` of the records, and the schema.
        let mut scope = Vec::new();
        for e in &b.entries {
          put_bytes(&mut scope, 2, e);
        }
        let mut resource_logs = Vec::new();
        put_bytes(&mut resource_logs, 1, resource);
        put_bytes(&mut resource_logs, 2, &scope);
        if !schema_url.is_empty() {
          put_bytes(&mut resource_logs, 3, schema_url.as_bytes());
        }
        put_bytes(&mut message, 1, &resource_logs);
      },
    }
    message
  }

  /// The flush timer fired, if it is this logger's on this thread.
  pub fn on_timer(&self, timer_id: u64) -> bool {
    self
      .with_existing_batch(|b| {
        if b.timer != Some(timer_id) {
          return false;
        }
        self.flush(b);
        self.threads.enable_timer(timer_id, self.flush_interval);
        true
      })
      .unwrap_or(false)
  }

  /// A message of a stream, if it is this logger's on this thread: the response of a unary call.
  pub fn on_stream_message(&self, stream_id: u64, message: &[u8]) -> bool {
    self
      .with_existing_batch(|b| match b.calls.get_mut(&stream_id) {
        Some((_, rejected)) => {
          *rejected = Some(partial_success_rejected(message));
          true
        },
        None => b.stream == Some(stream_id),
      })
      .unwrap_or(false)
  }

  /// A stream closed, if it is this logger's on this thread.
  pub fn on_stream_close(&self, stream_id: u64, grpc_status: u64) -> bool {
    self
      .with_existing_batch(|b| {
        if b.stream == Some(stream_id) {
          b.stream = None;
          return true;
        }
        let Some((sent, rejected)) = b.calls.remove(&stream_id) else {
          return false;
        };
        let Call::Unary { stats, .. } = &self.call else {
          return true;
        };
        match rejected {
          // `onSuccess`: a call that ends well without its response fails.
          Some(rejected) if grpc_status == 0 => {
            if sent < rejected {
              self.count(stats.logs_dropped, sent);
            } else {
              self.count(stats.logs_dropped, rejected);
              self.count(stats.logs_written, sent - rejected);
            }
          },
          _ => self.count(stats.logs_dropped, sent),
        }
        true
      })
      .unwrap_or(false)
  }
}

/// `partial_success.rejected_log_records` of an `ExportLogsServiceResponse`, 0 without it.
fn partial_success_rejected(message: &[u8]) -> u64 {
  use prost::Message;
  #[derive(Clone, PartialEq, prost::Message)]
  struct Response {
    #[prost(message, optional, tag = "1")]
    partial_success: Option<PartialSuccess>,
  }
  #[derive(Clone, PartialEq, prost::Message)]
  struct PartialSuccess {
    #[prost(int64, tag = "1")]
    rejected_log_records: i64,
  }
  Response::decode(message)
    .ok()
    .and_then(|r| r.partial_success)
    .map_or(0, |p| p.rejected_log_records.max(0) as u64)
}

/// Appends field `tag` of `bytes`, length-delimited.
pub fn put_bytes(buf: &mut Vec<u8>, tag: u32, bytes: &[u8]) {
  prost::encoding::encode_key(tag, prost::encoding::WireType::LengthDelimited, buf);
  prost::encoding::encode_varint(bytes.len() as u64, buf);
  buf.extend_from_slice(bytes);
}

#[cfg(test)]
pub(crate) mod testing {
  use super::*;

  /// What a logger did with Envoy.
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum Call {
    Start(String),
    Send(u64, Vec<u8>, bool),
    NewTimer(u64),
    EnableTimer(u64, u64),
    Count(usize, u64),
  }

  /// Envoy's streams and timers, as a test sets them up.
  #[derive(Default)]
  pub struct FakeThreads {
    pub calls: Mutex<Vec<Call>>,
    /// Whether streams fail as they start, and whether they are above their high watermark.
    pub failing: std::sync::atomic::AtomicBool,
    pub above: std::sync::atomic::AtomicBool,
    /// Streams that are closed, whose messages Envoy does not take.
    pub closed: Mutex<Vec<u64>>,
    next: AtomicU64,
  }

  impl FakeThreads {
    pub fn take(&self) -> Vec<Call> {
      std::mem::take(&mut self.calls.lock().unwrap())
    }

    fn push(&self, c: Call) {
      self.calls.lock().unwrap().push(c);
    }

    fn id(&self) -> u64 {
      self.next.fetch_add(1, Ordering::Relaxed) + 1
    }
  }

  impl Threads for FakeThreads {
    fn start_grpc_stream(
      &self,
      _grpc_service: &[u8],
      service: &str,
      method: &str,
      _retry_policy: &[u8],
    ) -> Option<u64> {
      self.push(Call::Start(format!("{service}/{method}")));
      if self.failing.load(Ordering::Relaxed) {
        return None;
      }
      Some(self.id())
    }

    fn send_grpc_stream_message(&self, stream_id: u64, message: &[u8], end_stream: bool) -> bool {
      if self.closed.lock().unwrap().contains(&stream_id) {
        return false;
      }
      self.push(Call::Send(stream_id, message.to_vec(), end_stream));
      true
    }

    fn grpc_stream_above_high_watermark(&self, _stream_id: u64) -> bool {
      self.above.load(Ordering::Relaxed)
    }

    fn new_timer(&self) -> Option<u64> {
      let id = self.id();
      self.push(Call::NewTimer(id));
      Some(id)
    }

    fn enable_timer(&self, timer_id: u64, delay: Duration) {
      self.push(Call::EnableTimer(timer_id, delay.as_millis() as u64));
    }

    fn increment_counter(&self, id: usize, value: u64) {
      self.push(Call::Count(id, value));
    }
  }
}

#[cfg(test)]
mod tests;
