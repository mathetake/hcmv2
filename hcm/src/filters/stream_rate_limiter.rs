//! Envoy's `StreamRateLimiter` (`source/extensions/filters/http/common/stream_rate_limiter.cc`):
//! holds the data of one direction of a stream and lets it on as a token bucket has tokens for
//! it, a byte a token, on a timer.

use crate::filter::{Direction, FilterCallbacks, FilterScheduler};
use crate::timers::{Timers, Wake};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// `StreamRateLimiter::DefaultFillInterval`.
pub const DEFAULT_FILL_INTERVAL: Duration = Duration::from_millis(50);

/// `StreamRateLimiter::kiloBytesToBytes`.
pub fn kilo_bytes_to_bytes(kbps: u64) -> u64 {
  kbps.saturating_mul(1024)
}

/// The monotonic clock a token bucket fills by.
pub type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// `TokenBucketImpl`.
#[derive(Debug)]
pub struct TokenBucket {
  max_tokens: f64,
  fill_rate: f64,
  tokens: f64,
  last_fill: Duration,
  /// `SharedTokenBucketImpl::maybeReset` took effect, which it does once.
  reset_once: bool,
}

/// `SharedTokenBucketImpl`.
pub type SharedTokenBucket = Arc<Mutex<TokenBucket>>;

impl TokenBucket {
  /// A full bucket of `max_tokens` that fills by `fill_rate` tokens a second.
  pub fn new(max_tokens: u64, fill_rate: f64, now: Duration) -> Self {
    // A token a year at least.
    const MIN_FILL_RATE: f64 = 1.0 / (365.0 * 24.0 * 60.0 * 60.0);
    Self {
      max_tokens: max_tokens as f64,
      fill_rate: fill_rate.abs().max(MIN_FILL_RATE),
      tokens: max_tokens as f64,
      last_fill: now,
      reset_once: false,
    }
  }

  /// The bucket of a limit of `limit_kbps`: a second's bytes at most, of which a fill interval's
  /// are there at first.
  pub fn shared(limit_kbps: u64, fill_interval: Duration, now: Duration) -> SharedTokenBucket {
    let max_tokens = kilo_bytes_to_bytes(limit_kbps);
    let mut bucket = Self::new(max_tokens, max_tokens as f64, now);
    let initial = u128::from(max_tokens) * fill_interval.as_millis() / 1000;
    bucket.maybe_reset(initial as u64, now);
    Arc::new(Mutex::new(bucket))
  }

  /// Sets the tokens, the first time it is called.
  pub fn maybe_reset(&mut self, tokens: u64, now: Duration) {
    if self.reset_once {
      return;
    }
    self.reset_once = true;
    self.tokens = tokens as f64;
    self.last_fill = now;
  }

  /// Takes `tokens`, or with `allow_partial` as many of them as there are; nothing otherwise.
  pub fn consume(&mut self, tokens: u64, allow_partial: bool, now: Duration) -> u64 {
    if self.tokens < self.max_tokens {
      let elapsed = now.saturating_sub(self.last_fill).as_secs_f64();
      self.tokens = (elapsed * self.fill_rate + self.tokens).min(self.max_tokens);
      self.last_fill = now;
    }
    let tokens = if allow_partial {
      tokens.min(self.tokens.floor() as u64)
    } else {
      tokens
    };
    if self.tokens < tokens as f64 {
      return 0;
    }
    self.tokens -= tokens as f64;
    tokens
  }
}

/// What a firing of the token timer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tick {
  /// The bytes it let on.
  pub written: u64,
  /// The bytes still held.
  pub buffered: u64,
  /// The data it let on ended the stream.
  pub end_stream: bool,
  /// Nothing is held and trailers wait: the filter continues the iteration it stopped.
  pub continue_iteration: bool,
}

pub struct StreamRateLimiter {
  direction: Direction,
  /// The event the token timer wakes the filter with.
  event_id: u64,
  fill_interval: Duration,
  bucket: SharedTokenBucket,
  clock: Clock,
  timers: Arc<dyn Timers>,
  scheduler: Arc<FilterScheduler>,
  buffer: Vec<u8>,
  /// The buffer's high watermark, the stream's buffer limit; half of it is the low one.
  high_watermark: u64,
  above_high_watermark: bool,
  saw_end_stream: bool,
  saw_trailers: bool,
  /// The token timer is enabled: with a handle if it waits for the fill interval, without if it
  /// fires as soon as the worker gets to it.
  timer: Option<Option<u64>>,
}

impl StreamRateLimiter {
  /// A limiter of the data of `direction` of the stream of `cb`, which wakes the filter with
  /// `event_id` for [`Self::on_timer`]. None if the stream cannot wake the filter.
  pub fn new(
    cb: &mut dyn FilterCallbacks,
    direction: Direction,
    event_id: u64,
    bucket: SharedTokenBucket,
    fill_interval: Duration,
    clock: Clock,
    timers: Arc<dyn Timers>,
  ) -> Option<Self> {
    let scheduler = Arc::new(cb.new_scheduler()?);
    Some(Self {
      direction,
      event_id,
      fill_interval,
      bucket,
      clock,
      timers,
      scheduler,
      buffer: Vec::new(),
      high_watermark: cb.buffer_limit(),
      above_high_watermark: false,
      saw_end_stream: false,
      saw_trailers: false,
      timer: None,
    })
  }

  /// Whether `event_id` is the token timer's and the timer is enabled.
  pub fn expects(&self, event_id: u64) -> bool {
    event_id == self.event_id && self.timer.is_some()
  }

  /// `writeData`: holds `data`, and lets the token timer fire once the hook returns if it does
  /// not wait already. `trailer_added` if the filter gave the message trailers with this data.
  pub fn write_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    data: Vec<u8>,
    end_stream: bool,
    trailer_added: bool,
  ) {
    if self.buffer.is_empty() {
      self.buffer = data;
    } else {
      self.buffer.extend_from_slice(&data);
    }
    if self.high_watermark != 0
      && !self.above_high_watermark
      && self.buffer.len() as u64 > self.high_watermark
    {
      self.above_high_watermark = true;
      cb.watermark(self.direction, true);
    }
    self.saw_end_stream = end_stream;
    if trailer_added {
      self.saw_trailers = true;
    }
    if self.timer.is_none() {
      self.timer = Some(None);
      self.scheduler.wake(self.event_id);
    }
  }

  /// `onTrailers`: whether data is still held, so that the trailers wait for it.
  pub fn on_trailers(&mut self) -> bool {
    self.saw_end_stream = true;
    self.saw_trailers = true;
    !self.buffer.is_empty()
  }

  /// `onTokenTimer`: lets on as much of the held data as the bucket has tokens for, and waits a
  /// fill interval for the rest.
  pub fn on_timer(&mut self, cb: &mut dyn FilterCallbacks) -> Tick {
    self.timer = None;
    let held = self.buffer.len() as u64;
    let now = (self.clock)();
    let obtained = self.bucket.lock().unwrap().consume(held, true, now);
    let written = obtained.min(held) as usize;
    let data = if written == self.buffer.len() {
      std::mem::take(&mut self.buffer)
    } else {
      self.buffer.drain(.. written).collect()
    };
    if self.above_high_watermark
      && (self.high_watermark == 0 || self.buffer.len() as u64 <= self.high_watermark / 2)
    {
      self.above_high_watermark = false;
      cb.watermark(self.direction, false);
    }
    if !self.buffer.is_empty() {
      let waker: Arc<dyn Wake> = self.scheduler.clone();
      self.timer = Some(Some(self.timers.schedule(
        self.fill_interval,
        waker,
        self.event_id,
      )));
    }
    let drained = self.buffer.is_empty();
    let end_stream = self.saw_end_stream && drained && !self.saw_trailers;
    cb.inject_data(self.direction, data, end_stream);
    Tick {
      written: written as u64,
      buffered: self.buffer.len() as u64,
      end_stream,
      continue_iteration: drained && self.saw_trailers,
    }
  }

  /// `destroy`: the token timer fires no more.
  pub fn destroy(&mut self) {
    if let Some(Some(handle)) = self.timer.take() {
      self.timers.cancel(handle);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
  }

  #[test]
  fn a_bucket_fills_by_its_rate_up_to_its_size() {
    let mut b = TokenBucket::new(1000, 1000.0, ms(0));
    // Full at first: all of it can go at once, and no more.
    assert_eq!(b.consume(1001, false, ms(0)), 0);
    assert_eq!(b.consume(400, false, ms(0)), 400);
    assert_eq!(b.consume(700, false, ms(0)), 0);
    assert_eq!(b.consume(700, true, ms(0)), 600);
    assert_eq!(b.consume(1, true, ms(0)), 0);
    // A token a millisecond.
    assert_eq!(b.consume(100, true, ms(30)), 30);
    assert_eq!(b.consume(100, false, ms(90)), 0);
    assert_eq!(b.consume(60, false, ms(90)), 60);
    // Never more than its size.
    assert_eq!(b.consume(5000, true, ms(60_000)), 1000);
    // Fractions of a token stay for later.
    assert_eq!(b.consume(10, true, ms(60_000)), 0);
    let half = Duration::from_micros(60_000_500);
    assert_eq!(b.consume(10, true, half), 0);
    assert_eq!(b.consume(10, true, half + Duration::from_micros(600)), 1);
  }

  #[test]
  fn a_shared_bucket_starts_with_a_fill_interval_of_tokens() {
    let b = TokenBucket::shared(2, ms(50), ms(0));
    let mut b = b.lock().unwrap();
    assert_eq!(b.consume(5000, true, ms(0)), 102);
    // Only the first reset counts.
    b.maybe_reset(2048, ms(0));
    assert_eq!(b.consume(5000, true, ms(0)), 0);
    assert_eq!(b.consume(5000, true, ms(1000)), 2048);
    // A bucket without a limit has no tokens.
    let none = TokenBucket::shared(0, ms(50), ms(0));
    assert_eq!(none.lock().unwrap().consume(1, true, ms(100_000)), 0);
  }
}
