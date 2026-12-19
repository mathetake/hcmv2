//! `Http::UserAgent`: the stats, under `http.<stat_prefix>.user_agent.<device>.`, of a connection
//! whose first request comes from an iOS or Android device by its `user-agent`.

use crate::headers::HeaderMap;
use crate::stats::{Stat, Stats};
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Device {
  Ios,
  Android,
}

impl Device {
  fn cx_total(self) -> Stat {
    match self {
      Self::Ios => Stat::UserAgentIosCxTotal,
      Self::Android => Stat::UserAgentAndroidCxTotal,
    }
  }

  fn rq_total(self) -> Stat {
    match self {
      Self::Ios => Stat::UserAgentIosRqTotal,
      Self::Android => Stat::UserAgentAndroidRqTotal,
    }
  }

  fn cx_destroy_remote_active_rq(self) -> Stat {
    match self {
      Self::Ios => Stat::UserAgentIosCxDestroyRemoteActiveRq,
      Self::Android => Stat::UserAgentAndroidCxDestroyRemoteActiveRq,
    }
  }

  fn cx_length_ms(self) -> Stat {
    match self {
      Self::Ios => Stat::UserAgentIosCxLengthMs,
      Self::Android => Stat::UserAgentAndroidCxLengthMs,
    }
  }
}

const UNSET: u8 = 0;
const NONE: u8 = 1;
const IOS: u8 = 2;
const ANDROID: u8 = 3;

/// A connection's device, which its first request to get as far as `initializeFromHeaders` names.
/// The streams of an HTTP/2 connection share it.
#[derive(Debug, Default)]
pub struct UserAgent(AtomicU8);

impl UserAgent {
  /// `initializeFromHeaders`: the first request names the device, by `iOS` in its `user-agent` or
  /// else `android`, and the device's stats count the connection; each request of a device counts.
  pub fn on_request(&self, headers: &HeaderMap, stats: &Stats) {
    if self.0.load(Ordering::Relaxed) == UNSET {
      let value = headers.get(b"user-agent").unwrap_or_default();
      let has = |s: &[u8]| value.windows(s.len()).any(|w| w == s);
      let device = if has(b"iOS") {
        IOS
      } else if has(b"android") {
        ANDROID
      } else {
        NONE
      };
      self.0.store(device, Ordering::Relaxed);
      if let Some(d) = self.device() {
        stats.inc(d.cx_total());
      }
    }
    if let Some(d) = self.device() {
      stats.inc(d.rq_total());
    }
  }

  /// `onConnectionDestroy`, for a connection with active streams that Envoy closed.
  pub fn on_destroy_with_active_streams(&self, stats: &Stats) {
    if let Some(d) = self.device() {
      stats.inc(d.cx_destroy_remote_active_rq());
    }
  }

  /// `completeConnectionLength`.
  pub fn on_connection_length(&self, stats: &Stats, ms: u64) {
    if let Some(d) = self.device() {
      stats.record(d.cx_length_ms(), ms);
    }
  }

  pub fn device(&self) -> Option<Device> {
    match self.0.load(Ordering::Relaxed) {
      IOS => Some(Device::Ios),
      ANDROID => Some(Device::Android),
      _ => None,
    }
  }
}
