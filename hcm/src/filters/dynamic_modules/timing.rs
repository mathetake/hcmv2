//! The stream's timing, as `get_timing_info` gives it.

use crate::format::StreamInfo;
use envoy_proxy_dynamic_modules_rust_sdk::abi;

type TimingInfo = abi::envoy_dynamic_module_type_timing_info_v2;

/// Every timing unavailable.
pub fn unavailable() -> TimingInfo {
  TimingInfo {
    start_time_unix_ns: -1,
    downstream_connection_begin_ns: -1,
    downstream_handshake_start_ns: -1,
    downstream_handshake_complete_ns: -1,
    last_downstream_header_rx_byte_received_ns: -1,
    last_downstream_rx_byte_received_ns: -1,
    upstream_connect_start_ns: -1,
    upstream_connect_complete_ns: -1,
    upstream_handshake_complete_ns: -1,
    first_upstream_tx_byte_sent_ns: -1,
    last_upstream_tx_byte_sent_ns: -1,
    first_upstream_rx_byte_received_ns: -1,
    first_upstream_rx_body_byte_received_ns: -1,
    last_upstream_rx_byte_received_ns: -1,
    first_downstream_tx_byte_sent_ns: -1,
    last_downstream_tx_byte_sent_ns: -1,
    last_downstream_ack_received_ns: -1,
    request_complete_duration_ns: -1,
    downstream_connection_end_ns: -1,
    has_start_time: false,
    has_downstream_connection_begin: false,
    has_downstream_handshake_start: false,
    has_downstream_handshake_complete: false,
    has_last_downstream_header_rx_byte_received: false,
    has_last_downstream_rx_byte_received: false,
    has_upstream_connect_start: false,
    has_upstream_connect_complete: false,
    has_upstream_handshake_complete: false,
    has_first_upstream_tx_byte_sent: false,
    has_last_upstream_tx_byte_sent: false,
    has_first_upstream_rx_byte_received: false,
    has_first_upstream_rx_body_byte_received: false,
    has_last_upstream_rx_byte_received: false,
    has_first_downstream_tx_byte_sent: false,
    has_last_downstream_tx_byte_sent: false,
    has_last_downstream_ack_received: false,
    has_request_complete: false,
    has_downstream_connection_end: false,
  }
}

/// `ContextAccessor::getTimingInfoV2`: the start as a Unix time, and the rest in nanoseconds
/// since the start.
pub fn timing_info(info: &StreamInfo) -> TimingInfo {
  let mut out = unavailable();
  let t = &info.timing;
  out.start_time_unix_ns = info.start_ms as i64 * 1_000_000;
  out.has_start_time = true;
  let set = |at: Option<u64>, value: &mut i64, has: &mut bool| {
    if let Some(at) = at {
      *value = at as i64 - t.start as i64;
      *has = true;
    }
  };
  set(
    t.downstream_connection_begin,
    &mut out.downstream_connection_begin_ns,
    &mut out.has_downstream_connection_begin,
  );
  set(
    t.last_downstream_header_rx,
    &mut out.last_downstream_header_rx_byte_received_ns,
    &mut out.has_last_downstream_header_rx_byte_received,
  );
  set(
    t.last_downstream_rx,
    &mut out.last_downstream_rx_byte_received_ns,
    &mut out.has_last_downstream_rx_byte_received,
  );
  set(
    t.upstream_connect_start,
    &mut out.upstream_connect_start_ns,
    &mut out.has_upstream_connect_start,
  );
  set(
    t.upstream_connect_complete,
    &mut out.upstream_connect_complete_ns,
    &mut out.has_upstream_connect_complete,
  );
  set(
    t.first_upstream_tx,
    &mut out.first_upstream_tx_byte_sent_ns,
    &mut out.has_first_upstream_tx_byte_sent,
  );
  set(
    t.last_upstream_tx,
    &mut out.last_upstream_tx_byte_sent_ns,
    &mut out.has_last_upstream_tx_byte_sent,
  );
  set(
    t.first_upstream_rx,
    &mut out.first_upstream_rx_byte_received_ns,
    &mut out.has_first_upstream_rx_byte_received,
  );
  set(
    t.first_upstream_rx_body,
    &mut out.first_upstream_rx_body_byte_received_ns,
    &mut out.has_first_upstream_rx_body_byte_received,
  );
  set(
    t.last_upstream_rx,
    &mut out.last_upstream_rx_byte_received_ns,
    &mut out.has_last_upstream_rx_byte_received,
  );
  set(
    t.first_downstream_tx,
    &mut out.first_downstream_tx_byte_sent_ns,
    &mut out.has_first_downstream_tx_byte_sent,
  );
  set(
    t.last_downstream_tx,
    &mut out.last_downstream_tx_byte_sent_ns,
    &mut out.has_last_downstream_tx_byte_sent,
  );
  set(
    t.end,
    &mut out.request_complete_duration_ns,
    &mut out.has_request_complete,
  );
  set(
    t.downstream_connection_end,
    &mut out.downstream_connection_end_ns,
    &mut out.has_downstream_connection_end,
  );
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::format::Timing;

  #[test]
  fn timings_are_nanoseconds_since_the_start_and_only_those_known_are_available() {
    let info = StreamInfo {
      start_ms: 1_700_000_000_123,
      timing: Timing {
        start: 5_000,
        downstream_connection_begin: Some(1_000),
        last_downstream_header_rx: Some(5_000),
        first_upstream_rx_body: Some(9_000),
        end: Some(12_000),
        ..Timing::default()
      },
      ..StreamInfo::default()
    };
    let t = timing_info(&info);
    assert!(t.has_start_time);
    assert_eq!(t.start_time_unix_ns, 1_700_000_000_123_000_000);
    assert_eq!(
      (
        t.downstream_connection_begin_ns,
        t.has_downstream_connection_begin
      ),
      (-4_000, true)
    );
    assert_eq!(
      (
        t.last_downstream_header_rx_byte_received_ns,
        t.has_last_downstream_header_rx_byte_received
      ),
      (0, true)
    );
    assert_eq!(
      (
        t.first_upstream_rx_body_byte_received_ns,
        t.has_first_upstream_rx_body_byte_received
      ),
      (4_000, true)
    );
    assert_eq!(
      (t.request_complete_duration_ns, t.has_request_complete),
      (7_000, true)
    );
    assert_eq!(
      (t.upstream_connect_start_ns, t.has_upstream_connect_start),
      (-1, false)
    );
    assert_eq!(
      (
        t.last_downstream_tx_byte_sent_ns,
        t.has_last_downstream_tx_byte_sent
      ),
      (-1, false)
    );
    assert!(!t.has_downstream_handshake_start && t.downstream_handshake_start_ns == -1);
  }

  #[test]
  fn nothing_is_available_without_a_stream() {
    let t = unavailable();
    assert!(!t.has_start_time && t.start_time_unix_ns == -1);
    assert!(!t.has_request_complete && t.request_complete_duration_ns == -1);
  }
}
