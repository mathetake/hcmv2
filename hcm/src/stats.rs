//! The HCM's stats, `http.<stat_prefix>.*`: metrics of the network filter that Envoy names in the
//! server's stats scope, as it names the HCM's.

use crate::metrics::{Kind, Update};
use crate::{config_env, downstream};
use std::sync::Arc;

macro_rules! stats {
  ($($kind:ident $variant:ident $name:literal,)*) => {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Stat {
      $($variant,)*
    }

    impl Stat {
      pub const ALL: &'static [Stat] = &[$(Stat::$variant,)*];

      pub fn name(self) -> &'static str {
        match self {
          $(Stat::$variant => $name,)*
        }
      }

      /// The name in the server's stats scope: the downstream codec's stats, such as
      /// `http2.rx_reset`, are named there as they are, and the others under the stat prefix.
      pub fn full_name(self, stat_prefix: &str) -> String {
        let name = self.name();
        if name.starts_with("http1.") || name.starts_with("http2.") {
          name.to_string()
        } else {
          format!("http.{stat_prefix}.{name}")
        }
      }

      pub fn kind(self) -> Kind {
        match self {
          $(Stat::$variant => Kind::$kind,)*
        }
      }
    }
  };
}

stats! {
  Counter DownstreamCxTotal "downstream_cx_total",
  Counter DownstreamCxSslTotal "downstream_cx_ssl_total",
  Counter DownstreamCxHttp1Total "downstream_cx_http1_total",
  Counter DownstreamCxHttp2Total "downstream_cx_http2_total",
  Counter DownstreamCxDestroy "downstream_cx_destroy",
  Counter DownstreamCxDestroyLocal "downstream_cx_destroy_local",
  Counter DownstreamCxDestroyRemote "downstream_cx_destroy_remote",
  Counter DownstreamCxDestroyActiveRq "downstream_cx_destroy_active_rq",
  Counter DownstreamCxDestroyLocalActiveRq "downstream_cx_destroy_local_active_rq",
  Counter DownstreamCxDestroyRemoteActiveRq "downstream_cx_destroy_remote_active_rq",
  Counter DownstreamCxRxBytesTotal "downstream_cx_rx_bytes_total",
  Counter DownstreamCxTxBytesTotal "downstream_cx_tx_bytes_total",
  Counter DownstreamRqTotal "downstream_rq_total",
  Counter DownstreamRqHttp1Total "downstream_rq_http1_total",
  Counter DownstreamRqHttp2Total "downstream_rq_http2_total",
  Counter DownstreamRqCompleted "downstream_rq_completed",
  Counter DownstreamRq1xx "downstream_rq_1xx",
  Counter DownstreamRq2xx "downstream_rq_2xx",
  Counter DownstreamRq3xx "downstream_rq_3xx",
  Counter DownstreamRq4xx "downstream_rq_4xx",
  Counter DownstreamRq5xx "downstream_rq_5xx",
  Counter DownstreamCxProtocolError "downstream_cx_protocol_error",
  Counter DownstreamCxIdleTimeout "downstream_cx_idle_timeout",
  Counter DownstreamCxMaxDurationReached "downstream_cx_max_duration_reached",
  Counter DownstreamCxMaxRequestsReached "downstream_cx_max_requests_reached",
  Counter DownstreamCxDrainClose "downstream_cx_drain_close",
  Counter DownstreamCxOverloadDisableKeepalive "downstream_cx_overload_disable_keepalive",
  Counter DownstreamRqOverloadClose "downstream_rq_overload_close",
  Counter DownstreamCxUpgradesTotal "downstream_cx_upgrades_total",
  Counter DownstreamRqIdleTimeout "downstream_rq_idle_timeout",
  Counter DownstreamRqTimeout "downstream_rq_timeout",
  Counter DownstreamRqHeaderTimeout "downstream_rq_header_timeout",
  Counter DownstreamRqMaxDurationReached "downstream_rq_max_duration_reached",
  Counter DownstreamRqNonRelativePath "downstream_rq_non_relative_path",
  Counter DownstreamRqFailedPathNormalization "downstream_rq_failed_path_normalization",
  Counter DownstreamRqRedirectedWithNormalizedPath "downstream_rq_redirected_with_normalized_path",
  Counter DownstreamRqTooLarge "downstream_rq_too_large",
  Counter RsTooLarge "rs_too_large",
  Counter DownstreamRqRejectedViaIpDetection "downstream_rq_rejected_via_ip_detection",
  Counter DownstreamRqWsOnNonWsRoute "downstream_rq_ws_on_non_ws_route",
  Counter DownstreamRqResponseBeforeRqComplete "downstream_rq_response_before_rq_complete",
  Counter DownstreamRqRxReset "downstream_rq_rx_reset",
  Counter DownstreamRqTooManyPrematureResets "downstream_rq_too_many_premature_resets",
  Counter DownstreamRqTxReset "downstream_rq_tx_reset",
  Counter DownstreamFlowControlPausedReadingTotal "downstream_flow_control_paused_reading_total",
  Counter DownstreamFlowControlResumedReadingTotal "downstream_flow_control_resumed_reading_total",
  Counter RqTotal "rq_total",
  Counter NoRoute "no_route",
  Counter NoCluster "no_cluster",
  Counter RqDirectResponse "rq_direct_response",
  Counter RqResetAfterDownstreamResponseStarted "rq_reset_after_downstream_response_started",
  Counter RqOverloadLocalReply "rq_overload_local_reply",
  Counter TracingClientEnabled "tracing.client_enabled",
  Counter TracingHealthCheck "tracing.health_check",
  Counter TracingNotTraceable "tracing.not_traceable",
  Counter TracingRandomSampling "tracing.random_sampling",
  Counter TracingServiceForced "tracing.service_forced",
  Gauge DownstreamCxActive "downstream_cx_active",
  Gauge DownstreamCxSslActive "downstream_cx_ssl_active",
  Gauge DownstreamCxHttp1Active "downstream_cx_http1_active",
  Gauge DownstreamCxHttp2Active "downstream_cx_http2_active",
  Gauge DownstreamCxHttp2Idle "downstream_cx_http2_idle",
  Gauge Http2StreamsActive "http2.streams_active",
  Gauge DownstreamRqActive "downstream_rq_active",
  Gauge DownstreamCxUpgradesActive "downstream_cx_upgrades_active",
  Gauge DownstreamCxHttp1SoftDrain "downstream_cx_http1_soft_drain",
  Histogram DownstreamCxLengthMs "downstream_cx_length_ms",
  Histogram DownstreamRqTime "downstream_rq_time",
  Counter UserAgentIosCxTotal "user_agent.ios.downstream_cx_total",
  Counter UserAgentIosCxDestroyRemoteActiveRq "user_agent.ios.downstream_cx_destroy_remote_active_rq",
  Counter UserAgentIosRqTotal "user_agent.ios.downstream_rq_total",
  Histogram UserAgentIosCxLengthMs "user_agent.ios.downstream_cx_length_ms",
  Counter UserAgentAndroidCxTotal "user_agent.android.downstream_cx_total",
  Counter UserAgentAndroidCxDestroyRemoteActiveRq "user_agent.android.downstream_cx_destroy_remote_active_rq",
  Counter UserAgentAndroidRqTotal "user_agent.android.downstream_rq_total",
  Histogram UserAgentAndroidCxLengthMs "user_agent.android.downstream_cx_length_ms",
  Counter Http1DroppedHeadersWithUnderscores "http1.dropped_headers_with_underscores",
  Counter Http1RequestsRejectedWithUnderscoresInHeaders "http1.requests_rejected_with_underscores_in_headers",
  Counter Http1ObsoleteLineFolding "http1.obsolete_line_folding",
  Counter Http1ResponseFlood "http1.response_flood",
  Counter Http2RxReset "http2.rx_reset",
  Counter Http2TxReset "http2.tx_reset",
  Counter Http2Trailers "http2.trailers",
  Counter Http2StreamRefusedErrors "http2.stream_refused_errors",
  Counter Http2GoawaySent "http2.goaway_sent",
  Counter Http2KeepaliveTimeout "http2.keepalive_timeout",
  Counter Http2TxFlushTimeout "http2.tx_flush_timeout",
  Counter Http2InboundEmptyFramesFlood "http2.inbound_empty_frames_flood",
  Counter Http2InboundPriorityFramesFlood "http2.inbound_priority_frames_flood",
  Counter Http2InboundWindowUpdateFramesFlood "http2.inbound_window_update_frames_flood",
  Counter Http2OutboundFlood "http2.outbound_flood",
  Counter Http2OutboundControlFlood "http2.outbound_control_flood",
  Counter Http2RxMessagingError "http2.rx_messaging_error",
  Counter Http2HeaderOverflow "http2.header_overflow",
  Counter Http2HeaderListSizeTooLarge "http2.header_list_size_too_large",
  Counter Http2DroppedHeadersWithUnderscores "http2.dropped_headers_with_underscores",
  Counter Http2RequestsRejectedWithUnderscoresInHeaders "http2.requests_rejected_with_underscores_in_headers",
  Counter Http2CookiesTotalBytesTooLarge "http2.cookies_total_bytes_too_large",
}

/// The network filter's IDs of the stats, by [`Stat`]. A stat Envoy did not define is not kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats(Arc<[Option<usize>]>);

impl Stats {
  /// Defines the stats of `stat_prefix` while Envoy creates the network filter's configuration.
  pub fn define(stat_prefix: &str) -> Self {
    Self(
      Stat::ALL
        .iter()
        .map(|s| config_env::define_root_metric(s.kind(), &s.full_name(stat_prefix)).ok())
        .collect(),
    )
  }

  /// Stats whose IDs are their indexes in [`Stat::ALL`].
  #[cfg(test)]
  pub fn indexed() -> Self {
    Self((0 .. Stat::ALL.len()).map(Some).collect())
  }

  fn update(&self, stat: Stat, update: Update) {
    if let Some(Some(id)) = self.0.get(stat as usize) {
      downstream::with_connection(|c| c.update_metric(*id, update));
    }
  }

  /// Adds one to the counter or gauge.
  pub fn inc(&self, stat: Stat) {
    self.add(stat, 1);
  }

  pub fn add(&self, stat: Stat, value: u64) {
    let update = match stat.kind() {
      Kind::Gauge => Update::Increase(value),
      _ => Update::Increment(value),
    };
    self.update(stat, update);
  }

  /// Subtracts one from the gauge.
  pub fn dec(&self, stat: Stat) {
    self.sub(stat, 1);
  }

  pub fn sub(&self, stat: Stat, value: u64) {
    self.update(stat, Update::Decrease(value));
  }

  pub fn record(&self, stat: Stat, value: u64) {
    self.update(stat, Update::Record(value));
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;

  #[test]
  fn stats_are_named_after_the_stat_prefix() {
    let mut env = FakeConfigEnv::default();
    let stats = config_env::scoped(&mut env, || Stats::define("ingress"));
    assert_eq!(env.defined.len(), Stat::ALL.len());
    assert!(env.defined.contains(&(
      Kind::Counter,
      "http.ingress.downstream_rq_total".to_string()
    )));
    assert!(env
      .defined
      .contains(&(Kind::Gauge, "http.ingress.downstream_cx_active".to_string())));
    assert!(env.defined.contains(&(
      Kind::Histogram,
      "http.ingress.downstream_rq_time".to_string()
    )));
    assert!(env
      .defined
      .contains(&(Kind::Counter, "http2.rx_reset".to_string())));
    assert!(!env
      .defined
      .iter()
      .any(|(_, name)| name.starts_with("http.ingress.http2")));
    let mut c = FakeConnection::default();
    downstream::scoped(&mut c, || {
      stats.inc(Stat::DownstreamRqTotal);
      stats.inc(Stat::DownstreamRqActive);
      stats.dec(Stat::DownstreamRqActive);
      stats.record(Stat::DownstreamRqTime, 7);
    });
    let id = |stat: Stat| stats.0[stat as usize].unwrap();
    assert_eq!(
      c.metrics,
      vec![
        (id(Stat::DownstreamRqTotal), Update::Increment(1)),
        (id(Stat::DownstreamRqActive), Update::Increase(1)),
        (id(Stat::DownstreamRqActive), Update::Decrease(1)),
        (id(Stat::DownstreamRqTime), Update::Record(7)),
      ]
    );
  }

  #[test]
  fn undefined_stats_are_not_updated() {
    let stats = Stats::define("ingress");
    let mut c = FakeConnection::default();
    downstream::scoped(&mut c, || stats.inc(Stat::DownstreamRqTotal));
    assert!(c.metrics.is_empty());
    assert!(Stats::default().0.is_empty());
  }
}
