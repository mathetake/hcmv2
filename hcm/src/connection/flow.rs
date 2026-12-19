//! Flow control between the downstream connection and the upstream connections of the stream's
//! tries, as the router's `UpstreamRequest` does it: reads from a try's upstream connection stop
//! while the downstream connection's write buffer is over its high watermark, and reads from the
//! downstream stop while an upstream connection's write buffer is.

use super::{Action, ClusterStat, Connection, RouterStat, Upstream, UpstreamId};
use crate::codec::stream::EndedTries;
use crate::stats::Stat;
use crate::stream::Direction;
use std::sync::Arc;

/// The flow control of a try's upstream connection.
pub(super) struct Flow {
  id: UpstreamId,
  cluster: Arc<str>,
  /// The try's response began, so that read disables apply at once.
  started: bool,
  /// Read disables waiting for the response to begin, `deferred_read_disabling_count_`.
  deferred: u32,
  /// The upstream connection's read disables, which its release or close undoes.
  paused: u32,
  /// The downstream read disables of the upstream connection's backups,
  /// `downstream_data_disabled_`.
  backed_up: u32,
  /// The try's response is complete, so that the router has let go of the try and its reads stop
  /// and go on no more.
  done: bool,
}

/// The request body a try's upstream request holds until its connection is ready, or until the
/// upstream accepts its upgrade: the upstream filter manager's buffered request data, whose high
/// watermark is the stream's buffer limit.
#[derive(Default)]
pub(super) struct HeldRequest {
  id: UpstreamId,
  bytes: u64,
  /// The connection pool has the try wait for its connection. Until it says so, the connection
  /// may be one it has at hand, which the router gets before it sends any of the body.
  pending: bool,
  /// The cluster charged for the backup of a body over the limit.
  backed_up: Option<Arc<str>>,
}

impl Connection {
  /// The try's upstream request holds `len` more bytes of the request body if its connection is
  /// not ready or it waits for the upstream to accept an upgrade.
  pub(super) fn hold_request_body(&mut self, len: u64) {
    let Some(stream) = self.stream.as_ref() else {
      return;
    };
    let id = match self.upstream {
      Upstream::Connecting { id, .. } => id,
      Upstream::Ready { id } if stream.held.is_some() => id,
      _ => return,
    };
    self.held_request_of(id).bytes += len;
    self.back_up_held_request();
  }

  /// The connection pool has the try `id` wait for its connection: the body sent to it so far is
  /// held.
  pub(super) fn hold_request_pending(&mut self, id: UpstreamId) {
    self.held_request_of(id).pending = true;
    self.back_up_held_request();
  }

  fn held_request_of(&mut self, id: UpstreamId) -> &mut HeldRequest {
    if self.held_request.id != id {
      self.release_request_body();
      self.held_request.id = id;
    }
    &mut self.held_request
  }

  /// Over the limit, the held body's backup stops reads from the downstream,
  /// `disableDataFromDownstreamForFlowControl`.
  fn back_up_held_request(&mut self) {
    let Some(stream) = self.stream.as_ref() else {
      return;
    };
    let h = &self.held_request;
    let held = h.pending || matches!(self.upstream, Upstream::Ready { .. });
    let limit = stream.upstream_buffer_limit;
    if !held || h.backed_up.is_some() || limit == 0 || h.bytes <= limit {
      return;
    }
    let Some((_, cluster)) = stream.forwarded.as_ref() else {
      return;
    };
    let cluster = cluster.clone();
    self.held_request.backed_up = Some(cluster.clone());
    self.flow_stat(cluster, ClusterStat::FlowControlBackedUp);
    self.downstream_read_disable(true);
  }

  /// The upstream request let go of the request body it held, `requestDataDrained`, or is gone,
  /// `UpstreamRequest::cleanUp`: the reads its backup stopped go on.
  fn release_request_body(&mut self) {
    if let Some(cluster) = std::mem::take(&mut self.held_request).backed_up {
      self.flow_stat(cluster, ClusterStat::FlowControlDrained);
      self.downstream_read_disable(false);
    }
  }

  /// Lets go of the request body held for a try whose connection is ready with no upgrade to wait
  /// for, or that is gone.
  pub(super) fn settle_held_request(&mut self) {
    if self.held_request.bytes == 0 {
      return;
    }
    let id = self.held_request.id;
    let holding = match self.upstream {
      Upstream::Connecting { id: current, .. } => current == id,
      Upstream::Ready { id: current } => {
        current == id && self.stream.as_ref().is_some_and(|s| s.held.is_some())
      },
      Upstream::None => false,
    };
    if !holding {
      self.release_request_body();
    }
  }

  /// The try on `id` is ready, `addDownstreamWatermarkCallbacks`: it hears of the downstream
  /// connection's backup that is going on.
  pub(super) fn flow_begin(&mut self, id: UpstreamId) {
    let Some((_, cluster)) = self.stream.as_ref().and_then(|s| s.forwarded.as_ref()) else {
      return;
    };
    self.flows.push(Flow {
      id,
      cluster: cluster.clone(),
      started: false,
      deferred: 0,
      paused: 0,
      backed_up: 0,
      done: false,
    });
    if self.downstream_above && self.flow_live() {
      self.flow_disable(id, true);
    }
  }

  /// A body a filter streams went over the buffer limit, or drained: for a request,
  /// `onDecoderFilterAboveWriteBufferHighWatermark` stops reads from the downstream; for a
  /// response, `callEncoderFilterHighWatermarkCallbacks` stops reads from the tries' upstream
  /// connections.
  pub(super) fn on_filter_watermark(&mut self, direction: Direction, above: bool) {
    let count = match direction {
      Direction::Decode => &mut self.filter_read_disables,
      Direction::Encode => &mut self.encoder_filter_aboves,
    };
    if above {
      *count += 1;
    } else if *count > 0 {
      *count -= 1;
    } else {
      return;
    }
    if direction == Direction::Decode {
      self.downstream_read_disable(above);
      return;
    }
    let ids: Vec<UpstreamId> = self.flows.iter().map(|f| f.id).collect();
    for id in ids {
      self.flow_disable(id, above);
    }
  }

  /// The stream is over with its filter's backpressure on: the HTTP/1 codec undoes the stream's
  /// read disables as it lets the stream go, without counting them.
  pub(super) fn end_filter_backpressure(&mut self) {
    self.encoder_filter_aboves = 0;
    let disables = std::mem::take(&mut self.filter_read_disables);
    if !self.closed && !self.is_multiplexed() {
      for _ in 0 .. disables {
        self.actions.push(Action::DownstreamReadDisable(false));
      }
    }
  }

  /// The stream hears of the downstream connection's watermarks until its response is complete,
  /// as Envoy's codec tells only the streams that still encode.
  fn flow_live(&self) -> bool {
    self
      .stream
      .as_ref()
      .is_some_and(|s| !s.chain.response_ended())
  }

  /// The downstream connection's write buffer went over its high watermark, or back under its
  /// low one: the tries' reads stop or go on, `DownstreamWatermarkManager`.
  pub fn on_downstream_watermark(&mut self, above: bool) -> Vec<Action> {
    if std::mem::replace(&mut self.downstream_above, above) != above && self.flow_live() {
      let ids: Vec<UpstreamId> = self.flows.iter().map(|f| f.id).collect();
      for id in ids {
        self.flow_disable(id, above);
      }
    }
    self.take_actions()
  }

  /// The stream's response body waiting for the HTTP/2 client's windows went over its high
  /// watermark, or back to its low one: the tries' reads stop or go on, as the pending data of a
  /// stream of Envoy's codec raise its watermark callbacks. The codec took output `at`, so that the
  /// tries of `ended` that ended after it were still the router's.
  pub fn on_send_watermark(&mut self, above: bool, ended: &EndedTries, at: usize) -> Vec<Action> {
    if std::mem::replace(&mut self.send_above, above) != above {
      if self.flow_live() {
        let ids: smallvec::SmallVec<[UpstreamId; 2]> = self.flows.iter().map(|f| f.id).collect();
        for id in ids {
          self.flow_disable(id, above);
        }
      }
      // The router heard of it before it let go of the tries that ended after the output, whose
      // responses were complete, so that their reads were over.
      for (_, end, cluster) in ended {
        if *end > at {
          self.flow_stat(
            cluster.clone(),
            if above {
              ClusterStat::FlowControlPausedReading
            } else {
              ClusterStat::FlowControlResumedReading
            },
          );
        }
      }
    }
    self.take_actions()
  }

  /// `readDisableOrDefer`: a try whose response has not begun reads on until it does.
  fn flow_disable(&mut self, id: UpstreamId, disable: bool) {
    let Some(f) = self.flows.iter_mut().find(|f| f.id == id && !f.done) else {
      return;
    };
    let stat = if disable {
      if !f.started {
        f.deferred += 1;
        return;
      }
      f.paused += 1;
      ClusterStat::FlowControlPausedReading
    } else if f.deferred > 0 {
      f.deferred -= 1;
      return;
    } else if f.paused > 0 {
      f.paused -= 1;
      ClusterStat::FlowControlResumedReading
    } else {
      return;
    };
    let cluster = f.cluster.clone();
    self.flow_stat(cluster, stat);
    self
      .actions
      .push(Action::UpstreamReadDisable { id, disable });
  }

  /// The response of the try on `id` is complete: the router takes the try off its list before the
  /// end goes through the filters.
  pub(super) fn flow_done(&mut self, id: UpstreamId) {
    if let Some(f) = self.flows.iter_mut().find(|f| f.id == id) {
      f.done = true;
      if let super::DownstreamCodec::Stream(s) = &mut self.codec {
        s.mark_ended(id, f.cluster.clone());
      }
    }
  }

  /// The response of the try on `id` began, `maybeHandleDeferredReadDisable`: the read disables
  /// that waited for it apply.
  pub(super) fn flow_started(&mut self, id: UpstreamId) {
    let Some(f) = self.flows.iter_mut().find(|f| f.id == id) else {
      return;
    };
    f.started = true;
    let deferred = std::mem::take(&mut f.deferred);
    f.paused += deferred;
    let cluster = f.cluster.clone();
    for _ in 0 .. deferred {
      self.flow_stat(cluster.clone(), ClusterStat::FlowControlPausedReading);
      self
        .actions
        .push(Action::UpstreamReadDisable { id, disable: true });
    }
  }

  /// The upstream connection `id` went over its write buffer's high watermark, or back under its
  /// low one: reads from the downstream stop or go on, `disableDataFromDownstreamForFlowControl`
  /// and `enableDataFromDownstreamForFlowControl`.
  pub fn on_upstream_watermark(&mut self, id: UpstreamId, above: bool) -> Vec<Action> {
    if self.is_shadow(id) {
      self.on_shadow_watermark(id, above);
    } else if self.is_callout(id) {
      self.on_callout_watermark(id, above);
    } else {
      self.upstream_backup(id, above);
    }
    self.take_actions()
  }

  /// The request body of the try's HTTP/2 stream waiting for the upstream's windows went over its
  /// high watermark, or back to its low one, which the stream's callbacks hear of as they do of
  /// the connection's.
  pub(super) fn take_send_backups(&mut self) {
    let Some(id) = self.upstream.id() else {
      return;
    };
    for above in self.client.take_send_watermarks() {
      self.upstream_backup(id, above);
    }
  }

  fn upstream_backup(&mut self, id: UpstreamId, above: bool) {
    if let Some(f) = self.flows.iter_mut().find(|f| f.id == id) {
      if above {
        f.backed_up += 1;
        let cluster = f.cluster.clone();
        self.flow_stat(cluster, ClusterStat::FlowControlBackedUp);
        self.downstream_read_disable(true);
      } else if f.backed_up > 0 {
        f.backed_up -= 1;
        let cluster = f.cluster.clone();
        self.flow_stat(cluster, ClusterStat::FlowControlDrained);
        self.downstream_read_disable(false);
      }
    }
  }

  /// `onDecoderFilterAboveWriteBufferHighWatermark` and
  /// `onDecoderFilterBelowWriteBufferLowWatermark`.
  pub(super) fn downstream_read_disable(&mut self, disable: bool) {
    if !self.closed {
      self.actions.push(Action::DownstreamReadDisable(disable));
    }
    self.shared.settings.stats.inc(
      if disable {
        Stat::DownstreamFlowControlPausedReadingTotal
      } else {
        Stat::DownstreamFlowControlResumedReadingTotal
      },
    );
  }

  /// The upstream connection `id` is released or closed, `UpstreamRequest::cleanUp`: the
  /// downstream reads its backups stopped go on.
  pub(super) fn flow_end(&mut self, id: UpstreamId) {
    let Some(i) = self.flows.iter().position(|f| f.id == id) else {
      return;
    };
    let f = self.flows.swap_remove(i);
    for _ in 0 .. f.backed_up {
      self.downstream_read_disable(false);
      self.flow_stat(f.cluster.clone(), ClusterStat::FlowControlDrained);
    }
  }

  /// Ends the flow control of the upstream connections that the actions release or close.
  pub(super) fn end_flows(&mut self) {
    if self.flows.is_empty() {
      return;
    }
    let ended: smallvec::SmallVec<[UpstreamId; 2]> = self
      .actions
      .iter()
      .filter_map(|a| match a {
        Action::UpstreamRelease(id) | Action::UpstreamClose(id) => Some(*id),
        _ => None,
      })
      .collect();
    for id in ended {
      self.flow_end(id);
    }
  }

  pub(super) fn flow_stat(&mut self, cluster: Arc<str>, stat: ClusterStat) {
    self
      .actions
      .push(Action::RouterStat(RouterStat::Cluster { cluster, stat }));
  }
}
