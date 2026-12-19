//! The router's stats of the clusters, hosts, virtual clusters and routes that requests go to,
//! which Envoy keeps: the connection says what to charge where the router charges it.

use super::{Action, Connection, Upstream, UpstreamFailure, UpstreamId};
use crate::headers::HeaderMap;
use crate::router::{RetryStatus, StatNames};
use crate::stats::Stat;
use std::sync::Arc;

/// A charge of the router's stats that Envoy keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterStat {
  /// `chargeResponseStat` of a response's `status` in the stats of `cluster` and of the names'
  /// virtual host, virtual cluster and route, and again under the alt stat name. The host of the
  /// upstream connection `id`, if any, gave the response; `canary` is whether the response says
  /// the host is a canary.
  Code {
    cluster: Arc<str>,
    names: Arc<StatNames>,
    id: Option<UpstreamId>,
    status: u32,
    canary: bool,
  },
  /// `chargeBasicResponseStat` under `retry.` of a response that the request is retried for.
  RetriedCode {
    cluster: Arc<str>,
    status: u32,
    exclude: bool,
  },
  /// `chargeResponseTiming` of the time from the end of the request to the end of the response,
  /// under the names that [`RouterStat::Code`] charges.
  Time {
    cluster: Arc<str>,
    names: Arc<StatNames>,
    id: Option<UpstreamId>,
    ms: u64,
    canary: bool,
  },
  Cluster {
    cluster: Arc<str>,
    stat: ClusterStat,
  },
  /// A counter of the names' virtual cluster and route.
  Route {
    names: Arc<StatNames>,
    stat: RouteStat,
  },
  /// A counter of the host of the upstream connection.
  Host { id: UpstreamId, stat: HostStat },
  /// A counter of a cluster by its name in the cluster's stats, which a filter charges.
  Counter { cluster: Arc<str>, name: Arc<str> },
  /// One of the gRPC stats of a cluster that a filter charges, of gRPC-Web if `web`.
  Grpc {
    names: Arc<crate::filter::GrpcStatNames>,
    web: bool,
    stat: crate::filter::GrpcStat,
  },
}

/// The counters of a cluster's traffic stats that the router charges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterStat {
  Timeout,
  PerTryTimeout,
  PerTryIdleTimeout,
  Retry,
  RetrySuccess,
  RetryLimitExceeded,
  RetryOverflow,
  RetryBackoffExponential,
  RetryBackoffRatelimited,
  MaxDurationReached,
  InternalRedirectSucceeded,
  InternalRedirectFailed,
  RetryOrShadowAbandoned,
  FlowControlPausedReading,
  FlowControlResumedReading,
  FlowControlBackedUp,
  FlowControlDrained,
  /// `upstream_rq_total`, which the TCP connection pool charges once for each connection it hands
  /// out, and the module for each stream that joins a shared HTTP/2 connection.
  RqTotal,
  /// `upstream_rq_rx_reset` and `upstream_rq_tx_reset`, which Envoy's HTTP/2 pool charges for a
  /// stream reset by the peer or by Envoy.
  RxReset,
  TxReset,
}

/// The counters of `VirtualClusterStats` and `RouteStats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteStat {
  Total,
  Timeout,
  Retry,
  RetrySuccess,
  RetryLimitExceeded,
  RetryOverflow,
}

/// The counters of a host's stats that the router charges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostStat {
  Success,
  Error,
  Timeout,
}

impl Connection {
  fn router_stat(&mut self, stat: RouterStat) {
    self.actions.push(Action::RouterStat(stat));
  }

  /// The cluster the router forwarded the stream to, and the names of its stats.
  fn stat_target(&self) -> Option<(Arc<str>, Arc<StatNames>)> {
    let stream = self.stream.as_ref()?;
    let (_, cluster) = stream.forwarded.as_ref()?;
    Some((cluster.clone(), stream.stat_names.clone()))
  }

  /// `chargeUpstreamCode`: a response from the host of `id`, if any, or the router's for it.
  pub(super) fn charge_code(&mut self, id: Option<UpstreamId>, status: u32, canary: bool) {
    self.charge_code_in(None, id, status, canary);
  }

  /// [`Connection::charge_code`] in the stats of `cluster` rather than the stream's, if given.
  pub(super) fn charge_code_in(
    &mut self,
    cluster: Option<Arc<str>>,
    id: Option<UpstreamId>,
    status: u32,
    canary: bool,
  ) {
    if self.shared.settings.router.dynamic_stats_disabled || self.health_check() {
      return;
    }
    let Some((target, names)) = self.stat_target() else {
      return;
    };
    let cluster = cluster.unwrap_or(target);
    self.router_stat(RouterStat::Code {
      cluster,
      names,
      id,
      status,
      canary,
    });
    if let (Some(id), 500 ..= 599) = (id, status) {
      self.charge_host(id, HostStat::Error);
    }
  }

  /// `chargeUpstreamAbort`: the try on `id` ended without a response, which the router answers
  /// with `status` unless the response started, as an informational response starts it for the
  /// router.
  pub(super) fn charge_abort(&mut self, id: Option<UpstreamId>, status: u32) {
    let informational = self.stream.as_ref().is_some_and(|s| s.informational);
    if informational || self.response_started() {
      let deferred = self
        .stream
        .as_mut()
        .is_some_and(|s| std::mem::take(&mut s.grpc_deferred));
      if deferred {
        if let Some(id) = id {
          self.charge_host(id, HostStat::Error);
        }
        let stats = &self.shared.settings.stats;
        stats.inc(Stat::RqResetAfterDownstreamResponseStarted);
      }
      return;
    }
    self.charge_code(id, status, false);
    if let Some(id) = id.filter(|_| !(500 ..= 599).contains(&status)) {
      self.charge_host(id, HostStat::Error);
    }
  }

  /// The response headers of the try on `id`, which the router forwards: `chargeUpstreamCode` and
  /// `handleNon5xxResponseHeaders`.
  pub(super) fn charge_response_headers(
    &mut self,
    id: Option<UpstreamId>,
    h: &HeaderMap,
    end: bool,
  ) {
    let status = super::status_code(h).unwrap_or_default();
    let canary = h.get(b"x-envoy-upstream-canary") == Some(&b"true"[..]);
    let grpc = match self.stream.as_mut() {
      Some(s) => {
        s.canary = canary;
        s.chain
          .state()
          .request_headers
          .as_ref()
          .is_some_and(crate::router::is_grpc_request)
      },
      None => return,
    };
    self.charge_code(id, status, canary);
    let Some(id) = id.filter(|_| !(500 ..= 599).contains(&status)) else {
      return;
    };
    if !grpc {
      self.charge_host(id, HostStat::Success);
    } else if end {
      self.charge_grpc_status(id, h);
    } else if let Some(s) = self.stream.as_mut() {
      s.grpc_deferred = true;
    }
  }

  /// The `grpc-status` of the response on `id`, in its headers or trailers, says whether the host
  /// succeeded.
  pub(super) fn charge_grpc_status(&mut self, id: UpstreamId, h: &HeaderMap) {
    self.charge_host(id, grpc_host_stat(h));
  }

  /// The trailers of the response on `id` decide the gRPC success that its headers deferred.
  pub(super) fn charge_trailers(&mut self, id: Option<UpstreamId>, trailers: &HeaderMap) {
    let deferred = self
      .stream
      .as_mut()
      .is_some_and(|s| std::mem::take(&mut s.grpc_deferred));
    if let (true, Some(id)) = (deferred, id) {
      self.charge_grpc_status(id, trailers);
    }
  }

  /// `onUpstreamComplete`: the response on `id` ended, so the time since the request ended goes to
  /// the `upstream_rq_time` histograms, if the request did end.
  pub(super) fn charge_response_time(&mut self, id: Option<UpstreamId>) {
    if self.shared.settings.router.dynamic_stats_disabled || self.health_check() {
      return;
    }
    let now = self.shared.env.now_millis();
    let Some((cluster, names)) = self.stat_target() else {
      return;
    };
    let Some(stream) = self.stream.as_ref() else {
      return;
    };
    let Some(complete) = stream.request_complete_ms else {
      return;
    };
    let canary = stream.canary;
    self.router_stat(RouterStat::Time {
      cluster,
      names,
      id,
      ms: now.saturating_sub(complete),
      canary,
    });
  }

  /// A response from the host of `id` that the request is retried for.
  pub(super) fn charge_retried(&mut self, id: Option<UpstreamId>, status: u32) {
    if let Some(id) = id {
      self.charge_host(id, HostStat::Error);
    }
    if let Some((cluster, names)) = self.stat_target() {
      self.router_stat(RouterStat::RetriedCode {
        cluster,
        status,
        exclude: names.exclude_code_stats,
      });
    }
  }

  pub(super) fn charge_host(&mut self, id: UpstreamId, stat: HostStat) {
    self.router_stat(RouterStat::Host { id, stat });
  }

  pub(super) fn charge_cluster(&mut self, stat: ClusterStat) {
    if let Some((cluster, _)) = self.stat_target() {
      self.router_stat(RouterStat::Cluster { cluster, stat });
    }
  }

  pub(super) fn charge_route(&mut self, stat: RouteStat) {
    if let Some((_, names)) = self.stat_target() {
      if !names.virtual_cluster.is_empty() || !names.route.is_empty() {
        self.router_stat(RouterStat::Route { names, stat });
      }
    }
  }

  /// `INC_RETRY_STATS`.
  fn charge_retry_stat(&mut self, cluster: ClusterStat, route: RouteStat) {
    self.charge_cluster(cluster);
    self.charge_route(route);
  }

  /// `updateStatsOnNoRetry`.
  pub(super) fn charge_no_retry(&mut self, status: &RetryStatus) {
    match status {
      RetryStatus::No if self.stream.as_ref().is_some_and(|s| s.is_retry()) => {
        self.charge_retry_stat(ClusterStat::RetrySuccess, RouteStat::RetrySuccess);
      },
      RetryStatus::LimitExceeded => {
        self.charge_retry_stat(
          ClusterStat::RetryLimitExceeded,
          RouteStat::RetryLimitExceeded,
        );
      },
      RetryStatus::Overflow => {
        self.charge_retry_stat(ClusterStat::RetryOverflow, RouteStat::RetryOverflow);
      },
      _ => {},
    }
  }

  /// `RetryStateImpl::shouldRetry`'s circuit breaker: gives back what the previous retry held and,
  /// for a retry, takes the cluster's retries resource, which the request holds until it ends or is
  /// retried again. The breaker is asked before `upstream.use_retry`, so a retry that the runtime
  /// turns down still overflows an open one.
  pub(super) fn gate_retry(&mut self, status: RetryStatus) -> RetryStatus {
    let Some(stream) = self.stream.as_mut() else {
      return status;
    };
    stream.retry_lease = None;
    if !matches!(status, RetryStatus::Yes { .. } | RetryStatus::NoRuntime) {
      return status;
    }
    let Some((selected, cluster)) = stream.forwarded.as_ref() else {
      return status;
    };
    let high_priority = stream.routes.high_priority(selected);
    use crate::downstream::RetryBreaker;
    match crate::downstream::acquire_cluster_retry(cluster, high_priority) {
      RetryBreaker::Closed(lease) => {
        if matches!(status, RetryStatus::Yes { .. }) {
          stream.retry_lease = lease;
        }
        status
      },
      RetryBreaker::Open => RetryStatus::Overflow,
    }
  }

  /// The pool's `onPoolReady`: takes the cluster's requests resource for the try on the connection
  /// `id`, which the request holds until its next try or its end. If the circuit breaker is open,
  /// the connection goes back and the try fails with an overflow, and this returns true.
  pub(super) fn gate_request(&mut self, id: UpstreamId) -> bool {
    let Some(stream) = self.stream.as_mut() else {
      return false;
    };
    stream.request_lease = None;
    let Some((selected, cluster)) = stream.forwarded.as_ref() else {
      return false;
    };
    let high_priority = stream.routes.high_priority(selected);
    use crate::downstream::RetryBreaker;
    match crate::downstream::acquire_cluster_request(cluster, high_priority) {
      RetryBreaker::Closed(lease) => {
        stream.request_lease = lease;
        false
      },
      RetryBreaker::Open => {
        match self.resumed.take() {
          Some((_, session)) => {
            self.parked.push((id, session));
            self.actions.push(Action::UpstreamPark(id));
          },
          None => self.actions.push(Action::UpstreamClose(id)),
        }
        self.upstream_failure(id, UpstreamFailure::Overflow, "");
        self.connect_began(id);
        true
      },
    }
  }

  /// `updateStatsOnDoRetry`.
  pub(super) fn charge_do_retry(&mut self, ratelimited: bool) {
    self.charge_retry_stat(ClusterStat::Retry, RouteStat::Retry);
    self.charge_cluster(
      if ratelimited {
        ClusterStat::RetryBackoffRatelimited
      } else {
        ClusterStat::RetryBackoffExponential
      },
    );
  }

  /// `onResponseTimeout`: each try in flight timed out, and each that awaits its response headers
  /// ends with the router's `status`.
  pub(super) fn charge_route_timeout(&mut self, status: u32) {
    let Some(stream) = self.stream.as_ref() else {
      return;
    };
    let awaiting = stream.chain.state().info.timing.first_upstream_rx.is_none();
    let host = |u: &Upstream| match u {
      Upstream::Ready { id } => Some(*id),
      _ => None,
    };
    let mut tries = Vec::new();
    if !matches!(self.upstream, Upstream::None) {
      tries.push((host(&self.upstream), awaiting));
    }
    for h in &self.hedges {
      if !matches!(h.upstream, Upstream::None) {
        tries.push((host(&h.upstream), true));
      }
    }
    for (id, awaiting) in tries {
      self.charge_cluster(ClusterStat::Timeout);
      self.charge_route(RouteStat::Timeout);
      if let Some(id) = id {
        self.charge_host(id, HostStat::Timeout);
      }
      if awaiting {
        self.charge_abort(id, status);
      }
    }
  }
}

fn grpc_host_stat(h: &HeaderMap) -> HostStat {
  let success = h
    .get(b"grpc-status")
    .is_some_and(|v| super::grpc_to_http_status(v) < 500);
  if success {
    HostStat::Success
  } else {
    HostStat::Error
  }
}

/// The router's stats of a request that a cluster's async client sends, a mirror or a callout. Its
/// router has no virtual host, virtual cluster or route, always charges dynamic stats and sees the
/// request as internal when the async client marks it so. A host is that of the request's upstream
/// connection, if it has one.
pub(super) struct AsyncStats {
  cluster: Arc<str>,
  internal: bool,
  pub(super) grpc: bool,
  canary: bool,
  /// The response's gRPC success waits for its trailers.
  grpc_deferred: bool,
  informational: bool,
}

impl AsyncStats {
  pub(super) fn cluster(&self) -> &str {
    &self.cluster
  }

  pub(super) fn cluster_name(&self) -> Arc<str> {
    self.cluster.clone()
  }

  pub(super) fn new(cluster: impl Into<Arc<str>>, grpc: bool, internal: bool) -> Self {
    Self {
      cluster: cluster.into(),
      internal,
      grpc,
      canary: false,
      grpc_deferred: false,
      informational: false,
    }
  }

  fn names(&self) -> Arc<StatNames> {
    Arc::new(StatNames {
      internal: self.internal,
      ..StatNames::default()
    })
  }

  fn host(out: &mut Vec<Action>, id: UpstreamId, stat: HostStat) {
    out.push(Action::RouterStat(RouterStat::Host { id, stat }));
  }

  /// `chargeUpstreamCode`.
  pub(super) fn code(
    &self,
    out: &mut Vec<Action>,
    id: Option<UpstreamId>,
    status: u32,
    canary: bool,
  ) {
    out.push(Action::RouterStat(RouterStat::Code {
      cluster: self.cluster.clone(),
      names: self.names(),
      id,
      status,
      canary,
    }));
    if let (Some(id), 500 ..= 599) = (id, status) {
      Self::host(out, id, HostStat::Error);
    }
  }

  /// `chargeUpstreamAbort`: the request ended without a response, which the router answers with
  /// `status` unless the response `started` or was informational.
  pub(super) fn abort(
    &mut self,
    out: &mut Vec<Action>,
    id: Option<UpstreamId>,
    status: u32,
    started: bool,
  ) {
    if started || self.informational {
      if let (true, Some(id)) = (std::mem::take(&mut self.grpc_deferred), id) {
        Self::host(out, id, HostStat::Error);
      }
      return;
    }
    self.code(out, id, status, false);
    if let Some(id) = id.filter(|_| !(500 ..= 599).contains(&status)) {
      Self::host(out, id, HostStat::Error);
    }
  }

  /// The connection could not be had.
  pub(super) fn failure(
    &mut self,
    out: &mut Vec<Action>,
    id: UpstreamId,
    failure: UpstreamFailure,
  ) {
    match failure {
      // There is no cluster to charge.
      UpstreamFailure::ClusterNotFound => {},
      UpstreamFailure::NoHealthyUpstream => self.code(out, None, 503, false),
      _ => self.abort(out, Some(id), 503, false),
    }
  }

  /// A response's informational or final headers: `chargeUpstreamCode`, and for final ones
  /// `handleNon5xxResponseHeaders`.
  pub(super) fn headers(
    &mut self,
    out: &mut Vec<Action>,
    id: UpstreamId,
    h: &HeaderMap,
    end: bool,
  ) {
    let status = super::status_code(h).unwrap_or_default();
    if status < 200 {
      // `CodecBridge::decode1xxHeaders` gives the router only the first.
      if !std::mem::replace(&mut self.informational, true) {
        self.code(out, Some(id), status, false);
      }
      return;
    }
    self.canary = h.get(b"x-envoy-upstream-canary") == Some(&b"true"[..]);
    self.code(out, Some(id), status, self.canary);
    if status >= 500 {
      return;
    }
    if !self.grpc {
      Self::host(out, id, HostStat::Success);
    } else if end {
      Self::host(out, id, grpc_host_stat(h));
    } else {
      self.grpc_deferred = true;
    }
  }

  pub(super) fn trailers(&mut self, out: &mut Vec<Action>, id: UpstreamId, trailers: &HeaderMap) {
    if std::mem::take(&mut self.grpc_deferred) {
      Self::host(out, id, grpc_host_stat(trailers));
    }
  }

  /// `onResponseTimeout`.
  pub(super) fn timeout(&mut self, out: &mut Vec<Action>, id: Option<UpstreamId>, started: bool) {
    out.push(Action::RouterStat(RouterStat::Cluster {
      cluster: self.cluster.clone(),
      stat: ClusterStat::Timeout,
    }));
    if let Some(id) = id {
      Self::host(out, id, HostStat::Timeout);
    }
    if !started {
      self.abort(out, id, 504, false);
    }
  }

  /// The request is tried again, and what the last try's response said is forgotten.
  pub(super) fn next_try(&mut self) {
    self.canary = false;
    self.grpc_deferred = false;
    self.informational = false;
  }

  /// A stat of the request's cluster.
  pub(super) fn cluster_stat(&self, out: &mut Vec<Action>, stat: ClusterStat) {
    out.push(Action::RouterStat(RouterStat::Cluster {
      cluster: self.cluster.clone(),
      stat,
    }));
  }

  /// The try that got a response with `status` is retried.
  pub(super) fn retried(&self, out: &mut Vec<Action>, id: UpstreamId, status: u32) {
    Self::host(out, id, HostStat::Error);
    out.push(Action::RouterStat(RouterStat::RetriedCode {
      cluster: self.cluster.clone(),
      status,
      exclude: false,
    }));
  }

  /// The try that ended without a response is retried.
  pub(super) fn retried_reset(&self, out: &mut Vec<Action>, id: UpstreamId) {
    Self::host(out, id, HostStat::Error);
  }

  /// `onPerTryTimeout`.
  pub(super) fn per_try_timeout(&self, out: &mut Vec<Action>, id: Option<UpstreamId>) {
    self.cluster_stat(out, ClusterStat::PerTryTimeout);
    if let Some(id) = id {
      Self::host(out, id, HostStat::Timeout);
    }
  }

  /// `onUpstreamComplete`: the response ended, `ms` after the request did.
  pub(super) fn complete(&self, out: &mut Vec<Action>, id: UpstreamId, ms: u64) {
    out.push(Action::RouterStat(RouterStat::Time {
      cluster: self.cluster.clone(),
      names: self.names(),
      id: Some(id),
      ms,
      canary: self.canary,
    }));
  }
}
