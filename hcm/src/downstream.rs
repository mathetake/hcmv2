//! The downstream connection, as the network filter that runs HCM v2 sees it, for filters to
//! reach while the connection is driven.

use crate::metrics::Update;
use envoy_proxy_dynamic_modules_rust_sdk::abi::{
  envoy_dynamic_module_type_attribute_id as Id,
  envoy_dynamic_module_type_metrics_result as MetricsResult,
  envoy_dynamic_module_type_socket_option_state as State,
};
pub use envoy_proxy_dynamic_modules_rust_sdk::network::ClusterUpstreamHttpProtocolOptions;
use envoy_proxy_dynamic_modules_rust_sdk::network::EnvoySlice;
use smallvec::SmallVec;

pub type UpstreamHttpOptions = ClusterUpstreamHttpProtocolOptions;
use std::cell::Cell;
use std::ptr::NonNull;

/// What a unit of a cluster's retries or requests resource is held by, which gives it back when
/// dropped.
#[derive(Debug)]
pub enum RetryLease {
  Envoy(#[allow(dead_code)] envoy_proxy_dynamic_modules_rust_sdk::network::ClusterResource),
  #[cfg(any(test, fuzzing))]
  Test(#[allow(dead_code)] Box<dyn std::any::Any + Send>),
}

pub type HttpProtocol =
  envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_http_protocol;

/// The versions of HTTP a cluster picks for a request, most preferred first.
pub type HttpProtocols = SmallVec<[HttpProtocol; 4]>;

pub trait DownstreamConnection {
  /// `get_filter_state_bytes` of the connection's filter state.
  fn filter_state_bytes(&self, key: &str) -> Option<Vec<u8>>;
  /// `get_filter_state_typed` of the connection's filter state.
  fn filter_state_serialized(&self, key: &str) -> Option<Vec<u8>>;
  fn set_filter_state_bytes(&mut self, key: &str, value: &[u8]) -> bool;
  fn set_filter_state_typed(&mut self, key: &str, value: &[u8]) -> bool;
  /// The connection's attribute, as `get_attribute_string` gives it.
  fn attribute_string(&self, id: Id) -> Option<Vec<u8>>;
  fn attribute_int(&self, id: Id) -> Option<u64>;
  fn attribute_bool(&self, id: Id) -> Option<bool>;
  /// The cluster manager has the cluster.
  fn cluster_exists(&self, name: &str) -> bool;
  /// The cluster's total, healthy and degraded hosts at `priority`, if it has the priority.
  fn cluster_host_count(&self, name: &str, priority: u32) -> Option<(usize, usize, usize)>;
  /// The versions of HTTP the cluster's HTTP protocol options pick for a request of `downstream`.
  fn cluster_upstream_http_protocols(
    &self,
    name: &str,
    downstream: HttpProtocol,
  ) -> Option<HttpProtocols>;
  /// What the cluster's `upstream_http_protocol_options` ask the router to do for each request.
  fn cluster_upstream_http_protocol_options(&self, name: &str) -> Option<UpstreamHttpOptions>;
  /// Takes one unit of the cluster's retries resource, which its circuit breaker limits, held until
  /// the lease drops. `None` if the circuit breaker is open.
  fn acquire_cluster_retry(&mut self, name: &str, high_priority: bool) -> Option<RetryLease>;
  /// Takes one unit of the cluster's requests resource, which its circuit breaker limits with
  /// `max_requests`, held until the lease drops. `None` if the circuit breaker is open.
  fn acquire_cluster_request(&mut self, name: &str, high_priority: bool) -> Option<RetryLease>;
  /// The host the cluster's load balancer picks with `options`: its id if it is one of `hosts`,
  /// or else its address. `None` if it picks none.
  fn cluster_choose_host(
    &mut self,
    name: &str,
    options: &crate::connection::ConnectOptions,
    hosts: &[u64],
  ) -> Option<Result<u64, String>>;
  /// The pool started draining the upstream connection `id`, so no new streams go on it.
  fn upstream_is_draining(&self, id: crate::connection::UpstreamId) -> bool;
  /// Has Envoy make a request's retry priority of a serialized `RetryPolicy.RetryPriority` and
  /// the policy's retries. `None` if Envoy cannot make it.
  fn new_retry_priority(&mut self, config: &[u8], max_retries: u32) -> Option<u64>;
  /// Tells the retry priority that its request goes to the host of the upstream connection `id`.
  fn retry_priority_host_attempted(&mut self, priority: u64, id: crate::connection::UpstreamId);
  fn delete_retry_priority(&mut self, priority: u64);
  /// The index of the worker thread the connection runs on.
  fn worker_index(&self) -> u32;
  /// Envoy asks the connection to drain and close now, as the HCM's `shouldDrainClose`.
  fn should_drain_close(&mut self, ramp_factor: f64) -> bool;
  /// The server fails its health checks, as after `POST /healthcheck/fail`.
  fn health_check_failed(&mut self) -> bool;
  /// The state of the overload manager's action `name`, from 0 to 1.
  fn overload_action_state(&mut self, name: &str) -> f64;
  /// Updates the network filter's metric `id`.
  fn update_metric(&mut self, id: usize, update: Update) -> MetricsResult;
  /// Adds a socket option to the connection's upstream connections from now on.
  fn add_upstream_socket_option(
    &mut self,
    level: i64,
    name: i64,
    state: State,
    value: &SocketValue,
  );
  /// Has Envoy hand over the bytes it lent for the read from `source` being handled, as slices
  /// where they are, onto `slices`.
  fn take_read(&mut self, _source: crate::body::ReadSource, _slices: &mut Vec<EnvoySlice>) {}
  /// How many of the bytes written for the client the connection has written to its socket:
  /// those handed to it less those it still holds in its write buffer. `None` where the
  /// connection does not tell what it holds.
  fn sent(&mut self) -> Option<u64> {
    None
  }
  /// Envoy's tracer of the HCM's `tracing.provider`, where the HCM has one.
  fn tracer(&mut self) -> Option<&mut dyn crate::tracing::Tracer> {
    None
  }
}

/// The value of a socket option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketValue {
  Int(i64),
  Bytes(Vec<u8>),
}

thread_local! {
  static CONNECTION: Cell<Option<NonNull<dyn DownstreamConnection>>> = const { Cell::new(None) };
}

/// Runs `f` with `connection` as the downstream connection.
pub fn scoped<R>(connection: &mut dyn DownstreamConnection, f: impl FnOnce() -> R) -> R {
  struct Restore(Option<NonNull<dyn DownstreamConnection>>);
  impl Drop for Restore {
    fn drop(&mut self) {
      CONNECTION.with(|c| c.set(self.0));
    }
  }
  // SAFETY: the pointer is only used while `connection` is borrowed, until `Restore` drops.
  let ptr: NonNull<dyn DownstreamConnection> =
    unsafe { std::mem::transmute(NonNull::from(connection)) };
  let _restore = Restore(CONNECTION.with(|c| c.replace(Some(ptr))));
  f()
}

/// Runs `f` with the downstream connection, if a [`scoped`] call set one.
pub fn with_connection<R>(f: impl FnOnce(&mut dyn DownstreamConnection) -> R) -> Option<R> {
  let ptr = CONNECTION.with(|c| c.take())?;
  struct Restore(NonNull<dyn DownstreamConnection>);
  impl Drop for Restore {
    fn drop(&mut self) {
      CONNECTION.with(|c| c.set(Some(self.0)));
    }
  }
  let restore = Restore(ptr);
  // SAFETY: `scoped` set the pointer while the connection is borrowed for it, and taking it out
  // keeps a nested call from borrowing it again.
  Some(f(unsafe { &mut *restore.0.as_ptr() }))
}

/// The cluster manager has the cluster. Without a connection, it is taken to: connecting to it
/// finds out.
pub fn cluster_exists(name: &str) -> bool {
  with_connection(|c| c.cluster_exists(name)).unwrap_or(true)
}

pub fn cluster_upstream_http_protocol_options(name: &str) -> Option<UpstreamHttpOptions> {
  with_connection(|c| c.cluster_upstream_http_protocol_options(name)).flatten()
}

/// The outcome of taking a unit of a cluster's retries resource.
pub enum RetryBreaker {
  /// Taken, if there is anything to give back.
  Closed(Option<RetryLease>),
  /// The circuit breaker is open.
  Open,
}

/// Takes a unit of the cluster's retries resource. Without a connection, nothing limits the
/// retries.
pub fn acquire_cluster_retry(name: &str, high_priority: bool) -> RetryBreaker {
  match with_connection(|c| c.acquire_cluster_retry(name, high_priority)) {
    None => RetryBreaker::Closed(None),
    Some(None) => RetryBreaker::Open,
    Some(Some(lease)) => RetryBreaker::Closed(Some(lease)),
  }
}

/// The host the cluster's load balancer picks for a stream, as the router picks one for each
/// request: one of `hosts` by its id, or another by its address. Without a connection, none.
pub fn cluster_choose_host(
  name: &str,
  options: &crate::connection::ConnectOptions,
  hosts: &[u64],
) -> Option<Result<u64, String>> {
  with_connection(|c| c.cluster_choose_host(name, options, hosts)).flatten()
}

/// A request's retry priority, `RetryStateImpl::retry_priority_`, which Envoy keeps: it is told of
/// the hosts the request goes to, and determines the priority load that the load balancer picks
/// the host of a retry with. Envoy deletes it when this drops, or with the connection.
#[derive(Debug)]
pub struct RetryPriority(u64);

impl RetryPriority {
  /// The retry priority of a serialized `RetryPolicy.RetryPriority` and the policy's retries.
  /// None without a connection, or if Envoy cannot make it.
  pub fn new(config: &[u8], max_retries: u32) -> Option<Self> {
    with_connection(|c| c.new_retry_priority(config, max_retries))
      .flatten()
      .map(Self)
  }

  /// What a connect names it with.
  pub fn id(&self) -> u64 {
    self.0
  }

  /// `onHostAttempted`: the request goes to the host of the upstream connection `id`.
  pub fn on_host_attempted(&self, id: crate::connection::UpstreamId) {
    with_connection(|c| c.retry_priority_host_attempted(self.0, id));
  }
}

impl Drop for RetryPriority {
  fn drop(&mut self) {
    with_connection(|c| c.delete_retry_priority(self.0));
  }
}

/// Whether the pool drains the upstream connection `id`. Without a connection, none drains.
pub fn upstream_is_draining(id: crate::connection::UpstreamId) -> bool {
  with_connection(|c| c.upstream_is_draining(id)).unwrap_or(false)
}

/// Takes a unit of the cluster's requests resource. Without a connection, nothing limits the
/// requests.
pub fn acquire_cluster_request(name: &str, high_priority: bool) -> RetryBreaker {
  match with_connection(|c| c.acquire_cluster_request(name, high_priority)) {
    None => RetryBreaker::Closed(None),
    Some(None) => RetryBreaker::Open,
    Some(Some(lease)) => RetryBreaker::Closed(Some(lease)),
  }
}

pub fn cluster_host_count(name: &str, priority: u32) -> Option<(usize, usize, usize)> {
  with_connection(|c| c.cluster_host_count(name, priority)).flatten()
}

pub fn cluster_upstream_http_protocols(
  name: &str,
  downstream: HttpProtocol,
) -> Option<HttpProtocols> {
  with_connection(|c| c.cluster_upstream_http_protocols(name, downstream)).flatten()
}

pub fn worker_index() -> u32 {
  with_connection(|c| c.worker_index()).unwrap_or(0)
}

/// Envoy asks the connection to drain and close now. Without a connection, it does not.
pub fn should_drain_close(ramp_factor: f64) -> bool {
  with_connection(|c| c.should_drain_close(ramp_factor)).unwrap_or(false)
}

/// The server fails its health checks. Without a connection, it does not.
pub fn health_check_failed() -> bool {
  with_connection(|c| c.health_check_failed()).unwrap_or(false)
}

/// The state of the overload manager's action `name`. Without a connection, it is inactive.
pub fn overload_action_state(name: &str) -> f64 {
  with_connection(|c| c.overload_action_state(name)).unwrap_or(0.0)
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use std::collections::HashMap;

  /// Leases from Envoy only exist in Envoy.
  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_network_filter_cluster_resource_release(
    _: *mut std::ffi::c_void,
  ) {
    unreachable!();
  }

  /// A connection's filter state of strings, and of typed objects as their serialization.
  #[derive(Default)]
  pub(crate) struct FakeConnection {
    pub bytes: HashMap<String, Vec<u8>>,
    pub typed: HashMap<String, Vec<u8>>,
    /// Keys whose typed objects the factory refuses.
    pub refused: Vec<String>,
    pub strings: HashMap<Id, Vec<u8>>,
    pub ints: HashMap<Id, u64>,
    pub bools: HashMap<Id, bool>,
    pub missing_clusters: Vec<String>,
    /// The `upstream_http_protocol_options` of the clusters.
    pub upstream_http_options: HashMap<String, UpstreamHttpOptions>,
    /// The clusters whose retries circuit breaker is open.
    pub open_retry_breakers: Vec<String>,
    /// The clusters whose requests circuit breaker is open.
    pub open_request_breakers: Vec<String>,
    /// The upstream connections that the pool drains.
    pub draining_upstreams: Vec<crate::connection::UpstreamId>,
    /// The retry priorities that were made, with their configs and retries, and that live.
    pub retry_priorities: Vec<(u64, Vec<u8>, u32)>,
    /// The hosts retry priorities were told of, by the upstream connections.
    pub retry_priority_hosts: Vec<(u64, crate::connection::UpstreamId)>,
    /// Envoy cannot make a retry priority.
    pub no_retry_priority: bool,
    pub retry_priorities_made: u64,
    /// The hosts each cluster's load balancer picks in turn, by id and address.
    pub chosen_hosts: HashMap<String, std::collections::VecDeque<(u64, String)>>,
    /// The requests held now, which the leases give back.
    pub requests_held: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// The retries held now, which the leases give back.
    pub retries_held: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// Each cluster's host counts by priority.
    pub host_counts: HashMap<String, Vec<(usize, usize, usize)>>,
    /// The clusters whose HTTP protocol options ask for HTTP/2.
    pub http2_clusters: Vec<String>,
    /// The clusters whose HTTP protocol options leave the version to ALPN, as `auto_config` does.
    pub auto_clusters: Vec<String>,
    /// The clusters whose HTTP protocol options use the downstream's protocol.
    pub downstream_protocol_clusters: Vec<String>,
    pub worker_index: u32,
    /// What `sent` gives, which a test sets as it goes.
    pub sent: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// The metrics updated, by the network filter's IDs.
    pub metrics: Vec<(usize, Update)>,
    /// The tracer, if the connection has one.
    pub tracer: Option<FakeTracer>,
    pub upstream_socket_options: Vec<(i64, i64, State, SocketValue)>,
    /// What `should_drain_close` gives.
    pub drain_close: bool,
    /// How many times `should_drain_close` was asked.
    pub drain_close_asks: u32,
    /// What `health_check_failed` gives.
    pub health_check_failed: bool,
    /// The states of the overload actions; the others are inactive.
    pub overload_actions: HashMap<String, f64>,
    /// The read Envoy hands over, from where, by the addresses and lengths of its chunks.
    pub read: Option<(crate::body::ReadSource, Vec<(usize, usize)>)>,
    /// How many times a read was handed over.
    pub reads_taken: u32,
  }

  /// A tracer that keeps what it is asked to do. Its spans are numbered from 1 on.
  #[derive(Default)]
  pub struct FakeTracer {
    /// What was done, as `start <id> ...`, `tag <id> <name>=<value>` and so on.
    pub calls: Vec<String>,
    pub spans: u64,
    /// The spans that were started and not finished.
    pub open: Vec<u64>,
    /// What starting a span and injecting its context change of the request's headers.
    pub start_changes: Vec<crate::tracing::HeaderChange>,
    pub inject_changes: Vec<crate::tracing::HeaderChange>,
    /// The tracer starts no span.
    pub no_span: bool,
    /// The spans follow the decision of their trace context, and not the local one.
    pub remote_decision: bool,
    /// The spans are not reported.
    pub not_exported: bool,
    /// The baggage the spans were given, as (span, key, value).
    pub baggage: Vec<(u64, String, String)>,
  }

  impl FakeTracer {
    fn header(h: &crate::headers::HeaderMap, key: &[u8]) -> String {
      String::from_utf8_lossy(h.get(key).unwrap_or(b"-")).into_owned()
    }

    fn new_span(&mut self) -> u64 {
      self.spans += 1;
      self.open.push(self.spans);
      self.spans
    }
  }

  impl crate::tracing::Tracer for FakeTracer {
    fn start_span(
      &mut self,
      headers: &crate::headers::HeaderMap,
      kind: crate::tracing::SpanKind,
      reason: crate::tracing::Reason,
      health_check: bool,
      start_ns: u64,
    ) -> Option<(u64, Vec<crate::tracing::HeaderChange>)> {
      if self.no_span {
        self.calls.push("start none".to_string());
        return None;
      }
      let id = self.new_span();
      self.calls.push(format!(
        "start {id} {} {}{}{}{reason:?} at={start_ns}",
        Self::header(headers, b":path"),
        if kind.egress { "egress " } else { "" },
        if kind.spawn_upstream_span {
          "spawn "
        } else {
          ""
        },
        if health_check { "health-check " } else { "" },
      ));
      Some((id, self.start_changes.clone()))
    }

    fn set_operation(&mut self, span: u64, operation: &str) {
      self.calls.push(format!("operation {span} {operation}"));
    }

    fn set_tag(
      &mut self,
      span: u64,
      name: &str,
      value: &[u8],
      value_type: crate::tracing::TagType,
    ) {
      let value = String::from_utf8_lossy(value);
      self.calls.push(match value_type {
        crate::tracing::TagType::String => format!("tag {span} {name}={value}"),
        t => format!("tag {span} {name}={value} ({t:?})"),
      });
    }

    fn log(&mut self, span: u64, timestamp_ns: u64, event: &str) {
      self
        .calls
        .push(format!("log {span} {event} at={timestamp_ns}"));
    }

    fn set_sampled(&mut self, span: u64, sampled: bool) {
      self.calls.push(format!("sampled {span} {sampled}"));
    }

    fn use_local_decision(&mut self, _span: u64) -> bool {
      !self.remote_decision
    }

    fn disable_local_decision(&mut self, span: u64) {
      self.remote_decision = true;
      self.calls.push(format!("disable-local-decision {span}"));
    }

    fn baggage(&mut self, span: u64, key: &str) -> Option<String> {
      let found = self
        .baggage
        .iter()
        .rev()
        .find(|(s, k, _)| (*s, k.as_str()) == (span, key));
      found.map(|(_, _, v)| v.clone())
    }

    fn set_baggage(&mut self, span: u64, key: &str, value: &str) {
      self.calls.push(format!("baggage {span} {key}={value}"));
      self
        .baggage
        .push((span, key.to_string(), value.to_string()));
    }

    fn is_exported(&mut self, _span: u64) -> bool {
      !self.not_exported
    }

    fn spawn_child(
      &mut self,
      span: u64,
      kind: crate::tracing::SpanKind,
      name: &str,
      start_ns: u64,
    ) -> Option<u64> {
      if self.no_span {
        return None;
      }
      let id = self.new_span();
      self.calls.push(format!(
        "child {id} of {span} {name:?}{}{} at={start_ns}",
        if kind.egress { " egress" } else { "" },
        if kind.spawn_upstream_span {
          " spawn"
        } else {
          ""
        },
      ));
      Some(id)
    }

    fn inject_context(
      &mut self,
      span: u64,
      headers: &crate::headers::HeaderMap,
      upstream: Option<crate::connection::UpstreamId>,
    ) -> Vec<crate::tracing::HeaderChange> {
      self.calls.push(format!(
        "inject {span} {} upstream={upstream:?}",
        Self::header(headers, b":path")
      ));
      self.inject_changes.clone()
    }

    fn trace_id(&mut self, span: u64) -> Option<String> {
      Some(format!("trace-of-{span}"))
    }

    fn span_id(&mut self, span: u64) -> Option<String> {
      Some(format!("span-{span}"))
    }

    fn finish(&mut self, span: u64) {
      self.open.retain(|s| *s != span);
      self.calls.push(format!("finish {span}"));
    }
  }

  impl DownstreamConnection for FakeConnection {
    fn tracer(&mut self) -> Option<&mut dyn crate::tracing::Tracer> {
      self
        .tracer
        .as_mut()
        .map(|t| t as &mut dyn crate::tracing::Tracer)
    }

    fn filter_state_bytes(&self, key: &str) -> Option<Vec<u8>> {
      self.bytes.get(key).cloned()
    }

    fn filter_state_serialized(&self, key: &str) -> Option<Vec<u8>> {
      self.bytes.get(key).or(self.typed.get(key)).cloned()
    }

    fn set_filter_state_bytes(&mut self, key: &str, value: &[u8]) -> bool {
      self.typed.remove(key);
      self.bytes.insert(key.to_string(), value.to_vec());
      true
    }

    fn set_filter_state_typed(&mut self, key: &str, value: &[u8]) -> bool {
      if self.refused.iter().any(|k| k == key) {
        return false;
      }
      self.bytes.remove(key);
      self.typed.insert(key.to_string(), value.to_vec());
      true
    }

    fn attribute_string(&self, id: Id) -> Option<Vec<u8>> {
      self.strings.get(&id).cloned()
    }

    fn attribute_int(&self, id: Id) -> Option<u64> {
      self.ints.get(&id).copied()
    }

    fn attribute_bool(&self, id: Id) -> Option<bool> {
      self.bools.get(&id).copied()
    }

    fn cluster_exists(&self, name: &str) -> bool {
      !self.missing_clusters.iter().any(|c| c == name)
    }

    fn cluster_upstream_http_protocol_options(&self, name: &str) -> Option<UpstreamHttpOptions> {
      self.upstream_http_options.get(name).cloned()
    }

    fn acquire_cluster_retry(&mut self, name: &str, _high_priority: bool) -> Option<RetryLease> {
      use std::sync::atomic::Ordering;
      if self.open_retry_breakers.iter().any(|c| c == name) {
        return None;
      }
      struct Held(std::sync::Arc<std::sync::atomic::AtomicU32>);
      impl Drop for Held {
        fn drop(&mut self) {
          self.0.fetch_sub(1, Ordering::SeqCst);
        }
      }
      self.retries_held.fetch_add(1, Ordering::SeqCst);
      Some(RetryLease::Test(Box::new(Held(self.retries_held.clone()))))
    }

    fn cluster_choose_host(
      &mut self,
      name: &str,
      _options: &crate::connection::ConnectOptions,
      hosts: &[u64],
    ) -> Option<Result<u64, String>> {
      let (id, address) = self.chosen_hosts.get_mut(name)?.pop_front()?;
      Some(
        if hosts.contains(&id) {
          Ok(id)
        } else {
          Err(address)
        },
      )
    }

    fn upstream_is_draining(&self, id: crate::connection::UpstreamId) -> bool {
      self.draining_upstreams.contains(&id)
    }

    fn new_retry_priority(&mut self, config: &[u8], max_retries: u32) -> Option<u64> {
      if self.no_retry_priority {
        return None;
      }
      self.retry_priorities_made += 1;
      let id = self.retry_priorities_made;
      self
        .retry_priorities
        .push((id, config.to_vec(), max_retries));
      Some(id)
    }

    fn retry_priority_host_attempted(&mut self, priority: u64, id: crate::connection::UpstreamId) {
      self.retry_priority_hosts.push((priority, id));
    }

    fn delete_retry_priority(&mut self, priority: u64) {
      self.retry_priorities.retain(|(id, ..)| *id != priority);
    }

    fn acquire_cluster_request(&mut self, name: &str, _high_priority: bool) -> Option<RetryLease> {
      use std::sync::atomic::Ordering;
      if self.open_request_breakers.iter().any(|c| c == name) {
        return None;
      }
      struct Held(std::sync::Arc<std::sync::atomic::AtomicU32>);
      impl Drop for Held {
        fn drop(&mut self) {
          self.0.fetch_sub(1, Ordering::SeqCst);
        }
      }
      self.requests_held.fetch_add(1, Ordering::SeqCst);
      Some(RetryLease::Test(Box::new(Held(self.requests_held.clone()))))
    }

    fn cluster_host_count(&self, name: &str, priority: u32) -> Option<(usize, usize, usize)> {
      self.host_counts.get(name)?.get(priority as usize).copied()
    }

    fn cluster_upstream_http_protocols(
      &self,
      name: &str,
      downstream: HttpProtocol,
    ) -> Option<HttpProtocols> {
      if !self.cluster_exists(name) {
        return None;
      }
      if self.downstream_protocol_clusters.iter().any(|c| c == name) {
        return Some(smallvec::smallvec![downstream]);
      }
      if self.auto_clusters.iter().any(|c| c == name) {
        return Some(smallvec::smallvec![
          HttpProtocol::Http2,
          HttpProtocol::Http11
        ]);
      }
      Some(smallvec::smallvec![
        if self.http2_clusters.iter().any(|c| c == name) {
          HttpProtocol::Http2
        } else {
          HttpProtocol::Http11
        },
      ])
    }

    fn worker_index(&self) -> u32 {
      self.worker_index
    }

    fn should_drain_close(&mut self, ramp_factor: f64) -> bool {
      assert_eq!(ramp_factor, crate::connection::DRAIN_CLOSE_RAMP_FACTOR);
      self.drain_close_asks += 1;
      self.drain_close
    }

    fn health_check_failed(&mut self) -> bool {
      self.health_check_failed
    }

    fn overload_action_state(&mut self, name: &str) -> f64 {
      self.overload_actions.get(name).copied().unwrap_or(0.0)
    }

    fn update_metric(&mut self, id: usize, update: Update) -> MetricsResult {
      self.metrics.push((id, update));
      MetricsResult::Success
    }

    fn add_upstream_socket_option(
      &mut self,
      level: i64,
      name: i64,
      state: State,
      value: &SocketValue,
    ) {
      self
        .upstream_socket_options
        .push((level, name, state, value.clone()));
    }

    fn sent(&mut self) -> Option<u64> {
      let sent = self.sent.as_ref()?;
      Some(sent.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn take_read(&mut self, source: crate::body::ReadSource, slices: &mut Vec<EnvoySlice>) {
      let Some((from, chunks)) = self.read.take().filter(|(from, _)| *from == source) else {
        return;
      };
      self.reads_taken += 1;
      let _ = from;
      for (i, &(ptr, len)) in chunks.iter().enumerate() {
        slices.push(crate::body::tests::envoy_slice(i + 1, ptr, len));
      }
    }
  }

  #[test]
  fn the_connection_is_reached_only_while_scoped() {
    let mut connection = FakeConnection::default();
    connection.ints.insert(Id::XdsListenerDirection, 1);
    assert!(with_connection(|_| ()).is_none());
    scoped(&mut connection, || {
      assert_eq!(
        with_connection(|c| c.attribute_int(Id::XdsListenerDirection)),
        Some(Some(1))
      );
      // Nested use finds no connection rather than borrowing it twice.
      assert_eq!(
        with_connection(|_| with_connection(|_| ()).is_none()),
        Some(true)
      );
    });
    assert!(with_connection(|_| ()).is_none());
  }
}
