//! HCM v2: a replacement for Envoy's HTTP connection manager, written as a terminal network-filter
//! dynamic module. HTTP filters implement the [`filter`] API; [`filters`] lists the ones it can
//! run. Requests go upstream over connections from the cluster's TCP connection pool.

/// Envoy's own callback `envoy_dynamic_module_callback_$name`, which serves every module of the
/// process, if this Envoy has it.
#[macro_export]
macro_rules! envoy_callback {
  ($name:literal, $ty:ty) => {{
    static FOUND: std::sync::OnceLock<Option<$ty>> = std::sync::OnceLock::new();
    *FOUND.get_or_init(|| {
      let name = concat!("envoy_dynamic_module_callback_", $name, "\0");
      // SAFETY: Envoy's symbol has this signature by the ABI.
      unsafe { libloading::os::unix::Library::this().get::<$ty>(name.as_bytes()) }
        .ok()
        .map(|f| *f)
    })
  }};
}

pub mod access_log;
pub mod any;
pub mod append;
pub mod body;
pub mod brotli;
pub mod cel;
pub mod clock;
pub mod codec;
pub mod config;
pub mod config_env;
pub mod connection;
pub mod data_source;
pub mod deprecated;
pub mod der;
pub mod downstream;
pub mod filter;
pub mod filter_chain;
pub mod filter_state;
pub mod filters;
pub mod format;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
pub mod headers;
pub mod id_map;
pub mod local_reply;
pub mod local_timers;
pub mod metadata;
pub mod metrics;
pub mod multiplex;
pub mod overload;
pub mod path;
#[cfg(feature = "profile")]
mod profile;
pub mod proxy_protocol;
pub mod proxy_status;
pub mod queue;
pub mod request_headers;
pub mod response_flags;
pub mod router;
pub mod runtime;
pub mod scheduler;
pub mod secret;
pub mod spare;
pub mod stats;
pub mod stream;
pub mod swap;
pub mod timers;
pub mod tracing;
pub mod typed_struct;
pub mod upgrade;
pub mod user_agent;
mod validation;
pub mod x509;

use abi::envoy_dynamic_module_type_network_filter_cluster_resource as Resource;
use body::Body;
use config::Config;
use connection::{
  Action,
  ClusterStat,
  ConfiguredFilter,
  ConnectOptions,
  HostStat,
  OutlierResult,
  RouteStat,
  RouterStat,
  Settings,
  Shared,
  SystemEnvironment,
  UpstreamFailure,
  UpstreamId,
};
use envoy_proxy_dynamic_modules_rust_sdk::*;
use format::UpstreamHost;
use request_headers::DownstreamConnection;
use scheduler::FILTER_EVENTS;
use smallvec::SmallVec;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::Arc;
use std::time::{Duration, Instant};
use timers::Wake;

declare_network_filter_init_functions!(init, new_network_filter_config);

fn init() -> bool {
  true
}

fn new_network_filter_config<EC: EnvoyNetworkFilterConfig, ENF: EnvoyNetworkFilter>(
  envoy_config: &mut EC,
  _name: &str,
  config: &[u8],
) -> Option<Box<dyn NetworkFilterConfig<ENF>>> {
  let scheduler = Arc::new(envoy_config.new_config_scheduler());
  let events_scheduler = scheduler.clone();
  let mut env = NetworkConfig {
    config: envoy_config,
    events: Arc::new(config_env::ConfigEvents::new(move || {
      events_scheduler.commit(FILTER_CONFIG_EVENT)
    })),
    secrets: Vec::new(),
    threads: None,
    listeners: Vec::new(),
  };
  // SAFETY: Envoy creates network filter configurations on the main thread.
  if let Some(node) = unsafe { get_local_info_node_proto() } {
    access_log::http_grpc::set_local_node(node);
  }
  // SAFETY: as above.
  let node = unsafe { get_local_info_node_address() }
    .map(|address| config::LocalNode {
      id: unsafe { get_local_info_node_name() }.unwrap_or_default(),
      cluster: unsafe { get_local_info_node_cluster_name() }.unwrap_or_default(),
      address: Some(address.into_boxed_str()),
    })
    .unwrap_or_default();
  filters::rate_limit::set_local_cluster(&node.cluster);
  match config_env::scoped(&mut env, || HcmConfig::new(config, &node)) {
    Ok(mut c) => {
      let provider = c.shared.settings.tracing.as_ref();
      if let Some(provider) = provider.and_then(|t| t.provider.as_deref()) {
        if !env.config.set_tracer(provider) {
          envoy_log_error!("hcm_v2 cannot have the tracer of tracing.provider");
          return None;
        }
      }
      if let Some((rds, stat_prefix)) = c.rds.take() {
        if !env.config.subscribe_route_configuration(
          &rds.config_source,
          &rds.route_config_name,
          &stat_prefix,
        ) {
          envoy_log_error!(
            "hcm_v2 cannot subscribe to the route configuration '{}'",
            rds.route_config_name
          );
          return None;
        }
      }
      c.secrets = std::mem::take(&mut env.secrets);
      c.listeners = std::mem::take(&mut env.listeners);
      c.secret_handle = Some(Box::new(env.config.generic_secrets()));
      let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || scheduler.commit(RUNTIME_EVENT));
      runtime::on_stale(&wake);
      c.runtime_wake = Some(wake);
      Some(Box::new(c))
    },
    Err(e) => {
      envoy_log_error!("{}", e);
      None
    },
  }
}

/// The configuration's scheduler events: filters' configuration events, and runtime refreshes.
const FILTER_CONFIG_EVENT: u64 = 0;
const RUNTIME_EVENT: u64 = 1;

/// The size from which bytes for the upstream go to Envoy without a copy, which costs a
/// separate allocation and slice in its buffer.
const OWNED_WRITE: usize = 16384;

/// The chunks of most reads, kept on the stack, and of a large one: Envoy reads up to a
/// connection's buffer limit, 1 MiB by default, in slices of 16 KiB.
const READ_CHUNKS: usize = 8;
const MANY_READ_CHUNKS: usize = 64;

/// Where a chunk Envoy read starts, and its length.
fn span(chunk: &EnvoyBuffer) -> (*const u8, usize) {
  let bytes = chunk.as_slice();
  (bytes.as_ptr(), bytes.len())
}

/// Gives `bytes` to Envoy, which refers to them until it has written them: `give` is called with
/// their pieces, a release function and its argument, and says whether Envoy took them.
fn give_owned(
  bytes: Body,
  give: impl FnOnce(
    &[abi::envoy_dynamic_module_type_module_buffer],
    Option<unsafe extern "C" fn(*mut c_void)>,
    *mut c_void,
  ) -> bool,
) {
  unsafe extern "C" fn release(ctx: *mut c_void) {
    // SAFETY: `ctx` is the `Box<Body>` that `give_owned` leaked, released once.
    drop(unsafe { Box::from_raw(ctx as *mut Body) });
  }
  let pieces = |bytes: &Body| -> SmallVec<[abi::envoy_dynamic_module_type_module_buffer; 16]> {
    bytes
      .parts()
      .map(|p| abi::envoy_dynamic_module_type_module_buffer {
        ptr: p.as_ptr() as *const _ as *mut _,
        length: p.len(),
      })
      .collect()
  };
  if bytes.parts().all(|p| p.len() < body::ENVOY_COPIES_BELOW) {
    give(&pieces(&bytes), None, std::ptr::null_mut());
    return;
  }
  let owned = Box::into_raw(Box::new(bytes));
  // SAFETY: the bytes stay where they are until `release` drops them: neither a vector nor a
  // `Bytes` moves its heap buffer when it moves.
  if !give(&pieces(unsafe { &*owned }), Some(release), owned.cast()) {
    // SAFETY: Envoy did not take the box, so it is still ours.
    drop(unsafe { Box::from_raw(owned) });
  }
}


/// Has Envoy hand over what it read from `source`.
fn take_read<ENF: EnvoyNetworkFilter>(
  envoy: &mut ENF,
  source: body::ReadSource,
  slices: &mut Vec<network::EnvoySlice>,
) {
  envoy.take_read_slices(source.envoy_id(), slices);
}

/// Whether bytes go to Envoy without a copy: a body piece shared with what a codec read always
/// does, as do bytes big enough to be worth their own slice.
fn owned_write(bytes: &Body) -> bool {
  !matches!(bytes, Body::Owned(_)) || bytes.len() >= OWNED_WRITE
}

struct HcmConfig {
  shared: Arc<Shared>,
  delayed_close_timeout: Duration,
  add_proxy_protocol_connection_state: bool,
  /// The events that filters' configurations schedule on the main thread.
  events: Option<Arc<config_env::ConfigEvents>>,
  /// Asks for the runtime refresh that worker threads need while the configuration lives.
  runtime_wake: Option<Arc<dyn Fn() + Send + Sync>>,
  /// The RDS subscription to make, and the stat prefix of its stats.
  rds: Option<(config::Rds, String)>,
  /// The generic secrets that the filters subscribed to, by the IDs of their subscriptions.
  secrets: Vec<(u64, Arc<secret::GenericSecret>)>,
  /// Subscribes to the generic secrets of the route configurations that come over RDS.
  secret_handle: Option<Box<dyn EnvoyNetworkFilterConfigSecrets>>,
  /// The generic secrets that route configurations from RDS subscribed to.
  route_secrets: std::sync::Mutex<Vec<RouteSecret>>,
  /// What takes the events of the configuration's streams and timers besides its gRPC loggers.
  listeners: Vec<Arc<dyn config_env::ConfigListener>>,
}

/// A generic secret that a route configuration from RDS subscribed to, which the configurations
/// that name the same secret share until none has it.
struct RouteSecret {
  id: u64,
  /// The serialized `SdsSecretConfig`.
  config: Vec<u8>,
  secret: Arc<secret::GenericSecret>,
}

impl HcmConfig {
  /// The batches of the gRPC access loggers, whose streams and timers are the configuration's.
  fn grpc_loggers(&self) -> impl Iterator<Item = &Arc<access_log::grpc::Logger>> {
    let s = &self.shared.settings;
    s.access_logs
      .iter()
      .chain(&s.upstream_logs)
      .chain(s.upgrade_upstream_logs.iter().flatten())
      .filter_map(|l| l.grpc_logger())
  }

  fn new(bytes: &[u8], node: &config::LocalNode) -> Result<Self, String> {
    #[cfg(feature = "profile")]
    profile::start();
    for (key, _) in runtime::FEATURES {
      runtime::declare_boolean(key);
    }
    for key in runtime::INTEGERS {
      runtime::declare_integer(key);
    }
    let config = Config::parse(bytes, node)?;
    if !config.unsupported.is_empty() {
      envoy_log_warn!(
        "hcm_v2 ignores these HttpConnectionManager fields, which it does not support yet: {}",
        config.unsupported.join(", ")
      );
    }
    if !config.ignored_route_fields.is_empty() {
      envoy_log_warn!(
        "hcm_v2 ignores these route configuration fields, which it does not support yet: {}",
        config.ignored_route_fields.join(", ")
      );
    }
    let ctx = filters::FactoryContext {
      stat_prefix: &config.stat_prefix,
      local_cluster: &node.cluster,
      ..filters::FactoryContext::default()
    };
    let filters = configured_filters(&ctx, &config.http_filters)?;
    let upgrade_filters = config
      .upgrade_filters
      .iter()
      .map(|(t, list)| Ok((t.clone(), configured_filters(&ctx, list)?)))
      .collect::<Result<_, String>>()?;
    Ok(Self {
      shared: Arc::new(Shared {
        settings: Settings {
          server_name: config.server_name,
          headers: config.headers.clone(),
          server_header: config.server_header,
          path: config.path.clone(),
          max_request_headers_count: config.max_request_headers_count as usize,
          max_request_headers_bytes: config.max_request_headers_kb as usize * 1024,
          headers_with_underscores: config.headers_with_underscores,
          max_requests_per_connection: config.max_requests_per_connection,
          router: config.router.clone(),
          timeouts: config.timeouts,
          upgrades: config.upgrades.clone(),
          tracing: config.tracing.clone(),
          local_reply: config
            .local_reply_config
            .as_ref()
            .map(local_reply::LocalReplyConfig::new)
            .transpose()?
            .map(Arc::new),
          access_logs: config
            .access_log
            .iter()
            .map(|c| access_log::AccessLog::new(c).map(Arc::new))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("access_log: {e}"))?,
          upstream_logs: config
            .upstream_log
            .iter()
            .map(|c| access_log::AccessLog::new(c).map(Arc::new))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("router: upstream_log: {e}"))?,
          upgrade_upstream_logs: config
            .upgrade_upstream_logs
            .iter()
            .map(|list| {
              list
                .iter()
                .map(|c| access_log::AccessLog::new(c).map(Arc::new))
                .collect::<Result<_, _>>()
            })
            .collect::<Result<_, _>>()
            .map_err(|e| format!("router: upstream_log: {e}"))?,
          http1: config.http1.clone(),
          http2: config.http2.clone(),
          codec_type: config.codec_type,
          proxy_100_continue: config.proxy_100_continue,
          proxy_status: config.proxy_status.clone(),
          access_log_flush: config.access_log_flush,
          early_header_mutations: router::mutation::HeaderMutationRules::new(
            &config.early_header_mutations,
          )?,
          stats: stats::Stats::define(&config.stat_prefix),
          overload: overload::Overload::new(config.append_local_overload),
        },
        routes: match &config.scoped_routes {
          Some(scoped) => router::Routes::scoped(
            router::scoped::Scopes::new(scoped).map_err(|e| format!("scoped_routes: {e}"))?,
          ),
          None => router::Routes::new(
            router::RouteTable::new(&config.route_config)
              .map_err(|e| format!("route_config: {e}"))?,
          ),
        },
        filters,
        upgrade_filters,
        env: Arc::new(SystemEnvironment),
        numbers: Default::default(),
      }),
      delayed_close_timeout: config.delayed_close_timeout,
      add_proxy_protocol_connection_state: config.add_proxy_protocol_connection_state,
      events: config_env::events(),
      runtime_wake: None,
      rds: config
        .rds
        .map(|rds| (rds, format!("http.{}.", config.stat_prefix))),
      secrets: Vec::new(),
      secret_handle: None,
      route_secrets: Default::default(),
      listeners: Vec::new(),
    })
  }
}

impl HcmConfig {
  /// `RdsRouteConfigSubscription::onConfigUpdate`: streams that start afterwards route with the
  /// new configuration.
  fn update_routes(&self, name: &str, route_configuration: &[u8], version: &str) -> bool {
    let mut env = RouteEnv {
      handle: self.secret_handle.as_deref(),
      secrets: &self.route_secrets,
      events: self.events.clone(),
    };
    let table = config_env::scoped(&mut env, || route_table(route_configuration));
    let accepted = match table {
      Ok(table) => {
        envoy_log_debug!("hcm_v2 loads route configuration '{name}' version '{version}'");
        self.shared.routes.replace(table);
        true
      },
      Err(e) => {
        envoy_log_warn!("hcm_v2 rejects route configuration '{name}' version '{version}': {e}");
        false
      },
    };
    self.release_route_secrets();
    accepted
  }

  /// Ends the subscriptions of the generic secrets that no route configuration has any longer.
  fn release_route_secrets(&self) {
    let mut secrets = self.route_secrets.lock().unwrap_or_else(|e| e.into_inner());
    secrets.retain(|s| {
      let used = Arc::strong_count(&s.secret) > 1;
      if !used {
        if let Some(handle) = &self.secret_handle {
          handle.unsubscribe(s.id);
        }
      }
      used
    });
  }

  /// Takes the generic secret of the subscription `id` as Envoy has it now.
  fn update_secret(&self, id: u64, secret: &[u8]) {
    if let Some(s) = self.subscribed_secret(id) {
      if !s.update(secret) {
        envoy_log_warn!("hcm_v2 cannot read the generic secret of subscription {id}");
      }
    }
  }

  /// The generic secret of the subscription `id`.
  fn subscribed_secret(&self, id: u64) -> Option<Arc<secret::GenericSecret>> {
    if let Some((_, s)) = self.secrets.iter().find(|(i, _)| *i == id) {
      return Some(s.clone());
    }
    let secrets = self.route_secrets.lock().unwrap_or_else(|e| e.into_inner());
    secrets
      .iter()
      .find(|s| s.id == id)
      .map(|s| s.secret.clone())
  }
}

/// What the route configurations from RDS reach of the configuration once Envoy created it: they
/// define no stats, and subscribe to the generic secrets they name with the handle the
/// configuration kept, sharing the subscription of a secret one subscribed to before.
struct RouteEnv<'a> {
  handle: Option<&'a dyn EnvoyNetworkFilterConfigSecrets>,
  secrets: &'a std::sync::Mutex<Vec<RouteSecret>>,
  events: Option<Arc<config_env::ConfigEvents>>,
}

impl config_env::ConfigEnv for RouteEnv<'_> {
  fn define_metric(
    &mut self,
    _kind: metrics::Kind,
    _name: &str,
  ) -> Result<usize, abi::envoy_dynamic_module_type_metrics_result> {
    Err(abi::envoy_dynamic_module_type_metrics_result::Frozen)
  }

  fn define_root_metric(
    &mut self,
    _kind: metrics::Kind,
    _name: &str,
  ) -> Result<usize, abi::envoy_dynamic_module_type_metrics_result> {
    Err(abi::envoy_dynamic_module_type_metrics_result::Frozen)
  }

  fn update_metric(
    &mut self,
    _id: usize,
    _update: metrics::Update,
  ) -> abi::envoy_dynamic_module_type_metrics_result {
    abi::envoy_dynamic_module_type_metrics_result::MetricNotFound
  }

  fn load_shed_point(&mut self, _name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>> {
    None
  }

  fn events(&self) -> Option<Arc<config_env::ConfigEvents>> {
    self.events.clone()
  }

  fn generic_secret(&mut self, sds_secret_config: &[u8]) -> Option<Arc<secret::GenericSecret>> {
    let lock = || self.secrets.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = lock().iter().find(|s| s.config == sds_secret_config) {
      return Some(s.secret.clone());
    }
    // Not locked while Envoy subscribes, which may tell the configuration of the secret.
    let (id, now) = self.handle?.subscribe(sds_secret_config)?;
    let secret = Arc::new(secret::GenericSecret::default());
    secret.update(&now);
    lock().push(RouteSecret {
      id,
      config: sds_secret_config.to_vec(),
      secret: secret.clone(),
    });
    Some(secret)
  }

  /// Route configurations have no access logs.
  fn threads(&mut self) -> Option<Arc<dyn access_log::grpc::Threads>> {
    None
  }
}

/// The route table of a serialized `RouteConfiguration` from RDS.
fn route_table(bytes: &[u8]) -> Result<router::RouteTable, String> {
  use envoy_types::pb::envoy::config::route::v3::RouteConfiguration;
  use prost::Message;
  let bytes = typed_struct::expand("envoy.config.route.v3.RouteConfiguration", bytes)?;
  let rc = RouteConfiguration::decode(&bytes[..]).map_err(|e| e.to_string())?;
  let table = router::RouteTable::new(&rc)?;
  let ignored = router::ignored_fields(&rc);
  if !ignored.is_empty() {
    envoy_log_warn!(
      "hcm_v2 ignores these route configuration fields, which it does not support yet: {}",
      ignored.join(", ")
    );
  }
  Ok(table)
}

/// The factories of `list`, without the optional filters of unknown types.
fn configured_filters(
  ctx: &filters::FactoryContext,
  list: &[config::HttpFilter],
) -> Result<Vec<ConfiguredFilter>, String> {
  let mut filters = Vec::new();
  for f in list {
    match filters::new_factory(ctx, f)? {
      Some(factory) => filters.push(ConfiguredFilter {
        name: f.name.as_str().into(),
        disabled: f.disabled,
        factory,
      }),
      None => envoy_log_warn!(
        "hcm_v2 skips optional HTTP filter '{}' of unknown type '{}'",
        f.name,
        f.type_url
      ),
    }
  }
  Ok(filters)
}

impl HcmConfig {
  fn filter(&self) -> HcmFilter {
    let mut connection = multiplex::ConnectionManager::new(self.shared.clone());
    connection.recycle_actions(action_buffer());
    let reentered = Reentries::default();
    let state = FilterState {
      reentered: reentered.clone(),
      connection,
      spare_actions: action_buffer(),
      delayed_close_timeout: self.delayed_close_timeout,
      add_proxy_protocol_connection_state: self.add_proxy_protocol_connection_state,
      match_upstream_scheme: self.shared.settings.headers.match_upstream_scheme,
      upstreams: id_map::IdMap::default(),
      by_envoy: id_map::IdMap::default(),
      pending_connects: Vec::new(),
      ended: None,
      waker: None,
      timers: Default::default(),
      handed: 0,
      spans: Spans::default(),
      timer: None,
      closed: false,
      handshake_read: false,
      read_disabled: 0,
      drain_ms: self.shared.settings.timeouts.drain_ms,
      started: false,
      drain_pending: false,
      upstream_local: LastAddress::default(),
    };
    HcmFilter {
      state: std::cell::RefCell::new(state),
      reentered,
    }
  }
}

impl<ENF: EnvoyNetworkFilter> NetworkFilterConfig<ENF> for HcmConfig {
  fn new_network_filter(&self, _envoy: &mut ENF) -> Box<dyn NetworkFilter<ENF>> {
    Box::new(self.filter())
  }

  fn on_route_configuration(&self, name: &str, route_configuration: &[u8], version: &str) -> bool {
    self.update_routes(name, route_configuration, version)
  }

  fn on_generic_secret(&self, subscription_id: u64, secret: &[u8]) {
    self.update_secret(subscription_id, secret);
  }

  fn on_config_grpc_stream_message(&self, stream_id: u64, message: &[u8]) {
    let _ = self
      .grpc_loggers()
      .any(|l| l.on_stream_message(stream_id, message))
      || self
        .listeners
        .iter()
        .any(|l| l.on_stream_message(stream_id, message));
  }

  fn on_config_grpc_stream_close(&self, stream_id: u64, grpc_status: u64, _message: &[u8]) {
    let _ = self
      .grpc_loggers()
      .any(|l| l.on_stream_close(stream_id, grpc_status))
      || self
        .listeners
        .iter()
        .any(|l| l.on_stream_close(stream_id, grpc_status));
  }

  fn on_config_timer(&self, timer_id: u64) {
    let _ = self.grpc_loggers().any(|l| l.on_timer(timer_id))
      || self.listeners.iter().any(|l| l.on_timer(timer_id));
  }

  fn on_config_scheduled(&self, event_id: u64) {
    match event_id {
      RUNTIME_EVENT => runtime::refresh(),
      _ => {
        if let Some(events) = &self.events {
          events.run();
        }
      },
    }
  }
}

/// What an upstream connection that carried HTTP/1 requests keeps in the TCP connection pool for
/// its next owner, as an HTTP/2 one keeps its `Http2Session`.
struct Http1Session;

/// The `Http1Session` of every such connection, which takes no allocation to attach.
static HTTP1_SESSION: &(dyn std::any::Any + Send + Sync) = &Http1Session;

/// What a pooled connection kept for the try that gets it.
enum Pooled {
  /// A new connection, or one that carried HTTP/1 requests for an HTTP/1 try.
  Fresh,
  /// An HTTP/2 connection whose session the HTTP/2 try resumes.
  Resumed(Box<codec::http2::Http2Session>),
  /// A connection of the other HTTP version, which the try closes to get another.
  Mismatched,
}

/// The boxes of HTTP/2 sessions a worker keeps, as many as its pooled connections may take.
const SPARE_SESSIONS: usize = 64;

thread_local! {
  /// The boxes of sessions that a pool gave back, for the sessions of the next idle connections.
  static SESSION_BOXES: spare::Spares<codec::http2::Http2Session> =
    const { spare::Spares::new(SPARE_SESSIONS) };
}

/// The state of an idle HTTP/2 connection the pool keeps, in a box this worker kept if there is
/// one.
fn parked_state(session: codec::http2::Http2Session) -> UpstreamState {
  let mut session = Some(session);
  let boxed = SESSION_BOXES
    .try_with(|spares| spares.boxed(session.take().expect("boxed once")))
    .unwrap_or_else(|_| Box::new(session.take().expect("boxed once")));
  UpstreamState::Owned(boxed)
}

impl Pooled {
  fn of(state: Option<UpstreamState>, http2: bool) -> Pooled {
    let state = match state {
      None => return Pooled::Fresh,
      Some(UpstreamState::Static(s)) if s.is::<Http1Session>() && !http2 => return Pooled::Fresh,
      Some(UpstreamState::Static(_)) => return Pooled::Mismatched,
      Some(UpstreamState::Owned(s)) => s,
    };
    match state.downcast::<codec::http2::Http2Session>() {
      Ok(s) if http2 => Pooled::Resumed(s),
      _ => Pooled::Mismatched,
    }
  }

  fn session(self) -> Option<codec::http2::Http2Session> {
    match self {
      Pooled::Resumed(s) => {
        let mut s = Some(s);
        Some(
          SESSION_BOXES
            .try_with(|spares| spares.unboxed(s.take().expect("unboxed once")))
            .unwrap_or_else(|_| *s.take().expect("unboxed once")),
        )
      },
      _ => None,
    }
  }
}

/// The upstream maps and action buffers a worker keeps, as many as a burst of new connections
/// takes.
const SPARE_FILTER_PARTS: usize = 64;

/// The most a kept map or action buffer has room for, so that those of a busy connection do not
/// stay.
const MOST_FILTER_ENTRIES: usize = 64;

thread_local! {
  /// The upstream maps of connections that went, for the next connections.
  static UPSTREAM_MAPS: spare::Shelf<[id_map::IdMap<u64, u64>; 2]> =
    const { spare::Shelf::new(SPARE_FILTER_PARTS) };
  /// The action buffers of connections that went, two for each, for the next connections.
  static ACTION_BUFFERS: spare::Shelf<Vec<Action>> =
    const { spare::Shelf::new(2 * SPARE_FILTER_PARTS) };
}

/// An empty action buffer, one this worker kept if there is one.
fn action_buffer() -> Vec<Action> {
  ACTION_BUFFERS
    .try_with(spare::Shelf::take)
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// Keeps the action buffer of a connection that went, for the next connection, unless it is long.
fn keep_action_buffer(mut actions: Vec<Action>) {
  if actions.capacity() == 0 || actions.capacity() > MOST_FILTER_ENTRIES {
    return;
  }
  // The actions go before the buffers are borrowed, as what they hold goes back to the worker too.
  actions.clear();
  let _ = ACTION_BUFFERS.try_with(|s| s.keep(actions));
}

/// The network filter: the connection's state, which every hook of the filter changes, and the
/// hooks Envoy runs while another hook has it.
///
/// Envoy can run a hook of the filter from inside a call the filter makes to it: closing the
/// connection raises its close event, a write runs the write filters and can cross the
/// watermarks, and an upstream call can do the same for that connection. Such a hook finds the
/// state in use. It is put in `reentered`, and the hook that has the state runs it when the call
/// returns, as the call would have, or, for a read, once that hook is done with the read before.
struct HcmFilter {
  state: std::cell::RefCell<FilterState>,
  reentered: Reentries,
}

/// The hooks that ran while the filter's state was in use, shared by the filter and its state.
type Reentries = std::rc::Rc<std::cell::RefCell<VecDeque<Reentered>>>;

/// A hook that ran while the filter's state was in use, with what it was given, owned.
enum Reentered {
  Read(bool),
  Event(abi::envoy_dynamic_module_type_network_connection_event),
  Watermark(bool),
  Drain,
  Scheduled(u64),
  Timer,
  UpstreamReady(u64),
  UpstreamFailure(u64, FailureReason, Vec<u8>),
  UpstreamData(u64, Vec<u8>, bool),
  UpstreamWatermark(u64, bool),
  UpstreamClose(u64),
}

struct FilterState {
  /// [`HcmFilter::reentered`].
  reentered: Reentries,
  connection: multiplex::ConnectionManager,
  /// A buffer of actions that were carried out, for the connection's next ones.
  spare_actions: Vec<Action>,
  delayed_close_timeout: Duration,
  add_proxy_protocol_connection_state: bool,
  /// `scheme_header_transformation.match_upstream`: the hosts are asked whether they take TLS.
  match_upstream_scheme: bool,
  /// The connection's upstream IDs and the Envoy IDs of their connections.
  upstreams: id_map::IdMap<UpstreamId, u64>,
  /// The same by the Envoy IDs.
  by_envoy: id_map::IdMap<u64, UpstreamId>,
  /// The pending connects, which connect again if the pool gives a connection of the other HTTP
  /// version.
  pending_connects: Vec<(UpstreamId, Arc<str>, ConnectOptions)>,
  /// The upstream connection whose failure or close hook runs, which outlier results can still go
  /// to.
  ended: Option<(UpstreamId, u64)>,
  /// The filter's scheduler, which filter events wake it through, made once a filter has a
  /// scheduler.
  waker: Option<Arc<dyn Wake>>,
  /// The connection's timers, of which the timer service holds the earliest.
  timers: local_timers::LocalTimers,
  /// How many bytes the filter handed the connection to write.
  handed: u64,
  /// The spans the filter started.
  spans: Spans,
  /// The Envoy timer that fires at the earliest of `timers`, made when first armed and dropped
  /// when the connection closes.
  timer: Option<Box<dyn EnvoyNetworkFilterTimer>>,
  /// The connection closed: its timer is not armed again.
  closed: bool,
  /// Whether the connection's TLS handshake, done by its first data, was read.
  handshake_read: bool,
  /// The read disables of the downstream connection.
  read_disabled: u32,
  /// `drain_timeout`, which a proactive drain leaves for the drain sequence.
  drain_ms: u64,
  /// The connection was passed to HCM v2.
  started: bool,
  /// Envoy told the connection it drains before it was passed to HCM v2.
  drain_pending: bool,
  /// The last upstream local address Envoy gave: the connections the pool gives again have the
  /// same.
  upstream_local: LastAddress,
}

impl Drop for FilterState {
  fn drop(&mut self) {
    keep_action_buffer(std::mem::take(&mut self.spare_actions));
    keep_action_buffer(self.connection.take_action_buffer());
    let maps = [
      std::mem::take(&mut self.upstreams),
      std::mem::take(&mut self.by_envoy),
    ];
    if maps
      .iter()
      .all(|m| m.capacity() > 0 && m.capacity() <= MOST_FILTER_ENTRIES)
    {
      let [mut upstreams, mut by_envoy] = maps;
      upstreams.clear();
      by_envoy.clear();
      let _ = UPSTREAM_MAPS.try_with(|s| s.keep([upstreams, by_envoy]));
    }
  }
}

impl FilterState {
  /// `onDrain`: the connection drains on its own late in the drain sequence, if nothing drained
  /// it before.
  fn drain<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF) {
    let delay = envoy.get_proactive_drain_delay(
      Duration::from_millis(self.drain_ms),
      connection::PROACTIVE_DRAIN_WINDOW_START,
    );
    if delay.is_zero() || self.connection.is_closed() {
      return;
    }
    let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
    let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
      self.connection.on_drain(ms)
    });
    self.run(envoy, actions);
  }

  /// Reads what the TLS handshake settles, which Envoy has not done on a new connection.
  /// Hands the connection what Envoy read from the downstream, in `spans`, as `on_read`.
  #[inline(always)]
  fn read_downstream<ENF: EnvoyNetworkFilter, const N: usize>(
    &mut self,
    envoy: &mut ENF,
    spans: &[(*const u8, usize)],
    end_stream: bool,
  ) {
    let total: usize = spans.iter().map(|s| s.1).sum();
    let lending = body::Lending::start(body::ReadSource::Downstream, spans);
    let connection = &mut self.connection;
    let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
      // SAFETY: Envoy's read buffer holds these bytes until `drain_read_buffer`, which comes after
      // the connection has read them all, or until the writes that move them out of it, which
      // nothing refers to then, or Envoy hands them over where they are.
      let reads: SmallVec<[&[u8]; N]> = spans
        .iter()
        .map(|&(ptr, len)| unsafe { std::slice::from_raw_parts(ptr, len) })
        .collect();
      connection.on_downstream_reads(&reads, end_stream)
    });
    self.run(envoy, actions);
    lending.finish(|_, slices| envoy.take_read_slices(0, slices));
    // Whatever was moved out or handed over is no longer in the buffer.
    envoy.drain_read_buffer(total);
  }

  /// A read of more chunks than most reads have, which takes more room for them: on a stack frame
  /// of its own, so that the frames of most reads, under which all of their handling runs, stay
  /// small.
  #[cold]
  #[inline(never)]
  fn read_many_downstream<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, end_stream: bool) {
    let mut chunks = [EnvoyBuffer::default(); MANY_READ_CHUNKS];
    let spans: SmallVec<[_; MANY_READ_CHUNKS]> =
      match envoy.get_read_buffer_chunks_into(&mut chunks) {
        Some((n, _)) => chunks[.. n].iter().map(span).collect(),
        None => envoy.get_read_buffer_chunks().0.iter().map(span).collect(),
      };
    self.read_downstream::<_, MANY_READ_CHUNKS>(envoy, &spans, end_stream);
  }

  /// [`FilterState::read_many_downstream`] of an upstream read.
  #[cold]
  #[inline(never)]
  fn read_many_upstream<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    id: UpstreamId,
    connection_id: u64,
    data: &[EnvoyBuffer],
    end_stream: bool,
  ) {
    self.read_upstream::<_, MANY_READ_CHUNKS>(envoy, id, connection_id, data, end_stream);
  }

  /// Hands the connection what Envoy read from the upstream connection `id`, as
  /// `on_upstream_data`.
  #[inline(always)]
  fn read_upstream<ENF: EnvoyNetworkFilter, const N: usize>(
    &mut self,
    envoy: &mut ENF,
    id: UpstreamId,
    connection_id: u64,
    data: &[EnvoyBuffer],
    end_stream: bool,
  ) {
    let spans: SmallVec<[_; N]> = data.iter().map(span).collect();
    let lending = body::Lending::start(body::ReadSource::Upstream(connection_id), &spans);
    let connection = &mut self.connection;
    let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
      // SAFETY: Envoy holds the chunks until the hook returns, or until the writes that move them
      // out, which nothing refers to then, or hands them over where they are.
      let reads: SmallVec<[&[u8]; N]> = spans
        .iter()
        .map(|&(ptr, len)| unsafe { std::slice::from_raw_parts(ptr, len) })
        .collect();
      connection.on_upstream_reads(id, &reads, end_stream)
    });
    self.run(envoy, actions);
    lending.finish(|_, slices| envoy.take_read_slices(connection_id, slices));
  }

  fn read_handshake<ENF: EnvoyNetworkFilter>(&mut self, envoy: &ENF) {
    let mut downstream = self.connection.downstream().clone();
    downstream.requested_server_name = envoy
      .get_requested_server_name()
      .map(|s| String::from_utf8_lossy(s.as_slice()).into())
      .unwrap_or_default();
    downstream.negotiated_protocol = envoy
      .negotiated_protocol(0)
      .map(|p| String::from_utf8_lossy(p.as_slice()).into())
      .unwrap_or_default();
    downstream.peer_certificate_presented = downstream.ssl
      && envoy
        .get_attribute_bool(abi::envoy_dynamic_module_type_attribute_id::ConnectionMtls)
        .unwrap_or(false);
    downstream.certificates = downstream.ssl.then(|| Arc::new(certificates(envoy)));
    self.connection.set_downstream(downstream);
  }
}

struct SchedulerWaker<S>(S);

impl<S: EnvoyNetworkFilterScheduler> Wake for SchedulerWaker<S> {
  fn wake(&self, event_id: u64) {
    self.0.commit(event_id);
  }
}

type DataStatus = abi::envoy_dynamic_module_type_on_network_filter_data_status;
type FailureReason = abi::envoy_dynamic_module_type_network_filter_upstream_failure_reason;

impl FilterState {
  fn local_id(&self, envoy_id: u64) -> Option<UpstreamId> {
    self.by_envoy.get(&envoy_id).copied()
  }

  fn add_upstream(&mut self, id: UpstreamId, e: u64) {
    if self.upstreams.capacity() == 0 {
      if let Ok(Some([upstreams, by_envoy])) = UPSTREAM_MAPS.try_with(spare::Shelf::take) {
        (self.upstreams, self.by_envoy) = (upstreams, by_envoy);
      }
    }
    self.upstreams.insert(id, e);
    self.by_envoy.insert(e, id);
  }

  /// Charges the router's stats with Envoy's, the stats of the cluster under the alt stat name
  /// too, as `chargeUpstreamCode` and `onUpstreamComplete` do.
  fn charge(&self, envoy: &mut impl EnvoyNetworkFilter, stat: RouterStat) {
    match stat {
      RouterStat::Code {
        cluster,
        names,
        id,
        status,
        canary,
      } => {
        let e = id.and_then(|id| self.envoy_id(id)).unwrap_or(0);
        let n = &*names;
        envoy.cluster_charge_response(
          &cluster,
          e,
          "",
          canary,
          n.internal,
          &n.virtual_host,
          &n.virtual_cluster,
          &n.route,
          Some(status),
          n.exclude_code_stats,
          None,
        );
        if let Some(alt) = &n.alt {
          envoy.cluster_charge_response(
            &cluster,
            e,
            alt,
            canary,
            n.internal,
            "",
            "",
            "",
            Some(status),
            n.exclude_code_stats,
            None,
          );
        }
      },
      RouterStat::RetriedCode {
        cluster,
        status,
        exclude,
      } => {
        // `chargeBasicResponseStat` under `retry.`.
        envoy.cluster_increment_counter(&cluster, "retry.upstream_rq_completed", 1);
        if !exclude {
          if let class @ 1 ..= 5 = status / 100 {
            envoy.cluster_increment_counter(&cluster, &format!("retry.upstream_rq_{class}xx"), 1);
          }
          let code = match status {
            100 ..= 599 => format!("retry.upstream_rq_{status}"),
            _ => "retry.upstream_rq_unknown".to_string(),
          };
          envoy.cluster_increment_counter(&cluster, &code, 1);
        }
      },
      RouterStat::Time {
        cluster,
        names,
        id,
        ms,
        canary,
      } => {
        let e = id.and_then(|id| self.envoy_id(id)).unwrap_or(0);
        let n = &*names;
        envoy.cluster_charge_response(
          &cluster,
          e,
          "",
          canary,
          n.internal,
          &n.virtual_host,
          &n.virtual_cluster,
          &n.route,
          None,
          false,
          Some(ms),
        );
        if let Some(alt) = &n.alt {
          envoy.cluster_charge_response(
            &cluster,
            e,
            alt,
            canary,
            n.internal,
            "",
            "",
            "",
            None,
            false,
            Some(ms),
          );
        }
      },
      RouterStat::Cluster { cluster, stat } => {
        envoy.cluster_increment_counter(&cluster, cluster_stat(stat), 1);
      },
      RouterStat::Route { names, stat } => {
        envoy.increment_route_stat(
          &names.virtual_host,
          &names.virtual_cluster,
          &names.route,
          route_stat(stat),
        );
      },
      RouterStat::Host { id, stat } => {
        if let Some(e) = self.envoy_id(id) {
          envoy.upstream_report_host(e, host_stat(stat), 0);
        }
      },
      RouterStat::Counter { cluster, name } => {
        envoy.cluster_increment_counter(&cluster, &name, 1);
      },
      RouterStat::Grpc { names, web, stat } => {
        use abi::{
          envoy_dynamic_module_type_network_filter_cluster_grpc_protocol as Protocol,
          envoy_dynamic_module_type_network_filter_cluster_grpc_stat as Kind,
        };
        use filter::GrpcStat;
        let (kind, status, value): (Kind, &[u8], u64) = match &stat {
          GrpcStat::Status(status) => (Kind::Status, status, 0),
          GrpcStat::Completed { success: true } => (Kind::Success, b"", 0),
          GrpcStat::Completed { success: false } => (Kind::Failure, b"", 0),
          GrpcStat::RequestMessages(n) => (Kind::RequestMessageCount, b"", *n),
          GrpcStat::ResponseMessages(n) => (Kind::ResponseMessageCount, b"", *n),
          GrpcStat::UpstreamTime(ms) => (Kind::UpstreamRqTime, b"", *ms),
        };
        let (service, method) = names
          .method
          .as_ref()
          .map_or((&b""[..], &b""[..]), |(s, m)| (s, m));
        envoy.cluster_charge_grpc_stat(
          &names.cluster,
          if web {
            Protocol::GrpcWeb
          } else {
            Protocol::Grpc
          },
          service,
          method,
          names.configured,
          kind,
          status,
          value,
        );
      },
    }
  }

  fn envoy_id(&self, id: UpstreamId) -> Option<u64> {
    self
      .upstreams
      .get(&id)
      .copied()
      .or_else(|| self.ended.filter(|(l, _)| *l == id).map(|(_, e)| e))
  }

  fn forget(&mut self, id: UpstreamId) -> Option<u64> {
    self.pending_connects.retain(|(p, ..)| *p != id);
    let e = self.upstreams.remove(&id)?;
    self.by_envoy.remove(&e);
    Some(e)
  }

  /// What the pooled connection `e` kept for the try that awaits it: the session of an HTTP/2
  /// connection resumes, and a connection of the other protocol will not do.
  fn pooled<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, id: UpstreamId, e: u64) -> Pooled {
    // A connection whose HTTP version the TLS handshake picks goes over HTTP/2 if it negotiated
    // `h2`, and HTTP/1.1 otherwise, as Envoy's mixed connection pool decides.
    if self.connection.upstream_auto(id) {
      let http2 = envoy
        .negotiated_protocol(e)
        .is_some_and(|p| p.as_slice() == b"h2");
      self.connection.settle_upstream(id, http2);
    }
    Pooled::of(
      envoy.upstream_take_state(e),
      self.connection.upstream_http2(id),
    )
  }

  /// The filter's scheduler, which timers and filter schedulers wake the filter through.
  fn waker<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF) -> Arc<dyn Wake> {
    self
      .waker
      .get_or_insert_with(|| Arc::new(SchedulerWaker(envoy.new_scheduler())))
      .clone()
  }

  fn report_upstream_host<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    id: UpstreamId,
    connection_id: u64,
  ) {
    // Whether the host takes TLS is kept only where the scheme is to match it.
    let tls = self.match_upstream_scheme;
    let host = envoy.upstream_host(connection_id).map(|host| {
      shared_host(
        host.id,
        host.address.as_slice(),
        host.hostname.as_slice(),
        tls && host.tls,
      )
    });
    if let Some(host) = host {
      // The try of the host starts, which its span starts with.
      scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_upstream_host(id, host)
      });
    }
  }

  fn report_upstream_local_address<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &ENF,
    id: UpstreamId,
    connection_id: u64,
  ) {
    let address = envoy
      .upstream_local_address(connection_id)
      .and_then(|text| self.upstream_local.parse(text.as_slice()));
    if let Some(address) = address {
      self.connection.on_upstream_local_address(id, address);
    }
  }

  /// Sets the filter's Envoy timer to `at`.
  fn arm_timer<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, at: Instant) {
    if self.closed {
      return;
    }
    if self.timer.is_none() {
      self.timer = envoy.new_timer();
    }
    if let Some(timer) = &self.timer {
      timer.enable(at.saturating_duration_since(Instant::now()));
      self.timers.armed(at);
    }
  }

  /// Carries out the actions, and the actions that carrying them out leads to, in order.
  fn run<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, actions: Vec<Action>) {
    let _clock = clock::Event::hold();
    // The buffers of actions go around: the connection takes the spare for what carrying these
    // out leads to, and their buffer is the next spare.
    self
      .connection
      .recycle_actions(std::mem::take(&mut self.spare_actions));
    let mut queue = VecDeque::from(actions);
    while let Some(action) = queue.pop_front() {
      self.run_action(envoy, action, &mut queue);
      // What Envoy ran inside the call runs now, before the actions after it.
      if !self.reentered.borrow().is_empty() {
        self.run_reentered(envoy, false);
      }
    }
    self.spare_actions = Vec::from(queue);
    if self.waker.is_none() && self.connection.wants_waker() {
      let waker = self.waker(envoy);
      self.connection.set_waker(waker);
    }
  }

  /// Carries out `action`, with the actions it leads to put at the front of `queue`.
  fn run_action<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    action: Action,
    queue: &mut VecDeque<Action>,
  ) {
    {
      let follow_up = match action {
        Action::UpstreamConnect {
          id,
          cluster,
          options,
        } => {
          let raw = connect_options(connection::unboxed_connect_options(options));
          let result = envoy.upstream_connect(&cluster, &raw);
          let (retry_cluster, retry_options) = (cluster, from_connect_options(raw));
          match result {
            UpstreamConnectResult::Ready(e) => {
              self.add_upstream(id, e);
              self.report_upstream_host(envoy, id, e);
              match self.pooled(envoy, id, e) {
                Pooled::Mismatched => {
                  self.forget(id);
                  envoy.upstream_close(e);
                  vec![Action::UpstreamConnect {
                    id,
                    cluster: retry_cluster,
                    options: connection::boxed_connect_options(retry_options),
                  }]
                },
                pooled => {
                  self.report_upstream_local_address(envoy, id, e);
                  let session = pooled.session();
                  scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
                    self.connection.on_upstream_ready_with(id, session)
                  })
                },
              }
            },
            UpstreamConnectResult::Pending(e) => {
              self.add_upstream(id, e);
              self
                .pending_connects
                .push((id, retry_cluster, retry_options));
              self.report_upstream_host(envoy, id, e);
              scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
                self.connection.on_upstream_pending(id)
              })
            },
            UpstreamConnectResult::ClusterNotFound => {
              scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
                self
                  .connection
                  .on_upstream_failure(id, UpstreamFailure::ClusterNotFound, "")
              })
            },
            UpstreamConnectResult::NoHealthyUpstream => {
              scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
                self
                  .connection
                  .on_upstream_failure(id, UpstreamFailure::NoHealthyUpstream, "")
              })
            },
            UpstreamConnectResult::Failed(reason) => {
              scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
                self.connection.on_upstream_failure(id, failure(reason), "")
              })
            },
          }
        },
        Action::Upstream { id, bytes } => {
          if let Some(&e) = self.upstreams.get(&id) {
            match body::moved(bytes, |source, slices| take_read(envoy, source, slices)) {
              Ok(moved) => moved
                .give(|b, release, ctx| unsafe { envoy.write_pieces(e, b, release, ctx, false) }),
              Err(bytes) if owned_write(&bytes) => give_owned(bytes, |b, release, ctx| unsafe {
                envoy.write_pieces(e, b, release, ctx, false)
              }),
              Err(bytes) => {
                envoy.write_to(e, &bytes, false);
                if let Body::Owned(buffer) = bytes {
                  spare::keep_buffer(buffer);
                }
              },
            }
          }
          vec![]
        },
        Action::UpstreamHalfClose(id) => {
          if let Some(&e) = self.upstreams.get(&id) {
            envoy.write_to(e, &[], true);
          }
          vec![]
        },
        Action::UpstreamRelease(id) => {
          if let Some(e) = self.forget(id) {
            // The mark keeps an HTTP/2 try from taking the connection for a fresh one.
            if !envoy.upstream_release(e, Some(UpstreamState::Static(&HTTP1_SESSION))) {
              envoy.upstream_close(e);
            }
          }
          vec![]
        },
        Action::UpstreamPark(id) => {
          let session = self.connection.take_parked(id);
          if let Some(e) = self.forget(id) {
            if !session.is_some_and(|s| envoy.upstream_release(e, Some(parked_state(s)))) {
              envoy.upstream_close(e);
            }
          }
          vec![]
        },
        Action::UpstreamClose(id) => {
          if let Some(e) = self.forget(id) {
            envoy.upstream_close(e);
          }
          vec![]
        },
        Action::Downstream(bytes) => {
          self.handed += bytes.len() as u64;
          match body::moved(bytes, |source, slices| take_read(envoy, source, slices)) {
            Ok(moved) => {
              moved.give(|b, release, ctx| unsafe { envoy.write_pieces(0, b, release, ctx, false) })
            },
            Err(bytes) if owned_write(&bytes) => give_owned(bytes, |b, release, ctx| unsafe {
              envoy.write_pieces(0, b, release, ctx, false)
            }),
            Err(bytes) => {
              envoy.inject_write_data(&bytes, false);
              if let Body::Owned(buffer) = bytes {
                spare::keep_buffer(buffer);
              }
            },
          }
          vec![]
        },
        Action::Close { delayed } => {
          use abi::envoy_dynamic_module_type_network_connection_close_type::*;
          envoy.close(
            if delayed {
              FlushWriteAndDelay
            } else {
              FlushWrite
            },
          );
          vec![]
        },
        Action::Abort { reason } => {
          envoy.close_with_details(
            abi::envoy_dynamic_module_type_network_connection_close_type::NoFlush,
            reason,
          );
          vec![]
        },
        Action::SetTimer { token, ms } => {
          let at = Instant::now() + Duration::from_millis(ms);
          if let Some(at) = self.timers.set(token, at) {
            self.arm_timer(envoy, at);
          }
          vec![]
        },
        Action::CancelTimer(token) => {
          self.timers.cancel(token);
          vec![]
        },
        Action::Outlier { id, result, status } => {
          if let Some(e) = self.envoy_id(id) {
            envoy.upstream_report_host(e, outlier_result(result), status);
          }
          vec![]
        },
        Action::HostUnhealthy(id) => {
          if let Some(e) = self.envoy_id(id) {
            envoy.upstream_report_host(e, HostReport::HealthCheckFailed, 0);
          }
          vec![]
        },
        Action::RouterStat(stat) => {
          self.charge(envoy, stat);
          vec![]
        },
        Action::UpstreamReadDisable { id, disable } => {
          if let Some(&e) = self.upstreams.get(&id) {
            envoy.upstream_read_disable(e, disable);
          }
          vec![]
        },
        Action::DownstreamReadDisable(disable) => {
          use abi::envoy_dynamic_module_type_network_connection_state::Open;
          // Envoy reads a closed connection's read disable as an error.
          if envoy.get_connection_state() == Open && (disable || self.read_disabled > 0) {
            if disable {
              self.read_disabled += 1;
            } else {
              self.read_disabled -= 1;
            }
            envoy.read_disable(disable);
          }
          vec![]
        },
      };
      let spent = crate::follow_up(queue, follow_up);
      self.connection.recycle_actions(spent);
    }
  }
}

/// Queues what carrying out an action led to after the actions queued before it, which the module
/// asked for first: a connection Envoy's pool gives at once can resume streams, whose writes then
/// go after the writes they had asked for.
pub(crate) fn follow_up(queue: &mut VecDeque<Action>, mut actions: Vec<Action>) -> Vec<Action> {
  // Most actions lead to none, and the rest mostly come after the last queued one, which takes
  // their buffer instead of copying them.
  if actions.is_empty() {
    return actions;
  }
  if queue.is_empty() {
    return Vec::from(std::mem::replace(queue, VecDeque::from(actions)));
  }
  queue.extend(actions.drain(..));
  actions
}

/// The hosts this worker reported last, which the requests of a pooled connection share.
const SHARED_HOSTS: usize = 4;

/// The host `id` with `address` and `hostname`, shared with the last report of the same host on
/// this worker.
fn shared_host(id: u64, address: &[u8], hostname: &[u8], tls: bool) -> Arc<UpstreamHost> {
  type Recent = std::cell::RefCell<(SmallVec<[Arc<UpstreamHost>; SHARED_HOSTS]>, usize)>;
  thread_local! {
    static RECENT: Recent = const { std::cell::RefCell::new((SmallVec::new_const(), 0)) };
  }
  RECENT.with_borrow_mut(|(hosts, next)| {
    let same = |h: &&Arc<UpstreamHost>| {
      h.id == id
        && h.tls == tls
        && h.address().as_bytes() == address
        && h.hostname.as_bytes() == hostname
    };
    if let Some(h) = hosts.iter().find(same) {
      return h.clone();
    }
    let host = Arc::new(
      UpstreamHost::new(
        String::from_utf8_lossy(address).into_owned(),
        String::from_utf8_lossy(hostname).into_owned(),
        id,
      )
      .with_tls(tls),
    );
    if hosts.len() < SHARED_HOSTS {
      hosts.push(host.clone());
    } else {
      hosts[*next] = host.clone();
      *next = (*next + 1) % SHARED_HOSTS;
    }
    host
  })
}

/// The name of a counter of a cluster's traffic stats.
fn cluster_stat(stat: ClusterStat) -> &'static str {
  match stat {
    ClusterStat::Timeout => "upstream_rq_timeout",
    ClusterStat::PerTryTimeout => "upstream_rq_per_try_timeout",
    ClusterStat::PerTryIdleTimeout => "upstream_rq_per_try_idle_timeout",
    ClusterStat::Retry => "upstream_rq_retry",
    ClusterStat::RetrySuccess => "upstream_rq_retry_success",
    ClusterStat::RetryLimitExceeded => "upstream_rq_retry_limit_exceeded",
    ClusterStat::RetryOverflow => "upstream_rq_retry_overflow",
    ClusterStat::RetryBackoffExponential => "upstream_rq_retry_backoff_exponential",
    ClusterStat::RetryBackoffRatelimited => "upstream_rq_retry_backoff_ratelimited",
    ClusterStat::MaxDurationReached => "upstream_rq_max_duration_reached",
    ClusterStat::InternalRedirectSucceeded => "upstream_internal_redirect_succeeded_total",
    ClusterStat::InternalRedirectFailed => "upstream_internal_redirect_failed_total",
    ClusterStat::RetryOrShadowAbandoned => "retry_or_shadow_abandoned",
    ClusterStat::FlowControlPausedReading => "upstream_flow_control_paused_reading_total",
    ClusterStat::FlowControlResumedReading => "upstream_flow_control_resumed_reading_total",
    ClusterStat::FlowControlBackedUp => "upstream_flow_control_backed_up_total",
    ClusterStat::FlowControlDrained => "upstream_flow_control_drained_total",
    ClusterStat::RqTotal => "upstream_rq_total",
    ClusterStat::RxReset => "upstream_rq_rx_reset",
    ClusterStat::TxReset => "upstream_rq_tx_reset",
  }
}

fn route_stat(stat: RouteStat) -> abi::envoy_dynamic_module_type_network_filter_route_stat {
  use abi::envoy_dynamic_module_type_network_filter_route_stat::*;
  match stat {
    RouteStat::Total => UpstreamRqTotal,
    RouteStat::Timeout => UpstreamRqTimeout,
    RouteStat::Retry => UpstreamRqRetry,
    RouteStat::RetrySuccess => UpstreamRqRetrySuccess,
    RouteStat::RetryLimitExceeded => UpstreamRqRetryLimitExceeded,
    RouteStat::RetryOverflow => UpstreamRqRetryOverflow,
  }
}

use abi::envoy_dynamic_module_type_network_filter_upstream_host_report as HostReport;

fn host_stat(stat: HostStat) -> HostReport {
  use HostReport::*;
  match stat {
    HostStat::Success => RqSuccess,
    HostStat::Error => RqError,
    HostStat::Timeout => RqTimeout,
  }
}

fn outlier_result(result: OutlierResult) -> HostReport {
  use HostReport::*;
  match result {
    OutlierResult::Timeout => LocalOriginTimeout,
    OutlierResult::ConnectFailed => LocalOriginConnectFailed,
    OutlierResult::ConnectSuccess => LocalOriginConnectSuccess,
    OutlierResult::RequestFailed => ExtOriginRequestFailed,
    OutlierResult::RequestSuccess => ExtOriginRequestSuccess,
    OutlierResult::RequestDegraded => ExtOriginRequestDegraded,
  }
}

fn failure(reason: FailureReason) -> UpstreamFailure {
  match reason {
    FailureReason::Overflow => UpstreamFailure::Overflow,
    FailureReason::LocalConnectionFailure => UpstreamFailure::LocalConnectionFailure,
    FailureReason::RemoteConnectionFailure => UpstreamFailure::RemoteConnectionFailure,
    FailureReason::Timeout => UpstreamFailure::Timeout,
    FailureReason::PendingTimeout => UpstreamFailure::PendingTimeout,
  }
}

fn certificates<ENF: EnvoyNetworkFilter>(envoy: &ENF) -> request_headers::Certificates {
  let text = |b: Option<EnvoyBuffer>| {
    b.map(|b| String::from_utf8_lossy(b.as_slice()).into_owned())
      .unwrap_or_default()
  };
  let texts = |list: Vec<EnvoyBuffer>| {
    list
      .iter()
      .map(|b| String::from_utf8_lossy(b.as_slice()).into_owned())
      .collect()
  };
  // The full chain starts with the peer's certificate.
  let peer_chain: Vec<String> = texts(envoy.get_ssl_peer_certificate_chain());
  request_headers::Certificates {
    tls_version: text(
      envoy.get_attribute_string(abi::envoy_dynamic_module_type_attribute_id::ConnectionTlsVersion),
    ),
    local_subject: text(envoy.get_attribute_string(
      abi::envoy_dynamic_module_type_attribute_id::ConnectionSubjectLocalCertificate,
    )),
    local_uri_sans: texts(envoy.get_ssl_local_uri_sans()),
    local_dns_san: text(envoy.get_attribute_string(
      abi::envoy_dynamic_module_type_attribute_id::ConnectionDnsSanLocalCertificate,
    )),
    peer_digest: text(envoy.get_attribute_string(
      abi::envoy_dynamic_module_type_attribute_id::ConnectionSha256PeerCertificateDigest,
    )),
    peer_subject: text(envoy.get_ssl_subject()),
    peer_issuer: text(envoy.get_ssl_issuer()),
    peer_uri_sans: texts(envoy.get_ssl_uri_sans()),
    peer_dns_sans: texts(envoy.get_ssl_dns_sans()),
    peer_certificate: peer_chain.first().cloned().unwrap_or_default(),
    peer_chain,
    parsed_chain: std::sync::OnceLock::new(),
  }
}

/// An IP address and port, which Envoy gives as `ip:port` or `[ip]:port`; none for a pipe.
fn socket_address(text: &[u8]) -> Option<std::net::SocketAddr> {
  std::str::from_utf8(text).ok()?.parse().ok()
}

/// The text of the last address parsed, and what it parsed to, for the next text, which is mostly
/// the same.
#[derive(Default)]
struct LastAddress(SmallVec<[u8; 48]>, Option<std::net::SocketAddr>);

impl LastAddress {
  /// [`socket_address`] of `text`.
  fn parse(&mut self, text: &[u8]) -> Option<std::net::SocketAddr> {
    if self.0.is_empty() || self.0.as_slice() != text {
      *self = LastAddress(SmallVec::from_slice(text), socket_address(text));
    }
    self.1
  }
}

/// An IP address and its port, apart.
fn ip_port(ip: &[u8], port: u32) -> Option<std::net::SocketAddr> {
  let ip = std::str::from_utf8(ip).ok()?.parse().ok()?;
  Some(std::net::SocketAddr::new(ip, u16::try_from(port).ok()?))
}

impl FilterState {
  fn on_new_connection<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF) {
    envoy.set_delayed_close_timeout(self.delayed_close_timeout);
    if self.add_proxy_protocol_connection_state {
      envoy.add_proxy_protocol_connection_state();
    }
    self.connection.set_buffer_limit(envoy.get_buffer_limit());
    use abi::envoy_dynamic_module_type_attribute_id::{DestinationAddress, SourceAddress};
    let address = |id| socket_address(envoy.get_attribute_string(id)?.as_slice());
    let direct =
      |a: Option<(EnvoyBuffer, u32)>| a.and_then(|(ip, port)| ip_port(ip.as_slice(), port));
    let direction =
      envoy.get_attribute_int(abi::envoy_dynamic_module_type_attribute_id::XdsListenerDirection);
    let (direct_local, local_address_restored) = envoy.get_direct_local_address();
    self.connection.set_downstream(DownstreamConnection {
      remote: address(SourceAddress),
      direct_remote: direct(envoy.get_direct_remote_address()),
      local: address(DestinationAddress),
      direct_local: direct(direct_local),
      local_address_restored,
      ssl: envoy.is_ssl(),
      id: envoy.get_connection_id(),
      outbound: direction == Some(2),
      listener_direction: direction,
      filter_chain_name: envoy
        .get_attribute_string(abi::envoy_dynamic_module_type_attribute_id::XdsFilterChainName)
        .map(|s| String::from_utf8_lossy(s.as_slice()).into())
        .unwrap_or_default(),
      ..Default::default()
    });
    let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
      self.connection.start()
    });
    self.run(envoy, actions);
    self.started = true;
    if self.drain_pending {
      self.drain(envoy);
    }
  }

  fn on_read<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, end_stream: bool) {
    if !std::mem::replace(&mut self.handshake_read, true) {
      self.read_handshake(envoy);
    }
    let mut chunks = [EnvoyBuffer::default(); READ_CHUNKS];
    match envoy.get_read_buffer_chunks_into(&mut chunks) {
      Some((n, _)) => {
        let spans: SmallVec<[_; READ_CHUNKS]> = chunks[.. n].iter().map(span).collect();
        self.read_downstream::<_, READ_CHUNKS>(envoy, &spans, end_stream);
      },
      None => self.read_many_downstream(envoy, end_stream),
    }
  }

  fn on_event<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
    use abi::envoy_dynamic_module_type_network_connection_event::*;
    if matches!(event, RemoteClose | LocalClose) {
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_close_event(event == LocalClose)
      });
      self.run(envoy, actions);
      self.closed = true;
      self.timer = None;
    }
  }

  fn on_upstream_ready<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, connection_id: u64) {
    if let Some(id) = self.local_id(connection_id) {
      let connect = self
        .pending_connects
        .iter()
        .position(|(p, ..)| *p == id)
        .map(|i| self.pending_connects.swap_remove(i));
      let session = match self.pooled(envoy, id, connection_id) {
        Pooled::Mismatched => {
          self.forget(id);
          envoy.upstream_close(connection_id);
          if let Some((id, cluster, options)) = connect {
            self.run(
              envoy,
              vec![Action::UpstreamConnect {
                id,
                cluster,
                options: connection::boxed_connect_options(options),
              }],
            );
          }
          return;
        },
        pooled => pooled.session(),
      };
      self.report_upstream_local_address(envoy, id, connection_id);
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_upstream_ready_with(id, session)
      });
      self.run(envoy, actions);
    }
  }

  fn on_upstream_failure<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    connection_id: u64,
    reason: FailureReason,
    transport_failure_reason: &[u8],
  ) {
    if let Some(id) = self.local_id(connection_id) {
      self.forget(id);
      self.ended = Some((id, connection_id));
      let transport = String::from_utf8_lossy(transport_failure_reason).into_owned();
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self
          .connection
          .on_upstream_failure(id, failure(reason), &transport)
      });
      self.run(envoy, actions);
      self.ended = None;
    }
  }

  fn on_upstream_data<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    connection_id: u64,
    data: &[EnvoyBuffer],
    end_stream: bool,
  ) {
    if let Some(id) = self.local_id(connection_id) {
      if data.len() <= READ_CHUNKS {
        self.read_upstream::<_, READ_CHUNKS>(envoy, id, connection_id, data, end_stream);
      } else {
        self.read_many_upstream(envoy, id, connection_id, data, end_stream);
      }
    }
  }

  /// [`FilterState::on_upstream_data`] of bytes that are not Envoy's to lend.
  fn on_upstream_bytes<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    connection_id: u64,
    data: &[u8],
    end_stream: bool,
  ) {
    if let Some(id) = self.local_id(connection_id) {
      let connection = &mut self.connection;
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        connection.on_upstream_reads(id, &[data], end_stream)
      });
      self.run(envoy, actions);
    }
  }

  /// The downstream write buffer went over its high watermark, or `above` false, below its low.
  fn on_watermark<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, above: bool) {
    let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
      self.connection.on_downstream_watermark(above)
    });
    self.run(envoy, actions);
  }

  fn on_drain<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF) {
    if self.started {
      self.drain(envoy);
    } else {
      self.drain_pending = true;
    }
  }

  /// [`FilterState::on_watermark`] of an upstream connection's write buffer.
  fn on_upstream_watermark<ENF: EnvoyNetworkFilter>(
    &mut self,
    envoy: &mut ENF,
    connection_id: u64,
    above: bool,
  ) {
    if let Some(id) = self.local_id(connection_id) {
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_upstream_watermark(id, above)
      });
      self.run(envoy, actions);
    }
  }

  fn on_upstream_close<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, connection_id: u64) {
    if let Some(id) = self.local_id(connection_id) {
      self.forget(id);
      self.ended = Some((id, connection_id));
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_upstream_close(id)
      });
      self.run(envoy, actions);
      self.ended = None;
    }
  }

  fn on_scheduled<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, event_id: u64) {
    if event_id == FILTER_EVENTS {
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_filter_events()
      });
      self.run(envoy, actions);
    }
  }

  fn on_timer_fired<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF) {
    for token in self.timers.due(Instant::now()) {
      let actions = scoped(envoy, &self.upstreams, self.handed, &mut self.spans, || {
        self.connection.on_timer(token)
      });
      self.run(envoy, actions);
    }
    if let Some(at) = self.timers.earliest() {
      self.arm_timer(envoy, at);
    }
  }

  /// Runs the hooks that ran while the state was in use, and those that running them leads to.
  /// Without `reads`, a read waits, since the hook that has the state may still be reading what
  /// Envoy would hand it again.
  fn run_reentered<ENF: EnvoyNetworkFilter>(&mut self, envoy: &mut ENF, reads: bool) {
    loop {
      let next = {
        let mut queue = self.reentered.borrow_mut();
        match reads {
          true => queue.pop_front(),
          false => queue
            .iter()
            .position(|h| !matches!(h, Reentered::Read(_)))
            .and_then(|i| queue.remove(i)),
        }
      };
      let Some(hook) = next else {
        return;
      };
      match hook {
        Reentered::Read(end_stream) => self.on_read(envoy, end_stream),
        Reentered::Event(event) => self.on_event(envoy, event),
        Reentered::Watermark(above) => self.on_watermark(envoy, above),
        Reentered::Drain => self.on_drain(envoy),
        Reentered::Scheduled(event_id) => self.on_scheduled(envoy, event_id),
        Reentered::Timer => self.on_timer_fired(envoy),
        Reentered::UpstreamReady(id) => self.on_upstream_ready(envoy, id),
        Reentered::UpstreamFailure(id, reason, transport) => {
          self.on_upstream_failure(envoy, id, reason, &transport)
        },
        Reentered::UpstreamData(id, data, end_stream) => {
          self.on_upstream_bytes(envoy, id, &data, end_stream)
        },
        Reentered::UpstreamWatermark(id, above) => self.on_upstream_watermark(envoy, id, above),
        Reentered::UpstreamClose(id) => self.on_upstream_close(envoy, id),
      }
    }
  }
}

impl HcmFilter {
  /// Runs `hook` with the state, and then the hooks that ran while it had it; or, if another hook
  /// has the state, leaves `reentered` for that one.
  fn enter<ENF: EnvoyNetworkFilter>(
    &self,
    envoy: &mut ENF,
    hook: impl FnOnce(&mut FilterState, &mut ENF),
    reentered: impl FnOnce() -> Reentered,
  ) {
    match self.state.try_borrow_mut() {
      Ok(mut state) => {
        hook(&mut state, envoy);
        state.run_reentered(envoy, true);
      },
      Err(_) => self.reentered.borrow_mut().push_back(reentered()),
    }
  }
}

impl<ENF: EnvoyNetworkFilter> NetworkFilter<ENF> for HcmFilter {
  fn on_new_connection(&self, envoy: &mut ENF) -> DataStatus {
    // Envoy runs this first, so nothing has the state.
    self.state.borrow_mut().on_new_connection(envoy);
    self.state.borrow_mut().run_reentered(envoy, true);
    DataStatus::StopIteration
  }

  fn on_read(&self, envoy: &mut ENF, _: usize, end_stream: bool) -> DataStatus {
    self.enter(
      envoy,
      |s, envoy| s.on_read(envoy, end_stream),
      || Reentered::Read(end_stream),
    );
    DataStatus::StopIteration
  }

  fn on_write(&self, _: &mut ENF, _: usize, _: bool) -> DataStatus {
    DataStatus::Continue
  }

  fn on_event(
    &self,
    envoy: &mut ENF,
    event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
    self.enter(
      envoy,
      |s, envoy| s.on_event(envoy, event),
      || Reentered::Event(event),
    );
  }

  fn on_upstream_ready(&self, envoy: &mut ENF, connection_id: u64) {
    self.enter(
      envoy,
      |s, envoy| s.on_upstream_ready(envoy, connection_id),
      || Reentered::UpstreamReady(connection_id),
    );
  }

  fn on_upstream_failure(
    &self,
    envoy: &mut ENF,
    connection_id: u64,
    reason: FailureReason,
    transport_failure_reason: EnvoyBuffer,
  ) {
    let transport = transport_failure_reason.as_slice();
    self.enter(
      envoy,
      |s, envoy| s.on_upstream_failure(envoy, connection_id, reason, transport),
      || Reentered::UpstreamFailure(connection_id, reason, transport.to_vec()),
    );
  }

  fn on_upstream_data(
    &self,
    envoy: &mut ENF,
    connection_id: u64,
    data: &[EnvoyBuffer],
    end_stream: bool,
  ) {
    // Envoy drains the data when the hook returns, so one that waits keeps a copy.
    self.enter(
      envoy,
      |s, envoy| s.on_upstream_data(envoy, connection_id, data, end_stream),
      || {
        let bytes = data.iter().flat_map(|b| b.as_slice()).copied().collect();
        Reentered::UpstreamData(connection_id, bytes, end_stream)
      },
    );
  }

  fn on_above_write_buffer_high_watermark(&self, envoy: &mut ENF) {
    self.enter(
      envoy,
      |s, envoy| s.on_watermark(envoy, true),
      || Reentered::Watermark(true),
    );
  }

  fn on_below_write_buffer_low_watermark(&self, envoy: &mut ENF) {
    self.enter(
      envoy,
      |s, envoy| s.on_watermark(envoy, false),
      || Reentered::Watermark(false),
    );
  }

  fn on_drain(&self, envoy: &mut ENF) {
    self.enter(envoy, |s, envoy| s.on_drain(envoy), || Reentered::Drain);
  }

  fn on_upstream_above_write_buffer_high_watermark(&self, envoy: &mut ENF, connection_id: u64) {
    self.enter(
      envoy,
      |s, envoy| s.on_upstream_watermark(envoy, connection_id, true),
      || Reentered::UpstreamWatermark(connection_id, true),
    );
  }

  fn on_upstream_below_write_buffer_low_watermark(&self, envoy: &mut ENF, connection_id: u64) {
    self.enter(
      envoy,
      |s, envoy| s.on_upstream_watermark(envoy, connection_id, false),
      || Reentered::UpstreamWatermark(connection_id, false),
    );
  }

  fn on_upstream_close(
    &self,
    envoy: &mut ENF,
    connection_id: u64,
    _event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
    self.enter(
      envoy,
      |s, envoy| s.on_upstream_close(envoy, connection_id),
      || Reentered::UpstreamClose(connection_id),
    );
  }

  fn on_scheduled(&self, envoy: &mut ENF, event_id: u64) {
    self.enter(
      envoy,
      |s, envoy| s.on_scheduled(envoy, event_id),
      || Reentered::Scheduled(event_id),
    );
  }

  fn on_timer_fired(&self, envoy: &mut ENF, _timer: &dyn EnvoyNetworkFilterTimer) {
    self.enter(
      envoy,
      |s, envoy| s.on_timer_fired(envoy),
      || Reentered::Timer,
    );
  }
}

/// The downstream connection, through the network filter, with how many bytes the filter handed
/// it to write and the filter's spans.
struct Downstream<'a, ENF>(
  &'a mut ENF,
  &'a id_map::IdMap<UpstreamId, u64>,
  u64,
  &'a mut Spans,
);

/// The headers of a request as the tracer's callbacks take them.
fn trace_headers(h: &headers::HeaderMap) -> SmallVec<[(&[u8], &[u8]); 32]> {
  h.iter().collect()
}

impl<ENF: EnvoyNetworkFilter> tracing::Tracer for Downstream<'_, ENF> {
  fn start_span(
    &mut self,
    headers: &headers::HeaderMap,
    kind: tracing::SpanKind,
    reason: tracing::Reason,
    health_check: bool,
    start_ns: u64,
  ) -> Option<(u64, Vec<tracing::HeaderChange>)> {
    use abi::envoy_dynamic_module_type_network_filter_trace_reason as TraceReason;
    let trace_reason = match reason {
      _ if health_check => TraceReason::HealthCheck,
      tracing::Reason::NotTraceable => TraceReason::NotTraceable,
      tracing::Reason::Sampling => TraceReason::Sampling,
      tracing::Reason::ServiceForced => TraceReason::ServiceForced,
      tracing::Reason::ClientForced => TraceReason::ClientForced,
    };
    let span = self.0.start_span(
      &trace_headers(headers),
      kind.egress,
      kind.spawn_upstream_span,
      !health_check && reason.traced(),
      trace_reason,
      start_ns,
    )?;
    Some((self.3.add(span), self.0.trace_context_changes()))
  }

  fn set_operation(&mut self, span: u64, operation: &str) {
    if let Some(span) = self.3.get(span) {
      span.set_operation(operation);
    }
  }

  fn set_tag(&mut self, span: u64, name: &str, value: &[u8], value_type: tracing::TagType) {
    use abi::envoy_dynamic_module_type_span_tag_type as TagType;
    let value_type = match value_type {
      tracing::TagType::String => TagType::String,
      tracing::TagType::Int => TagType::Int,
      tracing::TagType::Double => TagType::Double,
      tracing::TagType::Bool => TagType::Bool,
    };
    if let Some(span) = self.3.get(span) {
      span.set_tag(name, value, value_type);
    }
  }

  fn log(&mut self, span: u64, timestamp_ns: u64, event: &str) {
    if let Some(span) = self.3.get(span) {
      self.0.span_log(span, timestamp_ns, event);
    }
  }

  fn set_sampled(&mut self, span: u64, sampled: bool) {
    if let Some(span) = self.3.get(span) {
      span.set_sampled(sampled);
    }
  }

  fn use_local_decision(&mut self, span: u64) -> bool {
    self
      .3
      .get(span)
      .is_some_and(NetworkSpan::use_local_decision)
  }

  fn disable_local_decision(&mut self, span: u64) {
    if let Some(span) = self.3.get(span) {
      span.disable_local_decision();
    }
  }

  fn baggage(&mut self, span: u64, key: &str) -> Option<String> {
    self.3.get(span)?.baggage(key)
  }

  fn set_baggage(&mut self, span: u64, key: &str, value: &str) {
    if let Some(span) = self.3.get(span) {
      span.set_baggage(key, value);
    }
  }

  fn is_exported(&mut self, span: u64) -> bool {
    self.3.get(span).is_some_and(NetworkSpan::is_sampled)
  }

  fn spawn_child(
    &mut self,
    span: u64,
    kind: tracing::SpanKind,
    name: &str,
    start_ns: u64,
  ) -> Option<u64> {
    let child = self.0.span_spawn_child(
      self.3.get(span)?,
      kind.egress,
      kind.spawn_upstream_span,
      name,
      start_ns,
    )?;
    Some(self.3.add(child))
  }

  fn inject_context(
    &mut self,
    span: u64,
    headers: &headers::HeaderMap,
    upstream: Option<UpstreamId>,
  ) -> Vec<tracing::HeaderChange> {
    let connection_id = upstream
      .and_then(|id| self.1.get(&id).copied())
      .unwrap_or(0);
    let Some(span) = self.3.get(span) else {
      return Vec::new();
    };
    if !self
      .0
      .span_inject_context(span, &trace_headers(headers), connection_id)
    {
      return Vec::new();
    }
    self.0.trace_context_changes()
  }

  fn trace_id(&mut self, span: u64) -> Option<String> {
    self.3.get(span)?.trace_id()
  }

  fn span_id(&mut self, span: u64) -> Option<String> {
    self.3.get(span)?.span_id()
  }

  fn finish(&mut self, span: u64) {
    // Dropping the span finishes it.
    self.3.live.remove(&span);
  }
}

impl<ENF: EnvoyNetworkFilter> downstream::DownstreamConnection for Downstream<'_, ENF> {
  fn tracer(&mut self) -> Option<&mut dyn tracing::Tracer> {
    Some(self)
  }

  fn filter_state_bytes(&self, key: &str) -> Option<Vec<u8>> {
    let value = self.0.get_filter_state_bytes(key.as_bytes())?;
    Some(value.as_slice().to_vec())
  }

  fn filter_state_serialized(&self, key: &str) -> Option<Vec<u8>> {
    let value = self.0.get_filter_state_typed(key.as_bytes())?;
    Some(value.as_slice().to_vec())
  }

  fn set_filter_state_bytes(&mut self, key: &str, value: &[u8]) -> bool {
    self.0.set_filter_state_bytes(key.as_bytes(), value)
  }

  fn set_filter_state_typed(&mut self, key: &str, value: &[u8]) -> bool {
    self.0.set_filter_state_typed(key.as_bytes(), value)
  }

  fn attribute_string(&self, id: abi::envoy_dynamic_module_type_attribute_id) -> Option<Vec<u8>> {
    Some(self.0.get_attribute_string(id)?.as_slice().to_vec())
  }

  fn attribute_int(&self, id: abi::envoy_dynamic_module_type_attribute_id) -> Option<u64> {
    self.0.get_attribute_int(id).map(|v| v as u64)
  }

  fn attribute_bool(&self, id: abi::envoy_dynamic_module_type_attribute_id) -> Option<bool> {
    self.0.get_attribute_bool(id)
  }

  fn cluster_exists(&self, name: &str) -> bool {
    self.0.get_cluster_host_count(name, 0).is_some()
  }

  fn cluster_upstream_http_protocol_options(
    &self,
    name: &str,
  ) -> Option<downstream::UpstreamHttpOptions> {
    // The options are the same whatever version the request is of.
    self
      .0
      .get_cluster_http_options(name, downstream::HttpProtocol::Http11)
      .map(|(_, options)| options)
  }

  fn acquire_cluster_retry(
    &mut self,
    name: &str,
    high_priority: bool,
  ) -> Option<downstream::RetryLease> {
    let retry = self
      .0
      .cluster_resource_acquire(name, Resource::Retries, high_priority)?;
    Some(downstream::RetryLease::Envoy(retry))
  }

  fn cluster_choose_host(
    &mut self,
    name: &str,
    options: &connection::ConnectOptions,
    hosts: &[u64],
  ) -> Option<Result<u64, String>> {
    let options = connect_options(options.clone());
    let (id, address) = self.0.cluster_choose_host(name, &options)?;
    Some(
      if hosts.contains(&id) {
        Ok(id)
      } else {
        Err(String::from_utf8_lossy(address.as_slice()).into_owned())
      },
    )
  }

  fn upstream_is_draining(&self, id: UpstreamId) -> bool {
    self
      .1
      .get(&id)
      .is_some_and(|&e| self.0.upstream_is_draining(e))
  }

  fn new_retry_priority(&mut self, config: &[u8], max_retries: u32) -> Option<u64> {
    self.0.new_retry_priority(config, max_retries)
  }

  fn retry_priority_host_attempted(&mut self, priority: u64, id: UpstreamId) {
    if let Some(&e) = self.1.get(&id) {
      self.0.retry_priority_on_host_attempted(priority, e);
    }
  }

  fn delete_retry_priority(&mut self, priority: u64) {
    self.0.delete_retry_priority(priority);
  }

  fn acquire_cluster_request(
    &mut self,
    name: &str,
    high_priority: bool,
  ) -> Option<downstream::RetryLease> {
    let request = self
      .0
      .cluster_resource_acquire(name, Resource::Requests, high_priority)?;
    Some(downstream::RetryLease::Envoy(request))
  }

  fn cluster_host_count(&self, name: &str, priority: u32) -> Option<(usize, usize, usize)> {
    let c = self.0.get_cluster_host_count(name, priority)?;
    Some((c.total, c.healthy, c.degraded))
  }

  fn cluster_upstream_http_protocols(
    &self,
    name: &str,
    downstream: downstream::HttpProtocol,
  ) -> Option<downstream::HttpProtocols> {
    self
      .0
      .get_cluster_http_options(name, downstream)
      .map(|(p, _)| SmallVec::from_slice(&p))
  }

  fn worker_index(&self) -> u32 {
    self.0.get_worker_index()
  }

  fn should_drain_close(&mut self, ramp_factor: f64) -> bool {
    self.0.should_drain_close(ramp_factor)
  }

  fn health_check_failed(&mut self) -> bool {
    self.0.is_health_check_failed()
  }

  fn sent(&mut self) -> Option<u64> {
    let held = self.0.get_connection_write_buffer_length()?;
    Some(self.2.saturating_sub(held))
  }

  fn overload_action_state(&mut self, name: &str) -> f64 {
    self.0.get_overload_action_state(name)
  }

  fn add_upstream_socket_option(
    &mut self,
    level: i64,
    name: i64,
    state: abi::envoy_dynamic_module_type_socket_option_state,
    value: &downstream::SocketValue,
  ) {
    match value {
      downstream::SocketValue::Int(v) => self.0.set_socket_option_int(level, name, state, *v),
      downstream::SocketValue::Bytes(v) => self.0.set_socket_option_bytes(level, name, state, v),
    }
  }

  fn take_read(&mut self, source: body::ReadSource, slices: &mut Vec<network::EnvoySlice>) {
    self.0.take_read_slices(source.envoy_id(), slices);
  }

  fn update_metric(
    &mut self,
    id: usize,
    update: metrics::Update,
  ) -> abi::envoy_dynamic_module_type_metrics_result {
    use metrics::Update;
    let result = match update {
      Update::Increment(v) => self.0.increment_counter(EnvoyCounterId(id), v),
      Update::Increase(v) => self.0.increase_gauge(EnvoyGaugeId(id), v),
      Update::Decrease(v) => self.0.decrease_gauge(EnvoyGaugeId(id), v),
      Update::Set(v) => self.0.set_gauge(EnvoyGaugeId(id), v),
      Update::Record(v) => self.0.record_histogram_value(EnvoyHistogramId(id), v),
    };
    result
      .err()
      .unwrap_or(abi::envoy_dynamic_module_type_metrics_result::Success)
  }
}

/// The network filter's configuration while Envoy creates it.
struct NetworkConfig<'a, EC> {
  config: &'a mut EC,
  events: Arc<config_env::ConfigEvents>,
  /// The generic secrets subscribed to so far, by the IDs of their subscriptions.
  secrets: Vec<(u64, Arc<secret::GenericSecret>)>,
  threads: Option<Arc<dyn access_log::grpc::Threads>>,
  listeners: Vec<Arc<dyn config_env::ConfigListener>>,
}

/// The configuration's gRPC streams and timers of each thread, as the SDK reaches them.
struct SdkThreads<T>(T);

impl<T: EnvoyNetworkFilterConfigThreads> access_log::grpc::Threads for SdkThreads<T> {
  fn start_grpc_stream(
    &self,
    grpc_service: &[u8],
    service: &str,
    method: &str,
    retry_policy: &[u8],
  ) -> Option<u64> {
    self
      .0
      .start_grpc_stream(grpc_service, service, method, retry_policy)
  }

  fn send_grpc_stream_message(&self, stream_id: u64, message: &[u8], end_stream: bool) -> bool {
    self
      .0
      .send_grpc_stream_message(stream_id, message, end_stream)
  }

  fn grpc_stream_above_high_watermark(&self, stream_id: u64) -> bool {
    self
      .0
      .grpc_stream_is_above_write_buffer_high_watermark(stream_id)
  }

  fn new_timer(&self) -> Option<u64> {
    self.0.new_timer()
  }

  fn enable_timer(&self, timer_id: u64, delay: Duration) {
    self.0.enable_timer(timer_id, delay)
  }

  fn increment_counter(&self, id: usize, value: u64) {
    self.0.increment_counter(EnvoyCounterId(id), value)
  }
}

impl<EC: EnvoyNetworkFilterConfig> config_env::ConfigEnv for NetworkConfig<'_, EC> {
  fn define_metric(
    &mut self,
    kind: metrics::Kind,
    name: &str,
  ) -> Result<usize, abi::envoy_dynamic_module_type_metrics_result> {
    Ok(match kind {
      metrics::Kind::Counter => self.config.define_counter(name)?.0,
      metrics::Kind::Gauge => self.config.define_gauge(name)?.0,
      metrics::Kind::Histogram => self.config.define_histogram(name)?.0,
    })
  }

  fn define_root_metric(
    &mut self,
    kind: metrics::Kind,
    name: &str,
  ) -> Result<usize, abi::envoy_dynamic_module_type_metrics_result> {
    Ok(match kind {
      metrics::Kind::Counter => self.config.define_root_counter(name)?.0,
      metrics::Kind::Gauge => self.config.define_root_gauge(name)?.0,
      metrics::Kind::Histogram => self.config.define_root_histogram(name)?.0,
    })
  }

  fn update_metric(
    &mut self,
    id: usize,
    update: metrics::Update,
  ) -> abi::envoy_dynamic_module_type_metrics_result {
    use metrics::Update;
    let result = match update {
      Update::Increment(v) => self.config.increment_counter(EnvoyCounterId(id), v),
      Update::Increase(v) => self.config.increase_gauge(EnvoyGaugeId(id), v),
      Update::Decrease(v) => self.config.decrease_gauge(EnvoyGaugeId(id), v),
      Update::Set(v) => self.config.set_gauge(EnvoyGaugeId(id), v),
      Update::Record(v) => self.config.record_histogram_value(EnvoyHistogramId(id), v),
    };
    result
      .err()
      .unwrap_or(abi::envoy_dynamic_module_type_metrics_result::Success)
  }

  fn load_shed_point(&mut self, name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>> {
    self.config.get_load_shed_point(name)
  }

  fn events(&self) -> Option<Arc<config_env::ConfigEvents>> {
    Some(self.events.clone())
  }

  fn threads(&mut self) -> Option<Arc<dyn access_log::grpc::Threads>> {
    let threads = self
      .threads
      .get_or_insert_with(|| Arc::new(SdkThreads(self.config.threads())));
    Some(threads.clone())
  }

  fn listen(&mut self, listener: Arc<dyn config_env::ConfigListener>) {
    self.listeners.push(listener);
  }

  fn generic_secret(&mut self, sds_secret_config: &[u8]) -> Option<Arc<secret::GenericSecret>> {
    let (id, now) = self.config.subscribe_generic_secret(sds_secret_config)?;
    let secret = Arc::new(secret::GenericSecret::default());
    secret.update(&now);
    self.secrets.push((id, secret.clone()));
    Some(secret)
  }
}

/// Runs `f`, which drives the connection, where filters can reach the downstream connection.
fn scoped<ENF: EnvoyNetworkFilter, R>(
  envoy: &mut ENF,
  upstreams: &id_map::IdMap<UpstreamId, u64>,
  handed: u64,
  spans: &mut Spans,
  f: impl FnOnce() -> R,
) -> R {
  let _clock = clock::Event::hold();
  downstream::scoped(&mut Downstream(envoy, upstreams, handed, spans), f)
}

/// The spans the filter started, by the IDs the connection knows them by. A span still here when
/// the filter goes is finished then.
#[derive(Default)]
struct Spans {
  last: u64,
  live: id_map::IdMap<u64, NetworkSpan>,
}

impl Spans {
  fn add(&mut self, span: NetworkSpan) -> u64 {
    self.last += 1;
    self.live.insert(self.last, span);
    self.last
  }

  fn get(&self, id: u64) -> Option<&NetworkSpan> {
    self.live.get(&id)
  }
}

/// The SDK's form of `options`.
fn connect_options(options: connection::ConnectOptions) -> UpstreamConnectOptions {
  UpstreamConnectOptions {
    hash_key: options.hash_key,
    skipped_host_ids: options.retry.skipped_hosts,
    skip_canary_hosts: options.retry.skip_canary_hosts,
    host_selection_retry_count: options.retry.retry_count,
    metadata_match: options.metadata_match,
    high_priority: options.high_priority,
    request_metadata_match: options.request_metadata_match,
    override_host_strict: options.override_host.as_ref().is_some_and(|(_, s)| *s),
    override_host: options.override_host.map(|(h, _)| h),
    half_close: options.half_close,
    alpn: options.alpn,
    server_name: options.server_name,
    verify_san: options.verify_san,
    retry_priority_id: options.retry_priority,
  }
}

/// The options [`connect_options`] made, back.
fn from_connect_options(options: UpstreamConnectOptions) -> connection::ConnectOptions {
  connection::ConnectOptions {
    hash_key: options.hash_key,
    retry: router::RetryHostSelection {
      skipped_hosts: options.skipped_host_ids,
      skip_canary_hosts: options.skip_canary_hosts,
      retry_count: options.host_selection_retry_count,
    },
    metadata_match: options.metadata_match,
    high_priority: options.high_priority,
    request_metadata_match: options.request_metadata_match,
    override_host: options
      .override_host
      .map(|h| (h, options.override_host_strict)),
    half_close: options.half_close,
    alpn: options.alpn,
    server_name: options.server_name,
    verify_san: options.verify_san,
    retry_priority: options.retry_priority_id,
  }
}

/// Builds a default `T` changed by `f`, for the generated protos, which are non-exhaustive.
pub(crate) fn with<T: Default>(f: impl FnOnce(&mut T)) -> T {
  let mut t = T::default();
  f(&mut t);
  t
}

/// `m` packed in a `google.protobuf.Any`, as `Any::PackFrom` does.
pub(crate) fn pack<M: prost::Name>(m: &M) -> envoy_types::pb::google::protobuf::Any {
  with(|a: &mut envoy_types::pb::google::protobuf::Any| {
    a.type_url = format!("type.googleapis.com/{}", M::full_name());
    a.value = m.encode_to_vec();
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::config::route::v3::{
    route::Action,
    route_action::ClusterSpecifier,
    route_match::PathSpecifier,
    Route,
    RouteAction,
    RouteConfiguration,
    RouteMatch,
    VirtualHost,
  };
  use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
    http_connection_manager::RouteSpecifier,
    http_filter::ConfigType,
    HttpConnectionManager,
    HttpFilter,
  };
  use envoy_types::pb::google::protobuf::Any;
  use prost::Message;

  /// Spans only come from Envoy, so no test finishes one.
  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_http_child_span_finish(_: *mut std::ffi::c_void) {
    unreachable!();
  }

  fn hcm(filters: Vec<HttpFilter>) -> Vec<u8> {
    let route = with(|r: &mut Route| {
      r.r#match = Some(with(|m: &mut RouteMatch| {
        m.path_specifier = Some(PathSpecifier::Prefix("/".to_string()));
      }));
      r.action = Some(Action::Route(with(|a: &mut RouteAction| {
        a.cluster_specifier = Some(ClusterSpecifier::Cluster("backend".to_string()));
      })));
    });
    let rc = with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![with(|vh: &mut VirtualHost| vh.routes = vec![route])];
    });
    with(|h: &mut HttpConnectionManager| {
      h.route_specifier = Some(RouteSpecifier::RouteConfig(rc));
      h.http_filters = filters;
      h.via = "unsupported".to_string();
    })
    .encode_to_vec()
  }

  fn filter(type_url: &str, is_optional: bool) -> HttpFilter {
    with(|f: &mut HttpFilter| {
      f.name = "f".to_string();
      f.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
        a.type_url = type_url.to_string();
      })));
      f.is_optional = is_optional;
    })
  }

  #[test]
  fn an_owned_write_needs_a_release_only_for_a_long_piece() {
    for (len, took) in [
      (body::ENVOY_COPIES_BELOW - 1, true),
      (body::ENVOY_COPIES_BELOW, true),
      (body::ENVOY_COPIES_BELOW, false),
    ] {
      let long = len >= body::ENVOY_COPIES_BELOW;
      let piece = bytes::Bytes::from(vec![b'x'; len]);
      let mut bytes = Body::from(bytes::Bytes::from_static(b"head"));
      bytes.append(Body::from(piece.clone()));
      let mut given = Vec::new();
      give_owned(bytes, |pieces, release, ctx| {
        given.extend(pieces.iter().map(|p| (p.ptr as usize, p.length)));
        assert_eq!((release.is_some(), !ctx.is_null()), (long, long));
        if let Some(release) = release.filter(|_| took) {
          // SAFETY: Envoy releases what it took, once.
          unsafe { release(ctx) };
        }
        took
      });
      assert_eq!(given, [(given[0].0, 4), (piece.as_ptr() as usize, len)]);
      // Released, refused or copied, the write keeps nothing of it.
      assert!(piece.is_unique(), "{len} {took}");
    }
  }

  #[test]
  fn pooled_connections() {
    static OTHER: &(dyn std::any::Any + Send + Sync) = &7u8;
    let http1 = || Some(UpstreamState::Static(&HTTP1_SESSION));
    let http2 = || {
      Some(UpstreamState::Owned(Box::new(
        codec::http2::Http2Session::idle(),
      )))
    };
    assert!(Pooled::of(http2(), true).session().is_some());
    // The box of the session the pool gave back holds the next one it keeps.
    let kept = SESSION_BOXES.with(spare::Spares::kept);
    let Some(UpstreamState::Owned(state)) = Some(parked_state(codec::http2::Http2Session::idle()))
    else {
      unreachable!()
    };
    assert_eq!(
      SESSION_BOXES.with(spare::Spares::kept),
      kept.saturating_sub(1)
    );
    let session = Pooled::of(Some(UpstreamState::Owned(state)), true).session();
    assert!(session.is_some());
    assert_eq!(SESSION_BOXES.with(spare::Spares::kept), kept.max(1));
    assert!(matches!(Pooled::of(http2(), false), Pooled::Mismatched));
    assert!(matches!(Pooled::of(None, false), Pooled::Fresh));
    assert!(matches!(Pooled::of(None, true), Pooled::Fresh));
    assert!(matches!(Pooled::of(http1(), false), Pooled::Fresh));
    assert!(matches!(Pooled::of(http1(), true), Pooled::Mismatched));
    let owned = |state| Some(UpstreamState::Owned(state));
    assert!(matches!(
      Pooled::of(owned(Box::new(7u8)), false),
      Pooled::Mismatched
    ));
    assert!(matches!(
      Pooled::of(owned(Box::new(Http1Session)), false),
      Pooled::Mismatched
    ));
    for http2 in [false, true] {
      assert!(matches!(
        Pooled::of(Some(UpstreamState::Static(&OTHER)), http2),
        Pooled::Mismatched
      ));
    }
    assert!(Pooled::of(None, true).session().is_none());
  }

  #[test]
  fn a_connection_takes_the_maps_and_action_buffers_of_one_that_went() {
    let kept_maps = || UPSTREAM_MAPS.with(spare::Shelf::kept);
    let kept_buffers = || ACTION_BUFFERS.with(spare::Shelf::kept);
    let c = HcmConfig::new(&hcm(vec![]), &Default::default()).unwrap();
    let mut f = c.filter().state.into_inner();
    f.add_upstream(1, 10);
    f.upstreams.reserve(32);
    f.by_envoy.reserve(32);
    f.spare_actions.reserve(4);
    f.connection.recycle_actions(Vec::with_capacity(4));
    drop(f);
    assert_eq!((kept_maps(), kept_buffers()), (1, 2));
    let mut g = c.filter().state.into_inner();
    assert_eq!(kept_buffers(), 0, "a connection takes two buffers");
    assert!(g.spare_actions.capacity() >= 4);
    assert_eq!(g.connection.take_action_buffer().capacity(), 4);
    assert_eq!(kept_maps(), 1, "nor maps before it has an upstream");
    g.add_upstream(2, 20);
    assert_eq!(kept_maps(), 0);
    assert!(g.upstreams.capacity() >= 32 && g.by_envoy.capacity() >= 32);
    assert_eq!((g.local_id(10), g.local_id(20)), (None, Some(2)));
    assert_eq!(g.envoy_id(1), None, "the maps come empty");
    for i in 0 .. MOST_FILTER_ENTRIES as u64 {
      g.add_upstream(100 + i, 100 + i);
    }
    g.spare_actions = Vec::with_capacity(MOST_FILTER_ENTRIES + 1);
    drop(g);
    assert_eq!(
      (kept_maps(), kept_buffers()),
      (0, 0),
      "large maps and buffers are not kept"
    );
    drop(c.filter());
    assert_eq!((kept_maps(), kept_buffers()), (0, 0), "nor empty ones");
  }

  #[test]
  fn follow_ups_go_after_the_queued_actions_in_order() {
    use crate::connection::Action::{DownstreamReadDisable as Disable, Upstream};
    let up = |id: u64| Upstream {
      id,
      bytes: vec![id as u8].into(),
    };
    let mut queue = VecDeque::with_capacity(8);
    let spent = follow_up(&mut queue, Vec::with_capacity(3));
    assert!(spent.is_empty());
    assert_eq!(spent.capacity(), 3);
    assert!(queue.is_empty());
    // An empty queue takes the buffer of the follow ups and gives back its own.
    let spent = follow_up(&mut queue, vec![up(1), Disable(true)]);
    assert!(spent.is_empty());
    assert!(spent.capacity() >= 8);
    assert_eq!(queue, [up(1), Disable(true)]);
    assert_eq!(queue.pop_front(), Some(up(1)));
    let spent = follow_up(&mut queue, vec![up(2), up(3)]);
    assert!(spent.is_empty());
    assert_eq!(spent.capacity(), 2);
    assert_eq!(queue, [Disable(true), up(2), up(3)]);
    while queue.pop_front().is_some() {}
    let spent = follow_up(&mut queue, vec![Disable(false)]);
    assert_eq!(queue, [Disable(false)]);
    assert!(spent.is_empty());
  }

  #[test]
  fn the_last_address_parsed_is_reused_only_for_the_same_text() {
    let addr = |s: &str| Some(s.parse::<std::net::SocketAddr>().unwrap());
    let mut last = LastAddress::default();
    assert_eq!(last.parse(b"127.0.0.1:1000"), addr("127.0.0.1:1000"));
    assert_eq!(last.parse(b"127.0.0.1:1000"), addr("127.0.0.1:1000"));
    assert_eq!(last.parse(b"127.0.0.1:2000"), addr("127.0.0.1:2000"));
    assert_eq!(last.parse(b"[::1]:3"), addr("[::1]:3"));
    assert_eq!(last.parse(b"/tmp/pipe"), None);
    assert_eq!(last.parse(b"/tmp/pipe"), None);
    assert_eq!(last.parse(b""), None);
    assert_eq!(last.parse(b"\xff"), None);
    assert_eq!(last.parse(b"127.0.0.1:2000"), addr("127.0.0.1:2000"));
  }

  #[test]
  fn addresses_are_read_without_a_copy() {
    let addr = |s: &str| Some(s.parse::<std::net::SocketAddr>().unwrap());
    assert_eq!(socket_address(b"10.0.0.1:80"), addr("10.0.0.1:80"));
    assert_eq!(socket_address(b"[::1]:8080"), addr("[::1]:8080"));
    assert_eq!(socket_address(b"/run/envoy.sock"), None);
    assert_eq!(socket_address(b"10.0.0.1"), None);
    assert_eq!(socket_address(b"\xff:80"), None);
    assert_eq!(socket_address(b""), None);
    assert_eq!(ip_port(b"10.0.0.1", 80), addr("10.0.0.1:80"));
    assert_eq!(ip_port(b"::1", 8080), addr("[::1]:8080"));
    assert_eq!(ip_port(b"10.0.0.1", 65536), None);
    assert_eq!(ip_port(b"\xff", 80), None);
    assert_eq!(ip_port(b"", 80), None);
  }

  #[test]
  fn config_without_filters() {
    let c = HcmConfig::new(&hcm(vec![]), &Default::default()).unwrap();
    assert!(c.shared.filters.is_empty());
    assert_eq!(c.shared.settings.max_request_headers_bytes, 60 * 1024);
    assert_eq!(c.delayed_close_timeout, Duration::from_secs(1));
    assert!(c.add_proxy_protocol_connection_state);
  }

  #[test]
  fn config_without_proxy_protocol_connection_state() {
    let mut h = HttpConnectionManager::decode(&hcm(vec![])[..]).unwrap();
    h.add_proxy_protocol_connection_state = Some(Default::default());
    let c = HcmConfig::new(&h.encode_to_vec(), &Default::default()).unwrap();
    assert!(!c.add_proxy_protocol_connection_state);
  }

  #[test]
  fn optional_filters_of_unknown_types_are_skipped() {
    let c = HcmConfig::new(
      &hcm(vec![
        filter("type.googleapis.com/x.Y", true),
        filter(config::ROUTER_TYPE_URL, false),
      ]),
      &Default::default(),
    )
    .unwrap();
    assert!(c.shared.filters.is_empty());
  }

  #[test]
  fn route_configuration_updates() {
    use envoy_types::pb::envoy::config::core::v3::ConfigSource;
    use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::Rds;
    let mut config = HttpConnectionManager::decode(&hcm(vec![])[..]).unwrap();
    config.stat_prefix = "ingress".to_string();
    config.route_specifier = Some(RouteSpecifier::Rds(with(|r: &mut Rds| {
      r.config_source = Some(ConfigSource::default());
      r.route_config_name = "routes".to_string();
    })));
    let c = HcmConfig::new(&config.encode_to_vec(), &Default::default()).unwrap();
    let (rds, stat_prefix) = c.rds.clone().unwrap();
    assert_eq!(rds.route_config_name, "routes");
    assert_eq!(stat_prefix, "http.ingress.");
    let empty = c.shared.routes.snapshot();
    assert!(empty.internal_only_headers().is_empty());

    assert!(!c.update_routes("routes", b"\xff", "1"));
    let duplicate = with(|vh: &mut VirtualHost| vh.domains = vec!["d".to_string()]);
    let invalid = with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![duplicate.clone(), duplicate];
    });
    assert!(!c.update_routes("routes", &invalid.encode_to_vec(), "2"));
    assert!(Arc::ptr_eq(&empty, &c.shared.routes.snapshot()));

    let valid = with(|rc: &mut RouteConfiguration| {
      rc.internal_only_headers = vec!["X-New".to_string()];
      rc.route_specifiers = vec![Default::default()];
    });
    assert!(c.update_routes("routes", &valid.encode_to_vec(), "3"));
    assert_eq!(
      c.shared.routes.snapshot().internal_only_headers(),
      &[b"x-new".to_vec()]
    );
    assert!(empty.internal_only_headers().is_empty());
  }

  /// The generic secrets `token`, `hmac` and `other`, with the subscription IDs 1, 2 and 3 and
  /// their names as their values: a handle that records what it is asked.
  #[derive(Clone, Default)]
  struct FakeSecrets(Arc<std::sync::Mutex<Vec<String>>>);

  impl EnvoyNetworkFilterConfigSecrets for FakeSecrets {
    fn subscribe(&self, sds_secret_config: &[u8]) -> Option<(u64, Vec<u8>)> {
      use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
      use envoy_types::pb::envoy::config::core::v3::DataSource;
      use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3 as tls;
      let name = tls::SdsSecretConfig::decode(sds_secret_config)
        .unwrap()
        .name;
      let mut log = self.0.lock().unwrap();
      log.push(format!("subscribe {name}"));
      let secret = with(|s: &mut tls::GenericSecret| {
        s.secret = Some(with(|d: &mut DataSource| {
          d.specifier = Some(Specifier::InlineString(name.clone()))
        }))
      });
      let id = match name.as_str() {
        "token" => 1,
        "hmac" => 2,
        "other" => 3,
        _ => return None,
      };
      Some((id, secret.encode_to_vec()))
    }

    fn unsubscribe(&self, subscription_id: u64) {
      self
        .0
        .lock()
        .unwrap()
        .push(format!("unsubscribe {subscription_id}"));
    }
  }

  /// A route configuration whose one route has an OAuth2 configuration with the token secret
  /// `token`.
  fn oauth2_routes(token: &str) -> Vec<u8> {
    use envoy_types::pb::envoy::config::core::v3::http_uri::HttpUpstreamType;
    use envoy_types::pb::envoy::config::core::v3::HttpUri;
    use envoy_types::pb::envoy::extensions::filters::http::oauth2::v3 as oauth2;
    use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig;
    use envoy_types::pb::envoy::r#type::matcher::v3::path_matcher::Rule;
    use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
    use envoy_types::pb::envoy::r#type::matcher::v3::{PathMatcher, StringMatcher};
    use oauth2::o_auth2_credentials::TokenFormation;
    use oauth2::{OAuth2Config, OAuth2Credentials, OAuth2PerRoute};
    let path = |p: &str| {
      Some(with(|m: &mut PathMatcher| {
        m.rule = Some(Rule::Path(with(|s: &mut StringMatcher| {
          s.match_pattern = Some(MatchPattern::Exact(p.to_string()))
        })))
      }))
    };
    let sds = |name: &str| with(|s: &mut SdsSecretConfig| s.name = name.to_string());
    let oauth = with(|o: &mut OAuth2PerRoute| {
      o.config = Some(with(|c: &mut OAuth2Config| {
        c.token_endpoint = Some(with(|u: &mut HttpUri| {
          u.uri = "https://auth/token".to_string();
          u.http_upstream_type = Some(HttpUpstreamType::Cluster("auth".to_string()));
          u.timeout = Some(Default::default());
        }));
        c.authorization_endpoint = "https://auth/authorize".to_string();
        c.redirect_uri = "https://app/callback".to_string();
        c.redirect_path_matcher = path("/callback");
        c.signout_path = path("/signout");
        c.credentials = Some(with(|cr: &mut OAuth2Credentials| {
          cr.client_id = "client".to_string();
          cr.token_secret = Some(sds(token));
          cr.token_formation = Some(TokenFormation::HmacSecret(sds("hmac")));
        }));
      }));
    });
    let route = with(|r: &mut Route| {
      r.r#match = Some(with(|m: &mut RouteMatch| {
        m.path_specifier = Some(PathSpecifier::Prefix("/".to_string()));
      }));
      r.action = Some(Action::Route(with(|a: &mut RouteAction| {
        a.cluster_specifier = Some(ClusterSpecifier::Cluster("backend".to_string()));
      })));
      r.typed_per_filter_config.insert(
        "oauth".to_string(),
        with(|a: &mut Any| {
          a.type_url = filters::oauth2::ROUTE_TYPE_URL.to_string();
          a.value = oauth.encode_to_vec();
        }),
      );
    });
    with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![with(|vh: &mut VirtualHost| {
        vh.domains = vec!["*".to_string()];
        vh.routes = vec![route];
      })];
    })
    .encode_to_vec()
  }

  fn sds(name: &str) -> Vec<u8> {
    use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig;
    with(|s: &mut SdsSecretConfig| s.name = name.to_string()).encode_to_vec()
  }

  #[test]
  fn route_configurations_from_rds_subscribe_to_their_secrets() {
    let mut c = HcmConfig::new(&hcm(vec![]), &Default::default()).unwrap();
    let secrets = FakeSecrets::default();
    c.secret_handle = Some(Box::new(secrets.clone()));
    let log = || std::mem::take(&mut *secrets.0.lock().unwrap());
    let value = |id: u64| c.subscribed_secret(id).map(|s| s.get().secret.clone());

    assert!(c.update_routes("routes", &oauth2_routes("token"), "1"));
    assert_eq!(log(), ["subscribe token", "subscribe hmac"]);
    assert_eq!(value(1).unwrap(), b"token");
    assert_eq!(value(2).unwrap(), b"hmac");
    // Envoy tells the configuration of a secret it gets.
    let updated = FakeSecrets::default().subscribe(&sds("other")).unwrap().1;
    c.update_secret(2, &updated);
    assert_eq!(value(2).unwrap(), b"other");

    // The next configuration shares the subscriptions of the secrets it names, and the ones it
    // no longer names end.
    assert!(c.update_routes("routes", &oauth2_routes("other"), "2"));
    assert_eq!(log(), ["subscribe other", "unsubscribe 1"]);
    assert!(value(1).is_none());
    assert_eq!(value(2).unwrap(), b"other");

    // A configuration that cannot subscribe is rejected, and keeps nothing it subscribed to.
    assert!(!c.update_routes("routes", &oauth2_routes("missing"), "3"));
    assert_eq!(log(), ["subscribe missing"]);
    assert!(c.update_routes("routes", &hcm_routes(), "4"));
    assert_eq!(log(), ["unsubscribe 2", "unsubscribe 3"]);
    assert!(value(2).is_none());
  }

  fn hcm_routes() -> Vec<u8> {
    let config = HttpConnectionManager::decode(&hcm(vec![])[..]).unwrap();
    match config.route_specifier {
      Some(RouteSpecifier::RouteConfig(rc)) => rc.encode_to_vec(),
      _ => unreachable!(),
    }
  }

  #[test]
  fn config_errors() {
    assert!(HcmConfig::new(b"\xff", &Default::default()).is_err());
    let e = HcmConfig::new(
      &hcm(vec![
        filter("type.googleapis.com/x.Y", false),
        filter(config::ROUTER_TYPE_URL, false),
      ]),
      &Default::default(),
    )
    .err()
    .unwrap();
    assert!(e.contains("no implementation for type URL"), "{e}");
  }

  #[test]
  fn a_host_reported_again_is_shared_until_others_push_it_out() {
    let a = shared_host(1, b"10.0.0.1:80", b"", false);
    assert!(Arc::ptr_eq(&a, &shared_host(1, b"10.0.0.1:80", b"", false)));
    // Another address, hostname or id is another host.
    let b = shared_host(1, b"10.0.0.2:80", b"", false);
    assert!(!Arc::ptr_eq(&a, &b));
    assert_eq!((b.id, b.address()), (1, "10.0.0.2:80"));
    let c = shared_host(1, b"10.0.0.1:80", b"h", false);
    assert_eq!(c.hostname, "h");
    assert!(!Arc::ptr_eq(&a, &c));
    assert!(!Arc::ptr_eq(
      &a,
      &shared_host(2, b"10.0.0.1:80", b"", false)
    ));
    assert!(Arc::ptr_eq(&a, &shared_host(1, b"10.0.0.1:80", b"", false)));
    // Bytes that are not UTF-8 never match the host made of them.
    let d = shared_host(3, b"\xff", b"", false);
    assert_eq!(d.address(), "\u{fffd}");
    assert!(!Arc::ptr_eq(&d, &shared_host(3, b"\xff", b"", false)));
    for i in 0 .. SHARED_HOSTS {
      shared_host(100 + i as u64, b"x", b"", false);
    }
    assert!(!Arc::ptr_eq(
      &a,
      &shared_host(1, b"10.0.0.1:80", b"", false)
    ));
    // The host that takes TLS is another host than the one that does not.
    let plain = shared_host(1, b"10.0.0.1:80", b"", false);
    let tls = shared_host(1, b"10.0.0.1:80", b"", true);
    assert!(tls.tls && !plain.tls);
    assert!(Arc::ptr_eq(
      &tls,
      &shared_host(1, b"10.0.0.1:80", b"", true)
    ));
    assert!(Arc::ptr_eq(
      &plain,
      &shared_host(1, b"10.0.0.1:80", b"", false)
    ));
  }
}

/// Counts the allocations of the unit tests, for the cost benchmarks.
#[cfg(test)]
pub(crate) mod alloc_count {
  use std::alloc::{GlobalAlloc, Layout, System};
  use std::sync::atomic::{AtomicU64, Ordering};

  static ALLOCS: AtomicU64 = AtomicU64::new(0);
  static BYTES: AtomicU64 = AtomicU64::new(0);

  struct Counting;

  unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
      record(layout.size());
      ALLOCS.fetch_add(1, Ordering::Relaxed);
      BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
      System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
      System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
      record(new_size);
      ALLOCS.fetch_add(1, Ordering::Relaxed);
      BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
      System.realloc(ptr, layout, new_size)
    }
  }

  #[global_allocator]
  static GLOBAL: Counting = Counting;

  static SITES: std::sync::Mutex<Vec<(String, u64)>> = std::sync::Mutex::new(Vec::new());
  static TRACING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

  thread_local! {
    static BUSY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
  }

  static MIN_TRACED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

  fn min_traced() -> usize {
    MIN_TRACED.load(Ordering::Relaxed)
  }

  fn frames_wanted() -> usize {
    std::env::var("PERF_FRAMES")
      .ok()
      .and_then(|v| v.parse().ok())
      .unwrap_or(3)
  }

  fn record(size: usize) {
    if !TRACING.load(Ordering::Relaxed) || size < min_traced() || BUSY.replace(true) {
      return;
    }
    let trace = std::backtrace::Backtrace::force_capture().to_string();
    let lines: Vec<&str> = trace.lines().collect();
    let frames: Vec<String> = lines
      .iter()
      .enumerate()
      .filter(|(_, l)| {
        l.trim_start().starts_with(|c: char| c.is_ascii_digit()) && l.contains("hcm_v2")
      })
      .filter(|(_, l)| {
        !l.contains("alloc_count") && !l.contains("::tests::") && !l.contains("alloc::")
      })
      .take(frames_wanted())
      .map(|(i, l)| {
        let name = l.split_once(": ").map_or(*l, |x| x.1).trim();
        let at = lines
          .get(i + 1)
          .map_or("", |a| a.trim().trim_start_matches("at "));
        let at = at.rsplit('/').next().unwrap_or(at);
        format!("{name} @{at}")
      })
      .collect();
    let key = if frames.is_empty() {
      trace
        .lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
        .filter(|l| !l.contains("alloc_count") && !l.contains("backtrace"))
        .filter(|l| {
          ![
            "alloc::",
            "core::",
            "raw_vec",
            "__rust",
            "grow",
            "reserve",
            "to_vec",
            "with_capacity",
            "alloc_impl",
            "allocate",
            "realloc",
            "RawVec",
            "extend",
            "spec_",
            "from_iter",
            "clone",
            "record",
            "to_owned",
            "{closure",
            "map",
            "call_once",
            "__rust",
          ]
          .iter()
          .any(|p| l.contains(p))
        })
        .take(4)
        .map(|l| l.split_once(": ").map_or(l, |x| x.1).trim())
        .collect::<Vec<_>>()
        .join(" < ")
    } else {
      frames.join(" < ")
    };
    let mut sites = SITES.lock().unwrap();
    match sites.iter_mut().find(|(k, _)| *k == key) {
      Some(s) => s.1 += 1,
      None => sites.push((key, 1)),
    }
    let _ = size;
    BUSY.set(false);
  }

  /// Runs `f` and prints the places that allocated most.
  pub fn trace(rounds: u64, f: impl FnOnce()) {
    let min = std::env::var("PERF_MIN_BYTES")
      .ok()
      .and_then(|v| v.parse().ok())
      .unwrap_or(0);
    MIN_TRACED.store(min, Ordering::Relaxed);
    TRACING.store(true, Ordering::Relaxed);
    f();
    TRACING.store(false, Ordering::Relaxed);
    let mut sites = SITES.lock().unwrap();
    sites.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (k, n) in sites.iter().take(40) {
      println!("{:>6.1}/req  {k}", *n as f64 / rounds as f64);
    }
    sites.clear();
  }

  pub fn snapshot() -> (u64, u64) {
    (
      ALLOCS.load(Ordering::Relaxed),
      BYTES.load(Ordering::Relaxed),
    )
  }
}
