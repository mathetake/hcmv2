//! The dynamic modules HTTP filter: runs an HTTP filter built as a dynamic module against the v2
//! ABI (see `loader`). It is configured with Envoy's `DynamicModuleFilter`.
//!
//! The module calls back through the `envoy_dynamic_module_v2_callback_*` functions in
//! `callbacks`, with the Envoy pointer this filter handed it. That pointer is a [`FilterSlot`],
//! which holds the running hook's [`FilterCallbacks`].

mod attributes;
pub mod callbacks;
mod config_source;
pub mod formatter;
pub mod loader;
pub mod matcher;
mod timing;

use crate::config_env::{self, ConfigEvents, ConfigScheduled};
use crate::downstream::SocketValue;
use crate::filter::{
  DataStatus,
  FilterCallbacks,
  HeaderMap,
  HeadersStatus,
  HttpCalloutResult,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  LocalReplyStatus,
  TrailersStatus,
};
use crate::metrics;
use crate::secret::GenericSecret;
use crate::spare::Kept;
use envoy_proxy_dynamic_modules_rust_sdk::{abi, envoy_log_warn};
use envoy_types::pb::envoy::extensions::dynamic_modules::v3::DynamicModuleConfig;
use envoy_types::pb::envoy::extensions::filters::http::dynamic_modules::v3::{
  DynamicModuleFilter,
  DynamicModuleFilterPerRoute,
};
use loader::{envoy_buffer, sdk_abi_version, HttpFilterHooks, LoadedModule, RouteConfigHooks};
use prost::Message;
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter";
pub const ROUTE_TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.\
                                  dynamic_modules.v3.DynamicModuleFilterPerRoute";

type ModulePtr = abi::envoy_dynamic_module_type_http_filter_module_ptr;

/// The parts of `DynamicModuleFilter` this filter acts on.
#[derive(Debug, PartialEq)]
struct Config {
  module_name: String,
  do_not_close: bool,
  load_globally: bool,
  filter_name: String,
  /// `filter_config`, as Envoy passes it to the module.
  filter_config: Vec<u8>,
}

impl Config {
  fn parse(bytes: &[u8]) -> Result<Self, String> {
    let proto = DynamicModuleFilter::decode(bytes)
      .map_err(|e| format!("invalid DynamicModuleFilter: {e}"))?;
    if proto.terminal_filter {
      return Err("terminal_filter is not supported".to_string());
    }
    Self::new(
      proto.dynamic_module_config,
      proto.filter_name,
      proto.filter_config.as_ref(),
    )
  }

  /// `DynamicModuleFilterPerRoute`.
  fn parse_per_route(bytes: &[u8]) -> Result<Self, String> {
    let proto = DynamicModuleFilterPerRoute::decode(bytes)
      .map_err(|e| format!("invalid DynamicModuleFilterPerRoute: {e}"))?;
    crate::deprecated::dynamic_module_per_route(&proto)?;
    Self::new(
      proto.dynamic_module_config,
      proto.filter_name,
      proto.filter_config.as_ref(),
    )
  }

  fn new(
    module: Option<DynamicModuleConfig>,
    filter_name: String,
    filter_config: Option<&envoy_types::pb::google::protobuf::Any>,
  ) -> Result<Self, String> {
    let module = module.ok_or("dynamic_module_config is required")?;
    if module.module.is_some() {
      return Err("dynamic_module_config.module is not supported yet: use name".to_string());
    }
    Ok(Self {
      module_name: module.name,
      do_not_close: module.do_not_close,
      load_globally: module.load_globally,
      filter_name,
      filter_config: filter_config
        .map(crate::any::known_any_to_bytes)
        .transpose()?
        .unwrap_or_default(),
    })
  }
}

/// Must be called on the main thread.
pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let config = Config::parse(config)?;
  callbacks::check_callbacks_visible()?;
  let factory = Factory::new(&config)?;
  let module = &factory.0.module;
  if module.abi_version() != sdk_abi_version() {
    envoy_log_warn!(
      "HTTP filter module '{}' is built against ABI {} but HCM v2 against {}",
      module.name(),
      module.abi_version(),
      sdk_abi_version()
    );
  }
  Ok(Box::new(factory))
}

/// Creates a module's configuration for the routes that set it, which its filters get with
/// `envoy_dynamic_module_v2_callback_get_most_specific_route_config`. Must be called on the main
/// thread.
pub fn new_route_config(config: &[u8]) -> Result<crate::router::RouteConfig, String> {
  let config = Config::parse_per_route(config)?;
  callbacks::check_callbacks_visible()?;
  let module = LoadedModule::load(
    &config.module_name,
    config.do_not_close,
    config.load_globally,
  )?;
  let hooks = RouteConfigHooks::resolve(&module)
    .map_err(|e| format!("Failed to create pre-route filter config: {e}"))?;
  let ptr = unsafe {
    (hooks.new)(
      envoy_buffer(config.filter_name.as_bytes()),
      envoy_buffer(&config.filter_config),
    )
  };
  if ptr.is_null() {
    return Err(
      "Failed to create pre-route filter config: Failed to initialize per-route dynamic module"
        .to_string(),
    );
  }
  Ok(Arc::new(ModuleRouteConfig {
    ptr,
    destroy: hooks.destroy,
    _module: module,
  }))
}

/// A module's per-route configuration, which it owns until it is destroyed.
pub struct ModuleRouteConfig {
  ptr: abi::envoy_dynamic_module_type_http_filter_per_route_config_module_ptr,
  destroy: loader::RouteConfigDestroyFn,
  // Dropped last, after the module's config is destroyed.
  _module: LoadedModule,
}

impl ModuleRouteConfig {
  pub fn module_ptr(
    &self,
  ) -> abi::envoy_dynamic_module_type_http_filter_per_route_config_module_ptr {
    self.ptr
  }

  #[cfg(test)]
  pub fn for_tests(
    ptr: abi::envoy_dynamic_module_type_http_filter_per_route_config_module_ptr,
    destroy: loader::RouteConfigDestroyFn,
  ) -> Self {
    Self {
      ptr,
      destroy,
      _module: LoadedModule::this_process(),
    }
  }
}

// The in-module config is shared across workers, as in Envoy.
unsafe impl Send for ModuleRouteConfig {}
unsafe impl Sync for ModuleRouteConfig {}

impl Drop for ModuleRouteConfig {
  fn drop(&mut self) {
    unsafe { (self.destroy)(self.ptr) }
  }
}

/// What a filter's Envoy pointer points at: the callbacks of the hook that is running, if any.
#[derive(Default)]
pub struct FilterSlot {
  callbacks: Cell<Option<NonNull<dyn FilterCallbacks>>>,
  /// Bytes that callbacks hand the module, kept until the hook returns.
  scratch: RefCell<Vec<Vec<u8>>>,
  /// The metrics of the filter's configuration.
  pub metrics: Arc<metrics::Ids>,
  /// The generic secrets that the filter's configuration subscribed to, if any, by their IDs
  /// less one.
  pub secrets: Option<Secrets>,
  /// The socket options the module set, newest last.
  pub socket_options: RefCell<Vec<SocketOption>>,
  /// Whether the module sent a local reply or a response of its own, whose frames its response
  /// hooks then skip, as Envoy's `sent_local_reply_`.
  pub sent_local_reply: Cell<bool>,
}

/// A socket option a module set, with the ABI's level, name, state and direction.
pub struct SocketOption {
  pub level: i64,
  pub name: i64,
  pub state: u32,
  pub direction: u32,
  pub value: SocketValue,
}

/// The boxes of filter slots a worker keeps, as many as a burst of its streams' filters takes.
const SPARE_FILTER_SLOTS: usize = 128;

thread_local! {
  /// The boxes of the slots of filters that went, for the next filters.
  static FILTER_SLOTS: crate::spare::Spares<FilterSlot> =
    const { crate::spare::Spares::new(SPARE_FILTER_SLOTS) };
}

impl crate::spare::Spare for FilterSlot {
  fn spares() -> &'static std::thread::LocalKey<crate::spare::Spares<Self>> {
    &FILTER_SLOTS
  }
}

impl FilterSlot {
  pub fn new(metrics: Arc<metrics::Ids>, secrets: Option<Secrets>) -> Self {
    Self {
      callbacks: Cell::new(None),
      scratch: RefCell::new(Vec::new()),
      metrics,
      secrets,
      socket_options: RefCell::new(Vec::new()),
      sent_local_reply: Cell::new(false),
    }
  }

  /// Runs `f` with the running hook's callbacks, or returns `default` outside of a hook or when a
  /// callback re-enters another.
  pub fn with_callbacks<R>(&self, default: R, f: impl FnOnce(&mut dyn FilterCallbacks) -> R) -> R {
    let Some(mut cb) = self.callbacks.take() else {
      return default;
    };
    // SAFETY: `bind` keeps the callbacks alive and unaliased while they are set, and taking them
    // out makes a nested call see none.
    let result = f(unsafe { cb.as_mut() });
    self.callbacks.set(Some(cb));
    result
  }

  /// Makes `cb` available to the module's callbacks while `f` runs.
  fn bind<R>(&self, cb: &mut dyn FilterCallbacks, f: impl FnOnce() -> R) -> R {
    let ptr = NonNull::from(cb);
    // SAFETY: only the lifetime is erased; the pointer is unset before `cb`'s borrow ends.
    let ptr: NonNull<dyn FilterCallbacks> = unsafe { std::mem::transmute(ptr) };
    let previous = self.callbacks.replace(Some(ptr));
    let result = f();
    self.callbacks.set(previous);
    if previous.is_none() {
      self.scratch.borrow_mut().clear();
    }
    result
  }

  /// Keeps `bytes` until the running hook returns, and gives where they are.
  pub fn keep(&self, bytes: Vec<u8>) -> (*const u8, usize) {
    let mut scratch = self.scratch.borrow_mut();
    scratch.push(bytes);
    let kept = scratch.last().expect("just pushed");
    (kept.as_ptr(), kept.len())
  }
}

/// What a filter config's Envoy pointer points at.
#[derive(Default)]
pub struct ConfigSlot {
  pub metrics: metrics::Definitions,
  /// Where the configuration's schedulers send events, if Envoy runs them.
  pub events: Option<Arc<ConfigEvents>>,
  /// The configuration, once created, that its events go to.
  pub target: Arc<config_env::Target>,
  /// The load shed points the module got, which live as long as the configuration.
  pub load_shed_points: Mutex<Vec<Box<LoadShedPoint>>>,
  /// The generic secrets the module subscribed to, by their IDs less one.
  pub secrets: Mutex<Vec<Arc<GenericSecret>>>,
  /// `secret_subscription_frozen_`: the module's configuration is created, and subscribes to no
  /// more secrets.
  pub secrets_frozen: AtomicBool,
}

/// The generic secrets of a configuration as its filters read them.
pub type Secrets = Arc<[Arc<GenericSecret>]>;

pub type LoadShedPoint = Box<dyn envoy_proxy_dynamic_modules_rust_sdk::EnvoyLoadShedPoint>;

/// One configured module filter, shared by all workers.
struct ModuleConfig {
  hooks: HttpFilterHooks,
  config_slot: NonNull<ConfigSlot>,
  metrics: Arc<metrics::Ids>,
  secrets: Option<Secrets>,
  in_module_config: abi::envoy_dynamic_module_type_http_filter_config_module_ptr,
  // Dropped last, after the module's config is destroyed.
  module: LoadedModule,
}

// The in-module config is shared across workers, as in Envoy's HTTP filter; the slot is immutable.
unsafe impl Send for ModuleConfig {}
unsafe impl Sync for ModuleConfig {}

impl ConfigScheduled for ModuleConfig {
  fn scheduled(&self, event_id: u64) {
    if let Some(hook) = self.hooks.config_scheduled {
      unsafe {
        hook(
          self.config_slot.as_ptr() as *mut c_void,
          self.in_module_config,
          event_id,
        )
      };
    }
  }
}

impl Drop for ModuleConfig {
  fn drop(&mut self) {
    unsafe {
      (self.hooks.config_destroy)(self.in_module_config);
      drop(Box::from_raw(self.config_slot.as_ptr()));
    }
  }
}

struct Factory(Arc<ModuleConfig>);

impl Factory {
  fn new(config: &Config) -> Result<Self, String> {
    let module_name = &config.module_name;
    let module = LoadedModule::load(module_name, config.do_not_close, config.load_globally)?;
    let hooks = HttpFilterHooks::resolve(&module)
      .map_err(|e| format!("HTTP filter module '{module_name}': {e}"))?;
    let config_slot = Box::into_raw(Box::new(ConfigSlot {
      events: config_env::events(),
      ..Default::default()
    }));
    let in_module_config = unsafe {
      (hooks.config_new)(
        config_slot as *mut c_void,
        envoy_buffer(config.filter_name.as_bytes()),
        envoy_buffer(&config.filter_config),
      )
    };
    if in_module_config.is_null() {
      drop(unsafe { Box::from_raw(config_slot) });
      return Err(format!(
        "HTTP filter module '{module_name}' failed to create the configuration of filter '{}'",
        config.filter_name
      ));
    }
    let slot = unsafe { &*config_slot };
    slot.secrets_frozen.store(true, Ordering::Release);
    let secrets = slot.secrets.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = (!secrets.is_empty()).then(|| Secrets::from(&secrets[..]));
    let config = Arc::new(ModuleConfig {
      hooks,
      config_slot: NonNull::new(config_slot).unwrap(),
      metrics: slot.metrics.freeze(),
      secrets,
      in_module_config,
      module,
    });
    let target: Weak<ModuleConfig> = Arc::downgrade(&config);
    let _ = slot.target.set(target);
    Ok(Self(config))
  }
}

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    let slot = Kept::new(FilterSlot::new(
      self.0.metrics.clone(),
      self.0.secrets.clone(),
    ));
    let module_filter = unsafe {
      (self.0.hooks.filter_new)(
        self.0.in_module_config,
        &*slot as *const FilterSlot as *mut c_void,
      )
    };
    Box::new(ModuleFilter {
      config: self.0.clone(),
      slot,
      module_filter,
    })
  }
}

struct ModuleFilter {
  config: Arc<ModuleConfig>,
  slot: Kept<FilterSlot>,
  module_filter: abi::envoy_dynamic_module_type_http_filter_module_ptr,
}

impl ModuleFilter {
  fn handle(&self) -> *mut c_void {
    &*self.slot as *const FilterSlot as *mut c_void
  }

  fn hooks(&self) -> &HttpFilterHooks {
    &self.config.hooks
  }

  fn init_failed(&self) -> bool {
    self.module_filter.is_null()
  }

  /// Calls a module hook with `cb` bound for the callbacks it makes.
  fn call<R>(
    &self,
    cb: &mut dyn FilterCallbacks,
    hook: impl FnOnce(&HttpFilterHooks, *mut c_void, ModulePtr) -> R,
  ) -> R {
    let (hooks, handle) = (self.hooks(), self.handle());
    let module_filter = self.module_filter;
    self.slot.bind(cb, || hook(hooks, handle, module_filter))
  }
}

pub fn headers_status(v: u32) -> HeadersStatus {
  match v {
    1 => HeadersStatus::StopIteration,
    2 => HeadersStatus::ContinueAndDontEndStream,
    3 => HeadersStatus::StopAllIterationAndBuffer,
    4 => HeadersStatus::StopAllIterationAndWatermark,
    _ => HeadersStatus::Continue,
  }
}

pub fn data_status(v: u32) -> DataStatus {
  match v {
    1 => DataStatus::StopIterationAndBuffer,
    2 => DataStatus::StopIterationAndWatermark,
    3 => DataStatus::StopIterationNoBuffer,
    _ => DataStatus::Continue,
  }
}

pub fn trailers_status(v: u32) -> TrailersStatus {
  match v {
    1 => TrailersStatus::StopIteration,
    _ => TrailersStatus::Continue,
  }
}

pub fn local_reply_status(v: u32) -> LocalReplyStatus {
  match v {
    1 => LocalReplyStatus::ContinueAndResetStream,
    _ => LocalReplyStatus::Continue,
  }
}

impl HttpFilter for ModuleFilter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if self.init_failed() {
      // As Envoy's HTTP filter does when the module fails to create the filter.
      cb.send_local_reply(LocalReply {
        status: 500,
        details: "dynamic_module_filter_init_failed".to_string(),
        ..Default::default()
      });
      return HeadersStatus::StopIteration;
    }
    headers_status(self.call(cb, |h, e, m| unsafe {
      (h.request_headers)(e, m, end_stream)
    }))
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.init_failed() {
      return DataStatus::StopIterationNoBuffer;
    }
    data_status(self.call(cb, |h, e, m| unsafe { (h.request_body)(e, m, end_stream) }))
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if self.init_failed() {
      return TrailersStatus::StopIteration;
    }
    trailers_status(self.call(cb, |h, e, m| unsafe { (h.request_trailers)(e, m) }))
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if self.init_failed() || self.slot.sent_local_reply.get() {
      return HeadersStatus::Continue;
    }
    headers_status(self.call(cb, |h, e, m| unsafe {
      (h.response_headers)(e, m, end_stream)
    }))
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.init_failed() || self.slot.sent_local_reply.get() {
      return DataStatus::Continue;
    }
    data_status(self.call(cb, |h, e, m| unsafe { (h.response_body)(e, m, end_stream) }))
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if self.init_failed() || self.slot.sent_local_reply.get() {
      return TrailersStatus::Continue;
    }
    trailers_status(self.call(cb, |h, e, m| unsafe { (h.response_trailers)(e, m) }))
  }

  fn on_local_reply(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    code: u32,
    details: &str,
    _body: &[u8],
    reset_imminent: bool,
  ) -> LocalReplyStatus {
    let Some(hook) = self.hooks().local_reply else {
      return LocalReplyStatus::Continue;
    };
    if self.init_failed() {
      return LocalReplyStatus::Continue;
    }
    local_reply_status(self.call(cb, |_, e, m| unsafe {
      hook(e, m, code, envoy_buffer(details.as_bytes()), reset_imminent)
    }))
  }

  fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
    if !self.init_failed() {
      self.call(cb, |h, e, m| unsafe { (h.scheduled)(e, m, event_id) });
    }
  }

  fn on_http_callout_done(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    result: HttpCalloutResult,
  ) {
    let Some(hook) = self.hooks().http_callout_done else {
      return;
    };
    if self.init_failed() {
      return;
    }
    let (code, response) = match &result {
      HttpCalloutResult::Success { headers, body } => (0, Some((headers, body))),
      HttpCalloutResult::Reset => (1, None),
      HttpCalloutResult::ExceedResponseBufferLimit => (2, None),
    };
    let mut headers = response.map(|(h, _)| envoy_headers(h)).unwrap_or_default();
    let mut body: Vec<abi::envoy_dynamic_module_type_envoy_buffer> = response
      .filter(|(_, b)| !b.is_empty())
      .map(|(_, b)| vec![envoy_buffer(b)])
      .unwrap_or_default();
    let (headers_ptr, headers_len) = array(&mut headers);
    let (body_ptr, body_len) = array(&mut body);
    self.call(cb, |_, e, m| unsafe {
      hook(
        e,
        m,
        callout_id,
        code,
        headers_ptr,
        headers_len,
        body_ptr,
        body_len,
      )
    });
  }

  fn on_http_stream_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    headers: &HeaderMap,
    end_stream: bool,
  ) {
    let Some(hook) = self
      .hooks()
      .http_stream_headers
      .filter(|_| !self.init_failed())
    else {
      return;
    };
    let mut headers = envoy_headers(headers);
    let (ptr, len) = array(&mut headers);
    self.call(cb, |_, e, m| unsafe {
      hook(e, m, stream_id, ptr, len, end_stream)
    });
  }

  fn on_http_stream_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
  ) {
    let Some(hook) = self
      .hooks()
      .http_stream_data
      .filter(|_| !self.init_failed())
    else {
      return;
    };
    let mut buffers: Vec<_> = (!data.is_empty())
      .then(|| envoy_buffer(data))
      .into_iter()
      .collect();
    let (ptr, len) = array(&mut buffers);
    self.call(cb, |_, e, m| unsafe {
      hook(e, m, stream_id, ptr, len, end_stream)
    });
  }

  fn on_http_stream_trailers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    trailers: &HeaderMap,
  ) {
    let Some(hook) = self
      .hooks()
      .http_stream_trailers
      .filter(|_| !self.init_failed())
    else {
      return;
    };
    let mut trailers = envoy_headers(trailers);
    let (ptr, len) = array(&mut trailers);
    self.call(cb, |_, e, m| unsafe { hook(e, m, stream_id, ptr, len) });
  }

  fn on_http_stream_complete(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    if let Some(hook) = self
      .hooks()
      .http_stream_complete
      .filter(|_| !self.init_failed())
    {
      self.call(cb, |_, e, m| unsafe { hook(e, m, stream_id) });
    }
  }

  fn on_http_stream_reset(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    if let Some(hook) = self
      .hooks()
      .http_stream_reset
      .filter(|_| !self.init_failed())
    {
      // `envoy_dynamic_module_type_http_stream_reset_reason_LocalReset`, the only reason Envoy
      // reports.
      self.call(cb, |_, e, m| unsafe { hook(e, m, stream_id, 2) });
    }
  }

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    if !self.init_failed() {
      self.call(cb, |h, e, m| unsafe { (h.stream_complete)(e, m) });
    }
  }
}

fn envoy_headers(map: &HeaderMap) -> Vec<abi::envoy_dynamic_module_type_envoy_http_header> {
  map
    .iter()
    .map(|(k, v)| abi::envoy_dynamic_module_type_envoy_http_header {
      key_ptr: k.as_ptr() as *mut _,
      key_length: k.len(),
      value_ptr: v.as_ptr() as *mut _,
      value_length: v.len(),
    })
    .collect()
}

/// A pointer to the items and their count, with a null pointer for none.
fn array<T>(items: &mut [T]) -> (*mut T, usize) {
  if items.is_empty() {
    (std::ptr::null_mut(), 0)
  } else {
    (items.as_mut_ptr(), items.len())
  }
}

impl Drop for ModuleFilter {
  fn drop(&mut self) {
    if !self.init_failed() {
      unsafe { (self.hooks().filter_destroy)(self.module_filter) };
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filter::{BodyKind, Direction, HeaderKind, HeaderMap};
  use crate::with;
  use envoy_types::pb::envoy::extensions::dynamic_modules::v3::DynamicModuleConfig;
  use envoy_types::pb::google::protobuf::{Any, StringValue};

  #[test]
  fn status_mapping_matches_the_abi() {
    assert_eq!(headers_status(0), HeadersStatus::Continue);
    assert_eq!(headers_status(1), HeadersStatus::StopIteration);
    assert_eq!(headers_status(2), HeadersStatus::ContinueAndDontEndStream);
    assert_eq!(headers_status(3), HeadersStatus::StopAllIterationAndBuffer);
    assert_eq!(
      headers_status(4),
      HeadersStatus::StopAllIterationAndWatermark
    );
    assert_eq!(headers_status(99), HeadersStatus::Continue);
    assert_eq!(data_status(0), DataStatus::Continue);
    assert_eq!(data_status(1), DataStatus::StopIterationAndBuffer);
    assert_eq!(data_status(2), DataStatus::StopIterationAndWatermark);
    assert_eq!(data_status(3), DataStatus::StopIterationNoBuffer);
    assert_eq!(data_status(99), DataStatus::Continue);
    assert_eq!(trailers_status(1), TrailersStatus::StopIteration);
    assert_eq!(trailers_status(7), TrailersStatus::Continue);
    assert_eq!(
      local_reply_status(1),
      LocalReplyStatus::ContinueAndResetStream
    );
    assert_eq!(local_reply_status(0), LocalReplyStatus::Continue);
  }

  fn proto(f: impl FnOnce(&mut DynamicModuleFilter)) -> Vec<u8> {
    with(f).encode_to_vec()
  }

  fn module_config(name: &str) -> Option<DynamicModuleConfig> {
    Some(with(|m: &mut DynamicModuleConfig| {
      m.name = name.to_string()
    }))
  }

  fn string_any(value: Vec<u8>) -> Option<Any> {
    Some(with(|a: &mut Any| {
      a.type_url = "type.googleapis.com/google.protobuf.StringValue".to_string();
      a.value = value;
    }))
  }

  #[test]
  fn config_fields_and_filter_config_encoding() {
    let c = Config::parse(&proto(|f| {
      f.dynamic_module_config = Some(with(|m: &mut DynamicModuleConfig| {
        m.name = "m".to_string();
        m.do_not_close = true;
        m.load_globally = true;
      }));
      f.filter_name = "f".to_string();
      f.filter_config =
        string_any(with(|s: &mut StringValue| s.value = "raw".to_string()).encode_to_vec());
    }))
    .unwrap();
    assert_eq!(
      c,
      Config {
        module_name: "m".to_string(),
        do_not_close: true,
        load_globally: true,
        filter_name: "f".to_string(),
        filter_config: b"raw".to_vec(),
      }
    );
    let c = Config::parse(&proto(|f| f.dynamic_module_config = module_config("o"))).unwrap();
    assert_eq!(c.filter_config, b"");
    assert!(!c.do_not_close);
  }

  #[test]
  fn invalid_config_is_rejected() {
    let err = |bytes: &[u8]| new_factory(bytes).err().unwrap();
    assert!(err(b"\xff").starts_with("invalid DynamicModuleFilter"));
    assert_eq!(err(&proto(|_| {})), "dynamic_module_config is required");
    assert!(err(&proto(|f| {
      f.dynamic_module_config = module_config("m");
      f.terminal_filter = true;
    }))
    .contains("terminal_filter"));
    assert!(err(&proto(|f| {
      f.dynamic_module_config = Some(with(|m: &mut DynamicModuleConfig| {
        m.module = Some(Default::default());
      }));
    }))
    .contains("module is not supported yet"));
    assert!(err(&proto(|f| {
      f.dynamic_module_config = module_config("m");
      f.filter_config = string_any(vec![0xff]);
    }))
    .starts_with("invalid type.googleapis.com/google.protobuf.StringValue"));
  }

  #[test]
  fn per_route_config_fields() {
    let per_route = |f: &dyn Fn(&mut DynamicModuleFilterPerRoute)| {
      Config::parse_per_route(&with(f).encode_to_vec())
    };
    let c = per_route(&|f| {
      f.dynamic_module_config = module_config("m");
      f.filter_name = "new".to_string();
      f.filter_config =
        string_any(with(|s: &mut StringValue| s.value = "cfg".to_string()).encode_to_vec());
    })
    .unwrap();
    assert_eq!(
      (
        c.module_name.as_str(),
        c.filter_name.as_str(),
        &c.filter_config[..]
      ),
      ("m", "new", &b"cfg"[..])
    );
    let c = per_route(&|f| f.dynamic_module_config = module_config("m")).unwrap();
    assert_eq!(
      (c.filter_name.as_str(), &c.filter_config[..]),
      ("", &b""[..])
    );
    assert_eq!(
      per_route(&|_| {}).err().unwrap(),
      "dynamic_module_config is required"
    );
  }

  #[test]
  fn invalid_per_route_config_is_rejected() {
    let err = |bytes: &[u8]| new_route_config(bytes).err().unwrap();
    assert!(err(b"\xff").starts_with("invalid DynamicModuleFilterPerRoute"));
    let e = err(
      &with(|f: &mut DynamicModuleFilterPerRoute| {
        f.dynamic_module_config = module_config("x");
      })
      .encode_to_vec(),
    );
    assert!(e.contains("load_globally: true"), "{e}");
  }

  #[test]
  fn modules_need_visible_callbacks() {
    // A unit test binary does not export the callbacks, as an HCM v2 loaded without
    // load_globally would not.
    let e = new_factory(&proto(|f| f.dynamic_module_config = module_config("x")))
      .err()
      .unwrap();
    assert!(e.contains("load_globally: true"), "{e}");
  }

  struct Recorder {
    headers: HeaderMap,
    continued: usize,
  }

  impl FilterCallbacks for Recorder {
    fn headers(&self, _: HeaderKind) -> Option<&HeaderMap> {
      Some(&self.headers)
    }

    fn headers_mut(&mut self, _: HeaderKind) -> Option<&mut HeaderMap> {
      Some(&mut self.headers)
    }

    fn body_mut(&mut self, _: BodyKind) -> Option<&mut Vec<u8>> {
      None
    }

    fn body(&self, _: BodyKind) -> Option<&[u8]> {
      None
    }

    fn append_body(&mut self, _: BodyKind, _: &[u8]) -> bool {
      false
    }

    fn received_buffered_body(&self, _: Direction) -> bool {
      false
    }

    fn send_local_reply(&mut self, _: LocalReply) {}

    fn continue_decoding(&mut self) {
      self.continued += 1;
    }

    fn continue_encoding(&mut self) {}
  }

  thread_local! {
    static CALLOUTS_DONE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static STREAM_EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static CONFIG_EVENTS: RefCell<Vec<(*mut c_void, u64)>> = const { RefCell::new(Vec::new()) };
  }

  unsafe extern "C" fn record_config_scheduled(
    config_envoy_ptr: *mut c_void,
    _config: abi::envoy_dynamic_module_type_http_filter_config_module_ptr,
    event_id: u64,
  ) {
    CONFIG_EVENTS.with(|e| e.borrow_mut().push((config_envoy_ptr, event_id)));
  }

  unsafe fn seen_headers(
    headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
    size: usize,
  ) -> String {
    if headers.is_null() {
      return "none".to_string();
    }
    let text = |p: *const std::os::raw::c_char, n: usize| {
      String::from_utf8_lossy(std::slice::from_raw_parts(p as *const u8, n)).into_owned()
    };
    (0 .. size)
      .map(|i| {
        let h = &*headers.add(i);
        format!(
          "{}={}",
          text(h.key_ptr, h.key_length),
          text(h.value_ptr, h.value_length)
        )
      })
      .collect::<Vec<_>>()
      .join(" ")
  }

  fn stream_event(envoy: *mut c_void, event: String) {
    // The callbacks are bound while the hook runs.
    let bound = unsafe { (*(envoy as *const FilterSlot)).with_callbacks(false, |_| true) };
    STREAM_EVENTS.with(|c| c.borrow_mut().push(format!("{event} bound={bound}")));
  }

  unsafe extern "C" fn record_stream_headers(
    envoy: *mut c_void,
    _: *mut c_void,
    stream_id: u64,
    headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
    size: usize,
    end_stream: bool,
  ) {
    let headers = seen_headers(headers, size);
    stream_event(envoy, format!("headers {stream_id} {headers} {end_stream}"));
  }

  unsafe extern "C" fn record_stream_data(
    envoy: *mut c_void,
    _: *mut c_void,
    stream_id: u64,
    data: *const abi::envoy_dynamic_module_type_envoy_buffer,
    count: usize,
    end_stream: bool,
  ) {
    let data = if data.is_null() {
      "none".to_string()
    } else {
      (0 .. count)
        .map(|i| {
          let b = &*data.add(i);
          String::from_utf8_lossy(std::slice::from_raw_parts(b.ptr as *const u8, b.length))
            .into_owned()
        })
        .collect::<Vec<_>>()
        .join("|")
    };
    stream_event(envoy, format!("data {stream_id} {data} {end_stream}"));
  }

  unsafe extern "C" fn record_stream_trailers(
    envoy: *mut c_void,
    _: *mut c_void,
    stream_id: u64,
    trailers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
    size: usize,
  ) {
    let trailers = seen_headers(trailers, size);
    stream_event(envoy, format!("trailers {stream_id} {trailers}"));
  }

  unsafe extern "C" fn record_stream_complete(envoy: *mut c_void, _: *mut c_void, stream_id: u64) {
    stream_event(envoy, format!("complete {stream_id}"));
  }

  unsafe extern "C" fn record_stream_reset(
    envoy: *mut c_void,
    _: *mut c_void,
    stream_id: u64,
    reason: u32,
  ) {
    stream_event(envoy, format!("reset {stream_id} {reason}"));
  }

  unsafe extern "C" fn no_op(_: *mut c_void) {}

  unsafe extern "C" fn record_callout_done(
    envoy: *mut c_void,
    _: *mut c_void,
    callout_id: u64,
    result: u32,
    headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
    headers_size: usize,
    body: *mut abi::envoy_dynamic_module_type_envoy_buffer,
    body_size: usize,
  ) {
    let text = |p: *const std::os::raw::c_char, n: usize| {
      String::from_utf8_lossy(std::slice::from_raw_parts(p as *const u8, n)).into_owned()
    };
    let mut seen = format!("{callout_id} {result}");
    if headers.is_null() {
      seen += " no headers";
    }
    for i in 0 .. headers_size {
      let h = &*headers.add(i);
      seen += &format!(
        " {}={}",
        text(h.key_ptr, h.key_length),
        text(h.value_ptr, h.value_length)
      );
    }
    if body.is_null() {
      seen += " no body";
    }
    for i in 0 .. body_size {
      let b = &*body.add(i);
      seen += &format!(" [{}]", text(b.ptr, b.length));
    }
    // The callbacks are bound while the hook runs.
    let continued = (*(envoy as *const FilterSlot)).with_callbacks(false, |cb| {
      cb.continue_decoding();
      true
    });
    seen += &format!(" bound={continued}");
    CALLOUTS_DONE.with(|c| c.borrow_mut().push(seen));
  }

  fn module_filter(with_hook: bool) -> ModuleFilter {
    let dummy = no_op as *mut c_void;
    let hooks = HttpFilterHooks::resolve_with(|name| match name {
      "envoy_dynamic_module_v2_on_http_filter_http_callout_done" => {
        with_hook.then_some(record_callout_done as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_http_stream_headers" => {
        with_hook.then_some(record_stream_headers as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_http_stream_data" => {
        with_hook.then_some(record_stream_data as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_http_stream_trailers" => {
        with_hook.then_some(record_stream_trailers as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_http_stream_complete" => {
        with_hook.then_some(record_stream_complete as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_http_stream_reset" => {
        with_hook.then_some(record_stream_reset as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_config_scheduled" => {
        with_hook.then_some(record_config_scheduled as *mut c_void)
      },
      _ => Some(dummy),
    })
    .unwrap();
    filter_with(hooks)
  }

  fn filter_with(hooks: HttpFilterHooks) -> ModuleFilter {
    let config = Arc::new(ModuleConfig {
      hooks,
      config_slot: NonNull::new(Box::into_raw(Box::default())).unwrap(),
      metrics: Default::default(),
      secrets: None,
      in_module_config: std::ptr::null(),
      module: LoadedModule::this_process(),
    });
    ModuleFilter {
      config,
      slot: Kept::default(),
      // Not null, so that the filter's hooks run; the module never sees it but as an argument.
      module_filter: std::ptr::NonNull::<u8>::dangling().as_ptr() as *const c_void,
    }
  }

  unsafe extern "C" fn new_filter(_: *const c_void, _: *mut c_void) -> *const c_void {
    std::ptr::NonNull::<u8>::dangling().as_ptr() as *const c_void
  }

  #[test]
  fn the_slot_of_a_filter_that_went_holds_the_next_filter() {
    let dummy = no_op as *mut c_void;
    let hooks = HttpFilterHooks::resolve_with(|name| match name {
      "envoy_dynamic_module_v2_on_http_filter_new" => Some(new_filter as *mut c_void),
      _ => Some(dummy),
    })
    .unwrap();
    let factory = Factory(filter_with(hooks).config.clone());
    let kept = || FILTER_SLOTS.with(crate::spare::Spares::kept);
    assert_eq!(kept(), 1, "the slot of the filter the factory came from");
    let first = factory.create();
    assert_eq!(kept(), 0);
    let second = factory.create();
    drop((first, second));
    assert_eq!(kept(), 2);
  }

  #[test]
  fn scheduled_events_run_the_configuration_hook_if_the_module_has_it() {
    CONFIG_EVENTS.with(|e| e.borrow_mut().clear());
    let with = module_filter(true);
    with.config.scheduled(7);
    let slot = with.config.config_slot.as_ptr() as *mut c_void;
    assert_eq!(CONFIG_EVENTS.with(|e| e.borrow().clone()), [(slot, 7)]);
    module_filter(false).config.scheduled(8);
    assert_eq!(CONFIG_EVENTS.with(|e| e.borrow().len()), 1);
  }

  #[test]
  fn callout_results_reach_the_module_hook() {
    let mut rec = Recorder {
      headers: HeaderMap::new(),
      continued: 0,
    };
    let mut response = HeaderMap::new();
    response.add(b":status", b"200");
    response.add(b"x-a", b"1");
    let mut filter = module_filter(true);
    filter.on_http_callout_done(
      &mut rec,
      3,
      HttpCalloutResult::Success {
        headers: response.clone(),
        body: b"ok".to_vec(),
      },
    );
    filter.on_http_callout_done(
      &mut rec,
      4,
      HttpCalloutResult::Success {
        headers: response,
        body: Vec::new(),
      },
    );
    filter.on_http_callout_done(&mut rec, 5, HttpCalloutResult::Reset);
    filter.on_http_callout_done(&mut rec, 6, HttpCalloutResult::ExceedResponseBufferLimit);
    assert_eq!(
      CALLOUTS_DONE.with(|c| c.take()),
      vec![
        "3 0 :status=200 x-a=1 [ok] bound=true",
        "4 0 :status=200 x-a=1 no body bound=true",
        "5 1 no headers no body bound=true",
        "6 2 no headers no body bound=true",
      ]
    );
    assert_eq!(rec.continued, 4);

    let mut filter = module_filter(false);
    filter.on_http_callout_done(&mut rec, 1, HttpCalloutResult::Reset);
    assert!(CALLOUTS_DONE.with(|c| c.take()).is_empty());
  }

  #[test]
  fn http_stream_events_reach_the_module_hooks() {
    let mut rec = Recorder {
      headers: HeaderMap::new(),
      continued: 0,
    };
    let mut response = HeaderMap::new();
    response.add(b":status", b"200");
    let mut trailers = HeaderMap::new();
    trailers.add(b"x-t", b"1");
    let mut filter = module_filter(true);
    filter.on_http_stream_headers(&mut rec, 2, &response, false);
    filter.on_http_stream_data(&mut rec, 2, b"ab", false);
    filter.on_http_stream_data(&mut rec, 2, b"", true);
    filter.on_http_stream_headers(&mut rec, 3, &HeaderMap::new(), true);
    filter.on_http_stream_trailers(&mut rec, 2, &trailers);
    filter.on_http_stream_complete(&mut rec, 2);
    filter.on_http_stream_reset(&mut rec, 3);
    assert_eq!(
      STREAM_EVENTS.with(|c| c.take()),
      vec![
        "headers 2 :status=200 false bound=true",
        "data 2 ab false bound=true",
        "data 2 none true bound=true",
        "headers 3 none true bound=true",
        "trailers 2 x-t=1 bound=true",
        "complete 2 bound=true",
        "reset 3 2 bound=true",
      ]
    );

    let mut filter = module_filter(false);
    filter.on_http_stream_headers(&mut rec, 1, &response, true);
    filter.on_http_stream_data(&mut rec, 1, b"ab", true);
    filter.on_http_stream_trailers(&mut rec, 1, &trailers);
    filter.on_http_stream_complete(&mut rec, 1);
    filter.on_http_stream_reset(&mut rec, 1);
    assert!(STREAM_EVENTS.with(|c| c.take()).is_empty());
  }

  thread_local! {
    static RESPONSE_HOOKS: Cell<usize> = const { Cell::new(0) };
  }

  unsafe extern "C" fn reply(
    envoy: abi::envoy_dynamic_module_type_http_filter_envoy_ptr,
    _: abi::envoy_dynamic_module_type_http_filter_module_ptr,
    _: bool,
  ) -> u32 {
    let empty = abi::envoy_dynamic_module_type_module_buffer {
      ptr: std::ptr::null(),
      length: 0,
    };
    callbacks::envoy_dynamic_module_v2_callback_http_send_response(
      envoy,
      403,
      std::ptr::null_mut(),
      0,
      empty,
      empty,
    );
    1
  }

  unsafe extern "C" fn count_response(
    _: abi::envoy_dynamic_module_type_http_filter_envoy_ptr,
    _: abi::envoy_dynamic_module_type_http_filter_module_ptr,
    _: bool,
  ) -> u32 {
    RESPONSE_HOOKS.with(|c| c.set(c.get() + 1));
    1
  }

  unsafe extern "C" fn count_response_trailers(
    _: abi::envoy_dynamic_module_type_http_filter_envoy_ptr,
    _: abi::envoy_dynamic_module_type_http_filter_module_ptr,
  ) -> u32 {
    RESPONSE_HOOKS.with(|c| c.set(c.get() + 1));
    1
  }

  #[test]
  fn a_module_skips_its_response_hooks_once_it_sent_a_reply() {
    let dummy = no_op as *mut c_void;
    let hooks = HttpFilterHooks::resolve_with(|name| match name {
      "envoy_dynamic_module_v2_on_http_filter_request_headers" => Some(reply as *mut c_void),
      "envoy_dynamic_module_v2_on_http_filter_response_headers"
      | "envoy_dynamic_module_v2_on_http_filter_response_body" => {
        Some(count_response as *mut c_void)
      },
      "envoy_dynamic_module_v2_on_http_filter_response_trailers" => {
        Some(count_response_trailers as *mut c_void)
      },
      _ => Some(dummy),
    })
    .unwrap();
    let mut rec = Recorder {
      headers: HeaderMap::new(),
      continued: 0,
    };
    let mut filter = filter_with(hooks);
    assert_eq!(
      filter.on_response_headers(&mut rec, false),
      HeadersStatus::StopIteration
    );
    assert_eq!(
      filter.on_response_body(&mut rec, false),
      DataStatus::StopIterationAndBuffer
    );
    assert_eq!(
      filter.on_response_trailers(&mut rec),
      TrailersStatus::StopIteration
    );
    assert_eq!(RESPONSE_HOOKS.with(|c| c.take()), 3);

    assert_eq!(
      filter.on_request_headers(&mut rec, true),
      HeadersStatus::StopIteration
    );
    assert_eq!(
      filter.on_response_headers(&mut rec, false),
      HeadersStatus::Continue
    );
    assert_eq!(
      filter.on_response_body(&mut rec, true),
      DataStatus::Continue
    );
    assert_eq!(
      filter.on_response_trailers(&mut rec),
      TrailersStatus::Continue
    );
    assert_eq!(RESPONSE_HOOKS.with(|c| c.take()), 0);
  }

  #[test]
  fn slot_exposes_callbacks_only_while_bound() {
    let slot = FilterSlot::default();
    assert_eq!(slot.with_callbacks(0, |_| 1), 0);
    let mut rec = Recorder {
      headers: HeaderMap::new(),
      continued: 0,
    };
    let nested_saw_none = slot.bind(&mut rec, || {
      slot.with_callbacks(false, |cb| {
        cb.continue_decoding();
        slot.with_callbacks(true, |_| false)
      })
    });
    assert!(nested_saw_none);
    assert_eq!(rec.continued, 1);
    assert_eq!(slot.with_callbacks(0, |_| 1), 0);
  }
}
