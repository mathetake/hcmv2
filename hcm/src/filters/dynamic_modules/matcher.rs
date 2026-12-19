//! `envoy.matching.matchers.dynamic_modules`: an input matcher whose module decides on the
//! headers `envoy.matching.inputs.dynamic_module_data_input` gives it, through the matcher hooks of
//! the v2 ABI and the `envoy_dynamic_module_v2_callback_matcher_*` callbacks, as Envoy's
//! `DynamicModuleInputMatcher` does.

use super::callbacks::{
  envoy_buffer,
  header_kind,
  header_value,
  write_headers,
  EnvoyBuffer,
  ModuleBuffer,
};
use super::loader::LoadedModule;
use crate::filter::HeaderKind;
use crate::headers::HeaderMap;
use envoy_proxy_dynamic_modules_rust_sdk::abi;
use envoy_types::pb::envoy::extensions::matching::input_matchers::dynamic_modules::v3 as proto;
use proto::dynamic_module_matcher::OnError;
use proto::DynamicModuleMatcher;
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::Arc;

type ConfigNewFn = unsafe extern "C" fn(*mut c_void, EnvoyBuffer, EnvoyBuffer) -> *const c_void;
type ConfigDestroyFn = unsafe extern "C" fn(*const c_void);
type MatchFn = unsafe extern "C" fn(*const c_void, *mut c_void) -> bool;

/// The module's matcher configuration, which every match tree that has it shares.
pub struct MatcherConfig {
  module_config: *const c_void,
  config_destroy: ConfigDestroyFn,
  on_match: MatchFn,
  /// What a match the module could not complete gives: `on_error`.
  on_error: bool,
  /// Dropped last, so that the hooks above stay loaded while they are called.
  _module: LoadedModule,
}

// SAFETY: a module's matcher hooks may be called from any thread, as Envoy calls them.
unsafe impl Send for MatcherConfig {}
unsafe impl Sync for MatcherConfig {}

impl std::fmt::Debug for MatcherConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("MatcherConfig")
  }
}

impl Drop for MatcherConfig {
  fn drop(&mut self) {
    // SAFETY: the module made the configuration, which nothing uses any more.
    unsafe { (self.config_destroy)(self.module_config) }
  }
}

/// `DynamicModuleInputMatcherFactory::createInputMatcherFactoryCb`. Must be called on the main
/// thread.
pub fn new(value: &[u8]) -> Result<Arc<MatcherConfig>, String> {
  use prost::Message;
  let proto =
    DynamicModuleMatcher::decode(value).map_err(|e| format!("DynamicModuleMatcher: {e}"))?;
  // Envoy's factory does not validate the proto, and a configuration that is not there has no
  // name.
  let module = proto.dynamic_module_config.clone().unwrap_or_default();
  if module.name.is_empty() && module.module.is_none() {
    return Err("Either 'name' or 'module' must be specified in dynamic_module_config".to_string());
  }
  if module.module.is_some() {
    return Err("dynamic_module_config.module is not supported yet: use name".to_string());
  }
  super::callbacks::check_callbacks_visible()?;
  let loaded = LoadedModule::load(&module.name, module.do_not_close, module.load_globally)
    .map_err(|e| format!("Failed to load dynamic module: {e}"))?;
  let hook = |name: &str| {
    let symbol = format!("envoy_dynamic_module_v2_on_matcher_{name}");
    loaded
      .symbol(&symbol)
      .ok_or_else(|| format!("Failed to resolve symbol: Failed to resolve symbol {symbol}"))
  };
  // SAFETY: each hook has its signature by the ABI.
  let (config_new, config_destroy, on_match) = unsafe {
    (
      std::mem::transmute::<*mut c_void, ConfigNewFn>(hook("config_new")?),
      std::mem::transmute::<*mut c_void, ConfigDestroyFn>(hook("config_destroy")?),
      std::mem::transmute::<*mut c_void, MatchFn>(hook("match")?),
    )
  };
  let config = proto
    .matcher_config
    .as_ref()
    .map(crate::any::known_any_to_bytes)
    .transpose()
    .map_err(|e| format!("Failed to parse matcher config: {e}"))?
    .unwrap_or_default();
  // SAFETY: the buffers outlive the call. Envoy gives the module no pointer of its own.
  let module_config = unsafe {
    config_new(
      std::ptr::null_mut(),
      envoy_buffer(proto.matcher_name.as_bytes()),
      envoy_buffer(&config),
    )
  };
  if module_config.is_null() {
    return Err("Failed to initialize dynamic module matcher config".to_string());
  }
  Ok(Arc::new(MatcherConfig {
    module_config,
    config_destroy,
    on_match,
    on_error: proto.on_error == OnError::Match as i32,
    _module: loaded,
  }))
}

/// What the matcher callbacks read during one match.
struct MatchContext<'a> {
  request: Option<&'a HeaderMap>,
  response: Option<&'a HeaderMap>,
  response_trailers: Option<&'a HeaderMap>,
  error: Cell<bool>,
}

impl MatcherConfig {
  /// `DynamicModuleInputMatcher::match` of the request's headers, if it has them, and the
  /// response's headers and trailers, if it has them yet.
  pub fn matches(
    &self,
    request: Option<&HeaderMap>,
    response: Option<&HeaderMap>,
    response_trailers: Option<&HeaderMap>,
  ) -> bool {
    let mut context = MatchContext {
      request,
      response,
      response_trailers,
      error: Cell::new(false),
    };
    // SAFETY: the configuration is the module's, and the context outlives the call.
    let matched = unsafe {
      (self.on_match)(
        self.module_config,
        &mut context as *mut MatchContext as *mut c_void,
      )
    };
    if context.error.get() {
      return self.on_error;
    }
    matched
  }
}

/// # Safety
/// `ptr` is the context Envoy gave the running `on_matcher_match`.
unsafe fn context<'a>(ptr: *mut c_void) -> &'a MatchContext<'a> {
  &*(ptr as *const MatchContext)
}

/// The map of `header_type`: the request's headers and the response's headers and trailers, as
/// Envoy's matcher gives them.
fn headers<'a>(c: &'a MatchContext, header_type: u32) -> Option<&'a HeaderMap> {
  match header_kind(header_type)? {
    HeaderKind::RequestHeaders => c.request,
    HeaderKind::ResponseHeaders => c.response,
    HeaderKind::ResponseTrailers => c.response_trailers,
    HeaderKind::RequestTrailers => None,
  }
}

/// # Safety
/// Called by a module in `on_matcher_match`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_matcher_get_headers_size(
  ctx: *mut c_void,
  header_type: u32,
) -> usize {
  headers(context(ctx), header_type).map_or(0, |m| m.len())
}

/// # Safety
/// Called by a module in `on_matcher_match`; `result_headers` has room for every header.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_matcher_get_headers(
  ctx: *mut c_void,
  header_type: u32,
  result_headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
) -> bool {
  let Some(map) = headers(context(ctx), header_type) else {
    return false;
  };
  write_headers(map, result_headers);
  true
}

/// # Safety
/// Called by a module in `on_matcher_match` with a valid buffer and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_matcher_get_header_value(
  ctx: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
  index: usize,
  total_count_out: *mut usize,
) -> bool {
  let map = headers(context(ctx), header_type);
  header_value(map, key, result, index, total_count_out)
}

/// # Safety
/// Called by a module in `on_matcher_match`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_matcher_set_error(ctx: *mut c_void) {
  context(ctx).error.set(true);
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::extensions::dynamic_modules::v3::DynamicModuleConfig;
  use prost::Message;

  #[test]
  fn configurations_without_a_module_by_name_are_rejected() {
    let err = new(&DynamicModuleMatcher::default().encode_to_vec()).unwrap_err();
    assert_eq!(
      err,
      "Either 'name' or 'module' must be specified in dynamic_module_config"
    );
    let err = new(
      &with(|m: &mut DynamicModuleMatcher| {
        m.dynamic_module_config = Some(with(|c: &mut DynamicModuleConfig| {
          c.name = "m".to_string();
          c.module = Some(Default::default());
        }));
      })
      .encode_to_vec(),
    )
    .unwrap_err();
    assert_eq!(
      err,
      "dynamic_module_config.module is not supported yet: use name"
    );
  }
}
