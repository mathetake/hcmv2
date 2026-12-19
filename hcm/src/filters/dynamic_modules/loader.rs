//! Loads HTTP-filter modules built against the v2 ABI: the dynamic-modules HTTP filter ABI with
//! every symbol renamed from `envoy_dynamic_module_*` to `envoy_dynamic_module_v2_*`. A module
//! exports `envoy_dynamic_module_v2_on_*` hooks and imports `envoy_dynamic_module_v2_callback_*`
//! callbacks, which `super::callbacks` defines. Modules are found the way Envoy finds dynamic
//! modules.

use envoy_proxy_dynamic_modules_rust_sdk::abi;
use libloading::os::unix::{Library, RTLD_GLOBAL, RTLD_LOCAL, RTLD_NOW};
use std::ffi::{c_void, CStr};
use std::os::raw::c_char;
use std::path::Path;

const SEARCH_PATH_ENV: &str = "ENVOY_DYNAMIC_MODULES_SEARCH_PATH";

pub fn envoy_buffer(s: &[u8]) -> abi::envoy_dynamic_module_type_envoy_buffer {
  abi::envoy_dynamic_module_type_envoy_buffer {
    ptr: s.as_ptr() as *const c_char,
    length: s.len(),
  }
}

pub struct LoadedModule {
  library: Library,
  name: String,
  abi_version: String,
}

impl LoadedModule {
  /// Loads `lib<name>.so` from `ENVOY_DYNAMIC_MODULES_SEARCH_PATH` (default: the current
  /// directory), falling back to the dynamic linker's search, and runs its program init hook.
  pub fn load(name: &str, do_not_close: bool, load_globally: bool) -> Result<Self, String> {
    let dir = std::env::var_os(SEARCH_PATH_ENV).unwrap_or_else(|| ".".into());
    Self::load_from(Path::new(&dir), name, do_not_close, load_globally)
  }

  pub fn load_from(
    dir: &Path,
    name: &str,
    do_not_close: bool,
    load_globally: bool,
  ) -> Result<Self, String> {
    // A fuzz target's configurations come from its input, which loads no code.
    if cfg!(fuzzing) {
      return Err(format!(
        "failed to load HTTP filter module '{name}': not while fuzzing"
      ));
    }
    let file = format!("lib{name}.so");
    // Unlike Envoy, resolve every symbol now, so that a module that needs a callback HCM v2 does
    // not define fails here rather than when it calls it.
    let mut flags = RTLD_NOW
      | if load_globally {
        RTLD_GLOBAL
      } else {
        RTLD_LOCAL
      };
    if do_not_close {
      flags |= libc::RTLD_NODELETE;
    }
    let path = std::path::absolute(dir.join(&file)).map_err(|e| e.to_string())?;
    let opened = if path.exists() {
      unsafe { Library::open(Some(&path), flags) }
    } else {
      unsafe { Library::open(Some(&file), flags) }
    };
    let library = opened.map_err(|e| format!("failed to load HTTP filter module '{name}': {e}"))?;
    let mut module = Self {
      library,
      name: name.to_string(),
      abi_version: String::new(),
    };
    module.abi_version = module.program_init()?;
    Ok(module)
  }

  fn program_init(&self) -> Result<String, String> {
    let init = self
      .symbol("envoy_dynamic_module_v2_on_program_init")
      .ok_or_else(|| {
        format!(
          "HTTP filter module '{}' is not a v2 module: missing \
           envoy_dynamic_module_v2_on_program_init",
          self.name
        )
      })?;
    // SAFETY: the symbol has this signature by the ABI.
    let init = unsafe { std::mem::transmute::<*mut c_void, ProgramInitFn>(init) };
    let version = unsafe { init() };
    if version.is_null() {
      return Err(format!(
        "HTTP filter module '{}' failed to initialize",
        self.name
      ));
    }
    Ok(
      unsafe { CStr::from_ptr(version) }
        .to_string_lossy()
        .into_owned(),
    )
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  #[cfg(test)]
  pub fn this_process() -> Self {
    Self {
      library: Library::this(),
      name: "self".to_string(),
      abi_version: String::new(),
    }
  }

  /// The ABI version the module was built against, from its program init hook.
  pub fn abi_version(&self) -> &str {
    &self.abi_version
  }

  pub fn symbol(&self, symbol: &str) -> Option<*mut c_void> {
    let mut name = symbol.as_bytes().to_vec();
    name.push(0);
    unsafe { self.library.get::<*mut c_void>(&name) }
      .ok()
      .map(|s| *s)
  }
}

/// The ABI version of the SDK this filter is built with, which v2 modules should match.
pub fn sdk_abi_version() -> &'static str {
  CStr::from_bytes_with_nul(abi::envoy_dynamic_modules_abi_version)
    .ok()
    .and_then(|v| v.to_str().ok())
    .unwrap_or_default()
}

type ConfigEnvoyPtr = abi::envoy_dynamic_module_type_http_filter_config_envoy_ptr;
type ConfigModulePtr = abi::envoy_dynamic_module_type_http_filter_config_module_ptr;
type FilterEnvoyPtr = abi::envoy_dynamic_module_type_http_filter_envoy_ptr;
type FilterModulePtr = abi::envoy_dynamic_module_type_http_filter_module_ptr;
type EnvoyBuffer = abi::envoy_dynamic_module_type_envoy_buffer;

type ProgramInitFn = unsafe extern "C" fn() -> *const c_char;
// Statuses come back as plain integers so that an out-of-range value from a module is not UB.
pub type ConfigNewFn =
  unsafe extern "C" fn(ConfigEnvoyPtr, EnvoyBuffer, EnvoyBuffer) -> ConfigModulePtr;
pub type ConfigDestroyFn = unsafe extern "C" fn(ConfigModulePtr);
pub type ConfigScheduledFn = unsafe extern "C" fn(ConfigEnvoyPtr, ConfigModulePtr, u64);
pub type FilterNewFn = unsafe extern "C" fn(ConfigModulePtr, FilterEnvoyPtr) -> FilterModulePtr;
pub type StreamHookFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, bool) -> u32;
pub type TrailersHookFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr) -> u32;
pub type StreamCompleteFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr);
pub type ScheduledFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u64);
pub type FilterDestroyFn = unsafe extern "C" fn(FilterModulePtr);
pub type LocalReplyFn =
  unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u32, EnvoyBuffer, bool) -> u32;
pub type HttpCalloutDoneFn = unsafe extern "C" fn(
  FilterEnvoyPtr,
  FilterModulePtr,
  u64,
  u32,
  *mut abi::envoy_dynamic_module_type_envoy_http_header,
  usize,
  *mut EnvoyBuffer,
  usize,
);
type EnvoyHeader = abi::envoy_dynamic_module_type_envoy_http_header;
pub type HttpStreamHeadersFn =
  unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u64, *mut EnvoyHeader, usize, bool);
pub type HttpStreamDataFn =
  unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u64, *const EnvoyBuffer, usize, bool);
pub type HttpStreamTrailersFn =
  unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u64, *mut EnvoyHeader, usize);
pub type HttpStreamCompleteFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u64);
pub type HttpStreamResetFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u64, u32);
type RouteConfigModulePtr = abi::envoy_dynamic_module_type_http_filter_per_route_config_module_ptr;
pub type RouteConfigNewFn = unsafe extern "C" fn(EnvoyBuffer, EnvoyBuffer) -> RouteConfigModulePtr;
pub type RouteConfigDestroyFn = unsafe extern "C" fn(RouteConfigModulePtr);

/// The hooks of a module's per-route configurations, which Envoy needs only once a route
/// configures the module.
#[derive(Clone, Copy)]
pub struct RouteConfigHooks {
  pub new: RouteConfigNewFn,
  pub destroy: RouteConfigDestroyFn,
}

impl RouteConfigHooks {
  pub fn resolve(module: &LoadedModule) -> Result<Self, String> {
    Self::resolve_with(|name| module.symbol(name))
  }

  pub fn resolve_with(lookup: impl Fn(&str) -> Option<*mut c_void>) -> Result<Self, String> {
    let find = |name: &str| lookup(name).ok_or_else(|| format!("Failed to resolve symbol {name}"));
    let new = find("envoy_dynamic_module_v2_on_http_filter_per_route_config_new")?;
    let destroy = find("envoy_dynamic_module_v2_on_http_filter_per_route_config_destroy")?;
    // SAFETY: the symbols have these signatures by the ABI.
    unsafe {
      Ok(Self {
        new: std::mem::transmute::<*mut c_void, RouteConfigNewFn>(new),
        destroy: std::mem::transmute::<*mut c_void, RouteConfigDestroyFn>(destroy),
      })
    }
  }
}

/// The HTTP filter event hooks of a module, with the same required set as Envoy's HTTP filter.
#[derive(Clone, Copy)]
pub struct HttpFilterHooks {
  pub config_new: ConfigNewFn,
  pub config_destroy: ConfigDestroyFn,
  pub config_scheduled: Option<ConfigScheduledFn>,
  pub filter_new: FilterNewFn,
  pub request_headers: StreamHookFn,
  pub request_body: StreamHookFn,
  pub request_trailers: TrailersHookFn,
  pub response_headers: StreamHookFn,
  pub response_body: StreamHookFn,
  pub response_trailers: TrailersHookFn,
  pub stream_complete: StreamCompleteFn,
  pub scheduled: ScheduledFn,
  pub filter_destroy: FilterDestroyFn,
  pub local_reply: Option<LocalReplyFn>,
  pub http_callout_done: Option<HttpCalloutDoneFn>,
  pub http_stream_headers: Option<HttpStreamHeadersFn>,
  pub http_stream_data: Option<HttpStreamDataFn>,
  pub http_stream_trailers: Option<HttpStreamTrailersFn>,
  pub http_stream_complete: Option<HttpStreamCompleteFn>,
  pub http_stream_reset: Option<HttpStreamResetFn>,
}

impl HttpFilterHooks {
  pub fn resolve(module: &LoadedModule) -> Result<Self, String> {
    Self::resolve_with(|name| module.symbol(name))
  }

  pub fn resolve_with(lookup: impl Fn(&str) -> Option<*mut c_void>) -> Result<Self, String> {
    macro_rules! required {
      ($name:literal, $ty:ty) => {{
        let p = lookup(concat!("envoy_dynamic_module_v2_on_", $name))
          .ok_or_else(|| concat!("missing envoy_dynamic_module_v2_on_", $name).to_string())?;
        // SAFETY: the symbol has this signature by the ABI.
        unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
      }};
    }
    macro_rules! optional {
      ($name:literal, $ty:ty) => {
        lookup(concat!("envoy_dynamic_module_v2_on_", $name))
          // SAFETY: the symbol has this signature by the ABI.
          .map(|p| unsafe { std::mem::transmute::<*mut c_void, $ty>(p) })
      };
    }
    Ok(Self {
      config_new: required!("http_filter_config_new", ConfigNewFn),
      config_destroy: required!("http_filter_config_destroy", ConfigDestroyFn),
      config_scheduled: optional!("http_filter_config_scheduled", ConfigScheduledFn),
      filter_new: required!("http_filter_new", FilterNewFn),
      request_headers: required!("http_filter_request_headers", StreamHookFn),
      request_body: required!("http_filter_request_body", StreamHookFn),
      request_trailers: required!("http_filter_request_trailers", TrailersHookFn),
      response_headers: required!("http_filter_response_headers", StreamHookFn),
      response_body: required!("http_filter_response_body", StreamHookFn),
      response_trailers: required!("http_filter_response_trailers", TrailersHookFn),
      stream_complete: required!("http_filter_stream_complete", StreamCompleteFn),
      scheduled: required!("http_filter_scheduled", ScheduledFn),
      filter_destroy: required!("http_filter_destroy", FilterDestroyFn),
      local_reply: optional!("http_filter_local_reply", LocalReplyFn),
      http_callout_done: optional!("http_filter_http_callout_done", HttpCalloutDoneFn),
      http_stream_headers: optional!("http_filter_http_stream_headers", HttpStreamHeadersFn),
      http_stream_data: optional!("http_filter_http_stream_data", HttpStreamDataFn),
      http_stream_trailers: optional!("http_filter_http_stream_trailers", HttpStreamTrailersFn),
      http_stream_complete: optional!("http_filter_http_stream_complete", HttpStreamCompleteFn),
      http_stream_reset: optional!("http_filter_http_stream_reset", HttpStreamResetFn),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  unsafe extern "C" fn dummy() {}

  #[test]
  fn resolves_required_and_optional_hooks() {
    let p = dummy as *mut c_void;
    let all = HttpFilterHooks::resolve_with(|_| Some(p)).unwrap();
    assert!(all.local_reply.is_some());
    assert!(all.http_callout_done.is_some());
    assert!(all.http_stream_headers.is_some() && all.http_stream_data.is_some());
    assert!(all.http_stream_trailers.is_some() && all.http_stream_complete.is_some());
    assert!(all.http_stream_reset.is_some());
    assert!(all.config_scheduled.is_some());

    let without_optional = HttpFilterHooks::resolve_with(|name| {
      (!name.contains("local_reply")
        && !name.contains("http_callout")
        && !name.contains("http_stream")
        && !name.contains("config_scheduled"))
      .then_some(p)
    })
    .unwrap();
    assert!(without_optional.local_reply.is_none());
    assert!(without_optional.http_callout_done.is_none());
    assert!(without_optional.http_stream_headers.is_none());
    assert!(without_optional.http_stream_data.is_none());
    assert!(without_optional.http_stream_trailers.is_none());
    assert!(without_optional.http_stream_complete.is_none());
    assert!(without_optional.http_stream_reset.is_none());
    assert!(without_optional.config_scheduled.is_none());
  }

  #[test]
  fn missing_required_hook_is_an_error() {
    let p = dummy as *mut c_void;
    let err = HttpFilterHooks::resolve_with(|name| {
      (name != "envoy_dynamic_module_v2_on_http_filter_stream_complete").then_some(p)
    })
    .err()
    .unwrap();
    assert_eq!(
      err,
      "missing envoy_dynamic_module_v2_on_http_filter_stream_complete"
    );
    let err = HttpFilterHooks::resolve_with(|name| {
      (name != "envoy_dynamic_module_v2_on_http_filter_scheduled").then_some(p)
    })
    .err()
    .unwrap();
    assert_eq!(
      err,
      "missing envoy_dynamic_module_v2_on_http_filter_scheduled"
    );
  }

  #[test]
  fn route_config_hooks_are_both_required() {
    let p = dummy as *mut c_void;
    assert!(RouteConfigHooks::resolve_with(|_| Some(p)).is_ok());
    for missing in [
      "envoy_dynamic_module_v2_on_http_filter_per_route_config_new",
      "envoy_dynamic_module_v2_on_http_filter_per_route_config_destroy",
    ] {
      let err = RouteConfigHooks::resolve_with(|name| (name != missing).then_some(p))
        .err()
        .unwrap();
      assert_eq!(err, format!("Failed to resolve symbol {missing}"));
    }
  }

  #[test]
  fn buffers_point_at_the_bytes() {
    let s = b"abc";
    let e = envoy_buffer(s);
    assert_eq!((e.ptr as *const u8, e.length), (s.as_ptr(), 3));
  }

  #[test]
  fn sdk_abi_version_is_a_version() {
    assert!(sdk_abi_version().starts_with('v'), "{}", sdk_abi_version());
  }

  #[test]
  fn missing_module_is_an_error() {
    let dir = std::env::temp_dir();
    let err = LoadedModule::load_from(&dir, "hcm_v2_no_such_module", false, false)
      .err()
      .unwrap();
    assert!(
      err.starts_with("failed to load HTTP filter module 'hcm_v2_no_such_module': "),
      "{err}"
    );
  }

  #[test]
  fn file_that_is_not_a_shared_object_is_an_error() {
    let dir = std::env::temp_dir().join(format!("hcm_v2_loader_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("libbroken.so"), b"not an ELF file").unwrap();
    let err = LoadedModule::load_from(&dir, "broken", true, true)
      .err()
      .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(err.contains("libbroken.so"), "{err}");
  }

  #[test]
  fn module_without_the_v2_init_hook_is_rejected() {
    // The test binary itself has no v2 hooks.
    let module = LoadedModule {
      library: Library::this(),
      name: "self".to_string(),
      abi_version: String::new(),
    };
    let err = module.program_init().err().unwrap();
    assert_eq!(
      err,
      "HTTP filter module 'self' is not a v2 module: missing \
       envoy_dynamic_module_v2_on_program_init"
    );
    assert!(module.symbol("malloc").is_some());
    assert!(module
      .symbol("envoy_dynamic_module_v2_on_http_filter_new")
      .is_none());
  }
}
