//! Loads hosted HTTP-filter modules through Envoy's module loader, so search paths, static modules
//! and `on_program_init` tracking are the same as for the existing HTTP filter.

use envoy_proxy_dynamic_modules_rust_sdk::abi;
use std::ffi::c_void;
use std::os::raw::c_char;

pub fn module_buffer(s: &[u8]) -> abi::envoy_dynamic_module_type_module_buffer {
  abi::envoy_dynamic_module_type_module_buffer {
    ptr: s.as_ptr() as *const c_char,
    length: s.len(),
  }
}

pub fn envoy_buffer(s: &[u8]) -> abi::envoy_dynamic_module_type_envoy_buffer {
  abi::envoy_dynamic_module_type_envoy_buffer {
    ptr: s.as_ptr() as *const c_char,
    length: s.len(),
  }
}

pub struct LoadedModule {
  raw: abi::envoy_dynamic_module_type_dynamic_module_envoy_ptr,
  name: String,
}

// The handle is only used to look up symbols and is released on drop; Envoy's module object is
// immutable after loading.
unsafe impl Send for LoadedModule {}
unsafe impl Sync for LoadedModule {}

impl LoadedModule {
  /// Must be called on the main thread.
  pub fn load(name: &str, do_not_close: bool, load_globally: bool) -> Result<Self, String> {
    let raw = unsafe {
      abi::envoy_dynamic_module_callback_dynamic_module_load(
        module_buffer(name.as_bytes()),
        do_not_close,
        load_globally,
      )
    };
    if raw.is_null() {
      return Err(format!("failed to load dynamic module '{name}'"));
    }
    Ok(Self {
      raw,
      name: name.to_string(),
    })
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub fn symbol(&self, symbol: &str) -> Option<*mut c_void> {
    let p = unsafe {
      abi::envoy_dynamic_module_callback_dynamic_module_get_symbol(
        self.raw,
        module_buffer(symbol.as_bytes()),
      )
    };
    (!p.is_null()).then_some(p)
  }
}

impl Drop for LoadedModule {
  fn drop(&mut self) {
    unsafe { abi::envoy_dynamic_module_callback_dynamic_module_release(self.raw) };
  }
}

type ConfigEnvoyPtr = abi::envoy_dynamic_module_type_http_filter_config_envoy_ptr;
type ConfigModulePtr = abi::envoy_dynamic_module_type_http_filter_config_module_ptr;
type FilterEnvoyPtr = abi::envoy_dynamic_module_type_http_filter_envoy_ptr;
type FilterModulePtr = abi::envoy_dynamic_module_type_http_filter_module_ptr;
type EnvoyBuffer = abi::envoy_dynamic_module_type_envoy_buffer;

// Statuses come back as plain integers so that an out-of-range value from a module is not UB.
pub type ConfigNewFn =
  unsafe extern "C" fn(ConfigEnvoyPtr, EnvoyBuffer, EnvoyBuffer) -> ConfigModulePtr;
pub type ConfigDestroyFn = unsafe extern "C" fn(ConfigModulePtr);
pub type FilterNewFn = unsafe extern "C" fn(ConfigModulePtr, FilterEnvoyPtr) -> FilterModulePtr;
pub type StreamHookFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, bool) -> u32;
pub type TrailersHookFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr) -> u32;
pub type StreamCompleteFn = unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr);
pub type FilterDestroyFn = unsafe extern "C" fn(FilterModulePtr);
pub type LocalReplyFn =
  unsafe extern "C" fn(FilterEnvoyPtr, FilterModulePtr, u32, EnvoyBuffer, bool) -> u32;

/// The HTTP filter event hooks of a module, with the same required set as Envoy's HTTP filter.
#[derive(Clone, Copy)]
pub struct HttpFilterHooks {
  pub config_new: ConfigNewFn,
  pub config_destroy: ConfigDestroyFn,
  pub filter_new: FilterNewFn,
  pub request_headers: StreamHookFn,
  pub request_body: StreamHookFn,
  pub request_trailers: TrailersHookFn,
  pub response_headers: StreamHookFn,
  pub response_body: StreamHookFn,
  pub response_trailers: TrailersHookFn,
  pub stream_complete: StreamCompleteFn,
  pub filter_destroy: FilterDestroyFn,
  pub local_reply: Option<LocalReplyFn>,
}

impl HttpFilterHooks {
  pub fn resolve(module: &LoadedModule) -> Result<Self, String> {
    Self::resolve_with(|name| module.symbol(name))
  }

  pub fn resolve_with(lookup: impl Fn(&str) -> Option<*mut c_void>) -> Result<Self, String> {
    macro_rules! required {
      ($name:literal, $ty:ty) => {{
        let p = lookup(concat!("envoy_dynamic_module_on_", $name))
          .ok_or_else(|| concat!("missing envoy_dynamic_module_on_", $name).to_string())?;
        // SAFETY: the symbol has this signature by the ABI.
        unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
      }};
    }
    Ok(Self {
      config_new: required!("http_filter_config_new", ConfigNewFn),
      config_destroy: required!("http_filter_config_destroy", ConfigDestroyFn),
      filter_new: required!("http_filter_new", FilterNewFn),
      request_headers: required!("http_filter_request_headers", StreamHookFn),
      request_body: required!("http_filter_request_body", StreamHookFn),
      request_trailers: required!("http_filter_request_trailers", TrailersHookFn),
      response_headers: required!("http_filter_response_headers", StreamHookFn),
      response_body: required!("http_filter_response_body", StreamHookFn),
      response_trailers: required!("http_filter_response_trailers", TrailersHookFn),
      stream_complete: required!("http_filter_stream_complete", StreamCompleteFn),
      filter_destroy: required!("http_filter_destroy", FilterDestroyFn),
      local_reply: lookup("envoy_dynamic_module_on_http_filter_local_reply")
        .map(|p| unsafe { std::mem::transmute::<*mut c_void, LocalReplyFn>(p) }),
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

    let without_local_reply = HttpFilterHooks::resolve_with(|name| {
      (name != "envoy_dynamic_module_on_http_filter_local_reply").then_some(p)
    })
    .unwrap();
    assert!(without_local_reply.local_reply.is_none());
  }

  #[test]
  fn missing_required_hook_is_an_error() {
    let p = dummy as *mut c_void;
    let err = HttpFilterHooks::resolve_with(|name| {
      (name != "envoy_dynamic_module_on_http_filter_stream_complete").then_some(p)
    })
    .err()
    .unwrap();
    assert_eq!(
      err,
      "missing envoy_dynamic_module_on_http_filter_stream_complete"
    );
  }

  #[test]
  fn buffers_point_at_the_bytes() {
    let s = b"abc";
    let m = module_buffer(s);
    assert_eq!((m.ptr as *const u8, m.length), (s.as_ptr(), 3));
    let e = envoy_buffer(s);
    assert_eq!((e.ptr as *const u8, e.length), (s.as_ptr(), 3));
  }
}

/// Stand-ins for Envoy's module loader in unit tests: only `present` loads, and it has no symbols.
#[cfg(test)]
mod loader_stubs {
  use super::abi;
  use std::ffi::c_void;
  use std::sync::atomic::{AtomicUsize, Ordering};

  pub static RELEASED: AtomicUsize = AtomicUsize::new(0);
  const PRESENT: usize = 0x10;

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_dynamic_module_load(
    name: abi::envoy_dynamic_module_type_module_buffer,
    _do_not_close: bool,
    _load_globally: bool,
  ) -> abi::envoy_dynamic_module_type_dynamic_module_envoy_ptr {
    let name = unsafe { std::slice::from_raw_parts(name.ptr as *const u8, name.length) };
    if name == b"present" {
      PRESENT as *mut c_void
    } else {
      std::ptr::null_mut()
    }
  }

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_dynamic_module_get_symbol(
    _module: abi::envoy_dynamic_module_type_dynamic_module_envoy_ptr,
    _symbol: abi::envoy_dynamic_module_type_module_buffer,
  ) -> *mut c_void {
    std::ptr::null_mut()
  }

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_dynamic_module_release(
    module: abi::envoy_dynamic_module_type_dynamic_module_envoy_ptr,
  ) {
    assert_eq!(module as usize, PRESENT);
    RELEASED.fetch_add(1, Ordering::SeqCst);
  }

  #[test]
  fn load_lookup_and_release() {
    use super::{HttpFilterHooks, LoadedModule};
    let err = LoadedModule::load("absent", false, false).err().unwrap();
    assert_eq!(err, "failed to load dynamic module 'absent'");

    let before = RELEASED.load(Ordering::SeqCst);
    let m = LoadedModule::load("present", false, false).unwrap();
    assert_eq!(m.name(), "present");
    assert!(m
      .symbol("envoy_dynamic_module_on_http_filter_new")
      .is_none());
    let err = HttpFilterHooks::resolve(&m).err().unwrap();
    assert!(err.starts_with("missing envoy_dynamic_module_on_"), "{err}");
    drop(m);
    assert_eq!(RELEASED.load(Ordering::SeqCst), before + 1);
  }
}
