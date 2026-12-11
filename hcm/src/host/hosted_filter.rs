//! A hosted HTTP-filter module: an unmodified `.so` written against the dynamic-modules HTTP
//! filter ABI. It is handed tagged handles in place of Envoy pointers, so the callbacks it makes
//! are forwarded by Envoy to this module's `envoy_dynamic_module_on_hosted_*` hooks.

use super::loader::{envoy_buffer, HttpFilterHooks, LoadedModule};
use crate::filter_chain::{
  DataStatus,
  HeadersStatus,
  LocalReplyStatus,
  StreamFilter,
  TrailersStatus,
};
use crate::stream::{LocalReplyRequest, StreamState};
use envoy_proxy_dynamic_modules_rust_sdk::abi;
use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Arc;

/// The token Envoy returned from `register_http_filter_host` for this module.
#[derive(Clone, Copy, Debug)]
pub struct HostToken(pub abi::envoy_dynamic_module_type_http_filter_host_envoy_ptr);

// The token is an immutable, process-lifetime Envoy object.
unsafe impl Send for HostToken {}
unsafe impl Sync for HostToken {}

fn tagged(handle: &abi::envoy_dynamic_module_type_hosted_http_handle) -> *mut c_void {
  let addr = handle as *const _ as usize;
  debug_assert_eq!(addr & 1, 0);
  (addr | 1) as *mut c_void
}

/// What a filter-level callback reaches through `host_obj`.
#[repr(C)]
pub struct FilterSlot {
  handle: abi::envoy_dynamic_module_type_hosted_http_handle,
  pub state: *const RefCell<StreamState>,
  pub index: usize,
}

#[cfg(test)]
impl FilterSlot {
  pub fn for_test(state: *const RefCell<StreamState>, index: usize) -> Self {
    Self {
      handle: abi::envoy_dynamic_module_type_hosted_http_handle {
        host: std::ptr::null(),
        host_obj: std::ptr::null_mut(),
      },
      state,
      index,
    }
  }
}

/// What a config-level callback reaches through `host_obj`. No config-level callbacks are
/// implemented yet, so Envoy returns their failure values.
#[repr(C)]
struct ConfigSlot {
  handle: abi::envoy_dynamic_module_type_hosted_http_handle,
}

pub struct FilterSettings<'a> {
  pub module_name: &'a str,
  pub do_not_close: bool,
  pub load_globally: bool,
  pub filter_name: &'a str,
  pub filter_config: &'a [u8],
}

/// One configured hosted filter, shared by all workers.
pub struct HostedFilterFactory {
  host: HostToken,
  hooks: HttpFilterHooks,
  config_slot: NonNull<ConfigSlot>,
  in_module_config: abi::envoy_dynamic_module_type_http_filter_config_module_ptr,
  filter_name: String,
  // Dropped last, after the module's config is destroyed.
  module: LoadedModule,
}

// The in-module config is shared across workers, as in Envoy's HTTP filter; the slot is immutable.
unsafe impl Send for HostedFilterFactory {}
unsafe impl Sync for HostedFilterFactory {}

impl HostedFilterFactory {
  /// Must be called on the main thread.
  pub fn new(host: HostToken, settings: &FilterSettings) -> Result<Self, String> {
    let module = LoadedModule::load(
      settings.module_name,
      settings.do_not_close,
      settings.load_globally,
    )?;
    let hooks = HttpFilterHooks::resolve(&module)
      .map_err(|e| format!("dynamic module '{}': {e}", settings.module_name))?;
    let config_slot = Box::into_raw(Box::new(ConfigSlot {
      handle: abi::envoy_dynamic_module_type_hosted_http_handle {
        host: host.0,
        host_obj: std::ptr::null_mut(),
      },
    }));
    let in_module_config = unsafe {
      (*config_slot).handle.host_obj = config_slot as *mut c_void;
      (hooks.config_new)(
        tagged(&(*config_slot).handle),
        envoy_buffer(settings.filter_name.as_bytes()),
        envoy_buffer(settings.filter_config),
      )
    };
    if in_module_config.is_null() {
      drop(unsafe { Box::from_raw(config_slot) });
      return Err(format!(
        "dynamic module '{}' failed to create the configuration of filter '{}'",
        settings.module_name, settings.filter_name
      ));
    }
    Ok(Self {
      host,
      hooks,
      config_slot: NonNull::new(config_slot).unwrap(),
      in_module_config,
      filter_name: settings.filter_name.to_string(),
      module,
    })
  }

  pub fn filter_name(&self) -> &str {
    &self.filter_name
  }

  pub fn module_name(&self) -> &str {
    self.module.name()
  }

  /// Creates the module's filter for one stream. `index` is the filter's position in the chain.
  pub fn new_filter(
    self: &Arc<Self>,
    state: &Rc<RefCell<StreamState>>,
    index: usize,
  ) -> HostedFilter {
    let slot = Box::into_raw(Box::new(FilterSlot {
      handle: abi::envoy_dynamic_module_type_hosted_http_handle {
        host: self.host.0,
        host_obj: std::ptr::null_mut(),
      },
      state: Rc::as_ptr(state),
      index,
    }));
    let module_filter = unsafe {
      (*slot).handle.host_obj = slot as *mut c_void;
      (self.hooks.filter_new)(self.in_module_config, tagged(&(*slot).handle))
    };
    HostedFilter {
      factory: self.clone(),
      slot: NonNull::new(slot).unwrap(),
      module_filter,
      state: state.clone(),
    }
  }
}

impl Drop for HostedFilterFactory {
  fn drop(&mut self) {
    unsafe {
      (self.hooks.config_destroy)(self.in_module_config);
      drop(Box::from_raw(self.config_slot.as_ptr()));
    }
  }
}

pub struct HostedFilter {
  factory: Arc<HostedFilterFactory>,
  slot: NonNull<FilterSlot>,
  module_filter: abi::envoy_dynamic_module_type_http_filter_module_ptr,
  // Keeps the state that the slot points at alive.
  state: Rc<RefCell<StreamState>>,
}

impl HostedFilter {
  fn handle(&self) -> *mut c_void {
    tagged(unsafe { &self.slot.as_ref().handle })
  }

  fn hooks(&self) -> &HttpFilterHooks {
    &self.factory.hooks
  }

  fn init_failed(&self) -> bool {
    self.module_filter.is_null()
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

impl StreamFilter for HostedFilter {
  fn on_request_headers(&mut self, end_stream: bool) -> HeadersStatus {
    if self.init_failed() {
      // As Envoy's HTTP filter does when the module fails to create the filter.
      let index = unsafe { self.slot.as_ref().index };
      self
        .state
        .borrow_mut()
        .request_local_reply(LocalReplyRequest {
          filter_index: index,
          status: 500,
          headers: vec![],
          body: vec![],
          details: "dynamic_module_filter_init_failed".to_string(),
        });
      return HeadersStatus::StopIteration;
    }
    headers_status(unsafe {
      (self.hooks().request_headers)(self.handle(), self.module_filter, end_stream)
    })
  }

  fn on_request_body(&mut self, end_stream: bool) -> DataStatus {
    if self.init_failed() {
      return DataStatus::StopIterationNoBuffer;
    }
    data_status(unsafe {
      (self.hooks().request_body)(self.handle(), self.module_filter, end_stream)
    })
  }

  fn on_request_trailers(&mut self) -> TrailersStatus {
    if self.init_failed() {
      return TrailersStatus::StopIteration;
    }
    trailers_status(unsafe { (self.hooks().request_trailers)(self.handle(), self.module_filter) })
  }

  fn on_response_headers(&mut self, end_stream: bool) -> HeadersStatus {
    if self.init_failed() {
      return HeadersStatus::Continue;
    }
    headers_status(unsafe {
      (self.hooks().response_headers)(self.handle(), self.module_filter, end_stream)
    })
  }

  fn on_response_body(&mut self, end_stream: bool) -> DataStatus {
    if self.init_failed() {
      return DataStatus::Continue;
    }
    data_status(unsafe {
      (self.hooks().response_body)(self.handle(), self.module_filter, end_stream)
    })
  }

  fn on_response_trailers(&mut self) -> TrailersStatus {
    if self.init_failed() {
      return TrailersStatus::Continue;
    }
    trailers_status(unsafe { (self.hooks().response_trailers)(self.handle(), self.module_filter) })
  }

  fn on_local_reply(&mut self, code: u32, details: &str, reset_imminent: bool) -> LocalReplyStatus {
    let Some(hook) = self.hooks().local_reply else {
      return LocalReplyStatus::Continue;
    };
    if self.init_failed() {
      return LocalReplyStatus::Continue;
    }
    local_reply_status(unsafe {
      hook(
        self.handle(),
        self.module_filter,
        code,
        envoy_buffer(details.as_bytes()),
        reset_imminent,
      )
    })
  }

  fn on_stream_complete(&mut self) {
    if !self.init_failed() {
      unsafe { (self.hooks().stream_complete)(self.handle(), self.module_filter) };
    }
  }
}

impl Drop for HostedFilter {
  fn drop(&mut self) {
    unsafe {
      if !self.init_failed() {
        (self.hooks().filter_destroy)(self.module_filter);
      }
      drop(Box::from_raw(self.slot.as_ptr()));
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn tagged_sets_the_low_bit() {
    let h = abi::envoy_dynamic_module_type_hosted_http_handle {
      host: std::ptr::null(),
      host_obj: std::ptr::null_mut(),
    };
    let t = tagged(&h) as usize;
    assert_eq!(t & 1, 1);
    assert_eq!(t & !1, &h as *const _ as usize);
  }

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
}
