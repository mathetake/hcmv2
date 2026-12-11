//! A hosted HTTP-filter module: a `.so` built against the v2 ABI (see `super::loader`). The Envoy
//! pointers it is handed point at HCM v2 objects, which the `envoy_dynamic_module_v2_callback_*`
//! functions in `super` read.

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

/// What a filter's Envoy pointer points at.
pub struct FilterSlot {
  pub state: *const RefCell<StreamState>,
  pub index: usize,
}

/// What a filter config's Envoy pointer points at. No config-level callbacks are defined yet.
struct ConfigSlot {
  _filter_name: String,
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
  pub fn new(settings: &FilterSettings) -> Result<Self, String> {
    let module = LoadedModule::load(
      settings.module_name,
      settings.do_not_close,
      settings.load_globally,
    )?;
    let hooks = HttpFilterHooks::resolve(&module)
      .map_err(|e| format!("HTTP filter module '{}': {e}", settings.module_name))?;
    let config_slot = Box::into_raw(Box::new(ConfigSlot {
      _filter_name: settings.filter_name.to_string(),
    }));
    let in_module_config = unsafe {
      (hooks.config_new)(
        config_slot as *mut c_void,
        envoy_buffer(settings.filter_name.as_bytes()),
        envoy_buffer(settings.filter_config),
      )
    };
    if in_module_config.is_null() {
      drop(unsafe { Box::from_raw(config_slot) });
      return Err(format!(
        "HTTP filter module '{}' failed to create the configuration of filter '{}'",
        settings.module_name, settings.filter_name
      ));
    }
    Ok(Self {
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

  pub fn module(&self) -> &LoadedModule {
    &self.module
  }

  /// Creates the module's filter for one stream. `index` is the filter's position in the chain.
  pub fn new_filter(
    self: &Arc<Self>,
    state: &Rc<RefCell<StreamState>>,
    index: usize,
  ) -> HostedFilter {
    let slot = Box::into_raw(Box::new(FilterSlot {
      state: Rc::as_ptr(state),
      index,
    }));
    let module_filter =
      unsafe { (self.hooks.filter_new)(self.in_module_config, slot as *mut c_void) };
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
    self.slot.as_ptr() as *mut c_void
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
