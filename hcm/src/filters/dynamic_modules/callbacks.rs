//! The callbacks that v2 modules import: `envoy_dynamic_module_v2_callback_*`, with the semantics
//! of `source/extensions/filters/http/dynamic_modules/abi_impl.cc` in Envoy. A module that imports
//! a callback not defined here fails to load.
//!
//! The process must make these symbols visible to the modules this filter loads: either HCM v2 is
//! linked into Envoy, or it is loaded with `load_globally: true` (see `check_callbacks_visible`).

use super::{attributes, timing, ConfigSlot, FilterSlot, LoadShedPoint, SocketOption};
use crate::config_env::{self, ConfigEvents};
use crate::downstream::SocketValue;
use crate::filter::{
  BodyKind,
  Direction,
  FilterCallbacks,
  FilterScheduler,
  HeaderKind,
  HeaderMap,
  HttpCallout,
  HttpCalloutError,
  LocalReply,
  ResponseFrame,
};
use crate::filter_state::{FilterState, LifeSpan, ModuleObject, Object};
use crate::metadata::{self, Metadata, Step};
use crate::metrics;
use crate::secret::GenericSecret;
use envoy_proxy_dynamic_modules_rust_sdk::{abi, envoy_log_error};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Any, Struct};
use prost::Message;
use std::borrow::Cow;
use std::cell::RefCell;
use std::ffi::c_void;
use std::os::raw::c_char;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

/// `envoy_dynamic_module_type_http_callout_init_result_CannotCreateRequest`.
const CANNOT_CREATE_REQUEST: u32 = 4;

pub(super) type ModuleBuffer = abi::envoy_dynamic_module_type_module_buffer;
pub(super) type EnvoyBuffer = abi::envoy_dynamic_module_type_envoy_buffer;

pub(super) const NULL_BUFFER: EnvoyBuffer = EnvoyBuffer {
  ptr: std::ptr::null(),
  length: 0,
};

/// Runs `f` with the callbacks of the hook that is running for the filter behind
/// `filter_envoy_ptr`, or returns `default` if none is.
fn with_callbacks<R>(
  filter_envoy_ptr: *mut c_void,
  default: R,
  f: impl FnOnce(&mut dyn FilterCallbacks) -> R,
) -> R {
  // SAFETY: the pointer is the `FilterSlot` that the filter gave the module; it outlives the
  // module's filter.
  match unsafe { (filter_envoy_ptr as *const FilterSlot).as_ref() } {
    Some(slot) => slot.with_callbacks(default, f),
    None => default,
  }
}

/// [`with_callbacks`] for a callback that sends a local reply or a part of the module's own
/// response, which marks that the module sent one.
fn sending(filter_envoy_ptr: *mut c_void, f: impl FnOnce(&mut dyn FilterCallbacks)) {
  // SAFETY: as in `with_callbacks`.
  if let Some(slot) = unsafe { (filter_envoy_ptr as *const FilterSlot).as_ref() } {
    slot.with_callbacks((), |cb| {
      slot.sent_local_reply.set(true);
      f(cb)
    });
  }
}

pub(super) fn header_kind(header_type: u32) -> Option<HeaderKind> {
  match header_type {
    0 => Some(HeaderKind::RequestHeaders),
    1 => Some(HeaderKind::RequestTrailers),
    2 => Some(HeaderKind::ResponseHeaders),
    3 => Some(HeaderKind::ResponseTrailers),
    _ => None,
  }
}

fn body_kind(body_type: u32) -> Option<BodyKind> {
  match body_type {
    0 => Some(BodyKind::ReceivedRequest),
    1 => Some(BodyKind::BufferedRequest),
    2 => Some(BodyKind::ReceivedResponse),
    3 => Some(BodyKind::BufferedResponse),
    _ => None,
  }
}

/// Runs `f` on the body of `body_type` to read it, or returns `default` if the running hook has
/// none.
fn read_body<R>(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
  default: R,
  f: impl FnOnce(&[u8]) -> R,
) -> R {
  let Some(kind) = body_kind(body_type) else {
    return default;
  };
  with_callbacks(filter_envoy_ptr, None, |cb| cb.body(kind).map(f)).unwrap_or(default)
}

/// Runs `f` on the body of `body_type`, or returns `default` if the running hook has none.
fn with_body<R>(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
  default: R,
  f: impl FnOnce(&mut Vec<u8>) -> R,
) -> R {
  let Some(kind) = body_kind(body_type) else {
    return default;
  };
  with_callbacks(filter_envoy_ptr, None, |cb| cb.body_mut(kind).map(f)).unwrap_or(default)
}

/// The headers of a module's header vector, their names lowercased as `LowerCaseString` does.
///
/// # Safety
/// `headers` must be null or point at `size` headers whose buffers are readable.
unsafe fn module_headers(
  headers: *const abi::envoy_dynamic_module_type_module_http_header,
  size: usize,
) -> Vec<(Vec<u8>, Vec<u8>)> {
  if headers.is_null() {
    return Vec::new();
  }
  (0 .. size)
    .map(|i| {
      let h = &*headers.add(i);
      let key = bytes(ModuleBuffer {
        ptr: h.key_ptr,
        length: h.key_length,
      });
      let value = bytes(ModuleBuffer {
        ptr: h.value_ptr,
        length: h.value_length,
      });
      (key.to_ascii_lowercase(), value.to_vec())
    })
    .collect()
}

unsafe fn header_map(
  headers: *const abi::envoy_dynamic_module_type_module_http_header,
  size: usize,
) -> HeaderMap {
  let mut map = HeaderMap::new();
  for (key, value) in module_headers(headers, size) {
    map.add(&key, &value);
  }
  map
}

/// # Safety
/// `b` must be null or point at `b.length` readable bytes.
pub(super) unsafe fn bytes<'a>(b: ModuleBuffer) -> &'a [u8] {
  if b.ptr.is_null() || b.length == 0 {
    &[]
  } else {
    std::slice::from_raw_parts(b.ptr as *const u8, b.length)
  }
}

pub(super) fn envoy_buffer(v: &[u8]) -> EnvoyBuffer {
  EnvoyBuffer {
    ptr: v.as_ptr() as *const c_char,
    length: v.len(),
  }
}

/// Writes every header of `map` to `result_headers`, if it is not null.
///
/// # Safety
/// `result_headers` is null or has room for every header of `map`.
pub(super) unsafe fn write_headers(
  map: &HeaderMap,
  result_headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
) {
  if result_headers.is_null() {
    return;
  }
  for (i, (k, v)) in map.iter().enumerate() {
    *result_headers.add(i) = abi::envoy_dynamic_module_type_envoy_http_header {
      key_ptr: k.as_ptr() as *const c_char,
      key_length: k.len(),
      value_ptr: v.as_ptr() as *const c_char,
      value_length: v.len(),
    };
  }
}

/// `getHeaderValueImpl` of Envoy's formatter and matcher callbacks: the `index`th value of `key`,
/// in any case, in `result`, and how many there are in `total_count_out`.
///
/// # Safety
/// `key` is a valid buffer, and `result` and `total_count_out` are null or writable.
pub(super) unsafe fn header_value(
  map: Option<&HeaderMap>,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
  index: usize,
  total_count_out: *mut usize,
) -> bool {
  let key = bytes(key).to_ascii_lowercase();
  let (value, count) = map.map_or((None, 0), |m| m.nth_and_count(&key, index));
  if !total_count_out.is_null() {
    *total_count_out = count;
  }
  if !result.is_null() {
    *result = value.map_or(NULL_BUFFER, envoy_buffer);
  }
  value.is_some()
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_header(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
  index: usize,
  optional_size: *mut usize,
) -> bool {
  let key = bytes(key);
  let (found, count) = with_callbacks(filter_envoy_ptr, (NULL_BUFFER, 0), |s| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers(k)) else {
      return (NULL_BUFFER, 0);
    };
    let (value, count) = if optional_size.is_null() {
      (map.get_nth(key, index), 0)
    } else {
      map.nth_and_count(key, index)
    };
    (value.map(envoy_buffer).unwrap_or(NULL_BUFFER), count)
  });
  if !result.is_null() {
    *result = found;
  }
  if !optional_size.is_null() {
    *optional_size = count;
  }
  !found.ptr.is_null()
}

/// # Safety
/// Called by a module; `result_buffer` has room for every value of `key`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_header_values(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result_buffer: *mut EnvoyBuffer,
) -> bool {
  let key = bytes(key);
  with_callbacks(filter_envoy_ptr, false, |s| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers(k)) else {
      return false;
    };
    if !result_buffer.is_null() {
      for (i, v) in map.get_all(key).into_iter().enumerate() {
        *result_buffer.add(i) = envoy_buffer(v);
      }
    }
    true
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_headers_size(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
) -> usize {
  with_callbacks(filter_envoy_ptr, 0, |s| {
    header_kind(header_type)
      .and_then(|k| s.headers(k))
      .map_or(0, |m| m.len())
  })
}

/// # Safety
/// Called by a module; `result_headers` has room for every header.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_headers(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  result_headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
) -> bool {
  with_callbacks(filter_envoy_ptr, false, |s| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers(k)) else {
      return false;
    };
    write_headers(map, result_headers);
    true
  })
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_add_header(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (bytes(key), bytes(value));
  with_callbacks(filter_envoy_ptr, false, |s| {
    let Some(kind) = header_kind(header_type) else {
      return false;
    };
    let Some(map) = s.headers_mut(kind) else {
      return false;
    };
    if value.is_empty() {
      return false;
    }
    match kind {
      HeaderKind::RequestHeaders => map.add_request_header(key, value),
      HeaderKind::ResponseHeaders => map.add_response_header(key, value),
      HeaderKind::ResponseTrailers => map.add_response_trailer(key, value),
      HeaderKind::RequestTrailers => map.add(key, value),
    }
    true
  })
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_header(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (bytes(key), bytes(value));
  with_callbacks(filter_envoy_ptr, false, |s| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers_mut(k)) else {
      return false;
    };
    if value.is_empty() {
      map.remove(key);
    } else {
      map.set(key, value);
    }
    true
  })
}

/// # Safety
/// Called by a module with valid buffers; `headers_vector` has `headers_vector_size`
/// entries.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_send_response(
  filter_envoy_ptr: *mut c_void,
  status_code: u32,
  headers_vector: *mut abi::envoy_dynamic_module_type_module_http_header,
  headers_vector_size: usize,
  body: ModuleBuffer,
  details: ModuleBuffer,
) {
  let headers = module_headers(headers_vector, headers_vector_size);
  let body = bytes(body).to_vec();
  let details = match String::from_utf8_lossy(bytes(details)) {
    d if d.is_empty() => "dynamic_module".to_string(),
    d => d.into_owned(),
  };
  sending(filter_envoy_ptr, |cb| {
    cb.send_local_reply(LocalReply {
      remove_headers: Vec::new(),
      status: status_code,
      headers,
      body,
      details,
      // As Envoy's HTTP filter does: a 200 to a gRPC request is OK, other codes are mapped.
      grpc_status: (status_code == 200).then_some(0),
    });
  });
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module, and
/// `headers_vector` null or `headers_vector_size` readable headers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_send_response_headers(
  filter_envoy_ptr: *mut c_void,
  headers_vector: *mut abi::envoy_dynamic_module_type_module_http_header,
  headers_vector_size: usize,
  end_stream: bool,
) {
  let headers = header_map(headers_vector, headers_vector_size);
  sending(filter_envoy_ptr, |cb| {
    cb.send_response(ResponseFrame::Headers(headers, end_stream, ""))
  });
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module, and `data` null or
/// readable.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_send_response_data(
  filter_envoy_ptr: *mut c_void,
  data: ModuleBuffer,
  end_stream: bool,
) {
  let data = bytes(data).to_vec();
  sending(filter_envoy_ptr, |cb| {
    cb.send_response(ResponseFrame::Data(data, end_stream))
  });
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module, and
/// `trailers_vector` null or `trailers_vector_size` readable headers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_send_response_trailers(
  filter_envoy_ptr: *mut c_void,
  trailers_vector: *mut abi::envoy_dynamic_module_type_module_http_header,
  trailers_vector_size: usize,
) {
  let trailers = header_map(trailers_vector, trailers_vector_size);
  sending(filter_envoy_ptr, |cb| {
    cb.send_response(ResponseFrame::Trailers(trailers))
  });
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_body_size(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
) -> usize {
  read_body(filter_envoy_ptr, body_type, 0, |b| b.len())
}

/// The body is one chunk, or none if it is empty, as an empty Envoy buffer has no slices.
///
/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_body_chunks_size(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
) -> usize {
  read_body(filter_envoy_ptr, body_type, 0, |b| {
    usize::from(!b.is_empty())
  })
}

/// # Safety
/// Called by a module; `result_buffer_vector` has room for every chunk.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_body_chunks(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
  result_buffer_vector: *mut EnvoyBuffer,
) -> bool {
  read_body(filter_envoy_ptr, body_type, false, |b| {
    if !b.is_empty() && !result_buffer_vector.is_null() {
      *result_buffer_vector = envoy_buffer(b);
    }
    true
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `data`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_append_body(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
  data: ModuleBuffer,
) -> bool {
  let Some(kind) = body_kind(body_type) else {
    return false;
  };
  let data = bytes(data);
  with_callbacks(filter_envoy_ptr, false, |cb| cb.append_body(kind, data))
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_drain_body(
  filter_envoy_ptr: *mut c_void,
  body_type: u32,
  number_of_bytes: usize,
) -> bool {
  with_body(filter_envoy_ptr, body_type, false, |b| {
    b.drain(.. number_of_bytes.min(b.len()));
    true
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_received_buffered_request_body(
  filter_envoy_ptr: *mut c_void,
) -> bool {
  with_callbacks(filter_envoy_ptr, false, |cb| {
    cb.received_buffered_body(Direction::Decode)
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_received_buffered_response_body(
  filter_envoy_ptr: *mut c_void,
) -> bool {
  with_callbacks(filter_envoy_ptr, false, |cb| {
    cb.received_buffered_body(Direction::Encode)
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_buffer_limit(
  filter_envoy_ptr: *mut c_void,
) -> u64 {
  with_callbacks(filter_envoy_ptr, 0, |cb| cb.buffer_limit())
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_buffer_limit(
  filter_envoy_ptr: *mut c_void,
  limit: u64,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.set_buffer_limit(limit));
}

/// The module's configuration for the stream's route, from the most specific level that sets one
/// for this filter's name, or null if none does or it is not a dynamic module configuration.
///
/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_most_specific_route_config(
  filter_envoy_ptr: *mut c_void,
) -> abi::envoy_dynamic_module_type_http_filter_per_route_config_module_ptr {
  with_callbacks(filter_envoy_ptr, std::ptr::null(), |cb| {
    cb.route_config()
      .and_then(|c| {
        c.downcast_ref::<super::ModuleRouteConfig>()
          .map(super::ModuleRouteConfig::module_ptr)
      })
      .unwrap_or(std::ptr::null())
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_scheduler_new(
  filter_envoy_ptr: *mut c_void,
) -> *mut c_void {
  with_callbacks(filter_envoy_ptr, None, |cb| cb.new_scheduler())
    .map_or(std::ptr::null_mut(), |s| {
      Box::into_raw(Box::new(s)) as *mut c_void
    })
}

/// # Safety
/// Called by a module, from any thread, with a scheduler from
/// [`envoy_dynamic_module_v2_callback_http_filter_scheduler_new`] that it has not deleted.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_scheduler_commit(
  scheduler: *mut c_void,
  event_id: u64,
) {
  if let Some(s) = (scheduler as *const FilterScheduler).as_ref() {
    s.commit(event_id);
  }
}

/// # Safety
/// Called by a module once with a scheduler from
/// [`envoy_dynamic_module_v2_callback_http_filter_scheduler_new`].
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_scheduler_delete(
  scheduler: *mut c_void,
) {
  if !scheduler.is_null() {
    drop(Box::from_raw(scheduler as *mut FilterScheduler));
  }
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_continue_decoding(
  filter_envoy_ptr: *mut c_void,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.continue_decoding());
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_continue_encoding(
  filter_envoy_ptr: *mut c_void,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.continue_encoding());
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_clear_route_cache(
  filter_envoy_ptr: *mut c_void,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.clear_route_cache());
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_clear_route_cluster_cache(
  filter_envoy_ptr: *mut c_void,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.refresh_route_cluster());
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `result`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(
  filter_envoy_ptr: *mut c_void,
  attribute_id: u32,
  result: *mut EnvoyBuffer,
) -> bool {
  let value = attributes::id(attribute_id)
    .and_then(|id| with_callbacks(filter_envoy_ptr, None, |cb| attributes::string(cb, id)));
  give(filter_envoy_ptr, value, result)
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `result`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_get_attribute_int(
  filter_envoy_ptr: *mut c_void,
  attribute_id: u32,
  result: *mut u64,
) -> bool {
  let value = attributes::id(attribute_id)
    .and_then(|id| with_callbacks(filter_envoy_ptr, None, |cb| attributes::int(cb, id)));
  put(result, value)
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `result`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_get_attribute_bool(
  filter_envoy_ptr: *mut c_void,
  attribute_id: u32,
  result: *mut bool,
) -> bool {
  let value = attributes::id(attribute_id)
    .and_then(|id| with_callbacks(filter_envoy_ptr, None, |cb| attributes::boolean(cb, id)));
  put(result, value)
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `timing_out`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_timing_info(
  filter_envoy_ptr: *mut c_void,
  timing_out: *mut abi::envoy_dynamic_module_type_timing_info_v2,
) {
  let Some(out) = timing_out.as_mut() else {
    return;
  };
  *out = with_callbacks(filter_envoy_ptr, None, |cb| {
    cb.stream_info().map(|i| timing::timing_info(&i))
  })
  .unwrap_or_else(timing::unavailable);
}

/// # Safety
/// Called by a module with a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_add_custom_flag(
  filter_envoy_ptr: *mut c_void,
  flag: ModuleBuffer,
) {
  let flag = text(flag);
  with_callbacks(filter_envoy_ptr, (), |cb| cb.add_custom_flag(&flag));
}

/// The cluster name stays valid until the route changes, as in Envoy.
///
/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `result`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_cluster_name(
  filter_envoy_ptr: *mut c_void,
  result: *mut EnvoyBuffer,
) -> bool {
  let found = with_callbacks(filter_envoy_ptr, None, |cb| {
    cb.cluster_name().map(|c| envoy_buffer(c.as_bytes()))
  });
  match (found, result.as_mut()) {
    (Some(buffer), Some(out)) => {
      *out = buffer;
      true
    },
    (_, Some(out)) => {
      *out = NULL_BUFFER;
      false
    },
    _ => false,
  }
}

/// # Safety
/// Called by a module with a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_upstream_override_host(
  filter_envoy_ptr: *mut c_void,
  host: ModuleBuffer,
  strict: bool,
) -> bool {
  let Ok(host) = std::str::from_utf8(bytes(host)) else {
    return false;
  };
  // The ABI takes only an IP address with an optional port.
  crate::stream::is_ip_authority(host)
    && with_callbacks(filter_envoy_ptr, false, |cb| {
      cb.set_upstream_override_host(host, strict)
    })
}

const METADATA_DYNAMIC: u32 = 0;
const METADATA_ROUTE: u32 = 1;
const PATH_KEY: u32 = 0;
const PATH_INDEX: u32 = 1;

/// `envoy_dynamic_module_type_module_metadata_path_component`, with its kind as a number so that
/// unknown kinds are rejected rather than undefined.
#[repr(C)]
pub struct PathComponent {
  kind: u32,
  key: ModuleBuffer,
  index: usize,
}

/// # Safety
/// `b` must be null or point at `b.length` readable bytes.
unsafe fn text<'a>(b: ModuleBuffer) -> Cow<'a, str> {
  String::from_utf8_lossy(bytes(b))
}

/// The metadata of `source` that the filter can see. Cluster and host metadata are not
/// available to HCM v2's filters.
fn metadata_of(cb: &dyn FilterCallbacks, source: u32) -> Option<&Metadata> {
  match source {
    METADATA_DYNAMIC => cb.dynamic_metadata(),
    METADATA_ROUTE => cb.route_metadata(),
    _ => None,
  }
}

/// Runs `f` on the kind of the value at `path` in namespace `ns` of the metadata of `source`.
///
/// # Safety
/// `ns` is a valid module buffer.
unsafe fn with_metadata_value<R>(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  path: &[Step],
  f: impl FnOnce(&Kind) -> Option<R>,
) -> Option<R> {
  let ns = text(ns);
  with_callbacks(filter_envoy_ptr, None, |cb| {
    f(metadata::lookup(metadata_of(cb, source)?, &ns, path)?
      .kind
      .as_ref()?)
  })
}

/// # Safety
/// `key` is a valid module buffer.
unsafe fn key_path<'a>(key: ModuleBuffer, index: Option<usize>) -> Vec<Step<'a>> {
  let mut path = vec![Step::Key(text(key))];
  path.extend(index.map(Step::Index));
  path
}

/// # Safety
/// `path` points at `path_length` components.
unsafe fn module_path<'a>(path: *const PathComponent, path_length: usize) -> Option<Vec<Step<'a>>> {
  if path.is_null() {
    return None;
  }
  std::slice::from_raw_parts(path, path_length)
    .iter()
    .map(|c| match c.kind {
      PATH_KEY => Some(Step::Key(text(c.key))),
      PATH_INDEX => Some(Step::Index(c.index)),
      _ => None,
    })
    .collect()
}

/// Writes `value` to `out` if there is one; returns whether it did.
///
/// # Safety
/// `out` is null or valid for writes.
unsafe fn put<T>(out: *mut T, value: Option<T>) -> bool {
  match (value, out.as_mut()) {
    (Some(v), Some(o)) => {
      *o = v;
      true
    },
    _ => false,
  }
}

fn number(k: &Kind) -> Option<f64> {
  match k {
    Kind::NumberValue(n) => Some(*n),
    _ => None,
  }
}

fn string(k: &Kind) -> Option<EnvoyBuffer> {
  match k {
    Kind::StringValue(s) => Some(envoy_buffer(s.as_bytes())),
    _ => None,
  }
}

fn boolean(k: &Kind) -> Option<bool> {
  match k {
    Kind::BoolValue(b) => Some(*b),
    _ => None,
  }
}

fn list_size(k: &Kind) -> Option<usize> {
  match k {
    Kind::ListValue(l) => Some(l.values.len()),
    _ => None,
  }
}

/// Runs `f` on the stream's dynamic metadata, if a hook of the filter is running.
fn with_dynamic_metadata<R>(
  filter_envoy_ptr: *mut c_void,
  default: R,
  f: impl FnOnce(&mut Metadata) -> R,
) -> R {
  with_callbacks(filter_envoy_ptr, None, |cb| {
    cb.dynamic_metadata_mut().map(f)
  })
  .unwrap_or(default)
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_number(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  value: f64,
) {
  let (ns, key) = (text(ns), text(key));
  with_dynamic_metadata(filter_envoy_ptr, (), |m| {
    metadata::set(m, &ns, &key, Kind::NumberValue(value))
  });
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  value: ModuleBuffer,
) {
  let (ns, key, value) = (text(ns), text(key), text(value));
  with_dynamic_metadata(filter_envoy_ptr, (), |m| {
    metadata::set(m, &ns, &key, Kind::StringValue(value.into_owned()))
  });
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_bool(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  value: bool,
) {
  let (ns, key) = (text(ns), text(key));
  with_dynamic_metadata(filter_envoy_ptr, (), |m| {
    metadata::set(m, &ns, &key, Kind::BoolValue(value))
  });
}

/// # Safety
/// Called by a module; `entries` points at `entries_size` pairs.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string_batch(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  entries: *const abi::envoy_dynamic_module_type_module_key_value_pair,
  entries_size: usize,
) {
  if entries_size == 0 || entries.is_null() {
    return;
  }
  let ns = text(ns);
  let entries: Vec<_> = std::slice::from_raw_parts(entries, entries_size)
    .iter()
    .map(|e| {
      let buffer = |ptr, length| ModuleBuffer { ptr, length };
      (
        text(buffer(e.key_ptr, e.key_length)),
        text(buffer(e.value_ptr, e.value_length)),
      )
    })
    .collect();
  with_dynamic_metadata(filter_envoy_ptr, (), |m| {
    for (k, v) in entries {
      metadata::set(m, &ns, &k, Kind::StringValue(v.into_owned()));
    }
  });
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_struct(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  serialized_struct: ModuleBuffer,
) {
  let Ok(s) = Struct::decode(bytes(serialized_struct)) else {
    envoy_log_error!(
      "set_dynamic_metadata_struct: failed to parse serialized google.protobuf.Struct"
    );
    return;
  };
  let ns = text(ns);
  with_dynamic_metadata(filter_envoy_ptr, (), |m| metadata::merge(m, &ns, s));
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_dynamic_typed_metadata(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  serialized_any: ModuleBuffer,
) {
  let Ok(any) = Any::decode(bytes(serialized_any)) else {
    envoy_log_error!("set_dynamic_typed_metadata: failed to parse serialized google.protobuf.Any");
    return;
  };
  let ns = text(ns);
  with_dynamic_metadata(filter_envoy_ptr, (), |m| metadata::merge_typed(m, &ns, any));
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_number(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  value: f64,
) -> bool {
  let (ns, key) = (text(ns), text(key));
  with_dynamic_metadata(filter_envoy_ptr, false, |m| {
    metadata::push(m, &ns, &key, Kind::NumberValue(value))
  })
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_string(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (ns, key, value) = (text(ns), text(key), text(value));
  with_dynamic_metadata(filter_envoy_ptr, false, |m| {
    metadata::push(m, &ns, &key, Kind::StringValue(value.into_owned()))
  })
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_bool(
  filter_envoy_ptr: *mut c_void,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  value: bool,
) -> bool {
  let (ns, key) = (text(ns), text(key));
  with_dynamic_metadata(filter_envoy_ptr, false, |m| {
    metadata::push(m, &ns, &key, Kind::BoolValue(value))
  })
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_number(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  result: *mut f64,
) -> bool {
  let path = key_path(key, None);
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, number),
  )
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_string(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
) -> bool {
  let path = key_path(key, None);
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, string),
  )
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_bool(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  result: *mut bool,
) -> bool {
  let path = key_path(key, None);
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, boolean),
  )
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_list_size(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  result: *mut usize,
) -> bool {
  let path = key_path(key, None);
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, list_size),
  )
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_list_number(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  index: usize,
  result: *mut f64,
) -> bool {
  let path = key_path(key, Some(index));
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, number),
  )
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_list_string(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  index: usize,
  result: *mut EnvoyBuffer,
) -> bool {
  let path = key_path(key, Some(index));
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, string),
  )
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_list_bool(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  key: ModuleBuffer,
  index: usize,
  result: *mut bool,
) -> bool {
  let path = key_path(key, Some(index));
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, boolean),
  )
}

/// # Safety
/// Called by a module; `path` points at `path_length` components.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_nested_string(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  path: *const PathComponent,
  path_length: usize,
  result: *mut EnvoyBuffer,
) -> bool {
  let Some(path) = module_path(path, path_length) else {
    return false;
  };
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, string),
  )
}

/// # Safety
/// Called by a module; `path` points at `path_length` components.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_nested_number(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  path: *const PathComponent,
  path_length: usize,
  result: *mut f64,
) -> bool {
  let Some(path) = module_path(path, path_length) else {
    return false;
  };
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, number),
  )
}

/// # Safety
/// Called by a module; `path` points at `path_length` components.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_nested_bool(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  path: *const PathComponent,
  path_length: usize,
  result: *mut bool,
) -> bool {
  let Some(path) = module_path(path, path_length) else {
    return false;
  };
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, boolean),
  )
}

/// # Safety
/// Called by a module; `path` points at `path_length` components.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_nested_list_size(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  path: *const PathComponent,
  path_length: usize,
  result: *mut usize,
) -> bool {
  let Some(path) = module_path(path, path_length) else {
    return false;
  };
  put(
    result,
    with_metadata_value(filter_envoy_ptr, source, ns, &path, list_size),
  )
}

/// # Safety
/// Called by a module with valid output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_typed_metadata(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  type_url: *mut EnvoyBuffer,
  value: *mut EnvoyBuffer,
) -> bool {
  let ns = text(ns);
  let found = with_callbacks(filter_envoy_ptr, None, |cb| {
    let any = metadata_of(cb, source)?
      .typed_filter_metadata
      .get(ns.as_ref())?;
    Some((
      envoy_buffer(any.type_url.as_bytes()),
      envoy_buffer(&any.value),
    ))
  });
  match (found, type_url.as_mut(), value.as_mut()) {
    (Some((t, v)), Some(type_url), Some(value)) => {
      *type_url = t;
      *value = v;
      true
    },
    _ => false,
  }
}

/// # Safety
/// Called by a module with a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_keys_count(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
) -> usize {
  let ns = text(ns);
  with_callbacks(filter_envoy_ptr, 0, |cb| {
    metadata_of(cb, source)
      .and_then(|m| m.filter_metadata.get(ns.as_ref()))
      .map_or(0, |s| s.fields.len())
  })
}

/// # Safety
/// Called by a module; `result_buffer_vector` has room for every key of the namespace.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_keys(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  ns: ModuleBuffer,
  result_buffer_vector: *mut EnvoyBuffer,
) -> bool {
  let ns = text(ns);
  with_callbacks(filter_envoy_ptr, false, |cb| {
    let Some(s) = metadata_of(cb, source).and_then(|m| m.filter_metadata.get(ns.as_ref())) else {
      return false;
    };
    if !result_buffer_vector.is_null() {
      for (i, k) in s.fields.keys().enumerate() {
        *result_buffer_vector.add(i) = envoy_buffer(k.as_bytes());
      }
    }
    true
  })
}

/// # Safety
/// Called by a module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_namespaces_count(
  filter_envoy_ptr: *mut c_void,
  source: u32,
) -> usize {
  with_callbacks(filter_envoy_ptr, 0, |cb| {
    metadata_of(cb, source).map_or(0, |m| m.filter_metadata.len())
  })
}

/// # Safety
/// Called by a module; `result_buffer_vector` has room for every namespace.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_metadata_namespaces(
  filter_envoy_ptr: *mut c_void,
  source: u32,
  result_buffer_vector: *mut EnvoyBuffer,
) -> bool {
  with_callbacks(filter_envoy_ptr, false, |cb| {
    let Some(m) = metadata_of(cb, source) else {
      return false;
    };
    if !result_buffer_vector.is_null() {
      for (i, ns) in m.filter_metadata.keys().enumerate() {
        *result_buffer_vector.add(i) = envoy_buffer(ns.as_bytes());
      }
    }
    true
  })
}

/// `absl::SimpleAtob`.
fn parse_bool(value: &[u8]) -> Option<bool> {
  let v = value.to_ascii_lowercase();
  match &v[..] {
    b"true" | b"t" | b"yes" | b"y" | b"1" => Some(true),
    b"false" | b"f" | b"no" | b"n" | b"0" => Some(false),
    _ => None,
  }
}

fn life_span(life_span: u32) -> LifeSpan {
  match life_span {
    1 => LifeSpan::Request,
    2 => LifeSpan::Connection,
    _ => LifeSpan::FilterChain,
  }
}

/// Runs `f` on the stream's filter state, if a hook of the filter is running.
fn with_filter_state<R>(
  filter_envoy_ptr: *mut c_void,
  default: R,
  f: impl FnOnce(&mut FilterState) -> R,
) -> R {
  with_callbacks(filter_envoy_ptr, None, |cb| cb.filter_state_mut().map(f)).unwrap_or(default)
}

/// Gives the module `value`, kept until the hook returns.
///
/// # Safety
/// `result` is null or valid for writes.
unsafe fn give(
  filter_envoy_ptr: *mut c_void,
  value: Option<Vec<u8>>,
  result: *mut EnvoyBuffer,
) -> bool {
  // SAFETY: the pointer is the `FilterSlot` that the filter gave the module.
  let Some(slot) = (filter_envoy_ptr as *const FilterSlot).as_ref() else {
    return false;
  };
  put(
    result,
    value.map(|v| {
      let (ptr, length) = slot.keep(v);
      EnvoyBuffer {
        ptr: ptr as *const c_char,
        length,
      }
    }),
  )
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_reset_stream(
  filter_envoy_ptr: *mut c_void,
  _reason: u32,
  _details: ModuleBuffer,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.reset_stream());
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_send_go_away_and_close(
  filter_envoy_ptr: *mut c_void,
  graceful: bool,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| {
    cb.send_go_away_and_close(graceful)
  });
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_drain_connection_upon_completion(
  filter_envoy_ptr: *mut c_void,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| {
    cb.drain_connection_upon_completion()
  });
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`, and `headers` with `headers_size` headers
/// or null.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_recreate_stream(
  filter_envoy_ptr: *mut c_void,
  headers: *mut abi::envoy_dynamic_module_type_module_http_header,
  headers_size: usize,
) -> bool {
  let response =
    (!headers.is_null() && headers_size > 0).then(|| header_map(headers, headers_size));
  with_callbacks(filter_envoy_ptr, false, |cb| cb.recreate_stream(response))
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`, `callout_id_out` null or writable, and
/// `headers` with `headers_size` headers or null.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_http_callout(
  filter_envoy_ptr: *mut c_void,
  callout_id_out: *mut u64,
  cluster_name: ModuleBuffer,
  headers: *mut abi::envoy_dynamic_module_type_module_http_header,
  headers_size: usize,
  body: ModuleBuffer,
  timeout_milliseconds: u64,
) -> u32 {
  let callout = HttpCallout {
    skip_xff: false,
    skip_internal: false,
    cluster: String::from_utf8_lossy(bytes(cluster_name)).into_owned(),
    headers: module_headers(headers, headers_size),
    body: bytes(body).to_vec(),
    timeout_ms: timeout_milliseconds,
    span: None,
    retry: None,
  };
  let result = with_callbacks(
    filter_envoy_ptr,
    Err(HttpCalloutError::CannotCreateRequest),
    |cb| cb.http_callout(callout),
  );
  match result {
    Ok(id) => {
      if !callout_id_out.is_null() {
        *callout_id_out = id;
      }
      0
    },
    Err(HttpCalloutError::MissingRequiredHeaders) => 1,
    Err(HttpCalloutError::ClusterNotFound) => 2,
    Err(HttpCalloutError::CannotCreateRequest) => CANNOT_CREATE_REQUEST,
  }
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`, `stream_id_out` null or writable, and
/// `headers` with `headers_size` headers or null.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_start_http_stream(
  filter_envoy_ptr: *mut c_void,
  stream_id_out: *mut u64,
  cluster_name: ModuleBuffer,
  headers: *mut abi::envoy_dynamic_module_type_module_http_header,
  headers_size: usize,
  body: ModuleBuffer,
  end_stream: bool,
  timeout_milliseconds: u64,
) -> u32 {
  let request = HttpCallout {
    skip_xff: false,
    skip_internal: false,
    cluster: String::from_utf8_lossy(bytes(cluster_name)).into_owned(),
    headers: module_headers(headers, headers_size),
    body: bytes(body).to_vec(),
    timeout_ms: timeout_milliseconds,
    span: None,
    retry: None,
  };
  let result = with_callbacks(
    filter_envoy_ptr,
    Err(HttpCalloutError::CannotCreateRequest),
    |cb| cb.start_http_stream(request, end_stream),
  );
  match result {
    Ok(id) => {
      if !stream_id_out.is_null() {
        *stream_id_out = id;
      }
      0
    },
    Err(HttpCalloutError::MissingRequiredHeaders) => 1,
    Err(HttpCalloutError::ClusterNotFound) => 2,
    Err(HttpCalloutError::CannotCreateRequest) => CANNOT_CREATE_REQUEST,
  }
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_reset_http_stream(
  filter_envoy_ptr: *mut c_void,
  stream_id: u64,
) {
  with_callbacks(filter_envoy_ptr, (), |cb| cb.reset_http_stream(stream_id));
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_stream_send_data(
  filter_envoy_ptr: *mut c_void,
  stream_id: u64,
  data: ModuleBuffer,
  end_stream: bool,
) -> bool {
  let data = bytes(data);
  with_callbacks(filter_envoy_ptr, false, |cb| {
    cb.http_stream_send_data(stream_id, data, end_stream)
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `trailers` with `trailers_size` headers
/// or null.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_stream_send_trailers(
  filter_envoy_ptr: *mut c_void,
  stream_id: u64,
  trailers: *mut abi::envoy_dynamic_module_type_module_http_header,
  trailers_size: usize,
) -> bool {
  let trailers = module_headers(trailers, trailers_size);
  with_callbacks(filter_envoy_ptr, false, |cb| {
    cb.http_stream_send_trailers(stream_id, trailers)
  })
}

/// The address of the try's host once its upstream connection is ready, which is the
/// connection's peer: the router's `upstreamHostsAttempted()` and `upstreamRemoteAddress()`.
fn attempted_host(cb: &dyn FilterCallbacks) -> Option<Vec<u8>> {
  let info = cb.stream_info()?;
  let host = info.upstream_host.filter(|_| info.upstream_ready)?;
  Some(host.address().as_bytes().to_vec())
}

/// The router has made an upstream request, which gives the stream its upstream info.
fn has_upstream_info(cb: &dyn FilterCallbacks) -> bool {
  cb.stream_info()
    .is_some_and(|info| info.attempt_count.is_some())
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `result`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_upstream_remote_address(
  filter_envoy_ptr: *mut c_void,
  result: *mut EnvoyBuffer,
) -> bool {
  let value = with_callbacks(filter_envoy_ptr, None, |cb| attempted_host(cb));
  give(filter_envoy_ptr, value, result)
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_upstream_hosts_attempted_size(
  filter_envoy_ptr: *mut c_void,
) -> usize {
  with_callbacks(filter_envoy_ptr, 0, |cb| {
    usize::from(attempted_host(cb).is_some())
  })
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr`, and `hosts_out` with room for the size
/// `get_upstream_hosts_attempted_size` gave.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_upstream_hosts_attempted(
  filter_envoy_ptr: *mut c_void,
  hosts_out: *mut EnvoyBuffer,
) -> bool {
  let Some((exists, host)) = with_callbacks(filter_envoy_ptr, None, |cb| {
    Some((has_upstream_info(cb), attempted_host(cb)))
  }) else {
    return false;
  };
  if let Some(host) = host {
    give(filter_envoy_ptr, Some(host), hosts_out);
  }
  exists
}

/// HCM v2 cannot learn the IDs of upstream connections, so there are none.
///
/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_upstream_connection_id(
  _filter_envoy_ptr: *mut c_void,
) -> u64 {
  0
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_upstream_connection_ids_attempted_size(
  _filter_envoy_ptr: *mut c_void,
) -> usize {
  0
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_upstream_connection_ids_attempted(
  filter_envoy_ptr: *mut c_void,
  _connection_ids_out: *mut u64,
) -> bool {
  with_callbacks(filter_envoy_ptr, false, |cb| has_upstream_info(cb))
}

/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and `result`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_downstream_direct_remote_address(
  filter_envoy_ptr: *mut c_void,
  result: *mut EnvoyBuffer,
) -> bool {
  let value = with_callbacks(filter_envoy_ptr, None, |cb| {
    Some(cb.stream_info()?.direct_remote?.to_string().into_bytes())
  });
  give(filter_envoy_ptr, value, result)
}

/// The hosts of the route's cluster at `priority`.
///
/// # Safety
/// Called by a module with a valid `filter_envoy_ptr` and counts.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_cluster_host_count(
  filter_envoy_ptr: *mut c_void,
  priority: u32,
  total_count: *mut usize,
  healthy_count: *mut usize,
  degraded_count: *mut usize,
) -> bool {
  let counts = with_callbacks(filter_envoy_ptr, None, |cb| {
    let cluster = cb.cluster_name()?.to_string();
    crate::downstream::cluster_host_count(&cluster, priority)
  });
  let Some((total, healthy, degraded)) = counts else {
    return false;
  };
  put(total_count, Some(total))
    && put(healthy_count, Some(healthy))
    && put(degraded_count, Some(degraded))
}

/// # Safety
/// `filter_envoy_ptr` must be null or a pointer this filter gave the module.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_get_worker_index(
  _filter_envoy_ptr: *mut c_void,
) -> u32 {
  crate::downstream::worker_index()
}

type MetricsResult = abi::envoy_dynamic_module_type_metrics_result;

/// Defines a metric of the filter configuration behind `config_envoy_ptr`, while Envoy creates it.
unsafe fn define_metric(
  config_envoy_ptr: *mut c_void,
  kind: metrics::Kind,
  name: ModuleBuffer,
  label_names_length: usize,
  id: *mut usize,
) -> MetricsResult {
  // SAFETY: the pointer is the `ConfigSlot` that the configuration gave the module.
  let Some(slot) = (config_envoy_ptr as *const ConfigSlot).as_ref() else {
    return MetricsResult::MetricNotFound;
  };
  match slot.metrics.define(kind, &text(name), label_names_length) {
    Ok(defined) => {
      put(id, Some(defined));
      MetricsResult::Success
    },
    Err(e) => e,
  }
}

/// Updates the metric `id` of the configuration of the filter behind `filter_envoy_ptr`.
fn update_metric(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  label_values_length: usize,
  update: metrics::Update,
) -> MetricsResult {
  // SAFETY: the pointer is the `FilterSlot` that the filter gave the module.
  match unsafe { (filter_envoy_ptr as *const FilterSlot).as_ref() } {
    Some(slot) => metrics::update(&slot.metrics, id, label_values_length, update),
    None => MetricsResult::MetricNotFound,
  }
}

/// # Safety
/// Called by a module, while Envoy creates the configuration, with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_define_counter(
  config_envoy_ptr: *mut c_void,
  name: ModuleBuffer,
  _label_names: *mut ModuleBuffer,
  label_names_length: usize,
  counter_id: *mut usize,
) -> MetricsResult {
  define_metric(
    config_envoy_ptr,
    metrics::Kind::Counter,
    name,
    label_names_length,
    counter_id,
  )
}

/// # Safety
/// Called by a module, while Envoy creates the configuration, with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_define_gauge(
  config_envoy_ptr: *mut c_void,
  name: ModuleBuffer,
  _label_names: *mut ModuleBuffer,
  label_names_length: usize,
  gauge_id: *mut usize,
) -> MetricsResult {
  define_metric(
    config_envoy_ptr,
    metrics::Kind::Gauge,
    name,
    label_names_length,
    gauge_id,
  )
}

/// # Safety
/// Called by a module, while Envoy creates the configuration, with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_define_histogram(
  config_envoy_ptr: *mut c_void,
  name: ModuleBuffer,
  _label_names: *mut ModuleBuffer,
  label_names_length: usize,
  histogram_id: *mut usize,
) -> MetricsResult {
  define_metric(
    config_envoy_ptr,
    metrics::Kind::Histogram,
    name,
    label_names_length,
    histogram_id,
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_increment_counter(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_metric(
    filter_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Increment(value),
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_increment_gauge(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_metric(
    filter_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Increase(value),
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_decrement_gauge(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_metric(
    filter_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Decrease(value),
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_set_gauge(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_metric(
    filter_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Set(value),
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_record_histogram_value(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_metric(
    filter_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Record(value),
  )
}

/// Updates the metric `id` of the configuration behind `config_envoy_ptr`.
unsafe fn update_config_metric(
  config_envoy_ptr: *mut c_void,
  id: usize,
  label_values_length: usize,
  update: metrics::Update,
) -> MetricsResult {
  // SAFETY: the pointer is the `ConfigSlot` that the configuration gave the module.
  match (config_envoy_ptr as *const ConfigSlot).as_ref() {
    Some(slot) => slot.metrics.update(id, label_values_length, update),
    None => MetricsResult::MetricNotFound,
  }
}

/// # Safety
/// Called by a module with a configuration's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_increment_counter(
  config_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_config_metric(
    config_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Increment(value),
  )
}

/// # Safety
/// Called by a module with a configuration's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_increment_gauge(
  config_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_config_metric(
    config_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Increase(value),
  )
}

/// # Safety
/// Called by a module with a configuration's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_decrement_gauge(
  config_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_config_metric(
    config_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Decrease(value),
  )
}

/// # Safety
/// Called by a module with a configuration's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_set_gauge(
  config_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_config_metric(
    config_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Set(value),
  )
}

/// # Safety
/// Called by a module with a configuration's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_record_histogram_value(
  config_envoy_ptr: *mut c_void,
  id: usize,
  _label_values: *mut ModuleBuffer,
  label_values_length: usize,
  value: u64,
) -> MetricsResult {
  update_config_metric(
    config_envoy_ptr,
    id,
    label_values_length,
    metrics::Update::Record(value),
  )
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_filter_state_bytes(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (text(key), bytes(value).to_vec());
  with_filter_state(filter_envoy_ptr, false, |s| {
    s.set(&key, Object::Bytes(value), LifeSpan::FilterChain)
  })
}

/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_filter_state_value(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
  value: ModuleBuffer,
  life_span_value: u32,
  _stream_sharing: u32,
) -> bool {
  let (key, value) = (text(key), bytes(value).to_vec());
  with_filter_state(filter_envoy_ptr, false, |s| {
    s.set(&key, Object::Bytes(value), life_span(life_span_value))
  })
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_filter_state_bytes(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
) -> bool {
  let key = text(key);
  let value = with_filter_state(filter_envoy_ptr, None, |s| s.bytes(&key));
  give(filter_envoy_ptr, value, result)
}

/// Stores the bytes as the object the `ObjectFactory` named by the key would make. The factories
/// of `envoy.string` and `envoy.hashable_string` make strings, and that of
/// `envoy.ratelimit.hits_addend` a number; Envoy's registry cannot be reached for others, so any
/// other key is accepted, with an object that serializes back to the bytes.
///
/// # Safety
/// Called by a module with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_filter_state_typed(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (text(key), bytes(value).to_vec());
  let object = match key.as_ref() {
    "envoy.string" => Object::Bytes(value),
    "envoy.hashable_string" => Object::HashableBytes(value),
    "envoy.bool" => match parse_bool(&value) {
      Some(b) => Object::Bool(b),
      None => return false,
    },
    crate::filters::global_ratelimit::HITS_ADDEND => {
      match crate::filters::global_ratelimit::parse_hits_addend(&value) {
        Some(n) => Object::Typed(n.to_string().into_bytes()),
        None => return false,
      }
    },
    _ => Object::Typed(value),
  };
  with_filter_state(filter_envoy_ptr, false, |s| {
    s.set(&key, object, LifeSpan::FilterChain)
  })
}

/// # Safety
/// Called by a module with valid buffers and output pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_filter_state_typed(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
) -> bool {
  let key = text(key);
  let value = with_filter_state(filter_envoy_ptr, None, |s| s.serialized(&key));
  give(filter_envoy_ptr, value, result)
}

/// # Safety
/// Called by a module with a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_has_filter_state(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
) -> bool {
  let key = text(key);
  with_filter_state(filter_envoy_ptr, false, |s| s.has(&key))
}

/// Takes `module_object`, and destroys it before returning false.
///
/// # Safety
/// Called by a module with a valid buffer, and a destructor for the object.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_filter_state_object(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
  module_object: *mut c_void,
  destructor: Option<unsafe extern "C" fn(*mut c_void)>,
  life_span_value: u32,
) -> bool {
  let key = text(key);
  let object = Object::Module(Arc::new(ModuleObject {
    ptr: module_object,
    destructor,
  }));
  let mut object = Some(object);
  let stored = with_filter_state(filter_envoy_ptr, false, |s| {
    s.set(
      &key,
      object.take().expect("set once"),
      life_span(life_span_value),
    )
  });
  drop(object);
  stored
}

/// # Safety
/// Called by a module with a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_filter_state_object(
  filter_envoy_ptr: *mut c_void,
  key: ModuleBuffer,
) -> *mut c_void {
  let key = text(key);
  with_filter_state(filter_envoy_ptr, std::ptr::null_mut(), |s| {
    match s.get(&key) {
      Some(Object::Module(o)) => o.ptr,
      _ => std::ptr::null_mut(),
    }
  })
}

/// Checks that the modules HCM v2 loads will bind to the callbacks of this copy of HCM v2.
pub fn check_callbacks_visible() -> Result<(), String> {
  const SYMBOL: &[u8] = b"envoy_dynamic_module_v2_callback_http_get_header\0";
  let ours = envoy_dynamic_module_v2_callback_http_get_header as *const c_void;
  // The process handle searches the binary and every object loaded with RTLD_GLOBAL, which is
  // where the dynamic linker looks for a module's imports.
  let found = unsafe { libloading::os::unix::Library::this().get::<*mut c_void>(SYMBOL) }
    .ok()
    .map(|s| *s as *const c_void);
  match found {
    Some(p) if p == ours => Ok(()),
    Some(_) => Err(
      "another copy of HCM v2 in this process defines the envoy_dynamic_module_v2_callback_* \
       functions, so the HTTP filter modules this one loads would call into it"
        .to_string(),
    ),
    None => Err(
      "the HTTP filter modules HCM v2 loads cannot see its envoy_dynamic_module_v2_callback_* \
       functions: load the HCM v2 module with load_globally: true"
        .to_string(),
    ),
  }
}

fn log_level(level: u32) -> Option<abi::envoy_dynamic_module_type_log_level> {
  use abi::envoy_dynamic_module_type_log_level::*;
  [Trace, Debug, Info, Warn, Error, Critical, Off]
    .get(level as usize)
    .copied()
}

/// The log callback. The ABI's deprecated `callback_log`, which reports no source location, is not
/// defined.
///
/// # Safety
/// `message` and `source_file` point at as many readable bytes as their lengths.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_log_v2(
  level: u32,
  message: ModuleBuffer,
  source_file: ModuleBuffer,
  source_line: u32,
) {
  if let Some(level) = log_level(level) {
    abi::envoy_dynamic_module_callback_log_v2(level, message, source_file, source_line);
  }
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_log_enabled(level: u32) -> bool {
  log_level(level).is_some_and(|l| unsafe { abi::envoy_dynamic_module_callback_log_enabled(l) })
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_get_log_level(
) -> abi::envoy_dynamic_module_type_log_level {
  match crate::envoy_callback!(
    "get_log_level",
    unsafe extern "C" fn() -> abi::envoy_dynamic_module_type_log_level
  ) {
    Some(f) => unsafe { f() },
    None => abi::envoy_dynamic_module_type_log_level::Off,
  }
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_get_concurrency() -> u32 {
  match crate::envoy_callback!("get_concurrency", unsafe extern "C" fn() -> u32) {
    Some(f) => unsafe { f() },
    None => 1,
  }
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_is_validation_mode() -> bool {
  match crate::envoy_callback!("is_validation_mode", unsafe extern "C" fn() -> bool) {
    Some(f) => unsafe { f() },
    None => false,
  }
}

/// # Safety
/// `key` points at `key.length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_runtime_bool(
  key: ModuleBuffer,
  default_value: bool,
) -> bool {
  match crate::envoy_callback!(
    "get_runtime_bool",
    unsafe extern "C" fn(ModuleBuffer, bool) -> bool
  ) {
    Some(f) => f(key, default_value),
    None => default_value,
  }
}

/// # Safety
/// `key` points at `key.length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_runtime_int(
  key: ModuleBuffer,
  default_value: u64,
) -> u64 {
  match crate::envoy_callback!(
    "get_runtime_int",
    unsafe extern "C" fn(ModuleBuffer, u64) -> u64
  ) {
    Some(f) => f(key, default_value),
    None => default_value,
  }
}

/// # Safety
/// `key` points at `key.length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_runtime_number(
  key: ModuleBuffer,
  default_value: f64,
) -> f64 {
  match crate::envoy_callback!(
    "get_runtime_number",
    unsafe extern "C" fn(ModuleBuffer, f64) -> f64
  ) {
    Some(f) => f(key, default_value),
    None => default_value,
  }
}

/// # Safety
/// `key` points at `key.length` readable bytes, and `result` is null or writable.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_runtime_string(
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
) -> bool {
  type F = unsafe extern "C" fn(ModuleBuffer, *mut EnvoyBuffer) -> bool;
  crate::envoy_callback!("get_runtime_string", F).is_some_and(|f| f(key, result))
}

/// # Safety
/// `key` points at `key.length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_register_function(
  key: ModuleBuffer,
  function_ptr: *mut c_void,
) -> bool {
  type F = unsafe extern "C" fn(ModuleBuffer, *mut c_void) -> bool;
  crate::envoy_callback!("register_function", F).is_some_and(|f| f(key, function_ptr))
}

/// # Safety
/// `key` points at `key.length` readable bytes, and `function_ptr_out` is null or writable.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_function(
  key: ModuleBuffer,
  function_ptr_out: *mut *mut c_void,
) -> bool {
  type F = unsafe extern "C" fn(ModuleBuffer, *mut *mut c_void) -> bool;
  crate::envoy_callback!("get_function", F).is_some_and(|f| f(key, function_ptr_out))
}

/// # Safety
/// `key` points at `key.length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_register_shared_data(
  key: ModuleBuffer,
  data_ptr: *mut c_void,
) -> bool {
  type F = unsafe extern "C" fn(ModuleBuffer, *mut c_void) -> bool;
  crate::envoy_callback!("register_shared_data", F).is_some_and(|f| f(key, data_ptr))
}

/// # Safety
/// `key` points at `key.length` readable bytes, and `data_ptr_out` is null or writable.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_get_shared_data(
  key: ModuleBuffer,
  data_ptr_out: *mut *mut c_void,
) -> bool {
  type F = unsafe extern "C" fn(ModuleBuffer, *mut *mut c_void) -> bool;
  crate::envoy_callback!("get_shared_data", F).is_some_and(|f| f(key, data_ptr_out))
}

// A span is known to a module by a pointer, which here is the ID that Envoy knows it by: the
// stream's span, which the stream finishes, or a child span the module started and is to finish.
// A null pointer is no span, as in Envoy when the stream is not traced, and what a module does
// to a span that is finished does nothing.

thread_local! {
  /// What the last span callback that returns text returned, which a module reads until the next
  /// one on the thread.
  static SPAN_TEXT: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// The span behind a module's pointer, if it is of one. It is not finished when dropped.
fn span_of(span: *mut c_void) -> Option<std::mem::ManuallyDrop<crate::tracing::Span>> {
  (!span.is_null()).then(|| crate::tracing::Span::borrowed(span as u64))
}

/// Keeps `text` for the module and points `result` at it, unless there is none.
fn span_text(text: Option<String>, result: *mut EnvoyBuffer) -> bool {
  // SAFETY: the module passes a valid output pointer or null.
  let Some(out) = (unsafe { result.as_mut() }) else {
    return false;
  };
  SPAN_TEXT.with(|kept| {
    let mut kept = kept.borrow_mut();
    *kept = text.unwrap_or_default();
    *out = if kept.is_empty() {
      NULL_BUFFER
    } else {
      envoy_buffer(kept.as_bytes())
    };
    !kept.is_empty()
  })
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_get_active_span(
  filter_envoy_ptr: *mut c_void,
) -> *mut c_void {
  let id = with_callbacks(filter_envoy_ptr, 0, |cb| {
    cb.active_span().map_or(0, crate::tracing::Span::id)
  });
  id as *mut c_void
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_set_tag(
  span: *mut c_void,
  key: ModuleBuffer,
  value: ModuleBuffer,
) {
  if let Some(span) = span_of(span) {
    span.tag(&String::from_utf8_lossy(bytes(key)), bytes(value));
  }
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_set_tag_batch(
  span: *mut c_void,
  tags: *const abi::envoy_dynamic_module_type_module_key_value_pair,
  tags_size: usize,
) {
  let Some(span) = span_of(span).filter(|_| !tags.is_null()) else {
    return;
  };
  // SAFETY: the module passes `tags_size` valid pairs.
  for tag in unsafe { std::slice::from_raw_parts(tags, tags_size) } {
    let pair = |ptr: *const c_char, length: usize| {
      bytes(ModuleBuffer {
        ptr: ptr as _,
        length,
      })
    };
    span.tag(
      &String::from_utf8_lossy(pair(tag.key_ptr as _, tag.key_length)),
      pair(tag.value_ptr as _, tag.value_length),
    );
  }
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_set_operation(
  span: *mut c_void,
  operation: ModuleBuffer,
) {
  if let Some(span) = span_of(span) {
    span.set_operation(bytes(operation));
  }
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_log(
  filter_envoy_ptr: *mut c_void,
  span: *mut c_void,
  event: ModuleBuffer,
) {
  // Envoy logs with the time of the filter's dispatcher, and not at all without the filter.
  if let Some(span) = span_of(span).filter(|_| !filter_envoy_ptr.is_null()) {
    span.log(0, &String::from_utf8_lossy(bytes(event)));
  }
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_span_set_sampled(
  span: *mut c_void,
  sampled: bool,
) {
  if let Some(span) = span_of(span) {
    span.set_sampled(sampled);
  }
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_span_disable_local_decision(
  span: *mut c_void,
) {
  if let Some(span) = span_of(span) {
    span.disable_local_decision();
  }
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_get_baggage(
  span: *mut c_void,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
) -> bool {
  let Some(span) = span_of(span) else {
    return false;
  };
  span_text(span.baggage(&String::from_utf8_lossy(bytes(key))), result)
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_set_baggage(
  span: *mut c_void,
  key: ModuleBuffer,
  value: ModuleBuffer,
) {
  if let Some(span) = span_of(span) {
    span.set_baggage(
      &String::from_utf8_lossy(bytes(key)),
      &String::from_utf8_lossy(bytes(value)),
    );
  }
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_get_trace_id(
  span: *mut c_void,
  result: *mut EnvoyBuffer,
) -> bool {
  let Some(span) = span_of(span) else {
    return false;
  };
  span_text(span.trace_id(), result)
}

/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_get_span_id(
  span: *mut c_void,
  result: *mut EnvoyBuffer,
) -> bool {
  let Some(span) = span_of(span) else {
    return false;
  };
  span_text(span.span_id(), result)
}

/// `exportedSpan`: whether the span is reported.
#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_span_is_sampled(span: *mut c_void) -> bool {
  span_of(span).is_some_and(|span| span.is_exported())
}

/// A child span with the egress tracing configuration, which the module is to finish.
///
/// # Safety
/// Called by a module with a span it was given and valid buffers and output pointers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_span_spawn_child(
  filter_envoy_ptr: *mut c_void,
  span: *mut c_void,
  operation_name: ModuleBuffer,
) -> *mut c_void {
  let Some(span) = span_of(span).filter(|_| !filter_envoy_ptr.is_null()) else {
    return std::ptr::null_mut();
  };
  let kind = crate::tracing::SpanKind {
    egress: true,
    spawn_upstream_span: false,
  };
  let name = String::from_utf8_lossy(bytes(operation_name));
  let child = span.spawn_child(kind, &name, 0);
  child.map_or(0, crate::tracing::Span::into_id) as *mut c_void
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_child_span_finish(span: *mut c_void) {
  if !span.is_null() {
    crate::tracing::Span::of(span as u64).finish();
  }
}

thread_local! {
  /// The value of each secret that a module last read on this thread, which stays where it is
  /// until the module reads the secret again here after Envoy changed it: as the string of
  /// Envoy's thread local secret, which stays until an update replaces it.
  static SECRET_VALUES: RefCell<Vec<(Weak<GenericSecret>, Arc<crate::secret::Value>)>> =
    const { RefCell::new(Vec::new()) };
}

/// Gives the module the value of `secret`, which is empty until Envoy has the secret.
fn secret_value(secret: &Arc<GenericSecret>, result: *mut EnvoyBuffer) -> bool {
  // SAFETY: the module passes a valid output pointer or null.
  let Some(out) = (unsafe { result.as_mut() }) else {
    return false;
  };
  let value = secret.get();
  *out = envoy_buffer(&value.secret);
  SECRET_VALUES.with(|kept| {
    let mut kept = kept.borrow_mut();
    match kept
      .iter_mut()
      .find(|(of, _)| std::ptr::eq(of.as_ptr(), Arc::as_ptr(secret)))
    {
      Some((_, last)) => *last = value,
      None => {
        // The secrets of the configurations that went are forgotten as new ones come.
        kept.retain(|(of, _)| of.strong_count() > 0);
        kept.push((Arc::downgrade(secret), value));
      },
    }
  });
  true
}

/// `subscribeGenericSecret`: subscribes to the generic secret `name`, which is a static secret of
/// the bootstrap without `sds_config_source`, and else one that comes from the `ConfigSource` that
/// it is the JSON of. The ID is 0 when Envoy cannot subscribe, and after the module's
/// configuration is created.
///
/// # Safety
/// Called by a module with a configuration's Envoy pointer and valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_generic_secret_subscribe(
  config_envoy_ptr: *mut c_void,
  name: ModuleBuffer,
  sds_config_source: ModuleBuffer,
) -> usize {
  use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig;
  // SAFETY: the pointer is the `ConfigSlot` that the configuration gave the module.
  let Some(slot) = (config_envoy_ptr as *const ConfigSlot).as_ref() else {
    return 0;
  };
  let name = text(name);
  if slot.secrets_frozen.load(Ordering::Acquire) || name.is_empty() {
    return 0;
  }
  let source = bytes(sds_config_source);
  let sds_config = match source.is_empty() {
    true => None,
    false => match super::config_source::from_json(source) {
      Some(source) => Some(source),
      None => return 0,
    },
  };
  let config = crate::with(|c: &mut SdsSecretConfig| {
    c.name = name.into_owned();
    c.sds_config = sds_config;
  });
  let Some(secret) = crate::secret::subscribe(&config) else {
    return 0;
  };
  let mut secrets = slot.secrets.lock().unwrap_or_else(|e| e.into_inner());
  secrets.push(secret);
  secrets.len()
}

/// The value of the secret `id` of a configuration, which is empty until Envoy has the secret.
///
/// # Safety
/// Called by a module with a configuration's Envoy pointer and a valid output pointer or null.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_get_generic_secret(
  config_envoy_ptr: *mut c_void,
  id: usize,
  result: *mut EnvoyBuffer,
) -> bool {
  // SAFETY: the pointer is the `ConfigSlot` that the configuration gave the module.
  let Some(slot) = (config_envoy_ptr as *const ConfigSlot).as_ref() else {
    return false;
  };
  let secrets = slot.secrets.lock().unwrap_or_else(|e| e.into_inner());
  let Some(secret) = secrets.get(id.wrapping_sub(1)).cloned() else {
    return false;
  };
  drop(secrets);
  secret_value(&secret, result)
}

/// The value of the secret `id` of the filter's configuration, which is empty until Envoy has the
/// secret.
///
/// # Safety
/// Called by a module with a filter's Envoy pointer and a valid output pointer or null.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_get_generic_secret(
  filter_envoy_ptr: *mut c_void,
  id: usize,
  result: *mut EnvoyBuffer,
) -> bool {
  // SAFETY: the pointer is the `FilterSlot` that the filter gave the module.
  let Some(slot) = (filter_envoy_ptr as *const FilterSlot).as_ref() else {
    return false;
  };
  let secrets = slot.secrets.as_ref();
  match secrets.and_then(|s| s.get(id.wrapping_sub(1))) {
    Some(secret) => secret_value(secret, result),
    None => false,
  }
}

// A configuration has no upstream connections of its own, which belong to downstream connections,
// so its callouts and HTTP streams cannot start, and it has no streams to drive.

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_http_callout(
  _config_envoy_ptr: *mut c_void,
  _callout_id_out: *mut u64,
  _cluster_name: ModuleBuffer,
  _headers: *mut abi::envoy_dynamic_module_type_module_http_header,
  _headers_size: usize,
  _body: ModuleBuffer,
  _timeout_milliseconds: u64,
) -> u32 {
  CANNOT_CREATE_REQUEST
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_start_http_stream(
  _config_envoy_ptr: *mut c_void,
  _stream_id_out: *mut u64,
  _cluster_name: ModuleBuffer,
  _headers: *mut abi::envoy_dynamic_module_type_module_http_header,
  _headers_size: usize,
  _body: ModuleBuffer,
  _end_stream: bool,
  _timeout_milliseconds: u64,
) -> u32 {
  CANNOT_CREATE_REQUEST
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_reset_http_stream(
  _config_envoy_ptr: *mut c_void,
  _stream_id: u64,
) {
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_stream_send_data(
  _config_envoy_ptr: *mut c_void,
  _stream_id: u64,
  _data: ModuleBuffer,
  _end_stream: bool,
) -> bool {
  false
}

#[no_mangle]
pub extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_stream_send_trailers(
  _config_envoy_ptr: *mut c_void,
  _stream_id: u64,
  _trailers: *mut abi::envoy_dynamic_module_type_module_http_header,
  _trailers_size: usize,
) -> bool {
  false
}

/// A module's handle on its configuration's events.
struct ConfigScheduler {
  events: Option<Arc<ConfigEvents>>,
  target: Arc<config_env::Target>,
}

/// # Safety
/// Called by a module with a configuration's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_scheduler_new(
  config_envoy_ptr: *mut c_void,
) -> *mut c_void {
  // SAFETY: the pointer is the `ConfigSlot` that the configuration gave the module.
  let Some(slot) = (config_envoy_ptr as *const ConfigSlot).as_ref() else {
    return std::ptr::null_mut();
  };
  Box::into_raw(Box::new(ConfigScheduler {
    events: slot.events.clone(),
    target: slot.target.clone(),
  })) as *mut c_void
}

/// # Safety
/// Called by a module with a scheduler from `scheduler_new`, which it does not use again.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_scheduler_delete(
  scheduler: *mut c_void,
) {
  if !scheduler.is_null() {
    drop(Box::from_raw(scheduler as *mut ConfigScheduler));
  }
}

/// Runs the configuration's `config_scheduled` hook with `event_id` on the main thread, if the
/// configuration still exists then.
///
/// # Safety
/// Called by a module, on any thread, with a scheduler from `scheduler_new`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_scheduler_commit(
  scheduler: *mut c_void,
  event_id: u64,
) {
  if let Some(s) = (scheduler as *const ConfigScheduler).as_ref() {
    if let Some(events) = &s.events {
      events.commit(s.target.clone(), event_id);
    }
  }
}

/// The load shed point `name` of the overload manager, which modules can get only while Envoy
/// creates the configuration.
///
/// # Safety
/// Called by a module with a configuration's Envoy pointer and a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_config_get_load_shed_point(
  config_envoy_ptr: *mut c_void,
  name: ModuleBuffer,
) -> *mut c_void {
  // SAFETY: the pointer is the `ConfigSlot` that the configuration gave the module.
  let Some(slot) = (config_envoy_ptr as *const ConfigSlot).as_ref() else {
    return std::ptr::null_mut();
  };
  let Some(point) = config_env::load_shed_point(&text(name)) else {
    return std::ptr::null_mut();
  };
  let point = Box::new(point);
  let ptr = &*point as *const LoadShedPoint as *mut c_void;
  slot
    .load_shed_points
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .push(point);
  ptr
}

/// # Safety
/// Called by a module, on any thread, with null or a load shed point from `get_load_shed_point`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_load_shed_point_should_shed_load(
  load_shed_point: *mut c_void,
) -> bool {
  (load_shed_point as *const LoadShedPoint)
    .as_ref()
    .is_some_and(|p| p.should_shed_load())
}

const SOCKET_UPSTREAM: u32 = 0;

fn socket_state(state: u32) -> Option<abi::envoy_dynamic_module_type_socket_option_state> {
  use abi::envoy_dynamic_module_type_socket_option_state::*;
  [Prebind, Bound, Listening].get(state as usize).copied()
}

/// Sets a socket option, which applies to the connection's upstream connections from now on. HCM
/// v2 cannot set options of the downstream socket.
///
/// # Safety
/// `filter_envoy_ptr` is a filter's Envoy pointer.
unsafe fn set_socket_option(
  filter_envoy_ptr: *mut c_void,
  level: i64,
  name: i64,
  state: u32,
  direction: u32,
  value: SocketValue,
) -> bool {
  // SAFETY: the pointer is the `FilterSlot` that the filter gave the module.
  let Some(slot) = (filter_envoy_ptr as *const FilterSlot).as_ref() else {
    return false;
  };
  let int = |v: i64| i32::try_from(v).is_ok();
  let value_fits = match value {
    SocketValue::Int(v) => int(v),
    SocketValue::Bytes(_) => true,
  };
  let Some(socket_state) = socket_state(state) else {
    return false;
  };
  if !int(level) || !int(name) || !value_fits || direction != SOCKET_UPSTREAM {
    return false;
  }
  let added = crate::downstream::with_connection(|c| {
    c.add_upstream_socket_option(level, name, socket_state, &value)
  });
  if added.is_none() {
    return false;
  }
  slot.socket_options.borrow_mut().push(SocketOption {
    level,
    name,
    state,
    direction,
    value,
  });
  true
}

/// Runs `f` on the newest value set for the socket option.
///
/// # Safety
/// `filter_envoy_ptr` is a filter's Envoy pointer.
unsafe fn with_socket_option<R>(
  filter_envoy_ptr: *mut c_void,
  (level, name, state, direction): (i64, i64, u32, u32),
  f: impl Fn(&SocketValue) -> Option<R>,
) -> Option<R> {
  // SAFETY: the pointer is the `FilterSlot` that the filter gave the module.
  let slot = (filter_envoy_ptr as *const FilterSlot).as_ref()?;
  let options = slot.socket_options.borrow();
  options
    .iter()
    .rev()
    .filter(|o| o.level == level && o.name == name && o.state == state && o.direction == direction)
    .find_map(|o| f(&o.value))
}

/// # Safety
/// Called by a module with a filter's Envoy pointer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_socket_option_int(
  filter_envoy_ptr: *mut c_void,
  level: i64,
  name: i64,
  state: u32,
  direction: u32,
  value: i64,
) -> bool {
  set_socket_option(
    filter_envoy_ptr,
    level,
    name,
    state,
    direction,
    SocketValue::Int(value),
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer and a valid buffer.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_socket_option_bytes(
  filter_envoy_ptr: *mut c_void,
  level: i64,
  name: i64,
  state: u32,
  direction: u32,
  value: ModuleBuffer,
) -> bool {
  if value.ptr.is_null() {
    return false;
  }
  set_socket_option(
    filter_envoy_ptr,
    level,
    name,
    state,
    direction,
    SocketValue::Bytes(bytes(value).to_vec()),
  )
}

/// # Safety
/// Called by a module with a filter's Envoy pointer and a writable `value_out`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_socket_option_int(
  filter_envoy_ptr: *mut c_void,
  level: i64,
  name: i64,
  state: u32,
  direction: u32,
  value_out: *mut i64,
) -> bool {
  let found = with_socket_option(
    filter_envoy_ptr,
    (level, name, state, direction),
    |v| match v {
      SocketValue::Int(v) => Some(*v),
      SocketValue::Bytes(_) => None,
    },
  );
  put(value_out, found)
}

/// The value is valid until the filter is destroyed.
///
/// # Safety
/// Called by a module with a filter's Envoy pointer and a writable `value_out`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_socket_option_bytes(
  filter_envoy_ptr: *mut c_void,
  level: i64,
  name: i64,
  state: u32,
  direction: u32,
  value_out: *mut EnvoyBuffer,
) -> bool {
  let found = with_socket_option(
    filter_envoy_ptr,
    (level, name, state, direction),
    |v| match v {
      // The option's bytes stay where they are until the filter is destroyed.
      SocketValue::Bytes(b) => Some(EnvoyBuffer {
        ptr: b.as_ptr() as *const c_char,
        length: b.len(),
      }),
      SocketValue::Int(_) => None,
    },
  );
  put(value_out, found)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filter::HeaderMap;

  #[derive(Default)]
  struct TestCallbacks {
    request_headers: HeaderMap,
    replies: Vec<LocalReply>,
    continues: Vec<&'static str>,
    state: crate::stream::StreamState,
    route_config: Option<crate::router::RouteConfig>,
    route_metadata: Option<Metadata>,
    cluster: Option<String>,
    span: Option<crate::tracing::Span>,
  }

  impl FilterCallbacks for TestCallbacks {
    fn active_span(&self) -> Option<&crate::tracing::Span> {
      self.span.as_ref()
    }

    fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
      (kind == HeaderKind::RequestHeaders).then_some(&self.request_headers)
    }

    fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
      (kind == HeaderKind::RequestHeaders).then_some(&mut self.request_headers)
    }

    fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>> {
      self.state.body_mut(kind)
    }

    fn body(&self, kind: BodyKind) -> Option<&[u8]> {
      self.state.body(kind)
    }

    fn append_body(&mut self, kind: BodyKind, data: &[u8]) -> bool {
      self.state.append_body(kind, data)
    }

    fn received_buffered_body(&self, direction: Direction) -> bool {
      self.state.received_buffered_body(direction)
    }

    fn buffer_limit(&self) -> u64 {
      self.state.buffer_limit
    }

    fn set_buffer_limit(&mut self, limit: u64) {
      self.state.buffer_limit = limit;
    }

    fn new_scheduler(&mut self) -> Option<FilterScheduler> {
      Some(FilterScheduler::new(
        self.state.events.clone(),
        self.state.stream_id,
        0,
      ))
    }

    fn route_config(&mut self) -> Option<crate::router::RouteConfig> {
      self.route_config.clone()
    }

    fn dynamic_metadata(&self) -> Option<&Metadata> {
      Some(&self.state.info.dynamic_metadata)
    }

    fn dynamic_metadata_mut(&mut self) -> Option<&mut Metadata> {
      Some(&mut self.state.info.dynamic_metadata)
    }

    fn route_metadata(&self) -> Option<&Metadata> {
      self.route_metadata.as_ref()
    }

    fn stream_info(&self) -> Option<crate::filter::StreamInfo<'_>> {
      Some(self.state.route_info())
    }

    fn filter_state(&self) -> Option<&FilterState> {
      Some(&self.state.info.filter_state)
    }

    fn filter_state_mut(&mut self) -> Option<&mut FilterState> {
      Some(&mut self.state.info.filter_state)
    }

    fn set_upstream_override_host(&mut self, host: &str, strict: bool) -> bool {
      self.state.set_upstream_override_host(host, strict);
      true
    }

    fn add_custom_flag(&mut self, flag: &str) {
      self.state.info.add_custom_flag(flag);
    }

    fn send_local_reply(&mut self, reply: LocalReply) {
      self.replies.push(reply);
    }

    fn send_response(&mut self, frame: ResponseFrame) {
      self.state.send_response(frame);
    }

    fn reset_stream(&mut self) {
      self.state.reset_stream();
    }

    fn send_go_away_and_close(&mut self, graceful: bool) {
      self.state.send_go_away(graceful);
    }

    fn drain_connection_upon_completion(&mut self) {
      self.state.info.should_drain = true;
    }

    fn recreate_stream(&mut self, response: Option<HeaderMap>) -> bool {
      self.state.recreate_stream(response)
    }

    fn http_callout(
      &mut self,
      callout: crate::filter::HttpCallout,
    ) -> Result<u64, HttpCalloutError> {
      self.state.http_callout(0, callout)
    }

    fn start_http_stream(
      &mut self,
      request: crate::filter::HttpCallout,
      end_stream: bool,
    ) -> Result<u64, HttpCalloutError> {
      self.state.start_http_stream(0, request, end_stream)
    }

    fn http_stream_send_data(&mut self, stream_id: u64, data: &[u8], end_stream: bool) -> bool {
      self
        .state
        .http_stream_send_data(0, stream_id, data, end_stream)
    }

    fn http_stream_send_trailers(
      &mut self,
      stream_id: u64,
      trailers: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> bool {
      self.state.http_stream_send_trailers(0, stream_id, trailers)
    }

    fn reset_http_stream(&mut self, stream_id: u64) {
      self.state.reset_http_stream(0, stream_id);
    }

    fn cluster_name(&mut self) -> Option<&str> {
      self.cluster.as_deref()
    }

    fn continue_decoding(&mut self) {
      self.continues.push("decode");
    }

    fn continue_encoding(&mut self) {
      self.continues.push("encode");
    }
  }

  struct Fixture {
    slot: Box<FilterSlot>,
    cb: TestCallbacks,
  }

  impl Fixture {
    fn new() -> Self {
      let mut cb = TestCallbacks::default();
      cb.request_headers.add(b":path", b"/");
      cb.request_headers.add(b"x-a", b"1");
      cb.request_headers.add(b"x-a", b"2");
      Self {
        slot: Box::default(),
        cb,
      }
    }

    fn obj(&self) -> *mut c_void {
      &*self.slot as *const FilterSlot as *mut c_void
    }

    /// Runs `f` as if inside one of the filter's hooks.
    fn hook<R>(&mut self, f: impl FnOnce(*mut c_void) -> R) -> R {
      let obj = self.obj();
      self.slot.bind(&mut self.cb, || f(obj))
    }
  }

  fn buf(s: &[u8]) -> ModuleBuffer {
    ModuleBuffer {
      ptr: s.as_ptr() as *const c_char,
      length: s.len(),
    }
  }

  unsafe fn to_vec(b: EnvoyBuffer) -> Vec<u8> {
    std::slice::from_raw_parts(b.ptr as *const u8, b.length).to_vec()
  }

  fn body_of(obj: *mut c_void, body_type: u32) -> Option<Vec<u8>> {
    unsafe {
      let n = envoy_dynamic_module_v2_callback_http_get_body_chunks_size(obj, body_type);
      let mut chunks = vec![NULL_BUFFER; n];
      if !envoy_dynamic_module_v2_callback_http_get_body_chunks(obj, body_type, chunks.as_mut_ptr())
      {
        return None;
      }
      let body: Vec<u8> = chunks.into_iter().flat_map(|c| to_vec(c)).collect();
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_body_size(obj, body_type),
        body.len()
      );
      Some(body)
    }
  }

  #[test]
  fn body_callbacks_reach_the_received_and_buffered_bodies() {
    let mut f = Fixture::new();
    f.cb.state.hook_direction = Some(Direction::Decode);
    f.cb.state.current_body = Some(b"chunk".to_vec().into());
    f.cb.state.buffered_body = Some(b"held".to_vec().into());
    f.hook(|obj| unsafe {
      assert_eq!(body_of(obj, 0).as_deref(), Some(&b"chunk"[..]));
      assert_eq!(body_of(obj, 1).as_deref(), Some(&b"held"[..]));
      assert_eq!(body_of(obj, 2), None, "not in a response hook");
      assert_eq!(body_of(obj, 3), None);
      assert_eq!(body_of(obj, 4), None, "no such body type");
      assert!(envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        0,
        buf(b"+")
      ));
      assert!(envoy_dynamic_module_v2_callback_http_drain_body(obj, 0, 2));
      assert!(envoy_dynamic_module_v2_callback_http_drain_body(
        obj, 1, 100
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_drain_body(obj, 2, 1));
      assert!(!envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        2,
        buf(b"x")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        9,
        buf(b"x")
      ));
      assert_eq!(
        body_of(obj, 1).as_deref(),
        Some(&b""[..]),
        "an empty body has no chunks"
      );
      assert!(!envoy_dynamic_module_v2_callback_http_received_buffered_request_body(obj));
      assert!(!envoy_dynamic_module_v2_callback_http_received_buffered_response_body(obj));
    });
    assert_eq!(f.cb.state.current_body.as_deref(), Some(&b"unk+"[..]));
    assert_eq!(f.cb.state.buffered_body.as_deref(), Some(&b""[..]));
  }

  #[test]
  fn a_buffered_body_is_started_only_where_the_hook_may() {
    let mut f = Fixture::new();
    f.cb.state.hook_direction = Some(Direction::Encode);
    f.hook(|obj| unsafe {
      assert!(!envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        3,
        buf(b"x")
      ));
    });
    f.cb.state.can_buffer = true;
    f.cb.state.in_local_reply_hook = true;
    f.hook(|obj| unsafe {
      assert!(!envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        3,
        buf(b"x")
      ));
    });
    f.cb.state.in_local_reply_hook = false;
    f.hook(|obj| unsafe {
      assert!(envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        3,
        buf(b"x")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        1,
        buf(b"x")
      ));
      assert_eq!(body_of(obj, 3).as_deref(), Some(&b"x"[..]));
    });
  }

  #[test]
  fn a_released_buffer_is_both_bodies() {
    let mut f = Fixture::new();
    f.cb.state.hook_direction = Some(Direction::Encode);
    f.cb.state.current_body = Some(b"all".to_vec().into());
    f.cb.state.received_buffered = true;
    f.hook(|obj| unsafe {
      assert!(envoy_dynamic_module_v2_callback_http_received_buffered_response_body(obj));
      assert!(!envoy_dynamic_module_v2_callback_http_received_buffered_request_body(obj));
      assert_eq!(body_of(obj, 3).as_deref(), Some(&b"all"[..]));
    });
  }

  #[test]
  fn body_callbacks_outside_a_hook_do_nothing() {
    let f = Fixture::new();
    let obj = f.obj();
    unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_body_size(obj, 0),
        0
      );
      assert!(!envoy_dynamic_module_v2_callback_http_append_body(
        obj,
        1,
        buf(b"x")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_received_buffered_request_body(obj));
      assert!(!envoy_dynamic_module_v2_callback_http_get_body_chunks(
        std::ptr::null_mut(),
        0,
        std::ptr::null_mut()
      ));
    }
  }

  #[test]
  fn a_scheduler_commits_events_for_its_filter() {
    let events = std::sync::Arc::new(crate::scheduler::FilterEvents::default());
    let mut f = Fixture::new();
    f.cb.state.events = std::sync::Arc::downgrade(&events);
    f.cb.state.stream_id = 5;
    let scheduler = f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_filter_scheduler_new(obj) as usize
    });
    assert_ne!(scheduler, 0);
    std::thread::spawn(move || unsafe {
      let s = scheduler as *mut c_void;
      envoy_dynamic_module_v2_callback_http_filter_scheduler_commit(s, 9);
      envoy_dynamic_module_v2_callback_http_filter_scheduler_delete(s);
    })
    .join()
    .unwrap();
    assert_eq!(events.take()[..], [(5, 0, 9)]);
    let obj = f.obj();
    unsafe {
      assert!(envoy_dynamic_module_v2_callback_http_filter_scheduler_new(obj).is_null());
      envoy_dynamic_module_v2_callback_http_filter_scheduler_commit(std::ptr::null_mut(), 1);
      envoy_dynamic_module_v2_callback_http_filter_scheduler_delete(std::ptr::null_mut());
    }
  }

  static DESTROYED: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

  unsafe extern "C" fn record_destroy(ptr: *const c_void) {
    DESTROYED.lock().unwrap().push(ptr as usize);
  }

  #[test]
  fn the_route_config_is_the_module_s_own_pointer() {
    let get = |f: &mut Fixture| {
      f.hook(|obj| unsafe { envoy_dynamic_module_v2_callback_get_most_specific_route_config(obj) })
        as usize
    };
    let mut f = Fixture::new();
    assert_eq!(get(&mut f), 0);
    f.cb.route_config = Some(std::sync::Arc::new("not a module config".to_string()));
    assert_eq!(get(&mut f), 0);
    f.cb.route_config = Some(std::sync::Arc::new(
      super::super::ModuleRouteConfig::for_tests(0x1234 as *const c_void, record_destroy),
    ));
    assert_eq!(get(&mut f), 0x1234);
    let obj = f.obj();
    assert!(
      unsafe { envoy_dynamic_module_v2_callback_get_most_specific_route_config(obj) }.is_null()
    );
    assert!(!DESTROYED.lock().unwrap().contains(&0x1234));
    f.cb.route_config = None;
    assert!(DESTROYED.lock().unwrap().contains(&0x1234));
  }

  #[test]
  fn the_buffer_limit_is_read_and_set_in_a_hook() {
    let mut f = Fixture::new();
    f.cb.state.buffer_limit = 1024;
    f.hook(|obj| unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_buffer_limit(obj),
        1024
      );
      envoy_dynamic_module_v2_callback_http_set_buffer_limit(obj, 7);
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_buffer_limit(obj),
        7
      );
    });
    assert_eq!(f.cb.state.buffer_limit, 7);
    let obj = f.obj();
    unsafe {
      envoy_dynamic_module_v2_callback_http_set_buffer_limit(obj, 9);
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_buffer_limit(obj),
        0
      );
    }
    assert_eq!(f.cb.state.buffer_limit, 7);
  }

  #[test]
  fn get_header_by_index() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      let mut out = NULL_BUFFER;
      let mut size = 0;
      assert!(envoy_dynamic_module_v2_callback_http_get_header(
        obj,
        0,
        buf(b"X-A"),
        &mut out,
        1,
        &mut size
      ));
      assert_eq!(to_vec(out), b"2");
      assert_eq!(size, 2);
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        obj,
        0,
        buf(b"x-a"),
        &mut out,
        2,
        std::ptr::null_mut()
      ));
      assert!(out.ptr.is_null());
      assert!(envoy_dynamic_module_v2_callback_http_get_header(
        obj,
        0,
        buf(b"x-a"),
        &mut out,
        0,
        std::ptr::null_mut()
      ));
      assert_eq!(to_vec(out), b"1");
      size = 0;
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        obj,
        0,
        buf(b"x-a"),
        &mut out,
        5,
        &mut size
      ));
      assert_eq!(size, 2, "the count comes with an index past the values");
      // Response headers don't exist yet.
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        obj,
        2,
        buf(b"x-a"),
        &mut out,
        0,
        &mut size
      ));
      assert_eq!(size, 0);
      // Unknown header type.
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        obj,
        9,
        buf(b"x-a"),
        &mut out,
        0,
        &mut size
      ));
    });
  }

  #[test]
  fn null_filter_envoy_ptr_returns_failure_values() {
    unsafe {
      let mut out = NULL_BUFFER;
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        std::ptr::null_mut(),
        0,
        buf(b"x"),
        &mut out,
        0,
        std::ptr::null_mut()
      ));
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_headers_size(std::ptr::null_mut(), 0),
        0
      );
      envoy_dynamic_module_v2_callback_http_filter_continue_decoding(std::ptr::null_mut());
    }
  }

  #[test]
  fn calls_outside_of_a_hook_return_failure_values() {
    let mut f = Fixture::new();
    unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_headers_size(f.obj(), 0),
        0
      );
      assert!(!envoy_dynamic_module_v2_callback_http_set_header(
        f.obj(),
        0,
        buf(b"a"),
        buf(b"b")
      ));
      envoy_dynamic_module_v2_callback_http_filter_continue_decoding(f.obj());
    }
    assert!(f.cb.continues.is_empty());
    assert!(!f.cb.request_headers.contains(b"a"));
    // The same calls work inside a hook.
    assert_eq!(
      f.hook(|obj| unsafe { envoy_dynamic_module_v2_callback_http_get_headers_size(obj, 0) }),
      3
    );
  }

  #[test]
  fn get_headers_and_values() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_headers_size(obj, 0),
        3
      );
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_headers_size(obj, 1),
        0
      );
      let mut all = vec![
        abi::envoy_dynamic_module_type_envoy_http_header {
          key_ptr: std::ptr::null(),
          key_length: 0,
          value_ptr: std::ptr::null(),
          value_length: 0,
        };
        3
      ];
      assert!(envoy_dynamic_module_v2_callback_http_get_headers(
        obj,
        0,
        all.as_mut_ptr()
      ));
      let key = std::slice::from_raw_parts(all[1].key_ptr as *const u8, all[1].key_length);
      assert_eq!(key, b"x-a");
      assert!(!envoy_dynamic_module_v2_callback_http_get_headers(
        obj,
        3,
        all.as_mut_ptr()
      ));

      let mut values = vec![NULL_BUFFER; 2];
      assert!(envoy_dynamic_module_v2_callback_http_get_header_values(
        obj,
        0,
        buf(b"x-a"),
        values.as_mut_ptr()
      ));
      assert_eq!(to_vec(values[0]), b"1");
      assert_eq!(to_vec(values[1]), b"2");
      assert!(!envoy_dynamic_module_v2_callback_http_get_header_values(
        obj,
        2,
        buf(b"x-a"),
        values.as_mut_ptr()
      ));
    });
  }

  #[test]
  fn add_set_and_remove() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      assert!(envoy_dynamic_module_v2_callback_http_add_header(
        obj,
        0,
        buf(b"New"),
        buf(b"v")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_add_header(
        obj,
        0,
        buf(b"new"),
        buf(b"")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_add_header(
        obj,
        2,
        buf(b"new"),
        buf(b"v")
      ));
      assert!(envoy_dynamic_module_v2_callback_http_set_header(
        obj,
        0,
        buf(b"x-a"),
        buf(b"3")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_set_header(
        obj,
        2,
        buf(b"x"),
        buf(b"3")
      ));
    });
    assert_eq!(f.cb.request_headers.get(b"new"), Some(&b"v"[..]));
    assert_eq!(f.cb.request_headers.get_all(b"x-a"), vec![&b"3"[..]]);
    // An empty value removes the header.
    assert!(f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_set_header(obj, 0, buf(b"x-a"), buf(b""))
    }));
    assert!(!f.cb.request_headers.contains(b"x-a"));
  }

  #[test]
  fn send_response_sends_a_local_reply() {
    let mut f = Fixture::new();
    let (k, v) = (b"X-Reason".to_vec(), b"no".to_vec());
    let mut headers = [abi::envoy_dynamic_module_type_module_http_header {
      key_ptr: k.as_ptr() as *const c_char,
      key_length: k.len(),
      value_ptr: v.as_ptr() as *const c_char,
      value_length: v.len(),
    }];
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_send_response(
        obj,
        403,
        headers.as_mut_ptr(),
        1,
        buf(b"denied"),
        buf(b""),
      );
    });
    assert_eq!(
      f.cb.replies,
      vec![LocalReply {
        remove_headers: Vec::new(),
        status: 403,
        headers: vec![(b"x-reason".to_vec(), b"no".to_vec())],
        body: b"denied".to_vec(),
        details: "dynamic_module".to_string(),
        grpc_status: None,
      }]
    );
  }

  #[test]
  fn send_response_without_headers_keeps_details() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_send_response(
        obj,
        500,
        std::ptr::null_mut(),
        0,
        buf(b""),
        buf(b"custom"),
      );
    });
    assert_eq!(f.cb.replies[0].details, "custom");
    assert_eq!(f.cb.replies[0].grpc_status, None);
  }

  #[test]
  fn send_response_with_200_is_grpc_ok() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_send_response(
        obj,
        200,
        std::ptr::null_mut(),
        0,
        buf(b"fine"),
        buf(b""),
      );
    });
    assert_eq!(f.cb.replies[0].grpc_status, Some(0));
  }

  #[test]
  fn callbacks_are_not_visible_to_modules_in_a_test_binary() {
    let err = check_callbacks_visible().err().unwrap();
    assert!(err.contains("load_globally: true"), "{err}");
  }

  #[test]
  fn log_levels_map_to_the_abi() {
    use abi::envoy_dynamic_module_type_log_level::*;
    assert_eq!(log_level(0), Some(Trace));
    assert_eq!(log_level(3), Some(Warn));
    assert_eq!(log_level(6), Some(Off));
    assert_eq!(log_level(7), None);
    assert_eq!(log_level(u32::MAX), None);
  }

  #[test]
  fn log_callbacks_forward_valid_levels_only() {
    let before = envoy_stubs::LOGGED.load(std::sync::atomic::Ordering::SeqCst);
    unsafe {
      envoy_dynamic_module_v2_callback_log_v2(4, buf(b"c"), buf(b"f.rs"), 1);
      envoy_dynamic_module_v2_callback_log_v2(99, buf(b"d"), buf(b"f.rs"), 1);
    }
    assert_eq!(
      envoy_stubs::LOGGED.load(std::sync::atomic::Ordering::SeqCst) - before,
      1
    );
    assert!(envoy_dynamic_module_v2_callback_log_enabled(3));
    assert!(!envoy_dynamic_module_v2_callback_log_enabled(1));
    assert!(!envoy_dynamic_module_v2_callback_log_enabled(99));
  }

  #[test]
  fn continue_requests() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_filter_continue_decoding(obj);
      envoy_dynamic_module_v2_callback_http_filter_continue_encoding(obj);
    });
    assert_eq!(f.cb.continues, vec!["decode", "encode"]);
  }

  #[test]
  fn override_hosts_are_set_for_addresses() {
    let mut f = Fixture::new();
    let obj = f.obj();
    unsafe {
      assert!(
        !envoy_dynamic_module_v2_callback_http_set_upstream_override_host(
          obj,
          buf(b"10.0.0.1:80"),
          true
        )
      );
    }
    f.hook(|obj| unsafe {
      let set = |host: &[u8], strict| {
        envoy_dynamic_module_v2_callback_http_set_upstream_override_host(obj, buf(host), strict)
      };
      assert!(!set(b"", true));
      assert!(!set(b"\xff", true));
      assert!(!set(b"backend", true));
      assert!(set(b"10.0.0.1:80", true));
      assert!(set(b"[::1]:80", false));
    });
    assert_eq!(
      f.cb.state.upstream_override_host,
      Some(("[::1]:80".to_string(), false))
    );
  }

  #[test]
  fn custom_flags_are_added_through_the_abi() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_add_custom_flag(obj, buf(b"A"));
      envoy_dynamic_module_v2_callback_http_add_custom_flag(obj, buf(b"B"));
    });
    let obj = f.obj();
    unsafe { envoy_dynamic_module_v2_callback_http_add_custom_flag(obj, buf(b"C")) };
    assert_eq!(f.cb.state.info.custom_flags, "A,B");
  }

  #[test]
  fn response_frames_are_sent_through_the_abi() {
    let mut f = Fixture::new();
    f.hook(|obj| unsafe {
      let mut headers = [
        abi::envoy_dynamic_module_type_module_http_header {
          key_ptr: b":Status".as_ptr() as *const c_char,
          key_length: 7,
          value_ptr: b"200".as_ptr() as *const c_char,
          value_length: 3,
        },
        abi::envoy_dynamic_module_type_module_http_header {
          key_ptr: b"X-A".as_ptr() as *const c_char,
          key_length: 3,
          value_ptr: b"1".as_ptr() as *const c_char,
          value_length: 1,
        },
      ];
      envoy_dynamic_module_v2_callback_http_send_response_headers(
        obj,
        headers.as_mut_ptr(),
        2,
        false,
      );
      envoy_dynamic_module_v2_callback_http_send_response_data(obj, buf(b"body"), false);
      envoy_dynamic_module_v2_callback_http_send_response_data(obj, buf(b""), false);
      envoy_dynamic_module_v2_callback_http_send_response_trailers(
        obj,
        headers[1 ..].as_mut_ptr(),
        1,
      );
      envoy_dynamic_module_v2_callback_http_send_response_trailers(obj, std::ptr::null_mut(), 5);
    });
    let obj = f.obj();
    unsafe { envoy_dynamic_module_v2_callback_http_send_response_data(obj, buf(b"late"), true) };
    let mut headers = HeaderMap::new();
    headers.add(b":status", b"200");
    headers.add(b"x-a", b"1");
    let mut trailers = HeaderMap::new();
    trailers.add(b"x-a", b"1");
    let frames: Vec<_> = f.cb.state.sent_response.to_vec();
    assert_eq!(
      frames,
      [
        ResponseFrame::Headers(headers, false, ""),
        ResponseFrame::Data(b"body".to_vec(), false),
        ResponseFrame::Data(Vec::new(), false),
        ResponseFrame::Trailers(trailers),
        ResponseFrame::Trailers(HeaderMap::new()),
      ]
    );
  }

  #[test]
  fn timing_is_read_through_the_abi() {
    let mut f = Fixture::new();
    f.cb.state.info.timing.start = 10;
    f.cb.state.info.timing.first_downstream_tx = Some(25);
    let mut t = timing::unavailable();
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_get_timing_info(obj, &mut t);
      envoy_dynamic_module_v2_callback_http_get_timing_info(obj, std::ptr::null_mut());
    });
    assert!(t.has_start_time);
    assert_eq!(
      (
        t.first_downstream_tx_byte_sent_ns,
        t.has_first_downstream_tx_byte_sent
      ),
      (15, true)
    );
    let obj = f.obj();
    unsafe { envoy_dynamic_module_v2_callback_http_get_timing_info(obj, &mut t) };
    assert!(!t.has_start_time && !t.has_first_downstream_tx_byte_sent);
  }

  #[test]
  fn stream_controls_go_through_the_abi() {
    let mut f = Fixture::new();
    let obj = f.obj();
    unsafe {
      envoy_dynamic_module_v2_callback_http_filter_reset_stream(obj, 0, buf(b""));
      envoy_dynamic_module_v2_callback_http_filter_send_go_away_and_close(obj, true);
      envoy_dynamic_module_v2_callback_http_drain_connection_upon_completion(obj);
    }
    assert!(!f.cb.state.reset_requested && f.cb.state.go_away.is_none());
    assert!(!f.cb.state.info.should_drain);
    f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_drain_connection_upon_completion(obj);
      envoy_dynamic_module_v2_callback_http_filter_send_go_away_and_close(obj, true);
      envoy_dynamic_module_v2_callback_http_filter_send_go_away_and_close(obj, false);
      envoy_dynamic_module_v2_callback_http_filter_reset_stream(obj, 3, buf(b"why"));
    });
    assert!(f.cb.state.info.should_drain);
    assert_eq!(f.cb.state.go_away, Some(true));
    assert!(f.cb.state.reset_requested);
  }

  #[test]
  fn the_stream_is_recreated_through_the_abi() {
    let mut f = Fixture::new();
    let mut header = abi::envoy_dynamic_module_type_module_http_header {
      key_ptr: b"Location".as_ptr() as *const c_char,
      key_length: 8,
      value_ptr: b"/x".as_ptr() as *const c_char,
      value_length: 2,
    };
    let obj = f.obj();
    f.cb.state.info.timing.last_downstream_rx = Some(1);
    assert!(!unsafe {
      envoy_dynamic_module_v2_callback_http_filter_recreate_stream(obj, &mut header, 1)
    });
    assert!(f.hook(|obj| unsafe {
      envoy_dynamic_module_v2_callback_http_filter_recreate_stream(obj, &mut header, 1)
    }));
    let mut logged = HeaderMap::new();
    logged.add(b"location", b"/x");
    assert_eq!(f.cb.state.recreate.take(), Some(Some(logged)));
    for (headers, size) in [(std::ptr::null_mut(), 1), (&mut header as *mut _, 0)] {
      assert!(f.hook(|obj| unsafe {
        envoy_dynamic_module_v2_callback_http_filter_recreate_stream(obj, headers, size)
      }));
      assert_eq!(f.cb.state.recreate.take(), Some(None));
    }
  }

  #[test]
  fn callouts_are_sent_through_the_abi() {
    let mut f = Fixture::new();
    let pairs: [(&[u8], &[u8]); 3] = [(b":method", b"GET"), (b":path", b"/a"), (b"host", b"h")];
    let mut headers: Vec<_> = pairs
      .iter()
      .map(|(k, v)| abi::envoy_dynamic_module_type_module_http_header {
        key_ptr: k.as_ptr() as *const c_char,
        key_length: k.len(),
        value_ptr: v.as_ptr() as *const c_char,
        value_length: v.len(),
      })
      .collect();
    let obj = f.obj();
    let mut id = 0;
    let (h, n) = (headers.as_mut_ptr(), headers.len());
    // Outside of a hook there is no stream to send it for.
    assert_eq!(
      unsafe {
        envoy_dynamic_module_v2_callback_http_filter_http_callout(
          obj,
          &mut id,
          buf(b"c"),
          h,
          n,
          buf(b""),
          5,
        )
      },
      4
    );
    let sent = f.hook(|obj| unsafe {
      [
        envoy_dynamic_module_v2_callback_http_filter_http_callout(
          obj,
          &mut id,
          buf(b"c"),
          h,
          n,
          buf(b"xy"),
          5,
        ),
        envoy_dynamic_module_v2_callback_http_filter_http_callout(
          obj,
          std::ptr::null_mut(),
          buf(b"c"),
          h,
          n,
          buf(b""),
          0,
        ),
        envoy_dynamic_module_v2_callback_http_filter_http_callout(
          obj,
          &mut id,
          buf(b"c"),
          h,
          2,
          buf(b""),
          0,
        ),
        envoy_dynamic_module_v2_callback_http_filter_http_callout(
          obj,
          &mut id,
          buf(b"c"),
          std::ptr::null_mut(),
          0,
          buf(b""),
          0,
        ),
      ]
    });
    assert_eq!(sent, [0, 0, 1, 1]);
    assert_eq!(id, 1);
    let callouts = &f.cb.state.callouts;
    assert_eq!(callouts.len(), 2);
    assert_eq!(
      (
        callouts[0].cluster.as_str(),
        &callouts[0].body[..],
        callouts[0].timeout_ms
      ),
      ("c", &b"xy"[..], 5)
    );
    assert_eq!(callouts[0].headers.get(b":authority"), Some(&b"h"[..]));
    assert_eq!(callouts[1].callout_id, 2);

    use crate::downstream::tests::FakeConnection;
    let mut connection = FakeConnection {
      missing_clusters: vec!["c".to_string()],
      ..Default::default()
    };
    let missing = crate::downstream::scoped(&mut connection, || {
      f.hook(|obj| unsafe {
        envoy_dynamic_module_v2_callback_http_filter_http_callout(
          obj,
          &mut id,
          buf(b"c"),
          h,
          n,
          buf(b""),
          0,
        )
      })
    });
    assert_eq!(missing, 2);
  }

  #[test]
  fn http_streams_are_driven_through_the_abi() {
    let mut f = Fixture::new();
    let pairs: [(&[u8], &[u8]); 3] = [(b":method", b"POST"), (b":path", b"/a"), (b"Host", b"h")];
    let mut headers: Vec<_> = pairs
      .iter()
      .map(|(k, v)| abi::envoy_dynamic_module_type_module_http_header {
        key_ptr: k.as_ptr() as *const c_char,
        key_length: k.len(),
        value_ptr: v.as_ptr() as *const c_char,
        value_length: v.len(),
      })
      .collect();
    let (h, n) = (headers.as_mut_ptr(), headers.len());
    let obj = f.obj();
    let mut id = 0;
    // Outside of a hook there is no stream to start or drive.
    unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_start_http_stream(
          obj,
          &mut id,
          buf(b"c"),
          h,
          n,
          buf(b""),
          true,
          0,
        ),
        4
      );
      assert!(!envoy_dynamic_module_v2_callback_http_stream_send_data(
        obj,
        1,
        buf(b"x"),
        false
      ));
      envoy_dynamic_module_v2_callback_http_filter_reset_http_stream(obj, 1);
    }
    let results = f.hook(|obj| unsafe {
      let started = [
        envoy_dynamic_module_v2_callback_http_filter_start_http_stream(
          obj,
          &mut id,
          buf(b"c"),
          h,
          n,
          buf(b"xy"),
          false,
          5,
        ),
        envoy_dynamic_module_v2_callback_http_filter_start_http_stream(
          obj,
          std::ptr::null_mut(),
          buf(b"c"),
          h,
          2,
          buf(b""),
          true,
          0,
        ),
      ];
      let trailer: [(&[u8], &[u8]); 1] = [(b"X-T", b"1")];
      let mut trailers: Vec<_> = trailer
        .iter()
        .map(|(k, v)| abi::envoy_dynamic_module_type_module_http_header {
          key_ptr: k.as_ptr() as *const c_char,
          key_length: k.len(),
          value_ptr: v.as_ptr() as *const c_char,
          value_length: v.len(),
        })
        .collect();
      let sent = [
        envoy_dynamic_module_v2_callback_http_stream_send_data(obj, id, buf(b"z"), false),
        envoy_dynamic_module_v2_callback_http_stream_send_trailers(
          obj,
          id,
          trailers.as_mut_ptr(),
          trailers.len(),
        ),
        envoy_dynamic_module_v2_callback_http_stream_send_data(obj, id + 1, buf(b"z"), true),
        envoy_dynamic_module_v2_callback_http_stream_send_trailers(
          obj,
          id + 1,
          std::ptr::null_mut(),
          0,
        ),
      ];
      envoy_dynamic_module_v2_callback_http_filter_reset_http_stream(obj, id);
      let after_reset =
        envoy_dynamic_module_v2_callback_http_stream_send_data(obj, id, buf(b""), true);
      (started, sent, after_reset)
    });
    assert_eq!(results, ([0, 1], [true, true, false, false], false));
    assert_eq!(id, 1);
    let request = &f.cb.state.callouts[0];
    assert_eq!(
      (request.stream, &request.body[..], request.timeout_ms),
      (Some(false), &b"xy"[..], 5)
    );
    assert_eq!(request.headers.get(b":authority"), Some(&b"h"[..]));
    let ops = &f.cb.state.http_stream_ops;
    assert_eq!(ops.len(), 3);
    assert!(matches!(
      &ops[1],
      crate::stream::HttpStreamOp::Trailers { trailers, .. } if trailers.get(b"x-t") == Some(&b"1"[..])
    ));
    assert_eq!(
      ops[2],
      crate::stream::HttpStreamOp::Reset {
        filter: 0,
        stream_id: 1
      }
    );
  }

  #[test]
  fn metrics_are_defined_and_updated_through_the_abi() {
    use crate::config_env::tests::FakeConfigEnv;
    use crate::metrics::{Kind, Update};
    let config = ConfigSlot::default();
    let config_ptr = &config as *const ConfigSlot as *mut c_void;
    let mut id = usize::MAX;
    let mut labels = [buf(b"l")];
    let mut definer = FakeConfigEnv::default();
    crate::config_env::scoped(&mut definer, || unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_config_define_counter(
          config_ptr,
          buf(b"c"),
          std::ptr::null_mut(),
          0,
          &mut id,
        ),
        MetricsResult::Success
      );
      assert_eq!(id, 0);
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_config_define_gauge(
          config_ptr,
          buf(b"g"),
          std::ptr::null_mut(),
          0,
          &mut id,
        ),
        MetricsResult::Success
      );
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_config_define_histogram(
          config_ptr,
          buf(b"h"),
          std::ptr::null_mut(),
          0,
          &mut id,
        ),
        MetricsResult::Success
      );
      id = usize::MAX;
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_config_define_counter(
          config_ptr,
          buf(b"labeled"),
          labels.as_mut_ptr(),
          1,
          &mut id,
        ),
        MetricsResult::InvalidLabels
      );
      assert_eq!(id, usize::MAX);
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_config_define_counter(
          std::ptr::null_mut(),
          buf(b"c"),
          std::ptr::null_mut(),
          0,
          &mut id,
        ),
        MetricsResult::MetricNotFound
      );
    });
    assert_eq!(
      definer.defined,
      [
        (Kind::Counter, "c".to_string()),
        (Kind::Gauge, "g".to_string()),
        (Kind::Histogram, "h".to_string()),
      ]
    );
    let f = Fixture {
      slot: Box::new(FilterSlot::new(config.metrics.freeze(), None)),
      cb: TestCallbacks::default(),
    };
    let obj = f.obj();
    let mut connection = crate::downstream::tests::FakeConnection::default();
    crate::downstream::scoped(&mut connection, || unsafe {
      let none = std::ptr::null_mut();
      for (result, expected) in [
        (
          envoy_dynamic_module_v2_callback_http_filter_increment_counter(obj, 0, none, 0, 2),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_increment_gauge(obj, 0, none, 0, 3),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_decrement_gauge(obj, 0, none, 0, 1),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_set_gauge(obj, 0, none, 0, 7),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_record_histogram_value(obj, 0, none, 0, 9),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_increment_counter(obj, 1, none, 0, 1),
          MetricsResult::MetricNotFound,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_increment_counter(
            obj,
            0,
            labels.as_mut_ptr(),
            1,
            1,
          ),
          MetricsResult::MetricNotFound,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_increment_counter(
            std::ptr::null_mut(),
            0,
            none,
            0,
            1,
          ),
          MetricsResult::MetricNotFound,
        ),
      ] {
        assert_eq!(result, expected);
      }
    });
    assert_eq!(
      connection.metrics,
      [
        (10, Update::Increment(2)),
        (10, Update::Increase(3)),
        (10, Update::Decrease(1)),
        (10, Update::Set(7)),
        (10, Update::Record(9)),
      ]
    );
    crate::config_env::scoped(&mut FakeConfigEnv::default(), || unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_filter_config_define_counter(
          config_ptr,
          buf(b"late"),
          std::ptr::null_mut(),
          0,
          &mut id,
        ),
        MetricsResult::Frozen
      );
    });
  }

  #[test]
  fn upstream_hosts_are_read_through_the_abi() {
    let mut f = Fixture::new();
    let (mut text, mut hosts) = (NULL_BUFFER, [NULL_BUFFER; 1]);
    let read = |f: &mut Fixture, text: &mut EnvoyBuffer, hosts: &mut [EnvoyBuffer; 1]| {
      f.hook(|obj| unsafe {
        (
          envoy_dynamic_module_v2_callback_http_get_upstream_remote_address(obj, text)
            .then(|| to_vec(*text)),
          envoy_dynamic_module_v2_callback_http_get_upstream_hosts_attempted_size(obj),
          envoy_dynamic_module_v2_callback_http_get_upstream_hosts_attempted(
            obj,
            hosts.as_mut_ptr(),
          ),
          (hosts[0].length > 0).then(|| to_vec(hosts[0])),
          envoy_dynamic_module_v2_callback_http_get_upstream_connection_id(obj),
          envoy_dynamic_module_v2_callback_http_get_upstream_connection_ids_attempted_size(obj),
          envoy_dynamic_module_v2_callback_http_get_upstream_connection_ids_attempted(
            obj,
            std::ptr::null_mut(),
          ),
        )
      })
    };
    assert_eq!(
      read(&mut f, &mut text, &mut hosts),
      (None, 0, false, None, 0, 0, false)
    );
    f.cb.state.info.attempt_count = Some(1);
    f.cb.state.info.upstream_host = Some(std::sync::Arc::new(crate::format::UpstreamHost::new(
      "10.0.0.1:80".into(),
      String::new(),
      1,
    )));
    assert_eq!(
      read(&mut f, &mut text, &mut hosts),
      (None, 0, true, None, 0, 0, true)
    );
    f.cb.state.info.upstream_ready = true;
    assert_eq!(
      read(&mut f, &mut text, &mut hosts),
      (
        Some(b"10.0.0.1:80".to_vec()),
        1,
        true,
        Some(b"10.0.0.1:80".to_vec()),
        0,
        0,
        true
      )
    );
    let obj = f.obj();
    unsafe {
      assert!(!envoy_dynamic_module_v2_callback_http_get_upstream_remote_address(obj, &mut text));
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_upstream_hosts_attempted_size(obj),
        0
      );
      assert!(
        !envoy_dynamic_module_v2_callback_http_get_upstream_hosts_attempted(
          obj,
          hosts.as_mut_ptr()
        )
      );
      assert!(
        !envoy_dynamic_module_v2_callback_http_get_upstream_connection_ids_attempted(
          obj,
          std::ptr::null_mut()
        )
      );
    }
  }

  #[test]
  fn connection_facts_are_read_through_the_abi() {
    let mut f = Fixture::new();
    let mut text = NULL_BUFFER;
    let mut counts = (0usize, 0usize, 0usize);
    let mut connection = crate::downstream::tests::FakeConnection {
      worker_index: 3,
      host_counts: [("c".to_string(), vec![(3, 2, 1), (1, 0, 0)])].into(),
      ..Default::default()
    };
    let count = |obj, priority, counts: &mut (usize, usize, usize)| unsafe {
      envoy_dynamic_module_v2_callback_http_get_cluster_host_count(
        obj,
        priority,
        &mut counts.0,
        &mut counts.1,
        &mut counts.2,
      )
    };
    crate::downstream::scoped(&mut connection, || {
      f.hook(|obj| unsafe {
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_downstream_direct_remote_address(
            obj, &mut text
          )
        );
        assert!(!count(obj, 0, &mut counts));
        assert_eq!(
          envoy_dynamic_module_v2_callback_http_filter_get_worker_index(obj),
          3
        );
      });
      f.cb.state.info.direct_remote = Some("127.0.0.1:9".parse().unwrap());
      f.cb.cluster = Some("c".into());
      f.hook(|obj| unsafe {
        assert!(
          envoy_dynamic_module_v2_callback_http_get_downstream_direct_remote_address(
            obj, &mut text
          )
        );
        assert_eq!(to_vec(text), b"127.0.0.1:9");
        assert!(count(obj, 0, &mut counts));
        assert_eq!(counts, (3, 2, 1));
        assert!(count(obj, 1, &mut counts));
        assert_eq!(counts, (1, 0, 0));
        assert!(!count(obj, 2, &mut counts));
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_cluster_host_count(
            obj,
            0,
            std::ptr::null_mut(),
            &mut counts.1,
            &mut counts.2
          )
        );
      });
      f.cb.cluster = Some("missing".into());
      f.hook(|obj| assert!(!count(obj, 0, &mut counts)));
    });
    let obj = f.obj();
    assert!(!count(obj, 0, &mut counts));
    assert_eq!(
      unsafe { envoy_dynamic_module_v2_callback_http_filter_get_worker_index(obj) },
      0
    );
  }

  #[test]
  fn attributes_are_read_through_the_abi() {
    let mut f = Fixture::new();
    f.cb.request_headers.add(b"x-request-id", b"rid");
    f.cb.state.info.response_code = Some(404);
    let (mut text, mut n, mut b) = (NULL_BUFFER, 0u64, true);
    f.hook(|obj| unsafe {
      assert!(envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(obj, 9, &mut text));
      assert_eq!(to_vec(text), b"rid");
      assert!(envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(obj, 1, &mut text));
      assert_eq!(to_vec(text), b"/");
      assert!(
        !envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(obj, 61, &mut text)
      );
      assert!(
        !envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(obj, 71, &mut text)
      );
      assert!(
        !envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(
          obj,
          9,
          std::ptr::null_mut()
        )
      );
      assert!(envoy_dynamic_module_v2_callback_http_filter_get_attribute_int(obj, 15, &mut n));
      assert_eq!(n, 404);
      assert!(envoy_dynamic_module_v2_callback_http_filter_get_attribute_int(obj, 18, &mut n));
      assert_eq!(n, 12);
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_attribute_int(obj, 0, &mut n));
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_attribute_int(obj, 99, &mut n));
      assert!(envoy_dynamic_module_v2_callback_http_filter_get_attribute_bool(obj, 67, &mut b));
      assert!(!b);
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_attribute_bool(obj, 29, &mut b));
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_attribute_bool(obj, 0, &mut b));
    });
    let obj = f.obj();
    unsafe {
      assert!(
        !envoy_dynamic_module_v2_callback_http_filter_get_attribute_string(obj, 9, &mut text)
      );
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_attribute_int(obj, 15, &mut n));
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_attribute_bool(obj, 67, &mut b));
    }
  }

  mod filter_state_callbacks {
    use super::*;
    use crate::downstream::tests::FakeConnection;
    use crate::downstream::{scoped, DownstreamConnection};
    use std::sync::atomic::{AtomicUsize, Ordering};

    unsafe fn get(obj: *mut c_void, key: &[u8], typed: bool) -> Option<Vec<u8>> {
      let mut out = NULL_BUFFER;
      let ok = if typed {
        envoy_dynamic_module_v2_callback_http_get_filter_state_typed(obj, buf(key), &mut out)
      } else {
        envoy_dynamic_module_v2_callback_http_get_filter_state_bytes(obj, buf(key), &mut out)
      };
      ok.then(|| to_vec(out))
    }

    #[test]
    fn values_are_set_and_read_back() {
      let mut f = Fixture::new();
      f.hook(|obj| unsafe {
        assert_eq!(get(obj, b"k", false), None);
        assert!(!envoy_dynamic_module_v2_callback_http_has_filter_state(
          obj,
          buf(b"k")
        ));
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_bytes(obj, buf(b"k"), buf(b"v"))
        );
        let mut first = NULL_BUFFER;
        assert!(
          envoy_dynamic_module_v2_callback_http_get_filter_state_bytes(obj, buf(b"k"), &mut first)
        );
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_bytes(obj, buf(b"k"), buf(b"w"))
        );
        assert_eq!(get(obj, b"k", false).unwrap(), b"w");
        // What a getter gave stays valid until the hook returns.
        assert_eq!(to_vec(first), b"v");
        assert_eq!(get(obj, b"k", true).unwrap(), b"w");
        assert!(envoy_dynamic_module_v2_callback_http_has_filter_state(
          obj,
          buf(b"k")
        ));
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_typed(
            obj,
            buf(b"t"),
            buf(b"10.0.0.1")
          )
        );
        assert_eq!(get(obj, b"t", false), None);
        assert_eq!(get(obj, b"t", true).unwrap(), b"10.0.0.1");
        for key in [&b"envoy.string"[..], b"envoy.hashable_string"] {
          assert!(
            envoy_dynamic_module_v2_callback_http_set_filter_state_typed(obj, buf(key), buf(b"s"))
          );
          assert_eq!(get(obj, key, false).unwrap(), b"s");
        }
        let flag = buf(b"envoy.bool");
        for (v, want) in [
          (&b"YES"[..], &b"true"[..]),
          (b"t", b"true"),
          (b"0", b"false"),
        ] {
          assert!(envoy_dynamic_module_v2_callback_http_set_filter_state_typed(obj, flag, buf(v)));
          assert_eq!(get(obj, b"envoy.bool", true).unwrap(), want);
        }
        for v in [&b""[..], b" true", b"2", b"truth"] {
          assert!(!envoy_dynamic_module_v2_callback_http_set_filter_state_typed(obj, flag, buf(v)));
        }
        assert_eq!(get(obj, b"envoy.bool", true).unwrap(), b"false");
        assert_eq!(get(obj, b"envoy.bool", false), None);
        let hits = buf(b"envoy.ratelimit.hits_addend");
        for (v, want) in [
          (&b" 7 "[..], &b"7"[..]),
          (b"+3", b"3"),
          (b"4294967295", b"4294967295"),
        ] {
          assert!(envoy_dynamic_module_v2_callback_http_set_filter_state_typed(obj, hits, buf(v)));
          assert_eq!(
            get(obj, b"envoy.ratelimit.hits_addend", true).unwrap(),
            want
          );
        }
        for v in [&b""[..], b"-1", b"4294967296", b"1.5", b"x"] {
          assert!(!envoy_dynamic_module_v2_callback_http_set_filter_state_typed(obj, hits, buf(v)));
        }
        assert_eq!(
          get(obj, b"envoy.ratelimit.hits_addend", true).unwrap(),
          b"4294967295"
        );
        // A key keeps its life span.
        assert!(
          !envoy_dynamic_module_v2_callback_http_set_filter_state_value(
            obj,
            buf(b"k"),
            buf(b"x"),
            1,
            0
          )
        );
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_value(
            obj,
            buf(b"r"),
            buf(b"x"),
            1,
            1
          )
        );
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_value(
            obj,
            buf(b"r"),
            buf(b"y"),
            1,
            0
          )
        );
        assert_eq!(get(obj, b"r", false).unwrap(), b"y");
        // Unknown life spans are the filter chain's.
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_value(
            obj,
            buf(b"k"),
            buf(b"z"),
            9,
            0
          )
        );
        // Without a connection, connection entries cannot be stored.
        assert!(
          !envoy_dynamic_module_v2_callback_http_set_filter_state_value(
            obj,
            buf(b"c"),
            buf(b"x"),
            2,
            0
          )
        );
      });
      assert_eq!(
        f.cb.state.info.filter_state.bytes("k").unwrap(),
        b"z".to_vec()
      );
      let state = &f.cb.state.info.filter_state;
      assert_eq!(state.hash("envoy.string"), None);
      assert_eq!(
        state.hash("envoy.hashable_string"),
        Some(crate::router::hash::xxh64(b"s", 0))
      );
      // Outside of a hook there is no filter state.
      let obj = f.obj();
      unsafe {
        assert_eq!(get(obj, b"k", false), None);
        assert!(
          !envoy_dynamic_module_v2_callback_http_set_filter_state_bytes(obj, buf(b"k"), buf(b"v"))
        );
        assert!(!envoy_dynamic_module_v2_callback_http_has_filter_state(
          obj,
          buf(b"k")
        ));
      }
    }

    #[test]
    fn connection_entries_go_to_the_connection() {
      let mut f = Fixture::new();
      let mut connection = FakeConnection::default();
      connection.set_filter_state_typed("conn", b"t");
      scoped(&mut connection, || {
        f.hook(|obj| unsafe {
          assert_eq!(get(obj, b"conn", true).unwrap(), b"t");
          assert_eq!(get(obj, b"conn", false), None);
          assert!(envoy_dynamic_module_v2_callback_http_has_filter_state(
            obj,
            buf(b"conn")
          ));
          assert!(
            !envoy_dynamic_module_v2_callback_http_set_filter_state_bytes(
              obj,
              buf(b"conn"),
              buf(b"x")
            )
          );
          assert!(
            envoy_dynamic_module_v2_callback_http_set_filter_state_value(
              obj,
              buf(b"c"),
              buf(b"x"),
              2,
              0
            )
          );
          assert_eq!(get(obj, b"c", false).unwrap(), b"x");
        })
      });
      assert_eq!(connection.filter_state_bytes("c").unwrap(), b"x");
    }

    static DESTROYED: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn destroy(object: *mut c_void) {
      drop(Box::from_raw(object as *mut u32));
      DESTROYED.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn module_objects_are_borrowed_and_destroyed_once() {
      let mut f = Fixture::new();
      let object = || Box::into_raw(Box::new(7u32)) as *mut c_void;
      f.hook(|obj| unsafe {
        assert!(
          envoy_dynamic_module_v2_callback_http_get_filter_state_object(obj, buf(b"o")).is_null()
        );
        let first = object();
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_object(
            obj,
            buf(b"o"),
            first,
            Some(destroy),
            0
          )
        );
        assert_eq!(
          envoy_dynamic_module_v2_callback_http_get_filter_state_object(obj, buf(b"o")),
          first
        );
        assert_eq!(*(first as *const u32), 7);
        assert_eq!(get(obj, b"o", true), None);
        assert!(envoy_dynamic_module_v2_callback_http_has_filter_state(
          obj,
          buf(b"o")
        ));
        // Refused, so destroyed at once.
        assert!(
          !envoy_dynamic_module_v2_callback_http_set_filter_state_object(
            obj,
            buf(b"o"),
            object(),
            Some(destroy),
            1
          )
        );
        assert_eq!(DESTROYED.load(Ordering::SeqCst), 1);
        assert!(
          !envoy_dynamic_module_v2_callback_http_set_filter_state_object(
            obj,
            buf(b"c"),
            object(),
            Some(destroy),
            2
          )
        );
        assert_eq!(DESTROYED.load(Ordering::SeqCst), 2);
        // Replaced, so the first is destroyed.
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_object(
            obj,
            buf(b"o"),
            object(),
            Some(destroy),
            0
          )
        );
        assert_eq!(DESTROYED.load(Ordering::SeqCst), 3);
        assert!(
          envoy_dynamic_module_v2_callback_http_set_filter_state_bytes(obj, buf(b"s"), buf(b"v"))
        );
        assert!(
          envoy_dynamic_module_v2_callback_http_get_filter_state_object(obj, buf(b"s")).is_null()
        );
      });
      // Outside of a hook the object is destroyed at once.
      let obj = f.obj();
      unsafe {
        assert!(
          !envoy_dynamic_module_v2_callback_http_set_filter_state_object(
            obj,
            buf(b"o"),
            object(),
            Some(destroy),
            0
          )
        );
      }
      assert_eq!(DESTROYED.load(Ordering::SeqCst), 4);
      drop(f);
      assert_eq!(DESTROYED.load(Ordering::SeqCst), 5);
    }
  }

  mod metadata_callbacks {
    use super::*;

    const DYNAMIC: u32 = 0;
    const ROUTE: u32 = 1;

    unsafe fn number(obj: *mut c_void, source: u32, ns: &[u8], key: &[u8]) -> Option<f64> {
      let mut out = -1.0;
      envoy_dynamic_module_v2_callback_http_get_metadata_number(
        obj,
        source,
        buf(ns),
        buf(key),
        &mut out,
      )
      .then_some(out)
    }

    unsafe fn string(obj: *mut c_void, source: u32, ns: &[u8], key: &[u8]) -> Option<Vec<u8>> {
      let mut out = NULL_BUFFER;
      envoy_dynamic_module_v2_callback_http_get_metadata_string(
        obj,
        source,
        buf(ns),
        buf(key),
        &mut out,
      )
      .then(|| to_vec(out))
    }

    unsafe fn boolean(obj: *mut c_void, source: u32, ns: &[u8], key: &[u8]) -> Option<bool> {
      let mut out = false;
      envoy_dynamic_module_v2_callback_http_get_metadata_bool(
        obj,
        source,
        buf(ns),
        buf(key),
        &mut out,
      )
      .then_some(out)
    }

    unsafe fn sorted(obj: *mut c_void, source: u32, ns: Option<&[u8]>) -> Option<Vec<Vec<u8>>> {
      let (n, ok, mut out);
      match ns {
        Some(ns) => {
          n = envoy_dynamic_module_v2_callback_http_get_metadata_keys_count(obj, source, buf(ns));
          out = vec![NULL_BUFFER; n];
          ok = envoy_dynamic_module_v2_callback_http_get_metadata_keys(
            obj,
            source,
            buf(ns),
            out.as_mut_ptr(),
          );
        },
        None => {
          n = envoy_dynamic_module_v2_callback_http_get_metadata_namespaces_count(obj, source);
          out = vec![NULL_BUFFER; n];
          ok = envoy_dynamic_module_v2_callback_http_get_metadata_namespaces(
            obj,
            source,
            out.as_mut_ptr(),
          );
        },
      }
      let mut names: Vec<_> = out.into_iter().map(|b| to_vec(b)).collect();
      names.sort();
      ok.then_some(names)
    }

    fn key(k: &[u8]) -> PathComponent {
      PathComponent {
        kind: PATH_KEY,
        key: buf(k),
        index: 0,
      }
    }

    fn index(i: usize) -> PathComponent {
      PathComponent {
        kind: PATH_INDEX,
        key: buf(b""),
        index: i,
      }
    }

    unsafe fn nested_number(obj: *mut c_void, path: &[PathComponent]) -> Option<f64> {
      let mut out = -1.0;
      envoy_dynamic_module_v2_callback_http_get_metadata_nested_number(
        obj,
        DYNAMIC,
        buf(b"ns"),
        path.as_ptr(),
        path.len(),
        &mut out,
      )
      .then_some(out)
    }

    #[test]
    fn values_set_are_read_back_by_type() {
      let mut f = Fixture::new();
      f.hook(|obj| unsafe {
        assert_eq!(number(obj, DYNAMIC, b"ns", b"n"), None);
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_number(
          obj,
          buf(b"ns"),
          buf(b"n"),
          1.5,
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string(
          obj,
          buf(b"ns"),
          buf(b"s"),
          buf(b"v"),
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_bool(
          obj,
          buf(b"ns"),
          buf(b"b"),
          true,
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_number(
          obj,
          buf(b"ns"),
          buf(b"n"),
          2.5,
        );
        assert_eq!(number(obj, DYNAMIC, b"ns", b"n"), Some(2.5));
        assert_eq!(
          string(obj, DYNAMIC, b"ns", b"s").as_deref(),
          Some(&b"v"[..])
        );
        assert_eq!(boolean(obj, DYNAMIC, b"ns", b"b"), Some(true));
        assert_eq!(
          number(obj, DYNAMIC, b"ns", b"s"),
          None,
          "a string is not a number"
        );
        assert_eq!(string(obj, DYNAMIC, b"ns", b"b"), None);
        assert_eq!(boolean(obj, DYNAMIC, b"ns", b"n"), None);
        assert_eq!(number(obj, DYNAMIC, b"other", b"n"), None);
        let mut untouched = 7.0;
        assert!(!envoy_dynamic_module_v2_callback_http_get_metadata_number(
          obj,
          DYNAMIC,
          buf(b"ns"),
          buf(b"s"),
          &mut untouched
        ));
        assert_eq!(untouched, 7.0);
        assert!(!envoy_dynamic_module_v2_callback_http_get_metadata_number(
          obj,
          DYNAMIC,
          buf(b"ns"),
          buf(b"n"),
          std::ptr::null_mut()
        ));
        assert_eq!(
          sorted(obj, DYNAMIC, Some(b"ns")),
          Some(vec![b"b".to_vec(), b"n".to_vec(), b"s".to_vec()])
        );
        assert_eq!(sorted(obj, DYNAMIC, Some(b"none")), None);
        assert_eq!(sorted(obj, DYNAMIC, None), Some(vec![b"ns".to_vec()]));
      });
      assert_eq!(
        f.cb.state.info.dynamic_metadata.filter_metadata["ns"]
          .fields
          .len(),
        3
      );
    }

    #[test]
    fn string_batches_set_every_entry_and_empty_ones_nothing() {
      let mut f = Fixture::new();
      f.hook(|obj| unsafe {
        let entry = |k: &'static [u8], v: &'static [u8]| {
          abi::envoy_dynamic_module_type_module_key_value_pair {
            key_ptr: k.as_ptr() as *const c_char,
            key_length: k.len(),
            value_ptr: v.as_ptr() as *const c_char,
            value_length: v.len(),
          }
        };
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string_batch(
          obj,
          buf(b"empty"),
          std::ptr::null(),
          0,
        );
        let entries = [entry(b"a", b"1"), entry(b"b", b"2"), entry(b"a", b"3")];
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string_batch(
          obj,
          buf(b"ns"),
          entries.as_ptr(),
          0,
        );
        assert_eq!(sorted(obj, DYNAMIC, None), Some(vec![]));
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string_batch(
          obj,
          buf(b"ns"),
          entries.as_ptr(),
          3,
        );
        assert_eq!(
          string(obj, DYNAMIC, b"ns", b"a").as_deref(),
          Some(&b"3"[..])
        );
        assert_eq!(
          string(obj, DYNAMIC, b"ns", b"b").as_deref(),
          Some(&b"2"[..])
        );
      });
    }

    #[test]
    fn structs_merge_into_the_namespace_and_bad_ones_are_dropped() {
      let mut f = Fixture::new();
      let s = crate::with(|s: &mut Struct| {
        s.fields
          .insert("n".into(), metadata::value(Kind::NumberValue(9.0)));
        s.fields.insert(
          "inner".into(),
          metadata::value(Kind::StructValue(crate::with(|i: &mut Struct| {
            i.fields
              .insert("deep".into(), metadata::value(Kind::BoolValue(true)));
          }))),
        );
      })
      .encode_to_vec();
      f.hook(|obj| unsafe {
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string(
          obj,
          buf(b"ns"),
          buf(b"kept"),
          buf(b"k"),
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_struct(obj, buf(b"ns"), buf(&s));
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_struct(
          obj,
          buf(b"bad"),
          buf(b"\xff\xff"),
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_struct(
          obj,
          buf(b"empty"),
          buf(b""),
        );
        assert_eq!(number(obj, DYNAMIC, b"ns", b"n"), Some(9.0));
        assert_eq!(
          string(obj, DYNAMIC, b"ns", b"kept").as_deref(),
          Some(&b"k"[..])
        );
        let mut deep = false;
        let path = [key(b"inner"), key(b"deep")];
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_nested_bool(
            obj,
            DYNAMIC,
            buf(b"ns"),
            path.as_ptr(),
            2,
            &mut deep
          )
        );
        assert!(deep);
        assert_eq!(
          sorted(obj, DYNAMIC, None),
          Some(vec![b"empty".to_vec(), b"ns".to_vec()])
        );
      });
    }

    #[test]
    fn typed_metadata_is_set_and_read() {
      let mut f = Fixture::new();
      let any = crate::with(|a: &mut Any| {
        a.type_url = "type.googleapis.com/x.Y".into();
        a.value = b"\x08\x01".to_vec();
      })
      .encode_to_vec();
      f.hook(|obj| unsafe {
        let (mut t, mut v) = (NULL_BUFFER, NULL_BUFFER);
        assert!(!envoy_dynamic_module_v2_callback_http_get_typed_metadata(
          obj,
          DYNAMIC,
          buf(b"ns"),
          &mut t,
          &mut v
        ));
        envoy_dynamic_module_v2_callback_http_set_dynamic_typed_metadata(
          obj,
          buf(b"ns"),
          buf(&any),
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_typed_metadata(
          obj,
          buf(b"bad"),
          buf(b"\xff"),
        );
        assert!(envoy_dynamic_module_v2_callback_http_get_typed_metadata(
          obj,
          DYNAMIC,
          buf(b"ns"),
          &mut t,
          &mut v
        ));
        assert_eq!(to_vec(t), b"type.googleapis.com/x.Y");
        assert_eq!(to_vec(v), b"\x08\x01");
        assert!(!envoy_dynamic_module_v2_callback_http_get_typed_metadata(
          obj,
          DYNAMIC,
          buf(b"bad"),
          &mut t,
          &mut v
        ));
        assert!(!envoy_dynamic_module_v2_callback_http_get_typed_metadata(
          obj,
          DYNAMIC,
          buf(b"ns"),
          std::ptr::null_mut(),
          &mut v
        ));
      });
    }

    #[test]
    fn lists_grow_and_are_read_by_index() {
      let mut f = Fixture::new();
      f.hook(|obj| unsafe {
        assert!(
          envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_number(
            obj,
            buf(b"ns"),
            buf(b"l"),
            1.0
          )
        );
        assert!(
          envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_string(
            obj,
            buf(b"ns"),
            buf(b"l"),
            buf(b"two")
          )
        );
        assert!(
          envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_bool(
            obj,
            buf(b"ns"),
            buf(b"l"),
            true
          )
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_number(
          obj,
          buf(b"ns"),
          buf(b"n"),
          1.0,
        );
        assert!(
          !envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_number(
            obj,
            buf(b"ns"),
            buf(b"n"),
            2.0
          )
        );
        assert!(
          !envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_bool(
            obj,
            buf(b"ns"),
            buf(b"n"),
            true
          )
        );
        assert_eq!(number(obj, DYNAMIC, b"ns", b"n"), Some(1.0));

        let mut size = 0;
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_list_size(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"l"),
            &mut size
          )
        );
        assert_eq!(size, 3);
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_metadata_list_size(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"n"),
            &mut size
          )
        );
        let mut n = 0.0;
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_list_number(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"l"),
            0,
            &mut n
          )
        );
        assert_eq!(n, 1.0);
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_metadata_list_number(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"l"),
            1,
            &mut n
          )
        );
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_metadata_list_number(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"l"),
            3,
            &mut n
          )
        );
        let mut s = NULL_BUFFER;
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_list_string(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"l"),
            1,
            &mut s
          )
        );
        assert_eq!(to_vec(s), b"two");
        let mut b = false;
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_list_bool(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"l"),
            2,
            &mut b
          )
        );
        assert!(b);
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_metadata_list_bool(
            obj,
            DYNAMIC,
            buf(b"ns"),
            buf(b"n"),
            0,
            &mut b
          )
        );
      });
    }

    #[test]
    fn nested_paths_walk_structs_and_lists() {
      let mut f = Fixture::new();
      let list = crate::with(|l: &mut envoy_types::pb::google::protobuf::ListValue| {
        l.values.push(metadata::value(Kind::NumberValue(5.0)));
        l.values
          .push(metadata::value(Kind::StringValue("x".into())));
      });
      let s = crate::with(|s: &mut Struct| {
        s.fields
          .insert("l".into(), metadata::value(Kind::ListValue(list)));
        s.fields
          .insert("a.b".into(), metadata::value(Kind::NumberValue(6.0)));
        s.fields
          .insert("".into(), metadata::value(Kind::NumberValue(7.0)));
      });
      f.cb.state.info.dynamic_metadata.filter_metadata.insert(
        "ns".into(),
        crate::with(|n: &mut Struct| {
          n.fields
            .insert("s".into(), metadata::value(Kind::StructValue(s)));
        }),
      );
      f.hook(|obj| unsafe {
        assert_eq!(
          nested_number(obj, &[key(b"s"), key(b"l"), index(0)]),
          Some(5.0)
        );
        assert_eq!(
          nested_number(obj, &[key(b"s"), key(b"a.b")]),
          Some(6.0),
          "keys are literal"
        );
        assert_eq!(nested_number(obj, &[key(b"s"), key(b"")]), Some(7.0));
        assert_eq!(
          nested_number(obj, &[key(b"s"), key(b"l"), index(1)]),
          None,
          "not a number"
        );
        assert_eq!(nested_number(obj, &[key(b"s"), key(b"l"), index(2)]), None);
        assert_eq!(
          nested_number(obj, &[key(b"s"), index(0)]),
          None,
          "a struct has no index"
        );
        assert_eq!(
          nested_number(obj, &[key(b"s"), key(b"l"), key(b"0")]),
          None,
          "a list has no key"
        );
        assert_eq!(
          nested_number(obj, &[index(0)]),
          None,
          "paths start with a key"
        );
        assert_eq!(nested_number(obj, &[]), None);
        let unknown = PathComponent {
          kind: 9,
          key: buf(b"s"),
          index: 0,
        };
        assert_eq!(nested_number(obj, &[key(b"s"), unknown]), None);
        let mut out = 0.0;
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_metadata_nested_number(
            obj,
            DYNAMIC,
            buf(b"ns"),
            std::ptr::null(),
            1,
            &mut out
          )
        );
        let mut s = NULL_BUFFER;
        let path = [key(b"s"), key(b"l"), index(1)];
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_nested_string(
            obj,
            DYNAMIC,
            buf(b"ns"),
            path.as_ptr(),
            3,
            &mut s
          )
        );
        assert_eq!(to_vec(s), b"x");
        let mut size = 0;
        assert!(
          envoy_dynamic_module_v2_callback_http_get_metadata_nested_list_size(
            obj,
            DYNAMIC,
            buf(b"ns"),
            path.as_ptr(),
            2,
            &mut size
          )
        );
        assert_eq!(size, 2);
        assert!(
          !envoy_dynamic_module_v2_callback_http_get_metadata_nested_list_size(
            obj,
            DYNAMIC,
            buf(b"ns"),
            path.as_ptr(),
            1,
            &mut size
          )
        );
      });
    }

    #[test]
    fn route_metadata_is_read_only_and_other_sources_are_unavailable() {
      let mut f = Fixture::new();
      f.hook(|obj| unsafe {
        assert_eq!(sorted(obj, ROUTE, None), None, "no route");
        assert_eq!(
          envoy_dynamic_module_v2_callback_http_get_metadata_namespaces_count(obj, ROUTE),
          0
        );
      });
      let mut route = Metadata::default();
      metadata::set(&mut route, "r", "k", Kind::StringValue("route".into()));
      f.cb.route_metadata = Some(route);
      f.hook(|obj| unsafe {
        assert_eq!(
          string(obj, ROUTE, b"r", b"k").as_deref(),
          Some(&b"route"[..])
        );
        assert_eq!(string(obj, DYNAMIC, b"r", b"k"), None);
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_string(
          obj,
          buf(b"r"),
          buf(b"k"),
          buf(b"dyn"),
        );
        assert_eq!(
          string(obj, ROUTE, b"r", b"k").as_deref(),
          Some(&b"route"[..])
        );
        assert_eq!(
          string(obj, DYNAMIC, b"r", b"k").as_deref(),
          Some(&b"dyn"[..])
        );
        for source in [2, 3, 4, 99] {
          assert_eq!(string(obj, source, b"r", b"k"), None);
          assert_eq!(sorted(obj, source, None), None);
          assert_eq!(sorted(obj, source, Some(b"r")), None);
        }
      });
    }

    #[test]
    fn metadata_is_out_of_reach_outside_hooks() {
      let mut f = Fixture::new();
      metadata::set(
        &mut f.cb.state.info.dynamic_metadata,
        "ns",
        "n",
        Kind::NumberValue(1.0),
      );
      let obj = f.obj();
      unsafe {
        assert_eq!(number(obj, DYNAMIC, b"ns", b"n"), None);
        assert_eq!(
          envoy_dynamic_module_v2_callback_http_get_metadata_namespaces_count(obj, DYNAMIC),
          0
        );
        envoy_dynamic_module_v2_callback_http_set_dynamic_metadata_number(
          obj,
          buf(b"ns"),
          buf(b"m"),
          1.0,
        );
        assert!(
          !envoy_dynamic_module_v2_callback_http_add_dynamic_metadata_list_number(
            obj,
            buf(b"ns"),
            buf(b"l"),
            1.0
          )
        );
      }
      assert_eq!(
        f.cb.state.info.dynamic_metadata.filter_metadata["ns"]
          .fields
          .len(),
        1
      );
    }
  }
  #[test]
  fn process_wide_callbacks_give_their_defaults_without_envoy() {
    let mut out = NULL_BUFFER;
    let mut ptr = std::ptr::null_mut();
    unsafe {
      assert!(envoy_dynamic_module_v2_callback_get_runtime_bool(
        buf(b"k"),
        true
      ));
      assert_eq!(
        envoy_dynamic_module_v2_callback_get_runtime_int(buf(b"k"), 7),
        7
      );
      assert_eq!(
        envoy_dynamic_module_v2_callback_get_runtime_number(buf(b"k"), 0.5),
        0.5
      );
      assert!(!envoy_dynamic_module_v2_callback_get_runtime_string(
        buf(b"k"),
        &mut out
      ));
      assert!(!envoy_dynamic_module_v2_callback_register_function(
        buf(b"f"),
        ptr
      ));
      assert!(!envoy_dynamic_module_v2_callback_get_function(
        buf(b"f"),
        &mut ptr
      ));
      assert!(!envoy_dynamic_module_v2_callback_register_shared_data(
        buf(b"d"),
        ptr
      ));
      assert!(!envoy_dynamic_module_v2_callback_get_shared_data(
        buf(b"d"),
        &mut ptr
      ));
    }
    assert_eq!(envoy_dynamic_module_v2_callback_get_concurrency(), 1);
    assert!(!envoy_dynamic_module_v2_callback_is_validation_mode());
    assert_eq!(
      envoy_dynamic_module_v2_callback_get_log_level(),
      abi::envoy_dynamic_module_type_log_level::Off
    );
  }

  /// Does to `span` all a module can do to a span, and gives what it read of it: its baggage for
  /// `k`, its trace ID, its span ID and whether it is sampled, and the child span it started.
  fn use_span(
    obj: *mut c_void,
    span: *mut c_void,
  ) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
    *mut c_void,
  ) {
    let text = |found: bool, out: EnvoyBuffer| {
      found.then(|| String::from_utf8(unsafe { to_vec(out) }).unwrap())
    };
    let mut out = NULL_BUFFER;
    unsafe {
      envoy_dynamic_module_v2_callback_http_span_set_tag(span, buf(b"k"), buf(b"v"));
      let (k, v) = (b"batch", b"b");
      let tags = [abi::envoy_dynamic_module_type_module_key_value_pair {
        key_ptr: k.as_ptr() as _,
        key_length: k.len(),
        value_ptr: v.as_ptr() as _,
        value_length: v.len(),
      }];
      envoy_dynamic_module_v2_callback_http_span_set_tag_batch(span, tags.as_ptr(), 1);
      envoy_dynamic_module_v2_callback_http_span_set_tag_batch(span, std::ptr::null(), 0);
      envoy_dynamic_module_v2_callback_http_span_set_operation(span, buf(b"op"));
      envoy_dynamic_module_v2_callback_http_span_log(obj, span, buf(b"e"));
      envoy_dynamic_module_v2_callback_http_span_set_sampled(span, true);
      envoy_dynamic_module_v2_callback_http_span_disable_local_decision(span);
      let none = envoy_dynamic_module_v2_callback_http_span_get_baggage(span, buf(b"k"), &mut out);
      assert!(!none && out.ptr.is_null(), "there is no baggage yet");
      envoy_dynamic_module_v2_callback_http_span_set_baggage(span, buf(b"k"), buf(b"v"));
      let found = envoy_dynamic_module_v2_callback_http_span_get_baggage(span, buf(b"k"), &mut out);
      let baggage = text(found, out);
      let found = envoy_dynamic_module_v2_callback_http_span_get_trace_id(span, &mut out);
      let trace_id = text(found, out);
      let found = envoy_dynamic_module_v2_callback_http_span_get_span_id(span, &mut out);
      let span_id = text(found, out);
      assert!(!envoy_dynamic_module_v2_callback_http_span_get_span_id(
        span,
        std::ptr::null_mut()
      ));
      let sampled = envoy_dynamic_module_v2_callback_http_span_is_sampled(span);
      let child = envoy_dynamic_module_v2_callback_http_span_spawn_child(obj, span, buf(b"c"));
      (baggage, trace_id, span_id, sampled, child)
    }
  }

  #[test]
  fn a_stream_without_a_span_has_no_active_span_and_no_span_does_nothing() {
    use crate::downstream::tests::{FakeConnection, FakeTracer};
    let mut d = FakeConnection {
      tracer: Some(FakeTracer::default()),
      ..FakeConnection::default()
    };
    let mut f = Fixture::new();
    crate::downstream::scoped(&mut d, || {
      f.hook(|obj| {
        let span = envoy_dynamic_module_v2_callback_http_get_active_span(obj);
        assert!(span.is_null());
        let (baggage, trace_id, span_id, sampled, child) = use_span(obj, span);
        assert_eq!(
          (baggage, trace_id, span_id, sampled),
          (None, None, None, false)
        );
        assert!(child.is_null());
        envoy_dynamic_module_v2_callback_http_child_span_finish(child);
      });
    });
    assert_eq!(d.tracer.unwrap().calls, Vec::<String>::new());
  }

  #[test]
  fn a_module_changes_the_stream_s_span_and_starts_child_spans_of_it() {
    use crate::downstream::tests::{FakeConnection, FakeTracer};
    let mut d = FakeConnection {
      tracer: Some(FakeTracer::default()),
      ..FakeConnection::default()
    };
    let mut f = Fixture::new();
    crate::downstream::scoped(&mut d, || {
      crate::filters::testing::start_span_of(&mut f.cb.span);
      // Outside of its hooks the filter has no stream to ask.
      assert!(envoy_dynamic_module_v2_callback_http_get_active_span(f.obj()).is_null());
      f.hook(|obj| {
        let span = envoy_dynamic_module_v2_callback_http_get_active_span(obj);
        assert_eq!(span as u64, 1);
        let (baggage, trace_id, span_id, sampled, child) = use_span(obj, span);
        assert_eq!(baggage.as_deref(), Some("v"));
        assert_eq!(trace_id.as_deref(), Some("trace-of-1"));
        assert_eq!(span_id.as_deref(), Some("span-1"));
        assert!(sampled);
        // The child span is a span like the stream's, and the module's to finish.
        assert_eq!(child as u64, 2);
        let (_, trace_id, _, _, grandchild) = use_span(obj, child);
        assert_eq!(trace_id.as_deref(), Some("trace-of-2"));
        envoy_dynamic_module_v2_callback_http_child_span_finish(grandchild);
        envoy_dynamic_module_v2_callback_http_child_span_finish(child);
        // Without the filter there is no time to log at and no child to start.
        let null = std::ptr::null_mut();
        unsafe {
          envoy_dynamic_module_v2_callback_http_span_log(null, span, buf(b"e"));
          let orphan =
            envoy_dynamic_module_v2_callback_http_span_spawn_child(null, span, buf(b"c"));
          assert!(orphan.is_null());
        }
      });
      f.cb.span = None;
    });
    let tracer = d.tracer.unwrap();
    assert_eq!(tracer.open, Vec::<u64>::new(), "the spans are finished");
    let of = |id: u64| {
      tracer
        .calls
        .iter()
        .map(|c| c.split(" at=").next().unwrap().to_string())
        .filter(|c| c.split(' ').nth(1) == Some(id.to_string().as_str()))
        .collect::<Vec<_>>()
    };
    let changes = |id: u64| {
      [
        format!("tag {id} k=v"),
        format!("tag {id} batch=b"),
        format!("operation {id} op"),
        format!("log {id} e"),
        format!("sampled {id} true"),
        format!("disable-local-decision {id}"),
        format!("baggage {id} k=v"),
      ]
    };
    assert_eq!(of(1)[1 .. 8], changes(1));
    assert_eq!(of(1)[8 ..], ["finish 1"]);
    assert_eq!(of(2)[0], "child 2 of 1 \"c\" egress");
    assert_eq!(of(2)[1 .. 8], changes(2));
    assert_eq!(of(2)[8 ..], ["finish 2"]);
    assert_eq!(of(3), ["child 3 of 2 \"c\" egress", "finish 3"]);
  }

  #[test]
  fn secrets_not_subscribed_to_and_requests_from_the_configuration_act_as_unavailable() {
    let f = Fixture::new();
    let obj = f.obj();
    let config = ConfigSlot::default();
    let config_ptr = &config as *const ConfigSlot as *mut c_void;
    let mut out = NULL_BUFFER;
    let mut id = u64::MAX;
    let null = std::ptr::null_mut();
    // A configuration that subscribed to no secret has none to read.
    unsafe {
      assert!(
        !envoy_dynamic_module_v2_callback_http_filter_config_get_generic_secret(
          config_ptr, 1, &mut out
        )
      );
      assert!(!envoy_dynamic_module_v2_callback_http_filter_get_generic_secret(obj, 1, &mut out));
    }
    assert_eq!(
      envoy_dynamic_module_v2_callback_http_filter_config_http_callout(
        config_ptr,
        &mut id,
        buf(b"c"),
        null as *mut _,
        0,
        buf(b""),
        1000,
      ),
      CANNOT_CREATE_REQUEST
    );
    assert_eq!(
      envoy_dynamic_module_v2_callback_http_filter_config_start_http_stream(
        config_ptr,
        &mut id,
        buf(b"c"),
        null as *mut _,
        0,
        buf(b""),
        true,
        1000,
      ),
      CANNOT_CREATE_REQUEST
    );
    assert_eq!(id, u64::MAX);
    envoy_dynamic_module_v2_callback_http_filter_config_reset_http_stream(config_ptr, 1);
    assert!(
      !envoy_dynamic_module_v2_callback_http_filter_config_stream_send_data(
        config_ptr,
        1,
        buf(b"x"),
        true
      )
    );
    assert!(
      !envoy_dynamic_module_v2_callback_http_filter_config_stream_send_trailers(
        config_ptr,
        1,
        null as *mut _,
        0
      )
    );
  }

  #[test]
  fn a_configuration_subscribes_to_generic_secrets_while_it_is_created() {
    use crate::config_env::tests::FakeConfigEnv;
    use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
    use envoy_types::pb::envoy::config::core::v3::DataSource;
    use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::GenericSecret as Proto;
    let config = ConfigSlot::default();
    let config_ptr = &config as *const ConfigSlot as *mut c_void;
    let subscribe = |name: &[u8], source: &[u8]| unsafe {
      envoy_dynamic_module_v2_callback_http_filter_config_generic_secret_subscribe(
        config_ptr,
        buf(name),
        buf(source),
      )
    };
    let read = |id: usize| unsafe {
      let mut out = NULL_BUFFER;
      envoy_dynamic_module_v2_callback_http_filter_config_get_generic_secret(
        config_ptr, id, &mut out,
      )
      .then(|| std::slice::from_raw_parts(out.ptr as *const u8, out.length).to_vec())
    };
    let secret = |value: &[u8]| {
      crate::with(|s: &mut Proto| {
        s.secret = Some(crate::with(|d: &mut DataSource| {
          d.specifier = Some(Specifier::InlineBytes(value.to_vec()))
        }));
      })
      .encode_to_vec()
    };
    // Outside of the creation of the network filter's configuration, nothing is subscribed to.
    assert_eq!(subscribe(b"token", b""), 0);
    let mut env = FakeConfigEnv::default();
    crate::config_env::scoped(&mut env, || {
      // A static secret, and one from a config source.
      assert_eq!(subscribe(b"token", b""), 1);
      assert_eq!(subscribe(b"dynamic", br#"{"ads": {}}"#), 2);
      // What Envoy does not have, what has no name, and what is no config source.
      assert_eq!(subscribe(b"unknown", b""), 0);
      assert_eq!(subscribe(b"", b""), 0);
      assert_eq!(subscribe(b"dynamic", b"{"), 0);
      assert_eq!(subscribe(b"dynamic", br#"{"unknown": 1}"#), 0);
      assert_eq!(subscribe(b"other", b""), 3);
    });
    let names: Vec<&str> = env.secrets.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["token", "dynamic", "other"]);

    // A secret is empty until Envoy has it, and then as Envoy last updated it.
    assert_eq!(read(1), Some(Vec::new()));
    assert!(env.secrets[0].1.update(&secret(b"one")));
    assert!(env.secrets[1].1.update(&secret(b"two")));
    assert_eq!(read(1), Some(b"one".to_vec()));
    assert_eq!(read(2), Some(b"two".to_vec()));
    assert_eq!(read(3), Some(Vec::new()));
    assert_eq!(read(0), None);
    assert_eq!(read(4), None);
    assert!(!unsafe {
      envoy_dynamic_module_v2_callback_http_filter_config_get_generic_secret(
        config_ptr,
        1,
        std::ptr::null_mut(),
      )
    });

    // What a module read of a secret stays where it is while it reads other secrets, and goes
    // when it reads the secret again after a change.
    let mut first = NULL_BUFFER;
    unsafe {
      envoy_dynamic_module_v2_callback_http_filter_config_get_generic_secret(
        config_ptr, 1, &mut first,
      );
    }
    let kept = || SECRET_VALUES.with(|kept| kept.borrow().len());
    assert_eq!(kept(), 3);
    for i in 0 .. 20 {
      assert!(env.secrets[1].1.update(&secret(format!("v{i}").as_bytes())));
      assert_eq!(read(2), Some(format!("v{i}").into_bytes()));
    }
    assert_eq!(kept(), 3);
    let still = unsafe { std::slice::from_raw_parts(first.ptr as *const u8, first.length) };
    assert_eq!(still, b"one");
    assert!(env.secrets[1].1.update(&secret(b"two")));

    // The filters of the configuration read the same secrets.
    let secrets = config.secrets.lock().unwrap();
    let slot = FilterSlot::new(
      Default::default(),
      Some(super::super::Secrets::from(&secrets[..])),
    );
    drop(secrets);
    let obj = &slot as *const FilterSlot as *mut c_void;
    let read = |id: usize| unsafe {
      let mut out = NULL_BUFFER;
      envoy_dynamic_module_v2_callback_http_filter_get_generic_secret(obj, id, &mut out)
        .then(|| std::slice::from_raw_parts(out.ptr as *const u8, out.length).to_vec())
    };
    assert_eq!(read(2), Some(b"two".to_vec()));
    assert_eq!(read(3), Some(Vec::new()));
    assert_eq!(read(0), None);
    assert_eq!(read(4), None);
    assert!(!unsafe {
      envoy_dynamic_module_v2_callback_http_filter_get_generic_secret(obj, 2, std::ptr::null_mut())
    });

    // Once the module's configuration is created, it subscribes to no more.
    config.secrets_frozen.store(true, Ordering::Release);
    let mut env = FakeConfigEnv::default();
    crate::config_env::scoped(&mut env, || assert_eq!(subscribe(b"token", b""), 0));
    assert!(env.secrets.is_empty());
  }

  #[test]
  fn the_values_of_the_secrets_of_configurations_that_went_are_forgotten() {
    let read = |secret: &Arc<GenericSecret>| {
      let mut out = NULL_BUFFER;
      assert!(secret_value(secret, &mut out));
    };
    let kept = || SECRET_VALUES.with(|kept| kept.borrow().len());
    let (a, b) = (
      Arc::<GenericSecret>::default(),
      Arc::<GenericSecret>::default(),
    );
    read(&a);
    read(&b);
    read(&a);
    assert_eq!(kept(), 2);
    drop(a);
    read(&b);
    assert_eq!(kept(), 2);
    let c = Arc::<GenericSecret>::default();
    read(&c);
    assert_eq!(kept(), 2);
    assert!(!secret_value(&c, std::ptr::null_mut()));
  }

  #[test]
  fn configuration_metrics_are_updated_while_created_and_then_on_the_connection() {
    use crate::config_env::tests::FakeConfigEnv;
    use crate::metrics::Update;
    let config = ConfigSlot::default();
    let config_ptr = &config as *const ConfigSlot as *mut c_void;
    let none = std::ptr::null_mut();
    let (mut counter, mut gauge, mut histogram) = (0, 0, 0);
    let mut env = FakeConfigEnv::default();
    crate::config_env::scoped(&mut env, || unsafe {
      envoy_dynamic_module_v2_callback_http_filter_config_define_counter(
        config_ptr,
        buf(b"c"),
        none,
        0,
        &mut counter,
      );
      envoy_dynamic_module_v2_callback_http_filter_config_define_gauge(
        config_ptr,
        buf(b"g"),
        none,
        0,
        &mut gauge,
      );
      envoy_dynamic_module_v2_callback_http_filter_config_define_histogram(
        config_ptr,
        buf(b"h"),
        none,
        0,
        &mut histogram,
      );
      for (result, expected) in [
        (
          envoy_dynamic_module_v2_callback_http_filter_config_increment_counter(
            config_ptr, counter, none, 0, 1,
          ),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_config_set_gauge(
            config_ptr, gauge, none, 0, 5,
          ),
          MetricsResult::Success,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_config_increment_counter(
            config_ptr,
            gauge + 1,
            none,
            0,
            1,
          ),
          MetricsResult::MetricNotFound,
        ),
        (
          envoy_dynamic_module_v2_callback_http_filter_config_increment_counter(
            config_ptr, counter, none, 1, 1,
          ),
          MetricsResult::MetricNotFound,
        ),
      ] {
        assert_eq!(result, expected);
      }
    });
    assert_eq!(
      env.updated,
      [(10, Update::Increment(1)), (10, Update::Set(5))]
    );
    config.metrics.freeze();
    let update_all = || unsafe {
      [
        envoy_dynamic_module_v2_callback_http_filter_config_increment_counter(
          config_ptr, counter, none, 0, 2,
        ),
        envoy_dynamic_module_v2_callback_http_filter_config_increment_gauge(
          config_ptr, gauge, none, 0, 3,
        ),
        envoy_dynamic_module_v2_callback_http_filter_config_decrement_gauge(
          config_ptr, gauge, none, 0, 1,
        ),
        envoy_dynamic_module_v2_callback_http_filter_config_set_gauge(
          config_ptr, gauge, none, 0, 7,
        ),
        envoy_dynamic_module_v2_callback_http_filter_config_record_histogram_value(
          config_ptr, histogram, none, 0, 9,
        ),
      ]
    };
    assert_eq!(update_all(), [MetricsResult::MetricNotFound; 5]);
    let mut connection = crate::downstream::tests::FakeConnection::default();
    crate::downstream::scoped(&mut connection, || {
      assert_eq!(update_all(), [MetricsResult::Success; 5]);
    });
    assert_eq!(
      connection.metrics,
      [
        (10, Update::Increment(2)),
        (10, Update::Increase(3)),
        (10, Update::Decrease(1)),
        (10, Update::Set(7)),
        (10, Update::Record(9)),
      ]
    );
    assert_eq!(
      unsafe {
        envoy_dynamic_module_v2_callback_http_filter_config_increment_counter(
          std::ptr::null_mut(),
          0,
          none,
          0,
          1,
        )
      },
      MetricsResult::MetricNotFound
    );
  }

  struct ScheduledEvents(std::sync::Mutex<Vec<u64>>);

  impl config_env::ConfigScheduled for ScheduledEvents {
    fn scheduled(&self, event_id: u64) {
      self.0.lock().unwrap().push(event_id);
    }
  }

  #[test]
  fn configuration_schedulers_run_events_on_the_configuration() {
    let events = Arc::new(ConfigEvents::new(|| {}));
    let config = ConfigSlot {
      events: Some(events.clone()),
      ..Default::default()
    };
    let config_ptr = &config as *const ConfigSlot as *mut c_void;
    unsafe {
      let scheduler = envoy_dynamic_module_v2_callback_http_filter_config_scheduler_new(config_ptr);
      assert!(!scheduler.is_null());
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_commit(scheduler, 1);
      let target = Arc::new(ScheduledEvents(Default::default()));
      let weak: std::sync::Weak<ScheduledEvents> = Arc::downgrade(&target);
      assert!(config.target.set(weak).is_ok());
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_commit(scheduler, 2);
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_delete(scheduler);
      events.run();
      assert_eq!(*target.0.lock().unwrap(), [1, 2]);

      let without_events = ConfigSlot::default();
      let scheduler = envoy_dynamic_module_v2_callback_http_filter_config_scheduler_new(
        &without_events as *const ConfigSlot as *mut c_void,
      );
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_commit(scheduler, 3);
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_delete(scheduler);
      assert!(
        envoy_dynamic_module_v2_callback_http_filter_config_scheduler_new(std::ptr::null_mut())
          .is_null()
      );
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_commit(std::ptr::null_mut(), 4);
      envoy_dynamic_module_v2_callback_http_filter_config_scheduler_delete(std::ptr::null_mut());
      events.run();
      assert_eq!(*target.0.lock().unwrap(), [1, 2]);
    }
  }

  #[test]
  fn load_shed_points_are_got_while_the_configuration_is_created() {
    use crate::config_env::tests::FakeConfigEnv;
    let config = ConfigSlot::default();
    let config_ptr = &config as *const ConfigSlot as *mut c_void;
    let get = |name: &[u8]| unsafe {
      envoy_dynamic_module_v2_callback_http_filter_config_get_load_shed_point(config_ptr, buf(name))
    };
    let mut env = FakeConfigEnv {
      load_shed_points: vec![("shed".to_string(), true), ("keep".to_string(), false)],
      ..Default::default()
    };
    let (shed, keep, missing) =
      crate::config_env::scoped(&mut env, || (get(b"shed"), get(b"keep"), get(b"missing")));
    unsafe {
      assert!(envoy_dynamic_module_v2_callback_load_shed_point_should_shed_load(shed));
      assert!(!envoy_dynamic_module_v2_callback_load_shed_point_should_shed_load(keep));
      assert!(missing.is_null());
      assert!(!envoy_dynamic_module_v2_callback_load_shed_point_should_shed_load(missing));
      assert!(get(b"shed").is_null());
      assert!(
        envoy_dynamic_module_v2_callback_http_filter_config_get_load_shed_point(
          std::ptr::null_mut(),
          buf(b"shed")
        )
        .is_null()
      );
    }
  }

  #[test]
  fn socket_options_apply_upstream_and_are_read_back_newest_first() {
    use abi::envoy_dynamic_module_type_socket_option_state as State;
    const BOUND: u32 = 1;
    const DOWNSTREAM: u32 = 1;
    let f = Fixture::new();
    let obj = f.obj();
    let set_int = |level, name, state, direction, value| unsafe {
      envoy_dynamic_module_v2_callback_http_set_socket_option_int(
        obj, level, name, state, direction, value,
      )
    };
    let get_int = |level, name, state, direction| unsafe {
      let mut v = 0;
      envoy_dynamic_module_v2_callback_http_get_socket_option_int(
        obj, level, name, state, direction, &mut v,
      )
      .then_some(v)
    };
    let get_bytes = |level, name, state, direction| unsafe {
      let mut v = NULL_BUFFER;
      envoy_dynamic_module_v2_callback_http_get_socket_option_bytes(
        obj, level, name, state, direction, &mut v,
      )
      .then(|| to_vec(v))
    };
    assert!(!set_int(1, 2, BOUND, SOCKET_UPSTREAM, 3));
    let mut connection = crate::downstream::tests::FakeConnection::default();
    crate::downstream::scoped(&mut connection, || unsafe {
      assert!(set_int(1, 2, BOUND, SOCKET_UPSTREAM, 3));
      assert!(set_int(1, 2, BOUND, SOCKET_UPSTREAM, 4));
      assert!(
        envoy_dynamic_module_v2_callback_http_set_socket_option_bytes(
          obj,
          1,
          5,
          0,
          SOCKET_UPSTREAM,
          buf(b"eth0"),
        )
      );
      assert!(!set_int(1, 2, BOUND, DOWNSTREAM, 3));
      assert!(!set_int(1, 2, 3, SOCKET_UPSTREAM, 3));
      assert!(!set_int(
        i64::from(i32::MAX) + 1,
        2,
        BOUND,
        SOCKET_UPSTREAM,
        3
      ));
      assert!(!set_int(
        1,
        i64::from(i32::MIN) - 1,
        BOUND,
        SOCKET_UPSTREAM,
        3
      ));
      assert!(!set_int(
        1,
        2,
        BOUND,
        SOCKET_UPSTREAM,
        i64::from(i32::MAX) + 1
      ));
      assert!(
        !envoy_dynamic_module_v2_callback_http_set_socket_option_bytes(
          obj,
          1,
          5,
          0,
          SOCKET_UPSTREAM,
          ModuleBuffer {
            ptr: std::ptr::null(),
            length: 0
          },
        )
      );
    });
    assert_eq!(
      connection.upstream_socket_options,
      [
        (1, 2, State::Bound, SocketValue::Int(3)),
        (1, 2, State::Bound, SocketValue::Int(4)),
        (1, 5, State::Prebind, SocketValue::Bytes(b"eth0".to_vec())),
      ]
    );
    assert_eq!(get_int(1, 2, BOUND, SOCKET_UPSTREAM), Some(4));
    assert_eq!(get_int(1, 2, 0, SOCKET_UPSTREAM), None);
    assert_eq!(get_int(1, 2, BOUND, DOWNSTREAM), None);
    assert_eq!(get_int(1, 5, 0, SOCKET_UPSTREAM), None);
    assert_eq!(get_bytes(1, 5, 0, SOCKET_UPSTREAM), Some(b"eth0".to_vec()));
    assert_eq!(get_bytes(1, 2, BOUND, SOCKET_UPSTREAM), None);
    unsafe {
      assert!(
        !envoy_dynamic_module_v2_callback_http_get_socket_option_int(
          obj,
          1,
          2,
          BOUND,
          SOCKET_UPSTREAM,
          std::ptr::null_mut()
        )
      );
      assert!(
        !envoy_dynamic_module_v2_callback_http_get_socket_option_bytes(
          obj,
          1,
          5,
          0,
          SOCKET_UPSTREAM,
          std::ptr::null_mut()
        )
      );
      assert!(
        !envoy_dynamic_module_v2_callback_http_set_socket_option_int(
          std::ptr::null_mut(),
          1,
          2,
          BOUND,
          SOCKET_UPSTREAM,
          3
        )
      );
    }
  }
}

/// Stand-ins for the Envoy log callbacks in unit tests: levels from Warn up are enabled.
#[cfg(test)]
mod envoy_stubs {
  use super::{abi, ModuleBuffer};
  use std::sync::atomic::{AtomicUsize, Ordering};

  pub static LOGGED: AtomicUsize = AtomicUsize::new(0);

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_log_v2(
    _level: abi::envoy_dynamic_module_type_log_level,
    _message: ModuleBuffer,
    _source_file: ModuleBuffer,
    _source_line: u32,
  ) {
    LOGGED.fetch_add(1, Ordering::SeqCst);
  }

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_log_enabled(
    level: abi::envoy_dynamic_module_type_log_level,
  ) -> bool {
    level as u32 >= abi::envoy_dynamic_module_type_log_level::Warn as u32
  }
}
