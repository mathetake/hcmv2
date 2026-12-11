//! Hosting of HTTP-filter modules. The `envoy_dynamic_module_on_hosted_*` functions below are the
//! host implementations of HTTP filter callbacks: when a hosted module calls
//! `envoy_dynamic_module_callback_<suffix>` with a tagged handle, Envoy forwards the call to
//! `envoy_dynamic_module_on_hosted_<suffix>` with the handle's `host_obj`. Callbacks without a host
//! implementation return their failure value in Envoy.
//!
//! The semantics follow `source/extensions/filters/http/dynamic_modules/abi_impl.cc`.

pub mod hosted_filter;
pub mod loader;

use crate::stream::{Direction, HeaderKind, LocalReplyRequest, StreamState};
use envoy_proxy_dynamic_modules_rust_sdk::abi;
use hosted_filter::FilterSlot;
use std::ffi::c_void;
use std::os::raw::c_char;

type ModuleBuffer = abi::envoy_dynamic_module_type_module_buffer;
type EnvoyBuffer = abi::envoy_dynamic_module_type_envoy_buffer;

const NULL_BUFFER: EnvoyBuffer = EnvoyBuffer {
  ptr: std::ptr::null(),
  length: 0,
};

/// Runs `f` on the stream state behind a filter's `host_obj`, or returns `default` if the state is
/// already borrowed (a callback re-entering another).
fn with_state<R>(
  host_obj: *mut c_void,
  default: R,
  f: impl FnOnce(&mut StreamState, usize) -> R,
) -> R {
  // SAFETY: `host_obj` is the `FilterSlot` that HCM v2 put in the handle. It and the state it
  // points at outlive the hosted filter.
  let Some(slot) = (unsafe { (host_obj as *const FilterSlot).as_ref() }) else {
    return default;
  };
  let Some(cell) = (unsafe { slot.state.as_ref() }) else {
    return default;
  };
  match cell.try_borrow_mut() {
    Ok(mut state) => f(&mut state, slot.index),
    Err(_) => default,
  }
}

fn header_kind(header_type: u32) -> Option<HeaderKind> {
  match header_type {
    0 => Some(HeaderKind::RequestHeaders),
    1 => Some(HeaderKind::RequestTrailers),
    2 => Some(HeaderKind::ResponseHeaders),
    3 => Some(HeaderKind::ResponseTrailers),
    _ => None,
  }
}

/// # Safety
/// `b` must be null or point at `b.length` readable bytes.
unsafe fn bytes<'a>(b: ModuleBuffer) -> &'a [u8] {
  if b.ptr.is_null() || b.length == 0 {
    &[]
  } else {
    std::slice::from_raw_parts(b.ptr as *const u8, b.length)
  }
}

fn envoy_buffer(v: &[u8]) -> EnvoyBuffer {
  EnvoyBuffer {
    ptr: v.as_ptr() as *const c_char,
    length: v.len(),
  }
}

/// # Safety
/// Called by Envoy with a valid `host_obj` and output pointers.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_get_header"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_get_header(
  host_obj: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result: *mut EnvoyBuffer,
  index: usize,
  optional_size: *mut usize,
) -> bool {
  let key = bytes(key);
  let (found, count) = with_state(host_obj, (NULL_BUFFER, 0), |s, _| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers(k)) else {
      return (NULL_BUFFER, 0);
    };
    let value = map
      .get_nth(key, index)
      .map(envoy_buffer)
      .unwrap_or(NULL_BUFFER);
    (value, map.count(key))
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
/// Called by Envoy; `result_buffer` has room for every value of `key`.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_get_header_values"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_get_header_values(
  host_obj: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result_buffer: *mut EnvoyBuffer,
) -> bool {
  let key = bytes(key);
  with_state(host_obj, false, |s, _| {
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
/// Called by Envoy with a valid `host_obj`.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_get_headers_size"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_get_headers_size(
  host_obj: *mut c_void,
  header_type: u32,
) -> usize {
  with_state(host_obj, 0, |s, _| {
    header_kind(header_type)
      .and_then(|k| s.headers(k))
      .map_or(0, |m| m.len())
  })
}

/// # Safety
/// Called by Envoy; `result_headers` has room for every header.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_get_headers"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_get_headers(
  host_obj: *mut c_void,
  header_type: u32,
  result_headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
) -> bool {
  with_state(host_obj, false, |s, _| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers(k)) else {
      return false;
    };
    if !result_headers.is_null() {
      for (i, (k, v)) in map.iter().enumerate() {
        *result_headers.add(i) = abi::envoy_dynamic_module_type_envoy_http_header {
          key_ptr: k.as_ptr() as *const c_char,
          key_length: k.len(),
          value_ptr: v.as_ptr() as *const c_char,
          value_length: v.len(),
        };
      }
    }
    true
  })
}

/// # Safety
/// Called by Envoy with valid buffers.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_add_header"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_add_header(
  host_obj: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (bytes(key), bytes(value));
  with_state(host_obj, false, |s, _| {
    let Some(map) = header_kind(header_type).and_then(|k| s.headers_mut(k)) else {
      return false;
    };
    if value.is_empty() {
      return false;
    }
    map.add(key, value);
    true
  })
}

/// # Safety
/// Called by Envoy with valid buffers.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_set_header"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_set_header(
  host_obj: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (bytes(key), bytes(value));
  with_state(host_obj, false, |s, _| {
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
/// Called by Envoy with valid buffers; `headers_vector` has `headers_vector_size` entries.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_send_response"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_send_response(
  host_obj: *mut c_void,
  status_code: u32,
  headers_vector: *mut abi::envoy_dynamic_module_type_module_http_header,
  headers_vector_size: usize,
  body: ModuleBuffer,
  details: ModuleBuffer,
) {
  let mut headers = Vec::new();
  if !headers_vector.is_null() {
    for i in 0 .. headers_vector_size {
      let h = &*headers_vector.add(i);
      let key = bytes(ModuleBuffer {
        ptr: h.key_ptr,
        length: h.key_length,
      });
      let value = bytes(ModuleBuffer {
        ptr: h.value_ptr,
        length: h.value_length,
      });
      headers.push((key.to_ascii_lowercase(), value.to_vec()));
    }
  }
  let body = bytes(body).to_vec();
  let details = match String::from_utf8_lossy(bytes(details)) {
    d if d.is_empty() => "dynamic_module".to_string(),
    d => d.into_owned(),
  };
  with_state(host_obj, (), |s, index| {
    s.request_local_reply(LocalReplyRequest {
      filter_index: index,
      status: status_code,
      headers,
      body,
      details,
    });
  });
}

/// # Safety
/// Called by Envoy with a valid `host_obj`.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_filter_continue_decoding"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_filter_continue_decoding(
  host_obj: *mut c_void,
) {
  with_state(host_obj, (), |s, index| {
    s.request_continue(Direction::Decode, index)
  });
}

/// # Safety
/// Called by Envoy with a valid `host_obj`.
#[export_name = envoy_proxy_dynamic_modules_rust_sdk::__export_name!(
  "envoy_dynamic_module_on_hosted_http_filter_continue_encoding"
)]
pub unsafe extern "C" fn envoy_dynamic_module_on_hosted_http_filter_continue_encoding(
  host_obj: *mut c_void,
) {
  with_state(host_obj, (), |s, index| {
    s.request_continue(Direction::Encode, index)
  });
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::headers::HeaderMap;
  use hosted_filter::FilterSlot;
  use std::cell::RefCell;
  use std::rc::Rc;

  struct Fixture {
    state: Rc<RefCell<StreamState>>,
    slot: Box<FilterSlot>,
  }

  impl Fixture {
    fn new() -> Self {
      let state = Rc::new(RefCell::new(StreamState::default()));
      let mut h = HeaderMap::new();
      h.add(b":path", b"/");
      h.add(b"x-a", b"1");
      h.add(b"x-a", b"2");
      state.borrow_mut().request_headers = Some(h);
      let slot = Box::new(FilterSlot::for_test(Rc::as_ptr(&state), 3));
      Self { state, slot }
    }

    fn obj(&self) -> *mut c_void {
      &*self.slot as *const FilterSlot as *mut c_void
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

  #[test]
  fn get_header_by_index() {
    let f = Fixture::new();
    unsafe {
      let mut out = NULL_BUFFER;
      let mut size = 0;
      assert!(envoy_dynamic_module_on_hosted_http_get_header(
        f.obj(),
        0,
        buf(b"X-A"),
        &mut out,
        1,
        &mut size
      ));
      assert_eq!(to_vec(out), b"2");
      assert_eq!(size, 2);
      assert!(!envoy_dynamic_module_on_hosted_http_get_header(
        f.obj(),
        0,
        buf(b"x-a"),
        &mut out,
        2,
        std::ptr::null_mut()
      ));
      assert!(out.ptr.is_null());
      // Response headers don't exist yet.
      assert!(!envoy_dynamic_module_on_hosted_http_get_header(
        f.obj(),
        2,
        buf(b"x-a"),
        &mut out,
        0,
        &mut size
      ));
      assert_eq!(size, 0);
      // Unknown header type.
      assert!(!envoy_dynamic_module_on_hosted_http_get_header(
        f.obj(),
        9,
        buf(b"x-a"),
        &mut out,
        0,
        &mut size
      ));
    }
  }

  #[test]
  fn null_host_obj_returns_failure_values() {
    unsafe {
      let mut out = NULL_BUFFER;
      assert!(!envoy_dynamic_module_on_hosted_http_get_header(
        std::ptr::null_mut(),
        0,
        buf(b"x"),
        &mut out,
        0,
        std::ptr::null_mut()
      ));
      assert_eq!(
        envoy_dynamic_module_on_hosted_http_get_headers_size(std::ptr::null_mut(), 0),
        0
      );
      envoy_dynamic_module_on_hosted_http_filter_continue_decoding(std::ptr::null_mut());
    }
  }

  #[test]
  fn reentrant_borrow_returns_failure_values() {
    let f = Fixture::new();
    let _held = f.state.borrow_mut();
    unsafe {
      assert_eq!(
        envoy_dynamic_module_on_hosted_http_get_headers_size(f.obj(), 0),
        0
      );
      assert!(!envoy_dynamic_module_on_hosted_http_set_header(
        f.obj(),
        0,
        buf(b"a"),
        buf(b"b")
      ));
    }
  }

  #[test]
  fn get_headers_and_values() {
    let f = Fixture::new();
    unsafe {
      assert_eq!(
        envoy_dynamic_module_on_hosted_http_get_headers_size(f.obj(), 0),
        3
      );
      assert_eq!(
        envoy_dynamic_module_on_hosted_http_get_headers_size(f.obj(), 1),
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
      assert!(envoy_dynamic_module_on_hosted_http_get_headers(
        f.obj(),
        0,
        all.as_mut_ptr()
      ));
      let key = std::slice::from_raw_parts(all[1].key_ptr as *const u8, all[1].key_length);
      assert_eq!(key, b"x-a");
      assert!(!envoy_dynamic_module_on_hosted_http_get_headers(
        f.obj(),
        3,
        all.as_mut_ptr()
      ));

      let mut values = vec![NULL_BUFFER; 2];
      assert!(envoy_dynamic_module_on_hosted_http_get_header_values(
        f.obj(),
        0,
        buf(b"x-a"),
        values.as_mut_ptr()
      ));
      assert_eq!(to_vec(values[0]), b"1");
      assert_eq!(to_vec(values[1]), b"2");
      assert!(!envoy_dynamic_module_on_hosted_http_get_header_values(
        f.obj(),
        2,
        buf(b"x-a"),
        values.as_mut_ptr()
      ));
    }
  }

  #[test]
  fn add_set_and_remove() {
    let f = Fixture::new();
    unsafe {
      assert!(envoy_dynamic_module_on_hosted_http_add_header(
        f.obj(),
        0,
        buf(b"New"),
        buf(b"v")
      ));
      assert!(!envoy_dynamic_module_on_hosted_http_add_header(
        f.obj(),
        0,
        buf(b"new"),
        buf(b"")
      ));
      assert!(!envoy_dynamic_module_on_hosted_http_add_header(
        f.obj(),
        2,
        buf(b"new"),
        buf(b"v")
      ));
      assert!(envoy_dynamic_module_on_hosted_http_set_header(
        f.obj(),
        0,
        buf(b"x-a"),
        buf(b"3")
      ));
      assert!(!envoy_dynamic_module_on_hosted_http_set_header(
        f.obj(),
        2,
        buf(b"x"),
        buf(b"3")
      ));
      {
        let s = f.state.borrow();
        let h = s.request_headers.as_ref().unwrap();
        assert_eq!(h.get(b"new"), Some(&b"v"[..]));
        assert_eq!(h.get_all(b"x-a"), vec![&b"3"[..]]);
      }
      // An empty value removes the header.
      assert!(envoy_dynamic_module_on_hosted_http_set_header(
        f.obj(),
        0,
        buf(b"x-a"),
        buf(b"")
      ));
      assert!(!f
        .state
        .borrow()
        .request_headers
        .as_ref()
        .unwrap()
        .contains(b"x-a"));
    }
  }

  #[test]
  fn send_response_records_a_local_reply() {
    let f = Fixture::new();
    let (k, v) = (b"X-Reason".to_vec(), b"no".to_vec());
    let mut headers = [abi::envoy_dynamic_module_type_module_http_header {
      key_ptr: k.as_ptr() as *const c_char,
      key_length: k.len(),
      value_ptr: v.as_ptr() as *const c_char,
      value_length: v.len(),
    }];
    unsafe {
      envoy_dynamic_module_on_hosted_http_send_response(
        f.obj(),
        403,
        headers.as_mut_ptr(),
        1,
        buf(b"denied"),
        buf(b""),
      );
    }
    let s = f.state.borrow();
    let reply = s.local_reply.as_ref().unwrap();
    assert_eq!(reply.filter_index, 3);
    assert_eq!(reply.status, 403);
    assert_eq!(reply.headers, vec![(b"x-reason".to_vec(), b"no".to_vec())]);
    assert_eq!(reply.body, b"denied");
    assert_eq!(reply.details, "dynamic_module");
  }

  #[test]
  fn send_response_without_headers_keeps_details() {
    let f = Fixture::new();
    unsafe {
      envoy_dynamic_module_on_hosted_http_send_response(
        f.obj(),
        500,
        std::ptr::null_mut(),
        0,
        buf(b""),
        buf(b"custom"),
      );
    }
    let s = f.state.borrow();
    assert_eq!(s.local_reply.as_ref().unwrap().details, "custom");
  }

  #[test]
  fn continue_requests() {
    let f = Fixture::new();
    unsafe {
      envoy_dynamic_module_on_hosted_http_filter_continue_decoding(f.obj());
      envoy_dynamic_module_on_hosted_http_filter_continue_encoding(f.obj());
    }
    assert_eq!(
      f.state.borrow().continue_requests,
      vec![(Direction::Decode, 3), (Direction::Encode, 3)]
    );
  }
}
