//! Hosting of HTTP-filter modules built against the v2 ABI (see `loader`). The
//! `envoy_dynamic_module_v2_callback_*` functions below are the callbacks those modules import. A
//! module that imports a callback not defined here fails to load.
//!
//! The process must make these symbols visible to the modules HCM v2 loads: either HCM v2 is
//! linked into Envoy, or it is loaded with `load_globally: true` (see `check_callbacks_visible`).
//!
//! The semantics follow `source/extensions/filters/http/dynamic_modules/abi_impl.cc` in Envoy.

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

/// Runs `f` on the stream state behind a filter's Envoy pointer, or returns `default` if the state
/// is already borrowed (a callback re-entering another).
fn with_state<R>(
  filter_envoy_ptr: *mut c_void,
  default: R,
  f: impl FnOnce(&mut StreamState, usize) -> R,
) -> R {
  // SAFETY: the pointer is the `FilterSlot` that HCM v2 gave the filter. It and the state it points
  // at outlive the hosted filter.
  let Some(slot) = (unsafe { (filter_envoy_ptr as *const FilterSlot).as_ref() }) else {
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
/// Called by a hosted filter with a valid `filter_envoy_ptr` and output pointers.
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
  let (found, count) = with_state(filter_envoy_ptr, (NULL_BUFFER, 0), |s, _| {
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
/// Called by a hosted filter; `result_buffer` has room for every value of `key`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_header_values(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  result_buffer: *mut EnvoyBuffer,
) -> bool {
  let key = bytes(key);
  with_state(filter_envoy_ptr, false, |s, _| {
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
/// Called by a hosted filter with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_headers_size(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
) -> usize {
  with_state(filter_envoy_ptr, 0, |s, _| {
    header_kind(header_type)
      .and_then(|k| s.headers(k))
      .map_or(0, |m| m.len())
  })
}

/// # Safety
/// Called by a hosted filter; `result_headers` has room for every header.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_get_headers(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  result_headers: *mut abi::envoy_dynamic_module_type_envoy_http_header,
) -> bool {
  with_state(filter_envoy_ptr, false, |s, _| {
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
/// Called by a hosted filter with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_add_header(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (bytes(key), bytes(value));
  with_state(filter_envoy_ptr, false, |s, _| {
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
/// Called by a hosted filter with valid buffers.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_set_header(
  filter_envoy_ptr: *mut c_void,
  header_type: u32,
  key: ModuleBuffer,
  value: ModuleBuffer,
) -> bool {
  let (key, value) = (bytes(key), bytes(value));
  with_state(filter_envoy_ptr, false, |s, _| {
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
/// Called by a hosted filter with valid buffers; `headers_vector` has `headers_vector_size`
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
  with_state(filter_envoy_ptr, (), |s, index| {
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
/// Called by a hosted filter with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_continue_decoding(
  filter_envoy_ptr: *mut c_void,
) {
  with_state(filter_envoy_ptr, (), |s, index| {
    s.request_continue(Direction::Decode, index)
  });
}

/// # Safety
/// Called by a hosted filter with a valid `filter_envoy_ptr`.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_http_filter_continue_encoding(
  filter_envoy_ptr: *mut c_void,
) {
  with_state(filter_envoy_ptr, (), |s, index| {
    s.request_continue(Direction::Encode, index)
  });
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

/// # Safety
/// `message` points at `message.length` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn envoy_dynamic_module_v2_callback_log(level: u32, message: ModuleBuffer) {
  if let Some(level) = log_level(level) {
    abi::envoy_dynamic_module_callback_log(level, message);
  }
}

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
      let slot = Box::new(FilterSlot {
        state: Rc::as_ptr(&state),
        index: 3,
      });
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
      assert!(envoy_dynamic_module_v2_callback_http_get_header(
        f.obj(),
        0,
        buf(b"X-A"),
        &mut out,
        1,
        &mut size
      ));
      assert_eq!(to_vec(out), b"2");
      assert_eq!(size, 2);
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        f.obj(),
        0,
        buf(b"x-a"),
        &mut out,
        2,
        std::ptr::null_mut()
      ));
      assert!(out.ptr.is_null());
      // Response headers don't exist yet.
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
        f.obj(),
        2,
        buf(b"x-a"),
        &mut out,
        0,
        &mut size
      ));
      assert_eq!(size, 0);
      // Unknown header type.
      assert!(!envoy_dynamic_module_v2_callback_http_get_header(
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
  fn reentrant_borrow_returns_failure_values() {
    let f = Fixture::new();
    let _held = f.state.borrow_mut();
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
    }
  }

  #[test]
  fn get_headers_and_values() {
    let f = Fixture::new();
    unsafe {
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_headers_size(f.obj(), 0),
        3
      );
      assert_eq!(
        envoy_dynamic_module_v2_callback_http_get_headers_size(f.obj(), 1),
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
        f.obj(),
        0,
        all.as_mut_ptr()
      ));
      let key = std::slice::from_raw_parts(all[1].key_ptr as *const u8, all[1].key_length);
      assert_eq!(key, b"x-a");
      assert!(!envoy_dynamic_module_v2_callback_http_get_headers(
        f.obj(),
        3,
        all.as_mut_ptr()
      ));

      let mut values = vec![NULL_BUFFER; 2];
      assert!(envoy_dynamic_module_v2_callback_http_get_header_values(
        f.obj(),
        0,
        buf(b"x-a"),
        values.as_mut_ptr()
      ));
      assert_eq!(to_vec(values[0]), b"1");
      assert_eq!(to_vec(values[1]), b"2");
      assert!(!envoy_dynamic_module_v2_callback_http_get_header_values(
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
      assert!(envoy_dynamic_module_v2_callback_http_add_header(
        f.obj(),
        0,
        buf(b"New"),
        buf(b"v")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_add_header(
        f.obj(),
        0,
        buf(b"new"),
        buf(b"")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_add_header(
        f.obj(),
        2,
        buf(b"new"),
        buf(b"v")
      ));
      assert!(envoy_dynamic_module_v2_callback_http_set_header(
        f.obj(),
        0,
        buf(b"x-a"),
        buf(b"3")
      ));
      assert!(!envoy_dynamic_module_v2_callback_http_set_header(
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
      assert!(envoy_dynamic_module_v2_callback_http_set_header(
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
      envoy_dynamic_module_v2_callback_http_send_response(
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
      envoy_dynamic_module_v2_callback_http_send_response(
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
      envoy_dynamic_module_v2_callback_log(2, buf(b"a"));
      envoy_dynamic_module_v2_callback_log(99, buf(b"b"));
      envoy_dynamic_module_v2_callback_log_v2(4, buf(b"c"), buf(b"f.rs"), 1);
      envoy_dynamic_module_v2_callback_log_v2(99, buf(b"d"), buf(b"f.rs"), 1);
    }
    assert_eq!(
      envoy_stubs::LOGGED.load(std::sync::atomic::Ordering::SeqCst) - before,
      2
    );
    assert!(envoy_dynamic_module_v2_callback_log_enabled(3));
    assert!(!envoy_dynamic_module_v2_callback_log_enabled(1));
    assert!(!envoy_dynamic_module_v2_callback_log_enabled(99));
  }

  #[test]
  fn continue_requests() {
    let f = Fixture::new();
    unsafe {
      envoy_dynamic_module_v2_callback_http_filter_continue_decoding(f.obj());
      envoy_dynamic_module_v2_callback_http_filter_continue_encoding(f.obj());
    }
    assert_eq!(
      f.state.borrow().continue_requests,
      vec![(Direction::Decode, 3), (Direction::Encode, 3)]
    );
  }
}

/// Stand-ins for the Envoy log callbacks in unit tests: levels from Warn up are enabled.
#[cfg(test)]
mod envoy_stubs {
  use super::{abi, ModuleBuffer};
  use std::sync::atomic::{AtomicUsize, Ordering};

  pub static LOGGED: AtomicUsize = AtomicUsize::new(0);

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_log(
    _level: abi::envoy_dynamic_module_type_log_level,
    _message: ModuleBuffer,
  ) {
    LOGGED.fetch_add(1, Ordering::SeqCst);
  }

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
