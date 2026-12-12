//! A test HTTP filter that records the hooks it sees and the headers in each, and appends one JSON
//! line per stream to the file named by its filter config. It adds `x-recorder: 1` to requests and
//! `x-recorder-resp: 1` to responses, and replies to requests with an `x-deny` header: with the
//! status it names, or 403.
//!
//! The compatibility tests run it in both HCMs, so the same logic is exported under both symbol
//! namespaces by [`export_recorder!`]: `hcm_v2_recorder_v1` uses Envoy's `envoy_dynamic_module_*`
//! names, for Envoy's HTTP filter, and `hcm_v2_recorder_v2` the `envoy_dynamic_module_v2_*` names,
//! for HCM v2. It uses the ABI directly, so that neither module links an SDK, and only callbacks
//! that HCM v2 defines.

use std::ffi::c_void;
use std::io::Write;

/// Returned from the program init hook.
pub const ABI_VERSION: &[u8] = b"v0.2.0\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Buffer {
  pub ptr: *const u8,
  pub length: usize,
}

impl Buffer {
  pub const NULL: Buffer = Buffer {
    ptr: std::ptr::null(),
    length: 0,
  };

  fn of(s: &[u8]) -> Self {
    Buffer {
      ptr: s.as_ptr(),
      length: s.len(),
    }
  }

  /// # Safety
  /// The buffer is null or points at `length` readable bytes.
  pub unsafe fn bytes<'a>(self) -> &'a [u8] {
    if self.ptr.is_null() {
      &[]
    } else {
      std::slice::from_raw_parts(self.ptr, self.length)
    }
  }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
  pub key_ptr: *const u8,
  pub key_length: usize,
  pub value_ptr: *const u8,
  pub value_length: usize,
}

const REQUEST_HEADERS: u32 = 0;
const REQUEST_TRAILERS: u32 = 1;
const RESPONSE_HEADERS: u32 = 2;
const RESPONSE_TRAILERS: u32 = 3;
const CONTINUE: u32 = 0;
const STOP_ITERATION: u32 = 1;

/// The callbacks the recorder uses, bound by [`export_recorder!`] to one symbol namespace.
pub struct Callbacks {
  pub get_header:
    unsafe extern "C" fn(*mut c_void, u32, Buffer, *mut Buffer, usize, *mut usize) -> bool,
  pub get_headers_size: unsafe extern "C" fn(*mut c_void, u32) -> usize,
  pub get_headers: unsafe extern "C" fn(*mut c_void, u32, *mut Header) -> bool,
  pub add_header: unsafe extern "C" fn(*mut c_void, u32, Buffer, Buffer) -> bool,
  pub send_response: unsafe extern "C" fn(*mut c_void, u32, *mut Header, usize, Buffer, Buffer),
}

pub struct Config {
  trace_path: String,
}

pub struct Recorder {
  trace_path: String,
  events: Vec<String>,
}

pub fn config_new(config: &[u8]) -> *mut c_void {
  Box::into_raw(Box::new(Config {
    trace_path: String::from_utf8_lossy(config).into_owned(),
  })) as *mut c_void
}

/// # Safety
/// `config` came from [`config_new`].
pub unsafe fn config_destroy(config: *mut c_void) {
  drop(Box::from_raw(config as *mut Config));
}

/// # Safety
/// `config` came from [`config_new`].
pub unsafe fn filter_new(config: *mut c_void) -> *mut c_void {
  let config = &*(config as *const Config);
  Box::into_raw(Box::new(Recorder {
    trace_path: config.trace_path.clone(),
    events: Vec::new(),
  })) as *mut c_void
}

/// # Safety
/// `filter` came from [`filter_new`].
pub unsafe fn filter_destroy(filter: *mut c_void) {
  drop(Box::from_raw(filter as *mut Recorder));
}

/// # Safety
/// `filter` came from [`filter_new`] and is not otherwise borrowed.
pub unsafe fn recorder<'a>(filter: *mut c_void) -> &'a mut Recorder {
  &mut *(filter as *mut Recorder)
}

/// Values that differ on every run are replaced, so traces from two runs compare equal.
fn render(cb: &Callbacks, envoy: *mut c_void, header_type: u32) -> String {
  let size = unsafe { (cb.get_headers_size)(envoy, header_type) };
  let mut headers = vec![
    Header {
      key_ptr: std::ptr::null(),
      key_length: 0,
      value_ptr: std::ptr::null(),
      value_length: 0,
    };
    size
  ];
  if size == 0 || !unsafe { (cb.get_headers)(envoy, header_type, headers.as_mut_ptr()) } {
    return "[]".to_string();
  }
  let fields: Vec<String> = headers
    .iter()
    .map(|h| {
      let (k, v) = unsafe {
        (
          Buffer {
            ptr: h.key_ptr,
            length: h.key_length,
          }
          .bytes(),
          Buffer {
            ptr: h.value_ptr,
            length: h.value_length,
          }
          .bytes(),
        )
      };
      let k = String::from_utf8_lossy(k);
      let v = match k.as_ref() {
        "x-request-id" | "x-envoy-upstream-service-time" | "date" => "*".into(),
        _ => String::from_utf8_lossy(v),
      };
      format!("{k}: {v}")
    })
    .collect();
  format!("[{}]", fields.join(", "))
}

impl Recorder {
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn request_headers(&mut self, cb: &Callbacks, envoy: *mut c_void, eos: bool) -> u32 {
    self.events.push(format!(
      "request_headers(eos={eos}) {}",
      render(cb, envoy, REQUEST_HEADERS)
    ));
    let mut deny = Buffer::NULL;
    let denied = unsafe {
      (cb.get_header)(
        envoy,
        REQUEST_HEADERS,
        Buffer::of(b"x-deny"),
        &mut deny,
        0,
        std::ptr::null_mut(),
      )
    };
    if denied {
      let status = deny_status(unsafe { deny.bytes() });
      let (k, v) = (b"x-denied", b"yes");
      let mut headers = [Header {
        key_ptr: k.as_ptr(),
        key_length: k.len(),
        value_ptr: v.as_ptr(),
        value_length: v.len(),
      }];
      unsafe {
        (cb.send_response)(
          envoy,
          status,
          headers.as_mut_ptr(),
          headers.len(),
          Buffer::of(b"denied"),
          Buffer::of(b"recorder_denied"),
        )
      };
      return STOP_ITERATION;
    }
    unsafe {
      (cb.add_header)(
        envoy,
        REQUEST_HEADERS,
        Buffer::of(b"x-recorder"),
        Buffer::of(b"1"),
      )
    };
    CONTINUE
  }

  pub fn request_body(&mut self, eos: bool) -> u32 {
    self.events.push(format!("request_body(eos={eos})"));
    CONTINUE
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn request_trailers(&mut self, cb: &Callbacks, envoy: *mut c_void) -> u32 {
    self.events.push(format!(
      "request_trailers {}",
      render(cb, envoy, REQUEST_TRAILERS)
    ));
    CONTINUE
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn response_headers(&mut self, cb: &Callbacks, envoy: *mut c_void, eos: bool) -> u32 {
    self.events.push(format!(
      "response_headers(eos={eos}) {}",
      render(cb, envoy, RESPONSE_HEADERS)
    ));
    unsafe {
      (cb.add_header)(
        envoy,
        RESPONSE_HEADERS,
        Buffer::of(b"x-recorder-resp"),
        Buffer::of(b"1"),
      )
    };
    CONTINUE
  }

  pub fn response_body(&mut self, eos: bool) -> u32 {
    self.events.push(format!("response_body(eos={eos})"));
    CONTINUE
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn response_trailers(&mut self, cb: &Callbacks, envoy: *mut c_void) -> u32 {
    self.events.push(format!(
      "response_trailers {}",
      render(cb, envoy, RESPONSE_TRAILERS)
    ));
    CONTINUE
  }

  pub fn local_reply(&mut self, code: u32, details: &[u8], reset_imminent: bool) -> u32 {
    self.events.push(format!(
      "local_reply({code}, {}, reset={reset_imminent})",
      String::from_utf8_lossy(details)
    ));
    CONTINUE
  }

  pub fn stream_complete(&mut self) {
    self.events.push("stream_complete".to_string());
    if self.trace_path.is_empty() {
      return;
    }
    let mut line = serde_json::to_vec(&self.events).unwrap_or_default();
    line.push(b'\n');
    let written = std::fs::OpenOptions::new()
      .create(true)
      .append(true)
      .open(&self.trace_path)
      .and_then(|mut f| f.write_all(&line));
    if let Err(e) = written {
      eprintln!("recorder: cannot write {}: {}", self.trace_path, e);
    }
  }
}

/// Exports the recorder's hooks and imports its callbacks with names starting with `$prefix`, for
/// example `"envoy_dynamic_module_"` or `"envoy_dynamic_module_v2_"`.
#[macro_export]
macro_rules! export_recorder {
  ($prefix:literal) => {
    #[allow(clippy::missing_safety_doc)]
    pub mod exports {
      use std::ffi::c_void;
      use std::os::raw::c_char;
      use $crate::{recorder, Buffer, Callbacks, Header};

      extern "C" {
        #[link_name = concat!($prefix, "callback_http_get_header")]
        fn get_header(
          envoy: *mut c_void,
          header_type: u32,
          key: Buffer,
          result: *mut Buffer,
          index: usize,
          size: *mut usize,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_headers_size")]
        fn get_headers_size(envoy: *mut c_void, header_type: u32) -> usize;
        #[link_name = concat!($prefix, "callback_http_get_headers")]
        fn get_headers(envoy: *mut c_void, header_type: u32, result: *mut Header) -> bool;
        #[link_name = concat!($prefix, "callback_http_add_header")]
        fn add_header(envoy: *mut c_void, header_type: u32, key: Buffer, value: Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_send_response")]
        fn send_response(
          envoy: *mut c_void,
          status: u32,
          headers: *mut Header,
          headers_size: usize,
          body: Buffer,
          details: Buffer,
        );
      }

      static CALLBACKS: Callbacks = Callbacks {
        get_header,
        get_headers_size,
        get_headers,
        add_header,
        send_response,
      };

      #[export_name = concat!($prefix, "on_program_init")]
      pub extern "C" fn program_init() -> *const c_char {
        $crate::ABI_VERSION.as_ptr() as *const c_char
      }

      #[export_name = concat!($prefix, "on_http_filter_config_new")]
      pub unsafe extern "C" fn config_new(
        _envoy: *mut c_void,
        _name: Buffer,
        config: Buffer,
      ) -> *mut c_void {
        $crate::config_new(config.bytes())
      }

      #[export_name = concat!($prefix, "on_http_filter_config_destroy")]
      pub unsafe extern "C" fn config_destroy(config: *mut c_void) {
        $crate::config_destroy(config)
      }

      #[export_name = concat!($prefix, "on_http_filter_new")]
      pub unsafe extern "C" fn filter_new(config: *mut c_void, _envoy: *mut c_void) -> *mut c_void {
        $crate::filter_new(config)
      }

      #[export_name = concat!($prefix, "on_http_filter_destroy")]
      pub unsafe extern "C" fn filter_destroy(filter: *mut c_void) {
        $crate::filter_destroy(filter)
      }

      #[export_name = concat!($prefix, "on_http_filter_request_headers")]
      pub unsafe extern "C" fn request_headers(
        envoy: *mut c_void,
        filter: *mut c_void,
        eos: bool,
      ) -> u32 {
        recorder(filter).request_headers(&CALLBACKS, envoy, eos)
      }

      #[export_name = concat!($prefix, "on_http_filter_request_body")]
      pub unsafe extern "C" fn request_body(
        _envoy: *mut c_void,
        filter: *mut c_void,
        eos: bool,
      ) -> u32 {
        recorder(filter).request_body(eos)
      }

      #[export_name = concat!($prefix, "on_http_filter_request_trailers")]
      pub unsafe extern "C" fn request_trailers(envoy: *mut c_void, filter: *mut c_void) -> u32 {
        recorder(filter).request_trailers(&CALLBACKS, envoy)
      }

      #[export_name = concat!($prefix, "on_http_filter_response_headers")]
      pub unsafe extern "C" fn response_headers(
        envoy: *mut c_void,
        filter: *mut c_void,
        eos: bool,
      ) -> u32 {
        recorder(filter).response_headers(&CALLBACKS, envoy, eos)
      }

      #[export_name = concat!($prefix, "on_http_filter_response_body")]
      pub unsafe extern "C" fn response_body(
        _envoy: *mut c_void,
        filter: *mut c_void,
        eos: bool,
      ) -> u32 {
        recorder(filter).response_body(eos)
      }

      #[export_name = concat!($prefix, "on_http_filter_response_trailers")]
      pub unsafe extern "C" fn response_trailers(envoy: *mut c_void, filter: *mut c_void) -> u32 {
        recorder(filter).response_trailers(&CALLBACKS, envoy)
      }

      #[export_name = concat!($prefix, "on_http_filter_local_reply")]
      pub unsafe extern "C" fn local_reply(
        _envoy: *mut c_void,
        filter: *mut c_void,
        code: u32,
        details: Buffer,
        reset_imminent: bool,
      ) -> u32 {
        recorder(filter).local_reply(code, details.bytes(), reset_imminent)
      }

      #[export_name = concat!($prefix, "on_http_filter_stream_complete")]
      pub unsafe extern "C" fn stream_complete(_envoy: *mut c_void, filter: *mut c_void) {
        recorder(filter).stream_complete()
      }

      // Envoy's HTTP filter requires these hooks. The recorder never starts what they report on.
      #[export_name = concat!($prefix, "on_http_filter_http_callout_done")]
      pub extern "C" fn http_callout_done() {}
      #[export_name = concat!($prefix, "on_http_filter_http_stream_headers")]
      pub extern "C" fn http_stream_headers() {}
      #[export_name = concat!($prefix, "on_http_filter_http_stream_data")]
      pub extern "C" fn http_stream_data() {}
      #[export_name = concat!($prefix, "on_http_filter_http_stream_trailers")]
      pub extern "C" fn http_stream_trailers() {}
      #[export_name = concat!($prefix, "on_http_filter_http_stream_complete")]
      pub extern "C" fn http_stream_complete() {}
      #[export_name = concat!($prefix, "on_http_filter_http_stream_reset")]
      pub extern "C" fn http_stream_reset() {}
      #[export_name = concat!($prefix, "on_http_filter_scheduled")]
      pub extern "C" fn scheduled() {}
      #[export_name = concat!($prefix, "on_http_filter_downstream_above_write_buffer_high_watermark")]
      pub extern "C" fn above_high_watermark() {}
      #[export_name = concat!($prefix, "on_http_filter_downstream_below_write_buffer_low_watermark")]
      pub extern "C" fn below_low_watermark() {}
    }
  };
}

/// The status of the reply to an `x-deny` request: the header's value if it is a final status,
/// or 403.
fn deny_status(value: &[u8]) -> u32 {
  std::str::from_utf8(value)
    .ok()
    .and_then(|v| v.parse().ok())
    .filter(|s| (200 .. 600).contains(s))
    .unwrap_or(403)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::cell::RefCell;

  #[test]
  fn x_deny_names_the_reply_status() {
    assert_eq!(deny_status(b"200"), 200);
    assert_eq!(deny_status(b"599"), 599);
    for v in [&b"1"[..], b"", b"abc", b"199", b"600", b"-200", b"\xff"] {
      assert_eq!(deny_status(v), 403, "{v:?}");
    }
  }

  thread_local! {
    static ADDED: RefCell<Vec<(u32, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    static SENT: RefCell<Option<u32>> = const { RefCell::new(None) };
  }

  // A fake host whose request headers are `DENY` when `envoy` is non-null and empty otherwise.
  const DENY: [(&[u8], &[u8]); 3] = [
    (b":path", b"/"),
    (b"x-deny", b"1"),
    (b"x-request-id", b"abc"),
  ];

  fn headers_of(envoy: *mut c_void, header_type: u32) -> &'static [(&'static [u8], &'static [u8])] {
    if envoy.is_null() || header_type != REQUEST_HEADERS {
      &[]
    } else {
      &DENY
    }
  }

  unsafe extern "C" fn get_header(
    envoy: *mut c_void,
    header_type: u32,
    key: Buffer,
    result: *mut Buffer,
    _index: usize,
    _size: *mut usize,
  ) -> bool {
    let found = headers_of(envoy, header_type)
      .iter()
      .find(|(k, _)| *k == key.bytes());
    if let Some((_, v)) = found {
      *result = Buffer::of(v);
    }
    found.is_some()
  }

  unsafe extern "C" fn get_headers_size(envoy: *mut c_void, header_type: u32) -> usize {
    headers_of(envoy, header_type).len()
  }

  unsafe extern "C" fn get_headers(envoy: *mut c_void, header_type: u32, out: *mut Header) -> bool {
    for (i, (k, v)) in headers_of(envoy, header_type).iter().enumerate() {
      *out.add(i) = Header {
        key_ptr: k.as_ptr(),
        key_length: k.len(),
        value_ptr: v.as_ptr(),
        value_length: v.len(),
      };
    }
    true
  }

  unsafe extern "C" fn add_header(
    _: *mut c_void,
    header_type: u32,
    key: Buffer,
    _: Buffer,
  ) -> bool {
    ADDED.with(|a| a.borrow_mut().push((header_type, key.bytes().to_vec())));
    true
  }

  unsafe extern "C" fn send_response(
    _: *mut c_void,
    status: u32,
    _: *mut Header,
    _: usize,
    _: Buffer,
    _: Buffer,
  ) {
    SENT.with(|s| *s.borrow_mut() = Some(status));
  }

  const CB: Callbacks = Callbacks {
    get_header,
    get_headers_size,
    get_headers,
    add_header,
    send_response,
  };

  fn recorder_writing_to(path: &std::path::Path) -> Recorder {
    Recorder {
      trace_path: path.to_string_lossy().into_owned(),
      events: Vec::new(),
    }
  }

  #[test]
  fn records_a_stream_and_writes_one_json_line() {
    let path = std::env::temp_dir().join(format!("recorder_trace_{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut r = recorder_writing_to(&path);
    let envoy = std::ptr::null_mut();
    assert_eq!(unsafe { r.request_headers(&CB, envoy, false) }, CONTINUE);
    assert_eq!(r.request_body(true), CONTINUE);
    assert_eq!(unsafe { r.response_headers(&CB, envoy, true) }, CONTINUE);
    assert_eq!(r.local_reply(503, b"d", false), CONTINUE);
    r.stream_complete();
    let line = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let events: Vec<String> = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(
      events,
      [
        "request_headers(eos=false) []",
        "request_body(eos=true)",
        "response_headers(eos=true) []",
        "local_reply(503, d, reset=false)",
        "stream_complete",
      ]
    );
    let added = ADDED.with(|a| a.borrow().clone());
    assert_eq!(
      added,
      [
        (REQUEST_HEADERS, b"x-recorder".to_vec()),
        (RESPONSE_HEADERS, b"x-recorder-resp".to_vec())
      ]
    );
  }

  #[test]
  fn denies_requests_with_x_deny_and_masks_request_ids() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    let envoy = std::ptr::dangling_mut::<c_void>();
    assert_eq!(
      unsafe { r.request_headers(&CB, envoy, true) },
      STOP_ITERATION
    );
    assert_eq!(SENT.with(|s| *s.borrow()), Some(403));
    assert_eq!(
      r.events,
      ["request_headers(eos=true) [:path: /, x-deny: 1, x-request-id: *]"]
    );
    // No trace path: nothing is written.
    r.stream_complete();
  }

  #[test]
  fn unwritable_trace_path_is_not_fatal() {
    let mut r = recorder_writing_to(std::path::Path::new("/nonexistent-dir/trace"));
    r.stream_complete();
    assert_eq!(r.events, ["stream_complete"]);
  }

  #[test]
  fn config_round_trip() {
    unsafe {
      let c = config_new(b"/tmp/x");
      let f = filter_new(c);
      assert_eq!(recorder(f).trace_path, "/tmp/x");
      filter_destroy(f);
      config_destroy(c);
    }
  }

  #[test]
  fn null_buffer_is_empty() {
    assert!(unsafe { Buffer::NULL.bytes() }.is_empty());
  }
}
