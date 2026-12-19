//! A test HTTP filter that records the hooks it sees and the headers in each, and appends one JSON
//! line per stream to the file named by its filter config. It adds `x-recorder: 1` to requests and
//! `x-recorder-resp: 1` to responses, and replies to requests with an `x-deny` header: with the
//! status it names, or 403. With `x-body: buffer` it buffers the request body and sends it on
//! bracketed, with `x-body: add` it adds a body to a headers-only request, and with `x-body: resp`
//! it buffers the response body and appends `!`, recording the bodies it sees; `x-body: hold`
//! does the same but also stops the response headers until the body is in; `x-body: watermark`
//! holds both bodies with `StopIterationAndWatermark` until they end. With
//! `x-buffer-limit` it records the stream's buffer limit and sets it to the header's value. With
//! `x-async: continue` or `x-async: reply` it stops the request headers and, from another thread,
//! schedules two events; the second continues the request or replies with a 202. With
//! `x-respond: [filter:]mode` the filter named, or `recorder`, answers the request itself:
//! `headers` with a 204, `full` with headers, a body and trailers, and `echo` with a 200 and the
//! request's body and trailers sent back as they come. With `x-control: phase:action,...` it
//! resets the stream (`reset`), goes away gracefully (`go-away`) or at once (`go-away-now`),
//! drains the connection when the stream ends (`drain`), or removes `x-control` and recreates the
//! stream (`recreate`), in the `request` or `response` headers
//! or when the stream `complete`s, and does nothing more once the stream is reset.
//! With `x-upstream-info` it records the upstream hosts, the downstream peer and the route's
//! cluster hosts. With `x-stats: n` it updates the metrics it defines, see
//! [`Recorder::update_metrics`]. See [`Recorder::metadata`] for the metadata, rerouting and
//! upstream host headers, [`Recorder::send_callout`] for `x-callout`,
//! [`Recorder::start_stream`] for `x-stream` and [`Recorder::use_span`] for `x-span`.
//!
//! The compatibility tests run it in both HCMs, so the same logic is exported under both symbol
//! namespaces by [`export_recorder!`]: `hcm_v2_recorder_v1` uses Envoy's `envoy_dynamic_module_*`
//! names, for Envoy's HTTP filter, and `hcm_v2_recorder_v2` the `envoy_dynamic_module_v2_*` names,
//! for HCM v2. It uses the ABI directly, so that neither module links an SDK, and only callbacks
//! that HCM v2 defines.

use std::ffi::c_void;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Returned from the program init hook.
pub const ABI_VERSION: &[u8] = b"v0.2.0\0";

/// `envoy_dynamic_module_type_timing_info_v2`: the timings, then whether each is available.
#[repr(C)]
pub struct Timing {
  pub values: [i64; 19],
  pub available: [bool; 19],
}

/// The names of `Timing`'s values, in order.
const TIMINGS: [&str; 19] = [
  "start_time",
  "downstream_connection_begin",
  "downstream_handshake_start",
  "downstream_handshake_complete",
  "last_downstream_header_rx_byte_received",
  "last_downstream_rx_byte_received",
  "upstream_connect_start",
  "upstream_connect_complete",
  "upstream_handshake_complete",
  "first_upstream_tx_byte_sent",
  "last_upstream_tx_byte_sent",
  "first_upstream_rx_byte_received",
  "first_upstream_rx_body_byte_received",
  "last_upstream_rx_byte_received",
  "first_downstream_tx_byte_sent",
  "last_downstream_tx_byte_sent",
  "last_downstream_ack_received",
  "request_complete",
  "downstream_connection_end",
];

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
const STOP_ITERATION_AND_BUFFER: u32 = 1;
const STOP_ITERATION_AND_WATERMARK: u32 = 2;
const STOP_ITERATION_NO_BUFFER: u32 = 3;
const RECEIVED_REQUEST_BODY: u32 = 0;
const BUFFERED_REQUEST_BODY: u32 = 1;
const RECEIVED_RESPONSE_BODY: u32 = 2;
const BUFFERED_RESPONSE_BODY: u32 = 3;

/// The callbacks the recorder uses, bound by [`export_recorder!`] to one symbol namespace.
pub struct Callbacks {
  pub get_header:
    unsafe extern "C" fn(*mut c_void, u32, Buffer, *mut Buffer, usize, *mut usize) -> bool,
  pub get_headers_size: unsafe extern "C" fn(*mut c_void, u32) -> usize,
  pub get_headers: unsafe extern "C" fn(*mut c_void, u32, *mut Header) -> bool,
  pub add_header: unsafe extern "C" fn(*mut c_void, u32, Buffer, Buffer) -> bool,
  pub set_header: unsafe extern "C" fn(*mut c_void, u32, Buffer, Buffer) -> bool,
  pub send_response: unsafe extern "C" fn(*mut c_void, u32, *mut Header, usize, Buffer, Buffer),
  pub get_body_chunks_size: unsafe extern "C" fn(*mut c_void, u32) -> usize,
  pub get_body_chunks: unsafe extern "C" fn(*mut c_void, u32, *mut Buffer) -> bool,
  pub append_body: unsafe extern "C" fn(*mut c_void, u32, Buffer) -> bool,
  pub drain_body: unsafe extern "C" fn(*mut c_void, u32, usize) -> bool,
  pub received_buffered_request_body: unsafe extern "C" fn(*mut c_void) -> bool,
  pub received_buffered_response_body: unsafe extern "C" fn(*mut c_void) -> bool,
  pub get_buffer_limit: unsafe extern "C" fn(*mut c_void) -> u64,
  pub set_buffer_limit: unsafe extern "C" fn(*mut c_void, u64),
  pub scheduler_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
  pub scheduler_commit: unsafe extern "C" fn(*mut c_void, u64),
  pub scheduler_delete: unsafe extern "C" fn(*mut c_void),
  pub continue_decoding: unsafe extern "C" fn(*mut c_void),
  pub get_most_specific_route_config: unsafe extern "C" fn(*mut c_void) -> *const c_void,
  pub clear_route_cache: unsafe extern "C" fn(*mut c_void),
  pub clear_route_cluster_cache: unsafe extern "C" fn(*mut c_void),
  pub set_upstream_override_host: unsafe extern "C" fn(*mut c_void, Buffer, bool) -> bool,
  pub set_dynamic_metadata_string: unsafe extern "C" fn(*mut c_void, Buffer, Buffer, Buffer),
  pub set_dynamic_metadata_number: unsafe extern "C" fn(*mut c_void, Buffer, Buffer, f64),
  pub set_dynamic_metadata_bool: unsafe extern "C" fn(*mut c_void, Buffer, Buffer, bool),
  pub add_dynamic_metadata_list_string:
    unsafe extern "C" fn(*mut c_void, Buffer, Buffer, Buffer) -> bool,
  pub add_dynamic_metadata_list_number:
    unsafe extern "C" fn(*mut c_void, Buffer, Buffer, f64) -> bool,
  pub get_metadata_string:
    unsafe extern "C" fn(*mut c_void, u32, Buffer, Buffer, *mut Buffer) -> bool,
  pub get_metadata_number: unsafe extern "C" fn(*mut c_void, u32, Buffer, Buffer, *mut f64) -> bool,
  pub get_metadata_list_size:
    unsafe extern "C" fn(*mut c_void, u32, Buffer, Buffer, *mut usize) -> bool,
  pub get_metadata_keys_count: unsafe extern "C" fn(*mut c_void, u32, Buffer) -> usize,
  pub get_metadata_keys: unsafe extern "C" fn(*mut c_void, u32, Buffer, *mut Buffer) -> bool,
  pub get_metadata_namespaces_count: unsafe extern "C" fn(*mut c_void, u32) -> usize,
  pub set_filter_state_bytes: unsafe extern "C" fn(*mut c_void, Buffer, Buffer) -> bool,
  pub get_filter_state_bytes: unsafe extern "C" fn(*mut c_void, Buffer, *mut Buffer) -> bool,
  pub set_filter_state_typed: unsafe extern "C" fn(*mut c_void, Buffer, Buffer) -> bool,
  pub get_filter_state_typed: unsafe extern "C" fn(*mut c_void, Buffer, *mut Buffer) -> bool,
  pub has_filter_state: unsafe extern "C" fn(*mut c_void, Buffer) -> bool,
  pub set_filter_state_value: unsafe extern "C" fn(*mut c_void, Buffer, Buffer, u32, u32) -> bool,
  pub set_filter_state_object: unsafe extern "C" fn(
    *mut c_void,
    Buffer,
    *mut c_void,
    Option<unsafe extern "C" fn(*mut c_void)>,
    u32,
  ) -> bool,
  pub get_filter_state_object: unsafe extern "C" fn(*mut c_void, Buffer) -> *mut c_void,
  pub get_attribute_string: unsafe extern "C" fn(*mut c_void, u32, *mut Buffer) -> bool,
  pub get_attribute_int: unsafe extern "C" fn(*mut c_void, u32, *mut u64) -> bool,
  pub get_attribute_bool: unsafe extern "C" fn(*mut c_void, u32, *mut bool) -> bool,
  pub get_timing_info: unsafe extern "C" fn(*mut c_void, *mut Timing),
  pub add_custom_flag: unsafe extern "C" fn(*mut c_void, Buffer),
  pub send_response_headers: unsafe extern "C" fn(*mut c_void, *mut Header, usize, bool),
  pub send_response_data: unsafe extern "C" fn(*mut c_void, Buffer, bool),
  pub send_response_trailers: unsafe extern "C" fn(*mut c_void, *mut Header, usize),
  pub reset_stream: unsafe extern "C" fn(*mut c_void, u32, Buffer),
  pub send_go_away_and_close: unsafe extern "C" fn(*mut c_void, bool),
  pub drain_connection_upon_completion: unsafe extern "C" fn(*mut c_void),
  pub get_upstream_remote_address: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> bool,
  pub get_upstream_hosts_attempted_size: unsafe extern "C" fn(*mut c_void) -> usize,
  pub get_upstream_hosts_attempted: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> bool,
  pub get_upstream_connection_ids_attempted_size: unsafe extern "C" fn(*mut c_void) -> usize,
  pub get_upstream_connection_ids_attempted: unsafe extern "C" fn(*mut c_void, *mut u64) -> bool,
  pub get_downstream_direct_remote_address: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> bool,
  pub get_cluster_host_count:
    unsafe extern "C" fn(*mut c_void, u32, *mut usize, *mut usize, *mut usize) -> bool,
  pub get_worker_index: unsafe extern "C" fn(*mut c_void) -> u32,
  pub recreate_stream: unsafe extern "C" fn(*mut c_void, *mut Header, usize) -> bool,
  pub http_callout:
    unsafe extern "C" fn(*mut c_void, *mut u64, Buffer, *mut Header, usize, Buffer, u64) -> u32,
  pub start_http_stream: StartHttpStreamFn,
  pub reset_http_stream: unsafe extern "C" fn(*mut c_void, u64),
  pub http_stream_send_data: unsafe extern "C" fn(*mut c_void, u64, Buffer, bool) -> bool,
  pub http_stream_send_trailers: unsafe extern "C" fn(*mut c_void, u64, *mut Header, usize) -> bool,
  pub define_counter: DefineMetricFn,
  pub define_gauge: DefineMetricFn,
  pub define_histogram: DefineMetricFn,
  pub increment_counter: UpdateMetricFn,
  pub increment_gauge: UpdateMetricFn,
  pub decrement_gauge: UpdateMetricFn,
  pub set_gauge: UpdateMetricFn,
  pub record_histogram_value: UpdateMetricFn,
  pub config_increment_counter: UpdateMetricFn,
  pub config_increment_gauge: UpdateMetricFn,
  pub config_decrement_gauge: UpdateMetricFn,
  pub config_set_gauge: UpdateMetricFn,
  pub config_record_histogram_value: UpdateMetricFn,
  pub config_scheduler_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
  pub config_scheduler_commit: unsafe extern "C" fn(*mut c_void, u64),
  pub config_scheduler_delete: unsafe extern "C" fn(*mut c_void),
  pub config_get_load_shed_point: unsafe extern "C" fn(*mut c_void, Buffer) -> *mut c_void,
  pub load_shed_point_should_shed_load: unsafe extern "C" fn(*mut c_void) -> bool,
  pub config_generic_secret_subscribe: unsafe extern "C" fn(*mut c_void, Buffer, Buffer) -> usize,
  pub config_get_generic_secret: GetSecretFn,
  pub get_generic_secret: GetSecretFn,
  pub get_active_span: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
  pub span_set_tag: unsafe extern "C" fn(*mut c_void, Buffer, Buffer),
  pub span_set_tag_batch: unsafe extern "C" fn(*mut c_void, *const Header, usize),
  pub span_set_operation: unsafe extern "C" fn(*mut c_void, Buffer),
  pub span_log: unsafe extern "C" fn(*mut c_void, *mut c_void, Buffer),
  pub span_set_sampled: unsafe extern "C" fn(*mut c_void, bool),
  pub span_disable_local_decision: unsafe extern "C" fn(*mut c_void),
  pub span_get_baggage: unsafe extern "C" fn(*mut c_void, Buffer, *mut Buffer) -> bool,
  pub span_set_baggage: unsafe extern "C" fn(*mut c_void, Buffer, Buffer),
  pub span_get_trace_id: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> bool,
  pub span_get_span_id: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> bool,
  pub span_is_sampled: unsafe extern "C" fn(*mut c_void) -> bool,
  pub span_spawn_child: unsafe extern "C" fn(*mut c_void, *mut c_void, Buffer) -> *mut c_void,
  pub child_span_finish: unsafe extern "C" fn(*mut c_void),
  pub set_socket_option_int: unsafe extern "C" fn(*mut c_void, i64, i64, u32, u32, i64) -> bool,
  pub get_socket_option_int:
    unsafe extern "C" fn(*mut c_void, i64, i64, u32, u32, *mut i64) -> bool,
}

/// Defines a metric of a filter config: its name and labels, and where its ID goes.
pub type StartHttpStreamFn =
  unsafe extern "C" fn(*mut c_void, *mut u64, Buffer, *mut Header, usize, Buffer, bool, u64) -> u32;
pub type DefineMetricFn =
  unsafe extern "C" fn(*mut c_void, Buffer, *mut Buffer, usize, *mut usize) -> u32;
/// Updates a filter's metric by its ID, with label values.
pub type UpdateMetricFn = unsafe extern "C" fn(*mut c_void, usize, *mut Buffer, usize, u64) -> u32;

const METRICS_SUCCESS: u32 = 0;

const METADATA_DYNAMIC: u32 = 0;
const METADATA_ROUTE: u32 = 1;

const LIFE_SPAN_FILTER_CHAIN: u32 = 0;
const LIFE_SPAN_REQUEST: u32 = 1;
const LIFE_SPAN_CONNECTION: u32 = 2;

/// The keys the recorder stores filter state under.
const FILTER_STATE_KEYS: [&[u8]; 8] = [
  b"recorder.fs",
  b"envoy.string",
  b"envoy.hashable_string",
  b"envoy.bool",
  b"recorder.req",
  b"recorder.conn",
  b"recorder.obj",
  b"recorder.missing",
];

/// The last attribute ID, `UpstreamProtocol`.
const LAST_ATTRIBUTE: u32 = 70;
/// `request.id`, which is random.
const REQUEST_ID: u32 = 9;
/// The addresses whose ports differ between listeners or connections.
const ADDRESSES_WITH_VOLATILE_PORTS: [u32; 3] = [24, 26, 51];
/// `source.port`, `destination.port` and `connection.id`.
const VOLATILE_INTS: [u32; 3] = [25, 27, 28];
/// `response.total_size`, which counts the digits of the upstream service time.
const RESPONSE_TOTAL_SIZE: u32 = 22;

/// What `get_attribute_*` give for every attribute ID, with values that differ between listeners
/// or connections masked, and the response's total size without the upstream service time.
///
/// # Safety
/// `envoy` is the Envoy pointer of the filter, valid for `cb`.
fn masked_request_id(id: &str) -> String {
  match id.as_bytes().get(14) {
    Some(reason) if id.len() == 36 => format!("*{}", *reason as char),
    _ => "*".to_string(),
  }
}

unsafe fn attributes(cb: &Callbacks, envoy: *mut c_void) -> String {
  let getters = Getters {
    string: cb.get_attribute_string,
    int: cb.get_attribute_int,
    boolean: cb.get_attribute_bool,
    header: cb.get_header,
  };
  attributes_of(&getters, envoy)
}

/// The attribute getters and the header getter of an HTTP filter or of a formatter.
struct Getters {
  string: unsafe extern "C" fn(*mut c_void, u32, *mut Buffer) -> bool,
  int: unsafe extern "C" fn(*mut c_void, u32, *mut u64) -> bool,
  boolean: unsafe extern "C" fn(*mut c_void, u32, *mut bool) -> bool,
  header: unsafe extern "C" fn(*mut c_void, u32, Buffer, *mut Buffer, usize, *mut usize) -> bool,
}

/// [`attributes`], with the getters of `cb`.
///
/// # Safety
/// `envoy` is valid for the getters.
unsafe fn attributes_of(cb: &Getters, envoy: *mut c_void) -> String {
  let mut shown = Vec::new();
  for id in 0 ..= LAST_ATTRIBUTE {
    let mut s = Buffer::NULL;
    if (cb.string)(envoy, id, &mut s) {
      let mut v = String::from_utf8_lossy(s.bytes()).into_owned();
      if id == REQUEST_ID {
        v = masked_request_id(&v);
      } else if ADDRESSES_WITH_VOLATILE_PORTS.contains(&id) {
        if let Some(i) = v.rfind(':') {
          v.replace_range(i + 1 .., "*");
        }
      }
      shown.push(format!("{id}={v}"));
    }
    let mut n = 0;
    if (cb.int)(envoy, id, &mut n) {
      if id == RESPONSE_TOTAL_SIZE {
        let mut time = Buffer::NULL;
        if (cb.header)(
          envoy,
          RESPONSE_HEADERS,
          Buffer::of(b"x-envoy-upstream-service-time"),
          &mut time,
          0,
          std::ptr::null_mut(),
        ) {
          n = n.saturating_sub(time.length as u64);
        }
      }
      let v = if VOLATILE_INTS.contains(&id) {
        "*".to_string()
      } else {
        n.to_string()
      };
      shown.push(format!("{id}#{v}"));
    }
    let mut b = false;
    if (cb.boolean)(envoy, id, &mut b) {
      shown.push(format!("{id}?{b}"));
    }
  }
  shown.join(" ")
}

/// What the filter state getter, typed when `typed`, gives for `key`, or `-`.
///
/// # Safety
/// `envoy` is the Envoy pointer of the filter, valid for `cb`.
unsafe fn filter_state(cb: &Callbacks, envoy: *mut c_void, key: &[u8], typed: bool) -> String {
  let get = if typed {
    cb.get_filter_state_typed
  } else {
    cb.get_filter_state_bytes
  };
  let mut value = Buffer::NULL;
  if get(envoy, Buffer::of(key), &mut value) {
    String::from_utf8_lossy(value.bytes()).into_owned()
  } else {
    "-".to_string()
  }
}

/// Frees an object the recorder stored in the filter state.
unsafe extern "C" fn drop_filter_state_object(object: *mut c_void) {
  drop(Box::from_raw(object.cast::<Vec<u8>>()));
}

/// The value of request header `name`, if the request has it.
///
/// # Safety
/// `envoy` is the Envoy pointer of the filter, valid for `cb`.
/// Headers for the ABI, borrowing `pairs`.
fn header_vector(pairs: &[(&[u8], &[u8])]) -> Vec<Header> {
  pairs
    .iter()
    .map(|(k, v)| Header {
      key_ptr: k.as_ptr(),
      key_length: k.len(),
      value_ptr: v.as_ptr(),
      value_length: v.len(),
    })
    .collect()
}

/// Headers a hook was handed, as `name: value` with the upstream service time masked, and whether
/// they have a 200 status.
unsafe fn shown_headers(headers: *const Header, size: usize) -> (String, bool) {
  let mut shown = Vec::new();
  let mut ok = false;
  if !headers.is_null() {
    for i in 0 .. size {
      let h = &*headers.add(i);
      let k = Buffer {
        ptr: h.key_ptr,
        length: h.key_length,
      }
      .bytes();
      let v = Buffer {
        ptr: h.value_ptr,
        length: h.value_length,
      }
      .bytes();
      ok |= k == b":status" && v == b"200";
      let v = if k == b"x-envoy-upstream-service-time" {
        "*".into()
      } else {
        String::from_utf8_lossy(v)
      };
      shown.push(format!("{}: {v}", String::from_utf8_lossy(k)));
    }
  }
  (shown.join(", "), ok)
}

/// An HTTP stream the request asked for with `x-stream`.
#[derive(Default)]
struct Stream {
  spec: Vec<u8>,
  /// `x-stream-body`, which makes the request a POST.
  body: Vec<u8>,
  /// `x-stream-open`: the request goes on after the body with more of it and trailers.
  open: bool,
  /// `x-stream-reset`: where the recorder resets the stream, at its `start` or on its `headers`.
  reset_at: Vec<u8>,
  ok: bool,
  received: Vec<u8>,
}

unsafe fn request_header(cb: &Callbacks, envoy: *mut c_void, name: &[u8]) -> Option<Vec<u8>> {
  let mut value = Buffer::NULL;
  (cb.get_header)(
    envoy,
    REQUEST_HEADERS,
    Buffer::of(name),
    &mut value,
    0,
    std::ptr::null_mut(),
  )
  .then(|| value.bytes().to_vec())
}

/// The string at `key` of namespace `ns` in the metadata of `source`, or `-`.
///
/// # Safety
/// `envoy` is the Envoy pointer of the filter, valid for `cb`.
unsafe fn metadata_string(
  cb: &Callbacks,
  envoy: *mut c_void,
  source: u32,
  ns: &[u8],
  key: &[u8],
) -> String {
  let mut value = Buffer::NULL;
  if (cb.get_metadata_string)(envoy, source, Buffer::of(ns), Buffer::of(key), &mut value) {
    String::from_utf8_lossy(value.bytes()).into_owned()
  } else {
    "-".to_string()
  }
}

/// The keys of namespace `ns` in the metadata of `source`, sorted, or `-` without the namespace.
///
/// # Safety
/// `envoy` is the Envoy pointer of the filter, valid for `cb`.
unsafe fn metadata_keys(cb: &Callbacks, envoy: *mut c_void, source: u32, ns: &[u8]) -> String {
  let n = (cb.get_metadata_keys_count)(envoy, source, Buffer::of(ns));
  let mut keys = vec![Buffer::NULL; n];
  if !(cb.get_metadata_keys)(envoy, source, Buffer::of(ns), keys.as_mut_ptr()) {
    return "-".to_string();
  }
  let mut keys: Vec<_> = keys
    .iter()
    .map(|k| String::from_utf8_lossy(k.bytes()).into_owned())
    .collect();
  keys.sort();
  keys.join(",")
}

/// The body of `body_type`, if the running hook has it.
///
/// # Safety
/// `envoy` is the Envoy pointer of the filter, valid for `cb`.
unsafe fn body(cb: &Callbacks, envoy: *mut c_void, body_type: u32) -> Option<Vec<u8>> {
  let n = (cb.get_body_chunks_size)(envoy, body_type);
  let mut chunks = vec![Buffer::NULL; n];
  if !(cb.get_body_chunks)(envoy, body_type, chunks.as_mut_ptr()) {
    return None;
  }
  Some(chunks.iter().flat_map(|c| c.bytes().to_vec()).collect())
}

fn shown(body: &Option<Vec<u8>>) -> String {
  body
    .as_ref()
    .map_or("-".to_string(), |b| String::from_utf8_lossy(b).into_owned())
}

/// Reads the generic secret of an ID through a configuration's or a filter's Envoy pointer.
pub type GetSecretFn = unsafe extern "C" fn(*mut c_void, usize, *mut Buffer) -> bool;

pub struct Config {
  name: String,
  trace_path: String,
  metrics: Metrics,
  /// The generic secrets the configuration asked for, with the IDs it got.
  secrets: Arc<Vec<(String, usize)>>,
  /// The configuration's Envoy pointer, which metrics are updated through with `x-config-stats`.
  envoy: *mut c_void,
  scheduler: *mut c_void,
  /// What happened to the configuration: its load shed point and the events it scheduled.
  events: Arc<Mutex<Vec<String>>>,
}

/// The IDs of the recorder's metrics `recorder.<name>.streams`, `recorder.<name>.active` and
/// `recorder.<name>.sizes`, and of the gauge `recorder_set.<name>`, if defining them succeeded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
  streams: Option<usize>,
  active: Option<usize>,
  sizes: Option<usize>,
  set: Option<usize>,
}

pub struct Recorder {
  /// The filter name; traces of filters not named `recorder` start with it.
  name: String,
  trace_path: String,
  events: Vec<String>,
  /// The request's `x-body` header.
  body_mode: Vec<u8>,
  /// The request's `x-async` header.
  async_mode: Vec<u8>,
  /// The request has `x-timing`.
  timing: bool,
  /// How this filter answers the request itself, from `x-respond`.
  respond: Vec<u8>,
  /// The request has `x-upstream-info`.
  upstream_info: bool,
  metrics: Metrics,
  /// The request's `x-callout` header.
  callout: Vec<u8>,
  /// The request's `x-callout-body` header.
  callout_body: Vec<u8>,
  /// How many more callouts to send.
  callouts_left: u32,
  /// The request's `x-stream` header, and what the stream's response brought.
  stream: Stream,
  /// The configuration's Envoy pointer and events.
  config_envoy: *mut c_void,
  config_events: Arc<Mutex<Vec<String>>>,
  /// The generic secrets the configuration asked for, with the IDs it got.
  secrets: Arc<Vec<(String, usize)>>,
}

/// # Safety
/// `envoy` is the Envoy pointer of the filter config, valid for `cb`.
pub unsafe fn config_new(
  cb: &Callbacks,
  envoy: *mut c_void,
  name: &[u8],
  config: &[u8],
) -> *mut c_void {
  let name = String::from_utf8_lossy(name).into_owned();
  let define = |f: DefineMetricFn, metric: String| {
    let mut id = 0;
    let result = f(
      envoy,
      Buffer::of(metric.as_bytes()),
      std::ptr::null_mut(),
      0,
      &mut id,
    );
    (result == METRICS_SUCCESS).then_some(id)
  };
  let metrics = Metrics {
    streams: define(cb.define_counter, format!("recorder.{name}.streams")),
    active: define(cb.define_gauge, format!("recorder.{name}.active")),
    sizes: define(cb.define_histogram, format!("recorder.{name}.sizes")),
    set: define(cb.define_gauge, format!("recorder_set.{name}")),
  };
  let scheduler = (cb.config_scheduler_new)(envoy);
  (cb.config_scheduler_commit)(scheduler, 1);
  let point =
    (cb.config_get_load_shed_point)(envoy, Buffer::of(b"envoy.load_shed_points.recorder"));
  let mut events = vec![format!(
    "load_shed_point={} shed={}",
    if point.is_null() { "none" } else { "some" },
    (cb.load_shed_point_should_shed_load)(point)
  )];
  // The configuration is the path of the trace file, and then a line `secret <name>` for each
  // static generic secret to subscribe to and `secret <name> <config source>` for each that comes
  // from the config source of that JSON.
  let config = String::from_utf8_lossy(config).into_owned();
  let mut lines = config.lines();
  let trace_path = lines.next().unwrap_or_default().to_string();
  let mut secrets = Vec::new();
  for line in lines {
    let Some(secret) = line.trim().strip_prefix("secret ") else {
      continue;
    };
    let (secret_name, source) = secret.split_once(' ').unwrap_or((secret, ""));
    let id = (cb.config_generic_secret_subscribe)(
      envoy,
      Buffer::of(secret_name.as_bytes()),
      Buffer::of(source.as_bytes()),
    );
    let now = read_secret(cb.config_get_generic_secret, envoy, id);
    events.push(format!("secret {secret_name} id={id} now={now}"));
    secrets.push((secret_name.to_string(), id));
  }
  Box::into_raw(Box::new(Config {
    name,
    trace_path,
    metrics,
    secrets: Arc::new(secrets),
    envoy,
    scheduler,
    events: Arc::new(Mutex::new(events)),
  })) as *mut c_void
}

/// Records the event the configuration scheduled.
///
/// # Safety
/// `config` came from [`config_new`].
pub unsafe fn config_scheduled(config: *mut c_void, event_id: u64) {
  let config = &*(config as *const Config);
  lock(&config.events).push(format!("config_scheduled({event_id})"));
}

/// The generic secret `id` as `get` gives it for `envoy`, or `none` if it gives none.
///
/// # Safety
/// `envoy` is the Envoy pointer that `get` takes.
unsafe fn read_secret(get: GetSecretFn, envoy: *mut c_void, id: usize) -> String {
  let mut value = Buffer::NULL;
  match get(envoy, id, &mut value) {
    true => format!("{:?}", String::from_utf8_lossy(value.bytes())),
    false => "none".to_string(),
  }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A route's configuration: `name:config`, which the recorder records.
pub fn per_route_config_new(name: &[u8], config: &[u8]) -> *const c_void {
  let text = format!(
    "{}:{}",
    String::from_utf8_lossy(name),
    String::from_utf8_lossy(config)
  );
  Box::into_raw(Box::new(text)) as *const c_void
}

/// # Safety
/// `config` came from [`per_route_config_new`].
pub unsafe fn per_route_config_destroy(config: *const c_void) {
  drop(Box::from_raw(config as *mut String));
}

/// # Safety
/// `config` came from [`config_new`] with `cb`.
pub unsafe fn config_destroy(cb: &Callbacks, config: *mut c_void) {
  let config = Box::from_raw(config as *mut Config);
  (cb.config_scheduler_delete)(config.scheduler);
}

/// # Safety
/// `config` came from [`config_new`].
pub unsafe fn filter_new(config: *mut c_void) -> *mut c_void {
  let config = &*(config as *const Config);
  Box::into_raw(Box::new(Recorder {
    name: config.name.clone(),
    trace_path: config.trace_path.clone(),
    events: Vec::new(),
    body_mode: Vec::new(),
    async_mode: Vec::new(),
    timing: false,
    respond: Vec::new(),
    upstream_info: false,
    metrics: config.metrics,
    callout: Vec::new(),
    callout_body: Vec::new(),
    callouts_left: 0,
    stream: Stream::default(),
    config_envoy: config.envoy,
    config_events: config.events.clone(),
    secrets: config.secrets.clone(),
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
        "x-request-id" => masked_request_id(&String::from_utf8_lossy(v)).into(),
        "x-envoy-upstream-service-time" | "date" => "*".into(),
        // How long the bandwidth limit filter saw a body take, not how long it held it.
        _ if k.ends_with("bandwidth-request-delay-ms")
          || k.ends_with("bandwidth-response-delay-ms") =>
        {
          "*".into()
        },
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
    self.attributes(cb, envoy, "request");
    self.timing = request_header(cb, envoy, b"x-timing").is_some();
    self.record_timing(cb, envoy, "request");
    if let Some(flags) = request_header(cb, envoy, b"x-custom-flag") {
      for flag in flags.split(|&b| b == b',') {
        (cb.add_custom_flag)(envoy, Buffer::of(flag));
      }
    }
    self.upstream_info = request_header(cb, envoy, b"x-upstream-info").is_some();
    self.record_upstream_info(cb, envoy, "request");
    if let Some(n) = request_header(cb, envoy, b"x-stats") {
      self.update_metrics(cb, envoy, &n);
    }
    if let Some(n) = request_header(cb, envoy, b"x-config-stats") {
      self.update_config_metrics(cb, &n);
    }
    if request_header(cb, envoy, b"x-config-events").is_some() {
      let events = lock(&self.config_events).join(", ");
      self.events.push(format!("config_events [{events}]"));
    }
    if request_header(cb, envoy, b"x-socket-option").is_some() {
      self.socket_option(cb, envoy);
    }
    if request_header(cb, envoy, b"x-secrets").is_some() {
      self.read_secrets(cb, envoy);
    }
    if let Some(ops) = request_header(cb, envoy, b"x-span") {
      self.use_span(cb, envoy, &ops);
    }
    if self.control(cb, envoy, b"request") {
      return STOP_ITERATION;
    }
    let route_config = unsafe { (cb.get_most_specific_route_config)(envoy) };
    if !route_config.is_null() {
      let text = unsafe { &*(route_config as *const String) };
      self.events.push(format!("route_config={text}"));
    }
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
    if self.respond(cb, envoy, eos) {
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
    self.filter_state(cb, envoy);
    self.metadata(cb, envoy);
    let mut limit = Buffer::NULL;
    if (cb.get_header)(
      envoy,
      REQUEST_HEADERS,
      Buffer::of(b"x-buffer-limit"),
      &mut limit,
      0,
      std::ptr::null_mut(),
    ) {
      let limit = std::str::from_utf8(limit.bytes())
        .ok()
        .and_then(|l| l.parse().ok());
      if let Some(limit) = limit {
        self
          .events
          .push(format!("buffer_limit={}", (cb.get_buffer_limit)(envoy)));
        (cb.set_buffer_limit)(envoy, limit);
      }
    }
    let mut callout = Buffer::NULL;
    if (cb.get_header)(
      envoy,
      REQUEST_HEADERS,
      Buffer::of(b"x-callout"),
      &mut callout,
      0,
      std::ptr::null_mut(),
    ) {
      self.callout = callout.bytes().to_vec();
      let mut again = Buffer::NULL;
      self.callouts_left = if (cb.get_header)(
        envoy,
        REQUEST_HEADERS,
        Buffer::of(b"x-callout-again"),
        &mut again,
        0,
        std::ptr::null_mut(),
      ) {
        2
      } else {
        1
      };
      let mut body = Buffer::NULL;
      if (cb.get_header)(
        envoy,
        REQUEST_HEADERS,
        Buffer::of(b"x-callout-body"),
        &mut body,
        0,
        std::ptr::null_mut(),
      ) {
        self.callout_body = body.bytes().to_vec();
      }
      if self.send_callout(cb, envoy) {
        return STOP_ITERATION;
      }
    }
    if let Some(spec) = request_header(cb, envoy, b"x-stream") {
      self.stream = Stream {
        spec,
        body: request_header(cb, envoy, b"x-stream-body").unwrap_or_default(),
        open: request_header(cb, envoy, b"x-stream-open").is_some(),
        reset_at: request_header(cb, envoy, b"x-stream-reset").unwrap_or_default(),
        ..Default::default()
      };
      if self.start_stream(cb, envoy) {
        return STOP_ITERATION;
      }
    }
    let mut async_mode = Buffer::NULL;
    if (cb.get_header)(
      envoy,
      REQUEST_HEADERS,
      Buffer::of(b"x-async"),
      &mut async_mode,
      0,
      std::ptr::null_mut(),
    ) {
      self.async_mode = async_mode.bytes().to_vec();
      let scheduler = (cb.scheduler_new)(envoy) as usize;
      let (commit, delete) = (cb.scheduler_commit, cb.scheduler_delete);
      std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let scheduler = scheduler as *mut c_void;
        commit(scheduler, 1);
        commit(scheduler, 2);
        delete(scheduler);
      });
      return STOP_ITERATION;
    }
    let mut mode = Buffer::NULL;
    if (cb.get_header)(
      envoy,
      REQUEST_HEADERS,
      Buffer::of(b"x-body"),
      &mut mode,
      0,
      std::ptr::null_mut(),
    ) {
      self.body_mode = mode.bytes().to_vec();
    }
    match &self.body_mode[..] {
      b"buffer" => {
        (cb.set_header)(
          envoy,
          REQUEST_HEADERS,
          Buffer::of(b"content-length"),
          Buffer::NULL,
        );
      },
      b"add" => {
        let added = (cb.append_body)(envoy, BUFFERED_REQUEST_BODY, Buffer::of(b"added"));
        self.events.push(format!("append_body(added)={added}"));
      },
      _ => {},
    }
    CONTINUE
  }

  /// With `x-timing`, records which timings are available in `phase`.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn record_timing(&mut self, cb: &Callbacks, envoy: *mut c_void, phase: &str) {
    if !self.timing {
      return;
    }
    let mut timing = Timing {
      values: [0; 19],
      available: [false; 19],
    };
    (cb.get_timing_info)(envoy, &mut timing);
    let available: Vec<_> = TIMINGS
      .iter()
      .zip(timing.available)
      .filter(|(_, a)| *a)
      .map(|(n, _)| *n)
      .collect();
    self
      .events
      .push(format!("timing({phase}) {}", available.join(" ")));
  }

  /// With `x-attributes`, records the attributes as of the `phase` headers.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn attributes(&mut self, cb: &Callbacks, envoy: *mut c_void, phase: &str) {
    if request_header(cb, envoy, b"x-attributes").is_some() {
      self
        .events
        .push(format!("attributes({phase}) {}", attributes(cb, envoy)));
    }
  }

  /// With `x-filter-state`, stores its value under keys of each life span and records what the
  /// setters return. With it or `x-filter-state-read`, records what the getters give, which shows
  /// what requests before this one on the connection stored.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn filter_state(&mut self, cb: &Callbacks, envoy: *mut c_void) {
    let key = Buffer::of;
    let value = request_header(cb, envoy, b"x-filter-state");
    if let Some(value) = &value {
      let v = Buffer::of(value);
      let set = [
        (cb.set_filter_state_bytes)(envoy, key(b"recorder.fs"), v),
        (cb.set_filter_state_typed)(envoy, key(b"envoy.string"), v),
        (cb.set_filter_state_typed)(envoy, key(b"envoy.hashable_string"), v),
        (cb.set_filter_state_typed)(envoy, key(b"envoy.bool"), v),
        (cb.set_filter_state_value)(envoy, key(b"recorder.req"), v, LIFE_SPAN_REQUEST, 0),
        (cb.set_filter_state_value)(envoy, key(b"recorder.conn"), v, LIFE_SPAN_CONNECTION, 0),
        (cb.set_filter_state_value)(envoy, key(b"recorder.fs"), v, LIFE_SPAN_REQUEST, 0),
        (cb.set_filter_state_bytes)(envoy, key(b"recorder.conn"), v),
        (cb.set_filter_state_value)(envoy, key(b"recorder.fs"), v, LIFE_SPAN_CONNECTION, 0),
      ];
      let object = Box::into_raw(Box::new(value.clone())).cast::<c_void>();
      let stored = (cb.set_filter_state_object)(
        envoy,
        key(b"recorder.obj"),
        object,
        Some(drop_filter_state_object),
        LIFE_SPAN_FILTER_CHAIN,
      );
      let borrowed = (cb.get_filter_state_object)(envoy, key(b"recorder.obj")) == object;
      let missing = (cb.get_filter_state_object)(envoy, key(b"recorder.fs")).is_null();
      self.events.push(format!(
        "filter_state set={set:?} object={stored}:{borrowed}:{missing}"
      ));
    }
    if value.is_none() && request_header(cb, envoy, b"x-filter-state-read").is_none() {
      return;
    }
    let read: Vec<_> = FILTER_STATE_KEYS
      .iter()
      .map(|k| {
        format!(
          "{}={}/{}/{}",
          String::from_utf8_lossy(k),
          filter_state(cb, envoy, k, false),
          filter_state(cb, envoy, k, true),
          (cb.has_filter_state)(envoy, key(k)),
        )
      })
      .collect();
    self.events.push(format!("filter_state {}", read.join(" ")));
  }

  /// With `x-metadata`, sets dynamic metadata under `recorder` and records what the metadata
  /// callbacks give back, and the route's metadata under `route`. With `x-lb-version`, sets the
  /// `version` that the subset load balancer matches; with `x-reroute`, then clears the route
  /// cache. With `x-refresh-cluster`, sets `x-cluster` to its value and refreshes the route's
  /// cluster. With `x-override-host`, sends the request to that host, strictly with
  /// `x-override-strict`.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn metadata(&mut self, cb: &Callbacks, envoy: *mut c_void) {
    let ns = Buffer::of(b"recorder");
    if let Some(tag) = request_header(cb, envoy, b"x-metadata") {
      let route_before = metadata_string(cb, envoy, METADATA_ROUTE, b"route", b"k");
      (cb.set_dynamic_metadata_string)(envoy, ns, Buffer::of(b"tag"), Buffer::of(&tag));
      (cb.set_dynamic_metadata_number)(envoy, ns, Buffer::of(b"n"), 1.5);
      (cb.set_dynamic_metadata_bool)(envoy, ns, Buffer::of(b"b"), true);
      let listed =
        (cb.add_dynamic_metadata_list_string)(envoy, ns, Buffer::of(b"l"), Buffer::of(b"x"))
          && (cb.add_dynamic_metadata_list_number)(envoy, ns, Buffer::of(b"l"), 2.0);
      let not_a_list = (cb.add_dynamic_metadata_list_number)(envoy, ns, Buffer::of(b"tag"), 1.0);
      let mut n = 0.0;
      let got_n = (cb.get_metadata_number)(envoy, METADATA_DYNAMIC, ns, Buffer::of(b"n"), &mut n);
      let mut size = 0;
      (cb.get_metadata_list_size)(envoy, METADATA_DYNAMIC, ns, Buffer::of(b"l"), &mut size);
      let wrong_type =
        (cb.get_metadata_number)(envoy, METADATA_DYNAMIC, ns, Buffer::of(b"tag"), &mut n);
      self.events.push(format!(
        "metadata tag={} n={got_n}:{n} keys={} list={listed}:{size} not_a_list={not_a_list} \
         wrong_type={wrong_type} route={route_before} route_keys={} route_namespaces={} \
         cluster_namespaces={}",
        metadata_string(cb, envoy, METADATA_DYNAMIC, b"recorder", b"tag"),
        metadata_keys(cb, envoy, METADATA_DYNAMIC, b"recorder"),
        metadata_keys(cb, envoy, METADATA_ROUTE, b"route"),
        (cb.get_metadata_namespaces_count)(envoy, METADATA_ROUTE),
        (cb.get_metadata_namespaces_count)(envoy, 2),
      ));
    }
    if let Some(version) = request_header(cb, envoy, b"x-lb-version") {
      (cb.set_dynamic_metadata_string)(
        envoy,
        Buffer::of(b"envoy.lb"),
        Buffer::of(b"version"),
        Buffer::of(&version),
      );
    }
    if request_header(cb, envoy, b"x-reroute").is_some() {
      (cb.clear_route_cache)(envoy);
      self.events.push(format!(
        "rerouted route={}",
        metadata_string(cb, envoy, METADATA_ROUTE, b"route", b"k")
      ));
    }
    if let Some(cluster) = request_header(cb, envoy, b"x-refresh-cluster") {
      (cb.set_header)(
        envoy,
        REQUEST_HEADERS,
        Buffer::of(b"x-cluster"),
        Buffer::of(&cluster),
      );
      (cb.clear_route_cluster_cache)(envoy);
    }
    if let Some(host) = request_header(cb, envoy, b"x-override-host") {
      let strict = request_header(cb, envoy, b"x-override-strict").is_some();
      let set = (cb.set_upstream_override_host)(envoy, Buffer::of(&host), strict);
      self.events.push(format!("override_host={set}"));
    }
  }

  /// Runs the stream controls `x-control` asks for in `phase`, and says whether one reset the
  /// stream.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn control(&mut self, cb: &Callbacks, envoy: *mut c_void, phase: &[u8]) -> bool {
    let Some(value) = request_header(cb, envoy, b"x-control") else {
      return false;
    };
    for item in value.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
      let Some(action) = item.strip_prefix(phase).and_then(|a| a.strip_prefix(b":")) else {
        continue;
      };
      self
        .events
        .push(format!("control({})", String::from_utf8_lossy(item)));
      match action {
        b"reset" => {
          (cb.reset_stream)(envoy, 0, Buffer::of(b"recorder_reset"));
          return true;
        },
        b"go-away" => (cb.send_go_away_and_close)(envoy, true),
        b"go-away-now" => {
          (cb.send_go_away_and_close)(envoy, false);
          return true;
        },
        b"drain" => (cb.drain_connection_upon_completion)(envoy),
        b"recreate" => {
          // The stream that takes this one's place does not do the same, nor does it store what
          // this one stored again: it shows what it was left.
          for name in [&b"x-control"[..], b"x-filter-state"] {
            (cb.set_header)(envoy, REQUEST_HEADERS, Buffer::of(name), Buffer::NULL);
          }
          let mut logged = header_vector(&[(b":status", b"302"), (b"x-recreated", phase)]);
          let recreated = if phase == b"response" {
            (cb.recreate_stream)(envoy, logged.as_mut_ptr(), logged.len())
          } else {
            (cb.recreate_stream)(envoy, std::ptr::null_mut(), 0)
          };
          // Envoy completes the stream within a successful call, as with a reset.
          if recreated {
            return true;
          }
          self.events.push("recreated=false".to_string());
        },
        _ => {},
      }
    }
    false
  }

  /// Adds `n` to the counter and the gauge, records `n` in the histogram, sets the other gauge to
  /// `n` and updates a metric that is not defined, and records the results, or `-` for a metric
  /// that could not be defined.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn update_metrics(&mut self, cb: &Callbacks, envoy: *mut c_void, n: &[u8]) {
    let n: u64 = std::str::from_utf8(n)
      .ok()
      .and_then(|n| n.parse().ok())
      .unwrap_or(1);
    let m = self.metrics;
    let none = std::ptr::null_mut();
    let update = |f: UpdateMetricFn, id: Option<usize>, value: u64| {
      id.map_or("-".to_string(), |id| {
        f(envoy, id, none, 0, value).to_string()
      })
    };
    let results = [
      update(cb.increment_counter, m.streams, n),
      update(cb.increment_gauge, m.active, 2 * n),
      update(cb.decrement_gauge, m.active, n),
      update(cb.record_histogram_value, m.sizes, n),
      update(cb.set_gauge, m.set, n),
      update(cb.increment_counter, Some(99), 1),
    ];
    self.events.push(format!("stats [{}]", results.join(", ")));
  }

  /// Updates the metrics through the configuration, as `update_metrics` does through the filter.
  ///
  /// # Safety
  /// The configuration's Envoy pointer is valid for `cb`.
  pub unsafe fn update_config_metrics(&mut self, cb: &Callbacks, n: &[u8]) {
    let n: u64 = std::str::from_utf8(n)
      .ok()
      .and_then(|n| n.parse().ok())
      .unwrap_or(1);
    let (m, envoy, none) = (self.metrics, self.config_envoy, std::ptr::null_mut());
    let update = |f: UpdateMetricFn, id: Option<usize>, value: u64| {
      id.map_or("-".to_string(), |id| {
        f(envoy, id, none, 0, value).to_string()
      })
    };
    let results = [
      update(cb.config_increment_counter, m.streams, n),
      update(cb.config_increment_gauge, m.active, 2 * n),
      update(cb.config_decrement_gauge, m.active, n),
      update(cb.config_record_histogram_value, m.sizes, n),
      update(cb.config_set_gauge, m.set, n),
      update(cb.config_increment_counter, Some(99), 1),
    ];
    self
      .events
      .push(format!("config_stats [{}]", results.join(", ")));
  }

  /// `x-secrets`: records the generic secrets that the configuration asked for as the filter and
  /// the configuration read them, and those of the IDs after the last and of 0, which there are
  /// none of.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn read_secrets(&mut self, cb: &Callbacks, envoy: *mut c_void) {
    let ids = self.secrets.iter().map(|(_, id)| *id);
    let ids: Vec<usize> = ids.chain([self.secrets.len() + 1, 0]).collect();
    let read = |get: GetSecretFn, envoy: *mut c_void| {
      let values: Vec<String> = ids
        .iter()
        .map(|&id| format!("{id}={}", read_secret(get, envoy, id)))
        .collect();
      values.join(", ")
    };
    let by_filter = read(cb.get_generic_secret, envoy);
    let by_config = read(cb.config_get_generic_secret, self.config_envoy);
    self.events.push(format!("secrets [{by_filter}]"));
    self.events.push(format!("config_secrets [{by_config}]"));
  }

  /// `x-span`: records whether the stream has a span, and does to it what the header's value
  /// names, in this order: `tag` sets a tag and a batch of one, `operation` names its operation,
  /// `log` logs an event, `ids` records whether it has a trace ID and a span ID and how long
  /// they are, `baggage` sets a baggage value and records what reading it back gives, `child`
  /// starts a child span, tags it and finishes it, `unsample` has it not sampled, `disable` has
  /// it keep the decision it is given, and `sampled` records whether it is reported.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn use_span(&mut self, cb: &Callbacks, envoy: *mut c_void, ops: &[u8]) {
    let span = (cb.get_active_span)(envoy);
    self.events.push(format!(
      "span={}",
      if span.is_null() { "none" } else { "some" }
    ));
    let ops: Vec<&[u8]> = ops.split(|b| *b == b',').collect();
    let has = |op: &[u8]| ops.contains(&op);
    if has(b"tag") {
      (cb.span_set_tag)(span, Buffer::of(b"rec-tag"), Buffer::of(b"v"));
      let (k, v) = (b"rec-batch", b"b");
      let tags = [Header {
        key_ptr: k.as_ptr(),
        key_length: k.len(),
        value_ptr: v.as_ptr(),
        value_length: v.len(),
      }];
      (cb.span_set_tag_batch)(span, tags.as_ptr(), tags.len());
    }
    if has(b"operation") {
      (cb.span_set_operation)(span, Buffer::of(b"rec-op"));
    }
    if has(b"log") {
      (cb.span_log)(envoy, span, Buffer::of(b"rec-event"));
    }
    if has(b"ids") {
      let mut out = Buffer::NULL;
      let trace = (cb.span_get_trace_id)(span, &mut out).then(|| out.bytes().len());
      let id = (cb.span_get_span_id)(span, &mut out).then(|| out.bytes().len());
      self
        .events
        .push(format!("span trace_id={trace:?} span_id={id:?}"));
    }
    if has(b"baggage") {
      (cb.span_set_baggage)(span, Buffer::of(b"rec-k"), Buffer::of(b"rec-v"));
      let mut out = Buffer::NULL;
      let found = (cb.span_get_baggage)(span, Buffer::of(b"rec-k"), &mut out);
      let value = found.then(|| String::from_utf8_lossy(out.bytes()).into_owned());
      self.events.push(format!("span baggage={value:?}"));
    }
    if has(b"child") {
      let child = (cb.span_spawn_child)(envoy, span, Buffer::of(b"rec-child"));
      self.events.push(format!(
        "span child={}",
        if child.is_null() { "none" } else { "some" }
      ));
      (cb.span_set_tag)(child, Buffer::of(b"rec-child-tag"), Buffer::of(b"c"));
      (cb.child_span_finish)(child);
    }
    if has(b"unsample") {
      (cb.span_set_sampled)(span, false);
    }
    if has(b"disable") {
      (cb.span_disable_local_decision)(span);
    }
    if has(b"sampled") {
      self
        .events
        .push(format!("span sampled={}", (cb.span_is_sampled)(span)));
    }
  }

  /// Sets `SO_KEEPALIVE` on the upstream connection, and records what reading it back gives.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn socket_option(&mut self, cb: &Callbacks, envoy: *mut c_void) {
    const SOL_SOCKET: i64 = 1;
    const SO_KEEPALIVE: i64 = 9;
    const PREBIND: u32 = 0;
    const BOUND: u32 = 1;
    const UPSTREAM: u32 = 0;
    let get = |state: u32| {
      let mut v = 0;
      (cb.get_socket_option_int)(envoy, SOL_SOCKET, SO_KEEPALIVE, state, UPSTREAM, &mut v)
        .then_some(v)
    };
    let set = (cb.set_socket_option_int)(envoy, SOL_SOCKET, SO_KEEPALIVE, PREBIND, UPSTREAM, 1);
    let too_big =
      (cb.set_socket_option_int)(envoy, SOL_SOCKET, SO_KEEPALIVE, PREBIND, UPSTREAM, 1 << 40);
    self.events.push(format!(
      "socket_option set={set} get={:?} bound={:?} too_big={too_big}",
      get(PREBIND),
      get(BOUND)
    ));
  }

  /// Records the upstream hosts and connections, the downstream peer with its port masked, the
  /// hosts of the route's cluster and the worker if the request has `x-upstream-info`. The
  /// upstream connection IDs, which differ between runs, are left out.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn record_upstream_info(&mut self, cb: &Callbacks, envoy: *mut c_void, phase: &str) {
    if !self.upstream_info {
      return;
    }
    let text = |b: Buffer| String::from_utf8_lossy(b.bytes()).into_owned();
    let mut remote = Buffer::NULL;
    let remote = (cb.get_upstream_remote_address)(envoy, &mut remote).then(|| text(remote));
    let mut hosts = vec![Buffer::NULL; (cb.get_upstream_hosts_attempted_size)(envoy)];
    let attempted = (cb.get_upstream_hosts_attempted)(envoy, hosts.as_mut_ptr());
    let hosts: Vec<String> = hosts.into_iter().map(text).collect();
    let mut ids = vec![0u64; (cb.get_upstream_connection_ids_attempted_size)(envoy)];
    let has_ids = (cb.get_upstream_connection_ids_attempted)(envoy, ids.as_mut_ptr());
    let mut direct = Buffer::NULL;
    let direct = (cb.get_downstream_direct_remote_address)(envoy, &mut direct).then(|| {
      let mut v = text(direct);
      if let Some(i) = v.rfind(':') {
        v.replace_range(i + 1 .., "*");
      }
      v
    });
    let (mut total, mut healthy, mut degraded) = (0, 0, 0);
    let counts = (cb.get_cluster_host_count)(envoy, 0, &mut total, &mut healthy, &mut degraded)
      .then_some((total, healthy, degraded));
    let other_priority = (cb.get_cluster_host_count)(
      envoy,
      1,
      std::ptr::null_mut(),
      std::ptr::null_mut(),
      std::ptr::null_mut(),
    );
    self.events.push(format!(
      "upstream_info({phase}) remote={remote:?} hosts={attempted}:{hosts:?} \
       connection_ids={has_ids} direct={direct:?} cluster_hosts={counts:?} \
       priority_1={other_priority} worker={}",
      (cb.get_worker_index)(envoy)
    ));
  }

  /// Answers the request itself if `x-respond` names this filter.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn respond(&mut self, cb: &Callbacks, envoy: *mut c_void, eos: bool) -> bool {
    let Some(value) = request_header(cb, envoy, b"x-respond") else {
      return false;
    };
    let (target, mode) = match value.iter().position(|&b| b == b':') {
      Some(i) => (&value[.. i], &value[i + 1 ..]),
      None => (&b"recorder"[..], &value[..]),
    };
    if target != self.name.as_bytes() {
      return false;
    }
    self.respond = mode.to_vec();
    self
      .events
      .push(format!("respond={}", String::from_utf8_lossy(mode)));
    let own = |status: &[u8], end_stream: bool| {
      let mut headers = header_vector(&[(b":status", status), (b"x-own", mode)]);
      (cb.send_response_headers)(envoy, headers.as_mut_ptr(), headers.len(), end_stream);
    };
    match mode {
      b"headers" => own(b"204", true),
      b"echo" => own(b"200", eos),
      b"full" => {
        own(b"200", false);
        (cb.send_response_data)(envoy, Buffer::of(b"own body"), false);
        let mut trailers = header_vector(&[(b"x-own-trailer", b"1")]);
        (cb.send_response_trailers)(envoy, trailers.as_mut_ptr(), trailers.len());
      },
      _ => {},
    }
    true
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn request_body(&mut self, cb: &Callbacks, envoy: *mut c_void, eos: bool) -> u32 {
    if self.respond == b"echo" {
      let chunk = body(cb, envoy, RECEIVED_REQUEST_BODY);
      self
        .events
        .push(format!("request_body(eos={eos}) echo={}", shown(&chunk)));
      let chunk = chunk.unwrap_or_default();
      (cb.send_response_data)(envoy, Buffer::of(&chunk), eos);
      return STOP_ITERATION_NO_BUFFER;
    }
    if self.body_mode != b"buffer" {
      self.events.push(format!("request_body(eos={eos})"));
      return self.watermark(eos);
    }
    let received = body(cb, envoy, RECEIVED_REQUEST_BODY);
    let buffered = body(cb, envoy, BUFFERED_REQUEST_BODY);
    self.events.push(format!(
      "request_body(eos={eos}) received={} buffered={} response={} from_buffer={}",
      shown(&received),
      shown(&buffered),
      shown(&body(cb, envoy, RECEIVED_RESPONSE_BODY)),
      (cb.received_buffered_request_body)(envoy),
    ));
    if !eos {
      return STOP_ITERATION_AND_BUFFER;
    }
    let mut all = buffered.unwrap_or_default();
    all.extend(received.unwrap_or_default());
    (cb.drain_body)(envoy, BUFFERED_REQUEST_BODY, usize::MAX);
    (cb.drain_body)(envoy, RECEIVED_REQUEST_BODY, usize::MAX);
    let bracketed = [&b"["[..], &all, b"]"].concat();
    (cb.append_body)(envoy, RECEIVED_REQUEST_BODY, Buffer::of(&bracketed));
    CONTINUE
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn request_trailers(&mut self, cb: &Callbacks, envoy: *mut c_void) -> u32 {
    self.events.push(format!(
      "request_trailers {}",
      render(cb, envoy, REQUEST_TRAILERS)
    ));
    if self.respond == b"echo" {
      let mut trailers = header_vector(&[(b"x-own-trailer", b"echo")]);
      (cb.send_response_trailers)(envoy, trailers.as_mut_ptr(), trailers.len());
      return STOP_ITERATION;
    }
    CONTINUE
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn response_headers(&mut self, cb: &Callbacks, envoy: *mut c_void, eos: bool) -> u32 {
    self.events.push(format!(
      "response_headers(eos={eos}) {}",
      render(cb, envoy, RESPONSE_HEADERS)
    ));
    self.attributes(cb, envoy, "response");
    self.record_timing(cb, envoy, "response");
    self.record_upstream_info(cb, envoy, "response");
    if self.control(cb, envoy, b"response") {
      return STOP_ITERATION;
    }
    unsafe {
      (cb.add_header)(
        envoy,
        RESPONSE_HEADERS,
        Buffer::of(b"x-recorder-resp"),
        Buffer::of(b"1"),
      )
    };
    if self.buffers_response() {
      (cb.set_header)(
        envoy,
        RESPONSE_HEADERS,
        Buffer::of(b"content-length"),
        Buffer::NULL,
      );
    }
    if self.body_mode == b"hold" && !eos {
      return STOP_ITERATION;
    }
    CONTINUE
  }

  fn watermark(&self, eos: bool) -> u32 {
    if self.body_mode == b"watermark" && !eos {
      STOP_ITERATION_AND_WATERMARK
    } else {
      CONTINUE
    }
  }

  fn buffers_response(&self) -> bool {
    self.body_mode == b"resp" || self.body_mode == b"hold"
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn response_body(&mut self, cb: &Callbacks, envoy: *mut c_void, eos: bool) -> u32 {
    if !self.buffers_response() {
      self.events.push(format!("response_body(eos={eos})"));
      return self.watermark(eos);
    }
    self.events.push(format!(
      "response_body(eos={eos}) received={} buffered={} request={} from_buffer={}",
      shown(&body(cb, envoy, RECEIVED_RESPONSE_BODY)),
      shown(&body(cb, envoy, BUFFERED_RESPONSE_BODY)),
      shown(&body(cb, envoy, BUFFERED_REQUEST_BODY)),
      (cb.received_buffered_response_body)(envoy),
    ));
    if !eos {
      return STOP_ITERATION_AND_BUFFER;
    }
    (cb.append_body)(envoy, RECEIVED_RESPONSE_BODY, Buffer::of(b"!"));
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

  /// Sends the callout `x-callout` describes: `<cluster> <path> [<timeout ms>]`, without a `:path`
  /// for the path `-`, and as a POST of `x-callout-body` if the request has it. Returns whether
  /// it went.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn send_callout(&mut self, cb: &Callbacks, envoy: *mut c_void) -> bool {
    self.callouts_left = self.callouts_left.saturating_sub(1);
    let spec = String::from_utf8_lossy(&self.callout).into_owned();
    let mut parts = spec.split_whitespace();
    let cluster = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or("/");
    let timeout = parts.next().and_then(|t| t.parse().ok()).unwrap_or(0);
    let method: &[u8] = if self.callout_body.is_empty() {
      b"GET"
    } else {
      b"POST"
    };
    let mut pairs: Vec<(&[u8], &[u8])> = vec![
      (b":method", method),
      (b"Host", b"callout.example.com"),
      (b"x-callout-from", b"recorder"),
    ];
    if path != "-" {
      pairs.push((b":path", path.as_bytes()));
    }
    let mut headers = header_vector(&pairs);
    let mut id = 0;
    let result = (cb.http_callout)(
      envoy,
      &mut id,
      Buffer::of(cluster.as_bytes()),
      headers.as_mut_ptr(),
      headers.len(),
      Buffer::of(&self.callout_body),
      timeout,
    );
    if result == 0 {
      self.events.push(format!("callout({spec})=0 id={id}"));
    } else {
      self.events.push(format!("callout({spec})={result}"));
    }
    result == 0
  }

  /// Records the callout's result; a 200 sends the next callout or continues the request, and
  /// anything else replies with a 403.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`; `headers` and `body` are null or
  /// point at as many headers and buffers as their sizes say.
  #[allow(clippy::too_many_arguments)]
  pub unsafe fn callout_done(
    &mut self,
    cb: &Callbacks,
    envoy: *mut c_void,
    id: u64,
    result: u32,
    headers: *const Header,
    headers_size: usize,
    body: *const Buffer,
    body_size: usize,
  ) {
    let (shown, mut ok) = shown_headers(headers, headers_size);
    let mut received = Vec::new();
    if !body.is_null() {
      for i in 0 .. body_size {
        received.extend_from_slice((*body.add(i)).bytes());
      }
    }
    self.events.push(format!(
      "callout_done({id})={result} [{shown}] body={}",
      String::from_utf8_lossy(&received)
    ));
    ok &= result == 0;
    if ok && self.callouts_left > 0 {
      ok = self.send_callout(cb, envoy);
      if ok {
        return;
      }
    }
    if ok {
      (cb.continue_decoding)(envoy);
    } else {
      (cb.send_response)(
        envoy,
        403,
        std::ptr::null_mut(),
        0,
        Buffer::of(b"callout"),
        Buffer::of(b"recorder_callout"),
      );
    }
  }

  /// Starts the HTTP stream `x-stream` describes as `send_callout` does a callout: a POST of
  /// `x-stream-body` if the request has it, which with `x-stream-open` goes on with ` more` and
  /// trailers. `x-stream-reset: start` resets it at once. Returns whether it started.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  unsafe fn start_stream(&mut self, cb: &Callbacks, envoy: *mut c_void) -> bool {
    let spec = String::from_utf8_lossy(&self.stream.spec).into_owned();
    let mut parts = spec.split_whitespace();
    let cluster = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or("/");
    let timeout = parts.next().and_then(|t| t.parse().ok()).unwrap_or(0);
    let method: &[u8] = if self.stream.body.is_empty() {
      b"GET"
    } else {
      b"POST"
    };
    let mut pairs: Vec<(&[u8], &[u8])> = vec![
      (b":method", method),
      (b"Host", b"stream.example.com"),
      (b"x-stream-from", b"recorder"),
    ];
    if path != "-" {
      pairs.push((b":path", path.as_bytes()));
    }
    let mut headers = header_vector(&pairs);
    let mut id = 0;
    let result = (cb.start_http_stream)(
      envoy,
      &mut id,
      Buffer::of(cluster.as_bytes()),
      headers.as_mut_ptr(),
      headers.len(),
      Buffer::of(&self.stream.body),
      !self.stream.open,
      timeout,
    );
    if result != 0 {
      self.events.push(format!("stream({spec})={result}"));
      return false;
    }
    self.events.push(format!("stream({spec})=0 id={id}"));
    if self.stream.open {
      let data = (cb.http_stream_send_data)(envoy, id, Buffer::of(b" more"), false);
      let mut trailers = header_vector(&[(b"x-stream-trailer", b"1")]);
      let trailers =
        (cb.http_stream_send_trailers)(envoy, id, trailers.as_mut_ptr(), trailers.len());
      self.events.push(format!("stream_sent({data}, {trailers})"));
    }
    if self.stream.reset_at == b"start" {
      // Envoy reports the reset before the call returns and HCM v2 once the hook does, so nothing
      // is recorded after it.
      self.events.push(format!("stream_reset_call({id})"));
      (cb.reset_http_stream)(envoy, id);
    }
    true
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`; `headers` is null or points at
  /// `size` headers.
  pub unsafe fn http_stream_headers(
    &mut self,
    cb: &Callbacks,
    envoy: *mut c_void,
    id: u64,
    headers: *const Header,
    size: usize,
    end_stream: bool,
  ) {
    let (shown, ok) = shown_headers(headers, size);
    self.stream.ok = ok;
    self
      .events
      .push(format!("stream_headers({id}) [{shown}] end={end_stream}"));
    if self.stream.reset_at == b"headers" {
      self.events.push(format!("stream_reset_call({id})"));
      (cb.reset_http_stream)(envoy, id);
    }
  }

  /// The body is recorded with the stream's end, as how it is split depends on timing.
  ///
  /// # Safety
  /// `data` is null or points at `count` buffers.
  pub unsafe fn http_stream_data(&mut self, data: *const Buffer, count: usize) {
    if !data.is_null() {
      for i in 0 .. count {
        self
          .stream
          .received
          .extend_from_slice((*data.add(i)).bytes());
      }
    }
  }

  /// # Safety
  /// `trailers` is null or points at `size` headers.
  pub unsafe fn http_stream_trailers(&mut self, id: u64, trailers: *const Header, size: usize) {
    let (shown, _) = shown_headers(trailers, size);
    self.events.push(format!("stream_trailers({id}) [{shown}]"));
  }

  /// Records the stream's end; a 200 continues the request, and anything else replies with a 403.
  ///
  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn http_stream_complete(&mut self, cb: &Callbacks, envoy: *mut c_void, id: u64) {
    let after = (cb.http_stream_send_data)(envoy, id, Buffer::of(b""), true);
    self.events.push(format!(
      "stream_complete({id}) body={} send_after={after}",
      String::from_utf8_lossy(&self.stream.received)
    ));
    if self.stream.ok {
      (cb.continue_decoding)(envoy);
    } else {
      self.stream_reply(cb, envoy);
    }
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn http_stream_reset(
    &mut self,
    cb: &Callbacks,
    envoy: *mut c_void,
    id: u64,
    reason: u32,
  ) {
    self.events.push(format!(
      "stream_reset({id})={reason} body={}",
      String::from_utf8_lossy(&self.stream.received)
    ));
    self.stream_reply(cb, envoy);
  }

  unsafe fn stream_reply(&mut self, cb: &Callbacks, envoy: *mut c_void) {
    (cb.send_response)(
      envoy,
      403,
      std::ptr::null_mut(),
      0,
      Buffer::of(b"stream"),
      Buffer::of(b"recorder_stream"),
    );
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn scheduled(&mut self, cb: &Callbacks, envoy: *mut c_void, event_id: u64) {
    self.events.push(format!("scheduled({event_id})"));
    if event_id != 2 {
      return;
    }
    match &self.async_mode[..] {
      b"continue" => (cb.continue_decoding)(envoy),
      b"reply" => (cb.send_response)(
        envoy,
        202,
        std::ptr::null_mut(),
        0,
        Buffer::of(b"async"),
        Buffer::of(b"recorder_async"),
      ),
      _ => {},
    }
  }

  /// # Safety
  /// `envoy` is the Envoy pointer of the filter, valid for `cb`.
  pub unsafe fn stream_complete(&mut self, cb: &Callbacks, envoy: *mut c_void) {
    self.record_timing(cb, envoy, "complete");
    self.record_upstream_info(cb, envoy, "complete");
    self.control(cb, envoy, b"complete");
    self.events.push("stream_complete".to_string());
    if self.name != "recorder" {
      self.events.insert(0, format!("filter={}", self.name));
    }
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

/// The formatter callbacks a module imports.
pub struct FormatterCallbacks {
  pub get_headers_size: unsafe extern "C" fn(*mut c_void, u32) -> usize,
  pub get_headers: unsafe extern "C" fn(*mut c_void, u32, *mut Header) -> bool,
  pub get_header_value:
    unsafe extern "C" fn(*mut c_void, u32, Buffer, *mut Buffer, usize, *mut usize) -> bool,
  pub get_attribute_string: unsafe extern "C" fn(*mut c_void, u32, *mut Buffer) -> bool,
  pub get_attribute_int: unsafe extern "C" fn(*mut c_void, u32, *mut u64) -> bool,
  pub get_attribute_bool: unsafe extern "C" fn(*mut c_void, u32, *mut bool) -> bool,
  pub get_dynamic_metadata: unsafe extern "C" fn(*mut c_void, Buffer, Buffer, *mut Buffer) -> bool,
  pub get_local_reply_body: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> bool,
  pub get_access_log_type: unsafe extern "C" fn(*mut c_void) -> u32,
}

/// The recorder's formatter: its name and configuration.
struct FormatterConfig {
  name: String,
  config: String,
}

/// A command of the recorder's formatter: `%RECORDER(what)%`, or `%HOSTNAME%`, which it takes
/// from the built-in commands.
struct FormatterCommand {
  config: *const FormatterConfig,
  command: String,
  arg: String,
  max_length: Option<usize>,
}

thread_local! {
  /// What the last format on this thread gave, which lives until the next.
  static FORMATTED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn formatter_config_new(name: &[u8], config: &[u8]) -> *const c_void {
  Box::into_raw(Box::new(FormatterConfig {
    name: String::from_utf8_lossy(name).into_owned(),
    config: String::from_utf8_lossy(config).into_owned(),
  })) as *const c_void
}

/// # Safety
/// `config` is one [`formatter_config_new`] made.
pub unsafe fn formatter_config_destroy(config: *const c_void) {
  drop(Box::from_raw(config as *mut FormatterConfig));
}

/// # Safety
/// `config` is one [`formatter_config_new`] made.
pub unsafe fn formatter_parse(
  config: *const c_void,
  command: &[u8],
  arg: &[u8],
  max_length: Option<usize>,
) -> *const c_void {
  if command != b"RECORDER" && command != b"HOSTNAME" {
    return std::ptr::null();
  }
  Box::into_raw(Box::new(FormatterCommand {
    config: config as *const FormatterConfig,
    command: String::from_utf8_lossy(command).into_owned(),
    arg: String::from_utf8_lossy(arg).into_owned(),
    max_length,
  })) as *const c_void
}

/// # Safety
/// `provider` is one [`formatter_parse`] made.
pub unsafe fn formatter_provider_destroy(provider: *const c_void) {
  drop(Box::from_raw(provider as *mut FormatterCommand));
}

/// The value of a command: `%HOSTNAME%` is `recorder-host`, and of `%RECORDER(what)%`, `what` is
/// empty for the formatter's name and configuration, `attributes` for every attribute,
/// `header:NAME` for each value of the request header and their count, `headers` for the size
/// of each header map and the request's header names, `metadata:FILTER:PATH` for a string of
/// dynamic metadata, `local` for the local reply's body, `type` for the access log type, `none`
/// for no value, `empty` for an empty one, and `digits` for digits cut at the maximum length.
///
/// # Safety
/// `provider` is one [`formatter_parse`] made, and `ctx` the context of the running format.
pub unsafe fn formatter_format(
  cb: &FormatterCallbacks,
  provider: *const c_void,
  ctx: *mut c_void,
  result: *mut Buffer,
) -> bool {
  let command = &*(provider as *const FormatterCommand);
  let config = &*command.config;
  let text = |b: &Buffer| String::from_utf8_lossy(b.bytes()).into_owned();
  let value: Option<String> = if command.command == "HOSTNAME" {
    Some("recorder-host".to_string())
  } else {
    let (what, rest) = command.arg.split_once(':').unwrap_or((&command.arg, ""));
    match what {
      "" => Some(format!("{}={}", config.name, config.config)),
      "attributes" => {
        let getters = Getters {
          string: cb.get_attribute_string,
          int: cb.get_attribute_int,
          boolean: cb.get_attribute_bool,
          header: cb.get_header_value,
        };
        Some(attributes_of(&getters, ctx))
      },
      "header" => {
        let mut values = Vec::new();
        let mut count = 0;
        let mut v = Buffer::NULL;
        while (cb.get_header_value)(
          ctx,
          REQUEST_HEADERS,
          Buffer::of(rest.as_bytes()),
          &mut v,
          values.len(),
          &mut count,
        ) {
          values.push(text(&v));
        }
        Some(format!("{}({count})", values.join(",")))
      },
      "headers" => {
        let sizes: Vec<String> = [
          REQUEST_HEADERS,
          REQUEST_TRAILERS,
          RESPONSE_HEADERS,
          RESPONSE_TRAILERS,
        ]
        .iter()
        .map(|t| (cb.get_headers_size)(ctx, *t).to_string())
        .collect();
        let n = (cb.get_headers_size)(ctx, REQUEST_HEADERS);
        let mut headers: Vec<Header> = (0 .. n)
          .map(|_| Header {
            key_ptr: std::ptr::null(),
            key_length: 0,
            value_ptr: std::ptr::null(),
            value_length: 0,
          })
          .collect();
        let names = if (cb.get_headers)(ctx, REQUEST_HEADERS, headers.as_mut_ptr()) {
          headers
            .iter()
            .map(|h| {
              String::from_utf8_lossy(
                Buffer {
                  ptr: h.key_ptr,
                  length: h.key_length,
                }
                .bytes(),
              )
              .into_owned()
            })
            .collect::<Vec<_>>()
            .join(",")
        } else {
          "-".to_string()
        };
        Some(format!("{} {names}", sizes.join("/")))
      },
      "metadata" => {
        let (filter, path) = rest.split_once(':').unwrap_or((rest, ""));
        let mut v = Buffer::NULL;
        (cb.get_dynamic_metadata)(
          ctx,
          Buffer::of(filter.as_bytes()),
          Buffer::of(path.as_bytes()),
          &mut v,
        )
        .then(|| text(&v))
      },
      "local" => {
        let mut v = Buffer::NULL;
        (cb.get_local_reply_body)(ctx, &mut v).then(|| text(&v))
      },
      "type" => Some((cb.get_access_log_type)(ctx).to_string()),
      "none" => None,
      "empty" => Some(String::new()),
      "digits" => {
        let mut d = "0123456789".to_string();
        d.truncate(command.max_length.unwrap_or(d.len()));
        Some(d)
      },
      _ => Some(format!("unknown:{}", command.arg)),
    }
  };
  let Some(value) = value else {
    return false;
  };
  FORMATTED.with(|f| {
    let mut f = f.borrow_mut();
    *f = value.into_bytes();
    if !result.is_null() {
      *result = Buffer::of(&f);
    }
  });
  true
}

/// The matcher callbacks a module imports.
pub struct MatcherCallbacks {
  pub get_headers_size: unsafe extern "C" fn(*mut c_void, u32) -> usize,
  pub get_headers: unsafe extern "C" fn(*mut c_void, u32, *mut Header) -> bool,
  pub get_header_value:
    unsafe extern "C" fn(*mut c_void, u32, Buffer, *mut Buffer, usize, *mut usize) -> bool,
  pub set_error: unsafe extern "C" fn(*mut c_void),
}

/// The recorder's matcher, whose configuration is what it checks. It fails to be configured
/// with `fail`.
pub fn matcher_config_new(config: &[u8]) -> *const c_void {
  if config == b"fail" {
    return std::ptr::null();
  }
  Box::into_raw(Box::new(String::from_utf8_lossy(config).into_owned())) as *const c_void
}

/// # Safety
/// `config` is one [`matcher_config_new`] made.
pub unsafe fn matcher_config_destroy(config: *const c_void) {
  drop(Box::from_raw(config as *mut String));
}

/// The header map a matcher's configuration names.
fn header_type_named(name: &str) -> u32 {
  match name {
    "request" => REQUEST_HEADERS,
    "request_trailers" => REQUEST_TRAILERS,
    "response" => RESPONSE_HEADERS,
    "response_trailers" => RESPONSE_TRAILERS,
    _ => 99,
  }
}

/// Whether the input matches the matcher's configuration:
///
/// - `MAP:NAME=VALUE`: a value of the header `NAME`, which may have capitals, is `VALUE`.
/// - `keys:MAP:NAME`: the map has a header `NAME`, among all of its headers.
/// - `size:MAP:N`: the map has `N` headers.
/// - `error-if:NAME`: if the request has the header `NAME`, the matcher sets an error and matches;
///   otherwise it does not match.
///
/// # Safety
/// `config` is one [`matcher_config_new`] made, and `input` the input of the running match.
pub unsafe fn matcher_match(
  cb: &MatcherCallbacks,
  config: *const c_void,
  input: *mut c_void,
) -> bool {
  let config = &*(config as *const String);
  let value_of = |map: u32, name: &str, index: usize, count: &mut usize| {
    let mut v = Buffer::NULL;
    (cb.get_header_value)(
      input,
      map,
      Buffer::of(name.as_bytes()),
      &mut v,
      index,
      count,
    )
    .then(|| v.bytes().to_vec())
  };
  if let Some(name) = config.strip_prefix("error-if:") {
    let mut count = 0;
    if value_of(REQUEST_HEADERS, name, 0, &mut count).is_some() {
      (cb.set_error)(input);
      return true;
    }
    return false;
  }
  if let Some(rest) = config.strip_prefix("keys:") {
    let (map, name) = rest.split_once(':').unwrap_or((rest, ""));
    let map = header_type_named(map);
    let n = (cb.get_headers_size)(input, map);
    let mut headers: Vec<Header> = (0 .. n)
      .map(|_| Header {
        key_ptr: std::ptr::null(),
        key_length: 0,
        value_ptr: std::ptr::null(),
        value_length: 0,
      })
      .collect();
    return (cb.get_headers)(input, map, headers.as_mut_ptr())
      && headers.iter().any(|h| {
        Buffer {
          ptr: h.key_ptr,
          length: h.key_length,
        }
        .bytes()
          == name.as_bytes()
      });
  }
  if let Some(rest) = config.strip_prefix("size:") {
    let (map, n) = rest.split_once(':').unwrap_or((rest, ""));
    return (cb.get_headers_size)(input, header_type_named(map)).to_string() == n;
  }
  let (map, rest) = config.split_once(':').unwrap_or(("", config));
  let (name, wanted) = rest.split_once('=').unwrap_or((rest, ""));
  let map = header_type_named(map);
  let mut count = 0;
  let mut index = 0;
  while let Some(v) = value_of(map, name, index, &mut count) {
    if v == wanted.as_bytes() {
      return index < count;
    }
    index += 1;
  }
  false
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
        #[link_name = concat!($prefix, "callback_http_set_header")]
        fn set_header(envoy: *mut c_void, header_type: u32, key: Buffer, value: Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_body_chunks_size")]
        fn get_body_chunks_size(envoy: *mut c_void, body_type: u32) -> usize;
        #[link_name = concat!($prefix, "callback_http_get_body_chunks")]
        fn get_body_chunks(envoy: *mut c_void, body_type: u32, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_append_body")]
        fn append_body(envoy: *mut c_void, body_type: u32, data: Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_drain_body")]
        fn drain_body(envoy: *mut c_void, body_type: u32, size: usize) -> bool;
        #[link_name = concat!($prefix, "callback_http_received_buffered_request_body")]
        fn received_buffered_request_body(envoy: *mut c_void) -> bool;
        #[link_name = concat!($prefix, "callback_http_received_buffered_response_body")]
        fn received_buffered_response_body(envoy: *mut c_void) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_scheduler_new")]
        fn scheduler_new(envoy: *mut c_void) -> *mut c_void;
        #[link_name = concat!($prefix, "callback_http_filter_scheduler_commit")]
        fn scheduler_commit(scheduler: *mut c_void, event_id: u64);
        #[link_name = concat!($prefix, "callback_http_filter_scheduler_delete")]
        fn scheduler_delete(scheduler: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_filter_continue_decoding")]
        fn continue_decoding(envoy: *mut c_void);
        #[link_name = concat!($prefix, "callback_get_most_specific_route_config")]
        fn get_most_specific_route_config(envoy: *mut c_void) -> *const c_void;
        #[link_name = concat!($prefix, "callback_http_get_buffer_limit")]
        fn get_buffer_limit(envoy: *mut c_void) -> u64;
        #[link_name = concat!($prefix, "callback_http_set_buffer_limit")]
        fn set_buffer_limit(envoy: *mut c_void, limit: u64);
        #[link_name = concat!($prefix, "callback_http_clear_route_cache")]
        fn clear_route_cache(envoy: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_clear_route_cluster_cache")]
        fn clear_route_cluster_cache(envoy: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_set_upstream_override_host")]
        fn set_upstream_override_host(envoy: *mut c_void, host: Buffer, strict: bool) -> bool;
        #[link_name = concat!($prefix, "callback_http_set_dynamic_metadata_string")]
        fn set_dynamic_metadata_string(envoy: *mut c_void, ns: Buffer, key: Buffer, value: Buffer);
        #[link_name = concat!($prefix, "callback_http_set_dynamic_metadata_number")]
        fn set_dynamic_metadata_number(envoy: *mut c_void, ns: Buffer, key: Buffer, value: f64);
        #[link_name = concat!($prefix, "callback_http_set_dynamic_metadata_bool")]
        fn set_dynamic_metadata_bool(envoy: *mut c_void, ns: Buffer, key: Buffer, value: bool);
        #[link_name = concat!($prefix, "callback_http_add_dynamic_metadata_list_string")]
        fn add_dynamic_metadata_list_string(
          envoy: *mut c_void,
          ns: Buffer,
          key: Buffer,
          value: Buffer,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_add_dynamic_metadata_list_number")]
        fn add_dynamic_metadata_list_number(
          envoy: *mut c_void,
          ns: Buffer,
          key: Buffer,
          value: f64,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_metadata_string")]
        fn get_metadata_string(
          envoy: *mut c_void,
          source: u32,
          ns: Buffer,
          key: Buffer,
          result: *mut Buffer,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_metadata_number")]
        fn get_metadata_number(
          envoy: *mut c_void,
          source: u32,
          ns: Buffer,
          key: Buffer,
          result: *mut f64,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_metadata_list_size")]
        fn get_metadata_list_size(
          envoy: *mut c_void,
          source: u32,
          ns: Buffer,
          key: Buffer,
          result: *mut usize,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_metadata_keys_count")]
        fn get_metadata_keys_count(envoy: *mut c_void, source: u32, ns: Buffer) -> usize;
        #[link_name = concat!($prefix, "callback_http_get_metadata_keys")]
        fn get_metadata_keys(
          envoy: *mut c_void,
          source: u32,
          ns: Buffer,
          result: *mut Buffer,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_metadata_namespaces_count")]
        fn get_metadata_namespaces_count(envoy: *mut c_void, source: u32) -> usize;
        #[link_name = concat!($prefix, "callback_http_set_filter_state_bytes")]
        fn set_filter_state_bytes(envoy: *mut c_void, key: Buffer, value: Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_filter_state_bytes")]
        fn get_filter_state_bytes(envoy: *mut c_void, key: Buffer, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_set_filter_state_typed")]
        fn set_filter_state_typed(envoy: *mut c_void, key: Buffer, value: Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_filter_state_typed")]
        fn get_filter_state_typed(envoy: *mut c_void, key: Buffer, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_has_filter_state")]
        fn has_filter_state(envoy: *mut c_void, key: Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_set_filter_state_value")]
        fn set_filter_state_value(
          envoy: *mut c_void,
          key: Buffer,
          value: Buffer,
          life_span: u32,
          stream_sharing: u32,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_set_filter_state_object")]
        fn set_filter_state_object(
          envoy: *mut c_void,
          key: Buffer,
          object: *mut c_void,
          destructor: Option<unsafe extern "C" fn(*mut c_void)>,
          life_span: u32,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_filter_state_object")]
        fn get_filter_state_object(envoy: *mut c_void, key: Buffer) -> *mut c_void;
        #[link_name = concat!($prefix, "callback_http_filter_get_attribute_string")]
        fn get_attribute_string(envoy: *mut c_void, id: u32, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_get_attribute_int")]
        fn get_attribute_int(envoy: *mut c_void, id: u32, result: *mut u64) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_get_attribute_bool")]
        fn get_attribute_bool(envoy: *mut c_void, id: u32, result: *mut bool) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_timing_info")]
        fn get_timing_info(envoy: *mut c_void, timing: *mut $crate::Timing);
        #[link_name = concat!($prefix, "callback_http_add_custom_flag")]
        fn add_custom_flag(envoy: *mut c_void, flag: Buffer);
        #[link_name = concat!($prefix, "callback_http_send_response_headers")]
        fn send_response_headers(
          envoy: *mut c_void,
          headers: *mut Header,
          headers_size: usize,
          end_stream: bool,
        );
        #[link_name = concat!($prefix, "callback_http_send_response_data")]
        fn send_response_data(envoy: *mut c_void, data: Buffer, end_stream: bool);
        #[link_name = concat!($prefix, "callback_http_send_response_trailers")]
        fn send_response_trailers(envoy: *mut c_void, trailers: *mut Header, trailers_size: usize);
        #[link_name = concat!($prefix, "callback_http_filter_reset_stream")]
        fn reset_stream(envoy: *mut c_void, reason: u32, details: Buffer);
        #[link_name = concat!($prefix, "callback_http_filter_send_go_away_and_close")]
        fn send_go_away_and_close(envoy: *mut c_void, graceful: bool);
        #[link_name = concat!($prefix, "callback_http_drain_connection_upon_completion")]
        fn drain_connection_upon_completion(envoy: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_get_upstream_remote_address")]
        fn get_upstream_remote_address(envoy: *mut c_void, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_upstream_hosts_attempted_size")]
        fn get_upstream_hosts_attempted_size(envoy: *mut c_void) -> usize;
        #[link_name = concat!($prefix, "callback_http_get_upstream_hosts_attempted")]
        fn get_upstream_hosts_attempted(envoy: *mut c_void, hosts: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_upstream_connection_ids_attempted_size")]
        fn get_upstream_connection_ids_attempted_size(envoy: *mut c_void) -> usize;
        #[link_name = concat!($prefix, "callback_http_get_upstream_connection_ids_attempted")]
        fn get_upstream_connection_ids_attempted(envoy: *mut c_void, ids: *mut u64) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_downstream_direct_remote_address")]
        fn get_downstream_direct_remote_address(envoy: *mut c_void, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_cluster_host_count")]
        fn get_cluster_host_count(
          envoy: *mut c_void,
          priority: u32,
          total: *mut usize,
          healthy: *mut usize,
          degraded: *mut usize,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_get_worker_index")]
        fn get_worker_index(envoy: *mut c_void) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_recreate_stream")]
        fn recreate_stream(envoy: *mut c_void, headers: *mut Header, headers_size: usize) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_http_callout")]
        fn http_callout(
          envoy: *mut c_void,
          callout_id: *mut u64,
          cluster: Buffer,
          headers: *mut Header,
          headers_size: usize,
          body: Buffer,
          timeout_ms: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_start_http_stream")]
        fn start_http_stream(
          envoy: *mut c_void,
          stream_id: *mut u64,
          cluster: Buffer,
          headers: *mut Header,
          headers_size: usize,
          body: Buffer,
          end_stream: bool,
          timeout_ms: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_reset_http_stream")]
        fn reset_http_stream(envoy: *mut c_void, stream_id: u64);
        #[link_name = concat!($prefix, "callback_http_stream_send_data")]
        fn http_stream_send_data(
          envoy: *mut c_void,
          stream_id: u64,
          data: Buffer,
          end_stream: bool,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_stream_send_trailers")]
        fn http_stream_send_trailers(
          envoy: *mut c_void,
          stream_id: u64,
          trailers: *mut Header,
          trailers_size: usize,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_config_increment_counter")]
        fn config_increment_counter(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_increment_gauge")]
        fn config_increment_gauge(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_decrement_gauge")]
        fn config_decrement_gauge(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_set_gauge")]
        fn config_set_gauge(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_record_histogram_value")]
        fn config_record_histogram_value(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_scheduler_new")]
        fn config_scheduler_new(envoy: *mut c_void) -> *mut c_void;
        #[link_name = concat!($prefix, "callback_http_filter_config_scheduler_commit")]
        fn config_scheduler_commit(scheduler: *mut c_void, event_id: u64);
        #[link_name = concat!($prefix, "callback_http_filter_config_scheduler_delete")]
        fn config_scheduler_delete(scheduler: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_filter_config_get_load_shed_point")]
        fn config_get_load_shed_point(envoy: *mut c_void, name: Buffer) -> *mut c_void;
        #[link_name = concat!($prefix, "callback_load_shed_point_should_shed_load")]
        fn load_shed_point_should_shed_load(point: *mut c_void) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_config_generic_secret_subscribe")]
        fn config_generic_secret_subscribe(
          envoy: *mut c_void,
          name: Buffer,
          sds_config_source: Buffer,
        ) -> usize;
        #[link_name = concat!($prefix, "callback_http_filter_config_get_generic_secret")]
        fn config_get_generic_secret(envoy: *mut c_void, id: usize, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_get_generic_secret")]
        fn get_generic_secret(envoy: *mut c_void, id: usize, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_active_span")]
        fn get_active_span(envoy: *mut c_void) -> *mut c_void;
        #[link_name = concat!($prefix, "callback_http_span_set_tag")]
        fn span_set_tag(span: *mut c_void, key: Buffer, value: Buffer);
        #[link_name = concat!($prefix, "callback_http_span_set_tag_batch")]
        fn span_set_tag_batch(span: *mut c_void, tags: *const Header, size: usize);
        #[link_name = concat!($prefix, "callback_http_span_set_operation")]
        fn span_set_operation(span: *mut c_void, operation: Buffer);
        #[link_name = concat!($prefix, "callback_http_span_log")]
        fn span_log(envoy: *mut c_void, span: *mut c_void, event: Buffer);
        #[link_name = concat!($prefix, "callback_http_span_set_sampled")]
        fn span_set_sampled(span: *mut c_void, sampled: bool);
        #[link_name = concat!($prefix, "callback_http_span_disable_local_decision")]
        fn span_disable_local_decision(span: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_span_get_baggage")]
        fn span_get_baggage(span: *mut c_void, key: Buffer, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_span_set_baggage")]
        fn span_set_baggage(span: *mut c_void, key: Buffer, value: Buffer);
        #[link_name = concat!($prefix, "callback_http_span_get_trace_id")]
        fn span_get_trace_id(span: *mut c_void, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_span_get_span_id")]
        fn span_get_span_id(span: *mut c_void, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_http_span_is_sampled")]
        fn span_is_sampled(span: *mut c_void) -> bool;
        #[link_name = concat!($prefix, "callback_http_span_spawn_child")]
        fn span_spawn_child(envoy: *mut c_void, span: *mut c_void, name: Buffer) -> *mut c_void;
        #[link_name = concat!($prefix, "callback_http_child_span_finish")]
        fn child_span_finish(span: *mut c_void);
        #[link_name = concat!($prefix, "callback_http_set_socket_option_int")]
        fn set_socket_option_int(
          envoy: *mut c_void,
          level: i64,
          name: i64,
          state: u32,
          direction: u32,
          value: i64,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_get_socket_option_int")]
        fn get_socket_option_int(
          envoy: *mut c_void,
          level: i64,
          name: i64,
          state: u32,
          direction: u32,
          value: *mut i64,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_http_filter_config_define_counter")]
        fn define_counter(
          envoy: *mut c_void,
          name: Buffer,
          labels: *mut Buffer,
          labels_size: usize,
          id: *mut usize,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_define_gauge")]
        fn define_gauge(
          envoy: *mut c_void,
          name: Buffer,
          labels: *mut Buffer,
          labels_size: usize,
          id: *mut usize,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_config_define_histogram")]
        fn define_histogram(
          envoy: *mut c_void,
          name: Buffer,
          labels: *mut Buffer,
          labels_size: usize,
          id: *mut usize,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_increment_counter")]
        fn increment_counter(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_increment_gauge")]
        fn increment_gauge(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_decrement_gauge")]
        fn decrement_gauge(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_set_gauge")]
        fn set_gauge(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
        #[link_name = concat!($prefix, "callback_http_filter_record_histogram_value")]
        fn record_histogram_value(
          envoy: *mut c_void,
          id: usize,
          labels: *mut Buffer,
          labels_size: usize,
          value: u64,
        ) -> u32;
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
        set_header,
        send_response,
        get_body_chunks_size,
        get_body_chunks,
        append_body,
        drain_body,
        received_buffered_request_body,
        received_buffered_response_body,
        get_buffer_limit,
        set_buffer_limit,
        scheduler_new,
        scheduler_commit,
        scheduler_delete,
        continue_decoding,
        get_most_specific_route_config,
        clear_route_cache,
        clear_route_cluster_cache,
        set_upstream_override_host,
        set_dynamic_metadata_string,
        set_dynamic_metadata_number,
        set_dynamic_metadata_bool,
        add_dynamic_metadata_list_string,
        add_dynamic_metadata_list_number,
        get_metadata_string,
        get_metadata_number,
        get_metadata_list_size,
        get_metadata_keys_count,
        get_metadata_keys,
        get_metadata_namespaces_count,
        set_filter_state_bytes,
        get_filter_state_bytes,
        set_filter_state_typed,
        get_filter_state_typed,
        has_filter_state,
        set_filter_state_value,
        set_filter_state_object,
        get_filter_state_object,
        get_attribute_string,
        get_attribute_int,
        get_attribute_bool,
        get_timing_info,
        add_custom_flag,
        send_response_headers,
        send_response_data,
        send_response_trailers,
        reset_stream,
        send_go_away_and_close,
        drain_connection_upon_completion,
        get_upstream_remote_address,
        get_upstream_hosts_attempted_size,
        get_upstream_hosts_attempted,
        get_upstream_connection_ids_attempted_size,
        get_upstream_connection_ids_attempted,
        get_downstream_direct_remote_address,
        get_cluster_host_count,
        get_worker_index,
        recreate_stream,
        http_callout,
        start_http_stream,
        reset_http_stream,
        http_stream_send_data,
        http_stream_send_trailers,
        define_counter,
        define_gauge,
        define_histogram,
        increment_counter,
        increment_gauge,
        decrement_gauge,
        set_gauge,
        record_histogram_value,
        config_increment_counter,
        config_increment_gauge,
        config_decrement_gauge,
        config_set_gauge,
        config_record_histogram_value,
        config_scheduler_new,
        config_scheduler_commit,
        config_scheduler_delete,
        config_get_load_shed_point,
        load_shed_point_should_shed_load,
        config_generic_secret_subscribe,
        config_get_generic_secret,
        get_generic_secret,
        get_active_span,
        span_set_tag,
        span_set_tag_batch,
        span_set_operation,
        span_log,
        span_set_sampled,
        span_disable_local_decision,
        span_get_baggage,
        span_set_baggage,
        span_get_trace_id,
        span_get_span_id,
        span_is_sampled,
        span_spawn_child,
        child_span_finish,
        set_socket_option_int,
        get_socket_option_int,
      };

      #[export_name = concat!($prefix, "on_program_init")]
      pub extern "C" fn program_init() -> *const c_char {
        $crate::ABI_VERSION.as_ptr() as *const c_char
      }

      extern "C" {
        #[link_name = concat!($prefix, "callback_formatter_get_headers_size")]
        fn formatter_get_headers_size(ctx: *mut c_void, header_type: u32) -> usize;
        #[link_name = concat!($prefix, "callback_formatter_get_headers")]
        fn formatter_get_headers(ctx: *mut c_void, header_type: u32, result: *mut Header) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_header_value")]
        fn formatter_get_header_value(
          ctx: *mut c_void,
          header_type: u32,
          key: Buffer,
          result: *mut Buffer,
          index: usize,
          count: *mut usize,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_attribute_string")]
        fn formatter_get_attribute_string(ctx: *mut c_void, id: u32, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_attribute_int")]
        fn formatter_get_attribute_int(ctx: *mut c_void, id: u32, result: *mut u64) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_attribute_bool")]
        fn formatter_get_attribute_bool(ctx: *mut c_void, id: u32, result: *mut bool) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_dynamic_metadata")]
        fn formatter_get_dynamic_metadata(
          ctx: *mut c_void,
          filter: Buffer,
          path: Buffer,
          result: *mut Buffer,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_local_reply_body")]
        fn formatter_get_local_reply_body(ctx: *mut c_void, result: *mut Buffer) -> bool;
        #[link_name = concat!($prefix, "callback_formatter_get_access_log_type")]
        fn formatter_get_access_log_type(ctx: *mut c_void) -> u32;
      }

      static FORMATTER: $crate::FormatterCallbacks = $crate::FormatterCallbacks {
        get_headers_size: formatter_get_headers_size,
        get_headers: formatter_get_headers,
        get_header_value: formatter_get_header_value,
        get_attribute_string: formatter_get_attribute_string,
        get_attribute_int: formatter_get_attribute_int,
        get_attribute_bool: formatter_get_attribute_bool,
        get_dynamic_metadata: formatter_get_dynamic_metadata,
        get_local_reply_body: formatter_get_local_reply_body,
        get_access_log_type: formatter_get_access_log_type,
      };

      extern "C" {
        #[link_name = concat!($prefix, "callback_matcher_get_headers_size")]
        fn matcher_get_headers_size(input: *mut c_void, header_type: u32) -> usize;
        #[link_name = concat!($prefix, "callback_matcher_get_headers")]
        fn matcher_get_headers(input: *mut c_void, header_type: u32, result: *mut Header) -> bool;
        #[link_name = concat!($prefix, "callback_matcher_get_header_value")]
        fn matcher_get_header_value(
          input: *mut c_void,
          header_type: u32,
          key: Buffer,
          result: *mut Buffer,
          index: usize,
          count: *mut usize,
        ) -> bool;
        #[link_name = concat!($prefix, "callback_matcher_set_error")]
        fn matcher_set_error(input: *mut c_void);
      }

      static MATCHER: $crate::MatcherCallbacks = $crate::MatcherCallbacks {
        get_headers_size: matcher_get_headers_size,
        get_headers: matcher_get_headers,
        get_header_value: matcher_get_header_value,
        set_error: matcher_set_error,
      };

      #[export_name = concat!($prefix, "on_matcher_config_new")]
      pub unsafe extern "C" fn matcher_config_new(
        _envoy: *mut c_void,
        _name: Buffer,
        config: Buffer,
      ) -> *const c_void {
        $crate::matcher_config_new(config.bytes())
      }
      #[export_name = concat!($prefix, "on_matcher_config_destroy")]
      pub unsafe extern "C" fn matcher_config_destroy(config: *const c_void) {
        $crate::matcher_config_destroy(config)
      }
      #[export_name = concat!($prefix, "on_matcher_match")]
      pub unsafe extern "C" fn matcher_match(config: *const c_void, input: *mut c_void) -> bool {
        $crate::matcher_match(&MATCHER, config, input)
      }

      #[export_name = concat!($prefix, "on_formatter_config_new")]
      pub unsafe extern "C" fn formatter_config_new(
        _envoy: *mut c_void,
        name: Buffer,
        config: Buffer,
      ) -> *const c_void {
        $crate::formatter_config_new(name.bytes(), config.bytes())
      }
      #[export_name = concat!($prefix, "on_formatter_config_destroy")]
      pub unsafe extern "C" fn formatter_config_destroy(config: *const c_void) {
        $crate::formatter_config_destroy(config)
      }
      #[export_name = concat!($prefix, "on_formatter_parse")]
      pub unsafe extern "C" fn formatter_parse(
        config: *const c_void,
        command: Buffer,
        arg: Buffer,
        has_max_length: bool,
        max_length: usize,
      ) -> *const c_void {
        let max_length = has_max_length.then_some(max_length);
        $crate::formatter_parse(config, command.bytes(), arg.bytes(), max_length)
      }
      #[export_name = concat!($prefix, "on_formatter_provider_destroy")]
      pub unsafe extern "C" fn formatter_provider_destroy(provider: *const c_void) {
        $crate::formatter_provider_destroy(provider)
      }
      #[export_name = concat!($prefix, "on_formatter_format")]
      pub unsafe extern "C" fn formatter_format(
        provider: *const c_void,
        ctx: *mut c_void,
        result: *mut Buffer,
      ) -> bool {
        $crate::formatter_format(&FORMATTER, provider, ctx, result)
      }

      #[export_name = concat!($prefix, "on_http_filter_config_new")]
      pub unsafe extern "C" fn config_new(
        envoy: *mut c_void,
        name: Buffer,
        config: Buffer,
      ) -> *mut c_void {
        $crate::config_new(&CALLBACKS, envoy, name.bytes(), config.bytes())
      }

      #[export_name = concat!($prefix, "on_http_filter_per_route_config_new")]
      pub unsafe extern "C" fn per_route_config_new(name: Buffer, config: Buffer) -> *const c_void {
        $crate::per_route_config_new(name.bytes(), config.bytes())
      }

      #[export_name = concat!($prefix, "on_http_filter_per_route_config_destroy")]
      pub unsafe extern "C" fn per_route_config_destroy(config: *const c_void) {
        $crate::per_route_config_destroy(config)
      }

      #[export_name = concat!($prefix, "on_http_filter_config_destroy")]
      pub unsafe extern "C" fn config_destroy(config: *mut c_void) {
        $crate::config_destroy(&CALLBACKS, config)
      }

      #[export_name = concat!($prefix, "on_http_filter_config_scheduled")]
      pub unsafe extern "C" fn config_scheduled(
        _envoy: *mut c_void,
        config: *mut c_void,
        event_id: u64,
      ) {
        $crate::config_scheduled(config, event_id)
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
        envoy: *mut c_void,
        filter: *mut c_void,
        eos: bool,
      ) -> u32 {
        recorder(filter).request_body(&CALLBACKS, envoy, eos)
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
        envoy: *mut c_void,
        filter: *mut c_void,
        eos: bool,
      ) -> u32 {
        recorder(filter).response_body(&CALLBACKS, envoy, eos)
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
      pub unsafe extern "C" fn stream_complete(envoy: *mut c_void, filter: *mut c_void) {
        recorder(filter).stream_complete(&CALLBACKS, envoy)
      }

      #[export_name = concat!($prefix, "on_http_filter_http_callout_done")]
      #[allow(clippy::too_many_arguments)]
      pub unsafe extern "C" fn http_callout_done(
        envoy: *mut c_void,
        filter: *mut c_void,
        callout_id: u64,
        result: u32,
        headers: *const Header,
        headers_size: usize,
        body: *const Buffer,
        body_size: usize,
      ) {
        recorder(filter).callout_done(
          &CALLBACKS,
          envoy,
          callout_id,
          result,
          headers,
          headers_size,
          body,
          body_size,
        )
      }
      #[export_name = concat!($prefix, "on_http_filter_http_stream_headers")]
      pub unsafe extern "C" fn http_stream_headers(
        envoy: *mut c_void,
        filter: *mut c_void,
        stream_id: u64,
        headers: *const Header,
        headers_size: usize,
        end_stream: bool,
      ) {
        recorder(filter).http_stream_headers(
          &CALLBACKS,
          envoy,
          stream_id,
          headers,
          headers_size,
          end_stream,
        )
      }
      #[export_name = concat!($prefix, "on_http_filter_http_stream_data")]
      pub unsafe extern "C" fn http_stream_data(
        _envoy: *mut c_void,
        filter: *mut c_void,
        _stream_id: u64,
        data: *const Buffer,
        data_count: usize,
        _end_stream: bool,
      ) {
        recorder(filter).http_stream_data(data, data_count)
      }
      #[export_name = concat!($prefix, "on_http_filter_http_stream_trailers")]
      pub unsafe extern "C" fn http_stream_trailers(
        _envoy: *mut c_void,
        filter: *mut c_void,
        stream_id: u64,
        trailers: *const Header,
        trailers_size: usize,
      ) {
        recorder(filter).http_stream_trailers(stream_id, trailers, trailers_size)
      }
      #[export_name = concat!($prefix, "on_http_filter_http_stream_complete")]
      pub unsafe extern "C" fn http_stream_complete(
        envoy: *mut c_void,
        filter: *mut c_void,
        stream_id: u64,
      ) {
        recorder(filter).http_stream_complete(&CALLBACKS, envoy, stream_id)
      }
      #[export_name = concat!($prefix, "on_http_filter_http_stream_reset")]
      pub unsafe extern "C" fn http_stream_reset(
        envoy: *mut c_void,
        filter: *mut c_void,
        stream_id: u64,
        reason: u32,
      ) {
        recorder(filter).http_stream_reset(&CALLBACKS, envoy, stream_id, reason)
      }
      #[export_name = concat!($prefix, "on_http_filter_scheduled")]
      pub unsafe extern "C" fn scheduled(envoy: *mut c_void, filter: *mut c_void, event_id: u64) {
        recorder(filter).scheduled(&CALLBACKS, envoy, event_id)
      }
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
    static SET: RefCell<Vec<(u32, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    static BODIES: RefCell<[Option<Vec<u8>>; 4]> = const { RefCell::new([None, None, None, None]) };
    static LIMIT: RefCell<u64> = const { RefCell::new(1024) };
  }

  // A fake host whose request headers are `DENY` when `envoy` is non-null and empty otherwise.
  const DENY: [(&[u8], &[u8]); 3] = [
    (b":path", b"/"),
    (b"x-deny", b"1"),
    (b"x-request-id", b"abc"),
  ];

  const BUFFER: [(&[u8], &[u8]); 2] = [(b":path", b"/"), (b"x-body", b"buffer")];
  const ADD: [(&[u8], &[u8]); 1] = [(b"x-body", b"add")];
  const RESP: [(&[u8], &[u8]); 1] = [(b"x-body", b"resp")];
  const LIMITED: [(&[u8], &[u8]); 1] = [(b"x-buffer-limit", b"5")];
  const BAD_LIMIT: [(&[u8], &[u8]); 1] = [(b"x-buffer-limit", b"-1")];
  const HOLD: [(&[u8], &[u8]); 1] = [(b"x-body", b"hold")];
  const ASYNC: [(&[u8], &[u8]); 1] = [(b"x-async", b"continue")];
  const FILTER_STATE_SET: [(&[u8], &[u8]); 1] = [(b"x-filter-state", b"v")];
  const FILTER_STATE_READ: [(&[u8], &[u8]); 1] = [(b"x-filter-state-read", b"1")];
  const ATTRIBUTES: [(&[u8], &[u8]); 1] = [(b"x-attributes", b"1")];
  const TIMING: [(&[u8], &[u8]); 1] = [(b"x-timing", b"1")];
  const RESPOND_FULL: [(&[u8], &[u8]); 1] = [(b"x-respond", b"full")];
  const RESPOND_SECOND: [(&[u8], &[u8]); 1] = [(b"x-respond", b"second:echo")];
  const RESPOND_ECHO: [(&[u8], &[u8]); 1] = [(b"x-respond", b"echo")];
  const CONTROL: [(&[u8], &[u8]); 2] = [
    (
      b"x-control",
      b"request:drain, request:go-away,response:reset,bogus",
    ),
    (b"x-upstream-info", b""),
  ];
  const RECREATE: [(&[u8], &[u8]); 1] = [(b"x-control", b"request:recreate,response:recreate")];
  const STATS: [(&[u8], &[u8]); 1] = [(b"x-stats", b"3")];
  const STATS_BOGUS: [(&[u8], &[u8]); 1] = [(b"x-stats", b"many")];
  const CONFIG: [(&[u8], &[u8]); 4] = [
    (b"x-config-stats", b"2"),
    (b"x-config-events", b"1"),
    (b"x-socket-option", b"1"),
    (b"x-span", b"1"),
  ];
  const SECRETS_AND_EVENTS: [(&[u8], &[u8]); 2] =
    [(b"x-secrets", b"1"), (b"x-config-events", b"1")];
  const SPAN: [(&[u8], &[u8]); 1] = [(
    b"x-span",
    b"tag,operation,log,ids,baggage,child,unsample,disable,sampled",
  )];
  const CONTROL_NOW: [(&[u8], &[u8]); 1] = [(
    b"x-control",
    b"request:go-away-now,request:drain,complete:go-away",
  )];
  const METADATA: [(&[u8], &[u8]); 7] = [
    (b"x-custom-flag", b"A,B"),
    (b"x-metadata", b"t"),
    (b"x-lb-version", b"v2"),
    (b"x-reroute", b"1"),
    (b"x-refresh-cluster", b"other"),
    (b"x-override-host", b"10.0.0.1:80"),
    (b"x-override-strict", b"1"),
  ];

  fn headers_of(envoy: *mut c_void, header_type: u32) -> &'static [(&'static [u8], &'static [u8])] {
    if header_type != REQUEST_HEADERS {
      return &[];
    }
    match envoy as usize {
      0 => &[],
      1 => &BUFFER,
      2 => &ADD,
      3 => &RESP,
      4 => &LIMITED,
      5 => &BAD_LIMIT,
      6 => &HOLD,
      7 => &ASYNC,
      8 => &METADATA,
      11 => &FILTER_STATE_SET,
      12 => &FILTER_STATE_READ,
      13 => &ATTRIBUTES,
      14 => &TIMING,
      15 => &RESPOND_FULL,
      16 => &RESPOND_SECOND,
      17 => &RESPOND_ECHO,
      18 => &CONTROL,
      19 => &CONTROL_NOW,
      20 | 21 => &RECREATE,
      22 => &STATS,
      23 => &STATS_BOGUS,
      24 => &CONFIG,
      25 => &SPAN,
      26 => &SECRETS_AND_EVENTS,
      _ => &DENY,
    }
  }

  fn host(n: usize) -> *mut c_void {
    n as *mut c_void
  }

  fn set_bodies(bodies: [Option<&[u8]>; 4]) {
    BODIES.with(|b| *b.borrow_mut() = bodies.map(|b| b.map(<[u8]>::to_vec)));
  }

  fn bodies() -> [Option<Vec<u8>>; 4] {
    BODIES.with(|b| b.borrow().clone())
  }

  unsafe extern "C" fn set_header(
    _: *mut c_void,
    header_type: u32,
    key: Buffer,
    _: Buffer,
  ) -> bool {
    SET.with(|s| s.borrow_mut().push((header_type, key.bytes().to_vec())));
    true
  }

  unsafe extern "C" fn get_body_chunks_size(_: *mut c_void, body_type: u32) -> usize {
    BODIES.with(|b| {
      b.borrow()[body_type as usize]
        .as_ref()
        .map_or(0, |b| usize::from(!b.is_empty()))
    })
  }

  unsafe extern "C" fn get_body_chunks(_: *mut c_void, body_type: u32, out: *mut Buffer) -> bool {
    BODIES.with(|b| match &b.borrow()[body_type as usize] {
      Some(body) => {
        if !body.is_empty() {
          // The thread-local outlives the call; the recorder copies the bytes at once.
          *out = Buffer {
            ptr: body.as_ptr(),
            length: body.len(),
          };
        }
        true
      },
      None => false,
    })
  }

  unsafe extern "C" fn append_body(_: *mut c_void, body_type: u32, data: Buffer) -> bool {
    BODIES.with(|b| {
      let mut b = b.borrow_mut();
      let slot = &mut b[body_type as usize];
      match slot {
        Some(body) => body.extend_from_slice(data.bytes()),
        None if body_type == BUFFERED_REQUEST_BODY => *slot = Some(data.bytes().to_vec()),
        None => return false,
      }
      true
    })
  }

  unsafe extern "C" fn drain_body(_: *mut c_void, body_type: u32, size: usize) -> bool {
    BODIES.with(|b| match &mut b.borrow_mut()[body_type as usize] {
      Some(body) => {
        body.drain(.. size.min(body.len()));
        true
      },
      None => false,
    })
  }

  unsafe extern "C" fn received_buffered(_: *mut c_void) -> bool {
    false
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

  unsafe extern "C" fn get_buffer_limit(_: *mut c_void) -> u64 {
    LIMIT.with(|l| *l.borrow())
  }

  unsafe extern "C" fn set_buffer_limit(_: *mut c_void, limit: u64) {
    LIMIT.with(|l| *l.borrow_mut() = limit);
  }

  // The recorder commits from a thread of its own.
  static COMMITS: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

  thread_local! {
    static CONTINUED: RefCell<bool> = const { RefCell::new(false) };
  }

  unsafe extern "C" fn scheduler_new(_: *mut c_void) -> *mut c_void {
    host(42)
  }

  unsafe extern "C" fn scheduler_commit(scheduler: *mut c_void, event_id: u64) {
    assert_eq!(scheduler, host(42));
    COMMITS.lock().unwrap().push(event_id);
  }

  unsafe extern "C" fn scheduler_delete(scheduler: *mut c_void) {
    assert_eq!(scheduler, host(42));
    COMMITS.lock().unwrap().push(0);
  }

  unsafe extern "C" fn continue_decoding(_: *mut c_void) {
    CONTINUED.with(|c| *c.borrow_mut() = true);
  }

  const CB: Callbacks = Callbacks {
    get_header,
    get_headers_size,
    get_headers,
    add_header,
    set_header,
    send_response,
    get_body_chunks_size,
    get_body_chunks,
    append_body,
    drain_body,
    received_buffered_request_body: received_buffered,
    received_buffered_response_body: received_buffered,
    get_buffer_limit,
    set_buffer_limit,
    scheduler_new,
    scheduler_commit,
    scheduler_delete,
    continue_decoding,
    get_most_specific_route_config,
    clear_route_cache,
    clear_route_cluster_cache,
    set_upstream_override_host,
    set_dynamic_metadata_string,
    set_dynamic_metadata_number,
    set_dynamic_metadata_bool,
    add_dynamic_metadata_list_string,
    add_dynamic_metadata_list_number,
    get_metadata_string,
    get_metadata_number,
    get_metadata_list_size,
    get_metadata_keys_count,
    get_metadata_keys,
    get_metadata_namespaces_count,
    set_filter_state_bytes,
    get_filter_state_bytes,
    set_filter_state_typed,
    get_filter_state_typed,
    has_filter_state,
    set_filter_state_value,
    set_filter_state_object,
    get_filter_state_object,
    get_attribute_string,
    get_attribute_int,
    get_attribute_bool,
    get_timing_info,
    add_custom_flag,
    send_response_headers,
    send_response_data,
    send_response_trailers,
    reset_stream,
    send_go_away_and_close,
    drain_connection_upon_completion,
    get_upstream_remote_address,
    get_upstream_hosts_attempted_size,
    get_upstream_hosts_attempted,
    get_upstream_connection_ids_attempted_size,
    get_upstream_connection_ids_attempted,
    get_downstream_direct_remote_address,
    get_cluster_host_count,
    get_worker_index,
    recreate_stream,
    http_callout,
    start_http_stream,
    reset_http_stream,
    http_stream_send_data,
    http_stream_send_trailers,
    define_counter,
    define_gauge,
    define_histogram,
    increment_counter,
    increment_gauge,
    decrement_gauge,
    set_gauge,
    record_histogram_value,
    config_increment_counter,
    config_increment_gauge,
    config_decrement_gauge,
    config_set_gauge,
    config_record_histogram_value,
    config_scheduler_new,
    config_scheduler_commit,
    config_scheduler_delete,
    config_get_load_shed_point,
    load_shed_point_should_shed_load,
    config_generic_secret_subscribe,
    config_get_generic_secret,
    get_generic_secret,
    get_active_span,
    span_set_tag,
    span_set_tag_batch,
    span_set_operation,
    span_log,
    span_set_sampled,
    span_disable_local_decision,
    span_get_baggage,
    span_set_baggage,
    span_get_trace_id,
    span_get_span_id,
    span_is_sampled,
    span_spawn_child,
    child_span_finish,
    set_socket_option_int,
    get_socket_option_int,
  };

  /// Each key's value and life span.
  type Entries = std::collections::HashMap<Vec<u8>, (Vec<u8>, u32)>;

  thread_local! {
    /// The filter state of the fake host, and its module object.
    static FILTER_STATE: RefCell<Entries> = RefCell::new(Entries::new());
    static OBJECT: RefCell<Option<(*mut c_void, unsafe extern "C" fn(*mut c_void))>> =
      const { RefCell::new(None) };
  }

  /// Stores like Envoy, which refuses a key held at another life span, and only makes typed
  /// objects of strings.
  fn store(key: Buffer, value: Buffer, life_span: u32) -> bool {
    let (key, value) = unsafe { (key.bytes().to_vec(), value.bytes().to_vec()) };
    FILTER_STATE.with(|s| {
      let mut s = s.borrow_mut();
      if s.get(&key).is_some_and(|(_, held)| *held != life_span) {
        return false;
      }
      s.insert(key, (value, life_span));
      true
    })
  }

  unsafe extern "C" fn set_filter_state_bytes(_: *mut c_void, k: Buffer, v: Buffer) -> bool {
    store(k, v, LIFE_SPAN_FILTER_CHAIN)
  }

  unsafe extern "C" fn get_filter_state_bytes(_: *mut c_void, k: Buffer, out: *mut Buffer) -> bool {
    FILTER_STATE.with(|s| match s.borrow().get(k.bytes()) {
      Some((v, _)) => {
        // The thread-local outlives the call; the recorder copies the bytes at once.
        *out = Buffer {
          ptr: v.as_ptr(),
          length: v.len(),
        };
        true
      },
      None => false,
    })
  }

  unsafe extern "C" fn set_filter_state_typed(_: *mut c_void, k: Buffer, v: Buffer) -> bool {
    k.bytes() != b"envoy.bool" && store(k, v, LIFE_SPAN_FILTER_CHAIN)
  }

  unsafe extern "C" fn get_filter_state_typed(_: *mut c_void, k: Buffer, out: *mut Buffer) -> bool {
    get_filter_state_bytes(std::ptr::null_mut(), k, out)
  }

  unsafe extern "C" fn has_filter_state(_: *mut c_void, k: Buffer) -> bool {
    FILTER_STATE.with(|s| s.borrow().contains_key(k.bytes()))
      || (k.bytes() == b"recorder.obj" && OBJECT.with(|o| o.borrow().is_some()))
  }

  unsafe extern "C" fn set_filter_state_value(
    _: *mut c_void,
    k: Buffer,
    v: Buffer,
    life_span: u32,
    _: u32,
  ) -> bool {
    store(k, v, life_span)
  }

  unsafe extern "C" fn set_filter_state_object(
    _: *mut c_void,
    _: Buffer,
    object: *mut c_void,
    destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    _: u32,
  ) -> bool {
    OBJECT.with(|o| *o.borrow_mut() = Some((object, destructor.unwrap())));
    true
  }

  unsafe extern "C" fn get_filter_state_object(_: *mut c_void, k: Buffer) -> *mut c_void {
    match OBJECT.with(|o| *o.borrow()) {
      Some((object, _)) if k.bytes() == b"recorder.obj" => object,
      _ => std::ptr::null_mut(),
    }
  }

  /// Gives `request.path`, `source.address`, `source.port`, `request.id` and `connection.id`.
  unsafe extern "C" fn get_attribute_string(_: *mut c_void, id: u32, out: *mut Buffer) -> bool {
    let value: &'static [u8] = match id {
      0 => b"/p",
      9 => b"random",
      24 => b"1.2.3.4:5678",
      _ => return false,
    };
    *out = Buffer::of(value);
    true
  }

  unsafe extern "C" fn get_attribute_int(_: *mut c_void, id: u32, out: *mut u64) -> bool {
    let value = match id {
      15 => 200,
      25 => 5678,
      _ => return false,
    };
    *out = value;
    true
  }

  unsafe extern "C" fn add_custom_flag(_: *mut c_void, flag: Buffer) {
    call(format!("custom_flag {}", text(flag)));
  }

  unsafe extern "C" fn reset_stream(_: *mut c_void, reason: u32, details: Buffer) {
    call(format!("reset {reason} {}", text(details)));
  }

  unsafe extern "C" fn send_go_away_and_close(_: *mut c_void, graceful: bool) {
    call(format!("go_away {graceful}"));
  }

  unsafe extern "C" fn drain_connection_upon_completion(_: *mut c_void) {
    call("drain".to_string());
  }

  static UPSTREAM: &[u8] = b"10.0.0.1:80";
  static PEER: &[u8] = b"127.0.0.1:5678";

  thread_local! {
    static CONNECTED: RefCell<bool> = const { RefCell::new(false) };
  }

  unsafe extern "C" fn get_upstream_remote_address(_: *mut c_void, out: *mut Buffer) -> bool {
    *out = Buffer::of(UPSTREAM);
    CONNECTED.with(|c| *c.borrow())
  }

  unsafe extern "C" fn get_upstream_hosts_attempted_size(_: *mut c_void) -> usize {
    CONNECTED.with(|c| usize::from(*c.borrow()))
  }

  unsafe extern "C" fn get_upstream_hosts_attempted(_: *mut c_void, out: *mut Buffer) -> bool {
    let connected = CONNECTED.with(|c| *c.borrow());
    if connected {
      *out = Buffer::of(UPSTREAM);
    }
    connected
  }

  unsafe extern "C" fn get_upstream_connection_ids_attempted_size(_: *mut c_void) -> usize {
    CONNECTED.with(|c| 2 * usize::from(*c.borrow()))
  }

  unsafe extern "C" fn get_upstream_connection_ids_attempted(
    _: *mut c_void,
    out: *mut u64,
  ) -> bool {
    let connected = CONNECTED.with(|c| *c.borrow());
    if connected {
      *out = 7;
      *out.add(1) = 8;
    }
    connected
  }

  unsafe extern "C" fn get_downstream_direct_remote_address(
    _: *mut c_void,
    out: *mut Buffer,
  ) -> bool {
    *out = Buffer::of(PEER);
    true
  }

  unsafe extern "C" fn get_cluster_host_count(
    _: *mut c_void,
    priority: u32,
    total: *mut usize,
    healthy: *mut usize,
    degraded: *mut usize,
  ) -> bool {
    if priority != 0 {
      return false;
    }
    *total = 3;
    *healthy = 2;
    *degraded = 1;
    true
  }

  unsafe extern "C" fn get_worker_index(_: *mut c_void) -> u32 {
    4
  }

  /// Defines metrics with IDs counting from 0 per call, except names ending in `fail`.
  unsafe extern "C" fn define_metric(
    _: *mut c_void,
    name: Buffer,
    _: *mut Buffer,
    _: usize,
    id: *mut usize,
  ) -> u32 {
    let name = String::from_utf8_lossy(name.bytes()).into_owned();
    call(format!("define {name}"));
    if name.ends_with("fail") {
      return 3;
    }
    *id = CALLS.with(|c| c.borrow().len());
    METRICS_SUCCESS
  }

  unsafe extern "C" fn define_counter(
    e: *mut c_void,
    n: Buffer,
    l: *mut Buffer,
    s: usize,
    id: *mut usize,
  ) -> u32 {
    define_metric(e, n, l, s, id)
  }

  unsafe extern "C" fn define_gauge(
    e: *mut c_void,
    n: Buffer,
    l: *mut Buffer,
    s: usize,
    id: *mut usize,
  ) -> u32 {
    define_metric(e, n, l, s, id)
  }

  unsafe extern "C" fn define_histogram(
    e: *mut c_void,
    n: Buffer,
    l: *mut Buffer,
    s: usize,
    id: *mut usize,
  ) -> u32 {
    define_metric(e, n, l, s, id)
  }

  /// Finds metrics with IDs below 99.
  fn update(op: &str, id: usize, value: u64) -> u32 {
    call(format!("{op} {id} {value}"));
    if id < 99 {
      METRICS_SUCCESS
    } else {
      1
    }
  }

  unsafe extern "C" fn increment_counter(
    _: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    update("increment_counter", id, v)
  }

  unsafe extern "C" fn increment_gauge(
    _: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    update("increment_gauge", id, v)
  }

  unsafe extern "C" fn decrement_gauge(
    _: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    update("decrement_gauge", id, v)
  }

  unsafe extern "C" fn set_gauge(
    _: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    update("set_gauge", id, v)
  }

  unsafe extern "C" fn record_histogram_value(
    _: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    update("record_histogram_value", id, v)
  }

  unsafe extern "C" fn config_increment_counter(
    envoy: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    assert_eq!(envoy, host(0));
    update("config_increment_counter", id, v)
  }

  unsafe extern "C" fn config_increment_gauge(
    envoy: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    assert_eq!(envoy, host(0));
    update("config_increment_gauge", id, v)
  }

  unsafe extern "C" fn config_decrement_gauge(
    envoy: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    assert_eq!(envoy, host(0));
    update("config_decrement_gauge", id, v)
  }

  unsafe extern "C" fn config_set_gauge(
    envoy: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    assert_eq!(envoy, host(0));
    update("config_set_gauge", id, v)
  }

  unsafe extern "C" fn config_record_histogram_value(
    envoy: *mut c_void,
    id: usize,
    _: *mut Buffer,
    _: usize,
    v: u64,
  ) -> u32 {
    assert_eq!(envoy, host(0));
    update("config_record_histogram_value", id, v)
  }

  unsafe extern "C" fn config_scheduler_new(envoy: *mut c_void) -> *mut c_void {
    call(format!("config_scheduler_new {}", envoy as usize));
    host(43)
  }

  unsafe extern "C" fn config_scheduler_commit(scheduler: *mut c_void, event_id: u64) {
    assert_eq!(scheduler, host(43));
    call(format!("config_scheduler_commit {event_id}"));
  }

  unsafe extern "C" fn config_scheduler_delete(scheduler: *mut c_void) {
    assert_eq!(scheduler, host(43));
    call("config_scheduler_delete".to_string());
  }

  /// Has load shed points for names ending in `recorder`, which shed load.
  unsafe extern "C" fn config_get_load_shed_point(_: *mut c_void, name: Buffer) -> *mut c_void {
    let name = String::from_utf8_lossy(name.bytes()).into_owned();
    call(format!("get_load_shed_point {name}"));
    if name.ends_with("recorder") {
      host(44)
    } else {
      std::ptr::null_mut()
    }
  }

  unsafe extern "C" fn load_shed_point_should_shed_load(point: *mut c_void) -> bool {
    point == host(44)
  }

  thread_local! {
    /// The generic secrets the recorder subscribed to, by their IDs less one.
    static SECRETS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
  }

  /// Has the secrets whose names do not start with `missing`: a static one is its name
  /// backwards, and one from a config source is empty.
  unsafe extern "C" fn config_generic_secret_subscribe(
    _: *mut c_void,
    name: Buffer,
    source: Buffer,
  ) -> usize {
    let (name, source) = (text(name), text(source));
    call(format!("subscribe {name} {source:?}"));
    if name.starts_with("missing") {
      return 0;
    }
    let value: Vec<u8> = match source.is_empty() {
      true => name.bytes().rev().collect(),
      false => Vec::new(),
    };
    SECRETS.with(|secrets| {
      let mut secrets = secrets.borrow_mut();
      secrets.push(value);
      secrets.len()
    })
  }

  unsafe extern "C" fn get_secret(id: usize, result: *mut Buffer) -> bool {
    SECRETS.with(|secrets| {
      let secrets = secrets.borrow();
      let Some(secret) = secrets.get(id.wrapping_sub(1)) else {
        return false;
      };
      *result = Buffer::of(secret);
      true
    })
  }

  unsafe extern "C" fn config_get_generic_secret(
    envoy: *mut c_void,
    id: usize,
    result: *mut Buffer,
  ) -> bool {
    assert_eq!(envoy, host(0));
    get_secret(id, result)
  }

  unsafe extern "C" fn get_generic_secret(
    envoy: *mut c_void,
    id: usize,
    result: *mut Buffer,
  ) -> bool {
    assert_eq!(envoy, host(26));
    get_secret(id, result)
  }

  thread_local! {
    /// What was done to spans, as the test's fake Envoy saw it.
    static SPAN_CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
  }

  fn span_call(call: String) {
    SPAN_CALLS.with(|c| c.borrow_mut().push(call));
  }

  /// The stream of the host 25 has the span 7, and no other has one.
  unsafe extern "C" fn get_active_span(envoy: *mut c_void) -> *mut c_void {
    if envoy == host(25) {
      host(7)
    } else {
      std::ptr::null_mut()
    }
  }

  unsafe extern "C" fn span_set_tag(span: *mut c_void, key: Buffer, value: Buffer) {
    span_call(format!(
      "tag {} {}={}",
      span as usize,
      text(key),
      text(value)
    ));
  }

  unsafe extern "C" fn span_set_tag_batch(span: *mut c_void, tags: *const Header, size: usize) {
    for t in std::slice::from_raw_parts(tags, size) {
      let key = Buffer {
        ptr: t.key_ptr,
        length: t.key_length,
      };
      let value = Buffer {
        ptr: t.value_ptr,
        length: t.value_length,
      };
      span_call(format!(
        "batch {} {}={}",
        span as usize,
        text(key),
        text(value)
      ));
    }
  }

  unsafe extern "C" fn span_set_operation(span: *mut c_void, operation: Buffer) {
    span_call(format!("operation {} {}", span as usize, text(operation)));
  }

  unsafe extern "C" fn span_log(envoy: *mut c_void, span: *mut c_void, event: Buffer) {
    span_call(format!(
      "log {} {} of {}",
      span as usize,
      text(event),
      envoy as usize
    ));
  }

  unsafe extern "C" fn span_set_sampled(span: *mut c_void, sampled: bool) {
    span_call(format!("sampled {} {sampled}", span as usize));
  }

  unsafe extern "C" fn span_disable_local_decision(span: *mut c_void) {
    span_call(format!("disable {}", span as usize));
  }

  /// The baggage has what the last `span_set_baggage` put in it.
  unsafe extern "C" fn span_get_baggage(span: *mut c_void, key: Buffer, out: *mut Buffer) -> bool {
    let wanted = format!("baggage {} {}=", span as usize, text(key));
    let found = SPAN_CALLS.with(|c| {
      c.borrow()
        .iter()
        .rev()
        .find_map(|call| call.strip_prefix(&wanted).map(|v| v.to_string()))
    });
    match found {
      Some(v) => {
        let v: &'static str = Box::leak(v.into_boxed_str());
        *out = Buffer::of(v.as_bytes());
        true
      },
      None => false,
    }
  }

  unsafe extern "C" fn span_set_baggage(span: *mut c_void, key: Buffer, value: Buffer) {
    span_call(format!(
      "baggage {} {}={}",
      span as usize,
      text(key),
      text(value)
    ));
  }

  unsafe extern "C" fn span_get_trace_id(span: *mut c_void, out: *mut Buffer) -> bool {
    *out = Buffer::of(b"0af7651916cd43dd8448eb211c80319c");
    !span.is_null()
  }

  unsafe extern "C" fn span_get_span_id(span: *mut c_void, out: *mut Buffer) -> bool {
    *out = Buffer::of(b"b7ad6b7169203331");
    !span.is_null()
  }

  /// A span is sampled until it is told otherwise.
  unsafe extern "C" fn span_is_sampled(span: *mut c_void) -> bool {
    let off = format!("sampled {} false", span as usize);
    !SPAN_CALLS.with(|c| c.borrow().contains(&off))
  }

  unsafe extern "C" fn span_spawn_child(
    envoy: *mut c_void,
    span: *mut c_void,
    name: Buffer,
  ) -> *mut c_void {
    span_call(format!(
      "child of {} {} of {}",
      span as usize,
      text(name),
      envoy as usize
    ));
    host(span as usize + 1)
  }

  unsafe extern "C" fn child_span_finish(span: *mut c_void) {
    span_call(format!("finish {}", span as usize));
  }

  /// A socket option's level, name, state, direction and value.
  type SocketOption = (i64, i64, u32, u32, i64);

  thread_local! {
    static SOCKET_OPTIONS: RefCell<Vec<SocketOption>> = const { RefCell::new(Vec::new()) };
  }

  unsafe extern "C" fn set_socket_option_int(
    _: *mut c_void,
    level: i64,
    name: i64,
    state: u32,
    direction: u32,
    value: i64,
  ) -> bool {
    if i32::try_from(value).is_err() {
      return false;
    }
    SOCKET_OPTIONS.with(|o| o.borrow_mut().push((level, name, state, direction, value)));
    true
  }

  unsafe extern "C" fn get_socket_option_int(
    _: *mut c_void,
    level: i64,
    name: i64,
    state: u32,
    direction: u32,
    value: *mut i64,
  ) -> bool {
    let found = SOCKET_OPTIONS.with(|o| {
      o.borrow()
        .iter()
        .rev()
        .find(|(l, n, s, d, _)| (*l, *n, *s, *d) == (level, name, state, direction))
        .map(|o| o.4)
    });
    found.map(|v| *value = v).is_some()
  }

  /// Sends no callout.
  unsafe extern "C" fn http_callout(
    _: *mut c_void,
    _: *mut u64,
    cluster: Buffer,
    _: *mut Header,
    _: usize,
    _: Buffer,
    _: u64,
  ) -> u32 {
    call(format!(
      "callout {}",
      String::from_utf8_lossy(cluster.bytes())
    ));
    4
  }

  /// Starts stream 7 on the cluster `ok`, and no other.
  #[allow(clippy::too_many_arguments)]
  unsafe extern "C" fn start_http_stream(
    _: *mut c_void,
    id: *mut u64,
    cluster: Buffer,
    headers: *mut Header,
    size: usize,
    body: Buffer,
    end_stream: bool,
    _: u64,
  ) -> u32 {
    call(format!(
      "start_http_stream {} [{}] body={} end={end_stream}",
      String::from_utf8_lossy(cluster.bytes()),
      pairs(headers, size),
      String::from_utf8_lossy(body.bytes())
    ));
    if cluster.bytes() != b"ok" {
      return 2;
    }
    *id = 7;
    0
  }

  unsafe extern "C" fn reset_http_stream(_: *mut c_void, id: u64) {
    call(format!("reset_http_stream {id}"));
  }

  unsafe extern "C" fn http_stream_send_data(
    _: *mut c_void,
    id: u64,
    data: Buffer,
    end_stream: bool,
  ) -> bool {
    call(format!(
      "http_stream_send_data {id} {} {end_stream}",
      String::from_utf8_lossy(data.bytes())
    ));
    id == 7
  }

  unsafe extern "C" fn http_stream_send_trailers(
    _: *mut c_void,
    id: u64,
    trailers: *mut Header,
    size: usize,
  ) -> bool {
    call(format!(
      "http_stream_send_trailers {id} [{}]",
      pairs(trailers, size)
    ));
    id == 7
  }

  /// Recreates the stream of `host(20)`, which has the whole request.
  unsafe extern "C" fn recreate_stream(
    envoy: *mut c_void,
    headers: *mut Header,
    size: usize,
  ) -> bool {
    call(format!("recreate [{}]", pairs(headers, size)));
    envoy as usize == 20
  }

  unsafe fn pairs(headers: *mut Header, size: usize) -> String {
    let pairs: Vec<_> = (0 .. size)
      .map(|i| {
        let h = &*headers.add(i);
        let k = std::slice::from_raw_parts(h.key_ptr, h.key_length);
        let v = std::slice::from_raw_parts(h.value_ptr, h.value_length);
        format!(
          "{}: {}",
          String::from_utf8_lossy(k),
          String::from_utf8_lossy(v)
        )
      })
      .collect();
    pairs.join(", ")
  }

  unsafe extern "C" fn send_response_headers(
    _: *mut c_void,
    headers: *mut Header,
    size: usize,
    end_stream: bool,
  ) {
    call(format!(
      "response_headers [{}] {end_stream}",
      pairs(headers, size)
    ));
  }

  unsafe extern "C" fn send_response_data(_: *mut c_void, data: Buffer, end_stream: bool) {
    call(format!("response_data {} {end_stream}", text(data)));
  }

  unsafe extern "C" fn send_response_trailers(_: *mut c_void, trailers: *mut Header, size: usize) {
    call(format!("response_trailers [{}]", pairs(trailers, size)));
  }

  /// Has the start time and, for the response, the first byte sent downstream.
  unsafe extern "C" fn get_timing_info(envoy: *mut c_void, out: *mut Timing) {
    (*out).available = [false; 19];
    (*out).available[0] = true;
    (*out).available[14] = envoy as usize == 14;
  }

  unsafe extern "C" fn get_attribute_bool(_: *mut c_void, id: u32, out: *mut bool) -> bool {
    *out = false;
    id == 67
  }

  thread_local! {
    /// The metadata callbacks the recorder made, in order.
    static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
  }

  fn call(c: String) {
    CALLS.with(|calls| calls.borrow_mut().push(c));
  }

  fn text(b: Buffer) -> String {
    String::from_utf8_lossy(unsafe { b.bytes() }).into_owned()
  }

  unsafe extern "C" fn clear_route_cache(_: *mut c_void) {
    call("clear_route_cache".to_string());
  }

  unsafe extern "C" fn clear_route_cluster_cache(_: *mut c_void) {
    call("clear_route_cluster_cache".to_string());
  }

  unsafe extern "C" fn set_upstream_override_host(_: *mut c_void, h: Buffer, strict: bool) -> bool {
    call(format!("override {} {strict}", text(h)));
    true
  }

  unsafe extern "C" fn set_dynamic_metadata_string(
    _: *mut c_void,
    ns: Buffer,
    k: Buffer,
    v: Buffer,
  ) {
    call(format!("set {}:{}={}", text(ns), text(k), text(v)));
  }

  unsafe extern "C" fn set_dynamic_metadata_number(_: *mut c_void, ns: Buffer, k: Buffer, v: f64) {
    call(format!("set {}:{}={v}", text(ns), text(k)));
  }

  unsafe extern "C" fn set_dynamic_metadata_bool(_: *mut c_void, ns: Buffer, k: Buffer, v: bool) {
    call(format!("set {}:{}={v}", text(ns), text(k)));
  }

  unsafe extern "C" fn add_dynamic_metadata_list_string(
    _: *mut c_void,
    ns: Buffer,
    k: Buffer,
    v: Buffer,
  ) -> bool {
    call(format!("add {}:{}+={}", text(ns), text(k), text(v)));
    true
  }

  unsafe extern "C" fn add_dynamic_metadata_list_number(
    _: *mut c_void,
    ns: Buffer,
    k: Buffer,
    v: f64,
  ) -> bool {
    call(format!("add {}:{}+={v}", text(ns), text(k)));
    text(k) == "l"
  }

  unsafe extern "C" fn get_metadata_string(
    _: *mut c_void,
    source: u32,
    _: Buffer,
    k: Buffer,
    out: *mut Buffer,
  ) -> bool {
    let value: &'static [u8] = match (source, text(k).as_str()) {
      (METADATA_DYNAMIC, "tag") => b"t",
      (METADATA_ROUTE, "k") => b"route-v",
      _ => return false,
    };
    *out = Buffer::of(value);
    true
  }

  unsafe extern "C" fn get_metadata_number(
    _: *mut c_void,
    _: u32,
    _: Buffer,
    k: Buffer,
    out: *mut f64,
  ) -> bool {
    *out = 1.5;
    text(k) == "n"
  }

  unsafe extern "C" fn get_metadata_list_size(
    _: *mut c_void,
    _: u32,
    _: Buffer,
    _: Buffer,
    out: *mut usize,
  ) -> bool {
    *out = 2;
    true
  }

  const KEYS: [&[u8]; 2] = [b"tag", b"b"];

  unsafe extern "C" fn get_metadata_keys_count(_: *mut c_void, source: u32, _: Buffer) -> usize {
    if source == METADATA_DYNAMIC {
      KEYS.len()
    } else {
      0
    }
  }

  unsafe extern "C" fn get_metadata_keys(
    _: *mut c_void,
    source: u32,
    _: Buffer,
    out: *mut Buffer,
  ) -> bool {
    if source != METADATA_DYNAMIC {
      return false;
    }
    for (i, k) in KEYS.iter().enumerate() {
      *out.add(i) = Buffer::of(k);
    }
    true
  }

  unsafe extern "C" fn get_metadata_namespaces_count(_: *mut c_void, source: u32) -> usize {
    usize::from(source == METADATA_ROUTE)
  }

  #[test]
  fn records_metadata_and_steers_the_request() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    CALLS.with(|c| c.borrow_mut().clear());
    unsafe {
      assert_eq!(r.request_headers(&CB, host(8), true), CONTINUE);
    }
    assert_eq!(
      r.events[1 ..],
      [
        "metadata tag=t n=true:1.5 keys=b,tag list=true:2 not_a_list=false wrong_type=false \
         route=route-v route_keys=- route_namespaces=1 cluster_namespaces=0",
        "rerouted route=route-v",
        "override_host=true",
      ]
    );
    assert_eq!(
      CALLS.with(|c| c.borrow().clone()),
      [
        "custom_flag A",
        "custom_flag B",
        "set recorder:tag=t",
        "set recorder:n=1.5",
        "set recorder:b=true",
        "add recorder:l+=x",
        "add recorder:l+=2",
        "add recorder:tag+=1",
        "set envoy.lb:version=v2",
        "clear_route_cache",
        "clear_route_cluster_cache",
        "override 10.0.0.1:80 true",
      ]
    );
  }

  #[test]
  fn records_the_filter_state_it_stores_and_reads() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(12), true), CONTINUE);
      assert_eq!(r.request_headers(&CB, host(11), true), CONTINUE);
    }
    let none = "recorder.fs=-/-/false envoy.string=-/-/false envoy.hashable_string=-/-/false \
                envoy.bool=-/-/false recorder.req=-/-/false recorder.conn=-/-/false \
                recorder.obj=-/-/false recorder.missing=-/-/false";
    let recorded: Vec<_> = r
      .events
      .iter()
      .filter(|e| e.starts_with("filter_state"))
      .cloned()
      .collect();
    assert_eq!(
      recorded,
      [
        format!("filter_state {none}"),
        "filter_state set=[true, true, true, false, true, true, false, false, false] \
         object=true:true:true"
          .to_string(),
        "filter_state recorder.fs=v/v/true envoy.string=v/v/true envoy.hashable_string=v/v/true \
         envoy.bool=-/-/false recorder.req=v/v/true recorder.conn=v/v/true recorder.obj=-/-/true \
         recorder.missing=-/-/false"
          .to_string(),
      ]
    );
    let (object, destructor) = OBJECT.with(|o| o.borrow_mut().take()).unwrap();
    assert_eq!(unsafe { &*object.cast::<Vec<u8>>() }, b"v");
    unsafe { destructor(object) };
  }

  #[test]
  fn records_the_timings_available_in_each_hook() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(14), true), CONTINUE);
      assert_eq!(r.response_headers(&CB, host(14), true), CONTINUE);
      r.stream_complete(&CB, host(14));
    }
    let recorded: Vec<_> = r
      .events
      .iter()
      .filter(|e| e.starts_with("timing"))
      .cloned()
      .collect();
    let all = "start_time first_downstream_tx_byte_sent";
    assert_eq!(
      recorded,
      [
        format!("timing(request) {all}"),
        format!("timing(response) {all}"),
        format!("timing(complete) {all}"),
      ]
    );
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      r.request_headers(&CB, host(0), true);
      r.stream_complete(&CB, host(0));
    }
    assert!(!r.events.iter().any(|e| e.starts_with("timing")));
  }

  fn take_calls() -> Vec<String> {
    CALLS.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
  }

  #[test]
  fn answers_the_request_itself_when_x_respond_names_it() {
    take_calls();
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(15), true), STOP_ITERATION);
    }
    assert_eq!(
      take_calls(),
      [
        "response_headers [:status: 200, x-own: full] false",
        "response_data own body false",
        "response_trailers [x-own-trailer: 1]",
      ]
    );
    assert!(r.events.contains(&"respond=full".to_string()));

    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(16), false), CONTINUE);
      assert_eq!(r.request_body(&CB, host(16), true), CONTINUE);
    }
    assert!(take_calls().is_empty());

    let mut r = recorder_writing_to(std::path::Path::new(""));
    set_bodies([Some(b"chunk"), None, None, None]);
    unsafe {
      assert_eq!(r.request_headers(&CB, host(17), false), STOP_ITERATION);
      assert_eq!(
        r.request_body(&CB, host(17), false),
        STOP_ITERATION_NO_BUFFER
      );
      assert_eq!(r.request_trailers(&CB, host(17)), STOP_ITERATION);
    }
    assert_eq!(
      take_calls(),
      [
        "response_headers [:status: 200, x-own: echo] false",
        "response_data chunk false",
        "response_trailers [x-own-trailer: echo]",
      ]
    );
    assert!(r
      .events
      .contains(&"request_body(eos=false) echo=chunk".to_string()));
  }

  #[test]
  fn controls_the_stream_and_records_upstream_info_when_asked() {
    take_calls();
    CONNECTED.with(|c| *c.borrow_mut() = false);
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(18), true), CONTINUE);
      assert_eq!(take_calls(), ["drain", "go_away true"]);
      CONNECTED.with(|c| *c.borrow_mut() = true);
      assert_eq!(r.response_headers(&CB, host(18), true), STOP_ITERATION);
      assert_eq!(take_calls(), ["reset 0 recorder_reset"]);
      r.stream_complete(&CB, host(18));
    }
    let recorded: Vec<_> = r
      .events
      .iter()
      .filter(|e| e.starts_with("control") || e.starts_with("upstream_info"))
      .cloned()
      .collect();
    let common =
      "direct=Some(\"127.0.0.1:*\") cluster_hosts=Some((3, 2, 1)) priority_1=false worker=4";
    let connected = format!(
      "remote=Some(\"10.0.0.1:80\") hosts=true:[\"10.0.0.1:80\"] connection_ids=true {common}"
    );
    assert_eq!(
      recorded,
      [
        format!("upstream_info(request) remote=None hosts=false:[] connection_ids=false {common}"),
        "control(request:drain)".to_string(),
        "control(request:go-away)".to_string(),
        format!("upstream_info(response) {connected}"),
        "control(response:reset)".to_string(),
        format!("upstream_info(complete) {connected}"),
      ]
    );

    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(19), true), STOP_ITERATION);
      assert_eq!(r.response_headers(&CB, host(0), true), CONTINUE);
    }
    assert_eq!(take_calls(), ["go_away false"]);
    unsafe { r.stream_complete(&CB, host(19)) };
    assert_eq!(take_calls(), ["go_away true"]);

    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(21), true), CONTINUE);
      assert_eq!(r.response_headers(&CB, host(21), true), CONTINUE);
      assert_eq!(r.request_headers(&CB, host(20), true), STOP_ITERATION);
    }
    assert_eq!(
      take_calls(),
      [
        "recreate []",
        "recreate [:status: 302, x-recreated: response]",
        "recreate []",
      ]
    );
    assert_eq!(
      r.events
        .iter()
        .filter(|e| e.starts_with("recreated"))
        .collect::<Vec<_>>(),
      ["recreated=false", "recreated=false"]
    );
    assert!(!r.events.iter().any(|e| e.starts_with("upstream_info")));
    CONNECTED.with(|c| *c.borrow_mut() = false);
  }

  #[test]
  fn records_the_attributes_with_volatile_ones_masked() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(13), true), CONTINUE);
      assert_eq!(r.response_headers(&CB, host(13), true), CONTINUE);
      assert_eq!(r.request_headers(&CB, host(0), true), CONTINUE);
    }
    let recorded: Vec<_> = r
      .events
      .iter()
      .filter(|e| e.starts_with("attributes"))
      .cloned()
      .collect();
    let all = "0=/p 9=* 15#200 24=1.2.3.4:* 25#* 67?false";
    assert_eq!(
      recorded,
      [
        format!("attributes(request) {all}"),
        format!("attributes(response) {all}"),
      ]
    );
  }

  thread_local! {
    static ROUTE_CONFIG: RefCell<*const c_void> = const { RefCell::new(std::ptr::null()) };
  }

  unsafe extern "C" fn get_most_specific_route_config(_: *mut c_void) -> *const c_void {
    ROUTE_CONFIG.with(|c| *c.borrow())
  }

  fn recorder_writing_to(path: &std::path::Path) -> Recorder {
    Recorder {
      name: "recorder".to_string(),
      trace_path: path.to_string_lossy().into_owned(),
      events: Vec::new(),
      body_mode: Vec::new(),
      async_mode: Vec::new(),
      timing: false,
      respond: Vec::new(),
      upstream_info: false,
      metrics: Metrics::default(),
      callout: Vec::new(),
      callout_body: Vec::new(),
      callouts_left: 0,
      stream: Stream::default(),
      config_envoy: std::ptr::null_mut(),
      config_events: Arc::default(),
      secrets: Arc::default(),
    }
  }

  #[test]
  fn holds_the_response_headers_until_the_body_is_in() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(6), true), CONTINUE);
      assert_eq!(r.response_headers(&CB, host(6), false), STOP_ITERATION);
      assert_eq!(r.response_headers(&CB, host(6), true), CONTINUE);
      set_bodies([None, None, Some(b"ok"), None]);
      assert_eq!(
        r.response_body(&CB, host(6), false),
        STOP_ITERATION_AND_BUFFER
      );
    }
  }

  #[test]
  fn schedules_two_events_from_another_thread_and_continues_on_the_second() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(7), false), STOP_ITERATION);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while COMMITS.lock().unwrap().len() < 3 && std::time::Instant::now() < deadline {
      std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(*COMMITS.lock().unwrap(), [1, 2, 0]);
    unsafe {
      r.scheduled(&CB, host(7), 1);
      assert!(!CONTINUED.with(|c| *c.borrow()));
      r.scheduled(&CB, host(7), 2);
    }
    assert!(CONTINUED.with(|c| *c.borrow()));
    assert!(r
      .events
      .ends_with(&["scheduled(1)".to_string(), "scheduled(2)".to_string()]));
  }

  #[test]
  fn records_and_sets_the_buffer_limit() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(5), false), CONTINUE);
      assert_eq!(get_buffer_limit(host(5)), 1024);
      assert_eq!(r.request_headers(&CB, host(4), false), CONTINUE);
      assert_eq!(get_buffer_limit(host(4)), 5);
    }
    assert_eq!(
      r.events
        .iter()
        .filter(|e| e.starts_with("buffer_limit"))
        .collect::<Vec<_>>(),
      ["buffer_limit=1024"]
    );
  }

  #[test]
  fn buffers_the_request_body_and_sends_it_on_bracketed() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      assert_eq!(r.request_headers(&CB, host(1), false), CONTINUE);
      assert_eq!(
        SET.with(|s| s.borrow().clone()),
        [(REQUEST_HEADERS, b"content-length".to_vec())]
      );
      set_bodies([Some(b"ab"), None, None, None]);
      assert_eq!(
        r.request_body(&CB, host(1), false),
        STOP_ITERATION_AND_BUFFER
      );
      set_bodies([Some(b"c"), Some(b"ab"), None, None]);
      assert_eq!(r.request_body(&CB, host(1), true), CONTINUE);
    }
    assert_eq!(bodies()[0].as_deref(), Some(&b"[abc]"[..]));
    assert_eq!(bodies()[1].as_deref(), Some(&b""[..]));
    assert_eq!(
      r.events[1 ..],
      [
        "request_body(eos=false) received=ab buffered=- response=- from_buffer=false",
        "request_body(eos=true) received=c buffered=ab response=- from_buffer=false",
      ]
    );
  }

  #[test]
  fn adds_a_body_and_appends_to_the_response() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    set_bodies([None; 4]);
    unsafe { r.request_headers(&CB, host(2), true) };
    assert_eq!(r.events[1], "append_body(added)=true");
    assert_eq!(bodies()[1].as_deref(), Some(&b"added"[..]));

    let mut r = recorder_writing_to(std::path::Path::new(""));
    unsafe {
      r.request_headers(&CB, host(3), true);
      set_bodies([None, None, Some(b"o"), None]);
      assert_eq!(
        r.response_body(&CB, host(3), false),
        STOP_ITERATION_AND_BUFFER
      );
      set_bodies([None, None, Some(b"k"), Some(b"o")]);
      assert_eq!(r.response_body(&CB, host(3), true), CONTINUE);
    }
    assert_eq!(bodies()[2].as_deref(), Some(&b"k!"[..]));
    assert_eq!(
      r.events[2],
      "response_body(eos=true) received=k buffered=o request=- from_buffer=false"
    );
  }

  #[test]
  fn records_a_stream_and_writes_one_json_line() {
    let path = std::env::temp_dir().join(format!("recorder_trace_{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut r = recorder_writing_to(&path);
    let envoy = std::ptr::null_mut();
    assert_eq!(unsafe { r.request_headers(&CB, envoy, false) }, CONTINUE);
    assert_eq!(unsafe { r.request_body(&CB, envoy, true) }, CONTINUE);
    assert_eq!(unsafe { r.response_headers(&CB, envoy, true) }, CONTINUE);
    assert_eq!(r.local_reply(503, b"d", false), CONTINUE);
    unsafe { r.stream_complete(&CB, host(0)) };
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
  fn callout_results_continue_the_request_or_reply() {
    let headers = header_vector(&[
      (b":status", b"200"),
      (b"x-envoy-upstream-service-time", b"3"),
    ]);
    let body = [Buffer::of(b"o"), Buffer::of(b"k")];
    let mut r = recorder_writing_to(std::path::Path::new(""));
    CONTINUED.with(|c| *c.borrow_mut() = false);
    unsafe {
      r.callout_done(&CB, host(0), 1, 0, headers.as_ptr(), 2, body.as_ptr(), 2);
    }
    assert!(CONTINUED.with(|c| *c.borrow()));
    assert_eq!(
      r.events,
      ["callout_done(1)=0 [:status: 200, x-envoy-upstream-service-time: *] body=ok"]
    );

    // A second callout that cannot go, a failure and another status all reply.
    take_calls();
    r.callout = b"c /p 5".to_vec();
    r.callouts_left = 1;
    for (result, headers, size) in [
      (0, headers.as_ptr(), 2),
      (1, std::ptr::null(), 0),
      (0, header_vector(&[(b":status", b"503")]).as_ptr(), 1),
    ] {
      SENT.with(|s| *s.borrow_mut() = None);
      CONTINUED.with(|c| *c.borrow_mut() = false);
      unsafe {
        r.callout_done(&CB, host(0), 2, result, headers, size, std::ptr::null(), 0);
      }
      assert_eq!(SENT.with(|s| *s.borrow()), Some(403));
      assert!(!CONTINUED.with(|c| *c.borrow()));
    }
    assert_eq!(take_calls(), ["callout c"]);
    assert_eq!(r.events[2], "callout(c /p 5)=4");
    assert_eq!(r.events[3], "callout_done(2)=1 [] body=");
  }

  #[test]
  fn streams_record_their_response_and_continue_or_reply() {
    take_calls();
    let mut r = recorder_writing_to(std::path::Path::new(""));
    r.stream = Stream {
      spec: b"ok /p 9".to_vec(),
      body: b"hello".to_vec(),
      open: true,
      reset_at: b"start".to_vec(),
      ..Default::default()
    };
    assert!(unsafe { r.start_stream(&CB, host(0)) });
    assert_eq!(
      take_calls(),
      [
        "start_http_stream ok [:method: POST, Host: stream.example.com, x-stream-from: recorder, \
         :path: /p] body=hello end=false",
        "http_stream_send_data 7  more false",
        "http_stream_send_trailers 7 [x-stream-trailer: 1]",
        "reset_http_stream 7",
      ]
    );
    assert_eq!(
      r.events,
      [
        "stream(ok /p 9)=0 id=7",
        "stream_sent(true, true)",
        "stream_reset_call(7)"
      ]
    );

    // A stream that cannot start is recorded, and the request goes on.
    r.events.clear();
    r.stream = Stream {
      spec: b"gone -".to_vec(),
      ..Default::default()
    };
    assert!(!unsafe { r.start_stream(&CB, host(0)) });
    assert_eq!(
      take_calls(),
      [
        "start_http_stream gone [:method: GET, Host: stream.example.com, x-stream-from: recorder] \
         body= end=true"
      ]
    );
    assert_eq!(r.events, ["stream(gone -)=2"]);

    // A 200 continues the request once the stream completes.
    r.events.clear();
    r.stream.reset_at = b"headers".to_vec();
    let headers = header_vector(&[
      (b":status", b"200"),
      (b"x-envoy-upstream-service-time", b"3"),
    ]);
    let body = [Buffer::of(b"o"), Buffer::of(b"k")];
    let trailers = header_vector(&[(b"x-t", b"1")]);
    CONTINUED.with(|c| *c.borrow_mut() = false);
    unsafe {
      r.http_stream_headers(&CB, host(0), 7, headers.as_ptr(), 2, false);
      r.http_stream_data(body.as_ptr(), 2);
      r.http_stream_data(std::ptr::null(), 0);
      r.http_stream_trailers(7, trailers.as_ptr(), 1);
      r.http_stream_complete(&CB, host(0), 7);
    }
    assert!(CONTINUED.with(|c| *c.borrow()));
    assert_eq!(
      take_calls(),
      ["reset_http_stream 7", "http_stream_send_data 7  true"]
    );
    assert_eq!(
      r.events,
      [
        "stream_headers(7) [:status: 200, x-envoy-upstream-service-time: *] end=false",
        "stream_reset_call(7)",
        "stream_trailers(7) [x-t: 1]",
        "stream_complete(7) body=ok send_after=true",
      ]
    );

    // Another status, or a reset, replies.
    for reset in [false, true] {
      r.events.clear();
      r.stream = Stream::default();
      SENT.with(|s| *s.borrow_mut() = None);
      CONTINUED.with(|c| *c.borrow_mut() = false);
      unsafe {
        r.http_stream_headers(&CB, host(0), 8, std::ptr::null(), 0, true);
        if reset {
          r.http_stream_reset(&CB, host(0), 8, 2);
        } else {
          r.http_stream_complete(&CB, host(0), 8);
        }
      }
      assert_eq!(SENT.with(|s| *s.borrow()), Some(403));
      assert!(!CONTINUED.with(|c| *c.borrow()));
      assert_eq!(
        r.events[1],
        if reset {
          "stream_reset(8)=2 body="
        } else {
          "stream_complete(8) body= send_after=false"
        }
      );
    }
  }

  #[test]
  fn denies_requests_with_x_deny_and_masks_request_ids() {
    let mut r = recorder_writing_to(std::path::Path::new(""));
    let envoy = host(9);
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
    unsafe { r.stream_complete(&CB, host(0)) };
  }

  #[test]
  fn unwritable_trace_path_is_not_fatal() {
    let mut r = recorder_writing_to(std::path::Path::new("/nonexistent-dir/trace"));
    unsafe { r.stream_complete(&CB, host(0)) };
    assert_eq!(r.events, ["stream_complete"]);
  }

  #[test]
  fn defines_and_updates_its_metrics() {
    let metric_calls = || {
      take_calls()
        .into_iter()
        .filter(|c| c.contains("gauge") || c.contains("counter") || c.contains("histogram"))
        .collect::<Vec<_>>()
    };
    take_calls();
    unsafe {
      let c = config_new(&CB, host(0), b"m", b"");
      assert_eq!(
        take_calls(),
        [
          "define recorder.m.streams",
          "define recorder.m.active",
          "define recorder.m.sizes",
          "define recorder_set.m",
          "config_scheduler_new 0",
          "config_scheduler_commit 1",
          "get_load_shed_point envoy.load_shed_points.recorder",
        ]
      );
      let f = filter_new(c);
      recorder(f).request_headers(&CB, host(22), true);
      assert_eq!(
        metric_calls(),
        [
          "increment_counter 1 3",
          "increment_gauge 2 6",
          "decrement_gauge 2 3",
          "record_histogram_value 3 3",
          "set_gauge 4 3",
          "increment_counter 99 1",
        ]
      );
      assert!(recorder(f)
        .events
        .contains(&"stats [0, 0, 0, 0, 0, 1]".to_string()));
      recorder(f).request_headers(&CB, host(0), true);
      assert_eq!(metric_calls(), Vec::<String>::new());
      filter_destroy(f);
      config_destroy(&CB, c);

      take_calls();
      let c = config_new(&CB, host(0), b"fail", b"");
      take_calls();
      let f = filter_new(c);
      recorder(f).request_headers(&CB, host(23), true);
      assert_eq!(
        metric_calls(),
        [
          "increment_counter 1 1",
          "increment_gauge 2 2",
          "decrement_gauge 2 1",
          "record_histogram_value 3 1",
          "increment_counter 99 1",
        ]
      );
      assert!(recorder(f)
        .events
        .contains(&"stats [0, 0, 0, 0, -, 1]".to_string()));
      filter_destroy(f);
      config_destroy(&CB, c);
    }
  }

  #[test]
  fn the_configuration_subscribes_to_the_secrets_it_names_and_the_filter_reads_them() {
    take_calls();
    SECRETS.with(|secrets| secrets.borrow_mut().clear());
    unsafe {
      let config = b"/tmp/x\nsecret token\n secret missing\nsecret sds {\"ads\": {}}\nother";
      let c = config_new(&CB, host(0), b"m", config);
      let calls = take_calls();
      for expected in [
        "subscribe token \"\"",
        "subscribe missing \"\"",
        "subscribe sds \"{\\\"ads\\\": {}}\"",
      ] {
        assert!(
          calls.contains(&expected.to_string()),
          "{expected} in {calls:?}"
        );
      }
      let f = filter_new(c);
      assert_eq!(recorder(f).trace_path, "/tmp/x");
      recorder(f).request_headers(&CB, host(26), true);
      let events = &recorder(f).events;
      for expected in [
        "config_events [load_shed_point=some shed=true, secret token id=1 now=\"nekot\", secret \
         missing id=0 now=none, secret sds id=2 now=\"\"]",
        "secrets [1=\"nekot\", 0=none, 2=\"\", 4=none, 0=none]",
        "config_secrets [1=\"nekot\", 0=none, 2=\"\", 4=none, 0=none]",
      ] {
        assert!(
          events.contains(&expected.to_string()),
          "{expected} in {events:?}"
        );
      }
      filter_destroy(f);
      config_destroy(&CB, c);
    }
  }

  #[test]
  fn the_configuration_records_its_events_and_updates_its_metrics() {
    take_calls();
    unsafe {
      let c = config_new(&CB, host(0), b"m", b"");
      config_scheduled(c, 1);
      take_calls();
      let f = filter_new(c);
      recorder(f).request_headers(&CB, host(24), true);
      let events = &recorder(f).events;
      for expected in [
        "config_stats [0, 0, 0, 0, 0, 1]",
        "config_events [load_shed_point=some shed=true, config_scheduled(1)]",
        "socket_option set=true get=Some(1) bound=None too_big=false",
        "span=none",
      ] {
        assert!(
          events.contains(&expected.to_string()),
          "{expected} in {events:?}"
        );
      }
      assert_eq!(
        take_calls()
          .into_iter()
          .filter(|c| c.starts_with("config_"))
          .collect::<Vec<_>>(),
        [
          "config_increment_counter 1 2",
          "config_increment_gauge 2 4",
          "config_decrement_gauge 2 2",
          "config_record_histogram_value 3 2",
          "config_set_gauge 4 2",
          "config_increment_counter 99 1",
        ]
      );
      filter_destroy(f);
      config_destroy(&CB, c);
      assert_eq!(take_calls(), ["config_scheduler_delete"]);
    }
  }

  #[test]
  fn the_stream_s_span_is_changed_as_x_span_says() {
    unsafe {
      let c = config_new(&CB, host(0), b"m", b"");
      let f = filter_new(c);
      SPAN_CALLS.with(|c| c.borrow_mut().clear());
      recorder(f).request_headers(&CB, host(25), true);
      let events: Vec<&String> = recorder(f)
        .events
        .iter()
        .filter(|e| e.starts_with("span"))
        .collect();
      assert_eq!(
        events,
        [
          "span=some",
          "span trace_id=Some(32) span_id=Some(16)",
          "span baggage=Some(\"rec-v\")",
          "span child=some",
          "span sampled=false",
        ]
      );
      assert_eq!(
        SPAN_CALLS.with(|c| c.take()),
        [
          "tag 7 rec-tag=v",
          "batch 7 rec-batch=b",
          "operation 7 rec-op",
          "log 7 rec-event of 25",
          "baggage 7 rec-k=rec-v",
          "child of 7 rec-child of 25",
          "tag 8 rec-child-tag=c",
          "finish 8",
          "sampled 7 false",
          "disable 7",
        ]
      );
      filter_destroy(f);
      config_destroy(&CB, c);
    }
  }

  #[test]
  fn config_round_trip() {
    unsafe {
      let c = config_new(&CB, host(0), b"other", b"/tmp/x");
      let f = filter_new(c);
      assert_eq!(recorder(f).trace_path, "/tmp/x");
      assert_eq!(recorder(f).name, "other");
      filter_destroy(f);
      config_destroy(&CB, c);
    }
  }

  #[test]
  fn records_the_route_config_and_names_other_filters() {
    let config = per_route_config_new(b"route", b"cfg");
    let mut r = recorder_writing_to(std::path::Path::new(""));
    r.name = "second".to_string();
    unsafe {
      ROUTE_CONFIG.with(|c| *c.borrow_mut() = config);
      r.request_headers(&CB, host(0), true);
      ROUTE_CONFIG.with(|c| *c.borrow_mut() = std::ptr::null());
      r.request_headers(&CB, host(0), true);
      r.stream_complete(&CB, host(0));
      per_route_config_destroy(config);
    }
    assert_eq!(
      r.events,
      [
        "filter=second",
        "request_headers(eos=true) []",
        "route_config=route:cfg",
        "request_headers(eos=true) []",
        "stream_complete",
      ]
    );
  }

  #[test]
  fn null_buffer_is_empty() {
    assert!(unsafe { Buffer::NULL.bytes() }.is_empty());
  }
}
