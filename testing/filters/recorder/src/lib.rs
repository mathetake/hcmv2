//! A test HTTP filter that records the hooks it sees and the headers in each, and appends one JSON
//! line per stream to the file named by its filter config. It adds `x-recorder: 1` to requests and
//! `x-recorder-resp: 1` to responses, and replies 403 to requests with an `x-deny` header.
//!
//! It only uses callbacks that HCM v2 hosts in Phase 1, so the same module runs in both HCMs.

use envoy_proxy_dynamic_modules_rust_sdk::*;
use std::cell::RefCell;
use std::io::Write;

declare_init_functions!(init, new_http_filter_config);

fn init() -> bool {
  true
}

fn new_http_filter_config<EC: EnvoyHttpFilterConfig, EHF: EnvoyHttpFilter>(
  _envoy_config: &mut EC,
  _name: &str,
  config: &[u8],
) -> Option<Box<dyn HttpFilterConfig<EHF>>> {
  Some(Box::new(RecorderConfig {
    trace_path: String::from_utf8_lossy(config).into_owned(),
  }))
}

struct RecorderConfig {
  trace_path: String,
}

impl<EHF: EnvoyHttpFilter> HttpFilterConfig<EHF> for RecorderConfig {
  fn new_http_filter(&self, _envoy: &mut EHF) -> Box<dyn HttpFilter<EHF>> {
    Box::new(Recorder {
      trace_path: self.trace_path.clone(),
      events: RefCell::new(Vec::new()),
    })
  }
}

struct Recorder {
  trace_path: String,
  events: RefCell<Vec<String>>,
}

/// Values that differ on every run are replaced, so traces from two runs compare equal.
fn render(headers: Vec<(EnvoyBuffer, EnvoyBuffer)>) -> String {
  let fields: Vec<String> = headers
    .iter()
    .map(|(k, v)| {
      let k = String::from_utf8_lossy(k.as_slice());
      let v = match k.as_ref() {
        "x-request-id" | "x-envoy-upstream-service-time" | "date" => "*".into(),
        _ => String::from_utf8_lossy(v.as_slice()),
      };
      format!("{k}: {v}")
    })
    .collect();
  format!("[{}]", fields.join(", "))
}

impl Recorder {
  fn record(&self, event: String) {
    self.events.borrow_mut().push(event);
  }
}

impl<EHF: EnvoyHttpFilter> HttpFilter<EHF> for Recorder {
  fn on_request_headers(
    &self,
    envoy: &mut EHF,
    end_of_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_request_headers_status {
    self.record(format!(
      "request_headers(eos={end_of_stream}) {}",
      render(envoy.get_request_headers())
    ));
    if envoy.get_request_header_value("x-deny").is_some() {
      envoy.send_response(
        403,
        &[("x-denied", b"yes")],
        Some(b"denied"),
        Some("recorder_denied"),
      );
      return abi::envoy_dynamic_module_type_on_http_filter_request_headers_status::StopIteration;
    }
    envoy.add_request_header("x-recorder", b"1");
    abi::envoy_dynamic_module_type_on_http_filter_request_headers_status::Continue
  }

  fn on_request_body(
    &self,
    _envoy: &mut EHF,
    end_of_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_request_body_status {
    self.record(format!("request_body(eos={end_of_stream})"));
    abi::envoy_dynamic_module_type_on_http_filter_request_body_status::Continue
  }

  fn on_request_trailers(
    &self,
    envoy: &mut EHF,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_request_trailers_status {
    self.record(format!(
      "request_trailers {}",
      render(envoy.get_request_trailers())
    ));
    abi::envoy_dynamic_module_type_on_http_filter_request_trailers_status::Continue
  }

  fn on_response_headers(
    &self,
    envoy: &mut EHF,
    end_of_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_response_headers_status {
    self.record(format!(
      "response_headers(eos={end_of_stream}) {}",
      render(envoy.get_response_headers())
    ));
    envoy.add_response_header("x-recorder-resp", b"1");
    abi::envoy_dynamic_module_type_on_http_filter_response_headers_status::Continue
  }

  fn on_response_body(
    &self,
    _envoy: &mut EHF,
    end_of_stream: bool,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_response_body_status {
    self.record(format!("response_body(eos={end_of_stream})"));
    abi::envoy_dynamic_module_type_on_http_filter_response_body_status::Continue
  }

  fn on_response_trailers(
    &self,
    envoy: &mut EHF,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_response_trailers_status {
    self.record(format!(
      "response_trailers {}",
      render(envoy.get_response_trailers())
    ));
    abi::envoy_dynamic_module_type_on_http_filter_response_trailers_status::Continue
  }

  fn on_local_reply(
    &self,
    _envoy: &mut EHF,
    response_code: u32,
    details: EnvoyBuffer,
    reset_imminent: bool,
  ) -> abi::envoy_dynamic_module_type_on_http_filter_local_reply_status {
    self.record(format!(
      "local_reply({response_code}, {}, reset={reset_imminent})",
      String::from_utf8_lossy(details.as_slice())
    ));
    abi::envoy_dynamic_module_type_on_http_filter_local_reply_status::Continue
  }

  fn on_stream_complete(&self, _envoy: &mut EHF) {
    self.record("stream_complete".to_string());
    if self.trace_path.is_empty() {
      return;
    }
    let mut line = serde_json::to_vec(&*self.events.borrow()).unwrap_or_default();
    line.push(b'\n');
    let written = std::fs::OpenOptions::new()
      .create(true)
      .append(true)
      .open(&self.trace_path)
      .and_then(|mut f| f.write_all(&line));
    if let Err(e) = written {
      envoy_log_error!("recorder: cannot write {}: {}", self.trace_path, e);
    }
  }
}
