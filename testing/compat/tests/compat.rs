//! Sends the same traffic to Envoy's HTTP connection manager and to HCM v2 and requires the client,
//! the backend and the recorder filter to see the same thing. Needs `ENVOY_BIN` and the modules
//! built first: `cargo build --workspace && ENVOY_BIN=... cargo test -p hcm_v2_compat`.

use hcm_v2_compat::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
struct Observation {
  client: ClientView,
  upstream: Vec<String>,
  trace: Vec<String>,
}

fn observe(envoy: &Envoy, backend: &Backend, hcm: Hcm, steps: &[Step]) -> Observation {
  backend.take_requests();
  envoy.take_traces(hcm);
  let client = run_client(envoy.port(hcm), steps);
  // Streams are traced when they complete, which can be just after the client has the response.
  let expected = client
    .responses
    .iter()
    .filter(|r| r.starts_with("HTTP/"))
    .count();
  let deadline = Instant::now() + Duration::from_secs(2);
  while envoy.trace_lines(hcm) < expected && Instant::now() < deadline {
    std::thread::sleep(Duration::from_millis(10));
  }
  std::thread::sleep(Duration::from_millis(50));
  Observation {
    client,
    upstream: backend
      .take_requests()
      .iter()
      .map(|r| normalize_request(r))
      .collect(),
    trace: envoy.take_traces(hcm),
  }
}

fn get(path: &str) -> Step {
  Step::new(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
}

fn cases() -> Vec<(&'static str, Vec<Step>)> {
  vec![
    (
      "get",
      vec![Step::new(
        b"GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: compat\r\nAccept: */*\r\n\r\n",
      )],
    ),
    (
      "post_content_length_echo",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: \
          5\r\n\r\nhello",
      )],
    ),
    (
      "post_chunked_echo",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: \
          chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
      )],
    ),
    (
      "deny_local_reply",
      vec![Step::new(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nx-deny: 1\r\n\r\n",
      )],
    ),
    (
      "keep_alive_two_requests",
      vec![
        Step::new(b"GET /1 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        Step::new(b"GET /2 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
      ],
    ),
    (
      "pipelined_requests",
      vec![Step::new(
        b"GET /1 HTTP/1.1\r\nHost: example.com\r\n\r\nGET /2 HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )
      .responses(2)],
    ),
    (
      "connection_close",
      vec![Step::new(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
      )],
    ),
    (
      "hop_by_hop_request_headers",
      vec![Step::new(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, x-custom\r\nKeep-Alive: \
          timeout=5\r\nProxy-Connection: keep-alive\r\nTE: trailers, deflate\r\nx-custom: \
          1\r\n\r\n",
      )],
    ),
    (
      "given_request_id_and_forwarded_proto",
      vec![Step::new(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nx-request-id: abc\r\nx-forwarded-proto: \
          https\r\n\r\n",
      )],
    ),
    (
      "head",
      vec![Step::new(b"HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n")],
    ),
    (
      "chunked_response",
      vec![Step::new(
        b"GET /chunked HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )],
    ),
    (
      "no_content_response",
      vec![Step::new(
        b"GET /no-content HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )],
    ),
    (
      "malformed_request_line",
      vec![Step::new(b"GARBAGE\r\n\r\n")],
    ),
    (
      "malformed_header",
      vec![Step::new(b"GET / HTTP/1.1\r\nHost example.com\r\n\r\n")],
    ),
    ("missing_host", vec![Step::new(b"GET / HTTP/1.1\r\n\r\n")]),
    (
      "http_1_0",
      vec![Step::new(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")],
    ),
    (
      "content_length_and_chunked",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: \
          chunked\r\n\r\n0\r\n\r\n",
      )],
    ),
    (
      "request_stray_bytes_after_chunk",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxzz",
      )
      .responses(0)],
    ),
    (
      "request_bad_chunk_after_body",
      vec![
        Step::new(
          b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
        )
        .responses(0),
        Step::new(b"zz\r\n"),
      ],
    ),
    ("upstream_reset", vec![get("/reset"), get("/")]),
    (
      "upstream_malformed_response",
      vec![get("/garbage"), get("/")],
    ),
    ("upstream_truncated_response", vec![get("/truncated")]),
    (
      "upstream_partial_head",
      vec![get("/partial-head"), get("/")],
    ),
    ("upstream_bad_chunk", vec![get("/bad-chunk")]),
    ("upstream_connection_close", vec![get("/close"), get("/")]),
    ("upstream_until_close", vec![get("/until-close"), get("/")]),
    ("upstream_extra_bytes", vec![get("/extra"), get("/")]),
    (
      "unsupported_transfer_encoding",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n",
      )],
    ),
  ]
}

#[test]
fn hcm_v2_behaves_like_the_http_connection_manager() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an Envoy binary to run the compatibility tests");
    return;
  };
  let modules = module_dir();
  for lib in [
    "libhcm_v2.so",
    "libhcm_v2_recorder_v1.so",
    "libhcm_v2_recorder_v2.so",
  ] {
    assert!(
      modules.join(lib).exists(),
      "{} is missing; run `cargo build --workspace` first",
      modules.join(lib).display()
    );
  }
  let backend = Backend::start();
  let envoy = Envoy::start(&envoy_bin, &modules, backend.port);

  let only = std::env::var("COMPAT_CASE").ok();
  let mut failures = Vec::new();
  for (name, steps) in cases() {
    if only.as_deref().is_some_and(|o| o != name) {
      continue;
    }
    let v1 = observe(&envoy, &backend, Hcm::V1, &steps);
    let v2 = observe(&envoy, &backend, Hcm::V2, &steps);
    if v1 != v2 {
      failures.push(format!("=== {name}\n--- v1\n{v1:#?}\n--- v2\n{v2:#?}"));
    } else if std::env::var_os("COMPAT_VERBOSE").is_some() {
      eprintln!("=== {name} (same)\n{v1:#?}");
    }
  }
  assert!(
    failures.is_empty(),
    "{} case(s) differ:\n{}\n\nenvoy log:\n{}",
    failures.len(),
    failures.join("\n"),
    envoy
      .log()
      .lines()
      .filter(|l| l.contains("[error]") || l.contains("[critical]") || l.contains("[warning]"))
      .collect::<Vec<_>>()
      .join("\n")
  );
}

#[test]
fn hcm_v2_with_filters_needs_load_globally() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an Envoy binary to run the compatibility tests");
    return;
  };
  let backend = Backend::start();
  let Err(log) = Envoy::try_start(&envoy_bin, &module_dir(), backend.port, false) else {
    panic!("envoy started HCM v2 with a dynamic module filter without load_globally");
  };
  assert!(
    log.contains("load the HCM v2 module with load_globally: true"),
    "{log}"
  );
}
