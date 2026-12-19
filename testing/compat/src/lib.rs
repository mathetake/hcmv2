//! A harness that runs one Envoy with two listeners, Envoy's HTTP connection manager (v1) and HCM
//! v2, both in front of the same backend and both running the recorder filter, so a test can send
//! the same bytes to each and compare what the client, the backend and the filter saw.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const IO_TIMEOUT: Duration = Duration::from_secs(5);

mod als;
mod authz;
pub mod coding;
mod extproc;
mod h2client;
mod h2min;
mod h2server;
mod rlqs;
mod rls;
mod transcoder;
pub use h2client::{H2Client, H2Request};

/// A test CA, and the certificates it issued to the proxy and its client.
const CERTS: &[(&str, &str)] = &[
  ("ca.pem", include_str!("../certs/ca.pem")),
  ("server.pem", include_str!("../certs/server.pem")),
  ("server.key", include_str!("../certs/server.key")),
  ("client.pem", include_str!("../certs/client.pem")),
  ("client.key", include_str!("../certs/client.key")),
];

/// A minimal HTTP/1.1 origin, independent of the code under test. It records each request as
/// received and answers based on the path:
/// - `/echo`: 200 with the request body.
/// - `/chunked`: 200 with a chunked body.
/// - `/until-close`: 200 with a body delimited by closing the connection.
/// - `/no-content`: 204.
/// - `/degraded`: 503 from a degraded host, with `x-envoy-degraded`.
/// - `/continue`: 100 with hop-by-hop headers, then 200.
/// - `/early-hints`: 103, 102, then 200.
/// - `/1xx-reset`: 100, then closes the connection.
/// - `/reset`: closes the connection without a response.
/// - `/garbage`: a malformed response, then closes.
/// - `/truncated`: half of a response body, then closes.
/// - `/partial-head`: part of a response head, then closes.
/// - `/bad-chunk`: a response with a malformed chunk, then closes.
/// - `/bad-length`, `/two-lengths`, `/equal-lengths`, `/length-and-chunked`, `/coded`: 200 with a
///   `content-length` that is not a number, with two that differ, with two that are equal, with one
///   and `transfer-encoding: chunked`, and with `transfer-encoding: gzip`. With `-304` after it,
///   each is a 304 with the same headers.
/// - `/chunks/<hex>`: a chunked response whose body is the bytes that `<hex>` encodes, as they are.
/// - `/head-of/<n>`: a response whose head is `n` bytes, and `/headers/<n>` one of `n` headers.
/// - `/trailers-of/<n>`: a chunked response whose trailers are `n` bytes with the line that ends
///   them, and `/trailers/<n>` one of `n` trailers.
/// - `/status/<status>`: a response whose status line has `<status>` for its code, as it is.
///   `/status-lf/<status>` ends its lines with a line feed alone, and `/status-bare/<status>` has
///   no headers and closes.
/// - `/close`: 200 with `connection: close`, then closes.
/// - `/extra`: 200 followed by bytes that are not a response.
/// - `/repeated`: 200 with repeated headers, some of which Envoy keeps inline.
/// - `/folded`: 200 with a header that goes on in the next lines (`obs-fold`), and
///   `/folded-trailers` a chunked 200 with such a trailer.
/// - `/decorated/respond-op`: 200 with an `x-envoy-decorator-operation` of its own.
/// - `/z/<how>/<n>`: a response with a body of `n` bytes of text and the headers the request's
///   `x-z` names, separated by `|`. `<how>` is a list separated by `-`: `chunked` sends the body in
///   two chunks instead of with a `content-length`, `trailers` likewise with a trailer after them,
///   `gap` 200ms apart, and `s<code>` sets the status.
/// - `/slow...`: 200 after a second.
/// - `/never...`: nothing, and a close after three seconds.
/// - `/slow-body...`: the head and part of a chunked body, the rest after a second.
/// - `/two-chunks`: the head and a 3-byte chunk, then after 200ms another and the end.
/// - `/r/...`: for retries, depending on what the path contains, when the request says it is the
///   first attempt (`x-envoy-attempt-count: 1`): `fail-first` gets 503, `reset-first` a closed
///   connection, `slow-first` its response after a second, `conflict-first` 409, `header-first` 200
///   with `x-upstream-retry`, `grpc-first` 200 with `grpc-status: 14`, `1xx-first` 100 then 503,
///   `wait1-first` and `wait0-first` 503 with `retry-after: 1` and `0`, and `waitat-first` 503 with
///   `x-reset-at` two seconds from now. `always-503` always gets 503 with a body. Other attempts
///   get the default response, or switch protocols if the request asks to upgrade. Under
///   `/r/hedge/`, the first attempt and the later ones answer at different times: `first-wins` with
///   the first after 400ms and the later after a second, `first-fails` likewise but with 503 first,
///   `all-fail` 503 after 400ms and 600ms, `retry-fails` the first after 600ms and the later with
///   503 at once, and otherwise the first after a second and the later at once.
/// - `/ir/...`: a redirect with `x-copy: copied` and a body, depending on what the path contains:
///   `relative` 302 to `/target`, `see-other` 303 and `permanent` 301 to the target, `https` 302 to
///   the target over https, `loop` 302 to itself, `noroute` 302 to a host without a route for it,
///   `direct` 302 to a direct response, and otherwise 302 to the target with a query and fragment.
/// - `/authz...`: an authorization service, depending on what the path contains: `deny` gets 403
///   with `x-authz-reason`, `x-authz-meta`, `www-authenticate`, `x-other` and a body, `error` 503,
///   `redirect` 302 to `/login`, `reset` a closed connection, and otherwise, after a second if
///   `slow`, 200 with `x-authz-up`, `x-authz-append`, `x-authz-client`, `x-authz-meta`,
///   `x-authz-body` of the request body, and `x-envoy-auth-headers-to-remove: x-strip, x-authz-in`.
///   With `flaky-<how>-<n>`, the first `n` tries of a request, which share its `x-request-id`, get
///   instead the status `how`, a closed connection for `drop`, or the answer 600ms late for `wait`.
/// - `/ws...`, for a request that asks to upgrade, depending on the path: `reject` gets 403, `426`
///   426 with upgrade headers, `ok` 200 with a body, `close` 101 then `bye` and a close,
///   `bad-accept` 101 with a wrong `sec-websocket-accept`, `never` nothing for two seconds, and
///   `slow` or `timeout` 101 after a second. Otherwise 101, then every read is logged and echoed
///   back after `echo:`.
/// - a `CONNECT`, depending on the first label of its target: `reject` gets 403, `accepted` 202,
///   `chunked` 200 with `transfer-encoding: chunked`, `close` 200 then `bye` and a close, and
///   otherwise 200. A tunnel then echoes like an upgrade.
/// - anything else: 200 with `x-backend: 1` and body `ok`.
///
/// Its `tcp_port` is a raw TCP upstream: it logs a PROXY protocol header with the ports masked,
/// then logs every read and echoes it back after `echo:`. It closes after a read of `close`, and
/// 50ms after the end of the peer's stream, so that Envoy reads the close apart from any echo.
///
/// Its `h2_port` speaks HTTP/2 only; see [`h2server`].
pub struct Backend {
  pub port: u16,
  pub tcp_port: u16,
  pub h2_port: u16,
  /// Where a Zipkin tracer reports its spans, to `/spans/v1` or `/spans/v2` by its listener.
  pub collector_port: u16,
  requests: Arc<Mutex<Vec<Vec<u8>>>>,
  spans: SpanReports,
  /// Whether the listeners report spans, which arrive after their requests are done.
  spans_expected: std::sync::atomic::AtomicBool,
  /// Whether the listeners send access logs to the access log service.
  als_expected: std::sync::atomic::AtomicBool,
}

/// The reports of spans, each with the path it was posted to.
type SpanReports = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

impl Backend {
  /// A backend that only answers, for load tests: `GET /<n>` returns `n` bytes, and a body sent
  /// with the request is read and dropped. `GET /hold` is never answered: its connection is held
  /// until the proxy closes it. It records nothing.
  pub fn minimal() -> Self {
    Self::minimal_with(2)
  }

  /// [`Backend::minimal`], whose HTTP/2 port runs on `h2_threads` threads.
  pub fn minimal_with(h2_threads: usize) -> Self {
    let listener = bind_unique();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
      for conn in listener.incoming().flatten() {
        std::thread::spawn(move || serve_minimal(conn));
      }
    });
    let h2 = bind_unique();
    let h2_port = h2.local_addr().unwrap().port();
    h2min::serve(h2, h2_threads);
    Self {
      port,
      tcp_port: bind_unique().local_addr().unwrap().port(),
      h2_port,
      collector_port: bind_unique().local_addr().unwrap().port(),
      requests: Arc::new(Mutex::new(Vec::new())),
      spans: Arc::default(),
      spans_expected: false.into(),
      als_expected: false.into(),
    }
  }

  /// A backend for the conformance suites of others, which serves what Http11Probe asks of a
  /// server: `/echo` returns the request's headers, a line each, `/cookie` its cookies, a line
  /// each, and any other path the body of a `POST`, or else `OK`.
  pub fn plain() -> Self {
    let listener = bind_unique();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
      for conn in listener.incoming().flatten() {
        std::thread::spawn(move || serve_plain(conn));
      }
    });
    Self {
      port,
      tcp_port: bind_unique().local_addr().unwrap().port(),
      h2_port: bind_unique().local_addr().unwrap().port(),
      collector_port: bind_unique().local_addr().unwrap().port(),
      requests: Arc::new(Mutex::new(Vec::new())),
      spans: Arc::default(),
      spans_expected: false.into(),
      als_expected: false.into(),
    }
  }

  pub fn start() -> Self {
    let listener = bind_unique();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = requests.clone();
    std::thread::spawn(move || {
      for conn in listener.incoming().flatten() {
        let log = log.clone();
        std::thread::spawn(move || serve(conn, &log));
      }
    });
    let tcp = bind_unique();
    let tcp_port = tcp.local_addr().unwrap().port();
    let log = requests.clone();
    std::thread::spawn(move || {
      for conn in tcp.incoming().flatten() {
        let log = log.clone();
        std::thread::spawn(move || serve_tcp(conn, &log));
      }
    });
    let h2 = bind_unique();
    let h2_port = h2.local_addr().unwrap().port();
    let log = requests.clone();
    std::thread::spawn(move || {
      for conn in h2.incoming().flatten() {
        let log = log.clone();
        std::thread::spawn(move || h2server::serve(conn, &log));
      }
    });
    let collector = bind_unique();
    let collector_port = collector.local_addr().unwrap().port();
    let spans = SpanReports::default();
    let reported = spans.clone();
    std::thread::spawn(move || {
      for conn in collector.incoming().flatten() {
        let reported = reported.clone();
        std::thread::spawn(move || collect_spans(conn, &reported));
      }
    });
    Self {
      port,
      tcp_port,
      h2_port,
      collector_port,
      requests,
      spans,
      spans_expected: false.into(),
      als_expected: false.into(),
    }
  }

  pub fn take_requests(&self) -> Vec<Vec<u8>> {
    std::mem::take(&mut *self.requests.lock().unwrap())
  }

  /// Says whether the listeners of the Envoy that runs now send access logs to the access log
  /// service.
  pub fn expect_als(&self, expected: bool) {
    self
      .als_expected
      .store(expected, std::sync::atomic::Ordering::Relaxed);
  }

  pub fn als_expected(&self) -> bool {
    self.als_expected.load(std::sync::atomic::Ordering::Relaxed)
  }

  /// How many entries of access logs came to the access log service.
  pub fn als_entries(&self) -> usize {
    self
      .requests
      .lock()
      .unwrap()
      .iter()
      .filter(|r| r.starts_with(b"als entry") || r.starts_with(b"otel record"))
      .count()
  }

  /// Says whether the listeners of the Envoy that runs now report spans.
  pub fn expect_spans(&self, expected: bool) {
    self
      .spans_expected
      .store(expected, std::sync::atomic::Ordering::Relaxed);
  }

  pub fn spans_expected(&self) -> bool {
    self
      .spans_expected
      .load(std::sync::atomic::Ordering::Relaxed)
  }

  /// How many reports of spans came in.
  pub fn span_reports(&self) -> usize {
    self.spans.lock().unwrap().len()
  }

  /// The traces that `hcm` reported since the last call, each as the tree of its spans; see
  /// [`traces`]. The reports of the other listener are dropped.
  pub fn take_traces(&self, hcm: Hcm) -> Vec<String> {
    let path = match hcm {
      Hcm::V1 => "/spans/v1",
      Hcm::V2 => "/spans/v2",
    };
    let reports = std::mem::take(&mut *self.spans.lock().unwrap());
    traces(
      reports
        .iter()
        .filter(|(to, _)| to == path)
        .map(|(_, body)| body.as_slice()),
    )
  }
}

/// A Zipkin collector: keeps the spans posted to it.
fn collect_spans(mut conn: TcpStream, spans: &SpanReports) {
  let mut buf = Vec::new();
  while let Some((_, path, body, close)) = read_request(&mut conn, &mut buf) {
    spans.lock().unwrap().push((path, body));
    if conn
      .write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\n\r\n")
      .is_err()
      || close
    {
      return;
    }
  }
}

/// The traces of Zipkin's JSON `reports`, each a line per span with the spans a span is the
/// parent of under it, without what differs from one run to the next: the IDs, the times, and the
/// port the listener is on. A span whose parent was not reported says so. The traces and the
/// spans under a span are sorted, as they are reported in no order.
pub fn traces<'a>(reports: impl Iterator<Item = &'a [u8]>) -> Vec<String> {
  use serde_json::Value;
  let mut spans: Vec<Value> = Vec::new();
  for report in reports {
    match serde_json::from_slice::<Value>(report) {
      Ok(Value::Array(reported)) => spans.extend(reported),
      _ => spans.push(Value::String(format!(
        "not spans: {}",
        String::from_utf8_lossy(report)
      ))),
    }
  }
  let text = |span: &Value, key: &str| span.get(key).and_then(Value::as_str).map(str::to_string);
  let ids: Vec<(Option<String>, Option<String>, Option<String>)> = spans
    .iter()
    .map(|s| (text(s, "traceId"), text(s, "id"), text(s, "parentId")))
    .collect();
  let line = |i: usize| {
    let mut span = spans[i].clone();
    if let Some(fields) = span.as_object_mut() {
      for key in ["traceId", "id", "parentId", "timestamp", "duration"] {
        fields.remove(key);
      }
      if let Some(endpoint) = fields
        .get_mut("localEndpoint")
        .and_then(Value::as_object_mut)
      {
        endpoint.remove("port");
      }
      if let Some(annotations) = fields.get_mut("annotations").and_then(Value::as_array_mut) {
        for a in annotations {
          if let Some(a) = a.as_object_mut() {
            a.remove("timestamp");
          }
        }
      }
      if let Some(tags) = fields.get_mut("tags").and_then(Value::as_object_mut) {
        if let Some(Value::String(id)) = tags.get_mut("guid:x-request-id") {
          *id = masked_request_id(id);
        }
      }
      let (_, _, parent) = &ids[i];
      let known = |p: &String| ids.iter().any(|(_, id, _)| id.as_ref() == Some(p));
      if parent.as_ref().is_some_and(|p| !known(p)) {
        fields.insert("parent".to_string(), Value::String("not reported".into()));
      }
    }
    span.to_string()
  };
  fn tree(
    i: usize,
    depth: usize,
    ids: &[(Option<String>, Option<String>, Option<String>)],
    line: &dyn Fn(usize) -> String,
  ) -> String {
    let mut under: Vec<String> = (0 .. ids.len())
      .filter(|c| *c != i && ids[*c].0 == ids[i].0 && ids[*c].2.is_some() && ids[*c].2 == ids[i].1)
      .map(|c| tree(c, depth + 1, ids, line))
      .collect();
    under.sort();
    format!("{}{}\n{}", "  ".repeat(depth), line(i), under.concat())
  }
  let is_root = |i: usize| {
    let (trace, _, parent) = &ids[i];
    !parent.as_ref().is_some_and(|p| {
      (0 .. ids.len()).any(|o| o != i && ids[o].0 == *trace && ids[o].1.as_ref() == Some(p))
    })
  };
  let mut traces: Vec<String> = (0 .. spans.len())
    .filter(|i| is_root(*i))
    .map(|i| tree(i, 0, &ids, &line).trim_end().to_string())
    .collect();
  traces.sort();
  traces
}

/// What a service that fails at first does with a request: for a path with a `flaky-<how>-<n>`
/// part, the first `n` requests with `key` get `how`, and the ones after them what the path gets
/// otherwise. A key is what the tries of one request share and no other request has, its request
/// ID.
pub(crate) fn flaky(path: &str, key: &str) -> Option<String> {
  static SEEN: Mutex<Vec<(String, u32)>> = Mutex::new(Vec::new());
  let part = path.split("flaky-").nth(1)?;
  let part = part.split(['/', '?']).next()?;
  let (how, n) = part.rsplit_once('-')?;
  let n: u32 = n.parse().ok()?;
  let mut seen = SEEN.lock().unwrap();
  let key = format!("{key} {path}");
  let count = match seen.iter_mut().find(|(k, _)| *k == key) {
    Some((_, count)) => count,
    None => {
      seen.push((key, 0));
      &mut seen.last_mut().unwrap().1
    },
  };
  *count += 1;
  (*count <= n).then(|| how.to_string())
}

/// The responses of `/r/hedge/...`, for requests whose first try times out after 200ms.
fn hedge_response(behavior: &str, first_attempt: bool) -> &'static [u8] {
  let wait = |ms| std::thread::sleep(std::time::Duration::from_millis(ms));
  const FIRST: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nfirst";
  const LATER: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nlater";
  const UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n";
  match (behavior, first_attempt) {
    ("first-wins", true) => {
      wait(400);
      FIRST
    },
    ("first-wins" | "first-fails", false) => {
      wait(1000);
      LATER
    },
    ("first-fails" | "all-fail", true) => {
      wait(400);
      UNAVAILABLE
    },
    ("all-fail", false) => {
      wait(600);
      UNAVAILABLE
    },
    ("retry-fails", true) => {
      wait(600);
      FIRST
    },
    ("retry-fails", false) => UNAVAILABLE,
    (_, true) => {
      wait(1000);
      FIRST
    },
    (_, false) => LATER,
  }
}

/// [`Backend::plain`]'s connections.
fn serve_plain(mut conn: TcpStream) {
  let _ = conn.set_nodelay(true);
  let mut buf = Vec::new();
  while let Some((raw, path, body, close)) = read_request(&mut conn, &mut buf) {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(&raw);
    let method = req.method.unwrap_or("");
    let value = |h: &httparse::Header| String::from_utf8_lossy(h.value).into_owned();
    let text = match path.split('?').next().unwrap_or("") {
      "/echo" => req
        .headers
        .iter()
        .map(|h| format!("{}: {}\n", h.name, value(h)))
        .collect::<String>()
        .into_bytes(),
      "/cookie" => req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("cookie"))
        .flat_map(|h| {
          value(h)
            .split(';')
            .map(|pair| pair.trim_start().to_string())
            .collect::<Vec<_>>()
        })
        .filter(|pair| pair.find('=').is_some_and(|at| at > 0))
        .map(|pair| pair + "\n")
        .collect::<String>()
        .into_bytes(),
      _ if method == "POST" => body,
      _ => b"OK".to_vec(),
    };
    let mut response = format!(
      "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n",
      text.len()
    )
    .into_bytes();
    if method != "HEAD" {
      response.extend_from_slice(&text);
    }
    if conn.write_all(&response).is_err() || close {
      return;
    }
  }
}

/// Text like the JSON of an API's response: records whose fields repeat and whose values do not.
fn filler_text() -> &'static [u8] {
  static TEXT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
  TEXT.get_or_init(|| {
    let mut text = String::new();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for id in 0 .. 1024 {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      text += &format!(
        "{{\"id\": {id}, \"name\": \"item-{:x}\", \"price\": {}.{:02}, \"tags\": [\"t{}\", \
         \"t{}\"], \"available\": {}}},\n",
        seed & 0xffff_ffff,
        (seed >> 32) % 1000,
        (seed >> 42) % 100,
        (seed >> 12) % 16,
        (seed >> 20) % 16,
        seed & 1 == 0
      );
    }
    text.into_bytes()
  })
}

fn serve_minimal(mut conn: TcpStream) {
  let _ = conn.set_nodelay(true);
  let mut buf = Vec::new();
  loop {
    let end = loop {
      if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break i + 4;
      }
      if fill(&mut conn, &mut buf).is_none() {
        return;
      }
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(&buf[.. end]);
    if req.path == Some("/hold") {
      while fill(&mut conn, &mut buf).is_some() {}
      return;
    }
    // `/text/<size>` asks for a body of text, as a compressor would be given.
    let text = req.path.and_then(|p| p.strip_prefix("/text/"));
    let size: usize = text
      .or(req.path)
      .and_then(|p| p.trim_start_matches('/').parse().ok())
      .unwrap_or(2);
    let text = text.is_some();
    let body_len: usize = req
      .headers
      .iter()
      .find(|h| h.name.eq_ignore_ascii_case("content-length"))
      .and_then(|h| std::str::from_utf8(h.value).ok()?.parse().ok())
      .unwrap_or(0);
    let chunked = req.headers.iter().any(|h| {
      h.name.eq_ignore_ascii_case("transfer-encoding") && h.value.eq_ignore_ascii_case(b"chunked")
    });
    let consumed = if chunked {
      let mut at = end;
      loop {
        let Some(line) = buf[at ..].windows(2).position(|w| w == b"\r\n") else {
          if fill(&mut conn, &mut buf).is_none() {
            return;
          }
          continue;
        };
        let size = std::str::from_utf8(&buf[at .. at + line])
          .ok()
          .and_then(|l| usize::from_str_radix(l.split(';').next()?.trim(), 16).ok())
          .unwrap_or(0);
        if size == 0 {
          // The last chunk, then trailers up to an empty line.
          let mut t = at + line + 2;
          break loop {
            match buf[t ..].windows(2).position(|w| w == b"\r\n") {
              Some(0) => break t + 2,
              Some(n) => t += n + 2,
              None => {
                if fill(&mut conn, &mut buf).is_none() {
                  return;
                }
              },
            }
          };
        }
        let next = at + line + 2 + size + 2;
        while buf.len() < next {
          if fill(&mut conn, &mut buf).is_none() {
            return;
          }
        }
        at = next;
      }
    } else {
      while buf.len() < end + body_len {
        if fill(&mut conn, &mut buf).is_none() {
          return;
        }
      }
      end + body_len
    };
    buf.drain(.. consumed);
    let mut out = format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n").into_bytes();
    if text {
      let filler = filler_text();
      out.extend(filler.iter().cycle().take(size));
    } else {
      out.resize(out.len() + size, b'x');
    }
    if conn.write_all(&out).is_err() {
      return;
    }
  }
}

fn serve(mut conn: TcpStream, log: &Mutex<Vec<Vec<u8>>>) {
  let mut buf = Vec::new();
  loop {
    let Some((entry, len)) = proxy_header(&buf) else {
      if fill(&mut conn, &mut buf).is_none() {
        return;
      }
      continue;
    };
    if let Some(entry) = entry {
      log.lock().unwrap().push(entry.into_bytes());
    }
    buf.drain(.. len);
    break;
  }
  loop {
    let Some((raw, path, body, close)) = read_request(&mut conn, &mut buf) else {
      return;
    };
    let head = raw.starts_with(b"HEAD ");
    let first_attempt = header_value(&raw, "x-envoy-attempt-count").as_deref() == Some("1");
    let upgrade = header_value(&raw, "upgrade");
    let key = header_value(&raw, "sec-websocket-key");
    let connect = raw.starts_with(b"CONNECT ");
    let coded = header_value(&raw, "content-encoding").and_then(|e| coding::decoded(&e, &body));
    match coded {
      // A compressed body is recorded as what it decodes to, with the head it came after.
      Some(decoded) => {
        let head = raw.windows(4).position(|w| w == b"\r\n\r\n");
        let mut entry = raw[.. head.map_or(raw.len(), |n| n + 4)].to_vec();
        entry.extend_from_slice(decoded.as_bytes());
        log.lock().unwrap().push(entry);
      },
      None => log.lock().unwrap().push(raw.clone()),
    }
    if connect {
      return serve_connect(conn, buf, &path, log);
    }
    if let Some(upgrade) = upgrade.as_deref().filter(|_| path.starts_with("/ws")) {
      return serve_upgrade(conn, buf, &path, upgrade, key.as_deref(), log);
    }
    if let Some(redirect_path) = path.strip_prefix("/ir/") {
      let has = |s: &str| redirect_path.contains(s);
      let (status, location) = if has("relative") {
        ("302 Found", "/target".to_string())
      } else if has("see-other") {
        (
          "303 See Other",
          "http://redirects.example.com/target".to_string(),
        )
      } else if has("permanent") {
        (
          "301 Moved Permanently",
          "http://redirects.example.com/target".to_string(),
        )
      } else if has("https") {
        (
          "302 Found",
          "https://redirects.example.com/target".to_string(),
        )
      } else if has("loop") {
        ("302 Found", format!("http://redirects.example.com{path}"))
      } else if has("noroute") {
        (
          "302 Found",
          "http://noroute.example.com/elsewhere".to_string(),
        )
      } else if has("direct") {
        ("302 Found", "http://other.example.com/".to_string())
      } else {
        (
          "302 Found",
          "http://redirects.example.com/target?q=1#frag".to_string(),
        )
      };
      let response = format!(
        "HTTP/1.1 {status}\r\nlocation: {location}\r\nx-copy: copied\r\ncontent-length: \
         5\r\n\r\nmoved"
      );
      if conn.write_all(response.as_bytes()).is_err() || close {
        return;
      }
      continue;
    }
    if let Some(retry_path) = path.strip_prefix("/r/") {
      let has = |s: &str| retry_path.contains(s);
      let reset_at;
      let response: &[u8] = if has("always-503") {
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 11\r\n\r\nunavailable"
      } else if let Some(behavior) = retry_path.strip_prefix("hedge/") {
        hedge_response(behavior, first_attempt)
      } else if let Some(upgrade) = upgrade.as_deref().filter(|_| !first_attempt) {
        return serve_upgrade(conn, buf, "/ws", upgrade, key.as_deref(), log);
      } else if !first_attempt {
        b"HTTP/1.1 200 OK\r\nx-backend: 1\r\ncontent-length: 2\r\n\r\nok"
      } else if has("fail-first") {
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n"
      } else if has("reset-first") {
        return;
      } else if has("slow-first") {
        std::thread::sleep(std::time::Duration::from_secs(1));
        b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nslow"
      } else if has("conflict-first") {
        b"HTTP/1.1 409 Conflict\r\ncontent-length: 0\r\n\r\n"
      } else if has("header-first") {
        b"HTTP/1.1 200 OK\r\nx-upstream-retry: 1\r\ncontent-length: 2\r\n\r\nno"
      } else if has("grpc-first") {
        b"HTTP/1.1 200 OK\r\ngrpc-status: 14\r\ncontent-length: 0\r\n\r\n"
      } else if has("1xx-first") {
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n"
      } else if has("wait1-first") {
        b"HTTP/1.1 503 Service Unavailable\r\nretry-after: 1\r\ncontent-length: 0\r\n\r\n"
      } else if has("wait0-first") {
        b"HTTP/1.1 503 Service Unavailable\r\nretry-after: 0\r\ncontent-length: 0\r\n\r\n"
      } else if has("waitat-first") {
        let now = std::time::SystemTime::now()
          .duration_since(std::time::UNIX_EPOCH)
          .unwrap()
          .as_secs();
        reset_at = format!(
          "HTTP/1.1 503 Service Unavailable\r\nx-reset-at: {}\r\ncontent-length: 0\r\n\r\n",
          now + 2
        );
        reset_at.as_bytes()
      } else {
        b"HTTP/1.1 200 OK\r\nx-backend: 1\r\ncontent-length: 2\r\n\r\nok"
      };
      if conn.write_all(response).is_err() || close {
        return;
      }
      continue;
    }
    // `/oauth/token` is an OAuth2 token endpoint, whose tokens `-...` after it in the path names:
    // `-error` gets a 500, `-text` a body that is not JSON, `-lasting` tokens without an
    // expiration, and `-big` an access token too big for the cookies it may take.
    if let Some(token_path) = path.strip_prefix("/oauth/token") {
      let has = |s: &str| token_path.contains(s);
      let (status, body) = if has("error") {
        (
          "500 Internal Server Error",
          "token endpoint down".to_string(),
        )
      } else if has("text") {
        ("200 OK", "access_token=not-json".to_string())
      } else if has("lasting") {
        ("200 OK", r#"{"access_token":"lasting-access"}"#.to_string())
      } else if has("big") {
        (
          "200 OK",
          format!(
            r#"{{"access_token":"{}","expires_in":600}}"#,
            "b".repeat(6000)
          ),
        )
      } else {
        let grant = if String::from_utf8_lossy(&body).contains("grant_type=refresh_token") {
          "refreshed"
        } else {
          "granted"
        };
        (
          "200 OK",
          format!(
            r#"{{"access_token":"{grant}-access","id_token":"{grant}-id","refresh_token":"{grant}-refresh","expires_in":600,"token_type":"Bearer"}}"#
          ),
        )
      };
      let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
      );
      if conn.write_all(response.as_bytes()).is_err() || close {
        return;
      }
      continue;
    }
    if let Some(authz_path) = path.strip_prefix("/authz") {
      let has = |s: &str| authz_path.contains(s);
      let request_id = header_value(&raw, "x-request-id").unwrap_or_default();
      let flaky = flaky(authz_path, &request_id);
      let response = if let Some(how) = flaky.as_deref().filter(|how| *how != "wait") {
        if how == "drop" {
          return;
        }
        format!("HTTP/1.1 {how} Flaky\r\ncontent-length: 5\r\n\r\nflaky")
      } else if has("deny") {
        "HTTP/1.1 403 Forbidden\r\nx-authz-reason: denied\r\nx-authz-meta: d\r\nwww-authenticate: \
         Basic\r\nx-other: o\r\ncontent-length: 11\r\n\r\nnot allowed"
          .to_string()
      } else if has("error") {
        "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\ndown".to_string()
      } else if has("redirect") {
        "HTTP/1.1 302 Found\r\nlocation: /login\r\ncontent-length: 0\r\n\r\n".to_string()
      } else if has("reset") {
        return;
      } else {
        if has("slow") {
          std::thread::sleep(std::time::Duration::from_secs(1));
        }
        if flaky.is_some() {
          std::thread::sleep(std::time::Duration::from_millis(600));
        }
        format!(
          "HTTP/1.1 200 OK\r\nx-authz-up: up\r\nx-authz-append: a\r\nx-authz-client: \
           c\r\nx-authz-meta: m\r\nx-authz-body: {}\r\nx-envoy-auth-headers-to-remove: x-strip, \
           x-authz-in\r\ncontent-length: 0\r\n\r\n",
          String::from_utf8_lossy(&body)
        )
      };
      if conn.write_all(response.as_bytes()).is_err() || close {
        return;
      }
      continue;
    }
    if let Some((how, n)) = path.strip_prefix("/z/").and_then(|z| z.split_once('/')) {
      let how: Vec<&str> = how.split('-').collect();
      let has = |flag: &str| how.contains(&flag);
      let status = how
        .iter()
        .find_map(|f| f.strip_prefix('s')?.parse::<u16>().ok());
      let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(n.parse().unwrap_or(0))
        .collect();
      // A body compressed with `gz`, `br`, `zst` or `zstdict`, broken in the middle with `bad`
      // and with more after its end with `more`.
      let encoding = how.iter().find_map(|f| match *f {
        "gz" => Some("gzip"),
        "br" => Some("br"),
        "zst" => Some("zstd"),
        "zstdict" => Some("zstd-dict"),
        _ => None,
      });
      let text = match encoding {
        Some(encoding) => {
          let mut coded = coding::encoded(encoding, &text);
          if has("bad") {
            let at = coded.len() / 2;
            coded[at] ^= 0x55;
          }
          if has("more") {
            coded.extend_from_slice(b"more");
          }
          coded
        },
        None => text,
      };
      let mut response = format!("HTTP/1.1 {} Z\r\n", status.unwrap_or(200));
      for header in header_value(&raw, "x-z").unwrap_or_default().split('|') {
        if !header.is_empty() {
          response += &format!("{header}\r\n");
        }
      }
      let streamed = has("chunked") || has("trailers");
      if !streamed {
        response += &format!("content-length: {}\r\n\r\n", text.len());
        let mut response = response.into_bytes();
        if !head {
          response.extend_from_slice(&text);
        }
        if conn.write_all(&response).is_err() || close {
          return;
        }
        continue;
      }
      response += "transfer-encoding: chunked\r\n\r\n";
      let mut response = response.into_bytes();
      let (first, second) = text.split_at(text.len() / 2);
      let chunk = |part: &[u8]| match part.is_empty() {
        true => Vec::new(),
        false => [format!("{:x}\r\n", part.len()).as_bytes(), part, b"\r\n"].concat(),
      };
      if !head {
        response.extend(chunk(first));
        if has("gap") {
          let _ = conn.write_all(&response);
          response.clear();
          std::thread::sleep(std::time::Duration::from_millis(200));
        }
        response.extend(chunk(second));
        response.extend_from_slice(match has("trailers") {
          true => b"0\r\nx-trailer: t\r\n\r\n",
          false => b"0\r\n\r\n",
        });
      }
      if conn.write_all(&response).is_err() || close {
        return;
      }
      continue;
    }
    if path == "/two-chunks" {
      let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n");
      std::thread::sleep(std::time::Duration::from_millis(200));
      let _ = conn.write_all(b"3\r\ndef\r\n0\r\n\r\n");
      continue;
    }
    if path.starts_with("/slow-body") {
      let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n");
      std::thread::sleep(std::time::Duration::from_secs(1));
      let _ = conn.write_all(b"1\r\nb\r\n0\r\n\r\n");
      continue;
    }
    if path.starts_with("/never") {
      std::thread::sleep(std::time::Duration::from_secs(3));
      return;
    }
    if path.starts_with("/slow") {
      std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let number = |prefix: &str| -> Option<usize> { path.strip_prefix(prefix)?.parse().ok() };
    let response: Vec<u8> = match path.as_str() {
      _ if number("/head-of/").is_some() => {
        let rest = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-pad: \r\n\r\n".len();
        let pad = "a".repeat(number("/head-of/").unwrap_or(0).saturating_sub(rest));
        format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-pad: {pad}\r\n\r\nok").into_bytes()
      },
      _ if number("/headers/").is_some() => {
        let more = "x-more: 1\r\n".repeat(number("/headers/").unwrap_or(1).saturating_sub(1));
        format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n{more}\r\nok").into_bytes()
      },
      _ if number("/trailers-of/").is_some() => {
        let pad = "a".repeat(
          number("/trailers-of/")
            .unwrap_or(0)
            .saturating_sub("x-t: \r\n\r\n".len()),
        );
        format!(
          "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nx-t: \
           {pad}\r\n\r\n"
        )
        .into_bytes()
      },
      _ if number("/trailers/").is_some() => {
        let trailers = "x-t: 1\r\n".repeat(number("/trailers/").unwrap_or(0));
        format!(
          "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n{trailers}\r\n"
        )
        .into_bytes()
      },
      chunks if chunks.starts_with("/chunks/") => {
        let hex = &chunks.as_bytes()["/chunks/".len() ..];
        let mut r = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        r.extend(
          hex
            .chunks_exact(2)
            .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()),
        );
        r
      },
      status if status.starts_with("/status/") => format!(
        "HTTP/1.1 {} Odd\r\ncontent-length: 2\r\n\r\nok",
        &status["/status/".len() ..]
      )
      .into_bytes(),
      // The bytes the path names in hex, as the whole response; `/raw-close/` closes after them.
      raw if raw.starts_with("/raw/") || raw.starts_with("/raw-close/") => {
        let (kind, hex) = raw[1 ..].split_once('/').unwrap();
        let bytes = hex
          .as_bytes()
          .chunks_exact(2)
          .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
          .collect::<Vec<u8>>();
        if kind == "raw-close" {
          let _ = conn.write_all(&bytes);
          return;
        }
        bytes
      },
      status if status.starts_with("/status-bare/") => {
        let status = &status["/status-bare/".len() ..];
        let _ = conn.write_all(format!("HTTP/1.1 {status} Odd\r\n\r\n").as_bytes());
        return;
      },
      status if status.starts_with("/status-lf/") => format!(
        "HTTP/1.1 {} Odd\ncontent-length: 2\n\nok",
        &status["/status-lf/".len() ..]
      )
      .into_bytes(),
      "/echo" => {
        let mut r =
          format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
        r.extend_from_slice(&body);
        r
      },
      "/chunked" => {
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
          .to_vec()
      },
      "/until-close" => {
        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\n\r\nuntil close");
        return;
      },
      "/no-content" => b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
      "/big" => {
        let mut r = b"HTTP/1.1 200 OK\r\ncontent-length: 131072\r\n\r\n".to_vec();
        r.resize(r.len() + 131072, b'x');
        r
      },
      // A body of several HTTP/2 frames in a response small enough to come in one read.
      "/medium" => {
        let mut r = b"HTTP/1.1 200 OK\r\ncontent-length: 60000\r\n\r\n".to_vec();
        r.resize(r.len() + 60000, b'x');
        r
      },
      "/jwks" => {
        let jwks = br#"{"keys":[{"kty":"oct","alg":"HS256","k":"Y29tcGF0LXNlY3JldA"}]}"#;
        let mut r =
          format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", jwks.len()).into_bytes();
        r.extend_from_slice(jwks);
        r
      },
      "/jwks/invalid" => b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}".to_vec(),
      "/jwks/empty" => b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec(),
      "/degraded" => b"HTTP/1.1 503 Service Unavailable\r\nx-envoy-degraded: 1\r\n\
                       content-length: 4\r\n\r\ndown"
        .to_vec(),
      "/continue" => b"HTTP/1.1 100 Continue\r\nx-info: 1\r\nkeep-alive: timeout=5\r\n\
        proxy-connection: x\r\nconnection: x-info2\r\nx-info2: 2\r\n\r\nHTTP/1.1 200 OK\r\n\
        content-length: 2\r\n\r\nok"
        .to_vec(),
      "/early-hints" => b"HTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n\r\nHTTP/1.1 102 \
        Processing\r\nx-second: 1\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
        .to_vec(),
      "/1xx-reset" => {
        let _ = conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        return;
      },
      "/reset" => return,
      "/garbage" => {
        let _ = conn.write_all(b"garbage\r\n\r\n");
        return;
      },
      "/truncated" => {
        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab");
        return;
      },
      "/partial-head" => {
        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n");
        return;
      },
      "/bad-chunk" => {
        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nokzz");
        return;
      },
      "/close" => {
        let _ =
          conn.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok");
        return;
      },
      "/extra" => b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nokjunk".to_vec(),
      "/bad-length"
      | "/two-lengths"
      | "/equal-lengths"
      | "/length-and-chunked"
      | "/coded"
      | "/bad-length-304"
      | "/two-lengths-304"
      | "/equal-lengths-304"
      | "/length-and-chunked-304"
      | "/coded-304" => {
        let not_modified = path.ends_with("-304");
        let (headers, body) = match path.trim_end_matches("-304") {
          "/bad-length" => ("content-length: -1\r\n", ""),
          "/two-lengths" => ("content-length: 1\r\ncontent-length: 2\r\n", "ok"),
          "/equal-lengths" => ("content-length: 2\r\ncontent-length: 2\r\n", "ok"),
          "/length-and-chunked" => (
            "content-length: 2\r\ntransfer-encoding: chunked\r\n",
            "2\r\nok\r\n0\r\n\r\n",
          ),
          _ => ("transfer-encoding: gzip\r\n", ""),
        };
        let (status, body) = if not_modified {
          ("304 Not Modified", "")
        } else {
          ("200 OK", body)
        };
        format!("HTTP/1.1 {status}\r\n{headers}\r\n{body}").into_bytes()
      },
      "/keep-alive" => {
        b"HTTP/1.1 200 OK\r\nkeep-alive: timeout=5\r\ncontent-length: 2\r\n\r\nok".to_vec()
      },
      "/stray-chunk" => {
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nokXX\r\n0\r\n\r\n".to_vec()
      },
      "/repeated" => b"HTTP/1.1 200 OK\r\ncache-control: a\r\nset-cookie: s=1\r\nvary: x\r\n\
        Cache-Control: b\r\nset-cookie: t=2\r\nvary: y\r\netag: e1\r\netag: e2\r\nx-r: 1\r\n\
        x-r: 2\r\nage: 1\r\nage: 2\r\nexpires: x1\r\nexpires: x2\r\nlast-modified: l1\r\n\
        last-modified: l2\r\ncontent-length: 2\r\n\r\nok"
        .to_vec(),
      "/folded" => b"HTTP/1.1 200 OK\r\nx-folded: a\r\n  b \r\n\tc\r\nx-after: 1\r\n\
        content-length: 2\r\n\r\nok"
        .to_vec(),
      "/folded-trailers" => b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
        2\r\nok\r\n0\r\nx-trailer: a\r\n b\r\nx-last: 1\r\n\r\n"
        .to_vec(),
      "/decorated/respond-op" => b"HTTP/1.1 200 OK\r\nx-envoy-decorator-operation: upstream-op\r\n\
        content-length: 2\r\n\r\nok"
        .to_vec(),
      "/token" => b"HTTP/1.1 200 OK\r\nx-token: abc\r\ncontent-length: 2\r\n\r\nok".to_vec(),
      "/tokens" => {
        b"HTTP/1.1 200 OK\r\nx-token: abc\r\nx-token: def\r\ncontent-length: 2\r\n\r\nok".to_vec()
      },
      _ => b"HTTP/1.1 200 OK\r\nx-backend: 1\r\ncontent-length: 2\r\n\r\nok".to_vec(),
    };
    let response = if head {
      let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(response.len(), |p| p + 4);
      response[.. end].to_vec()
    } else {
      response
    };
    if conn.write_all(&response).is_err() || close {
      return;
    }
  }
}

/// Answers a request to upgrade to `upgrade` as the path says (see [`Backend`]).
fn serve_upgrade(
  mut conn: TcpStream,
  buf: Vec<u8>,
  path: &str,
  upgrade: &str,
  key: Option<&str>,
  log: &Mutex<Vec<Vec<u8>>>,
) {
  let has = |s: &str| path.contains(s);
  let accept = |key: &str| {
    use base64::Engine;
    let mut sha = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    sha.update(key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(sha.finish())
  };
  let switch = |accept: Option<String>| {
    let mut r =
      format!("HTTP/1.1 101 Switching Protocols\r\nupgrade: {upgrade}\r\nconnection: Upgrade\r\n");
    if let Some(a) = accept {
      r.push_str(&format!("sec-websocket-accept: {a}\r\n"));
    }
    r.push_str("\r\n");
    r.into_bytes()
  };
  let response = if has("reject") {
    b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno".to_vec()
  } else if has("426") {
    format!(
      "HTTP/1.1 426 Upgrade Required\r\nupgrade: {upgrade}\r\nconnection: \
       upgrade\r\ncontent-length: 2\r\n\r\nno"
    )
    .into_bytes()
  } else if has("ok") {
    b"HTTP/1.1 200 OK\r\nx-a: 1\r\ncontent-type: text/html\r\ncontent-length: 2\r\n\r\nok".to_vec()
  } else if has("bad-accept") {
    switch(Some("nope".to_string()))
  } else if has("never") {
    std::thread::sleep(Duration::from_secs(2));
    return;
  } else {
    if has("slow") || has("timeout") {
      std::thread::sleep(Duration::from_secs(1));
    }
    switch(key.map(accept))
  };
  if conn.write_all(&response).is_err() || !response.starts_with(b"HTTP/1.1 101") {
    return;
  }
  if has("close") {
    // The switch, the bytes after it and the close, each on its own: how many reads they come
    // in is otherwise a matter of timing.
    std::thread::sleep(Duration::from_millis(30));
    let _ = conn.write_all(b"bye");
    std::thread::sleep(Duration::from_millis(30));
    return;
  }
  echo(conn, buf, log);
}

/// Answers a `CONNECT` to `target` as its first label says (see [`Backend`]).
fn serve_connect(mut conn: TcpStream, buf: Vec<u8>, target: &str, log: &Mutex<Vec<Vec<u8>>>) {
  let response: &[u8] = match target.split('.').next().unwrap_or_default() {
    "reject" => b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno",
    "accepted" => b"HTTP/1.1 202 Accepted\r\n\r\n",
    "chunked" => b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
    "close" => b"HTTP/1.1 200 OK\r\n\r\nbye",
    _ => b"HTTP/1.1 200 OK\r\n\r\n",
  };
  if conn.write_all(response).is_err() || target.starts_with("reject.") {
    return;
  }
  if target.starts_with("close.") {
    return;
  }
  echo(conn, buf, log);
}

/// Logs and echoes back every read of a tunnel, after `echo:`.
fn echo(mut conn: TcpStream, mut buf: Vec<u8>, log: &Mutex<Vec<Vec<u8>>>) {
  loop {
    if !buf.is_empty() {
      let mut entry = b"upgraded: ".to_vec();
      entry.extend_from_slice(&buf);
      log.lock().unwrap().push(entry);
      let mut echo = b"echo:".to_vec();
      echo.append(&mut buf);
      if conn.write_all(&echo).is_err() {
        return;
      }
    }
    if fill(&mut conn, &mut buf).is_none() {
      return;
    }
  }
}

/// The raw TCP upstream of [`Backend`].
fn serve_tcp(mut conn: TcpStream, log: &Mutex<Vec<Vec<u8>>>) {
  let mut buf = Vec::new();
  let mut first = true;
  loop {
    if fill(&mut conn, &mut buf).is_none() {
      std::thread::sleep(Duration::from_millis(50));
      return;
    }
    if first {
      let Some((entry, len)) = proxy_header(&buf) else {
        continue;
      };
      first = false;
      if let Some(entry) = entry {
        log.lock().unwrap().push(entry.into_bytes());
      }
      buf.drain(.. len);
      if buf.is_empty() {
        continue;
      }
    }
    let mut entry = b"tcp: ".to_vec();
    entry.extend_from_slice(&buf);
    log.lock().unwrap().push(entry);
    if buf == b"close" {
      return;
    }
    let mut echo = b"echo:".to_vec();
    echo.append(&mut buf);
    if conn.write_all(&echo).is_err() {
      return;
    }
  }
}

/// A PROXY protocol header at the start of `buf`, rendered with its ports masked, and its length;
/// `None` until there are enough bytes to tell.
fn proxy_header(buf: &[u8]) -> Option<(Option<String>, usize)> {
  const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
  if buf.starts_with(b"PROXY ") {
    let end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = String::from_utf8_lossy(&buf[.. end]);
    let mut fields: Vec<&str> = line.split(' ').collect();
    for port in fields.iter_mut().skip(4) {
      *port = "*";
    }
    return Some((Some(format!("proxy: {}", fields.join(" "))), end + 2));
  }
  if buf.starts_with(V2) {
    if buf.len() < 16 {
      return None;
    }
    let len = 16 + u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if buf.len() < len {
      return None;
    }
    let body = &buf[16 .. len];
    let addresses = match buf[13] {
      0x11 if body.len() >= 12 => format!(
        "{} {}",
        std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&body[.. 4]).unwrap()),
        std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&body[4 .. 8]).unwrap())
      ),
      0x21 if body.len() >= 36 => format!(
        "{} {}",
        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&body[.. 16]).unwrap()),
        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&body[16 .. 32]).unwrap())
      ),
      _ => String::new(),
    };
    return Some((
      Some(format!(
        "proxy v2: command {:#04x} family {:#04x} length {} {addresses} * *",
        buf[12],
        buf[13],
        len - 16
      )),
      len,
    ));
  }
  if V2.starts_with(&buf[.. buf.len().min(V2.len())])
    || b"PROXY ".starts_with(&buf[.. buf.len().min(6)])
  {
    return None;
  }
  Some((None, 0))
}

/// The value of the first header `name` in a raw request head.
fn header_value(raw: &[u8], name: &str) -> Option<String> {
  let head = &raw[.. raw.windows(4).position(|w| w == b"\r\n\r\n")?];
  String::from_utf8_lossy(head)
    .lines()
    .skip(1)
    .find_map(|line| {
      let (k, v) = line.split_once(':')?;
      k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// Reads one request; returns its raw bytes, path, decoded body and whether it asked to close.
fn read_request(
  conn: &mut TcpStream,
  buf: &mut Vec<u8>,
) -> Option<(Vec<u8>, String, Vec<u8>, bool)> {
  let (head_len, path, length, chunked, close) = loop {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    if let Ok(httparse::Status::Complete(n)) = req.parse(buf) {
      let header = |name: &str| {
        req
          .headers
          .iter()
          .find(|h| h.name.eq_ignore_ascii_case(name))
          .map(|h| String::from_utf8_lossy(h.value).to_ascii_lowercase())
      };
      let length = header("content-length").and_then(|v| v.parse::<usize>().ok());
      let chunked = header("transfer-encoding").is_some_and(|v| v.contains("chunked"));
      let close = header("connection").is_some_and(|v| v.contains("close"));
      break (
        n,
        req.path.unwrap_or("").to_string(),
        length,
        chunked,
        close,
      );
    }
    fill(conn, buf)?;
  };
  let mut end = head_len;
  let mut body = Vec::new();
  if chunked {
    loop {
      let size = loop {
        if let Ok(httparse::Status::Complete((n, size))) = httparse::parse_chunk_size(&buf[end ..])
        {
          end += n;
          break size as usize;
        }
        fill(conn, buf)?;
      };
      if size == 0 {
        // The trailers, up to the empty line that ends them.
        loop {
          let line = loop {
            if let Some(n) = buf[end ..].windows(2).position(|w| w == b"\r\n") {
              break n;
            }
            fill(conn, buf)?;
          };
          end += line + 2;
          if line == 0 {
            break;
          }
        }
        break;
      }
      while buf.len() < end + size + 2 {
        fill(conn, buf)?;
      }
      body.extend_from_slice(&buf[end .. end + size]);
      end += size + 2;
    }
  } else if let Some(length) = length {
    while buf.len() < end + length {
      fill(conn, buf)?;
    }
    body.extend_from_slice(&buf[end .. end + length]);
    end += length;
  }
  let raw = buf.drain(.. end).collect();
  Some((raw, path, body, close))
}

fn fill(conn: &mut TcpStream, buf: &mut Vec<u8>) -> Option<()> {
  let mut chunk = [0u8; 65536];
  match conn.read(&mut chunk) {
    Ok(0) | Err(_) => None,
    Ok(n) => {
      buf.extend_from_slice(&chunk[.. n]);
      Some(())
    },
  }
}

/// Which HTTP connection manager a listener runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hcm {
  V1,
  V2,
}

pub struct Envoy {
  child: Child,
  dir: PathBuf,
  pub v1_port: u16,
  pub v2_port: u16,
  admin_port: u16,
  /// `ENVOY_STRACE` was given: Envoy runs under `strace -c`, whose summary is written when it
  /// exits.
  traced: bool,
}

impl Drop for Envoy {
  fn drop(&mut self) {
    let exited = matches!(self.child.try_wait(), Ok(Some(_)));
    if self.traced && !exited {
      // Lets Envoy exit, so that `strace` writes its summary.
      self.admin_post("/quitquitquit");
      let end = Instant::now() + Duration::from_secs(20);
      while Instant::now() < end && matches!(self.child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(50));
      }
    }
    let _ = self.child.kill();
    let _ = self.child.wait();
    if exited && std::thread::panicking() {
      let log = self.log();
      let tail = log.len().saturating_sub(20000);
      eprintln!("envoy log:\n{}", &log[log.floor_char_boundary(tail) ..]);
      // A crash's backtrace.
      let stderr = std::fs::read_to_string(self.dir.join("stderr.log")).unwrap_or_default();
      let tail = stderr.len().saturating_sub(20000);
      eprintln!(
        "envoy stderr:\n{}",
        &stderr[stderr.floor_char_boundary(tail) ..]
      );
    }
    let _ = std::fs::remove_dir_all(&self.dir);
  }
}

/// A free port that no other caller in this process got, as Envoy's listeners are given ports
/// before any of them binds.
/// A listener on a port no other listener or [`free_port`] of the process was given, so a port
/// given to an Envoy that has yet to bind it is never taken by a backend of a test running at the
/// same time.
fn bind_unique() -> TcpListener {
  static GIVEN: std::sync::Mutex<std::collections::BTreeSet<u16>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());
  // Holding the listeners of ports given before keeps the kernel from giving them again.
  let mut taken = Vec::new();
  loop {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    if GIVEN.lock().unwrap().insert(port) {
      // std listens with a backlog of 128, which a burst of new connections from many workers
      // overflows, and the kernel may reset what overflows: allow what the kernel allows, as
      // Envoy's listeners do.
      // SAFETY: the descriptor is the listener's own and stays open.
      let listened = unsafe { libc::listen(listener.as_raw_fd(), libc::SOMAXCONN) };
      assert_eq!(listened, 0, "{}", std::io::Error::last_os_error());
      return listener;
    }
    taken.push(listener);
  }
}

fn free_port() -> u16 {
  bind_unique().local_addr().unwrap().port()
}

impl Envoy {
  /// Envoy's CPU time so far (user plus system) in microseconds.
  pub fn cpu_micros(&self) -> u64 {
    let (user, system) = self.cpu_split();
    user + system
  }

  /// Envoy's user and system CPU time so far in microseconds.
  pub fn cpu_split(&self) -> (u64, u64) {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.child.id())).unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 2 ..];
    let f: Vec<&str> = rest.split(' ').collect();
    (
      f[11].parse::<u64>().unwrap() * 10_000,
      f[12].parse::<u64>().unwrap() * 10_000,
    )
  }

  /// Starts `envoy_bin` with modules from `module_dir` and waits until it is ready.
  pub fn start(envoy_bin: &Path, module_dir: &Path, backend: &Backend) -> Self {
    Self::start_with(envoy_bin, module_dir, backend, Additions::default())
  }

  /// Like `start`, with `additions` to both HCMs' configuration.
  pub fn start_with(
    envoy_bin: &Path,
    module_dir: &Path,
    backend: &Backend,
    additions: Additions,
  ) -> Self {
    // A port given to a listener can be taken by another connection before Envoy binds it.
    let mut tries = 0;
    loop {
      match Self::try_start_with(envoy_bin, module_dir, backend, true, additions) {
        Ok(envoy) => return envoy,
        Err(e) if e.contains("Address already in use") && tries < 5 => tries += 1,
        Err(e) => panic!("{e}"),
      }
    }
  }

  /// Like `start`, but returns Envoy's log if it exits, and loads HCM v2 with `load_globally` as
  /// given.
  pub fn try_start(
    envoy_bin: &Path,
    module_dir: &Path,
    backend: &Backend,
    load_globally: bool,
  ) -> Result<Self, String> {
    Self::try_start_with(
      envoy_bin,
      module_dir,
      backend,
      load_globally,
      Additions::default(),
    )
  }

  fn try_start_with(
    envoy_bin: &Path,
    module_dir: &Path,
    backend: &Backend,
    load_globally: bool,
    additions: Additions,
  ) -> Result<Self, String> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
      "hcm_v2_compat_{}_{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (v1_port, v2_port, admin_port) = (free_port(), free_port(), free_port());
    let config = config_yaml(
      &dir,
      v1_port,
      v2_port,
      admin_port,
      backend,
      load_globally,
      additions,
    );
    let config_path = dir.join("envoy.yaml");
    std::fs::write(&config_path, config).unwrap();
    if !additions.overload.is_empty() {
      std::fs::write(dir.join("pressure"), "1").unwrap();
    }
    let log_path = dir.join("envoy.log");
    let strace = std::env::var_os("ENVOY_STRACE");
    let mut command = match &strace {
      Some(out) => {
        let mut c = Command::new("strace");
        if let Some(calls) = std::env::var_os("ENVOY_STRACE_RAW") {
          let calls = calls.to_string_lossy();
          let calls = if calls == "1" { "futex" } else { &calls };
          c.args(["-f", "-tt", "-e", &format!("trace={calls}"), "-o"]);
        } else {
          c.args(["-f", "-c", "-o"]);
        }
        c.arg(out).arg(envoy_bin);
        c
      },
      None => Command::new(envoy_bin),
    };
    let child = command
      .arg("-c")
      .arg(&config_path)
      .args([
        "--concurrency",
        &match additions.workers {
          0 => std::env::var("ENVOY_WORKERS").unwrap_or_else(|_| "1".to_string()),
          n => n.to_string(),
        },
        "--use-dynamic-base-id",
        "-l",
        "info",
      ])
      .args(["--file-flush-interval-msec", "10"])
      .args(
        if additions.drain_listeners {
          &["--drain-strategy", "immediate"][..]
        } else {
          &[]
        },
      )
      .arg("--log-path")
      .arg(&log_path)
      .env("ENVOY_DYNAMIC_MODULES_SEARCH_PATH", module_dir)
      .stdout(Stdio::null())
      .stderr(std::fs::File::create(dir.join("stderr.log")).unwrap())
      .spawn()
      .unwrap_or_else(|e| panic!("cannot run {}: {e}", envoy_bin.display()));
    if let Some(cgroup) = additions.cgroup {
      // All of Envoy's threads move, those it started already too.
      let procs = cgroup.join("cgroup.procs");
      if let Err(e) = std::fs::write(&procs, child.id().to_string()) {
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("cannot move envoy into {}: {e}", procs.display()));
      }
    }
    let mut envoy = Self {
      child,
      dir,
      v1_port,
      v2_port,
      admin_port,
      traced: strace.is_some(),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
      if let Ok(Some(status)) = envoy.child.try_wait() {
        return Err(format!("envoy exited with {status}:\n{}", envoy.log()));
      }
      if Instant::now() > deadline {
        return Err(format!("envoy did not become ready:\n{}", envoy.log()));
      }
      if let Ok(mut c) = TcpStream::connect(("127.0.0.1", admin_port)) {
        let _ = c.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = c.write_all(b"GET /ready HTTP/1.1\r\nhost: admin\r\nconnection: close\r\n\r\n");
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        if out.starts_with("HTTP/1.1 200") {
          if additions.health_check_failed {
            envoy.admin_post("/healthcheck/fail");
          }
          if additions.drain_listeners {
            envoy.admin_post("/drain_listeners?graceful");
          }
          if !additions.overload.is_empty() {
            envoy.await_pressure(deadline)?;
          }
          return Ok(envoy);
        }
      }
      std::thread::sleep(Duration::from_millis(100));
    }
  }

  /// Waits for the overload manager to read the pressure, and for the workers to hear of it.
  fn await_pressure(&self, deadline: Instant) -> Result<(), String> {
    let stat = "overload.envoy.resource_monitors.injected_resource.pressure";
    while self.stats(stat).get(stat) != Some(&100) {
      if Instant::now() > deadline {
        return Err(format!(
          "the overload manager did not read the pressure:\n{}",
          self.log()
        ));
      }
      std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(200));
    Ok(())
  }

  fn admin_post(&self, path: &str) {
    let mut c = TcpStream::connect(("127.0.0.1", self.admin_port)).unwrap();
    let request = format!(
      "POST {path} HTTP/1.1\r\nhost: admin\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    c.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "POST {path}: {out}");
  }

  /// The bytes allocated and not yet freed, `allocated` of the admin `/memory`. The module's
  /// allocations are among them: it allocates with the `malloc` Envoy exports, tcmalloc's.
  pub fn allocated_bytes(&self) -> u64 {
    let mut c = TcpStream::connect(("127.0.0.1", self.admin_port)).unwrap();
    c.write_all(b"GET /memory HTTP/1.1\r\nhost: admin\r\nconnection: close\r\n\r\n")
      .unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    out
      .split_once("\"allocated\"")
      .and_then(|(_, rest)| rest.split('"').nth(1))
      .and_then(|v| v.parse().ok())
      .unwrap_or_else(|| panic!("no allocated bytes in {out}"))
  }

  /// The counters and gauges whose names start with `prefix`.
  pub fn stats(&self, prefix: &str) -> std::collections::BTreeMap<String, i64> {
    let mut c = TcpStream::connect(("127.0.0.1", self.admin_port)).unwrap();
    let request =
      format!("GET /stats?filter={prefix} HTTP/1.1\r\nhost: admin\r\nconnection: close\r\n\r\n");
    c.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    let (head, mut rest) = out.split_once("\r\n\r\n").unwrap_or_default();
    let mut body = String::new();
    if head
      .to_ascii_lowercase()
      .contains("transfer-encoding: chunked")
    {
      while let Some((size, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if size == 0 || after.len() < size {
          break;
        }
        body.push_str(&after[.. size]);
        rest = after[size ..].trim_start_matches("\r\n");
      }
    } else {
      body.push_str(rest);
    }
    body
      .lines()
      .filter(|l| l.starts_with(prefix))
      .filter_map(|l| {
        let (name, value) = l.split_once(": ")?;
        Some((name.to_string(), value.trim().parse().ok()?))
      })
      .collect()
  }

  pub fn log(&self) -> String {
    std::fs::read_to_string(self.dir.join("envoy.log")).unwrap_or_default()
  }

  pub fn port(&self, hcm: Hcm) -> u16 {
    match hcm {
      Hcm::V1 => self.v1_port,
      Hcm::V2 => self.v2_port,
    }
  }

  /// The recorder lines written since the last call for `hcm`.
  pub fn take_traces(&self, hcm: Hcm) -> Vec<String> {
    let path = self.trace_path(hcm);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::write(&path, "");
    text.lines().map(mask_traced_cookies).collect()
  }

  pub fn trace_lines(&self, hcm: Hcm) -> usize {
    std::fs::read_to_string(self.trace_path(hcm)).map_or(0, |t| t.lines().count())
  }

  /// The access log lines written since the last call for `hcm`, with their durations masked:
  /// the text log's, the JSON log's, the router's upstream log's, then those of the loggers that
  /// a case added.
  pub fn take_access_logs(&self, hcm: Hcm) -> Vec<String> {
    let mut lines = Vec::new();
    for ext in ["log", "json", "upstream.log", "more.log"] {
      let path = self.access_log_path(hcm, ext);
      let text = std::fs::read_to_string(&path).unwrap_or_default();
      let _ = std::fs::write(&path, "");
      // Each listener has its own outlier detection cluster.
      let mut masked: Vec<String> = text
        .lines()
        .map(|l| {
          mask_aws_signature(&mask_durations(
            &l.replace("outlier_v1", "outlier_v*")
              .replace("outlier_v2", "outlier_v*"),
          ))
        })
        .collect();
      // Tries that run at once, like mirrors, log in the order they end.
      if ext == "upstream.log" {
        masked.sort();
      }
      lines.extend(masked);
    }
    lines
  }

  pub fn access_log_lines(&self, hcm: Hcm) -> usize {
    std::fs::read_to_string(self.access_log_path(hcm, "log")).map_or(0, |t| t.lines().count())
  }

  /// Has the generic secret `dynamic` of the listener's SDS file be `value`, and waits for Envoy
  /// to take it.
  pub fn set_secret(&self, hcm: Hcm, value: &str) {
    const UPDATES: &str = "sds.dynamic.update_success";
    let updates = || self.stats(UPDATES).get(UPDATES).copied().unwrap_or(0);
    let before = updates();
    // Envoy watches for a file that is moved to the path.
    let path = self.access_log_path(hcm, "sds.yaml");
    let new = self.access_log_path(hcm, "sds.yaml.new");
    std::fs::write(&new, sds_file(Some(value))).unwrap();
    std::fs::rename(&new, &path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while updates() == before && Instant::now() < deadline {
      std::thread::sleep(Duration::from_millis(10));
    }
  }

  fn access_log_path(&self, hcm: Hcm, ext: &str) -> PathBuf {
    self.dir.join(match hcm {
      Hcm::V1 => format!("v1.access.{ext}"),
      Hcm::V2 => format!("v2.access.{ext}"),
    })
  }

  fn trace_path(&self, hcm: Hcm) -> PathBuf {
    self.dir.join(match hcm {
      Hcm::V1 => "v1.trace",
      Hcm::V2 => "v2.trace",
    })
  }
}

/// What a group of cases adds to both HCMs' configuration.
#[derive(Debug, Clone, Copy, Default)]
pub struct Additions<'a> {
  /// `common_http_protocol_options` entries, each starting with a comma.
  pub common: &'a str,
  /// Top-level `HttpConnectionManager` fields, as YAML. `STAT_PREFIX` in them is the listener's
  /// stat prefix, `v1` or `v2`.
  pub hcm: &'a str,
  /// The values of a static runtime layer, as a YAML flow mapping.
  pub runtime: &'a str,
  /// Whether both listeners take mutual TLS, from TCP proxies on their ports that present
  /// `certs/client.pem` and its URI and DNS SANs.
  pub mtls: bool,
  /// More `upgrade_configs` entries, each a YAML block sequence item. `RECORDER_MODULE` and
  /// `TRACE_PATH` in them are the listener's recorder module and trace file.
  pub upgrades: &'a str,
  /// Whether both HCMs take the route configuration over RDS, from a file, instead of inline.
  pub rds: bool,
  /// `scoped_routes` for both HCMs instead of `route_config`, as YAML in which a `ROUTES` line is
  /// the route configuration of the listeners, indented as a `route_configuration` 6 spaces in.
  pub scoped: &'a str,
  /// Whether both listeners read a PROXY protocol header first.
  pub proxy_protocol: bool,
  /// Fields of both listeners, as YAML.
  pub listener: &'a str,
  /// Whether Envoy fails its health check once it is ready, as `POST /healthcheck/fail` does.
  pub health_check_failed: bool,
  /// Whether Envoy drains its listeners at once once it is ready, as `POST
  /// /drain_listeners?graceful` does with `--drain-strategy immediate`.
  pub drain_listeners: bool,
  /// `actions` and `loadshed_points` of an overload manager whose one resource monitor,
  /// `envoy.resource_monitors.injected_resource`, is at full pressure, as YAML 2 spaces in.
  pub overload: &'a str,
  /// Envoy's worker threads; 0 is `ENVOY_WORKERS`, else 1.
  pub workers: usize,
  /// A cgroup v2 directory that Envoy is moved into as it starts.
  pub cgroup: Option<&'a Path>,
  /// A `route_config` for both HCMs in place of the cases' own, as YAML that starts with a
  /// `route_config:` line.
  pub routes: &'a str,
  /// More `http_filters` of both HCMs, just before the router, each a YAML block sequence item.
  pub filters: &'a str,
  /// More fields of both routers, `envoy.extensions.filters.http.router.v3.Router`, as YAML.
  pub router: &'a str,
  /// More `access_log` entries of both HCMs, each a YAML block sequence item. `ACCESS_LOG` in
  /// them is the path of the listener's access logs without its extension; what they write to
  /// `ACCESS_LOG.more.log` is read with the other logs. `RECORDER_MODULE` is the recorder module
  /// of the HCM, as in `hcm`.
  pub access_logs: &'a str,
  /// Whether both HCMs have `routes` (in `scoped` if that is set), `hcm`, and `filters` before the
  /// router and nothing else, with every other setting at its default, in place of what the cases
  /// need.
  pub plain: bool,
  /// Whether there are the clusters `tls` and `tls_h2`, whose hosts take TLS: listeners that
  /// terminate it and pass the bytes on to the HTTP/1.1 and the HTTP/2 backend.
  pub tls_upstreams: bool,
  /// The static `secrets` of the bootstrap, each a YAML block sequence item.
  pub secrets: &'a str,
  /// The file that each listener has of its own for SDS, whose path `SDS_PATH` in `filters` is
  /// as a YAML string, and `SDS_FILE` as it is. `RECORDER_MODULE` and `TRACE_FILE` in `filters`
  /// are the listener's recorder module and the path of its trace file.
  pub sds: Sds<'a>,
}

/// A listener's file for SDS at first; [`Envoy::set_secret`] writes it later.
#[derive(Debug, Clone, Copy, Default)]
pub enum Sds<'a> {
  /// There is no file.
  #[default]
  None,
  /// The file has no secret.
  Empty,
  /// The file has the generic secret `dynamic` with this value.
  Secret(&'a str),
}

/// The file that a listener's filters fetch the generic secret `dynamic` from over SDS, with
/// `value` as the secret.
fn sds_file(value: Option<&str>) -> String {
  let Some(value) = value else {
    return "resources: []\n".to_string();
  };
  format!(
    "resources:\n- \"@type\": \
     type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret\n  name: dynamic\n  \
     generic_secret:\n    secret: {{inline_string: {value:?}}}\n"
  )
}

/// The route configuration of both listeners. `x-route` on the upstream request names the route
/// a request took.
/// The descriptor set of `hcmv2.test.Library`, the gRPC-JSON transcoder's service.
/// The transcoder's descriptor set: the file in the source tree, or a copy of it written out once
/// where the source tree is not, as on a machine the bench was copied to.
fn transcoder_descriptor() -> &'static str {
  static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
  PATH.get_or_init(|| {
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/transcoder/library.pb");
    if std::path::Path::new(source).exists() {
      return source.to_string();
    }
    let path = std::env::temp_dir().join(format!("hcm_v2_compat_{}.pb", std::process::id()));
    std::fs::write(&path, include_bytes!("../transcoder/library.pb")).unwrap();
    path.to_string_lossy().into_owned()
  })
}

const ROUTE_CONFIG: &str = r#"route_config:
  validate_clusters: false
  internal_only_headers: [X-Internal-Only]
  cluster_specifier_plugins:
  - extension:
      name: by-header
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.MatcherClusterSpecifier
        cluster_matcher:
          matcher_tree:
            input:
              name: cluster
              typed_config:
                "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                header_name: x-cluster
            exact_match_map:
              map:
                prod:
                  action:
                    name: cluster
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.ClusterAction
                      cluster: backend
                missing:
                  action:
                    name: cluster
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.ClusterAction
                      cluster: nonexistent
  - extension:
      name: unknown
      typed_config: {"@type": type.googleapis.com/envoy.config.core.v3.Locality}
    is_optional: true
  ignore_path_parameters_in_path_matching: true
  request_headers_to_add:
  - header: {key: x-rc, value: rc}
  response_headers_to_add:
  - header: {key: x-rc-resp, value: rc}
  virtual_hosts:
  - name: other
    domains: ["other.example.com", "*.wild.example.com", "pre.*"]
    routes:
    - match: {prefix: "/"}
      direct_response: {status: 200, body: {inline_string: "other vhost"}}
  - name: secure
    domains: ["secure.example.com"]
    require_tls: ALL
    routes:
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: noroute
    domains: ["noroute.example.com"]
    routes:
    - match: {path: "/only"}
      route: {cluster: backend}
  - name: flush
    domains: ["flush.example.com"]
    routes:
    - match: {prefix: "/fast"}
      route: {cluster: backend, prefix_rewrite: "/echo", flush_timeout: 0.2s}
    - match: {prefix: "/direct"}
      direct_response: {status: 200, body: {inline_string: "0123456789abcdefghij"}}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: tracing
    domains: ["tracing.example.com"]
    routes:
    - match: {prefix: "/decorated"}
      decorator: {operation: compat-op}
      route: {cluster: backend}
    - match: {prefix: "/quiet"}
      decorator: {operation: quiet-op, propagate: false}
      route: {cluster: backend}
    - match: {prefix: "/unsampled"}
      tracing: {random_sampling: {numerator: 0}}
      route: {cluster: backend}
    - match: {prefix: "/named"}
      decorator: {operation: compat-op}
      tracing: {operation: "%REQ(:path)%"}
      route: {cluster: backend}
    - match: {prefix: "/direct"}
      decorator: {operation: direct-op}
      direct_response: {status: 200}
    - match: {prefix: "/tagged"}
      metadata:
        filter_metadata:
          compat: {text: of-the-route, number: 1.5, flag: true, nested: {leaf: [1, two]}}
      tracing:
        operation: "route %REQ(:method)%"
        upstream_operation: "to %UPSTREAM_CLUSTER%"
        custom_tags:
        - {tag: shared, literal: {value: of-the-route}}
        - tag: route-text
          metadata: {kind: {route: {}}, metadata_key: {key: compat, path: [{key: text}]}}
        - tag: route-number
          metadata: {kind: {route: {}}, metadata_key: {key: compat, path: [{key: number}]}}
        - tag: route-flag
          metadata: {kind: {route: {}}, metadata_key: {key: compat, path: [{key: flag}]}}
        - tag: route-nested
          metadata: {kind: {route: {}}, metadata_key: {key: compat, path: [{key: nested}]}}
        - tag: route-leaf
          metadata:
            kind: {route: {}}
            metadata_key: {key: compat, path: [{key: nested}, {key: leaf}]}
        - tag: route-missing
          metadata:
            kind: {route: {}}
            metadata_key: {key: compat, path: [{key: none}]}
            default_value: no-such
        - tag: route-nothing
          metadata: {kind: {route: {}}, metadata_key: {key: other, path: [{key: none}]}}
      route: {cluster: backend}
    - match: {prefix: "/rerouted", headers: [{name: x-recorder, present_match: true}]}
      decorator: {operation: rerouted-op}
      tracing: {overall_sampling: {numerator: 0}}
      route: {cluster: backend}
    - match: {prefix: "/rerouted"}
      decorator: {operation: first-op}
      route: {cluster: backend}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: attempts
    domains: ["attempts.example.com"]
    include_request_attempt_count: true
    include_attempt_count_in_response: true
    routes:
    - match: {prefix: "/missing"}
      route: {cluster: missing}
    - match: {prefix: "/direct"}
      direct_response: {status: 200}
    - match: {prefix: "/"}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-attempt, value: "%REQ(x-envoy-attempt-count)%"}}]
  - name: h2up
    domains: ["h2up.example.com"]
    include_request_attempt_count: true
    routes:
    - match: {prefix: "/dead/"}
      route: {cluster: h2dead}
    - match: {prefix: "/retry/"}
      route: {cluster: h2, retry_policy: {retry_on: refused-stream, num_retries: 1}}
    - match: {prefix: "/"}
      route: {cluster: h2}
  - name: retries
    domains: ["retries.example.com"]
    include_request_attempt_count: true
    include_attempt_count_in_response: true
    include_is_timeout_retry_header: true
    retry_policy: {retry_on: reset}
    routes:
    - match: {prefix: "/r/hedge/"}
      route:
        cluster: backend
        timeout: 3s
        retry_policy: {retry_on: 5xx, per_try_timeout: 0.2s}
        hedge_policy: {hedge_on_per_try_timeout: true}
    - match: {prefix: "/r/policy/"}
      route:
        cluster: backend
        retry_policy: {retry_on: 5xx, num_retries: 2}
    - match: {prefix: "/r/budget/"}
      route:
        cluster: budgeted
        retry_policy: {retry_on: 5xx, num_retries: 2}
    - match: {prefix: "/r/typed/"}
      route:
        cluster: backend
        retry_policy_typed_config:
          "@type": type.googleapis.com/envoy.config.route.v3.RetryPolicy
          retry_on: 5xx
          num_retries: 2
    - match: {prefix: "/r/limited/"}
      route:
        cluster: backend
        retry_policy: {retry_on: 5xx}
      request_body_buffer_limit: 4
    - match: {prefix: "/r/per-try/"}
      route:
        cluster: backend
        timeout: 3s
        retry_policy: {retry_on: 5xx, per_try_timeout: 0.2s}
    - match: {prefix: "/r/per-try-idle/"}
      route:
        cluster: backend
        retry_policy: {retry_on: 5xx, per_try_idle_timeout: 0.2s}
    - match: {prefix: "/r/4xx/"}
      route:
        cluster: backend
        retry_policy: {retry_on: retriable-4xx, retry_back_off: {base_interval: 0.001s}}
    - match: {prefix: "/r/codes/"}
      route:
        cluster: backend
        retry_policy: {retry_on: retriable-status-codes, retriable_status_codes: [503]}
    - match: {prefix: "/r/headers/"}
      route:
        cluster: backend
        retry_policy:
          retry_on: retriable-headers
          retriable_headers: [{name: x-upstream-retry}]
    - match: {prefix: "/r/grpc/"}
      route:
        cluster: backend
        retry_policy: {retry_on: "unavailable,cancelled"}
    - match: {prefix: "/r/request-headers/"}
      route:
        cluster: backend
        retry_policy:
          retry_on: 5xx
          retriable_request_headers: [{name: x-retry-me}]
    - match: {prefix: "/r/dead/"}
      route:
        cluster: dead
        retry_policy: {retry_on: connect-failure, num_retries: 1}
    - match: {prefix: "/r/other-hosts/"}
      route:
        cluster: hashed
        hash_policy: [{header: {header_name: x-user}}]
        retry_policy:
          retry_on: 5xx
          num_retries: 2
          host_selection_retry_max_attempts: 5
          retry_host_predicate:
          - name: envoy.retry_host_predicates.previous_hosts
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate
    - match: {prefix: "/r/same-host/"}
      route:
        cluster: hashed
        hash_policy: [{header: {header_name: x-user}}]
        retry_policy: {retry_on: 5xx, num_retries: 2}
    - match: {prefix: "/r/no-canary/"}
      route:
        cluster: canaries
        hash_policy: [{header: {header_name: x-user}}]
        retry_policy:
          retry_on: 5xx
          host_selection_retry_max_attempts: 3
          retry_host_predicate:
          - name: envoy.retry_host_predicates.omit_canary_hosts
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.retry.host.omit_canary_hosts.v3.OmitCanaryHostsPredicate
    - match: {prefix: "/r/rate-limited/"}
      route:
        cluster: backend
        timeout: 0.5s
        retry_policy:
          retry_on: 5xx
          rate_limited_retry_back_off:
            reset_headers:
            - {name: X-Reset-At, format: UNIX_TIMESTAMP}
            - {name: retry-after}
    - match: {prefix: "/r/rate-limited-max/"}
      route:
        cluster: backend
        timeout: 0.5s
        retry_policy:
          retry_on: 5xx
          rate_limited_retry_back_off:
            reset_headers: [{name: retry-after}]
            max_interval: 0.5s
    - match: {prefix: "/r/refresh/"}
      route:
        weighted_clusters:
          header_name: x-pick
          clusters: [{name: dead, weight: 1}, {name: backend, weight: 1}]
        retry_policy: {retry_on: connect-failure, refresh_cluster_on_retry: true}
    - match: {prefix: "/r/no-refresh/"}
      route:
        weighted_clusters:
          header_name: x-pick
          clusters: [{name: dead, weight: 1}, {name: backend, weight: 1}]
        retry_policy: {retry_on: connect-failure}
    - match: {prefix: "/r/refresh-header/"}
      route:
        cluster_header: x-cluster
        retry_policy: {retry_on: connect-failure, refresh_cluster_on_retry: true}
      request_headers_to_add:
      - header: {key: x-cluster, value: backend}
        append_action: OVERWRITE_IF_EXISTS_OR_ADD
    - match: {prefix: "/r/refresh-gone/"}
      route:
        cluster_header: x-cluster
        retry_policy: {retry_on: connect-failure, refresh_cluster_on_retry: true}
      request_headers_to_add:
      - header: {key: x-cluster, value: gone}
        append_action: OVERWRITE_IF_EXISTS_OR_ADD
    - match: {prefix: "/r/"}
      route: {cluster: backend}
  - name: hashing
    domains: ["hashing.example.com"]
    routes:
    - match: {prefix: "/h/header"}
      route:
        cluster: hashed
        hash_policy:
        - header: {header_name: x-user, regex_rewrite: {pattern: {regex: "^(\\w+)-.*"}, substitution: "\\1"}}
    - match: {prefix: "/h/cookie"}
      route:
        cluster: hashed
        hash_policy: [{cookie: {name: session, ttl: 60s, path: /}}]
    - match: {prefix: "/h/generated"}
      route:
        cluster: hashed_one
        hash_policy:
        - cookie:
            name: session
            ttl: 60s
            path: /h
            attributes: [{name: SameSite, value: Strict}, {name: Secure}]
    - match: {prefix: "/h/ip"}
      route:
        cluster: hashed
        hash_policy: [{connection_properties: {source_ip: true}}]
    - match: {prefix: "/h/weighted"}
      route:
        weighted_clusters:
          use_hash_policy: true
          clusters: [{name: backend, weight: 1}, {name: hashed, weight: 1}, {name: hashed_one, weight: 1}]
        hash_policy: [{header: {header_name: x-user}}]
    - match: {prefix: "/h/query"}
      route:
        cluster: hashed
        hash_policy: [{query_parameter: {name: user}}]
    - match: {prefix: "/h/filter-state"}
      route:
        cluster: hashed
        hash_policy:
        - {filter_state: {key: recorder.fs}, terminal: true}
        - filter_state: {key: envoy.hashable_string}
    - match: {prefix: "/h/mixed"}
      route:
        cluster: hashed
        hash_policy:
        - {header: {header_name: x-missing}, terminal: true}
        - {header: {header_name: x-a}, terminal: true}
        - header: {header_name: x-b}
    - match: {prefix: "/h/chained"}
      route:
        cluster: hashed
        hash_policy:
        - header: {header_name: x-a}
        - query_parameter: {name: user}
    - match: {prefix: "/h/auto-static"}
      route: {cluster: backend, auto_host_rewrite: true}
    - match: {prefix: "/h/auto"}
      route:
        cluster: hashed
        auto_host_rewrite: true
        append_x_forwarded_host: true
        hash_policy: [{header: {header_name: x-user}}]
  - name: subsets
    domains: ["subsets.example.com"]
    routes:
    - match: {prefix: "/s/v1"}
      route:
        cluster: subsets
        metadata_match: {filter_metadata: {envoy.lb: {version: v1}}}
    - match: {prefix: "/s/v2"}
      route:
        cluster: subsets
        metadata_match: {filter_metadata: {envoy.lb: {version: v2}}}
    - match: {prefix: "/s/v3"}
      route:
        cluster: subsets
        metadata_match: {filter_metadata: {envoy.lb: {version: v3}}}
    - match: {prefix: "/s/request"}
      route: {cluster: subsets}
    - match: {prefix: "/s/other-filter"}
      route:
        cluster: subsets
        metadata_match: {filter_metadata: {other: {version: v1}}}
    - match: {prefix: "/s/weighted"}
      route:
        metadata_match: {filter_metadata: {envoy.lb: {version: v1}}}
        weighted_clusters:
          clusters:
          - name: subsets
            weight: 1
            metadata_match: {filter_metadata: {envoy.lb: {version: v2}}}
    - match: {prefix: "/s/high"}
      route: {cluster: guarded, priority: HIGH}
    - match: {prefix: "/s/default"}
      route: {cluster: guarded}
  - name: metadata
    domains: ["metadata.example.com"]
    include_request_attempt_count: true
    routes:
    - name: filter-state-steered
      match:
        prefix: "/"
        filter_state: [{key: recorder.fs, string_match: {exact: steer}}]
      route: {cluster: backend}
    - name: steered
      match:
        prefix: "/"
        dynamic_metadata:
        - filter: recorder
          path: [{key: tag}]
          value: {string_match: {exact: steer}}
      metadata: {filter_metadata: {route: {k: steered}}}
      route: {cluster: backend}
    - name: untagged
      match:
        prefix: "/untagged"
        dynamic_metadata:
        - {filter: recorder, path: [{key: tag}], value: {present_match: true}, invert: true}
      route: {cluster: backend}
    - name: overridden
      match: {prefix: "/o/"}
      metadata: {filter_metadata: {route: {k: overridden, n: 1}, other: {}}}
      route:
        cluster: pair
        hash_policy: [{header: {header_name: x-user}}]
    - name: overridden-retried
      match: {prefix: "/or/"}
      route:
        cluster: pair
        hash_policy: [{header: {header_name: x-user}}]
        retry_policy: {retry_on: connect-failure, num_retries: 1}
    - name: plain
      match: {prefix: "/"}
      metadata: {filter_metadata: {route: {k: plain}}}
      route: {cluster: backend}
  - name: buffers
    domains: ["buffers.example.com"]
    typed_per_filter_config:
      buffer: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    routes:
    - match: {prefix: "/b/route-limit"}
      route: {cluster: backend}
      typed_per_filter_config:
        buffer:
          "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute
          buffer: {max_request_bytes: 4}
    - match: {prefix: "/b/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        buffer:
          "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute
          disabled: true
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: cors
    domains: ["cors.example.com"]
    typed_per_filter_config:
      cors:
        "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy
        allow_origin_string_match: [{exact: "https://a.example"}, {prefix: "https://p."}]
        allow_methods: "GET, POST"
        allow_headers: x-a
        expose_headers: x-e
        max_age: "60"
        allow_credentials: true
    routes:
    - match: {prefix: "/c/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        cors:
          "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy
          allow_methods: "*"
          allow_headers: "*"
          allow_private_network_access: true
    - match: {prefix: "/c/strict"}
      route: {cluster: backend}
      typed_per_filter_config:
        cors:
          "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy
          forward_not_matching_preflights: false
    - match: {prefix: "/c/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        cors:
          "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy
          filter_enabled: {default_value: {numerator: 0}}
    - match: {prefix: "/c/shadow"}
      route: {cluster: backend}
      typed_per_filter_config:
        cors:
          "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy
          filter_enabled: {default_value: {numerator: 0}}
          shadow_enabled: {default_value: {numerator: 100}}
    - match: {prefix: "/c/direct"}
      direct_response: {status: 200}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: ratelimit
    domains: ["ratelimit.example.com"]
    routes:
    - match: {prefix: "/rl/filter"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/rl/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_route
          token_bucket: {max_tokens: 1, fill_interval: 3600s}
          filter_enabled: {runtime_key: rl.enabled, default_value: {numerator: 100}}
          filter_enforced: {runtime_key: rl.enforced, default_value: {numerator: 100}}
          status: {code: ServiceUnavailable}
          enable_retry_after_header: true
          response_headers_to_add:
          - header: {key: x-rl-route, value: "%REQ(x-in)%"}
            append_action: OVERWRITE_IF_EXISTS_OR_ADD
    - match: {prefix: "/rl/not_enforced"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_not_enforced
          token_bucket: {max_tokens: 0, fill_interval: 1s}
          filter_enabled: {default_value: {numerator: 100}}
          request_headers_to_add_when_not_enforced:
          - header: {key: x-would-limit, value: "%REQ(:path)%"}
          enable_x_ratelimit_headers: DRAFT_VERSION_03
    - match: {prefix: "/rl/grpc"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_grpc
          token_bucket: {max_tokens: 0, fill_interval: 1s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          rate_limited_as_resource_exhausted: true
    - match: {prefix: "/rl/disabled"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_disabled
          token_bucket: {max_tokens: 0, fill_interval: 1s}
    - match: {prefix: "/rl/descriptors"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_descriptors
          token_bucket: {max_tokens: 3, fill_interval: 3600s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          enable_x_ratelimit_headers: DRAFT_VERSION_03
          max_dynamic_descriptors: 1
          always_consume_default_token_bucket: false
          rate_limits:
          - actions:
            - request_headers: {header_name: x-user, descriptor_key: user}
          descriptors:
          - entries: [{key: user, value: a}]
            token_bucket: {max_tokens: 1, fill_interval: 3600s}
          - entries: [{key: user, value: ""}]
            token_bucket: {max_tokens: 1, fill_interval: 3600s}
    - match: {prefix: "/rl/actions"}
      route: {cluster: backend}
      metadata:
        filter_metadata:
          compat.rl: {tier: gold}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_actions
          token_bucket: {max_tokens: 3, fill_interval: 3600s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          enable_x_ratelimit_headers: DRAFT_VERSION_03
          rate_limits:
          - actions:
            - source_cluster: {}
            - destination_cluster: {}
            - remote_address: {}
            - masked_remote_address: {v4_prefix_mask_len: 8}
            - generic_key: {descriptor_value: gk}
            - header_value_match: {descriptor_value: matched, headers: [{name: x-all, present_match: true}]}
            - query_parameters: {query_parameter_name: q, descriptor_key: q}
            - query_parameter_value_match:
                descriptor_value: qm
                query_parameters: [{name: q, string_match: {exact: "a b"}}]
            - metadata:
                descriptor_key: meta
                metadata_key: {key: compat.rl, path: [{key: tier}]}
                source: ROUTE_ENTRY
            - remote_address_match:
                descriptor_value: local
                address_matcher: {ranges: [{address_prefix: 127.0.0.0, prefix_len: 8}]}
            x_ratelimit_option: "OFF"
          descriptors:
          - entries:
            - {key: source_cluster, value: compat-cluster}
            - {key: destination_cluster, value: backend}
            - {key: remote_address, value: 127.0.0.1}
            - {key: masked_remote_address, value: 127.0.0.0/8}
            - {key: generic_key, value: gk}
            - {key: header_match, value: matched}
            - {key: q, value: "a b"}
            - {key: query_match, value: qm}
            - {key: meta, value: gold}
            - {key: remote_address_match, value: local}
            token_bucket: {max_tokens: 1, fill_interval: 3600s}
    - match: {prefix: "/rl/shadow"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_shadow
          token_bucket: {max_tokens: 3, fill_interval: 3600s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          enable_x_ratelimit_headers: DRAFT_VERSION_03
          rate_limits:
          - actions:
            - request_headers: {header_name: x-user, descriptor_key: user}
          descriptors:
          - entries: [{key: user, value: a}]
            token_bucket: {max_tokens: 0, fill_interval: 3600s}
            shadow_mode: true
    - match: {prefix: "/rl/stream_done"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_stream_done
          token_bucket: {max_tokens: 3, fill_interval: 3600s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          enable_x_ratelimit_headers: DRAFT_VERSION_03
          rate_limits:
          - actions:
            - request_headers: {header_name: x-user, descriptor_key: user}
            hits_addend: {number: 0}
          - actions:
            - request_headers: {header_name: x-user, descriptor_key: user}
            apply_on_stream_done: true
            hits_addend: {format: "%REQ(x-cost)%"}
          - actions:
            - request_headers: {header_name: x-refund, descriptor_key: user}
            hits_addend: {number: 2, is_negative_hits: true}
          descriptors:
          - entries: [{key: user, value: a}]
            token_bucket: {max_tokens: 4, fill_interval: 3600s}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: ratelimit_all
    domains: ["ratelimit-all.example.com"]
    typed_per_filter_config:
      rl_all:
        "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
        stat_prefix: compat_rl_all_vhost
        token_bucket: {max_tokens: 3, fill_interval: 3600s}
        filter_enabled: {default_value: {numerator: 100}}
        filter_enforced: {default_value: {numerator: 100}}
    routes:
    - match: {prefix: "/"}
      route: {cluster: backend}
      typed_per_filter_config:
        rl_all:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rl_all_route
          token_bucket: {max_tokens: 5, fill_interval: 3600s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          rate_limits_override_option: ALL_LEVELS
          enable_x_ratelimit_headers: DRAFT_VERSION_03
  - name: ratelimit_route
    domains: ["ratelimit-route.example.com"]
    routes:
    - match: {prefix: "/rlr/option"}
      route: {cluster: backend}
      typed_per_filter_config:
        local_ratelimit:
          "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
          stat_prefix: compat_rlr_option
          token_bucket: {max_tokens: 2, fill_interval: 3600s}
          filter_enabled: {default_value: {numerator: 100}}
          filter_enforced: {default_value: {numerator: 100}}
          always_consume_default_token_bucket: false
          rate_limits:
          - actions:
            - request_headers: {header_name: x-user, descriptor_key: user}
            x_ratelimit_option: DRAFT_VERSION_03
          descriptors:
          - entries: [{key: user, value: a}]
            token_bucket: {max_tokens: 1, fill_interval: 3600s}
          - entries: [{key: tier, value: gold}]
            token_bucket: {max_tokens: 1, fill_interval: 3600s}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: rbac
    domains: ["rbac.example.com"]
    routes:
    - match: {prefix: "/rbac/filter"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/rbac/route"}
      route: {cluster: backend}
      metadata:
        filter_metadata:
          compat.rbac: {tier: gold}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            rules_stat_prefix: route.
            rules:
              action: DENY
              policies:
                "deny gold":
                  permissions:
                  - sourced_metadata:
                      metadata_source: ROUTE
                      metadata_matcher:
                        filter: compat.rbac
                        path: [{key: tier}]
                        value: {string_match: {exact: gold}}
                  principals:
                  - header: {name: x-tier, present_match: true}
                deny-path:
                  permissions:
                  - and_rules:
                      rules:
                      - url_path: {path: {exact: /rbac/route/blocked}}
                      - not_rule: {destination_port: 1}
                  principals: [{any: true}]
            shadow_rules:
              action: ALLOW
              policies:
                none:
                  permissions: [{header: {name: x-shadow, present_match: true}}]
                  principals: [{authenticated: {}}]
    - match: {prefix: "/rbac/template"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            rules:
              action: ALLOW
              policies:
                by-template:
                  permissions:
                  - uri_template:
                      name: envoy.path.match.uri_template.uri_template_matcher
                      typed_config:
                        "@type": type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig
                        path_template: "/rbac/template/{id}/items/*"
                  principals: [{any: true}]
    - match: {prefix: "/rbac/log"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            rules:
              action: LOG
              policies:
                log-post:
                  permissions: [{header: {name: ":method", string_match: {exact: POST}}}]
                  principals: [{any: true}]
    - match: {prefix: "/rbac/m/list"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            rules_stat_prefix: tree.
            matcher:
              matcher_list:
                matchers:
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: ":method"}}, value_match: {exact: "GET"}}}, {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, value_match: {exact: "alice"}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "allow alice", action: ALLOW}}}
                - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, value_match: {exact: "bob"}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "deny bob", action: DENY}}}
                - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, value_match: {exact: "carol"}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "log-carol", action: LOG}}}
                - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, value_match: {exact: "dave"}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "dave", action: ALLOW}}}
                - predicate: {or_matcher: {predicate: [{single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_ip, cidr_ranges: [{address_prefix: "10.0.0.0", prefix_len: 8}]}}}}, {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-client"}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_ip, cidr_ranges: [{address_prefix: "192.0.2.0", prefix_len: 24}]}}}}, {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-client"}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_ip, cidr_ranges: [{address_prefix: "2001:db8::", prefix_len: 32}]}}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "by-ip", action: ALLOW}}}
              on_no_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "default", action: DENY}}}
    - match: {prefix: "/rbac/m/net"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            matcher:
              matcher_list:
                matchers:
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-net"}}, value_match: {exact: "1"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_ip, cidr_ranges: [{address_prefix: "127.0.0.0", prefix_len: 8}]}}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DirectSourceIPInput}}, value_match: {exact: "127.0.0.1"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationIPInput}}, value_match: {exact: "127.0.0.1"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourcePortInput}}, value_match: {safe_regex: {google_re2: {}, regex: "^[0-9]+$"}}}}, {not_matcher: {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput}}, value_match: {exact: "1"}}}}, {not_matcher: {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.ServerNameInput}}, value_match: {safe_regex: {google_re2: {}, regex: ".+"}}}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "net", action: ALLOW}}}
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-net"}}, value_match: {exact: "2"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}, value_match: {exact: "10.1.2.3"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourcePortInput}}, value_match: {exact: "0"}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "forwarded", action: ALLOW}}}
    - match: {prefix: "/rbac/m/tls"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            matcher:
              matcher_list:
                matchers:
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-tls"}}, value_match: {exact: "uri"}}}, {single_predicate: {input: {name: c, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.ssl.v3.UriSanInput}}, value_match: {exact: "spiffe://example.com/client"}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "uri", action: ALLOW}}}
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-tls"}}, value_match: {exact: "dns"}}}, {single_predicate: {input: {name: c, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.ssl.v3.DnsSanInput}}, value_match: {exact: "client.example.com,alt.example.com"}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "dns", action: ALLOW}}}
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-tls"}}, value_match: {exact: "subject"}}}, {single_predicate: {input: {name: c, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.ssl.v3.SubjectInput}}, value_match: {exact: "CN=client,O=hcmv2 compat"}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "subject", action: ALLOW}}}
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-tls"}}, value_match: {exact: "not-uri"}}}, {not_matcher: {single_predicate: {input: {name: c, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.ssl.v3.UriSanInput}}, value_match: {exact: "spiffe://other"}}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "not-uri", action: ALLOW}}}
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-tls"}}, value_match: {exact: "empty-subject"}}}, {single_predicate: {input: {name: c, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.ssl.v3.SubjectInput}}, value_match: {exact: ""}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "empty-subject", action: ALLOW}}}
              on_no_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "default", action: DENY}}}
    - match: {prefix: "/rbac/m/meta"}
      route: {cluster: backend}
      typed_per_filter_config:
        h2m_claims:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            matcher:
              matcher_list:
                matchers:
                - predicate: {or_matcher: {predicate: [{single_predicate: {input: {name: d, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput, filter: compat.claims, path: [{key: jwt}, {key: scope}]}}, custom_match: {name: m, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.metadata.v3.Metadata, value: {list_match: {one_of: {string_match: {exact: read}}}}}}}}, {single_predicate: {input: {name: d, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput, filter: compat.claims, path: [{key: jwt}, {key: scp}]}}, custom_match: {name: m, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.metadata.v3.Metadata, value: {list_match: {one_of: {string_match: {exact: read}}}}}}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "scope-read", action: ALLOW}}}
                - predicate: {single_predicate: {input: {name: d, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput, filter: compat.claims, path: [{key: jwt}, {key: nested}, {key: role}]}}, custom_match: {name: m, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.metadata.v3.Metadata, value: {string_match: {exact: admin}}}}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "admin", action: ALLOW}}}
                - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-inv"}}, value_match: {exact: "1"}}}, {single_predicate: {input: {name: d, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput, filter: compat.claims, path: [{key: jwt}, {key: sub}]}}, custom_match: {name: m, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.metadata.v3.Metadata, value: {present_match: true}, invert: true}}}}]}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "inverted", action: ALLOW}}}
                - predicate: {single_predicate: {input: {name: d, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput, filter: compat.claims, path: [{key: jwt}, {key: sub}]}}, value_match: {exact: "alice"}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "string-of-metadata", action: ALLOW}}}
                - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, custom_match: {name: m, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.metadata.v3.Metadata, value: {present_match: true}}}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "metadata-of-string", action: ALLOW}}}
                - predicate: {single_predicate: {input: {name: d, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DynamicMetadataInput, filter: compat.claims, path: [{key: jwt}, {key: sub}]}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_ip, cidr_ranges: [{address_prefix: "0.0.0.0", prefix_len: 0}]}}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "ip-of-metadata", action: ALLOW}}}
              on_no_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "default", action: DENY}}}
    - match: {prefix: "/rbac/m/shadow"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            shadow_rules_stat_prefix: sh.
            rules:
              action: DENY
              policies:
                deny-eve:
                  permissions: [{any: true}]
                  principals: [{header: {name: x-user, string_match: {exact: eve}}}]
            shadow_matcher:
              matcher_list:
                matchers:
                - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, value_match: {exact: "bob"}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "shadow-deny", action: DENY}}}
                - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}, value_match: {exact: "carol"}}}
                  on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "shadow-log", action: LOG}}}
              on_no_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "shadow-default", action: ALLOW}}}
    - match: {prefix: "/rbac/m/both"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            rules: {action: ALLOW}
            matcher:
              on_no_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "open", action: ALLOW}}}
    - match: {prefix: "/rbac/m/empty"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            matcher: {}
    - match: {prefix: "/rbac/m/tree"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
          rbac:
            matcher:
              matcher_tree:
                input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}
                exact_match_map:
                  map:
                    alice: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "tree-alice", action: ALLOW}}}
                    bob:
                      matcher:
                        matcher_list:
                          matchers:
                          - predicate: {single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: ":method"}}, value_match: {exact: "POST"}}}
                            on_match: {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "bob-post", action: ALLOW}}}
              on_no_match:
                matcher:
                  matcher_tree:
                    input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: ":path"}}
                    prefix_match_map:
                      map:
                        "/rbac/m/tree/open": {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "open", action: ALLOW}}}
                        "/rbac/m/tree/open/not": {action: {name: a, typed_config: {"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "closed", action: DENY}}}
    - match: {prefix: "/rbac/m/filter"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac_tree:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/rbac/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute
    - match: {prefix: "/rbac/direct"}
      direct_response: {status: 200}
      typed_per_filter_config:
        rbac:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: basic_auth
    domains: ["ba.example.com"]
    routes:
    - match: {prefix: "/ba/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        ba:
          "@type": type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute
          users: {inline_string: "carol:{SHA}GpHWL3ymc5liWkNopqtdSjuqYHM="}
          realm: route
    - match: {prefix: "/ba/nobody"}
      route: {cluster: backend}
      typed_per_filter_config:
        ba:
          "@type": type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute
          users: {inline_string: ""}
    - match: {prefix: "/ba/realm/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        ba_realm:
          "@type": type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute
          users: {inline_string: "carol:{SHA}GpHWL3ymc5liWkNopqtdSjuqYHM="}
    - match: {prefix: "/ba/realm"}
      route: {cluster: backend}
      typed_per_filter_config:
        ba_realm:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ba/direct"}
      direct_response: {status: 200, body: {inline_string: direct}}
      typed_per_filter_config:
        ba:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ba/"}
      route: {cluster: backend, prefix_rewrite: "/rewritten/"}
      typed_per_filter_config:
        ba:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: api_key_auth
    domains: ["ak.example.com"]
    routes:
    - match: {prefix: "/ak/clients"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak:
          "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute
          allowed_clients: [bob, carol]
    - match: {prefix: "/ak/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak:
          "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute
          credentials: [{key: key-c, client: carol}]
          key_sources: [{query: k}]
          forwarding: {header: X-Who}
    - match: {prefix: "/ak/hide"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak:
          "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute
          forwarding: {hide_credentials: true}
    - match: {prefix: "/ak/plain"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak_plain:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ak/empty/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak_empty:
          "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute
          credentials: [{key: key-c, client: carol}]
          key_sources: [{query: k}]
    - match: {prefix: "/ak/empty/sources"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak_empty:
          "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute
          key_sources: [{query: k}]
    - match: {prefix: "/ak/empty"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak_empty:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ak/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ak:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: stateful_session
    domains: ["ss.example.com"]
    routes:
    - match: {prefix: "/ss/two/cookie"}
      route: {cluster: sticky}
      typed_per_filter_config:
        ss_cookie:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/two/timed"}
      route: {cluster: sticky}
      typed_per_filter_config:
        ss_timed:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/two/header"}
      route: {cluster: sticky}
      typed_per_filter_config:
        ss_header:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/two/strict"}
      route: {cluster: sticky}
      typed_per_filter_config:
        ss_strict:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/two/envelope/"}
      route: {cluster: sticky, prefix_rewrite: "/"}
      typed_per_filter_config:
        ss_envelope:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/cookie/repeated"}
      route: {cluster: backend, prefix_rewrite: "/repeated"}
      typed_per_filter_config:
        ss_cookie:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/cookie"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_cookie:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/header"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_header:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/strict"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_strict:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/envelope/"}
      route: {cluster: backend, prefix_rewrite: "/"}
      typed_per_filter_config:
        ss_envelope:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/none"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_none:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ss/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_header:
          "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSessionPerRoute
          disabled: true
    - match: {prefix: "/ss/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_header:
          "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSessionPerRoute
          stateful_session:
            stat_prefix: compat_ss_route
            strict: true
            session_state:
              name: envoy.http.stateful_session.header
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.http.stateful_session.header.v3.HeaderBasedSessionState
                name: x-route
    - match: {prefix: "/ss/direct"}
      direct_response: {status: 200, body: {inline_string: direct}}
      typed_per_filter_config:
        ss_strict:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ssx"}
      route: {cluster: backend}
      typed_per_filter_config:
        ss_cookie:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: rl_per_connection
    domains: ["ratelimit-connection.example.com"]
    typed_per_filter_config:
      rl_conn:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config: {}
    routes:
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: typed_struct
    domains: ["typed-struct.example.com"]
    typed_per_filter_config:
      ts_mutation:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config:
          "@type": type.googleapis.com/udpa.type.v1.TypedStruct
          type_url: type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
          value:
            mutations:
              response_mutations:
              - append: {header: {key: x-ts-vhost, value: "%RESP(:status)%"}}
    routes:
    - match: {prefix: "/direct"}
      route: {cluster: backend}
      typed_per_filter_config:
        ts_mutation:
          "@type": type.googleapis.com/xds.type.v3.TypedStruct
          type_url: type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
          value:
            mutations:
              request_mutations:
              - append: {header: {key: x-ts-route, value: route}}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: transcoder
    domains: ["transcoder.example.com"]
    typed_per_filter_config:
      transcoder:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config: {}
    routes:
    - match: {prefix: "/hcmv2.test.Library/"}
      route: {cluster: h2}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: transcoder_opts
    domains: ["transcoder-opts.example.com"]
    typed_per_filter_config:
      transcoder:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_json_transcoder.v3.GrpcJsonTranscoder
          proto_descriptor: TRANSCODER_DESCRIPTOR
          services: [hcmv2.test.Library]
          print_options:
            add_whitespace: true
            always_print_primitive_fields: true
            always_print_enums_as_ints: true
            preserve_proto_field_names: true
            stream_newline_delimited: true
          match_incoming_request_route: true
          ignored_query_parameters: [api_key]
          auto_mapping: true
          convert_grpc_status: true
          url_unescape_spec: ALL_CHARACTERS
          query_param_unescape_plus: true
          match_unregistered_custom_verb: true
          request_validation_options:
            reject_unknown_method: true
            reject_unknown_query_parameters: true
            reject_binding_body_field_collisions: true
          case_insensitive_enum_parsing: true
          max_request_body_size: 64
          max_response_body_size: 64
    routes:
    - match: {prefix: "/"}
      route: {cluster: h2}
  - name: transcoder_sse
    domains: ["transcoder-sse.example.com"]
    typed_per_filter_config:
      transcoder:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_json_transcoder.v3.GrpcJsonTranscoder
          proto_descriptor: TRANSCODER_DESCRIPTOR
          services: [hcmv2.test.Library]
          print_options: {stream_sse_style_delimited: true}
          capture_unknown_query_parameters: true
          ignore_unknown_query_parameters: true
    routes:
    - match: {prefix: "/hcmv2.test.Library/"}
      route: {cluster: h2}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: transcoder_off
    domains: ["transcoder-off.example.com"]
    typed_per_filter_config:
      transcoder:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_json_transcoder.v3.GrpcJsonTranscoder
          proto_descriptor: TRANSCODER_DESCRIPTOR
          ignore_unknown_query_parameters: true
    routes:
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: grpc_web
    domains: ["grpc-web.example.com"]
    typed_per_filter_config:
      grpc_web:
        "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
        config: {}
    routes:
    - match: {prefix: "/h2/"}
      route: {cluster: h2, prefix_rewrite: "/"}
    - match: {prefix: "/direct"}
      direct_response: {status: 418, body: {inline_string: "teapot ~%"}}
    - match: {prefix: "/fault/grpc"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {grpc_status: 14, percentage: {numerator: 100}}
    - match: {prefix: "/fault"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {http_status: 503, percentage: {numerator: 100}, response_body: "injected ~"}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: grpc_stats
    domains: ["grpc-stats.example.com"]
    routes:
    - match: {safe_regex: {regex: "/all[^/]*/.*"}}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^/[^/]*/"}, substitution: "/"}
      typed_per_filter_config:
        gs_all: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    - match: {safe_regex: {regex: "/web[^/]*/.*"}}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^/[^/]*/"}, substitution: "/"}
      typed_per_filter_config:
        grpc_web: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
        gs_all: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    - match: {prefix: "/list.S/"}
      route: {cluster: h2, prefix_rewrite: "/"}
      typed_per_filter_config:
        gs_list: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    - match: {prefix: "/none.S/"}
      route: {cluster: h2, prefix_rewrite: "/"}
      typed_per_filter_config:
        gs_none: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    - match: {prefix: "/direct.S/"}
      direct_response: {status: 200, body: {inline_string: "direct"}}
      typed_per_filter_config:
        gs_all: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    - match: {prefix: "/missing.S/"}
      route: {cluster: nonexistent}
      typed_per_filter_config:
        gs_all: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
  - name: fault
    domains: ["fault.example.com"]
    routes:
    - match: {prefix: "/fault/filter"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/fault/abort"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort:
            http_status: 503
            percentage: {numerator: 100}
            response_body: injected
            response_headers_to_add:
            - header: {key: x-fault, value: route}
          filter_metadata: {level: route}
    - match: {prefix: "/fault/grpc"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {grpc_status: 14, percentage: {numerator: 100}}
    - match: {prefix: "/fault/dry_run"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {http_status: 500, percentage: {numerator: 100}, dry_run: true}
    - match: {prefix: "/fault/slow_abort"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          delay: {fixed_delay: 0.02s, percentage: {numerator: 100}}
          abort: {http_status: 418, percentage: {numerator: 100}}
    - match: {prefix: "/fault/slow"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          delay: {fixed_delay: 0.01s, percentage: {numerator: 100}}
    - match: {prefix: "/fault/matchers"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {http_status: 502, percentage: {numerator: 100}}
          upstream_cluster: backend
          downstream_nodes: [n1]
          headers: [{name: x-match, present_match: true}]
    - match: {prefix: "/fault/other_cluster"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {http_status: 502, percentage: {numerator: 100}}
          upstream_cluster: elsewhere
    - match: {prefix: "/fault/overflow"}
      route: {cluster: backend}
      typed_per_filter_config:
        fault:
          "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
          abort: {http_status: 503, percentage: {numerator: 100}}
          max_active_faults: 0
  - name: ext_authz
    domains: ["ext-authz.example.com"]
    routes:
    - match: {prefix: "/ea/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          disabled: true
    - match: {prefix: "/ea/body"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings: {with_request_body: {max_request_bytes: 100}}
    - match: {prefix: "/ea/nobody"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings: {disable_request_body_buffering: true}
    - match: {prefix: "/ea/other"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings:
            http_service:
              server_uri: {uri: "http://authz", cluster: backend, timeout: 0.5s}
              path_override: /authz/deny
    - match: {prefix: "/ea/nohost"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings:
            http_service:
              server_uri: {uri: "http://authz", cluster: empty, timeout: 0.5s}
    - match: {prefix: "/ea/nospan"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings: {emit_client_span: false}
    - match: {prefix: "/ea/fm"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_fm:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ea/shadow"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_shadow:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ea/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ext_authz:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/eg/raw"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_grpc_raw:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/eg/ctx"}
      route: {cluster: backend}
      metadata: {filter_metadata: {ns: {k: v}, other: {k: o}}}
      typed_per_filter_config:
        ea_grpc:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings: {context_extensions: {route: r, both: route}}
    - match: {prefix: "/eg/nohost"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_grpc:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings:
            grpc_service: {envoy_grpc: {cluster_name: empty}, timeout: 0.5s}
    - match: {prefix: "/eg/nospan"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_grpc:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings: {emit_client_span: false}
    - match: {prefix: "/eg/other"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_grpc:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
          check_settings:
            grpc_service: {envoy_grpc: {cluster_name: h2, authority: other}, timeout: 0.5s}
    - match: {prefix: "/eg/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ea_grpc:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
  - name: rls
    domains: ["rls.example.com"]
    typed_per_filter_config:
      rls:
        "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
        rate_limits:
        - actions: [{generic_key: {descriptor_value: vhost}}]
    routes:
    - match: {prefix: "/gr/filter"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          disabled: true
        rls_filter:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/gr/fast"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          disabled: true
        rls_fast:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          rate_limits:
          - actions: [{request_headers: {header_name: ":path", descriptor_key: path}}]
    - match: {prefix: "/gr/vh/"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          rate_limits_override_option: ALL_LEVELS
          rate_limits:
          - actions: [{request_headers: {header_name: ":path", descriptor_key: path}}]
    - match: {prefix: "/gr/ignore"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          domain: ignored
    - match: {prefix: "/gr/vhost"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/gr/ext"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          rate_limits:
          - actions:
            - {generic_key: {descriptor_value: "0"}}
            - extension: {name: e, typed_config: {"@type": type.googleapis.com/envoy.extensions.rate_limit_descriptors.expr.v3.Descriptor, descriptor_key: call, text: "request.method + ' ' + request.path"}}
          - actions:
            - {generic_key: {descriptor_value: "1"}}
            - extension: {name: e, typed_config: {"@type": type.googleapis.com/envoy.extensions.rate_limit_descriptors.expr.v3.Descriptor, descriptor_key: size, text: "size(request.headers)"}}
          - actions:
            - {generic_key: {descriptor_value: "2"}}
            - extension: {name: e, typed_config: {"@type": type.googleapis.com/envoy.extensions.rate_limit_descriptors.expr.v3.Descriptor, descriptor_key: missing, skip_if_error: true, text: "request.headers['x-none']"}}
          - actions:
            - {generic_key: {descriptor_value: "3"}}
            - extension: {name: user, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-user}}
          - actions:
            - {generic_key: {descriptor_value: "4"}}
            - extension: {name: source, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}
          - actions:
            - {generic_key: {descriptor_value: "5"}}
            - extension: {name: e, typed_config: {"@type": type.googleapis.com/envoy.extensions.rate_limit_descriptors.expr.v3.Descriptor, descriptor_key: dropped, text: "request.headers['x-none']"}}
          - actions:
            - {generic_key: {descriptor_value: "6"}}
            - extension: {name: empty, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-empty}}
          - actions:
            - {generic_key: {descriptor_value: "7"}}
            - extension: {name: e, typed_config: {"@type": type.googleapis.com/envoy.extensions.rate_limit_descriptors.expr.v3.Descriptor, descriptor_key: bytes, text: "b'\\x01z'"}}
          - actions:
            - {generic_key: {descriptor_value: "8"}}
            - extension: {name: e, typed_config: {"@type": type.googleapis.com/envoy.extensions.rate_limit_descriptors.expr.v3.Descriptor, descriptor_key: dbl, text: "2.5 * 2.0"}}
    - match: {prefix: "/gr/done"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          rate_limits:
          - actions:
            - {request_headers: {header_name: ":path", descriptor_key: path}}
            - {generic_key: {descriptor_value: request}}
          - actions:
            - {request_headers: {header_name: ":path", descriptor_key: path}}
            - {generic_key: {descriptor_value: stream-done}}
            apply_on_stream_done: true
            hits_addend: {format: "%RESP(:status)%"}
          - actions:
            - {request_headers: {header_name: "x-cost-key", descriptor_key: cost}}
            apply_on_stream_done: true
            hits_addend: {format: "%REQ(x-cost)%"}
    - match: {prefix: "/gr/per-route/"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          domain: per-route
          rate_limits:
          - actions:
            - {request_headers: {header_name: ":path", descriptor_key: path}}
            - {generic_key: {descriptor_value: per-route}}
    - match: {prefix: "/gr/"}
      route: {cluster: backend}
      typed_per_filter_config:
        rls:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute
          rate_limits:
          - actions:
            - {request_headers: {header_name: ":path", descriptor_key: path}}
            - {generic_key: {descriptor_value: route}}
  - name: h2m
    domains: ["h2m.example.com"]
    routes:
    - match: {prefix: "/h2m/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        h2m:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config:
            "@type": type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config
            response_rules:
            - header: x-backend
              remove: true
              on_header_present: {key: route}
    - match: {prefix: "/h2m/"}
      route: {cluster: backend}
      typed_per_filter_config:
        h2m:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
  - name: ep
    domains: ["ep.example.com"]
    routes:
    - match: {prefix: "/ep/cleared"}
      route: {cluster: backend}
      response_headers_to_add: [{header: {key: x-route, value: cleared}}]
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/open/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep_open:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/trailers/"}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^.*$"}, substitution: "/trailers"}
      typed_per_filter_config:
        ep_trailers:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/t/"}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^.*$"}, substitution: "/trailers"}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/route/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
          overrides:
            processing_mode: {response_header_mode: SKIP}
            grpc_service: {envoy_grpc: {cluster_name: h2, authority: route.example}}
            grpc_initial_metadata: [{key: x-route-md, value: r}]
    - match: {prefix: "/ep/nohost/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
          overrides:
            grpc_service: {envoy_grpc: {cluster_name: empty}}
    - match: {prefix: "/ep/nospan/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
          overrides: {emit_client_span: false}
    - match: {prefix: "/ep/badmd/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
          overrides:
            grpc_initial_metadata: [{key: host, value: x}]
    - match: {prefix: "/ep/body/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep_body:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/bt/"}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^.*$"}, substitution: "/trailers"}
      typed_per_filter_config:
        ep_body:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/skip/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep_skip:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/stream/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep_stream:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/st/"}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^.*$"}, substitution: "/trailers"}
      typed_per_filter_config:
        ep_stream:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/duplex/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep_duplex:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/duplex-t/"}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^.*$"}, substitution: "/trailers"}
      typed_per_filter_config:
        ep_duplex:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/partial/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep_partial:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/partial-t/"}
      route:
        cluster: h2
        regex_rewrite: {pattern: {regex: "^.*$"}, substitution: "/trailers"}
      typed_per_filter_config:
        ep_partial:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/ok"}
      route: {cluster: backend}
      typed_per_filter_config:
        hc:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/hdr"}
      route: {cluster: backend}
      typed_per_filter_config:
        hc_hdr:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/clusters"}
      route: {cluster: backend}
      typed_per_filter_config:
        hc_clusters:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/missing"}
      route: {cluster: backend}
      typed_per_filter_config:
        hc_missing:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/pass"}
      route: {cluster: backend}
      typed_per_filter_config:
        hc_pass:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/cache"}
      route: {cluster: backend}
      typed_per_filter_config:
        hc_cache:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/hc/degraded"}
      route: {cluster: backend, prefix_rewrite: "/degraded"}
      typed_per_filter_config:
        hc_cache_degraded:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/csrf/on"}
      route: {cluster: backend}
      typed_per_filter_config:
        csrf:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/csrf/shadow"}
      route: {cluster: backend}
      typed_per_filter_config:
        csrf_shadow:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/csrf/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        csrf:
          "@type": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy
          filter_enabled: {default_value: {numerator: 100}}
          additional_origins: [{exact: route.example.com}]
    - match: {prefix: "/csrf/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        csrf:
          "@type": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy
          filter_enabled: {default_value: {numerator: 0}}
    - match: {prefix: "/jwt/route/off"}
      route: {cluster: backend}
      typed_per_filter_config:
        jwt:
          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
          disabled: true
    - match: {prefix: "/jwt/route/lenient"}
      route: {cluster: backend}
      typed_per_filter_config:
        jwt:
          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
          requirement_name: lenient
    - match: {prefix: "/jwt/route/wrong"}
      route: {cluster: backend}
      typed_per_filter_config:
        jwt:
          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
          requirement_name: nope
    - match: {prefix: "/jwt/"}
      route: {cluster: backend}
      typed_per_filter_config:
        jwt:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/jwt-strip/"}
      route: {cluster: backend}
      typed_per_filter_config:
        jwt_strip:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/jwt-remote/"}
      route: {cluster: backend}
      typed_per_filter_config:
        jwt_remote:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/off/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
          disabled: true
    - match: {prefix: "/ep/forward/"}
      route: {cluster: backend}
      typed_per_filter_config:
        h2m:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
        ep:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
    - match: {prefix: "/ep/"}
      route: {cluster: backend}
      typed_per_filter_config:
        ep:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          config: {}
  - name: mutations
    domains: ["mutations.example.com"]
    typed_per_filter_config:
      header_mutation:
        "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
        mutations:
          response_mutations:
          - append: {header: {key: x-level, value: vhost}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}
          - append: {header: {key: x-l, value: vhost}}
      hm_specific:
        "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
        mutations:
          response_mutations:
          - append: {header: {key: x-specific, value: vhost}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}
    routes:
    - match: {prefix: "/hm/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        header_mutation:
          "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
          mutations:
            request_mutations:
            - append: {header: {key: x-route-saw, value: "%REQ(x-filter)%|%REQ(:path)%"}}
            query_parameter_mutations:
            - append: {record: {key: route, value: "r"}, action: OVERWRITE_IF_EXISTS_OR_ADD}
            response_mutations:
            - append: {header: {key: x-level, value: route}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}
            - append: {header: {key: x-l, value: route}}
        hm_specific:
          "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
          mutations:
            response_mutations:
            - append: {header: {key: x-specific, value: route}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}
    - match: {prefix: "/hm/weighted"}
      route:
        weighted_clusters:
          clusters:
          - name: backend
            weight: 1
            typed_per_filter_config:
              header_mutation:
                "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute
                mutations:
                  response_mutations:
                  - append: {header: {key: x-l, value: cluster}}
    - match: {prefix: "/hm/h2/"}
      route: {cluster: h2, prefix_rewrite: "/"}
    - match: {prefix: "/hm/missing"}
      route: {cluster: missing}
    - match: {prefix: "/hm/direct"}
      direct_response: {status: 200, body: {inline_string: "direct"}}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: mirrors
    domains: ["mirrors.example.com", "mirrors.example.com:8080"]
    request_mirror_policies: [{cluster: backend}]
    routes:
    - match: {prefix: "/m/direct"}
      direct_response: {status: 200, body: {inline_string: "direct"}}
    - match: {prefix: "/m/none/"}
      route:
        cluster: backend
        request_mirror_policies:
        - {cluster: backend, runtime_fraction: {default_value: {numerator: 0}}}
    - match: {prefix: "/m/header/"}
      route:
        cluster: backend
        request_mirror_policies:
        - {cluster_header: x-mirror-to, disable_shadow_host_suffix_append: true}
    - match: {prefix: "/m/two/"}
      route:
        cluster: backend
        timeout: 0.5s
        request_mirror_policies:
        - cluster: backend
          host_rewrite_literal: rewritten.example.com
          request_headers_mutations:
          - append: {header: {key: x-mirrored, value: "%REQ(:path)%"}}
          - remove: x-drop
        - {cluster: dead}
    - match: {prefix: "/m/h2/"}
      route:
        cluster: backend
        request_mirror_policies: [{cluster: h2}]
    - match: {prefix: "/m/traced/"}
      route:
        cluster: backend
        request_mirror_policies: [{cluster: backend, trace_sampled: true}]
    - match: {prefix: "/m/untraced/"}
      route:
        cluster: backend
        request_mirror_policies: [{cluster: backend, trace_sampled: false}]
    - match: {prefix: "/"}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: mirrored}}]
  - name: formats
    domains: ["formats.example.com"]
    include_request_attempt_count: true
    request_headers_to_add:
    - header:
        key: x-f-vh
        value: "%ROUTE_NAME%|%UPSTREAM_CLUSTER%|%UPSTREAM_REQUEST_ATTEMPT_COUNT%|%RESPONSE_CODE%"
    response_headers_to_add:
    - header:
        key: x-f-resp
        value: "%RESPONSE_CODE%|%RESPONSE_CODE_DETAILS%|%ROUTE_NAME%|%UPSTREAM_CLUSTER%|\
          %UPSTREAM_REQUEST_ATTEMPT_COUNT%|%REQ(x-in)%|%RESP(x-backend)%"
    routes:
    - match: {prefix: "/f/body-text"}
      name: body-text
      direct_response:
        status: 201
        body: {inline_string: "text"}
        body_format:
          text_format_source:
            inline_string: "%LOCAL_REPLY_BODY%|%REQ(x-in)%|%RESPONSE_CODE%|%RESPONSE_CODE_DETAILS%|%ROUTE_NAME%"
          content_type: text/x-body
    - match: {prefix: "/f/body-json"}
      name: body-json
      direct_response:
        status: 503
        body: {inline_string: "json"}
        body_format:
          json_format: {body: "%LOCAL_REPLY_BODY%", in: "%REQ(x-in)%", code: "%RESPONSE_CODE%", route: "%ROUTE_NAME%"}
    - match: {prefix: "/f/body-empty"}
      name: body-empty
      direct_response:
        status: 200
        body_format: {text_format_source: {inline_string: "[%LOCAL_REPLY_BODY%]"}}
    - match: {prefix: "/f/body-bytes"}
      name: body-bytes
      direct_response:
        status: 200
        body: {inline_string: "in"}
        body_format: {text_format_source: {inline_bytes: "//5bJUxPQ0FMX1JFUExZX0JPRFklXQDDKCVSRVNQT05TRV9DT0RFJYlQTkc="}, content_type: image/png}
    - match: {prefix: "/f/rewrite"}
      name: rewrite
      route:
        cluster: backend
        path_rewrite: "/rewritten/%REQ(x-in)%/%ROUTE_NAME%"
        host_rewrite: "%REQ(x-in)%.example.com"
    - match: {prefix: "/f/host-missing"}
      name: host-missing
      route: {cluster: backend, host_rewrite: "h-%REQ(x-missing)%", path_rewrite: "%REQ(x-missing)%"}
    - match: {prefix: "/f/redirect"}
      name: redirect
      redirect: {host_redirect: to.example.com, path_rewrite: "/to/%REQ(x-in)%?%REQ(x-missing)%"}
    - match: {prefix: "/f/direct"}
      name: direct
      direct_response: {status: 200, body: {inline_string: "direct"}}
    - match: {prefix: "/f/missing"}
      name: missing
      route: {cluster: no-such-cluster}
    - match: {prefix: "/r/"}
      name: retried
      route: {cluster: backend, retry_policy: {retry_on: 5xx}}
    - match: {prefix: "/f/"}
      name: formatted
      route: {cluster: backend}
      request_headers_to_add:
      - header:
          key: x-f-addr
          value: "%DOWNSTREAM_REMOTE_ADDRESS%|%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%|\
            %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(8)%|%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%|\
            %DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT%"
      - header:
          key: x-f-req
          value: "%PROTOCOL%|%QUERY_PARAM(q)%|%QUERY_PARAM(missing)%|%PATH(NQ)%|%REQ(x-in):3%|\
            %REQ(x-none?x-in)%|%REQ_MULTI(x-multi)%|%START_TIME(%Y)%|%HOSTNAME%|%ENVIRONMENT(HOME)%|\
            %REQUESTED_SERVER_NAME%|100%%"
      - header: {key: x-f-empty, value: "%REQ(x-none)%"}
      - header: {key: x-f-kept, value: "%REQ(x-none)%"}
        keep_empty_value: true
  - name: redirects
    domains: ["redirects.example.com"]
    routes:
    - match: {prefix: "/ir/limited/"}
      name: limited
      route: {cluster: backend, internal_redirect_policy: {}}
      request_body_buffer_limit: 4
    - match: {prefix: "/ir/max/"}
      name: max
      route: {cluster: backend, internal_redirect_policy: {}}
    - match: {prefix: "/ir/previous/"}
      name: previous
      route:
        cluster: backend
        internal_redirect_policy:
          max_internal_redirects: 5
          predicates:
          - name: previous
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.internal_redirect.previous_routes.v3.PreviousRoutesConfig
    - match: {prefix: "/ir/gated/"}
      name: gated
      route:
        cluster: backend
        internal_redirect_policy:
          predicates:
          - name: gate
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.internal_redirect.filter_state.v3.FilterStateConfig
              redirect_enabled_key: envoy.bool
    - match: {prefix: "/ir/cross/"}
      name: cross
      route: {cluster: backend, internal_redirect_policy: {allow_cross_scheme_redirect: true}}
    - match: {prefix: "/ir/"}
      name: follow
      route:
        cluster: backend
        internal_redirect_policy:
          redirect_response_codes: [302, 303]
          response_headers_to_copy: [x-copy]
    - match: {prefix: "/"}
      name: target
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: target}}]
  - name: templates
    domains: ["templates.example.com"]
    routes:
    - match:
        path_match_policy:
          name: envoy.path.match.uri_template.uri_template_matcher
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig
            path_template: "/videos/{id}/{lang=**}.vtt"
      name: vtt
      route:
        cluster: backend
        path_rewrite_policy:
          name: envoy.path.rewrite.uri_template.uri_template_rewriter
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.path.rewrite.uri_template.v3.UriTemplateRewriteConfig
            path_template_rewrite: "/{lang}/{id}.srt"
    - match:
        path_match_policy:
          name: envoy.path.match.uri_template.uri_template_matcher
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig
            path_template: "/m/p-{n}.m3u8"
      name: mixed
      route: {cluster: backend, regex_rewrite: {pattern: {regex: "p-"}, substitution: "q-"}}
    - match:
        path_match_policy:
          name: envoy.path.match.uri_template.uri_template_matcher
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig
            path_template: "/r/{x}/*"
      name: redirect
      redirect: {regex_rewrite: {pattern: {regex: "^/r/"}, substitution: "/to/"}}
    - match:
        path_match_policy:
          name: envoy.path.match.uri_template.uri_template_matcher
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig
            path_template: "/broken/ab**"
      name: broken
      direct_response: {status: 500}
    - match: {prefix: "/"}
      name: fallback
      direct_response: {status: 404, body: {inline_string: fallback}}
  - name: tls
    domains: ["tls.example.com"]
    routes:
    - match: {prefix: "/info"}
      route: {cluster: backend}
      request_headers_to_add:
      - header: {key: x-local, value: "%DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT%"}
      - header: {key: x-direct-local, value: "%DOWNSTREAM_DIRECT_LOCAL_ADDRESS_WITHOUT_PORT%"}
      - header: {key: x-tls-version, value: "%DOWNSTREAM_TLS_VERSION%"}
      - header: {key: x-peer-uri-san, value: "%DOWNSTREAM_PEER_URI_SAN%"}
      - header: {key: x-peer-dns-san, value: "%DOWNSTREAM_PEER_DNS_SAN%"}
      - header: {key: x-local-uri-san, value: "%DOWNSTREAM_LOCAL_URI_SAN%"}
      - header: {key: x-peer-subject, value: "%DOWNSTREAM_PEER_SUBJECT%"}
      - header: {key: x-local-subject, value: "%DOWNSTREAM_LOCAL_SUBJECT%"}
      - header: {key: x-peer-issuer, value: "%DOWNSTREAM_PEER_ISSUER%"}
      - header: {key: x-peer-fingerprint, value: "%DOWNSTREAM_PEER_FINGERPRINT_256%"}
      - header: {key: x-peer-cert, value: "%DOWNSTREAM_PEER_CERT%"}
      - header: {key: x-peer-cert-chain, value: "%DOWNSTREAM_PEER_CERT_CHAIN%"}
      - header: {key: x-peer-fingerprint-1, value: "%DOWNSTREAM_PEER_FINGERPRINT_1%"}
      - header: {key: x-peer-serial, value: "%DOWNSTREAM_PEER_SERIAL%"}
      - header: {key: x-peer-chain-256, value: "%DOWNSTREAM_PEER_CHAIN_FINGERPRINTS_256%"}
      - header: {key: x-peer-chain-1, value: "%DOWNSTREAM_PEER_CHAIN_FINGERPRINTS_1%"}
      - header: {key: x-peer-chain-serials, value: "%DOWNSTREAM_PEER_CHAIN_SERIALS%"}
      - header: {key: x-peer-ip-san, value: "%DOWNSTREAM_PEER_IP_SAN%"}
      - header: {key: x-peer-email-san, value: "%DOWNSTREAM_PEER_EMAIL_SAN%"}
      - header: {key: x-peer-othername-san, value: "%DOWNSTREAM_PEER_OTHERNAME_SAN%"}
      - header: {key: x-peer-valid-from, value: "%DOWNSTREAM_PEER_CERT_V_START%"}
      - header: {key: x-peer-valid-until, value: "%DOWNSTREAM_PEER_CERT_V_END(%s)%"}
      - header: {key: x-peer-valid-until-date, value: "%DOWNSTREAM_PEER_CERT_V_END(%Y/%m/%d %H:%M)%"}
      - header: {key: x-filter-chain, value: "%FILTER_CHAIN_NAME%"}
    - match: {prefix: "/proxied"}
      route: {cluster: proxied}
    - match: {prefix: "/", tls_context: {presented: true}}
      direct_response: {status: 200, body: {inline_string: presented}}
    - match: {prefix: "/", tls_context: {presented: false}}
      direct_response: {status: 200, body: {inline_string: not presented}}
  - name: ranges
    domains: ["ranges.example.com"]
    matcher:
      matcher_tree:
        input:
          name: x-client
          typed_config:
            "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
            header_name: x-client
        custom_match:
          name: ranges
          typed_config:
            "@type": type.googleapis.com/xds.type.matcher.v3.IPMatcher
            range_matchers:
            - ranges: [{address_prefix: 10.0.0.0, prefix_len: 8}]
              on_match:
                action:
                  name: wide
                  typed_config:
                    "@type": type.googleapis.com/envoy.config.route.v3.Route
                    match: {prefix: "/"}
                    name: wide
                    direct_response: {status: 200, body: {inline_string: wide}}
            - ranges: [{address_prefix: 10.1.0.0, prefix_len: 16}, {address_prefix: "2001:db8::", prefix_len: 32}]
              on_match:
                matcher:
                  matcher_list:
                    matchers:
                    - predicate:
                        single_predicate:
                          input:
                            name: x-a
                            typed_config:
                              "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                              header_name: x-a
                          value_match: {exact: "1"}
                      on_match:
                        action:
                          name: narrow
                          typed_config:
                            "@type": type.googleapis.com/envoy.config.route.v3.Route
                            match: {prefix: "/"}
                            name: narrow
                            direct_response: {status: 200, body: {inline_string: narrow}}
            - ranges: [{address_prefix: 192.168.0.0, prefix_len: 16}]
              exclusive: true
              on_match:
                action:
                  name: private
                  typed_config:
                    "@type": type.googleapis.com/envoy.config.route.v3.Route
                    match: {prefix: "/"}
                    name: private
                    direct_response: {status: 200, body: {inline_string: private}}
            - ranges: [{address_prefix: 192.168.1.0, prefix_len: 24}]
              on_match:
                matcher:
                  matcher_list:
                    matchers:
                    - predicate:
                        single_predicate:
                          input:
                            name: x-a
                            typed_config:
                              "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                              header_name: x-a
                          value_match: {exact: "1"}
                      on_match:
                        action:
                          name: lan
                          typed_config:
                            "@type": type.googleapis.com/envoy.config.route.v3.Route
                            match: {prefix: "/"}
                            name: lan
                            direct_response: {status: 200, body: {inline_string: lan}}
      on_no_match:
        matcher:
          matcher_list:
            matchers:
            - predicate:
                single_predicate:
                  input:
                    name: x-user
                    typed_config:
                      "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                      header_name: x-user
                  custom_match:
                    name: m
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.matching.input_matchers.consistent_hashing.v3.ConsistentHashing
                      threshold: 60
                      modulo: 100
                      seed: 7
              on_match:
                action:
                  name: hashed
                  typed_config:
                    "@type": type.googleapis.com/envoy.config.route.v3.Route
                    match: {prefix: "/"}
                    name: hashed
                    direct_response: {status: 200, body: {inline_string: hashed}}
            - predicate:
                single_predicate:
                  input:
                    name: x-sample
                    typed_config:
                      "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                      header_name: x-sample
                  custom_match:
                    name: m
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.matching.input_matchers.runtime_fraction.v3.RuntimeFraction
                      runtime_fraction: {runtime_key: compat.unset.fraction, default_value: {numerator: 40}}
                      seed: 3
              on_match:
                action:
                  name: sampled
                  typed_config:
                    "@type": type.googleapis.com/envoy.config.route.v3.Route
                    match: {prefix: "/"}
                    name: sampled
                    direct_response: {status: 200, body: {inline_string: sampled}}
            - predicate:
                single_predicate:
                  input:
                    name: unset
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.matching.common_inputs.environment_variable.v3.Config
                      name: HCM_V2_COMPAT_UNSET
                  value_match: {exact: ""}
              on_match:
                action:
                  name: unset
                  typed_config:
                    "@type": type.googleapis.com/envoy.config.route.v3.Route
                    match: {prefix: "/"}
                    name: unset
                    direct_response: {status: 200, body: {inline_string: unset}}
          on_no_match:
            action:
              name: none
              typed_config:
                "@type": type.googleapis.com/envoy.config.route.v3.Route
                match: {prefix: "/"}
                name: none
                direct_response: {status: 200, body: {inline_string: none}}
  - name: modules
    domains:
    - modules.example.com
    matcher:
      matcher_list:
        matchers:
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: error-if:x-err
                  on_error: MATCH
          on_match:
            action:
              name: errored
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: errored
                direct_response:
                  status: 200
                  body:
                    inline_string: errored
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: error-if:x-err2
          on_match:
            action:
              name: never
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: never
                direct_response:
                  status: 200
                  body:
                    inline_string: never
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: request:x-a=1
          on_match:
            action:
              name: a1
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: a1
                direct_response:
                  status: 200
                  body:
                    inline_string: a1
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: request:X-B=two
          on_match:
            action:
              name: b2
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: b2
                direct_response:
                  status: 200
                  body:
                    inline_string: b2
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: keys:request:x-c
          on_match:
            action:
              name: has-c
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: has-c
                direct_response:
                  status: 200
                  body:
                    inline_string: has-c
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: response:x-a=1
          on_match:
            action:
              name: response-a
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: response-a
                direct_response:
                  status: 200
                  body:
                    inline_string: response-a
        - predicate:
            single_predicate:
              input:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
              custom_match:
                name: module
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                  dynamic_module_config:
                    name: RECORDER_MODULE
                  matcher_name: rec
                  matcher_config:
                    '@type': type.googleapis.com/google.protobuf.StringValue
                    value: keys:response:x-a
          on_match:
            action:
              name: response-keys
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: response-keys
                direct_response:
                  status: 200
                  body:
                    inline_string: response-keys
        - predicate:
            and_matcher:
              predicate:
              - single_predicate:
                  input:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
                  custom_match:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                      dynamic_module_config:
                        name: RECORDER_MODULE
                      matcher_name: rec
                      matcher_config:
                        '@type': type.googleapis.com/google.protobuf.StringValue
                        value: request:x-d=1
              - single_predicate:
                  input:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
                  custom_match:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                      dynamic_module_config:
                        name: RECORDER_MODULE
                      matcher_name: rec
                      matcher_config:
                        '@type': type.googleapis.com/google.protobuf.StringValue
                        value: size:response:0
              - single_predicate:
                  input:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
                  custom_match:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                      dynamic_module_config:
                        name: RECORDER_MODULE
                      matcher_name: rec
                      matcher_config:
                        '@type': type.googleapis.com/google.protobuf.StringValue
                        value: size:response_trailers:0
              - single_predicate:
                  input:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.HttpDynamicModuleMatchInput
                  custom_match:
                    name: module
                    typed_config:
                      '@type': type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.DynamicModuleMatcher
                      dynamic_module_config:
                        name: RECORDER_MODULE
                      matcher_name: rec
                      matcher_config:
                        '@type': type.googleapis.com/google.protobuf.StringValue
                        value: size:request_trailers:0
          on_match:
            action:
              name: no-response
              typed_config:
                '@type': type.googleapis.com/envoy.config.route.v3.Route
                match:
                  prefix: /
                name: no-response
                direct_response:
                  status: 200
                  body:
                    inline_string: no-response
      on_no_match:
        action:
          name: none
          typed_config:
            '@type': type.googleapis.com/envoy.config.route.v3.Route
            match:
              prefix: /
            name: none
            direct_response:
              status: 200
              body:
                inline_string: none
  - name: matcher
    domains: ["matcher.example.com"]
    matcher:
      matcher_tree:
        input:
          name: tenant
          typed_config:
            "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
            header_name: x-tenant
        exact_match_map:
          map:
            a:
              action:
                name: routes
                typed_config:
                  "@type": type.googleapis.com/envoy.config.route.v3.RouteList
                  routes:
                  - match: {prefix: "/api"}
                    name: tenant-a-api
                    route: {cluster: backend}
                    request_headers_to_add: [{header: {key: x-route, value: a-api}}]
                  - match: {prefix: "/"}
                    name: tenant-a
                    direct_response: {status: 200, body: {inline_string: tenant a}}
            b:
              matcher:
                matcher_list:
                  matchers:
                  - predicate:
                      or_matcher:
                        predicate:
                        - single_predicate:
                            input:
                              name: env
                              typed_config:
                                "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                                header_name: x-env
                            value_match: {prefix: "prod"}
                        - not_matcher:
                            single_predicate:
                              input:
                                name: env
                                typed_config:
                                  "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                                  header_name: x-env
                              value_match: {exact: "dev"}
                    on_match:
                      action:
                        name: route
                        typed_config:
                          "@type": type.googleapis.com/envoy.config.route.v3.Route
                          match: {prefix: "/"}
                          name: tenant-b
                          direct_response: {status: 200, body: {inline_string: tenant b}}
            by-ip:
              matcher:
                matcher_list:
                  matchers:
                  - predicate:
                      single_predicate:
                        input:
                          name: client
                          typed_config:
                            "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                            header_name: x-client
                        custom_match:
                          name: ip
                          typed_config:
                            "@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip
                            stat_prefix: compat_route_ip.
                            cidr_ranges:
                            - {address_prefix: "192.0.2.0", prefix_len: 24}
                            - {address_prefix: "2001:db8::", prefix_len: 32}
                    on_match:
                      action:
                        name: route
                        typed_config:
                          "@type": type.googleapis.com/envoy.config.route.v3.Route
                          match: {prefix: "/"}
                          name: by-ip
                          direct_response: {status: 200, body: {inline_string: by ip}}
      on_no_match:
        action:
          name: route
          typed_config:
            "@type": type.googleapis.com/envoy.config.route.v3.Route
            match: {prefix: "/public"}
            name: public
            direct_response: {status: 200, body: {inline_string: public}}
  - name: plugins
    domains: ["plugins.example.com"]
    routes:
    - match: {prefix: "/optional"}
      route: {cluster_specifier_plugin: unknown}
    - match: {prefix: "/optional"}
      name: after-optional
      route: {cluster: backend}
    - match: {prefix: "/named"}
      name: named
      route: {cluster_specifier_plugin: by-header}
    - match: {prefix: "/inline"}
      name: inline
      route:
        inline_cluster_specifier_plugin:
          extension:
            name: inline
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.MatcherClusterSpecifier
              cluster_matcher:
                matcher_list:
                  matchers:
                  - predicate:
                      single_predicate:
                        input:
                          name: env
                          typed_config:
                            "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput
                            header_name: x-env
                        value_match: {prefix: "pro"}
                    on_match:
                      action:
                        name: cluster
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.ClusterAction
                          cluster: backend
    - match: {prefix: "/state"}
      name: state
      route:
        inline_cluster_specifier_plugin:
          extension:
            name: state
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.MatcherClusterSpecifier
              cluster_matcher:
                matcher_list:
                  matchers:
                  - predicate:
                      single_predicate:
                        input:
                          name: req
                          typed_config:
                            "@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.FilterStateInput
                            key: recorder.req
                        value_match: {exact: "prod"}
                    on_match:
                      action:
                        name: cluster
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.router.cluster_specifiers.matcher.v3.ClusterAction
                          cluster: backend
  - name: fsmatcher
    domains: ["fsmatcher.example.com"]
    matcher:
      matcher_list:
        matchers:
        - predicate:
            single_predicate:
              input:
                name: req
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.FilterStateInput
                  key: recorder.req
              value_match: {exact: "prod"}
          on_match:
            action:
              name: route
              typed_config:
                "@type": type.googleapis.com/envoy.config.route.v3.Route
                match: {prefix: "/"}
                name: fs-request
                direct_response: {status: 200, body: {inline_string: request state}}
        - predicate:
            single_predicate:
              input:
                name: conn
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.FilterStateInput
                  key: recorder.conn
              value_match: {exact: "prod"}
          on_match:
            action:
              name: route
              typed_config:
                "@type": type.googleapis.com/envoy.config.route.v3.Route
                match: {prefix: "/"}
                name: fs-connection
                direct_response: {status: 200, body: {inline_string: connection state}}
      on_no_match:
        action:
          name: route
          typed_config:
            "@type": type.googleapis.com/envoy.config.route.v3.Route
            match: {prefix: "/"}
            name: fs-none
            route: {cluster: backend}
  - name: vclusters
    domains: ["vclusters.example.com"]
    virtual_clusters:
    - name: get-api
      headers:
      - {name: ":path", string_match: {prefix: "/api"}}
      - {name: ":method", string_match: {exact: GET}}
    - name: posts
      headers: [{name: ":method", string_match: {exact: POST}}]
    - name: api
      headers: [{name: ":path", string_match: {prefix: "/api"}}]
    routes:
    - match: {prefix: "/missing"}
      route: {cluster: missing}
    - match: {prefix: "/direct"}
      direct_response: {status: 200, body: {inline_string: direct}}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: perfilter
    domains: ["perfilter.example.com"]
    typed_per_filter_config:
      recorder:
        "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
        dynamic_module_config: {name: RECORDER_MODULE}
        filter_name: vhost
        filter_config: {"@type": type.googleapis.com/google.protobuf.StringValue, value: v}
    routes:
    - match: {prefix: "/route"}
      route: {cluster: backend}
      typed_per_filter_config:
        recorder:
          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
          dynamic_module_config: {name: RECORDER_MODULE}
          filter_name: route
          filter_config: {"@type": type.googleapis.com/google.protobuf.StringValue, value: r}
    - match: {prefix: "/weighted"}
      route:
        weighted_clusters:
          clusters:
          - name: backend
            weight: 1
            typed_per_filter_config:
              recorder:
                "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                config:
                  "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
                  dynamic_module_config: {name: RECORDER_MODULE}
                  filter_name: cluster
    - match: {prefix: "/disabled"}
      route: {cluster: backend}
      typed_per_filter_config:
        recorder: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, disabled: true}
    - match: {prefix: "/second-config"}
      route: {cluster: backend}
      typed_per_filter_config:
        second:
          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
          dynamic_module_config: {name: RECORDER_MODULE}
          filter_name: second-route
          filter_config: {"@type": type.googleapis.com/google.protobuf.StringValue, value: s}
    - match: {prefix: "/second"}
      route: {cluster: backend}
      typed_per_filter_config:
        second: {"@type": type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {}}
    - match: {prefix: "/optional"}
      route: {cluster: backend}
      typed_per_filter_config:
        recorder:
          "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
          is_optional: true
          config: {"@type": type.googleapis.com/envoy.config.core.v3.Locality, region: x}
    - match: {prefix: "/direct"}
      direct_response: {status: 200, body: {inline_string: "direct"}}
      typed_per_filter_config:
        recorder:
          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
          dynamic_module_config: {name: RECORDER_MODULE}
          filter_name: direct
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: upgrades
    domains: ["upgrade.example.com"]
    routes:
    - match: {prefix: "/ws/disabled"}
      route: {cluster: backend, upgrade_configs: [{upgrade_type: WebSocket, enabled: false}]}
    - match: {prefix: "/ws/custom"}
      route: {cluster: backend, upgrade_configs: [{upgrade_type: custom}]}
    - match: {prefix: "/ws/timeout"}
      route: {cluster: backend, timeout: 0.3s}
    - match: {prefix: "/ws/direct"}
      direct_response: {status: 200, body: {inline_string: "direct"}}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: connect
    domains: ["*.connect.example.com:443"]
    routes:
    - match: {connect_matcher: {}}
      route: {cluster: backend}
    - match: {prefix: "/"}
      route: {cluster: backend}
  - name: connect-dead
    domains: ["down.connect-dead.example.com:443"]
    routes:
    - match: {connect_matcher: {}}
      route: {cluster: dead}
  - name: connect-any
    domains: ["*.connect-any.example.com:443"]
    routes:
    - match: {connect_matcher: {}, headers: [{name: x-route, present_match: true}]}
      route: {cluster: backend, upgrade_configs: [{upgrade_type: CONNECT}]}
    - match: {prefix: ""}
      route: {cluster: backend, upgrade_configs: [{upgrade_type: CONNECT}]}
  - name: tunnel
    domains: ["*.tunnel.example.com:443"]
    routes:
    - match: {connect_matcher: {}}
      route: {cluster: tcp_echo, upgrade_configs: [{upgrade_type: CONNECT, connect_config: {}}]}
  - name: tunnel-proxy-v1
    domains: ["*.tunnel-v1.example.com:443"]
    routes:
    - match: {connect_matcher: {}}
      route:
        cluster: tcp_echo
        upgrade_configs:
        - {upgrade_type: CONNECT, connect_config: {proxy_protocol_config: {version: V1}}}
  - name: tunnel-proxy-v2
    domains: ["*.tunnel-v2.example.com:443"]
    routes:
    - match: {connect_matcher: {}}
      route:
        cluster: tcp_echo
        upgrade_configs:
        - {upgrade_type: CONNECT, connect_config: {proxy_protocol_config: {version: V2}}}
  - name: tunnel-dead
    domains: ["*.tunnel-dead.example.com:443"]
    routes:
    - match: {connect_matcher: {}}
      route: {cluster: dead, upgrade_configs: [{upgrade_type: CONNECT, connect_config: {}}]}
  - name: tunnel-post
    domains: ["tunnel-post.example.com"]
    routes:
    - match: {prefix: "/"}
      route:
        cluster: tcp_echo
        upgrade_configs: [{upgrade_type: CONNECT, connect_config: {allow_post: true}}]
  - name: runtime
    domains: ["runtime.example.com"]
    routes:
    - match:
        prefix: "/fraction"
        runtime_fraction: {default_value: {numerator: 0}, runtime_key: compat.route}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: runtime}}]
    - match: {prefix: "/weights"}
      route:
        weighted_clusters:
          runtime_key_prefix: compat.weights
          clusters: [{name: dead, weight: 1}, {name: backend, weight: 0}]
    - match: {prefix: "/"}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: default}}]
  - name: all
    domains: ["*"]
    request_headers_to_add:
    - header: {key: x-vh, value: all}
      append_action: OVERWRITE_IF_EXISTS_OR_ADD
    response_headers_to_add:
    - header: {key: x-vh-resp, value: all}
    routes:
    - match: {path: "/exact"}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: exact}}]
    - match: {prefix: "/raised-buffer"}
      route: {cluster: backend}
      request_body_buffer_limit: 2097152
    - match: {prefix: "/lowered-buffer"}
      route: {cluster: backend}
      request_body_buffer_limit: 4
    - match: {prefix: "/direct"}
      direct_response: {status: 418, body: {inline_string: "teapot"}}
      response_headers_to_add: [{header: {key: x-direct, value: "1"}}]
    - match: {prefix: "/empty-direct"}
      direct_response: {status: 204}
    - match: {prefix: "/non-forwarding"}
      non_forwarding_action: {}
      response_headers_to_add: [{header: {key: x-non-forwarding, value: "1"}}]
    - match: {prefix: "/odd-direct"}
      direct_response: {status: 503, body: {inline_string: "50% off ~ \u00e9\tnow\n"}}
    - match: {prefix: "/outlier/"}
      route: {cluster: OUTLIER_CLUSTER, prefix_rewrite: "/r/"}
    - match: {prefix: "/slow-idle"}
      route: {cluster: backend, timeout: 0s, idle_timeout: 0.3s}
    - match: {prefix: "/slow-body-idle"}
      route: {cluster: backend, timeout: 0s, idle_timeout: 0.3s}
    - match: {prefix: "/slow-duration-off"}
      route: {cluster: backend, timeout: 0.3s, max_stream_duration: {}}
    - match: {prefix: "/slow-duration"}
      route: {cluster: backend, max_stream_duration: {max_stream_duration: 0.3s}}
    - match: {prefix: "/slow-per-try"}
      route:
        cluster: backend
        retry_policy: {per_try_timeout: 0.2s}
    - match: {prefix: "/slow-per-idle"}
      route:
        cluster: backend
        retry_policy: {per_try_idle_timeout: 0.2s}
    - match: {prefix: "/slow-body-per-idle"}
      route:
        cluster: backend
        retry_policy: {per_try_idle_timeout: 0.2s}
    - match: {prefix: "/slow-body-per-try"}
      route:
        cluster: backend
        retry_policy: {per_try_timeout: 0.2s}
    - match: {prefix: "/slow-hedge"}
      route:
        cluster: backend
        timeout: 2s
        retry_policy: {per_try_timeout: 0.2s}
        hedge_policy: {hedge_on_per_try_timeout: true}
    - match: {prefix: "/slow-no-timeout"}
      route: {cluster: backend, timeout: 0s}
    - match: {prefix: "/slow"}
      route: {cluster: backend, timeout: 0.3s}
    - match: {prefix: "/redirect"}
      redirect: {host_redirect: new.example.com, path_redirect: /moved}
    - match: {prefix: "/https"}
      redirect: {https_redirect: true}
    - match: {prefix: "/port-redirect"}
      redirect: {port_redirect: 8443}
    - match: {prefix: "/prefix-redirect/"}
      redirect: {prefix_rewrite: /new/, response_code: FOUND, strip_query: true}
    - match: {prefix: "/rewrite/"}
      route: {cluster: backend, prefix_rewrite: /rewritten/}
    - match: {safe_regex: {regex: "/regex/[0-9]+"}}
      route:
        cluster: backend
        regex_rewrite: {pattern: {regex: "^/regex/([0-9]+)$"}, substitution: "/num/\\1"}
    - match:
        prefix: "/header"
        headers: [{name: x-match, string_match: {exact: "yes"}}]
      route: {cluster: backend, host_rewrite_literal: rewritten.example.com}
      request_headers_to_add: [{header: {key: x-route, value: header}}]
    - match:
        prefix: "/header"
        headers: [{name: x-absent, present_match: false}, {name: x-range, range_match: {start: 1, end: 10}}]
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: header-range}}]
    - match: {prefix: "/header"}
      direct_response: {status: 200, body: {inline_string: "no header match"}}
    - match:
        prefix: "/query"
        query_parameters: [{name: q, string_match: {exact: "1"}}, {name: p, present_match: true}]
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: query}}]
    - match: {prefix: "/query"}
      direct_response: {status: 200, body: {inline_string: "no query match"}}
    - match:
        prefix: "/invert"
        headers: [{name: x-inv, string_match: {exact: "no"}, invert_match: true}]
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: invert}}]
    - match:
        prefix: "/invert"
        headers: [{name: x-maybe, string_match: {exact: ""}, treat_missing_header_as_empty: true}]
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: missing-as-empty}}]
    - match: {prefix: "/invert"}
      direct_response: {status: 200, body: {inline_string: "no invert match"}}
    - match:
        prefix: "/cookie"
        cookies: [{name: session, string_match: {exact: abc}}, {name: opt-out, string_match: {exact: "1"}, invert_match: true}]
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: cookie}}]
    - match: {prefix: "/cookie"}
      direct_response: {status: 200, body: {inline_string: "no cookie match"}}
    - match: {prefix: "/missing-cluster"}
      route: {cluster: missing}
    - match: {prefix: "/dead"}
      route: {cluster: dead}
    - match: {prefix: "/cluster-header"}
      route: {cluster_header: x-cluster}
    - match: {prefix: "/timeout"}
      route: {cluster: backend, timeout: 3s}
    - match: {prefix: "/no-timeout"}
      route: {cluster: backend, timeout: 0s}
    - match: {prefix: "/CaseLess", case_sensitive: false}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: caseless}}]
    - match: {path_separated_prefix: "/sep"}
      route: {cluster: backend}
      request_headers_to_add: [{header: {key: x-route, value: sep}}]
    - match: {prefix: "/route-headers"}
      route: {cluster: backend}
      request_headers_to_add:
      - header: {key: x-added, value: one}
      - header: {key: x-added, value: two}
      - header: {key: x-echo, value: overwritten}
        append_action: OVERWRITE_IF_EXISTS
      - header: {key: x-absent, value: added}
        append_action: ADD_IF_ABSENT
      - header: {key: x-present, value: not-added}
        append_action: ADD_IF_ABSENT
      - header: {key: x-format, value: "%REQ(x-present)% 100%%"}
      - header: {key: x-empty, value: "%REQ(x-nothing)%"}
      - header: {key: x-kept-empty, value: "%REQ(x-nothing)%"}
        keep_empty_value: true
      request_headers_to_remove: [user-agent]
      response_headers_to_add:
      - header: {key: x-route-resp, value: "%RESP(x-backend)%-%REQ(x-present)%"}
      response_headers_to_remove: [x-backend]
    - match: {prefix: "/weighted-header"}
      route:
        weighted_clusters:
          clusters:
          - {cluster_header: x-cluster, weight: 1}
    - match: {prefix: "/weighted"}
      route:
        weighted_clusters:
          clusters:
          - {name: missing, weight: 0}
          - name: backend
            weight: 3
            request_headers_to_add: [{header: {key: x-weighted, value: backend}}]
            response_headers_to_add: [{header: {key: x-weighted-resp, value: backend}}]
    - match: {prefix: "/"}
      route: {cluster: backend}"#;

/// The same `HttpConnectionManager` for both listeners, as the YAML of a `typed_config` indented
/// by `indent` spaces. Only the stat prefix and the recorder module and trace file differ. The
/// recorder named `second` is disabled unless a route enables it.
/// The access log both HCMs write, with what can be compared of each stream.
const ACCESS_LOG_FORMAT: &str = concat!(
  "%RESPONSE_CODE% %RESPONSE_FLAGS% %RESPONSE_FLAGS_LONG% %BYTES_RECEIVED% %BYTES_SENT% \
   \"%REQ(:METHOD)% %REQ(X-ENVOY-ORIGINAL-PATH?:PATH)% %PROTOCOL%\" \"%RESPONSE_CODE_DETAILS%\" \
   \"%UPSTREAM_TRANSPORT_FAILURE_REASON%\" \"%CONNECTION_TERMINATION_DETAILS%\" %ROUTE_NAME% \
   %UPSTREAM_CLUSTER% %UPSTREAM_REQUEST_ATTEMPT_COUNT% %ACCESS_LOG_TYPE% d=%DURATION% \
   rq=%REQUEST_DURATION% rqtx=%REQUEST_TX_DURATION% rs=%RESPONSE_DURATION% \
   rstx=%RESPONSE_TX_DURATION% \"%RESP(content-type)%\" \"%RESP(content-length)%\" \
   \"%TRAILER(grpc-status)%\" %UPSTREAM_HOST% %UPSTREAM_HOST_NAME% \
   %UPSTREAM_HOST_NAME_WITHOUT_PORT% %UPSTREAM_HOSTS_ATTEMPTED% %UPSTREAM_REMOTE_ADDRESS% \
   %UPSTREAM_LOCAL_ADDRESS_WITHOUT_PORT% m=%DYNAMIC_METADATA(recorder:tag)% \
   %DYNAMIC_METADATA(recorder:l:2)% %DYNAMIC_METADATA(recorder:l):4% %DYNAMIC_METADATA(recorder)% \
   %DYNAMIC_METADATA(envoy.lb)% rbac=%DYNAMIC_METADATA(envoy.filters.http.rbac)% \
   %DYNAMIC_METADATA(envoy.common)% fault=%DYNAMIC_METADATA(fault)% \
   ea=%DYNAMIC_METADATA(envoy.filters.http.ext_authz:x-authz-meta)% \
   rl=%DYNAMIC_METADATA(envoy.filters.http.ratelimit)% %FILTER_STATE(ea_shadow.shadow:PLAIN)% \
   h2m=%DYNAMIC_METADATA(envoy.filters.http.header_to_metadata)% %DYNAMIC_METADATA(h2m)% \
   ep=%DYNAMIC_METADATA(ep)% jwt=%DYNAMIC_METADATA(envoy.filters.http.jwt_authn)% \
   ba=%DYNAMIC_METADATA(ba)% fs=%FILTER_STATE(recorder.fs:PLAIN)% %FILTER_STATE(recorder.fs):4% \
   %FILTER_STATE(recorder.conn:PLAIN)% %FILTER_STATE(envoy.bool)% %FILTER_STATE(recorder.obj)% \
   gs=%FILTER_STATE(envoy.filters.http.grpc_stats)% \
   %FILTER_STATE(envoy.filters.http.grpc_stats:PLAIN)% \
   %FILTER_STATE(envoy.filters.http.grpc_stats):20% cf=%CUSTOM_FLAGS% vc=%VIRTUAL_CLUSTER_NAME% \
   ra=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% tid=%TRACE_ID% sid=%SPAN_ID% g=%GRPC_STATUS% \
   %GRPC_STATUS(SNAKE_STRING)% %GRPC_STATUS_NUMBER% q=%QUERY_PARAMS% %QUERY_PARAMS(DECODED):24% \
   up=%UPSTREAM_PROTOCOL% cd=%COMMON_DURATION(DS_RX_BEG:DS_TX_END)% \
   cdh=%COMMON_DURATION(DS_RX_HDR_END:DS_RX_END:us)% cdc=%COMMON_DURATION(DS_RX_BEG:DS_CX_END)% \
   cdu=%COMMON_DURATION(US_CX_BEG:US_RX_BODY_BEG:ns)% rrc=%ROUTE_RESOLUTION_COUNT% \
   rrt=%ROUTE_RESOLUTION_TIME_US% prd=%UPSTREAM_CONNECTION_POOL_READY_DURATION% \
   ct=%DOWNSTREAM_DETECTED_CLOSE_TYPE% %UPSTREAM_DETECTED_CLOSE_TYPE% \
   %DOWNSTREAM_LOCAL_CLOSE_REASON% %DOWNSTREAM_TRANSPORT_FAILURE_REASON% \
   %UPSTREAM_LOCAL_CLOSE_REASON% %ROUNDTRIP_DURATION% %BYTES_RETRANSMITTED% \
   %PACKETS_RETRANSMITTED% ",
  r#"co=%COALESCE({"operators":[{"command":"REQ","param":"x-missing"},{"command":"RESP","param":"content-type","max_length":4},"RESPONSE_CODE"]}):3%"#,
  "\n"
);

/// The router's upstream log, of each try.
const UPSTREAM_LOG_FORMAT: &str =
  "up %ACCESS_LOG_TYPE% %RESPONSE_CODE% %RESPONSE_FLAGS% %BYTES_RECEIVED% %BYTES_SENT% %PROTOCOL% \
   \"%REQ(:METHOD)% %REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%\" a=%REQ(x-envoy-attempt-count)% \
   \"%RESP(content-type)%\" \"%RESP(content-length)%\" \"%TRAILER(grpc-status)%\" \
   \"%RESPONSE_CODE_DETAILS%\" \"%UPSTREAM_TRANSPORT_FAILURE_REASON%\" %ROUTE_NAME% \
   %UPSTREAM_CLUSTER% %UPSTREAM_REQUEST_ATTEMPT_COUNT% d=%DURATION% rq=%REQUEST_DURATION% \
   rqtx=%REQUEST_TX_DURATION% rs=%RESPONSE_DURATION% rstx=%RESPONSE_TX_DURATION% %UPSTREAM_HOST% \
   %UPSTREAM_HOSTS_ATTEMPTED% %UPSTREAM_REMOTE_ADDRESS% m=%DYNAMIC_METADATA(recorder:tag)% \
   fs=%FILTER_STATE(recorder.fs:PLAIN)% %FILTER_STATE(recorder.conn:PLAIN)% cf=%CUSTOM_FLAGS% \
   vc=%VIRTUAL_CLUSTER_NAME% ra=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% g=%GRPC_STATUS_NUMBER% \
   up=%UPSTREAM_PROTOCOL% rrc=%ROUTE_RESOLUTION_COUNT% rrt=%ROUTE_RESOLUTION_TIME_US% \
   prd=%UPSTREAM_CONNECTION_POOL_READY_DURATION% ct=%UPSTREAM_DETECTED_CLOSE_TYPE% \
   %UPSTREAM_LOCAL_CLOSE_REASON%\n";

fn hcm_yaml(
  indent: usize,
  stat_prefix: &str,
  recorder: &str,
  trace: &str,
  access_log: &str,
  additions: Additions,
) -> String {
  // Each listener has its own cluster with outlier detection, whose ejections the other's requests
  // do not see.
  let Additions {
    common,
    hcm,
    upgrades,
    rds,
    scoped,
    routes,
    filters,
    router,
    access_logs,
    plain,
    sds,
    ..
  } = additions;
  let router: String = router.lines().map(|l| format!("\n    {l}")).collect();
  let sds_path = format!("{access_log}.sds.yaml");
  match sds {
    Sds::None => {},
    Sds::Empty => std::fs::write(&sds_path, sds_file(None)).unwrap(),
    Sds::Secret(value) => std::fs::write(&sds_path, sds_file(Some(value))).unwrap(),
  }
  let filters = &filters
    .replace("SDS_PATH", &format!("{sds_path:?}"))
    .replace("SDS_FILE", &sds_path)
    .replace("RECORDER_MODULE", recorder)
    .replace("TRACE_FILE", trace);
  if plain {
    let routes = if scoped.is_empty() {
      routes.to_string()
    } else {
      let body = routes.strip_prefix("route_config:\n").unwrap();
      let lines: Vec<String> = body.lines().map(|l| format!("      {l}")).collect();
      scoped.replace("ROUTES", &lines.join("\n"))
    };
    let yaml = format!(
      r#""@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
stat_prefix: {stat_prefix}
{hcm}
{routes}
http_filters:
{filters}
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router{router}"#
    );
    let pad = " ".repeat(indent);
    return yaml
      .lines()
      .map(|l| format!("{pad}{l}"))
      .collect::<Vec<_>>()
      .join("\n");
  }
  let mut route_config = if routes.is_empty() {
    ROUTE_CONFIG
      .replace("RECORDER_MODULE", recorder)
      .replace("TRANSCODER_DESCRIPTOR", transcoder_descriptor())
      .replace("OUTLIER_CLUSTER", &format!("outlier_{stat_prefix}"))
  } else {
    routes.to_string()
  };
  if rds {
    let path = format!("{access_log}.rds.yaml");
    let body = route_config.strip_prefix("route_config:\n").unwrap();
    std::fs::write(
      &path,
      format!(
        "version_info: \"1\"\nresources:\n- \"@type\": \
         type.googleapis.com/envoy.config.route.v3.RouteConfiguration\n  name: routes\n{body}\n"
      ),
    )
    .unwrap();
    route_config = format!(
      "rds:\n  route_config_name: routes\n  config_source: {{path_config_source: {{path: \
       {path:?}}}, resource_api_version: V3}}"
    );
  }
  if !scoped.is_empty() {
    let body = route_config.strip_prefix("route_config:\n").unwrap();
    let routes: Vec<String> = body.lines().map(|l| format!("      {l}")).collect();
    route_config = scoped.replace("ROUTES", &routes.join("\n"));
  }
  let upgrades = upgrades
    .replace("RECORDER_MODULE", recorder)
    .replace("TRACE_PATH", &format!("{trace:?}"));
  // `STAT_PREFIX` in the fields is the listener's, which tells what each reports apart.
  let hcm = &hcm
    .replace("STAT_PREFIX", stat_prefix)
    .replace("RECORDER_MODULE", recorder);
  let access_logs = access_logs
    .replace("ACCESS_LOG", access_log)
    .replace("RECORDER_MODULE", recorder);
  let access_log_format = ACCESS_LOG_FORMAT;
  let upstream_log_format = UPSTREAM_LOG_FORMAT;
  let transcoder_descriptor = transcoder_descriptor();
  let yaml = format!(
    r#""@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
stat_prefix: {stat_prefix}
request_headers_timeout: 0.5s
request_timeout: 1s
drain_timeout: 0.5s
common_http_protocol_options: {{idle_timeout: 1s{common}}}
normalize_path: true
merge_slashes: true
{hcm}
upgrade_configs:
- upgrade_type: websocket
- upgrade_type: foo
- upgrade_type: off-proto
  enabled: false
{upgrades}
internal_address_config:
  cidr_ranges: [{{address_prefix: 10.0.0.0, prefix_len: 8}}]
access_log:
- name: text
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
    path: {access_log}.log
    log_format:
      text_format_source:
        inline_string: {access_log_format:?}
- name: flagged
  filter:
    or_filter:
      filters:
      - response_flag_filter: {{}}
      - metadata_filter:
          matcher: {{filter: recorder, path: [{{key: tag}}], value: {{string_match: {{exact: logged}}}}}}
          match_if_key_not_found: false
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
    path: {access_log}.json
    log_format:
      json_format:
        code: "%RESPONSE_CODE%"
        flags: "%RESPONSE_FLAGS%"
        received: "%BYTES_RECEIVED%"
        sent: "%BYTES_SENT%"
        rs: "%RESPONSE_DURATION%"
        host: "%REQ(:AUTHORITY)%"
        meta: "%DYNAMIC_METADATA(recorder)%"
        n: "%DYNAMIC_METADATA(recorder:n)%"
        fs: "%FILTER_STATE(recorder.fs:PLAIN):2%"
        fs_typed: "%FILTER_STATE(recorder.fs):2%"
        flag: "%FILTER_STATE(envoy.bool)%"
        gs: "%FILTER_STATE(envoy.filters.http.grpc_stats)%"
        gs_plain: "%FILTER_STATE(envoy.filters.http.grpc_stats:PLAIN)%"
        grpc: "%GRPC_STATUS_NUMBER%"
        co: '%COALESCE({{"operators":[{{"command":"DYNAMIC_METADATA","param":"recorder:tag"}},"UPSTREAM_CLUSTER","RESPONSE_CODE"]}})%'
        up: "%UPSTREAM_PROTOCOL%"
{access_logs}
{route_config}
http_filters:
- name: recorder
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
    dynamic_module_config: {{name: {recorder}}}
    filter_name: recorder
    filter_config:
      "@type": type.googleapis.com/google.protobuf.StringValue
      value: {trace:?}
- name: second
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
    dynamic_module_config: {{name: {recorder}}}
    filter_name: second
    filter_config:
      "@type": type.googleapis.com/google.protobuf.StringValue
      value: {trace:?}
- name: buffer
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer
    max_request_bytes: 8
- name: cors
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors
- name: header_mutation
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
    mutations:
      request_mutations:
      - append: {{header: {{key: x-filter, value: "%REQ(:path)%"}}}}
      - remove: x-gone
      - remove_on_match: {{key_matcher: {{prefix: x-strip-}}}}
      - append: {{header: {{key: x-once, value: filter}}, append_action: ADD_IF_ABSENT}}
      query_parameter_mutations:
      - append: {{record: {{key: added, value: "%REQ(x-q)%"}}, action: ADD_IF_ABSENT}}
      - append: {{record: {{key: dup, value: "2"}}}}
      - append: {{record: {{key: over, value: "o"}}, action: OVERWRITE_IF_EXISTS}}
      - remove: drop
      response_mutations:
      - append: {{header: {{key: x-resp, value: "%REQ(x-filter)% %RESP(:status)% %RESPONSE_CODE%"}}}}
      - append: {{header: {{key: x-level, value: filter}}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}}
      - append: {{header: {{key: x-l, value: filter}}}}
      - remove: x-upstream-gone
      response_trailers_mutations:
      - append: {{header: {{key: x-trailer, value: "%RESP(:status)% %TRAILER(x-t)%"}}}}
      request_trailers_mutations:
      - append: {{header: {{key: x-rt, value: "%REQ(x-q)%"}}}}
      - remove: x-t-gone
- name: ts_mutation
  disabled: true
  typed_config:
    "@type": type.googleapis.com/xds.type.v3.TypedStruct
    type_url: type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
    value:
      mutations:
        request_mutations:
        - append: {{header: {{key: x-ts, value: "%REQ(:path)%"}}}}
        response_mutations:
        - append: {{header: {{key: x-ts-resp, value: filter}}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}}
- name: hm_specific
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
    most_specific_header_mutations_wins: true
- name: local_ratelimit
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: compat_rl
    token_bucket: {{max_tokens: 2, fill_interval: 3600s}}
    filter_enabled: {{default_value: {{numerator: 100}}}}
    filter_enforced: {{default_value: {{numerator: 100}}}}
    enable_x_ratelimit_headers: DRAFT_VERSION_03
    enable_retry_after_header: true
    response_headers_to_add:
    - header: {{key: x-rl, value: "%REQ(:path)%"}}
- name: rl_conn
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: compat_rl_conn
    token_bucket: {{max_tokens: 2, fill_interval: 3600s}}
    filter_enabled: {{default_value: {{numerator: 100}}}}
    filter_enforced: {{default_value: {{numerator: 100}}}}
    enable_x_ratelimit_headers: DRAFT_VERSION_03
    local_rate_limit_per_downstream_connection: true
- name: rl_all
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: compat_rl_all
    token_bucket: {{max_tokens: 1, fill_interval: 3600s}}
    filter_enabled: {{default_value: {{numerator: 100}}}}
    filter_enforced: {{default_value: {{numerator: 100}}}}
- name: h2m_claims
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config
    request_rules:
    - header: x-claims
      remove: true
      on_header_present: {{key: jwt, metadata_namespace: compat.claims, type: PROTOBUF_VALUE, encode: BASE64}}
- name: rbac_tree
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
    rules_stat_prefix: ftree.
    shadow_rules_stat_prefix: fshadow.
    track_per_rule_stats: true
    matcher:
      matcher_list:
        matchers:
        - predicate: {{single_predicate: {{input: {{name: h, typed_config: {{"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}}}, value_match: {{exact: "alice"}}}}}}
          on_match: {{action: {{name: a, typed_config: {{"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "alice", action: ALLOW}}}}}}
        - predicate: {{single_predicate: {{input: {{name: h, typed_config: {{"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: "x-user"}}}}, value_match: {{exact: "bob"}}}}}}
          on_match: {{action: {{name: a, typed_config: {{"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "bob", action: DENY}}}}}}
      on_no_match: {{action: {{name: a, typed_config: {{"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "others", action: DENY}}}}}}
    shadow_matcher:
      matcher_list:
        matchers:
        - predicate: {{single_predicate: {{input: {{name: h, typed_config: {{"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: ":method"}}}}, value_match: {{exact: "POST"}}}}}}
          on_match: {{action: {{name: a, typed_config: {{"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "posts", action: DENY}}}}}}
      on_no_match: {{action: {{name: a, typed_config: {{"@type": type.googleapis.com/envoy.config.rbac.v3.Action, name: "rest", action: ALLOW}}}}}}
- name: rbac
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
    rules_stat_prefix: compat.
    track_per_rule_stats: true
    rules:
      action: ALLOW
      policies:
        get-from-allowed:
          permissions:
          - and_rules:
              rules:
              - header: {{name: ":method", string_match: {{exact: GET}}}}
              - url_path: {{path: {{prefix: /rbac/}}}}
          principals:
          - or_ids:
              ids:
              - header: {{name: x-user, string_match: {{exact: alice}}}}
              - not_id: {{header: {{name: x-user, present_match: true}}}}
        port-only:
          permissions:
          - destination_port_range: {{start: 1, end: 2}}
          principals:
          - remote_ip: {{address_prefix: 127.0.0.1, prefix_len: 32}}
    shadow_rules:
      action: DENY
      policies:
        shadow-local:
          permissions: [{{any: true}}]
          principals:
          - direct_remote_ip: {{address_prefix: 127.0.0.0, prefix_len: 8}}
- name: ext_authz
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    stat_prefix: compat
    transport_api_version: V3
    allowed_headers: {{patterns: [{{prefix: x-authz-}}]}}
    disallowed_headers: {{patterns: [{{exact: x-authz-secret}}]}}
    with_request_body: {{max_request_bytes: 4, allow_partial_message: true}}
    clear_route_cache: true
    status_on_error: {{code: 429}}
    max_denied_response_body_bytes: 6
    http_service:
      server_uri: {{uri: "http://authz", cluster: backend, timeout: 0.5s}}
      path_prefix: /authz
      authorization_request:
        headers_to_add:
        - {{key: x-authz-from, value: "%REQ(:path)%"}}
      authorization_response:
        allowed_upstream_headers: {{patterns: [{{exact: x-authz-up}}, {{exact: x-authz-body}}]}}
        allowed_upstream_headers_to_append: {{patterns: [{{exact: x-authz-append}}]}}
        allowed_client_headers: {{patterns: [{{exact: x-authz-reason}}]}}
        allowed_client_headers_on_success: {{patterns: [{{exact: x-authz-client}}]}}
        dynamic_metadata_from_headers: {{patterns: [{{exact: x-authz-meta}}]}}
- name: ea_fm
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    failure_mode_allow: true
    failure_mode_allow_header_add: true
    encode_raw_headers: true
    http_service:
      server_uri: {{uri: "http://authz", cluster: backend, timeout: 0.5s}}
      path_override: /authz/error
- name: ea_shadow
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    shadow_mode: true
    http_service:
      server_uri: {{uri: "http://authz", cluster: backend, timeout: 0.5s}}
      path_prefix: /authz
      authorization_response:
        allowed_client_headers: {{patterns: [{{exact: x-authz-reason}}]}}
- name: ea_grpc
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    include_peer_certificate: true
    include_tls_session: true
    metadata_context_namespaces: [envoy.filters.http.ext_authz]
    route_metadata_context_namespaces: [ns]
    with_request_body: {{max_request_bytes: 4, allow_partial_message: true}}
    grpc_service:
      envoy_grpc: {{cluster_name: h2}}
      timeout: 0.5s
      initial_metadata:
      - {{key: x-from, value: "%REQ(:path)%"}}
      - {{key: x-token-bin, value: abc}}
- name: ea_grpc_raw
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    encode_raw_headers: true
    validate_mutations: true
    failure_mode_allow: true
    allowed_headers: {{patterns: [{{prefix: x-authz-}}]}}
    with_request_body: {{max_request_bytes: 100, pack_as_bytes: true}}
    grpc_service:
      envoy_grpc: {{cluster_name: h2, authority: authz.example, skip_envoy_headers: true}}
- name: rls
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
    domain: compat
    timeout: 0.5s
    enable_x_ratelimit_headers: DRAFT_VERSION_03
    enable_retry_after_header: true
    rate_limited_as_resource_exhausted: true
    response_headers_to_add:
    - header: {{key: x-rl-config, value: "%RESP(x-rls)%"}}
    rate_limit_service:
      grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
      transport_api_version: V3
- name: rls_filter
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
    domain: filter
    timeout: 0.5s
    failure_mode_deny: true
    status_on_error: {{code: 503}}
    rate_limited_status: {{code: 503}}
    disable_x_envoy_ratelimited_header: true
    metadata_namespace: rl_filter
    rate_limits:
    - actions: [{{request_headers: {{header_name: ":path", descriptor_key: path}}}}]
      hits_addend: {{number: 2, is_negative_hits: true}}
      limit: {{rate_limit: {{requests_per_unit: 5, unit: MINUTE}}}}
      x_ratelimit_option: DRAFT_VERSION_03
    - actions: [{{generic_key: {{descriptor_value: second}}}}]
    rate_limit_service:
      grpc_service: {{envoy_grpc: {{cluster_name: h2, authority: rls.example}}}}
- name: rls_fast
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
    domain: fast
    timeout: 0.2s
    filter_enforced: {{default_value: {{numerator: 0}}}}
    rate_limit_service:
      grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
- name: h2m
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config
    stat_prefix: h2m
    request_rules:
    - header: X-H2m-A
      on_header_present: {{key: a}}
    - header: x-h2m-n
      remove: true
      on_header_present: {{key: num, type: NUMBER}}
    - cookie: session
      on_header_present: {{key: s, metadata_namespace: h2m}}
    - header: x-h2m-missing
      on_header_missing: {{key: m, value: absent}}
    - header: ":path"
      on_header_present:
        key: p
        regex_value_rewrite: {{pattern: {{regex: "^/h2m/(\\w+).*$"}}, substitution: "\\1"}}
    - header: x-h2m-b64
      on_header_present: {{key: b, encode: BASE64}}
    - header: x-h2m-a
      on_header_present: {{key: last, metadata_namespace: h2m}}
    response_rules:
    - header: x-backend
      on_header_present: {{key: backend, metadata_namespace: h2m, type: NUMBER}}
- name: ep
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service:
      envoy_grpc: {{cluster_name: h2, authority: ep.example}}
      initial_metadata: [{{key: x-md, value: filter}}]
    message_timeout: 0.3s
    max_message_timeout: 1s
    stat_prefix: ep
    allow_mode_override: true
    metadata_options:
      forwarding_namespaces: {{untyped: [h2m, envoy.filters.http.header_to_metadata]}}
      receiving_namespaces: {{untyped: [ep]}}
- name: ep_open
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    failure_mode_allow: true
    message_timeout: 0.3s
    processing_mode: {{response_header_mode: SKIP}}
- name: ep_trailers
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    status_on_error: {{code: 503}}
    processing_mode: {{request_trailer_mode: SEND, response_trailer_mode: SEND}}
    mutation_rules: {{allow_all_routing: true, allow_envoy: true}}
    forward_rules: {{disallowed_headers: {{patterns: [{{exact: x-drop}}]}}}}
    disable_clear_route_cache: true
- name: ep_body
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    message_timeout: 0.3s
    processing_mode: {{request_body_mode: BUFFERED, response_body_mode: BUFFERED}}
    mutation_rules: {{allow_all_routing: true}}
- name: ep_skip
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    processing_mode:
      request_header_mode: SKIP
      response_header_mode: SKIP
      request_body_mode: BUFFERED
      response_body_mode: BUFFERED
- name: ep_stream
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    message_timeout: 0.3s
    processing_mode: {{request_body_mode: STREAMED, response_body_mode: STREAMED}}
- name: ep_duplex
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    message_timeout: 0.3s
    processing_mode:
      request_body_mode: FULL_DUPLEX_STREAMED
      response_body_mode: FULL_DUPLEX_STREAMED
      request_trailer_mode: SEND
      response_trailer_mode: SEND
- name: ep_partial
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}
    message_timeout: 0.3s
    processing_mode:
      request_body_mode: BUFFERED_PARTIAL
      response_body_mode: BUFFERED_PARTIAL
      request_trailer_mode: SEND
- name: hc
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: false
- name: hc_hdr
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: false
    headers: [{{name: x-hc, present_match: true}}]
- name: hc_clusters
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: false
    cluster_min_healthy_percentages: {{backend: {{value: 100}}, h2: {{value: 50.5}}}}
- name: hc_missing
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: false
    cluster_min_healthy_percentages: {{backend: {{value: 1}}, missing: {{value: 1}}}}
- name: hc_pass
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: true
- name: hc_cache
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: true
    cache_time: 3600s
- name: hc_cache_degraded
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck
    pass_through_mode: true
    cache_time: 3600s
- name: csrf
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy
    filter_enabled: {{default_value: {{numerator: 100}}}}
    additional_origins: [{{exact: allowed.example.com}}, {{suffix: .trusted.example.com}}]
- name: csrf_shadow
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy
    filter_enabled: {{default_value: {{numerator: 0}}}}
    shadow_enabled: {{default_value: {{numerator: 100}}}}
- name: ba
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuth
    users:
      inline_string: |-
        alice:{{SHA}}5en6G6MezRroT3XKqkdPOmY/BfQ=

        # nobody:{{SHA}}5en6G6MezRroT3XKqkdPOmY/BfQ=
        bob:{{SHA}}2jmj7l5rSw0yVb/vlWAYkK/YBwk=
        colons:{{SHA}}Jd0Lt3GPigtAKr++DiQLPn0y8fY=
    forward_username_header: X-User
    emit_dynamic_metadata: true
- name: ba_realm
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuth
    users: {{inline_string: "alice:{{SHA}}5en6G6MezRroT3XKqkdPOmY/BfQ="}}
    authentication_header: X-Credential
    allow_missing: true
    realm: 'the "compat" \realm'
- name: ak
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth
    credentials:
    - {{key: key-a, client: alice}}
    - {{key: key-b, client: bob}}
    key_sources:
    - {{header: X-Api-Key}}
    - {{query: api_key}}
    - {{cookie: session}}
    forwarding: {{header: X-Client, hide_credentials: true}}
- name: ak_plain
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth
    credentials: [{{key: key-a, client: alice}}]
    key_sources: [{{header: authorization}}]
- name: ak_empty
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth
- name: ss_cookie
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession
    stat_prefix: cookie
    session_state:
      name: envoy.http.stateful_session.cookie
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.stateful_session.cookie.v3.CookieBasedSessionState
        cookie:
          name: session
          path: /ss
          attributes: [{{name: SameSite, value: Lax}}, {{name: Secure}}]
- name: ss_timed
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession
    stat_prefix: timed
    session_state:
      name: envoy.http.stateful_session.cookie
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.stateful_session.cookie.v3.CookieBasedSessionState
        cookie: {{name: timed, ttl: 3600s}}
- name: ss_header
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession
    stat_prefix: header
    session_state:
      name: envoy.http.stateful_session.header
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.stateful_session.header.v3.HeaderBasedSessionState
        name: X-Session
- name: ss_strict
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession
    stat_prefix: strict
    strict: true
    session_state:
      name: envoy.http.stateful_session.header
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.stateful_session.header.v3.HeaderBasedSessionState
        name: x-session
- name: ss_envelope
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession
    stat_prefix: envelope
    session_state:
      name: envoy.http.stateful_session.envelope
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.http.stateful_session.envelope.v3.EnvelopeSessionState
        header: {{name: X-Token}}
- name: ss_none
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession
    stat_prefix: none
- name: jwt
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
    providers:
      p:
        issuer: https://issuer.example.com
        audiences: [api]
        local_jwks: {{inline_string: '{{"keys":[{{"kty":"oct","alg":"HS256","k":"Y29tcGF0LXNlY3JldA"}}]}}'}}
        forward_payload_header: x-jwt-payload
        claim_to_headers:
        - {{header_name: x-jwt-sub, claim_name: sub}}
        - {{header_name: x-jwt-n, claim_name: "n"}}
        - {{header_name: x-jwt-o, claim_path: [{{key: o}}]}}
        payload_in_metadata: payload
        normalize_payload_in_metadata: {{space_delimited_claims: [scope]}}
        header_in_metadata: header
        failed_status_in_metadata: failed
        jwt_cache_config: {{}}
      q:
        issuer: other
        from_headers: [{{name: x-other-jwt, value_prefix: "Token "}}]
        from_params: [jwt]
        forward: true
        local_jwks: {{inline_string: '{{"keys":[{{"kty":"oct","alg":"HS256","k":"Y29tcGF0LXNlY3JldA"}}]}}'}}
    rules:
    - match: {{prefix: /jwt/open}}
    - match: {{prefix: /jwt/any}}
      requires: {{requires_any: {{requirements: [{{provider_name: p}}, {{provider_name: q}}]}}}}
    - match: {{prefix: /jwt/all}}
      requires: {{requires_all: {{requirements: [{{provider_name: p}}, {{provider_name: q}}]}}}}
    - match: {{prefix: /jwt/missing}}
      requires: {{requires_any: {{requirements: [{{provider_name: p}}, {{allow_missing: {{}}}}]}}}}
    - match: {{prefix: /jwt/failed}}
      requires: {{allow_missing_or_failed: {{}}}}
    - match: {{prefix: /jwt/extract}}
      requires: {{extract_only_without_validation: {{}}}}
    - match: {{prefix: /jwt/aud}}
      requires: {{provider_and_audiences: {{provider_name: p, audiences: [web]}}}}
    - match: {{prefix: /jwt/}}
      requires: {{provider_name: p}}
    requirement_map:
      strict: {{provider_name: p}}
      lenient: {{allow_missing: {{}}}}
    bypass_cors_preflight: true
- name: jwt_strip
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
    stat_prefix: strip.
    strip_failure_response: true
    providers:
      p:
        issuer: https://issuer.example.com
        local_jwks: {{inline_string: '{{"keys":[{{"kty":"oct","alg":"HS256","k":"Y29tcGF0LXNlY3JldA"}}]}}'}}
    rules:
    - match: {{prefix: /}}
      requires: {{provider_name: p}}
- name: jwt_remote
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
    stat_prefix: remote.
    providers:
      r:
        issuer: https://remote.example.com
        remote_jwks: {{http_uri: {{uri: "http://jwks.example.com/jwks", cluster: backend, timeout: 1s}}}}
        payload_in_metadata: remote
      r_unavailable:
        issuer: https://remote.example.com
        remote_jwks:
          http_uri: {{uri: "http://jwks.example.com/degraded", cluster: backend, timeout: 1s}}
          retry_policy:
            num_retries: 2
            retry_back_off: {{base_interval: 0.01s, max_interval: 0.02s}}
            per_try_timeout: 0.5s
      r_invalid:
        issuer: https://remote.example.com
        remote_jwks: {{http_uri: {{uri: "http://jwks.example.com/jwks/invalid", cluster: backend, timeout: 1s}}}}
      r_empty:
        issuer: https://remote.example.com
        remote_jwks: {{http_uri: {{uri: "http://jwks.example.com/jwks/empty", cluster: backend, timeout: 1s}}}}
      r_no_cluster:
        issuer: https://remote.example.com
        remote_jwks: {{http_uri: {{uri: "http://jwks.example.com/jwks", cluster: missing, timeout: 1s}}}}
      r_body:
        issuer: https://remote.example.com
        remote_jwks: {{http_uri: {{uri: "http://jwks.example.com/jwks", cluster: backend, timeout: 1s}}}}
    rules:
    - match: {{prefix: /jwt-remote/ok}}
      requires: {{provider_name: r}}
    - match: {{prefix: /jwt-remote/unavailable}}
      requires: {{provider_name: r_unavailable}}
    - match: {{prefix: /jwt-remote/invalid}}
      requires: {{provider_name: r_invalid}}
    - match: {{prefix: /jwt-remote/empty}}
      requires: {{provider_name: r_empty}}
    - match: {{prefix: /jwt-remote/no-cluster}}
      requires: {{provider_name: r_no_cluster}}
    - match: {{prefix: /jwt-remote/body}}
      requires: {{provider_name: r_body}}
- name: grpc_web
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb
- name: transcoder
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_json_transcoder.v3.GrpcJsonTranscoder
    proto_descriptor: {transcoder_descriptor}
    services: [hcmv2.test.Library]
    convert_grpc_status: true
- name: gs_all
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig
    emit_filter_state: true
    stats_for_all_methods: true
- name: gs_list
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig
    replace_dots_in_grpc_service_name: true
    individual_method_stats_allowlist:
      services:
      - name: list.S
        method_names: [grpc, echo]
- name: gs_none
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig
    emit_filter_state: true
    enable_upstream_stats: true
- name: fault
  disabled: true
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
    abort:
      header_abort: {{}}
      percentage: {{numerator: 100}}
      response_headers_to_add:
      - header: {{key: x-fault, value: "%REQ(x-in)% %RESPONSE_CODE% %RESPONSE_FLAGS%"}}
    delay:
      header_delay: {{}}
      percentage: {{numerator: 100}}
    filter_metadata: {{level: filter}}
{filters}
- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router{router}
    strict_check_headers: [x-envoy-retry-on, x-envoy-max-retries]
    upstream_log:
    - name: upstream
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
        path: {access_log}.upstream.log
        log_format:
          text_format_source:
            inline_string: {upstream_log_format:?}"#
  );
  let pad = " ".repeat(indent);
  yaml
    .lines()
    .map(|l| format!("{pad}{l}"))
    .collect::<Vec<_>>()
    .join("\n")
}

/// What makes a cluster's upstream connections HTTP/2, as YAML 4 spaces in.
const HTTP2_CLUSTER: &str = r#"    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {http2_protocol_options: {}}
"#;

/// What makes a cluster's upstream connections take the HTTP version ALPN negotiates.
const AUTO_CLUSTER: &str = r#"    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        auto_config: {}
"#;

fn config_yaml(
  dir: &Path,
  v1: u16,
  v2: u16,
  admin: u16,
  backend: &Backend,
  load_globally: bool,
  additions: Additions,
) -> String {
  let collector = backend.collector_port;
  let (backend, tcp, h2) = (backend.port, backend.tcp_port, backend.h2_port);
  let (mut v1_listen, mut v2_listen) = (v1, v2);
  let (mut server_tls, mut tls_clients, mut tls_client_clusters) =
    (String::new(), String::new(), String::new());
  let cert = |name: &str| {
    let path = dir.join(name);
    std::fs::write(&path, CERTS.iter().find(|(n, _)| *n == name).unwrap().1).unwrap();
    path.display().to_string()
  };
  let (mut tls_fronts, mut tls_clusters) = (String::new(), String::new());
  if additions.tls_upstreams {
    let (server, server_key) = (cert("server.pem"), cert("server.key"));
    // The front's ALPN protocols pick the version of an `auto_config` cluster.
    for (name, to, http2, alpn) in [
      ("tls", "backend", "", ""),
      ("tls_h2", "h2", HTTP2_CLUSTER, ""),
      ("tls_auto_h2", "h2", AUTO_CLUSTER, "[h2, http/1.1]"),
      ("tls_auto_http11", "backend", AUTO_CLUSTER, "[http/1.1]"),
      ("tls_auto_none", "backend", AUTO_CLUSTER, ""),
    ] {
      let alpn = match alpn {
        "" => String::new(),
        list => format!("\n            alpn_protocols: {list}"),
      };
      let port = free_port();
      tls_fronts.push_str(&format!(
        r#"  - name: {name}_front
    address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:{alpn}
            tls_certificates:
            - certificate_chain: {{filename: {server}}}
              private_key: {{filename: {server_key}}}
      filters:
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: {name}_front
          cluster: {to}
"#
      ));
      tls_clusters.push_str(&format!(
        r#"  - name: {name}
    type: STATIC
{http2}    load_assignment:
      cluster_name: {name}
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}}
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
"#
      ));
    }
  }
  let (tls_fronts, tls_clusters) = (tls_fronts.trim_end(), tls_clusters.trim_end());
  if additions.mtls {
    let (ca, server, server_key) = (cert("ca.pem"), cert("server.pem"), cert("server.key"));
    let (client, client_key) = (cert("client.pem"), cert("client.key"));
    server_tls = format!(
      "transport_socket: {{name: envoy.transport_sockets.tls, typed_config: {{\"@type\": \
       type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext, \
       require_client_certificate: true, common_tls_context: {{tls_certificates: \
       [{{certificate_chain: {{filename: {server}}}, private_key: {{filename: {server_key}}}}}], \
       validation_context: {{trusted_ca: {{filename: {ca}}}}}}}}}}}\n      "
    );
    for (name, port) in [("v1", v1), ("v2", v2)] {
      let inner = free_port();
      if name == "v1" {
        v1_listen = inner;
      } else {
        v2_listen = inner;
      }
      tls_clients.push_str(&format!(
        r#"  - name: {name}_tls_client
    address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: {name}_tls_client
          cluster: {name}_mtls
"#
      ));
      tls_client_clusters.push_str(&format!(
        r#"  - name: {name}_mtls
    type: STATIC
    load_assignment:
      cluster_name: {name}_mtls
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {inner}}}}}
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        common_tls_context:
          tls_certificates:
          - certificate_chain: {{filename: {client}}}
            private_key: {{filename: {client_key}}}
"#
      ));
    }
  }
  let tls_clients = tls_clients.trim_end();
  let tls_client_clusters = tls_client_clusters.trim_end();
  let secrets = match additions.secrets {
    "" => String::new(),
    items => format!("  secrets:\n{items}\n"),
  };
  let outlier_clusters: String = ["v1", "v2"]
    .iter()
    .map(|name| {
      format!(
        r#"  - name: outlier_{name}
    type: STATIC
    common_lb_config: {{healthy_panic_threshold: {{value: 0}}}}
    outlier_detection: {{consecutive_5xx: 2, interval: 60s, base_ejection_time: 60s, max_ejection_percent: 100}}
    load_assignment:
      cluster_name: outlier_{name}
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
"#
      )
    })
    .collect();
  let outlier_clusters = outlier_clusters.trim_end();
  let v1_hcm = hcm_yaml(
    10,
    "v1",
    "hcm_v2_recorder_v1",
    &dir.join("v1.trace").display().to_string(),
    &dir.join("v1.access").display().to_string(),
    additions,
  );
  let v2_hcm = hcm_yaml(
    12,
    "v2",
    "hcm_v2_recorder_v2",
    &dir.join("v2.trace").display().to_string(),
    &dir.join("v2.access").display().to_string(),
    additions,
  );
  let mut listener_filters = if additions.proxy_protocol {
    "listener_filters: [{name: envoy.filters.listener.proxy_protocol, typed_config: {\"@type\": \
     type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol}}]\n    "
      .to_string()
  } else {
    String::new()
  };
  if !additions.listener.is_empty() {
    listener_filters.push_str(&format!("{}\n    ", additions.listener));
  }
  // A subscription needs the node's ID and cluster, which `add_user_agent` and
  // `proxy_status_config.use_node_id` name.
  let node = "node: {id: compat-node, cluster: compat-cluster}";
  format!(
    r#"
{node}
admin:
  address: {{socket_address: {{address: 127.0.0.1, port_value: {admin}}}}}
static_resources:
  listeners:
  - name: v1
    address: {{socket_address: {{address: 127.0.0.1, port_value: {v1_listen}}}}}
    {listener_filters}filter_chains:
    - name: compat-chain
      {server_tls}filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
{v1_hcm}
  - name: v2
    address: {{socket_address: {{address: 127.0.0.1, port_value: {v2_listen}}}}}
    {listener_filters}filter_chains:
    - name: compat-chain
      {server_tls}filters:
      - name: hcm_v2
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter
          dynamic_module_config: {{name: hcm_v2, load_globally: {load_globally}}}
          filter_name: hcm_v2
          terminal_filter: true
          filter_config:
{v2_hcm}
{tls_clients}
{tls_fronts}
{secrets}  clusters:
{tls_client_clusters}
{tls_clusters}
{outlier_clusters}
  - name: backend
    type: STATIC
    load_assignment:
      cluster_name: backend
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: collector
    type: STATIC
    load_assignment:
      cluster_name: collector
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {collector}}}}}
  - name: proxied
    type: STATIC
    upstream_bind_config: {{source_address: {{address: 127.0.0.3, port_value: 0}}}}
    transport_socket:
      name: envoy.transport_sockets.upstream_proxy_protocol
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport
        config: {{version: V1}}
        transport_socket:
          name: envoy.transport_sockets.raw_buffer
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer
    load_assignment:
      cluster_name: proxied
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: sticky
    type: STATIC
    load_assignment:
      cluster_name: sticky
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
  - name: hashed
    type: STATIC
    lb_policy: RING_HASH
    common_lb_config: {{consistent_hashing_lb_config: {{use_hostname_for_hashing: true}}}}
    load_assignment:
      cluster_name: hashed
      endpoints:
      - lb_endpoints:
        - endpoint:
            hostname: alpha
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
        - endpoint:
            hostname: beta
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
        - endpoint:
            hostname: gamma
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: subsets
    type: STATIC
    lb_subset_config:
      fallback_policy: NO_FALLBACK
      subset_selectors: [{{keys: [version]}}]
    load_assignment:
      cluster_name: subsets
      endpoints:
      - lb_endpoints:
        - endpoint:
            hostname: one
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
          metadata: {{filter_metadata: {{envoy.lb: {{version: v1}}}}}}
        - endpoint:
            hostname: two
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
          metadata: {{filter_metadata: {{envoy.lb: {{version: v2}}}}}}
  - name: guarded
    type: STATIC
    circuit_breakers:
      thresholds: [{{priority: HIGH, max_pending_requests: 0}}]
    load_assignment:
      cluster_name: guarded
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: limited
    type: STATIC
    circuit_breakers:
      thresholds: [{{max_requests: 2}}]
    load_assignment:
      cluster_name: limited
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: budgeted
    type: STATIC
    circuit_breakers:
      thresholds: [{{retry_budget: {{budget_percent: {{value: 0}}, min_retry_concurrency: 0}}}}]
    load_assignment:
      cluster_name: budgeted
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: canaries
    type: STATIC
    lb_policy: RING_HASH
    common_lb_config: {{consistent_hashing_lb_config: {{use_hostname_for_hashing: true}}}}
    load_assignment:
      cluster_name: canaries
      endpoints:
      - lb_endpoints:
        - endpoint:
            hostname: stable
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
        - endpoint:
            hostname: canary
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
          metadata: {{filter_metadata: {{envoy.lb: {{canary: true}}}}}}
  - name: hashed_one
    type: STATIC
    lb_policy: RING_HASH
    load_assignment:
      cluster_name: hashed_one
      endpoints:
      - lb_endpoints:
        - endpoint:
            hostname: solo
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: dead
    type: STATIC
    load_assignment:
      cluster_name: dead
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
  - name: pair
    type: STATIC
    lb_policy: RING_HASH
    common_lb_config: {{consistent_hashing_lb_config: {{use_hostname_for_hashing: true}}}}
    load_assignment:
      cluster_name: pair
      endpoints:
      - lb_endpoints:
        - endpoint:
            hostname: dead
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
        - endpoint:
            hostname: live
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: empty
    type: STATIC
    load_assignment: {{cluster_name: empty}}
  - name: tiers
    type: STATIC
    load_assignment:
      cluster_name: tiers
      endpoints:
      - priority: 0
        lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
      - priority: 1
        lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: tiers_dead
    type: STATIC
    load_assignment:
      cluster_name: tiers_dead
      endpoints:
      - priority: 0
        lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
      - priority: 1
        lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.2, port_value: 1}}}}
  - name: tcp_echo
    type: STATIC
    load_assignment:
      cluster_name: tcp_echo
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {tcp}}}}}
  - name: fresh
    type: STATIC
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        common_http_protocol_options: {{max_requests_per_connection: 1}}
        explicit_http_config: {{http_protocol_options: {{}}}}
    load_assignment:
      cluster_name: fresh
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {backend}}}}}
  - name: h2
    type: STATIC
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {{http2_protocol_options: {{}}}}
    load_assignment:
      cluster_name: h2
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {h2}}}}}
  - name: tiers_h2
    type: STATIC
{HTTP2_CLUSTER}    load_assignment:
      cluster_name: tiers_h2
      endpoints:
      - priority: 0
        lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {h2}}}}}
      - priority: 1
        lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
  - name: h2dead
    type: STATIC
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {{http2_protocol_options: {{}}}}
    load_assignment:
      cluster_name: h2dead
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: 1}}}}
{runtime}{overload}"#,
    runtime = if additions.runtime.is_empty() {
      String::new()
    } else {
      format!(
        "layered_runtime:\n  layers:\n  - name: static\n    static_layer: {}\n",
        additions.runtime
      )
    },
    overload = if additions.overload.is_empty() {
      String::new()
    } else {
      format!(
        r#"overload_manager:
  refresh_interval: 0.05s
  resource_monitors:
  - name: envoy.resource_monitors.injected_resource
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.resource_monitors.injected_resource.v3.InjectedResourceConfig
      filename: {}
{}
"#,
        dir.join("pressure").display(),
        additions.overload
      )
    }
  )
}

/// One write to the connection and the number of responses to read after it.
pub struct Step {
  pub send: Vec<u8>,
  pub responses: usize,
  pub head: bool,
  /// A `CONNECT`, whose 2xx response opens a tunnel instead of having a body.
  pub connect: bool,
  /// How long the client waits after reading the responses.
  pub wait: Duration,
  /// Requests that go at once on streams of an HTTP/2 connection, instead of `send`.
  pub h2: Vec<H2Request>,
  /// How long the client waits for the responses to `h2`.
  pub h2_timeout: Duration,
  /// The HTTP/2 client keeps reading as it waits, as a client that answers `PING`s does.
  pub awake: bool,
  /// The window the HTTP/2 client gives each stream, which it never opens again.
  pub h2_window: Option<u32>,
  /// The client's view of the frames it was sent tells how the headers of each stream are coded.
  pub coding: bool,
  /// Instead of anything the client does: the value that the generic secret `dynamic` of the
  /// listener gets, before the steps after this one run on a connection of their own.
  pub secret: Option<String>,
  /// The step and the ones after it run on a new connection.
  pub alone: bool,
}

impl Step {
  pub fn new(send: &[u8]) -> Self {
    Self {
      send: send.to_vec(),
      responses: 1,
      head: send.starts_with(b"HEAD "),
      connect: send.starts_with(b"CONNECT "),
      wait: Duration::ZERO,
      h2: Vec::new(),
      h2_timeout: IO_TIMEOUT,
      awake: false,
      h2_window: None,
      coding: false,
      secret: None,
      alone: false,
    }
  }

  /// The step and the ones after it run on a new connection, as a step after a response that
  /// closes the connection must.
  pub fn alone(mut self) -> Self {
    self.alone = true;
    self
  }

  /// The generic secret `dynamic` of the listener becomes `value`, and the steps after this one
  /// run on a connection of their own.
  pub fn secret(value: &str) -> Self {
    Self {
      secret: Some(value.to_string()),
      ..Self::new(b"")
    }
  }

  /// The client's view tells how the response headers of each HTTP/2 stream are coded.
  pub fn coding(mut self) -> Self {
    self.coding = true;
    self
  }

  /// HTTP/2 requests with prior knowledge, each on its own stream at once.
  pub fn h2(requests: Vec<H2Request>) -> Self {
    Self {
      responses: requests.len(),
      h2: requests,
      ..Self::new(b"")
    }
  }

  pub fn wait(mut self, wait: Duration) -> Self {
    self.wait = wait;
    self
  }

  pub fn awake(mut self) -> Self {
    self.awake = true;
    self
  }

  pub fn h2_timeout(mut self, timeout: Duration) -> Self {
    self.h2_timeout = timeout;
    self
  }

  pub fn h2_window(mut self, window: u32) -> Self {
    self.h2_window = Some(window);
    self
  }

  pub fn responses(mut self, n: usize) -> Self {
    self.responses = n;
    self
  }
}

/// What the client saw on one connection.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClientView {
  pub responses: Vec<String>,
  /// Bytes after the last expected response, or how the connection ended.
  pub end: String,
}

/// What a step sends, with the backend's address where a case marked it: `@HOST@` is the address,
/// `@LP(..)@` what is in it after a byte with its length, and `@B64(..)@` the base64 of what is in
/// it. The marks nest.
pub fn with_backend(send: &[u8], backend: u16) -> Vec<u8> {
  use base64::Engine;
  let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
  let mut out = send.to_vec();
  while let Some(at) = find(&out, b"@HOST@") {
    out.splice(at .. at + 6, format!("127.0.0.1:{backend}").into_bytes());
  }
  // The first mark to end is one with no mark in it.
  while let Some(end) = find(&out, b")@") {
    let Some((start, base64)) = [(&b"@LP("[..], false), (&b"@B64("[..], true)]
      .into_iter()
      .filter_map(|(mark, base64)| {
        let at = out[.. end].windows(mark.len()).rposition(|w| w == mark)?;
        Some((at, at + mark.len(), base64))
      })
      .max()
      .map(|(at, inner, base64)| ((at, inner), base64))
    else {
      break;
    };
    let inner = &out[start.1 .. end];
    let with = if base64 {
      base64::engine::general_purpose::STANDARD
        .encode(inner)
        .into_bytes()
    } else {
      [&[inner.len() as u8][..], inner].concat()
    };
    out.splice(start.0 .. end + 2, with);
  }
  out
}

/// Runs the steps on a new connection to `port`.
pub fn run_client(port: u16, steps: &[Step]) -> ClientView {
  run_client_with(port, steps, None)
}

/// Runs the steps on a new connection to `port`; with `backend`, what they send names it as
/// `with_backend` says.
pub fn run_client_with(port: u16, steps: &[Step], backend: Option<u16>) -> ClientView {
  let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
  if steps.first().is_some_and(|s| !s.h2.is_empty()) {
    let mut client = H2Client::with_window(conn, steps[0].h2_window);
    let mut responses = Vec::new();
    for step in steps {
      responses.extend(client.exchange(&step.h2, step.h2_timeout));
      if step.awake {
        client.awake(step.wait);
      } else {
        std::thread::sleep(step.wait);
      }
    }
    let end = client.end(Duration::from_millis(300));
    return ClientView { responses, end };
  }
  conn.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
  let mut buf = Vec::new();
  let mut responses = Vec::new();
  'steps: for step in steps {
    let send = match backend {
      Some(port) if step.send.contains(&b'@') => &with_backend(&step.send, port),
      _ => &step.send,
    };
    if conn.write_all(send).is_err() {
      responses.push("<write failed>".to_string());
      break;
    }
    for _ in 0 .. step.responses {
      match read_response(&mut conn, &mut buf, step.head, step.connect) {
        Ok(r) => responses.push(r),
        Err(e) => {
          responses.push(e);
          break 'steps;
        },
      }
    }
    std::thread::sleep(step.wait);
  }
  conn
    .set_read_timeout(Some(Duration::from_millis(300)))
    .unwrap();
  let end = loop {
    let mut chunk = [0u8; 4096];
    match conn.read(&mut chunk) {
      Ok(0) => break "closed".to_string(),
      Ok(n) => buf.extend_from_slice(&chunk[.. n]),
      Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
        break "open".to_string()
      },
      Err(e) if e.kind() == ErrorKind::ConnectionReset => break "reset".to_string(),
      Err(e) => break format!("error: {e}"),
    }
  };
  let _ = conn.shutdown(Shutdown::Both);
  let end = if steps
    .first()
    .is_some_and(|s| s.send.starts_with(H2_PREFACE))
  {
    format!(
      "{end} after {}",
      h2_frames(&buf, steps.iter().any(|s| s.coding))
    )
  } else if buf.is_empty() {
    end
  } else {
    format!("{end} after extra bytes {:?}", mask_raw_head(&buf))
  };
  ClientView { responses, end }
}

/// Raw response bytes with the values of the headers that vary from run to run masked, as they
/// are in a response that is read.
fn mask_raw_head(raw: &[u8]) -> String {
  String::from_utf8_lossy(raw)
    .split("\r\n")
    .map(|line| match line.split_once(':') {
      Some((name, _))
        if name.eq_ignore_ascii_case("date")
          || name.eq_ignore_ascii_case("x-envoy-upstream-service-time") =>
      {
        format!("{name}: *")
      },
      _ => line.to_string(),
    })
    .collect::<Vec<_>>()
    .join("\r\n")
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// What the HTTP/2 frames in `bytes` are, but for their settings and window updates, which
/// Envoy's codec and HCM v2's frame differently: how many `PING`s that are no acks, each `GOAWAY`
/// and `RST_STREAM` with its error code, and for each stream with a response whether its
/// `HEADERS` came, how many bytes of `DATA`, and whether it ended. With `coding`, also how its
/// `HEADERS` have the value of `server: envoy`, if they have it and not its place in the HPACK
/// table: as it is, or Huffman coded.
fn h2_frames(mut bytes: &[u8], coding: bool) -> String {
  let mut pings = 0;
  let mut acks = 0;
  let mut rest = String::new();
  let mut streams: Vec<(u32, usize, usize, bool, &str)> = Vec::new();
  while bytes.len() >= 9 {
    let len = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
    let (kind, flags) = (bytes[3], bytes[4]);
    let stream = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;
    let payload = &bytes[9 .. (9 + len).min(bytes.len())];
    let code = |at: usize| {
      payload
        .get(at .. at + 4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
    };
    match kind {
      0 | 1 => {
        let at = match streams.iter().position(|s| s.0 == stream) {
          Some(at) => at,
          None => {
            streams.push((stream, 0, 0, false, ""));
            streams.len() - 1
          },
        };
        streams[at].1 += usize::from(kind == 1);
        streams[at].2 += if kind == 0 { len } else { 0 };
        streams[at].3 |= flags & 1 != 0;
        if kind == 1 && coding {
          let has = |s: &[u8]| payload.windows(s.len()).any(|w| w == s);
          if has(b"\x05envoy") {
            streams[at].4 = " with `server` as it is";
          } else if has(b"\x84\x2d\x5d\xcf\xeb") {
            streams[at].4 = " with `server` Huffman coded";
          }
        }
      },
      3 => rest.push_str(&format!(" RST_STREAM({stream}, {:?})", code(0))),
      6 if flags & 1 == 0 => pings += 1,
      6 => acks += 1,
      7 => rest.push_str(&format!(" GOAWAY({:?})", code(4))),
      _ => {},
    }
    bytes = &bytes[(9 + len).min(bytes.len()) ..];
  }
  for (stream, heads, data, end, server) in streams {
    rest.push_str(&format!(
      " stream {stream}: {heads} HEADERS{server}, {data} of DATA{}",
      if end { ", ended" } else { "" }
    ));
  }
  if acks > 0 {
    rest.insert_str(0, &format!(", {acks} answered"));
  }
  format!("PINGs {pings}{rest}")
}

fn more(conn: &mut TcpStream, buf: &mut Vec<u8>) -> Result<bool, String> {
  let mut chunk = [0u8; 4096];
  match conn.read(&mut chunk) {
    Ok(0) => Ok(false),
    Ok(n) => {
      buf.extend_from_slice(&chunk[.. n]);
      Ok(true)
    },
    Err(e) if e.kind() == ErrorKind::ConnectionReset => Ok(false),
    Err(e) => Err(format!("<read error: {e}>")),
  }
}

/// Reads one response, after any interim `1xx` responses, and renders them with run-specific
/// values replaced.
fn read_response(
  conn: &mut TcpStream,
  buf: &mut Vec<u8>,
  head: bool,
  connect: bool,
) -> Result<String, String> {
  let mut interim = String::new();
  loop {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(buf) {
      Ok(httparse::Status::Complete(n)) => {
        let code = resp.code.unwrap_or(0);
        let mut rendered = format!(
          "HTTP/1.{} {} {}\r\n",
          resp.version.unwrap_or(1),
          code,
          resp.reason.unwrap_or("")
        );
        let mut length = None;
        let mut chunked = false;
        let mut encoding = None;
        for h in resp.headers.iter() {
          let name = h.name.to_ascii_lowercase();
          let value = String::from_utf8_lossy(h.value).to_string();
          match name.as_str() {
            "content-length" => length = value.parse::<usize>().ok(),
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "content-encoding" => encoding = Some(value.clone()),
            _ => {},
          }
          let shown = match name.as_str() {
            "date" | "x-envoy-upstream-service-time" => "*".to_string(),
            "x-request-id" => masked_request_id(&value),
            // A cookie a hash policy generates hashes the connection's addresses.
            "set-cookie" => match oauth2_cookie(&generated_cookie(&value)) {
              Some(cookie) => cookie,
              None => continue,
            },
            "location" => oauth2_location(&value),
            _ => value,
          };
          rendered.push_str(&format!("{}: {shown}\r\n", h.name));
        }
        rendered.push_str("\r\n");
        buf.drain(.. n);
        if (100 .. 200).contains(&code) && code != 101 {
          interim.push_str(&rendered);
          continue;
        }
        let bodiless = head
          || code == 204
          || code == 304
          || (100 .. 200).contains(&code)
          || (connect && (200 .. 300).contains(&code));
        let body = if bodiless {
          Vec::new()
        } else if chunked {
          read_chunked(conn, buf)?
        } else if let Some(length) = length {
          while buf.len() < length {
            if !more(conn, buf)? {
              return Err(format!("{rendered}<closed after {} body bytes>", buf.len()));
            }
          }
          buf.drain(.. length).collect()
        } else {
          while more(conn, buf)? {}
          std::mem::take(buf)
        };
        // Compressors differ in the bytes they write, but not in what those decode to.
        match encoding.and_then(|e| coding::decoded(&e, &body)) {
          Some(decoded) if !body.is_empty() => rendered.push_str(&decoded),
          _ => rendered.push_str(&String::from_utf8_lossy(&body)),
        }
        return Ok(interim + &rendered);
      },
      Ok(httparse::Status::Partial) => {
        if !more(conn, buf)? {
          return Err(
            if buf.is_empty() {
              "<closed>".to_string()
            } else {
              format!("<closed in headers: {:?}>", String::from_utf8_lossy(buf))
            },
          );
        }
      },
      Err(e) => return Err(format!("<bad response {e}: {:?}>", mask_raw_head(buf))),
    }
  }
}

fn read_chunked(conn: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Vec<u8>, String> {
  let mut body = Vec::new();
  loop {
    let size = loop {
      if let Ok(httparse::Status::Complete((n, size))) = httparse::parse_chunk_size(buf) {
        buf.drain(.. n);
        break size as usize;
      }
      if !more(conn, buf)? {
        return Err("<closed in chunk size>".to_string());
      }
    };
    if size == 0 {
      // Trailers, if any, then an empty line. They are kept after the body as they came.
      loop {
        if let Some(end) = buf.windows(2).position(|w| w == b"\r\n") {
          let line: Vec<u8> = buf.drain(.. end + 2).collect();
          if end == 0 {
            return Ok(body);
          }
          body.extend_from_slice(b"<trailer ");
          body.extend_from_slice(&line[.. end]);
          body.push(b'>');
        } else if !more(conn, buf)? {
          return Err("<closed in last chunk>".to_string());
        }
      }
    }
    while buf.len() < size + 2 {
      if !more(conn, buf)? {
        return Err("<closed in chunk>".to_string());
      }
    }
    body.extend_from_slice(&buf[.. size]);
    buf.drain(.. size + 2);
  }
}

/// The `sec-websocket-key` the compatibility tests send.
pub const CLIENT_WEBSOCKET_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Renders a request the backend received with run-specific values replaced.
/// Durations depend on timing; whether a stream has them does not.
fn mask_durations(line: &str) -> String {
  let mut out = String::with_capacity(line.len());
  let mut rest = line;
  while let Some(i) = [
    " d=", " rq=", " rqtx=", " rs=", " rstx=", "\"rs\":", " cd=", " cdh=", " cdc=", " cdu=",
    " rrt=", " prd=",
  ]
  .iter()
  .filter_map(|m| rest.find(m).map(|at| at + m.len()))
  .min()
  {
    out.push_str(&rest[.. i]);
    rest = &rest[i ..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
      out.push('N');
      rest = &rest[digits ..];
    }
  }
  out.push_str(rest);
  out
}

/// [`generated_cookie`], [`oauth2_cookie`] and [`oauth2_location`] for the headers in a recorder
/// line, where quotes are escaped and headers are separated by `, `.
fn mask_traced_cookies(line: &str) -> String {
  // Where the header whose value starts at `from` ends: at the `, ` before the next header, or at
  // the `]` that ends the headers.
  let value_end = |text: &str, from: usize| {
    let mut i = from;
    while i < text.len() {
      let rest = &text[i ..];
      if rest.starts_with(']') {
        return i;
      }
      if let Some(next) = rest.strip_prefix(", ") {
        let name = next.find(": ").map(|n| &next[.. n]).filter(|n| {
          !n.is_empty()
            && n
              .bytes()
              .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b':')
        });
        if name.is_some() {
          return i;
        }
      }
      i += rest.chars().next().map_or(1, char::len_utf8);
    }
    text.len()
  };
  let mut out = String::new();
  let mut rest = line;
  loop {
    let found = ["set-cookie: ", "location: "]
      .iter()
      .filter_map(|name| Some((rest.find(name)?, *name)))
      .min();
    let Some((i, name)) = found else { break };
    let (head, tail) = rest.split_at(i);
    let end = value_end(tail, name.len());
    let value = tail[name.len() .. end].replace("\\\"", "\"");
    let masked = match name {
      "location: " => Some(oauth2_location(&value)),
      _ => oauth2_cookie(&generated_cookie(&value)),
    };
    rest = &tail[end ..];
    match masked {
      Some(masked) => {
        out.push_str(head);
        out.push_str(name);
        out.push_str(&masked.replace('"', "\\\""));
      },
      // The header is left out with the separator before it, or after it if it is the first.
      None => match head.strip_suffix(", ") {
        Some(head) => out.push_str(head),
        None => {
          out.push_str(head);
          rest = rest.strip_prefix(", ").unwrap_or(rest);
        },
      },
    }
  }
  out.push_str(rest);
  out
}

pub(crate) fn generated_cookie(value: &str) -> String {
  match value.split_once("=\"") {
    Some((name, rest))
      if rest.len() > 17
        && rest.as_bytes()[16] == b'"'
        && rest[.. 16].bytes().all(|c| c.is_ascii_hexdigit()) =>
    {
      format!("{name}=\"*\"{}", &rest[17 ..])
    },
    _ => value.to_string(),
  }
}

/// A request header that has [`normalize_request`] sort the cookies of the request, which the
/// OAuth2 filter of Envoy puts in an order that differs from run to run.
pub const OAUTH2_COOKIE_ORDER: &str = "x-cookies-in-any-order";

/// The ID of the OAuth2 flows that the cases start themselves, which [`oauth2_cookie`] shows.
pub const OAUTH2_FLOW_ID: &str = "0123456789abcdef";

/// An OAuth2 filter's `set-cookie` with what differs from run to run masked: the ID of a flow it
/// starts, what it encrypts or signs, and when its tokens expire. `None` for the nonce and code
/// verifier cookies without a flow ID, which Envoy still sets for filters of older versions and
/// HCM v2 does not.
pub(crate) fn oauth2_cookie(value: &str) -> Option<String> {
  let Some((name, rest)) = value.split_once('=') else {
    return Some(value.to_string());
  };
  if name == "OauthNonce" || name == "CodeVerifier" {
    return None;
  }
  let (cookie, attributes) = rest.split_at(rest.find(';').unwrap_or(rest.len()));
  let flow = |base: &str| {
    name
      .strip_prefix(base)
      .and_then(|n| n.strip_prefix('.'))
      .filter(|id| id.len() == 16 && id.bytes().all(|c| c.is_ascii_hexdigit()))
      .filter(|id| *id != OAUTH2_FLOW_ID)
      .map(|_| format!("{base}.*"))
  };
  let token_chunk = |base: &str| {
    name
      .strip_prefix(base)
      .and_then(|n| n.strip_prefix('_'))
      .is_some_and(|i| i.bytes().all(|c| c.is_ascii_digit()))
  };
  let masked_name = flow("OauthNonce").or_else(|| flow("CodeVerifier"));
  let cookie = if cookie == "deleted" {
    cookie
  } else if masked_name.is_some()
    || cookie.starts_with("gcm.")
    || name == "OauthHMAC"
    || name == "OauthExpires"
    || ["BearerToken", "IdToken", "RefreshToken", "__Secure-Bearer"]
      .iter()
      .any(|base| token_chunk(base))
  {
    "*"
  } else {
    cookie
  };
  Some(format!(
    "{}={cookie}{attributes}",
    masked_name.as_deref().unwrap_or(name)
  ))
}

/// The `location` of an OAuth2 filter's redirect to its authorization server with what differs
/// from run to run masked: the code challenge, and the CSRF token and flow ID of the state, which
/// is shown as the JSON it encodes.
pub(crate) fn oauth2_location(value: &str) -> String {
  let Some((url, query)) = value.split_once('?') else {
    return value.to_string();
  };
  if !query.contains("code_challenge=") {
    return value.to_string();
  }
  let params: Vec<String> = query
    .split('&')
    .map(|param| match param.split_once('=') {
      Some(("code_challenge", _)) => "code_challenge=*".to_string(),
      Some(("state", state)) => {
        use base64::Engine;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
          .decode(state)
          .ok()
          .and_then(|json| serde_json::from_slice::<serde_json::Value>(&json).ok());
        match decoded {
          Some(serde_json::Value::Object(mut fields)) => {
            for key in ["csrf_token", "flow_id"] {
              if let Some(v) = fields.get_mut(key) {
                *v = serde_json::Value::String("*".to_string());
              }
            }
            format!("state={}", serde_json::Value::Object(fields))
          },
          _ => param.to_string(),
        }
      },
      _ => param.to_string(),
    })
    .collect();
  format!("{url}?{}", params.join("&"))
}

/// A request ID, which differs from run to run, with only the trace reason a UUID carries: `*` and
/// its 15th character.
pub fn masked_request_id(id: &str) -> String {
  match id.as_bytes().get(14) {
    Some(reason) if id.len() == 36 => format!("*{}", *reason as char),
    _ => "*".to_string(),
  }
}

/// What an AWS signature has of the second it is made in: the `x-amz-date`, the date of the
/// credential scope, and the signature, which are `*` in `line`, as headers or query parameters.
fn mask_aws_signature(line: &str) -> String {
  let lower = line.to_ascii_lowercase();
  if lower.starts_with("x-amz-date:") {
    return format!("{}: *", &line[.. "x-amz-date".len()]);
  }
  if !line.contains("AWS4-HMAC-SHA256") {
    return line.to_string();
  }
  let mut out = line.to_string();
  // Replaces what follows each `marker` while `keep` takes it.
  let mask = |out: &mut String, marker: &str, keep: &dyn Fn(char) -> bool| {
    let mut from = 0;
    while let Some(at) = out[from ..].find(marker) {
      let start = from + at + marker.len();
      let len = out[start ..].chars().take_while(|c| keep(*c)).count();
      out.replace_range(start .. start + len, "*");
      from = start + 1;
    }
  };
  let hex = |c: char| c.is_ascii_hexdigit();
  let date = |c: char| c.is_ascii_alphanumeric();
  mask(&mut out, "Signature=", &hex);
  mask(&mut out, "X-Amz-Date=", &date);
  // The scope's date follows the access key: `<key>/<date>/` or `<key>%2F<date>%2F`, in a
  // `Credential=` or an `X-Amz-Credential=`.
  {
    let marker = "Credential=";
    let mut from = 0;
    while let Some(at) = out[from ..].find(marker) {
      let start = from + at + marker.len();
      let rest = &out[start ..];
      let slash = rest.find('/').map(|i| (i, 1));
      let encoded = rest.find("%2F").map(|i| (i, 3));
      let Some((i, n)) = [slash, encoded].into_iter().flatten().min() else {
        break;
      };
      let date_start = start + i + n;
      let len = out[date_start ..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .count();
      out.replace_range(date_start .. date_start + len, "*");
      from = date_start + 1;
    }
  }
  out
}

/// The test keys the OAuth2 cases of `PRIVATE_KEY_JWT` clients sign their assertions with: a
/// 2048-bit RSA key in PKCS #8, and a P-256 key as an `EC PRIVATE KEY`.
pub const OAUTH2_RSA_KEY: &str = include_str!("../certs/oauth2_rsa.pem");
pub const OAUTH2_EC_KEY: &str = include_str!("../certs/oauth2_ec.pem");
/// The DER of a PEM block.
fn pem_der(pem: &str) -> Vec<u8> {
  let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
  decode_std(&b64)
}

/// The public keys of the test keys: the RSA key's `RSAPublicKey`, and the EC key's point, which
/// ends its `ECPrivateKey`.
fn oauth2_public_keys() -> &'static (Vec<u8>, Vec<u8>) {
  use ring::signature::KeyPair;
  static KEYS: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
  KEYS.get_or_init(|| {
    let rsa = ring::signature::RsaKeyPair::from_pkcs8(&pem_der(OAUTH2_RSA_KEY)).unwrap();
    let ec = pem_der(OAUTH2_EC_KEY);
    (
      rsa.public_key().as_ref().to_vec(),
      ec[ec.len() - 65 ..].to_vec(),
    )
  })
}

/// What an OAuth2 client assertion in `line` has of the second it is made in, and of the random
/// numbers it has: its header and claims, with its times relative to the claim of when it was
/// issued, and that issued now; whether its ID is a version 4 UUID; and which test key signed it.
fn mask_client_assertion(line: &str) -> String {
  use base64::Engine;
  use ring::signature::{self, UnparsedPublicKey};
  const MARKER: &str = "client_assertion=";
  let Some(at) = line.find(MARKER) else {
    return line.to_string();
  };
  let start = at + MARKER.len();
  let end = line[start ..].find('&').map_or(line.len(), |i| start + i);
  let jwt = &line[start .. end];
  let decode = |s: &str| {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
      .decode(s)
      .ok()
  };
  let masked = (|| {
    let (signed, sig) = jwt.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    let header = String::from_utf8(decode(header)?).ok()?;
    let mut payload = String::from_utf8(decode(payload)?).ok()?;
    let sig = decode(sig)?;
    let number = |payload: &str, name: &str| -> Option<(usize, usize, i64)> {
      let key = format!("\"{name}\":");
      let start = payload.find(&key)? + key.len();
      let len = payload[start ..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .count();
      Some((
        start,
        start + len,
        payload[start .. start + len].parse().ok()?,
      ))
    };
    let iat = number(&payload, "iat")?.2;
    let now = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .ok()?
      .as_secs() as i64;
    for (name, text) in [
      ("exp", None),
      ("nbf", None),
      (
        "iat",
        Some(
          if (now - iat).abs() <= 60 {
            "now"
          } else {
            "not now"
          },
        ),
      ),
    ] {
      let (from, to, value) = number(&payload, name)?;
      let text = text.map_or_else(|| format!("iat+{}", value - iat), str::to_string);
      payload.replace_range(from .. to, &text);
    }
    let key = "\"jti\":\"";
    let from = payload.find(key)? + key.len();
    let to = from + payload[from ..].find('"')?;
    let jti = &payload[from .. to];
    let v4 = jti.len() == 36 && jti.as_bytes()[14] == b'4';
    payload.replace_range(from .. to, if v4 { "uuid4" } else { "not a uuid4" });
    let (rsa, ec) = oauth2_public_keys();
    let verified = |alg: &'static dyn signature::VerificationAlgorithm, key: &[u8]| {
      UnparsedPublicKey::new(alg, key)
        .verify(signed.as_bytes(), &sig)
        .is_ok()
    };
    let by = if verified(&signature::RSA_PKCS1_2048_8192_SHA256, rsa)
      || verified(&signature::RSA_PKCS1_2048_8192_SHA384, rsa)
      || verified(&signature::RSA_PKCS1_2048_8192_SHA512, rsa)
    {
      "the RSA key"
    } else if verified(&signature::ECDSA_P256_SHA256_FIXED, ec) {
      "the EC key"
    } else {
      "no test key"
    };
    Some(format!("{header}.{payload}.<signed by {by}>"))
  })()
  .unwrap_or_else(|| "<not a JWT>".to_string());
  format!("{}{masked}{}", &line[.. start], &line[end ..])
}

fn decode_std(b64: &str) -> Vec<u8> {
  use base64::Engine;
  base64::engine::general_purpose::STANDARD
    .decode(b64)
    .unwrap_or_default()
}

pub fn normalize_request(raw: &[u8]) -> String {
  let text = String::from_utf8_lossy(raw);
  let mut lines: Vec<&str> = text.split("\r\n").collect();
  // An authorization request has the request headers in protobuf map order.
  if lines[0].contains(" /authz") {
    let end = lines
      .iter()
      .position(|l| l.is_empty())
      .unwrap_or(lines.len());
    lines[1 .. end].sort_unstable();
  }
  // The OAuth2 filter of Envoy rebuilds the cookies of a request in the order of a hash map; the
  // cases that mark their requests have them sorted.
  let sorted_cookies = text.split("\r\n").any(|line| {
    line
      .to_ascii_lowercase()
      .starts_with(&format!("{OAUTH2_COOKIE_ORDER}:"))
  });
  // A retry's timeout is what is left of the route timeout, which depends on timing.
  let retry = text.split("\r\n").any(|line| {
    line
      .to_ascii_lowercase()
      .strip_prefix("x-envoy-attempt-count:")
      .is_some_and(|v| v.trim() != "1")
  });
  // The geoip filter of Envoy sets the headers it finds in the order of a hash map.
  let geo: Vec<usize> = (0 .. lines.len())
    .filter(|i| lines[*i].to_ascii_lowercase().starts_with("x-geo-"))
    .collect();
  let mut sorted: Vec<&str> = geo.iter().map(|i| lines[*i]).collect();
  sorted.sort_unstable();
  for (i, line) in geo.into_iter().zip(sorted) {
    lines[i] = line;
  }
  lines
    .into_iter()
    .map(|line| {
      let line = &mask_client_assertion(&mask_aws_signature(line));
      let lower = line.to_ascii_lowercase();
      if lower.starts_with("x-request-id:") {
        let value = line["x-request-id:".len() ..].trim();
        format!(
          "{}: {}",
          &line[.. "x-request-id".len()],
          masked_request_id(value)
        )
      } else if lower.starts_with("sec-websocket-key:") && !line.ends_with(CLIENT_WEBSOCKET_KEY) {
        // A key Envoy generated.
        format!("{}: *", &line[.. "sec-websocket-key".len()])
      } else if sorted_cookies && lower.starts_with("cookie:") {
        let mut cookies: Vec<&str> = line["cookie:".len() ..].trim().split("; ").collect();
        cookies.sort_unstable();
        format!("{}: {}", &line[.. "cookie".len()], cookies.join("; "))
      } else if retry && lower.starts_with("x-envoy-expected-rq-timeout-ms:") {
        format!("{}: *", &line[.. "x-envoy-expected-rq-timeout-ms".len()])
      } else {
        line.to_string()
      }
    })
    .collect::<Vec<_>>()
    .join("\r\n")
}

/// Where the hcm_v2 and recorder modules are built.
pub fn module_dir() -> PathBuf {
  let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
    || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
    PathBuf::from,
  );
  target.join(std::env::var("HCM_PROFILE").unwrap_or_else(|_| "debug".to_string()))
}
