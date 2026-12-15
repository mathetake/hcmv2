//! Load comparison of Envoy's HTTP connection manager and HCM v2 in one Envoy over one backend,
//! on one worker thread: throughput, latency and Envoy's CPU time per request, for several
//! request shapes, over HTTP/1.1 and HTTP/2 (prior knowledge).
//!
//! `cargo build --release --workspace && HCM_PROFILE=release ENVOY_BIN=<an optimized envoy>
//! cargo test --release -p hcm_v2_compat --test bench -- --ignored --nocapture`
//! `BENCH_SECS` sets the seconds of each measurement (default 3), `BENCH_ROUNDS` the rounds (2),
//! of which a side keeps its best and in which the sides take turns going first, `BENCH_ONLY` keeps
//! the cases whose names contain it, and `BENCH_EACH` prints every measurement. On Linux, the bench
//! and Envoy run on the CPUs that share an L3 cache with the one the bench starts on, or on those
//! of `BENCH_CPUS` (such as `8-15`, or `all`): whether the scheduler puts Envoy and its peers on
//! one cache or on two otherwise decides how fast the bytes between them are copied, run by run.

use bytes::Bytes;
use hcm_v2_compat::{module_dir, Backend, Envoy};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
struct Shape {
  path: String,
  headers: Vec<(String, String)>,
  body: usize,
  host: &'static str,
  /// A gRPC call sending this many 64-byte messages, each in its own DATA frame, then reading
  /// the response and its trailers.
  msgs: usize,
}

fn grpc(path: &str, msgs: usize) -> Shape {
  Shape {
    host: "h2up.example.com",
    msgs,
    ..shape(path, vec![], 0)
  }
}

fn shape(path: &str, headers: Vec<(String, String)>, body: usize) -> Shape {
  Shape {
    path: path.to_string(),
    headers,
    body,
    host: "bench.example.com",
    msgs: 0,
  }
}

#[derive(Clone, Copy)]
enum Proto {
  H1 {
    close: bool,
  },
  /// Connections, each with this many concurrent streams.
  H2 {
    streams: usize,
  },
}

struct Case {
  name: String,
  conns: usize,
  proto: Proto,
  shape: Shape,
}

fn h1_request(s: &Shape, close: bool) -> Vec<u8> {
  let mut r = format!(
    "{} {} HTTP/1.1\r\nhost: bench.example.com\r\nuser-agent: bench\r\naccept: */*\r\n",
    if s.body > 0 { "POST" } else { "GET" },
    s.path
  );
  for (n, v) in &s.headers {
    r += &format!("{n}: {v}\r\n");
  }
  if s.body > 0 {
    r += &format!("content-length: {}\r\n", s.body);
  }
  if close {
    r += "connection: close\r\n";
  }
  r += "\r\n";
  let mut r = r.into_bytes();
  r.resize(r.len() + s.body, b'x');
  r
}

fn many_headers() -> Vec<(String, String)> {
  (0 .. 30)
    .map(|i| {
      (
        format!("x-custom-header-{i}"),
        format!("some-value-{i}-0123456789"),
      )
    })
    .collect()
}

fn shapes() -> Vec<(&'static str, Shape)> {
  vec![
    ("small", shape("/2", vec![], 0)),
    ("30_headers", shape("/2", many_headers(), 0)),
    (
      "8k_cookie",
      shape("/2", vec![("cookie".into(), "c".repeat(8000))], 0),
    ),
    ("resp_4k", shape("/4096", vec![], 0)),
    ("resp_64k", shape("/65536", vec![], 0)),
    ("resp_1m", shape("/1048576", vec![], 0)),
    ("post_1k", shape("/2", vec![], 1024)),
    ("post_64k", shape("/2", vec![], 65536)),
    ("post_1m", shape("/2", vec![], 1 << 20)),
  ]
}

fn cases() -> Vec<Case> {
  let mut cases = Vec::new();
  let case = |name: String, conns, proto, shape| Case {
    name,
    conns,
    proto,
    shape,
  };
  for (name, s) in shapes() {
    cases.push(case(
      format!("h1_{name}"),
      16,
      Proto::H1 { close: false },
      s,
    ));
  }
  cases.push(case(
    "h1_small_1conn".into(),
    1,
    Proto::H1 { close: false },
    shape("/2", vec![], 0),
  ));
  cases.push(case(
    "h1_small_64conns".into(),
    64,
    Proto::H1 { close: false },
    shape("/2", vec![], 0),
  ));
  cases.push(case(
    "h1_new_connection".into(),
    16,
    Proto::H1 { close: true },
    shape("/2", vec![], 0),
  ));
  for (name, s) in shapes() {
    cases.push(case(format!("h2_{name}"), 4, Proto::H2 { streams: 8 }, s));
  }
  cases.push(case(
    "h2_small_1stream".into(),
    1,
    Proto::H2 { streams: 1 },
    shape("/2", vec![], 0),
  ));
  cases.push(case(
    "h2_small_100streams".into(),
    1,
    Proto::H2 { streams: 100 },
    shape("/2", vec![], 0),
  ));
  for (name, path, msgs) in [
    ("h2_grpc_unary", "/grpc/1", 1),
    ("h2_grpc_client_stream", "/grpc/1", 10),
    ("h2_grpc_server_stream", "/grpc/10", 1),
    ("h2_grpc_bidi_stream", "/grpc/10", 10),
  ] {
    cases.push(case(
      name.into(),
      4,
      Proto::H2 { streams: 8 },
      grpc(path, msgs),
    ));
  }
  cases
}

struct Result {
  requests: u64,
  secs: f64,
  p50_us: u64,
  p99_us: u64,
  cpu_us_per_req: f64,
}

fn read_response(conn: &mut TcpStream, buf: &mut Vec<u8>, close: bool) -> bool {
  let mut chunk = [0u8; 65536];
  let head_end = loop {
    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break i + 4;
    }
    match conn.read(&mut chunk) {
      Ok(0) | Err(_) => return false,
      Ok(n) => buf.extend_from_slice(&chunk[.. n]),
    }
  };
  let head = String::from_utf8_lossy(&buf[.. head_end]).to_ascii_lowercase();
  assert!(head.starts_with("http/1.1 200"), "{head}");
  let len: usize = head
    .lines()
    .find_map(|l| l.strip_prefix("content-length:"))
    .map(|v| v.trim().parse().unwrap())
    .unwrap_or_else(|| panic!("no content-length: {head}"));
  while buf.len() < head_end + len {
    match conn.read(&mut chunk) {
      Ok(0) | Err(_) => return false,
      Ok(n) => buf.extend_from_slice(&chunk[.. n]),
    }
  }
  buf.drain(.. head_end + len);
  let _ = close;
  true
}

type Workers = Vec<std::thread::JoinHandle<Vec<u64>>>;

fn spawn_h1(
  port: u16,
  conns: usize,
  close: bool,
  request: Vec<u8>,
  stop: &Arc<AtomicBool>,
  measuring: &Arc<AtomicBool>,
) -> Workers {
  (0 .. conns)
    .map(|_| {
      let (stop, measuring) = (stop.clone(), measuring.clone());
      let request = request.clone();
      std::thread::spawn(move || {
        let mut lat = Vec::new();
        let mut conn = None::<TcpStream>;
        let mut buf = Vec::new();
        while !stop.load(Ordering::Relaxed) {
          let c = conn.get_or_insert_with(|| {
            let c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_nodelay(true).unwrap();
            buf.clear();
            c
          });
          let t = Instant::now();
          if c.write_all(&request).is_err() || !read_response(c, &mut buf, close) {
            conn = None;
            continue;
          }
          if measuring.load(Ordering::Relaxed) {
            lat.push(t.elapsed().as_micros() as u64);
          }
          if close {
            conn = None;
          }
        }
        lat
      })
    })
    .collect()
}

async fn h2_stream(
  mut send: h2::client::SendRequest<Bytes>,
  shape: Arc<Shape>,
  stop: Arc<AtomicBool>,
  measuring: Arc<AtomicBool>,
) -> Vec<u64> {
  let mut lat = Vec::new();
  while !stop.load(Ordering::Relaxed) {
    let t = Instant::now();
    let mut builder = http::Request::builder()
      .method(
        if shape.body + shape.msgs > 0 {
          "POST"
        } else {
          "GET"
        },
      )
      .uri(format!("http://{}{}", shape.host, shape.path))
      .header("user-agent", "bench")
      .header("accept", "*/*");
    if shape.msgs > 0 {
      builder = builder
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    }
    for (n, v) in &shape.headers {
      builder = builder.header(n.as_str(), v.as_str());
    }
    let request = builder.body(()).unwrap();
    send = match send.ready().await {
      Ok(s) => s,
      Err(_) => break,
    };
    let Ok((response, mut body)) = send.send_request(request, shape.body + shape.msgs == 0) else {
      break;
    };
    for i in 0 .. shape.msgs {
      let mut frame = vec![0u8, 0, 0, 0, 64];
      frame.extend_from_slice(&[b'x'; 64]);
      if body
        .send_data(Bytes::from(frame), i + 1 == shape.msgs)
        .is_err()
      {
        return lat;
      }
    }
    if shape.body > 0 {
      let mut left = shape.body;
      while left > 0 {
        body.reserve_capacity(left);
        let Some(Ok(n)) = std::future::poll_fn(|cx| body.poll_capacity(cx)).await else {
          return lat;
        };
        let n = n.min(left);
        if body
          .send_data(Bytes::from(vec![b'x'; n]), n == left)
          .is_err()
        {
          return lat;
        }
        left -= n;
      }
    }
    let Ok(response) = response.await else { break };
    assert_eq!(response.status(), 200);
    let mut data = response.into_body();
    while let Some(chunk) = data.data().await {
      let Ok(chunk) = chunk else { return lat };
      let _ = data.flow_control().release_capacity(chunk.len());
    }
    if shape.msgs > 0 {
      let Ok(Some(trailers)) = data.trailers().await else {
        return lat;
      };
      assert_eq!(
        trailers.get("grpc-status").map(|v| v.as_bytes()),
        Some(&b"0"[..])
      );
    }
    if measuring.load(Ordering::Relaxed) {
      lat.push(t.elapsed().as_micros() as u64);
    }
  }
  lat
}

fn spawn_h2(
  port: u16,
  conns: usize,
  streams: usize,
  shape: Shape,
  stop: &Arc<AtomicBool>,
  measuring: &Arc<AtomicBool>,
) -> Workers {
  let (stop, measuring) = (stop.clone(), measuring.clone());
  let shape = Arc::new(shape);
  vec![std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(4)
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async move {
      let mut tasks = Vec::new();
      for _ in 0 .. conns {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
          .await
          .unwrap();
        tcp.set_nodelay(true).unwrap();
        let (send, conn) = h2::client::Builder::new()
          .initial_window_size(8 << 20)
          .initial_connection_window_size(32 << 20)
          .handshake::<_, Bytes>(tcp)
          .await
          .unwrap();
        tokio::spawn(async move {
          let _ = conn.await;
        });
        for _ in 0 .. streams {
          tasks.push(tokio::spawn(h2_stream(
            send.clone(),
            shape.clone(),
            stop.clone(),
            measuring.clone(),
          )));
        }
      }
      let mut lat = Vec::new();
      for t in tasks {
        lat.extend(t.await.unwrap());
      }
      lat
    })
  })]
}

fn run(envoy: &Envoy, port: u16, case: &Case, secs: u64) -> Result {
  let stop = Arc::new(AtomicBool::new(false));
  let measuring = Arc::new(AtomicBool::new(false));
  let threads = match case.proto {
    Proto::H1 { close } => spawn_h1(
      port,
      case.conns,
      close,
      h1_request(&case.shape, close),
      &stop,
      &measuring,
    ),
    Proto::H2 { streams } => spawn_h2(
      port,
      case.conns,
      streams,
      case.shape.clone(),
      &stop,
      &measuring,
    ),
  };
  std::thread::sleep(Duration::from_millis(500));
  let cpu0 = envoy.cpu_micros();
  let split0 = envoy.cpu_split();
  let t0 = Instant::now();
  measuring.store(true, Ordering::Relaxed);
  std::thread::sleep(Duration::from_secs(secs));
  measuring.store(false, Ordering::Relaxed);
  let cpu1 = envoy.cpu_micros();
  let split1 = envoy.cpu_split();
  let elapsed = t0.elapsed().as_secs_f64();
  stop.store(true, Ordering::Relaxed);
  let mut lat: Vec<u64> = threads
    .into_iter()
    .flat_map(|t| t.join().unwrap())
    .collect();
  lat.sort_unstable();
  let n = lat.len().max(1);
  if std::env::var_os("BENCH_SPLIT").is_some() {
    eprintln!(
      "  cpu split: user {:.1}us sys {:.1}us per request",
      (split1.0 - split0.0) as f64 / n as f64,
      (split1.1 - split0.1) as f64 / n as f64
    );
  }
  Result {
    requests: lat.len() as u64,
    secs: elapsed,
    p50_us: lat.get(n / 2).copied().unwrap_or(0),
    p99_us: lat.get(n * 99 / 100).copied().unwrap_or(0),
    cpu_us_per_req: (cpu1 - cpu0) as f64 / n as f64,
  }
}

/// The CPUs of a list such as `0-7,16`.
fn cpu_list(list: &str) -> Vec<usize> {
  list
    .trim()
    .split(',')
    .filter(|r| !r.is_empty())
    .flat_map(|r| {
      let (a, b) = r.split_once('-').unwrap_or((r, r));
      let (a, b): (usize, usize) = (a.trim().parse().unwrap(), b.trim().parse().unwrap());
      a ..= b
    })
    .collect()
}

/// Keeps this thread, and the threads and processes it starts, on one L3 cache's CPUs.
#[cfg(target_os = "linux")]
fn pin() {
  extern "C" {
    fn sched_getcpu() -> i32;
    fn sched_setaffinity(pid: i32, size: usize, mask: *const u64) -> i32;
  }
  let list = match std::env::var("BENCH_CPUS") {
    Ok(list) if list == "all" => return,
    Ok(list) => list,
    // SAFETY: no arguments; it returns the CPU the thread runs on, or -1.
    Err(_) => match unsafe { sched_getcpu() } {
      cpu if cpu >= 0 => match std::fs::read_to_string(format!(
        "/sys/devices/system/cpu/cpu{cpu}/cache/index3/shared_cpu_list"
      )) {
        Ok(list) => list,
        Err(_) => return,
      },
      _ => return,
    },
  };
  let cpus = cpu_list(&list);
  let mut mask = [0u64; 16];
  for &cpu in &cpus {
    mask[cpu / 64] |= 1 << (cpu % 64);
  }
  // SAFETY: the mask is as long as the size given, and 0 is this thread.
  let pinned = unsafe { sched_setaffinity(0, std::mem::size_of_val(&mask), mask.as_ptr()) } == 0;
  assert!(pinned, "BENCH_CPUS={list:?} cannot be used");
  eprintln!("on CPUs {}", list.trim());
}

#[cfg(not(target_os = "linux"))]
fn pin() {}

#[test]
fn cpu_lists_parse() {
  assert_eq!(cpu_list("8-15\n"), (8 ..= 15).collect::<Vec<_>>());
  assert_eq!(cpu_list("0-1,4,6-7"), [0, 1, 4, 6, 7]);
  assert_eq!(cpu_list(""), Vec::<usize>::new());
}

#[test]
#[ignore]
fn v1_against_v2() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  pin();
  let secs = std::env::var("BENCH_SECS")
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(3);
  let rounds = std::env::var("BENCH_ROUNDS")
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(2);
  let backend = Backend::minimal();
  let envoy = Envoy::start(&envoy_bin, &module_dir(), &backend);
  println!(
    "{:<22} {:>6} | {:>9} {:>9} {:>7} | {:>8} {:>8} | {:>8} {:>8} | {:>8} {:>8}",
    "case",
    "conns",
    "v1 req/s",
    "v2 req/s",
    "v2/v1",
    "v1 cpu",
    "v2 cpu",
    "v1 p50",
    "v2 p50",
    "v1 p99",
    "v2 p99"
  );
  let only = std::env::var("BENCH_ONLY").unwrap_or_default();
  for case in cases().into_iter().filter(|c| c.name.contains(&only)) {
    let (mut v1, mut v2): (Option<Result>, Option<Result>) = (None, None);
    let side = std::env::var("BENCH_SIDE").unwrap_or_default();
    // The first seconds of load after a pause run much faster than the rest, which the best
    // round of whichever side goes first would show: both sides warm up unmeasured.
    for port in [envoy.v1_port, envoy.v2_port] {
      if (side == "v1" && port != envoy.v1_port) || (side == "v2" && port != envoy.v2_port) {
        continue;
      }
      let r = run(&envoy, port, &case, secs.min(2));
      if std::env::var_os("BENCH_EACH").is_some() {
        let side = if port == envoy.v1_port { "v1" } else { "v2" };
        let rps = r.requests as f64 / r.secs;
        eprintln!(
          "  {side} warm-up: {rps:.0} req/s, {:.1}us cpu",
          r.cpu_us_per_req
        );
      }
    }
    for round in 0 .. rounds {
      // The side that goes first in a case runs before the load of the case has warmed the
      // machine up, and goes faster for it, so the sides take turns going first.
      let mut order = [(envoy.v1_port, &mut v1), (envoy.v2_port, &mut v2)];
      if round % 2 == 1 {
        order.reverse();
      }
      for (port, slot) in order {
        if (side == "v1" && port != envoy.v1_port) || (side == "v2" && port != envoy.v2_port) {
          continue;
        }
        let r = run(&envoy, port, &case, secs);
        let rps = r.requests as f64 / r.secs;
        if std::env::var_os("BENCH_EACH").is_some() {
          let side = if port == envoy.v1_port { "v1" } else { "v2" };
          eprintln!("  {side}: {rps:.0} req/s, {:.1}us cpu", r.cpu_us_per_req);
        }
        if slot
          .as_ref()
          .is_none_or(|b| rps > b.requests as f64 / b.secs)
        {
          *slot = Some(r);
        }
      }
    }
    if std::env::var_os("BENCH_SIDE").is_some() {
      let r = v1.or(v2).unwrap();
      println!("{} requests in {:.1}s", r.requests, r.secs);
      continue;
    }
    let (a, b) = (v1.unwrap(), v2.unwrap());
    let (ra, rb) = (a.requests as f64 / a.secs, b.requests as f64 / b.secs);
    println!(
      "{:<22} {:>6} | {:>9.0} {:>9.0} {:>6.2}x | {:>6.1}us {:>6.1}us | {:>6}us {:>6}us | {:>6}us \
       {:>6}us",
      case.name,
      case.conns,
      ra,
      rb,
      rb / ra,
      a.cpu_us_per_req,
      b.cpu_us_per_req,
      a.p50_us,
      b.p50_us,
      a.p99_us,
      b.p99_us
    );
  }
}
