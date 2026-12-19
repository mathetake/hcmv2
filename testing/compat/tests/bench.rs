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
//!
//! `odd_configs` runs the same comparison under configurations that make each request cost more,
//! such as a thousand routes, ten thousand virtual hosts or a hundred routes of twenty header
//! matchers each: `... --test bench odd_configs -- --ignored --nocapture`.
//!
//! `idle_connections` gives Envoy's memory for each idle connection, after a GET on it, and
//! `inflight_requests` for each request that awaits its response: `... --test bench
//! idle_connections -- --ignored --nocapture`, with `BENCH_CONNS` connections (2000) or requests
//! (1000, within the cluster's default `max_requests`).
//!
//! `allocation_after_load` gives Envoy's allocated bytes after each of `BENCH_ROUNDS` (4) rounds
//! of load of each case of `v1_against_v2` and `odd_configs`, for each side: growth that goes on
//! round after round is memory that requests or connections leave behind.
//!
//! `many_workers` runs Envoy with a worker for each of its CPUs and many connections, on CPUs
//! apart from the load's with `bench-cgroup.sh`:
//! `./bench-cgroup.sh 8-15 16-47 env HCM_PROFILE=release ENVOY_BIN=<envoy> cargo test --release
//! -p hcm_v2_compat --test bench many_workers -- --ignored --nocapture`

use bytes::Bytes;
use hcm_v2_compat::{module_dir, Additions, Backend, Envoy};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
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
  /// The threads of the HTTP/2 client.
  threads: usize,
}

fn h1_request(s: &Shape, close: bool) -> Vec<u8> {
  let mut r = format!(
    "{} {} HTTP/1.1\r\nhost: {}\r\nuser-agent: bench\r\naccept: */*\r\n",
    if s.body > 0 { "POST" } else { "GET" },
    s.path,
    s.host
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
    threads: 4,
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

/// The connections and streams each worker of `many_workers` has: twice the HTTP/1.1 connections
/// and as many HTTP/2 streams as the one worker of `v1_against_v2`.
const PER_WORKER: usize = 32;

/// The cases of `many_workers`, which leave out the bodies of a megabyte.
fn many_worker_cases(workers: usize) -> Vec<Case> {
  // The backend cluster lets 1024 requests be open at once.
  assert!(
    workers * PER_WORKER <= 1024,
    "at most {} workers",
    1024 / PER_WORKER
  );
  let case = |name: String, conns, proto, shape| Case {
    name,
    conns,
    proto,
    shape,
    threads: 2 * workers,
  };
  let picked = |name: &str| ["small", "resp_4k", "resp_64k", "post_64k"].contains(&name);
  let mut cases = Vec::new();
  for (name, s) in shapes().into_iter().filter(|(n, _)| picked(n)) {
    cases.push(case(
      format!("h1_{name}"),
      PER_WORKER * workers,
      Proto::H1 { close: false },
      s,
    ));
  }
  cases.push(case(
    "h1_new_connection".into(),
    PER_WORKER * workers,
    Proto::H1 { close: true },
    shape("/2", vec![], 0),
  ));
  let streams = 8;
  for (name, s) in shapes().into_iter().filter(|(n, _)| picked(n)) {
    cases.push(case(
      format!("h2_{name}"),
      PER_WORKER / streams * workers,
      Proto::H2 { streams },
      s,
    ));
  }
  cases.push(case(
    "h2_grpc_unary".into(),
    PER_WORKER / streams * workers,
    Proto::H2 { streams },
    grpc("/grpc/1", 1),
  ));
  cases
}

/// A configuration under which a request costs more than under the cases' own: what takes the
/// place of the routes, the HTTP filters before the router, and the request that crosses them.
struct Setting {
  name: &'static str,
  routes: String,
  filters: String,
  /// Top-level fields of the connection manager.
  hcm: String,
  /// `scoped_routes` in place of the route configuration, which a `ROUTES` line takes.
  scoped: String,
  shape: Shape,
}

/// The route to the backend that most settings end with.
const TO_BACKEND: &str = "route: {cluster: backend}";

/// The routes of the standard cases: gRPC to the HTTP/2 backend, anything else to the HTTP/1.1
/// one.
fn standard_routes() -> String {
  route_config(
    "",
    &format!(
      "  - name: grpc\n    domains: [\"h2up.example.com\"]\n    routes:\n    - {{match: {{prefix: \
       \"/\"}}, route: {{cluster: h2}}}}\n  - name: bench\n    domains: [\"*\"]\n    routes:\n    \
       - {{match: {{prefix: \"/\"}}, {TO_BACKEND}}}\n"
    ),
  )
}

/// A `route_config` of these fields and virtual hosts, each YAML 2 spaces in.
fn route_config(fields: &str, vhosts: &str) -> String {
  format!("route_config:\n{fields}  virtual_hosts:\n{vhosts}")
}

/// A `route_config` of one virtual host for every domain, with these fields and routes, each YAML
/// 4 spaces in.
fn one_vhost(fields: &str, routes: &str) -> String {
  route_config(
    "",
    &format!("  - name: bench\n    domains: [\"*\"]\n{fields}    routes:\n{routes}"),
  )
}

/// `n` lines, the `i`th of which is `line(i)`.
fn lines(n: usize, line: impl Fn(usize) -> String) -> String {
  (0 .. n).map(|i| line(i) + "\n").collect()
}

fn setting(name: &'static str, routes: String, shape: Shape) -> Setting {
  Setting {
    name,
    routes,
    filters: String::new(),
    hcm: String::new(),
    scoped: String::new(),
    shape,
  }
}

fn on_host(host: &'static str, s: Shape) -> Shape {
  Shape { host, ..s }
}

/// A header matcher of each kind in turn, all of which `x-m-<j>: value-<j>` satisfies.
fn header_matcher(j: usize) -> String {
  let name = format!("x-m-{j}");
  match j % 8 {
    0 => format!("{{name: {name}, string_match: {{exact: value-{j}}}}}"),
    1 => format!("{{name: {name}, string_match: {{prefix: value-}}}}"),
    2 => format!("{{name: {name}, string_match: {{suffix: \"-{j}\"}}}}"),
    3 => format!("{{name: {name}, string_match: {{contains: alue}}}}"),
    4 => format!("{{name: {name}, string_match: {{safe_regex: {{regex: \"value-[0-9]+\"}}}}}}"),
    5 => format!("{{name: {name}, present_match: true}}"),
    6 => format!("{{name: {name}, string_match: {{exact: VALUE-{j}, ignore_case: true}}}}"),
    _ => format!("{{name: {name}, string_match: {{exact: other}}, invert_match: true}}"),
  }
}

/// Header changes with Envoy's formats, `n` added and a few removed, as the fields of a route
/// configuration, virtual host or route `indent` spaces in. `level` keeps their names apart.
fn header_mutations(indent: usize, level: &str, n: usize) -> String {
  let pad = " ".repeat(indent);
  let values = [
    "%REQ(user-agent)%",
    "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%",
    "%PROTOCOL%",
    "literal",
    "%REQ(:authority)%-%REQ(:method)%",
  ];
  let adds = |kind: &str| {
    lines(n, |i| {
      format!(
        "{pad}- {{header: {{key: x-{level}-{kind}-{i}, value: \"{}\"}}}}",
        values[i % values.len()]
      )
    })
  };
  format!(
    "{pad}request_headers_to_add:\n{}{pad}request_headers_to_remove: [x-gone-{level}-a, \
     x-gone-{level}-b, accept]\n{pad}response_headers_to_add:\n{}{pad}response_headers_to_remove: \
     [x-gone-{level}-a, x-gone-{level}-b]\n",
    adds("rq"),
    adds("rs")
  )
}

fn settings() -> Vec<Setting> {
  let get = |path: &str| shape(path, vec![], 0);
  let mut out = vec![
    // Envoy's HTTP connection manager tries a virtual host's routes in order, as HCM v2 does: the
    // request takes the last of them.
    setting(
      "prefixes_1000",
      one_vhost(
        "",
        &lines(1000, |i| {
          format!("    - {{match: {{prefix: \"/r{i:04}/\"}}, {TO_BACKEND}}}")
        }),
      ),
      get("/r0999/x"),
    ),
    setting(
      "paths_1000",
      one_vhost(
        "",
        &lines(1000, |i| {
          format!("    - {{match: {{path: \"/p{i:04}\"}}, {TO_BACKEND}}}")
        }),
      ),
      get("/p0999"),
    ),
    setting(
      "regexes_200",
      one_vhost(
        "",
        &lines(200, |i| {
          format!(
            "    - {{match: {{safe_regex: {{regex: \"/x{i:04}/[a-z]+/[0-9]+\"}}}}, {TO_BACKEND}}}"
          )
        }),
      ),
      get("/x0199/abc/123"),
    ),
    setting(
      "uri_templates_200",
      one_vhost(
        "",
        &lines(200, |i| {
          format!(
            "    - {{match: {{path_match_policy: {{name: \
             envoy.path.match.uri_template.uri_template_matcher, typed_config: {{\"@type\": \
             type.googleapis.com/envoy.extensions.path.match.uri_template.v3.\
             UriTemplateMatchConfig, path_template: \"/t{i:04}/{{a}}/{{b=**}}\"}}}}}}, \
             {TO_BACKEND}}}"
          )
        }),
      ),
      get("/t0199/abc/d/e"),
    ),
    // Every route but the last fails on the last of its 20 header matchers.
    setting(
      "header_matches_100x20",
      one_vhost(
        "",
        &lines(100, |r| {
          let mut matchers: Vec<String> = (0 .. 19).map(header_matcher).collect();
          matchers.push(format!(
            "{{name: x-route, string_match: {{exact: route-{r}}}}}"
          ));
          format!(
            "    - {{match: {{prefix: \"/\", headers: [{}]}}, {TO_BACKEND}}}",
            matchers.join(", ")
          )
        }),
      ),
      shape(
        "/2",
        (0 .. 19)
          .map(|j| (format!("x-m-{j}"), format!("value-{j}")))
          .chain([("x-route".to_string(), "route-99".to_string())])
          .collect(),
        0,
      ),
    ),
    // Likewise, on the last of 10 query parameters.
    setting(
      "query_matches_100x10",
      one_vhost(
        "",
        &lines(100, |r| {
          let mut matchers: Vec<String> = (0 .. 9)
            .map(|j| format!("{{name: p{j}, string_match: {{exact: v{j}}}}}"))
            .collect();
          matchers.push(format!("{{name: route, string_match: {{exact: \"{r}\"}}}}"));
          format!(
            "    - {{match: {{prefix: \"/\", query_parameters: [{}]}}, {TO_BACKEND}}}",
            matchers.join(", ")
          )
        }),
      ),
      get(&format!(
        "/2?{}&route=99",
        (0 .. 9)
          .map(|j| format!("p{j}=v{j}"))
          .collect::<Vec<_>>()
          .join("&")
      )),
    ),
    setting(
      "vhosts_10000",
      route_config(
        "",
        &lines(10000, |i| {
          format!(
            "  - {{name: v{i}, domains: [\"h{i:04}.example.com\"], routes: [{{match: {{prefix: \
             \"/\"}}, {TO_BACKEND}}}]}}"
          )
        }),
      ),
      on_host("h9999.example.com", get("/2")),
    ),
    // Suffix wildcards of 96 lengths, as the names of tenants are.
    setting(
      "wildcard_vhosts_2000",
      route_config(
        "",
        &lines(2000, |i| {
          format!(
            "  - {{name: v{i}, domains: [\"*.{}w{i}.example.com\"], routes: [{{match: {{prefix: \
             \"/\"}}, {TO_BACKEND}}}]}}",
            "t".repeat(i % 24)
          )
        }),
      ),
      on_host("api.tttttttw1999.example.com", get("/2")),
    ),
    // A virtual host's match tree: an exact match of a header's value among 10000.
    setting(
      "matcher_tree_10000",
      route_config(
        "",
        &format!(
          "  - name: bench\n    domains: [\"*\"]\n    matcher:\n      matcher_tree:\n        \
           input:\n          name: tenant\n          typed_config:\n            \"@type\": \
           type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput\n            \
           header_name: x-tenant\n        exact_match_map:\n          map:\n{}",
          lines(10000, |i| {
            format!(
              "            t{i}: {{action: {{name: route, typed_config: {{\"@type\": \
               type.googleapis.com/envoy.config.route.v3.Route, match: {{prefix: \"/\"}}, \
               {TO_BACKEND}}}}}}}"
            )
          })
        ),
      ),
      shape("/2", vec![("x-tenant".into(), "t9999".into())], 0),
    ),
    // 20 headers added to the request and the response by each of the route configuration, the
    // virtual host and the route.
    setting(
      "header_mutations_3x20",
      route_config(
        &header_mutations(2, "rc", 20),
        &format!(
          "  - name: bench\n    domains: [\"*\"]\n{}    routes:\n    - match: {{prefix: \
           \"/\"}}\n      {TO_BACKEND}\n{}",
          header_mutations(4, "vh", 20),
          header_mutations(6, "r", 20)
        ),
      ),
      get("/2"),
    ),
    setting(
      "weighted_clusters_100",
      one_vhost(
        "",
        &format!(
          "    - match: {{prefix: \"/\"}}\n      route:\n        weighted_clusters:\n          \
           clusters:\n{}",
          lines(100, |i| {
            format!(
              "          - {{name: backend, weight: {}, request_headers_to_add: [{{header: {{key: \
               x-weighted, value: \"{i}\"}}}}]}}",
              1 + i % 7
            )
          })
        ),
      ),
      get("/2"),
    ),
    // The request is of the last of the virtual clusters, which are tried in order.
    setting(
      "virtual_clusters_200",
      one_vhost(
        &format!(
          "    virtual_clusters:\n{}",
          lines(200, |i| {
            format!(
              "    - {{name: vc{i}, headers: [{{name: \":path\", string_match: {{safe_regex: \
               {{regex: \"/vc{i:03}/.*\"}}}}}}, {{name: \":method\", string_match: {{exact: \
               GET}}}}]}}"
            )
          })
        ),
        &format!("    - {{match: {{prefix: \"/\"}}, {TO_BACKEND}}}\n"),
      ),
      get("/vc199/x"),
    ),
    // A route that rewrites the path and the host, hashes the request, and has a retry policy,
    // timeouts and its own header changes.
    setting(
      "route_features",
      one_vhost(
        "",
        concat!(
          "    - match: {safe_regex: {regex: \"/api/v[0-9]+/.*\"}}\n",
          "      route:\n",
          "        cluster: backend\n",
          "        regex_rewrite: {pattern: {regex: \"^/api/v[0-9]+/(.*)$\"}, substitution: \
           \"/\\\\1\"}\n",
          "        host_rewrite_literal: upstream.example.com\n",
          "        append_x_forwarded_host: true\n",
          "        timeout: 5s\n",
          "        idle_timeout: 10s\n",
          "        retry_policy: {retry_on: \"5xx,reset,connect-failure\", num_retries: 3, \
           per_try_timeout: 2s, retriable_status_codes: [502, 503]}\n",
          "        hash_policy:\n",
          "        - {header: {header_name: x-user}}\n",
          "        - {cookie: {name: session}}\n",
          "        - {connection_properties: {source_ip: true}}\n",
          "        - {query_parameter: {name: tenant}}\n",
          "      request_headers_to_add: [{header: {key: x-route, value: \"%REQ(:path)%\"}}]\n",
          "      response_headers_to_add: [{header: {key: x-served-by, value: \
           \"%UPSTREAM_HOST%\"}}]\n",
        ),
      ),
      shape(
        "/api/v1/2?tenant=a",
        vec![
          ("x-user".into(), "alice".into()),
          ("cookie".into(), "session=0123456789abcdef".into()),
        ],
        0,
      ),
    ),
    // Each request goes to the backend twice.
    setting(
      "mirrored",
      one_vhost(
        "",
        "    - match: {prefix: \"/\"}\n      route: {cluster: backend, request_mirror_policies: \
         [{cluster: backend}]}\n",
      ),
      get("/2"),
    ),
    // No upstream at all.
    setting(
      "direct_response",
      one_vhost(
        "",
        "    - match: {prefix: \"/\"}\n      direct_response: {status: 200, body: {inline_string: \
         ok}}\n",
      ),
      get("/2"),
    ),
  ];
  let plain = || {
    one_vhost(
      "",
      &format!("    - {{match: {{prefix: \"/\"}}, {TO_BACKEND}}}\n"),
    )
  };
  // Only the last of the 500 policies allows the request.
  out.push(Setting {
    name: "rbac_500_policies",
    scoped: String::new(),
    routes: plain(),
    filters: format!(
      "- name: bench_rbac\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC\n    rules:\n      action: \
       ALLOW\n      policies:\n{}",
      lines(500, |i| {
        format!(
          "        p{i:03}: {{permissions: [{{and_rules: {{rules: [{{header: {{name: \":method\", \
           string_match: {{exact: GET}}}}}}, {{url_path: {{path: {{prefix: \"/\"}}}}}}]}}}}], \
           principals: [{{header: {{name: x-user, string_match: {{exact: user-{i}}}}}}}]}}"
        )
      })
    ),
    hcm: String::new(),
    shape: shape("/2", vec![("x-user".into(), "user-499".into())], 0),
  });
  out.push(Setting {
    name: "header_mutation_filters_20",
    scoped: String::new(),
    routes: plain(),
    filters: lines(20, |i| {
      format!(
        "- name: bench_mutation_{i}\n  typed_config:\n    \"@type\": \
         type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation\n    \
         mutations:\n      request_mutations:\n      - append: {{header: {{key: x-filter-{i}, \
         value: \"%REQ(:path)%\"}}}}\n      response_mutations:\n      - append: {{header: {{key: \
         x-filter-resp-{i}, value: \"%RESPONSE_CODE%\"}}}}"
      )
    }),
    hcm: String::new(),
    shape: get("/2"),
  });
  // The request is of the last of the JWT filter's rules, which are tried in order and of which
  // it alone asks for no token.
  out.push(Setting {
    name: "jwt_rules_200",
    scoped: String::new(),
    routes: plain(),
    filters: format!(
      "- name: bench_jwt\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication\n    \
       providers:\n      p:\n        issuer: bench\n        local_jwks: {{inline_string: \
       '{{\"keys\":[{{\"kty\":\"oct\",\"alg\":\"HS256\",\"k\":\"Y29tcGF0LXNlY3JldA\"}}]}}'}}\n    \
       rules:\n{}    - match: {{prefix: /2}}",
      lines(199, |i| {
        format!("    - {{match: {{prefix: /jwt-{i:03}/}}, requires: {{provider_name: p}}}}")
      })
    ),
    hcm: String::new(),
    shape: get("/2"),
  });
  // The request's origin is the last of the origins that the virtual host's CORS policy allows.
  out.push(setting(
    "cors_origins_200",
    one_vhost(
      &format!(
        "    typed_per_filter_config:\n      cors:\n        \"@type\": \
         type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy\n        \
         allow_methods: GET\n        allow_origin_string_match:\n{}",
        lines(200, |i| format!(
          "        - {{exact: \"https://o{i:03}.example\"}}"
        ))
      ),
      &format!("    - {{match: {{prefix: \"/\"}}, {TO_BACKEND}}}\n"),
    ),
    shape(
      "/2",
      vec![("origin".into(), "https://o199.example".into())],
      0,
    ),
  ));
  // 100 headers to remove from the request and from the response, of which the request has 10
  // among its 30.
  out.push(setting(
    "headers_to_remove_100",
    one_vhost(
      "",
      &format!(
        "    - match: {{prefix: \"/\"}}\n      {TO_BACKEND}\n      request_headers_to_remove: \
         [{0}]\n      response_headers_to_remove: [{0}]\n",
        (0 .. 100)
          .map(|i| format!("x-custom-header-{}", 20 + i))
          .collect::<Vec<_>>()
          .join(", ")
      ),
    ),
    shape("/2", many_headers(), 0),
  ));
  // A retry policy that reads the response's status and headers against long lists, and retries
  // nothing.
  out.push(setting(
    "retry_policy_lists",
    one_vhost(
      "",
      &format!(
        "    - match: {{prefix: \"/\"}}\n      route:\n        cluster: backend\n        \
         retry_policy:\n          retry_on: \
         \"5xx,gateway-error,reset,connect-failure,retriable-4xx,refused-stream,\
         retriable-status-codes,retriable-headers\"\n          num_retries: 3\n          \
         per_try_timeout: 5s\n          retriable_status_codes: [{}]\n          \
         retriable_headers:\n{}          retriable_request_headers:\n{}",
        (0 .. 50)
          .map(|i| (400 + i).to_string())
          .collect::<Vec<_>>()
          .join(", "),
        lines(20, |i| {
          format!("          - {{name: x-retry-{i}, string_match: {{exact: \"yes\"}}}}")
        }),
        lines(20, |i| {
          format!("          - {{name: x-may-retry-{i}, present_match: true}}")
        }),
      ),
    ),
    get("/2"),
  ));
  // 20 hash policies, each of a header, a cookie or a query parameter of the request.
  out.push(setting(
    "hash_policies_20",
    one_vhost(
      "",
      &format!(
        "    - match: {{prefix: \"/\"}}\n      route:\n        cluster: backend\n        \
         hash_policy:\n{}",
        lines(20, |i| {
          match i % 3 {
            0 => format!("        - {{header: {{header_name: x-custom-header-{i}}}}}"),
            1 => format!("        - {{cookie: {{name: c{i}}}}}"),
            _ => format!("        - {{query_parameter: {{name: q{i}}}}}"),
          }
        })
      ),
    ),
    shape(
      "/2?q2=a&q5=b&q8=c&q11=d&q14=e&q17=f",
      many_headers()
        .into_iter()
        .chain([(
          "cookie".to_string(),
          "c1=a; c4=b; c7=c; c10=d; c13=e; c16=f; c19=g".to_string(),
        )])
        .collect(),
      0,
    ),
  ));
  // Every route but the last fails on a cookie, of the request's 10.
  out.push(setting(
    "cookie_matches_100",
    one_vhost(
      "",
      &lines(100, |r| {
        format!(
          "    - {{match: {{prefix: \"/\", cookies: [{{name: session, string_match: {{exact: \
           s{r}}}}}]}}, {TO_BACKEND}}}"
        )
      }),
    ),
    shape(
      "/2",
      vec![(
        "cookie".into(),
        "a=1; b=2; c=3; d=4; e=5; f=6; g=7; h=8; i=9; session=s99".into(),
      )],
      0,
    ),
  ));
  // A virtual host's match tree: a list of 200 predicates on a header, of which the last
  // matches.
  out.push(setting(
    "matcher_list_200",
    route_config(
      "",
      &format!(
        "  - name: bench\n    domains: [\"*\"]\n    matcher:\n      matcher_list:\n        \
         matchers:\n{}",
        lines(200, |i| {
          format!(
            "        - predicate: {{single_predicate: {{input: {{name: tenant, typed_config: \
             {{\"@type\": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, \
             header_name: x-tenant}}}}, value_match: {{exact: t{i}}}}}}}\n          on_match: \
             {{action: {{name: route, typed_config: {{\"@type\": \
             type.googleapis.com/envoy.config.route.v3.Route, match: {{prefix: \"/\"}}, \
             {TO_BACKEND}}}}}}}"
          )
        })
      ),
    ),
    shape("/2", vec![("x-tenant".into(), "t199".into())], 0),
  ));
  // 50 header mutations before the request is routed.
  out.push(Setting {
    name: "early_mutations_50",
    scoped: String::new(),
    routes: plain(),
    filters: String::new(),
    hcm: format!(
      "early_header_mutation_extensions:\n- name: early\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.http.early_header_mutation.header_mutation.v3.\
       HeaderMutation\n    mutations:\n{}",
      lines(50, |i| {
        match i % 5 {
          0 | 1 => format!(
            "    - append: {{header: {{key: x-early-{i}, value: \"%REQ(:path)%\"}}, \
             append_action: OVERWRITE_IF_EXISTS_OR_ADD}}"
          ),
          2 | 3 => format!("    - remove: x-custom-header-{i}"),
          _ => format!("    - remove_on_match: {{key_matcher: {{prefix: x-strip-{i}-}}}}"),
        }
      })
    ),
    shape: shape("/2", many_headers(), 0),
  });
  // An `x-forwarded-for` of 10 addresses, each looked up among 100 trusted ranges.
  out.push(Setting {
    name: "xff_trusted_cidrs_100",
    scoped: String::new(),
    routes: plain(),
    filters: String::new(),
    hcm: format!(
      "original_ip_detection_extensions:\n- name: xff\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.XffConfig\n    \
       xff_trusted_cidrs:\n      cidrs:\n      - {{address_prefix: 127.0.0.0, prefix_len: 8}}\n{}",
      lines(99, |i| format!(
        "      - {{address_prefix: 10.{i}.0.0, prefix_len: 16}}"
      ))
    ),
    shape: shape(
      "/2",
      vec![(
        "x-forwarded-for".into(),
        (0 .. 10)
          .map(|i| format!("10.{}.0.{i}", 98 - i))
          .collect::<Vec<_>>()
          .join(", "),
      )],
      0,
    ),
  });
  // A direct response that the last of 100 local reply mappers rewrites.
  out.push(Setting {
    name: "local_reply_mappers_100",
    scoped: String::new(),
    routes: one_vhost(
      "",
      "    - {match: {prefix: \"/\"}, direct_response: {status: 200, body: {inline_string: ok}}}\n",
    ),
    filters: String::new(),
    hcm: format!(
      "local_reply_config:\n  mappers:\n{}",
      lines(100, |i| {
        format!(
          "  - filter: {{header_filter: {{header: {{name: x-reply, string_match: {{exact: \
           r{i}}}}}}}}}\n    body: {{inline_string: \"reply {i}\"}}"
        )
      })
    ),
    shape: shape("/2", vec![("x-reply".into(), "r99".into())], 0),
  });
  // Scoped routes: 1000 scopes by a header's value, of which the request is in the last.
  out.push(Setting {
    name: "scopes_1000",
    scoped: format!(
      "scoped_routes:\n  name: scopes\n  scope_key_builder:\n    fragments:\n    - \
       header_value_extractor: {{name: x-scope, index: 0}}\n  \
       scoped_route_configurations_list:\n    scoped_route_configurations:\n{}    - name: \
       main\n      key: {{fragments: [{{string_key: scope-main}}]}}\n      \
       route_configuration:\nROUTES",
      lines(999, |i| {
        format!(
          "    - name: s{i}\n      key: {{fragments: [{{string_key: scope-{i}}}]}}\n      \
           route_configuration:\n        virtual_hosts:\n        - name: v{i}\n          \
           domains: [\"*\"]\n          routes:\n          - {{match: {{prefix: \"/\"}}, \
           direct_response: {{status: 200}}}}"
        )
      })
    ),
    routes: plain(),
    filters: String::new(),
    hcm: String::new(),
    shape: shape("/2", vec![("x-scope".into(), "scope-main".into())], 0),
  });
  // The local rate limit filter with 100 descriptors, of which the request's is the last. No
  // bucket runs out.
  out.push(setting(
    "local_rate_limit_descriptors_100",
    one_vhost(
      "",
      &format!(
        "    - match: {{prefix: \"/\"}}\n      {TO_BACKEND}\n      typed_per_filter_config:\n        \
         local_ratelimit:\n          \"@type\": type.googleapis.com/envoy.extensions.filters.http.\
         local_ratelimit.v3.LocalRateLimit\n          stat_prefix: bench_rl\n          \
         token_bucket: {{max_tokens: 1000000000, fill_interval: 1s}}\n          filter_enabled: \
         {{default_value: {{numerator: 100}}}}\n          filter_enforced: {{default_value: \
         {{numerator: 100}}}}\n          rate_limits:\n          - actions:\n            - \
         request_headers: {{header_name: x-user, descriptor_key: user}}\n          \
         descriptors:\n{}",
        lines(100, |i| {
          format!(
            "          - entries: [{{key: user, value: u{i}}}]\n            token_bucket: \
             {{max_tokens: 1000000000, fill_interval: 1s}}"
          )
        })
      ),
    ),
    shape("/2", vec![("x-user".into(), "u99".into())], 0),
  ));
  // A path of about 3 kB that the connection manager normalizes: dot segments and slashes to
  // merge in each of its 150 parts.
  out.push(Setting {
    hcm: "normalize_path: true\nmerge_slashes: true".to_string(),
    ..setting(
      "long_path_to_normalize",
      plain(),
      shape(
        &(0 .. 150)
          .map(|i| format!("/s{i}/./x/..//t{i}"))
          .collect::<String>(),
        vec![],
        0,
      ),
    )
  });
  // Responses of text that a compressor filter compresses, with each of its libraries.
  for (name, library, encoding) in [
    ("compressor_gzip_8k", "gzip.compressor.v3.Gzip", "gzip"),
    ("compressor_brotli_8k", "brotli.compressor.v3.Brotli", "br"),
    ("compressor_zstd_8k", "zstd.compressor.v3.Zstd", "zstd"),
  ] {
    out.push(Setting {
      name,
      scoped: String::new(),
      routes: plain(),
      filters: format!(
        "- name: bench_compressor\n  typed_config:\n    \"@type\": \
         type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor\n    \
         compressor_library:\n      name: lib\n      typed_config: {{\"@type\": \
         type.googleapis.com/envoy.extensions.compression.{library}}}\n"
      ),
      hcm: String::new(),
      shape: shape(
        "/text/8192",
        vec![("accept-encoding".into(), encoding.into())],
        0,
      ),
    });
  }
  // 90 request headers, near the most a request may have by default.
  out.push(setting(
    "request_headers_90",
    plain(),
    shape(
      "/2",
      (0 .. 90)
        .map(|i| {
          (
            format!("x-custom-header-{i}"),
            format!("some-value-{i}-0123456789"),
          )
        })
        .collect(),
      0,
    ),
  ));
  out
}

struct Result {
  requests: u64,
  secs: f64,
  p50_us: u64,
  p99_us: u64,
  cpu_us_per_req: f64,
}

fn read_response(conn: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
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
  // A compressed body has no length: it is chunks up to an empty one.
  if head.contains("transfer-encoding: chunked") {
    let mut at = head_end;
    loop {
      match httparse::parse_chunk_size(&buf[at ..]) {
        Ok(httparse::Status::Complete((n, size))) => {
          let end = at + n + size as usize + 2;
          if buf.len() >= end {
            at = end;
            if size == 0 {
              buf.drain(.. at);
              return true;
            }
            continue;
          }
        },
        Ok(httparse::Status::Partial) => {},
        Err(_) => panic!("bad chunk after {head}"),
      }
      match conn.read(&mut chunk) {
        Ok(0) | Err(_) => return false,
        Ok(n) => buf.extend_from_slice(&chunk[.. n]),
      }
    }
  }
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
  assert!(
    head.starts_with("http/1.1 200"),
    "{head}{}",
    String::from_utf8_lossy(&buf[head_end .. head_end + len])
  );
  buf.drain(.. head_end + len);
  true
}

/// Waits for Envoy to close a connection it answered with `connection: close`, then resets it,
/// which leaves no TIME_WAIT socket on either end: those otherwise pile up to the kernel's limit,
/// new connections cost much more until the table is full than after, and the side that runs while
/// it fills goes slower for it.
fn reset_after_close(mut conn: TcpStream) {
  let mut byte = [0u8; 1];
  while matches!(conn.read(&mut byte), Ok(1)) {}
  let linger = libc::linger {
    l_onoff: 1,
    l_linger: 0,
  };
  // SAFETY: the descriptor is the stream's own, and the option is the size given.
  unsafe {
    libc::setsockopt(
      conn.as_raw_fd(),
      libc::SOL_SOCKET,
      libc::SO_LINGER,
      (&linger as *const libc::linger).cast(),
      std::mem::size_of::<libc::linger>() as libc::socklen_t,
    );
  }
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
          if c.write_all(&request).is_err() || !read_response(c, &mut buf) {
            conn = None;
            continue;
          }
          if measuring.load(Ordering::Relaxed) {
            lat.push(t.elapsed().as_micros() as u64);
          }
          if close {
            reset_after_close(conn.take().unwrap());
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
  (conns, streams, threads): (usize, usize, usize),
  shape: Shape,
  stop: &Arc<AtomicBool>,
  measuring: &Arc<AtomicBool>,
) -> Workers {
  let (stop, measuring) = (stop.clone(), measuring.clone());
  let shape = Arc::new(shape);
  vec![std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(threads)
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
      (case.conns, streams, case.threads),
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

fn env_number(name: &str, default: usize) -> usize {
  std::env::var(name)
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(default)
}

#[test]
#[ignore]
fn v1_against_v2() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  pin();
  let backend = Backend::minimal();
  let routes = standard_routes();
  let additions = Additions {
    routes: &routes,
    plain: true,
    ..Default::default()
  };
  let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
  print_header();
  compare(&envoy, cases());
}

/// Envoy's memory for each idle keep-alive connection, after a GET on it, with HTTP/1.1 and HTTP/2
/// clients: the bytes allocated while `BENCH_CONNS` connections are open, less those before they
/// opened, over their number.
#[test]
#[ignore]
fn idle_connections() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  pin();
  let backend = Backend::minimal();
  let routes = standard_routes();
  let additions = Additions {
    routes: &routes,
    plain: true,
    ..Default::default()
  };
  let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
  let conns = env_number("BENCH_CONNS", 2000);
  println!(
    "{:<30} {:>6} | {:>9} {:>9} {:>7}",
    "idle connection", "conns", "v1 bytes", "v2 bytes", "v2/v1"
  );
  for http2 in [false, true] {
    let mut bytes = [0.0; 2];
    for (side, port) in [envoy.v1_port, envoy.v2_port].into_iter().enumerate() {
      // What the first connections make once, such as the upstream connection, is made before.
      hold_idle(port, 50, http2, || ());
      let before = settled_allocation(&envoy);
      let during = hold_idle(port, conns, http2, || settled_allocation(&envoy));
      bytes[side] = (during as f64 - before as f64) / conns as f64;
    }
    println!(
      "{:<30} {:>6} | {:>9.0} {:>9.0} {:>6.2}x",
      if http2 { "h2_idle" } else { "h1_idle" },
      conns,
      bytes[0],
      bytes[1],
      bytes[1] / bytes[0]
    );
  }
}

/// Envoy's memory for each request that awaits its response, with HTTP/1.1 clients, a request
/// each, and HTTP/2 clients, of 100 streams each: the bytes allocated while `BENCH_CONNS` requests
/// await theirs, less those before, over their number. Each has an upstream connection of its own,
/// as the backend holds the response.
#[test]
#[ignore]
fn inflight_requests() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  pin();
  let backend = Backend::minimal();
  let routes = standard_routes();
  let additions = Additions {
    routes: &routes,
    plain: true,
    ..Default::default()
  };
  let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
  let requests = env_number("BENCH_CONNS", 1000);
  println!(
    "{:<30} {:>6} | {:>9} {:>9} {:>7}",
    "inflight request", "reqs", "v1 bytes", "v2 bytes", "v2/v1"
  );
  for http2 in [false, true] {
    let mut bytes = [0.0; 2];
    for (side, port) in [envoy.v1_port, envoy.v2_port].into_iter().enumerate() {
      hold_idle(port, 50, http2, || ());
      let before = settled_allocation(&envoy);
      let during = hold_inflight(port, requests, http2, || {
        await_upstreams(&envoy, |active| active >= requests as i64);
        settled_allocation(&envoy)
      });
      await_upstreams(&envoy, |active| active < 100);
      bytes[side] = (during as f64 - before as f64) / requests as f64;
    }
    println!(
      "{:<30} {:>6} | {:>9.0} {:>9.0} {:>6.2}x",
      if http2 { "h2_inflight" } else { "h1_inflight" },
      requests,
      bytes[0],
      bytes[1],
      bytes[1] / bytes[0]
    );
  }
}

/// Waits until the backend cluster's active connections are as `enough` asks.
fn await_upstreams(envoy: &Envoy, enough: impl Fn(i64) -> bool) {
  let deadline = Instant::now() + Duration::from_secs(60);
  loop {
    let active: i64 = envoy
      .stats("cluster.backend.upstream_cx_active")
      .values()
      .sum();
    if enough(active) {
      return;
    }
    assert!(Instant::now() < deadline, "{active} upstream connections");
    std::thread::sleep(Duration::from_millis(50));
  }
}

/// Sends `n` GETs of `/hold` to `port`, then calls `measure` while they await their responses,
/// and closes their connections.
fn hold_inflight<T>(port: u16, n: usize, http2: bool, measure: impl FnOnce() -> T) -> T {
  let request = h1_request(&shape("/hold", Vec::new(), 0), false);
  if !http2 {
    let conns: Vec<TcpStream> = (0 .. n)
      .map(|_| {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(&request).unwrap();
        c
      })
      .collect();
    let measured = measure();
    drop(conns);
    return measured;
  }
  const STREAMS: usize = 100;
  let rt = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  let held = rt.block_on(async {
    let mut held = Vec::new();
    for _ in 0 .. n.div_ceil(STREAMS) {
      let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
      let (send, conn) = h2::client::handshake(tcp).await.unwrap();
      let task = tokio::spawn(async move {
        let _ = conn.await;
      });
      let mut send = send.ready().await.unwrap();
      let mut responses = Vec::new();
      for _ in 0 .. STREAMS.min(n - held.len() * STREAMS) {
        let request = http::Request::get("http://example.com/hold")
          .body(())
          .unwrap();
        responses.push(send.send_request(request, true).unwrap().0);
      }
      held.push((send, task, responses));
    }
    held
  });
  let measured = measure();
  drop(held);
  drop(rt);
  measured
}

/// The bytes allocated once Envoy has settled: the least of a few readings apart.
fn settled_allocation(envoy: &Envoy) -> u64 {
  (0 .. 3)
    .map(|_| {
      std::thread::sleep(Duration::from_millis(300));
      envoy.allocated_bytes()
    })
    .min()
    .unwrap()
}

/// Opens `n` connections to `port`, sends a GET on each and reads its response, then calls
/// `measure` while they are open and idle, and closes them.
fn hold_idle<T>(port: u16, n: usize, http2: bool, measure: impl FnOnce() -> T) -> T {
  let request = h1_request(&shape("/", Vec::new(), 0), false);
  if !http2 {
    let conns: Vec<TcpStream> = (0 .. n)
      .map(|_| {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(&request).unwrap();
        assert!(read_response(&mut c, &mut Vec::new()));
        c
      })
      .collect();
    let measured = measure();
    drop(conns);
    return measured;
  }
  let rt = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  let held = rt.block_on(async {
    let mut held = Vec::new();
    for _ in 0 .. n {
      let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
      let (mut send, conn) = h2::client::handshake(tcp).await.unwrap();
      let task = tokio::spawn(async move {
        let _ = conn.await;
      });
      let request = http::Request::get("http://example.com/").body(()).unwrap();
      let (response, _) = send.send_request(request, true).unwrap();
      let mut body = response.await.unwrap().into_body();
      while let Some(data) = body.data().await {
        let data = data.unwrap();
        let _ = body.flow_control().release_capacity(data.len());
      }
      held.push((send, task));
    }
    held
  });
  let measured = measure();
  drop(held);
  drop(rt);
  measured
}

/// Like `v1_against_v2`, under configurations that make a request cost more: long lists of routes
/// and of what a route matches, many virtual hosts, match trees, header changes at every level,
/// and filters with much to do. Each of `settings` runs in an Envoy of its own, over HTTP/1.1 and
/// HTTP/2.
#[test]
#[ignore]
fn odd_configs() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  pin();
  let backend = Backend::minimal();
  print_header();
  for s in settings() {
    let case = |name: String, conns, proto| Case {
      name,
      conns,
      proto,
      shape: s.shape.clone(),
      threads: 4,
    };
    let cases = vec![
      case(format!("h1_{}", s.name), 16, Proto::H1 { close: false }),
      case(format!("h2_{}", s.name), 4, Proto::H2 { streams: 8 }),
    ];
    if !cases.iter().any(|c| kept(&c.name)) {
      continue;
    }
    let additions = Additions {
      routes: &s.routes,
      filters: &s.filters,
      hcm: &s.hcm,
      scoped: &s.scoped,
      plain: true,
      ..Default::default()
    };
    let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
    compare(&envoy, cases);
  }
}

/// `BENCH_CGROUP` from `bench-cgroup.sh`, with this process moved into its `load` group, in which
/// the script started it.
fn bench_cgroup() -> Option<PathBuf> {
  let dir = PathBuf::from(std::env::var_os("BENCH_CGROUP")?);
  let procs = dir.join("load/cgroup.procs");
  if let Err(e) = std::fs::write(&procs, std::process::id().to_string()) {
    panic!(
      "cannot move the bench into {}: {e}; run it with bench-cgroup.sh",
      procs.display()
    );
  }
  Some(dir)
}

/// Like `v1_against_v2` with a worker for each CPU of Envoy's, and many connections and streams on
/// each worker: Envoy runs in the `envoy` cgroup of `BENCH_CGROUP` (see `bench-cgroup.sh`), and the
/// bench and the backend in its `load` group. Both sides run in the one Envoy, on the same workers.
#[test]
#[ignore]
fn many_workers() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  let Some(cgroup) = bench_cgroup() else {
    eprintln!("skipped: run it with bench-cgroup.sh");
    return;
  };
  let cpus = |group: &str| {
    std::fs::read_to_string(cgroup.join(group).join("cpuset.cpus.effective")).unwrap()
  };
  let (envoy_cpus, load_cpus) = (cpus("envoy"), cpus("load"));
  let workers = cpu_list(&envoy_cpus).len();
  eprintln!(
    "{workers} workers on CPUs {}, the load on CPUs {}",
    envoy_cpus.trim(),
    load_cpus.trim()
  );
  let backend = Backend::minimal_with(2 * workers);
  let envoy_cgroup = cgroup.join("envoy");
  let routes = standard_routes();
  let additions = Additions {
    routes: &routes,
    plain: true,
    workers,
    cgroup: Some(&envoy_cgroup),
    // Each worker's own listen socket would take whichever connections the kernel's hash of
    // their ports gives it, an uneven share of the HTTP/2 connections and a new one each run, and
    // that share, not the side, would decide the latency.
    listener: "connection_balance_config: {exact_balance: {}}",
    ..Default::default()
  };
  let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
  print_header();
  compare(&envoy, many_worker_cases(workers));
}

/// The names of the columns of `compare`'s rows.
fn print_header() {
  println!(
    "{:<30} {:>6} | {:>9} {:>9} {:>7} | {:>8} {:>8} | {:>8} {:>8} | {:>8} {:>8}",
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
}

/// Whether `BENCH_ONLY` keeps the case of this name.
fn kept(name: &str) -> bool {
  name.contains(&std::env::var("BENCH_ONLY").unwrap_or_default())
}

/// Runs both sides of each case and prints a row for each.
fn compare(envoy: &Envoy, cases: Vec<Case>) {
  let secs = env_number("BENCH_SECS", 3) as u64;
  let rounds = env_number("BENCH_ROUNDS", 2);
  for case in cases.into_iter().filter(|c| kept(&c.name)) {
    let (mut v1, mut v2): (Option<Result>, Option<Result>) = (None, None);
    let side = std::env::var("BENCH_SIDE").unwrap_or_default();
    // The first seconds of load after a pause run much faster than the rest, which the best
    // round of whichever side goes first would show: both sides warm up unmeasured.
    for port in [envoy.v1_port, envoy.v2_port] {
      if (side == "v1" && port != envoy.v1_port) || (side == "v2" && port != envoy.v2_port) {
        continue;
      }
      let r = run(envoy, port, &case, secs.min(2));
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
        let r = run(envoy, port, &case, secs);
        let rps = r.requests as f64 / r.secs;
        if std::env::var_os("BENCH_EACH").is_some() {
          let side = if port == envoy.v1_port { "v1" } else { "v2" };
          eprintln!(
            "  {side}: {rps:.0} req/s, {:.1}us cpu, p50 {}us, p99 {}us",
            r.cpu_us_per_req, r.p50_us, r.p99_us
          );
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
      "{:<30} {:>6} | {:>9.0} {:>9.0} {:>6.2}x | {:>6.1}us {:>6.1}us | {:>6}us {:>6}us | {:>6}us \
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

/// Envoy's allocated bytes once it settles after each of `BENCH_ROUNDS` rounds of load on a case,
/// for both sides, with the clients' connections closed: what a request or a connection leaves
/// behind shows as growth from round to round. The cases are those of `v1_against_v2` and
/// `odd_configs`.
#[test]
#[ignore]
fn allocation_after_load() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an optimized Envoy binary");
    return;
  };
  pin();
  let backend = Backend::minimal();
  let secs = env_number("BENCH_SECS", 3) as u64;
  let rounds = env_number("BENCH_ROUNDS", 4);
  let measure = |envoy: &Envoy, cases: Vec<Case>| {
    for case in cases.into_iter().filter(|c| kept(&c.name)) {
      for (side, port) in [("v1", envoy.v1_port), ("v2", envoy.v2_port)] {
        let mut readings = Vec::new();
        for _ in 0 .. rounds {
          run(envoy, port, &case, secs);
          readings.push(settled_allocation(envoy));
        }
        let kib: Vec<String> = readings
          .windows(2)
          .map(|w| format!("{:+}", (w[1] as i64 - w[0] as i64) / 1024))
          .collect();
        println!(
          "{:<30} {side} | {:>8} KiB, then {} KiB",
          case.name,
          readings[0] / 1024,
          kib.join(" ")
        );
      }
    }
  };
  let routes = standard_routes();
  let additions = Additions {
    routes: &routes,
    plain: true,
    ..Default::default()
  };
  let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
  measure(&envoy, cases());
  drop(envoy);
  for s in settings() {
    let cases = vec![
      Case {
        name: format!("h1_{}", s.name),
        conns: 16,
        proto: Proto::H1 { close: false },
        shape: s.shape.clone(),
        threads: 4,
      },
      Case {
        name: format!("h2_{}", s.name),
        conns: 4,
        proto: Proto::H2 { streams: 8 },
        shape: s.shape.clone(),
        threads: 4,
      },
    ];
    if !cases.iter().any(|c| kept(&c.name)) {
      continue;
    }
    let additions = Additions {
      routes: &s.routes,
      filters: &s.filters,
      hcm: &s.hcm,
      scoped: &s.scoped,
      plain: true,
      ..Default::default()
    };
    let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
    measure(&envoy, cases);
  }
}
