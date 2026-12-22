//! Sends the same traffic to Envoy's HTTP connection manager and to HCM v2 and requires the client,
//! the backend and the recorder filter to see the same thing. Needs `ENVOY_BIN` and the modules
//! built first: `cargo build --workspace && ENVOY_BIN=... cargo test -p hcm_v2_compat`.

use hcm_v2_compat::*;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
struct Observation {
  client: ClientView,
  upstream: Vec<String>,
  trace: Vec<String>,
  access_log: Vec<String>,
  /// The traces reported to the Zipkin collector, each as the tree of its spans.
  spans: Vec<String>,
  /// How the recorder's counters and gauges changed.
  stats: Vec<String>,
  /// How the HCM's counters and gauges changed, of those HCM v2 keeps.
  hcm_stats: Vec<String>,
  /// How the router's counters of clusters and virtual hosts changed.
  router_stats: Vec<String>,
  /// How the counters of filters named by their own stat prefix changed.
  filter_stats: Vec<String>,
}

/// The stat prefix of the filters whose stats are named by their own.
const FILTER_STATS: &str = "compat_";

/// The namespace of modules' metrics, which HCM v2's own stats are in.
const NAMESPACE: &str = "dynamicmodulescustom.";

/// The stats an HCM names with `prefix`: HCM v2's, in the namespace, by their names after it.
fn own_stats(envoy: &Envoy, hcm: Hcm, prefix: &str) -> std::collections::BTreeMap<String, i64> {
  match hcm {
    Hcm::V1 => envoy.stats(prefix),
    Hcm::V2 => envoy
      .stats(&format!("{NAMESPACE}{prefix}"))
      .into_iter()
      .filter_map(|(name, value)| Some((name.strip_prefix(NAMESPACE)?.to_string(), value)))
      .collect(),
  }
}

/// The stats of filters that are not under a connection manager's prefix: those named by a
/// filter's own prefix, and those of a route's stateful sessions.
fn filter_stats(envoy: &Envoy, hcm: Hcm) -> std::collections::BTreeMap<String, i64> {
  let mut stats = own_stats(envoy, hcm, FILTER_STATS);
  stats.extend(own_stats(envoy, hcm, "stateful_session."));
  // The gRPC access loggers' stats, which the listeners share.
  stats.extend(own_stats(envoy, hcm, "access_logs."));
  stats
}

/// The recorder's counters and gauges, in the namespace of modules' metrics.
const RECORDER_STATS: &str = "dynamicmodulescustom.recorder.";

/// The HCM's counters and gauges, by their names after its stat prefix.
fn hcm_stats(envoy: &Envoy, hcm: Hcm) -> std::collections::BTreeMap<String, i64> {
  let prefix = match hcm {
    Hcm::V1 => "http.v1.",
    Hcm::V2 => "http.v2.",
  };
  own_stats(envoy, hcm, prefix)
    .into_iter()
    .filter_map(|(name, value)| Some((name.strip_prefix(prefix)?.to_string(), value)))
    .collect()
}

/// The router's counters of clusters and virtual hosts, and its flow control counters of clusters,
/// which both HCMs charge. The connection pools' counters of clusters are left out, as HCM v2 uses
/// TCP pools instead of HTTP ones, except `upstream_rq_total`, which HCM v2 keeps.
fn router_stats(envoy: &Envoy, hcm: Hcm) -> std::collections::BTreeMap<String, i64> {
  const POOL: &[&str] = &["upstream_rq_active", "upstream_rq_cancelled"];
  let mut stats = envoy.stats("cluster.");
  stats.retain(|name, _| {
    let leaf = name.rsplit('.').next().unwrap_or(name);
    // The tracers report their spans to the collector when they like.
    if name.starts_with("cluster.collector.") {
      return false;
    }
    (leaf.starts_with("upstream_rq_")
      && !leaf.starts_with("upstream_rq_pending_")
      && !POOL.contains(&leaf))
      || leaf.starts_with("upstream_internal_redirect_")
      || leaf.starts_with("upstream_flow_control_")
      || leaf == "retry_or_shadow_abandoned"
      // The stats of the gRPC stats and gRPC-Web filters.
      || name.contains(".grpc.")
      || name.contains(".grpc-web.")
      // Those the external authorization and rate limit filters keep by cluster.
      || name.contains(".ext_authz.")
      || name.contains(".ratelimit.")
  });
  stats.extend(envoy.stats("vhost."));
  stats.extend(own_stats(envoy, hcm, "http1."));
  // Which library Envoy's codec uses means nothing to HCM v2's.
  stats.extend(
    own_stats(envoy, hcm, "http2.")
      .into_iter()
      .filter(|(name, _)| !name.contains("nghttp2_") && !name.contains("oghttp2_")),
  );
  // Each HCM has its own cluster for outlier detection, and its TLS client its own cluster.
  let (own, other) = match hcm {
    Hcm::V1 => (
      ["outlier_v1", "cluster.v1_mtls."],
      ["outlier_v2", "cluster.v2_mtls."],
    ),
    Hcm::V2 => (
      ["outlier_v2", "cluster.v2_mtls."],
      ["outlier_v1", "cluster.v1_mtls."],
    ),
  };
  stats
    .into_iter()
    .filter(|(name, _)| !other.iter().any(|o| name.contains(o)))
    .map(|(name, value)| {
      let name = name
        .replace(own[0], "outlier_v*")
        .replace(own[1], "cluster.v*_mtls.");
      (name, value)
    })
    .collect()
}

/// The TCP connection pool counts a try in `upstream_rq_total` when it hands the try a connection,
/// which is before the cluster's `max_requests` circuit breaker can refuse it, so the count is
/// left out of a case the breaker refused a try in.
fn pool_overflow(changes: Vec<String>) -> Vec<String> {
  if !changes
    .iter()
    .any(|c| c.contains(".upstream_rq_active_overflow "))
  {
    return changes;
  }
  changes
    .into_iter()
    .filter(|c| !c.contains(".upstream_rq_total "))
    .collect()
}

fn changes(
  before: &std::collections::BTreeMap<String, i64>,
  after: &std::collections::BTreeMap<String, i64>,
) -> Vec<String> {
  after
    .iter()
    .filter_map(|(name, value)| {
      let change = value - before.get(name).copied().unwrap_or(0);
      (change != 0).then(|| format!("{name} {change:+}"))
    })
    .collect()
}

/// The changes of the filters' stats. Both listeners' filters set the same gauges of the bandwidth
/// limit filter to the size of what they last saw, so these are shown as they are rather than by
/// how they changed.
fn filter_changes(
  before: &std::collections::BTreeMap<String, i64>,
  after: &std::collections::BTreeMap<String, i64>,
) -> Vec<String> {
  let set = |name: &str| name.ends_with("_incoming_size") || name.ends_with("_allowed_size");
  let mut all = changes(before, after);
  all.retain(|change| !set(change.split(' ').next().unwrap_or_default()));
  all.extend(
    after
      .iter()
      .filter(|(name, _)| set(name))
      .map(|(name, value)| format!("{name} ={value}")),
  );
  all.sort();
  all
}

/// Each step on a connection of its own, for requests whose responses can close their connections.
fn each_alone(steps: Vec<Step>) -> Vec<Step> {
  steps.into_iter().map(Step::alone).collect()
}

fn observe(envoy: &Envoy, backend: &Backend, hcm: Hcm, steps: &[Step]) -> Observation {
  backend.take_requests();
  backend.take_traces(hcm);
  envoy.take_traces(hcm);
  envoy.take_access_logs(hcm);
  let stats = envoy.stats(RECORDER_STATS);
  let kept: Vec<String> = hcm_stats(envoy, Hcm::V2).into_keys().collect();
  let hcm_before = hcm_stats(envoy, hcm);
  let router_before = router_stats(envoy, hcm);
  let filter_before = filter_stats(envoy, hcm);
  // A step that changes the listener's secret ends the connection of the steps before it.
  let mut client = ClientView::default();
  for steps in steps.split_inclusive(|s| s.secret.is_some()) {
    let (steps, secret) = match steps.split_last() {
      Some((last, before)) if last.secret.is_some() => (before, last.secret.as_deref()),
      _ => (steps, None),
    };
    for steps in steps.chunk_by(|_, next| !next.alone) {
      let view = run_client_with(envoy.port(hcm), steps, Some(backend.port));
      client.responses.extend(view.responses);
      client.end = if steps[0].alone && !client.end.is_empty() {
        format!("{}, {}", client.end, view.end)
      } else {
        view.end
      };
    }
    if let Some(value) = secret {
      envoy.set_secret(hcm, value);
    }
  }
  // Streams are traced when they complete, which can be just after the client has the response.
  let expected = client
    .responses
    .iter()
    .filter(|r| r.starts_with("HTTP/"))
    .count();
  let deadline = Instant::now() + Duration::from_secs(2);
  while (envoy.trace_lines(hcm) < expected || envoy.access_log_lines(hcm) < expected)
    && Instant::now() < deadline
  {
    std::thread::sleep(Duration::from_millis(10));
  }
  // Access logs go to the access log service once their streams complete.
  while backend.als_expected() && backend.als_entries() < expected && Instant::now() < deadline {
    std::thread::sleep(Duration::from_millis(10));
  }
  std::thread::sleep(Duration::from_millis(50));
  // The connection's stats change when Envoy destroys it, just after the client closes it.
  let active = |s: &std::collections::BTreeMap<String, i64>| {
    s.get("downstream_cx_active").copied().unwrap_or(0)
  };
  let deadline = Instant::now() + Duration::from_secs(2);
  let mut hcm_after = hcm_stats(envoy, hcm);
  while active(&hcm_after) > active(&hcm_before) && Instant::now() < deadline {
    std::thread::sleep(Duration::from_millis(10));
    hcm_after = hcm_stats(envoy, hcm);
  }
  // Spans are reported once their streams are done, each in a request of its own.
  if backend.spans_expected() {
    let deadline = Instant::now() + Duration::from_secs(2);
    let (mut reports, mut since) = (backend.span_reports(), Instant::now());
    while since.elapsed() < Duration::from_millis(150) && Instant::now() < deadline {
      std::thread::sleep(Duration::from_millis(10));
      if backend.span_reports() != reports {
        (reports, since) = (backend.span_reports(), Instant::now());
      }
    }
  }
  Observation {
    client,
    upstream: {
      // An access log stream opens and sends its entries as they come, which races the requests
      // to the backend, as a rate limit quota stream does its reports: their lines are kept in
      // their order, after the requests. The calls of the
      // OpenTelemetry access logger come as its flush timer fires, so that only the first of each
      // of their heads and resources is kept.
      let (mut requests, als): (Vec<String>, Vec<String>) = backend
        .take_requests()
        .iter()
        .map(|r| normalize_request(r))
        .partition(|r| {
          !r.starts_with("als ")
            && !r.starts_with("otel ")
            && !r.starts_with("rlqs ")
            && !r.contains(" /envoy.service.rate_limit_quota.")
            && !r.contains(" /envoy.service.accesslog.")
            && !r.contains(" /opentelemetry.proto.collector.")
        });
      // Requests sent at once on streams of a connection race each other to the backend.
      if steps.iter().any(|s| s.h2.len() > 1) {
        requests.sort();
      }
      for line in als {
        let head = line.starts_with("otel resource") || line.contains(" /opentelemetry.");
        if !head || !requests.contains(&line) {
          requests.push(line);
        }
      }
      requests
    },
    spans: backend.take_traces(hcm),
    trace: envoy.take_traces(hcm),
    access_log: envoy.take_access_logs(hcm),
    stats: changes(&stats, &envoy.stats(RECORDER_STATS)),
    router_stats: pool_overflow(changes(&router_before, &router_stats(envoy, hcm))),
    filter_stats: filter_changes(&filter_before, &filter_stats(envoy, hcm)),
    hcm_stats: kept
      .iter()
      .filter_map(|name| {
        let value = |s: &std::collections::BTreeMap<String, i64>| s.get(name).copied().unwrap_or(0);
        let change = value(&hcm_after) - value(&hcm_before);
        // Responses differ in length with `x-envoy-upstream-service-time`.
        (change != 0).then(|| match name.as_str() {
          "downstream_cx_tx_bytes_total" => format!("{name} changed"),
          _ => format!("{name} {change:+}"),
        })
      })
      .collect(),
  }
}

type Case = (&'static str, Vec<Step>);

fn get(path: &str) -> Step {
  Step::new(format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
}

fn head(path: &str) -> Step {
  Step::new(format!("HEAD {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
}

fn req(path: &str, headers: &str) -> Step {
  Step::new(format!("GET {path} HTTP/1.1\r\n{headers}\r\n").as_bytes())
}

fn routing_cases() -> Vec<(&'static str, Vec<Step>)> {
  let host = "Host: example.com\r\n";
  let retries = "Host: retries.example.com\r\n";
  let redirects = "Host: redirects.example.com\r\n";
  let templates = "Host: templates.example.com\r\n";
  let mirrors = "Host: mirrors.example.com\r\n";
  let hashing = "Host: hashing.example.com\r\n";
  let subsets = "Host: subsets.example.com\r\n";
  let metadata = "Host: metadata.example.com\r\n";
  let vclusters = "Host: vclusters.example.com\r\n";
  vec![
    ("vhost_exact", vec![req("/", "Host: other.example.com\r\n")]),
    (
      "vhost_exact_with_port",
      vec![req("/", "Host: other.example.com:80\r\n")],
    ),
    ("vhost_case", vec![req("/", "Host: OTHER.Example.com\r\n")]),
    (
      "tls_format_without_tls",
      vec![req("/info", "Host: tls.example.com\r\n")],
    ),
    (
      "proxy_protocol_state",
      vec![req("/proxied", "Host: tls.example.com\r\n")],
    ),
    (
      "internal_only_headers",
      vec![req(
        "/",
        "Host: example.com\r\nx-internal-only: s\r\nx-kept: k\r\n",
      )],
    ),
    (
      "vhost_suffix_wildcard",
      vec![req("/", "Host: a.b.wild.example.com\r\n")],
    ),
    (
      "vhost_suffix_wildcard_needs_a_char",
      vec![req("/", "Host: .wild.example.com\r\n")],
    ),
    (
      "vhost_prefix_wildcard",
      vec![req("/", "Host: pre.anything:8080\r\n")],
    ),
    (
      "vhost_require_tls",
      vec![req("/a?b=c", "Host: secure.example.com\r\n")],
    ),
    (
      "vhost_require_tls_forwarded_https",
      vec![req(
        "/",
        "Host: secure.example.com\r\nx-forwarded-proto: https\r\n",
      )],
    ),
    (
      "no_route",
      vec![
        req("/", "Host: noroute.example.com\r\n"),
        req("/only", "Host: noroute.example.com\r\n"),
      ],
    ),
    ("exact_path_ignores_query", vec![req("/exact?x=1", host)]),
    ("exact_path_mismatch", vec![req("/exact/more", host)]),
    ("direct_response", vec![req("/direct", host)]),
    ("non_forwarding_route", vec![req("/non-forwarding", host)]),
    (
      "direct_response_head",
      vec![Step::new(
        b"HEAD /direct HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )],
    ),
    ("direct_response_empty", vec![req("/empty-direct", host)]),
    ("redirect_host_and_path", vec![req("/redirect?a=b", host)]),
    (
      "redirect_https",
      vec![req("/https/x", "Host: example.com:8080\r\n")],
    ),
    (
      "redirect_port",
      vec![req("/port-redirect", "Host: example.com:80\r\n")],
    ),
    (
      "redirect_prefix_strip_query",
      vec![req("/prefix-redirect/a?b=c", host)],
    ),
    ("prefix_rewrite", vec![req("/rewrite/a?b=1", host)]),
    ("regex_rewrite", vec![req("/regex/42", host)]),
    ("regex_mismatch", vec![req("/regex/4x", host)]),
    (
      "header_match",
      vec![req("/header", "Host: example.com\r\nx-match: yes\r\n")],
    ),
    (
      "header_range_match",
      vec![req("/header", "Host: example.com\r\nx-range: 9\r\n")],
    ),
    (
      "header_range_mismatch",
      vec![req("/header", "Host: example.com\r\nx-range: 10\r\n")],
    ),
    (
      "header_present_false",
      vec![req(
        "/header",
        "Host: example.com\r\nx-range: 5\r\nx-absent: 1\r\n",
      )],
    ),
    (
      "header_repeated_values",
      vec![
        req(
          "/header",
          "Host: example.com\r\nx-range: 50\r\nx-range: 5\r\n",
        ),
        req(
          "/header",
          "Host: example.com\r\nx-match: no\r\nx-match: yes\r\n",
        ),
      ],
    ),
    (
      "header_inverted",
      vec![
        req("/invert", "Host: example.com\r\nx-inv: yes\r\n"),
        req(
          "/invert",
          "Host: example.com\r\nx-inv: yes\r\nx-inv: no\r\n",
        ),
        req("/invert", host),
        req(
          "/invert",
          "Host: example.com\r\nx-inv: no\r\nx-maybe: 1\r\n",
        ),
      ],
    ),
    ("query_match", vec![req("/query?q=1&p", host)]),
    (
      "query_parsing",
      vec![
        req("/query?p&q=1", host),
        req("/query?q=1&q=2&p", host),
        req("/query?q=2&q=1&p", host),
        req("/query?&&q=1&p=", host),
        req("/query?q=1&p&", host),
      ],
    ),
    (
      "path_parameters_ignored",
      vec![req("/exact;jsessionid=1?x", host), req("/sep;a/b", host)],
    ),
    ("regex_with_query", vec![req("/regex/42?x=1", host)]),
    (
      "empty_forwarded_proto",
      vec![req("/", "Host: example.com\r\nx-forwarded-proto:\r\n")],
    ),
    ("query_mismatch", vec![req("/query?q=2&p=1", host)]),
    (
      "query_params_logged",
      vec![
        req("/?a=%41%2F%zz%20b%e2%82%ac&long=0123456789", host),
        req("/?", host),
        req("/?%4", host),
      ],
    ),
    ("query_missing_param", vec![req("/query?q=1", host)]),
    (
      "strict_check_max_retries",
      vec![req(
        "/",
        "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-max-retries: x\r\n",
      )],
    ),
    (
      "strict_check_of_a_missing_cluster",
      vec![req(
        "/missing-cluster",
        "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-max-retries: x\r\n",
      )],
    ),
    (
      "strict_check_valid",
      vec![
        req(
          "/",
          "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-retry-on: 5xx, \
           reset\r\nx-envoy-max-retries: 2\r\nx-envoy-retry-grpc-on: bogus\r\n",
        ),
        req(
          "/",
          "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-upstream-stream-duration-ms: \
           60000\r\nx-envoy-upstream-rq-timeout-alt-response: \
           1\r\nx-envoy-hedge-on-per-try-timeout: true\r\nx-envoy-retriable-header-names: \
           a\r\nx-envoy-retriable-status-codes: 500\r\nx-envoy-upstream-rq-per-try-timeout-ms: \
           60000\r\nx-envoy-ip-tags: t\r\n",
        ),
        req(
          "/direct",
          "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-retry-on: no\r\n",
        ),
        req("/", "Host: example.com\r\nx-envoy-retry-on: bogus\r\n"),
      ],
    ),
    (
      "strict_check_retry_on",
      vec![req(
        "/",
        "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-retry-on: \
         5xx\r\nx-envoy-retry-on: bogus\r\n",
      )],
    ),
    ("route_timeout", vec![req("/slow", host), req("/", host)]),
    (
      "route_timeout_alt_response",
      vec![req(
        "/slow",
        "Host: example.com\r\nx-forwarded-for: \
         10.0.0.1\r\nx-envoy-upstream-rq-timeout-alt-response: 1\r\n",
      )],
    ),
    (
      "route_timeout_from_header",
      vec![req(
        "/slow-no-timeout",
        "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-upstream-rq-timeout-ms: 200\r\n",
      )],
    ),
    ("per_try_timeout", vec![req("/slow-per-try", host)]),
    ("hedge_on_per_try_timeout", vec![req("/slow-hedge", host)]),
    ("per_try_idle_timeout", vec![req("/slow-per-idle", host)]),
    (
      "upstream_stream_duration",
      vec![req(
        "/slow-no-timeout",
        "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-upstream-stream-duration-ms: \
         300\r\n",
      )],
    ),
    (
      "upstream_stream_duration_retried",
      vec![req(
        "/r/slow-first",
        "Host: retries.example.com\r\nx-forwarded-for: \
         10.0.0.1\r\nx-envoy-upstream-stream-duration-ms: 300\r\n",
      )],
    ),
    (
      "upstream_stream_duration_bad_value",
      vec![req(
        "/",
        "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-upstream-stream-duration-ms: \
         soon\r\n",
      )],
    ),
    (
      "per_try_idle_timeout_after_the_response_started",
      vec![req("/slow-body-per-idle", host)],
    ),
    (
      "per_try_timeout_after_the_response_started",
      vec![req("/slow-body-per-try", host)],
    ),
    (
      "outlier_detection_ejects_after_consecutive_5xx",
      vec![
        req("/outlier/always-503", host),
        req("/outlier/always-503", host).wait(std::time::Duration::from_millis(300)),
        req("/outlier/after", host),
      ],
    ),
    ("no_route_timeout", vec![req("/slow-no-timeout", host)]),
    (
      "timeout_after_response_started",
      vec![req("/slow-body", host)],
    ),
    (
      "attempt_count",
      vec![
        req(
          "/",
          "Host: attempts.example.com\r\nx-envoy-attempt-count: 5\r\n",
        ),
        req("/missing", "Host: attempts.example.com\r\n"),
        req("/direct", "Host: attempts.example.com\r\n"),
        req("/reset", "Host: attempts.example.com\r\n"),
      ],
    ),
    ("retry_5xx", vec![req("/r/policy/fail-first", retries)]),
    (
      "retry_policy_typed_config",
      vec![
        req("/r/typed/fail-first", retries),
        req("/r/typed/always-503", retries),
      ],
    ),
    (
      "retry_budget_refuses_retries",
      vec![req("/r/budget/fail-first", retries)],
    ),
    (
      "no_retry_after_1xx",
      vec![req("/r/policy/1xx-first", retries)],
    ),
    ("upstream_100_swallowed", vec![get("/continue")]),
    ("upstream_103_swallowed", vec![get("/early-hints")]),
    ("upstream_reset_after_1xx", vec![get("/1xx-reset")]),
    (
      "weighted_clusters_by_hash",
      (1 ..= 6)
        .map(|u| req("/h/weighted", &format!("{hashing}x-user: user{u}\r\n")))
        .collect(),
    ),
    (
      "hash_header",
      vec![
        req("/h/header", &format!("{hashing}x-user: user1-7\r\n")),
        req("/h/header", &format!("{hashing}x-user: user2-14\r\n")),
        req("/h/header", &format!("{hashing}x-user: user3-21\r\n")),
        req("/h/header", &format!("{hashing}x-user: user4-28\r\n")),
        req("/h/header", &format!("{hashing}x-user: user5-35\r\n")),
        req("/h/header", &format!("{hashing}x-user: user6-42\r\n")),
      ],
    ),
    (
      "hash_header_values",
      vec![
        req(
          "/h/header",
          &format!("{hashing}x-user: b-1\r\nx-user: a-2\r\n"),
        ),
        req(
          "/h/header",
          &format!("{hashing}x-user: a-2\r\nx-user: b-1\r\n"),
        ),
      ],
    ),
    (
      "hash_cookie",
      vec![
        req(
          "/h/cookie",
          &format!("{hashing}cookie: a=b; session=s1\r\n"),
        ),
        req(
          "/h/cookie",
          &format!("{hashing}cookie: a=b; session=s2\r\n"),
        ),
        req(
          "/h/cookie",
          &format!("{hashing}cookie: a=b; session=s3\r\n"),
        ),
        req(
          "/h/cookie",
          &format!("{hashing}cookie: a=b; session=s4\r\n"),
        ),
        req(
          "/h/cookie",
          &format!("{hashing}cookie: a=b; session=s5\r\n"),
        ),
        req(
          "/h/cookie",
          &format!("{hashing}cookie: a=b; session=s6\r\n"),
        ),
      ],
    ),
    (
      "hash_cookie_generated",
      vec![
        req("/h/generated", hashing),
        req(
          "/h/generated",
          &format!("{hashing}cookie: session=\"given\"\r\n"),
        ),
      ],
    ),
    ("hash_source_ip", vec![req("/h/ip", hashing)]),
    (
      "hash_query",
      vec![
        req("/h/query?a=1&user=u1&user=x", hashing),
        req("/h/query?a=1&user=u2&user=x", hashing),
        req("/h/query?a=1&user=u3&user=x", hashing),
        req("/h/query?a=1&user=u4&user=x", hashing),
        req("/h/query?a=1&user=u5&user=x", hashing),
        req("/h/query?a=1&user=u6&user=x", hashing),
      ],
    ),
    (
      "hash_terminal",
      vec![
        req("/h/mixed", &format!("{hashing}x-a: 1\r\nx-b: 2\r\n")),
        req("/h/mixed", &format!("{hashing}x-a: 1\r\nx-b: 3\r\n")),
        req("/h/mixed", &format!("{hashing}x-b: 4\r\n")),
      ],
    ),
    (
      "hash_chained",
      vec![
        req("/h/chained?user=u1", &format!("{hashing}x-a: 1\r\n")),
        req("/h/chained?user=u2", &format!("{hashing}x-a: 1\r\n")),
        req("/h/chained?user=u3", &format!("{hashing}x-a: 1\r\n")),
        req("/h/chained?user=u4", &format!("{hashing}x-a: 1\r\n")),
      ],
    ),
    (
      "auto_host_rewrite",
      vec![
        req(
          "/h/auto",
          &format!("{hashing}x-user: alice\r\nx-forwarded-host: first\r\n"),
        ),
        req("/h/auto", &format!("{hashing}x-user: user1\r\n")),
        req("/h/auto", &format!("{hashing}x-user: user2\r\n")),
        req("/h/auto", &format!("{hashing}x-user: user3\r\n")),
        req("/h/auto", &format!("{hashing}x-user: user4\r\n")),
      ],
    ),
    (
      "auto_host_rewrite_without_hostname",
      vec![req("/h/auto-static", hashing)],
    ),
    (
      "retries_exhausted",
      vec![
        req("/r/policy/always-503", retries),
        req("/r/policy/", retries),
      ],
    ),
    (
      "retry_reset_from_the_vhost",
      vec![req("/r/reset-first", retries)],
    ),
    (
      "no_retry_without_its_policy",
      vec![req("/r/fail-first", retries)],
    ),
    (
      "retry_on_header",
      vec![req(
        "/r/fail-first",
        "Host: retries.example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-retry-on: 5xx\r\n",
      )],
    ),
    (
      "max_retries_header",
      vec![req(
        "/r/policy/always-503",
        "Host: retries.example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-max-retries: 0\r\n",
      )],
    ),
    (
      "retriable_status_codes_header",
      vec![req(
        "/r/conflict-first",
        "Host: retries.example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-retry-on: \
         retriable-status-codes\r\nx-envoy-retriable-status-codes: 409\r\n",
      )],
    ),
    (
      "retry_per_try_timeout",
      vec![req("/r/per-try/slow-first", retries)],
    ),
    (
      "retry_per_try_idle_timeout",
      vec![req("/r/per-try-idle/slow-first", retries)],
    ),
    (
      "hedged_retries",
      vec![
        req("/r/hedge/retry-wins", retries),
        req("/r/hedge/first-wins", retries),
        req("/r/hedge/first-fails", retries),
        req("/r/hedge/retry-fails", retries),
        req("/r/hedge/all-fail", retries),
      ],
    ),
    ("retry_4xx", vec![req("/r/4xx/conflict-first", retries)]),
    (
      "retry_status_codes",
      vec![req("/r/codes/fail-first", retries)],
    ),
    (
      "retry_headers",
      vec![req("/r/headers/header-first", retries)],
    ),
    ("retry_grpc", vec![req("/r/grpc/grpc-first", retries)]),
    (
      "retry_request_headers",
      vec![
        req("/r/request-headers/fail-first", retries),
        req(
          "/r/request-headers/fail-first",
          "Host: retries.example.com\r\nx-retry-me: 1\r\n",
        ),
      ],
    ),
    ("retry_connect_failure", vec![req("/r/dead/", retries)]),
    (
      "metadata_match",
      vec![
        req("/s/v1", subsets),
        req("/s/v2", subsets),
        req("/s/v1", subsets),
      ],
    ),
    ("metadata_match_without_hosts", vec![req("/s/v3", subsets)]),
    (
      "metadata_match_of_another_filter",
      vec![req("/s/other-filter", subsets)],
    ),
    (
      "metadata_match_of_a_weighted_cluster",
      vec![req("/s/weighted", subsets)],
    ),
    (
      "request_metadata_match",
      vec![
        req("/s/request", &format!("{subsets}x-lb-version: v2\r\n")),
        req("/s/request", &format!("{subsets}x-lb-version: v3\r\n")),
        req("/s/request", subsets),
        req("/s/v1", &format!("{subsets}x-lb-version: v2\r\n")),
        req("/s/v2", &format!("{subsets}x-lb-version: v3\r\n")),
      ],
    ),
    (
      "dynamic_metadata",
      vec![
        req("/", &format!("{metadata}x-metadata: one\r\n")),
        req(
          "/o/",
          &format!("{metadata}x-metadata: two\r\nx-user: u1\r\n"),
        ),
        req("/", metadata),
      ],
    ),
    (
      "dynamic_metadata_reroutes",
      vec![
        req(
          "/",
          &format!("{metadata}x-metadata: steer\r\nx-reroute: 1\r\n"),
        ),
        req("/", &format!("{metadata}x-metadata: steer\r\n")),
        req("/untagged", &format!("{metadata}x-reroute: 1\r\n")),
        req(
          "/untagged",
          &format!("{metadata}x-metadata: one\r\nx-reroute: 1\r\n"),
        ),
        req("/untagged", &format!("{metadata}x-metadata: one\r\n")),
      ],
    ),
    (
      "filter_state",
      vec![
        req("/", &format!("{metadata}x-filter-state-read: 1\r\n")),
        req("/", &format!("{metadata}x-filter-state: one\r\n")),
        req("/", &format!("{metadata}x-filter-state-read: 1\r\n")),
        req(
          "/",
          &format!("{metadata}x-filter-state: Yes\r\nx-metadata: logged\r\n"),
        ),
        req("/", &format!("{metadata}x-filter-state: a<\"b\"\r\n")),
      ],
    ),
    (
      "attributes",
      vec![
        req(
          "/a/b?x=1&y=2",
          &format!("{host}x-attributes: 1\r\nReferer: r\r\nUser-Agent: ua\r\n"),
        ),
        req(
          "/",
          &format!("{host}x-attributes: 1\r\nx-request-id: mine\r\n"),
        ),
        req("/untagged", &format!("{metadata}x-attributes: 1\r\n")),
        req(
          "/h/weighted",
          &format!("{hashing}x-attributes: 1\r\nx-user: u1\r\n"),
        ),
        Step::new(b"GET /?q HTTP/1.0\r\nHost: example.com\r\nx-attributes: 1\r\n\r\n"),
      ],
    ),
    (
      "timing",
      vec![
        req("/", &format!("{host}x-timing: 1\r\n")),
        Step::new(
          b"POST /two-chunks HTTP/1.1\r\nHost: example.com\r\nx-timing: 1\r\nContent-Length: \
            3\r\n\r\nabc",
        ),
        req("/r/policy/fail-first", &format!("{retries}x-timing: 1\r\n")),
      ],
    ),
    (
      "timing_of_local_replies",
      vec![
        req("/", &format!("{host}x-timing: 1\r\nx-deny: 1\r\n")),
        req("/direct", &format!("{host}x-timing: 1\r\n")),
        req("/missing-cluster", &format!("{host}x-timing: 1\r\n")),
        req("/dead", &format!("{host}x-timing: 1\r\n")),
      ],
    ),
    (
      "own_responses",
      vec![
        req("/", &format!("{host}x-respond: headers\r\n")),
        req("/", &format!("{host}x-respond: full\r\n")),
        req("/", &format!("{host}x-respond: full\r\nTE: trailers\r\n")),
        req("/", &format!("{host}x-respond: echo\r\n")),
        req(
          "/second",
          "Host: perfilter.example.com\r\nx-respond: second:full\r\n",
        ),
        req(
          "/second",
          "Host: perfilter.example.com\r\nx-respond: second:headers\r\n",
        ),
        Step::new(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nx-respond: headers\r\n\r\n"),
      ],
    ),
    (
      "own_response_echo",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nHost: example.com\r\nx-respond: echo\r\ncontent-length: \
            4\r\n\r\nbody",
      )],
    ),
    (
      "own_response_echo_of_a_chunked_body_with_trailers",
      vec![
        Step::new(
          b"POST /second HTTP/1.1\r\nHost: perfilter.example.com\r\nx-respond: second:echo\r\n\
            transfer-encoding: chunked\r\n\r\n3\r\nabc\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(200)),
        Step::new(b"2\r\nde\r\n0\r\nx-t: 1\r\n\r\n"),
      ],
    ),
    (
      "own_response_before_the_request_ends",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nHost: example.com\r\nx-respond: full\r\ncontent-length: \
          10\r\n\r\nab",
      )],
    ),
    (
      "cluster_specifier_plugins",
      vec![
        req(
          "/named",
          "Host: plugins.example.com\r\nx-cluster: prod\r\nx-attributes: 1\r\n",
        ),
        req(
          "/named",
          "Host: plugins.example.com\r\nx-cluster: missing\r\n",
        ),
        req(
          "/named",
          "Host: plugins.example.com\r\nx-cluster: qa\r\nx-attributes: 1\r\n",
        ),
        req("/named", "Host: plugins.example.com\r\n"),
        req(
          "/inline",
          "Host: plugins.example.com\r\nx-env: production\r\n",
        ),
        req("/inline", "Host: plugins.example.com\r\nx-env: dev\r\n"),
        req(
          "/optional",
          "Host: plugins.example.com\r\nx-attributes: 1\r\n",
        ),
      ],
    ),
    (
      "cluster_specifier_plugins_on_a_refresh",
      vec![req(
        "/named",
        "Host: plugins.example.com\r\nx-cluster: missing\r\nx-refresh-cluster: prod\r\n",
      )],
    ),
    (
      "recreate_in_the_request",
      vec![
        req("/", &format!("{host}x-control: request:recreate\r\n")),
        req("/", host),
      ],
    ),
    (
      "recreate_in_the_response",
      vec![
        req("/", &format!("{host}x-control: response:recreate\r\n")),
        req("/", host),
      ],
    ),
    (
      "recreate_keeps_the_filter_state_of_the_request",
      vec![
        req(
          "/",
          &format!(
            "{host}x-filter-state: kept\r\nx-filter-state-read: 1\r\nx-control: \
             response:recreate\r\n"
          ),
        ),
        req(
          "/",
          &format!(
            "{host}x-filter-state: kept\r\nx-filter-state-read: 1\r\nx-control: \
             request:recreate\r\n"
          ),
        ),
        req("/", &format!("{host}x-filter-state-read: 1\r\n")),
      ],
    ),
    (
      "recreate_before_the_request_ends",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nHost: example.com\r\nx-control: request:recreate\r\ncontent-length: \
          2\r\n\r\nab",
      )],
    ),
    (
      "recreate_replays_the_body_the_router_kept",
      vec![Step::new(
        b"POST /r/policy/ HTTP/1.1\r\nHost: retries.example.com\r\nx-control: \
          response:recreate\r\ncontent-length: 2\r\n\r\nab",
      )],
    ),
    (
      "recreate_without_the_body_nothing_kept",
      // The request goes again with its `content-length` and no body, which the upstream waits
      // for: the next request goes on a connection of its own.
      vec![
        Step::new(
          b"POST / HTTP/1.1\r\nHost: example.com\r\nx-control: response:recreate\r\ncontent-length: \
          2\r\n\r\nab",
        ),
        req("/", host).alone(),
      ],
    ),
    (
      "recreate_replays_the_body_a_filter_buffered",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nHost: example.com\r\nx-body: buffer\r\nx-control: \
          response:recreate\r\ncontent-length: 2\r\n\r\nab",
      )],
    ),
    (
      "filter_state_input_in_the_virtual_host_matcher",
      vec![
        req(
          "/",
          "Host: fsmatcher.example.com\r\nx-filter-state: prod\r\nx-reroute: 1\r\n",
        ),
        req("/", "Host: fsmatcher.example.com\r\n"),
      ],
    ),
    (
      "filter_state_input_without_clearing_the_route",
      vec![
        req(
          "/",
          "Host: fsmatcher.example.com\r\nx-filter-state: prod\r\n",
        ),
        req(
          "/",
          "Host: fsmatcher.example.com\r\nx-filter-state: dev\r\nx-reroute: 1\r\n",
        ),
      ],
    ),
    (
      "filter_state_input_in_a_cluster_specifier_plugin",
      vec![
        req(
          "/state",
          "Host: plugins.example.com\r\nx-filter-state: prod\r\nx-reroute: 1\r\n",
        ),
        req("/state", "Host: plugins.example.com\r\n"),
      ],
    ),
    (
      "virtual_clusters",
      vec![
        req("/api/x", &format!("{vclusters}x-attributes: 1\r\n")),
        Step::new(
          format!(
            "POST /api/x HTTP/1.1\r\n{vclusters}x-attributes: 1\r\ncontent-length: 0\r\n\r\n"
          )
          .as_bytes(),
        ),
        Step::new(
          format!("PUT /api/x HTTP/1.1\r\n{vclusters}content-length: 0\r\n\r\n").as_bytes(),
        ),
        req("/other", &format!("{vclusters}x-attributes: 1\r\n")),
        req("/api/x", &format!("{vclusters}x-envoy-retry-on: bogus\r\n")),
        req("/missing", vclusters),
        req("/direct", vclusters),
      ],
    ),
    (
      "metrics",
      vec![
        req("/", "Host: example.com\r\nx-stats: 3\r\n"),
        req("/", "Host: example.com\r\nx-stats: 2\r\n"),
      ],
    ),
    (
      "metrics_of_a_local_reply",
      vec![req(
        "/",
        "Host: example.com\r\nx-stats: 1\r\nx-deny: 503\r\n",
      )],
    ),
    (
      "metrics_of_the_configuration",
      vec![req(
        "/",
        "Host: example.com\r\nx-config-stats: 2\r\nx-config-events: 1\r\nx-span: 1\r\n",
      )],
    ),
    (
      "upstream_socket_option",
      vec![
        req("/", "Host: example.com\r\nx-socket-option: 1\r\n"),
        req("/", "Host: example.com\r\n"),
      ],
    ),
    (
      "reset_in_the_request",
      vec![req("/", &format!("{host}x-control: request:reset\r\n"))],
    ),
    (
      "reset_in_the_response",
      vec![req("/", &format!("{host}x-control: response:reset\r\n"))],
    ),
    (
      "reset_of_a_local_reply",
      vec![req(
        "/",
        &format!("{host}x-control: response:reset\r\nx-deny: 1\r\n"),
      )],
    ),
    (
      "graceful_go_away_when_the_stream_completes",
      vec![
        req("/", &format!("{host}x-control: complete:go-away\r\n")),
        req("/", host),
      ],
    ),
    (
      "stream_controls_after_the_stream_completes",
      vec![
        req(
          "/",
          &format!("{host}x-control: complete:drain, complete:go-away-now\r\n"),
        ),
        req("/", &format!("{host}x-control: complete:reset\r\n")),
        req("/", host),
      ],
    ),
    (
      "go_away_at_once",
      vec![req(
        "/",
        &format!("{host}x-control: request:go-away-now, request:go-away\r\n"),
      )],
    ),
    (
      "go_away_at_once_in_the_response",
      vec![req(
        "/",
        &format!("{host}x-control: response:go-away-now\r\n"),
      )],
    ),
    (
      "drain_upon_completion",
      vec![req("/", &format!("{host}x-control: request:drain\r\n"))],
    ),
    (
      "drain_upon_completion_in_the_response",
      vec![req("/", &format!("{host}x-control: response:drain\r\n"))],
    ),
    (
      "drain_upon_completion_of_a_local_reply",
      vec![req(
        "/",
        &format!("{host}x-control: request:drain\r\nx-deny: 1\r\n"),
      )],
    ),
    (
      "upstream_info",
      vec![
        req("/", &format!("{host}x-upstream-info: 1\r\n")),
        req("/", &format!("{host}x-upstream-info: 1\r\nx-deny: 1\r\n")),
        req("/direct", &format!("{host}x-upstream-info: 1\r\n")),
        req("/missing-cluster", &format!("{host}x-upstream-info: 1\r\n")),
        req("/dead", &format!("{host}x-upstream-info: 1\r\n")),
        req("/", "Host: noroute.example.com\r\nx-upstream-info: 1\r\n"),
      ],
    ),
    (
      "upstream_info_of_retries",
      vec![
        req(
          "/r/policy/fail-first",
          &format!("{retries}x-upstream-info: 1\r\n"),
        ),
        req(
          "/r/reset-first",
          &format!("{retries}x-upstream-info: 1\r\n"),
        ),
        req(
          "/r/policy/always-503",
          &format!("{retries}x-upstream-info: 1\r\n"),
        ),
      ],
    ),
    (
      "custom_flags",
      vec![
        req("/", &format!("{host}x-custom-flag: A,B\r\n")),
        req("/", &format!("{host}x-custom-flag: C\r\nx-deny: 1\r\n")),
        req(
          "/r/policy/fail-first",
          &format!("{retries}x-custom-flag: D\r\n"),
        ),
        req("/", host),
      ],
    ),
    (
      "attributes_of_rejected_requests",
      vec![req("/a#f", &format!("{host}x-attributes: 1\r\n"))],
    ),
    (
      "attributes_of_rejected_requests_with_a_route",
      vec![req(
        "/a#f",
        &format!("{host}x-attributes: 1\r\nx-forwarded-proto: http\r\n"),
      )],
    ),
    (
      "attributes_of_local_replies",
      vec![
        req("/", &format!("{host}x-attributes: 1\r\nx-deny: 1\r\n")),
        req("/", "Host: noroute.example.com\r\nx-attributes: 1\r\n"),
        req("/direct", &format!("{host}x-attributes: 1\r\n")),
        req("/missing-cluster", &format!("{host}x-attributes: 1\r\n")),
        req("/dead", &format!("{host}x-attributes: 1\r\n")),
      ],
    ),
    (
      "attributes_of_retries",
      vec![
        req(
          "/r/policy/fail-first",
          &format!("{retries}x-attributes: 1\r\n"),
        ),
        req(
          "/r/policy/always-503",
          &format!("{retries}x-attributes: 1\r\n"),
        ),
        req(
          "/r/grpc/grpc-first",
          &format!("{retries}x-attributes: 1\r\n"),
        ),
      ],
    ),
    (
      "filter_state_reroutes",
      vec![
        req(
          "/",
          &format!("{metadata}x-filter-state: steer\r\nx-reroute: 1\r\n"),
        ),
        req("/", &format!("{metadata}x-filter-state: steer\r\n")),
        req(
          "/",
          &format!("{metadata}x-filter-state: other\r\nx-reroute: 1\r\n"),
        ),
      ],
    ),
    (
      "hash_filter_state",
      (1 ..= 6)
        .map(|i| {
          req(
            "/h/filter-state",
            &format!("{hashing}x-filter-state: u{i}\r\n"),
          )
        })
        .collect(),
    ),
    (
      "refresh_route_cluster",
      vec![
        req(
          "/cluster-header",
          &format!("{host}x-cluster: dead\r\nx-refresh-cluster: backend\r\n"),
        ),
        req(
          "/cluster-header",
          &format!("{host}x-cluster: backend\r\nx-refresh-cluster: missing\r\n"),
        ),
        req(
          "/cluster-header",
          &format!("{host}x-cluster: backend\r\nx-refresh-cluster: backend\r\n"),
        ),
      ],
    ),
    (
      "refresh_route_cluster_of_weighted_clusters",
      (1 ..= 4)
        .map(|u| {
          req(
            "/h/weighted",
            &format!("{hashing}x-user: user{u}\r\nx-refresh-cluster: -\r\n"),
          )
        })
        .collect(),
    ),
    (
      "upstream_override_host",
      vec![
        req("/o/", &format!("{metadata}x-user: u1\r\n")),
        req(
          "/o/",
          &format!(
            "{metadata}x-user: u1\r\nx-override-host: 127.0.0.1:1\r\nx-override-strict: \
             1\r\nx-metadata: dead\r\n"
          ),
        ),
        req(
          "/o/",
          &format!(
            "{metadata}x-user: u1\r\nx-override-host: 127.0.0.9:9\r\nx-override-strict: 1\r\n"
          ),
        ),
        req(
          "/o/",
          &format!("{metadata}x-user: u1\r\nx-override-host: 127.0.0.9:9\r\n"),
        ),
        req(
          "/o/",
          &format!("{metadata}x-user: u1\r\nx-override-host: 127.0.0.1\r\n"),
        ),
        req(
          "/o/",
          &format!("{metadata}x-user: u1\r\nx-override-host: dead\r\n"),
        ),
        req(
          "/o/",
          &format!("{metadata}x-user: u1\r\nx-override-host: 127.0.0.1:1\r\n"),
        ),
      ],
    ),
    (
      "upstream_override_host_is_not_retried",
      vec![req(
        "/or/",
        &format!(
          "{metadata}x-user: u1\r\nx-override-host: 127.0.0.1:1\r\nx-override-strict: 1\r\n"
        ),
      )],
    ),
    (
      "access_log_metadata_filter",
      vec![
        req("/", &format!("{metadata}x-metadata: logged\r\n")),
        req("/", &format!("{metadata}x-metadata: other\r\n")),
      ],
    ),
    ("route_priority_high", vec![req("/s/high", subsets)]),
    ("route_priority_default", vec![req("/s/default", subsets)]),
    (
      "retry_other_hosts",
      vec![
        req(
          "/r/other-hosts/always-503",
          &format!("{retries}x-user: u1\r\n"),
        ),
        req(
          "/r/other-hosts/always-503",
          &format!("{retries}x-user: u2\r\n"),
        ),
        req(
          "/r/other-hosts/always-503",
          &format!("{retries}x-user: u3\r\n"),
        ),
        req(
          "/r/other-hosts/always-503",
          &format!("{retries}x-user: u4\r\n"),
        ),
        req(
          "/r/other-hosts/always-503",
          &format!("{retries}x-user: u5\r\n"),
        ),
        req(
          "/r/other-hosts/always-503",
          &format!("{retries}x-user: u6\r\n"),
        ),
      ],
    ),
    (
      "retry_other_hosts_once",
      vec![
        req(
          "/r/other-hosts/fail-first",
          &format!("{retries}x-user: u1\r\n"),
        ),
        req(
          "/r/other-hosts/fail-first",
          &format!("{retries}x-user: u2\r\n"),
        ),
        req(
          "/r/other-hosts/fail-first",
          &format!("{retries}x-user: u3\r\n"),
        ),
        req(
          "/r/other-hosts/fail-first",
          &format!("{retries}x-user: u4\r\n"),
        ),
        req(
          "/r/other-hosts/fail-first",
          &format!("{retries}x-user: u5\r\n"),
        ),
        req(
          "/r/other-hosts/fail-first",
          &format!("{retries}x-user: u6\r\n"),
        ),
      ],
    ),
    (
      "retry_same_host",
      vec![
        req(
          "/r/same-host/always-503",
          &format!("{retries}x-user: u1\r\n"),
        ),
        req(
          "/r/same-host/always-503",
          &format!("{retries}x-user: u2\r\n"),
        ),
        req(
          "/r/same-host/always-503",
          &format!("{retries}x-user: u3\r\n"),
        ),
        req(
          "/r/same-host/always-503",
          &format!("{retries}x-user: u4\r\n"),
        ),
        req(
          "/r/same-host/always-503",
          &format!("{retries}x-user: u5\r\n"),
        ),
        req(
          "/r/same-host/always-503",
          &format!("{retries}x-user: u6\r\n"),
        ),
      ],
    ),
    (
      "retry_no_canary",
      vec![
        req(
          "/r/no-canary/fail-first",
          &format!("{retries}x-user: u1\r\n"),
        ),
        req(
          "/r/no-canary/fail-first",
          &format!("{retries}x-user: u2\r\n"),
        ),
        req(
          "/r/no-canary/fail-first",
          &format!("{retries}x-user: u3\r\n"),
        ),
        req(
          "/r/no-canary/fail-first",
          &format!("{retries}x-user: u4\r\n"),
        ),
        req(
          "/r/no-canary/fail-first",
          &format!("{retries}x-user: u5\r\n"),
        ),
        req(
          "/r/no-canary/fail-first",
          &format!("{retries}x-user: u6\r\n"),
        ),
      ],
    ),
    (
      "retry_rate_limited",
      vec![req("/r/rate-limited/wait1-first", retries)],
    ),
    (
      "retry_rate_limited_until",
      vec![req("/r/rate-limited/waitat-first", retries)],
    ),
    (
      "retry_rate_limited_no_wait",
      vec![req("/r/rate-limited/wait0-first", retries)],
    ),
    (
      "retry_rate_limited_over_max",
      vec![req("/r/rate-limited-max/wait1-first", retries)],
    ),
    (
      "retry_refresh_cluster",
      vec![req("/r/refresh/x", &format!("{retries}x-pick: 0\r\n"))],
    ),
    (
      "retry_no_refresh_cluster",
      vec![req("/r/no-refresh/x", &format!("{retries}x-pick: 0\r\n"))],
    ),
    (
      "retry_refresh_cluster_header",
      vec![req(
        "/r/refresh-header/x",
        &format!("{retries}x-cluster: dead\r\n"),
      )],
    ),
    (
      "retry_refresh_to_a_missing_cluster",
      vec![req(
        "/r/refresh-gone/x",
        &format!("{retries}x-cluster: dead\r\n"),
      )],
    ),
    ("mirror", vec![req("/m/", mirrors)]),
    (
      "mirror_with_body",
      vec![Step::new(
        b"POST /m/ HTTP/1.1\r\nHost: mirrors.example.com:8080\r\ncontent-length: 4\r\n\r\nbody",
      )],
    ),
    (
      "mirror_chunked_body",
      vec![Step::new(
        b"POST /m/ HTTP/1.1\r\nHost: mirrors.example.com\r\ntransfer-encoding: \
          chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
      )],
    ),
    ("mirror_not_sampled", vec![req("/m/none/", mirrors)]),
    (
      "mirror_cluster_header",
      vec![
        req("/m/header/", mirrors),
        req(
          "/m/header/",
          "Host: mirrors.example.com\r\nx-mirror-to: backend\r\n",
        ),
      ],
    ),
    (
      "mirror_policies",
      vec![req(
        "/m/two/",
        "Host: mirrors.example.com\r\nx-drop: 1\r\nx-keep: 1\r\n",
      )],
    ),
    ("mirror_direct_response", vec![req("/m/direct", mirrors)]),
    ("mirror_to_http2", vec![req("/m/h2/", mirrors)]),
    (
      "mirror_to_http2_with_body",
      vec![Step::new(
        b"POST /m/h2/ HTTP/1.1\r\nHost: mirrors.example.com\r\ncontent-length: 4\r\n\r\nbody",
      )],
    ),
    (
      "formatted_headers",
      vec![req(
        "/f/a/b?q=a%20b&x=1",
        "Host: formats.example.com\r\nx-forwarded-for: 10.1.2.3\r\nx-in: input\r\nx-multi: \
         1\r\nx-multi: 2\r\n",
      )],
    ),
    (
      "formatted_headers_of_a_direct_response",
      vec![req(
        "/f/direct",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    (
      "formatted_path_and_host_rewrites",
      vec![req(
        "/f/rewrite/x?q=1",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    (
      "formatted_rewrites_of_missing_values",
      vec![req("/f/host-missing?q", "Host: formats.example.com\r\n")],
    ),
    (
      "formatted_redirect_path",
      vec![req(
        "/f/redirect?q=1",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    (
      "matcher_ip_ranges_hashes_and_environment",
      [
        "x-client: 10.1.2.3\r\nx-a: 1\r\n",
        "x-client: 10.1.2.3\r\n",
        "x-client: 10.2.2.3\r\n",
        "x-client: 2001:db8::1\r\nx-a: 1\r\n",
        "x-client: 192.168.1.9\r\nx-a: 1\r\n",
        "x-client: 192.168.1.9\r\n",
        "x-client: 192.168.2.9\r\n",
        "x-client: ::ffff:10.1.2.3\r\n",
        "x-client: nothing\r\n",
        "",
      ]
      .iter()
      .map(|h| h.to_string())
      .chain((0 .. 12).map(|i| format!("x-user: user-{i}\r\n")))
      .chain((0 .. 12).map(|i| format!("x-sample: user-{i}\r\n")))
      .map(|h| req("/", &format!("Host: ranges.example.com\r\n{h}")))
      .collect(),
    ),
    (
      "matcher_of_a_dynamic_module",
      [
        "x-err: 1\r\n",
        "x-err2: 1\r\nx-a: 1\r\n",
        "x-err2: 1\r\n",
        "x-a: 0\r\nx-a: 1\r\n",
        "x-a: 0\r\n",
        "x-b: two\r\n",
        "X-B: one\r\nx-b: two\r\n",
        "x-c: anything\r\n",
        "x-d: 1\r\n",
        "",
      ]
      .iter()
      .map(|h| req("/", &format!("Host: modules.example.com\r\n{h}")))
      .collect(),
    ),
    (
      "matcher_exact_map_route_list",
      vec![req(
        "/api/x",
        "Host: matcher.example.com\r\nx-tenant: a\r\n",
      )],
    ),
    (
      "matcher_route_list_second_route",
      vec![req("/x", "Host: matcher.example.com\r\nx-tenant: a\r\n")],
    ),
    (
      "matcher_nested_list",
      vec![req(
        "/x",
        "Host: matcher.example.com\r\nx-tenant: b\r\nx-env: prod-1\r\n",
      )],
    ),
    (
      "matcher_nested_list_without_a_match",
      vec![req(
        "/public",
        "Host: matcher.example.com\r\nx-tenant: b\r\nx-env: dev\r\n",
      )],
    ),
    (
      "matcher_on_no_match",
      vec![req("/public/x", "Host: matcher.example.com\r\n")],
    ),
    (
      "matcher_on_no_match_route_mismatch",
      vec![req("/x", "Host: matcher.example.com\r\nx-tenant: c\r\n")],
    ),
    (
      "matcher_by_ip",
      vec![
        req(
          "/x",
          "Host: matcher.example.com\r\nx-tenant: by-ip\r\nx-client: 192.0.2.7\r\n",
        ),
        req(
          "/x",
          "Host: matcher.example.com\r\nx-tenant: by-ip\r\nx-client: 2001:db8::7\r\n",
        ),
        req(
          "/x",
          "Host: matcher.example.com\r\nx-tenant: by-ip\r\nx-client: 192.0.3.7\r\n",
        ),
        req(
          "/public",
          "Host: matcher.example.com\r\nx-tenant: by-ip\r\nx-client: no address\r\n",
        ),
        req("/x", "Host: matcher.example.com\r\nx-tenant: by-ip\r\n"),
      ],
    ),
    (
      "matcher_repeated_header",
      vec![req(
        "/x",
        "Host: matcher.example.com\r\nx-tenant: a\r\nx-tenant: b\r\n",
      )],
    ),
    (
      "tls_context_match_without_tls",
      vec![req("/", "Host: tls.example.com\r\n")],
    ),
    (
      "path_template_rewrite",
      vec![req("/videos/12/en/us.vtt?q=/x", templates)],
    ),
    (
      "path_template_rewrite_of_an_empty_variable",
      vec![req("/videos/12/.vtt", templates)],
    ),
    (
      "path_template_with_path_parameters",
      vec![req("/videos/1;p/en.vtt", templates)],
    ),
    (
      "path_template_is_case_sensitive",
      vec![req("/Videos/12/en.vtt", templates)],
    ),
    (
      "path_template_with_a_mixed_segment",
      vec![req("/m/p-7.m3u8?x", templates)],
    ),
    (
      "path_template_mismatch",
      vec![req("/m/p-7/x.m3u8", templates)],
    ),
    ("path_template_redirect", vec![req("/r/a/b?q", templates)]),
    (
      "path_template_that_re2_rejects",
      vec![req("/broken/abb", templates)],
    ),
    (
      "direct_response_body_text_format",
      vec![req(
        "/f/body-text",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    (
      "direct_response_body_json_format",
      vec![req(
        "/f/body-json",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    (
      "direct_response_body_format_without_a_body",
      vec![req("/f/body-empty", "Host: formats.example.com\r\n")],
    ),
    // A format need not be text: Envoy Gateway serves an image so.
    (
      "direct_response_body_format_of_bytes",
      vec![req("/f/body-bytes", "Host: formats.example.com\r\n")],
    ),
    (
      "direct_response_body_format_grpc",
      vec![Step::new(
        b"POST /f/body-json HTTP/1.1\r\nHost: formats.example.com\r\nContent-Type: \
          application/grpc\r\nContent-Length: 0\r\n\r\n",
      )],
    ),
    (
      "formatted_headers_of_a_local_reply",
      vec![req(
        "/f/missing",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    (
      "formatted_headers_of_a_retried_response",
      vec![req(
        "/r/fail-first",
        "Host: formats.example.com\r\nx-in: input\r\n",
      )],
    ),
    ("internal_redirect", vec![req("/ir/found", redirects)]),
    (
      "internal_redirect_per_request",
      vec![req("/ir/found", redirects), req("/ir/found", redirects)],
    ),
    (
      "internal_redirect_with_body",
      vec![Step::new(
        b"POST /ir/found HTTP/1.1\r\nHost: redirects.example.com\r\ncontent-length: 4\r\n\r\nbody",
      )],
    ),
    (
      "internal_redirect_see_other",
      vec![Step::new(
        b"POST /ir/see-other HTTP/1.1\r\nHost: redirects.example.com\r\ncontent-length: \
          4\r\n\r\nbody",
      )],
    ),
    (
      "internal_redirect_body_over_the_limit",
      vec![Step::new(
        b"POST /ir/limited/found HTTP/1.1\r\nHost: redirects.example.com\r\ncontent-length: \
          5\r\n\r\nbody!",
      )],
    ),
    (
      "internal_redirect_not_followed",
      vec![
        req("/ir/relative", redirects),
        req("/ir/permanent", redirects),
        req("/ir/https", redirects),
        req("/ir/noroute", redirects),
      ],
    ),
    (
      "internal_redirect_cross_scheme",
      vec![req("/ir/cross/https", redirects)],
    ),
    (
      "internal_redirect_limit",
      vec![req("/ir/max/loop", redirects)],
    ),
    (
      "internal_redirect_previous_routes",
      vec![req("/ir/previous/loop", redirects)],
    ),
    // The recorder sets `envoy.bool` from `x-filter-state`, which the route's predicate reads.
    (
      "internal_redirect_gated_by_filter_state",
      vec![
        req("/ir/gated/found", redirects),
        req(
          "/ir/gated/found",
          &format!("{redirects}x-filter-state: true\r\n"),
        ),
        req(
          "/ir/gated/found",
          &format!("{redirects}x-filter-state: false\r\n"),
        ),
      ],
    ),
    (
      "internal_redirect_to_a_direct_response",
      vec![req("/ir/direct", redirects)],
    ),
    ("connect_failure", vec![req("/dead", host)]),
    (
      "retry_post_body",
      vec![Step::new(
        b"POST /r/policy/fail-first HTTP/1.1\r\nHost: retries.example.com\r\ncontent-length: \
          4\r\n\r\nabcd",
      )],
    ),
    (
      "retry_chunked_body",
      vec![Step::new(
        b"POST /r/policy/fail-first HTTP/1.1\r\nHost: retries.example.com\r\ntransfer-encoding: \
          chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
      )],
    ),
    (
      "retry_buffer_limit",
      vec![Step::new(
        b"POST /r/limited/fail-first HTTP/1.1\r\nHost: retries.example.com\r\ncontent-length: \
          5\r\n\r\nabcde",
      )],
    ),
    (
      "missing_cluster",
      vec![req("/missing-cluster", host), req("/", host)],
    ),
    (
      "cluster_header",
      vec![req(
        "/cluster-header",
        "Host: example.com\r\nx-cluster: backend\r\n",
      )],
    ),
    ("cluster_header_missing", vec![req("/cluster-header", host)]),
    ("route_timeout", vec![req("/timeout", host)]),
    (
      "route_timeout_from_request",
      vec![req(
        "/timeout",
        "Host: example.com\r\nx-envoy-upstream-rq-timeout-ms: 500\r\n",
      )],
    ),
    ("route_no_timeout", vec![req("/no-timeout", host)]),
    (
      "client_expected_timeout",
      vec![req(
        "/",
        "Host: example.com\r\nx-envoy-expected-rq-timeout-ms: 99\r\n",
      )],
    ),
    ("case_insensitive_prefix", vec![req("/caseless/x", host)]),
    (
      "path_separated_prefix",
      vec![
        req("/sep", host),
        req("/sep/x?y", host),
        req("/separate", host),
      ],
    ),
    (
      "route_header_mutations",
      vec![req(
        "/route-headers",
        "Host: example.com\r\nUser-Agent: ua\r\nx-echo: original\r\nx-present: p\r\nx-vh: \
         client\r\n",
      )],
    ),
    ("weighted_clusters", vec![req("/weighted", host)]),
    (
      "weighted_cluster_header",
      vec![req(
        "/weighted-header",
        "Host: example.com\r\nx-cluster: backend\r\n",
      )],
    ),
    (
      "weighted_cluster_header_absent",
      vec![req("/weighted-header", host)],
    ),
    (
      "weighted_cluster_header_unknown",
      vec![req(
        "/weighted-header",
        "Host: example.com\r\nx-cluster: nope\r\n",
      )],
    ),
    // The first request of each connection names its device for the user agent stats, which the
    // listener's connections share, so they are steps of one case.
    (
      "user_agents",
      vec![
        req("/", "Host: example.com\r\nUser-Agent: App/1 (iOS 17.2)\r\n").alone(),
        req("/", "Host: example.com\r\nUser-Agent: android\r\n"),
        req("/", host),
        req("/", "Host: example.com\r\nUser-Agent: okhttp/4 android\r\n").alone(),
        req("/", host),
        req("/", "Host: example.com\r\nUser-Agent: Linux; Android 14\r\n").alone(),
        req("/", "Host: example.com\r\nUser-Agent: IOS\r\n"),
        req("/", host).alone(),
        req("/", "Host: example.com\r\nUser-Agent: iOS\r\n"),
        Step::h2(vec![H2Request::get("/").header("user-agent", "App (iOS)")]).alone(),
        Step::h2(vec![H2Request::get("/").header("user-agent", "android")]),
      ],
    ),
  ]
}

fn request_check_cases() -> Vec<(&'static str, Vec<Step>)> {
  let host = "Host: example.com\r\n";
  vec![
    (
      "absolute_url",
      vec![req("http://Other.example.com:8080/a?b", host)],
    ),
    (
      "local_reply_to_connection_close",
      vec![req(
        "/",
        "Host: noroute.example.com\r\nConnection: close\r\n",
      )],
    ),
    (
      "direct_response_to_connection_close",
      vec![req("/", "Host: other.example.com\r\nConnection: close\r\n")],
    ),
    (
      "proxy_connection_close",
      vec![
        req("/", "Host: example.com\r\nProxy-Connection: close\r\n"),
        get("/"),
      ],
    ),
    (
      "absolute_url_without_path",
      vec![req("http://example.com", host)],
    ),
    (
      "absolute_url_https",
      vec![req("https://example.com/", host)],
    ),
    (
      "absolute_url_bad_scheme",
      vec![req("ftp://example.com/", host)],
    ),
    ("absolute_url_without_host", vec![req("http:///a", host)]),
    ("path_without_slash", vec![req("abc", host)]),
    (
      "options_asterisk",
      vec![Step::new(
        b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )],
    ),
    (
      "expect_100_continue",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 100-Continue\r\ncontent-length: \
          2\r\n\r\nhi",
      )],
    ),
    (
      "query_method_needs_content_type",
      vec![Step::new(b"QUERY / HTTP/1.1\r\nHost: example.com\r\n\r\n")],
    ),
    ("empty_host", vec![req("/", "Host:\r\n")]),
    ("path_with_fragment", vec![req("/a#b", host)]),
    ("repeated_response_headers", vec![req("/repeated", host)]),
    (
      "repeated_headers",
      vec![req(
        "/",
        "Host: example.com\r\ncache-control: a\r\nx-custom: 1\r\nCache-Control: b\r\nx-custom: \
         2\r\naccept: x\r\naccept: y\r\nauthorization: p\r\nauthorization: \
         q\r\nx-envoy-max-retries: 1\r\nx-envoy-max-retries: 2\r\nreferer: r1\r\nreferer: \
         r2\r\ncookie: c=1\r\ncookie: d=2\r\nuser-agent: u1\r\nuser-agent: \
         u2\r\nx-forwarded-proto: http\r\nx-forwarded-proto: https\r\nif-match: m1\r\nif-match: \
         m2\r\nif-none-match: n1\r\nif-none-match: n2\r\nif-modified-since: \
         d1\r\nif-modified-since: d2\r\nif-unmodified-since: d3\r\nif-unmodified-since: \
         d4\r\nif-range: r1\r\nif-range: r2\r\npragma: p1\r\npragma: p2\r\n",
      )],
    ),
    (
      "path_normalization",
      vec![
        req("/a/../exact", host),
        req("/./b/%2e%2E/exact?x/../y", host),
        req("/a\\..\\exact", host),
        req("//sep//x//", host),
        req("/%41%7a%2f%3F%7e/x;y/..;z/w", host),
        req("/%%30%30", host),
        req("/%%300/a", host),
        req("/a/..;b/exact", host),
        req("/a/.%2e/../exact%", host),
      ],
    ),
    ("path_normalization_rejects_nul", vec![req("/a%00", host)]),
    ("invalid_authority", vec![req("/", "Host: a/b\r\n")]),
    (
      "custom_method",
      vec![Step::new(b"FOO / HTTP/1.1\r\nHost: example.com\r\n\r\n")],
    ),
    (
      "lowercase_method",
      vec![Step::new(b"get / HTTP/1.1\r\nHost: example.com\r\n\r\n")],
    ),
    (
      "query_method_with_content_type",
      vec![Step::new(
        b"QUERY / HTTP/1.1\r\nHost: example.com\r\ncontent-type: text/plain\r\n\r\n",
      )],
    ),
    (
      "non_ascii_path",
      vec![Step::new(
        b"GET /\xc3\xa9 HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )],
    ),
    (
      "http_1_2",
      vec![Step::new(b"GET / HTTP/1.2\r\nHost: example.com\r\n\r\n")],
    ),
    ("url_host_with_double_at", vec![req("http://a@@b/", host)]),
    ("url_with_user_info", vec![req("http://u@b.com/x", host)]),
    ("url_with_query_only", vec![req("http://b.com?x=1", host)]),
    ("asterisk_get", vec![req("*", host)]),
    (
      "scheme_header_with_comma",
      vec![req(
        "/",
        "Host: example.com\r\nx-forwarded-proto: http,https\r\n",
      )],
    ),
  ]
}

/// The listeners' HCM has `request_headers_timeout` 0.5s, `request_timeout` 1s, `idle_timeout`
/// 1s and `drain_timeout` 0.5s; some routes have short idle timeouts and max stream durations.
fn timeout_cases() -> Vec<(&'static str, Vec<Step>)> {
  let host = "Host: example.com\r\n";
  let ms = Duration::from_millis;
  vec![
    (
      "stream_idle_timeout",
      vec![req("/slow-idle", host), req("/", host)],
    ),
    (
      "stream_idle_timeout_after_the_response_started",
      vec![req("/slow-body-idle", host)],
    ),
    (
      "route_max_stream_duration",
      vec![req("/slow-duration", host)],
    ),
    (
      "max_stream_duration_turns_off_the_route_timeout",
      vec![req("/slow-duration-off", host)],
    ),
    (
      "request_headers_timeout",
      vec![Step::new(b"GET / HTTP/1.1\r\nHost: example.com\r\n")],
    ),
    (
      "request_cut_off_before_its_headers_end",
      vec![Step::new(b"GET /echo HTTP/1.1\r\nHost: example.com\r\n")
        .responses(0)
        .wait(ms(100))],
    ),
    (
      "request_timeout",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nhello",
      )],
    ),
    (
      "response_before_the_request_is_complete",
      vec![Step::new(
        b"POST /direct HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nhello",
      )],
    ),
    (
      "idle_connection_without_a_byte",
      vec![Step::new(b"").responses(0).wait(ms(1500))],
    ),
    ("idle_connection_drains", vec![get("/").wait(ms(2000))]),
    (
      "draining_connection_says_it_closes",
      vec![get("/").wait(ms(1100)), get("/")],
    ),
  ]
}

fn grpc(path: &str, headers: &str) -> Step {
  Step::new(
    format!(
      "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Type: \
       application/grpc\r\n{headers}Content-Length: 0\r\n\r\n"
    )
    .as_bytes(),
  )
}

fn grpc_cases() -> Vec<(&'static str, Vec<Step>)> {
  vec![
    ("grpc_filter_reply", vec![grpc("/", "x-deny: 1\r\n")]),
    ("grpc_filter_reply_ok", vec![grpc("/", "x-deny: 200\r\n")]),
    (
      "grpc_filter_reply_keeps_the_connection",
      vec![grpc("/", "x-deny: 503\r\n"), get("/")],
    ),
    ("grpc_direct_response", vec![grpc("/direct", "")]),
    (
      "grpc_message_is_percent_encoded",
      vec![grpc("/odd-direct", "")],
    ),
    ("grpc_missing_cluster", vec![grpc("/missing-cluster", "")]),
    ("grpc_dead_cluster", vec![grpc("/dead", "")]),
    ("grpc_route_timeout", vec![grpc("/slow", "")]),
    ("grpc_max_stream_duration", vec![grpc("/slow-duration", "")]),
    ("grpc_stream_idle_timeout", vec![grpc("/slow-idle", "")]),
    (
      "grpc_route_not_found",
      vec![Step::new(
        b"POST /x HTTP/1.1\r\nHost: noroute.example.com\r\nContent-Type: \
          application/grpc\r\nContent-Length: 0\r\n\r\n",
      )],
    ),
    (
      "grpc_missing_host",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\n\r\n",
      )],
    ),
    (
      "grpc_head_request",
      vec![Step::new(
        b"HEAD /direct HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/grpc\r\n\r\n",
      )],
    ),
    (
      "grpc_proto_content_type",
      vec![Step::new(
        b"POST /direct HTTP/1.1\r\nHost: example.com\r\nContent-Type: \
          application/grpc+proto\r\nContent-Length: 0\r\n\r\n",
      )],
    ),
    (
      "grpc_web_is_not_grpc",
      vec![Step::new(
        b"POST /direct HTTP/1.1\r\nHost: example.com\r\nContent-Type: \
          application/grpc-web\r\nContent-Length: 0\r\n\r\n",
      )],
    ),
    (
      "grpc_reply_before_the_request_is_complete",
      vec![Step::new(
        b"POST /direct HTTP/1.1\r\nHost: example.com\r\nContent-Type: \
          application/grpc\r\nContent-Length: 10\r\n\r\nhello",
      )],
    ),
  ]
}

/// The recorder module reads and changes bodies when the request has `x-body`.
fn body_cases() -> Vec<Case> {
  let ms = Duration::from_millis;
  vec![
    (
      "module_buffers_a_chunked_request_body",
      vec![
        Step::new(
          b"POST /echo HTTP/1.1\r\nHost: example.com\r\nx-body: buffer\r\nTransfer-Encoding: \
            chunked\r\n\r\n5\r\nhello\r\n",
        )
        .responses(0)
        .wait(ms(200)),
        Step::new(b"6\r\n world\r\n0\r\n\r\n"),
      ],
    ),
    (
      "module_buffers_a_request_body_with_a_length",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nx-body: buffer\r\nContent-Length: \
          5\r\n\r\nhello",
      )],
    ),
    (
      "module_adds_a_body_to_a_headers_only_request",
      vec![req("/echo", "Host: example.com\r\nx-body: add\r\n")],
    ),
    (
      "module_appends_to_the_response_body",
      vec![req("/", "Host: example.com\r\nx-body: resp\r\n")],
    ),
    (
      "module_buffers_a_response_body_that_comes_in_chunks",
      vec![req("/slow-body", "Host: example.com\r\nx-body: resp\r\n")],
    ),
  ]
}

fn async_cases() -> Vec<Case> {
  vec![
    (
      "module_continues_from_another_thread",
      vec![req("/", "Host: example.com\r\nx-async: continue\r\n")],
    ),
    (
      "module_replies_from_another_thread",
      vec![req("/", "Host: example.com\r\nx-async: reply\r\n")],
    ),
    (
      "module_continues_a_request_with_a_body_from_another_thread",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nx-async: continue\r\nContent-Length: \
          5\r\n\r\nhello",
      )],
    ),
    (
      "keep_alive_after_an_async_reply",
      vec![
        req("/", "Host: example.com\r\nx-async: reply\r\n"),
        req("/", "Host: example.com\r\n"),
      ],
    ),
  ]
}

fn buffer_cases() -> Vec<Case> {
  let post = |path: &str, extra: &str, body: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: buffers.example.com\r\n{extra}\r\n{body}").as_bytes(),
    )
  };
  vec![
    (
      "buffer_headers_only",
      vec![req("/echo", "Host: buffers.example.com\r\n")],
    ),
    (
      "buffer_a_whole_body",
      vec![post("/echo", "content-length: 5\r\n", "hello")],
    ),
    (
      "buffer_a_chunked_body_gets_a_length",
      vec![post(
        "/echo",
        "transfer-encoding: chunked\r\n",
        "3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n",
      )],
    ),
    (
      "buffer_a_body_with_trailers",
      vec![post(
        "/echo",
        "transfer-encoding: chunked\r\n",
        "3\r\nhel\r\n0\r\nx-t: 1\r\n\r\n",
      )],
    ),
    (
      "buffer_over_the_limit",
      vec![post("/echo", "content-length: 9\r\n", "123456789")],
    ),
    (
      "buffer_chunked_over_the_limit",
      vec![post(
        "/echo",
        "transfer-encoding: chunked\r\n",
        "5\r\n12345\r\n5\r\n67890\r\n0\r\n\r\n",
      )],
    ),
    (
      "buffer_route_limit",
      vec![post("/b/route-limit", "content-length: 5\r\n", "hello")],
    ),
    (
      "buffer_disabled_on_the_route",
      vec![post("/b/off", "content-length: 9\r\n", "123456789")],
    ),
  ]
}

fn cors_cases() -> Vec<Case> {
  let preflight = |path: &str, origin: &str, extra: &str| {
    Step::new(
      format!(
        "OPTIONS {path} HTTP/1.1\r\nHost: cors.example.com\r\norigin: \
         {origin}\r\naccess-control-request-method: PUT\r\naccess-control-request-headers: \
         x-b\r\n{extra}\r\n"
      )
      .as_bytes(),
    )
  };
  let get = |path: &str, extra: &str| req(path, &format!("Host: cors.example.com\r\n{extra}"));
  vec![
    (
      "cors_preflight_from_an_allowed_origin",
      vec![preflight("/", "https://a.example", "")],
    ),
    (
      "cors_preflight_with_wildcards_on_the_route",
      vec![preflight(
        "/c/route",
        "https://p.example",
        "access-control-request-private-network: true\r\n",
      )],
    ),
    (
      "cors_preflight_from_another_origin",
      vec![
        preflight("/", "https://b.example", ""),
        preflight("/c/strict", "https://b.example", ""),
      ],
    ),
    (
      "cors_simple_requests",
      vec![
        get("/", "origin: https://p.x\r\n"),
        get("/", "origin: https://b.example\r\n"),
        get("/", "origin: https://a.example\r\norigin: https://p.x\r\n"),
        get("/", ""),
      ],
    ),
    (
      "cors_disabled_shadowed_and_direct",
      vec![
        preflight("/c/off", "https://a.example", ""),
        preflight("/c/shadow", "https://a.example", ""),
        get("/c/shadow", "origin: https://a.example\r\n"),
        preflight("/c/direct", "https://a.example", ""),
      ],
    ),
  ]
}

fn rbac_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: rbac.example.com\r\n{extra}"));
  let post = |path: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: rbac.example.com\r\ncontent-length: 0\r\n\r\n")
        .as_bytes(),
    )
  };
  vec![
    (
      "rbac_filter_rules",
      vec![
        get("/rbac/filter", ""),
        get("/rbac/filter", "x-user: alice\r\n"),
        get("/rbac/filter", "x-user: bob\r\n"),
        post("/rbac/filter"),
        get("/other", ""),
      ],
    ),
    (
      "rbac_route_rules",
      vec![
        get("/rbac/route", ""),
        get("/rbac/route", "x-tier: 1\r\n"),
        get("/rbac/route/blocked?q=1", ""),
        get("/rbac/route", "x-shadow: 1\r\n"),
      ],
    ),
    (
      "rbac_uri_template",
      vec![
        get("/rbac/template/7/items/9", ""),
        get("/rbac/template/7/items/9?q=1", ""),
        get("/rbac/template/7/items", ""),
        get("/rbac/template/7/items/9/more", ""),
        get("/rbac/template/7;p=1/items/9", ""),
        get("/rbac/template//items/9", ""),
      ],
    ),
    (
      "rbac_log_off_and_direct",
      vec![
        get("/rbac/log", ""),
        post("/rbac/log"),
        post("/rbac/off"),
        post("/rbac/direct"),
        get("/rbac/direct", ""),
      ],
    ),
  ]
}

/// The RBAC filter's match trees, `matcher` and `shadow_matcher`: lists of rules as a control
/// plane writes them, the inputs of the connection and of dynamic metadata, maps and trees in
/// trees.
fn rbac_matcher_cases() -> Vec<Case> {
  use base64::Engine as _;
  use envoy_types::pb::google::protobuf::value::Kind;
  use envoy_types::pb::google::protobuf::{ListValue, Struct, Value};
  use prost::Message as _;
  let get = |path: &str, extra: &str| req(path, &format!("Host: rbac.example.com\r\n{extra}"));
  let post = |path: &str, extra: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: rbac.example.com\r\n{extra}content-length: 0\r\n\r\n")
        .as_bytes(),
    )
  };
  let value = |kind: Kind| {
    let mut v = Value::default();
    v.kind = Some(kind);
    v
  };
  let string = |s: &str| value(Kind::StringValue(s.to_string()));
  let list = |items: &[&str]| {
    let mut l = ListValue::default();
    l.values = items.iter().map(|s| string(s)).collect();
    value(Kind::ListValue(l))
  };
  let object = |fields: Vec<(&str, Value)>| {
    let mut s = Struct::default();
    s.fields = fields
      .into_iter()
      .map(|(k, v)| (k.to_string(), v))
      .collect();
    value(Kind::StructValue(s))
  };
  // What the filter before the RBAC filter makes the `jwt` of the `compat.claims` metadata.
  let claims = |v: Value| {
    format!(
      "x-claims: {}\r\n",
      base64::engine::general_purpose::STANDARD.encode(v.encode_to_vec())
    )
  };
  let meta = |extra: &str| get("/rbac/m/meta", extra);
  vec![
    (
      "rbac_matcher_list",
      vec![
        get("/rbac/m/list", "x-user: alice\r\n"),
        post("/rbac/m/list", "x-user: alice\r\n"),
        get("/rbac/m/list", "x-user: bob\r\n"),
        get("/rbac/m/list", "x-user: carol\r\n"),
        get("/rbac/m/list", "x-user: dave\r\n"),
        get("/rbac/m/list", ""),
      ],
    ),
    (
      "rbac_matcher_list_by_ip",
      vec![
        get("/rbac/m/list", "x-forwarded-for: 10.1.2.3\r\n"),
        get("/rbac/m/list", "x-forwarded-for: 11.1.2.3\r\n"),
        get("/rbac/m/list", "x-client: 192.0.2.7\r\n"),
        get("/rbac/m/list", "x-client: 192.0.3.7\r\n"),
        get("/rbac/m/list", "x-client: 2001:db8::1\r\n"),
        get("/rbac/m/list", "x-client: [2001:db8::1]\r\n"),
        get("/rbac/m/list", "x-client: 192.0.2.7:80\r\n"),
        get(
          "/rbac/m/list",
          "x-client: 192.0.2.7\r\nx-client: 192.0.2.8\r\n",
        ),
        get("/rbac/m/list", "x-client: nothing\r\n"),
        get("/rbac/m/list", "x-client: ::ffff:192.0.2.7\r\n"),
      ],
    ),
    // Without TLS, the certificate inputs are not available: the request matches none.
    (
      "rbac_matcher_certificate_inputs_without_tls",
      ["uri", "dns", "subject", "not-uri", "empty-subject"]
        .iter()
        .map(|t| get("/rbac/m/tls", &format!("x-tls: {t}\r\n")))
        .collect(),
    ),
    (
      "rbac_matcher_network_inputs",
      vec![
        get("/rbac/m/net", "x-net: 1\r\n"),
        get("/rbac/m/net", ""),
        get("/rbac/m/net", "x-net: 1\r\nx-forwarded-for: 10.1.2.3\r\n"),
        get("/rbac/m/net", "x-net: 2\r\nx-forwarded-for: 10.1.2.3\r\n"),
        get("/rbac/m/net", "x-net: 2\r\n"),
      ],
    ),
    (
      "rbac_matcher_metadata",
      vec![
        meta(&claims(object(vec![("scope", list(&["write", "read"]))]))),
        meta(&claims(object(vec![("scp", list(&["read"]))]))),
        meta(&claims(object(vec![("scope", list(&["write"]))]))),
        meta(&claims(object(vec![("scope", string("read"))]))),
        meta(&claims(object(vec![(
          "nested",
          object(vec![("role", string("admin"))]),
        )]))),
        meta(&claims(object(vec![("nested", string("admin"))]))),
        meta(&claims(object(vec![("sub", string("alice"))]))),
      ],
    ),
    (
      "rbac_matcher_metadata_inverted",
      vec![
        meta("x-inv: 1\r\n"),
        meta(&format!(
          "x-inv: 1\r\n{}",
          claims(object(vec![("sub", string("alice"))]))
        )),
        meta(&format!(
          "x-inv: 1\r\n{}",
          claims(object(vec![("iss", string("x"))]))
        )),
        meta(""),
        meta("x-user: alice\r\n"),
        meta(&claims(string("not an object"))),
      ],
    ),
    (
      "rbac_shadow_matcher",
      vec![
        get("/rbac/m/shadow", ""),
        get("/rbac/m/shadow", "x-user: bob\r\n"),
        get("/rbac/m/shadow", "x-user: carol\r\n"),
        get("/rbac/m/shadow", "x-user: eve\r\n"),
      ],
    ),
    (
      "rbac_matcher_without_rules_to_match",
      vec![
        get("/rbac/m/both", ""),
        get("/rbac/m/empty", ""),
        post("/rbac/m/empty", "x-user: alice\r\n"),
      ],
    ),
    (
      "rbac_matcher_trees",
      vec![
        get("/rbac/m/tree", "x-user: alice\r\n"),
        get("/rbac/m/tree", "x-user: bob\r\n"),
        post("/rbac/m/tree", "x-user: bob\r\n"),
        get("/rbac/m/tree", "x-user: carol\r\n"),
        get("/rbac/m/tree/open", ""),
        get("/rbac/m/tree/open/not", ""),
        get(
          "/rbac/m/tree/open/not",
          "x-user: alice\r\nx-user: alice\r\n",
        ),
        get("/rbac/m/tree", ""),
      ],
    ),
    (
      "rbac_filter_matcher",
      vec![
        get("/rbac/m/filter", "x-user: alice\r\n"),
        post("/rbac/m/filter", "x-user: alice\r\n"),
        get("/rbac/m/filter", "x-user: bob\r\n"),
        get("/rbac/m/filter", ""),
        post("/rbac/m/filter", ""),
      ],
    ),
  ]
}

fn fault_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: fault.example.com\r\n{extra}"));
  let grpc = "content-type: application/grpc\r\nte: trailers\r\n";
  vec![
    (
      "fault_header_aborts",
      vec![
        get("/fault/filter", ""),
        get(
          "/fault/filter",
          "x-envoy-fault-abort-request: 404\r\nx-in: a\r\n",
        ),
        get(
          "/fault/filter",
          "x-envoy-fault-abort-request: 404\r\nx-envoy-fault-abort-request-percentage: 0\r\n",
        ),
        get(
          "/fault/filter",
          &format!("x-envoy-fault-abort-grpc-request: 5\r\n{grpc}"),
        ),
        get("/fault/filter", "x-envoy-fault-abort-request: 999\r\n"),
      ],
    ),
    (
      "fault_header_delays",
      vec![
        get("/fault/filter", "x-envoy-fault-delay-request: 10\r\n"),
        get(
          "/fault/filter",
          "x-envoy-fault-delay-request: 10\r\nx-envoy-fault-abort-request: 429\r\n",
        ),
        get("/fault/filter", "x-envoy-fault-delay-request: 0\r\n"),
      ],
    ),
    (
      "fault_route_aborts",
      vec![
        get("/fault/abort", ""),
        get("/fault/grpc", grpc),
        get("/fault/grpc", ""),
        get("/fault/dry_run", ""),
      ],
    ),
    // The request timeout, of a second, runs until the end of the request has got through the
    // filters: for a request without a body that is when its headers have passed them all, and
    // for one with a body when the filters have the last of it.
    (
      "request_timeout_while_a_filter_holds_the_request",
      vec![
        get("/fault/filter", "x-envoy-fault-delay-request: 1500\r\n"),
        Step::new(
          b"POST /fault/filter HTTP/1.1\r\nHost: fault.example.com\r\nx-envoy-fault-delay-request: \
            1500\r\ncontent-length: 5\r\n\r\nhello",
        ),
        Step::h2(vec![{
          let mut r = H2Request::get("/fault/filter");
          r.authority = "fault.example.com".to_string();
          r.header("x-envoy-fault-delay-request", "1500")
        }]),
      ],
    ),
    (
      "fault_route_delays",
      vec![
        get("/fault/slow", ""),
        Step::new(
          b"POST /fault/slow HTTP/1.1\r\nHost: fault.example.com\r\ncontent-length: 5\r\n\r\nhello",
        ),
        get("/fault/slow_abort", ""),
      ],
    ),
    (
      "fault_matchers_and_overflow",
      vec![
        get(
          "/fault/matchers",
          "x-envoy-downstream-service-node: n1\r\nx-match: 1\r\n",
        ),
        get("/fault/matchers", "x-match: 1\r\n"),
        get("/fault/matchers", "x-envoy-downstream-service-node: n1\r\n"),
        get("/fault/other_cluster", ""),
        get("/fault/overflow", ""),
      ],
    ),
  ]
}

fn ext_authz_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ext-authz.example.com\r\n{extra}"));
  let post = |path: &str, body: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: ext-authz.example.com\r\nx-authz-in: 1\r\ncontent-length: \
         {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  vec![
    (
      "ext_authz_allow",
      vec![
        get(
          "/ea/allow?q=1",
          "x-authz-in: 1\r\nx-authz-in: 2\r\nx-authz-secret: s\r\nx-strip: s\r\nx-authz-up: \
           old\r\nx-authz-append: old\r\nauthorization: t\r\nx-other: o\r\n",
        ),
        get("/ea/off", "x-authz-in: 1\r\n"),
      ],
    ),
    (
      "ext_authz_deny_and_errors",
      vec![
        get("/ea/deny", ""),
        get("/ea/redirect", ""),
        get("/ea/error", ""),
        get("/ea/reset", ""),
        get("/ea/other", ""),
      ],
    ),
    ("ext_authz_timeout", vec![get("/ea/slow", "")]),
    (
      "ext_authz_bodies",
      vec![
        post("/ea/allow", "hello world"),
        post("/ea/allow", "hi"),
        post("/ea/body", "hello world"),
        post("/ea/nobody", "hello world"),
        post("/ea/deny", "hello world"),
      ],
    ),
    (
      "ext_authz_failure_mode_and_shadow",
      vec![
        get("/ea/fm", "x-authz-in: 1\r\nx-a: 1\r\nx-a: 2\r\n"),
        get("/ea/shadow/deny", ""),
        get("/ea/shadow/error", ""),
        get("/ea/shadow/allow", ""),
      ],
    ),
    (
      "ext_authz_grpc_allow",
      vec![
        get(
          "/eg/allow?q=1&r=2",
          "x-authz-in: 1\r\nx-strip: s\r\nx-authz-append: old\r\ncookie: c=1\r\nx-authz-set: \
           old\r\n",
        ),
        get("/eg/query?q=1&r=2", ""),
        get("/eg/invalid-append", ""),
      ],
    ),
    (
      "ext_authz_grpc_deny_and_errors",
      vec![
        get("/eg/deny", ""),
        get("/eg/plain-deny", ""),
        get("/eg/error", ""),
        get("/eg/fail", ""),
        get("/eg/http503", ""),
        get("/eg/bad", ""),
        get("/eg/reset", ""),
        get("/eg/slow", ""),
      ],
    ),
    (
      "ext_authz_grpc_settings",
      vec![
        post("/eg/allow", "hello world"),
        get("/eg/ctx/allow", ""),
        get("/eg/other/allow", ""),
        post("/eg/raw/allow", "hello"),
        get("/eg/raw/query?q=1&r=2", "x-authz-in: 1\r\nx-other: o\r\n"),
        get("/eg/raw/invalid-append", ""),
        get("/eg/raw/bad-header", ""),
        get("/eg/raw/fail", ""),
      ],
    ),
  ]
}

fn global_ratelimit_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: rls.example.com\r\n{extra}"));
  let post = |path: &str, body: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: rls.example.com\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  vec![
    (
      "global_ratelimit_ok",
      vec![
        get("/gr/ok", "x-rls-req: old\r\n"),
        post("/gr/ok", "hello"),
        get("/gr/vh/ok", ""),
        get("/gr/vhost", ""),
        get("/gr/ignore", ""),
        get("/gr/per-route/ok", ""),
      ],
    ),
    // The descriptors of the stream done go to the service once the response is out, over the
    // limit too.
    (
      "global_ratelimit_extension_actions",
      vec![
        get("/gr/ext", "x-user: u1\r\nx-empty: \r\n"),
        get("/gr/ext/two", ""),
      ],
    ),
    (
      "global_ratelimit_on_stream_done",
      vec![
        get("/gr/done", "x-cost-key: k\r\nx-cost: 4\r\n").wait(Duration::from_millis(200)),
        get("/gr/done/over", "").wait(Duration::from_millis(200)),
      ],
    ),
    (
      "global_ratelimit_over",
      vec![
        get("/gr/over", ""),
        get("/gr/over-plain", ""),
        get("/gr/filter/over", ""),
        get("/gr/fast/over", ""),
        get("/gr/per-route/over", ""),
      ],
    ),
    (
      "global_ratelimit_errors",
      vec![
        get("/gr/fail", ""),
        get("/gr/http503", ""),
        get("/gr/bad", ""),
        get("/gr/reset", ""),
        get("/gr/filter/fail", ""),
        // The answer comes after half a second, once the filter stopped waiting for it, and well
        // before the connection's idle timeout and drain close it.
        get("/gr/fast/slow", "").wait(Duration::from_millis(600)),
      ],
    ),
  ]
}

fn ext_proc_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ep.example.com\r\n{extra}"));
  let post = |path: &str, body: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: ep.example.com\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let h2 = |path: &str, trailers: &[(&str, &str)]| H2Request {
    method: "POST".to_string(),
    authority: "ep.example.com".to_string(),
    body: b"hello".to_vec(),
    headers: vec![("x-drop".to_string(), "1".to_string())],
    trailers: trailers
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect(),
    ..H2Request::get(path)
  };
  let grpc = |path: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: ep.example.com\r\ncontent-type: application/grpc\r\nte: \
         trailers\r\ncontent-length: 5\r\n\r\n\0\0\0\0\0"
      )
      .as_bytes(),
    )
  };
  vec![
    (
      "ext_proc_continue",
      vec![get("/ep/ok", "x-in: 1\r\n"), post("/ep/ok", "hello")],
    ),
    (
      "ext_proc_mutate",
      vec![
        get("/ep/mutate", "x-in: 1\r\nx-remove-me: 1\r\n"),
        post("/ep/mutate", "hello"),
      ],
    ),
    (
      "ext_proc_immediate",
      vec![
        get("/ep/immediate", ""),
        get("/ep/resp-immediate", ""),
        grpc("/ep/immediate-grpc"),
        grpc("/ep/fail-grpc"),
      ],
    ),
    // The processor closes its stream a while after the filter half-closes it, which the request's
    // end does not cut short.
    (
      "ext_proc_waits_for_the_processor_to_close",
      vec![get("/ep/linger", "").wait(Duration::from_millis(300))],
    ),
    (
      "ext_proc_errors",
      vec![
        get("/ep/fail", ""),
        get("/ep/close", ""),
        get("/ep/http503", ""),
        get("/ep/reset", ""),
        get("/ep/bad", ""),
        get("/ep/spurious", ""),
        get("/ep/invalid", ""),
        get("/ep/resp-invalid", ""),
        get("/ep/resp-fail", ""),
      ],
    ),
    (
      "ext_proc_timeouts",
      vec![
        get("/ep/silent", ""),
        get("/ep/resp-silent", ""),
        get("/ep/slow", ""),
      ],
    ),
    (
      "ext_proc_fail_open",
      vec![
        get("/ep/open/fail", ""),
        get("/ep/open/silent", ""),
        get("/ep/open/spurious", ""),
        get("/ep/open/reset", ""),
        get("/ep/open/immediate", ""),
        get("/ep/open/invalid", ""),
        get("/ep/open/mutate", "x-in: 1\r\n"),
      ],
    ),
    (
      "ext_proc_route",
      vec![
        get("/ep/clear", ""),
        get("/ep/replace", ""),
        get("/ep/route/mutate", ""),
        get("/ep/off/mutate", ""),
        get("/ep/badmd/mutate", ""),
        get("/ep/metadata", ""),
        get("/ep/override", ""),
        get("/ep/forward/x", "x-h2m-a: 1\r\ncookie: session=abc\r\n"),
      ],
    ),
    (
      "ext_proc_body",
      vec![
        post("/ep/body/x", "hello"),
        post("/ep/body/body-new", "hello"),
        post("/ep/body/body-mismatch", "hello"),
        post("/ep/body/body-empty", "hello"),
        post("/ep/body/body-silent", "hello"),
        post("/ep/body/body-immediate", "hello"),
        get("/ep/body/body-replace", ""),
        get("/ep/body/resp-body", ""),
        post("/ep/skip/x", "hello"),
        post("/ep/skip/x", "change me"),
      ],
    ),
    (
      "ext_proc_stream",
      vec![
        post("/ep/stream/x", "hello"),
        post("/ep/stream/stream-upper", "hello"),
        post("/ep/stream/body-new", "hello"),
        post("/ep/stream/body-silent", "hello"),
        post("/ep/stream/body-immediate", "hello"),
        get("/ep/stream/resp-upper", ""),
        get("/ep/stream/resp-body", ""),
        // A body in two writes streams the second chunk after the headers' answer.
        Step::new(
          b"POST /ep/stream/stream-upper HTTP/1.1\r\nHost: ep.example.com\r\n\
            transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(200)),
        Step::new(b"5\r\nworld\r\n0\r\n\r\n"),
        Step::new(
          b"POST /ep/stream/body-silent HTTP/1.1\r\nHost: ep.example.com\r\n\
            transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(100)),
        Step::new(b"5\r\nworld\r\n0\r\n\r\n"),
        // Chunks past the buffer limit push back on the client until the processor answers.
        Step::new(
          b"POST /ep/stream/stream-upper HTTP/1.1\r\nHost: ep.example.com\r\n\
            x-buffer-limit: 8\r\ntransfer-encoding: chunked\r\n\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(200)),
        Step::new(b"b\r\nhello world\r\n")
          .responses(0)
          .wait(Duration::from_millis(200)),
        Step::new(b"0\r\n\r\n"),
      ],
    ),
    (
      "ext_proc_duplex",
      vec![
        post("/ep/duplex/x", "hello"),
        post("/ep/duplex/split", "hello"),
        post("/ep/duplex/normal", "hello"),
        post("/ep/duplex/body-immediate", "hello"),
        get("/ep/duplex/x", ""),
        // The second chunk goes after the headers' answer.
        Step::new(
          b"POST /ep/duplex/split HTTP/1.1\r\nHost: ep.example.com\r\n\
            transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(200)),
        Step::new(b"5\r\nworld\r\n0\r\n\r\n"),
      ],
    ),
    (
      "ext_proc_partial",
      vec![
        post("/ep/partial/x", "hello"),
        post("/ep/partial/stream-upper", "hello"),
        post("/ep/partial/body-new", "hello"),
        post("/ep/partial/body-silent", "hello"),
        post("/ep/partial/body-immediate", "hello"),
        get("/ep/partial/resp-upper", ""),
        get("/ep/partial/resp-upper", "x-buffer-limit: 8\r\n"),
        // Past the buffer limit, the kept chunks go before the body ends and push back on the
        // client until the processor answers; then the rest passes.
        Step::new(
          b"POST /ep/partial/stream-upper HTTP/1.1\r\nHost: ep.example.com\r\n\
            x-buffer-limit: 8\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(200)),
        Step::new(b"6\r\n world\r\n")
          .responses(0)
          .wait(Duration::from_millis(200)),
        Step::new(b"4\r\nrest\r\n0\r\n\r\n"),
      ],
    ),
    (
      "ext_proc_trailers",
      vec![
        Step::h2(vec![h2(
          "/ep/trailers/x",
          &[("x-rt", "1"), ("x-gone", "g")],
        )]),
        Step::h2(vec![h2("/ep/trailers/mutate", &[])]),
        Step::h2(vec![h2("/ep/trailers/fail", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/t/override", &[])]),
        Step::h2(vec![h2("/ep/t/x", &[])]),
        Step::h2(vec![h2("/ep/bt/x", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/bt/body-new", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/st/x", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/st/stream-upper", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/duplex-t/x", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/partial-t/x", &[("x-rt", "1")])]),
        Step::h2(vec![h2("/ep/partial-t/stream-upper", &[("x-rt", "1")])]),
        Step::h2(vec![h2(
          "/ep/duplex-t/trailers",
          &[("x-rt", "1"), ("x-gone", "g")],
        )]),
      ],
    ),
  ]
}

fn header_to_metadata_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: h2m.example.com\r\n{extra}"));
  vec![
    (
      "header_to_metadata_present",
      vec![get(
        "/h2m/abc/def",
        "x-h2m-a: 1\r\nX-H2M-A: 2\r\nx-h2m-n:  42 \r\ncookie: a=b; \
         session=\"abc\"\r\nx-h2m-missing: here\r\nx-h2m-b64: aGk\r\n",
      )],
    ),
    (
      "header_to_metadata_missing_and_bad",
      vec![
        get("/h2m/", ""),
        get(
          "/h2m/x",
          "x-h2m-n: nope\r\nx-h2m-b64: !!\r\ncookie: session=\r\n",
        ),
        get("/h2m/route/x", "x-h2m-a: 1\r\n"),
      ],
    ),
  ]
}

fn health_check_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ep.example.com\r\n{extra}"));
  vec![
    (
      "health_check_answered",
      vec![
        get("/hc/ok", ""),
        Step::new(
          b"POST /hc/ok HTTP/1.1\r\nHost: ep.example.com\r\ntransfer-encoding: \
            chunked\r\n\r\n5\r\nhello\r\n",
        )
        .responses(0)
        .wait(Duration::from_millis(100)),
        Step::new(b"0\r\nx-t: 1\r\n\r\n"),
      ],
    ),
    (
      "health_check_headers",
      vec![get("/hc/hdr", ""), get("/hc/hdr", "x-hc: 1\r\n")],
    ),
    (
      "health_check_clusters",
      vec![get("/hc/clusters", ""), get("/hc/missing", "")],
    ),
    ("health_check_pass_through", vec![get("/hc/pass", "")]),
    (
      "health_check_cached",
      vec![
        get("/hc/cache", ""),
        get("/hc/cache", ""),
        get("/hc/degraded", ""),
        get("/hc/degraded", ""),
      ],
    ),
  ]
}

/// The basic auth filter: the users of the filter and of a route, credentials that are none, the
/// realm of the challenge, and what a request that passes gets.
fn basic_auth_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ba.example.com\r\n{extra}"));
  let with = |credential: &str| get("/ba/x", &format!("authorization: {credential}\r\n"));
  vec![
    (
      "basic_auth_users",
      vec![
        with("Basic YWxpY2U6c2VjcmV0"),
        with("Basic YWxpY2U6d3Jvbmc="),
        with("Basic Ym9iOg=="),
        with("Basic ZGF2ZTp4"),
        with("Basic Y29sb25zOmI6Yw=="),
        get("/ba/x", ""),
      ],
    ),
    (
      "basic_auth_scheme_and_padding",
      vec![
        with("basic YWxpY2U6c2VjcmV0"),
        with("BASIC Ym9iOg"),
        with("Basic Ym9iOg="),
        with("Basic Ym9iOg==="),
        with("Basic  YWxpY2U6c2VjcmV0"),
        with("Basic YWxpY2U6c2VjcmV0 "),
        with("Basic\tYWxpY2U6c2VjcmV0"),
      ],
    ),
    (
      "basic_auth_no_basic_credential",
      vec![
        with("Bearer YWxpY2U6c2VjcmV0"),
        with("Basic"),
        with("Basic "),
        with("Basic !!!!"),
        with("Basic YWxpY2U="),
        with("YWxpY2U6c2VjcmV0"),
        get("/ba/x", "authorization:\r\n"),
      ],
    ),
    (
      "basic_auth_first_header_counts",
      vec![
        get(
          "/ba/x",
          "authorization: Basic YWxpY2U6c2VjcmV0\r\nauthorization: Bearer x\r\n",
        ),
        get(
          "/ba/x",
          "authorization: Bearer x\r\nauthorization: Basic YWxpY2U6c2VjcmV0\r\n",
        ),
      ],
    ),
    (
      "basic_auth_username_header",
      vec![
        get(
          "/ba/x",
          "x-user: spoofed\r\nauthorization: Basic YWxpY2U6c2VjcmV0\r\nx-user: again\r\n",
        ),
        get(
          "/ba/x",
          "x-user: spoofed\r\nauthorization: Basic YWxpY2U6d3Jvbmc=\r\n",
        ),
        get("/ba/direct", "authorization: Basic YWxpY2U6c2VjcmV0\r\n"),
        get("/ba/direct", ""),
      ],
    ),
    (
      "basic_auth_realm_of_the_request",
      vec![
        get("/ba/a%22b?c=\"d\"&e=\\f", ""),
        get(&format!("/ba/{}", "x".repeat(300)), ""),
        get("/ba/x", "x-forwarded-proto: https\r\n"),
        Step::new(b"HEAD /ba/x HTTP/1.1\r\nHost: ba.example.com\r\n\r\n"),
        get(
          "/ba/x",
          "content-type: application/grpc\r\nte: trailers\r\n",
        ),
      ],
    ),
    (
      "basic_auth_route_users",
      vec![
        get("/ba/route", "authorization: Basic Y2Fyb2w6cHc=\r\n"),
        get("/ba/route", "authorization: Basic YWxpY2U6c2VjcmV0\r\n"),
        get("/ba/route", ""),
        get("/ba/nobody", "authorization: Basic YWxpY2U6c2VjcmV0\r\n"),
        get("/ba/nobody", ""),
        get("/other", ""),
      ],
    ),
    (
      "basic_auth_allow_missing",
      vec![
        get("/ba/realm", ""),
        get("/ba/realm", "authorization: Basic YWxpY2U6d3Jvbmc=\r\n"),
        get("/ba/realm", "x-credential: Bearer x\r\n"),
        get("/ba/realm", "x-credential: Basic YWxpY2U6c2VjcmV0\r\n"),
        get("/ba/realm", "x-credential: Basic YWxpY2U6d3Jvbmc=\r\n"),
        get("/ba/realm", "x-credential: Basic !\r\n"),
        get("/ba/realm/route", "x-credential: Basic Y2Fyb2w6cHc=\r\n"),
        get(
          "/ba/realm/route",
          "x-credential: Basic YWxpY2U6c2VjcmV0\r\n",
        ),
      ],
    ),
  ]
}

/// The API key auth filter: keys in headers, query parameters and cookies, what a request that
/// passes goes on with, and what a route has in place of the filter's.
fn api_key_auth_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ak.example.com\r\n{extra}"));
  let with = |key: &str| get("/ak/x", &format!("x-api-key: {key}\r\n"));
  vec![
    (
      "api_key_auth_header",
      vec![
        with("key-a"),
        with("Bearer key-b"),
        with("bearer key-a"),
        with("key-c"),
        with(""),
        with("Bearer "),
        get("/ak/x", ""),
        get("/ak/x", "x-api-key: key-a\r\nx-api-key: other\r\n"),
        get("/ak/x", "x-api-key: other\r\nx-api-key: key-a\r\n"),
      ],
    ),
    (
      "api_key_auth_query",
      vec![
        get("/ak/x?b=2&api_key=key-a&a=%41", ""),
        get("/ak/x?b=1&api%5Fkey=key%2Db", ""),
        get("/ak/x?api_key=key-a", ""),
        get("/ak/x?api_key=x&api_key=key-a", ""),
        get("/ak/x?api_key=", ""),
        get("/ak/x?api_key", ""),
        get("/ak/x?API_KEY=key-a", ""),
        get("/ak/x?z=1&y&&x=%26%3D+&z=%7a&", "x-api-key: key-a\r\n"),
      ],
    ),
    (
      "api_key_auth_cookie",
      vec![
        get("/ak/x", "cookie: a=b; session=key-a; c=\"d\"\r\n"),
        get("/ak/x", "cookie: session=key-b\r\n"),
        get("/ak/x", "cookie: a=b\r\ncookie: session=\"key-a\"; e\r\n"),
        get("/ak/x", "cookie: session=x; session=key-a\r\n"),
        get("/ak/x", "cookie: session=\r\n"),
        get("/ak/x", "cookie: Session=key-a\r\n"),
        get("/ak/x", "x-api-key: key-a\r\ncookie:  a = b ;c;d=\"\r\n"),
      ],
    ),
    (
      "api_key_auth_sources_in_order",
      vec![
        get(
          "/ak/x?api_key=other",
          "x-api-key: key-a\r\ncookie: session=other\r\n",
        ),
        get(
          "/ak/x?api_key=key-a",
          "x-api-key: other\r\ncookie: session=key-a\r\n",
        ),
        get("/ak/x?api_key=", "x-api-key:\r\ncookie: session=key-b\r\n"),
      ],
    ),
    (
      "api_key_auth_client_header",
      vec![
        get(
          "/ak/x",
          "x-client: spoofed\r\nx-api-key: key-a\r\nx-client: again\r\n",
        ),
        get("/ak/x", "x-client: spoofed\r\nx-api-key: other\r\n"),
        Step::new(b"HEAD /ak/x HTTP/1.1\r\nHost: ak.example.com\r\n\r\n"),
        get(
          "/ak/x",
          "content-type: application/grpc\r\nte: trailers\r\n",
        ),
      ],
    ),
    (
      "api_key_auth_route_clients",
      vec![
        get("/ak/clients", "x-api-key: key-b\r\n"),
        get("/ak/clients", "x-api-key: key-a\r\n"),
        get("/ak/clients", "x-api-key: other\r\n"),
        get("/ak/clients", ""),
        get(
          "/ak/clients",
          "x-api-key: key-a\r\ncontent-type: application/grpc\r\n",
        ),
      ],
    ),
    (
      "api_key_auth_route_overrides",
      vec![
        get("/ak/route?k=key-c&a=1", "x-who: spoofed\r\n"),
        get("/ak/route?k=key-a", ""),
        get("/ak/route", "x-api-key: key-a\r\n"),
        get("/ak/hide?b=2&a=1", "x-api-key: key-a\r\nx-client: kept\r\n"),
        get("/ak/hide?api_key=key-b", "cookie: session=1; a=b\r\n"),
      ],
    ),
    (
      "api_key_auth_without_forwarding",
      vec![
        get("/ak/plain", "authorization: Bearer key-a\r\n"),
        get("/ak/plain", "authorization: key-a\r\n"),
        get("/ak/plain", "authorization: Basic key-a\r\n"),
        get("/ak/plain", "x-api-key: key-a\r\n"),
      ],
    ),
    (
      "api_key_auth_nothing_configured",
      vec![
        get("/ak/empty", "x-api-key: key-a\r\n"),
        get("/ak/empty/sources?k=key-c", ""),
        get("/ak/empty/route?k=key-c", ""),
        get("/ak/empty/route?k=key-a", ""),
        get("/other", ""),
      ],
    ),
  ]
}

/// The stateful session filter: the host a cookie, a header or an envelope names, what a
/// response tells the client, and what a route has in place of the filter's.
fn stateful_session_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ss.example.com\r\n{extra}"));
  // The cookie of a host, and the header of one: of the backend, of the host of the cluster
  // `sticky` that refuses connections, and of a host of no cluster.
  let cookie = |host: &str, more: &str| format!("@B64(\n@LP({host})@{more})@");
  let header = |host: &str| format!("@B64({host})@");
  let (live, dead, gone) = ("@HOST@", "127.0.0.1:1", "127.0.0.9:9");
  let with_cookie =
    |path: &str, value: &str| get(path, &format!("cookie: a=b; session={value}\r\n"));
  let with_header = |path: &str, value: &str| get(path, &format!("x-session: {value}\r\n"));
  let with_token = |path: &str, value: &str| get(path, &format!("x-token: {value}\r\n"));
  vec![
    (
      "stateful_session_cookie",
      vec![
        get("/ss/cookie", ""),
        with_cookie("/ss/cookie", &cookie(live, "")),
        with_cookie("/ss/cookie", &format!("\"{}\"", cookie(live, ""))),
        with_cookie("/ss/cookie", &cookie(gone, "")),
        with_cookie("/ss/cookie", &cookie("", "")),
        with_cookie("/ss/cookie", "!!!!"),
        with_cookie("/ss/cookie", ""),
        get("/ss/cookie/repeated", ""),
        with_cookie("/ss/cookie/repeated", &cookie(live, "")),
      ],
    ),
    (
      "stateful_session_cookie_formats",
      vec![
        // The address itself, which is how the cookie was once written.
        with_cookie("/ss/cookie", &header(live)),
        with_cookie("/ss/cookie", &header("backend")),
        with_cookie("/ss/cookie", &header("10.0.0.1:80")),
        // A cookie that expired, one that has not, and one with a field of a later version.
        with_cookie("/ss/cookie", &cookie(live, "\x10\x01")),
        with_cookie("/ss/cookie", &cookie(live, "\x10\x7f\x7f\x7f\x7f\x7f")),
        with_cookie("/ss/cookie", &cookie(live, "\x18\x01")),
        with_cookie("/ss/cookie", &cookie(live, "\x18")),
      ],
    ),
    (
      "stateful_session_cookie_path",
      vec![
        with_cookie("/ssx", &cookie(live, "")),
        get("/ssx", ""),
        with_cookie("/ss/cookie?q", &cookie(live, "")),
      ],
    ),
    (
      "stateful_session_cookie_pins_a_host",
      vec![
        with_cookie("/ss/two/cookie", &cookie(live, "")),
        with_cookie("/ss/two/cookie", &cookie(live, "")),
        with_cookie("/ss/two/cookie", &cookie(live, "")),
        with_cookie("/ss/two/cookie", &cookie(dead, "")),
        with_cookie("/ss/two/cookie", &cookie(dead, "")),
        get(
          "/ss/two/timed",
          &format!("cookie: timed={}\r\n", cookie(live, "")),
        ),
      ],
    ),
    (
      "stateful_session_header",
      vec![
        get("/ss/header", ""),
        with_header("/ss/header", &header(live)),
        with_header("/ss/header", &header(gone)),
        with_header("/ss/header", &header("backend")),
        with_header("/ss/header", "!!!!"),
        with_header("/ss/header", ""),
        get(
          "/ss/header",
          &format!(
            "x-session: {}\r\nx-session: {}\r\n",
            header(live),
            header(gone)
          ),
        ),
        get(
          "/ss/header",
          &format!(
            "x-session: {}\r\nx-session: {}\r\n",
            header(gone),
            header(live)
          ),
        ),
      ],
    ),
    (
      "stateful_session_header_pins_a_host",
      vec![
        with_header("/ss/two/header", &header(live)),
        with_header("/ss/two/header", &header(live)),
        with_header("/ss/two/header", &header(live)),
        with_header("/ss/two/header", &header(dead)),
        with_header("/ss/two/header", &header(dead)),
      ],
    ),
    (
      "stateful_session_strict",
      vec![
        get("/ss/strict", ""),
        with_header("/ss/strict", &header(live)),
        with_header("/ss/strict", &header(gone)),
        with_header("/ss/strict", &header("backend")),
        with_header("/ss/strict", "!!!!"),
        with_header("/ss/two/strict", &header(live)),
        with_header("/ss/two/strict", &header(dead)),
        with_header("/ss/two/strict", &header(gone)),
        with_header("/ss/direct", &header(gone)),
      ],
    ),
    (
      "stateful_session_envelope",
      vec![
        get("/ss/envelope/token", ""),
        with_token(
          "/ss/envelope/token",
          &format!("{};UV:{}", header(live), header("xyz")),
        ),
        with_token(
          "/ss/envelope/token",
          &format!(
            ";;{};x;UV:{};UV:{}",
            header(gone),
            header("one"),
            header("two")
          ),
        ),
        with_token("/ss/envelope/token", &format!("!!!!;UV:{}", header("xyz"))),
        // An envelope without the upstream's value is left as it is.
        with_token("/ss/envelope/token", &header(live)),
        with_token("/ss/envelope/token", &format!("{};UV:!!!!", header(live))),
        with_token(
          "/ss/envelope/token",
          &format!("{};uv:{}", header(live), header("xyz")),
        ),
        // A response without the header, or with two, is left as it is.
        with_token(
          "/ss/envelope/other",
          &format!("{};UV:{}", header(live), header("xyz")),
        ),
        get("/ss/envelope/tokens", ""),
        with_token(
          "/ss/two/envelope/token",
          &format!("{};UV:{}", header(live), header("xyz")),
        ),
        with_token(
          "/ss/two/envelope/token",
          &format!("{};UV:{}", header(dead), header("xyz")),
        ),
      ],
    ),
    (
      "stateful_session_route",
      vec![
        with_header("/ss/off", &header(gone)),
        get("/ss/off", ""),
        get("/ss/route", &format!("x-route: {}\r\n", header(live))),
        get("/ss/route", &format!("x-route: {}\r\n", header(gone))),
        get("/ss/route", &format!("x-session: {}\r\n", header(gone))),
        get("/ss/none", &format!("x-session: {}\r\n", header(gone))),
        get("/other", &format!("x-session: {}\r\n", header(gone))),
      ],
    ),
  ]
}

fn csrf_cases() -> Vec<Case> {
  let send = |method: &str, path: &str, extra: &str| {
    Step::new(
      format!(
        "{method} {path} HTTP/1.1\r\nHost: ep.example.com\r\ncontent-length: 0\r\n{extra}\r\n"
      )
      .as_bytes(),
    )
  };
  let post = |path: &str, extra: &str| send("POST", path, extra);
  vec![
    (
      "csrf_methods",
      each_alone(vec![
        send("GET", "/csrf/on", "origin: http://evil.example.com\r\n"),
        send("OPTIONS", "/csrf/on", "origin: http://evil.example.com\r\n"),
        send("post", "/csrf/on", "origin: http://evil.example.com\r\n"),
        send("PUT", "/csrf/on", "origin: http://evil.example.com\r\n"),
        send("DELETE", "/csrf/on", "origin: http://evil.example.com\r\n"),
        send("PATCH", "/csrf/on", "origin: http://evil.example.com\r\n"),
      ]),
    ),
    (
      "csrf_origins",
      vec![
        post("/csrf/on", "origin: http://ep.example.com\r\n"),
        post("/csrf/on", "origin: https://ep.example.com/x?y\r\n"),
        post("/csrf/on", "origin: http://user@ep.example.com\r\n"),
        post("/csrf/on", "origin: http://ep.example.com:8080\r\n"),
        post("/csrf/on", "origin: ep.example.com\r\n"),
        post("/csrf/on", "origin: http://ep.example.com:99999\r\n"),
        post("/csrf/on", "origin: http://[::1]:80\r\n"),
        post("/csrf/on", "origin: http://ep.example.com/a b\r\n"),
        post("/csrf/on", "origin: http://evil.example.com\r\n"),
      ],
    ),
    (
      "csrf_missing_origins",
      vec![
        post("/csrf/on", ""),
        post(
          "/csrf/on",
          "origin: null\r\nreferer: http://ep.example.com/a\r\n",
        ),
        post(
          "/csrf/on",
          "origin: \r\nreferer: http://ep.example.com/a\r\n",
        ),
        post("/csrf/on", "referer: http://evil.example.com/a\r\n"),
      ],
    ),
    (
      "csrf_additional_origins",
      vec![
        post("/csrf/on", "origin: http://allowed.example.com\r\n"),
        post("/csrf/on", "origin: http://a.trusted.example.com\r\n"),
        post("/csrf/on", "origin: http://allowed.example.com:80\r\n"),
      ],
    ),
    (
      "csrf_shadow",
      vec![
        post("/csrf/shadow", "origin: http://evil.example.com\r\n"),
        post("/csrf/shadow", ""),
        post("/csrf/shadow", "origin: http://ep.example.com\r\n"),
      ],
    ),
    (
      "csrf_route_policies",
      vec![
        post("/csrf/route", "origin: http://route.example.com\r\n"),
        post("/csrf/route", "origin: http://allowed.example.com\r\n"),
        post("/csrf/off", "origin: http://evil.example.com\r\n"),
      ],
    ),
  ]
}

/// JWTs signed with the HS256 key of the compat JWKS, which expire in 2100 or never.
const JWT_GOOD: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXIxIiwiYXVkIjoiYXBpIiwiZXhwIjo0MTAyNDQ0ODAwLCJzY29wZSI6InJlYWQgd3JpdGUiLCJuIjozLCJvIjp7ImsiOnRydWV9fQ.a5GDqLwtd4rfdiXGgoYtGu0-jq4OAMcmxUwilDysmlE";
const JWT_EXPIRED: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXIxIiwiYXVkIjoiYXBpIiwiZXhwIjoxMDAwMDAwMDAwfQ.CVM9cvp5drQmYyTIfJgmlqFcaZqHfGg4jNEZnO8gEGI";
const JWT_EARLY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXIxIiwiYXVkIjoiYXBpIiwibmJmIjo0MTAyNDQ0ODAwfQ.BktRW6iPt3qyKcz88idyerUIOEb4uQiBUvY6cckiwFM";
const JWT_WRONG_AUD: &str =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
   eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXIxIiwiYXVkIjoid2ViIn0.\
   3VmSwGoPvM_p2FMO-9py5BQUvNGO6t0joZem5ewK55g";
const JWT_WRONG_KEY: &str =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
   eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXIxIiwiYXVkIjoiYXBpIn0.\
   Ww8WXw0dBepyitPfvAc5kK6tBow4Ln9hsocWdNNo55M";
const JWT_NO_ISS: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
                          eyJzdWIiOiJ1c2VyMSIsImF1ZCI6ImFwaSJ9.\
                          Njyf1KCRPsy1V__UgyyyQslT2L8fY6GGC8cNxaO0h2c";
const JWT_OTHER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
                         eyJpc3MiOiJvdGhlciIsInN1YiI6InN2YyJ9.\
                         vq_59NrAfdgiaAfvYj2eabtHc6nmfoKOJ3e5sunEXaY";

/// JWTs of the issuer whose JWKS the compat backend serves.
const JWT_REMOTE: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
                          eyJpc3MiOiJodHRwczovL3JlbW90ZS5leGFtcGxlLmNvbSIsInN1YiI6InIifQ.\
                          ntpX4YBF92gbAOFrDEY60ERrB5G0_-yoRdcPtswCWXk";
const JWT_REMOTE_WRONG_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
                                    eyJpc3MiOiJodHRwczovL3JlbW90ZS5leGFtcGxlLmNvbSIsInN1YiI6InIifQ.\
                                    fXY02ILZeCNDhNpQFueU-CuZ4nMz0rBMIAoRNhb1Rw0";

fn jwt_authn_cases() -> Vec<Case> {
  let send = |method: &str, path: &str, extra: &str| {
    Step::new(
      format!(
        "{method} {path} HTTP/1.1\r\nHost: ep.example.com\r\ncontent-length: 0\r\n{extra}\r\n"
      )
      .as_bytes(),
    )
  };
  let get = |path: &str, extra: &str| send("GET", path, extra);
  let bearer = |t: &str| format!("authorization: Bearer {t}\r\n");
  let other = format!("x-other-jwt: Token {JWT_OTHER}\r\n");
  vec![
    (
      "jwt_authn_verified",
      vec![
        get("/jwt/a", &bearer(JWT_GOOD)),
        get("/jwt/a?x=1", &bearer(JWT_GOOD)),
        get(&format!("/jwt/a?b=1&access_token={JWT_GOOD}&c"), ""),
        get(
          "/jwt/a",
          &format!("authorization: Bearer  {JWT_GOOD}\r\nx-jwt-sub: spoofed\r\n"),
        ),
      ],
    ),
    (
      "jwt_authn_denied",
      vec![
        get("/jwt/a", ""),
        get("/jwt/a", "authorization: Basic abc\r\n"),
        get("/jwt/a", &bearer(JWT_EXPIRED)),
        get("/jwt/a", &bearer(JWT_EARLY)),
        get("/jwt/a", &bearer(JWT_WRONG_AUD)),
        get("/jwt/a", &bearer(JWT_WRONG_KEY)),
        get("/jwt/a", &bearer(JWT_NO_ISS)),
        get("/jwt/a", &bearer(JWT_OTHER)),
        get("/jwt/a", &bearer("abc")),
        get("/jwt/a", &bearer("a.b.c")),
        get("/jwt/a", &bearer("e30.e30.c")),
        get("/jwt/a", &format!("{}{}", bearer(JWT_GOOD), bearer("bad"))),
      ],
    ),
    (
      "jwt_authn_requirements",
      vec![
        get("/jwt/any", &bearer(JWT_GOOD)),
        get("/jwt/any", &other),
        get(&format!("/jwt/any?jwt={JWT_OTHER}"), ""),
        get("/jwt/any", ""),
        get("/jwt/any", &format!("{}{other}", bearer("bad"))),
        get("/jwt/all", &format!("{}{other}", bearer(JWT_GOOD))),
        get("/jwt/all", &bearer(JWT_GOOD)),
        get("/jwt/missing", ""),
        get("/jwt/missing", &bearer(JWT_EXPIRED)),
        get("/jwt/failed", &bearer(JWT_EXPIRED)),
        get("/jwt/failed", &bearer(JWT_GOOD)),
        get("/jwt/aud", &bearer(JWT_WRONG_AUD)),
        get("/jwt/aud", &bearer(JWT_GOOD)),
      ],
    ),
    (
      "jwt_authn_extract_only",
      vec![
        get("/jwt/extract", &bearer(JWT_WRONG_KEY)),
        get("/jwt/extract", &bearer(JWT_GOOD)),
        get("/jwt/extract", ""),
      ],
    ),
    (
      "jwt_authn_routes",
      vec![
        get(
          "/jwt/open",
          "x-jwt-payload: spoofed\r\nx-jwt-sub: spoofed\r\n",
        ),
        get("/jwt/route/off", "x-jwt-sub: spoofed\r\n"),
        get("/jwt/route/lenient", ""),
        get("/jwt/route/lenient", &bearer(JWT_EXPIRED)),
        get("/jwt/route/wrong", &bearer(JWT_GOOD)),
      ],
    ),
    (
      "jwt_authn_cors_preflight",
      vec![
        send(
          "OPTIONS",
          "/jwt/a",
          "origin: http://o.example.com\r\naccess-control-request-method: GET\r\n",
        ),
        send("OPTIONS", "/jwt/a", "origin: http://o.example.com\r\n"),
      ],
    ),
    (
      "jwt_authn_remote_jwks",
      vec![
        get("/jwt-remote/ok", ""),
        get("/jwt-remote/ok", &bearer(JWT_REMOTE)),
        get("/jwt-remote/ok", &bearer(JWT_REMOTE)),
        get("/jwt-remote/ok", &bearer(JWT_REMOTE_WRONG_KEY)),
        // The body waits for the fetch.
        Step::new(
          format!(
            "POST /jwt-remote/body HTTP/1.1\r\nHost: ep.example.com\r\ncontent-length: \
             4\r\n{}\r\nbody",
            bearer(JWT_REMOTE)
          )
          .as_bytes(),
        ),
      ],
    ),
    (
      "jwt_authn_remote_jwks_failures",
      vec![
        get("/jwt-remote/unavailable", &bearer(JWT_REMOTE)),
        get("/jwt-remote/unavailable", &bearer(JWT_REMOTE)),
        get("/jwt-remote/invalid", &bearer(JWT_REMOTE)),
        get("/jwt-remote/empty", &bearer(JWT_REMOTE)),
        get("/jwt-remote/no-cluster", &bearer(JWT_REMOTE)),
        get("/jwt-remote/unavailable", ""),
      ],
    ),
    (
      "jwt_authn_strip_failure_response",
      vec![
        get("/jwt-strip/a", ""),
        get("/jwt-strip/a", &bearer(JWT_EXPIRED)),
        get("/jwt-strip/a", &bearer(JWT_GOOD)),
      ],
    ),
  ]
}

/// `envoy.filters.http.grpc_json_transcoder` with `hcmv2.test.Library`, whose backend answers by
/// `x-answer` (`src/transcoder.rs`).
fn transcoder_cases() -> Vec<Case> {
  let req = |host: &str, method: &str, path: &str, headers: &str, body: &str| {
    Step::new(
      format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{headers}content-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let answer = |how: &str| format!("x-answer: {how}\r\n");
  let hex = |b: &[u8]| b.iter().map(|c| format!("{c:02x}")).collect::<String>();
  let frame = |m: &[u8]| {
    let mut f = vec![0];
    f.extend_from_slice(&(m.len() as u32).to_be_bytes());
    f.extend_from_slice(m);
    f
  };
  let t = "transcoder.example.com";
  let opts = "transcoder-opts.example.com";
  let sse = "transcoder-sse.example.com";
  let off = "transcoder-off.example.com";
  let json = "content-type: application/json\r\n";
  let everything = r#"{"d":1.5,"f":0.1,"i64":"-9007199254740993","u64":"18446744073709551615",
    "i32":-7,"fx64":"5","fx32":6,"b":true,"s":"h\u00e9llo <\u0001> \ud83d\ude00 'q'","by":"aGk_",
    "u32":4294967295,"e":"HISTORY","sfx32":-1,"sfx64":"-2","si32":-3,"si64":"-4",
    "nested":{"nested":{"s":"deep"}},"ri32":[1,-2],"rs":["a","b"],"rn":[{"i32":1},{}],
    "re":["FICTION",2],"m":{"a":1,"b":0},"mn":{"-5":{"s":"x"}},"mb":{"false":"n"},"ob":{"id":1},
    "opt":0,"ts":"2024-02-29T12:00:00.123456Z","du":"3.5s","fm":"aB.cD,e",
    "st":{"k":[1,"x",null,true,{"n":{}}]},"v":{"a":[]},"lv":[1,"2"],
    "any":{"@type":"type.googleapis.com/hcmv2.test.Book","id":"3"},"w32":5,"ws":"s","wb":false,
    "wby":"AA==","wd":-0.0,"wu64":"7","snakeCaseName":"sc","customName":"cn","rv":[1,null],
    "mv":{"k":"v"},"empty":{},"rd":[1e300,"Infinity","-Infinity","NaN",0.5,1e-7],
    "rby":["","/w=="]}"#;
  let chunked = |host: &str, path: &str, parts: &[&str]| {
    let mut s =
      format!("POST {path} HTTP/1.1\r\nHost: {host}\r\ntransfer-encoding: chunked\r\n\r\n");
    for p in parts {
      s += &format!("{:x}\r\n{p}\r\n", p.len());
    }
    s += "0\r\n\r\n";
    s
  };
  let deep = format!(
    "{}{}",
    r#"{"nested":"#.repeat(101),
    "{}".to_string() + &"}".repeat(101)
  );
  let h2 = |method: &str, path: &str, body: &str| H2Request {
    method: method.to_string(),
    authority: t.to_string(),
    body: body.as_bytes().to_vec(),
    ..H2Request::get(path)
  };
  vec![
    (
      "transcoder_unary",
      vec![
        req(t, "GET", "/shelves/12?theme=a%20b&books.title=t&genre=FICTION", "", ""),
        req(t, "POST", "/shelves", json, r#"{"id":"3","theme":"x","books":[{"id":1,"authorName":"a"}]}"#),
        req(t, "PATCH", "/shelves/3/books/4", "", r#"{"title":"x","id":9}"#),
        req(t, "PUT", "/v2/shelves/3/books/4", "", r#"{"book":{"title":"y"},"mask":"title,authorName"}"#),
        req(t, "POST", "/shelves/5:clear", "", ""),
        req(t, "GET", "/files/a/b%2Fc/d", "", ""),
        req(t, "GET", "/v1/projects/p1/pages/x%20y?pageSize=3&page_size=4", "", ""),
        req(t, "PURGE", "/shelves/9", "", ""),
        req(t, "POST", "/echo/nested/abc", "", r#"{"i32":5}"#),
        req(t, "GET", "/echo?s=q&ri32=1&ri32=2&e=HISTORY&b=true&d=1e3&nested.s=n&by=_w&ts=1970-01-01T00:00:00Z", "", ""),
        req(t, "GET", "/shelves/12?id=13", "", ""),
        req(t, "GET", "/shelves/12/", "", ""),
        req(t, "POST", "/echo", json, "  "),
      ],
    ),
    (
      "transcoder_everything",
      each_alone(vec![
        req(t, "POST", "/echo", json, everything),
        req(t, "POST", "/echo", json, "{s:'single', 'i32':+1, rs:['a',], ri32:[01],}"),
        req(t, "POST", "/echo", json, r#"{"i64":1e3,"u64":"18446744073709551616"}"#),
        req(t, "POST", "/echo", json, r#"{"i32":1.0,"f":3.5e38,"rs":"one","b":"true"}"#),
        req(t, "POST", "/echo", json, r#"{"ts":"2024-02-30T00:00:00Z"}"#),
        req(t, "POST", "/echo", json, r#"{"du":"1"}"#),
        req(t, "POST", "/echo", json, r#"{"any":{"id":1}}"#),
        req(t, "POST", "/echo", json, r#"{"any":{"@type":"type.googleapis.com/google.protobuf.Duration","value":"2s"}}"#),
        req(t, "POST", "/echo", json, r#"{"m":{"a":1,"a":2}}"#),
      ]),
    ),
    (
      "transcoder_bad_json",
      // The first request leaves an HTTP/2 connection whose handshake is over in the pool, which
      // the TCP pool keeps for the next (see KNOWN_DIFFERENCES.md).
      each_alone(vec![
        req(t, "POST", "/echo", json, r#"{"i32":1}"#),
        req(t, "POST", "/echo", json, r#"{"i32":"x"}"#),
        req(t, "POST", "/echo", json, r#"{"nested":{"rn":[{"u32":-1}]}}"#),
        req(t, "POST", "/echo", json, r#"{"os":"a","oi":1}"#),
        req(t, "POST", "/echo", json, r#"{"i32": 1,, }"#),
        req(t, "POST", "/echo", json, r#"{"s": "abc"#),
        req(t, "POST", "/echo", json, r#"{"s":"\ud800"}"#),
        req(t, "POST", "/echo", json, r#"[1,2]"#),
        req(t, "POST", "/echo", json, r#"{"a":1} x"#),
        req(t, "POST", "/echo", json, &deep),
        Step::new(b"POST /echo HTTP/1.1\r\nHost: transcoder.example.com\r\ncontent-length: 9\r\n\r\n{\"s\":\"\xff\"}"),
      ]),
    ),
    (
      "transcoder_required",
      each_alone(vec![
        req(t, "POST", "/legacy", json, r#"{"id":1,"inner":{"v":"a"},"items":[{"v":"b"}]}"#),
        req(t, "POST", "/legacy", json, r#"{"inner":{"v":"a"}}"#),
        req(t, "POST", "/legacy", json, r#"{"id":1,"inner":{}}"#),
        req(t, "POST", "/legacy", json, r#"{"id":1,"inner":{"v":"a"},"items":[{}]}"#),
        req(t, "POST", "/legacy", json, r#"{"id":null,"inner":{"v":"a"}}"#),
        req(t, "POST", "/legacy", json, r#"{"id":1,"inner":null}"#),
        req(t, "POST", "/legacy", json, r#"{"id":"x","inner":{"v":"a"}}"#),
        req(t, "POST", "/legacy?id=2", json, r#"{"inner":{"v":"a"}}"#),
        req(t, "POST", "/legacy?inner.v=q", json, r#"{"id":3}"#),
      ]),
    ),
    (
      "transcoder_passthrough",
      vec![
        req(t, "GET", "/nothing", "", ""),
        req(t, "GET", "/shelves/1?nope=1", "", ""),
        req(t, "DELETE", "/shelves/1", "", ""),
        req(t, "POST", "/hcmv2.test.Library/GetShelf", "content-type: application/grpc\r\n", ""),
        req(off, "GET", "/shelves/1", "", ""),
      ],
    ),
    (
      "transcoder_chunked",
      each_alone(vec![
        Step::new(chunked(t, "/echo", &["{\"s\":\"a", "bc\",\"i3", "2\":1", "2,\"by\":\"\u{e9}", "\"}"]).as_bytes()),
        Step::new(chunked(t, "/echo", &["{\"s\":\"\\u00", "e9\"}"]).as_bytes()),
        Step::new(chunked(t, "/shelves:batch", &["[{\"id\":1},", "{\"id\":2}", ",{\"id\":3}]"]).as_bytes()),
        Step::new(chunked(t, "/shelves:batch", &["[", "]"]).as_bytes()),
        Step::new(chunked(t, "/shelves:batch", &[r#"{"id":1}"#]).as_bytes()),
        Step::new(chunked(t, "/shelves:batch", &["[{\"id\":\"x\"}]"]).as_bytes()),
        Step::new(chunked(t, "/chat", &["[{\"id\":1}", ",{\"theme\":\"t\"}]"]).as_bytes()),
      ]),
    ),
    (
      "transcoder_responses",
      vec![
        req(t, "GET", "/shelves/1/books", &answer("repeat-3"), ""),
        req(t, "GET", "/shelves/1/books", &answer("empty"), ""),
        req(t, "GET", "/shelves/1/books", &answer("split"), ""),
        req(t, "GET", "/shelves/1", &answer("split"), ""),
        req(t, "GET", "/shelves/1", &answer("repeat-2"), ""),
        req(t, "GET", "/shelves/1", &answer("empty"), ""),
        req(t, "GET", "/shelves/1", &answer("no-status"), ""),
        req(t, "GET", "/shelves/1", &answer(&format!("raw-{}", hex(&frame(b"\x08\x01\x12")))), ""),
        req(t, "GET", "/shelves/1", &answer(&format!("raw-{}", hex(&frame(b"\x20\x09")))), ""),
        req(t, "GET", "/shelves/1", &answer("raw-0100000000"), ""),
        req(t, "GET", "/shelves/1", &answer("raw-000000"), ""),
        req(t, "GET", "/shelves/1", &answer("http-503"), ""),
      ],
    ),
    (
      "transcoder_status",
      vec![
        req(t, "GET", "/shelves/1", &answer("trailers-only-5"), ""),
        req(t, "GET", "/shelves/1", &answer("status-7"), ""),
        req(t, "GET", "/shelves/1", &answer("echo-status-3"), ""),
        req(t, "GET", "/shelves/1", &answer("details"), ""),
        req(t, "GET", "/shelves/1", &answer("trailers-only-99"), ""),
        req(t, "GET", "/shelves/1", &answer("trailers-only-x"), ""),
        req(t, "GET", "/shelves/1/books", &answer("trailers-only-14"), ""),
        req(t, "GET", "/shelves/1/books", &answer("status-13"), ""),
        req(t, "GET", "/shelves/1/books", &answer("echo-status-13"), ""),
      ],
    ),
    (
      "transcoder_http_body",
      vec![
        req(t, "POST", "/upload/n1?body.content_type=x", "content-type: text/plain\r\n", "raw ~ text"),
        req(t, "POST", "/upload/n1", "", ""),
        req(t, "POST", "/raw?content_type=y", "content-type: image/png\r\n", "\x01\x02"),
        req(t, "POST", "/upload-stream/s1", "content-type: a/b\r\n", "abc"),
        req(t, "GET", "/download/1", &answer(&format!("raw-{}", hex(&frame(b"\x0a\x03a/b\x12\x02hi")))), ""),
        req(t, "GET", "/download/1", &answer(&format!("repeat-2\r\nx-unused: {}", 1)), ""),
        req(t, "GET", "/wrapped/1", &answer(&format!("raw-{}", hex(&frame(b"\x0a\x08\x0a\x01c\x12\x03xyz\x12\x01n")))), ""),
        req(t, "GET", "/wrapped/1", &answer("raw-0000000003ffffff"), ""),
      ],
    ),
    (
      "transcoder_options",
      each_alone(vec![
        req(opts, "GET", "/shelves/12?api_key=k", "", ""),
        req(opts, "GET", "/shelves/12?genre=fiction", "", ""),
        req(opts, "GET", "/shelves/12?genre=Fiction-x", "", ""),
        req(opts, "GET", "/shelves/12?nope=1", "", ""),
        req(opts, "GET", "/nothing", "", ""),
        req(opts, "POST", "/hcmv2.test.Library/Unmapped", json, r#"{"id":4}"#),
        req(opts, "POST", "/shelves/5:other", "", ""),
        req(opts, "GET", "/files/a%2Fb+c?path=z", "", ""),
        req(opts, "GET", "/echo?s=a+b", "", ""),
        req(opts, "PATCH", "/shelves/3/books/4", "", r#"{"id":5}"#),
        req(opts, "PATCH", "/shelves/3/books/4", "", r#"{"id":4}"#),
        req(opts, "GET", "/shelves/1/books", &answer("repeat-2"), ""),
        req(opts, "GET", "/shelves/1", &answer("trailers-only-5"), ""),
        req(opts, "POST", "/shelves", json, &format!(r#"{{"theme":"{}"}}"#, "x".repeat(80))),
        req(opts, "GET", "/shelves/1", &answer("repeat-12"), ""),
      ]),
    ),
    (
      "transcoder_sse",
      vec![
        req(sse, "GET", "/shelves/1/books?extra=1", &answer("repeat-2"), ""),
        req(sse, "GET", "/shelves/1/books", &answer("empty"), ""),
        req(sse, "POST", "/upload/n?a=1&a=2", "", "data"),
        req(sse, "POST", "/upload/n?b.c=3", "", "data"),
        req(sse, "GET", "/shelves/1", &answer("trailers-only-5"), ""),
      ],
    ),
    (
      "transcoder_h2",
      // One request a step: the streams of a step finish in any order.
      [
        h2("GET", "/shelves/7?theme=h2", ""),
        h2("POST", "/echo", everything),
        h2("GET", "/shelves/1/books", "").header("x-answer", "repeat-2"),
        h2("GET", "/shelves/1", "").header("x-answer", "status-5"),
        h2("POST", "/echo", r#"{"i32":"x"}"#),
        H2Request {
          trailers: vec![("x-tr".to_string(), "1".to_string())],
          ..h2("POST", "/shelves:batch", r#"[{"id":1}]"#)
        },
        H2Request {
          trailers: vec![("x-tr".to_string(), "1".to_string())],
          ..h2("POST", "/upload/t", "body")
        },
      ]
      .into_iter()
      .map(|r| Step::h2(vec![r]))
      .collect(),
    ),
  ]
}

fn grpc_web_cases() -> Vec<Case> {
  use base64::Engine as _;
  let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
  let frame = |flags: u8, data: &[u8]| {
    let mut f = vec![flags];
    f.extend_from_slice(&(data.len() as u32).to_be_bytes());
    f.extend_from_slice(data);
    f
  };
  let web = |path: &str, content_type: &str, accept: &str, body: Vec<u8>| H2Request {
    method: "POST".to_string(),
    authority: "grpc-web.example.com".to_string(),
    body,
    ..H2Request::get(path)
      .header("content-type", content_type)
      .header("accept", accept)
  };
  let h1 = |path: &str, headers: &str, body: &[u8]| {
    let mut s = format!(
      "POST {path} HTTP/1.1\r\nHost: grpc-web.example.com\r\n{headers}content-length: {}\r\n\r\n",
      body.len()
    )
    .into_bytes();
    s.extend_from_slice(body);
    Step::new(&s)
  };
  let text = "content-type: application/grpc-web-text\r\n";
  let binary = "content-type: application/grpc-web\r\n";
  let hello = frame(0, b"hello");
  let mut two = frame(0, b"ok");
  two.extend(frame(1, b""));
  let mut bad_flags = frame(0, b"ok");
  bad_flags.extend(frame(2, b"x"));
  let encoded = b64(&hello);
  vec![
    (
      "grpc_web_h2",
      [
        web("/h2/grpc", "application/grpc-web", "", hello.clone()),
        web(
          "/h2/grpc",
          "application/grpc-web+proto",
          "application/grpc-web-text",
          two.clone(),
        ),
        web(
          "/h2/grpc",
          "application/grpc-web-text",
          "application/grpc-web-text+proto",
          encoded.clone().into_bytes(),
        ),
        web(
          "/h2/grpc",
          "application/grpc-web",
          "application/grpc-web-text",
          bad_flags,
        ),
        web(
          "/h2/grpc-trailers-only",
          "application/grpc-web",
          "",
          Vec::new(),
        ),
        web("/h2/big", "application/grpc-web", "", Vec::new()),
        web(
          "/h2/grpc",
          "application/grpc-web; charset=utf-8",
          "",
          hello.clone(),
        ),
      ]
      .into_iter()
      .map(|r| Step::h2(vec![r]))
      .collect(),
    ),
    (
      "grpc_web_h1",
      vec![
        h1(
          "/h2/grpc",
          &format!("{text}accept: application/grpc-web-text\r\n"),
          b64(&two).as_bytes(),
        ),
        h1("/h2/grpc", binary, &hello),
        // The base64 text is cut short of a quantum.
        Step::new(
          format!(
            "POST /h2/grpc HTTP/1.1\r\nHost: grpc-web.example.com\r\n{text}transfer-encoding: \
             chunked\r\n\r\n3\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            &encoded[.. 3],
            encoded.len() - 3,
            &encoded[3 ..]
          )
          .as_bytes(),
        ),
      ],
    ),
    (
      "grpc_web_other_responses",
      vec![
        h1("/echo", text, b64(b"hi %\n~").as_bytes()),
        h1("/degraded", binary, b""),
        h1(
          "/two-chunks",
          &format!("{binary}accept: application/grpc-web-text\r\n"),
          b"",
        ),
        h1("/no-content", binary, b""),
        h1("/direct", binary, b""),
        h1("/fault", binary, b""),
        h1("/fault/grpc", binary, b""),
        h1("/echo", "content-type: text/plain\r\n", b"plain"),
        h1("/echo", text, b"QUJ"),
      ],
    ),
    (
      "grpc_web_bad_base64",
      [&b"QUJ"[..], b"QR==", b"QQ==QUJD", b"QUJD QUJ", b""]
        .into_iter()
        .map(|body| {
          let r = web("/echo", "application/grpc-web-text", "", body.to_vec());
          Step::h2(vec![r])
        })
        .collect(),
    ),
  ]
}

fn grpc_stats_cases() -> Vec<Case> {
  let frame = |flags: u8, data: &[u8]| {
    let mut f = vec![flags];
    f.extend_from_slice(&(data.len() as u32).to_be_bytes());
    f.extend_from_slice(data);
    f
  };
  let frames = |messages: &[(u8, &[u8])]| -> Vec<u8> {
    messages
      .iter()
      .flat_map(|(flags, data)| frame(*flags, data))
      .collect()
  };
  let post = |path: &str, headers: &[(&str, &str)], body: Vec<u8>| {
    let mut r = H2Request {
      method: "POST".to_string(),
      authority: "grpc-stats.example.com".to_string(),
      body,
      ..H2Request::get(path)
    };
    for (name, value) in headers {
      r = r.header(name, value);
    }
    Step::h2(vec![r])
  };
  let grpc = |path: &str, body: Vec<u8>| post(path, &[("content-type", "application/grpc")], body);
  let h1 = |path: &str, headers: &str, body: &[u8]| {
    let mut s = format!(
      "POST {path} HTTP/1.1\r\nHost: grpc-stats.example.com\r\n{headers}content-length: {}\r\n\r\n",
      body.len()
    )
    .into_bytes();
    s.extend_from_slice(body);
    Step::new(&s)
  };
  let unary = [
    ("connect-protocol-version", "1"),
    ("content-type", "application/json"),
  ];
  let streaming = [("content-type", "application/connect+proto")];
  let long = vec![b'x'; 20000];
  let two = frames(&[(0, b"hello"), (1, b"")]);
  vec![
    (
      "grpc_stats_h2",
      vec![
        grpc("/all.h2/grpc", two.clone()),
        grpc("/all.h2/grpc", frames(&[(0, &long), (0, b"z"), (0, b"")])),
        grpc("/all.h2/grpc", Vec::new()),
        grpc("/all.h2/grpc-trailers-only", frame(0, b"a")),
        post(
          "/all.h2/grpc?query=1",
          &[("content-type", "application/grpc+proto")],
          frame(0, b"a"),
        ),
        // A frame that the body ends in the middle of still counts.
        grpc("/all.h2/grpc", vec![0, 0, 0, 0, 9, b'x']),
      ],
    ),
    (
      "grpc_stats_h1",
      vec![
        h1("/all.h1/grpc", "content-type: application/grpc\r\n", &two),
        h1(
          "/all.h1/grpc-trailers-only",
          "content-type: application/grpc\r\n",
          &frame(0, b"a"),
        ),
        // The frames come in pieces that end inside them.
        Step::new(
          b"POST /all.h1/grpc HTTP/1.1\r\nHost: grpc-stats.example.com\r\n\
            content-type: application/grpc\r\ntransfer-encoding: chunked\r\n\r\n\
            3\r\n\x00\x00\x00\r\n4\r\n\x00\x02hi\r\n2\r\n\x00\x00\r\n3\r\n\x00\x00\x00\r\n0\r\n\r\n",
        ),
      ],
    ),
    (
      "grpc_stats_responses_that_are_not_grpc",
      vec![
        grpc("/all.other/echo", frame(0, b"a")),
        grpc("/all.other/204", frame(0, b"a")),
        grpc("/all.other/trailers", frame(0, b"a")),
        grpc("/all.other/reset", frame(0, b"a")),
      ],
    ),
    (
      "grpc_stats_connect_unary",
      vec![
        post("/all.unary/echo", &unary, b"{}".to_vec()),
        post("/all.unary/echo", &unary, Vec::new()),
        post("/all.unary/204", &unary, b"{}".to_vec()),
        post("/all.unary/trailers", &unary, b"{}".to_vec()),
        post("/all.unary/grpc", &unary, frame(0, b"a")),
      ],
    ),
    (
      "grpc_stats_connect_streaming",
      vec![
        post(
          "/all.streaming/echo",
          &streaming,
          frames(&[(0, b"a"), (1, b"b"), (2, b"{}")]),
        ),
        post(
          "/all.streaming/echo",
          &streaming,
          frames(&[(0, b"a"), (2, br#"{"error":{"code":"internal","message":"no"}}"#)]),
        ),
        post(
          "/all.streaming/echo",
          &streaming,
          frames(&[(2, br#"{"metadata":{"a":["b"]}}"#), (0, b"late")]),
        ),
        post("/all.streaming/echo", &streaming, frames(&[(0, b"a")])),
        post("/all.streaming/echo", &streaming, frames(&[(2, b"{")])),
        post("/all.streaming/echo", &streaming, frames(&[(3, b"[]")])),
        post("/all.streaming/echo", &streaming, frames(&[(2, b"")])),
        post("/all.streaming/echo", &streaming, vec![2, 0, 0, 0, 9, b'{']),
        post("/all.streaming/204", &streaming, frames(&[(0, b"a")])),
        post("/all.streaming/grpc", &streaming, frames(&[(0, b"a"), (2, b"{}")])),
      ],
    ),
    (
      "grpc_stats_listed_methods",
      vec![
        grpc("/list.S/grpc", two.clone()),
        grpc("/list.S/echo", frame(0, b"a")),
        grpc("/list.S/grpc-trailers-only", frame(0, b"a")),
        grpc("/none.S/grpc", two.clone()),
        grpc("/none.S/grpc-trailers-only", Vec::new()),
      ],
    ),
    (
      "grpc_stats_requests_without_stats",
      vec![
        grpc("/all.none/", frame(0, b"a")),
        grpc("/all.none/grpc/more", frame(0, b"a")),
        post("/all.none/grpc", &[("content-type", "text/plain")], frame(0, b"a")),
        post("/all.none/grpc", &[("content-type", "application/grpc-web")], frame(0, b"a")),
        grpc("/direct.S/grpc", frame(0, b"a")),
        grpc("/missing.S/grpc", frame(0, b"a")),
      ],
    ),
    (
      "grpc_stats_after_grpc_web",
      vec![
        post(
          "/web.S/grpc",
          &[("content-type", "application/grpc-web")],
          two.clone(),
        ),
        post(
          "/web.S/grpc-trailers-only",
          &[("content-type", "application/grpc-web+proto")],
          Vec::new(),
        ),
        post("/web.S/echo", &[("content-type", "application/grpc-web")], frame(0, b"a")),
      ],
    ),
  ]
}

fn global_ratelimit_runtime_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let get = |path: &str| req(path, "Host: rls.example.com\r\n");
  vec![
    (
      Additions {
        runtime: "{ratelimit.http_filter_enforcing: 0}",
        ..Additions::default()
      },
      vec![("global_ratelimit_runtime_unenforced", vec![get("/gr/over")])],
    ),
    (
      Additions {
        runtime: "{ratelimit.http_filter_enabled: 0}",
        ..Additions::default()
      },
      vec![("global_ratelimit_runtime_disabled", vec![get("/gr/over")])],
    ),
  ]
}

fn local_ratelimit_cases() -> Vec<Case> {
  let get = |path: &str, extra: &str| req(path, &format!("Host: ratelimit.example.com\r\n{extra}"));
  let all = |path: &str| req(path, "Host: ratelimit-all.example.com\r\n");
  let route = |path: &str, extra: &str| {
    req(
      path,
      &format!("Host: ratelimit-route.example.com\r\n{extra}"),
    )
  };
  let connection = |path: &str| req(path, "Host: ratelimit-connection.example.com\r\n");
  vec![
    // Each connection has a bucket of its own: the second case's is full.
    (
      "local_ratelimit_per_connection",
      vec![connection("/a"), connection("/b"), connection("/c")],
    ),
    (
      "local_ratelimit_per_connection_again",
      vec![connection("/d"), connection("/e"), connection("/f")],
    ),
    (
      "local_ratelimit_filter_level",
      vec![
        get("/rl/filter", ""),
        get("/rl/filter", ""),
        get("/rl/filter/again", ""),
      ],
    ),
    (
      "local_ratelimit_route_level",
      vec![
        get("/rl/route", "x-in: a\r\n"),
        get("/rl/route", "x-in: b\r\n"),
      ],
    ),
    (
      "local_ratelimit_not_enforced_grpc_and_disabled",
      vec![
        get("/rl/not_enforced", ""),
        get(
          "/rl/grpc",
          "content-type: application/grpc\r\nte: trailers\r\n",
        ),
        get("/rl/grpc", ""),
        get("/rl/disabled", ""),
        get("/", ""),
      ],
    ),
    (
      "local_ratelimit_all_levels",
      vec![all("/a"), all("/b"), all("/c")],
    ),
    (
      "local_ratelimit_descriptors",
      vec![
        get("/rl/descriptors", "x-user: a\r\n"),
        get("/rl/descriptors", "x-user: a\r\n"),
        get("/rl/descriptors", "x-user: b\r\n"),
        get("/rl/descriptors", "x-user: b\r\n"),
        get("/rl/descriptors", "x-user: c\r\n"),
        get("/rl/descriptors", "x-user: b\r\n"),
        get("/rl/descriptors", ""),
      ],
    ),
    (
      "local_ratelimit_descriptor_actions",
      vec![
        get("/rl/actions?q=a%20b", "x-all: 1\r\n"),
        get("/rl/actions?q=a%20b", "x-all: 1\r\n"),
        get("/rl/actions?q=other", "x-all: 1\r\n"),
        get("/rl/actions?q=a%20b", ""),
      ],
    ),
    (
      "local_ratelimit_shadow_mode",
      vec![
        get("/rl/shadow", "x-user: a\r\n"),
        get("/rl/shadow", "x-user: a\r\n"),
        get("/rl/shadow", "x-user: b\r\n"),
      ],
    ),
    (
      "local_ratelimit_stream_done_and_negative_hits",
      vec![
        get("/rl/stream_done", "x-user: a\r\nx-cost: 3\r\n"),
        get("/rl/stream_done", "x-user: a\r\nx-cost: 1\r\n"),
        get("/rl/stream_done", "x-user: a\r\nx-cost: 9\r\n"),
        get("/rl/stream_done", "x-user: a\r\nx-cost: 1\r\n"),
        get("/rl/stream_done", "x-refund: a\r\n"),
        get("/rl/stream_done", "x-user: a\r\n"),
      ],
    ),
    (
      "local_ratelimit_x_ratelimit_option_of_a_rate_limit",
      vec![
        route("/rlr/option", "x-user: a\r\nx-tier: gold\r\n"),
        route("/rlr/option", "x-user: a\r\nx-tier: gold\r\n"),
        route("/rlr/option", "x-user: b\r\nx-tier: gold\r\n"),
        route("/rlr/option", "x-user: b\r\nx-tier: gold\r\n"),
      ],
    ),
  ]
}

fn header_mutation_cases() -> Vec<Case> {
  let host = "Host: mutations.example.com\r\n";
  let h2 = |r: H2Request| {
    vec![Step::h2(vec![H2Request {
      authority: "mutations.example.com".to_string(),
      ..r
    }])]
  };
  vec![
    (
      "header_mutation_request_and_query",
      vec![req(
        "/hm/route?drop=1&b=%41&over=1&dup=1&a&route=x",
        &format!(
          "{host}x-gone: 1\r\nx-strip-a: 1\r\nx-strip-b: 2\r\nx-once: client\r\nx-q: v/w&x\r\n"
        ),
      )],
    ),
    (
      "header_mutation_in_typed_structs",
      vec![
        req("/a", "Host: typed-struct.example.com\r\n"),
        req("/direct", "Host: typed-struct.example.com\r\n"),
      ],
    ),
    (
      "header_mutation_levels",
      vec![
        req("/other", host),
        req("/hm/route", host),
        req("/hm/weighted", host),
      ],
    ),
    (
      "header_mutation_http1_request_trailers",
      vec![Step::new(
        format!(
          "POST /hm/route HTTP/1.1\r\n{host}x-q: 1\r\ntransfer-encoding: \
           chunked\r\n\r\n3\r\nhel\r\n0\r\nx-t-gone: 1\r\nx-t: 2\r\n\r\n"
        )
        .as_bytes(),
      )],
    ),
    (
      "header_mutation_trailers",
      h2(H2Request {
        method: "POST".to_string(),
        body: b"hi".to_vec(),
        trailers: vec![
          ("x-t-gone".to_string(), "1".to_string()),
          ("x-t".to_string(), "2".to_string()),
        ],
        ..H2Request::get("/hm/h2/trailers").header("x-q", "q")
      }),
    ),
    (
      "header_mutation_local_replies",
      vec![req("/hm/missing", host), req("/hm/direct", host)],
    ),
  ]
}

fn callout_cases() -> Vec<Case> {
  let callout = |spec: &str| req("/", &format!("Host: example.com\r\nx-callout: {spec}\r\n"));
  vec![
    (
      "callout_continues_the_request",
      vec![callout("backend /"), get("/")],
    ),
    (
      "callout_responses",
      vec![
        callout("backend /no-content"),
        callout("backend /repeated"),
        callout("backend /chunked"),
        callout("backend /until-close"),
        callout("backend /continue"),
        callout("backend /close"),
      ],
    ),
    (
      "callout_posts_a_body",
      vec![req(
        "/",
        "Host: example.com\r\nx-callout: backend /echo 5000\r\nx-callout-body: hello\r\n",
      )],
    ),
    (
      "callout_failures",
      vec![
        callout("backend /reset"),
        callout("backend /garbage"),
        callout("backend /truncated"),
        callout("dead /"),
        callout("backend /slow 300"),
        callout("backend /slow-body 300"),
      ],
    ),
    (
      "callout_to_http2",
      vec![
        callout("h2 /"),
        callout("h2 /trailers"),
        callout("h2 /204"),
        callout("h2 /reset"),
        callout("h2 /refuse"),
        req(
          "/",
          "Host: example.com\r\nx-callout: h2 /echo 5000\r\nx-callout-body: hello\r\n",
        ),
      ],
    ),
    (
      "callouts_that_cannot_be_sent",
      vec![
        callout("missing /"),
        callout("empty /"),
        callout("backend -"),
      ],
    ),
    (
      "callout_from_the_callout_hook",
      vec![req(
        "/",
        "Host: example.com\r\nx-callout: backend /\r\nx-callout-again: 1\r\n",
      )],
    ),
  ]
}

fn stream_cases() -> Vec<Case> {
  let stream = |extra: &str| req("/", &format!("Host: example.com\r\nx-stream: {extra}\r\n"));
  vec![
    (
      "stream_continues_the_request",
      vec![stream("backend /"), get("/")],
    ),
    (
      "stream_responses",
      vec![
        stream("backend /no-content"),
        stream("backend /repeated"),
        stream("backend /chunked"),
        stream("backend /until-close"),
        stream("backend /continue"),
        stream("backend /close"),
      ],
    ),
    (
      "stream_posts_a_body",
      vec![stream("backend /echo 5000\r\nx-stream-body: hello")],
    ),
    (
      // Envoy sends what comes before the connection is ready in one piece, so the stream needs a
      // new connection, which `fresh` always makes it.
      "stream_sends_more_and_trailers",
      vec![stream(
        "fresh /echo 5000\r\nx-stream-body: hello\r\nx-stream-open: 1",
      )],
    ),
    (
      "stream_failures",
      vec![
        stream("backend /reset"),
        stream("backend /garbage"),
        stream("backend /truncated"),
        stream("dead /"),
        stream("backend /slow 300"),
        stream("backend /slow-body 300"),
      ],
    ),
    (
      "streams_that_cannot_start",
      vec![stream("missing /"), stream("empty /"), stream("backend -")],
    ),
    (
      "stream_reset_by_the_filter",
      vec![
        // Envoy writes the request at once on an idle pooled connection, which then reaches
        // the backend despite the reset.
        stream("dead /\r\nx-stream-reset: start"),
        stream("backend /\r\nx-stream-reset: headers"),
      ],
    ),
  ]
}

fn cookie_cases() -> Vec<Case> {
  let with = |cookies: &str| vec![req("/cookie", &format!("Host: example.com\r\n{cookies}"))];
  vec![
    ("cookie_match", with("Cookie: a=1; session=abc\r\n")),
    ("cookie_match_quoted", with("Cookie: session=\"abc\"\r\n")),
    (
      "cookie_match_across_headers",
      with("Cookie: x=1\r\nCookie: session=abc; opt-out=0\r\n"),
    ),
    (
      "cookie_first_value_wins",
      with("Cookie: session=no; session=abc\r\n"),
    ),
    (
      "cookie_inverted_match_fails",
      with("Cookie: session=abc; opt-out=1\r\n"),
    ),
    (
      "cookie_without_equals_is_skipped",
      with("Cookie: session; junk;session=abc\r\n"),
    ),
    ("cookie_missing", with("")),
  ]
}

/// Routes of `perfilter.example.com` configure the recorder, disable it, or enable the
/// recorder named `second`, which is disabled by default.
fn per_route_cases() -> Vec<Case> {
  let at = |path: &str| vec![req(path, "Host: perfilter.example.com\r\n")];
  vec![
    ("per_route_config_from_the_virtual_host", at("/")),
    ("per_route_config_from_the_route", at("/route")),
    (
      "per_route_config_from_the_weighted_cluster",
      at("/weighted"),
    ),
    ("per_route_config_of_a_direct_response", at("/direct")),
    (
      "optional_per_route_config_of_unknown_type_is_skipped",
      at("/optional"),
    ),
    ("filter_disabled_on_a_route", at("/disabled")),
    (
      "filter_disabled_by_default_enabled_on_a_route",
      at("/second"),
    ),
    (
      "filter_disabled_by_default_enabled_by_its_config",
      at("/second-config"),
    ),
    (
      "keep_alive_across_routes_with_different_filters",
      vec![
        req("/second", "Host: perfilter.example.com\r\n"),
        req("/disabled", "Host: perfilter.example.com\r\n"),
        req("/", "Host: perfilter.example.com\r\n"),
      ],
    ),
  ]
}

/// A request to upgrade `path` to `upgrade`, with `extra` headers, then `then` in the same write.
fn upgrade(path: &str, upgrade: &str, extra: &str, then: &str) -> Step {
  Step::new(
    format!(
      "GET {path} HTTP/1.1\r\nHost: upgrade.example.com\r\nConnection: keep-alive, \
       Upgrade\r\nUpgrade: {upgrade}\r\n{extra}\r\n{then}"
    )
    .as_bytes(),
  )
  .wait(Duration::from_millis(100))
}

fn websocket(path: &str, then: &str) -> Step {
  upgrade(
    path,
    "websocket",
    &format!("Sec-WebSocket-Key: {CLIENT_WEBSOCKET_KEY}\r\n"),
    then,
  )
}

/// Bytes on an upgraded connection, read back as the extra bytes at the end.
fn raw(bytes: &str) -> Step {
  Step::new(bytes.as_bytes())
    .responses(0)
    .wait(Duration::from_millis(100))
}

/// A `CONNECT` to port 443 of `host`, then `then` in the same write.
fn connect(host: &str, then: &str) -> Step {
  Step::new(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n{then}").as_bytes())
    .wait(Duration::from_millis(100))
}

/// `CONNECT` cases for a connection manager with `upgrade_configs` for it.
fn connect_cases() -> Vec<Case> {
  vec![
    (
      "connect_echo",
      vec![connect("tunnel.connect.example.com", "early"), raw("ping")],
    ),
    (
      "connect_rejected",
      vec![connect("reject.connect.example.com", "early")],
    ),
    (
      "connect_accepted_with_202",
      vec![connect("accepted.connect.example.com", ""), raw("x")],
    ),
    (
      "connect_chunked_response",
      vec![connect("chunked.connect.example.com", ""), raw("x")],
    ),
    (
      "connect_upstream_closes",
      vec![connect("close.connect.example.com", "")],
    ),
    (
      "connect_without_a_connect_route",
      vec![connect("elsewhere.example.com", "")],
    ),
    (
      "connect_upstream_down",
      vec![Step::new(
        b"CONNECT down.connect-dead.example.com:443 HTTP/1.1\r\n\r\n",
      )],
    ),
  ]
}

fn upgrade_cases() -> Vec<Case> {
  vec![
    (
      "connect_without_an_upgrade_config",
      vec![connect("tunnel.connect.example.com", "early")],
    ),
    (
      "connect_enabled_by_its_route",
      vec![
        Step::new(b"CONNECT echo.connect-any.example.com:443 HTTP/1.1\r\nX-Route: 1\r\n\r\nearly")
          .wait(Duration::from_millis(100)),
        raw("ping"),
      ],
    ),
    (
      "connect_matches_no_prefix_route",
      vec![connect("echo.connect-any.example.com", "early")],
    ),
    (
      "connect_without_a_port",
      vec![Step::new(
        b"CONNECT tunnel.connect.example.com HTTP/1.1\r\nHost: tunnel.connect.example.com\r\n\r\n",
      )],
    ),
    (
      "connect_with_a_body",
      vec![Step::new(
        b"CONNECT echo.connect-any.example.com:443 HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi",
      )],
    ),
    (
      "connect_with_chunked_encoding",
      vec![Step::new(
        b"CONNECT echo.connect-any.example.com:443 HTTP/1.1\r\nTransfer-Encoding: \
          chunked\r\n\r\n0\r\n\r\n",
      )],
    ),
    (
      "tunnel_echo",
      vec![connect("echo.tunnel.example.com", "early"), raw("ping")],
    ),
    (
      "tunnel_upstream_closes",
      vec![connect("echo.tunnel.example.com", ""), raw("close")],
    ),
    (
      "tunnel_proxy_protocol_v1",
      vec![connect("echo.tunnel-v1.example.com", ""), raw("ping")],
    ),
    (
      "tunnel_proxy_protocol_v2",
      vec![connect("echo.tunnel-v2.example.com", "early"), raw("ping")],
    ),
    (
      "tunnel_upstream_down",
      vec![connect("down.tunnel-dead.example.com", "")],
    ),
    (
      "tunnel_post_ends_by_half_closing",
      vec![
        Step::new(
          b"POST / HTTP/1.1\r\nHost: tunnel-post.example.com\r\nContent-Length: 5\r\n\r\nhello",
        ),
        Step::new(b"GET /after HTTP/1.1\r\nHost: h\r\n\r\n"),
      ],
    ),
    (
      "tunnel_post_answered_before_its_body",
      vec![
        Step::new(
          b"POST / HTTP/1.1\r\nHost: tunnel-post.example.com\r\nContent-Length: 10\r\n\r\nhello",
        )
        .responses(0)
        .wait(Duration::from_millis(100)),
        Step::new(b"world"),
      ],
    ),
    (
      "tunnel_post_without_a_body",
      vec![Step::new(
        b"POST / HTTP/1.1\r\nHost: tunnel-post.example.com\r\nContent-Length: 0\r\n\r\n",
      )],
    ),
    (
      "websocket_echo",
      vec![websocket("/ws", ""), raw("ping"), raw("pong")],
    ),
    (
      "websocket_bytes_with_the_request_wait_for_the_switch",
      vec![
        websocket("/ws", "early GET / HTTP/1.1\r\n\r\n"),
        raw("ping"),
      ],
    ),
    (
      "websocket_without_a_key_gets_one",
      vec![upgrade("/ws", "websocket", "", ""), raw("ping")],
    ),
    (
      "websocket_generated_key_with_a_wrong_accept",
      vec![upgrade("/ws/bad-accept", "websocket", "", "")],
    ),
    (
      "websocket_client_key_with_a_wrong_accept",
      vec![websocket("/ws/bad-accept", "")],
    ),
    (
      "websocket_refused_by_the_upstream",
      vec![websocket("/ws/reject", "early")],
    ),
    (
      "websocket_426_with_upgrade_headers",
      vec![websocket("/ws/426", "early"), raw("more")],
    ),
    (
      "websocket_answered_with_200",
      vec![websocket("/ws/ok", "early")],
    ),
    (
      "websocket_upstream_closes_after_the_switch",
      vec![websocket("/ws/close", "")],
    ),
    (
      "websocket_disabled_on_the_route",
      vec![websocket("/ws/disabled", "early")],
    ),
    (
      "upgrade_without_a_config",
      vec![upgrade("/ws", "unknown", "", "early")],
    ),
    (
      "upgrade_disabled_by_the_connection_manager",
      vec![upgrade("/ws", "Off-Proto", "", "")],
    ),
    (
      "upgrade_enabled_by_the_route",
      vec![upgrade("/ws/custom", "custom", "", ""), raw("ping")],
    ),
    (
      "generic_upgrade_echo",
      vec![upgrade("/ws", "foo", "", "early"), raw("ping")],
    ),
    (
      "generic_upgrade_answered_with_200",
      vec![upgrade("/ws/ok", "foo", "", "early"), raw("more")],
    ),
    (
      "generic_upgrade_with_a_content_length",
      vec![upgrade("/ws", "foo", "Content-Length: 3\r\n", "abcdef")],
    ),
    (
      "upgrade_without_a_route",
      vec![Step::new(
        b"GET /ws HTTP/1.1\r\nHost: noroute.example.com\r\nConnection: Upgrade\r\nUpgrade: \
          websocket\r\n\r\n",
      )],
    ),
    (
      "upgrade_to_a_direct_response",
      vec![websocket("/ws/direct", "early")],
    ),
    (
      "websocket_route_timeout",
      vec![websocket("/ws/timeout", "")],
    ),
    (
      "generic_upgrade_never_answered",
      vec![upgrade("/ws/never", "foo", "", "")],
    ),
    (
      "websocket_retried_after_503",
      vec![
        Step::new(
          format!(
            "GET /r/policy/fail-first HTTP/1.1\r\nHost: retries.example.com\r\nConnection: \
             Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: \
             {CLIENT_WEBSOCKET_KEY}\r\n\r\nearly"
          )
          .as_bytes(),
        )
        .wait(Duration::from_millis(100)),
        raw("ping"),
      ],
    ),
    (
      "h2c_upgrade_is_ignored",
      vec![
        req(
          "/echo",
          "Host: upgrade.example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: \
           h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n",
        ),
        get("/"),
      ],
    ),
  ]
}

fn buffer_limit_cases() -> Vec<Case> {
  let ms = Duration::from_millis;
  let buffered = |limit: u32| {
    Step::new(
      format!(
        "POST /echo HTTP/1.1\r\nHost: example.com\r\nx-body: buffer\r\nx-buffer-limit: \
         {limit}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
      )
      .as_bytes(),
    )
    .responses(0)
    .wait(ms(200))
  };
  let watermarked = |limit: u32| {
    Step::new(
      format!(
        "POST /echo HTTP/1.1\r\nHost: example.com\r\nx-body: watermark\r\nx-buffer-limit: \
         {limit}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
      )
      .as_bytes(),
    )
    .responses(0)
    .wait(ms(200))
  };
  vec![
    (
      "module_reads_the_connection_buffer_limit",
      vec![req("/", "Host: example.com\r\nx-buffer-limit: 0\r\n")],
    ),
    (
      "route_raises_the_buffer_limit",
      vec![req(
        "/raised-buffer",
        "Host: example.com\r\nx-buffer-limit: 0\r\n",
      )],
    ),
    (
      "route_does_not_lower_the_buffer_limit",
      vec![req(
        "/lowered-buffer",
        "Host: example.com\r\nx-buffer-limit: 0\r\n",
      )],
    ),
    (
      "buffered_request_body_over_the_limit_is_a_413",
      vec![buffered(8), Step::new(b"6\r\n world\r\n")],
    ),
    (
      "buffered_request_body_a_module_grows_past_the_limit_is_a_413",
      vec![
        buffered(11),
        Step::new(b"6\r\n world\r\n").responses(0).wait(ms(200)),
        Step::new(b"0\r\n\r\n"),
      ],
    ),
    (
      "buffered_request_body_at_the_limit_goes_upstream",
      vec![
        buffered(13),
        Step::new(b"6\r\n world\r\n").responses(0).wait(ms(200)),
        Step::new(b"0\r\n\r\n"),
      ],
    ),
    (
      "watermarked_request_body_over_the_limit_pauses_reading_until_it_ends",
      vec![watermarked(8), Step::new(b"6\r\n world\r\n0\r\n\r\n")],
    ),
    (
      "watermarked_request_body_at_the_limit_reads_on",
      vec![watermarked(11), Step::new(b"6\r\n world\r\n0\r\n\r\n")],
    ),
    (
      "buffered_response_body_over_the_limit_is_a_500",
      vec![req(
        "/two-chunks",
        "Host: example.com\r\nx-body: hold\r\nx-buffer-limit: 2\r\n",
      )],
    ),
    (
      "response_body_over_the_limit_after_its_headers_resets",
      vec![req(
        "/two-chunks",
        "Host: example.com\r\nx-body: resp\r\nx-buffer-limit: 2\r\n",
      )],
    ),
    (
      "held_response_body_a_module_grows_past_the_limit_is_a_500",
      vec![req(
        "/two-chunks",
        "Host: example.com\r\nx-body: hold\r\nx-buffer-limit: 6\r\n",
      )],
    ),
    (
      "held_response_body_at_the_limit_goes_through",
      vec![req(
        "/two-chunks",
        "Host: example.com\r\nx-body: hold\r\nx-buffer-limit: 7\r\n",
      )],
    ),
    (
      "whole_response_body_over_the_limit_goes_through",
      vec![req(
        "/",
        "Host: example.com\r\nx-body: hold\r\nx-buffer-limit: 1\r\n",
      )],
    ),
  ]
}

/// HTTP/2 with prior knowledge, which both HCMs pick with `codec_type: AUTO`.
fn http2_cases() -> Vec<Case> {
  let get = H2Request::get;
  let post = |path: &str, body: &str| H2Request {
    method: "POST".to_string(),
    body: body.as_bytes().to_vec(),
    ..H2Request::get(path)
  };
  let h2 = |requests: Vec<H2Request>| vec![Step::h2(requests)];
  vec![
    (
      "h2_get",
      h2(vec![get("/path?q=1")
        .header("user-agent", "compat")
        .header("accept", "*/*")]),
    ),
    (
      "h2_concurrent_streams",
      h2(vec![get("/a"), get("/b"), post("/echo", "hi")]),
    ),
    (
      "h2_streams_one_after_another",
      vec![Step::h2(vec![get("/1")]), Step::h2(vec![get("/2")])],
    ),
    ("h2_post_echo", h2(vec![post("/echo", "hello")])),
    (
      "h2_post_with_trailers",
      h2(vec![H2Request {
        trailers: vec![("x-t".to_string(), "1".to_string())],
        ..post("/echo", "hello")
      }]),
    ),
    (
      "h2_cookies_are_joined",
      h2(vec![get("/")
        .header("cookie", "a=1")
        .header("cookie", "b=2")]),
    ),
    ("h2_local_reply", h2(vec![get("/").header("x-deny", "1")])),
    (
      "h2_no_route",
      h2(vec![H2Request {
        authority: "nowhere.example.org".to_string(),
        ..get("/")
      }]),
    ),
    (
      "h2_head",
      h2(vec![H2Request {
        method: "HEAD".to_string(),
        ..get("/")
      }]),
    ),
    ("h2_no_content", h2(vec![get("/no-content")])),
    ("h2_chunked_response", h2(vec![get("/chunked")])),
    ("h2_two_chunks", h2(vec![get("/two-chunks")])),
    ("h2_upstream_reset", h2(vec![get("/reset")])),
    ("h2_upstream_truncated", h2(vec![get("/truncated")])),
    ("h2_upstream_closes", h2(vec![get("/close")])),
    ("h2_until_close", h2(vec![get("/until-close")])),
    ("h2_early_hints", h2(vec![get("/early-hints")])),
    (
      "h2_client_reset",
      vec![Step::h2(vec![H2Request {
        reset: true,
        ..get("/slow")
      }])
      .wait(Duration::from_millis(1200))],
    ),
    (
      "h2_reset_and_another_stream",
      h2(vec![
        H2Request {
          reset: true,
          ..get("/slow")
        },
        get("/fast"),
      ]),
    ),
    (
      "h2_body_longer_than_its_content_length",
      h2(vec![post("/echo", "hello").header("content-length", "3")]),
    ),
    (
      "h2_body_shorter_than_its_content_length",
      h2(vec![post("/echo", "hi").header("content-length", "5")]),
    ),
    (
      "h2_hop_by_hop_te",
      h2(vec![get("/").header("te", "trailers")]),
    ),
    (
      "h2_expect_continue",
      h2(vec![H2Request {
        headers: vec![("expect".to_string(), "100-continue".to_string())],
        ..post("/echo", "hi")
      }]),
    ),
  ]
}

/// Requests while Envoy is overloaded, with the overload actions and load shed points that the HCM
/// acts on triggered.
fn overload_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let overloaded = |overload, hcm| Additions {
    overload,
    hcm,
    ..Additions::default()
  };
  let h2 = |path: &str| Step::h2(vec![H2Request::get(path)]);
  vec![
    (
      overloaded(
        r#"  actions:
  - name: envoy.overload_actions.stop_accepting_requests
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        (
          "overload_stop_accepting_requests",
          vec![get("/1"), get("/2")],
        ),
        (
          "overload_stop_accepting_requests_post",
          vec![Step::new(
            b"POST /echo HTTP/1.1\r\nHost: example.com\r\ncontent-length: 2\r\n\r\nhi",
          )],
        ),
        (
          "overload_stop_accepting_requests_h2",
          vec![h2("/1"), h2("/2")],
        ),
      ],
    ),
    (
      overloaded(
        r#"  actions:
  - name: envoy.overload_actions.stop_accepting_requests
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "append_local_overload: true",
      ),
      vec![("overload_append_local_overload", vec![get("/")])],
    ),
    (
      overloaded(
        r#"  actions:
  - name: envoy.overload_actions.disable_http_keepalive
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        (
          "overload_disable_http_keepalive",
          vec![get("/1"), get("/2")],
        ),
        (
          "overload_disable_http_keepalive_h2",
          vec![h2("/1"), h2("/2")],
        ),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.http_connection_manager_decode_headers
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        ("overload_load_shed_decode_headers", vec![get("/")]),
        ("overload_load_shed_decode_headers_h2", vec![h2("/")]),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.hcm_ondata_creating_codec
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        ("overload_load_shed_codec_creation", vec![get("/")]),
        ("overload_load_shed_codec_creation_h2", vec![h2("/")]),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.http1_server_abort_dispatch
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        ("overload_load_shed_h1_abort_dispatch", vec![get("/")]),
        ("overload_load_shed_h1_abort_dispatch_h2", vec![h2("/")]),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.http2_server_go_away_on_dispatch
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "drain_timeout: 0.1s",
      ),
      vec![
        ("overload_load_shed_go_away", vec![get("/1"), get("/2")]),
        ("overload_load_shed_go_away_h2", vec![h2("/1"), h2("/2")]),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.http2_server_go_away_and_close_on_dispatch
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        ("overload_load_shed_go_away_and_close", vec![get("/")]),
        ("overload_load_shed_go_away_and_close_h2", vec![h2("/")]),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.http2_server_reset_stream_on_begin_headers
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        ("overload_load_shed_reset_on_begin_headers", vec![get("/")]),
        (
          "overload_load_shed_reset_on_begin_headers_h2",
          vec![h2("/1"), h2("/2")],
        ),
      ],
    ),
    (
      overloaded(
        r#"  loadshed_points:
  - name: envoy.load_shed_points.http_downstream_filter_check
    triggers:
    - name: envoy.resource_monitors.injected_resource
      threshold: {value: 0.5}"#,
        "",
      ),
      vec![
        (
          "overload_load_shed_filter_check",
          vec![get("/1"), get("/2")],
        ),
        ("overload_load_shed_filter_check_h2", vec![h2("/")]),
      ],
    ),
  ]
}

/// Requests one after another over an HTTP/2 upstream connection, which the backend tells apart by
/// the stream IDs it reports, on an Envoy of their own so that the connection's first stream is 1.
fn upstream_http2_reuse_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let h1 = |path: &str| req(path, "Host: h2up.example.com\r\n");
  let h2 = |path: &str| {
    Step::h2(vec![H2Request {
      authority: "h2up.example.com".to_string(),
      ..H2Request::get(path)
    }])
  };
  vec![(
    Additions::default(),
    vec![
      (
        "h2up_reuses_its_connection",
        vec![h1("/stream-id"), h1("/stream-id")],
      ),
      (
        "h2up_reuses_its_connection_for_another_client",
        vec![h1("/stream-id")],
      ),
      (
        "h2up_from_h2_reuses_its_connection",
        vec![h2("/stream-id"), h2("/stream-id")],
      ),
    ],
  )]
}

fn upstream_http2_cases() -> Vec<Case> {
  let h1 = |path: &str| req(path, "Host: h2up.example.com\r\n");
  let h1_post = |path: &str, extra: &str, body: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: h2up.example.com\r\n{extra}\r\n{body}").as_bytes(),
    )
  };
  let get = |path: &str| H2Request {
    authority: "h2up.example.com".to_string(),
    ..H2Request::get(path)
  };
  let h2 = |requests: Vec<H2Request>| vec![Step::h2(requests)];
  vec![
    ("h2up_get", vec![h1("/path?q=1")]),
    (
      "h2up_post_echo",
      vec![h1_post("/echo", "Content-Length: 5\r\n", "hello")],
    ),
    (
      "h2up_post_chunked_with_trailers",
      vec![h1_post(
        "/echo",
        "Transfer-Encoding: chunked\r\n",
        "5\r\nhello\r\n0\r\nx-t: 1\r\n\r\n",
      )],
    ),
    ("h2up_trailers", vec![h1("/trailers")]),
    (
      "h2up_head",
      vec![Step::new(
        b"HEAD / HTTP/1.1\r\nHost: h2up.example.com\r\n\r\n",
      )],
    ),
    ("h2up_no_content", vec![h1("/204")]),
    (
      "h2up_no_content_with_a_length",
      vec![h1("/204-with-a-length")],
    ),
    ("h2up_repeated_headers", vec![h1("/repeated")]),
    ("h2up_a_hundred_headers", vec![h1("/headers/99")]),
    ("h2up_too_many_headers", vec![h1("/headers/100")]),
    (
      "h2up_header_bytes_at_the_limit",
      vec![h1("/header-bytes/61414")],
    ),
    (
      "h2up_header_bytes_past_the_limit",
      vec![h1("/header-bytes/61415")],
    ),
    ("h2up_a_hundred_trailers", vec![h1("/trailers/100")]),
    ("h2up_too_many_trailers", vec![h1("/trailers/101")]),
    ("h2up_early_hints", vec![h1("/103")]),
    ("h2up_big", vec![h1("/big")]),
    ("h2up_reset", vec![h1("/reset")]),
    ("h2up_refused", vec![h1("/refuse")]),
    ("h2up_refused_retried", vec![h1("/retry/refuse")]),
    ("h2up_reset_after_headers", vec![h1("/reset-after-headers")]),
    ("h2up_close_after_headers", vec![h1("/close")]),
    ("h2up_keep_alive", vec![h1("/1"), h1("/2")]),
    (
      "h2up_websocket_goes_over_http1",
      vec![Step::new(
        b"GET /ws HTTP/1.1\r\nHost: h2up.example.com\r\nConnection: Upgrade\r\nUpgrade: \
          websocket\r\n\r\n",
      )],
    ),
    ("h2up_from_h2", h2(vec![get("/a"), get("/trailers")])),
    (
      "h2up_from_h2_post",
      h2(vec![H2Request {
        method: "POST".to_string(),
        body: b"hello".to_vec(),
        trailers: vec![("x-t".to_string(), "1".to_string())],
        ..get("/echo")
      }]),
    ),
    ("h2up_from_h2_reset", h2(vec![get("/reset")])),
    ("h2up_from_h2_early_hints", h2(vec![get("/103")])),
    // Streams that come while the first's connection is made wait for it, as in Envoy's pool,
    // and go upstream on it in their order.
    (
      "h2up_from_h2_burst",
      h2((1 ..= 6).map(|i| get(&format!("/{i}"))).collect()),
    ),
    (
      "h2up_from_h2_burst_of_posts",
      h2(
        (1 ..= 4)
          .map(|i| H2Request {
            method: "POST".to_string(),
            body: format!("body {i}").into_bytes(),
            trailers: vec![("x-t".to_string(), i.to_string())],
            ..get("/echo")
          })
          .collect(),
      ),
    ),
    (
      "h2up_from_h2_burst_with_a_reset",
      h2(vec![
        H2Request {
          reset: true,
          ..get("/1")
        },
        get("/2"),
        get("/3"),
      ]),
    ),
    // And fail with it.
    (
      "h2up_from_h2_burst_to_a_dead_host",
      h2((1 ..= 3).map(|i| get(&format!("/dead/{i}"))).collect()),
    ),
  ]
}

/// Chunked bodies whose lines are not as they should be, each in a request and in the response of
/// an upstream.
fn chunk_cases() -> Vec<(&'static str, Vec<Step>)> {
  let long_extension = format!("5;{}\r\nhello\r\n0\r\n\r\n", "a".repeat(70_000));
  let bodies: [(&str, &str, &[u8]); 22] = [
    (
      "request_trailer_without_a_colon",
      "upstream_trailer_without_a_colon",
      b"5\r\nhello\r\n0\r\nbad\r\n\r\n",
    ),
    (
      "request_trailer_with_a_space_in_its_name",
      "upstream_trailer_with_a_space_in_its_name",
      b"5\r\nhello\r\n0\r\nx y: 1\r\n\r\n",
    ),
    (
      "request_last_chunk_extension_with_a_line_feed",
      "upstream_last_chunk_extension_with_a_line_feed",
      b"5\r\nhello\r\n0;x\n\r\n",
    ),
    (
      "request_chunk_size_bad_after_a_chunk",
      "upstream_chunk_size_bad_after_a_chunk",
      b"5\r\nhello\r\nzz\r\n",
    ),
    (
      "request_chunk_extension_with_a_line_feed",
      "upstream_chunk_extension_with_a_line_feed",
      b"5;x\nABCDE\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_ends_with_a_line_feed",
      "upstream_chunk_size_ends_with_a_line_feed",
      b"5\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_without_its_end",
      "upstream_chunk_without_its_end",
      b"5\r\nhello0\r\n\r\n",
    ),
    (
      "request_chunk_with_more_than_its_size",
      "upstream_chunk_with_more_than_its_size",
      b"5\r\nhello!!\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_ends_with_a_line_feed",
      "upstream_chunk_ends_with_a_line_feed",
      b"5\r\nhello\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_empty",
      "upstream_chunk_size_empty",
      b"\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_of_an_extension_alone",
      "upstream_chunk_size_of_an_extension_alone",
      b";x\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_then_words",
      "upstream_chunk_size_then_words",
      b"5 12312\r\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_with_many_zeros",
      "upstream_chunk_size_with_many_zeros",
      b"00000000000000005\r\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_after_a_space",
      "upstream_chunk_size_after_a_space",
      b" 5\r\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_size_too_large",
      "upstream_chunk_size_too_large",
      b"FFFFFFFFFFFFFFFF0\r\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_extension_with_a_carriage_return",
      "upstream_chunk_extension_with_a_carriage_return",
      b"5;a\rX\r\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_extension_quoted",
      "upstream_chunk_extension_quoted",
      b"5\t;x=\"a\\\"b\";y\r\nhello\r\n0\r\n\r\n",
    ),
    (
      "request_chunk_extension_empty",
      "upstream_chunk_extension_empty",
      b"5;\r\nhello\r\n0;\r\n\r\n",
    ),
    (
      "request_chunk_extension_long",
      "upstream_chunk_extension_long",
      long_extension.as_bytes(),
    ),
    (
      "request_last_chunk_ends_with_a_line_feed",
      "upstream_last_chunk_ends_with_a_line_feed",
      b"5\r\nhello\r\n0\n\r\n",
    ),
    (
      "request_chunked_body_ends_with_a_line_feed",
      "upstream_chunked_body_ends_with_a_line_feed",
      b"5\r\nhello\r\n0\r\n\n",
    ),
    (
      "request_chunk_size_in_upper_case",
      "upstream_chunk_size_in_upper_case",
      b"A\r\nhelloworld\r\n00\r\n\r\n",
    ),
  ];
  let mut cases = Vec::new();
  // Trailers at the most bytes that a head may have and a byte past it, and more of them than a
  // head may have headers.
  let trailers_of = |n: usize| {
    let pad = "a".repeat(n - "x-t: \r\n\r\n".len());
    let post = format!(
      "POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: \
       chunked\r\n\r\n5\r\nhello\r\n0\r\nx-t: {pad}\r\n\r\n"
    );
    vec![Step::new(post.as_bytes()), get("/")]
  };
  cases.push(("request_trailers_of_the_most_bytes", trailers_of(60 * 1024)));
  cases.push((
    "request_trailers_of_too_many_bytes",
    trailers_of(60 * 1024 + 1),
  ));
  let many = format!(
    "POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: \
     chunked\r\n\r\n5\r\nhello\r\n0\r\n{}\r\n",
    "x-t: 1\r\n".repeat(120)
  );
  cases.push((
    "request_more_trailers_than_headers_may_be",
    vec![Step::new(many.as_bytes()), get("/")],
  ));
  for (name, path) in [
    ("upstream_head_of_the_most_bytes", "/head-of/81920"),
    ("upstream_head_of_too_many_bytes", "/head-of/81921"),
    ("upstream_head_of_60_kib", "/head-of/61440"),
    ("upstream_head_of_60_kib_and_a_byte", "/head-of/61441"),
    ("upstream_headers_of_the_most", "/headers/100"),
    ("upstream_headers_too_many", "/headers/101"),
    ("upstream_trailers_of_the_most_bytes", "/trailers-of/81920"),
    ("upstream_trailers_of_too_many_bytes", "/trailers-of/81921"),
    ("upstream_trailers_of_60_kib", "/trailers-of/61440"),
    (
      "upstream_trailers_of_60_kib_and_a_byte",
      "/trailers-of/61441",
    ),
    (
      "upstream_more_trailers_than_headers_may_be",
      "/trailers/120",
    ),
  ] {
    cases.push((name, vec![get(path), get("/")]));
  }
  for (request, upstream, body) in bodies {
    let mut post =
      b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    post.extend_from_slice(body);
    cases.push((request, vec![Step::new(&post), get("/")]));
    let hex: String = body.iter().map(|b| format!("{b:02x}")).collect();
    cases.push((upstream, vec![get(&format!("/chunks/{hex}")), get("/")]));
  }
  cases
}

fn cases() -> Vec<(&'static str, Vec<Step>)> {
  let mut cases = routing_cases();
  cases.extend(chunk_cases());
  cases.extend(body_cases());
  cases.extend(buffer_limit_cases());
  cases.extend(upgrade_cases());
  cases.extend(per_route_cases());
  cases.extend(cookie_cases());
  cases.extend(async_cases());
  cases.extend(callout_cases());
  cases.extend(buffer_cases());
  cases.extend(header_mutation_cases());
  cases.extend(cors_cases());
  cases.extend(local_ratelimit_cases());
  cases.extend(global_ratelimit_cases());
  cases.extend(header_to_metadata_cases());
  cases.extend(health_check_cases());
  cases.extend(csrf_cases());
  cases.extend(basic_auth_cases());
  cases.extend(api_key_auth_cases());
  cases.extend(stateful_session_cases());
  cases.extend(jwt_authn_cases());
  cases.extend(grpc_web_cases());
  cases.extend(transcoder_cases());
  cases.extend(grpc_stats_cases());
  cases.extend(ext_proc_cases());
  cases.extend(rbac_cases());
  cases.extend(rbac_matcher_cases());
  cases.extend(fault_cases());
  cases.extend(ext_authz_cases());
  cases.extend(stream_cases());
  cases.extend(request_check_cases());
  cases.extend(timeout_cases());
  cases.extend(grpc_cases());
  cases.extend(http2_cases());
  cases.extend(http2_frame_cases());
  cases.extend(http2_odd_frame_cases());
  cases.extend(upstream_http2_cases());
  cases.extend(runtime_cases("runtime_default"));
  cases.extend(default_feature_cases());
  cases.extend(vec![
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
    (
      "request_two_equal_lengths",
      vec![
        Step::new(
          b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\nContent-Length: \
            2\r\n\r\nab",
        ),
        get("/"),
      ],
    ),
    (
      "request_two_lengths",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\nContent-Length: \
          3\r\n\r\nabc",
      )],
    ),
    (
      "request_bad_length",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: abc\r\n\r\nab",
      )],
    ),
    (
      "connect_with_a_bad_length",
      vec![Step::new(
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: x\r\n\r\n",
      )],
    ),
    (
      "connect_with_a_length",
      vec![Step::new(
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 1\r\n\r\nx",
      )],
    ),
    (
      "request_joined_lengths",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2, 2\r\n\r\nab",
      )],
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
    ("upstream_status_001", vec![get("/status/001"), get("/")]),
    ("upstream_status_99", vec![get("/status/99"), get("/")]),
    (
      "upstream_status_200_alone",
      vec![get("/status-bare/200"), get("/")],
    ),
    (
      "upstream_status_200_with_line_feeds",
      vec![get("/status-lf/200"), get("/")],
    ),
    (
      "upstream_status_001_with_line_feeds",
      vec![get("/status-lf/001"), get("/")],
    ),
    ("upstream_status_600", vec![get("/status/600"), get("/")]),
    (
      "upstream_status_line_after_an_empty_line",
      vec![get("/raw/0d0a485454502f312e3120323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_line_after_an_interim_and_an_empty_line",
      vec![get("/raw/485454502f312e312031303020436f6e74696e75650d0a0d0a0d0a485454502f312e3120323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_line_version_1_2",
      vec![get("/raw/485454502f312e3220323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_line_version_3_0",
      vec![get("/raw/485454502f332e3020323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_line_version_1_10",
      vec![get("/raw/485454502f312e313020323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_line_with_tabs",
      vec![get("/raw/485454502f312e310920323030094f0d4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_line_with_a_vertical_tab",
      vec![get("/raw/485454502f312e31203230300b4f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_with_a_plus_and_a_zero",
      vec![get("/raw/485454502f312e31202b30323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_of_four_digits",
      vec![get("/raw/485454502f312e312032303039204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_past_16_bits",
      vec![get("/raw/485454502f312e31203635373336204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_past_64_bits",
      vec![get("/raw/485454502f312e31203138343436373434303733373039353531383136204f4b0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_under_100_with_a_body",
      vec![get("/raw-close/485454502f312e31203939204f64640d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_status_under_100_with_no_length",
      vec![get("/raw/485454502f312e31203939204f64640d0a636f6e74656e742d6c656e6774683a20300d0a0d0a"), get("/")],
    ),
    (
      "upstream_switch_of_protocols_to_no_upgrade",
      vec![get("/raw/485454502f312e312031303120430d0a0d0a78797a"), get("/")],
    ),
    (
      "upstream_lone_cr_in_a_value",
      vec![get("/raw/485454502f312e3120323030204f4b0d0a783a20610d620d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_lone_cr_in_a_length",
      vec![get("/raw/485454502f312e3120323030204f4b0d0a636f6e74656e742d6c656e6774683a20320d330d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_not_modified_with_lengths_alike",
      vec![get("/raw/485454502f312e3120333034204f4b0d0a636f6e74656e742d6c656e6774683a2031780d0a636f6e74656e742d6c656e6774683a2031790d0a0d0a"), get("/")],
    ),
    (
      "upstream_empty_length_then_one",
      vec![get("/raw/485454502f312e3120323030204f4b0d0a636f6e74656e742d6c656e6774683a0d0a636f6e74656e742d6c656e6774683a20320d0a0d0a6f6b"), get("/")],
    ),
    (
      "upstream_lone_cr_in_a_trailer",
      vec![get("/raw/485454502f312e3120323030204f4b0d0a7472616e736665722d656e636f64696e673a206368756e6b65640d0a0d0a320d0a6f6b0d0a300d0a783a20610d620d0a0d0a"), get("/")],
    ),
    ("upstream_status_999", vec![get("/status/999"), get("/")]),
    ("upstream_status_0", vec![get("/status/0"), get("/")]),
    ("upstream_status_2xx", vec![get("/status/2xx"), get("/")]),
    ("upstream_bad_length", vec![get("/bad-length"), get("/")]),
    ("upstream_two_lengths", vec![get("/two-lengths"), get("/")]),
    (
      "upstream_equal_lengths",
      vec![get("/equal-lengths"), get("/")],
    ),
    (
      "upstream_equal_lengths_to_head",
      vec![head("/equal-lengths"), get("/")],
    ),
    (
      "upstream_equal_lengths_of_304",
      vec![get("/equal-lengths-304"), get("/")],
    ),
    (
      "upstream_length_and_chunked",
      vec![get("/length-and-chunked"), get("/")],
    ),
    ("upstream_coded", vec![get("/coded"), get("/")]),
    (
      "upstream_bad_length_to_head",
      vec![head("/bad-length"), get("/")],
    ),
    (
      "upstream_two_lengths_to_head",
      vec![head("/two-lengths"), get("/")],
    ),
    (
      "upstream_length_and_chunked_to_head",
      vec![head("/length-and-chunked"), get("/")],
    ),
    ("upstream_coded_to_head", vec![head("/coded"), get("/")]),
    (
      "upstream_bad_length_of_304",
      vec![get("/bad-length-304"), get("/")],
    ),
    (
      "upstream_two_lengths_of_304",
      vec![get("/two-lengths-304"), get("/")],
    ),
    (
      "upstream_length_and_chunked_of_304",
      vec![get("/length-and-chunked-304"), get("/")],
    ),
    ("upstream_coded_304", vec![get("/coded-304"), get("/")]),
    ("upstream_connection_close", vec![get("/close"), get("/")]),
    ("upstream_until_close", vec![get("/until-close"), get("/")]),
    ("upstream_extra_bytes", vec![get("/extra"), get("/")]),
    (
      "unsupported_transfer_encoding",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n",
      )],
    ),
  ]);
  cases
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
  let groups = [
    vec![(Additions::default(), cases())],
    connection_setting_cases(),
    local_reply_cases(),
    ip_detection_cases(),
    runtime_setting_cases(),
    global_ratelimit_runtime_cases(),
    mtls_cases(),
    rds_cases(),
    scoped_cases(),
    extended_connect_cases(),
    proxy_protocol_cases(),
    drain_cases(),
    upstream_http2_reuse_cases(),
    overload_cases(),
    tracing_cases(),
    span_cases(),
    keepalive_cases(),
    flood_cases(),
    outbound_flood_cases(),
    premature_reset_cases(),
    http2_header_cases(),
    http2_block_cases(),
    periodic_log_cases(),
    unfinished_headers_timer_cases(),
    http2_encoder_cases(),
    http2_table_size_cases(),
    http2_reset_rate_cases(),
    http2_stream_limit_cases(),
    http2_header_field_cases(),
    flush_timeout_cases(),
    many_routes_cases(),
    many_policies_cases(),
    many_rules_cases(),
    compressor_cases(),
    decompressor_cases(),
    set_metadata_cases(),
    grpc_http1_bridge_cases(),
    adaptive_concurrency_cases(),
    composite_cases(),
    aws_request_signing_cases(),
    admission_control_cases(),
    ip_tagging_cases(),
    custom_response_cases(),
    cel_cases(),
    module_formatter_cases(),
    module_matcher_cases(),
    rate_limit_quota_cases(),
    cel_string_cases(),
    cel_string_function_cases(),
    cel_format_cases(),
    formatter_cases(),
    ext_proc_attribute_cases(),
    ext_proc_observability_cases(),
    callout_retry_cases(),
    bandwidth_limit_cases(),
    fault_rate_limit_cases(),
    cel_matcher_cases(),
    match_upstream_cases(),
    auto_config_cases(),
    retry_priority_cases(),
    alternate_protocols_cache_cases(),
    credential_injector_cases(),
    oauth2_cases(),
    geoip_cases(),
    grpc_access_log_cases(),
    open_telemetry_access_log_cases(),
    lua_cases(),
    module_secret_cases(),
  ]
  .into_iter()
  .flatten()
  .collect::<Vec<_>>();
  // `COMPAT_CASE` runs the comma-separated cases, or with a trailing `*`, the cases a name
  // prefixes.
  let only = std::env::var("COMPAT_CASE").ok();
  let selected = |name: &str| {
    only.as_deref().is_none_or(|o| {
      o.split(',').any(|o| match o.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == o,
      })
    })
  };
  // Runs of a group's cases each go to an Envoy and a backend of their own, so that they can run
  // at once. Cases in a run share their Envoy, as v1 and v2 of each case do.
  let chunk = env_number("COMPAT_CHUNK", 4).max(1);
  let mut units = std::collections::VecDeque::new();
  for (additions, cases) in groups {
    let mut cases = cases
      .into_iter()
      .filter(|(name, _)| selected(name))
      .peekable();
    while cases.peek().is_some() {
      let i = units.len();
      units.push_back((i, additions, cases.by_ref().take(chunk).collect::<Vec<_>>()));
    }
  }
  let parallelism = std::thread::available_parallelism().map_or(1, |n| n.get());
  // The cases wait far more than they compute, so there are more runs at once than cores.
  let jobs = env_number("COMPAT_JOBS", (parallelism * 2).clamp(1, 96)).clamp(1, units.len().max(1));
  let units = std::sync::Mutex::new(units);
  let done = std::sync::Mutex::new(Vec::new());
  std::thread::scope(|s| {
    for _ in 0 .. jobs {
      s.spawn(|| {
        let backend = Backend::start();
        loop {
          // The groups with settings of their own, whose cases are slower, go first.
          let next = units.lock().unwrap().pop_back();
          let Some((i, additions, cases)) = next else {
            break;
          };
          let (failures, logs) = run_unit(&envoy_bin, &modules, &backend, additions, &cases);
          let differing = cases
            .into_iter()
            .filter(|(name, _)| failures.iter().any(|(failed, _)| failed == name))
            .collect::<Vec<_>>();
          done
            .lock()
            .unwrap()
            .push((i, additions, differing, failures, logs));
        }
      });
    }
  });
  let mut done = done.into_inner().unwrap();
  done.sort_by_key(|(i, ..)| *i);
  // Many Envoys ran at once, which changes how the bytes of a body are split up and what is
  // first of two things that race. A case that differed is run again once the others are done:
  // it fails if it differs then too, and is named if it does not, for whoever sees it often.
  let (mut failures, mut logs, mut unsteady) = (Vec::new(), Vec::new(), Vec::new());
  let backend = Backend::start();
  for (_, additions, differing, first, _) in done {
    if differing.is_empty() {
      continue;
    }
    let (again, log) = run_unit(&envoy_bin, &modules, &backend, additions, &differing);
    for (name, first_report) in first {
      match again.iter().find(|(failed, _)| *failed == name) {
        Some((_, report)) => failures.push(report.clone()),
        None => {
          if std::env::var_os("COMPAT_SHOW_UNSTEADY").is_some() {
            eprintln!("{first_report}");
          }
          unsteady.push(name)
        },
      }
    }
    logs.extend(log);
  }
  if !unsteady.is_empty() {
    eprintln!(
      "{} case(s) differed while the others ran, and not on their own: {}",
      unsteady.len(),
      unsteady.join(", ")
    );
  }
  assert!(
    failures.is_empty(),
    "{} case(s) differ:\n{}\n\nenvoy log:\n{}",
    failures.len(),
    failures.join("\n"),
    logs.join("\n")
  );
}

fn env_number(name: &str, default: usize) -> usize {
  std::env::var(name)
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(default)
}

/// The IDs a tracer makes up differ from one request to the next: each is named by when it first
/// shows, in the upstream requests and then in the access logs.
fn mask_trace_ids(v: &mut Observation) {
  let mut ids: Vec<String> = Vec::new();
  let mut note = |id: &str| {
    if id.len() >= 16 && id.bytes().all(|b| b.is_ascii_hexdigit()) && !ids.iter().any(|i| i == id) {
      ids.push(id.to_string());
    }
  };
  for request in &v.upstream {
    for line in request.split("\r\n") {
      for name in ["x-b3-traceid: ", "x-b3-spanid: ", "x-b3-parentspanid: "] {
        if let Some(id) = line.strip_prefix(name) {
          note(id);
        }
      }
    }
  }
  for line in &v.access_log {
    for word in line.split(' ') {
      for name in ["tid=", "sid="] {
        if let Some(id) = word.strip_prefix(name) {
          note(id);
        }
      }
    }
  }
  for (n, id) in ids.iter().enumerate() {
    let masked = format!("<id {}>", n + 1);
    let texts = v.upstream.iter_mut().chain(&mut v.access_log);
    for text in texts.chain(&mut v.trace) {
      *text = text.replace(id, &masked);
    }
  }
}

/// Runs `cases` on an Envoy of their own, and returns how they differ and Envoy's complaints if
/// they do.
fn run_unit(
  envoy_bin: &std::path::Path,
  modules: &std::path::Path,
  backend: &Backend,
  additions: Additions<'static>,
  cases: &[Case],
) -> (Vec<(&'static str, String)>, Vec<String>) {
  backend.expect_spans(additions.hcm.contains("envoy.tracers.zipkin"));
  backend.expect_als(
    additions.access_logs.contains("HttpGrpcAccessLogConfig")
      || additions
        .access_logs
        .contains("OpenTelemetryAccessLogConfig"),
  );
  let envoy = Envoy::start_with(envoy_bin, modules, backend, additions);
  let mut failures = Vec::new();
  for (name, steps) in cases {
    let name = *name;
    let mut v1 = observe(&envoy, backend, Hcm::V1, steps);
    let mut v2 = observe(&envoy, backend, Hcm::V2, steps);
    let kind = name.strip_prefix("rds_").unwrap_or(name);
    let kind = kind.strip_prefix("verbose_").unwrap_or(kind);
    if backend.spans_expected() {
      for v in [&mut v1, &mut v2] {
        // A mirror request and the request it mirrors race to the backend, and the IDs are
        // numbered as they are met.
        if kind.starts_with("mirror") {
          v.upstream.sort();
        }
        mask_trace_ids(v);
      }
    }
    if kind.starts_with("compressor") {
      for v in [&mut v1, &mut v2] {
        mask_compressed_sizes(v);
      }
    }
    // Streams that Envoy resets and HCM v2 does not, or the other way around, so the HTTP/2
    // pool's upstream_rq_tx_reset differs: a response that the transcoder fails on, which HCM v2
    // read to its end before the transcoder saw it; an upgrade, which goes over HTTP/1.1 in HCM
    // v2; a processor's stream after an immediate response to a body, which HCM v2 lets end; and
    // one that outlives its request, which HCM v2 ends with the downstream connection.
    if kind.starts_with("transcoder_")
      || kind.starts_with("ext_proc_observability_")
      || ["h2up_websocket_goes_over_http1", "ext_proc_duplex"].contains(&kind)
    {
      for v in [&mut v1, &mut v2] {
        v.router_stats
          .retain(|s| !s.contains(".upstream_rq_tx_reset "));
      }
    }
    // How many pieces the bytes of a body come in depends on when they arrive, which differs
    // from one run of either HCM to the next in these cases: pieces in a row count as one.
    if [
      "h2_websocket_upstream_closes",
      "h2_response_backed_up_on_its_window_pauses_the_upstream",
      "h2up_big",
      "connect_upstream_closes",
    ]
    .contains(&kind)
      || kind.starts_with("compressor_zstd_big")
    {
      for v in [&mut v1, &mut v2] {
        for t in &mut v.trace {
          for piece in ["response_body(eos=false)", "request_body(eos=false)"] {
            let twice = format!("\"{piece}\",\"{piece}\"");
            while t.contains(&twice) {
              *t = t.replace(&twice, &format!("\"{piece}\""));
            }
          }
        }
      }
    }
    // The streams' requests race to the backend, each on a connection of its own.
    if kind == "h2_websocket_streams" || kind.starts_with("ext_proc_observability") {
      v1.upstream.sort();
      v2.upstream.sort();
    }
    if kind == "h2up_websocket_goes_over_http1" {
      // HCM v2 sends upgrades to an HTTP/2 cluster over HTTP/1.1, where the HCM uses HTTP/2.
      for v in [&mut v1, &mut v2] {
        for l in v.access_log.iter_mut().filter(|l| l.starts_with("up ")) {
          *l = l
            .replacen(" HTTP/2 \"", " HTTP/* \"", 1)
            .replacen(" HTTP/1.1 \"", " HTTP/* \"", 1);
        }
        for l in v.access_log.iter_mut() {
          *l = l
            .replace(" up=HTTP/2", " up=HTTP/*")
            .replace(" up=HTTP/1.1", " up=HTTP/*")
            .replace("\"up\":\"HTTP/2\"", "\"up\":\"HTTP/*\"")
            .replace("\"up\":\"HTTP/1.1\"", "\"up\":\"HTTP/*\"");
        }
      }
    }
    if kind == "h2_concurrent_streams" {
      // Streams that go at once race to the backend.
      for v in [&mut v1, &mut v2] {
        v.upstream.sort();
        v.trace.sort();
        v.access_log.sort();
      }
    }
    if kind.starts_with("mirror") {
      // A mirror request and the request it mirrors race to the backend.
      for v in [&mut v1, &mut v2] {
        v.upstream.sort();
      }
    }
    if v1 != v2 {
      failures.push((
        name,
        format!("=== {name}\n--- v1\n{v1:#?}\n--- v2\n{v2:#?}"),
      ));
    } else if std::env::var_os("COMPAT_VERBOSE").is_some() {
      eprintln!("=== {name} (same)\n{v1:#?}");
    }
  }
  if failures.is_empty() {
    return (failures, Vec::new());
  }
  let logs = envoy
    .log()
    .lines()
    .filter(|l| l.contains("[error]") || l.contains("[critical]") || l.contains("[warning]"))
    .map(str::to_string)
    .collect();
  (failures, logs)
}

fn proxy_status_cases(prefix: &'static str) -> Vec<Case> {
  let name = |n: &str| -> &'static str { format!("{prefix}_{n}").leak() };
  vec![
    (name("ok"), vec![get("/")]),
    (
      name("no_route"),
      vec![req("/", "Host: noroute.example.com\r\n")],
    ),
    (name("upstream_down"), vec![get("/dead")]),
    (name("route_timeout"), vec![get("/slow")]),
    (
      name("retried_reset"),
      vec![req("/r/reset-first", "Host: retries.example.com\r\n")],
    ),
    (
      name("missing_host"),
      vec![Step::new(b"GET / HTTP/1.1\r\n\r\n")],
    ),
  ]
}

fn runtime_cases(prefix: &'static str) -> Vec<Case> {
  let runtime = "Host: runtime.example.com\r\n";
  let name = |n: &str| -> &'static str { format!("{prefix}_{n}").leak() };
  vec![
    (name("route_fraction"), vec![req("/fraction", runtime)]),
    (name("weighted_clusters"), vec![req("/weights", runtime)]),
    (name("stray_chunk_data"), vec![get("/stray-chunk")]),
    (name("unnormalized_path"), vec![get("/x/../y")]),
    (name("escaped_slashes"), vec![get("/a%2Fb")]),
  ]
}

/// What reloadable features that are on by default turn on. HCM v2 does not have what they turn
/// off, so they run only with the defaults.
fn default_feature_cases() -> Vec<Case> {
  vec![
    ("runtime_default_fragment", vec![get("/a#frag")]),
    (
      "runtime_default_transport_failure_reason",
      vec![get("/dead")],
    ),
    (
      "runtime_default_query_method",
      vec![Step::new(
        b"QUERY /q HTTP/1.1\r\nHost: example.com\r\ncontent-type: text/plain\r\ncontent-length: \
          0\r\n\r\n",
      )],
    ),
    (
      "runtime_default_upstream_keep_alive",
      vec![get("/keep-alive")],
    ),
  ]
}

/// Cases whose behavior Envoy's runtime changes, run with and without runtime values.
fn runtime_setting_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let with_cookies = |sizes: &[usize]| H2Request {
    headers: sizes
      .iter()
      .enumerate()
      .map(|(i, n)| ("cookie".to_string(), format!("c{i}={}", "v".repeat(*n))))
      .collect(),
    ..H2Request::get("/echo")
  };
  vec![
    (
      Additions {
        runtime: "{envoy.reloadable_features.http2_max_cookies_size_in_kb: 1}",
        ..Additions::default()
      },
      vec![(
        "http2_cookies_up_to_their_limit",
        vec![
          // 1022 bytes joined, then 1024, then 1026 and one cookie of 1027.
          Step::h2(vec![with_cookies(&[506, 507])]),
          Step::h2(vec![with_cookies(&[507, 508])]),
          Step::h2(vec![with_cookies(&[508, 509])]),
          Step::h2(vec![with_cookies(&[1024])]),
          Step::h2(vec![with_cookies(&[300, 300, 300])]),
        ],
      )],
    ),
    (
      Additions {
        runtime: "{compat.route: 100, compat.weights.dead: 0, compat.weights.backend: 1, \
                  envoy.reloadable_features.strict_chunk_parsing: true, \
                  http_connection_manager.normalize_path: 100, \
                  http_connection_manager.path_with_escaped_slashes_action: 2}",
        ..Additions::default()
      },
      runtime_cases("runtime_set"),
    ),
    (
      Additions {
        runtime: "{upstream.use_retry: 0}",
        ..Additions::default()
      },
      vec![(
        "retry_breaker_before_use_retry",
        vec![
          req("/r/budget/fail-first", "Host: retries.example.com\r\n"),
          req("/r/policy/fail-first", "Host: retries.example.com\r\n"),
        ],
      )],
    ),
  ]
}

/// `original_ip_detection_extensions`. The client connects from 127.0.0.1, and only 10.0.0.0/8 is
/// internal.
fn ip_detection_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let host = "Host: example.com\r\n";
  vec![
    (
      Additions {
        hcm: "original_ip_detection_extensions:\n- name: real-ip\n  typed_config:\n    \
              \"@type\": type.googleapis.com/envoy.extensions.http.original_ip_detection.\
              custom_header.v3.CustomHeaderConfig\n    header_name: X-Real-IP\n    \
              allow_extension_to_set_address_as_trusted: true\n- name: xff\n  typed_config:\n    \
              \"@type\": type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.\
              XffConfig\n    xff_trusted_cidrs:\n      cidrs:\n      - {address_prefix: \
              127.0.0.0, prefix_len: 8}\n      - {address_prefix: 192.168.0.0, prefix_len: 16}",
        ..Additions::default()
      },
      vec![
        (
          "ip_detection_internal_from_a_header",
          vec![req(
            "/",
            "Host: example.com\r\nx-real-ip: 10.1.1.1\r\nx-forwarded-for: 8.8.8.8\r\n\
             x-envoy-retry-on: 5xx\r\n",
          )],
        ),
        (
          "ip_detection_external_from_a_header",
          vec![req(
            "/",
            "Host: example.com\r\nx-real-ip: 8.8.8.8\r\nx-envoy-retry-on: 5xx\r\n",
          )],
        ),
        (
          "ip_detection_bad_header_falls_to_xff",
          vec![req(
            "/",
            "Host: example.com\r\nx-real-ip: 10.1.1.1:80\r\nx-forwarded-for: 10.2.2.2, \
             192.168.1.1\r\nx-envoy-retry-on: 5xx\r\n",
          )],
        ),
        (
          "ip_detection_xff_single_untrusted",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: 10.2.2.2\r\nx-envoy-retry-on: 5xx\r\n",
          )],
        ),
        (
          "ip_detection_xff_all_trusted",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: 192.168.1.1, 192.168.1.2\r\n",
          )],
        ),
        (
          "ip_detection_xff_bad_entry",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: nope, 10.2.2.2\r\nx-envoy-retry-on: 5xx\r\n",
          )],
        ),
        ("ip_detection_nothing_detected", vec![req("/", host)]),
      ],
    ),
    (
      Additions {
        hcm: "original_ip_detection_extensions:\n- name: xff\n  typed_config:\n    \"@type\": \
              type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.XffConfig\n    \
              xff_trusted_cidrs: {cidrs: [{address_prefix: 10.0.0.0, prefix_len: 8}]}\n    \
              skip_xff_append: false\n- name: real-ip\n  typed_config:\n    \"@type\": \
              type.googleapis.com/envoy.extensions.http.original_ip_detection.custom_header.v3.\
              CustomHeaderConfig\n    header_name: x-real-ip\n    reject_with_status: {code: 401}",
        ..Additions::default()
      },
      vec![
        (
          "ip_detection_append_then_header",
          vec![req(
            "/",
            "Host: example.com\r\nx-real-ip: 10.1.1.1\r\nx-forwarded-for: 1.1.1.1\r\n\
             x-envoy-retry-on: 5xx\r\n",
          )],
        ),
        ("ip_detection_append_then_reject", vec![req("/", host)]),
        (
          "ip_detection_append_reject_then_accept",
          vec![
            req("/", "Host: example.com\r\nx-real-ip: bad\r\n"),
            req("/", "Host: example.com\r\nx-real-ip: 10.1.1.1\r\n"),
          ],
        ),
        (
          "ip_detection_append_rejected_post",
          vec![
            Step::new(b"POST /echo HTTP/1.1\r\nHost: example.com\r\ncontent-length: 4\r\n\r\nab"),
            Step::new(b"cd"),
          ],
        ),
      ],
    ),
  ]
}

/// An upgrade type with a filter of its own, which names itself in its traces.
const UPGRADE_FILTERS: &str = r#"- upgrade_type: chained
  filters:
  - name: upgrade
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
      dynamic_module_config: {name: RECORDER_MODULE}
      filter_name: upgrade
      filter_config:
        "@type": type.googleapis.com/google.protobuf.StringValue
        value: TRACE_PATH
  - name: envoy.filters.http.router
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
      strict_check_headers: [x-envoy-retry-on, x-envoy-max-retries]"#;

/// Requests behind a PROXY protocol header, whose destination port names the scheme.
fn proxy_protocol_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let behind = |port: u16| {
    Step::new(
      format!(
        "PROXY TCP4 10.1.2.3 192.0.2.1 5555 {port}\r\nGET /info HTTP/1.1\r\nHost: \
         tls.example.com\r\n\r\n"
      )
      .as_bytes(),
    )
  };
  let upstream = || {
    Step::new(
      b"PROXY TCP4 10.1.2.3 192.0.2.1 5555 443\r\nGET /proxied HTTP/1.1\r\nHost: \
        tls.example.com\r\n\r\n",
    )
  };
  let proxied = |hcm| Additions {
    proxy_protocol: true,
    hcm,
    ..Additions::default()
  };
  vec![
    (
      proxied(
        "forward_proto_config: {https_destination_ports: [443, 8443], http_destination_ports: \
         [80]}",
      ),
      vec![
        ("proxy_protocol_https_port", vec![behind(443)]),
        ("proxy_protocol_http_port", vec![behind(80)]),
        ("proxy_protocol_other_port", vec![behind(9000)]),
        (
          "proxy_protocol_trusted_proto",
          vec![Step::new(
            b"PROXY TCP4 10.1.2.3 192.0.2.1 5555 443\r\nGET /info HTTP/1.1\r\nHost: \
              tls.example.com\r\nx-forwarded-proto: http\r\n\r\n",
          )],
        ),
      ],
    ),
    (
      proxied(""),
      vec![
        ("proxy_protocol_without_ports", vec![behind(443)]),
        ("proxy_protocol_upstream", vec![upstream()]),
      ],
    ),
    (
      Additions {
        hcm: "add_proxy_protocol_connection_state: false",
        ..Additions::default()
      },
      vec![(
        "proxy_protocol_upstream_without_state",
        vec![req("/proxied", "Host: tls.example.com\r\n")],
      )],
    ),
    (
      Additions {
        hcm: "path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT",
        ..Additions::default()
      },
      vec![
        (
          "escaped_slashes_redirect",
          vec![
            get("/a%2Fb?q"),
            Step::new(
              b"POST /a%2fb HTTP/1.1\r\nHost: example.com\r\ncontent-type: \
                application/grpc\r\ncontent-length: 0\r\n\r\n",
            ),
          ],
        ),
        (
          "escaped_slashes_redirect_h2",
          vec![Step::h2(vec![
            H2Request::get("/c%2fd"),
            H2Request::get("/e"),
          ])],
        ),
      ],
    ),
  ]
}

/// Requests to an Envoy that fails its health check, which drains the connections of listeners
/// with the default drain type, or that drains its listeners.
fn drain_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let failed = |listener| Additions {
    health_check_failed: true,
    listener,
    ..Additions::default()
  };
  let h2 = |path: &str| Step::h2(vec![H2Request::get(path)]);
  vec![
    (
      failed(""),
      vec![
        ("health_check_failed_closes_the_connection", vec![get("/")]),
        (
          "health_check_failed_ends_keep_alive",
          vec![get("/1"), get("/2")],
        ),
        (
          "health_check_failed_http_1_0_keep_alive",
          vec![Step::new(
            b"GET / HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n",
          )],
        ),
        (
          "health_check_failed_local_reply",
          vec![req("/", "Host: example.com\r\nx-deny: 1\r\n")],
        ),
        (
          "health_check_failed_head",
          vec![Step::new(b"HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n")],
        ),
        (
          "health_check_failed_websocket",
          vec![websocket("/ws", "early"), raw("ping")],
        ),
        ("health_check_failed_h2", vec![h2("/")]),
        ("health_check_failed_h2_streams", vec![h2("/1"), h2("/2")]),
        (
          "health_check_failed_answers_a_health_check",
          vec![req("/hc/ok", "Host: ep.example.com\r\n")],
        ),
        (
          "health_check_failed_answers_a_health_check_that_passes_through",
          vec![req("/hc/pass", "Host: ep.example.com\r\n")],
        ),
        (
          "health_check_failed_marks_other_responses",
          vec![req("/hc/hdr", "Host: ep.example.com\r\n")],
        ),
        (
          "health_check_failed_answers_a_health_check_over_http2",
          vec![Step::h2(vec![H2Request {
            authority: "ep.example.com".to_string(),
            ..H2Request::get("/hc/ok")
          }])],
        ),
      ],
    ),
    (
      // The connections of this listener stay, so each request of a case is answered.
      failed("drain_type: MODIFY_ONLY"),
      std::iter::once((
        "health_check_failed_modify_only_listener",
        vec![get("/1"), get("/2")],
      ))
      .chain(health_check_cases().into_iter().map(|(name, steps)| {
        let name: &'static str = format!("failed_{name}").leak();
        (name, steps)
      }))
      .collect(),
    ),
    (
      Additions {
        drain_listeners: true,
        ..Additions::default()
      },
      vec![
        (
          "drain_listeners_closes_the_connection",
          vec![get("/1"), get("/2")],
        ),
        (
          "drain_listeners_websocket",
          vec![websocket("/ws", "early"), raw("ping")],
        ),
        ("drain_listeners_h2", vec![h2("/1"), h2("/2")]),
      ],
    ),
  ]
}

/// The services of [`many_routes`], each with ten routes.
const SERVICES: usize = 400;

/// The virtual hosts of [`many_routes`] besides the one of the services, each with three domains.
const HOSTS: usize = 1500;

/// A route configuration of thousands of routes in one virtual host, of every kind of match and
/// in an order that makes many of them match the same requests, and of thousands of virtual
/// hosts besides it. A direct response's body, or a header of the request to the backend, names
/// the route. The virtual host has two virtual clusters for the forwarded requests of each
/// service, which the access log names.
fn many_routes() -> String {
  let mut routes = String::new();
  let mut add = |i: usize, matcher: String, forward: bool| {
    let action = match forward {
      true => format!(
        "route: {{cluster: backend}}, request_headers_to_add: [{{header: {{key: x-route, value: \
         r{i}}}}}]"
      ),
      false => format!("direct_response: {{status: 200, body: {{inline_string: r{i}}}}}"),
    };
    routes += &format!("    - {{match: {{{matcher}}}, {action}}}\n");
  };
  for k in 0 .. SERVICES {
    let svc = format!("/svc-{k}");
    let matchers = [
      format!("path: {svc}/item"),
      format!("path_separated_prefix: {svc}/sep"),
      format!("safe_regex: {{regex: \"{svc}/re/[0-9]+\"}}"),
      format!(
        "path_match_policy: {{name: envoy.path.match.uri_template.uri_template_matcher, \
         typed_config: {{\"@type\": \
         type.googleapis.com/envoy.extensions.path.match.uri_template.v3.UriTemplateMatchConfig, \
         path_template: \"{svc}/t/{{id}}\"}}}}"
      ),
      format!("prefix: {svc}/CI/, case_sensitive: false"),
      format!("prefix: {svc}/fwd/"),
      format!("prefix: {svc}/, headers: [{{name: x-tenant, string_match: {{exact: t{k}}}}}]"),
      format!("prefix: {svc}/, query_parameters: [{{name: v, string_match: {{exact: \"1\"}}}}]"),
      format!("prefix: {svc}/"),
      format!("prefix: /, headers: [{{name: x-any, string_match: {{exact: a{k}}}}}]"),
    ];
    for (j, matcher) in matchers.into_iter().enumerate() {
      add(k * 10 + j, matcher, j == 5);
    }
  }
  add(SERVICES * 10, "prefix: /".to_string(), false);
  let mut clusters = String::new();
  for k in 0 .. SERVICES {
    let get = "{name: \":method\", string_match: {exact: GET}}";
    clusters += &format!(
      "    - {{name: vc-re-{k}, headers: [{get}, {{name: \":path\", string_match: {{safe_regex: \
       {{regex: \"/svc-{k}/fwd/[a-z]+\"}}}}}}]}}\n    - {{name: vc-fwd-{k}, headers: [{{name: \
       \":path\", string_match: {{prefix: /svc-{k}/fwd/}}}}]}}\n"
    );
  }
  let mut hosts = String::new();
  for i in 0 .. HOSTS {
    hosts += &format!(
      "  - name: host-{i}\n    domains: [\"h{i}.example.com\", \"*.s{i}.example.com\", \
       \"p{i}.*\"]\n    routes:\n    - {{match: {{prefix: /}}, direct_response: {{status: 200, \
       body: {{inline_string: host-{i}}}}}}}\n"
    );
  }
  format!(
    "route_config:\n  virtual_hosts:\n  - name: many\n    domains: [\"*\"]\n    \
     virtual_clusters:\n{clusters}    routes:\n{routes}{hosts}"
  )
}

/// Requests that tell the routes of [`many_routes`] apart: the first of the routes that match a
/// request answers it, however many routes there are and wherever it is among them.
fn many_routes_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let host = "Host: example.com\r\n";
  let with = |path: &str, headers: &str| req(path, &format!("{host}{headers}"));
  let on = |authority: &str| req("/svc-3/item", &format!("Host: {authority}\r\n"));
  let last = SERVICES - 1;
  vec![(
    Additions {
      routes: many_routes().leak(),
      ..Additions::default()
    },
    vec![
      (
        "many_routes_paths",
        vec![
          get("/svc-0/item"),
          get(&format!("/svc-{last}/item")),
          get("/svc-37/item/more"),
          get("/svc-37/item?v=1"),
          get("/svc-37/Item"),
          get(&format!("/svc-{SERVICES}/item")),
          get("/svc-37"),
          get("/"),
        ],
      ),
      (
        "many_routes_separated_prefixes",
        vec![
          get(&format!("/svc-{last}/sep")),
          get("/svc-1/sep/more"),
          get("/svc-1/sepmore"),
          get("/svc-10/sep"),
          get("/svc-100/sep/"),
        ],
      ),
      (
        "many_routes_regexes_and_templates",
        vec![
          get("/svc-123/re/456"),
          get("/svc-123/re/abc"),
          get("/svc-123/re/"),
          get(&format!("/svc-{last}/re/0")),
          get("/svc-123/t/abc"),
          get("/svc-123/t/a/b"),
          get(&format!("/svc-{last}/t/x")),
          get("/svc-12/t/abc"),
        ],
      ),
      (
        "many_routes_ignoring_case",
        vec![
          get("/svc-5/CI/x"),
          get("/SVC-5/ci/x"),
          get("/Svc-399/Ci/"),
          get("/SVC-5/other"),
          get("/SVC-5/item"),
        ],
      ),
      (
        "many_routes_forwarded",
        vec![
          get("/svc-250/fwd/x"),
          get(&format!("/svc-{last}/fwd/")),
          get("/svc-250/fwd"),
          get("/svc-250/fwd/x1"),
          get(&format!("/svc-{last}/fwd/abc?q=1")),
          Step::new(
            b"POST /svc-0/fwd/x HTTP/1.1\r\nHost: example.com\r\ncontent-length: 0\r\n\r\n",
          ),
        ],
      ),
      (
        "many_routes_headers",
        vec![
          with("/svc-7/other", "x-tenant: t7\r\n"),
          with("/svc-7/other", "x-tenant: t8\r\n"),
          with("/svc-7/other", "x-tenant: t8\r\nx-tenant: t7\r\n"),
          with("/svc-7/other", "x-tenant: t8,t7\r\n"),
          with("/svc-7/item", "x-tenant: t7\r\n"),
          with(&format!("/svc-{last}/x"), &format!("X-Tenant: t{last}\r\n")),
          with("/nothing", "x-any: a300\r\n"),
          with("/nothing", "x-any: zzz\r\nx-any: a12\r\nx-any: a5\r\n"),
          with("/svc-9/x", "x-any: a2\r\n"),
          with("/svc-9/x", "x-any: a20\r\n"),
          with("/nothing", "x-any: A300\r\n"),
        ],
      ),
      (
        "many_routes_query_parameters",
        vec![
          get("/svc-7/other?v=1"),
          get("/svc-7/other?v=2"),
          get("/svc-7/other?a=b&v=1&v=2"),
          get("/svc-7/other?v=2&v=1"),
          get("/svc-7/other?v"),
          get(&format!("/svc-{last}/?v=1&v=2")),
          with("/svc-7/other?v=1", "x-tenant: t7\r\n"),
          get("/search?v=1"),
        ],
      ),
      (
        "many_routes_h2",
        vec![Step::h2(vec![
          H2Request::get(&format!("/svc-{last}/item")),
          H2Request::get("/svc-123/re/456"),
          H2Request::get("/svc-250/fwd/x"),
          H2Request::get("/svc-7/other").header("x-tenant", "t7"),
          H2Request::get("/svc-7/other?v=1"),
          H2Request::get("/nothing").header("x-any", "a300"),
          H2Request::get("/nothing"),
        ])],
      ),
      (
        "many_virtual_hosts",
        vec![
          on("h0.example.com"),
          on(&format!("h{}.example.com", HOSTS - 1)),
          on("H7.Example.com"),
          on("a.s12.example.com"),
          on("a.b.s12.example.com"),
          on("s12.example.com"),
          on("p77.org"),
          on("p77.s12.example.com"),
          on("p7.h7.example.com"),
          on("h5.example.com:8080"),
          on("unknown.example.org"),
        ],
      ),
    ],
  )]
}

/// The policies of [`many_policies`] that each allow a user.
const USERS: usize = 1500;

/// A route whose RBAC rules are thousands of policies, each of a value of its own and in an order
/// that makes several of them match the same requests. The shadow rules are the same policies:
/// they name the first of them that matches in the dynamic metadata, which the access log has.
fn many_policies() -> String {
  let mut policies = String::new();
  let mut add = |name: String, permission: &str, principal: &str| {
    policies += &format!(
      "                {name}: {{permissions: [{permission}], principals: [{principal}]}}\n"
    );
  };
  let header = |name: &str, value: &str| {
    format!("{{header: {{name: \"{name}\", string_match: {{exact: \"{value}\"}}}}}}")
  };
  let any = "{any: true}";
  for i in 0 .. 100 {
    add(
      format!("a-team-{i:04}"),
      any,
      &header("x-team", &format!("team-{i}")),
    );
  }
  for i in 0 .. 1000 {
    // The client certificate's URI SAN, one of its DNS SANs, and names it does not have.
    let name = match i {
      777 => "spiffe://example.com/client".to_string(),
      900 => "alt.example.com".to_string(),
      _ => format!("spiffe://example.com/sa-{i}"),
    };
    add(
      format!("m-cert-{i:04}"),
      &header("x-mode", &format!("cert-{}", i % 2)),
      &format!("{{authenticated: {{principal_name: {{exact: \"{name}\"}}}}}}"),
    );
  }
  for i in 0 .. 300 {
    add(
      format!("p-path-{i:04}"),
      &format!("{{url_path: {{path: {{exact: /users/{i}}}}}}}"),
      &header("x-role", "admin"),
    );
  }
  let get_users = format!(
    "{{and_rules: {{rules: [{}, {{url_path: {{path: {{prefix: /users}}}}}}]}}}}",
    header(":method", "GET")
  );
  for i in 0 .. USERS {
    add(
      format!("u-{i:04}"),
      &get_users,
      &header("x-user", &format!("user-{i}")),
    );
  }
  add("z-post".to_string(), &header(":method", "POST"), any);
  format!(
    "route_config:\n  virtual_hosts:\n  - name: policies\n    domains: [\"*\"]\n    routes:\n    - \
     match: {{prefix: /}}\n      direct_response: {{status: 200, body: {{inline_string: \
     allowed}}}}\n      typed_per_filter_config:\n        rbac:\n          \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute\n          rbac:\n            \
     rules:\n              action: ALLOW\n              policies:\n{policies}            \
     shadow_rules:\n              action: ALLOW\n              policies:\n{policies}"
  )
}

/// Requests that tell the policies of [`many_policies`] apart: the first of the policies that
/// match a request allows it, however many policies there are.
fn many_policies_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let post = |headers: &str| {
    Step::new(
      format!("POST /users HTTP/1.1\r\nHost: example.com\r\ncontent-length: 0\r\n{headers}\r\n")
        .as_bytes(),
    )
  };
  vec![(
    Additions {
      routes: many_policies().leak(),
      mtls: true,
      ..Additions::default()
    },
    vec![
      (
        "many_policies_users",
        vec![
          with("/users", "x-user: user-0\r\n"),
          with("/users", &format!("x-user: user-{}\r\n", USERS - 1)),
          with("/users", &format!("x-user: user-{USERS}\r\n")),
          with("/users", "x-user: user-900\r\nx-user: user-30\r\n"),
          with("/users", "x-user: user-900,user-30\r\n"),
          with("/other", "x-user: user-30\r\n"),
          with("/users", ""),
          post("x-user: user-30\r\n"),
        ],
      ),
      (
        "many_policies_in_their_order",
        vec![
          with("/users", "x-user: user-5\r\nx-team: team-99\r\n"),
          with("/users", "x-user: user-5\r\nx-team: team-100\r\n"),
          with("/users/7", "x-user: user-5\r\nx-role: admin\r\n"),
          with("/users/7?q=1", "x-role: admin\r\n"),
          with("/users/299", "x-role: admin\r\n"),
          with("/users/7/more", "x-role: admin\r\n"),
          with("/users/7", "x-role: user\r\n"),
          post("x-role: admin\r\n"),
        ],
      ),
      (
        "many_policies_of_certificates",
        vec![
          with("/users", "x-mode: cert-1\r\n"),
          with("/users", "x-mode: cert-0\r\n"),
          with("/users", "x-mode: cert-0\r\nx-user: user-1\r\n"),
          with("/users", "x-mode: cert-1\r\nx-team: team-1\r\n"),
          with("/users", "x-mode: none\r\n"),
        ],
      ),
    ],
  )]
}

/// The services of [`many_rules_cases`], each with four rules of the JWT filter.
const RULED: usize = 500;

/// A JWT filter of thousands of rules, in an order that makes several of them match the same
/// requests: the first rule that matches a request says whether it needs a token, which none of
/// the requests has.
fn many_rules_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let mut rules = String::new();
  for k in 0 .. RULED {
    let needs = "requires: {provider_name: p}";
    rules += &format!(
      "    - {{match: {{path: /jwt-{k}/open}}}}\n    - {{match: {{safe_regex: {{regex: \
       \"/jwt-{k}/re/[0-9]+\"}}}}}}\n    - {{match: {{prefix: /jwt-{k}/, headers: [{{name: \
       x-tenant, string_match: {{exact: t{k}}}}}]}}}}\n    - {{match: {{prefix: /jwt-{k}/}}, \
       {needs}}}\n"
    );
  }
  let filters = format!(
    "- name: jwt_many\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication\n    \
     providers:\n      p:\n        issuer: https://issuer.example.com\n        local_jwks: \
     {{inline_string: \
     '{{\"keys\":[{{\"kty\":\"oct\",\"alg\":\"HS256\",\"k\":\"Y29tcGF0LXNlY3JldA\"}}]}}'}}\n    \
     rules:\n{rules}    - {{match: {{prefix: /jwt-}}, requires: {{provider_name: p}}}}"
  );
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let last = RULED - 1;
  vec![(
    Additions {
      filters: filters.leak(),
      ..Additions::default()
    },
    vec![
      (
        "many_rules_of_a_path",
        vec![
          get("/jwt-0/open"),
          get(&format!("/jwt-{last}/open")),
          get(&format!("/jwt-{last}/open?q=1")),
          get(&format!("/jwt-{last}/open/more")),
          get("/jwt-37/re/123"),
          get("/jwt-37/re/abc"),
          get(&format!("/jwt-{RULED}/open")),
          get("/other"),
        ],
      ),
      (
        "many_rules_in_their_order",
        vec![
          with("/jwt-7/x", "x-tenant: t7\r\n"),
          with("/jwt-7/x", "x-tenant: t8\r\n"),
          with("/jwt-7/x", "x-tenant: t8\r\nx-tenant: t7\r\n"),
          with("/jwt-70/x", "x-tenant: t7\r\n"),
          with(
            &format!("/jwt-{last}/re/1/2"),
            &format!("x-tenant: t{last}\r\n"),
          ),
        ],
      ),
    ],
  )]
}

/// The parts of a custom response filter's match tree, as YAML flow mappings.
mod custom_response {
  const TYPES: &str = "type.googleapis.com/envoy.type.matcher.v3";
  const POLICIES: &str = "type.googleapis.com/envoy.extensions.http.custom_response";
  pub const FILTER: &str =
    "type.googleapis.com/envoy.extensions.filters.http.custom_response.v3.CustomResponse";

  fn input(kind: &str, rest: &str) -> String {
    format!("{{name: i, typed_config: {{\"@type\": {TYPES}.{kind}{rest}}}}}")
  }

  /// The response's status code.
  pub fn status() -> String {
    input("HttpResponseStatusCodeMatchInput", "")
  }

  /// The class of the response's status code, `1xx` to `5xx`.
  pub fn class() -> String {
    input("HttpResponseStatusCodeClassMatchInput", "")
  }

  pub fn response_header(name: &str) -> String {
    input(
      "HttpResponseHeaderMatchInput",
      &format!(", header_name: {name}"),
    )
  }

  pub fn request_header(name: &str) -> String {
    input(
      "HttpRequestHeaderMatchInput",
      &format!(", header_name: {name}"),
    )
  }

  /// The first value of the request's query parameter `name`.
  pub fn query(name: &str) -> String {
    input(
      "HttpRequestQueryParamMatchInput",
      &format!(", query_param: {name}"),
    )
  }

  /// Whether the response is a local reply: `true` or `false`.
  pub fn local_reply() -> String {
    input("HttpResponseLocalReplyMatchInput", "")
  }

  /// `local` for a client on a loopback address or the local address's IP.
  pub fn source_type() -> String {
    "{name: i, typed_config: {\"@type\": \
     type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceTypeInput}}"
      .to_string()
  }

  /// A predicate: what `input` reads is `value`.
  pub fn is(input: &str, value: &str) -> String {
    format!("{{single_predicate: {{input: {input}, value_match: {{exact: \"{value}\"}}}}}}")
  }

  pub fn all(predicates: &[String]) -> String {
    format!(
      "{{and_matcher: {{predicate: [{}]}}}}",
      predicates.join(", ")
    )
  }

  /// A local response policy with `fields`.
  pub fn local(fields: &str) -> String {
    format!(
      "{{action: {{name: local, typed_config: {{\"@type\": \
       {POLICIES}.local_response_policy.v3.LocalResponsePolicy, {fields}}}}}}}"
    )
  }

  /// A redirect policy with `fields`.
  pub fn redirect(fields: &str) -> String {
    format!(
      "{{action: {{name: redirect, typed_config: {{\"@type\": \
       {POLICIES}.redirect_policy.v3.RedirectPolicy, {fields}}}}}}}"
    )
  }

  /// A matcher of the predicates and what each leads to, in their order.
  pub fn matcher(list: &[(String, String)]) -> String {
    let matchers: Vec<String> = list
      .iter()
      .map(|(predicate, on_match)| format!("{{predicate: {predicate}, on_match: {on_match}}}"))
      .collect();
    format!("{{matcher_list: {{matchers: [{}]}}}}", matchers.join(", "))
  }

  /// The filter with `matcher`, as an item of `http_filters`.
  pub fn filter(matcher: &str) -> String {
    format!(
      "- name: envoy.filters.http.custom_response\n  typed_config:\n    \"@type\": {FILTER}\n    \
       custom_response_matcher: {matcher}\n"
    )
  }

  /// A level's configuration with `matcher`, as a `typed_per_filter_config`.
  pub fn per_route(matcher: &str) -> String {
    format!(
      "{{envoy.filters.http.custom_response: {{\"@type\": {FILTER}, custom_response_matcher: \
       {matcher}}}}}"
    )
  }
}

/// The custom response filter: which responses its match tree picks, of the upstream's and of
/// the local replies, and what the local response policy makes of them.
fn custom_response_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  use custom_response::{
    all,
    class,
    is,
    local,
    local_reply,
    matcher,
    per_route,
    query,
    redirect,
    request_header,
    response_header,
    source_type,
    status,
  };
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  // A response of the backend with `headers`.
  let z =
    |path: &str, request: &str, headers: &str| with(path, &format!("{request}x-z: {headers}\r\n"));
  let filter_matcher = matcher(&[
    (
      all(&[
        is(&request_header("x-local"), "yes"),
        is(&local_reply(), "true"),
      ]),
      local("body: {inline_string: \"a local reply\\n\"}, status_code: 200"),
    ),
    (
      all(&[
        is(&request_header("x-local"), "yes"),
        is(&local_reply(), "false"),
      ]),
      local("body: {inline_string: \"the upstream's\\n\"}"),
    ),
    (
      is(&query("q"), "a b"),
      local("body: {inline_string: \"queried\\n\"}"),
    ),
    (
      all(&[
        is(&request_header("x-source"), "yes"),
        is(&source_type(), "local"),
      ]),
      local("body: {inline_string: \"from here\\n\"}"),
    ),
    (
      is(&status(), "503"),
      local("body: {inline_string: \"custom 503\\n\"}"),
    ),
    (
      all(&[is(&class(), "4xx"), is(&request_header("x-custom"), "yes")]),
      local(
        "body: {inline_string: policy body}, body_format: {json_format: {code: \
         \"%RESPONSE_CODE%\", details: \"%RESPONSE_CODE_DETAILS%\", body: \"%LOCAL_REPLY_BODY%\", \
         up: \"%RESP(x-up)%\", flags: \"%RESPONSE_FLAGS%\", path: \"%REQ(:path)%\"}}, \
         status_code: 499, response_code_details: custom_details, response_headers_to_add: \
         [{header: {key: content-type, value: application/json}}, {header: {key: x-code, value: \
         \"%RESPONSE_CODE%\"}}, {header: {key: x-details, value: \"%RESPONSE_CODE_DETAILS%\"}}, \
         {header: {key: x-req, value: \"%REQ(x-custom)%\"}}, {header: {key: x-resp, value: \
         \"%RESP(x-up)%\"}}, {header: {key: x-vh, value: over}, append_action: \
         OVERWRITE_IF_EXISTS_OR_ADD}]",
      ),
    ),
    (
      is(&response_header("x-up"), "teapot"),
      local(
        "body_format: {text_format_source: {inline_string: \"[%LOCAL_REPLY_BODY%] %RESPONSE_CODE% \
         %REQ(:path)% %RESP(x-up)%\\n\"}}, preserve_response_code_details: true",
      ),
    ),
    (is(&class(), "3xx"), local("status_code: 299")),
    (
      is(&response_header("x-up"), "a,b"),
      local("body: {inline_string: \"joined\\n\"}, status_code: 200"),
    ),
  ]);
  let levels = |code: &str, text: &str| {
    per_route(&matcher(&[(
      is(&status(), code),
      local(&format!("body: {{inline_string: \"{text}\\n\"}}")),
    )]))
  };
  let routes = format!(
    "route_config:\n  validate_clusters: false\n  virtual_hosts:\n  - name: levels\n    domains: \
     [\"levels.example.com\"]\n    typed_per_filter_config: {}\n    routes:\n    - match: \
     {{prefix: /, headers: [{{name: x-r, string_match: {{exact: route}}}}]}}\n      route: \
     {{cluster: backend}}\n      typed_per_filter_config: {}\n    - match: {{prefix: /}}\n      \
     route: {{cluster: backend}}\n  - name: strict\n    domains: [\"strict.example.com\"]\n    \
     routes:\n    - match: {{path: /only}}\n      route: {{cluster: backend}}\n  - name: all\n    \
     domains: [\"*\"]\n    response_headers_to_add: [{{header: {{key: x-vh, value: all}}}}]\n    \
     routes:\n    - match: {{prefix: /direct/503}}\n      direct_response: {{status: 503, body: \
     {{inline_string: direct body}}}}\n    - match: {{prefix: /direct/teapot}}\n      \
     direct_response: {{status: 418, body: {{inline_string: direct teapot}}}}\n      \
     response_headers_to_add: [{{header: {{key: x-up, value: teapot}}}}]\n    - match: {{prefix: \
     /nowhere}}\n      route: {{cluster: missing}}\n    - match: {{prefix: /dead}}\n      route: \
     {{cluster: dead}}\n    - match: {{prefix: /}}\n      route: {{cluster: backend}}\n",
    // The virtual host answers a 404 and a 503 of its own, and the route a 503.
    per_route(&matcher(&[
      (
        is(&status(), "404"),
        local("body: {inline_string: \"virtual host 404\\n\"}"),
      ),
      (
        is(&status(), "503"),
        local("body: {inline_string: \"virtual host 503\\n\"}"),
      ),
    ])),
    levels("503", "route 503"),
  );
  let local_cases: Vec<Case> = vec![
    (
      "custom_response_of_a_local_reply_or_a_query",
      vec![
        with("/direct/503", "x-local: yes\r\n"),
        with("/nowhere", "x-local: yes\r\n"),
        with("/z/s200/20", "x-local: yes\r\n"),
        with("/z/s503/20", "x-local: yes\r\n"),
        with("/z/s200/20?q=a%20b", ""),
        with("/z/s200/20?q=a+b", ""),
        with("/z/s200/20?x=1&q=a%20b&q=c", ""),
        with("/z/s200/20?q=c&q=a%20b", ""),
        with("/z/s200/20", "x-source: yes\r\n"),
        with(
          "/z/s200/20",
          "x-source: yes\r\nx-forwarded-for: 192.0.2.9\r\n",
        ),
      ],
    ),
    (
      "custom_response_of_a_status",
      vec![
        with("/z/s503/20", ""),
        with("/z/s200/20", ""),
        with("/z/s500/20", ""),
        with("/z/s503/0", ""),
        with("/z/s503-chunked/20", ""),
        with("/z/s503-chunked-gap/3000", ""),
      ],
    ),
    (
      "custom_response_of_a_class_and_a_request_header",
      vec![
        with("/z/s404/20", "x-custom: yes\r\n"),
        with("/z/s404/20", ""),
        with("/z/s404/20", "x-custom: no\r\n"),
        z("/z/s429/20", "x-custom: yes\r\n", "x-up: there"),
        with("/z/s500/20", "x-custom: yes\r\n"),
      ],
    ),
    (
      "custom_response_of_a_response_header",
      vec![
        z("/z/s200/20", "", "x-up: teapot"),
        z("/z/s418/20", "", "x-up: teapot"),
        z("/z/s200/20", "", "x-up: kettle"),
        z("/z/s200/20", "", "x-up: a|x-up: b"),
        // The status comes first in the tree.
        z("/z/s503/20", "", "x-up: teapot"),
      ],
    ),
    (
      "custom_response_without_a_body",
      vec![with("/z/s302/20", ""), with("/z/s304/0", "")],
    ),
    (
      "custom_response_of_local_replies",
      vec![
        with("/nowhere", ""),
        with("/dead", ""),
        with("/direct/503", ""),
        with("/direct/teapot", ""),
        req("/other", "Host: strict.example.com\r\nx-custom: yes\r\n"),
        req("/other", "Host: strict.example.com\r\n"),
      ],
    ),
    (
      "custom_response_to_a_head_request",
      vec![
        Step::new(b"HEAD /z/s503/20 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        Step::new(b"HEAD /z/s404/20 HTTP/1.1\r\nHost: example.com\r\nx-custom: yes\r\n\r\n"),
        Step::new(b"HEAD /nowhere HTTP/1.1\r\nHost: example.com\r\n\r\n"),
      ],
    ),
    (
      "custom_response_to_a_grpc_request",
      vec![
        with("/z/s503/20", "content-type: application/grpc\r\n"),
        with(
          "/z/s404/20",
          "content-type: application/grpc\r\nx-custom: yes\r\n",
        ),
      ],
    ),
    (
      "custom_response_to_a_request_with_a_body",
      vec![
        Step::new(
          b"POST /z/s503/20 HTTP/1.1\r\nHost: example.com\r\ncontent-length: 5\r\n\r\nhello",
        ),
        Step::new(
          b"POST /z/s404/20 HTTP/1.1\r\nHost: example.com\r\nx-custom: yes\r\ntransfer-encoding: \
            chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ),
      ],
    ),
    (
      "custom_response_of_every_level",
      vec![
        req("/z/s503/20", "Host: levels.example.com\r\nx-r: route\r\n"),
        req("/z/s404/20", "Host: levels.example.com\r\nx-r: route\r\n"),
        req("/z/s503/20", "Host: levels.example.com\r\n"),
        req("/z/s404/20", "Host: levels.example.com\r\n"),
        req(
          "/z/s429/20",
          "Host: levels.example.com\r\nx-custom: yes\r\n",
        ),
        req("/z/s200/20", "Host: levels.example.com\r\n"),
      ],
    ),
    (
      "custom_response_http2",
      vec![
        Step::h2(vec![H2Request::get("/z/s503/20")]),
        Step::h2(vec![H2Request::get("/z/s404/20").header("x-custom", "yes")]),
        Step::h2(vec![
          H2Request::get("/z/s200/20").header("x-z", "x-up: teapot")
        ]),
        Step::h2(vec![H2Request::get("/z/s302/20")]),
        Step::h2(vec![H2Request::get("/z/s503-trailers/300")]),
        Step::h2(vec![H2Request::get("/z/s200/20")]),
        Step::h2(vec![H2Request::get("/nowhere")]),
      ],
    ),
    (
      "custom_response_several_on_a_connection",
      vec![
        with("/z/s503/20", ""),
        with("/z/s200/20", ""),
        with("/z/s404/20", "x-custom: yes\r\n"),
        with("/z/s503-chunked/200", ""),
        with("/z/s200/20", ""),
      ],
    ),
  ];
  let locals = Additions {
    filters: custom_response::filter(&filter_matcher).leak(),
    routes: routes.clone().leak(),
    ..Additions::default()
  };
  // The connection manager's own rewriting of local replies takes the policy's too.
  let mapped = Additions {
    filters: custom_response::filter(&filter_matcher).leak(),
    routes: routes.leak(),
    hcm: "local_reply_config:\n  mappers:\n  - filter: {status_code_filter: {comparison: {op: EQ, \
          value: {default_value: 503, runtime_key: none}}}}\n    status_code: 510\n    body: \
          {inline_string: mapped}\n  body_format: {text_format_source: {inline_string: \
          \"<%LOCAL_REPLY_BODY%> %RESPONSE_CODE%\\n\"}}\n",
    ..Additions::default()
  };
  let mapped_cases: Vec<Case> = vec![(
    "custom_response_that_the_local_reply_config_rewrites",
    vec![
      with("/z/s503/20", ""),
      with("/z/s404/20", "x-custom: yes\r\n"),
      z("/z/s200/20", "", "x-up: teapot"),
      with("/direct/teapot", ""),
      with("/nowhere", ""),
      with("/z/s200/20", ""),
    ],
  )];
  // A tree that reads the request's headers first cannot tell without them.
  let request_first = Additions {
    filters: custom_response::filter(&matcher(&[
      (
        is(&request_header("x-custom"), "yes"),
        local("body: {inline_string: \"by the request\\n\"}"),
      ),
      (
        is(&status(), "400"),
        local("body: {inline_string: \"custom 400\\n\"}"),
      ),
    ]))
    .leak(),
    ..Additions::default()
  };
  let request_first_cases: Vec<Case> = vec![
    (
      "custom_response_cannot_tell_without_request_headers",
      vec![Step::new(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nbad header\r\n\r\n",
      )],
    ),
    (
      "custom_response_of_a_status_after_a_request_header",
      each_alone(vec![
        with("/z/s400/20", ""),
        with("/z/s400/20", "x-custom: yes\r\n"),
        with("/z/s200/20", "x-custom: yes\r\n"),
        with("/z/s200/20", ""),
      ]),
    ),
  ];

  // Redirect policies, behind a fault filter that answers before the request gets to them.
  let mutations = "response_headers_to_add: [{header: {key: x-redirected, value: \
                   \"%RESPONSE_CODE%|%REQ(:path)%|%REQ(:authority)%\"}}], request_headers_to_add: \
                   [{header: {key: x-from, value: \"%REQ(:path)%|%REQ(:method)%\"}}]";
  let to = |fields: &str| redirect(&format!("{fields}, {mutations}"));
  let redirects = matcher(&[
    (
      is(&status(), "503"),
      to("uri: \"http://fallback.example.com/z/s200/30\""),
    ),
    (
      is(&status(), "404"),
      to(
        "redirect_action: {host_redirect: fallback.example.com, path_redirect: \
         \"/z/s202/10?q=1\"}, status_code: 299",
      ),
    ),
    (
      is(&status(), "500"),
      to("redirect_action: {path_rewrite: \"/z/s201/5/%REQ(x-n)%\", strip_query: true}"),
    ),
    (
      is(&status(), "502"),
      to("uri: \"http://strict.example.com/missing\""),
    ),
    (
      is(&status(), "501"),
      to("uri: \"http://example.com/direct/teapot\""),
    ),
    (
      is(&status(), "429"),
      to("uri: \"https://fallback.example.com:8443/z/s200/8?a=b#fragment\""),
    ),
    (
      is(&response_header("x-up"), "again"),
      to("uri: \"http://example.com/z/s503/5\""),
    ),
    (
      is(&status(), "418"),
      to("redirect_action: {port_redirect: 8080, https_redirect: true}"),
    ),
  ]);
  let redirect_routes =
    "route_config:\n  validate_clusters: false\n  virtual_hosts:\n  - name: fallback\n    \
     domains: [\"fallback.example.com\", \"fallback.example.com:*\"]\n    \
     response_headers_to_add: [{header: {key: x-fallback, value: \"1\"}}]\n    routes:\n    - \
     match: {prefix: /}\n      name: fallback\n      route: {cluster: backend}\n  - name: \
     strict\n    domains: [\"strict.example.com\"]\n    routes:\n    - match: {path: /only}\n      \
     route: {cluster: backend}\n  - name: all\n    domains: [\"*\"]\n    routes:\n    - match: \
     {prefix: /direct/teapot}\n      direct_response: {status: 418, body: {inline_string: direct \
     teapot}}\n    - match: {prefix: /direct/503}\n      direct_response: {status: 503, body: \
     {inline_string: direct body}}\n    - match: {prefix: /}\n      name: all\n      route: \
     {cluster: backend}\n";
  let redirected = Additions {
    filters: format!(
      "- name: envoy.filters.http.fault\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault\n    abort: \
       {{header_abort: {{}}, percentage: {{numerator: 100}}}}\n{}",
      custom_response::filter(&redirects)
    )
    .leak(),
    routes: redirect_routes,
    ..Additions::default()
  };
  let redirect_cases: Vec<Case> = vec![
    (
      "custom_response_redirect_to_a_uri",
      vec![
        with("/z/s503/20", ""),
        with("/z/s200/20", ""),
        with("/z/s503/20?q=kept", "x-extra: 1\r\n"),
        with("/z/s429/20", ""),
      ],
    ),
    (
      "custom_response_redirect_action",
      vec![
        with("/z/s404/20?q=0", ""),
        with("/z/s500/20?q=0", "x-n: 7\r\n"),
        with("/z/s500/20?q=0", ""),
        with("/z/s418/20?q=0", ""),
      ],
    ),
    (
      "custom_response_redirect_without_a_route",
      vec![with("/z/s502/20", ""), with("/z/s200/20", "")],
    ),
    (
      "custom_response_redirect_to_a_direct_response",
      vec![with("/z/s501/20", "")],
    ),
    (
      "custom_response_redirect_is_not_matched_again",
      vec![z("/z/s200/20", "", "x-up: again")],
    ),
    (
      "custom_response_redirect_of_local_replies",
      vec![
        with("/direct/503", ""),
        // The fault filter answers before the request gets to the custom response filter.
        with("/z/s200/20", "x-envoy-fault-abort-request: 503\r\n"),
        with("/z/s200/20", "x-envoy-fault-abort-request: 404\r\n"),
      ],
    ),
    (
      "custom_response_redirect_of_a_request_with_a_body",
      vec![
        Step::new(
          b"POST /z/s503/20 HTTP/1.1\r\nHost: example.com\r\ncontent-length: 5\r\n\r\nhello",
        ),
        Step::new(
          b"POST /z/s404/20 HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: \
            chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ),
      ],
    ),
    (
      "custom_response_redirect_http2",
      vec![
        Step::h2(vec![H2Request::get("/z/s503/20")]),
        Step::h2(vec![H2Request::get("/z/s404/20")]),
        Step::h2(vec![H2Request::get("/z/s502/20")]),
        Step::h2(vec![H2Request::get("/z/s200/20")]),
      ],
    ),
    (
      "custom_response_redirect_several_on_a_connection",
      vec![
        with("/z/s503/20", ""),
        with("/z/s200/20", ""),
        with("/z/s404/20", ""),
        with("/z/s502/20", ""),
        with("/z/s503-chunked/200", ""),
      ],
    ),
  ];
  vec![
    (locals, local_cases),
    (mapped, mapped_cases),
    (request_first, request_first_cases),
    (redirected, redirect_cases),
  ]
}

/// Envoy's zlib and HCM v2's do not write the same bytes for the same body, so how many bytes a
/// compressed body takes is left out of what is compared.
fn mask_compressed_sizes(v: &mut Observation) {
  for line in &mut v.access_log {
    // The bytes received and sent come after the code and flags, and in an upstream log after
    // its type too.
    let at = if line.starts_with("up ") { 4 } else { 3 };
    let mut fields: Vec<&str> = line.split(' ').collect();
    if fields.len() > at + 1 {
      (fields[at], fields[at + 1]) = ("N", "N");
      *line = fields.join(" ");
    }
  }
  for stat in &mut v.hcm_stats {
    if let Some((name, _)) = stat.split_once(' ') {
      if name.ends_with("total_compressed_bytes") {
        *stat = format!("{name} changed");
      }
    }
  }
}

/// A compressor filter, named `name` with a library named `library` of the kind `kind`, and the
/// rest of its configuration as YAML 4 spaces in.
fn compressor_filter(name: &str, library: &str, kind: &str, rest: &str) -> String {
  format!(
    "- name: {name}\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor\n    \
     compressor_library:\n      name: {library}\n      typed_config: {{\"@type\": \
     type.googleapis.com/envoy.extensions.compression.{kind}}}\n{rest}"
  )
}

/// Routes to the backend that `x-r` picks by the name of each of `routes`, whose per-filter
/// configurations of compressor filters are YAML flow mappings by filter name, and a direct
/// response of text for `x-r: direct`. Other requests take a route without any.
fn compressor_routes(routes: &[(&str, &str)]) -> String {
  const PER_ROUTE: &str =
    "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.CompressorPerRoute";
  let mut yaml =
    "route_config:\n  virtual_hosts:\n  - name: z\n    domains: [\"*\"]\n    routes:\n".to_string();
  for (name, per_filter) in routes {
    let per_filter = per_filter.replace("@PER_ROUTE", &format!("\"@type\": {PER_ROUTE}"));
    yaml += &format!(
      "    - match: {{prefix: /, headers: [{{name: x-r, string_match: {{exact: \
       \"{name}\"}}}}]}}\n      route: {{cluster: backend}}\n      typed_per_filter_config: \
       {per_filter}\n"
    );
  }
  yaml += &format!(
    "    - match: {{prefix: /, headers: [{{name: x-r, string_match: {{exact: direct}}}}]}}\n      \
     direct_response: {{status: 200, body: {{inline_string: \"{}\"}}}}\n    - match: {{prefix: \
     /}}\n      route: {{cluster: backend}}\n",
    "direct response text ".repeat(4)
  );
  yaml
}

/// The compressor filter: which responses and requests it compresses, with which of the
/// encodings its filters offer, and what it does to their headers.
fn compressor_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const GZIP: &str = "gzip.compressor.v3.Gzip";
  const BROTLI: &str = "brotli.compressor.v3.Brotli";
  // A response of the backend with `headers`, to a request with `request` headers.
  let z = |path: &str, request: &str, headers: &str| {
    req(
      path,
      &format!("Host: example.com\r\n{request}x-z: {headers}\r\n"),
    )
  };
  let text = "content-type: text/plain";
  // A request that accepts `accept`, for a response of text.
  let accepting = |accept: &str| {
    z(
      "/z/plain/200",
      &format!("accept-encoding: {accept}\r\n"),
      text,
    )
  };
  let gzip = "accept-encoding: gzip\r\n";
  let post = |path: &str, headers: &str, body: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: example.com\r\n{headers}\r\n{body}").as_bytes(),
    )
  };
  let body = "a request body that is long enough to be compressed, twice: ".repeat(2);
  // An HTTP/2 request that accepts `accept`, for a response of text.
  let h2z = |path: &str, accept: &str| {
    H2Request::get(path)
      .header("accept-encoding", accept)
      .header("x-z", text)
  };
  let h2_post = |body: &str, trailers: &[(&str, &str)]| H2Request {
    method: "POST".to_string(),
    body: body.as_bytes().to_vec(),
    trailers: trailers
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect(),
    ..H2Request::get("/").header("content-type", "text/plain")
  };
  let sized = |headers: &str, body: &str| {
    post(
      "/",
      &format!("{headers}content-length: {}\r\n", body.len()),
      body,
    )
  };
  let chunked = |headers: &str, chunks: &[&str], trailers: &str| {
    let mut coded = String::new();
    for chunk in chunks {
      coded += &format!("{:x}\r\n{chunk}\r\n", chunk.len());
    }
    post(
      "/",
      &format!("{headers}transfer-encoding: chunked\r\n"),
      &format!("{coded}0\r\n{trailers}\r\n"),
    )
  };

  // Two filters with their defaults, which settle on one encoding between them.
  let defaults = Additions {
    filters: format!(
      "{}{}",
      compressor_filter("gz", "gzlib", GZIP, ""),
      compressor_filter("br", "brlib", BROTLI, "")
    )
    .leak(),
    routes: compressor_routes(&[
      (
        "off",
        "{gz: {@PER_ROUTE, disabled: true}, br: {@PER_ROUTE, disabled: true}}",
      ),
      ("gz-off", "{gz: {@PER_ROUTE, disabled: true}}"),
      ("br-off", "{br: {@PER_ROUTE, disabled: true}}"),
      (
        "gz-br",
        "{gz: {@PER_ROUTE, overrides: {compressor_library: {name: other, typed_config: \
         {\"@type\": \
         type.googleapis.com/envoy.extensions.compression.brotli.compressor.v3.Brotli, quality: \
         9}}}}}",
      ),
      (
        "strip",
        "{gz: {@PER_ROUTE, overrides: {response_direction_config: {remove_accept_encoding_header: \
         true}}}}",
      ),
    ])
    .leak(),
    ..Additions::default()
  };
  let default_cases: Vec<Case> = vec![
    (
      "compressor_an_accepted_encoding",
      vec![
        accepting("gzip"),
        accepting("br"),
        accepting("gzip, br"),
        accepting("br, gzip"),
      ],
    ),
    (
      "compressor_the_most_wanted_encoding",
      vec![
        accepting("gzip;q=0.5, br;q=0.9"),
        accepting("gzip;q=0.9, br;q=0.5"),
        accepting("deflate, gzip;q=0.2, identity;q=0.1"),
        accepting("identity;q=0.5, gzip;q=0.2"),
        accepting("identity, gzip"),
        accepting("gzip, identity"),
        accepting("gzip;q=1.5, br;q=2"),
      ],
    ),
    (
      "compressor_a_wildcard",
      vec![
        accepting("*"),
        accepting("*;q=0.5, br;q=0.1"),
        accepting("gzip;q=0, *"),
        accepting("gzip;q=0, br;q=0, *"),
        accepting("*;q=0"),
        accepting("identity;q=0, *;q=0.5"),
      ],
    ),
    (
      "compressor_an_encoding_no_filter_offers",
      vec![
        accepting("deflate"),
        accepting("zstd, compress"),
        accepting("GZIP"),
        accepting("identity"),
        accepting("gzip;q=0"),
        accepting("gzip;q=0, br;q=0"),
        z("/z/plain/200", "", text),
        z("/z/plain/200", "accept-encoding:\r\n", text),
      ],
    ),
    (
      "compressor_odd_accept_encodings",
      vec![
        accepting(" gzip ; q=0.8 , br ; q = 0.9"),
        accepting("gzip;level=5"),
        accepting("gzip;Q=0.1, br;q=0.2"),
        accepting("gzip;q=abc, br;q=0.1"),
        accepting("gzip;q=, br"),
        accepting("gzip;q=1;x=2"),
        accepting(",gzip,,"),
        accepting("gzip;q=0.001, br;q=1e-9"),
        accepting("gzip;q=-1, br;q=0.1"),
        accepting("br;q=+0.5, gzip;q=.6"),
        accepting("gzip;q=inf, br;q=nan"),
      ],
    ),
    (
      "compressor_repeated_accept_encoding_headers",
      vec![
        z(
          "/z/plain/200",
          "accept-encoding: deflate\r\naccept-encoding: br\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: gzip;q=0\r\naccept-encoding: gzip\r\n",
          text,
        ),
      ],
    ),
    (
      "compressor_content_types",
      vec![
        z("/z/plain/200", gzip, ""),
        z(
          "/z/plain/200",
          gzip,
          "content-type: application/json; charset=utf-8",
        ),
        z("/z/plain/200", gzip, "content-type: TEXT/HTML"),
        z("/z/plain/200", gzip, "content-type:  text/css  ;x"),
        z("/z/plain/200", gzip, "content-type: image/png"),
        z("/z/plain/200", gzip, "content-type: text/plainer"),
        z(
          "/z/plain/200",
          gzip,
          "content-type: application/grpc-web+proto",
        ),
        z("/z/plain/200", gzip, "content-type: application/grpc"),
      ],
    ),
    (
      "compressor_lengths",
      vec![
        z("/z/plain/29", gzip, text),
        z("/z/plain/30", gzip, text),
        z("/z/plain/0", gzip, text),
        z("/z/plain/5000", gzip, text),
        z("/z/plain/100000", "accept-encoding: br\r\n", text),
        z("/z/plain/100000", gzip, text),
      ],
    ),
    (
      "compressor_bodies_without_a_length",
      vec![
        z("/z/chunked/200", gzip, text),
        z("/z/chunked/10", gzip, text),
        z("/z/chunked/1", "accept-encoding: br\r\n", text),
        z("/z/chunked/0", gzip, text),
        z("/z/chunked-gap/3000", gzip, text),
        z("/z/chunked-gap/3000", "accept-encoding: br\r\n", text),
      ],
    ),
    (
      "compressor_bodies_with_trailers",
      vec![
        z("/z/trailers/200", gzip, text),
        z("/z/trailers/200", "accept-encoding: br\r\n", text),
        z("/z/trailers/0", gzip, text),
        z("/z/trailers-gap/3000", gzip, text),
      ],
    ),
    (
      "compressor_responses_without_a_body",
      vec![
        Step::new(
          format!("HEAD /z/plain/200 HTTP/1.1\r\nHost: example.com\r\n{gzip}x-z: {text}\r\n\r\n")
            .as_bytes(),
        ),
        z("/z/s204/0", gzip, text),
        z("/z/s304/0", gzip, "content-type: text/plain|etag: \"e\""),
      ],
    ),
    (
      "compressor_etags",
      vec![
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: \"strong\"",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: W/\"weak\"",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: w/\"weak\"",
        ),
        z("/z/plain/200", gzip, "content-type: text/plain|etag: W"),
        z(
          "/z/plain/200",
          "",
          "content-type: text/plain|etag: \"strong\"",
        ),
        z(
          "/z/plain/200",
          "accept-encoding: deflate\r\n",
          "content-type: text/plain|etag: \"strong\"",
        ),
      ],
    ),
    (
      "compressor_cache_control",
      vec![
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|cache-control: no-transform",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|cache-control: public,  No-Transform ",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|cache-control: no-transformer, max-age=1",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|cache-control: max-age=1|cache-control: no-transform",
        ),
      ],
    ),
    (
      "compressor_responses_that_are_encoded_already",
      vec![
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|content-encoding: identity",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|content-encoding: deflate",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|content-encoding:",
        ),
      ],
    ),
    (
      "compressor_vary",
      vec![
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|vary: Origin",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|vary: Accept-Encoding",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|vary: Origin , Accept-Encoding",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|vary: accept-encoding",
        ),
        z("/z/plain/200", gzip, "content-type: text/plain|vary: *"),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|vary: Origin|vary: X",
        ),
        z("/z/plain/200", "", "content-type: text/plain|vary: Origin"),
        z("/z/plain/200", "accept-encoding: identity\r\n", text),
        z("/z/plain/200", gzip, "content-type: image/png|vary: Origin"),
        z("/z/plain/10", gzip, text),
        z(
          "/z/chunked/200",
          gzip,
          "content-type: text/plain|vary: Origin",
        ),
      ],
    ),
    (
      "compressor_statuses",
      vec![
        z("/z/s404/200", gzip, text),
        z("/z/s500/200", gzip, text),
        z("/z/s206/200", gzip, text),
      ],
    ),
    (
      "compressor_a_route_that_disables_it",
      vec![
        z("/z/plain/200", &format!("{gzip}x-r: off\r\n"), text),
        z(
          "/z/plain/200",
          "accept-encoding: gzip, br\r\nx-r: gz-off\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: br;q=0.1, gzip\r\nx-r: gz-off\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: br, gzip\r\nx-r: br-off\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: gzip\r\nx-r: br-off\r\n",
          text,
        ),
      ],
    ),
    (
      "compressor_a_route_with_its_own_library",
      vec![
        z(
          "/z/plain/200",
          "accept-encoding: gzip\r\nx-r: gz-br\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: br\r\nx-r: gz-br\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: gzip, br\r\nx-r: gz-br\r\n",
          text,
        ),
        z(
          "/z/chunked/200",
          "accept-encoding: *\r\nx-r: gz-br\r\n",
          text,
        ),
      ],
    ),
    (
      "compressor_a_route_that_removes_accept_encoding",
      vec![
        z(
          "/z/plain/200",
          "accept-encoding: gzip\r\nx-r: strip\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: br\r\nx-r: strip\r\n",
          text,
        ),
        z("/z/plain/200", "x-r: strip\r\n", text),
      ],
    ),
    (
      "compressor_a_direct_response",
      vec![
        req("/", &format!("Host: example.com\r\n{gzip}x-r: direct\r\n")),
        req(
          "/",
          "Host: example.com\r\naccept-encoding: br\r\nx-r: direct\r\n",
        ),
        req("/", "Host: example.com\r\nx-r: direct\r\n"),
      ],
    ),
    (
      "compressor_requests_are_left_alone",
      vec![
        sized("content-type: text/plain\r\n", &body),
        chunked("content-type: text/plain\r\n", &[&body], ""),
      ],
    ),
    (
      "compressor_informational_responses",
      vec![
        req("/continue", &format!("Host: example.com\r\n{gzip}")),
        req("/early-hints", &format!("Host: example.com\r\n{gzip}")),
      ],
    ),
    (
      "compressor_http2",
      vec![
        Step::h2(vec![h2z("/z/plain/200", "gzip")]),
        Step::h2(vec![h2z("/z/plain/200", "br")]),
        Step::h2(vec![h2z("/z/trailers/300", "gzip")]),
        Step::h2(vec![h2z("/z/trailers/300", "br")]),
        Step::h2(vec![h2z("/z/chunked-gap/3000", "br;q=0.1, gzip")]),
        Step::h2(vec![h2z("/z/chunked/0", "gzip")]),
        Step::h2(vec![h2z("/z/trailers/0", "gzip")]),
        Step::h2(vec![h2z("/z/plain/10", "gzip")]),
        Step::h2(vec![h2z("/z/plain/200", "deflate")]),
      ],
    ),
    (
      "compressor_several_responses_on_a_connection",
      vec![
        accepting("gzip"),
        z("/z/chunked/200", "accept-encoding: br\r\n", text),
        z("/z/plain/200", "", text),
        accepting("gzip"),
      ],
    ),
  ];

  // One filter with every setting of both directions.
  let settings = Additions {
    filters: compressor_filter(
      "gz",
      "set",
      GZIP,
      "        memory_level: 9\n        window_bits: 15\n        compression_level: \
       BEST_COMPRESSION\n        compression_strategy: FILTERED\n        chunk_size: 8192\n    \
       request_direction_config:\n      common_config:\n        min_content_length: 50\n    \
       response_direction_config:\n      common_config:\n        min_content_length: 100\n        \
       content_type_matcher:\n        - prefix: text/\n        - {exact: Application/JSON, \
       ignore_case: true}\n        - safe_regex: {regex: \"image/svg.*\"}\n      \
       disable_on_etag_header: true\n      remove_accept_encoding_header: true\n      \
       uncompressible_response_codes: [404, 206]\n",
    )
    .replace(
      "typed_config: {\"@type\": \
       type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip}",
      "typed_config:\n        \"@type\": \
       type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip",
    )
    .leak(),
    routes: compressor_routes(&[
      ("off", "{gz: {@PER_ROUTE, disabled: true}}"),
      (
        "keep",
        "{gz: {@PER_ROUTE, overrides: {response_direction_config: {remove_accept_encoding_header: \
         false}}}}",
      ),
      (
        "on",
        "{gz: {@PER_ROUTE, overrides: {response_direction_config: {}}}}",
      ),
      ("none", "{gz: {@PER_ROUTE, overrides: {}}}"),
    ])
    .leak(),
    ..Additions::default()
  };
  let plain = "content-type: text/plain\r\n";
  let setting_cases: Vec<Case> = vec![
    (
      "compressor_settings_of_responses",
      vec![
        z("/z/plain/200", gzip, text),
        z("/z/plain/99", gzip, text),
        z("/z/plain/100", gzip, text),
        z("/z/plain/200", gzip, "content-type: text/anything"),
        z("/z/plain/200", gzip, "content-type: application/json"),
        z("/z/plain/200", gzip, "content-type: image/svg+xml"),
        z("/z/plain/200", gzip, "content-type: application/javascript"),
        z("/z/plain/200", gzip, ""),
        z("/z/plain/60000", gzip, text),
      ],
    ),
    (
      "compressor_settings_of_etags_and_statuses",
      vec![
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: \"strong\"",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: W/\"weak\"",
        ),
        z("/z/s404/200", gzip, text),
        z("/z/s206/200", gzip, text),
        z("/z/s500/200", gzip, text),
        z("/z/chunked-s404/200", gzip, text),
      ],
    ),
    (
      "compressor_settings_remove_accept_encoding",
      vec![
        accepting("gzip, br"),
        accepting("identity"),
        z(
          "/z/plain/200",
          "accept-encoding: gzip\r\naccept-encoding: br\r\n",
          text,
        ),
        z("/z/plain/200", &format!("{gzip}x-r: keep\r\n"), text),
        z("/z/plain/200", &format!("{gzip}x-r: off\r\n"), text),
        z("/z/plain/200", &format!("{gzip}x-r: on\r\n"), text),
        z("/z/plain/200", &format!("{gzip}x-r: none\r\n"), text),
      ],
    ),
    (
      "compressor_requests_with_a_length",
      vec![
        sized(plain, &body),
        sized(plain, &body[.. 49]),
        sized(plain, &body[.. 50]),
        sized("", &body),
        sized("content-type: application/json; charset=utf-8\r\n", &body),
        sized("content-type: image/png\r\n", &body),
        sized(
          "content-type: text/plain\r\ncontent-encoding: identity\r\n",
          &body,
        ),
        sized("content-type: text/plain\r\nx-r: off\r\n", &body),
        get("/"),
      ],
    ),
    (
      "compressor_requests_without_a_length",
      vec![
        chunked(plain, &[&body], ""),
        chunked(plain, &["a", "b"], ""),
        chunked(plain, &[&body, "more of the body", &body], ""),
        chunked(plain, &[], ""),
        chunked("content-type: image/png\r\n", &[&body], ""),
      ],
    ),
    (
      "compressor_requests_with_trailers",
      vec![
        chunked(plain, &[&body], "x-t: 1\r\n"),
        chunked(plain, &[&body, &body], "x-t: 1\r\n"),
        chunked(plain, &[], "x-t: 1\r\n"),
        chunked("content-type: image/png\r\n", &[&body], "x-t: 1\r\n"),
      ],
    ),
    (
      "compressor_http2_requests",
      vec![
        Step::h2(vec![h2_post(&body, &[])]),
        Step::h2(vec![h2_post(&body, &[("x-t", "1")])]),
        Step::h2(vec![h2_post("", &[("x-t", "1")])]),
        Step::h2(vec![h2_post(&body[.. 10], &[])]),
      ],
    ),
    (
      "compressor_both_directions",
      vec![
        Step::new(
          format!(
            "POST /z/plain/300 HTTP/1.1\r\nHost: example.com\r\n{gzip}{plain}x-z: \
             {text}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
          )
          .as_bytes(),
        ),
        Step::new(
          format!(
            "POST /echo HTTP/1.1\r\nHost: example.com\r\n{plain}content-length: 20\r\n\r\n{}",
            &body[.. 20]
          )
          .as_bytes(),
        ),
      ],
    ),
  ];

  // A filter that says in a header what it did, and weakens the ETags of what it compresses.
  let status = Additions {
    filters: compressor_filter(
      "gz",
      "st",
      GZIP,
      "    response_direction_config:\n      status_header_enabled: true\n      \
       weaken_etag_on_compress: true\n      disable_on_etag_header: true\n      \
       uncompressible_response_codes: [404]\n",
    )
    .leak(),
    routes: compressor_routes(&[
      ("off", "{gz: {@PER_ROUTE, disabled: true}}"),
      (
        "br",
        "{gz: {@PER_ROUTE, overrides: {compressor_library: {name: other, typed_config: \
         {\"@type\": \
         type.googleapis.com/envoy.extensions.compression.brotli.compressor.v3.Brotli}}}}}",
      ),
    ])
    .leak(),
    ..Additions::default()
  };
  let status_cases: Vec<Case> = vec![
    (
      "compressor_status_header_of_what_is_compressed",
      vec![
        z("/z/plain/200", gzip, text),
        z("/z/chunked/200", gzip, text),
        z("/z/trailers/200", gzip, text),
        z("/z/plain/200", "accept-encoding: *\r\n", text),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|vary: Origin",
        ),
      ],
    ),
    (
      "compressor_status_header_of_what_is_not",
      vec![
        z("/z/plain/10", gzip, text),
        z("/z/plain/200", gzip, "content-type: image/png"),
        z("/z/s404/200", gzip, text),
        z("/z/plain/10", gzip, "content-type: image/png"),
        z("/z/s404/10", gzip, "content-type: image/png"),
        z("/z/plain/200", "", text),
        z("/z/plain/200", "accept-encoding: br\r\n", text),
        z("/z/plain/200", "accept-encoding: identity\r\n", text),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|cache-control: no-transform",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|content-encoding: deflate",
        ),
        z("/z/chunked/0", gzip, text),
        z("/z/plain/200", &format!("{gzip}x-r: off\r\n"), text),
        Step::new(
          format!("HEAD /z/plain/200 HTTP/1.1\r\nHost: example.com\r\n{gzip}x-z: {text}\r\n\r\n")
            .as_bytes(),
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|x-envoy-compression-status: mine",
        ),
      ],
    ),
    (
      "compressor_weakened_etags",
      vec![
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: \"strong\"",
        ),
        z(
          "/z/plain/200",
          gzip,
          "content-type: text/plain|etag: W/\"weak\"",
        ),
        z("/z/plain/200", gzip, "content-type: text/plain|etag:"),
        z(
          "/z/plain/200",
          "",
          "content-type: text/plain|etag: \"strong\"",
        ),
        z(
          "/z/chunked/200",
          gzip,
          "content-type: text/plain|etag: \"strong\"",
        ),
      ],
    ),
    (
      "compressor_status_header_with_a_route_s_library",
      vec![
        z("/z/plain/200", &format!("{gzip}x-r: br\r\n"), text),
        z("/z/plain/200", "accept-encoding: br\r\nx-r: br\r\n", text),
        z("/z/chunked/200", "accept-encoding: br\r\nx-r: br\r\n", text),
        z("/z/plain/10", "accept-encoding: br\r\nx-r: br\r\n", text),
      ],
    ),
  ];

  // A filter that is off but for the routes that turn it on, before one that goes first among
  // the encodings a request wants as much.
  let disabled =
    "      common_config:\n        enabled: {default_value: false, runtime_key: z.enabled}\n";
  let choosy = Additions {
    filters: format!(
      "{}{}{}",
      compressor_filter(
        "gz",
        "gzlib",
        GZIP,
        &format!(
          "    request_direction_config:\n{disabled}    response_direction_config:\n{disabled}"
        )
      ),
      compressor_filter("br", "brlib", BROTLI, "    choose_first: true\n"),
      compressor_filter(
        "gz2",
        "gzlib2",
        GZIP,
        "    response_direction_config:\n      common_config:\n        content_type_matcher: \
         [{exact: text/css}]\n"
      ),
    )
    .leak(),
    routes: compressor_routes(&[
      (
        "on",
        "{gz: {@PER_ROUTE, overrides: {response_direction_config: {}}}}",
      ),
      ("br-off", "{br: {@PER_ROUTE, disabled: true}}"),
    ])
    .leak(),
    ..Additions::default()
  };
  let css = "content-type: text/css";
  let choosy_cases: Vec<Case> = vec![
    (
      "compressor_a_filter_that_goes_first",
      vec![
        accepting("gzip, br"),
        accepting("br, gzip"),
        accepting("gzip;q=0.9, br;q=0.8"),
        accepting("gzip;q=0.5, br;q=0.5"),
        accepting("gzip"),
        accepting("*"),
      ],
    ),
    (
      "compressor_a_filter_that_is_off",
      vec![
        accepting("gzip"),
        z("/z/plain/200", &format!("{gzip}x-r: on\r\n"), text),
        z(
          "/z/plain/200",
          "accept-encoding: gzip, br\r\nx-r: on\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: gzip, br\r\nx-r: br-off\r\n",
          text,
        ),
        sized(plain, &body),
      ],
    ),
    (
      "compressor_filters_of_the_same_encoding",
      vec![
        z("/z/plain/200", gzip, css),
        z("/z/plain/200", "accept-encoding: gzip, br\r\n", css),
        z(
          "/z/plain/200",
          "accept-encoding: gzip;q=0.9, br;q=0.1\r\n",
          css,
        ),
        z("/z/plain/200", &format!("{gzip}x-r: on\r\n"), css),
        z("/z/plain/200", "accept-encoding: deflate\r\n", css),
        z("/z/plain/200", "", css),
      ],
    ),
  ];
  // Zstandard after the two others, as Envoy Gateway orders them, and for requests too.
  const ZSTD: &str = "zstd.compressor.v3.Zstd";
  let zstd = Additions {
    filters: format!(
      "{}{}{}",
      compressor_filter("br", "brlib", BROTLI, ""),
      compressor_filter("gz", "gzlib", GZIP, ""),
      compressor_filter(
        "zs",
        "zslib",
        ZSTD,
        "    request_direction_config:\n      common_config:\n        min_content_length: 50\n"
      ),
    )
    .leak(),
    routes: compressor_routes(&[
      ("zs-off", "{zs: {@PER_ROUTE, disabled: true}}"),
      (
        "gz-zs",
        "{gz: {@PER_ROUTE, overrides: {compressor_library: {name: other, typed_config: \
         {\"@type\": type.googleapis.com/envoy.extensions.compression.zstd.compressor.v3.Zstd, \
         compression_level: 19, enable_checksum: true, strategy: BTULTRA2, chunk_size: 4096}}}}}",
      ),
    ])
    .leak(),
    ..Additions::default()
  };
  let zs = "accept-encoding: zstd\r\n";
  let plain = "content-type: text/plain\r\n";
  let zstd_cases: Vec<Case> = vec![
    (
      "compressor_zstd_an_accepted_encoding",
      vec![
        accepting("zstd"),
        accepting("zstd, gzip, br"),
        accepting("gzip;q=0.5, zstd"),
        accepting("zstd;q=0.2, br"),
        accepting("*"),
        accepting("ZSTD"),
        accepting("zstd;q=0, *"),
        accepting("zstd;q=0"),
      ],
    ),
    (
      "compressor_zstd_bodies_of_every_size",
      vec![
        z("/z/plain/29", zs, text),
        z("/z/plain/30", zs, text),
        z("/z/plain/4096", zs, text),
        z("/z/chunked-gap/5000", zs, text),
        z("/z/trailers/1000", zs, text),
        z("/z/chunked/0", zs, text),
      ],
    ),
    // Bodies of more than one of Zstandard's blocks, and than a compressor writes out at a time.
    (
      "compressor_zstd_big_bodies",
      vec![
        z("/z/plain/300000", zs, text),
        z("/z/chunked/300000", zs, text),
        z("/z/plain/300000", &format!("{zs}x-r: gz-zs\r\n"), text),
      ],
    ),
    (
      "compressor_zstd_by_route",
      vec![
        z("/z/plain/200", &format!("{zs}x-r: zs-off\r\n"), text),
        z(
          "/z/plain/200",
          "accept-encoding: zstd, gzip\r\nx-r: zs-off\r\n",
          text,
        ),
        z(
          "/z/plain/200",
          "accept-encoding: gzip\r\nx-r: gz-zs\r\n",
          text,
        ),
        z("/z/plain/200", &format!("{zs}x-r: gz-zs\r\n"), text),
        z("/z/chunked-gap/5000", &format!("{zs}x-r: gz-zs\r\n"), text),
      ],
    ),
    (
      "compressor_zstd_requests",
      vec![
        sized(plain, &body),
        sized(plain, &body[.. 49]),
        chunked(plain, &[&body, "more of the body", &body], ""),
        chunked(plain, &[&body], "x-trailer: 1\r\n"),
        chunked(plain, &[], ""),
      ],
    ),
    (
      "compressor_zstd_big_requests",
      vec![
        sized(plain, &body.repeat(3000)),
        chunked(plain, &[&body.repeat(1500), &body.repeat(1500)], ""),
      ],
    ),
    (
      "compressor_zstd_over_http2",
      vec![
        Step::h2(vec![h2z("/z/plain/200", "zstd")]),
        Step::h2(vec![h2z("/z/trailers/300", "zstd")]),
        Step::h2(vec![h2z("/z/plain/200", "zstd, gzip")]),
        Step::h2(vec![h2_post(&body, &[])]),
        Step::h2(vec![h2_post(&body, &[("x-trailer", "1")])]),
      ],
    ),
    (
      "compressor_zstd_big_bodies_over_http2",
      vec![
        Step::h2(vec![h2z("/z/chunked/300000", "zstd")]),
        Step::h2(vec![h2_post(&body.repeat(3000), &[("x-trailer", "1")])]),
      ],
    ),
  ];
  // Zstandard with every setting and a dictionary, which the frames of the bodies name.
  let dictionary = {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(coding::dictionary())
  };
  let zstd_dictionary = Additions {
    filters: compressor_filter(
      "zs",
      "zslib",
      &format!(
        "{ZSTD}, compression_level: 7, enable_checksum: true, strategy: LAZY2, chunk_size: 65536, \
         dictionary: {{inline_bytes: {dictionary}}}"
      ),
      "",
    )
    .leak(),
    ..Additions::default()
  };
  let dictionary_cases: Vec<Case> = vec![
    (
      "compressor_zstd_with_a_dictionary",
      vec![
        accepting("zstd"),
        z("/z/chunked-gap/5000", zs, text),
        z("/z/trailers/1000", zs, text),
        accepting("gzip"),
      ],
    ),
    (
      "compressor_zstd_with_a_dictionary_over_http2",
      vec![Step::h2(vec![h2z("/z/plain/200", "zstd")])],
    ),
    (
      "compressor_zstd_big_bodies_with_a_dictionary",
      vec![
        z("/z/plain/300000", zs, text),
        z("/z/chunked/300000", zs, text),
      ],
    ),
    (
      "compressor_zstd_big_bodies_with_a_dictionary_over_http2",
      vec![Step::h2(vec![h2z("/z/chunked/300000", "zstd")])],
    ),
  ];
  vec![
    (defaults, default_cases),
    (settings, setting_cases),
    (status, status_cases),
    (choosy, choosy_cases),
    (zstd, zstd_cases),
    (zstd_dictionary, dictionary_cases),
  ]
}

/// A decompressor filter named `name`, whose library, always named `dz`, is of `kind` with the
/// fields `library`, and whose own fields are `rest`. Envoy names its trailers after the library
/// of the first filter that runs, for every filter of the process.
fn decompressor_filter(name: &str, kind: &str, library: &str, rest: &str) -> String {
  format!(
    "- name: {name}\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor\n    \
     decompressor_library:\n      name: dz\n      typed_config: {{\"@type\": \
     type.googleapis.com/envoy.extensions.compression.{kind}{library}}}\n{rest}"
  )
}

/// The decompressor filter: which requests and responses it decompresses, what it does to their
/// headers, the trailers it adds, and where it stops for broken or too large bodies.
fn decompressor_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const GZIP: &str = "gzip.decompressor.v3.Gzip";
  const BROTLI: &str = "brotli.decompressor.v3.Brotli";
  const ZSTD: &str = "zstd.decompressor.v3.Zstd";
  // A response of the backend with `headers`, to a request with `request` headers.
  let z = |path: &str, request: &str, headers: &str| {
    req(
      path,
      &format!("Host: example.com\r\n{request}x-z: {headers}\r\n"),
    )
  };
  let head = |path: &str, headers: &str| {
    let mut step = Step::new(
      format!("HEAD {path} HTTP/1.1\r\nHost: example.com\r\nx-z: {headers}\r\n\r\n").as_bytes(),
    );
    step.head = true;
    step
  };
  // A request with `headers` and the body `body`, of `length` if any.
  let post = |headers: &str, body: &[u8]| {
    let head = format!(
      "POST / HTTP/1.1\r\nHost: example.com\r\n{headers}content-length: {}\r\n\r\n",
      body.len()
    );
    Step::new(&[head.as_bytes(), body].concat())
  };
  // A request with `headers` whose body comes in the chunks of `chunks`, with `trailers`.
  let chunked = |headers: &str, chunks: &[&[u8]], trailers: &str| {
    let mut raw = format!(
      "POST / HTTP/1.1\r\nHost: example.com\r\n{headers}transfer-encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for chunk in chunks {
      raw.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
      raw.extend_from_slice(chunk);
      raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(format!("0\r\n{trailers}\r\n").as_bytes());
    Step::new(&raw)
  };
  let text = |n: usize| {
    b"the quick brown fox jumps over the lazy dog. "
      .iter()
      .copied()
      .cycle()
      .take(n)
      .collect::<Vec<u8>>()
  };
  let gzipped = |n: usize| coding::encoded("gzip", &text(n));
  let h2z = |path: &str, headers: &str| H2Request::get(path).header("x-z", headers);
  let h2_post = |headers: &[(&str, &str)], body: Vec<u8>, trailers: &[(&str, &str)]| {
    let mut request = H2Request {
      method: "POST".to_string(),
      body,
      trailers: trailers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
      ..H2Request::get("/")
    };
    for (k, v) in headers {
      request = request.header(k, v);
    }
    request
  };

  let gzip = Additions {
    filters: decompressor_filter("dz", GZIP, "", "").leak(),
    routes: compressor_routes(&[]).leak(),
    hcm: "http_protocol_options: {enable_trailers: true}",
    ..Additions::default()
  };
  let gzip_cases: Vec<Case> = vec![
    (
      "decompressor_gzip_responses",
      vec![
        z("/z/gz/1000", "", "content-encoding: gzip"),
        z("/z/gz/0", "", "content-encoding: gzip"),
        z("/z/gz-chunked/3000", "", "content-encoding: gzip"),
        z("/z/gz-chunked-gap/3000", "", "content-encoding: gzip"),
        z("/z/gz-trailers/2000", "", "content-encoding: gzip"),
        head("/z/gz/1000", "content-encoding: gzip"),
      ],
    ),
    (
      "decompressor_content_encodings",
      vec![
        z("/z/gz/1000", "", "content-encoding: GZip , br"),
        z("/z/gz/1000", "", "content-encoding: gzip,"),
        z("/z/gz/1000", "", "content-encoding: br, gzip"),
        z(
          "/z/gz/1000",
          "",
          "content-encoding: gzip|content-encoding: br",
        ),
        z("/z/gz/1000", "", "content-encoding: gzipped"),
        z("/z/gz/1000", "", ""),
        z("/z/plain/1000", "", "content-encoding: gzip"),
      ],
    ),
    (
      "decompressor_no_transform",
      vec![
        z(
          "/z/gz/1000",
          "",
          "content-encoding: gzip|cache-control: max-age=1, No-Transform",
        ),
        z(
          "/z/gz/1000",
          "",
          "content-encoding: gzip|cache-control: no-transformed",
        ),
      ],
    ),
    (
      "decompressor_gzip_too_large",
      vec![
        z("/z/gz/100000", "", "content-encoding: gzip"),
        z("/z/gz-chunked-gap/400000", "", "content-encoding: gzip"),
      ],
    ),
    (
      "decompressor_gzip_broken",
      vec![
        z("/z/gz-bad/5000", "", "content-encoding: gzip"),
        z("/z/gz-more/1000", "", "content-encoding: gzip"),
        z("/z/br/1000", "", "content-encoding: gzip"),
      ],
    ),
    (
      "decompressor_offers_its_encoding",
      vec![
        z("/z/plain/10", "", ""),
        z("/z/plain/10", "accept-encoding: br\r\n", ""),
        z(
          "/z/plain/10",
          "accept-encoding: br;q=0.5, gzip;q=0.3, deflate\r\n",
          "",
        ),
        z("/z/plain/10", "accept-encoding: GZIP, , gzip ;q=1\r\n", ""),
        z(
          "/z/plain/10",
          "accept-encoding: deflate\r\naccept-encoding: br\r\n",
          "",
        ),
      ],
    ),
    (
      "decompressor_gzip_requests",
      vec![
        post("content-encoding: gzip\r\n", &gzipped(3000)),
        post("content-encoding: gzip, br\r\n", &gzipped(300)),
        post("content-encoding: gzip\r\n", b""),
        post("content-encoding: br\r\n", &gzipped(300)),
        post(
          "content-encoding: gzip\r\ncache-control: no-transform\r\n",
          &gzipped(300),
        ),
        chunked(
          "content-encoding: gzip\r\n",
          &[&gzipped(2000)[.. 20], &gzipped(2000)[20 ..]],
          "",
        ),
        chunked(
          "content-encoding: gzip\r\n",
          &[&gzipped(2000)],
          "x-trailer: t\r\n",
        ),
        post(
          "content-encoding: gzip\r\n",
          &coding::encoded("br", &text(300)),
        ),
      ],
    ),
    (
      "decompressor_http2",
      vec![
        Step::h2(vec![h2z("/z/gz/2000", "content-encoding: gzip")]),
        Step::h2(vec![h2z("/z/gz-trailers/2000", "content-encoding: gzip")]),
        Step::h2(vec![h2z("/z/gz-bad/5000", "content-encoding: gzip")]),
        Step::h2(vec![h2_post(
          &[("content-encoding", "gzip")],
          gzipped(3000),
          &[],
        )]),
        Step::h2(vec![h2_post(
          &[("content-encoding", "gzip")],
          gzipped(3000),
          &[("x-trailer", "t")],
        )]),
      ],
    ),
  ];

  // Brotli that keeps no-transform messages too, and offers nothing, then Zstandard with a
  // dictionary that leaves requests alone unless the runtime says otherwise.
  let dictionary = {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(coding::dictionary())
  };
  let others = Additions {
    filters: format!(
      "{}{}",
      decompressor_filter(
        "br",
        BROTLI,
        ", chunk_size: 4096",
        "    request_direction_config: {advertise_accept_encoding: false}\n    \
         response_direction_config: {common_config: {ignore_no_transform_header: true}}\n"
      ),
      decompressor_filter(
        "zst",
        ZSTD,
        &format!(", dictionaries: [{{inline_bytes: {dictionary}}}], max_inflate_ratio: 20"),
        "    request_direction_config: {common_config: {enabled: {runtime_key: dz.zstd.request, \
         default_value: false}}}\n"
      ),
    )
    .leak(),
    routes: compressor_routes(&[]).leak(),
    runtime: "{dz.zstd.request: true}",
    ..Additions::default()
  };
  let others_cases: Vec<Case> = vec![
    (
      "decompressor_brotli_and_zstd_responses",
      vec![
        z("/z/br/1000", "", "content-encoding: br"),
        z("/z/br-chunked-gap/3000", "", "content-encoding: br"),
        z("/z/zst/1000", "", "content-encoding: zstd"),
        z("/z/zstdict/1000", "", "content-encoding: zstd"),
        z("/z/zst-chunked-gap/3000", "", "content-encoding: zstd"),
        z("/z/zst/1000", "", "content-encoding: zstd, br"),
        z(
          "/z/br/1000",
          "",
          "content-encoding: br|cache-control: no-transform",
        ),
        z(
          "/z/gz/1000",
          "accept-encoding: gzip\r\n",
          "content-encoding: gzip",
        ),
      ],
    ),
    (
      "decompressor_brotli_and_zstd_too_large",
      vec![
        z("/z/br/20000", "", "content-encoding: br"),
        z("/z/zst/20000", "", "content-encoding: zstd"),
        z("/z/zst-chunked-gap/100000", "", "content-encoding: zstd"),
      ],
    ),
    (
      "decompressor_brotli_and_zstd_broken",
      vec![
        z("/z/br-bad/5000", "", "content-encoding: br"),
        z("/z/br-more/1000", "", "content-encoding: br"),
        z("/z/zst-bad/5000", "", "content-encoding: zstd"),
        z("/z/zst-more/1000", "", "content-encoding: zstd"),
        z("/z/gz/1000", "", "content-encoding: zstd"),
      ],
    ),
    (
      "decompressor_brotli_and_zstd_requests",
      vec![
        post(
          "content-encoding: br\r\n",
          &coding::encoded("br", &text(2000)),
        ),
        post(
          "content-encoding: zstd\r\n",
          &coding::encoded("zstd-dict", &text(2000)),
        ),
        post(
          "content-encoding: zstd\r\naccept-encoding: br\r\n",
          &coding::encoded("zstd", &text(500)),
        ),
      ],
    ),
  ];
  vec![(gzip, gzip_cases), (others, others_cases)]
}

/// The set metadata filter: what it sets, merges and leaves alone of the dynamic metadata, from
/// its configuration, the route's and the filter state, as an authorization filter after it
/// sees it.
fn set_metadata_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const CONFIG: &str = "type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config";
  const STRING: &str = "type.googleapis.com/google.protobuf.StringValue";
  let filters = format!(
    "- name: sm
  typed_config:
    \"@type\": {CONFIG}
    metadata:
    - metadata_namespace: sm
      value: {{a: 1, l: [x], s: {{k: v}}}}
    - metadata_namespace: recorder
      allow_overwrite: true
      value: {{tag: 7, l: [3], b: false, extra: {{nested: 1}}}}
    - metadata_namespace: kept
      typed_value: {{\"@type\": {STRING}, value: first}}
    - metadata_namespace: fs_string
      filter_state: {{key: envoy.string}}
    - metadata_namespace: fs_bool
      filter_state: {{key: envoy.bool}}
    - metadata_namespace: fs_bytes
      filter_state: {{key: recorder.fs}}
    - metadata_namespace: fs_conn
      filter_state: {{key: recorder.conn}}
    - metadata_namespace: fs_object
      filter_state: {{key: recorder.obj}}
    - metadata_namespace: fs_bool
      filter_state: {{key: envoy.string}}
- name: sm_authz
  typed_config:
    \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    metadata_context_namespaces: [sm, recorder]
    typed_metadata_context_namespaces: [kept, fs_string, fs_bool, fs_bytes, fs_conn, fs_object, \
     route_typed]
    grpc_service: {{envoy_grpc: {{cluster_name: h2}}, timeout: 0.5s}}
"
  );
  let routes = format!(
    "route_config:
  virtual_hosts:
  - name: sm
    domains: [\"*\"]
    routes:
    - match: {{prefix: /route}}
      route: {{cluster: backend}}
      typed_per_filter_config:
        sm:
          \"@type\": {CONFIG}
          metadata:
          - metadata_namespace: sm
            allow_overwrite: true
            value: {{a: two, l: [y], s: {{k2: v2}}}}
          - metadata_namespace: kept
            typed_value: {{\"@type\": {STRING}, value: second}}
          - metadata_namespace: route_typed
            allow_overwrite: true
            typed_value: {{\"@type\": type.googleapis.com/google.protobuf.UInt32Value, value: 9}}
          - metadata_namespace: fs_conn
            allow_overwrite: true
            filter_state: {{key: envoy.bool}}
    - match: {{prefix: /}}
      route: {{cluster: backend}}
"
  );
  let additions = Additions {
    filters: filters.leak(),
    routes: routes.leak(),
    ..Additions::default()
  };
  let get = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let cases: Vec<Case> = vec![
    (
      "set_metadata_sets_namespaces",
      vec![get("/", ""), get("/", "x-metadata: t\r\n")],
    ),
    (
      "set_metadata_from_the_filter_state",
      vec![
        get("/", "x-filter-state: true\r\n"),
        get("/", "x-filter-state: text\r\n"),
      ],
    ),
    (
      "set_metadata_of_the_route",
      vec![
        get("/route", ""),
        get("/route", "x-metadata: t\r\nx-filter-state: false\r\n"),
      ],
    ),
  ];
  vec![(additions, cases)]
}

/// The gRPC HTTP/1.1 bridge: the gRPC status of a response over HTTP/1.1 in its headers, the
/// request's query dropped, and protobuf requests framed and their responses unframed.
fn grpc_http1_bridge_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let filter = |upgrade: bool, ignore_query: bool| {
    format!(
      "- name: bridge\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.grpc_http1_bridge.v3.Config\n    \
       upgrade_protobuf_to_grpc: {upgrade}\n    ignore_query_parameters: {ignore_query}\n"
    )
  };
  let routes = "route_config:\n  virtual_hosts:\n  - name: bridge\n    domains: [\"*\"]\n    \
                routes:\n    - match: {prefix: /h2/}\n      route: {cluster: h2, prefix_rewrite: \
                /}\n    - match: {prefix: /}\n      route: {cluster: backend}\n";
  let frame = |data: &[u8]| {
    let mut f = vec![0];
    f.extend_from_slice(&(data.len() as u32).to_be_bytes());
    f.extend_from_slice(data);
    f
  };
  let post = |path: &str, content_type: &str, body: &[u8]| {
    let mut s = format!(
      "POST {path} HTTP/1.1\r\nHost: example.com\r\ncontent-type: \
       {content_type}\r\ncontent-length: {}\r\n\r\n",
      body.len()
    )
    .into_bytes();
    s.extend_from_slice(body);
    Step::new(&s)
  };
  let chunked = |path: &str, content_type: &str, chunks: &[&[u8]]| {
    let mut s = format!(
      "POST {path} HTTP/1.1\r\nHost: example.com\r\ncontent-type: \
       {content_type}\r\ntransfer-encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for chunk in chunks {
      s.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
      s.extend_from_slice(chunk);
      s.extend_from_slice(b"\r\n");
    }
    s.extend_from_slice(b"0\r\n\r\n");
    Step::new(&s)
  };
  let h2 = |path: &str, content_type: &str, body: Vec<u8>| {
    Step::h2(vec![H2Request {
      method: "POST".to_string(),
      body,
      ..H2Request::get(path).header("content-type", content_type)
    }])
  };
  const GRPC: &str = "application/grpc";
  const PROTOBUF: &str = "application/x-protobuf";
  let hello = frame(b"hello");
  let grpc_cases = |name: &'static str| {
    (
      name,
      vec![
        post("/h2/grpc", GRPC, &hello),
        post("/h2/grpc-fail", GRPC, &hello),
        post("/h2/grpc-trailers-only", GRPC, b""),
        post("/h2/grpc?x=1", "application/grpc+proto", &hello),
        post("/h2/grpc", "application/grpc-web", &hello),
        post("/echo", GRPC, &hello),
        h2("/h2/grpc?x=1", GRPC, hello.clone()),
      ],
    )
  };
  let protobuf_cases = |name: &'static str| {
    (
      name,
      vec![
        post("/h2/grpc", PROTOBUF, b"hello"),
        chunked("/h2/grpc", PROTOBUF, &[b"hel", b"lo"]),
        post("/h2/grpc-fail?x=1", PROTOBUF, b""),
        post("/h2/grpc", "application/x-protobuf; v=1", b"hello"),
        h2("/h2/grpc", PROTOBUF, b"hello".to_vec()),
      ],
    )
  };
  let plain = Additions {
    filters: filter(false, false).leak(),
    routes,
    ..Additions::default()
  };
  let upgrade = Additions {
    filters: filter(true, true).leak(),
    routes,
    ..Additions::default()
  };
  vec![
    (
      plain,
      vec![
        grpc_cases("grpc_http1_bridge_grpc"),
        protobuf_cases("grpc_http1_bridge_protobuf_not_upgraded"),
      ],
    ),
    (
      upgrade,
      vec![
        grpc_cases("grpc_http1_bridge_grpc_without_query"),
        protobuf_cases("grpc_http1_bridge_protobuf_upgraded"),
      ],
    ),
  ]
}

/// The admission control filter, made to reject every request once one has failed: with the
/// threshold at 100% and so high an aggression, any failure takes the probability of rejection
/// past what the random numbers reach.
/// The AWS request signing filter, with inline credentials and a credentials file of the
/// configuration's own. What the upstream sees has the signature and the date it is made at
/// masked; the unit tests check signatures against Envoy's and AWS's.
fn aws_request_signing_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const T: &str =
    "type.googleapis.com/envoy.extensions.filters.http.aws_request_signing.v3.AwsRequestSigning";
  const TR: &str = "type.googleapis.com/envoy.extensions.filters.http.aws_request_signing.v3.\
                    AwsRequestSigningPerRoute";
  let filter = |rest: &str| {
    format!("- name: aws\n  typed_config: {{\"@type\": {T}, region: us-east-1, {rest}}}\n").leak()
  };
  let inline =
    "credential_provider: {inline_credential: {access_key_id: AKID, secret_access_key: secret}}";
  let token = "credential_provider: {inline_credential: {access_key_id: AKID, secret_access_key: \
               secret, session_token: tok}}";
  let file = "credential_provider: {custom_credential_provider_chain: true, \
              credentials_file_provider: {profile: p2, credentials_data_source: {inline_string: \
              \"[default]\\naws_access_key_id=D\\naws_secret_access_key=d\\n[p2]\\n \
              aws_access_key_id = P2 \\naws_secret_access_key=p2\\n\"}}}";
  let routes = |per_route: &str| -> &'static str {
    format!(
      "route_config:\n  virtual_hosts:\n  - name: aws\n    domains: [\"*\"]\n    routes:\n    - \
       match: {{prefix: /route}}\n      route: {{cluster: backend}}\n      \
       typed_per_filter_config:\n        aws: {per_route}\n    - match: {{prefix: /}}\n      \
       route: {{cluster: backend}}\n"
    )
    .leak()
  };
  let plain = routes(&format!(
    "{{\"@type\": {TR}, stat_prefix: route., aws_request_signing: {{service_name: lambda, region: \
     eu-west-1, use_unsigned_payload: true, {inline}}}}}"
  ));
  let host = "Host: example.com\r\n";
  let post = |path: &str, headers: &str, body: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\n{host}{headers}content-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let chunked = |path: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\n{host}transfer-encoding: \
         chunked\r\n\r\n3\r\nabc\r\n4\r\n1234\r\n0\r\n\r\n"
      )
      .as_bytes(),
    )
  };
  let additions = |filters: &'static str, routes: &'static str| Additions {
    filters,
    routes,
    ..Additions::default()
  };
  vec![
    (
      additions(
        filter(&format!(
          "service_name: service, host_rewrite: signed.example.com, match_excluded_headers: \
           [{{exact: x-skip}}], {inline}"
        )),
        plain,
      ),
      vec![
        (
          "aws_request_signing_headers",
          vec![
            req("/", host),
            req(
              "/a/./b/../c%20d?z=1&a=2&a=1&e=%7E+x",
              "Host: example.com:443\r\nx-skip: 1\r\nx-other:  a   b \r\nauthorization: \
               mine\r\nx-amz-meta: m\r\ncontent-type: text/plain\r\n",
            ),
          ],
        ),
        (
          "aws_request_signing_bodies",
          vec![
            post("/", "", "test1234"),
            post("/", "", ""),
            chunked("/chunked"),
          ],
        ),
        (
          "aws_request_signing_route",
          vec![req("/route", host), post("/route/p", "", "body")],
        ),
      ],
    ),
    (
      additions(
        filter(&format!(
          "service_name: s3, use_unsigned_payload: true, match_included_headers: [{{prefix: \
           x-in}}], {token}"
        )),
        plain,
      ),
      vec![(
        "aws_request_signing_s3_unsigned",
        vec![
          req(
            "/bucket/a b@c/d%20e",
            "Host: example.com\r\nx-in: 1\r\nx-out: 1\r\n",
          ),
          post("/bucket/key", "x-in-too: 2\r\n", "payload"),
        ],
      )],
    ),
    (
      additions(
        filter(&format!(
          "service_name: vpc-lattice-svcs, query_string: {{expiration_time: 60s}}, {token}"
        )),
        plain,
      ),
      vec![(
        "aws_request_signing_query_string",
        vec![
          req("/example/path", host),
          req("/p?b=2&a=1&&b=1&c", host),
          post("/", "", "data"),
        ],
      )],
    ),
    (
      additions(filter(&format!("service_name: service, {file}")), plain),
      vec![("aws_request_signing_credentials_file", vec![req("/", host)])],
    ),
  ]
}

/// The composite filter, as the action of an `ExtensionWithMatcher` around it or of its own
/// tree, and an `ExtensionWithMatcher` that skips the filter it wraps.
fn composite_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const EXECUTE: &str =
    "type.googleapis.com/envoy.extensions.filters.http.composite.v3.ExecuteFilterAction";
  const HEADER: &str = "type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput";
  const RESPONSE_HEADER: &str =
    "type.googleapis.com/envoy.type.matcher.v3.HttpResponseHeaderMatchInput";
  const SKIP: &str =
    "type.googleapis.com/envoy.extensions.filters.common.matcher.action.v3.SkipFilter";
  // A filter that adds a response header, and one that aborts with a 418.
  let mutation = |name: &str| {
    format!(
      "{{name: {name}, typed_config: {{\"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation, \
       mutations: {{response_mutations: [{{append: {{header: {{key: x-{name}, value: \
       \"1\"}}}}}}]}}}}}}"
    )
  };
  let abort = "{name: fault, typed_config: {\"@type\": \
               type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault, abort: \
               {http_status: 418, percentage: {numerator: 100}}}}";
  let execute = |rest: &str| format!("{{\"@type\": {EXECUTE}, {rest}}}");
  // A tree on a request header, whose keys are the header's values.
  let tree = |input: &str, header: &str, actions: &[(&str, String)]| {
    let map: Vec<String> = actions
      .iter()
      .map(|(key, action)| {
        format!("\"{key}\": {{action: {{name: \"{key}\", typed_config: {action}}}}}")
      })
      .collect();
    format!(
      "{{matcher_tree: {{input: {{name: in, typed_config: {{\"@type\": {input}, header_name: \
       {header}}}}}, exact_match_map: {{map: {{{}}}}}}}}}",
      map.join(", ")
    )
  };
  let delegated = tree(
    HEADER,
    "x-delegate",
    &[
      (
        "mutate",
        execute(&format!("typed_config: {}", mutation("mutated"))),
      ),
      ("abort", execute(&format!("typed_config: {abort}"))),
      (
        "chain",
        execute(&format!(
          "filter_chain: {{typed_config: [{}, {}]}}",
          mutation("first"),
          mutation("second")
        )),
      ),
      (
        "sampled-out",
        execute(&format!(
          "typed_config: {abort}, sample_percent: {{default_value: {{numerator: 0}}, runtime_key: \
           comp.sample}}"
        )),
      ),
      ("skip", format!("{{\"@type\": {SKIP}}}")),
    ],
  );
  let wrapped = format!(
    "- name: comp\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher\n    \
     extension_config: {{name: composite, typed_config: {{\"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.composite.v3.Composite}}}}\n    \
     xds_matcher: {delegated}\n"
  );
  let skipper = |tree: String| {
    format!(
      "- name: skipper\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher\n    \
       extension_config: {}\n{tree}",
      mutation("mutated")
    )
  };
  let skip = || format!("{{\"@type\": {SKIP}}}");
  let on_request = skipper(format!(
    "    xds_matcher: {}\n",
    tree(HEADER, "x-skip", &[("yes", skip())])
  ));
  let on_response = skipper(format!(
    "    xds_matcher: {}\n",
    tree(RESPONSE_HEADER, "x-skip", &[("yes", skip())])
  ));
  let without_tree = skipper(String::new());
  const REQUEST_TRAILER: &str =
    "type.googleapis.com/envoy.type.matcher.v3.HttpRequestTrailerMatchInput";
  const RESPONSE_TRAILER: &str =
    "type.googleapis.com/envoy.type.matcher.v3.HttpResponseTrailerMatchInput";
  // A filter that adds a response header and a response trailer, skipped by a tree on a trailer
  // of the request or of the response.
  let trailer_skipper = |name: &str, input: &str, trailer: &str, value: &str| {
    format!(
      "- name: {name}\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher\n    \
       extension_config: {{name: {name}, typed_config: {{\"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation, \
       mutations: {{response_mutations: [{{append: {{header: {{key: x-{name}, value: \
       \"1\"}}}}}}], response_trailers_mutations: [{{append: {{header: {{key: x-{name}-t, value: \
       \"1\"}}}}}}]}}}}}}\n    xds_matcher: {}\n",
      tree(input, trailer, &[(value, skip())])
    )
  };
  let on_trailers = format!(
    "{}{}",
    trailer_skipper("by-request", REQUEST_TRAILER, "x-skip", "yes"),
    trailer_skipper("by-response", RESPONSE_TRAILER, "x-t", "1"),
  );
  let on_request_trailers = format!(
    "- name: comp\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.composite.v3.Composite\n    matcher: {}\n",
    tree(
      REQUEST_TRAILER,
      "x-delegate",
      &[(
        "mutate",
        execute(&format!("typed_config: {}", mutation("mutated")))
      )]
    )
  );
  let chunked = |path: &str, trailers: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: \
         chunked\r\n\r\n3\r\nabc\r\n0\r\n{trailers}\r\n"
      )
      .as_bytes(),
    )
  };
  let inline = format!(
    "- name: comp\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.composite.v3.Composite\n    \
     named_filter_chains: {{named: {{typed_config: [{}, {}]}}}}\n    matcher: {}\n",
    mutation("one"),
    mutation("two"),
    tree(
      HEADER,
      "x-delegate",
      &[
        ("named", execute("filter_chain_name: named")),
        ("missing", execute("filter_chain_name: missing")),
        ("abort", execute(&format!("typed_config: {abort}"))),
      ]
    )
  );
  let routes = |per_route: &str| -> &'static str {
    format!(
      "route_config:\n  virtual_hosts:\n  - name: comp\n    domains: [\"*\"]\n    routes:\n    - \
       match: {{prefix: /route}}\n      route: {{cluster: backend}}\n      \
       typed_per_filter_config:\n        comp: {per_route}\n    - match: {{prefix: /}}\n      \
       route: {{cluster: backend}}\n"
    )
    .leak()
  };
  // The route's tree has no matcher: its action is the one of no match.
  let route_tree = format!(
    "{{\"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.composite.v3.CompositePerRoute, matcher: \
     {{on_no_match: {{action: {{name: route, typed_config: {}}}}}}}}}",
    execute(&format!("typed_config: {}", mutation("route")))
  );
  let wrapper_route_tree = format!(
    "{{\"@type\": \
     type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcherPerRoute, \
     xds_matcher: {{on_no_match: {{action: {{name: route, typed_config: {}}}}}}}}}",
    execute(&format!("typed_config: {}", mutation("route")))
  );
  let get = |headers: &str| req("/", &format!("Host: example.com\r\n{headers}"));
  let additions = |filters: String, routes: &'static str| Additions {
    filters: filters.leak(),
    routes,
    ..Additions::default()
  };
  // Trailers both ways, and the HTTP/2 backend's under `/h2/`, whose `/trailers` has some.
  let with_trailers = |filters: String| Additions {
    hcm: "http_protocol_options: {enable_trailers: true}",
    routes:
      "route_config:\n  virtual_hosts:\n  - name: comp\n    domains: [\"*\"]\n    routes:\n    - \
       match: {prefix: /h2/}\n      route: {cluster: h2, prefix_rewrite: /}\n    - match: {prefix: \
       /}\n      route: {cluster: backend}\n",
    ..additions(filters, "")
  };
  let plain = "route_config:\n  virtual_hosts:\n  - name: comp\n    domains: [\"*\"]\n    \
               routes:\n    - match: {prefix: /}\n      route: {cluster: backend}\n";
  vec![
    (
      additions(wrapped, routes(&wrapper_route_tree)),
      vec![
        (
          "composite_runs_the_filter_of_the_action",
          vec![
            get("x-delegate: mutate\r\n"),
            get("x-delegate: abort\r\n"),
            get("x-delegate: none\r\n"),
            get(""),
          ],
        ),
        (
          "composite_runs_a_filter_chain",
          vec![get("x-delegate: chain\r\n")],
        ),
        (
          "composite_sample_and_skip",
          vec![
            get("x-delegate: sampled-out\r\n"),
            get("x-delegate: skip\r\n"),
          ],
        ),
        (
          "composite_route_tree_of_the_wrapper",
          vec![req("/route", "Host: example.com\r\nx-delegate: abort\r\n")],
        ),
      ],
    ),
    (
      additions(
        format!(
          "{on_request}{}",
          on_response.replace("name: skipper", "name: skipper2")
        ),
        plain,
      ),
      vec![(
        "extension_with_matcher_skips_the_filter",
        vec![
          get(""),
          get("x-skip: yes\r\n"),
          req("/z/s200/0", "Host: example.com\r\nx-z: x-skip: yes\r\n"),
        ],
      )],
    ),
    (
      with_trailers(on_trailers),
      vec![(
        "extension_with_matcher_on_trailers",
        vec![
          chunked("/", "x-skip: yes\r\n"),
          chunked("/", "x-skip: no\r\n"),
          get(""),
          req("/h2/trailers", "Host: example.com\r\n"),
          req("/h2/other", "Host: example.com\r\n"),
        ],
      )],
    ),
    (
      with_trailers(on_request_trailers),
      vec![(
        "composite_on_request_trailers",
        vec![
          chunked("/", "x-delegate: mutate\r\n"),
          chunked("/", ""),
          get("x-delegate: mutate\r\n"),
        ],
      )],
    ),
    (
      additions(without_tree, plain),
      vec![("extension_with_matcher_without_a_tree_skips", vec![get("")])],
    ),
    (
      additions(inline, routes(&route_tree)),
      vec![
        (
          "composite_tree_and_named_chains",
          vec![
            get("x-delegate: named\r\n"),
            get("x-delegate: missing\r\n"),
            get("x-delegate: abort\r\n"),
          ],
        ),
        (
          "composite_route_tree",
          vec![req("/route", "Host: example.com\r\nx-delegate: abort\r\n")],
        ),
      ],
    ),
  ]
}

/// The adaptive concurrency filter: a request over the limit is answered locally, and the
/// minimum RTT of a window is the middle of its circllhist bucket.
fn adaptive_concurrency_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let filter = |rtt: &str, rest: &str| {
    format!(
      "- name: aconc\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.adaptive_concurrency.v3.\
       AdaptiveConcurrency\n    gradient_controller_config:\n      concurrency_limit_params: \
       {{concurrency_update_interval: 3600s, min_concurrency_limit: 1}}\n      \
       min_rtt_calc_params: {rtt}\n    enabled: {{default_value: true, runtime_key: \
       aconc.on}}\n{rest}"
    )
  };
  let routes = "route_config:\n  virtual_hosts:\n  - name: aconc\n    domains: [\"*\"]\n    \
                routes:\n    - match: {prefix: /}\n      route: {cluster: backend}\n";
  let fixed = "{fixed_value: 0.01s}";
  // A slow request and one after it at once, over the limit of 1.
  let both = || Step::h2(vec![H2Request::get("/slow"), H2Request::get("/")]);
  // The same, for a filter that lets both through: the backend gets them in either order.
  let both_alike = || Step::h2(vec![H2Request::get("/slow"), H2Request::get("/slow")]);
  let get = |path: &str| req(path, "Host: example.com\r\n");
  let additions = |filters: String, runtime: &'static str| Additions {
    filters: filters.leak(),
    routes,
    runtime,
    ..Additions::default()
  };
  vec![
    (
      additions(filter(fixed, ""), ""),
      vec![(
        "adaptive_concurrency_answers_over_the_limit",
        vec![both(), get("/")],
      )],
    ),
    (
      additions(
        filter(
          fixed,
          "    concurrency_limit_exceeded_status: {code: 429}\n",
        ),
        "",
      ),
      vec![("adaptive_concurrency_status", vec![both()])],
    ),
    (
      additions(filter(fixed, ""), "{aconc.on: false}"),
      vec![(
        "adaptive_concurrency_turned_off_by_runtime",
        vec![both_alike()],
      )],
    ),
    (
      additions(
        filter(
          "{interval: 3600s, request_count: 1, min_concurrency: 1}",
          "",
        ),
        "",
      ),
      vec![(
        "adaptive_concurrency_measures_the_minimum_rtt",
        vec![get("/slow"), both()],
      )],
    ),
  ]
}

fn admission_control_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let filter = |criteria: &str| {
    format!(
      "- name: ac\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.admission_control.v3.AdmissionControl\n    \
       success_criteria: {criteria}\n    sr_threshold: {{default_value: {{value: 100}}, \
       runtime_key: ac.sr}}\n    aggression: {{default_value: 1000000, runtime_key: \
       ac.aggression}}\n    max_rejection_probability: {{default_value: {{value: 100}}, \
       runtime_key: ac.max}}\n    enabled: {{default_value: true, runtime_key: ac.on}}\n"
    )
  };
  let routes = "route_config:\n  virtual_hosts:\n  - name: ac\n    domains: [\"*\"]\n    \
                routes:\n    - match: {prefix: /h2/}\n      route: {cluster: h2, prefix_rewrite: \
                /}\n    - match: {prefix: /}\n      route: {cluster: backend}\n";
  let get = |path: &str| req(path, "Host: example.com\r\n");
  let grpc = |path: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\ncontent-type: \
         application/grpc\r\ncontent-length: 0\r\n\r\n"
      )
      .as_bytes(),
    )
  };
  let http = Additions {
    filters: filter("{}").leak(),
    routes,
    ..Additions::default()
  };
  let grpc_codes = Additions {
    filters: filter(
      "{grpc_criteria: {grpc_success_status: [0, 13]}, http_criteria: {http_success_status: \
       [{start: 200, end: 300}, {start: 503, end: 504}]}}",
    )
    .leak(),
    routes,
    ..Additions::default()
  };
  let off = Additions {
    filters: filter("{}").leak(),
    routes,
    runtime: "{ac.on: false}",
    ..Additions::default()
  };
  vec![
    (
      http,
      vec![(
        "admission_control_rejects_after_a_failure",
        vec![
          get("/"),
          get("/z/s404/0"),
          get("/"),
          get("/z/s503/0"),
          get("/"),
          get("/z/s200/0"),
        ],
      )],
    ),
    (
      grpc_codes,
      vec![(
        "admission_control_success_criteria",
        vec![
          grpc("/h2/grpc"),
          grpc("/h2/grpc-fail"),
          get("/z/s503/0"),
          grpc("/h2/grpc-trailers-only"),
          get("/"),
          get("/z/s503/0"),
        ],
      )],
    ),
    (
      off,
      vec![(
        "admission_control_turned_off_by_runtime",
        vec![get("/z/s503/0"), get("/")],
      )],
    ),
  ]
}

/// The IP tagging filter: the tags of the client's address in `x-envoy-ip-tags` or a header of
/// the configuration's, and what it does to that header when no tag matches.
fn ip_tagging_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  // The client's address is a loopback or the machine's own, which `local` covers either way.
  let filter = |tags: &str, rest: &str| {
    format!(
      "- name: ipt\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.ip_tagging.v3.IPTagging\n    ip_tags: \
       {tags}\n{rest}"
    )
  };
  const LOCAL: &str = "[{ip_tag_name: local, ip_list: [{address_prefix: 127.0.0.0, prefix_len: \
                       8}, {address_prefix: 10.0.0.0, prefix_len: 8}, {address_prefix: \
                       172.16.0.0, prefix_len: 12}, {address_prefix: 192.168.0.0, prefix_len: \
                       16}, {address_prefix: \"::1\", prefix_len: 128}]}, {ip_tag_name: far, \
                       ip_list: [{address_prefix: 203.0.113.0, prefix_len: 24}]}]";
  const FAR: &str =
    "[{ip_tag_name: far, ip_list: [{address_prefix: 203.0.113.0, prefix_len: 24}]}]";
  let get = |headers: &str| req("/", &format!("Host: example.com\r\n{headers}"));
  let group = |filters: String, name: &'static str, steps: Vec<Step>| {
    (
      Additions {
        filters: filters.leak(),
        ..Additions::default()
      },
      vec![(name, steps)],
    )
  };
  vec![
    group(
      filter(LOCAL, ""),
      "ip_tagging_tags_the_client",
      vec![
        get(""),
        get("x-envoy-ip-tags: spoofed\r\n"),
        get("x-envoy-internal: true\r\n"),
      ],
    ),
    group(
      filter(
        LOCAL,
        "    ip_tag_header: {header: X-Tag, action: APPEND_IF_EXISTS_OR_ADD}\n",
      ),
      "ip_tagging_appends_to_a_header",
      vec![get("x-tag: a\r\nx-tag: b\r\n"), get("")],
    ),
    group(
      filter(FAR, "    ip_tag_header: {header: x-tag}\n"),
      "ip_tagging_sanitizes_a_header_without_tags",
      vec![get("x-tag: a\r\nx-tag: b\r\n"), get("")],
    ),
    group(
      filter(LOCAL, "    request_type: INTERNAL\n"),
      "ip_tagging_only_internal_requests",
      vec![get(""), get("x-envoy-internal: true\r\n")],
    ),
  ]
}

/// An HTTP/2 frame.
fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
  let mut frame = (payload.len() as u32).to_be_bytes()[1 ..].to_vec();
  frame.extend([kind, flags]);
  frame.extend(stream.to_be_bytes());
  frame.extend(payload);
  frame
}

/// The connection preface of an HTTP/2 client and its empty settings.
fn h2_hello() -> Vec<u8> {
  let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
  hello.extend(h2_frame(4, 0, 0, &[]));
  hello
}

/// A `HEADERS` frame with all of a request for `/echo`, a `POST` whose body follows or a `GET`.
fn h2_request(stream: u32, post: bool) -> Vec<u8> {
  // Nothing of it is kept in the table.
  let mut block = vec![if post { 0x83 } else { 0x82 }, 0x86, 0x04, 0x05];
  block.extend(b"/echo");
  block.extend([0x01, 0x0b]);
  block.extend(b"example.com");
  h2_frame(1, if post { 0x4 } else { 0x5 }, stream, &block)
}

/// A `HEADERS` frame with all of a `GET` request for `path`.
fn h2_get(stream: u32, path: &str) -> Vec<u8> {
  let mut block = vec![0x82, 0x86, 0x04, path.len() as u8];
  block.extend(path.as_bytes());
  block.extend([0x01, 0x0b]);
  block.extend(b"example.com");
  h2_frame(1, 0x5, stream, &block)
}

/// A string of a header block, as it is.
fn h2_string(s: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(s.len() + 4);
  if s.len() < 127 {
    out.push(s.len() as u8);
  } else {
    out.push(127);
    let mut n = s.len() - 127;
    while n >= 128 {
      out.push((n % 128) as u8 | 0x80);
      n /= 128;
    }
    out.push(n as u8);
  }
  out.extend(s);
  out
}

/// The fields of a header block, none of them kept in the table.
fn h2_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut block = Vec::new();
  for (name, value) in fields {
    block.push(0x00);
    block.extend(h2_string(name));
    block.extend(h2_string(value));
  }
  block
}

/// A header block as a `HEADERS` frame and the `CONTINUATION` frames it takes.
fn h2_headers(stream: u32, end_stream: bool, block: &[u8]) -> Vec<u8> {
  let mut pieces = block.chunks(16384).peekable();
  let mut frames = Vec::new();
  let mut first = true;
  while let Some(piece) = pieces.next() {
    let end_headers = if pieces.peek().is_none() { 0x4 } else { 0 };
    if first {
      frames.extend(h2_frame(
        1,
        end_headers | u8::from(end_stream),
        stream,
        piece,
      ));
    } else {
      frames.extend(h2_frame(9, end_headers, stream, piece));
    }
    first = false;
  }
  frames
}

/// A request for `/echo` with `fields` after its pseudo-headers, a `POST` whose body follows or a
/// `GET`.
fn h2_request_with(stream: u32, post: bool, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut block = vec![if post { 0x83 } else { 0x82 }, 0x86, 0x04, 0x05];
  block.extend(b"/echo");
  block.extend([0x01, 0x0b]);
  block.extend(b"example.com");
  block.extend(h2_block(fields));
  h2_headers(stream, !post, &block)
}

/// What an HTTP/2 client's headers can be that Envoy's codec does not take as they are, and what
/// it takes that another codec may not.
fn http2_header_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  // A connection that stays is looked at before it idles out, and one that Envoy closes after
  // its delay.
  let soon = |frames: Vec<u8>| {
    vec![Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(300))]
  };
  let late = |frames: Vec<u8>| {
    vec![Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(1500))]
  };
  let with = |frames: &[&[u8]]| {
    let mut all = h2_hello();
    all.extend(frames.concat());
    all
  };
  let name = |n: String| -> &'static str { Box::leak(n.into_boxed_str()) };
  type Fields = Vec<(Vec<u8>, Vec<u8>)>;
  let field = |n: &[u8], v: &[u8]| (n.to_vec(), v.to_vec());
  let many = |n: usize| -> Fields {
    (0 .. n)
      .map(|i| (format!("x-h{i}").into_bytes(), b"v".to_vec()))
      .collect()
  };
  let cookies = |n: usize| -> Fields {
    (0 .. n)
      .map(|i| (b"cookie".to_vec(), format!("c{i}=v").into_bytes()))
      .collect()
  };
  let block = |fields: &Fields| -> Vec<u8> {
    let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    h2_block(&fields)
  };
  // A `GET` for `/echo` with `fields` after its pseudo-headers, whose names and values are 52
  // bytes.
  let get = |stream: u32, fields: &Fields| {
    let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    h2_request_with(stream, false, &fields)
  };
  // A request of the pseudo-headers given, without `:authority` if it is empty.
  let request =
    |method: &[u8], scheme: &[u8], path: &[u8], authority: &[u8], more: &[(&[u8], &[u8])]| {
      let mut f: Vec<(&[u8], &[u8])> =
        vec![(b":method", method), (b":scheme", scheme), (b":path", path)];
      if !authority.is_empty() {
        f.push((b":authority", authority));
      }
      f.extend_from_slice(more);
      h2_headers(1, true, &h2_block(&f))
    };
  let echo = |more: &[(&[u8], &[u8])]| request(b"GET", b"http", b"/echo", b"example.com", more);
  let trailers = |end_stream: bool, fields: &Fields| h2_headers(1, end_stream, &block(fields));
  let post_1 = h2_request(1, true);
  let get_1 = h2_request(1, false);
  let get_3 = h2_request(3, false);
  let data = h2_frame(0, 0, 1, b"hi");
  let upper = |stream: u32| h2_request_with(stream, false, &[(b"X-Up", b"1")]);
  let no_path = |stream: u32| h2_headers(stream, true, &[0x82, 0x86, 0x01, 0x01, b'h']);
  let bad_trailers = trailers(true, &vec![field(b"X-T", b"1")]);
  let open_trailers = trailers(false, &vec![field(b"x-t", b"1")]);

  let empty = h2_frame(0, 0, 1, b"");
  // What is no HTTP ends the connection, of which the client is told nothing.
  let mut defaults: Vec<Case> = vec![
    // Frames of no data are body too, for filters.
    (
      "h2_data_frames_with_nothing_in_them",
      vec![Step::new(&with(&[
        &post_1,
        &empty,
        &data,
        &empty,
        &empty,
        &h2_frame(0, 1, 1, b""),
      ]))
      .responses(0)
      .wait(Duration::from_millis(300))],
    ),
    (
      "h2_only_data_frames_with_nothing_in_them",
      vec![
        Step::new(&with(&[&post_1, &empty, &h2_frame(0, 1, 1, b"")]))
          .responses(0)
          .wait(Duration::from_millis(300)),
      ],
    ),
    ("h2_invalid_header", late(with(&[&upper(1)]))),
    (
      "h2_invalid_header_with_a_request_going",
      late(with(&[&post_1, &upper(3)])),
    ),
    (
      "h2_invalid_header_after_a_response",
      vec![
        Step::new(&with(&[&get_1]))
          .responses(0)
          .wait(Duration::from_millis(300)),
        Step::new(&upper(3))
          .responses(0)
          .wait(Duration::from_millis(1500)),
      ],
    ),
    ("h2_request_without_a_path", late(with(&[&no_path(1)]))),
    (
      "h2_request_without_a_path_with_a_request_going",
      late(with(&[&post_1, &no_path(3)])),
    ),
    (
      "h2_invalid_trailer",
      late(with(&[&post_1, &data, &bad_trailers])),
    ),
    (
      "h2_trailers_that_do_not_end_the_stream",
      late(with(&[&post_1, &data, &open_trailers])),
    ),
  ];
  // The first thing a block is refused for is what ends it.
  let mut count_then_invalid = many(97);
  count_then_invalid.push(field(b"X-Up", b"1"));
  let mut invalid_then_count = vec![field(b"X-Up", b"1")];
  invalid_then_count.extend(many(97));
  let mut no_path_many = vec![0x82, 0x86, 0x01, 0x01, b'h'];
  no_path_many.extend(block(&many(98)));
  defaults.extend([
    (
      "h2_too_many_headers_then_an_invalid_one",
      soon(with(&[&get(1, &count_then_invalid), &get_3])),
    ),
    (
      "h2_invalid_header_then_too_many",
      late(with(&[&get(1, &invalid_then_count), &get_3])),
    ),
    (
      "h2_too_many_headers_of_a_request_without_a_path",
      soon(with(&[&h2_headers(1, true, &no_path_many), &get_3])),
    ),
    (
      "h2_thousands_of_headers",
      soon(with(&[&get(1, &many(5000)), &get_3])),
    ),
    // A name or a value that takes more than 64 KiB of a block is an error of the block. Its
    // first frame goes whole, and the rest once the connection has ended: how much of one write
    // a proxy reads before it ends the connection is a matter of timing.
    ("h2_header_value_longer_than_a_block_takes", {
      let frames = with(&[&get(1, &vec![field(b"x-big", &[b'a'; 130_000])]), &get_3]);
      let step = |frames: &[u8], ms: u64| {
        Step::new(frames)
          .responses(0)
          .wait(Duration::from_millis(ms))
      };
      vec![step(&frames[.. 20000], 200), step(&frames[20000 ..], 1300)]
    }),
  ]);
  // The limits: 100 headers, the pseudo-headers and each cookie among them, and 60 KiB of names
  // and values, of which a cookie's name is none.
  let limit = |ok: bool, fields: Fields| {
    if ok {
      soon(with(&[&get(1, &fields)]))
    } else {
      soon(with(&[&get(1, &fields), &get_3]))
    }
  };
  let trailer_limit = |ok: bool, fields: Fields| {
    if ok {
      soon(with(&[&post_1, &data, &trailers(true, &fields)]))
    } else {
      soon(with(&[&post_1, &data, &trailers(true, &fields), &get_3]))
    }
  };
  let mut cookies_and_headers = cookies(50);
  cookies_and_headers.extend(many(47));
  defaults.extend([
    ("h2_headers_at_the_limit", limit(true, many(96))),
    ("h2_headers_over_the_limit", limit(false, many(97))),
    (
      "h2_header_bytes_at_the_limit",
      limit(true, vec![field(b"x-big", &[b'a'; 61_383])]),
    ),
    (
      "h2_header_bytes_over_the_limit",
      limit(false, vec![field(b"x-big", &[b'a'; 61_384])]),
    ),
    ("h2_cookies_at_the_limit", limit(true, cookies(96))),
    ("h2_cookies_over_the_limit", limit(false, cookies(97))),
    (
      "h2_cookies_and_headers_over_the_limit",
      limit(false, cookies_and_headers),
    ),
    (
      "h2_cookie_bytes_at_the_limit",
      limit(true, vec![field(b"cookie", &[b'a'; 61_388])]),
    ),
    (
      "h2_cookie_bytes_over_the_limit",
      limit(false, vec![field(b"cookie", &[b'a'; 61_389])]),
    ),
    ("h2_trailers_at_the_limit", trailer_limit(true, many(100))),
    (
      "h2_trailers_over_the_limit",
      trailer_limit(false, many(101)),
    ),
    (
      "h2_trailer_bytes_at_the_limit",
      trailer_limit(true, vec![field(b"x-big", &[b'a'; 61_435])]),
    ),
    (
      "h2_trailer_bytes_over_the_limit",
      trailer_limit(false, vec![field(b"x-big", &[b'a'; 61_436])]),
    ),
  ]);
  // What Envoy's codec takes.
  let taken: Vec<(&str, Vec<u8>)> = vec![
    (
      "host_without_authority",
      request(b"GET", b"http", b"/echo", b"", &[(b"host", b"example.com")]),
    ),
    ("host_beside_authority", echo(&[(b"host", b"example.com")])),
    (
      "host_that_differs_from_authority",
      echo(&[(b"host", b"other.com")]),
    ),
    ("empty_value", echo(&[(b"x-e", b"")])),
    ("te_of_another_case", echo(&[(b"te", b"Trailers")])),
    (
      "options_for_a_star",
      request(b"OPTIONS", b"http", b"*", b"example.com", &[]),
    ),
    (
      "scheme_that_is_not_http",
      request(b"GET", b"ftp", b"/echo", b"example.com", &[]),
    ),
    (
      "scheme_in_upper_case",
      request(b"GET", b"HTTP", b"/echo", b"example.com", &[]),
    ),
    (
      "method_in_lower_case",
      request(b"get", b"http", b"/echo", b"example.com", &[]),
    ),
    (
      "path_with_high_bytes",
      request(b"GET", b"http", b"/echo\xc3\xa9", b"example.com", &[]),
    ),
    (
      "path_with_a_fragment",
      request(b"GET", b"http", b"/echo#frag", b"example.com", &[]),
    ),
    ("value_with_high_bytes", echo(&[(b"x-v", b"\xc3\xa9")])),
    ("value_with_a_tab", echo(&[(b"x-v", b"a\tb")])),
    ("value_within_spaces", echo(&[(b"x-v", b" a ")])),
    ("content_length_of_zero", echo(&[(b"content-length", b"0")])),
    (
      "headers_envoy_keeps_one_value_of",
      echo(&[
        (b"cache-control", b"a"),
        (b"x-o", b"1"),
        (b"cache-control", b"b"),
        (b"x-o", b"2"),
      ]),
    ),
    ("header_with_an_underscore", echo(&[(b"x_u", b"1")])),
    (
      "connect",
      h2_headers(
        1,
        true,
        &h2_block(&[(b":method", b"CONNECT"), (b":authority", b"example.com:80")]),
      ),
    ),
  ];
  defaults.extend(
    taken
      .into_iter()
      .map(|(n, frames)| (name(format!("h2_takes_{n}")), soon(with(&[&frames])))),
  );

  // What is no HTTP ends its stream alone where the configuration says so, and the request
  // after it is served.
  let refused: Vec<(&str, Vec<u8>)> = vec![
    ("upper_case_name", upper(1)),
    ("empty_name", echo(&[(b"", b"v")])),
    ("name_with_high_bytes", echo(&[(b"x-\xc3\xa9", b"1")])),
    ("name_with_a_colon", echo(&[(b"x:y", b"1")])),
    ("value_with_a_delete", echo(&[(b"x-v", b"a\x7fb")])),
    ("value_with_a_carriage_return", echo(&[(b"x-v", b"a\rb")])),
    (
      "te_of_more_than_trailers",
      echo(&[(b"te", b"trailers, deflate")]),
    ),
    ("keep_alive", echo(&[(b"keep-alive", b"timeout=5")])),
    (
      "proxy_connection",
      echo(&[(b"proxy-connection", b"keep-alive")]),
    ),
    (
      "transfer_encoding",
      echo(&[(b"transfer-encoding", b"chunked")]),
    ),
    ("upgrade", echo(&[(b"upgrade", b"h2c")])),
    ("connection", echo(&[(b"connection", b"close")])),
    (
      "content_length_twice",
      echo(&[(b"content-length", b"0"), (b"content-length", b"0")]),
    ),
    (
      "content_lengths_that_differ",
      echo(&[(b"content-length", b"0"), (b"content-length", b"1")]),
    ),
    (
      "content_length_with_a_sign",
      echo(&[(b"content-length", b"+0")]),
    ),
    ("content_length_list", echo(&[(b"content-length", b"0, 0")])),
    (
      "content_length_without_a_body",
      echo(&[(b"content-length", b"3")]),
    ),
    ("host_twice", echo(&[(b"host", b"a"), (b"host", b"a")])),
    ("host_with_userinfo", echo(&[(b"host", b"u@example.com")])),
    ("status", echo(&[(b":status", b"200")])),
    ("protocol", echo(&[(b":protocol", b"websocket")])),
    (
      "pseudo_header_after_a_header",
      echo(&[(b"x", b"1"), (b":path", b"/b")]),
    ),
    (
      "path_twice",
      request(b"GET", b"http", b"/echo", b"h", &[(b":path", b"/echo")]),
    ),
    (
      "authority_twice",
      request(b"GET", b"http", b"/echo", b"h", &[(b":authority", b"h")]),
    ),
    (
      "path_without_a_slash",
      request(b"GET", b"http", b"echo", b"example.com", &[]),
    ),
    (
      "star_path_of_a_get",
      request(b"GET", b"http", b"*", b"example.com", &[]),
    ),
    (
      "path_with_a_space",
      request(b"GET", b"http", b"/a b", b"example.com", &[]),
    ),
    (
      "scheme_with_a_space",
      request(b"GET", b"ht tp", b"/echo", b"example.com", &[]),
    ),
    (
      "method_with_a_space",
      request(b"G T", b"http", b"/echo", b"example.com", &[]),
    ),
    (
      "empty_method",
      request(b"", b"http", b"/echo", b"example.com", &[]),
    ),
    (
      "authority_with_a_space",
      request(b"GET", b"http", b"/echo", b"exa mple", &[]),
    ),
    (
      "authority_with_userinfo",
      request(b"GET", b"http", b"/echo", b"user@example.com", &[]),
    ),
    ("no_path", no_path(1)),
    ("no_authority", h2_headers(1, true, &[0x82, 0x86, 0x84])),
    (
      "connect_with_a_path",
      request(b"CONNECT", b"http", b"/", b"example.com:80", &[]),
    ),
  ];
  let mut stream_errors: Vec<Case> = refused
    .into_iter()
    .map(|(n, frames)| {
      (
        name(format!("h2_stream_error_for_{n}")),
        soon(with(&[&frames, &get_3])),
      )
    })
    .collect();
  stream_errors.extend([
    (
      "h2_stream_error_with_a_request_going",
      soon(with(&[&post_1, &upper(3), &h2_request(5, false)])),
    ),
    (
      "h2_stream_error_for_an_invalid_trailer",
      soon(with(&[&post_1, &data, &bad_trailers, &get_3])),
    ),
    (
      "h2_stream_error_for_trailers_that_do_not_end_the_stream",
      soon(with(&[&post_1, &data, &open_trailers, &get_3])),
    ),
    (
      "h2_stream_error_for_a_host_trailer_after_a_host",
      soon(with(&[
        &h2_request_with(1, true, &[(b"host", b"example.com")]),
        &data,
        &trailers(true, &vec![field(b"host", b"example.com")]),
        &get_3,
      ])),
    ),
    (
      "h2_stream_error_for_a_content_length_trailer_that_is_wrong",
      soon(with(&[
        &post_1,
        &data,
        &trailers(true, &vec![field(b"content-length", b"3")]),
        &get_3,
      ])),
    ),
    // A limit is no matter of HTTP.
    (
      "h2_stream_error_leaves_the_limits_as_they_are",
      soon(with(&[&get(1, &many(97)), &get_3])),
    ),
  ]);

  // Headers with an underscore in their names.
  let mut dropped_many = many(96);
  dropped_many.extend((0 .. 5).map(|i| (format!("x_u{i}").into_bytes(), b"v".to_vec())));
  let mut dropped_over = many(97);
  dropped_over.push(field(b"x_u", b"v"));
  let underscore_then_invalid = vec![field(b"x_u", b"v"), field(b"X-Up", b"1")];
  let invalid_then_underscore = vec![field(b"X-Up", b"1"), field(b"x_u", b"v")];
  let mut count_then_underscore = many(97);
  count_then_underscore.push(field(b"x_u", b"v"));
  let mut underscore_no_path = vec![0x82, 0x86, 0x01, 0x01, b'h'];
  underscore_no_path.extend(h2_block(&[(b"x_u", b"v")]));
  let post_with_underscore = h2_request_with(1, true, &[(b"x_u", b"1")]);
  let underscore_trailers = trailers(true, &vec![field(b"x_t", b"1"), field(b"x-t", b"2")]);

  vec![
    (Additions::default(), defaults),
    (
      Additions {
        hcm: "stream_error_on_invalid_http_message: true",
        ..Additions::default()
      },
      stream_errors,
    ),
    (
      Additions {
        hcm: "http2_protocol_options: {override_stream_error_on_invalid_http_message: true}",
        ..Additions::default()
      },
      vec![
        (
          "h2_stream_error_of_the_codec_s_own_option",
          soon(with(&[&upper(1), &get_3])),
        ),
        (
          "h2_stream_error_of_the_codec_s_own_option_without_a_path",
          soon(with(&[&no_path(1), &get_3])),
        ),
      ],
    ),
    (
      Additions {
        hcm: "stream_error_on_invalid_http_message: true\nhttp2_protocol_options: \
              {override_stream_error_on_invalid_http_message: false}",
        ..Additions::default()
      },
      vec![(
        "h2_stream_error_the_codec_s_own_option_turns_off",
        late(with(&[&upper(1), &get_3])),
      )],
    ),
    (
      Additions {
        common: ", max_headers_count: 6",
        hcm: "max_request_headers_kb: 1",
        ..Additions::default()
      },
      vec![
        ("h2_headers_at_the_limit_set", limit(true, many(2))),
        ("h2_headers_over_the_limit_set", limit(false, many(3))),
        (
          "h2_header_bytes_at_the_limit_set",
          limit(true, vec![field(b"x-big", &[b'a'; 967])]),
        ),
        (
          "h2_header_bytes_over_the_limit_set",
          limit(false, vec![field(b"x-big", &[b'a'; 968])]),
        ),
        (
          "h2_trailers_over_the_limit_set",
          trailer_limit(false, many(7)),
        ),
        // The request's cookies count with its trailers.
        (
          "h2_trailers_over_the_limit_set_with_the_request_s_cookie",
          soon(with(&[
            &h2_request_with(1, true, &[(b"cookie", b"a=b")]),
            &data,
            &trailers(true, &many(6)),
            &get_3,
          ])),
        ),
      ],
    ),
    (
      Additions {
        common: ", headers_with_underscores_action: DROP_HEADER",
        ..Additions::default()
      },
      vec![
        // One that is dropped counts toward no limit.
        (
          "h2_drops_headers_with_underscores",
          soon(with(&[&get(1, &dropped_many)])),
        ),
        (
          "h2_drops_a_header_with_an_underscore_however_long",
          soon(with(&[&get(1, &vec![field(b"x_big", &[b'a'; 62_000])])])),
        ),
        (
          "h2_drops_a_header_with_an_underscore_after_too_many",
          soon(with(&[&get(1, &dropped_over), &get_3])),
        ),
        (
          "h2_drops_a_header_with_an_underscore_before_an_invalid_one",
          late(with(&[&get(1, &underscore_then_invalid), &get_3])),
        ),
        (
          "h2_drops_no_authority_with_an_underscore",
          soon(with(&[&request(
            b"GET",
            b"http",
            b"/echo",
            b"a_b.example.com",
            &[],
          )])),
        ),
        (
          "h2_drops_trailers_with_underscores",
          soon(with(&[&post_1, &data, &underscore_trailers])),
        ),
        // The stream keeps what the codec said of it.
        (
          "h2_drops_a_header_with_an_underscore_of_a_request_the_client_resets",
          vec![
            Step::new(&with(&[&post_with_underscore]))
              .responses(0)
              .wait(Duration::from_millis(200)),
            Step::new(&h2_frame(3, 0, 1, &8u32.to_be_bytes()))
              .responses(0)
              .wait(Duration::from_millis(300)),
          ],
        ),
        (
          "h2_drops_a_header_with_an_underscore_of_a_request_the_client_leaves",
          soon(with(&[&post_with_underscore])),
        ),
      ],
    ),
    (
      Additions {
        common: ", headers_with_underscores_action: REJECT_REQUEST",
        ..Additions::default()
      },
      vec![
        (
          "h2_rejects_a_header_with_an_underscore",
          soon(with(&[
            &h2_request_with(1, false, &[(b"x_u", b"1")]),
            &get_3,
          ])),
        ),
        (
          "h2_rejects_a_header_with_an_underscore_with_a_request_going",
          soon(with(&[
            &post_1,
            &h2_request_with(3, false, &[(b"x_u", b"1")]),
            &h2_request(5, false),
          ])),
        ),
        (
          "h2_rejects_a_header_with_an_underscore_before_an_invalid_one",
          soon(with(&[&get(1, &underscore_then_invalid), &get_3])),
        ),
        (
          "h2_rejects_no_header_with_an_underscore_after_an_invalid_one",
          late(with(&[&get(1, &invalid_then_underscore), &get_3])),
        ),
        (
          "h2_rejects_no_header_with_an_underscore_after_too_many",
          soon(with(&[&get(1, &count_then_underscore), &get_3])),
        ),
        (
          "h2_rejects_a_header_with_an_underscore_of_a_request_without_a_path",
          soon(with(&[&h2_headers(1, true, &underscore_no_path), &get_3])),
        ),
        (
          "h2_rejects_a_trailer_with_an_underscore",
          soon(with(&[&post_1, &data, &underscore_trailers, &get_3])),
        ),
      ],
    ),
  ]
}

/// Header blocks that come in pieces: a stream is Envoy's from the head of its `HEADERS` frame,
/// and nghttp2 reads each header as it comes.
fn http2_block_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let with = |frames: &[&[u8]]| {
    let mut all = h2_hello();
    all.extend(frames.concat());
    all
  };
  let step = |bytes: &[u8], ms: u64| {
    Step::new(bytes)
      .responses(0)
      .wait(Duration::from_millis(ms))
  };
  // The pseudo-headers of a GET for /echo.
  let mut pseudo = vec![0x82, 0x86, 0x04, 0x05];
  pseudo.extend(b"/echo");
  pseudo.extend([0x01, 0x0b]);
  pseudo.extend(b"example.com");
  // A HEADERS frame that ends its stream and not its block, and a CONTINUATION frame.
  let open = |stream: u32, block: &[u8]| h2_frame(1, 0x1, stream, block);
  let cont =
    |stream: u32, end: bool, block: &[u8]| h2_frame(9, if end { 0x4 } else { 0 }, stream, block);
  let post_1 = h2_request(1, true);
  let get_3 = h2_request(3, false);
  let get_5 = h2_request(5, false);
  let data = h2_frame(0, 0, 1, b"hi");
  let ok = h2_block(&[(b"x-a", b"1")]);
  let bad = h2_block(&[(b"X-A", b"1")]);
  let many: Vec<u8> = (0 .. 101)
    .flat_map(|i| h2_block(&[(format!("x-h{i}").as_bytes(), b"v")]))
    .collect();
  // 300 headers of a thousand bytes each.
  let large: Vec<u8> = (0 .. 300)
    .flat_map(|i| h2_block(&[(format!("x-h{i}").as_bytes(), &[b'a'; 1000][..])]))
    .collect();
  let whole = |stream: u32, rest: &[u8]| {
    let mut b = pseudo.clone();
    b.extend_from_slice(rest);
    h2_headers(stream, true, &b)
  };
  let value = |stream: u32, n: usize| whole(stream, &h2_block(&[(b"x-big", &vec![b'a'; n][..])]));
  // The first frame, whole, and some of the next, then the rest once a proxy has acted on the
  // start.
  let in_two = |frames: Vec<u8>| vec![step(&frames[.. 20000], 200), step(&frames[20000 ..], 1300)];
  // A request in a HEADERS frame and `n` CONTINUATION frames, a byte of a value in each.
  let split = |stream: u32, n: usize| {
    let mut first = pseudo.clone();
    first.extend([0x00, 0x03]);
    first.extend(b"x-s");
    let coded = h2_string(&vec![b'a'; n]);
    first.extend(coded[.. coded.len() - n].to_vec());
    let mut frames = open(stream, &first);
    for i in 0 .. n {
      frames.extend(cont(stream, i + 1 == n, b"a"));
    }
    frames
  };
  let full = whole(1, &ok);
  let cut = full.len() - 3;
  // A HEADERS frame with a priority, which comes before its block.
  let mut priority = vec![0, 0, 0, 0, 16];
  priority.extend(&pseudo);
  let prioritized = h2_frame(1, 0x25, 1, &priority);
  let trailers = h2_frame(1, 0x1, 1, &ok);
  let rest_and_get = |rest: &[u8]| [rest, &get_3[..]].concat();
  let defaults: Vec<Case> = vec![
    // The stream begins with its first frame: the request headers timeout answers it, and
    // what is left of its block is read for the next request's sake.
    (
      "h2_block_left_open_times_out",
      vec![
        step(&with(&[&open(1, &pseudo)]), 800),
        step(&rest_and_get(&cont(1, true, &ok)), 300),
      ],
    ),
    (
      "h2_block_in_two_frames",
      vec![
        step(&with(&[&open(1, &pseudo)]), 100),
        step(&cont(1, true, &ok), 300),
      ],
    ),
    (
      "h2_block_left_open_then_close",
      vec![step(&with(&[&open(1, &pseudo)]), 100)],
    ),
    (
      "h2_headers_frame_cut_times_out",
      vec![
        step(&with(&[&full[.. cut]]), 800),
        step(&rest_and_get(&full[cut ..]), 300),
      ],
    ),
    (
      "h2_headers_frame_cut_then_close",
      vec![step(&with(&[&full[.. cut]]), 100)],
    ),
    (
      "h2_headers_frame_head_alone_times_out",
      vec![
        step(&with(&[&full[.. 9]]), 800),
        step(&rest_and_get(&full[9 ..]), 300),
      ],
    ),
    (
      "h2_headers_frame_head_alone_then_close",
      vec![step(&with(&[&full[.. 9]]), 100)],
    ),
    // The stream begins once the priority is in, not before.
    (
      "h2_headers_frame_cut_in_its_priority",
      vec![
        step(&with(&[&prioritized[.. 12]]), 800),
        step(&prioritized[12 ..], 300),
      ],
    ),
    (
      "h2_headers_frame_cut_after_its_priority_times_out",
      vec![
        step(&with(&[&prioritized[.. 15]]), 800),
        step(&rest_and_get(&prioritized[15 ..]), 300),
      ],
    ),
    // A header that is not HTTP ends the connection as it comes.
    (
      "h2_block_invalid_header_in_first_frame",
      vec![step(
        &with(&[&open(1, &[&pseudo[..], &bad[..]].concat())]),
        1500,
      )],
    ),
    (
      "h2_block_invalid_header_in_first_frame_with_a_request_going",
      vec![step(
        &with(&[&post_1, &open(3, &[&pseudo[..], &bad[..]].concat())]),
        1500,
      )],
    ),
    (
      "h2_block_invalid_header_in_continuation",
      vec![
        step(&with(&[&open(1, &pseudo)]), 100),
        step(&cont(1, false, &bad), 1500),
      ],
    ),
    // A header over a limit resets the stream as it comes, and the rest is not looked at.
    (
      "h2_block_over_a_limit_in_first_frame",
      vec![
        step(&with(&[&open(1, &[&pseudo[..], &many[..]].concat())]), 200),
        step(&rest_and_get(&cont(1, true, &ok)), 300),
      ],
    ),
    (
      "h2_block_over_a_limit_then_invalid_header",
      vec![
        step(&with(&[&open(1, &[&pseudo[..], &many[..]].concat())]), 200),
        step(&rest_and_get(&cont(1, true, &bad)), 300),
      ],
    ),
    (
      "h2_block_far_over_the_limit",
      vec![step(&with(&[&whole(1, &large), &get_3]), 300)],
    ),
    (
      "h2_block_far_over_the_limit_with_a_request_going",
      vec![step(&with(&[&post_1, &whole(3, &large), &get_5]), 300)],
    ),
    // Another frame while the block is open.
    (
      "h2_block_left_open_then_ping",
      vec![step(
        &with(&[&open(1, &pseudo), &h2_frame(6, 0, 0, &[0; 8])]),
        1500,
      )],
    ),
    (
      "h2_block_left_open_then_ping_with_a_request_going",
      vec![step(
        &with(&[&post_1, &open(3, &pseudo), &h2_frame(6, 0, 0, &[0; 8])]),
        1500,
      )],
    ),
    // Frames with nothing in them count against the stream their block began.
    (
      "h2_block_in_empty_continuation_frames",
      vec![step(
        &with(&[
          &open(1, &pseudo),
          &cont(1, false, &[]),
          &cont(1, false, &[]),
          &cont(1, true, &[]),
        ]),
        1500,
      )],
    ),
    // Trailers have no timeout of their own.
    (
      "h2_trailers_left_open",
      vec![
        step(&with(&[&post_1, &data, &trailers]), 800),
        step(&cont(1, true, &ok), 300),
      ],
    ),
    (
      "h2_trailers_in_two_frames",
      vec![
        step(&with(&[&post_1, &data, &trailers]), 100),
        step(&cont(1, true, &ok), 300),
      ],
    ),
    (
      "h2_trailers_invalid_header_in_first_frame",
      vec![step(
        &with(&[&post_1, &data, &h2_frame(1, 0x1, 1, &bad)]),
        1500,
      )],
    ),
    // A name or a value longer than nghttp2 takes ends the connection once its length is read.
    // The frame with the length is in a first write, and the rest goes once the connection has
    // ended: how much of one write a proxy reads before it ends the connection is a matter of
    // timing.
    (
      "h2_block_value_of_65536_bytes",
      vec![step(&with(&[&value(1, 65_536), &get_3]), 300)],
    ),
    (
      "h2_block_value_of_65537_bytes",
      in_two(with(&[&value(1, 65_537), &get_3])),
    ),
    (
      "h2_block_value_of_300000_bytes",
      in_two(with(&[&value(1, 300_000), &get_3])),
    ),
    (
      "h2_block_name_of_70000_bytes",
      in_two(with(&[
        &whole(1, &h2_block(&[(&[b'a'; 70_000][..], b"v")])),
        &get_3,
      ])),
    ),
    // nghttp2 reads 512 CONTINUATION frames of a block.
    (
      "h2_block_in_300_continuation_frames",
      vec![step(&with(&[&split(1, 300)]), 300)],
    ),
    (
      "h2_block_in_512_continuation_frames",
      vec![step(&with(&[&split(1, 512)]), 300)],
    ),
    (
      "h2_block_in_513_continuation_frames",
      vec![step(&with(&[&split(1, 513), &get_3]), 1500)],
    ),
    (
      "h2_block_in_600_continuation_frames_with_a_request_going",
      vec![step(&with(&[&post_1, &split(3, 600), &get_5]), 1500)],
    ),
  ];
  vec![
    (Additions::default(), defaults),
    (
      Additions {
        hcm: "stream_error_on_invalid_http_message: true",
        ..Additions::default()
      },
      vec![
        (
          "h2_stream_error_block_invalid_header_in_first_frame",
          vec![
            step(&with(&[&open(1, &[&pseudo[..], &bad[..]].concat())]), 200),
            step(&rest_and_get(&cont(1, true, &ok)), 300),
          ],
        ),
        (
          "h2_stream_error_block_invalid_header_in_both_frames",
          vec![
            step(&with(&[&open(1, &[&pseudo[..], &bad[..]].concat())]), 200),
            step(&rest_and_get(&cont(1, true, &bad)), 300),
          ],
        ),
        (
          "h2_stream_error_trailers_invalid_header_in_first_frame",
          vec![
            step(&with(&[&post_1, &data, &h2_frame(1, 0x1, 1, &bad)]), 200),
            step(&rest_and_get(&cont(1, true, &ok)), 300),
          ],
        ),
      ],
    ),
    // A client sends frames as large as a custom `SETTINGS_MAX_FRAME_SIZE` once it acknowledged
    // it, and not before.
    (
      Additions {
        hcm: "http2_protocol_options: {custom_settings_parameters: [{identifier: 153, value: 1}, \
              {identifier: 5, value: 32768}]}",
        ..Additions::default()
      },
      vec![
        (
          "h2_custom_max_frame_size_before_its_ack",
          vec![step(
            &with(&[&post_1, &h2_frame(0, 1, 1, &[b'a'; 20_000])]),
            300,
          )],
        ),
        (
          "h2_custom_max_frame_size_after_its_ack",
          vec![step(
            &with(&[
              &h2_frame(4, 1, 0, &[]),
              &post_1,
              &h2_frame(0, 1, 1, &[b'a'; 20_000]),
            ]),
            300,
          )],
        ),
      ],
    ),
    // A stream over what the connection takes is refused at its first frame.
    (
      Additions {
        hcm: "http2_protocol_options: {max_concurrent_streams: 1}",
        ..Additions::default()
      },
      vec![
        (
          "h2_block_of_a_refused_stream",
          vec![
            step(&with(&[&post_1, &open(3, &pseudo)]), 200),
            step(
              &[&cont(3, true, &ok)[..], &h2_frame(0, 1, 1, b"hi")[..]].concat(),
              300,
            ),
            step(&get_5, 300),
          ],
        ),
        (
          "h2_block_of_a_refused_stream_with_an_invalid_header",
          vec![
            step(
              &with(&[&post_1, &open(3, &[&pseudo[..], &bad[..]].concat())]),
              200,
            ),
            step(
              &[&cont(3, true, &ok)[..], &h2_frame(0, 1, 1, b"hi")[..]].concat(),
              300,
            ),
            step(&get_5, 300),
          ],
        ),
      ],
    ),
  ]
}

/// Frames that break HTTP/2, which the client of the other HTTP/2 cases cannot send.
fn http2_frame_cases() -> Vec<Case> {
  // The client reads nothing until it has waited, and then until the connection closes or is
  // quiet. Envoy closes a connection whose client broke the protocol after its delay.
  let soon = |frames: Vec<u8>| {
    vec![Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(100))]
  };
  let late = |frames: Vec<u8>| {
    vec![Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(1500))]
  };
  let with = |frames: &[&[u8]]| {
    let mut all = h2_hello();
    all.extend(frames.concat());
    all
  };
  let (post_1, post_3, post_5) = (
    h2_request(1, true),
    h2_request(3, true),
    h2_request(5, true),
  );
  let get_1 = h2_request(1, false);
  let data_on_the_connection = h2_frame(0, 0, 0, b"a");
  let short_ping = h2_frame(6, 0, 0, &[0; 7]);
  vec![
    ("h2_protocol_error", late(with(&[&data_on_the_connection]))),
    (
      "h2_protocol_error_keeps_the_connection_for_the_delay",
      soon(with(&[&data_on_the_connection])),
    ),
    (
      "h2_protocol_error_with_a_request_going",
      late(with(&[&post_1, &data_on_the_connection])),
    ),
    (
      "h2_protocol_error_with_requests_going",
      late(with(&[&post_1, &post_3, &post_5, &data_on_the_connection])),
    ),
    (
      "h2_protocol_error_after_a_response",
      late(with(&[&get_1, &post_3, &short_ping])),
    ),
    (
      "h2_frame_of_a_wrong_size_with_a_request_going",
      late(with(&[&post_1, &short_ping])),
    ),
  ]
}

/// What a client does not read: Envoy's codec counts the frames it wrote that the connection has
/// yet to write to its socket, and ends a connection that holds too many of them, or too many
/// answers to the client's own frames.
fn outbound_flood_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let step = |frames: Vec<u8>, ms: u64| {
    Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(ms))
  };
  // A connection that goes on is left before it is idle; one that Envoy closes, after the delay
  // Envoy closes it with.
  let (soon, late) = (300, 1500);
  // The frames once the first ones of the connection were written, which count no more.
  let then = |frames: Vec<u8>, ms: u64| vec![step(h2_hello(), 300), step(frames, ms)];
  let with = |frames: &[&[u8]]| [h2_hello(), frames.concat()].concat();
  let ping = |n: usize| h2_frame(6, 0, 0, &[7; 8]).repeat(n);
  // Requests on the streams from `first`, each of which a route answers itself.
  let direct = |first: u32, n: u32| {
    (0 .. n)
      .flat_map(|i| h2_get(first + 2 * i, "/direct"))
      .collect::<Vec<u8>>()
  };
  let refused = |n: u32| {
    (0 .. n)
      .flat_map(|i| h2_request(3 + 2 * i, false))
      .collect::<Vec<u8>>()
  };
  let post_1 = h2_request(1, true);
  const DIRECT: &str = "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                        routes:\n    - match: {prefix: \"/direct\"}\n      direct_response: \
                        {status: 200, body: {inline_string: \"direct\"}}\n    - match: {prefix: \
                        \"/\"}\n      route: {cluster: backend}";
  vec![
    // A thousand answers by default, of which the acknowledgement of the client's `SETTINGS` is
    // one.
    (
      Additions::default(),
      vec![
        (
          "h2_answers_to_pings_at_the_limit",
          vec![step(with(&[&ping(999)]), soon)],
        ),
        (
          "h2_answers_to_pings_over_the_limit",
          vec![step(with(&[&ping(1000)]), late)],
        ),
        (
          "h2_answers_to_pings_over_the_limit_with_a_request_going",
          vec![step(with(&[&post_1, &ping(1000)]), late)],
        ),
        // What the connection wrote meanwhile does not wait.
        (
          "h2_answers_to_pings_that_were_written",
          vec![step(with(&[&ping(600)]), soon), step(ping(600), soon)],
        ),
      ],
    ),
    (
      Additions {
        hcm: "http2_protocol_options: {max_outbound_control_frames: 10}",
        ..Additions::default()
      },
      vec![
        ("h2_answers_to_pings_at_the_limit_set", then(ping(10), soon)),
        (
          "h2_answers_to_pings_over_the_limit_set",
          then(ping(11), late),
        ),
        (
          "h2_answers_to_pings_over_the_limit_set_with_a_request_going",
          then([post_1.clone(), ping(11)].concat(), late),
        ),
      ],
    ),
    // The resets of streams count as answers.
    (
      Additions {
        hcm: "http2_protocol_options: {max_outbound_control_frames: 10, max_concurrent_streams: 1}",
        ..Additions::default()
      },
      vec![
        (
          "h2_resets_of_refused_streams_at_the_limit",
          then([post_1.clone(), refused(10)].concat(), soon),
        ),
        (
          "h2_resets_of_refused_streams_over_the_limit",
          then([post_1.clone(), refused(11)].concat(), late),
        ),
      ],
    ),
    // Frames of every kind: a response a route gives is two.
    (
      Additions {
        hcm: "http2_protocol_options: {max_outbound_frames: 6}",
        routes: DIRECT,
        ..Additions::default()
      },
      vec![
        ("h2_frames_at_the_limit", then(direct(1, 3), soon)),
        ("h2_frames_over_the_limit", then(direct(1, 4), late)),
        (
          "h2_frames_over_the_limit_with_a_request_going",
          then([post_1.clone(), direct(3, 4)].concat(), late),
        ),
        ("h2_frames_that_answer_at_the_limit", then(ping(6), soon)),
        ("h2_frames_that_answer_over_the_limit", then(ping(7), late)),
      ],
    ),
    // A response from upstream is written as it comes, not as the client's frames are handled:
    // Envoy's codec then closes the connection at once.
    (
      Additions {
        hcm: "http2_protocol_options: {max_outbound_frames: 3}",
        ..Additions::default()
      },
      vec![
        (
          "h2_frames_of_a_response_over_the_limit",
          then(h2_get(1, "/medium"), late),
        ),
        (
          "h2_frames_of_a_response_over_the_limit_with_a_request_going",
          then([post_1, h2_get(3, "/medium")].concat(), late),
        ),
        (
          "h2_frames_of_a_response_under_the_limit",
          then(h2_get(1, "/echo"), soon),
        ),
      ],
    ),
  ]
}

/// Streams that a client resets as soon as it opens them, of which Envoy's connection manager
/// takes so many before it resets the connection.
fn premature_reset_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let with = |frames: &[&[u8]]| {
    let mut all = h2_hello();
    all.extend(frames.concat());
    all
  };
  // `n` requests from the stream `from` on, each reset after it.
  let resets = |from: u32, n: u32| {
    let mut frames = Vec::new();
    for i in 0 .. n {
      let stream = from + 2 * i;
      frames.extend(h2_request(stream, true));
      frames.extend(h2_frame(3, 0, stream, &8u32.to_be_bytes()));
    }
    frames
  };
  let step = |frames: Vec<u8>, ms: u64| {
    Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(ms))
  };
  let late = |frames: Vec<u8>| vec![step(frames, 1500)];
  // Twelve requests that are answered, one after another, then `n` that are reset and one more.
  let after_twelve = |n: u32| {
    let mut steps: Vec<Step> = (0 .. 12)
      .map(|i| {
        let mut frames = if i == 0 { h2_hello() } else { Vec::new() };
        frames.extend(h2_request(1 + 2 * i, false));
        step(frames, 100)
      })
      .collect();
    let mut frames = resets(25, n);
    frames.extend(h2_request(25 + 2 * n, false));
    steps.push(step(frames, 1500));
    steps
  };
  // Two requests that get no response and are reset after `ms`, then one more.
  let lived = |ms: u64| {
    vec![
      step(with(&[&h2_get(1, "/never"), &h2_get(3, "/never")]), ms),
      step(
        [
          h2_frame(3, 0, 1, &8u32.to_be_bytes()),
          h2_frame(3, 0, 3, &8u32.to_be_bytes()),
          h2_request(5, false),
        ]
        .concat(),
        500,
      ),
    ]
  };
  let plain = Additions {
    routes:
      "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    routes:\n    - \
       match: {prefix: \"/\"}\n      route: {cluster: backend}",
    plain: true,
    ..Additions::default()
  };
  vec![
    // Half of five hundred streams by default, before as many ended.
    (
      plain,
      vec![
        (
          "h2_resets_under_the_limit",
          late(with(&[&resets(1, 249), &h2_request(499, false)])),
        ),
        ("h2_resets_at_the_limit", late(with(&[&resets(1, 250)]))),
        (
          "h2_resets_at_the_limit_and_more",
          late(with(&[&resets(1, 250), &h2_request(501, false)])),
        ),
      ],
    ),
    (
      Additions {
        runtime: "{overload.premature_reset_total_stream_count: 10}",
        ..Additions::default()
      },
      vec![
        (
          "h2_resets_under_the_limit_set",
          late(with(&[&resets(1, 4), &h2_request(9, false)])),
        ),
        ("h2_resets_at_the_limit_set", late(with(&[&resets(1, 5)]))),
        (
          "h2_resets_at_the_limit_set_and_more",
          late(with(&[&resets(1, 5), &h2_request(11, false)])),
        ),
        (
          "h2_resets_at_the_limit_set_with_a_request_going",
          late(with(&[&h2_request(1, true), &resets(3, 5)])),
        ),
        // Once as many streams as the limit ended, half of all that ended.
        ("h2_resets_under_half_of_the_streams", after_twelve(11)),
        ("h2_resets_of_half_of_the_streams", after_twelve(12)),
      ],
    ),
    // A stream that lived longer than a second, in whole seconds, is not one reset early.
    (
      Additions {
        runtime: "{overload.premature_reset_total_stream_count: 4}",
        ..Additions::default()
      },
      vec![
        ("h2_resets_of_streams_that_lived_a_second", lived(1100)),
        ("h2_resets_of_streams_that_lived_two_seconds", lived(2100)),
      ],
    ),
  ]
}

/// More frames of a kind than Envoy's codec takes from a client: its flood limits.
fn flood_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let soon = |frames: Vec<u8>| {
    vec![Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(200))]
  };
  // Envoy closes the connection after its delay.
  let late = |frames: Vec<u8>| {
    vec![Step::new(&frames)
      .responses(0)
      .wait(Duration::from_millis(1500))]
  };
  let with = |frames: &[&[u8]]| {
    let mut all = h2_hello();
    all.extend(frames.concat());
    all
  };
  // A response first, then the frames on the same connection.
  let after = |first: Vec<u8>, frames: &[&[u8]]| {
    vec![
      Step::new(&first)
        .responses(0)
        .wait(Duration::from_millis(300)),
      Step::new(&frames.concat())
        .responses(0)
        .wait(Duration::from_millis(1500)),
    ]
  };
  let priority = |n: usize| h2_frame(2, 0, 9, &[0, 0, 0, 0, 15]).repeat(n);
  let update = |n: usize| h2_frame(8, 0, 0, &[0, 0, 0, 1]).repeat(n);
  let (post_1, get_1, get_3) = (
    h2_request(1, true),
    h2_request(1, false),
    h2_request(3, false),
  );
  let end_1 = h2_frame(0, 1, 1, b"hi");
  let empty_1 = h2_frame(0, 0, 1, &[]);
  let echoed = with(&[&post_1, &end_1]);
  vec![
    (
      Additions::default(),
      vec![
        // A hundred `PRIORITY` frames for the connection and for each stream that is open.
        (
          "h2_priority_frames_at_the_limit",
          soon(with(&[&priority(100), &get_1])),
        ),
        (
          "h2_priority_frames_over_the_limit",
          late(with(&[&priority(101), &get_1])),
        ),
        (
          "h2_priority_frames_at_the_limit_with_a_request_going",
          soon(with(&[&post_1, &priority(200), &end_1])),
        ),
        (
          "h2_priority_frames_over_the_limit_with_a_request_going",
          late(with(&[&post_1, &priority(201), &end_1])),
        ),
        // Five `WINDOW_UPDATE` frames, two more for each stream that is open, and twenty more
        // for each `DATA` frame written, of which the response here is two to Envoy's codec.
        (
          "h2_window_updates_at_the_limit",
          soon(with(&[&update(5), &get_1])),
        ),
        (
          "h2_window_updates_over_the_limit",
          late(with(&[&update(6), &get_1])),
        ),
        (
          "h2_window_updates_at_the_limit_with_a_request_going",
          soon(with(&[&post_1, &update(7), &end_1])),
        ),
        (
          "h2_window_updates_over_the_limit_with_a_request_going",
          late(with(&[&post_1, &update(8), &end_1])),
        ),
        (
          "h2_window_updates_at_the_limit_after_a_body",
          after(echoed.clone(), &[&update(45), &get_3]),
        ),
        (
          "h2_window_updates_over_the_limit_after_a_body",
          after(echoed.clone(), &[&update(46), &get_3]),
        ),
        // A stream that closes takes the two it allowed off those counted.
        (
          "h2_window_updates_at_the_limit_after_a_stream_closed",
          after(with(&[&update(5), &get_1]), &[&update(2), &get_3]),
        ),
        (
          "h2_window_updates_over_the_limit_after_a_stream_closed",
          after(with(&[&update(5), &get_1]), &[&update(3), &get_3]),
        ),
      ],
    ),
    // Three requests at once to a cluster of two at most: each holds a unit of the cluster's
    // requests while it awaits its response, and the third overflows.
    (
      Additions {
        routes: "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                 routes:\n    - match: {prefix: \"/\"}\n      route: {cluster: limited}",
        plain: true,
        ..Additions::default()
      },
      vec![(
        "max_requests_limits_the_requests_at_once",
        vec![Step::h2(vec![
          H2Request::get("/slow/1"),
          H2Request::get("/slow/2"),
          H2Request::get("/slow/3"),
        ])],
      )],
    ),
    // The second of two frames with no payload, one after the other. Envoy passes the first to
    // the filters as an empty body and HCM v2 does not, so these have no filter to tell.
    (
      Additions {
        routes: "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                 routes:\n    - match: {prefix: \"/\"}\n      route: {cluster: backend}",
        plain: true,
        ..Additions::default()
      },
      vec![
        (
          "h2_frames_with_no_payload_one_after_another",
          late(with(&[&post_1, &empty_1, &empty_1, &end_1])),
        ),
        (
          "h2_a_frame_with_no_payload",
          soon(with(&[&post_1, &empty_1, &end_1])),
        ),
        (
          "h2_frames_with_no_payload_with_a_ping_between",
          late(with(&[
            &post_1,
            &empty_1,
            &h2_frame(6, 0, 0, &[0; 8]),
            &empty_1,
            &end_1,
          ])),
        ),
      ],
    ),
    (
      Additions {
        hcm: "http2_protocol_options:\n  max_consecutive_inbound_frames_with_empty_payload: 0\n  \
              max_inbound_priority_frames_per_stream: 2\n  \
              max_inbound_window_update_frames_per_data_frame_sent: 1",
        ..Additions::default()
      },
      vec![
        (
          "h2_frame_with_no_payload_when_none_is_allowed",
          late(with(&[&post_1, &empty_1, &end_1])),
        ),
        (
          "h2_priority_frames_at_the_limit_set",
          soon(with(&[&priority(2), &get_1])),
        ),
        (
          "h2_priority_frames_over_the_limit_set",
          late(with(&[&priority(3), &get_1])),
        ),
        (
          "h2_window_updates_at_the_limit_set",
          after(echoed.clone(), &[&update(9), &get_3]),
        ),
        (
          "h2_window_updates_over_the_limit_set",
          after(echoed, &[&update(10), &get_3]),
        ),
      ],
    ),
  ]
}

fn keepalive_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  // The client's connection preface and empty settings, after which it reads nothing.
  let silent = || {
    Step::new(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
      .responses(0)
      .wait(Duration::from_millis(800))
  };
  vec![
    (
      Additions {
        hcm: "http2_protocol_options:\n  connection_keepalive: {interval: 0.1s, timeout: 0.2s}",
        ..Additions::default()
      },
      vec![
        (
          "h2_keepalive_answered",
          vec![Step::h2(vec![H2Request::get("/")])
            .wait(Duration::from_millis(600))
            .awake()],
        ),
        (
          "h2_keepalive_unanswered",
          vec![Step::h2(vec![H2Request::get("/")]).wait(Duration::from_millis(600))],
        ),
      ],
    ),
    (
      Additions {
        hcm: "http2_protocol_options:\n  connection_keepalive: {interval: 0.2s, interval_jitter: \
              {value: 0}, timeout: 0.2s}",
        ..Additions::default()
      },
      vec![("h2_keepalive_silent_client", vec![silent()])],
    ),
    (
      Additions {
        hcm: "http2_protocol_options:\n  connection_keepalive: {timeout: 0.1s}",
        ..Additions::default()
      },
      vec![("h2_keepalive_without_interval", vec![silent()])],
    ),
  ]
}

fn flush_timeout_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  // A response of twenty bytes to a client whose window takes ten.
  let waiting = |path: &str, keep_open: bool, timeout: u64| {
    let request = if path.starts_with("/direct") {
      H2Request::get(path)
    } else {
      H2Request {
        method: "POST".to_string(),
        body: b"0123456789abcdefghij".to_vec(),
        ..H2Request::get(path)
      }
    };
    vec![Step::h2(vec![H2Request {
      authority: "flush.example.com".to_string(),
      keep_open,
      ..request
    }])
    .h2_window(10)
    .h2_timeout(Duration::from_millis(timeout))]
  };
  let hcm = |hcm| Additions {
    hcm,
    ..Additions::default()
  };
  vec![
    (
      hcm("stream_flush_timeout: 0.2s"),
      vec![
        (
          "h2_flush_timeout_resets_a_waiting_response",
          waiting("/echo", false, 1000),
        ),
        (
          "h2_flush_timeout_after_a_direct_response",
          waiting("/direct", false, 1000),
        ),
        (
          "h2_flush_timeout_with_the_request_open",
          waiting("/direct", true, 1000),
        ),
      ],
    ),
    (
      hcm("stream_idle_timeout: 0.2s"),
      vec![(
        "h2_flush_timeout_from_the_stream_idle_timeout",
        waiting("/echo", false, 1000),
      )],
    ),
    (
      Additions::default(),
      vec![(
        "h2_flush_timeout_of_the_route",
        waiting("/fast", false, 1000),
      )],
    ),
    (
      hcm("stream_flush_timeout: 0s\nstream_idle_timeout: 0.2s"),
      vec![("h2_flush_timeout_off", waiting("/echo", false, 600))],
    ),
    (
      // More of the response waits for the client's window than the initial stream window.
      hcm("http2_protocol_options: {initial_stream_window_size: 65535}"),
      vec![(
        "h2_response_backed_up_on_its_window_pauses_the_upstream",
        vec![Step::h2(vec![H2Request {
          authority: "flush.example.com".to_string(),
          ..H2Request::get("/big")
        }])
        .h2_window(10)
        .h2_timeout(Duration::from_millis(500))],
      )],
    ),
  ]
}

/// A Zipkin tracer that reports to the backend's collector, each span as it ends.
const ZIPKIN: &str = "  provider:
    name: envoy.tracers.zipkin
    typed_config:
      \"@type\": type.googleapis.com/envoy.config.trace.v3.ZipkinConfig
      collector_cluster: collector
      collector_endpoint: /spans/STAT_PREFIX
      collector_endpoint_version: HTTP_JSON
";

/// The spans reported to a tracer.
fn span_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  fn spans(tracing: &str) -> Additions<'static> {
    Additions {
      hcm: format!("tracing:\n{ZIPKIN}{tracing}").leak(),
      runtime: "{tracing.zipkin.min_flush_spans: 1}",
      ..Additions::default()
    }
  }
  let at = |path: &str, extra: &str| req(path, &format!("Host: tracing.example.com\r\n{extra}"));
  let retried = |path: &str| req(path, "Host: retries.example.com\r\n");
  let h2 = |path: &str, extra: &[(&str, &str)]| {
    let mut r = H2Request {
      authority: "tracing.example.com".to_string(),
      ..H2Request::get(path)
    };
    for (k, v) in extra {
      r = r.header(k, v);
    }
    Step::h2(vec![r])
  };
  let b3 = "x-b3-traceid: 00000000000000aa\r\nx-b3-spanid: 00000000000000bb\r\nx-b3-sampled: 1\r\n";
  let cases = || -> Vec<Case> {
    vec![
      ("spans_of_a_request", vec![at("/", "")]),
      (
        "spans_of_requests_one_after_another",
        vec![at("/1?q=1", "user-agent: compat\r\n"), at("/2", "")],
      ),
      (
        "spans_with_a_client_trace_id",
        vec![at("/", "x-client-trace-id: abc\r\n")],
      ),
      (
        "spans_with_a_downstream_cluster",
        vec![at(
          "/",
          "x-forwarded-for: 10.0.0.1\r\nx-envoy-downstream-service-cluster: front\r\n",
        )],
      ),
      ("spans_under_a_trace_of_the_client", vec![at("/", b3)]),
      (
        "spans_the_client_does_not_sample",
        vec![at(
          "/",
          "x-b3-traceid: 00000000000000aa\r\nx-b3-spanid: 00000000000000bb\r\nx-b3-sampled: 0\r\n",
        )],
      ),
      (
        "spans_decorated",
        vec![at("/decorated", ""), at("/quiet", ""), at("/named", "")],
      ),
      (
        "spans_named_by_the_client",
        vec![at(
          "/decorated",
          "x-envoy-decorator-operation: client-op\r\n",
        )],
      ),
      ("spans_of_a_direct_response", vec![at("/direct", "")]),
      (
        "spans_a_module_tags_names_and_logs_to",
        vec![
          at("/", "x-span: tag,operation,log,ids,baggage,sampled\r\n"),
          at("/decorated", "x-span: operation,tag\r\n"),
          at("/direct", "x-span: tag,log\r\n"),
        ],
      ),
      (
        "spans_a_module_starts_children_of",
        vec![
          at("/", "x-span: child,ids\r\n"),
          at("/status/503", "x-span: child,tag\r\n"),
        ],
      ),
      (
        "spans_a_module_has_not_sampled",
        vec![
          at("/", "x-span: unsample,sampled\r\n"),
          at("/", "x-span: child,unsample,disable,sampled\r\n"),
          at("/tagged", "x-tag: t\r\nx-span: tag,unsample\r\n"),
        ],
      ),
      (
        "spans_a_module_changes_that_are_not_sampled",
        vec![
          at(
            "/unsampled",
            "x-span: tag,operation,log,ids,child,sampled\r\n",
          ),
          at(
            "/",
            "x-b3-traceid: 00000000000000aa\r\nx-b3-spanid: 00000000000000bb\r\nx-b3-sampled: \
             0\r\nx-span: tag,child,ids,sampled\r\n",
          ),
        ],
      ),
      ("spans_not_sampled", vec![at("/unsampled", "")]),
      (
        "spans_whose_route_changes",
        vec![at("/rerouted", "x-recorder: clear-route-cache\r\n")],
      ),
      (
        "spans_tagged_by_their_route",
        vec![at("/tagged", "x-tag: t\r\n")],
      ),
      (
        "spans_of_a_long_path",
        vec![at("/a/path/longer/than/the/tag?with=a&query=too", "")],
      ),
      (
        "spans_without_a_route",
        vec![req("/", "Host: noroute.example.com\r\n")],
      ),
      ("spans_of_an_upstream_error", vec![at("/status/503", "")]),
      ("spans_of_an_upstream_reset", vec![at("/reset", "")]),
      (
        "spans_of_a_retry",
        vec![retried("/r/policy/fail-first"), retried("/r/reset-first")],
      ),
      (
        "spans_of_retries_that_fail",
        vec![retried("/r/policy/always-503")],
      ),
      (
        "spans_of_a_per_try_timeout",
        vec![retried("/r/per-try/slow-first")],
      ),
      (
        "spans_of_a_grpc_request",
        vec![at(
          "/r/grpc-first",
          "content-type: application/grpc\r\ngrpc-timeout: 5S\r\n",
        )],
      ),
      ("spans_of_response_trailers", vec![at("/trailers/1", "")]),
      (
        "spans_of_a_body",
        vec![Step::new(
          b"POST /echo HTTP/1.1\r\nHost: tracing.example.com\r\ncontent-length: 5\r\n\r\nhello",
        )],
      ),
      ("spans_of_a_head_request", vec![head("/")]),
      ("h2_spans_of_a_request", vec![h2("/", &[])]),
      (
        "h2_spans_tagged_by_their_route",
        vec![h2("/tagged", &[("x-tag", "t")])],
      ),
      (
        "spans_of_a_hedged_request",
        vec![req("/slow-hedge", "Host: example.com\r\n")],
      ),
      (
        "spans_of_an_http2_upstream",
        vec![
          req("/path?q=1", "Host: h2up.example.com\r\n"),
          req("/status/503", "Host: h2up.example.com\r\n"),
        ],
      ),
      (
        "spans_of_a_websocket",
        vec![websocket("/ws", ""), raw("ping"), raw("pong")],
      ),
      (
        "spans_of_an_internal_redirect",
        vec![req("/ir/found", "Host: redirects.example.com\r\n")],
      ),
      (
        "spans_of_a_health_check",
        vec![
          req("/hc/ok", "Host: ep.example.com\r\n"),
          req("/hc/pass", "Host: ep.example.com\r\n"),
        ],
      ),
      (
        "ext_authz_spans",
        vec![
          req(
            "/ea/allow?q=1",
            "Host: ext-authz.example.com\r\nx-authz-in: 1\r\n",
          ),
          req("/ea/deny", "Host: ext-authz.example.com\r\n"),
          req("/ea/error", "Host: ext-authz.example.com\r\n"),
          req("/ea/reset", "Host: ext-authz.example.com\r\n"),
          req("/ea/redirect", "Host: ext-authz.example.com\r\n"),
        ],
      ),
      (
        "ext_authz_spans_of_checks_that_are_not_answered",
        vec![
          req("/ea/slow", "Host: ext-authz.example.com\r\n"),
          req("/ea/nohost/allow", "Host: ext-authz.example.com\r\n"),
        ],
      ),
      (
        "ext_authz_spans_that_are_not_emitted",
        vec![
          req("/ea/nospan/allow", "Host: ext-authz.example.com\r\n"),
          req("/ea/nospan/deny", "Host: ext-authz.example.com\r\n"),
        ],
      ),
      (
        "ext_authz_grpc_spans_of_checks_that_are_not_answered",
        vec![
          req("/eg/nohost/allow", "Host: ext-authz.example.com\r\n"),
          req("/eg/http503", "Host: ext-authz.example.com\r\n"),
          req("/eg/bad", "Host: ext-authz.example.com\r\n"),
          req("/eg/other/allow", "Host: ext-authz.example.com\r\n"),
          req("/eg/late-reset", "Host: ext-authz.example.com\r\n"),
          // The check's span is emitted whatever the route says of it.
          req("/eg/nospan/allow", "Host: ext-authz.example.com\r\n"),
          // The service is busy with this one for a second: it comes last.
          req("/eg/slow", "Host: ext-authz.example.com\r\n"),
        ],
      ),
      (
        "ext_authz_grpc_spans",
        vec![
          req(
            "/eg/allow?q=1",
            "Host: ext-authz.example.com\r\nx-authz-in: 1\r\n",
          ),
          req("/eg/deny", "Host: ext-authz.example.com\r\n"),
          req("/eg/error", "Host: ext-authz.example.com\r\n"),
          req("/eg/fail", "Host: ext-authz.example.com\r\n"),
          req("/eg/reset", "Host: ext-authz.example.com\r\n"),
        ],
      ),
      (
        "global_ratelimit_spans",
        vec![
          req("/gr/ok", "Host: rls.example.com\r\n"),
          req("/gr/over", "Host: rls.example.com\r\n"),
          req("/gr/fail", "Host: rls.example.com\r\n"),
          req("/gr/reset", "Host: rls.example.com\r\n"),
          req("/gr/http503", "Host: rls.example.com\r\n"),
          req("/gr/bad", "Host: rls.example.com\r\n"),
          req("/gr/late-reset", "Host: rls.example.com\r\n"),
        ],
      ),
      (
        "ext_proc_spans",
        vec![
          req("/ep/ok", "Host: ep.example.com\r\nx-in: 1\r\n"),
          req("/ep/immediate", "Host: ep.example.com\r\n"),
          req("/ep/fail", "Host: ep.example.com\r\n"),
          req("/ep/close", "Host: ep.example.com\r\n"),
          req("/ep/mutate", "Host: ep.example.com\r\n"),
        ],
      ),
      (
        "ext_proc_spans_of_streams_that_fail",
        vec![
          req("/ep/reset", "Host: ep.example.com\r\n"),
          req("/ep/http503", "Host: ep.example.com\r\n"),
          req("/ep/bad", "Host: ep.example.com\r\n"),
          req("/ep/invalid", "Host: ep.example.com\r\n"),
          req("/ep/spurious", "Host: ep.example.com\r\n"),
          req("/ep/nohost/ok", "Host: ep.example.com\r\n"),
          req("/ep/open/fail", "Host: ep.example.com\r\n"),
        ],
      ),
      (
        "ext_proc_spans_of_streams_that_time_out",
        vec![req("/ep/silent", "Host: ep.example.com\r\n")],
      ),
      (
        "ext_proc_spans_that_are_not_emitted",
        vec![
          req("/ep/nospan/ok", "Host: ep.example.com\r\n"),
          req("/ep/nospan/fail", "Host: ep.example.com\r\n"),
        ],
      ),
      (
        "jwt_authn_remote_spans",
        vec![
          req(
            "/jwt-remote/ok",
            &format!("Host: ep.example.com\r\nauthorization: Bearer {JWT_REMOTE}\r\n"),
          ),
          req(
            "/jwt-remote/unavailable",
            &format!("Host: ep.example.com\r\nauthorization: Bearer {JWT_REMOTE}\r\n"),
          ),
          req(
            "/jwt-remote/no-cluster",
            &format!("Host: ep.example.com\r\nauthorization: Bearer {JWT_REMOTE}\r\n"),
          ),
          req(
            "/jwt-remote/invalid",
            &format!("Host: ep.example.com\r\nauthorization: Bearer {JWT_REMOTE}\r\n"),
          ),
        ],
      ),
      (
        "mirror_spans",
        vec![
          req("/m/", "Host: mirrors.example.com\r\n"),
          Step::new(
            b"POST /m/ HTTP/1.1\r\nHost: mirrors.example.com\r\ncontent-length: 4\r\n\r\nbody",
          ),
        ],
      ),
      (
        "mirror_spans_of_mirrors_that_fail",
        vec![
          req("/m/two/", "Host: mirrors.example.com\r\n"),
          req(
            "/m/header/",
            "Host: mirrors.example.com\r\nx-mirror-to: nope\r\n",
          ),
        ],
      ),
      (
        "mirror_spans_sampled_as_the_policies_say",
        vec![
          req("/m/untraced/", "Host: mirrors.example.com\r\n"),
          req(
            "/m/traced/",
            "Host: mirrors.example.com\r\nx-b3-sampled: 0\r\n",
          ),
          req("/m/", "Host: mirrors.example.com\r\nx-b3-sampled: 0\r\n"),
        ],
      ),
      (
        "mirror_spans_to_http2",
        vec![req("/m/h2/", "Host: mirrors.example.com\r\n")],
      ),
      (
        "spans_of_a_client_that_leaves",
        vec![
          Step::new(b"GET /never HTTP/1.1\r\nHost: tracing.example.com\r\n\r\n")
            .responses(0)
            .wait(Duration::from_millis(200)),
        ],
      ),
    ]
  };
  let named = |prefix: &'static str| -> Vec<Case> {
    cases()
      .into_iter()
      .map(|(name, steps)| (&*format!("{prefix}{name}").leak(), steps))
      .collect()
  };
  vec![
    (spans(""), cases()),
    (
      spans(
        "  verbose: true
  max_path_tag_length: 12
  spawn_upstream_span: true
  operation: \"hcm %REQ(:path)%\"
  upstream_operation: \"hcm-up %REQ(:method)%\"
  custom_tags:
  - {tag: shared, literal: {value: of-the-hcm}}
  - {tag: hcm-header, request_header: {name: x-tag, default_value: no-header}}
  - {tag: hcm-no-header, request_header: {name: x-none}}
  - {tag: hcm-env, environment: {name: HCM_V2_NO_SUCH_VARIABLE, default_value: no-env}}
  - {tag: hcm-value, value: \"%REQ(:method)% %RESPONSE_CODE% %UPSTREAM_CLUSTER%\"}
  - {tag: hcm-no-value, value: \"%REQ(x-none)%\"}
  - {tag: hcm-int, value_type: INT, literal: {value: \"7\"}}
  - tag: hcm-metadata
    metadata: {kind: {request: {}}, metadata_key: {key: none, path: [{key: k}]}, default_value: \
         no-metadata}
  - tag: hcm-cluster
    metadata: {kind: {cluster: {}}, metadata_key: {key: none, path: [{key: k}]}, default_value: \
         no-cluster}
  - tag: hcm-host
    metadata: {kind: {host: {}}, metadata_key: {key: none, path: [{key: k}]}, default_value: \
         no-host}
",
      ),
      named("verbose_"),
    ),
    (
      spans("  spawn_upstream_span: true\n  no_context_propagation: true\n"),
      vec![
        ("spans_without_their_context_upstream", vec![at("/", "")]),
        (
          "spans_without_their_context_upstream_under_a_trace",
          vec![at("/", b3)],
        ),
      ],
    ),
  ]
}

fn tracing_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let traced = |hcm| Additions {
    hcm,
    ..Additions::default()
  };
  let at = |path: &str, extra: &str| req(path, &format!("Host: tracing.example.com\r\n{extra}"));
  let id = |reason: char| format!("x-request-id: 12345678-1234-{reason}234-1234-123456789012\r\n");
  let h2 = |path: &str, extra: &[(&str, &str)]| {
    let mut r = H2Request {
      authority: "tracing.example.com".to_string(),
      ..H2Request::get(path)
    };
    for (k, v) in extra {
      r = r.header(k, v);
    }
    Step::h2(vec![r])
  };
  vec![
    (
      traced("tracing: {}"),
      vec![
        ("tracing_sampled", vec![get("/")]),
        (
          "tracing_requests_one_after_another",
          vec![get("/1"), get("/2")],
        ),
        (
          "tracing_force_trace",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
        (
          "tracing_external_force_trace_is_dropped",
          vec![req("/", "Host: example.com\r\nx-envoy-force-trace: 1\r\n")],
        ),
        (
          "tracing_client_trace_id",
          vec![req("/", "Host: example.com\r\nx-client-trace-id: abc\r\n")],
        ),
        (
          "tracing_reason_in_the_request_id",
          vec![
            req("/a", &format!("Host: example.com\r\n{}", id('a'))),
            req("/b", &format!("Host: example.com\r\n{}", id('b'))),
            req("/9", &format!("Host: example.com\r\n{}", id('9'))),
            req("/4", &format!("Host: example.com\r\n{}", id('4'))),
          ],
        ),
        (
          "tracing_unparsable_request_id",
          vec![
            req("/", "Host: example.com\r\nx-request-id: zzzzzzzzzz\r\n"),
            req("/", "Host: example.com\r\nx-request-id: abc\r\n"),
            req(
              "/",
              "Host: example.com\r\nx-request-id: zzzzzzzz-1234-4234-1234-123456789012\r\n",
            ),
          ],
        ),
        ("tracing_route_unsampled", vec![at("/unsampled", "")]),
        (
          "tracing_route_unsampled_forced",
          vec![at(
            "/unsampled",
            "x-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
        ("tracing_decorator", vec![at("/decorated", "")]),
        (
          "tracing_decorator_and_the_upstream_operation",
          vec![at("/decorated/respond-op", "")],
        ),
        (
          "tracing_upstream_operation_without_decorator",
          vec![req("/decorated/respond-op", "Host: example.com\r\n")],
        ),
        (
          "tracing_decorator_overridden",
          vec![at(
            "/decorated",
            "x-envoy-decorator-operation: client-op\r\n",
          )],
        ),
        (
          "tracing_decorator_header_without_decorator",
          vec![at("/", "x-envoy-decorator-operation: client-op\r\n")],
        ),
        ("tracing_decorator_not_propagated", vec![at("/quiet", "")]),
        (
          "tracing_route_operation",
          vec![at("/named", "x-envoy-decorator-operation: client-op\r\n")],
        ),
        ("tracing_decorator_direct_response", vec![at("/direct", "")]),
        (
          "tracing_route_refreshed",
          vec![at("/rerouted", "x-reroute: 1\r\n")],
        ),
        ("tracing_route_not_refreshed", vec![at("/rerouted", "")]),
        (
          "tracing_decorator_local_reply",
          vec![at("/decorated", "x-deny: 1\r\n")],
        ),
        (
          "tracing_no_route",
          vec![req(
            "/x",
            "Host: noroute.example.com\r\nx-envoy-decorator-operation: client-op\r\n",
          )],
        ),
        (
          "tracing_expect_100_continue",
          vec![Step::new(
            b"POST /decorated HTTP/1.1\r\nHost: tracing.example.com\r\nExpect: \
              100-continue\r\ncontent-length: 2\r\n\r\nhi",
          )],
        ),
        ("tracing_proxied_100", vec![get("/continue")]),
        (
          "tracing_internal_redirect",
          vec![req(
            "/ir/found",
            "Host: redirects.example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: \
             1\r\n",
          )],
        ),
        ("tracing_h2", vec![h2("/decorated", &[])]),
        (
          "tracing_h2_forced_and_overridden",
          vec![h2(
            "/decorated",
            &[
              ("x-forwarded-for", "10.0.0.1"),
              ("x-envoy-force-trace", "1"),
              ("x-envoy-decorator-operation", "client-op"),
            ],
          )],
        ),
      ],
    ),
    (
      traced(
        "tracing: {}\nlocal_reply_config:\n  mappers:\n  - filter: {traceable_filter: {}}\n    \
         status_code: 299",
      ),
      vec![
        (
          "tracing_traceable_filter_of_a_sampled_trace",
          vec![req("/", "Host: noroute.example.com\r\n")],
        ),
        (
          "tracing_traceable_filter_of_a_client_trace",
          vec![req(
            "/",
            "Host: noroute.example.com\r\nx-client-trace-id: abc\r\n",
          )],
        ),
        (
          "tracing_traceable_filter_of_a_health_check",
          vec![req(
            "/hc/ok",
            "Host: ep.example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
        (
          "tracing_health_check_passed",
          vec![req("/hc/pass", "Host: ep.example.com\r\n")],
        ),
        (
          "tracing_traceable_filter_of_a_forced_trace",
          vec![req(
            "/",
            "Host: noroute.example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
      ],
    ),
    (
      traced("tracing: {}\nproxy_100_continue: true"),
      vec![("tracing_proxy_100_continue", vec![get("/continue")])],
    ),
    (
      traced("tracing:\n  random_sampling: {value: 0}\n  client_sampling: {value: 0}"),
      vec![
        ("tracing_random_sampling_zero", vec![get("/")]),
        (
          "tracing_client_sampling_zero",
          vec![req("/", "Host: example.com\r\nx-client-trace-id: abc\r\n")],
        ),
        (
          "tracing_random_sampling_zero_forced",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
      ],
    ),
    (
      Additions {
        hcm: "tracing: {}",
        runtime: "{tracing.random_sampling: 0, tracing.client_enabled: 0}",
        ..Additions::default()
      },
      vec![
        ("tracing_runtime_random_sampling_zero", vec![get("/")]),
        (
          "tracing_runtime_client_enabled_zero",
          vec![req("/", "Host: example.com\r\nx-client-trace-id: abc\r\n")],
        ),
        (
          "tracing_runtime_random_sampling_zero_forced",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
      ],
    ),
    (
      Additions {
        hcm: "tracing: {random_sampling: {value: 0}}",
        runtime: "{tracing.random_sampling: 1000}",
        ..Additions::default()
      },
      vec![("tracing_runtime_over_100_samples", vec![get("/")])],
    ),
    (
      Additions {
        hcm: "tracing: {}",
        runtime: "{tracing.global_enabled: 0}",
        ..Additions::default()
      },
      vec![(
        "tracing_runtime_global_enabled_zero",
        vec![req(
          "/",
          "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
        )],
      )],
    ),
    (
      traced("tracing: {overall_sampling: {value: 0}}"),
      vec![
        (
          "tracing_overall_sampling_zero_forced",
          vec![req(
            "/",
            "Host: example.com\r\nx-forwarded-for: 10.0.0.1\r\nx-envoy-force-trace: 1\r\n",
          )],
        ),
        (
          "tracing_overall_sampling_zero_reason_in_the_request_id",
          vec![req("/", &format!("Host: example.com\r\n{}", id('a')))],
        ),
      ],
    ),
    (
      traced("tracing: {operation: \"%REQ(:path)%\"}"),
      vec![(
        "tracing_hcm_operation",
        vec![at(
          "/decorated",
          "x-envoy-decorator-operation: client-op\r\n",
        )],
      )],
    ),
    (
      traced(
        "tracing: {}\nrequest_id_extension:\n  typed_config:\n    \"@type\": \
         type.googleapis.com/envoy.extensions.request_id.uuid.v3.UuidRequestIdConfig\n    \
         pack_trace_reason: false",
      ),
      vec![(
        "tracing_trace_reason_not_packed",
        vec![
          get("/"),
          req("/", &format!("Host: example.com\r\n{}", id('a'))),
        ],
      )],
    ),
    (
      traced(
        "tracing: {}\nrequest_id_extension:\n  typed_config:\n    \"@type\": \
         type.googleapis.com/envoy.extensions.request_id.uuid.v3.UuidRequestIdConfig\n    \
         use_request_id_for_trace_sampling: false",
      ),
      vec![(
        "tracing_without_request_id_sampling",
        vec![
          get("/"),
          req("/", "Host: example.com\r\nx-request-id: abc\r\n"),
        ],
      )],
    ),
    (
      traced("tracing: {}\nuse_remote_address: true\npreserve_external_request_id: true"),
      vec![(
        "tracing_edge_external_request_id",
        vec![req("/", &format!("Host: example.com\r\n{}", id('a')))],
      )],
    ),
    (
      traced("use_remote_address: true\npreserve_external_request_id: true"),
      vec![(
        "edge_external_request_id_loses_its_trace_reason",
        vec![
          req("/", &format!("Host: example.com\r\n{}", id('a'))),
          req("/", "Host: example.com\r\nx-request-id: abc\r\n"),
        ],
      )],
    ),
    (
      Additions {
        hcm: "tracing: {}",
        listener: "traffic_direction: OUTBOUND",
        ..Additions::default()
      },
      vec![
        ("tracing_egress", vec![get("/")]),
        (
          "tracing_egress_decorator",
          vec![at(
            "/decorated",
            "x-envoy-decorator-operation: client-op\r\n",
          )],
        ),
        (
          "tracing_egress_decorator_not_propagated",
          vec![at("/quiet", "x-envoy-decorator-operation: client-op\r\n")],
        ),
        ("tracing_egress_direct_response", vec![at("/direct", "")]),
        (
          "tracing_egress_route_refreshed",
          vec![at("/rerouted", "x-reroute: 1\r\n")],
        ),
        (
          "tracing_egress_decorator_response",
          vec![at("/decorated/respond-op", "")],
        ),
      ],
    ),
  ]
}

/// Cases of `cases` under the same route configuration from RDS.
fn rds_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const NAMES: &[&str] = &[
    "vhost_exact",
    "vhost_case",
    "internal_only_headers",
    "direct_response",
    "redirect_host_and_path",
    "prefix_rewrite",
    "query_match",
    "retry_5xx",
    "weighted_clusters",
    "mirror",
    "internal_redirect",
    "per_route_config_from_the_route",
  ];
  let cases: Vec<Case> = cases()
    .into_iter()
    .filter(|(name, _)| NAMES.contains(name))
    .map(|(name, steps)| (&*format!("rds_{name}").leak(), steps))
    .collect();
  assert_eq!(cases.len(), NAMES.len());
  let rds = Additions {
    rds: true,
    ..Additions::default()
  };
  vec![(rds, cases)]
}

/// `scoped_routes` whose scope of key `MAIN` has the route configuration of the other cases and
/// scope `other` replies directly, for the key in `KEY`.
const SCOPED_ROUTES: &str = r#"scoped_routes:
  name: scopes
  scope_key_builder:
    fragments:
    - header_value_extractor: KEY
  scoped_route_configurations_list:
    scoped_route_configurations:
    - name: other
      key: {fragments: [{string_key: other}]}
      route_configuration:
        virtual_hosts:
        - name: other_scope
          domains: ["*"]
          routes:
          - match: {prefix: "/"}
            direct_response: {status: 200, body: {inline_string: "other scope"}}
    - name: main
      key: {fragments: [{string_key: MAIN}]}
      route_configuration:
ROUTES"#;

/// Cases under scoped routes: some of `cases` in the scope that has their route configuration,
/// and requests for other scopes, or none, by the `s` element of `x-scope`. A filter that clears
/// the route cache picks the scope again, here by the `x-recorder: 1` the recorder adds.
fn scoped_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const NAMES: &[&str] = &[
    "vhost_exact",
    "direct_response",
    "redirect_host_and_path",
    "retry_5xx",
    "weighted_clusters",
    "internal_redirect",
    "internal_redirect_with_body",
    "per_route_config_from_the_route",
  ];
  let in_main = |mut step: Step| {
    assert!(step.h2.is_empty());
    let request = String::from_utf8(step.send).unwrap();
    step.send = request
      .replace(" HTTP/1.1\r\n", " HTTP/1.1\r\nx-scope: t=1;s=main\r\n")
      .into_bytes();
    step
  };
  let mut by_header: Vec<Case> = cases()
    .into_iter()
    .filter(|(name, _)| NAMES.contains(name))
    .map(|(name, steps)| {
      (
        &*format!("scoped_{name}").leak(),
        steps.into_iter().map(in_main).collect(),
      )
    })
    .collect();
  assert_eq!(by_header.len(), NAMES.len());
  let scope = |value: &str| req("/", &format!("Host: example.com\r\nx-scope: {value}\r\n"));
  by_header.extend([
    ("scoped_other_scope", vec![scope("s=other")]),
    ("scoped_without_a_key", vec![get("/")]),
    ("scoped_unknown_scope", vec![scope("s=none")]),
    ("scoped_key_element_missing", vec![scope("t=main")]),
    ("scoped_key_element_empty", vec![scope("s")]),
    (
      "scoped_first_header_value",
      vec![req(
        "/",
        "Host: example.com\r\nx-scope: s=other\r\nx-scope: s=main\r\n",
      )],
    ),
  ]);
  let by_filter: Vec<Case> = vec![
    ("scoped_by_filter_without_reroute", vec![get("/")]),
    (
      "scoped_by_filter_reroute",
      vec![req("/", "Host: example.com\r\nx-reroute: 1\r\n")],
    ),
    (
      "scoped_by_filter_client_key",
      vec![req("/", "Host: example.com\r\nx-recorder: other\r\n")],
    ),
  ];
  let scoped = |key: &str, main: &str| Additions {
    scoped: SCOPED_ROUTES
      .replace("KEY", key)
      .replace("MAIN", main)
      .leak(),
    ..Additions::default()
  };
  vec![
    (
      scoped(
        r#"{name: x-scope, element_separator: ";", element: {key: s, separator: "="}}"#,
        "main",
      ),
      by_header,
    ),
    (scoped("{name: x-recorder, index: 0}", "\"1\""), by_filter),
  ]
}

/// WebSocket over HTTP/2: extended `CONNECT`s, which both HCMs take as HTTP/1.1 upgrades with
/// `allow_connect`. A tunnel stays open, so the client gives up on it after a while.
fn extended_connect_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ws = |path: &str, protocol: &str| H2Request {
    protocol: Some(protocol.to_string()),
    body: b"hi".to_vec(),
    keep_open: true,
    ..H2Request::get(path).header("sec-websocket-version", "13")
  };
  let tunnel =
    |requests: Vec<H2Request>| vec![Step::h2(requests).h2_timeout(Duration::from_millis(600))];
  let cases: Vec<Case> = vec![
    ("h2_websocket", tunnel(vec![ws("/ws", "websocket")])),
    (
      "h2_websocket_streams",
      tunnel(vec![ws("/ws/1", "websocket"), ws("/ws/2", "websocket")]),
    ),
    (
      "h2_websocket_with_its_request_ended",
      tunnel(vec![H2Request {
        keep_open: false,
        ..ws("/ws", "websocket")
      }]),
    ),
    (
      "h2_websocket_rejected",
      tunnel(vec![ws("/ws/reject", "websocket")]),
    ),
    ("h2_websocket_426", tunnel(vec![ws("/ws/426", "websocket")])),
    ("h2_websocket_ok", tunnel(vec![ws("/ws/ok", "websocket")])),
    (
      "h2_websocket_upstream_closes",
      tunnel(vec![ws("/ws/close", "websocket")]),
    ),
    (
      "h2_websocket_bad_accept",
      tunnel(vec![ws("/ws/bad-accept", "websocket")]),
    ),
    ("h2_generic_upgrade", tunnel(vec![ws("/ws", "foo")])),
    ("h2_upgrade_not_allowed", tunnel(vec![ws("/ws", "unknown")])),
    ("h2_upgrade_disabled", tunnel(vec![ws("/ws", "off-proto")])),
    (
      "h2_extended_connect_bytestream",
      tunnel(vec![ws("/ws", "bytestream")]),
    ),
  ];
  vec![(
    Additions {
      hcm: "http2_protocol_options: {allow_connect: true}",
      ..Additions::default()
    },
    cases,
  )]
}

/// Requests over mutual TLS, which `x-forwarded-client-cert` can describe.
/// A Lua filter that copies what the connection's TLS gives of the peer certificate into request
/// headers.
const LUA_SSL: &str = r#"
function envoy_on_request(h)
  local ssl = h:streamInfo():downstreamSslConnection()
  if ssl == nil then
    return
  end
  local headers = h:headers()
  headers:add("x-lua-serial", ssl:serialNumberPeerCertificate())
  headers:add("x-lua-valid-from", tostring(ssl:validFromPeerCertificate()))
  headers:add("x-lua-expiration", tostring(ssl:expirationPeerCertificate()))
  headers:add("x-lua-oids", table.concat(ssl:oidsPeerCertificate(), ","))
  local subject = ssl:parsedSubjectPeerCertificate()
  headers:add("x-lua-cn", subject:commonName())
  headers:add("x-lua-o", table.concat(subject:organizationName(), ","))
end
"#;

fn mtls_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let mtls = |hcm| Additions {
    mtls: true,
    hcm,
    ..Additions::default()
  };
  let lua = format!(
    "- {{name: envoy.filters.http.lua, typed_config: {{\"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua, default_source_code: \
     {{inline_string: {}}}}}}}\n",
    serde_json::to_string(LUA_SSL).unwrap()
  );
  let with_xfcc = |xfcc: &str| {
    req(
      "/",
      &format!("Host: example.com\r\nx-forwarded-client-cert: {xfcc}\r\n"),
    )
  };
  let with_mode = |mode: &str| {
    req(
      "/",
      &format!("Host: example.com\r\nx-xfcc: {mode}\r\nx-forwarded-client-cert: By=spoofed\r\n"),
    )
  };
  vec![
    (
      Additions {
        filters: lua.leak(),
        ..mtls("")
      },
      vec![(
        "mtls_lua_peer_certificate",
        vec![req("/", "Host: example.com\r\n")],
      )],
    ),
    (
      mtls(
        "forward_client_cert_details: SANITIZE_SET\nset_current_client_cert_details: {subject: \
         true, cert: true, chain: true, dns: true, uri: true, issuer: true}",
      ),
      vec![
        ("mtls_sanitize_set", vec![with_xfcc("By=spoofed")]),
        (
          "mtls_rbac_matcher_certificate_inputs",
          ["uri", "dns", "subject", "not-uri", "empty-subject", "none"]
            .iter()
            .map(|t| {
              req(
                "/rbac/m/tls",
                &format!("Host: rbac.example.com\r\nx-tls: {t}\r\n"),
              )
            })
            .collect(),
        ),
        (
          "mtls_tls_context_match",
          vec![req("/", "Host: tls.example.com\r\n")],
        ),
        (
          "mtls_tls_format",
          vec![req("/info", "Host: tls.example.com\r\n")],
        ),
      ],
    ),
    (
      mtls(
        "forward_client_cert_details: APPEND_FORWARD\nset_current_client_cert_details: {uri: \
         true, dns: true, format: JSON}",
      ),
      vec![
        ("mtls_append_forward_json", vec![get("/")]),
        ("mtls_append_forward_to_text", vec![with_xfcc("By=spoofed")]),
        (
          "mtls_append_forward_to_json",
          vec![with_xfcc(r#"[{"hash":"x"}]"#)],
        ),
      ],
    ),
    (
      mtls("forward_client_cert_details: FORWARD_ONLY"),
      vec![("mtls_forward_only", vec![with_xfcc("By=spoofed")])],
    ),
    (
      mtls(XFCC_MATCHER_LIST),
      vec![
        ("mtls_xfcc_matcher_append", vec![with_mode("append")]),
        ("mtls_xfcc_matcher_forward", vec![with_mode("forward")]),
        ("mtls_xfcc_matcher_json", vec![with_mode("json")]),
        ("mtls_xfcc_matcher_no_match", vec![with_mode("other")]),
      ],
    ),
    (
      mtls(XFCC_MATCHER_CONNECTION),
      vec![
        ("mtls_xfcc_connection_source", vec![with_mode("source")]),
        (
          "mtls_xfcc_connection_other_source",
          vec![with_mode("other-source")],
        ),
        (
          "mtls_xfcc_connection_forwarded",
          vec![req(
            "/",
            "Host: example.com\r\nx-xfcc: forwarded\r\nx-forwarded-for: \
             10.1.2.3\r\nx-forwarded-client-cert: By=spoofed\r\n",
          )],
        ),
        ("mtls_xfcc_connection_inputs", vec![with_mode("connection")]),
        ("mtls_xfcc_connection_no_match", vec![with_mode("none")]),
      ],
    ),
    (
      mtls(XFCC_MATCHER_TREE),
      vec![
        ("mtls_xfcc_tree_sanitize", vec![with_mode("sanitize")]),
        ("mtls_xfcc_tree_on_no_match", vec![with_xfcc("By=spoofed")]),
      ],
    ),
  ]
}

const XFCC_MATCHER_LIST: &str = r#"forward_client_cert_details: SANITIZE_SET
set_current_client_cert_details: {subject: true}
forward_client_cert_matcher:
  matcher_list:
    matchers:
    - predicate:
        single_predicate:
          input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}
          value_match: {exact: append}
      on_match:
        action:
          name: xfcc
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
            forward_client_cert_details: APPEND_FORWARD
            set_current_client_cert_details: {uri: true}
    - predicate:
        single_predicate:
          input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}
          value_match: {exact: forward}
      on_match:
        action:
          name: xfcc
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
            forward_client_cert_details: FORWARD_ONLY
    - predicate:
        single_predicate:
          input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}
          value_match: {exact: json}
      on_match:
        action:
          name: xfcc
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
            forward_client_cert_details: SANITIZE_SET
            set_current_client_cert_details: {dns: true, format: JSON}"#;

/// A matcher that reads the connection: its addresses as they are before `x-forwarded-for` gives
/// the request another, its ports and its server name.
const XFCC_MATCHER_CONNECTION: &str = r#"forward_client_cert_details: SANITIZE_SET
set_current_client_cert_details: {subject: true}
forward_client_cert_matcher:
  matcher_list:
    matchers:
    - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}, value_match: {exact: "source"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_xfcc_ip, cidr_ranges: [{address_prefix: "127.0.0.0", prefix_len: 8}]}}}}]}}
      on_match: {action: {name: xfcc, typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig, forward_client_cert_details: APPEND_FORWARD, set_current_client_cert_details: {uri: true}}}}
    - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}, value_match: {exact: "other-source"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}, custom_match: {name: ip, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.input_matchers.ip.v3.Ip, stat_prefix: compat_xfcc_ip, cidr_ranges: [{address_prefix: "10.0.0.0", prefix_len: 8}]}}}}]}}
      on_match: {action: {name: xfcc, typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig, forward_client_cert_details: FORWARD_ONLY}}}
    - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}, value_match: {exact: "forwarded"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceIPInput}}, value_match: {exact: "10.1.2.3"}}}]}}
      on_match: {action: {name: xfcc, typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig, forward_client_cert_details: FORWARD_ONLY}}}
    - predicate: {and_matcher: {predicate: [{single_predicate: {input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}, value_match: {exact: "connection"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DirectSourceIPInput}}, value_match: {exact: "127.0.0.1"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationIPInput}}, value_match: {exact: "127.0.0.1"}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput}}, value_match: {safe_regex: {google_re2: {}, regex: "^[0-9]+$"}}}}, {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourcePortInput}}, value_match: {safe_regex: {google_re2: {}, regex: "^[0-9]+$"}}}}, {not_matcher: {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourcePortInput}}, value_match: {exact: "0"}}}}, {not_matcher: {single_predicate: {input: {name: net, typed_config: {"@type": type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.ServerNameInput}}, value_match: {safe_regex: {google_re2: {}, regex: ".+"}}}}}]}}
      on_match: {action: {name: xfcc, typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig, forward_client_cert_details: FORWARD_ONLY}}}"#;

const XFCC_MATCHER_TREE: &str = r#"forward_client_cert_details: FORWARD_ONLY
forward_client_cert_matcher:
  matcher_tree:
    input: {name: h, typed_config: {"@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput, header_name: x-xfcc}}
    exact_match_map:
      map:
        sanitize:
          action:
            name: xfcc
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
              forward_client_cert_details: SANITIZE
  on_no_match:
    action:
      name: xfcc
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager.ForwardClientCertConfig
        forward_client_cert_details: ALWAYS_FORWARD_ONLY"#;

/// Cases that need connection-wide settings of their own, each group run with its
/// `common_http_protocol_options` entries added.
/// Requests pipelined in one read whose responses are made at once: Envoy's HTTP/1 codec lets two
/// wait to be written, and closes the connection as a third request begins.
fn response_flood_cases() -> Vec<Case> {
  let pipelined = |paths: &[&str], responses: usize| Step {
    responses,
    ..Step::new(
      &paths
        .iter()
        .flat_map(|p| format!("GET {p} HTTP/1.1\r\nHost: example.com\r\n\r\n").into_bytes())
        .collect::<Vec<_>>(),
    )
  };
  vec![
    (
      "two_direct_responses_pipelined",
      vec![pipelined(&["/direct", "/direct"], 2)],
    ),
    (
      "three_direct_responses_pipelined",
      vec![pipelined(&["/direct", "/direct", "/direct"], 2)],
    ),
    (
      "direct_responses_pipelined_after_an_upstream_one",
      vec![pipelined(&["/echo", "/direct", "/direct", "/direct"], 3)],
    ),
    (
      "upstream_responses_pipelined",
      vec![pipelined(&["/echo", "/echo", "/echo", "/echo"], 4)],
    ),
    (
      "direct_responses_in_reads_of_their_own",
      vec![
        pipelined(&["/direct"], 1),
        pipelined(&["/direct"], 1),
        pipelined(&["/direct"], 1),
      ],
    ),
  ]
}

/// Header lines that go on in the next (`obs-fold`), in requests and responses, which both HCMs
/// join unless `reject_obsolete_line_folding` asks them to answer `400`.
fn folded_cases() -> Vec<Case> {
  // A piece of a request, which the next read goes on.
  let piece = |send: &[u8]| Step {
    responses: 0,
    wait: Duration::from_millis(100),
    ..Step::new(send)
  };
  vec![
    (
      "folded_request_headers",
      vec![
        Step::new(
          b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Fold: a\r\n  b \r\n\tc\r\n\
            X-After: 1\r\n\r\n",
        ),
        Step::new(b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Fold: a\n b\n\r\n"),
        Step::new(b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Fold: a\r\n   \r\n\r\n"),
      ],
    ),
    (
      "folded_request_header_in_pieces",
      vec![
        piece(b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Fold: a\r\n"),
        piece(b" b\r\nX-Fold-2: c\r\n"),
        Step::new(b"\td\r\n\r\n"),
      ],
    ),
    (
      "folded_host",
      vec![Step::new(
        b"GET /echo HTTP/1.1\r\nHost: example.com\r\n .other\r\n\r\n",
      )],
    ),
    (
      "folded_line_first",
      vec![Step::new(
        b"GET /echo HTTP/1.1\r\n X-Fold: a\r\nHost: example.com\r\n\r\n",
      )],
    ),
    (
      "folded_request_trailers",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: chunked\r\n\r\n\
          2\r\nhi\r\n0\r\nx-t: a\r\n b\r\n\r\n",
      )],
    ),
    ("folded_response_headers", vec![get("/folded")]),
    ("folded_response_trailers", vec![get("/folded-trailers")]),
    (
      "folded_requests_pipelined",
      vec![Step {
        responses: 2,
        ..Step::new(
          b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Fold: a\r\n b\r\n\r\n\
            GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Fold: c\r\n d\r\n\r\n",
        )
      }],
    ),
  ]
}

fn connection_setting_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let common = |common| Additions {
    common,
    ..Additions::default()
  };
  vec![
    (
      Additions {
        upgrades: "- upgrade_type: CONNECT",
        ..Additions::default()
      },
      connect_cases(),
    ),
    (
      Additions {
        upgrades: UPGRADE_FILTERS,
        ..Additions::default()
      },
      vec![
        (
          "upgrade_with_its_own_filters",
          vec![upgrade("/ws", "chained", "", ""), raw("ping")],
        ),
        (
          "upgrade_without_its_own_filters",
          vec![websocket("/ws", ""), raw("ping")],
        ),
        (
          "no_upgrade_beside_upgrade_filters",
          vec![Step::new(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")],
        ),
      ],
    ),
    (
      common(", max_requests_per_connection: 2, headers_with_underscores_action: DROP_HEADER"),
      vec![
        (
          "max_requests_per_connection",
          vec![get("/"), get("/"), get("/")],
        ),
        (
          "max_requests_per_connection_pipelined",
          vec![Step::new(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET /a HTTP/1.1\r\nHost: \
              example.com\r\n\r\nGET /b HTTP/1.1\r\nHost: example.com\r\n\r\n",
          )
          .responses(2)],
        ),
        (
          "headers_with_underscores_dropped",
          vec![req(
            "/",
            "Host: example.com\r\nx_under: 1\r\nx-keep: a_b\r\n",
          )],
        ),
      ],
    ),
    (
      common(", headers_with_underscores_action: REJECT_REQUEST"),
      vec![(
        "headers_with_underscores_rejected",
        vec![req("/", "Host: example.com\r\nx_under: 1\r\n")],
      )],
    ),
    (Additions::default(), folded_cases()),
    (Additions::default(), response_flood_cases()),
    (
      Additions {
        router: "reject_connect_request_early_data: true",
        ..Additions::default()
      },
      vec![
        (
          "connect_early_data_rejected",
          vec![Step::new(
            b"CONNECT echo.connect-any.example.com:443 HTTP/1.1\r\nX-Route: 1\r\n\r\nearly",
          )],
        ),
        (
          "connect_data_after_the_response_kept",
          vec![
            Step::new(b"CONNECT echo.connect-any.example.com:443 HTTP/1.1\r\nX-Route: 1\r\n\r\n")
              .wait(Duration::from_millis(100)),
            raw("late"),
          ],
        ),
      ],
    ),
    (
      Additions {
        filters: format!(
          "- {{name: envoy.filters.http.lua, typed_config: {{\"@type\": \
           type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua, default_source_code: \
           {{inline_string: {}}}}}}}\n",
          serde_json::to_string(LUA_REQUIRED_HEADERS).unwrap()
        )
        .leak(),
        routes:
          "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
           response_headers_to_add: [{header: {key: x-vh-resp, value: all}}]\n    routes:\n    - \
           match: {prefix: \"/mirror\"}\n      route:\n        cluster: backend\n        \
           request_mirror_policies: [{cluster: backend}]\n    - match: {prefix: \"/\"}\n      \
           route: {cluster: backend}\n",
        workers: 1,
        ..Additions::default()
      },
      vec![(
        "filters_remove_required_headers",
        [
          "x-remove: :path",
          "x-remove: :method",
          "x-remove: :authority",
          "x-remove: :scheme",
          "x-remove-response: :status",
          "x-remove-response: content-length",
          "x-add-bad: value",
          "x-add-bad: name",
          "x-add-bad: nul",
          "x-add-bad: response",
          "x-add-bad: callout",
        ]
        .iter()
        .map(|h| req("/echo", &format!("Host: example.com\r\n{h}\r\n")).alone())
        .chain([req("/mirror", "Host: example.com\r\nx-add-bad: value\r\n").alone()])
        .collect(),
      )],
    ),
    (
      Additions {
        hcm: "use_remote_address: true",
        ..Additions::default()
      },
      vec![(
        "absolute_urls_at_the_edge",
        vec![
          Step::new(b"GET https://example.com/echo HTTP/1.1\r\nHost: example.com\r\n\r\n").alone(),
          Step::new(b"GET HTTPS://example.com/echo HTTP/1.1\r\nHost: example.com\r\n\r\n").alone(),
          Step::new(b"GET http://example.com/echo HTTP/1.1\r\nHost: example.com\r\n\r\n").alone(),
          Step::new(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").alone(),
        ],
      )],
    ),
    (
      Additions {
        hcm: "use_remote_address: true\nxff_num_trusted_hops: 1",
        ..Additions::default()
      },
      vec![(
        "absolute_urls_behind_a_proxy",
        vec![Step::new(
          b"GET https://example.com/echo HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )],
      )],
    ),
    (
      Additions::default(),
      vec![(
        "header_values_with_control_characters",
        [
          &b"\x00"[..],
          b"\x01",
          b"\x1f",
          b"\x7f",
          b"\x80\xff",
          b"a\x0bb",
        ]
        .iter()
        .map(|bad| {
          let mut r = b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX-Bad: a".to_vec();
          r.extend_from_slice(bad);
          r.extend_from_slice(b"z\r\n\r\n");
          Step::new(&r).alone()
        })
        .chain(
          [
            // A `\r` on its own is a known difference.
            &b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX\x01Bad: v\r\n\r\n"[..],
            b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX\x7fBad: v\r\n\r\n",
            b"GET /echo HTTP/1.1\r\nHost: example.com\r\nX(Bad: v\r\n\r\n",
            b"GET /echo HTTP/1.1\r\nHost: exa\x01mple.com\r\n\r\n",
            b"GET /e\x01cho HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET /e\x7fcho HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"G\x01T /echo HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET /echo HTTP/1.1\r\nX(Bad: v\r\nHost: example.com\r\nX-Bad: a\x01\r\n\r\n",
            b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
              1\r\na\r\n0\r\nX-T: a\x01z\r\n\r\n",
            b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
              1\r\na\r\n0\r\nX\x01T: v\r\n\r\n",
          ]
          .map(|r| Step::new(r).alone()),
        )
        .collect(),
      )],
    ),
    (
      Additions {
        hcm: "http_protocol_options:\n  reject_obsolete_line_folding: true\n  enable_trailers: \
              true",
        ..Additions::default()
      },
      folded_cases()
        .into_iter()
        .map(|(name, steps)| {
          let name: &'static str = format!("{name}_rejected").leak();
          (name, steps)
        })
        .collect(),
    ),
    (
      Additions {
        hcm: "http_protocol_options:\n  enable_trailers: true",
        ..Additions::default()
      },
      vec![(
        "folded_request_trailers_kept",
        vec![Step::new(
          b"POST /echo HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: chunked\r\n\r\n\
            2\r\nhi\r\n0\r\nx-t: a\r\n b\r\n\r\n",
        )],
      )],
    ),
    (
      Additions {
        hcm: "proxy_100_continue: true\nhttp_protocol_options:\n  accept_http_10: true\n  \
              default_host_for_http_10: other.example.com\n  enable_trailers: true\n  \
              allow_chunked_length: true\n  allow_custom_methods: true\n  header_key_format: \
              {proper_case_words: {}}",
        ..Additions::default()
      },
      http1_option_cases(),
    ),
    (
      Additions {
        hcm: "proxy_100_continue: true",
        ..Additions::default()
      },
      vec![
        (
          "proxy_100_continue_forwards_expect",
          vec![Step::new(
            b"POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\n\
              content-length: 2\r\n\r\nhi",
          )],
        ),
        ("proxied_100", vec![get("/continue")]),
        ("proxied_103_only", vec![get("/early-hints")]),
        ("reset_after_proxied_1xx", vec![get("/1xx-reset")]),
        (
          "no_retry_after_proxied_1xx",
          vec![req("/r/policy/1xx-first", "Host: retries.example.com\r\n")],
        ),
        (
          "proxied_100_and_keep_alive",
          vec![get("/continue"), get("/early-hints")],
        ),
      ],
    ),
    (preserve_case(""), preserve_case_cases("preserve_case")),
    (
      preserve_case(
        "\n        forward_reason_phrase: true\n        formatter_type_on_envoy_headers: \
         PROPER_CASE",
      ),
      preserve_case_cases("preserve_case_proper"),
    ),
    (
      Additions {
        hcm: "http_protocol_options: {allow_absolute_url: false}",
        ..Additions::default()
      },
      vec![
        (
          "absolute_url_not_allowed",
          vec![req("http://example.com/a", "Host: example.com\r\n")],
        ),
        (
          "http10_not_accepted",
          vec![Step::new(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")],
        ),
        (
          "http12_not_accepted",
          vec![Step::new(b"GET / HTTP/1.2\r\nHost: example.com\r\n\r\n")],
        ),
      ],
    ),
    (
      Additions {
        hcm: "http_protocol_options:\n  ignore_http_11_upgrade:\n  - {exact: websocket, \
              ignore_case: true}\n  - {prefix: tls/}",
        ..Additions::default()
      },
      vec![
        (
          "ignored_upgrade_is_an_ordinary_request",
          vec![req(
            "/",
            "Host: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: \
             WebSocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: \
             13\r\n",
          )],
        ),
        (
          "partly_ignored_upgrade_goes_on_with_the_rest",
          vec![req(
            "/",
            "Host: example.com\r\nConnection: Upgrade\r\nUpgrade: tls/1.2, custom\r\n",
          )],
        ),
        (
          "unmatched_upgrade_is_not_ignored",
          vec![req(
            "/",
            "Host: example.com\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n",
          )],
        ),
        (
          "ignored_upgrade_with_a_body_is_an_ordinary_post",
          vec![Step::new(
            b"POST /echo HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: \
              websocket\r\nContent-Length: 2\r\n\r\nhi",
          )],
        ),
      ],
    ),
    (
      Additions {
        hcm: "stream_error_on_invalid_http_message: true\ndrain_timeout_jitter: {value: \
              10}\nstream_flush_timeout: 1s",
        ..Additions::default()
      },
      vec![
        (
          "stream_error_missing_host_keeps_the_connection",
          vec![Step::new(b"GET / HTTP/1.1\r\n\r\n"), get("/")],
        ),
        (
          "stream_error_codec_error_closes",
          vec![Step::new(b"GET / HTTP/1.1\r\nHost: a/b\r\n\r\n"), get("/")],
        ),
      ],
    ),
    (
      Additions {
        hcm: "proxy_status_config: {}",
        ..Additions::default()
      },
      proxy_status_cases("proxy_status"),
    ),
    (
      Additions {
        hcm: "proxy_status_config: {literal_proxy_name: compat, remove_response_flags: true, \
              set_recommended_response_code: true}",
        ..Additions::default()
      },
      proxy_status_cases("proxy_status_recommended"),
    ),
    (
      Additions {
        hcm: "proxy_status_config: {use_node_id: true}",
        ..Additions::default()
      },
      proxy_status_cases("proxy_status_node_id"),
    ),
    (
      Additions {
        hcm: "add_user_agent: true",
        ..Additions::default()
      },
      vec![
        ("add_user_agent", vec![get("/")]),
        (
          "add_user_agent_kept",
          vec![req(
            "/",
            "Host: example.com\r\nUser-Agent: curl\r\nx-envoy-downstream-service-cluster: \
             spoofed\r\nx-envoy-downstream-service-node: spoofed\r\n",
          )],
        ),
        (
          "add_user_agent_empty",
          vec![req("/", "Host: example.com\r\nUser-Agent:\r\n")],
        ),
      ],
    ),
    (
      Additions {
        hcm: "add_user_agent: true\nuse_remote_address: true",
        ..Additions::default()
      },
      vec![(
        "add_user_agent_edge",
        vec![req(
          "/",
          "Host: example.com\r\nx-envoy-downstream-service-node: spoofed\r\n",
        )],
      )],
    ),
    (
      Additions {
        hcm: r#"early_header_mutation_extensions:
- name: early
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.http.early_header_mutation.header_mutation.v3.HeaderMutation
    mutations:
    - append: {header: {key: x-early, value: "%REQ(connection)%"}}
    - remove: x-drop
    - remove_on_match: {key_matcher: {prefix: x-strip-}}
    - append: {header: {key: x-cluster, value: prod}, append_action: OVERWRITE_IF_EXISTS_OR_ADD}
request_id_extension:
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.request_id.uuid.v3.UuidRequestIdConfig
    pack_trace_reason: false"#,
        ..Additions::default()
      },
      vec![
        (
          "early_header_mutation",
          vec![req(
            "/",
            "Host: example.com\r\nConnection: keep-alive\r\nx-drop: 1\r\nx-strip-a: \
             1\r\nx-strip-b: 2\r\nx-keep: 3\r\nx-cluster: missing\r\n",
          )],
        ),
        (
          "early_header_mutation_upgrade",
          vec![websocket("/ws", ""), raw("ping")],
        ),
      ],
    ),
    (
      Additions {
        hcm: "access_log_options: {flush_access_log_on_new_request: true, \
              flush_log_on_tunnel_successfully_established: true}",
        ..Additions::default()
      },
      vec![
        ("access_log_on_new_request", vec![get("/")]),
        (
          "access_log_on_new_request_without_a_route",
          vec![req("/", "Host: noroute.example.com\r\n")],
        ),
        (
          "access_log_on_new_request_redirected",
          vec![req("/ir/found", "Host: redirects.example.com\r\n")],
        ),
        (
          "access_log_on_tunnel_established",
          vec![websocket("/ws", ""), raw("ping")],
        ),
      ],
    ),
  ]
}

/// The timers of a stream whose headers, or whose trailers, are still coming.
fn unfinished_headers_timer_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let mut block = vec![0x82, 0x86, 0x04, 0x05];
  block.extend(b"/echo");
  block.extend([0x01, 0x0b]);
  block.extend(b"example.com");
  let mut open = h2_hello();
  open.extend(h2_frame(1, 0x1, 1, &block));
  let rest = h2_frame(9, 0x4, 1, &h2_block(&[(b"x-a", b"1")]));
  let get_3 = h2_request(3, false);
  let mut post_and_trailers = h2_hello();
  post_and_trailers.extend(h2_request(1, true));
  post_and_trailers.extend(h2_frame(0, 0, 1, b"hi"));
  post_and_trailers.extend(h2_frame(1, 0x1, 1, &h2_block(&[(b"x-a", b"1")])));
  let cases = |timer: &str| -> Vec<Case> {
    let named = |protocol: &str, what: &str| -> &'static str {
      Box::leak(format!("{protocol}{timer}_{what}").into_boxed_str())
    };
    vec![
      (
        named("", "before_the_request_headers"),
        vec![Step::new(b"GET /echo HTTP/1.1\r\nHost: example.com\r\n")
          .responses(1)
          .wait(ms(100))],
      ),
      (
        named("h2_", "before_the_request_headers"),
        vec![
          Step::new(&open).responses(0).wait(ms(400)),
          Step::new(&[&rest[..], &get_3[..]].concat())
            .responses(0)
            .wait(ms(150)),
        ],
      ),
      (
        named("h2_", "with_trailers_left_open"),
        vec![
          Step::new(&post_and_trailers).responses(0).wait(ms(400)),
          Step::new(&[&rest[..], &get_3[..]].concat())
            .responses(0)
            .wait(ms(150)),
        ],
      ),
    ]
  };
  vec![
    (
      Additions {
        hcm: "stream_idle_timeout: 0.2s",
        ..Additions::default()
      },
      cases("stream_idle_timeout"),
    ),
    (
      Additions {
        common: ", max_stream_duration: 0.2s",
        ..Additions::default()
      },
      cases("max_stream_duration"),
    ),
  ]
}

/// Streams that last longer than the interval at which they are logged.
fn periodic_log_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let mut open = h2_hello();
  let mut block = vec![0x82, 0x86, 0x04, 0x05];
  block.extend(b"/echo");
  block.extend([0x01, 0x0b]);
  block.extend(b"example.com");
  open.extend(h2_frame(1, 0x1, 1, &block));
  vec![
    (
      Additions {
        hcm: "access_log_options: {access_log_flush_interval: 0.25s}",
        ..Additions::default()
      },
      vec![
        // A stream is logged before its headers are all in.
        (
          "periodic_access_log_before_the_request_headers",
          vec![
            Step::new(b"GET /echo HTTP/1.1\r\nHost: example.com\r\n")
              .responses(0)
              .wait(ms(370)),
            Step::new(b"\r\n"),
          ],
        ),
        (
          "h2_periodic_access_log_before_the_request_headers",
          vec![
            Step::new(&open).responses(0).wait(ms(370)),
            Step::new(&h2_frame(9, 0x4, 1, &h2_block(&[(b"x-a", b"1")])))
              .responses(0)
              .wait(ms(150)),
          ],
        ),
      ],
    ),
    (
      Additions {
        hcm: "access_log_options: {access_log_flush_interval: 0.4s}",
        ..Additions::default()
      },
      vec![(
        "periodic_access_log",
        vec![req("/slow-no-timeout", "Host: example.com\r\n")],
      )],
    ),
  ]
}

/// How the response headers of an HTTP/2 connection are coded: the client's view of a stream
/// says how its headers have the value of `server`, unless they have its place in the table.
fn http2_encoder_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let two = || {
    vec![
      Step::new(&[&h2_hello()[..], &h2_get(1, "/echo")[..]].concat())
        .responses(0)
        .wait(ms(200))
        .coding(),
      Step::new(&h2_get(3, "/echo")).responses(0).wait(ms(200)),
    ]
  };
  let options = |hcm: &'static str| Additions {
    hcm,
    ..Additions::default()
  };
  vec![
    (
      Additions::default(),
      vec![("h2_response_headers_are_huffman_coded", two())],
    ),
    (
      options("http2_protocol_options: {enable_huffman_encoding: false}"),
      vec![("h2_response_headers_without_huffman_coding", two())],
    ),
    // `hpack_table_size` is also the largest table the headers of responses are coded with.
    (
      options("http2_protocol_options: {hpack_table_size: 0}"),
      vec![("h2_response_headers_without_a_table", two())],
    ),
    (
      options("http2_protocol_options: {hpack_table_size: 20}"),
      vec![("h2_response_headers_with_a_table_too_small_for_them", two())],
    ),
    (
      options("http2_protocol_options: {hpack_table_size: 65536}"),
      vec![("h2_response_headers_with_a_large_table", two())],
    ),
    // Envoy's nghttp2 gives the table its usual size if the headers are not Huffman coded.
    (
      options("http2_protocol_options: {enable_huffman_encoding: false, hpack_table_size: 0}"),
      vec![(
        "h2_response_headers_without_huffman_coding_nor_a_table",
        two(),
      )],
    ),
  ]
}

/// The table the request headers of an HTTP/2 connection are read with, which is the usual one
/// until the client acknowledges the settings, and what a second acknowledgement does.
fn http2_table_size_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let get = |stream: u32, before: &[u8], after: &[u8]| {
    let mut block = before.to_vec();
    block.extend([0x82, 0x86, 0x04, 0x05]);
    block.extend(b"/echo");
    block.extend([0x01, 0x0b]);
    block.extend(b"example.com");
    block.extend(after);
    h2_frame(1, 0x5, stream, &block)
  };
  let keep: &[u8] = &[0x40, 0x03, b'x', b'-', b'a', 0x01, b'1'];
  let first = [&h2_hello()[..], &get(1, &[], keep)[..]].concat();
  let ack = h2_frame(4, 1, 0, &[]);
  let step = |bytes: &[u8]| Step::new(bytes).responses(0).wait(ms(200));
  let then = |bytes: Vec<u8>| vec![step(&first), step(&bytes)];
  let with = |parts: &[&[u8]]| parts.concat();
  let big: &[u8] = &[0x3f, 0xe1, 0xff, 0x03];
  let cases = |prefix: &str| -> Vec<Case> {
    let named = |n: &str| -> &'static str {
      Box::leak(format!("h2_hpack_table_{prefix}_{n}").into_boxed_str())
    };
    vec![
      (named("before_ack_reference"), then(get(3, &[], &[0xbe]))),
      (named("before_ack_update_0"), then(get(3, &[0x20], &[]))),
      (
        named("before_ack_update_100"),
        then(get(3, &[0x3f, 0x45], &[])),
      ),
      (named("before_ack_update_big"), then(get(3, big, &[]))),
      (
        named("after_ack_no_update"),
        then(with(&[&ack, &get(3, &[], &[])])),
      ),
      (
        named("after_ack_reference"),
        then(with(&[&ack, &get(3, &[], &[0xbe])])),
      ),
      (
        named("after_ack_update_0"),
        then(with(&[&ack, &get(3, &[0x20], &[])])),
      ),
      (
        named("after_ack_update_0_reference"),
        then(with(&[&ack, &get(3, &[0x20], &[0xbe])])),
      ),
      (
        named("after_ack_update_100"),
        then(with(&[&ack, &get(3, &[0x3f, 0x45], &[])])),
      ),
      (
        named("after_ack_update_100_reference"),
        then(with(&[&ack, &get(3, &[0x3f, 0x45], &[0xbe])])),
      ),
      (
        named("after_ack_update_big"),
        then(with(&[&ack, &get(3, big, &[])])),
      ),
      (
        named("after_two_acks"),
        then(with(&[&ack, &ack, &get(3, &[0x20], &[])])),
      ),
      (
        named("after_ack_then_another"),
        vec![
          step(&first),
          step(&with(&[&ack, &get(3, &[0x20], &[])])),
          step(&with(&[&ack, &get(5, &[], &[])])),
        ],
      ),
      (
        named("after_two_acks_with_a_stream"),
        then(with(&[&ack, &h2_request(3, true), &ack])),
      ),
      // One request a write, as the responses to two come in either order.
      (
        named("after_ack_update_0_then_100"),
        vec![
          step(&first),
          step(&with(&[&ack, &get(3, &[0x20, 0x3f, 0x45], keep)])),
          step(&get(5, &[], &[0xbe])),
        ],
      ),
    ]
  };
  let options = |hcm: &'static str| Additions {
    hcm,
    ..Additions::default()
  };
  vec![
    (
      options("http2_protocol_options: {hpack_table_size: 0}"),
      cases("of_0"),
    ),
    (
      options("http2_protocol_options: {hpack_table_size: 50}"),
      cases("of_50"),
    ),
    (
      options("http2_protocol_options: {hpack_table_size: 65536}"),
      cases("of_64k"),
    ),
    (Additions::default(), cases("unset")),
  ]
}

/// nghttp2's limit on the rate of `RST_STREAM` frames, which `stream_reset_burst` and
/// `stream_reset_rate` set.
fn http2_reset_rate_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let step = |bytes: &[u8]| Step::new(bytes).responses(0).wait(ms(250));
  let first = [&h2_hello()[..], &h2_get(1, "/echo")[..]].concat();
  let resets = |stream: u32, n: usize| h2_frame(3, 0, stream, &[0, 0, 0, 8]).repeat(n);
  let options = |hcm: &'static str| Additions {
    hcm,
    ..Additions::default()
  };
  let open = |stream: u32| h2_request(stream, true);
  vec![
    (
      Additions::default(),
      vec![
        (
          "h2_reset_rate_default_1000",
          vec![
            step(&first),
            step(&resets(1, 1000)),
            step(&h2_get(3, "/echo")),
          ],
        ),
        (
          "h2_reset_rate_default_1001",
          vec![
            step(&first),
            step(&resets(1, 1001)),
            step(&h2_get(3, "/echo")),
          ],
        ),
        (
          "h2_reset_rate_default_1001_and_a_request",
          vec![
            step(&first),
            step(&[&resets(1, 1001)[..], &h2_get(3, "/echo")[..]].concat()),
          ],
        ),
        (
          "h2_reset_rate_default_1001_with_a_stream",
          vec![
            step(&[&first[..], &open(3)[..]].concat()),
            step(&resets(1, 1001)),
          ],
        ),
      ],
    ),
    (
      options("http2_protocol_options: {stream_reset_burst: 3, stream_reset_rate: 0}"),
      vec![
        (
          "h2_reset_rate_burst_3_three",
          vec![step(&first), step(&resets(1, 3)), step(&h2_get(3, "/echo"))],
        ),
        (
          "h2_reset_rate_burst_3_four",
          vec![step(&first), step(&resets(1, 4)), step(&h2_get(3, "/echo"))],
        ),
        (
          "h2_reset_rate_burst_3_four_one_by_one",
          vec![
            step(&first),
            step(&resets(1, 3)),
            step(&resets(1, 1)),
            step(&h2_get(3, "/echo")),
          ],
        ),
        (
          "h2_reset_rate_burst_3_five",
          vec![step(&first), step(&resets(1, 5)), step(&h2_get(3, "/echo"))],
        ),
        (
          "h2_reset_rate_burst_3_streams",
          vec![
            step(&h2_hello()),
            step(&[&open(1)[..], &resets(1, 1)[..]].concat()),
            step(&[&open(3)[..], &resets(3, 1)[..]].concat()),
            step(&[&open(5)[..], &resets(5, 1)[..]].concat()),
            step(&[&open(7)[..], &resets(7, 1)[..]].concat()),
            step(&h2_get(9, "/echo")),
          ],
        ),
        (
          "h2_reset_rate_burst_3_four_with_a_stream",
          vec![
            step(&[&first[..], &open(3)[..]].concat()),
            step(&resets(1, 4)),
          ],
        ),
      ],
    ),
    (
      options("http2_protocol_options: {stream_reset_burst: 2, stream_reset_rate: 1}"),
      vec![(
        "h2_reset_rate_refill",
        vec![
          step(&first),
          step(&resets(1, 2)).wait(ms(1300)),
          step(&resets(1, 1)),
          step(&h2_get(3, "/echo")),
        ],
      )],
    ),
    (
      Additions {
        common: ", max_connection_duration: 0.2s",
        hcm: "drain_timeout: 0.6s\nhttp2_protocol_options: {stream_reset_burst: 3, \
              stream_reset_rate: 0}",
        ..Additions::default()
      },
      vec![
        (
          "h2_reset_rate_after_shutdown_notice",
          vec![
            step(&first).wait(ms(400)),
            step(&resets(1, 5)).wait(ms(100)),
            step(&h2_get(3, "/echo")).wait(ms(100)),
          ],
        ),
        (
          "h2_reset_rate_before_shutdown_notice",
          vec![
            step(&[&first[..], &resets(1, 5)[..]].concat()).wait(ms(100)),
            step(&h2_get(3, "/echo")).wait(ms(100)),
          ],
        ),
      ],
    ),
    (
      Additions::default(),
      vec![
        (
          "h2_reset_rate_even_stream",
          vec![step(&first), step(&resets(2, 1)), step(&h2_get(3, "/echo"))],
        ),
        (
          "h2_reset_rate_even_stream_below",
          vec![
            step(&first),
            step(&h2_get(3, "/echo")),
            step(&resets(2, 1)),
            step(&h2_get(5, "/echo")),
          ],
        ),
      ],
    ),
    (
      options("http2_protocol_options: {stream_reset_burst: 0, stream_reset_rate: 0}"),
      vec![(
        "h2_reset_rate_burst_0",
        vec![step(&first), step(&resets(1, 1)), step(&h2_get(3, "/echo"))],
      )],
    ),
  ]
}

/// The longest name and the longest value nghttp2 takes in a header block, which
/// `max_header_field_size_kb` sets.
fn http2_header_field_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let step = |bytes: &[u8]| Step::new(bytes).responses(0).wait(ms(250));
  let first = [&h2_hello()[..], &h2_get(1, "/echo")[..]].concat();
  // A request the proxy answers itself, with a header of `name` and `value` bytes.
  let sized = |name: usize, value: usize| {
    let mut block = vec![0x82, 0x86, 0x04, 0x07];
    block.extend(b"/direct");
    block.extend([0x01, 0x0b]);
    block.extend(b"example.com");
    let n = [&b"x-"[..], &vec![b'n'; name - 2]].concat();
    block.extend(h2_block(&[(&n, &vec![b'v'; value])]));
    h2_headers(3, true, &block)
  };
  let then = |bytes: Vec<u8>| vec![step(&first), step(&bytes), step(&h2_get(5, "/echo"))];
  vec![
    (
      Additions {
        hcm: "max_request_headers_kb: 600",
        ..Additions::default()
      },
      vec![
        ("h2_header_field_value_65536", then(sized(3, 65_536))),
        ("h2_header_field_value_65537", then(sized(3, 65_537))),
        ("h2_header_field_name_65536", then(sized(65_536, 3))),
        ("h2_header_field_name_65537", then(sized(65_537, 3))),
      ],
    ),
    (
      Additions {
        hcm: "max_request_headers_kb: 600\nhttp2_protocol_options: {max_header_field_size_kb: 128}",
        ..Additions::default()
      },
      vec![
        ("h2_header_field_128_value_131072", then(sized(3, 131_072))),
        ("h2_header_field_128_value_131073", then(sized(3, 131_073))),
        ("h2_header_field_128_name_131072", then(sized(131_072, 3))),
        ("h2_header_field_128_name_131073", then(sized(131_073, 3))),
        (
          "h2_header_field_128_both_65536",
          then(sized(65_536, 65_536)),
        ),
      ],
    ),
  ]
}

/// More streams than `max_concurrent_streams`, before and after the client acknowledged it.
fn http2_stream_limit_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let ms = Duration::from_millis;
  let step = |bytes: &[u8]| Step::new(bytes).responses(0).wait(ms(250));
  let ack = h2_frame(4, 1, 0, &[]);
  let open = |stream: u32| h2_request(stream, true);
  vec![(
    Additions {
      hcm: "http2_protocol_options: {max_concurrent_streams: 1}",
      ..Additions::default()
    },
    vec![
      (
        "h2_stream_limit_over_before_ack",
        vec![
          step(&[&h2_hello()[..], &open(1)[..]].concat()),
          step(&h2_get(3, "/echo")),
        ],
      ),
      (
        "h2_stream_limit_over_after_ack",
        vec![
          step(&[&h2_hello()[..], &ack[..], &open(1)[..]].concat()),
          step(&h2_get(3, "/echo")),
        ],
      ),
      (
        "h2_stream_limit_at_the_limit_after_ack",
        vec![
          step(&[&h2_hello()[..], &ack[..], &h2_get(1, "/echo")[..]].concat()),
          step(&h2_get(3, "/echo")),
        ],
      ),
      (
        "h2_stream_limit_over_then_ack",
        vec![
          step(&[&h2_hello()[..], &open(1)[..]].concat()),
          step(&[&h2_get(3, "/echo")[..], &ack[..], &h2_get(5, "/echo")[..]].concat()),
        ],
      ),
    ],
  )]
}

/// Frames that break HTTP/2, one kind of frame and one way after another, and the frames
/// nghttp2 reads nothing of: what the client is told, and what the streams are logged with.
fn http2_odd_frame_cases() -> Vec<Case> {
  let ms = Duration::from_millis;
  let step = |bytes: &[u8]| Step::new(bytes).responses(0).wait(ms(250));
  let first = [&h2_hello()[..], &h2_get(1, "/echo")[..]].concat();
  let open = [&first[..], &h2_request(3, true)[..]].concat();
  let after =
    |name: &'static str, frames: Vec<u8>| -> Case { (name, vec![step(&first), step(&frames)]) };
  let during =
    |name: &'static str, frames: Vec<u8>| -> Case { (name, vec![step(&open), step(&frames)]) };
  let f = h2_frame;
  let get = |stream: u32| h2_get(stream, "/echo");
  let mut block = vec![0x82, 0x86, 0x04, 0x05];
  block.extend(b"/echo");
  block.extend([0x01, 0x0b]);
  block.extend(b"example.com");
  let with_priority = |stream: u32, on: u32| {
    let mut p = on.to_be_bytes().to_vec();
    p.push(0);
    p.extend(&block);
    f(1, 0x25, stream, &p)
  };
  let mut padded = vec![200u8];
  padded.extend(&block);
  let mut oversized = vec![0, 0x40, 0x01, 0, 0];
  oversized.extend(3u32.to_be_bytes());
  oversized.extend(vec![b'a'; 16385]);
  // The client's preface goes on with a frame other than its `SETTINGS`.
  let preface = &h2_hello()[.. 24];
  let settings = f(4, 0, 0, &[]);
  let first_frame = |name: &'static str, frame: Vec<u8>| -> Case {
    let bytes = [preface, &frame[..], &settings[..], &get(1)[..]].concat();
    (name, vec![step(&bytes)])
  };
  let headers_first = [preface, &get(1)[..]].concat();
  let burst = |name: &'static str, frames: Vec<u8>| -> Case {
    (name, vec![step(&[&h2_hello()[..], &frames[..]].concat())])
  };
  vec![
    first_frame("h2_first_frame_headers", get(1)),
    first_frame("h2_first_frame_ping", f(6, 0, 0, &[0; 8])),
    first_frame("h2_first_frame_settings_ack", f(4, 1, 0, &[])),
    first_frame("h2_first_frame_unknown", f(0x23, 0, 0, b"xx")),
    first_frame("h2_first_frame_window_update", f(8, 0, 0, &[0, 0, 0, 1])),
    (
      "h2_first_frame_headers_split",
      vec![step(&headers_first[.. 28]), step(&headers_first[28 ..])],
    ),
    // A frame for a stream whose request ended, read with the request, while it waits for its
    // response.
    burst(
      "h2_data_after_the_request_ended",
      [&get(1)[..], &f(0, 0, 1, b"late")[..]].concat(),
    ),
    burst(
      "h2_data_ending_after_the_request_ended",
      [&get(1)[..], &f(0, 1, 1, b"late")[..]].concat(),
    ),
    burst(
      "h2_headers_after_the_request_ended",
      [
        &get(1)[..],
        &f(1, 5, 1, &[0, 3, b'x', b'-', b't', 1, b'1'])[..],
      ]
      .concat(),
    ),
    after("h2_odd_frame_ping_on_a_stream", f(6, 0, 1, &[0; 8])),
    after("h2_odd_frame_ping_long", f(6, 0, 0, &[0; 9])),
    after("h2_odd_frame_settings_on_a_stream", f(4, 0, 1, &[])),
    after(
      "h2_odd_frame_settings_ack_with_payload",
      f(4, 1, 0, &[0, 3, 0, 0, 0, 1]),
    ),
    after(
      "h2_odd_frame_settings_bad_size",
      f(4, 0, 0, &[0, 3, 0, 0, 0]),
    ),
    after(
      "h2_odd_frame_settings_push_2",
      f(4, 0, 0, &[0, 2, 0, 0, 0, 2]),
    ),
    after(
      "h2_odd_frame_settings_push_1",
      [f(4, 0, 0, &[0, 2, 0, 0, 0, 1]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_settings_window_too_large",
      f(4, 0, 0, &[0, 4, 0x80, 0, 0, 0]),
    ),
    after(
      "h2_odd_frame_settings_frame_size_small",
      f(4, 0, 0, &[0, 5, 0, 0, 0x3f, 0xff]),
    ),
    after(
      "h2_odd_frame_settings_frame_size_large",
      f(4, 0, 0, &[0, 5, 1, 0, 0, 0]),
    ),
    after(
      "h2_odd_frame_settings_connect_2",
      f(4, 0, 0, &[0, 8, 0, 0, 0, 2]),
    ),
    after(
      "h2_odd_frame_settings_unknown",
      [f(4, 0, 0, &[0, 0x99, 0, 0, 0, 2]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_window_update_zero_connection",
      f(8, 0, 0, &[0, 0, 0, 0]),
    ),
    after(
      "h2_odd_frame_window_update_zero_closed_stream",
      [f(8, 0, 1, &[0, 0, 0, 0]), get(3)].concat(),
    ),
    during(
      "h2_odd_frame_window_update_zero_open_stream",
      [f(8, 0, 3, &[0, 0, 0, 0]), get(5)].concat(),
    ),
    after("h2_odd_frame_window_update_idle", f(8, 0, 5, &[0, 0, 0, 1])),
    after("h2_odd_frame_window_update_even", f(8, 0, 2, &[0, 0, 0, 1])),
    after(
      "h2_odd_frame_window_update_closed_stream",
      [f(8, 0, 1, &[0, 0, 0, 1]), get(3)].concat(),
    ),
    after("h2_odd_frame_window_update_short", f(8, 0, 0, &[0, 0, 1])),
    after("h2_odd_frame_rst_on_connection", f(3, 0, 0, &[0, 0, 0, 8])),
    after("h2_odd_frame_rst_idle", f(3, 0, 5, &[0, 0, 0, 8])),
    after("h2_odd_frame_rst_even", f(3, 0, 2, &[0, 0, 0, 8])),
    after("h2_odd_frame_rst_short", f(3, 0, 1, &[0, 0, 8])),
    after(
      "h2_odd_frame_rst_closed",
      [f(3, 0, 1, &[0, 0, 0, 8]), get(3)].concat(),
    ),
    after("h2_odd_frame_priority_short", f(2, 0, 1, &[0; 4])),
    after(
      "h2_odd_frame_priority_self",
      [f(2, 0, 3, &[0, 0, 0, 3, 0]), get(5)].concat(),
    ),
    after(
      "h2_odd_frame_priority_idle",
      [f(2, 0, 7, &[0, 0, 0, 0, 0]), get(3)].concat(),
    ),
    after("h2_odd_frame_goaway_on_a_stream", f(7, 0, 1, &[0; 8])),
    after("h2_odd_frame_goaway_short", f(7, 0, 0, &[0; 4])),
    after(
      "h2_odd_frame_goaway",
      [f(7, 0, 0, &[0; 8]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_goaway_with_an_error",
      [f(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 2]), get(3)].concat(),
    ),
    during(
      "h2_odd_frame_goaway_with_a_stream",
      [f(7, 0, 0, &[0; 8]), f(0, 1, 3, b"hi")].concat(),
    ),
    after(
      "h2_odd_frame_push_promise",
      f(5, 0x4, 1, &[0, 0, 0, 2, 0x82]),
    ),
    after(
      "h2_odd_frame_push_promise_idle",
      f(5, 0x4, 3, &[0, 0, 0, 2, 0x82]),
    ),
    after("h2_odd_frame_headers_on_connection", f(1, 0x5, 0, &block)),
    after("h2_odd_frame_headers_on_an_even_stream", get(2)),
    after(
      "h2_odd_frame_headers_that_depend_on_their_stream",
      [with_priority(3, 3), get(5)].concat(),
    ),
    after(
      "h2_odd_frame_headers_that_depend_on_another",
      with_priority(3, 1),
    ),
    after("h2_odd_frame_continuation_alone", f(9, 0x4, 1, &[0x82])),
    after(
      "h2_odd_frame_continuation_alone_idle",
      f(9, 0x4, 3, &[0x82]),
    ),
    after(
      "h2_odd_frame_continuation_on_connection",
      f(9, 0x4, 0, &[0x82]),
    ),
    after("h2_odd_frame_data_idle", f(0, 0, 5, b"a")),
    after("h2_odd_frame_data_even", f(0, 0, 2, b"a")),
    after(
      "h2_odd_frame_data_even_below",
      [get(3), f(0, 0, 2, b"a")].concat(),
    ),
    during(
      "h2_odd_frame_data_padded_too_far",
      [f(0, 0x8, 3, &[5, b'a']), get(5)].concat(),
    ),
    // The data of a frame read in two pieces is decoded at once.
    (
      "h2_odd_frame_data_in_two_reads",
      vec![
        step(&open),
        step(&f(0, 1, 3, b"abcdef")[.. 12]),
        step(b"def"),
      ],
    ),
    // The request ends once the padding of the frame that ends it is in.
    during(
      "h2_odd_frame_data_ending_with_padding_still_to_come",
      f(0, 0x9, 3, &[3, b'a', b'b', 0, 0, 0])[.. 13].to_vec(),
    ),
    (
      "h2_odd_frame_data_ending_with_padding_that_comes_later",
      vec![
        step(&open),
        step(&f(0, 0x9, 3, &[3, b'a', b'b', 0, 0, 0])[.. 13]),
        step(&[0, 0]),
      ],
    ),
    during(
      "h2_odd_frame_data_empty_ending_with_padding_still_to_come",
      f(0, 0x9, 3, &[3, 0, 0, 0])[.. 11].to_vec(),
    ),
    // `DATA` for a stream passed over, which nghttp2 skips whole.
    after(
      "h2_odd_frame_data_padded_empty_passed_over",
      [get(5), f(0, 0x8, 3, &[])].concat(),
    ),
    after(
      "h2_odd_frame_data_padded_too_far_passed_over",
      [get(5), f(0, 0x8, 3, &[9, b'a'])].concat(),
    ),
    during(
      "h2_odd_frame_empty_data_around_data_passed_over",
      [get(7), f(0, 0, 3, &[]), f(0, 0, 5, b"abc"), f(0, 0, 3, &[])].concat(),
    ),
    // What the frames read with a frame that ends the connection had for the client.
    after(
      "h2_odd_frame_ping_then_data_on_the_connection",
      [f(6, 0, 0, &[0; 8]), f(0, 0, 0, b"a")].concat(),
    ),
    after("h2_odd_frame_headers_bad_index_before_the_frame_ends", {
      let mut cut = f(1, 0x5, 3, &[0x82; 100]);
      cut[10] = 0x80 | 70;
      cut.truncate(11);
      cut
    }),
    after("h2_odd_frame_headers_size_update_in_six_bytes", {
      let mut long = vec![0x3f, 0x9f, 0x80, 0x80, 0x80, 0x00];
      long.extend(&block);
      f(1, 0x5, 3, &long)
    }),
    after(
      "h2_odd_frame_headers_size_update_after_a_header_cut_short",
      {
        let mut cut = f(1, 0x5, 5, &[0x82, 0x3f, 0x01]);
        cut.truncate(9 + 2);
        cut
      },
    ),
    after(
      "h2_odd_frame_headers_padding_past_the_frame_before_its_priority",
      f(1, 0x2c, 5, &[2, 0, 0, 0, 0, 16, 0x82])[.. 10].to_vec(),
    ),
    during(
      "h2_odd_frame_continuation_after_empty_data",
      [f(0, 0, 3, &[]), f(9, 0x1, 3, &[])].concat(),
    ),
    during(
      "h2_odd_frame_headers_short_priority_after_empty_data",
      [f(0, 0, 3, &[]), f(1, 0x20, 5, &[])].concat(),
    ),
    after(
      "h2_odd_frame_push_promise_cut_short",
      f(5, 0x4, 1, &[0, 0, 0, 2, 0x82, 0x86, 0x84])[.. 9 + 4].to_vec(),
    ),
    after(
      "h2_odd_frame_push_promise_padded_past_its_stream_id",
      f(5, 0xc, 1, &[4, 0, 0, 0, 2, 0x82, 0, 0])[.. 9 + 1].to_vec(),
    ),
    after("h2_odd_frame_headers_huffman_end_before_the_value_ends", {
      // A Huffman coded value of 175 bytes whose first four are the end-of-string code.
      let mut value = block.clone();
      value.extend([0x01, 0xff, 0x30, 0xff, 0xff, 0xff, 0xff]);
      value.extend([b'a'; 171]);
      let mut cut = f(1, 0x5, 3, &value);
      cut.truncate(9 + block.len() + 7);
      cut
    }),
    after(
      "h2_odd_frame_large_frame_in_a_block",
      [
        &f(1, 0x1, 3, &block)[..],
        &f(0, 0, 3, &[b'a'; 16_385])[.. 20],
      ]
      .concat(),
    ),
    after(
      "h2_odd_frame_headers_padded_too_far",
      [f(1, 0xd, 3, &padded), get(5)].concat(),
    ),
    during("h2_odd_frame_frame_too_large", oversized.clone()),
    (
      "h2_odd_frame_goaway_then_a_request",
      vec![step(&first), step(&f(7, 0, 0, &[0; 8])), step(&get(3))],
    ),
    (
      "h2_odd_frame_goaway_with_an_error_then_a_request",
      vec![
        step(&first),
        step(&f(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 2])),
        step(&get(3)),
      ],
    ),
    // A `PING` read with the `GOAWAY` of a client with no stream left gets no acknowledgement.
    after(
      "h2_odd_frame_goaway_and_a_ping_at_once",
      [f(7, 0, 0, &[0; 8]), f(6, 0, 0, &[1; 8])].concat(),
    ),
    after(
      "h2_odd_frame_goaway_odd_last",
      [f(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_goaway_last_grows",
      [
        f(7, 0, 0, &[0, 0, 0, 2, 0, 0, 0, 0]),
        f(7, 0, 0, &[0, 0, 0, 4, 0, 0, 0, 0]),
        get(3),
      ]
      .concat(),
    ),
    after(
      "h2_odd_frame_goaway_last_stays",
      [
        f(7, 0, 0, &[0, 0, 0, 2, 0, 0, 0, 0]),
        f(7, 0, 0, &[0, 0, 0, 2, 0, 0, 0, 0]),
        get(3),
      ]
      .concat(),
    ),
    after(
      "h2_odd_frame_headers_on_an_even_stream_below",
      [get(3), get(2)].concat(),
    ),
    during("h2_odd_frame_settings_on_an_open_stream", f(4, 0, 3, &[])),
    during("h2_odd_frame_ping_on_an_open_stream", f(6, 0, 3, &[0; 8])),
    during("h2_odd_frame_goaway_on_an_open_stream", f(7, 0, 3, &[0; 8])),
    during(
      "h2_odd_frame_push_promise_on_an_open_stream",
      f(5, 0x4, 3, &[0, 0, 0, 2, 0x82]),
    ),
    during(
      "h2_odd_frame_rst_idle_with_a_stream",
      f(3, 0, 7, &[0, 0, 0, 8]),
    ),
    during(
      "h2_odd_frame_window_update_zero_connection_with_a_stream",
      f(8, 0, 0, &[0; 4]),
    ),
    after(
      "h2_odd_frame_priority_short_on_connection",
      f(2, 0, 0, &[0; 4]),
    ),
    after("h2_odd_frame_push_promise_short", f(5, 0x4, 1, &[0, 0, 0])),
    after(
      "h2_odd_frame_headers_with_a_short_priority",
      f(1, 0x25, 3, &[0, 0, 0, 0]),
    ),
    after(
      "h2_odd_frame_headers_with_a_short_pad_and_priority",
      f(1, 0x2d, 3, &[0, 0, 0, 0]),
    ),
    after(
      "h2_odd_frame_headers_on_connection_with_priority",
      f(1, 0x25, 0, &[0, 0, 0, 0, 0, 0x82]),
    ),
    after(
      "h2_odd_frame_settings_33",
      f(4, 0, 0, &[0, 0x99, 0, 0, 0, 2].repeat(33)),
    ),
    after(
      "h2_odd_frame_settings_32",
      [f(4, 0, 0, &[0, 0x99, 0, 0, 0, 2].repeat(32)), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_settings_push_2_then_1",
      [f(4, 0, 0, &[0, 2, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_settings_push_1_then_2",
      [f(4, 0, 0, &[0, 2, 0, 0, 0, 1, 0, 2, 0, 0, 0, 2]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_settings_no_priorities_2",
      f(4, 0, 0, &[0, 9, 0, 0, 0, 2]),
    ),
    after(
      "h2_odd_frame_settings_no_priorities_late",
      [f(4, 0, 0, &[0, 9, 0, 0, 0, 1]), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_settings_no_priorities_late_0",
      [f(4, 0, 0, &[0, 9, 0, 0, 0, 0]), get(3)].concat(),
    ),
    (
      "h2_odd_frame_settings_no_priorities_first",
      vec![
        step(
          &[
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
            f(4, 0, 0, &[0, 9, 0, 0, 0, 1]),
            get(1),
          ]
          .concat(),
        ),
        step(&[f(4, 0, 0, &[0, 9, 0, 0, 0, 1]), get(3)].concat()),
        step(&[f(4, 0, 0, &[0, 9, 0, 0, 0, 0]), get(5)].concat()),
      ],
    ),
    during(
      "h2_odd_frame_settings_window_overflows_a_stream",
      [
        f(8, 0, 3, &[0x7f, 0xff, 0, 0]),
        f(4, 0, 0, &[0, 4, 0x7f, 0xff, 0xff, 0xff]),
        get(5),
      ]
      .concat(),
    ),
    after(
      "h2_odd_frame_unknown_frame",
      [f(0xfa, 0, 0, b"x"), get(3)].concat(),
    ),
    after(
      "h2_odd_frame_unknown_frame_on_a_stream",
      [f(0xfa, 0, 9, b"x"), get(3)].concat(),
    ),
  ]
}

/// The connection manager with the formatter that keeps the keys of a request's headers.
fn preserve_case(options: &str) -> Additions<'static> {
  let hcm = format!(
    "http_protocol_options:\n  accept_http_10: true\n  default_host_for_http_10: \
     other.example.com\n  header_key_format:\n    stateful_formatter:\n      name: \
     preserve_case\n      typed_config:\n        \"@type\": \
     type.googleapis.com/envoy.extensions.http.header_formatters.preserve_case.v3.\
     PreserveCaseFormatterConfig{options}"
  );
  Additions {
    hcm: Box::leak(hcm.into_boxed_str()),
    ..Additions::default()
  }
}

/// Requests whose headers come in mixed case, for what the upstreams then get.
fn preserve_case_cases(name: &str) -> Vec<Case> {
  let named = |case: &str| -> &'static str { Box::leak(format!("{name}_{case}").into_boxed_str()) };
  let mixed = "X-Foo: 1\r\nx-bar: 2\r\nX-Bar: 3\r\nUser-AGENT: u\r\nACCEPT: */*\r\nX_Under: 4\r\n";
  let with = |path: &str, host: &str| req(path, &format!("Host: {host}\r\n{mixed}"));
  vec![
    (
      named("get"),
      vec![
        with("/echo", "example.com"),
        with("/repeated", "example.com"),
      ],
    ),
    (
      named("chunked_body"),
      vec![Step::new(
        format!(
          "POST /echo HTTP/1.1\r\nHOST: example.com\r\nTransfer-Encoding: \
           chunked\r\n{mixed}\r\n2\r\nhi\r\n0\r\n\r\n"
        )
        .as_bytes(),
      )],
    ),
    (
      named("body_with_a_length"),
      vec![Step::new(
        format!("POST /echo HTTP/1.1\r\nhost: example.com\r\nCONTENT-LENGTH: 2\r\n{mixed}\r\nhi")
          .as_bytes(),
      )],
    ),
    (
      named("no_body_without_a_length"),
      vec![Step::new(
        format!("POST /echo HTTP/1.1\r\nHost: example.com\r\n{mixed}\r\n").as_bytes(),
      )],
    ),
    (
      // Named as the mirror cases are, for what differs in a mirror's `x-forwarded-for`.
      Box::leak(format!("mirrored_{name}").into_boxed_str()),
      vec![req(
        "/m/two/x",
        &format!("Host: mirrors.example.com\r\nX-Drop: 1\r\n{mixed}"),
      )],
    ),
    (
      named("retried"),
      vec![with("/r/policy/fail-first", "retries.example.com")],
    ),
    (
      named("redirected"),
      vec![with("/ir/found", "redirects.example.com")],
    ),
    (
      named("websocket"),
      vec![upgrade("/ws", "websocket", mixed, ""), raw("ping")],
    ),
    (
      named("absolute_url"),
      vec![with("http://Other.example.com:8080/echo?b", "example.com")],
    ),
    (
      named("http10_without_a_host"),
      vec![Step::new(
        format!("GET /echo HTTP/1.0\r\n{mixed}\r\n").as_bytes(),
      )],
    ),
    (
      named("to_http2"),
      vec![with("/h2/echo", "grpc-web.example.com")],
    ),
  ]
}

fn http1_option_cases() -> Vec<Case> {
  let http10 = |path: &str, headers: &str| {
    Step::new(format!("GET {path} HTTP/1.0\r\n{headers}\r\n").as_bytes())
  };
  let host = "Host: example.com\r\n";
  let keep_alive = "Host: example.com\r\nConnection: keep-alive\r\n";
  vec![
    ("http10", vec![http10("/", host)]),
    (
      "http10_proxied_100",
      vec![http10("/continue", keep_alive), http10("/", keep_alive)],
    ),
    ("proper_case_1xx", vec![get("/continue")]),
    (
      "http10_for_other_versions",
      vec![
        Step::new(b"GET / HTTP/1.2\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n"),
        Step::new(b"GET / HTTP/0.9\r\nHost: example.com\r\n\r\n"),
      ],
    ),
    (
      "http10_keep_alive",
      vec![http10("/", keep_alive), http10("/repeated", keep_alive)],
    ),
    (
      "http10_keep_alive_without_length",
      vec![http10("/chunked", keep_alive), http10("/", keep_alive)],
    ),
    ("http10_until_close", vec![http10("/until-close", host)]),
    ("http10_no_content", vec![http10("/no-content", keep_alive)]),
    (
      "http10_head",
      vec![Step::new(
        b"HEAD /chunked HTTP/1.0\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n",
      )],
    ),
    ("http10_default_host", vec![http10("/", "")]),
    (
      "http10_post",
      vec![Step::new(
        b"POST /echo HTTP/1.0\r\nHost: example.com\r\nContent-Length: 2\r\n\r\nhi",
      )],
    ),
    (
      "http10_absolute_url",
      vec![http10("http://other.example.com/", "")],
    ),
    (
      "http10_local_reply",
      vec![http10(
        "/",
        "Host: noroute.example.com\r\nConnection: keep-alive\r\n",
      )],
    ),
    (
      "custom_method",
      vec![Step::new(
        b"FOO-BAR / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      )],
    ),
    (
      "chunked_with_length",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: \
          chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
      )],
    ),
    (
      "request_trailers",
      vec![Step::new(
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
          2\r\nhi\r\n0\r\nx-trailer: 1\r\n\r\n",
      )],
    ),
    // A chunk with more data than its size says, then a request after it.
    (
      "chunk_longer_than_its_size",
      vec![
        Step::new(
          b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
            5\r\nhello!!\r\n0\r\n\r\n",
        ),
        get("/after"),
      ],
    ),
    (
      "chunk_longer_than_its_size_to_a_backend_that_answers_first",
      vec![
        Step::new(
          b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
            5\r\nhello!!\r\n0\r\n\r\n",
        ),
        get("/after"),
      ],
    ),
    ("proper_case", vec![get("/repeated"), get("/chunked")]),
    (
      "proper_case_not_of_trailers",
      vec![req("/h2/trailers", "Host: grpc-web.example.com\r\n")],
    ),
  ]
}

#[test]
fn hcm_v2_with_filters_needs_load_globally() {
  let Some(envoy_bin) = std::env::var_os("ENVOY_BIN").map(PathBuf::from) else {
    eprintln!("skipped: set ENVOY_BIN to an Envoy binary to run the compatibility tests");
    return;
  };
  let backend = Backend::start();
  // A port given to a listener can be taken by another connection before Envoy binds it.
  let mut tries = 0;
  let log = loop {
    let Err(log) = Envoy::try_start(&envoy_bin, &module_dir(), &backend, false) else {
      panic!("envoy started HCM v2 with a dynamic module filter without load_globally");
    };
    if !log.contains("Address already in use") || tries == 5 {
      break log;
    }
    tries += 1;
  };
  assert!(
    log.contains("load the HCM v2 module with load_globally: true"),
    "{log}"
  );
}

const LOCAL_REPLY_MAPPERS: &str = r#"local_reply_config:
  body_format:
    text_format_source:
      inline_string: "%LOCAL_REPLY_BODY% (%RESPONSE_CODE% %RESPONSE_CODE_DETAILS%)\n"
  mappers:
  - filter:
      and_filter:
        filters:
        - header_filter: {header: {name: x-lr, string_match: {exact: rl}}}
        - response_flag_filter: {flags: [RL]}
    body: {inline_string: "mapped %RESPONSE_FLAGS%"}
  - filter:
      metadata_filter:
        matcher: {filter: recorder, path: [{key: tag}], value: {string_match: {exact: lr}}}
        match_if_key_not_found: false
    status_code: 418
    body: {inline_string: "tagged %DYNAMIC_METADATA(recorder:tag)%"}
  - filter:
      and_filter:
        filters:
        - header_filter: {header: {name: x-lr, string_match: {exact: status}}}
        - status_code_filter: {comparison: {op: EQ, value: {default_value: 404, runtime_key: lr.status}}}
    status_code: 410
    body: {inline_string: gone}
    headers_to_add:
    - header: {key: x-lr-mapped, value: "%RESPONSE_CODE%|%RESPONSE_CODE_DETAILS%|%RESP(:status)%|%REQ(x-lr)%"}
  - filter: {header_filter: {header: {name: x-lr, string_match: {exact: json}}}}
    body_format_override:
      json_format:
        code: "%RESPONSE_CODE%"
        body: "%LOCAL_REPLY_BODY%"
        details: "%RESPONSE_CODE_DETAILS%"
        route: "%ROUTE_NAME%"
        path: "%REQ(:path)%"
        missing: "%REQ(x-missing)%"
        one: 1
        half: 0.5
        mixed: "x=%RESPONSE_CODE%%REQ(x-missing)%"
        nested: {list: ["%PROTOCOL%", null, true, "%REQ(x-missing)%"], status: "%RESP(:status)%"}
  - filter: {header_filter: {header: {name: x-lr, string_match: {exact: json-omit}}}}
    body_format_override:
      json_format:
        code: "%RESPONSE_CODE%"
        missing: "%REQ(x-missing)%"
        gone: {a: "%REQ(x-missing)%"}
        list: ["%REQ(x-missing)%", "%REQ(x-lr)%"]
      omit_empty_values: true
      content_type: application/problem+json
  - filter: {header_filter: {header: {name: x-lr, string_match: {exact: custom-ct}}}}
    body: {inline_string: custom}
    headers_to_add:
    - header: {key: content-type, value: text/custom}
  - filter: {header_filter: {header: {name: x-lr, string_match: {exact: text-source}}}}
    body_format_override:
      text_format_source: {inline_string: "src %RESPONSE_CODE% %REQ(x-missing)%"}
      omit_empty_values: true
  - filter:
      and_filter:
        filters:
        - header_filter: {header: {name: x-lr, string_match: {exact: filters}}}
        - not_health_check_filter: {}
        - duration_filter: {comparison: {op: GE, value: {default_value: 0}}}
        - runtime_filter: {runtime_key: lr.sampled, percent_sampled: {numerator: 100}}
        - grpc_status_filter: {statuses: [UNAVAILABLE, UNIMPLEMENTED]}
        - log_type_filter: {types: [NotSet]}
        - status_code_filter: {comparison: {op: NE, value: {default_value: 200}}}
    body: {inline_string: all filters matched}
  - filter:
      and_filter:
        filters:
        - header_filter: {header: {name: x-lr, string_match: {exact: excluded}}}
        - grpc_status_filter: {statuses: [UNAVAILABLE], exclude: true}
        - log_type_filter: {types: [NotSet], exclude: true}
    body: {inline_string: never}
  - filter:
      or_filter:
        filters:
        - traceable_filter: {}
        - runtime_filter: {runtime_key: lr.never, percent_sampled: {numerator: 0}}
        - and_filter:
            filters:
            - header_filter: {header: {name: x-lr, string_match: {prefix: or}}}
            - status_code_filter: {comparison: {op: LE, value: {default_value: 499}}}
    body: {inline_string: or matched}
    status_code: 200"#;

const LOCAL_REPLY_JSON: &str = r#"local_reply_config:
  body_format:
    json_format:
      status: "%RESPONSE_CODE%"
      message: "%LOCAL_REPLY_BODY%"
      details: "%RESPONSE_CODE_DETAILS%"
      request: {path: "%REQ(:path)%", id: "%REQ(x-missing)%"}"#;

/// Cases of `local_reply_config`, which changes every local reply of the HCMs it is in.
fn local_reply_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let lr =
    |path: &str, host: &str, x_lr: &str| req(path, &format!("Host: {host}\r\nx-lr: {x_lr}\r\n"));
  let noroute = "noroute.example.com";
  let grpc_noroute = |x_lr: &str| {
    Step::new(
      format!(
        "POST /x HTTP/1.1\r\nHost: noroute.example.com\r\nx-lr: {x_lr}\r\nContent-Type: \
         application/grpc\r\nContent-Length: 0\r\n\r\n"
      )
      .as_bytes(),
    )
  };
  let head = |x_lr: &str| {
    Step::new(
      format!("HEAD /x HTTP/1.1\r\nHost: noroute.example.com\r\nx-lr: {x_lr}\r\n\r\n").as_bytes(),
    )
  };
  let bad_request = || Step::new(b"GET / HTTP/1.1\r\nHost: example.com\r\nbad header\r\n\r\n");
  vec![
    (
      Additions {
        hcm: LOCAL_REPLY_MAPPERS,
        ..Additions::default()
      },
      vec![
        (
          "local_reply_default_format",
          vec![lr("/x", noroute, "none")],
        ),
        (
          "local_reply_status_mapped",
          vec![lr("/x", noroute, "status")],
        ),
        (
          "local_reply_status_not_mapped",
          vec![lr("/", "other.example.com", "status")],
        ),
        ("local_reply_json", vec![lr("/x?a=1", noroute, "json")]),
        (
          "local_reply_json_of_a_direct_response",
          vec![lr("/", "other.example.com", "json")],
        ),
        (
          "local_reply_json_omit_empty",
          vec![lr("/x", noroute, "json-omit")],
        ),
        (
          "local_reply_custom_content_type",
          vec![lr("/x", noroute, "custom-ct")],
        ),
        (
          "local_reply_text_format_source",
          vec![lr("/x", noroute, "text-source")],
        ),
        ("local_reply_filters", vec![lr("/x", noroute, "filters")]),
        (
          "local_reply_filters_of_a_health_check",
          vec![lr("/hc/missing", "ep.example.com", "filters")],
        ),
        (
          "local_reply_filters_of_a_missing_cluster",
          vec![lr("/f/missing", "formats.example.com", "filters")],
        ),
        (
          "local_reply_filters_of_a_direct_response",
          vec![lr("/", "other.example.com", "filters")],
        ),
        ("local_reply_excluded", vec![lr("/x", noroute, "excluded")]),
        (
          "local_reply_of_a_rate_limited_request",
          vec![lr("/rl/grpc", "ratelimit.example.com", "rl")],
        ),
        ("local_reply_or", vec![lr("/x", noroute, "or")]),
        (
          "local_reply_metadata_filter",
          vec![
            req(
              "/x",
              "Host: noroute.example.com\r\nx-metadata: lr\r\nx-lr: status\r\n",
            ),
            req(
              "/x",
              "Host: noroute.example.com\r\nx-metadata: other\r\nx-lr: status\r\n",
            ),
          ],
        ),
        ("local_reply_grpc_json", vec![grpc_noroute("json")]),
        ("local_reply_grpc_status", vec![grpc_noroute("status")]),
        ("local_reply_head_json", vec![head("json")]),
        ("local_reply_bad_request", vec![bad_request()]),
        (
          "local_reply_filter_reply",
          vec![req("/", "Host: example.com\r\nx-deny: 1\r\nx-lr: json\r\n")],
        ),
      ],
    ),
    (
      Additions {
        hcm: LOCAL_REPLY_JSON,
        ..Additions::default()
      },
      vec![
        ("local_reply_body_json", vec![lr("/x", noroute, "")]),
        (
          "local_reply_body_json_of_a_direct_response",
          vec![lr("/", "other.example.com", "")],
        ),
        ("local_reply_body_json_grpc", vec![grpc_noroute("")]),
        ("local_reply_body_json_head", vec![head("")]),
        ("local_reply_body_json_bad_request", vec![bad_request()]),
      ],
    ),
  ]
}

/// CEL expressions, each of them the filter of an access logger that writes the expression: what
/// is logged for a stream is what was true of it. Each is there negated too, which tells an
/// expression that is false from one that fails, of which neither is logged.
fn cel_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const EXPRESSIONS: &[&str] = &[
    // Literals and arithmetic.
    "1 + 2 * 3 == 7",
    "(1 + 2) * 3 == 9",
    "7 / 2 == 3",
    "-7 / 2 == -3",
    "7 % 3 == 1",
    "-7 % 3 == -1",
    "7 % -3 == 1",
    "7u / 2u == 3u",
    "1.0 / 2.0 == 0.5",
    "1.0 / 0.0 > 1e308",
    "1 / 0 == 1",
    "1 % 0 == 1",
    "1u / 0u == 1u",
    "1u % 0u == 1u",
    "9223372036854775807 + 1 > 0",
    "-9223372036854775808 - 1 < 0",
    "-9223372036854775808 / -1 > 0",
    "-9223372036854775808 % -1 == 0",
    "9223372036854775807 * 2 > 0",
    "-(-9223372036854775808) > 0",
    "0u - 1u > 0u",
    "18446744073709551615u + 1u > 0u",
    "18446744073709551615u * 2u > 0u",
    "--1 == 1",
    "- -1 == 1",
    "-1u == 1u",
    "1 + 1u == 2",
    "1 + 1.0 == 2.0",
    "1u + 1.0 == 2.0",
    "'a' + 'b' == 'ab'",
    "b'a' + b'b' == b'ab'",
    "[1] + [2] == [1, 2]",
    "0x10 == 16",
    "-0x10 == -16",
    "0xFFu == 255u",
    "1e3 == 1000.0",
    "1.5e-3 == 0.0015",
    ".5 == 0.5",
    "1 - -1 == 2",
    "2 - 1 == 1",
    "2-1 == 1",
    "1.5 + 1.5 == 3.0",
    "1.0 - 0.5 == 0.5",
    "2.0 * 0.5 == 1.0",
    "5.0 % 2.0 == 1.0",
    "-1.5 < -1.0",
    "-(1.5) == -1.5",
    // Strings and bytes.
    "'a' == \"a\"",
    "'''a'b''' == \"a'b\"",
    "'\\x41\\u00e9\\U0001F600\\101' == 'Aé😀A'",
    "r'a\\n' == 'a\\\\n'",
    "size(r'a\\n') == 3",
    "b'\\xff' == b'\\377'",
    "size(b'\\xff') == 1",
    "b'é' == b'\\xc3\\xa9'",
    "size('héllo') == 5",
    "'héllo'.size() == 5",
    "size(b'héllo') == 6",
    "'a\\tb'.size() == 3",
    "'hello'.contains('ell')",
    "contains('hello', 'x')",
    "'hello'.startsWith('he')",
    "startsWith('hello', 'he')",
    "'hello'.endsWith('lo')",
    "'hello'.startsWith(1)",
    "b'hello'.startsWith(b'he')",
    "b'hello'.contains(b'ell')",
    "'hello'.matches('^h.*o$')",
    "'hello'.matches('ell')",
    "matches('hello', 'x')",
    "'hello'.matches('^ell$')",
    "'hello'.matches(request.method)",
    "'GET'.matches(request.method)",
    "'hello'.matches('(?i)HELLO')",
    "'a.b'.matches('a\\\\.b')",
    "b'hello'.matches('ell')",
    "'a' < 'b'",
    "'a' < 'B'",
    "'abc' < 'abd'",
    "'ab' < 'abc'",
    "'' < 'a'",
    "'é' > 'z'",
    "b'a' < b'b'",
    "'a' < b'b'",
    "'a' <= 'a'",
    "'b' >= 'a'",
    // Equality across types.
    "1 == 1u",
    "1 == 1.0",
    "1u == 1.0",
    "1u == 1.5",
    "1 != 1u",
    "'a' == 1",
    "'a' != 1",
    "null == null",
    "null == 0",
    "null != 0",
    "null == false",
    "true == 1",
    "'1' == 1",
    "b'a' == 'a'",
    "[1, 2] == [1.0, 2u]",
    "[1, 2] == [1]",
    "[1, 2] != [2, 1]",
    "[1, [2, 3]] == [1, [2, 3]]",
    "[] == []",
    "[1] == 1",
    "{'a': 1} == {'a': 1.0}",
    "{'a': 1} == {'b': 1}",
    "{'a': 1, 'b': 2} == {'b': 2, 'a': 1}",
    "{} == {}",
    "{1: 'a'} == {1u: 'a'}",
    "{'a': [1]} == {'a': [1]}",
    "b'a' == b'a'",
    "0.0 / 0.0 == 0.0 / 0.0",
    "0.0 / 0.0 != 0.0 / 0.0",
    "[0.0 / 0.0] == [0.0 / 0.0]",
    "9223372036854775807 == 9223372036854775807.0",
    "9223372036854775807 == 9223372036854775808.0",
    "18446744073709551615u == 18446744073709551615.0",
    "-1 == 18446744073709551615u",
    "type(1) == type(2)",
    "type(1) == type(1u)",
    "type('a') == type(type(1))",
    "type(null) == type(null)",
    "type(1.0) == type(1)",
    "type([1]) == type([])",
    "type({}) == type({'a': 1})",
    "type(1) == int",
    "type('a') == string",
    "type(1u) == uint",
    "type(1.0) == double",
    "type(true) == bool",
    "type(b'') == bytes",
    "type([]) == list",
    "type({}) == map",
    "type(null) == null_type",
    "type(type(1)) == type",
    "type(int) == type",
    "type(duration('1s')) == google.protobuf.Duration",
    "type(timestamp(0)) == google.protobuf.Timestamp",
    "type(duration('1s')) == duration",
    "type(timestamp(0)) == timestamp",
    "type(1) == dyn",
    "int == int",
    "int == uint",
    "list == map",
    "type(metadata) == envoy.config.core.v3.Metadata",
    "type(metadata) == google.protobuf.Struct",
    "type(metadata.filter_metadata.recorder) == google.protobuf.Struct",
    "type(null) == google.protobuf.NullValue",
    "type(request.headers) == map",
    "type(request) == map",
    "type(filter_state) == map",
    "type(request.time) == google.protobuf.Timestamp",
    "type(request.duration) == google.protobuf.Duration",
    "int(1) == int",
    "type(nope) == int",
    "type(1 / 0) == int",
    "type(request.headers) == type({})",
    "type(request) == type({})",
    // Order across types.
    "1 < 2",
    "2 <= 2",
    "1 > 2",
    "2 >= 3",
    "1 < 2u",
    "-1 < 0u",
    "1u < 1.5",
    "2 > 1.5",
    "1.5 < 2",
    "1.5 < 2u",
    "9223372036854775807 < 9223372036854775808.0",
    "18446744073709551615u < 18446744073709551616.0",
    "1 < 0.0 / 0.0",
    "1 > 0.0 / 0.0",
    "0.0 / 0.0 < 1",
    "false < true",
    "true < true",
    "'a' < 1",
    "1 < 'a'",
    "[1] < [2]",
    "null < null",
    "null < 1",
    // Logic.
    "true && true",
    "true && false",
    "false && 1 / 0 > 0",
    "1 / 0 > 0 && false",
    "1 / 0 > 0 && true",
    "true && 1 / 0 > 0",
    "true && 1",
    "1 && true",
    "1 && false",
    "false && 1",
    "true || 1 / 0 > 0",
    "1 / 0 > 0 || true",
    "1 / 0 > 0 || false",
    "false || false",
    "false || 1",
    "1 || true",
    "true || 1",
    "true && true && nope && false",
    "false || nope || true",
    "nope",
    "nope == nope",
    "nope.a.b == 1",
    "!nope",
    "!true",
    "!!true",
    "!1",
    "!!1",
    "true ? true : false",
    "false ? false : true",
    "true ? true : 1 / 0 > 0",
    "false ? 1 / 0 > 0 : true",
    "1 ? true : true",
    "1 / 0 > 0 ? true : true",
    "(true ? 1 : 2) == 1",
    "(false ? 1 : 'a') == 'a'",
    "true ? false : true ? true : true",
    "true || false && false",
    "(true || false) && false",
    "1 == 1 == true",
    "1 < 2 == true",
    // Containers.
    "1 in [1, 2]",
    "1.0 in [1, 2]",
    "1u in [1, 2]",
    "3 in [1, 2]",
    "'a' in [1]",
    "'a' in ['a', 1]",
    "null in [null]",
    "[1] in [[1]]",
    "1 in []",
    "'a' in {'a': 1}",
    "'b' in {'a': 1}",
    "1 in {1u: 1}",
    "1u in {1: 1}",
    "1.0 in {1: 1}",
    "1.5 in {1: 1}",
    "true in {true: 1}",
    "'a' in {1: 1}",
    "null in {1: 1}",
    "[1] in {1: 1}",
    "1 in 1",
    "1 in 'a'",
    "[1, 2][1] == 2",
    "[1, 2][1u] == 2",
    "[1, 2][1.0] == 2",
    "[1, 2][1.5] == 2",
    "[1, 2][2] == 2",
    "[1, 2][-1] == 2",
    "[1, 2]['a'] == 2",
    "[[1, 2], [3]][0][1] == 2",
    "{'a': 1}['a'] == 1",
    "{'a': 1}['b'] == 1",
    "{'a': 1}.a == 1",
    "{'a': 1}.b == 1",
    "has({'a': 1}.a)",
    "has({'a': 1}.b)",
    "has({'a': null}.a)",
    "{1: 'a', 2u: 'b', true: 'c'}[2] == 'b'",
    "{1: 'a', 2u: 'b', true: 'c'}[1u] == 'a'",
    "{1: 'a', 2u: 'b', true: 'c'}[true] == 'c'",
    "{1: 'a'}[1.0] == 'a'",
    "{1: 'a'}[1.5] == 'a'",
    "{1: 'a'}['a'] == 'a'",
    "{1.5: 1} == {1.5: 1}",
    "{1: 1, 1: 2}[1] == 1",
    "{1: 1, 1u: 2}[1] == 1",
    "{1: 1, 1u: 2}[1u] == 2",
    "{1u: 2, 1: 1}[1] == 1",
    "{1u: 2, 1: 1}[1.0] == 1",
    "{1u: 2}[1] == 2",
    "{1: 1, 1u: 2}.size() == 2",
    "{true: 1, 1: 2}[true] == 1",
    "{'a': 1, 'a': 2}['a'] == 1",
    "1 in {1: 1, 1u: 2}",
    "{1: 1} == {1u: 1}",
    "{1: 1, 2: 2} == {2u: 2, 1u: 1}",
    "response.trailers == {}",
    "response.trailers == request",
    "request == response",
    "request == {'a': 1}",
    "{} == request",
    "request in [request]",
    "request in [{}]",
    "{'a': request}.a == {}",
    "{'a': {'b': [1, 2]}}.a.b[1] == 2",
    "{null: 1}[null] == 1",
    "{[1]: 1} == {[1]: 1}",
    "size([1, 2]) == 2",
    "[1, 2].size() == 2",
    "size({'a': 1}) == 1",
    "{'a': 1, 'b': 2}.size() == 2",
    "size(1) == 1",
    "size([]) == 0",
    "size({}) == 0",
    "1.a == 1",
    "'a'.a == 1",
    "[1].a == 1",
    "null.a == 1",
    "has(null.a)",
    "has(1.a)",
    "'a'[0] == 'a'",
    "[1, 1 / 0][0] == 1",
    "{'a': 1 / 0}.size() == 1",
    "[1, 2,] == [1, 2]",
    "{'a': 1,} == {'a': 1}",
    // Conversions.
    "int(1) == 1",
    "int(1u) == 1",
    "int(18446744073709551615u) == 1",
    "int(1.9) == 1",
    "int(-1.9) == -1",
    "int(1e30) == 1",
    "int(9223372036854775807.0) == 1",
    "int(-9223372036854775808.0) < 0",
    "int(9.2e18) > 0",
    "int(0.0 / 0.0) == 0",
    "int('12') == 12",
    "int(' 12') == 12",
    "int('+12') == 12",
    "int('-12') == -12",
    "int('0x10') == 16",
    "int('1.5') == 1",
    "int('a') == 1",
    "int('') == 0",
    "int('9223372036854775808') > 0",
    "int(true) == 1",
    "int(null) == 0",
    "uint(1) == 1u",
    "uint(-1) == 1u",
    "uint(1.9) == 1u",
    "uint(-0.5) == 0u",
    "uint(-1.0) == 0u",
    "uint(1e30) == 0u",
    "uint(18446744073709551615.0) > 0u",
    "uint('12') == 12u",
    "uint('-1') == 1u",
    "uint('+1') == 1u",
    "uint(true) == 1u",
    "double(1) == 1.0",
    "double(1u) == 1.0",
    "double('1.5') == 1.5",
    "double('1e3') == 1000.0",
    "double(' 1.5 ') == 1.5",
    "double('.5') == 0.5",
    "double('5.') == 5.0",
    "double('inf') > 1e308",
    "double('-inf') < -1e308",
    "double('Infinity') > 1e308",
    "double('nan') != double('nan')",
    "double('NaN') != double('NaN')",
    "double('0x10') == 16.0",
    "double('0X1.8p1') == 3.0",
    "double('-0x10') == -16.0",
    "double('0x') == 0.0",
    "double('1e') == 1.0",
    "double('1e+') == 1.0",
    "double('+1') == 1.0",
    "double('--1') == 1.0",
    "double('1.5f') == 1.5",
    "double('1,5') == 1.5",
    "double('1e400') > 1e308",
    "double('1e-400') == 0.0",
    "double('INF') > 1e308",
    "double('+inf') > 1e308",
    "double('infinit') > 1e308",
    "double('nan(1)') != 1.0",
    "int('1e3') == 1000",
    "int('1 ') == 1",
    "int('\\t1\\n') == 1",
    "int('- 1') == -1",
    "uint(-0.0) == 0u",
    "uint(18446744073709551616.0) > 0u",
    "uint(' 1 ') == 1u",
    "uint('1u') == 1u",
    "uint('0x10') == 16u",
    "double('1_0') == 10.0",
    "double('a') == 1.0",
    "double('') == 0.0",
    "double(true) == 1.0",
    "bool(true)",
    "bool('true')",
    "bool('TRUE')",
    "bool('True')",
    "bool('t')",
    "bool('1')",
    "bool('tRUE')",
    "!bool('false')",
    "!bool('f')",
    "!bool('0')",
    "!bool('F')",
    "bool('yes')",
    "bool(1)",
    "bytes('a') == b'a'",
    "bytes(b'a') == b'a'",
    "bytes(1) == b'1'",
    "dyn(1) == 1",
    "dyn('a') == 'a'",
    "dyn([1])[0] == 1",
    "type(dyn(1)) == type(1)",
    // Durations and timestamps.
    "duration('1h30m') == duration('90m')",
    "duration('-1.5s') == duration('-1500ms')",
    "duration('1ms1us1ns') == duration('1001001ns')",
    "duration('0') == duration('0s')",
    "duration('+1s') == duration('1s')",
    "duration('1.s') == duration('1s')",
    "duration('.5s') == duration('500ms')",
    "duration('1') == duration('1s')",
    "duration('s') == duration('1s')",
    "duration('1d') == duration('24h')",
    "duration('') == duration('0')",
    "duration(' 1s') == duration('1s')",
    "duration('1h 1m') == duration('61m')",
    "duration('inf') > duration('1h')",
    "duration('315576000000s') > duration('1h')",
    "duration('315576000001s') > duration('1h')",
    "duration('1S') == duration('1s')",
    "duration(duration('1s')) == duration('1s')",
    "duration(1) == duration('1s')",
    "duration('1h') + duration('1m') == duration('61m')",
    "duration('1h') - duration('1m') == duration('59m')",
    "duration('1h') < duration('2h')",
    "duration('1h') * 2 == duration('2h')",
    "-duration('1h') < duration('0')",
    "duration('90m').getHours() == 1",
    "duration('90m').getMinutes() == 90",
    "duration('90m').getSeconds() == 5400",
    "duration('1.5s').getMilliseconds() == 500",
    "duration('-1.5s').getMilliseconds() == -500",
    "duration('-90m').getHours() == -1",
    "duration('1h').getDate() == 1",
    "duration('1h').getHours('UTC') == 1",
    "timestamp('1970-01-01T00:00:01Z') == timestamp(1)",
    "timestamp('1970-01-01T01:00:00+01:00') == timestamp(0)",
    "timestamp('1970-01-01T00:00:00.5Z') > timestamp(0)",
    "timestamp('1970-01-01T00:00:00.123456789Z') > timestamp(0)",
    "timestamp('1970-01-01t00:00:01z') == timestamp(1)",
    "timestamp('1970-01-01 00:00:01Z') == timestamp(1)",
    "timestamp('1970-01-01T00:00:01') == timestamp(1)",
    "timestamp('1970-01-01') == timestamp(0)",
    "timestamp('1970-1-1T00:00:01Z') == timestamp(1)",
    "timestamp('1970-01-01T0:0:1Z') == timestamp(1)",
    "timestamp('1970-01-01T00:00:01.Z') == timestamp(1)",
    "timestamp('1970-01-01T00:00:01,5Z') == timestamp(1)",
    "timestamp('1970-01-01T00:00:01+0100') < timestamp(1)",
    "timestamp('1970-01-01T00:00:01+01') < timestamp(1)",
    "timestamp('1970-01-01T00:00:01+1:00') < timestamp(1)",
    "timestamp('1970-01-01T00:00:01+01:00:00') < timestamp(1)",
    "timestamp('1970-01-01T00:00:01-00:00') == timestamp(1)",
    "timestamp('1970-01-01T00:00:01+24:00') < timestamp(1)",
    "timestamp('1970-01-01T00:00:01+00:60') < timestamp(1)",
    "timestamp('1970-01-01T00:00:01UTC') == timestamp(1)",
    "timestamp('70-01-01T00:00:01Z') < timestamp(0)",
    "timestamp('+1970-01-01T00:00:01Z') == timestamp(1)",
    "timestamp('-0001-01-01T00:00:00Z') < timestamp(0)",
    "timestamp('1970-001-01T00:00:01Z') == timestamp(1)",
    "timestamp('1970-01-01T00:00:01.1234567891Z') > timestamp(1)",
    "timestamp(' 1970-01-01T00:00:01Z ') == timestamp(1)",
    "timestamp('1970-02-29T00:00:00Z') > timestamp(0)",
    "timestamp('1970-01-01T23:59:60Z') == timestamp(86400)",
    "timestamp('1970-01-01T00:00:61Z') > timestamp(0)",
    "timestamp('1970-01-01T00:60:00Z') > timestamp(0)",
    "timestamp('nope') == timestamp(0)",
    "timestamp('1970-13-01T00:00:00Z') == timestamp(0)",
    "timestamp('1970-02-30T00:00:00Z') == timestamp(0)",
    "timestamp('1970-01-01T24:00:00Z') == timestamp(86400)",
    "timestamp('1970-01-01T00:00:60Z') == timestamp(60)",
    "timestamp('9999-12-31T23:59:59Z') > timestamp(0)",
    "timestamp('10000-01-01T00:00:00Z') > timestamp(0)",
    "timestamp('0001-01-01T00:00:00Z') < timestamp(0)",
    "timestamp('0000-01-01T00:00:00Z') < timestamp(0)",
    "timestamp(timestamp(1)) == timestamp(1)",
    "timestamp(1.5) == timestamp(1)",
    "timestamp(-1) < timestamp(0)",
    "timestamp(253402300800) > timestamp(0)",
    "int(timestamp('1970-01-01T00:01:00Z')) == 60",
    "int(timestamp('1969-12-31T23:59:59.5Z')) == -1",
    "timestamp(0) + duration('1s') == timestamp(1)",
    "duration('1s') + timestamp(0) == timestamp(1)",
    "timestamp(10) - duration('1s') == timestamp(9)",
    "timestamp(10) - timestamp(4) == duration('6s')",
    "duration('1s') - timestamp(0) == timestamp(1)",
    "timestamp(1) + timestamp(1) == timestamp(2)",
    "timestamp(1) < timestamp(2)",
    "timestamp(1) < duration('2s')",
    "timestamp('2024-02-29T12:34:56.789Z').getFullYear() == 2024",
    "timestamp('2024-02-29T12:34:56.789Z').getMonth() == 1",
    "timestamp('2024-02-29T12:34:56.789Z').getDayOfYear() == 59",
    "timestamp('2024-02-29T12:34:56.789Z').getDayOfMonth() == 28",
    "timestamp('2024-02-29T12:34:56.789Z').getDate() == 29",
    "timestamp('2024-02-29T12:34:56.789Z').getDayOfWeek() == 4",
    "timestamp('2024-02-29T12:34:56.789Z').getHours() == 12",
    "timestamp('2024-02-29T12:34:56.789Z').getMinutes() == 34",
    "timestamp('2024-02-29T12:34:56.789Z').getSeconds() == 56",
    "timestamp('2024-02-29T12:34:56.789Z').getMilliseconds() == 789",
    "timestamp('2024-02-29T23:30:00Z').getDate('+01:00') == 1",
    "timestamp('2024-02-29T23:30:00Z').getMonth('+01:00') == 2",
    "timestamp('2024-02-29T23:30:00Z').getHours('-02:30') == 21",
    "timestamp('2024-02-29T23:30:00Z').getHours('UTC') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('02:00') == 1",
    "timestamp('2024-02-29T23:30:00Z').getHours('+2') == 1",
    "timestamp('2024-02-29T23:30:00Z').getHours('1:30') == 1",
    "timestamp('2024-02-29T23:30:00Z').getHours('+1:5') == 0",
    "timestamp('2024-02-29T23:30:00Z').getHours('-0:30') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('1.5:00') == 1",
    "timestamp('2024-02-29T23:30:00Z').getHours('01:00:00') == 0",
    "timestamp('2024-02-29T23:30:00Z').getHours(':30') == 0",
    "timestamp('2024-02-29T23:30:00Z').getHours('1:') == 0",
    "timestamp('2024-02-29T23:30:00Z').getHours('utc') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('Z') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('GMT') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('UTC+1') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('99:00') == 2",
    "timestamp('2024-02-29T23:30:00Z').getHours('nope') == 23",
    "timestamp('2024-02-29T23:30:00Z').getHours('') == 23",
    "timestamp('1969-12-31T23:59:59Z').getFullYear() == 1969",
    "timestamp('1969-12-31T23:59:59Z').getDayOfWeek() == 3",
    "timestamp('1969-12-31T23:59:59.5Z').getMilliseconds() == 500",
    "timestamp('0001-01-01T00:00:00Z').getFullYear() == 1",
    "timestamp('2023-12-31T00:00:00Z').getDayOfYear() == 364",
    "timestamp('2024-12-31T00:00:00Z').getDayOfYear() == 365",
    "timestamp('2024-03-03T00:00:00Z').getDayOfWeek() == 0",
    "timestamp(0).getHours(1) == 0",
    // The regex functions.
    "re.extract('a-b', '(.*)-(.*)', '\\\\2-\\\\1') == 'b-a'",
    "re.extract('a-b', 'x', 'y') == 'y'",
    "re.extract('a-b', '(', 'y') == 'y'",
    "re.extract('a-b', '(a)', '\\\\2') == 'y'",
    "re.extract('xa-by', 'a-b', '[\\\\0]') == '[a-b]'",
    "re.capture('a-b', '(.*)-.*') == 'a'",
    "re.capture('a-b', 'x(.*)') == 'a'",
    "re.capture('a-b', 'a-b') == 'a'",
    "re.captureN('a-b', '(?P<x>.*)-(.*)')['x'] == 'a'",
    "re.captureN('a-b', '(?P<x>.*)-(.*)')['2'] == 'b'",
    "re.captureN('a-b', '(.*)-(.*)')['1'] == 'a'",
    "size(re.captureN('a-b', '(?P<x>.*)-(.*)')) == 2",
    "size(re.captureN('a-b', 'x')) == 0",
    "size(re.captureN('a-b', 'a-b')) == 0",
    // The request.
    "request.method == 'GET'",
    "request.method == 'POST'",
    "request.scheme == 'http'",
    "request.host == 'example.com'",
    "request.path == '/z/s503/20'",
    "request.url_path == '/z/s503/20'",
    "request.path.startsWith('/q')",
    "request.url_path == '/q/200'",
    "request.query == ''",
    "request.query == 'x=1&y=2'",
    "request.useragent == 'curl'",
    "has(request.useragent)",
    "request.referer == 'https://from/'",
    "has(request.referer)",
    "has(request.id)",
    "size(request.id) == 36",
    "request.protocol == 'HTTP/1.1'",
    "request.protocol == 'HTTP/2'",
    "request.size == 0",
    "request.size == 5",
    "request.total_size > request.size",
    "request.headers_bytes > 0",
    "request.total_size == request.size + request.headers_bytes",
    "request.time > timestamp('2024-01-01T00:00:00Z')",
    "request.time.getFullYear() >= 2024",
    "has(request.duration)",
    "request.duration < duration('10s')",
    "request.duration >= duration('0')",
    "request.headers['user-agent'] == 'curl'",
    "request.headers['User-Agent'] == 'curl'",
    "request.headers['x-multi'] == 'a,b'",
    "request.headers['x-multi'] == 'a'",
    "request.headers['x-empty'] == ''",
    "'x-empty' in request.headers",
    "request.headers['nope'] == ''",
    "request.headers[1] == ''",
    "request.headers[':method'] == 'GET'",
    "request.headers[':path'] == request.path",
    "request.headers[':authority'] == request.host",
    "request.headers['host'] == request.host",
    "request.headers['Host'] == request.host",
    "'host' in request.headers",
    "response.headers['host'] == 'x'",
    "'host' in response.headers",
    "request.headers.host == 'example.com'",
    "'x-multi' in request.headers",
    "'X-Multi' in request.headers",
    "'nope' in request.headers",
    "'bad name' in request.headers",
    "'' in request.headers",
    "1 in request.headers",
    "has(request.headers.referer)",
    "has(request.headers.nope)",
    "size(request.headers) > 5",
    "size(request.headers) == size(request.headers)",
    "request.headers == request.headers",
    "request.headers == {}",
    "request.headers != {}",
    "size(request) == 0",
    "'path' in request",
    "'nope' in request",
    "1 in request",
    "request.nope == 1",
    "has(request.nope)",
    "has(request.path)",
    "request['method'] == 'GET'",
    "request[1] == 'GET'",
    "request == request",
    "request != request",
    "request == {}",
    "request.headers['content-type'] == 'application/grpc'",
    "request.headers['x-utf'] == 'é'",
    "size(request.headers['x-utf']) == 1",
    // The response.
    "response.code == 503",
    "response.code == 200",
    "response.code == 404",
    "response.code >= 500 && response.code <= 599",
    "response.code == 503u",
    "response.code == 503.0",
    "type(response.code) == type(1)",
    "has(response.code)",
    "response.code_details == 'via_upstream'",
    "response.code_details == 'route_not_found'",
    "has(response.code_details)",
    "response.size == 20",
    "response.size == 0",
    "response.total_size > response.size",
    "response.headers_bytes > 0",
    "response.flags == 0",
    "response.flags == 256",
    "type(response.flags) == type(1)",
    "response.grpc_status == 14",
    "response.grpc_status == 0",
    "response.grpc_status == 7",
    "response.grpc_status == 12",
    "has(response.grpc_status)",
    "response.headers[':status'] == '503'",
    "response.headers['content-length'] == '20'",
    "has(response.headers.server)",
    "response.headers['x-up'] == 'a,b'",
    "size(response.headers) > 2",
    "size(response.trailers) == 0",
    "response.trailers['grpc-status'] == '7'",
    "'grpc-status' in response.trailers",
    "has(response.backend_latency)",
    "response.backend_latency < duration('10s')",
    "response.backend_latency >= duration('0')",
    "has(response.nope)",
    "size(response) == 0",
    // The connection and its peers.
    "connection.requested_server_name == ''",
    "has(connection.requested_server_name)",
    "connection.mtls",
    "!connection.mtls",
    "type(connection.id) == type(1u)",
    "has(connection.id)",
    "has(connection.tls_version)",
    "has(connection.subject_peer_certificate)",
    "has(connection.uri_san_peer_certificate)",
    "has(connection.termination_details)",
    "has(connection.transport_failure_reason)",
    "connection.termination_details == ''",
    "has(connection.nope)",
    "source.address.startsWith('127.0.0.1:')",
    "type(source.port) == type(1)",
    "source.port > 0",
    "destination.address.startsWith('127.0.0.1:')",
    "destination.port > 0",
    "has(source.nope)",
    "has(upstream.address)",
    "upstream.address.startsWith('127.0.0.1:')",
    "upstream.port > 0",
    "type(upstream.port) == type(1)",
    "has(upstream.local_address)",
    "upstream.local_address.startsWith('127.0.0.1:')",
    "upstream.transport_failure_reason == ''",
    "has(upstream.transport_failure_reason)",
    "upstream.request_attempt_count == 1u",
    "upstream.request_attempt_count == 0u",
    "type(upstream.request_attempt_count) == type(1u)",
    "has(upstream.cx_pool_ready_duration)",
    "upstream.cx_pool_ready_duration < duration('10s')",
    "has(upstream.nope)",
    // The configuration, metadata and filter state.
    "xds.route_name == ''",
    "has(xds.route_name)",
    "xds.cluster_name == 'backend'",
    "has(xds.cluster_name)",
    "xds.virtual_host_name == 'all'",
    "xds.virtual_host_name == 'noroute'",
    "has(xds.virtual_host_name)",
    "has(xds.nope)",
    "xds.filter_chain_name == 'compat-chain'",
    "xds.listener_direction == 0",
    "has(connection.dns_san_local_certificate)",
    "has(metadata.filter_metadata)",
    "size(metadata.filter_metadata) == 0",
    "'recorder' in metadata.filter_metadata",
    "has(metadata.filter_metadata.recorder)",
    "metadata.filter_metadata['recorder']['tag'] == 'logged'",
    "metadata.filter_metadata.recorder.tag == 'logged'",
    "metadata.filter_metadata.recorder.n == 1.5",
    "metadata.filter_metadata.recorder.n > 1",
    "metadata.filter_metadata.recorder.b",
    "metadata.filter_metadata.recorder.b == true",
    "metadata.filter_metadata.recorder.l[0] == 'x'",
    "metadata.filter_metadata.recorder.l[1] == 2.0",
    "metadata.filter_metadata.recorder.l[1] == 2",
    "metadata.filter_metadata.recorder.l[2] == 2",
    "size(metadata.filter_metadata.recorder.l) == 2",
    "size(metadata.filter_metadata.recorder) == 4",
    "'x' in metadata.filter_metadata.recorder.l",
    "'tag' in metadata.filter_metadata.recorder",
    "metadata.filter_metadata.recorder == metadata.filter_metadata.recorder",
    "metadata.filter_metadata.recorder.l == ['x', 2.0]",
    "metadata.filter_metadata.recorder == {'tag': 'logged', 'n': 1.5, 'b': true, 'l': ['x', 2]}",
    "type(metadata.filter_metadata.recorder) == type({})",
    "type(metadata.filter_metadata.recorder.l) == type([])",
    "type(metadata.filter_metadata.recorder.n) == type(1.0)",
    "metadata.filter_metadata['nope']['a'] == 1",
    "has(metadata.filter_metadata.recorder.nope)",
    "metadata.nope == 1",
    "has(metadata.nope)",
    "metadata == metadata",
    "type(metadata) == type(metadata)",
    "type(metadata.filter_metadata) == type({})",
    "has(filter_state.nope)",
    "'nope' in filter_state",
    "filter_state['nope'] == b''",
    "'recorder.fs' in filter_state",
    "'recorder.fs' in filter_state",
    "filter_state['recorder.fs'] == b'v'",
    "type(filter_state['recorder.fs']) == type(b'')",
    "size(filter_state['recorder.fs']) == 1",
    "filter_state['envoy.string'] == b'v'",
    "type(filter_state['envoy.string']) == type(b'')",
    "filter_state['envoy.bool'] == b'v'",
    "'envoy.bool' in filter_state",
    "'recorder.conn' in filter_state",
    "filter_state['recorder.conn'] == b'v'",
    "'recorder.obj' in filter_state",
    "has(upstream_filter_state.nope)",
    "size(filter_state) == 0",
  ];
  let loggers = cel_loggers(EXPRESSIONS, "");
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  vec![
    (
      Additions {
        access_logs: loggers.leak(),
        ..Additions::default()
      },
      vec![
        (
          "cel_of_a_response_of_the_upstream",
          vec![with(
            "/z/s503/20",
            "user-agent: curl\r\nreferer: https://from/\r\nx-multi: a\r\nx-multi: \
             b\r\nx-empty:\r\nx-utf: \u{e9}\r\nx-z: x-up: a|x-up: b\r\n",
          )],
        ),
        (
          "cel_of_a_request_with_a_query_and_a_body",
          vec![Step::new(
            b"POST /z/s200/5?x=1&y=2#f HTTP/1.1\r\nHost: example.com\r\ncontent-length: \
            5\r\n\r\nhello",
          )],
        ),
        (
          "cel_of_a_request_without_a_route",
          vec![req("/", "Host: noroute.example.com\r\n")],
        ),
        (
          "cel_of_a_response_with_trailers",
          vec![with(
            "/z/trailers/20",
            "content-type: application/grpc\r\nte: trailers\r\n",
          )],
        ),
        (
          "cel_of_an_http2_request",
          vec![Step::h2(vec![
            H2Request::get("/z/s200/20").header("x-multi", "a")
          ])],
        ),
        (
          "cel_with_metadata_and_filter_state",
          vec![with(
            "/z/s200/20",
            "x-metadata: logged\r\nx-filter-state: v\r\n",
          )],
        ),
      ],
    ),
    (
      Additions {
        listener: "traffic_direction: OUTBOUND",
        access_logs: cel_loggers(&["xds.listener_direction == 2"], "").leak(),
        ..Additions::default()
      },
      vec![(
        "cel_listener_direction_of_an_outbound_listener",
        vec![with("/z/s200/20", "")],
      )],
    ),
    (
      Additions {
        mtls: true,
        access_logs: cel_loggers(
          &[
            "connection.dns_san_local_certificate == 'proxy.example.com'",
            "connection.uri_san_local_certificate == 'spiffe://example.com/proxy'",
            "xds.filter_chain_name == 'compat-chain'",
          ],
          "",
        )
        .leak(),
        ..Additions::default()
      },
      vec![(
        "cel_of_a_tls_connection_s_local_certificate",
        vec![with("/z/s200/20", "")],
      )],
    ),
  ]
}

/// The retries of the requests that filters send to their services, as the services' retry
/// policies ask for them: the service fails the first tries of a request, then answers.
fn callout_retry_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const POLICY: &str =
    "{retry_on: \"5xx,reset,connect-failure,retriable-4xx,unavailable,internal\", num_retries: 2, \
     retry_back_off: {base_interval: 0.01s, max_interval: 0.02s}, per_try_timeout: 0.25s}";
  let authz_http = format!(
    "- name: authz_retried\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n    stat_prefix: \
     retried\n    transport_api_version: V3\n    allowed_headers: {{patterns: [{{exact: \
     x-request-id}}, {{prefix: x-authz-}}]}}\n    with_request_body: {{max_request_bytes: 64}}\n    \
     http_service:\n      server_uri: {{uri: \"http://authz\", cluster: backend, timeout: 2s}}\n      \
     path_prefix: /authz\n      retry_policy: {POLICY}\n"
  );
  let authz_grpc = format!(
    "- name: authz_retried\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n    stat_prefix: \
     retried\n    transport_api_version: V3\n    with_request_body: {{max_request_bytes: 64}}\n    \
     grpc_service:\n      envoy_grpc: {{cluster_name: h2}}\n      timeout: 2s\n      \
     retry_policy: {POLICY}\n"
  );
  let ext_proc = format!(
    "- name: ep_retried\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor\n    \
     grpc_service:\n      envoy_grpc: {{cluster_name: h2}}\n      retry_policy: {POLICY}\n    \
     message_timeout: 1s\n    processing_mode: {{request_body_mode: BUFFERED, \
     response_header_mode: SKIP}}\n"
  );
  let get = |path: &str| req(path, "Host: example.com\r\nx-authz-in: 1\r\n");
  let post = |path: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: example.com\r\ncontent-length: 5\r\n\r\nhello")
        .as_bytes(),
    )
  };
  let cases = |name: &str, hows: &[&str]| -> Vec<Case> {
    let case = |what: String| -> &'static str { format!("{name}_{what}").leak() };
    let mut cases: Vec<Case> = Vec::new();
    for how in hows {
      let label = how.replace('-', "_");
      // One try fails, two do, and more do than the policy retries.
      for n in 1 ..= 3 {
        cases.push((
          case(format!("{label}_{n}")),
          vec![get(&format!("/flaky-{how}-{n}/a"))],
        ));
      }
      cases.push((
        case(format!("{label}_with_a_body")),
        vec![post(&format!("/flaky-{how}-1/b"))],
      ));
      cases.push((
        case(format!("{label}_over_http2")),
        vec![Step::h2(vec![H2Request::get(&format!("/flaky-{how}-2/c"))])],
      ));
    }
    cases.push((case("not_needed".to_string()), vec![get("/plain")]));
    cases
  };
  vec![
    (
      Additions {
        filters: authz_http.leak(),
        ..Additions::default()
      },
      cases(
        "ext_authz_http_retry",
        &["503", "500", "409", "404", "drop", "wait"],
      ),
    ),
    (
      Additions {
        filters: authz_grpc.leak(),
        ..Additions::default()
      },
      cases(
        "ext_authz_grpc_retry",
        &["g14", "g13", "g4", "h503", "h429", "drop", "wait"],
      ),
    ),
    (
      Additions {
        filters: ext_proc.leak(),
        ..Additions::default()
      },
      cases("ext_proc_retry", &["g14", "g13", "g4", "h503", "drop"]),
    ),
  ]
}

/// The bandwidth limit filter. Each limited request has a route of its own, so a token bucket of
/// its own, which a fill interval of a second starts full: the first 1024 bytes of a body go at
/// once and the rest a second later, however late a timer fires.
fn bandwidth_limit_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const TYPE: &str =
    "type.googleapis.com/envoy.extensions.filters.http.bandwidth_limit.v3.BandwidthLimit";
  const SLOW: &str = "limit_kbps: 1, fill_interval: 1s";
  const TRAILERS: &str = "enable_response_trailers: true, response_trailer_prefix: X-Eg";
  let both = format!("enable_mode: REQUEST_AND_RESPONSE, {SLOW}");
  let request = format!("enable_mode: REQUEST, {SLOW}");
  let response = format!("enable_mode: RESPONSE, {SLOW}");
  let with_trailers = format!("enable_mode: REQUEST_AND_RESPONSE, {SLOW}, {TRAILERS}");
  let off = "runtime_enabled: {default_value: false, runtime_key: bw.off}";
  let on = "runtime_enabled: {default_value: false, runtime_key: bw.on}";
  // The routes, by the first segment of their paths: the filter they configure and what they
  // configure it with.
  let routes: Vec<(&str, &str, String)> = vec![
    ("response", "bw", response.clone()),
    ("response-h2", "bw", response.clone()),
    ("response-chunked", "bw", response.clone()),
    ("request", "bw", request.clone()),
    ("request-h2", "bw", request.clone()),
    // Its second fill comes well before the request times out, and its third well after. Its
    // bucket is full only some time after Envoy starts.
    (
      "request-trailers",
      "bw",
      "enable_mode: REQUEST, limit_kbps: 1, fill_interval: 0.7s".to_string(),
    ),
    ("both", "bw", both.clone()),
    ("headers-only", "bw", both.clone()),
    (
      "fast",
      "bw",
      "enable_mode: REQUEST_AND_RESPONSE, limit_kbps: 10".to_string(),
    ),
    ("trailers", "bw", with_trailers.clone()),
    ("trailers-both", "bw", with_trailers.clone()),
    ("trailers-chunked", "bw", with_trailers.clone()),
    ("trailers-length", "bw", with_trailers.clone()),
    (
      "own-trailers",
      "bw",
      format!("{response}, enable_response_trailers: true"),
    ),
    ("plain-trailers", "bw", both.clone()),
    (
      "idle-trailers",
      "bw",
      format!("enable_mode: RESPONSE, limit_kbps: 100, {TRAILERS}"),
    ),
    ("eg", "bw_off", format!("{response}, {TRAILERS}")),
    ("off", "bw", format!("enable_mode: DISABLED, {SLOW}")),
    ("runtime-off", "bw", format!("{both}, {off}")),
    ("runtime-on", "bw", format!("{response}, {on}")),
  ];
  let mut config = "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                    include_request_attempt_count: true\n    routes:\n"
    .to_string();
  for (name, filter, settings) in &routes {
    config += &format!(
      "    - match: {{prefix: \"/{name}/\"}}\n      route: {{cluster: backend, prefix_rewrite: \
       \"/\"}}\n      typed_per_filter_config:\n        {filter}: {{\"@type\": {TYPE}, \
       stat_prefix: compat_bwr, {settings}}}\n"
    );
  }
  // A route that retries, for what the stream's buffer limit means to the router.
  config += "    - match: {prefix: \"/retried/\"}\n      route: {cluster: backend, \
             prefix_rewrite: \"/\", retry_policy: {retry_on: 5xx, num_retries: 1}}\n";
  config += "    - match: {prefix: \"/\"}\n      route: {cluster: backend}\n";
  let filters = format!(
    "- name: bw\n  typed_config:\n    \"@type\": {TYPE}\n    stat_prefix: compat_bw\n    \
     enable_mode: REQUEST_AND_RESPONSE\n    limit_kbps: 100\n- name: bw_off\n  disabled: true\n  \
     typed_config:\n    \"@type\": {TYPE}\n    stat_prefix: compat_bw_off\n"
  );
  let get = |path: &str| req(path, "Host: example.com\r\n");
  let post = |path: &str, n: usize| {
    let body = "abcdefghij".repeat(n / 10);
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let h2 = |r: H2Request| Step::h2(vec![r]);
  let h2_post = |path: &str, n: usize, trailers: bool| {
    let mut r = H2Request::get(path);
    r.method = "POST".to_string();
    r.body = "abcdefghij".repeat(n / 10).into_bytes();
    if trailers {
      r.trailers = vec![("x-rt".to_string(), "1".to_string())];
    }
    h2(r)
  };
  let cases: Vec<Case> = vec![
    // The filter's own configuration, whose limit nothing here comes near.
    (
      "bandwidth_limit_of_the_filter",
      vec![get("/z/x/2000"), post("/echo", 300), get("/z/x/0")],
    ),
    ("bandwidth_limit_response", vec![get("/response/z/x/1500")]),
    (
      "bandwidth_limit_response_over_http2",
      vec![h2(H2Request::get("/response-h2/z/x/1500"))],
    ),
    (
      "bandwidth_limit_response_chunked",
      vec![get("/response-chunked/z/chunked/1500")],
    ),
    ("bandwidth_limit_request", vec![post("/request/echo", 1500)]),
    (
      "bandwidth_limit_request_over_http2",
      vec![h2_post("/request-h2/echo", 1500, false)],
    ),
    // The request's trailers wait for its data, and the request times out meanwhile: the
    // timeout runs until the trailers have passed the filters.
    (
      "bandwidth_limit_request_with_trailers",
      vec![
        get("/z/x/0").wait(Duration::from_millis(400)),
        h2_post("/request-trailers/echo", 2600, true),
      ],
    ),
    // The request leaves the bucket short of full, which it is again when the response comes:
    // a bucket that was full does not note when it was drawn from.
    (
      "bandwidth_limit_request_and_response",
      vec![post("/both/z/x/1500", 1000)],
    ),
    // Under the limit: nothing waits.
    (
      "bandwidth_limit_not_reached",
      vec![post("/fast/z/x/20", 20), h2_post("/fast/z/x/20", 20, true)],
    ),
    (
      "bandwidth_limit_response_trailers",
      vec![h2(H2Request::get("/trailers/z/x/1500"))],
    ),
    (
      "bandwidth_limit_request_and_response_trailers",
      vec![h2_post("/trailers-both/z/x/1500", 1000, false)],
    ),
    (
      "bandwidth_limit_response_trailers_over_http1",
      vec![
        get("/trailers-chunked/z/chunked/1500"),
        get("/trailers-length/z/x/1500"),
      ],
    ),
    // A response with trailers of its own gets the filter's in them.
    (
      "bandwidth_limit_trailers_of_the_response",
      vec![h2(H2Request::get("/own-trailers/z/trailers/1500"))],
    ),
    (
      "bandwidth_limit_trailers_without_the_filter_s",
      vec![h2(H2Request::get("/plain-trailers/z/trailers/1500"))],
    ),
    // Trailers with no delay to tell of.
    (
      "bandwidth_limit_trailers_of_a_response_in_time",
      vec![
        h2(H2Request::get("/idle-trailers/z/x/100")),
        h2(H2Request::get("/idle-trailers/z/x/0")),
        h2(H2Request::get("/idle-trailers/z/trailers/100")),
        get("/idle-trailers/z/x/100"),
      ],
    ),
    (
      "bandwidth_limit_of_a_route_for_a_disabled_filter",
      vec![h2(H2Request::get("/eg/z/x/1500"))],
    ),
    (
      "bandwidth_limit_disabled",
      vec![
        post("/off/z/x/1500", 1500),
        post("/runtime-off/z/x/1500", 1500),
      ],
    ),
    (
      "bandwidth_limit_enabled_by_the_runtime",
      vec![get("/runtime-on/z/x/1500")],
    ),
    (
      "bandwidth_limit_headers_only",
      vec![get("/headers-only/z/x/0"), head("/headers-only/z/x/100")],
    ),
  ];
  let (filters, config): (&'static str, &'static str) = (filters.leak(), config.leak());
  vec![
    (
      Additions {
        filters,
        routes: config,
        runtime: "{bw.on: true}",
        ..Additions::default()
      },
      cases,
    ),
    // What the filter holds of a response over the stream's buffer limit stops the upstream
    // from being read.
    (
      Additions {
        filters,
        routes: config,
        listener: "per_connection_buffer_limit_bytes: 256",
        ..Additions::default()
      },
      vec![
        (
          "bandwidth_limit_over_the_buffer_limit",
          vec![get("/response/z/x/1500")],
        ),
        (
          "bandwidth_limit_over_the_buffer_limit_over_http2",
          vec![h2(H2Request::get("/trailers/z/x/1500"))],
        ),
        // The limit of an HTTP/1 stream is the listener's, and that of an HTTP/2 stream its
        // window: a request body over it is not kept for a retry.
        (
          "buffer_limit_of_the_listener_for_retries",
          vec![
            post("/retried/z/s503/10", 200),
            post("/retried/z/s503/10", 300),
            h2_post("/retried/z/s503/10", 300, false),
          ],
        ),
      ],
    ),
  ]
}

/// Clusters with `auto_config`, whose connections take the HTTP version their TLS handshake
/// negotiates: HTTP/2 from a front that offers `h2`, and HTTP/1.1 from one that offers only
/// `http/1.1` or no ALPN at all. The `h2` backend speaks only HTTP/2, so a request that reaches it
/// went over HTTP/2.
fn auto_config_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const CLUSTERS: &[&str] = &["tls_auto_h2", "tls_auto_http11", "tls_auto_none"];
  let mut routes = "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                    routes:\n"
    .to_string();
  // A request goes to one cluster and is mirrored to another.
  routes +=
    "    - match: {prefix: \"/\", headers: [{name: x-mirror, present_match: true}]}\n      \
     route:\n        cluster: tls_auto_http11\n        request_mirror_policies: [{cluster: \
     tls_auto_h2}]\n";
  for cluster in CLUSTERS {
    routes += &format!(
      "    - match: {{prefix: \"/\", headers: [{{name: x-to, string_match: {{exact: \
       {cluster}}}}}]}}\n      route: {{cluster: {cluster}}}\n"
    );
  }
  routes += "    - match: {prefix: \"/\"}\n      route: {cluster: backend}\n";
  let routes: &'static str = routes.leak();
  const LOG: &str =
    "- name: protocol\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
     ACCESS_LOG.more.log\n    log_format: {text_format_source: {inline_string: \"%PROTOCOL% \
     %UPSTREAM_PROTOCOL% %RESPONSE_CODE% %RESPONSE_FLAGS% %UPSTREAM_CLUSTER%\\n\"}}\n";
  let to = |cluster: &str| {
    req(
      "/z/x/3",
      &format!("Host: example.com\r\nx-to: {cluster}\r\n"),
    )
  };
  let post = |cluster: &str| {
    Step::new(
      format!(
        "POST /z/x/3 HTTP/1.1\r\nHost: example.com\r\nx-to: {cluster}\r\ncontent-length: \
         5\r\n\r\nhello"
      )
      .as_bytes(),
    )
  };
  let h2_to = |cluster: &str| Step::h2(vec![H2Request::get("/z/x/3").header("x-to", cluster)]);
  vec![(
    Additions {
      routes,
      access_logs: LOG,
      tls_upstreams: true,
      ..Additions::default()
    },
    vec![
      ("auto_config_negotiates_http2", vec![to("tls_auto_h2")]),
      ("auto_config_negotiates_http11", vec![to("tls_auto_http11")]),
      (
        "auto_config_without_alpn_is_http11",
        vec![to("tls_auto_none")],
      ),
      (
        "auto_config_with_a_body",
        vec![
          post("tls_auto_h2"),
          post("tls_auto_http11"),
          post("tls_auto_none"),
        ],
      ),
      (
        "auto_config_reuses_its_connections",
        vec![
          to("tls_auto_h2"),
          to("tls_auto_h2"),
          to("tls_auto_http11"),
          to("tls_auto_http11"),
        ],
      ),
      (
        "auto_config_from_http2",
        vec![
          h2_to("tls_auto_h2"),
          h2_to("tls_auto_http11"),
          h2_to("tls_auto_none"),
        ],
      ),
      (
        "auto_config_mirrors",
        vec![req("/z/x/3", "Host: example.com\r\nx-mirror: 1\r\n")],
      ),
    ],
  )]
}

/// The fault filter's `response_rate_limit`. Its bucket is the stream's own, of a second's worth
/// of the limit, and starts with 50 ms worth: a delay of a second fills it, so that what goes at
/// once and what goes a fill interval later does not depend on timing.
/// `scheme_header_transformation.match_upstream`: the router sets `:scheme` to that of the host it
/// picks first, which the access log and an HTTP/2 upstream show.
fn match_upstream_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const CLUSTERS: &[&str] = &["tls", "tls_h2", "h2", "dead", "empty", "tiers"];
  let mut routes = "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                    include_request_attempt_count: true\n    routes:\n"
    .to_string();
  for cluster in CLUSTERS {
    routes += &format!(
      "    - match: {{prefix: \"/\", headers: [{{name: x-to, string_match: {{exact: \
       {cluster}}}}}]}}\n      route:\n        cluster: {cluster}\n        retry_policy:\n          \
       retry_on: connect-failure\n          num_retries: 2\n          retry_priority:\n            \
       name: envoy.retry_priorities.previous_priorities\n            typed_config:\n              \
       \"@type\": type.googleapis.com/envoy.extensions.retry.priority.previous_priorities.v3.\
       PreviousPrioritiesConfig\n              update_frequency: 1\n"
    );
  }
  routes += "    - match: {prefix: \"/redirect\"}\n      redirect: {https_redirect: true}\n";
  routes += "    - match: {prefix: \"/\"}\n      route: {cluster: backend}\n";
  let routes: &'static str = routes.leak();
  const LOG: &str =
    "- name: scheme\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
     ACCESS_LOG.more.log\n    log_format: {text_format_source: {inline_string: \
     \"scheme=%REQ(:SCHEME)% xfp=%REQ(X-FORWARDED-PROTO)% %RESPONSE_CODE% %RESPONSE_FLAGS% \
     %UPSTREAM_CLUSTER%\\n\"}}\n";
  let to = |cluster: &str, more: &str| {
    req(
      "/z/x/3",
      &format!("Host: example.com\r\nx-to: {cluster}\r\n{more}"),
    )
  };
  let h2_to = |cluster: &str| Step::h2(vec![H2Request::get("/z/x/3").header("x-to", cluster)]);
  const HTTPS: &str = "x-forwarded-proto: https\r\n";
  let cases = || -> Vec<Case> {
    vec![
      // A host that takes no TLS: `https` becomes `http`.
      ("match_upstream_plain_http1", vec![to("backend", HTTPS)]),
      (
        "match_upstream_plain_http1_as_it_is",
        vec![to("backend", "")],
      ),
      ("match_upstream_plain_http2", vec![to("h2", HTTPS)]),
      // A host that takes TLS: `http` becomes `https`.
      ("match_upstream_tls_http1", vec![to("tls", "")]),
      ("match_upstream_tls_http1_as_it_is", vec![to("tls", HTTPS)]),
      ("match_upstream_tls_http2", vec![to("tls_h2", "")]),
      (
        "match_upstream_on_a_reused_connection",
        vec![
          to("tls_h2", ""),
          to("tls_h2", HTTPS),
          to("tls", ""),
          to("tls", ""),
        ],
      ),
      // The host is picked, and its connection fails.
      ("match_upstream_connect_failure", vec![to("dead", HTTPS)]),
      // No host is picked: the scheme stays.
      ("match_upstream_without_a_host", vec![to("empty", HTTPS)]),
      // The retry goes to a host of the other priority, and the scheme is the first host's.
      ("match_upstream_and_a_retry", vec![to("tiers", HTTPS)]),
      // What is done before the router has the scheme the request came with.
      (
        "match_upstream_after_a_redirect_of_the_route",
        vec![req("/redirect", "Host: example.com\r\n")],
      ),
      (
        "match_upstream_from_http2",
        vec![h2_to("tls"), h2_to("tls_h2"), h2_to("h2"), h2_to("backend")],
      ),
      (
        "match_upstream_from_http2_with_a_retry",
        vec![h2_to("tiers")],
      ),
    ]
  };
  let renamed = |suffix: &str| -> Vec<Case> {
    cases()
      .into_iter()
      .map(|(name, steps)| (&*format!("{name}{suffix}").leak(), steps))
      .collect()
  };
  let additions = |hcm: &'static str| Additions {
    hcm,
    routes,
    access_logs: LOG,
    tls_upstreams: true,
    ..Additions::default()
  };
  vec![
    (
      additions("scheme_header_transformation: {match_upstream: true}"),
      cases(),
    ),
    // The scheme to overwrite with wins over the upstream's.
    (
      additions("scheme_header_transformation: {scheme_to_overwrite: https, match_upstream: true}"),
      renamed("_overwritten"),
    ),
    // Without it, the scheme is the request's.
    (additions(""), renamed("_off")),
  ]
}

/// `retry_policy.retry_priority`: the previous priorities one has the retries of a request go to
/// the priorities it has not tried.
fn retry_priority_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const ROUTES: &[(&str, &str, &str, u32)] = &[
    ("one", "tiers", "connect-failure", 1),
    ("two", "tiers", "connect-failure", 2),
    ("many", "tiers", "connect-failure", 100),
    ("dead", "tiers_dead", "connect-failure", 1),
    ("dead-two", "tiers_dead", "connect-failure", 2),
    ("status", "tiers", "connect-failure,5xx", 1),
  ];
  let mut routes = "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                    include_request_attempt_count: true\n    include_attempt_count_in_response: \
                    true\n    routes:\n"
    .to_string();
  for (name, cluster, retry_on, frequency) in ROUTES {
    routes += &format!(
      "    - match: {{prefix: \"/{name}/\"}}\n      route:\n        cluster: {cluster}\n        \
       prefix_rewrite: \"/\"\n        retry_policy:\n          retry_on: {retry_on}\n          \
       num_retries: 4\n          retry_priority:\n            name: \
       envoy.retry_priorities.previous_priorities\n            typed_config:\n              \
       \"@type\": \
       type.googleapis.com/envoy.extensions.retry.priority.previous_priorities.v3.\
       PreviousPrioritiesConfig\n              update_frequency: {frequency}\n"
    );
  }
  // An HTTP/2 upstream whose first priority resets a request's first try, and whose second
  // refuses connections: with the retry priority the retry goes there first.
  for (name, priority) in [
    (
      "h2",
      "retry_priority: {name: envoy.retry_priorities.previous_priorities, typed_config: \
       {\"@type\": \
       type.googleapis.com/envoy.extensions.retry.priority.previous_priorities.v3.\
       PreviousPrioritiesConfig, update_frequency: 1}}",
    ),
    ("h2none", "retry_host_predicate: []"),
  ] {
    routes += &format!(
      "    - match: {{prefix: \"/{name}/\"}}\n      route:\n        cluster: tiers_h2\n        \
       prefix_rewrite: \"/\"\n        retry_policy:\n          retry_on: \
       reset,connect-failure\n          num_retries: 4\n          {priority}\n"
    );
  }
  // The same without the retry priority: every try goes to the first priority.
  routes += "    - match: {prefix: \"/none/\"}\n      route:\n        cluster: tiers\n        \
             prefix_rewrite: \"/\"\n        retry_policy: {retry_on: connect-failure, \
             num_retries: 2}\n";
  // The retries the request asks for with its headers have no retry priority.
  routes +=
    "    - match: {prefix: \"/headers/\"}\n      route: {cluster: tiers, prefix_rewrite: \"/\"}\n";
  let get = |path: &str| req(path, "Host: example.com\r\n");
  let h2 = |paths: &[&str]| Step::h2(paths.iter().map(|p| H2Request::get(p)).collect());
  vec![(
    Additions {
      routes: routes.leak(),
      ..Additions::default()
    },
    vec![
      ("retry_priority_next_priority", vec![get("/one/z/x/3")]),
      ("retry_priority_every_other_try", vec![get("/two/z/x/3")]),
      ("retry_priority_never_updated", vec![get("/many/z/x/3")]),
      ("retry_priority_all_tried", vec![get("/dead/z/x/3")]),
      (
        "retry_priority_all_tried_in_pairs",
        vec![get("/dead-two/z/x/3")],
      ),
      (
        "retry_priority_after_a_response",
        vec![get("/status/z/x/3?s503")],
      ),
      ("retry_priority_without_one", vec![get("/none/z/x/3")]),
      (
        "retry_priority_for_retries_by_header",
        vec![req(
          "/headers/z/x/3",
          "Host: example.com\r\nx-envoy-retry-on: connect-failure\r\nx-envoy-max-retries: 3\r\n",
        )],
      ),
      (
        "retry_priority_of_each_request",
        vec![get("/one/z/x/3"), get("/one/z/x/4"), get("/two/z/x/5")],
      ),
      (
        "retry_priority_from_http2",
        vec![
          h2(&["/one/z/x/3"]),
          h2(&["/two/z/x/4"]),
          h2(&["/dead/z/x/5"]),
          h2(&["/none/z/x/6"]),
          h2(&["/one/z/x/7"]),
        ],
      ),
      // The try that is reset goes to the first priority, the next to the second, which refuses
      // it, and the one after that to the first again, once every priority was tried.
      ("retry_priority_to_http2", vec![get("/h2/reset")]),
      (
        "retry_priority_to_http2_without_one",
        vec![get("/h2none/reset")],
      ),
      // The second stream's first try is on the connection the first stream asked for, and its
      // retry priority is told of that connection's host.
      (
        "retry_priority_on_a_shared_connection",
        vec![h2(&["/h2/ok", "/h2/reset"])],
      ),
      (
        "retry_priority_on_a_shared_connection_without_one",
        vec![h2(&["/h2none/ok", "/h2none/reset"])],
      ),
      (
        "retry_priority_on_a_connection_that_is_open",
        vec![get("/h2/ok"), get("/h2/reset"), get("/h2/reset")],
      ),
    ],
  )]
}

/// The alternate protocols cache filter, which changes nothing of a request or its response: as
/// a filter of every request, and as Envoy Gateway has it, disabled but for the routes that
/// enable it.
fn alternate_protocols_cache_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const NAME: &str = "envoy.filters.http.alternate_protocols_cache";
  const TYPE: &str =
    "type.googleapis.com/envoy.extensions.filters.http.alternate_protocols_cache.v3.FilterConfig";
  const ALT_SVC: &str = "x-z: alt-svc: h3=\":443\"; ma=86400|alt-svc: h2=\":8443\"\r\n";
  let routes = format!(
    "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    routes:\n    - \
     match: {{prefix: \"/on/\"}}\n      route: {{cluster: backend, prefix_rewrite: \"/\"}}\n      \
     typed_per_filter_config:\n        {NAME}: {{\"@type\": \
     type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {{}}}}\n    - match: \
     {{prefix: \"/h2/\"}}\n      route: {{cluster: h2, prefix_rewrite: \"/\"}}\n      \
     typed_per_filter_config:\n        {NAME}: {{\"@type\": \
     type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {{}}}}\n    - match: \
     {{prefix: \"/\"}}\n      route: {{cluster: backend}}\n"
  );
  let get = |path: &str, extra: &str| req(path, &format!("Host: example.com\r\n{extra}"));
  let cases = |suffix: &str| -> Vec<Case> {
    let named = |name: &str| -> &'static str { format!("{name}{suffix}").leak() };
    vec![
      (
        named("alternate_protocols_cache_with_alt_svc"),
        vec![get("/on/z/x/3", ALT_SVC), get("/z/x/3", ALT_SVC)],
      ),
      (
        named("alternate_protocols_cache_without_alt_svc"),
        vec![get("/on/z/x/3", ""), get("/on/z/chunked-trailers/5", "")],
      ),
      (
        named("alternate_protocols_cache_over_http2"),
        vec![
          Step::h2(vec![
            H2Request::get("/on/z/x/3").header("x-z", "alt-svc: h3=\":443\"")
          ]),
          Step::h2(vec![H2Request::get("/z/x/4")]),
          get("/h2/ok", ""),
        ],
      ),
      (
        named("alternate_protocols_cache_of_a_reply_of_the_router"),
        vec![get("/on/never", "x-envoy-upstream-rq-timeout-ms: 50\r\n")],
      ),
    ]
  };
  vec![
    (
      Additions {
        filters: format!("- name: {NAME}\n  typed_config:\n    \"@type\": {TYPE}\n").leak(),
        routes: routes.clone().leak(),
        ..Additions::default()
      },
      cases(""),
    ),
    (
      Additions {
        filters: format!(
          "- name: {NAME}\n  disabled: true\n  typed_config:\n    \"@type\": {TYPE}\n"
        )
        .leak(),
        routes: routes.leak(),
        ..Additions::default()
      },
      cases("_by_route"),
    ),
  ]
}

/// The generic secrets of a dynamic module filter: a recorder named `secrets` subscribes to them
/// when its configuration is created, and reads them for a request with `x-secrets`.
fn module_secret_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const SECRETS: &str = concat!(
    "  - name: token\n    generic_secret: {secret: {inline_string: \"static value\"}}\n",
    "  - name: token_bytes\n    generic_secret: {secret: {inline_bytes: \"YSBiIGM=\"}}\n",
    "  - name: token_empty\n    generic_secret: {secret: {inline_string: \"\"}}\n",
    "  - name: token_parts\n    generic_secret: {secrets: {a: {inline_string: \"one\"}}}",
  );
  const OVER_SDS: &str =
    r#"{"path_config_source": {"path": "SDS_FILE"}, "resourceApiVersion": "V3"}"#;
  // The recorder that subscribes to the secret that each of `lines` names.
  let filter = |lines: &[String]| {
    let config = format!("TRACE_FILE\n{}", lines.join("\n"));
    format!(
      "- name: secrets\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter\n    \
       dynamic_module_config: {{name: RECORDER_MODULE}}\n    filter_name: secrets\n    \
       filter_config:\n      \"@type\": type.googleapis.com/google.protobuf.StringValue\n      \
       value: {config:?}\n"
    )
  };
  let additions = |lines: &[String]| Additions {
    filters: filter(lines).leak(),
    secrets: SECRETS,
    ..Additions::default()
  };
  let named =
    |names: &[&str]| -> Vec<String> { names.iter().map(|name| format!("secret {name}")).collect() };
  let read = |path: &str| {
    req(
      path,
      "Host: example.com\r\nx-secrets: 1\r\nx-config-events: 1\r\n",
    )
  };
  let h2 = |path: &str| {
    let request = H2Request::get(path)
      .header("x-secrets", "1")
      .header("x-config-events", "1");
    Step::h2(vec![request])
  };
  let over_sds = format!("secret dynamic {OVER_SDS}");
  vec![
    (
      additions(&named(&[
        "token",
        "token_bytes",
        "token_empty",
        "token_parts",
      ])),
      vec![
        ("module_reads_its_static_secrets", vec![read("/z/x/3")]),
        (
          "module_reads_its_static_secrets_over_http2",
          vec![h2("/z/x/3")],
        ),
        (
          "module_reads_its_static_secrets_before_a_direct_response",
          vec![req("/direct", "Host: example.com\r\nx-secrets: 1\r\n")],
        ),
      ],
    ),
    (
      // A static secret that there is none of, a name of none, and what is no config source:
      // the module is told so and goes on with the secrets it has.
      additions(&[
        "secret unknown".to_string(),
        "secret token".to_string(),
        "secret token {".to_string(),
        r#"secret token {"unknown_field": 1}"#.to_string(),
        r#"secret token {"ads": 1}"#.to_string(),
        r#"secret token {"ads": {}, "self": {}}"#.to_string(),
        r#"secret token {"resource_api_version": "V9"}"#.to_string(),
        r#"secret token {"initialFetchTimeout": "1"}"#.to_string(),
        "secret token_bytes".to_string(),
      ]),
      vec![
        (
          "module_is_told_of_the_secrets_it_cannot_subscribe_to",
          vec![read("/z/x/3")],
        ),
        (
          "module_is_told_of_the_secrets_it_cannot_subscribe_to_over_http2",
          vec![h2("/z/x/3")],
        ),
      ],
    ),
    (
      Additions {
        sds: Sds::Secret("first"),
        ..additions(&["secret token".to_string(), over_sds.clone()])
      },
      vec![
        (
          "module_follows_its_secret",
          vec![
            read("/z/x/3"),
            Step::secret("second\n"),
            read("/z/x/3"),
            read("/z/x/4"),
            Step::secret(""),
            read("/z/x/3"),
            Step::secret("third"),
            read("/z/x/3"),
          ],
        ),
        (
          "module_follows_its_secret_over_http2",
          vec![h2("/z/x/3"), Step::secret("fourth"), h2("/z/x/3")],
        ),
      ],
    ),
    (
      Additions {
        sds: Sds::Empty,
        ..additions(std::slice::from_ref(&over_sds))
      },
      vec![(
        "module_reads_a_secret_that_comes_late",
        vec![read("/z/x/3"), Step::secret("late"), read("/z/x/3")],
      )],
    ),
    (
      // Two subscriptions to one secret, with the config source in the two spellings of JSON.
      Additions {
        sds: Sds::Secret("shared"),
        ..additions(&[
          over_sds.clone(),
          r#"secret dynamic {"pathConfigSource": {"path": "SDS_FILE"}, "resource_api_version": 2}"#
            .to_string(),
        ])
      },
      vec![(
        "module_subscribes_twice_to_a_secret",
        vec![read("/z/x/3"), Step::secret("both"), read("/z/x/3")],
      )],
    ),
  ]
}

/// The cookies and state of OAuth2 flows and sessions, signed and encrypted as the filter of
/// [`oauth2_cases`] does with its HMAC secret.
mod oauth2 {
  use base64::Engine as _;

  pub const HMAC_SECRET: &str = "the-hmac-secret";
  pub const FLOW: &str = hcm_v2_compat::OAUTH2_FLOW_ID;
  pub const VERIFIER: &str = "the-code-verifier";

  fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
  }

  fn base64_url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
  }

  fn hmac(message: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, HMAC_SECRET.as_bytes());
    base64(ring::hmac::sign(&key, message).as_ref())
  }

  /// `plaintext` encrypted with AES-256-GCM under the SHA-256 of the secret, with a zero
  /// initialization vector.
  pub fn encrypted(plaintext: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, HMAC_SECRET.as_bytes());
    let key = ring::aead::LessSafeKey::new(
      ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, digest.as_ref()).unwrap(),
    );
    let mut sealed = plaintext.as_bytes().to_vec();
    key
      .seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key([0; 12]),
        ring::aead::Aad::empty(),
        &mut sealed,
      )
      .unwrap();
    let mut combined = vec![0; 12];
    combined.extend_from_slice(&sealed);
    format!("gcm.{}", base64_url(&combined))
  }

  /// The CSRF token of the flow [`FLOW`].
  pub fn csrf_token() -> String {
    format!("{FLOW}.{}", hmac(FLOW.as_bytes()))
  }

  /// The state of the flow [`FLOW`] that goes back to `url`.
  pub fn state(url: &str) -> String {
    base64_url(
      format!(
        r#"{{"url":"{url}","csrf_token":"{}","flow_id":"{FLOW}"}}"#,
        csrf_token()
      )
      .as_bytes(),
    )
  }

  /// The cookies that the redirect of the flow [`FLOW`] set.
  pub fn flow_cookies() -> String {
    format!(
      "OauthNonce.{FLOW}={}; CodeVerifier.{FLOW}={}",
      csrf_token(),
      encrypted(VERIFIER)
    )
  }

  /// The cookies of a session of `example.com` whose tokens expire at `expires`, the refresh
  /// token one when it is not empty.
  pub fn session(expires: u64, refresh: &str) -> String {
    let (access, id) = ("the-access", "the-id");
    let signed = hmac(format!("example.com\n{expires}\n{access}\n{id}\n{refresh}").as_bytes());
    let mut cookies = format!(
      "OauthHMAC={signed}; OauthExpires={expires}; BearerToken={}; IdToken={}",
      encrypted(access),
      encrypted(id)
    );
    if !refresh.is_empty() {
      cookies.push_str(&format!("; RefreshToken={}", encrypted(refresh)));
    }
    cookies
  }

  /// A time an hour from now, in seconds since the epoch.
  pub fn in_an_hour() -> u64 {
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_secs()
      + 3600
  }
}

/// The directory with the MaxMind databases of the geoip cases.
fn geoip_databases() -> &'static Path {
  static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
  DIR.get_or_init(|| {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("geoip");
    std::fs::create_dir_all(&dir).unwrap();
    for (file, bytes) in [
      ("city.mmdb", hcm_v2_mmdb::city(6)),
      ("city4.mmdb", hcm_v2_mmdb::city_with_records(4, 28)),
      ("anon.mmdb", hcm_v2_mmdb::anonymous(6)),
      ("isp.mmdb", hcm_v2_mmdb::isp(6)),
      ("asn.mmdb", hcm_v2_mmdb::asn(4)),
      ("country.mmdb", hcm_v2_mmdb::country(6)),
    ] {
      // Moved into place, so that another run never reads a file half written.
      let partial = dir.join(format!("{file}.{}", std::process::id()));
      std::fs::write(&partial, bytes).unwrap();
      std::fs::rename(&partial, dir.join(file)).unwrap();
    }
    dir
  })
}

fn grpc_access_log_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  // An `http_grpc` access log to the backend's access log service, which sends each entry at
  // once, with `more` fields of its `common_config`, and `headers` as fields of its own.
  let als = |more: &str, headers: &str| Additions {
    access_logs: format!(
      "- name: envoy.access_loggers.http_grpc\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig\n    \
       common_config: {{log_name: als, transport_api_version: V3, grpc_service: {{envoy_grpc: \
       {{cluster_name: h2}}}}, buffer_size_bytes: 1{more}}}\n{headers}"
    )
    .leak(),
    workers: 1,
    ..Additions::default()
  };
  let host = "Host: example.com\r\n";
  vec![
    (
      // As Envoy Gateway configures it.
      als(
        "",
        "    additional_request_headers_to_log: [x-client-ip-address, x-a]\n    \
         additional_response_headers_to_log: [cache-control, x-backend]\n    \
         additional_response_trailers_to_log: [expires, x-t]\n",
      ),
      vec![
        (
          "als_logs_a_request",
          vec![req(
            "/z/x/3",
            &format!(
              "{host}user-agent: ua\r\nreferer: r\r\nx-client-ip-address: 10.0.0.1\r\nx-a: \
               1\r\nx-a: 2\r\n"
            ),
          )],
        ),
        (
          "als_logs_requests_of_a_connection",
          vec![req("/z/x/3", host), req("/z/x/4?q=1", host)],
        ),
        (
          "als_logs_response_headers",
          vec![req(
            "/z/x/10",
            &format!("{host}x-z: cache-control: max-age=1|x-backend: b\r\n"),
          )],
        ),
        (
          "als_logs_response_trailers",
          vec![req(
            "/trailers",
            "Host: h2up.example.com\r\nte: trailers\r\n",
          )],
        ),
        ("als_logs_a_direct_response", vec![req("/direct", host)]),
        (
          "als_logs_a_request_without_a_route",
          vec![req("/", "Host: noroute.example.com\r\n")],
        ),
        (
          "als_logs_an_http2_request",
          vec![Step::h2(vec![H2Request::get("/z/x/3").header("x-a", "h2")])],
        ),
        (
          "als_logs_a_post",
          vec![Step::new(
            b"POST /z/x/3 HTTP/1.1\r\nHost: example.com\r\ncontent-length: 5\r\n\r\nhello",
          )],
        ),
      ],
    ),
    (
      // A TCP logger beside an HTTP one of the same `common_config`, as Envoy Gateway configures
      // them.
      Additions {
        access_logs: format!(
          "{}- name: envoy.access_loggers.tcp_grpc\n  typed_config:\n    \"@type\": \
           type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.TcpGrpcAccessLogConfig\n    \
           common_config: {{log_name: als, transport_api_version: V3, grpc_service: {{envoy_grpc: \
           {{cluster_name: h2}}}}, buffer_size_bytes: 1}}\n",
          als("", "").access_logs
        )
        .leak(),
        workers: 1,
        ..Additions::default()
      },
      vec![(
        "als_logs_tcp_entries",
        vec![Step::new(
          b"POST /z/x/3 HTTP/1.1\r\nHost: example.com\r\ncontent-length: 5\r\n\r\nhello",
        )],
      )],
    ),
    (
      als(
        ", custom_tags: [{tag: lit, literal: {value: v}}, {tag: hdr, request_header: {name: \
         x-tag, default_value: d}}, {tag: fmt, value: \"%RESPONSE_CODE%\"}]",
        "",
      ),
      vec![(
        "als_logs_custom_tags",
        vec![
          req("/z/x/3", &format!("{host}x-tag: t\r\n")),
          req("/z/x/3", host),
        ],
      )],
    ),
  ]
}

/// The scripts of the Lua filter's cases, which do what the request's `x-case` names.
const LUA_SCRIPT: &str = r#"
CRYPTO_KEYS = {
  {"\48\89\48\19\6\7\42\134\72\206\61\2\1\6\8\42\134\72\206\61\3\1\7\3\66\0\4\209\3\76\34\155\162\30\93\217\31\163\246\50\106\233\131\106\154\233\137\2\83\174\119\59\104\90\204\200\214\15\173\255\231\172\136\143\204\40\199\219\159\7\181\73\218\138\237\74\96\107\182\106\26\138\156\37\223\37\133\176\115\59\203", {sha256 = "\48\70\2\33\0\234\43\36\195\143\58\214\79\238\223\175\125\208\21\75\225\130\70\219\200\33\13\68\140\191\31\116\223\5\161\239\245\2\33\0\227\216\70\58\77\52\240\21\97\130\77\191\219\135\237\95\17\50\171\163\191\212\111\10\60\51\79\240\3\204\192\47", sha384 = "\48\68\2\32\20\2\193\72\78\92\28\248\148\206\208\101\120\170\187\200\159\250\95\175\70\1\34\176\62\6\244\9\239\128\200\96\2\32\39\85\38\133\146\216\178\102\132\225\69\210\6\226\220\59\162\149\170\125\236\22\67\132\21\94\197\163\98\3\143\153"}},
  {"\48\118\48\16\6\7\42\134\72\206\61\2\1\6\5\43\129\4\0\34\3\98\0\4\223\133\11\164\110\63\162\193\166\203\184\156\7\153\203\171\144\196\229\119\19\75\122\16\117\87\222\166\76\135\179\39\218\179\144\205\176\140\219\23\86\54\65\190\242\232\245\183\96\162\75\226\152\96\235\141\162\213\58\141\237\99\4\113\104\53\172\252\174\105\230\83\244\124\154\245\196\110\24\183\59\68\228\208\129\204\232\81\158\72\164\223\44\246\110\189", {sha256 = "\48\100\2\48\112\35\214\171\43\6\49\56\128\64\252\28\45\172\99\27\110\136\134\203\200\107\244\235\161\146\220\205\1\219\97\230\120\131\93\52\124\190\129\9\95\102\126\207\139\52\93\137\2\48\109\96\112\81\244\161\54\113\125\71\111\52\6\115\55\95\59\224\166\177\36\116\39\23\45\199\17\43\116\22\97\130\46\212\246\21\234\185\148\253\133\188\22\1\8\22\21\204", sha384 = "\48\102\2\49\0\178\237\222\9\95\217\60\236\213\160\6\43\119\34\176\182\161\32\174\61\230\33\64\167\39\53\118\17\162\174\113\63\249\151\63\198\3\32\95\181\30\168\174\20\94\112\39\44\2\49\0\194\84\142\59\203\70\15\75\185\244\97\184\100\250\176\35\191\167\110\115\87\71\145\1\144\96\41\96\118\2\112\17\78\102\182\203\177\182\176\147\54\204\65\161\119\245\49\207"}},
  {"\48\130\1\34\48\13\6\9\42\134\72\134\247\13\1\1\1\5\0\3\130\1\15\0\48\130\1\10\2\130\1\1\0\179\228\250\223\198\12\217\18\45\186\133\59\162\164\179\155\62\63\210\226\65\32\249\161\122\237\53\135\139\161\55\32\248\159\201\12\180\133\208\102\135\127\96\189\163\185\13\14\249\227\41\242\119\4\249\130\3\112\90\104\202\175\14\37\208\132\199\236\85\253\236\149\184\242\250\135\13\179\147\91\126\46\243\191\117\214\252\10\49\50\10\232\39\111\45\98\187\25\23\132\242\62\22\87\137\101\165\81\74\5\129\241\237\21\231\231\191\71\52\226\48\29\136\116\243\180\189\3\203\181\255\127\130\22\158\54\251\67\126\193\214\65\192\1\145\245\36\95\72\56\25\245\225\145\201\124\34\138\0\1\90\17\170\0\198\190\138\137\183\18\176\173\189\204\131\168\56\125\180\68\239\74\163\167\236\241\139\70\217\236\202\164\6\221\13\234\153\219\114\227\109\240\53\122\2\221\240\71\43\110\148\19\99\0\75\141\248\107\54\254\180\233\87\187\66\213\46\208\119\154\199\62\141\155\119\57\81\122\212\240\161\126\120\141\183\180\202\76\175\65\21\51\40\240\166\151\2\3\1\0\1", {sha1 = "\150\197\185\191\130\7\99\192\136\230\222\103\196\151\0\99\62\120\36\107\249\112\214\165\165\55\125\55\233\54\88\169\88\180\97\134\64\126\44\15\208\215\220\71\9\111\2\176\129\175\230\6\177\234\236\102\218\223\155\90\200\56\82\1\123\159\44\140\137\232\75\41\107\38\250\43\129\14\226\100\183\131\207\165\219\97\60\189\165\223\49\147\78\216\91\171\105\159\87\97\223\254\157\107\225\182\202\158\63\217\165\83\142\93\152\98\16\26\246\44\38\129\210\170\56\135\27\5\199\218\42\152\137\120\162\11\19\200\75\106\20\98\24\103\154\50\148\25\229\240\85\225\42\147\152\151\146\207\213\63\50\167\82\204\126\234\198\160\14\97\231\5\122\28\80\185\190\213\68\9\102\192\71\87\12\184\162\133\62\152\208\167\175\10\187\138\12\141\154\140\159\112\45\9\246\89\181\50\181\139\110\218\234\131\241\240\89\162\91\47\62\123\209\179\153\2\30\89\101\170\189\135\56\163\190\51\21\196\72\215\142\101\121\91\70\159\148\254\252\228\21\190\97\36\63\184", sha256 = "\123\5\10\120\75\233\193\7\149\124\252\88\251\225\5\11\23\73\105\169\53\69\164\211\69\70\78\59\155\11\25\222\180\167\237\83\135\161\216\181\39\118\61\220\88\6\194\187\161\211\219\228\5\53\239\162\7\192\4\176\133\45\173\216\209\186\137\223\237\203\19\56\231\223\41\130\122\211\10\220\191\8\105\35\106\225\35\204\255\157\233\229\213\123\37\62\198\186\226\110\22\227\114\52\165\14\197\105\6\132\215\207\44\107\185\226\19\237\65\109\181\157\37\203\20\236\107\68\116\120\245\31\14\44\233\19\132\244\115\2\200\110\184\253\0\43\136\1\214\151\181\202\216\49\226\212\17\94\89\230\47\41\134\160\228\219\28\1\4\218\200\3\207\25\151\201\9\113\237\223\106\4\165\254\57\13\176\108\81\214\51\152\109\72\58\53\51\55\162\225\188\37\87\2\33\152\20\156\183\78\139\43\42\149\14\56\174\72\20\199\145\131\84\207\142\220\7\245\92\197\108\198\217\28\84\22\191\154\18\67\46\38\116\214\142\242\20\193\248\125\127\214\52\35\64\3", sha384 = "\132\83\91\93\22\43\124\13\113\255\139\198\107\213\139\122\145\148\13\22\122\224\45\17\76\4\243\210\6\138\79\131\53\26\238\92\239\223\184\180\98\241\4\211\243\72\148\63\105\43\236\57\247\45\109\99\162\186\86\151\166\220\170\229\200\4\207\160\111\178\210\119\31\196\247\70\101\60\38\95\75\114\201\246\200\22\121\98\151\148\15\113\171\158\255\38\227\63\111\63\165\78\229\81\128\208\15\91\196\133\99\174\62\105\4\58\3\76\213\200\108\105\22\236\252\177\239\246\249\194\53\8\78\64\31\89\218\7\187\74\131\123\154\217\70\102\171\247\231\98\174\151\252\63\151\101\198\3\43\104\143\214\17\150\189\165\168\252\5\86\247\155\1\241\96\163\81\129\138\233\35\74\141\43\85\183\214\95\159\65\246\110\253\23\82\231\0\239\31\63\207\84\75\213\83\20\221\105\75\41\26\212\248\86\27\103\37\43\239\146\30\197\190\6\250\209\151\46\185\237\193\196\43\67\247\179\52\22\139\102\253\31\119\27\48\165\121\208\79\118\120\222\49\251\193\119", sha512 = "\141\232\157\177\36\41\43\151\118\237\62\173\60\209\215\148\249\98\111\239\116\220\21\100\13\167\162\68\53\91\6\34\64\244\233\146\227\246\172\17\12\104\123\174\181\133\84\42\20\213\28\215\216\135\5\143\55\34\85\36\90\14\224\239\213\131\123\233\187\182\67\184\188\148\129\178\94\66\108\76\62\153\183\80\198\79\166\162\187\229\68\71\233\5\88\30\47\220\192\87\232\106\225\167\111\88\57\0\132\107\218\29\24\209\36\65\185\154\38\212\123\13\233\44\196\235\1\32\217\139\85\96\33\237\185\30\208\17\28\80\36\24\198\30\250\160\211\134\47\100\203\49\80\48\49\74\130\252\110\46\105\165\23\25\80\138\142\89\232\117\151\178\27\35\104\231\95\97\78\228\155\35\114\139\129\154\213\163\178\25\214\147\127\76\121\230\147\228\35\125\53\168\81\190\115\108\81\100\226\196\18\224\201\167\2\118\69\160\30\6\42\200\185\244\171\71\138\95\25\226\152\83\109\85\24\78\115\16\225\178\6\10\86\79\33\84\190\67\136\142\197\207\48\159\29\234"}},
  {"\48\129\159\48\13\6\9\42\134\72\134\247\13\1\1\1\5\0\3\129\141\0\48\129\137\2\129\129\0\189\134\49\157\34\33\103\204\140\130\82\176\254\219\192\73\225\45\108\17\118\108\40\237\59\123\254\100\224\209\248\114\54\125\253\134\174\154\120\191\129\153\153\22\12\212\62\87\145\247\192\81\228\228\149\10\29\240\208\48\8\123\165\3\237\23\1\188\209\173\6\40\187\223\243\98\116\195\162\31\22\244\143\50\167\6\31\42\49\114\232\9\38\69\29\22\159\254\141\89\224\100\151\148\17\78\194\128\67\186\237\237\118\144\248\5\174\198\140\27\51\69\71\116\163\199\232\81\2\3\1\0\1", {sha256 = "\185\198\114\86\112\213\12\205\7\57\107\225\18\68\171\231\74\6\45\237\32\106\249\34\191\1\121\206\152\61\38\145\42\102\182\73\110\124\207\226\244\142\171\15\167\196\243\84\160\172\218\27\190\116\247\219\44\75\163\186\2\241\148\78\212\163\34\142\118\228\240\240\2\182\224\146\85\60\120\87\203\116\231\223\134\40\34\249\229\26\28\192\1\210\191\36\114\31\13\37\182\138\213\154\4\96\108\142\236\236\86\249\61\184\55\209\111\121\169\204\32\58\124\141\170\219\134\32"}},
  {"\48\42\48\5\6\3\43\101\112\3\33\0\33\75\99\24\183\205\39\116\192\81\79\198\165\5\228\192\208\163\16\82\90\45\26\209\44\72\248\77\169\115\135\84", {sha256 = "\48\70\2\33\0\234\43\36\195\143\58\214\79\238\223\175\125\208\21\75\225\130\70\219\200\33\13\68\140\191\31\116\223\5\161\239\245\2\33\0\227\216\70\58\77\52\240\21\97\130\77\191\219\135\237\95\17\50\171\163\191\212\111\10\60\51\79\240\3\204\192\47"}},
  {"not a key", {}},
}
function envoy_on_request(h)
  local headers = h:headers()
  local case = headers:get("x-case") or ""
  headers:add("x-lua", "request")
  if case == "crypto" then
    -- Until the coroutine stops, every import gives the first key: one key for each request.
    local k = CRYPTO_KEYS[tonumber(headers:get("x-key"))]
    local key = h:importPublicKey(k[1], string.len(k[1])):get()
    headers:add("x-imported", tostring(key ~= nil))
    if key then
      for _, hash in ipairs({"sha1", "sha256", "sha384", "sha512", "MD5"}) do
        local sig = k[2][hash] or k[2]["sha256"]
        if k[2][hash] or hash == "MD5" then
          local ok, err = h:verifySignature(hash, key, sig, string.len(sig), "hello!", 5)
          headers:add("x-verify-" .. hash, tostring(ok) .. " " .. tostring(err))
          local bad, why = h:verifySignature(hash, key, sig, string.len(sig), "hellO", 5)
          headers:add("x-verify-bad-" .. hash, tostring(bad) .. " " .. tostring(why))
        end
      end
      local called = pcall(h.verifySignature, h, "sha256", key .. "x", "s", 1, "t", 1)
      headers:add("x-unknown-key", tostring(called))
    end
  elseif case == "respond" then
    h:respond({[":status"] = "403", ["x-many"] = {"a", "b"}}, "nope")
  elseif case == "respond_without_body" then
    h:respond({[":status"] = "204"})
  elseif case == "respond_bad_status" then
    h:respond({[":status"] = "99"}, "x")
  elseif case == "error" then
    error("boom")
  elseif case == "body" then
    local b = h:body()
    if b then
      headers:add("x-body", b:getBytes(0, b:length()))
      b:setBytes("replaced")
    else
      headers:add("x-body", "none")
    end
  elseif case == "body_wrapped" then
    headers:add("x-body-length", tostring(h:body(true):length()))
  elseif case == "chunks" then
    local n, count = 0, 0
    for c in h:bodyChunks() do
      n = n + c:length()
      count = count + 1
    end
    h:streamInfo():dynamicMetadata():set("lua", "bytes", n)
    local ok = pcall(function() headers:add("x-late", "1") end)
    h:streamInfo():dynamicMetadata():set("lua", "late", ok)
  elseif case == "trailers" then
    local t = h:trailers()
    if t then
      t:add("x-lua-trailer", t:get("x-t") or "none")
    end
  elseif case == "call" then
    local hs, body = h:httpCall("backend", {[":method"] = "GET", [":path"] = "/token",
      [":authority"] = "example.com", ["x-call"] = "1"}, nil, 5000)
    headers:add("x-call-status", hs[":status"])
    headers:add("x-call-token", hs["x-token"] or "none")
    headers:add("x-call-body", body or "none")
  elseif case == "call_with_options" then
    local hs, body = h:httpCall("backend", {[":method"] = "POST", [":path"] = "/echo",
      [":authority"] = "example.com"}, "payload", {timeout_ms = 5000, send_xff = false,
      return_duplicate_headers = true})
    headers:add("x-call-status", hs[":status"])
    headers:add("x-call-body", body or "none")
  elseif case == "call_asynchronously" then
    h:httpCall("backend", {[":method"] = "GET", [":path"] = "/async",
      [":authority"] = "example.com"}, nil, 0, true)
  elseif case == "call_an_unknown_cluster" then
    h:httpCall("nope", {[":method"] = "GET", [":path"] = "/", [":authority"] = "x"}, nil, 0)
  elseif case == "call_then_respond" then
    local hs = h:httpCall("backend", {[":method"] = "GET", [":path"] = "/token",
      [":authority"] = "example.com"}, nil, 5000)
    h:respond({[":status"] = "200", ["x-from"] = hs[":status"]}, "called")
  elseif case == "info" then
    local si = h:streamInfo()
    headers:add("x-protocol", si:protocol())
    headers:add("x-route", si:routeName())
    headers:add("x-sni", si:requestedServerName())
    headers:add("x-ssl", tostring(si:downstreamSslConnection()))
    headers:add("x-connection-ssl", tostring(h:connection():ssl()))
    headers:add("x-virtual-cluster", si:virtualClusterName())
  elseif case == "metadata" then
    headers:add("x-meta", tostring(h:metadata():get("foo")))
    headers:add("x-route-meta", tostring(h:route():metadata():get("n")))
    headers:add("x-vh-meta", tostring(h:virtualHost():metadata():get("vh")))
    headers:add("x-context", tostring(h:filterContext():get("ctx")))
    local dm = h:streamInfo():dynamicMetadata()
    dm:set("lua", "s", "v")
    dm:set("lua", "t", {a = 1, b = {true, false}, c = {}})
    headers:add("x-dm", dm:get("lua")["s"])
    headers:add("x-dm-list", tostring(#dm:get("lua")["t"]["b"]))
    local names = {}
    for name in pairs(dm) do
      names[#names + 1] = name
    end
    headers:add("x-dm-names", table.concat(names, ","))
  elseif case == "pairs" then
    local seen = {}
    for k, v in pairs(headers) do
      if k ~= "x-request-id" then
        seen[#seen + 1] = k .. "=" .. v
      end
    end
    headers:add("x-pairs", table.concat(seen, ";"))
    local ok = pcall(function()
      for k in pairs(headers) do
        headers:add("x-in-loop", k)
      end
    end)
    headers:add("x-pairs-modify", tostring(ok))
  elseif case == "values" then
    headers:add("x-n", tostring(headers:getNumValues("x-multi")))
    headers:add("x-0", tostring(headers:getAtIndex("x-multi", 0)))
    headers:add("x-1", tostring(headers:getAtIndex("x-multi", 1)))
    headers:add("x-2", tostring(headers:getAtIndex("x-multi", 2)))
    headers:add("x-joined", tostring(headers:get("x-multi")))
    headers:add("x-missing", tostring(headers:get("x-missing")))
    headers:replace("x-multi", "one")
    headers:remove("x-gone")
    headers:add("X-Upper", 42)
  elseif case == "base64" then
    headers:add("x-b64", h:base64Escape("hello\0world"))
    headers:add("x-unb64", tostring(h:base64Decode("aGVsbG8=")))
    headers:add("x-unb64-unpadded", tostring(h:base64Decode("aGVsbG8")))
    headers:add("x-unb64-bad", tostring(h:base64Decode("!!!")))
  elseif case == "log" then
    h:logInfo("info")
    h:logErr("err")
    h:logError("not a method")
  elseif case == "reroute" then
    headers:replace(":path", "/lua/off")
  elseif case == "kept_handle" then
    kept = h
  elseif case == "used_kept_handle" then
    kept:headers():add("x-kept", "1")
  elseif case == "timestamps" then
    local ms = h:timestamp()
    local us = h:timestampString(EnvoyTimestampResolution.MICROSECOND)
    headers:add("x-ts", tostring(ms > 1600000000000 and #us == 16))
    pcall(function() h:timestamp(EnvoyTimestampResolution.MICROSECOND) end)
  end
end

function envoy_on_response(h)
  local headers = h:headers()
  headers:add("x-lua-response", headers:get(":status"))
  local request = h:requestHeaders()
  local case = request and request:get("x-case") or ""
  if case == "response_body" then
    local b = h:body()
    if b then
      b:setBytes("rewritten")
    end
  elseif case == "response_chunks" then
    for c in h:bodyChunks() do
      c:setBytes(string.upper(c:getBytes(0, c:length())))
    end
  elseif case == "respond_to_a_response" then
    h:respond({[":status"] = "200"}, "x")
  elseif case == "response_error" then
    error("response boom")
  elseif case == "response_request_headers" then
    request:add("x-from-response", "1")
    headers:add("x-request-case", request:get("x-case"))
  end
end
"#;

/// The script of `source_codes` that routes pick by name.
const LUA_OTHER: &str = r#"
function envoy_on_request(h)
  h:headers():add("x-other", tostring(h:filterContext():get("ctx")))
end
"#;

/// A script of routes, which shares a state with the routes that have it.
const LUA_SHARED: &str = r#"
count = (count or 0) + 1
function envoy_on_request(h)
  count = count + 1
  h:headers():add("x-count", tostring(count))
  h:headers():add("x-context", tostring(h:filterContext():get("ctx")))
end
"#;

/// A script that removes the request header that `x-remove` names, or the response header that
/// `x-remove-response` names, or adds one that is not valid.
const LUA_REQUIRED_HEADERS: &str = r#"
function envoy_on_request(h)
  local r = h:headers():get("x-remove")
  if r then h:headers():remove(r) end
  local s = h:headers():get("x-remove-response")
  if s then h:streamInfo():dynamicMetadata():set("t", "remove", s) end
  local a = h:headers():get("x-add-bad")
  if a == "value" then h:headers():add("x-inj", "a\r\nx-evil: 1") end
  if a == "name" then h:headers():add("x bad", "v") end
  if a == "nul" then h:headers():add("x-nul", "a\0b") end
  if a == "response" then h:streamInfo():dynamicMetadata():set("t", "add", "1") end
  if a == "callout" then
    local hs, body = h:httpCall("backend", {[":method"] = "GET", [":path"] = "/echo",
      [":authority"] = "example.com", ["x-inj"] = "a\r\nx-evil: 1"}, "", 1000)
    h:respond({[":status"] = "200", ["x-callout-status"] = hs[":status"]}, body)
  end
end
function envoy_on_response(h)
  local m = h:streamInfo():dynamicMetadata():get("t")
  if m and m["remove"] then h:headers():remove(m["remove"]) end
  if m and m["add"] then h:headers():add("x-inj", "a\r\nx-evil: 1") end
end
"#;

fn lua_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const TYPE: &str = "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua";
  const ROUTE: &str = "type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute";
  let quote = |s: &str| serde_json::to_string(s).unwrap();
  let route = |prefix: &str, more: &str| {
    format!("    - match: {{prefix: \"{prefix}\"}}\n      route: {{cluster: backend}}\n{more}")
  };
  let per_route = |config: &str| {
    format!(
      "      typed_per_filter_config: {{envoy.filters.http.lua: {{\"@type\": {ROUTE}, \
       {config}}}}}\n"
    )
  };
  let shared = format!(
    "source_code: {{inline_string: {}}}, shared_vm_id: one",
    quote(LUA_SHARED)
  );
  let routes = format!(
    "route_config:\n  virtual_hosts:\n  - name: lua\n    domains: [\"*\"]\n    metadata: \
     {{filter_metadata: {{envoy.filters.http.lua: {{vh: one}}}}}}\n    routes:\n{}{}{}{}{}{}{}{}{}",
    route("/lua/off", &per_route("disabled: true")),
    route("/lua/named", &per_route("name: other.lua")),
    route("/lua/missing", &per_route("name: missing.lua")),
    route(
      "/lua/shared/a",
      &per_route(&format!("{shared}, filter_context: {{ctx: a}}"))
    ),
    route("/lua/shared/b", &per_route(&shared)),
    route("/lua/context", &per_route("filter_context: {ctx: route}")),
    route(
      "/lua/main",
      "      name: main\n      metadata: {filter_metadata: {envoy.filters.http.lua: {foo: bar, n: \
       3}, other: {foo: other}}}\n"
    ),
    "    - match: {prefix: \"/lua/direct\"}\n      direct_response: {status: 200}\n",
    route("/", ""),
  );
  let filter = |more: &str| {
    format!(
      "- {{name: envoy.filters.http.lua, typed_config: {{\"@type\": {TYPE}, default_source_code: \
       {{inline_string: {}}}, source_codes: {{other.lua: {{inline_string: {}}}}}, filter_context: \
       {{ctx: filter}}{more}}}}}\n",
      quote(LUA_SCRIPT),
      quote(LUA_OTHER),
    )
  };
  let additions = |more: &str| Additions {
    filters: filter(more).leak(),
    routes: routes.clone().leak(),
    workers: 1,
    ..Additions::default()
  };
  let host = "Host: example.com\r\n";
  let case = |path: &str, case: &str| req(path, &format!("{host}x-case: {case}\r\n"));
  let post = |path: &str, case: &str, body: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\n{host}x-case: {case}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let chunked = |path: &str, case: &str, trailers: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\n{host}x-case: {case}\r\ntransfer-encoding: \
         chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n{trailers}\r\n"
      )
      .as_bytes(),
    )
  };
  let h2 = |path: &str, case: &str, body: &str, trailers: &[(&str, &str)]| {
    Step::h2(vec![H2Request {
      body: body.as_bytes().to_vec(),
      trailers: trailers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
      ..H2Request::get(path).header("x-case", case)
    }])
  };
  vec![
    (
      additions(""),
      vec![
        ("lua_runs_both_hooks", vec![case("/lua/main", "")]),
        (
          "lua_verifies_signatures",
          (1 ..= 6)
            .map(|k| {
              req(
                "/lua/main",
                &format!("{host}x-case: crypto\r\nx-key: {k}\r\n"),
              )
            })
            .collect(),
        ),
        (
          "lua_responds",
          vec![
            case("/lua/main", "respond"),
            case("/lua/main", "respond_without_body"),
            case("/lua/main", "respond_bad_status"),
          ],
        ),
        ("lua_counts_an_error", vec![case("/lua/main", "error")]),
        (
          "lua_reads_the_body",
          vec![
            post("/echo", "body", "hello"),
            case("/echo", "body"),
            chunked("/echo", "body", ""),
            post("/echo", "body_wrapped", ""),
            case("/echo", "body_wrapped"),
          ],
        ),
        (
          "lua_reads_body_chunks",
          vec![
            post("/echo", "chunks", "hello"),
            chunked("/echo", "chunks", ""),
          ],
        ),
        (
          "lua_reads_trailers",
          vec![
            chunked("/echo", "trailers", "x-t: tv\r\n"),
            chunked("/echo", "trailers", ""),
            case("/echo", "trailers"),
          ],
        ),
        (
          "lua_calls_a_cluster",
          vec![
            case("/lua/main", "call"),
            case("/lua/main", "call_with_options"),
            case("/lua/main", "call_an_unknown_cluster"),
            case("/lua/main", "call_then_respond"),
          ],
        ),
        (
          "lua_calls_a_cluster_asynchronously",
          vec![case("/lua/direct", "call_asynchronously")],
        ),
        ("lua_reads_the_stream_info", vec![case("/lua/main", "info")]),
        (
          "lua_reads_and_writes_metadata",
          vec![case("/lua/main", "metadata"), case("/", "metadata")],
        ),
        ("lua_iterates_headers", vec![case("/lua/main", "pairs")]),
        (
          "lua_reads_values_of_headers",
          vec![req(
            "/lua/main",
            &format!("{host}x-case: values\r\nx-multi: 1\r\nx-multi: 2\r\nx-gone: g\r\n"),
          )],
        ),
        ("lua_encodes_base64", vec![case("/lua/main", "base64")]),
        ("lua_logs", vec![case("/lua/main", "log")]),
        (
          "lua_clears_the_route_cache",
          vec![case("/lua/main", "reroute")],
        ),
        (
          "lua_kills_a_kept_handle",
          vec![
            case("/lua/main", "kept_handle"),
            case("/lua/main", "used_kept_handle"),
          ],
        ),
        (
          "lua_gives_timestamps",
          vec![case("/lua/main", "timestamps")],
        ),
        (
          "lua_rewrites_a_response_body",
          vec![
            case("/lua/main", "response_body"),
            case("/chunked", "response_body"),
            case("/chunked", "response_chunks"),
          ],
        ),
        (
          "lua_cannot_respond_to_a_response",
          vec![case("/lua/main", "respond_to_a_response")],
        ),
        (
          "lua_counts_a_response_error",
          vec![case("/lua/main", "response_error")],
        ),
        (
          "lua_writes_request_headers_from_the_response",
          vec![case("/lua/main", "response_request_headers")],
        ),
        (
          "lua_picks_the_script_of_a_route",
          vec![
            case("/lua/off", "respond"),
            case("/lua/named", ""),
            case("/lua/missing", "respond"),
            case("/lua/context", "metadata"),
          ],
        ),
        (
          "lua_shares_a_state",
          vec![
            case("/lua/shared/a", ""),
            case("/lua/shared/b", ""),
            case("/lua/shared/a", ""),
          ],
        ),
        (
          "lua_over_http2",
          vec![
            h2("/echo", "body", "hello", &[]),
            h2("/echo", "trailers", "abc", &[("x-t", "tv")]),
            h2("/echo", "chunks", "hello", &[("x-t", "tv")]),
            h2("/lua/main", "respond", "", &[]),
            h2("/lua/main", "info", "", &[]),
          ],
        ),
      ],
    ),
    (
      additions(", stat_prefix: p, clear_route_cache: false"),
      vec![
        ("lua_has_a_stat_prefix", vec![case("/lua/main", "error")]),
        (
          "lua_can_keep_the_route_cache",
          vec![case("/lua/main", "reroute")],
        ),
      ],
    ),
  ]
}

fn open_telemetry_access_log_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  // An OpenTelemetry access log to the backend's collector, with `more` fields.
  let otel = |more: &str| Additions {
    access_logs: format!(
      "- name: envoy.access_loggers.open_telemetry\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.access_loggers.open_telemetry.v3.\
       OpenTelemetryAccessLogConfig\n    grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}\n    \
       log_name: otel\n    body: {{string_value: \"%REQ(:METHOD)% %REQ(:PATH)% %PROTOCOL% \
       %RESPONSE_CODE% %RESPONSE_FLAGS% %UPSTREAM_CLUSTER% %REQ(x-missing)%\"}}\n    attributes: \
       {{values: [{{key: code, value: {{string_value: \"%RESPONSE_CODE%\"}}}}, {{key: nested, \
       value: {{kvlist_value: {{values: [{{key: ua, value: {{string_value: \
       \"%REQ(USER-AGENT)%\"}}}}]}}}}}}, {{key: list, value: {{array_value: {{values: \
       [{{string_value: a}}, {{string_value: \"%REQ(:AUTHORITY)%\"}}]}}}}}}]}}\n    \
       resource_attributes: {{values: [{{key: cluster_name, value: {{string_value: \
       cluster1}}}}]}}\n    custom_tags: [{{tag: lit, literal: {{value: v}}}}, {{tag: hdr, \
       request_header: {{name: x-tag, default_value: d}}}}]\n{more}"
    )
    .leak(),
    workers: 1,
    ..Additions::default()
  };
  let host = "Host: example.com\r\n";
  vec![
    (
      otel(""),
      vec![
        (
          "otel_logs_a_request",
          vec![req(
            "/z/x/3",
            &format!("{host}user-agent: ua\r\nx-tag: t\r\n"),
          )],
        ),
        (
          "otel_logs_requests_of_a_connection",
          vec![req("/z/x/3", host), req("/z/x/4?q=1", host)],
        ),
        (
          "otel_logs_a_request_without_a_route",
          vec![req("/", "Host: noroute.example.com\r\n")],
        ),
        (
          "otel_logs_an_http2_request",
          vec![Step::h2(vec![
            H2Request::get("/z/x/3").header("user-agent", "h2")
          ])],
        ),
      ],
    ),
    (
      otel(
        "    max_formatted_value_length: 6\n    disable_builtin_labels: true\n    stat_prefix: p\n",
      ),
      vec![(
        "otel_truncates_its_values",
        vec![req(
          "/z/x/3",
          &format!("{host}user-agent: \u{e9}\u{e9}\u{e9}\u{e9}\r\n"),
        )],
      )],
    ),
  ]
}

fn geoip_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const TYPE: &str = "type.googleapis.com/envoy.extensions.filters.http.geoip.v3.Geoip";
  const MAXMIND: &str =
    "type.googleapis.com/envoy.extensions.geoip_providers.maxmind.v3.MaxMindConfig";
  let dir = geoip_databases().display();
  // The geoip filter with `source` of the address, the databases `dbs` and the field keys `keys`.
  let filter = |source: &str, dbs: &[(&str, &str)], keys: &str| {
    let dbs: String = dbs
      .iter()
      .map(|(field, file)| format!("{field}: \"{dir}/{file}\", "))
      .collect();
    Additions {
      filters: format!(
        "- {{name: envoy.filters.http.geoip, typed_config: {{\"@type\": {TYPE}, {source}provider: \
         {{name: envoy.geoip_providers.maxmind, typed_config: {{\"@type\": {MAXMIND}, \
         {dbs}common_provider_config: {{geo_field_keys: {{{keys}}}}}}}}}}}}}\n"
      )
      .leak(),
      ..Additions::default()
    }
  };
  let from = |ip: &str| format!("Host: example.com\r\nx-real-client-ip: {ip}\r\n");
  let get = |headers: &str| req("/z/x/3", headers);
  vec![
    (
      // As Envoy Gateway configures it.
      filter(
        "custom_header_config: {header_name: x-real-client-ip}, ",
        &[("city_db_path", "city.mmdb"), ("anon_db_path", "anon.mmdb")],
        "anon_hosting: x-geo-anon-hosting, anon_proxy: x-geo-anon-proxy, anon_vpn: \
         x-geo-anon-vpn, city: x-geo-city, country: x-geo-country",
      ),
      vec![
        ("geoip_finds_a_city", vec![get(&from("81.2.69.142"))]),
        (
          "geoip_finds_an_anonymous_network",
          vec![get(&from("1.2.3.4"))],
        ),
        ("geoip_finds_an_ipv6_city", vec![get(&from("2001:218::9"))]),
        (
          "geoip_removes_what_the_client_sent",
          vec![get(&format!(
            "{}x-geo-country: FR\r\nX-Geo-Anon-Vpn: false\r\nx-geo-other: kept\r\n",
            from("10.1.2.3")
          ))],
        ),
        (
          "geoip_takes_the_first_address_of_the_header",
          vec![get(&format!(
            "{}x-real-client-ip: 1.2.3.4\r\n",
            from("81.2.69.142")
          ))],
        ),
        (
          "geoip_falls_back_to_the_connection_address",
          vec![
            get("Host: example.com\r\n"),
            get(&from("81.2.69.142:443")),
            get(&from("not an address")),
          ],
        ),
        (
          "geoip_over_http2",
          vec![Step::h2(vec![H2Request::get("/z/x/3")
            .header("x-real-client-ip", "81.2.69.142")
            .header("x-geo-city", "Paris")])],
        ),
      ],
    ),
    (
      // Every database, with the address from x-forwarded-for.
      filter(
        "xff_config: {xff_num_trusted_hops: 1}, ",
        &[
          ("city_db_path", "city.mmdb"),
          ("country_db_path", "country.mmdb"),
          ("asn_db_path", "asn.mmdb"),
          ("isp_db_path", "isp.mmdb"),
          ("anon_db_path", "anon.mmdb"),
        ],
        "country: x-geo-country, country_name: x-geo-country-name, city: x-geo-city, region: \
         x-geo-region, asn: x-geo-asn, asn_org: x-geo-asn-org, anon: x-geo-anon, anon_tor: \
         x-geo-anon-tor, isp: x-geo-isp, apple_private_relay: x-geo-relay, city_geoname_id: \
         x-geo-city-id, latitude: x-geo-lat, longitude: x-geo-lon, time_zone: x-geo-tz, \
         postal_code: x-geo-postal, region_name: x-geo-region-name, region_geoname_id: \
         x-geo-region-id, subregion_geoname_id: x-geo-subregion-id, country_geoname_id: \
         x-geo-country-id, continent_geoname_id: x-geo-continent-id, metro_code: x-geo-metro",
      ),
      vec![
        (
          "geoip_looks_up_in_every_database",
          vec![
            get("Host: example.com\r\nx-forwarded-for: 81.2.69.142, 10.0.0.1\r\n"),
            get("Host: example.com\r\nx-forwarded-for: 1.128.0.1, 10.0.0.1\r\n"),
            get("Host: example.com\r\nx-forwarded-for: 17.0.0.1, 10.0.0.1\r\n"),
            get("Host: example.com\r\nx-forwarded-for: 71.160.223.45, 10.0.0.1\r\n"),
            get("Host: example.com\r\nx-forwarded-for: 2001:218::1, 10.0.0.1\r\n"),
          ],
        ),
        (
          "geoip_with_too_few_forwarded_addresses",
          vec![get("Host: example.com\r\nx-forwarded-for: 81.2.69.142\r\n")],
        ),
      ],
    ),
    (
      // An IPv4 database of 28-bit records, asked about an IPv6 address.
      filter(
        "custom_header_config: {header_name: x-real-client-ip}, ",
        &[("city_db_path", "city4.mmdb"), ("isp_db_path", "isp.mmdb")],
        "city: x-geo-city, isp: x-geo-isp",
      ),
      vec![(
        "geoip_with_an_ipv4_database",
        vec![get(&from("81.2.69.1")), get(&from("2001:218::1"))],
      )],
    ),
  ]
}

fn oauth2_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  use oauth2::*;
  const TYPE: &str = "type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2";
  const PER_ROUTE: &str =
    "type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute";
  const SECRETS: &str = concat!(
    "  - name: oauth_client\n    generic_secret: {secret: {inline_string: \"the client \
     secret\"}}\n",
    "  - name: oauth_hmac\n    generic_secret: {secret: {inline_string: \"the-hmac-secret\"}}",
  );
  // An OAuth2 configuration whose token endpoint is `token_path` of the backend, with `fields`,
  // each ending with a comma, and `credentials` among its credentials, each starting with one.
  let config_with = |token_path: &str, fields: &str, credentials: &str| {
    format!(
      "{{token_endpoint: {{cluster: backend, uri: \"http://backend{token_path}\", timeout: 3s}}, \
       authorization_endpoint: \"https://auth.example.com/oauth/authorize?prompt=login\", \
       redirect_uri: \"%REQ(:scheme)%://%REQ(:authority)%/callback\", redirect_path_matcher: \
       {{path: {{exact: /callback}}}}, signout_path: {{path: {{exact: /signout}}}}, credentials: \
       {{client_id: the-client, token_secret: {{name: oauth_client}}, hmac_secret: {{name: \
       oauth_hmac}}{credentials}}}, auth_scopes: [user, openid], resources: [\"https://api.example.com/a b\"], \
       pass_through_matcher: [{{name: x-pass, string_match: {{exact: \"1\"}}}}], \
       deny_redirect_matcher: [{{name: x-requested-with, string_match: {{exact: \
       XMLHttpRequest}}}}], {fields}}}"
    )
  };
  let config = |token_path: &str, fields: &str| config_with(token_path, fields, "");
  let filter = |config: String| {
    format!(
      "- {{name: envoy.filters.http.oauth2, typed_config: {{\"@type\": {TYPE}, config: \
       {config}}}}}\n"
    )
  };
  let additions = |filters: String| Additions {
    filters: filters.leak(),
    secrets: SECRETS,
    runtime: "{envoy.reloadable_features.oauth2_use_gcm_encryption: true, \
              envoy.reloadable_features.oauth2_legacy_cbc_decrypt_compat: false}",
    ..Additions::default()
  };
  // `PRIVATE_KEY_JWT` clients that refresh their tokens, whose token secret is `secret` of
  // `jwt_secrets`: the RSA key, the EC key with its ID, or no key.
  let jwt_config = |secret: &str, fields: &str| {
    format!(
      "{{token_endpoint: {{cluster: backend, uri: \"http://backend/oauth/token\", timeout: 3s}}, \
       authorization_endpoint: \"https://auth.example.com/oauth/authorize\", redirect_uri: \
       \"%REQ(:scheme)%://%REQ(:authority)%/callback\", redirect_path_matcher: {{path: {{exact: \
       /callback}}}}, signout_path: {{path: {{exact: /signout}}}}, credentials: {{client_id: \
       the-client, token_secret: {{name: {secret}}}, hmac_secret: {{name: oauth_hmac}}}}, \
       auth_type: PRIVATE_KEY_JWT, use_refresh_token: true, forward_bearer_token: true, \
       stat_prefix: o, {fields}}}"
    )
  };
  let jwt_secrets: &'static str = format!(
    "{SECRETS}\n  - name: jwt_rsa\n    generic_secret: {{secret: {{inline_string: \
     {OAUTH2_RSA_KEY:?}}}}}\n  - name: jwt_ec\n    generic_secret: {{secrets: {{private_key: \
     {{inline_string: {OAUTH2_EC_KEY:?}}}, key_id: {{inline_string: k1}}}}}}\n  - name: \
     jwt_bad\n    generic_secret: {{secret: {{inline_string: \"not a key\"}}}}"
  )
  .leak();
  let jwt_additions = |config: String| Additions {
    secrets: jwt_secrets,
    ..additions(filter(config))
  };
  // Envoy's filter puts the cookies it changes in an order that differs from run to run.
  let host = &format!("Host: example.com\r\n{OAUTH2_COOKIE_ORDER}: 1\r\n");
  let at = |path: &str, headers: &str| req(path, &format!("{host}{headers}"));
  let with_cookies = |path: &str, cookies: &str| at(path, &format!("Cookie: {cookies}\r\n"));
  let callback = |query: &str, cookies: &str| with_cookies(&format!("/callback?{query}"), cookies);
  let original = "http://example.com/original?a=1&b=2";
  let state = state(original);
  let code = format!("code=the-code&state={state}");
  let session = session(in_an_hour(), "");
  let lasting = |fields: &str| config("/oauth/token", fields);
  // The filter without a configuration of its own, and routes under `/app/` with `config`, as
  // Envoy Gateway configures them.
  let empty =
    format!("- {{name: envoy.filters.http.oauth2, typed_config: {{\"@type\": {TYPE}}}}}\n");
  let by_route = |config: &str| -> &'static str {
    format!(
      "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    routes:\n    - \
       match: {{prefix: \"/app/\"}}\n      route: {{cluster: backend}}\n      \
       typed_per_filter_config:\n        envoy.filters.http.oauth2: {{\"@type\": {PER_ROUTE}, \
       config: {config}}}\n    - match: {{prefix: \"/\"}}\n      route: {{cluster: backend}}\n"
    )
    .leak()
  };
  vec![
    (
      additions(filter(lasting(
        "forward_bearer_token: true, stat_prefix: o, ",
      ))),
      vec![
        (
          "oauth2_redirects_to_the_authorization_server",
          vec![
            get("/original?a=1&b=2"),
            at("/x", "X-Forwarded-Proto: http\r\n"),
            with_cookies("/x", "OauthHMAC=forged; OauthExpires=99999999999; other=1"),
            at("/x", "X-Requested-With: XMLHttpRequest\r\n"),
          ],
        ),
        (
          "oauth2_passes_requests_through",
          vec![
            at(
              "/x",
              "X-Pass: 1\r\nCookie: OauthHMAC=x; a=b\r\nAuthorization: mine\r\n",
            ),
            at(
              "/x",
              "X-Pass: 1\r\nx-envoy-oauth-status: forged\r\nx-envoy-oauth-failure-reason: \
               forged\r\n",
            ),
          ],
        ),
        (
          "oauth2_session_goes_on_with_its_tokens",
          vec![
            with_cookies("/x", &format!("a=1; {session}; b=2")),
            at(
              "/x",
              &format!("Cookie: {session}\r\nAuthorization: Basic mine\r\n"),
            ),
            with_cookies(
              "/x",
              &format!("{session}; OauthNonce.{FLOW}=1; CodeVerifier=2; c=3"),
            ),
          ],
        ),
        (
          "oauth2_session_that_expired_or_is_of_another_host",
          vec![
            with_cookies("/x", &oauth2::session(1000, "")),
            req(
              "/x",
              &format!(
                "Host: other.example.com\r\n{OAUTH2_COOKIE_ORDER}: 1\r\nCookie: {session}\r\n"
              ),
            ),
          ],
        ),
        (
          "oauth2_session_over_http2",
          vec![Step::h2(vec![
            H2Request::get("/x")
              .header("cookie", &session)
              .header(OAUTH2_COOKIE_ORDER, "1"),
            H2Request::get("/y"),
          ])],
        ),
        (
          "oauth2_takes_the_callback",
          vec![callback(&code, &flow_cookies())],
        ),
        (
          "oauth2_rejects_callbacks",
          vec![
            callback("error=access_denied&state=x", &flow_cookies()),
            callback(&format!("error=denied&{code}"), &flow_cookies()),
            callback("code=1", &flow_cookies()),
            callback("code=1&state=bm90IGpzb24", &flow_cookies()),
            callback("code=1&state=e30", &flow_cookies()),
            callback(&code, &format!("OauthNonce.{FLOW}=forged")),
            callback(&code, &format!("OauthNonce.{FLOW}={}", csrf_token())),
            callback(
              &code,
              &format!(
                "OauthNonce.{FLOW}={}; CodeVerifier.{FLOW}=plain",
                csrf_token()
              ),
            ),
            callback(
              &format!("code=1&state={}", oauth2::state("not a url")),
              &flow_cookies(),
            ),
            callback(
              &format!(
                "code=1&state={}",
                oauth2::state("http://example.com/callback?x")
              ),
              &format!("{}; {session}", flow_cookies()),
            ),
          ],
        ),
        (
          "oauth2_sends_a_session_on_the_callback_path_back",
          vec![callback(&code, &format!("{session}; {}", flow_cookies()))],
        ),
        (
          "oauth2_signs_out",
          vec![
            get("/signout"),
            with_cookies(
              "/signout?x=1",
              &format!("{session}; OauthNonce.abc=1; CodeVerifier.{FLOW}=2; OauthNonceX=3"),
            ),
          ],
        ),
        (
          "oauth2_without_a_host",
          vec![Step::new(b"GET /x HTTP/1.0\r\n\r\n")],
        ),
      ],
    ),
    (
      additions(filter(lasting(
        "use_refresh_token: true, stat_prefix: o, forward_bearer_token: true, \
         default_refresh_token_expires_in: 100s, ",
      ))),
      vec![
        (
          "oauth2_refreshes_the_tokens",
          vec![
            with_cookies("/x", &oauth2::session(1000, "the-refresh")),
            with_cookies(
              "/x",
              &format!("a=1; {}", oauth2::session(1000, "the-refresh")),
            ),
          ],
        ),
        (
          "oauth2_takes_the_callback_with_a_refresh_token",
          vec![callback(&code, &flow_cookies())],
        ),
      ],
    ),
    (
      additions(filter(config(
        "/oauth/token-error",
        "use_refresh_token: true, stat_prefix: o, allow_failed_matcher: [{name: x-allow, \
         present_match: true}], ",
      ))),
      vec![(
        "oauth2_token_endpoint_fails",
        vec![
          callback(&code, &flow_cookies()),
          at(
            "/callback?x",
            &format!("X-Allow: 1\r\nCookie: {}\r\n", flow_cookies()),
          ),
          with_cookies("/x", &oauth2::session(1000, "the-refresh")),
          at(
            "/x",
            &format!(
              "X-Allow: 1\r\nCookie: {}; a=1\r\n",
              oauth2::session(1000, "the-refresh")
            ),
          ),
          at(
            "/x",
            "X-Allow: 1\r\nCookie: OauthHMAC=1; BearerToken=2; c=3\r\n",
          ),
        ],
      )],
    ),
    (
      additions(filter(config("/oauth/token-lasting", "stat_prefix: o, "))),
      vec![(
        "oauth2_token_response_without_an_expiration",
        vec![callback(&code, &flow_cookies())],
      )],
    ),
    (
      additions(filter(config(
        "/oauth/token-big",
        "stat_prefix: o, token_cookie_chunking: {max_cookie_size: 1024, max_chunks: 2}, ",
      ))),
      vec![(
        "oauth2_token_too_big_for_its_cookies",
        vec![callback(&code, &flow_cookies())],
      )],
    ),
    (
      additions(filter(config_with(
        "/oauth/token",
        "stat_prefix: o, token_cookie_chunking: {max_cookie_size: 512}, \
         disable_id_token_set_cookie: true, cookie_configs: {bearer_token_cookie_config: \
         {same_site: LAX, path: /app, partitioned: true}, oauth_nonce_cookie_config: {same_site: \
         STRICT}}, ",
        ", cookie_domain: example.com, cookie_names: {bearer_token: __Secure-Bearer}",
      ))),
      vec![(
        "oauth2_cookies_with_their_settings",
        vec![
          callback(&code, &flow_cookies()),
          get("/original"),
          with_cookies("/signout", "__Secure-Bearer_chunks=3; __Secure-Bearer_0=a"),
        ],
      )],
    ),
    (
      jwt_additions(jwt_config("jwt_rsa", "")),
      vec![(
        "oauth2_private_key_jwt_with_an_rsa_key",
        vec![
          callback(&code, &flow_cookies()),
          with_cookies("/x", &oauth2::session(1000, "the-refresh")),
        ],
      )],
    ),
    (
      jwt_additions(jwt_config(
        "jwt_rsa",
        "private_key_jwt_config: {signing_algorithm: RS512}, ",
      )),
      vec![(
        "oauth2_private_key_jwt_with_rs512",
        vec![callback(&code, &flow_cookies())],
      )],
    ),
    (
      jwt_additions(jwt_config(
        "jwt_ec",
        "private_key_jwt_config: {signing_algorithm: ES256, assertion_lifetime: 30.5s, \
         assertion_audience: \"https://issuer.example.com\"}, ",
      )),
      vec![(
        "oauth2_private_key_jwt_with_an_ec_key_and_its_id",
        vec![
          callback(&code, &flow_cookies()),
          with_cookies("/x", &oauth2::session(1000, "the-refresh")),
        ],
      )],
    ),
    (
      jwt_additions(jwt_config("jwt_bad", "")),
      vec![(
        "oauth2_private_key_jwt_with_a_secret_that_is_no_key",
        vec![
          callback(&code, &flow_cookies()),
          with_cookies("/x", &oauth2::session(1000, "the-refresh")),
        ],
      )],
    ),
    (
      jwt_additions(jwt_config(
        "jwt_ec",
        "private_key_jwt_config: {signing_algorithm: RS384}, ",
      )),
      vec![(
        "oauth2_private_key_jwt_with_a_key_of_another_type",
        vec![callback(&code, &flow_cookies())],
      )],
    ),
    (
      Additions {
        routes: by_route(&lasting("stat_prefix: compat_oauth, ")),
        ..additions(empty.clone())
      },
      vec![(
        "oauth2_by_route",
        vec![
          get("/app/x"),
          with_cookies("/app/x", &session),
          get("/other"),
          callback(&code, &flow_cookies()),
        ],
      )],
    ),
    (
      Additions {
        routes: by_route(&lasting("stat_prefix: rds_oauth, ")),
        rds: true,
        ..additions(empty)
      },
      vec![(
        "oauth2_by_route_over_rds",
        vec![
          get("/app/x"),
          with_cookies("/app/x", &session),
          get("/other"),
        ],
      )],
    ),
  ]
}

fn credential_injector_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const NAME: &str = "envoy.filters.http.credential_injector";
  const TYPE: &str =
    "type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector";
  const GENERIC: &str =
    "type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic";
  const SECRETS: &str = concat!(
    "  - name: token\n    generic_secret: {secret: {inline_string: \"Bearer static\"}}\n",
    "  - name: token_lines\n    generic_secret: {secret: {inline_string: \"abc\\r\\n\\n\"}}\n",
    "  - name: token_empty\n    generic_secret: {secret: {inline_string: \"\"}}\n",
    "  - name: token_parts\n    generic_secret: {secrets: {a: {inline_string: \"one\"}}}\n",
    "  - name: token_bytes\n    generic_secret: {secret: {inline_bytes: \"YSBiIGM=\"}}",
  );
  const OVER_SDS: &str =
    "{name: dynamic, sds_config: {path_config_source: {path: SDS_PATH}, resource_api_version: V3}}";
  const ALLOWED: &str = "allow_request_without_credential: true, ";
  // A filter named `name` with `fields` of the filter and `config` of its configuration, each
  // ending with a comma, and `generic` of its credential.
  let filter = |name: &str, fields: &str, config: &str, generic: &str| {
    format!(
      "- {{name: {name}, {fields}typed_config: {{\"@type\": {TYPE}, {config}credential: {{name: \
       envoy.http.injected_credentials.generic, typed_config: {{\"@type\": {GENERIC}, \
       {generic}}}}}}}}}\n"
    )
  };
  let get = |path: &str, extra: &str| req(path, &format!("Host: example.com\r\n{extra}"));
  let h2 = |request: H2Request| Step::h2(vec![request]);
  let additions = |filters: String| Additions {
    filters: filters.leak(),
    secrets: SECRETS,
    ..Additions::default()
  };
  let by_route = format!(
    "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    routes:\n    - \
     match: {{prefix: \"/on/\"}}\n      route: {{cluster: backend, prefix_rewrite: \"/\"}}\n      \
     typed_per_filter_config:\n        {NAME}: {{\"@type\": \
     type.googleapis.com/envoy.config.route.v3.FilterConfig, config: {{}}}}\n    - match: \
     {{prefix: \"/\"}}\n      route: {{cluster: backend}}\n"
  );
  vec![
    (
      additions(filter(NAME, "", "", "credential: {name: token}")),
      vec![
        (
          "credential_injector_injects",
          vec![get("/z/x/3", ""), get("/z/x/4", "")],
        ),
        (
          "credential_injector_keeps_the_credential_of_a_request",
          vec![
            get("/z/x/3", "Authorization: mine\r\n"),
            get("/z/x/3", "authorization:\r\n"),
            get("/z/x/3", "Authorization: one\r\nAuthorization: two\r\n"),
          ],
        ),
        (
          "credential_injector_over_http2",
          vec![
            h2(H2Request::get("/z/x/3")),
            h2(H2Request::get("/z/x/3").header("authorization", "mine")),
          ],
        ),
        (
          "credential_injector_before_a_reply_of_the_router",
          vec![get("/never", "x-envoy-upstream-rq-timeout-ms: 50\r\n")],
        ),
      ],
    ),
    (
      additions(filter(
        NAME,
        "",
        "overwrite: true, ",
        "credential: {name: token_lines}, header: X-Credential, header_value_prefix: \"Basic \"",
      )),
      vec![
        (
          "credential_injector_overwrites",
          vec![
            get("/z/x/3", ""),
            get("/z/x/3", "X-Credential: mine\r\n"),
            get(
              "/z/x/3",
              "x-credential: one\r\nX-CREDENTIAL: two\r\nAuthorization: mine\r\n",
            ),
          ],
        ),
        (
          "credential_injector_overwrites_over_http2",
          vec![h2(H2Request::get("/z/x/3").header("x-credential", "mine"))],
        ),
      ],
    ),
    (
      additions(
        [
          filter(NAME, "", "", "credential: {name: token_empty}"),
          filter(
            "second",
            "",
            "",
            "credential: {name: token}, header: x-second",
          ),
        ]
        .concat(),
      ),
      vec![
        (
          "credential_injector_without_a_credential",
          vec![
            get("/z/x/3", ""),
            head("/z/x/3"),
            get("/z/x/3", "Authorization: mine\r\n"),
          ],
        ),
        (
          "credential_injector_without_a_credential_over_http2",
          vec![
            h2(H2Request::get("/z/x/3")),
            h2(H2Request::get("/z/x/3").header("authorization", "mine")),
          ],
        ),
      ],
    ),
    (
      additions(
        [
          filter(NAME, "", ALLOWED, "credential: {name: token_empty}"),
          filter(
            "parts",
            "",
            ALLOWED,
            "credential: {name: token_parts}, header: x-parts",
          ),
          filter(
            "bytes",
            "",
            "",
            "credential: {name: token_bytes}, header: x-bytes",
          ),
        ]
        .concat(),
      ),
      vec![(
        "credential_injector_allows_a_request_without_a_credential",
        vec![
          get("/z/x/3", ""),
          get("/z/x/3", "Authorization: mine\r\nx-parts: mine\r\n"),
        ],
      )],
    ),
    (
      additions(filter(NAME, "", "", "credential: {name: token_parts}")),
      vec![(
        "credential_injector_of_a_secret_of_parts",
        vec![get("/z/x/3", "")],
      )],
    ),
    (
      Additions {
        sds: Sds::Secret("first"),
        ..additions(filter(NAME, "", "", &format!("credential: {OVER_SDS}")))
      },
      vec![
        (
          "credential_injector_follows_its_secret",
          vec![
            get("/z/x/3", ""),
            Step::secret("second\n"),
            get("/z/x/3", ""),
            get("/z/x/4", ""),
            Step::secret(""),
            get("/z/x/3", ""),
            Step::secret("third"),
            get("/z/x/3", ""),
          ],
        ),
        (
          "credential_injector_follows_its_secret_over_http2",
          vec![
            h2(H2Request::get("/z/x/3")),
            Step::secret("fourth"),
            h2(H2Request::get("/z/x/3")),
          ],
        ),
      ],
    ),
    (
      Additions {
        sds: Sds::Empty,
        ..additions(filter(NAME, "", "", &format!("credential: {OVER_SDS}")))
      },
      vec![(
        "credential_injector_of_a_secret_that_comes_late",
        vec![get("/z/x/3", ""), Step::secret("late"), get("/z/x/3", "")],
      )],
    ),
    (
      Additions {
        routes: by_route.leak(),
        ..additions(filter(
          NAME,
          "disabled: true, ",
          "",
          "credential: {name: token}",
        ))
      },
      vec![(
        "credential_injector_by_route",
        vec![get("/on/z/x/3", ""), get("/z/x/3", "")],
      )],
    ),
  ]
}

fn fault_rate_limit_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const TYPE: &str = "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault";
  const DELAY: &str = "delay: {fixed_delay: 1.2s, percentage: {numerator: 100}}";
  const ALL: &str = "percentage: {numerator: 100}";
  let fixed = format!("response_rate_limit: {{fixed_limit: {{limit_kbps: 1}}, {ALL}}}");
  let from_header = format!("response_rate_limit: {{header_limit: {{}}, {ALL}}}");
  let routes: Vec<(&str, String)> = vec![
    ("limited", format!("{DELAY}, {fixed}")),
    ("header", format!("{DELAY}, {from_header}")),
    (
      "fast",
      format!("response_rate_limit: {{fixed_limit: {{limit_kbps: 1000}}, {ALL}}}"),
    ),
    (
      "never",
      "response_rate_limit: {fixed_limit: {limit_kbps: 1}, percentage: {numerator: 0}}".to_string(),
    ),
    ("most", format!("{fixed}, max_active_faults: 0")),
    (
      "aborted",
      format!("{fixed}, abort: {{http_status: 503, {ALL}}}"),
    ),
    (
      "runtime",
      format!("{fixed}, response_rate_limit_percent_runtime: fault.rl"),
    ),
  ];
  let mut config = "route_config:\n  virtual_hosts:\n  - name: all\n    domains: [\"*\"]\n    \
                    routes:\n"
    .to_string();
  for (name, settings) in &routes {
    config += &format!(
      "    - match: {{prefix: \"/{name}/\"}}\n      route: {{cluster: backend, prefix_rewrite: \
       \"/\"}}\n      typed_per_filter_config:\n        fault_rl: {{\"@type\": {TYPE}, \
       {settings}}}\n"
    );
  }
  // A response of the router's own.
  config += &format!(
    "    - match: {{prefix: \"/direct/\"}}\n      direct_response: {{status: 200, body: \
     {{inline_string: \"{}\"}}}}\n      typed_per_filter_config:\n        fault_rl: {{\"@type\": \
     {TYPE}, {DELAY}, {fixed}}}\n",
    "abcdefghij".repeat(106)
  );
  config += "    - match: {prefix: \"/\"}\n      route: {cluster: backend}\n";
  let filters = format!("- name: fault_rl\n  typed_config:\n    \"@type\": {TYPE}\n");
  let get = |path: &str, extra: &str| req(path, &format!("Host: example.com\r\n{extra}"));
  // A delayed request has a body: the request timeout, shorter than the delay, runs for a
  // request without one until the delay is over.
  let post = |path: &str, extra: &str| {
    Step::new(
      format!("POST {path} HTTP/1.1\r\nHost: example.com\r\n{extra}content-length: 2\r\n\r\nhi")
        .as_bytes(),
    )
  };
  let h2 = |r: H2Request| Step::h2(vec![r]);
  let h2_post = |path: &str| {
    let mut r = H2Request::get(path);
    r.method = "POST".to_string();
    r.body = b"hi".to_vec();
    h2(r)
  };
  let rate = "x-envoy-fault-throughput-response";
  let cases: Vec<Case> = vec![
    // The first kilobyte goes at once and the rest a fill interval later.
    (
      "fault_response_rate_limit",
      vec![post("/limited/z/x/1060", "")],
    ),
    (
      "fault_response_rate_limit_over_http2",
      vec![h2_post("/limited/z/x/1060")],
    ),
    (
      "fault_response_rate_limit_chunked",
      vec![post("/limited/z/chunked/1060", "")],
    ),
    // The trailers wait for the data.
    (
      "fault_response_rate_limit_with_trailers",
      vec![h2_post("/limited/z/trailers/1060")],
    ),
    (
      "fault_response_rate_limit_of_the_request",
      vec![post("/header/z/x/1060", &format!("{rate}: 1\r\n"))],
    ),
    (
      "fault_response_rate_limit_the_request_does_not_ask_for",
      vec![
        post("/header/z/x/1060", ""),
        post("/header/z/x/1060", &format!("{rate}: 0\r\n")),
        post(
          "/header/z/x/1060",
          &format!("{rate}: 1\r\n{rate}-percentage: 0\r\n"),
        ),
      ],
    ),
    // Under the limit, and with no body to limit.
    (
      "fault_response_rate_limit_not_reached",
      vec![
        get("/fast/z/x/20000", ""),
        get("/fast/z/x/0", ""),
        head("/fast/z/x/100"),
        h2(H2Request::get("/fast/z/trailers/100")),
      ],
    ),
    (
      "fault_response_rate_limit_off",
      vec![
        get("/never/z/x/1060", ""),
        get("/most/z/x/1060", ""),
        get("/runtime/z/x/1060", ""),
      ],
    ),
    // The filter's own reply and the router's are limited too.
    (
      "fault_response_rate_limit_of_local_replies",
      vec![get("/aborted/z/x/1060", ""), post("/direct/x", "")],
    ),
  ];
  vec![(
    Additions {
      filters: filters.leak(),
      routes: config.leak(),
      runtime: "{fault.rl: 0}",
      ..Additions::default()
    },
    cases,
  )]
}

/// The attributes an external processor is sent: what each expression is of the stream, with the
/// first message of the request and with the first of the response.
fn ext_proc_attribute_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const REQUEST: &[&str] = &[
    "request.path",
    "request.method",
    "request.host",
    "request.headers['x-n']",
    "request.headers",
    "request.size",
    "request.total_size > 0",
    "request.time > timestamp(0)",
    "request.protocol",
    "request.path",
    "size(request.path)",
    "1.5",
    "2u",
    "-3",
    "null",
    "true",
    "1 / 0",
    "b'bytes'",
    "[1, 2]",
    "duration('90s')",
    "timestamp('2024-03-05T06:07:08.009Z')",
    "xds.route_name",
    "xds.cluster_name",
    "response.code",
    "response.headers['content-length']",
    "metadata.filter_metadata['recorder']['tag']",
    "metadata",
    "connection.mtls",
    "source.address != ''",
  ];
  const RESPONSE: &[&str] = &[
    "response.code",
    "response.code_details",
    "response.flags",
    "response.headers['x-up']",
    "response.headers['content-length']",
    "response.trailers['grpc-status']",
    "has(response.trailers)",
    "request.path",
    "request.headers['x-n']",
    "upstream.request_attempt_count",
    "xds.cluster_name",
  ];
  let list = |expressions: &[&str]| {
    let quoted: Vec<String> = expressions.iter().map(|e| format!("{e:?}")).collect();
    format!("[{}]", quoted.join(", "))
  };
  let filter = |mode: &str| {
    format!(
      "- name: ep_attributes\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor\n    \
       grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}\n    message_timeout: 0.3s\n    \
       processing_mode: {mode}\n    request_attributes: {}\n    response_attributes: {}\n",
      list(REQUEST),
      list(RESPONSE)
    )
  };
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let post = |path: &str, headers: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\n{headers}content-length: 5\r\n\r\nhello"
      )
      .as_bytes(),
    )
  };
  let cases = |name: &str| -> Vec<Case> {
    let name = |what: &str| -> &'static str { format!("ext_proc_attributes_{name}_{what}").leak() };
    vec![
      (
        name("of_a_request"),
        vec![with(
          "/z/s200/20?x=1",
          "x-n: 5\r\nx-metadata: logged\r\nx-z: x-up: a|x-up: b\r\n",
        )],
      ),
      (
        name("of_a_request_with_a_body"),
        vec![post("/z/s503/20", "")],
      ),
      (
        name("of_a_response_with_trailers"),
        vec![with(
          "/z/trailers/20",
          "content-type: application/grpc\r\nte: trailers\r\n",
        )],
      ),
      (
        name("without_a_route"),
        vec![req("/", "Host: noroute.example.com\r\n")],
      ),
      (
        name("over_http2"),
        vec![Step::h2(vec![
          H2Request::get("/z/s200/20").header("x-n", "7")
        ])],
      ),
    ]
  };
  vec![
    (
      Additions {
        filters: filter("{}").leak(),
        ..Additions::default()
      },
      cases("with_headers"),
    ),
    // Without the headers, the first message of a direction is of its body or its trailers.
    (
      Additions {
        filters: filter(
          "{request_header_mode: SKIP, response_header_mode: SKIP, request_body_mode: BUFFERED, \
           response_body_mode: BUFFERED, request_trailer_mode: SEND, response_trailer_mode: SEND}",
        )
        .leak(),
        ..Additions::default()
      },
      cases("with_bodies"),
    ),
    (
      Additions {
        filters: filter(
          "{request_body_mode: STREAMED, response_body_mode: STREAMED, response_trailer_mode: \
           SEND}",
        )
        .leak(),
        ..Additions::default()
      },
      cases("with_streamed_bodies"),
    ),
  ]
}

/// An external processor in observability mode, which is sent all that its processing mode asks
/// for, is not waited for, and whose answers do nothing. The messages race the requests to the
/// backend, so the backend's log is sorted.
fn ext_proc_observability_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  let filter = |rest: &str| {
    format!(
      "- name: ep_observe\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor\n    \
       grpc_service: {{envoy_grpc: {{cluster_name: h2}}}}\n    observability_mode: true\n    \
       stat_prefix: observe\n{rest}"
    )
  };
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let post = |path: &str, headers: &str, body: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\n{headers}content-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let chunked = |path: &str| {
    Step::new(
      format!(
        "POST {path} HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: \
         chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nx-t: 1\r\n\r\n"
      )
      .as_bytes(),
    )
  };
  let everything = Additions {
    filters: filter(
      "    processing_mode: {request_body_mode: STREAMED, response_body_mode: STREAMED, \
       request_trailer_mode: SEND, response_trailer_mode: SEND}\n",
    )
    .leak(),
    ..Additions::default()
  };
  let everything_cases: Vec<Case> = vec![
    (
      "ext_proc_observability_a_request",
      vec![with("/z/s200/20", "x-n: 5\r\n")],
    ),
    (
      "ext_proc_observability_bodies",
      vec![
        post("/z/s200/20", "", "hello"),
        chunked("/z/chunked/40"),
        with(
          "/z/trailers/30",
          "content-type: application/grpc\r\nte: trailers\r\n",
        ),
      ],
    ),
    // What the processor answers changes nothing, an immediate response or a failure included.
    (
      "ext_proc_observability_answers_are_ignored",
      vec![
        with("/z/s200/20?mutate", "x-in: 1\r\n"),
        with("/z/s200/20?immediate", ""),
        with("/z/s200/20?body-new", ""),
      ],
    ),
    (
      "ext_proc_observability_a_local_reply",
      vec![req("/", "Host: noroute.example.com\r\n")],
    ),
    (
      "ext_proc_observability_over_http2",
      vec![Step::h2(vec![H2Request {
        method: "POST".to_string(),
        body: b"hello".to_vec(),
        trailers: vec![("x-t".to_string(), "1".to_string())],
        ..H2Request::get("/z/trailers/20").header("x-n", "7")
      }])],
    ),
  ];
  // The modes that are not streamed send no body, and the stream is closed once its timeout
  // passes after the request.
  let skipping = Additions {
    filters: filter(
      "    deferred_close_timeout: 0.1s\n    processing_mode: {request_header_mode: SKIP, \
       request_body_mode: BUFFERED, response_body_mode: BUFFERED_PARTIAL}\n",
    )
    .leak(),
    ..Additions::default()
  };
  let skipping_cases: Vec<Case> = vec![
    (
      "ext_proc_observability_skips_buffered_bodies",
      vec![post("/z/s200/20", "", "hello")],
    ),
    (
      "ext_proc_observability_closes_the_stream_after_its_timeout",
      vec![with("/z/s200/20", "").wait(Duration::from_millis(400))],
    ),
  ];
  // A stream that cannot open fails the request as it does without observability.
  let missing = Additions {
    filters: "- name: ep_observe\n  typed_config:\n    \"@type\": \
              type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor\n    \
              grpc_service: {envoy_grpc: {cluster_name: missing}}\n    observability_mode: true\n",
    ..Additions::default()
  };
  let missing_cases: Vec<Case> = vec![(
    "ext_proc_observability_without_its_cluster",
    vec![with("/z/s200/20", "")],
  )];
  vec![
    (everything, everything_cases),
    (skipping, skipping_cases),
    (missing, missing_cases),
  ]
}

/// The commands of a format that Envoy Gateway's access logs use: `%METADATA()%` of the route
/// and of its virtual host, and those that `formatters` add.
fn formatter_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const ROUTES: &str = r#"route_config:
  virtual_hosts:
  - name: other
    domains: ["noroute.example.com"]
    metadata: {filter_metadata: {ns: {k: only a virtual host}}}
    routes:
    - match: {prefix: "/only"}
      route: {cluster: backend}
  - name: with-metadata
    domains: ["*"]
    metadata:
      filter_metadata:
        envoy-gateway: {resources: [{kind: Gateway, name: gw, namespace: default, sectionName: http}]}
        other: {n: 1.5, b: true, s: "a text"}
    routes:
    - match: {prefix: "/z"}
      name: with-metadata
      metadata:
        filter_metadata:
          envoy-gateway: {resources: [{kind: HTTPRoute, name: route-1, namespace: default}]}
          ns: {k: of the route}
      route: {cluster: backend}
    - match: {prefix: "/plain"}
      name: plain
      route: {cluster: backend}
    - match: {prefix: "/direct"}
      metadata: {filter_metadata: {ns: {k: direct}}}
      direct_response: {status: 200, body: {inline_string: "direct"}}
    - match: {prefix: "/redirect"}
      metadata: {filter_metadata: {ns: {k: redirect}}}
      redirect: {path_redirect: "/elsewhere"}"#;
  const FORMATTER: &str = "type.googleapis.com/envoy.extensions.formatter";
  let file = |format: &str| {
    format!(
      "- name: more\n  typed_config:\n    \"@type\": \
       type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
       ACCESS_LOG.more.log\n    log_format: {format}\n"
    )
  };
  let text = |line: &str, formatters: &str| {
    let line = format!("{line}\n");
    file(&format!(
      "{{{formatters}text_format_source: {{inline_string: {line:?}}}}}"
    ))
  };
  let without_query = format!(
    "formatters: [{{name: envoy.formatter.req_without_query, typed_config: {{\"@type\": \
     {FORMATTER}.req_without_query.v3.ReqWithoutQuery}}}}], "
  );
  let metadata = format!(
    "formatters: [{{name: envoy.formatter.metadata, typed_config: {{\"@type\": \
     {FORMATTER}.metadata.v3.Metadata}}}}], "
  );
  let cel = |config: &str| {
    format!(
      "formatters: [{{name: envoy.formatter.cel, typed_config: {{\"@type\": \
       {FORMATTER}.cel.v3.Cel{config}}}}}], "
    )
  };
  let loggers = [
    text(
      "M [%METADATA(ROUTE:envoy-gateway)%] [%METADATA(ROUTE:envoy-gateway:resources)%] \
       [%METADATA(ROUTE:envoy-gateway:resources):10%] [%METADATA(ROUTE:ns:k)%] \
       [%METADATA(ROUTE:ns:k):4%] [%METADATA(ROUTE:nope)%] [%METADATA(ROUTE:ns:nope)%]",
      "",
    ),
    text(
      "V [%METADATA(VIRTUAL_HOST:envoy-gateway:resources)%] [%METADATA(VIRTUAL_HOST:other:n)%] \
       [%METADATA(VIRTUAL_HOST:other)%] [%METADATA(VIRTUAL_HOST:ns:k)%] \
       [%METADATA(VIRTUAL_HOST:nope)%]",
      "",
    ),
    text(
      "D [%METADATA(DYNAMIC:recorder:tag)%] [%METADATA(DYNAMIC:recorder)%] \
       [%DYNAMIC_METADATA(recorder:tag)%] [%METADATA(ROUTE:ns:k)%]",
      &metadata,
    ),
    text(
      "X [%CEL(xds.route_metadata)%] \
       [%CEL(xds.route_metadata.filter_metadata['envoy-gateway'].resources[0].name)%] \
       [%CEL(xds.virtual_host_metadata)%] \
       [%CEL(xds.virtual_host_metadata.filter_metadata.other.n)%] \
       [%CEL(has(xds.route_metadata))%] [%CEL(has(xds.virtual_host_metadata))%] \
       [%CEL(xds.route_metadata.filter_metadata.ns.k)%]",
      "",
    ),
    file(
      "{json_format: {r: \"%METADATA(ROUTE:envoy-gateway:resources)%\", k: \
       \"%METADATA(ROUTE:ns:k):4%\", v: \"%METADATA(VIRTUAL_HOST:other)%\", n: \
       \"%METADATA(VIRTUAL_HOST:other:n)%\", d: \"%METADATA(DYNAMIC:recorder:tag)%\", c: \
       \"%TYPED_CEL(xds.route_metadata)%\", vc: \"%TYPED_CEL(xds.virtual_host_metadata)%\", m: \
       \"a %METADATA(ROUTE:ns:k)% b\"}}",
    ),
    text(
      "Q [%REQ_WITHOUT_QUERY(:PATH)%] [%REQ_WITHOUT_QUERY(X-ENVOY-ORIGINAL-PATH?:PATH)%] \
       [%REQ_WITHOUT_QUERY(:PATH):3%] [%REQ_WITHOUT_QUERY(x-nope)%] [%REQ_WITHOUT_QUERY(x-q)%] \
       [%REQ_WITHOUT_QUERY(x-nope?x-q)%] [%REQ_WITHOUT_QUERY(X-Multi)%]",
      &without_query,
    ),
    file(&format!(
      "{{{without_query}json_format: {{p: \"%REQ_WITHOUT_QUERY(:PATH)%\", s: \
       \"%REQ_WITHOUT_QUERY(:PATH):2%\", n: \"%REQ_WITHOUT_QUERY(x-nope)%\", m: \"a \
       %REQ_WITHOUT_QUERY(:PATH)% b\"}}}}"
    )),
    text(
      "C [%CEL(string(response.code) + '!')%] [%CEL(request.path)%]",
      &cel(", cel_config: {enable_string_conversion: true, enable_string_concat: true}"),
    ),
    text(
      "E [%CEL(response.code)%] [%TYPED_CEL(request.path):3%]",
      &cel(""),
    ),
    text(
      "S [%REQUESTED_SERVER_NAME%] [%REQUESTED_SERVER_NAME(SNI_FIRST)%] \
       [%REQUESTED_SERVER_NAME(HOST_FIRST)%] [%REQUESTED_SERVER_NAME(HOST_FIRST:HOST)%] \
       [%REQUESTED_SERVER_NAME(SNI_FIRST:ORIG)%] \
       [%REQUESTED_SERVER_NAME(HOST_FIRST:ORIG_OR_HOST)%]",
      "",
    ),
  ]
  .concat();
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  vec![(
    Additions {
      routes: ROUTES,
      access_logs: loggers.leak(),
      ..Additions::default()
    },
    vec![
      (
        "formatters_of_a_route_with_metadata",
        vec![with(
          "/z/s200/20?x=1&y=2",
          "x-metadata: logged\r\nx-q: ?q\r\nx-multi: /a?b\r\nx-multi: /c\r\n",
        )],
      ),
      (
        "formatters_of_a_route_without_metadata",
        vec![
          with("/plain?x", ""),
          with("/plain", "x-envoy-original-host: orig.example.com\r\n"),
        ],
      ),
      (
        "formatters_of_a_direct_response",
        vec![with("/direct#fragment", "")],
      ),
      ("formatters_of_a_redirect", vec![with("/redirect?", "")]),
      (
        "formatters_of_a_virtual_host_without_a_route",
        vec![req("/?q", "Host: noroute.example.com\r\n")],
      ),
      (
        "formatters_over_http2",
        vec![Step::h2(vec![
          H2Request::get("/z/s503/20?x=1").header("x-q", "?q")
        ])],
      ),
    ],
  )]
}

/// The `%CEL()%` and `%TYPED_CEL()%` commands of a format: what each kind of value is as text
/// and as a typed value.
fn cel_format_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const EXPRESSIONS: &[&str] = &[
    "1",
    "-1",
    "1u",
    "18446744073709551615u",
    "9223372036854775807",
    "1.5",
    "1.0",
    "0.1 + 0.2",
    "1e21",
    "1.0 / 3.0",
    "1e-7",
    "0.0001",
    "0.00001",
    "100000.0",
    "999999.5",
    "1234567.0",
    "-0.0",
    "123.456",
    "true",
    "false",
    "null",
    "'text'",
    "''",
    "'a longer text'",
    "b'bytes'",
    "b'a longer value of bytes'",
    "'\\u00e9t\\u00e9'",
    "duration('1.5s')",
    "duration('0s')",
    "duration('3661.5s')",
    "duration('1h')",
    "duration('90s')",
    "duration('-90s')",
    "duration('100h')",
    "duration('1ms')",
    "duration('1500us')",
    "duration('1001ns')",
    "duration('1ns')",
    "duration('1.000000001s')",
    "timestamp('2024-03-05T06:07:08.009Z')",
    "timestamp('2024-03-05T06:07:08Z')",
    "timestamp('2024-03-05T06:07:08.123456789Z')",
    "timestamp('2024-03-05T06:07:08.123456Z')",
    "timestamp(0)",
    "timestamp('0001-01-01T00:00:00Z')",
    "timestamp('9999-12-31T23:59:59Z')",
    "[1, 2]",
    "[]",
    "[1, 'a', true, null, 1.5, b'x', 2u]",
    "{'a': 1}",
    "{}",
    "{1: 'a', 2u: 'b'}",
    "{true: 1}",
    "{'a': [1, {'b': null}], 'c': {}}",
    "{'b': 1, 'a': 2, 'c': 3}",
    "[duration('1s'), timestamp(0)]",
    "[type(1)]",
    "type(1)",
    "int",
    "1 / 0",
    "nope",
    "[1][5]",
    "request.headers['nope']",
    "request.path",
    "request.url_path",
    "request.method",
    "request.host",
    "request.scheme",
    "request.query",
    "request.referer",
    "request.useragent",
    "request.protocol",
    "request.size",
    "request.total_size > 0",
    "request.headers['x-multi']",
    "request.headers['x-empty']",
    "request.headers['x-utf']",
    "request",
    "request.time > timestamp(0)",
    "request.duration >= duration('0s')",
    "response",
    "response.code",
    "response.code_details",
    "response.flags",
    "response.grpc_status",
    "response.size",
    "response.headers['x-up']",
    "response.headers['content-length']",
    "response.trailers",
    "response.trailers['grpc-status']",
    "connection.mtls",
    "connection.requested_server_name",
    "connection.id > 0u",
    "source.address != ''",
    "source.port > 0",
    "upstream.transport_failure_reason",
    "upstream.request_attempt_count",
    "xds.route_name",
    "xds.cluster_name",
    "xds.virtual_host_name",
    "metadata",
    "metadata.filter_metadata",
    "metadata.filter_metadata['recorder']",
    "metadata.filter_metadata['recorder']['tag']",
    "metadata.filter_metadata['nope']",
    "filter_state",
    "filter_state['recorder.fs']",
    "size(request.path) % 4",
    "request.path.startsWith('/z') ? 'yes' : 'no'",
  ];
  let mut loggers = String::new();
  for (i, expression) in EXPRESSIONS.iter().enumerate() {
    let file = "  typed_config:\n    \"@type\": \
                type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    \
                path: ACCESS_LOG.more.log\n    log_format: ";
    let text =
      format!("T{i} [%CEL({expression})%] [%CEL({expression}):5%] [%TYPED_CEL({expression})%]\n");
    loggers +=
      &format!("- name: text\n{file}{{text_format_source: {{inline_string: {text:?}}}}}\n");
    let command = |command: &str, after: &str| format!("%{command}({expression}){after}%");
    loggers += &format!(
      "- name: json\n{file}{{json_format: {{i: J{i}, v: {:?}, s: {:?}, c: {:?}, t: {:?}, m: \
       {:?}}}}}\n",
      command("TYPED_CEL", ""),
      command("CEL", ""),
      command("TYPED_CEL", ":5"),
      command("CEL", ":5"),
      format!("a {} b", command("TYPED_CEL", "")),
    );
  }
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  vec![(
    Additions {
      access_logs: loggers.leak(),
      ..Additions::default()
    },
    vec![
      (
        "cel_format_of_a_response_of_the_upstream",
        vec![with(
          "/z/s503/20?a=b",
          "user-agent: curl\r\nreferer: https://from/\r\nx-multi: a\r\nx-multi: \
           b\r\nx-empty:\r\nx-utf: \u{e9}\r\nx-z: x-up: a|x-up: b\r\n",
        )],
      ),
      (
        "cel_format_of_a_request_without_a_route",
        vec![req("/", "Host: noroute.example.com\r\n")],
      ),
      (
        "cel_format_of_a_response_with_trailers",
        vec![with(
          "/z/trailers/20",
          "content-type: application/grpc\r\nte: trailers\r\n",
        )],
      ),
      (
        "cel_format_of_an_http2_request",
        vec![Step::h2(vec![
          H2Request::get("/z/s200/20").header("x-multi", "a")
        ])],
      ),
      (
        "cel_format_with_metadata_and_filter_state",
        vec![with(
          "/z/s200/20",
          "x-metadata: logged\r\nx-filter-state: v\r\n",
        )],
      ),
    ],
  )]
}

/// The recorder's matcher in the custom response filter's tree, which reads the response's
/// headers.
fn module_matcher_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  use custom_response::{all, filter, local, matcher};
  let module = |config: &str, on_error: &str| {
    format!(
      "{{single_predicate: {{input: {{name: m, typed_config: {{\"@type\": \
       type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.\
       HttpDynamicModuleMatchInput}}}}, custom_match: {{name: m, typed_config: {{\"@type\": \
       type.googleapis.com/envoy.extensions.matching.input_matchers.dynamic_modules.v3.\
       DynamicModuleMatcher, dynamic_module_config: {{name: RECORDER_MODULE}}, matcher_config: \
       {{\"@type\": type.googleapis.com/google.protobuf.StringValue, value: \"{config}\"}}, \
       on_error: {on_error}}}}}}}}}"
    )
  };
  let tree = matcher(&[
    (
      module("response:x-up=teapot", "NO_MATCH"),
      local("body: {inline_string: \"module teapot\\n\"}"),
    ),
    (
      all(&[
        module("request:x-m=1", "NO_MATCH"),
        module("size:response_trailers:0", "NO_MATCH"),
        module("keys:response:x-up", "NO_MATCH"),
      ]),
      local("body: {inline_string: \"module request\\n\"}"),
    ),
    (
      module("error-if:x-e", "MATCH"),
      local("body: {inline_string: \"module error\\n\"}"),
    ),
  ]);
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let z =
    |path: &str, request: &str, headers: &str| with(path, &format!("{request}x-z: {headers}\r\n"));
  vec![(
    Additions {
      filters: filter(&tree).leak(),
      ..Additions::default()
    },
    vec![(
      "module_matcher_of_custom_responses",
      vec![
        z("/z/s200/20", "", "x-up: teapot"),
        z("/z/s200/20", "x-m: 1\r\n", "x-up: other"),
        with("/z/s200/20", "x-m: 1\r\n"),
        with("/z/s200/20", "x-e: 1\r\n"),
        with("/z/s200/20", ""),
        with("/nowhere", "x-e: 1\r\n"),
      ],
    )],
  )]
}

/// The recorder's formatter: `envoy.formatter.dynamic_modules`, in an access log's text and JSON
/// formats and in the local reply's body format.
fn module_formatter_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const FORMATTERS: &str = "\n      formatters:\n      - name: envoy.formatter.dynamic_modules\n        \
                            typed_config:\n          \"@type\": \
                            type.googleapis.com/envoy.extensions.formatter.dynamic_modules.v3.\
                            DynamicModuleFormatter\n          dynamic_module_config: {name: \
                            RECORDER_MODULE}\n          formatter_name: rec\n          \
                            formatter_config: {\"@type\": \
                            type.googleapis.com/google.protobuf.StringValue, value: cfg}";
  let text = [
    "%RECORDER%",
    "%RECORDER(header:x-multi)%",
    "%RECORDER(headers)%",
    "%RECORDER(metadata:recorder:tag)%",
    "%RECORDER(metadata:recorder:n)%",
    "%RECORDER(metadata:nope:tag)%",
    "%RECORDER(local)%",
    "%RECORDER(type)%",
    "%RECORDER(none)%",
    "[%RECORDER(empty)%]",
    "%RECORDER(digits):4%",
    "%RECORDER(digits)%",
    "%RECORDER(what)%",
    "%HOSTNAME%",
    "%PROTOCOL%",
    "%RECORDER(attributes)%",
  ]
  .join(" | ");
  let access_logs = format!(
    "- name: text\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
     ACCESS_LOG.more.log\n    log_format:\n      text_format_source: {{inline_string: \
     \"{text}\\n\"}}{FORMATTERS}\n- name: json\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
     ACCESS_LOG.more.log\n    log_format:\n      json_format: {{none: \"%RECORDER(none)%\", \
     empty: \"%RECORDER(empty)%\", digits: \"%RECORDER(digits):3%\", host: \"%HOSTNAME%\", tag: \
     \"%RECORDER(metadata:recorder:tag)%\"}}{FORMATTERS}\n"
  );
  let hcm = format!(
    "local_reply_config:\n  body_format:\n    text_format_source: {{inline_string: \
     \"%LOCAL_REPLY_BODY%|%RECORDER(local)%|%RECORDER(type)%|%RECORDER(header:x-multi)%\\n\"}}{}",
    FORMATTERS.replace("\n      ", "\n    ")
  );
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  vec![(
    Additions {
      access_logs: access_logs.leak(),
      hcm: hcm.leak(),
      ..Additions::default()
    },
    vec![
      (
        "module_formatter_of_a_response_of_the_upstream",
        vec![with(
          "/z/s200/20",
          "x-multi: a\r\nx-multi: b\r\nx-Multi: c\r\nx-metadata: logged\r\n",
        )],
      ),
      (
        "module_formatter_of_a_request_with_trailers",
        vec![Step::new(
          b"POST /z/s200/5 HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: \
            chunked\r\n\r\n5\r\nhello\r\n0\r\nx-trailer: t\r\nx-other: o\r\n\r\n",
        )],
      ),
      (
        "module_formatter_of_a_local_reply",
        vec![req("/", "Host: noroute.example.com\r\nx-multi: a\r\n")],
      ),
    ],
  )]
}

/// Access loggers that write `expressions` and their negations where each is true, as
/// `access_log` entries. `config` is the filters' `cel_config`, if they have one.
fn cel_loggers(expressions: &[&str], config: &str) -> String {
  let mut loggers = String::new();
  for expression in expressions {
    for (mark, expression) in [
      ("", expression.to_string()),
      ("NOT ", format!("!({expression})")),
    ] {
      // The line is the expression, in which no `%` may start a command of the format.
      let line = format!("{mark}{}\n", expression.replace('%', "%%"));
      loggers += &format!(
        "- name: cel\n  filter:\n    extension_filter:\n      name: cel\n      typed_config:\n        \
         \"@type\": \
         type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter\n        \
         expression: {expression:?}\n{config}  typed_config:\n    \"@type\": \
         type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
         ACCESS_LOG.more.log\n    log_format: {{text_format_source: {{inline_string: {line:?}}}}}\n"
      );
    }
  }
  loggers
}

/// What a `cel_config` turns on: conversions to strings and the concatenation of strings.
/// `envoy.filters.http.rate_limit_quota`, whose buckets the backend's RLQS assigns by the words in
/// their IDs.
fn rate_limit_quota_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const SETTINGS: &str = "type.googleapis.com/envoy.extensions.filters.http.rate_limit_quota.v3.\
                          RateLimitQuotaBucketSettings";
  const HEADER: &str = "type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput";
  // A bucket of requests whose `x-rlq` is `when`, by their `x-user`, with more settings.
  let bucket = |when: &str, settings: &[&str]| {
    let mut item = format!(
        "        - predicate: {{single_predicate: {{input: {{name: h, typed_config: {{\"@type\": \
         {HEADER}, header_name: x-rlq}}}}, value_match: {{exact: {when}}}}}}}\n          \
         on_match:\n            action:\n              name: {when}\n              \
         typed_config:\n                \"@type\": {SETTINGS}\n                bucket_id_builder: \
         {{bucket_id_builder: {{kind: {{string_value: {when}}}, user: {{custom_value: {{name: u, \
         typed_config: {{\"@type\": {HEADER}, header_name: x-user}}}}}}}}}}\n                \
         reporting_interval: 1s\n"
      );
    for line in settings {
      item.push_str(&format!("                {line}\n"));
    }
    item
  };
  let filters = format!(
    "- name: rlq\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.filters.http.rate_limit_quota.v3.\
     RateLimitQuotaFilterConfig\n    rlqs_server: {{envoy_grpc: {{cluster_name: h2}}}}\n    \
     domain: compat\n    bucket_matchers:\n      matcher_list:\n        matchers:\n{}{}{}",
    bucket(
      "limited",
      &[
        "expired_assignment_behavior: {expired_assignment_behavior_timeout: 1s, \
         fallback_rate_limit: {blanket_rule: DENY_ALL}}"
      ],
    ),
    bucket(
      "deny-first",
      &[
        "no_assignment_behavior: {fallback_rate_limit: {blanket_rule: DENY_ALL}}",
        "deny_response_settings: {http_status: {code: 403}, http_body: {value: ZGVuaWVkCg==}, \
         response_headers_to_add: [{header: {key: X-Quota, value: 100%}}]}",
      ],
    ),
    bucket(
      "grpc",
      &[
        "no_assignment_behavior: {fallback_rate_limit: {blanket_rule: DENY_ALL}}",
        "deny_response_settings: {grpc_status: {code: 8, message: out of quota}}",
      ],
    ),
  );
  const LOG: &str =
    "- name: rlq\n  typed_config:\n    \"@type\": \
     type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n    path: \
     ACCESS_LOG.more.log\n    log_format: {text_format_source: {inline_string: \"%RESPONSE_CODE% \
     %RESPONSE_FLAGS% %RESPONSE_CODE_DETAILS% \
     %DYNAMIC_METADATA(envoy.extensions.http_filters.rate_limit_quota.bucket)%\\n\"}}\n";
  let get = |rlq: &str, user: &str| {
    let user = match user {
      "" => String::new(),
      u => format!("x-user: {u}\r\n"),
    };
    req(
      "/z/s200/3",
      &format!("Host: example.com\r\nx-rlq: {rlq}\r\n{user}"),
    )
  };
  // The assignment of a new bucket comes once the backend saw its report.
  let assigned = |step: Step| step.wait(Duration::from_millis(300));
  vec![(
    Additions {
      filters: filters.leak(),
      access_logs: LOG,
      ..Additions::default()
    },
    vec![
      (
        "rate_limit_quota_assignments",
        vec![
          assigned(get("limited", "deny-a")),
          get("limited", "deny-a"),
          assigned(get("limited", "allow-a")),
          get("limited", "allow-a"),
          assigned(get("limited", "tb-a")),
          get("limited", "tb-a"),
          get("limited", "tb-a"),
          get("limited", "tb-a"),
          // A bucket whose ID has an input that reads nothing lets the request go.
          get("limited", ""),
          get("off", "deny-a"),
        ],
      ),
      (
        "rate_limit_quota_denies_buckets_without_an_assignment",
        vec![
          assigned(get("deny-first", "allow-b")),
          get("deny-first", "allow-b"),
          assigned(get("deny-first", "silent-b")),
          get("deny-first", "silent-b"),
          Step::new(
            b"POST /z/s200/3 HTTP/1.1\r\nHost: example.com\r\nx-rlq: grpc\r\nx-user: silent-g\r\n\
              content-type: application/grpc\r\nte: trailers\r\ncontent-length: 5\r\n\r\n\0\0\0\0\0",
          ),
        ],
      ),
      (
        "rate_limit_quota_abandoned_buckets_start_over",
        vec![
          assigned(get("limited", "abandon-c")),
          assigned(get("limited", "abandon-c")),
          get("limited", "abandon-c"),
        ],
      ),
      (
        "rate_limit_quota_expired_assignments_fall_back",
        // The waits outlast the connections' idle timeout: the steps after them go on new ones.
        vec![
          assigned(get("limited", "short-d")),
          get("limited", "short-d").wait(Duration::from_millis(1300)),
          get("limited", "short-d")
            .alone()
            .wait(Duration::from_millis(1300)),
          get("limited", "short-d").alone(),
        ],
      ),
    ],
  )]
}

fn cel_string_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const EXPRESSIONS: &[&str] = &[
    "string(1) == '1'",
    "string(-1) == '-1'",
    "string(1u) == '1'",
    "string(18446744073709551615u) == '18446744073709551615'",
    "string(true) == 'true'",
    "string(false) == 'false'",
    "string('a') == 'a'",
    "string(b'ab') == 'ab'",
    "string(b'\\xff') == 'x'",
    "string(1.5) == '1.5'",
    "string(1.0) == '1'",
    "string(1.0) == '1.0'",
    "string(-0.0) == '-0'",
    "string(1e21) == '1e+21'",
    "string(1e20) == '100000000000000000000'",
    "string(1e-7) == '1e-07'",
    "string(0.1 + 0.2) == '0.30000000000000004'",
    "string(1.0 / 3.0) == '0.3333333333333333'",
    "string(1e308 * 10.0) == 'inf'",
    "string(-1e308 * 10.0) == '-inf'",
    "string(0.0 / 0.0) == 'nan'",
    "string(0.0 / 0.0) == '-nan'",
    "string(0.0 / 0.0) == '-nan(ind)'",
    "string(-(0.0 / 0.0)) == 'nan'",
    "string(double('nan')) == 'nan'",
    "string(double('-nan')) == '-nan(ind)'",
    "string(double('-nan')) == '-nan'",
    "string(double('nan(1)')) == 'nan'",
    "string(double('inf') - double('inf')) == '-nan(ind)'",
    "string(100000.0) == '100000'",
    "string(123456.7) == '123456.7'",
    "string(1000000.0) == '1e+06'",
    "string(1234567.8) == '1.2345678e+06'",
    "string(0.0001) == '0.0001'",
    "string(0.00001) == '1e-05'",
    "string(0.00012345) == '0.00012345'",
    "string(1e300) == '1e+300'",
    "string(5e-324) == '5e-324'",
    "string(1.7976931348623157e308) == '1.7976931348623157e+308'",
    "string(9007199254740993.0) == '9.007199254740992e+15'",
    "string(double(9223372036854775807)) == '9.223372036854776e+18'",
    "string(123456789012345680.0) == '1.2345678901234568e+17'",
    "string(null) == 'null'",
    "string(duration('90s')) == '90s'",
    "string(duration('1h1m1.5s')) == '3661.5s'",
    "string(duration('-1.000000001s')) == '-1.000000001s'",
    "string(duration('0')) == '0s'",
    "string(timestamp(0)) == '1970-01-01T00:00:00Z'",
    "string(timestamp('2024-02-29T23:30:00.5+01:00')) == '2024-02-29T22:30:00.5Z'",
    "string(timestamp('2024-02-29T23:30:00.123456789Z')) == '2024-02-29T23:30:00.123456789Z'",
    "string(request.time) == 'x'",
    "string([1]) == '[1]'",
    "string({}) == '{}'",
    "string(request.path) == request.path",
    "string(response.code) == '200'",
    "string(request.headers) == 'x'",
    "string(type(1)) == 'int'",
    "string(nope) == 'x'",
    "string(1 / 0) == 'x'",
    "'a' + 'b' == 'ab'",
    "'' + '' == ''",
    "b'a' + b'b' == b'ab'",
    "'a' + string(1) + 'b' == 'a1b'",
    "request.method + ' ' + request.path == 'GET /z/s200/20'",
    "'a' + 1 == 'a1'",
    "'a' + b'b' == 'ab'",
    "1 + 2 == 3",
    "[1] + [2] == [1, 2]",
    "size('a' + 'bc') == 3",
    "('a' + 'b').startsWith('a')",
    "duration('1s') + duration('1s') == duration('2s')",
    "int(string(42)) == 42",
    "double(string(1.5)) == 1.5",
    "bytes(string(b'ab')) == b'ab'",
  ];
  let config = "      cel_config: {enable_string_conversion: true, enable_string_concat: true}\n";
  let config = config.replace("      cel_config", "        cel_config");
  vec![(
    Additions {
      access_logs: cel_loggers(EXPRESSIONS, &config).leak(),
      ..Additions::default()
    },
    vec![(
      "cel_strings_that_a_cel_config_turns_on",
      vec![req("/z/s200/20", "Host: example.com\r\n")],
    )],
  )]
}

/// The strings extension, which `enable_string_functions` turns on.
fn cel_string_function_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  const EXPRESSIONS: &[&str] = &[
    "'a,b,,c'.split(',') == ['a', 'b', '', 'c']",
    "'a,b,c'.split(',', 2) == ['a', 'b,c']",
    "'a,b,c'.split(',', 0) == []",
    "'a,'.split(',') == ['a', '']",
    "''.split(',') == ['']",
    "'a©b'.split('') == ['a', '©', 'b']",
    "'abc'.split('', 2) == ['a', 'bc']",
    "''.split('') == ['']",
    "request.path.split('/') == ['', 'z', 's200', '20']",
    "'TacoCÆt'.lowerAscii() == 'tacocÆt'",
    "'TacoCÆt'.upperAscii() == 'TACOCÆT'",
    "'aXbXc'.replace('X', '-') == 'a-b-c'",
    "'aXbXc'.replace('X', '-', 1) == 'a-bXc'",
    "'aXbXc'.replace('X', '-', 0) == 'aXbXc'",
    "'abc'.replace('', '-') == '-a-b-c-'",
    "'abc'.replace('', '-', 2) == '-a-bc'",
    "''.replace('', '-') == '-'",
    "'tacocat'.charAt(3) == 'o'",
    "'ta©o'.charAt(2) == '©'",
    "'tacocat'.charAt(7) == ''",
    "'tacocat'.charAt(8) == ''",
    "'tacocat'.charAt(-1) == ''",
    "'tacocat'.indexOf('c') == 2",
    "'tacocat'.indexOf('c', 3) == 4",
    "'tacocat'.indexOf('c', -9) == 2",
    "'tacocat'.indexOf('x') == -1",
    "'tacocat'.indexOf('') == 0",
    "'tacocat'.indexOf('', 7) == 7",
    "'tacocat'.indexOf('c', 8) == 2",
    "'ta©o©'.indexOf('©', 3) == 4",
    "'tacocat'.lastIndexOf('c') == 4",
    "'tacocat'.lastIndexOf('c', 3) == 2",
    "'tacocat'.lastIndexOf('') == 7",
    "'tacocat'.lastIndexOf('c', -1) == 2",
    "'tacocat'.lastIndexOf('c', 8) == 2",
    "'tacocat'.lastIndexOf('cat', 6) == 4",
    "'tacocat'.substring(4) == 'cat'",
    "'tacocat'.substring(7) == ''",
    "'tacocat'.substring(8) == ''",
    "'tacocat'.substring(-1) == ''",
    "'tacocat'.substring(0, 4) == 'taco'",
    "'tacocat'.substring(4, 4) == ''",
    "'ta©o©αT'.substring(2, 6) == '©o©α'",
    "'tacocat'.substring(7, 7) == ''",
    "'tacocat'.substring(4, 7) == 'cat'",
    "'tacocat'.substring(0, 7) == 'tacocat'",
    "'tacocat'.substring(3, 2) == ''",
    "' \\t a b \\u3000'.trim() == 'a b'",
    "'  '.trim() == ''",
    "strings.quote('a\"b\\\\c\\nd') == '\"a\\\\\"b\\\\\\\\c\\\\nd\"'",
    "['a', 'b'].join() == 'ab'",
    "['a', 'b'].join('-') == 'a-b'",
    "[].join('-') == ''",
    "['a', 1].join('-') == ''",
    "'ta©o'.reverse() == 'o©at'",
    "'%s, %d%%'.format(['a', 1]) == 'a, 1%'",
    "'%s'.format([[1, 'a', 2.5, true, null]]) == '[1, a, 2.5, true, null]'",
    "'%s'.format([{'b': 1, 'a': [2]}]) == '{a: [2], b: 1}'",
    "'%s %s'.format([1.0, 1234567.0]) == '1 1.23457e+06'",
    "'%s %s %s'.format([0.0001, 0.00001, -0.0]) == '0.0001 1e-05 -0'",
    "'%s'.format([double('nan')]) == 'NaN'",
    "'%s %s'.format([duration('1.5s'), timestamp('2024-01-02T03:04:05.5Z')]) == '1.500s \
     2024-01-02T03:04:05.5Z'",
    "'%s %s'.format([type(1), type(duration('1s'))]) == 'int google.protobuf.Duration'",
    "'%s %s %s'.format([type([]), type({}), type(type(1))]) == 'list map type'",
    "'%s %s'.format([b'ab', null]) == 'ab null'",
    "'%d %d'.format([-3, 4u]) == '-3 4'",
    "'%d'.format([1.5]) == '1.500000'",
    "'%f %.2f %.0f'.format([1.5, 2.675, 2.5]) == '1.500000 2.67 2'",
    "'%.3f %f'.format([-0.0, 1e21]) == '-0.000 1000000000000000000000.000000'",
    "'%e %.2e'.format([1234.5, 0.0]) == '1.234500e+03 0.00e+00'",
    "'%e'.format([1e-300]) == '1.000000e-300'",
    "'%f %e'.format(['NaN', '-Infinity']) == 'NaN -Infinity'",
    "'%f'.format(['nan']) == ''",
    "'%f'.format([1]) == '1.000000'",
    "'%b %b %b'.format([5, -5, true]) == '101 -101 1'",
    "'%x %X %x'.format([255, -255, 'hi']) == 'ff -FF 6869'",
    "'%x'.format([b'\\xff']) == 'ff'",
    "'%o %o'.format([8, -8]) == '10 -10'",
    "'%s'.format([]) == ''",
    "'%'.format([1]) == ''",
    "'%q'.format([1]) == ''",
    "'%.f'.format([1.0]) == ''",
    "'%.1001f'.format([1.0]) == ''",
    "'%.3'.format([1.0]) == ''",
    "'%.3s'.format(['abcd']) == 'abcd'",
    "'%d'.format(['a']) == ''",
    "'%s'.format([request]) == ''",
    "'%s'.format([request.headers]).size() > 0",
    "'%s'.format([request.headers]).startsWith('{:authority: example.com')",
    "'%s'.format([request.time]).endsWith('Z')",
    "request.headers['x-q'].trim().upperAscii() == 'A B'",
    "request.path.substring(1, 2) == 'z'",
    "request.path.lastIndexOf('/') == 8",
    "'a'.split(1) == []",
    "1.split(',') == []",
  ];
  let config = "        cel_config: {enable_string_functions: true}\n";
  vec![(
    Additions {
      access_logs: cel_loggers(EXPRESSIONS, config).leak(),
      ..Additions::default()
    },
    vec![(
      "cel_string_functions_that_a_cel_config_turns_on",
      vec![req("/z/s200/20", "Host: example.com\r\nx-q:  a b \r\n")],
    )],
  )]
}

/// The tree of a CEL expression, as a control plane sends what its parser made of the text.
mod cel_tree {
  pub fn ident(name: &str) -> String {
    format!("{{ident_expr: {{name: {name}}}}}")
  }

  /// `operand.field`.
  pub fn select(operand: &str, field: &str) -> String {
    format!("{{select_expr: {{operand: {operand}, field: {field}}}}}")
  }

  /// `function(args)`, or an operator such as `_==_` of them.
  pub fn call(function: &str, args: &[String]) -> String {
    format!(
      "{{call_expr: {{function: \"{function}\", args: [{}]}}}}",
      args.join(", ")
    )
  }

  /// `target.function(args)`.
  pub fn method(target: &str, function: &str, args: &[String]) -> String {
    format!(
      "{{call_expr: {{target: {target}, function: {function}, args: [{}]}}}}",
      args.join(", ")
    )
  }

  pub fn int(v: i64) -> String {
    format!("{{const_expr: {{int64_value: {v}}}}}")
  }

  pub fn string(v: &str) -> String {
    format!("{{const_expr: {{string_value: \"{v}\"}}}}")
  }

  /// `a[b]`.
  pub fn index(a: &str, b: &str) -> String {
    call("_[_]", &[a.to_string(), b.to_string()])
  }

  pub fn equal(a: &str, b: &str) -> String {
    call("_==_", &[a.to_string(), b.to_string()])
  }

  pub fn and(a: &str, b: &str) -> String {
    call("_&&_", &[a.to_string(), b.to_string()])
  }

  /// `request.headers[name] == value`.
  pub fn request_header_is(name: &str, value: &str) -> String {
    equal(
      &index(&select(&ident("request"), "headers"), &string(name)),
      &string(value),
    )
  }

  /// `response.code >= from && response.code <= to`, as Envoy Gateway writes a range of
  /// statuses.
  pub fn status_in(from: i64, to: i64) -> String {
    let code = select(&ident("response"), "code");
    and(
      &call("_>=_", &[code.clone(), int(from)]),
      &call("_<=_", &[code, int(to)]),
    )
  }

  /// A predicate of a match tree: the expression is true of the stream's attributes.
  pub fn predicate(expression: &str) -> String {
    format!(
      "{{single_predicate: {{input: {{name: attributes, typed_config: {{\"@type\": \
       type.googleapis.com/xds.type.matcher.v3.HttpAttributesCelMatchInput}}}}, custom_match: \
       {{name: cel, typed_config: {{\"@type\": \
       type.googleapis.com/xds.type.matcher.v3.CelMatcher, expr_match: {{cel_expr_parsed: {{expr: \
       {expression}}}}}}}}}}}}}"
    )
  }
}

/// CEL where a tree's matcher and an RBAC policy's condition take it: over the response in the
/// custom response filter's tree, and over the request in the RBAC filter's.
fn cel_matcher_cases() -> Vec<(Additions<'static>, Vec<Case>)> {
  use cel_tree::{
    and,
    call,
    equal,
    ident,
    index,
    int,
    method,
    predicate,
    request_header_is,
    select,
    status_in,
    string,
  };
  use custom_response::{local, matcher};
  let with = |path: &str, headers: &str| req(path, &format!("Host: example.com\r\n{headers}"));
  let z =
    |path: &str, request: &str, headers: &str| with(path, &format!("{request}x-z: {headers}\r\n"));
  let body = |text: &str| local(&format!("body: {{inline_string: \"{text}\\n\"}}"));
  let response_header_is = |name: &str, value: &str| {
    equal(
      &index(&select(&ident("response"), "headers"), &string(name)),
      &string(value),
    )
  };
  let ranges = Additions {
    filters: custom_response::filter(&matcher(&[
      (predicate(&status_in(500, 599)), body("server error")),
      (
        predicate(&and(
          &status_in(400, 499),
          &request_header_is("x-custom", "yes"),
        )),
        body("client error"),
      ),
      (
        predicate(&response_header_is("x-up", "teapot")),
        body("teapot"),
      ),
      // What is no bool is not true.
      (
        predicate(&select(&ident("request"), "path")),
        body("no bool"),
      ),
      (
        predicate(&equal(
          &select(&ident("response"), "code_details"),
          &string("via_upstream"),
        )),
        body("from the upstream"),
      ),
    ]))
    .leak(),
    routes:
      "route_config:\n  validate_clusters: false\n  virtual_hosts:\n  - name: strict\n    domains: \
       [\"strict.example.com\"]\n    routes:\n    - match: {path: /only}\n      route: {cluster: \
       backend}\n  - name: all\n    domains: [\"*\"]\n    routes:\n    - match: {prefix: \
       /direct/503}\n      direct_response: {status: 503, body: {inline_string: direct body}}\n    \
       - match: {prefix: /direct/teapot}\n      direct_response: {status: 418, body: \
       {inline_string: direct teapot}}\n      response_headers_to_add: [{header: {key: x-up, \
       value: teapot}}]\n    - match: {prefix: /nowhere}\n      route: {cluster: missing}\n    - \
       match: {prefix: /dead}\n      route: {cluster: dead}\n    - match: {prefix: /}\n      \
       route: {cluster: backend}\n",
    ..Additions::default()
  };
  let range_cases: Vec<Case> = vec![
    (
      "cel_matcher_of_ranges_of_statuses",
      vec![
        with("/z/s503/20", ""),
        with("/z/s500/20", ""),
        with("/z/s599/20", ""),
        with("/z/s404/20", "x-custom: yes\r\n"),
        with("/z/s404/20", ""),
        with("/z/s499/20", "x-custom: yes\r\nx-custom: yes\r\n"),
        with("/z/s302/20", ""),
        with("/z/s200/20", ""),
      ],
    ),
    (
      "cel_matcher_of_a_response_header",
      vec![
        z("/z/s201/20", "", "x-up: teapot"),
        z("/z/s201/20", "", "x-up: kettle"),
        z("/z/s201/20", "", "x-up: teapot|x-up: teapot"),
      ],
    ),
    (
      "cel_matcher_of_local_replies",
      vec![
        with("/nowhere", ""),
        with("/dead", ""),
        with("/direct/503", ""),
        with("/direct/teapot", ""),
        req("/other", "Host: strict.example.com\r\nx-custom: yes\r\n"),
        req("/other", "Host: strict.example.com\r\n"),
      ],
    ),
    (
      "cel_matcher_over_http2",
      vec![
        Step::h2(vec![H2Request::get("/z/s503/20")]),
        Step::h2(vec![H2Request::get("/z/s404/20").header("x-custom", "yes")]),
        Step::h2(vec![H2Request::get("/z/s200/20")]),
      ],
    ),
  ];
  // An expression that reads the request's headers is not true without them, and the tree
  // goes on to the next.
  let request_first = Additions {
    filters: custom_response::filter(&matcher(&[
      (
        predicate(&request_header_is("x-custom", "yes")),
        body("by the request"),
      ),
      (predicate(&status_in(400, 400)), body("custom 400")),
    ]))
    .leak(),
    ..Additions::default()
  };
  let request_first_cases: Vec<Case> = vec![
    (
      "cel_matcher_without_request_headers",
      vec![Step::new(
        b"GET / HTTP/1.1\r\nHost: example.com\r\nbad header\r\n\r\n",
      )],
    ),
    (
      "cel_matcher_of_a_status_after_a_request_header",
      vec![
        with("/z/s400/20", ""),
        with("/z/s400/20", "x-custom: yes\r\n"),
        with("/z/s200/20", "x-custom: yes\r\n"),
      ],
    ),
  ];

  // The RBAC filter: conditions of policies, and expressions in its tree.
  const RBAC: &str = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC";
  let policy = |name: &str, condition: &str, rest: &str| {
    format!(
      "        \"{name}\": {{permissions: [{{any: true}}], principals: [{{any: true}}], \
       condition: {condition}{rest}}}\n"
    )
  };
  let starts_with = |value: &str, prefix: &str| method(value, "startsWith", &[string(prefix)]);
  let conditions = [
    policy(
      "a-admin",
      &and(
        &request_header_is("x-user", "alice"),
        &starts_with(&select(&ident("request"), "url_path"), "/z/s200"),
      ),
      "",
    ),
    policy(
      "b-metadata",
      &equal(
        &index(
          &index(
            &select(&ident("metadata"), "filter_metadata"),
            &string("recorder"),
          ),
          &string("tag"),
        ),
        &string("gold"),
      ),
      "",
    ),
    policy(
      "c-state",
      &call("@in", &[string("recorder.fs"), ident("filter_state")]),
      "",
    ),
    policy(
      "d-response",
      &and(
        &request_header_is("x-user", "dora"),
        &equal(&select(&ident("response"), "code"), &int(200)),
      ),
      "",
    ),
    policy("e-no-bool", &select(&ident("request"), "path"), ""),
    policy(
      "f-source",
      &and(
        &request_header_is("x-user", "frank"),
        &starts_with(&select(&ident("source"), "address"), "127.0.0.1:"),
      ),
      "",
    ),
    policy(
      "g-method",
      &and(
        &equal(&select(&ident("request"), "method"), &string("POST")),
        &equal(&select(&ident("request"), "size"), &int(5)),
      ),
      "",
    ),
  ]
  .concat();
  // An engine whose conditions all have a `cel_config` takes each as its own says.
  let converted = policy(
    "converted",
    &equal(
      &call(
        "_+_",
        &[
          call("string", &[int(1)]),
          index(&select(&ident("request"), "headers"), &string("x-n")),
        ],
      ),
      &string("12"),
    ),
    ", cel_config: {enable_string_conversion: true, enable_string_concat: true}",
  );
  let conditioned = Additions {
    filters: format!(
      "- name: rbac_cel\n  typed_config:\n    \"@type\": {RBAC}\n    rules:\n      action: \
       ALLOW\n      policies:\n{conditions}    shadow_rules:\n      action: ALLOW\n      \
       policies:\n{converted}"
    )
    .leak(),
    ..Additions::default()
  };
  let post = |headers: &str, body: &str| {
    Step::new(
      format!(
        "POST /z/s200/5 HTTP/1.1\r\nHost: example.com\r\n{headers}content-length: {}\r\n\r\n{body}",
        body.len()
      )
      .as_bytes(),
    )
  };
  let condition_cases: Vec<Case> = vec![
    (
      "rbac_condition_of_request_headers_and_the_path",
      vec![
        with("/z/s200/20", "x-user: alice\r\n"),
        with("/z/s200/20?q=1", "x-user: alice\r\n"),
        with("/z/s201/20", "x-user: alice\r\n"),
        with("/z/s200/20", "x-user: bob\r\n"),
        with("/z/s200/20", ""),
      ],
    ),
    (
      "rbac_condition_of_metadata_and_filter_state",
      vec![
        with("/z/s200/20", "x-metadata: gold\r\n"),
        with("/z/s200/20", "x-metadata: silver\r\n"),
        with("/z/s200/20", "x-filter-state: v\r\n"),
      ],
    ),
    (
      "rbac_condition_that_is_not_true",
      vec![
        with("/z/s200/20", "x-user: dora\r\n"),
        with("/z/s200/20", "x-user: frank\r\n"),
        with("/z/s200/20", "x-user: erin\r\n"),
      ],
    ),
    (
      "rbac_condition_of_the_method_and_the_size",
      vec![
        post("", "hello"),
        post("", "hell"),
        post("x-n: 2\r\n", "hello"),
      ],
    ),
    (
      "rbac_condition_with_a_cel_config",
      vec![
        with("/z/s200/20", "x-user: alice\r\nx-n: 2\r\n"),
        with("/z/s200/20", "x-user: alice\r\nx-n: 3\r\n"),
      ],
    ),
    (
      "rbac_condition_over_http2",
      vec![
        Step::h2(vec![H2Request::get("/z/s200/20").header("x-user", "alice")]),
        Step::h2(vec![H2Request::get("/z/s200/20").header("x-user", "bob")]),
      ],
    ),
  ];
  let action = |name: &str, action: &str| {
    format!(
      "{{action: {{name: a, typed_config: {{\"@type\": \
       type.googleapis.com/envoy.config.rbac.v3.Action, name: \"{name}\", action: {action}}}}}}}"
    )
  };
  let tree = Additions {
    filters: format!(
      "- name: rbac_cel\n  typed_config:\n    \"@type\": {RBAC}\n    matcher:\n      \
       matcher_list:\n        matchers:\n        - predicate: {}\n          on_match: {}\n        - \
       predicate: {}\n          on_match: {}\n        - predicate: {}\n          on_match: {}\n      \
       on_no_match: {}\n",
      predicate(&and(
        &request_header_is("x-user", "alice"),
        &equal(&select(&ident("request"), "method"), &string("GET"))
      )),
      action("alice", "ALLOW"),
      // An expression that reads the response cannot tell before there is one, which leaves
      // the tree without an action.
      predicate(&and(
        &request_header_is("x-user", "bob"),
        &equal(&select(&ident("response"), "code"), &int(200))
      )),
      action("bob", "ALLOW"),
      predicate(&request_header_is("x-user", "carol")),
      action("carol", "DENY"),
      action("others", "ALLOW"),
    )
    .leak(),
    ..Additions::default()
  };
  let tree_cases: Vec<Case> = vec![(
    "rbac_matcher_of_expressions",
    vec![
      with("/z/s200/20", "x-user: alice\r\n"),
      post("x-user: alice\r\n", "hello"),
      with("/z/s200/20", "x-user: bob\r\n"),
      with("/z/s200/20", "x-user: carol\r\n"),
      with("/z/s200/20", "x-user: dave\r\n"),
      with("/z/s200/20", ""),
    ],
  )];
  vec![
    (ranges, range_cases),
    (request_first, request_first_cases),
    (conditioned, condition_cases),
    (tree, tree_cases),
  ]
}
