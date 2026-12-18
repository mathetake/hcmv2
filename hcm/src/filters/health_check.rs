//! Envoy's health check filter (`envoy.filters.http.health_check`): the requests its headers match
//! are health checks, which it answers itself unless it passes them on, caching the answer for a
//! while.

use crate::filter::{
  DataStatus,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  TrailersStatus,
};
use crate::filters::FactoryContext;
use crate::metrics::Counter;
use crate::response_flags::ResponseFlag;
use crate::router::matcher::HeaderMatcher;
use envoy_types::pb::envoy::extensions::filters::http::health_check::v3::HealthCheck;
use prost::Message;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck";

/// `HealthCheckFilterStats`.
struct Stats {
  request_total: Counter,
  failed: Counter,
  ok: Counter,
  cached_response: Counter,
  failed_cluster_not_found: Counter,
  failed_cluster_empty: Counter,
  failed_cluster_unhealthy: Counter,
  degraded: Counter,
}

impl Stats {
  fn new(ctx: &FactoryContext) -> Self {
    let c = |name: &str| ctx.counter(&format!("health_check.{name}"));
    Self {
      request_total: c("request_total"),
      failed: c("failed"),
      ok: c("ok"),
      cached_response: c("cached_response"),
      failed_cluster_not_found: c("failed_cluster_not_found"),
      failed_cluster_empty: c("failed_cluster_empty"),
      failed_cluster_unhealthy: c("failed_cluster_unhealthy"),
      degraded: c("degraded"),
    }
  }
}

/// `HealthCheckCacheManager`: the last response to a health check, used until the period of
/// `cache_time` it came in ends. The periods start with the first health check.
struct Cache {
  period_ns: u64,
  /// When the first health check came in, or `UNSET`.
  start_ns: AtomicU64,
  /// The period the response came in, or `UNSET`.
  period: AtomicU64,
  /// The response: the status, and above it the degraded flag.
  response: AtomicU64,
}

/// No start or period yet.
const UNSET: u64 = u64::MAX;

impl Cache {
  fn new(period_ns: u64) -> Self {
    Self {
      period_ns,
      start_ns: AtomicU64::new(UNSET),
      period: AtomicU64::new(UNSET),
      response: AtomicU64::new(0),
    }
  }

  fn current_period(&self, now_ns: u64) -> u64 {
    let start =
      match self
        .start_ns
        .compare_exchange(UNSET, now_ns, Ordering::AcqRel, Ordering::Acquire)
      {
        Ok(_) => now_ns,
        Err(start) => start,
      };
    now_ns.saturating_sub(start) / self.period_ns
  }

  /// `useCachedResponse`.
  fn fresh(&self, now_ns: u64) -> bool {
    let period = self.current_period(now_ns);
    self.period.load(Ordering::Acquire) == period
  }

  /// `getCachedResponse`.
  fn response(&self) -> (u32, bool) {
    let r = self.response.load(Ordering::Acquire);
    (r as u32, r >> 32 != 0)
  }

  /// `setCachedResponse`.
  fn set(&self, now_ns: u64, status: u32, degraded: bool) {
    let period = self.current_period(now_ns);
    self.response.store(
      u64::from(status) | u64::from(degraded) << 32,
      Ordering::Release,
    );
    self.period.store(period, Ordering::Release);
  }
}

struct Config {
  pass_through: bool,
  cache: Option<Cache>,
  headers: Vec<HeaderMatcher>,
  /// `cluster_min_healthy_percentages`, in the order Envoy's `std::map` keeps them.
  clusters: BTreeMap<String, u64>,
  /// The local node's cluster.
  local_cluster: String,
  stats: Stats,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = HealthCheck::decode(config).map_err(|e| e.to_string())?;
  let pass_through = c
    .pass_through_mode
    .ok_or("pass_through_mode: value is required")?
    .value;
  let cache_time_ms = c.cache_time.as_ref().map_or(0, |d| {
    d.seconds
      .saturating_mul(1000)
      .saturating_add(i64::from(d.nanos) / 1_000_000)
  });
  let headers = c
    .headers
    .iter()
    .map(HeaderMatcher::new)
    .collect::<Result<_, _>>()
    .map_err(|e| format!("headers: {e}"))?;
  if !pass_through && cache_time_ms != 0 {
    return Err("cache_time_ms must not be set when pass_through_mode is disabled".to_string());
  }
  let mut clusters = BTreeMap::new();
  for (name, percent) in &c.cluster_min_healthy_percentages {
    if percent.value < 0.0 || percent.value > 100.0 {
      return Err(format!(
        "cluster_min_healthy_percentages['{name}']: value must be inside range [0, 100]"
      ));
    }
    if pass_through {
      continue;
    }
    if percent.value.is_nan() {
      return Err(format!(
        "cluster_min_healthy_percentages contains a NaN value for cluster: {name}"
      ));
    }
    clusters.insert(name.clone(), percent.value as u64);
  }
  let cache = (cache_time_ms > 0).then(|| Cache::new(cache_time_ms as u64 * 1_000_000));
  Ok(Box::new(Factory(Arc::new(Config {
    pass_through,
    cache,
    headers,
    clusters,
    local_cluster: ctx.local_cluster.to_string(),
    stats: Stats::new(ctx),
  }))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      health_check_request: false,
      handling: false,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The request headers matched.
  health_check_request: bool,
  /// The filter answers the health check itself.
  handling: bool,
}

fn now_ns(cb: &dyn FilterCallbacks) -> u64 {
  cb.stream_info().map_or(0, |i| i.now_ns)
}

/// The cluster's total, healthy and degraded hosts over its priorities, as its `membership_*`
/// gauges count them, if it exists.
fn membership(cluster: &str) -> Option<(u64, u64, u64)> {
  let mut sum = crate::downstream::cluster_host_count(cluster, 0).map(count)?;
  let mut priority = 1;
  while let Some((total, healthy, degraded)) =
    crate::downstream::cluster_host_count(cluster, priority).map(count)
  {
    sum = (sum.0 + total, sum.1 + healthy, sum.2 + degraded);
    priority += 1;
  }
  Some(sum)
}

fn count((total, healthy, degraded): (usize, usize, usize)) -> (u64, u64, u64) {
  (total as u64, healthy as u64, degraded as u64)
}

impl Filter {
  /// `onComplete`.
  fn complete(&self, cb: &mut dyn FilterCallbacks) {
    let config = &self.config;
    let stats = &config.stats;
    let mut status = 200;
    let mut details = "health_check_ok";
    let mut degraded = false;
    stats.request_total.inc();
    if crate::downstream::health_check_failed() {
      cb.set_response_flag(ResponseFlag::FailedLocalHealthCheck);
      stats.failed.inc();
      cb.send_local_reply(LocalReply {
        status: 503,
        details: "health_check_failed".to_string(),
        ..LocalReply::default()
      });
      return;
    }
    if let Some(cache) = &config.cache {
      (status, degraded) = cache.response();
      details = "health_check_cached";
      stats.cached_response.inc();
    } else {
      for (cluster, &min_healthy) in &config.clusters {
        details = "health_check_ok_cluster_healthy";
        let Some((total, healthy, degraded_hosts)) = membership(cluster) else {
          status = 503;
          details = "health_check_failed_no_cluster_found";
          stats.failed_cluster_not_found.inc();
          break;
        };
        if total == 0 {
          if min_healthy == 0 {
            continue;
          }
          status = 503;
          details = "health_check_failed_cluster_empty";
          stats.failed_cluster_empty.inc();
          break;
        }
        if 100 * (healthy + degraded_hosts) < total * min_healthy {
          status = 503;
          details = "health_check_failed_cluster_unhealthy";
          stats.failed_cluster_unhealthy.inc();
          break;
        }
      }
    }
    if (200 .. 300).contains(&status) {
      stats.ok.inc();
    } else {
      cb.set_response_flag(ResponseFlag::FailedLocalHealthCheck);
      stats.failed.inc();
    }
    let mut headers = Vec::new();
    if degraded {
      stats.degraded.inc();
      headers.push((b"x-envoy-degraded".to_vec(), Vec::new()));
    }
    cb.send_local_reply(LocalReply {
      status,
      headers,
      details: details.to_string(),
      ..LocalReply::default()
    });
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    let matched = cb
      .headers(HeaderKind::RequestHeaders)
      .is_some_and(|h| self.config.headers.iter().all(|m| m.matches(h)));
    if matched {
      self.health_check_request = true;
      cb.set_health_check();
      // Not passing health checks through, the filter always answers them. It also does when
      // the server fails its health checks, and when the cache has a response.
      let config = &self.config;
      if !config.pass_through
        || crate::downstream::health_check_failed()
        || config.cache.as_ref().is_some_and(|c| c.fresh(now_ns(cb)))
      {
        self.handling = true;
      }
    }
    if end_stream && self.handling {
      self.complete(cb);
    }
    if self.handling {
      HeadersStatus::StopIteration
    } else {
      HeadersStatus::Continue
    }
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if end_stream && self.handling {
      self.complete(cb);
    }
    if self.handling {
      DataStatus::StopIterationNoBuffer
    } else {
      DataStatus::Continue
    }
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if self.handling {
      self.complete(cb);
      TrailersStatus::StopIteration
    } else {
      TrailersStatus::Continue
    }
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    // What the response of any request says while the server fails its health checks.
    let failed = crate::downstream::health_check_failed();
    if !self.health_check_request && !failed {
      return HeadersStatus::Continue;
    }
    let now = now_ns(cb);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    if self.health_check_request {
      if let Some(cache) = &self.config.cache {
        let status = std::str::from_utf8(h.get(b":status").unwrap_or_default())
          .ok()
          .and_then(|s| s.parse().ok())
          .unwrap_or(0);
        cache.set(now, status, h.contains(b"x-envoy-degraded"));
      }
      h.set_in_place(
        b"x-envoy-upstream-healthchecked-cluster",
        self.config.local_cluster.as_bytes(),
      );
    }
    if failed {
      h.set_in_place(b"x-envoy-immediate-health-check-fail", b"true");
    }
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;
  use crate::filters::testing::FakeCallbacks;
  use crate::headers::HeaderMap;
  use crate::metrics::Update;
  use crate::with;
  use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
  use envoy_types::pb::envoy::config::route::v3::HeaderMatcher as HeaderMatcherProto;
  use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::{RegexMatcher, StringMatcher};
  use envoy_types::pb::envoy::r#type::v3::Percent;
  use envoy_types::pb::google::protobuf::{BoolValue, Duration as ProtoDuration};

  const CTX: FactoryContext = FactoryContext {
    stat_prefix: "ingress",
    filter_name: "hc",
    local_cluster: "front",
  };

  fn path_is(path: &str) -> HeaderMatcherProto {
    with(|m: &mut HeaderMatcherProto| {
      m.name = ":path".to_string();
      m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(with(
        |s: &mut StringMatcher| s.match_pattern = Some(MatchPattern::Exact(path.to_string())),
      )));
    })
  }

  fn config(pass_through: bool, f: impl FnOnce(&mut HealthCheck)) -> Vec<u8> {
    with(|c: &mut HealthCheck| {
      c.pass_through_mode = Some(with(|b: &mut BoolValue| b.value = pass_through));
      c.headers = vec![path_is("/healthz")];
      f(c);
    })
    .encode_to_vec()
  }

  fn cache_ms(ms: i32) -> Option<ProtoDuration> {
    Some(with(|d: &mut ProtoDuration| d.nanos = ms * 1_000_000))
  }

  fn percents<'a>(pairs: &'a [(&'a str, f64)]) -> impl FnOnce(&mut HealthCheck) + 'a {
    move |c| {
      for (name, value) in pairs {
        let p = with(|p: &mut Percent| p.value = *value);
        c.cluster_min_healthy_percentages
          .insert(name.to_string(), p);
      }
    }
  }

  fn error(config: Vec<u8>) -> String {
    let mut env = FakeConfigEnv::default();
    match scoped(&mut env, || new_factory(&CTX, &config)) {
      Err(e) => e,
      Ok(_) => panic!("accepted"),
    }
  }

  /// The filters of a factory, with the counters they charged, by name, and their connection.
  struct Harness {
    factory: Box<dyn HttpFilterFactory>,
    env: FakeConfigEnv,
    conn: FakeConnection,
  }

  impl Harness {
    fn new(config: Vec<u8>) -> Self {
      let mut env = FakeConfigEnv::default();
      let factory = scoped(&mut env, || new_factory(&CTX, &config)).unwrap();
      Self {
        factory,
        env,
        conn: FakeConnection::default(),
      }
    }

    fn run<R>(&mut self, f: impl FnOnce(&mut Box<dyn HttpFilter>) -> R) -> R {
      let mut filter = self.factory.create();
      crate::downstream::scoped(&mut self.conn, || f(&mut filter))
    }

    fn counted(&mut self) -> Vec<String> {
      let counted = std::mem::take(&mut self.conn.metrics);
      counted
        .iter()
        .map(|(id, u)| {
          assert_eq!(*u, Update::Increment(1));
          let name = &self.env.defined[id - 10].1;
          name
            .strip_prefix("http.ingress.health_check.")
            .unwrap()
            .to_string()
        })
        .collect()
    }
  }

  fn get(path: &str) -> FakeCallbacks {
    FakeCallbacks::with_request(&[(":path", path), (":method", "GET")])
  }

  fn respond(f: &mut Box<dyn HttpFilter>, cb: &mut FakeCallbacks, status: &str, degraded: bool) {
    let mut h = HeaderMap::new();
    h.add(b":status", status.as_bytes());
    if degraded {
      h.add(b"x-envoy-degraded", b"");
    }
    h.add(b"x-envoy-upstream-healthchecked-cluster", b"spoofed");
    cb.response_headers = Some(h);
    assert_eq!(f.on_response_headers(cb, true), HeadersStatus::Continue);
  }

  fn checked_cluster(cb: &FakeCallbacks) -> Option<&[u8]> {
    cb.response_headers
      .as_ref()
      .unwrap()
      .get(b"x-envoy-upstream-healthchecked-cluster")
  }

  #[test]
  fn a_matched_request_is_answered() {
    let mut h = Harness::new(config(false, |_| {}));
    let mut cb = get("/healthz");
    h.run(|f| {
      assert_eq!(
        f.on_request_headers(&mut cb, true),
        HeadersStatus::StopIteration
      );
    });
    assert!(cb.health_check);
    assert_eq!(cb.replies.len(), 1);
    let r = &cb.replies[0];
    assert_eq!((r.status, r.details.as_str()), (200, "health_check_ok"));
    assert!(r.headers.is_empty() && r.body.is_empty());
    assert!(cb.flags.is_empty());
    assert_eq!(h.counted(), ["request_total", "ok"]);
    h.run(|f| {
      f.on_request_headers(&mut cb, true);
      respond(f, &mut cb, "200", false);
    });
    assert_eq!(checked_cluster(&cb), Some(&b"front"[..]));
  }

  #[test]
  fn other_requests_pass_untouched() {
    let mut h = Harness::new(config(false, |_| {}));
    let mut cb = get("/healthz?x");
    h.run(|f| {
      assert_eq!(
        f.on_request_headers(&mut cb, false),
        HeadersStatus::Continue
      );
      assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
      assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
      respond(f, &mut cb, "200", false);
    });
    assert!(!cb.health_check);
    assert!(cb.replies.is_empty());
    assert_eq!(checked_cluster(&cb), Some(&b"spoofed"[..]));
    assert!(h.counted().is_empty());
  }

  #[test]
  fn no_headers_match_every_request() {
    let mut h = Harness::new(config(false, |c| c.headers.clear()));
    let mut cb = get("/anything");
    h.run(|f| f.on_request_headers(&mut cb, true));
    assert_eq!(cb.replies.len(), 1);
    let mut cb = FakeCallbacks::default();
    h.run(|f| f.on_request_headers(&mut cb, true));
    assert!(cb.replies.is_empty(), "no request headers");
  }

  #[test]
  fn the_answer_waits_for_the_request_to_end() {
    for trailers in [false, true] {
      let mut h = Harness::new(config(false, |_| {}));
      let mut cb = get("/healthz");
      h.run(|f| {
        assert_eq!(
          f.on_request_headers(&mut cb, false),
          HeadersStatus::StopIteration
        );
        assert_eq!(
          f.on_request_body(&mut cb, false),
          DataStatus::StopIterationNoBuffer
        );
        assert!(cb.replies.is_empty());
        if trailers {
          assert_eq!(
            f.on_request_trailers(&mut cb),
            TrailersStatus::StopIteration
          );
        } else {
          assert_eq!(
            f.on_request_body(&mut cb, true),
            DataStatus::StopIterationNoBuffer
          );
        }
      });
      assert_eq!(cb.replies.len(), 1, "trailers: {trailers}");
    }
  }

  #[test]
  fn pass_through_marks_the_health_check_and_the_response() {
    let mut h = Harness::new(config(true, |_| {}));
    let mut cb = get("/healthz");
    h.run(|f| {
      assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
      respond(f, &mut cb, "503", false);
    });
    assert!(cb.health_check);
    assert!(cb.replies.is_empty());
    assert_eq!(checked_cluster(&cb), Some(&b"front"[..]));
    assert!(h.counted().is_empty());
  }

  #[test]
  fn a_server_that_fails_its_health_checks_answers_them_with_503() {
    let immediate = |cb: &FakeCallbacks| {
      let h = cb.response_headers.as_ref().unwrap();
      h.get(b"x-envoy-immediate-health-check-fail")
        .map(<[u8]>::to_vec)
    };
    // Whether health checks pass through, a cache has a response, or clusters are healthy.
    for config in [
      config(false, |_| {}),
      config(true, |_| {}),
      config(true, |c| c.cache_time = cache_ms(100)),
      config(false, |c| {
        c.cluster_min_healthy_percentages
          .insert("missing".to_string(), Default::default());
      }),
    ] {
      let mut h = Harness::new(config);
      h.conn.health_check_failed = true;
      let mut cb = get("/healthz");
      h.run(|f| {
        assert_eq!(
          f.on_request_headers(&mut cb, false),
          HeadersStatus::StopIteration
        );
        assert!(cb.replies.is_empty(), "the request has not ended");
        assert_eq!(
          f.on_request_body(&mut cb, true),
          DataStatus::StopIterationNoBuffer
        );
        respond(f, &mut cb, "503", false);
      });
      let [r] = &cb.replies[..] else {
        panic!("{:?}", cb.replies.len());
      };
      assert_eq!((r.status, r.details.as_str()), (503, "health_check_failed"));
      assert!(r.headers.is_empty() && r.body.is_empty());
      assert_eq!(cb.flags, [ResponseFlag::FailedLocalHealthCheck]);
      assert_eq!(h.counted(), ["request_total", "failed"]);
      // Its response names the cluster and says so, and a cache does not keep it.
      assert_eq!(checked_cluster(&cb), Some(&b"front"[..]));
      assert_eq!(immediate(&cb), Some(b"true".to_vec()));

      // The response of another request says so too, and that is all.
      let mut cb = get("/other");
      h.run(|f| {
        assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
        respond(f, &mut cb, "200", false);
      });
      assert!(cb.replies.is_empty() && !cb.health_check);
      assert_eq!(checked_cluster(&cb), Some(&b"spoofed"[..]));
      assert_eq!(immediate(&cb), Some(b"true".to_vec()));
      assert!(h.counted().is_empty());

      // Once the server passes its health checks again, neither does.
      h.conn.health_check_failed = false;
      let mut cb = get("/other");
      h.run(|f| {
        assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
        respond(f, &mut cb, "200", false);
      });
      assert_eq!(immediate(&cb), None);
    }
  }

  #[test]
  fn a_cached_response_answers_until_its_period_ends() {
    let mut h = Harness::new(config(true, |c| c.cache_time = cache_ms(100)));
    let at = |ms: u64| {
      let mut cb = get("/healthz");
      cb.now_ns = ms * 1_000_000;
      cb
    };
    let mut cb = at(10);
    h.run(|f| {
      assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
      respond(f, &mut cb, "503", true);
    });
    let mut cb = at(109);
    h.run(|f| {
      assert_eq!(
        f.on_request_headers(&mut cb, true),
        HeadersStatus::StopIteration
      );
    });
    let r = &cb.replies[0];
    assert_eq!((r.status, r.details.as_str()), (503, "health_check_cached"));
    assert_eq!(r.headers, [(b"x-envoy-degraded".to_vec(), Vec::new())]);
    assert_eq!(cb.flags, [ResponseFlag::FailedLocalHealthCheck]);
    assert_eq!(
      h.counted(),
      ["request_total", "cached_response", "failed", "degraded"]
    );
    let mut cb = at(110);
    h.run(|f| f.on_request_headers(&mut cb, true));
    assert!(cb.replies.is_empty(), "a new period");
    let mut cb = at(150);
    h.run(|f| {
      f.on_request_headers(&mut cb, true);
      respond(f, &mut cb, "200", false);
    });
    let mut cb = at(209);
    h.run(|f| f.on_request_headers(&mut cb, true));
    let r = &cb.replies[0];
    assert_eq!((r.status, r.headers.len()), (200, 0));
    assert_eq!(h.counted(), ["request_total", "cached_response", "ok"]);
  }

  #[test]
  fn the_answer_follows_the_clusters_health() {
    type Hosts<'a> = &'a [(&'a str, &'a [(usize, usize, usize)])];
    type Case<'a> = (&'a [(&'a str, f64)], Hosts<'a>, u32, &'a str, &'a str);
    let cases: &[Case] = &[
      (
        &[("a", 50.0)],
        &[],
        503,
        "health_check_failed_no_cluster_found",
        "failed_cluster_not_found",
      ),
      (
        &[("a", 0.0)],
        &[("a", &[(0, 0, 0)])],
        200,
        "health_check_ok_cluster_healthy",
        "",
      ),
      (
        &[("a", 1.0)],
        &[("a", &[])],
        503,
        "health_check_failed_no_cluster_found",
        "failed_cluster_not_found",
      ),
      (
        &[("a", 1.0)],
        &[("a", &[(0, 0, 0)])],
        503,
        "health_check_failed_cluster_empty",
        "failed_cluster_empty",
      ),
      (
        &[("a", 50.0)],
        &[("a", &[(4, 1, 0)])],
        503,
        "health_check_failed_cluster_unhealthy",
        "failed_cluster_unhealthy",
      ),
      // Degraded hosts and every priority count.
      (
        &[("a", 50.0)],
        &[("a", &[(2, 0, 1), (2, 1, 0)])],
        200,
        "health_check_ok_cluster_healthy",
        "",
      ),
      (
        &[("a", 40.0)],
        &[("a", &[(1, 1, 0), (3, 0, 0)])],
        503,
        "health_check_failed_cluster_unhealthy",
        "failed_cluster_unhealthy",
      ),
      (
        &[("a", 100.0)],
        &[("a", &[(2, 1, 1)])],
        200,
        "health_check_ok_cluster_healthy",
        "",
      ),
      (
        &[("a", 40.0)],
        &[("a", &[(1, 1, 0), (1, 0, 0), (2, 0, 0)])],
        503,
        "health_check_failed_cluster_unhealthy",
        "failed_cluster_unhealthy",
      ),
      // 12.9% is taken as 12%.
      (
        &[("a", 12.9)],
        &[("a", &[(100, 12, 0)])],
        200,
        "health_check_ok_cluster_healthy",
        "",
      ),
      (
        &[("a", 13.0)],
        &[("a", &[(100, 12, 0)])],
        503,
        "health_check_failed_cluster_unhealthy",
        "failed_cluster_unhealthy",
      ),
      // Clusters are checked by name, up to the first that fails.
      (
        &[("b", 50.0), ("a", 50.0)],
        &[("a", &[(1, 0, 0)])],
        503,
        "health_check_failed_cluster_unhealthy",
        "failed_cluster_unhealthy",
      ),
    ];
    for (i, (min, hosts, status, details, failure)) in cases.iter().enumerate() {
      let mut h = Harness::new(config(false, percents(min)));
      for (name, counts) in *hosts {
        h.conn.host_counts.insert(name.to_string(), counts.to_vec());
      }
      let mut cb = get("/healthz");
      h.run(|f| f.on_request_headers(&mut cb, true));
      let r = &cb.replies[0];
      assert_eq!(
        (r.status, r.details.as_str()),
        (*status, *details),
        "case {i}"
      );
      let expected: Vec<&str> = if failure.is_empty() {
        vec!["request_total", "ok"]
      } else {
        vec!["request_total", failure, "failed"]
      };
      assert_eq!(h.counted(), expected, "case {i}");
    }
  }

  #[test]
  fn pass_through_ignores_the_clusters() {
    let mut h = Harness::new(config(true, percents(&[("a", 50.0)])));
    let mut cb = get("/healthz");
    h.run(|f| f.on_request_headers(&mut cb, true));
    assert!(cb.replies.is_empty());
  }

  #[test]
  fn configuration_errors() {
    let no_mode = with(|c: &mut HealthCheck| c.headers = vec![path_is("/")]).encode_to_vec();
    assert_eq!(error(no_mode), "pass_through_mode: value is required");
    assert_eq!(
      error(config(false, |c| c.cache_time = cache_ms(1))),
      "cache_time_ms must not be set when pass_through_mode is disabled"
    );
    assert_eq!(
      error(config(false, |c| c.cache_time =
        Some(with(|d: &mut ProtoDuration| d.seconds = -1)))),
      "cache_time_ms must not be set when pass_through_mode is disabled"
    );
    for pass_through in [false, true] {
      for value in [-0.1, 100.1] {
        assert_eq!(
          error(config(pass_through, percents(&[("a", value)]))),
          "cluster_min_healthy_percentages['a']: value must be inside range [0, 100]"
        );
      }
    }
    assert_eq!(
      error(config(false, percents(&[("a", f64::NAN)]))),
      "cluster_min_healthy_percentages contains a NaN value for cluster: a"
    );
    let bad_regex = with(|m: &mut HeaderMatcherProto| {
      m.name = "x".to_string();
      m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(with(
        |s: &mut StringMatcher| {
          s.match_pattern = Some(MatchPattern::SafeRegex(with(|r: &mut RegexMatcher| {
            r.regex = "(".to_string()
          })))
        },
      )));
    });
    assert!(error(config(false, |c| c.headers = vec![bad_regex])).starts_with("headers: "));
    assert!(!error(vec![0xff]).is_empty());
  }

  #[test]
  fn accepted_configurations() {
    let mut env = FakeConfigEnv::default();
    for config in [
      config(true, percents(&[("a", f64::NAN)])),
      config(false, |c| c.cache_time = cache_ms(0)),
      config(true, |c| {
        c.cache_time = Some(with(|d: &mut ProtoDuration| d.seconds = -1))
      }),
    ] {
      assert!(scoped(&mut env, || new_factory(&CTX, &config)).is_ok());
    }
  }

  #[test]
  fn a_cache_time_of_zero_or_less_caches_nothing() {
    for cache_time in [
      cache_ms(0),
      Some(with(|d: &mut ProtoDuration| d.seconds = -1)),
    ] {
      let mut h = Harness::new(config(true, |c| c.cache_time = cache_time));
      let mut cb = get("/healthz");
      h.run(|f| {
        f.on_request_headers(&mut cb, true);
        respond(f, &mut cb, "200", false);
      });
      let mut cb = get("/healthz");
      h.run(|f| f.on_request_headers(&mut cb, true));
      assert!(cb.replies.is_empty());
    }
  }

  #[test]
  fn every_header_must_match() {
    let present = with(|m: &mut HeaderMatcherProto| {
      m.name = "x-hc".to_string();
      m.header_match_specifier = Some(HeaderMatchSpecifier::PresentMatch(true));
    });
    let mut h = Harness::new(config(false, |c| c.headers.push(present)));
    let mut cb = get("/healthz");
    h.run(|f| f.on_request_headers(&mut cb, true));
    assert!(cb.replies.is_empty() && !cb.health_check);
    let mut cb = FakeCallbacks::with_request(&[(":path", "/healthz"), ("x-hc", "")]);
    h.run(|f| f.on_request_headers(&mut cb, true));
    assert_eq!(cb.replies.len(), 1);
  }

  #[test]
  fn stats_are_named_under_the_stat_prefix() {
    let h = Harness::new(config(false, |_| {}));
    let names: Vec<&str> = h.env.defined.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
      names,
      [
        "http.ingress.health_check.request_total",
        "http.ingress.health_check.failed",
        "http.ingress.health_check.ok",
        "http.ingress.health_check.cached_response",
        "http.ingress.health_check.failed_cluster_not_found",
        "http.ingress.health_check.failed_cluster_empty",
        "http.ingress.health_check.failed_cluster_unhealthy",
        "http.ingress.health_check.degraded",
      ]
    );
  }
}
