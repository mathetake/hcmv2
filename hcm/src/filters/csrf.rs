//! Envoy's CSRF filter (`envoy.filters.http.csrf`): a request that may change state and comes from
//! an origin other than its destination's gets a 403, unless the origin is one of the allowed.

use crate::codec::request_line;
use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
};
use crate::filters::FactoryContext;
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::StringMatcher;
use crate::router::RouteConfig;
use crate::runtime::Fraction;
use envoy_types::pb::envoy::extensions::filters::http::csrf::v3::CsrfPolicy;
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy";
pub const ROUTE_TYPE_URL: &str = TYPE_URL;

/// `CsrfStats`.
struct Stats {
  missing_source_origin: Counter,
  request_invalid: Counter,
  request_valid: Counter,
}

/// `CsrfPolicy`.
#[derive(Debug)]
struct Policy {
  filter_enabled: Fraction,
  shadow_enabled: Option<Fraction>,
  additional_origins: Vec<StringMatcher>,
}

impl Policy {
  fn new(p: &CsrfPolicy) -> Result<Self, String> {
    let filter_enabled = p
      .filter_enabled
      .as_ref()
      .ok_or("filter_enabled: value is required")?;
    Ok(Self {
      filter_enabled: Fraction::new(filter_enabled),
      shadow_enabled: p.shadow_enabled.as_ref().map(Fraction::new),
      additional_origins: p
        .additional_origins
        .iter()
        .map(StringMatcher::new)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("additional_origins: {e}"))?,
    })
  }

  fn enabled(&self) -> bool {
    self.filter_enabled.enabled()
  }

  fn shadow_enabled(&self) -> bool {
    self.shadow_enabled.as_ref().is_some_and(Fraction::enabled)
  }
}

struct Config {
  stats: Stats,
  policy: Arc<Policy>,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let p = CsrfPolicy::decode(config).map_err(|e| e.to_string())?;
  let policy = Arc::new(Policy::new(&p)?);
  let c = |name: &str| ctx.counter(&format!("csrf.{name}"));
  Ok(Box::new(Factory(Arc::new(Config {
    stats: Stats {
      missing_source_origin: c("missing_source_origin"),
      request_invalid: c("request_invalid"),
      request_valid: c("request_valid"),
    },
    policy,
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let p = CsrfPolicy::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Policy::new(&p)?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

/// `isModifyMethod`.
fn is_modify_method(h: &HeaderMap) -> bool {
  matches!(
    h.get(b":method"),
    Some(b"POST" | b"PUT" | b"DELETE" | b"PATCH")
  )
}

/// `hostAndPort`: the authority of an absolute URL, or the value itself if it is not one.
fn host_and_port(value: &[u8]) -> Vec<u8> {
  if request_line::url_is_valid(value, false) {
    if let Some(url) = request_line::parse_absolute_url(value) {
      return url.host_and_port.to_vec();
    }
  }
  value.to_vec()
}

/// `sourceOriginValue`: of `origin`, or else of `referer`; `null` is none.
fn source_origin(h: &HeaderMap) -> Vec<u8> {
  let origin = h.get(b"origin").unwrap_or_default();
  if origin == b"null" {
    return Vec::new();
  }
  let origin = host_and_port(origin);
  if !origin.is_empty() {
    return origin;
  }
  host_and_port(h.get(b"referer").unwrap_or_default())
}

/// `targetOriginValue`.
fn target_origin(h: &HeaderMap) -> Vec<u8> {
  let host = h.get(b":authority").unwrap_or_default();
  if host.is_empty() {
    return Vec::new();
  }
  let scheme = h.get(b":scheme").unwrap_or(b"http");
  host_and_port(&[scheme, b"://", host].concat())
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let route = cb.route_config();
    let policy = route
      .as_ref()
      .and_then(|r| r.downcast_ref::<Policy>())
      .unwrap_or(self.0.policy.as_ref());
    if !policy.enabled() && !policy.shadow_enabled() {
      return HeadersStatus::Continue;
    }
    let Some(h) = cb.headers(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    if !is_modify_method(h) {
      return HeadersStatus::Continue;
    }
    let stats = &self.0.stats;
    let source = source_origin(h);
    if source.is_empty() {
      stats.missing_source_origin.inc();
    } else if source != target_origin(h)
      && !policy.additional_origins.iter().any(|m| m.matches(&source))
    {
      stats.request_invalid.inc();
    } else {
      stats.request_valid.inc();
      return HeadersStatus::Continue;
    }
    if policy.shadow_enabled() && !policy.enabled() {
      return HeadersStatus::Continue;
    }
    cb.send_local_reply(LocalReply {
      status: 403,
      body: b"Invalid origin".to_vec(),
      details: "csrf_origin_mismatch".to_string(),
      ..LocalReply::default()
    });
    HeadersStatus::StopIteration
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::RuntimeFractionalPercent;
  use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::{
    RegexMatcher,
    StringMatcher as StringMatcherProto,
  };
  use envoy_types::pb::envoy::r#type::v3::FractionalPercent;

  const CTX: FactoryContext = FactoryContext {
    stat_prefix: "ingress",
    filter_name: "csrf",
    local_cluster: "",
  };

  fn percent(numerator: u32) -> Option<RuntimeFractionalPercent> {
    Some(with(|r: &mut RuntimeFractionalPercent| {
      r.runtime_key = "csrf.enabled".to_string();
      r.default_value = Some(with(|f: &mut FractionalPercent| f.numerator = numerator));
    }))
  }

  fn exact(value: &str) -> StringMatcherProto {
    with(|s: &mut StringMatcherProto| {
      s.match_pattern = Some(MatchPattern::Exact(value.to_string()))
    })
  }

  fn policy(f: impl FnOnce(&mut CsrfPolicy)) -> Vec<u8> {
    with(|p: &mut CsrfPolicy| {
      p.filter_enabled = percent(100);
      f(p);
    })
    .encode_to_vec()
  }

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

    /// The filter's answer to a request with `headers`, and the stats it counted.
    fn run(&mut self, cb: &mut FakeCallbacks) -> (HeadersStatus, Vec<String>) {
      let mut filter = self.factory.create();
      let status =
        crate::downstream::scoped(&mut self.conn, || filter.on_request_headers(cb, true));
      let counted = std::mem::take(&mut self.conn.metrics)
        .iter()
        .map(|(id, _)| {
          let name = &self.env.defined[id - 10].1;
          name.strip_prefix("http.ingress.csrf.").unwrap().to_string()
        })
        .collect();
      (status, counted)
    }

    fn request(&mut self, headers: &[(&str, &str)]) -> (bool, Vec<String>) {
      let mut cb = FakeCallbacks::with_request(headers);
      let (status, counted) = self.run(&mut cb);
      let denied = status == HeadersStatus::StopIteration;
      assert_eq!(denied, !cb.replies.is_empty());
      if denied {
        let r = &cb.replies[0];
        assert_eq!(
          (r.status, &r.body[..], r.details.as_str()),
          (403, &b"Invalid origin"[..], "csrf_origin_mismatch")
        );
      }
      (denied, counted)
    }
  }

  fn post(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut h = vec![
      (":method", "POST"),
      (":authority", "h"),
      (":scheme", "http"),
    ];
    h.extend_from_slice(extra);
    h
  }

  #[test]
  fn only_requests_that_may_change_state_are_checked() {
    let mut h = Harness::new(policy(|_| {}));
    for method in ["GET", "HEAD", "OPTIONS", "post", ""] {
      let r = h.request(&[
        (":method", method),
        (":authority", "h"),
        ("origin", "http://x"),
      ]);
      assert_eq!(r, (false, vec![]), "{method}");
    }
    assert_eq!(h.request(&[(":authority", "h")]), (false, vec![]));
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
      let r = h.request(&[
        (":method", method),
        (":authority", "h"),
        ("origin", "http://x"),
      ]);
      assert_eq!(r, (true, vec!["request_invalid".to_string()]), "{method}");
    }
  }

  #[test]
  fn the_source_origin_must_be_the_destination_s() {
    let mut h = Harness::new(policy(|_| {}));
    let valid = (false, vec!["request_valid".to_string()]);
    let invalid = (true, vec!["request_invalid".to_string()]);
    let missing = (true, vec!["missing_source_origin".to_string()]);
    type Outcome = (bool, Vec<String>);
    let cases: &[(&[(&str, &str)], &Outcome)] = &[
      (&[("origin", "http://h")], &valid),
      (&[("origin", "http://h/x?y")], &valid),
      (&[("origin", "https://h")], &valid),
      (&[("origin", "http://h:80")], &invalid),
      (&[("origin", "http://other")], &invalid),
      // Not an absolute URL, it is taken as it is.
      (&[("origin", "h")], &valid),
      (&[("origin", "http://h#x")], &invalid),
      (&[("origin", "http://h/a b")], &invalid),
      (&[("origin", "http://user@h")], &valid),
      (&[], &missing),
      (&[("origin", "")], &missing),
      (&[("referer", "http://h/page")], &valid),
      (&[("referer", "http://other/page")], &invalid),
      (&[("origin", ""), ("referer", "http://h/page")], &valid),
      (
        &[("origin", "null"), ("referer", "http://h/page")],
        &missing,
      ),
      (
        &[("origin", "http://other"), ("referer", "http://h/page")],
        &invalid,
      ),
    ];
    for (extra, expected) in cases {
      assert_eq!(&h.request(&post(extra)), *expected, "{extra:?}");
    }
  }

  #[test]
  fn the_destination_is_the_authority_with_its_port() {
    let mut h = Harness::new(policy(|_| {}));
    let valid = (false, vec!["request_valid".to_string()]);
    let invalid = (true, vec!["request_invalid".to_string()]);
    let cases = [
      (
        vec![
          (":method", "POST"),
          (":authority", "h:8080"),
          ("origin", "http://h:8080"),
        ],
        &valid,
      ),
      (
        vec![
          (":method", "POST"),
          (":authority", "h:8080"),
          ("origin", "http://h"),
        ],
        &invalid,
      ),
      (
        vec![
          (":method", "POST"),
          (":authority", "[::1]:80"),
          ("origin", "http://[::1]:80"),
        ],
        &valid,
      ),
      (
        vec![
          (":method", "POST"),
          (":authority", "h"),
          (":scheme", "https"),
          ("origin", "http://h"),
        ],
        &valid,
      ),
      (vec![(":method", "POST"), ("origin", "http://h")], &invalid),
      (vec![(":method", "POST"), ("origin", "http://")], &invalid),
      (
        vec![(":method", "POST"), (":authority", ""), ("origin", "x")],
        &invalid,
      ),
      // Not an absolute URL, the destination keeps its scheme.
      (
        vec![
          (":method", "POST"),
          (":authority", "a b"),
          ("origin", "a b"),
        ],
        &invalid,
      ),
      (
        vec![
          (":method", "POST"),
          (":authority", "a b"),
          ("origin", "http://a b"),
        ],
        &valid,
      ),
    ];
    for (headers, expected) in cases {
      assert_eq!(&h.request(&headers), expected, "{headers:?}");
    }
  }

  #[test]
  fn additional_origins_are_allowed() {
    let mut h = Harness::new(policy(|p| p.additional_origins = vec![exact("other")]));
    assert_eq!(
      h.request(&post(&[("origin", "http://other")])),
      (false, vec!["request_valid".to_string()])
    );
    assert_eq!(
      h.request(&post(&[("origin", "http://another")])),
      (true, vec!["request_invalid".to_string()])
    );
  }

  #[test]
  fn shadow_mode_counts_but_lets_requests_on() {
    let mut h = Harness::new(policy(|p| {
      p.filter_enabled = percent(0);
      p.shadow_enabled = percent(100);
    }));
    assert_eq!(
      h.request(&post(&[("origin", "http://x")])),
      (false, vec!["request_invalid".to_string()])
    );
    assert_eq!(
      h.request(&post(&[])),
      (false, vec!["missing_source_origin".to_string()])
    );
    let mut h = Harness::new(policy(|p| {
      p.shadow_enabled = percent(100);
    }));
    assert!(h.request(&post(&[("origin", "http://x")])).0, "enforced");
    let mut h = Harness::new(policy(|p| p.filter_enabled = percent(0)));
    assert_eq!(h.request(&post(&[("origin", "http://x")])), (false, vec![]));
  }

  #[test]
  fn a_route_s_policy_replaces_the_filter_s() {
    let mut h = Harness::new(policy(|_| {}));
    let route = new_route_config(&policy(|p| p.filter_enabled = percent(0))).unwrap();
    let mut cb = FakeCallbacks::with_request(&post(&[("origin", "http://x")]));
    cb.route = Some(route);
    assert_eq!(h.run(&mut cb), (HeadersStatus::Continue, vec![]));
    let route = new_route_config(&policy(|p| p.additional_origins = vec![exact("x")])).unwrap();
    let mut cb = FakeCallbacks::with_request(&post(&[("origin", "http://x")]));
    cb.route = Some(route);
    assert_eq!(
      h.run(&mut cb),
      (HeadersStatus::Continue, vec!["request_valid".to_string()])
    );
  }

  #[test]
  fn configuration_errors() {
    let mut env = FakeConfigEnv::default();
    let no_filter_enabled = CsrfPolicy::default().encode_to_vec();
    let error = |env: &mut FakeConfigEnv, c: &[u8]| match scoped(env, || new_factory(&CTX, c)) {
      Err(e) => e,
      Ok(_) => panic!("accepted"),
    };
    assert_eq!(
      error(&mut env, &no_filter_enabled),
      "filter_enabled: value is required"
    );
    assert_eq!(
      new_route_config(&no_filter_enabled).unwrap_err(),
      "filter_enabled: value is required"
    );
    let bad_regex = policy(|p| {
      p.additional_origins = vec![with(|s: &mut StringMatcherProto| {
        s.match_pattern = Some(MatchPattern::SafeRegex(with(|r: &mut RegexMatcher| {
          r.regex = "(".to_string()
        })))
      })]
    });
    assert!(error(&mut env, &bad_regex).starts_with("additional_origins: "));
    assert!(!error(&mut env, &[0xff]).is_empty());
    assert!(new_route_config(&[0xff]).is_err());
  }

  #[test]
  fn stats_are_named_under_the_stat_prefix() {
    let h = Harness::new(policy(|_| {}));
    let names: Vec<&str> = h.env.defined.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
      names,
      [
        "http.ingress.csrf.missing_source_origin",
        "http.ingress.csrf.request_invalid",
        "http.ingress.csrf.request_valid",
      ]
    );
  }
}
