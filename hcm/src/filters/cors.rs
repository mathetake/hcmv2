//! Envoy's CORS filter (`envoy.filters.http.cors`): answers preflight requests from allowed
//! origins and adds the CORS headers to the responses to their other requests, by the policies of
//! the route's levels, the most specific setting each field.

use super::FactoryContext;
use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  ResponseFrame,
};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::StringMatcher;
use crate::router::RouteConfig;
use crate::runtime::Fraction;
use envoy_types::pb::envoy::extensions::filters::http::cors::v3::{Cors, CorsPolicy};
use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
use prost::Message;
use std::collections::HashSet;
use std::sync::Arc;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy";

/// `allow_origin_string_match`: an origin is allowed when any of the matchers matches it, or
/// matches `*`.
#[derive(Debug, Default)]
struct Origins {
  /// Whether a matcher matches `*`, which allows every origin.
  any: bool,
  /// The origins that matchers match exactly, which are most of a long list: one lookup finds
  /// an origin among them.
  exact: HashSet<Box<[u8]>>,
  rest: Vec<StringMatcher>,
}

impl Origins {
  fn new(matchers: &[StringMatcherProto]) -> Result<Self, String> {
    let mut origins = Self::default();
    for m in matchers {
      let m = StringMatcher::new(m)?;
      origins.any |= m.matches(b"*");
      match m {
        StringMatcher::Exact(origin, false) => drop(origins.exact.insert(origin.as_bytes().into())),
        m => origins.rest.push(m),
      }
    }
    Ok(origins)
  }

  fn is_empty(&self) -> bool {
    self.exact.is_empty() && self.rest.is_empty()
  }

  fn allow(&self, origin: &[u8]) -> bool {
    self.any || self.exact.contains(origin) || self.rest.iter().any(|m| m.matches(origin))
  }
}

/// `Router::CorsPolicy`.
#[derive(Debug)]
struct Policy {
  allow_origins: Origins,
  allow_methods: String,
  allow_headers: String,
  expose_headers: String,
  max_age: String,
  allow_credentials: Option<bool>,
  filter_enabled: Option<Fraction>,
  shadow_enabled: Option<Fraction>,
  allow_private_network_access: Option<bool>,
  forward_not_matching_preflights: Option<bool>,
}

impl Policy {
  fn new(p: &CorsPolicy) -> Result<Self, String> {
    Ok(Self {
      allow_origins: Origins::new(&p.allow_origin_string_match)?,
      allow_methods: p.allow_methods.clone(),
      allow_headers: p.allow_headers.clone(),
      expose_headers: p.expose_headers.clone(),
      max_age: p.max_age.clone(),
      allow_credentials: p.allow_credentials.map(|v| v.value),
      filter_enabled: p.filter_enabled.as_ref().map(Fraction::new),
      shadow_enabled: p.shadow_enabled.as_ref().map(Fraction::new),
      allow_private_network_access: p.allow_private_network_access.map(|v| v.value),
      forward_not_matching_preflights: p.forward_not_matching_preflights.map(|v| v.value),
    })
  }

  fn enabled(&self) -> bool {
    self.filter_enabled.as_ref().is_none_or(Fraction::enabled)
  }

  fn shadow_enabled(&self) -> bool {
    self.shadow_enabled.as_ref().is_some_and(Fraction::enabled)
  }
}

struct Stats {
  origin_valid: Counter,
  origin_invalid: Counter,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  Cors::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Stats {
    origin_valid: ctx.counter("cors.origin_valid"),
    origin_invalid: ctx.counter("cors.origin_invalid"),
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let p = CorsPolicy::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Policy::new(&p)?))
}

struct Factory(Arc<Stats>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      stats: self.0.clone(),
      policies: Vec::new(),
      is_cors_request: false,
      latched_origin: Vec::new(),
    })
  }
}

struct Filter {
  stats: Arc<Stats>,
  /// The route's policies, most specific first.
  policies: Vec<RouteConfig>,
  is_cors_request: bool,
  latched_origin: Vec<u8>,
}

impl Filter {
  fn policies(&self) -> impl Iterator<Item = &Policy> {
    self
      .policies
      .iter()
      .filter_map(|p| p.downcast_ref::<Policy>())
  }

  /// The first value the policies set, most specific first.
  fn first<'a, T>(&'a self, f: impl Fn(&'a Policy) -> Option<T>) -> Option<T> {
    self.policies().find_map(f)
  }

  fn string<'a>(&'a self, f: impl Fn(&'a Policy) -> &'a str) -> &'a str {
    self
      .first(|p| Some(f(p)).filter(|s| !s.is_empty()))
      .unwrap_or_default()
  }

  fn allow_credentials(&self) -> bool {
    self.first(|p| p.allow_credentials).unwrap_or(false)
  }

  fn enabled(&self) -> bool {
    self.policies().next().is_some_and(Policy::enabled)
  }

  fn shadow_enabled(&self) -> bool {
    self.policies().next().is_some_and(Policy::shadow_enabled)
  }

  fn origin_allowed(&self, origin: &[u8]) -> bool {
    let origins = self.first(|p| Some(&p.allow_origins).filter(|o| !o.is_empty()));
    origins.is_some_and(|origins| origins.allow(origin))
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    if cb.cluster_name().is_none() {
      return HeadersStatus::Continue;
    }
    self.policies = cb.route_configs();
    self.policies.retain(|p| p.is::<Policy>());
    self.policies.reverse();
    if !self.enabled() && !self.shadow_enabled() {
      return HeadersStatus::Continue;
    }
    let Some(request) = cb.headers(HeaderKind::RequestHeaders).cloned() else {
      return HeadersStatus::Continue;
    };
    let origin = match request.get(b"origin") {
      Some(o) if !o.is_empty() => o.to_vec(),
      _ => return HeadersStatus::Continue,
    };
    let allowed = self.origin_allowed(&origin);
    if allowed {
      self.stats.origin_valid.inc();
      self.latched_origin = origin.clone();
    } else {
      self.stats.origin_invalid.inc();
    }
    if self.shadow_enabled() && !self.enabled() {
      return HeadersStatus::Continue;
    }
    self.is_cors_request = true;
    let request_method = request
      .get(b"access-control-request-method")
      .unwrap_or_default();
    if request.get(b":method") != Some(b"OPTIONS") || request_method.is_empty() {
      return HeadersStatus::Continue;
    }
    if !allowed
      && self
        .first(|p| p.forward_not_matching_preflights)
        .unwrap_or(true)
    {
      return HeadersStatus::Continue;
    }
    let mut response = HeaderMap::new();
    response.add(b":status", b"200");
    if allowed {
      response.set_in_place(b"access-control-allow-origin", &origin);
    }
    if self.allow_credentials() {
      response.set_in_place(b"access-control-allow-credentials", b"true");
    }
    let echo = |configured: &str, requested: &[u8]| match configured {
      "*" => requested.to_vec(),
      _ => configured.as_bytes().to_vec(),
    };
    let allow_methods = self.string(|p| &p.allow_methods);
    if !allow_methods.is_empty() {
      response.set_in_place(
        b"access-control-allow-methods",
        &echo(allow_methods, request_method),
      );
    }
    let allow_headers = self.string(|p| &p.allow_headers);
    if !allow_headers.is_empty() {
      let requested = request
        .get(b"access-control-request-headers")
        .unwrap_or_default();
      response.set_in_place(
        b"access-control-allow-headers",
        &echo(allow_headers, requested),
      );
    }
    let max_age = self.string(|p| &p.max_age);
    if !max_age.is_empty() {
      response.set_in_place(b"access-control-max-age", max_age.as_bytes());
    }
    if self
      .first(|p| p.allow_private_network_access)
      .unwrap_or(false)
      && request.get(b"access-control-request-private-network") == Some(b"true")
    {
      response.set_in_place(b"access-control-allow-private-network", b"true");
    }
    cb.send_response(ResponseFrame::Headers(response, true, "cors_response"));
    HeadersStatus::StopIteration
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    if !self.is_cors_request || self.latched_origin.is_empty() {
      return HeadersStatus::Continue;
    }
    let credentials = self.allow_credentials();
    let expose = self.string(|p| &p.expose_headers).as_bytes().to_vec();
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    h.set_in_place(b"access-control-allow-origin", &self.latched_origin);
    if credentials {
      h.set_in_place(b"access-control-allow-credentials", b"true");
    }
    if !expose.is_empty() {
      h.set_in_place(b"access-control-expose-headers", &expose);
    }
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::RuntimeFractionalPercent;
  use envoy_types::pb::envoy::r#type::matcher::v3::{string_matcher, StringMatcher as Matcher};
  use envoy_types::pb::envoy::r#type::v3::FractionalPercent;
  use envoy_types::pb::google::protobuf::BoolValue;

  fn exact(s: &str) -> Matcher {
    with(|m: &mut Matcher| m.match_pattern = Some(string_matcher::MatchPattern::Exact(s.into())))
  }

  fn bool_value(v: bool) -> Option<BoolValue> {
    Some(with(|b: &mut BoolValue| b.value = v))
  }

  fn percent(numerator: u32) -> Option<RuntimeFractionalPercent> {
    Some(with(|r: &mut RuntimeFractionalPercent| {
      r.runtime_key = "cors.test".to_string();
      r.default_value = Some(with(|f: &mut FractionalPercent| f.numerator = numerator));
    }))
  }

  fn policy(f: impl FnOnce(&mut CorsPolicy)) -> RouteConfig {
    new_route_config(&with(f).encode_to_vec()).unwrap()
  }

  fn allowing(origin: &str) -> RouteConfig {
    policy(|p| {
      p.allow_origin_string_match = vec![exact(origin)];
      p.allow_methods = "GET, POST".to_string();
      p.allow_headers = "x-a".to_string();
      p.expose_headers = "x-e".to_string();
      p.max_age = "60".to_string();
      p.allow_credentials = bool_value(true);
      p.allow_private_network_access = bool_value(true);
    })
  }

  fn filter() -> Box<dyn HttpFilter> {
    new_factory(&FactoryContext::default(), &[])
      .unwrap()
      .create()
  }

  fn stream(routes: Vec<RouteConfig>, request: &[(&str, &str)]) -> FakeCallbacks {
    FakeCallbacks {
      routes,
      cluster: Some("c".to_string()),
      ..FakeCallbacks::with_request(request)
    }
  }

  fn preflight(origin: &str) -> Vec<(&str, &str)> {
    vec![
      (":method", "OPTIONS"),
      ("origin", origin),
      ("access-control-request-method", "PUT"),
      ("access-control-request-headers", "x-b"),
      ("access-control-request-private-network", "true"),
    ]
  }

  fn list(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect()
  }

  fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect()
  }

  fn sent(cb: &FakeCallbacks) -> Vec<(String, String)> {
    match cb.sent.as_slice() {
      [ResponseFrame::Headers(h, true, "cors_response")] => list(h),
      other => panic!("{other:?}"),
    }
  }

  /// The response headers a simple response gets.
  fn respond(f: &mut dyn HttpFilter, cb: &mut FakeCallbacks) -> Vec<(String, String)> {
    let mut h = HeaderMap::new();
    h.add(b":status", b"200");
    cb.response_headers = Some(h);
    assert_eq!(f.on_response_headers(cb, true), HeadersStatus::Continue);
    list(cb.response_headers.as_ref().unwrap())
  }

  #[test]
  fn a_preflight_from_an_allowed_origin_is_answered() {
    let mut f = filter();
    let mut cb = stream(vec![allowing("https://a")], &preflight("https://a"));
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    assert_eq!(
      sent(&cb),
      pairs(&[
        (":status", "200"),
        ("access-control-allow-origin", "https://a"),
        ("access-control-allow-credentials", "true"),
        ("access-control-allow-methods", "GET, POST"),
        ("access-control-allow-headers", "x-a"),
        ("access-control-max-age", "60"),
        ("access-control-allow-private-network", "true"),
      ])
    );
  }

  #[test]
  fn a_wildcard_echoes_what_the_preflight_asks_for() {
    let mut f = filter();
    let p = policy(|p| {
      p.allow_origin_string_match = vec![exact("*")];
      p.allow_methods = "*".to_string();
      p.allow_headers = "*".to_string();
    });
    let mut request = preflight("https://any");
    request.pop();
    let mut cb = stream(vec![p], &request);
    f.on_request_headers(&mut cb, true);
    assert_eq!(
      sent(&cb),
      pairs(&[
        (":status", "200"),
        ("access-control-allow-origin", "https://any"),
        ("access-control-allow-methods", "PUT"),
        ("access-control-allow-headers", "x-b"),
      ])
    );
  }

  #[test]
  fn a_preflight_from_another_origin_is_forwarded_unless_configured_otherwise() {
    let mut f = filter();
    let mut cb = stream(vec![allowing("https://a")], &preflight("https://b"));
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert!(cb.sent.is_empty());
    assert_eq!(respond(&mut *f, &mut cb), pairs(&[(":status", "200")]));

    let mut f = filter();
    let strict = policy(|p| p.forward_not_matching_preflights = bool_value(false));
    let mut cb = stream(vec![allowing("https://a"), strict], &preflight("https://b"));
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
    assert_eq!(
      sent(&cb),
      pairs(&[
        (":status", "200"),
        ("access-control-allow-credentials", "true"),
        ("access-control-allow-methods", "GET, POST"),
        ("access-control-allow-headers", "x-a"),
        ("access-control-max-age", "60"),
        ("access-control-allow-private-network", "true"),
      ])
    );
  }

  #[test]
  fn other_requests_from_an_allowed_origin_get_the_headers_on_their_response() {
    for request in [
      vec![(":method", "GET"), ("origin", "https://a")],
      vec![(":method", "OPTIONS"), ("origin", "https://a")],
      vec![
        (":method", "OPTIONS"),
        ("origin", "https://a"),
        ("access-control-request-method", ""),
      ],
    ] {
      let mut f = filter();
      let mut cb = stream(vec![allowing("https://a")], &request);
      assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
      assert!(cb.sent.is_empty());
      let mut h = HeaderMap::new();
      h.add(b":status", b"200");
      h.add(b"access-control-allow-origin", b"upstream");
      cb.response_headers = Some(h);
      f.on_response_headers(&mut cb, false);
      assert_eq!(
        list(cb.response_headers.as_ref().unwrap()),
        pairs(&[
          (":status", "200"),
          ("access-control-allow-origin", "https://a"),
          ("access-control-allow-credentials", "true"),
          ("access-control-expose-headers", "x-e"),
        ])
      );
    }
  }

  #[test]
  fn requests_without_an_origin_a_route_or_a_policy_are_left_alone() {
    let cases = [
      stream(vec![allowing("https://a")], &[(":method", "GET")]),
      stream(vec![allowing("https://a")], &[("origin", "")]),
      stream(vec![allowing("https://a")], &[("origin", "https://b")]),
      stream(vec![], &preflight("https://a")),
      stream(vec![Arc::new(1u8)], &preflight("https://a")),
      FakeCallbacks {
        cluster: None,
        ..stream(vec![allowing("https://a")], &preflight("https://a"))
      },
    ];
    for mut cb in cases {
      let mut f = filter();
      assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
      assert!(cb.sent.is_empty());
      assert_eq!(respond(&mut *f, &mut cb), pairs(&[(":status", "200")]));
    }
  }

  #[test]
  fn the_most_specific_policy_setting_a_field_wins() {
    let vhost = policy(|p| {
      p.allow_origin_string_match = vec![exact("https://a")];
      p.allow_methods = "GET".to_string();
      p.max_age = "1".to_string();
      p.allow_credentials = bool_value(true);
    });
    let route = policy(|p| {
      p.allow_methods = "POST".to_string();
      p.allow_credentials = bool_value(false);
    });
    let mut f = filter();
    let mut cb = stream(vec![vhost, route], &preflight("https://a"));
    f.on_request_headers(&mut cb, true);
    assert_eq!(
      sent(&cb),
      pairs(&[
        (":status", "200"),
        ("access-control-allow-origin", "https://a"),
        ("access-control-allow-methods", "POST"),
        ("access-control-max-age", "1"),
      ])
    );
  }

  #[test]
  fn the_most_specific_policy_enables_the_filter_or_its_shadow() {
    let disabled = policy(|p| p.filter_enabled = percent(0));
    let mut f = filter();
    let mut cb = stream(
      vec![allowing("https://a"), disabled],
      &preflight("https://a"),
    );
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert!(cb.sent.is_empty());

    let shadow = policy(|p| {
      p.filter_enabled = percent(0);
      p.shadow_enabled = percent(100);
    });
    let mut f = filter();
    let mut cb = stream(vec![allowing("https://a"), shadow], &preflight("https://a"));
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert!(cb.sent.is_empty());
    assert_eq!(respond(&mut *f, &mut cb), pairs(&[(":status", "200")]));

    let unset_default = policy(|p| {
      p.filter_enabled = Some(RuntimeFractionalPercent::default());
    });
    let mut f = filter();
    let mut cb = stream(
      vec![allowing("https://a"), unset_default],
      &preflight("https://a"),
    );
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    let enabled = policy(|p| p.filter_enabled = percent(100));
    let mut f = filter();
    let mut cb = stream(
      vec![allowing("https://a"), enabled],
      &preflight("https://a"),
    );
    assert_eq!(
      f.on_request_headers(&mut cb, true),
      HeadersStatus::StopIteration
    );
  }

  #[test]
  fn an_origin_is_allowed_as_by_each_matcher_in_turn() {
    use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
    let matcher = |pattern: MatchPattern, ignore_case: bool| {
      with(|m: &mut Matcher| {
        m.match_pattern = Some(pattern);
        m.ignore_case = ignore_case;
      })
    };
    let lists = [
      vec![],
      vec![exact("https://a"), exact("https://b")],
      vec![exact("https://a"), exact("*")],
      vec![matcher(MatchPattern::Exact("https://A".to_string()), true)],
      vec![
        exact("https://a"),
        matcher(MatchPattern::Prefix("https://p.".to_string()), false),
        matcher(MatchPattern::Suffix(".example".to_string()), false),
      ],
      vec![matcher(MatchPattern::Prefix(String::new()), false)],
      vec![matcher(MatchPattern::Contains("*".to_string()), false)],
      (0 .. 300)
        .map(|i| exact(&format!("https://o{i}")))
        .collect(),
    ];
    let origins = [
      "https://a",
      "https://A",
      "https://b",
      "https://c",
      "https://p.x",
      "https://x.example",
      "https://o299",
      "https://o300",
      "*",
      "",
    ];
    for (i, list) in lists.iter().enumerate() {
      let each: Vec<StringMatcher> = list
        .iter()
        .map(|m| StringMatcher::new(m).unwrap())
        .collect();
      let all = Origins::new(list).unwrap();
      assert_eq!(all.is_empty(), list.is_empty(), "list {i}");
      for origin in origins {
        let origin = origin.as_bytes();
        let expected = each.iter().any(|m| m.matches(b"*") || m.matches(origin));
        assert_eq!(all.allow(origin), expected, "list {i}, {origin:?}");
      }
    }
  }

  #[test]
  fn origins_are_counted() {
    use crate::config_env::scoped;
    use crate::config_env::tests::FakeConfigEnv;
    use crate::downstream::tests::FakeConnection;
    let mut env = FakeConfigEnv::default();
    let ctx = FactoryContext {
      stat_prefix: "ingress",
      ..FactoryContext::default()
    };
    let factory = scoped(&mut env, || new_factory(&ctx, &[]).unwrap());
    let names: Vec<_> = env.defined.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
      names,
      [
        "http.ingress.cors.origin_valid",
        "http.ingress.cors.origin_invalid"
      ]
    );
    let mut c = FakeConnection::default();
    crate::downstream::scoped(&mut c, || {
      for origin in ["https://a", "https://b", "https://a"] {
        let mut cb = stream(vec![allowing("https://a")], &[("origin", origin)]);
        factory.create().on_request_headers(&mut cb, true);
      }
    });
    let ids: Vec<usize> = c.metrics.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[0], ids[2]);
    assert_ne!(ids[0], ids[1]);
  }

  #[test]
  fn invalid_configurations_are_rejected() {
    assert!(new_factory(&FactoryContext::default(), b"\xff").is_err());
    assert!(new_route_config(b"\xff").is_err());
    let bad = with(|p: &mut CorsPolicy| p.allow_origin_string_match = vec![Matcher::default()]);
    assert!(new_route_config(&bad.encode_to_vec()).is_err());
  }
}
