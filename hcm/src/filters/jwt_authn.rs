//! Envoy's JWT authentication filter (`envoy.filters.http.jwt_authn`): requests must carry JWTs
//! that the providers of their requirement verify.

mod jwks;
mod jwt;
#[cfg(test)]
mod tests;
mod verifier;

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
use crate::router::matcher::{
  headers_match,
  query_params,
  HeaderMatcher,
  QueryParameterMatcher,
  StringMatcher,
};
use crate::router::RouteConfig;
use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
use envoy_types::pb::envoy::config::route::v3::RouteMatch;
use envoy_types::pb::envoy::extensions::filters::http::jwt_authn::v3 as pb;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
use jwt::Status;
use pb::jwt_provider::{Algorithm, JwksSourceSpecifier};
use pb::per_route_config::RequirementSpecifier;
use pb::requirement_rule::RequirementType;
use pb::{JwtAuthentication, JwtProvider, PerRouteConfig};
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use verifier::{Cache, Context, Extractor, Lifetime, Provider, Providers, Stats, Verifier};

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig";

/// The dynamic metadata namespace of the extracted data.
const METADATA_NAMESPACE: &str = "envoy.filters.http.jwt_authn";

/// The path matcher of a `RequirementRule`: `Matcher`.
enum PathMatch {
  /// The path, without its query and fragment, must match.
  Path(StringMatcher),
  /// `path_separated_prefix`, with the prefix's length.
  SeparatedPrefix(StringMatcher, usize),
  Template(Box<crate::router::uri_template::PathTemplate>),
  Connect,
}

struct RuleMatcher {
  path: PathMatch,
  headers: Vec<HeaderMatcher>,
  query_parameters: Vec<QueryParameterMatcher>,
}

/// `PathUtil::removeQueryAndFragment`.
fn without_query(path: &[u8]) -> &[u8] {
  &path[.. path
    .iter()
    .position(|&c| c == b'?' || c == b'#')
    .unwrap_or(path.len())]
}

impl RuleMatcher {
  fn new(m: &RouteMatch) -> Result<Self, String> {
    let ignore_case = m.case_sensitive.as_ref().is_some_and(|v| !v.value);
    let string = |pattern: MatchPattern| {
      StringMatcher::new(&crate::with(|s: &mut StringMatcherProto| {
        s.match_pattern = Some(pattern);
        s.ignore_case = ignore_case;
      }))
    };
    let path = match &m.path_specifier {
      Some(PathSpecifier::Prefix(p)) => PathMatch::Path(string(MatchPattern::Prefix(p.clone()))?),
      Some(PathSpecifier::Path(p)) => PathMatch::Path(string(MatchPattern::Exact(p.clone()))?),
      Some(PathSpecifier::SafeRegex(r)) => PathMatch::Path(StringMatcher::new(&crate::with(
        |s: &mut StringMatcherProto| s.match_pattern = Some(MatchPattern::SafeRegex(r.clone())),
      ))?),
      Some(PathSpecifier::PathSeparatedPrefix(p)) => {
        if p.len() < 2 || p.contains(['?', '#']) || p.ends_with('/') {
          return Err(format!("path_separated_prefix '{p}' is invalid"));
        }
        PathMatch::SeparatedPrefix(string(MatchPattern::Prefix(p.clone()))?, p.len())
      },
      Some(PathSpecifier::ConnectMatcher(_)) => PathMatch::Connect,
      Some(PathSpecifier::PathMatchPolicy(p)) => {
        PathMatch::Template(Box::new(crate::router::uri_template::PathTemplate::new(p)?))
      },
      _ => return Err("match: path_specifier is required".to_string()),
    };
    Ok(Self {
      path,
      headers: m
        .headers
        .iter()
        .map(HeaderMatcher::new)
        .collect::<Result<_, _>>()?,
      query_parameters: m
        .query_parameters
        .iter()
        .map(QueryParameterMatcher::new)
        .collect::<Result<_, _>>()?,
    })
  }

  /// `Matcher::matches`.
  fn matches(&self, h: &HeaderMap) -> bool {
    let base = || {
      headers_match(&self.headers, h)
        && (self.query_parameters.is_empty() || {
          let params = query_params(h.get(b":path").unwrap_or_default());
          self.query_parameters.iter().all(|m| m.matches(&params))
        })
    };
    let path = h.get(b":path");
    match &self.path {
      PathMatch::Path(m) => base() && m.matches(without_query(path.unwrap_or_default())),
      PathMatch::SeparatedPrefix(m, len) => {
        let p = without_query(path.unwrap_or_default());
        base() && p.len() >= *len && m.matches(p) && (p.len() == *len || p[*len] == b'/')
      },
      PathMatch::Template(t) => {
        base()
          && t.matches(&String::from_utf8_lossy(without_query(
            path.unwrap_or_default(),
          )))
      },
      PathMatch::Connect => h.get(b":method") == Some(b"CONNECT") && base(),
    }
  }
}

struct Config {
  providers: Providers,
  stats: Stats,
  /// Every provider's payload and claim headers.
  sanitizer: Option<Extractor>,
  rules: Vec<(RuleMatcher, Option<Verifier>)>,
  filter_state: Option<(String, HashMap<String, Verifier>)>,
  by_name: BTreeMap<String, Verifier>,
  bypass_cors_preflight: bool,
  strip_failure_response: bool,
}

/// `PerRouteFilterConfig`.
enum PerRoute {
  Disabled,
  Requirement(String),
}

fn provider(name: &str, p: &JwtProvider) -> Result<Provider, String> {
  let invalid = |e: String| format!("Provider '{name}' {e}");
  for c in &p.claim_to_headers {
    if c.claim_name.is_empty() == c.claim_path.is_empty() {
      return Err(format!(
        "Provider '{name}' has a claim_to_headers entry for header '{}' which does not set \
         exactly one of claim_name and claim_path",
        c.header_name
      ));
    }
    if c.header_name.is_empty() {
      return Err(invalid(
        "claim_to_headers: header_name is required".to_string(),
      ));
    }
  }
  let jwks = match &p.jwks_source_specifier {
    Some(JwksSourceSpecifier::LocalJwks(source)) => {
      let data = crate::data_source::read(source, true, 0).map_err(invalid)?;
      if data.is_empty() {
        None
      } else {
        Some(jwks::Jwks::parse(&data).map_err(|s| {
          format!(
            "Provider '{name}' in jwt_authn config has invalid local jwks: {}",
            s.message()
          )
        })?)
      }
    },
    Some(JwksSourceSpecifier::RemoteJwks(_)) => {
      return Err(invalid(
        "has remote_jwks, which is not supported yet".to_string(),
      ));
    },
    _ => return Err(invalid("has no jwks_source_specifier".to_string())),
  };
  let lifetime = match &p.max_lifetime {
    Some(d) => Lifetime::Max(i128::from(d.seconds) * 1_000_000_000 + i128::from(d.nanos)),
    None if p.require_expiration => Lifetime::Expiring,
    None => Lifetime::Any,
  };
  let lower = |s: &str| s.to_ascii_lowercase().into_bytes();
  Ok(Provider {
    issuer: p.issuer.clone(),
    audiences: jwt::CheckAudience::new(&p.audiences),
    allowed_algorithms: p
      .allowed_algorithms
      .iter()
      .filter_map(|a| Algorithm::try_from(*a).ok())
      .map(|a| match a {
        Algorithm::Eddsa => "EdDSA".to_string(),
        a => a.as_str_name().to_string(),
      })
      .collect(),
    subjects: p
      .subjects
      .as_ref()
      .map(StringMatcher::new)
      .transpose()
      .map_err(|e| invalid(format!("subjects: {e}")))?,
    lifetime,
    jwks,
    forward: p.forward,
    forward_payload_header: lower(&p.forward_payload_header),
    pad_forward_payload_header: p.pad_forward_payload_header,
    payload_in_metadata: p.payload_in_metadata.clone(),
    space_delimited_claims: p
      .normalize_payload_in_metadata
      .as_ref()
      .map(|n| n.space_delimited_claims.clone())
      .unwrap_or_default(),
    header_in_metadata: p.header_in_metadata.clone(),
    failed_status_in_metadata: p.failed_status_in_metadata.clone(),
    clock_skew_seconds: u64::from(p.clock_skew_seconds),
    cache: p
      .jwt_cache_config
      .as_ref()
      .map(|c| Cache::new(c.jwt_cache_size, c.jwt_max_token_size)),
    claim_to_headers: p
      .claim_to_headers
      .iter()
      .map(|c| {
        let path = if c.claim_path.is_empty() {
          c.claim_name.split('.').map(str::to_string).collect()
        } else {
          c.claim_path.iter().map(|s| s.key.clone()).collect()
        };
        (path, lower(&c.header_name))
      })
      .collect(),
    clear_route_cache: p.clear_route_cache,
    from_headers: p
      .from_headers
      .iter()
      .map(|h| (lower(&h.name), h.value_prefix.clone().into_bytes()))
      .collect(),
    from_params: p.from_params.clone(),
    from_cookies: p.from_cookies.clone(),
  })
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = JwtAuthentication::decode(config).map_err(|e| e.to_string())?;
  let mut by_name = BTreeMap::new();
  for (name, p) in &c.providers {
    by_name.insert(name.clone(), provider(name, p)?);
  }
  let providers = Providers { by_name };
  let sanitizer =
    (!providers.by_name.is_empty()).then(|| Extractor::new(providers.by_name.values()));
  let mut requirements = BTreeMap::new();
  for (name, r) in &c.requirement_map {
    requirements.insert(name.clone(), Verifier::new(r, &providers)?);
  }
  let names = requirements.keys().cloned().collect::<Vec<_>>().join(",");
  let mut rules = Vec::new();
  for rule in &c.rules {
    let m = rule.r#match.as_ref().ok_or("rules: match is required")?;
    let verifier = match &rule.requirement_type {
      Some(RequirementType::Requires(r)) => Some(Verifier::new(r, &providers)?),
      Some(RequirementType::RequirementName(name)) => {
        let r = c.requirement_map.get(name).ok_or_else(|| {
          format!("Wrong requirement_name: {name}. It should be one of [{names}]")
        })?;
        Some(Verifier::new(r, &providers)?)
      },
      _ => None,
    };
    rules.push((RuleMatcher::new(m)?, verifier));
  }
  let filter_state = match &c.filter_state_rules {
    Some(f) => {
      if f.name.is_empty() {
        return Err("filter_state_rules: name is required".to_string());
      }
      let mut verifiers = HashMap::new();
      for (value, r) in &f.requires {
        verifiers.insert(value.clone(), Verifier::new(r, &providers)?);
      }
      Some((f.name.clone(), verifiers))
    },
    None => None,
  };
  let counter = |name: &str| ctx.counter(&format!("jwt_authn.{}{name}", c.stat_prefix));
  for name in ["jwks_fetch_success", "jwks_fetch_failed"] {
    counter(name);
  }
  Ok(Box::new(Factory(Arc::new(Config {
    providers,
    stats: Stats {
      allowed: counter("allowed"),
      cors_preflight_bypassed: counter("cors_preflight_bypassed"),
      denied: counter("denied"),
      jwt_cache_hit: counter("jwt_cache_hit"),
      jwt_cache_miss: counter("jwt_cache_miss"),
    },
    sanitizer,
    rules,
    filter_state,
    by_name: requirements,
    bypass_cors_preflight: c.bypass_cors_preflight,
    strip_failure_response: c.strip_failure_response,
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = PerRouteConfig::decode(config).map_err(|e| e.to_string())?;
  let per_route = match c.requirement_specifier {
    Some(RequirementSpecifier::Disabled(true)) => PerRoute::Disabled,
    Some(RequirementSpecifier::RequirementName(name)) => {
      if name.is_empty() {
        return Err("requirement_name: value length must be at least 1 characters".to_string());
      }
      PerRoute::Requirement(name)
    },
    Some(RequirementSpecifier::Disabled(false)) => {
      return Err("disabled: value must equal true".to_string());
    },
    _ => return Err("requirement_specifier is required".to_string()),
  };
  Ok(Arc::new(per_route))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

/// `isCorsPreflightRequest`.
fn is_cors_preflight(h: &HeaderMap) -> bool {
  h.get(b":method") == Some(b"OPTIONS")
    && !h.get(b"origin").unwrap_or_default().is_empty()
    && !h
      .get(b"access-control-request-method")
      .unwrap_or_default()
      .is_empty()
}

/// `generateRcDetails`: whitespace becomes `_`.
fn details(message: &str) -> String {
  let message: String = message
    .chars()
    .map(|c| {
      if matches!(c, ' ' | '\t' | '\x0c' | '\x0b' | '\n' | '\r') {
        '_'
      } else {
        c
      }
    })
    .collect();
  format!("jwt_authn_access_denied{{{message}}}")
}

/// `Http::Utility::buildOriginalUri`, with the path cut at 256 bytes.
fn original_uri(h: &HeaderMap) -> Vec<u8> {
  let Some(path) = h.get(b":path") else {
    return Vec::new();
  };
  let path = h.get(b"x-envoy-original-path").unwrap_or(path);
  let path = &path[.. path.len().min(256)];
  [
    h.get(b"x-forwarded-proto").unwrap_or_default(),
    b"://",
    h.get(b":authority").unwrap_or_default(),
    path,
  ]
  .concat()
}

impl Filter {
  /// `Filter::onComplete`.
  fn complete(&self, cb: &mut dyn FilterCallbacks, status: Status, uri: &[u8]) -> HeadersStatus {
    let c = &self.0;
    if status == Status::Ok {
      c.stats.allowed.inc();
      return HeadersStatus::Continue;
    }
    c.stats.denied.inc();
    let status_code = if status == Status::JwtAudienceNotAllowed {
      403
    } else {
      401
    };
    let mut reply = LocalReply {
      status: status_code,
      details: details(status.message()),
      ..LocalReply::default()
    };
    if !c.strip_failure_response {
      reply.body = status.message().as_bytes().to_vec();
      let mut value = [b"Bearer realm=\"", uri, b"\""].concat();
      if status != Status::JwtMissed {
        value.extend_from_slice(b", error=\"invalid_token\"");
      }
      reply.remove_headers.push(b"www-authenticate".to_vec());
      reply.headers.push((b"www-authenticate".to_vec(), value));
    }
    cb.send_local_reply(reply);
    HeadersStatus::StopIteration
  }

  /// `FilterConfig::findVerifier`.
  fn find_verifier(&self, cb: &dyn FilterCallbacks, h: &HeaderMap) -> Option<&Verifier> {
    let c = &self.0;
    if let Some((_, verifier)) = c.rules.iter().find(|(m, _)| m.matches(h)) {
      return verifier.as_ref();
    }
    let (name, verifiers) = c.filter_state.as_ref()?;
    if verifiers.is_empty() {
      return None;
    }
    let value = cb.filter_state()?.bytes(name)?;
    verifiers.get(String::from_utf8_lossy(&value).as_ref())
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let c = self.0.clone();
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    if let Some(s) = &c.sanitizer {
      if crate::runtime::feature(
        "envoy.reloadable_features.jwt_authn_sanitize_payload_headers_filter_wide",
      ) {
        s.sanitize(h);
      }
    }
    if c.bypass_cors_preflight && is_cors_preflight(h) {
      c.stats.cors_preflight_bypassed.inc();
      return self.complete(cb, Status::Ok, b"");
    }
    let h = h.clone();
    let route = cb.route_config();
    let verifier = match route.as_ref().and_then(|r| r.downcast_ref::<PerRoute>()) {
      Some(PerRoute::Disabled) => None,
      Some(PerRoute::Requirement(name)) => match c.by_name.get(name) {
        Some(v) => Some(v),
        None => {
          let names = c.by_name.keys().cloned().collect::<Vec<_>>().join(",");
          let message = format!("Wrong requirement_name: {name}. It should be one of [{names}]");
          c.stats.denied.inc();
          cb.send_local_reply(LocalReply {
            status: 403,
            body: if c.strip_failure_response {
              Vec::new()
            } else {
              format!("Failed JWT authentication: {message}").into_bytes()
            },
            details: details(&message),
            ..LocalReply::default()
          });
          return HeadersStatus::StopIteration;
        },
      },
      None => self.find_verifier(cb, &h),
    };
    let Some(verifier) = verifier else {
      return self.complete(cb, Status::Ok, b"");
    };
    let uri = original_uri(&h);
    let now_ms = cb.stream_info().map_or(0, |i| i.now_ms);
    let status = verifier.verify(&mut Context::new(cb, &c.providers, &c.stats, now_ms));
    self.complete(cb, status, &uri)
  }
}
