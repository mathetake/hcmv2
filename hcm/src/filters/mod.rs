//! The HTTP filters HCM v2 can run, by the type URL of their `typed_config`.

pub mod adaptive_concurrency;
pub mod admission_control;
pub mod alternate_protocols_cache;
pub mod api_key_auth;
pub mod aws_request_signing;
pub mod bandwidth_limit;
pub mod basic_auth;
pub mod buffer;
pub mod composite;
pub mod compressor;
pub mod cors;
pub mod credential_injector;
pub mod csrf;
pub mod custom_response;
pub mod decompressor;
pub mod dynamic_modules;
pub mod ext_authz;
pub mod ext_proc;
pub mod fault;
pub mod geoip;
pub mod global_ratelimit;
mod grpc;
pub mod grpc_http1_bridge;
pub mod grpc_json_transcoder;
pub mod grpc_stats;
pub mod grpc_web;
pub mod header_mutation;
pub mod header_to_metadata;
pub mod health_check;
pub mod ip_tagging;
pub mod jwt_authn;
pub mod kill_request;
pub mod local_ratelimit;
pub mod lua;
pub mod match_delegate;
pub mod oauth2;
pub mod rate_limit;
pub mod rate_limit_quota;
pub mod rbac;
pub mod set_metadata;
pub mod stateful_session;
pub mod stream_rate_limiter;
#[cfg(test)]
mod testing;

use crate::config::HttpFilter;
use crate::filter::HttpFilterFactory;
use crate::metrics::{Counter, Gauge};
use crate::router::per_filter::type_name;
use crate::router::RouteConfig;

/// What a filter's factory may use while Envoy creates the connection manager's configuration.
#[derive(Debug, Clone, Copy, Default)]
pub struct FactoryContext<'a> {
  /// The connection manager's `stat_prefix`.
  pub stat_prefix: &'a str,
  /// The filter's configured `name`, as `filterConfigName` gives it.
  pub filter_name: &'a str,
  /// The local node's cluster, as `LocalInfo::clusterName` gives it.
  pub local_cluster: &'a str,
}

impl FactoryContext<'_> {
  /// Defines the counter `http.<stat_prefix>.<name>`, as Envoy names the stats of HTTP filters.
  pub fn counter(&self, name: &str) -> Counter {
    Counter::define(&format!("http.{}.{name}", self.stat_prefix))
  }

  /// Defines the gauge `http.<stat_prefix>.<name>`.
  pub fn gauge(&self, name: &str) -> Gauge {
    Gauge::define(&format!("http.{}.{name}", self.stat_prefix))
  }
}

/// `Http::Utility::buildOriginalUri`, with the path cut at 256 bytes.
pub(crate) fn original_uri(h: &crate::headers::HeaderMap) -> Vec<u8> {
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

/// `Base64::decodeWithoutPadding`: up to two trailing `=` dropped, then standard base64 without
/// padding whose unused bits are 0. Nothing for an empty result.
pub(crate) fn decode_without_padding(v: &[u8]) -> Option<Vec<u8>> {
  use base64::Engine;
  let v = v.strip_suffix(b"=").unwrap_or(v);
  let v = v.strip_suffix(b"=").unwrap_or(v);
  base64::engine::general_purpose::STANDARD_NO_PAD
    .decode(v)
    .ok()
    .filter(|d| !d.is_empty())
}

type NewFactory = fn(&FactoryContext, &[u8]) -> Result<Box<dyn HttpFilterFactory>, String>;
type NewRouteConfig = fn(&[u8]) -> Result<RouteConfig, String>;

const FILTERS: &[(&str, NewFactory)] = &[
  (dynamic_modules::TYPE_URL, |_, c| {
    dynamic_modules::new_factory(c)
  }),
  (
    adaptive_concurrency::TYPE_URL,
    adaptive_concurrency::new_factory,
  ),
  (admission_control::TYPE_URL, admission_control::new_factory),
  (alternate_protocols_cache::TYPE_URL, |_, c| {
    alternate_protocols_cache::new_factory(c)
  }),
  (api_key_auth::TYPE_URL, api_key_auth::new_factory),
  (bandwidth_limit::TYPE_URL, bandwidth_limit::new_factory),
  (basic_auth::TYPE_URL, basic_auth::new_factory),
  (stateful_session::TYPE_URL, stateful_session::new_factory),
  (
    aws_request_signing::TYPE_URL,
    aws_request_signing::new_factory,
  ),
  (buffer::TYPE_URL, |_, c| buffer::new_factory(c)),
  (composite::TYPE_URL, composite::new_factory),
  (compressor::TYPE_URL, compressor::new_factory),
  (decompressor::TYPE_URL, decompressor::new_factory),
  (ip_tagging::TYPE_URL, ip_tagging::new_factory),
  (set_metadata::TYPE_URL, set_metadata::new_factory),
  (
    credential_injector::TYPE_URL,
    credential_injector::new_factory,
  ),
  (cors::TYPE_URL, cors::new_factory),
  (csrf::TYPE_URL, csrf::new_factory),
  (custom_response::TYPE_URL, custom_response::new_factory),
  (ext_authz::TYPE_URL, ext_authz::new_factory),
  (ext_proc::TYPE_URL, ext_proc::new_factory),
  (fault::TYPE_URL, fault::new_factory),
  (geoip::TYPE_URL, geoip::new_factory),
  (global_ratelimit::TYPE_URL, global_ratelimit::new_factory),
  (grpc_stats::TYPE_URL, |_, c| grpc_stats::new_factory(c)),
  (
    grpc_json_transcoder::TYPE_URL,
    grpc_json_transcoder::new_factory,
  ),
  (grpc_http1_bridge::TYPE_URL, |_, c| {
    grpc_http1_bridge::new_factory(c)
  }),
  (grpc_web::TYPE_URL, |_, c| grpc_web::new_factory(c)),
  (header_mutation::TYPE_URL, |_, c| {
    header_mutation::new_factory(c)
  }),
  (header_to_metadata::TYPE_URL, |_, c| {
    header_to_metadata::new_factory(c)
  }),
  (health_check::TYPE_URL, health_check::new_factory),
  (jwt_authn::TYPE_URL, jwt_authn::new_factory),
  (kill_request::TYPE_URL, |_, c| kill_request::new_factory(c)),
  (local_ratelimit::TYPE_URL, |_, c| {
    local_ratelimit::new_factory(c)
  }),
  (lua::TYPE_URL, lua::new_factory),
  (match_delegate::TYPE_URL, match_delegate::new_factory),
  (oauth2::TYPE_URL, oauth2::new_factory),
  (rate_limit_quota::TYPE_URL, rate_limit_quota::new_factory),
  (rbac::TYPE_URL, rbac::new_factory),
];

/// The filters' route configurations, by the type URL of their `typed_per_filter_config`.
const ROUTE_CONFIGS: &[(&str, NewRouteConfig)] = &[
  (
    dynamic_modules::ROUTE_TYPE_URL,
    dynamic_modules::new_route_config,
  ),
  (api_key_auth::ROUTE_TYPE_URL, api_key_auth::new_route_config),
  (
    bandwidth_limit::ROUTE_TYPE_URL,
    bandwidth_limit::new_route_config,
  ),
  (basic_auth::ROUTE_TYPE_URL, basic_auth::new_route_config),
  (
    stateful_session::ROUTE_TYPE_URL,
    stateful_session::new_route_config,
  ),
  (
    aws_request_signing::ROUTE_TYPE_URL,
    aws_request_signing::new_route_config,
  ),
  (buffer::ROUTE_TYPE_URL, buffer::new_route_config),
  (composite::ROUTE_TYPE_URL, composite::new_route_config),
  (compressor::ROUTE_TYPE_URL, compressor::new_route_config),
  (set_metadata::TYPE_URL, set_metadata::new_route_config),
  (cors::ROUTE_TYPE_URL, cors::new_route_config),
  (csrf::ROUTE_TYPE_URL, csrf::new_route_config),
  (custom_response::TYPE_URL, custom_response::new_route_config),
  (jwt_authn::ROUTE_TYPE_URL, jwt_authn::new_route_config),
  (kill_request::TYPE_URL, kill_request::new_route_config),
  (ext_authz::ROUTE_TYPE_URL, ext_authz::new_route_config),
  (ext_proc::ROUTE_TYPE_URL, ext_proc::new_route_config),
  (fault::ROUTE_TYPE_URL, fault::new_route_config),
  (
    global_ratelimit::ROUTE_TYPE_URL,
    global_ratelimit::new_route_config,
  ),
  (
    grpc_json_transcoder::TYPE_URL,
    grpc_json_transcoder::new_route_config,
  ),
  (
    header_mutation::ROUTE_TYPE_URL,
    header_mutation::new_route_config,
  ),
  (
    header_to_metadata::ROUTE_TYPE_URL,
    header_to_metadata::new_route_config,
  ),
  (
    local_ratelimit::ROUTE_TYPE_URL,
    local_ratelimit::new_route_config,
  ),
  (lua::ROUTE_TYPE_URL, lua::new_route_config),
  (
    match_delegate::ROUTE_TYPE_URL,
    match_delegate::new_route_config,
  ),
  (oauth2::ROUTE_TYPE_URL, oauth2::new_route_config),
  (
    rate_limit_quota::ROUTE_TYPE_URL,
    rate_limit_quota::new_route_config,
  ),
  (rbac::ROUTE_TYPE_URL, rbac::new_route_config),
];

/// Creates the factory of a configured filter, or `None` for an optional filter of an unknown
/// type, which Envoy skips too. Must be called on the main thread.
pub fn new_factory(
  ctx: &FactoryContext,
  filter: &HttpFilter,
) -> Result<Option<Box<dyn HttpFilterFactory>>, String> {
  let name = type_name(&filter.type_url);
  let ctx = FactoryContext {
    filter_name: &filter.name,
    ..*ctx
  };
  match FILTERS.iter().find(|(t, _)| type_name(t) == name) {
    Some((_, new)) => new(&ctx, &filter.config)
      .map(Some)
      .map_err(|e| format!("HTTP filter '{}': {e}", filter.name)),
    None if filter.is_optional => Ok(None),
    None => Err(format!(
      "HTTP filter '{}': no implementation for type URL '{}'",
      filter.name, filter.type_url
    )),
  }
}

/// Creates the factory of a filter that another filter runs, as the composite filter and an
/// `ExtensionWithMatcher` do, with Envoy's errors.
pub fn factory_of(
  ctx: &FactoryContext,
  config: &envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig,
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let (type_url, value) = match config.typed_config.as_ref() {
    Some(any) => (any.type_url.as_str(), &any.value[..]),
    None => ("", &[][..]),
  };
  let name = type_name(type_url);
  match FILTERS
    .iter()
    .find(|(t, _)| !name.is_empty() && type_name(t) == name)
  {
    Some((_, new)) => new(ctx, value),
    None => Err(crate::router::match_tree::unknown_extension_of(
      &config.name,
      type_url,
    )),
  }
}

/// Creates a filter's route configuration from a `typed_per_filter_config` value of the type
/// named `type_name`, or `None` if no filter has route configurations of that type. Must be
/// called on the main thread.
pub fn new_route_config(type_name_: &str, value: &[u8]) -> Option<Result<RouteConfig, String>> {
  ROUTE_CONFIGS
    .iter()
    .find(|(t, _)| type_name(t) == type_name_)
    .map(|(_, new)| new(value))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn filter(type_url: &str, is_optional: bool) -> HttpFilter {
    HttpFilter {
      name: "f".to_string(),
      type_url: type_url.to_string(),
      config: b"\xff".to_vec(),
      is_optional,
      disabled: false,
    }
  }

  #[test]
  fn unknown_types_are_rejected_unless_optional() {
    let e = new_factory(
      &FactoryContext::default(),
      &filter("type.googleapis.com/x.Y", false),
    )
    .err()
    .unwrap();
    assert_eq!(
      e,
      "HTTP filter 'f': no implementation for type URL 'type.googleapis.com/x.Y'"
    );
    assert!(new_factory(
      &FactoryContext::default(),
      &filter("type.googleapis.com/x.Y", true)
    )
    .unwrap()
    .is_none());
  }

  #[test]
  fn types_match_by_name() {
    let mut f = filter(
      "example.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter",
      false,
    );
    let e = new_factory(&FactoryContext::default(), &f).err().unwrap();
    assert!(e.starts_with("HTTP filter 'f': invalid"), "{e}");
    f.type_url = "envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterX".into();
    assert!(new_factory(&FactoryContext::default(), &f)
      .err()
      .unwrap()
      .contains("no implementation"));
  }

  #[test]
  fn route_configs_are_found_by_type_name() {
    assert!(new_route_config("x.Y", b"").is_none());
    let e = new_route_config(
      "envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute",
      b"\xff",
    )
    .unwrap()
    .err()
    .unwrap();
    assert!(e.starts_with("invalid DynamicModuleFilterPerRoute"), "{e}");
  }

  #[test]
  fn filters_count_under_the_stat_prefix() {
    use crate::config_env::scoped;
    use crate::config_env::tests::FakeConfigEnv;
    use crate::downstream::tests::FakeConnection;
    use crate::metrics::{Kind, Update};
    let ctx = FactoryContext {
      stat_prefix: "ingress",
      ..FactoryContext::default()
    };
    let mut env = FakeConfigEnv::default();
    let counter = scoped(&mut env, || ctx.counter("f.count"));
    assert_eq!(
      env.defined,
      [(Kind::Counter, "http.ingress.f.count".to_string())]
    );
    let undefined = ctx.counter("f.other");
    let mut c = FakeConnection::default();
    crate::downstream::scoped(&mut c, || {
      counter.inc();
      undefined.inc();
    });
    assert_eq!(c.metrics.len(), 1);
    assert_eq!(c.metrics[0].1, Update::Increment(1));
  }

  #[test]
  fn filters_learn_their_configured_name() {
    use envoy_types::pb::envoy::extensions::filters::http::fault::v3::fault_abort::ErrorType;
    use envoy_types::pb::envoy::extensions::filters::http::fault::v3::{FaultAbort, HttpFault};
    use envoy_types::pb::envoy::r#type::v3::FractionalPercent;
    use prost::Message;
    let config = crate::with(|c: &mut HttpFault| {
      c.abort = Some(crate::with(|a: &mut FaultAbort| {
        a.error_type = Some(ErrorType::HttpStatus(503));
        a.percentage = Some(crate::with(|p: &mut FractionalPercent| p.numerator = 100));
      }));
    });
    let f = HttpFilter {
      name: "my-fault".to_string(),
      type_url: fault::TYPE_URL.to_string(),
      config: config.encode_to_vec(),
      is_optional: false,
      disabled: false,
    };
    let factory = new_factory(&FactoryContext::default(), &f)
      .unwrap()
      .unwrap();
    let mut cb = testing::FakeCallbacks::default();
    factory.create().on_request_headers(&mut cb, true);
    assert!(cb.dynamic_metadata.filter_metadata.contains_key("my-fault"));
  }

  #[test]
  fn errors_name_the_filter() {
    let e = new_factory(
      &FactoryContext::default(),
      &filter(dynamic_modules::TYPE_URL, false),
    )
    .err()
    .unwrap();
    assert!(e.starts_with("HTTP filter 'f': invalid"), "{e}");
  }
}
