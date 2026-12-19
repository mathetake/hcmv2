//! The deprecated fields of Envoy's API. HCM v2 supports none of them: a configuration that sets
//! one that Envoy still acts on is rejected where it loads, naming the field, so that what the
//! field asked for is never silently left out. This is the only module that reads them.
#![allow(deprecated)]

use envoy_types::pb::envoy::config::core::v3::substitution_format_string::Format;
use envoy_types::pb::envoy::config::core::v3::{
  ApiVersion,
  HeaderValueOption,
  SubstitutionFormatString,
};
use envoy_types::pb::envoy::config::rbac::v3::permission::Rule;
use envoy_types::pb::envoy::config::rbac::v3::principal::Identifier;
use envoy_types::pb::envoy::config::rbac::v3::{Permission, Principal};
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::config::route::v3::rate_limit::action::ActionSpecifier;
use envoy_types::pb::envoy::config::route::v3::{HeaderMatcher, Route, RouteAction, VirtualHost};
use envoy_types::pb::envoy::extensions::access_loggers::file::v3::file_access_log::AccessLogFormat;
use envoy_types::pb::envoy::extensions::access_loggers::file::v3::FileAccessLog;
use envoy_types::pb::envoy::extensions::access_loggers::open_telemetry::v3 as otel;
use envoy_types::pb::envoy::extensions::common::matching::v3::ExtensionWithMatcher;
use envoy_types::pb::envoy::extensions::filters::http::compressor::v3::Compressor;
use envoy_types::pb::envoy::extensions::filters::http::dynamic_modules::v3 as modules;
use envoy_types::pb::envoy::extensions::filters::http::ext_authz::v3::ext_authz::Services;
use envoy_types::pb::envoy::extensions::filters::http::ext_authz::v3::ExtAuthz;
use envoy_types::pb::envoy::extensions::filters::http::local_ratelimit::v3::LocalRateLimit;
use envoy_types::pb::envoy::extensions::filters::http::ratelimit::v3::{
  RateLimit,
  RateLimitPerRoute,
};
use envoy_types::pb::envoy::extensions::filters::http::router::v3::Router;
use envoy_types::pb::envoy::extensions::filters::http::set_metadata::v3::Config as SetMetadata;
use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3 as hcm;
use envoy_types::pb::envoy::extensions::geoip_providers::common::v3::CommonGeoipProviderConfig;
use envoy_types::pb::envoy::r#type::matcher::v3::regex_matcher::EngineType;
use envoy_types::pb::envoy::r#type::matcher::v3::RegexMatcher;
use envoy_types::pb::envoy::service::auth::v3::{DeniedHttpResponse, OkHttpResponse};
use envoy_types::pb::xds::r#type::v3::cel_expression::ExprSpecifier;
use envoy_types::pb::xds::r#type::v3::CelExpression;
use otel::OpenTelemetryAccessLogConfig;

/// The router's `start_child_span`, which the HCM's `tracing.spawn_upstream_span` replaces.
pub fn router(r: &Router) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.filters.http.router.v3.Router.start_child_span",
    r.start_child_span,
  )])
}

/// A CEL expression's `parsed_expr` and `checked_expr`, which `cel_expr_parsed` and
/// `cel_expr_checked` replace. Envoy reads them only when it has neither of those.
pub fn cel_expression(e: &CelExpression) -> Result<(), String> {
  const EXPRESSION: &str = "xds.type.v3.CelExpression";
  match &e.expr_specifier {
    Some(ExprSpecifier::ParsedExpr(_)) => Err(unsupported(&format!("{EXPRESSION}.parsed_expr"))),
    Some(ExprSpecifier::CheckedExpr(_)) => Err(unsupported(&format!("{EXPRESSION}.checked_expr"))),
    Some(_) | None => Ok(()),
  }
}

/// The error of a configuration that sets the deprecated `field`, named as in Envoy's API.
pub fn unsupported(field: &str) -> String {
  format!("{field} is deprecated and HCM v2 does not support it")
}

/// Rejects the first of `fields` that is set.
fn reject(fields: &[(&str, bool)]) -> Result<(), String> {
  match fields.iter().find(|(_, set)| *set) {
    Some((field, _)) => Err(unsupported(field)),
    None => Ok(()),
  }
}

/// `access_log_flush_interval` and `flush_access_log_on_new_request`, which `access_log_options`
/// replaces, and the HTTP/2 options' `stream_error_on_invalid_http_messaging`, which
/// `override_stream_error_on_invalid_http_message` replaces.
pub fn http_connection_manager(c: &hcm::HttpConnectionManager) -> Result<(), String> {
  const HCM: &str =
    "envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
  reject(&[
    (
      &format!("{HCM}.access_log_flush_interval"),
      c.access_log_flush_interval.is_some(),
    ),
    (
      &format!("{HCM}.flush_access_log_on_new_request"),
      c.flush_access_log_on_new_request,
    ),
    (
      "envoy.config.core.v3.Http2ProtocolOptions.stream_error_on_invalid_http_messaging",
      c.http2_protocol_options
        .as_ref()
        .is_some_and(|o| o.stream_error_on_invalid_http_messaging),
    ),
  ])
}

/// `rate_limits`, which the rate limit filters' own replace, `cors`, which the CORS filter's
/// `typed_per_filter_config` replaces, and `per_request_buffer_limit_bytes`, which
/// `request_body_buffer_limit` replaces.
pub fn virtual_host(vh: &VirtualHost) -> Result<(), String> {
  const VH: &str = "envoy.config.route.v3.VirtualHost";
  reject(&[
    (&format!("{VH}.rate_limits"), !vh.rate_limits.is_empty()),
    (&format!("{VH}.cors"), vh.cors.is_some()),
    (
      &format!("{VH}.per_request_buffer_limit_bytes"),
      vh.per_request_buffer_limit_bytes.is_some(),
    ),
  ])
}

/// `per_request_buffer_limit_bytes`, which `request_body_buffer_limit` replaces.
pub fn route(r: &Route) -> Result<(), String> {
  reject(&[(
    "envoy.config.route.v3.Route.per_request_buffer_limit_bytes",
    r.per_request_buffer_limit_bytes.is_some(),
  )])
}

/// `rate_limits` and `include_vh_rate_limits`, which the rate limit filters' own replace, `cors`,
/// `max_grpc_timeout` and `grpc_timeout_offset`, which `max_stream_duration` replaces,
/// and `internal_redirect_action` and `max_internal_redirects`, which `internal_redirect_policy`
/// replaces.
pub fn route_action(ra: &RouteAction) -> Result<(), String> {
  const RA: &str = "envoy.config.route.v3.RouteAction";
  reject(&[
    (&format!("{RA}.rate_limits"), !ra.rate_limits.is_empty()),
    (
      &format!("{RA}.include_vh_rate_limits"),
      ra.include_vh_rate_limits.is_some(),
    ),
    (&format!("{RA}.cors"), ra.cors.is_some()),
    (
      &format!("{RA}.max_grpc_timeout"),
      ra.max_grpc_timeout.is_some(),
    ),
    (
      &format!("{RA}.grpc_timeout_offset"),
      ra.grpc_timeout_offset.is_some(),
    ),
    (
      &format!("{RA}.internal_redirect_action"),
      ra.internal_redirect_action != 0,
    ),
    (
      &format!("{RA}.max_internal_redirects"),
      ra.max_internal_redirects.is_some(),
    ),
  ])
}

/// `exact_match`, `safe_regex_match`, `prefix_match`, `suffix_match` and `contains_match`, which
/// `string_match` replaces.
pub fn header_matcher(m: &HeaderMatcher) -> Result<(), String> {
  let field = match &m.header_match_specifier {
    Some(HeaderMatchSpecifier::ExactMatch(_)) => "exact_match",
    Some(HeaderMatchSpecifier::SafeRegexMatch(_)) => "safe_regex_match",
    Some(HeaderMatchSpecifier::PrefixMatch(_)) => "prefix_match",
    Some(HeaderMatchSpecifier::SuffixMatch(_)) => "suffix_match",
    Some(HeaderMatchSpecifier::ContainsMatch(_)) => "contains_match",
    _ => return Ok(()),
  };
  Err(unsupported(&format!(
    "envoy.config.route.v3.HeaderMatcher.{field}"
  )))
}

/// `append`, which `append_action` replaces.
pub fn header_value_option(o: &HeaderValueOption) -> Result<(), String> {
  reject(&[(
    "envoy.config.core.v3.HeaderValueOption.append",
    o.append.is_some(),
  )])
}

/// The `max_program_size` of `google_re2`, a limit on the size of the program RE2 compiles a
/// regex to, which the `re2.max_program_size.error_level` runtime key replaces. A `google_re2`
/// without it says nothing: RE2 is the engine anyway.
pub fn regex_matcher(m: &RegexMatcher) -> Result<(), String> {
  reject(&[(
    "envoy.type.matcher.v3.RegexMatcher.GoogleRE2.max_program_size",
    matches!(&m.engine_type, Some(EngineType::GoogleRe2(e)) if e.max_program_size.is_some()),
  )])
}

/// `text_format`, which `text_format_source` replaces.
pub fn substitution_format(f: &SubstitutionFormatString) -> Result<(), String> {
  reject(&[(
    "envoy.config.core.v3.SubstitutionFormatString.text_format",
    matches!(f.format, Some(Format::TextFormat(_))),
  )])
}

/// `format`, `json_format` and `typed_json_format`, which `log_format` replaces.
pub fn file_access_log(c: &FileAccessLog) -> Result<(), String> {
  let field = match &c.access_log_format {
    Some(AccessLogFormat::Format(_)) => "format",
    Some(AccessLogFormat::JsonFormat(_)) => "json_format",
    Some(AccessLogFormat::TypedJsonFormat(_)) => "typed_json_format",
    _ => return Ok(()),
  };
  Err(unsupported(&format!(
    "envoy.extensions.access_loggers.file.v3.FileAccessLog.{field}"
  )))
}

/// The OpenTelemetry access log's `common_config`, which `grpc_service` and its own fields replace.
pub fn open_telemetry_access_log(c: &OpenTelemetryAccessLogConfig) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.access_loggers.open_telemetry.v3.OpenTelemetryAccessLogConfig.common_config",
    c.common_config.is_some(),
  )])
}

/// The `dynamic_metadata` action, which `metadata` replaces.
pub fn rate_limit_action(a: &ActionSpecifier) -> Result<(), String> {
  reject(&[(
    "envoy.config.route.v3.RateLimit.Action.dynamic_metadata",
    matches!(a, ActionSpecifier::DynamicMetadata(_)),
  )])
}

/// `stage`, which picked among the route's and virtual host's `rate_limits`.
pub fn rate_limit_filter(c: &RateLimit) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.filters.http.ratelimit.v3.RateLimit.stage",
    c.stage != 0,
  )])
}

/// `vh_rate_limits` and `override_option`, which said how the route's and virtual host's
/// `rate_limits` are taken.
pub fn rate_limit_per_route(c: &RateLimitPerRoute) -> Result<(), String> {
  const M: &str = "envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute";
  reject(&[
    (&format!("{M}.vh_rate_limits"), c.vh_rate_limits != 0),
    (&format!("{M}.override_option"), c.override_option != 0),
  ])
}

/// `stage` and `vh_rate_limits`, likewise.
pub fn local_rate_limit(c: &LocalRateLimit) -> Result<(), String> {
  const M: &str = "envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit";
  reject(&[
    (&format!("{M}.stage"), c.stage != 0),
    (&format!("{M}.vh_rate_limits"), c.vh_rate_limits != 0),
  ])
}

/// `metadata`, which `sourced_metadata` replaces.
pub fn rbac_permission(p: &Permission) -> Result<(), String> {
  reject(&[(
    "envoy.config.rbac.v3.Permission.metadata",
    matches!(p.rule, Some(Rule::Metadata(_))),
  )])
}

/// `source_ip`, which `direct_remote_ip` and `remote_ip` replace, and `metadata`, which
/// `sourced_metadata` replaces.
pub fn rbac_principal(p: &Principal) -> Result<(), String> {
  reject(&[
    (
      "envoy.config.rbac.v3.Principal.source_ip",
      matches!(p.identifier, Some(Identifier::SourceIp(_))),
    ),
    (
      "envoy.config.rbac.v3.Principal.metadata",
      matches!(p.identifier, Some(Identifier::Metadata(_))),
    ),
  ])
}

/// The compressor filter's own `content_length`, `content_type`, `disable_on_etag_header`,
/// `remove_accept_encoding_header` and `runtime_enabled`, which `response_direction_config`
/// replaces, and the `content_type` of a direction, which `content_type_matcher` replaces.
/// A geolocation provider's `geo_headers_to_add`, which `geo_field_keys` replaces.
pub fn geoip_provider(c: &CommonGeoipProviderConfig) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.geoip_providers.common.v3.CommonGeoipProviderConfig.geo_headers_to_add",
    c.geo_headers_to_add.is_some(),
  )])
}

pub fn compressor(c: &Compressor) -> Result<(), String> {
  const M: &str = "envoy.extensions.filters.http.compressor.v3.Compressor";
  let request = c.request_direction_config.as_ref();
  let response = c.response_direction_config.as_ref();
  let content_types = [
    request.and_then(|r| r.common_config.as_ref()),
    response.and_then(|r| r.common_config.as_ref()),
  ];
  reject(&[
    (&format!("{M}.content_length"), c.content_length.is_some()),
    (&format!("{M}.content_type"), !c.content_type.is_empty()),
    (
      &format!("{M}.disable_on_etag_header"),
      c.disable_on_etag_header,
    ),
    (
      &format!("{M}.remove_accept_encoding_header"),
      c.remove_accept_encoding_header,
    ),
    (&format!("{M}.runtime_enabled"), c.runtime_enabled.is_some()),
    (
      &format!("{M}.CommonDirectionConfig.content_type"),
      content_types
        .iter()
        .flatten()
        .any(|c| !c.content_type.is_empty()),
    ),
  ])
}

/// `http_service.authorization_request.allowed_headers`, which the filter's `allowed_headers`
/// replaces.
pub fn ext_authz(c: &ExtAuthz) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.filters.http.ext_authz.v3.AuthorizationRequest.allowed_headers",
    matches!(
      &c.services,
      Some(Services::HttpService(s))
        if s.authorization_request.as_ref().is_some_and(|r| r.allowed_headers.is_some())
    ),
  )])
}

/// Whether an authorization service's OK response sets a deprecated field: `append` of a header,
/// or `dynamic_metadata`, which the `dynamic_metadata` of the `CheckResponse` replaces.
pub fn ok_http_response(ok: &OkHttpResponse) -> bool {
  ok.dynamic_metadata.is_some() || appends(&ok.headers) || appends(&ok.response_headers_to_add)
}

/// Whether an authorization service's denial or error response sets `append` of a header.
pub fn denied_http_response(d: &DeniedHttpResponse) -> bool {
  appends(&d.headers)
}

fn appends(headers: &[HeaderValueOption]) -> bool {
  headers.iter().any(|o| o.append.is_some())
}

/// Whether a `transport_api_version` is `V2`, which Envoy no longer has.
pub fn is_api_v2(version: i32) -> bool {
  version == ApiVersion::V2 as i32
}

/// `per_route_config_name`, which `filter_name` replaces.
pub fn dynamic_module_per_route(c: &modules::DynamicModuleFilterPerRoute) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute.\
     per_route_config_name",
    !c.per_route_config_name.is_empty(),
  )])
}

/// The set metadata filter's `metadata_namespace` and `value`, which `metadata` replaces.
pub fn set_metadata(c: &SetMetadata) -> Result<(), String> {
  const M: &str = "envoy.extensions.filters.http.set_metadata.v3.Config";
  reject(&[
    (
      &format!("{M}.metadata_namespace"),
      !c.metadata_namespace.is_empty(),
    ),
    (&format!("{M}.value"), c.value.is_some()),
  ])
}

pub fn extension_with_matcher(c: &ExtensionWithMatcher) -> Result<(), String> {
  reject(&[(
    "envoy.extensions.common.matching.v3.ExtensionWithMatcher.matcher",
    c.matcher.is_some(),
  )])
}

/// Setters of deprecated fields of the answers of services, for the tests of the filters that
/// call them.
#[cfg(test)]
pub(crate) mod testing {
  use super::*;
  use envoy_types::pb::google::protobuf::{BoolValue, Struct};

  /// `ApiVersion::V2`.
  pub const API_V2: i32 = ApiVersion::V2 as i32;

  pub fn append(o: &mut HeaderValueOption, append: bool) {
    o.append = Some(crate::with(|b: &mut BoolValue| b.value = append));
  }

  pub fn ok_dynamic_metadata(ok: &mut OkHttpResponse, metadata: Struct) {
    ok.dynamic_metadata = Some(metadata);
  }

  pub fn extension_with_matcher_matcher(c: &mut ExtensionWithMatcher) {
    c.matcher = Some(Default::default());
  }

  pub fn set_metadata_namespace(c: &mut SetMetadata, ns: &str) {
    c.metadata_namespace = ns.to_string();
  }

  pub fn set_metadata_value(c: &mut SetMetadata, value: Struct) {
    c.value = Some(value);
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config::{Config, LocalNode};
  use crate::filters::{self, new_factory, new_route_config, FactoryContext};
  use crate::router::per_filter::type_name;
  use crate::router::RouteTable;
  use crate::with;
  use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
  use envoy_types::pb::envoy::config::accesslog::v3::AccessLog;
  use envoy_types::pb::envoy::config::core::v3::{HeaderValue, Http2ProtocolOptions};
  use envoy_types::pb::envoy::config::rbac::v3 as rbac;
  use envoy_types::pb::envoy::config::route::v3::rate_limit::action::DynamicMetaData;
  use envoy_types::pb::envoy::config::route::v3::rate_limit::Action as RateLimitAction;
  use envoy_types::pb::envoy::config::route::v3::route::Action;
  use envoy_types::pb::envoy::config::route::v3::route_action::{
    ClusterSpecifier,
    InternalRedirectAction,
  };
  use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
  use envoy_types::pb::envoy::config::route::v3::{
    CorsPolicy,
    RateLimit as RateLimitProto,
    RouteConfiguration,
    RouteMatch,
  };
  use envoy_types::pb::envoy::extensions::filters::http::ext_authz::v3::{
    AuthorizationRequest,
    HttpService,
  };
  use envoy_types::pb::envoy::extensions::filters::http::rbac::v3::Rbac;
  use envoy_types::pb::envoy::r#type::matcher::v3::regex_matcher::GoogleRe2;
  use envoy_types::pb::google::protobuf::{Any, BoolValue, Duration, Struct, UInt32Value};
  use prost::{Message, Name};

  /// Whether `e` is the error of the deprecated `field`, whatever says where it is.
  #[track_caller]
  fn assert_rejected(field: &str, e: Result<(), String>) {
    let e = e.expect_err(field);
    assert!(e.ends_with(&unsupported(field)), "{field}: {e}");
  }

  /// A route configuration of one virtual host with one route to a cluster, after `f`.
  fn routes(f: impl FnOnce(&mut VirtualHost)) -> Result<(), String> {
    let rc = with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![with(|vh: &mut VirtualHost| {
        vh.name = "vh".to_string();
        vh.domains = vec!["*".to_string()];
        vh.routes = vec![with(|r: &mut Route| {
          r.r#match = Some(with(|m: &mut RouteMatch| {
            m.path_specifier = Some(PathSpecifier::Prefix("/".to_string()))
          }));
          r.action = Some(Action::Route(with(|a: &mut RouteAction| {
            a.cluster_specifier = Some(ClusterSpecifier::Cluster("c".to_string()))
          })));
        })];
        f(vh);
      })];
    });
    RouteTable::new(&rc).map(|_| ())
  }

  fn route_match(vh: &mut VirtualHost) -> &mut RouteMatch {
    vh.routes[0].r#match.as_mut().unwrap()
  }

  fn action(vh: &mut VirtualHost) -> &mut RouteAction {
    match vh.routes[0].action.as_mut() {
      Some(Action::Route(a)) => a,
      _ => unreachable!(),
    }
  }

  fn rate_limit(specifier: ActionSpecifier) -> RateLimitProto {
    with(|r: &mut RateLimitProto| {
      r.actions = vec![with(|a: &mut RateLimitAction| {
        a.action_specifier = Some(specifier)
      })]
    })
  }

  fn generic_key() -> RateLimitProto {
    use envoy_types::pb::envoy::config::route::v3::rate_limit::action::GenericKey;
    rate_limit(ActionSpecifier::GenericKey(with(|g: &mut GenericKey| {
      g.descriptor_value = "v".to_string()
    })))
  }

  fn u32_value(value: u32) -> Option<UInt32Value> {
    Some(with(|v: &mut UInt32Value| v.value = value))
  }

  fn duration() -> Option<Duration> {
    Some(with(|d: &mut Duration| d.seconds = 1))
  }

  /// The error of the filter of the type `type_url` configured with `config`.
  fn filter(type_url: &str, config: &impl Message) -> Result<(), String> {
    let filter = crate::config::HttpFilter {
      name: "f".to_string(),
      type_url: type_url.to_string(),
      config: config.encode_to_vec(),
      is_optional: false,
      disabled: false,
    };
    new_factory(&FactoryContext::default(), &filter).map(|_| ())
  }

  /// The error of the route configuration of the type `type_url` configured with `config`.
  fn per_route(type_url: &str, config: &impl Message) -> Result<(), String> {
    new_route_config(type_name(type_url), &config.encode_to_vec())
      .unwrap()
      .map(|_| ())
  }

  #[test]
  fn route_configurations_that_set_a_deprecated_field_are_rejected() {
    const VH: &str = "envoy.config.route.v3.VirtualHost";
    const RA: &str = "envoy.config.route.v3.RouteAction";
    const HM: &str = "envoy.config.route.v3.HeaderMatcher";
    assert_eq!(routes(|_| {}), Ok(()));
    assert_rejected(
      &format!("{VH}.rate_limits"),
      routes(|vh| vh.rate_limits = vec![generic_key()]),
    );
    assert_rejected(
      &format!("{VH}.cors"),
      routes(|vh| vh.cors = Some(CorsPolicy::default())),
    );
    assert_rejected(
      &format!("{VH}.per_request_buffer_limit_bytes"),
      routes(|vh| vh.per_request_buffer_limit_bytes = u32_value(1)),
    );
    assert_rejected(
      "envoy.config.route.v3.Route.per_request_buffer_limit_bytes",
      routes(|vh| vh.routes[0].per_request_buffer_limit_bytes = u32_value(1)),
    );
    assert_rejected(
      &format!("{RA}.rate_limits"),
      routes(|vh| action(vh).rate_limits = vec![generic_key()]),
    );
    assert_rejected(
      &format!("{RA}.include_vh_rate_limits"),
      routes(|vh| action(vh).include_vh_rate_limits = Some(BoolValue::default())),
    );
    assert_rejected(
      &format!("{RA}.cors"),
      routes(|vh| action(vh).cors = Some(CorsPolicy::default())),
    );
    assert_rejected(
      &format!("{RA}.max_grpc_timeout"),
      routes(|vh| action(vh).max_grpc_timeout = duration()),
    );
    assert_rejected(
      &format!("{RA}.grpc_timeout_offset"),
      routes(|vh| action(vh).grpc_timeout_offset = duration()),
    );
    assert_rejected(
      &format!("{RA}.internal_redirect_action"),
      routes(|vh| {
        action(vh).internal_redirect_action = InternalRedirectAction::HandleInternalRedirect as i32
      }),
    );
    assert_rejected(
      &format!("{RA}.max_internal_redirects"),
      routes(|vh| action(vh).max_internal_redirects = u32_value(1)),
    );

    let regex = || with(|r: &mut RegexMatcher| r.regex = "a".to_string());
    for (field, specifier) in [
      ("exact_match", HeaderMatchSpecifier::ExactMatch("a".into())),
      (
        "safe_regex_match",
        HeaderMatchSpecifier::SafeRegexMatch(regex()),
      ),
      (
        "prefix_match",
        HeaderMatchSpecifier::PrefixMatch("a".into()),
      ),
      (
        "suffix_match",
        HeaderMatchSpecifier::SuffixMatch("a".into()),
      ),
      (
        "contains_match",
        HeaderMatchSpecifier::ContainsMatch("a".into()),
      ),
    ] {
      assert_rejected(
        &format!("{HM}.{field}"),
        routes(|vh| {
          route_match(vh).headers = vec![with(|m: &mut HeaderMatcher| {
            m.name = "x-a".to_string();
            m.header_match_specifier = Some(specifier);
          })]
        }),
      );
    }

    for append in [false, true] {
      assert_rejected(
        "envoy.config.core.v3.HeaderValueOption.append",
        routes(|vh| {
          vh.request_headers_to_add = vec![with(|o: &mut HeaderValueOption| {
            o.header = Some(with(|h: &mut HeaderValue| {
              h.key = "x-a".to_string();
              h.value = "v".to_string();
            }));
            testing::append(o, append);
          })]
        }),
      );
    }

    let re2 = |max_program_size| {
      with(|r: &mut RegexMatcher| {
        r.regex = "/a".to_string();
        r.engine_type = Some(EngineType::GoogleRe2(with(|e: &mut GoogleRe2| {
          e.max_program_size = max_program_size
        })));
      })
    };
    assert_eq!(
      routes(|vh| route_match(vh).path_specifier = Some(PathSpecifier::SafeRegex(re2(None)))),
      Ok(())
    );
    assert_rejected(
      "envoy.type.matcher.v3.RegexMatcher.GoogleRE2.max_program_size",
      routes(|vh| {
        route_match(vh).path_specifier = Some(PathSpecifier::SafeRegex(re2(u32_value(100))))
      }),
    );
  }

  #[test]
  fn connection_managers_that_set_a_deprecated_field_are_rejected() {
    const HCM: &str =
      "envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
    let parse = |f: fn(&mut hcm::HttpConnectionManager)| {
      Config::parse(&with(f).encode_to_vec(), &LocalNode::default()).map(|_| ())
    };
    assert_rejected(
      &format!("{HCM}.access_log_flush_interval"),
      parse(|h| h.access_log_flush_interval = duration()),
    );
    assert_rejected(
      &format!("{HCM}.flush_access_log_on_new_request"),
      parse(|h| h.flush_access_log_on_new_request = true),
    );
    assert_rejected(
      "envoy.config.core.v3.Http2ProtocolOptions.stream_error_on_invalid_http_messaging",
      parse(|h| {
        h.http2_protocol_options = Some(with(|o: &mut Http2ProtocolOptions| {
          o.stream_error_on_invalid_http_messaging = true
        }))
      }),
    );
  }

  #[test]
  fn formats_that_set_a_deprecated_field_are_rejected() {
    const FILE: &str = "envoy.extensions.access_loggers.file.v3.FileAccessLog";
    for (field, format) in [
      (
        "format",
        AccessLogFormat::Format("%START_TIME%".to_string()),
      ),
      (
        "json_format",
        AccessLogFormat::JsonFormat(Struct::default()),
      ),
      (
        "typed_json_format",
        AccessLogFormat::TypedJsonFormat(Struct::default()),
      ),
    ] {
      let file = with(|f: &mut FileAccessLog| {
        f.path = "/dev/null".to_string();
        f.access_log_format = Some(format);
      });
      let log = with(|l: &mut AccessLog| {
        l.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
          a.type_url = FileAccessLog::type_url();
          a.value = file.encode_to_vec();
        })));
      });
      assert_rejected(
        &format!("{FILE}.{field}"),
        crate::access_log::parse(&log).map(|_| ()),
      );
    }
    let text = with(|f: &mut SubstitutionFormatString| {
      f.format = Some(Format::TextFormat("%START_TIME%".to_string()))
    });
    assert_rejected(
      "envoy.config.core.v3.SubstitutionFormatString.text_format",
      crate::format::Formatter::new(&text).map(|_| ()),
    );
  }

  #[test]
  fn filters_that_set_a_deprecated_field_are_rejected() {
    use filters::{dynamic_modules, ext_authz, global_ratelimit, local_ratelimit};
    const LOCAL: &str = "envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit";
    const PER_ROUTE: &str = "envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute";
    assert_rejected(
      "envoy.extensions.filters.http.ratelimit.v3.RateLimit.stage",
      filter(
        global_ratelimit::TYPE_URL,
        &with(|c: &mut RateLimit| c.stage = 1),
      ),
    );
    assert_rejected(
      &format!("{PER_ROUTE}.vh_rate_limits"),
      per_route(
        global_ratelimit::ROUTE_TYPE_URL,
        &with(|c: &mut RateLimitPerRoute| c.vh_rate_limits = 1),
      ),
    );
    assert_rejected(
      &format!("{PER_ROUTE}.override_option"),
      per_route(
        global_ratelimit::ROUTE_TYPE_URL,
        &with(|c: &mut RateLimitPerRoute| c.override_option = 1),
      ),
    );
    assert_rejected(
      "envoy.config.route.v3.RateLimit.Action.dynamic_metadata",
      per_route(
        global_ratelimit::ROUTE_TYPE_URL,
        &with(|c: &mut RateLimitPerRoute| {
          c.rate_limits = vec![rate_limit(ActionSpecifier::DynamicMetadata(
            DynamicMetaData::default(),
          ))]
        }),
      ),
    );
    assert_rejected(
      &format!("{LOCAL}.stage"),
      filter(
        local_ratelimit::TYPE_URL,
        &with(|c: &mut LocalRateLimit| c.stage = 1),
      ),
    );
    assert_rejected(
      &format!("{LOCAL}.vh_rate_limits"),
      per_route(
        local_ratelimit::ROUTE_TYPE_URL,
        &with(|c: &mut LocalRateLimit| c.vh_rate_limits = 1),
      ),
    );
    assert_rejected(
      "envoy.extensions.filters.http.ext_authz.v3.AuthorizationRequest.allowed_headers",
      filter(
        ext_authz::TYPE_URL,
        &with(|c: &mut ExtAuthz| {
          c.services = Some(Services::HttpService(with(|s: &mut HttpService| {
            s.authorization_request = Some(with(|r: &mut AuthorizationRequest| {
              r.allowed_headers = Some(Default::default())
            }))
          })))
        }),
      ),
    );
    assert_rejected(
      "envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute.\
       per_route_config_name",
      per_route(
        dynamic_modules::ROUTE_TYPE_URL,
        &with(|c: &mut modules::DynamicModuleFilterPerRoute| {
          c.per_route_config_name = "old".to_string()
        }),
      ),
    );
  }

  #[test]
  fn rbac_rules_that_set_a_deprecated_field_are_rejected() {
    let rules = |permission: Rule, principal: Identifier| {
      let rbac = with(|c: &mut Rbac| {
        c.rules = Some(with(|r: &mut rbac::Rbac| {
          r.policies.insert(
            "p".to_string(),
            with(|p: &mut rbac::Policy| {
              p.permissions = vec![with(|p: &mut Permission| p.rule = Some(permission))];
              p.principals = vec![with(|p: &mut Principal| p.identifier = Some(principal))];
            }),
          );
        }))
      });
      filter(filters::rbac::TYPE_URL, &rbac)
    };
    assert_eq!(rules(Rule::Any(true), Identifier::Any(true)), Ok(()));
    assert_rejected(
      "envoy.config.rbac.v3.Permission.metadata",
      rules(Rule::Metadata(Default::default()), Identifier::Any(true)),
    );
    assert_rejected(
      "envoy.config.rbac.v3.Principal.source_ip",
      rules(Rule::Any(true), Identifier::SourceIp(Default::default())),
    );
    assert_rejected(
      "envoy.config.rbac.v3.Principal.metadata",
      rules(Rule::Any(true), Identifier::Metadata(Default::default())),
    );
  }

  #[test]
  fn answers_of_services_tell_their_deprecated_fields() {
    let header = |append: Option<bool>| {
      with(|o: &mut HeaderValueOption| {
        if let Some(append) = append {
          testing::append(o, append);
        }
      })
    };
    assert_eq!(header_value_option(&header(None)), Ok(()));
    assert!(header_value_option(&header(Some(false))).is_err());

    let ok = |f: fn(&mut OkHttpResponse)| ok_http_response(&with(f));
    assert!(!ok(|_| {}));
    assert!(!ok(|o| o.headers = vec![Default::default()]));
    assert!(ok(|o| testing::ok_dynamic_metadata(o, Struct::default())));
    assert!(ok(|o| {
      o.headers = vec![with(|h: &mut HeaderValueOption| testing::append(h, true))]
    }));
    assert!(ok(|o| {
      o.response_headers_to_add = vec![with(|h: &mut HeaderValueOption| testing::append(h, false))]
    }));

    let denied = |append: Option<bool>| {
      denied_http_response(&with(|d: &mut DeniedHttpResponse| {
        d.headers = vec![header(append)]
      }))
    };
    assert!(!denied(None));
    assert!(denied(Some(true)));

    assert!(is_api_v2(testing::API_V2));
    assert!(!is_api_v2(ApiVersion::V3 as i32) && !is_api_v2(ApiVersion::Auto as i32));

    assert_eq!(
      open_telemetry_access_log(&with(|c: &mut OpenTelemetryAccessLogConfig| {
        c.common_config = Some(Default::default())
      })),
      Err(
        "envoy.extensions.access_loggers.open_telemetry.v3.OpenTelemetryAccessLogConfig.\
         common_config is deprecated and HCM v2 does not support it"
          .to_string()
      )
    );
    assert_eq!(
      open_telemetry_access_log(&OpenTelemetryAccessLogConfig::default()),
      Ok(())
    );
  }
}
