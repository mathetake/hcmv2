//! Envoy's external authorization filter (`envoy.filters.http.ext_authz`) with an HTTP or gRPC
//! authorization service: each request waits for the service's answer, which lets it go on with
//! the headers the service adds, or answers it in the service's place.

use super::grpc::{self, GrpcClient};
use super::header_mutation::QueryParams;
use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  Direction,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpCallout,
  HttpCalloutResult,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  ResponseFlag,
  TrailersStatus,
};
use crate::filter_state::{LifeSpan, Object};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::{full_regex, MetadataMatcher, StringMatcher};
use crate::router::mutation::HeaderMutations;
use crate::router::{millis, RouteConfig};
use crate::{metadata, runtime};
use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutationRules;
use envoy_types::pb::envoy::config::core::v3::address::Address as AddressKind;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::http_uri::HttpUpstreamType;
use envoy_types::pb::envoy::config::core::v3::socket_address::PortSpecifier;
use envoy_types::pb::envoy::config::core::v3::{
  Address,
  ApiVersion,
  HeaderValue,
  HeaderValueOption,
  HttpUri,
  Metadata,
  SocketAddress,
};
use envoy_types::pb::envoy::extensions::filters::http::ext_authz::v3 as proto;
use envoy_types::pb::envoy::extensions::filters::http::ext_authz::v3::{
  BufferSettings,
  ExtAuthz,
  ExtAuthzPerRoute,
  HttpService,
};
use envoy_types::pb::envoy::r#type::matcher::v3::ListStringMatcher;
use envoy_types::pb::envoy::r#type::v3::{HttpStatus, StatusCode};
use envoy_types::pb::envoy::service::auth::v3 as auth;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Timestamp};
use prost::Message;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute";

const DEFAULT_TIMEOUT_MS: u64 = 200;
const CHECK_PATH: &str = "/envoy.service.auth.v3.Authorization/Check";
const PARTIAL_BODY: &[u8] = b"x-envoy-auth-partial-body";
const HEADERS_TO_REMOVE: &[u8] = b"x-envoy-auth-headers-to-remove";
const FAILURE_MODE_ALLOWED: &[u8] = b"x-envoy-auth-failure-mode-allowed";
const METADATA_NAMESPACE: &str = "envoy.filters.http.ext_authz";
const DENIED: &str = "ext_authz_denied";
const ERROR: &str = "ext_authz_error";
const INVALID: &str = "ext_authz_invalid";

fn pgv(e: String) -> String {
  if e.contains("ValidationError.") {
    format!("Proto constraint validation failed ({e})")
  } else {
    e
  }
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  format!(
    "{message}ValidationError.{field}: embedded message failed validation | caused by {cause}"
  )
}

/// `HeaderUtility::headerNameIsValid`.
pub(super) fn name_is_valid(name: &[u8]) -> bool {
  let name = match name.strip_prefix(b":") {
    Some([]) => return false,
    Some(rest) => rest,
    None => name,
  };
  name
    .iter()
    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
}

/// `HeaderUtility::headerValueIsValid`, which allows obs-text.
pub(super) fn value_is_valid(value: &[u8]) -> bool {
  value
    .iter()
    .all(|&c| c == b'\t' || (0x20 .. 0x7f).contains(&c) || c >= 0x80)
}

/// `HeaderUtility::authorityIsValid`.
pub(super) fn authority_is_valid(value: &[u8]) -> bool {
  value
    .iter()
    .all(|c| c.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=@[]_~".contains(c))
}

/// `PercentEncoding::queryParameterIsUrlEncoded`.
fn url_encoded(value: &str) -> bool {
  value
    .bytes()
    .all(|c| c.is_ascii_alphanumeric() || b"*-._".contains(&c))
}

/// `HeaderUtility::isRemovableHeader`.
fn removable(name: &[u8]) -> bool {
  !name.starts_with(b":") && !name.eq_ignore_ascii_case(b"host")
}

/// `MessageUtil::sanitizeUtf8String`: each byte that starts an invalid sequence becomes `!`.
fn sanitize_utf8(value: &[u8]) -> Vec<u8> {
  let mut out = value.to_vec();
  let mut pos = 0;
  while let Err(e) = std::str::from_utf8(&out[pos ..]) {
    pos += e.valid_up_to();
    out[pos] = b'!';
    pos += 1;
  }
  out
}

/// `HeaderKeyMatcher`, or `NotHeaderKeyMatcher` when `negated`.
#[derive(Debug, Default)]
pub(super) struct KeyMatcher {
  matchers: Vec<StringMatcher>,
  negated: bool,
}

impl KeyMatcher {
  /// The patterns of `list`, which must have some, and an exact matcher of each of `extra`.
  pub(super) fn new(list: Option<&ListStringMatcher>, extra: &[&str]) -> Result<Self, String> {
    let mut matchers = Vec::new();
    if let Some(list) = list {
      if list.patterns.is_empty() {
        return Err(invalid(
          "ListStringMatcher",
          "Patterns",
          "value must contain at least 1 item(s)",
        ));
      }
      for p in &list.patterns {
        matchers.push(StringMatcher::new(p)?);
      }
    }
    matchers.extend(
      extra
        .iter()
        .map(|k| StringMatcher::Exact(k.to_string(), false)),
    );
    Ok(Self {
      matchers,
      negated: false,
    })
  }

  pub(super) fn matches(&self, key: &[u8]) -> bool {
    self.matchers.iter().any(|m| m.matches(key)) != self.negated
  }
}

/// A list of `message`'s `field`, as an embedded message.
pub(super) fn key_matcher(
  message: &str,
  field: &str,
  list: Option<&ListStringMatcher>,
  extra: &[&str],
) -> Result<KeyMatcher, String> {
  KeyMatcher::new(list, extra).map_err(|e| {
    if e.contains("ValidationError.") {
      embedded(message, field, e)
    } else {
      e
    }
  })
}

/// `Filters::Common::ExtAuthz::ClientConfig`: where and how to ask, and which of the answer's
/// headers go where.
#[derive(Debug)]
struct HttpClient {
  cluster: String,
  timeout_ms: u64,
  path_prefix: String,
  path_override: String,
  headers_to_add: HeaderMutations,
  upstream: KeyMatcher,
  upstream_to_append: KeyMatcher,
  client: KeyMatcher,
  client_on_success: KeyMatcher,
  to_metadata: KeyMatcher,
  /// `retry_policy`.
  retry: Option<crate::router::CalloutRetryPolicy>,
}

fn server_uri(uri: &HttpUri) -> Result<(), String> {
  if uri.uri.is_empty() {
    return Err(invalid(
      "HttpUri",
      "Uri",
      "value length must be at least 1 characters",
    ));
  }
  match &uri.http_upstream_type {
    Some(HttpUpstreamType::Cluster(c)) if c.is_empty() => {
      return Err(invalid(
        "HttpUri",
        "Cluster",
        "value length must be at least 1 characters",
      ));
    },
    Some(_) => {},
    None => return Err(invalid("HttpUri", "HttpUpstreamType", "value is required")),
  }
  match &uri.timeout {
    None => Err(invalid("HttpUri", "Timeout", "value is required")),
    Some(t) if t.seconds < 0 || (t.seconds == 0 && t.nanos < 0) => Err(invalid(
      "HttpUri",
      "Timeout",
      "value must be greater than or equal to 0s",
    )),
    Some(_) => Ok(()),
  }
}

impl HttpClient {
  fn new(s: &HttpService) -> Result<Self, String> {
    if let Some(uri) = &s.server_uri {
      server_uri(uri).map_err(|e| embedded("HttpService", "ServerUri", e))?;
    }
    let response = s.authorization_response.clone().unwrap_or_default();
    let m = |field: &str, list: &Option<ListStringMatcher>, extra: &[&str]| {
      key_matcher("AuthorizationResponse", field, list.as_ref(), extra)
        .map_err(|e| embedded("HttpService", "AuthorizationResponse", e))
    };
    let mut client = m(
      "AllowedClientHeaders",
      &response.allowed_client_headers,
      &[":status", "content-length", "www-authenticate", "location"],
    )?;
    if response.allowed_client_headers.is_none() {
      client = KeyMatcher {
        matchers: vec![StringMatcher::Exact(":authority".to_string(), false)],
        negated: true,
      };
    }
    let client_on_success = m(
      "AllowedClientHeadersOnSuccess",
      &response.allowed_client_headers_on_success,
      &[],
    )?;
    let to_metadata = m(
      "DynamicMetadataFromHeaders",
      &response.dynamic_metadata_from_headers,
      &[],
    )?;
    let upstream = m(
      "AllowedUpstreamHeaders",
      &response.allowed_upstream_headers,
      &[],
    )?;
    let upstream_to_append = m(
      "AllowedUpstreamHeadersToAppend",
      &response.allowed_upstream_headers_to_append,
      &[],
    )?;
    for (name, path) in [
      ("path_prefix", &s.path_prefix),
      ("path_override", &s.path_override),
    ] {
      if !path.is_empty() && !path.starts_with('/') {
        return Err(format!("{name} should start with \"/\"."));
      }
    }
    let request = s.authorization_request.clone().unwrap_or_default();
    let headers_to_add = HeaderMutations::overwriting(&request.headers_to_add)?;
    let retry = s
      .retry_policy
      .as_ref()
      .map(crate::router::CalloutRetryPolicy::new)
      .transpose()
      .map_err(|e| {
        if e.contains("ValidationError.") {
          embedded("HttpService", "RetryPolicy", e)
        } else {
          e
        }
      })?;
    if !s.path_prefix.is_empty() && !s.path_override.is_empty() {
      return Err("Only one of path_prefix or path_override may be set, not both.".to_string());
    }
    let uri = s.server_uri.clone().unwrap_or_default();
    Ok(Self {
      cluster: match uri.http_upstream_type {
        Some(HttpUpstreamType::Cluster(c)) => c,
        _ => String::new(),
      },
      timeout_ms: uri.timeout.as_ref().map_or(DEFAULT_TIMEOUT_MS, millis),
      path_prefix: s.path_prefix.clone(),
      path_override: s.path_override.clone(),
      headers_to_add,
      upstream,
      upstream_to_append,
      client,
      client_on_success,
      to_metadata,
      retry,
    })
  }

  /// `RawHttpClientImpl::toResponse`.
  fn response(&self, result: HttpCalloutResult) -> Response {
    let HttpCalloutResult::Success { mut headers, body } = result else {
      return Response::error();
    };
    let status = headers
      .get(b":status")
      .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u32>().ok())
      .unwrap_or(0);
    if (500 .. 600).contains(&status) {
      return Response::error();
    }
    let ok = status == 200;
    let mut r = Response {
      status: if ok { Status::Ok } else { Status::Denied },
      ..Response::default()
    };
    if ok {
      for value in headers.get_all(HEADERS_TO_REMOVE) {
        for name in value.split(|&c| c == b',') {
          let name = name.trim_ascii();
          if !name.is_empty() {
            r.headers_to_remove.push(name.to_vec());
          }
        }
      }
    }
    headers.remove(HEADERS_TO_REMOVE);
    let never = KeyMatcher::default();
    let (to_set, to_add, response_to_add) = if ok {
      (
        &self.upstream,
        &self.upstream_to_append,
        &self.client_on_success,
      )
    } else {
      r.body = body;
      r.status_code = status;
      (&self.client, &never, &never)
    };
    for (k, v) in headers.iter() {
      let header = (k.to_vec(), v.to_vec());
      if to_set.matches(k) {
        r.headers_to_set.push(header.clone());
      }
      if to_add.matches(k) {
        r.headers_to_add.push(header.clone());
      }
      if response_to_add.matches(k) {
        r.response_headers_to_add.push(header);
      }
      if self.to_metadata.matches(k) {
        r.dynamic_metadata.fields.insert(
          String::from_utf8_lossy(k).into_owned(),
          metadata::value(Kind::StringValue(String::from_utf8_lossy(v).into_owned())),
        );
      }
    }
    r
  }
}

/// A positive status of a custom response.
fn http_status(s: &Option<HttpStatus>) -> u32 {
  s.as_ref()
    .and_then(|s| u32::try_from(s.code).ok())
    .unwrap_or(0)
}

/// `GrpcClientImpl::onSuccess`: what the gRPC service's answer says, with header values from
/// `raw_value` if `raw` and it has one. An OK response, a denial or an error response that sets a
/// deprecated field is not followed in part: the first is a failed check, the others are the
/// denial and the error without what the response gives them. The headers an OK response adds to
/// the request replace those of their names.
fn grpc_response(c: auth::CheckResponse, raw: bool) -> Response {
  use auth::check_response::HttpResponse;
  let value = |h: &Option<HeaderValue>| {
    let h = h.clone().unwrap_or_default();
    let v = if raw && !h.raw_value.is_empty() {
      h.raw_value
    } else {
      h.value.into_bytes()
    };
    (h.key.into_bytes(), v)
  };
  let copy = |r: &mut Response, headers: &[HeaderValueOption]| {
    for o in headers {
      r.headers_to_set.push(value(&o.header));
    }
  };
  let mut r = Response::default();
  match (c.status.as_ref().map_or(0, |s| s.code), c.http_response) {
    (0, response) => {
      if let Some(HttpResponse::OkResponse(ok)) = response {
        if crate::deprecated::ok_http_response(&ok) {
          return Response::error();
        }
        copy(&mut r, &ok.headers);
        for o in &ok.response_headers_to_add {
          let list = match HeaderAppendAction::try_from(o.append_action) {
            Ok(HeaderAppendAction::AppendIfExistsOrAdd) => &mut r.response_headers_to_add,
            Ok(HeaderAppendAction::AddIfAbsent) => &mut r.response_headers_to_add_if_absent,
            Ok(HeaderAppendAction::OverwriteIfExists) => {
              &mut r.response_headers_to_overwrite_if_exists
            },
            Ok(HeaderAppendAction::OverwriteIfExistsOrAdd) => &mut r.response_headers_to_set,
            _ => {
              r.saw_invalid_append_actions = true;
              continue;
            },
          };
          list.push(value(&o.header));
        }
        r.headers_to_remove = ok
          .headers_to_remove
          .into_iter()
          .map(String::into_bytes)
          .collect();
        r.query_parameters_to_set = ok
          .query_parameters_to_set
          .into_iter()
          .map(|q| (q.key, q.value))
          .collect();
        r.query_parameters_to_remove = ok.query_parameters_to_remove;
      }
    },
    (_, Some(HttpResponse::ErrorResponse(e))) => {
      r.status = Status::Error;
      if !crate::deprecated::denied_http_response(&e) {
        copy(&mut r, &e.headers);
        r.status_code = http_status(&e.status);
        r.body = e.body.into_bytes();
      }
    },
    (_, response) => {
      r.status = Status::Denied;
      r.status_code = 403;
      if let Some(HttpResponse::DeniedResponse(d)) = response {
        if !crate::deprecated::denied_http_response(&d) {
          copy(&mut r, &d.headers);
          r.status_code = match http_status(&d.status) {
            0 => 403,
            s => s,
          };
          r.body = d.body.into_bytes();
        }
      }
    },
  }
  r.dynamic_metadata = c.dynamic_metadata.unwrap_or_default();
  r
}

/// The authorization service, as `RawHttpClientImpl` or `GrpcClientImpl` asks it.
#[derive(Debug, Clone)]
enum Service {
  Http(Arc<HttpClient>),
  Grpc(Arc<GrpcClient>),
}

/// A check in flight.
#[derive(Debug)]
enum Call {
  Http(u64, Arc<HttpClient>),
  Grpc(grpc::Call),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Status {
  #[default]
  Ok,
  Denied,
  Error,
}

type Headers = Vec<(Vec<u8>, Vec<u8>)>;

/// `Filters::Common::ExtAuthz::Response`.
#[derive(Debug, Default)]
struct Response {
  status: Status,
  headers_to_set: Headers,
  headers_to_add: Headers,
  response_headers_to_add: Headers,
  response_headers_to_set: Headers,
  response_headers_to_add_if_absent: Headers,
  response_headers_to_overwrite_if_exists: Headers,
  headers_to_remove: Vec<Vec<u8>>,
  query_parameters_to_set: Vec<(String, String)>,
  query_parameters_to_remove: Vec<String>,
  body: Vec<u8>,
  /// 0 when the answer has none.
  status_code: u32,
  dynamic_metadata: Struct,
  saw_invalid_append_actions: bool,
}

impl Response {
  fn error() -> Self {
    Self {
      status: Status::Error,
      ..Self::default()
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
  Set,
  Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Check {
  Ok,
  Ignore,
  Fail,
}

/// `Filters::Common::MutationRules::Checker`.
#[derive(Debug)]
pub(super) struct MutationRules {
  allow_all_routing: bool,
  allow_envoy: bool,
  disallow_system: bool,
  disallow_all: bool,
  disallow_is_error: bool,
  allow: Option<crate::router::matcher::FullRegex>,
  disallow: Option<crate::router::matcher::FullRegex>,
}

impl MutationRules {
  pub(super) fn new(r: &HeaderMutationRules) -> Result<Self, String> {
    let flag = |v: &Option<bool>| v.unwrap_or(false);
    Ok(Self {
      allow_all_routing: flag(&r.allow_all_routing.map(|v| v.value)),
      allow_envoy: flag(&r.allow_envoy.map(|v| v.value)),
      disallow_system: flag(&r.disallow_system.map(|v| v.value)),
      disallow_all: flag(&r.disallow_all.map(|v| v.value)),
      disallow_is_error: flag(&r.disallow_is_error.map(|v| v.value)),
      allow: r.allow_expression.as_ref().map(full_regex).transpose()?,
      disallow: r.disallow_expression.as_ref().map(full_regex).transpose()?,
    })
  }

  pub(super) fn check(&self, op: Operation, name: &[u8], value: &[u8]) -> Check {
    if self.allowed(op, name) && (op == Operation::Remove || Self::valid_value(name, value)) {
      Check::Ok
    } else if self.disallow_is_error {
      Check::Fail
    } else {
      Check::Ignore
    }
  }

  fn allowed(&self, op: Operation, name: &[u8]) -> bool {
    let text = String::from_utf8_lossy(name);
    if op == Operation::Remove && !removable(name) {
      return false;
    }
    if self.disallow.as_ref().is_some_and(|r| r.is_match(&text)) {
      return false;
    }
    if self.allow.as_ref().is_some_and(|r| r.is_match(&text)) {
      return true;
    }
    if self.disallow_all {
      return false;
    }
    if !self.allow_all_routing
      && [&b"host"[..], b":authority", b":method", b":scheme"].contains(&name)
    {
      return false;
    }
    if name.starts_with(b":") && self.disallow_system {
      return false;
    }
    self.allow_envoy || !name.starts_with(b"x-envoy")
  }

  fn valid_value(name: &[u8], value: &[u8]) -> bool {
    if !name.starts_with(b":") && !value_is_valid(value) {
      return false;
    }
    match name {
      b"host" | b":authority" => authority_is_valid(value),
      b":scheme" => value.eq_ignore_ascii_case(b"http") || value.eq_ignore_ascii_case(b"https"),
      b":status" => std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|s| s >= 200),
      _ => true,
    }
  }
}

#[derive(Debug)]
struct Stats {
  ok: Counter,
  denied: Counter,
  error: Counter,
  disabled: Counter,
  failure_mode_allowed: Counter,
  invalid: Counter,
  ignored_dynamic_metadata: Counter,
  shadow_denied: Counter,
  shadow_error: Counter,
  cluster: ClusterStats,
}

/// The names of the counters in the stats of a request's cluster:
/// `cluster.<cluster>.ext_authz.[<filter stat_prefix>.]<stat>`.
#[derive(Debug)]
struct ClusterStats {
  ok: Arc<str>,
  denied: Arc<str>,
  error: Arc<str>,
  invalid: Arc<str>,
  failure_mode_allowed: Arc<str>,
}

impl Stats {
  /// `<stat_prefix>ext_authz.[<filter stat_prefix>.]<stat>`.
  fn new(ctx: &FactoryContext, prefix: &str) -> Self {
    let named = |name: &str| match prefix.is_empty() {
      true => format!("ext_authz.{name}"),
      false => format!("ext_authz.{prefix}.{name}"),
    };
    let counter = |name: &str| ctx.counter(&named(name));
    for name in [
      "filter_state_name_collision",
      "omitted_response_headers",
      "request_header_limits_reached",
      "response_header_limits_reached",
    ] {
      counter(name);
    }
    Self {
      ok: counter("ok"),
      denied: counter("denied"),
      error: counter("error"),
      disabled: counter("disabled"),
      failure_mode_allowed: counter("failure_mode_allowed"),
      invalid: counter("invalid"),
      ignored_dynamic_metadata: counter("ignored_dynamic_metadata"),
      shadow_denied: counter("shadow_denied"),
      shadow_error: counter("shadow_error"),
      cluster: ClusterStats {
        ok: named("ok").into(),
        denied: named("denied").into(),
        error: named("error").into(),
        invalid: named("invalid").into(),
        failure_mode_allowed: named("failure_mode_allowed").into(),
      },
    }
  }
}

/// `BufferSettings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Body {
  max_request_bytes: u64,
  allow_partial_message: bool,
}

impl Body {
  fn new(b: &BufferSettings) -> Result<Self, String> {
    if b.max_request_bytes == 0 {
      return Err(invalid(
        "BufferSettings",
        "MaxRequestBytes",
        "value must be greater than 0",
      ));
    }
    Ok(Self {
      max_request_bytes: b.max_request_bytes.into(),
      allow_partial_message: b.allow_partial_message,
    })
  }
}

/// `ExtAuthz`, as `FilterConfig` keeps it.
#[derive(Debug)]
struct Config {
  /// The filter's configured name, which names its shadow decision.
  name: String,
  client: Service,
  failure_mode_allow: bool,
  failure_mode_allow_header_add: bool,
  shadow_mode: bool,
  clear_route_cache: bool,
  clear_route_cache_headers: Vec<Vec<u8>>,
  with_request_body: Option<Body>,
  max_denied_response_body_bytes: usize,
  encode_raw_headers: bool,
  status_on_error: u32,
  validate_mutations: bool,
  mutation_rules: Option<MutationRules>,
  enable_dynamic_metadata_ingestion: bool,
  filter_enabled: Option<runtime::Fraction>,
  filter_enabled_metadata: Option<MetadataMatcher>,
  /// The runtime key and default of `deny_at_disable`.
  deny_at_disable: Option<(String, bool)>,
  charge_cluster_response_stats: bool,
  /// The request headers the service may see; all of them if none.
  allowed_headers: Option<KeyMatcher>,
  disallowed_headers: Option<KeyMatcher>,
  pack_as_bytes: bool,
  read_raw_header_value: bool,
  /// Whether the span of an HTTP check is sampled as the request is, and not at all otherwise.
  emit_client_span: bool,
  include_peer_certificate: bool,
  include_tls_session: bool,
  metadata_context_namespaces: Vec<String>,
  typed_metadata_context_namespaces: Vec<String>,
  route_metadata_context_namespaces: Vec<String>,
  route_typed_metadata_context_namespaces: Vec<String>,
  /// The stream ID the gRPC service sees.
  random: fn() -> u64,
  stats: Stats,
}

/// `FilterConfig::toErrorCode`.
fn error_code(code: i32) -> u32 {
  u32::try_from(code)
    .ok()
    .filter(|c| (100 ..= 511).contains(c))
    .unwrap_or(403)
}

fn validate(c: &ExtAuthz) -> Result<(), String> {
  const M: &str = "ExtAuthz";
  if ApiVersion::try_from(c.transport_api_version).is_err() {
    return Err(invalid(
      M,
      "TransportApiVersion",
      "value must be one of the defined enum values",
    ));
  }
  if let Some(b) = &c.with_request_body {
    Body::new(b).map_err(|e| embedded(M, "WithRequestBody", e))?;
  }
  for (i, h) in c.clear_route_cache_headers.iter().enumerate() {
    if h.is_empty() {
      return Err(invalid(
        M,
        &format!("ClearRouteCacheHeaders[{i}]"),
        "value length must be at least 1 characters",
      ));
    }
    if h.contains(['\0', '\n', '\r']) {
      return Err(invalid(
        M,
        &format!("ClearRouteCacheHeaders[{i}]"),
        "value does not match regex pattern \"^[^\\u0000\\u000A\\u000D]*$\"",
      ));
    }
  }
  if let Some(s) = &c.status_on_error {
    if s.code == 0 || StatusCode::try_from(s.code).is_err() {
      let reason = if s.code == 0 {
        "value must not be in list [Empty]"
      } else {
        "value must be one of the defined enum values"
      };
      return Err(embedded(
        M,
        "StatusOnError",
        invalid("HttpStatus", "Code", reason),
      ));
    }
  }
  if c
    .filter_enabled
    .as_ref()
    .is_some_and(|f| f.default_value.is_none())
  {
    return Err(embedded(
      M,
      "FilterEnabled",
      invalid(
        "RuntimeFractionalPercent",
        "DefaultValue",
        "value is required",
      ),
    ));
  }
  if let Some(f) = &c.deny_at_disable {
    let cause = if f.default_value.is_none() {
      Some(invalid(
        "RuntimeFeatureFlag",
        "DefaultValue",
        "value is required",
      ))
    } else if f.runtime_key.is_empty() {
      Some(invalid(
        "RuntimeFeatureFlag",
        "RuntimeKey",
        "value length must be at least 1 characters",
      ))
    } else {
      None
    };
    if let Some(cause) = cause {
      return Err(embedded(M, "DenyAtDisable", cause));
    }
  }
  Ok(())
}

impl Config {
  fn new(ctx: &FactoryContext, bytes: &[u8]) -> Result<Self, String> {
    let c = ExtAuthz::decode(bytes).map_err(|e| e.to_string())?;
    crate::deprecated::ext_authz(&c)?;
    validate(&c).map_err(pgv)?;
    let wrap = |field: &str, e: String| {
      if e.contains("ValidationError.") {
        pgv(embedded("ExtAuthz", field, e))
      } else {
        e
      }
    };
    let (client, allowed_headers) = match &c.services {
      Some(proto::ext_authz::Services::HttpService(service)) => {
        let allowed_headers = key_matcher(
          "ExtAuthz",
          "AllowedHeaders",
          c.allowed_headers.as_ref(),
          REQUEST,
        )
        .map_err(pgv)?;
        let client = HttpClient::new(service).map_err(|e| wrap("HttpService", e))?;
        (Service::Http(Arc::new(client)), Some(allowed_headers))
      },
      Some(proto::ext_authz::Services::GrpcService(service)) => {
        if crate::deprecated::is_api_v2(c.transport_api_version) {
          return Err(
            "V2 xDS transport protocol version is deprecated in ext_authz. The v2 xDS major \
             version has been removed and is no longer supported. See the advice in \
             https://www.envoyproxy.io/docs/envoy/latest/faq/api/envoy_v3."
              .to_string(),
          );
        }
        let allowed_headers = c
          .allowed_headers
          .as_ref()
          .map(|l| key_matcher("ExtAuthz", "AllowedHeaders", Some(l), &[]))
          .transpose()
          .map_err(pgv)?;
        let client =
          GrpcClient::new(service, DEFAULT_TIMEOUT_MS).map_err(|e| wrap("GrpcService", e))?;
        (Service::Grpc(Arc::new(client)), allowed_headers)
      },
      _ => return Err("ext_authz needs a grpc_service or an http_service".to_string()),
    };
    let http = matches!(client, Service::Http(_));
    let disallowed_headers = c
      .disallowed_headers
      .as_ref()
      .map(|l| key_matcher("ExtAuthz", "DisallowedHeaders", Some(l), &[]))
      .transpose()
      .map_err(pgv)?;
    let filter_enabled_metadata = c
      .filter_enabled_metadata
      .as_ref()
      .map(MetadataMatcher::new)
      .transpose()?;
    let deny_at_disable = c.deny_at_disable.as_ref().map(|f| {
      runtime::declare_boolean(&f.runtime_key);
      (
        f.runtime_key.clone(),
        f.default_value.is_some_and(|v| v.value),
      )
    });
    Ok(Self {
      name: ctx.filter_name.to_string(),
      client,
      failure_mode_allow: c.failure_mode_allow,
      failure_mode_allow_header_add: c.failure_mode_allow_header_add,
      shadow_mode: c.shadow_mode,
      clear_route_cache: c.clear_route_cache,
      clear_route_cache_headers: c
        .clear_route_cache_headers
        .iter()
        .map(|h| h.to_ascii_lowercase().into_bytes())
        .collect(),
      with_request_body: c.with_request_body.as_ref().map(Body::new).transpose()?,
      max_denied_response_body_bytes: c.max_denied_response_body_bytes as usize,
      encode_raw_headers: c.encode_raw_headers,
      status_on_error: error_code(c.status_on_error.as_ref().map_or(0, |s| s.code)),
      validate_mutations: c.validate_mutations,
      mutation_rules: c
        .decoder_header_mutation_rules
        .as_ref()
        .map(MutationRules::new)
        .transpose()?,
      enable_dynamic_metadata_ingestion: c
        .enable_dynamic_metadata_ingestion
        .is_none_or(|v| v.value),
      filter_enabled: c.filter_enabled.as_ref().map(runtime::Fraction::new),
      filter_enabled_metadata,
      deny_at_disable,
      charge_cluster_response_stats: c.charge_cluster_response_stats.is_none_or(|v| v.value),
      allowed_headers,
      disallowed_headers,
      pack_as_bytes: http || c.with_request_body.is_some_and(|b| b.pack_as_bytes),
      read_raw_header_value: c.read_raw_header_value,
      emit_client_span: c.emit_client_span.as_ref().is_none_or(|v| v.value),
      include_peer_certificate: c.include_peer_certificate,
      include_tls_session: c.include_tls_session,
      metadata_context_namespaces: c.metadata_context_namespaces.clone(),
      typed_metadata_context_namespaces: c.typed_metadata_context_namespaces.clone(),
      route_metadata_context_namespaces: c.route_metadata_context_namespaces.clone(),
      route_typed_metadata_context_namespaces: c.route_typed_metadata_context_namespaces.clone(),
      random: || uuid::Uuid::new_v4().as_u64_pair().0,
      stats: Stats::new(ctx, &c.stat_prefix),
    })
  }

  fn filter_enabled(&self, cb: &dyn FilterCallbacks) -> bool {
    let enabled = self.filter_enabled.as_ref().is_none_or(|f| f.enabled());
    let matched = self
      .filter_enabled_metadata
      .as_ref()
      .is_none_or(|m| m.matches(cb.dynamic_metadata().unwrap_or_else(|| metadata::empty())));
    enabled && matched
  }

  fn deny_at_disable(&self) -> bool {
    self
      .deny_at_disable
      .as_ref()
      .is_some_and(|(key, default)| runtime::boolean(key, *default))
  }

  /// `validateAndCheckDecoderHeaderMutation`.
  fn check_mutation(&self, op: Operation, key: &[u8], value: &[u8]) -> Check {
    if self.validate_mutations && (!name_is_valid(key) || !value_is_valid(value)) {
      return Check::Fail;
    }
    self
      .mutation_rules
      .as_ref()
      .map_or(Check::Ok, |r| r.check(op, &key.to_ascii_lowercase(), value))
  }

  /// `shouldClearRouteCache`.
  fn clears_route_cache(&self, r: &Response) -> bool {
    if r.headers_to_set.is_empty() && r.headers_to_remove.is_empty() {
      return false;
    }
    if self.clear_route_cache_headers.is_empty() {
      return true;
    }
    let names = r
      .headers_to_set
      .iter()
      .map(|(k, _)| k)
      .chain(&r.headers_to_remove);
    names
      .map(|k| k.to_ascii_lowercase())
      .any(|k| self.clear_route_cache_headers.contains(&k))
  }
}

/// The request headers the HTTP service always gets.
const REQUEST: &[&str] = &["authorization", ":method", ":path", ":authority"];

/// `ExtAuthzPerRoute`, as `FilterConfigPerRoute` keeps it.
#[derive(Debug, Default)]
struct PerRoute {
  disabled: bool,
  with_request_body: Option<Body>,
  disable_request_body_buffering: bool,
  client: Option<Service>,
  context_extensions: HashMap<String, String>,
  emit_client_span: Option<bool>,
}

pub fn new_route_config(bytes: &[u8]) -> Result<RouteConfig, String> {
  let c = ExtAuthzPerRoute::decode(bytes).map_err(|e| e.to_string())?;
  let s = match c.r#override {
    Some(proto::ext_authz_per_route::Override::Disabled(disabled)) => {
      return Ok(Arc::new(PerRoute {
        disabled,
        ..PerRoute::default()
      }));
    },
    Some(proto::ext_authz_per_route::Override::CheckSettings(s)) => s,
    _ => {
      return Err(pgv(invalid(
        "ExtAuthzPerRoute",
        "Override",
        "value is required",
      )))
    },
  };
  let settings = |e: String| pgv(embedded("ExtAuthzPerRoute", "CheckSettings", e));
  let with_request_body = s
    .with_request_body
    .as_ref()
    .map(|b| Body::new(b).map_err(|e| settings(embedded("CheckSettings", "WithRequestBody", e))))
    .transpose()?;
  let wrap = |field: &str, e: String| {
    if e.contains("ValidationError.") {
      settings(embedded("CheckSettings", field, e))
    } else {
      e
    }
  };
  let client = match &s.service_override {
    Some(proto::check_settings::ServiceOverride::HttpService(h)) => Some(Service::Http(Arc::new(
      HttpClient::new(h).map_err(|e| wrap("HttpService", e))?,
    ))),
    Some(proto::check_settings::ServiceOverride::GrpcService(g)) => Some(Service::Grpc(Arc::new(
      GrpcClient::new(g, DEFAULT_TIMEOUT_MS).map_err(|e| wrap("GrpcService", e))?,
    ))),
    _ => None,
  };
  if s.disable_request_body_buffering && with_request_body.is_some() {
    return Err(
      "Invalid configuration for check_settings. Only one of disable_request_body_buffering or \
       with_request_body can be set."
        .to_string(),
    );
  }
  Ok(Arc::new(PerRoute {
    disabled: false,
    with_request_body,
    disable_request_body_buffering: s.disable_request_body_buffering,
    client,
    context_extensions: s.context_extensions,
    emit_client_span: s.emit_client_span.map(|v| v.value),
  }))
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  Ok(Box::new(Factory(Arc::new(Config::new(ctx, config)?))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter::new(self.0.clone()))
  }
}

/// `HeaderValue`'s JSON, as `ShadowDecision` prints it.
fn header_json(k: &[u8], v: &[u8]) -> String {
  use base64::Engine;
  let key = serde_json::Value::from(String::from_utf8_lossy(k));
  match std::str::from_utf8(v) {
    Ok(v) => format!("{{\"key\":{key},\"value\":{}}}", serde_json::Value::from(v)),
    Err(_) => format!(
      "{{\"key\":{key},\"raw_value\":\"{}\"}}",
      base64::engine::general_purpose::STANDARD.encode(v)
    ),
  }
}

/// `ShadowDecision`'s JSON, with its fields in proto order.
fn shadow_decision_json(result: &str, status: u32, headers: &[(Vec<u8>, Vec<u8>)]) -> String {
  let mut json = format!("{{\"check_result\":\"{result}\"");
  if status != 0 {
    json.push_str(&format!(",\"status_code\":{status}"));
  }
  if !headers.is_empty() {
    let headers: Vec<_> = headers.iter().map(|(k, v)| header_json(k, v)).collect();
    json.push_str(&format!(",\"response_headers\":[{}]", headers.join(",")));
  }
  json.push('}');
  json
}

fn text(v: &[u8]) -> String {
  String::from_utf8_lossy(v).into_owned()
}

/// `addressToProtobufAddress`.
fn address(a: SocketAddr) -> Address {
  crate::with(|out: &mut Address| {
    out.address = Some(AddressKind::SocketAddress(crate::with(
      |s: &mut SocketAddress| {
        s.address = a.ip().to_string();
        s.port_specifier = Some(PortSpecifier::PortValue(a.port().into()));
      },
    )));
  })
}

/// A peer's principal: its first SAN of the first kind it has, else its subject.
fn principal(sans: &[&Vec<String>], subject: &str) -> String {
  let first = sans.iter().find_map(|s| s.first());
  text(&sanitize_utf8(
    first.map_or(subject, String::as_str).as_bytes(),
  ))
}

/// `fillMetadataContext`: the namespaces of `source` that are listed.
fn metadata_context(source: &Metadata, namespaces: &[String], typed: &[String]) -> Metadata {
  crate::with(|m: &mut Metadata| {
    for ns in namespaces {
      if let Some(v) = source.filter_metadata.get(ns) {
        m.filter_metadata.insert(ns.clone(), v.clone());
      }
    }
    for ns in typed {
      if let Some(v) = source.typed_filter_metadata.get(ns) {
        m.typed_filter_metadata.insert(ns.clone(), v.clone());
      }
    }
  })
}

/// `ext_authz::Filter`.
struct Filter {
  config: Arc<Config>,
  skip_check: bool,
  buffer_data: bool,
  allow_partial_message: bool,
  max_request_bytes: u64,
  /// `FilterReturn::StopDecoding`: the request waits for the service.
  stopped: bool,
  initiating_call: bool,
  call: Option<Call>,
  /// The cluster of the route when the call started.
  cluster: Option<String>,
  start_ns: Option<u64>,
  /// The response headers to add, to set, to add if absent and to overwrite if present.
  response_headers: [Headers; 4],
}

impl Filter {
  fn new(config: Arc<Config>) -> Self {
    Self {
      config,
      skip_check: false,
      buffer_data: false,
      allow_partial_message: false,
      max_request_bytes: 0,
      stopped: false,
      initiating_call: false,
      call: None,
      cluster: None,
      start_ns: None,
      response_headers: Default::default(),
    }
  }

  /// `isBufferFull`.
  fn buffer_full(&self, cb: &mut dyn FilterCallbacks, processing: usize) -> bool {
    if !self.allow_partial_message {
      return false;
    }
    let buffered = cb
      .body_mut(BodyKind::BufferedRequest)
      .map_or(0, |b| b.len());
    (processing + buffered) as u64 >= self.max_request_bytes
  }

  /// `initiateCall`, with the request body buffered so far, if any.
  fn initiate_call(&mut self, cb: &mut dyn FilterCallbacks, body: Option<Vec<u8>>) {
    if self.stopped {
      return;
    }
    let routes = cb.route_configs();
    let per_route: Vec<&PerRoute> = routes
      .iter()
      .filter_map(|r| r.downcast_ref::<PerRoute>())
      .collect();
    let mut context_extensions = HashMap::new();
    for r in &per_route {
      context_extensions.extend(r.context_extensions.clone());
    }
    let service = per_route
      .last()
      .and_then(|r| r.client.clone())
      .unwrap_or_else(|| self.config.client.clone());
    let started = match service {
      Service::Http(client) => {
        let mut callout = self.request(cb, &client, body);
        // `setSampled`: the span is not sampled unless the client's spans are emitted, and
        // follows the stream's own decision if they are.
        let emit = per_route
          .iter()
          .rev()
          .find_map(|r| r.emit_client_span)
          .unwrap_or(self.config.emit_client_span);
        callout.span = Some(crate::filter::CalloutSpan {
          name: format!("async {} egress", client.cluster),
          sampled: (!emit).then_some(false),
          ext_authz: true,
        });
        self.calling(cb);
        cb.http_callout(callout).map(|id| Call::Http(id, client))
      },
      Service::Grpc(client) => {
        let message = self.check_request(cb, body, context_extensions);
        self.calling(cb);
        client
          .send(cb, CHECK_PATH, &message.encode_to_vec())
          .map(Call::Grpc)
      },
    };
    match started {
      Ok(call) => self.call = Some(call),
      Err(_) => self.on_complete(cb, Response::error()),
    }
    self.initiating_call = false;
  }

  fn calling(&mut self, cb: &mut dyn FilterCallbacks) {
    self.start_ns = cb.stream_info().map(|i| i.now_ns);
    self.stopped = true;
    self.cluster = cb.cluster_name().map(str::to_string);
    self.initiating_call = true;
  }

  /// The allowed request headers, merged after `,` and sanitized unless raw.
  fn header_entries(&self, request: &HeaderMap) -> Headers {
    let config = &self.config;
    let mut entries: Headers = Vec::new();
    for (k, v) in request.iter() {
      if k == PARTIAL_BODY
        || config
          .disallowed_headers
          .as_ref()
          .is_some_and(|m| m.matches(k))
        || config
          .allowed_headers
          .as_ref()
          .is_some_and(|m| !m.matches(k))
      {
        continue;
      }
      if config.encode_raw_headers {
        entries.push((k.to_vec(), v.to_vec()));
        continue;
      }
      let v = sanitize_utf8(v);
      match entries.iter_mut().find(|(e, _)| e == k) {
        Some((_, joined)) => {
          joined.push(b',');
          joined.extend_from_slice(&v);
        },
        None => entries.push((k.to_vec(), v)),
      }
    }
    entries
  }

  /// As much of the buffered body as the service may see, and whether that is only part of it.
  fn body_part(&self, buffer: &[u8]) -> (Vec<u8>, &'static [u8]) {
    let len = buffer.len().min(self.max_request_bytes as usize);
    let partial: &[u8] = if len != buffer.len() {
      b"true"
    } else {
      b"false"
    };
    (buffer[.. len].to_vec(), partial)
  }

  /// `CheckRequestUtils::createHttpCheck`.
  fn check_request(
    &self,
    cb: &dyn FilterCallbacks,
    body: Option<Vec<u8>>,
    context_extensions: HashMap<String, String>,
  ) -> auth::CheckRequest {
    use auth::attribute_context::{HttpRequest, Peer, Request, TlsSession};
    let config = &self.config;
    let request = cb
      .headers(HeaderKind::RequestHeaders)
      .cloned()
      .unwrap_or_default();
    let header = |k: &[u8]| text(&sanitize_utf8(request.get(k).unwrap_or_default()));
    let info = cb.stream_info().unwrap_or_default();
    let certs = info.certificates;
    let source = crate::with(|p: &mut Peer| {
      p.address = info.connection_remote.map(address);
      if let Some(c) = certs {
        p.principal = principal(&[&c.peer_uri_sans, &c.peer_dns_sans], &c.peer_subject);
        if config.include_peer_certificate {
          p.certificate = crate::request_headers::url_encode(&c.peer_certificate);
        }
      }
      p.service = header(b"x-envoy-downstream-service-cluster");
    });
    let destination = crate::with(|p: &mut Peer| {
      p.address = info.local.map(address);
      if let Some(c) = certs {
        p.principal = principal(&[&c.local_uri_sans], &c.local_subject);
      }
    });
    let mut entries = self.header_entries(&request);
    let http = crate::with(|h: &mut HttpRequest| {
      h.id = (config.random)().to_string();
      h.method = header(b":method");
      h.path = header(b":path");
      h.host = header(b":authority");
      h.scheme = header(b":scheme");
      h.size = info.bytes_received as i64;
      h.protocol = info.protocol().to_string();
      if let Some(buffer) = &body {
        let (data, partial) = self.body_part(buffer);
        if config.pack_as_bytes {
          h.raw_body = data;
        } else {
          h.body = text(&sanitize_utf8(&data));
        }
        entries.push((PARTIAL_BODY.to_vec(), partial.to_vec()));
      }
      if config.encode_raw_headers {
        h.header_map = Some(crate::with(
          |m: &mut envoy_types::pb::envoy::config::core::v3::HeaderMap| {
            m.headers = entries
              .iter()
              .map(|(k, v)| {
                crate::with(|hv: &mut HeaderValue| {
                  hv.key = text(k);
                  hv.raw_value = v.clone();
                })
              })
              .collect();
          },
        ));
      } else {
        h.headers = entries.iter().map(|(k, v)| (text(k), text(v))).collect();
      }
    });
    let time = crate::with(|t: &mut Timestamp| {
      t.seconds = (info.start_ms / 1000) as i64;
      t.nanos = ((info.start_ms % 1000) * 1_000_000) as i32;
    });
    let dynamic = cb.dynamic_metadata().unwrap_or_else(|| metadata::empty());
    let route = cb.route_metadata();
    let attributes = crate::with(|a: &mut auth::AttributeContext| {
      a.source = Some(source);
      a.destination = Some(destination);
      a.request = Some(crate::with(|r: &mut Request| {
        r.time = Some(time);
        r.http = Some(http);
      }));
      if config.include_tls_session {
        a.tls_session = Some(crate::with(|t: &mut TlsSession| {
          t.sni = info.requested_server_name.to_string();
        }));
      }
      a.context_extensions = context_extensions;
      a.metadata_context = Some(metadata_context(
        dynamic,
        &config.metadata_context_namespaces,
        &config.typed_metadata_context_namespaces,
      ));
      a.route_metadata_context = Some(match route {
        Some(m) => metadata_context(
          m,
          &config.route_metadata_context_namespaces,
          &config.route_typed_metadata_context_namespaces,
        ),
        None => Metadata::default(),
      });
    });
    crate::with(|c: &mut auth::CheckRequest| c.attributes = Some(attributes))
  }

  /// `createHttpCheck` and `RawHttpClientImpl::check`: the request headers the service may see,
  /// and as much of the body as it may.
  fn request(
    &self,
    cb: &mut dyn FilterCallbacks,
    client: &HttpClient,
    body: Option<Vec<u8>>,
  ) -> HttpCallout {
    let request = cb
      .headers(HeaderKind::RequestHeaders)
      .cloned()
      .unwrap_or_default();
    let mut entries = self.header_entries(&request);
    let mut payload = Vec::new();
    if let Some(buffer) = body {
      let (data, partial) = self.body_part(&buffer);
      payload = data;
      entries.push((PARTIAL_BODY.to_vec(), partial.to_vec()));
    }
    let mut headers = HeaderMap::new();
    headers.add(b"content-length", payload.len().to_string().as_bytes());
    for (k, v) in entries {
      if k == b"content-length" {
        continue;
      }
      if k == b":path" && !client.path_override.is_empty() {
        headers.add(&k, client.path_override.as_bytes());
      } else if k == b":path" {
        headers.add(&k, &[client.path_prefix.as_bytes(), &v].concat());
      } else {
        headers.add(&k, &v);
      }
    }
    if let Some(info) = cb.stream_info() {
      client
        .headers_to_add
        .apply_to_local_reply(&mut headers, &request, &info);
    }
    HttpCallout {
      cluster: client.cluster.clone(),
      headers: headers.pairs(),
      body: payload,
      timeout_ms: client.timeout_ms,
      skip_xff: true,
      skip_internal: false,
      span: None,
      retry: client.retry.clone(),
    }
  }

  /// `continueDecoding`.
  fn continue_decoding(&mut self, cb: &mut dyn FilterCallbacks) {
    self.buffer_data = false;
    self.stopped = false;
    if !self.initiating_call {
      cb.continue_decoding();
    }
  }

  /// Adds to a counter of the stats of the request's cluster.
  fn charge_cluster(&self, cb: &mut dyn FilterCallbacks, name: &Arc<str>) {
    if let Some(cluster) = &self.cluster {
      cb.charge_cluster_counter(cluster, name);
    }
  }

  /// `rejectResponse`.
  fn reject(&self, cb: &mut dyn FilterCallbacks) {
    self.charge_cluster(cb, &self.config.stats.cluster.invalid);
    self.config.stats.invalid.inc();
    cb.set_response_flag(ResponseFlag::UnauthorizedExternalService);
    cb.send_local_reply(LocalReply {
      status: 500,
      details: INVALID.to_string(),
      ..LocalReply::default()
    });
  }

  /// `setShadowFilterState`.
  fn set_shadow_decision(&self, cb: &mut dyn FilterCallbacks, r: &Response) {
    let (result, status, headers) = match r.status {
      Status::Ok => ("OK", 200, &[][..]),
      Status::Denied => {
        self.config.stats.shadow_denied.inc();
        ("DENIED", r.status_code, &r.headers_to_set[..])
      },
      Status::Error => {
        self.config.stats.shadow_error.inc();
        let status = match r.status_code {
          0 => self.config.status_on_error,
          s => s,
        };
        ("ERROR", status, &[][..])
      },
    };
    let json = shadow_decision_json(result, status, headers).into_bytes();
    if let Some(state) = cb.filter_state_mut() {
      state.set(
        &format!("{}.shadow", self.config.name),
        Object::Bytes(json),
        LifeSpan::FilterChain,
      );
    }
  }

  /// `onComplete`.
  fn on_complete(&mut self, cb: &mut dyn FilterCallbacks, mut r: Response) {
    self.call = None;
    if r.saw_invalid_append_actions && self.config.validate_mutations {
      return self.reject(cb);
    }
    if !r.dynamic_metadata.fields.is_empty() {
      if !self.config.enable_dynamic_metadata_ingestion {
        self.config.stats.ignored_dynamic_metadata.inc();
      } else {
        if let (Some(start), Status::Ok) = (self.start_ns, r.status) {
          let now = cb.stream_info().map_or(start, |i| i.now_ns);
          r.dynamic_metadata.fields.insert(
            "ext_authz_duration".to_string(),
            metadata::value(Kind::NumberValue(
              (now.saturating_sub(start) / 1_000_000) as f64,
            )),
          );
        }
        if let Some(m) = cb.dynamic_metadata_mut() {
          metadata::merge(m, METADATA_NAMESPACE, r.dynamic_metadata.clone());
        }
      }
    }
    match r.status {
      Status::Ok => self.allow(cb, r),
      Status::Denied => self.deny(cb, r),
      Status::Error => self.fail(cb, r),
    }
  }

  fn allow(&mut self, cb: &mut dyn FilterCallbacks, mut r: Response) {
    let config = self.config.clone();
    if config.clear_route_cache && config.clears_route_cache(&r) {
      cb.clear_route_cache();
    }
    let mut mutations: Vec<(Operation, &[u8], &[u8], bool)> = Vec::new();
    for (k, v) in &r.headers_to_set {
      mutations.push((Operation::Set, k, v, true));
    }
    for (k, v) in &r.headers_to_add {
      mutations.push((Operation::Set, k, v, false));
    }
    for (op, k, v, set) in mutations {
      match config.check_mutation(op, k, v) {
        Check::Ok => {
          let key = k.to_ascii_lowercase();
          let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
            continue;
          };
          if set {
            h.remove(&key);
          }
          h.add_request_header(&key, v);
        },
        Check::Ignore => {},
        Check::Fail => return self.reject(cb),
      }
    }
    for k in &r.headers_to_remove {
      if config.validate_mutations && !name_is_valid(k) {
        continue;
      }
      if config.mutation_rules.is_none() && !removable(k) {
        continue;
      }
      let key = k.to_ascii_lowercase();
      match config.check_mutation(Operation::Remove, &key, b"") {
        Check::Ok => {
          if let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) {
            h.remove(&key);
          }
        },
        Check::Ignore => {},
        Check::Fail => return self.reject(cb),
      }
    }
    let lists = [
      std::mem::take(&mut r.response_headers_to_add),
      std::mem::take(&mut r.response_headers_to_set),
      std::mem::take(&mut r.response_headers_to_add_if_absent),
      std::mem::take(&mut r.response_headers_to_overwrite_if_exists),
    ];
    for (i, list) in lists.into_iter().enumerate() {
      if config.validate_mutations
        && list
          .iter()
          .any(|(k, v)| !name_is_valid(k) || !value_is_valid(v))
      {
        return self.reject(cb);
      }
      self.response_headers[i] = list;
    }
    if !self.modify_query_parameters(cb, &r) {
      return self.reject(cb);
    }
    self.charge_cluster(cb, &config.stats.cluster.ok);
    if config.shadow_mode {
      self.set_shadow_decision(cb, &r);
    }
    config.stats.ok.inc();
    self.continue_decoding(cb);
  }

  /// `modifyQueryParameters`, then the request's path with them; false if they are rejected.
  fn modify_query_parameters(&self, cb: &mut dyn FilterCallbacks, r: &Response) -> bool {
    if r.query_parameters_to_set.is_empty() && r.query_parameters_to_remove.is_empty() {
      return true;
    }
    let validate = self.config.validate_mutations;
    let headers = cb.headers_mut(HeaderKind::RequestHeaders);
    let Some((h, path)) = headers.and_then(|h| h.get(b":path").map(<[u8]>::to_vec).map(|p| (h, p)))
    else {
      return !validate;
    };
    let mut params = QueryParams::parse(&path);
    for (k, v) in &r.query_parameters_to_set {
      if validate && !(url_encoded(k) && url_encoded(v)) {
        return false;
      }
      params.overwrite(k.as_bytes(), v.as_bytes());
    }
    for k in &r.query_parameters_to_remove {
      params.remove(k.as_bytes());
    }
    h.set_in_place(b":path", &params.replace_query_string(&path));
    true
  }

  fn truncate(&self, body: &mut Vec<u8>) {
    let max = self.config.max_denied_response_body_bytes;
    if max > 0 {
      body.truncate(max);
    }
  }

  fn deny(&mut self, cb: &mut dyn FilterCallbacks, mut r: Response) {
    let config = self.config.clone();
    config.stats.denied.inc();
    self.charge_cluster(cb, &config.stats.cluster.denied);
    if let Some(cluster) = self
      .cluster
      .as_deref()
      .filter(|_| config.charge_cluster_response_stats)
    {
      cb.charge_cluster_response_code(cluster, r.status_code);
    }
    if config.shadow_mode {
      self.set_shadow_decision(cb, &r);
      return self.continue_decoding(cb);
    }
    if config.validate_mutations
      && r
        .headers_to_set
        .iter()
        .any(|(k, v)| !name_is_valid(k) || !value_is_valid(v))
    {
      return self.reject(cb);
    }
    self.truncate(&mut r.body);
    cb.set_response_flag(ResponseFlag::UnauthorizedExternalService);
    let headers: Vec<_> = r
      .headers_to_set
      .into_iter()
      .map(|(k, v)| (k.to_ascii_lowercase(), v))
      .collect();
    cb.send_local_reply(LocalReply {
      status: r.status_code,
      remove_headers: headers.iter().map(|(k, _)| k.clone()).collect(),
      headers,
      body: r.body,
      details: DENIED.to_string(),
      grpc_status: None,
    });
  }

  fn fail(&mut self, cb: &mut dyn FilterCallbacks, mut r: Response) {
    let config = self.config.clone();
    self.charge_cluster(cb, &config.stats.cluster.error);
    config.stats.error.inc();
    if config.shadow_mode {
      self.set_shadow_decision(cb, &r);
      return self.continue_decoding(cb);
    }
    // `validateAndClearInvalidErrorResponseAttributes`.
    if config.validate_mutations
      && r
        .headers_to_set
        .iter()
        .any(|(k, v)| !name_is_valid(k) || !value_is_valid(v))
    {
      r.headers_to_set.clear();
      r.body.clear();
      r.status_code = 0;
    }
    self.truncate(&mut r.body);
    if config.failure_mode_allow {
      config.stats.failure_mode_allowed.inc();
      self.charge_cluster(cb, &config.stats.cluster.failure_mode_allowed);
      if config.failure_mode_allow_header_add {
        if let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) {
          h.add_request_header(FAILURE_MODE_ALLOWED, b"true");
        }
      }
      return self.continue_decoding(cb);
    }
    cb.set_response_flag(ResponseFlag::UnauthorizedExternalService);
    let lower = |h: Headers| h.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v));
    let headers: Headers = lower(r.headers_to_set).collect();
    let remove_headers = headers.iter().map(|(k, _)| k.clone()).collect();
    cb.send_local_reply(LocalReply {
      status: match r.status_code {
        0 => config.status_on_error,
        s => s,
      },
      body: r.body,
      details: ERROR.to_string(),
      headers,
      remove_headers,
      grpc_status: None,
    });
  }

  fn grpc_call(&mut self, stream_id: u64) -> Option<&mut grpc::Call> {
    match &mut self.call {
      Some(Call::Grpc(c)) if c.stream_id == stream_id => Some(c),
      _ => None,
    }
  }

  /// `GrpcClientImpl::onSuccess` or `onFailure`, once the call ends.
  fn grpc_done(&mut self, cb: &mut dyn FilterCallbacks, outcome: Option<grpc::Outcome>) {
    let Some(outcome) = outcome else {
      return;
    };
    let check =
      outcome.and_then(|m| auth::CheckResponse::decode(&m[..]).map_err(|_| grpc::INTERNAL));
    let answered = check.is_ok();
    let response = check.map_or_else(
      |_| Response::error(),
      |c| grpc_response(c, self.config.read_raw_header_value),
    );
    // `GrpcClientImpl::onSuccess` tags the call's span with what the service said.
    if let (Some(Call::Grpc(call)), true) = (&self.call, answered) {
      call.tag(
        "ext_authz_status",
        match response.status {
          Status::Ok => "ext_authz_ok",
          Status::Error => "ext_authz_error",
          Status::Denied => "ext_authz_unauthorized",
        },
      );
    }
    self.on_complete(cb, response);
  }

  /// The decoding buffer once `addDecodedData` took the body chunk the hook got.
  fn body_with_chunk(cb: &mut dyn FilterCallbacks) -> Vec<u8> {
    let chunk = cb
      .body_mut(BodyKind::ReceivedRequest)
      .cloned()
      .unwrap_or_default();
    if cb.received_buffered_body(Direction::Decode) {
      return chunk;
    }
    let mut body = cb
      .body_mut(BodyKind::BufferedRequest)
      .cloned()
      .unwrap_or_default();
    body.extend_from_slice(&chunk);
    body
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    let route = cb.route_config();
    let per_route = route.as_ref().and_then(|r| r.downcast_ref::<PerRoute>());
    self.skip_check = cb.route_metadata().is_none() || per_route.is_some_and(|r| r.disabled);
    if self.skip_check {
      return HeadersStatus::Continue;
    }
    let config = self.config.clone();
    if !config.filter_enabled(cb) {
      config.stats.disabled.inc();
      if !config.deny_at_disable() {
        return HeadersStatus::Continue;
      }
      cb.set_response_flag(ResponseFlag::UnauthorizedExternalService);
      if config.shadow_mode {
        let r = Response {
          status: Status::Denied,
          status_code: config.status_on_error,
          ..Response::default()
        };
        self.set_shadow_decision(cb, &r);
        return HeadersStatus::Continue;
      }
      cb.send_local_reply(LocalReply {
        status: config.status_on_error,
        details: ERROR.to_string(),
        ..LocalReply::default()
      });
      return HeadersStatus::StopIteration;
    }
    let route_body = per_route.and_then(|r| r.with_request_body);
    let upgrade = cb.headers(HeaderKind::RequestHeaders).is_some_and(|h| {
      crate::upgrade::is_websocket(h)
        || (h.get(b":method") == Some(b"CONNECT")
          && h
            .get(b":protocol")
            .is_some_and(|p| !p.is_empty() && p != b"bytestream"))
    });
    self.buffer_data = (config.with_request_body.is_some() || route_body.is_some())
      && !per_route.is_some_and(|r| r.disable_request_body_buffering)
      && !(end_stream || upgrade);
    self.max_request_bytes = config.with_request_body.map_or(0, |b| b.max_request_bytes);
    if self.buffer_data {
      let body = route_body.or(config.with_request_body);
      self.allow_partial_message = body.is_some_and(|b| b.allow_partial_message);
      if let Some(b) = route_body {
        self.max_request_bytes = b.max_request_bytes;
      }
      if !self.allow_partial_message {
        cb.set_buffer_limit(self.max_request_bytes);
      }
      return HeadersStatus::StopIteration;
    }
    self.initiate_call(cb, None);
    if self.stopped {
      HeadersStatus::StopAllIterationAndWatermark
    } else {
      HeadersStatus::Continue
    }
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if !self.buffer_data || self.skip_check {
      return DataStatus::Continue;
    }
    let chunk = cb
      .body_mut(BodyKind::ReceivedRequest)
      .map_or(0, |b| b.len());
    if !end_stream && !self.buffer_full(cb, chunk) {
      return DataStatus::StopIterationAndBuffer;
    }
    let body = Self::body_with_chunk(cb);
    self.initiate_call(cb, Some(body));
    if self.stopped {
      DataStatus::StopIterationAndWatermark
    } else {
      DataStatus::Continue
    }
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if !self.buffer_data || self.skip_check {
      return TrailersStatus::Continue;
    }
    if !self.stopped {
      let body = cb.body_mut(BodyKind::BufferedRequest).cloned();
      self.initiate_call(cb, body);
    }
    if self.stopped {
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
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    let [add, set, add_if_absent, overwrite_if_exists] = &self.response_headers;
    for (k, v) in add {
      h.add_response_header(k, v);
    }
    for (k, v) in set {
      h.remove(k);
      h.add_response_header(k, v);
    }
    for (k, v) in add_if_absent {
      if !h.contains(k) {
        h.add_response_header(k, v);
      }
    }
    for (k, v) in overwrite_if_exists {
      if h.contains(k) {
        h.remove(k);
        h.add_response_header(k, v);
      }
    }
    HeadersStatus::Continue
  }

  fn on_http_callout_done(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    result: HttpCalloutResult,
  ) {
    let response = match &self.call {
      Some(Call::Http(id, client)) if *id == callout_id => client.response(result),
      _ => return,
    };
    self.on_complete(cb, response);
  }

  fn on_http_stream_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    headers: &HeaderMap,
    end_stream: bool,
  ) {
    let outcome = self
      .grpc_call(stream_id)
      .and_then(|c| c.on_headers(cb, headers, end_stream));
    self.grpc_done(cb, outcome);
  }

  fn on_http_stream_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
  ) {
    let outcome = self
      .grpc_call(stream_id)
      .and_then(|c| c.on_data(cb, data, end_stream));
    self.grpc_done(cb, outcome);
  }

  fn on_http_stream_trailers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    trailers: &HeaderMap,
  ) {
    let outcome = self.grpc_call(stream_id).map(|c| c.close(trailers));
    self.grpc_done(cb, outcome);
  }

  fn on_http_stream_reset(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    let outcome = self.grpc_call(stream_id).map(grpc::Call::reset);
    self.grpc_done(cb, outcome);
  }
}

#[cfg(test)]
mod tests;
