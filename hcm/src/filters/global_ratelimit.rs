//! Envoy's rate limit filter (`envoy.filters.http.ratelimit`): a request whose rate limits give
//! descriptors waits for a gRPC rate limit service to tell whether it is over the limit, and is
//! answered in the upstream's place when it is.

use super::grpc::{self, GrpcClient};
use super::rate_limit::{Descriptor, Policies, Request};
use super::FactoryContext;
use crate::filter::{
  DataStatus,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  ResponseFlag,
  TrailersStatus,
};
use crate::headers::HeaderMap;
use crate::router::mutation::HeaderMutations;
use crate::router::{millis, RouteConfig};
use crate::runtime::{self, Fraction};
use envoy_types::pb::envoy::config::core::v3::{ApiVersion, HeaderValue, RuntimeFractionalPercent};
use envoy_types::pb::envoy::config::route::v3::rate_limit::XRateLimitOption;
use envoy_types::pb::envoy::extensions::common::ratelimit::v3::RateLimitsOverrideOption;
use envoy_types::pb::envoy::extensions::filters::http::ratelimit::v3 as proto;
use envoy_types::pb::envoy::r#type::v3::{HttpStatus, StatusCode};
use envoy_types::pb::envoy::service::ratelimit::v3::rate_limit_response::rate_limit::Unit;
use envoy_types::pb::envoy::service::ratelimit::v3::rate_limit_response::{Code, DescriptorStatus};
use envoy_types::pb::envoy::service::ratelimit::v3::RateLimitResponse;
use prost::Message;
use proto::rate_limit::XRateLimitHeadersRfcVersion;
use proto::{RateLimit, RateLimitPerRoute};
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimitPerRoute";
const SHOULD_RATE_LIMIT: &str = "/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit";
const DEFAULT_TIMEOUT_MS: u64 = 20;
const DEFAULT_METADATA_NAMESPACE: &str = "envoy.filters.http.ratelimit";
/// The filter state object whose number the request's `hits_addend` is.
pub const HITS_ADDEND: &str = "envoy.ratelimit.hits_addend";
const ENABLED: &str = "ratelimit.http_filter_enabled";
const ENFORCING: &str = "ratelimit.http_filter_enforcing";
const RATE_LIMITED: &str = "request_rate_limited";
const RATE_LIMITER_ERROR: &str = "rate_limiter_error";

fn pgv(e: String) -> String {
  if crate::validation::is_cause(&e) {
    format!("Proto constraint validation failed ({e})")
  } else {
    e
  }
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  invalid(
    message,
    field,
    &format!("embedded message failed validation | caused by {cause}"),
  )
}

fn defined(message: &str, field: &str, ok: bool) -> Result<(), String> {
  if ok {
    Ok(())
  } else {
    Err(invalid(
      message,
      field,
      "value must be one of the defined enum values",
    ))
  }
}

fn validate_status(field: &str, s: &Option<HttpStatus>) -> Result<(), String> {
  let Some(s) = s else {
    return Ok(());
  };
  let reason = match s.code {
    0 => "value must not be in list [Empty]",
    c if StatusCode::try_from(c).is_err() => "value must be one of the defined enum values",
    _ => return Ok(()),
  };
  Err(embedded(
    "RateLimit",
    field,
    invalid("HttpStatus", "Code", reason),
  ))
}

fn validate_fraction(field: &str, f: &Option<RuntimeFractionalPercent>) -> Result<(), String> {
  if f.as_ref().is_some_and(|f| f.default_value.is_none()) {
    return Err(embedded(
      "RateLimit",
      field,
      invalid(
        "RuntimeFractionalPercent",
        "DefaultValue",
        "value is required",
      ),
    ));
  }
  Ok(())
}

/// The rate limits of a configuration, with the index of an invalid one in its error.
fn rate_limits(
  message: &str,
  c: &[envoy_types::pb::envoy::config::route::v3::RateLimit],
) -> Result<Policies, String> {
  Policies::with_limits(c).map_err(|(i, e)| {
    if crate::validation::is_cause(&e) {
      pgv(embedded(message, &format!("RateLimits[{i}]"), e))
    } else {
      e
    }
  })
}

/// Validates the configuration as its constraints say, and returns its rate limit service.
fn validate(c: &RateLimit) -> Result<GrpcClient, String> {
  const M: &str = "RateLimit";
  if c.domain.is_empty() {
    return Err(invalid(
      M,
      "Domain",
      "value length must be at least 1 characters",
    ));
  }
  if !["internal", "external", "both", ""].contains(&c.request_type.as_str()) {
    return Err(invalid(
      M,
      "RequestType",
      "value must be in list [internal external both ]",
    ));
  }
  let Some(service) = &c.rate_limit_service else {
    return Err(invalid(M, "RateLimitService", "value is required"));
  };
  let service_error = |e: String| embedded(M, "RateLimitService", e);
  let Some(grpc_service) = &service.grpc_service else {
    return Err(service_error(invalid(
      "RateLimitServiceConfig",
      "GrpcService",
      "value is required",
    )));
  };
  let client = GrpcClient::new(grpc_service, DEFAULT_TIMEOUT_MS).map_err(|e| {
    if crate::validation::is_cause(&e) {
      service_error(embedded("RateLimitServiceConfig", "GrpcService", e))
    } else {
      e
    }
  })?;
  defined(
    "RateLimitServiceConfig",
    "TransportApiVersion",
    ApiVersion::try_from(service.transport_api_version).is_ok(),
  )
  .map_err(service_error)?;
  defined(
    M,
    "EnableXRatelimitHeaders",
    XRateLimitHeadersRfcVersion::try_from(c.enable_x_ratelimit_headers).is_ok(),
  )?;
  validate_status("RateLimitedStatus", &c.rate_limited_status)?;
  if c.response_headers_to_add.len() > 10 {
    return Err(invalid(
      M,
      "ResponseHeadersToAdd",
      "value must contain no more than 10 item(s)",
    ));
  }
  validate_status("StatusOnError", &c.status_on_error)?;
  validate_fraction("FilterEnabled", &c.filter_enabled)?;
  validate_fraction("FilterEnforced", &c.filter_enforced)?;
  validate_fraction("FailureModeDenyPercent", &c.failure_mode_deny_percent)?;
  Ok(client)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestType {
  Internal,
  External,
  Both,
}

/// `FilterConfig`.
#[derive(Debug)]
struct Config {
  domain: String,
  request_type: RequestType,
  failure_mode_deny: bool,
  x_ratelimit_headers: bool,
  rate_limited_status: u32,
  retry_after: bool,
  x_envoy_ratelimited: bool,
  rate_limited_grpc_status: Option<u32>,
  response_headers: HeaderMutations,
  status_on_error: u32,
  filter_enabled: Option<Fraction>,
  filter_enforced: Option<Fraction>,
  failure_mode_deny_percent: Option<Fraction>,
  rate_limits: Policies,
  metadata_namespace: String,
  override_option: RateLimitsOverrideOption,
  client: GrpcClient,
  cluster_stats: ClusterStats,
}

/// `Filters::Common::RateLimit::StatNames`: the names of the counters in the stats of a request's
/// cluster, `cluster.<cluster>.ratelimit.[<stat_prefix>.]<stat>`.
#[derive(Debug)]
struct ClusterStats {
  ok: Arc<str>,
  error: Arc<str>,
  failure_mode_allowed: Arc<str>,
  over_limit: Arc<str>,
  shadow_over_limit: Arc<str>,
}

impl ClusterStats {
  fn new(prefix: &str) -> Self {
    let named = |name: &str| -> Arc<str> {
      match prefix.is_empty() {
        true => format!("ratelimit.{name}").into(),
        false => format!("ratelimit.{prefix}.{name}").into(),
      }
    };
    Self {
      ok: named("ok"),
      error: named("error"),
      failure_mode_allowed: named("failure_mode_allowed"),
      over_limit: named("over_limit"),
      shadow_over_limit: named("shadow_over_limit"),
    }
  }
}

impl Config {
  fn new(bytes: &[u8]) -> Result<Self, String> {
    let c = RateLimit::decode(bytes).map_err(|e| e.to_string())?;
    crate::deprecated::rate_limit_filter(&c)?;
    let mut client = validate(&c).map_err(pgv)?;
    let response_headers = HeaderMutations::new(&c.response_headers_to_add, &[])?;
    let rate_limits = rate_limits("RateLimit", &c.rate_limits)?;
    let override_option = RateLimitsOverrideOption::try_from(c.rate_limits_override_option)
      .map_err(|_| {
        pgv(invalid(
          "RateLimit",
          "RateLimitsOverrideOption",
          "value must be one of the defined enum values",
        ))
      })?;
    let service = c.rate_limit_service.as_ref();
    if service.is_some_and(|s| crate::deprecated::is_api_v2(s.transport_api_version)) {
      return Err(
        "V2 xDS transport protocol version is deprecated in the rate limit filter's \
         rate_limit_service. The v2 xDS major version has been removed and is no longer \
         supported. See the advice in https://www.envoyproxy.io/docs/envoy/latest/faq/api/envoy_v3."
          .to_string(),
      );
    }
    client.set_timeout(c.timeout.as_ref().map_or(DEFAULT_TIMEOUT_MS, millis));
    let rate_limited_status = match c.rate_limited_status.as_ref().map_or(0, |s| s.code) {
      code if code >= 400 => code as u32,
      _ => 429,
    };
    let status_on_error = match c.status_on_error.as_ref().map_or(0, |s| s.code) {
      code @ 100 ..= 511 => code as u32,
      _ => 500,
    };
    if c.filter_enabled.is_none() {
      runtime::declare_integer(ENABLED);
    }
    if c.filter_enforced.is_none() {
      runtime::declare_integer(ENFORCING);
    }
    let cluster_stats = ClusterStats::new(&c.stat_prefix);
    Ok(Self {
      domain: c.domain,
      request_type: match c.request_type.as_str() {
        "internal" => RequestType::Internal,
        "external" => RequestType::External,
        _ => RequestType::Both,
      },
      failure_mode_deny: c.failure_mode_deny,
      x_ratelimit_headers: c.enable_x_ratelimit_headers
        == XRateLimitHeadersRfcVersion::DraftVersion03 as i32,
      rate_limited_status,
      retry_after: c.enable_retry_after_header && rate_limited_status == 429,
      x_envoy_ratelimited: !c.disable_x_envoy_ratelimited_header,
      rate_limited_grpc_status: c
        .rate_limited_as_resource_exhausted
        .then_some(grpc::RESOURCE_EXHAUSTED),
      response_headers,
      status_on_error,
      filter_enabled: c.filter_enabled.as_ref().map(Fraction::new),
      filter_enforced: c.filter_enforced.as_ref().map(Fraction::new),
      failure_mode_deny_percent: c.failure_mode_deny_percent.as_ref().map(Fraction::new),
      rate_limits,
      metadata_namespace: if c.metadata_namespace.is_empty() {
        DEFAULT_METADATA_NAMESPACE.to_string()
      } else {
        c.metadata_namespace
      },
      override_option,
      client,
      cluster_stats,
    })
  }

  fn enabled(&self) -> bool {
    match &self.filter_enabled {
      Some(f) => f.enabled(),
      None => runtime::percent_enabled(ENABLED, 100, random),
    }
  }

  fn enforced(&self) -> bool {
    match &self.filter_enforced {
      Some(f) => f.enabled(),
      None => runtime::percent_enabled(ENFORCING, 100, random),
    }
  }

  fn failure_mode_allow(&self) -> bool {
    match &self.failure_mode_deny_percent {
      Some(f) => !f.enabled(),
      None => !self.failure_mode_deny,
    }
  }
}

fn random() -> u64 {
  uuid::Uuid::new_v4().as_u64_pair().0
}

/// `FilterConfigPerRoute`.
#[derive(Debug)]
struct PerRoute {
  override_option: RateLimitsOverrideOption,
  domain: String,
  rate_limits: Policies,
}

pub fn new_route_config(bytes: &[u8]) -> Result<RouteConfig, String> {
  const M: &str = "RateLimitPerRoute";
  let c = RateLimitPerRoute::decode(bytes).map_err(|e| e.to_string())?;
  crate::deprecated::rate_limit_per_route(&c)?;
  let rate_limits = rate_limits(M, &c.rate_limits)?;
  let override_option =
    RateLimitsOverrideOption::try_from(c.rate_limits_override_option).map_err(|_| {
      pgv(invalid(
        M,
        "RateLimitsOverrideOption",
        "value must be one of the defined enum values",
      ))
    })?;
  Ok(Arc::new(PerRoute {
    override_option,
    domain: c.domain,
    rate_limits,
  }))
}

pub fn new_factory(
  _: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  Ok(Box::new(Factory(Arc::new(Config::new(config)?))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      state: State::NotStarted,
      initiating_call: false,
      call: None,
      cluster: None,
      descriptors: Vec::new(),
      response_headers: None,
      populated: None,
    })
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  NotStarted,
  Calling,
  Complete,
  Responded,
}

/// What the service answered: `LimitStatus` with what `GrpcClientImpl::onSuccess` passes on.
#[derive(Debug, Default)]
struct Answer {
  over_limit: bool,
  error: bool,
  statuses: Vec<DescriptorStatus>,
  response_headers: Option<HeaderMap>,
  request_headers: Option<HeaderMap>,
  body: Vec<u8>,
  dynamic_metadata: Option<envoy_types::pb::google::protobuf::Struct>,
}

impl Answer {
  fn error() -> Self {
    Self {
      error: true,
      ..Self::default()
    }
  }

  /// `GrpcClientImpl::onSuccess`.
  fn new(r: RateLimitResponse) -> Self {
    let headers = |list: &[HeaderValue], add: fn(&mut HeaderMap, &[u8], &[u8])| {
      (!list.is_empty()).then(|| {
        let mut h = HeaderMap::new();
        for v in list {
          add(&mut h, v.key.as_bytes(), v.value.as_bytes());
        }
        h
      })
    };
    Self {
      over_limit: r.overall_code == Code::OverLimit as i32,
      error: false,
      response_headers: headers(&r.response_headers_to_add, HeaderMap::add_response_header),
      request_headers: headers(&r.request_headers_to_add, HeaderMap::add_request_header),
      statuses: r.statuses,
      body: r.raw_body,
      dynamic_metadata: r.dynamic_metadata,
    }
  }
}

/// The request message, encoded as `GrpcClientImpl::createRequest` builds it. Entry values are
/// the bytes the actions took, which need not be UTF-8.
fn request_message(domain: &str, descriptors: &[Descriptor], hits_addend: u32) -> Vec<u8> {
  #[derive(Clone, PartialEq, Message)]
  struct Entry {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
  }
  #[derive(Clone, PartialEq, Message)]
  struct Limit {
    #[prost(uint32, tag = "1")]
    requests_per_unit: u32,
    #[prost(int32, tag = "2")]
    unit: i32,
  }
  #[derive(Clone, PartialEq, Message)]
  struct Number {
    #[prost(uint64, tag = "1")]
    value: u64,
  }
  #[derive(Clone, PartialEq, Message)]
  struct Desc {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Entry>,
    #[prost(message, optional, tag = "2")]
    limit: Option<Limit>,
    #[prost(message, optional, tag = "3")]
    hits_addend: Option<Number>,
    #[prost(bool, tag = "4")]
    is_negative_hits: bool,
  }
  #[derive(Clone, PartialEq, Message)]
  struct Req {
    #[prost(string, tag = "1")]
    domain: String,
    #[prost(message, repeated, tag = "2")]
    descriptors: Vec<Desc>,
    #[prost(uint32, tag = "3")]
    hits_addend: u32,
  }
  Req {
    domain: domain.to_string(),
    descriptors: descriptors
      .iter()
      .map(|d| Desc {
        entries: d
          .entries
          .iter()
          .map(|(key, value)| Entry {
            key: key.clone(),
            value: value.clone(),
          })
          .collect(),
        limit: d.limit.map(|l| Limit {
          requests_per_unit: l.requests_per_unit,
          unit: l.unit,
        }),
        hits_addend: d.hits_addend.map(|value| Number { value }),
        is_negative_hits: d.is_negative_hits,
      })
      .collect(),
    hits_addend,
  }
  .encode_to_vec()
}

/// `XRateLimitHeaderUtils::convertRateLimitUnit`.
fn unit_seconds(unit: i32) -> u64 {
  match Unit::try_from(unit) {
    Ok(Unit::Second) => 1,
    Ok(Unit::Minute) => 60,
    Ok(Unit::Hour) => 60 * 60,
    Ok(Unit::Day) => 24 * 60 * 60,
    Ok(Unit::Week) => 7 * 24 * 60 * 60,
    Ok(Unit::Month) => 30 * 24 * 60 * 60,
    Ok(Unit::Year) => 365 * 24 * 60 * 60,
    _ => 0,
  }
}

/// `enableXRateLimitHeaders`: the option of the descriptor the status answers, else the filter's.
fn x_ratelimit_enabled(descriptors: &[Descriptor], index: usize, default: bool) -> bool {
  match descriptors.get(index).map(|d| d.x_ratelimit_option) {
    None | Some(XRateLimitOption::Unspecified) => default,
    Some(option) => option == XRateLimitOption::DraftVersion03,
  }
}

/// `XRateLimitHeaderUtils::populateHeaders`: the headers of the status with the least remaining.
fn add_x_ratelimit_headers(
  descriptors: &[Descriptor],
  enabled: bool,
  statuses: &[DescriptorStatus],
  headers: &mut HeaderMap,
) {
  let mut min: Option<(usize, &DescriptorStatus)> = None;
  for (i, s) in statuses.iter().enumerate() {
    if s.current_limit.is_some() && min.is_none_or(|(_, m)| s.limit_remaining < m.limit_remaining) {
      min = Some((i, s));
    }
  }
  let Some((index, min)) = min else {
    return;
  };
  if !x_ratelimit_enabled(descriptors, index, enabled) {
    return;
  }
  let mut quota_policy = String::new();
  for (i, s) in statuses.iter().enumerate() {
    let Some(limit) = &s.current_limit else {
      continue;
    };
    if !x_ratelimit_enabled(descriptors, i, enabled) {
      continue;
    }
    let multiplier = limit.unit_multiplier.map_or(1, |m| m.value).max(1);
    let window = unit_seconds(limit.unit) * u64::from(multiplier);
    if window == 0 {
      continue;
    }
    quota_policy.push_str(&format!(", {};w={window}", limit.requests_per_unit));
    if !limit.name.is_empty() {
      quota_policy.push_str(&format!(";name=\"{}\"", limit.name));
    }
  }
  let limit = min
    .current_limit
    .as_ref()
    .map_or(0, |l| l.requests_per_unit);
  headers.add(
    b"x-ratelimit-limit",
    format!("{limit}{quota_policy}").as_bytes(),
  );
  headers.add(
    b"x-ratelimit-remaining",
    min.limit_remaining.to_string().as_bytes(),
  );
  let reset = min.duration_until_reset.as_ref().map_or(0, |d| d.seconds);
  headers.add(b"x-ratelimit-reset", reset.to_string().as_bytes());
}

/// `populateRetryAfterHeader`: the longest reset of the statuses over the limit, at least a second,
/// unless the service sent one.
fn add_retry_after(statuses: &[DescriptorStatus], headers: &mut HeaderMap) {
  if headers.contains(b"retry-after") {
    return;
  }
  let reset = statuses
    .iter()
    .filter(|s| s.code == Code::OverLimit as i32)
    .map(|s| s.duration_until_reset.as_ref().map_or(0, |d| d.seconds))
    .max();
  if let Some(reset) = reset {
    headers.set(b"retry-after", reset.max(1).to_string().as_bytes());
  }
}

/// `UInt32Accessor` of the stream's `envoy.ratelimit.hits_addend`, else 0.
fn hits_addend(cb: &dyn FilterCallbacks) -> u32 {
  cb.filter_state()
    .and_then(|s| s.serialized(HITS_ADDEND))
    .and_then(|v| parse_hits_addend(&v))
    .unwrap_or(0)
}

/// `HitsAddendObjectFactory::createFromBytes`: the bytes as `absl::SimpleAtoi` reads a `uint32_t`.
pub fn parse_hits_addend(v: &[u8]) -> Option<u32> {
  std::str::from_utf8(v).ok()?.trim_ascii().parse().ok()
}

struct Filter {
  config: Arc<Config>,
  state: State,
  initiating_call: bool,
  call: Option<grpc::Call>,
  /// The route's cluster when the call started.
  cluster: Option<String>,
  descriptors: Vec<Descriptor>,
  /// What the response gets: the service's headers, then this filter's.
  response_headers: Option<HeaderMap>,
  /// The route's configurations, most specific first, and the domain, of the request's
  /// descriptors: those of the stream's are the same, as Envoy keeps the route.
  populated: Option<(Vec<RouteConfig>, String)>,
}

/// How long a call of descriptors that apply once the stream is done may outlive the stream, when
/// its client waits without end.
const STREAM_DONE_CALL_MS: u64 = 3_600_000;

impl Filter {
  /// `initiateCall`.
  fn initiate_call(&mut self, cb: &mut dyn FilterCallbacks) {
    let internal = cb
      .headers(HeaderKind::RequestHeaders)
      .and_then(|h| h.get(b"x-envoy-internal"))
      == Some(b"true");
    match self.config.request_type {
      RequestType::External if internal => return,
      RequestType::Internal if !internal => return,
      _ => {},
    }
    let Some((domain, descriptors)) = self.populate(cb, false) else {
      return;
    };
    self.descriptors = descriptors;
    if self.descriptors.is_empty() {
      return;
    }
    self.state = State::Calling;
    self.initiating_call = true;
    let message = request_message(&domain, &self.descriptors, hits_addend(cb));
    match self.config.client.send(cb, SHOULD_RATE_LIMIT, &message) {
      Ok(call) => self.call = Some(call),
      Err(_) => self.complete(cb, Answer::error()),
    }
    self.initiating_call = false;
  }

  /// `populateRateLimitDescriptors`, with the domain of the most specific route configuration,
  /// else the filter's: on the request, which picks the route, or once the stream is done, with
  /// the route the request had and the response's headers. None without a route that forwards to
  /// a cluster that exists.
  fn populate(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    on_stream_done: bool,
  ) -> Option<(String, Vec<Descriptor>)> {
    if !on_stream_done {
      let cluster = cb.cluster_name()?.to_string();
      if !crate::downstream::cluster_exists(&cluster) {
        return None;
      }
      self.cluster = Some(cluster);
      let mut routes = cb.route_configs();
      routes.retain(|r| r.is::<PerRoute>());
      routes.reverse();
      let domain = match routes.first().and_then(|r| r.downcast_ref::<PerRoute>()) {
        Some(r) if !r.domain.is_empty() => r.domain.clone(),
        _ => self.config.domain.clone(),
      };
      self.populated = Some((routes, domain));
    }
    let cluster = self.cluster.clone()?;
    let (routes, domain) = self.populated.as_ref()?;
    let per_route: Vec<&PerRoute> = routes
      .iter()
      .filter_map(|r| r.downcast_ref::<PerRoute>())
      .collect();
    let config = &*self.config;
    let domain = domain.clone();
    let option = per_route
      .iter()
      .map(|r| r.override_option)
      .find(|o| *o != RateLimitsOverrideOption::Unspecified)
      .unwrap_or(config.override_option);
    let all_levels = option == RateLimitsOverrideOption::AllLevels;
    let headers = cb.headers(HeaderKind::RequestHeaders)?;
    let request = Request {
      headers,
      response_headers: cb
        .headers(HeaderKind::ResponseHeaders)
        .filter(|_| on_stream_done),
      info: cb.stream_info().unwrap_or_default(),
      cluster: Some(&cluster),
      route_metadata: cb.route_metadata(),
    };
    // Without rate limits of its own or of the route's configurations the filter has no
    // descriptors: those of the route and its virtual host are deprecated.
    let mut out = Vec::new();
    let mut populated = false;
    let levels = if all_levels { per_route.len() } else { 1 };
    for r in per_route.iter().take(levels) {
      if !r.rate_limits.is_empty() {
        out.extend(r.rate_limits.populate(&request, on_stream_done));
        populated = true;
      }
    }
    if (!populated || all_levels) && !config.rate_limits.is_empty() {
      out.extend(config.rate_limits.populate(&request, on_stream_done));
    }
    Some((domain, out))
  }

  /// `onDestroy`, unless a call is still going: the descriptors that apply once the stream is done
  /// go to the service on a call of their own, which outlives the stream and whose answer nothing
  /// waits for.
  fn limit_on_stream_done(&mut self, cb: &mut dyn FilterCallbacks) {
    let Some((domain, descriptors)) = self.populate(cb, true) else {
      return;
    };
    if descriptors.is_empty() {
      return;
    }
    let message = request_message(&domain, &descriptors, hits_addend(cb));
    let client = &self.config.client;
    if let Ok(call) = client.send_untraced(cb, SHOULD_RATE_LIMIT, &message) {
      let ms = match client.timeout_ms() {
        0 => STREAM_DONE_CALL_MS,
        ms => ms,
      };
      cb.detach_http_stream(call.stream_id, ms, None);
    }
  }

  /// `Filter::complete`.
  fn complete(&mut self, cb: &mut dyn FilterCallbacks, answer: Answer) {
    self.state = State::Complete;
    self.call = None;
    let config = self.config.clone();
    self.response_headers = answer.response_headers;
    if let Some(s) = answer.dynamic_metadata.filter(|s| !s.fields.is_empty()) {
      if let Some(m) = cb.dynamic_metadata_mut() {
        crate::metadata::merge(m, &config.metadata_namespace, s);
      }
    }
    let stats = &config.cluster_stats;
    if let Some(cluster) = &self.cluster {
      if answer.statuses.iter().any(|s| s.shadow_over_limit) {
        cb.charge_cluster_counter(cluster, &stats.shadow_over_limit);
      }
      let status = match (answer.error, answer.over_limit) {
        (true, _) => &stats.error,
        (false, true) => &stats.over_limit,
        (false, false) => &stats.ok,
      };
      cb.charge_cluster_counter(cluster, status);
    }
    if answer.over_limit {
      if let Some(cluster) = &self.cluster {
        cb.charge_cluster_response_code(cluster, config.rate_limited_status);
      }
      if config.x_envoy_ratelimited {
        self
          .response_headers
          .get_or_insert_with(HeaderMap::new)
          .set_in_place(b"x-envoy-ratelimited", b"true");
      }
    }
    if !answer.statuses.is_empty() {
      add_x_ratelimit_headers(
        &self.descriptors,
        config.x_ratelimit_headers,
        &answer.statuses,
        self.response_headers.get_or_insert_with(HeaderMap::new),
      );
    }
    if answer.over_limit && config.enforced() {
      if config.retry_after {
        add_retry_after(
          &answer.statuses,
          self.response_headers.get_or_insert_with(HeaderMap::new),
        );
      }
      self.state = State::Responded;
      cb.set_response_flag(ResponseFlag::RateLimited);
      let reply = self.reply(cb, answer.body);
      cb.send_local_reply(reply);
    } else if answer.error {
      if config.failure_mode_allow() {
        if let Some(cluster) = &self.cluster {
          cb.charge_cluster_counter(cluster, &stats.failure_mode_allowed);
        }
        if !self.initiating_call {
          self.continue_decoding(cb, None);
        }
      } else {
        self.state = State::Responded;
        cb.set_response_flag(ResponseFlag::RateLimitServiceError);
        cb.send_local_reply(LocalReply {
          status: config.status_on_error,
          details: RATE_LIMITER_ERROR.to_string(),
          ..LocalReply::default()
        });
      }
    } else {
      self.continue_decoding(cb, answer.request_headers);
    }
  }

  /// `appendRequestHeaders`, then `continueDecoding`.
  fn continue_decoding(&mut self, cb: &mut dyn FilterCallbacks, add: Option<HeaderMap>) {
    if let (Some(add), Some(h)) = (add, cb.headers_mut(HeaderKind::RequestHeaders)) {
      for (k, v) in add.iter() {
        h.add_request_header(k, v);
      }
    }
    cb.continue_decoding();
  }

  /// The local reply to a request over the limit: the service's headers, without the reply's
  /// `content-type` when they have one, then the configured ones.
  fn reply(&mut self, cb: &dyn FilterCallbacks, body: Vec<u8>) -> LocalReply {
    let config = &*self.config;
    let mut headers = HeaderMap::new();
    headers.add(
      b":status",
      config.rate_limited_status.to_string().as_bytes(),
    );
    let mut remove_headers = Vec::new();
    if let Some(add) = self.response_headers.take() {
      if add.get(b"content-type").is_some_and(|v| !v.is_empty()) {
        remove_headers.push(b"content-type".to_vec());
      }
      for (k, v) in add.iter() {
        headers.add_response_header(k, v);
      }
    }
    let request = cb
      .headers(HeaderKind::RequestHeaders)
      .cloned()
      .unwrap_or_default();
    let info = cb.stream_info().unwrap_or_default();
    config
      .response_headers
      .apply_to_response(&mut headers, &request, &info);
    LocalReply {
      status: config.rate_limited_status,
      headers: headers
        .iter()
        .filter(|(k, _)| *k != b":status")
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect(),
      body,
      details: RATE_LIMITED.to_string(),
      grpc_status: config.rate_limited_grpc_status,
      remove_headers,
    }
  }

  fn grpc_call(&mut self, stream_id: u64) -> Option<&mut grpc::Call> {
    self.call.as_mut().filter(|c| c.stream_id == stream_id)
  }

  /// `GrpcClientImpl::onSuccess` or `onFailure`, once the call ends.
  fn grpc_done(&mut self, cb: &mut dyn FilterCallbacks, outcome: Option<grpc::Outcome>) {
    let Some(outcome) = outcome else {
      return;
    };
    let response =
      outcome.and_then(|m| RateLimitResponse::decode(&m[..]).map_err(|_| grpc::INTERNAL));
    // `GrpcClientImpl::onSuccess` tags the call's span with what the service said.
    if let (Ok(r), Some(call)) = (&response, &self.call) {
      let over = r.overall_code == Code::OverLimit as i32;
      call.tag("ratelimit_status", if over { "over_limit" } else { "ok" });
    }
    let answer = response.map_or_else(|_| Answer::error(), Answer::new);
    self.complete(cb, answer);
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    if !self.config.enabled() {
      return HeadersStatus::Continue;
    }
    self.initiate_call(cb);
    match self.state {
      State::Calling | State::Responded => HeadersStatus::StopIteration,
      _ => HeadersStatus::Continue,
    }
  }

  fn on_request_body(&mut self, _: &mut dyn FilterCallbacks, _: bool) -> DataStatus {
    match self.state {
      State::Calling => DataStatus::StopIterationAndWatermark,
      _ => DataStatus::Continue,
    }
  }

  fn on_request_trailers(&mut self, _: &mut dyn FilterCallbacks) -> TrailersStatus {
    match self.state {
      State::Calling => TrailersStatus::StopIteration,
      _ => TrailersStatus::Continue,
    }
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    if let Some(add) = self.response_headers.take() {
      if let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) {
        for (k, v) in add.iter() {
          h.add_response_header(k, v);
        }
      }
    }
    HeadersStatus::Continue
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

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.state == State::Calling {
      self.state = State::Complete;
      return;
    }
    self.limit_on_stream_done(cb);
  }
}

#[cfg(test)]
mod tests;
