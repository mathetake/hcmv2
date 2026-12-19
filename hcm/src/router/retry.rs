//! Envoy's retries: `RetryPolicyImpl` and `RetryStateImpl` (`source/common/router/`).

use super::matcher::HeaderMatcher;
use super::millis;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::core::v3::retry_policy::retry_host_predicate as core_predicate;
use envoy_types::pb::envoy::config::core::v3::RetryPolicy as CoreRetryPolicy;
use envoy_types::pb::envoy::config::route::v3::retry_policy::retry_host_predicate::ConfigType;
use envoy_types::pb::envoy::config::route::v3::retry_policy::{
  ResetHeaderFormat,
  RetryBackOff,
  RetryHostPredicate,
};
use envoy_types::pb::envoy::config::route::v3::{
  HeaderMatcher as HeaderMatcherProto,
  RetryPolicy as RetryPolicyProto,
};
use std::sync::Arc;

const RETRY_ON_5XX: u32 = 1 << 0;
const RETRY_ON_GATEWAY_ERROR: u32 = 1 << 1;
const RETRY_ON_CONNECT_FAILURE: u32 = 1 << 2;
const RETRY_ON_RETRIABLE_4XX: u32 = 1 << 3;
const RETRY_ON_REFUSED_STREAM: u32 = 1 << 4;
const RETRY_ON_GRPC_CANCELLED: u32 = 1 << 5;
const RETRY_ON_GRPC_DEADLINE_EXCEEDED: u32 = 1 << 6;
const RETRY_ON_GRPC_RESOURCE_EXHAUSTED: u32 = 1 << 7;
const RETRY_ON_GRPC_UNAVAILABLE: u32 = 1 << 8;
const RETRY_ON_GRPC_INTERNAL: u32 = 1 << 9;
const RETRY_ON_RETRIABLE_STATUS_CODES: u32 = 1 << 10;
const RETRY_ON_RESET: u32 = 1 << 11;
const RETRY_ON_RETRIABLE_HEADERS: u32 = 1 << 12;
const RETRY_ON_ENVOY_RATE_LIMITED: u32 = 1 << 13;
const RETRY_ON_HTTP3_POST_CONNECT_FAILURE: u32 = 1 << 14;
const RETRY_ON_RESET_BEFORE_REQUEST: u32 = 1 << 15;

const RETRY_ON: &[(&[u8], u32)] = &[
  (b"5xx", RETRY_ON_5XX),
  (b"gateway-error", RETRY_ON_GATEWAY_ERROR),
  (b"connect-failure", RETRY_ON_CONNECT_FAILURE),
  (b"envoy-ratelimited", RETRY_ON_ENVOY_RATE_LIMITED),
  (b"retriable-4xx", RETRY_ON_RETRIABLE_4XX),
  (b"refused-stream", RETRY_ON_REFUSED_STREAM),
  (b"retriable-status-codes", RETRY_ON_RETRIABLE_STATUS_CODES),
  (b"retriable-headers", RETRY_ON_RETRIABLE_HEADERS),
  (b"reset", RETRY_ON_RESET),
  (b"reset-before-request", RETRY_ON_RESET_BEFORE_REQUEST),
  (
    b"http3-post-connect-failure",
    RETRY_ON_HTTP3_POST_CONNECT_FAILURE,
  ),
];

const RETRY_GRPC_ON: &[(&[u8], u32)] = &[
  (b"cancelled", RETRY_ON_GRPC_CANCELLED),
  (b"deadline-exceeded", RETRY_ON_GRPC_DEADLINE_EXCEEDED),
  (b"resource-exhausted", RETRY_ON_GRPC_RESOURCE_EXHAUSTED),
  (b"unavailable", RETRY_ON_GRPC_UNAVAILABLE),
  (b"internal", RETRY_ON_GRPC_INTERNAL),
];

/// The gRPC status codes `retry_on` can name, with their policy bits.
const GRPC_STATUSES: &[(u64, u32)] = &[
  (1, RETRY_ON_GRPC_CANCELLED),
  (4, RETRY_ON_GRPC_DEADLINE_EXCEEDED),
  (8, RETRY_ON_GRPC_RESOURCE_EXHAUSTED),
  (13, RETRY_ON_GRPC_INTERNAL),
  (14, RETRY_ON_GRPC_UNAVAILABLE),
];

/// `StringUtil::splitToken(v, ",", false, true)` matched against `table`: the policy bits, and
/// whether every token was known.
fn parse_tokens(table: &[(&[u8], u32)], v: &[u8]) -> (u32, bool) {
  let mut bits = 0;
  let mut all_valid = true;
  for token in v.split(|b| *b == b',').map(<[u8]>::trim_ascii) {
    if token.is_empty() {
      continue;
    }
    match table.iter().find(|(name, _)| *name == token) {
      Some((_, bit)) => bits |= bit,
      None => all_valid = false,
    }
  }
  (bits, all_valid)
}

/// `RetryStateImpl::parseRetryOn`.
pub fn parse_retry_on(v: &[u8]) -> (u32, bool) {
  parse_tokens(RETRY_ON, v)
}

/// `RetryStateImpl::parseRetryGrpcOn`.
pub fn parse_retry_grpc_on(v: &[u8]) -> (u32, bool) {
  parse_tokens(RETRY_GRPC_ON, v)
}

/// `absl::SimpleAtoi`: surrounding whitespace and a `+` are allowed.
fn simple_atoi<T: std::str::FromStr>(v: &[u8]) -> Option<T> {
  let v = std::str::from_utf8(v).ok()?.trim_ascii();
  let v = v.strip_prefix('+').unwrap_or(v);
  if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  v.parse().ok()
}

/// A route's or virtual host's `retry_policy`.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
  retry_on: u32,
  num_retries: u32,
  retriable_status_codes: Vec<u32>,
  retriable_headers: Vec<HeaderMatcher>,
  retriable_request_headers: Vec<HeaderMatcher>,
  base_interval_ms: Option<u64>,
  max_interval_ms: Option<u64>,
  skip_previous_hosts: bool,
  skip_canary_hosts: bool,
  host_selection_max_attempts: u32,
  reset_headers: Vec<ResetHeader>,
  reset_max_interval_ms: u64,
  refresh_cluster: bool,
  /// The serialized `retry_priority`, which Envoy makes each request's retry priority of.
  retry_priority: Option<Arc<[u8]>>,
}

/// A `rate_limited_retry_back_off` reset header: its lower-cased name, and whether it is a Unix
/// timestamp rather than seconds.
type ResetHeader = (Vec<u8>, bool);

const RESET_MAX_INTERVAL_MS: u64 = 300_000;

impl Default for RetryPolicy {
  /// `RetryPolicyImpl::DefaultRetryPolicy`, for requests that ask for retries with headers only.
  fn default() -> Self {
    Self {
      retry_on: 0,
      num_retries: 1,
      retriable_status_codes: Vec::new(),
      retriable_headers: Vec::new(),
      retriable_request_headers: Vec::new(),
      base_interval_ms: None,
      max_interval_ms: None,
      skip_previous_hosts: false,
      skip_canary_hosts: false,
      host_selection_max_attempts: 1,
      reset_headers: Vec::new(),
      reset_max_interval_ms: RESET_MAX_INTERVAL_MS,
      refresh_cluster: false,
      retry_priority: None,
    }
  }
}

/// `retry_priority`, serialized for Envoy to make the retry priority of each request of: the one
/// extension Envoy has is the previous priorities one.
fn retry_priority(p: &RetryPolicyProto) -> Result<Option<Arc<[u8]>>, String> {
  use envoy_types::pb::envoy::config::route::v3::retry_policy::retry_priority::ConfigType;
  use envoy_types::pb::envoy::extensions::retry::priority::previous_priorities::v3 as previous;
  let Some(priority) = p.retry_priority.as_ref().filter(|r| !r.name.is_empty()) else {
    return Ok(None);
  };
  let (type_name, value) = match &priority.config_type {
    Some(ConfigType::TypedConfig(any)) => (crate::any::extension_type(any), &any.value[..]),
    _ => (String::new(), &[][..]),
  };
  // `getAndCheckFactory`: by the type of the config, or else by the name.
  let known = match type_name.as_str() {
    "" => priority.name == "envoy.retry_priorities.previous_priorities",
    t => t == "envoy.extensions.retry.priority.previous_priorities.v3.PreviousPrioritiesConfig",
  };
  if !known {
    return Err(format!(
      "Didn't find a registered implementation for '{}' with type URL: '{type_name}'",
      priority.name
    ));
  }
  let config = <previous::PreviousPrioritiesConfig as prost::Message>::decode(value)
    .map_err(|e| format!("retry_priority: {e}"))?;
  if config.update_frequency <= 0 {
    return Err(
      "PreviousPrioritiesConfigValidationError.UpdateFrequency: value must be greater than 0"
        .to_string(),
    );
  }
  Ok(Some(prost::Message::encode_to_vec(priority).into()))
}

impl RetryPolicy {
  pub fn new(p: &RetryPolicyProto) -> Result<Self, String> {
    let matchers = |m: &[HeaderMatcherProto]| {
      m.iter()
        .map(HeaderMatcher::new)
        .collect::<Result<Vec<_>, _>>()
    };
    let (mut base_interval_ms, mut max_interval_ms) = (None, None);
    if let Some(b) = &p.retry_back_off {
      let base = b.base_interval.as_ref().map_or(0, millis).max(1);
      base_interval_ms = Some(base);
      if let Some(max) = &b.max_interval {
        let max = millis(max).max(1);
        if max < base {
          return Err(
            "retry_policy.max_interval must greater than or equal to the base_interval".to_string(),
          );
        }
        max_interval_ms = Some(max);
      }
    }
    let (mut skip_previous_hosts, mut skip_canary_hosts) = (false, false);
    for predicate in &p.retry_host_predicate {
      let type_name = match &predicate.config_type {
        Some(ConfigType::TypedConfig(any)) => crate::any::extension_type(any),
        _ => String::new(),
      };
      match type_name.as_str() {
        "envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate" => {
          skip_previous_hosts = true
        },
        "envoy.extensions.retry.host.omit_canary_hosts.v3.OmitCanaryHostsPredicate" => {
          skip_canary_hosts = true
        },
        "envoy.extensions.retry.host.omit_host_metadata.v3.OmitHostMetadataConfig" => {},
        _ => {
          return Err(format!(
            "Didn't find a registered implementation for '{}' with type URL: '{type_name}'",
            predicate.name
          ))
        },
      }
    }
    // Envoy has no retry options predicate extension.
    if let Some(predicate) = p.retry_options_predicates.first() {
      return Err(format!(
        "Didn't find a registered implementation for '{}' with type URL: '{}'",
        predicate.name,
        predicate
          .typed_config
          .as_ref()
          .map(crate::any::extension_type)
          .unwrap_or_default()
      ));
    }
    let (mut reset_headers, mut reset_max_interval_ms) = (Vec::new(), RESET_MAX_INTERVAL_MS);
    if let Some(r) = &p.rate_limited_retry_back_off {
      reset_headers = r
        .reset_headers
        .iter()
        .map(|h| {
          (
            h.name.to_ascii_lowercase().into_bytes(),
            h.format == ResetHeaderFormat::UnixTimestamp as i32,
          )
        })
        .collect();
      if let Some(max) = &r.max_interval {
        reset_max_interval_ms = millis(max).max(1);
      }
    }
    let retry_on = p.retry_on.as_bytes();
    Ok(Self {
      retry_on: parse_retry_on(retry_on).0 | parse_retry_grpc_on(retry_on).0,
      num_retries: p.num_retries.as_ref().map_or(1, |n| n.value),
      retriable_status_codes: p.retriable_status_codes.clone(),
      retriable_headers: matchers(&p.retriable_headers)?,
      retriable_request_headers: matchers(&p.retriable_request_headers)?,
      base_interval_ms,
      max_interval_ms,
      skip_previous_hosts,
      skip_canary_hosts,
      host_selection_max_attempts: match p.host_selection_retry_max_attempts {
        0 => 1,
        n => n as u32,
      },
      reset_headers,
      reset_max_interval_ms,
      refresh_cluster: p.refresh_cluster_on_retry,
      retry_priority: retry_priority(p)?,
    })
  }
}

/// A `config.core.v3.RetryPolicy`, with which a filter has the async client retry a request of
/// its own: the route's retry policy that `convertCoreToRouteRetryPolicy` makes of it, and its
/// per-try timeout in milliseconds, 0 for none.
#[derive(Debug, Clone)]
pub struct CalloutRetryPolicy(std::sync::Arc<(RetryPolicy, u64)>);

impl PartialEq for CalloutRetryPolicy {
  fn eq(&self, other: &Self) -> bool {
    std::sync::Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for CalloutRetryPolicy {}

impl CalloutRetryPolicy {
  /// Checks `p` as its proto constraints do, then reads it as the route's retry policy it
  /// converts to.
  pub fn new(p: &CoreRetryPolicy) -> Result<Self, String> {
    Self::retrying_on(p, &p.retry_on)
  }

  /// `validateCoreRetryPolicy`, for a caller that refuses a `max_interval` under the
  /// `base_interval` instead of taking half of it for the base.
  pub fn check_intervals(p: &CoreRetryPolicy) -> Result<(), String> {
    let Some(b) = &p.retry_back_off else {
      return Ok(());
    };
    let base = b.base_interval.as_ref().map_or(0, millis);
    if b.max_interval.as_ref().map_or(base * 10, millis) < base {
      return Err("max_interval must be greater than or equal to the base_interval".to_string());
    }
    Ok(())
  }

  /// [`CalloutRetryPolicy::new`] with `retry_on` in place of the policy's own.
  pub fn retrying_on(p: &CoreRetryPolicy, retry_on: &str) -> Result<Self, String> {
    let invalid = |message: &str, field: &str, reason: &str| {
      format!("{message}ValidationError.{field}: {reason}")
    };
    let positive = |d: &envoy_types::pb::google::protobuf::Duration| (d.seconds, d.nanos) > (0, 0);
    let (mut base, mut max) = (1000, 10_000);
    if let Some(b) = &p.retry_back_off {
      let within = |cause: String| {
        format!(
          "RetryPolicyValidationError.RetryBackOff: embedded message failed validation | caused \
           by {cause}"
        )
      };
      let Some(interval) = &b.base_interval else {
        return Err(within(invalid(
          "BackoffStrategy",
          "BaseInterval",
          "value is required",
        )));
      };
      if (interval.seconds, interval.nanos) < (0, 1_000_000) {
        return Err(within(invalid(
          "BackoffStrategy",
          "BaseInterval",
          "value must be greater than or equal to 1ms",
        )));
      }
      if b.max_interval.as_ref().is_some_and(|m| !positive(m)) {
        return Err(within(invalid(
          "BackoffStrategy",
          "MaxInterval",
          "value must be greater than 0s",
        )));
      }
      base = millis(interval);
      max = b.max_interval.as_ref().map_or(base * 10, millis);
      // `convertCoreToRouteRetryPolicy`, where a caller did not refuse the intervals first.
      if max < base {
        base = max / 2;
      }
    }
    if let Some(i) = p
      .retry_host_predicate
      .iter()
      .position(|h| h.name.is_empty())
    {
      return Err(format!(
        "RetryPolicyValidationError.RetryHostPredicate[{i}]: embedded message failed validation | \
         caused by {}",
        invalid(
          "RetryHostPredicate",
          "Name",
          "value length must be at least 1 characters"
        )
      ));
    }
    if p.per_try_timeout.as_ref().is_some_and(|t| !positive(t)) {
      return Err(invalid(
        "RetryPolicy",
        "PerTryTimeout",
        "value must be greater than 0s",
      ));
    }
    let duration = |ms: u64| {
      crate::with(|d: &mut envoy_types::pb::google::protobuf::Duration| {
        d.seconds = (ms / 1000) as i64;
        d.nanos = (ms % 1000) as i32 * 1_000_000;
      })
    };
    let route = crate::with(|r: &mut RetryPolicyProto| {
      r.retry_on = retry_on.to_string();
      r.num_retries = Some(crate::with(
        |n: &mut envoy_types::pb::google::protobuf::UInt32Value| {
          n.value = p.num_retries.as_ref().map_or(1, |n| n.value);
        },
      ));
      r.retry_back_off = Some(crate::with(|b: &mut RetryBackOff| {
        b.base_interval = Some(duration(base));
        b.max_interval = Some(duration(max));
      }));
      r.retry_host_predicate = p
        .retry_host_predicate
        .iter()
        .map(|h| {
          crate::with(|r: &mut RetryHostPredicate| {
            r.name = h.name.clone();
            r.config_type = match &h.config_type {
              Some(core_predicate::ConfigType::TypedConfig(any)) => {
                Some(ConfigType::TypedConfig(any.clone()))
              },
              _ => None,
            };
          })
        })
        .collect();
      r.host_selection_retry_max_attempts = p.host_selection_retry_max_attempts;
    });
    let per_try_timeout_ms = p.per_try_timeout.as_ref().map_or(0, millis);
    Ok(Self(std::sync::Arc::new((
      RetryPolicy::new(&route)?,
      per_try_timeout_ms,
    ))))
  }

  pub fn policy(&self) -> &RetryPolicy {
    &self.0 .0
  }

  /// `per_try_timeout` in milliseconds, 0 for none.
  pub fn per_try_timeout_ms(&self) -> u64 {
    self.0 .1
  }
}

/// Why an upstream request ended without a response, `Http::StreamResetReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
  Overflow,
  LocalConnectionFailure,
  RemoteConnectionFailure,
  ConnectionTimeout,
  ConnectionTermination,
  LocalReset,
  ProtocolError,
  RemoteReset,
  RemoteRefusedStreamReset,
}

/// `RetryStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryStatus {
  /// Retry after the backoff.
  Yes {
    backoff_ms: u64,
  },
  No,
  /// The request would be retried, but has no retries left.
  LimitExceeded,
  /// The request would be retried, but the `upstream.use_retry` runtime value says not to.
  NoRuntime,
  /// The request would be retried, but the cluster's retries circuit breaker is open.
  Overflow,
}

/// The retries of one request, `RetryStateImpl`.
#[derive(Debug, Clone)]
pub struct RetryState {
  retry_on: u32,
  retries_remaining: u32,
  retriable_status_codes: Vec<u32>,
  retriable_headers: Vec<HeaderMatcher>,
  max_interval_ms: u64,
  next_interval_ms: u64,
  skip_previous_hosts: bool,
  skip_canary_hosts: bool,
  host_selection_max_attempts: u32,
  attempted_hosts: Vec<u64>,
  reset_headers: Vec<ResetHeader>,
  reset_max_interval_ms: u64,
  refresh_cluster: bool,
  /// The last retry backs off as a reset header of the response says, `DoRetryType::Ratelimited`.
  ratelimited: bool,
  /// The policy's serialized `retry_priority` and its `num_retries`, which the request's retry
  /// priority is made of.
  retry_priority: Option<(Arc<[u8]>, u32)>,
}

/// How a retry's load balancer picks the host, as the router's load balancer context does on
/// retries. The default is the first try's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryHostSelection {
  /// The hosts to pick another host instead of.
  pub skipped_hosts: Vec<u64>,
  pub skip_canary_hosts: bool,
  /// How many more times the load balancer may pick a host after picking one to skip.
  pub retry_count: u32,
}

impl Default for RetryHostSelection {
  fn default() -> Self {
    Self {
      skipped_hosts: Vec::new(),
      skip_canary_hosts: false,
      retry_count: 1,
    }
  }
}

impl RetryState {
  /// `RetryStateImpl::create`: none unless the policy or the request asks for retries. Reads the
  /// request's retry headers, which the router then removes.
  pub fn new(policy: &RetryPolicy, h: &HeaderMap) -> Option<Self> {
    let retry_on_header = h.get(b"x-envoy-retry-on");
    let retry_grpc_on_header = h.get(b"x-envoy-retry-grpc-on");
    if retry_on_header.is_none() && retry_grpc_on_header.is_none() && policy.retry_on == 0 {
      return None;
    }
    let mut retry_on = policy.retry_on;
    if let Some(v) = retry_on_header {
      retry_on |= parse_retry_on(v).0;
    }
    if let Some(v) = retry_grpc_on_header {
      retry_on |= parse_retry_grpc_on(v).0;
    }
    if !policy.retriable_request_headers.is_empty()
      && !policy
        .retriable_request_headers
        .iter()
        .any(|m| m.matches(h))
    {
      retry_on = 0;
    }
    let mut retries_remaining = policy.num_retries;
    if retry_on != 0 {
      if let Some(n) = h.get(b"x-envoy-max-retries").and_then(simple_atoi::<u64>) {
        retries_remaining = n as u32;
      }
    }
    let mut retriable_status_codes = policy.retriable_status_codes.clone();
    if let Some(v) = h.get(b"x-envoy-retriable-status-codes") {
      retriable_status_codes.extend(
        v.split(|b| *b == b',')
          .filter(|t| !t.is_empty())
          .filter_map(simple_atoi::<u32>),
      );
    }
    let mut retriable_headers = policy.retriable_headers.clone();
    if let Some(v) = h.get(b"x-envoy-retriable-header-names") {
      for name in v.split(|b| *b == b',').filter(|t| !t.is_empty()) {
        let name = String::from_utf8_lossy(name.trim_ascii()).into_owned();
        let mut proto = HeaderMatcherProto::default();
        proto.name = name;
        if let Ok(m) = HeaderMatcher::new(&proto) {
          retriable_headers.push(m);
        }
      }
    }
    let base = policy
      .base_interval_ms
      .unwrap_or_else(|| crate::runtime::integer("upstream.base_retry_backoff_ms", 25).max(1));
    Some(Self {
      retry_on,
      retries_remaining,
      retriable_status_codes,
      retriable_headers,
      max_interval_ms: policy.max_interval_ms.unwrap_or(base * 10),
      next_interval_ms: base,
      skip_previous_hosts: policy.skip_previous_hosts,
      skip_canary_hosts: policy.skip_canary_hosts,
      host_selection_max_attempts: policy.host_selection_max_attempts,
      attempted_hosts: Vec::new(),
      reset_headers: policy.reset_headers.clone(),
      reset_max_interval_ms: policy.reset_max_interval_ms,
      refresh_cluster: policy.refresh_cluster,
      ratelimited: false,
      retry_priority: policy
        .retry_priority
        .clone()
        .map(|config| (config, policy.num_retries)),
    })
  }

  /// What `RetryPolicyImpl::retryPriority` makes the request's retry priority of: the serialized
  /// `retry_priority` and the policy's retries.
  pub fn retry_priority(&self) -> Option<(&[u8], u32)> {
    self
      .retry_priority
      .as_ref()
      .map(|(config, retries)| (&config[..], *retries))
  }

  /// A try went to `host`, `onHostAttempted`.
  pub fn on_host_attempted(&mut self, host: u64) {
    if self.skip_previous_hosts {
      self.attempted_hosts.push(host);
    }
  }

  /// How a retry picks its host: `shouldSelectAnotherHost` and `hostSelectionMaxAttempts`.
  pub fn host_selection(&self) -> RetryHostSelection {
    RetryHostSelection {
      skipped_hosts: self.attempted_hosts.clone(),
      skip_canary_hosts: self.skip_canary_hosts,
      retry_count: self.host_selection_max_attempts,
    }
  }

  /// Whether the last retry backs off as a reset header of the response says, rather than
  /// exponentially.
  pub fn backoff_ratelimited(&self) -> bool {
    self.ratelimited
  }

  /// Whether a retry picks the route's cluster again, `refreshClusterOnRetry`.
  pub fn refresh_cluster(&self) -> bool {
    self.refresh_cluster
  }

  /// Whether the request may be retried at all, `RetryState::enabled`.
  pub fn enabled(&self) -> bool {
    self.retry_on != 0
  }

  /// `wouldRetryFromHeaders`.
  pub fn would_retry_headers(&self, response: &HeaderMap) -> bool {
    let on = |bit: u32| self.retry_on & bit != 0;
    if response.contains(b"x-envoy-ratelimited") {
      return on(RETRY_ON_ENVOY_RATE_LIMITED);
    }
    let status = response
      .get(b":status")
      .and_then(simple_atoi::<u64>)
      .unwrap_or(0);
    if on(RETRY_ON_5XX) && (500 .. 600).contains(&status) {
      return true;
    }
    if on(RETRY_ON_GATEWAY_ERROR) && (502 ..= 504).contains(&status) {
      return true;
    }
    if on(RETRY_ON_RETRIABLE_4XX) && status == 409 {
      return true;
    }
    if on(RETRY_ON_RETRIABLE_STATUS_CODES)
      && self
        .retriable_status_codes
        .iter()
        .any(|c| u64::from(*c) == status && *c != 425)
    {
      return true;
    }
    if on(RETRY_ON_RETRIABLE_HEADERS) && self.retriable_headers.iter().any(|m| m.matches(response))
    {
      return true;
    }
    if let Some(code) = response.get(b"grpc-status").and_then(simple_atoi::<u64>) {
      return GRPC_STATUSES.iter().any(|(c, bit)| *c == code && on(*bit));
    }
    false
  }

  /// `wouldRetryFromReset`. `started` says whether any of the request went upstream.
  pub fn would_retry_reset(&self, reason: ResetReason, started: bool) -> bool {
    let on = |bit: u32| self.retry_on & bit != 0;
    match reason {
      ResetReason::Overflow => return false,
      ResetReason::LocalConnectionFailure
      | ResetReason::RemoteConnectionFailure
      | ResetReason::ConnectionTimeout
        if on(RETRY_ON_CONNECT_FAILURE) =>
      {
        return true
      },
      _ => {},
    }
    (on(RETRY_ON_RESET_BEFORE_REQUEST) && !started)
      || on(RETRY_ON_RESET)
      || on(RETRY_ON_5XX | RETRY_ON_GATEWAY_ERROR)
      || (on(RETRY_ON_REFUSED_STREAM) && reason == ResetReason::RemoteRefusedStreamReset)
  }

  /// `shouldRetry`: spends a retry if the request would be retried. `random` jitters the backoff.
  pub fn should_retry(&mut self, would_retry: bool, random: u64) -> RetryStatus {
    self.spend_retry(would_retry, None, random)
  }

  /// `shouldRetryHeaders`: like `should_retry`, but a reset header of the response, if any, sets
  /// the backoff. `now_secs` gives the system time.
  pub fn should_retry_headers(
    &mut self,
    response: &HeaderMap,
    now_secs: impl FnOnce() -> u64,
    random: u64,
  ) -> RetryStatus {
    let would_retry = self.would_retry_headers(response);
    let reset_ms = if would_retry && !self.reset_headers.is_empty() {
      self
        .reset_interval_ms(response, now_secs())
        .filter(|ms| *ms > 1)
    } else {
      None
    };
    self.spend_retry(would_retry, reset_ms, random)
  }

  /// `parseResetInterval`: the first reset header's interval that is at most the maximum.
  fn reset_interval_ms(&self, response: &HeaderMap, now_secs: u64) -> Option<u64> {
    self
      .reset_headers
      .iter()
      .find_map(|(name, unix_timestamp)| {
        let secs = simple_atoi::<u64>(response.get(name)?)?;
        let secs = if *unix_timestamp {
          secs.checked_sub(now_secs)?
        } else {
          secs
        };
        Some(secs.saturating_mul(1000)).filter(|ms| *ms <= self.reset_max_interval_ms)
      })
  }

  fn spend_retry(&mut self, would_retry: bool, reset_ms: Option<u64>, random: u64) -> RetryStatus {
    if !would_retry {
      return RetryStatus::No;
    }
    if self.retries_remaining == 0 {
      return RetryStatus::LimitExceeded;
    }
    self.retries_remaining -= 1;
    if !crate::runtime::percent_enabled("upstream.use_retry", 100, || random) {
      return RetryStatus::NoRuntime;
    }
    self.ratelimited = reset_ms.is_some();
    let backoff_ms = match reset_ms {
      // `JitteredLowerBoundBackOffStrategy`: from the interval up to 1.5 times it.
      Some(min) => random % (min >> 1) + min,
      None => self.next_backoff_ms(random),
    };
    RetryStatus::Yes { backoff_ms }
  }

  /// `JitteredExponentialBackOffStrategy::nextBackOffMs`.
  fn next_backoff_ms(&mut self, random: u64) -> u64 {
    let backoff = self.next_interval_ms;
    self.next_interval_ms = if self.next_interval_ms < self.max_interval_ms / 2 {
      self.next_interval_ms * 2
    } else {
      self.max_interval_ms
    };
    random % backoff
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
  use envoy_types::pb::envoy::config::route::v3::retry_policy::{
    RateLimitedRetryBackOff,
    ResetHeader as ResetHeaderProto,
    RetryBackOff,
    RetryHostPredicate,
  };
  use envoy_types::pb::google::protobuf::{Any, Duration, UInt32Value};

  fn ms(millis: i32) -> Option<Duration> {
    Some(with(|d: &mut Duration| d.nanos = millis * 1_000_000))
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn policy(retry_on: &str) -> RetryPolicy {
    RetryPolicy::new(&with(|p: &mut RetryPolicyProto| {
      p.retry_on = retry_on.to_string();
    }))
    .unwrap()
  }

  fn state(retry_on: &str, request: &[(&str, &str)]) -> RetryState {
    RetryState::new(&policy(retry_on), &headers(request)).unwrap()
  }

  fn status(code: &str) -> HeaderMap {
    headers(&[(":status", code)])
  }

  #[test]
  fn retry_priority_is_the_previous_priorities_one() {
    use envoy_types::pb::envoy::config::route::v3::retry_policy::retry_priority::ConfigType;
    use envoy_types::pb::envoy::config::route::v3::retry_policy::RetryPriority;
    use envoy_types::pb::envoy::extensions::retry::priority::previous_priorities::v3 as previous;
    const TYPE: &str = "type.googleapis.com/envoy.extensions.retry.priority.previous_priorities.\
                        v3.PreviousPrioritiesConfig";
    let with_priority = |name: &str, config: Option<(&str, i32)>| {
      with(|p: &mut RetryPolicyProto| {
        p.retry_on = "5xx".to_string();
        p.num_retries = Some(with(|n: &mut UInt32Value| n.value = 4));
        p.retry_priority = Some(with(|r: &mut RetryPriority| {
          r.name = name.to_string();
          r.config_type = config.map(|(type_url, frequency)| {
            ConfigType::TypedConfig(with(|a: &mut Any| {
              a.type_url = type_url.to_string();
              a.value = prost::Message::encode_to_vec(&with(
                |c: &mut previous::PreviousPrioritiesConfig| c.update_frequency = frequency,
              ));
            }))
          });
        }));
      })
    };
    // The request's retry priority is made of the policy's, as it is, and its retries.
    let proto = with_priority("p", Some((TYPE, 2)));
    let policy = RetryPolicy::new(&proto).unwrap();
    let made = RetryState::new(&policy, &headers(&[("x-envoy-max-retries", "9")])).unwrap();
    let (config, retries) = made.retry_priority().unwrap();
    assert_eq!(retries, 4);
    assert_eq!(
      <RetryPriority as prost::Message>::decode(config).unwrap(),
      proto.retry_priority.clone().unwrap()
    );
    // One without a name is none, as is none.
    let none = RetryPolicy::new(&with_priority("", Some((TYPE, 0)))).unwrap();
    assert!(RetryState::new(&none, &headers(&[]))
      .unwrap()
      .retry_priority()
      .is_none());
    assert!(state("5xx", &[]).retry_priority().is_none());
    // Envoy has no other extension, and looks one without a config up by its name.
    assert_eq!(
      RetryPolicy::new(&with_priority("p", Some(("type.googleapis.com/x.Y", 1)))).unwrap_err(),
      "Didn't find a registered implementation for 'p' with type URL: 'x.Y'"
    );
    assert_eq!(
      RetryPolicy::new(&with_priority("p", None)).unwrap_err(),
      "Didn't find a registered implementation for 'p' with type URL: ''"
    );
    // The config's `update_frequency` must be positive, which no config's is.
    for bad in [
      with_priority("p", Some((TYPE, 0))),
      with_priority("p", Some((TYPE, -1))),
      with_priority("envoy.retry_priorities.previous_priorities", None),
    ] {
      assert_eq!(
        RetryPolicy::new(&bad).unwrap_err(),
        "PreviousPrioritiesConfigValidationError.UpdateFrequency: value must be greater than 0"
      );
    }
  }

  #[test]
  fn parses_retry_on_tokens() {
    assert_eq!(
      parse_retry_on(b" 5xx , reset,,"),
      (RETRY_ON_5XX | RETRY_ON_RESET, true)
    );
    assert_eq!(parse_retry_on(b"5xx,bogus"), (RETRY_ON_5XX, false));
    assert_eq!(parse_retry_on(b""), (0, true));
    assert_eq!(
      parse_retry_grpc_on(b"cancelled,internal"),
      (RETRY_ON_GRPC_CANCELLED | RETRY_ON_GRPC_INTERNAL, true)
    );
    assert_eq!(parse_retry_grpc_on(b"5xx"), (0, false));
    // A policy's retry_on holds both kinds of tokens; unknown ones are dropped.
    assert_eq!(
      policy("5xx,unavailable,bogus").retry_on,
      RETRY_ON_5XX | RETRY_ON_GRPC_UNAVAILABLE
    );
  }

  #[test]
  fn needs_a_policy_or_a_header() {
    assert!(RetryState::new(&RetryPolicy::default(), &headers(&[])).is_none());
    assert!(RetryState::new(&policy("bogus"), &headers(&[])).is_none());
    let s = RetryState::new(
      &RetryPolicy::default(),
      &headers(&[("x-envoy-retry-on", "5xx")]),
    )
    .unwrap();
    assert_eq!(s.retries_remaining, 1);
    assert!(s.enabled());
    let s = RetryState::new(
      &RetryPolicy::default(),
      &headers(&[("x-envoy-retry-grpc-on", "cancelled")]),
    )
    .unwrap();
    assert_eq!(s.retry_on, RETRY_ON_GRPC_CANCELLED);
    // An unknown header token still makes a state, which never retries.
    let s = RetryState::new(
      &RetryPolicy::default(),
      &headers(&[("x-envoy-retry-on", "x")]),
    )
    .unwrap();
    assert!(!s.enabled());
  }

  #[test]
  fn headers_add_to_the_policy() {
    let s = state(
      "5xx",
      &[
        ("x-envoy-retry-on", "reset"),
        ("x-envoy-max-retries", " 3 "),
        ("x-envoy-retriable-status-codes", "418,x, 419,,"),
        ("x-envoy-retriable-header-names", "a, b"),
      ],
    );
    assert_eq!(s.retry_on, RETRY_ON_5XX | RETRY_ON_RESET);
    assert_eq!(s.retries_remaining, 3);
    assert_eq!(s.retriable_status_codes, vec![418, 419]);
    assert_eq!(s.retriable_headers.len(), 2);
    assert_eq!(
      state("5xx", &[("x-envoy-max-retries", "x")]).retries_remaining,
      1
    );
    // SimpleAtoi into uint64_t, then into the uint32_t count.
    assert_eq!(
      state("5xx", &[("x-envoy-max-retries", "4294967298")]).retries_remaining,
      2
    );
  }

  #[test]
  fn max_retries_header_needs_retries() {
    let mut p = policy("5xx");
    p.retriable_request_headers = vec![HeaderMatcher::new(&with(|m: &mut HeaderMatcherProto| {
      m.name = "x-retry".to_string();
    }))
    .unwrap()];
    let s = RetryState::new(&p, &headers(&[("x-envoy-max-retries", "5")])).unwrap();
    assert!(!s.enabled());
    assert_eq!(s.retries_remaining, 1);
    let s = RetryState::new(
      &p,
      &headers(&[("x-envoy-max-retries", "5"), ("x-retry", "1")]),
    )
    .unwrap();
    assert!(s.enabled());
    assert_eq!(s.retries_remaining, 5);
  }

  #[test]
  fn retries_from_response_headers() {
    let s = state("5xx", &[]);
    assert!(s.would_retry_headers(&status("500")));
    assert!(s.would_retry_headers(&status("599")));
    assert!(!s.would_retry_headers(&status("499")));
    assert!(!s.would_retry_headers(&status("600")));
    let s = state("gateway-error", &[]);
    assert!(!s.would_retry_headers(&status("500")));
    for code in ["502", "503", "504"] {
      assert!(s.would_retry_headers(&status(code)));
    }
    let s = state("retriable-4xx", &[]);
    assert!(s.would_retry_headers(&status("409")));
    assert!(!s.would_retry_headers(&status("408")));
    let s = state(
      "retriable-status-codes",
      &[("x-envoy-retriable-status-codes", "418,425")],
    );
    assert!(s.would_retry_headers(&status("418")));
    // 425 is only retried for early data, which HTTP/1 never sends.
    assert!(!s.would_retry_headers(&status("425")));
    assert!(!state("5xx", &[("x-envoy-retriable-status-codes", "418")])
      .would_retry_headers(&status("418")));
  }

  #[test]
  fn ratelimited_responses_need_their_policy() {
    let mut h = status("503");
    h.add(b"x-envoy-ratelimited", b"true");
    assert!(!state("5xx", &[]).would_retry_headers(&h));
    assert!(state("envoy-ratelimited", &[]).would_retry_headers(&h));
  }

  #[test]
  fn retries_on_retriable_headers() {
    let mut p = policy("retriable-headers");
    p.retriable_headers = vec![HeaderMatcher::new(&with(|m: &mut HeaderMatcherProto| {
      m.name = "x-upstream".to_string();
      m.header_match_specifier = Some(crate::router::matcher::exact_header("retry"));
    }))
    .unwrap()];
    let s = RetryState::new(
      &p,
      &headers(&[("x-envoy-retriable-header-names", "x-other")]),
    )
    .unwrap();
    let mut h = status("200");
    assert!(!s.would_retry_headers(&h));
    h.add(b"x-upstream", b"no");
    assert!(!s.would_retry_headers(&h));
    h.add(b"x-other", b"");
    assert!(s.would_retry_headers(&h));
    let mut h = status("200");
    h.add(b"x-upstream", b"retry");
    assert!(s.would_retry_headers(&h));
  }

  #[test]
  fn retries_on_grpc_statuses() {
    let s = state("unavailable,internal", &[]);
    let grpc = |code: &str| headers(&[(":status", "200"), ("grpc-status", code)]);
    assert!(s.would_retry_headers(&grpc("14")));
    assert!(s.would_retry_headers(&grpc("13")));
    assert!(!s.would_retry_headers(&grpc("1")));
    assert!(!s.would_retry_headers(&grpc("x")));
    assert!(!s.would_retry_headers(&status("200")));
    for (token, code) in [
      ("cancelled", "1"),
      ("deadline-exceeded", "4"),
      ("resource-exhausted", "8"),
    ] {
      assert!(state(token, &[]).would_retry_headers(&grpc(code)));
    }
  }

  #[test]
  fn retries_from_resets() {
    let connect = [
      ResetReason::LocalConnectionFailure,
      ResetReason::RemoteConnectionFailure,
      ResetReason::ConnectionTimeout,
    ];
    let s = state("connect-failure", &[]);
    for r in connect {
      assert!(s.would_retry_reset(r, false));
    }
    assert!(!s.would_retry_reset(ResetReason::ConnectionTermination, true));
    assert!(!s.would_retry_reset(ResetReason::Overflow, false));
    let s = state("reset-before-request", &[]);
    assert!(s.would_retry_reset(ResetReason::LocalConnectionFailure, false));
    assert!(!s.would_retry_reset(ResetReason::ConnectionTermination, true));
    assert!(s.would_retry_reset(ResetReason::ConnectionTermination, false));
    for retry_on in ["reset", "5xx", "gateway-error"] {
      let s = state(retry_on, &[]);
      assert!(s.would_retry_reset(ResetReason::ProtocolError, true));
      assert!(s.would_retry_reset(ResetReason::LocalReset, true));
      assert!(s.would_retry_reset(ResetReason::RemoteConnectionFailure, false));
      assert!(!s.would_retry_reset(ResetReason::Overflow, false));
    }
    let s = state("refused-stream,retriable-4xx", &[]);
    assert!(!s.would_retry_reset(ResetReason::ConnectionTermination, true));
  }

  #[test]
  fn spends_retries_with_backoff() {
    let mut s = state("5xx", &[("x-envoy-max-retries", "3")]);
    assert_eq!(s.should_retry(false, 0), RetryStatus::No);
    // Fully jittered: random modulo 25, 50, 100, ... up to 250.
    assert_eq!(s.should_retry(true, 30), RetryStatus::Yes { backoff_ms: 5 });
    assert_eq!(
      s.should_retry(true, 30),
      RetryStatus::Yes { backoff_ms: 30 }
    );
    assert_eq!(
      s.should_retry(true, 130),
      RetryStatus::Yes { backoff_ms: 30 }
    );
    assert_eq!(s.should_retry(true, 0), RetryStatus::LimitExceeded);
    assert_eq!(s.should_retry(false, 0), RetryStatus::No);
  }

  #[test]
  fn runtime_disables_retries_and_sets_the_base_backoff() {
    use crate::runtime::tests::{with_values, Value};
    with_values(
      &[("upstream.base_retry_backoff_ms", Value::Int(100))],
      || {
        let mut s = state("5xx", &[("x-envoy-max-retries", "2")]);
        assert_eq!(
          s.should_retry(true, 130),
          RetryStatus::Yes { backoff_ms: 30 }
        );
        assert_eq!(
          s.should_retry(true, 130),
          RetryStatus::Yes { backoff_ms: 130 }
        );
      },
    );
    with_values(&[("upstream.base_retry_backoff_ms", Value::Int(0))], || {
      let mut s = state("5xx", &[]);
      assert_eq!(s.should_retry(true, 7), RetryStatus::Yes { backoff_ms: 0 });
    });
    with_values(&[("upstream.use_retry", Value::Int(0))], || {
      let mut s = state("5xx", &[("x-envoy-max-retries", "1")]);
      assert_eq!(s.should_retry(true, 0), RetryStatus::NoRuntime);
      assert_eq!(s.should_retry(true, 0), RetryStatus::LimitExceeded);
    });
    with_values(&[("upstream.use_retry", Value::Int(50))], || {
      let mut s = state("5xx", &[("x-envoy-max-retries", "2")]);
      assert_eq!(s.should_retry(true, 50), RetryStatus::NoRuntime);
      assert!(matches!(s.should_retry(true, 49), RetryStatus::Yes { .. }));
    });
  }

  fn rate_limited(max_interval: Option<Duration>) -> RetryState {
    let p = RetryPolicy::new(&with(|p: &mut RetryPolicyProto| {
      p.retry_on = "5xx".to_string();
      p.num_retries = Some(with(|n: &mut UInt32Value| n.value = 10));
      p.rate_limited_retry_back_off = Some(with(|r: &mut RateLimitedRetryBackOff| {
        r.reset_headers = vec![
          with(|h: &mut ResetHeaderProto| {
            h.name = "X-Reset-At".to_string();
            h.format = ResetHeaderFormat::UnixTimestamp as i32;
          }),
          with(|h: &mut ResetHeaderProto| h.name = "retry-after".to_string()),
        ];
        r.max_interval = max_interval;
      }));
    }))
    .unwrap();
    RetryState::new(&p, &HeaderMap::new()).unwrap()
  }

  fn retry_with(s: &mut RetryState, code: &str, h: &[(&str, &str)], random: u64) -> RetryStatus {
    let mut response = headers(h);
    response.add(b":status", code.as_bytes());
    s.should_retry_headers(&response, || 1000, random)
  }

  #[test]
  fn reset_headers_set_the_backoff() {
    let mut s = rate_limited(None);
    let yes = |backoff_ms| RetryStatus::Yes { backoff_ms };
    // From the interval up to 1.5 times it.
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "2")], 0),
      yes(2000)
    );
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "2")], 1999),
      yes(2999)
    );
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "2")], 1000),
      yes(2000)
    );
    // The first header that gives an interval.
    let at = |t| [("x-reset-at", t), ("retry-after", "2")];
    assert_eq!(retry_with(&mut s, "503", &at("1003"), 0), yes(3000));
    assert_eq!(retry_with(&mut s, "503", &at("999"), 0), yes(2000));
    assert_eq!(retry_with(&mut s, "503", &at("soon"), 0), yes(2000));
    // Without one, or over the maximum, or of at most 1ms, the exponential backoff, which the
    // reset headers did not advance.
    assert_eq!(retry_with(&mut s, "503", &[], 30), yes(5));
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "301")], 30),
      yes(30)
    );
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "0")], 130),
      yes(30)
    );
    assert_eq!(retry_with(&mut s, "503", &at("1000")[.. 1], 230), yes(30));
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "2")], 0),
      RetryStatus::LimitExceeded
    );
  }

  #[test]
  fn retries_say_which_backoff_they_wait_for() {
    let mut s = rate_limited(None);
    assert!(!s.backoff_ratelimited());
    assert!(matches!(
      retry_with(&mut s, "503", &[("retry-after", "2")], 0),
      RetryStatus::Yes { .. }
    ));
    assert!(s.backoff_ratelimited());
    assert!(matches!(
      retry_with(&mut s, "503", &[], 0),
      RetryStatus::Yes { .. }
    ));
    assert!(!s.backoff_ratelimited());
  }

  #[test]
  fn reset_headers_need_a_retry() {
    let mut s = rate_limited(None);
    let response = headers(&[(":status", "200"), ("retry-after", "2")]);
    assert_eq!(
      s.should_retry_headers(&response, || unreachable!(), 0),
      RetryStatus::No
    );
    let mut s = state("5xx", &[]);
    let response = headers(&[(":status", "503"), ("retry-after", "2")]);
    assert_eq!(
      s.should_retry_headers(&response, || unreachable!(), 30),
      RetryStatus::Yes { backoff_ms: 5 }
    );
  }

  #[test]
  fn reset_intervals_have_a_maximum() {
    let mut s = rate_limited(Some(with(|d: &mut Duration| d.seconds = 1)));
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "1")], 700),
      RetryStatus::Yes { backoff_ms: 1200 }
    );
    assert_eq!(
      retry_with(&mut s, "503", &[("retry-after", "2")], 30),
      RetryStatus::Yes { backoff_ms: 5 }
    );
  }

  #[test]
  fn a_callout_s_policy_is_read_as_the_route_policy_it_converts_to() {
    use envoy_types::pb::envoy::config::core::v3::BackoffStrategy;
    let intervals = |p: &CoreRetryPolicy| {
      let policy = CalloutRetryPolicy::new(p).unwrap();
      let mut s = RetryState::new(policy.policy(), &headers(&[])).unwrap();
      (0 .. 5)
        .map(|_| match s.should_retry(true, u64::MAX) {
          RetryStatus::Yes { backoff_ms } => Some(backoff_ms),
          _ => None,
        })
        .collect::<Vec<_>>()
    };
    // One retry, a second apart at first and ten at most, unless the policy says otherwise.
    let default = with(|p: &mut CoreRetryPolicy| p.retry_on = "5xx".to_string());
    assert_eq!(
      intervals(&default),
      [Some(u64::MAX % 1000), None, None, None, None]
    );
    assert_eq!(
      CalloutRetryPolicy::new(&default)
        .unwrap()
        .per_try_timeout_ms(),
      0
    );
    let back_off = |base: i32, max: Option<i32>| {
      with(|p: &mut CoreRetryPolicy| {
        p.retry_on = "5xx".to_string();
        p.num_retries = Some(with(|n: &mut UInt32Value| n.value = 4));
        p.per_try_timeout = ms(250);
        p.retry_back_off = Some(with(|b: &mut BackoffStrategy| {
          b.base_interval = ms(base);
          b.max_interval = max.and_then(ms);
        }));
      })
    };
    assert_eq!(
      intervals(&back_off(10, None)),
      [10, 30, 70, 100]
        .map(|n| Some(u64::MAX % n))
        .iter()
        .copied()
        .chain([None])
        .collect::<Vec<_>>()
    );
    assert_eq!(
      CalloutRetryPolicy::new(&back_off(10, None))
        .unwrap()
        .per_try_timeout_ms(),
      250
    );
    // A maximum under the base halves the base, where the caller did not refuse it first.
    assert_eq!(intervals(&back_off(10, Some(8)))[0], Some(u64::MAX % 4));
    assert!(CalloutRetryPolicy::check_intervals(&back_off(10, Some(8))).is_err());
    assert!(CalloutRetryPolicy::check_intervals(&back_off(10, Some(10))).is_ok());
    assert!(CalloutRetryPolicy::check_intervals(&back_off(10, None)).is_ok());
    // The caller's `retry_on` can stand in for the policy's.
    let none = CoreRetryPolicy::default();
    assert!(RetryState::new(
      CalloutRetryPolicy::new(&none).unwrap().policy(),
      &headers(&[])
    )
    .is_none());
    let reset = CalloutRetryPolicy::retrying_on(&none, "reset").unwrap();
    assert!(RetryState::new(reset.policy(), &headers(&[])).is_some());

    for (policy, error) in [
      (
        back_off(0, None),
        "RetryPolicyValidationError.RetryBackOff: embedded message failed validation | caused by \
         BackoffStrategyValidationError.BaseInterval: value must be greater than or equal to 1ms",
      ),
      (
        with(|p: &mut CoreRetryPolicy| p.retry_back_off = Some(Default::default())),
        "RetryPolicyValidationError.RetryBackOff: embedded message failed validation | caused by \
         BackoffStrategyValidationError.BaseInterval: value is required",
      ),
      (
        with(|p: &mut CoreRetryPolicy| {
          p.retry_back_off = Some(with(|b: &mut BackoffStrategy| {
            b.base_interval = ms(10);
            b.max_interval = Some(Default::default());
          }))
        }),
        "RetryPolicyValidationError.RetryBackOff: embedded message failed validation | caused by \
         BackoffStrategyValidationError.MaxInterval: value must be greater than 0s",
      ),
      (
        with(|p: &mut CoreRetryPolicy| p.per_try_timeout = Some(Default::default())),
        "RetryPolicyValidationError.PerTryTimeout: value must be greater than 0s",
      ),
      (
        with(|p: &mut CoreRetryPolicy| p.retry_host_predicate = vec![Default::default()]),
        "RetryPolicyValidationError.RetryHostPredicate[0]: embedded message failed validation | \
         caused by RetryHostPredicateValidationError.Name: value length must be at least 1 \
         characters",
      ),
    ] {
      assert_eq!(CalloutRetryPolicy::new(&policy).unwrap_err(), error);
    }
  }

  #[test]
  fn backoff_is_capped() {
    let p = RetryPolicy::new(&with(|p: &mut RetryPolicyProto| {
      p.retry_on = "5xx".to_string();
      p.num_retries = Some(with(|n: &mut UInt32Value| n.value = 10));
      p.retry_back_off = Some(with(|b: &mut RetryBackOff| {
        b.base_interval = ms(100);
        b.max_interval = ms(300);
      }));
    }))
    .unwrap();
    let mut s = RetryState::new(&p, &headers(&[])).unwrap();
    let intervals: Vec<_> = (0 .. 4)
      .map(|_| match s.should_retry(true, u64::MAX) {
        RetryStatus::Yes { backoff_ms } => backoff_ms,
        other => panic!("{other:?}"),
      })
      .collect();
    assert_eq!(
      intervals,
      vec![
        u64::MAX % 100,
        u64::MAX % 200,
        u64::MAX % 300,
        u64::MAX % 300
      ]
    );
  }

  #[test]
  fn backoff_settings() {
    let back_off = |base_ms: i32, max_ms: Option<i32>| {
      RetryPolicy::new(&with(|p: &mut RetryPolicyProto| {
        p.retry_back_off = Some(with(|b: &mut RetryBackOff| {
          b.base_interval = ms(base_ms);
          b.max_interval = max_ms.and_then(ms);
        }));
      }))
    };
    let p = back_off(0, None).unwrap();
    assert_eq!((p.base_interval_ms, p.max_interval_ms), (Some(1), None));
    let p = back_off(10, Some(0)).err().unwrap();
    assert_eq!(
      p,
      "retry_policy.max_interval must greater than or equal to the base_interval"
    );
    let p = back_off(10, Some(10)).unwrap();
    assert_eq!(p.max_interval_ms, Some(10));
    let s = RetryState::new(&policy("5xx"), &headers(&[])).unwrap();
    assert_eq!((s.next_interval_ms, s.max_interval_ms), (25, 250));
  }

  fn any(type_url: &str, value: Vec<u8>) -> Any {
    with(|a: &mut Any| {
      a.type_url = type_url.to_string();
      a.value = value;
    })
  }

  fn predicate(type_url: &str) -> RetryHostPredicate {
    with(|c: &mut RetryHostPredicate| {
      c.name = "p".to_string();
      c.config_type = Some(ConfigType::TypedConfig(any(type_url, Vec::new())));
    })
  }

  fn with_predicates(predicates: &[&str], max_attempts: i64) -> Result<RetryPolicy, String> {
    RetryPolicy::new(&with(|p: &mut RetryPolicyProto| {
      p.retry_on = "5xx".to_string();
      p.retry_host_predicate = predicates.iter().map(|t| predicate(t)).collect();
      p.host_selection_retry_max_attempts = max_attempts;
    }))
  }

  const PREVIOUS_HOSTS: &str =
    "type.googleapis.com/envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate";
  const OMIT_CANARY_HOSTS: &str =
    "type.googleapis.com/envoy.extensions.retry.host.omit_canary_hosts.v3.OmitCanaryHostsPredicate";
  const OMIT_HOST_METADATA: &str =
    "type.googleapis.com/envoy.extensions.retry.host.omit_host_metadata.v3.OmitHostMetadataConfig";

  #[test]
  fn retries_skip_the_hosts_the_predicates_name() {
    let mut s = RetryState::new(
      &with_predicates(&[PREVIOUS_HOSTS], 3).unwrap(),
      &headers(&[]),
    )
    .unwrap();
    assert_eq!(
      s.host_selection(),
      RetryHostSelection {
        retry_count: 3,
        ..Default::default()
      }
    );
    s.on_host_attempted(7);
    s.on_host_attempted(9);
    assert_eq!(s.host_selection().skipped_hosts, [7, 9]);

    let p = with_predicates(&[OMIT_CANARY_HOSTS, OMIT_HOST_METADATA], 0).unwrap();
    let mut s = RetryState::new(&p, &headers(&[])).unwrap();
    s.on_host_attempted(7);
    assert_eq!(
      s.host_selection(),
      RetryHostSelection {
        skipped_hosts: vec![],
        skip_canary_hosts: true,
        retry_count: 1,
      }
    );
  }

  #[test]
  fn predicates_in_typed_structs_count() {
    let typed_struct = any(
      "type.googleapis.com/xds.type.v3.TypedStruct",
      [
        &[10, PREVIOUS_HOSTS.len() as u8][..],
        PREVIOUS_HOSTS.as_bytes(),
      ]
      .concat(),
    );
    let p = RetryPolicy::new(&with(|p: &mut RetryPolicyProto| {
      p.retry_host_predicate = vec![with(|c: &mut RetryHostPredicate| {
        c.config_type = Some(ConfigType::TypedConfig(typed_struct.clone()))
      })];
    }))
    .unwrap();
    assert!(p.skip_previous_hosts);
  }

  #[test]
  fn unknown_predicates_are_errors() {
    assert_eq!(
      with_predicates(&["type.googleapis.com/google.protobuf.Empty"], 0).unwrap_err(),
      "Didn't find a registered implementation for 'p' with type URL: 'google.protobuf.Empty'"
    );
    let p = with(|p: &mut RetryPolicyProto| {
      p.retry_host_predicate = vec![with(|c: &mut RetryHostPredicate| {
        c.name = "envoy.retry_host_predicates.previous_hosts".to_string()
      })];
    });
    assert_eq!(
      RetryPolicy::new(&p).unwrap_err(),
      "Didn't find a registered implementation for 'envoy.retry_host_predicates.previous_hosts' \
       with type URL: ''"
    );
  }

  #[test]
  fn invalid_matchers_are_errors() {
    let p = with(|p: &mut RetryPolicyProto| {
      p.retriable_headers = vec![with(|m: &mut HeaderMatcherProto| {
        m.name = "x".to_string();
        m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(Default::default()));
      })];
    });
    assert!(RetryPolicy::new(&p).is_err());
  }
}
