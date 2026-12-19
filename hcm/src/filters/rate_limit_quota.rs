//! `envoy.filters.http.rate_limit_quota`: a match tree puts each request in a bucket, and a rate
//! limit quota service (RLQS) assigns the buckets their quotas over a stream on the main thread,
//! on which the filter reports what each bucket allowed and denied.

use crate::access_log::grpc::Threads;
use crate::config_env::{self, ConfigEvents, ConfigListener, ConfigScheduled, Target};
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
use crate::response_flags::ResponseFlag;
use crate::router::match_tree::{self, Inputs, MatchTree, RequestInput};
use crate::router::RouteConfig;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::HeaderValueOption;
use envoy_types::pb::envoy::extensions::filters::http::rate_limit_quota::v3 as proto;
use envoy_types::pb::envoy::r#type::v3::rate_limit_strategy::{BlanketRule, Strategy};
use envoy_types::pb::envoy::r#type::v3::{
  HttpStatus,
  RateLimitStrategy,
  RateLimitUnit,
  StatusCode,
  TokenBucket as TokenBucketProto,
};
use envoy_types::pb::envoy::service::rate_limit_quota::v3 as service;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Duration as DurationProto, Struct};
use envoy_types::pb::xds::core::v3::TypedExtensionConfig;
use prost::Message;
use proto::rate_limit_quota_bucket_settings as settings;
use service::rate_limit_quota_response::bucket_action::BucketAction as Assignment;
use service::rate_limit_quota_usage_reports::BucketQuotaUsage;
use settings::bucket_id_builder::value_builder::ValueSpecifier;
use settings::expired_assignment_behavior::ExpiredAssignmentBehavior as Expired;
use settings::no_assignment_behavior::NoAssignmentBehavior as NoAssignment;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::time::Duration;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.rate_limit_quota.v3.\
                            RateLimitQuotaFilterConfig";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.rate_limit_quota.v3.RateLimitQuotaOverride";
const SETTINGS_TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.\
                                 rate_limit_quota.v3.RateLimitQuotaBucketSettings";

const SERVICE: &str = "envoy.service.rate_limit_quota.v3.RateLimitQuotaService";
const METHOD: &str = "StreamRateLimitQuotas";
const BUCKET_NAMESPACE: &str = "envoy.extensions.http_filters.rate_limit_quota.bucket";
const DETAILS: &str = "rate_limited_by_quota";
/// How often the buckets' usage is reported: Envoy reports every 5 seconds whatever the buckets'
/// `reporting_interval`.
const REPORT_INTERVAL: Duration = Duration::from_secs(5);
/// `kMinFillRate`: a token a year.
const MIN_FILL_RATE: f64 = 1.0 / (365.0 * 24.0 * 60.0 * 60.0);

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

fn pgv(e: String) -> String {
  if crate::validation::is_cause(&e) {
    format!("Proto constraint validation failed ({e})")
  } else {
    e
  }
}

fn now() -> f64 {
  crate::clock::monotonic().as_secs_f64()
}

/// The constraints of a `HeaderValueOption`.
fn validate_header_option(o: &HeaderValueOption) -> Result<(), String> {
  crate::deprecated::header_value_option(o)?;
  let Some(h) = &o.header else {
    return Err(invalid("HeaderValueOption", "Header", "value is required"));
  };
  let pattern = "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"";
  let bad = |t: &str| t.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'));
  let cause = if h.key.is_empty() {
    Some(("Key", "value length must be at least 1 characters"))
  } else if h.key.len() > 16384 {
    Some(("Key", "value length must be at most 16384 bytes"))
  } else if bad(&h.key) {
    Some(("Key", pattern))
  } else if h.value.len() > 16384 {
    Some(("Value", "value length must be at most 16384 bytes"))
  } else if bad(&h.value) {
    Some(("Value", pattern))
  } else {
    None
  };
  if let Some((field, reason)) = cause {
    return Err(embedded(
      "HeaderValueOption",
      "Header",
      invalid("HeaderValue", field, reason),
    ));
  }
  if HeaderAppendAction::try_from(o.append_action).is_err() {
    return Err(invalid(
      "HeaderValueOption",
      "AppendAction",
      "value must be one of the defined enum values",
    ));
  }
  Ok(())
}

/// The constraints of `field` of `message`, a list of at most 10 `HeaderValueOption`s.
fn validate_headers(message: &str, field: &str, list: &[HeaderValueOption]) -> Result<(), String> {
  if list.len() > 10 {
    return Err(invalid(
      message,
      field,
      "value must contain no more than 10 item(s)",
    ));
  }
  for (i, o) in list.iter().enumerate() {
    validate_header_option(o).map_err(|e| match crate::validation::is_cause(&e) {
      true => embedded(message, &format!("{field}[{i}]"), e),
      false => e,
    })?;
  }
  Ok(())
}

/// The constraints of a `Duration` field that must be over `min`, as `reason` words it.
fn validate_duration(
  message: &str,
  field: &str,
  d: &DurationProto,
  over: Duration,
  reason: &str,
) -> Result<(), String> {
  if !(-315_576_000_000 ..= 315_576_000_000).contains(&d.seconds)
    || !(-999_999_999 ..= 999_999_999).contains(&d.nanos)
  {
    return Err(invalid(
      message,
      field,
      "value is not a valid duration | caused by duration out of range",
    ));
  }
  let ns = i128::from(d.seconds) * 1_000_000_000 + i128::from(d.nanos);
  if ns <= over.as_nanos() as i128 {
    return Err(invalid(message, field, reason));
  }
  Ok(())
}

/// The constraints of a `RateLimitStrategy`.
fn validate_strategy(s: &RateLimitStrategy) -> Result<(), String> {
  const M: &str = "RateLimitStrategy";
  match &s.strategy {
    None => Err("field: \"strategy\", reason: is required".to_string()),
    Some(Strategy::BlanketRule(r)) if BlanketRule::try_from(*r).is_err() => Err(invalid(
      M,
      "BlanketRule",
      "value must be one of the defined enum values",
    )),
    Some(Strategy::RequestsPerTimeUnit(r)) if RateLimitUnit::try_from(r.time_unit).is_err() => {
      Err(embedded(
        M,
        "RequestsPerTimeUnit",
        invalid(
          "RequestsPerTimeUnit",
          "TimeUnit",
          "value must be one of the defined enum values",
        ),
      ))
    },
    Some(Strategy::TokenBucket(b)) => {
      const T: &str = "TokenBucket";
      let cause = if b.max_tokens == 0 {
        Some(invalid(T, "MaxTokens", "value must be greater than 0"))
      } else if b.tokens_per_fill.is_some_and(|t| t.value == 0) {
        Some(invalid(T, "TokensPerFill", "value must be greater than 0"))
      } else if let Some(d) = &b.fill_interval {
        validate_duration(
          T,
          "FillInterval",
          d,
          Duration::ZERO,
          "value must be greater than 0s",
        )
        .err()
      } else {
        Some(invalid(T, "FillInterval", "value is required"))
      };
      match cause {
        Some(c) => Err(embedded(M, "TokenBucket", c)),
        None => Ok(()),
      }
    },
    Some(_) => Ok(()),
  }
}

/// The constraints of a `RateLimitQuotaFilterConfig`.
fn validate(c: &proto::RateLimitQuotaFilterConfig) -> Result<(), String> {
  const M: &str = "RateLimitQuotaFilterConfig";
  let Some(server) = &c.rlqs_server else {
    return Err(invalid(M, "RlqsServer", "value is required"));
  };
  crate::access_log::http_grpc::check_service(server).map_err(|e| embedded(M, "RlqsServer", e))?;
  if c.domain.is_empty() {
    return Err(invalid(
      M,
      "Domain",
      "value length must be at least 1 characters",
    ));
  }
  if c.bucket_matchers.is_none() {
    return Err(invalid(M, "BucketMatchers", "value is required"));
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
  if c
    .filter_enforced
    .as_ref()
    .is_some_and(|f| f.default_value.is_none())
  {
    return Err(embedded(
      M,
      "FilterEnforced",
      invalid(
        "RuntimeFractionalPercent",
        "DefaultValue",
        "value is required",
      ),
    ));
  }
  validate_headers(
    M,
    "RequestHeadersToAddWhenNotEnforced",
    &c.request_headers_to_add_when_not_enforced,
  )
}

/// The constraints of a `RateLimitQuotaBucketSettings`.
fn validate_settings(s: &proto::RateLimitQuotaBucketSettings) -> Result<(), String> {
  const M: &str = "RateLimitQuotaBucketSettings";
  if let Some(b) = &s.bucket_id_builder {
    const B: &str = "BucketIdBuilder";
    if b.bucket_id_builder.is_empty() {
      return Err(embedded(
        M,
        B,
        invalid(B, B, "value must contain at least 1 pair(s)"),
      ));
    }
    let mut keys: Vec<&String> = b.bucket_id_builder.keys().collect();
    keys.sort();
    for key in keys {
      let cause = match &b.bucket_id_builder[key].value_specifier {
        None => Some("field: \"value_specifier\", reason: is required".to_string()),
        Some(ValueSpecifier::CustomValue(e)) if e.name.is_empty() => Some(embedded(
          "ValueBuilder",
          "CustomValue",
          invalid(
            "TypedExtensionConfig",
            "Name",
            "value length must be at least 1 characters",
          ),
        )),
        Some(ValueSpecifier::CustomValue(e)) if e.typed_config.is_none() => Some(embedded(
          "ValueBuilder",
          "CustomValue",
          invalid("TypedExtensionConfig", "TypedConfig", "value is required"),
        )),
        Some(_) => None,
      };
      if let Some(c) = cause {
        return Err(embedded(M, B, embedded(B, &format!("{B}[{key}]"), c)));
      }
    }
  }
  let Some(interval) = &s.reporting_interval else {
    return Err(invalid(M, "ReportingInterval", "value is required"));
  };
  validate_duration(
    M,
    "ReportingInterval",
    interval,
    Duration::from_millis(100),
    "value must be greater than 100ms",
  )?;
  if let Some(d) = &s.deny_response_settings {
    const D: &str = "DenyResponseSettings";
    if let Some(e) = d.http_status.as_ref().and_then(status_error) {
      return Err(embedded(M, D, embedded(D, "HttpStatus", e)));
    }
    validate_headers(D, "ResponseHeadersToAdd", &d.response_headers_to_add).map_err(|e| {
      match crate::validation::is_cause(&e) {
        true => embedded(M, D, e),
        false => e,
      }
    })?;
  }
  if let Some(n) = &s.no_assignment_behavior {
    const N: &str = "NoAssignmentBehavior";
    let cause = match &n.no_assignment_behavior {
      None => Some("field: \"no_assignment_behavior\", reason: is required".to_string()),
      Some(NoAssignment::FallbackRateLimit(r)) => validate_strategy(r)
        .err()
        .map(|e| embedded(N, "FallbackRateLimit", e)),
      Some(_) => None,
    };
    if let Some(c) = cause {
      return Err(embedded(M, N, c));
    }
  }
  if let Some(x) = &s.expired_assignment_behavior {
    const X: &str = "ExpiredAssignmentBehavior";
    let timeout = x.expired_assignment_behavior_timeout.as_ref().map(|d| {
      validate_duration(
        X,
        "ExpiredAssignmentBehaviorTimeout",
        d,
        Duration::ZERO,
        "value must be greater than 0s",
      )
    });
    let cause = match (timeout, &x.expired_assignment_behavior) {
      (Some(Err(e)), _) => Some(e),
      (_, None) => Some("field: \"expired_assignment_behavior\", reason: is required".to_string()),
      (_, Some(Expired::FallbackRateLimit(r))) => validate_strategy(r)
        .err()
        .map(|e| embedded(X, "FallbackRateLimit", e)),
      (_, Some(_)) => None,
    };
    if let Some(c) = cause {
      return Err(embedded(M, X, c));
    }
  }
  Ok(())
}

/// The constraints of an `HttpStatus`.
fn status_error(s: &HttpStatus) -> Option<String> {
  let reason = match s.code {
    0 => "value must not be in list [Empty]",
    c if StatusCode::try_from(c).is_err() => "value must be one of the defined enum values",
    _ => return None,
  };
  Some(invalid("HttpStatus", "Code", reason))
}

/// What a bucket does with a request: a strategy as `shouldAllowRequest` takes it.
#[derive(Debug, Clone, PartialEq)]
enum Rule {
  /// `ALLOW_ALL`, and the strategies Envoy allows every request of: none, an unknown blanket
  /// rule, and `requests_per_time_unit`, which it does not support.
  Allow,
  Deny,
  TokenBucket(TokenBucketProto),
}

impl Rule {
  fn of(s: Option<&RateLimitStrategy>) -> Self {
    match s.and_then(|s| s.strategy.as_ref()) {
      Some(Strategy::BlanketRule(r)) if *r == BlanketRule::DenyAll as i32 => Self::Deny,
      Some(Strategy::TokenBucket(t)) => Self::TokenBucket(*t),
      _ => Self::Allow,
    }
  }

  /// `protoTokenBucketsEq`, which compares only the nanoseconds of the fill intervals.
  fn same_token_bucket(&self, other: &TokenBucketProto) -> bool {
    let Self::TokenBucket(t) = self else {
      return false;
    };
    let nanos = |t: &TokenBucketProto| t.fill_interval.as_ref().map_or(0, |d| d.nanos);
    t.max_tokens == other.max_tokens
      && t.tokens_per_fill.map_or(0, |v| v.value) == other.tokens_per_fill.map_or(0, |v| v.value)
      && nanos(t) == nanos(other)
  }
}

/// `AtomicTokenBucketImpl`, in seconds on the monotonic clock: the bucket holds what filled
/// since it was last empty, up to its size.
#[derive(Debug)]
struct TokenBucket {
  max_tokens: f64,
  fill_rate: f64,
  /// When the bucket was last empty, as `f64` bits.
  empty_at: AtomicU64,
}

impl TokenBucket {
  /// `createTokenBucketFromAction`: a bucket that fills `tokens_per_fill` every whole seconds of
  /// its fill interval, with the share of its tokens that `existing` has, else full.
  fn new(t: &TokenBucketProto, existing: Option<&TokenBucket>, now: f64) -> Self {
    let seconds = t.fill_interval.as_ref().map_or(0, |d| {
      (i128::from(d.seconds) + i128::from(d.nanos) / 1_000_000_000) as i64
    });
    let rate = f64::from(t.tokens_per_fill.map_or(0, |v| v.value)) / seconds as f64;
    // `std::max(std::abs(rate), kMinFillRate)`, which keeps a rate that is not a number.
    let fill_rate = if rate.is_nan() {
      rate
    } else {
      rate.abs().max(MIN_FILL_RATE)
    };
    let max_tokens = f64::from(t.max_tokens);
    let initial = match existing {
      Some(e) => (max_tokens * (e.remaining(now) / e.max_tokens)) as u64 as f64,
      None => max_tokens,
    };
    let empty_at = if initial == 0.0 {
      now
    } else {
      now - initial / fill_rate
    };
    Self {
      max_tokens,
      fill_rate,
      empty_at: AtomicU64::new(empty_at.to_bits()),
    }
  }

  fn tokens(&self, empty_at: f64, now: f64) -> f64 {
    // `std::min(max_tokens, x)` is the bucket's size when `x` is not a number.
    self.max_tokens.min((now - empty_at) * self.fill_rate)
  }

  fn remaining(&self, now: f64) -> f64 {
    self.tokens(f64::from_bits(self.empty_at.load(Ordering::Relaxed)), now)
  }

  /// `consume(1, false)`.
  fn consume(&self, now: f64) -> bool {
    let mut old = self.empty_at.load(Ordering::Relaxed);
    loop {
      let tokens = self.tokens(f64::from_bits(old), now);
      if tokens < 1.0 {
        return false;
      }
      let empty_at = now - (tokens - 1.0) / self.fill_rate;
      match self.empty_at.compare_exchange_weak(
        old,
        empty_at.to_bits(),
        Ordering::Relaxed,
        Ordering::Relaxed,
      ) {
        Ok(_) => return true,
        Err(current) => old = current,
      }
    }
  }
}

/// A bucket's ID: its entries, by key.
type BucketId = Arc<[(String, String)]>;

/// `QuotaUsage`: what a bucket allowed and denied since its last report.
#[derive(Debug, Default)]
struct Usage {
  allowed: AtomicU64,
  denied: AtomicU64,
}

/// `CachedBucket`, as the workers read it.
#[derive(Debug)]
struct Bucket {
  id: BucketId,
  usage: Arc<Usage>,
  /// The rule of the bucket's `cached_action`, if it has one.
  assigned: Option<Rule>,
  /// The rule of `no_assignment_behavior`, `ALLOW_ALL` without one.
  default: Rule,
  limiter: Option<Arc<TokenBucket>>,
}

impl Bucket {
  /// `shouldAllowRequest`. A token bucket rule without its token bucket, which Envoy crashes on,
  /// allows the request.
  fn allows(&self, now: f64) -> bool {
    match self.assigned.as_ref().unwrap_or(&self.default) {
      Rule::Allow => true,
      Rule::Deny => false,
      Rule::TokenBucket(_) => self.limiter.as_ref().is_none_or(|l| l.consume(now)),
    }
  }

  fn with(&self, assigned: Option<Rule>, limiter: Option<Arc<TokenBucket>>) -> Self {
    Self {
      id: self.id.clone(),
      usage: self.usage.clone(),
      assigned,
      default: self.default.clone(),
      limiter,
    }
  }
}

/// What a bucket a worker saw first needs: `createBucket`'s arguments.
#[derive(Debug)]
struct NewBucket {
  id: BucketId,
  default: Rule,
  fallback: Option<Rule>,
  fallback_ttl: Duration,
  allowed: bool,
}

/// When a bucket's assignment, or the fallback that replaced it, expires.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Expiry {
  Assignment(Duration),
  Fallback(Duration),
}

impl Expiry {
  fn at(self) -> Duration {
    match self {
      Self::Assignment(at) | Self::Fallback(at) => at,
    }
  }
}

/// A bucket as the main thread keeps it: what the workers read, and when it expires.
#[derive(Debug)]
struct MainBucket {
  bucket: Arc<Bucket>,
  fallback: Option<Rule>,
  fallback_ttl: Duration,
  expiry: Option<Expiry>,
  /// When the bucket was last reported, on the monotonic clock.
  last_report: Duration,
}

/// What the main thread keeps: `GlobalRateLimitClientImpl`'s state.
#[derive(Debug, Default)]
struct Main {
  buckets: HashMap<BucketId, MainBucket>,
  /// Whether a bucket was created, which starts the stream and the reports.
  started: bool,
  stream: Option<u64>,
  report_timer: Option<u64>,
  expiry_timer: Option<u64>,
}

/// `GlobalRateLimitClientImpl` with its `BucketsCache`: the RLQS client of a configuration of the
/// filter, whose stream and timers are on the main thread.
struct Client {
  domain: String,
  /// The serialized `rlqs_server`.
  grpc_service: Vec<u8>,
  threads: Option<Arc<dyn Threads>>,
  events: Option<Arc<ConfigEvents>>,
  target: Arc<Target>,
  /// The buckets as the workers read them.
  cache: RwLock<Arc<HashMap<BucketId, Arc<Bucket>>>>,
  /// The buckets that workers saw first, for the main thread to create.
  created: Mutex<Vec<NewBucket>>,
  main: Mutex<Main>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Client {
  fn bucket(&self, id: &[(String, String)]) -> Option<Arc<Bucket>> {
    let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
    cache.get(id).cloned()
  }

  /// `createBucket`: has the main thread create the bucket, or creates it at once without one.
  fn create(&self, b: NewBucket) {
    lock(&self.created).push(b);
    match &self.events {
      Some(events) => events.commit(self.target.clone(), 0),
      None => self.create_buckets(),
    }
  }

  fn create_buckets(&self) {
    let created = std::mem::take(&mut *lock(&self.created));
    if created.is_empty() {
      return;
    }
    let mut main = lock(&self.main);
    let now = crate::clock::monotonic();
    for b in created {
      self.create_bucket(&mut main, b, now);
    }
    self.publish(&main);
  }

  /// `createBucketImpl`.
  fn create_bucket(&self, main: &mut Main, b: NewBucket, now: Duration) {
    if !main.started {
      main.started = true;
      if let Some(threads) = &self.threads {
        main.report_timer = threads.new_timer();
        if let Some(t) = main.report_timer {
          threads.enable_timer(t, REPORT_INTERVAL);
        }
      }
      self.start_stream(main);
    }
    if let Some(existing) = main.buckets.get(&b.id) {
      let usage = &existing.bucket.usage;
      match b.allowed {
        true => usage.allowed.fetch_add(1, Ordering::Relaxed),
        false => usage.denied.fetch_add(1, Ordering::Relaxed),
      };
      return;
    }
    let limiter = match &b.default {
      Rule::TokenBucket(t) => Some(Arc::new(TokenBucket::new(t, None, now.as_secs_f64()))),
      _ => None,
    };
    let usage = Usage {
      allowed: AtomicU64::new(u64::from(b.allowed)),
      denied: AtomicU64::new(u64::from(!b.allowed)),
    };
    let bucket = MainBucket {
      bucket: Arc::new(Bucket {
        id: b.id.clone(),
        usage: Arc::new(usage),
        assigned: None,
        default: b.default,
        limiter,
      }),
      fallback: b.fallback,
      fallback_ttl: b.fallback_ttl,
      expiry: None,
      last_report: now,
    };
    let usages = vec![usage_of(&bucket, now)];
    main.buckets.insert(b.id, bucket);
    self.send(main, usages);
  }

  /// `startStreamImpl`: whether the stream is open.
  fn start_stream(&self, main: &mut Main) -> bool {
    if main.stream.is_none() {
      main.stream = self
        .threads
        .as_ref()
        .and_then(|t| t.start_grpc_stream(&self.grpc_service, SERVICE, METHOD, &[]));
    }
    main.stream.is_some()
  }

  /// `sendUsageReportImpl`.
  fn send(&self, main: &Main, bucket_quota_usages: Vec<BucketQuotaUsage>) {
    let (Some(stream), Some(threads)) = (main.stream, &self.threads) else {
      return;
    };
    let reports = crate::with(|r: &mut service::RateLimitQuotaUsageReports| {
      r.domain.clone_from(&self.domain);
      r.bucket_quota_usages = bucket_quota_usages;
    });
    threads.send_grpc_stream_message(stream, &reports.encode_to_vec(), false);
  }

  /// `writeBucketsToTLS`.
  fn publish(&self, main: &Main) {
    let cache: HashMap<BucketId, Arc<Bucket>> = main
      .buckets
      .iter()
      .map(|(id, b)| (id.clone(), b.bucket.clone()))
      .collect();
    *self.cache.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(cache);
  }

  /// `onSendReportsTimer`.
  fn report(&self, main: &mut Main, now: Duration) {
    let usages: Vec<_> = main
      .buckets
      .values_mut()
      .map(|b| {
        let usage = usage_of(b, now);
        b.last_report = now;
        usage
      })
      .collect();
    if self.start_stream(main) {
      self.send(main, usages);
    }
  }

  /// `onQuotaResponseImpl`.
  fn assign(&self, main: &mut Main, response: service::RateLimitQuotaResponse, now: Duration) {
    for action in response.bucket_action {
      let Some(id) = action.bucket_id.filter(|i| !i.bucket.is_empty()) else {
        continue;
      };
      let id = bucket_id(id.bucket);
      if matches!(action.bucket_action, Some(Assignment::AbandonAction(_))) {
        main.buckets.remove(&id);
        continue;
      }
      let Some(cached) = main.buckets.get_mut(&id) else {
        continue;
      };
      let (rule, ttl) = match action.bucket_action {
        Some(Assignment::AbandonAction(_)) => continue,
        Some(Assignment::QuotaAssignmentAction(q)) => {
          let strategy = q.rate_limit_strategy.as_ref();
          match strategy.and_then(|s| s.strategy.as_ref()) {
            Some(Strategy::RequestsPerTimeUnit(_)) | None => continue,
            _ => (),
          }
          let ttl = q
            .assignment_time_to_live
            .map_or(0, |d| d.seconds.max(0) as u64);
          (Rule::of(strategy), ttl)
        },
        // An action of neither kind is an assignment that allows every request.
        _ => (Rule::Allow, 0),
      };
      let limiter = match &rule {
        Rule::TokenBucket(t) => self.limiter(&cached.bucket, t, now),
        _ => None,
      };
      cached.bucket = Arc::new(cached.bucket.with(Some(rule), limiter));
      cached.expiry = Some(Expiry::Assignment(now + Duration::from_secs(ttl)));
    }
    self.publish(main);
    self.arm_expiry(main, now);
  }

  /// The token bucket of an assignment of `t`: the bucket's own if it was assigned the same,
  /// else a new one.
  fn limiter(&self, b: &Bucket, t: &TokenBucketProto, now: Duration) -> Option<Arc<TokenBucket>> {
    if b.assigned.as_ref().is_some_and(|r| r.same_token_bucket(t)) {
      return b.limiter.clone();
    }
    let now = now.as_secs_f64();
    Some(Arc::new(TokenBucket::new(t, b.limiter.as_deref(), now)))
  }

  /// `onActionExpirationTimer` and `onFallbackExpirationTimer` of the buckets that expired.
  fn expire(&self, main: &mut Main, now: Duration) {
    let mut changed = false;
    for b in main.buckets.values_mut() {
      let Some(expiry) = b.expiry.filter(|e| e.at() <= now) else {
        continue;
      };
      changed = true;
      let fallback = b
        .fallback
        .as_ref()
        .filter(|_| matches!(expiry, Expiry::Assignment(_)));
      let Some(fallback) = fallback else {
        b.expiry = None;
        b.bucket = Arc::new(b.bucket.with(None, default_limiter(&b.bucket, now)));
        continue;
      };
      let limiter = match fallback {
        Rule::TokenBucket(t) => self.limiter(&b.bucket, t, now),
        _ => None,
      };
      b.bucket = Arc::new(b.bucket.with(Some(fallback.clone()), limiter));
      b.expiry = Some(Expiry::Fallback(now + b.fallback_ttl));
    }
    if changed {
      self.publish(main);
    }
    self.arm_expiry(main, now);
  }

  /// Has the expiry timer fire when the next bucket expires.
  fn arm_expiry(&self, main: &mut Main, now: Duration) {
    let Some(next) = main
      .buckets
      .values()
      .filter_map(|b| b.expiry)
      .map(Expiry::at)
      .min()
    else {
      return;
    };
    let Some(threads) = &self.threads else {
      return;
    };
    if main.expiry_timer.is_none() {
      main.expiry_timer = threads.new_timer();
    }
    if let Some(t) = main.expiry_timer {
      threads.enable_timer(t, next.saturating_sub(now));
    }
  }
}

/// The token bucket a bucket that goes back to its default rule starts with: a full one, for a
/// default of a token bucket.
fn default_limiter(b: &Bucket, now: Duration) -> Option<Arc<TokenBucket>> {
  match &b.default {
    Rule::TokenBucket(t) => Some(Arc::new(TokenBucket::new(t, None, now.as_secs_f64()))),
    _ => None,
  }
}

/// `getUsageFromBucket`: the bucket's usage since its last report, which starts over.
fn usage_of(b: &MainBucket, now: Duration) -> BucketQuotaUsage {
  let usage = &b.bucket.usage;
  crate::with(|u: &mut BucketQuotaUsage| {
    u.bucket_id = Some(crate::with(|i: &mut service::BucketId| {
      i.bucket = b.bucket.id.iter().cloned().collect();
    }));
    u.time_elapsed = Some(crate::with(|d: &mut DurationProto| {
      d.seconds = now.saturating_sub(b.last_report).as_secs() as i64;
    }));
    u.num_requests_allowed = usage.allowed.swap(0, Ordering::Relaxed);
    u.num_requests_denied = usage.denied.swap(0, Ordering::Relaxed);
  })
}

fn bucket_id(entries: impl IntoIterator<Item = (String, String)>) -> BucketId {
  let mut entries: Vec<_> = entries.into_iter().collect();
  entries.sort();
  entries.into()
}

impl ConfigScheduled for Client {
  fn scheduled(&self, _event_id: u64) {
    self.create_buckets();
  }
}

impl ConfigListener for Client {
  fn on_stream_message(&self, stream_id: u64, message: &[u8]) -> bool {
    let mut main = lock(&self.main);
    if main.stream != Some(stream_id) {
      return false;
    }
    if let Ok(response) = service::RateLimitQuotaResponse::decode(message) {
      self.assign(&mut main, response, crate::clock::monotonic());
    }
    true
  }

  fn on_stream_close(&self, stream_id: u64, _grpc_status: u64) -> bool {
    let mut main = lock(&self.main);
    if main.stream != Some(stream_id) {
      return false;
    }
    main.stream = None;
    true
  }

  fn on_timer(&self, timer_id: u64) -> bool {
    let mut main = lock(&self.main);
    let now = crate::clock::monotonic();
    if main.report_timer == Some(timer_id) {
      self.report(&mut main, now);
      if let Some(threads) = &self.threads {
        threads.enable_timer(timer_id, REPORT_INTERVAL);
      }
      return true;
    }
    if main.expiry_timer == Some(timer_id) {
      self.expire(&mut main, now);
      return true;
    }
    false
  }
}

/// A value of a bucket's ID.
#[derive(Debug)]
enum Value {
  Fixed(String),
  /// `custom_value`: what the input reads, which must be a string; an empty one leaves the entry
  /// out.
  Input(RequestInput),
}

/// `DenyResponseSettings`.
#[derive(Debug)]
struct Deny {
  status: u32,
  body: Vec<u8>,
  grpc_status: Option<u32>,
  headers: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Deny {
  fn new(d: Option<&settings::DenyResponseSettings>) -> Self {
    let Some(d) = d else {
      return Self {
        status: 429,
        body: Vec::new(),
        grpc_status: None,
        headers: Vec::new(),
      };
    };
    let body = match &d.grpc_status {
      Some(s) if !s.message.is_empty() => s.message.clone().into_bytes(),
      _ => d
        .http_body
        .as_ref()
        .map(|b| b.value.clone())
        .unwrap_or_default(),
    };
    Self {
      status: d.http_status.as_ref().map_or(429, |s| s.code as u32),
      body,
      grpc_status: d.grpc_status.as_ref().map(|s| s.code as u32),
      headers: d
        .response_headers_to_add
        .iter()
        .filter_map(|o| o.header.as_ref())
        .map(|h| {
          (
            h.key.to_ascii_lowercase().into_bytes(),
            h.value.clone().into_bytes(),
          )
        })
        .collect(),
    }
  }
}

/// `RateLimitOnMatchAction`: a bucket's settings.
#[derive(Debug)]
struct Action {
  id: Vec<(String, Value)>,
  deny: Deny,
  /// The rule of `no_assignment_behavior`, `ALLOW_ALL` without one.
  default: Rule,
  /// Whether `no_assignment_behavior` allows a request of a bucket that is not there yet: unless
  /// it denies all.
  allows_new: bool,
  /// The `fallback_rate_limit` of `expired_assignment_behavior`.
  fallback: Option<Rule>,
  /// The whole seconds of `expired_assignment_behavior_timeout`.
  fallback_ttl: Duration,
}

impl Action {
  fn new(a: &TypedExtensionConfig) -> Result<Self, String> {
    let (type_url, value) = match_tree::typed_value(a);
    if type_url != SETTINGS_TYPE_URL {
      return Err(match_tree::unknown_extension(a));
    }
    let s = proto::RateLimitQuotaBucketSettings::decode(value).map_err(|e| e.to_string())?;
    validate_settings(&s).map_err(pgv)?;
    let mut id = Vec::new();
    if let Some(b) = &s.bucket_id_builder {
      let mut entries: Vec<_> = b.bucket_id_builder.iter().collect();
      entries.sort_by(|a, b| a.0.cmp(b.0));
      for (key, v) in entries {
        let value = match &v.value_specifier {
          Some(ValueSpecifier::StringValue(s)) => Value::Fixed(s.clone()),
          Some(ValueSpecifier::CustomValue(e)) => {
            let mut input = TypedExtensionConfig::default();
            input.name.clone_from(&e.name);
            input.typed_config.clone_from(&e.typed_config);
            Value::Input(RequestInput::new(&input)?)
          },
          _ => unreachable!("validated"),
        };
        id.push((key.clone(), value));
      }
    }
    let fallback_rule = s.no_assignment_behavior.as_ref().and_then(|n| {
      let Some(NoAssignment::FallbackRateLimit(r)) = &n.no_assignment_behavior else {
        return None;
      };
      Some(r)
    });
    let expired = s.expired_assignment_behavior.as_ref();
    Ok(Self {
      id,
      deny: Deny::new(s.deny_response_settings.as_ref()),
      default: fallback_rule.map_or(Rule::Allow, |r| Rule::of(Some(r))),
      allows_new: !fallback_rule.is_some_and(|r| {
        matches!(r.strategy, Some(Strategy::BlanketRule(b)) if b == BlanketRule::DenyAll as i32)
      }),
      fallback: expired.and_then(|x| match &x.expired_assignment_behavior {
        Some(Expired::FallbackRateLimit(r)) => Some(Rule::of(Some(r))),
        _ => None,
      }),
      fallback_ttl: Duration::from_secs(
        expired
          .and_then(|x| x.expired_assignment_behavior_timeout.as_ref())
          .map_or(0, |d| d.seconds.max(0) as u64),
      ),
    })
  }

  /// `generateBucketId`: `None` when an input does not read a string.
  fn bucket_id(&self, data: match_tree::Data) -> Option<Vec<(String, String)>> {
    let mut id = Vec::with_capacity(self.id.len());
    for (key, v) in &self.id {
      match v {
        Value::Fixed(s) => id.push((key.clone(), s.clone())),
        Value::Input(i) => {
          let v = i.value(data)?;
          if !v.is_empty() {
            id.push((key.clone(), String::from_utf8_lossy(&v).into_owned()));
          }
        },
      }
    }
    Some(id)
  }
}

struct Config {
  tree: MatchTree,
  actions: Vec<Action>,
  client: Arc<Client>,
}

pub fn new_factory(
  _ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::RateLimitQuotaFilterConfig::decode(config).map_err(|e| e.to_string())?;
  validate(&c).map_err(pgv)?;
  let mut actions = Vec::new();
  let matchers = c.bucket_matchers.as_ref().expect("validated");
  let tree = MatchTree::with_actions(matchers, Inputs::Response, &mut |a| {
    actions.push(Action::new(a)?);
    Ok(vec![actions.len() - 1])
  })?;
  let client = Arc::new(Client {
    domain: c.domain.clone(),
    grpc_service: c
      .rlqs_server
      .as_ref()
      .map(Message::encode_to_vec)
      .unwrap_or_default(),
    threads: config_env::threads(),
    events: config_env::events(),
    target: Arc::new(Target::new()),
    cache: RwLock::default(),
    created: Mutex::default(),
    main: Mutex::default(),
  });
  let target: Weak<Client> = Arc::downgrade(&client);
  let _ = client.target.set(target);
  if client.threads.is_some() {
    config_env::listen(client.clone());
  }
  Ok(Box::new(Factory(Arc::new(Config {
    tree,
    actions,
    client,
  }))))
}

/// `RateLimitQuotaOverride`, which Envoy takes and does nothing with.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  proto::RateLimitQuotaOverride::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(()))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      denied: false,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// Whether the filter denied the request, whose response flag Envoy sets once the reply is
  /// sent.
  denied: bool,
}

/// The action of the bucket the request matches, and the bucket's ID.
fn matched<'a>(
  config: &'a Config,
  cb: &dyn FilterCallbacks,
) -> Option<(&'a Action, Vec<(String, String)>)> {
  {
    let empty = HeaderMap::new();
    let info = cb.stream_info().unwrap_or_default();
    let network = match_tree::Network {
      local: info.local,
      remote: info.remote,
      direct_remote: info.direct_remote,
      server_name: info.requested_server_name,
      dynamic_metadata: cb.dynamic_metadata().unwrap_or(crate::metadata::empty()),
      certificates: info.certificates,
    };
    let data = match_tree::Data {
      headers: cb.headers(HeaderKind::RequestHeaders).unwrap_or(&empty),
      filter_state: cb.filter_state(),
      network: Some(&network),
      response: None,
      request_missing: false,
      request_trailers: None,
      response_trailers: None,
      stream: Some(&info),
    };
    let action = &config.actions[*config.tree.evaluate(data)??.first()?];
    Some((action, action.bucket_id(data)?))
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    let config = self.config.clone();
    let Some((action, id)) = matched(&config, cb) else {
      return HeadersStatus::Continue;
    };
    if let Some(m) = cb.dynamic_metadata_mut() {
      let fields = id
        .iter()
        .map(|(k, v)| {
          (
            k.clone(),
            crate::metadata::value(Kind::StringValue(v.clone())),
          )
        })
        .collect();
      let s = crate::with(|s: &mut Struct| s.fields = fields);
      crate::metadata::merge(m, BUCKET_NAMESPACE, s);
    }
    let id = bucket_id(id);
    let allowed = match config.client.bucket(&id) {
      Some(b) => {
        let allowed = b.allows(now());
        match allowed {
          true => b.usage.allowed.fetch_add(1, Ordering::Relaxed),
          false => b.usage.denied.fetch_add(1, Ordering::Relaxed),
        };
        allowed
      },
      None => {
        config.client.create(NewBucket {
          id,
          default: action.default.clone(),
          fallback: action.fallback.clone(),
          fallback_ttl: action.fallback_ttl,
          allowed: action.allows_new,
        });
        action.allows_new
      },
    };
    if allowed {
      return HeadersStatus::Continue;
    }
    let deny = &action.deny;
    cb.send_local_reply(LocalReply {
      status: deny.status,
      headers: deny.headers.clone(),
      body: deny.body.clone(),
      details: DETAILS.to_string(),
      grpc_status: deny.grpc_status,
      remove_headers: Vec::new(),
    });
    self.denied = true;
    HeadersStatus::StopIteration
  }

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.denied {
      cb.set_response_flag(ResponseFlag::ResponseFromCacheFilter);
    }
  }
}

#[cfg(test)]
mod tests;
