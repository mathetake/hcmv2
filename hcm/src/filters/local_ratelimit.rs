//! Envoy's local rate limit filter (`envoy.filters.http.local_ratelimit`): limits requests by the
//! token bucket of the most specific configuration of the route, or of the filter, which every
//! worker shares.

use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  ResponseFlag,
};
use crate::filters::rate_limit::{Descriptor, Policies, Request};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::mutation::HeaderMutations;
use crate::router::RouteConfig;
use crate::runtime::Fraction;
use envoy_types::pb::envoy::config::route::v3::rate_limit::XRateLimitOption;
use envoy_types::pb::envoy::extensions::common::ratelimit::v3::{
  LocalRateLimitDescriptor,
  RateLimitsOverrideOption,
  VhRateLimitsOptions,
  XRateLimitHeadersRfcVersion,
};
use envoy_types::pb::envoy::extensions::filters::http::local_ratelimit::v3::LocalRateLimit;
use envoy_types::pb::envoy::r#type::v3::TokenBucket as TokenBucketProto;
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit";
/// Route configurations are of the filter's own type.
pub const ROUTE_TYPE_URL: &str = TYPE_URL;

/// `kMinFillRate`: a token a year.
const MIN_FILL_RATE: f64 = 1.0 / (365.0 * 24.0 * 60.0 * 60.0);

/// `AtomicTokenBucketImpl` as `RateLimitTokenBucket` uses it, in seconds on the monotonic clock:
/// the bucket holds what filled since it was last empty, up to its size.
#[derive(Debug)]
struct TokenBucket {
  max_tokens: f64,
  fill_rate: f64,
  /// A descriptor's bucket that denies no request.
  shadow_mode: bool,
  /// When the bucket was last empty, as `f64` bits. It starts full.
  empty_at: AtomicU64,
}

const ZERO_COST_PROBE: &str = "envoy.reloadable_features.local_ratelimit_zero_cost_probe";

impl TokenBucket {
  fn new(max_tokens: u32, tokens_per_fill: u32, fill_interval_ms: u64, shadow_mode: bool) -> Self {
    Self {
      max_tokens: f64::from(max_tokens),
      fill_rate: (f64::from(tokens_per_fill) / (fill_interval_ms as f64 / 1000.0))
        .max(MIN_FILL_RATE),
      shadow_mode,
      empty_at: AtomicU64::new(f64::NEG_INFINITY.to_bits()),
    }
  }

  fn tokens(&self, empty_at: u64, now: f64) -> f64 {
    ((now - f64::from_bits(empty_at)) * self.fill_rate).min(self.max_tokens)
  }

  /// `AtomicTokenBucketImpl::consume`: takes the tokens `consumed` asks for of the tokens there
  /// are, and returns them. A negative count gives tokens back; a count over what there is
  /// borrows.
  fn consume_with(&self, now: f64, consumed: impl Fn(f64) -> f64) -> f64 {
    let mut old = self.empty_at.load(Ordering::Relaxed);
    loop {
      let tokens = self.tokens(old, now);
      let c = consumed(tokens);
      if c == 0.0 {
        return 0.0;
      }
      let empty_at = now - (tokens - c) / self.fill_rate;
      match self.empty_at.compare_exchange_weak(
        old,
        empty_at.to_bits(),
        Ordering::Relaxed,
        Ordering::Relaxed,
      ) {
        Ok(_) => return c,
        Err(current) => old = current,
      }
    }
  }

  /// `RateLimitTokenBucket::consume` without sharing. A cost of 0 only checks that a token is
  /// there. With `overdraft`, the bucket lends up to its size.
  fn consume(&self, now: f64, cost: u64, overdraft: bool) -> bool {
    let check_only = cost == 0 && crate::runtime_feature!(ZERO_COST_PROBE);
    if check_only {
      return overdraft || self.remaining(now) >= 1.0;
    }
    let tokens = cost as f64;
    let max = self.max_tokens;
    self.consume_with(now, |total| {
      if overdraft {
        tokens.min(total + max).max(0.0)
      } else if total >= tokens {
        tokens
      } else {
        0.0
      }
    }) != 0.0
  }

  /// `RateLimitTokenBucket::refill`: gives back tokens, up to the bucket's size.
  fn refill(&self, now: f64, tokens: u64) {
    if tokens == 0 {
      return;
    }
    let max = self.max_tokens;
    self.consume_with(now, |total| {
      let headroom = max - total;
      if headroom <= 0.0 {
        0.0
      } else {
        -(tokens as f64).min(headroom)
      }
    });
  }

  fn remaining(&self, now: f64) -> f64 {
    self.tokens(self.empty_at.load(Ordering::Relaxed), now)
  }

  /// `RateLimitTokenBucket::remainingTokens`.
  fn remaining_tokens(&self, now: f64) -> u64 {
    self.remaining(now).max(0.0) as u64
  }

  /// `RateLimitTokenBucket::resetSeconds`: the whole seconds until a token is there.
  fn reset_seconds(&self, now: f64) -> u64 {
    let remaining = self.remaining(now);
    if remaining >= 1.0 {
      return 0;
    }
    ((((1.0 - remaining) / self.fill_rate) * 1000.0) as u64).div_ceil(1000)
  }
}

type Entries = Vec<(String, Vec<u8>)>;

fn entries_string<V: AsRef<[u8]>>(entries: &[(String, V)]) -> String {
  entries
    .iter()
    .map(|(k, v)| format!("{k}={}", String::from_utf8_lossy(v.as_ref())))
    .collect::<Vec<_>>()
    .join(", ")
}

/// The most recently used buckets of a `DynamicDescriptor`.
#[derive(Debug, Default)]
struct Lru {
  tick: u64,
  buckets: HashMap<Entries, (Arc<TokenBucket>, u64)>,
  /// The buckets' entries by when they were last used.
  order: BTreeMap<u64, Entries>,
}

/// `DynamicDescriptor`: a descriptor with wildcard values, which gives every descriptor it matches
/// a token bucket of its own, keeping the most recently used ones.
#[derive(Debug)]
struct DynamicDescriptor {
  /// An empty value matches any value.
  entries: Vec<(String, String)>,
  max_tokens: u32,
  tokens_per_fill: u32,
  fill_interval_ms: u64,
  shadow_mode: bool,
  lru_size: usize,
  lru: Mutex<Lru>,
}

impl DynamicDescriptor {
  /// `DynamicDescriptorMap::matchDescriptorEntries`.
  fn matches(&self, entries: &Entries) -> bool {
    entries.len() == self.entries.len()
      && entries
        .iter()
        .zip(&self.entries)
        .all(|((k, v), (ck, cv))| k == ck && (cv.is_empty() || v == cv.as_bytes()))
  }

  /// `addOrGetDescriptor`.
  fn bucket(&self, entries: &Entries) -> Arc<TokenBucket> {
    let mut guard = self.lru.lock().unwrap_or_else(PoisonError::into_inner);
    let Lru {
      tick,
      buckets,
      order,
    } = &mut *guard;
    *tick += 1;
    if let Some((bucket, used)) = buckets.get_mut(entries) {
      if let Some(e) = order.remove(used) {
        order.insert(*tick, e);
      }
      *used = *tick;
      return bucket.clone();
    }
    let bucket = Arc::new(TokenBucket::new(
      self.max_tokens,
      self.tokens_per_fill,
      self.fill_interval_ms,
      self.shadow_mode,
    ));
    buckets.insert(entries.clone(), (bucket.clone(), *tick));
    order.insert(*tick, entries.clone());
    if buckets.len() > self.lru_size {
      if let Some((_, oldest)) = order.pop_first() {
        buckets.remove(&oldest);
      }
    }
    bucket
  }
}

/// The default token bucket of a `LocalRateLimiterImpl`.
#[derive(Debug)]
enum DefaultBucket {
  /// No token bucket: requests are allowed.
  None,
  /// `max_tokens` of 0: requests are limited.
  DenyAll,
  Bucket(Arc<TokenBucket>),
}

/// What a limiter decided, and the bucket that decided it.
#[derive(Debug)]
struct Decision {
  allowed: bool,
  bucket: Option<Arc<TokenBucket>>,
  x_ratelimit_option: XRateLimitOption,
}

impl Decision {
  fn new(allowed: bool, bucket: Option<Arc<TokenBucket>>) -> Self {
    Self {
      allowed,
      bucket,
      x_ratelimit_option: XRateLimitOption::Unspecified,
    }
  }
}

/// `LocalRateLimiterImpl`.
#[derive(Debug)]
struct Limiter {
  default: DefaultBucket,
  descriptors: HashMap<Entries, Arc<TokenBucket>>,
  dynamic: Vec<DynamicDescriptor>,
  always_consume_default: bool,
}

/// The cost of a request to a descriptor's bucket: a formatted cost of 0 costs a token.
fn request_cost(d: &Descriptor) -> u64 {
  match d.hits_addend.unwrap_or(1) {
    0 if d.hits_addend_formatted && crate::runtime_feature!(ZERO_COST_PROBE) => 1,
    cost => cost,
  }
}

impl Limiter {
  /// `LocalRateLimiterImpl`'s constructor, for a validated configuration.
  fn new(c: &LocalRateLimit, fill_interval_ms: u64) -> Result<Self, String> {
    let max_tokens = c.token_bucket.as_ref().map_or(0, |b| b.max_tokens);
    let default = if fill_interval_ms == 0 {
      DefaultBucket::None
    } else if max_tokens == 0 {
      DefaultBucket::DenyAll
    } else {
      if fill_interval_ms < 50 {
        return Err("local rate limit token bucket fill timer must be >= 50ms".to_string());
      }
      let tokens_per_fill = c
        .token_bucket
        .as_ref()
        .and_then(|b| b.tokens_per_fill)
        .map_or(1, |t| t.value);
      DefaultBucket::Bucket(Arc::new(TokenBucket::new(
        max_tokens,
        tokens_per_fill,
        fill_interval_ms,
        false,
      )))
    };
    let lru_size = c.max_dynamic_descriptors.map_or(20, |m| m.value) as usize;
    let mut descriptors: HashMap<Entries, Arc<TokenBucket>> = HashMap::new();
    let mut dynamic: Vec<DynamicDescriptor> = Vec::new();
    for d in &c.descriptors {
      let b = d.token_bucket.unwrap_or_default();
      let tokens_per_fill = b.tokens_per_fill.map_or(1, |t| t.value);
      let fill_interval_ms = b.fill_interval.as_ref().map_or(0, crate::router::millis);
      if b.max_tokens != 0 && fill_interval_ms < 50 {
        return Err(
          "local rate limit descriptor token bucket fill timer must be >= 50ms".to_string(),
        );
      }
      let entries: Vec<(String, String)> = d
        .entries
        .iter()
        .map(|e| (e.key.clone(), e.value.clone()))
        .collect();
      let duplicate = || {
        format!(
          "duplicate descriptor in the local rate descriptor: {}",
          entries_string(&entries)
        )
      };
      if entries.iter().any(|(_, v)| v.is_empty()) {
        if dynamic.iter().any(|x| x.entries == entries) {
          return Err(duplicate());
        }
        dynamic.push(DynamicDescriptor {
          entries,
          max_tokens: b.max_tokens,
          tokens_per_fill,
          fill_interval_ms,
          shadow_mode: d.shadow_mode,
          lru_size,
          lru: Mutex::default(),
        });
        continue;
      }
      let key: Entries = entries
        .iter()
        .map(|(k, v)| (k.clone(), v.clone().into_bytes()))
        .collect();
      if descriptors.contains_key(&key) {
        return Err(duplicate());
      }
      descriptors.insert(
        key,
        Arc::new(TokenBucket::new(
          b.max_tokens,
          tokens_per_fill,
          fill_interval_ms,
          d.shadow_mode,
        )),
      );
    }
    Ok(Self {
      default,
      descriptors,
      dynamic,
      always_consume_default: c
        .always_consume_default_token_bucket
        .as_ref()
        .is_none_or(|v| v.value),
    })
  }

  fn bucket(&self, d: &Descriptor) -> Option<Arc<TokenBucket>> {
    if let Some(b) = self.descriptors.get(&d.entries) {
      return Some(b.clone());
    }
    self
      .dynamic
      .iter()
      .find(|x| x.matches(&d.entries))
      .map(|x| x.bucket(&d.entries))
  }

  /// `requestAllowed`: the matched descriptors' buckets, the slowest to fill first, then the
  /// default bucket if no descriptor matched or it is always consumed.
  fn request_allowed(&self, descriptors: &[Descriptor], now: f64) -> Decision {
    let mut matched: Vec<_> = descriptors
      .iter()
      .filter_map(|d| Some((self.bucket(d)?, d)))
      .collect();
    matched.sort_by(|a, b| a.0.fill_rate.total_cmp(&b.0.fill_rate));
    let no_short_circuit = crate::runtime_feature!(
      "envoy.reloadable_features.local_ratelimit_shadow_mode_no_short_circuit",
    );
    let mut failed_shadow = None;
    for (bucket, d) in &matched {
      if let (true, Some(n)) = (d.is_negative_hits, d.hits_addend) {
        bucket.refill(now, n);
      } else if !bucket.consume(now, request_cost(d), false) {
        let decision = Decision {
          allowed: false,
          bucket: Some(bucket.clone()),
          x_ratelimit_option: d.x_ratelimit_option,
        };
        if no_short_circuit && bucket.shadow_mode {
          failed_shadow.get_or_insert(decision);
          continue;
        }
        return decision;
      }
    }
    if matched.is_empty() || self.always_consume_default {
      match &self.default {
        DefaultBucket::None => {},
        DefaultBucket::DenyAll => return Decision::new(false, None),
        DefaultBucket::Bucket(b) => {
          if !b.consume(now, 1, false) {
            return Decision::new(false, Some(b.clone()));
          }
        },
      }
    }
    if let Some(decision) = failed_shadow {
      return decision;
    }
    match matched.first() {
      Some((bucket, d)) => Decision {
        allowed: true,
        bucket: Some(bucket.clone()),
        x_ratelimit_option: d.x_ratelimit_option,
      },
      None => match &self.default {
        DefaultBucket::Bucket(b) => Decision::new(true, Some(b.clone())),
        _ => Decision::new(true, None),
      },
    }
  }

  /// `consumeDescriptors`: charges the descriptors once the stream is done, lending tokens.
  fn consume_descriptors(&self, descriptors: &[Descriptor], now: f64) {
    for d in descriptors {
      let Some(bucket) = self.bucket(d) else {
        continue;
      };
      if let (true, Some(n)) = (d.is_negative_hits, d.hits_addend) {
        bucket.refill(now, n);
      } else {
        bucket.consume(now, d.hits_addend.unwrap_or(1), true);
      }
    }
  }
}

#[derive(Debug)]
struct Stats {
  enabled: Counter,
  enforced: Counter,
  rate_limited: Counter,
  ok: Counter,
  shadow_mode: Counter,
}

impl Stats {
  /// `<stat_prefix>.http_local_rate_limit.<stat>`, named by the filter's own prefix.
  fn new(prefix: &str) -> Self {
    let counter = |name: &str| Counter::define(&format!("{prefix}.http_local_rate_limit.{name}"));
    Self {
      enabled: counter("enabled"),
      enforced: counter("enforced"),
      rate_limited: counter("rate_limited"),
      ok: counter("ok"),
      shadow_mode: counter("shadow_mode"),
    }
  }
}

/// `FilterConfig`.
#[derive(Debug)]
struct Config {
  stats: Stats,
  status: u32,
  limiter: Limiter,
  rate_limits: Policies,
  has_descriptors: bool,
  /// `stage` of the route's and virtual host's rate limits it takes, without `rate_limits`.
  stage: u32,
  vh_rate_limits: VhRateLimitsOptions,
  filter_enabled: Option<Fraction>,
  filter_enforced: Option<Fraction>,
  request_headers_when_not_enforced: HeaderMutations,
  response_headers: HeaderMutations,
  x_ratelimit_headers: bool,
  retry_after: bool,
  grpc_status: Option<u32>,
  override_option: RateLimitsOverrideOption,
}

fn invalid(field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed (LocalRateLimitValidationError.{field}: {reason})")
}

fn embedded(field: &str, cause: &str) -> String {
  invalid(
    field,
    &format!("embedded message failed validation | caused by {cause}"),
  )
}

/// Validates a `TokenBucket` as its constraints say, and returns its fill interval.
fn validate_token_bucket(b: &TokenBucketProto) -> Result<u64, String> {
  let invalid = |field: &str, reason: &str| format!("TokenBucketValidationError.{field}: {reason}");
  if b.tokens_per_fill.is_some_and(|t| t.value == 0) {
    return Err(invalid("TokensPerFill", "value must be greater than 0"));
  }
  let Some(d) = &b.fill_interval else {
    return Err(invalid("FillInterval", "value is required"));
  };
  if d.seconds < 0 || (d.seconds == 0 && d.nanos <= 0) {
    return Err(invalid("FillInterval", "value must be greater than 0s"));
  }
  Ok(crate::router::millis(d))
}

/// Validates a `LocalRateLimitDescriptor` as its constraints say.
fn validate_descriptor(d: &LocalRateLimitDescriptor) -> Result<(), String> {
  const M: &str = "LocalRateLimitDescriptorValidationError";
  if d.entries.is_empty() {
    return Err(format!(
      "{M}.Entries: value must contain at least 1 item(s)"
    ));
  }
  if let Some(i) = d.entries.iter().position(|e| e.key.is_empty()) {
    return Err(format!(
      "{M}.Entries[{i}]: embedded message failed validation | caused by \
       RateLimitDescriptor_EntryValidationError.Key: value length must be at least 1 characters"
    ));
  }
  let Some(b) = &d.token_bucket else {
    return Err(format!("{M}.TokenBucket: value is required"));
  };
  validate_token_bucket(b)
    .map_err(|e| format!("{M}.TokenBucket: embedded message failed validation | caused by {e}"))?;
  Ok(())
}

impl Config {
  #[allow(deprecated)]
  fn new(c: &LocalRateLimit, per_route: bool) -> Result<Self, String> {
    if c.stat_prefix.is_empty() {
      return Err(invalid(
        "StatPrefix",
        "value length must be at least 1 characters",
      ));
    }
    if c.request_headers_to_add_when_not_enforced.len() > 10 {
      return Err(invalid(
        "RequestHeadersToAddWhenNotEnforced",
        "value must contain no more than 10 item(s)",
      ));
    }
    if c.response_headers_to_add.len() > 10 {
      return Err(invalid(
        "ResponseHeadersToAdd",
        "value must contain no more than 10 item(s)",
      ));
    }
    let defined = |field: &str, ok: bool| {
      if ok {
        Ok(())
      } else {
        Err(invalid(
          field,
          "value must be one of the defined enum values",
        ))
      }
    };
    defined(
      "EnableXRatelimitHeaders",
      XRateLimitHeadersRfcVersion::try_from(c.enable_x_ratelimit_headers).is_ok(),
    )?;
    let vh_rate_limits = VhRateLimitsOptions::try_from(c.vh_rate_limits);
    defined("VhRateLimits", vh_rate_limits.is_ok())?;
    let override_option = RateLimitsOverrideOption::try_from(c.rate_limits_override_option);
    defined("RateLimitsOverrideOption", override_option.is_ok())?;
    if c.max_dynamic_descriptors.is_some_and(|m| m.value < 1) {
      return Err(invalid(
        "MaxDynamicDescriptors",
        "value must be greater than or equal to 1",
      ));
    }
    let fill_interval_ms = match &c.token_bucket {
      Some(b) => validate_token_bucket(b).map_err(|e| embedded("TokenBucket", &e))?,
      None => 0,
    };
    for (i, d) in c.descriptors.iter().enumerate() {
      validate_descriptor(d).map_err(|e| embedded(&format!("Descriptors[{i}]"), &e))?;
    }
    if c.stage > 10 {
      return Err(invalid("Stage", "value must be less than or equal to 10"));
    }

    for (unsupported, field) in [
      (
        c.local_cluster_rate_limit.is_some(),
        "local_cluster_rate_limit",
      ),
      (
        c.local_rate_limit_per_downstream_connection,
        "local_rate_limit_per_downstream_connection",
      ),
    ] {
      if unsupported {
        return Err(format!("local rate limit: {field} is not supported"));
      }
    }

    let request_headers_when_not_enforced =
      HeaderMutations::new(&c.request_headers_to_add_when_not_enforced, &[])?;
    let response_headers = HeaderMutations::new(&c.response_headers_to_add, &[])?;
    if per_route && c.token_bucket.is_none() {
      return Err("local rate limit token bucket must be set for per filter configs".to_string());
    }
    let rate_limits = Policies::new(&c.rate_limits).map_err(|(i, e)| {
      if e.contains("ValidationError.") {
        embedded(&format!("RateLimits[{i}]"), &e)
      } else {
        e
      }
    })?;
    let limiter = Limiter::new(c, fill_interval_ms)?;
    let status = match c.status.as_ref().map_or(0, |s| s.code) {
      code if code >= 400 => code as u32,
      _ => 429,
    };
    Ok(Self {
      stats: Stats::new(&c.stat_prefix),
      status,
      limiter,
      rate_limits,
      has_descriptors: !c.descriptors.is_empty(),
      stage: c.stage,
      vh_rate_limits: vh_rate_limits.unwrap_or_default(),
      filter_enabled: c.filter_enabled.as_ref().map(Fraction::new),
      filter_enforced: c.filter_enforced.as_ref().map(Fraction::new),
      request_headers_when_not_enforced,
      response_headers,
      x_ratelimit_headers: c.enable_x_ratelimit_headers
        == XRateLimitHeadersRfcVersion::DraftVersion03 as i32,
      retry_after: c.enable_retry_after_header && status == 429,
      // `ResourceExhausted`.
      grpc_status: c.rate_limited_as_resource_exhausted.then_some(8),
      override_option: override_option.unwrap_or_default(),
    })
  }

  fn enabled(&self) -> bool {
    self.filter_enabled.as_ref().is_some_and(Fraction::enabled)
  }

  fn enforced(&self) -> bool {
    self.filter_enforced.as_ref().is_some_and(Fraction::enabled)
  }
}

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = LocalRateLimit::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config::new(&c, false)?))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = LocalRateLimit::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Config::new(&c, true)?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      routes: Vec::new(),
      option: RateLimitsOverrideOption::Unspecified,
      enabled: false,
      bucket: None,
      x_ratelimit_option: XRateLimitOption::Unspecified,
      limited: false,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The route's configurations, most specific first.
  routes: Vec<RouteConfig>,
  /// The most specific override option that is set.
  option: RateLimitsOverrideOption,
  /// Whether the filter was enabled for the request, which stream completion respects.
  enabled: bool,
  /// The bucket that decided the request, for the `x-ratelimit-*` headers.
  bucket: Option<Arc<TokenBucket>>,
  x_ratelimit_option: XRateLimitOption,
  /// Whether the filter sent its local reply, whose response flag Envoy sets once the reply is
  /// sent: `local_reply_config` does not see it, access logs do.
  limited: bool,
}

fn now(cb: &dyn FilterCallbacks) -> f64 {
  cb.stream_info().map_or(0, |i| i.now_ns) as f64 / 1e9
}

/// The rate limits that make a stream's descriptors.
enum RateLimits<'a> {
  /// The configuration's own, on the request or once the stream is done.
  Own(&'a Policies, bool),
  /// `populateDescriptors`: those of the route and its virtual host, of a stage, as the option
  /// for the virtual host's says.
  Route(u32, VhRateLimitsOptions),
}

/// The descriptors of the rate limits for the stream.
fn descriptors(cb: &mut dyn FilterCallbacks, rate_limits: RateLimits) -> Vec<Descriptor> {
  if matches!(rate_limits, RateLimits::Own(p, _) if p.is_empty()) {
    return Vec::new();
  }
  let cluster = cb.cluster_name().map(str::to_string);
  let Some(headers) = cb.headers(HeaderKind::RequestHeaders) else {
    return Vec::new();
  };
  let on_stream_done = matches!(rate_limits, RateLimits::Own(_, true));
  let request = Request {
    headers,
    response_headers: if on_stream_done {
      cb.headers(HeaderKind::ResponseHeaders)
    } else {
      None
    },
    info: cb.stream_info().unwrap_or_default(),
    cluster: cluster.as_deref(),
    route_metadata: cb.route_metadata(),
  };
  let (stage, option) = match rate_limits {
    RateLimits::Own(p, on_stream_done) => return p.populate(&request, on_stream_done),
    RateLimits::Route(stage, option) => (stage, option),
  };
  let mut out = Vec::new();
  let Some(route) = cb.route_rate_limits() else {
    return out;
  };
  route.route.populate_local(&request, stage, &mut out);
  let include = match option {
    _ if route.include_virtual_host => true,
    VhRateLimitsOptions::Override => route.route.is_empty(),
    VhRateLimitsOptions::Include => true,
    _ => false,
  };
  if include {
    route.virtual_host.populate_local(&request, stage, &mut out);
  }
  out
}

impl Filter {
  /// The stream's configurations, most specific first; the first is the one used.
  fn configs(&self) -> impl Iterator<Item = &Config> {
    self
      .routes
      .iter()
      .filter_map(|r| r.downcast_ref::<Config>())
      .chain(std::iter::once(&*self.config))
  }

  fn used(&self) -> &Config {
    self.configs().next().unwrap_or(&self.config)
  }

  /// `appliedConfigs`: every configuration with `ALL_LEVELS`, else the one used.
  fn applied(&self) -> impl Iterator<Item = &Config> {
    let applied = match self.option {
      RateLimitsOverrideOption::AllLevels => usize::MAX,
      _ => 1,
    };
    self.configs().take(applied)
  }

  fn request_allowed(&self, cb: &mut dyn FilterCallbacks, now: f64) -> Decision {
    if self.option != RateLimitsOverrideOption::Unspecified {
      return self.request_allowed_by_configs(cb, now);
    }
    let config = self.used();
    let descriptors = match config.has_descriptors {
      false => Vec::new(),
      true if config.rate_limits.is_empty() => {
        descriptors(cb, RateLimits::Route(config.stage, config.vh_rate_limits))
      },
      true => descriptors(cb, RateLimits::Own(&config.rate_limits, false)),
    };
    config.limiter.request_allowed(&descriptors, now)
  }

  /// `requestAllowedByConfigs`: the applied configurations, the most specific first, match their
  /// own rate limits' descriptors until one denies. The first shadow mode denial, else the most
  /// specific decision, is the result.
  fn request_allowed_by_configs(&self, cb: &mut dyn FilterCallbacks, now: f64) -> Decision {
    let mut result: Option<Decision> = None;
    for config in self.applied() {
      let descriptors = descriptors(cb, RateLimits::Own(&config.rate_limits, false));
      let level = config.limiter.request_allowed(&descriptors, now);
      let shadow = level.bucket.as_ref().is_some_and(|b| b.shadow_mode);
      if !level.allowed && !shadow {
        return level;
      }
      if result.as_ref().is_none_or(|r| r.allowed && !level.allowed) {
        result = Some(level);
      }
    }
    result.unwrap_or(Decision::new(true, None))
  }

  /// `onDestroy`: the rate limits that apply once the stream is done charge their descriptors.
  fn consume_on_stream_done(&self, cb: &mut dyn FilterCallbacks) {
    let now = now(cb);
    if self.option != RateLimitsOverrideOption::Unspecified {
      for config in self.applied() {
        if config.rate_limits.on_stream_done() {
          let descriptors = descriptors(cb, RateLimits::Own(&config.rate_limits, true));
          config.limiter.consume_descriptors(&descriptors, now);
        }
      }
      return;
    }
    let config = self.used();
    if config.has_descriptors && config.rate_limits.on_stream_done() {
      let descriptors = descriptors(cb, RateLimits::Own(&config.rate_limits, true));
      config.limiter.consume_descriptors(&descriptors, now);
    }
  }

  fn x_ratelimit_headers(&self) -> bool {
    match self.x_ratelimit_option {
      XRateLimitOption::Unspecified => self.used().x_ratelimit_headers,
      option => option == XRateLimitOption::DraftVersion03,
    }
  }

  fn reply(&self, cb: &dyn FilterCallbacks, config: &Config, now: f64) -> LocalReply {
    let mut headers = HeaderMap::new();
    headers.add(b":status", config.status.to_string().as_bytes());
    let request = cb
      .headers(HeaderKind::RequestHeaders)
      .cloned()
      .unwrap_or_default();
    let info = cb.stream_info().unwrap_or_default();
    config
      .response_headers
      .apply_to_local_reply(&mut headers, &request, &info);
    if config.retry_after && !headers.contains(b"retry-after") {
      if let Some(b) = &self.bucket {
        let seconds = b.reset_seconds(now).max(1);
        headers.set(b"retry-after", seconds.to_string().as_bytes());
      }
    }
    LocalReply {
      remove_headers: Vec::new(),
      status: config.status,
      headers: headers
        .iter()
        .filter(|(k, _)| *k != b":status")
        .map(|(k, v)| (k.to_vec(), v.to_vec()))
        .collect(),
      body: b"local_rate_limited".to_vec(),
      details: "local_rate_limited".to_string(),
      grpc_status: config.grpc_status,
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    self.routes = cb.route_configs();
    self.routes.retain(|r| r.is::<Config>());
    self.routes.reverse();
    let option = self
      .configs()
      .map(|c| c.override_option)
      .find(|o| *o != RateLimitsOverrideOption::Unspecified)
      .unwrap_or_default();
    self.option = option;
    self.enabled = self.used().enabled();
    if !self.enabled {
      return HeadersStatus::Continue;
    }
    self.used().stats.enabled.inc();
    let now = now(cb);
    let decision = self.request_allowed(cb, now);
    self.bucket = decision.bucket;
    self.x_ratelimit_option = decision.x_ratelimit_option;
    let config = self.used();
    if decision.allowed {
      config.stats.ok.inc();
      return HeadersStatus::Continue;
    }
    config.stats.rate_limited.inc();
    if self.bucket.as_ref().is_some_and(|b| b.shadow_mode) {
      config.stats.shadow_mode.inc();
      return HeadersStatus::Continue;
    }
    if !config.enforced() {
      let info = cb.stream_info().unwrap_or_default();
      if let Some(mut headers) = cb.headers(HeaderKind::RequestHeaders).cloned() {
        config
          .request_headers_when_not_enforced
          .apply_to_request(&mut headers, &info);
        if let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) {
          *h = headers;
        }
      }
      return HeadersStatus::Continue;
    }
    config.stats.enforced.inc();
    let reply = self.reply(cb, config, now);
    cb.send_local_reply(reply);
    self.limited = true;
    HeadersStatus::StopIteration
  }

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.limited {
      cb.set_response_flag(ResponseFlag::RateLimited);
    }
    if self.enabled {
      self.consume_on_stream_done(cb);
    }
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    let Some(bucket) = self.bucket.clone() else {
      return HeadersStatus::Continue;
    };
    if !self.x_ratelimit_headers() {
      return HeadersStatus::Continue;
    }
    let now = now(cb);
    if let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) {
      h.add(
        b"x-ratelimit-limit",
        (bucket.max_tokens as u64).to_string().as_bytes(),
      );
      h.add(
        b"x-ratelimit-remaining",
        bucket.remaining_tokens(now).to_string().as_bytes(),
      );
      h.add(
        b"x-ratelimit-reset",
        bucket.reset_seconds(now).to_string().as_bytes(),
      );
    }
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filters::rate_limit::RoutePolicies;
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::{
    HeaderValue,
    HeaderValueOption,
    RuntimeFractionalPercent,
  };
  use envoy_types::pb::envoy::config::route::v3::rate_limit::action::{
    ActionSpecifier,
    RequestHeaders as RequestHeadersAction,
  };
  use envoy_types::pb::envoy::config::route::v3::rate_limit::{
    Action as RateLimitAction,
    HitsAddend,
  };
  use envoy_types::pb::envoy::config::route::v3::RateLimit;
  use envoy_types::pb::envoy::extensions::common::ratelimit::v3::rate_limit_descriptor::Entry;
  use envoy_types::pb::envoy::r#type::v3::{FractionalPercent, HttpStatus, TokenBucket as Bucket};
  use envoy_types::pb::google::protobuf::{BoolValue, Duration, UInt32Value, UInt64Value};

  const SECOND: u64 = 1_000_000_000;

  fn percent(numerator: u32) -> Option<RuntimeFractionalPercent> {
    Some(with(|r: &mut RuntimeFractionalPercent| {
      r.runtime_key = "local_rate_limit.test".to_string();
      r.default_value = Some(with(|f: &mut FractionalPercent| f.numerator = numerator));
    }))
  }

  fn bucket(max_tokens: u32, tokens_per_fill: u32, fill_ms: i64) -> Option<Bucket> {
    Some(with(|b: &mut Bucket| {
      b.max_tokens = max_tokens;
      b.tokens_per_fill = Some(with(|v: &mut UInt32Value| v.value = tokens_per_fill));
      b.fill_interval = Some(with(|d: &mut Duration| {
        d.seconds = fill_ms / 1000;
        d.nanos = (fill_ms % 1000) as i32 * 1_000_000;
      }));
    }))
  }

  fn header(key: &str, value: &str) -> HeaderValueOption {
    with(|o: &mut HeaderValueOption| {
      o.header = Some(with(|h: &mut HeaderValue| {
        h.key = key.to_string();
        h.value = value.to_string();
      }));
    })
  }

  fn config(f: impl FnOnce(&mut LocalRateLimit)) -> LocalRateLimit {
    with(|c: &mut LocalRateLimit| {
      c.stat_prefix = "test".to_string();
      c.token_bucket = bucket(2, 1, 1000);
      c.filter_enabled = percent(100);
      c.filter_enforced = percent(100);
      f(c)
    })
  }

  fn factory(f: impl FnOnce(&mut LocalRateLimit)) -> Box<dyn HttpFilterFactory> {
    new_factory(&config(f).encode_to_vec()).unwrap()
  }

  fn route(f: impl FnOnce(&mut LocalRateLimit)) -> RouteConfig {
    new_route_config(&config(f).encode_to_vec()).unwrap()
  }

  fn stream(now_ns: u64) -> FakeCallbacks {
    FakeCallbacks {
      now_ns,
      ..FakeCallbacks::with_request(&[(":path", "/"), ("x-req", "r")])
    }
  }

  /// Runs a request at `now_ns` and its response, if it is not limited.
  fn request(
    factory: &dyn HttpFilterFactory,
    mut cb: FakeCallbacks,
  ) -> (HeadersStatus, FakeCallbacks) {
    let mut f = factory.create();
    let status = f.on_request_headers(&mut cb, true);
    let mut response = HeaderMap::new();
    response.add(b":status", b"200");
    cb.response_headers = Some(response);
    f.on_response_headers(&mut cb, true);
    f.on_stream_complete(&mut cb);
    (status, cb)
  }

  /// A rate limit whose descriptor has an entry for each of `keys`, from the request header
  /// `x-<key>`.
  fn limit(keys: &[&str], f: impl FnOnce(&mut RateLimit)) -> RateLimit {
    with(|r: &mut RateLimit| {
      r.actions = keys
        .iter()
        .map(|k| {
          with(|a: &mut RateLimitAction| {
            a.action_specifier = Some(ActionSpecifier::RequestHeaders(with(
              |h: &mut RequestHeadersAction| {
                h.header_name = format!("x-{k}");
                h.descriptor_key = k.to_string();
              },
            )));
          })
        })
        .collect();
      f(r)
    })
  }

  /// A descriptor whose bucket refills a token every second.
  fn descriptor(
    entries: &[(&str, &str)],
    max_tokens: u32,
    shadow_mode: bool,
  ) -> LocalRateLimitDescriptor {
    with(|d: &mut LocalRateLimitDescriptor| {
      d.entries = entries
        .iter()
        .map(|(k, v)| {
          with(|e: &mut Entry| {
            e.key = k.to_string();
            e.value = v.to_string();
          })
        })
        .collect();
      d.token_bucket = bucket(max_tokens, 1, 1000);
      d.shadow_mode = shadow_mode;
    })
  }

  fn stream_with(headers: &[(&str, &str)]) -> FakeCallbacks {
    let mut pairs = vec![(":path", "/")];
    pairs.extend_from_slice(headers);
    FakeCallbacks::with_request(&pairs)
  }

  /// Runs a request and a response with `response` headers.
  fn exchange(
    factory: &dyn HttpFilterFactory,
    mut cb: FakeCallbacks,
    response: &[(&str, &str)],
  ) -> (HeadersStatus, FakeCallbacks) {
    let mut f = factory.create();
    let status = f.on_request_headers(&mut cb, true);
    let mut h = HeaderMap::new();
    h.add(b":status", b"200");
    for (k, v) in response {
      h.add(k.as_bytes(), v.as_bytes());
    }
    cb.response_headers = Some(h);
    f.on_response_headers(&mut cb, true);
    f.on_stream_complete(&mut cb);
    (status, cb)
  }

  fn limit_header(cb: &FakeCallbacks) -> Option<String> {
    cb.response_headers
      .as_ref()?
      .get(b"x-ratelimit-limit")
      .map(|v| String::from_utf8_lossy(v).into_owned())
  }

  fn pairs(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect()
  }

  #[test]
  fn the_bucket_refills_at_its_rate_up_to_its_size() {
    let b = TokenBucket::new(2, 1, 500, false);
    assert_eq!(b.remaining_tokens(0.0), 2);
    assert!(b.consume(0.0, 1, false));
    assert!(b.consume(0.0, 1, false));
    assert!(!b.consume(0.0, 1, false));
    assert_eq!(b.remaining_tokens(0.0), 0);
    assert_eq!(b.reset_seconds(0.0), 1);
    assert_eq!(b.reset_seconds(0.25), 1);
    assert!(!b.consume(0.25, 1, false));
    assert!(b.consume(0.5, 1, false));
    assert!(!b.consume(0.5, 1, false));
    assert_eq!(b.remaining_tokens(10.0), 2);
    assert_eq!(b.reset_seconds(10.0), 0);

    let slow = TokenBucket::new(1, 1, 3000, false);
    assert!(slow.consume(0.0, 1, false));
    assert_eq!(slow.reset_seconds(0.0), 3);
    assert_eq!(slow.reset_seconds(1.5), 2);
    assert_eq!(slow.fill_rate, 1.0 / 3.0);
  }

  #[test]
  fn the_bucket_takes_costs_lends_and_takes_tokens_back() {
    let b = TokenBucket::new(3, 1, 1000, false);
    assert!(!b.consume(0.0, 4, false));
    assert!(b.consume(0.0, 2, false));
    // A cost of 0 checks that a token is there.
    assert!(b.consume(0.0, 0, false));
    assert_eq!(b.remaining(0.0), 1.0);
    // An overdraft lends up to the bucket's size.
    assert!(b.consume(0.0, 10, true));
    assert_eq!(b.remaining(0.0), -3.0);
    assert_eq!(b.remaining_tokens(0.0), 0);
    assert_eq!(b.reset_seconds(0.0), 4);
    assert!(!b.consume(0.0, 0, false));
    assert!(b.consume(0.0, 0, true));
    assert!(!b.consume(0.0, 1, true));
    b.refill(0.0, 2);
    assert_eq!(b.remaining(0.0), -1.0);
    b.refill(0.0, 0);
    assert_eq!(b.remaining(0.0), -1.0);
    b.refill(0.0, 100);
    assert_eq!(b.remaining(0.0), 3.0);
    b.refill(0.0, 1);
    assert_eq!(b.remaining(0.0), 3.0);

    use crate::runtime::tests::{with_values, Value};
    with_values(&[(ZERO_COST_PROBE, Value::Bool(false))], || {
      assert!(!b.consume(0.0, 0, false));
      assert!(!b.consume(0.0, 0, true));
    });
    assert_eq!(b.remaining(0.0), 3.0);
  }

  #[test]
  fn matched_descriptors_decide_with_their_own_buckets() {
    let f = factory(|c| {
      c.token_bucket = bucket(3, 1, 1000);
      c.descriptors = vec![
        descriptor(&[("user", "a")], 1, false),
        descriptor(&[("user", "b"), ("tier", "gold")], 2, false),
      ];
      c.rate_limits = vec![limit(&["user"], |_| {}), limit(&["user", "tier"], |_| {})];
      c.always_consume_default_token_bucket = Some(with(|b: &mut BoolValue| b.value = false));
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (status, cb) = request(&*f, stream_with(&[("x-user", "a")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));
    let (status, cb) = request(&*f, stream_with(&[("x-user", "a")]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));
    let (status, cb) = request(&*f, stream_with(&[("x-user", "b"), ("x-tier", "gold")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb).as_deref(), Some("2"));
    // The default bucket decides what no descriptor matches, and nothing else.
    for _ in 0 .. 3 {
      let (status, cb) = request(&*f, stream_with(&[("x-user", "c")]));
      assert_eq!(status, HeadersStatus::Continue);
      assert_eq!(limit_header(&cb).as_deref(), Some("3"));
    }
    assert_eq!(
      request(&*f, stream_with(&[])).0,
      HeadersStatus::StopIteration
    );
  }

  #[test]
  fn the_default_bucket_is_consumed_too_unless_configured_otherwise() {
    let f = factory(|c| {
      c.token_bucket = bucket(1, 1, 1000);
      c.descriptors = vec![descriptor(&[("user", "a")], 5, false)];
      c.rate_limits = vec![limit(&["user"], |_| {})];
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (status, cb) = request(&*f, stream_with(&[("x-user", "a")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb).as_deref(), Some("5"));
    let (status, cb) = request(&*f, stream_with(&[("x-user", "a")]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));

    let deny = factory(|c| {
      c.token_bucket = bucket(0, 1, 1000);
      c.descriptors = vec![descriptor(&[("user", "a")], 5, false)];
      c.rate_limits = vec![limit(&["user"], |_| {})];
    });
    assert_eq!(
      request(&*deny, stream_with(&[("x-user", "a")])).0,
      HeadersStatus::StopIteration
    );
    let none = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("user", "a")], 1, false)];
      c.rate_limits = vec![limit(&["user"], |_| {})];
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (status, cb) = request(&*none, stream_with(&[("x-user", "a")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));
    let (status, cb) = request(&*none, stream_with(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb), None);
  }

  #[test]
  fn the_slowest_bucket_to_fill_is_consumed_first_and_a_denial_stops() {
    let slow = with(|d: &mut LocalRateLimitDescriptor| {
      *d = descriptor(&[("user", "a")], 1, false);
      d.token_bucket = bucket(1, 1, 10_000);
    });
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("tier", "gold")], 2, false), slow];
      c.rate_limits = vec![limit(&["tier"], |_| {}), limit(&["user"], |_| {})];
    });
    let both = [("x-user", "a"), ("x-tier", "gold")];
    assert_eq!(request(&*f, stream_with(&both)).0, HeadersStatus::Continue);
    assert_eq!(
      request(&*f, stream_with(&both)).0,
      HeadersStatus::StopIteration
    );
    let gold = [("x-tier", "gold")];
    assert_eq!(request(&*f, stream_with(&gold)).0, HeadersStatus::Continue);
    assert_eq!(
      request(&*f, stream_with(&gold)).0,
      HeadersStatus::StopIteration
    );
  }

  #[test]
  fn wildcard_descriptors_keep_a_bucket_for_each_recent_value() {
    let run = |max_dynamic: u32, users: &[&str]| {
      let f = factory(|c| {
        c.token_bucket = None;
        c.descriptors = vec![
          descriptor(&[("user", ""), ("tier", "gold")], 1, false),
          descriptor(&[("user", "vip"), ("tier", "gold")], 2, false),
        ];
        c.rate_limits = vec![limit(&["user", "tier"], |_| {})];
        c.max_dynamic_descriptors = Some(with(|v: &mut UInt32Value| v.value = max_dynamic));
      });
      users
        .iter()
        .map(|u| {
          request(&*f, stream_with(&[("x-user", u), ("x-tier", "gold")])).0
            == HeadersStatus::Continue
        })
        .collect::<Vec<_>>()
    };
    assert_eq!(
      run(2, &["a", "b", "a", "b", "vip", "vip", "vip"]),
      [true, true, false, false, true, true, false]
    );
    // The least recently used bucket goes.
    assert_eq!(
      run(1, &["a", "a", "b", "a", "b"]),
      [true, false, true, true, true]
    );
    assert_eq!(
      run(2, &["a", "b", "a", "c", "a", "b"]),
      [true, true, false, true, false, true]
    );
    // Other values of fixed entries do not match.
    let f = factory(|c| {
      c.token_bucket = bucket(0, 1, 1000);
      c.descriptors = vec![descriptor(&[("user", ""), ("tier", "gold")], 1, false)];
      c.rate_limits = vec![limit(&["user", "tier"], |_| {})];
      c.always_consume_default_token_bucket = Some(with(|b: &mut BoolValue| b.value = false));
    });
    assert_eq!(
      request(&*f, stream_with(&[("x-user", "a"), ("x-tier", "gold")])).0,
      HeadersStatus::Continue
    );
    assert_eq!(
      request(&*f, stream_with(&[("x-user", "a"), ("x-tier", "silver")])).0,
      HeadersStatus::StopIteration
    );
    assert_eq!(
      request(&*f, stream_with(&[("x-user", "a")])).0,
      HeadersStatus::StopIteration
    );
  }

  #[test]
  fn shadow_mode_descriptors_count_but_do_not_deny() {
    use crate::config_env::scoped;
    use crate::config_env::tests::FakeConfigEnv;
    use crate::downstream::tests::FakeConnection;
    let f = scoped(&mut FakeConfigEnv::default(), || {
      factory(|c| {
        c.token_bucket = None;
        c.descriptors = vec![
          descriptor(&[("user", "a")], 0, true),
          descriptor(&[("tier", "gold")], 1, false),
        ];
        c.rate_limits = vec![limit(&["user"], |_| {}), limit(&["tier"], |_| {})];
        c.filter_enforced = percent(0);
        c.request_headers_to_add_when_not_enforced = vec![header("x-would-limit", "1")];
        c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
      })
    });
    let mut conn = FakeConnection::default();
    let (status, cb) = crate::downstream::scoped(&mut conn, || {
      request(&*f, stream_with(&[("x-user", "a"), ("x-tier", "gold")]))
    });
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.replies.is_empty() && cb.flags.is_empty());
    assert!(!cb
      .request_headers
      .as_ref()
      .unwrap()
      .contains(b"x-would-limit"));
    assert_eq!(limit_header(&cb).as_deref(), Some("0"));
    // enabled, rate_limited and shadow_mode.
    let mut counted: Vec<usize> = conn.metrics.iter().map(|(id, _)| *id).collect();
    counted.dedup();
    assert_eq!(counted.len(), 3);
    // The enforced descriptor was consumed after the shadow mode one failed.
    let (_, cb) = request(&*f, stream_with(&[("x-user", "a"), ("x-tier", "gold")]));
    assert!(cb
      .request_headers
      .as_ref()
      .unwrap()
      .contains(b"x-would-limit"));
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));

    use crate::runtime::tests::{with_values, Value};
    let short_circuit = [(
      "envoy.reloadable_features.local_ratelimit_shadow_mode_no_short_circuit",
      Value::Bool(false),
    )];
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![
        descriptor(&[("user", "a")], 0, true),
        descriptor(&[("tier", "gold")], 1, false),
      ];
      c.rate_limits = vec![limit(&["user"], |_| {}), limit(&["tier"], |_| {})];
    });
    with_values(&short_circuit, || {
      for _ in 0 .. 2 {
        let (status, cb) = request(&*f, stream_with(&[("x-user", "a"), ("x-tier", "gold")]));
        assert_eq!(status, HeadersStatus::Continue);
        assert!(cb.replies.is_empty());
      }
    });
  }

  #[test]
  fn hits_addends_set_the_cost_and_negative_hits_give_tokens_back() {
    let hits = |f: &dyn Fn(&mut HitsAddend)| Some(with(|h: &mut HitsAddend| f(h)));
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("user", "a")], 3, false)];
      c.rate_limits = vec![
        limit(&["user"], |r| {
          r.hits_addend = hits(&|h| h.number = Some(with(|v: &mut UInt64Value| v.value = 2)))
        }),
        limit(&["refund"], |r| {
          r.actions[0] = limit(&["refund"], |_| {}).actions[0].clone();
          if let Some(ActionSpecifier::RequestHeaders(h)) = &mut r.actions[0].action_specifier {
            h.descriptor_key = "user".to_string();
          }
          r.hits_addend = hits(&|h| {
            h.number = Some(with(|v: &mut UInt64Value| v.value = 2));
            h.is_negative_hits = true;
          })
        }),
      ];
    });
    let user = [("x-user", "a")];
    assert_eq!(request(&*f, stream_with(&user)).0, HeadersStatus::Continue);
    assert_eq!(
      request(&*f, stream_with(&user)).0,
      HeadersStatus::StopIteration
    );
    assert_eq!(
      request(&*f, stream_with(&[("x-refund", "a")])).0,
      HeadersStatus::Continue
    );
    assert_eq!(request(&*f, stream_with(&user)).0, HeadersStatus::Continue);

    // A cost of 0 checks; a formatted cost of 0 costs a token.
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("user", "a")], 2, false)];
      c.rate_limits = vec![limit(&["user"], |r| {
        r.hits_addend = hits(&|h| h.number = Some(UInt64Value::default()))
      })];
    });
    for _ in 0 .. 3 {
      assert_eq!(request(&*f, stream_with(&user)).0, HeadersStatus::Continue);
    }
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("user", "a")], 2, false)];
      c.rate_limits = vec![limit(&["user"], |r| {
        r.hits_addend = hits(&|h| h.format = "%REQ(x-cost)%".to_string())
      })];
    });
    let free = [("x-user", "a"), ("x-cost", "0")];
    assert_eq!(request(&*f, stream_with(&free)).0, HeadersStatus::Continue);
    assert_eq!(request(&*f, stream_with(&free)).0, HeadersStatus::Continue);
    assert_eq!(
      request(&*f, stream_with(&free)).0,
      HeadersStatus::StopIteration
    );
  }

  #[test]
  fn rate_limits_applied_on_stream_done_charge_the_response_s_cost() {
    let make = || {
      factory(|c| {
        c.token_bucket = None;
        c.descriptors = vec![descriptor(&[("user", "a")], 2, false)];
        c.rate_limits = vec![
          limit(&["user"], |r| {
            r.hits_addend = Some(with(|h: &mut HitsAddend| {
              h.number = Some(UInt64Value::default())
            }))
          }),
          limit(&["user"], |r| {
            r.apply_on_stream_done = true;
            r.hits_addend = Some(with(|h: &mut HitsAddend| {
              h.format = "%RESP(x-cost)%".to_string()
            }));
          }),
        ];
      })
    };
    let user = [("x-user", "a")];
    let f = make();
    assert_eq!(
      exchange(&*f, stream_with(&user), &[("x-cost", "5")]).0,
      HeadersStatus::Continue
    );
    assert_eq!(
      exchange(&*f, stream_with(&user), &[]).0,
      HeadersStatus::StopIteration
    );
    // Four seconds refill what the bucket lent.
    let later = FakeCallbacks {
      now_ns: 5 * SECOND,
      ..stream_with(&user)
    };
    assert_eq!(exchange(&*f, later, &[]).0, HeadersStatus::Continue);

    // Negative hits give tokens back once the stream is done.
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("user", "a")], 2, false)];
      c.rate_limits = vec![
        limit(&["user"], |_| {}),
        limit(&["user"], |r| {
          r.apply_on_stream_done = true;
          r.hits_addend = Some(with(|h: &mut HitsAddend| {
            h.number = Some(with(|v: &mut UInt64Value| v.value = 1));
            h.is_negative_hits = true;
          }));
        }),
      ];
    });
    for _ in 0 .. 4 {
      assert_eq!(
        exchange(&*f, stream_with(&user), &[]).0,
        HeadersStatus::Continue
      );
    }

    // Nothing is charged for a request the filter was not enabled for.
    let f = make();
    use crate::runtime::tests::{with_values, Value};
    with_values(&[("local_rate_limit.test", Value::Int(0))], || {
      exchange(&*f, stream_with(&user), &[("x-cost", "5")])
    });
    assert_eq!(
      exchange(&*f, stream_with(&user), &[]).0,
      HeadersStatus::Continue
    );
    // Nor without request headers.
    let f = make();
    let mut filter = f.create();
    let mut cb = stream_with(&user);
    filter.on_request_headers(&mut cb, true);
    cb.request_headers = None;
    cb.response_headers = Some(HeaderMap::new());
    cb.response_headers.as_mut().unwrap().add(b"x-cost", b"5");
    filter.on_stream_complete(&mut cb);
    assert_eq!(
      exchange(&*f, stream_with(&user), &[]).0,
      HeadersStatus::Continue
    );
  }

  fn route_policies(rate_limits: Vec<RateLimit>) -> RoutePolicies {
    RoutePolicies::new(&rate_limits).unwrap()
  }

  #[test]
  #[allow(deprecated)]
  fn descriptors_without_rate_limits_take_those_of_the_route_and_virtual_host() {
    let stage =
      |s: u32| move |r: &mut RateLimit| r.stage = Some(with(|v: &mut UInt32Value| v.value = s));
    let route = || {
      route_policies(vec![
        limit(&["user"], |r| {
          r.x_ratelimit_option = XRateLimitOption::DraftVersion03 as i32
        }),
        limit(&["tier"], stage(1)),
        limit(&["tier"], |r| r.disable_key = "off".to_string()),
        limit(&["user", "missing"], |_| {}),
      ])
    };
    let virtual_host = || route_policies(vec![limit(&["tier"], |_| {})]);
    let populate = |rate_limits, stage: u32, option| {
      let mut cb = stream_with(&[("x-user", "a"), ("x-tier", "gold")]);
      cb.rate_limits = rate_limits;
      descriptors(&mut cb, RateLimits::Route(stage, option))
        .into_iter()
        .map(|d| {
          let entries = d
            .entries
            .into_iter()
            .map(|(k, v)| format!("{k}={}", String::from_utf8_lossy(&v)))
            .collect::<Vec<_>>();
          (entries.join(","), d.x_ratelimit_option)
        })
        .collect::<Vec<_>>()
    };
    use VhRateLimitsOptions::{Ignore, Include, Override};
    use XRateLimitOption::{DraftVersion03 as Draft, Unspecified as Unset};
    let user = || ("user=a".to_string(), Draft);
    let tier = |option| ("tier=gold".to_string(), option);

    // Not for a route that does not forward.
    assert_eq!(populate(None, 0, Include), []);
    // The route's rate limits of the stage without a disable key, and the virtual host's only as
    // the option says.
    let both = || Some((route(), virtual_host(), false));
    assert_eq!(populate(both(), 0, Override), [user()]);
    assert_eq!(populate(both(), 0, Include), [user(), tier(Unset)]);
    assert_eq!(populate(both(), 0, Ignore), [user()]);
    assert_eq!(populate(both(), 1, Override), [tier(Unset)]);
    assert_eq!(populate(both(), 2, Include), []);
    // The route's `include_vh_rate_limits` includes them whatever the option.
    let included = || Some((route(), virtual_host(), true));
    assert_eq!(populate(included(), 0, Ignore), [user(), tier(Unset)]);
    assert_eq!(populate(included(), 0, Override), [user(), tier(Unset)]);
    // A route without rate limits takes its virtual host's but for `IGNORE`.
    let vh_only = || Some((RoutePolicies::default(), virtual_host(), false));
    assert_eq!(populate(vh_only(), 0, Override), [tier(Unset)]);
    assert_eq!(populate(vh_only(), 0, Include), [tier(Unset)]);
    assert_eq!(populate(vh_only(), 0, Ignore), []);
  }

  #[test]
  #[allow(deprecated)]
  fn the_route_s_descriptors_decide_without_the_filter_s_rate_limits() {
    let make = |option: RateLimitsOverrideOption| {
      factory(|c| {
        c.token_bucket = bucket(5, 1, 1000);
        c.descriptors = vec![descriptor(&[("user", "a")], 1, false)];
        c.always_consume_default_token_bucket = Some(with(|b: &mut BoolValue| b.value = false));
        c.rate_limits_override_option = option as i32;
      })
    };
    let stream = || {
      let mut cb = stream_with(&[("x-user", "a")]);
      cb.rate_limits = Some((
        route_policies(vec![limit(&["user"], |r| {
          r.x_ratelimit_option = XRateLimitOption::DraftVersion03 as i32
        })]),
        RoutePolicies::default(),
        false,
      ));
      cb
    };
    let f = make(RateLimitsOverrideOption::Unspecified);
    let (status, cb) = request(&*f, stream());
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));
    let (status, cb) = request(&*f, stream());
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(limit_header(&cb).as_deref(), Some("1"));
    // Without the route's, the default bucket decides.
    assert_eq!(
      request(&*f, stream_with(&[("x-user", "a")])).0,
      HeadersStatus::Continue
    );
    // The override option ignores the route's completely.
    let f = make(RateLimitsOverrideOption::AllLevels);
    for _ in 0 .. 5 {
      assert_eq!(request(&*f, stream()).0, HeadersStatus::Continue);
    }
    assert_eq!(request(&*f, stream()).0, HeadersStatus::StopIteration);

    // The stage and the option for the virtual host's are the configuration's.
    let f = factory(|c| {
      c.token_bucket = bucket(5, 1, 1000);
      c.descriptors = vec![descriptor(&[("tier", "gold")], 1, false)];
      c.always_consume_default_token_bucket = Some(with(|b: &mut BoolValue| b.value = false));
      c.stage = 1;
      c.vh_rate_limits = VhRateLimitsOptions::Include as i32;
    });
    let stream = || {
      let staged = |r: &mut RateLimit| r.stage = Some(with(|v: &mut UInt32Value| v.value = 1));
      let mut cb = stream_with(&[("x-user", "a"), ("x-tier", "gold")]);
      cb.rate_limits = Some((
        route_policies(vec![limit(&["user"], staged)]),
        route_policies(vec![limit(&["tier"], staged)]),
        false,
      ));
      cb
    };
    assert_eq!(request(&*f, stream()).0, HeadersStatus::Continue);
    assert_eq!(request(&*f, stream()).0, HeadersStatus::StopIteration);
  }

  #[test]
  fn a_descriptor_s_x_ratelimit_option_overrides_the_configuration() {
    let make = |config: XRateLimitHeadersRfcVersion, option: XRateLimitOption| {
      factory(|c| {
        c.token_bucket = bucket(5, 1, 1000);
        c.descriptors = vec![descriptor(&[("user", "a")], 2, false)];
        c.rate_limits = vec![limit(&["user"], |r| r.x_ratelimit_option = option as i32)];
        c.enable_x_ratelimit_headers = config as i32;
      })
    };
    let user = [("x-user", "a")];
    let headers = |config, option| {
      let f = make(config, option);
      (
        limit_header(&request(&*f, stream_with(&user)).1),
        limit_header(&request(&*f, stream_with(&[])).1),
      )
    };
    use XRateLimitHeadersRfcVersion as V;
    assert_eq!(
      headers(V::Off, XRateLimitOption::DraftVersion03),
      (Some("2".to_string()), None)
    );
    assert_eq!(
      headers(V::DraftVersion03, XRateLimitOption::Off),
      (None, Some("5".to_string()))
    );
    assert_eq!(
      headers(V::DraftVersion03, XRateLimitOption::Unspecified),
      (Some("2".to_string()), Some("5".to_string()))
    );
  }

  #[test]
  fn every_level_matches_its_own_rate_limits_with_all_levels() {
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("tier", "gold")], 1, false)];
      c.rate_limits = vec![limit(&["tier"], |_| {})];
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let route_level = route(|c| {
      c.token_bucket = bucket(100, 1, 1000);
      c.descriptors = vec![descriptor(&[("user", "a")], 5, false)];
      c.rate_limits = vec![limit(&["user"], |_| {})];
      c.rate_limits_override_option = RateLimitsOverrideOption::AllLevels as i32;
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let run = |headers: &[(&str, &str)]| {
      let cb = FakeCallbacks {
        routes: vec![route_level.clone()],
        ..stream_with(headers)
      };
      let (status, cb) = request(&*f, cb);
      (status, limit_header(&cb))
    };
    let both = [("x-user", "a"), ("x-tier", "gold")];
    assert_eq!(run(&both), (HeadersStatus::Continue, Some("5".to_string())));
    assert_eq!(
      run(&both),
      (HeadersStatus::StopIteration, Some("1".to_string()))
    );
    // The filter's descriptors do not match the route level's descriptors.
    assert_eq!(
      run(&[("x-user", "gold")]),
      (HeadersStatus::Continue, Some("100".to_string()))
    );

    // A shadow mode denial of a level is the result if no level denies.
    let shadow = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("tier", "gold")], 0, true)];
      c.rate_limits = vec![limit(&["tier"], |_| {})];
    });
    let cb = FakeCallbacks {
      routes: vec![route_level.clone()],
      ..stream_with(&[("x-user", "b"), ("x-tier", "gold")])
    };
    let (status, cb) = request(&*shadow, cb);
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(limit_header(&cb).as_deref(), Some("0"));
    let shadow_route = route(|c| {
      c.token_bucket = bucket(100, 1, 1000);
      c.descriptors = vec![descriptor(&[("user", "a")], 0, true)];
      c.rate_limits = vec![limit(&["user"], |_| {})];
      c.rate_limits_override_option = RateLimitsOverrideOption::AllLevels as i32;
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let deny = factory(|c| c.token_bucket = bucket(0, 1, 1000));
    let cb = FakeCallbacks {
      routes: vec![shadow_route],
      ..stream_with(&[("x-user", "a")])
    };
    assert_eq!(request(&*deny, cb).0, HeadersStatus::StopIteration);
  }

  #[test]
  fn rate_limits_on_stream_done_charge_every_applied_level() {
    let f = factory(|c| {
      c.token_bucket = None;
      c.descriptors = vec![descriptor(&[("user", "a")], 2, false)];
      c.rate_limits = vec![limit(&["user"], |r| r.apply_on_stream_done = true)];
    });
    let route_level = route(|c| {
      c.token_bucket = bucket(100, 1, 1000);
      c.rate_limits_override_option = RateLimitsOverrideOption::AllLevels as i32;
    });
    let only = route(|c| {
      c.token_bucket = bucket(100, 1, 1000);
      c.rate_limits_override_option = RateLimitsOverrideOption::MostSpecificOnly as i32;
    });
    let run = |r: &RouteConfig| {
      let cb = FakeCallbacks {
        routes: vec![r.clone()],
        ..stream_with(&[("x-user", "a")])
      };
      exchange(&*f, cb, &[]).0
    };
    for _ in 0 .. 3 {
      assert_eq!(run(&only), HeadersStatus::Continue);
    }
    assert_eq!(request(&*f, stream_with(&[])).0, HeadersStatus::Continue);
    run(&route_level);
    run(&route_level);
    // The filter level's bucket is empty now, which its own requests do not consume.
    let cb = FakeCallbacks {
      routes: vec![route_level.clone()],
      ..stream_with(&[("x-user", "a")])
    };
    assert_eq!(exchange(&*f, cb, &[]).0, HeadersStatus::Continue);
  }

  #[test]
  fn requests_over_the_limit_get_a_local_reply() {
    let f = factory(|c| {
      c.response_headers_to_add = vec![header("x-limited", "%REQ(x-req)%")];
      c.enable_retry_after_header = true;
    });
    for _ in 0 .. 2 {
      let (status, cb) = request(&*f, stream(0));
      assert_eq!(status, HeadersStatus::Continue);
      assert!(cb.replies.is_empty() && cb.flags.is_empty());
      assert_eq!(cb.response_headers.unwrap().len(), 1);
    }
    let (status, cb) = request(&*f, stream(SECOND / 2));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(
      cb.replies,
      [LocalReply {
        remove_headers: Vec::new(),
        status: 429,
        headers: vec![
          (b"x-limited".to_vec(), b"r".to_vec()),
          (b"retry-after".to_vec(), b"1".to_vec()),
        ],
        body: b"local_rate_limited".to_vec(),
        details: "local_rate_limited".to_string(),
        grpc_status: None,
      }]
    );
    assert_eq!(cb.flags, [ResponseFlag::RateLimited]);
    let (status, _) = request(&*f, stream(SECOND));
    assert_eq!(status, HeadersStatus::Continue);
  }

  #[test]
  fn the_reply_takes_the_status_retry_after_and_grpc_status_configured() {
    let f = factory(|c| {
      c.token_bucket = bucket(0, 1, 1000);
      c.status = Some(with(|s: &mut HttpStatus| s.code = 503));
      c.enable_retry_after_header = true;
      c.rate_limited_as_resource_exhausted = true;
    });
    let (_, cb) = request(&*f, stream(0));
    assert_eq!(cb.replies[0].status, 503);
    assert!(cb.replies[0].headers.is_empty());
    assert_eq!(cb.replies[0].grpc_status, Some(8));

    let f = factory(|c| {
      c.token_bucket = bucket(1, 1, 1000);
      c.status = Some(with(|s: &mut HttpStatus| s.code = 400));
      c.enable_retry_after_header = true;
    });
    request(&*f, stream(0));
    let (_, cb) = request(&*f, stream(0));
    assert_eq!(cb.replies[0].status, 400);
    assert!(cb.replies[0].headers.is_empty());

    // A token about to be there still has the client wait a second.
    let f = factory(|c| {
      c.token_bucket = bucket(1, 1, 50);
      c.enable_retry_after_header = true;
    });
    request(&*f, stream(0));
    let (_, cb) = request(&*f, stream(49_999_990));
    assert_eq!(
      cb.replies[0].headers,
      [(b"retry-after".to_vec(), b"1".to_vec())]
    );

    let f = factory(|c| {
      c.token_bucket = bucket(1, 1, 3000);
      c.status = Some(with(|s: &mut HttpStatus| s.code = 200));
      c.enable_retry_after_header = true;
      c.response_headers_to_add = vec![header("retry-after", "configured")];
    });
    request(&*f, stream(0));
    let (_, cb) = request(&*f, stream(0));
    assert_eq!(cb.replies[0].status, 429);
    assert_eq!(
      cb.replies[0].headers,
      [(b"retry-after".to_vec(), b"configured".to_vec())]
    );

    let f = factory(|c| {
      c.token_bucket = bucket(1, 1, 3000);
      c.enable_retry_after_header = true;
    });
    request(&*f, stream(0));
    let (_, cb) = request(&*f, stream(SECOND));
    assert_eq!(
      cb.replies[0].headers,
      [(b"retry-after".to_vec(), b"2".to_vec())]
    );
  }

  #[test]
  fn requests_not_enforced_get_the_configured_headers_and_continue() {
    let f = factory(|c| {
      c.token_bucket = bucket(0, 1, 1000);
      c.filter_enforced = percent(0);
      c.request_headers_to_add_when_not_enforced = vec![header("x-would-limit", "%REQ(x-req)%")];
      c.response_headers_to_add = vec![header("x-never", "1")];
    });
    let (status, cb) = request(&*f, stream(0));
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.replies.is_empty() && cb.flags.is_empty());
    assert_eq!(
      cb.request_headers.unwrap().get(b"x-would-limit"),
      Some(&b"r"[..])
    );
    assert!(!cb.response_headers.unwrap().contains(b"x-never"));
  }

  #[test]
  fn the_filter_is_disabled_without_filter_enabled() {
    let f = factory(|c| {
      c.token_bucket = bucket(0, 1, 1000);
      c.filter_enabled = None;
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (status, cb) = request(&*f, stream(0));
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.replies.is_empty());
    assert!(!cb.response_headers.unwrap().contains(b"x-ratelimit-limit"));
  }

  #[test]
  fn x_ratelimit_headers_tell_the_deciding_bucket() {
    let f = factory(|c| {
      c.token_bucket = bucket(3, 1, 2000);
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (_, cb) = request(&*f, stream(0));
    let headers = pairs(cb.response_headers.as_ref().unwrap());
    assert_eq!(
      headers[1 ..],
      [
        ("x-ratelimit-limit".to_string(), "3".to_string()),
        ("x-ratelimit-remaining".to_string(), "2".to_string()),
        ("x-ratelimit-reset".to_string(), "0".to_string()),
      ]
    );
    request(&*f, stream(0));
    request(&*f, stream(0));
    let (_, cb) = request(&*f, stream(0));
    let headers = pairs(cb.response_headers.as_ref().unwrap());
    assert_eq!(headers[2].1, "0");
    assert_eq!(headers[3].1, "2");

    let none = factory(|c| {
      c.token_bucket = None;
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (status, cb) = request(&*none, stream(0));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(cb.response_headers.unwrap().len(), 1);
    let deny = factory(|c| {
      c.token_bucket = bucket(0, 1, 1000);
      c.enable_x_ratelimit_headers = XRateLimitHeadersRfcVersion::DraftVersion03 as i32;
    });
    let (_, cb) = request(&*deny, stream(0));
    assert_eq!(cb.response_headers.unwrap().len(), 1);
  }

  #[test]
  fn the_most_specific_route_configuration_is_used() {
    let f = factory(|c| c.token_bucket = bucket(0, 1, 1000));
    let vhost = route(|c| c.token_bucket = bucket(0, 1, 1000));
    let specific = route(|c| c.token_bucket = bucket(1, 1, 1000));
    let run = |routes: Vec<RouteConfig>| {
      let cb = FakeCallbacks {
        routes,
        ..stream(0)
      };
      request(&*f, cb).0
    };
    assert_eq!(
      run(vec![vhost.clone(), specific.clone()]),
      HeadersStatus::Continue
    );
    assert_eq!(
      run(vec![vhost.clone(), specific.clone()]),
      HeadersStatus::StopIteration
    );
    assert_eq!(run(vec![vhost.clone()]), HeadersStatus::StopIteration);

    let disabled = route(|c| c.filter_enabled = None);
    assert_eq!(run(vec![disabled]), HeadersStatus::Continue);
  }

  #[test]
  fn every_level_consumes_its_bucket_with_all_levels() {
    let f = factory(|c| c.token_bucket = bucket(1, 1, 1000));
    let all = route(|c| {
      c.token_bucket = bucket(5, 1, 1000);
      c.rate_limits_override_option = RateLimitsOverrideOption::AllLevels as i32;
    });
    let only = route(|c| {
      c.token_bucket = bucket(5, 1, 1000);
      c.rate_limits_override_option = RateLimitsOverrideOption::MostSpecificOnly as i32;
    });
    let run = |r: &RouteConfig| {
      let cb = FakeCallbacks {
        routes: vec![r.clone()],
        ..stream(0)
      };
      request(&*f, cb).0
    };
    assert_eq!(run(&only), HeadersStatus::Continue);
    assert_eq!(run(&only), HeadersStatus::Continue);
    assert_eq!(run(&all), HeadersStatus::Continue);
    assert_eq!(run(&all), HeadersStatus::StopIteration);
    assert_eq!(run(&only), HeadersStatus::Continue);
  }

  #[test]
  #[allow(deprecated)]
  fn invalid_configurations_are_rejected() {
    let error =
      |f: &dyn Fn(&mut LocalRateLimit)| new_factory(&config(f).encode_to_vec()).err().unwrap();
    assert!(error(&|c| c.stat_prefix.clear()).contains("StatPrefix: value length"));
    assert!(error(&|c| c.token_bucket = bucket(1, 0, 1000)).contains("TokensPerFill"));
    assert!(error(&|c| c.token_bucket = bucket(1, 1, 0)).contains("greater than 0s"));
    assert!(
      error(&|c| c.token_bucket.as_mut().unwrap().fill_interval = None)
        .contains("FillInterval: value is required")
    );
    assert_eq!(
      error(&|c| c.token_bucket = bucket(1, 1, 49)),
      "local rate limit token bucket fill timer must be >= 50ms"
    );
    assert!(new_factory(&config(|c| c.token_bucket = bucket(0, 1, 49)).encode_to_vec()).is_ok());
    assert!(error(&|c| c.enable_x_ratelimit_headers = 7).contains("defined enum values"));
    #[allow(deprecated)]
    let vh = error(&|c| c.vh_rate_limits = 7);
    assert!(vh.contains("defined enum values"));
    assert!(error(&|c| c.rate_limits_override_option = 7).contains("defined enum values"));
    assert!(
      error(&|c| c.max_dynamic_descriptors = Some(UInt32Value::default()))
        .contains("MaxDynamicDescriptors")
    );
    assert!(
      error(&|c| c.response_headers_to_add = vec![header("x", "y"); 11])
        .contains("ResponseHeadersToAdd")
    );
    assert!(
      error(&|c| c.request_headers_to_add_when_not_enforced = vec![header("x", "y"); 11])
        .contains("RequestHeadersToAddWhenNotEnforced")
    );
    assert!(
      error(&|c| c.response_headers_to_add = vec![header(":status", "1")]).contains(":-prefixed")
    );
    assert_eq!(
      error(&|c| c.local_rate_limit_per_downstream_connection = true),
      "local rate limit: local_rate_limit_per_downstream_connection is not supported"
    );
    assert!(
      error(&|c| c.descriptors = vec![Default::default()]).contains(
        "LocalRateLimitValidationError.Descriptors[0]: embedded message failed validation | \
         caused by LocalRateLimitDescriptorValidationError.Entries: value must contain at least 1 \
         item(s)"
      )
    );
    assert!(
      error(&|c| c.rate_limits = vec![Default::default()]).contains(
        "LocalRateLimitValidationError.RateLimits[0]: embedded message failed validation | caused \
         by RateLimitValidationError.Actions"
      )
    );
    assert_eq!(
      error(&|c| c.rate_limits = vec![limit(&["x"], |r| r.limit = Some(Default::default()))]),
      "Proto constraint validation failed (LocalRateLimitValidationError.RateLimits[0]: embedded \
       message failed validation | caused by RateLimitValidationError.Limit: embedded message \
       failed validation | caused by RateLimit_OverrideValidationError.OverrideSpecifier: value \
       is required)"
    );
    assert_eq!(
      error(&|c| c.stage = 11),
      "Proto constraint validation failed (LocalRateLimitValidationError.Stage: value must be \
       less than or equal to 10)"
    );
    assert!(new_factory(
      &config(|c| {
        c.stage = 10;
        c.descriptors = vec![descriptor(&[("k", "v")], 1, false)];
      })
      .encode_to_vec()
    )
    .is_ok());
    let with_descriptors = |descriptors: Vec<LocalRateLimitDescriptor>| {
      error(&move |c| {
        c.descriptors = descriptors.clone();
        c.rate_limits = vec![limit(&["x"], |_| {})];
      })
    };
    assert_eq!(
      with_descriptors(vec![
        descriptor(&[("k", "v"), ("k2", "v2")], 1, false),
        descriptor(&[("k", "v"), ("k2", "v2")], 2, false),
      ]),
      "duplicate descriptor in the local rate descriptor: k=v, k2=v2"
    );
    assert_eq!(
      with_descriptors(vec![
        descriptor(&[("k", "")], 1, false),
        descriptor(&[("k", "")], 2, false),
      ]),
      "duplicate descriptor in the local rate descriptor: k="
    );
    let fast = with(|d: &mut LocalRateLimitDescriptor| {
      *d = descriptor(&[("k", "v")], 1, false);
      d.token_bucket = bucket(1, 1, 49);
    });
    assert_eq!(
      with_descriptors(vec![fast.clone()]),
      "local rate limit descriptor token bucket fill timer must be >= 50ms"
    );
    let mut never = fast;
    never.token_bucket = bucket(0, 1, 49);
    assert!(new_factory(
      &config(|c| {
        c.descriptors = vec![never.clone()];
        c.rate_limits = vec![limit(&["x"], |_| {})];
      })
      .encode_to_vec()
    )
    .is_ok());
    let invalid_descriptor = |f: &dyn Fn(&mut LocalRateLimitDescriptor)| {
      let mut d = descriptor(&[("k", "v")], 1, false);
      f(&mut d);
      with_descriptors(vec![d])
    };
    assert!(invalid_descriptor(&|d| d.entries[0].key.clear()).contains("EntryValidationError.Key"));
    assert!(invalid_descriptor(&|d| d.token_bucket = None)
      .contains("LocalRateLimitDescriptorValidationError.TokenBucket: value is required"));
    assert!(
      invalid_descriptor(&|d| d.token_bucket = bucket(1, 0, 1000)).contains(
        "TokenBucket: embedded message failed validation | caused by \
         TokenBucketValidationError.TokensPerFill"
      )
    );
    assert!(
      error(&|c| c.local_cluster_rate_limit = Some(Default::default()))
        .contains("local_cluster_rate_limit")
    );
    assert!(new_factory(b"\xff").is_err());

    assert!(new_factory(&config(|c| c.token_bucket = None).encode_to_vec()).is_ok());
    assert_eq!(
      new_route_config(&config(|c| c.token_bucket = None).encode_to_vec())
        .err()
        .unwrap(),
      "local rate limit token bucket must be set for per filter configs"
    );
    assert!(new_route_config(b"\xff").is_err());
  }

  #[test]
  fn stats_are_named_by_the_filter_s_prefix_and_counted_on_the_used_configuration() {
    use crate::config_env::scoped;
    use crate::config_env::tests::FakeConfigEnv;
    use crate::downstream::tests::FakeConnection;
    let mut env = FakeConfigEnv::default();
    let f = scoped(&mut env, || {
      factory(|c| {
        c.stat_prefix = "rl".to_string();
        c.token_bucket = bucket(1, 1, 1000);
        c.filter_enforced = percent(0);
      })
    });
    let names: Vec<_> = env.defined.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
      names,
      [
        "rl.http_local_rate_limit.enabled",
        "rl.http_local_rate_limit.enforced",
        "rl.http_local_rate_limit.rate_limited",
        "rl.http_local_rate_limit.ok",
        "rl.http_local_rate_limit.shadow_mode",
      ]
    );
    let mut c = FakeConnection::default();
    crate::downstream::scoped(&mut c, || {
      request(&*f, stream(0));
      request(&*f, stream(0));
    });
    // enabled, ok, enabled, rate_limited.
    let counted: Vec<usize> = c.metrics.iter().map(|(id, _)| *id).collect();
    assert_eq!(counted.len(), 4);
    assert_eq!(counted[0], counted[2]);
    assert_ne!(counted[1], counted[3]);
  }
}
