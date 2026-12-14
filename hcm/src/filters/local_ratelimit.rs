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
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::mutation::HeaderMutations;
use crate::router::RouteConfig;
use crate::runtime::Fraction;
use envoy_types::pb::envoy::extensions::common::ratelimit::v3::{
  RateLimitsOverrideOption,
  VhRateLimitsOptions,
  XRateLimitHeadersRfcVersion,
};
use envoy_types::pb::envoy::extensions::filters::http::local_ratelimit::v3::LocalRateLimit;
use prost::Message;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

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
  /// When the bucket was last empty, as `f64` bits. It starts full.
  empty_at: AtomicU64,
}

impl TokenBucket {
  fn new(max_tokens: u32, tokens_per_fill: u32, fill_interval_ms: u64) -> Self {
    Self {
      max_tokens: f64::from(max_tokens),
      fill_rate: (f64::from(tokens_per_fill) / (fill_interval_ms as f64 / 1000.0))
        .max(MIN_FILL_RATE),
      empty_at: AtomicU64::new(f64::NEG_INFINITY.to_bits()),
    }
  }

  fn tokens(&self, empty_at: u64, now: f64) -> f64 {
    ((now - f64::from_bits(empty_at)) * self.fill_rate).min(self.max_tokens)
  }

  /// Takes a token if the bucket holds one.
  fn consume(&self, now: f64) -> bool {
    let mut old = self.empty_at.load(Ordering::Relaxed);
    loop {
      let tokens = self.tokens(old, now);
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

/// `LocalRateLimiterImpl` without descriptors: its default token bucket.
#[derive(Debug)]
enum Limiter {
  /// No token bucket: every request is allowed.
  None,
  /// `max_tokens` of 0: every request is limited.
  DenyAll,
  Bucket(Arc<TokenBucket>),
}

impl Limiter {
  /// Whether the request is allowed, and the bucket that decided.
  fn request_allowed(&self, now: f64) -> (bool, Option<Arc<TokenBucket>>) {
    match self {
      Limiter::None => (true, None),
      Limiter::DenyAll => (false, None),
      Limiter::Bucket(b) => (b.consume(now), Some(b.clone())),
    }
  }
}

#[derive(Debug)]
struct Stats {
  enabled: Counter,
  enforced: Counter,
  rate_limited: Counter,
  ok: Counter,
}

impl Stats {
  /// `<stat_prefix>.http_local_rate_limit.<stat>`, named by the filter's own prefix.
  fn new(prefix: &str) -> Self {
    let counter = |name: &str| Counter::define(&format!("{prefix}.http_local_rate_limit.{name}"));
    let stats = Self {
      enabled: counter("enabled"),
      enforced: counter("enforced"),
      rate_limited: counter("rate_limited"),
      ok: counter("ok"),
    };
    // Defined, as Envoy defines every stat of the filter, but never counted without descriptors.
    counter("shadow_mode");
    stats
  }
}

/// `FilterConfig`.
#[derive(Debug)]
struct Config {
  stats: Stats,
  status: u32,
  limiter: Limiter,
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

fn token_bucket_invalid(field: &str, reason: &str) -> String {
  invalid(
    "TokenBucket",
    &format!(
      "embedded message failed validation | caused by TokenBucketValidationError.{field}: {reason}"
    ),
  )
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
    defined(
      "VhRateLimits",
      VhRateLimitsOptions::try_from(c.vh_rate_limits).is_ok(),
    )?;
    let override_option = RateLimitsOverrideOption::try_from(c.rate_limits_override_option);
    defined("RateLimitsOverrideOption", override_option.is_ok())?;
    if c.max_dynamic_descriptors.is_some_and(|m| m.value < 1) {
      return Err(invalid(
        "MaxDynamicDescriptors",
        "value must be greater than or equal to 1",
      ));
    }
    let mut fill_interval_ms = 0;
    if let Some(b) = &c.token_bucket {
      if b.tokens_per_fill.is_some_and(|t| t.value == 0) {
        return Err(token_bucket_invalid(
          "TokensPerFill",
          "value must be greater than 0",
        ));
      }
      let Some(d) = &b.fill_interval else {
        return Err(token_bucket_invalid("FillInterval", "value is required"));
      };
      if d.seconds < 0 || (d.seconds == 0 && d.nanos <= 0) {
        return Err(token_bucket_invalid(
          "FillInterval",
          "value must be greater than 0s",
        ));
      }
      fill_interval_ms = crate::router::millis(d);
    }

    for (unsupported, field) in [
      (!c.descriptors.is_empty(), "descriptors"),
      (!c.rate_limits.is_empty(), "rate_limits"),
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
    let max_tokens = c.token_bucket.as_ref().map_or(0, |b| b.max_tokens);
    let limiter = if fill_interval_ms == 0 {
      Limiter::None
    } else if max_tokens == 0 {
      Limiter::DenyAll
    } else {
      if fill_interval_ms < 50 {
        return Err("local rate limit token bucket fill timer must be >= 50ms".to_string());
      }
      let tokens_per_fill = c
        .token_bucket
        .as_ref()
        .and_then(|b| b.tokens_per_fill)
        .map_or(1, |t| t.value);
      Limiter::Bucket(Arc::new(TokenBucket::new(
        max_tokens,
        tokens_per_fill,
        fill_interval_ms,
      )))
    };
    let status = match c.status.as_ref().map_or(0, |s| s.code) {
      code if code >= 400 => code as u32,
      _ => 429,
    };
    Ok(Self {
      stats: Stats::new(&c.stat_prefix),
      status,
      limiter,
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
      bucket: None,
      limited: false,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The route's configurations, most specific first.
  routes: Vec<RouteConfig>,
  /// The bucket that decided the request, for the `x-ratelimit-*` headers.
  bucket: Option<Arc<TokenBucket>>,
  /// Whether the filter sent its local reply, whose response flag Envoy sets once the reply is
  /// sent: `local_reply_config` does not see it, access logs do.
  limited: bool,
}

fn now(cb: &dyn FilterCallbacks) -> f64 {
  cb.stream_info().map_or(0, |i| i.now_ns) as f64 / 1e9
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

  /// `requestAllowedByConfigs` without descriptors: the configurations applied by the override
  /// option, the most specific first, consume their buckets until one denies.
  fn request_allowed(
    &self,
    option: RateLimitsOverrideOption,
    now: f64,
  ) -> (bool, Option<Arc<TokenBucket>>) {
    let applied = match option {
      RateLimitsOverrideOption::AllLevels => usize::MAX,
      _ => 1,
    };
    let mut result = None;
    for config in self.configs().take(applied) {
      let level = config.limiter.request_allowed(now);
      if !level.0 {
        return level;
      }
      result.get_or_insert(level);
    }
    result.unwrap_or((true, None))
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
    let config = self.used();
    if !config.enabled() {
      return HeadersStatus::Continue;
    }
    config.stats.enabled.inc();
    let option = self
      .configs()
      .map(|c| c.override_option)
      .find(|o| *o != RateLimitsOverrideOption::Unspecified)
      .unwrap_or_default();
    let now = now(cb);
    let (allowed, bucket) = self.request_allowed(option, now);
    self.bucket = bucket;
    let config = self.used();
    if allowed {
      config.stats.ok.inc();
      return HeadersStatus::Continue;
    }
    config.stats.rate_limited.inc();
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
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    let Some(bucket) = self.bucket.clone() else {
      return HeadersStatus::Continue;
    };
    if !self.used().x_ratelimit_headers {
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
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::{
    HeaderValue,
    HeaderValueOption,
    RuntimeFractionalPercent,
  };
  use envoy_types::pb::envoy::r#type::v3::{FractionalPercent, HttpStatus, TokenBucket as Bucket};
  use envoy_types::pb::google::protobuf::{Duration, UInt32Value};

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
    let b = TokenBucket::new(2, 1, 500);
    assert_eq!(b.remaining_tokens(0.0), 2);
    assert!(b.consume(0.0));
    assert!(b.consume(0.0));
    assert!(!b.consume(0.0));
    assert_eq!(b.remaining_tokens(0.0), 0);
    assert_eq!(b.reset_seconds(0.0), 1);
    assert_eq!(b.reset_seconds(0.25), 1);
    assert!(!b.consume(0.25));
    assert!(b.consume(0.5));
    assert!(!b.consume(0.5));
    assert_eq!(b.remaining_tokens(10.0), 2);
    assert_eq!(b.reset_seconds(10.0), 0);

    let slow = TokenBucket::new(1, 1, 3000);
    assert!(slow.consume(0.0));
    assert_eq!(slow.reset_seconds(0.0), 3);
    assert_eq!(slow.reset_seconds(1.5), 2);
    assert_eq!(slow.fill_rate, 1.0 / 3.0);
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
    assert!(error(&|c| c.descriptors = vec![Default::default()]).contains("descriptors"));
    assert!(error(&|c| c.rate_limits = vec![Default::default()]).contains("rate_limits"));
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
