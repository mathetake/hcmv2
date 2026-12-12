//! Envoy's retries: `RetryPolicyImpl` and `RetryStateImpl` (`source/common/router/`).

use super::matcher::HeaderMatcher;
use super::millis;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::route::v3::{
  HeaderMatcher as HeaderMatcherProto,
  RetryPolicy as RetryPolicyProto,
};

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
}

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
    }
  }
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
    let retry_on = p.retry_on.as_bytes();
    Ok(Self {
      retry_on: parse_retry_on(retry_on).0 | parse_retry_grpc_on(retry_on).0,
      num_retries: p.num_retries.as_ref().map_or(1, |n| n.value),
      retriable_status_codes: p.retriable_status_codes.clone(),
      retriable_headers: matchers(&p.retriable_headers)?,
      retriable_request_headers: matchers(&p.retriable_request_headers)?,
      base_interval_ms,
      max_interval_ms,
    })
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
    const BASE_RETRY_BACKOFF_MS: u64 = 25;
    let base = policy.base_interval_ms.unwrap_or(BASE_RETRY_BACKOFF_MS);
    Some(Self {
      retry_on,
      retries_remaining,
      retriable_status_codes,
      retriable_headers,
      max_interval_ms: policy.max_interval_ms.unwrap_or(base * 10),
      next_interval_ms: base,
    })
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
  }

  /// `shouldRetry`: spends a retry if the request would be retried. `random` jitters the backoff.
  pub fn should_retry(&mut self, would_retry: bool, random: u64) -> RetryStatus {
    if !would_retry {
      return RetryStatus::No;
    }
    if self.retries_remaining == 0 {
      return RetryStatus::LimitExceeded;
    }
    self.retries_remaining -= 1;
    RetryStatus::Yes {
      backoff_ms: self.next_backoff_ms(random),
    }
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
  use envoy_types::pb::envoy::config::route::v3::retry_policy::RetryBackOff;
  use envoy_types::pb::google::protobuf::{Duration, UInt32Value};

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
  #[allow(deprecated)]
  fn retries_on_retriable_headers() {
    let mut p = policy("retriable-headers");
    p.retriable_headers = vec![HeaderMatcher::new(&with(|m: &mut HeaderMatcherProto| {
      m.name = "x-upstream".to_string();
      m.header_match_specifier = Some(HeaderMatchSpecifier::ExactMatch("retry".to_string()));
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
