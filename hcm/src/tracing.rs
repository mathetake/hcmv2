//! The HCM's tracing with Envoy's null tracer, the only tracer HCM v2 has: the sampling decision of
//! `mutateTracingRequestHeader`, which the UUID request ID carries, the route decorator's
//! `x-envoy-decorator-operation`, and the `tracing.*` stats. No span is reported.

use crate::headers::HeaderMap;

const DECORATOR_OPERATION: &[u8] = b"x-envoy-decorator-operation";

/// The runtime keys that override the sampling.
pub const CLIENT_ENABLED: &str = "tracing.client_enabled";
pub const RANDOM_SAMPLING: &str = "tracing.random_sampling";
pub const GLOBAL_ENABLED: &str = "tracing.global_enabled";

/// Where a UUID request ID carries the trace reason.
const TRACE_BYTE: usize = 14;

/// `Tracing::Reason`; a health check's `HealthCheck` is `NotTraceable`, as it is charged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Reason {
  #[default]
  NotTraceable,
  Sampling,
  ServiceForced,
  ClientForced,
}

impl Reason {
  /// `shouldTraceRequest`.
  pub fn traced(self) -> bool {
    self != Reason::NotTraceable
  }
}

/// A `FractionalPercent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fraction {
  pub numerator: u64,
  pub denominator: u64,
}

impl Fraction {
  pub const ALL: Fraction = Fraction {
    numerator: 100,
    denominator: 100,
  };

  /// `featureEnabled` with the fraction as the default of runtime `key`.
  fn enabled(self, key: &str, value: u64) -> bool {
    crate::runtime::fraction_enabled(key, (self.numerator, self.denominator), value)
  }
}

/// The sampling of the HCM's `tracing`, or a route's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sampling {
  pub client: Fraction,
  pub random: Fraction,
  pub overall: Fraction,
  /// `operation` is set, so the route's decorator is not applied.
  pub operation: bool,
}

impl Default for Sampling {
  fn default() -> Self {
    Self {
      client: Fraction::ALL,
      random: Fraction::ALL,
      overall: Fraction::ALL,
      operation: false,
    }
  }
}

/// The HCM's `tracing`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TracingConfig {
  pub sampling: Sampling,
  /// The UUID request ID extension's `use_request_id_for_trace_sampling`; when off, every request
  /// is sampled.
  pub request_id_sampling: bool,
}

/// A route's `decorator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decorator {
  pub operation: String,
  pub propagate: bool,
}

/// `mutateTracingRequestHeader`: the sampling decision, from the trace reason the request ID
/// carries, else the client's or the service's ask or random sampling by the request ID, and then
/// overall sampling, with the route's sampling if it has any. With `pack`, the request ID carries
/// the decision on.
pub fn decide(
  h: &mut HeaderMap,
  config: &TracingConfig,
  route: Option<&Sampling>,
  pack: bool,
  random: &mut dyn FnMut() -> u64,
) -> Reason {
  if !config.request_id_sampling {
    return Reason::Sampling;
  }
  let Some(id) = h.get(b"x-request-id").and_then(request_id_integer) else {
    return Reason::NotTraceable;
  };
  let result = id % 10000;
  let sampling = route.unwrap_or(&config.sampling);
  let mut reason = trace_reason(h, pack);
  if reason == Reason::NotTraceable {
    if h.contains(b"x-client-trace-id") && sampling.client.enabled(CLIENT_ENABLED, random()) {
      reason = Reason::ClientForced;
      set_trace_reason(h, reason, pack);
    } else if h.contains(b"x-envoy-force-trace") {
      reason = Reason::ServiceForced;
      set_trace_reason(h, reason, pack);
    } else if sampling.random.enabled(RANDOM_SAMPLING, result) {
      reason = Reason::Sampling;
      set_trace_reason(h, reason, pack);
    }
  }
  if reason != Reason::NotTraceable && !sampling.overall.enabled(GLOBAL_ENABLED, result) {
    reason = Reason::NotTraceable;
    set_trace_reason(h, reason, pack);
  }
  reason
}

/// `UUIDRequestIDExtension::getInteger`: the first 8 characters of the request ID in hex, as
/// `strtoull` reads them.
pub(crate) fn request_id_integer(id: &[u8]) -> Option<u64> {
  let mut s = id.get(.. 8)?;
  while let [first, rest @ ..] = s {
    if !matches!(first, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
      break;
    }
    s = rest;
  }
  let negative = s.first() == Some(&b'-');
  if let [b'+' | b'-', rest @ ..] = s {
    s = rest;
  }
  if let [b'0', b'x' | b'X', rest @ ..] = s {
    if rest.first().is_some_and(u8::is_ascii_hexdigit) {
      s = rest;
    }
  }
  if s.is_empty() || !s.iter().all(u8::is_ascii_hexdigit) {
    return None;
  }
  let value = u64::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()?;
  Some(
    if negative {
      value.wrapping_neg()
    } else {
      value
    },
  )
}

/// `UUIDRequestIDExtension::getTraceReason`.
fn trace_reason(h: &HeaderMap, pack: bool) -> Reason {
  let Some(id) = h.get(b"x-request-id").filter(|id| pack && id.len() == 36) else {
    return Reason::NotTraceable;
  };
  match id[TRACE_BYTE] {
    b'a' => Reason::ServiceForced,
    b'9' => Reason::Sampling,
    b'b' => Reason::ClientForced,
    _ => Reason::NotTraceable,
  }
}

/// `UUIDRequestIDExtension::setTraceReason`.
pub fn set_trace_reason(h: &mut HeaderMap, reason: Reason, pack: bool) {
  let Some(id) = h.get(b"x-request-id").filter(|id| pack && id.len() == 36) else {
    return;
  };
  let mut id = id.to_vec();
  id[TRACE_BYTE] = match reason {
    Reason::ServiceForced => b'a',
    Reason::ClientForced => b'b',
    Reason::Sampling => b'9',
    Reason::NotTraceable => b'4',
  };
  h.set_in_place(b"x-request-id", &id);
}

/// What a stream with a (null) span keeps of the route's decorator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTracing {
  pub decorator: Option<Decorator>,
  /// An `operation` of the HCM or the route, which the decorator gives way to.
  pub operation: bool,
  /// `decorated_propagate_`.
  pub propagate: bool,
  /// `decorator_overriden_`: an ingress request named the operation itself.
  pub overridden: bool,
}

impl Default for StreamTracing {
  fn default() -> Self {
    Self {
      decorator: None,
      operation: false,
      propagate: true,
      overridden: false,
    }
  }
}

impl StreamTracing {
  /// `traceRequest` and `refreshTracing` with the stream's route: `setRequestDecorator` unless an
  /// operation is configured.
  pub fn decorate_request(
    &mut self,
    h: &mut HeaderMap,
    egress: bool,
    decorator: Option<Decorator>,
    operation: bool,
  ) {
    self.decorator = decorator;
    self.operation = operation;
    if operation {
      return;
    }
    let mut decorated = "";
    if let Some(d) = &self.decorator {
      decorated = &d.operation;
      self.propagate = d.propagate;
    }
    if egress {
      if !decorated.is_empty() && self.propagate {
        let decorated = decorated.as_bytes().to_vec();
        h.set_in_place(DECORATOR_OPERATION, &decorated);
      }
      return;
    }
    if h.get(DECORATOR_OPERATION).is_some_and(|v| !v.is_empty()) {
      self.overridden = true;
    }
    h.remove(DECORATOR_OPERATION);
  }

  /// `setResponseDecorator`, unless an operation is configured.
  pub fn decorate_response(&self, h: &mut HeaderMap, egress: bool) {
    if self.operation {
      return;
    }
    if egress {
      h.remove(DECORATOR_OPERATION);
      return;
    }
    let decorated = self.decorator.as_ref().map_or("", |d| d.operation.as_str());
    if self.propagate && !self.overridden && !decorated.is_empty() {
      h.set_in_place(DECORATOR_OPERATION, decorated.as_bytes());
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const ID: &str = "12345678-1234-4234-8234-123456789012";

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn id(h: &HeaderMap) -> String {
    String::from_utf8(h.get(b"x-request-id").unwrap().to_vec()).unwrap()
  }

  fn config() -> TracingConfig {
    TracingConfig {
      request_id_sampling: true,
      ..TracingConfig::default()
    }
  }

  fn decide_with(h: &mut HeaderMap, config: &TracingConfig, route: Option<&Sampling>) -> Reason {
    decide(h, config, route, true, &mut || 0)
  }

  fn fraction(numerator: u64, denominator: u64) -> Fraction {
    Fraction {
      numerator,
      denominator,
    }
  }

  #[test]
  fn requests_are_sampled_by_default_and_the_request_id_says_so() {
    let mut h = headers(&[("x-request-id", ID)]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::Sampling);
    assert_eq!(id(&h), "12345678-1234-9234-8234-123456789012");
    assert_eq!(
      decide_with(&mut h, &config(), None),
      Reason::Sampling,
      "and stays so"
    );
  }

  #[test]
  fn the_client_and_the_service_can_force_a_trace() {
    let mut h = headers(&[("x-request-id", ID), ("x-client-trace-id", "")]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::ClientForced);
    assert_eq!(&id(&h)[14 .. 15], "b");
    let mut h = headers(&[("x-request-id", ID), ("x-envoy-force-trace", "")]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::ServiceForced);
    assert_eq!(&id(&h)[14 .. 15], "a");
  }

  #[test]
  fn client_sampling_is_random_and_falls_back_to_the_others() {
    let config = TracingConfig {
      sampling: Sampling {
        client: fraction(50, 100),
        random: fraction(0, 10000),
        ..Sampling::default()
      },
      ..config()
    };
    for (random, reason) in [(49, Reason::ClientForced), (50, Reason::NotTraceable)] {
      let mut h = headers(&[("x-request-id", ID), ("x-client-trace-id", "1")]);
      assert_eq!(decide(&mut h, &config, None, true, &mut || random), reason);
    }
    let mut h = headers(&[
      ("x-request-id", ID),
      ("x-client-trace-id", "1"),
      ("x-envoy-force-trace", "1"),
    ]);
    assert_eq!(
      decide(&mut h, &config, None, true, &mut || 99),
      Reason::ServiceForced
    );
  }

  #[test]
  fn random_and_overall_sampling_go_by_the_request_id() {
    // 0x12345678 % 10000 is 9896.
    for (numerator, reason) in [(9897, Reason::Sampling), (9896, Reason::NotTraceable)] {
      let config = TracingConfig {
        sampling: Sampling {
          random: fraction(numerator, 10000),
          ..Sampling::default()
        },
        ..config()
      };
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(decide_with(&mut h, &config, None), reason, "{numerator}");
    }
    let config = TracingConfig {
      sampling: Sampling {
        overall: fraction(9896, 10000),
        ..Sampling::default()
      },
      ..config()
    };
    let forced = "12345678-1234-a234-8234-123456789012";
    let mut h = headers(&[("x-request-id", forced)]);
    assert_eq!(decide_with(&mut h, &config, None), Reason::NotTraceable);
    assert_eq!(&id(&h)[14 .. 15], "4");
  }

  #[test]
  fn the_route_sampling_takes_the_place_of_the_hcms() {
    let route = Sampling {
      random: fraction(0, 100),
      ..Sampling::default()
    };
    let mut h = headers(&[("x-request-id", ID)]);
    assert_eq!(
      decide_with(&mut h, &config(), Some(&route)),
      Reason::NotTraceable
    );
    assert_eq!(id(&h), ID);
  }

  #[test]
  fn without_a_usable_request_id_nothing_is_traced() {
    for given in [None, Some(""), Some("1234567"), Some("1234567g-rest")] {
      let mut h = headers(&[("x-envoy-force-trace", "1")]);
      if let Some(v) = given {
        h.add(b"x-request-id", v.as_bytes());
      }
      assert_eq!(
        decide_with(&mut h, &config(), None),
        Reason::NotTraceable,
        "{given:?}"
      );
    }
  }

  #[test]
  fn request_ids_that_are_no_uuid_are_sampled_but_carry_nothing() {
    let mut h = headers(&[("x-request-id", "abc12345")]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::Sampling);
    assert_eq!(id(&h), "abc12345");
  }

  #[test]
  fn the_request_id_is_read_as_strtoull_reads_it() {
    for (given, value) in [
      ("1234abcd", Some(0x1234abcd)),
      ("  0x12ab", Some(0x12ab)),
      ("+0X1fff1", Some(0x1fff1)),
      ("+0X1fff-", None),
      ("-0000001", Some(1u64.wrapping_neg())),
      ("0x      ", None),
      ("        ", None),
      ("12 34567", None),
    ] {
      assert_eq!(request_id_integer(given.as_bytes()), value, "{given}");
    }
  }

  #[test]
  fn without_packing_the_request_id_carries_no_reason() {
    let forced = "12345678-1234-a234-8234-123456789012";
    let mut h = headers(&[("x-request-id", forced)]);
    assert_eq!(
      decide(&mut h, &config(), None, false, &mut || 0),
      Reason::Sampling
    );
    assert_eq!(id(&h), forced);
  }

  #[test]
  fn without_request_id_sampling_every_request_is_sampled_as_it_is() {
    let config = TracingConfig {
      request_id_sampling: false,
      ..config()
    };
    let mut h = headers(&[("x-request-id", ID)]);
    assert_eq!(decide_with(&mut h, &config, None), Reason::Sampling);
    assert_eq!(id(&h), ID);
  }

  fn decorator(operation: &str, propagate: bool) -> Option<Decorator> {
    Some(Decorator {
      operation: operation.to_string(),
      propagate,
    })
  }

  #[test]
  fn ingress_responses_name_the_decorated_operation() {
    let mut t = StreamTracing::default();
    let mut request = headers(&[("x-envoy-decorator-operation", "")]);
    t.decorate_request(&mut request, false, decorator("op", true), false);
    assert!(!request.contains(b"x-envoy-decorator-operation"));
    let mut response = HeaderMap::new();
    t.decorate_response(&mut response, false);
    assert_eq!(
      response.get(b"x-envoy-decorator-operation"),
      Some(&b"op"[..])
    );
  }

  #[test]
  fn an_ingress_request_naming_the_operation_keeps_it_from_the_response() {
    let mut t = StreamTracing::default();
    let mut request = headers(&[("x-envoy-decorator-operation", "mine")]);
    t.decorate_request(&mut request, false, decorator("op", true), false);
    assert!(!request.contains(b"x-envoy-decorator-operation"));
    let mut response = HeaderMap::new();
    t.decorate_response(&mut response, false);
    assert!(!response.contains(b"x-envoy-decorator-operation"));
  }

  #[test]
  fn egress_requests_carry_the_decorated_operation_and_responses_do_not() {
    let mut t = StreamTracing::default();
    let mut request = HeaderMap::new();
    t.decorate_request(&mut request, true, decorator("op", true), false);
    assert_eq!(
      request.get(b"x-envoy-decorator-operation"),
      Some(&b"op"[..])
    );
    let mut response = headers(&[("x-envoy-decorator-operation", "theirs")]);
    t.decorate_response(&mut response, true);
    assert!(!response.contains(b"x-envoy-decorator-operation"));
  }

  #[test]
  fn an_operation_that_is_not_propagated_stays_and_so_does_its_choice() {
    let mut t = StreamTracing::default();
    let mut request = HeaderMap::new();
    t.decorate_request(&mut request, true, decorator("op", false), false);
    assert!(request.is_empty());
    t.decorate_request(&mut request, true, None, false);
    assert!(request.is_empty(), "a later route without one keeps it");
    let mut response = HeaderMap::new();
    t.decorate_response(&mut response, false);
    assert!(response.is_empty());
  }

  #[test]
  fn runtime_overrides_the_sampling_as_percentages() {
    use crate::runtime::tests::{with_values, Value};
    let decided = |values: &[(&str, Value)], extra: &[(&str, &str)]| {
      with_values(values, || {
        let mut h = headers(&[("x-request-id", ID)]);
        for (k, v) in extra {
          h.add(k.as_bytes(), v.as_bytes());
        }
        decide_with(&mut h, &config(), None)
      })
    };
    assert_eq!(
      decided(&[("tracing.random_sampling", Value::Int(0))], &[]),
      Reason::NotTraceable
    );
    assert_eq!(
      decided(
        &[("tracing.global_enabled", Value::Int(0))],
        &[("x-envoy-force-trace", "1")]
      ),
      Reason::NotTraceable
    );
    assert_eq!(
      decided(
        &[
          ("tracing.client_enabled", Value::Int(0)),
          ("tracing.random_sampling", Value::Int(0))
        ],
        &[("x-client-trace-id", "c")]
      ),
      Reason::NotTraceable
    );
    let none = TracingConfig {
      sampling: Sampling {
        random: fraction(0, 100),
        ..Sampling::default()
      },
      ..config()
    };
    with_values(&[("tracing.random_sampling", Value::Int(101))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(
        decide_with(&mut h, &none, None),
        Reason::Sampling,
        "over 100 always samples"
      );
    });
    // 0x12345678 % 10000 is 9896.
    with_values(&[("tracing.random_sampling", Value::Int(99))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(decide_with(&mut h, &config(), None), Reason::Sampling);
    });
    with_values(&[("tracing.random_sampling", Value::Int(98))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(
        decide_with(&mut h, &config(), None),
        Reason::Sampling,
        "a percentage compares the value modulo 100: 96 < 98"
      );
    });
    with_values(&[("tracing.random_sampling", Value::Int(96))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(decide_with(&mut h, &config(), None), Reason::NotTraceable);
    });
  }

  #[test]
  fn a_configured_operation_leaves_the_headers_alone() {
    let mut t = StreamTracing::default();
    let mut request = headers(&[("x-envoy-decorator-operation", "mine")]);
    t.decorate_request(&mut request, false, decorator("op", true), true);
    assert!(request.contains(b"x-envoy-decorator-operation"));
    let mut response = headers(&[("x-envoy-decorator-operation", "theirs")]);
    t.decorate_response(&mut response, true);
    assert!(response.contains(b"x-envoy-decorator-operation"));
  }
}
