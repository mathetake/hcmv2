//! Envoy's kill request filter (`envoy.filters.http.kill_request`): crashes Envoy when a request,
//! or with `direction: RESPONSE` a response, has the kill request header set to true, with the
//! configured probability.

use crate::filter::{FilterCallbacks, HeaderKind, HeadersStatus, HttpFilter, HttpFilterFactory};
use crate::headers::HeaderMap;
use crate::router::RouteConfig;
use envoy_proxy_dynamic_modules_rust_sdk::envoy_log_critical;
use envoy_types::pb::envoy::extensions::filters::http::kill_request::v3::KillRequest;
use envoy_types::pb::envoy::r#type::v3::fractional_percent::DenominatorType;
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.kill_request.v3.KillRequest";

/// `KillRequestHeaders::KillRequest`.
const DEFAULT_HEADER: &str = "x-envoy-kill-request";

/// `KillSettings`: what a route's configuration changes, the probability and the direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settings {
  /// The probability as `numerator / denominator`.
  probability: (u64, u64),
  /// Whether the header is looked for in the response rather than the request.
  response: bool,
}

/// A validation error as Envoy reports it.
fn invalid(field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed (KillRequestValidationError.{field}: {reason})")
}

fn settings(k: &KillRequest) -> Result<Settings, String> {
  let probability = match &k.probability {
    None => (0, 100),
    Some(p) => {
      if DenominatorType::try_from(p.denominator).is_err() {
        return Err(invalid(
          "Probability",
          "embedded message failed validation | caused by \
           FractionalPercentValidationError.Denominator: value must be one of the defined enum \
           values",
        ));
      }
      crate::router::fractional_percent(p)
    },
  };
  let response = match k.direction {
    0 => false,
    1 => true,
    _ => {
      return Err(invalid(
        "Direction",
        "value must be one of the defined enum values",
      ))
    },
  };
  if k
    .kill_request_header
    .bytes()
    .any(|b| matches!(b, 0 | b'\n' | b'\r'))
  {
    return Err(invalid(
      "KillRequestHeader",
      "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
    ));
  }
  Ok(Settings {
    probability,
    response,
  })
}

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let k = KillRequest::decode(config).map_err(|e| e.to_string())?;
  let settings = settings(&k)?;
  let header = match k.kill_request_header.as_str() {
    "" => DEFAULT_HEADER.to_string(),
    name => name.to_ascii_lowercase(),
  };
  Ok(Box::new(Factory(Arc::new(Config {
    header: header.into_bytes(),
    settings,
    random: || uuid::Uuid::new_v4().as_u64_pair().0,
    kill,
  }))))
}

/// A route's configuration is a whole `KillRequest`, of which its header is not read.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let k = KillRequest::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(settings(&k)?))
}

/// `RELEASE_ASSERT(false, ...)`.
fn kill() {
  envoy_log_critical!("assert failure: false. Details: KillRequestFilter is crashing Envoy!!!");
  std::process::abort();
}

struct Config {
  header: Vec<u8>,
  settings: Settings,
  random: fn() -> u64,
  kill: fn(),
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      probability: self.0.settings.probability,
      config: self.0.clone(),
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The probability the response is checked with too: a route's, once a request has the header
  /// and a route's configuration, as Envoy copies it into the filter's.
  probability: (u64, u64),
}

impl Filter {
  /// `isKillRequest`: the first value of the header is true, as `absl::SimpleAtob` reads it.
  fn is_kill_request(&self, h: &HeaderMap) -> bool {
    h.get(&self.config.header).is_some_and(|v| {
      matches!(
        &v.to_ascii_lowercase()[..],
        b"true" | b"t" | b"yes" | b"y" | b"1"
      )
    })
  }

  /// `ProtobufPercentHelper::evaluateFractionalPercent`.
  fn enabled(&self) -> bool {
    let (numerator, denominator) = self.probability;
    (self.config.random)() % denominator < numerator
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    if !cb
      .headers_mut(HeaderKind::RequestHeaders)
      .is_some_and(|h| self.is_kill_request(h))
    {
      return HeadersStatus::Continue;
    }
    let mut request = !self.config.settings.response;
    if let Some(route) = cb.route_config() {
      if let Some(s) = route.downcast_ref::<Settings>() {
        request = !s.response;
        self.probability = s.probability;
      }
    }
    if request && self.enabled() {
      (self.config.kill)();
    }
    HeadersStatus::Continue
  }

  /// A route's direction is not read here, as in Envoy.
  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    if !self.config.settings.response {
      return HeadersStatus::Continue;
    }
    if cb
      .headers_mut(HeaderKind::ResponseHeaders)
      .is_some_and(|h| self.is_kill_request(h))
      && self.enabled()
    {
      (self.config.kill)();
    }
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filters::testing::FakeCallbacks;
  use envoy_types::pb::envoy::r#type::v3::FractionalPercent;
  use std::cell::Cell;

  thread_local! {
    static KILLED: Cell<u32> = const { Cell::new(0) };
    static RANDOM: Cell<u64> = const { Cell::new(0) };
  }

  fn count_kill() {
    KILLED.with(|k| k.set(k.get() + 1));
  }

  fn random() -> u64 {
    RANDOM.with(Cell::get)
  }

  fn killed() -> u32 {
    KILLED.with(|k| k.replace(0))
  }

  /// A configuration with a probability of `numerator` over `denominator`, a direction and a
  /// header.
  fn kr(probability: Option<(u32, i32)>, direction: i32, header: &str) -> KillRequest {
    let mut k = KillRequest::default();
    if let Some((numerator, denominator)) = probability {
      let mut p = FractionalPercent::default();
      p.numerator = numerator;
      p.denominator = denominator;
      k.probability = Some(p);
    }
    k.direction = direction;
    k.kill_request_header = header.to_string();
    k
  }

  const HUNDRED: i32 = DenominatorType::Hundred as i32;
  const TEN_THOUSAND: i32 = DenominatorType::TenThousand as i32;

  /// Always kills, in the request.
  fn always() -> KillRequest {
    kr(Some((100, HUNDRED)), 0, "")
  }

  fn filter(k: &KillRequest) -> Box<dyn HttpFilter> {
    let settings = settings(k).unwrap();
    let header = match k.kill_request_header.as_str() {
      "" => DEFAULT_HEADER.to_string(),
      name => name.to_ascii_lowercase(),
    };
    Box::new(Filter {
      probability: settings.probability,
      config: Arc::new(Config {
        header: header.into_bytes(),
        settings,
        random,
        kill: count_kill,
      }),
    })
  }

  fn route(k: &KillRequest) -> RouteConfig {
    Arc::new(settings(k).unwrap())
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn kill_header() -> HeaderMap {
    headers(&[("x-envoy-kill-request", "true")])
  }

  fn request(f: &mut dyn HttpFilter, h: HeaderMap, route: Option<RouteConfig>) {
    let mut cb = FakeCallbacks {
      request_headers: Some(h),
      route,
      ..Default::default()
    };
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  }

  fn response(f: &mut dyn HttpFilter, h: HeaderMap) {
    let mut cb = FakeCallbacks {
      response_headers: Some(h),
      ..Default::default()
    };
    assert_eq!(
      f.on_response_headers(&mut cb, true),
      HeadersStatus::Continue
    );
  }

  #[test]
  fn kills_a_request_with_the_header_set_to_true() {
    for value in ["true", "TRUE", "t", "Yes", "y", "1"] {
      let mut f = filter(&always());
      request(&mut *f, headers(&[("x-envoy-kill-request", value)]), None);
      assert_eq!(killed(), 1, "{value}");
    }
  }

  #[test]
  fn spares_a_request_whose_header_is_not_true() {
    for value in ["false", "0", "no", "", "maybe", " true", "true "] {
      let mut f = filter(&always());
      request(&mut *f, headers(&[("x-envoy-kill-request", value)]), None);
      assert_eq!(killed(), 0, "{value}");
    }
    let mut f = filter(&always());
    request(&mut *f, headers(&[("x-other", "true")]), None);
    assert_eq!(killed(), 0);
  }

  #[test]
  fn reads_only_the_first_value_of_the_header() {
    let mut f = filter(&always());
    let h = headers(&[
      ("x-envoy-kill-request", "false"),
      ("x-envoy-kill-request", "true"),
    ]);
    request(&mut *f, h, None);
    assert_eq!(killed(), 0);
    let mut f = filter(&always());
    let h = headers(&[
      ("x-envoy-kill-request", "true"),
      ("x-envoy-kill-request", "false"),
    ]);
    request(&mut *f, h, None);
    assert_eq!(killed(), 1);
  }

  #[test]
  fn kills_with_the_probability() {
    let k = kr(Some((30, TEN_THOUSAND)), 0, "");
    for (random, expected) in [(29, 1), (30, 0), (10_029, 1), (10_030, 0)] {
      RANDOM.with(|r| r.set(random));
      let mut f = filter(&k);
      request(&mut *f, kill_header(), None);
      assert_eq!(killed(), expected, "{random}");
    }
    RANDOM.with(|r| r.set(0));
    // No probability is 0%.
    let mut f = filter(&KillRequest::default());
    request(&mut *f, kill_header(), None);
    assert_eq!(killed(), 0);
  }

  #[test]
  fn looks_for_a_configured_header() {
    let mut f = filter(&kr(Some((100, HUNDRED)), 0, "X-Kill"));
    request(&mut *f, kill_header(), None);
    assert_eq!(killed(), 0);
    request(&mut *f, headers(&[("x-kill", "true")]), None);
    assert_eq!(killed(), 1);
  }

  #[test]
  fn kills_a_response_with_the_header_only_for_the_response_direction() {
    let mut f = filter(&always());
    response(&mut *f, kill_header());
    assert_eq!(killed(), 0);
    let mut f = filter(&kr(Some((100, HUNDRED)), 1, ""));
    request(&mut *f, kill_header(), None);
    assert_eq!(killed(), 0);
    response(&mut *f, kill_header());
    assert_eq!(killed(), 1);
  }

  #[test]
  fn a_route_changes_the_direction_and_the_probability_of_a_kill_request() {
    // The route's direction keeps the request from killing.
    let mut f = filter(&always());
    request(
      &mut *f,
      kill_header(),
      Some(route(&kr(Some((100, HUNDRED)), 1, ""))),
    );
    assert_eq!(killed(), 0);
    // The route's probability is the request's.
    let mut f = filter(&always());
    request(&mut *f, kill_header(), Some(route(&KillRequest::default())));
    assert_eq!(killed(), 0);
    // A route's request direction kills where the filter's is the response's.
    let mut f = filter(&kr(Some((100, HUNDRED)), 1, ""));
    request(&mut *f, kill_header(), Some(route(&always())));
    assert_eq!(killed(), 1);
  }

  #[test]
  fn the_response_takes_the_route_probability_only_after_a_kill_request() {
    let k = kr(Some((100, HUNDRED)), 1, "");
    let never = route(&kr(None, 1, ""));
    // The request has no header: the filter's probability stays.
    let mut f = filter(&k);
    request(&mut *f, headers(&[]), Some(never.clone()));
    response(&mut *f, kill_header());
    assert_eq!(killed(), 1);
    // The request has it: the route's 0% is the response's too.
    let mut f = filter(&k);
    request(&mut *f, kill_header(), Some(never));
    response(&mut *f, kill_header());
    assert_eq!(killed(), 0);
  }

  #[test]
  fn rejects_what_envoy_rejects() {
    let err = |k: KillRequest| settings(&k).unwrap_err();
    assert_eq!(
      err(kr(None, 2, "")),
      "Proto constraint validation failed (KillRequestValidationError.Direction: value must be \
       one of the defined enum values)"
    );
    assert!(err(kr(None, 0, "x\nkill")).contains("KillRequestHeader: value does not match regex"));
    assert!(
      err(kr(Some((1, 7)), 0, "")).contains("Probability: embedded message failed validation")
    );
    assert!(new_factory(b"\xff").is_err());
    assert!(new_route_config(b"\xff").is_err());
  }
}
