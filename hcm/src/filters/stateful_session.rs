//! Envoy's stateful session filter (`envoy.filters.http.stateful_session`): a request that names
//! the host its session is on, in a cookie or a header, goes to that host, and a response tells
//! the client the host it came from.

use crate::filter::{FilterCallbacks, HeaderKind, HeadersStatus, HttpFilter, HttpFilterFactory};
use crate::filters::{decode_without_padding, FactoryContext};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::response_flags::ResponseFlag;
use crate::router::hash::set_cookie;
use crate::router::matcher::cookies;
use crate::router::RouteConfig;
use base64::Engine;
use envoy_types::pb::envoy::extensions::filters::http::stateful_session::v3 as filter_proto;
use envoy_types::pb::envoy::extensions::http::stateful_session::cookie::v3::CookieBasedSessionState;
use envoy_types::pb::envoy::extensions::http::stateful_session::envelope::v3::EnvelopeSessionState;
use envoy_types::pb::envoy::extensions::http::stateful_session::header::v3::HeaderBasedSessionState;
use filter_proto::stateful_session_per_route::Override;
use filter_proto::{StatefulSession, StatefulSessionPerRoute};
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSession";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.stateful_session.v3.StatefulSessionPerRoute";

const COOKIE: &str = "envoy.extensions.http.stateful_session.cookie.v3.CookieBasedSessionState";
const HEADER: &str = "envoy.extensions.http.stateful_session.header.v3.HeaderBasedSessionState";
const ENVELOPE: &str = "envoy.extensions.http.stateful_session.envelope.v3.EnvelopeSessionState";

/// What marks the upstream's own value in an envelope.
const UPSTREAM_VALUE: &[u8] = b"UV:";

/// The most bytes the name or the value of a cookie's attribute may have.
const MAX_ATTRIBUTE: usize = 16384;

/// `envoy.Cookie`: what a session's cookie holds, base64-encoded.
#[derive(Clone, PartialEq, Message)]
struct CookieValue {
  #[prost(string, tag = "1")]
  address: String,
  /// When the cookie expires, in seconds since the epoch; 0 for never.
  #[prost(uint64, tag = "2")]
  expires: u64,
}

/// `Base64::decode`: nothing unless the text is padded to whole groups of four.
fn decode(v: &[u8]) -> Vec<u8> {
  if !v.len().is_multiple_of(4) {
    return Vec::new();
  }
  decode_without_padding(v).unwrap_or_default()
}

fn encode(v: &[u8]) -> String {
  base64::engine::general_purpose::STANDARD.encode(v)
}

/// A session's cookie, as `CookieBasedSessionStateFactory` has it.
#[derive(Debug, PartialEq, Eq)]
struct Cookie {
  name: String,
  ttl_s: i64,
  path: String,
  attributes: Vec<(String, String)>,
}

impl Cookie {
  /// `requestPathMatch`: the cookie's path is the request's, or is above it.
  fn path_matches(&self, request: &[u8]) -> bool {
    let path = self.path.as_bytes();
    if path.is_empty() || path == b"/" {
      return true;
    }
    let Some(rest) = request.strip_prefix(path) else {
      return false;
    };
    path.ends_with(b"/") || matches!(rest.first(), None | Some(b'/' | b'?' | b'#'))
  }

  /// `parseAddress`: the address in the cookie, unless the cookie expired. A cookie that is not
  /// an `envoy.Cookie` is the address itself.
  fn address(&self, h: &HeaderMap, now_s: u64) -> Option<Vec<u8>> {
    let (_, value) = cookies(h)
      .into_iter()
      .find(|(k, _)| *k == self.name.as_bytes())?;
    if value.is_empty() {
      return None;
    }
    let decoded = decode(value);
    let address = match CookieValue::decode(&decoded[..]) {
      Ok(c) if c.expires != 0 && now_s > c.expires => return None,
      Ok(c) => c.address.into_bytes(),
      Err(_) => decoded,
    };
    Some(address).filter(|a| !a.is_empty())
  }

  /// The `set-cookie` that names `host`.
  fn set_cookie(&self, host: &str, now_s: u64) -> Vec<u8> {
    let value = CookieValue {
      address: host.to_string(),
      expires: if self.ttl_s == 0 {
        0
      } else {
        now_s.saturating_add_signed(self.ttl_s)
      },
    };
    set_cookie(
      &self.name,
      &encode(&value.encode_to_vec()),
      &self.path,
      self.ttl_s,
      &self.attributes,
    )
  }
}

/// `SessionStateFactory`: where a session's host is kept.
#[derive(Debug, PartialEq, Eq)]
enum State {
  Cookie(Cookie),
  /// A header, by its lowercase name, with the base64 of the address.
  Header(Vec<u8>),
  /// A header of the upstream's own, by its lowercase name, that the address is put around.
  Envelope(Vec<u8>),
}

fn failed(cause: &str) -> String {
  format!("Proto constraint validation failed ({cause})")
}

const MIN_LEN: &str = "value length must be at least 1 characters";

impl State {
  /// The session state of the extension `name`, whose configuration `any` is.
  fn new(name: &str, any: &envoy_types::pb::google::protobuf::Any) -> Result<Self, String> {
    let expected = match name {
      "envoy.http.stateful_session.cookie" => COOKIE,
      "envoy.http.stateful_session.header" => HEADER,
      "envoy.http.stateful_session.envelope" => ENVELOPE,
      _ => {
        return Err(format!(
          "Didn't find a registered implementation for name: '{name}'"
        ))
      },
    };
    if any.type_url.rsplit('/').next() != Some(expected) {
      return Err(format!(
        "Unable to unpack as {expected}: [{}]",
        any.type_url
      ));
    }
    let unpack = |e: prost::DecodeError| format!("Unable to unpack as {expected}: {e}");
    match expected {
      COOKIE => {
        let c = CookieBasedSessionState::decode(&any.value[..]).map_err(unpack)?;
        Self::cookie(c)
      },
      HEADER => {
        let c = HeaderBasedSessionState::decode(&any.value[..]).map_err(unpack)?;
        if c.name.is_empty() {
          return Err(failed(&format!(
            "HeaderBasedSessionStateValidationError.Name: {MIN_LEN}"
          )));
        }
        Ok(Self::Header(c.name.to_ascii_lowercase().into_bytes()))
      },
      _ => {
        let c = EnvelopeSessionState::decode(&any.value[..]).map_err(unpack)?;
        let Some(header) = c.header else {
          return Err(failed(
            "EnvelopeSessionStateValidationError.Header: value is required",
          ));
        };
        if header.name.is_empty() {
          return Err(failed(&format!(
            "EnvelopeSessionStateValidationError.Header: embedded message failed validation | \
             caused by HeaderValidationError.Name: {MIN_LEN}"
          )));
        }
        Ok(Self::Envelope(
          header.name.to_ascii_lowercase().into_bytes(),
        ))
      },
    }
  }

  fn cookie(c: CookieBasedSessionState) -> Result<Self, String> {
    let Some(cookie) = c.cookie else {
      return Err(failed(
        "CookieBasedSessionStateValidationError.Cookie: value is required",
      ));
    };
    let embedded = |cause: String| {
      failed(&format!(
        "CookieBasedSessionStateValidationError.Cookie: embedded message failed validation | \
         caused by {cause}"
      ))
    };
    if cookie.name.is_empty() {
      return Err(embedded(format!("CookieValidationError.Name: {MIN_LEN}")));
    }
    if cookie
      .ttl
      .as_ref()
      .is_some_and(|t| t.seconds < 0 || t.nanos < 0)
    {
      return Err("Invalid duration: Expected positive duration".to_string());
    }
    for (i, a) in cookie.attributes.iter().enumerate() {
      let attribute = |field: &str, reason: &str| {
        embedded(format!(
          "CookieValidationError.Attributes[{i}]: embedded message failed validation | caused by \
           CookieAttributeValidationError.{field}: {reason}"
        ))
      };
      if a.name.is_empty() {
        return Err(attribute("Name", MIN_LEN));
      }
      for (field, value) in [("Name", &a.name), ("Value", &a.value)] {
        if value.len() > MAX_ATTRIBUTE {
          return Err(attribute(field, "value length must be at most 16384 bytes"));
        }
        if value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
          return Err(attribute(
            field,
            "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
          ));
        }
      }
    }
    Ok(Self::Cookie(Cookie {
      name: cookie.name,
      ttl_s: cookie.ttl.map_or(0, |t| t.seconds),
      path: cookie.path,
      attributes: cookie
        .attributes
        .into_iter()
        .map(|a| (a.name, a.value))
        .collect(),
    }))
  }

  /// `SessionStateFactory::create`: the session of a request, with the address of its host if
  /// the request names one. Nothing for a request the state is not for.
  fn session(&self, h: &mut HeaderMap, now_s: u64) -> Option<Option<Vec<u8>>> {
    match self {
      Self::Cookie(c) => c
        .path_matches(h.get(b":path").unwrap_or_default())
        .then(|| c.address(h, now_s)),
      Self::Header(name) => Some(h.get(name).map(decode).filter(|a| !a.is_empty())),
      Self::Envelope(name) => Some(Self::open_envelope(name, h)),
    }
  }

  /// `EnvelopeSessionStateFactory::parseAddress`: the address in the envelope, which the
  /// upstream's own value takes the place of. An envelope without that value is left as it is.
  fn open_envelope(name: &[u8], h: &mut HeaderMap) -> Option<Vec<u8>> {
    let mut parts = h.get(name)?.split(|&b| b == b';').filter(|p| !p.is_empty());
    let host = decode(parts.next()?);
    let value = parts
      .find_map(|p| p.strip_prefix(UPSTREAM_VALUE))
      .map(decode)
      .filter(|v| !v.is_empty())?;
    h.set(name, &value);
    Some(host).filter(|a| !a.is_empty())
  }

  /// `SessionState::onUpdate`: tells the client that the response came from `host`, and whether
  /// that is another host than the one its request named.
  fn update(&self, address: Option<&[u8]>, host: &str, h: &mut HeaderMap, now_s: u64) -> bool {
    let changed = address != Some(host.as_bytes());
    match self {
      Self::Cookie(c) => {
        if changed {
          h.add(b"set-cookie", &c.set_cookie(host, now_s));
        }
      },
      Self::Header(name) => {
        if changed {
          h.set(name, encode(host.as_bytes()).as_bytes());
        }
      },
      Self::Envelope(name) => {
        // Only a response with the upstream's own value, once, gets an envelope.
        let [value] = h.get_all(name)[..] else {
          return false;
        };
        let envelope = format!("{};UV:{}", encode(host.as_bytes()), encode(value));
        h.set(name, envelope.as_bytes());
      },
    }
    changed
  }
}

/// `StatefulSessionFilterStats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stats {
  routed: Counter,
  failed_open: Counter,
  failed_closed: Counter,
  no_session: Counter,
}

/// `StatefulSessionConfig`.
#[derive(Debug)]
struct Config {
  /// None for a filter that keeps no sessions.
  state: Option<State>,
  strict: bool,
  /// None for a filter without a `stat_prefix`.
  stats: Option<Stats>,
}

impl Config {
  /// The configuration `c`, the filter's or a route's, whose counters `counter` defines by their
  /// names after the scope's prefix.
  fn new(c: &StatefulSession, counter: impl Fn(&str) -> Counter) -> Result<Self, String> {
    let state = match &c.session_state {
      None => None,
      Some(s) => {
        let embedded = |field: &str, reason: &str| {
          failed(&format!(
            "StatefulSessionValidationError.SessionState: embedded message failed validation | \
             caused by TypedExtensionConfigValidationError.{field}: {reason}"
          ))
        };
        if s.name.is_empty() {
          return Err(embedded("Name", MIN_LEN));
        }
        let Some(any) = &s.typed_config else {
          return Err(embedded("TypedConfig", "value is required"));
        };
        Some(State::new(&s.name, any)?)
      },
    };
    // A host that is none of the cluster's gets the cluster's own reply, with its status.
    if c.strict && !matches!(c.status_on_strict_destination_not_found, 0 | 503) {
      return Err(
        "status_on_strict_destination_not_found is not supported: only 503 is".to_string(),
      );
    }
    let stats = (!c.stat_prefix.is_empty()).then(|| {
      let counter = |name: &str| counter(&format!("stateful_session.{}.{name}", c.stat_prefix));
      Stats {
        routed: counter("routed"),
        failed_open: counter("failed_open"),
        failed_closed: counter("failed_closed"),
        no_session: counter("no_session"),
      }
    });
    Ok(Self {
      state,
      strict: c.strict,
      stats,
    })
  }
}

/// `PerRouteStatefulSession`.
#[derive(Debug)]
enum RouteSession {
  Disabled,
  Config(Arc<Config>),
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = StatefulSession::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config::new(&c, |name| {
    ctx.counter(name)
  })?))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = StatefulSessionPerRoute::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(match c.r#override {
    Some(Override::Disabled(true)) => RouteSession::Disabled,
    Some(Override::Disabled(false)) => {
      return Err(failed(
        "StatefulSessionPerRouteValidationError.Disabled: value must equal true",
      ))
    },
    // A route's counters are not under the connection manager's prefix.
    Some(Override::StatefulSession(s)) => {
      RouteSession::Config(Arc::new(Config::new(&s, Counter::define)?))
    },
    _ => return Err(failed("field: \"override\", reason: is required")),
  }))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      active: false,
      session: None,
    })
  }
}

struct Filter {
  /// The filter's configuration, or the route's once the request has one.
  config: Arc<Config>,
  /// The route does not disable the filter.
  active: bool,
  /// The request's session, with the address of the host it names if it names one.
  session: Option<Option<Vec<u8>>>,
}

fn now_s(cb: &dyn FilterCallbacks) -> u64 {
  cb.stream_info().map_or(0, |i| i.now_ms / 1000)
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let route = cb.route_config();
    match route
      .as_ref()
      .and_then(|r| r.downcast_ref::<RouteSession>())
    {
      Some(RouteSession::Disabled) => return HeadersStatus::Continue,
      Some(RouteSession::Config(c)) => self.config = c.clone(),
      None => {},
    }
    self.active = true;
    let now_s = now_s(cb);
    let Some(state) = &self.config.state else {
      return HeadersStatus::Continue;
    };
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    self.session = state.session(h, now_s);
    if let Some(Some(address)) = &self.session {
      cb.set_upstream_override_host(&String::from_utf8_lossy(address), self.config.strict);
    }
    HeadersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let c = &*self.config;
    let info = cb.stream_info();
    let host = info
      .as_ref()
      .and_then(|i| i.upstream_host)
      .map(|h| h.address().to_string());
    let no_healthy_upstream = info
      .as_ref()
      .and_then(|i| i.response_flags)
      .is_some_and(|f| f.has(ResponseFlag::NoHealthyUpstream));
    let (Some(address), Some(state)) = (&self.session, &c.state) else {
      // A request that reached a host without a session.
      if self.active && host.is_some() {
        if let Some(s) = &c.stats {
          s.no_session.inc();
        }
      }
      return HeadersStatus::Continue;
    };
    let Some(host) = host else {
      if no_healthy_upstream && c.strict {
        if let Some(s) = &c.stats {
          s.failed_closed.inc();
        }
      }
      return HeadersStatus::Continue;
    };
    let now_s = now_s(cb);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    let changed = state.update(address.as_deref(), &host, h, now_s);
    if let Some(s) = &c.stats {
      // Another host than the request named is one the load balancer fell back to.
      match (changed, c.strict) {
        (false, _) => s.routed.inc(),
        (true, false) => s.failed_open.inc(),
        (true, true) => {},
      }
    }
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;
  use crate::filters::testing::FakeCallbacks;
  use crate::format::UpstreamHost;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
  use envoy_types::pb::envoy::extensions::http::stateful_session::envelope::v3 as envelope;
  use envoy_types::pb::envoy::r#type::http::v3::{Cookie as CookieProto, CookieAttribute};
  use envoy_types::pb::google::protobuf::{Any, Duration};

  const CTX: FactoryContext = FactoryContext {
    stat_prefix: "ingress",
    filter_name: "sessions",
    local_cluster: "",
  };

  /// The wall clock of the tests, in seconds.
  const NOW_S: u64 = 1_700_000_000;
  const HOST: &str = "10.0.0.1:80";
  const OTHER: &str = "10.0.0.2:80";

  fn packed(type_name: &str, value: Vec<u8>) -> Any {
    with(|a: &mut Any| {
      a.type_url = format!("type.googleapis.com/{type_name}");
      a.value = value;
    })
  }

  fn duration(seconds: i64, nanos: i32) -> Duration {
    with(|d: &mut Duration| {
      d.seconds = seconds;
      d.nanos = nanos;
    })
  }

  fn attribute(name: impl Into<String>, value: impl Into<String>) -> CookieAttribute {
    with(|a: &mut CookieAttribute| {
      a.name = name.into();
      a.value = value.into();
    })
  }

  fn any(type_name: &str, m: &impl Message) -> Option<Any> {
    Some(packed(type_name, m.encode_to_vec()))
  }

  fn extension(name: &str, typed_config: Option<Any>) -> Option<TypedExtensionConfig> {
    Some(with(|c: &mut TypedExtensionConfig| {
      c.name = name.to_string();
      c.typed_config = typed_config;
    }))
  }

  fn cookie_state(f: impl FnOnce(&mut CookieProto)) -> Option<TypedExtensionConfig> {
    let c = with(|c: &mut CookieBasedSessionState| {
      c.cookie = Some(with(|c: &mut CookieProto| {
        c.name = "session".to_string();
        f(c);
      }))
    });
    extension("envoy.http.stateful_session.cookie", any(COOKIE, &c))
  }

  fn header_state(name: &str) -> Option<TypedExtensionConfig> {
    let c = with(|c: &mut HeaderBasedSessionState| c.name = name.to_string());
    extension("envoy.http.stateful_session.header", any(HEADER, &c))
  }

  fn envelope_state(name: &str) -> Option<TypedExtensionConfig> {
    let c = with(|c: &mut EnvelopeSessionState| {
      c.header = Some(with(|h: &mut envelope::envelope_session_state::Header| {
        h.name = name.to_string()
      }))
    });
    extension("envoy.http.stateful_session.envelope", any(ENVELOPE, &c))
  }

  fn config(state: Option<TypedExtensionConfig>, f: impl FnOnce(&mut StatefulSession)) -> Vec<u8> {
    with(|c: &mut StatefulSession| {
      c.session_state = state;
      c.stat_prefix = "s".to_string();
      f(c);
    })
    .encode_to_vec()
  }

  /// The value of a cookie that names `address`.
  fn cookie_of(address: &str, expires: u64) -> String {
    encode(
      &CookieValue {
        address: address.to_string(),
        expires,
      }
      .encode_to_vec(),
    )
  }

  struct Harness {
    factory: Box<dyn HttpFilterFactory>,
    env: FakeConfigEnv,
    conn: FakeConnection,
  }

  /// What the filter did with a request and its response.
  #[derive(Debug, Default, PartialEq, Eq)]
  struct Outcome {
    /// The host the request was to go to, and whether to no other.
    override_host: Option<(String, bool)>,
    /// The response headers the filter added or changed.
    response: Vec<(String, String)>,
    /// The counter the filter incremented, by the last part of its name.
    stat: Option<String>,
  }

  fn outcome(
    override_host: Option<(&str, bool)>,
    response: &[(&str, &str)],
    stat: &str,
  ) -> Outcome {
    Outcome {
      override_host: override_host.map(|(h, s)| (h.to_string(), s)),
      response: response
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
      stat: Some(stat.to_string()).filter(|s| !s.is_empty()),
    }
  }

  impl Harness {
    fn new(config: Vec<u8>) -> Self {
      let mut env = FakeConfigEnv::default();
      let factory = scoped(&mut env, || new_factory(&CTX, &config)).unwrap();
      Self {
        factory,
        env,
        conn: FakeConnection::default(),
      }
    }

    /// A request with `headers` on `route`, whose response, with the headers `response`, comes
    /// from `host`, or is a reply with the response flag `flag` if there is none.
    fn exchange(
      &mut self,
      route: Option<&RouteConfig>,
      headers: &[(&str, &str)],
      host: Option<&str>,
      response: &[(&str, &str)],
    ) -> (Outcome, FakeCallbacks) {
      let mut cb = FakeCallbacks::with_request(headers);
      cb.now_ms = NOW_S * 1000 + 999;
      cb.route = route.cloned();
      let mut filter = self.factory.create();
      let conn = &mut self.conn;
      crate::downstream::scoped(conn, || {
        assert_eq!(
          filter.on_request_headers(&mut cb, true),
          HeadersStatus::Continue
        );
        let mut h = HeaderMap::new();
        for (k, v) in response {
          h.add(k.as_bytes(), v.as_bytes());
        }
        cb.response_headers = Some(h);
        match host {
          Some(host) => {
            cb.upstream_host = Some(UpstreamHost::new(host.to_string(), String::new(), 1))
          },
          None => cb.response_flags.set(ResponseFlag::NoHealthyUpstream),
        }
        assert_eq!(
          filter.on_response_headers(&mut cb, true),
          HeadersStatus::Continue
        );
      });
      let counted: Vec<_> = std::mem::take(&mut self.conn.metrics)
        .iter()
        .map(|(id, _)| self.env.defined[id - 10].1.clone())
        .collect();
      assert!(counted.len() <= 1, "{counted:?}");
      let added = cb
        .response_headers
        .as_ref()
        .unwrap()
        .iter()
        .map(|(k, v)| {
          (
            String::from_utf8(k.to_vec()).unwrap(),
            String::from_utf8(v.to_vec()).unwrap(),
          )
        })
        .filter(|(k, v)| !response.contains(&(k.as_str(), v.as_str())))
        .collect();
      let outcome = Outcome {
        override_host: cb.override_host.clone(),
        response: added,
        stat: counted.first().map(|name| {
          name
            .strip_prefix("http.ingress.stateful_session.s.")
            .unwrap_or(name)
            .to_string()
        }),
      };
      (outcome, cb)
    }

    fn run(&mut self, headers: &[(&str, &str)], host: Option<&str>) -> Outcome {
      self.exchange(None, headers, host, &[]).0
    }
  }

  #[test]
  fn a_cookie_names_the_host_of_a_session() {
    let mut h = Harness::new(config(cookie_state(|_| {}), |_| {}));
    let set = format!("session=\"{}\"; HttpOnly", cookie_of(HOST, 0));
    // A request without a session gets the cookie of the host it went to.
    assert_eq!(
      h.run(&[(":path", "/")], Some(HOST)),
      outcome(None, &[("set-cookie", &set)], "failed_open")
    );
    // A request with it goes to its host, and gets no cookie again.
    let cookie = format!("a=b; session={}; session=other", cookie_of(HOST, 0));
    assert_eq!(
      h.run(&[(":path", "/"), ("cookie", &cookie)], Some(HOST)),
      outcome(Some((HOST, false)), &[], "routed")
    );
    // One that went to another host gets that host's cookie.
    let other = format!("session=\"{}\"; HttpOnly", cookie_of(OTHER, 0));
    assert_eq!(
      h.run(&[(":path", "/"), ("cookie", &cookie)], Some(OTHER)),
      outcome(
        Some((HOST, false)),
        &[("set-cookie", &other)],
        "failed_open"
      )
    );
    // A reply that came from no host changes nothing.
    assert_eq!(
      h.run(&[(":path", "/"), ("cookie", &cookie)], None),
      outcome(Some((HOST, false)), &[], "")
    );
    // The cookie is added to the response's own.
    let (o, cb) = h.exchange(None, &[], Some(HOST), &[("set-cookie", "a=b")]);
    assert_eq!(o, outcome(None, &[("set-cookie", &set)], "failed_open"));
    assert_eq!(cb.response_headers.unwrap().count(b"set-cookie"), 2);
  }

  #[test]
  fn cookies_are_read_as_envoy_reads_them() {
    let mut h = Harness::new(config(cookie_state(|_| {}), |_| {}));
    let mut named = |value: &str| {
      h.run(&[("cookie", &format!("session={value}"))], None)
        .override_host
        .map(|(host, _)| host)
    };
    assert_eq!(named(&cookie_of(HOST, 0)).as_deref(), Some(HOST));
    assert_eq!(
      named(&format!("\"{}\"", cookie_of(HOST, 0))).as_deref(),
      Some(HOST)
    );
    // A cookie that has not expired, and one that has.
    assert_eq!(named(&cookie_of(HOST, NOW_S)).as_deref(), Some(HOST));
    assert_eq!(named(&cookie_of(HOST, NOW_S + 1)).as_deref(), Some(HOST));
    assert_eq!(named(&cookie_of(HOST, NOW_S - 1)), None);
    assert_eq!(named(&cookie_of("", 0)), None);
    assert_eq!(named(""), None);
    // What is no `envoy.Cookie` is the address itself, whatever it is.
    assert_eq!(named(&encode(b"1.2.3.4:80")).as_deref(), Some("1.2.3.4:80"));
    // An address that reads as a cookie of other fields is a cookie without an address.
    assert_eq!(named(&encode(HOST.as_bytes())), None);
    assert_eq!(named(&encode(b"backend")).as_deref(), Some("backend"));
    assert_eq!(
      named(&encode(b"\xff\xfe")).as_deref(),
      Some("\u{fffd}\u{fffd}")
    );
    // What is not base64, or is not padded, is nothing.
    assert_eq!(named("!!!!"), None);
    assert_eq!(named(encode(HOST.as_bytes()).trim_end_matches('=')), None);
    // Fields the cookie does not have are skipped.
    let mut extended = CookieValue {
      address: HOST.to_string(),
      expires: 0,
    }
    .encode_to_vec();
    extended.extend([0x18, 0x01]);
    assert_eq!(named(&encode(&extended)).as_deref(), Some(HOST));
  }

  #[test]
  fn a_cookie_is_for_the_requests_under_its_path() {
    let state = |path: &str| {
      let c = with(|c: &mut CookieProto| {
        c.name = "s".to_string();
        c.path = path.to_string();
      });
      let State::Cookie(c) = State::cookie(with(|s: &mut CookieBasedSessionState| {
        s.cookie = Some(c);
      }))
      .unwrap() else {
        unreachable!()
      };
      c
    };
    for (path, matching, other) in [
      ("", &["/", "/a", ""][..], &[][..]),
      ("/", &["/", "/a", ""], &[]),
      (
        "/a",
        &["/a", "/a/", "/a/b", "/a?x", "/a#f"],
        &["/", "/ab", "/b/a", "/A", ""],
      ),
      ("/a/", &["/a/", "/a/b", "/a/?x"], &["/a", "/a?x", "/ab/"]),
    ] {
      let c = state(path);
      for request in matching {
        assert!(c.path_matches(request.as_bytes()), "{path} {request}");
      }
      for request in other {
        assert!(!c.path_matches(request.as_bytes()), "{path} {request}");
      }
    }
    // A request the cookie is not for has no session: nothing names its host, and it counts as
    // one without a session.
    let mut h = Harness::new(config(
      cookie_state(|c| c.path = "/app".to_string()),
      |_| {},
    ));
    let cookie = format!("session={}", cookie_of(HOST, 0));
    assert_eq!(
      h.run(&[(":path", "/other"), ("cookie", &cookie)], Some(OTHER)),
      outcome(None, &[], "no_session")
    );
    assert_eq!(
      h.run(&[(":path", "/app/x"), ("cookie", &cookie)], Some(HOST)),
      outcome(Some((HOST, false)), &[], "routed")
    );
    assert_eq!(h.run(&[(":path", "/other")], None), outcome(None, &[], ""));
  }

  #[test]
  fn a_cookie_has_its_ttl_path_and_attributes() {
    let mut h = Harness::new(config(
      cookie_state(|c| {
        c.ttl = Some(duration(120, 999_999_999));
        c.path = "/app".to_string();
        c.attributes = vec![
          attribute("SameSite".to_string(), "Strict".to_string()),
          attribute("Secure".to_string(), String::new()),
        ];
      }),
      |_| {},
    ));
    let set = format!(
      "session=\"{}\"; Max-Age=120; Path=/app; SameSite=Strict; Secure; HttpOnly",
      cookie_of(HOST, NOW_S + 120)
    );
    assert_eq!(
      h.run(&[(":path", "/app")], Some(HOST)),
      outcome(None, &[("set-cookie", &set)], "failed_open")
    );
  }

  #[test]
  fn a_header_names_the_host_of_a_session() {
    let mut h = Harness::new(config(header_state("X-Session"), |_| {}));
    let host = encode(HOST.as_bytes());
    assert_eq!(
      h.run(&[], Some(HOST)),
      outcome(None, &[("x-session", &host)], "failed_open")
    );
    assert_eq!(
      h.run(&[("x-session", &host), ("x-session", "other")], Some(HOST)),
      outcome(Some((HOST, false)), &[], "routed")
    );
    // The header takes the place of the response's own.
    let (o, cb) = h.exchange(
      None,
      &[("x-session", &host)],
      Some(OTHER),
      &[("x-session", "a"), ("x-session", "b")],
    );
    let other = encode(OTHER.as_bytes());
    assert_eq!(
      o,
      outcome(Some((HOST, false)), &[("x-session", &other)], "failed_open")
    );
    assert_eq!(cb.response_headers.unwrap().count(b"x-session"), 1);
    // What is not padded base64 names no host.
    for bad in ["", "!!!!", host.trim_end_matches('=')] {
      assert_eq!(
        h.run(&[("x-session", bad)], Some(HOST)),
        outcome(None, &[("x-session", &host)], "failed_open"),
        "{bad}"
      );
    }
    assert_eq!(
      h.run(&[("x-session", &host)], None),
      outcome(Some((HOST, false)), &[], "")
    );
  }

  #[test]
  fn an_envelope_goes_around_a_header_of_the_upstream() {
    let mut h = Harness::new(config(envelope_state("X-Token"), |_| {}));
    let host = encode(HOST.as_bytes());
    let token = encode(b"abc");
    // The upstream gets its own value back, and the client the envelope again.
    let request = format!("{host};UV:{token}");
    let (o, cb) = h.exchange(
      None,
      &[("x-token", &request), ("x-token", "more")],
      Some(HOST),
      &[("x-token", "abc")],
    );
    assert_eq!(
      o,
      outcome(Some((HOST, false)), &[("x-token", &request)], "routed")
    );
    assert_eq!(cb.request_headers.unwrap().get_all(b"x-token"), [b"abc"]);
    // A response from another host names that host.
    let (o, _) = h.exchange(
      None,
      &[("x-token", &request)],
      Some(OTHER),
      &[("x-token", "xyz")],
    );
    let changed = format!("{};UV:{}", encode(OTHER.as_bytes()), encode(b"xyz"));
    assert_eq!(
      o,
      outcome(Some((HOST, false)), &[("x-token", &changed)], "failed_open")
    );
    // A response without the header, or with it twice, is left alone, and counts as routed.
    assert_eq!(
      h.run(&[("x-token", &request)], Some(OTHER)),
      outcome(Some((HOST, false)), &[], "routed")
    );
    let (o, cb) = h.exchange(None, &[], Some(HOST), &[("x-token", "a"), ("x-token", "b")]);
    assert_eq!(o, outcome(None, &[], "routed"));
    assert_eq!(cb.response_headers.unwrap().count(b"x-token"), 2);
    // A request without an envelope has a session without a host.
    let (o, _) = h.exchange(None, &[], Some(HOST), &[("x-token", "abc")]);
    assert_eq!(o, outcome(None, &[("x-token", &request)], "failed_open"));

    let mut opened = |value: &str| {
      let (o, cb) = h.exchange(None, &[("x-token", value)], None, &[]);
      let forwarded = cb
        .request_headers
        .unwrap()
        .get(b"x-token")
        .unwrap()
        .to_vec();
      (
        o.override_host.map(|(host, _)| host),
        String::from_utf8(forwarded).unwrap(),
      )
    };
    let named = |host: &str, value: &str| (Some(host.to_string()), value.to_string());
    // Empty parts are skipped, and the first part that has the upstream's value gives it.
    assert_eq!(
      opened(&format!(";;{host};x;;UV:{token};UV:{}", encode(b"no"))),
      named(HOST, "abc")
    );
    // An envelope without a host still gives the upstream its value.
    assert_eq!(
      opened(&format!("!!!!;UV:{token}")),
      (None, "abc".to_string())
    );
    // One without the upstream's value is left as it is, and names no host.
    for kept in [
      host.clone(),
      format!("{host};UV:"),
      format!("{host};UV:!!!!"),
      format!("{host};uv:{token}"),
      format!("{host}; UV:{token}"),
      format!("UV:{token}"),
      ";".to_string(),
      String::new(),
    ] {
      assert_eq!(opened(&kept), (None, kept.clone()), "{kept}");
    }
  }

  #[test]
  fn a_strict_session_goes_to_no_other_host() {
    let mut h = Harness::new(config(header_state("x-session"), |c| c.strict = true));
    let host = encode(HOST.as_bytes());
    assert_eq!(
      h.run(&[("x-session", &host)], Some(HOST)),
      outcome(Some((HOST, true)), &[], "routed")
    );
    // No host for it is a reply that counts as failed closed.
    assert_eq!(
      h.run(&[("x-session", &host)], None),
      outcome(Some((HOST, true)), &[], "failed_closed")
    );
    // A request whose header names no host has a session all the same: it goes where the load
    // balancer says, and no host for it counts as failed closed too.
    assert_eq!(
      h.run(&[], Some(HOST)),
      outcome(None, &[("x-session", &host)], "")
    );
    assert_eq!(h.run(&[], None), outcome(None, &[], "failed_closed"));
    // A reply for another reason than no healthy host is not counted.
    let mut cb = FakeCallbacks::with_request(&[("x-session", &host)]);
    cb.response_headers = Some(HeaderMap::new());
    let mut filter = h.factory.create();
    crate::downstream::scoped(&mut h.conn, || {
      filter.on_request_headers(&mut cb, true);
      filter.on_response_headers(&mut cb, true);
    });
    assert!(h.conn.metrics.is_empty());
    // The status of a host that is not the cluster's can only be the cluster's own.
    let err = |status: u32, strict: bool| {
      let c = config(header_state("x-session"), |c| {
        c.strict = strict;
        c.status_on_strict_destination_not_found = status;
      });
      let mut env = FakeConfigEnv::default();
      scoped(&mut env, || new_factory(&CTX, &c)).err()
    };
    assert!(err(404, true).unwrap().contains("not supported"));
    assert_eq!(err(503, true), None);
    assert_eq!(err(0, true), None);
    assert_eq!(err(404, false), None);
  }

  #[test]
  fn a_filter_without_a_session_state_or_stats_does_nothing() {
    let mut h = Harness::new(config(None, |_| {}));
    assert_eq!(
      h.run(&[("cookie", "session=x")], Some(HOST)),
      outcome(None, &[], "no_session")
    );
    assert_eq!(h.run(&[], None), outcome(None, &[], ""));
    // Without a prefix there are no counters.
    let mut h = Harness::new(config(header_state("x-session"), |c| c.stat_prefix.clear()));
    assert!(h.env.defined.is_empty());
    let host = encode(HOST.as_bytes());
    assert_eq!(
      h.run(&[("x-session", &host)], Some(HOST)),
      outcome(Some((HOST, false)), &[], "")
    );
    assert_eq!(
      h.run(&[], Some(HOST)),
      outcome(None, &[("x-session", &host)], "")
    );
  }

  #[test]
  fn a_route_has_its_own_sessions_or_none() {
    let mut h = Harness::new(config(header_state("x-session"), |_| {}));
    let host = encode(HOST.as_bytes());
    let request = [("x-session", &host[..]), ("x-route", &host[..])];
    let route = |f: fn(&mut StatefulSessionPerRoute)| {
      let mut env = FakeConfigEnv::default();
      let config = with(f).encode_to_vec();
      (scoped(&mut env, || new_route_config(&config)).unwrap(), env)
    };
    // A route that disables the filter: no host, no header, no counter.
    let (disabled, _) = route(|r| r.r#override = Some(Override::Disabled(true)));
    assert_eq!(
      h.exchange(Some(&disabled), &request, Some(OTHER), &[]).0,
      outcome(None, &[], "")
    );
    // A route's own configuration, whose counters are not under the connection manager's.
    let (own, env) = route(|r| {
      r.r#override = Some(Override::StatefulSession(with(
        |c: &mut StatefulSession| {
          c.session_state = header_state("x-route");
          c.strict = true;
          c.stat_prefix = "route".to_string();
        },
      )))
    });
    let names: Vec<_> = env.defined.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(
      names,
      [
        "stateful_session.route.routed",
        "stateful_session.route.failed_open",
        "stateful_session.route.failed_closed",
        "stateful_session.route.no_session",
      ]
    );
    let (o, _) = h.exchange(Some(&own), &request, Some(OTHER), &[]);
    let other = encode(OTHER.as_bytes());
    assert_eq!(o.override_host, Some((HOST.to_string(), true)));
    assert_eq!(o.response, [("x-route".to_string(), other)]);
    // One without a session state keeps no sessions.
    let (empty, _) = route(|r| r.r#override = Some(Override::StatefulSession(Default::default())));
    assert_eq!(
      h.exchange(Some(&empty), &request, Some(HOST), &[]).0,
      outcome(None, &[], "")
    );
    // A route configuration of another filter changes nothing.
    let other: RouteConfig = Arc::new(0u8);
    assert_eq!(
      h.exchange(Some(&other), &request, Some(HOST), &[]).0,
      outcome(Some((HOST, false)), &[], "routed")
    );
  }

  #[test]
  fn invalid_configurations_are_rejected() {
    let err = |state: Option<TypedExtensionConfig>| {
      let mut env = FakeConfigEnv::default();
      scoped(&mut env, || new_factory(&CTX, &config(state, |_| {})))
        .err()
        .unwrap()
    };
    let session_state = |cause: &str| {
      failed(&format!(
        "StatefulSessionValidationError.SessionState: embedded message failed validation | caused \
         by TypedExtensionConfigValidationError.{cause}"
      ))
    };
    let header = any(
      HEADER,
      &with(|c: &mut HeaderBasedSessionState| c.name = "h".to_string()),
    );
    assert_eq!(
      err(extension("", header.clone())),
      session_state("Name: value length must be at least 1 characters")
    );
    assert_eq!(
      err(extension("envoy.http.stateful_session.cookie", None)),
      session_state("TypedConfig: value is required")
    );
    assert_eq!(
      err(extension("nope", header.clone())),
      "Didn't find a registered implementation for name: 'nope'"
    );
    assert_eq!(
      err(extension("envoy.http.stateful_session.cookie", header)),
      format!("Unable to unpack as {COOKIE}: [type.googleapis.com/{HEADER}]")
    );
    assert!(err(extension(
      "envoy.http.stateful_session.header",
      Some(packed(HEADER, vec![0xff]))
    ))
    .starts_with(&format!("Unable to unpack as {HEADER}: ")));

    let cookie = |cause: &str| {
      failed(&format!(
        "CookieBasedSessionStateValidationError.Cookie: embedded message failed validation | \
         caused by CookieValidationError.{cause}"
      ))
    };
    assert_eq!(
      err(extension(
        "envoy.http.stateful_session.cookie",
        any(COOKIE, &CookieBasedSessionState::default())
      )),
      failed("CookieBasedSessionStateValidationError.Cookie: value is required")
    );
    assert_eq!(
      err(cookie_state(|c| c.name.clear())),
      cookie("Name: value length must be at least 1 characters")
    );
    for ttl in [(-1, 0), (0, -1)] {
      assert_eq!(
        err(cookie_state(|c| { c.ttl = Some(duration(ttl.0, ttl.1)) })),
        "Invalid duration: Expected positive duration"
      );
    }
    let rejected = |name: &str, value: &str| {
      err(cookie_state(|c| {
        c.attributes = vec![
          attribute("ok".to_string(), String::new()),
          attribute(name.to_string(), value.to_string()),
        ]
      }))
    };
    let of_attribute = |cause: &str| {
      cookie(&format!(
        "Attributes[1]: embedded message failed validation | caused by \
         CookieAttributeValidationError.{cause}"
      ))
    };
    let pattern = "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"";
    let long = "a".repeat(MAX_ATTRIBUTE + 1);
    assert_eq!(
      rejected("", "v"),
      of_attribute("Name: value length must be at least 1 characters")
    );
    assert_eq!(
      rejected("a\nb", "v"),
      of_attribute(&format!("Name: {pattern}"))
    );
    assert_eq!(
      rejected("a", "a\rb"),
      of_attribute(&format!("Value: {pattern}"))
    );
    assert_eq!(
      rejected(&long, "v"),
      of_attribute("Name: value length must be at most 16384 bytes")
    );
    assert_eq!(
      rejected("a", &long),
      of_attribute("Value: value length must be at most 16384 bytes")
    );
    // What is not a rule: a name or a path of a cookie with a line break, and half a second.
    let mut env = FakeConfigEnv::default();
    let accepted = config(
      cookie_state(|c| {
        c.name = "a\nb".to_string();
        c.path = "a\nb".to_string();
        c.ttl = Some(duration(0, 500_000_000));
        c.attributes = vec![attribute("a".repeat(MAX_ATTRIBUTE), "a b;=".to_string())];
      }),
      |_| {},
    );
    assert!(scoped(&mut env, || new_factory(&CTX, &accepted)).is_ok());

    assert_eq!(
      err(header_state("")),
      failed(
        "HeaderBasedSessionStateValidationError.Name: value length must be at least 1 characters"
      )
    );
    assert_eq!(
      err(extension(
        "envoy.http.stateful_session.envelope",
        any(ENVELOPE, &EnvelopeSessionState::default())
      )),
      failed("EnvelopeSessionStateValidationError.Header: value is required")
    );
    assert_eq!(
      err(envelope_state("")),
      failed(
        "EnvelopeSessionStateValidationError.Header: embedded message failed validation | caused \
         by HeaderValidationError.Name: value length must be at least 1 characters"
      )
    );

    let route_err = |f: fn(&mut StatefulSessionPerRoute)| {
      new_route_config(&with(f).encode_to_vec()).err().unwrap()
    };
    assert_eq!(
      route_err(|_| {}),
      failed("field: \"override\", reason: is required")
    );
    assert_eq!(
      route_err(|r| r.r#override = Some(Override::Disabled(false))),
      failed("StatefulSessionPerRouteValidationError.Disabled: value must equal true")
    );
    assert_eq!(
      route_err(|r| {
        r.r#override = Some(Override::StatefulSession(with(
          |c: &mut StatefulSession| {
            c.session_state = header_state("");
          },
        )))
      }),
      failed(
        "HeaderBasedSessionStateValidationError.Name: value length must be at least 1 characters"
      )
    );
    assert!(new_factory(&CTX, &[0xff]).is_err());
    assert!(new_route_config(&[0xff]).is_err());
  }
}
