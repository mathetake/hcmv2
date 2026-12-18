//! Envoy's API key auth filter (`envoy.filters.http.api_key_auth`): a request goes on only with
//! the API key of a client, which it has in a header, a query parameter or a cookie.

use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
};
use crate::filters::header_mutation::QueryParams;
use crate::filters::FactoryContext;
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::cookies;
use crate::router::RouteConfig;
use envoy_types::pb::envoy::extensions::filters::http::api_key_auth::v3::{
  ApiKeyAuth,
  ApiKeyAuthPerRoute,
  Credential,
  Forwarding,
  KeySource,
};
use prost::Message;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuth";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.api_key_auth.v3.ApiKeyAuthPerRoute";

/// The most characters a name of a header, a query parameter or a cookie may have.
const MAX_NAME: usize = 1024;

/// `KeySources::Source`: where a request has its key.
#[derive(Debug, PartialEq, Eq)]
enum Source {
  /// A header, by its lowercase name. A `Bearer ` before the key is not a part of it.
  Header(Vec<u8>),
  Query(Vec<u8>),
  Cookie(Vec<u8>),
}

impl Source {
  fn new(s: &KeySource) -> Result<Self, String> {
    if !s.header.is_empty() {
      Ok(Self::Header(s.header.to_ascii_lowercase().into_bytes()))
    } else if !s.query.is_empty() {
      Ok(Self::Query(s.query.clone().into_bytes()))
    } else if !s.cookie.is_empty() {
      Ok(Self::Cookie(s.cookie.clone().into_bytes()))
    } else {
      Err("One of 'header'/'query'/'cookie' must be set.".to_string())
    }
  }

  /// `getKey`: the key of the first header, parameter or cookie of the name; empty if there is
  /// none.
  fn key(&self, h: &HeaderMap) -> Vec<u8> {
    match self {
      Self::Header(name) => {
        let value = h.get(name).unwrap_or_default();
        value.strip_prefix(b"Bearer ").unwrap_or(value).to_vec()
      },
      Self::Query(name) => {
        let params = QueryParams::parse_and_decode(h.get(b":path").unwrap_or_default());
        params.first(name).unwrap_or_default().to_vec()
      },
      Self::Cookie(name) => cookies(h)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.to_vec())
        .unwrap_or_default(),
    }
  }

  /// `removeKey`: the request without what the key is read from. Its query, and its cookies, are
  /// written anew even if the key was not among them.
  fn remove(&self, h: &mut HeaderMap) {
    match self {
      Self::Header(name) => {
        h.remove(name);
      },
      Self::Query(name) => {
        let Some(path) = h.get(b":path") else {
          return;
        };
        let mut params = QueryParams::parse_and_decode(path);
        params.remove(name);
        let path = params.replace_query_string(path);
        h.set_in_place(b":path", &path);
      },
      Self::Cookie(name) => {
        let kept: Vec<Vec<u8>> = cookies(h)
          .into_iter()
          .filter(|(k, _)| k != name)
          .map(|(k, v)| [k, b"=", v].concat())
          .collect();
        h.remove(b"cookie");
        if !kept.is_empty() {
          h.add(b"cookie", &kept.join(&b"; "[..]));
        }
      },
    }
  }
}

/// `ApiKeyAuthConfig`: what the filter has, and what a route has to take its place.
#[derive(Debug)]
struct Auth {
  sources: Vec<Source>,
  /// The client of each key.
  credentials: HashMap<Vec<u8>, String>,
  /// The header that gets the client, lowercase; empty for none.
  forward_header: Vec<u8>,
  hide_credentials: bool,
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

/// The rules of a name: at most `MAX_NAME` characters and, for one that goes into a header, no
/// NUL, CR or LF.
fn validate_name(message: &str, field: &str, name: &str, in_header: bool) -> Result<(), String> {
  if name.chars().count() > MAX_NAME {
    return Err(invalid(
      message,
      field,
      "value length must be at most 1024 characters",
    ));
  }
  if in_header && name.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
    return Err(invalid(
      message,
      field,
      "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
    ));
  }
  Ok(())
}

impl Auth {
  /// The configuration of `message`, the filter's or a route's, validated as Envoy validates it:
  /// the fields' rules first, then the sources, then the keys.
  fn new(
    message: &str,
    credentials: &[Credential],
    key_sources: &[KeySource],
    forwarding: Option<&Forwarding>,
  ) -> Result<Self, String> {
    let embedded = |field: String, cause: String| {
      format!(
        "Proto constraint validation failed ({message}ValidationError.{field}: embedded message \
         failed validation | caused by {cause})"
      )
    };
    for (i, c) in credentials.iter().enumerate() {
      for (field, value) in [("Key", &c.key), ("Client", &c.client)] {
        if value.is_empty() {
          let reason = "value length must be at least 1 characters";
          return Err(embedded(
            format!("Credentials[{i}]"),
            invalid("Credential", field, reason),
          ));
        }
      }
    }
    for (i, s) in key_sources.iter().enumerate() {
      for (field, name, in_header) in [
        ("Header", &s.header, true),
        ("Query", &s.query, false),
        ("Cookie", &s.cookie, true),
      ] {
        validate_name("KeySource", field, name, in_header)
          .map_err(|e| embedded(format!("KeySources[{i}]"), e))?;
      }
    }
    if let Some(f) = forwarding {
      validate_name("Forwarding", "Header", &f.header, true)
        .map_err(|e| embedded("Forwarding".to_string(), e))?;
    }
    let sources = key_sources
      .iter()
      .map(Source::new)
      .collect::<Result<_, _>>()?;
    let mut clients = HashMap::with_capacity(credentials.len());
    for c in credentials {
      if clients
        .insert(c.key.clone().into_bytes(), c.client.clone())
        .is_some()
      {
        return Err(format!("Duplicated credential key: '{}'", c.key));
      }
    }
    Ok(Self {
      sources,
      credentials: clients,
      forward_header: forwarding.map_or(Vec::new(), |f| f.header.to_ascii_lowercase().into_bytes()),
      hide_credentials: forwarding.is_some_and(|f| f.hide_credentials),
    })
  }
}

/// `FilterConfig`.
struct Config {
  auth: Auth,
  allowed: Counter,
  unauthorized: Counter,
  forbidden: Counter,
}

/// `RouteConfig`: what a route has in place of the filter's, and the clients it lets on.
#[derive(Debug)]
struct RouteAuth {
  auth: Auth,
  /// Every client if empty.
  allowed_clients: HashSet<String>,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = ApiKeyAuth::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config {
    auth: Auth::new(
      "ApiKeyAuth",
      &c.credentials,
      &c.key_sources,
      c.forwarding.as_ref(),
    )?,
    allowed: ctx.counter("api_key_auth.allowed"),
    unauthorized: ctx.counter("api_key_auth.unauthorized"),
    forbidden: ctx.counter("api_key_auth.forbidden"),
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = ApiKeyAuthPerRoute::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(RouteAuth {
    auth: Auth::new(
      "ApiKeyAuthPerRoute",
      &c.credentials,
      &c.key_sources,
      c.forwarding.as_ref(),
    )?,
    allowed_clients: c.allowed_clients.into_iter().collect(),
  }))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

impl Filter {
  /// `onDenied`: a 401 for a request without the key of a client, and a 403 for the request of a
  /// client the route does not let on.
  fn deny(&self, cb: &mut dyn FilterCallbacks, status: u32, details: &str) -> HeadersStatus {
    let body = if status == 401 {
      self.0.unauthorized.inc();
      "Client authentication failed."
    } else {
      self.0.forbidden.inc();
      "Client is forbidden."
    };
    cb.send_local_reply(LocalReply {
      status,
      body: body.as_bytes().to_vec(),
      details: details.to_string(),
      ..LocalReply::default()
    });
    HeadersStatus::StopIteration
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let c = &*self.0;
    let route = cb.route_config();
    let route = route.as_ref().and_then(|r| r.downcast_ref::<RouteAuth>());
    // A route's sources and credentials take the place of the filter's if it has any. Its
    // forwarding always does, even if it has none: Envoy's configuration always has one.
    let sources = route
      .map(|r| &r.auth.sources)
      .filter(|s| !s.is_empty())
      .unwrap_or(&c.auth.sources);
    let credentials = route
      .map(|r| &r.auth.credentials)
      .filter(|c| !c.is_empty())
      .unwrap_or(&c.auth.credentials);
    let forwarding = route.map_or(&c.auth, |r| &r.auth);
    if sources.is_empty() {
      return self.deny(cb, 401, "missing_key_sources");
    }
    if credentials.is_empty() {
      return self.deny(cb, 401, "missing_credentials");
    }
    let Some(h) = cb.headers(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    let Some(key) = sources.iter().map(|s| s.key(h)).find(|k| !k.is_empty()) else {
      return self.deny(cb, 401, "missing_api_key");
    };
    let Some(client) = credentials.get(&key) else {
      return self.deny(cb, 401, "unknown_api_key");
    };
    if route.is_some_and(|r| !r.allowed_clients.is_empty() && !r.allowed_clients.contains(client)) {
      return self.deny(cb, 403, "client_not_allowed");
    }
    if let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) {
      if !forwarding.forward_header.is_empty() {
        h.set(&forwarding.forward_header, client.as_bytes());
      }
      if forwarding.hide_credentials {
        for s in sources {
          s.remove(h);
        }
      }
    }
    c.allowed.inc();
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
  use crate::with;

  const CTX: FactoryContext = FactoryContext {
    stat_prefix: "ingress",
    filter_name: "keys",
    local_cluster: "",
  };

  fn credential(key: &str, client: &str) -> Credential {
    with(|c: &mut Credential| {
      c.key = key.to_string();
      c.client = client.to_string();
    })
  }

  fn header(name: &str) -> KeySource {
    with(|s: &mut KeySource| s.header = name.to_string())
  }

  fn query(name: &str) -> KeySource {
    with(|s: &mut KeySource| s.query = name.to_string())
  }

  fn cookie(name: &str) -> KeySource {
    with(|s: &mut KeySource| s.cookie = name.to_string())
  }

  fn forwarding(header: &str, hide_credentials: bool) -> Option<Forwarding> {
    Some(with(|f: &mut Forwarding| {
      f.header = header.to_string();
      f.hide_credentials = hide_credentials;
    }))
  }

  /// A filter with two clients, whose keys come in the `x-api-key` header.
  fn config(f: impl FnOnce(&mut ApiKeyAuth)) -> Vec<u8> {
    with(|c: &mut ApiKeyAuth| {
      c.credentials = vec![credential("key-a", "alice"), credential("key-b", "bob")];
      c.key_sources = vec![header("X-Api-Key")];
      f(c);
    })
    .encode_to_vec()
  }

  fn route(f: impl FnOnce(&mut ApiKeyAuthPerRoute)) -> RouteConfig {
    new_route_config(&with(f).encode_to_vec()).unwrap()
  }

  struct Harness {
    factory: Box<dyn HttpFilterFactory>,
    env: FakeConfigEnv,
    conn: FakeConnection,
  }

  /// What the filter did with a request: let it on, or the status and the details of its reply.
  #[derive(Debug, PartialEq, Eq)]
  enum Outcome {
    Allowed,
    Denied(u32, &'static str),
  }

  const MISSING: Outcome = Outcome::Denied(401, "missing_api_key");
  const UNKNOWN: Outcome = Outcome::Denied(401, "unknown_api_key");
  const FORBIDDEN: Outcome = Outcome::Denied(403, "client_not_allowed");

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

    /// The outcome of a request, checked against the reply's body and the stat counted.
    fn run(&mut self, cb: &mut FakeCallbacks) -> Outcome {
      let mut filter = self.factory.create();
      let status =
        crate::downstream::scoped(&mut self.conn, || filter.on_request_headers(cb, true));
      let counted: Vec<_> = std::mem::take(&mut self.conn.metrics)
        .iter()
        .map(|(id, _)| self.env.defined[id - 10].1.clone())
        .collect();
      if status == HeadersStatus::Continue {
        assert!(cb.replies.is_empty());
        assert_eq!(counted, ["http.ingress.api_key_auth.allowed"]);
        return Outcome::Allowed;
      }
      let [r] = &cb.replies[..] else {
        panic!("{} replies", cb.replies.len());
      };
      assert!(r.headers.is_empty());
      let (body, stat, details) = match r.status {
        401 => (
          "Client authentication failed.",
          "unauthorized",
          [
            "missing_key_sources",
            "missing_credentials",
            "missing_api_key",
            "unknown_api_key",
          ]
          .into_iter()
          .find(|d| *d == r.details),
        ),
        403 => (
          "Client is forbidden.",
          "forbidden",
          Some("client_not_allowed").filter(|d| *d == r.details),
        ),
        other => panic!("status {other}"),
      };
      assert_eq!(r.body, body.as_bytes());
      assert_eq!(counted, [format!("http.ingress.api_key_auth.{stat}")]);
      Outcome::Denied(r.status, details.expect("known details"))
    }

    fn request(&mut self, headers: &[(&str, &str)]) -> Outcome {
      self.run(&mut FakeCallbacks::with_request(headers))
    }

    fn on_route(&mut self, route: &RouteConfig, headers: &[(&str, &str)]) -> Outcome {
      let mut cb = FakeCallbacks::with_request(headers);
      cb.route = Some(route.clone());
      self.run(&mut cb)
    }

    /// The headers a request that the filter lets on goes on with.
    fn forwarded(
      &mut self,
      route: Option<&RouteConfig>,
      headers: &[(&str, &str)],
    ) -> Vec<(String, String)> {
      let mut cb = FakeCallbacks::with_request(headers);
      cb.route = route.cloned();
      assert_eq!(self.run(&mut cb), Outcome::Allowed);
      cb.request_headers
        .unwrap()
        .iter()
        .map(|(k, v)| {
          (
            String::from_utf8(k.to_vec()).unwrap(),
            String::from_utf8(v.to_vec()).unwrap(),
          )
        })
        .collect()
    }
  }

  fn pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    headers
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect()
  }

  #[test]
  fn the_key_of_a_client_lets_a_request_on() {
    let mut h = Harness::new(config(|_| {}));
    assert_eq!(h.request(&[("x-api-key", "key-a")]), Outcome::Allowed);
    assert_eq!(h.request(&[("x-api-key", "key-b")]), Outcome::Allowed);
    assert_eq!(
      h.request(&[("x-api-key", "Bearer key-a")]),
      Outcome::Allowed
    );
    for unknown in [
      "key-c",
      "KEY-A",
      "key-a ",
      " key-a",
      "bearer key-a",
      "Bearer  key-a",
      "Bearer Bearer key-a",
      "alice",
    ] {
      assert_eq!(h.request(&[("x-api-key", unknown)]), UNKNOWN, "{unknown}");
    }
    assert_eq!(h.request(&[]), MISSING);
    assert_eq!(h.request(&[("x-api-key", "")]), MISSING);
    assert_eq!(h.request(&[("x-api-key", "Bearer ")]), MISSING);
    assert_eq!(h.request(&[("authorization", "key-a")]), MISSING);
    // Only the first header of the name counts.
    assert_eq!(
      h.request(&[("x-api-key", "key-a"), ("x-api-key", "nothing")]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[("x-api-key", "nothing"), ("x-api-key", "key-a")]),
      UNKNOWN
    );
    // A request goes on as it came.
    assert_eq!(
      h.forwarded(None, &[("x-api-key", "key-a"), ("x-other", "1")]),
      pairs(&[("x-api-key", "key-a"), ("x-other", "1")])
    );
  }

  #[test]
  fn a_filter_without_sources_or_credentials_denies() {
    let mut h = Harness::new(config(|c| c.key_sources.clear()));
    assert_eq!(
      h.request(&[("x-api-key", "key-a")]),
      Outcome::Denied(401, "missing_key_sources")
    );
    let mut h = Harness::new(config(|c| c.credentials.clear()));
    assert_eq!(
      h.request(&[("x-api-key", "key-a")]),
      Outcome::Denied(401, "missing_credentials")
    );
    // The sources are looked at first.
    let mut h = Harness::new(Vec::new());
    assert_eq!(h.request(&[]), Outcome::Denied(401, "missing_key_sources"));
    // A route may have what the filter has not.
    let with_both = route(|r| {
      r.key_sources = vec![header("x-k")];
      r.credentials = vec![credential("k", "c")];
    });
    assert_eq!(h.on_route(&with_both, &[("x-k", "k")]), Outcome::Allowed);
    let with_sources = route(|r| r.key_sources = vec![header("x-k")]);
    assert_eq!(
      h.on_route(&with_sources, &[("x-k", "k")]),
      Outcome::Denied(401, "missing_credentials")
    );
  }

  #[test]
  fn keys_come_from_headers_query_parameters_and_cookies() {
    let mut h = Harness::new(config(|c| {
      c.key_sources = vec![header("x-api-key"), query("api_key"), cookie("session")]
    }));
    assert_eq!(
      h.request(&[(":path", "/p?api_key=key-a")]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[(":path", "/p?a=1&api_key=key-b&api_key=x")]),
      Outcome::Allowed
    );
    // A parameter's name and value are percent-decoded.
    assert_eq!(
      h.request(&[(":path", "/p?api%5Fkey=key%2Da")]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[(":path", "/p?api_key=x&api_key=key-a")]),
      UNKNOWN
    );
    assert_eq!(h.request(&[(":path", "/p?API_KEY=key-a")]), MISSING);
    assert_eq!(h.request(&[(":path", "/p?api_key=")]), MISSING);
    assert_eq!(h.request(&[(":path", "/p?api_key")]), MISSING);
    assert_eq!(h.request(&[(":path", "/api_key=key-a")]), MISSING);

    assert_eq!(h.request(&[("cookie", "session=key-a")]), Outcome::Allowed);
    assert_eq!(
      h.request(&[("cookie", "a=b;  session=\"key-b\"; session=x")]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[("cookie", "a=b"), ("cookie", "session=key-a")]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[("cookie", "session=x; session=key-a")]),
      UNKNOWN
    );
    assert_eq!(h.request(&[("cookie", "Session=key-a")]), MISSING);
    assert_eq!(h.request(&[("cookie", "session=")]), MISSING);
    assert_eq!(h.request(&[("cookie", "session")]), MISSING);

    // The first source that has a key gives it, and one without a key leaves it to the next.
    assert_eq!(
      h.request(&[
        ("x-api-key", "key-a"),
        (":path", "/p?api_key=x"),
        ("cookie", "session=x")
      ]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[
        ("x-api-key", "x"),
        (":path", "/p?api_key=key-a"),
        ("cookie", "session=key-a")
      ]),
      UNKNOWN
    );
    assert_eq!(
      h.request(&[
        ("x-api-key", ""),
        (":path", "/p?api_key="),
        ("cookie", "session=key-a")
      ]),
      Outcome::Allowed
    );
    // A source with more than one name reads the header.
    let all = with(|s: &mut KeySource| {
      s.header = "x-a".to_string();
      s.query = "q".to_string();
      s.cookie = "c".to_string();
    });
    assert_eq!(Source::new(&all).unwrap(), Source::Header(b"x-a".to_vec()));
    let two = with(|s: &mut KeySource| {
      s.query = "q".to_string();
      s.cookie = "c".to_string();
    });
    assert_eq!(Source::new(&two).unwrap(), Source::Query(b"q".to_vec()));
  }

  #[test]
  fn the_client_goes_to_a_header() {
    let mut h = Harness::new(config(|c| c.forwarding = forwarding("X-Client", false)));
    assert_eq!(
      h.forwarded(
        None,
        &[
          ("x-client", "spoofed"),
          ("x-api-key", "key-b"),
          ("x-client", "again")
        ]
      ),
      pairs(&[("x-api-key", "key-b"), ("x-client", "bob")])
    );
    // A denied request stays as it is.
    let mut cb = FakeCallbacks::with_request(&[("x-client", "spoofed"), ("x-api-key", "x")]);
    assert_eq!(h.run(&mut cb), UNKNOWN);
    assert_eq!(cb.request_headers.unwrap().len(), 2);
  }

  #[test]
  fn hide_credentials_removes_what_the_key_is_read_from() {
    let mut h = Harness::new(config(|c| {
      c.key_sources = vec![header("x-api-key"), query("api_key"), cookie("session")];
      c.forwarding = forwarding("x-client", true);
    }));
    // Every source's, not only that of the one that gave the key.
    assert_eq!(
      h.forwarded(
        None,
        &[
          (":path", "/p?b=2&api_key=other&a=1"),
          ("x-api-key", "key-a"),
          ("x-api-key", "again"),
          ("cookie", "a=b; session=x"),
          ("cookie", "session=y;c=\"d\"; e"),
          ("x-other", "1"),
        ]
      ),
      pairs(&[
        (":path", "/p?a=1&b=2"),
        ("x-other", "1"),
        ("x-client", "alice"),
        ("cookie", "a=b; c=d"),
      ])
    );
    // The query is written anew, its parameters by name and decoded, and so are the cookies.
    assert_eq!(
      h.forwarded(
        None,
        &[
          (":path", "/p?z=%41&y&api_key=key-b&z=2#f"),
          ("cookie", "session=1"),
        ]
      ),
      pairs(&[(":path", "/p?y=&z=A&z=2#f"), ("x-client", "bob")])
    );
    assert_eq!(
      h.forwarded(None, &[(":path", "/p"), ("x-api-key", "key-a")]),
      pairs(&[(":path", "/p"), ("x-client", "alice")])
    );
    // A request without a path has no query to write.
    assert_eq!(
      h.forwarded(None, &[("x-api-key", "key-a")]),
      pairs(&[("x-client", "alice")])
    );

    // The client's header is set before the key is removed, so a key's header is not one to
    // forward the client in.
    let mut h = Harness::new(config(|c| c.forwarding = forwarding("x-api-key", true)));
    assert_eq!(
      h.forwarded(None, &[("x-api-key", "key-a")]),
      Vec::<(String, String)>::new()
    );
    // Without a header to forward in, the key is still removed.
    let mut h = Harness::new(config(|c| c.forwarding = forwarding("", true)));
    assert_eq!(
      h.forwarded(None, &[("x-api-key", "key-a"), ("x-other", "1")]),
      pairs(&[("x-other", "1")])
    );
  }

  #[test]
  fn a_route_s_configuration_takes_the_place_of_the_filter_s() {
    let mut h = Harness::new(config(|c| c.forwarding = forwarding("x-client", true)));
    // Its credentials and its sources, each if it has any.
    let credentials = route(|r| r.credentials = vec![credential("key-c", "carol")]);
    assert_eq!(
      h.on_route(&credentials, &[("x-api-key", "key-c")]),
      Outcome::Allowed
    );
    assert_eq!(h.on_route(&credentials, &[("x-api-key", "key-a")]), UNKNOWN);
    let sources = route(|r| r.key_sources = vec![query("k")]);
    assert_eq!(
      h.on_route(&sources, &[(":path", "/?k=key-a")]),
      Outcome::Allowed
    );
    assert_eq!(h.on_route(&sources, &[("x-api-key", "key-a")]), MISSING);

    // Its forwarding always, even if it has none.
    assert_eq!(
      h.forwarded(None, &[("x-api-key", "key-a")]),
      pairs(&[("x-client", "alice")])
    );
    assert_eq!(
      h.forwarded(Some(&credentials), &[("x-api-key", "key-c")]),
      pairs(&[("x-api-key", "key-c")])
    );
    let forwards = route(|r| r.forwarding = forwarding("x-who", false));
    assert_eq!(
      h.forwarded(Some(&forwards), &[("x-api-key", "key-a")]),
      pairs(&[("x-api-key", "key-a"), ("x-who", "alice")])
    );
    // A route's sources are those the key is removed from.
    let hides = route(|r| {
      r.key_sources = vec![query("k")];
      r.forwarding = forwarding("", true);
    });
    assert_eq!(
      h.forwarded(
        Some(&hides),
        &[(":path", "/?k=key-a&a=1"), ("x-api-key", "key-a")]
      ),
      pairs(&[(":path", "/?a=1"), ("x-api-key", "key-a")])
    );
    // A route configuration of another filter changes nothing.
    let other: RouteConfig = Arc::new(0u8);
    assert_eq!(
      h.forwarded(Some(&other), &[("x-api-key", "key-a")]),
      pairs(&[("x-client", "alice")])
    );
  }

  #[test]
  fn a_route_lets_only_its_clients_on() {
    let mut h = Harness::new(config(|_| {}));
    let only_bob = route(|r| r.allowed_clients = vec!["bob".to_string(), "carol".to_string()]);
    assert_eq!(
      h.on_route(&only_bob, &[("x-api-key", "key-b")]),
      Outcome::Allowed
    );
    assert_eq!(h.on_route(&only_bob, &[("x-api-key", "key-a")]), FORBIDDEN);
    // A request without the key of a client is not one of a client.
    assert_eq!(h.on_route(&only_bob, &[("x-api-key", "x")]), UNKNOWN);
    assert_eq!(h.on_route(&only_bob, &[]), MISSING);
    // The clients are those of the route's own credentials, if it has any.
    let carol = route(|r| {
      r.credentials = vec![credential("key-a", "carol")];
      r.allowed_clients = vec!["carol".to_string()];
    });
    assert_eq!(
      h.on_route(&carol, &[("x-api-key", "key-a")]),
      Outcome::Allowed
    );
    assert_eq!(h.on_route(&carol, &[("x-api-key", "key-b")]), UNKNOWN);
    // A route that names no clients lets every client on.
    let any = route(|_| {});
    assert_eq!(
      h.on_route(&any, &[("x-api-key", "key-a")]),
      Outcome::Allowed
    );
  }

  #[test]
  fn invalid_configurations_are_rejected() {
    let err = |f: fn(&mut ApiKeyAuth)| {
      let mut env = FakeConfigEnv::default();
      scoped(&mut env, || new_factory(&CTX, &config(f)))
        .err()
        .unwrap()
    };
    let failed = |cause: &str| format!("Proto constraint validation failed ({cause})");
    assert_eq!(
      err(|c| c.credentials = vec![credential("k", "c"), credential("", "c")]),
      failed(
        "ApiKeyAuthValidationError.Credentials[1]: embedded message failed validation | caused by \
         CredentialValidationError.Key: value length must be at least 1 characters"
      )
    );
    assert_eq!(
      err(|c| c.credentials = vec![credential("k", "")]),
      failed(
        "ApiKeyAuthValidationError.Credentials[0]: embedded message failed validation | caused by \
         CredentialValidationError.Client: value length must be at least 1 characters"
      )
    );
    assert_eq!(
      err(|c| c.credentials = vec![credential("k", "c"), credential("k", "d")]),
      "Duplicated credential key: 'k'"
    );
    assert_eq!(
      err(|c| c.key_sources = vec![header("a"), Default::default()]),
      "One of 'header'/'query'/'cookie' must be set."
    );
    // The sources are looked at before the keys.
    assert_eq!(
      err(|c| {
        c.key_sources = vec![Default::default()];
        c.credentials = vec![credential("k", "c"), credential("k", "d")];
      }),
      "One of 'header'/'query'/'cookie' must be set."
    );
    let pattern = "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"";
    let source = |field: &str, reason: &str| {
      failed(&format!(
        "ApiKeyAuthValidationError.KeySources[0]: embedded message failed validation | caused by \
         KeySourceValidationError.{field}: {reason}"
      ))
    };
    assert_eq!(
      err(|c| c.key_sources = vec![header("a\nb")]),
      source("Header", pattern)
    );
    assert_eq!(
      err(|c| c.key_sources = vec![cookie("a\rb")]),
      source("Cookie", pattern)
    );
    let long = "value length must be at most 1024 characters";
    assert_eq!(
      err(|c| c.key_sources = vec![header(&"a".repeat(1025))]),
      source("Header", long)
    );
    assert_eq!(
      err(|c| c.key_sources = vec![query(&"a".repeat(1025))]),
      source("Query", long)
    );
    assert_eq!(
      err(|c| c.key_sources = vec![cookie(&"\n".repeat(1025))]),
      source("Cookie", long)
    );
    let forward = |reason: &str| {
      failed(&format!(
        "ApiKeyAuthValidationError.Forwarding: embedded message failed validation | caused by \
         ForwardingValidationError.Header: {reason}"
      ))
    };
    assert_eq!(
      err(|c| c.forwarding = forwarding("a\0b", false)),
      forward(pattern)
    );
    assert_eq!(
      err(|c| c.forwarding = forwarding(&"a".repeat(1025), false)),
      forward(long)
    );
    // What is not a rule: a query parameter's name with a line break, and names as long as
    // they may be, counted in characters.
    let mut env = FakeConfigEnv::default();
    let accepted = config(|c| {
      c.key_sources = vec![
        query("a\nb"),
        header(&"é".repeat(1024)),
        cookie(&"a".repeat(1024)),
      ];
      c.forwarding = forwarding("", false);
    });
    assert!(scoped(&mut env, || new_factory(&CTX, &accepted)).is_ok());

    let route_err =
      |f: fn(&mut ApiKeyAuthPerRoute)| new_route_config(&with(f).encode_to_vec()).err().unwrap();
    assert_eq!(
      route_err(|r| r.credentials = vec![credential("k", "")]),
      failed(
        "ApiKeyAuthPerRouteValidationError.Credentials[0]: embedded message failed validation | \
         caused by CredentialValidationError.Client: value length must be at least 1 characters"
      )
    );
    assert_eq!(
      route_err(|r| r.forwarding = forwarding("a\nb", false)),
      failed(&format!(
        "ApiKeyAuthPerRouteValidationError.Forwarding: embedded message failed validation | \
         caused by ForwardingValidationError.Header: {pattern}"
      ))
    );
    assert_eq!(
      route_err(|r| r.key_sources = vec![Default::default()]),
      "One of 'header'/'query'/'cookie' must be set."
    );
    assert_eq!(
      route_err(|r| r.credentials = vec![credential("k", "c"), credential("k", "d")]),
      "Duplicated credential key: 'k'"
    );
    assert!(new_factory(&CTX, &[0xff]).is_err());
    assert!(new_route_config(&[0xff]).is_err());
  }
}
