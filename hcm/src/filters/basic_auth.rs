//! Envoy's basic auth filter (`envoy.filters.http.basic_auth`): a request goes on only with the
//! name and the password of one of the users of an htpasswd list in its `authorization` header.

use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
};
use crate::filters::{decode_without_padding, original_uri, FactoryContext};
use crate::metrics::Counter;
use crate::router::RouteConfig;
use base64::Engine;
use envoy_types::pb::envoy::extensions::filters::http::basic_auth::v3::{
  BasicAuth,
  BasicAuthPerRoute,
};
use envoy_types::pb::google::protobuf::value::Kind;
use prost::Message;
use std::collections::HashMap;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuth";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.basic_auth.v3.BasicAuthPerRoute";

/// The length of the base64 of a SHA-1 hash.
const HASH_LENGTH: usize = 28;

/// `UserMap`: the base64 of the SHA-1 hash of each user's password, by the user's name.
type Users = HashMap<Vec<u8>, Vec<u8>>;

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

/// `readHtpasswd`: a user for each line `name:{SHA}hash` that is not empty and no comment.
fn read_htpasswd(htpasswd: &[u8]) -> Result<Users, String> {
  let mut users = Users::new();
  for line in htpasswd.split(|b| *b == b'\n') {
    if line.is_empty() || line[0] == b'#' {
      continue;
    }
    let Some(colon) = line.iter().position(|b| *b == b':') else {
      return Err("basic auth: invalid htpasswd format, username:password is expected".to_string());
    };
    let (name, hash) = (&line[.. colon], &line[colon + 1 ..]);
    if name.is_empty() || hash.is_empty() {
      return Err("basic auth: empty user name or password".to_string());
    }
    if users.contains_key(name) {
      return Err("basic auth: duplicate users".to_string());
    }
    let Some(hash) = hash.strip_prefix(b"{SHA}") else {
      return Err("basic auth: unsupported htpasswd format: please use {SHA}".to_string());
    };
    if hash.len() != HASH_LENGTH {
      return Err("basic auth: invalid htpasswd format, invalid SHA hash length".to_string());
    }
    users.insert(name.to_vec(), hash.to_vec());
  }
  Ok(users)
}

/// The `pattern` of a realm: no control characters.
fn validate_realm(message: &str, realm: &str) -> Result<(), String> {
  if realm.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err(invalid(
      message,
      "Realm",
      "value does not match regex pattern \"^[^\\\\x00-\\\\x1f\\\\x7f]*$\"",
    ));
  }
  Ok(())
}

/// The `well_known_regex` of a non-strict header name: no NUL, CR or LF.
fn validate_header_name(field: &str, name: &str) -> Result<(), String> {
  if name.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
    return Err(invalid(
      "BasicAuth",
      field,
      "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
    ));
  }
  Ok(())
}

/// `FilterConfig`.
struct Config {
  users: Users,
  /// The header that gets the user's name, lowercase; empty for none.
  forward_username_header: Vec<u8>,
  /// The header with the credential, lowercase.
  authentication_header: Vec<u8>,
  allow_missing: bool,
  emit_dynamic_metadata: bool,
  realm: String,
  /// The filter's name, the namespace of its dynamic metadata.
  name: String,
  allowed: Counter,
  denied: Counter,
}

/// `FilterConfigPerRoute`: the users and the realm of a route, in place of the filter's.
struct RouteUsers {
  users: Users,
  realm: String,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = BasicAuth::decode(config).map_err(|e| e.to_string())?;
  if c.users.as_ref().is_some_and(|u| u.specifier.is_none()) {
    return Err(invalid(
      "BasicAuth",
      "Users",
      "embedded message failed validation | caused by field: \"specifier\", reason: is required",
    ));
  }
  validate_header_name("ForwardUsernameHeader", &c.forward_username_header)?;
  validate_header_name("AuthenticationHeader", &c.authentication_header)?;
  validate_realm("BasicAuth", &c.realm)?;
  let htpasswd = crate::data_source::read(&c.users.unwrap_or_default(), false, 0)?;
  let authentication_header = if c.authentication_header.is_empty() {
    b"authorization".to_vec()
  } else {
    c.authentication_header.to_ascii_lowercase().into_bytes()
  };
  Ok(Box::new(Factory(Arc::new(Config {
    users: read_htpasswd(&htpasswd)?,
    forward_username_header: c.forward_username_header.to_ascii_lowercase().into_bytes(),
    authentication_header,
    allow_missing: c.allow_missing,
    emit_dynamic_metadata: c.emit_dynamic_metadata,
    realm: c.realm,
    name: ctx.filter_name.to_string(),
    allowed: ctx.counter("basic_auth.allowed"),
    denied: ctx.counter("basic_auth.denied"),
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  const M: &str = "BasicAuthPerRoute";
  let c = BasicAuthPerRoute::decode(config).map_err(|e| e.to_string())?;
  let Some(users) = &c.users else {
    return Err(invalid(M, "Users", "value is required"));
  };
  if users.specifier.is_none() {
    return Err(invalid(
      M,
      "Users",
      "embedded message failed validation | caused by field: \"specifier\", reason: is required",
    ));
  }
  validate_realm(M, &c.realm)?;
  let htpasswd = crate::data_source::read(users, true, 0)?;
  Ok(Arc::new(RouteUsers {
    users: read_htpasswd(&htpasswd)?,
    realm: c.realm,
  }))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

/// `validateUser`: the user's hash is that of the password, compared in constant time.
fn valid_user(users: &Users, name: &[u8], password: &[u8]) -> bool {
  let Some(expected) = users.get(name) else {
    return false;
  };
  let hash = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, password);
  let mut computed = [0; HASH_LENGTH];
  let written =
    base64::engine::general_purpose::STANDARD.encode_slice(hash.as_ref(), &mut computed);
  if written != Ok(expected.len()) {
    return false;
  }
  let differing = computed
    .iter()
    .zip(expected)
    .fold(0, |differing, (a, b)| differing | (a ^ b));
  differing == 0
}

/// `escapeForQuotedString`.
fn escape_for_quoted_string(value: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(value.len());
  for b in value {
    if matches!(b, b'\\' | b'"') {
      out.push(b'\\');
    }
    out.push(*b);
  }
  out
}

impl Filter {
  /// `onDenied`: a 401 that asks for the credential of the realm, which is the request's URI if
  /// none is configured.
  fn deny(
    &self,
    cb: &mut dyn FilterCallbacks,
    body: &str,
    details: &str,
    realm: &str,
  ) -> HeadersStatus {
    self.0.denied.inc();
    let realm = if realm.is_empty() {
      cb.headers(HeaderKind::RequestHeaders)
        .map(original_uri)
        .unwrap_or_default()
    } else {
      realm.as_bytes().to_vec()
    };
    let challenge = [
      &b"Basic realm=\""[..],
      &escape_for_quoted_string(&realm),
      b"\"",
    ]
    .concat();
    cb.send_local_reply(LocalReply {
      status: 401,
      headers: vec![(b"www-authenticate".to_vec(), challenge)],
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
    let route = route.as_ref().and_then(|r| r.downcast_ref::<RouteUsers>());
    let users = route.map_or(&c.users, |r| &r.users);
    let realm = route
      .map(|r| r.realm.as_str())
      .filter(|realm| !realm.is_empty())
      .unwrap_or(&c.realm);
    let Some(h) = cb.headers(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    let Some(credential) = h.get(&c.authentication_header) else {
      if c.allow_missing {
        return HeadersStatus::Continue;
      }
      return self.deny(
        cb,
        "User authentication failed. Missing username and password.",
        "no_credential_for_basic_auth",
        realm,
      );
    };
    // The scheme is case-insensitive.
    let token = match credential.split_at_checked(6) {
      Some((scheme, token)) if scheme.eq_ignore_ascii_case(b"Basic ") => token,
      _ if c.allow_missing => return HeadersStatus::Continue,
      _ => {
        return self.deny(
          cb,
          "User authentication failed. Expected 'Basic' authentication scheme.",
          "invalid_scheme_for_basic_auth",
          realm,
        )
      },
    };
    // The name and the password, with a colon between them.
    let decoded = decode_without_padding(token).unwrap_or_default();
    let Some(colon) = decoded.iter().position(|b| *b == b':') else {
      return self.deny(
        cb,
        "User authentication failed. Invalid basic credential format.",
        "invalid_format_for_basic_auth",
        realm,
      );
    };
    let (name, password) = (&decoded[.. colon], &decoded[colon + 1 ..]);
    if !valid_user(users, name, password) {
      return self.deny(
        cb,
        "User authentication failed. Invalid username/password combination.",
        "invalid_credential_for_basic_auth",
        realm,
      );
    }
    if !c.forward_username_header.is_empty() {
      if let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) {
        h.set(&c.forward_username_header, name);
      }
    }
    if c.emit_dynamic_metadata {
      if let Some(md) = cb.dynamic_metadata_mut() {
        let name = String::from_utf8_lossy(name).into_owned();
        crate::metadata::set(md, &c.name, "username", Kind::StringValue(name));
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
  use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
  use envoy_types::pb::envoy::config::core::v3::DataSource;

  const CTX: FactoryContext = FactoryContext {
    stat_prefix: "ingress",
    filter_name: "auth",
    local_cluster: "",
  };

  /// The htpasswd line of a user.
  fn user(name: &str, password: &str) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    format!(
      "{name}:{{SHA}}{}",
      base64::engine::general_purpose::STANDARD.encode(hash)
    )
  }

  fn inline(s: &str) -> Option<DataSource> {
    Some(with(|d: &mut DataSource| {
      d.specifier = Some(Specifier::InlineString(s.to_string()))
    }))
  }

  fn config(f: impl FnOnce(&mut BasicAuth)) -> Vec<u8> {
    with(|c: &mut BasicAuth| {
      c.users = inline(&[user("alice", "secret"), user("bob", "")].join("\n"));
      f(c);
    })
    .encode_to_vec()
  }

  fn route(users: &str, realm: &str) -> RouteConfig {
    let c = with(|c: &mut BasicAuthPerRoute| {
      c.users = inline(users);
      c.realm = realm.to_string();
    });
    new_route_config(&c.encode_to_vec()).unwrap()
  }

  /// The `authorization` header of a name and a password.
  fn basic(credential: &str) -> String {
    format!(
      "Basic {}",
      base64::engine::general_purpose::STANDARD.encode(credential)
    )
  }

  struct Harness {
    factory: Box<dyn HttpFilterFactory>,
    env: FakeConfigEnv,
    conn: FakeConnection,
  }

  /// What the filter did with a request: nothing but let it on, or the reply it sent.
  #[derive(Debug, PartialEq, Eq)]
  enum Outcome {
    Allowed,
    Denied(String, String, String),
  }

  fn denied(body: &str, details: &str, challenge: &str) -> Outcome {
    Outcome::Denied(
      format!("User authentication failed. {body}"),
      details.to_string(),
      challenge.to_string(),
    )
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

    /// The outcome of a request, checked against the stat it counted.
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
        assert!(counted
          .iter()
          .all(|c| c == "http.ingress.basic_auth.allowed"));
        return Outcome::Allowed;
      }
      assert_eq!(counted, ["http.ingress.basic_auth.denied"]);
      let [r] = &cb.replies[..] else {
        panic!("{} replies", cb.replies.len());
      };
      assert_eq!(r.status, 401);
      let [(name, challenge)] = &r.headers[..] else {
        panic!("{} headers", r.headers.len());
      };
      assert_eq!(name, b"www-authenticate");
      Outcome::Denied(
        String::from_utf8(r.body.clone()).unwrap(),
        r.details.clone(),
        String::from_utf8(challenge.clone()).unwrap(),
      )
    }

    fn request(&mut self, headers: &[(&str, &str)]) -> Outcome {
      self.run(&mut FakeCallbacks::with_request(headers))
    }

    fn with_credential(&mut self, credential: &str) -> Outcome {
      self.request(&[("authorization", credential)])
    }
  }

  const REALM: &str = "Basic realm=\"r\"";

  fn in_realm(f: impl FnOnce(&mut BasicAuth)) -> Harness {
    Harness::new(config(|c| {
      c.realm = "r".to_string();
      f(c)
    }))
  }

  #[test]
  fn a_user_s_name_and_password_let_a_request_on() {
    let mut h = in_realm(|_| {});
    let wrong = denied(
      "Invalid username/password combination.",
      "invalid_credential_for_basic_auth",
      REALM,
    );
    assert_eq!(h.with_credential(&basic("alice:secret")), Outcome::Allowed);
    assert_eq!(h.with_credential(&basic("bob:")), Outcome::Allowed);
    for credential in [
      "alice:Secret",
      "alice:",
      "alice:secret ",
      "Alice:secret",
      "bob:secret",
      "carol:secret",
      ":secret",
      ":",
    ] {
      assert_eq!(h.with_credential(&basic(credential)), wrong, "{credential}");
    }
    // The password is what follows the first colon.
    let mut colons = Harness::new(config(|c| c.users = inline(&user("a", "b:c"))));
    assert_eq!(colons.with_credential(&basic("a:b:c")), Outcome::Allowed);

    // The scheme in any case, and the padding of the token or none of it.
    let token = base64::engine::general_purpose::STANDARD.encode("bob:");
    assert!(token.ends_with("=="));
    for credential in [
      format!("basic {token}"),
      format!("BASIC {token}"),
      format!("Basic {}", token.trim_end_matches('=')),
      format!("Basic {}=", token.trim_end_matches('=')),
    ] {
      assert_eq!(
        h.with_credential(&credential),
        Outcome::Allowed,
        "{credential}"
      );
    }
    // Only the first header counts.
    assert_eq!(
      h.request(&[
        ("authorization", &basic("alice:secret")),
        ("authorization", "Bearer x")
      ]),
      Outcome::Allowed
    );
    assert_eq!(
      h.request(&[
        ("authorization", &basic("alice:wrong")),
        ("authorization", &basic("alice:secret"))
      ]),
      wrong
    );
  }

  #[test]
  fn a_request_without_a_basic_credential_is_denied() {
    let mut h = in_realm(|_| {});
    assert_eq!(
      h.request(&[]),
      denied(
        "Missing username and password.",
        "no_credential_for_basic_auth",
        REALM
      )
    );
    let token = base64::engine::general_purpose::STANDARD.encode("bob:");
    assert!(token.ends_with("=="));
    for credential in [
      "",
      "Basic",
      "Bearer x",
      &format!("Basic\t{token}"),
      &format!(" Basic {token}"),
      &token,
    ] {
      assert_eq!(
        h.with_credential(credential),
        denied(
          "Expected 'Basic' authentication scheme.",
          "invalid_scheme_for_basic_auth",
          REALM
        ),
        "{credential}"
      );
    }
    for credential in [
      "Basic ",
      "Basic !",
      // No colon.
      "Basic YWxpY2U=",
      // A second space is no base64.
      &format!("Basic  {token}"),
      &format!("Basic {token}=="),
      &format!("Basic {token} "),
    ] {
      assert_eq!(
        h.with_credential(credential),
        denied(
          "Invalid basic credential format.",
          "invalid_format_for_basic_auth",
          REALM
        ),
        "{credential}"
      );
    }
  }

  #[test]
  fn allow_missing_lets_a_request_without_a_basic_credential_on() {
    let mut h = in_realm(|c| c.allow_missing = true);
    assert_eq!(h.request(&[]), Outcome::Allowed);
    assert_eq!(h.with_credential("Bearer x"), Outcome::Allowed);
    assert_eq!(h.with_credential(""), Outcome::Allowed);
    assert_eq!(h.with_credential(&basic("alice:secret")), Outcome::Allowed);
    // A basic credential is still checked.
    assert_eq!(
      h.with_credential(&basic("alice:wrong")),
      denied(
        "Invalid username/password combination.",
        "invalid_credential_for_basic_auth",
        REALM
      )
    );
    assert_eq!(
      h.with_credential("Basic !"),
      denied(
        "Invalid basic credential format.",
        "invalid_format_for_basic_auth",
        REALM
      )
    );
    // Only a request with a user's credential counts as allowed.
    let mut cb = FakeCallbacks::with_request(&[]);
    let mut filter = h.factory.create();
    crate::downstream::scoped(&mut h.conn, || filter.on_request_headers(&mut cb, true));
    assert!(h.conn.metrics.is_empty());
  }

  #[test]
  fn the_realm_is_the_route_s_the_filter_s_or_the_request_s_uri() {
    let challenge = |h: &mut Harness, cb: &mut FakeCallbacks| match h.run(cb) {
      Outcome::Denied(_, _, challenge) => challenge,
      Outcome::Allowed => panic!("allowed"),
    };
    let request = || {
      FakeCallbacks::with_request(&[
        (":path", "/p?q=1"),
        (":authority", "h"),
        ("x-forwarded-proto", "https"),
      ])
    };
    let mut h = Harness::new(config(|c| c.realm = "of \"the\" \\filter".to_string()));
    assert_eq!(
      challenge(&mut h, &mut request()),
      "Basic realm=\"of \\\"the\\\" \\\\filter\""
    );
    let mut cb = request();
    cb.route = Some(route("", "route"));
    assert_eq!(challenge(&mut h, &mut cb), "Basic realm=\"route\"");
    // A route without a realm leaves the filter's.
    let mut cb = request();
    cb.route = Some(route("", ""));
    assert_eq!(
      challenge(&mut h, &mut cb),
      "Basic realm=\"of \\\"the\\\" \\\\filter\""
    );

    let mut h = Harness::new(config(|_| {}));
    assert_eq!(
      challenge(&mut h, &mut request()),
      "Basic realm=\"https://h/p?q=1\""
    );
    let mut cb = request();
    cb.route = Some(route("", "route"));
    assert_eq!(challenge(&mut h, &mut cb), "Basic realm=\"route\"");
    // The path as it came, cut at 256 bytes, and quotes in it escaped.
    let long = format!("/{}", "a\"".repeat(200));
    let mut cb = FakeCallbacks::with_request(&[
      (":path", "/rewritten"),
      ("x-envoy-original-path", &long),
      (":authority", "h"),
    ]);
    let escaped = format!("/{}a", "a\\\"".repeat(127));
    assert_eq!(
      challenge(&mut h, &mut cb),
      format!("Basic realm=\"://h{escaped}\"")
    );
    assert_eq!(
      challenge(&mut h, &mut FakeCallbacks::with_request(&[])),
      "Basic realm=\"\""
    );
  }

  #[test]
  fn a_route_s_users_take_the_place_of_the_filter_s() {
    let mut h = in_realm(|_| {});
    let wrong = denied(
      "Invalid username/password combination.",
      "invalid_credential_for_basic_auth",
      REALM,
    );
    let mut on_route = |users: &str, credential: &str| {
      let mut cb = FakeCallbacks::with_request(&[("authorization", &basic(credential))]);
      cb.route = Some(route(users, ""));
      h.run(&mut cb)
    };
    let carol = user("carol", "pw");
    assert_eq!(on_route(&carol, "carol:pw"), Outcome::Allowed);
    assert_eq!(on_route(&carol, "alice:secret"), wrong);
    // A route may have no users, and then lets nobody on.
    assert_eq!(on_route("", "alice:secret"), wrong);
    assert_eq!(on_route("\n# nobody\n", "alice:secret"), wrong);
    // A route configuration of another filter changes nothing.
    let mut cb = FakeCallbacks::with_request(&[("authorization", &basic("alice:secret"))]);
    cb.route = Some(Arc::new(0u8));
    assert_eq!(h.run(&mut cb), Outcome::Allowed);
  }

  #[test]
  fn the_user_s_name_goes_to_a_header_and_the_dynamic_metadata() {
    let mut h = in_realm(|c| {
      c.forward_username_header = "X-User".to_string();
      c.emit_dynamic_metadata = true;
      c.authentication_header = "X-Credential".to_string();
    });
    let mut cb = FakeCallbacks::with_request(&[
      ("x-user", "spoofed"),
      ("x-credential", &basic("alice:secret")),
      ("x-user", "spoofed too"),
      ("authorization", &basic("alice:wrong")),
    ]);
    assert_eq!(h.run(&mut cb), Outcome::Allowed);
    let headers = cb.request_headers.as_ref().unwrap();
    assert_eq!(headers.get_all(b"x-user"), [b"alice"]);
    // The credential stays.
    assert!(headers.contains(b"x-credential"));
    let username = cb.dynamic_metadata.filter_metadata["auth"].fields["username"]
      .kind
      .clone();
    assert_eq!(username, Some(Kind::StringValue("alice".to_string())));

    // A denied request gets neither, and `authorization` is not read.
    let mut cb = FakeCallbacks::with_request(&[
      ("x-user", "spoofed"),
      ("authorization", &basic("alice:secret")),
    ]);
    assert_eq!(
      h.run(&mut cb),
      denied(
        "Missing username and password.",
        "no_credential_for_basic_auth",
        REALM
      )
    );
    assert_eq!(
      cb.request_headers.as_ref().unwrap().get(b"x-user"),
      Some(&b"spoofed"[..])
    );
    assert!(cb.dynamic_metadata.filter_metadata.is_empty());

    // By default neither is set.
    let mut h = in_realm(|_| {});
    let mut cb = FakeCallbacks::with_request(&[("authorization", &basic("alice:secret"))]);
    assert_eq!(h.run(&mut cb), Outcome::Allowed);
    assert_eq!(cb.request_headers.as_ref().unwrap().len(), 1);
    assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  }

  #[test]
  fn htpasswd_lists() {
    let hash = "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=";
    let names = |list: &str| {
      let mut names: Vec<_> = read_htpasswd(list.as_bytes())
        .unwrap()
        .into_keys()
        .map(|n| String::from_utf8(n).unwrap())
        .collect();
      names.sort();
      names
    };
    assert_eq!(names(""), Vec::<String>::new());
    assert_eq!(names("\n\n# a:b\n"), Vec::<String>::new());
    assert_eq!(
      names(&format!("\n#c\na:{hash}\n\n b :{hash}\n")),
      [" b ", "a"]
    );
    let err = |list: &str| read_htpasswd(list.as_bytes()).err().unwrap();
    assert_eq!(
      err("a"),
      "basic auth: invalid htpasswd format, username:password is expected"
    );
    assert_eq!(err(" #c"), err("a"));
    assert_eq!(err("a:"), "basic auth: empty user name or password");
    assert_eq!(err(":x"), "basic auth: empty user name or password");
    assert_eq!(
      err(&format!("a:{hash}\na:{hash}")),
      "basic auth: duplicate users"
    );
    assert_eq!(
      err("a:W6ph5Mm5Pz8GgiULbPgzG37mj9g="),
      "basic auth: unsupported htpasswd format: please use {SHA}"
    );
    assert_eq!(err("a:{sha}W6ph5Mm5Pz8GgiULbPgzG37mj9g="), err("a:x"));
    assert_eq!(
      err("a:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g"),
      "basic auth: invalid htpasswd format, invalid SHA hash length"
    );
    // A carriage return is a part of the hash.
    assert_eq!(
      err(&format!("a:{hash}\r\n")),
      "basic auth: invalid htpasswd format, invalid SHA hash length"
    );
    // A hash that is no base64 is one no password has.
    let mut h = Harness::new(config(|c| {
      c.users = inline("a:{SHA}!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
    }));
    assert!(matches!(
      h.with_credential(&basic("a:")),
      Outcome::Denied(..)
    ));
  }

  #[test]
  fn invalid_configurations_are_rejected() {
    let err = |f: fn(&mut BasicAuth)| {
      let mut env = FakeConfigEnv::default();
      scoped(&mut env, || new_factory(&CTX, &config(f)))
        .err()
        .unwrap()
    };
    assert_eq!(
      err(|c| c.users = None),
      "Unexpected DataSource::specifier_case(): 0"
    );
    assert_eq!(
      err(|c| c.users = Some(Default::default())),
      "Proto constraint validation failed (BasicAuthValidationError.Users: embedded message \
       failed validation | caused by field: \"specifier\", reason: is required)"
    );
    assert_eq!(err(|c| c.users = inline("")), "DataSource cannot be empty");
    assert_eq!(
      err(|c| c.users = inline("a")),
      "basic auth: invalid htpasswd format, username:password is expected"
    );
    assert_eq!(
      err(|c| c.forward_username_header = "a\nb".to_string()),
      "Proto constraint validation failed (BasicAuthValidationError.ForwardUsernameHeader: value \
       does not match regex pattern \"^[^\\x00\\n\\r]*$\")"
    );
    assert_eq!(
      err(|c| c.authentication_header = "a\rb".to_string()),
      "Proto constraint validation failed (BasicAuthValidationError.AuthenticationHeader: value \
       does not match regex pattern \"^[^\\x00\\n\\r]*$\")"
    );
    for realm in ["a\tb", "a\u{7f}b", "\0"] {
      let mut env = FakeConfigEnv::default();
      let c = config(|c| c.realm = realm.to_string());
      assert_eq!(
        scoped(&mut env, || new_factory(&CTX, &c)).err().unwrap(),
        "Proto constraint validation failed (BasicAuthValidationError.Realm: value does not match \
         regex pattern \"^[^\\\\x00-\\\\x1f\\\\x7f]*$\")"
      );
    }

    let route_err = |f: fn(&mut BasicAuthPerRoute)| {
      let c = with(|c: &mut BasicAuthPerRoute| {
        c.users = inline("");
        f(c);
      });
      new_route_config(&c.encode_to_vec()).err().unwrap()
    };
    assert_eq!(
      route_err(|c| c.users = None),
      "Proto constraint validation failed (BasicAuthPerRouteValidationError.Users: value is \
       required)"
    );
    assert_eq!(
      route_err(|c| c.users = Some(Default::default())),
      "Proto constraint validation failed (BasicAuthPerRouteValidationError.Users: embedded \
       message failed validation | caused by field: \"specifier\", reason: is required)"
    );
    assert_eq!(
      route_err(|c| c.realm = "a\u{1f}".to_string()),
      "Proto constraint validation failed (BasicAuthPerRouteValidationError.Realm: value does not \
       match regex pattern \"^[^\\\\x00-\\\\x1f\\\\x7f]*$\")"
    );
    assert_eq!(
      route_err(|c| c.users = inline("b")),
      "basic auth: invalid htpasswd format, username:password is expected"
    );
    assert!(new_factory(&CTX, &[0xff]).is_err());
    assert!(new_route_config(&[0xff]).is_err());
  }
}
