//! The filter, through the filter callbacks.

use super::jwks::tests::{b64, signed};
use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filter::HttpCalloutError;
use crate::filter_state::{LifeSpan, Object};
use crate::filters::testing::FakeCallbacks;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::{BackoffStrategy, DataSource, HttpUri, RetryPolicy};
use envoy_types::pb::envoy::config::route::v3 as route;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Duration, Empty};
use pb::jwt_claim_to_header::PathSegment;
use pb::jwt_provider::NormalizePayload;
use pb::jwt_requirement::RequiresType;
use pb::{
  ExtractOnlyWithoutValidation,
  FilterStateRule,
  JwtCacheConfig,
  JwtClaimToHeader,
  JwtHeader,
  JwtRequirement,
  JwtRequirementAndList,
  JwtRequirementOrList,
  ProviderWithAudiences,
  RemoteJwks,
  RequirementRule,
};

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "jwt",
  local_cluster: "",
};

const NOW: u64 = 1_700_000_000;

fn hmac(secret: &'static [u8]) -> impl Fn(&[u8]) -> Vec<u8> {
  move |d| {
    ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret), d)
      .as_ref()
      .to_vec()
  }
}

/// A JWT of `payload` that the provider made by `provider` verifies.
fn token(payload: &str) -> String {
  signed(r#"{"alg":"HS256","typ":"JWT"}"#, payload, hmac(b"secret"))
}

fn good() -> String {
  token(r#"{"iss":"iss","sub":"me","aud":"api","exp":1700000100}"#)
}

fn inline(s: &str) -> DataSource {
  with(|d: &mut DataSource| d.specifier = Some(Specifier::InlineString(s.to_string())))
}

fn provider(f: impl FnOnce(&mut JwtProvider)) -> JwtProvider {
  with(|p: &mut JwtProvider| {
    p.issuer = "iss".to_string();
    let jwks = format!(r#"{{"keys":[{{"kty":"oct","k":"{}"}}]}}"#, b64(b"secret"));
    p.jwks_source_specifier = Some(JwksSourceSpecifier::LocalJwks(inline(&jwks)));
    f(p);
  })
}

fn by_name(name: &str) -> JwtRequirement {
  with(|r: &mut JwtRequirement| {
    r.requires_type = Some(RequiresType::ProviderName(name.to_string()))
  })
}

fn requires(t: RequiresType) -> JwtRequirement {
  with(|r: &mut JwtRequirement| r.requires_type = Some(t))
}

fn any(rs: Vec<JwtRequirement>) -> JwtRequirement {
  requires(RequiresType::RequiresAny(with(
    |l: &mut JwtRequirementOrList| l.requirements = rs,
  )))
}

fn all(rs: Vec<JwtRequirement>) -> JwtRequirement {
  requires(RequiresType::RequiresAll(with(
    |l: &mut JwtRequirementAndList| l.requirements = rs,
  )))
}

fn route_match(f: impl FnOnce(&mut RouteMatch)) -> RouteMatch {
  with(|m: &mut RouteMatch| {
    m.path_specifier = Some(PathSpecifier::Prefix("/".to_string()));
    f(m);
  })
}

fn rule(m: RouteMatch, r: Option<JwtRequirement>) -> RequirementRule {
  with(|rule: &mut RequirementRule| {
    rule.r#match = Some(m);
    rule.requirement_type = r.map(RequirementType::Requires);
  })
}

/// A configuration with provider `p` of `provider`, required on every path.
fn config(f: impl FnOnce(&mut JwtAuthentication)) -> Vec<u8> {
  with(|c: &mut JwtAuthentication| {
    c.providers.insert("p".to_string(), provider(|_| {}));
    c.rules.push(rule(route_match(|_| {}), Some(by_name("p"))));
    f(c);
  })
  .encode_to_vec()
}

struct Harness {
  factory: Box<dyn HttpFilterFactory>,
  env: FakeConfigEnv,
  conn: FakeConnection,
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

  /// The filter's answer to the request of `cb`, and the stats it counted.
  fn run(&mut self, cb: &mut FakeCallbacks) -> (HeadersStatus, Vec<String>) {
    let (_, status) = self.start(cb);
    assert_eq!(
      status == HeadersStatus::StopIteration,
      !cb.replies.is_empty()
    );
    (status, self.counted())
  }

  /// A new filter, and its answer to the request headers of `cb`.
  fn start(&mut self, cb: &mut FakeCallbacks) -> (Box<dyn HttpFilter>, HeadersStatus) {
    let mut filter = self.factory.create();
    cb.now_ms = cb.now_ms.max(NOW * 1000);
    let status = crate::downstream::scoped(&mut self.conn, || filter.on_request_headers(cb, true));
    (filter, status)
  }

  /// Hands `result` to the callout `id` of `filter`.
  fn done(
    &mut self,
    filter: &mut Box<dyn HttpFilter>,
    cb: &mut FakeCallbacks,
    id: u64,
    result: HttpCalloutResult,
  ) {
    crate::downstream::scoped(&mut self.conn, || {
      filter.on_http_callout_done(cb, id, result)
    });
  }

  /// The stats counted since last asked.
  fn counted(&mut self) -> Vec<String> {
    std::mem::take(&mut self.conn.metrics)
      .iter()
      .map(|(id, _)| {
        let name = &self.env.defined[id - 10].1;
        name
          .strip_prefix("http.ingress.jwt_authn.")
          .unwrap()
          .to_string()
      })
      .collect()
  }

  /// The reply to a request with `headers`, if any, and the request's headers after.
  fn request(&mut self, headers: &[(&str, &str)]) -> (Option<LocalReply>, HeaderMap) {
    let mut cb = request(headers);
    self.run(&mut cb);
    (cb.replies.pop(), cb.request_headers.unwrap())
  }

  /// The status of a request with `headers`: the reply's body, or "OK".
  fn status(&mut self, headers: &[(&str, &str)]) -> String {
    match self.request(headers).0 {
      Some(r) => String::from_utf8(r.body).unwrap(),
      None => "OK".to_string(),
    }
  }
}

fn request(extra: &[(&str, &str)]) -> FakeCallbacks {
  let h = vec![
    (":method", "GET"),
    (":path", "/p"),
    (":authority", "h"),
    ("x-forwarded-proto", "https"),
  ];
  let mut cb = FakeCallbacks::with_request(&h);
  let headers = cb.request_headers.as_mut().unwrap();
  for (k, v) in extra {
    if k.starts_with(':') {
      headers.set(k.as_bytes(), v.as_bytes());
    } else {
      headers.add(k.as_bytes(), v.as_bytes());
    }
  }
  cb
}

fn bearer(token: &str) -> String {
  format!("Bearer {token}")
}

fn names(names: &[&str]) -> Vec<String> {
  names.iter().map(|s| s.to_string()).collect()
}

fn header(reply: &LocalReply, name: &str) -> Option<String> {
  reply
    .headers
    .iter()
    .find(|(k, _)| k == name.as_bytes())
    .map(|(_, v)| String::from_utf8(v.clone()).unwrap())
}

fn extracted(cb: &FakeCallbacks) -> Option<&Struct> {
  cb.dynamic_metadata.filter_metadata.get(METADATA_NAMESPACE)
}

use envoy_types::pb::google::protobuf::Struct;

#[test]
fn a_verified_jwt_is_allowed_and_removed() {
  let mut h = Harness::new(config(|_| {}));
  let auth = bearer(&good());
  let mut cb = request(&[("authorization", &auth)]);
  assert_eq!(
    h.run(&mut cb),
    (
      HeadersStatus::Continue,
      names(&["jwt_cache_miss", "allowed"])
    )
  );
  let headers = cb.request_headers.as_ref().unwrap();
  assert_eq!(headers.get(b"authorization"), None);
  assert!(extracted(&cb).is_none());
  // Kept when forwarded.
  let mut h = Harness::new(config(|c| {
    c.providers
      .insert("p".to_string(), provider(|p| p.forward = true));
  }));
  let (reply, headers) = h.request(&[("authorization", &auth)]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b"authorization"), Some(auth.as_bytes()));
}

#[test]
fn a_missing_jwt_is_denied_without_an_error() {
  let mut h = Harness::new(config(|_| {}));
  let mut cb = request(&[]);
  assert_eq!(
    h.run(&mut cb),
    (HeadersStatus::StopIteration, names(&["denied"]))
  );
  let r = &cb.replies[0];
  assert_eq!((r.status, &r.body[..]), (401, &b"Jwt is missing"[..]));
  assert_eq!(r.details, "jwt_authn_access_denied{Jwt_is_missing}");
  assert_eq!(
    header(r, "www-authenticate").as_deref(),
    Some(r#"Bearer realm="https://h/p""#)
  );
  assert_eq!(r.remove_headers, vec![b"www-authenticate".to_vec()]);
}

#[test]
fn a_bad_jwt_is_denied_with_an_error() {
  let mut h = Harness::new(config(|_| {}));
  let wrong = signed(r#"{"alg":"HS256"}"#, r#"{"iss":"iss"}"#, hmac(b"other"));
  let long_path = format!("/{}", "a".repeat(300));
  let mut cb = request(&[
    ("authorization", &bearer(&wrong)),
    ("x-envoy-original-path", &long_path),
  ]);
  h.run(&mut cb);
  let r = &cb.replies[0];
  assert_eq!(
    (r.status, &r.body[..]),
    (401, &b"Jwt verification fails"[..])
  );
  assert_eq!(r.details, "jwt_authn_access_denied{Jwt_verification_fails}");
  assert_eq!(
    header(r, "www-authenticate"),
    Some(format!(
      r#"Bearer realm="https://h{}", error="invalid_token""#,
      &long_path[.. 256]
    ))
  );
  let cases = [
    (
      "not a jwt",
      "Jwt is not in the form of Header.Payload.Signature with two dots and 3 sections",
    ),
    ("YQ.e30.c", "Jwt header is an invalid JSON"),
    ("a.e30.c", "Jwt header is an invalid Base64url encoded"),
  ];
  for (t, want) in cases {
    assert_eq!(h.status(&[("authorization", &bearer(t))]), want, "{t}");
  }
  // Without a path, the realm is empty.
  let mut h = Harness::new(config(|c| {
    c.rules[0].r#match = Some(route_match(|m| {
      m.path_specifier = Some(PathSpecifier::ConnectMatcher(Default::default()))
    }));
  }));
  let mut cb = FakeCallbacks::with_request(&[
    (":method", "CONNECT"),
    (":authority", "h:443"),
    ("authorization", "Bearer x"),
  ]);
  h.run(&mut cb);
  assert_eq!(
    header(&cb.replies[0], "www-authenticate").as_deref(),
    Some(r#"Bearer realm="", error="invalid_token""#)
  );
}

#[test]
fn claims_are_checked() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| p.audiences = vec!["api".to_string()]),
    );
  }));
  let cases = [
    (r#"{"iss":"iss","aud":"api"}"#, "OK"),
    (r#"{"iss":"iss","aud":["x","https://api/"]}"#, "OK"),
    (
      r#"{"iss":"iss","aud":"other"}"#,
      "Audiences in Jwt are not allowed",
    ),
    (r#"{"iss":"iss"}"#, "Audiences in Jwt are not allowed"),
    (
      r#"{"iss":"other","aud":"api"}"#,
      "Jwt issuer is not configured",
    ),
    (r#"{"aud":"api"}"#, "Jwt issuer is not configured"),
    (r#"{"iss":"iss","aud":"api","exp":1699999940}"#, "OK"),
    (
      r#"{"iss":"iss","aud":"api","exp":1699999939}"#,
      "Jwt is expired",
    ),
    (r#"{"iss":"iss","aud":"api","nbf":1700000060}"#, "OK"),
    (
      r#"{"iss":"iss","aud":"api","nbf":1700000061}"#,
      "Jwt not yet valid",
    ),
  ];
  for (payload, want) in cases {
    let auth = bearer(&token(payload));
    assert_eq!(h.status(&[("authorization", &auth)]), want, "{payload}");
  }
  let (reply, _) = h.request(&[("authorization", &bearer(&token(r#"{"iss":"iss"}"#)))]);
  let r = reply.unwrap();
  assert_eq!(r.status, 403);
  assert_eq!(
    header(&r, "www-authenticate").as_deref(),
    Some(r#"Bearer realm="https://h/p", error="invalid_token""#)
  );
}

#[test]
fn provider_checks_apply_in_order() {
  let subjects = with(|s: &mut StringMatcherProto| {
    s.match_pattern = Some(MatchPattern::Prefix("spiffe://".to_string()))
  });
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| {
        p.subjects = Some(subjects);
        p.max_lifetime = Some(with(|d: &mut Duration| d.seconds = 100));
        p.allowed_algorithms = vec![Algorithm::Hs256 as i32, Algorithm::Eddsa as i32];
        p.clock_skew_seconds = 10;
      }),
    );
  }));
  let cases = [
    (r#"{"iss":"iss","sub":"spiffe://a","exp":1700000099}"#, "OK"),
    (
      r#"{"iss":"iss","sub":"spiffe://a","exp":1700000100}"#,
      "Jwt verification fails",
    ),
    (
      r#"{"iss":"iss","sub":"spiffe://a"}"#,
      "Jwt verification fails",
    ),
    (
      r#"{"iss":"iss","sub":"other","exp":1700000099}"#,
      "Jwt verification fails",
    ),
    (
      r#"{"iss":"iss","exp":1700000099}"#,
      "Jwt verification fails",
    ),
    (r#"{"iss":"iss","sub":"spiffe://a","exp":1699999990}"#, "OK"),
    (
      r#"{"iss":"iss","sub":"spiffe://a","exp":1699999989}"#,
      "Jwt is expired",
    ),
  ];
  for (payload, want) in cases {
    let auth = bearer(&token(payload));
    assert_eq!(h.status(&[("authorization", &auth)]), want, "{payload}");
  }
  let hs384 = signed(
    r#"{"alg":"HS384"}"#,
    r#"{"iss":"iss","sub":"spiffe://a","exp":1700000099}"#,
    |_| vec![1],
  );
  assert_eq!(
    h.status(&[("authorization", &bearer(&hs384))]),
    "Jwt algorithm is not allowed"
  );
  // A JWT must expire when required to.
  let mut h = Harness::new(config(|c| {
    c.providers
      .insert("p".to_string(), provider(|p| p.require_expiration = true));
  }));
  let auth = bearer(&token(r#"{"iss":"iss"}"#));
  assert_eq!(
    h.status(&[("authorization", &auth)]),
    "Jwt verification fails"
  );
  assert_eq!(h.status(&[("authorization", &bearer(&good()))]), "OK");
}

#[test]
fn tokens_are_found_where_providers_say() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| {
        p.from_headers = vec![
          with(|j: &mut JwtHeader| {
            j.name = "X-Jwt".to_string();
            j.value_prefix = "Token ".to_string();
          }),
          with(|j: &mut JwtHeader| j.name = "x-raw".to_string()),
        ];
        p.from_params = vec!["jwt".to_string()];
        p.from_cookies = vec!["session".to_string()];
      }),
    );
  }));
  let t = good();
  let prefixed = format!("a=1, Token  \"{t}");
  let (reply, headers) = h.request(&[("x-jwt", &prefixed)]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b"x-jwt"), None);
  // The token is the rest of the value.
  let quoted = format!("Token {t}\"");
  assert_eq!(
    h.status(&[("x-jwt", &quoted)]),
    "Jwt signature is an invalid Base64url encoded"
  );
  assert_eq!(h.status(&[("x-raw", &t)]), "OK");
  // The prefix must be there.
  assert_eq!(h.status(&[("x-jwt", &t)]), "Jwt is missing");
  // Not the default locations.
  assert_eq!(
    h.status(&[("authorization", &bearer(&t))]),
    "Jwt is missing"
  );
  let path = format!("/p?a=1&jwt={t}&b=2");
  let (reply, headers) = h.request(&[(":path", &path)]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b":path"), Some(&b"/p?a=1&b=2"[..]));
  let cookie = format!("a=b; session={t}; session=x");
  let (reply, headers) = h.request(&[("cookie", &cookie)]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b"cookie"), Some(cookie.as_bytes()));
  // Every token must verify, the last found first.
  let path = format!("/p?jwt={t}");
  assert_eq!(
    h.status(&[(":path", &path), ("x-raw", "bad")]),
    "Jwt is not in the form of Header.Payload.Signature with two dots and 3 sections"
  );
}

#[test]
fn tokens_are_in_the_bearer_header_or_the_access_token_by_default() {
  let mut h = Harness::new(config(|_| {}));
  let t = good();
  let path = format!("/p?access_token={t}");
  let (reply, headers) = h.request(&[(":path", &path)]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b":path"), Some(&b"/p"[..]));
  assert_eq!(h.status(&[("authorization", &t)]), "Jwt is missing");
  assert_eq!(
    h.status(&[("authorization", &format!("Bearer  {t}"))]),
    "OK"
  );
}

#[test]
fn verified_claims_are_forwarded() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| {
        p.forward_payload_header = "X-Payload".to_string();
        p.claim_to_headers = vec![
          with(|c: &mut JwtClaimToHeader| {
            c.header_name = "x-sub".to_string();
            c.claim_name = "sub".to_string();
          }),
          with(|c: &mut JwtClaimToHeader| {
            c.header_name = "x-nested".to_string();
            c.claim_name = "o.k".to_string();
          }),
          with(|c: &mut JwtClaimToHeader| {
            c.header_name = "x-dotted".to_string();
            c.claim_path = ["a.b", "c"]
              .iter()
              .map(|k| with(|s: &mut PathSegment| s.key = k.to_string()))
              .collect();
          }),
          with(|c: &mut JwtClaimToHeader| {
            c.header_name = "x-empty".to_string();
            c.claim_name = "e".to_string();
          }),
          with(|c: &mut JwtClaimToHeader| {
            c.header_name = "x-missing".to_string();
            c.claim_name = "missing".to_string();
          }),
        ];
      }),
    );
  }));
  let payload = r#"{"iss":"iss","sub":"me","o":{"k":2},"a.b":{"c":true},"e":""}"#;
  let t = token(payload);
  let (reply, headers) = h.request(&[
    ("authorization", &bearer(&t)),
    ("x-sub", "spoofed"),
    ("x-missing", "spoofed"),
    ("x-payload", "spoofed"),
  ]);
  assert!(reply.is_none());
  assert_eq!(
    headers.get_all(b"x-payload"),
    vec![b64(payload.as_bytes()).as_bytes()]
  );
  assert_eq!(headers.get_all(b"x-sub"), vec![&b"me"[..]]);
  assert_eq!(headers.get(b"x-nested"), Some(&b"2"[..]));
  assert_eq!(headers.get(b"x-dotted"), Some(&b"true"[..]));
  assert_eq!(headers.get(b"x-empty"), None);
  assert_eq!(headers.get(b"x-missing"), None);
  // Spoofed headers are removed even when no JWT is required.
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| {
        p.forward_payload_header = "x-payload".to_string();
        p.pad_forward_payload_header = true;
      }),
    );
    c.rules.insert(
      0,
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Prefix("/open".to_string()))),
        None,
      ),
    );
  }));
  let (reply, headers) = h.request(&[(":path", "/open"), ("x-payload", "spoofed")]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b"x-payload"), None);
  let payload = r#"{"iss":"iss"}"#;
  let (_, headers) = h.request(&[("authorization", &bearer(&token(payload)))]);
  assert_eq!(
    headers.get(b"x-payload"),
    Some(format!("{}==", b64(payload.as_bytes())).as_bytes())
  );
}

#[test]
fn verified_jwts_go_to_metadata() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| {
        p.payload_in_metadata = "payload".to_string();
        p.header_in_metadata = "header".to_string();
        p.failed_status_in_metadata = "failed".to_string();
        p.normalize_payload_in_metadata = Some(with(|n: &mut NormalizePayload| {
          n.space_delimited_claims = vec!["scope".to_string()]
        }));
        p.clear_route_cache = true;
      }),
    );
  }));
  let t = token(r#"{"iss":"iss","scope":"a b"}"#);
  let mut cb = request(&[("authorization", &bearer(&t))]);
  h.run(&mut cb);
  assert!(cb.replies.is_empty());
  let m = extracted(&cb).unwrap();
  let Some(Kind::StructValue(payload)) = &m.fields["payload"].kind else {
    panic!("{m:?}");
  };
  assert!(matches!(&payload.fields["scope"].kind, Some(Kind::ListValue(l)) if l.values.len() == 2));
  let Some(Kind::StructValue(header)) = &m.fields["header"].kind else {
    panic!("{m:?}");
  };
  assert_eq!(
    header.fields["typ"].kind,
    Some(Kind::StringValue("JWT".to_string()))
  );
  assert!(!m.fields.contains_key("failed"));
  assert_eq!(cb.cleared_route_cache, 1);
  // A failure's status.
  let mut cb = request(&[("authorization", "Bearer bad")]);
  h.run(&mut cb);
  let m = extracted(&cb).unwrap();
  let Some(Kind::StructValue(failed)) = &m.fields["failed"].kind else {
    panic!("{m:?}");
  };
  assert_eq!(failed.fields["code"].kind, Some(Kind::NumberValue(4.0)));
  assert_eq!(cb.cleared_route_cache, 0);
  // Without a token, the status goes to the only provider's metadata.
  let mut cb = request(&[]);
  h.run(&mut cb);
  let m = extracted(&cb).unwrap();
  let Some(Kind::StructValue(failed)) = &m.fields["failed"].kind else {
    panic!("{m:?}");
  };
  assert_eq!(failed.fields["code"].kind, Some(Kind::NumberValue(1.0)));
  assert_eq!(
    failed.fields["message"].kind,
    Some(Kind::StringValue("Jwt is missing".to_string()))
  );
}

#[test]
fn requirements_combine() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "other".to_string(),
      provider(|p| {
        p.issuer = "other".to_string();
        p.from_headers = vec![with(|j: &mut JwtHeader| j.name = "x-other".to_string())];
        p.payload_in_metadata = "other".to_string();
      }),
    );
    c.rules = vec![
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/any-failed".to_string()))),
        Some(any(vec![
          by_name("p"),
          requires(RequiresType::AllowMissingOrFailed(Empty::default())),
        ])),
      ),
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/any".to_string()))),
        Some(any(vec![by_name("p"), by_name("other")])),
      ),
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/all".to_string()))),
        Some(all(vec![by_name("p"), by_name("other")])),
      ),
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/missing".to_string()))),
        Some(any(vec![
          by_name("p"),
          requires(RequiresType::AllowMissing(Empty::default())),
        ])),
      ),
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/failed".to_string()))),
        Some(requires(RequiresType::AllowMissingOrFailed(
          Empty::default(),
        ))),
      ),
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/audiences".to_string()))),
        Some(requires(RequiresType::ProviderAndAudiences(with(
          |p: &mut ProviderWithAudiences| {
            p.provider_name = "p".to_string();
            p.audiences = vec!["other".to_string()];
          },
        )))),
      ),
    ];
  }));
  let p = bearer(&good());
  let other = token(r#"{"iss":"other"}"#);
  let bad = "Bearer bad";
  let bad_form = "Jwt is not in the form of Header.Payload.Signature with two dots and 3 sections";
  type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
  let cases: Vec<Case> = vec![
    ("/any", vec![("authorization", &p)], "OK"),
    ("/any", vec![("x-other", &other)], "OK"),
    ("/any", vec![], "Jwt is missing"),
    ("/any", vec![("authorization", bad)], bad_form),
    (
      "/any",
      vec![("authorization", bad), ("x-other", &other)],
      "OK",
    ),
    (
      "/all",
      vec![("authorization", &p), ("x-other", &other)],
      "OK",
    ),
    ("/all", vec![("authorization", &p)], "Jwt is missing"),
    ("/all", vec![("x-other", &other)], "Jwt is missing"),
    ("/missing", vec![], "OK"),
    ("/missing", vec![("authorization", &p)], "OK"),
    ("/missing", vec![("authorization", bad)], bad_form),
    ("/failed", vec![("authorization", bad)], "OK"),
    ("/failed", vec![], "OK"),
    ("/any-failed", vec![("authorization", bad)], "OK"),
    ("/any-failed", vec![], "OK"),
    ("/any-failed", vec![("authorization", &p)], "OK"),
    (
      "/audiences",
      vec![("authorization", &p)],
      "Audiences in Jwt are not allowed",
    ),
  ];
  for (path, extra, want) in cases {
    let mut headers = vec![(":path", path)];
    headers.extend(extra.iter().copied());
    assert_eq!(h.status(&headers), want, "{path} {extra:?}");
  }
  // Allowing a missing JWT does not verify the JWTs of other providers.
  let mut cb = request(&[(":path", "/missing"), ("x-other", &other)]);
  assert_eq!(h.run(&mut cb).0, HeadersStatus::Continue);
  assert!(extracted(&cb).is_none());
  let mut cb = request(&[(":path", "/failed"), ("x-other", &other)]);
  assert_eq!(h.run(&mut cb).0, HeadersStatus::Continue);
  assert!(extracted(&cb).unwrap().fields.contains_key("other"));
}

#[test]
fn unverified_jwts_can_be_extracted() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| p.payload_in_metadata = "payload".to_string()),
    );
    c.rules = vec![rule(
      route_match(|_| {}),
      Some(requires(RequiresType::ExtractOnlyWithoutValidation(
        ExtractOnlyWithoutValidation::default(),
      ))),
    )];
  }));
  let wrong = signed(r#"{"alg":"HS256"}"#, r#"{"iss":"iss"}"#, hmac(b"other"));
  let mut cb = request(&[("authorization", &bearer(&wrong))]);
  assert_eq!(
    h.run(&mut cb),
    (HeadersStatus::Continue, names(&["allowed"]))
  );
  let headers = cb.request_headers.as_ref().unwrap();
  assert_eq!(
    headers.get(b"x-jwt-signature-verified"),
    Some(&b"false"[..])
  );
  let (reply, headers) = h.request(&[]);
  assert!(reply.is_none());
  assert_eq!(headers.get(b"x-jwt-signature-verified"), None);
  let (_, headers) = h.request(&[("authorization", &bearer(&good()))]);
  assert_eq!(headers.get(b"x-jwt-signature-verified"), None);
  // A JWT that fails does not stop the others from being extracted.
  let path = format!("/p?access_token={wrong}");
  let mut cb = request(&[(":path", &path), ("authorization", &bearer(&good()))]);
  h.run(&mut cb);
  assert!(extracted(&cb).unwrap().fields.contains_key("payload"));
  let headers = cb.request_headers.as_ref().unwrap();
  assert_eq!(headers.get(b"x-jwt-signature-verified"), None);
}

#[test]
fn rules_match_requests() {
  let mut h = Harness::new(config(|c| {
    c.rules = vec![
      rule(
        route_match(|m| {
          m.path_specifier = Some(PathSpecifier::Prefix("/Open".to_string()));
          m.case_sensitive = Some(with(
            |b: &mut envoy_types::pb::google::protobuf::BoolValue| b.value = false,
          ));
        }),
        None,
      ),
      rule(
        route_match(|m| {
          m.path_specifier = Some(PathSpecifier::PathSeparatedPrefix("/sep".to_string()))
        }),
        None,
      ),
      rule(
        route_match(|m| {
          m.headers = vec![with(|h: &mut route::HeaderMatcher| {
            h.name = "x-open".to_string();
            h.header_match_specifier = Some(
              route::header_matcher::HeaderMatchSpecifier::PresentMatch(true),
            );
          })];
        }),
        None,
      ),
      rule(
        route_match(|m| {
          m.query_parameters = vec![with(|q: &mut route::QueryParameterMatcher| {
            q.name = "open".to_string();
            q.query_parameter_match_specifier = Some(
              route::query_parameter_matcher::QueryParameterMatchSpecifier::PresentMatch(true),
            );
          })];
        }),
        None,
      ),
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::ConnectMatcher(Default::default()))),
        None,
      ),
      rule(
        route_match(|m| {
          m.path_specifier = Some(PathSpecifier::PathMatchPolicy(
            crate::router::uri_template::tests::matcher_config("/t/{id}"),
          ))
        }),
        None,
      ),
      rule(route_match(|_| {}), Some(by_name("p"))),
    ];
  }));
  let missing = "Jwt is missing";
  let cases = [
    (vec![(":path", "/open/x")], "OK"),
    (vec![(":path", "/OPEN?x")], "OK"),
    (vec![(":path", "/sep")], "OK"),
    (vec![(":path", "/sep/x")], "OK"),
    (vec![(":path", "/sep?x")], "OK"),
    (vec![(":path", "/sepx")], missing),
    (vec![("x-open", "")], "OK"),
    (vec![(":path", "/p?open")], "OK"),
    (vec![(":path", "/p?x&open=1")], "OK"),
    (vec![(":method", "CONNECT")], "OK"),
    (vec![(":path", "/t/1?x#y")], "OK"),
    (vec![(":path", "/t/1/2")], missing),
    (vec![], missing),
  ];
  for (headers, want) in cases {
    let mut cb = request(&[]);
    for (k, v) in &headers {
      cb.request_headers
        .as_mut()
        .unwrap()
        .set(k.as_bytes(), v.as_bytes());
    }
    let (status, _) = h.run(&mut cb);
    let got = if status == HeadersStatus::Continue {
      "OK"
    } else {
      missing
    };
    assert_eq!(got, want, "{headers:?}");
  }
}

#[test]
fn rules_without_a_match_fall_back_to_filter_state() {
  let mut h = Harness::new(config(|c| {
    c.rules = vec![rule(
      route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/rule".to_string()))),
      Some(by_name("p")),
    )];
    c.filter_state_rules = Some(with(|f: &mut FilterStateRule| {
      f.name = "jwt_selector".to_string();
      f.requires.insert("strict".to_string(), by_name("p"));
    }));
  }));
  let missing = "Jwt is missing";
  assert_eq!(h.status(&[(":path", "/rule")]), missing);
  assert_eq!(h.status(&[]), "OK");
  for (value, want) in [("strict", missing), ("other", "OK")] {
    let mut cb = request(&[]);
    cb.filter_state.set(
      "jwt_selector",
      Object::Bytes(value.as_bytes().to_vec()),
      LifeSpan::FilterChain,
    );
    let (status, _) = h.run(&mut cb);
    assert_eq!(status == HeadersStatus::Continue, want == "OK", "{value}");
  }
}

#[test]
fn routes_can_disable_or_pick_requirements() {
  let mut h = Harness::new(config(|c| {
    c.requirement_map.insert("strict".to_string(), by_name("p"));
    c.requirement_map.insert(
      "lenient".to_string(),
      requires(RequiresType::AllowMissing(Empty::default())),
    );
  }));
  let route = |c: PerRouteConfig| new_route_config(&c.encode_to_vec()).unwrap();
  let per_route = |s: RequirementSpecifier| {
    route(with(|c: &mut PerRouteConfig| {
      c.requirement_specifier = Some(s)
    }))
  };
  let mut cb = request(&[]);
  cb.route = Some(per_route(RequirementSpecifier::Disabled(true)));
  assert_eq!(
    h.run(&mut cb),
    (HeadersStatus::Continue, names(&["allowed"]))
  );
  let mut cb = request(&[]);
  cb.route = Some(per_route(RequirementSpecifier::RequirementName(
    "lenient".to_string(),
  )));
  assert_eq!(h.run(&mut cb).0, HeadersStatus::Continue);
  // Allowing a missing JWT does not allow a bad one.
  let mut cb = request(&[("authorization", "Bearer bad")]);
  cb.route = Some(per_route(RequirementSpecifier::RequirementName(
    "lenient".to_string(),
  )));
  assert_eq!(h.run(&mut cb).0, HeadersStatus::StopIteration);
  let mut cb = request(&[]);
  cb.route = Some(per_route(RequirementSpecifier::RequirementName(
    "strict".to_string(),
  )));
  assert_eq!(h.run(&mut cb).0, HeadersStatus::StopIteration);
  let mut cb = request(&[]);
  cb.route = Some(per_route(RequirementSpecifier::RequirementName(
    "nope".to_string(),
  )));
  assert_eq!(
    h.run(&mut cb),
    (HeadersStatus::StopIteration, names(&["denied"]))
  );
  let r = &cb.replies[0];
  let message = "Wrong requirement_name: nope. It should be one of [lenient,strict]";
  assert_eq!(
    (r.status, String::from_utf8(r.body.clone()).unwrap()),
    (403, format!("Failed JWT authentication: {message}"))
  );
  assert_eq!(
    r.details,
    "jwt_authn_access_denied{Wrong_requirement_name:_nope._It_should_be_one_of_[lenient,strict]}"
  );
  assert!(r.headers.is_empty());
  for bad in [
    RequirementSpecifier::Disabled(false),
    RequirementSpecifier::RequirementName(String::new()),
  ] {
    assert!(new_route_config(
      &with(|c: &mut PerRouteConfig| c.requirement_specifier = Some(bad)).encode_to_vec()
    )
    .is_err());
  }
  assert!(new_route_config(&PerRouteConfig::default().encode_to_vec()).is_err());
}

#[test]
fn cors_preflights_can_bypass() {
  let mut h = Harness::new(config(|c| c.bypass_cors_preflight = true));
  let preflight = [
    (":method", "OPTIONS"),
    ("origin", "http://o"),
    ("access-control-request-method", "GET"),
  ];
  let mut cb = request(&preflight);
  assert_eq!(
    h.run(&mut cb),
    (
      HeadersStatus::Continue,
      names(&["cors_preflight_bypassed", "allowed"])
    )
  );
  for i in 0 .. 3 {
    let mut partial = preflight.to_vec();
    partial[i].1 = "";
    assert_eq!(h.status(&partial), "Jwt is missing", "{partial:?}");
  }
  let mut h = Harness::new(config(|_| {}));
  assert_eq!(h.status(&preflight), "Jwt is missing");
}

#[test]
fn failure_responses_can_be_stripped() {
  let mut h = Harness::new(config(|c| {
    c.strip_failure_response = true;
    c.requirement_map.insert("strict".to_string(), by_name("p"));
  }));
  let (reply, _) = h.request(&[("authorization", "Bearer bad")]);
  let r = reply.unwrap();
  assert_eq!(
    (r.status, r.body.is_empty(), r.headers.is_empty()),
    (401, true, true)
  );
  assert!(r
    .details
    .starts_with("jwt_authn_access_denied{Jwt_is_not_in_the_form"));
  let mut cb = request(&[]);
  cb.route = Some(
    new_route_config(
      &with(|c: &mut PerRouteConfig| {
        c.requirement_specifier = Some(RequirementSpecifier::RequirementName("x".to_string()))
      })
      .encode_to_vec(),
    )
    .unwrap(),
  );
  h.run(&mut cb);
  assert!(cb.replies[0].body.is_empty());
}

#[test]
fn verified_jwts_are_cached() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| p.jwt_cache_config = Some(JwtCacheConfig::default())),
    );
    c.rules.push(rule(
      route_match(|_| {}),
      Some(any(vec![by_name("p"), by_name("p")])),
    ));
  }));
  let auth = bearer(&good());
  let mut cb = request(&[("authorization", &auth)]);
  assert_eq!(h.run(&mut cb).1, names(&["jwt_cache_miss", "allowed"]));
  let mut cb = request(&[("authorization", &auth)]);
  assert_eq!(h.run(&mut cb).1, names(&["jwt_cache_hit", "allowed"]));
  // Not once it expires.
  let mut cb = request(&[("authorization", &auth)]);
  cb.now_ms = (1_700_000_100 + 61) * 1000;
  assert_eq!(h.run(&mut cb).1, names(&["jwt_cache_miss", "denied"]));
  // Misses count without a cache.
  let mut h = Harness::new(config(|_| {}));
  let mut cb = request(&[("authorization", &auth)]);
  assert_eq!(h.run(&mut cb).1, names(&["jwt_cache_miss", "allowed"]));
  // But not for requirements that are not of one provider.
  let mut h = Harness::new(config(|c| {
    c.rules = vec![rule(
      route_match(|_| {}),
      Some(requires(RequiresType::AllowMissingOrFailed(
        Empty::default(),
      ))),
    )];
  }));
  let mut cb = request(&[("authorization", &auth)]);
  assert_eq!(h.run(&mut cb).1, names(&["allowed"]));
  // Nor do they fill the cache.
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      provider(|p| p.jwt_cache_config = Some(JwtCacheConfig::default())),
    );
    c.rules.insert(
      0,
      rule(
        route_match(|m| m.path_specifier = Some(PathSpecifier::Path("/lenient".to_string()))),
        Some(requires(RequiresType::AllowMissingOrFailed(
          Empty::default(),
        ))),
      ),
    );
  }));
  let mut cb = request(&[(":path", "/lenient"), ("authorization", &auth)]);
  assert_eq!(h.run(&mut cb).1, names(&["allowed"]));
  let mut cb = request(&[("authorization", &auth)]);
  assert_eq!(h.run(&mut cb).1, names(&["jwt_cache_miss", "allowed"]));
  // A JWT one requirement verified is cached for the next of the same request, if it fits.
  let twice = |max_token_size: u32| {
    let mut h = Harness::new(config(|c| {
      c.providers.insert(
        "p".to_string(),
        provider(|p| {
          p.forward = true;
          p.jwt_cache_config = Some(with(|c: &mut JwtCacheConfig| {
            c.jwt_max_token_size = max_token_size
          }));
        }),
      );
      c.rules[0] = rule(
        route_match(|_| {}),
        Some(all(vec![by_name("p"), by_name("p")])),
      );
    }));
    let mut cb = request(&[("authorization", &auth)]);
    h.run(&mut cb).1
  };
  assert_eq!(
    twice(0),
    names(&["jwt_cache_hit", "jwt_cache_miss", "allowed"])
  );
  assert_eq!(
    twice(10),
    names(&["jwt_cache_miss", "jwt_cache_miss", "allowed"])
  );
}

#[test]
fn routes_are_cleared_once_claims_change_the_request() {
  let claims = vec![with(|c: &mut JwtClaimToHeader| {
    c.header_name = "x-sub".to_string();
    c.claim_name = "sub".to_string();
  })];
  let cleared = |f: &dyn Fn(&mut JwtProvider), payload: &str| {
    let mut h = Harness::new(config(|c| {
      c.providers.insert(
        "p".to_string(),
        provider(|p| {
          p.clear_route_cache = true;
          f(p);
        }),
      );
    }));
    let mut cb = request(&[("authorization", &bearer(&token(payload)))]);
    assert_eq!(h.run(&mut cb).0, HeadersStatus::Continue);
    cb.cleared_route_cache
  };
  let with_sub = r#"{"iss":"iss","sub":"me"}"#;
  let without_sub = r#"{"iss":"iss"}"#;
  assert_eq!(
    cleared(&|p| p.claim_to_headers = claims.clone(), with_sub),
    1
  );
  assert_eq!(
    cleared(&|p| p.claim_to_headers = claims.clone(), without_sub),
    0
  );
  assert_eq!(cleared(&|_| {}, with_sub), 0);
  assert_eq!(
    cleared(&|p| p.payload_in_metadata = "m".to_string(), without_sub),
    1
  );
  assert_eq!(
    cleared(
      &|p| {
        p.payload_in_metadata = "m".to_string();
        p.clear_route_cache = false;
      },
      without_sub
    ),
    0
  );
}

#[test]
fn the_empty_issuer_provider_takes_other_issuers() {
  let mut h = Harness::new(config(|c| {
    c.providers
      .insert("any".to_string(), provider(|p| p.issuer = String::new()));
    c.rules = vec![rule(
      route_match(|_| {}),
      Some(requires(RequiresType::AllowMissingOrFailed(
        Empty::default(),
      ))),
    )];
    c.providers.get_mut("any").unwrap().payload_in_metadata = "any".to_string();
    c.providers.get_mut("p").unwrap().payload_in_metadata = "p".to_string();
  }));
  for (iss, want) in [("iss", "p"), ("other", "any")] {
    let t = token(&format!(r#"{{"iss":"{iss}"}}"#));
    let mut cb = request(&[("authorization", &bearer(&t))]);
    h.run(&mut cb);
    let m = extracted(&cb).unwrap();
    assert_eq!(m.fields.keys().collect::<Vec<_>>(), vec![want], "{iss}");
  }
}

#[test]
fn configs_are_checked() {
  let err = |f: &dyn Fn(&mut JwtAuthentication)| {
    let config = config(f);
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || new_factory(&CTX, &config).err()).unwrap()
  };
  assert_eq!(
    err(&|c| {
      c.providers.get_mut("p").unwrap().jwks_source_specifier =
        Some(JwksSourceSpecifier::LocalJwks(inline("{")));
    }),
    "Provider 'p' in jwt_authn config has invalid local jwks: Jwks is an invalid JSON"
  );
  assert_eq!(
    err(&|c| c.rules[0] = rule(route_match(|_| {}), Some(by_name("x")))),
    "Required provider ['x'] is not configured."
  );
  assert_eq!(
    err(&|c| {
      c.requirement_map.insert("a".to_string(), by_name("p"));
      c.rules[0].requirement_type = Some(RequirementType::RequirementName("b".to_string()));
    }),
    "Wrong requirement_name: b. It should be one of [a]"
  );
  assert!(err(&|c| {
    c.providers.get_mut("p").unwrap().claim_to_headers = vec![with(|h: &mut JwtClaimToHeader| {
      h.header_name = "x".to_string();
    })];
  })
  .contains("exactly one of claim_name and claim_path"));
  assert!(err(&|c| {
    c.providers.get_mut("p").unwrap().jwks_source_specifier =
      Some(JwksSourceSpecifier::RemoteJwks(RemoteJwks::default()));
  })
  .contains("remote_jwks"));
  assert!(
    err(&|c| c.providers.get_mut("p").unwrap().jwks_source_specifier = None).contains("jwks")
  );
  assert!(err(&|c| c.rules[0] = rule(RouteMatch::default(), None)).contains("path_specifier"));
  assert!(err(&|c| c.rules[0] = rule(
    route_match(|m| m.path_specifier = Some(PathSpecifier::PathSeparatedPrefix("/a/".to_string()))),
    None
  ))
  .contains("path_separated_prefix"));
  assert!(err(&|c| c.rules[0] = rule(
    route_match(|m| m.path_specifier = Some(PathSpecifier::PathSeparatedPrefix("a".to_string()))),
    None
  ))
  .contains("path_separated_prefix"));
  assert!(
    err(&|c| c.rules[0] = rule(route_match(|_| {}), Some(any(vec![by_name("p")]))))
      .contains("requires_any")
  );
  // An empty local JWKS verifies nothing.
  let mut h = Harness::new(config(|c| {
    c.providers.get_mut("p").unwrap().jwks_source_specifier =
      Some(JwksSourceSpecifier::LocalJwks(inline("")));
  }));
  assert_eq!(
    h.status(&[("authorization", &bearer(&good()))]),
    "Jwks doesn't have any valid public key"
  );
}

/// The JWKS of the provider made by `provider`.
fn secret_jwks() -> String {
  format!(r#"{{"keys":[{{"kty":"oct","k":"{}"}}]}}"#, b64(b"secret"))
}

fn http_uri(uri: &str) -> HttpUri {
  with(|u: &mut HttpUri| {
    u.uri = uri.to_string();
    u.http_upstream_type = Some(HttpUpstreamType::Cluster("jwks".to_string()));
    u.timeout = Some(with(|d: &mut Duration| d.seconds = 1));
  })
}

/// A provider like `provider`'s, with remote JWKS of `f`.
fn remote_provider(f: impl FnOnce(&mut RemoteJwks)) -> JwtProvider {
  provider(|p| {
    p.jwks_source_specifier = Some(JwksSourceSpecifier::RemoteJwks(with(
      |r: &mut RemoteJwks| {
        r.http_uri = Some(http_uri("https://jwks.example.com/keys"));
        f(r);
      },
    )));
  })
}

fn answer(status: &str, body: &str) -> HttpCalloutResult {
  let mut headers = HeaderMap::new();
  headers.add(b":status", status.as_bytes());
  HttpCalloutResult::Success {
    headers,
    body: body.as_bytes().to_vec(),
  }
}

fn jwks_answer() -> HttpCalloutResult {
  answer("200", &secret_jwks())
}

fn pairs(h: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, String)> {
  h.iter()
    .map(|(k, v)| {
      (
        String::from_utf8(k.clone()).unwrap(),
        String::from_utf8(v.clone()).unwrap(),
      )
    })
    .collect()
}

#[test]
fn remote_jwks_are_fetched_when_needed() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      remote_provider(|r| {
        r.http_uri.as_mut().unwrap().timeout = Some(with(|d: &mut Duration| {
          d.seconds = 1;
          d.nanos = 500_000_000;
        }));
        r.cache_duration = Some(with(|d: &mut Duration| {
          d.seconds = 2;
          d.nanos = 999_000_000;
        }));
      }),
    );
    c.providers.get_mut("p").unwrap().payload_in_metadata = "payload".to_string();
  }));
  let token = good();
  let mut cb = request(&[("authorization", &bearer(&token))]);
  let (mut filter, status) = h.start(&mut cb);
  assert_eq!(status, HeadersStatus::StopIteration);
  assert!(cb.replies.is_empty());
  assert_eq!(cb.callouts.len(), 1);
  let callout = &cb.callouts[0];
  assert_eq!(callout.cluster, "jwks");
  assert_eq!(callout.timeout_ms, 1500);
  assert!(!callout.skip_xff && !callout.skip_internal && callout.body.is_empty());
  assert_eq!(
    callout.span,
    Some(crate::filter::CalloutSpan {
      name: "JWT Remote PubKey Fetch".to_string(),
      sampled: None,
      ext_authz: false,
    }),
    "the fetch has a span under the request's, sampled as the request is"
  );
  let expected = [
    (":scheme", "https"),
    (":path", "/keys"),
    ("host", "jwks.example.com"),
    (":method", "GET"),
    ("user-agent", "Go-browser"),
  ];
  assert_eq!(
    pairs(&callout.headers),
    expected
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect::<Vec<_>>()
  );
  // Nothing is done to the request until the fetch is.
  assert_eq!(h.counted(), names(&[]));
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"authorization"));
  assert!(extracted(&cb).is_none());
  assert_eq!(
    filter.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndWatermark
  );
  assert_eq!(
    filter.on_request_trailers(&mut cb),
    TrailersStatus::StopIteration
  );
  // A result the filter did not ask for.
  h.done(&mut filter, &mut cb, 7, jwks_answer());
  assert_eq!(cb.continued, 0);
  h.done(&mut filter, &mut cb, 1, jwks_answer());
  assert_eq!(cb.continued, 1);
  assert!(cb.replies.is_empty());
  assert!(!cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"authorization"));
  assert!(extracted(&cb).unwrap().fields.contains_key("payload"));
  assert_eq!(
    h.counted(),
    names(&["jwks_fetch_success", "jwt_cache_miss", "allowed"])
  );
  assert_eq!(filter.on_request_body(&mut cb, true), DataStatus::Continue);
  assert_eq!(
    filter.on_request_trailers(&mut cb),
    TrailersStatus::Continue
  );
  // A second result changes nothing.
  h.done(&mut filter, &mut cb, 1, jwks_answer());
  assert_eq!((cb.continued, h.counted()), (1, names(&[])));

  // The keys are kept for whole seconds of the cache duration from when they came.
  for (ms, fetched) in [(1999, false), (2000, true)] {
    let mut cb = request(&[("authorization", &bearer(&token))]);
    cb.now_ms = NOW * 1000 + ms;
    let (_, status) = h.start(&mut cb);
    assert_eq!(status == HeadersStatus::StopIteration, fetched, "{ms}");
    assert_eq!(cb.callouts.len(), usize::from(fetched));
    h.counted();
  }
}

#[test]
fn remote_jwks_requests_follow_the_uri() {
  let callout = |uri: &str| {
    let mut h = Harness::new(config(|c| {
      c.providers.insert(
        "p".to_string(),
        remote_provider(|r| r.http_uri = Some(http_uri(uri))),
      );
    }));
    let mut cb = request(&[("authorization", &bearer(&good()))]);
    h.start(&mut cb);
    pairs(&cb.callouts[0].headers)[.. 3].to_vec()
  };
  let p = |v: &[(&str, &str)]| {
    v.iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect::<Vec<_>>()
  };
  assert_eq!(
    callout("http://a:8080"),
    p(&[(":scheme", "http"), (":path", "/"), ("host", "a:8080")])
  );
  assert_eq!(
    callout("a/b?c"),
    p(&[(":path", "/b?c"), ("host", "a"), (":method", "GET")])
  );
}

#[test]
fn failed_fetches_deny() {
  let new = || {
    Harness::new(config(|c| {
      c.providers.insert("p".to_string(), remote_provider(|_| {}));
      c.providers.get_mut("p").unwrap().failed_status_in_metadata = "failed".to_string();
    }))
  };
  let failed = |result: HttpCalloutResult| {
    let mut h = new();
    let mut cb = request(&[("authorization", &bearer(&good()))]);
    let (mut filter, _) = h.start(&mut cb);
    h.done(&mut filter, &mut cb, 1, result);
    assert_eq!(cb.continued, 0);
    let reply = cb.replies.pop().unwrap();
    assert_eq!(reply.status, 401);
    assert_eq!(
      String::from_utf8(reply.body.clone()).unwrap(),
      "Jwks remote fetch is failed"
    );
    assert_eq!(
      header(&reply, "www-authenticate").unwrap(),
      "Bearer realm=\"https://h/p\", error=\"invalid_token\""
    );
    let failed = &extracted(&cb).unwrap().fields["failed"];
    assert!(format!("{failed:?}").contains("40.0"));
    h.counted()
  };
  let counted = names(&["jwks_fetch_failed", "jwt_cache_miss", "denied"]);
  assert_eq!(failed(answer("503", &secret_jwks())), counted);
  assert_eq!(failed(answer("200", "")), counted);
  assert_eq!(failed(answer("200", "{}")), counted);
  assert_eq!(failed(answer("200", "{")), counted);
  assert_eq!(failed(HttpCalloutResult::Reset), counted);
  assert_eq!(
    failed(HttpCalloutResult::ExceedResponseBufferLimit),
    counted
  );
  // A failed fetch keeps nothing.
  let mut h = new();
  let mut cb = request(&[("authorization", &bearer(&good()))]);
  let (mut filter, _) = h.start(&mut cb);
  h.done(&mut filter, &mut cb, 1, answer("500", ""));
  let mut cb = request(&[("authorization", &bearer(&good()))]);
  assert_eq!(h.start(&mut cb).1, HeadersStatus::StopIteration);
  assert_eq!(cb.callouts.len(), 1);

  // A fetch that cannot start fails at once.
  let mut h = new();
  let mut cb = request(&[("authorization", &bearer(&good()))]);
  cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
  let (_, status) = h.start(&mut cb);
  assert_eq!(status, HeadersStatus::StopIteration);
  assert_eq!(cb.replies[0].body, b"Jwks remote fetch is failed".to_vec());
  assert_eq!(h.counted(), counted);

  // The keys fetched still have to verify the JWT.
  let mut h = new();
  let other = signed(r#"{"alg":"HS256"}"#, r#"{"iss":"iss"}"#, hmac(b"other"));
  let mut cb = request(&[("authorization", &bearer(&other))]);
  let (mut filter, _) = h.start(&mut cb);
  h.done(&mut filter, &mut cb, 1, jwks_answer());
  assert_eq!(cb.replies[0].body, b"Jwt verification fails".to_vec());
  assert_eq!(
    h.counted(),
    names(&["jwks_fetch_success", "jwt_cache_miss", "denied"])
  );
  // Without a fetch for a bad JWT.
  let mut cb = request(&[("authorization", "Bearer a.b")]);
  h.start(&mut cb);
  assert!(cb.callouts.is_empty());
  assert_eq!(cb.replies[0].status, 401);
}

#[test]
fn fetches_wait_while_other_requirements_go_on() {
  let config_with = |r: JwtRequirement| {
    config(|c| {
      c.providers.insert("p".to_string(), remote_provider(|_| {}));
      c.providers.insert(
        "q".to_string(),
        provider(|p| {
          p.from_headers = vec![with(|h: &mut JwtHeader| h.name = "x-q".to_string())];
        }),
      );
      c.rules[0] = rule(route_match(|_| {}), Some(r));
    })
  };
  let both = [("authorization", bearer(&good())), ("x-q", good())];
  let both: Vec<(&str, &str)> = both.iter().map(|(k, v)| (*k, v.as_str())).collect();
  // Any requirement done goes without the fetch.
  let mut h = Harness::new(config_with(any(vec![by_name("p"), by_name("q")])));
  let mut cb = request(&both);
  let (_, status) = h.start(&mut cb);
  assert_eq!(status, HeadersStatus::Continue);
  assert!(cb.callouts.is_empty());
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"authorization"));
  assert!(!cb.request_headers.as_ref().unwrap().contains(b"x-q"));
  // As does a failed requirement of all.
  let mut h = Harness::new(config_with(all(vec![by_name("p"), by_name("q")])));
  let mut cb = request(&[("authorization", &bearer(&good())), ("x-q", "a.b")]);
  let (_, status) = h.start(&mut cb);
  assert_eq!(status, HeadersStatus::StopIteration);
  assert!(cb.callouts.is_empty());
  assert_eq!(cb.replies[0].status, 401);
  h.counted();
  // Otherwise all of them wait.
  let mut cb = request(&both);
  let (mut filter, status) = h.start(&mut cb);
  assert_eq!(status, HeadersStatus::StopIteration);
  assert!(cb.request_headers.as_ref().unwrap().contains(b"x-q"));
  h.done(&mut filter, &mut cb, 1, jwks_answer());
  assert_eq!(cb.continued, 1);
  let headers = cb.request_headers.as_ref().unwrap();
  assert!(!headers.contains(b"authorization") && !headers.contains(b"x-q"));
  assert_eq!(
    h.counted(),
    names(&[
      "jwks_fetch_success",
      "jwt_cache_miss",
      "jwt_cache_miss",
      "allowed"
    ])
  );
}

#[test]
fn each_authenticator_fetches_on_its_own() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert("p".to_string(), remote_provider(|_| {}));
    c.providers.insert(
      "r".to_string(),
      provider(|p| {
        p.issuer = "r".to_string();
        p.jwks_source_specifier = remote_provider(|_| {}).jwks_source_specifier;
        p.from_headers = vec![with(|h: &mut JwtHeader| h.name = "x-r".to_string())];
      }),
    );
    c.rules[0] = rule(
      route_match(|_| {}),
      Some(any(vec![by_name("p"), by_name("r")])),
    );
  }));
  let r = token(r#"{"iss":"r"}"#);
  let mut cb = request(&[("authorization", &bearer(&good())), ("x-r", &r)]);
  let (mut filter, status) = h.start(&mut cb);
  assert_eq!(status, HeadersStatus::StopIteration);
  assert_eq!(cb.callouts.len(), 2);
  // The first requirement done ends the request's wait, and the other fetch is forgotten.
  h.done(&mut filter, &mut cb, 2, jwks_answer());
  assert_eq!(cb.continued, 1);
  assert!(!cb.request_headers.as_ref().unwrap().contains(b"x-r"));
  assert!(cb
    .request_headers
    .as_ref()
    .unwrap()
    .contains(b"authorization"));
  h.done(&mut filter, &mut cb, 1, jwks_answer());
  assert_eq!(
    h.counted(),
    names(&[
      "jwks_fetch_success",
      "jwt_cache_miss",
      "jwt_cache_miss",
      "allowed"
    ])
  );
  let mut cb = request(&[("authorization", &bearer(&good()))]);
  assert_eq!(h.start(&mut cb).1, HeadersStatus::StopIteration);
  let mut cb = request(&[("x-r", &r)]);
  assert_eq!(h.start(&mut cb).1, HeadersStatus::Continue);
}

#[test]
fn tokens_after_a_fetch_use_its_keys() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert("p".to_string(), remote_provider(|_| {}));
    let p = c.providers.get_mut("p").unwrap();
    p.from_headers = ["x-a", "x-b"]
      .iter()
      .map(|n| with(|h: &mut JwtHeader| h.name = n.to_string()))
      .collect();
    p.jwt_cache_config = Some(JwtCacheConfig::default());
    c.rules[0] = rule(
      route_match(|_| {}),
      Some(requires(RequiresType::AllowMissingOrFailed(
        Empty::default(),
      ))),
    );
  }));
  let other = token(r#"{"iss":"iss","sub":"other"}"#);
  let mut cb = request(&[("x-a", &good()), ("x-b", &other)]);
  let (mut filter, _) = h.start(&mut cb);
  assert_eq!(cb.callouts.len(), 1);
  h.done(&mut filter, &mut cb, 1, jwks_answer());
  assert_eq!(cb.callouts.len(), 1);
  assert_eq!(cb.continued, 1);
  assert_eq!(h.counted(), names(&["jwks_fetch_success", "allowed"]));
  // But a failed fetch leaves the next token to fetch again, and nothing is cached.
  let mut h = Harness::new(config(|c| {
    c.providers.insert("p".to_string(), remote_provider(|_| {}));
    let p = c.providers.get_mut("p").unwrap();
    p.from_headers = ["x-a", "x-b"]
      .iter()
      .map(|n| with(|h: &mut JwtHeader| h.name = n.to_string()))
      .collect();
    c.rules[0] = rule(
      route_match(|_| {}),
      Some(requires(RequiresType::AllowMissingOrFailed(
        Empty::default(),
      ))),
    );
  }));
  let mut cb = request(&[("x-a", &good()), ("x-b", &other)]);
  let (mut filter, _) = h.start(&mut cb);
  h.done(&mut filter, &mut cb, 1, answer("404", ""));
  assert_eq!((cb.callouts.len(), cb.continued), (2, 0));
  h.done(&mut filter, &mut cb, 2, jwks_answer());
  assert_eq!(cb.continued, 1);
  // The token whose fetch failed is left, and the other removed.
  let headers = cb.request_headers.as_ref().unwrap();
  assert!(headers.contains(b"x-b") && !headers.contains(b"x-a"));
  assert_eq!(
    h.counted(),
    names(&["jwks_fetch_failed", "jwks_fetch_success", "allowed"])
  );
}

#[test]
fn remote_jwks_configs_are_checked() {
  let err = |f: &dyn Fn(&mut RemoteJwks)| {
    let config = config(|c| {
      c.providers.insert("p".to_string(), remote_provider(f));
    });
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || new_factory(&CTX, &config).err())
  };
  assert_eq!(err(&|_| {}), None);
  let message = |m: &str| Some(format!("Provider 'p' remote_jwks: {m}"));
  assert_eq!(err(&|r| r.http_uri = None), message("http_uri is required"));
  assert_eq!(
    err(&|r| r.http_uri.as_mut().unwrap().uri.clear()),
    message("http_uri: uri is required")
  );
  assert_eq!(
    err(&|r| r.http_uri.as_mut().unwrap().http_upstream_type = None),
    message("http_uri: cluster is required")
  );
  assert_eq!(
    err(&|r| {
      r.http_uri.as_mut().unwrap().http_upstream_type =
        Some(HttpUpstreamType::Cluster(String::new()))
    }),
    message("http_uri: cluster is required")
  );
  assert_eq!(
    err(&|r| r.http_uri.as_mut().unwrap().timeout = None),
    message("http_uri: timeout is required")
  );
  let timeout = |seconds: i64, nanos: i32| {
    err(&|r| {
      r.http_uri.as_mut().unwrap().timeout = Some(with(|d: &mut Duration| {
        d.seconds = seconds;
        d.nanos = nanos;
      }))
    })
  };
  let bad_timeout = message("http_uri: timeout must be in [0s, 4294967296s)");
  assert_eq!(timeout(0, 0), None);
  assert_eq!(timeout(4_294_967_295, 0), None);
  assert_eq!(timeout(4_294_967_296, 0), bad_timeout);
  assert_eq!(timeout(-1, 0), bad_timeout);
  assert_eq!(timeout(0, -1), bad_timeout);
  let cache_duration = |seconds: i64, nanos: i32| {
    err(&|r| {
      r.cache_duration = Some(with(|d: &mut Duration| {
        d.seconds = seconds;
        d.nanos = nanos;
      }))
    })
  };
  let bad_duration = message("cache_duration must be in [1ms, 9000000000s)");
  assert_eq!(cache_duration(0, 1_000_000), None);
  assert_eq!(cache_duration(0, 999_999), bad_duration);
  assert_eq!(cache_duration(-1, 0), bad_duration);
  assert_eq!(cache_duration(8_999_999_999, 0), None);
  assert_eq!(cache_duration(9_000_000_000, 0), bad_duration);
  assert_eq!(
    err(&|r| r.retry_policy = Some(RetryPolicy::default())),
    None
  );
  let back_off = |base_ms: i32, max_ms: i32| {
    err(&|r| {
      r.retry_policy = Some(with(|p: &mut RetryPolicy| {
        p.retry_back_off = Some(with(|b: &mut BackoffStrategy| {
          b.base_interval = Some(with(|d: &mut Duration| d.nanos = base_ms * 1_000_000));
          b.max_interval =
            (max_ms > 0).then(|| with(|d: &mut Duration| d.nanos = max_ms * 1_000_000));
        }))
      }))
    })
  };
  assert_eq!(back_off(10, 0), None);
  assert_eq!(back_off(10, 10), None);
  assert_eq!(
    back_off(10, 9),
    Some(
      "Provider 'p' max_interval must be greater than or equal to the base_interval".to_string()
    )
  );
  assert_eq!(
    back_off(0, 0),
    message(
      "retry_policy: RetryPolicyValidationError.RetryBackOff: embedded message failed validation \
       | caused by BackoffStrategyValidationError.BaseInterval: value must be greater than or \
       equal to 1ms"
    )
  );
}

#[test]
fn a_cache_duration_under_a_second_keeps_nothing() {
  let mut h = Harness::new(config(|c| {
    c.providers.insert(
      "p".to_string(),
      remote_provider(|r| r.cache_duration = Some(with(|d: &mut Duration| d.nanos = 999_000_000))),
    );
  }));
  for _ in 0 .. 2 {
    let mut cb = request(&[("authorization", &bearer(&good()))]);
    let (mut filter, status) = h.start(&mut cb);
    assert_eq!(status, HeadersStatus::StopIteration);
    h.done(&mut filter, &mut cb, 1, jwks_answer());
    assert_eq!(cb.continued, 1);
  }
}

/// The same numbers every run.
struct Random(u64);

impl Random {
  fn below(&mut self, n: usize) -> usize {
    self.0 ^= self.0 << 13;
    self.0 ^= self.0 >> 7;
    self.0 ^= self.0 << 17;
    (self.0 % n as u64) as usize
  }
}

fn header_is(name: &str, value: &str) -> route::HeaderMatcher {
  use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
  use route::header_matcher::HeaderMatchSpecifier;
  with(|m: &mut route::HeaderMatcher| {
    m.name = name.to_string();
    m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(with(
      |s: &mut StringMatcherProto| s.match_pattern = Some(MatchPattern::Exact(value.to_string())),
    )));
  })
}

/// The match of one of thousands of rules of every kind, many of which match the same requests.
fn any_rule(r: &mut Random) -> RouteMatch {
  use envoy_types::pb::envoy::r#type::matcher::v3::RegexMatcher;
  use envoy_types::pb::google::protobuf::BoolValue;
  let (service, item) = (r.below(500), r.below(6));
  let regex = |re: String| PathSpecifier::SafeRegex(with(|m: &mut RegexMatcher| m.regex = re));
  let template =
    |t: &str| PathSpecifier::PathMatchPolicy(crate::router::uri_template::tests::matcher_config(t));
  let path = match r.below(24) {
    0 ..= 5 => PathSpecifier::Prefix(format!("/svc-{service}/")),
    6 ..= 9 => PathSpecifier::Path(format!("/svc-{service}/item/{item}")),
    10 ..= 12 => PathSpecifier::PathSeparatedPrefix(format!("/svc-{service}/sep{item}")),
    13 ..= 15 => regex(format!("/svc-{service}/re/[0-9]+/x{item}")),
    16 => regex(["/(svc-1|svc-2)/.*", r".*\.jpg", "(?i)/svc-9/.*"][r.below(3)].to_string()),
    17 ..= 19 => template(&format!("/svc-{service}/t/{{id}}/x{item}")),
    20 => PathSpecifier::ConnectMatcher(Default::default()),
    21 => PathSpecifier::Prefix(format!("/SVC-{service}/")),
    _ => PathSpecifier::Prefix(["/", "/svc-", "/svc-1"][r.below(3)].to_string()),
  };
  // A rule that most paths match has a tenant to match, or it would hide the rules after it.
  let every = matches!(&path, PathSpecifier::Prefix(p) if p.len() < 7)
    || matches!(
      &path,
      PathSpecifier::ConnectMatcher(_) | PathSpecifier::SafeRegex(_)
    );
  with(|m: &mut RouteMatch| {
    m.path_specifier = Some(path);
    if r.below(10) == 0 {
      m.case_sensitive = Some(with(|v: &mut BoolValue| v.value = false));
    }
    if every || r.below(4) == 0 {
      m.headers
        .push(header_is("x-tenant", &format!("t{}", r.below(30))));
    }
    if r.below(8) == 0 {
      m.headers
        .push(header_is(":method", ["GET", "POST"][r.below(2)]));
    }
    if r.below(10) == 0 {
      m.query_parameters
        .push(with(|q: &mut route::QueryParameterMatcher| {
          q.name = "v".to_string();
          q.query_parameter_match_specifier =
            Some(route::query_parameter_matcher::QueryParameterMatchSpecifier::PresentMatch(true));
        }));
    }
  })
}

fn any_request(r: &mut Random) -> HeaderMap {
  let (service, item) = (r.below(505), r.below(7));
  let svc = if r.below(8) == 0 { "/SVC-" } else { "/svc-" };
  let mut path = match r.below(9) {
    0 => format!("{svc}{service}/"),
    1 | 2 => format!("{svc}{service}/item/{item}"),
    3 => format!(
      "{svc}{service}/sep{item}{}",
      ["", "/", "/x", "x"][r.below(4)]
    ),
    4 => format!("{svc}{service}/re/{}/x{item}", r.below(1000)),
    5 => format!("{svc}{service}/t/{}/x{item}", ["id", "A"][r.below(2)]),
    6 => format!("{svc}{service}/a/b.jpg"),
    7 => ["/", "/svc-", "/other"][r.below(3)].to_string(),
    _ => format!("{svc}{service}/unknown"),
  };
  if r.below(3) == 0 {
    path += ["?v=1", "?q", "#v", "?"][r.below(4)];
  }
  let mut h = HeaderMap::new();
  let method = ["GET", "GET", "GET", "POST", "CONNECT"][r.below(5)];
  h.add(b":method", method.as_bytes());
  if method != "CONNECT" || r.below(2) == 0 {
    h.add(b":path", path.as_bytes());
  }
  for _ in 0 .. r.below(3) {
    h.add(b"x-tenant", format!("t{}", r.below(32)).as_bytes());
  }
  h
}

/// The rules' matchers and their index.
fn indexed(rules: &[RouteMatch]) -> (Vec<RuleMatcher>, HeadersIndex) {
  let rules: Vec<RuleMatcher> = rules.iter().map(|m| RuleMatcher::new(m).unwrap()).collect();
  let index = HeadersIndex::of(&rules.iter().map(RuleMatcher::texts).collect::<Vec<_>>());
  (rules, index.unwrap())
}

#[test]
fn thousands_of_rules_match_as_one_by_one() {
  use std::collections::HashSet;
  for seed in [1, 41191] {
    let mut r = Random(seed);
    let protos: Vec<RouteMatch> = (0 .. 4000).map(|_| any_rule(&mut r)).collect();
    let (rules, index) = indexed(&protos);
    let (mut found, mut none, mut tries, mut one_by_one) = (HashSet::new(), 0, 0, 0);
    for n in 0 .. 6000 {
      let h = any_request(&mut r);
      let expected = rules.iter().position(|m| m.matches(&h));
      let mut tried = 0;
      let picked = index.find(&h, |rule| {
        tried += 1;
        rules[*rule].matches(&h)
      });
      assert_eq!(picked, expected, "request {n} of seed {seed}: {h:?}");
      match expected {
        Some(rule) => drop(found.insert(rule)),
        None => none += 1,
      }
      tries += tried;
      one_by_one += expected.map_or(rules.len(), |rule| rule + 1);
    }
    // The requests reach far into the rules, some reach none, and the index spares most of
    // those before the one that is found.
    assert!(found.len() > 200, "{} rules", found.len());
    assert!(found.iter().any(|rule| *rule > 1000));
    assert!(none > 10, "{none} without a rule");
    assert!(tries * 2 < one_by_one, "{tries} of {one_by_one}");
  }
}

#[test]
fn a_request_is_tried_against_few_of_many_rules() {
  let protos: Vec<RouteMatch> = (0 .. 3000)
    .map(|i| route_match(|m| m.path_specifier = Some(PathSpecifier::Prefix(format!("/api/v{i}/")))))
    .collect();
  let (rules, index) = indexed(&protos);
  let tried = |path: &str| {
    let mut h = HeaderMap::new();
    h.add(b":path", path.as_bytes());
    let mut tried = 0;
    let found = index.find(&h, |rule| {
      tried += 1;
      rules[*rule].matches(&h)
    });
    (found, tried)
  };
  assert_eq!(tried("/api/v2999/x?q=1"), (Some(2999), 1));
  assert_eq!(tried("/api/v7/"), (Some(7), 1));
  assert_eq!(tried("/api/v7"), (None, 0));
  assert_eq!(tried("/other"), (None, 0));
}
