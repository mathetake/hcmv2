use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::testing::FakeCallbacks;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::HttpUri;
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::extensions::filters::http::oauth2::v3::{
  OAuth2Credentials,
  TokenCookieChunking,
};
use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3 as tls;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
use envoy_types::pb::google::protobuf::{BoolValue, UInt32Value};

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "oauth",
  local_cluster: "",
};

/// The secrets and fixed values of Envoy's tests of the filter.
const HMAC_SECRET: &str = "asdf_token_secret_fdsa";
const CLIENT_SECRET: &str = "asdf_client_secret_fdsa";
const RANDOM: u64 = 123_456_789;
const FLOW_ID: &str = "00000000075bcd15";
const CSRF_TOKEN: &str = "00000000075bcd15.na6kru4x1pHgocSIeU/mdtHYn58Gh1bqweS4XXoiqVg=";
const ENCODED_STATE: &str = "eyJ1cmwiOiJodHRwczovL3RyYWZmaWMuZXhhbXBsZS5jb20vb3JpZ2luYWxfcGF0aD92\
                             YXIxPTEmdmFyMj0yIiwiY3NyZl90b2tlbiI6IjAwMDAwMDAwMDc1YmNkMTUubmE2a3J1\
                             NHgxcEhnb2NTSWVVL21kdEhZbjU4R2gxYnF3ZVM0WFhvaXFWZz0iLCJmbG93X2lkIjoi\
                             MDAwMDAwMDAwNzViY2QxNSJ9";
const CODE_VERIFIER: &str = "Fc1bBwAAAAAVzVsHAAAAABXNWwcAAAAAFc1bBwAAAAA";
const CODE_CHALLENGE: &str = "YRQaBq_UpkWzfr6JvtNnh7LMfmPVcIKVYdV98ugwmLY";
const ORIGINAL_URL: &str = "https://traffic.example.com/original_path?var1=1&var2=2";
/// `TEST_KNOWN_GCM_ENCRYPTED_ACCESS_TOKEN`: `access_code` under the HMAC secret, with a zero
/// initialization vector.
const KNOWN_GCM_ACCESS_TOKEN: &str = "gcm.AAAAAAAAAAAAAAAAXKvqQaYSMR-WpXHLNyAmsF4A95dUO3Xxogek";
/// The wall clock of the tests, in seconds.
const NOW_S: u64 = 1000;

fn fixed_random() -> u64 {
  RANDOM
}

fn sds(name: &str) -> Option<tls::SdsSecretConfig> {
  Some(with(|s: &mut tls::SdsSecretConfig| {
    s.name = name.to_string()
  }))
}

fn path_exact(path: &str) -> Option<PathMatcher> {
  Some(with(|p: &mut PathMatcher| {
    p.rule = Some(PathRule::Path(with(|m: &mut StringMatcherProto| {
      m.match_pattern = Some(MatchPattern::Exact(path.to_string()))
    })))
  }))
}

fn header_exact(name: &str, value: &str) -> HeaderMatcherProto {
  with(|m: &mut HeaderMatcherProto| {
    m.name = name.to_string();
    m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(with(
      |s: &mut StringMatcherProto| s.match_pattern = Some(MatchPattern::Exact(value.to_string())),
    )));
  })
}

/// `getConfig` of Envoy's tests: bearer tokens forwarded, refresh tokens not used.
fn config(f: impl FnOnce(&mut OAuth2Config)) -> OAuth2Config {
  with(|c: &mut OAuth2Config| {
    c.token_endpoint = Some(with(|u: &mut HttpUri| {
      u.uri = "auth.example.com/_oauth".to_string();
      u.http_upstream_type = Some(HttpUpstreamType::Cluster("auth.example.com".to_string()));
      u.timeout = Some(with(|d: &mut Duration| d.seconds = 1));
    }));
    c.redirect_uri = "%REQ(:scheme)%://%REQ(:authority)%/_oauth".to_string();
    c.redirect_path_matcher = path_exact("/_oauth");
    c.authorization_endpoint = "https://auth.example.com/oauth/authorize/".to_string();
    c.signout_path = path_exact("/_signout");
    c.forward_bearer_token = true;
    c.stat_prefix = "my_prefix".to_string();
    c.use_refresh_token = Some(with(|b: &mut BoolValue| b.value = false));
    c.auth_scopes = vec!["user".into(), "openid".into(), "email".into()];
    c.resources = vec![
      "oauth2-resource".into(),
      "http://example.com".into(),
      "https://example.com/some/path%2F..%2F/utf8\u{c3};foo=bar?var1=1&var2=2".into(),
    ];
    c.pass_through_matcher = vec![header_exact(":method", "OPTIONS")];
    c.deny_redirect_matcher = vec![header_exact("X-Requested-With", "XMLHttpRequest")];
    c.credentials = Some(with(|cr: &mut OAuth2Credentials| {
      cr.client_id = "1".to_string();
      cr.token_secret = sds("secret");
      cr.token_formation = Some(TokenFormation::HmacSecret(
        sds("hmac").expect("a secret config"),
      ));
    }));
    f(c);
  })
}

fn generic_secret(value: &str) -> Vec<u8> {
  with(|s: &mut tls::GenericSecret| {
    s.secret = Some(with(|d: &mut DataSource| {
      d.specifier = Some(Specifier::InlineString(value.to_string()))
    }))
  })
  .encode_to_vec()
}

use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::DataSource;

/// What a request got from the filter.
#[derive(Debug, PartialEq)]
enum Outcome {
  /// It went on, with these request headers.
  Continue(Vec<(String, String)>),
  /// It got a reply with this status and details.
  Reply(u32, String, Vec<(String, String)>),
  /// It got this response from the filter.
  Response(String, Vec<(String, String)>),
  /// It waits for the token request with this body.
  Callout(HeadersStatus, String),
}

fn strings(h: &HeaderMap) -> Vec<(String, String)> {
  h.iter()
    .map(|(k, v)| (lossy(k).into_owned(), lossy(v).into_owned()))
    .collect()
}

fn header_strings(h: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, String)> {
  h.iter()
    .map(|(k, v)| (lossy(k).into_owned(), lossy(v).into_owned()))
    .collect()
}

struct Harness {
  config: Arc<Config>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

impl Harness {
  /// The filter with `c`, its secrets set.
  fn new(c: OAuth2Config) -> Self {
    let h = Self::without_secrets(c);
    for (name, secret) in &h.env.secrets {
      let value = if name == "hmac" {
        HMAC_SECRET
      } else {
        CLIENT_SECRET
      };
      assert!(secret.update(&generic_secret(value)));
    }
    h
  }

  fn without_secrets(c: OAuth2Config) -> Self {
    let mut env = FakeConfigEnv::default();
    let mut config = scoped(&mut env, || Config::new(&c, |name| CTX.counter(name))).unwrap();
    config.random = fixed_random;
    Self {
      config: Arc::new(config),
      env,
      conn: FakeConnection::default(),
    }
  }

  fn callbacks(headers: &[(&str, &str)]) -> FakeCallbacks {
    let mut cb = FakeCallbacks::with_request(headers);
    cb.now_ms = NOW_S * 1000;
    cb
  }

  /// The counters `f` counted, without the prefix of the filter's stats.
  fn counting(&mut self, f: impl FnOnce()) -> Vec<String> {
    crate::downstream::scoped(&mut self.conn, f);
    std::mem::take(&mut self.conn.metrics)
      .iter()
      .map(|(id, _)| {
        let name = &self.env.defined[id - 10].1;
        name
          .strip_prefix("http.ingress.my_prefix.")
          .unwrap_or(name)
          .to_string()
      })
      .collect()
  }

  /// The request with `headers`, and the counters it counted.
  fn run(&mut self, headers: &[(&str, &str)]) -> (Outcome, Vec<String>, Filter, FakeCallbacks) {
    let mut cb = Self::callbacks(headers);
    let mut filter = Filter::new(Some(self.config.clone()));
    let mut status = HeadersStatus::Continue;
    let counted = self.counting(|| status = filter.on_request_headers(&mut cb, true));
    (outcome(status, &mut cb), counted, filter, cb)
  }
}

fn outcome(status: HeadersStatus, cb: &mut FakeCallbacks) -> Outcome {
  if let Some(reply) = cb.replies.pop() {
    return Outcome::Reply(
      reply.status,
      reply.details.clone(),
      header_strings(&reply.headers),
    );
  }
  if let Some(ResponseFrame::Headers(h, _, details)) = cb.sent.pop() {
    return Outcome::Response(details.to_string(), strings(&h));
  }
  if let Some(callout) = cb.callouts.last() {
    return Outcome::Callout(status, lossy(&callout.body).into_owned());
  }
  assert_eq!(status, HeadersStatus::Continue);
  Outcome::Continue(strings(cb.request_headers.as_ref().unwrap()))
}

fn pairs(h: &[(&str, &str)]) -> Vec<(String, String)> {
  h.iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn location() -> String {
  format!(
    "https://auth.example.com/oauth/authorize/?client_id=1&code_challenge={CODE_CHALLENGE}\
     &code_challenge_method=S256&redirect_uri=https%3A%2F%2Ftraffic.example.com%2F_oauth\
     &response_type=code&scope=user%20openid%20email&state={ENCODED_STATE}\
     &resource=oauth2-resource&resource=http%3A%2F%2Fexample.com\
     &resource=https%3A%2F%2Fexample.com%2Fsome%2Fpath%252F..%252F%2Futf8%C3%83%3Bfoo%3Dbar%\
     3Fvar1%3D1%26var2%3D2"
  )
}

const REQUEST: &[(&str, &str)] = &[
  (":path", "/original_path?var1=1&var2=2"),
  (":authority", "traffic.example.com"),
  (":method", "POST"),
  (":scheme", "https"),
];

#[test]
fn a_request_without_cookies_is_redirected_to_the_authorization_server() {
  let mut h = Harness::new(config(|_| {}));
  let (outcome, counted, ..) = h.run(REQUEST);
  let Outcome::Response(details, headers) = outcome else {
    panic!("{outcome:?}");
  };
  assert_eq!(details, "oauth.missing_credentials");
  assert_eq!(counted, ["oauth_unauthorized_rq"]);
  assert_eq!(headers[0], (":status".into(), "302".into()));
  assert_eq!(
    headers[1],
    (
      "set-cookie".into(),
      format!("OauthNonce.{FLOW_ID}={CSRF_TOKEN};path=/;Max-Age=600;secure;HttpOnly")
    )
  );
  let (name, cookie) = &headers[2];
  assert_eq!(name, "set-cookie");
  let verifier = cookie
    .strip_prefix(&format!("CodeVerifier.{FLOW_ID}="))
    .and_then(|c| c.strip_suffix(";path=/;Max-Age=600;secure;HttpOnly"))
    .unwrap();
  assert_eq!(
    decrypt(verifier.as_bytes(), HMAC_SECRET.as_bytes()).unwrap(),
    CODE_VERIFIER.as_bytes()
  );
  assert_eq!(headers[3], ("location".into(), location()));
  assert_eq!(headers.len(), 4);
}

#[test]
fn tokens_decrypt_as_envoy_encrypts_them() {
  assert_eq!(
    decrypt(KNOWN_GCM_ACCESS_TOKEN.as_bytes(), HMAC_SECRET.as_bytes()).unwrap(),
    b"access_code"
  );
  let sealed = encrypt(b"some-id-token", HMAC_SECRET.as_bytes(), fixed_random);
  assert_eq!(
    decrypt(sealed.as_bytes(), HMAC_SECRET.as_bytes()).unwrap(),
    b"some-id-token"
  );
  assert!(decrypt(sealed.as_bytes(), b"another secret").is_err());
  assert_eq!(
    decrypt(
      b"Fc1bBwAAAAAVzVsHAAAAAHDCo6XWwdgw5IYsxjfymIQ",
      HMAC_SECRET.as_bytes()
    ),
    Err("ciphertext has no algorithm marker and legacy CBC decryption is disabled")
  );
  assert_eq!(
    decrypt(b"gcm.AAAAAAAAAAAAAAAAAAAAAAAAAAAA", HMAC_SECRET.as_bytes()),
    Err("Invalid encrypted data")
  );
  // A token that does not decrypt, or not to a header value, stays as the request had it.
  assert_eq!(decrypt_token(b"plain", HMAC_SECRET.as_bytes()), b"plain");
  let binary = encrypt(b"\x00\x01\x02\xff", HMAC_SECRET.as_bytes(), fixed_random);
  assert_eq!(
    decrypt_token(binary.as_bytes(), HMAC_SECRET.as_bytes()),
    binary.as_bytes()
  );
}

/// The callback of the authorization server, with the cookies the redirect set.
fn callback(code_verifier_cookie: &str) -> Vec<(&'static str, String)> {
  vec![
    (":path", format!("/_oauth?code=123&state={ENCODED_STATE}")),
    (":authority", "traffic.example.com".to_string()),
    (":method", "GET".to_string()),
    (":scheme", "https".to_string()),
    (
      "cookie",
      format!("OauthNonce.{FLOW_ID}={CSRF_TOKEN}; CodeVerifier.{FLOW_ID}={code_verifier_cookie}"),
    ),
  ]
}

fn borrowed<'a>(h: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
  h.iter().map(|(k, v)| (*k, v.as_str())).collect()
}

fn token_response_ok(body: &str) -> HttpCalloutResult {
  let mut headers = HeaderMap::new();
  headers.add(b":status", b"200");
  HttpCalloutResult::Success {
    headers,
    body: body.as_bytes().to_vec(),
  }
}

#[test]
fn the_callback_gets_the_tokens_and_sets_their_cookies() {
  let mut h = Harness::new(config(|_| {}));
  let verifier = encrypt(
    CODE_VERIFIER.as_bytes(),
    HMAC_SECRET.as_bytes(),
    fixed_random,
  );
  let request = callback(&verifier);
  let (outcome, counted, mut filter, mut cb) = h.run(&borrowed(&request));
  assert_eq!(
    outcome,
    Outcome::Callout(
      HeadersStatus::StopAllIterationAndBuffer,
      format!(
        "grant_type=authorization_code&code=123&client_id=1&client_secret={CLIENT_SECRET}&\
         redirect_uri=https%3A%2F%2Ftraffic.example.com%2F_oauth&code_verifier={CODE_VERIFIER}"
      )
    )
  );
  assert!(counted.is_empty());
  let callout = &cb.callouts[0];
  assert_eq!(callout.cluster, "auth.example.com");
  assert_eq!(callout.timeout_ms, 1000);
  assert_eq!(
    header_strings(&callout.headers),
    pairs(&[
      (":path", "/_oauth"),
      ("host", "auth.example.com"),
      (":method", "POST"),
      ("content-type", "application/x-www-form-urlencoded"),
      ("accept", "application/json"),
      ("content-length", &callout.body.len().to_string()),
    ])
  );
  let counted = h.counting(|| {
    filter.on_http_callout_done(
      &mut cb,
      1,
      token_response_ok(
        r#"{"access_token":"access_code","id_token":"some-id-token","expires_in":600,"token_type":"Bearer"}"#,
      ),
    )
  });
  assert_eq!(counted, ["oauth_success"]);
  let Some(ResponseFrame::Headers(response, true, "oauth.logged_in")) = cb.sent.pop() else {
    panic!("{:?}", cb.sent);
  };
  let response = strings(&response);
  let tail = ";path=/;Max-Age=600;secure;HttpOnly";
  // `OAuthAccessTokenSucessWithTokens` of Envoy's tests.
  assert_eq!(
    response[.. 3],
    pairs(&[
      (":status", "302"),
      (
        "set-cookie",
        &format!("OauthHMAC=fueOhiagmqQRQSxerTj/KZ065YXYk5SOiLtEvm9qlyA={tail}")
      ),
      ("set-cookie", &format!("OauthExpires=1600{tail}")),
    ])
  );
  let token = |i: usize, name: &str| {
    let value = response[i]
      .1
      .strip_prefix(&format!("{name}="))
      .and_then(|v| v.strip_suffix(tail))
      .unwrap();
    String::from_utf8(decrypt(value.as_bytes(), HMAC_SECRET.as_bytes()).unwrap()).unwrap()
  };
  assert_eq!(token(3, "BearerToken"), "access_code");
  assert_eq!(token(4, "IdToken"), "some-id-token");
  assert_eq!(
    response[5 ..],
    pairs(&[
      (
        "set-cookie",
        &format!("OauthNonce.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT")
      ),
      (
        "set-cookie",
        &format!("CodeVerifier.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT")
      ),
      ("location", ORIGINAL_URL),
    ])
  );
}

#[test]
fn token_responses_that_fail_get_a_401() {
  let verifier = encrypt(
    CODE_VERIFIER.as_bytes(),
    HMAC_SECRET.as_bytes(),
    fixed_random,
  );
  let request = callback(&verifier);
  let deletions = pairs(&[
    (
      "set-cookie",
      &format!("OauthNonce.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT"),
    ),
    (
      "set-cookie",
      &format!("CodeVerifier.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT"),
    ),
  ]);
  let mut status_500 = HeaderMap::new();
  status_500.add(b":status", b"500");
  for (result, details) in [
    (
      HttpCalloutResult::Success {
        headers: status_500,
        body: b"oops".to_vec(),
      },
      "Failed to get access token: response code: 500, response body: oops",
    ),
    (
      token_response_ok(r#"{"expires_in":600}"#),
      r#"No access token found in the token exchange response: response body: {"expires_in":600}"#,
    ),
    (
      token_response_ok(r#"{"access_token":"a"}"#),
      "No default or explicit access token expiration found in the token exchange response: \
       response body: {\"access_token\":\"a\"}",
    ),
    (
      HttpCalloutResult::Reset,
      "Failed to get access token due to HTTP request failure",
    ),
  ] {
    let mut h = Harness::new(config(|_| {}));
    let (_, _, mut filter, mut cb) = h.run(&borrowed(&request));
    let counted = h.counting(|| filter.on_http_callout_done(&mut cb, 1, result));
    assert_eq!(counted, ["oauth_failure"]);
    assert_eq!(
      outcome(HeadersStatus::StopIteration, &mut cb),
      Outcome::Reply(401, details.to_string(), deletions.clone())
    );
  }
  // A response that is not JSON.
  let mut h = Harness::new(config(|_| {}));
  let (_, _, mut filter, mut cb) = h.run(&borrowed(&request));
  h.counting(|| filter.on_http_callout_done(&mut cb, 1, token_response_ok("nope")));
  let Outcome::Reply(401, details, _) = outcome(HeadersStatus::StopIteration, &mut cb) else {
    panic!();
  };
  assert!(
    details.starts_with("Failed to parse oauth response body: response body: nope, exception: "),
    "{details}"
  );
}

#[test]
fn callbacks_that_do_not_validate_get_a_401() {
  let mut h = Harness::new(config(|_| {}));
  let cookie = format!("OauthNonce.{FLOW_ID}={CSRF_TOKEN}");
  let state_without_url = base64_url(br#"{"csrf_token":"x"}"#);
  let bad_url_state = encode_state(b"not a url", CSRF_TOKEN, FLOW_ID);
  let deletions = |flow: bool| {
    if !flow {
      return vec![];
    }
    pairs(&[
      (
        "set-cookie",
        &format!("OauthNonce.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT"),
      ),
      (
        "set-cookie",
        &format!("CodeVerifier.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT"),
      ),
    ])
  };
  for (path, cookie, details, flow) in [
    (
      format!("/_oauth?error=access_denied&state={ENCODED_STATE}"),
      cookie.as_str(),
      format!("OAuth server returned an error: ?error=access_denied&state={ENCODED_STATE}"),
      true,
    ),
    (
      "/_oauth?code=1".to_string(),
      cookie.as_str(),
      "Code or state query param does not exist: ?code=1".to_string(),
      false,
    ),
    (
      "/_oauth?code=1&state=e30".to_string(),
      cookie.as_str(),
      "State query param does not contain url or CSRF token: {}".to_string(),
      false,
    ),
    (
      "/_oauth?code=1&state=!!".to_string(),
      cookie.as_str(),
      "State query param is not a valid JSON: ".to_string(),
      false,
    ),
    (
      format!("/_oauth?code=1&state={state_without_url}"),
      cookie.as_str(),
      r#"State query param does not contain url or CSRF token: {"csrf_token":"x"}"#.to_string(),
      false,
    ),
    (
      format!("/_oauth?code=1&state={ENCODED_STATE}"),
      "OauthNonce.00000000075bcd15=00000000075bcd15.bm90IHRoZSBobWFj",
      "CSRF token validation failed".to_string(),
      false,
    ),
    (
      format!("/_oauth?code=1&state={bad_url_state}"),
      cookie.as_str(),
      "State url can not be initialized: not a url".to_string(),
      true,
    ),
    (
      format!("/_oauth?code=1&state={ENCODED_STATE}"),
      cookie.as_str(),
      "Code verifier cookie is missing in the request".to_string(),
      true,
    ),
    (
      format!("/_oauth?code=1&state={ENCODED_STATE}"),
      &format!("{cookie}; CodeVerifier.{FLOW_ID}=plain") as &str,
      "Failed to decrypt code verifier: plain, error: ciphertext has no algorithm marker and \
       legacy CBC decryption is disabled"
        .to_string(),
      true,
    ),
  ] {
    let (outcome, counted, ..) = h.run(&[
      (":path", &path),
      (":authority", "traffic.example.com"),
      (":method", "GET"),
      (":scheme", "https"),
      ("cookie", cookie),
    ]);
    assert_eq!(
      outcome,
      Outcome::Reply(401, details, deletions(flow)),
      "{path}"
    );
    assert_eq!(counted, ["oauth_failure"]);
  }
}

/// The cookies of a session whose tokens expire at `expires`, signed for `traffic.example.com`.
fn session(expires: u64, access: &str, id: &str, refresh: &str) -> String {
  let hmac = hmac_base64(
    HMAC_SECRET.as_bytes(),
    &hmac_payload(
      b"traffic.example.com",
      expires.to_string().as_bytes(),
      access.as_bytes(),
      id.as_bytes(),
      refresh.as_bytes(),
    ),
  );
  let sealed = |t: &str| encrypt(t.as_bytes(), HMAC_SECRET.as_bytes(), fixed_random);
  let mut cookie = format!(
    "OauthHMAC={hmac}; OauthExpires={expires}; BearerToken={}",
    sealed(access)
  );
  if !id.is_empty() {
    cookie.push_str(&format!("; IdToken={}", sealed(id)));
  }
  if !refresh.is_empty() {
    cookie.push_str(&format!("; RefreshToken={}", sealed(refresh)));
  }
  cookie
}

#[test]
fn a_request_with_a_session_goes_on_with_its_tokens() {
  let mut h = Harness::new(config(|c| c.forward_id_token = None));
  let cookie = format!("other=1; {}", session(NOW_S + 60, "access", "id", ""));
  let (outcome, counted, ..) = h.run(&[
    (":path", "/"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", &cookie),
    ("authorization", "Basic dropped"),
    ("x-envoy-oauth-status", "spoofed"),
  ]);
  assert_eq!(counted, ["oauth_success"]);
  assert_eq!(
    outcome,
    Outcome::Continue(pairs(&[
      (":path", "/"),
      (":authority", "traffic.example.com"),
      (":scheme", "https"),
      ("authorization", "Bearer access"),
      ("cookie", "other=1; BearerToken=access; IdToken=id"),
    ]))
  );
  // Expired, or signed for another host, the session is not one.
  for (cookie, host) in [
    (session(NOW_S, "access", "id", ""), "traffic.example.com"),
    (session(NOW_S + 60, "access", "id", ""), "other.example.com"),
  ] {
    let (outcome, counted, ..) = h.run(&[
      (":path", "/"),
      (":authority", host),
      (":scheme", "https"),
      ("cookie", &cookie),
    ]);
    assert!(matches!(outcome, Outcome::Response(..)), "{outcome:?}");
    assert_eq!(counted, ["oauth_unauthorized_rq"]);
  }
}

#[test]
fn a_session_on_the_callback_path_is_redirected_to_its_url() {
  let mut h = Harness::new(config(|_| {}));
  let cookie = format!(
    "{}; OauthNonce.{FLOW_ID}={CSRF_TOKEN}",
    session(NOW_S + 60, "access", "", "")
  );
  let path = format!("/_oauth?code=1&state={ENCODED_STATE}");
  let (outcome, counted, ..) = h.run(&[
    (":path", &path),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", &cookie),
  ]);
  assert_eq!(counted, ["oauth_success"]);
  assert_eq!(
    outcome,
    Outcome::Response(
      "oauth.race_redirect".to_string(),
      pairs(&[
        (":status", "302"),
        ("location", ORIGINAL_URL),
        (
          "set-cookie",
          &format!("OauthNonce.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT")
        ),
        (
          "set-cookie",
          &format!("CodeVerifier.{FLOW_ID}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT")
        ),
      ])
    )
  );
}

#[test]
fn requests_that_do_not_take_part_in_the_flow() {
  let mut h = Harness::new(config(|_| {}));
  // Pass-through requests go on as they are.
  let (outcome, counted, ..) = h.run(&[
    (":path", "/"),
    (":method", "OPTIONS"),
    ("cookie", "OauthHMAC=x"),
  ]);
  assert_eq!(counted, ["oauth_passthrough"]);
  assert_eq!(
    outcome,
    Outcome::Continue(pairs(&[
      (":path", "/"),
      (":method", "OPTIONS"),
      ("cookie", "OauthHMAC=x")
    ]))
  );
  // A request that may not be redirected gets a 401.
  let (outcome, counted, ..) = h.run(&[
    (":path", "/api"),
    (":authority", "traffic.example.com"),
    ("x-requested-with", "XMLHttpRequest"),
  ]);
  assert_eq!(counted, ["oauth_failure"]);
  assert_eq!(
    outcome,
    Outcome::Reply(
      401,
      "Unauthorized, and redirecting to OAuth server is not allowed: /api".to_string(),
      vec![]
    )
  );
  // A request without a path gets a 400.
  let (outcome, counted, ..) = h.run(&[(":authority", "traffic.example.com")]);
  assert!(counted.is_empty());
  assert_eq!(
    outcome,
    Outcome::Reply(400, "oauth_missing_path".to_string(), vec![])
  );
}

#[test]
fn requests_get_a_503_until_the_secrets_come() {
  let mut h = Harness::without_secrets(config(|_| {}));
  let (outcome, counted, ..) = h.run(REQUEST);
  assert_eq!(counted, ["oauth_failure"]);
  assert_eq!(
    outcome,
    Outcome::Reply(503, "OAuth2 secrets are not ready".to_string(), vec![])
  );
}

#[test]
fn failures_may_be_allowed() {
  let mut h = Harness::new(config(|c| {
    c.allow_failed_matcher = vec![header_exact("x-allow", "yes")]
  }));
  let cookie = format!("a=1; {}; OauthNonce.x=1", session(NOW_S, "access", "", ""));
  let (outcome, counted, ..) = h.run(&[
    (":path", "/p"),
    (":authority", "traffic.example.com"),
    ("x-allow", "yes"),
    ("cookie", &cookie),
  ]);
  assert_eq!(counted, ["oauth_allow_failed_passthrough"]);
  assert_eq!(
    outcome,
    Outcome::Continue(pairs(&[
      (":path", "/p"),
      (":authority", "traffic.example.com"),
      ("x-allow", "yes"),
      ("cookie", "a=1"),
      ("x-envoy-oauth-status", "failed"),
      (
        "x-envoy-oauth-failure-reason",
        "Unauthorized, and forwarding as unauthorized because OAuth failure is allowed: /p"
      ),
    ]))
  );
}

#[test]
fn signing_out_deletes_the_cookies() {
  let mut h = Harness::new(config(|_| {}));
  let deleted = |name: &str| {
    (
      "set-cookie".to_string(),
      format!("{name}=deleted; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT"),
    )
  };
  let (outcome, counted, ..) = h.run(&[
    (":path", "/_signout"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    (
      "cookie",
      "OauthNonce.abc=1; CodeVerifier=2; OauthNoncex=3; BearerToken_chunks=2",
    ),
  ]);
  assert_eq!(counted, ["oauth_token_cookie_malformed_chunks"]);
  let mut expected = vec![(":status".to_string(), "302".to_string())];
  for name in [
    "OauthHMAC",
    "BearerToken",
    "IdToken",
    "RefreshToken",
    "OauthExpires",
    "OauthNonce.abc",
    "CodeVerifier",
    "BearerToken_chunks",
  ] {
    expected.push(deleted(name));
  }
  for i in 0 .. MAX_TOKEN_COOKIE_CHUNKS {
    expected.push(deleted(&format!("BearerToken_{i}")));
  }
  expected.push((
    "location".to_string(),
    "https://traffic.example.com/".to_string(),
  ));
  assert_eq!(
    outcome,
    Outcome::Response("oauth.sign_out".to_string(), expected)
  );
  // With an end session endpoint, the user is signed out of the server too.
  let mut h = Harness::new(config(|c| {
    c.end_session_endpoint = "https://auth.example.com/logout".to_string()
  }));
  let (outcome, ..) = h.run(&[
    (":path", "/_signout"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", "IdToken=the-id"),
  ]);
  let Outcome::Response(_, headers) = outcome else {
    panic!();
  };
  assert_eq!(
    headers.last().unwrap().1,
    "https://auth.example.com/logout?id_token_hint=the-id&client_id=1\
     &post_logout_redirect_uri=https%3A%2F%2Ftraffic.example.com%2F"
  );
}

#[test]
fn refresh_tokens_get_new_tokens() {
  let mut h = Harness::new(config(|c| {
    c.use_refresh_token = Some(with(|b: &mut BoolValue| b.value = true))
  }));
  let cookie = session(NOW_S - 1, "old", "", "the-refresh");
  let (outcome, counted, mut filter, mut cb) = h.run(&[
    (":path", "/p"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", &cookie),
  ]);
  assert!(counted.is_empty());
  assert_eq!(
    outcome,
    Outcome::Callout(
      HeadersStatus::StopAllIterationAndWatermark,
      format!(
        "grant_type=refresh_token&refresh_token=the-refresh&client_id=1&\
         client_secret={CLIENT_SECRET}"
      )
    )
  );
  let counted = h.counting(|| {
    filter.on_http_callout_done(
      &mut cb,
      1,
      token_response_ok(r#"{"access_token":"new","expires_in":60}"#),
    )
  });
  assert_eq!(counted, ["oauth_refreshtoken_success", "oauth_success"]);
  assert_eq!(cb.continued_decoding, 1);
  assert_eq!(
    strings(cb.request_headers.as_ref().unwrap()),
    pairs(&[
      (":path", "/p"),
      (":authority", "traffic.example.com"),
      (":scheme", "https"),
      ("authorization", "Bearer new"),
      ("cookie", "BearerToken=new"),
    ])
  );
  // The response sets the cookies of the new tokens, the refresh token the same as before.
  cb.response_headers = Some(HeaderMap::new());
  assert_eq!(
    filter.on_response_headers(&mut cb, true),
    HeadersStatus::Continue
  );
  let set: Vec<_> = strings(cb.response_headers.as_ref().unwrap())
    .into_iter()
    .map(|(_, v)| v.split('=').next().unwrap().to_string())
    .collect();
  assert_eq!(
    set,
    ["OauthHMAC", "OauthExpires", "BearerToken", "RefreshToken"]
  );
  // A refresh that fails redirects to the server.
  let (_, _, mut filter, mut cb) = h.run(&[
    (":path", "/p"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", &cookie),
  ]);
  let counted = h.counting(|| filter.on_http_callout_done(&mut cb, 1, HttpCalloutResult::Reset));
  assert_eq!(
    counted,
    ["oauth_refreshtoken_failure", "oauth_unauthorized_rq"]
  );
  let Some(ResponseFrame::Headers(_, true, "oauth.missing_credentials")) = cb.sent.pop() else {
    panic!();
  };
}

#[test]
fn long_tokens_are_chunked() {
  let mut h = Harness::new(config(|c| {
    c.token_cookie_chunking = Some(with(|t: &mut TokenCookieChunking| {
      t.max_cookie_size = Some(with(|v: &mut UInt32Value| v.value = 512));
      t.max_chunks = Some(with(|v: &mut UInt32Value| v.value = 4));
    }))
  }));
  let verifier = encrypt(
    CODE_VERIFIER.as_bytes(),
    HMAC_SECRET.as_bytes(),
    fixed_random,
  );
  let request = callback(&verifier);
  let (_, _, mut filter, mut cb) = h.run(&borrowed(&request));
  let access = "a".repeat(900);
  let counted = h.counting(|| {
    filter.on_http_callout_done(
      &mut cb,
      1,
      token_response_ok(&format!(
        r#"{{"access_token":"{access}","expires_in":600}}"#
      )),
    )
  });
  assert_eq!(counted, ["oauth_token_cookie_chunked", "oauth_success"]);
  let Some(ResponseFrame::Headers(response, ..)) = cb.sent.pop() else {
    panic!();
  };
  let cookies: Vec<String> = strings(&response)
    .into_iter()
    .filter(|(k, _)| k == "set-cookie")
    .map(|(_, v)| v.split(';').next().unwrap().to_string())
    .collect();
  let names: Vec<_> = cookies
    .iter()
    .map(|c| c.split('=').next().unwrap())
    .collect();
  assert_eq!(
    names,
    [
      "OauthHMAC",
      "OauthExpires",
      "BearerToken_0",
      "BearerToken_1",
      "BearerToken_2",
      "BearerToken_chunks",
      &format!("OauthNonce.{FLOW_ID}"),
      &format!("CodeVerifier.{FLOW_ID}"),
    ]
  );
  // The chunks make the token again.
  let request_cookie = cookies[.. 6].join("; ");
  let (reassembled, counted, ..) = h.run(&[
    (":path", "/"),
    (":authority", "traffic.example.com"),
    ("cookie", &request_cookie),
  ]);
  assert_eq!(counted, ["oauth_token_cookie_reassembled", "oauth_success"]);
  let Outcome::Continue(headers) = reassembled else {
    panic!("{reassembled:?}");
  };
  assert!(headers.contains(&("authorization".to_string(), format!("Bearer {access}"))));
  // A token that does not fit in the chunks it may take gets a 503.
  let (_, _, mut filter, mut cb) = h.run(&borrowed(&request));
  let counted = h.counting(|| {
    filter.on_http_callout_done(
      &mut cb,
      1,
      token_response_ok(&format!(
        r#"{{"access_token":"{}","expires_in":600}}"#,
        "a".repeat(3000)
      )),
    )
  });
  assert_eq!(counted, ["oauth_token_cookie_oversized", "oauth_failure"]);
  assert_eq!(
    outcome(HeadersStatus::StopIteration, &mut cb),
    Outcome::Reply(
      503,
      "OAuth token exceeds the cookie chunk limit".to_string(),
      vec![]
    )
  );
}

#[test]
fn chunks_that_do_not_make_a_token_are_malformed() {
  let mut h = Harness::new(config(|_| {}));
  let (outcome, counted, ..) = h.run(&[
    (":path", "/"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", "BearerToken_chunks=3; BearerToken_0=a; keep=1"),
  ]);
  assert_eq!(
    counted,
    [
      "oauth_token_cookie_malformed_chunks",
      "oauth_unauthorized_rq"
    ]
  );
  assert!(matches!(outcome, Outcome::Response(..)));
}

#[test]
fn the_route_configuration_replaces_the_filters() {
  let mut h = Harness::new(config(|_| {}));
  let route = Harness::new(config(|c| {
    c.pass_through_matcher = vec![header_exact(":path", "/")]
  }));
  let mut cb = Harness::callbacks(&[(":path", "/"), (":authority", "traffic.example.com")]);
  cb.route = Some(route.config.clone() as RouteConfig);
  let mut filter = Filter::new(Some(h.config.clone()));
  let mut status = HeadersStatus::StopIteration;
  let counted = h.counting(|| status = filter.on_request_headers(&mut cb, true));
  assert_eq!(status, HeadersStatus::Continue);
  assert_eq!(counted, ["oauth_passthrough"]);
  // Without either, requests go on.
  let mut filter = Filter::new(None);
  let mut cb = Harness::callbacks(&[(":path", "/")]);
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::Continue
  );
}

#[test]
fn configurations_that_are_not_valid() {
  let error = |f: &dyn Fn(&mut OAuth2Config)| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      Config::new(&config(f), |name| CTX.counter(name)).err()
    })
    .unwrap()
  };
  assert_eq!(
    error(&|c| c.credentials.as_mut().unwrap().token_secret = None),
    "token_secret is required when auth_type is not TLS_CLIENT_AUTH"
  );
  assert_eq!(
    error(&|c| {
      c.end_session_endpoint = "https://a/logout".to_string();
      c.auth_scopes = vec!["user".to_string()];
    }),
    "OAuth2 filter: end session endpoint is only supported for OpenID Connect."
  );
  assert_eq!(
    error(&|c| c.preserve_authorization_header = true),
    "invalid OAuth2 configuration: at most one of forward_bearer_token, \
     preserve_authorization_header, or forward_id_token (when forwarding the ID token on the \
     Authorization header) may be set, as they all use the Authorization header"
  );
  assert_eq!(
    error(&|c| c.authorization_endpoint = "not a url".to_string()),
    "OAuth2 filter: invalid authorization endpoint URL 'not a url' in config."
  );
  assert_eq!(
    error(&|c| c.credentials.as_mut().unwrap().token_secret = sds("unknown")),
    "invalid token secret configuration"
  );
  let jwt = |f: fn(&mut proto::PrivateKeyJwtConfig)| {
    error(&|c| {
      c.auth_type = AuthTypeProto::PrivateKeyJwt as i32;
      c.private_key_jwt_config = Some(with(f));
    })
  };
  assert_eq!(
    jwt(|j| j.signing_algorithm = 9),
    "Proto constraint validation failed (OAuth2ConfigValidationError.PrivateKeyJwtConfig: \
     embedded message failed validation | caused by \
     PrivateKeyJwtConfigValidationError.SigningAlgorithm: value must be one of the defined enum \
     values)"
  );
  assert_eq!(
    jwt(|j| j.assertion_lifetime = Some(with(|d: &mut Duration| d.nanos = 999_999_999))),
    "Proto constraint validation failed (OAuth2ConfigValidationError.PrivateKeyJwtConfig: \
     embedded message failed validation | caused by \
     PrivateKeyJwtConfigValidationError.AssertionLifetime: value must be greater than or equal to \
     1s)"
  );
  assert_eq!(
    jwt(|j| j.signing_algorithm = proto::private_key_jwt_config::SigningAlgorithm::Es512 as i32),
    "OAuth2 filter: signing_algorithm ES512 is not supported"
  );
}

/// A multi-entry generic secret of `entries`.
fn generic_secrets(entries: &[(&str, &[u8])]) -> Vec<u8> {
  with(|s: &mut tls::GenericSecret| {
    for (name, value) in entries {
      s.secrets.insert(
        name.to_string(),
        with(|d: &mut DataSource| d.specifier = Some(Specifier::InlineBytes(value.to_vec()))),
      );
    }
  })
  .encode_to_vec()
}

/// The filter of a `PRIVATE_KEY_JWT` client with `f`, whose token secret is `client_secret`.
fn private_key_jwt(client_secret: &[u8], f: impl FnOnce(&mut OAuth2Config)) -> Harness {
  let h = Harness::without_secrets(config(|c| {
    c.auth_type = AuthTypeProto::PrivateKeyJwt as i32;
    f(c);
  }));
  for (name, secret) in &h.env.secrets {
    let value = if name == "hmac" {
      generic_secret(HMAC_SECRET)
    } else {
      client_secret.to_vec()
    };
    assert!(secret.update(&value));
  }
  h
}

/// A P-256 key in PEM, and its public point.
fn ec_key() -> (Vec<u8>, Vec<u8>) {
  use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING as ALG};
  let rng = ring::rand::SystemRandom::new();
  let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).unwrap();
  let pair = EcdsaKeyPair::from_pkcs8(&ALG, pkcs8.as_ref(), &rng).unwrap();
  let pem = format!(
    "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
    base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
  );
  (pem.into_bytes(), pair.public_key().as_ref().to_vec())
}

/// The header and claims of the assertion in a token request's form, whose signature `public`
/// verifies.
fn assertion_of(form: &str, public: &[u8]) -> (String, String) {
  use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
  let jwt = form
    .split('&')
    .find_map(|p| p.strip_prefix("client_assertion="))
    .unwrap();
  let (signed, sig) = jwt.rsplit_once('.').unwrap();
  let decode = |s: &str| {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
      .decode(s)
      .unwrap()
  };
  UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
    .verify(signed.as_bytes(), &decode(sig))
    .unwrap();
  let (header, payload) = signed.split_once('.').unwrap();
  (
    String::from_utf8(decode(header)).unwrap(),
    String::from_utf8(decode(payload)).unwrap(),
  )
}

#[test]
fn private_key_jwt_clients_send_a_signed_assertion() {
  let (pem, public) = ec_key();
  let secret = generic_secrets(&[("private_key", &pem), ("key_id", b"k1")]);
  let mut h = private_key_jwt(&secret, |c| {
    c.private_key_jwt_config = Some(with(|j: &mut proto::PrivateKeyJwtConfig| {
      j.signing_algorithm = proto::private_key_jwt_config::SigningAlgorithm::Es256 as i32;
      j.assertion_lifetime = Some(with(|d: &mut Duration| {
        d.seconds = 30;
        d.nanos = 500_000_000;
      }));
    }))
  });
  let verifier = encrypt(
    CODE_VERIFIER.as_bytes(),
    HMAC_SECRET.as_bytes(),
    fixed_random,
  );
  let request = callback(&verifier);
  let (outcome, ..) = h.run(&borrowed(&request));
  let Outcome::Callout(HeadersStatus::StopAllIterationAndBuffer, form) = outcome else {
    panic!("{outcome:?}");
  };
  let (before, after) = form.split_once("&client_assertion=").unwrap();
  assert_eq!(
    before,
    "grant_type=authorization_code&code=123&client_id=1&client_assertion_type=urn%3Aietf%3Aparams%\
     3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
  );
  assert!(after.ends_with(&format!(
    "&redirect_uri=https%3A%2F%2Ftraffic.example.com%2F_oauth&code_verifier={CODE_VERIFIER}"
  )));
  let (header, claims) = assertion_of(&form, &public);
  assert_eq!(header, r#"{"alg":"ES256","typ":"JWT","kid":"k1"}"#);
  // The token endpoint is the audience; the ID is a version 4 UUID of the random numbers.
  assert_eq!(
    claims,
    r#"{"iss":"1","sub":"1","aud":"auth.example.com/_oauth","exp":1030,"iat":1000,"nbf":1000,"jti":"15cd5b07-0000-4000-95cd-5b0700000000"}"#
  );
}

#[test]
fn private_key_jwt_refreshes_with_an_assertion_or_fails() {
  let (pem, public) = ec_key();
  let refreshing = |c: &mut OAuth2Config| {
    c.use_refresh_token = Some(with(|b: &mut BoolValue| b.value = true));
    c.private_key_jwt_config = Some(with(|j: &mut proto::PrivateKeyJwtConfig| {
      j.signing_algorithm = proto::private_key_jwt_config::SigningAlgorithm::Es256 as i32;
      j.assertion_audience = "https://issuer".to_string();
    }));
  };
  let cookie = session(NOW_S - 1, "old", "", "the-refresh");
  let request = [
    (":path", "/p"),
    (":authority", "traffic.example.com"),
    (":scheme", "https"),
    ("cookie", cookie.as_str()),
  ];
  // A single-value secret is the key.
  let mut h = private_key_jwt(&generic_secrets(&[]), refreshing);
  for (name, secret) in &h.env.secrets {
    if name != "hmac" {
      assert!(secret.update(
        &with(|s: &mut tls::GenericSecret| {
          s.secret = Some(with(|d: &mut DataSource| {
            d.specifier = Some(Specifier::InlineBytes(pem.clone()))
          }))
        })
        .encode_to_vec()
      ));
    }
  }
  let (outcome, ..) = h.run(&request);
  let Outcome::Callout(HeadersStatus::StopAllIterationAndWatermark, form) = outcome else {
    panic!("{outcome:?}");
  };
  assert!(form.starts_with(
    "grant_type=refresh_token&refresh_token=the-refresh&client_id=1&client_assertion_type="
  ));
  let (header, claims) = assertion_of(&form, &public);
  assert_eq!(header, r#"{"alg":"ES256","typ":"JWT"}"#);
  assert!(claims.contains(r#""aud":"https://issuer","exp":1060,"#));
  // A key of another type fails the request.
  let mut h = private_key_jwt(
    &generic_secrets(&[("private_key", b"not a key")]),
    refreshing,
  );
  let (outcome, counted, ..) = h.run(&request);
  assert_eq!(
    outcome,
    Outcome::Reply(
      401,
      "Failed to obtain client credential: Failed to parse private key PEM for JWT signing"
        .to_string(),
      Vec::new()
    )
  );
  assert_eq!(counted, ["oauth_failure"]);
  // Without the key, the secrets are not there yet.
  let mut h = private_key_jwt(&generic_secrets(&[("key_id", b"k")]), refreshing);
  let (outcome, ..) = h.run(&request);
  assert_eq!(
    outcome,
    Outcome::Reply(503, "OAuth2 secrets are not ready".to_string(), Vec::new())
  );
}

#[test]
fn hosts_and_domains() {
  let h = Harness::new(config(|c| {
    c.allowed_redirect_domains = vec!["*.example.com".to_string(), "Exact.org".to_string()]
  }));
  for (url, allowed) in [
    ("https://a.example.com/", true),
    ("https://a.example.com:8443/x", true),
    ("https://example.com/", false),
    ("https://.example.com/", false),
    ("https://exact.org/", true),
    ("https://evil.org/", false),
    ("not a url", false),
  ] {
    assert_eq!(h.config.host_allowed(url), allowed, "{url}");
  }
  assert_eq!(authority_host("[::1]:80"), "::1");
  assert_eq!(authority_host("host:99999"), "host:99999");
  assert_eq!(split_uri("https://auth/a/b"), ("auth", "/a/b"));
  assert_eq!(split_uri("auth"), ("auth", "/"));
  assert_eq!(
    percent_encode(b"a b:/~\x7f", FORM_RESERVED),
    "a b%3A%2F%7E%7F"
  );
  assert_eq!(url_encode(b"a b*-._~"), "a%20b*-._%7E");
}
