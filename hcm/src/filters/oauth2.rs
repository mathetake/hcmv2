//! `envoy.filters.http.oauth2`: signs users in with an OAuth2 authorization server, keeps their
//! tokens in cookies that it signs with its HMAC secret, and gets new tokens with the refresh
//! token when they expire.
//!
//! Cookies of the older formats Envoy still reads are not: tokens are encrypted with AES-256-GCM
//! only, the nonce and code verifier cookies are only the ones named with the flow's ID, and the
//! HMAC cookie is only base64.

use super::FactoryContext;
use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpCallout,
  HttpCalloutResult,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  ResponseFrame,
};
use crate::format::{Context, Format};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::{query_params, HeaderMatcher, StringMatcher};
use crate::router::{CalloutRetryPolicy, RouteConfig};
use crate::secret::GenericSecret;
use base64::Engine;
use envoy_types::pb::envoy::config::core::v3::http_uri::HttpUpstreamType;
use envoy_types::pb::envoy::config::route::v3::HeaderMatcher as HeaderMatcherProto;
use envoy_types::pb::envoy::extensions::filters::http::oauth2::v3 as proto;
use envoy_types::pb::envoy::r#type::matcher::v3::path_matcher::Rule as PathRule;
use envoy_types::pb::envoy::r#type::matcher::v3::PathMatcher;
use envoy_types::pb::google::protobuf::Duration;
use prost::Message;
use proto::cookie_config::SameSite;
use proto::o_auth2_config::AuthType as AuthTypeProto;
use proto::o_auth2_credentials::TokenFormation;
use proto::{post_logout_redirect_uri, CookieConfig, OAuth2, OAuth2Config, OAuth2PerRoute};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2PerRoute";

const OAUTH_STATUS: &[u8] = b"x-envoy-oauth-status";
const OAUTH_FAILURE_REASON: &[u8] = b"x-envoy-oauth-failure-reason";
const UNAUTHORIZED_BODY: &[u8] = b"OAuth flow failed.";
const SERVICE_UNAVAILABLE_BODY: &[u8] = b"Service Unavailable";
const REDIRECT_RACE: &str = "oauth.race_redirect";
const REDIRECT_LOGGED_IN: &str = "oauth.logged_in";
const REDIRECT_FOR_CREDENTIALS: &str = "oauth.missing_credentials";
const SIGN_OUT: &str = "oauth.sign_out";
/// The most chunks a token cookie can be split into, which bounds the chunks a request's cookies
/// can name.
const MAX_TOKEN_COOKIE_CHUNKS: usize = 16;
/// `_` and two digits after a chunk's name.
const CHUNK_SUFFIX_SIZE: usize = 3;
/// What an encrypted token starts with.
const GCM_PREFIX: &str = "gcm.";
/// The entries of a multi-entry `token_secret` of a `PRIVATE_KEY_JWT` client.
const PRIVATE_KEY_ENTRY: &str = "private_key";
const KEY_ID_ENTRY: &str = "key_id";
const ASSERTION_TYPE: &str =
  "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer";
/// The characters a form value of the token request has percent-encoded besides the controls.
const FORM_RESERVED: &[u8] = b":/=&?+";

/// `invalid` as the proto validation of the configuration words it.
fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  let cause = cause
    .strip_prefix("Proto constraint validation failed (")
    .and_then(|c| c.strip_suffix(')'))
    .unwrap_or(&cause)
    .to_string();
  invalid(
    message,
    field,
    &format!("embedded message failed validation | caused by {cause}"),
  )
}

/// `FilterStats`, under `prefix`.
struct Stats {
  unauthorized_rq: Counter,
  failure: Counter,
  passthrough: Counter,
  success: Counter,
  refreshtoken_success: Counter,
  refreshtoken_failure: Counter,
  allow_failed_passthrough: Counter,
  token_cookie_chunked: Counter,
  token_cookie_reassembled: Counter,
  token_cookie_malformed_chunks: Counter,
  token_cookie_oversized: Counter,
}

impl Stats {
  fn new(prefix: &str, define: impl Fn(&str) -> Counter) -> Self {
    let c = |name: &str| define(&stat_prefix_join(prefix, name));
    Self {
      unauthorized_rq: c("oauth_unauthorized_rq"),
      failure: c("oauth_failure"),
      passthrough: c("oauth_passthrough"),
      success: c("oauth_success"),
      refreshtoken_success: c("oauth_refreshtoken_success"),
      refreshtoken_failure: c("oauth_refreshtoken_failure"),
      allow_failed_passthrough: c("oauth_allow_failed_passthrough"),
      token_cookie_chunked: c("oauth_token_cookie_chunked"),
      token_cookie_reassembled: c("oauth_token_cookie_reassembled"),
      token_cookie_malformed_chunks: c("oauth_token_cookie_malformed_chunks"),
      token_cookie_oversized: c("oauth_token_cookie_oversized"),
    }
  }
}

/// `statPrefixJoin`.
fn stat_prefix_join(prefix: &str, name: &str) -> String {
  if prefix.is_empty() {
    name.to_string()
  } else if prefix.ends_with('.') {
    format!("{prefix}{name}")
  } else {
    format!("{prefix}.{name}")
  }
}

/// `CookieNames`: the configured names, or the defaults.
struct CookieNames {
  bearer_token: String,
  oauth_hmac: String,
  oauth_expires: String,
  id_token: String,
  refresh_token: String,
  oauth_nonce: String,
  code_verifier: String,
}

/// `FilterConfig::CookieSettings`.
struct CookieSettings {
  same_site: &'static str,
  path: String,
  partitioned: bool,
}

impl CookieSettings {
  fn new(c: Option<&CookieConfig>) -> Self {
    let Some(c) = c else {
      return Self {
        same_site: "",
        path: "/".to_string(),
        partitioned: false,
      };
    };
    Self {
      same_site: match SameSite::try_from(c.same_site) {
        Ok(SameSite::Strict) => ";SameSite=Strict",
        Ok(SameSite::Lax) => ";SameSite=Lax",
        Ok(SameSite::None) => ";SameSite=None",
        _ => "",
      },
      path: if c.path.is_empty() {
        "/".to_string()
      } else {
        c.path.clone()
      },
      partitioned: c.partitioned,
    }
  }
}

/// The settings of each cookie.
struct CookieConfigs {
  bearer_token: CookieSettings,
  oauth_hmac: CookieSettings,
  oauth_expires: CookieSettings,
  id_token: CookieSettings,
  refresh_token: CookieSettings,
  oauth_nonce: CookieSettings,
  code_verifier: CookieSettings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthType {
  UrlEncodedBody,
  BasicAuth,
  TlsClientAuth,
  PrivateKeyJwt,
}

/// How a `PRIVATE_KEY_JWT` client signs its assertions.
struct JwtAssertion {
  algorithm: assertion::Algorithm,
  lifetime: u64,
  audience: String,
}

/// `QueryParamsMulti`: the parameters by name, each with its values in order.
#[derive(Clone, Default)]
struct QueryParams(BTreeMap<String, Vec<String>>);

impl QueryParams {
  /// `parseQueryString`: the parameters after the first `?`, not decoded.
  fn parse(url: &str) -> Self {
    let mut params = Self::default();
    if url.contains('?') {
      for (k, v) in query_params(url.as_bytes()) {
        params.0.entry(k).or_default().push(v);
      }
    }
    params
  }

  fn overwrite(&mut self, key: &str, value: String) {
    self.0.insert(key.to_string(), vec![value]);
  }

  fn first(&self, key: &str) -> Option<&str> {
    self.0.get(key).and_then(|v| v.first()).map(String::as_str)
  }

  /// `toString`: `?` and the parameters joined by `&`, ordered by their names.
  fn to_query(&self) -> String {
    let mut out = String::new();
    for (k, values) in &self.0 {
      for v in values {
        out.push(if out.is_empty() { '?' } else { '&' });
        out.push_str(k);
        out.push('=');
        out.push_str(v);
      }
    }
    out
  }
}

/// `FilterConfig`.
pub struct Config {
  token_cluster: String,
  token_uri: String,
  token_timeout_ms: u64,
  retry: Option<CalloutRetryPolicy>,
  /// The authorization endpoint's scheme and authority, as `scheme://host[:port]`.
  authorization_origin: String,
  /// The authorization endpoint's path and query.
  authorization_path: String,
  authorization_params: QueryParams,
  end_session_endpoint: String,
  post_logout_redirect_uri: Option<Format>,
  disable_post_logout_redirect_uri: bool,
  client_id: String,
  redirect_uri: Format,
  original_request_uri: Option<Format>,
  allowed_redirect_domains: Vec<String>,
  redirect_path: StringMatcher,
  signout_path: StringMatcher,
  /// `None` for `TLS_CLIENT_AUTH`.
  client_secret: Option<Arc<GenericSecret>>,
  jwt: JwtAssertion,
  hmac_secret: Arc<GenericSecret>,
  stats: Stats,
  encoded_resources: String,
  pass_through: Vec<HeaderMatcher>,
  deny_redirect: Vec<HeaderMatcher>,
  allow_failed: Vec<HeaderMatcher>,
  names: CookieNames,
  cookie_domain: String,
  auth_type: AuthType,
  default_expires_in: i64,
  default_refresh_token_expires_in: i64,
  csrf_token_expires_in: i64,
  code_verifier_token_expires_in: i64,
  forward_bearer_token: bool,
  preserve_authorization_header: bool,
  use_refresh_token: bool,
  disable_id_token_set_cookie: bool,
  disable_access_token_set_cookie: bool,
  disable_refresh_token_set_cookie: bool,
  disable_token_encryption: bool,
  use_access_token_expiry_for_id_token_cookie: bool,
  /// The header the ID token goes in, lowercased; empty when it is not forwarded.
  forward_id_token_header: String,
  cookies: CookieConfigs,
  /// The largest a cookie can be and the most chunks a token can take, when tokens are chunked.
  chunking: Option<(usize, usize)>,
  /// Random numbers for the flow IDs, code verifiers and initialization vectors.
  random: fn() -> u64,
}

fn system_random() -> u64 {
  uuid::Uuid::new_v4().as_u64_pair().0
}

/// The strict `well_known_regex` of a header name, `^:?[0-9a-zA-Z!#$%&'*+-.^_|~\x60]+$`, whose
/// `+-.` is a range that has the comma.
fn header_name_is_valid(name: &str) -> bool {
  let name = name.strip_prefix(':').unwrap_or(name);
  !name.is_empty()
    && name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+,-.^_|~`".contains(&b))
}

/// What the cookie patterns of the configuration exclude: controls, DEL, space, `"`, `,`, `;`,
/// `<`, `>` and `\`.
fn cookie_char_is_valid(c: char) -> bool {
  !(c.is_ascii_control() || " \",;<>\\".contains(c))
}

fn seconds(d: &Option<Duration>, default: i64) -> i64 {
  d.as_ref().map_or(default, |d| d.seconds)
}

fn path_matcher(m: &str, field: &str, p: &Option<PathMatcher>) -> Result<StringMatcher, String> {
  let Some(p) = p else {
    return Err(invalid(m, field, "value is required"));
  };
  match &p.rule {
    Some(PathRule::Path(s)) => StringMatcher::new(s),
    _ => Err(embedded(
      m,
      field,
      "field: \"rule\", reason: is required".to_string(),
    )),
  }
}

fn header_matchers(matchers: &[HeaderMatcherProto]) -> Result<Vec<HeaderMatcher>, String> {
  matchers.iter().map(HeaderMatcher::new).collect()
}

/// `HeaderUtility::isModifiableHeader`.
fn modifiable(name: &str) -> bool {
  !name.starts_with(':') && !name.eq_ignore_ascii_case("host")
}

impl Config {
  /// The configuration, with its stats defined by `define` under the `stat_prefix` it has; its
  /// secrets are subscribed to last, once it is valid.
  fn new(c: &OAuth2Config, define: impl Fn(&str) -> Counter) -> Result<Self, String> {
    const M: &str = "OAuth2Config";
    let (token_cluster, token_uri, token_timeout_ms) = match &c.token_endpoint {
      None => (String::new(), String::new(), 0),
      Some(u) => {
        let e = |cause: String| embedded(M, "TokenEndpoint", cause);
        if u.uri.is_empty() {
          return Err(e(invalid(
            "HttpUri",
            "Uri",
            "value length must be at least 1 characters",
          )));
        }
        let cluster = match &u.http_upstream_type {
          Some(HttpUpstreamType::Cluster(c)) if !c.is_empty() => c.clone(),
          Some(HttpUpstreamType::Cluster(_)) => {
            return Err(e(invalid(
              "HttpUri",
              "Cluster",
              "value length must be at least 1 characters",
            )))
          },
          _ => {
            return Err(e(
              "field: \"http_upstream_type\", reason: is required".to_string()
            ))
          },
        };
        let timeout = match &u.timeout {
          Some(t) if t.seconds >= 0 && t.nanos >= 0 && t.seconds < 1 << 32 => {
            crate::router::millis(t)
          },
          Some(_) => {
            return Err(e(invalid(
              "HttpUri",
              "Timeout",
              "value must be inside range [0s, 1193046h28m16s)",
            )))
          },
          None => return Err(e(invalid("HttpUri", "Timeout", "value is required"))),
        };
        (cluster, u.uri.clone(), timeout)
      },
    };
    let retry = c
      .retry_policy
      .as_ref()
      .map(CalloutRetryPolicy::new)
      .transpose()
      .map_err(|e| embedded(M, "RetryPolicy", e))?;
    if c.authorization_endpoint.is_empty() {
      return Err(invalid(
        M,
        "AuthorizationEndpoint",
        "value length must be at least 1 characters",
      ));
    }
    let (disable_post_logout_redirect_uri, post_logout_uri) = match &c.post_logout_redirect_uri {
      None => (false, ""),
      Some(p) => match &p.config {
        None => {
          return Err(embedded(
            M,
            "PostLogoutRedirectUri",
            "field: \"config\", reason: is required".to_string(),
          ))
        },
        Some(post_logout_redirect_uri::Config::Disabled(false)) => {
          return Err(embedded(
            M,
            "PostLogoutRedirectUri",
            invalid("PostLogoutRedirectUri", "Disabled", "value must equal true"),
          ))
        },
        Some(post_logout_redirect_uri::Config::Disabled(true)) => (true, ""),
        Some(post_logout_redirect_uri::Config::Uri(u)) if u.is_empty() => {
          return Err(embedded(
            M,
            "PostLogoutRedirectUri",
            invalid(
              "PostLogoutRedirectUri",
              "Uri",
              "value length must be at least 1 characters",
            ),
          ))
        },
        Some(post_logout_redirect_uri::Config::Uri(u)) => (false, u.as_str()),
        Some(_) => return Err("this post_logout_redirect_uri is not supported".to_string()),
      },
    };
    let Some(credentials) = &c.credentials else {
      return Err(invalid(M, "Credentials", "value is required"));
    };
    let cred = |field: &str, reason: &str| {
      embedded(
        M,
        "Credentials",
        invalid("OAuth2Credentials", field, reason),
      )
    };
    if credentials.client_id.is_empty() {
      return Err(cred(
        "ClientId",
        "value length must be at least 1 characters",
      ));
    }
    let hmac_secret_config = match &credentials.token_formation {
      Some(TokenFormation::HmacSecret(s)) => s,
      None => {
        return Err(embedded(
          M,
          "Credentials",
          "field: \"token_formation\", reason: is required".to_string(),
        ))
      },
      Some(_) => return Err("this token_formation is not supported".to_string()),
    };
    let names = credentials.cookie_names.clone().unwrap_or_default();
    for (field, name) in [
      ("BearerToken", &names.bearer_token),
      ("OauthHmac", &names.oauth_hmac),
      ("OauthExpires", &names.oauth_expires),
      ("IdToken", &names.id_token),
      ("RefreshToken", &names.refresh_token),
      ("OauthNonce", &names.oauth_nonce),
      ("CodeVerifier", &names.code_verifier),
    ] {
      if !name.is_empty() && !header_name_is_valid(name) {
        return Err(cred(
          "CookieNames",
          &format!(
            "embedded message failed validation | caused by CookieNamesValidationError.{field}: \
             value does not match regex pattern \"^:?[0-9a-zA-Z!#$%&'*+-.^_|~`]+$\""
          ),
        ));
      }
    }
    if !credentials.cookie_domain.chars().all(cookie_char_is_valid) {
      return Err(cred(
        "CookieDomain",
        "value does not match regex pattern \"^$|^[^\\\\x00-\\\\x1f\\\\x7f \\\",;<>\\\\\\\\]+$\"",
      ));
    }
    if c.redirect_uri.is_empty() {
      return Err(invalid(
        M,
        "RedirectUri",
        "value length must be at least 1 characters",
      ));
    }
    let redirect_path = path_matcher(M, "RedirectPathMatcher", &c.redirect_path_matcher)?;
    let signout_path = path_matcher(M, "SignoutPath", &c.signout_path)?;
    let forward_id_token_header = match &c.forward_id_token {
      Some(f) if f.header.is_empty() => {
        return Err(embedded(
          M,
          "ForwardIdToken",
          invalid(
            "OAuth2TokenForwarding",
            "Header",
            "value length must be at least 1 characters",
          ),
        ))
      },
      Some(f) if f.header.contains(['\0', '\r', '\n']) => {
        return Err(embedded(
          M,
          "ForwardIdToken",
          invalid(
            "OAuth2TokenForwarding",
            "Header",
            "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
          ),
        ))
      },
      Some(f) => f.header.to_ascii_lowercase(),
      None => String::new(),
    };
    let pass_through = header_matchers(&c.pass_through_matcher)?;
    let deny_redirect = header_matchers(&c.deny_redirect_matcher)?;
    let allow_failed = header_matchers(&c.allow_failed_matcher)?;
    let auth_type = match AuthTypeProto::try_from(c.auth_type) {
      Ok(AuthTypeProto::UrlEncodedBody) => AuthType::UrlEncodedBody,
      Ok(AuthTypeProto::BasicAuth) => AuthType::BasicAuth,
      Ok(AuthTypeProto::TlsClientAuth) => AuthType::TlsClientAuth,
      Ok(AuthTypeProto::PrivateKeyJwt) => AuthType::PrivateKeyJwt,
      _ => {
        return Err(invalid(
          M,
          "AuthType",
          "value must be one of the defined enum values",
        ))
      },
    };
    let jwt = {
      use proto::private_key_jwt_config::SigningAlgorithm as A;
      let p = c.private_key_jwt_config.clone().unwrap_or_default();
      let e = |field: &str, reason: &str| {
        embedded(
          M,
          "PrivateKeyJwtConfig",
          invalid("PrivateKeyJwtConfig", field, reason),
        )
      };
      let algorithm = match A::try_from(p.signing_algorithm) {
        Ok(A::Rs256) => assertion::Algorithm::Rs256,
        Ok(A::Rs384) => assertion::Algorithm::Rs384,
        Ok(A::Rs512) => assertion::Algorithm::Rs512,
        Ok(A::Es256) => assertion::Algorithm::Es256,
        Ok(A::Es384) => assertion::Algorithm::Es384,
        Ok(A::Es512) if auth_type == AuthType::PrivateKeyJwt => {
          return Err("OAuth2 filter: signing_algorithm ES512 is not supported".to_string())
        },
        Ok(_) => assertion::Algorithm::Rs256,
        Err(_) => {
          return Err(e(
            "SigningAlgorithm",
            "value must be one of the defined enum values",
          ))
        },
      };
      let lifetime = match &p.assertion_lifetime {
        None => 60,
        Some(d) if d.seconds >= 1 => d.seconds as u64,
        Some(_) => {
          return Err(e(
            "AssertionLifetime",
            "value must be greater than or equal to 1s",
          ))
        },
      };
      JwtAssertion {
        algorithm,
        lifetime,
        audience: if p.assertion_audience.is_empty() {
          token_uri.clone()
        } else {
          p.assertion_audience
        },
      }
    };
    let configs = c.cookie_configs.clone().unwrap_or_default();
    for (field, cookie) in [
      (
        "BearerTokenCookieConfig",
        &configs.bearer_token_cookie_config,
      ),
      ("OauthHmacCookieConfig", &configs.oauth_hmac_cookie_config),
      (
        "OauthExpiresCookieConfig",
        &configs.oauth_expires_cookie_config,
      ),
      ("IdTokenCookieConfig", &configs.id_token_cookie_config),
      (
        "RefreshTokenCookieConfig",
        &configs.refresh_token_cookie_config,
      ),
      ("OauthNonceCookieConfig", &configs.oauth_nonce_cookie_config),
      (
        "CodeVerifierCookieConfig",
        &configs.code_verifier_cookie_config,
      ),
    ] {
      let Some(cookie) = cookie else { continue };
      let e = |cause: String| {
        embedded(
          M,
          "CookieConfigs",
          format!(
            "CookieConfigsValidationError.{field}: embedded message failed validation | caused by \
             {cause}"
          ),
        )
      };
      if SameSite::try_from(cookie.same_site).is_err() {
        return Err(e("CookieConfigValidationError.SameSite: value must be \
                      one of the defined enum values"
          .to_string()));
      }
      if !cookie.path.is_empty()
        && !(cookie.path.starts_with('/') && cookie.path.chars().all(cookie_char_is_valid))
      {
        return Err(e("CookieConfigValidationError.Path: value does not match \
                      regex pattern \"^$|^/[^\\\\x00-\\\\x1f\\\\x7f \
                      \\\",;<>\\\\\\\\]*$\""
          .to_string()));
      }
    }
    let chunking = match &c.token_cookie_chunking {
      None => None,
      Some(t) => {
        let size = t.max_cookie_size.map_or(4096, |v| v.value);
        let chunks = t.max_chunks.map_or(8, |v| v.value);
        if !(512 ..= 4096).contains(&size) {
          return Err(embedded(
            M,
            "TokenCookieChunking",
            invalid(
              "TokenCookieChunking",
              "MaxCookieSize",
              "value must be inside range [512, 4096]",
            ),
          ));
        }
        if !(2 ..= 16).contains(&chunks) {
          return Err(embedded(
            M,
            "TokenCookieChunking",
            invalid(
              "TokenCookieChunking",
              "MaxChunks",
              "value must be inside range [2, 16]",
            ),
          ));
        }
        Some((size as usize, chunks as usize))
      },
    };
    // `createFilterConfig`.
    if auth_type != AuthType::TlsClientAuth && credentials.token_secret.is_none() {
      return Err("token_secret is required when auth_type is not TLS_CLIENT_AUTH".to_string());
    }
    if !forward_id_token_header.is_empty() {
      if !modifiable(&forward_id_token_header) {
        return Err(format!(
          "invalid forward_id_token configuration: header '{}' can not be used to forward the ID \
           token; pseudo-headers and the Host header are not allowed",
          c.forward_id_token
            .as_ref()
            .map_or("", |f| f.header.as_str())
        ));
      }
      if c
        .pass_through_matcher
        .iter()
        .any(|m| m.name.to_ascii_lowercase() == forward_id_token_header)
      {
        return Err(format!(
          "invalid forward_id_token configuration: pass_through_matcher can not match on the \
           forwarded ID token header '{}'",
          c.forward_id_token
            .as_ref()
            .map_or("", |f| f.header.as_str())
        ));
      }
    }
    let id_token_on_authorization = forward_id_token_header == "authorization";
    if usize::from(c.forward_bearer_token)
      + usize::from(id_token_on_authorization)
      + usize::from(c.preserve_authorization_header)
      > 1
    {
      return Err(
        "invalid OAuth2 configuration: at most one of forward_bearer_token, \
         preserve_authorization_header, or forward_id_token (when forwarding the ID token on the \
         Authorization header) may be set, as they all use the Authorization header"
          .to_string(),
      );
    }
    // `FilterConfig`.
    let redirect_uri = Format::parse(&c.redirect_uri, false)?;
    let post_logout_redirect_uri =
      if !c.end_session_endpoint.is_empty() && !post_logout_uri.is_empty() {
        Some(Format::parse(post_logout_uri, false)?)
      } else {
        None
      };
    let original_request_uri = if c.original_request_uri.is_empty() {
      None
    } else {
      Some(Format::parse(&c.original_request_uri, false)?)
    };
    let Some(endpoint) = AbsoluteUrl::parse(&c.authorization_endpoint) else {
      return Err(format!(
        "OAuth2 filter: invalid authorization endpoint URL '{}' in config.",
        c.authorization_endpoint
      ));
    };
    if !c.end_session_endpoint.is_empty() && !c.auth_scopes.iter().any(|s| s == "openid") {
      return Err(
        "OAuth2 filter: end session endpoint is only supported for OpenID Connect.".to_string(),
      );
    }
    let mut authorization_params = QueryParams::parse(&c.authorization_endpoint);
    authorization_params.overwrite("client_id", credentials.client_id.clone());
    authorization_params.overwrite("response_type", "code".to_string());
    let scopes = if c.auth_scopes.is_empty() {
      "user".to_string()
    } else {
      c.auth_scopes.join(" ")
    };
    authorization_params.overwrite("scope", url_encode(scopes.as_bytes()));
    let names = CookieNames {
      bearer_token: or(&names.bearer_token, "BearerToken"),
      oauth_hmac: or(&names.oauth_hmac, "OauthHMAC"),
      oauth_expires: or(&names.oauth_expires, "OauthExpires"),
      id_token: or(&names.id_token, "IdToken"),
      refresh_token: or(&names.refresh_token, "RefreshToken"),
      oauth_nonce: or(&names.oauth_nonce, "OauthNonce"),
      code_verifier: or(&names.code_verifier, "CodeVerifier"),
    };
    let cookies = CookieConfigs {
      bearer_token: CookieSettings::new(configs.bearer_token_cookie_config.as_ref()),
      oauth_hmac: CookieSettings::new(configs.oauth_hmac_cookie_config.as_ref()),
      oauth_expires: CookieSettings::new(configs.oauth_expires_cookie_config.as_ref()),
      id_token: CookieSettings::new(configs.id_token_cookie_config.as_ref()),
      refresh_token: CookieSettings::new(configs.refresh_token_cookie_config.as_ref()),
      oauth_nonce: CookieSettings::new(configs.oauth_nonce_cookie_config.as_ref()),
      code_verifier: CookieSettings::new(configs.code_verifier_cookie_config.as_ref()),
    };
    // The secrets last, as nothing else can fail.
    let client_secret = match (&credentials.token_secret, auth_type) {
      (Some(s), AuthType::UrlEncodedBody | AuthType::BasicAuth | AuthType::PrivateKeyJwt) => Some(
        crate::secret::subscribe(s)
          .ok_or_else(|| "invalid token secret configuration".to_string())?,
      ),
      _ => None,
    };
    let hmac_secret = crate::secret::subscribe(hmac_secret_config)
      .ok_or_else(|| "invalid HMAC secret configuration".to_string())?;
    Ok(Self {
      token_cluster,
      token_uri,
      token_timeout_ms,
      retry,
      authorization_origin: format!("{}://{}", endpoint.scheme, endpoint.host_and_port),
      authorization_path: endpoint.path_and_query,
      authorization_params,
      end_session_endpoint: c.end_session_endpoint.clone(),
      post_logout_redirect_uri,
      disable_post_logout_redirect_uri,
      client_id: credentials.client_id.clone(),
      redirect_uri,
      original_request_uri,
      allowed_redirect_domains: c.allowed_redirect_domains.clone(),
      redirect_path,
      signout_path,
      client_secret,
      jwt,
      hmac_secret,
      stats: Stats::new(&c.stat_prefix, define),
      encoded_resources: c
        .resources
        .iter()
        .map(|r| format!("&resource={}", url_encode(r.as_bytes())))
        .collect(),
      pass_through,
      deny_redirect,
      allow_failed,
      names,
      cookie_domain: credentials.cookie_domain.clone(),
      auth_type,
      default_expires_in: seconds(&c.default_expires_in, 0),
      default_refresh_token_expires_in: seconds(&c.default_refresh_token_expires_in, 604_800),
      csrf_token_expires_in: seconds(&c.csrf_token_expires_in, 600),
      code_verifier_token_expires_in: seconds(&c.code_verifier_token_expires_in, 600),
      forward_bearer_token: c.forward_bearer_token,
      preserve_authorization_header: c.preserve_authorization_header,
      use_refresh_token: c.use_refresh_token.is_none_or(|v| v.value),
      disable_id_token_set_cookie: c.disable_id_token_set_cookie,
      disable_access_token_set_cookie: c.disable_access_token_set_cookie,
      disable_refresh_token_set_cookie: c.disable_refresh_token_set_cookie,
      disable_token_encryption: c.disable_token_encryption,
      use_access_token_expiry_for_id_token_cookie: c.use_access_token_expiry_for_id_token_cookie,
      forward_id_token_header,
      cookies,
      chunking,
      random: system_random,
    })
  }

  /// `requiredSecretsAvailable`.
  fn secrets_available(&self, hmac_secret: &[u8]) -> bool {
    !hmac_secret.is_empty()
      && match &self.client_secret {
        None => self.auth_type == AuthType::TlsClientAuth,
        Some(_) if self.auth_type == AuthType::PrivateKeyJwt => !private_key(self).is_empty(),
        Some(s) => !s.get().secret.is_empty(),
      }
  }

  /// `buildCookieTail`.
  fn cookie_tail(&self, s: &CookieSettings, expires: &str) -> String {
    let mut tail = String::new();
    if !self.cookie_domain.is_empty() {
      tail.push_str(";domain=");
      tail.push_str(&self.cookie_domain);
    }
    tail.push_str(&format!(
      ";path={};Max-Age={expires};secure;HttpOnly{}",
      s.path, s.same_site
    ));
    if s.partitioned {
      tail.push_str(";Partitioned");
    }
    tail
  }

  /// A `Set-Cookie` that deletes the cookie `name` of `path`.
  fn deleted_cookie(&self, name: &str, path: &str) -> String {
    let mut out = format!("{name}=deleted; path={path}; expires=Thu, 01 Jan 1970 00:00:00 GMT");
    if !self.cookie_domain.is_empty() {
      out.push_str(";domain=");
      out.push_str(&self.cookie_domain);
    }
    if name.starts_with("__Secure-") || name.starts_with("__Host-") {
      out.push_str("; Secure");
    }
    out
  }

  /// `forwardIdToken`.
  fn forward_id_token(&self, h: &mut HeaderMap, id_token: &[u8]) {
    if self.forward_id_token_header == "authorization" {
      set_bearer_token(h, id_token);
    } else {
      h.set(self.forward_id_token_header.as_bytes(), id_token);
    }
  }

  /// `encryptToken`.
  fn encrypt_token(&self, token: &[u8], secret: &[u8]) -> String {
    if self.disable_token_encryption {
      return String::from_utf8_lossy(token).into_owned();
    }
    encrypt(token, secret, self.random)
  }

  /// The length of what `encrypt_token` makes of `len` bytes.
  fn encrypted_len(&self, len: usize) -> usize {
    if self.disable_token_encryption {
      return len;
    }
    let n = 12 + len + 16;
    GCM_PREFIX.len() + (4 * n).div_ceil(3)
  }

  /// `f` of the request.
  fn format_request(&self, f: &Format, cb: &dyn FilterCallbacks) -> String {
    cb.headers(HeaderKind::RequestHeaders)
      .map(|h| self.format(f, h, cb))
      .unwrap_or_default()
  }

  fn format(&self, f: &Format, h: &HeaderMap, cb: &dyn FilterCallbacks) -> String {
    let info = cb.stream_info().unwrap_or_default();
    let ctx = Context {
      request_headers: Some(h),
      info: &info,
      ..Context::default()
    };
    String::from_utf8_lossy(&f.format(&ctx)).into_owned()
  }

  /// `isHostAllowedDomain`.
  fn host_allowed(&self, url: &str) -> bool {
    if self.allowed_redirect_domains.is_empty() {
      return true;
    }
    let Some(url) = AbsoluteUrl::parse(url) else {
      return false;
    };
    let host = authority_host(&url.host_and_port);
    self
      .allowed_redirect_domains
      .iter()
      .any(|domain| match domain.strip_prefix('*') {
        Some(suffix) if suffix.starts_with('.') => {
          host.ends_with(suffix) && host.len() > suffix.len()
        },
        _ => host.eq_ignore_ascii_case(domain),
      })
  }
}

fn or(name: &str, default: &str) -> String {
  if name.is_empty() {
    default.to_string()
  } else {
    name.to_string()
  }
}

/// A URL as `Utility::Url` splits it.
struct AbsoluteUrl {
  scheme: String,
  host_and_port: String,
  path_and_query: String,
}

impl AbsoluteUrl {
  /// `Utility::Url::initialize`, for a request that is not `CONNECT`.
  fn parse(url: &str) -> Option<Self> {
    use crate::codec::request_line::{parse_absolute_url, url_is_valid};
    if !url_is_valid(url.as_bytes(), false) {
      return None;
    }
    let u = parse_absolute_url(url.as_bytes())?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    Some(Self {
      scheme: text(u.scheme),
      host_and_port: text(u.host_and_port),
      path_and_query: text(u.path_and_query),
    })
  }
}

/// The host of `parseAuthority`: without the port, and without the brackets of an IPv6 address.
fn authority_host(authority: &str) -> &str {
  let mut host = authority;
  if let Some(colon) = authority.rfind(':') {
    if !authority.ends_with(']') {
      let port = authority[colon + 1 ..].trim();
      let port = port.strip_prefix('+').unwrap_or(port);
      if !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u64>().is_ok_and(|p| p <= 65535)
      {
        host = &authority[.. colon];
      }
    }
  }
  let ip = host
    .strip_prefix('[')
    .and_then(|h| h.strip_suffix(']'))
    .unwrap_or(host);
  if ip.parse::<std::net::IpAddr>().is_ok() {
    ip
  } else {
    host
  }
}

/// `PercentEncoding::urlEncode`: everything but letters, digits and `*-._`, as `%XX`.
fn url_encode(value: &[u8]) -> String {
  let mut out = String::with_capacity(value.len());
  for &c in value {
    if c.is_ascii_alphanumeric() || b"*-._".contains(&c) {
      out.push(c as char);
    } else {
      out.push_str(&format!("%{c:02X}"));
    }
  }
  out
}

/// `PercentEncoding::encode` with `reserved`: controls, `~`, DEL, non-ASCII and `reserved` as
/// `%XX`.
fn percent_encode(value: &[u8], reserved: &[u8]) -> String {
  let mut out = String::with_capacity(value.len());
  for &c in value {
    if !(b' ' .. b'~').contains(&c) || reserved.contains(&c) {
      out.push_str(&format!("%{c:02X}"));
    } else {
      out.push(c as char);
    }
  }
  out
}

fn base64(bytes: &[u8]) -> String {
  base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base64_url(bytes: &[u8]) -> String {
  base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `Base64Url::decode`: base64url without padding whose unused bits are 0; nothing otherwise.
fn base64_url_decode(text: &[u8]) -> Vec<u8> {
  base64::engine::general_purpose::URL_SAFE_NO_PAD
    .decode(text)
    .unwrap_or_default()
}

fn hmac_base64(secret: &[u8], message: &[u8]) -> String {
  let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
  base64(ring::hmac::sign(&key, message).as_ref())
}

/// `CRYPTO_memcmp` of two values of the same length.
fn same(a: &[u8], b: &[u8]) -> bool {
  a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `cookieHmacPayload`.
fn hmac_payload(domain: &[u8], expires: &[u8], token: &[u8], id: &[u8], refresh: &[u8]) -> Vec<u8> {
  [domain, expires, token, id, refresh].join(&b'\n')
}

fn aes_key(secret: &[u8]) -> ring::aead::LessSafeKey {
  let digest = ring::digest::digest(&ring::digest::SHA256, secret);
  let key =
    ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, digest.as_ref()).expect("a 256-bit key");
  ring::aead::LessSafeKey::new(key)
}

/// `encrypt`: `gcm.` and the base64url of the initialization vector, the AES-256-GCM ciphertext
/// and its tag, with the key the SHA-256 of `secret`.
fn encrypt(plaintext: &[u8], secret: &[u8], random: fn() -> u64) -> String {
  let mut random_bytes = [0; 16];
  random_bytes[.. 8].copy_from_slice(&random().to_le_bytes());
  random_bytes[8 ..].copy_from_slice(&random().to_le_bytes());
  let mut iv = [0; 12];
  iv.copy_from_slice(&random_bytes[.. 12]);
  let mut sealed = plaintext.to_vec();
  aes_key(secret)
    .seal_in_place_append_tag(
      ring::aead::Nonce::assume_unique_for_key(iv),
      ring::aead::Aad::empty(),
      &mut sealed,
    )
    .expect("a plaintext that fits");
  let mut combined = iv.to_vec();
  combined.extend_from_slice(&sealed);
  format!("{GCM_PREFIX}{}", base64_url(&combined))
}

/// `decrypt`, which takes only what [`encrypt`] makes.
fn decrypt(encrypted: &[u8], secret: &[u8]) -> Result<Vec<u8>, &'static str> {
  let Some(encoded) = encrypted.strip_prefix(GCM_PREFIX.as_bytes()) else {
    return Err("ciphertext has no algorithm marker and legacy CBC decryption is disabled");
  };
  let decoded = base64_url_decode(encoded);
  if decoded.len() <= 12 + 16 {
    return Err("Invalid encrypted data");
  }
  let (iv, sealed) = decoded.split_at(12);
  let nonce =
    ring::aead::Nonce::try_assume_unique_for_key(iv).map_err(|_| "Invalid encrypted data")?;
  let mut sealed = sealed.to_vec();
  let plaintext = aes_key(secret)
    .open_in_place(nonce, ring::aead::Aad::empty(), &mut sealed)
    .map_err(|_| "failed to finalize decryption")?;
  Ok(plaintext.to_vec())
}

/// `HeaderUtility::headerValueIsValid`.
fn header_value_is_valid(value: &[u8]) -> bool {
  value
    .iter()
    .all(|&c| c == b'\t' || (0x20 .. 0x7f).contains(&c) || c >= 0x80)
}

/// `absl::SimpleAtoi` for an unsigned number.
fn simple_atoi(value: &[u8]) -> Option<u64> {
  let value = value.trim_ascii();
  let value = value.strip_prefix(b"+").unwrap_or(value);
  if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
    return None;
  }
  std::str::from_utf8(value).ok()?.parse().ok()
}

/// `setBearerToken`.
fn set_bearer_token(h: &mut HeaderMap, token: &[u8]) {
  h.set_in_place(b"authorization", &[b"Bearer ", token].concat());
}

/// The path of `path` without its query and fragment, as `PathMatcher::match` reads it.
fn without_query(path: &[u8]) -> &[u8] {
  let end = path
    .iter()
    .position(|&c| c == b'?' || c == b'#')
    .unwrap_or(path.len());
  &path[.. end]
}

/// `Http::Utility::parseCookies` as a list: each cookie of the `cookie` headers once, the first by
/// its name, in the order of the request.
#[derive(Default)]
struct Cookies(Vec<(Vec<u8>, Vec<u8>)>);

impl Cookies {
  fn parse(h: &HeaderMap) -> Self {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (k, v) in crate::router::matcher::cookies(h) {
      if !out.iter().any(|(name, _)| name == k) {
        out.push((k.to_vec(), v.to_vec()));
      }
    }
    Self(out)
  }

  fn get(&self, name: &[u8]) -> Option<&[u8]> {
    self
      .0
      .iter()
      .find(|(k, _)| k == name)
      .map(|(_, v)| v.as_slice())
  }

  fn remove(&mut self, name: &[u8]) {
    self.0.retain(|(k, _)| k != name);
  }

  /// `insert_or_assign`.
  fn set(&mut self, name: &[u8], value: Vec<u8>) {
    match self.0.iter_mut().find(|(k, _)| k == name) {
      Some((_, v)) => *v = value,
      None => self.0.push((name.to_vec(), value)),
    }
  }

  /// The cookies as a `cookie` header has them.
  fn header(&self) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in &self.0 {
      if !out.is_empty() {
        out.extend_from_slice(b"; ");
      }
      out.extend_from_slice(k);
      out.push(b'=');
      out.extend_from_slice(v);
    }
    out
  }
}

/// `parseCookieValue`: the first value of the cookie `name`, empty if there is none.
fn cookie_value(h: &HeaderMap, name: &[u8]) -> Vec<u8> {
  crate::router::matcher::cookies(h)
    .into_iter()
    .find(|(k, _)| *k == name)
    .map(|(_, v)| v.to_vec())
    .unwrap_or_default()
}

/// `cookieNameMatchesBase`: `base` itself, or `base.` and a suffix.
fn cookie_name_matches_base(name: &[u8], base: &str) -> bool {
  name == base.as_bytes()
    || (name.len() > base.len() + 1
      && name.starts_with(base.as_bytes())
      && name[base.len()] == b'.')
}

/// `TokenCookieState`: which of a token's cookies the request has.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct TokenCookieState {
  single: bool,
  chunks: bool,
  malformed: bool,
  count: usize,
}

impl TokenCookieState {
  /// `chunkIndexesInUse`.
  fn chunk_indexes(&self) -> usize {
    match (self.chunks, self.malformed) {
      (false, _) => 0,
      (true, true) => MAX_TOKEN_COOKIE_CHUNKS,
      (true, false) => self.count,
    }
  }
}

fn chunks_name(name: &str) -> String {
  format!("{name}_chunks")
}

fn chunk_name(name: &str, index: usize) -> String {
  format!("{name}_{index}")
}

/// `readTokenCookie`: the token, whole again if it came in chunks, and which cookies it came in.
fn read_token_cookie(cookies: &Cookies, name: &str) -> (Vec<u8>, TokenCookieState) {
  let single = cookies.get(name.as_bytes());
  let count = cookies.get(chunks_name(name).as_bytes());
  let mut state = TokenCookieState {
    single: single.is_some(),
    chunks: count.is_some(),
    ..Default::default()
  };
  if let Some(count) = count {
    let count = simple_atoi(count)
      .map(|c| c as usize)
      .filter(|c| (2 ..= MAX_TOKEN_COOKIE_CHUNKS).contains(c));
    let mut value = Vec::new();
    for index in 0 .. count.unwrap_or(0) {
      match cookies.get(chunk_name(name, index).as_bytes()) {
        Some(chunk) => value.extend_from_slice(chunk),
        None => {
          value.clear();
          break;
        },
      }
    }
    if !value.is_empty() {
      state.count = count.unwrap_or(0);
      return (value, state);
    }
    state.malformed = true;
  }
  (single.map(<[u8]>::to_vec).unwrap_or_default(), state)
}

/// `eraseTokenCookies`.
fn erase_token_cookies(cookies: &mut Cookies, name: &str, state: TokenCookieState) {
  if state.single {
    cookies.remove(name.as_bytes());
  }
  if state.chunks {
    cookies.remove(chunks_name(name).as_bytes());
  }
  for index in 0 .. state.chunk_indexes() {
    cookies.remove(chunk_name(name, index).as_bytes());
  }
}

/// `tokenChunkCapacity`.
fn chunk_capacity(name: usize, tail: usize, max_cookie_size: usize) -> usize {
  let overhead = name + CHUNK_SUFFIX_SIZE + 1 + tail;
  max_cookie_size.saturating_sub(overhead)
}

/// `tokenCookieCount`: how many cookies a token takes, if it fits in as many as it may.
fn token_cookie_count(
  name: usize,
  value: usize,
  tail: usize,
  chunking: Option<(usize, usize)>,
) -> Option<usize> {
  let Some((max_cookie_size, max_chunks)) = chunking else {
    return Some(1);
  };
  if name + 1 + value + tail <= max_cookie_size {
    return Some(1);
  }
  let capacity = chunk_capacity(name, tail, max_cookie_size);
  if capacity == 0 {
    return None;
  }
  Some(value.div_ceil(capacity)).filter(|count| *count <= max_chunks)
}

/// What a token request is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flow {
  AccessToken,
  RefreshToken,
}

/// The tokens a token response gave, and when their cookies expire.
#[derive(Default)]
struct Tokens {
  access: Vec<u8>,
  id: Vec<u8>,
  refresh: Vec<u8>,
  /// `expires_in` of the response, in seconds.
  expires_in: String,
  expires_refresh_in: String,
  expires_id_in: String,
  /// When the access token expires, in seconds since the epoch.
  new_expires: String,
}

/// The token cookies of a request: `OAuth2CookieValidator`.
struct Validator {
  expires: Vec<u8>,
  access: Vec<u8>,
  id: Vec<u8>,
  refresh: Vec<u8>,
  hmac: Vec<u8>,
  host: Vec<u8>,
}

impl Validator {
  /// `setParams`.
  fn new(c: &Config, h: &HeaderMap) -> Self {
    let cookies = Cookies::parse(h);
    let value = |name: &str| cookies.get(name.as_bytes()).unwrap_or_default().to_vec();
    Self {
      expires: value(&c.names.oauth_expires),
      access: value(&c.names.bearer_token),
      id: value(&c.names.id_token),
      refresh: value(&c.names.refresh_token),
      hmac: value(&c.names.oauth_hmac),
      host: h.get(b":authority").unwrap_or_default().to_vec(),
    }
  }

  /// `isValid`: the HMAC is of the cookies, and the tokens have not expired.
  fn is_valid(&self, c: &Config, secret: &[u8], now_ms: u64) -> bool {
    let domain = if c.cookie_domain.is_empty() {
      &self.host
    } else {
      c.cookie_domain.as_bytes()
    };
    let hmac = hmac_base64(
      secret,
      &hmac_payload(domain, &self.expires, &self.access, &self.id, &self.refresh),
    );
    same(hmac.as_bytes(), &self.hmac)
      && simple_atoi(&self.expires).is_some_and(|e| u128::from(e) * 1000 > u128::from(now_ms))
  }
}

/// `CallbackValidationResult`.
#[derive(Default)]
struct Callback {
  valid: bool,
  code: String,
  url: String,
  flow_id: String,
  details: String,
}

impl Callback {
  fn invalid(flow_id: String, details: String) -> Self {
    Self {
      flow_id,
      details,
      ..Default::default()
    }
  }
}

/// `encodeState`: base64url of the JSON of the original URL, the CSRF token and the flow's ID.
fn encode_state(url: &[u8], csrf_token: &str, flow_id: &str) -> String {
  let mut json = b"{\"url\":".to_vec();
  crate::format::json::quote(url, &mut json);
  json.extend_from_slice(b",\"csrf_token\":");
  crate::format::json::quote(csrf_token.as_bytes(), &mut json);
  json.extend_from_slice(b",\"flow_id\":");
  crate::format::json::quote(flow_id.as_bytes(), &mut json);
  json.push(b'}');
  base64_url(&json)
}

/// The fields of a token response, as the `OAuthResponse` proto reads its JSON.
#[derive(Default)]
struct TokenResponse {
  access_token: Option<String>,
  expires_in: Option<u64>,
  id_token: Option<String>,
  refresh_token: Option<String>,
}

fn token_response(body: &[u8]) -> Result<TokenResponse, String> {
  let value: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
  let serde_json::Value::Object(fields) = value else {
    return Err("the response is not a JSON object".to_string());
  };
  let string = |name: &str| match fields.get(name) {
    None | Some(serde_json::Value::Null) => Ok(None),
    Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
    Some(v) => Err(format!("{name} is not a string: {v}")),
  };
  let expires_in = match fields.get("expires_in") {
    None | Some(serde_json::Value::Null) => None,
    Some(serde_json::Value::Number(n)) => Some(
      n.as_u64()
        .or_else(|| {
          n.as_f64()
            .filter(|f| f.fract() == 0.0 && *f >= 0.0)
            .map(|f| f as u64)
        })
        .ok_or_else(|| format!("expires_in is not an unsigned integer: {n}"))?,
    ),
    Some(serde_json::Value::String(s)) => Some(
      s.parse()
        .map_err(|_| format!("expires_in is not an unsigned integer: {s}"))?,
    ),
    Some(v) => return Err(format!("expires_in is not an unsigned integer: {v}")),
  };
  Ok(TokenResponse {
    access_token: string("access_token")?,
    expires_in,
    id_token: string("id_token")?,
    refresh_token: string("refresh_token")?,
  })
}

/// The `exp` of a JWT that has one, as `JwtVerify::Jwt::parseFromString` reads it.
fn jwt_exp(token: &[u8]) -> Option<u64> {
  crate::filters::jwt_authn::jwt::Jwt::parse(token)
    .ok()
    .map(|jwt| jwt.exp)
    .filter(|exp| *exp != 0)
}

/// `OAuth2Filter`.
struct Filter {
  default: Option<Arc<Config>>,
  config: Option<Arc<Config>>,
  host: Vec<u8>,
  flow_id: String,
  original_request_url: String,
  is_redirect_path: bool,
  bearer_state: TokenCookieState,
  id_state: TokenCookieState,
  refresh_state: TokenCookieState,
  /// The token request in flight, and what for.
  pending: Option<(u64, Flow)>,
  tokens: Tokens,
  was_refresh_token_flow: bool,
}

/// The request headers, which every hook that reads them has.
fn request(cb: &mut dyn FilterCallbacks) -> Option<&mut HeaderMap> {
  cb.headers_mut(HeaderKind::RequestHeaders)
}

fn now_ms(cb: &dyn FilterCallbacks) -> u64 {
  cb.stream_info().map_or_else(
    || {
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
    },
    |i| i.now_ms,
  )
}

fn lossy(b: &[u8]) -> std::borrow::Cow<'_, str> {
  String::from_utf8_lossy(b)
}

impl Filter {
  fn new(default: Option<Arc<Config>>) -> Self {
    Self {
      default,
      config: None,
      host: Vec::new(),
      flow_id: String::new(),
      original_request_url: String::new(),
      is_redirect_path: false,
      bearer_state: TokenCookieState::default(),
      id_state: TokenCookieState::default(),
      refresh_state: TokenCookieState::default(),
      pending: None,
      tokens: Tokens::default(),
      was_refresh_token_flow: false,
    }
  }

  fn decode(&mut self, cb: &mut dyn FilterCallbacks, c: &Config) -> HeadersStatus {
    let Some(h) = request(cb) else {
      return HeadersStatus::Continue;
    };
    if !c.forward_id_token_header.is_empty() && c.forward_id_token_header != "authorization" {
      h.remove(c.forward_id_token_header.as_bytes());
    }
    if c.pass_through.iter().any(|m| m.matches(h)) {
      c.stats.passthrough.inc();
      return HeadersStatus::Continue;
    }
    let secret = c.hmac_secret.get();
    let secret = secret.secret.as_slice();
    if !c.secrets_available(secret) {
      self.service_unavailable(cb, c, "OAuth2 secrets are not ready");
      return HeadersStatus::StopIteration;
    }
    self.decrypt_token_cookies(c, h, secret);
    if !c.preserve_authorization_header {
      h.remove(b"authorization");
    }
    self.host = h.get(b":authority").unwrap_or_default().to_vec();
    let Some(path) = h.get(b":path").map(<[u8]>::to_vec) else {
      cb.send_local_reply(LocalReply {
        status: 400,
        details: "oauth_missing_path".to_string(),
        ..LocalReply::default()
      });
      return HeadersStatus::StopIteration;
    };
    let redirect_from_server = c.redirect_path.matches(without_query(&path));
    self.is_redirect_path = redirect_from_server;
    if c.signout_path.matches(without_query(&path)) {
      self.sign_out(cb, c);
      return HeadersStatus::StopIteration;
    }
    let now_ms = now_ms(cb);
    let Some(h) = request(cb) else {
      return HeadersStatus::Continue;
    };
    let validator = Validator::new(c, h);
    if validator.is_valid(c, secret, now_ms) {
      c.stats.success.inc();
      if c.forward_bearer_token && !validator.access.is_empty() {
        set_bearer_token(h, &validator.access);
      }
      if !c.forward_id_token_header.is_empty() && !validator.id.is_empty() {
        c.forward_id_token(h, &validator.id);
      }
      if redirect_from_server {
        let result = self.validate_callback(c, h, &path, secret);
        self.flow_id = result.flow_id.clone();
        if !result.valid {
          self.unauthorized(cb, c, result.details);
          return HeadersStatus::StopIteration;
        }
        let path_and_query = AbsoluteUrl::parse(&result.url)
          .map(|u| u.path_and_query)
          .unwrap_or_default();
        if c
          .redirect_path
          .matches(without_query(path_and_query.as_bytes()))
        {
          self.unauthorized(
            cb,
            c,
            format!("State url query params matches the redirect path matcher: {path_and_query}"),
          );
          return HeadersStatus::StopIteration;
        }
        let mut response = HeaderMap::new();
        response.add(b":status", b"302");
        response.add(b"location", result.url.as_bytes());
        self.add_flow_cookie_deletions(c, &mut response);
        cb.send_response(ResponseFrame::Headers(response, true, REDIRECT_RACE));
        return HeadersStatus::StopIteration;
      }
      remove_flow_cookies(c, h);
      return HeadersStatus::Continue;
    }
    if !redirect_from_server {
      if c.use_refresh_token && !validator.refresh.is_empty() {
        let assertion = match self.client_assertion(c, &*cb) {
          Ok(a) => a,
          Err(e) => {
            self.unauthorized(cb, c, format!("Failed to obtain client credential: {e}"));
            return HeadersStatus::StopIteration;
          },
        };
        let body = self.refresh_body(c, &validator.refresh, &assertion);
        return self.request_tokens(cb, c, Flow::RefreshToken, body);
      }
      if self.should_allow_failed(c, h) {
        self.continue_with_failed_oauth(
          c,
          h,
          &format!(
            "Unauthorized, and forwarding as unauthorized because OAuth failure is allowed: {}",
            lossy(&path)
          ),
        );
        return HeadersStatus::Continue;
      }
      if c.deny_redirect.iter().any(|m| m.matches(h)) {
        self.unauthorized(
          cb,
          c,
          format!(
            "Unauthorized, and redirecting to OAuth server is not allowed: {}",
            lossy(&path)
          ),
        );
        return HeadersStatus::StopIteration;
      }
      self.redirect_to_server(cb, c, secret);
      return HeadersStatus::StopIteration;
    }
    let result = self.validate_callback(c, h, &path, secret);
    self.flow_id = result.flow_id.clone();
    if !result.valid {
      self.unauthorized(cb, c, result.details);
      return HeadersStatus::StopIteration;
    }
    self.original_request_url = result.url;
    let name = format!("{}.{}", c.names.code_verifier, result.flow_id);
    let encrypted = cookie_value(h, name.as_bytes());
    let redirect_uri = c.format_request(&c.redirect_uri, &*cb);
    if encrypted.is_empty() {
      self.unauthorized(
        cb,
        c,
        "Code verifier cookie is missing in the request".to_string(),
      );
      return HeadersStatus::StopIteration;
    }
    let code_verifier = match decrypt(&encrypted, secret) {
      Ok(v) => v,
      Err(e) => {
        self.unauthorized(
          cb,
          c,
          format!(
            "Failed to decrypt code verifier: {}, error: {e}",
            lossy(&encrypted)
          ),
        );
        return HeadersStatus::StopIteration;
      },
    };
    let assertion = match self.client_assertion(c, &*cb) {
      Ok(a) => a,
      Err(e) => {
        self.unauthorized(cb, c, format!("Failed to obtain client credential: {e}"));
        return HeadersStatus::StopIteration;
      },
    };
    let body = self.access_token_body(c, &result.code, &redirect_uri, &code_verifier, &assertion);
    self.request_tokens(cb, c, Flow::AccessToken, body)
  }

  /// `decryptAndUpdateOAuthTokenCookies`: each token's cookie decrypted, and whole again if it
  /// came in chunks.
  fn decrypt_token_cookies(&mut self, c: &Config, h: &mut HeaderMap, secret: &[u8]) {
    let mut cookies = Cookies::parse(h);
    if cookies.0.is_empty() {
      return;
    }
    let mut updated = false;
    for (name, state) in [
      (&c.names.bearer_token, &mut self.bearer_state),
      (&c.names.id_token, &mut self.id_state),
      (&c.names.refresh_token, &mut self.refresh_state),
    ] {
      let (value, read) = read_token_cookie(&cookies, name);
      *state = read;
      if read.malformed {
        c.stats.token_cookie_malformed_chunks.inc();
      } else if read.count > 0 {
        c.stats.token_cookie_reassembled.inc();
      }
      erase_token_cookies(&mut cookies, name, read);
      if value.is_empty() {
        updated |= read.chunks;
        continue;
      }
      let decrypted = if c.disable_token_encryption {
        value
      } else {
        decrypt_token(&value, secret)
      };
      cookies.set(name.as_bytes(), decrypted);
      updated |= !c.disable_token_encryption || read.chunks;
    }
    if updated {
      h.set(b"cookie", &cookies.header());
    }
  }

  /// `validateOAuthCallback`.
  fn validate_callback(&self, c: &Config, h: &HeaderMap, path: &[u8], secret: &[u8]) -> Callback {
    let params = QueryParams::parse(&lossy(path));
    if params.first("error").is_some() {
      let flow_id = params
        .first("state")
        .map(|state| validate_state(c, h, state, secret).flow_id)
        .unwrap_or_default();
      return Callback::invalid(
        flow_id,
        format!("OAuth server returned an error: {}", params.to_query()),
      );
    }
    let (Some(code), Some(state)) = (params.first("code"), params.first("state")) else {
      return Callback::invalid(
        String::new(),
        format!(
          "Code or state query param does not exist: {}",
          params.to_query()
        ),
      );
    };
    let mut result = validate_state(c, h, state, secret);
    result.code = code.to_string();
    result
  }

  /// `redirectToOAuthServer`.
  fn redirect_to_server(&mut self, cb: &mut dyn FilterCallbacks, c: &Config, secret: &[u8]) {
    let outcome = self.redirect(c, &*cb, secret);
    match outcome {
      Ok(response) => {
        cb.send_response(ResponseFrame::Headers(
          response,
          true,
          REDIRECT_FOR_CREDENTIALS,
        ));
        c.stats.unauthorized_rq.inc();
      },
      Err(details) => self.unauthorized(cb, c, details),
    }
  }

  /// The redirect to the authorization server, or why there is none.
  fn redirect(
    &self,
    c: &Config,
    cb: &dyn FilterCallbacks,
    secret: &[u8],
  ) -> Result<HeaderMap, String> {
    let Some(h) = cb.headers(HeaderKind::RequestHeaders) else {
      return Err("there are no request headers".to_string());
    };
    let scheme = match h.get(b":scheme") {
      Some(s) if s.eq_ignore_ascii_case(b"http") => "http",
      _ => "https",
    };
    let base_path = match &c.original_request_uri {
      Some(f) => c.format(f, h, cb),
      None => format!("{scheme}://{}", lossy(&self.host)),
    };
    if !c.host_allowed(&base_path) {
      return Err(format!(
        "authority or original_request_uri failed domain allow-list validation: {base_path}"
      ));
    }
    let original_url = [base_path.as_bytes(), h.get(b":path").unwrap_or_default()].concat();
    let mut response = HeaderMap::new();
    response.add(b":status", b"302");
    let flow_id = format!("{:016x}", (c.random)());
    let csrf_token = format!("{flow_id}.{}", hmac_base64(secret, flow_id.as_bytes()));
    let csrf_tail = c.cookie_tail(&c.cookies.oauth_nonce, &c.csrf_token_expires_in.to_string());
    response.add(
      b"set-cookie",
      format!("{}.{flow_id}={csrf_token}{csrf_tail}", c.names.oauth_nonce).as_bytes(),
    );
    let mut params = c.authorization_params.clone();
    params.overwrite("state", encode_state(&original_url, &csrf_token, &flow_id));
    let redirect_uri = c.format(&c.redirect_uri, h, cb);
    if !c.host_allowed(&redirect_uri) {
      return Err(format!(
        "redirect_uri failed domain allow-list validation: {redirect_uri}"
      ));
    }
    params.overwrite("redirect_uri", url_encode(redirect_uri.as_bytes()));
    let mut verifier = Vec::with_capacity(32);
    for _ in 0 .. 4 {
      verifier.extend_from_slice(&(c.random)().to_le_bytes());
    }
    let code_verifier = base64_url(&verifier);
    let verifier_tail = c.cookie_tail(
      &c.cookies.code_verifier,
      &c.code_verifier_token_expires_in.to_string(),
    );
    let encrypted = encrypt(code_verifier.as_bytes(), secret, c.random);
    response.add(
      b"set-cookie",
      format!(
        "{}.{flow_id}={encrypted}{verifier_tail}",
        c.names.code_verifier
      )
      .as_bytes(),
    );
    let challenge = ring::digest::digest(&ring::digest::SHA256, code_verifier.as_bytes());
    params.overwrite("code_challenge", base64_url(challenge.as_ref()));
    params.overwrite("code_challenge_method", "S256".to_string());
    let path = &c.authorization_path[.. c
      .authorization_path
      .find('?')
      .unwrap_or(c.authorization_path.len())];
    let location = format!(
      "{}{path}{}{}",
      c.authorization_origin,
      params.to_query(),
      c.encoded_resources
    );
    response.add(b"location", location.as_bytes());
    Ok(response)
  }

  /// `signOutUser`.
  fn sign_out(&mut self, cb: &mut dyn FilterCallbacks, c: &Config) {
    let shared: &dyn FilterCallbacks = &*cb;
    let Some(h) = shared.headers(HeaderKind::RequestHeaders) else {
      return;
    };
    let mut response = HeaderMap::new();
    response.add(b":status", b"302");
    let names = &c.names;
    let cookies = &c.cookies;
    let mut deleted: Vec<(String, &str)> = vec![
      (names.oauth_hmac.clone(), &cookies.oauth_hmac.path),
      (names.bearer_token.clone(), &cookies.bearer_token.path),
      (names.id_token.clone(), &cookies.id_token.path),
      (names.refresh_token.clone(), &cookies.refresh_token.path),
      (names.oauth_expires.clone(), &cookies.oauth_expires.path),
    ];
    for (name, _) in Cookies::parse(h).0 {
      if cookie_name_matches_base(&name, &names.oauth_nonce) {
        deleted.push((lossy(&name).into_owned(), &cookies.oauth_nonce.path));
      } else if cookie_name_matches_base(&name, &names.code_verifier) {
        deleted.push((lossy(&name).into_owned(), &cookies.code_verifier.path));
      }
    }
    for (name, path) in &deleted {
      response.add(b"set-cookie", c.deleted_cookie(name, path).as_bytes());
    }
    for (name, state, path) in [
      (
        &names.bearer_token,
        self.bearer_state,
        &cookies.bearer_token.path,
      ),
      (&names.id_token, self.id_state, &cookies.id_token.path),
      (
        &names.refresh_token,
        self.refresh_state,
        &cookies.refresh_token.path,
      ),
    ] {
      delete_stale_token_cookies(c, &mut response, name, state, 1, path);
    }
    let default_url = format!(
      "{}://{}/",
      lossy(h.get(b":scheme").unwrap_or_default()),
      lossy(&self.host)
    );
    let location = if c.end_session_endpoint.is_empty() {
      default_url
    } else {
      let id_token = cookie_value(h, names.id_token.as_bytes());
      let mut url = if id_token.is_empty() {
        format!("{}?client_id={}", c.end_session_endpoint, c.client_id)
      } else {
        format!(
          "{}?id_token_hint={}&client_id={}",
          c.end_session_endpoint,
          lossy(&id_token),
          c.client_id
        )
      };
      if !c.disable_post_logout_redirect_uri {
        let redirect = match &c.post_logout_redirect_uri {
          Some(f) => c.format(f, h, shared),
          None => default_url,
        };
        url.push_str("&post_logout_redirect_uri=");
        url.push_str(&url_encode(redirect.as_bytes()));
      }
      url
    };
    response.add(b"location", location.as_bytes());
    cb.send_response(ResponseFrame::Headers(response, true, SIGN_OUT));
  }

  /// `getClientCredential`: the signed assertion of a `PRIVATE_KEY_JWT` client, and nothing for
  /// the others, whose secret goes in the request as it is.
  fn client_assertion(&self, c: &Config, cb: &dyn FilterCallbacks) -> Result<String, String> {
    if c.auth_type != AuthType::PrivateKeyJwt {
      return Ok(String::new());
    }
    let mut id = [0u8; 16];
    id[.. 8].copy_from_slice(&(c.random)().to_le_bytes());
    id[8 ..].copy_from_slice(&(c.random)().to_le_bytes());
    let jti = uuid::Builder::from_random_bytes(id).into_uuid().to_string();
    let key_id = c
      .client_secret
      .as_ref()
      .and_then(|s| s.get().secrets.get(KEY_ID_ENTRY).cloned())
      .unwrap_or_default();
    assertion::create(
      &c.client_id,
      &c.jwt.audience,
      &private_key(c),
      c.jwt.algorithm,
      c.jwt.lifetime,
      now_ms(cb) / 1000,
      &jti,
      &key_id,
    )
  }

  /// The form of a token request for the authorization code.
  fn access_token_body(
    &self,
    c: &Config,
    code: &str,
    redirect_uri: &str,
    code_verifier: &[u8],
    assertion: &str,
  ) -> String {
    let redirect_uri = percent_encode(redirect_uri.as_bytes(), FORM_RESERVED);
    let verifier = lossy(code_verifier);
    match c.auth_type {
      AuthType::UrlEncodedBody => format!(
        "grant_type=authorization_code&code={code}&client_id={}&client_secret={}&\
         redirect_uri={redirect_uri}&code_verifier={verifier}",
        percent_encode(c.client_id.as_bytes(), FORM_RESERVED),
        percent_encode(&client_secret(c), FORM_RESERVED),
      ),
      AuthType::BasicAuth => format!(
        "grant_type=authorization_code&code={code}&redirect_uri={redirect_uri}&\
         code_verifier={verifier}"
      ),
      AuthType::TlsClientAuth => format!(
        "grant_type=authorization_code&code={code}&client_id={}&redirect_uri={redirect_uri}&\
         code_verifier={verifier}",
        percent_encode(c.client_id.as_bytes(), FORM_RESERVED),
      ),
      AuthType::PrivateKeyJwt => format!(
        "grant_type=authorization_code&code={code}&client_id={}&{ASSERTION_TYPE}&\
         client_assertion={}&redirect_uri={redirect_uri}&code_verifier={verifier}",
        percent_encode(c.client_id.as_bytes(), FORM_RESERVED),
        percent_encode(assertion.as_bytes(), FORM_RESERVED),
      ),
    }
  }

  /// The form of a token request with the refresh token.
  fn refresh_body(&self, c: &Config, refresh_token: &[u8], assertion: &str) -> String {
    let refresh_token = percent_encode(refresh_token, FORM_RESERVED);
    match c.auth_type {
      AuthType::UrlEncodedBody => format!(
        "grant_type=refresh_token&refresh_token={refresh_token}&client_id={}&client_secret={}",
        percent_encode(c.client_id.as_bytes(), FORM_RESERVED),
        percent_encode(&client_secret(c), FORM_RESERVED),
      ),
      AuthType::BasicAuth => format!("grant_type=refresh_token&refresh_token={refresh_token}"),
      AuthType::TlsClientAuth => format!(
        "grant_type=refresh_token&refresh_token={refresh_token}&client_id={}",
        percent_encode(c.client_id.as_bytes(), FORM_RESERVED),
      ),
      AuthType::PrivateKeyJwt => format!(
        "grant_type=refresh_token&refresh_token={refresh_token}&client_id={}&{ASSERTION_TYPE}&\
         client_assertion={}",
        percent_encode(c.client_id.as_bytes(), FORM_RESERVED),
        percent_encode(assertion.as_bytes(), FORM_RESERVED),
      ),
    }
  }

  /// Sends a token request with `body`, as `OAuth2ClientImpl` does.
  fn request_tokens(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    c: &Config,
    flow: Flow,
    body: String,
  ) -> HeadersStatus {
    let (host, path) = split_uri(&c.token_uri);
    let mut headers = vec![
      (b":path".to_vec(), path.as_bytes().to_vec()),
      (b"host".to_vec(), host.as_bytes().to_vec()),
      (b":method".to_vec(), b"POST".to_vec()),
      (
        b"content-type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
      ),
      (b"accept".to_vec(), b"application/json".to_vec()),
    ];
    if c.auth_type == AuthType::BasicAuth {
      let credentials = [c.client_id.as_bytes(), b":", &client_secret(c)].concat();
      headers.push((
        b"authorization".to_vec(),
        format!("Basic {}", base64(&credentials)).into_bytes(),
      ));
    }
    headers.push((
      b"content-length".to_vec(),
      body.len().to_string().into_bytes(),
    ));
    let callout = HttpCallout {
      cluster: c.token_cluster.clone(),
      headers,
      body: body.into_bytes(),
      timeout_ms: c.token_timeout_ms,
      retry: c.retry.clone(),
      ..HttpCallout::default()
    };
    match cb.http_callout(callout) {
      Ok(id) => {
        self.pending = Some((id, flow));
        match flow {
          Flow::AccessToken => HeadersStatus::StopAllIterationAndBuffer,
          Flow::RefreshToken => HeadersStatus::StopAllIterationAndWatermark,
        }
      },
      Err(_) => match flow {
        Flow::AccessToken => {
          self.oauth_failure(cb, c, false, "Token endpoint cluster not found", "")
        },
        Flow::RefreshToken => self.refresh_failure(cb, c, false),
      },
    }
  }

  /// `handleOAuthFailure`: the request goes on without its token cookies if failures are allowed,
  /// or gets a 401. Once the token request was sent, the request goes on from where it stopped.
  fn oauth_failure(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    c: &Config,
    dispatched: bool,
    reason: &str,
    extra: &str,
  ) -> HeadersStatus {
    let allowed = request(cb).is_some_and(|h| self.should_allow_failed(c, h));
    if allowed {
      if let Some(h) = request(cb) {
        self.continue_with_failed_oauth(c, h, reason);
      }
      if dispatched {
        cb.continue_decoding();
      }
      return HeadersStatus::Continue;
    }
    let details = if extra.is_empty() {
      reason.to_string()
    } else {
      format!("{reason}: {extra}")
    };
    self.unauthorized(cb, c, details);
    HeadersStatus::StopIteration
  }

  /// `onRefreshAccessTokenFailure`.
  fn refresh_failure(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    c: &Config,
    dispatched: bool,
  ) -> HeadersStatus {
    c.stats.refreshtoken_failure.inc();
    let Some(h) = request(cb) else {
      return HeadersStatus::StopIteration;
    };
    if self.should_allow_failed(c, h) {
      self.continue_with_failed_oauth(
        c,
        h,
        "Failed to refresh the access token, and forwarding as unauthorized because OAuth failure \
         is allowed",
      );
      if dispatched {
        cb.continue_decoding();
      }
      return HeadersStatus::Continue;
    }
    if c.deny_redirect.iter().any(|m| m.matches(h)) {
      self.unauthorized(
        cb,
        c,
        "Failed to refresh the access token, and redirecting to OAuth server is not allowed"
          .to_string(),
      );
    } else {
      let secret = c.hmac_secret.get();
      self.redirect_to_server(cb, c, &secret.secret);
    }
    HeadersStatus::StopIteration
  }

  /// `shouldAllowFailed`.
  fn should_allow_failed(&self, c: &Config, h: &HeaderMap) -> bool {
    !self.is_redirect_path && c.allow_failed.iter().any(|m| m.matches(h))
  }

  /// `continueWithFailedOAuth`.
  fn continue_with_failed_oauth(&self, c: &Config, h: &mut HeaderMap, reason: &str) {
    remove_token_cookies(c, h);
    remove_flow_cookies(c, h);
    h.set(OAUTH_STATUS, b"failed");
    h.set(OAUTH_FAILURE_REASON, reason.as_bytes());
    c.stats.allow_failed_passthrough.inc();
  }

  /// `sendUnauthorizedResponse`.
  fn unauthorized(&self, cb: &mut dyn FilterCallbacks, c: &Config, details: String) {
    c.stats.failure.inc();
    let mut deletions = HeaderMap::new();
    if !self.flow_id.is_empty() {
      self.add_flow_cookie_deletions(c, &mut deletions);
    }
    cb.send_local_reply(LocalReply {
      status: 401,
      headers: deletions.pairs(),
      body: UNAUTHORIZED_BODY.to_vec(),
      details,
      ..LocalReply::default()
    });
  }

  /// `sendServiceUnavailableResponse`.
  fn service_unavailable(&self, cb: &mut dyn FilterCallbacks, c: &Config, details: &str) {
    c.stats.failure.inc();
    cb.send_local_reply(LocalReply {
      status: 503,
      body: SERVICE_UNAVAILABLE_BODY.to_vec(),
      details: details.to_string(),
      ..LocalReply::default()
    });
  }

  /// `addFlowCookieDeletionHeaders`: the nonce and code verifier cookies of the flow deleted.
  fn add_flow_cookie_deletions(&self, c: &Config, h: &mut HeaderMap) {
    if self.flow_id.is_empty() {
      return;
    }
    for (base, path) in [
      (&c.names.oauth_nonce, &c.cookies.oauth_nonce.path),
      (&c.names.code_verifier, &c.cookies.code_verifier.path),
    ] {
      let name = format!("{base}.{}", self.flow_id);
      h.add(b"set-cookie", c.deleted_cookie(&name, path).as_bytes());
    }
  }

  /// `updateTokens`.
  fn update_tokens(&mut self, c: &Config, r: &TokenResponse, expires_in: i64, now_ms: u64) {
    let access = r.access_token.as_deref().unwrap_or_default().as_bytes();
    let id = r.id_token.as_deref().unwrap_or_default().as_bytes();
    let refresh = r.refresh_token.as_deref().unwrap_or_default().as_bytes();
    let t = &mut self.tokens;
    if !c.disable_access_token_set_cookie {
      t.access = access.to_vec();
    }
    if !c.disable_id_token_set_cookie {
      t.id = id.to_vec();
    }
    t.refresh = if c.use_refresh_token && !c.disable_refresh_token_set_cookie {
      refresh.to_vec()
    } else {
      Vec::new()
    };
    let now_s = (now_ms / 1000) as i64;
    t.expires_in = expires_in.to_string();
    let remaining = |exp: u64| {
      let exp = exp as i64;
      if now_s < exp {
        (exp - now_s).to_string()
      } else {
        "0".to_string()
      }
    };
    t.expires_refresh_in = if c.use_refresh_token {
      match jwt_exp(refresh) {
        Some(exp) => remaining(exp),
        None => c.default_refresh_token_expires_in.to_string(),
      }
    } else {
      expires_in.to_string()
    };
    t.expires_id_in = if c.use_access_token_expiry_for_id_token_cookie || id.is_empty() {
      expires_in.to_string()
    } else {
      match jwt_exp(id) {
        Some(exp) => remaining(exp),
        None => expires_in.to_string(),
      }
    };
    t.new_expires = now_s.saturating_add(expires_in).to_string();
  }

  /// `getEncodedToken`: the HMAC of the token cookies.
  fn encoded_token(&self, c: &Config, secret: &[u8]) -> String {
    let domain = if c.cookie_domain.is_empty() {
      &self.host
    } else {
      c.cookie_domain.as_bytes()
    };
    let t = &self.tokens;
    hmac_base64(
      secret,
      &hmac_payload(
        domain,
        t.new_expires.as_bytes(),
        &t.access,
        &t.id,
        &t.refresh,
      ),
    )
  }

  /// `tokenCookiesFit`.
  fn token_cookies_fit(&self, c: &Config) -> bool {
    if c.chunking.is_none() {
      return true;
    }
    let t = &self.tokens;
    [
      (
        &c.names.bearer_token,
        &t.access,
        &c.cookies.bearer_token,
        &t.expires_in,
      ),
      (
        &c.names.id_token,
        &t.id,
        &c.cookies.id_token,
        &t.expires_id_in,
      ),
      (
        &c.names.refresh_token,
        &t.refresh,
        &c.cookies.refresh_token,
        &t.expires_refresh_in,
      ),
    ]
    .into_iter()
    .all(|(name, token, settings, expires)| {
      token.is_empty()
        || token_cookie_count(
          name.len(),
          c.encrypted_len(token.len()),
          c.cookie_tail(settings, expires).len(),
          c.chunking,
        )
        .is_some()
    })
  }

  /// `setOAuthResponseCookies`.
  fn set_response_cookies(&self, c: &Config, h: &mut HeaderMap, secret: &[u8]) {
    let t = &self.tokens;
    let encoded = self.encoded_token(c, secret);
    let tail = c.cookie_tail(&c.cookies.oauth_hmac, &t.expires_in);
    h.add(
      b"set-cookie",
      format!("{}={encoded}{tail}", c.names.oauth_hmac).as_bytes(),
    );
    let tail = c.cookie_tail(&c.cookies.oauth_expires, &t.expires_in);
    h.add(
      b"set-cookie",
      format!("{}={}{tail}", c.names.oauth_expires, t.new_expires).as_bytes(),
    );
    for (name, state, token, settings, expires) in [
      (
        &c.names.bearer_token,
        self.bearer_state,
        &t.access,
        &c.cookies.bearer_token,
        &t.expires_in,
      ),
      (
        &c.names.id_token,
        self.id_state,
        &t.id,
        &c.cookies.id_token,
        &t.expires_id_in,
      ),
      (
        &c.names.refresh_token,
        self.refresh_state,
        &t.refresh,
        &c.cookies.refresh_token,
        &t.expires_refresh_in,
      ),
    ] {
      set_token_cookie(c, h, name, state, token, settings, expires, secret);
    }
  }

  /// `finishGetAccessTokenFlow`.
  fn finish_access_token_flow(&mut self, cb: &mut dyn FilterCallbacks, c: &Config) {
    if !self.token_cookies_fit(c) {
      c.stats.token_cookie_oversized.inc();
      self.service_unavailable(cb, c, "OAuth token exceeds the cookie chunk limit");
      return;
    }
    let secret = c.hmac_secret.get();
    let mut response = HeaderMap::new();
    response.add(b":status", b"302");
    self.set_response_cookies(c, &mut response, &secret.secret);
    self.add_flow_cookie_deletions(c, &mut response);
    response.add(b"location", self.original_request_url.as_bytes());
    cb.send_response(ResponseFrame::Headers(response, true, REDIRECT_LOGGED_IN));
    c.stats.success.inc();
  }

  /// `finishRefreshAccessTokenFlow`.
  fn finish_refresh_token_flow(&mut self, cb: &mut dyn FilterCallbacks, c: &Config) {
    let Some(h) = request(cb) else {
      return;
    };
    let mut cookies = Cookies::parse(h);
    if !self.tokens.access.is_empty() {
      cookies.set(c.names.bearer_token.as_bytes(), self.tokens.access.clone());
    }
    if !self.tokens.id.is_empty() {
      cookies.set(c.names.id_token.as_bytes(), self.tokens.id.clone());
    }
    if self.tokens.refresh.is_empty() {
      if let Some(refresh) = cookies.get(c.names.refresh_token.as_bytes()) {
        self.tokens.refresh = refresh.to_vec();
      }
    }
    if !self.token_cookies_fit(c) {
      c.stats.token_cookie_oversized.inc();
      self.service_unavailable(cb, c, "OAuth token exceeds the cookie chunk limit");
      return;
    }
    let Some(h) = request(cb) else {
      return;
    };
    h.set(b"cookie", &cookies.header());
    if c.forward_bearer_token && !self.tokens.access.is_empty() {
      set_bearer_token(h, &self.tokens.access);
    }
    if !c.forward_id_token_header.is_empty() && !self.tokens.id.is_empty() {
      c.forward_id_token(h, &self.tokens.id);
    }
    self.was_refresh_token_flow = true;
    c.stats.refreshtoken_success.inc();
    c.stats.success.inc();
    remove_flow_cookies(c, h);
    cb.continue_decoding();
  }
}

/// `SDSSecretReader::privateKey`: a single-value secret, else the `private_key` entry of a
/// multi-entry one.
fn private_key(c: &Config) -> Vec<u8> {
  let Some(s) = &c.client_secret else {
    return Vec::new();
  };
  let value = s.get();
  if value.secret.is_empty() {
    value
      .secrets
      .get(PRIVATE_KEY_ENTRY)
      .cloned()
      .unwrap_or_default()
  } else {
    value.secret.clone()
  }
}

/// The secret of the client, empty when it is not known.
fn client_secret(c: &Config) -> Vec<u8> {
  c.client_secret
    .as_ref()
    .map(|s| s.get().secret.clone())
    .unwrap_or_default()
}

/// `extractHostPathFromUri`.
fn split_uri(uri: &str) -> (&str, &str) {
  let rest = uri.find("://").map_or(uri, |i| &uri[i + 3 ..]);
  match rest.find('/') {
    Some(i) => (&rest[.. i], &rest[i ..]),
    None => (rest, "/"),
  }
}

/// `decryptToken`: the token, or what the request had if it cannot be decrypted.
fn decrypt_token(encrypted: &[u8], secret: &[u8]) -> Vec<u8> {
  match decrypt(encrypted, secret) {
    Ok(plaintext) if header_value_is_valid(&plaintext) => plaintext,
    _ => encrypted.to_vec(),
  }
}

/// `validateState`.
fn validate_state(c: &Config, h: &HeaderMap, state: &str, secret: &[u8]) -> Callback {
  let decoded = base64_url_decode(state.as_bytes());
  let text = lossy(&decoded).into_owned();
  let fields = match serde_json::from_slice::<serde_json::Value>(&decoded) {
    Ok(serde_json::Value::Object(fields)) => fields,
    _ => {
      return Callback::invalid(
        String::new(),
        format!("State query param is not a valid JSON: {text}"),
      )
    },
  };
  let (Some(url), Some(csrf_token)) = (fields.get("url"), fields.get("csrf_token")) else {
    return Callback::invalid(
      String::new(),
      format!("State query param does not contain url or CSRF token: {text}"),
    );
  };
  let string = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
  let csrf_token = string(csrf_token);
  let flow_id = fields.get("flow_id").map(string).unwrap_or_default();
  if !validate_csrf_token(c, h, &csrf_token, &flow_id, secret) {
    return Callback::invalid(String::new(), "CSRF token validation failed".to_string());
  }
  let url = string(url);
  if AbsoluteUrl::parse(&url).is_none() {
    return Callback::invalid(flow_id, format!("State url can not be initialized: {url}"));
  }
  if !c.host_allowed(&url) {
    return Callback::invalid(
      flow_id,
      format!("State url host is not in the allowed redirect domains: {url}"),
    );
  }
  Callback {
    valid: true,
    url,
    flow_id,
    ..Callback::default()
  }
}

/// `validateCsrfToken`: the nonce cookie of the flow is the token, whose HMAC is right.
fn validate_csrf_token(
  c: &Config,
  h: &HeaderMap,
  csrf_token: &str,
  flow_id: &str,
  secret: &[u8],
) -> bool {
  let name = format!("{}.{flow_id}", c.names.oauth_nonce);
  let cookie = cookie_value(h, name.as_bytes());
  if cookie.is_empty() || !same(&cookie, csrf_token.as_bytes()) {
    return false;
  }
  let Some((token, hmac)) = csrf_token.split_once('.') else {
    return false;
  };
  same(
    hmac_base64(secret, token.as_bytes()).as_bytes(),
    hmac.as_bytes(),
  )
}

/// `removeOAuthFlowCookies`: what only the filter needs of the cookies.
fn remove_flow_cookies(c: &Config, h: &mut HeaderMap) {
  let mut cookies = Cookies::parse(h);
  if cookies.0.is_empty() {
    return;
  }
  let n = &c.names;
  for name in [&n.oauth_hmac, &n.oauth_expires, &n.refresh_token] {
    cookies.remove(name.as_bytes());
  }
  for base in [&n.oauth_nonce, &n.code_verifier] {
    let prefix = format!("{base}.");
    cookies
      .0
      .retain(|(name, _)| name != base.as_bytes() && !name.starts_with(prefix.as_bytes()));
  }
  h.set(b"cookie", &cookies.header());
}

/// `removeOAuthTokenCookies`.
fn remove_token_cookies(c: &Config, h: &mut HeaderMap) {
  let mut cookies = Cookies::parse(h);
  if cookies.0.is_empty() {
    return;
  }
  let n = &c.names;
  for name in [
    &n.bearer_token,
    &n.id_token,
    &n.oauth_hmac,
    &n.oauth_expires,
    &n.refresh_token,
  ] {
    cookies.remove(name.as_bytes());
  }
  h.set(b"cookie", &cookies.header());
}

/// `setTokenCookie`: the token's cookie, or its chunks, and the deletions of the cookies of it
/// the request had that it no longer has.
#[allow(clippy::too_many_arguments)]
fn set_token_cookie(
  c: &Config,
  h: &mut HeaderMap,
  name: &str,
  state: TokenCookieState,
  token: &[u8],
  settings: &CookieSettings,
  expires: &str,
  secret: &[u8],
) {
  if token.is_empty() {
    delete_stale_token_cookies(c, h, name, state, 0, &settings.path);
    return;
  }
  let value = c.encrypt_token(token, secret);
  let tail = c.cookie_tail(settings, expires);
  let count = token_cookie_count(name.len(), value.len(), tail.len(), c.chunking).unwrap_or(1);
  delete_stale_token_cookies(c, h, name, state, count, &settings.path);
  if count == 1 {
    h.add(b"set-cookie", format!("{name}={value}{tail}").as_bytes());
    return;
  }
  let max_cookie_size = c.chunking.map_or(0, |(size, _)| size);
  let capacity = chunk_capacity(name.len(), tail.len(), max_cookie_size);
  for index in 0 .. count {
    let start = (index * capacity).min(value.len());
    let end = (start + capacity).min(value.len());
    h.add(
      b"set-cookie",
      format!("{}={}{tail}", chunk_name(name, index), &value[start .. end]).as_bytes(),
    );
  }
  h.add(
    b"set-cookie",
    format!("{}={count}{tail}", chunks_name(name)).as_bytes(),
  );
  c.stats.token_cookie_chunked.inc();
}

/// `deleteStaleTokenCookies`: deletes the cookies of a token the request had that the token
/// does not take now that it is in `new_count` cookies.
fn delete_stale_token_cookies(
  c: &Config,
  h: &mut HeaderMap,
  name: &str,
  state: TokenCookieState,
  new_count: usize,
  path: &str,
) {
  if state.single && new_count != 1 {
    h.add(b"set-cookie", c.deleted_cookie(name, path).as_bytes());
  }
  if state.chunks && new_count <= 1 {
    h.add(
      b"set-cookie",
      c.deleted_cookie(&chunks_name(name), path).as_bytes(),
    );
  }
  let first_stale = if new_count > 1 { new_count } else { 0 };
  for index in first_stale .. state.chunk_indexes() {
    h.add(
      b"set-cookie",
      c.deleted_cookie(&chunk_name(name, index), path).as_bytes(),
    );
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let Some(h) = request(cb) else {
      return HeadersStatus::Continue;
    };
    h.remove(OAUTH_STATUS);
    h.remove(OAUTH_FAILURE_REASON);
    let route = cb.route_config().and_then(|r| r.downcast::<Config>().ok());
    let Some(c) = route.or_else(|| self.default.clone()) else {
      return HeadersStatus::Continue;
    };
    self.config = Some(c.clone());
    self.decode(cb, &c)
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    if !self.was_refresh_token_flow {
      return HeadersStatus::Continue;
    }
    self.was_refresh_token_flow = false;
    let Some(c) = self.config.clone() else {
      return HeadersStatus::Continue;
    };
    let secret = c.hmac_secret.get();
    if let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) {
      self.set_response_cookies(&c, h, &secret.secret);
    }
    HeadersStatus::Continue
  }

  fn on_http_callout_done(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    result: HttpCalloutResult,
  ) {
    let Some((id, flow)) = self.pending else {
      return;
    };
    if id != callout_id {
      return;
    }
    self.pending = None;
    let Some(c) = self.config.clone() else {
      return;
    };
    let (headers, body) = match result {
      HttpCalloutResult::Success { headers, body } => (headers, body),
      _ => {
        match flow {
          Flow::AccessToken => {
            self.oauth_failure(
              cb,
              &c,
              true,
              "Failed to get access token due to HTTP request failure",
              "",
            );
          },
          Flow::RefreshToken => {
            self.refresh_failure(cb, &c, true);
          },
        }
        return;
      },
    };
    let status = headers.get(b":status").unwrap_or_default();
    if status != b"200" {
      match flow {
        Flow::AccessToken => {
          let extra = format!(
            "response code: {}, response body: {}",
            lossy(status),
            lossy(&body)
          );
          self.oauth_failure(cb, &c, true, "Failed to get access token", &extra);
        },
        Flow::RefreshToken => {
          self.refresh_failure(cb, &c, true);
        },
      }
      return;
    }
    let response = match token_response(&body) {
      Ok(r) => r,
      Err(e) => {
        let extra = format!("response body: {}, exception: {e}", lossy(&body));
        self.oauth_failure(cb, &c, true, "Failed to parse oauth response body", &extra);
        return;
      },
    };
    if response.access_token.is_none() {
      let extra = format!("response body: {}", lossy(&body));
      self.oauth_failure(
        cb,
        &c,
        true,
        "No access token found in the token exchange response",
        &extra,
      );
      return;
    }
    let expires_in = response
      .expires_in
      .map_or(c.default_expires_in, |e| e as i64);
    if expires_in <= 0 {
      let extra = format!("response body: {}", lossy(&body));
      self.oauth_failure(
        cb,
        &c,
        true,
        "No default or explicit access token expiration found in the token exchange response",
        &extra,
      );
      return;
    }
    let now_ms = now_ms(cb);
    self.update_tokens(&c, &response, expires_in, now_ms);
    match flow {
      Flow::AccessToken => self.finish_access_token_flow(cb, &c),
      Flow::RefreshToken => self.finish_refresh_token_flow(cb, &c),
    }
  }
}

struct Factory(Option<Arc<Config>>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter::new(self.0.clone()))
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = OAuth2::decode(config).map_err(|e| e.to_string())?;
  let config = match &c.config {
    None => None,
    Some(c) => Some(Arc::new(Config::new(c, |name| ctx.counter(name))?)),
  };
  Ok(Box::new(Factory(config)))
}

/// `OAuth2PerRoute`, whose stats are in the server's scope under its `stat_prefix`.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = OAuth2PerRoute::decode(config).map_err(|e| e.to_string())?;
  let Some(c) = &c.config else {
    return Err(invalid("OAuth2PerRoute", "Config", "value is required"));
  };
  Ok(Arc::new(Config::new(c, Counter::define)?))
}

mod assertion;
#[cfg(test)]
mod tests;
