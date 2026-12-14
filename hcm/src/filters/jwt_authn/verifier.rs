//! The filter's requirements (`verifier.cc`), authenticator (`authenticator.cc`), JWT cache
//! (`jwt_cache.cc`) and token extractor (`extractor.cc`).

use super::jwks::{self, Jwks};
use super::jwt::{value_by_path, CheckAudience, Found, Jwt, Status, CLOCK_SKEW_SECONDS};
use crate::filter::{FilterCallbacks, HeaderKind};
use crate::filters::header_mutation::QueryParams;
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::StringMatcher;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{ListValue, Struct, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

/// `JwtAuthnFilterStats`.
pub struct Stats {
  pub allowed: Counter,
  pub cors_preflight_bypassed: Counter,
  pub denied: Counter,
  pub jwt_cache_hit: Counter,
  pub jwt_cache_miss: Counter,
}

/// `JwtProvider`'s `max_lifetime` and `require_expiration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
  Any,
  /// Any lifetime, but the JWT must expire.
  Expiring,
  /// The longest lifetime, in nanoseconds.
  Max(i128),
}

/// `JwtCache`: verified JWTs by token, the least recently used dropped first.
pub struct Cache {
  size: usize,
  max_token_size: usize,
  state: Mutex<CacheState>,
}

#[derive(Default)]
struct CacheState {
  tick: u64,
  entries: HashMap<Vec<u8>, (Jwt, u64)>,
  order: BTreeMap<u64, Vec<u8>>,
}

impl Cache {
  pub fn new(size: u32, max_token_size: u32) -> Self {
    Self {
      size: if size == 0 { 100 } else { size as usize },
      max_token_size: if max_token_size == 0 {
        4096
      } else {
        max_token_size as usize
      },
      state: Mutex::default(),
    }
  }

  /// `JwtCache::lookup`: an expired JWT is dropped.
  fn lookup(&self, token: &[u8], now: u64) -> Option<Jwt> {
    let mut s = self.state.lock().ok()?;
    let (jwt, tick) = s.entries.get(token)?.clone();
    s.order.remove(&tick);
    if jwt.verify_time(now, CLOCK_SKEW_SECONDS) == Status::JwtExpired {
      s.entries.remove(token);
      return None;
    }
    s.tick += 1;
    let t = s.tick;
    s.order.insert(t, token.to_vec());
    if let Some(e) = s.entries.get_mut(token) {
      e.1 = t;
    }
    Some(jwt)
  }

  fn insert(&self, token: &[u8], jwt: Jwt) {
    if token.len() > self.max_token_size {
      return;
    }
    let Ok(mut s) = self.state.lock() else {
      return;
    };
    s.tick += 1;
    let t = s.tick;
    if let Some((_, old)) = s.entries.insert(token.to_vec(), (jwt, t)) {
      s.order.remove(&old);
    }
    s.order.insert(t, token.to_vec());
    while s.entries.len() > self.size {
      let Some((_, oldest)) = s.order.pop_first() else {
        break;
      };
      s.entries.remove(&oldest);
    }
  }
}

/// A `JwtProvider` with its JWKS: `JwksCache::JwksData`.
pub struct Provider {
  pub issuer: String,
  pub audiences: CheckAudience,
  pub allowed_algorithms: HashSet<String>,
  pub subjects: Option<StringMatcher>,
  pub lifetime: Lifetime,
  pub jwks: Option<Jwks>,
  pub forward: bool,
  pub forward_payload_header: Vec<u8>,
  pub pad_forward_payload_header: bool,
  pub payload_in_metadata: String,
  pub space_delimited_claims: Vec<String>,
  pub header_in_metadata: String,
  pub failed_status_in_metadata: String,
  pub clock_skew_seconds: u64,
  pub cache: Option<Cache>,
  /// The claim's path and the header's name.
  pub claim_to_headers: Vec<(Vec<String>, Vec<u8>)>,
  pub clear_route_cache: bool,
  /// The header's name and value prefix.
  pub from_headers: Vec<(Vec<u8>, Vec<u8>)>,
  pub from_params: Vec<String>,
  pub from_cookies: Vec<String>,
}

/// `JwksCache`: the providers by name, and the first of each issuer.
pub struct Providers {
  pub by_name: BTreeMap<String, Provider>,
}

impl Providers {
  /// `JwksCache::findByIssuer`: the provider of an empty issuer serves the others.
  fn by_issuer(&self, issuer: &str) -> Option<&str> {
    let find = |i: &str| {
      self
        .by_name
        .iter()
        .find(|(_, p)| p.issuer == i)
        .map(|(n, _)| n.as_str())
    };
    find(issuer).or_else(|| if issuer.is_empty() { None } else { find("") })
  }

  fn single(&self) -> Option<&Provider> {
    (self.by_name.len() == 1)
      .then(|| self.by_name.values().next())
      .flatten()
  }
}

/// `JwtIssuerChecker`: an empty issuer allows every issuer.
#[derive(Debug, Clone, Default)]
struct Issuers {
  all: bool,
  issuers: HashSet<String>,
}

impl Issuers {
  fn add(&mut self, issuer: &str) {
    if issuer.is_empty() {
      self.all = true;
    } else {
      self.issuers.insert(issuer.to_string());
    }
  }

  fn allows(&self, issuer: &str) -> bool {
    self.all || self.issuers.contains(issuer)
  }
}

#[derive(Debug, Clone)]
enum Location {
  Header(Vec<u8>),
  Param(Vec<u8>),
  Cookie,
}

/// `JwtLocation`: a token, where it was found and the issuers its location allows.
#[derive(Debug, Clone)]
struct Token {
  token: Vec<u8>,
  issuers: Issuers,
  location: Location,
}

impl Token {
  /// `JwtLocation::removeJwt`.
  fn remove(&self, h: &mut HeaderMap) {
    match &self.location {
      Location::Header(name) => {
        h.remove(name);
      },
      Location::Param(name) => remove_param(h, name),
      Location::Cookie => {},
    }
  }
}

/// `JwtParamLocation::removeJwt`.
fn remove_param(h: &mut HeaderMap, name: &[u8]) {
  let Some(path) = h.get(b":path").map(<[u8]>::to_vec) else {
    return;
  };
  if !crate::runtime::feature("envoy.reloadable_features.jwt_authn_remove_query_param_in_place") {
    let mut params = QueryParams::parse_and_decode(&path);
    params.remove(name);
    h.set_in_place(b":path", &params.replace_query_string(&path));
    return;
  }
  let Some(q) = path.iter().position(|&c| c == b'?') else {
    return;
  };
  let mut out = path[..= q].to_vec();
  let mut first = true;
  for param in path[q + 1 ..].split(|&c| c == b'&') {
    let key = &param[.. param.iter().position(|&c| c == b'=').unwrap_or(param.len())];
    if crate::format::percent_decode(key) == name {
      continue;
    }
    if !first {
      out.push(b'&');
    }
    out.extend_from_slice(param);
    first = false;
  }
  if out.len() == q + 1 {
    out.pop();
  }
  h.set_in_place(b":path", &out);
}

/// `Extractor`: where the tokens of some providers are.
#[derive(Debug, Default)]
pub struct Extractor {
  /// By name and value prefix.
  headers: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>, Issuers)>,
  params: BTreeMap<String, Issuers>,
  cookies: BTreeMap<String, Issuers>,
  sanitize: Vec<Vec<u8>>,
}

const BASE64URL_AND_DOT: &[u8] =
  b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";

impl Extractor {
  pub fn new<'a>(providers: impl IntoIterator<Item = &'a Provider>) -> Self {
    let mut e = Self::default();
    for p in providers {
      for (name, prefix) in &p.from_headers {
        let key = [name.as_slice(), prefix].concat();
        e.headers
          .entry(key)
          .or_insert_with(|| (name.clone(), prefix.clone(), Issuers::default()))
          .2
          .add(&p.issuer);
      }
      for param in &p.from_params {
        e.params.entry(param.clone()).or_default().add(&p.issuer);
      }
      for cookie in &p.from_cookies {
        e.cookies.entry(cookie.clone()).or_default().add(&p.issuer);
      }
      if p.from_headers.is_empty() && p.from_params.is_empty() && p.from_cookies.is_empty() {
        let key = b"authorizationBearer ".to_vec();
        e.headers
          .entry(key)
          .or_insert_with(|| {
            (
              b"authorization".to_vec(),
              b"Bearer ".to_vec(),
              Issuers::default(),
            )
          })
          .2
          .add(&p.issuer);
        e.params
          .entry("access_token".to_string())
          .or_default()
          .add(&p.issuer);
      }
      if !p.forward_payload_header.is_empty() {
        e.sanitize.push(p.forward_payload_header.clone());
      }
      for (_, header) in &p.claim_to_headers {
        e.sanitize.push(header.clone());
      }
    }
    e
  }

  /// `Extractor::sanitizeHeaders`.
  pub fn sanitize(&self, h: &mut HeaderMap) {
    for name in &self.sanitize {
      h.remove(name);
    }
  }

  /// `Extractor::extract`: of headers, then query parameters, then cookies.
  fn extract(&self, h: &HeaderMap) -> Vec<Token> {
    let mut tokens = Vec::new();
    for (name, prefix, issuers) in self.headers.values() {
      for mut value in h.get_all(name) {
        if !prefix.is_empty() {
          let Some(pos) = value
            .windows(prefix.len())
            .position(|w| w == prefix.as_slice())
          else {
            continue;
          };
          let after = pos + prefix.len();
          if let Some(start) = value[after ..]
            .iter()
            .position(|c| BASE64URL_AND_DOT.contains(c))
          {
            value = &value[after + start ..];
          }
        }
        tokens.push(Token {
          token: value.to_vec(),
          issuers: issuers.clone(),
          location: Location::Header(name.clone()),
        });
      }
    }
    if let (false, Some(path)) = (self.params.is_empty(), h.get(b":path")) {
      let params = QueryParams::parse_and_decode(path);
      for (name, issuers) in &self.params {
        if let Some(v) = params.first(name.as_bytes()) {
          tokens.push(Token {
            token: v.to_vec(),
            issuers: issuers.clone(),
            location: Location::Param(name.as_bytes().to_vec()),
          });
        }
      }
    }
    if !self.cookies.is_empty() {
      let cookies = crate::router::matcher::cookies(h);
      for (name, issuers) in &self.cookies {
        if let Some((_, v)) = cookies.iter().find(|(k, _)| *k == name.as_bytes()) {
          tokens.push(Token {
            token: v.to_vec(),
            issuers: issuers.clone(),
            location: Location::Cookie,
          });
        }
      }
    }
    tokens
  }
}

/// What a request's verification needs: `Verifier::Context`.
pub struct Context<'a> {
  pub cb: &'a mut dyn FilterCallbacks,
  pub providers: &'a Providers,
  pub stats: &'a Stats,
  pub now_ms: u64,
  states: HashMap<usize, State>,
  extracted: Struct,
  done: Option<Status>,
}

/// `CompletionState`.
#[derive(Debug, Clone, Copy)]
struct State {
  completed: bool,
  children: usize,
  status: Status,
}

impl Default for State {
  fn default() -> Self {
    Self {
      completed: false,
      children: 0,
      status: Status::Ok,
    }
  }
}

impl<'a> Context<'a> {
  pub fn new(
    cb: &'a mut dyn FilterCallbacks,
    providers: &'a Providers,
    stats: &'a Stats,
    now_ms: u64,
  ) -> Self {
    Self {
      cb,
      providers,
      stats,
      now_ms,
      states: HashMap::new(),
      extracted: Struct::default(),
      done: None,
    }
  }

  fn headers(&mut self) -> Option<&mut HeaderMap> {
    self.cb.headers_mut(HeaderKind::RequestHeaders)
  }

  fn add_extracted(&mut self, name: &str, s: Struct) {
    self.extracted.fields.insert(
      name.to_string(),
      crate::metadata::value(Kind::StructValue(s)),
    );
  }
}

/// An authenticator's requirement: `Authenticator::create`'s arguments.
#[derive(Debug)]
struct Auth {
  audiences: Option<CheckAudience>,
  provider: Option<String>,
  allow_failed: bool,
  allow_missing: bool,
}

/// The authenticator of one token location, `AuthenticatorImpl`, run to completion.
struct Authenticator<'s> {
  auth: &'s Auth,
  tokens: Vec<Token>,
  provider: Option<String>,
  clear_route_cache: bool,
}

impl<'s> Authenticator<'s> {
  fn run(auth: &'s Auth, tokens: Vec<Token>, ctx: &mut Context) -> Status {
    let mut a = Self {
      auth,
      tokens,
      provider: None,
      clear_route_cache: false,
    };
    if a.tokens.is_empty() {
      return a.done(Status::JwtMissed, ctx).unwrap_or(Status::JwtMissed);
    }
    loop {
      let status = a.start(ctx);
      if let Some(s) = a.done(status, ctx) {
        return s;
      }
    }
  }

  /// `startVerify`, up to `doneWithStatus`.
  fn start(&mut self, ctx: &mut Context) -> Status {
    let Some(token) = self.tokens.pop() else {
      return Status::JwtMissed;
    };
    let now_s = ctx.now_ms / 1000;
    let mut cached = None;
    if let Some(name) = &self.auth.provider {
      self.provider = Some(name.clone());
      let p = &ctx.providers.by_name[name];
      cached = p.cache.as_ref().and_then(|c| c.lookup(&token.token, now_s));
      if cached.is_some() {
        ctx.stats.jwt_cache_hit.inc();
      } else {
        ctx.stats.jwt_cache_miss.inc();
      }
    }
    let cache_hit = cached.is_some();
    let jwt = match cached {
      Some(jwt) => jwt,
      None => match Jwt::parse(&token.token) {
        Ok(jwt) => jwt,
        Err(s) => return s,
      },
    };
    if !token.issuers.allows(&jwt.iss) {
      return Status::JwtUnknownIssuer;
    }
    if self.auth.provider.is_none() {
      self.provider = ctx.providers.by_issuer(&jwt.iss).map(str::to_string);
    }
    let Some(name) = self.provider.clone() else {
      return Status::JwtUnknownIssuer;
    };
    let p = &ctx.providers.by_name[&name];
    let skew = if p.clock_skew_seconds > 0 {
      p.clock_skew_seconds
    } else {
      CLOCK_SKEW_SECONDS
    };
    let status = jwt.verify_time(now_s, skew);
    if status != Status::Ok {
      return status;
    }
    let audiences = self.auth.audiences.as_ref().unwrap_or(&p.audiences);
    if !audiences.allows(&jwt.audiences) {
      return Status::JwtAudienceNotAllowed;
    }
    if !p.allowed_algorithms.is_empty() && !p.allowed_algorithms.contains(&jwt.alg) {
      return Status::JwtAlgorithmNotAllowed;
    }
    if p
      .subjects
      .as_ref()
      .is_some_and(|m| !m.matches(jwt.sub.as_bytes()))
    {
      return Status::JwtVerificationFail;
    }
    let lifetime_ok = match p.lifetime {
      Lifetime::Any => true,
      _ if jwt.exp == 0 => false,
      Lifetime::Expiring => true,
      Lifetime::Max(max) => {
        i128::from(jwt.exp) * 1_000_000_000 - i128::from(ctx.now_ms) * 1_000_000 < max
      },
    };
    if !lifetime_ok {
      return Status::JwtVerificationFail;
    }
    if !cache_hit {
      let Some(keys) = &p.jwks else {
        return Status::JwksNoValidKeys;
      };
      let status = jwks::verify(&jwt, keys);
      if status != Status::Ok {
        return status;
      }
    }
    self.good(&name, &token, jwt, cache_hit, ctx);
    Status::Ok
  }

  /// `handleGoodJwt`.
  fn good(&mut self, name: &str, token: &Token, jwt: Jwt, cache_hit: bool, ctx: &mut Context) {
    let p = &ctx.providers.by_name[name];
    let mut header_added = false;
    if let Some(h) = ctx.cb.headers_mut(HeaderKind::RequestHeaders) {
      if !p.forward_payload_header.is_empty() {
        let mut payload = jwt.payload_base64url.clone();
        if p.pad_forward_payload_header {
          payload.push_str(&"=".repeat((4 - payload.len() % 4) % 4));
        }
        h.add_request_header(&p.forward_payload_header, payload.as_bytes());
      }
      for (path, header) in &p.claim_to_headers {
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        if let Found::Ok(v) = value_by_path(&jwt.payload, &path) {
          let value = claim_string(v);
          if !value.is_empty() {
            h.add_request_header(header, value.as_bytes());
            header_added = true;
          }
        }
      }
      if p.clear_route_cache && (header_added || !p.payload_in_metadata.is_empty()) {
        self.clear_route_cache = true;
      }
      if !p.forward {
        token.remove(h);
      }
    }
    if !p.header_in_metadata.is_empty() {
      ctx.add_extracted(&p.header_in_metadata, jwt.header.clone());
    }
    if !p.payload_in_metadata.is_empty() {
      let payload = normalized(&jwt.payload, &p.space_delimited_claims);
      ctx.add_extracted(&p.payload_in_metadata, payload);
    }
    if self.auth.provider.is_some() && !cache_hit {
      if let Some(c) = &p.cache {
        c.insert(&token.token, jwt);
      }
    }
  }

  /// `doneWithStatus`: the requirement's status once it is done.
  fn done(&mut self, status: Status, ctx: &mut Context) -> Option<Status> {
    if status != Status::Ok {
      let p = match &self.provider {
        Some(name) => ctx.providers.by_name.get(name),
        None => ctx.providers.single(),
      };
      if let Some(name) = p.map(|p| p.failed_status_in_metadata.clone()) {
        if !name.is_empty() {
          ctx.add_extracted(&name, failed_status(status));
        }
      }
    }
    let (allow_failed, allow_missing) = (self.auth.allow_failed, self.auth.allow_missing);
    if !((status != Status::Ok && !allow_failed && !allow_missing) || self.tokens.is_empty()) {
      return None;
    }
    self.tokens.clear();
    if self.clear_route_cache {
      ctx.cb.clear_route_cache();
    }
    Some(
      if allow_failed || (allow_missing && status == Status::JwtMissed) {
        Status::Ok
      } else {
        status
      },
    )
  }
}

fn failed_status(status: Status) -> Struct {
  let mut s = Struct::default();
  s.fields.insert(
    "code".to_string(),
    crate::metadata::value(Kind::NumberValue(f64::from(status as u8))),
  );
  s.fields.insert(
    "message".to_string(),
    crate::metadata::value(Kind::StringValue(status.message().to_string())),
  );
  s
}

/// `setPayloadMetadata`: the claims named are split at spaces into lists.
fn normalized(payload: &Struct, claims: &[String]) -> Struct {
  let mut out = payload.clone();
  for claim in claims {
    if let Some(Value {
      kind: Some(Kind::StringValue(v)),
      ..
    }) = payload.fields.get(claim)
    {
      let mut values = Vec::new();
      for part in v.split(' ').filter(|p| !p.is_empty()) {
        values.push(crate::metadata::value(Kind::StringValue(part.to_string())));
      }
      if values.is_empty() {
        continue;
      }
      out.fields.insert(
        claim.clone(),
        crate::metadata::value(Kind::ListValue(crate::with(|l: &mut ListValue| {
          l.values = values;
        }))),
      );
    }
  }
  out
}

/// `convertClaimDoubleToString`: a whole number below 2^64 without a fraction, or else as
/// `std::to_string` prints a double.
fn double_string(d: f64) -> String {
  if d < 0.0 || d >= u64::MAX as f64 || d.fract() != 0.0 {
    return format!("{d:.6}");
  }
  (d as u64).to_string()
}

/// The header value of a claim, as `addJWTClaimToHeader` makes it; empty for none.
fn claim_string(v: &Value) -> String {
  use base64::Engine;
  match &v.kind {
    Some(Kind::StringValue(s)) => s.clone(),
    Some(Kind::NumberValue(n)) => double_string(*n),
    Some(Kind::BoolValue(b)) => b.to_string(),
    Some(Kind::StructValue(_) | Kind::ListValue(_)) => {
      let mut json = Vec::new();
      crate::format::json::value_json(v, &mut json);
      base64::engine::general_purpose::STANDARD.encode(json)
    },
    _ => String::new(),
  }
}

/// A node of a requirement: `Verifier`.
#[derive(Debug)]
enum Node {
  /// An authenticator over the tokens of the extractor's providers.
  Auth(Auth, Extractor),
  /// `extract_only_without_validation`, with the header that says the JWT did not verify.
  ExtractOnly(Auth, Extractor, Vec<u8>),
  Any {
    children: Vec<usize>,
    allow_missing_or_failed: bool,
    allow_missing: bool,
  },
  All(Vec<usize>),
  AllowAll,
}

/// A requirement: `Verifier`, its nodes with their parents. The first node is the root.
#[derive(Debug)]
pub struct Verifier(Vec<(Node, Option<usize>)>);

use envoy_types::pb::envoy::extensions::filters::http::jwt_authn::v3::jwt_requirement::RequiresType;
use envoy_types::pb::envoy::extensions::filters::http::jwt_authn::v3::JwtRequirement;

impl Verifier {
  /// `Verifier::create`.
  pub fn new(r: &JwtRequirement, providers: &Providers) -> Result<Self, String> {
    let mut v = Self(Vec::new());
    v.add(r, providers, None)?;
    Ok(v)
  }

  fn push(&mut self, node: Node, parent: Option<usize>) -> usize {
    self.0.push((node, parent));
    self.0.len() - 1
  }

  fn all_providers(providers: &Providers) -> Extractor {
    Extractor::new(providers.by_name.values())
  }

  fn provider(
    &mut self,
    name: &str,
    audiences: Option<CheckAudience>,
    ps: &Providers,
    parent: Option<usize>,
  ) -> Result<usize, String> {
    let p = ps
      .by_name
      .get(name)
      .ok_or_else(|| format!("Required provider ['{name}'] is not configured."))?;
    let auth = Auth {
      audiences,
      provider: Some(name.to_string()),
      allow_failed: false,
      allow_missing: false,
    };
    Ok(self.push(Node::Auth(auth, Extractor::new([p])), parent))
  }

  fn allow(&mut self, failed: bool, ps: &Providers, parent: Option<usize>) -> usize {
    let auth = Auth {
      audiences: None,
      provider: None,
      allow_failed: failed,
      allow_missing: true,
    };
    self.push(Node::Auth(auth, Self::all_providers(ps)), parent)
  }

  /// `innerCreate`.
  fn add(
    &mut self,
    r: &JwtRequirement,
    ps: &Providers,
    parent: Option<usize>,
  ) -> Result<usize, String> {
    match &r.requires_type {
      Some(RequiresType::ProviderName(name)) => self.provider(name, None, ps, parent),
      Some(RequiresType::ProviderAndAudiences(p)) => {
        let audiences = (!p.audiences.is_empty()).then(|| CheckAudience::new(&p.audiences));
        self.provider(&p.provider_name, audiences, ps, parent)
      },
      Some(RequiresType::RequiresAny(list)) => {
        if list.requirements.len() < 2 {
          return Err("requires_any: requirements must have at least 2 items".to_string());
        }
        let at = self.push(
          Node::Any {
            children: Vec::new(),
            allow_missing_or_failed: false,
            allow_missing: false,
          },
          parent,
        );
        let (mut children, mut failed, mut missing) = (Vec::new(), false, false);
        for child in &list.requirements {
          match child.requires_type {
            Some(RequiresType::AllowMissingOrFailed(_)) => failed = true,
            Some(RequiresType::AllowMissing(_)) => missing = true,
            _ => children.push(self.add(child, ps, Some(at))?),
          }
        }
        if children.is_empty() && (failed || missing) {
          children.push(self.allow(failed, ps, Some(at)));
        }
        self.0[at].0 = Node::Any {
          children,
          allow_missing_or_failed: failed,
          allow_missing: missing,
        };
        Ok(at)
      },
      Some(RequiresType::RequiresAll(list)) => {
        if list.requirements.len() < 2 {
          return Err("requires_all: requirements must have at least 2 items".to_string());
        }
        let at = self.push(Node::All(Vec::new()), parent);
        let mut children = Vec::new();
        for child in &list.requirements {
          children.push(self.add(child, ps, Some(at))?);
        }
        self.0[at].0 = Node::All(children);
        Ok(at)
      },
      Some(RequiresType::AllowMissingOrFailed(_)) => Ok(self.allow(true, ps, parent)),
      Some(RequiresType::AllowMissing(_)) => Ok(self.allow(false, ps, parent)),
      Some(RequiresType::ExtractOnlyWithoutValidation(e)) => {
        let header = if e.verification_status_header.is_empty() {
          b"x-jwt-signature-verified".to_vec()
        } else {
          e.verification_status_header
            .to_ascii_lowercase()
            .into_bytes()
        };
        let auth = Auth {
          audiences: None,
          provider: None,
          allow_failed: false,
          allow_missing: true,
        };
        Ok(self.push(
          Node::ExtractOnly(auth, Self::all_providers(ps), header),
          parent,
        ))
      },
      _ => Ok(self.push(Node::AllowAll, parent)),
    }
  }

  /// `Verifier::verify` of the root, run to completion: its status, with the extracted data set.
  pub fn verify(&self, ctx: &mut Context) -> Status {
    self.verify_node(0, ctx);
    ctx.done.unwrap_or(Status::Ok)
  }

  fn state<'c>(ctx: &'c mut Context, node: usize) -> &'c mut State {
    ctx.states.entry(node).or_default()
  }

  fn verify_node(&self, node: usize, ctx: &mut Context) {
    match &self.0[node].0 {
      Node::Auth(auth, extractor) => {
        let tokens = match ctx.headers() {
          Some(h) => {
            extractor.sanitize(h);
            extractor.extract(h)
          },
          None => Vec::new(),
        };
        let status = Authenticator::run(auth, tokens, ctx);
        self.on_complete(node, status, ctx);
      },
      Node::ExtractOnly(auth, extractor, header) => {
        let tokens = match ctx.headers() {
          Some(h) => {
            extractor.sanitize(h);
            extractor.extract(h)
          },
          None => Vec::new(),
        };
        let status = Authenticator::run(auth, tokens, ctx);
        if status != Status::Ok
          && status != Status::JwtMissed
          && crate::runtime::feature(
            "envoy.reloadable_features.jwt_authn_add_verification_status_header",
          )
        {
          if let Some(h) = ctx.headers() {
            h.set(header, b"false");
          }
        }
        self.on_complete(node, Status::Ok, ctx);
      },
      Node::Any { children, .. } | Node::All(children) => {
        for &child in children {
          if Self::state(ctx, node).completed {
            return;
          }
          self.verify_node(child, ctx);
        }
      },
      Node::AllowAll => self.complete(node, Status::Ok, ctx),
    }
  }

  /// `completeWithStatus`.
  fn complete(&self, node: usize, status: Status, ctx: &mut Context) {
    if let Some(parent) = self.0[node].1 {
      Self::state(ctx, node).status = status;
      return self.on_complete(parent, status, ctx);
    }
    if !ctx.extracted.fields.is_empty() {
      let extracted = std::mem::take(&mut ctx.extracted);
      if let Some(m) = ctx.cb.dynamic_metadata_mut() {
        crate::metadata::merge(m, super::METADATA_NAMESPACE, extracted);
      }
    }
    ctx.done = Some(status);
  }

  /// `onComplete` of each kind of node.
  fn on_complete(&self, node: usize, status: Status, ctx: &mut Context) {
    let state = *Self::state(ctx, node);
    if state.completed {
      return;
    }
    let done = match &self.0[node].0 {
      Node::Any {
        children,
        allow_missing_or_failed,
        allow_missing,
      } => {
        if status == Status::Ok {
          Some(Status::Ok)
        } else {
          Self::state(ctx, node).children += 1;
          (state.children + 1 == children.len()).then(|| {
            let mut last = Status::JwtMissed;
            for &child in children {
              let s = Self::state(ctx, child).status;
              if (s != Status::JwtMissed && s != Status::JwtUnknownIssuer)
                || last == Status::JwtMissed
              {
                last = s;
              }
            }
            if *allow_missing_or_failed || (*allow_missing && last == Status::JwtMissed) {
              Status::Ok
            } else {
              last
            }
          })
        }
      },
      Node::All(children) => {
        Self::state(ctx, node).children += 1;
        (state.children + 1 == children.len() || status != Status::Ok).then_some(status)
      },
      _ => Some(status),
    };
    if let Some(status) = done {
      Self::state(ctx, node).completed = true;
      self.complete(node, status, ctx);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn doubles_print_as_v1_prints_claims() {
    assert_eq!(double_string(3.0), "3");
    assert_eq!(double_string(1.5), "1.500000");
    assert_eq!(double_string(-1.0), "-1.000000");
    assert_eq!(double_string(1e20), "100000000000000000000.000000");
    assert_eq!(double_string(0.0), "0");
  }

  #[test]
  fn the_cache_drops_the_least_recently_used() {
    let cache = Cache::new(2, 0);
    let jwt = |exp| Jwt {
      exp,
      ..Jwt::default()
    };
    cache.insert(b"a", jwt(0));
    cache.insert(b"b", jwt(0));
    assert!(cache.lookup(b"a", 0).is_some());
    cache.insert(b"c", jwt(0));
    assert!(cache.lookup(b"b", 0).is_none());
    assert!(cache.lookup(b"a", 0).is_some());
    assert!(cache.lookup(b"c", 0).is_some());
    // An expired JWT is dropped, with the clock skew.
    cache.insert(b"d", jwt(100));
    assert!(cache.lookup(b"d", 160).is_some());
    assert!(cache.lookup(b"d", 161).is_none());
    assert!(cache.lookup(b"d", 0).is_none());
    // A token longer than the limit is not kept.
    let small = Cache::new(0, 1);
    small.insert(b"ab", jwt(0));
    assert!(small.lookup(b"ab", 0).is_none());
    small.insert(b"a", jwt(0));
    assert!(small.lookup(b"a", 0).is_some());
  }

  #[test]
  fn params_are_removed_in_place() {
    let mut h = HeaderMap::new();
    let cases = [
      ("/p?a=1&access_token=x&b", "/p?a=1&b"),
      ("/p?access_token=x", "/p"),
      ("/p?access%5Ftoken=x&b=%20", "/p?b=%20"),
      ("/p?a&&access_token", "/p?a&"),
      ("/p", "/p"),
    ];
    for (path, want) in cases {
      h.set(b":path", path.as_bytes());
      remove_param(&mut h, b"access_token");
      assert_eq!(h.get(b":path"), Some(want.as_bytes()), "{path}");
    }
    let mut none = HeaderMap::new();
    remove_param(&mut none, b"access_token");
    assert!(none.is_empty());
  }

  #[test]
  fn claims_become_header_values() {
    let s =
      super::super::jwt::parse_struct(br#"{"s":"x","n":2,"b":false,"o":{"k":[1,"v"]},"z":null}"#)
        .unwrap();
    let get = |k: &str| claim_string(&s.fields[k]);
    assert_eq!(get("s"), "x");
    assert_eq!(get("n"), "2");
    assert_eq!(get("b"), "false");
    use base64::Engine;
    let o = base64::engine::general_purpose::STANDARD
      .decode(get("o"))
      .unwrap();
    assert_eq!(o, br#"{"k":[1,"v"]}"#);
    assert_eq!(get("z"), "");
  }

  #[test]
  fn space_delimited_claims_become_lists() {
    let s = super::super::jwt::parse_struct(br#"{"scope":" a  b ","n":1,"e":"  "}"#).unwrap();
    let out = normalized(
      &s,
      &[
        "scope".to_string(),
        "n".to_string(),
        "e".to_string(),
        "x".to_string(),
      ],
    );
    let Some(Kind::ListValue(l)) = &out.fields["scope"].kind else {
      panic!("{out:?}");
    };
    assert_eq!(l.values.len(), 2);
    assert_eq!(out.fields["n"], s.fields["n"]);
    assert_eq!(out.fields["e"], s.fields["e"]);
  }
}
