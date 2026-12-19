//! `envoy.filters.http.aws_request_signing`: signs requests with AWS Signature Version 4, with
//! credentials inline, from the environment or from a credentials file.

use super::compressor::{embedded, failed, invalid};
use super::FactoryContext;
use crate::filter::{DataStatus, FilterCallbacks, HeadersStatus, HttpFilter, HttpFilterFactory};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::StringMatcher;
use crate::router::RouteConfig;
use crate::stream::{BodyKind, Direction, HeaderKind};
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::extensions::common::aws::v3::{
  AwsCredentialProvider,
  CredentialsFileCredentialProvider,
};
use envoy_types::pb::envoy::extensions::filters::http::aws_request_signing::v3 as proto;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
use prost::Message;
use proto::aws_request_signing::SigningAlgorithm;
use proto::{AwsRequestSigning, AwsRequestSigningPerRoute};
use ring::{digest, hmac};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.aws_request_signing.v3.AwsRequestSigning";
pub const ROUTE_TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.\
                                  aws_request_signing.v3.AwsRequestSigningPerRoute";

/// The SHA-256 of nothing, in hex.
const HASHED_EMPTY_STRING: &str =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const CONTENT_SHA256: &[u8] = b"x-amz-content-sha256";
const SECURITY_TOKEN: &[u8] = b"x-amz-security-token";
const AMZ_SECURITY_TOKEN: &[u8] = b"X-Amz-Security-Token";
/// `SignatureQueryParameterValues::DefaultExpiration`, in seconds.
const DEFAULT_EXPIRATION: u64 = 5;
/// How long the credentials read from a credentials file are kept, as `REFRESH_INTERVAL`.
const REFRESH_INTERVAL_SECS: u64 = 3600;
const MISSING_REGION: &str = "AWS region is not set in xDS configuration and failed to retrieve \
                              from environment variable or AWS profile/config files.";

/// `Credentials`: an access key with its secret, and its session token if any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Credentials {
  access_key_id: Option<String>,
  secret_access_key: Option<String>,
  session_token: Option<String>,
}

impl Credentials {
  /// As Envoy's constructor: each part counts only when the ones before it are there.
  fn new(access_key_id: &str, secret_access_key: &str, session_token: &str) -> Self {
    let mut c = Self::default();
    if !access_key_id.is_empty() {
      c.access_key_id = Some(access_key_id.to_string());
      if !secret_access_key.is_empty() {
        c.secret_access_key = Some(secret_access_key.to_string());
        if !session_token.is_empty() {
          c.session_token = Some(session_token.to_string());
        }
      }
    }
    c
  }

  fn present(&self) -> bool {
    self.access_key_id.is_some() && self.secret_access_key.is_some()
  }
}

/// `getEnvironmentVariableOrDefault`: a variable that is not set or empty is the default.
fn env_or(name: &str, default: &str) -> String {
  match std::env::var(name) {
    Ok(v) if !v.is_empty() => v,
    _ => default.to_string(),
  }
}

fn credential_file_path() -> String {
  let home = env_or("HOME", "");
  env_or(
    "AWS_SHARED_CREDENTIALS_FILE",
    &format!("{home}/.aws/credentials"),
  )
}

fn config_file_path() -> String {
  let home = env_or("HOME", "");
  env_or("AWS_CONFIG_FILE", &format!("{home}/.aws/config"))
}

fn credential_profile_name() -> String {
  env_or("AWS_PROFILE", "default")
}

fn config_profile_name() -> String {
  match credential_profile_name() {
    p if p == "default" => p,
    p => format!("profile {p}"),
  }
}

/// `StringUtil::trim`.
fn trim(s: &str) -> &str {
  s.trim_matches(|c| matches!(c, ' ' | '\t' | '\x0c' | '\x0b' | '\n' | '\r'))
}

/// `resolveProfileElementsFromStream`: the values of the `keys` that the profile `[profile]` of an
/// AWS credentials or config file sets, by their names in upper case.
fn profile_elements(data: &str, profile: &str, keys: &[&str]) -> BTreeMap<String, String> {
  let start = format!("[{profile}]");
  let mut found = false;
  let mut elements = BTreeMap::new();
  for line in data.split('\n') {
    let line = trim(line);
    if line.is_empty() {
      continue;
    }
    if line == start {
      found = true;
      continue;
    }
    if !found {
      continue;
    }
    if line.starts_with('[') {
      break;
    }
    if let Some((key, value)) = line.split_once('=') {
      let key = trim(key).to_ascii_uppercase();
      if keys.contains(&key.as_str()) {
        elements.insert(key, trim(value).to_string());
      }
    }
  }
  elements
}

/// `resolveProfileElementsFromFile`, or none when the file cannot be read.
fn profile_file_elements(
  path: &str,
  profile: &str,
  keys: &[&str],
) -> Option<BTreeMap<String, String>> {
  // As `data_source::read_file`.
  if cfg!(fuzzing) {
    return None;
  }
  let data = std::fs::read(path).ok()?;
  Some(profile_elements(
    &String::from_utf8_lossy(&data),
    profile,
    keys,
  ))
}

/// `RegionProviderChain::getRegion`: the environment, the credentials file, then the config file.
fn default_region(file: &CredentialsFileCredentialProvider) -> Option<String> {
  for name in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
    let region = env_or(name, "");
    if !region.is_empty() {
      return Some(region);
    }
  }
  let path = match file
    .credentials_data_source
    .as_ref()
    .and_then(|d| d.specifier.as_ref())
  {
    Some(Specifier::Filename(name)) => name.clone(),
    _ => credential_file_path(),
  };
  let profile = match file.profile.as_str() {
    "" => credential_profile_name(),
    p => p.to_string(),
  };
  let region = |path: &str, profile: &str| {
    profile_file_elements(path, profile, &["REGION"])
      .and_then(|mut e| e.remove("REGION"))
      .filter(|r| !r.is_empty())
  };
  region(&path, &profile).or_else(|| region(&config_file_path(), &config_profile_name()))
}

/// A source of credentials, of those a module can read itself.
enum Provider {
  /// `InlineCredentialProvider`.
  Inline(Credentials),
  /// `EnvironmentCredentialsProvider`.
  Environment,
  /// `CredentialsFileCredentialsProvider`.
  File(FileProvider),
}

impl Provider {
  fn credentials(&self) -> Credentials {
    match self {
      Provider::Inline(c) => c.clone(),
      Provider::Environment => {
        let var = |name| std::env::var(name).unwrap_or_default();
        Credentials::new(
          &var("AWS_ACCESS_KEY_ID"),
          &var("AWS_SECRET_ACCESS_KEY"),
          &var("AWS_SESSION_TOKEN"),
        )
      },
      Provider::File(f) => f.credentials(),
    }
  }
}

/// `CredentialsFileCredentialsProvider`: the credentials of a profile of the configured data or of
/// the shared credentials file, read again once they are an hour old.
struct FileProvider {
  /// The configured credentials data, if it could be read.
  data: Option<String>,
  profile: String,
  /// When the credentials were last read, in seconds since the epoch, and what they were.
  cached: Mutex<(u64, Credentials)>,
}

impl FileProvider {
  fn new(c: &CredentialsFileCredentialProvider) -> Self {
    // As `DataSourceProvider::create`, data that cannot be read, or is empty or over 4 KiB, is as
    // none: the shared credentials file is read instead.
    let data = c
      .credentials_data_source
      .as_ref()
      .and_then(|d| crate::data_source::read(d, false, 4096).ok())
      .map(|d| String::from_utf8_lossy(&d).into_owned());
    Self {
      data,
      profile: c.profile.clone(),
      cached: Mutex::new((0, Credentials::default())),
    }
  }

  fn credentials(&self) -> Credentials {
    let now = crate::clock::wall_millis() / 1000;
    let mut cached = self.cached.lock().unwrap();
    if now.saturating_sub(cached.0) > REFRESH_INTERVAL_SECS {
      cached.0 = now;
      let profile = match self.profile.as_str() {
        "" => credential_profile_name(),
        p => p.to_string(),
      };
      let data = match &self.data {
        Some(d) => Some(d.clone()),
        // As `data_source::read_file`.
        None if cfg!(fuzzing) => None,
        None => std::fs::read(credential_file_path())
          .ok()
          .map(|d| String::from_utf8_lossy(&d).into_owned()),
      };
      if let Some(data) = data {
        const KEYS: [&str; 3] = [
          "AWS_ACCESS_KEY_ID",
          "AWS_SECRET_ACCESS_KEY",
          "AWS_SESSION_TOKEN",
        ];
        let e = profile_elements(&data, &profile, &KEYS);
        let get = |k: &str| e.get(k).map_or("", String::as_str);
        cached.1 = match (get(KEYS[0]), get(KEYS[1])) {
          ("", _) | (_, "") => Credentials::default(),
          (id, secret) => Credentials::new(id, secret, get(KEYS[2])),
        };
      }
    }
    cached.1.clone()
  }
}

/// `CommonCredentialsProviderChain` of the providers a module can read itself: the environment
/// and a credentials file. The others fetch credentials over the network, through clusters Envoy
/// makes for them, and are rejected when the configuration names them.
fn providers(c: Option<&AwsCredentialProvider>) -> Result<Vec<Provider>, String> {
  let Some(c) = c else {
    return Ok(vec![
      Provider::Environment,
      Provider::File(FileProvider::new(&Default::default())),
    ]);
  };
  if let Some(inline) = &c.inline_credential {
    return Ok(vec![Provider::Inline(Credentials::new(
      &inline.access_key_id,
      &inline.secret_access_key,
      &inline.session_token,
    ))]);
  }
  let unsupported = [
    (
      "assume_role_credential_provider",
      c.custom_credential_provider_chain && c.assume_role_credential_provider.is_some(),
    ),
    (
      "iam_roles_anywhere_credential_provider",
      c.iam_roles_anywhere_credential_provider.is_some(),
    ),
    (
      "assume_role_with_web_identity_provider",
      c.assume_role_with_web_identity_provider.is_some(),
    ),
    (
      "container_credential_provider",
      c.custom_credential_provider_chain && c.container_credential_provider.is_some(),
    ),
    (
      "instance_profile_credential_provider",
      c.custom_credential_provider_chain && c.instance_profile_credential_provider.is_some(),
    ),
  ];
  if let Some((name, _)) = unsupported.iter().find(|(_, set)| *set) {
    return Err(format!(
      "aws_request_signing: credential_provider.{name} is not supported yet"
    ));
  }
  if !c.custom_credential_provider_chain {
    let file = c.credentials_file_provider.clone().unwrap_or_default();
    return Ok(vec![
      Provider::Environment,
      Provider::File(FileProvider::new(&file)),
    ]);
  }
  if c.environment_credential_provider.is_none() && c.credentials_file_provider.is_none() {
    return Err(
      "Custom credential provider chain must have at least one credential provider".to_string(),
    );
  }
  let mut chain = Vec::new();
  if c.environment_credential_provider.is_some() {
    chain.push(Provider::Environment);
  }
  if let Some(file) = &c.credentials_file_provider {
    chain.push(Provider::File(FileProvider::new(file)));
  }
  Ok(chain)
}

/// `SigV4SignerImpl`.
struct Signer {
  service: String,
  region: String,
  providers: Vec<Provider>,
  excluded: Vec<StringMatcher>,
  included: Vec<StringMatcher>,
  /// Signs the query string rather than the headers, with this expiration in seconds.
  query_string: Option<u64>,
  /// `shouldNormalizeUriPath` and `useDoubleUriEncode`: every service but S3's.
  normalize: bool,
}

/// Hex of the SHA-256 of `data`.
fn sha256_hex(data: &[u8]) -> String {
  hex(digest::digest(&digest::SHA256, data).as_ref())
}

fn hex(data: &[u8]) -> String {
  data.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
  hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
    .as_ref()
    .to_vec()
}

/// The long and short dates of `secs` since the epoch, as `%Y%m%dT%H%M%SZ` and `%Y%m%d`.
fn dates(secs: u64) -> (String, String) {
  let days = (secs / 86_400) as i64;
  let s = secs % 86_400;
  // Howard Hinnant's `civil_from_days`.
  let z = days + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z.rem_euclid(146_097);
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let day = doy - (153 * mp + 2) / 5 + 1;
  let month = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = yoe + era * 400 + i64::from(month <= 2);
  let short = format!("{year:04}{month:02}{day:02}");
  let long = format!("{short}T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60);
  (long, short)
}

/// `isReservedChar`: what a URI component keeps as it is.
fn reserved(c: u8) -> bool {
  c.is_ascii_alphanumeric() || b"-._~".contains(&c)
}

/// `encodeCharacter`.
fn encode_char(c: u8, out: &mut String) {
  if reserved(c) {
    out.push(c as char);
  } else {
    out.push_str(&format!("%{c:02X}"));
  }
}

/// `uriEncodePath`: encodes all but slashes and the reserved characters, up to a `?` or `#`.
fn uri_encode_path(path: &[u8]) -> Vec<u8> {
  let end = path
    .iter()
    .position(|c| matches!(c, b'?' | b'#'))
    .unwrap_or(path.len());
  let mut out = String::new();
  for &c in &path[.. end] {
    if c == b'/' {
      out.push('/');
    } else {
      encode_char(c, &mut out);
    }
  }
  let mut out = out.into_bytes();
  out.extend_from_slice(&path[end ..]);
  out
}

/// `isUriPathEncoded`.
fn uri_path_encoded(path: &[u8]) -> bool {
  path.iter().all(|&c| reserved(c) || c == b'%' || c == b'/')
}

/// `normalizePath`: removes empty and `.` segments and applies `..`.
fn normalize_path(path: &[u8]) -> Vec<u8> {
  let mut segments: Vec<&[u8]> = Vec::new();
  for segment in path.split(|c| *c == b'/').filter(|s| !s.is_empty()) {
    match segment {
      b"." => {},
      b".." => {
        if segments.is_empty() {
          // As Envoy, a `..` above the root is kept as a `/` segment.
          segments.push(b"/");
        } else {
          segments.pop();
        }
      },
      s => segments.push(s),
    }
  }
  let mut out = b"/".to_vec();
  out.extend_from_slice(&segments.join(&b'/'));
  if path.ends_with(b"/") && out.len() > 1 {
    out.push(b'/');
  }
  out
}

/// `PercentEncoding::decode` of three bytes: the byte a valid `%XY` stands for.
fn percent_decoded(s: &[u8]) -> Option<u8> {
  let digit = |c: u8| (c as char).to_digit(16);
  match s {
    [b'%', hi, lo] => Some((digit(*hi)? * 16 + digit(*lo)?) as u8),
    _ => None,
  }
}

/// `encodeQueryComponentPreservingPlus`: `%2B` stays, a `+` is a space, and the rest is encoded
/// once, a valid percent-encoding by the byte it stands for.
fn encode_query_component(s: &[u8]) -> String {
  let mut out = String::new();
  let mut i = 0;
  while i < s.len() {
    if i + 2 < s.len() && s[i .. i + 3].eq_ignore_ascii_case(b"%2B") {
      out.push_str("%2B");
      i += 3;
      continue;
    }
    match s[i] {
      b'+' => out.push_str("%20"),
      b'%' if i + 2 < s.len() => match percent_decoded(&s[i .. i + 3]) {
        Some(c) => {
          encode_char(c, &mut out);
          i += 2;
        },
        None => encode_char(b'%', &mut out),
      },
      c => encode_char(c, &mut out),
    }
    i += 1;
  }
  out
}

/// `PercentEncoding::urlEncode`: all but letters, digits and `*-._`.
fn url_encode(s: &str) -> String {
  let mut out = String::new();
  for &c in s.as_bytes() {
    if c.is_ascii_alphanumeric() || b"*-._".contains(&c) {
      out.push(c as char);
    } else {
      out.push_str(&format!("%{c:02X}"));
    }
  }
  out
}

/// `canonicalizeQueryString`: the parameters, encoded and sorted.
fn canonical_query(query: &[u8]) -> String {
  let mut params: Vec<(Vec<u8>, Vec<u8>)> = query
    .split(|c| *c == b'&')
    .filter(|p| !p.is_empty())
    .map(|p| match p.iter().position(|c| *c == b'=') {
      Some(i) => (p[.. i].to_vec(), p[i + 1 ..].to_vec()),
      None => (p.to_vec(), Vec::new()),
    })
    .map(|(k, v)| match k == AMZ_SECURITY_TOKEN {
      true => (k, v),
      false => (
        encode_query_component(&k).into_bytes(),
        encode_query_component(&v).into_bytes(),
      ),
    })
    .collect();
  params.sort();
  let pairs: Vec<String> = params
    .iter()
    .map(|(k, v)| {
      format!(
        "{}={}",
        String::from_utf8_lossy(k),
        String::from_utf8_lossy(v)
      )
    })
    .collect();
  pairs.join("&")
}

/// `QueryParamsMulti`: the query's parameters as they are, by name, which a path made from them
/// has in the order of their names.
#[derive(Default)]
struct QueryParams(BTreeMap<Vec<u8>, Vec<Vec<u8>>>);

impl QueryParams {
  /// `parseQueryString`, without decoding.
  fn parse(path: &[u8]) -> Self {
    let mut params = Self::default();
    let Some(start) = path.iter().position(|c| *c == b'?') else {
      return params;
    };
    let data = &path[start + 1 ..];
    let mut start = 0;
    while start < data.len() {
      let end = data[start ..]
        .iter()
        .position(|c| *c == b'&')
        .map_or(data.len(), |i| start + i);
      let param = &data[start .. end];
      match param.iter().position(|c| *c == b'=') {
        Some(i) => params.add(&param[.. i], &param[i + 1 ..]),
        None => params.add(param, b""),
      }
      start = end + 1;
    }
    params
  }

  fn add(&mut self, key: &[u8], value: &[u8]) {
    self.0.entry(key.to_vec()).or_default().push(value.to_vec());
  }

  /// `replaceQueryString`.
  fn replace_query(&self, path: &[u8]) -> Vec<u8> {
    let end = path.iter().position(|c| *c == b'?').unwrap_or(path.len());
    let mut out = path[.. end].to_vec();
    let mut delimiter = b'?';
    for (k, values) in &self.0 {
      for v in values {
        out.push(delimiter);
        out.extend_from_slice(k);
        out.push(b'=');
        out.extend_from_slice(v);
        delimiter = b'&';
      }
    }
    out
  }
}

/// `absl::RemoveExtraAsciiWhitespace`: trims, and keeps the last of each run of whitespace.
fn remove_extra_whitespace(v: &[u8]) -> Vec<u8> {
  let space = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
  let start = v.iter().position(|c| !space(c)).unwrap_or(v.len());
  let end = v.iter().rposition(|c| !space(c)).map_or(start, |i| i + 1);
  let mut out: Vec<u8> = Vec::with_capacity(end - start);
  let mut in_space = false;
  for &c in &v[start .. end] {
    let is_space = space(&c);
    if in_space && is_space {
      out.pop();
    }
    in_space = is_space;
    out.push(c);
  }
  out
}

impl Signer {
  fn credentials(&self) -> Credentials {
    self
      .providers
      .iter()
      .map(Provider::credentials)
      .find(Credentials::present)
      .unwrap_or_default()
  }

  /// `canonicalizeHeaders`: the headers to sign by name, with their values joined, and the
  /// `:authority` as `host` without a default port.
  fn canonical_headers(&self, h: &HeaderMap) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (key, value) in h.iter() {
      if key.is_empty() || value.is_empty() || key[0] == b':' {
        continue;
      }
      let lower = key.to_ascii_lowercase();
      let required = lower.starts_with(b"x-amz-") || lower == b"content-type";
      if !required {
        let any = |m: &[StringMatcher]| m.iter().any(|m| m.matches(key));
        let skip = match self.included.is_empty() {
          false => !any(&self.included),
          true => any(&self.excluded),
        };
        if skip {
          continue;
        }
      }
      let value = remove_extra_whitespace(value);
      match out.get_mut(key) {
        Some(v) => {
          v.push(b',');
          v.extend_from_slice(&value);
        },
        None => {
          out.insert(key.to_vec(), value);
        },
      }
    }
    if let Some(authority) = h.get(b":authority").filter(|a| !a.is_empty()) {
      let parts: Vec<&[u8]> = authority
        .split(|c| *c == b':')
        .filter(|p| !p.is_empty())
        .collect();
      let host = match parts.get(1) {
        Some(p) if *p == b"80" || *p == b"443" => parts[0],
        _ => authority,
      };
      out.entry(b"host".to_vec()).or_insert_with(|| host.to_vec());
    }
    out
  }

  /// `createCanonicalRequest`.
  fn canonical_request(
    &self,
    method: &[u8],
    path: &[u8],
    headers: &BTreeMap<Vec<u8>, Vec<u8>>,
    content_hash: &str,
  ) -> Vec<u8> {
    let mut out = method.to_vec();
    out.push(b'\n');
    let query_start = path.iter().position(|c| *c == b'?');
    let path_part = &path[.. query_start.unwrap_or(path.len())];
    let new_path = match self.normalize {
      true => uri_encode_path(&normalize_path(path_part)),
      false => match uri_path_encoded(path_part) {
        true => path_part.to_vec(),
        false => uri_encode_path(path_part),
      },
    };
    out.extend_from_slice(if new_path.is_empty() { b"/" } else { &new_path });
    out.push(b'\n');
    if let Some(start) = query_start {
      out.extend_from_slice(canonical_query(&path[start + 1 ..]).as_bytes());
    }
    out.push(b'\n');
    for (k, v) in headers {
      out.extend_from_slice(k);
      out.push(b':');
      out.extend_from_slice(v);
      out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(&signed_header_names(headers));
    out.push(b'\n');
    out.extend_from_slice(content_hash.as_bytes());
    out
  }

  /// `createSignature`.
  fn signature(&self, secret: &str, short_date: &str, string_to_sign: &str) -> String {
    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), short_date.as_bytes());
    let region_key = hmac_sha256(&date_key, self.region.as_bytes());
    let service_key = hmac_sha256(&region_key, self.service.as_bytes());
    let signing_key = hmac_sha256(&service_key, b"aws4_request");
    hex(&hmac_sha256(&signing_key, string_to_sign.as_bytes()))
  }

  /// `signEmptyPayload`.
  fn sign_empty_payload(&self, h: &mut HeaderMap) -> Result<(), &'static str> {
    h.set(CONTENT_SHA256, HASHED_EMPTY_STRING.as_bytes());
    self.sign(h, HASHED_EMPTY_STRING, crate::clock::wall_millis() / 1000)
  }

  /// `signUnsignedPayload`.
  fn sign_unsigned_payload(&self, h: &mut HeaderMap) -> Result<(), &'static str> {
    h.set(CONTENT_SHA256, UNSIGNED_PAYLOAD.as_bytes());
    self.sign(h, UNSIGNED_PAYLOAD, crate::clock::wall_millis() / 1000)
  }

  /// `SignerBaseImpl::sign` at `now`, in seconds since the epoch.
  fn sign(&self, h: &mut HeaderMap, content_hash: &str, now: u64) -> Result<(), &'static str> {
    if self.query_string.is_none() && !content_hash.is_empty() {
      h.set(CONTENT_SHA256, content_hash.as_bytes());
    }
    let credentials = self.credentials();
    // Without credentials, the request goes on as it is, as the AWS SDKs send it anonymously.
    let (Some(access_key_id), Some(secret)) =
      (&credentials.access_key_id, &credentials.secret_access_key)
    else {
      return Ok(());
    };
    let Some(method) = h.get(b":method").map(<[u8]>::to_vec) else {
      return Err("Message is missing :method header");
    };
    if h.get(b":path").is_none() {
      return Err("Message is missing :path header");
    }
    let (long_date, short_date) = dates(now);
    if self.query_string.is_none() {
      h.remove(b"authorization");
      h.remove(SECURITY_TOKEN);
      if let Some(token) = &credentials.session_token {
        h.set(SECURITY_TOKEN, token.as_bytes());
      }
      h.set(b"x-amz-date", long_date.as_bytes());
    }
    let headers = self.canonical_headers(h);
    let scope = format!("{short_date}/{}/{}/aws4_request", self.region, self.service);
    let credential = format!("{access_key_id}/{scope}");
    let path = h.get(b":path").unwrap_or_default().to_vec();
    let mut query = QueryParams::parse(&path);
    let path = match self.query_string {
      Some(expiration) => {
        query.add(b"X-Amz-Algorithm", ALGORITHM.as_bytes());
        query.add(b"X-Amz-Date", long_date.as_bytes());
        query.add(b"X-Amz-Expires", expiration.to_string().as_bytes());
        if let Some(token) = &credentials.session_token {
          query.add(AMZ_SECURITY_TOKEN, url_encode(token).as_bytes());
        }
        query.add(
          b"X-Amz-Credential",
          encode_query_component(credential.as_bytes()).as_bytes(),
        );
        query.add(
          b"X-Amz-SignedHeaders",
          encode_query_component(&signed_header_names(&headers)).as_bytes(),
        );
        let path = query.replace_query(&path);
        h.set_in_place(b":path", &path);
        path
      },
      None => path,
    };
    let content_hash = match content_hash {
      "" => HASHED_EMPTY_STRING,
      hash => hash,
    };
    let request = self.canonical_request(&method, &path, &headers, content_hash);
    let string_to_sign = format!(
      "{ALGORITHM}\n{long_date}\n{scope}\n{}",
      sha256_hex(&request)
    );
    let signature = self.signature(secret, &short_date, &string_to_sign);
    match self.query_string {
      Some(_) => {
        query.add(b"X-Amz-Signature", signature.as_bytes());
        h.set_in_place(b":path", &query.replace_query(&path));
      },
      None => {
        let authorization = format!(
          "{ALGORITHM} Credential={credential}, SignedHeaders={}, Signature={signature}",
          String::from_utf8_lossy(&signed_header_names(&headers))
        );
        h.set(b"authorization", authorization.as_bytes());
      },
    }
    Ok(())
  }
}

/// `joinCanonicalHeaderNames`.
fn signed_header_names(headers: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
  headers
    .keys()
    .map(Vec::as_slice)
    .collect::<Vec<_>>()
    .join(&b';')
}

/// The constraints of a `StringMatcher` of the headers to sign or not, as PGV reports them.
fn validate_matcher(field: &str, i: usize, m: &StringMatcherProto) -> Result<(), String> {
  let cause = |cause: String| {
    failed(embedded(
      "AwsRequestSigning",
      &format!("{field}[{i}]"),
      cause,
    ))
  };
  let short = |name: &str| {
    cause(invalid(
      "StringMatcher",
      name,
      "value length must be at least 1 characters",
    ))
  };
  match &m.match_pattern {
    None => Err(cause(
      "field: \"match_pattern\", reason: is required".to_string(),
    )),
    Some(MatchPattern::Prefix(s)) if s.is_empty() => Err(short("Prefix")),
    Some(MatchPattern::Suffix(s)) if s.is_empty() => Err(short("Suffix")),
    Some(MatchPattern::Contains(s)) if s.is_empty() => Err(short("Contains")),
    _ => Ok(()),
  }
}

struct Stats {
  signing_added: Counter,
  signing_failed: Counter,
  payload_signing_added: Counter,
  payload_signing_failed: Counter,
}

impl Stats {
  /// The counters `<prefix>aws_request_signing.*`.
  fn new(prefix: &str) -> Self {
    let counter = |name: &str| Counter::define(&format!("{prefix}aws_request_signing.{name}"));
    Self {
      signing_added: counter("signing_added"),
      signing_failed: counter("signing_failed"),
      payload_signing_added: counter("payload_signing_added"),
      payload_signing_failed: counter("payload_signing_failed"),
    }
  }
}

struct Config {
  signer: Signer,
  host_rewrite: String,
  unsigned_payload: bool,
  stats: Stats,
}

/// The constraints of an `AwsRequestSigning`, as PGV reports them.
fn validate(c: &AwsRequestSigning) -> Result<(), String> {
  const M: &str = "AwsRequestSigning";
  if c.service_name.is_empty() {
    return Err(failed(invalid(
      M,
      "ServiceName",
      "value length must be at least 1 characters",
    )));
  }
  for (i, m) in c.match_excluded_headers.iter().enumerate() {
    validate_matcher("MatchExcludedHeaders", i, m)?;
  }
  if let Some(q) = &c.query_string {
    let outside = q
      .expiration_time
      .as_ref()
      .is_some_and(|d| (d.seconds, d.nanos) < (1, 0) || (d.seconds, d.nanos) > (3600, 0));
    if outside {
      return Err(failed(embedded(
        M,
        "QueryString",
        invalid(
          "QueryString",
          "ExpirationTime",
          "value must be inside range [1s, 1h0m0s]",
        ),
      )));
    }
  }
  if let Some(p) = &c.credential_provider {
    if let Some(inline) = &p.inline_credential {
      let field = match (
        inline.access_key_id.is_empty(),
        inline.secret_access_key.is_empty(),
      ) {
        (true, _) => Some("AccessKeyId"),
        (_, true) => Some("SecretAccessKey"),
        _ => None,
      };
      if let Some(field) = field {
        return Err(failed(embedded(
          M,
          "CredentialProvider",
          embedded(
            "AwsCredentialProvider",
            "InlineCredential",
            invalid(
              "InlineCredentialProvider",
              field,
              "value length must be at least 1 characters",
            ),
          ),
        )));
      }
    }
  }
  for (i, m) in c.match_included_headers.iter().enumerate() {
    validate_matcher("MatchIncludedHeaders", i, m)?;
  }
  Ok(())
}

/// `createSigner` and the filter's configuration, with its counters under `stat_prefix`.
fn config(c: &AwsRequestSigning, stat_prefix: &str) -> Result<Config, String> {
  if c.signing_algorithm == SigningAlgorithm::AwsSigv4a as i32 {
    return Err(
      "aws_request_signing: signing_algorithm AWS_SIGV4A is not supported yet".to_string(),
    );
  }
  let file = c
    .credential_provider
    .as_ref()
    .and_then(|p| p.credentials_file_provider.clone())
    .unwrap_or_default();
  if file
    .credentials_data_source
    .as_ref()
    .is_some_and(|d| d.watched_directory.is_some())
  {
    return Err(
      "aws_request_signing: a credentials_data_source's watched_directory is not supported yet"
        .to_string(),
    );
  }
  let region = match c.region.as_str() {
    "" => default_region(&file).ok_or(MISSING_REGION)?,
    r => r.to_string(),
  };
  let providers = providers(c.credential_provider.as_ref())?;
  let matchers = |m: &[StringMatcherProto]| {
    m.iter()
      .map(StringMatcher::new)
      .collect::<Result<Vec<_>, _>>()
  };
  let included = matchers(&c.match_included_headers)?;
  // `defaultMatchers`: headers the proxy or a tracer may change are never signed.
  let mut excluded: Vec<StringMatcher> =
    ["x-forwarded-for", "x-forwarded-proto", "x-amzn-trace-id"]
      .iter()
      .map(|h| StringMatcher::Exact(h.to_string(), false))
      .collect();
  excluded.extend(matchers(&c.match_excluded_headers)?);
  if region.contains(['*', ',']) {
    return Err(
      "SigV4 region string cannot contain wildcards or commas. Region sets can be specified when \
       using signing_algorithm: AWS_SIGV4A."
        .to_string(),
    );
  }
  let service = c.service_name.clone();
  let normalize = !["s3", "s3-outposts", "s3-express"]
    .iter()
    .any(|s| service.eq_ignore_ascii_case(s));
  Ok(Config {
    signer: Signer {
      service,
      region,
      providers,
      excluded,
      included,
      query_string: c.query_string.as_ref().map(|q| {
        q.expiration_time
          .as_ref()
          .map_or(DEFAULT_EXPIRATION, |d| d.seconds as u64)
      }),
      normalize,
    },
    host_rewrite: c.host_rewrite.clone(),
    unsigned_payload: c.use_unsigned_payload,
    stats: Stats::new(stat_prefix),
  })
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = AwsRequestSigning::decode(config).map_err(|e| e.to_string())?;
  validate(&c)?;
  let prefix = format!("http.{}.", ctx.stat_prefix);
  Ok(Box::new(Factory(Arc::new(self::config(&c, &prefix)?))))
}

/// `AwsRequestSigningPerRoute`: a signer of the route's own, with its counters under the route's
/// `stat_prefix` in the server's scope.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = AwsRequestSigningPerRoute::decode(config).map_err(|e| e.to_string())?;
  if c.stat_prefix.is_empty() {
    return Err(failed(invalid(
      "AwsRequestSigningPerRoute",
      "StatPrefix",
      "value length must be at least 1 characters",
    )));
  }
  // A signing configuration that is not there is not validated, and is the default one.
  if let Some(signing) = &c.aws_request_signing {
    validate(signing).map_err(|e| {
      let cause = e
        .strip_prefix("Proto constraint validation failed (")
        .and_then(|c| c.strip_suffix(')'))
        .unwrap_or(&e);
      failed(embedded(
        "AwsRequestSigningPerRoute",
        "AwsRequestSigning",
        cause.to_string(),
      ))
    })?;
  }
  let signing = c.aws_request_signing.unwrap_or_default();
  Ok(Arc::new(self::config(&signing, &c.stat_prefix)?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      own: self.0.clone(),
      config: None,
    })
  }
}

struct Filter {
  own: Arc<Config>,
  /// The configuration of the stream, the route's if it has one, once its headers came.
  config: Option<Arc<Config>>,
}

impl Filter {
  /// `addSigningStats`.
  fn count(stats: &Stats, signed: &Result<(), &str>) {
    match signed {
      Ok(()) => stats.signing_added.inc(),
      Err(_) => stats.signing_failed.inc(),
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    let config = cb
      .route_config()
      .and_then(|c| c.downcast::<Config>().ok())
      .unwrap_or_else(|| self.own.clone());
    self.config = Some(config.clone());
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    if !config.host_rewrite.is_empty() {
      h.set_in_place(b":authority", config.host_rewrite.as_bytes());
    }
    if !config.unsigned_payload && !end_stream {
      return HeadersStatus::StopIteration;
    }
    let signed = match config.unsigned_payload {
      true => config.signer.sign_unsigned_payload(h),
      false => config.signer.sign_empty_payload(h),
    };
    Self::count(&config.stats, &signed);
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(config) = self.config.clone() else {
      return DataStatus::Continue;
    };
    if config.unsigned_payload {
      return DataStatus::Continue;
    }
    if !end_stream {
      return DataStatus::StopIterationAndBuffer;
    }
    let mut hash = digest::Context::new(&digest::SHA256);
    if !cb.received_buffered_body(Direction::Decode) {
      if let Some(buffered) = cb.body(BodyKind::BufferedRequest) {
        hash.update(buffered);
      }
    }
    if let Some(received) = cb.body(BodyKind::ReceivedRequest) {
      hash.update(received);
    }
    let hash = hex(hash.finish().as_ref());
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return DataStatus::Continue;
    };
    let signed = config
      .signer
      .sign(h, &hash, crate::clock::wall_millis() / 1000);
    Self::count(&config.stats, &signed);
    match signed {
      Ok(()) => config.stats.payload_signing_added.inc(),
      Err(_) => config.stats.payload_signing_failed.inc(),
    }
    DataStatus::Continue
  }
}

#[cfg(test)]
mod tests;
