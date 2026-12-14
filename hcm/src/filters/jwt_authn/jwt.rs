//! Envoy's JWT library (`source/common/jwt`): parsing a JWT and checking its claims.

use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{ListValue, Struct, Value};

/// `JwtVerify::Status`, numbered as Envoy numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
  Ok                   = 0,
  JwtMissed            = 1,
  JwtNotYetValid       = 2,
  JwtExpired           = 3,
  JwtBadFormat         = 4,
  JwtHeaderParseErrorBadBase64 = 5,
  JwtHeaderParseErrorBadJson = 6,
  JwtHeaderBadAlg      = 7,
  JwtHeaderNotImplementedAlg = 8,
  JwtHeaderBadKid      = 9,
  JwtPayloadParseErrorBadBase64 = 10,
  JwtPayloadParseErrorBadJson = 11,
  JwtPayloadParseErrorIssNotString = 12,
  JwtPayloadParseErrorSubNotString = 13,
  JwtPayloadParseErrorIatNotInteger = 14,
  JwtPayloadParseErrorIatOutOfRange = 15,
  JwtPayloadParseErrorNbfNotInteger = 16,
  JwtPayloadParseErrorNbfOutOfRange = 17,
  JwtPayloadParseErrorExpNotInteger = 18,
  JwtPayloadParseErrorExpOutOfRange = 19,
  JwtPayloadParseErrorJtiNotString = 20,
  JwtPayloadParseErrorAudNotString = 21,
  JwtSignatureParseErrorBadBase64 = 22,
  JwtEd25519SignatureWrongLength = 23,
  JwtUnknownIssuer     = 24,
  JwtAudienceNotAllowed = 25,
  JwtVerificationFail  = 26,
  JwksParseError       = 28,
  JwksNoKeys           = 29,
  JwksBadKeys          = 30,
  JwksNoValidKeys      = 31,
  JwksKidAlgMismatch   = 32,
  JwksRsaParseError    = 33,
  JwksEcXorYBadBase64  = 35,
  JwksEcParseError     = 36,
  JwksOctBadBase64     = 37,
  JwksOKPXBadBase64    = 38,
  JwksOKPXWrongLength  = 39,
  JwksFetchFail        = 40,
  JwksMissingKty       = 41,
  JwksBadKty           = 42,
  JwksNotImplementedKty = 43,
  JwksRSAKeyBadAlg     = 44,
  JwksRSAKeyMissingN   = 45,
  JwksRSAKeyBadN       = 46,
  JwksRSAKeyMissingE   = 47,
  JwksRSAKeyBadE       = 48,
  JwksECKeyBadAlg      = 49,
  JwksECKeyBadCrv      = 50,
  JwksECKeyAlgOrCrvUnsupported = 51,
  JwksECKeyAlgNotCompatibleWithCrv = 52,
  JwksECKeyMissingX    = 53,
  JwksECKeyBadX        = 54,
  JwksECKeyMissingY    = 55,
  JwksECKeyBadY        = 56,
  JwksHMACKeyBadAlg    = 57,
  JwksHMACKeyMissingK  = 58,
  JwksHMACKeyBadK      = 59,
  JwksOKPKeyBadAlg     = 60,
  JwksOKPKeyMissingCrv = 61,
  JwksOKPKeyBadCrv     = 62,
  JwksOKPKeyCrvUnsupported = 63,
  JwksOKPKeyMissingX   = 64,
  JwksOKPKeyBadX       = 65,
  JwtAlgorithmNotAllowed = 73,
}

impl Status {
  /// `getStatusString`.
  pub fn message(self) -> &'static str {
    match self {
      Self::Ok => "OK",
      Self::JwtMissed => "Jwt is missing",
      Self::JwtNotYetValid => "Jwt not yet valid",
      Self::JwtExpired => "Jwt is expired",
      Self::JwtBadFormat => {
        "Jwt is not in the form of Header.Payload.Signature with two dots and 3 sections"
      },
      Self::JwtHeaderParseErrorBadBase64 => "Jwt header is an invalid Base64url encoded",
      Self::JwtHeaderParseErrorBadJson => "Jwt header is an invalid JSON",
      Self::JwtHeaderBadAlg => "Jwt header [alg] field is required and must be a string",
      Self::JwtHeaderNotImplementedAlg => "Jwt header [alg] is not supported",
      Self::JwtHeaderBadKid => "Jwt header [kid] field is not a string",
      Self::JwtPayloadParseErrorBadBase64 => "Jwt payload is an invalid Base64url encoded",
      Self::JwtEd25519SignatureWrongLength => "Jwt ED25519 signature is wrong length",
      Self::JwtPayloadParseErrorBadJson => "Jwt payload is an invalid JSON",
      Self::JwtPayloadParseErrorIssNotString => "Jwt payload [iss] field is not a string",
      Self::JwtPayloadParseErrorSubNotString => "Jwt payload [sub] field is not a string",
      Self::JwtPayloadParseErrorIatNotInteger => "Jwt payload [iat] field is not an integer",
      Self::JwtPayloadParseErrorIatOutOfRange => {
        "Jwt payload [iat] field is not a positive 64 bit integer"
      },
      Self::JwtPayloadParseErrorNbfNotInteger => "Jwt payload [nbf] field is not an integer",
      Self::JwtPayloadParseErrorNbfOutOfRange => {
        "Jwt payload [nbf] field is not a positive 64 bit integer"
      },
      Self::JwtPayloadParseErrorExpNotInteger => "Jwt payload [exp] field is not an integer",
      Self::JwtPayloadParseErrorExpOutOfRange => {
        "Jwt payload [exp] field is not a positive 64 bit integer"
      },
      Self::JwtPayloadParseErrorJtiNotString => "Jwt payload [jti] field is not a string",
      Self::JwtPayloadParseErrorAudNotString => {
        "Jwt payload [aud] field is not a string or string list"
      },
      Self::JwtSignatureParseErrorBadBase64 => "Jwt signature is an invalid Base64url encoded",
      Self::JwtUnknownIssuer => "Jwt issuer is not configured",
      Self::JwtAudienceNotAllowed => "Audiences in Jwt are not allowed",
      Self::JwtVerificationFail => "Jwt verification fails",
      Self::JwksParseError => "Jwks is an invalid JSON",
      Self::JwksNoKeys => "Jwks does not have [keys] field",
      Self::JwksBadKeys => "[keys] in Jwks is not an array",
      Self::JwksNoValidKeys => "Jwks doesn't have any valid public key",
      Self::JwksKidAlgMismatch => "Jwks doesn't have key to match kid or alg from Jwt",
      Self::JwksRsaParseError => "Jwks RSA [n] or [e] field is missing or has a parse error",
      Self::JwksEcXorYBadBase64 => "Jwks EC [x] or [y] field is an invalid Base64.",
      Self::JwksEcParseError => "Jwks EC [x] and [y] fields have a parse error.",
      Self::JwksOctBadBase64 => "Jwks Oct key is an invalid Base64",
      Self::JwksOKPXBadBase64 => "Jwks OKP [x] field is an invalid Base64.",
      Self::JwksOKPXWrongLength => "Jwks OKP [x] field is wrong length.",
      Self::JwksFetchFail => "Jwks remote fetch is failed",
      Self::JwksMissingKty => "[kty] is missing in [keys]",
      Self::JwksBadKty => "[kty] is bad in [keys]",
      Self::JwksNotImplementedKty => "[kty] is not supported in [keys]",
      Self::JwksRSAKeyBadAlg => "[alg] is not started with [RS] or [PS] for an RSA key",
      Self::JwksRSAKeyMissingN => "[n] field is missing for a RSA key",
      Self::JwksRSAKeyBadN => "[n] field is not string for a RSA key",
      Self::JwksRSAKeyMissingE => "[e] field is missing for a RSA key",
      Self::JwksRSAKeyBadE => "[e] field is not string for a RSA key",
      Self::JwksECKeyBadAlg => "[alg] is not started with [ES] for an EC key",
      Self::JwksECKeyBadCrv => "[crv] field is not string for an EC key",
      Self::JwksECKeyAlgOrCrvUnsupported => "[crv] or [alg] field is not supported for an EC key",
      Self::JwksECKeyAlgNotCompatibleWithCrv => {
        "[crv] field specified is not compatible with [alg] for an EC key"
      },
      Self::JwksECKeyMissingX => "[x] field is missing for an EC key",
      Self::JwksECKeyBadX => "[x] field is not string for an EC key",
      Self::JwksECKeyMissingY => "[y] field is missing for an EC key",
      Self::JwksECKeyBadY => "[y] field is not string for an EC key",
      Self::JwksHMACKeyBadAlg => "[alg] does not start with [HS] for an HMAC key",
      Self::JwksHMACKeyMissingK => "[k] field is missing for an HMAC key",
      Self::JwksHMACKeyBadK => "[k] field is not string for an HMAC key",
      Self::JwksOKPKeyBadAlg => "[alg] is not [EdDSA] for an OKP key",
      Self::JwksOKPKeyMissingCrv => "[crv] field is missing for an OKP key",
      Self::JwksOKPKeyBadCrv => "[crv] field is not string for an OKP key",
      Self::JwksOKPKeyCrvUnsupported => "[crv] field is not supported for an OKP key",
      Self::JwksOKPKeyMissingX => "[x] field is missing for an OKP key",
      Self::JwksOKPKeyBadX => "[x] field is not string for an OKP key",
      Self::JwtAlgorithmNotAllowed => "Jwt algorithm is not allowed",
    }
  }
}

/// `kClockSkewInSecond`.
pub const CLOCK_SKEW_SECONDS: u64 = 60;

/// `absl::WebSafeBase64Unescape`: whitespace is skipped, and the data may end with no padding
/// or the exact padding, of `=` or `.`.
pub fn web_safe_base64_unescape(src: &[u8]) -> Option<Vec<u8>> {
  let value = |c: u8| match c {
    b'A' ..= b'Z' => Some(c - b'A'),
    b'a' ..= b'z' => Some(c - b'a' + 26),
    b'0' ..= b'9' => Some(c - b'0' + 52),
    b'-' => Some(62),
    b'_' => Some(63),
    _ => None,
  };
  let is_pad = |c: u8| c == b'=' || c == b'.';
  let mut out = Vec::with_capacity(src.len() / 4 * 3 + 2);
  let (mut acc, mut state, mut end) = (0u32, 0, src.len());
  for (i, &c) in src.iter().enumerate() {
    match value(c) {
      Some(v) => {
        acc = acc << 6 | u32::from(v);
        state += 1;
        if state == 4 {
          out.extend_from_slice(&acc.to_be_bytes()[1 ..]);
          (acc, state) = (0, 0);
        }
      },
      None if c.is_ascii_whitespace() || c == 0x0b => {},
      None if is_pad(c) => {
        end = i;
        break;
      },
      None => return None,
    }
  }
  let expected = match state {
    0 => 0,
    2 => {
      out.push((acc >> 4) as u8);
      2
    },
    3 => {
      out.extend_from_slice(&((acc >> 2) as u16).to_be_bytes());
      1
    },
    _ => return None,
  };
  let mut equals = 0;
  for &c in &src[end ..] {
    if is_pad(c) {
      equals += 1;
    } else if !(c.is_ascii_whitespace() || c == 0x0b) {
      return None;
    }
  }
  (equals == 0 || equals == expected).then_some(out)
}

/// `Protobuf::util::JsonStringToMessage` into a `Struct`.
pub fn parse_struct(json: &[u8]) -> Option<Struct> {
  match serde_json::from_slice(json).ok()? {
    serde_json::Value::Object(o) => Some(to_struct(o)),
    _ => None,
  }
}

fn to_struct(o: serde_json::Map<String, serde_json::Value>) -> Struct {
  crate::with(|s: &mut Struct| s.fields = o.into_iter().map(|(k, v)| (k, to_value(v))).collect())
}

fn to_value(v: serde_json::Value) -> Value {
  let kind = match v {
    serde_json::Value::Null => Kind::NullValue(0),
    serde_json::Value::Bool(b) => Kind::BoolValue(b),
    serde_json::Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or_default()),
    serde_json::Value::String(s) => Kind::StringValue(s),
    serde_json::Value::Array(a) => Kind::ListValue(crate::with(|l: &mut ListValue| {
      l.values = a.into_iter().map(to_value).collect();
    })),
    serde_json::Value::Object(o) => Kind::StructValue(to_struct(o)),
  };
  crate::metadata::value(kind)
}

/// `StructUtils::FindResult`, with what was found.
pub enum Found<T> {
  Ok(T),
  Missing,
  WrongType,
  OutOfRange,
}

/// `StructUtils::GetValueByPath`.
pub fn value_by_path<'a>(s: &'a Struct, path: &[&str]) -> Found<&'a Value> {
  let mut current = s;
  for (i, name) in path.iter().enumerate() {
    let Some(v) = current.fields.get(*name) else {
      return Found::Missing;
    };
    if i == path.len() - 1 {
      return Found::Ok(v);
    }
    match &v.kind {
      Some(Kind::StructValue(s)) => current = s,
      _ => return Found::WrongType,
    }
  }
  Found::Missing
}

/// `StructUtils::GetValue`: `name` is a path of names joined by `.`.
fn value<'a>(s: &'a Struct, name: &str) -> Found<&'a Value> {
  value_by_path(s, &name.split('.').collect::<Vec<_>>())
}

/// `StructUtils::GetString`.
pub fn get_string<'a>(s: &'a Struct, name: &str) -> Found<&'a str> {
  match value(s, name) {
    Found::Ok(Value {
      kind: Some(Kind::StringValue(v)),
      ..
    }) => Found::Ok(v),
    Found::Ok(_) | Found::WrongType => Found::WrongType,
    _ => Found::Missing,
  }
}

/// `StructUtils::GetString`, the string if it is one.
pub fn string_or_empty(s: &Struct, name: &str) -> String {
  match get_string(s, name) {
    Found::Ok(v) => v.to_string(),
    _ => String::new(),
  }
}

/// `StructUtils::GetUInt64`: a number, truncated, in `[0, 2^64)`.
fn get_u64(s: &Struct, name: &str) -> Found<u64> {
  match value(s, name) {
    Found::Ok(Value {
      kind: Some(Kind::NumberValue(n)),
      ..
    }) => {
      if *n < 0.0 || *n >= u64::MAX as f64 {
        Found::OutOfRange
      } else {
        Found::Ok(*n as u64)
      }
    },
    Found::Ok(_) | Found::WrongType => Found::WrongType,
    _ => Found::Missing,
  }
}

/// `StructUtils::GetStringList`: a string, or a list of strings.
fn get_string_list(s: &Struct, name: &str) -> Found<Vec<String>> {
  match value(s, name) {
    Found::Ok(Value {
      kind: Some(Kind::StringValue(v)),
      ..
    }) => Found::Ok(vec![v.clone()]),
    Found::Ok(Value {
      kind: Some(Kind::ListValue(l)),
      ..
    }) => {
      let mut out = Vec::new();
      for v in &l.values {
        match &v.kind {
          Some(Kind::StringValue(v)) => out.push(v.clone()),
          _ => return Found::WrongType,
        }
      }
      Found::Ok(out)
    },
    Found::Ok(_) | Found::WrongType => Found::WrongType,
    _ => Found::Missing,
  }
}

const ALGORITHMS: &[&str] = &[
  "ES256", "ES384", "ES512", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256",
  "PS384", "PS512", "EdDSA",
];

/// `JwtVerify::Jwt`.
#[derive(Debug, Clone, Default)]
pub struct Jwt {
  pub header_base64url: String,
  pub header: Struct,
  pub payload_base64url: String,
  pub payload: Struct,
  pub signature: Vec<u8>,
  pub alg: String,
  pub kid: String,
  pub x5t: String,
  pub x5t_s256: String,
  pub iss: String,
  pub sub: String,
  pub audiences: Vec<String>,
  pub nbf: u64,
  pub exp: u64,
}

impl Jwt {
  /// `Jwt::parseFromString`.
  pub fn parse(token: &[u8]) -> Result<Self, Status> {
    let parts: Vec<&[u8]> = token
      .split(|&c| c == b'.')
      .filter(|p| !p.is_empty())
      .collect();
    let [header, payload, signature] = parts[..] else {
      return Err(Status::JwtBadFormat);
    };
    let mut jwt = Self {
      header_base64url: String::from_utf8_lossy(header).into_owned(),
      ..Self::default()
    };
    let header_json =
      web_safe_base64_unescape(header).ok_or(Status::JwtHeaderParseErrorBadBase64)?;
    jwt.header = parse_struct(&header_json).ok_or(Status::JwtHeaderParseErrorBadJson)?;
    match get_string(&jwt.header, "alg") {
      Found::Ok(alg) => jwt.alg = alg.to_string(),
      _ => return Err(Status::JwtHeaderBadAlg),
    }
    if !ALGORITHMS.contains(&jwt.alg.as_str()) {
      return Err(Status::JwtHeaderNotImplementedAlg);
    }
    match get_string(&jwt.header, "kid") {
      Found::Ok(kid) => jwt.kid = kid.to_string(),
      Found::WrongType => return Err(Status::JwtHeaderBadKid),
      _ => {},
    }
    jwt.x5t_s256 = string_or_empty(&jwt.header, "x5t#S256");
    jwt.x5t = string_or_empty(&jwt.header, "x5t");
    jwt.payload_base64url = String::from_utf8_lossy(payload).into_owned();
    let payload_json =
      web_safe_base64_unescape(payload).ok_or(Status::JwtPayloadParseErrorBadBase64)?;
    jwt.payload = parse_struct(&payload_json).ok_or(Status::JwtPayloadParseErrorBadJson)?;
    let p = &jwt.payload;
    jwt.iss = string_claim(p, "iss", Status::JwtPayloadParseErrorIssNotString)?;
    jwt.sub = string_claim(p, "sub", Status::JwtPayloadParseErrorSubNotString)?;
    time_claim(
      p,
      "iat",
      Status::JwtPayloadParseErrorIatNotInteger,
      Status::JwtPayloadParseErrorIatOutOfRange,
    )?;
    jwt.nbf = time_claim(
      p,
      "nbf",
      Status::JwtPayloadParseErrorNbfNotInteger,
      Status::JwtPayloadParseErrorNbfOutOfRange,
    )?;
    jwt.exp = time_claim(
      p,
      "exp",
      Status::JwtPayloadParseErrorExpNotInteger,
      Status::JwtPayloadParseErrorExpOutOfRange,
    )?;
    string_claim(p, "jti", Status::JwtPayloadParseErrorJtiNotString)?;
    jwt.audiences = match get_string_list(p, "aud") {
      Found::Ok(a) => a,
      Found::WrongType => return Err(Status::JwtPayloadParseErrorAudNotString),
      _ => Vec::new(),
    };
    jwt.signature =
      web_safe_base64_unescape(signature).ok_or(Status::JwtSignatureParseErrorBadBase64)?;
    Ok(jwt)
  }

  /// `Jwt::verifyTimeConstraint`.
  pub fn verify_time(&self, now: u64, clock_skew: u64) -> Status {
    if now.saturating_add(clock_skew) < self.nbf {
      return Status::JwtNotYetValid;
    }
    if self.exp != 0 && now > self.exp.saturating_add(clock_skew) {
      return Status::JwtExpired;
    }
    Status::Ok
  }
}

fn string_claim(p: &Struct, name: &str, wrong: Status) -> Result<String, Status> {
  match get_string(p, name) {
    Found::Ok(v) => Ok(v.to_string()),
    Found::WrongType => Err(wrong),
    _ => Ok(String::new()),
  }
}

fn time_claim(p: &Struct, name: &str, wrong: Status, range: Status) -> Result<u64, Status> {
  match get_u64(p, name) {
    Found::Ok(v) => Ok(v),
    Found::WrongType => Err(wrong),
    Found::OutOfRange => Err(range),
    Found::Missing => Ok(0),
  }
}

/// `CheckAudience`: audiences match without an `http://` or `https://` scheme and a trailing `/`.
#[derive(Debug, Default)]
pub struct CheckAudience(std::collections::HashSet<String>);

fn sanitize_audience(aud: &str) -> &str {
  let aud = aud
    .strip_prefix("http://")
    .or_else(|| aud.strip_prefix("https://"))
    .unwrap_or(aud);
  aud.strip_suffix('/').unwrap_or(aud)
}

impl CheckAudience {
  pub fn new(audiences: &[String]) -> Self {
    Self(
      audiences
        .iter()
        .map(|a| sanitize_audience(a).to_string())
        .collect(),
    )
  }

  /// `CheckAudience::areAudiencesAllowed`.
  pub fn allows(&self, audiences: &[String]) -> bool {
    self.0.is_empty()
      || audiences
        .iter()
        .any(|a| self.0.contains(sanitize_audience(a)))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn b64(s: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
  }

  #[test]
  fn base64_follows_abseil() {
    let cases: &[(&str, Option<&[u8]>)] = &[
      ("", Some(b"")),
      ("YQ", Some(b"a")),
      ("YQ==", Some(b"a")),
      ("YQ..", Some(b"a")),
      ("YQ=", None),
      ("YWI", Some(b"ab")),
      ("YWI=", Some(b"ab")),
      ("YWI==", None),
      ("YWJj", Some(b"abc")),
      ("YWJj=", None),
      ("Y", None),
      (" Y W\nJ j ", Some(b"abc")),
      ("YQ== ", Some(b"a")),
      ("YQ==x", None),
      ("YQ=x", None),
      ("YW+j", None),
      ("YW/j", None),
      ("-_-_", Some(&[0xfb, 0xff, 0xbf])),
      // The bits after the last whole byte are not checked.
      ("YR", Some(b"a")),
      ("YQ\x00", None),
    ];
    for (input, want) in cases {
      assert_eq!(
        web_safe_base64_unescape(input.as_bytes()).as_deref(),
        *want,
        "{input:?}"
      );
    }
  }

  fn token(header: &str, payload: &str) -> String {
    format!(
      "{}.{}.{}",
      b64(header.as_bytes()),
      b64(payload.as_bytes()),
      b64(b"sig")
    )
  }

  #[test]
  fn a_token_is_parsed_into_its_claims() {
    let jwt = Jwt::parse(
      token(
        r#"{"alg":"RS256","kid":"k","x5t":"t","x5t#S256":"s"}"#,
        r#"{"iss":"i","sub":"s","aud":["a","b"],"nbf":1.9,"exp":20,"iat":3,"jti":"j"}"#,
      )
      .as_bytes(),
    )
    .unwrap();
    assert_eq!(
      (
        jwt.alg.as_str(),
        jwt.kid.as_str(),
        jwt.x5t.as_str(),
        jwt.x5t_s256.as_str()
      ),
      ("RS256", "k", "t", "s")
    );
    assert_eq!((jwt.iss.as_str(), jwt.sub.as_str()), ("i", "s"));
    assert_eq!(jwt.audiences, ["a", "b"]);
    assert_eq!((jwt.nbf, jwt.exp), (1, 20));
    assert_eq!(jwt.signature, b"sig");
    let one = Jwt::parse(token(r#"{"alg":"HS256"}"#, r#"{"aud":"a"}"#).as_bytes()).unwrap();
    assert_eq!(one.audiences, ["a"]);
  }

  #[test]
  fn malformed_tokens_have_their_status() {
    let sig = b64(b"sig");
    let header = b64(br#"{"alg":"RS256"}"#);
    let cases = [
      ("a.b".to_string(), Status::JwtBadFormat),
      ("a.b.c.d".to_string(), Status::JwtBadFormat),
      (
        format!("!.{header}.{sig}"),
        Status::JwtHeaderParseErrorBadBase64,
      ),
      (
        format!("{}.{header}.{sig}", b64(b"[1]")),
        Status::JwtHeaderParseErrorBadJson,
      ),
      (token(r#"{}"#, "{}"), Status::JwtHeaderBadAlg),
      (token(r#"{"alg":1}"#, "{}"), Status::JwtHeaderBadAlg),
      (
        token(r#"{"alg":"none"}"#, "{}"),
        Status::JwtHeaderNotImplementedAlg,
      ),
      (
        token(r#"{"alg":"RS256","kid":1}"#, "{}"),
        Status::JwtHeaderBadKid,
      ),
      (
        format!("{header}.!.{sig}"),
        Status::JwtPayloadParseErrorBadBase64,
      ),
      (
        format!("{header}.{}.{sig}", b64(b"{")),
        Status::JwtPayloadParseErrorBadJson,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"iss":1}"#),
        Status::JwtPayloadParseErrorIssNotString,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"sub":true}"#),
        Status::JwtPayloadParseErrorSubNotString,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"iat":"1"}"#),
        Status::JwtPayloadParseErrorIatNotInteger,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"iat":-1}"#),
        Status::JwtPayloadParseErrorIatOutOfRange,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"nbf":null}"#),
        Status::JwtPayloadParseErrorNbfNotInteger,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"nbf":1e20}"#),
        Status::JwtPayloadParseErrorNbfOutOfRange,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"exp":[]}"#),
        Status::JwtPayloadParseErrorExpNotInteger,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"exp":-0.5}"#),
        Status::JwtPayloadParseErrorExpOutOfRange,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"jti":2}"#),
        Status::JwtPayloadParseErrorJtiNotString,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"aud":["a",1]}"#),
        Status::JwtPayloadParseErrorAudNotString,
      ),
      (
        token(r#"{"alg":"RS256"}"#, r#"{"aud":{}}"#),
        Status::JwtPayloadParseErrorAudNotString,
      ),
      (
        format!("{header}.{}.!", b64(b"{}")),
        Status::JwtSignatureParseErrorBadBase64,
      ),
    ];
    for (t, want) in cases {
      assert_eq!(Jwt::parse(t.as_bytes()).unwrap_err(), want, "{t}");
    }
    // Empty sections are skipped, as `absl::SkipEmpty` does.
    let t = format!("{header}..{}...{sig}.", b64(b"{}"));
    assert!(Jwt::parse(t.as_bytes()).is_ok());
  }

  #[test]
  fn time_constraints_allow_the_clock_skew() {
    let jwt = Jwt {
      nbf: 100,
      exp: 200,
      ..Jwt::default()
    };
    assert_eq!(jwt.verify_time(39, 60), Status::JwtNotYetValid);
    assert_eq!(jwt.verify_time(40, 60), Status::Ok);
    assert_eq!(jwt.verify_time(260, 60), Status::Ok);
    assert_eq!(jwt.verify_time(261, 60), Status::JwtExpired);
    let forever = Jwt::default();
    assert_eq!(forever.verify_time(u64::MAX, 60), Status::Ok);
  }

  #[test]
  fn audiences_match_without_scheme_or_trailing_slash() {
    let check = CheckAudience::new(&["https://a.com/".to_string(), "b".to_string()]);
    let allows = |a: &[&str]| check.allows(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert!(allows(&["a.com"]));
    assert!(allows(&["http://a.com"]));
    assert!(allows(&["x", "b/"]));
    assert!(!allows(&["c"]));
    assert!(!allows(&[]));
    assert!(CheckAudience::new(&[]).allows(&[]));
    assert!(CheckAudience::new(&[String::new()]).allows(&[String::new()]));
  }

  #[test]
  fn claims_are_found_by_path() {
    let s = parse_struct(br#"{"a":{"b":"c"},"d":1}"#).unwrap();
    assert!(matches!(get_string(&s, "a.b"), Found::Ok("c")));
    assert!(matches!(get_string(&s, "d.e"), Found::WrongType));
    assert!(matches!(get_string(&s, "d"), Found::WrongType));
    assert!(matches!(get_string(&s, "a.x"), Found::Missing));
    assert!(matches!(value_by_path(&s, &[]), Found::Missing));
    assert!(parse_struct(b"[]").is_none());
    assert!(parse_struct(b"{,}").is_none());
  }
}
