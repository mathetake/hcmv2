//! Envoy's JWT library (`source/common/jwt`): a JWKS, and verifying a JWT's signature with it.

use super::jwt::{
  get_string,
  parse_struct,
  string_or_empty,
  web_safe_base64_unescape,
  Found,
  Jwt,
  Status,
};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::Struct;
use ring::signature;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
  P256,
  P384,
  /// A P-521 key, which can never verify a signature here.
  P521,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
  /// The modulus and exponent, big-endian, without leading zeros.
  Rsa {
    n: Vec<u8>,
    e: Vec<u8>,
  },
  /// The uncompressed point.
  Ec {
    curve: Curve,
    point: Vec<u8>,
  },
  Oct(Vec<u8>),
  Ed25519(Vec<u8>),
}

/// `Jwks::Pubkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pubkey {
  kid: String,
  alg: String,
  x5t: String,
  x5t_s256: String,
  key: Key,
}

/// `Jwks`: the valid keys of a JWKS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwks(Vec<Pubkey>);

impl Jwks {
  /// `Jwks::createFrom(.., Jwks::JWKS)`: the keys, or the status of the first key that is not
  /// valid when none is.
  pub fn parse(json: &[u8]) -> Result<Self, Status> {
    let s = parse_struct(json).ok_or(Status::JwksParseError)?;
    let Some(keys) = s.fields.get("keys") else {
      return Err(Status::JwksNoKeys);
    };
    let Some(Kind::ListValue(list)) = &keys.kind else {
      return Err(Status::JwksBadKeys);
    };
    let mut out = Vec::new();
    let mut first_error = None;
    for v in &list.values {
      let Some(Kind::StructValue(jwk)) = &v.kind else {
        continue;
      };
      match extract(jwk) {
        Ok(k) => {
          out.push(k);
          first_error = None;
        },
        Err(e) => {
          first_error.get_or_insert(e);
        },
      }
    }
    if out.is_empty() {
      return Err(first_error.unwrap_or(Status::JwksNoValidKeys));
    }
    Ok(Self(out))
  }
}

fn field(jwk: &Struct, name: &str, missing: Status, wrong: Status) -> Result<String, Status> {
  match get_string(jwk, name) {
    Found::Ok(v) => Ok(v.to_string()),
    Found::WrongType => Err(wrong),
    _ => Err(missing),
  }
}

/// `extractJwk`.
fn extract(jwk: &Struct) -> Result<Pubkey, Status> {
  let kty = field(jwk, "kty", Status::JwksMissingKty, Status::JwksBadKty)?;
  let alg = string_or_empty(jwk, "alg");
  let key = match kty.as_str() {
    "EC" => ec(jwk, &alg)?,
    "RSA" => rsa(jwk, &alg)?,
    "oct" => oct(jwk, &alg)?,
    "OKP" => okp(jwk, &alg)?,
    _ => return Err(Status::JwksNotImplementedKty),
  };
  Ok(Pubkey {
    kid: string_or_empty(jwk, "kid"),
    alg,
    x5t: string_or_empty(jwk, "x5t"),
    x5t_s256: string_or_empty(jwk, "x5t#S256"),
    key,
  })
}

/// A big number's bytes without leading zeros, as `BN_bin2bn` reads them.
fn trim(b: &[u8]) -> &[u8] {
  let start = b.iter().position(|&c| c != 0).unwrap_or(b.len());
  &b[start ..]
}

fn bits(n: &[u8]) -> usize {
  n.first()
    .map_or(0, |&f| (n.len() - 1) * 8 + (8 - f.leading_zeros() as usize))
}

/// `extractJwkFromJwkRSA`, where the key is checked as `RSA_check_key` checks a public key.
fn rsa(jwk: &Struct, alg: &str) -> Result<Key, Status> {
  if !alg.is_empty() && !alg.starts_with("RS") && !alg.starts_with("PS") {
    return Err(Status::JwksRSAKeyBadAlg);
  }
  let n = field(jwk, "n", Status::JwksRSAKeyMissingN, Status::JwksRSAKeyBadN)?;
  let e = field(jwk, "e", Status::JwksRSAKeyMissingE, Status::JwksRSAKeyBadE)?;
  let decode = |s: &str| web_safe_base64_unescape(s.as_bytes()).map(|b| trim(&b).to_vec());
  let (Some(n), Some(e)) = (decode(&n), decode(&e)) else {
    return Err(Status::JwksRsaParseError);
  };
  if e != [3] && e != [1, 0, 1] {
    return Err(Status::JwksRsaParseError);
  }
  let n_bits = bits(&n);
  if n.last().is_none_or(|l| l & 1 == 0) || n_bits > 16 * 1024 || n_bits <= 33 {
    return Err(Status::JwksRsaParseError);
  }
  Ok(Key::Rsa { n, e })
}

/// `extractJwkFromJwkEC`, where the point must be on the curve, as
/// `EC_KEY_set_public_key_affine_coordinates` requires.
fn ec(jwk: &Struct, alg: &str) -> Result<Key, Status> {
  if !alg.is_empty() && !alg.starts_with("ES") {
    return Err(Status::JwksECKeyBadAlg);
  }
  let crv = match get_string(jwk, "crv") {
    Found::Ok(c) => c.to_string(),
    Found::WrongType => return Err(Status::JwksECKeyBadCrv),
    _ => String::new(),
  };
  if !alg.is_empty()
    && !crv.is_empty()
    && !matches!(
      (alg, crv.as_str()),
      ("ES256", "P-256") | ("ES384", "P-384") | ("ES512", "P-521")
    )
  {
    return Err(Status::JwksECKeyAlgNotCompatibleWithCrv);
  }
  let curve = if alg == "ES256" || crv == "P-256" || (alg.is_empty() && crv.is_empty()) {
    Curve::P256
  } else if alg == "ES384" || crv == "P-384" {
    Curve::P384
  } else if alg == "ES512" || crv == "P-521" {
    Curve::P521
  } else {
    return Err(Status::JwksECKeyAlgOrCrvUnsupported);
  };
  let x = field(jwk, "x", Status::JwksECKeyMissingX, Status::JwksECKeyBadX)?;
  let y = field(jwk, "y", Status::JwksECKeyMissingY, Status::JwksECKeyBadY)?;
  let decode = |s: &str| web_safe_base64_unescape(s.as_bytes()).map(|b| trim(&b).to_vec());
  let (Some(x), Some(y)) = (decode(&x), decode(&y)) else {
    return Err(Status::JwksEcXorYBadBase64);
  };
  let len = match curve {
    Curve::P256 => 32,
    Curve::P384 => 48,
    Curve::P521 => 66,
  };
  if x.len() > len || y.len() > len {
    return Err(Status::JwksEcParseError);
  }
  let mut point = vec![4];
  for c in [&x, &y] {
    point.resize(point.len() + len - c.len(), 0);
    point.extend_from_slice(c);
  }
  if !on_curve(curve, &point) {
    return Err(Status::JwksEcParseError);
  }
  Ok(Key::Ec { curve, point })
}

/// Whether `point` is on the curve, as an ECDH peer key must be. A P-521 point is not checked.
fn on_curve(curve: Curve, point: &[u8]) -> bool {
  use ring::agreement;
  let alg = match curve {
    Curve::P256 => &agreement::ECDH_P256,
    Curve::P384 => &agreement::ECDH_P384,
    Curve::P521 => return true,
  };
  let rng = ring::rand::SystemRandom::new();
  let Ok(private) = agreement::EphemeralPrivateKey::generate(alg, &rng) else {
    return false;
  };
  agreement::agree_ephemeral(
    private,
    &agreement::UnparsedPublicKey::new(alg, point),
    |_| (),
  )
  .is_ok()
}

/// `extractJwkFromJwkOct`.
fn oct(jwk: &Struct, alg: &str) -> Result<Key, Status> {
  if !alg.is_empty() && !matches!(alg, "HS256" | "HS384" | "HS512") {
    return Err(Status::JwksHMACKeyBadAlg);
  }
  let k = field(
    jwk,
    "k",
    Status::JwksHMACKeyMissingK,
    Status::JwksHMACKeyBadK,
  )?;
  match web_safe_base64_unescape(k.as_bytes()) {
    Some(key) if !key.is_empty() => Ok(Key::Oct(key)),
    _ => Err(Status::JwksOctBadBase64),
  }
}

/// `extractJwkFromJwkOKP`.
fn okp(jwk: &Struct, alg: &str) -> Result<Key, Status> {
  if !alg.is_empty() && alg != "EdDSA" {
    return Err(Status::JwksOKPKeyBadAlg);
  }
  let crv = field(
    jwk,
    "crv",
    Status::JwksOKPKeyMissingCrv,
    Status::JwksOKPKeyBadCrv,
  )?;
  if crv != "Ed25519" {
    return Err(Status::JwksOKPKeyCrvUnsupported);
  }
  let x = field(jwk, "x", Status::JwksOKPKeyMissingX, Status::JwksOKPKeyBadX)?;
  match web_safe_base64_unescape(x.as_bytes()) {
    None => Err(Status::JwksOKPXBadBase64),
    Some(x) if x.len() != 32 => Err(Status::JwksOKPXWrongLength),
    Some(x) => Ok(Key::Ed25519(x)),
  }
}

/// `thumbprintMismatch`.
fn thumbprint_mismatch(jwt: &Jwt, k: &Pubkey) -> bool {
  if !jwt.x5t_s256.is_empty() && !k.x5t_s256.is_empty() {
    return jwt.x5t_s256 != k.x5t_s256;
  }
  if !jwt.x5t.is_empty() && !k.x5t.is_empty() {
    return jwt.x5t != k.x5t;
  }
  false
}

/// A DER `INTEGER` of a big-endian number.
fn der_integer(b: &[u8], out: &mut Vec<u8>) {
  let b = trim(b);
  let pad = b.first().is_none_or(|&f| f & 0x80 != 0);
  out.push(2);
  der_length(b.len() + usize::from(pad), out);
  if pad {
    out.push(0);
  }
  out.extend_from_slice(b);
}

fn der_length(len: usize, out: &mut Vec<u8>) {
  if len < 0x80 {
    out.push(len as u8);
    return;
  }
  let bytes = len.to_be_bytes();
  let bytes = trim(&bytes);
  out.push(0x80 | bytes.len() as u8);
  out.extend_from_slice(bytes);
}

/// `verifySignatureEC`: `r` and `s` are the two halves of the signature.
fn verify_ec(curve: Curve, point: &[u8], alg: &str, sig: &[u8], data: &[u8]) -> bool {
  let alg: &signature::EcdsaVerificationAlgorithm = match (curve, alg) {
    (Curve::P521, _) | (_, "ES512") => return false,
    (Curve::P256, "ES384") => &signature::ECDSA_P256_SHA384_ASN1,
    (Curve::P256, _) => &signature::ECDSA_P256_SHA256_ASN1,
    (Curve::P384, "ES384") => &signature::ECDSA_P384_SHA384_ASN1,
    (Curve::P384, _) => &signature::ECDSA_P384_SHA256_ASN1,
  };
  let half = sig.len() / 2;
  let mut ints = Vec::new();
  der_integer(&sig[.. half], &mut ints);
  der_integer(&sig[half .. 2 * half], &mut ints);
  let mut der = vec![0x30];
  der_length(ints.len(), &mut der);
  der.extend_from_slice(&ints);
  signature::UnparsedPublicKey::new(alg, point)
    .verify(data, &der)
    .is_ok()
}

/// `verifySignatureRSA` and `verifySignatureRSAPSS`.
fn verify_rsa(n: &[u8], e: &[u8], alg: &str, sig: &[u8], data: &[u8]) -> bool {
  let params: &signature::RsaParameters = match alg {
    "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
    "RS512" => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
    "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
    "PS512" => &signature::RSA_PSS_2048_8192_SHA512,
    a if a.starts_with("PS") => &signature::RSA_PSS_2048_8192_SHA256,
    a if a.starts_with("RS") => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
    _ => return false,
  };
  signature::RsaPublicKeyComponents { n, e }
    .verify(params, data, sig)
    .is_ok()
}

/// `verifySignatureOct`.
fn verify_oct(key: &[u8], alg: &str, sig: &[u8], data: &[u8]) -> bool {
  let alg = match alg {
    "HS384" => ring::hmac::HMAC_SHA384,
    "HS512" => ring::hmac::HMAC_SHA512,
    _ => ring::hmac::HMAC_SHA256,
  };
  ring::hmac::verify(&ring::hmac::Key::new(alg, key), data, sig).is_ok()
}

/// `verifyJwtWithoutTimeChecking`.
pub fn verify(jwt: &Jwt, jwks: &Jwks) -> Status {
  let data = format!("{}.{}", jwt.header_base64url, jwt.payload_base64url);
  let data = data.as_bytes();
  let by_x5t = crate::runtime::feature("envoy.reloadable_features.jwt_authn_select_key_by_x5t");
  let mut matched = false;
  for k in &jwks.0 {
    if !jwt.kid.is_empty() && !k.kid.is_empty() && k.kid != jwt.kid {
      continue;
    }
    if jwt.kid.is_empty() && thumbprint_mismatch(jwt, k) && by_x5t {
      continue;
    }
    if !k.alg.is_empty() && k.alg != jwt.alg {
      continue;
    }
    matched = true;
    let sig = &jwt.signature;
    let ok = match &k.key {
      Key::Ec { curve, point } => verify_ec(*curve, point, &jwt.alg, sig, data),
      Key::Rsa { n, e } => verify_rsa(n, e, &jwt.alg, sig, data),
      Key::Oct(key) => verify_oct(key, &jwt.alg, sig, data),
      Key::Ed25519(key) => {
        if sig.len() != 64 {
          return Status::JwtEd25519SignatureWrongLength;
        }
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
          .verify(data, sig)
          .is_ok()
      },
    };
    if ok {
      return Status::Ok;
    }
  }
  if matched {
    Status::JwtVerificationFail
  } else {
    Status::JwksKidAlgMismatch
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use base64::Engine;
  use ring::rand::SystemRandom;
  use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};

  pub fn b64(s: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
  }

  /// A 2048-bit RSA test key, as `RSAPrivateKey` DER.
  pub const RSA_DER: &[u8] = include_bytes!("testdata/rsa2048.der");

  pub fn rsa_pair() -> RsaKeyPair {
    RsaKeyPair::from_der(RSA_DER).unwrap()
  }

  /// The JWK of the public key of `rsa_pair`.
  pub fn rsa_jwk(extra: &str) -> String {
    let pair = rsa_pair();
    let c = pair.public().modulus_len();
    let public = signature::RsaPublicKeyComponents::<Vec<u8>>::from(pair.public());
    assert_eq!(public.n.len(), c);
    format!(
      r#"{{"kty":"RSA","n":"{}","e":"{}"{extra}}}"#,
      b64(&public.n),
      b64(&public.e)
    )
  }

  pub fn ec_pair(alg: &'static signature::EcdsaSigningAlgorithm) -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap()
  }

  pub fn ec_jwk(pair: &EcdsaKeyPair, extra: &str) -> String {
    let p = pair.public_key().as_ref();
    let len = (p.len() - 1) / 2;
    format!(
      r#"{{"kty":"EC","x":"{}","y":"{}"{extra}}}"#,
      b64(&p[1 .. 1 + len]),
      b64(&p[1 + len ..])
    )
  }

  pub fn ed_pair() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
  }

  /// A token of `header` and `payload` with `sign`'s signature.
  pub fn signed(header: &str, payload: &str, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let data = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let sig = sign(data.as_bytes());
    format!("{data}.{}", b64(&sig))
  }

  pub fn rsa_sign(alg: &'static dyn signature::RsaEncoding) -> impl Fn(&[u8]) -> Vec<u8> {
    move |data| {
      let pair = rsa_pair();
      let mut sig = vec![0; pair.public().modulus_len()];
      pair
        .sign(alg, &SystemRandom::new(), data, &mut sig)
        .unwrap();
      sig
    }
  }

  fn jwks(keys: &[String]) -> Jwks {
    Jwks::parse(format!(r#"{{"keys":[{}]}}"#, keys.join(",")).as_bytes()).unwrap()
  }

  fn check(header: &str, sign: impl Fn(&[u8]) -> Vec<u8>, keys: &Jwks) -> Status {
    let token = signed(header, "{}", sign);
    verify(&Jwt::parse(token.as_bytes()).unwrap(), keys)
  }

  #[test]
  fn rsa_signatures_verify() {
    let keys = jwks(&[rsa_jwk("")]);
    for (alg, enc) in [
      (
        "RS256",
        &signature::RSA_PKCS1_SHA256 as &dyn signature::RsaEncoding,
      ),
      ("RS384", &signature::RSA_PKCS1_SHA384),
      ("RS512", &signature::RSA_PKCS1_SHA512),
      ("PS256", &signature::RSA_PSS_SHA256),
      ("PS384", &signature::RSA_PSS_SHA384),
      ("PS512", &signature::RSA_PSS_SHA512),
    ] {
      let header = format!(r#"{{"alg":"{alg}"}}"#);
      assert_eq!(check(&header, rsa_sign(enc), &keys), Status::Ok, "{alg}");
    }
    let header = r#"{"alg":"RS384"}"#;
    assert_eq!(
      check(header, rsa_sign(&signature::RSA_PKCS1_SHA256), &keys),
      Status::JwtVerificationFail
    );
    // An RSA key verifies nothing for an EC algorithm.
    assert_eq!(
      check(r#"{"alg":"ES256"}"#, |_| vec![1; 64], &keys),
      Status::JwtVerificationFail
    );
  }

  #[test]
  fn ec_signatures_verify_with_halves_of_any_length() {
    let p256 = ec_pair(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
    let p384 = ec_pair(&signature::ECDSA_P384_SHA384_FIXED_SIGNING);
    let keys = jwks(&[ec_jwk(&p256, ""), ec_jwk(&p384, r#","crv":"P-384""#)]);
    fn sign(pair: &EcdsaKeyPair) -> impl Fn(&[u8]) -> Vec<u8> + '_ {
      move |d| {
        pair
          .sign(&SystemRandom::new(), d)
          .unwrap()
          .as_ref()
          .to_vec()
      }
    }
    assert_eq!(check(r#"{"alg":"ES256"}"#, sign(&p256), &keys), Status::Ok);
    assert_eq!(check(r#"{"alg":"ES384"}"#, sign(&p384), &keys), Status::Ok);
    // Halves with leading zeros, and an odd byte left over.
    let padded = |d: &[u8]| {
      let s = sign(&p256)(d);
      [&[0][..], &s[.. 32], &[0], &s[32 ..], &[9]].concat()
    };
    assert_eq!(check(r#"{"alg":"ES256"}"#, padded, &keys), Status::Ok);
    assert_eq!(
      check(r#"{"alg":"ES256"}"#, |_| vec![1], &keys),
      Status::JwtVerificationFail
    );
    // An ES384 signature with a P-256 key, made with `openssl dgst -sha384`.
    let mixed = jwks(&[r#"{"kty":"EC","x":"gG991nZbt-I17kKVIKB6I5tchNh9VRPqApEZDR4angk","y":"DrVSYDhxOb6KKJWNpg2MZ3DCRofGOEXMWLjC4_Z_I20"}"#.to_string()]);
    let token =
      "eyJhbGciOiJFUzM4NCJ9.e30.\
       f5N-cT5R4YHzax0FbpiSbkar0uRjryDGEPanapJ8j9DB1tYXZmey-Ncy_EHgmJOG_C12r55kxdXkx1XefKyhjA";
    assert_eq!(
      verify(&Jwt::parse(token.as_bytes()).unwrap(), &mixed),
      Status::Ok
    );
    assert_eq!(
      verify(
        &Jwt::parse(
          token
            .replace("eyJhbGciOiJFUzM4NCJ9", &b64(br#"{"alg":"ES256"}"#))
            .as_bytes()
        )
        .unwrap(),
        &mixed
      ),
      Status::JwtVerificationFail
    );
  }

  #[test]
  fn hmac_and_ed25519_signatures_verify() {
    let keys = jwks(&[format!(r#"{{"kty":"oct","k":"{}"}}"#, b64(b"secret"))]);
    for (alg, a) in [
      ("HS256", ring::hmac::HMAC_SHA256),
      ("HS384", ring::hmac::HMAC_SHA384),
      ("HS512", ring::hmac::HMAC_SHA512),
    ] {
      let sign = move |d: &[u8]| {
        ring::hmac::sign(&ring::hmac::Key::new(a, b"secret"), d)
          .as_ref()
          .to_vec()
      };
      let header = format!(r#"{{"alg":"{alg}"}}"#);
      assert_eq!(check(&header, sign, &keys), Status::Ok, "{alg}");
    }
    let ed = ed_pair();
    let jwk = format!(
      r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#,
      b64(ed.public_key().as_ref())
    );
    let keys = jwks(std::slice::from_ref(&jwk));
    let sign = |d: &[u8]| ed.sign(d).as_ref().to_vec();
    assert_eq!(check(r#"{"alg":"EdDSA"}"#, sign, &keys), Status::Ok);
    assert_eq!(
      check(r#"{"alg":"EdDSA"}"#, |_| vec![0; 64], &keys),
      Status::JwtVerificationFail
    );
    // A signature of the wrong length ends the search, though another key might match.
    let both = jwks(&[jwk, format!(r#"{{"kty":"oct","k":"{}"}}"#, b64(b"s"))]);
    assert_eq!(
      check(r#"{"alg":"HS256"}"#, |_| vec![0; 32], &both),
      Status::JwtEd25519SignatureWrongLength
    );
  }

  #[test]
  fn keys_are_selected_by_kid_alg_and_thumbprint() {
    let sign = |d: &[u8]| {
      ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"right"), d)
        .as_ref()
        .to_vec()
    };
    let key =
      |k: &str, extra: &str| format!(r#"{{"kty":"oct","k":"{}"{extra}}}"#, b64(k.as_bytes()));
    let keys = jwks(&[
      key("wrong", r#","kid":"a""#),
      key("right", r#","kid":"b","x5t":"t2""#),
    ]);
    assert_eq!(
      check(r#"{"alg":"HS256","kid":"b"}"#, sign, &keys),
      Status::Ok
    );
    assert_eq!(
      check(r#"{"alg":"HS256","kid":"a"}"#, sign, &keys),
      Status::JwtVerificationFail
    );
    assert_eq!(
      check(r#"{"alg":"HS256","kid":"c"}"#, sign, &keys),
      Status::JwksKidAlgMismatch
    );
    assert_eq!(check(r#"{"alg":"HS256"}"#, sign, &keys), Status::Ok);
    let thumbprinted = jwks(&[
      key("right", r#","x5t":"t2""#),
      key("wrong", r#","x5t":"t1","x5t#S256":"s1""#),
    ]);
    assert_eq!(
      check(r#"{"alg":"HS256","x5t":"t1"}"#, sign, &thumbprinted),
      Status::JwtVerificationFail
    );
    assert_eq!(
      check(
        r#"{"alg":"HS256","x5t#S256":"s2","x5t":"t2"}"#,
        sign,
        &thumbprinted
      ),
      Status::Ok
    );
    // The SHA-256 thumbprint goes first.
    let thumbprinted = jwks(&[
      key("wrong", r#","x5t#S256":"s1""#),
      key("right", r#","x5t#S256":"s2""#),
    ]);
    assert_eq!(
      check(r#"{"alg":"HS256","x5t#S256":"s2"}"#, sign, &thumbprinted),
      Status::Ok
    );
    let algs = jwks(&[key("right", r#","alg":"HS384""#)]);
    assert_eq!(
      check(r#"{"alg":"HS256"}"#, sign, &algs),
      Status::JwksKidAlgMismatch
    );
  }

  fn status(jwks: &str) -> Status {
    Jwks::parse(jwks.as_bytes()).unwrap_err()
  }

  #[test]
  fn malformed_jwks_have_their_status() {
    let ec = |extra: &str| format!(r#"{{"keys":[{{"kty":"EC"{extra}}}]}}"#);
    let p256 = ec_pair(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
    let good = ec_jwk(&p256, "");
    let xy = &good[good.find(",\"x\"").unwrap() .. good.len() - 1];
    let cases = [
      ("{".to_string(), Status::JwksParseError),
      ("{}".to_string(), Status::JwksNoKeys),
      (r#"{"keys":{}}"#.to_string(), Status::JwksBadKeys),
      (r#"{"keys":[1]}"#.to_string(), Status::JwksNoValidKeys),
      (r#"{"keys":[{}]}"#.to_string(), Status::JwksMissingKty),
      (r#"{"keys":[{"kty":1}]}"#.to_string(), Status::JwksBadKty),
      (
        r#"{"keys":[{"kty":"x"}]}"#.to_string(),
        Status::JwksNotImplementedKty,
      ),
      (
        r#"{"keys":[{"kty":"RSA","alg":"ES256"}]}"#.to_string(),
        Status::JwksRSAKeyBadAlg,
      ),
      (
        r#"{"keys":[{"kty":"RSA"}]}"#.to_string(),
        Status::JwksRSAKeyMissingN,
      ),
      (
        r#"{"keys":[{"kty":"RSA","n":1}]}"#.to_string(),
        Status::JwksRSAKeyBadN,
      ),
      (
        r#"{"keys":[{"kty":"RSA","n":"AQAB"}]}"#.to_string(),
        Status::JwksRSAKeyMissingE,
      ),
      (
        r#"{"keys":[{"kty":"RSA","n":"AQAB","e":1}]}"#.to_string(),
        Status::JwksRSAKeyBadE,
      ),
      (
        r#"{"keys":[{"kty":"RSA","n":"!","e":"AQAB"}]}"#.to_string(),
        Status::JwksRsaParseError,
      ),
      // Too small, an even modulus and an exponent other than 3 or 65537.
      (
        r#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#.to_string(),
        Status::JwksRsaParseError,
      ),
      (
        format!(
          r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"AQAB"}}]}}"#,
          b64(&[2; 64])
        ),
        Status::JwksRsaParseError,
      ),
      (
        format!(
          r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"BQ"}}]}}"#,
          b64(&[3; 64])
        ),
        Status::JwksRsaParseError,
      ),
      (ec(r#","alg":"RS256""#), Status::JwksECKeyBadAlg),
      (ec(r#","crv":1"#), Status::JwksECKeyBadCrv),
      (
        ec(r#","alg":"ES256","crv":"P-384""#),
        Status::JwksECKeyAlgNotCompatibleWithCrv,
      ),
      (ec(r#","crv":"P-1""#), Status::JwksECKeyAlgOrCrvUnsupported),
      (ec(r#","alg":"ES1""#), Status::JwksECKeyAlgOrCrvUnsupported),
      (ec(""), Status::JwksECKeyMissingX),
      (ec(r#","x":1"#), Status::JwksECKeyBadX),
      (ec(r#","x":"AA""#), Status::JwksECKeyMissingY),
      (ec(r#","x":"AA","y":1"#), Status::JwksECKeyBadY),
      (ec(r#","x":"!","y":"AA""#), Status::JwksEcXorYBadBase64),
      (ec(r#","x":"AA","y":"AA""#), Status::JwksEcParseError),
      (
        ec(&format!(r#","x":"{}","y":"AA""#, b64(&[1; 33]))),
        Status::JwksEcParseError,
      ),
      // A P-256 point is not on P-384.
      (
        ec(&format!(r#","crv":"P-384"{xy}"#)),
        Status::JwksEcParseError,
      ),
      (
        r#"{"keys":[{"kty":"oct","alg":"RS256"}]}"#.to_string(),
        Status::JwksHMACKeyBadAlg,
      ),
      (
        r#"{"keys":[{"kty":"oct"}]}"#.to_string(),
        Status::JwksHMACKeyMissingK,
      ),
      (
        r#"{"keys":[{"kty":"oct","k":1}]}"#.to_string(),
        Status::JwksHMACKeyBadK,
      ),
      (
        r#"{"keys":[{"kty":"oct","k":""}]}"#.to_string(),
        Status::JwksOctBadBase64,
      ),
      (
        r#"{"keys":[{"kty":"oct","k":"!"}]}"#.to_string(),
        Status::JwksOctBadBase64,
      ),
      (
        r#"{"keys":[{"kty":"OKP","alg":"ES256"}]}"#.to_string(),
        Status::JwksOKPKeyBadAlg,
      ),
      (
        r#"{"keys":[{"kty":"OKP"}]}"#.to_string(),
        Status::JwksOKPKeyMissingCrv,
      ),
      (
        r#"{"keys":[{"kty":"OKP","crv":1}]}"#.to_string(),
        Status::JwksOKPKeyBadCrv,
      ),
      (
        r#"{"keys":[{"kty":"OKP","crv":"X25519"}]}"#.to_string(),
        Status::JwksOKPKeyCrvUnsupported,
      ),
      (
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519"}]}"#.to_string(),
        Status::JwksOKPKeyMissingX,
      ),
      (
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":1}]}"#.to_string(),
        Status::JwksOKPKeyBadX,
      ),
      (
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"!"}]}"#.to_string(),
        Status::JwksOKPXBadBase64,
      ),
      (
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA"}]}"#.to_string(),
        Status::JwksOKPXWrongLength,
      ),
      // The first failure is kept when no key is valid.
      (
        r#"{"keys":[{"kty":"oct"},{"kty":"x"}]}"#.to_string(),
        Status::JwksHMACKeyMissingK,
      ),
    ];
    for (jwks, want) in cases {
      assert_eq!(status(&jwks), want, "{jwks}");
    }
    let mixed = format!(r#"{{"keys":[{{"kty":"x"}},{good},2]}}"#);
    assert_eq!(Jwks::parse(mixed.as_bytes()).unwrap().0.len(), 1);
    // A key with neither `alg` nor `crv` is P-256, and coordinates may have leading zeros.
    let x = &p256.public_key().as_ref()[1 .. 33];
    let y = &p256.public_key().as_ref()[33 ..];
    let zeros = format!(
      r#"{{"keys":[{{"kty":"EC","x":"{}","y":"{}"}}]}}"#,
      b64(&[&[0, 0], x].concat()),
      b64(y)
    );
    assert!(Jwks::parse(zeros.as_bytes()).is_ok());
    let p521 = r#"{"keys":[{"kty":"EC","crv":"P-521","x":"AA","y":"AA"}]}"#;
    let p521 = Jwks::parse(p521.as_bytes()).unwrap();
    // But it verifies nothing, nor does any ES512 signature.
    let any = |_: &[u8]| vec![1; 132];
    assert_eq!(
      check(r#"{"alg":"ES512"}"#, any, &p521),
      Status::JwtVerificationFail
    );
    let p256 = jwks(&[ec_jwk(&p256, "")]);
    assert_eq!(
      check(r#"{"alg":"ES512"}"#, any, &p256),
      Status::JwtVerificationFail
    );
    // A modulus of up to 16384 bits.
    let rsa = |n: &[u8]| {
      format!(
        r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"AQAB"}}]}}"#,
        b64(n)
      )
    };
    let mut n = vec![0xff; 2048];
    assert!(Jwks::parse(rsa(&n).as_bytes()).is_ok());
    n.insert(0, 1);
    assert_eq!(
      Jwks::parse(rsa(&n).as_bytes()).err(),
      Some(Status::JwksRsaParseError)
    );
    // And more than 33.
    assert!(Jwks::parse(rsa(&[3, 0, 0, 0, 1]).as_bytes()).is_ok());
    assert_eq!(
      Jwks::parse(rsa(&[1, 0, 0, 0, 1]).as_bytes()).err(),
      Some(Status::JwksRsaParseError)
    );
  }
}
