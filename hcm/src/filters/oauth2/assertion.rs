//! `ClientAssertion`: the signed JWT a `PRIVATE_KEY_JWT` client authenticates with (RFC 7523),
//! from a private key in PEM as BoringSSL's `PEM_read_bio_PrivateKey` reads it.

use crate::der::{element, next, INTEGER, NULL, OCTET_STRING, OID, SEQUENCE};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, RsaKeyPair};

/// `PrivateKeyJwtConfig.SigningAlgorithm`, less `ES512`, as ring signs with no P-521 key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Algorithm {
  Rs256,
  Rs384,
  Rs512,
  Es256,
  Es384,
}

impl Algorithm {
  pub(super) fn name(self) -> &'static str {
    match self {
      Self::Rs256 => "RS256",
      Self::Rs384 => "RS384",
      Self::Rs512 => "RS512",
      Self::Es256 => "ES256",
      Self::Es384 => "ES384",
    }
  }

  fn rsa(self) -> bool {
    matches!(self, Self::Rs256 | Self::Rs384 | Self::Rs512)
  }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Curve {
  P256,
  P384,
  /// A curve BoringSSL has and ring has not, such as P-521.
  Other,
}

/// A private key `EVP_PKEY` holds.
#[derive(Debug, PartialEq)]
enum Key {
  /// The DER `RSAPrivateKey`.
  Rsa(Vec<u8>),
  /// The curve, the private scalar and, when the key has it, the uncompressed public point.
  Ec {
    curve: Curve,
    private: Vec<u8>,
    public: Option<Vec<u8>>,
  },
  /// A key of another type, such as an Ed25519 key.
  Other,
}

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
/// The explicit `[0]` and `[1]` of an `ECPrivateKey`.
const PARAMETERS: u8 = 0xa0;
const PUBLIC_KEY: u8 = 0xa1;

/// `ClientAssertion::create`: the JWT that `client_id` signs with `pem` for `audience`, made at
/// `now` seconds after the epoch to last `lifetime` seconds, with `jti` as its ID and `kid`, when
/// it is not empty, as the ID of its key.
#[allow(clippy::too_many_arguments)]
pub(super) fn create(
  client_id: &str,
  audience: &str,
  pem: &[u8],
  algorithm: Algorithm,
  lifetime: u64,
  now: u64,
  jti: &str,
  kid: &[u8],
) -> Result<String, String> {
  let key = private_key(pem)
    .ok_or_else(|| "Failed to parse private key PEM for JWT signing".to_string())?;
  let name = algorithm.name();
  match (&key, algorithm.rsa()) {
    (Key::Rsa(_), true) | (Key::Ec { .. }, false) => {},
    (_, true) => {
      return Err(format!(
        "signing algorithm {name} requires an RSA private key"
      ))
    },
    (_, false) => {
      return Err(format!(
        "signing algorithm {name} requires an EC private key"
      ))
    },
  }
  let mut header = format!(r#"{{"alg":"{name}","typ":"JWT""#).into_bytes();
  if !kid.is_empty() {
    header.extend_from_slice(br#","kid":"#);
    crate::format::json::quote(kid, &mut header);
  }
  header.push(b'}');
  let mut payload = Vec::new();
  let mut claim = |name: &str, value: &[u8]| {
    payload.push(if payload.is_empty() { b'{' } else { b',' });
    payload.extend_from_slice(format!("\"{name}\":").as_bytes());
    crate::format::json::quote(value, &mut payload);
  };
  claim("iss", client_id.as_bytes());
  claim("sub", client_id.as_bytes());
  claim("aud", audience.as_bytes());
  payload.extend_from_slice(
    format!(
      r#","exp":{},"iat":{now},"nbf":{now},"jti":"#,
      now.saturating_add(lifetime)
    )
    .as_bytes(),
  );
  crate::format::json::quote(jti.as_bytes(), &mut payload);
  payload.push(b'}');
  let encode = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
  let signing_input = format!("{}.{}", encode(&header), encode(&payload));
  let signature = sign(&key, algorithm, signing_input.as_bytes())
    .map_err(|e| format!("Failed to sign JWT assertion: {e}"))?;
  Ok(format!("{signing_input}.{}", encode(&signature)))
}

/// The signature of `text`: RSA PKCS #1 v1.5, or ECDSA as `r || s` (RFC 7518 Section 3.4).
fn sign(key: &Key, algorithm: Algorithm, text: &[u8]) -> Result<Vec<u8>, String> {
  let rng = SystemRandom::new();
  match key {
    Key::Rsa(der) => {
      let bits = rsa_bits(der).unwrap_or(0);
      let pair = RsaKeyPair::from_der(der).map_err(|_| {
        format!("HCM v2 signs with RSA keys of 2048 to 4096 bits, not with one of {bits}")
      })?;
      let padding: &'static dyn signature::RsaEncoding = match algorithm {
        Algorithm::Rs256 => &signature::RSA_PKCS1_SHA256,
        Algorithm::Rs384 => &signature::RSA_PKCS1_SHA384,
        _ => &signature::RSA_PKCS1_SHA512,
      };
      let mut out = vec![0; pair.public().modulus_len()];
      pair
        .sign(padding, &rng, text, &mut out)
        .map_err(|_| "the RSA key did not sign".to_string())?;
      Ok(out)
    },
    Key::Ec {
      curve,
      private,
      public,
    } => {
      let (signing, size): (&'static signature::EcdsaSigningAlgorithm, usize) =
        match (curve, algorithm) {
          (Curve::P256, Algorithm::Es256) => (&signature::ECDSA_P256_SHA256_FIXED_SIGNING, 32),
          (Curve::P384, Algorithm::Es384) => (&signature::ECDSA_P384_SHA384_FIXED_SIGNING, 48),
          _ => {
            return Err(format!(
              "HCM v2 signs {} with a key of the curve the algorithm names only",
              algorithm.name()
            ))
          },
        };
      let Some(public) = public else {
        return Err("HCM v2 signs with an EC key that has its public key only".to_string());
      };
      // The scalar at the size of the curve's order, as `EC_KEY_parse_private_key` takes it
      // shorter.
      let mut scalar = vec![0; size.saturating_sub(private.len())];
      scalar.extend_from_slice(private);
      let pair = EcdsaKeyPair::from_private_key_and_public_key(signing, &scalar, public, &rng)
        .map_err(|_| "the EC key is not valid".to_string())?;
      pair
        .sign(&rng, text)
        .map(|s| s.as_ref().to_vec())
        .map_err(|_| "the EC key did not sign".to_string())
    },
    Key::Other => Err("the key signs no digest".to_string()),
  }
}

/// The size of an `RSAPrivateKey`'s modulus in bits.
fn rsa_bits(der: &[u8]) -> Option<usize> {
  let (rsa, _) = element(der, SEQUENCE)?;
  let (_, rest) = element(rsa, INTEGER)?;
  let (n, _) = element(rest, INTEGER)?;
  let n = &n[n.iter().position(|b| *b != 0)? ..];
  Some(n.len() * 8 - n[0].leading_zeros() as usize)
}

/// `PEM_read_bio_PrivateKey` with no password: the key of the first PEM block that is one of a
/// private key, skipping the blocks of other things.
fn private_key(pem: &[u8]) -> Option<Key> {
  let text = std::str::from_utf8(pem).ok()?;
  let mut rest = text;
  loop {
    let begin = rest.find("-----BEGIN ")?;
    let after = &rest[begin + "-----BEGIN ".len() ..];
    let label_end = after.find("-----")?;
    let label = &after[.. label_end];
    let body = &after[label_end + "-----".len() ..];
    let end_marker = format!("-----END {label}-----");
    let end = body.find(&end_marker)?;
    rest = &body[end + end_marker.len() ..];
    let kind = match label {
      "PRIVATE KEY" => Kind::Pkcs8,
      "RSA PRIVATE KEY" => Kind::Rsa,
      "EC PRIVATE KEY" => Kind::Ec,
      // A key that needs a password, or of a type BoringSSL reads but signs no JWT with.
      "ENCRYPTED PRIVATE KEY" => return None,
      "DSA PRIVATE KEY" => Kind::Dsa,
      _ => continue,
    };
    let der = pem_body(&body[.. end])?;
    return match kind {
      Kind::Pkcs8 => pkcs8(&der),
      Kind::Rsa => rsa_private_key(&der).map(|()| Key::Rsa(der)),
      Kind::Ec => ec_private_key(&der, None),
      Kind::Dsa => Some(Key::Other),
    };
  }
}

enum Kind {
  Pkcs8,
  Rsa,
  Ec,
  Dsa,
}

/// The DER of a PEM block's lines, which have no encryption.
fn pem_body(body: &str) -> Option<Vec<u8>> {
  let mut b64 = String::new();
  for line in body.lines() {
    if line.contains(':') {
      // A header of the legacy encryption: the key needs a password.
      if line.contains("ENCRYPTED") {
        return None;
      }
      continue;
    }
    b64.extend(line.chars().filter(|c| !c.is_ascii_whitespace()));
  }
  base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// `EVP_parse_private_key`: a `PrivateKeyInfo` of version 0, whose attributes are skipped.
fn pkcs8(der: &[u8]) -> Option<Key> {
  let (info, _) = element(der, SEQUENCE)?;
  let (version, rest) = element(info, INTEGER)?;
  if version != [0] {
    return None;
  }
  let (algorithm, rest) = element(rest, SEQUENCE)?;
  let (key, _) = element(rest, OCTET_STRING)?;
  let (oid, params) = element(algorithm, OID)?;
  match oid {
    RSA => {
      let (null, rest) = element(params, NULL)?;
      if !null.is_empty() || !rest.is_empty() {
        return None;
      }
      rsa_private_key(key)?;
      Some(Key::Rsa(key.to_vec()))
    },
    EC => {
      let (curve, rest) = element(params, OID)?;
      if !rest.is_empty() {
        return None;
      }
      ec_private_key(key, Some(named_curve(curve)?))
    },
    ED25519 if params.is_empty() => {
      let (seed, rest) = element(key, OCTET_STRING)?;
      (seed.len() == 32 && rest.is_empty()).then_some(Key::Other)
    },
    _ => None,
  }
}

fn named_curve(oid: &[u8]) -> Option<Curve> {
  match oid {
    P256 => Some(Curve::P256),
    P384 => Some(Curve::P384),
    P521 => Some(Curve::Other),
    _ => None,
  }
}

/// That `der` is an `RSAPrivateKey` of two primes, all of it.
fn rsa_private_key(der: &[u8]) -> Option<()> {
  let (rsa, rest) = element(der, SEQUENCE)?;
  if !rest.is_empty() {
    return None;
  }
  let (version, mut fields) = element(rsa, INTEGER)?;
  if version != [0] {
    return None;
  }
  for _ in 0 .. 8 {
    fields = element(fields, INTEGER)?.1;
  }
  fields.is_empty().then_some(())
}

/// `EC_KEY_parse_private_key`: an `ECPrivateKey` of the curve `curve`, or of the one its
/// parameters name.
fn ec_private_key(der: &[u8], curve: Option<Curve>) -> Option<Key> {
  let (ec, _) = element(der, SEQUENCE)?;
  let (version, rest) = element(ec, INTEGER)?;
  if version != [1] {
    return None;
  }
  let (private, mut rest) = element(rest, OCTET_STRING)?;
  let mut named = None;
  let mut public = None;
  while let Some((e, after)) = next(rest) {
    match e.tag {
      PARAMETERS => {
        let (oid, end) = element(e.contents, OID)?;
        if !end.is_empty() {
          return None;
        }
        named = Some(named_curve(oid)?);
      },
      PUBLIC_KEY => {
        let (bits, end) = element(e.contents, crate::der::BIT_STRING)?;
        let (&unused, point) = bits.split_first()?;
        if unused != 0 || !end.is_empty() {
          return None;
        }
        public = Some(point.to_vec());
      },
      _ => return None,
    }
    rest = after;
  }
  let curve = match (curve, named) {
    (Some(a), Some(b)) if a != b => return None,
    (Some(c), _) | (None, Some(c)) => c,
    (None, None) => return None,
  };
  if private.is_empty() {
    return None;
  }
  Some(Key::Ec {
    curve,
    private: private.to_vec(),
    public,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use ring::signature::{KeyPair, UnparsedPublicKey};

  /// The JWT authentication filter's 2048-bit RSA test key, as `RSAPrivateKey` DER.
  const RSA_DER: &[u8] = include_bytes!("../jwt_authn/testdata/rsa2048.der");

  fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
      .as_bytes()
      .chunks(64)
      .map(|c| std::str::from_utf8(c).unwrap())
      .collect();
    format!(
      "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
      lines.join("\n")
    )
    .into_bytes()
  }

  fn ec_pkcs8(alg: &'static signature::EcdsaSigningAlgorithm) -> (Vec<u8>, EcdsaKeyPair) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
    (pkcs8.as_ref().to_vec(), pair)
  }

  /// The `ECPrivateKey` inside a PKCS #8 key that ring made, which has no parameters.
  fn sec1(pkcs8: &[u8]) -> Vec<u8> {
    let (info, _) = element(pkcs8, SEQUENCE).unwrap();
    let (_, rest) = element(info, INTEGER).unwrap();
    let (_, rest) = element(rest, SEQUENCE).unwrap();
    element(rest, OCTET_STRING).unwrap().0.to_vec()
  }

  /// `key` with `[0]` parameters that name `curve`, as OpenSSL writes an `EC PRIVATE KEY`.
  fn with_parameters(key: &[u8], curve: &[u8]) -> Vec<u8> {
    let tlv = |tag: u8, contents: &[u8]| {
      let len = contents.len();
      let header = match len {
        0 ..= 0x7f => vec![tag, len as u8],
        0x80 ..= 0xff => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
      };
      [&header[..], contents].concat()
    };
    let (ec, _) = element(key, SEQUENCE).unwrap();
    let (version, rest) = next(ec).unwrap();
    let (private, rest) = next(rest).unwrap();
    let contents = [
      version.encoding,
      private.encoding,
      &tlv(PARAMETERS, &tlv(OID, curve)),
      rest,
    ]
    .concat();
    tlv(SEQUENCE, &contents)
  }

  fn parts(jwt: &str) -> (String, String, Vec<u8>) {
    let decode = |s: &str| {
      base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
    };
    let mut it = jwt.split('.');
    let header = String::from_utf8(decode(it.next().unwrap())).unwrap();
    let payload = String::from_utf8(decode(it.next().unwrap())).unwrap();
    let signature = decode(it.next().unwrap());
    assert!(it.next().is_none());
    (header, payload, signature)
  }

  #[test]
  fn assertions_carry_the_claims_and_an_ecdsa_signature() {
    let (pkcs8, pair) = ec_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
    let jwt = create(
      "the \"client\"",
      "https://idp/token",
      &pem("PRIVATE KEY", &pkcs8),
      Algorithm::Es256,
      60,
      1000,
      "the-jti",
      b"",
    )
    .unwrap();
    let (header, payload, sig) = parts(&jwt);
    assert_eq!(header, r#"{"alg":"ES256","typ":"JWT"}"#);
    assert_eq!(
      payload,
      r#"{"iss":"the \"client\"","sub":"the \"client\"","aud":"https://idp/token","exp":1060,"iat":1000,"nbf":1000,"jti":"the-jti"}"#
    );
    assert_eq!(sig.len(), 64);
    let signed = &jwt[.. jwt.rfind('.').unwrap()];
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pair.public_key())
      .verify(signed.as_bytes(), &sig)
      .unwrap();
  }

  #[test]
  fn sec1_keys_and_key_ids_are_taken() {
    let (pkcs8, pair) = ec_pkcs8(&signature::ECDSA_P384_SHA384_FIXED_SIGNING);
    // A certificate before the key is skipped.
    let mut text = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec();
    text.extend(pem("EC PRIVATE KEY", &with_parameters(&sec1(&pkcs8), P384)));
    let jwt = create("c", "a", &text, Algorithm::Es384, 1, 0, "j", b"key\n1").unwrap();
    let (header, _, sig) = parts(&jwt);
    assert_eq!(header, r#"{"alg":"ES384","typ":"JWT","kid":"key\n1"}"#);
    let signed = &jwt[.. jwt.rfind('.').unwrap()];
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, pair.public_key())
      .verify(signed.as_bytes(), &sig)
      .unwrap();
  }

  #[test]
  fn rsa_keys_sign_with_pkcs1() {
    let der = RSA_DER;
    let pair = RsaKeyPair::from_der(der).unwrap();
    for (algorithm, verify) in [
      (Algorithm::Rs256, &signature::RSA_PKCS1_2048_8192_SHA256),
      (Algorithm::Rs384, &signature::RSA_PKCS1_2048_8192_SHA384),
      (Algorithm::Rs512, &signature::RSA_PKCS1_2048_8192_SHA512),
    ] {
      let jwt = create(
        "c",
        "a",
        &pem("RSA PRIVATE KEY", der),
        algorithm,
        60,
        0,
        "j",
        b"",
      )
      .unwrap();
      let (header, _, sig) = parts(&jwt);
      assert_eq!(
        header,
        format!(r#"{{"alg":"{}","typ":"JWT"}}"#, algorithm.name())
      );
      let signed = &jwt[.. jwt.rfind('.').unwrap()];
      UnparsedPublicKey::new(verify, pair.public_key().as_ref())
        .verify(signed.as_bytes(), &sig)
        .unwrap();
    }
  }

  #[test]
  fn keys_must_parse_and_fit_the_algorithm() {
    let make = |pem: &[u8], algorithm| create("c", "a", pem, algorithm, 60, 0, "j", b"");
    let unparsed = Err("Failed to parse private key PEM for JWT signing".to_string());
    assert_eq!(make(b"", Algorithm::Rs256), unparsed);
    assert_eq!(make(b"not a key", Algorithm::Rs256), unparsed);
    assert_eq!(
      make(&pem("PRIVATE KEY", b"\x30\x00"), Algorithm::Rs256),
      unparsed
    );
    assert_eq!(
      make(&pem("ENCRYPTED PRIVATE KEY", b"\x30\x00"), Algorithm::Rs256),
      unparsed
    );
    let (pkcs8, _) = ec_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
    let ec = pem("PRIVATE KEY", &pkcs8);
    assert_eq!(
      make(&ec, Algorithm::Rs256),
      Err("signing algorithm RS256 requires an RSA private key".to_string())
    );
    let rsa = pem("RSA PRIVATE KEY", RSA_DER);
    assert_eq!(
      make(&rsa, Algorithm::Es256),
      Err("signing algorithm ES256 requires an EC private key".to_string())
    );
    assert_eq!(
      make(&ec, Algorithm::Es384),
      Err(
        "Failed to sign JWT assertion: HCM v2 signs ES384 with a key of the curve the algorithm \
         names only"
          .to_string()
      )
    );
    // An Ed25519 key parses, but is neither.
    let mut ed = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03];
    ed.extend_from_slice(ED25519);
    ed.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
    ed.extend_from_slice(&[7; 32]);
    assert_eq!(
      make(&pem("PRIVATE KEY", &ed), Algorithm::Es256),
      Err("signing algorithm ES256 requires an EC private key".to_string())
    );
  }

  #[test]
  fn ec_keys_are_read_as_boringssl_reads_them() {
    let (pkcs8, _) = ec_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING);
    let sec1 = sec1(&pkcs8);
    let Some(Key::Ec {
      curve,
      private,
      public,
    }) = ec_private_key(&sec1, Some(Curve::P256))
    else {
      panic!("not an EC key");
    };
    assert_eq!(curve, Curve::P256);
    assert_eq!(private.len(), 32);
    assert_eq!(public.unwrap().len(), 65);
    // ring's keys have no parameters, so they need the curve from outside, and parameters
    // must name the curve the key is of.
    assert_eq!(ec_private_key(&sec1, None), None);
    let named = with_parameters(&sec1, P256);
    assert!(ec_private_key(&named, None).is_some());
    assert!(ec_private_key(&named, Some(Curve::P256)).is_some());
    assert_eq!(ec_private_key(&named, Some(Curve::P384)), None);
  }
}
