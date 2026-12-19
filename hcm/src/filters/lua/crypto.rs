//! The public keys and signature checks of the handle's `importPublicKey` and `verifySignature`,
//! as Envoy's `Common::Crypto::Utility` gives them with BoringSSL: a DER `SubjectPublicKeyInfo`
//! of an RSA or EC key, and an RSA PKCS #1 v1.5 or ECDSA signature of a SHA digest.

use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

/// A key `EVP_parse_public_key` takes.
pub(super) enum PublicKey {
  /// The DER `RSAPublicKey`, and the size of its modulus in bits.
  Rsa(Vec<u8>, usize),
  /// The curve and the point.
  Ec(Curve, Vec<u8>),
  /// A key BoringSSL parses but verifies no digest with, such as an Ed25519 key.
  Other,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Curve {
  P256,
  P384,
  P521,
}

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;

/// `CBS_get_asn1`: the contents of the element of `tag` at the start of `input`, and what follows
/// it. Lengths are in DER's shortest form.
fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
  let (&t, rest) = input.split_first()?;
  if t != tag {
    return None;
  }
  let (&first, rest) = rest.split_first()?;
  let (len, rest) = if first < 0x80 {
    (usize::from(first), rest)
  } else {
    let n = usize::from(first & 0x7f);
    if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
      return None;
    }
    let len = rest[.. n]
      .iter()
      .fold(0usize, |len, b| (len << 8) | usize::from(*b));
    if len < 0x80 {
      return None;
    }
    (len, &rest[n ..])
  };
  (rest.len() >= len).then(|| rest.split_at(len))
}

/// `EVP_parse_public_key`: the first `SubjectPublicKeyInfo` of `der`, whatever follows it.
pub(super) fn import_public_key_der(der: &[u8]) -> Option<PublicKey> {
  let (spki, _) = element(der, SEQUENCE)?;
  let (algorithm, rest) = element(spki, SEQUENCE)?;
  let (bits, rest) = element(rest, BIT_STRING)?;
  if !rest.is_empty() {
    return None;
  }
  let (&unused, key) = bits.split_first()?;
  if unused != 0 {
    return None;
  }
  let (oid, params) = element(algorithm, OID)?;
  match oid {
    RSA => {
      // RFC 3279: the parameters are NULL.
      let (null, rest) = element(params, NULL)?;
      if !null.is_empty() || !rest.is_empty() {
        return None;
      }
      let (rsa, rest) = element(key, SEQUENCE)?;
      let (n, rest_of_rsa) = element(rsa, INTEGER)?;
      let (e, end) = element(rest_of_rsa, INTEGER)?;
      if !rest.is_empty() || !end.is_empty() || e.is_empty() {
        return None;
      }
      let n = &n[n.iter().position(|b| *b != 0)? ..];
      let size = n.len() * 8 - n[0].leading_zeros() as usize;
      Some(PublicKey::Rsa(key.to_vec(), size))
    },
    EC => {
      let (curve, rest) = element(params, OID)?;
      if !rest.is_empty() {
        return None;
      }
      let curve = match curve {
        P256 => Curve::P256,
        P384 => Curve::P384,
        P521 => Curve::P521,
        _ => return None,
      };
      Some(PublicKey::Ec(curve, key.to_vec()))
    },
    ED25519 if params.is_empty() && key.len() == 32 => Some(PublicKey::Other),
    _ => None,
  }
}

/// `UtilityImpl::verifySignature`: whether `signature` is `key`'s of the `hash_function` digest of
/// `text`.
pub(super) fn verify_signature(
  hash_function: &str,
  key: &PublicKey,
  signature: &[u8],
  text: &[u8],
) -> Result<(), String> {
  let hash = hash_function.to_ascii_lowercase();
  if !["sha1", "sha224", "sha256", "sha384", "sha512"].contains(&hash.as_str()) {
    return Err(format!("{hash_function} is not supported."));
  }
  let unsupported = || {
    Err(format!(
      "HCM v2 does not verify this key's signatures of {hash_function} digests"
    ))
  };
  let (algorithm, key): (&'static dyn VerificationAlgorithm, &[u8]) = match key {
    PublicKey::Other => return Err("Failed to initialize digest verify.".to_string()),
    PublicKey::Rsa(der, bits) => {
      let algorithm: &'static dyn VerificationAlgorithm = match (hash.as_str(), *bits) {
        (_, bits) if !(1024 ..= 8192).contains(&bits) => return unsupported(),
        ("sha1", _) => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        ("sha256", _) => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        ("sha384", 2048 ..) => &signature::RSA_PKCS1_2048_8192_SHA384,
        ("sha512", _) => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        _ => return unsupported(),
      };
      (algorithm, der)
    },
    PublicKey::Ec(curve, point) => {
      let algorithm: &'static dyn VerificationAlgorithm = match (curve, hash.as_str()) {
        (Curve::P256, "sha256") => &signature::ECDSA_P256_SHA256_ASN1,
        (Curve::P256, "sha384") => &signature::ECDSA_P256_SHA384_ASN1,
        (Curve::P384, "sha256") => &signature::ECDSA_P384_SHA256_ASN1,
        (Curve::P384, "sha384") => &signature::ECDSA_P384_SHA384_ASN1,
        _ => return unsupported(),
      };
      // ring takes uncompressed points only.
      if point.first() != Some(&4) {
        return unsupported();
      }
      (algorithm, point)
    },
  };
  UnparsedPublicKey::new(algorithm, key)
    .verify(text, signature)
    .map_err(|_| "Failed to verify digest. Error code: 0".to_string())
}

#[cfg(test)]
pub(super) mod tests {
  use super::*;
  use ring::rand::SystemRandom;
  use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

  /// The DER `SubjectPublicKeyInfo` of a P-256 point.
  pub(in crate::filters::lua) fn p256_spki(point: &[u8]) -> Vec<u8> {
    let mut algorithm = vec![OID, EC.len() as u8];
    algorithm.extend_from_slice(EC);
    algorithm.extend_from_slice(&[OID, P256.len() as u8]);
    algorithm.extend_from_slice(P256);
    let mut spki = vec![SEQUENCE, algorithm.len() as u8];
    spki.extend_from_slice(&algorithm);
    spki.extend_from_slice(&[BIT_STRING, point.len() as u8 + 1, 0]);
    spki.extend_from_slice(point);
    let mut der = vec![SEQUENCE, spki.len() as u8];
    der.extend_from_slice(&spki);
    der
  }

  #[test]
  fn verifies_ecdsa_signatures_of_a_der_key() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair =
      EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let signature = pair.sign(&rng, b"hello").unwrap();
    let mut der = p256_spki(pair.public_key().as_ref());
    // What follows the key is not read.
    der.extend_from_slice(b"trailing");
    let key = import_public_key_der(&der).unwrap();
    assert_eq!(
      verify_signature("SHA256", &key, signature.as_ref(), b"hello"),
      Ok(())
    );
    assert_eq!(
      verify_signature("sha256", &key, signature.as_ref(), b"hellO"),
      Err("Failed to verify digest. Error code: 0".to_string())
    );
    assert_eq!(
      verify_signature("md5", &key, signature.as_ref(), b"hello"),
      Err("md5 is not supported.".to_string())
    );
    assert!(
      verify_signature("sha512", &key, signature.as_ref(), b"hello")
        .unwrap_err()
        .contains("does not verify")
    );
    assert!(import_public_key_der(&der[.. 20]).is_none());
    assert!(import_public_key_der(b"").is_none());
  }

  #[test]
  fn reads_rsa_keys() {
    // The `SubjectPublicKeyInfo` of a 1024-bit RSA key with exponent 65537.
    let mut n = vec![0u8];
    n.extend(std::iter::repeat_n(0xc5u8, 128));
    let mut rsa = vec![INTEGER, 0x81, n.len() as u8];
    rsa.extend_from_slice(&n);
    rsa.extend_from_slice(&[INTEGER, 3, 1, 0, 1]);
    let mut key = vec![SEQUENCE, 0x81, rsa.len() as u8];
    key.extend_from_slice(&rsa);
    let mut algorithm = vec![OID, RSA.len() as u8];
    algorithm.extend_from_slice(RSA);
    algorithm.extend_from_slice(&[NULL, 0]);
    let mut spki = vec![SEQUENCE, algorithm.len() as u8];
    spki.extend_from_slice(&algorithm);
    spki.extend_from_slice(&[BIT_STRING, 0x81, key.len() as u8 + 1, 0]);
    spki.extend_from_slice(&key);
    let mut der = vec![SEQUENCE, 0x81, spki.len() as u8];
    der.extend_from_slice(&spki);
    let Some(PublicKey::Rsa(_, bits)) = import_public_key_der(&der) else {
      panic!("not an RSA key");
    };
    assert_eq!(bits, 1024);
  }
}
