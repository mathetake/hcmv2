//! What Envoy's TLS connection info gives of a peer certificate that a module learns only from
//! the certificate: its serial number, digests, validity, SANs other than URIs and DNS names,
//! extension OIDs and the names of its subject, as BoringSSL and Envoy's `Tls::Utility` give them.

use crate::der::{self, Element};
use base64::Engine;
use std::net::{Ipv4Addr, Ipv6Addr};

/// `2.5.29.17`, the subject alternative name extension.
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// `2.5.4.3` and `2.5.4.10`.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const ORGANIZATION_NAME: &[u8] = &[0x55, 0x04, 0x0a];
/// `MAX_OID_LENGTH`: an OID whose text is longer is left out of `extension_oids`.
const MAX_OID_LENGTH: usize = 80;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Certificate {
  /// `getSerialNumberFromCertificate`: `BN_bn2hex`, lowercase without leading zero bytes.
  pub serial: String,
  /// The hex SHA-1 and SHA-256 digests of the certificate.
  pub sha1: String,
  pub sha256: String,
  /// `getValidFrom` and `getExpirationTime`, in seconds since the epoch.
  pub not_before: Option<i64>,
  pub not_after: Option<i64>,
  pub ip_sans: Vec<String>,
  pub email_sans: Vec<String>,
  pub othername_sans: Vec<String>,
  /// `getCertificateExtensionOids`.
  pub extension_oids: Vec<String>,
  /// `parseSubjectFromCertificate`: the subject's last common name, and its organization names.
  pub common_name: String,
  pub organization_names: Vec<String>,
}

impl Certificate {
  /// The certificate of a PEM `CERTIFICATE` block.
  pub fn from_pem(pem: &str) -> Option<Self> {
    let body = pem
      .split("-----BEGIN CERTIFICATE-----")
      .nth(1)?
      .split("-----END CERTIFICATE-----")
      .next()?;
    let text: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
      .decode(text)
      .ok()?;
    Self::from_der(&der)
  }

  pub fn from_der(der: &[u8]) -> Option<Self> {
    let (certificate, _) = der::element(der, der::SEQUENCE)?;
    let (tbs, _) = der::element(certificate, der::SEQUENCE)?;
    let mut rest = tbs;
    // `[0] EXPLICIT version`, which v1 certificates leave out.
    if let Some((e, after)) = der::next(rest) {
      if e.tag == 0xa0 {
        rest = after;
      }
    }
    let (serial, rest) = der::element(rest, der::INTEGER)?;
    let (_signature, rest) = der::element(rest, der::SEQUENCE)?;
    let (_issuer, rest) = der::element(rest, der::SEQUENCE)?;
    let (validity, rest) = der::element(rest, der::SEQUENCE)?;
    let (subject, rest) = der::element(rest, der::SEQUENCE)?;
    let (_key, mut rest) = der::element(rest, der::SEQUENCE)?;
    let mut extensions: &[u8] = &[];
    while let Some((e, after)) = der::next(rest) {
      // The unique IDs, `[1]` and `[2]`, and the extensions, `[3] EXPLICIT`.
      match e.tag {
        0x81 | 0x82 => {},
        0xa3 => extensions = der::element(e.contents, der::SEQUENCE)?.0,
        _ => return None,
      }
      rest = after;
    }
    let (not_before, after) = der::next(validity)?;
    let (not_after, _) = der::next(after)?;
    let mut c = Certificate {
      serial: hex(&magnitude(serial)),
      sha1: hex(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der).as_ref()),
      sha256: hex(ring::digest::digest(&ring::digest::SHA256, der).as_ref()),
      not_before: time(not_before),
      not_after: time(not_after),
      ..Certificate::default()
    };
    if c.serial.is_empty() {
      c.serial.push('0');
    } else if negative(serial) {
      c.serial.insert(0, '-');
    }
    c.read_subject(subject);
    while !extensions.is_empty() {
      let (extension, after) = der::element(extensions, der::SEQUENCE)?;
      extensions = after;
      let (oid, mut fields) = der::element(extension, der::OID)?;
      if let Some(text) = der::oid_text(oid).filter(|t| t.len() < MAX_OID_LENGTH) {
        c.extension_oids.push(text);
      }
      if let Some((e, after)) = der::next(fields) {
        if e.tag == der::BOOLEAN {
          fields = after;
        }
      }
      let (value, _) = der::element(fields, der::OCTET_STRING)?;
      if oid == SUBJECT_ALT_NAME {
        c.read_sans(value);
      }
    }
    Some(c)
  }

  /// The common and organization names of the subject, in UTF-8 as `ASN1_STRING_to_UTF8` gives
  /// them; empty ones are left out.
  fn read_subject(&mut self, mut name: &[u8]) {
    while let Some((set, after)) = der::element(name, 0x31) {
      name = after;
      let mut set = set;
      while let Some((attribute, after)) = der::element(set, der::SEQUENCE) {
        set = after;
        let Some((oid, value)) = der::element(attribute, der::OID) else {
          continue;
        };
        let Some(text) = der::next(value).and_then(|(v, _)| utf8(&v)) else {
          continue;
        };
        if text.is_empty() {
          continue;
        }
        match oid {
          COMMON_NAME => self.common_name = text,
          ORGANIZATION_NAME => self.organization_names.push(text),
          _ => {},
        }
      }
    }
  }

  /// The email addresses, IP addresses and other names of a `GeneralNames`, as
  /// `generalNameAsString` gives them. A name BoringSSL cannot read leaves all of them out.
  fn read_sans(&mut self, value: &[u8]) {
    let Some((mut names, _)) = der::element(value, der::SEQUENCE) else {
      return;
    };
    let (mut ip, mut email, mut other) = (Vec::new(), Vec::new(), Vec::new());
    while !names.is_empty() {
      let Some((name, after)) = der::next(names) else {
        return;
      };
      names = after;
      match name.tag {
        0x81 => email.push(String::from_utf8_lossy(name.contents).into_owned()),
        0x87 => ip.push(ip_text(name.contents)),
        0xa0 => match other_name(name.contents) {
          Some(text) => other.push(text),
          None => return,
        },
        _ => {},
      }
    }
    self.ip_sans = ip;
    self.email_sans = email;
    self.othername_sans = other;
  }
}

/// An `otherName`'s value, by its type.
fn other_name(contents: &[u8]) -> Option<String> {
  let (_type, rest) = der::element(contents, der::OID)?;
  let (explicit, _) = der::element(rest, 0xa0)?;
  let (v, _) = der::next(explicit)?;
  let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
  Some(match v.tag {
    der::BOOLEAN => if v.contents.first().is_some_and(|b| *b != 0) {
      "true"
    } else {
      "false"
    }
    .to_string(),
    // INTEGER and ENUMERATED, in decimal.
    der::INTEGER | 0x0a => {
      let (negative, digits) = (negative(v.contents), decimal(&magnitude(v.contents)));
      if negative {
        format!("-{digits}")
      } else {
        digits
      }
    },
    der::OID => der::oid_text(v.contents).unwrap_or_default(),
    // A BIT STRING's bits, without the count of unused ones.
    der::BIT_STRING => lossy(v.contents.get(1 ..).unwrap_or_default()),
    // OCTET STRING, UTF8String, PrintableString, T61String, IA5String, UTCTime,
    // GeneralizedTime, VisibleString and GeneralString.
    der::OCTET_STRING | 0x0c | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a | 0x1b => lossy(v.contents),
    // BMPString and UniversalString.
    0x1e | 0x1c => utf8(&v).unwrap_or_default(),
    // SEQUENCE and SET, all of their encoding.
    der::SEQUENCE | 0x31 => lossy(v.encoding),
    _ => String::new(),
  })
}

/// `ASN1_STRING_to_UTF8` of a string: UTF-16 BMPStrings and UCS-4 UniversalStrings are converted,
/// and T61Strings are read as Latin-1.
fn utf8(v: &Element) -> Option<String> {
  match v.tag {
    0x1e => {
      let units: Vec<u16> = v
        .contents
        .chunks(2)
        .map(|c| (c.len() == 2).then(|| u16::from_be_bytes([c[0], c[1]])))
        .collect::<Option<_>>()?;
      String::from_utf16(&units).ok()
    },
    0x1c => v
      .contents
      .chunks(4)
      .map(|c| char::from_u32(u32::from_be_bytes(c.try_into().ok()?)))
      .collect(),
    0x14 => Some(v.contents.iter().map(|b| char::from(*b)).collect()),
    _ => String::from_utf8(v.contents.to_vec()).ok(),
  }
}

/// An IP address SAN as `inet_ntop` writes it; empty for a length that is neither IPv4's nor
/// IPv6's.
fn ip_text(b: &[u8]) -> String {
  if let Ok(v4) = <[u8; 4]>::try_from(b) {
    return Ipv4Addr::from(v4).to_string();
  }
  let Ok(v6) = <[u8; 16]>::try_from(b) else {
    return String::new();
  };
  let w = Ipv6Addr::from(v6).segments();
  // glibc writes the last 32 bits of an IPv4-compatible address dotted.
  if w[.. 6].iter().all(|w| *w == 0) && (w[6] != 0 || w[7] > 1) {
    return format!("::{}", Ipv4Addr::new(v6[12], v6[13], v6[14], v6[15]));
  }
  Ipv6Addr::from(v6).to_string()
}

/// A two's complement integer is negative.
fn negative(integer: &[u8]) -> bool {
  integer.first().is_some_and(|b| b & 0x80 != 0)
}

/// The big-endian bytes of a two's complement integer's magnitude, without leading zero bytes.
fn magnitude(integer: &[u8]) -> Vec<u8> {
  let mut m = integer.to_vec();
  if negative(integer) {
    for b in &mut m {
      *b = !*b;
    }
    for b in m.iter_mut().rev() {
      let (v, carry) = b.overflowing_add(1);
      *b = v;
      if !carry {
        break;
      }
    }
  }
  let start = m.iter().position(|b| *b != 0).unwrap_or(m.len());
  m.drain(.. start);
  m
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `BN_bn2dec` of a magnitude.
fn decimal(magnitude: &[u8]) -> String {
  let mut n = magnitude.to_vec();
  let mut digits = Vec::new();
  while n.iter().any(|b| *b != 0) {
    let mut remainder = 0u32;
    for b in &mut n {
      let v = (remainder << 8) | u32::from(*b);
      *b = (v / 10) as u8;
      remainder = v % 10;
    }
    digits.push(b'0' + remainder as u8);
  }
  if digits.is_empty() {
    digits.push(b'0');
  }
  digits.reverse();
  String::from_utf8(digits).unwrap_or_default()
}

/// A UTCTime or GeneralizedTime in seconds since the epoch, as `ASN1_TIME_diff` from the epoch
/// gives it. Times with fractions or offsets, which DER does not allow, have none.
fn time(e: Element) -> Option<i64> {
  let text = std::str::from_utf8(e.contents).ok()?;
  let (year, rest) = match e.tag {
    0x17 if text.len() == 13 => {
      let yy: i64 = text.get(.. 2)?.parse().ok()?;
      (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2 ..])
    },
    0x18 if text.len() == 15 => (text.get(.. 4)?.parse().ok()?, &text[4 ..]),
    _ => return None,
  };
  if !rest.ends_with('Z') || !rest[.. 10].bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let two = |i: usize| rest[i .. i + 2].parse::<i64>().ok();
  let (month, day, hour, minute, second) = (two(0)?, two(2)?, two(4)?, two(6)?, two(8)?);
  if !(1 ..= 12).contains(&month)
    || !(1 ..= 31).contains(&day)
    || hour > 23
    || minute > 59
    || second > 59
  {
    return None;
  }
  let days = crate::cel::time::days_from_civil(year, month, day);
  Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests;
