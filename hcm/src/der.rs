//! Reading DER as BoringSSL's `CBS_get_asn1` does: tags of one byte, and lengths in their
//! shortest form.

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;

/// An element: its tag, its contents, and all of its encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Element<'a> {
  pub tag: u8,
  pub contents: &'a [u8],
  pub encoding: &'a [u8],
}

/// The element at the start of `input`, and what follows it.
pub fn next(input: &[u8]) -> Option<(Element<'_>, &[u8])> {
  let (&tag, rest) = input.split_first()?;
  // Tags of more than one byte.
  if tag & 0x1f == 0x1f {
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
  if rest.len() < len {
    return None;
  }
  let header = input.len() - rest.len();
  let (contents, after) = rest.split_at(len);
  Some((
    Element {
      tag,
      contents,
      encoding: &input[.. header + len],
    },
    after,
  ))
}

/// The contents of the element of `tag` at the start of `input`, and what follows it.
pub fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
  let (e, rest) = next(input)?;
  (e.tag == tag).then_some((e.contents, rest))
}

/// `OBJ_obj2txt` with numbers only: the dotted text of an object identifier's contents.
pub fn oid_text(oid: &[u8]) -> Option<String> {
  if oid.last().is_none_or(|b| b & 0x80 != 0) {
    return None;
  }
  let mut arcs = Vec::new();
  let mut arc: u64 = 0;
  let mut start = true;
  for &b in oid {
    // An arc in its shortest form starts with no 0 bits.
    if start && b == 0x80 {
      return None;
    }
    if arc > u64::MAX >> 7 {
      return None;
    }
    arc = (arc << 7) | u64::from(b & 0x7f);
    start = b & 0x80 == 0;
    if start {
      arcs.push(arc);
      arc = 0;
    }
  }
  let first = arcs[0];
  let (a, b) = match first {
    0 ..= 39 => (0, first),
    40 ..= 79 => (1, first - 40),
    _ => (2, first - 80),
  };
  let mut text = format!("{a}.{b}");
  for arc in &arcs[1 ..] {
    text.push('.');
    text.push_str(&arc.to_string());
  }
  Some(text)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn elements_are_read_with_their_lengths_in_their_shortest_form() {
    let (e, rest) = next(&[0x04, 0x02, 0xaa, 0xbb, 0x05]).unwrap();
    assert_eq!(
      (e.tag, e.contents, e.encoding),
      (0x04, &[0xaa, 0xbb][..], &[4, 2, 0xaa, 0xbb][..])
    );
    assert_eq!(rest, [0x05]);
    let long: Vec<u8> = [0x04, 0x81, 0x80].into_iter().chain([7; 0x80]).collect();
    assert_eq!(next(&long).unwrap().0.contents.len(), 0x80);
    // A long form for a short length, a length past the input, and a tag of several bytes.
    assert!(next(&[0x04, 0x81, 0x01, 0xaa]).is_none());
    assert!(next(&[0x04, 0x03, 0xaa]).is_none());
    assert!(next(&[0x1f, 0x81, 0x01, 0x00]).is_none());
    assert_eq!(element(&[0x05, 0x00], NULL), Some((&[][..], &[][..])));
    assert_eq!(element(&[0x05, 0x00], OID), None);
  }

  #[test]
  fn object_identifiers_are_dotted() {
    assert_eq!(oid_text(&[0x55, 0x1d, 0x11]).as_deref(), Some("2.5.29.17"));
    assert_eq!(
      oid_text(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03]).as_deref(),
      Some("1.3.6.1.4.1.311.20.2.3")
    );
    assert_eq!(oid_text(&[0x88, 0x37]).as_deref(), Some("2.999"));
    assert_eq!(oid_text(&[0x2b, 0x80, 0x01]), None);
    assert_eq!(oid_text(&[0x2b, 0x81]), None);
    assert_eq!(oid_text(&[]), None);
  }
}
