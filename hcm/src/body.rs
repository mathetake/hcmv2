//! A piece of a body: bytes of the module's own, or a slice of what a codec read, which is
//! copied only if it is changed.

use bytes::Bytes;
use std::ops::Deref;

#[derive(Clone)]
pub enum Body {
  Owned(Vec<u8>),
  Shared(Bytes),
}

impl Body {
  /// The bytes to change, copied out of what they are shared with first.
  pub fn make_mut(&mut self) -> &mut Vec<u8> {
    if let Body::Shared(b) = self {
      *self = Body::Owned(b.to_vec());
    }
    match self {
      Body::Owned(v) => v,
      Body::Shared(_) => unreachable!(),
    }
  }

  pub fn into_vec(self) -> Vec<u8> {
    match self {
      Body::Owned(v) => v,
      Body::Shared(b) => b.to_vec(),
    }
  }

  /// The bytes as `Bytes`, which an owned vector becomes without a copy.
  pub fn into_bytes(self) -> Bytes {
    match self {
      Body::Owned(v) => Bytes::from(v),
      Body::Shared(b) => b,
    }
  }

  /// The room left for bytes to go in without a copy of these.
  pub fn spare(&self) -> usize {
    match self {
      Body::Owned(v) => v.capacity() - v.len(),
      Body::Shared(_) => 0,
    }
  }
}

impl Default for Body {
  fn default() -> Self {
    Body::Owned(Vec::new())
  }
}

impl Deref for Body {
  type Target = [u8];

  fn deref(&self) -> &[u8] {
    match self {
      Body::Owned(v) => v,
      Body::Shared(b) => b,
    }
  }
}

impl From<Vec<u8>> for Body {
  fn from(v: Vec<u8>) -> Self {
    Body::Owned(v)
  }
}

impl From<Bytes> for Body {
  fn from(b: Bytes) -> Self {
    Body::Shared(b)
  }
}

impl From<&[u8]> for Body {
  fn from(b: &[u8]) -> Self {
    Body::Owned(b.to_vec())
  }
}

impl std::fmt::Debug for Body {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    self.deref().fmt(f)
  }
}

impl PartialEq for Body {
  fn eq(&self, other: &Self) -> bool {
    self.deref() == other.deref()
  }
}

impl Eq for Body {}

impl PartialEq<[u8]> for Body {
  fn eq(&self, other: &[u8]) -> bool {
    self.deref() == other
  }
}

impl PartialEq<&[u8]> for Body {
  fn eq(&self, other: &&[u8]) -> bool {
    self.deref() == *other
  }
}

impl<const N: usize> PartialEq<[u8; N]> for Body {
  fn eq(&self, other: &[u8; N]) -> bool {
    self.deref() == other
  }
}

impl<const N: usize> PartialEq<&[u8; N]> for Body {
  fn eq(&self, other: &&[u8; N]) -> bool {
    self.deref() == *other
  }
}

impl PartialEq<Vec<u8>> for Body {
  fn eq(&self, other: &Vec<u8>) -> bool {
    self.deref() == other.as_slice()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_shared_body_is_copied_only_when_changed() {
    let read = Bytes::from_static(b"abc");
    let mut body = Body::from(read.slice(1 ..));
    assert_eq!(body, b"bc");
    assert_eq!(body.spare(), 0);
    assert!(matches!(body, Body::Shared(_)));
    body.make_mut().push(b'd');
    assert!(matches!(body, Body::Owned(_)));
    assert_eq!(body, b"bcd");
    assert_eq!(read, &b"abc"[..]);
  }

  #[test]
  fn an_owned_body_is_given_up_as_it_is() {
    let v = Vec::with_capacity(8);
    let ptr = v.as_ptr();
    let mut body = Body::from(v);
    body.make_mut().extend_from_slice(b"xy");
    assert_eq!(body.spare(), 6);
    let v = body.into_vec();
    assert_eq!(v.as_ptr(), ptr);
    assert_eq!(Body::from(Bytes::from_static(b"z")).into_vec(), b"z");
    assert_eq!(Body::default(), Vec::<u8>::new());
  }
}
