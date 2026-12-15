//! A piece of a body: bytes of the module's own, or a slice of what a codec read, which is
//! copied only if it is changed.

use bytes::Bytes;
use envoy_proxy_dynamic_modules_rust_sdk::network::EnvoySlice;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::ops::Deref;

/// The connection the bytes a codec reads come from, which Envoy can hand them over from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSource {
  Downstream,
  /// The upstream connection with Envoy's id.
  Upstream(u64),
}

/// The chunks Envoy lends for the read being handled.
struct Lent {
  source: ReadSource,
  /// Where each chunk starts, and how long it is.
  chunks: SmallVec<[(usize, usize); 4]>,
  /// The chunks as Envoy handed them over, once a piece of them is kept.
  taken: Option<SmallVec<[(usize, Bytes); 4]>>,
}

thread_local! {
  static LENT: RefCell<Option<Lent>> = const { RefCell::new(None) };
  /// Where Envoy hands chunks over, kept for its room.
  static SLICES: RefCell<Vec<EnvoySlice>> = const { RefCell::new(Vec::new()) };
}

/// Runs `f` while `chunks`, which Envoy read from `source`, are lent: a piece of them that
/// [`Body::lent`] keeps has Envoy hand them over instead of being copied.
pub fn lend<R>(source: ReadSource, chunks: &[(*const u8, usize)], f: impl FnOnce() -> R) -> R {
  struct Restore(Option<Lent>);
  impl Drop for Restore {
    fn drop(&mut self) {
      let lent = LENT.with(|l| std::mem::replace(&mut *l.borrow_mut(), self.0.take()));
      drop(lent);
    }
  }
  let lent = Lent {
    source,
    chunks: chunks.iter().map(|&(p, n)| (p as usize, n)).collect(),
    taken: None,
  };
  let _restore = Restore(LENT.with(|l| l.borrow_mut().replace(lent)));
  f()
}

/// A chunk Envoy handed over, which goes back to Envoy when the last piece of it drops.
struct EnvoyBytes(EnvoySlice);

// SAFETY: the pieces of a chunk stay on the worker thread that took it, as everything of a
// connection does, so the chunk goes back to Envoy there.
unsafe impl Send for EnvoyBytes {}

impl AsRef<[u8]> for EnvoyBytes {
  fn as_ref(&self) -> &[u8] {
    self.0.as_slice()
  }
}

/// Has Envoy hand over what it lent, each chunk with where it is.
fn take(source: ReadSource) -> SmallVec<[(usize, Bytes); 4]> {
  SLICES.with(|s| {
    let mut slices = s.borrow_mut();
    crate::downstream::with_connection(|c| c.take_read(source, &mut slices));
    slices
      .drain(..)
      .map(|s| {
        (
          s.as_slice().as_ptr() as usize,
          Bytes::from_owner(EnvoyBytes(s)),
        )
      })
      .collect()
  })
}

#[derive(Clone)]
pub enum Body {
  Owned(Vec<u8>),
  Shared(Bytes),
}

impl Body {
  /// A piece of what a codec read, shared with what Envoy read if Envoy lent it, or else copied.
  pub fn lent(bytes: &[u8]) -> Body {
    if bytes.is_empty() {
      return Body::default();
    }
    let at = bytes.as_ptr() as usize;
    let shared = LENT.with(|l| {
      let mut l = l.borrow_mut();
      let lent = l.as_mut()?;
      let &(start, _) = lent
        .chunks
        .iter()
        .find(|&&(p, n)| at >= p && at + bytes.len() <= p + n)?;
      let source = lent.source;
      let taken = lent.taken.get_or_insert_with(|| take(source));
      let (_, chunk) = taken.iter().find(|(p, _)| *p == start)?;
      let offset = at - start;
      Some(chunk.slice(offset .. offset + bytes.len()))
    });
    match shared {
      Some(b) => Body::Shared(b),
      None => Body::Owned(bytes.to_vec()),
    }
  }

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
pub(crate) mod tests {
  use super::*;
  use crate::downstream::tests::FakeConnection;
  use envoy_proxy_dynamic_modules_rust_sdk::abi;

  thread_local! {
    /// The handles of the slices given back to Envoy.
    static RELEASED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
  }

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_network_slice_release(handle: *mut std::ffi::c_void) {
    RELEASED.with(|r| r.borrow_mut().push(handle as usize));
  }

  /// A slice as Envoy hands it over, with `handle` and the bytes at `ptr`.
  pub(crate) fn envoy_slice(handle: usize, ptr: usize, len: usize) -> EnvoySlice {
    let raw = abi::envoy_dynamic_module_type_network_slice {
      handle: handle as *mut std::ffi::c_void,
      data: abi::envoy_dynamic_module_type_envoy_buffer {
        ptr: ptr as *mut _,
        length: len,
      },
    };
    // SAFETY: `EnvoySlice` is a transparent wrapper of the ABI type.
    unsafe { std::mem::transmute(raw) }
  }

  fn released() -> Vec<usize> {
    RELEASED.with(|r| std::mem::take(&mut *r.borrow_mut()))
  }

  #[test]
  fn a_lent_piece_shares_what_envoy_hands_over() {
    let first = b"GET / HTTP/1.1\r\n\r\nbody".to_vec();
    let second = b"more".to_vec();
    let elsewhere = b"other".to_vec();
    let chunks = [
      (first.as_ptr(), first.len()),
      (second.as_ptr(), second.len()),
    ];
    let mut connection = FakeConnection {
      read: Some((
        ReadSource::Downstream,
        chunks.iter().map(|&(p, n)| (p as usize, n)).collect(),
      )),
      ..Default::default()
    };
    released();
    let (body, more, copied) = crate::downstream::scoped(&mut connection, || {
      lend(ReadSource::Downstream, &chunks, || {
        (
          Body::lent(&first[18 ..]),
          Body::lent(&second),
          Body::lent(&elsewhere[1 ..]),
        )
      })
    });
    assert_eq!(connection.reads_taken, 1);
    assert!(matches!(&body, Body::Shared(b) if b.as_ptr() == first[18 ..].as_ptr()));
    assert_eq!(body, b"body");
    assert!(matches!(&more, Body::Shared(b) if b.as_ptr() == second.as_ptr()));
    assert!(matches!(&copied, Body::Owned(v) if v == b"ther"));
    // Outside the read, nothing is lent.
    assert!(matches!(Body::lent(&first), Body::Owned(_)));
    assert!(released().is_empty());
    drop(more);
    assert_eq!(released(), [2]);
    drop(body);
    assert_eq!(released(), [1]);
    assert!(matches!(Body::lent(&[]), Body::Owned(v) if v.is_empty()));
  }

  #[test]
  fn a_piece_envoy_does_not_hand_over_is_copied() {
    let data = b"data".to_vec();
    let chunks = [(data.as_ptr(), data.len())];
    // Envoy hands over the read of another connection, or nothing.
    for read in [
      Some((ReadSource::Upstream(7), vec![(data.as_ptr() as usize, 4)])),
      None,
    ] {
      let mut connection = FakeConnection {
        read,
        ..Default::default()
      };
      let body = crate::downstream::scoped(&mut connection, || {
        lend(ReadSource::Upstream(8), &chunks, || Body::lent(&data[1 ..]))
      });
      assert!(matches!(&body, Body::Owned(v) if v == b"ata"));
    }
    // Without a connection, there is no one to hand it over.
    let body = lend(ReadSource::Downstream, &chunks, || Body::lent(&data));
    assert!(matches!(body, Body::Owned(_)));
  }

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
