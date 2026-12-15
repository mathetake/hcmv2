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
  chunks: SmallVec<[(usize, usize); 8]>,
  /// The chunks as Envoy handed them over, once a piece of them is kept.
  taken: Option<SmallVec<[(usize, Bytes); 8]>>,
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
fn take(source: ReadSource) -> SmallVec<[(usize, Bytes); 8]> {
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

/// Whether Envoy lends what is being read.
pub fn lending() -> bool {
  LENT.with(|l| l.borrow().is_some())
}

/// `bytes` shared with what Envoy lent, if they are a piece of one chunk of it.
pub fn borrow(bytes: &[u8]) -> Option<Bytes> {
  let at = bytes.as_ptr() as usize;
  LENT.with(|l| {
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
  })
}

#[derive(Clone)]
pub enum Body {
  Owned(Vec<u8>),
  Shared(Bytes),
  /// Pieces of what a codec read at once, as one body: they go on as they are, and are joined,
  /// once, only for what needs the bytes in one place.
  Pieces(Box<Pieces>),
}

/// Two or more pieces, none of them empty.
pub struct Pieces {
  /// As many as Envoy reads into at once inline.
  parts: SmallVec<[Bytes; 8]>,
  len: usize,
  joined: std::cell::OnceCell<Box<[u8]>>,
}

thread_local! {
  /// How many times pieces were joined, each a copy of them.
  static JOINS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many times this thread joined pieces of a body, each a copy of them.
pub fn joins() -> u64 {
  JOINS.with(std::cell::Cell::get)
}

impl Clone for Pieces {
  /// The same pieces, without a copy of what they were joined into.
  fn clone(&self) -> Self {
    Self {
      parts: self.parts.clone(),
      len: self.len,
      joined: std::cell::OnceCell::new(),
    }
  }
}

impl Pieces {
  fn join(&self) -> &[u8] {
    self.joined.get_or_init(|| {
      JOINS.with(|j| j.set(j.get() + 1));
      let mut v = Vec::with_capacity(self.len);
      for part in &self.parts {
        v.extend_from_slice(part);
      }
      v.into_boxed_slice()
    })
  }

  fn into_vec(self) -> Vec<u8> {
    match self.joined.into_inner() {
      Some(joined) => joined.into_vec(),
      None => {
        JOINS.with(|j| j.set(j.get() + 1));
        let mut v = Vec::with_capacity(self.len);
        for part in &self.parts {
          v.extend_from_slice(part);
        }
        v
      },
    }
  }
}

/// The pieces a body's bytes are in.
pub enum Parts<'a> {
  One(Option<&'a [u8]>),
  Many(std::slice::Iter<'a, Bytes>),
}

impl<'a> Iterator for Parts<'a> {
  type Item = &'a [u8];

  fn next(&mut self) -> Option<&'a [u8]> {
    match self {
      Parts::One(one) => one.take(),
      Parts::Many(many) => many.next().map(|b| &b[..]),
    }
  }
}

impl Body {
  /// A piece of what a codec read, shared with what Envoy read if Envoy lent it, or else copied.
  pub fn lent(bytes: &[u8]) -> Body {
    if bytes.is_empty() {
      return Body::default();
    }
    match borrow(bytes) {
      Some(b) => Body::Shared(b),
      None => Body::Owned(bytes.to_vec()),
    }
  }

  /// The bytes to change, copied out of what they are shared with first.
  pub fn make_mut(&mut self) -> &mut Vec<u8> {
    match self {
      Body::Owned(_) => {},
      Body::Shared(b) => *self = Body::Owned(b.to_vec()),
      Body::Pieces(_) => *self = Body::Owned(std::mem::take(self).into_vec()),
    }
    match self {
      Body::Owned(v) => v,
      _ => unreachable!(),
    }
  }

  pub fn into_vec(self) -> Vec<u8> {
    match self {
      Body::Owned(v) => v,
      Body::Shared(b) => b.to_vec(),
      Body::Pieces(p) => p.into_vec(),
    }
  }

  /// The bytes as `Bytes`, which an owned vector becomes without a copy.
  pub fn into_bytes(self) -> Bytes {
    match self {
      Body::Owned(v) => Bytes::from(v),
      Body::Shared(b) => b,
      Body::Pieces(p) => Bytes::from(p.into_vec()),
    }
  }

  /// The room left for bytes to go in without a copy of these.
  pub fn spare(&self) -> usize {
    match self {
      Body::Owned(v) => v.capacity() - v.len(),
      Body::Shared(_) | Body::Pieces(_) => 0,
    }
  }

  pub fn len(&self) -> usize {
    match self {
      Body::Owned(v) => v.len(),
      Body::Shared(b) => b.len(),
      Body::Pieces(p) => p.len,
    }
  }

  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// The pieces the bytes are in, without joining them.
  pub fn parts(&self) -> Parts<'_> {
    match self {
      Body::Owned(v) => Parts::One((!v.is_empty()).then_some(&v[..])),
      Body::Shared(b) => Parts::One((!b.is_empty()).then_some(&b[..])),
      Body::Pieces(p) => Parts::Many(p.parts.iter()),
    }
  }

  /// The body as its pieces, each a body of its own, without joining them.
  pub fn into_parts(self) -> impl Iterator<Item = Body> {
    let (one, many) = match self {
      Body::Pieces(p) => (None, Some(p.parts.into_iter().map(Body::Shared))),
      one => (Some(one), None),
    };
    one.into_iter().chain(many.into_iter().flatten())
  }

  /// A body of `parts`, in order, none of them copied.
  pub fn from_parts(mut parts: SmallVec<[Bytes; 8]>) -> Body {
    parts.retain(|p| !p.is_empty());
    match parts.len() {
      0 => Body::default(),
      1 => Body::Shared(parts.swap_remove(0)),
      _ => Body::Pieces(Box::new(Pieces {
        len: parts.iter().map(Bytes::len).sum(),
        parts,
        joined: std::cell::OnceCell::new(),
      })),
    }
  }

  /// Adds `other` after the bytes, as a piece of its own rather than a copy.
  pub fn append(&mut self, other: Body) {
    if other.is_empty() {
      return;
    }
    if self.is_empty() {
      *self = other;
      return;
    }
    let mut pieces = match std::mem::take(self) {
      Body::Pieces(mut p) => {
        p.joined = std::cell::OnceCell::new();
        p
      },
      first => Box::new(Pieces {
        len: first.len(),
        parts: smallvec::smallvec![first.into_bytes()],
        joined: std::cell::OnceCell::new(),
      }),
    };
    pieces.len += other.len();
    match other {
      Body::Pieces(p) => pieces.parts.extend(p.parts),
      one => pieces.parts.push(one.into_bytes()),
    }
    *self = Body::Pieces(pieces);
  }

  /// Another handle to the same bytes, not a copy of them: an owned vector becomes shared for it.
  pub fn share(&mut self) -> Body {
    if let Body::Owned(v) = self {
      *self = Body::Shared(std::mem::take(v).into());
    }
    self.clone()
  }

  /// Puts the bytes at the end of `out`: an owned vector becomes an empty `out` as it is.
  pub fn write_to(self, out: &mut Vec<u8>) {
    match self {
      Body::Owned(v) if out.is_empty() => *out = v,
      b => b.copy_to(out),
    }
  }

  /// Copies the bytes to the end of `out`, from the pieces they are in.
  pub fn copy_to(&self, out: &mut Vec<u8>) {
    out.reserve(self.len());
    for part in self.parts() {
      out.extend_from_slice(part);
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

  /// Pieces are joined for it, once: what can take the pieces as they are takes
  /// [`Body::parts`] instead.
  fn deref(&self) -> &[u8] {
    match self {
      Body::Owned(v) => v,
      Body::Shared(b) => b,
      Body::Pieces(p) => p.join(),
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
  fn a_body_of_parts_keeps_them_as_they_are() {
    let (a, b) = (Bytes::from_static(b"ab"), Bytes::from_static(b"cd"));
    assert!(Body::from_parts(SmallVec::new()).is_empty());
    let empty = Body::from_parts(smallvec::smallvec![Bytes::new(), Bytes::new()]);
    assert!(empty.is_empty());
    assert!(matches!(empty, Body::Owned(_)));
    let one = Body::from_parts(smallvec::smallvec![Bytes::new(), a.clone()]);
    assert!(matches!(&one, Body::Shared(s) if s.as_ptr() == a.as_ptr()));
    let before = joins();
    let two = Body::from_parts(smallvec::smallvec![a.clone(), Bytes::new(), b.clone()]);
    assert_eq!(two.len(), 4);
    let parts: Vec<*const u8> = two.parts().map(|p| p.as_ptr()).collect();
    assert_eq!(parts, [a.as_ptr(), b.as_ptr()]);
    assert_eq!(joins(), before);
    assert_eq!(&two[..], b"abcd");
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
  fn pieces_go_on_as_they_are_and_are_joined_only_when_the_bytes_must_be_in_one_place() {
    let a = Bytes::from_static(b"ab");
    let b = Bytes::from_static(b"cde");
    let mut body = Body::default();
    body.append(Body::default());
    assert!(body.is_empty());
    body.append(Body::from(a.clone()));
    assert!(
      matches!(&body, Body::Shared(x) if x.as_ptr() == a.as_ptr()),
      "one piece as it is"
    );
    body.append(Body::from(b.clone()));
    body.append(Body::default());
    body.append(Body::from(b"f".to_vec()));
    let before = joins();
    assert_eq!(body.len(), 6);
    assert!(!body.is_empty());
    assert_eq!(body.spare(), 0);
    let parts: Vec<&[u8]> = body.parts().collect();
    assert_eq!(parts, [&b"ab"[..], b"cde", b"f"]);
    assert_eq!(parts[0].as_ptr(), a.as_ptr());
    assert_eq!(parts[1].as_ptr(), b.as_ptr());
    let mut copied = b"x".to_vec();
    body.copy_to(&mut copied);
    assert_eq!(copied, b"xabcdef");
    assert_eq!(joins(), before, "nothing joined them");
    // What needs the bytes in one place joins them, once.
    assert_eq!(&body[..], b"abcdef");
    assert_eq!(body, b"abcdef");
    assert_eq!(joins(), before + 1);
    // Pieces appended to pieces are pieces, and what was joined is no longer what they are.
    let mut more = body.clone();
    more.append(body.clone());
    assert_eq!(more.parts().count(), 6);
    assert_eq!(more, b"abcdefabcdef");
    let parts: Vec<Body> = more.into_parts().collect();
    assert_eq!(parts.len(), 6);
    assert!(parts.iter().all(|p| matches!(p, Body::Shared(_))));
    assert_eq!(body.clone().into_vec(), b"abcdef");
    assert_eq!(body.clone().into_bytes(), &b"abcdef"[..]);
    body.make_mut().push(b'g');
    assert!(matches!(&body, Body::Owned(v) if v == b"abcdefg"));
    let one: Vec<Body> = Body::from(b"z".to_vec()).into_parts().collect();
    assert_eq!(one, [Body::from(b"z".to_vec())]);
    assert_eq!(Body::default().parts().count(), 0);
    assert_eq!(Body::from(Bytes::new()).parts().count(), 0);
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
