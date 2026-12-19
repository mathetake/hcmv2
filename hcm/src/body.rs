//! A piece of a body: bytes of the module's own, or a slice of what a codec read, which is
//! copied only if it is changed.

use crate::spare::{Kept, Spare, Spares};
use bytes::{Buf, Bytes};
use envoy_proxy_dynamic_modules_rust_sdk::abi;
use envoy_proxy_dynamic_modules_rust_sdk::network::EnvoySlice;
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::Rc;

/// The connection the bytes a codec reads come from, which Envoy can hand them over from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSource {
  Downstream,
  /// The upstream connection with Envoy's id.
  Upstream(u64),
}

impl ReadSource {
  /// The connection's id as Envoy's calls take it: 0 for the downstream connection.
  pub fn envoy_id(self) -> u64 {
    match self {
      ReadSource::Downstream => 0,
      ReadSource::Upstream(e) => e,
    }
  }
}

/// A chunk of a read that pieces are lent from.
struct Slot {
  /// Where the chunk's bytes start, past what Envoy moved out of it, and where they end.
  start: usize,
  end: usize,
  /// How many owners of pieces refer to the chunk.
  owners: usize,
  /// The chunk as Envoy handed it over, once a piece of it is kept past the read.
  slice: Option<EnvoySlice>,
}

/// The chunks of a read, which the owners of the pieces lent from them share.
struct LentRead {
  slots: RefCell<SmallVec<[Slot; 8]>>,
  /// The read is over: a chunk Envoy handed over goes back once its last owner drops.
  over: Cell<bool>,
}

/// What the pieces of a chunk refer to: its bytes, which stay where Envoy read them while the read
/// is handled, and after it for as long as Envoy hands them over.
struct LentChunk {
  read: Rc<LentRead>,
  index: usize,
  ptr: *const u8,
  len: usize,
}

// SAFETY: the pieces of a chunk stay on the worker thread that read it, as everything of a
// connection does, so the chunk goes back to Envoy there.
unsafe impl Send for LentChunk {}

impl AsRef<[u8]> for LentChunk {
  fn as_ref(&self) -> &[u8] {
    // SAFETY: the bytes stay where they are while an owner refers to them, as above.
    unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
  }
}

impl Drop for LentChunk {
  fn drop(&mut self) {
    let slice = {
      let mut slots = self.read.slots.borrow_mut();
      let slot = &mut slots[self.index];
      slot.owners -= 1;
      if slot.owners == 0 && self.read.over.get() {
        slot.slice.take()
      } else {
        None
      }
    };
    drop(slice);
    keep_read(&self.read);
  }
}

/// The reads a worker keeps.
const SPARE_READS: usize = 32;

thread_local! {
  /// The reads nothing refers to any more, for the next reads to lend pieces from.
  static READS: RefCell<Vec<Rc<LentRead>>> = const { RefCell::new(Vec::new()) };
}

/// Keeps `read` for the next read if nothing else refers to it.
fn keep_read(read: &Rc<LentRead>) {
  if Rc::strong_count(read) == 1 {
    let _ = READS.try_with(|reads| {
      let mut reads = reads.borrow_mut();
      if reads.len() < SPARE_READS {
        reads.push(read.clone());
      }
    });
  }
}

/// A read of `chunks`, in one the worker kept if there is one.
fn new_read(chunks: &[(usize, usize)]) -> Rc<LentRead> {
  let slot = |&(start, len): &(usize, usize)| Slot {
    start,
    end: start + len,
    owners: 0,
    slice: None,
  };
  match READS
    .try_with(|reads| reads.borrow_mut().pop())
    .ok()
    .flatten()
  {
    Some(mut read) => {
      let r = Rc::get_mut(&mut read).expect("nothing else refers to a kept read");
      let slots = r.slots.get_mut();
      slots.clear();
      slots.extend(chunks.iter().map(slot));
      r.over.set(false);
      read
    },
    None => Rc::new(LentRead {
      slots: RefCell::new(chunks.iter().map(slot).collect()),
      over: Cell::new(false),
    }),
  }
}

/// How many chunks a read has at most for [`Lent::find`] to look through them each time rather
/// than sort them.
const SCANNED: usize = 8;

/// How many chunks from the last one a piece was in [`Lent::find`] looks in first.
const NEAR: usize = 4;

/// The read being handled, which pieces are lent from.
struct Lent {
  source: ReadSource,
  /// Where each chunk started when the read was lent, and how long it was.
  chunks: SmallVec<[(usize, usize); 8]>,
  /// The chunks in the order of where they start, to find the one a piece is in, once a second
  /// piece is in none of the chunks near the last one, of a read of more than [`SCANNED`] chunks.
  by_address: RefCell<SmallVec<[(usize, usize); 8]>>,
  /// `by_address` has the chunks of this read.
  sorted: Cell<bool>,
  /// The chunks of this read were looked through once: the first piece not near the last one, of a
  /// read of more chunks than are scanned, is looked for that way rather than after a sort.
  scanned: Cell<bool>,
  /// Memory between chunks a piece was not in, where none of the pieces after it is: the heads of
  /// frames, which the module writes in one buffer, mostly lie there.
  gap: Cell<(usize, usize)>,
  /// The chunk the last piece looked for is in: the next piece is mostly in it or the one after.
  hint: Cell<usize>,
  /// Where the first chunk in memory starts and the last ends, outside of which, as the module's
  /// own bytes and the heads of frames mostly are, no piece needs looking for.
  span: (usize, usize),
  /// The chunks, once a piece of one is lent.
  read: Option<Rc<LentRead>>,
  /// An owner of each chunk a piece is lent from, which the pieces after it share.
  owners: SmallVec<[Option<Bytes>; 8]>,
  /// Envoy handed the chunks over.
  taken: bool,
  /// A read is being lent.
  active: bool,
}

impl Lent {
  /// No read being lent.
  fn idle() -> Lent {
    Lent {
      source: ReadSource::Downstream,
      chunks: SmallVec::new(),
      by_address: RefCell::new(SmallVec::new()),
      sorted: Cell::new(false),
      scanned: Cell::new(false),
      gap: Cell::new((usize::MAX, 0)),
      hint: Cell::new(0),
      span: (usize::MAX, 0),
      read: None,
      owners: SmallVec::new(),
      taken: false,
      active: false,
    }
  }

  #[cfg(test)]
  fn new(source: ReadSource, chunks: &[(*const u8, usize)]) -> Lent {
    let mut lent = Lent::idle();
    lent.lend(source, chunks);
    lent
  }

  /// Lends `chunks`, which Envoy read from `source`, in place of what was lent before, whose room
  /// it keeps.
  fn lend(&mut self, source: ReadSource, chunks: &[(*const u8, usize)]) {
    self.source = source;
    self.chunks.clear();
    self
      .chunks
      .extend(chunks.iter().map(|&(p, n)| (p as usize, n)));
    self.sorted.set(false);
    self.scanned.set(false);
    self.gap.set((usize::MAX, 0));
    self.hint.set(0);
    self.span = chunks
      .iter()
      .filter(|&&(_, n)| n > 0)
      .fold((usize::MAX, 0), |(lo, hi), &(p, n)| {
        (lo.min(p as usize), hi.max(p as usize + n))
      });
    self.read = None;
    self.owners.clear();
    self.taken = false;
    self.active = true;
  }

  /// The chunk the bytes from `at` to `end` are in, if they are in one.
  fn find(&self, at: usize, end: usize) -> Option<usize> {
    // Pieces mostly come in the order of the chunks, a few chunks on from the last one, or from
    // the first chunk again.
    let chunks = &self.chunks[..];
    let inside = |index: usize| {
      chunks
        .get(index)
        .is_some_and(|&(start, len)| at >= start && at < start + len && end <= start + len)
    };
    let hint = self.hint.get();
    let near = (hint .. hint + NEAR).find(|&index| inside(index));
    if let Some(index) = near.or_else(|| inside(0).then_some(0)) {
      self.hint.set(index);
      return Some(index);
    }
    if at < self.span.0 || end > self.span.1 {
      return None;
    }
    let (low, high) = self.gap.get();
    if at >= low && end <= high {
      return None;
    }
    let index = if self.chunks.len() <= SCANNED || !self.scanned.replace(true) {
      self.scan(at, end)
    } else {
      self.search(at, end)
    }?;
    self.hint.set(index);
    Some(index)
  }

  /// [`Lent::find`] through each chunk from the last one a piece was in, as pieces mostly come in
  /// the order of the chunks and a read of a few chunks, or one looked through once, is cheaper to
  /// look through than to sort.
  fn scan(&self, at: usize, end: usize) -> Option<usize> {
    let hint = self.hint.get().min(self.chunks.len());
    let mut ending = None;
    // The memory around the piece that no chunk is in, unless a chunk overlaps it.
    let (mut low, mut high, mut clear) = (0, usize::MAX, true);
    for index in (hint .. self.chunks.len()).chain(0 .. hint) {
      let (start, len) = self.chunks[index];
      if len == 0 {
        continue;
      }
      if start <= at && end <= start + len {
        if at < start + len {
          return Some(index);
        }
        ending = Some(index);
      }
      if start + len <= at {
        low = low.max(start + len);
      } else if start >= end {
        high = high.min(start);
      } else {
        clear = false;
      }
    }
    if ending.is_none() && clear {
      self.gap.set((low, high));
    }
    ending
  }

  /// [`Lent::find`] through the chunks in the order of where they start.
  fn search(&self, at: usize, end: usize) -> Option<usize> {
    let mut by_address = self.by_address.borrow_mut();
    if !self.sorted.replace(true) {
      by_address.clear();
      by_address.extend(
        self
          .chunks
          .iter()
          .enumerate()
          .filter(|(_, &(_, n))| n > 0)
          .map(|(i, &(p, _))| (p, i)),
      );
      by_address.sort_unstable();
    }
    let after = by_address.partition_point(|&(start, _)| start <= at);
    let below = after.checked_sub(1).map(|i| by_address[i].1);
    if let Some(index) = below {
      let (start, len) = self.chunks[index];
      if end <= start + len {
        return Some(index);
      }
    }
    // Chunks do not overlap, so the gap is between the chunks either side of the piece.
    let low = below.map_or(0, |i| self.chunks[i].0 + self.chunks[i].1);
    let high = by_address
      .get(after)
      .map_or(usize::MAX, |&(start, _)| start);
    if low <= at && end <= high {
      self.gap.set((low, high));
    }
    None
  }

  fn read(&mut self) -> Rc<LentRead> {
    let chunks = &self.chunks;
    self.read.get_or_insert_with(|| new_read(chunks)).clone()
  }

  /// An owner of what is left of a chunk, if anything is.
  fn owner(&mut self, index: usize) -> Option<&Bytes> {
    if self.owners.len() <= index {
      self.owners.resize(self.chunks.len(), None);
    }
    if self.owners[index].is_none() {
      let read = self.read();
      let (start, end) = {
        let mut slots = read.slots.borrow_mut();
        let slot = &mut slots[index];
        if slot.start == slot.end {
          return None;
        }
        slot.owners += 1;
        (slot.start, slot.end)
      };
      self.owners[index] = Some(Bytes::from_owner(LentChunk {
        read,
        index,
        ptr: start as *const u8,
        len: end - start,
      }));
    }
    self.owners[index].as_ref()
  }

  /// Has Envoy hand over what is left of the read, once.
  fn take(&mut self, take: impl FnOnce(ReadSource, &mut Vec<EnvoySlice>)) {
    if std::mem::replace(&mut self.taken, true) {
      return;
    }
    if let Some(read) = &self.read {
      hand_over(self.source, read, take);
    }
  }
}

/// Has Envoy hand over what is left of `read`, which it read from `source`.
fn hand_over(
  source: ReadSource,
  read: &LentRead,
  take: impl FnOnce(ReadSource, &mut Vec<EnvoySlice>),
) {
  SLICES.with(|s| {
    let mut slices = s.borrow_mut();
    take(source, &mut slices);
    let mut slots = read.slots.borrow_mut();
    for slice in slices.drain(..) {
      let at = slice.as_slice().as_ptr() as usize;
      if let Some(slot) = slots.iter_mut().find(|s| s.start == at && s.start < s.end) {
        slot.slice = Some(slice);
      }
    }
  });
}

thread_local! {
  /// The read being lent, which stays between reads for its room.
  static LENT: RefCell<Lent> = RefCell::new(Lent::idle());
  /// Where Envoy hands chunks over, kept for its room.
  static SLICES: RefCell<Vec<EnvoySlice>> = const { RefCell::new(Vec::new()) };
  /// How many writes had Envoy hand a read over rather than move pieces out of it.
  static TAKES: Cell<u64> = const { Cell::new(0) };
}

/// How many times this thread had Envoy hand a read over for a write rather than move its pieces.
pub fn takes() -> u64 {
  TAKES.with(Cell::get)
}

/// A read lent while it is handled: [`Body::lent`] shares its bytes rather than copying them, a
/// write can have Envoy move them out of the read, and those still kept when it ends have Envoy
/// hand them over.
pub struct Lending {
  /// The read being lent when this one started, if any, which is lent again after it.
  outer: Option<Box<Lent>>,
  /// The read was not ended yet.
  live: bool,
}

impl Lending {
  /// Lends `chunks`, which Envoy read from `source`.
  pub fn start(source: ReadSource, chunks: &[(*const u8, usize)]) -> Lending {
    LENT.with(|l| {
      let mut l = l.borrow_mut();
      // The lent read is large, so it is set up in place: only a read within another moves it.
      let outer = l
        .active
        .then(|| Box::new(std::mem::replace(&mut *l, Lent::idle())));
      l.lend(source, chunks);
      Lending { outer, live: true }
    })
  }

  /// Ends the read: `take` has Envoy hand over its chunks if anything keeps a piece of them.
  pub fn finish(mut self, take: impl FnOnce(ReadSource, &mut Vec<EnvoySlice>)) {
    self.end(take);
  }

  fn end(&mut self, take: impl FnOnce(ReadSource, &mut Vec<EnvoySlice>)) {
    if !std::mem::replace(&mut self.live, false) {
      return;
    }
    let outer = self.outer.take();
    // What is lent goes back to the read around this one, if any, before Envoy is called.
    let (source, read, taken) = LENT.with(|l| {
      let mut l = l.borrow_mut();
      l.owners.clear();
      let ended = (l.source, l.read.take(), l.taken);
      match outer {
        Some(outer) => *l = *outer,
        None => l.active = false,
      }
      ended
    });
    let Some(read) = read else {
      return;
    };
    let kept = read
      .slots
      .borrow()
      .iter()
      .any(|s| s.owners > 0 && s.slice.is_none());
    if kept {
      if !taken {
        hand_over(source, &read, take);
      }
      assert!(
        read
          .slots
          .borrow()
          .iter()
          .all(|s| s.owners == 0 || s.slice.is_some()),
        "Envoy handed over every chunk a piece of which is kept"
      );
    }
    read.over.set(true);
    let unused: SmallVec<[EnvoySlice; 8]> = read
      .slots
      .borrow_mut()
      .iter_mut()
      .filter(|s| s.owners == 0)
      .filter_map(|s| s.slice.take())
      .collect();
    drop(unused);
    keep_read(&read);
  }
}

impl Drop for Lending {
  fn drop(&mut self) {
    self.end(|source, slices| {
      crate::downstream::with_connection(|c| c.take_read(source, slices));
    });
  }
}

/// Runs `f` while `chunks`, which Envoy read from `source`, are lent, as [`Lending`] does.
pub fn lend<R>(source: ReadSource, chunks: &[(*const u8, usize)], f: impl FnOnce() -> R) -> R {
  let _lending = Lending::start(source, chunks);
  f()
}

/// Whether Envoy lends what is being read.
pub fn lending() -> bool {
  LENT.with(|l| l.borrow().active)
}

/// `bytes` shared with what Envoy lent, if they are a piece of one chunk of it.
pub fn borrow(bytes: &[u8]) -> Option<Bytes> {
  let at = bytes.as_ptr() as usize;
  let end = at + bytes.len();
  LENT.with(|l| {
    let mut l = l.borrow_mut();
    let lent = Some(&mut *l).filter(|l| l.active)?;
    let index = lent.find(at, end)?;
    let owner = lent.owner(index)?;
    let base = owner.as_ptr() as usize;
    if at < base {
      return None;
    }
    if end < base + owner.len() {
      return Some(owner.slice(at - base .. end - base));
    }
    // No piece of the chunk mostly comes after one that reaches its end, so the piece takes the
    // owner rather than shares it: a piece that does come makes another.
    let mut owner = lent.owners[index].take()?;
    owner.advance(at - base);
    Some(owner)
  })
}

/// A write some pieces of which lie in the read being handled, for Envoy to move out of it.
pub struct Moved {
  pieces: SmallVec<[abi::envoy_dynamic_module_type_module_buffer; 16]>,
  /// The other pieces, which Envoy refers to until it releases them.
  owned: SmallVec<[Bytes; 8]>,
  /// The last chunk a piece is moved from, and where in it the piece ends.
  last: (usize, usize),
}

/// `body` to write with Envoy moving its pieces that lie in the read being handled, or back if it
/// has none. If something else still refers to what the write would move out of the read, `take`
/// has Envoy hand the read over instead, and the body comes back with its pieces in that.
pub fn moved(
  body: Body,
  take: impl FnOnce(ReadSource, &mut Vec<EnvoySlice>),
) -> Result<Moved, Body> {
  if matches!(body, Body::Owned(_)) {
    return Err(body);
  }
  LENT.with(|l| {
    let mut l = l.borrow_mut();
    let Some(lent) = Some(&mut *l).filter(|l| l.active && !l.taken) else {
      return Err(body);
    };
    let Some(read) = lent.read.clone() else {
      return Err(body);
    };
    // The chunk each piece lies in, if any, and the last of them, if they are in order. The room
    // for them is made at once, as a write of a large body has many pieces.
    let mut places: SmallVec<[Option<usize>; 16]> = SmallVec::with_capacity(body.parts().len());
    let mut last: Option<(usize, usize)> = None;
    let mut ordered = true;
    {
      let slots = read.slots.borrow();
      for part in body.parts() {
        let at = part.as_ptr() as usize;
        let end = at + part.len();
        let place = lent
          .find(at, end)
          .filter(|&c| at >= slots[c].start && slots[c].start < slots[c].end);
        if let Some(chunk) = place {
          if let Some((c, e)) = last {
            ordered &= chunk > c || (chunk == c && at >= e);
          }
          last = Some((chunk, end));
        }
        places.push(place);
      }
    }
    let Some(last) = last else {
      return Err(body);
    };
    // The parts are taken where they are, as the pieces are large; their box goes back to the
    // worker with the body.
    let mut body = body;
    let mut one = SmallVec::new();
    let parts: &mut SmallVec<[Bytes; 8]> = match &mut body {
      Body::Shared(b) => {
        one.push(std::mem::take(b));
        &mut one
      },
      Body::Pieces(p) => &mut p.parts,
      Body::Owned(_) => unreachable!(),
    };
    let mut pieces = SmallVec::with_capacity(places.len());
    let mut owned = SmallVec::with_capacity(places.iter().filter(|p| p.is_none()).count());
    for (part, place) in parts.drain(..).zip(&places) {
      pieces.push(abi::envoy_dynamic_module_type_module_buffer {
        ptr: part.as_ptr() as *const _ as *mut _,
        length: part.len(),
      });
      if place.is_none() {
        owned.push(part);
      }
    }
    drop(body);
    // What refers to the chunks up to the last piece, other than this write, keeps them.
    for owner in lent.owners.iter_mut().take(last.0 + 1) {
      drop(owner.take());
    }
    let kept = read.slots.borrow()[..= last.0].iter().any(|s| s.owners > 0);
    if ordered && !kept {
      return Ok(Moved {
        pieces,
        owned,
        last,
      });
    }
    TAKES.with(|t| t.set(t.get() + 1));
    lent.take(take);
    let mut owned = owned.into_iter();
    let mut parts = parts_with_capacity(pieces.len());
    for (piece, place) in pieces.iter().zip(places) {
      let part = match place {
        None => owned.next(),
        Some(chunk) => lent.owner(chunk).map(|owner| {
          let at = piece.ptr as usize - owner.as_ptr() as usize;
          owner.slice(at .. at + piece.length)
        }),
      };
      parts.extend(part);
    }
    Err(Body::from_parts(parts))
  })
}

/// Envoy copies a piece of the module's shorter than this rather than refer to it, so a write
/// whose pieces of the module's are all shorter needs no release.
pub const ENVOY_COPIES_BELOW: usize = 512;

impl Moved {
  /// Gives the write to Envoy: `give` is called with its pieces, a release function for those
  /// Envoy does not move, which Envoy moves pieces only with, and its argument, and says whether
  /// Envoy took them.
  pub fn give(
    self,
    give: impl FnOnce(
      &[abi::envoy_dynamic_module_type_module_buffer],
      Option<unsafe extern "C" fn(*mut std::ffi::c_void)>,
      *mut std::ffi::c_void,
    ) -> bool,
  ) {
    unsafe extern "C" fn release(ctx: *mut std::ffi::c_void) {
      if !ctx.is_null() {
        // SAFETY: `ctx` is the box `give` leaked, released once.
        drop(unsafe { Box::from_raw(ctx as *mut SmallVec<[Bytes; 8]>) });
      }
    }
    let Moved {
      pieces,
      owned,
      last,
    } = self;
    // Pieces that Envoy copies need only last the call.
    let mut copied = Some(owned);
    let owned = copied
      .take_if(|o| o.iter().any(|p| p.len() >= ENVOY_COPIES_BELOW))
      .map(|o| Box::into_raw(Box::new(o)));
    let ctx = owned.map_or(std::ptr::null_mut(), |o| o.cast());
    let taken = give(&pieces, Some(release), ctx);
    drop(copied);
    if !taken {
      if let Some(owned) = owned {
        // SAFETY: Envoy did not take the box, so it is still ours.
        drop(unsafe { Box::from_raw(owned) });
      }
      return;
    }
    LENT.with(|l| {
      let l = l.borrow();
      let Some(read) = l.read.as_ref().filter(|_| l.active) else {
        return;
      };
      let mut slots = read.slots.borrow_mut();
      for slot in &mut slots[.. last.0] {
        slot.start = slot.end;
      }
      slots[last.0].start = last.1;
    });
  }
}

#[derive(Clone)]
pub enum Body {
  Owned(Vec<u8>),
  Shared(Bytes),
  /// Pieces of what a codec read at once, as one body: they go on as they are, and are joined,
  /// once, only for what needs the bytes in one place.
  Pieces(PiecesBox),
}

/// The boxes of pieces a worker keeps.
const SPARE_PIECES: usize = 256;

thread_local! {
  /// The boxes of pieces that went, for the next pieces.
  static PIECE_BOXES: Spares<Pieces> = const { Spares::new(SPARE_PIECES) };
}

/// [`Pieces`] in a box that the worker keeps for the next pieces once they go.
pub type PiecesBox = Kept<Pieces>;

impl Spare for Pieces {
  fn spares() -> &'static std::thread::LocalKey<Spares<Self>> {
    &PIECE_BOXES
  }
}

/// The vectors of parts that spilled a worker keeps, as many as a burst of streams of many
/// messages asks for.
const SPARE_SPILLED_PARTS: usize = 64;

/// The most parts a kept vector has room for, so that the vector of a long body does not stay.
const MOST_PARTS: usize = 64;

thread_local! {
  /// The vectors of parts that spilled out of bodies that went, for the next bodies.
  static SPILLED_PARTS: crate::spare::Shelf<Vec<Bytes>> =
    const { crate::spare::Shelf::new(SPARE_SPILLED_PARTS) };
}

/// Room for `n` parts: inline for a few, or else in a vector the worker kept if there is one.
pub(crate) fn parts_with_capacity(n: usize) -> SmallVec<[Bytes; 8]> {
  if n <= 8 {
    return SmallVec::new();
  }
  match SPILLED_PARTS.try_with(crate::spare::Shelf::take) {
    Ok(Some(mut kept)) => {
      kept.reserve(n);
      SmallVec::from_vec(kept)
    },
    _ => SmallVec::with_capacity(n.next_power_of_two()),
  }
}

/// Makes room for `more` parts, in a vector the worker kept if they spill.
fn reserve_parts(parts: &mut SmallVec<[Bytes; 8]>, more: usize) {
  let n = parts.len() + more;
  if n <= parts.capacity() {
    return;
  }
  if parts.spilled() {
    parts.reserve(more);
  } else {
    let mut room = parts_with_capacity(n);
    room.extend(parts.drain(..));
    *parts = room;
  }
}

/// Keeps the vector of parts that spilled, for the next parts that do, unless it is long.
pub(crate) fn keep_parts(parts: SmallVec<[Bytes; 8]>) {
  if !parts.spilled() || parts.capacity() > MOST_PARTS {
    return;
  }
  let mut kept = parts.into_vec();
  // The parts go before the vectors are borrowed, as their owners may go back to the worker too.
  kept.clear();
  let _ = SPILLED_PARTS.try_with(|s| s.keep(kept));
}

/// How many vectors of parts this worker keeps.
#[cfg(test)]
fn kept_parts() -> usize {
  SPILLED_PARTS.with(crate::spare::Shelf::kept)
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

impl Drop for Pieces {
  fn drop(&mut self) {
    if self.parts.spilled() {
      keep_parts(std::mem::take(&mut self.parts));
    }
  }
}

impl Pieces {
  /// `first` as the first of pieces, in a box the worker kept, where they are written in place:
  /// pieces moved into the box would be copied whole.
  fn boxed(first: Bytes) -> PiecesBox {
    // SAFETY: each field is written once, through a pointer to the box's value.
    unsafe {
      PiecesBox::new_in_place(|p| {
        std::ptr::addr_of_mut!((*p).len).write(first.len());
        std::ptr::addr_of_mut!((*p).joined).write(std::cell::OnceCell::new());
        std::ptr::addr_of_mut!((*p).parts).write(SmallVec::new());
        (*p).parts.push(first);
      })
    }
  }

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

  fn into_vec(mut self) -> Vec<u8> {
    match self.joined.take() {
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

  fn size_hint(&self) -> (usize, Option<usize>) {
    let n = match self {
      Parts::One(one) => one.is_some() as usize,
      Parts::Many(many) => many.len(),
    };
    (n, Some(n))
  }
}

impl ExactSizeIterator for Parts<'_> {}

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
      Body::Pieces(p) => p.into_inner().into_vec(),
    }
  }

  /// The bytes as `Bytes`, which an owned vector becomes without a copy.
  pub fn into_bytes(self) -> Bytes {
    match self {
      Body::Owned(v) => Bytes::from(v),
      Body::Shared(b) => b,
      Body::Pieces(p) => Bytes::from(p.into_inner().into_vec()),
    }
  }

  /// Drops the bytes, whose buffer the worker keeps for a head or a map if they are owned.
  pub fn recycle(self) {
    if let Body::Owned(bytes) = self {
      crate::spare::keep_buffer(bytes);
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

  /// Puts the body's pieces at the end of `parts`, none of them copied, and leaves the vector of
  /// pieces that spilled to the worker.
  pub fn put_parts(self, parts: &mut SmallVec<[Bytes; 8]>) {
    match self {
      Body::Pieces(mut p) => {
        reserve_parts(parts, p.parts.len());
        parts.extend(p.parts.drain(..));
      },
      one if one.is_empty() => {},
      one => {
        reserve_parts(parts, 1);
        parts.push(one.into_bytes());
      },
    }
  }

  /// A body of `parts`, in order, none of them copied.
  pub fn from_parts(mut parts: SmallVec<[Bytes; 8]>) -> Body {
    parts.retain(|p| !p.is_empty());
    match parts.len() {
      0 => Body::default(),
      1 => Body::Shared(parts.swap_remove(0)),
      _ => Body::Pieces(PiecesBox::new(Pieces {
        len: parts.iter().map(Bytes::len).sum(),
        parts,
        joined: std::cell::OnceCell::new(),
      })),
    }
  }

  /// The first `n` bytes, which the body keeps the rest of: neither is copied, and pieces stay
  /// pieces.
  pub fn split_to(&mut self, n: usize) -> Body {
    if n == 0 {
      return Body::default();
    }
    if n >= self.len() {
      return std::mem::take(self);
    }
    if let Body::Pieces(pieces) = self {
      let (mut whole, mut left) = (0, n);
      while pieces.parts[whole].len() <= left {
        left -= pieces.parts[whole].len();
        whole += 1;
      }
      let mut front = parts_with_capacity(whole + 1);
      front.extend(pieces.parts.drain(.. whole));
      if left > 0 {
        front.push(pieces.parts[0].split_to(left));
      }
      pieces.len -= n;
      pieces.joined = std::cell::OnceCell::new();
      if pieces.parts.len() == 1 {
        let last = pieces.parts.pop().unwrap_or_default();
        *self = Body::Shared(last);
      }
      return Body::from_parts(front);
    }
    let mut bytes = std::mem::take(self).into_bytes();
    let front = bytes.split_to(n);
    *self = Body::Shared(bytes);
    Body::Shared(front)
  }

  /// Hands the first `k` parts, but never the last, to `each` in order, and keeps the rest: none
  /// is copied, and the parts left move once rather than after each part.
  pub fn split_parts_to(&mut self, k: usize, mut each: impl FnMut(Bytes)) {
    let Body::Pieces(pieces) = self else {
      return;
    };
    let k = k.min(pieces.parts.len() - 1);
    if k == 0 {
      return;
    }
    let mut n = 0;
    for part in pieces.parts.drain(.. k) {
      n += part.len();
      each(part);
    }
    pieces.len -= n;
    pieces.joined = std::cell::OnceCell::new();
    if pieces.parts.len() == 1 {
      let last = pieces.parts.pop().unwrap_or_default();
      *self = Body::Shared(last);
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
      first => Pieces::boxed(first.into_bytes()),
    };
    pieces.len += other.len();
    match other {
      Body::Pieces(mut theirs) => {
        let parts = &mut theirs.parts;
        if !pieces.parts.spilled() && parts.capacity() >= parts.len() + pieces.parts.len() {
          // The parts that spilled have room for these before them, and their box takes the
          // place of this one.
          parts.insert_many(0, pieces.parts.drain(..));
          theirs.len = pieces.len;
          theirs.joined = std::cell::OnceCell::new();
          std::mem::swap(&mut pieces, &mut theirs);
        } else {
          reserve_parts(&mut pieces.parts, parts.len());
          pieces.parts.extend(parts.drain(..));
        }
      },
      one => {
        reserve_parts(&mut pieces.parts, 1);
        pieces.parts.push(one.into_bytes());
      },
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

/// Fuzz targets run without Envoy, which defines this. Tests define their own.
#[cfg(all(fuzzing, not(test)))]
#[no_mangle]
extern "C" fn envoy_dynamic_module_callback_network_slice_release(_: *mut std::ffi::c_void) {}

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
  fn the_chunk_of_a_piece_is_found_wherever_the_one_before_was() {
    let buf = [0u8; 400];
    let at = |i: usize| buf.as_ptr() as usize + i;
    // Chunks out of the order of where they are, two next to each other, and an empty one.
    let chunks = [
      (buf[200 ..].as_ptr(), 100),
      (buf.as_ptr(), 100),
      (buf[100 ..].as_ptr(), 100),
      (buf[300 ..].as_ptr(), 0),
    ];
    let lent = Lent::new(ReadSource::Downstream, &chunks);
    let found: Vec<Option<usize>> = [
      (200, 250),
      (250, 300),
      (0, 50),
      (100, 150),
      (150, 200),
      (40, 60),
      (90, 110),
      (100, 100),
      (300, 300),
      (199, 201),
      (350, 360),
      (0, 100),
    ]
    .iter()
    .map(|&(a, b)| {
      let found = lent.find(at(a), at(b));
      assert_eq!(found, lent.search(at(a), at(b)), "{a}..{b}");
      assert_eq!(found, lent.scan(at(a), at(b)), "{a}..{b}");
      found
    })
    .collect();
    assert_eq!(
      found,
      [
        Some(0),
        Some(0),
        Some(1),
        Some(2),
        Some(2),
        Some(1),
        None,
        Some(2),
        Some(0),
        None,
        None,
        Some(1),
      ]
    );
  }

  #[test]
  fn a_piece_outside_where_the_chunks_lie_is_in_none() {
    let buf = [0u8; 400];
    let at = |i: usize| buf.as_ptr() as usize + i;
    let few = [(buf[100 ..].as_ptr(), 50), (buf[250 ..].as_ptr(), 50)];
    let many: Vec<(*const u8, usize)> = (10 .. 30)
      .flat_map(|i| [(buf[i * 10 ..].as_ptr(), 10); 4])
      .collect();
    assert!(many.len() > SCANNED);
    for chunks in [&few[..], &many[..]] {
      let lent = Lent::new(ReadSource::Downstream, chunks);
      assert_eq!(lent.span, (at(100), at(300)));
      for (a, b) in [(0, 10), (90, 101), (299, 301), (300, 310), (390, 400)] {
        assert_eq!(lent.find(at(a), at(b)), None, "{a}..{b}");
      }
      assert_eq!(lent.find(at(100), at(105)), Some(0));
    }
    let lent = Lent::new(ReadSource::Downstream, &few);
    assert_eq!(lent.find(at(160), at(170)), None, "between the chunks");
    assert_eq!(lent.find(at(299), at(300)), Some(1));
    assert_eq!(
      lent.find(at(300), at(300)),
      Some(1),
      "where the last chunk ends"
    );
    let empty = Lent::new(ReadSource::Downstream, &[(buf.as_ptr(), 0)]);
    assert_eq!(empty.find(at(0), at(0)), None);
  }

  #[test]
  fn pieces_are_found_near_the_last_one_from_the_first_chunk_again_and_anywhere() {
    let buf = [0u8; 200];
    let at = |i: usize| buf.as_ptr() as usize + i;
    let chunks: Vec<(*const u8, usize)> =
      (0 .. 12).map(|i| (buf[i * 10 ..].as_ptr(), 10)).collect();
    let few = &chunks[.. 3];
    for chunks in [&chunks[..], few] {
      let lent = Lent::new(ReadSource::Downstream, chunks);
      let n = chunks.len();
      for chunk in [0, 3, 3, 7, 0, 11, 2, 10, 1, 9, 5, 4, 8, 6, 0] {
        let (a, b) = (at(chunk * 10 + 2), at(chunk * 10 + 9));
        let expected = (chunk < n).then_some(chunk);
        assert_eq!(lent.find(a, b), expected, "chunk {chunk} of {n}");
      }
      assert_eq!(lent.find(at(n * 10 - 5), at(n * 10 + 5)), None);
      assert_eq!(lent.find(at(150), at(155)), None);
    }
  }

  #[test]
  fn a_read_lent_in_place_of_another_finds_pieces_in_its_own_chunks() {
    let buf = [0u8; 800];
    let at = |i: usize| buf.as_ptr() as usize + i;
    let chunks = |from: usize| -> Vec<(*const u8, usize)> {
      (0 .. 2 * SCANNED)
        .rev()
        .map(|i| (buf[from + i * 10 ..].as_ptr(), 10))
        .collect()
    };
    let (first, second) = (chunks(0), chunks(400));
    let mut lent = Lent::new(ReadSource::Downstream, &first);
    let last = first.len() - 1;
    assert_eq!(lent.find(at(5), at(8)), Some(last));
    assert_eq!(lent.find(at(15), at(18)), Some(last - 1));
    lent.lend(ReadSource::Downstream, &second);
    assert_eq!(lent.find(at(5), at(8)), None);
    assert_eq!(lent.find(at(15), at(18)), None);
    assert_eq!(lent.find(at(405), at(408)), Some(last));
    assert_eq!(lent.find(at(425), at(428)), Some(last - 2));
    lent.lend(ReadSource::Downstream, &first);
    assert_eq!(lent.find(at(425), at(428)), None);
    assert_eq!(lent.find(at(25), at(28)), Some(last - 2));
  }

  #[test]
  fn memory_between_chunks_that_a_piece_was_not_in_is_not_looked_through_again() {
    let buf = [0u8; 400];
    let at = |i: usize| buf.as_ptr() as usize + i;
    // Chunks of ten bytes with ten between them.
    let chunks = |n: usize| -> Vec<(*const u8, usize)> {
      (0 .. n).map(|i| (buf[i * 20 ..].as_ptr(), 10)).collect()
    };
    let (few, many) = (chunks(4), chunks(12));
    assert!(many.len() > SCANNED);
    for chunks in [&few[..], &many[..]] {
      let n = chunks.len();
      let lent = Lent::new(ReadSource::Downstream, chunks);
      assert_eq!(lent.find(at(42), at(45)), Some(2));
      assert_eq!(lent.find(at(52), at(55)), None);
      assert_eq!(lent.gap.get(), (at(50), at(60)), "of {n}");
      assert!(!lent.sorted.get(), "the chunks of {n} looked through once");
      assert_eq!(lent.find(at(50), at(60)), None);
      assert!(!lent.sorted.get(), "the gap of {n} not looked through");
      assert_eq!(lent.find(at(8), at(12)), None, "over a chunk's end");
      assert_eq!(lent.gap.get(), (at(50), at(60)), "of {n}");
      assert_eq!(lent.sorted.get(), n > SCANNED, "of {n}");
      assert_eq!(lent.find(at(32), at(35)), None);
      assert_eq!(lent.gap.get(), (at(30), at(40)), "of {n}");
      assert_eq!(lent.find(at(49), at(50)), Some(2));
      assert_eq!(lent.find(at(60), at(70)), Some(3));
      assert_eq!(lent.find(at(30), at(40)), None);
      assert_eq!(lent.find(at(35), at(41)), None);
      assert_eq!(lent.find(at(40), at(42)), Some(2));
    }
    // A read lent after it may have a chunk where the gap of the read before was.
    let mut lent = Lent::new(ReadSource::Downstream, &many);
    assert_eq!(lent.find(at(52), at(55)), None);
    let shifted: Vec<(*const u8, usize)> = (0 .. 12)
      .rev()
      .map(|i| (buf[i * 20 + 10 ..].as_ptr(), 10))
      .collect();
    lent.lend(ReadSource::Downstream, &shifted);
    assert_eq!(lent.find(at(52), at(55)), Some(9));
  }

  #[test]
  fn the_chunk_of_a_piece_is_found_among_more_chunks_than_are_scanned() {
    let buf = [0u8; 400];
    let at = |i: usize| buf.as_ptr() as usize + i;
    // Chunks of ten bytes, from the last to the first, and an empty one between each.
    let chunks: Vec<(*const u8, usize)> = (0 .. 40)
      .rev()
      .flat_map(|i| [(buf[i * 10 ..].as_ptr(), 10), (buf[i * 10 ..].as_ptr(), 0)])
      .collect();
    assert!(chunks.len() > SCANNED);
    let lent = Lent::new(ReadSource::Downstream, &chunks);
    let found: Vec<Option<usize>> = [
      (0, 5),
      (395, 400),
      (10, 10),
      (400, 400),
      (55, 65),
      (400, 401),
    ]
    .iter()
    .map(|&(a, b)| lent.find(at(a), at(b)))
    .collect();
    assert_eq!(found, [Some(78), Some(0), Some(76), Some(0), None, None]);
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
  fn a_piece_to_the_end_of_a_chunk_takes_its_owner_and_one_after_it_makes_another() {
    let data = b"0123456789".to_vec();
    let chunks = [(data.as_ptr(), data.len())];
    let mut connection = FakeConnection {
      read: Some((
        ReadSource::Downstream,
        vec![(data.as_ptr() as usize, data.len())],
      )),
      ..Default::default()
    };
    let cached = || LENT.with_borrow(|l| l.owners.first().is_some_and(Option::is_some));
    let owners = || LENT.with_borrow(|l| l.read.as_ref().map(|r| r.slots.borrow()[0].owners));
    released();
    let (head, tail, again, whole) = crate::downstream::scoped(&mut connection, || {
      lend(ReadSource::Downstream, &chunks, || {
        let head = borrow(&data[.. 4]).unwrap();
        assert!(cached(), "a piece short of the end shares the owner");
        let tail = borrow(&data[6 ..]).unwrap();
        assert!(!cached(), "a piece to the end takes it");
        assert_eq!(owners(), Some(1));
        let again = borrow(&data[2 .. 8]).unwrap();
        let whole = borrow(&data[..]).unwrap();
        assert_eq!(
          owners(),
          Some(2),
          "the second owner, taken by the whole chunk"
        );
        assert!(!cached());
        (head, tail, again, whole)
      })
    });
    assert_eq!(
      (&head[..], &tail[..], &again[..], &whole[..]),
      (&b"0123"[..], &b"6789"[..], &b"234567"[..], &data[..])
    );
    assert_eq!(whole.as_ptr(), data.as_ptr());
    for piece in [head, tail, again] {
      drop(piece);
      assert!(released().is_empty());
    }
    drop(whole);
    assert_eq!(released(), [1]);
  }

  #[test]
  fn a_read_nothing_refers_to_holds_the_next_read() {
    let data = b"abcdef".to_vec();
    let chunks = [(data.as_ptr(), data.len())];
    let mut connection = FakeConnection {
      read: Some((
        ReadSource::Downstream,
        vec![(data.as_ptr() as usize, data.len())],
      )),
      ..Default::default()
    };
    let kept = || READS.with_borrow(Vec::len);
    released();
    crate::downstream::scoped(&mut connection, || {
      lend(ReadSource::Downstream, &chunks, || ());
      assert_eq!(kept(), 0, "a read nothing was lent from");
      lend(ReadSource::Downstream, &chunks, || {
        drop(Body::lent(&data[1 ..]));
      });
      assert_eq!(kept(), 1, "a read whose pieces went with it");
      let piece = lend(ReadSource::Downstream, &chunks, || {
        let piece = Body::lent(&data[2 ..]);
        assert_eq!(kept(), 0, "the next read took it");
        piece
      });
      assert_eq!((kept(), &piece[..]), (0, &b"cdef"[..]));
      assert!(released().is_empty());
      drop(piece);
      assert_eq!(released(), [1]);
      assert_eq!(kept(), 1, "a read whose last piece went after it");
    });
  }

  #[test]
  fn a_read_within_a_read_lends_its_own_chunks_then_the_outer_ones_again() {
    let outer = b"outer".to_vec();
    let inner = b"inner".to_vec();
    let outer_chunks = [(outer.as_ptr(), outer.len())];
    let inner_chunks = [(inner.as_ptr(), inner.len())];
    let shared =
      |body: &Body, bytes: &[u8]| matches!(body, Body::Shared(b) if b.as_ptr() == bytes.as_ptr());
    let mut connection = FakeConnection::default();
    crate::downstream::scoped(&mut connection, || {
      lend(ReadSource::Downstream, &outer_chunks, || {
        let before = Body::lent(&outer[1 ..]);
        assert!(shared(&before, &outer[1 ..]));
        lend(ReadSource::Upstream(7), &inner_chunks, || {
          assert!(shared(&Body::lent(&inner[1 ..]), &inner[1 ..]));
          assert!(
            matches!(Body::lent(&outer[2 ..]), Body::Owned(_)),
            "only the inner read is lent"
          );
        });
        assert!(lending());
        assert!(shared(&Body::lent(&outer[2 ..]), &outer[2 ..]));
        assert!(matches!(Body::lent(&inner[1 ..]), Body::Owned(_)));
        assert_eq!(before, b"uter");
      });
      assert!(!lending());
      lend(ReadSource::Downstream, &inner_chunks, || {
        assert!(shared(&Body::lent(&inner[3 ..]), &inner[3 ..]));
      });
    });
    assert!(!lending());
    assert_eq!(connection.reads_taken, 0);
  }

  #[test]
  fn a_piece_nothing_keeps_past_the_read_is_not_handed_over() {
    let data = b"data".to_vec();
    let chunks = [(data.as_ptr(), data.len())];
    let mut connection = FakeConnection {
      read: Some((
        ReadSource::Downstream,
        vec![(data.as_ptr() as usize, data.len())],
      )),
      ..Default::default()
    };
    let len = crate::downstream::scoped(&mut connection, || {
      lend(ReadSource::Downstream, &chunks, || {
        let body = Body::lent(&data[1 ..]);
        assert!(matches!(&body, Body::Shared(b) if b.as_ptr() == data[1 ..].as_ptr()));
        body.len()
      })
    });
    assert_eq!(len, 3);
    assert_eq!(connection.reads_taken, 0);
    // Outside the read, a piece is copied.
    assert!(matches!(Body::lent(&data), Body::Owned(_)));
  }

  /// Reads `chunks` from `source` while `f` runs, with what Envoy hands over of them, and how many
  /// times it did.
  fn reading<R>(source: ReadSource, chunks: &[&[u8]], f: impl FnOnce() -> R) -> (R, u32) {
    let spans: Vec<(*const u8, usize)> = chunks.iter().map(|c| (c.as_ptr(), c.len())).collect();
    let mut connection = FakeConnection {
      read: Some((
        source,
        spans.iter().map(|&(p, n)| (p as usize, n)).collect(),
      )),
      ..Default::default()
    };
    let r = crate::downstream::scoped(&mut connection, || {
      let lending = Lending::start(source, &spans);
      let r = f();
      lending.finish(|source, slices| {
        crate::downstream::with_connection(|c| c.take_read(source, slices));
      });
      r
    });
    (r, connection.reads_taken)
  }

  fn handed_over(source: ReadSource, slices: &mut Vec<EnvoySlice>) {
    crate::downstream::with_connection(|c| c.take_read(source, slices));
  }

  /// The pieces `moved` gives Envoy, each as its address and bytes, and whether it gave memory of
  /// its own for Envoy to release.
  fn give(moved: Moved, took: bool) -> (Vec<(usize, Vec<u8>)>, bool) {
    let mut given = Vec::new();
    let mut released = false;
    moved.give(|pieces, release, ctx| {
      for p in pieces {
        // SAFETY: the pieces are valid while `give` runs.
        let bytes = unsafe { std::slice::from_raw_parts(p.ptr as *const u8, p.length) };
        given.push((p.ptr as usize, bytes.to_vec()));
      }
      // Envoy moves pieces only with a release.
      let release = release.expect("a moved write has a release");
      released = !ctx.is_null();
      if took {
        // SAFETY: Envoy releases what it took, once.
        unsafe { release(ctx) };
      }
      took
    });
    (given, released)
  }

  #[test]
  fn a_piece_is_found_in_chunks_in_any_order_of_where_they_are() {
    let read = b"abcdefghijkl".to_vec();
    // The chunks are given against the order of their addresses, and one is empty.
    let (third, second, first) = (&read[8 ..], &read[4 .. 8], &read[.. 4]);
    let ((pieces, across, outside), taken) = reading(
      ReadSource::Downstream,
      &[third, &read[4 .. 4], second, first],
      || {
        let pieces: Vec<Body> = [&read[9 .. 11], &read[4 .. 8], &read[.. 1]]
          .into_iter()
          .map(Body::lent)
          .collect();
        let across = Body::lent(&read[2 .. 6]);
        let outside = Body::lent(b"zz");
        (pieces, across, outside)
      },
    );
    for (piece, at) in pieces.iter().zip([9, 4, 0]) {
      assert!(matches!(piece, Body::Shared(b) if b.as_ptr() == read[at ..].as_ptr()));
    }
    assert!(matches!(&across, Body::Owned(v) if v == b"cdef"));
    assert!(matches!(&outside, Body::Owned(v) if v == b"zz"));
    assert_eq!(taken, 1);
  }

  #[test]
  fn a_write_moves_the_pieces_of_the_read_nothing_else_keeps() {
    let first = b"HEAD body".to_vec();
    let second = b"more tail".to_vec();
    let source = ReadSource::Upstream(3);
    let takes_before = takes();
    let ((given, released), taken) = reading(source, &[&first, &second], || {
      let mut body = Body::lent(&first[5 ..]);
      body.append(Body::from(&b"|"[..]));
      body.append(Body::lent(&second[.. 4]));
      let moved = moved(body, |_, _| panic!("nothing is handed over"))
        .ok()
        .unwrap();
      let given = give(moved, true);
      // What is left of the last chunk is still lent, from where the write left it; what came
      // before is gone, so a piece of it is copied.
      let rest = Body::lent(&second[5 ..]);
      assert!(matches!(&rest, Body::Shared(b) if b.as_ptr() == second[5 ..].as_ptr()));
      assert!(matches!(Body::lent(&second[.. 2]), Body::Owned(_)));
      assert!(matches!(Body::lent(&first[5 ..]), Body::Owned(_)));
      given
    });
    assert_eq!(
      given,
      [
        (first[5 ..].as_ptr() as usize, b"body".to_vec()),
        (given[1].0, b"|".to_vec()),
        (second.as_ptr() as usize, b"more".to_vec()),
      ]
    );
    // Envoy copies the module's short piece, which needs no release.
    assert!(!released);
    assert_eq!(taken, 0);
    assert_eq!(takes(), takes_before);
  }

  #[test]
  fn pieces_are_written_in_a_box_the_worker_kept_and_give_it_back() {
    let boxes = || PIECE_BOXES.with(Spares::kept);
    let piece = |i: u8| Body::from(Bytes::from(vec![i; 2]));
    let two = || {
      let mut b = piece(0);
      b.append(piece(1));
      b
    };
    drop((two(), two()));
    let kept = boxes();
    assert!(kept >= 2);
    let b = two();
    assert_eq!(boxes(), kept - 1);
    assert_eq!((b.len(), b.parts().count()), (4, 2));
    assert_eq!(
      b.parts().flatten().copied().collect::<Vec<u8>>(),
      [0, 0, 1, 1]
    );
    let mut nine = piece(2);
    for i in 3 .. 11 {
      nine.append(piece(i));
    }
    assert_eq!(boxes(), kept - 2);
    assert_eq!(nine.len(), 18, "joined before they are appended");
    assert_eq!(&nine[.. 2], [2, 2]);
    let mut b = b;
    // The nine pieces' vector has room for these two before them, and their box takes the place
    // of the one these two were in.
    b.append(nine);
    assert_eq!(boxes(), kept - 1);
    assert_eq!(b.len(), 22);
    let expected: Vec<u8> = (0 .. 11u8).flat_map(|i| [i; 2]).collect();
    assert_eq!(b.parts().flatten().copied().collect::<Vec<u8>>(), expected);
    assert_eq!(&b[..], expected);
    drop(b);
    assert_eq!(boxes(), kept);
  }

  #[test]
  fn pieces_put_into_other_parts_leave_their_vector_to_the_worker() {
    let mut nine = Body::default();
    for i in 0 .. 9u8 {
      nine.append(Body::from(Bytes::from(vec![i])));
    }
    let mut out = SmallVec::with_capacity(16);
    nine.put_parts(&mut out);
    assert_eq!(out.len(), 9);
    assert_eq!(kept_parts(), 1);
    let mut few = SmallVec::new();
    Body::from_parts(out).put_parts(&mut few);
    assert!(few.spilled(), "the parts take the vector kept");
    assert_eq!((few.len(), kept_parts()), (9, 1));
  }

  #[test]
  fn a_moved_write_of_many_pieces_leaves_their_vector_to_the_worker() {
    let read = b"abcdefghij".to_vec();
    let ((before, after, given), _) = reading(ReadSource::Downstream, &[&read], || {
      let mut body = Body::default();
      for i in 0 .. read.len() {
        body.append(Body::lent(&read[i .. i + 1]));
        body.append(Body::from(&b"|"[..]));
      }
      let before = kept_parts();
      let moved = moved(body, handed_over).ok().unwrap();
      let after = kept_parts();
      (before, after, give(moved, true).0.len())
    });
    assert_eq!((after, given), (before + 1, 20));
  }

  #[test]
  fn only_a_long_piece_of_the_modules_needs_a_release() {
    let read = b"HEAD body".to_vec();
    for len in [ENVOY_COPIES_BELOW - 1, ENVOY_COPIES_BELOW] {
      let own = Bytes::from(vec![b'o'; len]);
      let ((given, released), _) = reading(ReadSource::Downstream, &[&read], || {
        let mut body = Body::lent(&read[5 ..]);
        body.append(Body::from(own.clone()));
        give(moved(body, handed_over).ok().unwrap(), true)
      });
      assert_eq!(given[1].0, own.as_ptr() as usize);
      assert_eq!(released, len >= ENVOY_COPIES_BELOW, "{len}");
      // Released or copied, the write keeps nothing of it.
      assert!(own.is_unique(), "{len}");
    }
  }

  #[test]
  fn a_write_of_only_pieces_of_the_read_has_nothing_to_release() {
    let read = b"abcdef".to_vec();
    let ((given, released), taken) = reading(ReadSource::Downstream, &[&read], || {
      let first = moved(Body::lent(&read[.. 2]), handed_over).ok().unwrap();
      let given = give(first, true);
      // A later write moves what comes after.
      let second = moved(Body::lent(&read[3 ..]), handed_over).ok().unwrap();
      assert_eq!(
        give(second, true).0,
        [(read[3 ..].as_ptr() as usize, b"def".to_vec())]
      );
      given
    });
    assert_eq!(given, [(read.as_ptr() as usize, b"ab".to_vec())]);
    assert!(!released);
    assert_eq!(taken, 0);
  }

  #[test]
  fn a_write_of_pieces_something_else_keeps_has_envoy_hand_the_read_over() {
    let read = b"HEAD body".to_vec();
    let takes_before = takes();
    released();
    let ((kept, written), taken) = reading(ReadSource::Downstream, &[&read], || {
      // A retry keeps the body that is written.
      let mut kept = Body::lent(&read[5 ..]);
      let written = moved(kept.share(), handed_over).err().unwrap();
      assert!(matches!(&written, Body::Shared(b) if b.as_ptr() == read[5 ..].as_ptr()));
      // Once handed over, nothing is moved.
      assert!(moved(Body::lent(&read[5 ..]), handed_over).is_err());
      (kept, written)
    });
    assert_eq!(taken, 1);
    assert_eq!(takes(), takes_before + 1);
    assert_eq!(written, b"body");
    drop(kept);
    assert!(released().is_empty());
    drop(written);
    assert_eq!(released(), [1]);
  }

  #[test]
  fn a_write_of_pieces_out_of_order_has_envoy_hand_the_read_over() {
    let read = b"abcdef".to_vec();
    let (written, taken) = reading(ReadSource::Downstream, &[&read], || {
      let mut body = Body::lent(&read[3 ..]);
      body.append(Body::lent(&read[.. 2]));
      let written = moved(body, handed_over).err().unwrap();
      written
        .parts()
        .map(|p| p.as_ptr() as usize)
        .collect::<Vec<_>>()
    });
    assert_eq!(
      written,
      [read[3 ..].as_ptr() as usize, read.as_ptr() as usize]
    );
    assert_eq!(taken, 1);
  }

  #[test]
  fn a_write_with_nothing_of_the_read_goes_as_it_is() {
    let read = b"abcdef".to_vec();
    let own = Bytes::from_static(b"own");
    let (_, taken) = reading(ReadSource::Downstream, &[&read], || {
      // Before anything is lent, and after.
      let body = moved(Body::from(own.clone()), handed_over).err().unwrap();
      assert!(matches!(&body, Body::Shared(b) if b.as_ptr() == own.as_ptr()));
      let lent = Body::lent(&read[1 ..]);
      assert!(matches!(
        moved(Body::from(b"vec".to_vec()), handed_over),
        Err(Body::Owned(_))
      ));
      let body = moved(Body::from(own.clone()), handed_over).err().unwrap();
      assert!(matches!(&body, Body::Shared(b) if b.as_ptr() == own.as_ptr()));
      drop(lent);
    });
    assert_eq!(taken, 0);
    // Without a read, nothing is moved.
    assert!(moved(Body::from(own.clone()), handed_over).is_err());
  }

  #[test]
  fn a_write_envoy_refuses_moves_nothing() {
    let read = b"abcdef".to_vec();
    let own = Bytes::from(vec![b'o'; ENVOY_COPIES_BELOW]);
    let ((given, released), taken) = reading(ReadSource::Downstream, &[&read], || {
      let mut body = Body::lent(&read[.. 3]);
      body.append(Body::from(own.clone()));
      let given = give(moved(body, handed_over).ok().unwrap(), false);
      // The read is as it was.
      let again = Body::lent(&read[.. 3]);
      assert!(matches!(&again, Body::Shared(b) if b.as_ptr() == read.as_ptr()));
      given
    });
    assert_eq!(given.len(), 2);
    assert!(released);
    assert!(own.is_unique());
    assert_eq!(taken, 0);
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
  fn parts_that_spill_take_the_vector_of_parts_that_went() {
    let piece = |i: usize| Body::from(Bytes::from(vec![i as u8; 3]));
    let pieces = |n: usize| {
      let mut b = Body::default();
      for i in 0 .. n {
        b.append(piece(i));
      }
      b
    };
    let spilled = |b: &Body| match b {
      Body::Pieces(p) => p.parts.spilled().then(|| p.parts.as_ptr()),
      _ => None,
    };
    let a = pieces(9);
    let at = spilled(&a).unwrap();
    assert_eq!(kept_parts(), 0);
    drop(a);
    assert_eq!(kept_parts(), 1);
    let mut b = pieces(8);
    assert_eq!(
      (spilled(&b), kept_parts()),
      (None, 1),
      "parts that fit take none"
    );
    b.append(piece(8));
    assert_eq!((spilled(&b), kept_parts()), (Some(at), 0));
    let expected: Vec<u8> = (0 .. 9u8).flat_map(|i| [i; 3]).collect();
    assert_eq!(b.parts().flatten().copied().collect::<Vec<u8>>(), expected);
    let mut c = pieces(2);
    c.append(b);
    assert_eq!(kept_parts(), 0, "the parts appended took the vector");
    assert_eq!(c.len(), 33);
    keep_parts(SmallVec::with_capacity(16));
    let front = c.split_to(30);
    assert_eq!((front.len(), c.len()), (30, 3));
    assert!(spilled(&front).is_some());
    assert_eq!(
      kept_parts(),
      1,
      "the front took one, and the one part left leaves its own"
    );
    drop((c, front));
    assert_eq!(kept_parts(), 2);
    let (mut d, e) = (pieces(9), pieces(9));
    assert_eq!(kept_parts(), 0);
    d.append(e);
    assert_eq!(d.len(), 54);
    assert_eq!(d.parts().count(), 18);
    assert_eq!(kept_parts(), 1, "the parts appended leave their vector");
    drop(d);
    assert_eq!(kept_parts(), 2);
    assert_eq!(pieces(10).into_vec().len(), 30);
    assert_eq!(kept_parts(), 2, "joined parts leave their vector");
    drop(pieces(MOST_PARTS + 1));
    assert_eq!(kept_parts(), 1, "the vector a long body grew is not kept");
    drop(pieces(8));
    assert_eq!(kept_parts(), 1, "nor parts inline");
    for _ in 0 .. SPARE_SPILLED_PARTS + 1 {
      keep_parts(SmallVec::with_capacity(9));
    }
    assert_eq!(kept_parts(), SPARE_SPILLED_PARTS, "no more are kept");
    keep_parts(SmallVec::new());
    let room = parts_with_capacity(9);
    assert!(room.spilled() && room.capacity() >= 9);
    assert_eq!(kept_parts(), SPARE_SPILLED_PARTS - 1);
    assert!(!parts_with_capacity(8).spilled());
  }

  #[test]
  fn a_body_splits_where_asked_without_a_copy() {
    let (a, b, c) = (
      Bytes::from_static(b"ab"),
      Bytes::from_static(b"cde"),
      Bytes::from_static(b"f"),
    );
    let pieces = || {
      let mut body = Body::Shared(a.clone());
      body.append(Body::Shared(b.clone()));
      body.append(Body::Shared(c.clone()));
      body
    };
    let before = joins();
    let parts = |body: &Body| body.parts().map(<[u8]>::to_vec).collect::<Vec<_>>();
    let vecs = |v: &[&[u8]]| v.iter().map(|p| p.to_vec()).collect::<Vec<_>>();
    for (n, front, rest) in [
      (0, vec![], vec![&b"ab"[..], b"cde", b"f"]),
      (1, vec![&b"a"[..]], vec![&b"b"[..], b"cde", b"f"]),
      (2, vec![&b"ab"[..]], vec![&b"cde"[..], b"f"]),
      (4, vec![&b"ab"[..], b"cd"], vec![&b"e"[..], b"f"]),
      (5, vec![&b"ab"[..], b"cde"], vec![&b"f"[..]]),
      (6, vec![&b"ab"[..], b"cde", b"f"], vec![]),
      (9, vec![&b"ab"[..], b"cde", b"f"], vec![]),
    ] {
      let mut body = pieces();
      let split = body.split_to(n);
      assert_eq!(
        (parts(&split), parts(&body)),
        (vecs(&front), vecs(&rest)),
        "at {n}"
      );
      assert_eq!(
        (split.len(), body.len()),
        (n.min(6), 6 - n.min(6)),
        "at {n}"
      );
      assert!(!matches!(split, Body::Pieces(_)) || front.len() > 1);
      assert!(!matches!(body, Body::Pieces(_)) || rest.len() > 1);
    }
    let mut body = pieces();
    let front = body.split_to(3);
    let at = |x: &Body| x.parts().map(<[u8]>::as_ptr).collect::<Vec<_>>();
    assert_eq!(at(&front)[0], a.as_ptr());
    assert_eq!(
      (at(&front)[1], at(&body)[0]),
      (b.as_ptr(), b[1 ..].as_ptr())
    );
    assert_eq!(joins(), before, "nothing joined");
    let mut owned = Body::from(b"xyz".to_vec());
    assert_eq!(
      (owned.split_to(1), owned),
      (Body::from(&b"x"[..]), Body::from(&b"yz"[..]))
    );
    let mut seen = pieces();
    assert_eq!(&seen[..], b"abcdef");
    let front = seen.split_to(1);
    assert_eq!((&front[..], &seen[..]), (&b"a"[..], &b"bcdef"[..]));
    let mut shared = Body::Shared(b.clone());
    let front = shared.split_to(2);
    assert_eq!(
      (front.as_ptr(), shared.as_ptr()),
      (b.as_ptr(), b[2 ..].as_ptr())
    );
  }

  #[test]
  fn a_body_tells_how_many_parts_it_has() {
    let mut pieces = Body::Shared(Bytes::from_static(b"ab"));
    pieces.append(Body::from(vec![1]));
    pieces.append(Body::from(vec![2]));
    for (body, n) in [
      (Body::default(), 0),
      (Body::Shared(Bytes::new()), 0),
      (Body::from(vec![1]), 1),
      (Body::Shared(Bytes::from_static(b"a")), 1),
      (pieces, 3),
    ] {
      let mut parts = body.parts();
      assert_eq!((parts.len(), parts.size_hint()), (n, (n, Some(n))));
      parts.next();
      assert_eq!(parts.len(), n.saturating_sub(1));
    }
  }

  #[test]
  fn the_first_parts_of_a_body_but_the_last_go_without_a_copy() {
    let parts: Vec<Bytes> = (0 .. 12u8)
      .map(|i| Bytes::from(vec![i; i as usize + 1]))
      .collect();
    let pieces = |n: usize| {
      let mut body = Body::default();
      for p in &parts[.. n] {
        body.append(Body::Shared(p.clone()));
      }
      body
    };
    let before = joins();
    let left = |body: &Body| body.parts().map(<[u8]>::as_ptr).collect::<Vec<_>>();
    let at = |r: std::ops::Range<usize>| parts[r].iter().map(|p| p.as_ptr()).collect::<Vec<_>>();
    for (n, k, taken) in [
      (3, 0, 0),
      (3, 1, 1),
      (3, 2, 2),
      (3, 3, 2),
      (3, 9, 2),
      (12, 10, 10),
    ] {
      let mut body = pieces(n);
      assert_eq!(&body[..], &parts[.. n].concat()[..], "joined before");
      let mut got = Vec::new();
      body.split_parts_to(k, |p| got.push(p.as_ptr()));
      assert_eq!(got, at(0 .. taken), "{k} of {n}");
      assert_eq!(left(&body), at(taken .. n), "{k} of {n}");
      let len: usize = parts[taken .. n].iter().map(Bytes::len).sum();
      assert_eq!(body.len(), len, "{k} of {n}");
      assert_eq!(matches!(body, Body::Pieces(_)), n - taken > 1, "{k} of {n}");
      let rest: Vec<u8> = parts[taken .. n].iter().flat_map(|p| p.to_vec()).collect();
      assert_eq!(&body[..], &rest[..], "{k} of {n}");
    }
    assert_eq!(
      joins(),
      before + 6 + 2,
      "joined again only if parts went and pieces are left"
    );
    for mut one in [
      Body::Shared(parts[3].clone()),
      Body::from(vec![1, 2]),
      Body::default(),
    ] {
      let before = one.clone();
      one.split_parts_to(1, |_| panic!("one part stays"));
      assert_eq!(one, before);
    }
  }

  #[test]
  fn the_box_of_pieces_that_went_holds_the_next_pieces() {
    let two = || {
      Body::from_parts(smallvec::smallvec![
        Bytes::from_static(b"ab"),
        Bytes::from_static(b"cd")
      ])
    };
    let kept = || PIECE_BOXES.with(Spares::kept);
    assert_eq!(kept(), 0);
    drop(two());
    assert_eq!(kept(), 1, "a dropped body's box");
    let next = two();
    assert_eq!(kept(), 0);
    let mut parts = SmallVec::new();
    next.put_parts(&mut parts);
    assert_eq!(
      (parts.len(), kept()),
      (2, 1),
      "the box of pieces taken apart"
    );
    let mut joined = two();
    let copy = joined.clone();
    assert_eq!(kept(), 0);
    assert_eq!(
      (copy.into_vec(), &joined[..]),
      (b"abcd".to_vec(), &b"abcd"[..])
    );
    assert_eq!(kept(), 1, "the box of pieces copied out");
    joined.append(Body::from(b"e".to_vec()));
    assert_eq!(kept(), 1, "appended to in its box");
    assert_eq!(joined.into_bytes(), &b"abcde"[..]);
    assert_eq!(kept(), 2, "the box of pieces made one");
    let mut more = two();
    more.append(two());
    assert_eq!((more.parts().count(), kept()), (4, 1));
    let mut moved = Body::from(b"x".to_vec());
    moved.append(Body::from(b"y".to_vec()));
    assert_eq!(kept(), 0);
    drop(moved);
    drop(more);
    assert_eq!(kept(), 2);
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
    let mut parts = smallvec::smallvec![Bytes::from_static(b"x")];
    more.put_parts(&mut parts);
    assert_eq!(parts.len(), 7);
    assert_eq!(Body::from_parts(parts), b"xabcdefabcdef");
    assert_eq!(body.clone().into_vec(), b"abcdef");
    assert_eq!(body.clone().into_bytes(), &b"abcdef"[..]);
    body.make_mut().push(b'g');
    assert!(matches!(&body, Body::Owned(v) if v == b"abcdefg"));
    let mut one = SmallVec::new();
    Body::from(b"z".to_vec()).put_parts(&mut one);
    Body::default().put_parts(&mut one);
    Body::from(Bytes::new()).put_parts(&mut one);
    assert_eq!(one.as_slice(), [Bytes::from_static(b"z")]);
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
