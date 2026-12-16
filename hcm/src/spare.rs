//! Boxes whose values were dropped, kept on a worker for the next values of their type, which
//! would otherwise each take an allocation of their own.

use std::cell::RefCell;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::ops::{Deref, DerefMut};

/// The capacity of a buffer for a message's head, which the buffers a worker keeps have at least.
pub const HEAD_BUFFER: usize = 512;

/// The most capacity of a buffer a worker keeps, so that one long write does not stay.
const MOST_BUFFER: usize = 4096;

/// The buffers a worker keeps.
const SPARE_BUFFERS: usize = 32;

thread_local! {
  /// The buffers of writes that were copied, for the heads of the next messages.
  static BUFFERS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// An empty buffer of [`HEAD_BUFFER`] bytes or more, one this worker kept if there is one.
pub fn head_buffer() -> Vec<u8> {
  buffer(HEAD_BUFFER)
}

/// An empty buffer of `n` bytes or more, and of [`HEAD_BUFFER`] bytes at least, so that the worker
/// keeps it once it goes: one this worker kept if there is one.
pub fn buffer(n: usize) -> Vec<u8> {
  let mut buffer = BUFFERS
    .try_with(|buffers| buffers.borrow_mut().pop())
    .ok()
    .flatten()
    .unwrap_or_else(|| Vec::with_capacity(n.max(HEAD_BUFFER)));
  buffer.reserve(n);
  buffer
}

/// How many buffers this worker keeps.
#[cfg(test)]
pub fn kept_buffers() -> usize {
  BUFFERS.with_borrow(Vec::len)
}

/// Keeps a buffer that went, for a head or a header map, if it is as long as one and not much
/// longer.
pub fn keep_buffer(mut buffer: Vec<u8>) {
  if !(HEAD_BUFFER ..= MOST_BUFFER).contains(&buffer.capacity()) {
    return;
  }
  buffer.clear();
  let _ = BUFFERS.try_with(|buffers| {
    let mut buffers = buffers.borrow_mut();
    if buffers.capacity() == 0 {
      buffers.reserve_exact(SPARE_BUFFERS);
    }
    if buffers.len() < SPARE_BUFFERS {
      buffers.push(buffer);
    }
  });
}

/// Drops what `b` holds now, and keeps its allocation.
pub fn emptied<T>(b: Box<T>) -> Box<MaybeUninit<T>> {
  let raw = Box::into_raw(b);
  // SAFETY: `raw` is a live box's, whose value is dropped here once. A `MaybeUninit<T>` has the
  // layout of a `T`, so the box frees it as it was allocated.
  unsafe {
    std::ptr::drop_in_place(raw);
    Box::from_raw(raw.cast::<MaybeUninit<T>>())
  }
}

/// Up to `most` empty boxes for values of `T`, for a thread local.
pub struct Spares<T> {
  boxes: RefCell<Vec<Box<MaybeUninit<T>>>>,
  most: usize,
}

impl<T> Spares<T> {
  pub const fn new(most: usize) -> Self {
    Self {
      boxes: RefCell::new(Vec::new()),
      most,
    }
  }

  /// `value` in a kept box, or a new one if none is kept.
  pub fn boxed(&self, value: T) -> Box<T> {
    match self.boxes.borrow_mut().pop() {
      Some(spare) => Box::write(spare, value),
      None => Box::new(value),
    }
  }

  /// The value of `b`, whose box is kept.
  pub fn unboxed(&self, b: Box<T>) -> T {
    let raw = Box::into_raw(b);
    // SAFETY: the value is read out of the live box once, and the box, which then holds nothing,
    // frees it as a `MaybeUninit<T>`, of the same layout, if it is not kept.
    let (value, spare) = unsafe { (raw.read(), Box::from_raw(raw.cast::<MaybeUninit<T>>())) };
    self.keep_empty(spare);
    value
  }

  /// Drops the value of `b` and keeps its box.
  pub fn keep(&self, b: Box<T>) {
    // The value goes before the boxes are borrowed, as dropping it may keep boxes of its own.
    let spare = emptied(b);
    self.keep_empty(spare);
  }

  /// How many boxes are kept.
  #[cfg(test)]
  pub fn kept(&self) -> usize {
    self.boxes.borrow().len()
  }

  fn keep_empty(&self, spare: Box<MaybeUninit<T>>) {
    let mut boxes = self.boxes.borrow_mut();
    if boxes.capacity() == 0 {
      boxes.reserve_exact(self.most);
    }
    if boxes.len() < self.most {
      boxes.push(spare);
    }
  }
}

/// A type whose boxes a worker keeps, in a thread local's spares.
pub trait Spare: Sized + 'static {
  fn spares() -> &'static std::thread::LocalKey<Spares<Self>>;
}

/// A value in a box that the worker keeps for the next value of its type once this one goes.
pub struct Kept<T: Spare>(ManuallyDrop<Box<T>>);

impl<T: Spare> Kept<T> {
  pub fn new(value: T) -> Self {
    let mut value = Some(value);
    let b = T::spares()
      .try_with(|spares| spares.boxed(value.take().expect("boxed once")))
      .unwrap_or_else(|_| Box::new(value.take().expect("boxed once")));
    Kept(ManuallyDrop::new(b))
  }

  /// The value, whose box is kept.
  pub fn into_inner(self) -> T {
    let mut this = ManuallyDrop::new(self);
    // SAFETY: the box is taken once, from a value that is not dropped.
    let mut b = Some(unsafe { ManuallyDrop::take(&mut this.0) });
    T::spares()
      .try_with(|spares| spares.unboxed(b.take().expect("unboxed once")))
      .unwrap_or_else(|_| *b.take().expect("unboxed once"))
  }
}

impl<T: Spare> Drop for Kept<T> {
  fn drop(&mut self) {
    // SAFETY: the box is taken once, as the value goes.
    let b = unsafe { ManuallyDrop::take(&mut self.0) };
    let _ = T::spares().try_with(|spares| spares.keep(b));
  }
}

impl<T: Spare + Clone> Clone for Kept<T> {
  fn clone(&self) -> Self {
    Kept::new(T::clone(self))
  }
}

impl<T: Spare> Deref for Kept<T> {
  type Target = T;

  fn deref(&self) -> &T {
    &self.0
  }
}

impl<T: Spare> DerefMut for Kept<T> {
  fn deref_mut(&mut self) -> &mut T {
    &mut self.0
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::rc::Rc;

  struct Counted(Rc<std::cell::Cell<u32>>, u64);

  impl Drop for Counted {
    fn drop(&mut self) {
      self.0.set(self.0.get() + 1);
    }
  }

  fn at<T>(b: &T) -> usize {
    std::ptr::from_ref(b) as usize
  }

  #[test]
  fn an_emptied_box_drops_its_value_at_once_and_holds_the_next() {
    let drops = Rc::new(std::cell::Cell::new(0));
    let b = Box::new(Counted(drops.clone(), 1));
    let was = at(&*b);
    let spare = emptied(b);
    assert_eq!(drops.get(), 1);
    let b = Box::write(spare, Counted(drops.clone(), 2));
    assert_eq!((at(&*b), b.1), (was, 2));
    drop(b);
    assert_eq!(drops.get(), 2);
    // A spare that is never used frees its allocation and drops nothing more.
    let spare = emptied(Box::new(Counted(drops.clone(), 3)));
    assert_eq!(drops.get(), 3);
    drop(spare);
    assert_eq!(drops.get(), 3);
  }

  #[test]
  fn a_kept_box_holds_the_next_value() {
    let spares = Spares::new(2);
    let drops = Rc::new(std::cell::Cell::new(0));
    let first = spares.boxed(Counted(drops.clone(), 1));
    let second = spares.boxed(Counted(drops.clone(), 2));
    let (first_at, second_at) = (at(&*first), at(&*second));
    spares.keep(first);
    assert_eq!(drops.get(), 1);
    let value = spares.unboxed(second);
    assert_eq!((value.1, drops.get()), (2, 1));
    // The last kept goes first.
    let b = spares.boxed(Counted(drops.clone(), 3));
    assert_eq!((at(&*b), b.1), (second_at, 3));
    let b = spares.boxed(value);
    assert_eq!((at(&*b), b.1), (first_at, 2));
    drop(b);
    assert_eq!(drops.get(), 2);
  }

  #[test]
  fn a_buffer_has_room_for_what_it_is_for_and_is_long_enough_to_keep() {
    assert!(buffer(1).capacity() >= HEAD_BUFFER);
    assert!(buffer(MOST_BUFFER * 2).capacity() >= MOST_BUFFER * 2);
    keep_buffer(Vec::with_capacity(HEAD_BUFFER));
    assert!(buffer(HEAD_BUFFER + 1).capacity() > HEAD_BUFFER);
    assert_eq!(BUFFERS.with_borrow(Vec::len), 0, "the kept one, grown");
  }

  #[test]
  fn a_kept_buffer_holds_the_next_head() {
    let first = head_buffer();
    assert!(first.is_empty() && first.capacity() >= HEAD_BUFFER);
    let mut long = Vec::with_capacity(MOST_BUFFER);
    long.extend_from_slice(b"written");
    let at = long.as_ptr() as usize;
    for buffer in [
      Vec::with_capacity(HEAD_BUFFER - 1),
      Vec::with_capacity(MOST_BUFFER + 1),
      Vec::new(),
      long,
    ] {
      keep_buffer(buffer);
    }
    let next = head_buffer();
    assert_eq!((next.as_ptr() as usize, next.len()), (at, 0));
    // Only that one was kept.
    assert_eq!(head_buffer().capacity(), HEAD_BUFFER);
    for _ in 0 .. SPARE_BUFFERS + 2 {
      keep_buffer(Vec::with_capacity(HEAD_BUFFER));
    }
    assert_eq!(BUFFERS.with_borrow(Vec::len), SPARE_BUFFERS);
    assert_eq!(BUFFERS.with_borrow(Vec::capacity), SPARE_BUFFERS);
  }

  #[test]
  fn no_more_boxes_are_kept_than_may_be() {
    let spares = Spares::new(2);
    let boxes: Vec<Box<u64>> = (0 .. 3).map(|i| spares.boxed(i)).collect();
    for b in boxes {
      spares.keep(b);
    }
    assert_eq!(spares.boxes.borrow().len(), 2);
    assert_eq!(spares.boxes.borrow().capacity(), 2);
    assert_eq!(spares.unboxed(Box::new(7)), 7);
    assert_eq!(spares.boxes.borrow().len(), 2);
  }
}
