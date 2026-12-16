//! A first-in, first-out queue whose first items need no allocation, for the codecs' queues of
//! events, which hold one or two for each read.

use smallvec::{Array, SmallVec};

/// A queue of the items `A` holds the first of without an allocation, such as
/// `[Option<Event>; 2]`. Taken items leave an empty slot until the queue empties, they are half of
/// it, or an item would not fit without them.
pub struct Queue<A: Array> {
  slots: SmallVec<A>,
  head: usize,
}

/// The taken slots, at least, that make a queue that never empties move its items to the front.
const COMPACT_AT: usize = 8;

impl<T, A: Array<Item = Option<T>>> Default for Queue<A> {
  fn default() -> Self {
    Self::new()
  }
}

impl<T, A: Array<Item = Option<T>>> Queue<A> {
  pub fn new() -> Self {
    Self {
      slots: SmallVec::new(),
      head: 0,
    }
  }

  pub fn len(&self) -> usize {
    self.slots.len() - self.head
  }

  pub fn is_empty(&self) -> bool {
    self.head == self.slots.len()
  }

  pub fn push_back(&mut self, item: T) {
    if self.head > 0 && self.slots.len() == self.slots.capacity() {
      self.slots.drain(.. self.head);
      self.head = 0;
    }
    self.slots.push(Some(item));
  }

  pub fn pop_front(&mut self) -> Option<T> {
    let item = self.slots.get_mut(self.head)?.take();
    self.head += 1;
    if self.head == self.slots.len() {
      self.slots.clear();
      self.head = 0;
    } else if self.head >= COMPACT_AT && self.head * 2 >= self.slots.len() {
      self.slots.drain(.. self.head);
      self.head = 0;
    }
    item
  }

  pub fn front(&self) -> Option<&T> {
    self.slots.get(self.head)?.as_ref()
  }

  pub fn front_mut(&mut self) -> Option<&mut T> {
    self.slots.get_mut(self.head)?.as_mut()
  }

  pub fn back(&self) -> Option<&T> {
    self.iter().next_back()
  }

  pub fn back_mut(&mut self) -> Option<&mut T> {
    self.slots[self.head ..].last_mut()?.as_mut()
  }

  pub fn iter<'a>(&'a self) -> impl DoubleEndedIterator<Item = &'a T>
  where
    T: 'a,
  {
    self.slots[self.head ..].iter().flatten()
  }

  /// Whether the queue took an allocation for its items.
  #[cfg(test)]
  pub fn spilled(&self) -> bool {
    self.slots.spilled()
  }

  pub fn clear(&mut self) {
    self.slots.clear();
    self.head = 0;
  }
}

impl<T, A: Array<Item = Option<T>>> Extend<T> for Queue<A> {
  fn extend<I: IntoIterator<Item = T>>(&mut self, items: I) {
    self.slots.extend(items.into_iter().map(Some));
  }
}

impl<T: std::fmt::Debug, A: Array<Item = Option<T>>> std::fmt::Debug for Queue<A> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_list().entries(self.iter()).finish()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::VecDeque;

  type Small = Queue<[Option<u32>; 2]>;

  #[test]
  fn items_come_out_in_the_order_they_went_in() {
    let mut q = Small::new();
    assert!(q.is_empty());
    assert_eq!((q.pop_front(), q.front(), q.back()), (None, None, None));
    assert_eq!(q.back_mut(), None);
    assert_eq!(q.front_mut(), None);
    q.push_back(1);
    q.extend([2, 3]);
    assert_eq!((q.len(), q.front(), q.back()), (3, Some(&1), Some(&3)));
    *q.back_mut().unwrap() = 4;
    *q.front_mut().unwrap() += 10;
    assert_eq!(q.pop_front(), Some(11));
    assert_eq!(q.iter().copied().collect::<Vec<_>>(), [2, 4]);
    assert_eq!(format!("{q:?}"), "[2, 4]");
    assert_eq!(
      (q.pop_front(), q.pop_front(), q.pop_front()),
      (Some(2), Some(4), None)
    );
    assert!(q.is_empty());
    q.push_back(5);
    q.clear();
    assert!(q.is_empty() && q.slots.is_empty());
  }

  #[test]
  fn a_queue_of_few_items_does_not_allocate() {
    let mut q = Small::new();
    for i in 0 .. 100 {
      q.push_back(i);
      q.push_back(i + 1);
      assert_eq!(q.pop_front(), Some(i));
      assert_eq!(q.pop_front(), Some(i + 1));
      assert!(!q.slots.spilled());
    }
  }

  #[test]
  fn a_queue_that_never_empties_stays_as_long_as_it_is() {
    let mut q = Small::new();
    q.push_back(0);
    for i in 1 .. 10_000 {
      q.push_back(i);
      assert_eq!(q.pop_front(), Some(i - 1));
      assert!(!q.slots.spilled(), "{i}");
    }
    assert_eq!(q.iter().copied().collect::<Vec<_>>(), [9_999]);
    // Once it has more than it holds without an allocation, it moves its items to the front.
    q.extend([10_000, 10_001]);
    for i in 10_002 .. 20_000 {
      q.push_back(i);
      assert_eq!(q.pop_front(), Some(i - 3));
      assert!(q.slots.len() <= 2 * COMPACT_AT, "{}", q.slots.len());
    }
    assert_eq!(
      q.iter().copied().collect::<Vec<_>>(),
      [19_997, 19_998, 19_999]
    );
  }

  #[test]
  fn a_queue_does_as_a_vec_deque_does() {
    let mut q = Small::new();
    let mut d = VecDeque::new();
    let mut seed = 7u64;
    for i in 0 .. 20_000u32 {
      seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
      if seed >> 62 == 0 {
        assert_eq!(q.pop_front(), d.pop_front());
      } else {
        q.push_back(i);
        d.push_back(i);
      }
      assert_eq!(q.len(), d.len());
      assert_eq!(q.front(), d.front());
      assert_eq!(q.back(), d.back());
    }
    assert!(q.iter().eq(d.iter()));
  }
}
