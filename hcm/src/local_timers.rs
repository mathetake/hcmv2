//! A connection's timers, kept on its own: the network filter's one Envoy timer is set for the
//! earliest deadline, and set again only when a new deadline comes before it. Most timers end
//! canceled, so most never reach Envoy.

use crate::id_map::IdMap;
use smallvec::SmallVec;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

type Live = IdMap<u64, Instant>;
type Heap = BinaryHeap<Reverse<(Instant, u64)>>;

/// The timer stores a worker keeps, as many as a burst of its connections may ask for.
const SPARE_STORES: usize = 64;

/// The most live timers a kept store has room for, so that the store of a busy connection does not
/// stay. Its heap may have room for twice as many, as it keeps canceled ones too.
const MOST_TIMERS: usize = 64;

thread_local! {
  /// The timer stores of connections that went, for the next connections.
  static STORES: crate::spare::Shelf<(Live, Heap)> =
    const { crate::spare::Shelf::new(SPARE_STORES) };
}

#[derive(Default)]
pub struct LocalTimers {
  /// The deadline of each live timer.
  live: Live,
  /// The deadlines, with those of canceled timers until they come up or the heap is rebuilt.
  heap: Heap,
  /// The deadline Envoy's timer is set to.
  armed: Option<Instant>,
}

impl LocalTimers {
  /// Starts the timer `token` for `at`. Returns the deadline Envoy's timer must be set to, if this
  /// deadline is the earliest.
  pub fn set(&mut self, token: u64, at: Instant) -> Option<Instant> {
    if self.heap.capacity() == 0 {
      if let Ok(Some((live, heap))) = STORES.try_with(crate::spare::Shelf::take) {
        (self.live, self.heap) = (live, heap);
      }
    }
    self.live.insert(token, at);
    self.heap.push(Reverse((at, token)));
    match self.armed {
      Some(armed) if armed <= at => None,
      _ => Some(at),
    }
  }

  /// Records that Envoy's timer is set to `at`.
  pub fn armed(&mut self, at: Instant) {
    self.armed = Some(at);
  }

  pub fn cancel(&mut self, token: u64) {
    if self.live.remove(&token).is_some() && self.heap.len() > 64 + 2 * self.live.len() {
      let live = &self.live;
      self
        .heap
        .retain(|Reverse((at, token))| live.get(token) == Some(at));
    }
  }

  /// Whether the timer `token` is still going.
  pub fn is_live(&self, token: u64) -> bool {
    self.live.contains_key(&token)
  }

  /// Envoy's timer fired: the tokens whose deadlines have come, which end.
  pub fn due(&mut self, now: Instant) -> SmallVec<[u64; 8]> {
    self.armed = None;
    let mut due = SmallVec::new();
    while let Some(&Reverse((at, token))) = self.heap.peek() {
      if self.live.get(&token) != Some(&at) {
        self.heap.pop();
      } else if at <= now {
        self.heap.pop();
        self.live.remove(&token);
        due.push(token);
      } else {
        break;
      }
    }
    due
  }

  /// The deadline Envoy's timer is to be set to after it fired, if any timer is going.
  pub fn earliest(&mut self) -> Option<Instant> {
    while let Some(&Reverse((at, token))) = self.heap.peek() {
      if self.live.get(&token) == Some(&at) {
        return Some(at);
      }
      self.heap.pop();
    }
    None
  }
}

impl Drop for LocalTimers {
  fn drop(&mut self) {
    let (live, heap) = (
      std::mem::take(&mut self.live),
      std::mem::take(&mut self.heap),
    );
    if heap.capacity() == 0 || heap.capacity() > 2 * MOST_TIMERS || live.capacity() > MOST_TIMERS {
      return;
    }
    let (mut live, mut heap) = (live, heap);
    live.clear();
    heap.clear();
    let _ = STORES.try_with(|s| s.keep((live, heap)));
  }
}

/// How many timer stores this worker keeps.
#[cfg(test)]
fn kept_stores() -> usize {
  STORES.with(crate::spare::Shelf::kept)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::Duration;

  fn at(base: Instant, ms: u64) -> Instant {
    base + Duration::from_millis(ms)
  }

  #[test]
  fn only_an_earlier_deadline_sets_the_envoy_timer() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    assert_eq!(t.set(1, at(base, 100)), Some(at(base, 100)));
    t.armed(at(base, 100));
    assert_eq!(t.set(2, at(base, 200)), None);
    assert_eq!(t.set(3, at(base, 100)), None);
    assert_eq!(t.set(4, at(base, 50)), Some(at(base, 50)));
  }

  #[test]
  fn a_canceled_timer_does_not_fire_and_the_next_one_is_set() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(1, at(base, 10));
    t.armed(at(base, 10));
    t.set(2, at(base, 20));
    t.cancel(1);
    assert!(!t.is_live(1));
    assert_eq!(t.due(at(base, 15)).as_slice(), [0u64; 0]);
    assert_eq!(t.earliest(), Some(at(base, 20)));
    assert_eq!(t.set(3, at(base, 30)), Some(at(base, 30)));
    assert_eq!(t.due(at(base, 40)).as_slice(), [2, 3]);
    assert_eq!(t.earliest(), None);
  }

  #[test]
  fn a_timer_set_again_fires_at_its_new_deadline_only() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(1, at(base, 10));
    t.set(1, at(base, 50));
    assert_eq!(t.due(at(base, 20)).as_slice(), [0u64; 0]);
    assert_eq!(t.due(at(base, 60)).as_slice(), [1]);
    assert_eq!(t.due(at(base, 70)).as_slice(), [0u64; 0]);
  }

  #[test]
  fn a_connection_takes_the_timer_store_of_one_that_went() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(1, at(base, 10));
    t.set(2, at(base, 20));
    t.live.reserve(32);
    let heap = t.heap.as_slice().as_ptr();
    let before = kept_stores();
    drop(t);
    assert_eq!(kept_stores(), before + 1);
    let mut next = LocalTimers::default();
    assert_eq!(kept_stores(), before + 1, "an idle connection takes none");
    next.set(3, at(base, 30));
    assert_eq!(kept_stores(), before);
    assert_eq!(next.heap.as_slice().as_ptr(), heap);
    assert!(next.live.capacity() >= 32);
    assert!(
      !next.is_live(1) && !next.is_live(2),
      "the store comes empty"
    );
    assert_eq!(next.due(at(base, 40)).as_slice(), [3]);
    for token in 0 .. MOST_TIMERS as u64 + 1 {
      next.set(token, at(base, 50));
    }
    drop(next);
    assert_eq!(kept_stores(), before, "a large store is not kept");
    drop(LocalTimers::default());
    assert_eq!(kept_stores(), before, "nor an empty one");
    for _ in 0 .. SPARE_STORES + 1 {
      let mut t = LocalTimers::default();
      t.live.reserve(1);
      t.heap.reserve(1);
      drop(t);
    }
    assert_eq!(kept_stores(), SPARE_STORES, "no more are kept");
  }

  #[test]
  fn canceled_timers_do_not_pile_up() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    for token in 0 .. 1000 {
      t.set(token, at(base, 1000 + token));
      t.cancel(token);
    }
    assert!(t.heap.len() < 200, "{}", t.heap.len());
  }

  #[test]
  fn the_heap_keeps_its_room_when_it_drops_canceled_timers() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(0, at(base, 5000));
    let mut rebuilt = 0;
    for token in 1 .. 1000 {
      t.set(token, at(base, 1000 + token));
      let (len, room) = (t.heap.len(), t.heap.capacity());
      t.cancel(token);
      if t.heap.len() < len {
        rebuilt += 1;
        assert_eq!(
          t.heap.capacity(),
          room,
          "the rebuilt heap allocates nothing"
        );
      }
    }
    assert!(rebuilt > 1, "{rebuilt}");
    assert_eq!(t.earliest(), Some(at(base, 5000)));
    assert_eq!(t.due(at(base, 5000)).as_slice(), [0]);
    drop(t);
    let mut t = LocalTimers::default();
    t.set(0, at(base, 1000));
    let before = kept_stores();
    for token in 1 .. 200 {
      t.set(token, at(base, 1000 + token));
      t.cancel(token);
    }
    drop(t);
    assert_eq!(
      kept_stores(),
      before + 1,
      "the store of a connection with a few timers is kept"
    );
  }
}
