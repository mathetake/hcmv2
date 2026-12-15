//! A connection's timers, kept on its own: the timer service, which is shared and locked, holds
//! one timer per connection, for its earliest deadline, and sets it only when a new deadline comes
//! before it. Most timers end canceled, so most never reach the service.

use crate::id_map::IdMap;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

#[derive(Default)]
pub struct LocalTimers {
  /// The deadline of each live timer.
  live: IdMap<u64, Instant>,
  /// The deadlines, with those of canceled timers until they come up or the heap is rebuilt.
  heap: BinaryHeap<Reverse<(Instant, u64)>>,
  /// The service's timer for this connection: its handle and deadline.
  armed: Option<(u64, Instant)>,
}

impl LocalTimers {
  /// Starts the timer `token` for `at`. Returns the deadline the service's timer must be set to,
  /// and the handle of the one it replaces, if this deadline is the earliest.
  pub fn set(&mut self, token: u64, at: Instant) -> Option<(Instant, Option<u64>)> {
    self.live.insert(token, at);
    self.heap.push(Reverse((at, token)));
    match self.armed {
      Some((_, armed)) if armed <= at => None,
      _ => Some((at, self.armed.take().map(|(handle, _)| handle))),
    }
  }

  /// Records the service's timer for the deadline `at`.
  pub fn armed(&mut self, handle: u64, at: Instant) {
    self.armed = Some((handle, at));
  }

  pub fn cancel(&mut self, token: u64) {
    if self.live.remove(&token).is_some() && self.heap.len() > 64 + 2 * self.live.len() {
      self.heap = self
        .live
        .iter()
        .map(|(token, at)| Reverse((*at, *token)))
        .collect();
    }
  }

  /// Whether the timer `token` is still going.
  pub fn is_live(&self, token: u64) -> bool {
    self.live.contains_key(&token)
  }

  /// The service's timer fired: the tokens whose deadlines have come, which end.
  pub fn due(&mut self, now: Instant) -> Vec<u64> {
    self.armed = None;
    let mut due = Vec::new();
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

  /// The deadline the service's timer is to be set to after it fired, if any timer is going.
  pub fn earliest(&mut self) -> Option<Instant> {
    while let Some(&Reverse((at, token))) = self.heap.peek() {
      if self.live.get(&token) == Some(&at) {
        return Some(at);
      }
      self.heap.pop();
    }
    None
  }

  /// The handle of the service's timer, which goes with the connection.
  pub fn take_armed(&mut self) -> Option<u64> {
    self.live.clear();
    self.heap.clear();
    self.armed.take().map(|(handle, _)| handle)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::Duration;

  fn at(base: Instant, ms: u64) -> Instant {
    base + Duration::from_millis(ms)
  }

  #[test]
  fn only_an_earlier_deadline_sets_the_service_timer() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    assert_eq!(t.set(1, at(base, 100)), Some((at(base, 100), None)));
    t.armed(7, at(base, 100));
    assert_eq!(t.set(2, at(base, 200)), None);
    assert_eq!(t.set(3, at(base, 100)), None);
    assert_eq!(t.set(4, at(base, 50)), Some((at(base, 50), Some(7))));
  }

  #[test]
  fn a_canceled_timer_does_not_fire_and_the_next_one_is_set() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(1, at(base, 10));
    t.armed(1, at(base, 10));
    t.set(2, at(base, 20));
    t.cancel(1);
    assert!(!t.is_live(1));
    assert_eq!(t.due(at(base, 15)), Vec::<u64>::new());
    assert_eq!(t.earliest(), Some(at(base, 20)));
    assert_eq!(t.set(3, at(base, 30)), Some((at(base, 30), None)));
    assert_eq!(t.due(at(base, 40)), [2, 3]);
    assert_eq!(t.earliest(), None);
  }

  #[test]
  fn a_timer_set_again_fires_at_its_new_deadline_only() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(1, at(base, 10));
    t.set(1, at(base, 50));
    assert_eq!(t.due(at(base, 20)), Vec::<u64>::new());
    assert_eq!(t.due(at(base, 60)), [1]);
    assert_eq!(t.due(at(base, 70)), Vec::<u64>::new());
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
  fn taking_the_service_timer_ends_every_timer() {
    let base = Instant::now();
    let mut t = LocalTimers::default();
    t.set(1, at(base, 10));
    t.armed(9, at(base, 10));
    assert_eq!(t.take_armed(), Some(9));
    assert!(!t.is_live(1));
    assert_eq!(t.earliest(), None);
  }
}
