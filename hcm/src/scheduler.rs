//! Lets a filter run again on its stream's worker thread, from any thread, as Envoy's
//! `DynamicModuleHttpFilterScheduler` does.

use crate::codec::StreamId;
use crate::timers::Wake;
use smallvec::SmallVec;
use std::ptr::null_mut;
use std::sync::atomic::{fence, AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock, Weak};

/// The event of the network filter's scheduler that runs the pending filter events.
pub const FILTER_EVENTS: u64 = u64::MAX;

/// An event by stream, filter index and event ID.
pub type FilterEvent = (StreamId, usize, u64);

/// The filter events of one downstream connection, waiting for its worker thread: a stack that
/// any thread pushes to without a lock, and the worker takes all at once.
#[derive(Default)]
pub struct FilterEvents {
  head: AtomicPtr<Node>,
  waker: OnceLock<Arc<dyn Wake>>,
  /// Whether a filter has a scheduler: the network filter's own scheduler, the waker, is made only
  /// then, as most connections have no filter that asks for one.
  wanted: AtomicBool,
}

struct Node {
  event: FilterEvent,
  next: *mut Node,
}

impl FilterEvents {
  /// Sets what wakes the worker thread with [`FILTER_EVENTS`], once, and wakes it for the events
  /// committed before.
  pub fn set_waker(&self, waker: Arc<dyn Wake>) {
    if self.waker.set(waker).is_ok() {
      // A push that saw no waker comes before this load sees its event: either it wakes, or this.
      fence(Ordering::SeqCst);
      if !self.head.load(Ordering::Relaxed).is_null() {
        if let Some(waker) = self.waker.get() {
          waker.wake(FILTER_EVENTS);
        }
      }
    }
  }

  /// Whether a filter has a scheduler and nothing wakes the worker thread for it yet.
  pub fn wants_waker(&self) -> bool {
    self.wanted.load(Ordering::Relaxed) && self.waker.get().is_none()
  }

  /// The events committed since the last call, in the order they were.
  pub fn take(&self) -> SmallVec<[FilterEvent; 4]> {
    let mut node = self.head.swap(null_mut(), Ordering::AcqRel);
    let mut events = SmallVec::new();
    while !node.is_null() {
      // SAFETY: `push` made the node with `Box::into_raw`, and the swap took it out of the stack,
      // so nothing else has it.
      let n = unsafe { Box::from_raw(node) };
      events.push(n.event);
      node = n.next;
    }
    events.reverse();
    events
  }

  fn push(&self, event: FilterEvent) {
    let node = Box::into_raw(Box::new(Node {
      event,
      next: null_mut(),
    }));
    let mut head = self.head.load(Ordering::Relaxed);
    loop {
      // SAFETY: the node is not in the stack yet, so only this thread has it. `head` is only
      // stored, never read through, so it may be gone.
      unsafe { (*node).next = head };
      match self
        .head
        .compare_exchange_weak(head, node, Ordering::AcqRel, Ordering::Relaxed)
      {
        Ok(_) => break,
        Err(h) => head = h,
      }
    }
    // One wake runs every event pending by then.
    if head.is_null() {
      fence(Ordering::SeqCst);
      if let Some(waker) = self.waker.get() {
        waker.wake(FILTER_EVENTS);
      }
    }
  }
}

impl Drop for FilterEvents {
  fn drop(&mut self) {
    self.take();
  }
}

/// Schedules events for one filter of one stream. Events for a stream or connection that has
/// ended are dropped.
#[derive(Clone)]
pub struct FilterScheduler {
  events: Weak<FilterEvents>,
  stream: StreamId,
  filter: usize,
  /// What the event IDs become, for a filter that hands its events on to filters of its own.
  map: Option<Arc<dyn Fn(u64) -> u64 + Send + Sync>>,
}

impl FilterScheduler {
  pub fn new(events: Weak<FilterEvents>, stream: StreamId, filter: usize) -> Self {
    if let Some(events) = events.upgrade() {
      events.wanted.store(true, Ordering::Relaxed);
    }
    Self {
      events,
      stream,
      filter,
      map: None,
    }
  }

  /// The scheduler with each event ID made into `map` of it.
  pub fn mapped(self, map: Arc<dyn Fn(u64) -> u64 + Send + Sync>) -> Self {
    Self {
      map: Some(map),
      ..self
    }
  }

  /// Runs the filter's `on_scheduled` hook with `event_id` on the stream's worker thread.
  pub fn commit(&self, event_id: u64) {
    if let Some(events) = self.events.upgrade() {
      let event_id = self.map.as_ref().map_or(event_id, |m| m(event_id));
      events.push((self.stream, self.filter, event_id));
    }
  }
}

impl Wake for FilterScheduler {
  fn wake(&self, event_id: u64) {
    self.commit(event_id);
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::Mutex;

  #[derive(Default)]
  struct Wakes(Mutex<Vec<u64>>);

  impl Wake for Wakes {
    fn wake(&self, event_id: u64) {
      self.0.lock().unwrap().push(event_id);
    }
  }

  #[test]
  fn the_first_pending_event_wakes_the_worker() {
    let events = Arc::new(FilterEvents::default());
    let wakes = Arc::new(Wakes::default());
    events.set_waker(wakes.clone());
    let s = FilterScheduler::new(Arc::downgrade(&events), 3, 1);
    s.commit(7);
    s.clone().commit(8);
    assert_eq!(*wakes.0.lock().unwrap(), [FILTER_EVENTS]);
    assert_eq!(events.take()[..], [(3, 1, 7), (3, 1, 8)]);
    assert_eq!(events.take()[..], []);
    s.commit(9);
    assert_eq!(*wakes.0.lock().unwrap(), [FILTER_EVENTS, FILTER_EVENTS]);
  }

  #[test]
  fn a_waker_set_once_a_filter_has_a_scheduler_wakes_for_what_it_committed() {
    let events = Arc::new(FilterEvents::default());
    assert!(!events.wants_waker(), "no filter has a scheduler");
    let s = FilterScheduler::new(Arc::downgrade(&events), 1, 0);
    assert!(events.wants_waker());
    s.commit(1);
    let wakes = Arc::new(Wakes::default());
    events.set_waker(wakes.clone());
    assert!(!events.wants_waker(), "the waker is there");
    assert_eq!(*wakes.0.lock().unwrap(), [FILTER_EVENTS]);
    assert_eq!(events.take()[..], [(1, 0, 1)]);
    let idle = FilterEvents::default();
    let none = Arc::new(Wakes::default());
    idle.set_waker(none.clone());
    assert_eq!(*none.0.lock().unwrap(), [0u64; 0], "nothing to wake for");
  }

  #[test]
  fn events_without_a_waker_wait() {
    let events = Arc::new(FilterEvents::default());
    FilterScheduler::new(Arc::downgrade(&events), 1, 0).commit(1);
    assert_eq!(events.take()[..], [(1, 0, 1)]);
  }

  #[test]
  fn a_scheduler_wakes_as_a_timer_s_waker() {
    let events = Arc::new(FilterEvents::default());
    let waker: Arc<dyn Wake> = Arc::new(FilterScheduler::new(Arc::downgrade(&events), 2, 1));
    waker.wake(5);
    assert_eq!(events.take()[..], [(2, 1, 5)]);
  }

  #[test]
  fn a_scheduler_outliving_its_connection_does_nothing() {
    let events = Arc::new(FilterEvents::default());
    let s = FilterScheduler::new(Arc::downgrade(&events), 1, 0);
    drop(events);
    s.commit(1);
  }

  #[test]
  fn schedulers_commit_from_other_threads() {
    let events = Arc::new(FilterEvents::default());
    let s = FilterScheduler::new(Arc::downgrade(&events), 2, 0);
    let threads: Vec<_> = (0 .. 4)
      .map(|i| {
        let s = s.clone();
        std::thread::spawn(move || s.commit(i))
      })
      .collect();
    for t in threads {
      t.join().unwrap();
    }
    let mut ids: Vec<_> = events.take().into_iter().map(|(_, _, e)| e).collect();
    ids.sort();
    assert_eq!(ids, [0, 1, 2, 3]);
  }

  #[test]
  fn events_pushed_while_others_are_taken_are_neither_lost_nor_doubled() {
    let events = Arc::new(FilterEvents::default());
    let wakes = Arc::new(Wakes::default());
    events.set_waker(wakes.clone());
    // A second waker does not replace the first.
    events.set_waker(Arc::new(Wakes::default()));
    let pushers: Vec<_> = (0 .. 4u64)
      .map(|t| {
        let s = FilterScheduler::new(Arc::downgrade(&events), t, 0);
        std::thread::spawn(move || (0 .. 1000).for_each(|i| s.commit(t * 1000 + i)))
      })
      .collect();
    let mut seen = Vec::new();
    let mut last = [None; 4];
    while seen.len() < 4000 {
      for (stream, _, e) in events.take() {
        // A thread's events come in the order it committed them.
        let last = &mut last[stream as usize];
        assert!(last.is_none_or(|l| l < e), "{last:?} {e}");
        *last = Some(e);
        seen.push((stream, e));
      }
    }
    for p in pushers {
      p.join().unwrap();
    }
    assert!(events.take().is_empty());
    let mut ids: Vec<u64> = seen.iter().map(|&(_, e)| e).collect();
    ids.sort();
    assert_eq!(ids, (0 .. 4000).collect::<Vec<_>>());
    assert!(!wakes.0.lock().unwrap().is_empty());
  }

  #[test]
  fn events_left_are_dropped_with_the_connection() {
    let events = FilterEvents::default();
    events.push((1, 0, 1));
    events.push((1, 0, 2));
    drop(events);
  }
}
