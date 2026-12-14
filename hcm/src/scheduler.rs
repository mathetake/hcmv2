//! Lets a filter run again on its stream's worker thread, from any thread, as Envoy's
//! `DynamicModuleHttpFilterScheduler` does.

use crate::codec::StreamId;
use crate::timers::Wake;
use std::sync::{Arc, Mutex, Weak};

/// The event of the network filter's scheduler that runs the pending filter events.
pub const FILTER_EVENTS: u64 = u64::MAX;

/// The filter events of one connection, waiting for its worker thread.
#[derive(Default)]
pub struct FilterEvents {
  inner: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
  waker: Option<Arc<dyn Wake>>,
  events: Vec<(StreamId, usize, u64)>,
}

impl FilterEvents {
  /// Sets what wakes the worker thread with [`FILTER_EVENTS`].
  pub fn set_waker(&self, waker: Arc<dyn Wake>) {
    self.inner.lock().unwrap().waker = Some(waker);
  }

  /// The events committed since the last call, by stream, filter index and event ID.
  pub fn take(&self) -> Vec<(StreamId, usize, u64)> {
    std::mem::take(&mut self.inner.lock().unwrap().events)
  }

  fn push(&self, stream: StreamId, filter: usize, event_id: u64) {
    let waker = {
      let mut pending = self.inner.lock().unwrap();
      pending.events.push((stream, filter, event_id));
      // One wake runs every event pending by then.
      if pending.events.len() == 1 {
        pending.waker.clone()
      } else {
        None
      }
    };
    if let Some(waker) = waker {
      waker.wake(FILTER_EVENTS);
    }
  }
}

/// Schedules events for one filter of one stream. Events for a stream or connection that has
/// ended are dropped.
#[derive(Clone)]
pub struct FilterScheduler {
  events: Weak<FilterEvents>,
  stream: StreamId,
  filter: usize,
}

impl FilterScheduler {
  pub fn new(events: Weak<FilterEvents>, stream: StreamId, filter: usize) -> Self {
    Self {
      events,
      stream,
      filter,
    }
  }

  /// Runs the filter's `on_scheduled` hook with `event_id` on the stream's worker thread.
  pub fn commit(&self, event_id: u64) {
    if let Some(events) = self.events.upgrade() {
      events.push(self.stream, self.filter, event_id);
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
    assert_eq!(events.take(), [(3, 1, 7), (3, 1, 8)]);
    assert_eq!(events.take(), []);
    s.commit(9);
    assert_eq!(*wakes.0.lock().unwrap(), [FILTER_EVENTS, FILTER_EVENTS]);
  }

  #[test]
  fn events_without_a_waker_wait() {
    let events = Arc::new(FilterEvents::default());
    FilterScheduler::new(Arc::downgrade(&events), 1, 0).commit(1);
    assert_eq!(events.take(), [(1, 0, 1)]);
  }

  #[test]
  fn a_scheduler_wakes_as_a_timer_s_waker() {
    let events = Arc::new(FilterEvents::default());
    let waker: Arc<dyn Wake> = Arc::new(FilterScheduler::new(Arc::downgrade(&events), 2, 1));
    waker.wake(5);
    assert_eq!(events.take(), [(2, 1, 5)]);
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
}
