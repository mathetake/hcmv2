//! Wakers that name the stream `h2` has news of, so that a connection polls the streams that were
//! woken and not all it has open.
//!
//! A [`Wake`] queues itself on its connection's [`Wakes`] at most once until the queue is taken.
//! The queue is a lock-free stack of the wakes themselves, so waking allocates nothing.

use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::Arc;
use std::task::{Wake as WakeTrait, Waker};

/// What the wakes of a connection queue on.
pub struct Wakes {
  head: AtomicPtr<Wake>,
  closed: AtomicBool,
}

/// The waker of a stream.
pub struct Wake {
  id: u32,
  queued: AtomicBool,
  next: AtomicPtr<Wake>,
  wakes: Arc<Wakes>,
}

impl Wakes {
  pub fn new() -> Arc<Self> {
    Arc::new(Self {
      head: AtomicPtr::new(ptr::null_mut()),
      closed: AtomicBool::new(false),
    })
  }

  /// Moves the ids of the woken streams into `out`, ascending, and lets them be woken again.
  pub fn take(&self, out: &mut Vec<u32>) {
    out.clear();
    let mut node = self.head.swap(ptr::null_mut(), Ordering::Acquire);
    while !node.is_null() {
      // SAFETY: the pointer came from `Arc::into_raw` in `Wake::queue`, once per queueing.
      let wake = unsafe { Arc::from_raw(node) };
      node = wake.next.load(Ordering::Relaxed);
      wake.queued.store(false, Ordering::Release);
      out.push(wake.id);
    }
    out.sort_unstable();
  }

  #[cfg(test)]
  pub fn is_empty(&self) -> bool {
    self.head.load(Ordering::Acquire).is_null()
  }

  /// Drops what is queued, and queues no more.
  pub fn close(&self) {
    self.closed.store(true, Ordering::Release);
    self.take(&mut Vec::new());
  }
}

impl Wake {
  pub fn new(id: u32, wakes: &Arc<Wakes>) -> (Arc<Self>, Waker) {
    let wake = Arc::new(Self {
      id,
      queued: AtomicBool::new(false),
      next: AtomicPtr::new(ptr::null_mut()),
      wakes: wakes.clone(),
    });
    let waker = Waker::from(wake.clone());
    (wake, waker)
  }

  /// Queues the stream, unless it is.
  pub fn queue(self: &Arc<Self>) {
    if self.wakes.closed.load(Ordering::Acquire) || self.queued.swap(true, Ordering::AcqRel) {
      return;
    }
    let node = Arc::into_raw(self.clone()).cast_mut();
    let head = &self.wakes.head;
    let mut current = head.load(Ordering::Relaxed);
    loop {
      self.next.store(current, Ordering::Relaxed);
      match head.compare_exchange_weak(current, node, Ordering::AcqRel, Ordering::Relaxed) {
        Ok(_) => return,
        Err(seen) => current = seen,
      }
    }
  }
}

impl WakeTrait for Wake {
  fn wake(self: Arc<Self>) {
    self.queue();
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.queue();
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_stream_queues_once_until_taken() {
    let wakes = Wakes::new();
    let (a, wa) = Wake::new(3, &wakes);
    let (_b, wb) = Wake::new(1, &wakes);
    wa.wake_by_ref();
    wa.wake_by_ref();
    a.queue();
    wb.wake_by_ref();
    let mut ids = Vec::new();
    wakes.take(&mut ids);
    assert_eq!(ids, [1, 3]);
    assert!(wakes.is_empty());
    wakes.take(&mut ids);
    assert!(ids.is_empty());
    wa.wake();
    wakes.take(&mut ids);
    assert_eq!(ids, [3]);
  }

  #[test]
  fn nothing_is_queued_once_closed_and_what_was_is_dropped() {
    let wakes = Wakes::new();
    let (a, wa) = Wake::new(1, &wakes);
    wa.wake_by_ref();
    wakes.close();
    assert!(wakes.is_empty());
    wa.wake_by_ref();
    assert!(wakes.is_empty());
    drop(wa);
    assert_eq!(Arc::strong_count(&a), 1);
  }

  #[test]
  fn threads_waking_the_same_streams_lose_none() {
    let wakes = Wakes::new();
    let made: Vec<_> = (0 .. 8).map(|i| Wake::new(i, &wakes)).collect();
    let threads: Vec<_> = (0 .. 4)
      .map(|_| {
        let wakers: Vec<Waker> = made.iter().map(|(_, w)| w.clone()).collect();
        std::thread::spawn(move || {
          for _ in 0 .. 1000 {
            for w in &wakers {
              w.wake_by_ref();
            }
          }
        })
      })
      .collect();
    for t in threads {
      t.join().unwrap();
    }
    let mut ids = Vec::new();
    wakes.take(&mut ids);
    assert_eq!(ids, (0 .. 8).collect::<Vec<u32>>());
  }
}
