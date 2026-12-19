//! Timers for the HTTP filters that delay a stream or time out a call, which have no timer ABI.
//! One thread for the module sleeps until the earliest deadline, then wakes the timer's filter
//! through the filter's scheduler, so the timer fires on the filter's worker thread. The
//! connections' own timers are the network filters' Envoy timers instead.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Wakes a filter on its own thread with an event ID: the filter's scheduler.
pub trait Wake: Send + Sync {
  fn wake(&self, event_id: u64);
}

/// Starts and cancels timers: the [`TimerService`], or a fake in tests.
pub trait Timers: Send + Sync {
  fn schedule(&self, after: Duration, waker: Arc<dyn Wake>, event_id: u64) -> u64;
  fn cancel(&self, handle: u64);
}

/// The timers of the HTTP filters: the module's [`TimerService`], or in fuzz builds the
/// [`FuzzTimers`] that the fuzz target's input fires.
pub fn global() -> Arc<dyn Timers> {
  #[cfg(fuzzing)]
  return FuzzTimers::global().clone();
  #[cfg(not(fuzzing))]
  TimerService::global().clone()
}

/// A timer of [`FuzzTimers`]: its deadline, its waker and its event ID.
#[cfg(any(test, fuzzing))]
type FuzzTimer = (u64, Arc<dyn Wake>, u64);

/// Timers that wait for a fuzz target's input to fire them, rather than for a thread, at the
/// deadlines of [`crate::clock::fuzz_millis`].
#[cfg(any(test, fuzzing))]
#[derive(Default)]
pub struct FuzzTimers {
  /// By handle.
  timers: Mutex<std::collections::BTreeMap<u64, FuzzTimer>>,
  next_handle: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, fuzzing))]
impl FuzzTimers {
  pub fn global() -> &'static Arc<FuzzTimers> {
    static TIMERS: OnceLock<Arc<FuzzTimers>> = OnceLock::new();
    TIMERS.get_or_init(Arc::default)
  }

  /// Fires the timer that `pick` picks among those that wait, the clock moved on to its deadline
  /// if that is later; false if none waits.
  pub fn fire(&self, pick: usize) -> bool {
    let fired = {
      let mut timers = self.timers.lock().unwrap();
      let handle = timers.keys().nth(pick % timers.len().max(1)).copied();
      handle.and_then(|h| timers.remove(&h))
    };
    let Some((at, waker, event_id)) = fired else {
      return false;
    };
    crate::clock::FUZZ_MILLIS.fetch_max(at, std::sync::atomic::Ordering::Relaxed);
    waker.wake(event_id);
    true
  }

  /// Drops the timers that wait, as a new run starts.
  pub fn clear(&self) {
    let timers = std::mem::take(&mut *self.timers.lock().unwrap());
    drop(timers);
  }
}

#[cfg(any(test, fuzzing))]
impl Timers for FuzzTimers {
  fn schedule(&self, after: Duration, waker: Arc<dyn Wake>, event_id: u64) -> u64 {
    use std::sync::atomic::Ordering::Relaxed;
    let handle = self.next_handle.fetch_add(1, Relaxed) + 1;
    let at = crate::clock::fuzz_millis().saturating_add(after.as_millis() as u64);
    self
      .timers
      .lock()
      .unwrap()
      .insert(handle, (at, waker, event_id));
    handle
  }

  fn cancel(&self, handle: u64) {
    let removed = self.timers.lock().unwrap().remove(&handle);
    drop(removed);
  }
}

impl Timers for TimerService {
  fn schedule(&self, after: Duration, waker: Arc<dyn Wake>, event_id: u64) -> u64 {
    TimerService::schedule(self, after, waker, event_id)
  }

  fn cancel(&self, handle: u64) {
    TimerService::cancel(self, handle)
  }
}

pub struct TimerService {
  state: Mutex<State>,
  changed: Condvar,
  /// How often the thread was told of an earlier deadline.
  #[cfg(test)]
  notified: std::sync::atomic::AtomicU64,
  /// How often the thread woke from waiting.
  #[cfg(test)]
  wakes: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct State {
  /// Deadlines and handles; a canceled timer's entry stays until it is the earliest, its deadline,
  /// or a rebuild.
  heap: BinaryHeap<Reverse<(Instant, u64)>>,
  timers: HashMap<u64, (Instant, Arc<dyn Wake>, u64)>,
  next_handle: u64,
  /// When the thread wakes by itself at the latest: `None` while it waits to be told only.
  wakes_at: Option<Instant>,
}

impl State {
  /// Drops the canceled entries at the top of the heap, so that the thread sleeps until a live
  /// timer's deadline rather than waking for each canceled one.
  fn prune(&mut self) {
    while let Some(&Reverse((_, handle))) = self.heap.peek() {
      if self.timers.contains_key(&handle) {
        break;
      }
      self.heap.pop();
    }
  }
}

impl TimerService {
  /// The module's timer service, whose thread starts on first use.
  pub fn global() -> &'static Arc<TimerService> {
    static SERVICE: OnceLock<Arc<TimerService>> = OnceLock::new();
    SERVICE.get_or_init(TimerService::start)
  }

  pub fn start() -> Arc<Self> {
    let service = Arc::new(Self {
      state: Mutex::new(State::default()),
      changed: Condvar::new(),
      #[cfg(test)]
      notified: std::sync::atomic::AtomicU64::new(0),
      #[cfg(test)]
      wakes: std::sync::atomic::AtomicU64::new(0),
    });
    let runner = service.clone();
    std::thread::Builder::new()
      .name("hcm-v2-timers".to_string())
      .spawn(move || runner.run())
      .expect("spawning the timer thread");
    service
  }

  /// Wakes `waker` with `event_id` after `after`; returns a handle to cancel it.
  pub fn schedule(&self, after: Duration, waker: Arc<dyn Wake>, event_id: u64) -> u64 {
    let at = Instant::now() + after;
    let mut st = self.state.lock().unwrap();
    st.next_handle += 1;
    let handle = st.next_handle;
    // Only a deadline before the thread wakes by itself needs to wake it.
    let earlier = st.wakes_at.is_none_or(|w| at < w);
    if earlier {
      st.wakes_at = Some(at);
    }
    st.heap.push(Reverse((at, handle)));
    st.timers.insert(handle, (at, waker, event_id));
    drop(st);
    if earlier {
      #[cfg(test)]
      self
        .notified
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      self.changed.notify_one();
    }
    handle
  }

  /// Cancels the timer, which drops its waker. A timer that already fired is not affected.
  pub fn cancel(&self, handle: u64) {
    let removed = {
      let mut st = self.state.lock().unwrap();
      let removed = st.timers.remove(&handle);
      st.prune();
      if st.heap.len() > 1024 && st.heap.len() > 2 * st.timers.len() {
        st.heap = st
          .timers
          .iter()
          .map(|(h, (at, ..))| Reverse((*at, *h)))
          .collect();
      }
      removed
    };
    drop(removed);
  }

  #[cfg(test)]
  fn pending(&self) -> (usize, usize) {
    let st = self.state.lock().unwrap();
    (st.timers.len(), st.heap.len())
  }

  fn run(&self) {
    let mut st = self.state.lock().unwrap();
    loop {
      let now = Instant::now();
      let mut due = Vec::new();
      while let Some(&Reverse((at, handle))) = st.heap.peek() {
        if at > now {
          break;
        }
        st.heap.pop();
        if let Some((_, waker, event_id)) = st.timers.remove(&handle) {
          due.push((waker, event_id));
        }
      }
      if !due.is_empty() {
        // The thread looks at the heap again before it waits.
        st.wakes_at = Some(now);
        drop(st);
        for (waker, event_id) in due {
          waker.wake(event_id);
        }
        st = self.state.lock().unwrap();
        continue;
      }
      st.prune();
      // With no timers left, the thread still wakes when it would have, rather than waiting to be
      // told of each timer that comes after.
      st.wakes_at = match st.heap.peek() {
        Some(&Reverse((at, _))) => Some(at),
        None => st.wakes_at.filter(|&w| w > now),
      };
      st = match st.wakes_at {
        Some(at) => {
          self
            .changed
            .wait_timeout(st, at.saturating_duration_since(now))
            .unwrap()
            .0
        },
        None => self.changed.wait(st).unwrap(),
      };
      #[cfg(test)]
      self
        .wakes
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::mpsc;

  struct Sender(Mutex<mpsc::Sender<u64>>);

  impl Wake for Sender {
    fn wake(&self, event_id: u64) {
      let _ = self.0.lock().unwrap().send(event_id);
    }
  }

  fn waker() -> (Arc<dyn Wake>, mpsc::Receiver<u64>) {
    let (tx, rx) = mpsc::channel();
    (Arc::new(Sender(Mutex::new(tx))), rx)
  }

  #[test]
  fn fuzz_timers_fire_as_picked_at_their_deadlines() {
    let timers = FuzzTimers::default();
    let (w, rx) = waker();
    let start = crate::clock::fuzz_millis();
    timers.schedule(Duration::from_millis(500), w.clone(), 1);
    let canceled = timers.schedule(Duration::from_millis(100), w.clone(), 2);
    timers.schedule(Duration::from_millis(300), w, 3);
    timers.cancel(canceled);
    assert!(timers.fire(1));
    assert_eq!(rx.try_recv().unwrap(), 3);
    assert!(crate::clock::fuzz_millis() >= start + 300);
    assert!(timers.fire(7));
    assert_eq!(rx.try_recv().unwrap(), 1);
    assert!(!timers.fire(0));
    assert!(rx.try_recv().is_err());
  }

  #[test]
  fn timers_fire_in_deadline_order() {
    let service = TimerService::start();
    let (w, rx) = waker();
    service.schedule(Duration::from_millis(60), w.clone(), 3);
    service.schedule(Duration::from_millis(20), w.clone(), 1);
    service.schedule(Duration::from_millis(40), w, 2);
    let got: Vec<u64> = (0 .. 3)
      .map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap())
      .collect();
    assert_eq!(got, vec![1, 2, 3]);
    assert_eq!(service.pending(), (0, 0));
  }

  #[test]
  fn canceled_timers_do_not_fire_and_drop_their_waker() {
    let service = TimerService::start();
    let (w, rx) = waker();
    let canceled = service.schedule(Duration::from_millis(10), w.clone(), 1);
    service.schedule(Duration::from_millis(50), w.clone(), 2);
    service.cancel(canceled);
    service.cancel(canceled);
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 2);
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(Arc::strong_count(&w), 1);
  }

  #[test]
  fn only_an_earlier_deadline_wakes_the_thread() {
    use std::sync::atomic::Ordering::Relaxed;
    let service = TimerService::start();
    let (w, rx) = waker();
    service.schedule(Duration::from_secs(60), w.clone(), 1);
    assert_eq!(service.notified.load(Relaxed), 1);
    for i in 0 .. 100 {
      service.schedule(Duration::from_secs(61 + i), w.clone(), 2);
    }
    assert_eq!(service.notified.load(Relaxed), 1);
    service.schedule(Duration::from_millis(10), w.clone(), 3);
    assert_eq!(service.notified.load(Relaxed), 2);
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 3);
  }

  #[test]
  fn an_earlier_timer_wakes_the_sleeping_thread() {
    let service = TimerService::start();
    let (w, rx) = waker();
    service.schedule(Duration::from_secs(60), w.clone(), 1);
    std::thread::sleep(Duration::from_millis(20));
    let start = Instant::now();
    service.schedule(Duration::from_millis(10), w, 2);
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 2);
    assert!(start.elapsed() < Duration::from_secs(5));
  }

  #[test]
  fn a_canceled_timer_leaves_the_heap_once_it_is_the_earliest() {
    let service = TimerService::start();
    let (w, _rx) = waker();
    let first = service.schedule(Duration::from_secs(60), w.clone(), 1);
    let second = service.schedule(Duration::from_secs(120), w.clone(), 2);
    service.schedule(Duration::from_secs(180), w.clone(), 3);
    service.cancel(second);
    assert_eq!(service.pending(), (2, 3));
    service.cancel(first);
    assert_eq!(service.pending(), (1, 1));
    service.cancel(first);
    assert_eq!(service.pending(), (1, 1));
  }

  #[test]
  fn the_thread_does_not_wake_for_each_canceled_timer() {
    use std::sync::atomic::Ordering::Relaxed;
    let service = TimerService::start();
    let (w, rx) = waker();
    let handles: Vec<u64> = (0 .. 100)
      .map(|i| service.schedule(Duration::from_millis(30 + i), w.clone(), i))
      .collect();
    service.schedule(Duration::from_secs(60), w.clone(), 100);
    for h in handles {
      service.cancel(h);
    }
    let before = service.wakes.load(Relaxed);
    std::thread::sleep(Duration::from_millis(250));
    assert!(
      service.wakes.load(Relaxed) - before <= 2,
      "{}",
      service.wakes.load(Relaxed) - before
    );
    assert!(rx.try_recv().is_err());
  }

  #[test]
  fn timers_that_come_and_go_tell_the_thread_once() {
    use std::sync::atomic::Ordering::Relaxed;
    let service = TimerService::start();
    let (w, _rx) = waker();
    std::thread::sleep(Duration::from_millis(20));
    for i in 0 .. 100 {
      let h = service.schedule(Duration::from_secs(60 + i), w.clone(), i);
      service.cancel(h);
    }
    assert_eq!(service.notified.load(Relaxed), 1);
  }

  #[test]
  fn canceled_entries_are_compacted() {
    let service = TimerService::start();
    let (w, _rx) = waker();
    let handles: Vec<u64> = (0 .. 3000)
      .map(|i| service.schedule(Duration::from_secs(60), w.clone(), i))
      .collect();
    for h in &handles[.. 2900] {
      service.cancel(*h);
    }
    let (timers, heap) = service.pending();
    assert_eq!(timers, 100);
    assert!(heap <= 2048, "{heap}");
  }
}
