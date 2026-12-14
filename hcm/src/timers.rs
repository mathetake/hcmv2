//! Timers for network filters, which have no timer ABI. One thread for the module sleeps until the
//! earliest deadline, then wakes the timer's filter through the filter's scheduler, so the timer
//! fires on the filter's worker thread.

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
}

#[derive(Default)]
struct State {
  /// Deadlines and handles; a canceled timer's entry stays until its deadline or a rebuild.
  heap: BinaryHeap<Reverse<(Instant, u64)>>,
  timers: HashMap<u64, (Instant, Arc<dyn Wake>, u64)>,
  next_handle: u64,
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
    // The thread sleeps until the earliest deadline, so only an earlier one needs to wake it.
    let earlier = st.heap.peek().is_none_or(|&Reverse((first, _))| at < first);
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
        drop(st);
        for (waker, event_id) in due {
          waker.wake(event_id);
        }
        st = self.state.lock().unwrap();
        continue;
      }
      st = match st.heap.peek() {
        Some(&Reverse((at, _))) => {
          self
            .changed
            .wait_timeout(st, at.saturating_duration_since(now))
            .unwrap()
            .0
        },
        None => self.changed.wait(st).unwrap(),
      };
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
