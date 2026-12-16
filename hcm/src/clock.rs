//! The clocks, read once for each event a worker handles while [`Event`] is held, as everything
//! done for an event happens at about the same time.

use std::cell::Cell;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Read {
  /// An [`Event`] is held, so a clock read is kept until it drops.
  held: bool,
  monotonic: Option<Duration>,
  wall_millis: Option<u64>,
}

thread_local! {
  static READ: Cell<Read> = const {
    Cell::new(Read {
      held: false,
      monotonic: None,
      wall_millis: None,
    })
  };
}

/// While held, the clocks are read once; the first one held reads them again once it drops.
pub struct Event {
  outermost: bool,
}

impl Event {
  pub fn hold() -> Event {
    let outermost = READ.with(|r| {
      let read = r.get();
      r.set(Read { held: true, ..read });
      !read.held
    });
    Event { outermost }
  }
}

impl Drop for Event {
  fn drop(&mut self) {
    if self.outermost {
      READ.with(|r| {
        r.set(Read {
          held: false,
          monotonic: None,
          wall_millis: None,
        })
      });
    }
  }
}

/// The time since the clock was first read.
pub fn monotonic() -> Duration {
  static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
  let start = *START.get_or_init(Instant::now);
  READ.with(|r| {
    let read = r.get();
    if let Some(m) = read.monotonic {
      return m;
    }
    let m = start.elapsed();
    if read.held {
      r.set(Read {
        monotonic: Some(m),
        ..read
      });
    }
    m
  })
}

/// Milliseconds since the Unix epoch.
pub fn wall_millis() -> u64 {
  READ.with(|r| {
    let read = r.get();
    if let Some(ms) = read.wall_millis {
      return ms;
    }
    let ms = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map_or(0, |d| d.as_millis() as u64);
    if read.held {
      r.set(Read {
        wall_millis: Some(ms),
        ..read
      });
    }
    ms
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn an_event_reads_each_clock_once() {
    let event = Event::hold();
    let (m, w) = (monotonic(), wall_millis());
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(monotonic(), m);
    assert_eq!(wall_millis(), w);
    drop(event);
    assert!(monotonic() >= m + Duration::from_millis(5));
    assert!(wall_millis() >= w + 5);
  }

  #[test]
  fn without_an_event_each_read_reads_the_clock() {
    let m = monotonic();
    std::thread::sleep(Duration::from_millis(2));
    assert!(monotonic() >= m + Duration::from_millis(2));
  }

  #[test]
  fn a_nested_event_keeps_what_the_outer_one_read() {
    let outer = Event::hold();
    let m = monotonic();
    {
      let _inner = Event::hold();
      assert_eq!(monotonic(), m);
    }
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(
      monotonic(),
      m,
      "the inner event dropping keeps the outer one's read"
    );
    drop(outer);
    assert!(monotonic() >= m + Duration::from_millis(2));
  }

  #[test]
  fn an_event_held_after_a_read_reads_the_clock_again() {
    let before = monotonic();
    std::thread::sleep(Duration::from_millis(2));
    let _event = Event::hold();
    assert!(monotonic() >= before + Duration::from_millis(2));
  }
}
