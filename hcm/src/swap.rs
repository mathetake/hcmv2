//! A value that is read often and replaced rarely, read without a lock.
//!
//! Each thread keeps the value of the version it last saw, so a read costs an atomic load and a
//! reference count. A thread takes a lock only to pick up a newer version, once per replacement,
//! and replacements are one at a time.

use std::any::Any;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// What a thread has seen of the swappable values: id, version and value.
type Seen = Vec<(u64, u64, Arc<dyn Any + Send + Sync>)>;

thread_local! {
  static SEEN: RefCell<Seen> = const { RefCell::new(Vec::new()) };
}

/// The values a thread remembers; a thread forgets the oldest one past it.
const SEEN_LIMIT: usize = 64;

pub struct Swap<T: Send + Sync + 'static> {
  id: u64,
  version: AtomicU64,
  current: RwLock<Arc<T>>,
  writers: Mutex<()>,
}

impl<T: Send + Sync + 'static> Swap<T> {
  pub fn new(value: T) -> Self {
    static IDS: AtomicU64 = AtomicU64::new(0);
    Self {
      id: IDS.fetch_add(1, Ordering::Relaxed),
      version: AtomicU64::new(0),
      current: RwLock::new(Arc::new(value)),
      writers: Mutex::new(()),
    }
  }

  /// The current value.
  pub fn get(&self) -> Arc<T> {
    let version = self.version.load(Ordering::Acquire);
    SEEN.with(|seen| {
      let mut seen = seen.borrow_mut();
      if let Some(entry) = seen.iter_mut().find(|e| e.0 == self.id) {
        if entry.1 == version {
          if let Ok(value) = entry.2.clone().downcast::<T>() {
            return value;
          }
        }
        let (version, value) = self.read();
        entry.1 = version;
        entry.2 = value.clone();
        return value;
      }
      let (version, value) = self.read();
      if seen.len() == SEEN_LIMIT {
        seen.remove(0);
      }
      seen.push((self.id, version, value.clone()));
      value
    })
  }

  /// The value and its version, which a replacement changes together under the lock.
  fn read(&self) -> (u64, Arc<T>) {
    let current = self.current.read().unwrap_or_else(|e| e.into_inner());
    (self.version.load(Ordering::Acquire), current.clone())
  }

  /// Replaces the value with one made from the current one; no replacement happens in between.
  pub fn update(&self, f: impl FnOnce(&T) -> T) {
    let _writer = self.writers.lock().unwrap_or_else(|e| e.into_inner());
    let next = Arc::new(f(&self.get()));
    let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
    *current = next;
    self.version.fetch_add(1, Ordering::Release);
  }

  pub fn set(&self, value: T) {
    let _writer = self.writers.lock().unwrap_or_else(|e| e.into_inner());
    let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
    *current = Arc::new(value);
    self.version.fetch_add(1, Ordering::Release);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn threads_see_each_replacement() {
    let swap = Arc::new(Swap::new(1_u32));
    assert_eq!(*swap.get(), 1);
    assert_eq!(*swap.get(), 1);
    let other = swap.clone();
    assert_eq!(std::thread::spawn(move || *other.get()).join().unwrap(), 1);
    swap.set(2);
    assert_eq!(*swap.get(), 2);
    let other = swap.clone();
    assert_eq!(std::thread::spawn(move || *other.get()).join().unwrap(), 2);
    swap.update(|v| v + 10);
    assert_eq!(*swap.get(), 12);
  }

  #[test]
  fn concurrent_updates_all_count() {
    let swap = Arc::new(Swap::new(0_u64));
    let threads: Vec<_> = (0 .. 8)
      .map(|_| {
        let swap = swap.clone();
        std::thread::spawn(move || {
          for _ in 0 .. 200 {
            swap.update(|v| v + 1);
            let _ = swap.get();
          }
        })
      })
      .collect();
    for t in threads {
      t.join().unwrap();
    }
    assert_eq!(*swap.get(), 1600);
  }

  #[test]
  fn different_types_and_many_values_do_not_mix() {
    let numbers: Vec<_> = (0 .. 100_u64).map(Swap::new).collect();
    let text = Swap::new("x".to_string());
    for round in 0 .. 2 {
      for (i, n) in numbers.iter().enumerate() {
        assert_eq!(*n.get(), i as u64, "{round}");
      }
      assert_eq!(*text.get(), "x");
    }
  }
}
