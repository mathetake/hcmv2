//! Maps keyed by the numbers the module hands out, which need no hash that resists collisions
//! crafted by a peer: the keys are made by the module itself, or are an HTTP/2 stream's number,
//! which a peer picks only from the odd numbers above the last.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
pub struct IdHasher(u64);

impl Hasher for IdHasher {
  fn finish(&self) -> u64 {
    self.0
  }

  fn write(&mut self, bytes: &[u8]) {
    for b in bytes {
      self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
    }
  }

  fn write_u32(&mut self, n: u32) {
    self.write_u64(u64::from(n));
  }

  fn write_u64(&mut self, n: u64) {
    self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
  }
}

pub type IdMap<K, V> = HashMap<K, V, BuildHasherDefault<IdHasher>>;

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn keys_spread_and_are_found() {
    let mut m = IdMap::<u64, u64>::default();
    for i in 0 .. 10_000u64 {
      m.insert(i * 2 + 1, i);
    }
    for i in 0 .. 10_000u64 {
      assert_eq!(m.get(&(i * 2 + 1)), Some(&i));
    }
    assert_eq!(m.get(&2), None);
    let mut s = IdMap::<u32, u32>::default();
    s.insert(7, 1);
    assert_eq!(s.remove(&7), Some(1));
  }
}
