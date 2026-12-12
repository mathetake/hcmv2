//! A stream's filter state (`StreamInfo::FilterState`). Entries that live as long as the
//! downstream connection are kept in the connection's filter state, which the network filter
//! reaches through [`ConnectionFilterState`].

use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::Arc;

/// `FilterState::LifeSpan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LifeSpan {
  FilterChain,
  Request,
  Connection,
}

/// An object a module stores, which it frees with its destructor when the entry goes.
pub struct ModuleObject {
  pub ptr: *mut c_void,
  pub destructor: Option<unsafe extern "C" fn(*mut c_void)>,
}

// SAFETY: module objects are created, read and destroyed on the worker thread of the stream.
unsafe impl Send for ModuleObject {}
unsafe impl Sync for ModuleObject {}

impl Drop for ModuleObject {
  fn drop(&mut self) {
    if let Some(destructor) = self.destructor {
      // SAFETY: the module gave the destructor for this pointer, to be called once.
      unsafe { destructor(self.ptr) }
    }
  }
}

#[derive(Clone)]
pub enum Object {
  /// A `Router::StringAccessor`.
  Bytes(Vec<u8>),
  /// A `Router::StringAccessor` that is `Hashable` by its xxHash64, as `envoy.hashable_string`
  /// objects are.
  HashableBytes(Vec<u8>),
  /// A `StreamInfo::BoolAccessor`, as `envoy.bool` objects are.
  Bool(bool),
  /// An object an `ObjectFactory` would make from these bytes, which it serializes back to.
  Typed(Vec<u8>),
  /// A module's object, which cannot be serialized.
  Module(Arc<ModuleObject>),
}

impl Object {
  /// `FilterState::Object::serializeAsString`.
  pub fn serialized(&self) -> Option<&[u8]> {
    match self {
      Self::Bytes(b) | Self::HashableBytes(b) | Self::Typed(b) => Some(b),
      Self::Bool(true) => Some(b"true"),
      Self::Bool(false) => Some(b"false"),
      Self::Module(_) => None,
    }
  }
}

/// The entries of the filter chain and request life spans.
#[derive(Clone, Default)]
pub struct FilterState {
  entries: HashMap<String, (Object, LifeSpan)>,
}

impl std::fmt::Debug for FilterState {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_set().entries(self.entries.keys()).finish()
  }
}

impl FilterState {
  /// Stores `object` under `key` unless the key is held at another life span, which Envoy
  /// refuses. Connection entries go to the connection's filter state.
  pub fn set(&mut self, key: &str, object: Object, life_span: LifeSpan) -> bool {
    if life_span == LifeSpan::Connection {
      if self.entries.contains_key(key) {
        return false;
      }
      return with_connection(|c| match object {
        Object::Bytes(b) => c.set_bytes(key, &b),
        Object::HashableBytes(b) => c.set_typed(key, &b),
        Object::Typed(b) => c.set_typed(key, &b),
        Object::Bool(b) => c.set_typed(key, if b { b"true" } else { b"false" }),
        Object::Module(_) => false,
      })
      .unwrap_or(false);
    }
    match self.entries.get(key) {
      Some((_, held)) if *held != life_span => return false,
      None if connection_has(key) => return false,
      _ => {},
    }
    self.entries.insert(key.to_string(), (object, life_span));
    true
  }

  /// The stream's own object under `key`.
  pub fn get(&self, key: &str) -> Option<&Object> {
    self.entries.get(key).map(|(o, _)| o)
  }

  /// `getDataReadOnly<StringAccessor>`: the bytes of a string object under `key`, the stream's or
  /// the connection's.
  pub fn bytes(&self, key: &str) -> Option<Vec<u8>> {
    match self.get(key) {
      Some(Object::Bytes(b) | Object::HashableBytes(b)) => Some(b.clone()),
      Some(_) => None,
      None => with_connection(|c| c.bytes(key)).flatten(),
    }
  }

  /// `getDataReadOnlyGeneric(key)->serializeAsString()`, of the stream's object or the
  /// connection's.
  pub fn serialized(&self, key: &str) -> Option<Vec<u8>> {
    match self.get(key) {
      Some(o) => o.serialized().map(<[u8]>::to_vec),
      None => with_connection(|c| c.serialized(key)).flatten(),
    }
  }

  /// `getDataReadOnly<Hashable>(key)->hash()`. The connection's objects cannot be told apart, so
  /// they have none.
  pub fn hash(&self, key: &str) -> Option<u64> {
    match self.get(key)? {
      Object::HashableBytes(b) => Some(crate::router::hash::xxh64(b, 0)),
      _ => None,
    }
  }

  /// `hasDataWithName`.
  pub fn has(&self, key: &str) -> bool {
    self.entries.contains_key(key) || connection_has(key)
  }
}

/// The downstream connection's filter state, as the network filter sees it.
pub trait ConnectionFilterState {
  fn bytes(&self, key: &str) -> Option<Vec<u8>>;
  fn serialized(&self, key: &str) -> Option<Vec<u8>>;
  fn set_bytes(&mut self, key: &str, value: &[u8]) -> bool;
  fn set_typed(&mut self, key: &str, value: &[u8]) -> bool;
}

/// Whether the connection holds `key`. Objects that are neither strings nor serializable cannot
/// be seen.
fn connection_has(key: &str) -> bool {
  with_connection(|c| c.serialized(key).is_some() || c.bytes(key).is_some()).unwrap_or(false)
}

thread_local! {
  static CONNECTION: Cell<Option<NonNull<dyn ConnectionFilterState>>> = const { Cell::new(None) };
}

/// Runs `f` with `connection` as the connection's filter state.
pub fn scoped<R>(connection: &mut dyn ConnectionFilterState, f: impl FnOnce() -> R) -> R {
  struct Restore(Option<NonNull<dyn ConnectionFilterState>>);
  impl Drop for Restore {
    fn drop(&mut self) {
      CONNECTION.with(|c| c.set(self.0));
    }
  }
  // SAFETY: the pointer is only used while `connection` is borrowed, until `Restore` drops.
  let ptr: NonNull<dyn ConnectionFilterState> =
    unsafe { std::mem::transmute(NonNull::from(connection)) };
  let _restore = Restore(CONNECTION.with(|c| c.replace(Some(ptr))));
  f()
}

/// Runs `f` with the connection's filter state, if a [`scoped`] call set one.
pub fn with_connection<R>(f: impl FnOnce(&mut dyn ConnectionFilterState) -> R) -> Option<R> {
  let ptr = CONNECTION.with(|c| c.take())?;
  struct Restore(NonNull<dyn ConnectionFilterState>);
  impl Drop for Restore {
    fn drop(&mut self) {
      CONNECTION.with(|c| c.set(Some(self.0)));
    }
  }
  let restore = Restore(ptr);
  // SAFETY: `scoped` set the pointer while the connection is borrowed for it, and taking it out
  // keeps a nested call from borrowing it again.
  Some(f(unsafe { &mut *restore.0.as_ptr() }))
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;

  /// A connection's filter state of strings, and of typed objects as their serialization.
  #[derive(Default)]
  pub(crate) struct FakeConnection {
    pub bytes: HashMap<String, Vec<u8>>,
    pub typed: HashMap<String, Vec<u8>>,
    /// Keys whose typed objects the factory refuses.
    pub refused: Vec<String>,
  }

  impl ConnectionFilterState for FakeConnection {
    fn bytes(&self, key: &str) -> Option<Vec<u8>> {
      self.bytes.get(key).cloned()
    }

    fn serialized(&self, key: &str) -> Option<Vec<u8>> {
      self.bytes.get(key).or(self.typed.get(key)).cloned()
    }

    fn set_bytes(&mut self, key: &str, value: &[u8]) -> bool {
      self.typed.remove(key);
      self.bytes.insert(key.to_string(), value.to_vec());
      true
    }

    fn set_typed(&mut self, key: &str, value: &[u8]) -> bool {
      if self.refused.iter().any(|k| k == key) {
        return false;
      }
      self.bytes.remove(key);
      self.typed.insert(key.to_string(), value.to_vec());
      true
    }
  }

  #[test]
  fn entries_keep_their_life_span() {
    let mut s = FilterState::default();
    assert!(s.set("a", Object::Bytes(b"1".to_vec()), LifeSpan::FilterChain));
    assert!(s.set("a", Object::Bytes(b"2".to_vec()), LifeSpan::FilterChain));
    assert!(!s.set("a", Object::Bytes(b"3".to_vec()), LifeSpan::Request));
    assert_eq!(s.bytes("a").unwrap(), b"2");
    assert!(s.set("t", Object::Typed(b"x".to_vec()), LifeSpan::Request));
    assert_eq!(s.bytes("t"), None);
    assert_eq!(s.serialized("t").unwrap(), b"x");
    assert!(s.has("t"));
    assert!(!s.has("missing"));
    assert_eq!(s.serialized("missing"), None);
    // Without a connection, connection entries cannot be stored.
    assert!(!s.set("c", Object::Bytes(b"1".to_vec()), LifeSpan::Connection));
  }

  #[test]
  fn connection_entries_live_in_the_connection() {
    let mut connection = FakeConnection {
      typed: [("conn.typed".to_string(), b"t".to_vec())].into(),
      refused: vec!["bad".to_string()],
      ..FakeConnection::default()
    };
    let mut s = FilterState::default();
    scoped(&mut connection, || {
      assert!(s.set("c", Object::Bytes(b"1".to_vec()), LifeSpan::Connection));
      assert_eq!(s.bytes("c").unwrap(), b"1");
      assert!(s.has("c"));
      // Held at the connection, so not at the stream's life spans.
      assert!(!s.set("c", Object::Bytes(b"2".to_vec()), LifeSpan::FilterChain));
      assert!(s.set("c", Object::Bytes(b"2".to_vec()), LifeSpan::Connection));
      assert_eq!(s.serialized("conn.typed").unwrap(), b"t");
      assert_eq!(s.bytes("conn.typed"), None);
      assert!(!s.set("bad", Object::Typed(b"1".to_vec()), LifeSpan::Connection));
      let object = Object::Module(Arc::new(ModuleObject {
        ptr: std::ptr::null_mut(),
        destructor: None,
      }));
      assert!(!s.set("m", object, LifeSpan::Connection));
      // Held at the stream, so not at the connection.
      assert!(s.set("own", Object::Bytes(b"1".to_vec()), LifeSpan::FilterChain));
      assert!(!s.set("own", Object::Bytes(b"1".to_vec()), LifeSpan::Connection));
      // Nested use finds no connection rather than borrowing it twice.
      assert_eq!(
        with_connection(|_| with_connection(|_| ()).is_none()),
        Some(true)
      );
    });
    assert_eq!(connection.bytes.get("c").unwrap(), b"2");
    assert!(with_connection(|_| ()).is_none());
  }

  #[test]
  fn module_objects_are_destroyed_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static DESTROYED: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn destroy(_: *mut c_void) {
      DESTROYED.fetch_add(1, Ordering::SeqCst);
    }
    let object = || {
      Object::Module(Arc::new(ModuleObject {
        ptr: std::ptr::null_mut(),
        destructor: Some(destroy),
      }))
    };
    let mut s = FilterState::default();
    assert!(s.set("m", object(), LifeSpan::FilterChain));
    assert_eq!(s.serialized("m"), None);
    assert!(s.has("m"));
    let copy = s.clone();
    assert!(s.set("m", object(), LifeSpan::FilterChain));
    assert_eq!(DESTROYED.load(Ordering::SeqCst), 0);
    drop(copy);
    assert_eq!(DESTROYED.load(Ordering::SeqCst), 1);
    drop(s);
    assert_eq!(DESTROYED.load(Ordering::SeqCst), 2);
  }
}
