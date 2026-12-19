//! A stream's filter state (`StreamInfo::FilterState`). Entries that live as long as the
//! downstream connection are kept in the connection's filter state, which the network filter
//! reaches through [`crate::downstream::DownstreamConnection`].

use crate::downstream::with_connection;
use envoy_types::pb::google::protobuf::{Any, Value};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, Mutex};

/// HCM v2's own objects that live as long as the downstream connection, which every stream of
/// the connection shares.
pub type ConnectionObjects = Arc<Mutex<HashMap<String, Arc<dyn std::any::Any + Send + Sync>>>>;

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
  /// An object of one of HCM v2's own filters, which cannot be serialized either.
  Internal(Arc<dyn std::any::Any + Send + Sync>),
  /// An object with a message of its own: what `serializeAsString` gives, and what
  /// `serializeAsProto` gives as the JSON of a text format, which names fields in camel case,
  /// and as the value of a typed format, which names them as the message does.
  Message {
    plain: Vec<u8>,
    json: Vec<u8>,
    value: Value,
    /// The message itself, packed.
    proto: Any,
  },
}

impl Object {
  /// `FilterState::Object::serializeAsProto`, or `serializeAsString` packed as a
  /// `google.protobuf.StringValue` for an object without a message, as Envoy's `set_metadata`
  /// filter takes an object for typed metadata. `key` tells the number of
  /// `envoy.ratelimit.hits_addend` from other typed objects.
  pub fn packed(&self, key: &str) -> Option<Any> {
    let string = |b: &[u8]| crate::pack(&String::from_utf8_lossy(b).into_owned());
    Some(match self {
      Self::Bytes(b) | Self::HashableBytes(b) => string(b),
      Self::Bool(b) => crate::pack(b),
      Self::Typed(b) if key == crate::filters::global_ratelimit::HITS_ADDEND => {
        crate::pack(&crate::filters::global_ratelimit::parse_hits_addend(b)?)
      },
      Self::Typed(b) => string(b),
      Self::Message { proto, .. } => proto.clone(),
      Self::Module(_) | Self::Internal(_) => return None,
    })
  }

  /// `FilterState::Object::serializeAsString`.
  pub fn serialized(&self) -> Option<&[u8]> {
    match self {
      Self::Bytes(b) | Self::HashableBytes(b) | Self::Typed(b) => Some(b),
      Self::Message { plain, .. } => Some(plain),
      Self::Bool(true) => Some(b"true"),
      Self::Bool(false) => Some(b"false"),
      Self::Module(_) | Self::Internal(_) => None,
    }
  }
}

/// The entries of the filter chain and request life spans.
#[derive(Clone, Default)]
pub struct FilterState {
  entries: HashMap<String, (Object, LifeSpan)>,
  /// The connection's objects of HCM v2's own filters.
  connection: Option<ConnectionObjects>,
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
        Object::Bytes(b) => c.set_filter_state_bytes(key, &b),
        Object::HashableBytes(b) | Object::Typed(b) => c.set_filter_state_typed(key, &b),
        Object::Bool(b) => c.set_filter_state_typed(key, if b { b"true" } else { b"false" }),
        Object::Module(_) | Object::Internal(_) | Object::Message { .. } => false,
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

  /// `recreateStream`: takes the entries the stream that takes this one's place starts with,
  /// which are those of the request's life span. Those of the filter chain's stay, and go with
  /// this stream.
  pub fn take_for_recreated_stream(&mut self) -> FilterState {
    let (kept, left) = std::mem::take(&mut self.entries)
      .into_iter()
      .partition(|(_, (_, life_span))| *life_span == LifeSpan::Request);
    self.entries = left;
    FilterState {
      entries: kept,
      connection: self.connection.clone(),
    }
  }

  /// Shares the connection's objects with the stream.
  pub fn set_connection_objects(&mut self, objects: ConnectionObjects) {
    self.connection = Some(objects);
  }

  /// The object of HCM v2's own filters under `key` that lives as long as the connection, made
  /// by `make` if there is none yet. Without a connection, as in a test, `make` makes one for
  /// each call.
  pub fn connection_internal<T: Send + Sync + 'static>(
    &self,
    key: &str,
    make: impl FnOnce() -> T,
  ) -> Option<Arc<T>> {
    let Some(objects) = &self.connection else {
      return Some(Arc::new(make()));
    };
    let mut objects = objects.lock().unwrap_or_else(|e| e.into_inner());
    match objects.get(key) {
      Some(o) => o.clone().downcast().ok(),
      None => {
        let o = Arc::new(make());
        objects.insert(key.to_string(), o.clone());
        Some(o)
      },
    }
  }

  /// The stream's own object under `key`.
  pub fn get(&self, key: &str) -> Option<&Object> {
    self.entries.get(key).map(|(o, _)| o)
  }

  /// Stores an object of one of HCM v2's own filters under `key`, for as long as the filter
  /// chain lives.
  pub fn set_internal(&mut self, key: &str, object: Arc<dyn std::any::Any + Send + Sync>) {
    let entry = (Object::Internal(object), LifeSpan::FilterChain);
    self.entries.insert(key.to_string(), entry);
  }

  /// `set_internal` for as long as the request lives: a stream that is recreated leaves the
  /// object to the one that takes its place.
  pub fn set_internal_for_request(
    &mut self,
    key: &str,
    object: Arc<dyn std::any::Any + Send + Sync>,
  ) {
    let entry = (Object::Internal(object), LifeSpan::Request);
    self.entries.insert(key.to_string(), entry);
  }

  /// `getDataReadOnly<T>`: the object under `key`, if it is one of HCM v2's own of this type.
  pub fn internal<T: 'static>(&self, key: &str) -> Option<&T> {
    match self.get(key)? {
      Object::Internal(o) => o.downcast_ref(),
      _ => None,
    }
  }

  /// The object under `key`, the stream's or the connection's, as [`Object::packed`] gives it:
  /// none in it if it cannot be serialized. A typed object of the connection is taken to be what
  /// the factory of its key makes, as the stream's are.
  pub fn packed(&self, key: &str) -> Option<Option<Any>> {
    if let Some(o) = self.get(key) {
      return Some(o.packed(key));
    }
    let object = with_connection(|c| match c.filter_state_bytes(key) {
      Some(b) => Some(Object::Bytes(b)),
      None => c.filter_state_serialized(key).map(|b| match key {
        "envoy.bool" if b == b"true" || b == b"false" => Object::Bool(b == b"true"),
        _ => Object::Typed(b),
      }),
    })
    .flatten()?;
    Some(object.packed(key))
  }

  /// `getDataReadOnly<StringAccessor>`: the bytes of a string object under `key`, the stream's or
  /// the connection's.
  pub fn bytes(&self, key: &str) -> Option<Vec<u8>> {
    match self.get(key) {
      Some(Object::Bytes(b) | Object::HashableBytes(b)) => Some(b.clone()),
      Some(_) => None,
      None => with_connection(|c| c.filter_state_bytes(key)).flatten(),
    }
  }

  /// `getDataReadOnlyGeneric(key)->serializeAsString()`, of the stream's object or the
  /// connection's.
  pub fn serialized(&self, key: &str) -> Option<Vec<u8>> {
    match self.get(key) {
      Some(o) => o.serialized().map(<[u8]>::to_vec),
      None => with_connection(|c| c.filter_state_serialized(key)).flatten(),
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

/// Whether the connection holds `key`. Objects that are neither strings nor serializable cannot
/// be seen.
fn connection_has(key: &str) -> bool {
  with_connection(|c| {
    c.filter_state_serialized(key).is_some() || c.filter_state_bytes(key).is_some()
  })
  .unwrap_or(false)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::downstream::tests::FakeConnection;
  use crate::downstream::{scoped, with_connection};

  #[test]
  fn a_recreated_stream_keeps_the_entries_of_the_request_s_life_span() {
    let mut s = FilterState::default();
    assert!(s.set("chain", Object::Bytes(b"1".to_vec()), LifeSpan::FilterChain));
    assert!(s.set("request", Object::Bytes(b"2".to_vec()), LifeSpan::Request));
    s.set_internal("internal", Arc::new(3u8));
    s.set_internal_for_request("left", Arc::new(4u8));
    let mut next = s.take_for_recreated_stream();
    assert_eq!(next.bytes("request"), Some(b"2".to_vec()));
    assert!(next.get("chain").is_none() && next.get("internal").is_none());
    // An object of a filter's own that is the request's is left to the stream that follows.
    assert_eq!(next.internal::<u8>("left"), Some(&4));
    assert!(s.get("left").is_none());
    // What the first stream keeps goes with it.
    assert_eq!(s.bytes("chain"), Some(b"1".to_vec()));
    assert_eq!(s.internal::<u8>("internal"), Some(&3));
    assert!(s.get("request").is_none());
    // The entry is still of the request's life span, and a key that went is free.
    assert!(!next.set(
      "request",
      Object::Bytes(b"4".to_vec()),
      LifeSpan::FilterChain
    ));
    assert!(next.set("request", Object::Bytes(b"4".to_vec()), LifeSpan::Request));
    assert!(next.set("chain", Object::Bytes(b"5".to_vec()), LifeSpan::Request));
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
