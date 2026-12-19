//! Envoy's runtime, which HCM v2 reads where Envoy's HTTP connection manager and router do,
//! through the callbacks that serve every dynamic module. Envoy serves runtime to them only on its
//! main thread, so the keys HCM v2 reads on worker threads are declared as its configuration is
//! created, read on the main thread, and read again there through the configuration's scheduler at
//! most once a second while workers read them. Without Envoy, every key has its default.

use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The reloadable features HCM v2 reads, with their defaults: those that turn on a behavior Envoy
/// does not have by default. A feature that is on by default guards the behavior Envoy had before
/// it, which HCM v2 does not implement.
pub const FEATURES: &[(&str, bool)] = &[
  (
    "envoy.reloadable_features.enable_formatter_for_ratelimit_action_descriptor_value",
    false,
  ),
  (
    "envoy.reloadable_features.grpc_timeout_returns_deadline_exceeded",
    false,
  ),
  ("envoy.reloadable_features.strict_chunk_parsing", false),
  (
    "envoy.reloadable_features.strip_upgrade_header_on_failed_websocket_upgrades",
    false,
  ),
];

/// The integer keys HCM v2 reads on worker threads that its configuration does not name.
pub const INTEGERS: &[&str] = &[
  "upstream.base_retry_backoff_ms",
  "upstream.use_retry",
  crate::multiplex::PREMATURE_RESET_TOTAL_STREAM_COUNT,
  crate::connection::PREMATURE_RESET_MIN_STREAM_LIFETIME_SECONDS,
  crate::tracing::CLIENT_ENABLED,
  crate::tracing::RANDOM_SAMPLING,
  crate::tracing::GLOBAL_ENABLED,
  crate::codec::http2::MAX_COOKIES_SIZE_IN_KB,
];

/// `Runtime::runtimeFeatureEnabled` for one of `FEATURES`, which the call site finds once.
#[macro_export]
macro_rules! runtime_feature {
  ($key:expr $(,)?) => {{
    static SITE: $crate::runtime::Site = $crate::runtime::Site::new();
    $crate::runtime::feature_at(&SITE, $key)
  }};
}

/// What a call site of [`runtime_feature!`] found for its key: the key's default and the cell
/// that keeps the key's value.
pub struct Site {
  cell: AtomicPtr<Cell>,
  /// 0 until the default is found, then 1 for false and 2 for true.
  default: AtomicU8,
}

impl Site {
  #[allow(clippy::new_without_default)]
  pub const fn new() -> Site {
    Site {
      cell: AtomicPtr::new(std::ptr::null_mut()),
      default: AtomicU8::new(0),
    }
  }

  fn default(&self, key: &str) -> bool {
    match self.default.load(Ordering::Relaxed) {
      0 => {
        let default = FEATURES.iter().find(|(k, _)| *k == key).map(|(_, d)| *d);
        debug_assert!(default.is_some(), "{key} is not in FEATURES");
        let default = default.unwrap_or(false);
        self.default.store(1 + u8::from(default), Ordering::Relaxed);
        default
      },
      d => d == 2,
    }
  }

  fn cell(&self) -> Option<&'static Cell> {
    // SAFETY: a site keeps only cells of a snapshot that lives for the program, which never frees
    // them.
    unsafe { self.cell.load(Ordering::Acquire).as_ref() }
  }

  fn keep(&self, cell: &'static Cell) {
    self
      .cell
      .store(cell as *const Cell as *mut Cell, Ordering::Release);
  }
}

/// [`runtime_feature!`] at `site`.
pub fn feature_at(site: &Site, key: &str) -> bool {
  source::boolean_at(site, key, site.default(key))
}

/// Reads `key` as a boolean, on the main thread, for worker threads.
pub fn declare_boolean(key: &str) {
  source::declare_boolean(key)
}

/// Reads `key` as an integer, on the main thread, for worker threads. Empty keys are ignored.
pub fn declare_integer(key: &str) {
  if !key.is_empty() {
    source::declare_integer(key)
  }
}

/// Reads `key` as a number, on the main thread, for worker threads. Empty keys are ignored.
pub fn declare_number(key: &str) {
  if !key.is_empty() {
    source::declare_number(key)
  }
}

/// Reads the declared keys again, on the main thread.
pub fn refresh() {
  source::refresh()
}

/// Has `wake` called, while it lives, when worker threads read keys that were last read over a
/// second ago. It must lead to `refresh` on the main thread.
pub fn on_stale(wake: &Arc<dyn Fn() + Send + Sync>) {
  source::on_stale(wake)
}

/// `Snapshot::getBoolean`.
pub fn boolean(key: &str, default: bool) -> bool {
  source::boolean(key, default)
}

/// `Snapshot::getInteger`.
pub fn integer(key: &str, default: u64) -> u64 {
  source::integer(key, default)
}

/// `Snapshot::getDouble`.
pub fn number(key: &str, default: f64) -> f64 {
  source::number(key, default)
}

/// The integer value of `key`, if it has one.
fn integer_value(key: &str) -> Option<u64> {
  if key.is_empty() {
    return None;
  }
  match integer(key, u64::MAX) {
    u64::MAX => (integer(key, 0) != 0).then_some(u64::MAX),
    v => Some(v),
  }
}

/// `Snapshot::featureEnabled` with a `FractionalPercent` default: an integer value is a
/// percentage, and over 100 always enables. Values that are fractional percents cannot be read, so
/// the default applies to them.
pub fn fraction_enabled(key: &str, (numerator, denominator): (u64, u64), random: u64) -> bool {
  let (numerator, denominator) = match integer_value(key) {
    Some(v) if v > 100 => return true,
    Some(v) => (v, 100),
    None => (numerator, denominator),
  };
  random % denominator.max(1) < numerator
}

/// A `RuntimeFractionalPercent`, sampled each time it is read, as Envoy's
/// `Runtime::FractionalPercent` is.
#[derive(Debug)]
pub struct Fraction {
  runtime_key: String,
  default: (u64, u64),
}

impl Fraction {
  /// Declares the runtime key, so it must be called on the main thread.
  pub fn new(f: &envoy_types::pb::envoy::config::core::v3::RuntimeFractionalPercent) -> Self {
    declare_integer(&f.runtime_key);
    Self {
      runtime_key: f.runtime_key.clone(),
      default: f
        .default_value
        .as_ref()
        .map_or((0, 100), crate::router::fractional_percent),
    }
  }

  pub fn enabled(&self) -> bool {
    let random = uuid::Uuid::new_v4().as_u64_pair().0;
    fraction_enabled(&self.runtime_key, self.default, random)
  }
}

/// `Snapshot::featureEnabled` with a percentage default, which `random` decides between 0 and 100.
pub fn percent_enabled(key: &str, default: u64, random: impl FnOnce() -> u64) -> bool {
  match integer(key, default).min(100) {
    0 => false,
    100 => true,
    cutoff => random() % 100 < cutoff,
  }
}

const REFRESH_MS: u64 = 1000;

/// Reads a boolean, an integer and a number from runtime, with defaults.
type Reader = (
  fn(&str, bool) -> bool,
  fn(&str, u64) -> u64,
  fn(&str, f64) -> f64,
);

fn present_boolean(read: &Reader, key: &str) -> Option<bool> {
  let value = (read.0)(key, true);
  (value == (read.0)(key, false)).then_some(value)
}

fn present_number(read: &Reader, key: &str) -> Option<u64> {
  let value = (read.2)(key, 0.0);
  (value.to_bits() == (read.2)(key, 1.0).to_bits()).then_some(value.to_bits())
}

fn present_integer(read: &Reader, key: &str) -> Option<u64> {
  match (read.1)(key, u64::MAX) {
    u64::MAX => ((read.1)(key, 0) != 0).then_some(u64::MAX),
    v => Some(v),
  }
}

/// A declared key's value. Cells are never removed while the table lives, so readers hold no lock.
struct Cell {
  key: Box<str>,
  present: AtomicBool,
  value: AtomicU64,
  next: AtomicPtr<Cell>,
}

impl Cell {
  fn load(&self) -> Option<u64> {
    self
      .present
      .load(Ordering::Acquire)
      .then(|| self.value.load(Ordering::Relaxed))
  }

  fn store(&self, value: Option<u64>) {
    match value {
      Some(v) => {
        self.value.store(v, Ordering::Relaxed);
        self.present.store(true, Ordering::Release);
      },
      None => self.present.store(false, Ordering::Release),
    }
  }
}

const BUCKETS: usize = 64;

/// An insert-only hash table of cells: reads walk a bucket's list with atomic loads.
struct Table {
  heads: [AtomicPtr<Cell>; BUCKETS],
}

impl Default for Table {
  fn default() -> Self {
    Self {
      heads: std::array::from_fn(|_| AtomicPtr::new(std::ptr::null_mut())),
    }
  }
}

impl Table {
  fn bucket(key: &str) -> usize {
    let hash = key.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
      (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    (hash % BUCKETS as u64) as usize
  }

  fn cells(&self) -> impl Iterator<Item = &Cell> {
    self.heads.iter().flat_map(|head| {
      let mut next = head.load(Ordering::Acquire);
      std::iter::from_fn(move || {
        // SAFETY: cells are freed only when the table is dropped, which the borrow rules out.
        let cell = unsafe { next.as_ref() }?;
        next = cell.next.load(Ordering::Acquire);
        Some(cell)
      })
    })
  }

  /// The cell for `key` in the list that starts at `first`, which only gains cells in front.
  fn find<'a>(first: *mut Cell, key: &str) -> Option<&'a Cell> {
    let mut next = first;
    // SAFETY: as in `cells`.
    while let Some(cell) = unsafe { next.as_ref() } {
      if *cell.key == *key {
        return Some(cell);
      }
      next = cell.next.load(Ordering::Acquire);
    }
    None
  }

  fn get(&self, key: &str) -> Option<&Cell> {
    Self::find(self.heads[Self::bucket(key)].load(Ordering::Acquire), key)
  }

  /// Sets `key`'s value, adding the key if it is new.
  fn set(&self, key: &str, value: Option<u64>) {
    let head = &self.heads[Self::bucket(key)];
    let node = Box::into_raw(Box::new(Cell {
      key: key.into(),
      present: AtomicBool::new(false),
      value: AtomicU64::new(0),
      next: AtomicPtr::new(std::ptr::null_mut()),
    }));
    // SAFETY: `node` is ours until it is published below.
    unsafe { (*node).store(value) };
    loop {
      let current = head.load(Ordering::Acquire);
      // The list below `current` can no longer change, so a key missing from it is new if
      // `current` is still the head when the node goes in.
      if let Some(cell) = Self::find(current, key) {
        // SAFETY: the node was never published.
        drop(unsafe { Box::from_raw(node) });
        return cell.store(value);
      }
      // SAFETY: as above.
      unsafe { (*node).next.store(current, Ordering::Relaxed) };
      if head
        .compare_exchange(current, node, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
      {
        return;
      }
    }
  }
}

impl Drop for Table {
  fn drop(&mut self) {
    for head in &self.heads {
      let mut next = head.load(Ordering::Acquire);
      while !next.is_null() {
        // SAFETY: the table is going away, and every cell was made by `Box::into_raw`.
        let cell = unsafe { Box::from_raw(next) };
        next = cell.next.load(Ordering::Acquire);
      }
    }
  }
}

/// The declared keys' values, which are `None` for keys runtime does not have. Reads take no lock.
#[derive(Default)]
struct Snapshot {
  booleans: Table,
  integers: Table,
  /// The bits of `f64`s.
  numbers: Table,
  refreshed_ms: AtomicU64,
  requested_ms: AtomicU64,
  wakes: Mutex<Vec<Weak<dyn Fn() + Send + Sync>>>,
}

impl Snapshot {
  fn declare_boolean(&self, read: &Reader, key: &str, now_ms: u64) {
    self
      .booleans
      .set(key, present_boolean(read, key).map(u64::from));
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn declare_integer(&self, read: &Reader, key: &str, now_ms: u64) {
    self.integers.set(key, present_integer(read, key));
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn declare_number(&self, read: &Reader, key: &str, now_ms: u64) {
    self.numbers.set(key, present_number(read, key));
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn refresh(&self, read: &Reader, now_ms: u64) {
    for cell in self.booleans.cells() {
      cell.store(present_boolean(read, &cell.key).map(u64::from));
    }
    for cell in self.integers.cells() {
      cell.store(present_integer(read, &cell.key));
    }
    for cell in self.numbers.cells() {
      cell.store(present_number(read, &cell.key));
    }
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn boolean(&self, read: &Reader, key: &str, default: bool, now_ms: u64) -> bool {
    match self.booleans.get(key) {
      Some(cell) => {
        self.wake_if_stale(now_ms);
        cell.load().map_or(default, |v| v != 0)
      },
      None => (read.0)(key, default),
    }
  }

  /// [`Snapshot::boolean`], with the key's cell kept at `site` once it is declared.
  fn boolean_at(
    &'static self,
    read: &Reader,
    site: &Site,
    key: &str,
    default: bool,
    now_ms: u64,
  ) -> bool {
    let cell = match site.cell() {
      Some(cell) => cell,
      None => match self.booleans.get(key) {
        Some(cell) => {
          site.keep(cell);
          cell
        },
        None => return (read.0)(key, default),
      },
    };
    self.wake_if_stale(now_ms);
    cell.load().map_or(default, |v| v != 0)
  }

  fn integer(&self, read: &Reader, key: &str, default: u64, now_ms: u64) -> u64 {
    match self.integers.get(key) {
      Some(cell) => {
        self.wake_if_stale(now_ms);
        cell.load().unwrap_or(default)
      },
      None => (read.1)(key, default),
    }
  }

  fn number(&self, read: &Reader, key: &str, default: f64, now_ms: u64) -> f64 {
    match self.numbers.get(key) {
      Some(cell) => {
        self.wake_if_stale(now_ms);
        cell.load().map_or(default, f64::from_bits)
      },
      None => (read.2)(key, default),
    }
  }

  fn on_stale(&self, wake: &Arc<dyn Fn() + Send + Sync>) {
    let mut wakes = self.wakes.lock().unwrap();
    wakes.retain(|w| w.strong_count() > 0);
    wakes.push(Arc::downgrade(wake));
  }

  /// Wakes the main thread at most once a second, even if its refresh never comes.
  fn wake_if_stale(&self, now_ms: u64) {
    let requested = self.requested_ms.load(Ordering::Relaxed);
    let refreshed = self.refreshed_ms.load(Ordering::Relaxed);
    if now_ms < refreshed.saturating_add(REFRESH_MS)
      || now_ms < requested.saturating_add(REFRESH_MS)
      || self
        .requested_ms
        .compare_exchange(requested, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
      return;
    }
    let wake = self.wakes.lock().unwrap().iter().find_map(Weak::upgrade);
    if let Some(wake) = wake {
      wake();
    }
  }
}

#[cfg(not(test))]
mod source {
  use super::{Reader, Snapshot};
  use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_module_buffer as Buffer;
  use std::sync::{Arc, LazyLock};

  static SNAPSHOT: LazyLock<Snapshot> = LazyLock::new(Snapshot::default);
  const ENVOY: Reader = (envoy_boolean, envoy_integer, envoy_number);

  fn now_ms() -> u64 {
    crate::clock::monotonic().as_millis() as u64
  }

  fn buffer(key: &str) -> Buffer {
    Buffer {
      ptr: key.as_ptr() as *const _,
      length: key.len(),
    }
  }

  fn envoy_boolean(key: &str, default: bool) -> bool {
    match crate::envoy_callback!(
      "get_runtime_bool",
      unsafe extern "C" fn(Buffer, bool) -> bool
    ) {
      Some(f) => unsafe { f(buffer(key), default) },
      None => default,
    }
  }

  fn envoy_integer(key: &str, default: u64) -> u64 {
    match crate::envoy_callback!("get_runtime_int", unsafe extern "C" fn(Buffer, u64) -> u64) {
      Some(f) => unsafe { f(buffer(key), default) },
      None => default,
    }
  }

  fn envoy_number(key: &str, default: f64) -> f64 {
    match crate::envoy_callback!(
      "get_runtime_number",
      unsafe extern "C" fn(Buffer, f64) -> f64
    ) {
      Some(f) => unsafe { f(buffer(key), default) },
      None => default,
    }
  }

  pub fn boolean(key: &str, default: bool) -> bool {
    SNAPSHOT.boolean(&ENVOY, key, default, now_ms())
  }

  pub fn number(key: &str, default: f64) -> f64 {
    SNAPSHOT.number(&ENVOY, key, default, now_ms())
  }

  pub fn declare_number(key: &str) {
    SNAPSHOT.declare_number(&ENVOY, key, now_ms())
  }

  pub fn boolean_at(site: &super::Site, key: &str, default: bool) -> bool {
    let snapshot: &'static Snapshot = &SNAPSHOT;
    snapshot.boolean_at(&ENVOY, site, key, default, now_ms())
  }

  pub fn integer(key: &str, default: u64) -> u64 {
    SNAPSHOT.integer(&ENVOY, key, default, now_ms())
  }

  pub fn declare_boolean(key: &str) {
    SNAPSHOT.declare_boolean(&ENVOY, key, now_ms())
  }

  pub fn declare_integer(key: &str) {
    SNAPSHOT.declare_integer(&ENVOY, key, now_ms())
  }

  pub fn refresh() {
    SNAPSHOT.refresh(&ENVOY, now_ms())
  }

  pub fn on_stale(wake: &Arc<dyn Fn() + Send + Sync>) {
    SNAPSHOT.on_stale(wake)
  }
}

#[cfg(test)]
mod source {
  pub use super::tests::{boolean, integer, number};

  pub fn boolean_at(_: &super::Site, key: &str, default: bool) -> bool {
    boolean(key, default)
  }

  pub fn declare_boolean(_: &str) {}
  pub fn declare_integer(_: &str) {}
  pub fn declare_number(_: &str) {}
  pub fn refresh() {}
  pub fn on_stale(_: &std::sync::Arc<dyn Fn() + Send + Sync>) {}
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use std::cell::RefCell;
  use std::collections::HashMap;

  #[derive(Clone, Copy)]
  pub(crate) enum Value {
    Bool(bool),
    Int(u64),
    Number(f64),
  }

  thread_local! {
    static VALUES: RefCell<HashMap<String, Value>> = RefCell::new(HashMap::new());
  }

  /// Runs `f` with the runtime having `values`.
  pub(crate) fn with_values<R>(values: &[(&str, Value)], f: impl FnOnce() -> R) -> R {
    struct Clear;
    impl Drop for Clear {
      fn drop(&mut self) {
        VALUES.with(|v| v.borrow_mut().clear());
      }
    }
    VALUES.with(|v| {
      *v.borrow_mut() = values
        .iter()
        .map(|(k, value)| (k.to_string(), *value))
        .collect()
    });
    let _clear = Clear;
    f()
  }

  pub fn boolean(key: &str, default: bool) -> bool {
    match VALUES.with(|v| v.borrow().get(key).copied()) {
      Some(Value::Bool(b)) => b,
      _ => default,
    }
  }

  pub fn integer(key: &str, default: u64) -> u64 {
    match VALUES.with(|v| v.borrow().get(key).copied()) {
      Some(Value::Int(i)) => i,
      _ => default,
    }
  }

  /// `Snapshot::getDouble`, which reads integers too.
  pub fn number(key: &str, default: f64) -> f64 {
    match VALUES.with(|v| v.borrow().get(key).copied()) {
      Some(Value::Int(i)) => i as f64,
      Some(Value::Number(n)) => n,
      _ => default,
    }
  }

  #[test]
  fn values_override_defaults_of_their_type() {
    assert!(super::boolean("b", true));
    assert_eq!(super::integer("i", 3), 3);
    with_values(&[("b", Value::Bool(false)), ("i", Value::Int(7))], || {
      assert!(!super::boolean("b", true));
      assert_eq!(super::integer("i", 3), 7);
      assert!(super::boolean("i", true));
      assert_eq!(super::integer("b", 3), 3);
    });
    assert_eq!(super::integer("i", 3), 3);
  }

  #[test]
  fn fractions_take_an_integer_value_as_a_percentage() {
    assert!(fraction_enabled("k", (1, 10_000), 0));
    assert!(!fraction_enabled("k", (1, 10_000), 1));
    assert!(!fraction_enabled("", (0, 100), 0));
    with_values(&[("k", Value::Int(50)), ("big", Value::Int(101))], || {
      assert!(fraction_enabled("k", (0, 100), 149));
      assert!(!fraction_enabled("k", (100, 100), 150));
      assert!(fraction_enabled("big", (0, 100), 99));
      assert!(fraction_enabled("", (1, 100), 0));
      assert!(!fraction_enabled("", (1, 100), 1));
    });
    with_values(
      &[("max", Value::Int(u64::MAX)), ("zero", Value::Int(0))],
      || {
        assert!(fraction_enabled("max", (0, 100), 5));
        assert!(!fraction_enabled("zero", (100, 100), 0));
      },
    );
  }

  const TEST_READER: Reader = (boolean, integer, number);

  #[test]
  fn declared_keys_keep_what_the_main_thread_read() {
    let snapshot = Snapshot::default();
    with_values(
      &[
        ("b", Value::Bool(false)),
        ("i", Value::Int(7)),
        ("max", Value::Int(u64::MAX)),
      ],
      || {
        snapshot.declare_boolean(&TEST_READER, "b", 0);
        snapshot.declare_boolean(&TEST_READER, "unset_b", 0);
        snapshot.declare_integer(&TEST_READER, "i", 0);
        snapshot.declare_integer(&TEST_READER, "max", 0);
        snapshot.declare_integer(&TEST_READER, "unset_i", 0);
      },
    );
    assert!(!snapshot.boolean(&TEST_READER, "b", true, 1));
    assert!(snapshot.boolean(&TEST_READER, "unset_b", true, 1));
    assert!(!snapshot.boolean(&TEST_READER, "unset_b", false, 1));
    assert_eq!(snapshot.integer(&TEST_READER, "i", 3, 1), 7);
    assert_eq!(snapshot.integer(&TEST_READER, "max", 3, 1), u64::MAX);
    assert_eq!(snapshot.integer(&TEST_READER, "unset_i", 3, 1), 3);
    with_values(&[("undeclared", Value::Int(9))], || {
      assert_eq!(
        snapshot.integer(&TEST_READER, "undeclared", 3, 1),
        9,
        "undeclared keys are read as they are asked for"
      );
      snapshot.refresh(&TEST_READER, 2);
    });
    assert!(
      snapshot.boolean(&TEST_READER, "b", true, 3),
      "a refresh reads every declared key again"
    );
    assert_eq!(snapshot.integer(&TEST_READER, "i", 3, 3), 3);
  }

  #[test]
  fn stale_reads_wake_the_main_thread_at_most_once_a_second() {
    let snapshot = Snapshot::default();
    let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = woken.clone();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
      counter.fetch_add(1, Ordering::Relaxed);
    });
    snapshot.on_stale(&wake);
    snapshot.declare_integer(&TEST_READER, "i", 5000);
    let woken_after = |now_ms| {
      snapshot.integer(&TEST_READER, "i", 0, now_ms);
      woken.load(Ordering::Relaxed)
    };
    assert_eq!(woken_after(5999), 0, "fresh");
    snapshot.integer(&TEST_READER, "undeclared", 0, 9000);
    assert_eq!(
      woken.load(Ordering::Relaxed),
      0,
      "only declared keys go stale"
    );
    assert_eq!(woken_after(6000), 1);
    assert_eq!(woken_after(6500), 1, "a refresh is on its way");
    assert_eq!(
      woken_after(7000),
      2,
      "a refresh that never came is asked for again"
    );
    snapshot.refresh(&TEST_READER, 7100);
    assert_eq!(woken_after(8099), 2);
    assert_eq!(woken_after(8100), 3);
    drop(wake);
    assert_eq!(woken_after(20_000), 3, "a dead wake is not called");
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    snapshot.on_stale(&wake);
    assert_eq!(
      snapshot.wakes.lock().unwrap().len(),
      1,
      "dead wakes are dropped"
    );
  }

  #[test]
  fn features_have_their_listed_defaults() {
    assert!(!crate::runtime_feature!(
      "envoy.reloadable_features.strict_chunk_parsing"
    ));
    let mut keys: Vec<_> = FEATURES.iter().map(|(k, _)| *k).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), FEATURES.len());
  }

  #[test]
  fn no_listed_feature_guards_a_legacy_behavior() {
    for (key, default) in FEATURES {
      assert!(!default, "{key} is on by default: drop what it turns off");
    }
  }

  #[test]
  #[should_panic(expected = "is not in FEATURES")]
  fn unlisted_features_are_a_bug() {
    crate::runtime_feature!("envoy.reloadable_features.unlisted");
  }

  #[test]
  fn a_site_keeps_its_default_and_follows_runtime() {
    let site = Site::new();
    let key = "envoy.reloadable_features.strict_chunk_parsing";
    for _ in 0 .. 2 {
      assert!(!feature_at(&site, key));
      with_values(&[(key, Value::Bool(true))], || {
        assert!(feature_at(&site, key))
      });
    }
    assert_eq!(site.default.load(Ordering::Relaxed), 1);
  }

  #[test]
  fn a_site_keeps_the_cell_of_a_declared_key() {
    let snapshot: &'static Snapshot = Box::leak(Box::default());
    let site = Site::new();
    with_values(&[("b", Value::Bool(false))], || {
      assert!(
        !snapshot.boolean_at(&TEST_READER, &site, "b", true, 0),
        "an undeclared key is read as it is asked for"
      );
    });
    assert!(site.cell().is_none());
    assert!(snapshot.boolean_at(&TEST_READER, &site, "b", true, 0));
    with_values(&[("b", Value::Bool(false))], || {
      snapshot.declare_boolean(&TEST_READER, "b", 0);
    });
    assert!(!snapshot.boolean_at(&TEST_READER, &site, "b", true, 1));
    assert!(site.cell().is_some_and(|c| &*c.key == "b"));
    snapshot.refresh(&TEST_READER, 2);
    assert!(
      snapshot.boolean_at(&TEST_READER, &site, "b", true, 3),
      "the kept cell has what a refresh read"
    );
    assert!(!snapshot.boolean_at(&TEST_READER, &site, "b", false, 3));
  }

  #[test]
  fn percentages_need_a_random_value_only_between_0_and_100() {
    assert!(percent_enabled("k", 100, || unreachable!()));
    assert!(!percent_enabled("k", 0, || unreachable!()));
    with_values(&[("k", Value::Int(30))], || {
      assert!(percent_enabled("k", 100, || 129));
      assert!(!percent_enabled("k", 100, || 130));
    });
    with_values(&[("k", Value::Int(1000))], || {
      assert!(percent_enabled("k", 0, || unreachable!()));
    });
  }

  #[test]
  fn many_keys_share_buckets_and_keep_their_values() {
    let snapshot = Snapshot::default();
    let read: Reader = (|_, d| d, |k, _| k.len() as u64, |_, d| d);
    for i in 0 .. 500 {
      snapshot.declare_integer(&read, &format!("k{i}"), 0);
    }
    for i in 0 .. 500 {
      let key = format!("k{i}");
      assert_eq!(
        snapshot.integer(&read, &key, 7, 0),
        key.len() as u64,
        "{key}"
      );
    }
    assert_eq!(snapshot.integers.cells().count(), 500);
  }

  #[test]
  fn declaring_a_key_again_updates_it_without_adding_a_cell() {
    let snapshot = Snapshot::default();
    snapshot.declare_boolean(&(|_, _| true, |_, d| d, |_, d| d), "a", 0);
    snapshot.declare_boolean(&(|_, _| false, |_, d| d, |_, d| d), "a", 0);
    assert!(!snapshot.boolean(&(|_, d| d, |_, d| d, |_, d| d), "a", true, 0));
    assert_eq!(snapshot.booleans.cells().count(), 1);
  }

  #[test]
  fn declared_numbers_keep_their_value_or_its_absence() {
    let snapshot = Snapshot::default();
    let read: Reader = (|_, d| d, |_, d| d, |k, d| if k == "n" { 2.5 } else { d });
    snapshot.declare_number(&read, "n", 0);
    snapshot.declare_number(&read, "missing", 0);
    let defaults: Reader = (|_, d| d, |_, d| d, |_, _| 9.0);
    assert_eq!(snapshot.number(&defaults, "n", 1.0, 0), 2.5);
    assert_eq!(snapshot.number(&defaults, "missing", 1.0, 0), 1.0);
    // An undeclared key is read as it is asked for.
    assert_eq!(snapshot.number(&defaults, "other", 1.0, 0), 9.0);
    with_values(&[("i", Value::Int(3)), ("f", Value::Number(0.5))], || {
      assert_eq!(super::number("i", 1.0), 3.0);
      assert_eq!(super::number("f", 1.0), 0.5);
      assert_eq!(super::number("g", 1.0), 1.0);
    });
  }

  #[test]
  fn threads_declaring_and_reading_the_same_keys_agree() {
    let snapshot = std::sync::Arc::new(Snapshot::default());
    let threads: Vec<_> = (0 .. 8)
      .map(|t| {
        let snapshot = snapshot.clone();
        std::thread::spawn(move || {
          let read: Reader = (|_, d| d, |_, _| 6, |_, d| d);
          for i in 0 .. 200 {
            let key = format!("shared{}", i % 50);
            snapshot.declare_integer(&read, &key, 0);
            assert_eq!(snapshot.integer(&read, &key, 5, 0), 6, "thread {t} {key}");
            snapshot.refresh(&read, 0);
          }
        })
      })
      .collect();
    for t in threads {
      t.join().unwrap();
    }
    assert_eq!(snapshot.integers.cells().count(), 50);
  }
}
