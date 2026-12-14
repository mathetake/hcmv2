//! Envoy's runtime, which HCM v2 reads where Envoy's HTTP connection manager and router do,
//! through the callbacks that serve every dynamic module. Envoy serves runtime to them only on its
//! main thread, so the keys HCM v2 reads on worker threads are declared as its configuration is
//! created, read on the main thread, and read again there through the configuration's scheduler at
//! most once a second while workers read them. Without Envoy, every key has its default.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

/// The reloadable features HCM v2 reads, with their defaults.
pub const FEATURES: &[(&str, bool)] = &[
  (
    "envoy.reloadable_features.coalesce_formatter_accept_empty_values",
    true,
  ),
  (
    "envoy.reloadable_features.enable_formatter_for_ratelimit_action_descriptor_value",
    false,
  ),
  (
    "envoy.reloadable_features.enable_new_query_param_present_match_behavior",
    true,
  ),
  (
    "envoy.reloadable_features.grpc_timeout_returns_deadline_exceeded",
    false,
  ),
  (
    "envoy.reloadable_features.hide_transport_failure_reason_in_response_body",
    true,
  ),
  ("envoy.reloadable_features.http1_allow_query_method", true),
  (
    "envoy.reloadable_features.http1_skip_delayed_close_on_idle_drain",
    true,
  ),
  (
    "envoy.reloadable_features.http1_synthesize_websocket_key",
    true,
  ),
  (
    "envoy.reloadable_features.http2_fix_goaway_loadshed_point",
    true,
  ),
  (
    "envoy.reloadable_features.http_pause_generic_upgrade_request_body",
    true,
  ),
  (
    "envoy.reloadable_features.http_reject_path_with_fragment",
    true,
  ),
  (
    "envoy.reloadable_features.jwt_authn_add_verification_status_header",
    true,
  ),
  (
    "envoy.reloadable_features.jwt_authn_remove_query_param_in_place",
    true,
  ),
  (
    "envoy.reloadable_features.jwt_authn_sanitize_payload_headers_filter_wide",
    true,
  ),
  (
    "envoy.reloadable_features.jwt_authn_select_key_by_x5t",
    true,
  ),
  (
    "envoy.reloadable_features.local_ratelimit_shadow_mode_no_short_circuit",
    true,
  ),
  (
    "envoy.reloadable_features.local_ratelimit_zero_cost_probe",
    true,
  ),
  (
    "envoy.reloadable_features.preserve_downstream_keepalive",
    true,
  ),
  (
    "envoy.reloadable_features.rbac_respect_ignore_path_parameters",
    true,
  ),
  (
    "envoy.reloadable_features.response_headers_to_remove_on_1xx",
    true,
  ),
  (
    "envoy.reloadable_features.sanitize_upstream_stream_duration_header",
    true,
  ),
  ("envoy.reloadable_features.strict_chunk_parsing", false),
  (
    "envoy.reloadable_features.strip_path_parameters_per_segment",
    true,
  ),
  (
    "envoy.reloadable_features.strip_upgrade_header_on_failed_websocket_upgrades",
    false,
  ),
];

/// The integer keys HCM v2 reads on worker threads that its configuration does not name.
pub const INTEGERS: &[&str] = &[
  "upstream.base_retry_backoff_ms",
  "upstream.use_retry",
  crate::tracing::CLIENT_ENABLED,
  crate::tracing::RANDOM_SAMPLING,
  crate::tracing::GLOBAL_ENABLED,
];

/// `Runtime::runtimeFeatureEnabled` for one of `FEATURES`.
pub fn feature(key: &str) -> bool {
  let default = FEATURES.iter().find(|(k, _)| *k == key).map(|(_, d)| *d);
  debug_assert!(default.is_some(), "{key} is not in FEATURES");
  boolean(key, default.unwrap_or(false))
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

/// Reads a boolean and an integer from runtime, with defaults.
type Reader = (fn(&str, bool) -> bool, fn(&str, u64) -> u64);

fn present_boolean(read: &Reader, key: &str) -> Option<bool> {
  let value = (read.0)(key, true);
  (value == (read.0)(key, false)).then_some(value)
}

fn present_integer(read: &Reader, key: &str) -> Option<u64> {
  match (read.1)(key, u64::MAX) {
    u64::MAX => ((read.1)(key, 0) != 0).then_some(u64::MAX),
    v => Some(v),
  }
}

/// The declared keys' values, which are `None` for keys runtime does not have.
#[derive(Default)]
struct Snapshot {
  booleans: RwLock<HashMap<String, Option<bool>>>,
  integers: RwLock<HashMap<String, Option<u64>>>,
  refreshed_ms: AtomicU64,
  requested_ms: AtomicU64,
  wakes: Mutex<Vec<Weak<dyn Fn() + Send + Sync>>>,
}

impl Snapshot {
  fn declare_boolean(&self, read: &Reader, key: &str, now_ms: u64) {
    let value = present_boolean(read, key);
    self
      .booleans
      .write()
      .unwrap()
      .insert(key.to_string(), value);
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn declare_integer(&self, read: &Reader, key: &str, now_ms: u64) {
    let value = present_integer(read, key);
    self
      .integers
      .write()
      .unwrap()
      .insert(key.to_string(), value);
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn refresh(&self, read: &Reader, now_ms: u64) {
    for (key, value) in self.booleans.write().unwrap().iter_mut() {
      *value = present_boolean(read, key);
    }
    for (key, value) in self.integers.write().unwrap().iter_mut() {
      *value = present_integer(read, key);
    }
    self.refreshed_ms.store(now_ms, Ordering::Relaxed);
  }

  fn boolean(&self, read: &Reader, key: &str, default: bool, now_ms: u64) -> bool {
    let declared = self.booleans.read().unwrap().get(key).copied();
    match declared {
      Some(value) => {
        self.wake_if_stale(now_ms);
        value.unwrap_or(default)
      },
      None => (read.0)(key, default),
    }
  }

  fn integer(&self, read: &Reader, key: &str, default: u64, now_ms: u64) -> u64 {
    let declared = self.integers.read().unwrap().get(key).copied();
    match declared {
      Some(value) => {
        self.wake_if_stale(now_ms);
        value.unwrap_or(default)
      },
      None => (read.1)(key, default),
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
  use std::sync::{Arc, LazyLock, OnceLock};
  use std::time::Instant;

  static SNAPSHOT: LazyLock<Snapshot> = LazyLock::new(Snapshot::default);
  const ENVOY: Reader = (envoy_boolean, envoy_integer);

  fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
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

  pub fn boolean(key: &str, default: bool) -> bool {
    SNAPSHOT.boolean(&ENVOY, key, default, now_ms())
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
  pub use super::tests::{boolean, integer};

  pub fn declare_boolean(_: &str) {}
  pub fn declare_integer(_: &str) {}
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

  const TEST_READER: Reader = (boolean, integer);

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
    assert!(feature(
      "envoy.reloadable_features.http_reject_path_with_fragment"
    ));
    assert!(!feature("envoy.reloadable_features.strict_chunk_parsing"));
    let mut keys: Vec<_> = FEATURES.iter().map(|(k, _)| *k).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), FEATURES.len());
  }

  #[test]
  #[should_panic(expected = "is not in FEATURES")]
  fn unlisted_features_are_a_bug() {
    feature("envoy.reloadable_features.unlisted");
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
}
