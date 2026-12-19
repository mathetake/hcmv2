//! The configuration of the network filter that runs HCM v2, as filters reach it: while Envoy
//! creates it, and through the events it runs on the main thread.

use crate::access_log::grpc::Threads;
use crate::metrics::{Kind, Update};
use crate::secret::GenericSecret;
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_metrics_result;
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyLoadShedPoint;
use std::cell::Cell;
use std::collections::VecDeque;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, OnceLock, Weak};

type MetricsResult = envoy_dynamic_module_type_metrics_result;

/// What Envoy allows only while it creates the network filter's configuration.
pub trait ConfigEnv {
  fn define_metric(&mut self, kind: Kind, name: &str) -> Result<usize, MetricsResult>;
  /// Defines a metric named `name` in the server's stats scope, outside the module's namespace.
  fn define_root_metric(&mut self, kind: Kind, name: &str) -> Result<usize, MetricsResult>;
  /// Updates the network filter's metric `id`.
  fn update_metric(&mut self, id: usize, update: Update) -> MetricsResult;
  fn load_shed_point(&mut self, name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>>;
  /// Where the configuration's events go.
  fn events(&self) -> Option<Arc<ConfigEvents>>;
  /// Subscribes to the generic secret of a serialized `SdsSecretConfig`.
  fn generic_secret(&mut self, sds_secret_config: &[u8]) -> Option<Arc<GenericSecret>>;
  /// The gRPC streams and timers of the configuration on each thread, the same each time.
  fn threads(&mut self) -> Option<Arc<dyn Threads>>;
  /// Gives `listener` the events of the streams and timers of `threads`, while the configuration
  /// lives.
  fn listen(&mut self, _listener: Arc<dyn ConfigListener>) {}
}

/// What takes the events of the configuration's gRPC streams and timers. Each returns whether
/// the stream or timer was its own.
pub trait ConfigListener: Send + Sync {
  fn on_stream_message(&self, stream_id: u64, message: &[u8]) -> bool;
  fn on_stream_close(&self, stream_id: u64, grpc_status: u64) -> bool;
  fn on_timer(&self, timer_id: u64) -> bool;
}

thread_local! {
  static ENV: Cell<Option<NonNull<dyn ConfigEnv>>> = const { Cell::new(None) };
}

/// Runs `f`, which creates the configuration, with `env`.
pub fn scoped<R>(env: &mut dyn ConfigEnv, f: impl FnOnce() -> R) -> R {
  struct Restore(Option<NonNull<dyn ConfigEnv>>);
  impl Drop for Restore {
    fn drop(&mut self) {
      ENV.with(|e| e.set(self.0));
    }
  }
  // SAFETY: the pointer is only used while `env` is borrowed, until `Restore` drops.
  let ptr: NonNull<dyn ConfigEnv> = unsafe { std::mem::transmute(NonNull::from(env)) };
  let _restore = Restore(ENV.with(|e| e.replace(Some(ptr))));
  f()
}

/// Runs `f` with the environment, if a [`scoped`] call set one.
fn with<R>(f: impl FnOnce(&mut dyn ConfigEnv) -> R) -> Option<R> {
  let ptr = ENV.with(|e| e.take())?;
  struct Restore(NonNull<dyn ConfigEnv>);
  impl Drop for Restore {
    fn drop(&mut self) {
      ENV.with(|e| e.set(Some(self.0)));
    }
  }
  let restore = Restore(ptr);
  // SAFETY: `scoped` set the pointer while the environment is borrowed for it, and taking it out
  // keeps a nested call from borrowing it again.
  Some(f(unsafe { &mut *restore.0.as_ptr() }))
}

pub fn define_metric(kind: Kind, name: &str) -> Result<usize, MetricsResult> {
  with(|e| e.define_metric(kind, name)).unwrap_or(Err(MetricsResult::Frozen))
}

pub fn define_root_metric(kind: Kind, name: &str) -> Result<usize, MetricsResult> {
  with(|e| e.define_root_metric(kind, name)).unwrap_or(Err(MetricsResult::Frozen))
}

pub fn update_metric(id: usize, update: Update) -> MetricsResult {
  with(|e| e.update_metric(id, update)).unwrap_or(MetricsResult::MetricNotFound)
}

pub fn load_shed_point(name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>> {
  with(|e| e.load_shed_point(name)).flatten()
}

pub fn events() -> Option<Arc<ConfigEvents>> {
  with(|e| e.events()).flatten()
}

pub fn threads() -> Option<Arc<dyn Threads>> {
  with(|e| e.threads()).flatten()
}

pub fn listen(listener: Arc<dyn ConfigListener>) {
  with(|e| e.listen(listener));
}

pub fn generic_secret(sds_secret_config: &[u8]) -> Option<Arc<GenericSecret>> {
  with(|e| e.generic_secret(sds_secret_config)).flatten()
}

/// What runs a scheduled event.
pub trait ConfigScheduled: Send + Sync {
  fn scheduled(&self, event_id: u64);
}

/// What events go to: a filter's configuration, once it is created.
pub type Target = OnceLock<Weak<dyn ConfigScheduled>>;

/// Events that run on the main thread, each with its target as it is when it runs, as Envoy runs
/// the events of a configuration scheduler.
pub struct ConfigEvents {
  wake: Box<dyn Fn() + Send + Sync>,
  pending: Mutex<VecDeque<(Arc<Target>, u64)>>,
}

impl ConfigEvents {
  /// Events that `wake` gets the main thread to run.
  pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
    Self {
      wake: Box::new(wake),
      pending: Mutex::new(VecDeque::new()),
    }
  }

  pub fn commit(&self, target: Arc<Target>, event_id: u64) {
    self.lock().push_back((target, event_id));
    (self.wake)();
  }

  /// Runs the events committed so far, on the main thread. Those that their targets commit run
  /// next time, and those whose targets are gone are dropped.
  pub fn run(&self) {
    let n = self.lock().len();
    for _ in 0 .. n {
      let Some((target, event_id)) = self.lock().pop_front() else {
        return;
      };
      if let Some(t) = target.get().and_then(Weak::upgrade) {
        t.scheduled(event_id);
      }
    }
  }

  fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<(Arc<Target>, u64)>> {
    self.pending.lock().unwrap_or_else(|e| e.into_inner())
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use std::sync::atomic::{AtomicUsize, Ordering};

  pub(crate) struct FakeLoadShedPoint(pub bool);

  impl EnvoyLoadShedPoint for FakeLoadShedPoint {
    fn should_shed_load(&self) -> bool {
      self.0
    }
  }

  /// Defines metrics with IDs counting from 10 per kind, and records their names and updates.
  #[derive(Default)]
  pub(crate) struct FakeConfigEnv {
    pub defined: Vec<(Kind, String)>,
    pub updated: Vec<(usize, Update)>,
    /// The load shed points, and whether each sheds load.
    pub load_shed_points: Vec<(String, bool)>,
    pub events: Option<Arc<ConfigEvents>>,
    /// The generic secrets subscribed to, by the names of their `SdsSecretConfig`s; a name that
    /// starts with `unknown` is of no secret.
    pub secrets: Vec<(String, Arc<GenericSecret>)>,
    pub threads: Option<Arc<crate::access_log::grpc::testing::FakeThreads>>,
    pub listeners: Vec<Arc<dyn ConfigListener>>,
  }

  impl ConfigEnv for FakeConfigEnv {
    fn define_metric(&mut self, kind: Kind, name: &str) -> Result<usize, MetricsResult> {
      let n = self.defined.iter().filter(|(k, _)| *k == kind).count();
      self.defined.push((kind, name.to_string()));
      Ok(10 + n)
    }

    fn define_root_metric(&mut self, kind: Kind, name: &str) -> Result<usize, MetricsResult> {
      self.define_metric(kind, name)
    }

    fn update_metric(&mut self, id: usize, update: Update) -> MetricsResult {
      self.updated.push((id, update));
      MetricsResult::Success
    }

    fn load_shed_point(&mut self, name: &str) -> Option<Box<dyn EnvoyLoadShedPoint>> {
      let (_, shed) = self.load_shed_points.iter().find(|(n, _)| n == name)?;
      Some(Box::new(FakeLoadShedPoint(*shed)))
    }

    fn events(&self) -> Option<Arc<ConfigEvents>> {
      self.events.clone()
    }

    fn generic_secret(&mut self, sds_secret_config: &[u8]) -> Option<Arc<GenericSecret>> {
      use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::SdsSecretConfig;
      use prost::Message;
      let config = SdsSecretConfig::decode(sds_secret_config).ok()?;
      if config.name.starts_with("unknown") {
        return None;
      }
      let secret = Arc::new(GenericSecret::default());
      self.secrets.push((config.name, secret.clone()));
      Some(secret)
    }

    fn threads(&mut self) -> Option<Arc<dyn Threads>> {
      let threads = self.threads.get_or_insert_with(Default::default).clone();
      Some(threads)
    }

    fn listen(&mut self, listener: Arc<dyn ConfigListener>) {
      self.listeners.push(listener);
    }
  }

  #[test]
  fn the_environment_is_reached_only_while_scoped() {
    assert_eq!(
      define_metric(Kind::Counter, "a"),
      Err(MetricsResult::Frozen)
    );
    assert_eq!(
      update_metric(0, Update::Increment(1)),
      MetricsResult::MetricNotFound
    );
    assert!(load_shed_point("p").is_none());
    assert!(events().is_none());
    let mut env = FakeConfigEnv {
      load_shed_points: vec![("p".to_string(), true)],
      events: Some(Arc::new(ConfigEvents::new(|| {}))),
      ..Default::default()
    };
    scoped(&mut env, || {
      assert_eq!(define_metric(Kind::Counter, "a"), Ok(10));
      assert_eq!(
        update_metric(10, Update::Increment(2)),
        MetricsResult::Success
      );
      assert!(load_shed_point("p").unwrap().should_shed_load());
      assert!(load_shed_point("q").is_none());
      assert!(events().is_some());
    });
    assert_eq!(env.updated, [(10, Update::Increment(2))]);
    assert!(events().is_none());
  }

  struct Recorder {
    events: Mutex<Vec<u64>>,
    /// The events to commit again when they run, through these events.
    again: Mutex<Option<(Arc<ConfigEvents>, Arc<Target>)>>,
  }

  impl ConfigScheduled for Recorder {
    fn scheduled(&self, event_id: u64) {
      self.events.lock().unwrap().push(event_id);
      if let Some((events, target)) = self.again.lock().unwrap().as_ref() {
        events.commit(target.clone(), event_id + 100);
      }
    }
  }

  #[test]
  fn events_run_in_order_on_their_targets_as_they_are_when_they_run() {
    let wakes = Arc::new(AtomicUsize::new(0));
    let w = wakes.clone();
    let events = Arc::new(ConfigEvents::new(move || {
      w.fetch_add(1, Ordering::Relaxed);
    }));
    let target: Arc<Target> = Arc::default();
    events.commit(target.clone(), 1);
    events.commit(target.clone(), 2);
    assert_eq!(wakes.load(Ordering::Relaxed), 2);
    let recorder = Arc::new(Recorder {
      events: Mutex::default(),
      again: Mutex::new(Some((events.clone(), target.clone()))),
    });
    let weak: Weak<Recorder> = Arc::downgrade(&recorder);
    assert!(target.set(weak).is_ok());
    events.run();
    assert_eq!(*recorder.events.lock().unwrap(), [1, 2]);
    assert_eq!(wakes.load(Ordering::Relaxed), 4);
    *recorder.again.lock().unwrap() = None;
    events.run();
    assert_eq!(*recorder.events.lock().unwrap(), [1, 2, 101, 102]);
    events.run();
    assert_eq!(recorder.events.lock().unwrap().len(), 4);
  }

  #[test]
  fn events_without_a_live_target_are_dropped() {
    let events = ConfigEvents::new(|| {});
    let unset: Arc<Target> = Arc::default();
    events.commit(unset.clone(), 1);
    let gone: Arc<Target> = Arc::default();
    let recorder = Arc::new(Recorder {
      events: Mutex::default(),
      again: Mutex::default(),
    });
    let weak: Weak<Recorder> = Arc::downgrade(&recorder);
    assert!(gone.set(weak).is_ok());
    events.commit(gone, 2);
    drop(recorder);
    events.run();
    assert!(events.lock().is_empty());
  }
}
