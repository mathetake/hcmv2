//! Filters' metrics, which are the metrics of the network filter that runs HCM v2: Envoy defines
//! them while it creates the network filter's configuration, and updates them on the connection.

use crate::config_env;
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_metrics_result as Result;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
  Counter,
  Gauge,
  Histogram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Update {
  Increment(u64),
  Increase(u64),
  Decrease(u64),
  Set(u64),
  Record(u64),
}

impl Update {
  pub fn kind(self) -> Kind {
    match self {
      Update::Increment(_) => Kind::Counter,
      Update::Increase(_) | Update::Decrease(_) | Update::Set(_) => Kind::Gauge,
      Update::Record(_) => Kind::Histogram,
    }
  }
}

/// A counter of a filter ported from Envoy, which Envoy names in the server's stats scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counter(Option<usize>);

impl Counter {
  /// Defines the counter while Envoy creates the network filter's configuration; a counter Envoy
  /// did not define counts nothing.
  pub fn define(name: &str) -> Self {
    Self(config_env::define_root_metric(Kind::Counter, name).ok())
  }

  /// Adds one, on the downstream connection.
  pub fn inc(&self) {
    self.add(1);
  }

  /// Adds `n`, on the downstream connection.
  pub fn add(&self, n: u64) {
    if let Some(id) = self.0 {
      crate::downstream::with_connection(|c| c.update_metric(id, Update::Increment(n)));
    }
  }
}

/// A gauge of a filter ported from Envoy, which Envoy names in the server's stats scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gauge(Option<usize>);

impl Gauge {
  /// Defines the gauge while Envoy creates the network filter's configuration; a gauge Envoy did
  /// not define changes nothing.
  pub fn define(name: &str) -> Self {
    Self(config_env::define_root_metric(Kind::Gauge, name).ok())
  }

  /// Adds one, on the downstream connection.
  pub fn inc(&self) {
    self.update(Update::Increase(1));
  }

  /// Subtracts one, on the downstream connection.
  pub fn dec(&self) {
    self.update(Update::Decrease(1));
  }

  /// Adds `value`, on the downstream connection.
  pub fn add(&self, value: u64) {
    if value > 0 {
      self.update(Update::Increase(value));
    }
  }

  /// Subtracts `value`, on the downstream connection.
  pub fn sub(&self, value: u64) {
    if value > 0 {
      self.update(Update::Decrease(value));
    }
  }

  /// Sets the gauge, on the downstream connection.
  pub fn set(&self, value: u64) {
    self.update(Update::Set(value));
  }

  fn update(&self, update: Update) {
    if let Some(id) = self.0 {
      crate::downstream::with_connection(|c| c.update_metric(id, update));
    }
  }
  /// Sets the gauge on the downstream connection or, without one, while Envoy creates the network
  /// filter's configuration. False if neither is at hand, as on the module's timer thread.
  pub fn set_where_possible(&self, value: u64) -> bool {
    let Some(id) = self.0 else {
      return true;
    };
    let update = Update::Set(value);
    crate::downstream::with_connection(|c| c.update_metric(id, update)).is_some()
      || matches!(config_env::update_metric(id, update), Result::Success)
  }
}

/// A histogram of a filter ported from Envoy, which Envoy names in the server's stats scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Histogram(Option<usize>);

impl Histogram {
  /// Defines the histogram while Envoy creates the network filter's configuration; a histogram
  /// Envoy did not define records nothing.
  pub fn define(name: &str) -> Self {
    Self(config_env::define_root_metric(Kind::Histogram, name).ok())
  }

  /// Records `value`, on the downstream connection.
  pub fn record(&self, value: u64) {
    if let Some(id) = self.0 {
      crate::downstream::with_connection(|c| c.update_metric(id, Update::Record(value)));
    }
  }
}

/// The network filter's IDs of one filter configuration's metrics, by the IDs it gave the filter.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ids {
  counters: Vec<usize>,
  gauges: Vec<usize>,
  histograms: Vec<usize>,
}

impl Ids {
  fn of(&self, kind: Kind) -> &Vec<usize> {
    match kind {
      Kind::Counter => &self.counters,
      Kind::Gauge => &self.gauges,
      Kind::Histogram => &self.histograms,
    }
  }

  /// The network filter's ID of the filter's metric `id` of `kind`.
  pub fn get(&self, kind: Kind, id: usize) -> Option<usize> {
    self.of(kind).get(id).copied()
  }
}

/// A filter configuration's metrics: defining more fails once it is created, as in Envoy.
pub struct Definitions {
  state: Mutex<State>,
  /// Set once by [`Definitions::freeze`], so updates after it take no lock.
  frozen: OnceLock<Arc<Ids>>,
}

enum State {
  Created(Ids),
  Frozen(Arc<Ids>),
}

impl Default for Definitions {
  fn default() -> Self {
    Self {
      state: Mutex::new(State::Created(Ids::default())),
      frozen: OnceLock::new(),
    }
  }
}

impl Definitions {
  pub fn new() -> Self {
    Self::default()
  }

  fn lock(&self) -> std::sync::MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// Defines a metric without labels, and gives the filter's ID of it. Metrics with labels are not
  /// supported, as the network filter's metrics have none.
  pub fn define(
    &self,
    kind: Kind,
    name: &str,
    labels: usize,
  ) -> std::result::Result<usize, Result> {
    let mut state = self.lock();
    let State::Created(ids) = &mut *state else {
      return Err(Result::Frozen);
    };
    if labels > 0 {
      return Err(Result::InvalidLabels);
    }
    let id = config_env::define_metric(kind, name)?;
    let list = match kind {
      Kind::Counter => &mut ids.counters,
      Kind::Gauge => &mut ids.gauges,
      Kind::Histogram => &mut ids.histograms,
    };
    list.push(id);
    Ok(list.len() - 1)
  }

  /// The metrics defined, after which defining more fails.
  pub fn freeze(&self) -> Arc<Ids> {
    let mut state = self.lock();
    let ids = match std::mem::replace(&mut *state, State::Frozen(Arc::default())) {
      State::Created(ids) => Arc::new(ids),
      State::Frozen(ids) => ids,
    };
    *state = State::Frozen(ids.clone());
    let _ = self.frozen.set(ids.clone());
    ids
  }

  /// Updates the filter's metric `id` from the configuration: through the configuration while it is
  /// created, and on the downstream connection after.
  pub fn update(&self, id: usize, labels: usize, update: Update) -> Result {
    if let Some(ids) = self.frozen.get() {
      return self::update(ids, id, labels, update);
    }
    let ids = match &*self.lock() {
      State::Created(ids) => match ids.get(update.kind(), id).filter(|_| labels == 0) {
        Some(id) => Ok(id),
        None => return Result::MetricNotFound,
      },
      State::Frozen(ids) => Err(ids.clone()),
    };
    match ids {
      Ok(id) => config_env::update_metric(id, update),
      Err(ids) => self::update(&ids, id, labels, update),
    }
  }
}

/// Updates the filter's metric `id`, which `ids` maps to the network filter's, on the downstream
/// connection. Metrics with labels are never defined, so updates with labels find none.
pub fn update(ids: &Ids, id: usize, labels: usize, update: Update) -> Result {
  let Some(id) = ids.get(update.kind(), id).filter(|_| labels == 0) else {
    return Result::MetricNotFound;
  };
  crate::downstream::with_connection(|c| c.update_metric(id, update))
    .unwrap_or(Result::MetricNotFound)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;

  #[test]
  fn metrics_are_defined_only_while_the_configuration_is_created() {
    let definitions = Definitions::new();
    assert_eq!(
      definitions.define(Kind::Counter, "a", 0),
      Err(Result::Frozen)
    );
    let mut definer = FakeConfigEnv::default();
    scoped(&mut definer, || {
      assert_eq!(definitions.define(Kind::Counter, "a", 0), Ok(0));
      assert_eq!(definitions.define(Kind::Gauge, "b", 0), Ok(0));
      assert_eq!(definitions.define(Kind::Counter, "c", 0), Ok(1));
      assert_eq!(definitions.define(Kind::Histogram, "d", 0), Ok(0));
      assert_eq!(
        definitions.define(Kind::Counter, "labeled", 1),
        Err(Result::InvalidLabels)
      );
    });
    assert_eq!(
      definer.defined,
      [
        (Kind::Counter, "a".to_string()),
        (Kind::Gauge, "b".to_string()),
        (Kind::Counter, "c".to_string()),
        (Kind::Histogram, "d".to_string()),
      ]
    );
    let ids = definitions.freeze();
    assert_eq!(ids.get(Kind::Counter, 1), Some(11));
    assert_eq!(ids.get(Kind::Gauge, 0), Some(10));
    assert_eq!(ids.get(Kind::Histogram, 1), None);
    scoped(&mut definer, || {
      assert_eq!(
        definitions.define(Kind::Counter, "e", 0),
        Err(Result::Frozen)
      );
    });
  }

  #[test]
  fn metrics_are_updated_on_the_connection() {
    let definitions = Definitions::new();
    scoped(&mut FakeConfigEnv::default(), || {
      definitions.define(Kind::Counter, "a", 0).unwrap();
      definitions.define(Kind::Gauge, "b", 0).unwrap();
    });
    let ids = definitions.freeze();
    assert_eq!(
      update(&ids, 0, 0, Update::Increment(1)),
      Result::MetricNotFound
    );
    let mut c = FakeConnection::default();
    crate::downstream::scoped(&mut c, || {
      assert_eq!(update(&ids, 0, 0, Update::Increment(2)), Result::Success);
      assert_eq!(update(&ids, 0, 0, Update::Set(3)), Result::Success);
      assert_eq!(
        update(&ids, 1, 0, Update::Increment(1)),
        Result::MetricNotFound
      );
      assert_eq!(
        update(&ids, 0, 1, Update::Increment(1)),
        Result::MetricNotFound
      );
      assert_eq!(
        update(&ids, 0, 0, Update::Record(4)),
        Result::MetricNotFound
      );
    });
    assert_eq!(
      c.metrics,
      [(10, Update::Increment(2)), (10, Update::Set(3))]
    );
  }
}
