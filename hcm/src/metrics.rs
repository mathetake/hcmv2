//! Filters' metrics, which are the metrics of the network filter that runs HCM v2: Envoy defines
//! them while it creates the network filter's configuration, and updates them on the connection.

use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_metrics_result as Result;
use std::cell::Cell;
use std::ptr::NonNull;
use std::sync::Mutex;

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

/// Defines the network filter's metrics, which Envoy allows only while it creates the network
/// filter's configuration.
pub trait Definer {
  fn define(&mut self, kind: Kind, name: &str) -> std::result::Result<usize, Result>;
}

thread_local! {
  static DEFINER: Cell<Option<NonNull<dyn Definer>>> = const { Cell::new(None) };
}

/// Runs `f`, which creates the configuration, where filters can define metrics with `definer`.
pub fn scoped<R>(definer: &mut dyn Definer, f: impl FnOnce() -> R) -> R {
  struct Restore(Option<NonNull<dyn Definer>>);
  impl Drop for Restore {
    fn drop(&mut self) {
      DEFINER.with(|d| d.set(self.0));
    }
  }
  // SAFETY: the pointer is only used while `definer` is borrowed, until `Restore` drops.
  let ptr: NonNull<dyn Definer> = unsafe { std::mem::transmute(NonNull::from(definer)) };
  let _restore = Restore(DEFINER.with(|d| d.replace(Some(ptr))));
  f()
}

fn define(kind: Kind, name: &str) -> std::result::Result<usize, Result> {
  let ptr = DEFINER.with(|d| d.take()).ok_or(Result::Frozen)?;
  struct Restore(NonNull<dyn Definer>);
  impl Drop for Restore {
    fn drop(&mut self) {
      DEFINER.with(|d| d.set(Some(self.0)));
    }
  }
  let restore = Restore(ptr);
  // SAFETY: `scoped` set the pointer while the definer is borrowed for it, and taking it out keeps
  // a nested call from borrowing it again.
  unsafe { &mut *restore.0.as_ptr() }.define(kind, name)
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

/// A filter configuration's metrics while the configuration is created; defining more fails once
/// it is created, as in Envoy.
#[derive(Default)]
pub struct Definitions(Mutex<Option<Ids>>);

impl Definitions {
  pub fn new() -> Self {
    Self(Mutex::new(Some(Ids::default())))
  }

  /// Defines a metric without labels, and gives the filter's ID of it. Metrics with labels are not
  /// supported, as the network filter's metrics have none.
  pub fn define(
    &self,
    kind: Kind,
    name: &str,
    labels: usize,
  ) -> std::result::Result<usize, Result> {
    let mut ids = self.0.lock().unwrap_or_else(|e| e.into_inner());
    let ids = ids.as_mut().ok_or(Result::Frozen)?;
    if labels > 0 {
      return Err(Result::InvalidLabels);
    }
    let id = define(kind, name)?;
    let list = match kind {
      Kind::Counter => &mut ids.counters,
      Kind::Gauge => &mut ids.gauges,
      Kind::Histogram => &mut ids.histograms,
    };
    list.push(id);
    Ok(list.len() - 1)
  }

  /// The metrics defined, after which defining more fails.
  pub fn freeze(&self) -> Ids {
    let mut ids = self.0.lock().unwrap_or_else(|e| e.into_inner());
    ids.take().unwrap_or_default()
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
pub(crate) mod tests {
  use super::*;
  use crate::downstream::tests::FakeConnection;

  /// Defines metrics with IDs counting from 10 per kind, and records their names.
  #[derive(Default)]
  pub(crate) struct FakeDefiner {
    pub defined: Vec<(Kind, String)>,
  }

  impl Definer for FakeDefiner {
    fn define(&mut self, kind: Kind, name: &str) -> std::result::Result<usize, Result> {
      let n = self.defined.iter().filter(|(k, _)| *k == kind).count();
      self.defined.push((kind, name.to_string()));
      Ok(10 + n)
    }
  }

  #[test]
  fn metrics_are_defined_only_while_the_configuration_is_created() {
    let definitions = Definitions::new();
    assert_eq!(
      definitions.define(Kind::Counter, "a", 0),
      Err(Result::Frozen)
    );
    let mut definer = FakeDefiner::default();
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
    scoped(&mut FakeDefiner::default(), || {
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
