//! The overload manager, as the HCM reads it: the load shed points it checks and the overload
//! actions that stop requests and keep-alive.

use envoy_proxy_dynamic_modules_rust_sdk::EnvoyLoadShedPoint;
use std::sync::Arc;

pub const STOP_ACCEPTING_REQUESTS: &str = "envoy.overload_actions.stop_accepting_requests";
pub const DISABLE_HTTP_KEEPALIVE: &str = "envoy.overload_actions.disable_http_keepalive";

/// The load shed points of the overload manager that the HCM checks, which Envoy gives only while
/// the configuration is created, and `append_local_overload`.
#[derive(Clone, Default)]
pub struct Overload {
  /// `envoy.load_shed_points.http_connection_manager_decode_headers`: a new stream gets a 503.
  pub decode_headers: Option<Arc<dyn EnvoyLoadShedPoint>>,
  /// `envoy.load_shed_points.hcm_ondata_creating_codec`: a connection closes on its first data.
  pub codec_creation: Option<Arc<dyn EnvoyLoadShedPoint>>,
  pub append_local_overload: bool,
}

impl Overload {
  pub fn new(append_local_overload: bool) -> Self {
    let point = |name| crate::config_env::load_shed_point(name).map(Arc::from);
    Self {
      decode_headers: point("envoy.load_shed_points.http_connection_manager_decode_headers"),
      codec_creation: point("envoy.load_shed_points.hcm_ondata_creating_codec"),
      append_local_overload,
    }
  }
}

pub fn sheds(point: &Option<Arc<dyn EnvoyLoadShedPoint>>) -> bool {
  point.as_ref().is_some_and(|p| p.should_shed_load())
}

/// `RandomGenerator::bernoulli`: true with probability `p`, drawing a number only when it decides.
pub fn bernoulli(p: f64, random: impl FnOnce() -> u64) -> bool {
  if p <= 0.0 {
    false
  } else if p >= 1.0 {
    true
  } else {
    (random() as f64) < p * u64::MAX as f64
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use std::sync::atomic::{AtomicU32, Ordering};

  /// A load shed point that sheds while `shed`, counting the checks.
  #[derive(Default)]
  pub(crate) struct FakePoint {
    pub shed: bool,
    pub checks: AtomicU32,
  }

  impl EnvoyLoadShedPoint for FakePoint {
    fn should_shed_load(&self) -> bool {
      self.checks.fetch_add(1, Ordering::Relaxed);
      self.shed
    }
  }

  #[test]
  fn bernoulli_draws_only_between_the_ends() {
    assert!(!bernoulli(0.0, || unreachable!()));
    assert!(!bernoulli(-1.0, || unreachable!()));
    assert!(bernoulli(1.0, || unreachable!()));
    assert!(bernoulli(0.5, || 0));
    assert!(!bernoulli(0.5, || u64::MAX));
  }

  #[test]
  fn points_shed_only_when_present_and_shedding() {
    assert!(!sheds(&None));
    let point = Arc::new(FakePoint::default());
    let some: Option<Arc<dyn EnvoyLoadShedPoint>> = Some(point.clone());
    assert!(!sheds(&some));
    let shedding: Option<Arc<dyn EnvoyLoadShedPoint>> = Some(Arc::new(FakePoint {
      shed: true,
      ..FakePoint::default()
    }));
    assert!(sheds(&shedding));
    assert_eq!(point.checks.load(Ordering::Relaxed), 1);
  }

  #[test]
  fn points_come_from_the_configuration_env() {
    let overload = Overload::new(true);
    assert!(overload.decode_headers.is_none() && overload.codec_creation.is_none());
    assert!(overload.append_local_overload);
  }
}
