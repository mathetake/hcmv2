//! The route configuration fields HCM v2 accepts but does not act on yet.

use envoy_types::pb::envoy::config::route::v3::retry_policy::retry_host_predicate::ConfigType;
use envoy_types::pb::envoy::config::route::v3::route::Action;
use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;
use envoy_types::pb::envoy::config::route::v3::{RetryPolicy, RouteConfiguration};

fn set<T: Default + PartialEq>(v: &T) -> bool {
  *v != T::default()
}

/// The retry policy fields HCM v2 does not act on.
fn retry_fields(p: &Option<RetryPolicy>) -> [(&'static str, bool); 3] {
  let p = p.clone().unwrap_or_default();
  let omit_host_metadata = p.retry_host_predicate.iter().any(|h| {
    matches!(&h.config_type, Some(ConfigType::TypedConfig(c)) if crate::any::extension_type(c)
        == "envoy.extensions.retry.host.omit_host_metadata.v3.OmitHostMetadataConfig")
  });
  [
    ("retry_priority", set(&p.retry_priority)),
    (
      "retry_host_predicate (omit_host_metadata)",
      omit_host_metadata,
    ),
    ("retry_options_predicates", set(&p.retry_options_predicates)),
  ]
}

/// The mirror policy fields HCM v2 does not act on, as it has no stats or tracing.
fn mirror_fields(policies: &[RequestMirrorPolicy]) -> [(&'static str, bool); 2] {
  [
    ("stat_prefix", policies.iter().any(|p| set(&p.stat_prefix))),
    (
      "trace_sampled",
      policies.iter().any(|p| set(&p.trace_sampled)),
    ),
  ]
}

/// The ignored fields, as `level.field`, each named once.
#[allow(deprecated)]
pub fn ignored_fields(rc: &RouteConfiguration) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  let mut note = |level: &str, fields: &[(&str, bool)]| {
    for (name, is_set) in fields {
      let name = format!("{level}.{name}");
      if *is_set && !out.contains(&name) {
        out.push(name);
      }
    }
  };
  note(
    "route_config",
    &[("route_specifiers", set(&rc.route_specifiers))],
  );
  note(
    "route_config.request_mirror_policies",
    &mirror_fields(&rc.request_mirror_policies),
  );
  for vh in &rc.virtual_hosts {
    note(
      "virtual_host",
      &[
        ("rate_limits", set(&vh.rate_limits)),
        ("cors", set(&vh.cors)),
        (
          "retry_policy_typed_config",
          set(&vh.retry_policy_typed_config),
        ),
        ("route_specifiers", set(&vh.route_specifiers)),
      ],
    );
    note("virtual_host.retry_policy", &retry_fields(&vh.retry_policy));
    note(
      "virtual_host.request_mirror_policies",
      &mirror_fields(&vh.request_mirror_policies),
    );
    for r in &vh.routes {
      note(
        "route",
        &[
          ("decorator", set(&r.decorator)),
          ("tracing", set(&r.tracing)),
          ("stat_prefix", set(&r.stat_prefix)),
          ("route_specifiers", set(&r.route_specifiers)),
        ],
      );
      if let Some(Action::Route(a)) = &r.action {
        note(
          "route.route",
          &[
            ("flush_timeout", set(&a.flush_timeout)),
            ("early_data_policy", set(&a.early_data_policy)),
            (
              "retry_policy_typed_config",
              set(&a.retry_policy_typed_config),
            ),
            ("rate_limits", set(&a.rate_limits)),
            ("include_vh_rate_limits", set(&a.include_vh_rate_limits)),
            ("cors", set(&a.cors)),
            (
              "upgrade_configs.connect_config (CONNECT-UDP)",
              a.upgrade_configs.iter().any(|u| {
                u.connect_config.is_some() && u.upgrade_type.eq_ignore_ascii_case("CONNECT-UDP")
              }),
            ),
          ],
        );
        note("route.route.retry_policy", &retry_fields(&a.retry_policy));
        note(
          "route.route.request_mirror_policies",
          &mirror_fields(&a.request_mirror_policies),
        );
      }
    }
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::route::v3::retry_policy::RetryHostPredicate;
  use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
  use envoy_types::pb::envoy::config::route::v3::weighted_cluster::ClusterWeight;
  use envoy_types::pb::envoy::config::route::v3::{
    HedgePolicy,
    Route,
    RouteAction,
    VirtualHost,
    WeightedCluster,
  };
  use envoy_types::pb::google::protobuf::{Any, Duration};

  #[test]
  #[allow(deprecated)]
  fn names_each_ignored_field_once() {
    let per_try_only = with(|p: &mut RetryPolicy| p.per_try_timeout = Some(Duration::default()));
    let with_retries = with(|p: &mut RetryPolicy| {
      p.retry_on = "5xx".to_string();
      p.retry_host_predicate = vec![with(|c: &mut RetryHostPredicate| {
        c.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
          a.type_url = "type.googleapis.com/envoy.extensions.retry.host.omit_host_metadata.v3.\
                        OmitHostMetadataConfig"
            .to_string()
        })));
      })];
      p.host_selection_retry_max_attempts = 3;
    });
    let forward = |retry: &RetryPolicy| {
      with(|r: &mut Route| {
        r.stat_prefix = "s".to_string();
        r.action = Some(Action::Route(with(|a: &mut RouteAction| {
          a.retry_policy = Some(retry.clone());
          a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
            |w: &mut WeightedCluster| {
              w.runtime_key_prefix = "rt".to_string();
              w.clusters = vec![with(|c: &mut ClusterWeight| {
                c.metadata_match = Some(Default::default());
              })];
            },
          )));
        })));
      })
    };
    let rc = with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![
        with(|vh: &mut VirtualHost| {
          vh.retry_policy = Some(with(|p: &mut RetryPolicy| {
            p.retry_priority = Some(Default::default());
          }));
          vh.include_is_timeout_retry_header = true;
          vh.per_request_buffer_limit_bytes = Some(Default::default());
          vh.routes = vec![forward(&per_try_only), forward(&with_retries)];
        }),
        with(|vh: &mut VirtualHost| {
          vh.hedge_policy = Some(HedgePolicy::default());
          vh.cors = Some(Default::default());
        }),
      ];
      rc.route_specifiers = vec![Default::default()];
      rc.request_mirror_policies = vec![with(|p: &mut RequestMirrorPolicy| {
        p.stat_prefix = "m".to_string();
      })];
    });
    assert_eq!(
      ignored_fields(&rc),
      vec![
        "route_config.route_specifiers",
        "route_config.request_mirror_policies.stat_prefix",
        "virtual_host.retry_policy.retry_priority",
        "route.stat_prefix",
        "route.route.retry_policy.retry_host_predicate (omit_host_metadata)",
        "virtual_host.cors",
      ]
    );
    assert!(ignored_fields(&RouteConfiguration::default()).is_empty());
  }

  #[test]
  fn names_a_connect_config_of_connect_udp_upgrades() {
    use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig;
    let rc = |connect_config| {
      with(|rc: &mut RouteConfiguration| {
        rc.virtual_hosts = vec![with(|vh: &mut VirtualHost| {
          vh.routes = vec![with(|r: &mut Route| {
            r.action = Some(Action::Route(with(|a: &mut RouteAction| {
              a.upgrade_configs = vec![with(|u: &mut UpgradeConfig| {
                u.upgrade_type = "CONNECT-UDP".to_string();
                u.connect_config = connect_config;
              })];
            })));
          })];
        })];
      })
    };
    assert!(ignored_fields(&rc(None)).is_empty());
    assert_eq!(
      ignored_fields(&rc(Some(Default::default()))),
      vec!["route.route.upgrade_configs.connect_config (CONNECT-UDP)"]
    );
  }
}
