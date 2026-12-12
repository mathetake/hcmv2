//! The route configuration fields HCM v2 accepts but does not act on yet.

use envoy_types::pb::envoy::config::route::v3::route::Action;
use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
use envoy_types::pb::envoy::config::route::v3::{RetryPolicy, RouteConfiguration};

fn set<T: Default + PartialEq>(v: &T) -> bool {
  *v != T::default()
}

/// The retry policy fields HCM v2 does not act on.
fn retry_fields(p: &Option<RetryPolicy>) -> [(&'static str, bool); 7] {
  let p = p.clone().unwrap_or_default();
  [
    ("per_try_idle_timeout", set(&p.per_try_idle_timeout)),
    ("retry_priority", set(&p.retry_priority)),
    ("retry_host_predicate", set(&p.retry_host_predicate)),
    ("retry_options_predicates", set(&p.retry_options_predicates)),
    (
      "host_selection_retry_max_attempts",
      set(&p.host_selection_retry_max_attempts),
    ),
    (
      "rate_limited_retry_back_off",
      set(&p.rate_limited_retry_back_off),
    ),
    ("refresh_cluster_on_retry", p.refresh_cluster_on_retry),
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
    &[
      ("request_mirror_policies", set(&rc.request_mirror_policies)),
      ("typed_per_filter_config", set(&rc.typed_per_filter_config)),
      ("route_specifiers", set(&rc.route_specifiers)),
    ],
  );
  for vh in &rc.virtual_hosts {
    note(
      "virtual_host",
      &[
        ("virtual_clusters", set(&vh.virtual_clusters)),
        ("rate_limits", set(&vh.rate_limits)),
        ("cors", set(&vh.cors)),
        ("typed_per_filter_config", set(&vh.typed_per_filter_config)),
        (
          "retry_policy_typed_config",
          set(&vh.retry_policy_typed_config),
        ),
        ("hedge_policy", set(&vh.hedge_policy)),
        ("request_mirror_policies", set(&vh.request_mirror_policies)),
        ("route_specifiers", set(&vh.route_specifiers)),
      ],
    );
    note("virtual_host.retry_policy", &retry_fields(&vh.retry_policy));
    for r in &vh.routes {
      note(
        "route",
        &[
          ("decorator", set(&r.decorator)),
          ("typed_per_filter_config", set(&r.typed_per_filter_config)),
          ("tracing", set(&r.tracing)),
          ("stat_prefix", set(&r.stat_prefix)),
          ("route_specifiers", set(&r.route_specifiers)),
        ],
      );
      match &r.action {
        Some(Action::Route(a)) => {
          note(
            "route.route",
            &[
              ("metadata_match", set(&a.metadata_match)),
              ("idle_timeout", set(&a.idle_timeout)),
              ("flush_timeout", set(&a.flush_timeout)),
              ("early_data_policy", set(&a.early_data_policy)),
              (
                "retry_policy_typed_config",
                set(&a.retry_policy_typed_config),
              ),
              ("request_mirror_policies", set(&a.request_mirror_policies)),
              ("priority", set(&a.priority)),
              ("rate_limits", set(&a.rate_limits)),
              ("include_vh_rate_limits", set(&a.include_vh_rate_limits)),
              ("hash_policy", set(&a.hash_policy)),
              ("cors", set(&a.cors)),
              ("upgrade_configs", set(&a.upgrade_configs)),
              ("internal_redirect_policy", set(&a.internal_redirect_policy)),
              ("internal_redirect_action", set(&a.internal_redirect_action)),
              ("max_internal_redirects", set(&a.max_internal_redirects)),
              ("hedge_policy", set(&a.hedge_policy)),
              ("max_stream_duration", set(&a.max_stream_duration)),
            ],
          );
          note("route.route.retry_policy", &retry_fields(&a.retry_policy));
          if let Some(ClusterSpecifier::WeightedClusters(w)) = &a.cluster_specifier {
            note(
              "route.route.weighted_clusters",
              &[("runtime_key_prefix", set(&w.runtime_key_prefix))],
            );
            for c in &w.clusters {
              note(
                "route.route.weighted_clusters.clusters",
                &[
                  ("metadata_match", set(&c.metadata_match)),
                  ("typed_per_filter_config", set(&c.typed_per_filter_config)),
                ],
              );
            }
          }
        },
        Some(Action::DirectResponse(d)) => {
          note(
            "route.direct_response",
            &[("body_format", set(&d.body_format))],
          );
        },
        _ => {},
      }
    }
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::route::v3::weighted_cluster::ClusterWeight;
  use envoy_types::pb::envoy::config::route::v3::{
    DirectResponseAction,
    HedgePolicy,
    Route,
    RouteAction,
    VirtualHost,
    WeightedCluster,
  };
  use envoy_types::pb::google::protobuf::Duration;

  #[test]
  #[allow(deprecated)]
  fn names_each_ignored_field_once() {
    let per_try_only = with(|p: &mut RetryPolicy| p.per_try_timeout = Some(Duration::default()));
    let with_retries = with(|p: &mut RetryPolicy| {
      p.retry_on = "5xx".to_string();
      p.retry_host_predicate = vec![Default::default()];
      p.refresh_cluster_on_retry = true;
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
                c.typed_per_filter_config
                  .insert("f".to_string(), Default::default());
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
            p.per_try_idle_timeout = Some(Duration::default());
          }));
          vh.include_is_timeout_retry_header = true;
          vh.per_request_buffer_limit_bytes = Some(Default::default());
          vh.routes = vec![forward(&per_try_only), forward(&with_retries)];
        }),
        with(|vh: &mut VirtualHost| {
          vh.hedge_policy = Some(HedgePolicy::default());
          vh.routes = vec![with(|r: &mut Route| {
            r.action = Some(Action::DirectResponse(with(
              |d: &mut DirectResponseAction| {
                d.body_format = Some(Default::default());
              },
            )));
          })];
        }),
      ];
      rc.typed_per_filter_config
        .insert("f".to_string(), Default::default());
    });
    assert_eq!(
      ignored_fields(&rc),
      vec![
        "route_config.typed_per_filter_config",
        "virtual_host.retry_policy.per_try_idle_timeout",
        "route.stat_prefix",
        "route.route.weighted_clusters.runtime_key_prefix",
        "route.route.weighted_clusters.clusters.typed_per_filter_config",
        "route.route.retry_policy.retry_host_predicate",
        "route.route.retry_policy.refresh_cluster_on_retry",
        "virtual_host.hedge_policy",
        "route.direct_response.body_format",
      ]
    );
    assert!(ignored_fields(&RouteConfiguration::default()).is_empty());
  }
}
