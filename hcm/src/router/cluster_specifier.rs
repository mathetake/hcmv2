//! Cluster specifier plugins, of which HCM v2 runs `envoy.router.cluster_specifier_plugin.matcher`:
//! a match tree on the request whose actions name the route's cluster.

use super::match_tree::{typed_value, unknown_extension, Data, Inputs, MatchTree};
use envoy_types::pb::envoy::config::route::v3::ClusterSpecifierPlugin as PluginProto;
use envoy_types::pb::envoy::extensions::router::cluster_specifiers::matcher::v3::{
  ClusterAction,
  MatcherClusterSpecifier,
};
use prost::{Message, Name};
use std::sync::Arc;

/// The plugins Envoy has but HCM v2 does not run.
const UNSUPPORTED: [&str; 3] = [
  "type.googleapis.com/envoy.extensions.router.cluster_specifiers.lua.v3.LuaConfig",
  "type.googleapis.com/envoy.extensions.router.cluster_specifiers.dynamic_modules.v3.\
   DynamicModuleClusterSpecifier",
  "type.googleapis.com/envoy.extensions.router.cluster_specifiers.priority_group.v3.\
   PriorityGroupClusterSpecifier",
];

#[derive(Clone)]
pub enum ClusterPlugin {
  /// An optional plugin of a type Envoy does not know, whose routes never match: Envoy's
  /// `NullClusterSpecifierPlugin`.
  Null,
  Matcher(Arc<ClusterMatcher>),
}

pub struct ClusterMatcher {
  tree: MatchTree,
  clusters: Vec<String>,
}

impl ClusterPlugin {
  /// `getClusterSpecifierPluginByTheProto`.
  pub fn new(p: &PluginProto) -> Result<Self, String> {
    let extension = p.extension.clone().unwrap_or_default();
    let any = extension.typed_config.as_ref();
    let type_url = any.map_or("", |a| a.type_url.as_str());
    if type_url == MatcherClusterSpecifier::type_url() {
      let config = MatcherClusterSpecifier::decode(any.map_or(&[][..], |a| &a.value[..]))
        .map_err(|e| format!("cluster specifier plugin '{}': {e}", extension.name))?;
      let tree = config
        .cluster_matcher
        .as_ref()
        .ok_or("MatcherClusterSpecifier has no cluster_matcher")?;
      return Ok(Self::Matcher(Arc::new(ClusterMatcher::new(tree)?)));
    }
    if UNSUPPORTED.contains(&type_url) {
      return Err(format!(
        "cluster specifier plugin {type_url} is not supported yet"
      ));
    }
    if p.is_optional {
      return Ok(Self::Null);
    }
    Err(format!(
      "Didn't find a registered implementation for '{}' with type URL: '{}'",
      extension.name,
      type_url
        .strip_prefix("type.googleapis.com/")
        .unwrap_or(type_url)
    ))
  }
}

impl ClusterMatcher {
  fn new(m: &envoy_types::pb::xds::r#type::matcher::v3::Matcher) -> Result<Self, String> {
    let mut clusters = Vec::new();
    let tree = MatchTree::with_actions(m, Inputs::Http, &mut |a| {
      let (type_url, value) = typed_value(a);
      if type_url != ClusterAction::type_url() {
        return Err(unknown_extension(a));
      }
      let action = ClusterAction::decode(value).map_err(|e| format!("action '{}': {e}", a.name))?;
      if action.cluster.is_empty() {
        return Err(
          "Proto constraint validation failed (ClusterActionValidationError.Cluster: value length \
           must be at least 1 characters)"
            .to_string(),
        );
      }
      clusters.push(action.cluster);
      Ok(vec![clusters.len() - 1])
    })?;
    Ok(Self { tree, clusters })
  }

  /// The cluster of the action the request matches, or none: `MatcherRouteEntry`'s empty cluster
  /// name.
  pub fn cluster(&self, data: Data) -> String {
    self
      .tree
      .actions(data)
      .and_then(|a| a.first())
      .map_or_else(String::new, |&i| self.clusters[i].clone())
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use crate::headers::HeaderMap;
  use crate::router::match_tree::tests::{exact, list, typed};
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
  use envoy_types::pb::google::protobuf::Any;
  use envoy_types::pb::xds::core::v3::TypedExtensionConfig as XdsExtension;
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::predicate::MatchType;
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::{on_match, MatcherType, OnMatch};
  use envoy_types::pb::xds::r#type::matcher::v3::Matcher;

  fn on(a: XdsExtension) -> OnMatch {
    with(|o: &mut OnMatch| o.on_match = Some(on_match::OnMatch::Action(a)))
  }

  pub(crate) fn env(actions: Vec<(&str, XdsExtension)>) -> Matcher {
    list(
      actions
        .into_iter()
        .map(|(v, a)| (exact("x-env", v), on(a)))
        .collect(),
      None,
    )
  }

  fn data(headers: &HeaderMap) -> Data<'_> {
    Data {
      headers,
      filter_state: None,
      network: None,
      response: None,
      request_missing: false,
      request_trailers: None,
      response_trailers: None,
      stream: None,
    }
  }

  pub(crate) fn action(cluster: &str) -> XdsExtension {
    typed(
      "cluster",
      ClusterAction::type_url(),
      with(|a: &mut ClusterAction| a.cluster = cluster.to_string()).encode_to_vec(),
    )
  }

  pub(crate) fn plugin(type_url: String, value: Vec<u8>, optional: bool) -> PluginProto {
    with(|p: &mut PluginProto| {
      p.is_optional = optional;
      p.extension = Some(with(|e: &mut TypedExtensionConfig| {
        e.name = "p".to_string();
        e.typed_config = Some(with(|a: &mut Any| {
          a.type_url = type_url;
          a.value = value;
        }));
      }));
    })
  }

  pub(crate) fn matcher(tree: Matcher) -> PluginProto {
    plugin(
      MatcherClusterSpecifier::type_url(),
      with(|m: &mut MatcherClusterSpecifier| m.cluster_matcher = Some(tree)).encode_to_vec(),
      false,
    )
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  #[test]
  fn the_matcher_names_the_cluster_or_none() {
    let tree = env(vec![("prod", action("a")), ("dev", action("b"))]);
    let Ok(ClusterPlugin::Matcher(m)) = ClusterPlugin::new(&matcher(tree)) else {
      panic!("not a matcher");
    };
    assert_eq!(m.cluster(data(&headers(&[("x-env", "prod")]))), "a");
    assert_eq!(m.cluster(data(&headers(&[("x-env", "dev")]))), "b");
    assert_eq!(m.cluster(data(&headers(&[("x-env", "qa")]))), "");
    assert_eq!(m.cluster(data(&headers(&[]))), "");
  }

  #[test]
  fn the_matcher_reads_filter_state() {
    use crate::filter_state::{FilterState, LifeSpan, Object};
    use envoy_types::pb::envoy::extensions::matching::common_inputs::network::v3::FilterStateInput;
    let mut tree = env(vec![("prod", action("a"))]);
    if let Some(MatcherType::MatcherList(l)) = &mut tree.matcher_type {
      if let Some(MatchType::SinglePredicate(s)) =
        &mut l.matchers[0].predicate.as_mut().unwrap().match_type
      {
        s.input = Some(typed(
          "f",
          FilterStateInput::type_url(),
          with(|f: &mut FilterStateInput| f.key = "env".to_string()).encode_to_vec(),
        ));
      }
    }
    let Ok(ClusterPlugin::Matcher(m)) = ClusterPlugin::new(&matcher(tree)) else {
      panic!("not a matcher");
    };
    let h = headers(&[("x-env", "prod")]);
    let mut state = FilterState::default();
    let cluster = |state: Option<&FilterState>| {
      m.cluster(Data {
        headers: &h,
        filter_state: state,
        network: None,
        response: None,
        request_missing: false,
        request_trailers: None,
        response_trailers: None,
        stream: None,
      })
    };
    assert_eq!(cluster(None), "");
    assert_eq!(cluster(Some(&state)), "");
    state.set("env", Object::Bytes(b"prod".to_vec()), LifeSpan::Request);
    assert_eq!(cluster(Some(&state)), "a");
  }

  #[test]
  fn plugins_and_actions_it_cannot_run_are_rejected() {
    let error = |p: &PluginProto| ClusterPlugin::new(p).err().unwrap_or_default();
    assert!(error(&plugin(UNSUPPORTED[0].to_string(), Vec::new(), true)).contains("not supported"));
    assert_eq!(
      error(&plugin(
        "type.googleapis.com/x.Y".to_string(),
        Vec::new(),
        false
      )),
      "Didn't find a registered implementation for 'p' with type URL: 'x.Y'"
    );
    assert!(matches!(
      ClusterPlugin::new(&plugin(
        "type.googleapis.com/x.Y".to_string(),
        Vec::new(),
        true
      )),
      Ok(ClusterPlugin::Null)
    ));
    assert_eq!(
      error(&plugin(
        MatcherClusterSpecifier::type_url(),
        Vec::new(),
        false
      )),
      "MatcherClusterSpecifier has no cluster_matcher"
    );
    assert!(error(&plugin(
      MatcherClusterSpecifier::type_url(),
      vec![0xff],
      false
    ))
    .contains("p"));
    let empty = env(vec![("prod", action(""))]);
    assert!(error(&matcher(empty)).contains("value length must be at least 1"));
    let route = env(vec![(
      "prod",
      typed("r", "type.googleapis.com/x.Route".to_string(), Vec::new()),
    )]);
    assert_eq!(
      error(&matcher(route)),
      "Didn't find a registered implementation for 'r' with type URL: 'x.Route'"
    );
    let mut network = env(vec![("prod", action("a"))]);
    let input_type =
      "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.DestinationPortInput";
    if let Some(MatcherType::MatcherList(l)) = &mut network.matcher_type {
      if let Some(MatchType::SinglePredicate(p)) = l.matchers[0]
        .predicate
        .as_mut()
        .and_then(|p| p.match_type.as_mut())
      {
        p.input = Some(typed("port", input_type.to_string(), Vec::new()));
      }
    }
    assert_eq!(
      error(&matcher(network)),
      format!("match tree input {input_type} is not supported yet")
    );
  }
}
