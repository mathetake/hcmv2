//! `typed_per_filter_config` (`source/common/router/per_filter_config.cc`): what a route, its
//! weighted cluster, its virtual host or the route configuration sets for a filter, by the
//! filter's configured name.

use envoy_types::pb::envoy::config::route::v3::FilterConfig;
use envoy_types::pb::google::protobuf::Any;
use prost::Message;
use std::collections::HashMap;
use std::sync::Arc;

/// A filter's configuration for the routes it applies to, which the filter downcasts.
pub type RouteConfig = Arc<dyn std::any::Any + Send + Sync>;

/// Creates a filter's route configuration from a `typed_per_filter_config` value, by its type
/// name and serialized value; `None` when no filter has a route configuration of that type.
pub type NewRouteConfig<'a> = &'a dyn Fn(&str, &[u8]) -> Option<Result<RouteConfig, String>>;

const FILTER_CONFIG: &str = "envoy.config.route.v3.FilterConfig";

/// The type name of a type URL, as `TypeUtil::typeUrlToDescriptorFullName` gives it.
pub fn type_name(type_url: &str) -> &str {
  type_url.rsplit('/').next().unwrap_or_default()
}

struct Entry {
  /// `None` when the filter is only enabled or disabled here, or is optional and unknown.
  config: Option<RouteConfig>,
  disabled: bool,
}

/// One level's `typed_per_filter_config`.
#[derive(Default)]
pub struct PerFilterConfigs(HashMap<String, Entry>);

impl PerFilterConfigs {
  pub fn new(typed: &HashMap<String, Any>, new_config: NewRouteConfig) -> Result<Self, String> {
    let mut configs = HashMap::new();
    for (name, any) in typed {
      let entry = if type_name(&any.type_url) == FILTER_CONFIG {
        let fc = FilterConfig::decode(any.value.as_slice())
          .map_err(|e| format!("invalid FilterConfig for {name} filter: {e}"))?;
        if fc.disabled {
          Entry {
            config: None,
            disabled: true,
          }
        } else {
          let config = fc.config.ok_or_else(|| {
            format!("Empty route/virtual host per filter configuration for {name} filter")
          })?;
          Entry {
            config: if config.type_url.is_empty() {
              None
            } else {
              create(name, &config, fc.is_optional, new_config)?
            },
            disabled: false,
          }
        }
      } else {
        Entry {
          config: create(name, any, false, new_config)?,
          disabled: false,
        }
      };
      configs.insert(name.clone(), entry);
    }
    Ok(Self(configs))
  }

  /// The filter's configuration here, if it has one.
  pub fn get(&self, name: &str) -> Option<&RouteConfig> {
    self.0.get(name)?.config.as_ref()
  }

  /// Whether the filter is disabled here, if this level says. Naming a filter enables it.
  pub fn disabled(&self, name: &str) -> Option<bool> {
    self.0.get(name).map(|e| e.disabled)
  }
}

fn create(
  name: &str,
  any: &Any,
  is_optional: bool,
  new_config: NewRouteConfig,
) -> Result<Option<RouteConfig>, String> {
  match new_config(type_name(&any.type_url), &any.value) {
    Some(config) => config
      .map(Some)
      .map_err(|e| format!("per filter configuration for {name} filter: {e}")),
    None if is_optional => Ok(None),
    None => Err(format!(
      "Didn't find a registered implementation for '{name}' with type URL: '{}'",
      any.type_url
    )),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;

  const KNOWN: &str = "type.googleapis.com/test.Known";

  fn new_config(type_name: &str, value: &[u8]) -> Option<Result<RouteConfig, String>> {
    (type_name == "test.Known").then(|| match value {
      b"bad" => Err("bad value".to_string()),
      v => Ok(Arc::new(v.to_vec()) as RouteConfig),
    })
  }

  fn any(type_url: &str, value: &[u8]) -> Any {
    with(|a: &mut Any| {
      a.type_url = type_url.to_string();
      a.value = value.to_vec();
    })
  }

  fn fc(disabled: bool, config: Option<Any>, is_optional: bool) -> Any {
    filter_config(with(|f: &mut FilterConfig| {
      f.disabled = disabled;
      f.config = config;
      f.is_optional = is_optional;
    }))
  }

  fn filter_config(fc: FilterConfig) -> Any {
    any(
      "type.googleapis.com/envoy.config.route.v3.FilterConfig",
      &fc.encode_to_vec(),
    )
  }

  fn parse(entries: Vec<(&str, Any)>) -> Result<PerFilterConfigs, String> {
    let typed = entries
      .into_iter()
      .map(|(k, v)| (k.to_string(), v))
      .collect();
    PerFilterConfigs::new(&typed, &new_config)
  }

  fn value(c: &PerFilterConfigs, name: &str) -> Option<Vec<u8>> {
    c.get(name)
      .map(|c| c.downcast_ref::<Vec<u8>>().unwrap().clone())
  }

  #[test]
  fn a_config_enables_its_filter() {
    let c = parse(vec![("a", any(KNOWN, b"x"))]).unwrap();
    assert_eq!(value(&c, "a"), Some(b"x".to_vec()));
    assert_eq!(c.disabled("a"), Some(false));
    assert_eq!(c.disabled("b"), None);
    assert!(c.get("b").is_none());
  }

  #[test]
  fn type_names_ignore_the_url_prefix() {
    let c = parse(vec![("a", any("example.com/x/test.Known", b"x"))]).unwrap();
    assert_eq!(value(&c, "a"), Some(b"x".to_vec()));
    assert_eq!(type_name("no-slash"), "no-slash");
    assert_eq!(type_name(""), "");
  }

  #[test]
  fn filter_config_disables_enables_or_wraps_a_config() {
    let c = parse(vec![
      ("off", fc(true, Some(any(KNOWN, b"bad")), false)),
      ("on", fc(false, Some(Any::default()), false)),
      ("wrapped", fc(false, Some(any(KNOWN, b"w")), false)),
      (
        "optional",
        fc(
          false,
          Some(any("type.googleapis.com/test.Unknown", b"")),
          true,
        ),
      ),
    ])
    .unwrap();
    assert_eq!(
      (c.disabled("off"), c.get("off").is_none()),
      (Some(true), true)
    );
    assert_eq!(
      (c.disabled("on"), c.get("on").is_none()),
      (Some(false), true)
    );
    assert_eq!(value(&c, "wrapped"), Some(b"w".to_vec()));
    assert_eq!(
      (c.disabled("optional"), c.get("optional").is_none()),
      (Some(false), true)
    );
  }

  #[test]
  fn errors() {
    let err = |entries| parse(entries).err().unwrap();
    assert_eq!(
      err(vec![("a", fc(false, None, false))]),
      "Empty route/virtual host per filter configuration for a filter"
    );
    assert_eq!(
      err(vec![("a", any("type.googleapis.com/test.Unknown", b""))]),
      "Didn't find a registered implementation for 'a' with type URL: \
       'type.googleapis.com/test.Unknown'"
    );
    assert_eq!(
      err(vec![("a", Any::default())]),
      "Didn't find a registered implementation for 'a' with type URL: ''"
    );
    assert_eq!(
      err(vec![(
        "a",
        fc(
          false,
          Some(any("type.googleapis.com/test.Unknown", b"")),
          false
        )
      )]),
      "Didn't find a registered implementation for 'a' with type URL: \
       'type.googleapis.com/test.Unknown'"
    );
    assert_eq!(
      err(vec![("a", any(KNOWN, b"bad"))]),
      "per filter configuration for a filter: bad value"
    );
    assert!(err(vec![(
      "a",
      any(
        "type.googleapis.com/envoy.config.route.v3.FilterConfig",
        b"\xff"
      )
    )])
    .starts_with("invalid FilterConfig for a filter: "));
  }
}
