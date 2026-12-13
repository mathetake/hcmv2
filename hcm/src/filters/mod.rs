//! The HTTP filters HCM v2 can run, by the type URL of their `typed_config`.

pub mod buffer;
pub mod dynamic_modules;
pub mod header_mutation;
#[cfg(test)]
mod testing;

use crate::config::HttpFilter;
use crate::filter::HttpFilterFactory;
use crate::router::per_filter::type_name;
use crate::router::RouteConfig;

type NewFactory = fn(&[u8]) -> Result<Box<dyn HttpFilterFactory>, String>;
type NewRouteConfig = fn(&[u8]) -> Result<RouteConfig, String>;

const FILTERS: &[(&str, NewFactory)] = &[
  (dynamic_modules::TYPE_URL, dynamic_modules::new_factory),
  (buffer::TYPE_URL, buffer::new_factory),
  (header_mutation::TYPE_URL, header_mutation::new_factory),
];

/// The filters' route configurations, by the type URL of their `typed_per_filter_config`.
const ROUTE_CONFIGS: &[(&str, NewRouteConfig)] = &[
  (
    dynamic_modules::ROUTE_TYPE_URL,
    dynamic_modules::new_route_config,
  ),
  (buffer::ROUTE_TYPE_URL, buffer::new_route_config),
  (
    header_mutation::ROUTE_TYPE_URL,
    header_mutation::new_route_config,
  ),
];

/// Creates the factory of a configured filter, or `None` for an optional filter of an unknown
/// type, which Envoy skips too. Must be called on the main thread.
pub fn new_factory(filter: &HttpFilter) -> Result<Option<Box<dyn HttpFilterFactory>>, String> {
  let name = type_name(&filter.type_url);
  match FILTERS.iter().find(|(t, _)| type_name(t) == name) {
    Some((_, new)) => new(&filter.config)
      .map(Some)
      .map_err(|e| format!("HTTP filter '{}': {e}", filter.name)),
    None if filter.is_optional => Ok(None),
    None => Err(format!(
      "HTTP filter '{}': no implementation for type URL '{}'",
      filter.name, filter.type_url
    )),
  }
}

/// Creates a filter's route configuration from a `typed_per_filter_config` value of the type
/// named `type_name`, or `None` if no filter has route configurations of that type. Must be
/// called on the main thread.
pub fn new_route_config(type_name_: &str, value: &[u8]) -> Option<Result<RouteConfig, String>> {
  ROUTE_CONFIGS
    .iter()
    .find(|(t, _)| type_name(t) == type_name_)
    .map(|(_, new)| new(value))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn filter(type_url: &str, is_optional: bool) -> HttpFilter {
    HttpFilter {
      name: "f".to_string(),
      type_url: type_url.to_string(),
      config: b"\xff".to_vec(),
      is_optional,
      disabled: false,
    }
  }

  #[test]
  fn unknown_types_are_rejected_unless_optional() {
    let e = new_factory(&filter("type.googleapis.com/x.Y", false))
      .err()
      .unwrap();
    assert_eq!(
      e,
      "HTTP filter 'f': no implementation for type URL 'type.googleapis.com/x.Y'"
    );
    assert!(new_factory(&filter("type.googleapis.com/x.Y", true))
      .unwrap()
      .is_none());
  }

  #[test]
  fn types_match_by_name() {
    let mut f = filter(
      "example.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter",
      false,
    );
    let e = new_factory(&f).err().unwrap();
    assert!(e.starts_with("HTTP filter 'f': invalid"), "{e}");
    f.type_url = "envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterX".into();
    assert!(new_factory(&f).err().unwrap().contains("no implementation"));
  }

  #[test]
  fn route_configs_are_found_by_type_name() {
    assert!(new_route_config("x.Y", b"").is_none());
    let e = new_route_config(
      "envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute",
      b"\xff",
    )
    .unwrap()
    .err()
    .unwrap();
    assert!(e.starts_with("invalid DynamicModuleFilterPerRoute"), "{e}");
  }

  #[test]
  fn errors_name_the_filter() {
    let e = new_factory(&filter(dynamic_modules::TYPE_URL, false))
      .err()
      .unwrap();
    assert!(e.starts_with("HTTP filter 'f': invalid"), "{e}");
  }
}
