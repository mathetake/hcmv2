//! The HTTP filters HCM v2 can run, by the type URL of their `typed_config`.

pub mod dynamic_modules;

use crate::config::HttpFilter;
use crate::filter::HttpFilterFactory;

type NewFactory = fn(&[u8]) -> Result<Box<dyn HttpFilterFactory>, String>;

const FILTERS: &[(&str, NewFactory)] = &[(dynamic_modules::TYPE_URL, dynamic_modules::new_factory)];

/// Creates the factory of a configured filter, or `None` for an optional filter of an unknown
/// type, which Envoy skips too. Must be called on the main thread.
pub fn new_factory(filter: &HttpFilter) -> Result<Option<Box<dyn HttpFilterFactory>>, String> {
  match FILTERS.iter().find(|(t, _)| *t == filter.type_url) {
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

#[cfg(test)]
mod tests {
  use super::*;

  fn filter(type_url: &str, is_optional: bool) -> HttpFilter {
    HttpFilter {
      name: "f".to_string(),
      type_url: type_url.to_string(),
      config: b"\xff".to_vec(),
      is_optional,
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
  fn errors_name_the_filter() {
    let e = new_factory(&filter(dynamic_modules::TYPE_URL, false))
      .err()
      .unwrap();
    assert!(e.starts_with("HTTP filter 'f': invalid"), "{e}");
  }
}
