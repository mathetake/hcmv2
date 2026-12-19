//! Envoy's set metadata filter (`envoy.filters.http.set_metadata`): sets dynamic metadata of the
//! request from its configuration, and the route's, as the request headers come: structs that
//! merge into a namespace, typed values, and objects of the filter state.

use super::FactoryContext;
use crate::filter::{FilterCallbacks, HeadersStatus, HttpFilter, HttpFilterFactory, Metadata};
use crate::filter_state::FilterState;
use crate::metrics::Counter;
use crate::router::RouteConfig;
use envoy_types::pb::envoy::extensions::filters::http::set_metadata::v3 as proto;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Any, Struct};
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.set_metadata.v3.Config";

#[derive(Debug, Clone, Copy)]
struct Stats {
  overwrite_denied: Counter,
  filter_state_not_found: Counter,
  filter_state_not_serializable: Counter,
}

/// What an entry sets its namespace to.
#[derive(Debug)]
enum Value {
  Untyped(Struct),
  Typed(Any),
  /// The object of the filter state under this key, as typed metadata.
  FilterState(String),
}

#[derive(Debug)]
struct Entry {
  namespace: String,
  allow_overwrite: bool,
  value: Value,
}

/// `Config`: the filter's, or a route's.
#[derive(Debug)]
struct Config {
  /// The untyped entries, then the typed ones, then those of the filter state, as Envoy applies
  /// them.
  entries: Vec<Entry>,
  stats: Stats,
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  invalid(
    message,
    field,
    &format!("embedded message failed validation | caused by {cause}"),
  )
}

impl Config {
  /// The configuration with its stats under `stats_prefix`.
  fn new(c: &proto::Config, stats_prefix: &str) -> Result<Self, String> {
    crate::deprecated::set_metadata(c)?;
    const LENGTH: &str = "value length must be at least 1 characters";
    for (i, m) in c.metadata.iter().enumerate() {
      let cause = if m.metadata_namespace.is_empty() {
        Some(invalid("Metadata", "MetadataNamespace", LENGTH))
      } else {
        m.filter_state
          .as_ref()
          .filter(|f| f.key.is_empty())
          .map(|_| {
            let cause = invalid("FilterStateSource", "Key", LENGTH);
            embedded("Metadata", "FilterState", cause)
          })
      };
      if let Some(cause) = cause {
        let error = embedded("Config", &format!("Metadata[{i}]"), cause);
        return Err(format!("Proto constraint validation failed ({error})"));
      }
    }
    let entries = |kind: u8| {
      c.metadata.iter().filter_map(move |m| {
        let value = match (&m.filter_state, &m.value, &m.typed_value) {
          (Some(f), ..) if kind == 2 => Value::FilterState(f.key.clone()),
          (None, Some(v), _) if kind == 0 => Value::Untyped(v.clone()),
          (None, None, Some(v)) if kind == 1 => Value::Typed(v.clone()),
          // An entry without a value is left out.
          _ => return None,
        };
        Some(Entry {
          namespace: m.metadata_namespace.clone(),
          allow_overwrite: m.allow_overwrite,
          value,
        })
      })
    };
    let counter = |name: &str| Counter::define(&format!("{stats_prefix}set_metadata.{name}"));
    Ok(Self {
      entries: entries(0).chain(entries(1)).chain(entries(2)).collect(),
      stats: Stats {
        overwrite_denied: counter("overwrite_denied"),
        filter_state_not_found: counter("filter_state_not_found"),
        filter_state_not_serializable: counter("filter_state_not_serializable"),
      },
    })
  }

  /// The objects of the filter state that the entries take, in their order: none if there is
  /// none under the key, and none in it if it cannot be serialized.
  fn objects(&self, filter_state: Option<&FilterState>) -> Vec<Option<Option<Any>>> {
    let keys = self.entries.iter().filter_map(|e| match &e.value {
      Value::FilterState(key) => Some(key),
      _ => None,
    });
    keys
      .map(|key| filter_state.and_then(|s| s.packed(key)))
      .collect()
  }

  /// `applyConfigToMetadata`, with the `objects` of the filter state the entries take.
  fn apply(&self, objects: Vec<Option<Option<Any>>>, metadata: &mut Metadata) {
    let mut objects = objects.into_iter();
    for entry in &self.entries {
      let ns = &entry.namespace;
      match &entry.value {
        Value::Untyped(value) => match metadata.filter_metadata.get_mut(ns) {
          None => {
            metadata.filter_metadata.insert(ns.clone(), value.clone());
          },
          Some(current) if entry.allow_overwrite => update(current, value),
          Some(_) => self.stats.overwrite_denied.inc(),
        },
        Value::Typed(value) => self.set_typed(metadata, entry, value.clone()),
        Value::FilterState(_) => {
          let Some(object) = objects.next().flatten() else {
            self.stats.filter_state_not_found.inc();
            continue;
          };
          match object {
            Some(value) => self.set_typed(metadata, entry, value),
            None => self.stats.filter_state_not_serializable.inc(),
          }
        },
      }
    }
  }

  /// `setTypedMetadata`.
  fn set_typed(&self, metadata: &mut Metadata, entry: &Entry, value: Any) {
    let typed = &mut metadata.typed_filter_metadata;
    if entry.allow_overwrite || !typed.contains_key(&entry.namespace) {
      typed.insert(entry.namespace.clone(), value);
    } else {
      self.stats.overwrite_denied.inc();
    }
  }
}

/// `StructUtil::update`: the fields of `with` replace those of `obj` of another kind or of a
/// scalar kind, merge into structs and append to lists.
fn update(obj: &mut Struct, with: &Struct) {
  for (key, value) in &with.fields {
    let current = obj.fields.entry(key.clone()).or_default();
    match (&mut current.kind, &value.kind) {
      (Some(Kind::StructValue(current)), Some(Kind::StructValue(value))) => update(current, value),
      (Some(Kind::ListValue(current)), Some(Kind::ListValue(value))) => {
        current.values.extend(value.values.iter().cloned());
      },
      (current, value) => *current = value.clone(),
    }
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::Config::decode(config).map_err(|e| e.to_string())?;
  let config = Config::new(&c, &format!("http.{}.", ctx.stat_prefix))?;
  Ok(Box::new(Factory(Arc::new(config))))
}

/// A route's configuration, whose stats are not under the connection manager's prefix.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = proto::Config::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Config::new(&c, "")?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let route = cb.route_config().and_then(|c| c.downcast::<Config>().ok());
    let objects = self.0.objects(cb.filter_state());
    let route_objects = route.as_ref().map(|r| r.objects(cb.filter_state()));
    if let Some(metadata) = cb.dynamic_metadata_mut() {
      self.0.apply(objects, metadata);
      if let Some((route, objects)) = route.zip(route_objects) {
        route.apply(objects, metadata);
      }
    }
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
