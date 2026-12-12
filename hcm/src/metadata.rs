//! Metadata as Envoy's `envoy.config.core.v3.Metadata`: the stream's dynamic metadata, which
//! filters set, and the metadata of routes.

pub use envoy_types::pb::envoy::config::core::v3::Metadata;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Any, ListValue, Struct, Value};
use std::borrow::Cow;

/// A struct key or list index on the way to a value.
#[derive(Debug, Clone, PartialEq)]
pub enum Step<'a> {
  Key(Cow<'a, str>),
  Index(usize),
}

/// Metadata with nothing in it.
pub fn empty() -> &'static Metadata {
  static EMPTY: std::sync::OnceLock<Metadata> = std::sync::OnceLock::new();
  EMPTY.get_or_init(Metadata::default)
}

pub fn value(kind: Kind) -> Value {
  crate::with(|v: &mut Value| v.kind = Some(kind))
}

/// The value at `path` in namespace `ns`. The path starts with a key.
pub fn lookup<'a>(m: &'a Metadata, ns: &str, path: &[Step]) -> Option<&'a Value> {
  let (Step::Key(first), rest) = path.split_first()? else {
    return None;
  };
  let mut v = m.filter_metadata.get(ns)?.fields.get(first.as_ref())?;
  for step in rest {
    v = match (step, v.kind.as_ref()?) {
      (Step::Key(k), Kind::StructValue(s)) => s.fields.get(k.as_ref())?,
      (Step::Index(i), Kind::ListValue(l)) => l.values.get(*i)?,
      _ => return None,
    };
  }
  Some(v)
}

/// Sets `key` of namespace `ns`, as `StreamInfo::setDynamicMetadata` merges a one-field struct.
pub fn set(m: &mut Metadata, ns: &str, key: &str, kind: Kind) {
  namespace(m, ns).fields.insert(key.to_string(), value(kind));
}

/// Merges `s` over namespace `ns`, as protobuf's `MergeFrom` does: each field replaces the
/// field of its name.
pub fn merge(m: &mut Metadata, ns: &str, s: Struct) {
  namespace(m, ns).fields.extend(s.fields);
}

/// Merges `any` over the typed metadata of namespace `ns`, as protobuf's `MergeFrom` does.
pub fn merge_typed(m: &mut Metadata, ns: &str, any: Any) {
  let typed = m.typed_filter_metadata.entry(ns.to_string()).or_default();
  if !any.type_url.is_empty() {
    typed.type_url = any.type_url;
  }
  if !any.value.is_empty() {
    typed.value = any.value;
  }
}

/// Appends to the list at `key` of namespace `ns`, starting the list if the key has no value.
/// Returns false, changing nothing, if the key has a value that is not a list.
pub fn push(m: &mut Metadata, ns: &str, key: &str, kind: Kind) -> bool {
  let v = namespace(m, ns).fields.entry(key.to_string()).or_default();
  match &mut v.kind {
    Some(Kind::ListValue(l)) => l.values.push(value(kind)),
    None => {
      v.kind = Some(Kind::ListValue(crate::with(|l: &mut ListValue| {
        l.values.push(value(kind))
      })))
    },
    Some(_) => return false,
  }
  true
}

fn namespace<'a>(m: &'a mut Metadata, ns: &str) -> &'a mut Struct {
  m.filter_metadata.entry(ns.to_string()).or_default()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn key(k: &str) -> Step<'_> {
    Step::Key(Cow::Borrowed(k))
  }

  fn number(v: Option<&Value>) -> Option<f64> {
    match v?.kind {
      Some(Kind::NumberValue(n)) => Some(n),
      _ => None,
    }
  }

  #[test]
  fn values_are_set_and_found_by_path() {
    let mut m = Metadata::default();
    assert!(lookup(&m, "ns", &[key("a")]).is_none());
    set(&mut m, "ns", "a", Kind::NumberValue(1.0));
    set(&mut m, "ns", "a", Kind::NumberValue(2.0));
    set(&mut m, "ns", "b", Kind::BoolValue(true));
    assert_eq!(number(lookup(&m, "ns", &[key("a")])), Some(2.0));
    assert_eq!(m.filter_metadata["ns"].fields.len(), 2);
    assert!(lookup(&m, "other", &[key("a")]).is_none());
    assert!(lookup(&m, "ns", &[]).is_none());
    assert!(lookup(&m, "ns", &[Step::Index(0)]).is_none());

    let inner = crate::with(|s: &mut Struct| {
      s.fields.insert("n".into(), value(Kind::NumberValue(3.0)));
      s.fields.insert(
        "l".into(),
        value(Kind::ListValue(crate::with(|l: &mut ListValue| {
          l.values.push(value(Kind::NumberValue(4.0)));
        }))),
      );
    });
    set(&mut m, "ns", "s", Kind::StructValue(inner));
    assert_eq!(number(lookup(&m, "ns", &[key("s"), key("n")])), Some(3.0));
    assert_eq!(
      number(lookup(&m, "ns", &[key("s"), key("l"), Step::Index(0)])),
      Some(4.0)
    );
    assert!(lookup(&m, "ns", &[key("s"), key("l"), Step::Index(1)]).is_none());
    assert!(lookup(&m, "ns", &[key("s"), Step::Index(0)]).is_none());
    assert!(lookup(&m, "ns", &[key("s"), key("l"), key("x")]).is_none());
    assert!(lookup(&m, "ns", &[key("a"), key("x")]).is_none());
  }

  #[test]
  fn structs_merge_field_by_field() {
    let mut m = Metadata::default();
    set(&mut m, "ns", "a", Kind::NumberValue(1.0));
    set(&mut m, "ns", "b", Kind::NumberValue(1.0));
    merge(
      &mut m,
      "ns",
      crate::with(|s: &mut Struct| {
        s.fields.insert("b".into(), value(Kind::BoolValue(false)));
        s.fields.insert("c".into(), value(Kind::NumberValue(3.0)));
      }),
    );
    assert_eq!(number(lookup(&m, "ns", &[key("a")])), Some(1.0));
    assert_eq!(
      lookup(&m, "ns", &[key("b")]).unwrap().kind,
      Some(Kind::BoolValue(false))
    );
    assert_eq!(number(lookup(&m, "ns", &[key("c")])), Some(3.0));
    merge(&mut m, "empty", Struct::default());
    assert!(m.filter_metadata.contains_key("empty"));
  }

  #[test]
  fn typed_metadata_merges_its_set_fields() {
    let mut m = Metadata::default();
    let any = |url: &str, v: &[u8]| {
      crate::with(|a: &mut Any| {
        a.type_url = url.into();
        a.value = v.to_vec();
      })
    };
    merge_typed(&mut m, "ns", any("t1", b"v1"));
    merge_typed(&mut m, "ns", any("", b"v2"));
    assert_eq!(m.typed_filter_metadata["ns"], any("t1", b"v2"));
    merge_typed(&mut m, "ns", any("t2", b""));
    assert_eq!(m.typed_filter_metadata["ns"], any("t2", b"v2"));
  }

  #[test]
  fn lists_start_empty_keys_and_refuse_other_values() {
    let mut m = Metadata::default();
    assert!(push(&mut m, "ns", "l", Kind::NumberValue(1.0)));
    assert!(push(&mut m, "ns", "l", Kind::BoolValue(true)));
    assert_eq!(
      number(lookup(&m, "ns", &[key("l"), Step::Index(0)])),
      Some(1.0)
    );
    assert_eq!(
      lookup(&m, "ns", &[key("l"), Step::Index(1)]).unwrap().kind,
      Some(Kind::BoolValue(true))
    );
    set(&mut m, "ns", "n", Kind::NumberValue(1.0));
    assert!(!push(&mut m, "ns", "n", Kind::NumberValue(2.0)));
    assert_eq!(number(lookup(&m, "ns", &[key("n")])), Some(1.0));
    m.filter_metadata
      .get_mut("ns")
      .unwrap()
      .fields
      .insert("unset".into(), Value::default());
    assert!(push(&mut m, "ns", "unset", Kind::NumberValue(5.0)));
    assert_eq!(
      number(lookup(&m, "ns", &[key("unset"), Step::Index(0)])),
      Some(5.0)
    );
  }
}
