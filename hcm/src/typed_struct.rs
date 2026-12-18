//! `Config::Utility::translateOpaqueConfig`: an extension configuration given as a `TypedStruct`
//! becomes the message of the type it names, as `MessageUtil::jsonConvert` makes it of the
//! struct's JSON.

use crate::any::TypedStruct;
use crate::filters::grpc_json_transcoder::descriptor::{FileDescriptorSet, Pool};
use crate::filters::grpc_json_transcoder::json::{ObjectWriter, Piece};
use crate::filters::grpc_json_transcoder::request::ProtoWriter;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Any, Struct, Value};
use prost::Message;
use std::borrow::Cow;
use std::sync::{Arc, LazyLock};

const MARK: &[u8] = b"TypedStruct";

/// Envoy's API types, built the first time a configuration has a `TypedStruct`.
static POOL: LazyLock<Option<Arc<Pool>>> = LazyLock::new(|| {
  let set = FileDescriptorSet::decode(envoy_types::pb::FILE_DESCRIPTOR_SET).ok()?;
  let mut pool = Pool::default();
  let mut files = set.file;
  // A file builds once its dependencies have.
  loop {
    let before = files.len();
    files.retain(|f| pool.build_file(f.clone()).is_err());
    if files.is_empty() || files.len() == before {
      break;
    }
  }
  Some(Arc::new(pool))
});

/// The serialized message of the type named `type_name` with every `TypedStruct` among its
/// `google.protobuf.Any` values made the message it names, but in typed metadata and the
/// `filter_config` of dynamic modules, which modules receive as JSON.
pub fn expand<'a>(type_name: &str, bytes: &'a [u8]) -> Result<Cow<'a, [u8]>, String> {
  if !contains(bytes, MARK) {
    return Ok(Cow::Borrowed(bytes));
  }
  let Some(pool) = POOL.as_ref() else {
    return Ok(Cow::Borrowed(bytes));
  };
  let Some(ty) = pool.message_named(type_name) else {
    return Ok(Cow::Borrowed(bytes));
  };
  Ok(match message(pool, ty, bytes)? {
    Some(expanded) => Cow::Owned(expanded),
    None => Cow::Borrowed(bytes),
  })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
  haystack.windows(needle.len()).any(|w| w == needle)
}

fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
  let mut v = 0u64;
  for i in 0 .. 10 {
    let c = *b.get(*p)?;
    *p += 1;
    v |= u64::from(c & 0x7f) << (7 * i);
    if c & 0x80 == 0 {
      return Some(v);
    }
  }
  None
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
  while v >= 0x80 {
    out.push((v as u8) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}

/// The message with its `TypedStruct`s expanded, or none if it has none or does not parse, which
/// decoding it reports later.
fn message(pool: &Arc<Pool>, ty: usize, bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
  if !contains(bytes, MARK) {
    return Ok(None);
  }
  let t = &pool.messages[ty];
  match t.full_name.as_str() {
    "google.protobuf.Any" => return any(pool, bytes),
    // Typed metadata is unpacked as it is.
    "envoy.config.core.v3.Metadata" => return Ok(None),
    _ => {},
  }
  let dynamic_module = t.full_name.contains(".dynamic_modules.");
  let mut out = Vec::with_capacity(bytes.len());
  let mut changed = false;
  let mut p = 0;
  while p < bytes.len() {
    let start = p;
    let Some(tag) = varint(bytes, &mut p) else {
      return Ok(None);
    };
    let number = (tag >> 3) as u32;
    match tag & 7 {
      0 => {
        if varint(bytes, &mut p).is_none() {
          return Ok(None);
        }
      },
      1 => p += 8,
      5 => p += 4,
      2 => {
        let Some(len) = varint(bytes, &mut p) else {
          return Ok(None);
        };
        let Some(end) = p.checked_add(len as usize).filter(|&e| e <= bytes.len()) else {
          return Ok(None);
        };
        let value = &bytes[p .. end];
        p = end;
        let field = t.field_by_number(number);
        if let Some(m) = field.and_then(|f| f.kind.message()) {
          let skip = dynamic_module && field.is_some_and(|f| f.name == "filter_config");
          if !skip {
            if let Some(expanded) = message(pool, m, value)? {
              put_varint(&mut out, (u64::from(number) << 3) | 2);
              put_varint(&mut out, expanded.len() as u64);
              out.extend_from_slice(&expanded);
              changed = true;
              continue;
            }
          }
        }
      },
      _ => return Ok(None),
    }
    if p > bytes.len() {
      return Ok(None);
    }
    out.extend_from_slice(&bytes[start .. p]);
  }
  Ok(changed.then_some(out))
}

fn any(pool: &Arc<Pool>, bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
  let Ok(a) = Any::decode(bytes) else {
    return Ok(None);
  };
  let name = a.type_url.rsplit('/').next().unwrap_or_default();
  if !matches!(name, "xds.type.v3.TypedStruct" | "udpa.type.v1.TypedStruct") {
    let Some(m) = pool.message_named(name) else {
      return Ok(None);
    };
    return Ok(message(pool, m, &a.value)?.map(|value| any_bytes(a.type_url.clone(), value)));
  }
  let Ok(typed) = TypedStruct::decode(&a.value[..]) else {
    return Ok(None);
  };
  let inner = typed.type_url.rsplit('/').next().unwrap_or_default();
  // A type that is not Envoy's stays a `TypedStruct`, to be named where it is not supported.
  let Some(m) = pool.message_named(inner) else {
    return Ok(None);
  };
  let value = typed.value.unwrap_or_default();
  let converted = if inner == "google.protobuf.Struct" {
    value.encode_to_vec()
  } else {
    convert(pool, m, &value)?
  };
  let converted = message(pool, m, &converted)?.unwrap_or(converted);
  Ok(Some(any_bytes(
    format!("type.googleapis.com/{inner}"),
    converted,
  )))
}

fn any_bytes(type_url: String, value: Vec<u8>) -> Vec<u8> {
  let mut a = Any::default();
  a.type_url = type_url;
  a.value = value;
  a.encode_to_vec()
}

/// `MessageUtil::loadFromJson` of the struct's JSON with the strict validation visitor: an
/// unknown field fails as such when it is all that is wrong.
fn convert(pool: &Arc<Pool>, ty: usize, value: &Struct) -> Result<Vec<u8>, String> {
  let write = |strict: bool| {
    let mut w = ProtoWriter::new(pool.clone(), ty, false);
    w.strict = strict;
    w.start_object("");
    write_fields(&mut w, value);
    w.end_object();
    w
  };
  let mut strict = write(true);
  let Some(error) = strict.status.take() else {
    return Ok(std::mem::take(&mut strict.output));
  };
  let lenient = write(false);
  if strict.unknown_field && lenient.status.is_none() {
    return Err(format!(
      "Protobuf message (type {} reason INVALID_ARGUMENT:{error}) has unknown fields",
      pool.messages[ty].full_name
    ));
  }
  Err(format!(
    "Unable to parse JSON as proto (INVALID_ARGUMENT:{}): {}",
    lenient.status.unwrap_or(error),
    String::from_utf8_lossy(&crate::any::struct_json(value))
  ))
}

fn write_fields(w: &mut ProtoWriter, s: &Struct) {
  let mut fields: Vec<_> = s.fields.iter().collect();
  fields.sort_by(|a, b| a.0.cmp(b.0));
  for (name, v) in fields {
    write_value(w, name, v);
  }
}

fn write_value(w: &mut ProtoWriter, name: &str, v: &Value) {
  match &v.kind {
    None | Some(Kind::NullValue(_)) => w.render(name, Piece::Null),
    Some(Kind::NumberValue(n)) => w.render(name, Piece::Double(*n)),
    Some(Kind::StringValue(s)) => w.render(name, Piece::Str(s.clone())),
    Some(Kind::BoolValue(b)) => w.render(name, Piece::Bool(*b)),
    Some(Kind::StructValue(s)) => {
      w.start_object(name);
      write_fields(w, s);
      w.end_object();
    },
    Some(Kind::ListValue(l)) => {
      w.start_list(name);
      for v in &l.values {
        write_value(w, "", v);
      }
      w.end_list();
    },
    Some(_) => {},
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::config::core::v3::Metadata;
  use envoy_types::pb::envoy::config::route::v3::RouteConfiguration;
  use envoy_types::pb::envoy::extensions::filters::http::buffer::v3::Buffer;
  use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3 as hcm;
  use hcm::http_filter::ConfigType;
  use hcm::{HttpConnectionManager, HttpFilter};

  const HCM: &str =
    "envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
  const BUFFER: &str = "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer";

  fn json_struct(json: &str) -> Struct {
    fn value(v: &serde_json::Value) -> Value {
      let mut out = Value::default();
      out.kind = Some(match v {
        serde_json::Value::Null => Kind::NullValue(0),
        serde_json::Value::Bool(b) => Kind::BoolValue(*b),
        serde_json::Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or_default()),
        serde_json::Value::String(s) => Kind::StringValue(s.clone()),
        serde_json::Value::Array(items) => {
          let mut l = envoy_types::pb::google::protobuf::ListValue::default();
          l.values = items.iter().map(value).collect();
          Kind::ListValue(l)
        },
        serde_json::Value::Object(o) => Kind::StructValue(object(o)),
      });
      out
    }
    fn object(o: &serde_json::Map<String, serde_json::Value>) -> Struct {
      let mut s = Struct::default();
      s.fields = o.iter().map(|(k, v)| (k.clone(), value(v))).collect();
      s
    }
    object(
      serde_json::from_str::<serde_json::Value>(json)
        .unwrap()
        .as_object()
        .unwrap(),
    )
  }

  fn typed_struct(url: &str, outer: &str, json: &str) -> Any {
    let t = TypedStruct {
      type_url: url.to_string(),
      value: Some(json_struct(json)),
    };
    let mut a = Any::default();
    a.type_url = outer.to_string();
    a.value = t.encode_to_vec();
    a
  }

  fn hcm_with(config: Any) -> Vec<u8> {
    let mut f = HttpFilter::default();
    f.name = "buffer".to_string();
    f.config_type = Some(ConfigType::TypedConfig(config));
    let mut h = HttpConnectionManager::default();
    h.stat_prefix = "p".to_string();
    h.http_filters = vec![f];
    h.encode_to_vec()
  }

  fn filter_config(bytes: &[u8]) -> Any {
    let h = HttpConnectionManager::decode(bytes).unwrap();
    match h.http_filters[0].config_type.clone() {
      Some(ConfigType::TypedConfig(a)) => a,
      _ => panic!("no typed_config"),
    }
  }

  #[test]
  fn every_envoy_file_builds() {
    let set = FileDescriptorSet::decode(envoy_types::pb::FILE_DESCRIPTOR_SET).unwrap();
    let pool = POOL.as_ref().unwrap();
    let missing: Vec<_> = set
      .file
      .iter()
      .flat_map(|f| {
        f.message_type
          .iter()
          .map(move |m| format!("{}.{}", f.package, m.name))
      })
      .filter(|name| pool.message_named(name).is_none())
      .collect();
    assert!(missing.is_empty(), "{missing:?}");
  }

  #[test]
  fn a_typed_struct_becomes_the_message_it_names() {
    for outer in [
      "type.googleapis.com/xds.type.v3.TypedStruct",
      "type.googleapis.com/udpa.type.v1.TypedStruct",
    ] {
      let bytes = hcm_with(typed_struct(
        BUFFER,
        outer,
        r#"{"max_request_bytes": 1024}"#,
      ));
      let expanded = expand(HCM, &bytes).unwrap();
      let a = filter_config(&expanded);
      assert_eq!(a.type_url, BUFFER);
      assert_eq!(
        Buffer::decode(&a.value[..])
          .unwrap()
          .max_request_bytes
          .unwrap()
          .value,
        1024
      );
    }
    // The JSON names of fields too, and a type URL of another host.
    let bytes = hcm_with(typed_struct(
      "example.com/envoy.extensions.filters.http.buffer.v3.Buffer",
      "type.googleapis.com/xds.type.v3.TypedStruct",
      r#"{"maxRequestBytes": 7}"#,
    ));
    let a = filter_config(&expand(HCM, &bytes).unwrap());
    assert_eq!(a.type_url, BUFFER);
    assert_eq!(
      Buffer::decode(&a.value[..])
        .unwrap()
        .max_request_bytes
        .unwrap()
        .value,
      7
    );
  }

  #[test]
  fn configurations_without_one_stay_as_they_are() {
    let mut a = Any::default();
    a.type_url = BUFFER.to_string();
    let bytes = hcm_with(a);
    assert!(matches!(expand(HCM, &bytes).unwrap(), Cow::Borrowed(_)));
    // A type that is not Envoy's stays a TypedStruct.
    let bytes = hcm_with(typed_struct(
      "type.googleapis.com/example.Unknown",
      "type.googleapis.com/xds.type.v3.TypedStruct",
      r#"{"a": 1}"#,
    ));
    assert_eq!(&expand(HCM, &bytes).unwrap()[..], &bytes[..]);
  }

  #[test]
  fn invalid_structs_fail() {
    let ts = "type.googleapis.com/xds.type.v3.TypedStruct";
    let bytes = hcm_with(typed_struct(
      BUFFER,
      ts,
      r#"{"max_request_bytes": 1, "nope": 2}"#,
    ));
    assert_eq!(
      expand(HCM, &bytes).unwrap_err(),
      "Protobuf message (type envoy.extensions.filters.http.buffer.v3.Buffer reason \
       INVALID_ARGUMENT:: Cannot find field.) has unknown fields"
    );
    let bytes = hcm_with(typed_struct(BUFFER, ts, r#"{"max_request_bytes": "x"}"#));
    assert_eq!(
      expand(HCM, &bytes).unwrap_err(),
      "Unable to parse JSON as proto (INVALID_ARGUMENT:max_request_bytes: invalid value Field \
       'max_request_bytes', \"x\" for type type.googleapis.com/google.protobuf.UInt32Value): \
       {\"max_request_bytes\":\"x\"}"
    );
  }

  #[test]
  fn typed_metadata_stays_a_typed_struct() {
    let ts = typed_struct(BUFFER, "type.googleapis.com/xds.type.v3.TypedStruct", "{}");
    let mut m = Metadata::default();
    m.typed_filter_metadata.insert("f".to_string(), ts.clone());
    let mut rc = RouteConfiguration::default();
    let mut vh = envoy_types::pb::envoy::config::route::v3::VirtualHost::default();
    vh.metadata = Some(m);
    vh.typed_per_filter_config.insert("f".to_string(), ts);
    rc.virtual_hosts = vec![vh];
    let bytes = rc.encode_to_vec();
    let expanded = expand("envoy.config.route.v3.RouteConfiguration", &bytes).unwrap();
    let rc = RouteConfiguration::decode(&expanded[..]).unwrap();
    let vh = &rc.virtual_hosts[0];
    assert_eq!(vh.typed_per_filter_config["f"].type_url, BUFFER);
    assert_eq!(
      vh.metadata.as_ref().unwrap().typed_filter_metadata["f"].type_url,
      "type.googleapis.com/xds.type.v3.TypedStruct"
    );
  }
}
