//! `MessageUtil::knownAnyToBytes`: how Envoy turns a `google.protobuf.Any` into the bytes a dynamic
//! module receives as its configuration.

use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Any, BytesValue, StringValue, Struct, Value};
use prost::Message;

/// `xds.type.v3.TypedStruct` and `udpa.type.v1.TypedStruct`, which share their wire format.
#[derive(Clone, PartialEq, Message)]
pub(crate) struct TypedStruct {
  #[prost(string, tag = "1")]
  pub type_url: String,
  #[prost(message, optional, tag = "2")]
  pub value: Option<Struct>,
}

/// The value of a `StringValue` or `BytesValue`, the JSON of a `Struct` or of a `TypedStruct`'s
/// value, and the serialized message for any other type.
pub fn known_any_to_bytes(any: &Any) -> Result<Vec<u8>, String> {
  let decode_error = |e: prost::DecodeError| format!("invalid {}: {e}", any.type_url);
  let type_name = any.type_url.rsplit('/').next().unwrap_or_default();
  Ok(match type_name {
    "google.protobuf.StringValue" => StringValue::decode(&any.value[..])
      .map_err(decode_error)?
      .value
      .into_bytes(),
    "google.protobuf.BytesValue" => {
      BytesValue::decode(&any.value[..])
        .map_err(decode_error)?
        .value
    },
    "google.protobuf.Struct" => struct_json(&Struct::decode(&any.value[..]).map_err(decode_error)?),
    "xds.type.v3.TypedStruct" | "udpa.type.v1.TypedStruct" => struct_json(
      &TypedStruct::decode(&any.value[..])
        .map_err(decode_error)?
        .value
        .unwrap_or_default(),
    ),
    _ => any.value.clone(),
  })
}

/// The type of the extension configuration `any`, or of a `TypedStruct`'s value, as
/// `Config::Utility::getFactoryType` finds it.
pub fn extension_type(any: &Any) -> String {
  let type_name = |url: &str| url.rsplit('/').next().unwrap_or_default().to_string();
  let outer = type_name(&any.type_url);
  match outer.as_str() {
    "xds.type.v3.TypedStruct" | "udpa.type.v1.TypedStruct" => {
      TypedStruct::decode(&any.value[..]).map_or(outer, |t| type_name(&t.type_url))
    },
    _ => outer,
  }
}

pub(crate) fn struct_json(s: &Struct) -> Vec<u8> {
  serde_json::to_vec(&struct_value(s)).unwrap_or_default()
}

fn struct_value(s: &Struct) -> serde_json::Value {
  serde_json::Value::Object(
    s.fields
      .iter()
      .map(|(k, v)| (k.clone(), value(v)))
      .collect(),
  )
}

fn value(v: &Value) -> serde_json::Value {
  match &v.kind {
    None | Some(Kind::NullValue(_)) => serde_json::Value::Null,
    // Protobuf prints a whole number without a fraction.
    Some(Kind::NumberValue(n)) if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 => {
      serde_json::Value::from(*n as i64)
    },
    Some(Kind::NumberValue(n)) => {
      serde_json::Number::from_f64(*n).map_or(serde_json::Value::Null, serde_json::Value::Number)
    },
    Some(Kind::StringValue(s)) => serde_json::Value::String(s.clone()),
    Some(Kind::BoolValue(b)) => serde_json::Value::Bool(*b),
    Some(Kind::StructValue(s)) => struct_value(s),
    Some(Kind::ListValue(l)) => serde_json::Value::Array(l.values.iter().map(value).collect()),
    Some(_) => serde_json::Value::Null,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::google::protobuf::ListValue;

  fn any(type_url: &str, m: &impl Message) -> Any {
    raw_any(type_url, m.encode_to_vec())
  }

  fn raw_any(type_url: &str, value: Vec<u8>) -> Any {
    with(|a: &mut Any| {
      a.type_url = type_url.to_string();
      a.value = value;
    })
  }

  fn v(kind: Kind) -> Value {
    with(|v: &mut Value| v.kind = Some(kind))
  }

  fn sample_struct() -> Struct {
    let list = with(|l: &mut ListValue| l.values = vec![v(Kind::NumberValue(1.0))]);
    let obj = with(|s: &mut Struct| {
      s.fields.insert("k".to_string(), v(Kind::NumberValue(-2.0)));
    });
    with(|s: &mut Struct| {
      for (k, val) in [
        ("int", v(Kind::NumberValue(3.0))),
        ("float", v(Kind::NumberValue(1.5))),
        ("huge", v(Kind::NumberValue(1e300))),
        ("s", v(Kind::StringValue("x".to_string()))),
        ("b", v(Kind::BoolValue(true))),
        ("null", v(Kind::NullValue(0))),
        ("list", v(Kind::ListValue(list))),
        ("obj", v(Kind::StructValue(obj))),
      ] {
        s.fields.insert(k.to_string(), val);
      }
    })
  }

  const SAMPLE_JSON: &str =
    r#"{"b":true,"float":1.5,"huge":1e+300,"int":3,"list":[1],"null":null,"obj":{"k":-2},"s":"x"}"#;

  #[test]
  fn wrappers_pass_their_value() {
    let s = with(|s: &mut StringValue| s.value = "raw".to_string());
    assert_eq!(
      known_any_to_bytes(&any("type.googleapis.com/google.protobuf.StringValue", &s)).unwrap(),
      b"raw"
    );
    let b = with(|b: &mut BytesValue| b.value = vec![0, 1, 2]);
    assert_eq!(
      known_any_to_bytes(&any("type.googleapis.com/google.protobuf.BytesValue", &b)).unwrap(),
      vec![0, 1, 2]
    );
  }

  #[test]
  fn structs_become_json() {
    let s = sample_struct();
    let got = known_any_to_bytes(&any("type.googleapis.com/google.protobuf.Struct", &s)).unwrap();
    assert_eq!(String::from_utf8(got).unwrap(), SAMPLE_JSON);
    for url in [
      "type.googleapis.com/xds.type.v3.TypedStruct",
      "type.googleapis.com/udpa.type.v1.TypedStruct",
    ] {
      let ts = TypedStruct {
        type_url: "type.googleapis.com/x.Y".to_string(),
        value: Some(sample_struct()),
      };
      let got = known_any_to_bytes(&any(url, &ts)).unwrap();
      assert_eq!(String::from_utf8(got).unwrap(), SAMPLE_JSON);
    }
  }

  #[test]
  fn other_types_pass_serialized() {
    let a = raw_any("type.googleapis.com/x.Y", vec![9, 9]);
    assert_eq!(known_any_to_bytes(&a).unwrap(), vec![9, 9]);
  }

  #[test]
  fn malformed_known_types_are_errors() {
    let a = raw_any(
      "type.googleapis.com/google.protobuf.StringValue",
      vec![0xff],
    );
    let e = known_any_to_bytes(&a).err().unwrap();
    assert!(
      e.starts_with("invalid type.googleapis.com/google.protobuf.StringValue"),
      "{e}"
    );
  }
}
