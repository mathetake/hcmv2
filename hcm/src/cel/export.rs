//! What a CEL value is outside an expression: the text that the `%CEL()%` command of a format
//! gives of it, and the `google.protobuf.Value` that `%TYPED_CEL()%` gives.

use super::time::{self, SECOND};
use super::value::{Attributes, Nanos, Value};
use crate::metadata::Metadata;
use base64::Engine;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{ListValue, Struct, Value as ProtoValue};
use std::fmt::Write;

/// Envoy's `Expr::print`: the text of a value, and `None` of an error.
pub fn print(value: &Value) -> Option<Vec<u8>> {
  Some(match value {
    Value::Error(_) => return None,
    Value::Null => b"NULL".to_vec(),
    Value::Bool(b) => b.to_string().into_bytes(),
    Value::Int(i) => i.to_string().into_bytes(),
    Value::Uint(u) => u.to_string().into_bytes(),
    Value::Double(d) => six_digits(*d).into_bytes(),
    Value::String(s) => s.as_bytes().to_vec(),
    Value::Bytes(b) => b.to_vec(),
    Value::Duration(d) => format_duration(*d).into_bytes(),
    Value::Timestamp(t) => format_time(*t).into_bytes(),
    Value::Metadata(m) => text_format(m).into_bytes(),
    // `CelValue::TypeName` of what has no text.
    Value::List(_) => b"CelList value".to_vec(),
    Value::Map(_) => b"CelMap value".to_vec(),
    Value::Type(_) => b"CelType value".to_vec(),
  })
}

/// cel-cpp's `ExportAsProtoValue`: the value as a `google.protobuf.Value`, and `None` of what
/// has none, such as a type or a map with a key that is no string and no integer.
pub fn export<'a>(value: &Value<'a>, attributes: &dyn Attributes<'a>) -> Option<ProtoValue> {
  let kind = match value {
    Value::Error(_) | Value::Type(_) => return None,
    Value::Null => Kind::NullValue(0),
    Value::Bool(b) => Kind::BoolValue(*b),
    Value::Int(i) => Kind::NumberValue(*i as f64),
    Value::Uint(u) => Kind::NumberValue(*u as f64),
    Value::Double(d) => Kind::NumberValue(*d),
    Value::String(s) => Kind::StringValue(s.to_string()),
    Value::Bytes(b) => Kind::StringValue(base64::engine::general_purpose::STANDARD.encode(b)),
    // `TimeUtil::ToString`.
    Value::Duration(d) => Kind::StringValue(time::format_duration(*d)),
    Value::Timestamp(t) => Kind::StringValue(time::format_timestamp(*t)),
    // The message as its JSON, which leaves out a map that is empty.
    Value::Metadata(m) => {
      let mut message = Struct::default();
      if !m.filter_metadata.is_empty() {
        let namespaces = m.filter_metadata.iter().map(|(name, s)| {
          let value = crate::metadata::value(Kind::StructValue(s.clone()));
          (name.clone(), value)
        });
        let namespaces = crate::with(|s: &mut Struct| s.fields = namespaces.collect());
        let value = crate::metadata::value(Kind::StructValue(namespaces));
        message.fields.insert("filter_metadata".to_string(), value);
      }
      Kind::StructValue(message)
    },
    Value::List(items) => {
      let values = items.iter().map(|v| export(v, attributes));
      let values = values.collect::<Option<Vec<_>>>()?;
      Kind::ListValue(crate::with(|l: &mut ListValue| l.values = values))
    },
    Value::Map(map) => {
      let mut out = Struct::default();
      // A set of attributes lists no keys, and so has no value.
      for key in map.keys()? {
        let name = match &key {
          Value::String(s) => s.to_string(),
          Value::Int(i) => i.to_string(),
          Value::Uint(u) => u.to_string(),
          _ => return None,
        };
        let value = match map.get(&key, attributes) {
          Some(value) => export(&value, attributes)?,
          None => crate::metadata::value(Kind::NullValue(0)),
        };
        out.fields.insert(name, value);
      }
      Kind::StructValue(out)
    },
  };
  Some(crate::metadata::value(kind))
}

/// `absl::StrCat` of a double, which is `%g`: six significant digits without the zeros they
/// end with, and an exponent where there would be more than four zeros or six digits before
/// the point.
fn six_digits(d: f64) -> String {
  if d.is_nan() {
    return "nan".to_string();
  }
  if d.is_infinite() {
    return if d < 0.0 { "-inf" } else { "inf" }.to_string();
  }
  if d == 0.0 {
    return if d.is_sign_negative() { "-0" } else { "0" }.to_string();
  }
  // One digit, the point, five digits and the exponent, rounded as the value is.
  let scientific = format!("{:.5e}", d.abs());
  let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
  let exponent: i32 = exponent.parse().unwrap_or(0);
  let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
  let mut out = String::new();
  if d < 0.0 {
    out.push('-');
  }
  let trimmed = |s: &str| s.trim_end_matches('0').to_string();
  if (-4 .. 6).contains(&exponent) {
    if exponent >= 0 {
      let whole = exponent as usize + 1;
      out.push_str(&digits[.. whole]);
      let fraction = trimmed(&digits[whole ..]);
      if !fraction.is_empty() {
        out.push('.');
        out.push_str(&fraction);
      }
    } else {
      out.push_str("0.");
      out.push_str(&"0".repeat((-exponent - 1) as usize));
      out.push_str(&trimmed(&digits));
    }
    return out;
  }
  out.push_str(&digits[.. 1]);
  let fraction = trimmed(&digits[1 ..]);
  if !fraction.is_empty() {
    out.push('.');
    out.push_str(&fraction);
  }
  let sign = if exponent < 0 { '-' } else { '+' };
  let _ = write!(out, "e{sign}{:02}", exponent.abs());
  out
}

/// `absl::FormatDuration`: hours, minutes and seconds, such as `1h2m3.5s`, or a fraction of the
/// greatest unit under a second that the duration has one of, such as `1.5ms`.
fn format_duration(d: Nanos) -> String {
  let mut out = String::new();
  if d < 0 {
    out.push('-');
  }
  let d = d.abs();
  // `n` of a unit, which has `digits` digits of a fraction at most.
  let fractional = |out: &mut String, n: Nanos, unit: Nanos, digits: usize, name: &str| {
    let (whole, part) = (n / unit, n % unit);
    if whole == 0 && part == 0 {
      return;
    }
    let _ = write!(out, "{whole}");
    // The fraction in the digits the unit shows, of which a nanosecond is the last.
    let shown = unit.to_string().len() - 1;
    let fraction = format!("{part:0shown$}");
    let fraction = fraction[.. digits.min(shown)].trim_end_matches('0');
    if !fraction.is_empty() {
      let _ = write!(out, ".{fraction}");
    }
    out.push_str(name);
  };
  if d < SECOND {
    if d < 1_000 {
      fractional(&mut out, d, 1, 2, "ns");
    } else if d < 1_000_000 {
      fractional(&mut out, d, 1_000, 5, "us");
    } else {
      fractional(&mut out, d, 1_000_000, 8, "ms");
    }
  } else {
    let (hours, rest) = (d / (3600 * SECOND), d % (3600 * SECOND));
    let (minutes, rest) = (rest / (60 * SECOND), rest % (60 * SECOND));
    if hours != 0 {
      let _ = write!(out, "{hours}h");
    }
    if minutes != 0 {
      let _ = write!(out, "{minutes}m");
    }
    fractional(&mut out, rest, SECOND, 11, "s");
  }
  if out.is_empty() || out == "-" {
    return "0".to_string();
  }
  out
}

/// `absl::FormatTime` in UTC: RFC 3339 with the fraction of a second that there is and the
/// offset `+00:00`.
fn format_time(t: Nanos) -> String {
  let text = time::format_timestamp(t - t.rem_euclid(SECOND));
  let text = text.strip_suffix('Z').unwrap_or(&text);
  // The year is not padded.
  let (year, rest) = match text.strip_prefix('-') {
    Some(text) => text.split_once('-').map(|(y, r)| (format!("-{y}"), r)),
    None => text.split_once('-').map(|(y, r)| (y.to_string(), r)),
  }
  .unwrap_or_default();
  let year = year.parse::<i64>().map_or(year, |y| y.to_string());
  let fraction = format!("{:09}", t.rem_euclid(SECOND));
  let fraction = fraction.trim_end_matches('0');
  let point = if fraction.is_empty() { "" } else { "." };
  format!("{year}-{rest}{point}{fraction}+00:00")
}

/// The text format of the metadata on one line, as protobuf's `TextFormat` prints it: the
/// entries of a map in the order of their keys.
fn text_format(m: &Metadata) -> String {
  let mut out = String::new();
  let mut namespaces: Vec<_> = m.filter_metadata.iter().collect();
  namespaces.sort_by(|a, b| a.0.cmp(b.0));
  for (name, s) in namespaces {
    out.push_str("filter_metadata { key: ");
    quoted(name, &mut out);
    out.push_str(" value { ");
    struct_text(s, &mut out);
    out.push_str("} } ");
  }
  out
}

fn struct_text(s: &Struct, out: &mut String) {
  let mut fields: Vec<_> = s.fields.iter().collect();
  fields.sort_by(|a, b| a.0.cmp(b.0));
  for (name, value) in fields {
    out.push_str("fields { key: ");
    quoted(name, out);
    out.push_str(" value { ");
    value_text(value, out);
    out.push_str("} } ");
  }
}

fn value_text(v: &ProtoValue, out: &mut String) {
  match &v.kind {
    Some(Kind::NullValue(_)) => out.push_str("null_value: NULL_VALUE "),
    Some(Kind::NumberValue(n)) => {
      let text = if n.is_nan() {
        "nan".to_string()
      } else if n.is_infinite() {
        if *n < 0.0 { "-inf" } else { "inf" }.to_string()
      } else {
        super::program::format_double(*n)
      };
      let _ = write!(out, "number_value: {text} ");
    },
    Some(Kind::StringValue(s)) => {
      out.push_str("string_value: ");
      quoted(s, out);
      out.push(' ');
    },
    Some(Kind::BoolValue(b)) => {
      let _ = write!(out, "bool_value: {b} ");
    },
    Some(Kind::StructValue(s)) => {
      out.push_str("struct_value { ");
      struct_text(s, out);
      out.push_str("} ");
    },
    Some(Kind::ListValue(l)) => {
      out.push_str("list_value { ");
      for value in &l.values {
        out.push_str("values { ");
        value_text(value, out);
        out.push_str("} ");
      }
      out.push_str("} ");
    },
    _ => {},
  }
}

/// A string as the text format quotes it: `CEscape`, which writes what is not printable ASCII
/// as octal.
fn quoted(s: &str, out: &mut String) {
  out.push('"');
  for b in s.bytes() {
    match b {
      b'\n' => out.push_str("\\n"),
      b'\r' => out.push_str("\\r"),
      b'\t' => out.push_str("\\t"),
      b'"' => out.push_str("\\\""),
      b'\'' => out.push_str("\\'"),
      b'\\' => out.push_str("\\\\"),
      0x20 ..= 0x7e => out.push(b as char),
      _ => {
        let _ = write!(out, "\\{b:03o}");
      },
    }
  }
  out.push('"');
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn doubles_print_with_six_digits() {
    for (d, text) in [
      (0.0, "0"),
      (-0.0, "-0"),
      (1.0, "1"),
      (-1.5, "-1.5"),
      (0.1 + 0.2, "0.3"),
      (100000.0, "100000"),
      (999999.0, "999999"),
      (999999.5, "1e+06"),
      (1234567.0, "1.23457e+06"),
      (1e21, "1e+21"),
      (1.5e300, "1.5e+300"),
      (0.0001, "0.0001"),
      (0.00012345678, "0.000123457"),
      (0.00001, "1e-05"),
      (1.25e-7, "1.25e-07"),
      (123.456, "123.456"),
      (3.0e-310, "3e-310"),
      (f64::NAN, "nan"),
      (f64::INFINITY, "inf"),
      (f64::NEG_INFINITY, "-inf"),
    ] {
      assert_eq!(six_digits(d), text, "{d}");
    }
  }

  #[test]
  fn durations_print_as_abseil_does() {
    const MS: Nanos = 1_000_000;
    for (d, text) in [
      (0, "0"),
      (1, "1ns"),
      (999, "999ns"),
      (1_500, "1.5us"),
      (1_001, "1.001us"),
      (1_500_000, "1.5ms"),
      (999 * MS + 999_999, "999.999999ms"),
      (SECOND, "1s"),
      (1_500 * MS, "1.5s"),
      (SECOND + 1, "1.000000001s"),
      (60 * SECOND, "1m"),
      (90 * SECOND, "1m30s"),
      (3600 * SECOND, "1h"),
      (3661 * SECOND + 500 * MS, "1h1m1.5s"),
      (100 * 3600 * SECOND, "100h"),
      (-1_500 * MS, "-1.5s"),
      (-1, "-1ns"),
    ] {
      assert_eq!(format_duration(d), text, "{d}");
    }
  }

  #[test]
  fn timestamps_print_as_abseil_does() {
    for (t, text) in [
      (0, "1970-01-01T00:00:00+00:00"),
      (1_709_618_828_009_000_000, "2024-03-05T06:07:08.009+00:00"),
      (
        1_709_618_828_000_000_001,
        "2024-03-05T06:07:08.000000001+00:00",
      ),
      (-SECOND, "1969-12-31T23:59:59+00:00"),
      (-1, "1969-12-31T23:59:59.999999999+00:00"),
      (-62_135_596_800 * SECOND, "1-01-01T00:00:00+00:00"),
    ] {
      assert_eq!(format_time(t), text, "{t}");
    }
  }
}
