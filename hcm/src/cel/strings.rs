//! cel-cpp's strings extension, at version 4, which `enable_string_functions` turns on:
//! `extensions/strings.cc` and the `StringValue` functions it calls, and `format` of
//! `extensions/formatting.cc`. Positions are counted in code points.

use super::time;
use super::value::{Attributes, Error as Failure, Type, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

fn invalid<'a>() -> Value<'a> {
  Value::Error(Failure::Invalid)
}

/// The byte offset of each code point of `s`, and of its end.
fn boundaries(s: &str) -> Vec<usize> {
  s.char_indices()
    .map(|(at, _)| at)
    .chain(std::iter::once(s.len()))
    .collect()
}

/// The bytes `from .. to` of a string, borrowed where the string is.
fn part<'a>(s: &Cow<'a, str>, from: usize, to: usize) -> Value<'a> {
  Value::String(match s {
    Cow::Borrowed(s) => Cow::Borrowed(&s[from .. to]),
    Cow::Owned(s) => Cow::Owned(s[from .. to].to_string()),
  })
}

fn code_points(s: &str) -> i64 {
  s.chars().count() as i64
}

/// The length of the code point that starts `s`.
fn first_len(s: &str) -> usize {
  s.chars().next().map_or(1, char::len_utf8)
}

/// `split`: the parts between the delimiters, at most `limit` of them where it is positive, or
/// the code points where the delimiter is empty.
pub fn split<'a>(s: &Cow<'a, str>, delimiter: &str, limit: i64) -> Value<'a> {
  if limit == 0 {
    return Value::List(Vec::new().into());
  }
  let mut limit = if limit < 0 { i64::MAX } else { limit };
  let mut parts = Vec::new();
  let mut pos = 0;
  while pos < s.len() && limit > 1 {
    let (end, next) = if delimiter.is_empty() {
      let end = pos + first_len(&s[pos ..]);
      (end, end)
    } else {
      match s[pos ..].find(delimiter) {
        Some(at) => (pos + at, pos + at + delimiter.len()),
        None => break,
      }
    };
    parts.push(part(s, pos, end));
    pos = next;
    limit -= 1;
  }
  if parts.is_empty() || !delimiter.is_empty() || pos < s.len() {
    parts.push(part(s, pos, s.len()));
  }
  Value::List(parts.into())
}

/// `replace`: the string with at most `limit` of the needles, where it is positive, replaced,
/// from the first. An empty needle is before each code point and at the end.
pub fn replace<'a>(s: &Cow<'a, str>, needle: &str, replacement: &str, limit: i64) -> Value<'a> {
  if limit == 0 {
    return Value::String(s.clone());
  }
  let mut limit = if limit < 0 { i64::MAX } else { limit };
  let mut out = String::with_capacity(s.len());
  let mut pos = 0;
  if needle.is_empty() {
    while pos < s.len() && limit > 0 {
      out.push_str(replacement);
      let end = pos + first_len(&s[pos ..]);
      out.push_str(&s[pos .. end]);
      pos = end;
      limit -= 1;
    }
    if limit > 0 {
      out.push_str(replacement);
    }
  } else {
    while pos < s.len() && limit > 0 {
      let Some(at) = s[pos ..].find(needle) else {
        break;
      };
      out.push_str(&s[pos .. pos + at]);
      out.push_str(replacement);
      pos += at + needle.len();
      limit -= 1;
    }
  }
  out.push_str(&s[pos ..]);
  Value::String(Cow::Owned(out))
}

/// `charAt`: the code point at `pos`, which is empty at the end.
pub fn char_at<'a>(s: &Cow<'a, str>, pos: i64) -> Value<'a> {
  let bounds = boundaries(s);
  match usize::try_from(pos)
    .ok()
    .and_then(|pos| bounds.get(pos ..= pos + 1))
  {
    Some(&[from, to]) => part(s, from, to),
    _ if usize::try_from(pos).is_ok_and(|pos| pos + 1 == bounds.len()) => Value::str(""),
    _ => invalid(),
  }
}

/// `indexOf`: where `needle` starts first, at `from` or after; -1 if nowhere. A `from` outside
/// the string is an error: cel-cpp compares a negative one with the size as unsigned.
pub fn index_of<'a>(s: &str, needle: &str, from: Option<i64>) -> Value<'a> {
  if from.is_some_and(|from| from < 0 || from > code_points(s)) {
    return invalid();
  }
  let from = from.unwrap_or(0);
  for (at, b) in boundaries(s).into_iter().enumerate() {
    if s.len() - b < needle.len() {
      break;
    }
    if at as i64 >= from && s[b ..].starts_with(needle) {
      return Value::Int(at as i64);
    }
  }
  Value::Int(-1)
}

/// `lastIndexOf`: where `needle` starts last, at `to` or before; -1 if nowhere. A `to` outside
/// the string is an error.
pub fn last_index_of<'a>(s: &str, needle: &str, to: Option<i64>) -> Value<'a> {
  if to.is_some_and(|to| to < 0 || to > code_points(s)) {
    return invalid();
  }
  let mut last = -1;
  for (at, b) in boundaries(s).into_iter().enumerate() {
    let rest = s.len() - b;
    if rest < needle.len() {
      break;
    }
    if s[b ..].starts_with(needle) {
      last = at as i64;
    }
    if to.is_some_and(|to| at as i64 >= to) || rest == needle.len() {
      break;
    }
  }
  Value::Int(last)
}

/// `substring`: the code points from `start`, to `end` if there is one.
pub fn substring<'a>(s: &Cow<'a, str>, start: i64, end: Option<i64>) -> Value<'a> {
  let bytes = s.len() as i64;
  let bounds = boundaries(s);
  let Some(end) = end else {
    if !(0 ..= bytes).contains(&start) {
      return invalid();
    }
    return bounds
      .get(start as usize)
      .map_or_else(invalid, |&from| part(s, from, s.len()));
  };
  if start < 0 || end < start || start > bytes || end > bytes {
    return invalid();
  }
  // cel-cpp looks for `end` only among the string's code points, and so finds an `end` at the
  // string's end only where `start` is there too.
  let count = bounds.len() as i64 - 1;
  if end >= count {
    return if start == count && end == count {
      Value::str("")
    } else {
      invalid()
    };
  }
  part(s, bounds[start as usize], bounds[end as usize])
}

/// The CEL specification's white space.
fn white(c: char) -> bool {
  match c as u32 {
    c @ ..= 0x20 => c == 0x20 || (0x09 ..= 0x0d).contains(&c),
    0x85 | 0xa0 | 0x1680 | 0x2000 ..= 0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 => true,
    _ => false,
  }
}

/// `trim`: the string without the white space at either end.
pub fn trim<'a>(s: &Cow<'a, str>) -> Value<'a> {
  let start = s.len() - s.trim_start_matches(white).len();
  let end = s.trim_end_matches(white).len().max(start);
  part(s, start, end)
}

/// `strings.quote`: the string in double quotes, with the characters a CEL string escapes
/// escaped.
pub fn quote<'a>(s: &str) -> Value<'a> {
  let mut out = String::with_capacity(s.len() + 2);
  out.push('"');
  for c in s.chars() {
    match c {
      '\x07' => out.push_str("\\a"),
      '\x08' => out.push_str("\\b"),
      '\x0c' => out.push_str("\\f"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      '\x0b' => out.push_str("\\v"),
      '\\' => out.push_str("\\\\"),
      '"' => out.push_str("\\\""),
      c => out.push(c),
    }
  }
  out.push('"');
  Value::String(Cow::Owned(out))
}

/// `join`: the strings of a list, with `separator` between them.
pub fn join<'a>(list: &[Value<'a>], separator: &str) -> Value<'a> {
  let mut out = String::new();
  for (i, v) in list.iter().enumerate() {
    let Value::String(s) = v else {
      return Value::Error(Failure::NoSuchOverload);
    };
    if i > 0 {
      out.push_str(separator);
    }
    out.push_str(s);
  }
  Value::String(Cow::Owned(out))
}

/// `format`: the string with each clause, a `%` and a letter that may have a precision before
/// it, replaced by the next argument as the clause writes it, and `%%` by `%`.
pub fn format<'a>(f: &str, args: &[Value<'a>], attributes: &dyn Attributes<'a>) -> Value<'a> {
  let f = f.as_bytes();
  let mut out = Vec::with_capacity(f.len());
  let mut next = 0;
  let mut i = 0;
  while i < f.len() {
    if f[i] != b'%' {
      out.push(f[i]);
      i += 1;
      continue;
    }
    i += 1;
    match f.get(i) {
      None => return invalid(),
      Some(b'%') => out.push(b'%'),
      Some(_) => {
        let Some(value) = args.get(next) else {
          return invalid();
        };
        next += 1;
        match clause(&f[i ..], value, attributes, &mut out) {
          Some(read) => i += read,
          None => return invalid(),
        }
      },
    }
    i += 1;
  }
  Value::String(Cow::Owned(String::from_utf8_lossy(&out).into_owned()))
}

/// The largest precision a clause may have.
const MAX_PRECISION: usize = 1000;

/// Writes the clause that `spec` starts with, the `%` before it, of `value`. Returns where its
/// letter is in `spec`.
fn clause<'a>(
  spec: &[u8],
  value: &Value<'a>,
  attributes: &dyn Attributes<'a>,
  out: &mut Vec<u8>,
) -> Option<usize> {
  let (read, precision) = if spec[0] == b'.' {
    let read = 1 + spec[1 ..].iter().take_while(|b| b.is_ascii_digit()).count();
    if read == spec.len() {
      return None;
    }
    let precision: usize = std::str::from_utf8(&spec[1 .. read]).ok()?.parse().ok()?;
    if precision > MAX_PRECISION {
      return None;
    }
    (read, Some(precision))
  } else {
    (0, None)
  };
  let text = match spec[read] {
    b's' => return text(value, attributes, out).map(|()| read),
    b'd' => match value {
      Value::Int(v) => v.to_string(),
      Value::Uint(v) => v.to_string(),
      Value::Double(v) => fixed(*v, None),
      _ => return None,
    },
    b'f' => fixed(double(value)?, precision),
    b'e' => scientific(double(value)?, precision),
    b'b' => binary(value)?,
    b'x' => hex(value)?,
    b'X' => hex(value)?.to_ascii_uppercase(),
    b'o' => octal(value)?,
    _ => return None,
  };
  out.extend_from_slice(text.as_bytes());
  Some(read)
}

/// The text of a value, as `%s` writes it.
fn text<'a>(value: &Value<'a>, attributes: &dyn Attributes<'a>, out: &mut Vec<u8>) -> Option<()> {
  let plain = match value {
    Value::List(list) => {
      out.push(b'[');
      for (i, v) in list.iter().enumerate() {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        text(v, attributes, out)?;
      }
      out.push(b']');
      return Some(());
    },
    Value::Map(map) => {
      // The entries in the order of their keys' text, the first of a key's text kept.
      let mut entries = BTreeMap::new();
      for key in map.keys()? {
        if !matches!(
          key,
          Value::String(_) | Value::Bool(_) | Value::Int(_) | Value::Uint(_)
        ) {
          return None;
        }
        let value = map.get(&key, attributes)?;
        let mut name = Vec::new();
        text(&key, attributes, &mut name)?;
        entries.entry(name).or_insert(value);
      }
      out.push(b'{');
      for (i, (key, v)) in entries.iter().enumerate() {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        out.extend_from_slice(key);
        out.extend_from_slice(b": ");
        text(v, attributes, out)?;
      }
      out.push(b'}');
      return Some(());
    },
    Value::String(s) => Cow::Borrowed(s.as_bytes()),
    Value::Bytes(b) => Cow::Borrowed(b.as_ref()),
    Value::Null => Cow::Borrowed(&b"null"[..]),
    Value::Bool(b) => Cow::Borrowed(if *b { &b"true"[..] } else { &b"false"[..] }),
    Value::Int(v) => Cow::Owned(v.to_string().into_bytes()),
    Value::Uint(v) => Cow::Owned(v.to_string().into_bytes()),
    Value::Double(v) => Cow::Owned(six_digits(*v).into_bytes()),
    Value::Timestamp(t) => Cow::Owned(time::debug_timestamp(*t).into_bytes()),
    Value::Duration(d) => Cow::Owned(time::format_duration(*d).into_bytes()),
    Value::Type(t) => Cow::Borrowed(type_name(*t).as_bytes()),
    Value::Metadata(_) | Value::Error(_) => return None,
  };
  out.extend_from_slice(&plain);
  Some(())
}

/// The name of a type, as cel-cpp gives it.
fn type_name(t: Type) -> &'static str {
  match t {
    Type::Null => "null_type",
    Type::Bool => "bool",
    Type::Int => "int",
    Type::Uint => "uint",
    Type::Double => "double",
    Type::String => "string",
    Type::Bytes => "bytes",
    Type::Duration => "google.protobuf.Duration",
    Type::Timestamp => "google.protobuf.Timestamp",
    Type::List => "list",
    Type::Map => "map",
    Type::Message => "envoy.config.core.v3.Metadata",
    Type::Type => "type",
  }
}

/// A double that is not a number, or that is infinite, as the clauses name it.
fn named(v: f64) -> Option<String> {
  if v.is_nan() {
    Some("NaN".to_string())
  } else if v.is_infinite() {
    Some(if v > 0.0 { "Infinity" } else { "-Infinity" }.to_string())
  } else {
    None
  }
}

/// A double as `absl::StrAppend` writes one, which is as `%g` does: six significant digits.
fn six_digits(v: f64) -> String {
  if let Some(name) = named(v) {
    return name;
  }
  if v == 0.0 {
    return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
  }
  let scientific = format!("{v:.5e}");
  let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
  let exponent: i32 = exponent.parse().unwrap_or(0);
  let without_zeros = |s: &str| {
    if s.contains('.') {
      s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
      s.to_string()
    }
  };
  if (-4 .. 6).contains(&exponent) {
    return without_zeros(&format!("{v:.*}", (5 - exponent) as usize));
  }
  exponential(&without_zeros(mantissa), exponent)
}

/// A mantissa and a power of ten, as C writes them: the power with its sign and two digits at
/// least.
fn exponential(mantissa: &str, exponent: i32) -> String {
  let sign = if exponent < 0 { '-' } else { '+' };
  format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
}

/// `%f`, with six digits after the point unless a precision says otherwise.
fn fixed(v: f64, precision: Option<usize>) -> String {
  named(v).unwrap_or_else(|| format!("{v:.*}", precision.unwrap_or(6)))
}

/// `%e`, with six digits after the point unless a precision says otherwise.
fn scientific(v: f64, precision: Option<usize>) -> String {
  if let Some(name) = named(v) {
    return name;
  }
  let s = format!("{v:.*e}", precision.unwrap_or(6));
  let (mantissa, exponent) = s.split_once('e').unwrap_or((&s, "0"));
  exponential(mantissa, exponent.parse().unwrap_or(0))
}

/// The number `%f` and `%e` write: a number, or the name of a double that is none.
fn double(value: &Value) -> Option<f64> {
  Some(match value {
    Value::Double(v) => *v,
    Value::Int(v) => *v as f64,
    Value::Uint(v) => *v as f64,
    Value::String(s) => match s.as_ref() {
      "NaN" => f64::NAN,
      "Infinity" => f64::INFINITY,
      "-Infinity" => f64::NEG_INFINITY,
      _ => return None,
    },
    _ => return None,
  })
}

/// An integer's magnitude and whether it is negative.
fn integer(value: &Value) -> Option<(u64, bool)> {
  match value {
    Value::Int(v) => Some((v.unsigned_abs(), *v < 0)),
    Value::Uint(v) => Some((*v, false)),
    _ => None,
  }
}

fn signed(negative: bool, digits: String) -> String {
  if negative {
    format!("-{digits}")
  } else {
    digits
  }
}

/// `%b`, of an integer or a bool.
fn binary(value: &Value) -> Option<String> {
  if let Value::Bool(b) = value {
    return Some(if *b { "1" } else { "0" }.to_string());
  }
  let (v, negative) = integer(value)?;
  Some(signed(negative, format!("{v:b}")))
}

/// `%x`, of an integer, or of the bytes of a string or of bytes.
fn hex(value: &Value) -> Option<String> {
  let bytes = match value {
    Value::String(s) => s.as_bytes(),
    Value::Bytes(b) => b.as_ref(),
    _ => {
      let (v, negative) = integer(value)?;
      return Some(signed(negative, format!("{v:x}")));
    },
  };
  Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// `%o`, of an integer.
fn octal(value: &Value) -> Option<String> {
  let (v, negative) = integer(value)?;
  Some(signed(negative, format!("{v:o}")))
}
