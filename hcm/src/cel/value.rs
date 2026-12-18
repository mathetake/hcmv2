//! The values CEL expressions evaluate to, with the equality and the order that the runtime
//! Envoy evaluates them with, cel-cpp, gives them.

use super::attributes::Root;
use crate::headers::HeaderMap;
use crate::metadata::Metadata;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Value as StructValue};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::rc::Rc;

/// Why an expression has no value. An error is a value: `false && error` is `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
  /// A function has no overload for the types of its arguments.
  NoSuchOverload,
  /// A map has no such key, or a list no such index.
  NoSuchKey,
  /// What a field is selected of has no fields.
  NoSuchField,
  /// An identifier names nothing.
  NoSuchAttribute,
  Overflow,
  DivideByZero,
  /// A conversion's argument is not what it converts, such as `int('a')`.
  Invalid,
}

/// Nanoseconds: of a duration, or of a timestamp since the epoch.
pub type Nanos = i128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
  Null,
  Bool,
  Int,
  Uint,
  Double,
  String,
  Bytes,
  Duration,
  Timestamp,
  List,
  Map,
  Message,
  Type,
}

#[derive(Debug, Clone)]
pub enum Value<'a> {
  Null,
  Bool(bool),
  Int(i64),
  Uint(u64),
  Double(f64),
  String(Cow<'a, str>),
  Bytes(Cow<'a, [u8]>),
  Duration(Nanos),
  Timestamp(Nanos),
  List(Rc<[Value<'a>]>),
  Map(Map<'a>),
  /// The stream's dynamic metadata, an `envoy.config.core.v3.Metadata`.
  Metadata(&'a Metadata),
  Type(Type),
  Error(Error),
}

#[derive(Debug, Clone)]
pub enum Map<'a> {
  /// What a map literal makes.
  Entries(Rc<[(Value<'a>, Value<'a>)]>),
  /// One of the stream's sets of attributes, such as `request`.
  Attributes(Root),
  /// A header map, which a message may not have, and whether it is the request's headers.
  Headers(Option<&'a HeaderMap>, bool),
  /// `filter_metadata` of the metadata: a `Struct` for each namespace.
  FilterMetadata(&'a Metadata),
  Struct(&'a Struct),
}

impl Type {
  /// The type that an identifier names.
  pub fn named(name: &str) -> Option<Self> {
    Some(match name {
      "null_type" => Self::Null,
      "bool" => Self::Bool,
      "int" => Self::Int,
      "uint" => Self::Uint,
      "double" => Self::Double,
      "string" => Self::String,
      "bytes" => Self::Bytes,
      "list" => Self::List,
      "map" => Self::Map,
      "type" => Self::Type,
      _ => return None,
    })
  }
}

impl<'a> Value<'a> {
  pub fn str(s: &'a str) -> Self {
    Self::String(Cow::Borrowed(s))
  }

  /// A string that a header or another part of a message is, which may be no UTF-8.
  pub fn text(bytes: &'a [u8]) -> Self {
    Self::String(String::from_utf8_lossy(bytes))
  }

  pub fn kind(&self) -> Option<Type> {
    Some(match self {
      Self::Null => Type::Null,
      Self::Bool(_) => Type::Bool,
      Self::Int(_) => Type::Int,
      Self::Uint(_) => Type::Uint,
      Self::Double(_) => Type::Double,
      Self::String(_) => Type::String,
      Self::Bytes(_) => Type::Bytes,
      Self::Duration(_) => Type::Duration,
      Self::Timestamp(_) => Type::Timestamp,
      Self::List(_) => Type::List,
      Self::Map(_) => Type::Map,
      Self::Metadata(_) => Type::Message,
      Self::Type(_) => Type::Type,
      Self::Error(_) => return None,
    })
  }

  /// A `google.protobuf.Value` as CEL reads it: a number is a double, a struct a map.
  pub fn of_struct_value(v: &'a StructValue) -> Self {
    match &v.kind {
      Some(Kind::NumberValue(n)) => Self::Double(*n),
      Some(Kind::StringValue(s)) => Self::str(s),
      Some(Kind::BoolValue(b)) => Self::Bool(*b),
      Some(Kind::StructValue(s)) => Self::Map(Map::Struct(s)),
      Some(Kind::ListValue(l)) => Self::List(l.values.iter().map(Self::of_struct_value).collect()),
      _ => Self::Null,
    }
  }

  /// Whether two keys of a map are one key: of the same type and the same value.
  pub fn same_key(&self, other: &Self) -> bool {
    match (self, other) {
      (Self::Bool(a), Self::Bool(b)) => a == b,
      (Self::Int(a), Self::Int(b)) => a == b,
      (Self::Uint(a), Self::Uint(b)) => a == b,
      (Self::String(a), Self::String(b)) => a == b,
      _ => false,
    }
  }

  /// The number this is, if it is one.
  fn number(&self) -> Option<Number> {
    match self {
      Self::Int(v) => Some(Number::Int(*v)),
      Self::Uint(v) => Some(Number::Uint(*v)),
      Self::Double(v) => Some(Number::Double(*v)),
      _ => None,
    }
  }

  /// `_==_`: numbers are equal across their types, and values of different types are not
  /// equal. `None` if the values cannot be compared.
  pub fn equals(&self, other: &Self, attributes: &dyn Attributes<'a>) -> Option<bool> {
    if let (Some(a), Some(b)) = (self.number(), other.number()) {
      return Some(a.compare(b) == Some(Ordering::Equal));
    }
    Some(match (self, other) {
      (Self::Null, Self::Null) => true,
      (Self::Bool(a), Self::Bool(b)) => a == b,
      (Self::String(a), Self::String(b)) => a == b,
      (Self::Bytes(a), Self::Bytes(b)) => a == b,
      (Self::Duration(a), Self::Duration(b)) => a == b,
      (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
      (Self::Type(a), Self::Type(b)) => a == b,
      (Self::Metadata(a), Self::Metadata(b)) => a == b,
      (Self::List(a), Self::List(b)) => {
        if a.len() != b.len() {
          return Some(false);
        }
        for (x, y) in a.iter().zip(b.iter()) {
          if !x.equals(y, attributes)? {
            return Some(false);
          }
        }
        true
      },
      (Self::Map(a), Self::Map(b)) => {
        // The maps of attributes say they have no size, and so equal any map without entries.
        if a.size() != b.size() {
          return Some(false);
        }
        if a.size() == 0 {
          return Some(true);
        }
        for key in &a.keys()? {
          let (Some(x), Some(y)) = (a.get(key, attributes), b.get(key, attributes)) else {
            return Some(false);
          };
          if !x.equals(&y, attributes)? {
            return Some(false);
          }
        }
        true
      },
      _ => false,
    })
  }

  /// The order of two values of a type that has one, or of two numbers.
  pub fn compare(&self, other: &Self) -> Result<Option<Ordering>, Error> {
    if let (Some(a), Some(b)) = (self.number(), other.number()) {
      return Ok(a.compare(b));
    }
    Ok(Some(match (self, other) {
      (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
      (Self::String(a), Self::String(b)) => a.as_bytes().cmp(b.as_bytes()),
      (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
      (Self::Duration(a), Self::Duration(b)) => a.cmp(b),
      (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
      _ => return Err(Error::NoSuchOverload),
    }))
  }
}

/// A number of any of the three types, which compare by what they are worth.
#[derive(Debug, Clone, Copy)]
enum Number {
  Int(i64),
  Uint(u64),
  Double(f64),
}

impl Number {
  /// `None` if either is not a number (NaN), which is neither equal to nor in order with any.
  fn compare(self, other: Self) -> Option<Ordering> {
    match (self, other) {
      (Self::Int(a), Self::Int(b)) => Some(a.cmp(&b)),
      (Self::Uint(a), Self::Uint(b)) => Some(a.cmp(&b)),
      (Self::Double(a), Self::Double(b)) => a.partial_cmp(&b),
      (Self::Int(a), Self::Uint(b)) => Some(i128::from(a).cmp(&i128::from(b))),
      (Self::Uint(a), Self::Int(b)) => Some(i128::from(a).cmp(&i128::from(b))),
      (Self::Double(a), Self::Int(b)) => double_and_int(a, b),
      (Self::Double(a), Self::Uint(b)) => double_and_uint(a, b),
      (Self::Int(a), Self::Double(b)) => double_and_int(b, a).map(Ordering::reverse),
      (Self::Uint(a), Self::Double(b)) => double_and_uint(b, a).map(Ordering::reverse),
    }
  }
}

const TWO_TO_63: f64 = 9_223_372_036_854_775_808.0;

/// The order of a double and an integer: beyond the integers' bounds the double is the greater
/// or the lesser; within them, the integer is compared as the double nearest to it, which is
/// what cel-cpp does.
fn double_and_int(a: f64, b: i64) -> Option<Ordering> {
  if a > TWO_TO_63 {
    Some(Ordering::Greater)
  } else if a < -TWO_TO_63 {
    Some(Ordering::Less)
  } else {
    a.partial_cmp(&(b as f64))
  }
}

fn double_and_uint(a: f64, b: u64) -> Option<Ordering> {
  if a > 2.0 * TWO_TO_63 {
    Some(Ordering::Greater)
  } else if a < 0.0 {
    Some(Ordering::Less)
  } else {
    a.partial_cmp(&(b as f64))
  }
}

/// What the maps of attributes need of the stream to look a key up.
pub trait Attributes<'a> {
  /// The attribute `key` of `root`, if the stream has it.
  fn attribute(&self, root: Root, key: &str) -> Option<Value<'a>>;

  /// The stream's dynamic metadata.
  fn metadata(&self) -> Option<&'a Metadata>;

  /// Whether the stream has the set of attributes at all.
  fn has(&self, root: Root) -> bool;
}

impl<'a> Map<'a> {
  /// The value of `key`, if the map has the key.
  pub fn get(&self, key: &Value<'a>, attributes: &dyn Attributes<'a>) -> Option<Value<'a>> {
    match self {
      Self::Entries(entries) => {
        let same = entries.iter().find(|(k, _)| k.same_key(key));
        let found = same.or_else(|| {
          let equal = |k: &Value<'a>| k.equals(key, attributes) == Some(true);
          entries.iter().find(|(k, _)| equal(k))
        });
        found.map(|(_, v)| v.clone())
      },
      Self::Attributes(root) => match key {
        Value::String(key) => attributes.attribute(*root, key),
        _ => None,
      },
      Self::Headers(headers, request) => {
        let (Some(headers), Value::String(key)) = (headers, key) else {
          return None;
        };
        if !crate::format::header_name_is_valid(key) {
          return None;
        }
        let mut key = key.to_ascii_lowercase();
        // Envoy's request headers give the authority for the name `host`.
        if *request && key == "host" {
          key = ":authority".to_string();
        }
        let values = headers.get_all_inline(key.as_bytes());
        Some(match values.as_slice() {
          [] => return None,
          [value] => Value::text(value),
          // `getAllOfHeaderAsString`: the values of a header that is repeated, joined.
          values => {
            let joined = values.join(&b","[..]);
            Value::String(Cow::Owned(String::from_utf8_lossy(&joined).into_owned()))
          },
        })
      },
      Self::FilterMetadata(metadata) => match key {
        Value::String(key) => metadata
          .filter_metadata
          .get(key.as_ref())
          .map(|s| Value::Map(Map::Struct(s))),
        _ => None,
      },
      Self::Struct(s) => match key {
        Value::String(key) => s.fields.get(key.as_ref()).map(Value::of_struct_value),
        _ => None,
      },
    }
  }

  pub fn size(&self) -> usize {
    match self {
      Self::Entries(entries) => entries.len(),
      // The maps of attributes do not say how many they have.
      Self::Attributes(_) => 0,
      Self::Headers(headers, _) => headers.map_or(0, distinct_names),
      Self::FilterMetadata(metadata) => metadata.filter_metadata.len(),
      Self::Struct(s) => s.fields.len(),
    }
  }

  /// The keys, of a map that can list them.
  pub(super) fn keys(&self) -> Option<Vec<Value<'a>>> {
    Some(match self {
      Self::Entries(entries) => entries.iter().map(|(k, _)| k.clone()).collect(),
      Self::Attributes(_) => return None,
      Self::Headers(headers, _) => {
        let mut names: Vec<&[u8]> =
          headers.map_or_else(Vec::new, |h| h.iter().map(|(k, _)| k).collect());
        names.sort_unstable();
        names.dedup();
        names.into_iter().map(Value::text).collect()
      },
      Self::FilterMetadata(metadata) => {
        let names = metadata.filter_metadata.keys();
        names.map(|k| Value::str(k)).collect()
      },
      Self::Struct(s) => s.fields.keys().map(|k| Value::str(k)).collect(),
    })
  }
}

/// How many names the headers have, one that is repeated counted once.
fn distinct_names(headers: &HeaderMap) -> usize {
  let mut names: Vec<&[u8]> = headers.iter().map(|(k, _)| k).collect();
  names.sort_unstable();
  names.dedup();
  names.len()
}
