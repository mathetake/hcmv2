//! JSON requests made gRPC messages: proto-converter's `ProtoStreamObjectWriter`, and
//! grpc-httpjson-transcoding's `RequestWeaver`, `PrefixWriter`, `RequestMessageTranslator`,
//! `RequestStreamTranslator` and `JsonRequestTranslator` around it.

use super::descriptor::{Field, Kind, Pool};
use super::json::{parse_double, JsonStreamParser, ObjectWriter, Piece};
use super::response::simple_dtoa;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

pub fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
  while v >= 0x80 {
    buf.push((v as u8) | 0x80);
    v >>= 7;
  }
  buf.push(v as u8);
}

pub fn put_tag(buf: &mut Vec<u8>, number: u32, wire: u8) {
  put_varint(buf, (u64::from(number) << 3) | u64::from(wire));
}

pub fn put_bytes(buf: &mut Vec<u8>, number: u32, bytes: &[u8]) {
  put_tag(buf, number, 2);
  put_varint(buf, bytes.len() as u64);
  buf.extend_from_slice(bytes);
}

/// A gRPC frame of `message`.
pub fn frame(message: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(message.len() + 5);
  out.push(0);
  out.extend_from_slice(&(message.len() as u32).to_be_bytes());
  out.extend_from_slice(message);
  out
}

/// `DataPiece::ValueAsStringOrDefault`.
fn piece_string(p: &Piece) -> String {
  match p {
    Piece::Int(i) => i.to_string(),
    Piece::Uint(u) => u.to_string(),
    Piece::Double(d) => double_string(*d),
    Piece::Bool(b) => b.to_string(),
    Piece::Str(s) => format!("\"{s}\""),
    Piece::Null => "null".to_string(),
  }
}

fn double_string(d: f64) -> String {
  if d == f64::INFINITY {
    "Infinity".to_string()
  } else if d == f64::NEG_INFINITY {
    "-Infinity".to_string()
  } else if d.is_nan() {
    "NaN".to_string()
  } else {
    simple_dtoa(d)
  }
}

/// `StringToNumber`: a string with a space at either end is not a number.
fn string_number<T>(s: &str, parse: impl Fn(&str) -> Option<T>) -> Result<T, String> {
  if s.starts_with(' ') || s.ends_with(' ') {
    return Err(format!("\"{s}\""));
  }
  parse(s).ok_or_else(|| format!("\"{s}\""))
}

fn parse_int<T: std::str::FromStr>(s: &str) -> Option<T> {
  s.strip_prefix('+')
    .unwrap_or(s)
    .parse()
    .ok()
    .filter(|_| !s.starts_with("+-"))
}

fn to_i64_range(p: &Piece, min: i64, max: i64) -> Result<i64, String> {
  let v = match p {
    Piece::Int(i) => i128::from(*i),
    Piece::Uint(u) => i128::from(*u),
    Piece::Double(d) => {
      if d.fract() != 0.0 || !d.is_finite() || *d < min as f64 || *d > max as f64 {
        return Err(double_string(*d));
      }
      *d as i128
    },
    Piece::Str(s) => i128::from(string_number(s, parse_int::<i64>)?),
    _ => return Err(piece_string(p)),
  };
  if v < i128::from(min) || v > i128::from(max) {
    return Err(piece_string(p));
  }
  Ok(v as i64)
}

fn to_u64(p: &Piece) -> Result<u64, String> {
  match p {
    Piece::Int(i) => u64::try_from(*i).map_err(|_| piece_string(p)),
    Piece::Uint(u) => Ok(*u),
    Piece::Double(d) => {
      if d.fract() != 0.0 || !d.is_finite() || *d < 0.0 || *d >= 18446744073709551616.0 {
        return Err(double_string(*d));
      }
      Ok(*d as u64)
    },
    Piece::Str(s) => string_number(s, parse_int::<u64>),
    _ => Err(piece_string(p)),
  }
}

fn to_u32(p: &Piece) -> Result<u32, String> {
  let v = to_u64(p)?;
  u32::try_from(v).map_err(|_| piece_string(p))
}

fn to_double(p: &Piece) -> Result<f64, String> {
  match p {
    Piece::Int(i) => Ok(*i as f64),
    Piece::Uint(u) => Ok(*u as f64),
    Piece::Double(d) => Ok(*d),
    Piece::Str(s) => match s.as_str() {
      "Infinity" => Ok(f64::INFINITY),
      "-Infinity" => Ok(f64::NEG_INFINITY),
      "NaN" => Ok(f64::NAN),
      _ => {
        let d = string_number(s, parse_double)?;
        if d.is_finite() {
          Ok(d)
        } else {
          Err(format!("\"{s}\""))
        }
      },
    },
    _ => Err(piece_string(p)),
  }
}

fn to_float(p: &Piece) -> Result<f32, String> {
  match p {
    Piece::Double(d) => {
      if d.is_nan() || !d.is_finite() {
        return Ok(*d as f32);
      }
      if d.abs() > f64::from(f32::MAX) {
        let half = d * 0.5;
        if half.abs() < f64::from(f32::MAX) {
          let h = half as f32;
          if h.abs() <= f32::MAX * 0.5 {
            return Ok(h + h);
          }
        }
        return Err(double_string(*d));
      }
      Ok(*d as f32)
    },
    Piece::Str(s) => match s.as_str() {
      "Infinity" => Ok(f32::INFINITY),
      "-Infinity" => Ok(f32::NEG_INFINITY),
      "NaN" => Ok(f32::NAN),
      _ => string_number(s, |t| parse_double(t).map(|d| d as f32)),
    },
    _ => to_double(p).map(|d| d as f32),
  }
}

fn to_bool(p: &Piece) -> Result<bool, String> {
  match p {
    Piece::Bool(b) => Ok(*b),
    Piece::Str(s) => string_number(s, |t| match t.to_ascii_lowercase().as_str() {
      "true" | "t" | "yes" | "y" | "1" => Some(true),
      "false" | "f" | "no" | "n" | "0" => Some(false),
      _ => None,
    }),
    _ => Err(piece_string(p)),
  }
}

/// `DataPiece::DecodeBase64`: web-safe or standard base64, its padding optional.
fn decode_base64(s: &str) -> Option<Vec<u8>> {
  use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
  use base64::engine::DecodePaddingMode;
  use base64::Engine;
  let config = GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
  let url = GeneralPurpose::new(&base64::alphabet::URL_SAFE, config);
  let standard = GeneralPurpose::new(&base64::alphabet::STANDARD, config);
  url.decode(s).or_else(|_| standard.decode(s)).ok()
}

const WRAPPERS: [&str; 9] = [
  "google.protobuf.DoubleValue",
  "google.protobuf.FloatValue",
  "google.protobuf.Int64Value",
  "google.protobuf.UInt64Value",
  "google.protobuf.Int32Value",
  "google.protobuf.UInt32Value",
  "google.protobuf.BoolValue",
  "google.protobuf.StringValue",
  "google.protobuf.BytesValue",
];

/// The JSON of a value that is written as a whole once it ends: a `Struct`, `Value`,
/// `ListValue` or `Any`.
#[derive(Debug, Clone)]
enum Json {
  Object(Vec<(String, Json)>),
  List(Vec<Json>),
  Scalar(Piece),
}

#[derive(Debug)]
struct Capture {
  /// The field it is written to; none for the root message.
  field: Option<Field>,
  ty: usize,
  stack: Vec<(String, Json)>,
}

#[derive(Debug)]
enum Frame {
  Message {
    ty: usize,
    buf: Vec<u8>,
    field: Option<Field>,
    oneofs: Vec<i32>,
    /// Map entries that close with their value.
    closes_parent: bool,
    /// The numbers of the proto2 `required` fields not set yet.
    required: Vec<u32>,
  },
  List {
    field: Field,
    children: usize,
  },
  Map {
    field: Field,
    keys: HashSet<String>,
    children: usize,
  },
}

/// `ProtoStreamObjectWriter` with `ignore_unknown_fields`: a message of the request's type from
/// the events of its JSON.
pub struct ProtoWriter {
  pool: Arc<Pool>,
  root: usize,
  frames: Vec<Frame>,
  capture: Option<Capture>,
  invalid_depth: usize,
  proto3: bool,
  case_insensitive_enums: bool,
  /// Unknown fields are errors, as without `ignore_unknown_fields`.
  pub strict: bool,
  /// Whether an unknown field was found while `strict`.
  pub unknown_field: bool,
  pub status: Option<String>,
  pub done: bool,
  pub output: Vec<u8>,
}

impl ProtoWriter {
  pub fn new(pool: Arc<Pool>, root: usize, case_insensitive_enums: bool) -> Self {
    let proto3 = pool.messages[root].proto3;
    ProtoWriter {
      pool,
      root,
      frames: Vec::new(),
      capture: None,
      invalid_depth: 0,
      proto3,
      case_insensitive_enums,
      strict: false,
      unknown_field: false,
      status: None,
      done: false,
      output: Vec::new(),
    }
  }

  fn type_name(&self, ty: usize) -> &str {
    &self.pool.messages[ty].full_name
  }

  fn special(&self, ty: usize) -> bool {
    matches!(
      self.type_name(ty),
      "google.protobuf.Struct"
        | "google.protobuf.Value"
        | "google.protobuf.ListValue"
        | "google.protobuf.Any"
    )
  }

  /// `ProtoElement::ToString` of the frames, with `extra` as the field of a value being written.
  fn location(&self, extra: Option<&Field>) -> String {
    let mut loc = String::new();
    let mut prev: Option<&Field> = None;
    let push_name = |loc: &mut String, name: &str| {
      if !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        if !loc.is_empty() {
          loc.push('.');
        }
        loc.push_str(name);
      } else {
        loc.push_str(&format!("[\"{name}\"]"));
      }
    };
    for f in &self.frames {
      match f {
        Frame::Message {
          field: Some(field), ..
        } => {
          if !(field.repeated && prev.is_some_and(|p| p.number == field.number)) {
            push_name(&mut loc, &field.name);
          }
          prev = Some(field);
        },
        Frame::Message { field: None, .. } => prev = None,
        Frame::List { field, children }
        | Frame::Map {
          field, children, ..
        } => {
          push_name(&mut loc, &field.name);
          if *children > 0 {
            loc.push_str(&format!("[{}]", children - 1));
          }
          prev = Some(field);
        },
      }
    }
    if let Some(field) = extra {
      if !(field.repeated && prev.is_some_and(|p| p.number == field.number)) {
        push_name(&mut loc, &field.name);
      }
    }
    loc
  }

  fn invalid_name(&mut self, message: &str) {
    self.status = Some(format!("{}: {message}", self.location(None)));
  }

  fn invalid_value(&mut self, field: Option<&Field>, type_name: &str, value: &str) {
    self.status = Some(format!(
      "{}: invalid value {value} for type {type_name}",
      self.location(field)
    ));
  }

  /// The message being written, its type and the field the names below it may skip.
  fn current(&mut self) -> Option<(usize, Option<Field>)> {
    match self.frames.last()? {
      Frame::Message { ty, .. } => Some((*ty, None)),
      Frame::List { field, .. } => Some((usize::MAX, Some(field.clone()))),
      Frame::Map { field, .. } => Some((usize::MAX, Some(field.clone()))),
    }
  }

  /// `ProtoWriter::Lookup`: the field a name is for, in a list the list's own.
  fn lookup(&mut self, name: &str) -> Option<Field> {
    let (ty, list) = self.current()?;
    if let Some(field) = list {
      return Some(field);
    }
    if name.is_empty() {
      self.invalid_name("Proto fields must have a name.");
      return None;
    }
    let field = self.pool.messages[ty].find_field(name).cloned();
    if field.is_none() && self.strict {
      self.unknown_field = true;
      // `ProtoWriter::Lookup` without `ignore_unknown_fields`.
      self.invalid_name("Cannot find field.");
    }
    field
  }

  /// `ProtoWriter::ValidOneof`.
  fn valid_oneof(&mut self, field: &Field, name: &str) -> bool {
    let Some(index) = field.oneof else {
      return true;
    };
    let Some(Frame::Message { oneofs, ty, .. }) = self.frames.last_mut() else {
      return true;
    };
    if oneofs.contains(&index) {
      let oneof = self.pool.messages[*ty]
        .oneofs
        .get(index as usize)
        .cloned()
        .unwrap_or_default();
      self.status = Some(format!(
        "{}: invalid value oneof field '{oneof}' is already set. Cannot set '{name}' for type \
         oneof",
        self.location(None)
      ));
      return false;
    }
    oneofs.push(index);
    true
  }

  /// The message frame below lists and maps, which their values are written to.
  fn message_buf(&mut self) -> &mut Vec<u8> {
    for f in self.frames.iter_mut().rev() {
      if let Frame::Message { buf, .. } = f {
        return buf;
      }
    }
    unreachable!("a list or map frame is always above a message frame")
  }

  fn count_child(&mut self) {
    if let Some(Frame::List { children, .. } | Frame::Map { children, .. }) = self.frames.last_mut()
    {
      *children += 1;
    }
  }

  fn push_message(&mut self, field: Field, ty: usize, closes_parent: bool) {
    self.count_child();
    self.register(&field);
    let required = self.required_fields(ty);
    self.frames.push(Frame::Message {
      ty,
      buf: Vec::new(),
      field: Some(field),
      oneofs: Vec::new(),
      closes_parent,
      required,
    });
  }

  /// `GetRequiredFields` of a proto2 message type.
  fn required_fields(&self, ty: usize) -> Vec<u32> {
    let t = &self.pool.messages[ty];
    if t.proto3 {
      return Vec::new();
    }
    t.fields
      .iter()
      .filter(|f| f.required)
      .map(|f| f.number)
      .collect()
  }

  /// `ProtoElement::RegisterField`: a field of the message on top is set.
  fn register(&mut self, field: &Field) {
    if field.repeated {
      return;
    }
    if let Some(Frame::Message { required, .. }) = self.frames.last_mut() {
      required.retain(|&n| n != field.number);
    }
  }

  /// Ends the frame on top, writing a message to the one below it, or the root to the output.
  fn pop(&mut self) {
    // `ProtoElement::pop`: each required field not set is reported, the last report standing.
    if let Some(Frame::Message { ty, required, .. }) = self.frames.last() {
      if !required.is_empty() {
        let location = self.location(None);
        let t = &self.pool.messages[*ty];
        for &n in required {
          let name = t.field_by_number(n).map_or("", |f| f.name.as_str());
          self.status = Some(format!("{location}: missing field {name}"));
        }
      }
    }
    if let Some(Frame::Message {
      buf,
      field,
      closes_parent,
      ..
    }) = self.frames.pop()
    {
      match field {
        Some(field) => {
          let parent = self.message_buf();
          put_bytes(parent, field.number, &buf);
        },
        None => {
          self.output = buf;
          self.done = true;
        },
      }
      if closes_parent {
        self.pop();
      }
    }
  }

  fn start_capture(&mut self, field: Option<Field>, ty: usize, json: Json) {
    if let Some(f) = &field {
      self.register(f);
    }
    self.capture = Some(Capture {
      field,
      ty,
      stack: vec![(String::new(), json)],
    });
  }

  /// Adds a captured value under `name` to the capture's innermost object or list.
  fn capture_value(&mut self, name: &str, value: Json) {
    let Some(c) = &mut self.capture else {
      return;
    };
    match c.stack.last_mut() {
      Some((_, Json::Object(entries))) => entries.push((name.to_string(), value)),
      Some((_, Json::List(items))) => items.push(value),
      _ => {},
    }
  }

  fn end_capture_level(&mut self) {
    let Some(c) = &mut self.capture else {
      return;
    };
    let Some((name, value)) = c.stack.pop() else {
      return;
    };
    if !c.stack.is_empty() {
      self.capture_value(&name, value);
      return;
    }
    let Some(c) = self.capture.take() else {
      return;
    };
    match self.encode_special(c.ty, &value) {
      Ok(bytes) => match c.field {
        Some(field) => {
          self.count_child();
          put_bytes(self.message_buf(), field.number, &bytes);
        },
        None => {
          self.output = bytes;
          self.done = true;
        },
      },
      Err(e) => {
        let field = c.field;
        let type_name = match self.type_name(c.ty) {
          // `AnyWriter` reports what is wrong with an `Any` as a value of the type `Any`.
          "google.protobuf.Any" => "Any".to_string(),
          name => format!("type.googleapis.com/{name}"),
        };
        self.invalid_value(field.as_ref(), &type_name, &e);
      },
    }
  }

  /// A `Struct`, `Value`, `ListValue` or `Any` of its JSON.
  fn encode_special(&self, ty: usize, json: &Json) -> Result<Vec<u8>, String> {
    let name = self.type_name(ty).to_string();
    match name.as_str() {
      "google.protobuf.Value" => Ok(self.encode_value(json)?),
      "google.protobuf.Struct" => match json {
        Json::Object(entries) => self.encode_struct(entries),
        _ => Err("expected an object".to_string()),
      },
      "google.protobuf.ListValue" => match json {
        Json::List(items) => {
          let mut out = Vec::new();
          for item in items {
            put_bytes(&mut out, 1, &self.encode_value(item)?);
          }
          Ok(out)
        },
        _ => Err("expected a list".to_string()),
      },
      "google.protobuf.Any" => self.encode_any(json),
      _ => Err(String::new()),
    }
  }

  fn encode_struct(&self, entries: &[(String, Json)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (k, v) in entries {
      if !seen.insert(k.clone()) {
        return Err(format!("Repeated map key: '{k}' is already set."));
      }
      let mut entry = Vec::new();
      put_bytes(&mut entry, 1, k.as_bytes());
      put_bytes(&mut entry, 2, &self.encode_value(v)?);
      put_bytes(&mut out, 1, &entry);
    }
    Ok(out)
  }

  fn encode_value(&self, json: &Json) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match json {
      Json::Object(entries) => put_bytes(&mut out, 5, &self.encode_struct(entries)?),
      Json::List(items) => {
        let mut list = Vec::new();
        for item in items {
          put_bytes(&mut list, 1, &self.encode_value(item)?);
        }
        put_bytes(&mut out, 6, &list);
      },
      Json::Scalar(Piece::Null) => {
        put_tag(&mut out, 1, 0);
        put_varint(&mut out, 0);
      },
      Json::Scalar(Piece::Bool(b)) => {
        put_tag(&mut out, 4, 0);
        put_varint(&mut out, u64::from(*b));
      },
      Json::Scalar(Piece::Str(s)) => put_bytes(&mut out, 3, s.as_bytes()),
      Json::Scalar(p) => {
        let d = to_double(p)?;
        put_tag(&mut out, 2, 1);
        out.extend_from_slice(&d.to_le_bytes());
      },
    }
    Ok(out)
  }

  fn encode_any(&self, json: &Json) -> Result<Vec<u8>, String> {
    let Json::Object(entries) = json else {
      return Err("Expect a JSON object.".to_string());
    };
    if entries.is_empty() {
      return Ok(Vec::new());
    }
    let Some(type_url) = entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
      ("@type", Json::Scalar(Piece::Str(s))) => Some(s.clone()),
      _ => None,
    }) else {
      return Err(format!(
        "Missing @type for any field in {}",
        self.type_name(self.root)
      ));
    };
    let Some(slash) = type_url.rfind('/') else {
      return Err(format!(
        "Invalid type URL, type URLs must be of the form 'type.googleapis.com/<typename>', got: \
         {type_url}"
      ));
    };
    let Some(ty) = self.pool.message_named(&type_url[slash + 1 ..]) else {
      return Err(format!(
        "Invalid type URL, unknown type: {}",
        &type_url[slash + 1 ..]
      ));
    };
    let rest: Vec<(String, Json)> = entries
      .iter()
      .filter(|(k, _)| k != "@type")
      .cloned()
      .collect();
    let well_known = self.type_name(ty).starts_with("google.protobuf.") && self.is_well_known(ty);
    let mut w = ProtoWriter::new(self.pool.clone(), ty, self.case_insensitive_enums);
    if well_known {
      let value = rest.into_iter().find(|(k, _)| k == "value").map(|(_, v)| v);
      if self.special(ty) {
        w.output = match value {
          Some(v) => self.encode_special(ty, &v)?,
          None => Vec::new(),
        };
      } else if let Some(Json::Scalar(p)) = &value {
        // A timestamp, duration or field mask is its JSON string, and a wrapper its value.
        w.output = match self.render_well_known(ty, self.type_name(ty), p) {
          Some(r) => r?,
          None => Vec::new(),
        };
      } else {
        w.start_object("");
        if let Some(v) = value {
          replay(&mut w, "value", &v);
        }
        w.end_object();
      }
    } else {
      replay(&mut w, "", &Json::Object(rest));
    }
    if let Some(e) = w.status {
      return Err(e);
    }
    let mut out = Vec::new();
    put_bytes(&mut out, 1, type_url.as_bytes());
    put_bytes(&mut out, 2, &w.output);
    Ok(out)
  }

  fn is_well_known(&self, ty: usize) -> bool {
    let name = self.type_name(ty);
    self.special(ty)
      || WRAPPERS.contains(&name)
      || matches!(
        name,
        "google.protobuf.Timestamp" | "google.protobuf.Duration" | "google.protobuf.FieldMask"
      )
  }

  /// A scalar into the field of the message on top.
  fn render_field(&mut self, field: &Field, value: Piece) {
    if let Some(m) = field.kind.message() {
      let name = self.type_name(m).to_string();
      if value == Piece::Null && name != "google.protobuf.Value" {
        return;
      }
      self.register(field);
      let bytes = match self.render_well_known(m, &name, &value) {
        Some(Ok(bytes)) => bytes,
        Some(Err(e)) => {
          self.invalid_value(
            Some(field),
            &format!("type.googleapis.com/{name}"),
            &format!("Field '{}', {e}", field.name),
          );
          return;
        },
        None => {
          self.invalid_value(
            Some(field),
            &format!("type.googleapis.com/{name}"),
            &piece_string(&value),
          );
          return;
        },
      };
      self.count_child();
      put_bytes(self.message_buf(), field.number, &bytes);
      return;
    }
    if value == Piece::Null {
      return;
    }
    self.register(field);
    let mut out = Vec::new();
    match self.encode_scalar(field, &value, &mut out) {
      Ok(()) => {
        if !self.proto3 {
          self.count_child();
        }
        self.message_buf().extend_from_slice(&out);
      },
      Err(e) => {
        if self.proto3 {
          self.count_child();
        }
        let type_name = match field.kind {
          Kind::Enum(e) => format!("type.googleapis.com/{}", self.pool.enums[e].full_name),
          k => k.name().to_string(),
        };
        self.invalid_value(Some(field), &type_name, &e);
      },
    }
  }

  /// The bytes of a well-known message type a scalar renders as, if it has a renderer.
  fn render_well_known(
    &self,
    ty: usize,
    name: &str,
    value: &Piece,
  ) -> Option<Result<Vec<u8>, String>> {
    let mut out = Vec::new();
    let result = match name {
      "google.protobuf.Timestamp" => timestamp(value).map(|(s, n)| {
        put_tag(&mut out, 1, 0);
        put_varint(&mut out, s as u64);
        put_tag(&mut out, 2, 0);
        put_varint(&mut out, i64::from(n) as u64);
      }),
      "google.protobuf.Duration" => duration(value).map(|(s, n)| {
        put_tag(&mut out, 1, 0);
        put_varint(&mut out, s as u64);
        put_tag(&mut out, 2, 0);
        put_varint(&mut out, i64::from(n) as u64);
      }),
      "google.protobuf.FieldMask" => field_mask(value).map(|paths| {
        for p in paths {
          put_bytes(&mut out, 1, p.as_bytes());
        }
      }),
      "google.protobuf.Value" => match value {
        Piece::Str(_) | Piece::Bool(_) | Piece::Null => self
          .encode_value(&Json::Scalar(value.clone()))
          .map(|b| out = b),
        _ => match to_double(value) {
          Ok(d) => {
            put_tag(&mut out, 2, 1);
            out.extend_from_slice(&d.to_le_bytes());
            Ok(())
          },
          Err(e) => Err(e),
        },
      },
      _ if WRAPPERS.contains(&name) => {
        let field = self.pool.messages[ty].field_by_number(1)?.clone();
        self.encode_scalar(&field, value, &mut out)
      },
      _ => return None,
    };
    Some(result.map(|()| out))
  }

  fn encode_scalar(&self, field: &Field, p: &Piece, out: &mut Vec<u8>) -> Result<(), String> {
    let n = field.number;
    match field.kind {
      Kind::Int32 => {
        let v = to_i64_range(p, i64::from(i32::MIN), i64::from(i32::MAX))?;
        put_tag(out, n, 0);
        put_varint(out, v as u64);
      },
      Kind::Sint32 => {
        let v = to_i64_range(p, i64::from(i32::MIN), i64::from(i32::MAX))? as i32;
        put_tag(out, n, 0);
        put_varint(out, u64::from(((v << 1) ^ (v >> 31)) as u32));
      },
      Kind::Sfixed32 => {
        let v = to_i64_range(p, i64::from(i32::MIN), i64::from(i32::MAX))? as i32;
        put_tag(out, n, 5);
        out.extend_from_slice(&v.to_le_bytes());
      },
      Kind::Int64 => {
        let v = to_i64_range(p, i64::MIN, i64::MAX)?;
        put_tag(out, n, 0);
        put_varint(out, v as u64);
      },
      Kind::Sint64 => {
        let v = to_i64_range(p, i64::MIN, i64::MAX)?;
        put_tag(out, n, 0);
        put_varint(out, ((v << 1) ^ (v >> 63)) as u64);
      },
      Kind::Sfixed64 => {
        let v = to_i64_range(p, i64::MIN, i64::MAX)?;
        put_tag(out, n, 1);
        out.extend_from_slice(&v.to_le_bytes());
      },
      Kind::Uint32 => {
        let v = to_u32(p)?;
        put_tag(out, n, 0);
        put_varint(out, u64::from(v));
      },
      Kind::Fixed32 => {
        let v = to_u32(p)?;
        put_tag(out, n, 5);
        out.extend_from_slice(&v.to_le_bytes());
      },
      Kind::Uint64 => {
        let v = to_u64(p)?;
        put_tag(out, n, 0);
        put_varint(out, v);
      },
      Kind::Fixed64 => {
        let v = to_u64(p)?;
        put_tag(out, n, 1);
        out.extend_from_slice(&v.to_le_bytes());
      },
      Kind::Double => {
        let v = to_double(p)?;
        put_tag(out, n, 1);
        out.extend_from_slice(&v.to_le_bytes());
      },
      Kind::Float => {
        let v = to_float(p)?;
        put_tag(out, n, 5);
        out.extend_from_slice(&v.to_le_bytes());
      },
      Kind::Bool => {
        let v = to_bool(p)?;
        put_tag(out, n, 0);
        put_varint(out, u64::from(v));
      },
      Kind::String => {
        let Piece::Str(s) = p else {
          return Err(piece_string(p));
        };
        put_bytes(out, n, s.as_bytes());
      },
      Kind::Bytes => {
        let Piece::Str(s) = p else {
          return Err(piece_string(p));
        };
        let v = decode_base64(s).ok_or_else(|| piece_string(p))?;
        put_bytes(out, n, &v);
      },
      Kind::Enum(e) => {
        let v = self.enum_value(e, p)?;
        put_tag(out, n, 0);
        put_varint(out, i64::from(v) as u64);
      },
      Kind::Message(_) | Kind::Group(_) => return Err(piece_string(p)),
    }
    Ok(())
  }

  /// `DataPiece::ToEnum`.
  fn enum_value(&self, e: usize, p: &Piece) -> Result<i32, String> {
    let ty = &self.pool.enums[e];
    let Piece::Str(s) = p else {
      return to_i64_range(p, i64::from(i32::MIN), i64::from(i32::MAX)).map(|v| v as i32);
    };
    if let Some(v) = ty.number_of(s) {
      return Ok(v);
    }
    if let Ok(i) = to_i64_range(p, i64::from(i32::MIN), i64::from(i32::MAX)) {
      if ty.name_of(i as i32).is_some() {
        return Ok(i as i32);
      }
    }
    if self.case_insensitive_enums {
      let normalized: String = s
        .chars()
        .map(|c| {
          if c == '-' {
            '_'
          } else {
            c.to_ascii_uppercase()
          }
        })
        .collect();
      if let Some(v) = ty.number_of(&normalized) {
        return Ok(v);
      }
    }
    Err(piece_string(p))
  }
}

/// `ProtoStreamObjectWriter::RenderTimestamp`.
fn timestamp(p: &Piece) -> Result<(i64, i32), String> {
  let Piece::Str(s) = p else {
    return Err(format!(
      "Invalid data type for timestamp, value is {}",
      piece_string(p)
    ));
  };
  let (value, offset) = if let Some(v) = s.strip_suffix('Z') {
    (v, 0)
  } else {
    let pos = s.rfind(['+', '-']).ok_or_else(timestamp_format)?;
    (
      &s[.. pos],
      timezone_offset(&s[pos ..]).ok_or_else(timestamp_format)?,
    )
  };
  let (secs, nanos) = value.split_once('.').unwrap_or((value, ""));
  let seconds = parse_datetime(secs).map_err(|e| format!("Invalid time format: {e}"))?;
  let nanos = parse_nanos(
    nanos,
    "Invalid time format, failed to parse nano seconds",
    "Timestamp value exceeds limits",
  )?;
  let seconds = seconds - offset;
  if !(-62135596800 ..= 253402300799).contains(&seconds) {
    return Err("Timestamp value exceeds limits".to_string());
  }
  Ok((seconds, nanos))
}

fn timestamp_format() -> String {
  "Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."
    .to_string()
}

/// `ParseTimezoneOffset`: `+hh:mm` or `-hh:mm`.
fn timezone_offset(s: &str) -> Option<i64> {
  let sign = if s.starts_with('-') { -1 } else { 1 };
  let (h, m) = s[1 ..].split_once(':')?;
  if h.len() != 2 || m.len() != 2 {
    return None;
  }
  let h: i64 = h.parse().ok()?;
  let m: i64 = m.parse().ok()?;
  if h > 23 || m > 59 {
    return None;
  }
  Some(sign * (h * 3600 + m * 60))
}

/// Seconds since the epoch of `YYYY-MM-DDTHH:MM:SS`, or what `absl::ParseTime` says is wrong: a
/// field outside the range of its format fails to parse, and a day past the end of its month is
/// out of range.
fn parse_datetime(s: &str) -> Result<i64, &'static str> {
  let fields = || -> Option<[i64; 6]> {
    let (date, time) = s.split_once('T')?;
    let mut d = date.splitn(3, '-');
    let mut t = time.splitn(3, ':');
    let next = |it: &mut std::str::SplitN<'_, char>| it.next()?.parse::<i64>().ok();
    Some([
      next(&mut d)?,
      next(&mut d)?,
      next(&mut d)?,
      next(&mut t)?,
      next(&mut t)?,
      next(&mut t)?,
    ])
  };
  let [year, month, day, hour, minute, second] = fields().ok_or("Failed to parse input")?;
  if !(1 ..= 12).contains(&month)
    || !(1 ..= 31).contains(&day)
    || !(0 ..= 23).contains(&hour)
    || !(0 ..= 59).contains(&minute)
    || !(0 ..= 60).contains(&second)
  {
    return Err("Failed to parse input");
  }
  let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
  let days_in = [
    31,
    if leap(year) { 29 } else { 28 },
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ];
  if day > days_in[(month - 1) as usize] {
    return Err("Out-of-range field");
  }
  let days = crate::cel::time::days_from_civil(year, month, day);
  Ok(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// `GetNanosFromStringPiece`.
fn parse_nanos(s: &str, parse_failure: &str, exceeded: &str) -> Result<i32, String> {
  let digits = s.trim_start_matches('0');
  let zeros = s.len() - digits.len();
  if digits.is_empty() {
    return Ok(0);
  }
  if !digits.bytes().all(|c| c.is_ascii_digit()) {
    return Err(parse_failure.to_string());
  }
  let value: i64 = digits.parse().map_err(|_| parse_failure.to_string())?;
  if value > 1_000_000_000 {
    return Err(exceeded.to_string());
  }
  let scale = zeros + digits.len();
  if scale > 9 {
    return Err(exceeded.to_string());
  }
  Ok((value * 10_i64.pow((9 - scale) as u32)) as i32)
}

/// `ProtoStreamObjectWriter::RenderDuration`.
fn duration(p: &Piece) -> Result<(i64, i32), String> {
  let Piece::Str(s) = p else {
    return Err(format!(
      "Invalid data type for duration, value is {}",
      piece_string(p)
    ));
  };
  let Some(value) = s.strip_suffix('s') else {
    return Err("Illegal duration format; duration must end with 's'".to_string());
  };
  let (sign, value) = match value.strip_prefix('-') {
    Some(v) => (-1, v),
    None => (1, value),
  };
  let (secs, nanos) = value.split_once('.').unwrap_or((value, ""));
  let seconds: u64 = parse_int(secs).ok_or("Invalid duration format, failed to parse seconds")?;
  let nanos = parse_nanos(
    nanos,
    "Invalid duration format, failed to parse nano seconds",
    "Duration value exceeds limits",
  )? * sign;
  let seconds = (seconds as i64).wrapping_mul(i64::from(sign));
  if !(-315576000000 ..= 315576000000).contains(&seconds) || nanos.abs() >= 1_000_000_000 {
    return Err("Duration value exceeds limits".to_string());
  }
  Ok((seconds, nanos))
}

/// `ProtoStreamObjectWriter::RenderFieldMask`: comma separated paths, in snake case.
fn field_mask(p: &Piece) -> Result<Vec<String>, String> {
  let Piece::Str(s) = p else {
    return Err(format!(
      "Invalid data type for field mask, value is {}",
      piece_string(p)
    ));
  };
  Ok(
    s.split(',')
      .filter(|p| !p.is_empty())
      .map(|path| {
        let mut out = String::new();
        for c in path.chars() {
          if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
          } else {
            out.push(c);
          }
        }
        out
      })
      .collect(),
  )
}

/// Tells a captured value to a writer again, under `name`.
fn replay(w: &mut dyn ObjectWriter, name: &str, json: &Json) {
  match json {
    Json::Object(entries) => {
      w.start_object(name);
      for (k, v) in entries {
        replay(w, k, v);
      }
      w.end_object();
    },
    Json::List(items) => {
      w.start_list(name);
      for item in items {
        replay(w, "", item);
      }
      w.end_list();
    },
    Json::Scalar(p) => w.render(name, p.clone()),
  }
}

impl ObjectWriter for ProtoWriter {
  fn start_object(&mut self, name: &str) {
    if self.invalid_depth > 0 {
      self.invalid_depth += 1;
      return;
    }
    if let Some(c) = &mut self.capture {
      c.stack.push((name.to_string(), Json::Object(Vec::new())));
      return;
    }
    if self.frames.is_empty() {
      if self.done {
        return;
      }
      if !name.is_empty() {
        self.invalid_name("Root element should not be named.");
      }
      if self.special(self.root) {
        self.start_capture(None, self.root, Json::Object(Vec::new()));
        return;
      }
      let required = self.required_fields(self.root);
      self.frames.push(Frame::Message {
        ty: self.root,
        buf: Vec::new(),
        field: None,
        oneofs: Vec::new(),
        closes_parent: false,
        required,
      });
      return;
    }
    if let Some(Frame::Map { field, keys, .. }) = self.frames.last_mut() {
      let field = field.clone();
      if !keys.insert(name.to_string()) {
        // `ProtoStreamObjectWriter::ValidMapKey`.
        self.invalid_name(&format!("Repeated map key: '{name}' is already set."));
        self.invalid_depth += 1;
        return;
      }
      let Some(entry) = field.kind.message() else {
        self.invalid_depth += 1;
        return;
      };
      let (key_field, value_field) = {
        let t = &self.pool.messages[entry];
        (t.field_by_number(1).cloned(), t.field_by_number(2).cloned())
      };
      self.push_message(field, entry, false);
      if let Some(k) = key_field {
        self.render_field(&k, Piece::Str(name.to_string()));
      }
      match value_field {
        Some(v) => match v.kind.message() {
          Some(m) if self.special(m) => {
            self.start_capture(Some(v), m, Json::Object(Vec::new()));
            // The entry closes once its captured value is written.
            if let Some(c) = &mut self.capture {
              c.stack[0].0 = "\u{0}entry".to_string();
            }
          },
          Some(m) => self.push_message(v, m, true),
          None => {
            self.invalid_value(Some(&v), "Map", "Starting an object on a scalar field");
            self.invalid_depth += 1;
          },
        },
        None => self.invalid_depth += 1,
      }
      return;
    }
    let Some(field) = self.lookup(name) else {
      self.invalid_depth += 1;
      return;
    };
    if !self.valid_oneof(&field, name) {
      self.invalid_depth += 1;
      return;
    }
    let Some(m) = field.kind.message() else {
      self.invalid_value(
        Some(&field),
        field.kind.name(),
        "Starting an object on a scalar field",
      );
      self.invalid_depth += 1;
      return;
    };
    if self.pool.messages[m].map_entry
      && field.repeated
      && !matches!(self.frames.last(), Some(Frame::List { .. }))
    {
      self.frames.push(Frame::Map {
        field,
        keys: HashSet::new(),
        children: 0,
      });
      return;
    }
    if self.special(m) {
      self.start_capture(Some(field), m, Json::Object(Vec::new()));
      return;
    }
    self.push_message(field, m, false);
  }

  fn end_object(&mut self) {
    if self.invalid_depth > 0 {
      self.invalid_depth -= 1;
      return;
    }
    if self.capture.is_some() {
      let closes_entry = self
        .capture
        .as_ref()
        .is_some_and(|c| c.stack.len() == 1 && c.stack[0].0 == "\u{0}entry");
      self.end_capture_level();
      if closes_entry && self.capture.is_none() {
        self.pop();
      }
      return;
    }
    match self.frames.last() {
      Some(Frame::Map { .. }) => {
        self.frames.pop();
      },
      Some(_) => self.pop(),
      None => {},
    }
  }

  fn start_list(&mut self, name: &str) {
    if self.invalid_depth > 0 {
      self.invalid_depth += 1;
      return;
    }
    if let Some(c) = &mut self.capture {
      c.stack.push((name.to_string(), Json::List(Vec::new())));
      return;
    }
    if self.frames.is_empty() {
      if !self.done && self.special(self.root) {
        self.start_capture(None, self.root, Json::List(Vec::new()));
        return;
      }
      self.status = Some(": Root element must be a message.".to_string());
      self.invalid_depth += 1;
      return;
    }
    if let Some(Frame::Map { field, .. }) = self.frames.last() {
      let field_name = field.name.clone();
      self.invalid_value(
        None,
        "Map",
        &format!("Cannot bind a list to map for field '{field_name}'."),
      );
      self.invalid_depth += 1;
      return;
    }
    let Some(field) = self.lookup(name) else {
      self.invalid_depth += 1;
      return;
    };
    if let Some(m) = field.kind.message() {
      if self.special(m) && (!field.repeated || self.type_name(m) == "google.protobuf.ListValue") {
        if !self.valid_oneof(&field, name) {
          self.invalid_depth += 1;
          return;
        }
        self.start_capture(Some(field), m, Json::List(Vec::new()));
        return;
      }
    }
    if !field.repeated || matches!(self.frames.last(), Some(Frame::List { .. })) {
      self.invalid_name("Proto field is not repeating, cannot start list.");
      self.invalid_depth += 1;
      return;
    }
    if !self.valid_oneof(&field, name) {
      self.invalid_depth += 1;
      return;
    }
    self.frames.push(Frame::List { field, children: 0 });
  }

  fn end_list(&mut self) {
    if self.invalid_depth > 0 {
      self.invalid_depth -= 1;
      return;
    }
    if self.capture.is_some() {
      self.end_capture_level();
      return;
    }
    if matches!(self.frames.last(), Some(Frame::List { .. })) {
      self.frames.pop();
    }
  }

  fn render(&mut self, name: &str, value: Piece) {
    if self.invalid_depth > 0 {
      return;
    }
    if self.capture.is_some() {
      self.capture_value(name, Json::Scalar(value));
      return;
    }
    if self.frames.is_empty() {
      if self.done {
        return;
      }
      let root = self.root;
      let type_name = self.type_name(root).to_string();
      match self.render_well_known(root, &type_name, &value) {
        Some(Ok(bytes)) => {
          self.output = bytes;
          self.done = true;
        },
        Some(Err(e)) => {
          self.status = Some(format!(
            ": invalid value Field '{name}', {e} for type {type_name}"
          ));
          self.done = true;
        },
        None => self.invalid_name("Root element must be a message."),
      }
      return;
    }
    if let Some(Frame::Map { field, keys, .. }) = self.frames.last_mut() {
      let field = field.clone();
      if !keys.insert(name.to_string()) {
        // `ProtoStreamObjectWriter::ValidMapKey`.
        self.invalid_name(&format!("Repeated map key: '{name}' is already set."));
        return;
      }
      let Some(entry) = field.kind.message() else {
        return;
      };
      let (key_field, value_field) = {
        let t = &self.pool.messages[entry];
        (t.field_by_number(1).cloned(), t.field_by_number(2).cloned())
      };
      self.push_message(field, entry, false);
      if let Some(k) = key_field {
        self.render_field(&k, Piece::Str(name.to_string()));
      }
      if let Some(v) = value_field {
        if let Some(m) = v.kind.message() {
          if self.special(m) && self.type_name(m) != "google.protobuf.Value" {
            self.invalid_value(
              Some(&v),
              &format!("type.googleapis.com/{}", self.type_name(m)),
              &piece_string(&value),
            );
            self.pop();
            return;
          }
        }
        self.render_field(&v, value);
      }
      self.pop();
      return;
    }
    let Some(field) = self.lookup(name) else {
      return;
    };
    if !self.valid_oneof(&field, name) {
      return;
    }
    self.render_field(&field, value);
  }
}

/// A binding: the field path in the request's type and the value from the path or query.
#[derive(Debug, Clone)]
pub struct Bound {
  pub path: Vec<Field>,
  pub value: String,
}

#[derive(Debug, Default, Clone)]
struct Weave {
  bindings: Vec<(Field, String)>,
  messages: Vec<(Field, Weave)>,
}

impl Weave {
  fn find(&mut self, name: &str) -> Option<usize> {
    self.messages.iter().position(|(f, _)| f.name == name)
  }
}

/// grpc-httpjson-transcoding's `RequestWeaver`: the bindings written into the messages of their
/// paths as each ends, unless the body set their fields.
pub struct Weaver<W> {
  pub inner: W,
  root: Weave,
  /// The paths, from the root, of the weaves of the messages being written.
  current: Vec<Vec<usize>>,
  non_actionable: usize,
  report_collisions: bool,
  pub status: Option<String>,
}

impl<W: ObjectWriter> Weaver<W> {
  pub fn new(inner: W, bindings: Vec<Bound>, report_collisions: bool) -> Self {
    let mut root = Weave::default();
    for b in bindings {
      let Some((last, parents)) = b.path.split_last() else {
        continue;
      };
      let mut w = &mut root;
      for f in parents {
        let i = match w.find(&f.name) {
          Some(i) => i,
          None => {
            w.messages.push((f.clone(), Weave::default()));
            w.messages.len() - 1
          },
        };
        w = &mut w.messages[i].1;
      }
      w.bindings.push((last.clone(), b.value));
    }
    Weaver {
      inner,
      root,
      current: Vec::new(),
      non_actionable: 0,
      report_collisions,
      status: None,
    }
  }

  fn weave_at(&mut self, path: &[usize]) -> &mut Weave {
    let mut w = &mut self.root;
    for &i in path {
      w = &mut w.messages[i].1;
    }
    w
  }

  fn weave_tree(inner: &mut W, w: &mut Weave) {
    for (field, value) in w.bindings.drain(..) {
      inner.render(&field.name, Piece::Str(value));
    }
    for (field, mut m) in w.messages.drain(..) {
      if !m.bindings.is_empty() || !m.messages.is_empty() {
        inner.start_object(&field.name);
        Self::weave_tree(inner, &mut m);
        inner.end_object();
      }
    }
  }

  fn collision_check(&mut self, name: &str, body: &Piece) {
    let Some(path) = self.current.last().cloned() else {
      return;
    };
    let report = self.report_collisions;
    let w = self.weave_at(&path);
    let mut matched = Vec::new();
    w.bindings.retain(|(field, value)| {
      if field.name == name {
        matched.push((field.clone(), value.clone()));
        false
      } else {
        true
      }
    });
    for (field, value) in matched {
      if field.repeated {
        self.inner.render(name, Piece::Str(value));
      } else if report {
        if let Some(e) = conflict(name, body, &value) {
          self.status = Some(e);
        }
      }
    }
  }
}

/// `isEqual` of grpc-httpjson-transcoding: an error if the binding is not the body's value.
fn conflict(name: &str, body: &Piece, binding: &str) -> Option<String> {
  let b = Piece::Str(binding.to_string());
  let same = match body {
    Piece::Int(i) => match to_i64_range(&b, i64::MIN, i64::MAX) {
      Ok(v) => v == *i,
      Err(_) => {
        return Some(format!(
          "Failed to convert binding value {name}:\"{binding}\" to int64"
        ))
      },
    },
    Piece::Uint(u) => match to_u64(&b) {
      Ok(v) => v == *u,
      Err(_) => {
        return Some(format!(
          "Failed to convert binding value {name}:\"{binding}\" to uint64"
        ))
      },
    },
    Piece::Double(d) => match to_double(&b) {
      Ok(v) => ((v as f32) - (*d as f32)).abs() < 32.0 * f32::EPSILON,
      Err(_) => {
        return Some(format!(
          "Failed to convert binding value {name}:\"{binding}\" to double"
        ))
      },
    },
    Piece::Bool(v) => match to_bool(&b) {
      Ok(x) => x == *v,
      Err(_) => {
        return Some(format!(
          "Failed to convert binding value {name}:\"{binding}\" to bool"
        ))
      },
    },
    Piece::Str(s) => s == binding,
    Piece::Null => true,
  };
  (!same).then(|| {
    format!(
      "The binding value \"{binding}\" of the field {name} is conflicting with the value {} in \
       the body.",
      piece_string(body)
    )
  })
}

impl<W: ObjectWriter> ObjectWriter for Weaver<W> {
  fn start_object(&mut self, name: &str) {
    self.inner.start_object(name);
    if self.current.is_empty() {
      self.current.push(Vec::new());
      return;
    }
    if self.non_actionable == 0 {
      let path = self.current.last().cloned().unwrap_or_default();
      if let Some(i) = self.weave_at(&path).find(name) {
        let mut child = path;
        child.push(i);
        self.current.push(child);
        return;
      }
    }
    self.non_actionable += 1;
  }

  fn end_object(&mut self) {
    if self.non_actionable > 0 {
      self.non_actionable -= 1;
    } else if let Some(path) = self.current.pop() {
      let mut w = std::mem::take(self.weave_at(&path));
      Self::weave_tree(&mut self.inner, &mut w);
    }
    self.inner.end_object();
  }

  fn start_list(&mut self, name: &str) {
    self.inner.start_list(name);
    self.non_actionable += 1;
  }

  fn end_list(&mut self) {
    self.inner.end_list();
    self.non_actionable = self.non_actionable.saturating_sub(1);
  }

  fn render(&mut self, name: &str, value: Piece) {
    if self.non_actionable == 0 && value != Piece::Null {
      self.collision_check(name, &value);
    }
    self.inner.render(name, value);
  }
}

/// grpc-httpjson-transcoding's `PrefixWriter`: the JSON as the value of the body's field.
pub struct Prefix<W> {
  pub inner: W,
  prefix: Vec<String>,
  depth: usize,
}

impl<W: ObjectWriter> Prefix<W> {
  pub fn new(inner: W, body: &str) -> Self {
    Prefix {
      inner,
      prefix: body
        .split('.')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect(),
      depth: 0,
    }
  }

  fn start_prefix(&mut self, name: &str) -> String {
    let mut name = name.to_string();
    for p in &self.prefix {
      self.inner.start_object(&name);
      name = p.clone();
    }
    name
  }

  fn end_prefix(&mut self) {
    for _ in 0 .. self.prefix.len() {
      self.inner.end_object();
    }
  }
}

impl<W: ObjectWriter> ObjectWriter for Prefix<W> {
  fn start_object(&mut self, name: &str) {
    self.depth += 1;
    let name = if self.depth == 1 {
      self.start_prefix(name)
    } else {
      name.to_string()
    };
    self.inner.start_object(&name);
  }

  fn end_object(&mut self) {
    self.inner.end_object();
    self.depth -= 1;
    if self.depth == 0 {
      self.end_prefix();
    }
  }

  fn start_list(&mut self, name: &str) {
    self.depth += 1;
    let name = if self.depth == 1 {
      self.start_prefix(name)
    } else {
      name.to_string()
    };
    self.inner.start_list(&name);
  }

  fn end_list(&mut self) {
    self.inner.end_list();
    self.depth -= 1;
    if self.depth == 0 {
      self.end_prefix();
    }
  }

  fn render(&mut self, name: &str, value: Piece) {
    let root = self.depth == 0;
    let name = if root {
      self.start_prefix(name)
    } else {
      name.to_string()
    };
    self.inner.render(&name, value);
    if root {
      self.end_prefix();
    }
  }
}

/// What a request message is made of besides its JSON.
#[derive(Debug, Clone, Default)]
pub struct RequestInfo {
  pub message_type: usize,
  pub body: String,
  pub bindings: Vec<Bound>,
  pub reject_collisions: bool,
  pub case_insensitive_enums: bool,
}

/// grpc-httpjson-transcoding's `RequestMessageTranslator`: one message, from the writer pipeline
/// of its JSON, the bindings woven in and the JSON under the body's field.
pub struct MessageTranslator {
  pipeline: Pipeline,
  finished: bool,
}

enum Pipeline {
  Plain(ProtoWriter),
  Woven(Weaver<ProtoWriter>),
  Prefixed(Prefix<ProtoWriter>),
  WovenPrefixed(Prefix<Weaver<ProtoWriter>>),
}

impl MessageTranslator {
  pub fn new(pool: Arc<Pool>, info: RequestInfo) -> Self {
    let writer = ProtoWriter::new(pool, info.message_type, info.case_insensitive_enums);
    let prefixed = !info.body.is_empty() && info.body != "*";
    let pipeline = match (info.bindings.is_empty(), prefixed) {
      (true, false) => Pipeline::Plain(writer),
      (false, false) => Pipeline::Woven(Weaver::new(writer, info.bindings, info.reject_collisions)),
      (true, true) => Pipeline::Prefixed(Prefix::new(writer, &info.body)),
      (false, true) => Pipeline::WovenPrefixed(Prefix::new(
        Weaver::new(writer, info.bindings, info.reject_collisions),
        &info.body,
      )),
    };
    MessageTranslator {
      pipeline,
      finished: false,
    }
  }

  pub fn input(&mut self) -> &mut dyn ObjectWriter {
    match &mut self.pipeline {
      Pipeline::Plain(w) => w,
      Pipeline::Woven(w) => w,
      Pipeline::Prefixed(w) => w,
      Pipeline::WovenPrefixed(w) => w,
    }
  }

  fn writer(&self) -> &ProtoWriter {
    match &self.pipeline {
      Pipeline::Plain(w) => w,
      Pipeline::Woven(w) => &w.inner,
      Pipeline::Prefixed(w) => &w.inner,
      Pipeline::WovenPrefixed(w) => &w.inner.inner,
    }
  }

  fn writer_mut(&mut self) -> &mut ProtoWriter {
    match &mut self.pipeline {
      Pipeline::Plain(w) => w,
      Pipeline::Woven(w) => &mut w.inner,
      Pipeline::Prefixed(w) => &mut w.inner,
      Pipeline::WovenPrefixed(w) => &mut w.inner.inner,
    }
  }

  /// The error of its writer or weaver, the last one reported.
  pub fn status(&self) -> Option<String> {
    let weaver = match &self.pipeline {
      Pipeline::Woven(w) => w.status.clone(),
      Pipeline::WovenPrefixed(w) => w.inner.status.clone(),
      _ => None,
    };
    weaver.or_else(|| self.writer().status.clone())
  }

  /// The message once its JSON ended, framed with `delimiter`.
  pub fn next_message(&mut self, delimiter: bool) -> Option<Vec<u8>> {
    if self.finished || !self.writer().done {
      return None;
    }
    self.finished = true;
    let message = std::mem::take(&mut self.writer_mut().output);
    Some(if delimiter { frame(&message) } else { message })
  }
}

/// grpc-httpjson-transcoding's `RequestStreamTranslator`: a JSON array of messages, each sent as
/// it ends; only the first has the bindings.
pub struct StreamTranslator {
  pool: Arc<Pool>,
  info: RequestInfo,
  translator: Option<MessageTranslator>,
  messages: VecDeque<Vec<u8>>,
  depth: usize,
  done: bool,
  pub status: Option<String>,
}

impl StreamTranslator {
  pub fn new(pool: Arc<Pool>, info: RequestInfo) -> Self {
    StreamTranslator {
      pool,
      info,
      translator: None,
      messages: VecDeque::new(),
      depth: 0,
      done: false,
      status: None,
    }
  }

  fn start_message(&mut self) {
    let info = RequestInfo {
      bindings: std::mem::take(&mut self.info.bindings),
      ..self.info.clone()
    };
    self.translator = Some(MessageTranslator::new(self.pool.clone(), info));
  }

  fn end_message(&mut self) {
    let Some(mut t) = self.translator.take() else {
      return;
    };
    if let Some(e) = t.status() {
      self.status = Some(e);
      return;
    }
    match t.next_message(true) {
      Some(m) => self.messages.push_back(m),
      None => self.status = Some("Invalid object".to_string()),
    }
  }

  fn input(&mut self) -> Option<&mut dyn ObjectWriter> {
    self.translator.as_mut().map(|t| t.input())
  }

  pub fn finished(&self) -> bool {
    (self.messages.is_empty() && self.done) || self.status.is_some()
  }
}

impl ObjectWriter for StreamTranslator {
  fn start_object(&mut self, name: &str) {
    if self.status.is_some() {
      return;
    }
    if self.depth == 0 {
      self.status = Some("Expected an array instead of an object".to_string());
      return;
    }
    if self.depth == 1 {
      self.start_message();
    }
    if let Some(i) = self.input() {
      i.start_object(name);
    }
    self.depth += 1;
  }

  fn end_object(&mut self) {
    if self.status.is_some() {
      return;
    }
    self.depth -= 1;
    if self.depth < 1 {
      self.status = Some("Mismatched end of object.".to_string());
      return;
    }
    if let Some(i) = self.input() {
      i.end_object();
    }
    if self.depth == 1 {
      self.end_message();
    }
  }

  fn start_list(&mut self, name: &str) {
    if self.status.is_some() {
      return;
    }
    if self.depth == 0 {
      self.depth += 1;
      return;
    }
    if self.depth == 1 {
      self.start_message();
    }
    if let Some(i) = self.input() {
      i.start_list(name);
    }
    self.depth += 1;
  }

  fn end_list(&mut self) {
    if self.status.is_some() {
      return;
    }
    if self.depth == 0 {
      self.status = Some("Mismatched end of array.".to_string());
      return;
    }
    self.depth -= 1;
    if self.depth == 0 {
      self.done = true;
      return;
    }
    if let Some(i) = self.input() {
      i.end_list();
    }
    if self.depth == 1 {
      self.end_message();
    }
  }

  fn render(&mut self, name: &str, value: Piece) {
    if self.status.is_some() {
      return;
    }
    match self.depth {
      0 => self.status = Some("Expected an array instead of a scalar value.".to_string()),
      1 => {
        self.start_message();
        if let Some(i) = self.input() {
          i.render(name, value);
        }
        self.end_message();
      },
      _ => {
        if let Some(i) = self.input() {
          i.render(name, value);
        }
      },
    }
  }
}

enum Translated {
  One(MessageTranslator),
  Stream(StreamTranslator),
}

/// grpc-httpjson-transcoding's `JsonRequestTranslator` over its lazy translation: the gRPC
/// messages of a JSON request body as its chunks come.
pub struct JsonRequestTranslator {
  parser: JsonStreamParser,
  translated: Translated,
  /// The input the translation has not read: `request_in_`.
  pending: Vec<u8>,
  input_finished: bool,
  seen_input: bool,
  status: Option<Vec<u8>>,
}

impl JsonRequestTranslator {
  pub fn new(pool: Arc<Pool>, info: RequestInfo, streaming: bool) -> Self {
    let translated = if streaming {
      Translated::Stream(StreamTranslator::new(pool, info))
    } else {
      Translated::One(MessageTranslator::new(pool, info))
    };
    JsonRequestTranslator {
      parser: JsonStreamParser::default(),
      translated,
      pending: Vec::new(),
      input_finished: false,
      seen_input: false,
      status: None,
    }
  }

  fn writer(&mut self) -> &mut dyn ObjectWriter {
    match &mut self.translated {
      Translated::One(t) => t.input(),
      Translated::Stream(t) => t,
    }
  }

  fn finished(&self) -> bool {
    let translated = match &self.translated {
      Translated::One(t) => t.finished || t.status().is_some(),
      Translated::Stream(t) => t.finished(),
    };
    translated || self.status.is_some()
  }

  fn next_translated(&mut self) -> Option<Vec<u8>> {
    match &mut self.translated {
      Translated::One(t) => {
        if t.status().is_some() {
          return None;
        }
        t.next_message(true)
      },
      Translated::Stream(t) => {
        if t.status.is_some() {
          return None;
        }
        t.messages.pop_front()
      },
    }
  }

  /// `CheckParsingStatus`.
  fn check(&mut self, parsed: Result<(), Vec<u8>>) -> bool {
    if let Err(e) = parsed {
      self.status = Some(e);
      return false;
    }
    self.status = match &self.translated {
      Translated::One(t) => t.status(),
      Translated::Stream(t) => t.status.clone(),
    }
    .map(String::into_bytes);
    self.status.is_none()
  }

  /// Adds input, as `request_in_.move`.
  pub fn add(&mut self, data: &[u8]) {
    self.pending.extend_from_slice(data);
  }

  /// `request_in_.finish()`.
  pub fn finish(&mut self) {
    self.input_finished = true;
  }

  /// `bytesStored`: the input not yet read.
  pub fn stored(&self) -> usize {
    self.pending.len()
  }

  /// What `readToBuffer` of the request output reads: the messages the input so far completes.
  pub fn translate(&mut self) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
      if let Some(m) = self.next_translated() {
        out.extend_from_slice(&m);
        continue;
      }
      if self.finished() {
        break;
      }
      if !self.pending.is_empty() {
        self.seen_input = true;
        let chunk = std::mem::take(&mut self.pending);
        let mut parser = std::mem::take(&mut self.parser);
        let parsed = parser.parse(&chunk, self.writer());
        self.parser = parser;
        if !self.check(parsed) {
          break;
        }
      } else if self.input_finished {
        let mut parser = std::mem::take(&mut self.parser);
        if !self.seen_input {
          let parsed = parser.parse(b"{}", self.writer());
          self.parser = parser;
          if !self.check(parsed) {
            break;
          }
          continue;
        }
        let parsed = parser.finish(self.writer());
        self.parser = parser;
        self.check(parsed);
        while let Some(m) = self.next_translated() {
          out.extend_from_slice(&m);
        }
        break;
      } else {
        break;
      }
    }
    out
  }

  pub fn status(&self) -> Option<&[u8]> {
    self.status.as_deref()
  }
}

/// The message of an HttpBody request before its body: `StartObject("")->EndObject()` of a
/// message translator with the bindings, undelimited.
pub fn bindings_message(pool: Arc<Pool>, info: RequestInfo) -> (Vec<u8>, Option<String>) {
  let mut t = MessageTranslator::new(pool, info);
  t.input().start_object("");
  t.input().end_object();
  let status = t.status();
  (t.next_message(false).unwrap_or_default(), status)
}
