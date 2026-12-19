//! gRPC responses made JSON: protobuf's `BinaryToJsonStream`, its untyped message and its JSON
//! writer, and grpc-httpjson-transcoding's `MessageReader` and `ResponseToJsonTranslator`.

use super::descriptor::{Field, Kind, Pool};
use std::collections::HashMap;

/// `JsonPrintOptions`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrintOptions {
  pub add_whitespace: bool,
  pub always_print_fields_with_no_presence: bool,
  pub always_print_enums_as_ints: bool,
  pub preserve_proto_field_names: bool,
}

#[derive(Debug, Clone)]
enum Val {
  Bool(bool),
  I32(i32),
  U32(u32),
  I64(i64),
  U64(u64),
  F32(f32),
  F64(f64),
  Bytes(Vec<u8>),
  Msg(Untyped),
}

/// protobuf's `UntypedMessage`: the values of each field, in the order they came.
#[derive(Debug, Clone)]
struct Untyped {
  ty: usize,
  fields: HashMap<u32, Vec<Val>>,
}

/// protobuf's `CodedInputStream` over a message: reads stop at its limit, which a field's length
/// may put past the end of the bytes.
struct Reader<'a> {
  b: &'a [u8],
  p: usize,
  /// The position reads stop at; none at the top, where there is no limit.
  limit: Option<usize>,
  depth: usize,
}

const EOF: &str = "unexpected EOF";
const RECURSION_LIMIT: usize = 100;

impl Reader<'_> {
  /// Where reads end: the limit, or the end of the bytes before it.
  fn end(&self) -> usize {
    self.limit.map_or(self.b.len(), |l| l.min(self.b.len()))
  }

  /// `BytesUntilLimit`: none without a limit.
  fn bytes_until_limit(&self) -> Option<usize> {
    self.limit.map(|l| l.saturating_sub(self.p))
  }

  fn varint64(&mut self) -> Option<u64> {
    let end = self.end();
    let mut v = 0u64;
    for i in 0 .. 10 {
      let pos = self.p + i;
      if pos >= end {
        return None;
      }
      let c = self.b[pos];
      v |= u64::from(c & 0x7f) << (7 * i);
      if c & 0x80 == 0 {
        self.p = pos + 1;
        return Some(v);
      }
    }
    None
  }

  /// `ReadVarint32`: a varint of up to ten bytes, cut to 32 bits.
  fn varint32(&mut self) -> Option<u32> {
    self.varint64().map(|v| v as u32)
  }

  /// `ReadTag`: 0 at the end or where no tag can be read.
  fn tag(&mut self) -> u32 {
    if self.p >= self.end() {
      return 0;
    }
    self.varint64().map_or(0, |v| v as u32)
  }

  fn raw(&mut self, n: usize) -> Option<&[u8]> {
    if self.p + n > self.end() {
      return None;
    }
    let s = &self.b[self.p .. self.p + n];
    self.p += n;
    Some(s)
  }

  fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
    self.raw(N).map(|s| s.try_into().unwrap_or([0; N]))
  }

  /// `PushLimit`: the old limit; a length past the old limit keeps it.
  fn push_limit(&mut self, length: u32) -> Option<usize> {
    let old = self.limit;
    if let Ok(length) = i32::try_from(length) {
      let new = self.p + length as usize;
      if old.is_none_or(|o| new < o) {
        self.limit = Some(new);
      }
    }
    old
  }
}

/// `MakeInvalidLengthDelimType` and the other errors of a field of the wrong kind.
fn kind_error(field: &Field, records: &str) -> String {
  format!(
    "field type {} (number {}) does not support {records}",
    kind_number(field.kind),
    field.number
  )
}

impl Untyped {
  fn parse(pool: &Pool, ty: usize, bytes: &[u8]) -> Result<Untyped, String> {
    let mut r = Reader {
      b: bytes,
      p: 0,
      limit: None,
      depth: 0,
    };
    let mut m = Untyped {
      ty,
      fields: HashMap::new(),
    };
    m.decode(pool, &mut r, None)?;
    Ok(m)
  }

  fn insert(&mut self, field: &Field, v: Val) -> Result<(), String> {
    let values = self.fields.entry(field.number).or_default();
    if !values.is_empty() && !field.repeated {
      return Err(format!(
        "repeated entries for singular field number {}",
        field.number
      ));
    }
    values.push(v);
    Ok(())
  }

  /// `UntypedMessage::Decode`.
  fn decode(&mut self, pool: &Pool, r: &mut Reader<'_>, group: Option<u32>) -> Result<(), String> {
    let mut group_stack: Vec<u32> = Vec::new();
    loop {
      let tag = r.tag();
      if tag == 0 {
        return Ok(());
      }
      let (number, wire) = (tag >> 3, tag & 7);
      if wire == 4 && group_stack.is_empty() {
        return match group {
          None => Err(format!(
            "attempted to close group {number} before SGROUP tag"
          )),
          Some(g) if g != number => Err(format!(
            "attempted to close group {number} while inside group {g}"
          )),
          Some(_) => Ok(()),
        };
      }
      let field = pool.messages[self.ty].field_by_number(number).cloned();
      let field = match field {
        Some(f) if group_stack.is_empty() => f,
        _ => {
          match wire {
            0 => {
              r.varint64().ok_or(EOF)?;
            },
            1 => {
              r.fixed::<8>().ok_or(EOF)?;
            },
            5 => {
              r.fixed::<4>().ok_or(EOF)?;
            },
            2 => {
              let len = r.varint32().ok_or(EOF)?;
              r.raw(len as usize)
                .ok_or("malformed length-delimited field")?;
            },
            3 => group_stack.push(number),
            4 => match group_stack.last() {
              Some(&g) if g == number => {
                group_stack.pop();
              },
              Some(&g) => {
                return Err(format!(
                  "attempted to close group {number} while inside group {g}"
                ));
              },
              None => {
                return Err(format!(
                  "attempted to close group {number} before SGROUP tag"
                ))
              },
            },
            w => return Err(format!("unknown wire type: {w}")),
          }
          continue;
        },
      };
      match wire {
        0 => {
          let v = varint_value(&field, r)?;
          self.insert(&field, v)?;
        },
        1 => {
          let v = fixed64_value(&field, r)?;
          self.insert(&field, v)?;
        },
        5 => {
          let v = fixed32_value(&field, r)?;
          self.insert(&field, v)?;
        },
        2 => self.decode_delimited(pool, r, &field)?,
        3 => {
          let Kind::Group(g) = field.kind else {
            return Err(format!("field number {} is not a group", field.number));
          };
          if r.depth >= RECURSION_LIMIT {
            return Err("allowed depth exceeded".to_string());
          }
          r.depth += 1;
          let mut inner = Untyped {
            ty: g,
            fields: HashMap::new(),
          };
          inner.decode(pool, r, Some(number))?;
          r.depth -= 1;
          self.insert(&field, Val::Msg(inner))?;
        },
        w => return Err(format!("unknown wire type: {w}")),
      }
    }
  }

  /// `UntypedMessage::DecodeDelimited`.
  fn decode_delimited(
    &mut self,
    pool: &Pool,
    r: &mut Reader<'_>,
    field: &Field,
  ) -> Result<(), String> {
    if r.depth >= RECURSION_LIMIT {
      return Err("allowed depth exceeded".to_string());
    }
    r.depth += 1;
    let length = r.varint32().unwrap_or(0);
    let old = r.push_limit(length);
    match field.kind {
      Kind::String | Kind::Bytes => {
        let n = r.bytes_until_limit().ok_or(EOF)?;
        let bytes = r.raw(n).ok_or(EOF)?.to_vec();
        if field.kind == Kind::String
          && pool.messages[self.ty].proto3
          && std::str::from_utf8(&bytes).is_err()
        {
          return Err("proto3 strings must be UTF-8".to_string());
        }
        self.insert(field, Val::Bytes(bytes))?;
      },
      Kind::Message(m) => {
        let mut inner = Untyped {
          ty: m,
          fields: HashMap::new(),
        };
        inner.decode(pool, r, None)?;
        self.insert(field, Val::Msg(inner))?;
      },
      _ => {
        while r.bytes_until_limit().is_some_and(|n| n > 0) {
          let v = match field.kind {
            Kind::Bool
            | Kind::Int32
            | Kind::Sint32
            | Kind::Uint32
            | Kind::Enum(_)
            | Kind::Int64
            | Kind::Sint64
            | Kind::Uint64 => varint_value(field, r)?,
            Kind::Fixed64 | Kind::Sfixed64 | Kind::Double => fixed64_value(field, r)?,
            Kind::Fixed32 | Kind::Sfixed32 | Kind::Float => fixed32_value(field, r)?,
            _ => return Err(kind_error(field, "type 2 records")),
          };
          self.insert(field, v)?;
        }
      },
    }
    r.limit = old;
    r.depth -= 1;
    Ok(())
  }

  fn count(&self, field: &Field) -> usize {
    self.fields.get(&field.number).map_or(0, Vec::len)
  }

  fn get(&self, field: &Field, i: usize) -> Option<&Val> {
    self.fields.get(&field.number)?.get(i)
  }
}

/// `UntypedMessage::DecodeVarint`.
fn varint_value(field: &Field, r: &mut Reader<'_>) -> Result<Val, String> {
  Ok(match field.kind {
    Kind::Bool => match r.raw(1).ok_or(EOF)?[0] {
      0 => Val::Bool(false),
      1 => Val::Bool(true),
      c => return Err(format!("bad value for bool: \\x{c:02x}")),
    },
    Kind::Int32 | Kind::Enum(_) => Val::I32(r.varint32().ok_or(EOF)? as i32),
    Kind::Sint32 => {
      let x = r.varint32().ok_or(EOF)?;
      Val::I32(((x >> 1) as i32) ^ -((x & 1) as i32))
    },
    Kind::Uint32 => Val::U32(r.varint32().ok_or(EOF)?),
    Kind::Int64 => Val::I64(r.varint64().ok_or(EOF)? as i64),
    Kind::Sint64 => {
      let x = r.varint64().ok_or(EOF)?;
      Val::I64(((x >> 1) as i64) ^ -((x & 1) as i64))
    },
    Kind::Uint64 => Val::U64(r.varint64().ok_or(EOF)?),
    _ => return Err(kind_error(field, "varint fields")),
  })
}

fn kind_number(k: Kind) -> i32 {
  match k {
    Kind::Double => 1,
    Kind::Float => 2,
    Kind::Int64 => 3,
    Kind::Uint64 => 4,
    Kind::Int32 => 5,
    Kind::Fixed64 => 6,
    Kind::Fixed32 => 7,
    Kind::Bool => 8,
    Kind::String => 9,
    Kind::Group(_) => 10,
    Kind::Message(_) => 11,
    Kind::Bytes => 12,
    Kind::Uint32 => 13,
    Kind::Enum(_) => 14,
    Kind::Sfixed32 => 15,
    Kind::Sfixed64 => 16,
    Kind::Sint32 => 17,
    Kind::Sint64 => 18,
  }
}

fn fixed64_value(field: &Field, r: &mut Reader<'_>) -> Result<Val, String> {
  Ok(match field.kind {
    Kind::Fixed64 => Val::U64(u64::from_le_bytes(r.fixed().ok_or(EOF)?)),
    Kind::Sfixed64 => Val::I64(i64::from_le_bytes(r.fixed().ok_or(EOF)?)),
    Kind::Double => Val::F64(f64::from_le_bytes(r.fixed().ok_or(EOF)?)),
    _ => return Err(kind_error(field, "type 64-bit fields")),
  })
}

fn fixed32_value(field: &Field, r: &mut Reader<'_>) -> Result<Val, String> {
  Ok(match field.kind {
    Kind::Fixed32 => Val::U32(u32::from_le_bytes(r.fixed().ok_or(EOF)?)),
    Kind::Sfixed32 => Val::I32(i32::from_le_bytes(r.fixed().ok_or(EOF)?)),
    Kind::Float => Val::F32(f32::from_le_bytes(r.fixed().ok_or(EOF)?)),
    _ => return Err(kind_error(field, "32-bit fields")),
  })
}

/// `%.*g` of `v`, as `snprintf` writes it.
fn format_g(v: f64, precision: i32) -> String {
  let mut buf = [0u8; 64];
  // SAFETY: the format takes an int and a double, and the buffer is big enough for any `%g`.
  let n = unsafe {
    libc::snprintf(
      buf.as_mut_ptr().cast(),
      buf.len(),
      c"%.*g".as_ptr(),
      precision as libc::c_int,
      v,
    )
  };
  String::from_utf8_lossy(&buf[.. (n.max(0) as usize).min(buf.len())]).into_owned()
}

/// `io::SimpleDtoa`: 15 digits, or 17 if 15 do not read back as the same double.
pub fn simple_dtoa(v: f64) -> String {
  let s = format_g(v, 15);
  if s.parse::<f64>().ok() == Some(v) {
    s
  } else {
    format_g(v, 17)
  }
}

/// `io::SimpleFtoa`: 6 digits, or 9 if 6 do not read back as the same float.
pub fn simple_ftoa(v: f32) -> String {
  let s = format_g(f64::from(v), 6);
  if s.parse::<f32>().ok() == Some(v) {
    s
  } else {
    format_g(f64::from(v), 9)
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WellKnown {
  Any,
  Wrapper,
  Value,
  Struct,
  List,
  Timestamp,
  Duration,
  FieldMask,
  Null,
  Plain,
}

/// `ClassifyMessage`.
fn classify(name: &str) -> WellKnown {
  let Some(n) = name.strip_prefix("google.protobuf.") else {
    return WellKnown::Plain;
  };
  match n {
    "Any" => WellKnown::Any,
    "DoubleValue" | "FloatValue" | "Int64Value" | "UInt64Value" | "Int32Value" | "UInt32Value"
    | "BoolValue" | "StringValue" | "BytesValue" => WellKnown::Wrapper,
    "Value" => WellKnown::Value,
    "Struct" => WellKnown::Struct,
    "ListValue" => WellKnown::List,
    "Timestamp" => WellKnown::Timestamp,
    "Duration" => WellKnown::Duration,
    "FieldMask" => WellKnown::FieldMask,
    "NullValue" => WellKnown::Null,
    _ => WellKnown::Plain,
  }
}

/// protobuf's `JsonWriter` and the unparser's functions over the untyped message.
struct Printer<'a> {
  pool: &'a Pool,
  options: PrintOptions,
  out: String,
  indent: usize,
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Printer<'_> {
  fn whitespace(&mut self, s: &str) {
    if self.options.add_whitespace {
      self.out.push_str(s);
    }
  }

  fn new_line(&mut self) {
    if self.options.add_whitespace {
      self.out.push('\n');
      for _ in 0 .. self.indent {
        self.out.push(' ');
      }
    }
  }

  fn comma(&mut self, first: &mut bool) {
    if *first {
      *first = false;
    } else {
      self.out.push(',');
    }
  }

  fn double(&mut self, v: f64) {
    if v == f64::INFINITY {
      self.out.push_str("\"Infinity\"");
    } else if v == f64::NEG_INFINITY {
      self.out.push_str("\"-Infinity\"");
    } else if v.is_nan() {
      self.out.push_str("\"NaN\"");
    } else {
      self.out.push_str(&simple_dtoa(v));
    }
  }

  fn float(&mut self, v: f32) {
    if v.is_infinite() || v.is_nan() {
      self.double(f64::from(v));
    } else {
      self.out.push_str(&simple_ftoa(v));
    }
  }

  fn base64(&mut self, b: &[u8]) {
    self.out.push('"');
    for chunk in b.chunks(3) {
      let n = (u32::from(chunk[0]) << 16)
        | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
        | u32::from(*chunk.get(2).unwrap_or(&0));
      for i in 0 .. 4 {
        if i <= chunk.len() {
          self
            .out
            .push(BASE64[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
        } else {
          self.out.push('=');
        }
      }
    }
    self.out.push('"');
  }

  /// `WriteEscapedUtf8` within quotes.
  fn quoted(&mut self, s: &[u8]) {
    self.out.push('"');
    let mut rest = s;
    while !rest.is_empty() {
      let c = rest[0];
      if (0x20 ..= 0x7e).contains(&c) && !matches!(c, b'"' | b'\\' | b'<' | b'>') {
        self.out.push(c as char);
        rest = &rest[1 ..];
        continue;
      }
      let (scalar, len) = utf8_scalar(rest);
      rest = &rest[len ..];
      match scalar {
        Some(0x0a) => self.out.push_str("\\n"),
        Some(0x0d) => self.out.push_str("\\r"),
        Some(0x09) => self.out.push_str("\\t"),
        Some(0x22) => self.out.push_str("\\\""),
        Some(0x0c) => self.out.push_str("\\f"),
        Some(0x08) => self.out.push_str("\\b"),
        Some(0x5c) => self.out.push_str("\\\\"),
        None => self.out.push(' '),
        Some(u) if must_escape(u) => {
          if u < 0x10000 {
            self.out.push_str(&format!("\\u{u:04x}"));
          } else {
            let lo = (u & 0x3ff) + 0xdc00;
            let hi = (u >> 10) + (0xd800 - (0x10000 >> 10));
            self.out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
          }
        },
        Some(u) => self.out.push(char::from_u32(u).unwrap_or(' ')),
      }
    }
    self.out.push('"');
  }

  fn enum_value(&mut self, field: &Field, value: i32, quoted_int: bool) {
    let Kind::Enum(e) = field.kind else {
      return;
    };
    let ty = &self.pool.enums[e];
    if classify(&ty.full_name) == WellKnown::Null {
      self.out.push_str("null");
      return;
    }
    if !self.options.always_print_enums_as_ints {
      if let Some(name) = ty.name_of(value) {
        let name = name.to_string();
        self.quoted(name.as_bytes());
        return;
      }
    }
    if quoted_int {
      self.out.push_str(&format!("\"{value}\""));
    } else {
      self.out.push_str(&value.to_string());
    }
  }

  /// `WriteSingular`, of a value or, with none, of the field's default.
  fn singular(&mut self, field: &Field, v: Option<&Val>) -> Result<(), String> {
    match (field.kind, v) {
      (Kind::Float, v) => self.float(match v {
        Some(Val::F32(f)) => *f,
        _ => 0.0,
      }),
      (Kind::Double, v) => self.double(match v {
        Some(Val::F64(f)) => *f,
        _ => 0.0,
      }),
      (Kind::Int64 | Kind::Sint64 | Kind::Sfixed64, v) => {
        let x = match v {
          Some(Val::I64(x)) => *x,
          _ => 0,
        };
        self.out.push_str(&format!("\"{x}\""));
      },
      (Kind::Uint64 | Kind::Fixed64, v) => {
        let x = match v {
          Some(Val::U64(x)) => *x,
          _ => 0,
        };
        self.out.push_str(&format!("\"{x}\""));
      },
      (Kind::Int32 | Kind::Sint32 | Kind::Sfixed32, v) => {
        let x = match v {
          Some(Val::I32(x)) => *x,
          _ => 0,
        };
        self.out.push_str(&x.to_string());
      },
      (Kind::Uint32 | Kind::Fixed32, v) => {
        let x = match v {
          Some(Val::U32(x)) => *x,
          _ => 0,
        };
        self.out.push_str(&x.to_string());
      },
      (Kind::Bool, v) => {
        let b = matches!(v, Some(Val::Bool(true)));
        self.out.push_str(if b { "true" } else { "false" });
      },
      (Kind::String, v) => {
        let s = match v {
          Some(Val::Bytes(b)) => b.clone(),
          _ => Vec::new(),
        };
        self.quoted(&s);
      },
      (Kind::Bytes, v) => {
        let s = match v {
          Some(Val::Bytes(b)) => b.clone(),
          _ => Vec::new(),
        };
        self.base64(&s);
      },
      (Kind::Enum(_), v) => {
        let x = match v {
          Some(Val::I32(x)) => *x,
          _ => 0,
        };
        self.enum_value(field, x, false);
      },
      (Kind::Message(m) | Kind::Group(m), v) => {
        let empty = Untyped {
          ty: m,
          fields: HashMap::new(),
        };
        let msg = match v {
          Some(Val::Msg(msg)) => msg,
          _ => &empty,
        };
        let msg = msg.clone();
        return self.message(&msg, false);
      },
    }
    Ok(())
  }

  fn is_empty(msg: &Untyped) -> bool {
    msg.fields.values().all(Vec::is_empty)
  }

  fn type_name(&self, ty: usize) -> &str {
    &self.pool.messages[ty].full_name
  }

  /// Whether a field holds a `Value` with nothing set.
  fn is_empty_value(&self, field: &Field, v: Option<&Val>) -> bool {
    let Some(m) = field.kind.message() else {
      return false;
    };
    if classify(self.type_name(m)) != WellKnown::Value {
      return false;
    }
    match v {
      Some(Val::Msg(msg)) => Self::is_empty(msg),
      _ => true,
    }
  }

  fn repeated(&mut self, msg: &Untyped, field: &Field) -> Result<(), String> {
    self.out.push('[');
    self.indent += 1;
    let mut first = true;
    for i in 0 .. msg.count(field) {
      let v = msg.get(field, i);
      if self.is_empty_value(field, v) {
        continue;
      }
      self.comma(&mut first);
      self.new_line();
      self.singular(field, v)?;
    }
    self.indent -= 1;
    if !first {
      self.new_line();
    }
    self.out.push(']');
    Ok(())
  }

  fn map_key(&mut self, field: &Field, v: Option<&Val>) -> Result<(), String> {
    match field.kind {
      Kind::Int64
      | Kind::Sint64
      | Kind::Sfixed64
      | Kind::Uint64
      | Kind::Fixed64
      | Kind::Int32
      | Kind::Sint32
      | Kind::Sfixed32
      | Kind::Uint32
      | Kind::Fixed32 => {
        let s = match v {
          Some(Val::I64(x)) => x.to_string(),
          Some(Val::U64(x)) => x.to_string(),
          Some(Val::I32(x)) => x.to_string(),
          Some(Val::U32(x)) => x.to_string(),
          _ => "0".to_string(),
        };
        self.out.push_str(&format!("\"{s}\""));
      },
      Kind::Bool => {
        let b = matches!(v, Some(Val::Bool(true)));
        self.out.push_str(if b { "\"true\"" } else { "\"false\"" });
      },
      Kind::String => {
        let s = match v {
          Some(Val::Bytes(b)) => b.clone(),
          _ => Vec::new(),
        };
        self.quoted(&s);
      },
      Kind::Enum(_) => {
        let x = match v {
          Some(Val::I32(x)) => *x,
          _ => 0,
        };
        self.enum_value(field, x, true);
      },
      k => return Err(format!("unsupported map key type: {}", kind_number(k))),
    }
    Ok(())
  }

  fn map(&mut self, msg: &Untyped, field: &Field) -> Result<(), String> {
    self.out.push('{');
    self.indent += 1;
    let mut first = true;
    let Some(entry_ty) = field.kind.message() else {
      return Err("map field is not a message".to_string());
    };
    let entry_type = &self.pool.messages[entry_ty];
    let (Some(key), Some(value)) = (
      entry_type.field_by_number(1).cloned(),
      entry_type.field_by_number(2).cloned(),
    ) else {
      return Err("map entry without its key and value".to_string());
    };
    for i in 0 .. msg.count(field) {
      let Some(Val::Msg(entry)) = msg.get(field, i) else {
        continue;
      };
      let entry = entry.clone();
      let v = entry.get(&value, 0);
      if self.is_empty_value(&value, v) {
        continue;
      }
      self.comma(&mut first);
      self.new_line();
      self.map_key(&key, entry.get(&key, 0))?;
      self.out.push(':');
      self.whitespace(" ");
      self.singular(&value, v)?;
    }
    self.indent -= 1;
    if !first {
      self.new_line();
    }
    self.out.push('}');
    Ok(())
  }

  fn field(&mut self, msg: &Untyped, field: &Field, first: &mut bool) -> Result<(), String> {
    if !field.repeated && self.is_empty_value(field, msg.get(field, 0)) {
      return Ok(());
    }
    self.comma(first);
    self.new_line();
    let name = if self.options.preserve_proto_field_names {
      field.name.clone()
    } else {
      field.json_name.clone()
    };
    self.quoted(name.as_bytes());
    self.out.push(':');
    self.whitespace(" ");
    let is_map = field.repeated
      && field
        .kind
        .message()
        .is_some_and(|m| self.pool.messages[m].map_entry);
    if is_map {
      self.map(msg, field)
    } else if field.repeated {
      self.repeated(msg, field)
    } else if msg.count(field) == 0 {
      if matches!(field.kind, Kind::Group(_)) {
        self.out.push_str("null");
        return Ok(());
      }
      self.singular(field, None)
    } else {
      self.singular(field, msg.get(field, 0))
    }
  }

  fn fields(&mut self, msg: &Untyped, first: &mut bool) -> Result<(), String> {
    let ty = &self.pool.messages[msg.ty];
    let mut fields: Vec<Field> = ty
      .fields
      .iter()
      .filter(|f| {
        msg.count(f) > 0
          || (self.options.always_print_fields_with_no_presence
            && (f.repeated || f.implicit_presence))
      })
      .cloned()
      .collect();
    fields.sort_by_key(|f| f.number);
    for f in &fields {
      self.field(msg, f, first)?;
    }
    Ok(())
  }

  fn field_named(&self, ty: usize, number: u32) -> Result<Field, String> {
    self.pool.messages[ty]
      .field_by_number(number)
      .cloned()
      .ok_or_else(|| format!("{} has no field {number}", self.type_name(ty)))
  }

  fn message(&mut self, msg: &Untyped, top_level: bool) -> Result<(), String> {
    let name = self.type_name(msg.ty).to_string();
    match classify(&name) {
      WellKnown::Any => self.any(msg),
      WellKnown::Wrapper => {
        let f = self.field_named(msg.ty, 1)?;
        let v = msg.get(&f, 0).cloned();
        self.singular(&f, v.as_ref())
      },
      WellKnown::Value => self.value(msg, top_level),
      WellKnown::Struct => {
        let f = self.field_named(msg.ty, 1)?;
        self.map(msg, &f)
      },
      WellKnown::List => {
        let f = self.field_named(msg.ty, 1)?;
        self.repeated(msg, &f)
      },
      WellKnown::Timestamp => self.timestamp(msg),
      WellKnown::Duration => self.duration(msg),
      WellKnown::FieldMask => self.field_mask(msg),
      WellKnown::Null | WellKnown::Plain => {
        self.out.push('{');
        self.indent += 1;
        let mut first = true;
        self.fields(msg, &mut first)?;
        self.indent -= 1;
        if !first {
          self.new_line();
        }
        self.out.push('}');
        Ok(())
      },
    }
  }

  fn value(&mut self, msg: &Untyped, top_level: bool) -> Result<(), String> {
    let get = |this: &Self, n: u32| -> Result<(Field, Option<Val>), String> {
      let f = this.field_named(msg.ty, n)?;
      let v = msg.get(&f, 0).cloned();
      Ok((f, v))
    };
    if let (_, Some(_)) = get(self, 1)? {
      self.out.push_str("null");
      return Ok(());
    }
    if let (_, Some(v)) = get(self, 2)? {
      let x = match v {
        Val::F64(x) => x,
        _ => 0.0,
      };
      if x.is_nan() {
        return Err(
          "google.protobuf.Value cannot encode double values for nan, because it would be parsed \
           as a string"
            .to_string(),
        );
      }
      if x.is_infinite() {
        return Err(
          "google.protobuf.Value cannot encode double values for infinity, because it would be \
           parsed as a string"
            .to_string(),
        );
      }
      self.double(x);
      return Ok(());
    }
    if let (_, Some(Val::Bytes(s))) = get(self, 3)? {
      self.quoted(&s);
      return Ok(());
    }
    if let (_, Some(v)) = get(self, 4)? {
      self.out.push_str(
        if matches!(v, Val::Bool(true)) {
          "true"
        } else {
          "false"
        },
      );
      return Ok(());
    }
    if let (f, Some(v)) = get(self, 5)? {
      return self.singular(&f, Some(&v));
    }
    if let (f, Some(v)) = get(self, 6)? {
      return self.singular(&f, Some(&v));
    }
    if top_level {
      Ok(())
    } else {
      Err("empty, non-top-level Value".to_string())
    }
  }

  fn seconds_nanos(&self, msg: &Untyped) -> Result<(i64, i32), String> {
    let secs = match msg.get(&self.field_named(msg.ty, 1)?, 0) {
      Some(Val::I64(x)) => *x,
      _ => 0,
    };
    let nanos = match msg.get(&self.field_named(msg.ty, 2)?, 0) {
      Some(Val::I32(x)) => *x,
      _ => 0,
    };
    Ok((secs, nanos))
  }

  fn timestamp(&mut self, msg: &Untyped) -> Result<(), String> {
    let (secs, nanos) = self.seconds_nanos(msg)?;
    if secs < -62135596800 {
      return Err("minimum acceptable time value is 0001-01-01T00:00:00Z".to_string());
    }
    if secs > 253402300799 {
      return Err("maximum acceptable time value is 9999-12-31T23:59:59Z".to_string());
    }
    if !(0 ..= 999_999_999).contains(&nanos) {
      return Err("nanos must be in range [0, +999,999,999]".to_string());
    }
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // `civil_from_days`, as in Howard Hinnant's algorithms.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (hour, min, sec) = (rem / 3600, (rem / 60) % 60, rem % 60);
    let mut s = format!("\"{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}");
    if nanos != 0 {
      s.push('.');
      s.push_str(&fraction(nanos.unsigned_abs()));
    }
    s.push_str("Z\"");
    self.out.push_str(&s);
    Ok(())
  }

  fn duration(&mut self, msg: &Untyped) -> Result<(), String> {
    let (secs, nanos) = self.seconds_nanos(msg)?;
    const MAX: i64 = 3652500 * 86400;
    if !(-MAX ..= MAX).contains(&secs) || !(-999_999_999 ..= 999_999_999).contains(&nanos) {
      return Err("duration out of range".to_string());
    }
    if secs != 0 && nanos != 0 && (secs < 0) != (nanos < 0) {
      return Err("nanos and seconds signs do not match".to_string());
    }
    if nanos == 0 {
      self.out.push_str(&format!("\"{secs}s\""));
      return Ok(());
    }
    let sign = if secs < 0 || nanos < 0 { "-" } else { "" };
    self.out.push_str(&format!(
      "\"{sign}{}.{}s\"",
      secs.unsigned_abs(),
      fraction(nanos.unsigned_abs())
    ));
    Ok(())
  }

  fn field_mask(&mut self, msg: &Untyped) -> Result<(), String> {
    let f = self.field_named(msg.ty, 1)?;
    self.out.push('"');
    let mut first = true;
    for i in 0 .. msg.count(&f) {
      self.comma(&mut first);
      let Some(Val::Bytes(path)) = msg.get(&f, i) else {
        continue;
      };
      let mut saw_under = false;
      let mut out = String::new();
      for &c in path {
        if c.is_ascii_lowercase() && saw_under {
          out.push(c.to_ascii_uppercase() as char);
        } else if c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'.' {
          out.push(c as char);
        } else if c == b'_' && !saw_under {
          saw_under = true;
          continue;
        } else {
          return Err("unexpected character in FieldMask".to_string());
        }
        saw_under = false;
      }
      self.out.push_str(&out);
    }
    self.out.push('"');
    Ok(())
  }

  fn any(&mut self, msg: &Untyped) -> Result<(), String> {
    let type_url_field = self.field_named(msg.ty, 1)?;
    let value_field = self.field_named(msg.ty, 2)?;
    let type_url = match msg.get(&type_url_field, 0) {
      Some(Val::Bytes(b)) => Some(b.clone()),
      _ => None,
    };
    let value = match msg.get(&value_field, 0) {
      Some(Val::Bytes(b)) => Some(b.clone()),
      _ => None,
    };
    let Some(type_url) = type_url else {
      if value.is_none() {
        self.out.push_str("{}");
        return Ok(());
      }
      return Err("broken Any: missing type URL".to_string());
    };
    self.out.push('{');
    self.indent += 1;
    self.new_line();
    self.out.push_str("\"@type\":");
    self.whitespace(" ");
    self.quoted(&type_url);
    let url = String::from_utf8_lossy(&type_url).into_owned();
    let Some(slash) = url.rfind('/') else {
      return Err(format!(
        "Invalid type URL, type URLs must be of the form 'type.googleapis.com/<typename>', got: \
         {url}"
      ));
    };
    if &url[.. slash] != "type.googleapis.com" {
      return Err(format!(
        "Invalid type URL, type URLs must be of the form 'type.googleapis.com/<typename>', got: \
         {url}"
      ));
    }
    let Some(ty) = self.pool.message_named(&url[slash + 1 ..]) else {
      return Err(format!(
        "Invalid type URL, unknown type: {}",
        &url[slash + 1 ..]
      ));
    };
    let inner = Untyped::parse(self.pool, ty, value.as_deref().unwrap_or_default())?;
    let mut first = false;
    let kind = classify(self.type_name(ty));
    if kind != WellKnown::Plain {
      if !(kind == WellKnown::Value && Self::is_empty(&inner)) {
        self.comma(&mut first);
        self.new_line();
        self.out.push_str("\"value\":");
        self.whitespace(" ");
        self.message(&inner, false)?;
      }
    } else {
      self.fields(&inner, &mut first)?;
    }
    self.indent -= 1;
    if !first {
      self.new_line();
    }
    self.out.push('}');
    Ok(())
  }
}

/// Nanoseconds as 3, 6 or 9 digits.
fn fraction(nanos: u32) -> String {
  if nanos.is_multiple_of(1_000_000) {
    format!("{:03}", nanos / 1_000_000)
  } else if nanos.is_multiple_of(1000) {
    format!("{:06}", nanos / 1000)
  } else {
    format!("{nanos:09}")
  }
}

/// The first UTF-8 scalar of `b` and its length; none for a byte that does not start one.
fn utf8_scalar(b: &[u8]) -> (Option<u32>, usize) {
  let c = b[0];
  let (lookahead, mut scalar) = match c.leading_ones() {
    0 => (0, u32::from(c)),
    2 => (1, u32::from(c & 0x1f)),
    3 => (2, u32::from(c & 0x0f)),
    4 => (3, u32::from(c & 0x07)),
    _ => return (None, 1),
  };
  let mut len = 1;
  for _ in 0 .. lookahead {
    let Some(&next) = b.get(len) else {
      return (None, len);
    };
    len += 1;
    if next >> 6 != 2 {
      return (None, len);
    }
    scalar = (scalar << 6) | u32::from(next & 0x3f);
  }
  if scalar > 0x10ffff {
    return (None, len);
  }
  (Some(scalar), len)
}

fn must_escape(u: u32) -> bool {
  matches!(
    u,
    0x3c
      | 0x3e
      | 0xfeff
      | 0xfff9
      | 0xfffa
      | 0xfffb
      | 0x00ad
      | 0x06dd
      | 0x070f
      | 0x17b4
      | 0x17b5
      | 0xe0001
  ) || [
    (0x0000, 0x001f),
    (0x007f, 0x009f),
    (0x0600, 0x0603),
    (0x200b, 0x200f),
    (0x2028, 0x202e),
    (0x2060, 0x2064),
    (0x206a, 0x206f),
    (0x1d173, 0x1d17a),
    (0xe0020, 0xe007f),
  ]
  .iter()
  .any(|&(lo, hi)| (lo ..= hi).contains(&u))
}

/// `BinaryToJsonStream`: the JSON of a message of `ty`, a new line ending it with whitespace.
pub fn binary_to_json(
  pool: &Pool,
  ty: usize,
  bytes: &[u8],
  options: PrintOptions,
) -> Result<String, String> {
  let msg = Untyped::parse(pool, ty, bytes)?;
  let mut p = Printer {
    pool,
    options,
    out: String::new(),
    indent: 0,
  };
  p.message(&msg, true)?;
  p.new_line();
  Ok(p.out)
}

/// The `content_type` and `data` of the `google.api.HttpBody` at the field path in a message:
/// `HttpBodyUtils::parseMessageByFieldPath`, merging every occurrence. None if the message does
/// not parse, which an `HttpBody` with `extensions` never does, as the recursion limit is the
/// path's length.
pub fn http_body(message: &[u8], path: &[u32]) -> Option<(Vec<u8>, Vec<u8>)> {
  let mut r = Reader {
    b: message,
    p: 0,
    limit: None,
    depth: 0,
  };
  let mut content_type = Vec::new();
  let mut data = Vec::new();
  parse_by_path(&mut r, path, &mut content_type, &mut data).then_some((content_type, data))
}

fn parse_by_path(
  r: &mut Reader<'_>,
  path: &[u32],
  content_type: &mut Vec<u8>,
  data: &mut Vec<u8>,
) -> bool {
  let Some((&first, rest)) = path.split_first() else {
    return merge_http_body(r, content_type, data);
  };
  let expected = (first << 3) | 2;
  loop {
    let tag = r.tag();
    if tag == expected {
      let Some(length) = r.varint32() else {
        return false;
      };
      let old = r.push_limit(length);
      if !parse_by_path(r, rest, content_type, data) {
        return false;
      }
      let consumed = r.p >= r.end();
      r.limit = old;
      if !consumed {
        return false;
      }
    } else if tag == 0 {
      return true;
    } else if !skip_field(r, tag, 0) {
      return false;
    }
  }
}

/// `HttpBody::MergeFromCodedStream` with no recursion left.
fn merge_http_body(r: &mut Reader<'_>, content_type: &mut Vec<u8>, data: &mut Vec<u8>) -> bool {
  loop {
    let tag = r.tag();
    if tag == 0 {
      return true;
    }
    let target = match tag {
      0x0a => &mut *content_type,
      0x12 => &mut *data,
      0x1a => return false,
      _ => {
        if !skip_field(r, tag, 0) {
          return false;
        }
        continue;
      },
    };
    let Some(length) = r.varint32() else {
      return false;
    };
    let Some(bytes) = r.raw(length as usize) else {
      return false;
    };
    *target = bytes.to_vec();
  }
}

/// `WireFormatLite::SkipField`.
fn skip_field(r: &mut Reader<'_>, tag: u32, depth: usize) -> bool {
  match tag & 7 {
    0 => r.varint64().is_some(),
    1 => r.fixed::<8>().is_some(),
    2 => r
      .varint32()
      .and_then(|len| r.raw(len as usize).map(|_| ()))
      .is_some(),
    3 => {
      if depth >= RECURSION_LIMIT {
        return false;
      }
      loop {
        let inner = r.tag();
        if inner == 0 {
          return false;
        }
        if inner & 7 == 4 {
          return inner >> 3 == tag >> 3;
        }
        if !skip_field(r, inner, depth + 1) {
          return false;
        }
      }
    },
    5 => r.fixed::<4>().is_some(),
    _ => false,
  }
}

/// The slices of Envoy's buffer of the response, which `ZeroCopyInputStreamImpl` reads a slice at a
/// time, draining what it read of one only at the next `Next`.
#[derive(Default)]
struct Slices {
  /// The bytes of each slice, and the room after them.
  slices: std::collections::VecDeque<(usize, usize)>,
  /// The bytes of the front slice read and not yet drained.
  position: usize,
}

impl Slices {
  /// `OwnedImpl::move` of a slice: a small one is copied into the last if it has room.
  fn add(&mut self, n: usize) {
    const COPY_THRESHOLD: usize = 512;
    const PAGE: usize = 4096;
    if n == 0 {
      return;
    }
    match self.slices.back_mut() {
      Some((len, room)) if n < COPY_THRESHOLD && *room >= n => {
        *len += n;
        *room -= n;
      },
      _ => self.slices.push_back((n, n.div_ceil(PAGE) * PAGE - n)),
    }
  }

  /// Reads `n` bytes, as `ReadStream` or a `LimitingInputStream` does: `Next` until they are read,
  /// then `BackUp` of what the last slice has past them.
  fn read(&mut self, n: usize) {
    if n == 0 {
      return;
    }
    let mut drain = std::mem::take(&mut self.position);
    while drain > 0 {
      let Some(front) = self.slices.front_mut() else {
        break;
      };
      if front.0 <= drain {
        drain -= front.0;
        self.slices.pop_front();
      } else {
        front.0 -= drain;
        drain = 0;
      }
    }
    let mut left = n;
    while let Some(&(len, _)) = self.slices.front() {
      if left <= len {
        self.position = left;
        return;
      }
      left -= len;
      self.slices.pop_front();
    }
  }
}

/// grpc-httpjson-transcoding's `ResponseToJsonTranslator` over its `MessageReader`.
pub struct ResponseTranslator {
  ty: usize,
  streaming: bool,
  newline_delimited: bool,
  sse: bool,
  options: PrintOptions,
  /// The response so far, not yet read.
  input: Vec<u8>,
  /// Where the bytes are in Envoy's buffer, for what it counts as stored.
  slices: Slices,
  input_finished: bool,
  message_size: Option<usize>,
  reader_finished: bool,
  first: bool,
  finished: bool,
  /// The gRPC code's name and the message of why the translation failed.
  pub status: Option<(&'static str, String)>,
}

impl ResponseTranslator {
  pub fn new(
    ty: usize,
    streaming: bool,
    newline_delimited: bool,
    sse: bool,
    options: PrintOptions,
  ) -> Self {
    ResponseTranslator {
      ty,
      streaming,
      newline_delimited,
      sse,
      options,
      input: Vec::new(),
      slices: Slices::default(),
      input_finished: false,
      message_size: None,
      reader_finished: false,
      first: true,
      finished: false,
      status: None,
    }
  }

  /// `bytesStored`: the gRPC bytes not yet translated, and those read since the last `Next`.
  pub fn stored(&self) -> usize {
    self.input.len() + self.slices.position
  }

  pub fn add(&mut self, data: &[u8]) {
    self.input.extend_from_slice(data);
    self.slices.add(data.len());
  }

  pub fn finish(&mut self) {
    self.input_finished = true;
  }

  /// `MessageReader::NextMessage`.
  fn next_message(&mut self) -> Option<Vec<u8>> {
    if self.reader_finished || self.status.is_some() {
      return None;
    }
    let size = match self.message_size {
      Some(s) => s,
      None => {
        if self.input.len() < 5 {
          self.reader_finished = self.input_finished;
          if self.reader_finished && !self.input.is_empty() {
            self.status = Some((
              "INTERNAL",
              "Incomplete gRPC frame header received".to_string(),
            ));
          }
          return None;
        }
        let header: Vec<u8> = self.input.drain(.. 5).collect();
        self.slices.read(5);
        if header[0] != 0 {
          self.status = Some((
            "INTERNAL",
            format!("Unsupported gRPC frame flag: {}", header[0]),
          ));
          return None;
        }
        let size = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        self.message_size = Some(size);
        size
      },
    };
    if self.input.len() < size {
      if self.input_finished {
        self.status = Some((
          "INTERNAL",
          format!(
            "Incomplete gRPC frame expected size: {size} actual size: {}",
            self.input.len()
          ),
        ));
      }
      return None;
    }
    self.message_size = None;
    self.slices.read(size);
    Some(self.input.drain(.. size).collect())
  }

  /// The JSON the gRPC input so far makes: `NextMessage` until there is none.
  pub fn translate(&mut self, pool: &Pool) -> Vec<u8> {
    let mut out = Vec::new();
    while !self.finished && self.status.is_none() {
      match self.next_message() {
        Some(message) => {
          if self.streaming && self.sse {
            out.extend_from_slice(b"data: ");
          } else if self.streaming && !self.newline_delimited {
            out.push(if self.first { b'[' } else { b',' });
            self.first = false;
          }
          match binary_to_json(pool, self.ty, &message, self.options) {
            Ok(json) => out.extend_from_slice(json.as_bytes()),
            Err(e) => {
              let code = if e.starts_with("Invalid type URL, unknown type") {
                "NOT_FOUND"
              } else {
                "INVALID_ARGUMENT"
              };
              self.status = Some((code, e));
              break;
            },
          }
          if self.streaming && self.sse {
            out.extend_from_slice(b"\n\n");
          } else if self.streaming && self.newline_delimited {
            out.push(b'\n');
          }
          if !self.streaming {
            self.finished = true;
          }
        },
        None if self.status.is_none() && self.streaming && self.reader_finished => {
          if !self.newline_delimited && !self.sse {
            out.extend_from_slice(if self.first { b"[]" } else { b"]" });
          }
          self.finished = true;
        },
        None => break,
      }
    }
    out
  }
}
