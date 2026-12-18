//! The messages, enums and services of a transcoder's descriptor set, built into a pool as
//! Envoy's `DescriptorPool::BuildFile` builds them, file by file.

use envoy_types::pb::google::api::HttpRule;
use prost::Message;
use std::collections::HashMap;

#[derive(Clone, PartialEq, Message)]
pub struct FileDescriptorSet {
  #[prost(message, repeated, tag = "1")]
  pub file: Vec<FileDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(string, tag = "2")]
  pub package: String,
  #[prost(string, repeated, tag = "3")]
  pub dependency: Vec<String>,
  #[prost(message, repeated, tag = "4")]
  pub message_type: Vec<DescriptorProto>,
  #[prost(message, repeated, tag = "5")]
  pub enum_type: Vec<EnumDescriptorProto>,
  #[prost(message, repeated, tag = "6")]
  pub service: Vec<ServiceDescriptorProto>,
  #[prost(string, tag = "12")]
  pub syntax: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct DescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(message, repeated, tag = "2")]
  pub field: Vec<FieldDescriptorProto>,
  #[prost(message, repeated, tag = "3")]
  pub nested_type: Vec<DescriptorProto>,
  #[prost(message, repeated, tag = "4")]
  pub enum_type: Vec<EnumDescriptorProto>,
  #[prost(message, optional, tag = "7")]
  pub options: Option<MessageOptions>,
  #[prost(message, repeated, tag = "8")]
  pub oneof_decl: Vec<OneofDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
pub struct OneofDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct MessageOptions {
  #[prost(bool, tag = "7")]
  pub map_entry: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct FieldDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(int32, tag = "3")]
  pub number: i32,
  #[prost(int32, tag = "4")]
  pub label: i32,
  #[prost(int32, tag = "5")]
  pub r#type: i32,
  #[prost(string, tag = "6")]
  pub type_name: String,
  #[prost(int32, optional, tag = "9")]
  pub oneof_index: Option<i32>,
  #[prost(string, optional, tag = "10")]
  pub json_name: Option<String>,
  #[prost(bool, tag = "17")]
  pub proto3_optional: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnumDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(message, repeated, tag = "2")]
  pub value: Vec<EnumValueDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnumValueDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(int32, tag = "2")]
  pub number: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(message, repeated, tag = "2")]
  pub method: Vec<MethodDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MethodDescriptorProto {
  #[prost(string, tag = "1")]
  pub name: String,
  #[prost(string, tag = "2")]
  pub input_type: String,
  #[prost(string, tag = "3")]
  pub output_type: String,
  #[prost(message, optional, tag = "4")]
  pub options: Option<MethodOptions>,
  #[prost(bool, tag = "5")]
  pub client_streaming: bool,
  #[prost(bool, tag = "6")]
  pub server_streaming: bool,
}

/// `google.protobuf.MethodOptions` with its `google.api.http` extension.
#[derive(Clone, PartialEq, Message)]
pub struct MethodOptions {
  #[prost(message, optional, tag = "72295728")]
  pub http: Option<HttpRule>,
}

/// What a field holds, with the index in the pool of its message or enum type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
  Double,
  Float,
  Int64,
  Uint64,
  Int32,
  Fixed64,
  Fixed32,
  Bool,
  String,
  Group(usize),
  Message(usize),
  Bytes,
  Uint32,
  Enum(usize),
  Sfixed32,
  Sfixed64,
  Sint32,
  Sint64,
}

impl Kind {
  /// `Field_Kind_Name`, as the transcoder names a scalar type in its errors.
  pub fn name(self) -> &'static str {
    match self {
      Kind::Double => "TYPE_DOUBLE",
      Kind::Float => "TYPE_FLOAT",
      Kind::Int64 => "TYPE_INT64",
      Kind::Uint64 => "TYPE_UINT64",
      Kind::Int32 => "TYPE_INT32",
      Kind::Fixed64 => "TYPE_FIXED64",
      Kind::Fixed32 => "TYPE_FIXED32",
      Kind::Bool => "TYPE_BOOL",
      Kind::String => "TYPE_STRING",
      Kind::Group(_) => "TYPE_GROUP",
      Kind::Message(_) => "TYPE_MESSAGE",
      Kind::Bytes => "TYPE_BYTES",
      Kind::Uint32 => "TYPE_UINT32",
      Kind::Enum(_) => "TYPE_ENUM",
      Kind::Sfixed32 => "TYPE_SFIXED32",
      Kind::Sfixed64 => "TYPE_SFIXED64",
      Kind::Sint32 => "TYPE_SINT32",
      Kind::Sint64 => "TYPE_SINT64",
    }
  }

  pub fn message(self) -> Option<usize> {
    match self {
      Kind::Message(m) | Kind::Group(m) => Some(m),
      _ => None,
    }
  }
}

#[derive(Debug, Clone)]
pub struct Field {
  pub name: String,
  pub json_name: String,
  pub number: u32,
  pub kind: Kind,
  pub repeated: bool,
  /// A proto2 `required` field.
  pub required: bool,
  /// A proto3 singular field that is not a message, in no oneof and not `optional`: it has a
  /// value whether or not one was set.
  pub implicit_presence: bool,
  pub oneof: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct MessageType {
  pub full_name: String,
  pub fields: Vec<Field>,
  pub map_entry: bool,
  /// Whether its file is proto3: its strings must be UTF-8, and its scalars have no presence.
  pub proto3: bool,
  pub oneofs: Vec<String>,
}

impl MessageType {
  pub fn field_by_number(&self, number: u32) -> Option<&Field> {
    self.fields.iter().find(|f| f.number == number)
  }

  pub fn field_by_name(&self, name: &str) -> Option<&Field> {
    self.fields.iter().find(|f| f.name == name)
  }

  /// `TypeInfo::FindField`: a JSON name maps to the first field with it, then fields are found by
  /// their own name.
  pub fn find_field(&self, name: &str) -> Option<&Field> {
    let name = self
      .fields
      .iter()
      .find(|f| f.json_name == name)
      .map_or(name, |f| f.name.as_str());
    self.field_by_name(name)
  }
}

#[derive(Debug, Clone)]
pub struct EnumType {
  pub full_name: String,
  pub values: Vec<(String, i32)>,
}

impl EnumType {
  pub fn name_of(&self, number: i32) -> Option<&str> {
    self
      .values
      .iter()
      .find(|(_, n)| *n == number)
      .map(|(name, _)| name.as_str())
  }

  pub fn number_of(&self, name: &str) -> Option<i32> {
    self
      .values
      .iter()
      .find(|(n, _)| n == name)
      .map(|(_, number)| *number)
  }
}

#[derive(Debug, Clone)]
pub struct Method {
  pub name: String,
  pub full_name: String,
  pub service: String,
  pub input: usize,
  pub output: usize,
  pub client_streaming: bool,
  pub server_streaming: bool,
  pub http: Option<HttpRule>,
}

#[derive(Debug, Clone, Copy)]
enum Symbol {
  Message(usize),
  Enum(usize),
  Other,
}

#[derive(Default)]
pub struct Pool {
  pub messages: Vec<MessageType>,
  pub enums: Vec<EnumType>,
  symbols: HashMap<String, Symbol>,
  files: HashMap<String, FileDescriptorProto>,
  services: HashMap<String, Vec<Method>>,
}

const BUILD_ERROR: &str = "transcoding_filter: Unable to build proto descriptor pool";

/// A message type and its file's scope, to resolve its fields' types once every type is known.
struct Pending {
  index: usize,
  scope: String,
  fields: Vec<FieldDescriptorProto>,
}

impl Pool {
  pub fn message_named(&self, name: &str) -> Option<usize> {
    match self.symbols.get(name) {
      Some(Symbol::Message(m)) => Some(*m),
      _ => None,
    }
  }

  pub fn has_symbol(&self, name: &str) -> bool {
    self.symbols.contains_key(name)
  }

  pub fn service(&self, name: &str) -> Option<&[Method]> {
    self.services.get(name).map(Vec::as_slice)
  }

  /// `DescriptorPool::BuildFile`: the file's dependencies must be built already, and its names
  /// must be new and resolve.
  pub fn build_file(&mut self, file: FileDescriptorProto) -> Result<(), String> {
    if let Some(built) = self.files.get(&file.name) {
      return if *built == file {
        Ok(())
      } else {
        Err(BUILD_ERROR.to_string())
      };
    }
    if file.dependency.iter().any(|d| !self.files.contains_key(d)) {
      return Err(BUILD_ERROR.to_string());
    }
    let proto3 = file.syntax == "proto3";
    let mut pending = Vec::new();
    let mut added = Vec::new();
    let package = file.package.clone();
    if !package.is_empty() {
      // A package's name and its parents' are symbols that types may share.
      let mut name = String::new();
      for part in package.split('.') {
        if !name.is_empty() {
          name.push('.');
        }
        name.push_str(part);
        match self.symbols.get(&name) {
          None => {
            self.symbols.insert(name.clone(), Symbol::Other);
            added.push(name.clone());
          },
          Some(Symbol::Other) => {},
          Some(_) => return self.undo(added),
        }
      }
    }
    for m in &file.message_type {
      if self
        .add_message(&package, m, proto3, &mut pending, &mut added)
        .is_err()
      {
        return self.undo(added);
      }
    }
    for e in &file.enum_type {
      if self.add_enum(&package, e, &mut added).is_err() {
        return self.undo(added);
      }
    }
    let mut services = Vec::new();
    for s in &file.service {
      let full = join(&package, &s.name);
      if self.symbols.contains_key(&full) {
        return self.undo(added);
      }
      self.symbols.insert(full.clone(), Symbol::Other);
      added.push(full.clone());
      let mut methods = Vec::new();
      for m in &s.method {
        let (Some(Symbol::Message(input)), Some(Symbol::Message(output))) = (
          self.resolve(&full, &m.input_type),
          self.resolve(&full, &m.output_type),
        ) else {
          return self.undo(added);
        };
        methods.push(Method {
          name: m.name.clone(),
          full_name: format!("{full}.{}", m.name),
          service: full.clone(),
          input,
          output,
          client_streaming: m.client_streaming,
          server_streaming: m.server_streaming,
          http: m.options.as_ref().and_then(|o| o.http.clone()),
        });
      }
      services.push((full, methods));
    }
    for p in pending {
      let mut fields = Vec::with_capacity(p.fields.len());
      for f in &p.fields {
        let Some(field) = self.field(&p.scope, f, proto3) else {
          return self.undo(added);
        };
        fields.push(field);
      }
      self.messages[p.index].fields = fields;
    }
    self.services.extend(services);
    self.files.insert(file.name.clone(), file);
    Ok(())
  }

  fn undo(&mut self, added: Vec<String>) -> Result<(), String> {
    for name in added {
      self.symbols.remove(&name);
    }
    Err(BUILD_ERROR.to_string())
  }

  fn add_message(
    &mut self,
    scope: &str,
    m: &DescriptorProto,
    proto3: bool,
    pending: &mut Vec<Pending>,
    added: &mut Vec<String>,
  ) -> Result<(), ()> {
    let full = join(scope, &m.name);
    if m.name.is_empty() || self.symbols.contains_key(&full) {
      return Err(());
    }
    let index = self.messages.len();
    self.messages.push(MessageType {
      full_name: full.clone(),
      fields: Vec::new(),
      map_entry: m.options.as_ref().is_some_and(|o| o.map_entry),
      proto3,
      oneofs: m.oneof_decl.iter().map(|o| o.name.clone()).collect(),
    });
    self.symbols.insert(full.clone(), Symbol::Message(index));
    added.push(full.clone());
    pending.push(Pending {
      index,
      scope: full.clone(),
      fields: m.field.clone(),
    });
    for n in &m.nested_type {
      self.add_message(&full, n, proto3, pending, added)?;
    }
    for e in &m.enum_type {
      self.add_enum(&full, e, added)?;
    }
    Ok(())
  }

  fn add_enum(
    &mut self,
    scope: &str,
    e: &EnumDescriptorProto,
    added: &mut Vec<String>,
  ) -> Result<(), ()> {
    let full = join(scope, &e.name);
    if e.name.is_empty() || self.symbols.contains_key(&full) {
      return Err(());
    }
    self
      .symbols
      .insert(full.clone(), Symbol::Enum(self.enums.len()));
    added.push(full.clone());
    self.enums.push(EnumType {
      full_name: full,
      values: e.value.iter().map(|v| (v.name.clone(), v.number)).collect(),
    });
    Ok(())
  }

  fn field(&self, scope: &str, f: &FieldDescriptorProto, proto3: bool) -> Option<Field> {
    let named = || self.resolve(scope, &f.type_name);
    let kind = match f.r#type {
      1 => Kind::Double,
      2 => Kind::Float,
      3 => Kind::Int64,
      4 => Kind::Uint64,
      5 => Kind::Int32,
      6 => Kind::Fixed64,
      7 => Kind::Fixed32,
      8 => Kind::Bool,
      9 => Kind::String,
      10 => match named()? {
        Symbol::Message(m) => Kind::Group(m),
        _ => return None,
      },
      11 => match named()? {
        Symbol::Message(m) => Kind::Message(m),
        _ => return None,
      },
      12 => Kind::Bytes,
      13 => Kind::Uint32,
      14 => match named()? {
        Symbol::Enum(e) => Kind::Enum(e),
        _ => return None,
      },
      15 => Kind::Sfixed32,
      16 => Kind::Sfixed64,
      17 => Kind::Sint32,
      18 => Kind::Sint64,
      // A field whose type protoc left to resolve.
      0 => match named()? {
        Symbol::Message(m) => Kind::Message(m),
        Symbol::Enum(e) => Kind::Enum(e),
        Symbol::Other => return None,
      },
      _ => return None,
    };
    if f.name.is_empty() || f.number <= 0 {
      return None;
    }
    let repeated = f.label == 3;
    Some(Field {
      json_name: f.json_name.clone().unwrap_or_else(|| json_name(&f.name)),
      name: f.name.clone(),
      number: f.number as u32,
      kind,
      repeated,
      required: f.label == 2,
      implicit_presence: proto3
        && !repeated
        && kind.message().is_none()
        && f.oneof_index.is_none()
        && !f.proto3_optional,
      oneof: f.oneof_index.filter(|_| !f.proto3_optional),
    })
  }

  /// `DescriptorBuilder::LookupSymbol`: a name with a leading dot is whole; any other is looked
  /// for in its scope, then in each scope around it.
  fn resolve(&self, scope: &str, name: &str) -> Option<Symbol> {
    if let Some(full) = name.strip_prefix('.') {
      return self.symbols.get(full).copied();
    }
    let mut scope = scope;
    loop {
      if let Some(s) = self.symbols.get(&join(scope, name)) {
        return Some(*s);
      }
      if scope.is_empty() {
        return None;
      }
      scope = scope.rfind('.').map_or("", |i| &scope[.. i]);
    }
  }
}

fn join(scope: &str, name: &str) -> String {
  if scope.is_empty() {
    name.to_string()
  } else {
    format!("{scope}.{name}")
  }
}

/// `ToJsonName`: lower camel case, an underscore capitalizing the letter after it.
pub fn json_name(name: &str) -> String {
  let mut out = String::with_capacity(name.len());
  let mut upper = false;
  for c in name.chars() {
    if c == '_' {
      upper = true;
    } else if upper {
      out.push(c.to_ascii_uppercase());
      upper = false;
    } else {
      out.push(c);
    }
  }
  out
}

fn scalar(name: &str, number: i32, r#type: i32, label: i32) -> FieldDescriptorProto {
  FieldDescriptorProto {
    name: name.to_string(),
    number,
    label,
    r#type,
    json_name: Some(json_name(name)),
    ..Default::default()
  }
}

/// `google/protobuf/any.proto`, which the transcoder adds for `google.rpc.Status` if the
/// descriptor set has no `google.protobuf.Any`.
pub fn any_file() -> FileDescriptorProto {
  FileDescriptorProto {
    name: "google/protobuf/any.proto".to_string(),
    package: "google.protobuf".to_string(),
    message_type: vec![DescriptorProto {
      name: "Any".to_string(),
      field: vec![scalar("type_url", 1, 9, 1), scalar("value", 2, 12, 1)],
      ..Default::default()
    }],
    syntax: "proto3".to_string(),
    ..Default::default()
  }
}

/// `google/rpc/status.proto`, which the transcoder adds to convert gRPC statuses if the
/// descriptor set has no `google.rpc.Status`.
pub fn status_file() -> FileDescriptorProto {
  let mut details = scalar("details", 3, 11, 3);
  details.type_name = ".google.protobuf.Any".to_string();
  FileDescriptorProto {
    name: "google/rpc/status.proto".to_string(),
    package: "google.rpc".to_string(),
    dependency: vec!["google/protobuf/any.proto".to_string()],
    message_type: vec![DescriptorProto {
      name: "Status".to_string(),
      field: vec![scalar("code", 1, 5, 1), scalar("message", 2, 9, 1), details],
      ..Default::default()
    }],
    syntax: "proto3".to_string(),
    ..Default::default()
  }
}
