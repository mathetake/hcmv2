//! An expression made ready to evaluate, and its evaluation, as Envoy's
//! `source/extensions/filters/common/expr/evaluator.cc` sets cel-cpp up to do it: without
//! comprehensions and list concatenation, and with string concatenation, conversions to strings
//! and the strings extension only where a `cel_config` turns them on.

use super::ast::{Constant, Expr, MAX_DEPTH};
use super::attributes::Root;
use super::value::{Attributes, Error as Failure, Map, Type, Value};
use super::{strings, time};
use envoy_types::pb::envoy::config::core::v3::CelExpressionConfig;
use envoy_types::pb::xds::r#type::v3::CelExpression;
use regex::Regex;
use std::borrow::Cow;
use std::cell::Cell;
use std::cmp::Ordering;
use std::rc::Rc;

/// What of the language a configuration turns on, as `CelExpressionConfig` does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
  /// `string(value)`.
  pub string_conversion: bool,
  /// `+` of two strings, or of two bytes.
  pub string_concat: bool,
  /// The functions of cel-cpp's strings extension, such as `split` and `format`.
  pub string_functions: bool,
}

impl Options {
  pub fn new(config: Option<&CelExpressionConfig>) -> Result<Self, String> {
    let Some(config) = config else {
      return Ok(Self::default());
    };
    Ok(Self {
      string_conversion: config.enable_string_conversion,
      string_concat: config.enable_string_concat,
      string_functions: config.enable_string_functions,
    })
  }
}

/// An expression that can be evaluated.
#[derive(Debug)]
pub struct Program {
  root: Node,
}

#[derive(Debug)]
enum Node {
  Const(Constant),
  Root(Root),
  /// `metadata`.
  Metadata,
  /// An identifier that names a type.
  Type(Type),
  /// An identifier that names nothing.
  Unknown,
  Select {
    operand: Box<Node>,
    field: Box<str>,
    test_only: bool,
  },
  /// `&&` of each, in order.
  And(Vec<Node>),
  Or(Vec<Node>),
  /// `condition ? then : otherwise`.
  Ternary(Box<[Node; 3]>),
  Call(Function, Vec<Node>),
  /// `matches` with a pattern that is a constant, which is compiled once.
  Matches(Box<Node>, Regex),
  List(Vec<Node>),
  Map(Vec<(Node, Node)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
  Equal,
  NotEqual,
  Less,
  LessOrEqual,
  Greater,
  GreaterOrEqual,
  Not,
  NotStrictlyFalse,
  Negate,
  Add,
  /// `+` that joins strings and bytes too.
  AddOrConcat,
  Subtract,
  Multiply,
  Divide,
  Modulo,
  In,
  Index,
  Size,
  Contains,
  StartsWith,
  EndsWith,
  Matches,
  ToBool,
  ToString,
  ToBytes,
  ToDouble,
  ToInt,
  ToUint,
  ToDuration,
  ToTimestamp,
  Dyn,
  TypeOf,
  Time(time::Part),
  ReExtract,
  ReCapture,
  ReCaptureN,
  Split,
  LowerAscii,
  UpperAscii,
  Replace,
  CharAt,
  IndexOf,
  LastIndexOf,
  Substring,
  Trim,
  Format,
  Quote,
  Join,
  Reverse,
}

/// The function of the name, with or without a receiver, that takes `count` arguments, the
/// receiver among them.
fn function(name: &str, receiver: bool, count: usize, options: Options) -> Option<Function> {
  use Function::*;
  if options.string_functions {
    // The strings extension's, all but `strings.quote` called on what they work on.
    let found = match (name, receiver, count) {
      ("split", true, 2 | 3) => Some(Split),
      ("lowerAscii", true, 1) => Some(LowerAscii),
      ("upperAscii", true, 1) => Some(UpperAscii),
      ("replace", true, 3 | 4) => Some(Replace),
      ("charAt", true, 2) => Some(CharAt),
      ("indexOf", true, 2 | 3) => Some(IndexOf),
      ("lastIndexOf", true, 2 | 3) => Some(LastIndexOf),
      ("substring", true, 2 | 3) => Some(Substring),
      ("trim", true, 1) => Some(Trim),
      ("format", true, 2) => Some(Format),
      ("strings.quote", false, 1) => Some(Quote),
      ("join", true, 1 | 2) => Some(Join),
      ("reverse", true, 1) => Some(Reverse),
      _ => None,
    };
    if found.is_some() {
      return found;
    }
  }
  Some(match (name, receiver, count) {
    ("_+_", false, 2) if options.string_concat => AddOrConcat,
    ("string", false, 1) if options.string_conversion => ToString,
    ("_==_", false, 2) => Equal,
    ("_!=_", false, 2) => NotEqual,
    ("_<_", false, 2) => Less,
    ("_<=_", false, 2) => LessOrEqual,
    ("_>_", false, 2) => Greater,
    ("_>=_", false, 2) => GreaterOrEqual,
    ("!_", false, 1) => Not,
    ("@not_strictly_false" | "__not_strictly_false__", false, 1) => NotStrictlyFalse,
    ("-_", false, 1) => Negate,
    ("_+_", false, 2) => Add,
    ("_-_", false, 2) => Subtract,
    ("_*_", false, 2) => Multiply,
    ("_/_", false, 2) => Divide,
    ("_%_", false, 2) => Modulo,
    ("@in" | "in" | "_in_", false, 2) => In,
    ("_[_]", false, 2) => Index,
    ("size", _, 1) => Size,
    ("contains", _, 2) => Contains,
    ("startsWith", _, 2) => StartsWith,
    ("endsWith", _, 2) => EndsWith,
    ("matches", _, 2) => Matches,
    ("bool", false, 1) => ToBool,
    ("bytes", false, 1) => ToBytes,
    ("double", false, 1) => ToDouble,
    ("int", false, 1) => ToInt,
    ("uint", false, 1) => ToUint,
    ("duration", false, 1) => ToDuration,
    ("timestamp", false, 1) => ToTimestamp,
    ("dyn", false, 1) => Dyn,
    ("type", false, 1) => TypeOf,
    ("re.extract", false, 3) => ReExtract,
    ("re.capture", false, 2) => ReCapture,
    ("re.captureN", false, 2) => ReCaptureN,
    (_, true, 1 | 2) => Time(time::Part::named(name)?),
    _ => return None,
  })
}

impl Program {
  /// The program of the expression that `text` is.
  pub fn parse(text: &str) -> Result<Self, String> {
    Self::new(&super::parser::parse(text)?, Options::default())
  }

  pub fn new(e: &Expr, options: Options) -> Result<Self, String> {
    Ok(Self {
      root: compile(e, options, 0)?,
    })
  }

  /// The program of an `xds.type.v3.CelExpression`, as `CompiledExpression::Create` takes one:
  /// the checked expression, else the parsed one. The text of `cel_expr_string` is not read.
  pub fn of_xds(e: &CelExpression, options: Options) -> Result<Self, String> {
    let expr = if let Some(checked) = &e.cel_expr_checked {
      checked.expr.as_ref()
    } else if let Some(parsed) = &e.cel_expr_parsed {
      parsed.expr.as_ref()
    } else {
      crate::deprecated::cel_expression(e)?;
      return Err("CEL expression not set.".to_string());
    };
    let none = Default::default();
    Self::new(&Expr::from_proto(expr.unwrap_or(&none))?, options)
  }

  /// The expression's value for a stream.
  pub fn evaluate<'a>(&'a self, attributes: &'a dyn Attributes<'a>) -> Value<'a> {
    let evaluation = Evaluation {
      attributes,
      response: Cell::new(false),
    };
    evaluation.value(&self.root)
  }

  /// Whether the expression is true of a stream, and whether telling so read `response`.
  pub fn decide<'a>(&'a self, attributes: &'a dyn Attributes<'a>) -> (bool, bool) {
    let evaluation = Evaluation {
      attributes,
      response: Cell::new(false),
    };
    let matched = matches!(evaluation.value(&self.root), Value::Bool(true));
    (matched, evaluation.response.get())
  }

  /// Whether the expression is true of a stream: neither false, nor an error, nor a value that
  /// is no bool.
  pub fn matches<'a>(&'a self, attributes: &'a dyn Attributes<'a>) -> bool {
    matches!(self.evaluate(attributes), Value::Bool(true))
  }
}

/// Refuses `name.key` where it is an attribute that Envoy has and HCM v2 has not.
fn supported(operand: &Expr, key: &str) -> Result<(), String> {
  let Expr::Ident(name) = operand else {
    return Ok(());
  };
  let lacking = match Root::named(name) {
    Some(root) => root.lacks(key),
    None => name == "metadata" && key == "typed_filter_metadata",
  };
  if lacking {
    return Err(format!("the attribute {name}.{key} is not supported yet"));
  }
  Ok(())
}

fn compile(e: &Expr, options: Options, depth: usize) -> Result<Node, String> {
  if depth > MAX_DEPTH {
    return Err("expression is nested too deep".to_string());
  }
  let next = |e: &Expr| compile(e, options, depth + 1);
  Ok(match e {
    Expr::Const(c) => Node::Const(c.clone()),
    Expr::Ident(name) => match Root::named(name) {
      Some(root) => Node::Root(root),
      None if name == "metadata" => Node::Metadata,
      None => Type::named(name).map_or(Node::Unknown, Node::Type),
    },
    Expr::Select {
      operand,
      field,
      test_only,
    } => {
      supported(operand, field)?;
      Node::Select {
        operand: Box::new(next(operand)?),
        field: field.as_str().into(),
        test_only: *test_only,
      }
    },
    Expr::Call {
      function: name,
      target,
      args,
    } => {
      let unknown = || format!("No overload found in reference resolve step for {name}");
      match (name.as_str(), target, args.as_slice()) {
        ("_&&_" | "_||_", None, [_, _]) => {
          // A chain of one operator is one node, however long it is.
          let and = name == "_&&_";
          let mut operands = Vec::new();
          let mut pending = vec![e];
          while let Some(operand) = pending.pop() {
            match operand {
              Expr::Call {
                function,
                target: None,
                args,
              } if function == name && args.len() == 2 => {
                pending.push(&args[1]);
                pending.push(&args[0]);
              },
              _ => operands.push(next(operand)?),
            }
          }
          if and {
            Node::And(operands)
          } else {
            Node::Or(operands)
          }
        },
        ("_?_:_", None, [condition, then, otherwise]) => {
          Node::Ternary(Box::new([next(condition)?, next(then)?, next(otherwise)?]))
        },
        ("_&&_" | "_||_" | "_?_:_", ..) => return Err(unknown()),
        _ => {
          // Functions in the namespaces `re` and `strings` are written as calls on them.
          let namespaced = match target.as_deref() {
            Some(Expr::Ident(namespace)) if namespace == "re" || namespace == "strings" => {
              Some(format!("{namespace}.{name}"))
            },
            _ => None,
          };
          let (name, target) = match &namespaced {
            Some(name) => (name.as_str(), None),
            None => (name.as_str(), target.as_deref()),
          };
          if let ("_[_]", None, [map, Expr::Const(Constant::String(key))]) =
            (name, target, args.as_slice())
          {
            supported(map, key)?;
          }
          let all = target.into_iter().chain(args);
          let mut nodes = all.map(next).collect::<Result<Vec<_>, _>>()?;
          let function =
            function(name, target.is_some(), nodes.len(), options).ok_or_else(unknown)?;
          match (function, nodes.as_slice()) {
            (Function::Matches, [_, Node::Const(Constant::String(pattern))]) => {
              let regex = Regex::new(pattern).map_err(|e| format!("invalid regex: {e}"))?;
              nodes.truncate(1);
              Node::Matches(Box::new(nodes.remove(0)), regex)
            },
            _ => Node::Call(function, nodes),
          }
        },
      }
    },
    Expr::List(elements) => Node::List(elements.iter().map(next).collect::<Result<_, _>>()?),
    Expr::Map(entries) => Node::Map(
      entries
        .iter()
        .map(|(k, v)| Ok((next(k)?, next(v)?)))
        .collect::<Result<_, String>>()?,
    ),
    Expr::Message(name) => {
      return Err(format!(
        "Invalid struct creation: missing type info for '{name}'"
      ))
    },
    Expr::Comprehension => return Err("Comprehension support is disabled".to_string()),
  })
}

struct Evaluation<'a> {
  attributes: &'a dyn Attributes<'a>,
  /// `response` was read, as `needs_response_path_data` says.
  response: Cell<bool>,
}

/// The value of a bool.
fn bool<'a>(b: bool) -> Value<'a> {
  Value::Bool(b)
}

fn error<'a>(e: Failure) -> Value<'a> {
  Value::Error(e)
}

const NO_OVERLOAD: Value<'static> = Value::Error(Failure::NoSuchOverload);

impl<'a> Evaluation<'a> {
  fn value(&self, node: &'a Node) -> Value<'a> {
    match node {
      Node::Const(c) => match c {
        Constant::Null => Value::Null,
        Constant::Bool(v) => Value::Bool(*v),
        Constant::Int(v) => Value::Int(*v),
        Constant::Uint(v) => Value::Uint(*v),
        Constant::Double(v) => Value::Double(*v),
        Constant::String(v) => Value::str(v),
        Constant::Bytes(v) => Value::Bytes(Cow::Borrowed(v)),
      },
      Node::Root(root) => {
        if *root == Root::Response {
          self.response.set(true);
        }
        if self.attributes.has(*root) {
          Value::Map(Map::Attributes(*root))
        } else {
          error(Failure::NoSuchAttribute)
        }
      },
      Node::Type(t) => Value::Type(*t),
      Node::Metadata => match self.attributes.metadata() {
        Some(metadata) => Value::Metadata(metadata),
        None => error(Failure::NoSuchAttribute),
      },
      Node::Unknown => error(Failure::NoSuchAttribute),
      Node::Select {
        operand,
        field,
        test_only,
      } => self.select(self.value(operand), field, *test_only),
      Node::And(operands) => self.logical(operands, false),
      Node::Or(operands) => self.logical(operands, true),
      Node::Ternary(nodes) => match self.value(&nodes[0]) {
        Value::Bool(true) => self.value(&nodes[1]),
        Value::Bool(false) => self.value(&nodes[2]),
        e @ Value::Error(_) => e,
        _ => NO_OVERLOAD,
      },
      Node::Matches(target, regex) => match self.value(target) {
        Value::String(s) => bool(regex.is_match(&s)),
        e @ Value::Error(_) => e,
        _ => NO_OVERLOAD,
      },
      Node::List(elements) => {
        let mut values = Vec::with_capacity(elements.len());
        for element in elements {
          match self.value(element) {
            e @ Value::Error(_) => return e,
            v => values.push(v),
          }
        }
        Value::List(values.into())
      },
      Node::Map(entries) => {
        let mut values: Vec<(Value, Value)> = Vec::with_capacity(entries.len());
        for (key, value) in entries {
          let key = match self.value(key) {
            e @ Value::Error(_) => return e,
            key @ (Value::Bool(_) | Value::Int(_) | Value::Uint(_) | Value::String(_)) => key,
            // Only these types are keys.
            _ => return error(Failure::Invalid),
          };
          if values.iter().any(|(k, _)| k.same_key(&key)) {
            return error(Failure::Invalid);
          }
          match self.value(value) {
            e @ Value::Error(_) => return e,
            v => values.push((key, v)),
          }
        }
        Value::Map(Map::Entries(values.into()))
      },
      Node::Call(function, nodes) => {
        // Every function but the logical ones, which are not calls here, is strict: an
        // argument that is an error is the call's value.
        let mut args: [Value<'a>; 4] = [Value::Null, Value::Null, Value::Null, Value::Null];
        for (arg, node) in args.iter_mut().zip(nodes) {
          match self.value(node) {
            e @ Value::Error(_) if *function != Function::NotStrictlyFalse => return e,
            v => *arg = v,
          }
        }
        self.call(*function, &args[.. nodes.len()])
      },
    }
  }

  /// `&&` of the operands, or `||` with `or`: the value that decides is the result wherever it
  /// is among them, so that an error beside it does not matter.
  fn logical(&self, operands: &'a [Node], or: bool) -> Value<'a> {
    let mut failed = None;
    for operand in operands {
      match self.value(operand) {
        Value::Bool(b) if b == or => return bool(or),
        Value::Bool(_) => {},
        e @ Value::Error(_) => failed = failed.or(Some(e)),
        _ => failed = failed.or(Some(NO_OVERLOAD)),
      }
    }
    failed.unwrap_or(bool(!or))
  }

  fn select(&self, operand: Value<'a>, field: &'a str, test_only: bool) -> Value<'a> {
    match operand {
      Value::Map(map) => {
        let value = map.get(&Value::str(field), self.attributes);
        match (value, test_only) {
          (value, true) => bool(value.is_some()),
          (Some(value), false) => value,
          (None, false) => error(Failure::NoSuchKey),
        }
      },
      Value::Metadata(metadata) => match (field, test_only) {
        ("filter_metadata", false) => Value::Map(Map::FilterMetadata(metadata)),
        ("filter_metadata", true) => bool(!metadata.filter_metadata.is_empty()),
        ("typed_filter_metadata", true) => bool(!metadata.typed_filter_metadata.is_empty()),
        _ => error(Failure::NoSuchField),
      },
      e @ Value::Error(_) => e,
      _ => error(Failure::NoSuchField),
    }
  }

  fn call(&self, function: Function, args: &[Value<'a>]) -> Value<'a> {
    use Function::*;
    use Value::*;
    let ordered = |test: fn(Ordering) -> bool| match args[0].compare(&args[1]) {
      Ok(order) => bool(order.is_some_and(test)),
      Err(e) => error(e),
    };
    match (function, args) {
      (Equal, [a, b]) => a.equals(b, self.attributes).map_or(NO_OVERLOAD, bool),
      (NotEqual, [a, b]) => a
        .equals(b, self.attributes)
        .map_or(NO_OVERLOAD, |equal| bool(!equal)),
      (Less, _) => ordered(Ordering::is_lt),
      (LessOrEqual, _) => ordered(Ordering::is_le),
      (Greater, _) => ordered(Ordering::is_gt),
      (GreaterOrEqual, _) => ordered(Ordering::is_ge),
      (Not, [Bool(b)]) => bool(!b),
      (NotStrictlyFalse, [Bool(b)]) => bool(*b),
      (NotStrictlyFalse, [_]) => bool(true),
      (Negate, [Int(v)]) => v.checked_neg().map_or(error(Failure::Overflow), Int),
      (Negate, [Double(v)]) => Double(-v),
      (AddOrConcat, [String(a), String(b)]) => {
        String(Cow::Owned([a.as_ref(), b.as_ref()].concat()))
      },
      (AddOrConcat, [Bytes(a), Bytes(b)]) => Bytes(Cow::Owned([a.as_ref(), b.as_ref()].concat())),
      (AddOrConcat, [a, b]) => arithmetic(Add, a, b),
      (Add | Subtract | Multiply | Divide | Modulo, [a, b]) => arithmetic(function, a, b),
      (In, [element, List(list)]) => bool(
        list
          .iter()
          .any(|v| v.equals(element, self.attributes) == Some(true)),
      ),
      (In, [key, Map(map)]) => match key {
        Bool(_) | Int(_) | Uint(_) | String(_) => bool(map.get(key, self.attributes).is_some()),
        Double(d) => match whole(*d) {
          Some(key) => bool(map.get(&key, self.attributes).is_some()),
          None => bool(false),
        },
        _ => NO_OVERLOAD,
      },
      (Index, [List(list), index]) => {
        let at = match index {
          Int(i) => usize::try_from(*i).ok(),
          Uint(i) => usize::try_from(*i).ok(),
          Double(d) => match whole(*d) {
            Some(Int(i)) => usize::try_from(i).ok(),
            Some(Uint(i)) => usize::try_from(i).ok(),
            _ => None,
          },
          _ => return NO_OVERLOAD,
        };
        at.and_then(|at| list.get(at))
          .cloned()
          .unwrap_or(error(Failure::NoSuchKey))
      },
      (Index, [Map(map), key]) => {
        let found = match key {
          Bool(_) | Int(_) | Uint(_) | String(_) => map.get(key, self.attributes),
          Double(d) => whole(*d).and_then(|key| map.get(&key, self.attributes)),
          _ => return NO_OVERLOAD,
        };
        found.unwrap_or(error(Failure::NoSuchKey))
      },
      (Size, [String(s)]) => Int(s.chars().count() as i64),
      (Size, [Bytes(b)]) => Int(b.len() as i64),
      (Size, [List(list)]) => Int(list.len() as i64),
      (Size, [Map(map)]) => Int(map.size() as i64),
      (Contains, [String(s), String(part)]) => bool(s.contains(part.as_ref())),
      (StartsWith, [String(s), String(part)]) => bool(s.starts_with(part.as_ref())),
      (EndsWith, [String(s), String(part)]) => bool(s.ends_with(part.as_ref())),
      (Matches, [String(s), String(pattern)]) => match Regex::new(pattern) {
        Ok(regex) => bool(regex.is_match(s)),
        Err(_) => error(Failure::Invalid),
      },
      (ToBool, [Bool(b)]) => bool(*b),
      (ToBool, [String(s)]) => match s.as_ref() {
        "true" | "True" | "TRUE" | "t" | "1" => bool(true),
        "false" | "FALSE" | "False" | "f" | "0" => bool(false),
        _ => error(Failure::Invalid),
      },
      (ToString, [String(s)]) => String(s.clone()),
      (ToString, [Bytes(b)]) => match std::str::from_utf8(b) {
        Ok(s) => String(Cow::Owned(s.to_string())),
        Err(_) => error(Failure::Invalid),
      },
      (ToString, [Bool(b)]) => String(Cow::Owned(b.to_string())),
      (ToString, [Int(v)]) => String(Cow::Owned(v.to_string())),
      (ToString, [Uint(v)]) => String(Cow::Owned(v.to_string())),
      (ToString, [Double(v)]) => String(Cow::Owned(format_double(*v))),
      (ToString, [Duration(d)]) => String(Cow::Owned(time::format_duration(*d))),
      (ToString, [Timestamp(t)]) => String(Cow::Owned(time::format_timestamp(*t))),
      (ToBytes, [Bytes(b)]) => Bytes(b.clone()),
      (ToBytes, [String(s)]) => Bytes(match s {
        Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
        Cow::Owned(s) => Cow::Owned(s.clone().into_bytes()),
      }),
      (ToDouble, [Double(v)]) => Double(*v),
      (ToDouble, [Int(v)]) => Double(*v as f64),
      (ToDouble, [Uint(v)]) => Double(*v as f64),
      (ToDouble, [String(s)]) => simple_atod(s).map_or(error(Failure::Invalid), Double),
      (ToInt, [Int(v)]) => Int(*v),
      (ToInt, [Bool(b)]) => Int(i64::from(*b)),
      (ToInt, [Uint(v)]) => i64::try_from(*v).map_or(error(Failure::Overflow), Int),
      // The bounds are those of an integer, neither of which a double may be.
      (ToInt, [Double(v)]) if v.is_finite() && *v > -TWO_TO_63 && *v < TWO_TO_63 => Int(*v as i64),
      (ToInt, [Double(_)]) => error(Failure::Overflow),
      (ToInt, [String(s)]) => {
        super::attributes::simple_atoi(s).map_or(error(Failure::Invalid), Int)
      },
      (ToInt, [Timestamp(ns)]) => Int(ns.div_euclid(time::SECOND) as i64),
      (ToUint, [Uint(v)]) => Uint(*v),
      (ToUint, [Int(v)]) => u64::try_from(*v).map_or(error(Failure::Overflow), Uint),
      (ToUint, [Double(v)]) if v.is_finite() && *v >= 0.0 && *v < 2.0 * TWO_TO_63 => {
        Uint(*v as u64)
      },
      (ToUint, [Double(_)]) => error(Failure::Overflow),
      (ToUint, [String(s)]) => simple_atou(s).map_or(error(Failure::Invalid), Uint),
      (ToDuration, [Duration(d)]) => Duration(*d),
      (ToDuration, [String(s)]) => {
        time::parse_duration(s).map_or(error(Failure::Invalid), Duration)
      },
      (ToTimestamp, [Timestamp(t)]) => Timestamp(*t),
      (ToTimestamp, [Int(seconds)]) => time::timestamp(i128::from(*seconds) * time::SECOND),
      (ToTimestamp, [String(s)]) => {
        time::parse_timestamp(s).map_or(error(Failure::Invalid), Timestamp)
      },
      (Dyn, [v]) => v.clone(),
      (TypeOf, [v]) => v.kind().map_or(NO_OVERLOAD, Value::Type),
      (Time(part), [Timestamp(t)]) => time::of_timestamp(part, *t, None),
      (Time(part), [Timestamp(t), String(zone)]) => time::of_timestamp(part, *t, Some(zone)),
      (Time(part), [Duration(d)]) => time::of_duration(part, *d),
      (ReExtract, [String(s), String(pattern), String(rewrite)]) => re_extract(s, pattern, rewrite),
      (ReCapture, [String(s), String(pattern)]) => re_capture(s, pattern),
      (ReCaptureN, [String(s), String(pattern)]) => re_capture_n(s, pattern),
      (Split, [String(s), String(delimiter)]) => strings::split(s, delimiter, -1),
      (Split, [String(s), String(delimiter), Int(limit)]) => strings::split(s, delimiter, *limit),
      (LowerAscii, [String(s)]) => String(Cow::Owned(s.to_ascii_lowercase())),
      (UpperAscii, [String(s)]) => String(Cow::Owned(s.to_ascii_uppercase())),
      (Replace, [String(s), String(needle), String(with)]) => strings::replace(s, needle, with, -1),
      (Replace, [String(s), String(needle), String(with), Int(limit)]) => {
        strings::replace(s, needle, with, *limit)
      },
      (CharAt, [String(s), Int(pos)]) => strings::char_at(s, *pos),
      (IndexOf, [String(s), String(needle)]) => strings::index_of(s, needle, None),
      (IndexOf, [String(s), String(needle), Int(from)]) => {
        strings::index_of(s, needle, Some(*from))
      },
      (LastIndexOf, [String(s), String(needle)]) => strings::last_index_of(s, needle, None),
      (LastIndexOf, [String(s), String(needle), Int(to)]) => {
        strings::last_index_of(s, needle, Some(*to))
      },
      (Substring, [String(s), Int(start)]) => strings::substring(s, *start, None),
      (Substring, [String(s), Int(start), Int(end)]) => strings::substring(s, *start, Some(*end)),
      (Trim, [String(s)]) => strings::trim(s),
      (Format, [String(f), List(args)]) => strings::format(f, args, self.attributes),
      (Quote, [String(s)]) => strings::quote(s),
      (Join, [List(list)]) => strings::join(list, ""),
      (Join, [List(list), String(separator)]) => strings::join(list, separator),
      (Reverse, [String(s)]) => String(Cow::Owned(s.chars().rev().collect())),
      _ => NO_OVERLOAD,
    }
  }
}

const TWO_TO_63: f64 = 9_223_372_036_854_775_808.0;

/// The integer a double is, as a key or an index, if it is one.
fn whole<'a>(d: f64) -> Option<Value<'a>> {
  if d.fract() != 0.0 || !d.is_finite() {
    return None;
  }
  if (0.0 .. 2.0 * TWO_TO_63).contains(&d) {
    return Some(match i64::try_from(d as u64) {
      Ok(i) => Value::Int(i),
      Err(_) => Value::Uint(d as u64),
    });
  }
  (d >= -TWO_TO_63).then_some(Value::Int(d as i64))
}

fn arithmetic<'a>(function: Function, a: &Value<'a>, b: &Value<'a>) -> Value<'a> {
  use Function::*;
  use Value::*;
  let checked = |v: Option<Value<'a>>| v.unwrap_or(error(Failure::Overflow));
  match (function, a, b) {
    (Add, Int(a), Int(b)) => checked(a.checked_add(*b).map(Int)),
    (Subtract, Int(a), Int(b)) => checked(a.checked_sub(*b).map(Int)),
    (Multiply, Int(a), Int(b)) => checked(a.checked_mul(*b).map(Int)),
    (Divide | Modulo, Int(_), Int(0)) | (Divide | Modulo, Uint(_), Uint(0)) => {
      error(Failure::DivideByZero)
    },
    (Divide, Int(a), Int(b)) => checked(a.checked_div(*b).map(Int)),
    (Modulo, Int(a), Int(b)) => checked(a.checked_rem(*b).map(Int)),
    (Add, Uint(a), Uint(b)) => checked(a.checked_add(*b).map(Uint)),
    (Subtract, Uint(a), Uint(b)) => checked(a.checked_sub(*b).map(Uint)),
    (Multiply, Uint(a), Uint(b)) => checked(a.checked_mul(*b).map(Uint)),
    (Divide, Uint(a), Uint(b)) => Uint(a / b),
    (Modulo, Uint(a), Uint(b)) => Uint(a % b),
    (Add, Double(a), Double(b)) => Double(a + b),
    (Subtract, Double(a), Double(b)) => Double(a - b),
    (Multiply, Double(a), Double(b)) => Double(a * b),
    (Divide, Double(a), Double(b)) => Double(a / b),
    (Add, Duration(a), Duration(b)) => time::duration(a + b),
    (Subtract, Duration(a), Duration(b)) => time::duration(a - b),
    (Add, Timestamp(t), Duration(d)) | (Add, Duration(d), Timestamp(t)) => time::timestamp(t + d),
    (Subtract, Timestamp(t), Duration(d)) => time::timestamp(t - d),
    (Subtract, Timestamp(a), Timestamp(b)) => time::duration(a - b),
    _ => NO_OVERLOAD,
  }
}

/// `absl::SimpleAtoi` for a `uint64_t`.
pub(crate) fn simple_atou(text: &str) -> Option<u64> {
  let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
  let digits = text.strip_prefix('+').unwrap_or(text);
  if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  digits.parse().ok()
}

/// `absl::SimpleAtod`: a decimal or hexadecimal number, `inf`, `infinity` or `nan`, which may
/// have a sign and blanks around it.
fn simple_atod(text: &str) -> Option<f64> {
  let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
  let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
  let lower = unsigned.to_ascii_lowercase();
  if matches!(lower.as_str(), "inf" | "infinity" | "nan") {
    return text.to_ascii_lowercase().parse().ok();
  }
  // A NaN may say which one it is, in parentheses.
  if let Some(which) = lower.strip_prefix("nan(").and_then(|s| s.strip_suffix(')')) {
    let named = which
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    return named.then_some(f64::NAN);
  }
  if let Some(hex) = lower.strip_prefix("0x") {
    let value = hex_double(hex)?;
    return Some(if text.starts_with('-') { -value } else { value });
  }
  // What Rust reads and this does not: words such as `infinity` in any other spelling.
  if !unsigned.starts_with(|c: char| c.is_ascii_digit() || c == '.')
    || !unsigned
      .bytes()
      .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
  {
    return None;
  }
  text.parse().ok()
}

/// A double as `string()` writes one, which is as `std::to_chars` does in its general format:
/// the fewest digits that read back as the same double, in the notation `%g` would pick.
pub(super) fn format_double(v: f64) -> std::string::String {
  if v.is_nan() {
    // A NaN says its sign, and which NaN it is unless it is the plain quiet one.
    const QUIET: u64 = 1 << 51;
    let payload = v.to_bits() & ((1 << 52) - 1);
    let negative = v.is_sign_negative();
    let kind = match (payload & QUIET != 0, negative && payload == QUIET) {
      (_, true) => "nan(ind)",
      (true, false) => "nan",
      (false, false) => "nan(snan)",
    };
    return format!("{}{kind}", if negative { "-" } else { "" });
  }
  if v.is_infinite() {
    return if v < 0.0 { "-inf" } else { "inf" }.to_string();
  }
  let scientific = format!("{v:e}");
  let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
  let exponent: i32 = exponent.parse().unwrap_or(0);
  if (-4 .. 6).contains(&exponent) {
    return format!("{v}");
  }
  let sign = if exponent < 0 { '-' } else { '+' };
  format!("{mantissa}e{sign}{:02}", exponent.abs())
}

/// A hexadecimal number without its `0x`, as C writes one: digits, which may have a point among
/// them, and a power of two after a `p`.
fn hex_double(text: &str) -> Option<f64> {
  let (digits, exponent) = match text.split_once('p') {
    Some((digits, exponent)) => (digits, exponent.parse::<i32>().ok()?),
    None => (text, 0),
  };
  let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
  if whole.is_empty() && fraction.is_empty() {
    return None;
  }
  let mut value = 0.0f64;
  for digit in whole.chars() {
    value = value * 16.0 + f64::from(digit.to_digit(16)?);
  }
  let mut scale = 1.0 / 16.0;
  for digit in fraction.chars() {
    value += f64::from(digit.to_digit(16)?) * scale;
    scale /= 16.0;
  }
  Some(value * 2f64.powi(exponent))
}

/// A pattern that is no constant, which is compiled when it is matched.
fn compiled(pattern: &str) -> Option<Regex> {
  Regex::new(pattern).ok()
}

/// `re.extract`: the rewrite of the first match, in which `\1` is the first group.
fn re_extract<'a>(s: &str, pattern: &str, rewrite: &str) -> Value<'a> {
  let Some(regex) = compiled(pattern) else {
    return error(Failure::Invalid);
  };
  let Some(captures) = regex.captures(s) else {
    return error(Failure::Invalid);
  };
  let mut out = String::new();
  let mut chars = rewrite.chars();
  while let Some(c) = chars.next() {
    if c != '\\' {
      out.push(c);
      continue;
    }
    match chars.next() {
      Some('\\') => out.push('\\'),
      Some(d) if d.is_ascii_digit() => {
        let group = d as usize - '0' as usize;
        if group >= captures.len() {
          return error(Failure::Invalid);
        }
        out.push_str(captures.get(group).map_or("", |m| m.as_str()));
      },
      _ => return error(Failure::Invalid),
    }
  }
  Value::String(Cow::Owned(out))
}

/// `re.capture`: what the first group of the first match is.
fn re_capture<'a>(s: &str, pattern: &str) -> Value<'a> {
  let Some(regex) = compiled(pattern) else {
    return error(Failure::Invalid);
  };
  match regex.captures(s).and_then(|c| c.get(1)) {
    Some(m) => Value::String(Cow::Owned(m.as_str().to_string())),
    None => error(Failure::Invalid),
  }
}

/// `re.captureN`: the groups of the first match by their names, or by their numbers.
fn re_capture_n<'a>(s: &str, pattern: &str) -> Value<'a> {
  let Some(regex) = compiled(pattern) else {
    return error(Failure::Invalid);
  };
  let Some(captures) = regex.captures(s) else {
    return error(Failure::Invalid);
  };
  let mut entries = Vec::new();
  for (index, name) in regex.capture_names().enumerate().skip(1) {
    let key = name.map_or_else(|| index.to_string(), str::to_string);
    let value = captures.get(index).map_or("", |m| m.as_str()).to_string();
    entries.push((
      Value::String(Cow::Owned(key)),
      Value::String(Cow::Owned(value)),
    ));
  }
  if entries.is_empty() {
    return error(Failure::Invalid);
  }
  Value::Map(Map::Entries(Rc::from(entries)))
}
