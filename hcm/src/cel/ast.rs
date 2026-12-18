//! A CEL expression as its abstract syntax tree, which is what `cel.expr.Expr` carries and
//! what the parser makes of an expression's text.

use envoy_types::pb::cel::expr as pb;
use pb::constant::ConstantKind;
use pb::expr::ExprKind;

#[derive(Debug, Clone, PartialEq)]
pub enum Constant {
  Null,
  Bool(bool),
  Int(i64),
  Uint(u64),
  Double(f64),
  String(String),
  Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
  Const(Constant),
  Ident(String),
  /// `operand.field`, or `has(operand.field)` with `test_only`.
  Select {
    operand: Box<Expr>,
    field: String,
    test_only: bool,
  },
  /// `function(args)`, or `target.function(args)`. Operators are calls too, of functions named
  /// as `_&&_` and `_[_]` are.
  Call {
    function: String,
    target: Option<Box<Expr>>,
    args: Vec<Expr>,
  },
  List(Vec<Expr>),
  Map(Vec<(Expr, Expr)>),
  /// `Name{field: value}`, which makes a message.
  Message(String),
  /// What the macros `all`, `exists`, `exists_one`, `map` and `filter` expand to.
  Comprehension,
}

/// A tree is taken apart without recursion when it is dropped: text can nest an expression
/// deeper than a stack takes, and such a tree is refused only once it is whole.
impl Drop for Expr {
  fn drop(&mut self) {
    let mut pending = Vec::new();
    self.take_children(&mut pending);
    while let Some(mut e) = pending.pop() {
      e.take_children(&mut pending);
    }
  }
}

impl Expr {
  /// Moves the expressions this one holds into `out`, which leaves it without any.
  fn take_children(&mut self, out: &mut Vec<Expr>) {
    match self {
      Self::Select { operand, .. } => out.push(std::mem::replace(operand, Self::Comprehension)),
      Self::Call { target, args, .. } => {
        if let Some(target) = target.as_deref_mut() {
          out.push(std::mem::replace(target, Self::Comprehension));
        }
        out.append(args);
      },
      Self::List(items) => out.append(items),
      Self::Map(entries) => {
        for (key, value) in entries.drain(..) {
          out.push(key);
          out.push(value);
        }
      },
      Self::Const(_) | Self::Ident(_) | Self::Message(_) | Self::Comprehension => {},
    }
  }

  pub fn call(function: &str, args: Vec<Expr>) -> Self {
    Self::Call {
      function: function.to_string(),
      target: None,
      args,
    }
  }

  /// The tree of a `cel.expr.Expr`.
  pub fn from_proto(e: &pb::Expr) -> Result<Self, String> {
    Self::from_proto_at(e, 0)
  }

  fn from_proto_at(e: &pb::Expr, depth: usize) -> Result<Self, String> {
    if depth > MAX_DEPTH {
      return Err("expression is nested too deep".to_string());
    }
    let next = |e: &pb::Expr| Self::from_proto_at(e, depth + 1);
    let all = |list: &[pb::Expr]| list.iter().map(next).collect::<Result<Vec<_>, _>>();
    Ok(match &e.expr_kind {
      Some(ExprKind::ConstExpr(c)) => Self::Const(match &c.constant_kind {
        Some(ConstantKind::NullValue(_)) => Constant::Null,
        Some(ConstantKind::BoolValue(v)) => Constant::Bool(*v),
        Some(ConstantKind::Int64Value(v)) => Constant::Int(*v),
        Some(ConstantKind::Uint64Value(v)) => Constant::Uint(*v),
        Some(ConstantKind::DoubleValue(v)) => Constant::Double(*v),
        Some(ConstantKind::StringValue(v)) => Constant::String(v.clone()),
        Some(ConstantKind::BytesValue(v)) => Constant::Bytes(v.clone()),
        Some(_) => return Err("this kind of constant is not supported".to_string()),
        None => return Err("constant has no value".to_string()),
      }),
      Some(ExprKind::IdentExpr(i)) => Self::Ident(i.name.clone()),
      Some(ExprKind::SelectExpr(s)) => Self::Select {
        operand: Box::new(next(s.operand.as_deref().ok_or("select has no operand")?)?),
        field: s.field.clone(),
        test_only: s.test_only,
      },
      Some(ExprKind::CallExpr(c)) => Self::Call {
        function: c.function.clone(),
        target: c.target.as_deref().map(next).transpose()?.map(Box::new),
        args: all(&c.args)?,
      },
      Some(ExprKind::ListExpr(l)) => {
        if !l.optional_indices.is_empty() {
          return Err("optional list elements are not supported".to_string());
        }
        Self::List(all(&l.elements)?)
      },
      Some(ExprKind::StructExpr(s)) if !s.message_name.is_empty() => {
        Self::Message(s.message_name.clone())
      },
      Some(ExprKind::StructExpr(s)) => {
        use pb::expr::create_struct::entry::KeyKind;
        let mut entries = Vec::with_capacity(s.entries.len());
        for entry in &s.entries {
          let Some(KeyKind::MapKey(key)) = &entry.key_kind else {
            return Err("map entry has no key".to_string());
          };
          if entry.optional_entry {
            return Err("optional map entries are not supported".to_string());
          }
          let value = entry.value.as_ref().ok_or("map entry has no value")?;
          entries.push((next(key)?, next(value)?));
        }
        Self::Map(entries)
      },
      Some(ExprKind::ComprehensionExpr(_)) => Self::Comprehension,
      Some(_) => return Err("this kind of expression is not supported".to_string()),
      None => return Err("expression has no kind".to_string()),
    })
  }
}

#[cfg(test)]
impl Expr {
  /// The `cel.expr.Expr` of the tree, as a control plane sends what its parser made of text.
  pub fn to_proto(&self) -> pb::Expr {
    use crate::with;
    use pb::expr::create_struct::entry::KeyKind;
    let all = |list: &[Expr]| list.iter().map(Self::to_proto).collect::<Vec<_>>();
    let kind = match self {
      Self::Const(c) => ExprKind::ConstExpr(with(|k: &mut pb::Constant| {
        k.constant_kind = Some(match c {
          Constant::Null => ConstantKind::NullValue(0),
          Constant::Bool(v) => ConstantKind::BoolValue(*v),
          Constant::Int(v) => ConstantKind::Int64Value(*v),
          Constant::Uint(v) => ConstantKind::Uint64Value(*v),
          Constant::Double(v) => ConstantKind::DoubleValue(*v),
          Constant::String(v) => ConstantKind::StringValue(v.clone()),
          Constant::Bytes(v) => ConstantKind::BytesValue(v.clone()),
        })
      })),
      Self::Ident(name) => {
        ExprKind::IdentExpr(with(|i: &mut pb::expr::Ident| i.name = name.clone()))
      },
      Self::Select {
        operand,
        field,
        test_only,
      } => ExprKind::SelectExpr(Box::new(with(|s: &mut pb::expr::Select| {
        s.operand = Some(Box::new(operand.to_proto()));
        s.field = field.clone();
        s.test_only = *test_only;
      }))),
      Self::Call {
        function,
        target,
        args,
      } => ExprKind::CallExpr(Box::new(with(|c: &mut pb::expr::Call| {
        c.function = function.clone();
        c.target = target.as_ref().map(|t| Box::new(t.to_proto()));
        c.args = all(args);
      }))),
      Self::List(items) => {
        ExprKind::ListExpr(with(|l: &mut pb::expr::CreateList| l.elements = all(items)))
      },
      Self::Map(entries) => ExprKind::StructExpr(with(|s: &mut pb::expr::CreateStruct| {
        s.entries = entries
          .iter()
          .map(|(key, value)| {
            with(|e: &mut pb::expr::create_struct::Entry| {
              e.key_kind = Some(KeyKind::MapKey(key.to_proto()));
              e.value = Some(value.to_proto());
            })
          })
          .collect()
      })),
      Self::Message(name) => ExprKind::StructExpr(with(|s: &mut pb::expr::CreateStruct| {
        s.message_name = name.clone()
      })),
      Self::Comprehension => ExprKind::ComprehensionExpr(Box::default()),
    };
    with(|e: &mut pb::Expr| e.expr_kind = Some(kind))
  }
}

/// How deep an expression may nest, which bounds the stack that reading, making ready and
/// evaluating one take: under two kilobytes a level. Protobuf lets a message nest half as deep.
pub const MAX_DEPTH: usize = 128;
