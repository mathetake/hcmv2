//! The parser of CEL's text, as the language definition gives its grammar:
//! <https://github.com/google/cel-spec/blob/master/doc/langdef.md#syntax>.

use super::ast::{Constant, Expr};

/// How deep the parentheses, lists, maps and arguments of an expression may nest. Each level
/// takes a few kilobytes of stack to read.
const MAX_DEPTH: usize = 64;

/// The tree of the expression that `text` is.
pub fn parse(text: &str) -> Result<Expr, String> {
  let tokens = Lexer::new(text).tokens()?;
  let mut parser = Parser {
    tokens,
    at: 0,
    depth: 0,
  };
  let e = parser.expr()?;
  match parser.peek() {
    Token::End => Ok(e),
    t => Err(format!("unexpected {t}")),
  }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
  Ident(String),
  Int(u64),
  Uint(u64),
  Double(f64),
  String(String),
  Bytes(Vec<u8>),
  /// An operator or a punctuation mark.
  Op(&'static str),
  End,
}

impl std::fmt::Display for Token {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Ident(name) => write!(f, "'{name}'"),
      Self::Int(v) | Self::Uint(v) => write!(f, "'{v}'"),
      Self::Double(v) => write!(f, "'{v}'"),
      Self::String(_) => write!(f, "string"),
      Self::Bytes(_) => write!(f, "bytes"),
      Self::Op(op) => write!(f, "'{op}'"),
      Self::End => write!(f, "end of expression"),
    }
  }
}

/// The operators and punctuation marks, the longer of two that start alike first.
const OPS: &[&str] = &[
  "&&", "||", "<=", ">=", "==", "!=", "<", ">", "+", "-", "*", "/", "%", "!", "?", ":", ".", ",",
  "(", ")", "[", "]", "{", "}",
];

/// The words that are no identifiers, because the language reserves them.
const RESERVED: &[&str] = &[
  "as",
  "break",
  "const",
  "continue",
  "else",
  "for",
  "function",
  "if",
  "import",
  "let",
  "loop",
  "package",
  "namespace",
  "return",
  "var",
  "void",
  "while",
];

struct Lexer<'a> {
  text: &'a str,
  at: usize,
}

impl<'a> Lexer<'a> {
  fn new(text: &'a str) -> Self {
    Self { text, at: 0 }
  }

  fn rest(&self) -> &'a str {
    &self.text[self.at ..]
  }

  fn tokens(mut self) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    loop {
      self.skip_blanks();
      let rest = self.rest();
      let Some(c) = rest.chars().next() else {
        out.push(Token::End);
        return Ok(out);
      };
      let token = if let Some(quoted) = self.quoted()? {
        quoted
      } else if c.is_ascii_digit()
        || (c == '.' && rest[1 ..].starts_with(|d: char| d.is_ascii_digit()))
      {
        self.number()?
      } else if c == '_' || c.is_ascii_alphabetic() {
        let len = rest
          .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
          .unwrap_or(rest.len());
        self.at += len;
        Token::Ident(rest[.. len].to_string())
      } else if let Some(op) = OPS.iter().find(|op| rest.starts_with(**op)) {
        self.at += op.len();
        Token::Op(op)
      } else {
        return Err(format!("unexpected character '{c}'"));
      };
      out.push(token);
    }
  }

  fn skip_blanks(&mut self) {
    loop {
      let rest = self.rest();
      let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n', '\x0c']);
      self.at += rest.len() - trimmed.len();
      if !trimmed.starts_with("//") {
        return;
      }
      self.at += trimmed.find('\n').unwrap_or(trimmed.len());
    }
  }

  fn number(&mut self) -> Result<Token, String> {
    let rest = self.rest();
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
      let len = hex
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(hex.len());
      let value =
        u64::from_str_radix(&hex[.. len], 16).map_err(|_| "invalid hex literal".to_string())?;
      self.at += 2 + len;
      return Ok(self.integer(value));
    }
    let digits = |s: &str| s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let mut len = digits(rest);
    let mut double = false;
    if rest[len ..].starts_with('.') && rest[len + 1 ..].starts_with(|c: char| c.is_ascii_digit()) {
      double = true;
      len += 1;
      len += digits(&rest[len ..]);
    }
    if rest[len ..].starts_with(['e', 'E']) {
      let mut exponent = len + 1;
      if rest[exponent ..].starts_with(['+', '-']) {
        exponent += 1;
      }
      let n = digits(&rest[exponent ..]);
      if n > 0 {
        double = true;
        len = exponent + n;
      }
    }
    let literal = &rest[.. len];
    self.at += len;
    if double {
      let value: f64 = literal
        .parse()
        .map_err(|_| "invalid double literal".to_string())?;
      return Ok(Token::Double(value));
    }
    let value = literal
      .parse()
      .map_err(|_| "invalid int literal".to_string())?;
    Ok(self.integer(value))
  }

  /// An integer literal, which a `u` after it makes unsigned.
  fn integer(&mut self, value: u64) -> Token {
    if self.rest().starts_with(['u', 'U']) {
      self.at += 1;
      Token::Uint(value)
    } else {
      Token::Int(value)
    }
  }

  /// A string or bytes literal, if one starts here: its prefix says whether it is bytes (`b`)
  /// and whether its escapes are read (not with `r`).
  fn quoted(&mut self) -> Result<Option<Token>, String> {
    let rest = self.rest();
    let prefix = rest
      .find(|c: char| !matches!(c, 'r' | 'R' | 'b' | 'B'))
      .unwrap_or(rest.len());
    if prefix > 2 || !rest[prefix ..].starts_with(['"', '\'']) {
      return Ok(None);
    }
    let (raw, bytes) = match rest[.. prefix].to_ascii_lowercase().as_str() {
      "" => (false, false),
      "r" => (true, false),
      "b" => (false, true),
      "br" | "rb" => (true, true),
      _ => return Ok(None),
    };
    let body = &rest[prefix ..];
    let quote = &body[.. 1];
    let triple = quote.repeat(3);
    let delimiter = if body.starts_with(&triple) {
      triple.as_str()
    } else {
      quote
    };
    let mut out = Vec::new();
    let mut i = delimiter.len();
    loop {
      let tail = &body[i ..];
      if tail.starts_with(delimiter) {
        i += delimiter.len();
        break;
      }
      let Some(c) = tail.chars().next() else {
        return Err("unterminated string".to_string());
      };
      if delimiter.len() == 1 && matches!(c, '\r' | '\n') {
        return Err("unterminated string".to_string());
      }
      i += c.len_utf8();
      if c != '\\' {
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        continue;
      }
      if raw {
        // A raw string keeps its backslashes, which escape nothing.
        out.push(b'\\');
        continue;
      }
      i += escape(&body[i ..], bytes, &mut out)?;
    }
    self.at += prefix + i;
    if bytes {
      return Ok(Some(Token::Bytes(out)));
    }
    String::from_utf8(out)
      .map(|s| Some(Token::String(s)))
      .map_err(|_| "string literal is not UTF-8".to_string())
  }
}

/// Reads the escape that follows a backslash at the start of `s` into `out`, and returns its
/// length. In bytes, `\x` and octal escapes are bytes; in a string, they are code points.
fn escape(s: &str, bytes: bool, out: &mut Vec<u8>) -> Result<usize, String> {
  let invalid = || "invalid escape sequence".to_string();
  let c = s.chars().next().ok_or_else(invalid)?;
  let simple = match c {
    'a' => Some(0x07),
    'b' => Some(0x08),
    'f' => Some(0x0c),
    'n' => Some(b'\n'),
    'r' => Some(b'\r'),
    't' => Some(b'\t'),
    'v' => Some(0x0b),
    '\\' | '?' | '"' | '\'' | '`' => Some(c as u8),
    _ => None,
  };
  if let Some(b) = simple {
    out.push(b);
    return Ok(1);
  }
  let (digits, radix, len) = match c {
    'x' | 'X' => (&s[1 ..], 16, 2),
    'u' if !bytes => (&s[1 ..], 16, 4),
    'U' if !bytes => (&s[1 ..], 16, 8),
    '0' ..= '3' => (s, 8, 3),
    _ => return Err(invalid()),
  };
  let digits = digits.get(.. len).ok_or_else(invalid)?;
  if !digits.bytes().all(|b| (b as char).is_digit(radix)) {
    return Err(invalid());
  }
  let code = u32::from_str_radix(digits, radix).map_err(|_| invalid())?;
  if bytes {
    out.push(u8::try_from(code).map_err(|_| invalid())?);
  } else {
    let c = char::from_u32(code).ok_or_else(invalid)?;
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
  }
  Ok(len + usize::from(radix == 16))
}

struct Parser {
  tokens: Vec<Token>,
  at: usize,
  depth: usize,
}

impl Parser {
  fn peek(&self) -> &Token {
    &self.tokens[self.at]
  }

  fn next(&mut self) -> Token {
    let token = self.tokens[self.at].clone();
    if token != Token::End {
      self.at += 1;
    }
    token
  }

  fn at_op(&self, op: &str) -> bool {
    matches!(self.peek(), Token::Op(o) if *o == op)
  }

  /// Takes `op` if it is next.
  fn take(&mut self, op: &str) -> bool {
    let found = self.at_op(op);
    if found {
      self.at += 1;
    }
    found
  }

  fn expect(&mut self, op: &str) -> Result<(), String> {
    if self.take(op) {
      Ok(())
    } else {
      Err(format!("expected '{op}', found {}", self.peek()))
    }
  }

  /// One of `ops`, if it is next.
  fn take_any(&mut self, ops: &[&'static str]) -> Option<&'static str> {
    let found = ops.iter().find(|op| self.at_op(op)).copied();
    if found.is_some() {
      self.at += 1;
    }
    found
  }

  /// `Expr = ConditionalOr ["?" ConditionalOr ":" Expr]`.
  fn expr(&mut self) -> Result<Expr, String> {
    self.depth += 1;
    if self.depth > MAX_DEPTH {
      return Err("expression is nested too deep".to_string());
    }
    let condition = self.or()?;
    let e = if self.take("?") {
      let then = self.or()?;
      self.expect(":")?;
      let otherwise = self.expr()?;
      Expr::call("_?_:_", vec![condition, then, otherwise])
    } else {
      condition
    };
    self.depth -= 1;
    Ok(e)
  }

  fn or(&mut self) -> Result<Expr, String> {
    let mut e = self.and()?;
    while self.take("||") {
      e = Expr::call("_||_", vec![e, self.and()?]);
    }
    Ok(e)
  }

  fn and(&mut self) -> Result<Expr, String> {
    let mut e = self.relation()?;
    while self.take("&&") {
      e = Expr::call("_&&_", vec![e, self.relation()?]);
    }
    Ok(e)
  }

  fn relation(&mut self) -> Result<Expr, String> {
    let mut e = self.addition()?;
    loop {
      let function = if matches!(self.peek(), Token::Ident(name) if name == "in") {
        self.at += 1;
        "@in".to_string()
      } else if let Some(op) = self.take_any(&["<=", ">=", "==", "!=", "<", ">"]) {
        format!("_{op}_")
      } else {
        return Ok(e);
      };
      e = Expr::call(&function, vec![e, self.addition()?]);
    }
  }

  fn addition(&mut self) -> Result<Expr, String> {
    let mut e = self.multiplication()?;
    while let Some(op) = self.take_any(&["+", "-"]) {
      e = Expr::call(&format!("_{op}_"), vec![e, self.multiplication()?]);
    }
    Ok(e)
  }

  fn multiplication(&mut self) -> Result<Expr, String> {
    let mut e = self.unary()?;
    while let Some(op) = self.take_any(&["*", "/", "%"]) {
      e = Expr::call(&format!("_{op}_"), vec![e, self.unary()?]);
    }
    Ok(e)
  }

  /// `Unary = Member | "!" {"!"} Member | "-" {"-"} Member`. A single `-` before a number is
  /// the number's sign, so that the least integer can be written.
  fn unary(&mut self) -> Result<Expr, String> {
    if self.at_op("!") {
      let mut count = 0;
      while self.take("!") {
        count += 1;
      }
      let mut e = self.member()?;
      for _ in 0 .. count {
        e = Expr::call("!_", vec![e]);
      }
      return Ok(e);
    }
    if self.at_op("-") {
      let mut count = 0;
      while self.take("-") {
        count += 1;
      }
      let negative = match (count, self.peek()) {
        (1, Token::Int(v)) => Some(Constant::Int(negated(*v)?)),
        (1, Token::Double(v)) => Some(Constant::Double(-*v)),
        _ => None,
      };
      if let Some(constant) = negative {
        self.at += 1;
        return self.member_of(Expr::Const(constant));
      }
      let mut e = self.member()?;
      for _ in 0 .. count {
        e = Expr::call("-_", vec![e]);
      }
      return Ok(e);
    }
    self.member()
  }

  fn member(&mut self) -> Result<Expr, String> {
    let primary = self.primary()?;
    self.member_of(primary)
  }

  /// `Member = Primary | Member "." IDENT ["(" [ExprList] ")"] | Member "[" Expr "]"`, from
  /// the primary that was read.
  fn member_of(&mut self, mut e: Expr) -> Result<Expr, String> {
    loop {
      if self.take(".") {
        let Token::Ident(field) = self.next() else {
          return Err("expected an identifier after '.'".to_string());
        };
        if self.take("(") {
          let args = self.list(")")?;
          e = member_call(e, field, args)?;
        } else {
          e = Expr::Select {
            operand: Box::new(e),
            field,
            test_only: false,
          };
        }
      } else if self.take("[") {
        let index = self.expr()?;
        self.expect("]")?;
        e = Expr::call("_[_]", vec![e, index]);
      } else if self.at_op("{") {
        let Some(name) = qualified_name(&e) else {
          return Ok(e);
        };
        self.at += 1;
        self.fields()?;
        e = Expr::Message(name);
      } else {
        return Ok(e);
      }
    }
  }

  fn primary(&mut self) -> Result<Expr, String> {
    Ok(match self.next() {
      Token::Int(v) => Expr::Const(Constant::Int(
        i64::try_from(v).map_err(|_| "invalid int literal")?,
      )),
      Token::Uint(v) => Expr::Const(Constant::Uint(v)),
      Token::Double(v) => Expr::Const(Constant::Double(v)),
      Token::String(v) => Expr::Const(Constant::String(v)),
      Token::Bytes(v) => Expr::Const(Constant::Bytes(v)),
      Token::Ident(name) => match name.as_str() {
        "true" => Expr::Const(Constant::Bool(true)),
        "false" => Expr::Const(Constant::Bool(false)),
        "null" => Expr::Const(Constant::Null),
        "in" => return Err("unexpected 'in'".to_string()),
        _ if RESERVED.contains(&name.as_str()) => {
          return Err(format!("reserved identifier: {name}"))
        },
        _ if self.take("(") => {
          let args = self.list(")")?;
          global_call(name, args)?
        },
        _ => Expr::Ident(name),
      },
      Token::Op(".") => {
        // A name that starts with a dot is looked up from the root.
        let Token::Ident(name) = self.next() else {
          return Err("expected an identifier after '.'".to_string());
        };
        if self.take("(") {
          let args = self.list(")")?;
          Expr::call(&name, args)
        } else {
          Expr::Ident(format!(".{name}"))
        }
      },
      Token::Op("(") => {
        let e = self.expr()?;
        self.expect(")")?;
        e
      },
      Token::Op("[") => Expr::List(self.list("]")?),
      Token::Op("{") => {
        let mut entries = Vec::new();
        while !self.take("}") {
          let key = self.expr()?;
          self.expect(":")?;
          entries.push((key, self.expr()?));
          if !self.take(",") {
            self.expect("}")?;
            break;
          }
        }
        Expr::Map(entries)
      },
      t => return Err(format!("unexpected {t}")),
    })
  }

  /// The expressions up to `close`, which a comma may come before.
  fn list(&mut self, close: &str) -> Result<Vec<Expr>, String> {
    let mut out = Vec::new();
    while !self.take(close) {
      out.push(self.expr()?);
      if !self.take(",") {
        self.expect(close)?;
        break;
      }
    }
    Ok(out)
  }

  /// The fields of a message that is made, up to its `}`.
  fn fields(&mut self) -> Result<(), String> {
    while !self.take("}") {
      let Token::Ident(_) = self.next() else {
        return Err("expected a field name".to_string());
      };
      self.expect(":")?;
      self.expr()?;
      if !self.take(",") {
        self.expect("}")?;
        break;
      }
    }
    Ok(())
  }
}

/// The value of an integer literal with a `-` before it.
fn negated(v: u64) -> Result<i64, String> {
  0i64
    .checked_sub_unsigned(v)
    .ok_or_else(|| "invalid int literal".to_string())
}

/// The name that `e` is, if it is an identifier or the fields of one: what may name a message.
fn qualified_name(mut e: &Expr) -> Option<String> {
  let mut names = Vec::new();
  loop {
    match e {
      Expr::Ident(name) => {
        names.push(name.as_str());
        break;
      },
      Expr::Select {
        operand,
        field,
        test_only: false,
      } => {
        names.push(field.as_str());
        e = operand;
      },
      _ => return None,
    }
  }
  names.reverse();
  Some(names.join("."))
}

/// `name(args)`, which is a macro if it is `has` of a field.
fn global_call(name: String, mut args: Vec<Expr>) -> Result<Expr, String> {
  if name != "has" || args.len() != 1 {
    return Ok(Expr::call(&name, args));
  }
  match args.pop() {
    Some(mut field) => match &mut field {
      Expr::Select { test_only, .. } if !*test_only => {
        *test_only = true;
        Ok(field)
      },
      _ => Err("invalid argument to has() macro".to_string()),
    },
    None => Err("invalid argument to has() macro".to_string()),
  }
}

/// `target.name(args)`, which is a macro if it is one of those over a list's or a map's
/// elements, whose first argument names the variable of an element.
fn member_call(target: Expr, name: String, args: Vec<Expr>) -> Result<Expr, String> {
  let comprehension = matches!(
    (name.as_str(), args.len()),
    ("all" | "exists" | "exists_one" | "filter", 2) | ("map", 2 | 3)
  );
  if comprehension {
    return match args.first() {
      Some(Expr::Ident(_)) => Ok(Expr::Comprehension),
      _ => Err(format!("argument must be a simple name in {name}()")),
    };
  }
  Ok(Expr::Call {
    function: name,
    target: Some(Box::new(target)),
    args,
  })
}
