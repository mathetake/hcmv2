//! proto-converter's `JsonStreamParser`: JSON that comes in chunks, told to an [`ObjectWriter`]
//! as it is parsed, with the errors and the leniency of the parser Envoy's transcoder uses.

/// A scalar of the JSON, or of a binding.
#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
  Int(i64),
  Uint(u64),
  Double(f64),
  Bool(bool),
  Str(String),
  Null,
}

/// proto-converter's `ObjectWriter`.
pub trait ObjectWriter {
  fn start_object(&mut self, name: &str);
  fn end_object(&mut self);
  fn start_list(&mut self, name: &str);
  fn end_list(&mut self);
  fn render(&mut self, name: &str, value: Piece);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseType {
  Value,
  ObjMid,
  Entry,
  EntryMid,
  ArrayValue,
  ArrayMid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
  BeginObject,
  EndObject,
  BeginArray,
  EndArray,
  BeginString,
  BeginNumber,
  BeginTrue,
  BeginFalse,
  BeginNull,
  BeginKey,
  EntrySeparator,
  ValueSeparator,
  Unknown,
}

enum Fail {
  /// More input is needed.
  Cancelled,
  /// What is wrong, with the bytes of the input around it as they are.
  Error(Vec<u8>),
}

type Result = std::result::Result<(), Fail>;

const MAX_RECURSION_DEPTH: usize = 100;
const CONTEXT: usize = 20;

pub struct JsonStreamParser {
  stack: Vec<ParseType>,
  leftover: Vec<u8>,
  key: String,
  string_open: u8,
  parsed: Vec<u8>,
  finishing: bool,
  seen_non_whitespace: bool,
  depth: usize,
  json: Vec<u8>,
  p: usize,
}

impl Default for JsonStreamParser {
  fn default() -> Self {
    JsonStreamParser {
      stack: vec![ParseType::Value],
      leftover: Vec::new(),
      key: String::new(),
      string_open: 0,
      parsed: Vec::new(),
      finishing: false,
      seen_non_whitespace: false,
      depth: 0,
      json: Vec::new(),
      p: 0,
    }
  }
}

fn is_space(c: u8) -> bool {
  matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

fn is_letter(c: u8) -> bool {
  c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

fn is_alphanumeric(c: u8) -> bool {
  c.is_ascii_alphanumeric() || c == b'_'
}

/// The length of the longest prefix of `b` that is UTF-8, as `SpanStructurallyValid` finds it.
fn valid_prefix(b: &[u8]) -> usize {
  match std::str::from_utf8(b) {
    Ok(_) => b.len(),
    Err(e) => e.valid_up_to(),
  }
}

/// The bytes of the UTF-8 character that starts with `c`.
fn utf8_len(c: u8) -> usize {
  match c {
    0xf0 ..= 0xff => 4,
    0xe0 ..= 0xef => 3,
    0xc0 ..= 0xdf => 2,
    _ => 1,
  }
}

impl JsonStreamParser {
  /// `Parse`: a chunk of the JSON, of which a cut short UTF-8 character waits for the next.
  pub fn parse(
    &mut self,
    chunk: &[u8],
    w: &mut dyn ObjectWriter,
  ) -> std::result::Result<(), Vec<u8>> {
    let mut chunk = chunk.to_vec();
    if !self.leftover.is_empty() {
      let mut joined = std::mem::take(&mut self.leftover);
      joined.append(&mut chunk);
      chunk = joined;
    }
    let n = valid_prefix(&chunk);
    if n == 0 {
      self.leftover = chunk;
      return Ok(());
    }
    let rest = chunk.split_off(n);
    let result = self.parse_chunk(chunk, w);
    self.leftover.extend_from_slice(&rest);
    result
  }

  /// `FinishParse`: the end of the JSON.
  pub fn finish(&mut self, w: &mut dyn ObjectWriter) -> std::result::Result<(), Vec<u8>> {
    if self.stack.is_empty() && self.leftover.is_empty() {
      return Ok(());
    }
    self.json = std::mem::take(&mut self.leftover);
    self.p = 0;
    if valid_prefix(&self.json) != self.json.len() {
      return Err(self.failure("Encountered non UTF-8 code points."));
    }
    self.finishing = true;
    match self.run(w) {
      Ok(()) => {},
      Err(Fail::Error(e)) => return Err(e),
      Err(Fail::Cancelled) => return Err(Vec::new()),
    }
    self.skip_whitespace();
    if self.p < self.json.len() {
      return Err(self.failure("Parsing terminated before end of input."));
    }
    Ok(())
  }

  fn parse_chunk(
    &mut self,
    chunk: Vec<u8>,
    w: &mut dyn ObjectWriter,
  ) -> std::result::Result<(), Vec<u8>> {
    if chunk.is_empty() {
      return Ok(());
    }
    self.json = chunk;
    self.p = 0;
    self.finishing = false;
    match self.run(w) {
      Ok(()) => {},
      Err(Fail::Error(e)) => return Err(e),
      Err(Fail::Cancelled) => return Err(Vec::new()),
    }
    self.skip_whitespace();
    if self.p >= self.json.len() {
      self.leftover.clear();
    } else {
      if self.stack.is_empty() {
        return Err(self.failure("Parsing terminated before end of input."));
      }
      self.leftover = self.json[self.p ..].to_vec();
    }
    Ok(())
  }

  fn rest(&self) -> &[u8] {
    &self.json[self.p ..]
  }

  fn run(&mut self, w: &mut dyn ObjectWriter) -> Result {
    while let Some(&ty) = self.stack.last() {
      let t = if self.string_open == 0 {
        self.next_token()
      } else {
        Token::BeginString
      };
      self.stack.pop();
      let result = match ty {
        ParseType::Value => self.value(t, w),
        ParseType::ObjMid => self.object_mid(t, w),
        ParseType::Entry => self.entry(t, w),
        ParseType::EntryMid => self.entry_mid(t),
        ParseType::ArrayValue => self.array_value(t, w),
        ParseType::ArrayMid => self.array_mid(t, w),
      };
      if let Err(e) = result {
        if !self.finishing && matches!(e, Fail::Cancelled) {
          self.stack.push(ty);
          return Ok(());
        }
        return Err(e);
      }
    }
    Ok(())
  }

  fn value(&mut self, t: Token, w: &mut dyn ObjectWriter) -> Result {
    match t {
      Token::BeginObject => {
        self.advance();
        w.start_object(&self.key);
        self.depth += 1;
        if self.depth > MAX_RECURSION_DEPTH {
          return Err(Fail::Error(
            format!(
              "Message too deep. Max recursion depth reached for key '{}'",
              self.key
            )
            .into_bytes(),
          ));
        }
        self.key.clear();
        self.stack.push(ParseType::Entry);
        Ok(())
      },
      Token::BeginArray => {
        self.advance();
        w.start_list(&self.key);
        self.depth += 1;
        if self.depth > MAX_RECURSION_DEPTH {
          return Err(Fail::Error(
            b"Message too deep. Max recursion depth reached in array".to_vec(),
          ));
        }
        self.key.clear();
        self.stack.push(ParseType::ArrayValue);
        Ok(())
      },
      Token::BeginString => {
        let s = self.string()?;
        let key = std::mem::take(&mut self.key);
        w.render(&key, Piece::Str(s));
        Ok(())
      },
      Token::BeginNumber => self.number(w),
      Token::BeginTrue => {
        let key = std::mem::take(&mut self.key);
        w.render(&key, Piece::Bool(true));
        self.p += 4;
        Ok(())
      },
      Token::BeginFalse => {
        let key = std::mem::take(&mut self.key);
        w.render(&key, Piece::Bool(false));
        self.p += 5;
        Ok(())
      },
      Token::BeginNull => {
        let key = std::mem::take(&mut self.key);
        w.render(&key, Piece::Null);
        self.p += 4;
        Ok(())
      },
      Token::Unknown => self.unknown("Expected a value."),
      _ => {
        if !self.finishing && self.rest().len() < 5 {
          return Err(Fail::Cancelled);
        }
        Err(Fail::Error(self.failure("Unexpected token.")))
      },
    }
  }

  /// `ParseStringHelper`: the string at the parser, or the rest of one cut short.
  fn string(&mut self) -> std::result::Result<String, Fail> {
    if self.string_open == 0 {
      self.string_open = self.json[self.p];
      self.advance();
    }
    let mut last = self.p;
    while self.p < self.json.len() {
      let c = self.json[self.p];
      if c == b'\\' {
        self.parsed.extend_from_slice(&self.json[last .. self.p]);
        if self.p + 1 == self.json.len() {
          if !self.finishing {
            return Err(Fail::Cancelled);
          }
          return Err(Fail::Error(
            self.failure("Closing quote expected in string."),
          ));
        }
        let next = self.json[self.p + 1];
        if next == b'u' {
          self.unicode_escape()?;
          last = self.p;
          continue;
        }
        self.parsed.push(match next {
          b'b' => b'\x08',
          b'f' => b'\x0c',
          b'n' => b'\n',
          b'r' => b'\r',
          b't' => b'\t',
          b'v' => b'\x0b',
          other => other,
        });
        self.p += 2;
        last = self.p;
        continue;
      }
      if c == self.string_open {
        self.parsed.extend_from_slice(&self.json[last .. self.p]);
        self.string_open = 0;
        self.advance();
        let s = std::mem::take(&mut self.parsed);
        return Ok(
          String::from_utf8(s)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        );
      }
      self.advance();
    }
    self.parsed.extend_from_slice(&self.json[last .. self.p]);
    if !self.finishing {
      return Err(Fail::Cancelled);
    }
    self.string_open = 0;
    Err(Fail::Error(
      self.failure("Closing quote expected in string."),
    ))
  }

  fn unicode_escape(&mut self) -> std::result::Result<(), Fail> {
    const LEN: usize = 6;
    let rest = self.rest().to_vec();
    if rest.len() < LEN {
      if !self.finishing {
        return Err(Fail::Cancelled);
      }
      return Err(Fail::Error(self.failure("Illegal hex string.")));
    }
    let hex4 = |b: &[u8]| -> Option<u32> {
      let mut code = 0;
      for &c in b {
        code = (code << 4) + (c as char).to_digit(16)?;
      }
      Some(code)
    };
    let Some(mut code) = hex4(&rest[2 .. LEN]) else {
      return Err(Fail::Error(self.failure("Invalid escape sequence.")));
    };
    if (0xd800 ..= 0xdbff).contains(&code) {
      if rest.len() < 2 * LEN {
        if !self.finishing {
          return Err(Fail::Cancelled);
        }
        return Err(Fail::Error(self.failure("Missing low surrogate.")));
      }
      if rest[LEN] == b'\\' && rest[LEN + 1] == b'u' {
        let Some(low) = hex4(&rest[LEN + 2 .. 2 * LEN]) else {
          return Err(Fail::Error(self.failure("Invalid escape sequence.")));
        };
        if !(0xdc00 ..= 0xdfff).contains(&low) {
          return Err(Fail::Error(self.failure("Invalid low surrogate.")));
        }
        code = (((code & 0x3ff) << 10) | (low & 0x3ff)) + 0x10000;
        self.p += LEN;
      } else {
        return Err(Fail::Error(self.failure("Missing low surrogate.")));
      }
    }
    let Some(c) = char::from_u32(code) else {
      return Err(Fail::Error(self.failure("Invalid unicode code point.")));
    };
    let mut buf = [0; 4];
    self
      .parsed
      .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    self.p += LEN;
    Ok(())
  }

  fn number(&mut self, w: &mut dyn ObjectWriter) -> Result {
    let rest = self.rest();
    let negative = rest[0] == b'-';
    let mut index = 0;
    let mut floating = false;
    while index < rest.len() {
      let c = rest[index];
      if c.is_ascii_digit() || c == b'+' || c == b'-' || c == b'x' {
        index += 1;
        continue;
      }
      if c == b'.' || c == b'e' || c == b'E' {
        floating = true;
        index += 1;
        continue;
      }
      break;
    }
    if index == rest.len() && !self.finishing {
      return Err(Fail::Cancelled);
    }
    let number = String::from_utf8_lossy(&rest[.. index]).into_owned();
    let piece = if floating {
      self.double(&number)?
    } else if !negative {
      if number.len() >= 2 && number.starts_with('0') {
        return Err(Fail::Error(
          self.failure("Octal/hex numbers are not valid JSON values."),
        ));
      }
      match number.strip_prefix('+').unwrap_or(&number).parse::<u64>() {
        Ok(u) if !number.starts_with("+-") => Piece::Uint(u),
        _ => self.double(&number)?,
      }
    } else {
      if number.len() >= 3 && number.as_bytes()[1] == b'0' {
        return Err(Fail::Error(
          self.failure("Octal/hex numbers are not valid JSON values."),
        ));
      }
      match number.parse::<i64>() {
        Ok(i) => Piece::Int(i),
        Err(_) => self.double(&number)?,
      }
    };
    self.p += index;
    let key = std::mem::take(&mut self.key);
    w.render(&key, piece);
    Ok(())
  }

  fn double(&self, number: &str) -> std::result::Result<Piece, Fail> {
    let Some(d) = parse_double(number) else {
      return Err(Fail::Error(self.failure("Unable to parse number.")));
    };
    if !d.is_finite() {
      return Err(Fail::Error(
        self.failure("Number exceeds the range of double."),
      ));
    }
    Ok(Piece::Double(d))
  }

  fn object_mid(&mut self, t: Token, w: &mut dyn ObjectWriter) -> Result {
    match t {
      Token::Unknown => self.unknown("Expected , or } after key:value pair."),
      Token::EndObject => {
        self.advance();
        w.end_object();
        self.depth -= 1;
        Ok(())
      },
      Token::ValueSeparator => {
        self.advance();
        self.stack.push(ParseType::Entry);
        Ok(())
      },
      _ => Err(Fail::Error(
        self.failure("Expected , or } after key:value pair."),
      )),
    }
  }

  fn entry(&mut self, t: Token, w: &mut dyn ObjectWriter) -> Result {
    match t {
      Token::Unknown => return self.unknown("Expected an object key or }."),
      Token::EndObject => {
        w.end_object();
        self.advance();
        self.depth -= 1;
        return Ok(());
      },
      Token::BeginString => {
        self.key = self.string()?;
      },
      Token::BeginKey => self.parse_key()?,
      Token::BeginNull | Token::BeginTrue | Token::BeginFalse => {
        self.parse_key()?;
        if matches!(self.key.as_str(), "null" | "true" | "false") {
          return Err(Fail::Error(self.failure("Expected an object key or }.")));
        }
      },
      _ => return Err(Fail::Error(self.failure("Expected an object key or }."))),
    }
    self.stack.push(ParseType::ObjMid);
    self.stack.push(ParseType::EntryMid);
    Ok(())
  }

  fn parse_key(&mut self) -> Result {
    let original = self.p;
    let rest = self.rest();
    if rest.is_empty() || !is_letter(rest[0]) {
      return Err(Fail::Error(self.failure("Invalid key or variable name.")));
    }
    let len = 1
      + rest[1 ..]
        .iter()
        .take_while(|&&c| is_alphanumeric(c))
        .count();
    self.key = String::from_utf8_lossy(&rest[.. len]).into_owned();
    self.p += len;
    if !self.finishing && self.p >= self.json.len() {
      self.p = original;
      return Err(Fail::Cancelled);
    }
    Ok(())
  }

  fn entry_mid(&mut self, t: Token) -> Result {
    match t {
      Token::Unknown => self.unknown("Expected : between key:value pair."),
      Token::EntrySeparator => {
        self.advance();
        self.stack.push(ParseType::Value);
        Ok(())
      },
      _ => Err(Fail::Error(
        self.failure("Expected : between key:value pair."),
      )),
    }
  }

  fn array_value(&mut self, t: Token, w: &mut dyn ObjectWriter) -> Result {
    match t {
      Token::Unknown => self.unknown("Expected a value or ] within an array."),
      Token::EndArray => {
        w.end_list();
        self.advance();
        self.depth -= 1;
        Ok(())
      },
      _ => {
        self.stack.push(ParseType::ArrayMid);
        let result = self.value(t, w);
        if matches!(result, Err(Fail::Cancelled)) {
          self.stack.pop();
        }
        result
      },
    }
  }

  fn array_mid(&mut self, t: Token, w: &mut dyn ObjectWriter) -> Result {
    match t {
      Token::Unknown => self.unknown("Expected , or ] after array value."),
      Token::EndArray => {
        w.end_list();
        self.advance();
        self.depth -= 1;
        Ok(())
      },
      Token::ValueSeparator => {
        self.advance();
        self.stack.push(ParseType::ArrayValue);
        Ok(())
      },
      _ => Err(Fail::Error(
        self.failure("Expected , or ] after array value."),
      )),
    }
  }

  fn unknown(&self, message: &str) -> Result {
    if !self.finishing {
      return Err(Fail::Cancelled);
    }
    if self.p >= self.json.len() {
      return Err(Fail::Error(
        self.failure(&format!("Unexpected end of string. {message}")),
      ));
    }
    Err(Fail::Error(self.failure(message)))
  }

  /// `ReportFailure`: the message with the JSON around where the parser stopped.
  /// `ReportFailure`: the message, then the input around the parser as its bytes are, which a
  /// limit can cut inside a character, and a caret under the parser.
  fn failure(&self, message: &str) -> Vec<u8> {
    let begin = self.p.saturating_sub(CONTEXT);
    let end = (self.p + CONTEXT).min(self.json.len());
    let mut out = format!("{message}\n").into_bytes();
    out.extend_from_slice(&self.json[begin .. end]);
    out.push(b'\n');
    out.extend(std::iter::repeat_n(b' ', self.p - begin));
    out.push(b'^');
    out
  }


  fn skip_whitespace(&mut self) {
    while self.p < self.json.len() && is_space(self.json[self.p]) {
      self.advance();
    }
    if self.p < self.json.len() {
      self.seen_non_whitespace = true;
    }
  }

  fn advance(&mut self) {
    if let Some(&c) = self.json.get(self.p) {
      self.p = (self.p + utf8_len(c)).min(self.json.len());
    }
  }

  fn next_token(&mut self) -> Token {
    self.skip_whitespace();
    let rest = self.rest();
    let Some(&c) = rest.first() else {
      return Token::Unknown;
    };
    match c {
      b'"' | b'\'' => Token::BeginString,
      b'-' | b'0' ..= b'9' => Token::BeginNumber,
      _ if rest.starts_with(b"true") => Token::BeginTrue,
      _ if rest.starts_with(b"false") => Token::BeginFalse,
      _ if rest.starts_with(b"null") => Token::BeginNull,
      b'{' => Token::BeginObject,
      b'}' => Token::EndObject,
      b'[' => Token::BeginArray,
      b']' => Token::EndArray,
      b':' => Token::EntrySeparator,
      b',' => Token::ValueSeparator,
      _ if is_letter(c) => Token::BeginKey,
      _ => Token::Unknown,
    }
  }
}

/// `safe_strtod`: the whole of `s` as a number, as `strtod` reads one.
pub fn parse_double(s: &str) -> Option<f64> {
  let t = s.strip_prefix('+').unwrap_or(s);
  if t.is_empty() || t.starts_with(['+', '-']) && t.len() == 1 {
    return None;
  }
  let lower = t.to_ascii_lowercase();
  let unsigned = lower.trim_start_matches('-');
  if unsigned.starts_with("inf") || unsigned.starts_with("nan") {
    return match unsigned {
      "inf" | "infinity" => Some(
        if lower.starts_with('-') {
          f64::NEG_INFINITY
        } else {
          f64::INFINITY
        },
      ),
      "nan" => Some(f64::NAN),
      _ => None,
    };
  }
  if unsigned.starts_with("0x") {
    return None;
  }
  t.parse::<f64>().ok()
}
