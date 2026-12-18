//! The HTTP templates of `google.api.http` rules and the matcher that finds the method of a
//! request's path, as grpc-httpjson-transcoding's `HttpTemplate` and `PathMatcher` do.

use std::collections::{HashMap, HashSet};

const SINGLE_PARAMETER: &str = "/.";
const WILDCARD_PART: &str = "*";
const WILDCARD_PATH: &str = "**";
const WILDCARD_METHOD: &str = "*";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
  pub field_path: Vec<String>,
  pub start: usize,
  /// The segment after the variable's last; counted back from the end of the path, -1 being
  /// its end, for a variable with `**`.
  pub end: isize,
  has_wildcard_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
  pub segments: Vec<String>,
  pub verb: String,
  pub variables: Vec<Variable>,
}

/// `HttpTemplate::Parse`.
pub fn parse_template(input: &str) -> Option<Template> {
  if input == "/" {
    return Some(Template {
      segments: Vec::new(),
      verb: String::new(),
      variables: Vec::new(),
    });
  }
  let mut p = Parser {
    input: input.as_bytes(),
    pos: 0,
    in_variable: false,
    segments: Vec::new(),
    verb: String::new(),
    variables: Vec::new(),
  };
  if !p.parse_template() || p.pos < input.len() || !p.valid_parts() {
    return None;
  }
  let count = p.segments.len() as isize;
  for v in &mut p.variables {
    if v.has_wildcard_path {
      v.end -= count + 1;
    }
  }
  Some(Template {
    segments: p.segments,
    verb: p.verb,
    variables: p.variables,
  })
}

struct Parser<'a> {
  input: &'a [u8],
  pos: usize,
  in_variable: bool,
  segments: Vec<String>,
  verb: String,
  variables: Vec<Variable>,
}

impl Parser<'_> {
  fn current(&self) -> Option<u8> {
    self.input.get(self.pos).copied()
  }

  fn consume(&mut self, c: u8) -> bool {
    if self.current() == Some(c) {
      self.pos += 1;
      true
    } else {
      false
    }
  }

  // Template = "/" Segments [ Verb ] ;
  fn parse_template(&mut self) -> bool {
    if !self.consume(b'/') || !self.parse_segments() {
      return false;
    }
    if self.current() == Some(b':') {
      self.pos += 1;
      return match self.literal() {
        Some(verb) => {
          self.verb = verb;
          true
        },
        None => false,
      };
    }
    true
  }

  // Segments = Segment { "/" Segment } ;
  fn parse_segments(&mut self) -> bool {
    if !self.parse_segment() {
      return false;
    }
    while self.consume(b'/') {
      if !self.parse_segment() {
        return false;
      }
    }
    true
  }

  // Segment = "*" | "**" | LITERAL | Variable ;
  fn parse_segment(&mut self) -> bool {
    match self.current() {
      None => false,
      Some(b'*') => {
        self.pos += 1;
        if self.consume(b'*') {
          self.segments.push(WILDCARD_PATH.to_string());
          if self.in_variable {
            if let Some(v) = self.variables.last_mut() {
              v.has_wildcard_path = true;
            }
          }
        } else {
          self.segments.push(WILDCARD_PART.to_string());
        }
        true
      },
      Some(b'{') => self.parse_variable(),
      Some(_) => match self.literal() {
        Some(l) => {
          self.segments.push(l);
          true
        },
        None => false,
      },
    }
  }

  // Variable = "{" FieldPath [ "=" Segments ] "}" ;
  fn parse_variable(&mut self) -> bool {
    if !self.consume(b'{') || self.in_variable {
      return false;
    }
    self.in_variable = true;
    self.variables.push(Variable {
      field_path: Vec::new(),
      start: self.segments.len(),
      end: 0,
      has_wildcard_path: false,
    });
    // FieldPath = IDENT { "." IDENT } ;
    loop {
      let start = self.pos;
      while let Some(c) = self.current() {
        if matches!(c, b'.' | b'}' | b'=') {
          break;
        }
        self.pos += 1;
      }
      if self.pos == start {
        return false;
      }
      let ident = String::from_utf8_lossy(&self.input[start .. self.pos]).into_owned();
      if let Some(v) = self.variables.last_mut() {
        v.field_path.push(ident);
      }
      if !self.consume(b'.') {
        break;
      }
    }
    if self.consume(b'=') {
      if !self.parse_segments() {
        return false;
      }
    } else {
      self.segments.push(WILDCARD_PART.to_string());
    }
    self.in_variable = false;
    let count = self.segments.len();
    let Some(v) = self.variables.last_mut() else {
      return false;
    };
    v.end = count as isize;
    if v.field_path.is_empty() || v.start >= count {
      return false;
    }
    self.consume(b'}')
  }

  fn literal(&mut self) -> Option<String> {
    let start = self.pos;
    while let Some(c) = self.current() {
      if matches!(c, b'/' | b':' | b'}') {
        break;
      }
      self.pos += 1;
    }
    (self.pos > start).then(|| String::from_utf8_lossy(&self.input[start .. self.pos]).into_owned())
  }

  /// Only literal segments may come after `**`.
  fn valid_parts(&self) -> bool {
    let mut wildcard = false;
    for s in &self.segments {
      if !wildcard {
        wildcard = s == WILDCARD_PATH;
      } else if s == SINGLE_PARAMETER || s == WILDCARD_PART || s == WILDCARD_PATH {
        return false;
      }
    }
    true
  }
}

/// `UrlUnescapeSpec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Unescape {
  #[default]
  AllExceptReserved,
  AllExceptSlash,
  All,
}

fn is_reserved(c: u8) -> bool {
  matches!(
    c,
    b'!'
      | b'#'
      | b'$'
      | b'&'
      | b'\''
      | b'('
      | b')'
      | b'*'
      | b'+'
      | b','
      | b'/'
      | b':'
      | b';'
      | b'='
      | b'?'
      | b'@'
      | b'['
      | b']'
  )
}

fn hex(c: u8) -> Option<u8> {
  (c as char).to_digit(16).map(|d| d as u8)
}

/// `UrlUnescapeString`.
pub fn unescape(part: &str, spec: Unescape, plus: bool) -> String {
  let src = part.as_bytes();
  let mut out = Vec::with_capacity(src.len());
  let mut i = 0;
  while i < src.len() {
    if plus && src[i] == b'+' {
      out.push(b' ');
      i += 1;
      continue;
    }
    if src[i] == b'%' && i + 2 < src.len() {
      if let (Some(h), Some(l)) = (hex(src[i + 1]), hex(src[i + 2])) {
        let c = (h << 4) | l;
        let keep = match spec {
          Unescape::AllExceptReserved => is_reserved(c),
          Unescape::AllExceptSlash => c == b'/',
          Unescape::All => false,
        };
        if !keep {
          out.push(c);
          i += 3;
          continue;
        }
      }
    }
    out.push(src[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

/// Whether `part` has an escape that `unescape` with every character would undo.
pub fn is_escaped(part: &str) -> bool {
  let b = part.as_bytes();
  (0 .. b.len())
    .any(|i| b[i] == b'%' && i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some())
}

/// A value for the field at the path, from the request's path or query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
  pub field_path: Vec<String>,
  pub value: String,
}

struct Registered<M> {
  method: M,
  variables: Vec<Variable>,
  body: String,
  system_params: HashSet<String>,
}

#[derive(Default)]
struct Node {
  children: HashMap<String, Node>,
  /// Each HTTP method and verb's registration, and whether another took the same path.
  results: HashMap<String, (usize, bool)>,
  wildcard: bool,
}

impl Node {
  fn insert(&mut self, path: &[String], key: String, data: usize) {
    let Some((first, rest)) = path.split_first() else {
      self
        .results
        .entry(key)
        .and_modify(|r| *r = (data, true))
        .or_insert((data, false));
      return;
    };
    let child = self.children.entry(first.clone()).or_default();
    if first == WILDCARD_PATH {
      child.wildcard = true;
    }
    child.insert(rest, key, data);
  }

  fn result(&self, method: &str) -> Option<(usize, bool)> {
    self
      .results
      .get(method)
      .or_else(|| self.results.get(WILDCARD_METHOD))
      .copied()
  }

  /// `PathMatcherNode::LookupPath`.
  fn lookup(&self, parts: &[String], mut i: usize, method: &str) -> Option<(usize, bool)> {
    loop {
      if i == parts.len() {
        return self.result(method).or_else(|| {
          self
            .children
            .get(WILDCARD_PATH)
            .and_then(|c| c.result(method))
        });
      }
      if let Some(r) = self.lookup_child(&parts[i], parts, i, method) {
        return Some(r);
      }
      if !self.wildcard {
        break;
      }
      i += 1;
    }
    for key in [SINGLE_PARAMETER, WILDCARD_PART, WILDCARD_PATH] {
      if let Some(r) = self.lookup_child(key, parts, i, method) {
        return Some(r);
      }
    }
    None
  }

  fn lookup_child(
    &self,
    key: &str,
    parts: &[String],
    i: usize,
    method: &str,
  ) -> Option<(usize, bool)> {
    self.children.get(key)?.lookup(parts, i + 1, method)
  }
}

/// `PathMatcherBuilder` and `PathMatcher`.
pub struct PathMatcher<M> {
  root: Node,
  verbs: HashSet<String>,
  methods: Vec<Registered<M>>,
  pub unescape: Unescape,
  pub unescape_plus: bool,
  pub match_unregistered_verb: bool,
}

pub struct Matched<'a, M> {
  pub method: &'a M,
  pub bindings: Vec<Binding>,
  pub body: &'a str,
}

impl<M> Default for PathMatcher<M> {
  fn default() -> Self {
    PathMatcher {
      root: Node::default(),
      verbs: HashSet::new(),
      methods: Vec::new(),
      unescape: Unescape::default(),
      unescape_plus: false,
      match_unregistered_verb: false,
    }
  }
}

impl<M> PathMatcher<M> {
  /// `PathMatcherBuilder::Register`: false if the template does not parse. A second method on
  /// the same path and HTTP method makes the path match neither.
  pub fn register(
    &mut self,
    http_method: &str,
    template: &str,
    body: &str,
    system_params: &HashSet<String>,
    method: M,
  ) -> bool {
    let Some(t) = parse_template(template) else {
      return false;
    };
    let data = self.methods.len();
    self
      .root
      .insert(&t.segments, format!("{http_method}{}", t.verb), data);
    self.methods.push(Registered {
      method,
      variables: t.variables,
      body: body.to_string(),
      system_params: system_params.clone(),
    });
    if !t.verb.is_empty() {
      self.verbs.insert(t.verb);
    }
    true
  }

  /// `PathMatcher::Lookup`.
  pub fn lookup(&self, http_method: &str, path: &str, query: &str) -> Option<Matched<'_, M>> {
    let mut verb = "";
    let mut path = path.split('?').next().unwrap_or_default();
    if let Some(colon) = path.rfind(':') {
      if path.rfind('/').is_some_and(|slash| colon > slash) {
        let candidate = &path[colon + 1 ..];
        if self.match_unregistered_verb || self.verbs.contains(candidate) {
          verb = candidate;
          path = &path[.. colon];
        }
      }
    }
    let mut parts: Vec<String> = if path.is_empty() {
      Vec::new()
    } else {
      path
        .get(1 ..)
        .unwrap_or_default()
        .split('/')
        .map(str::to_string)
        .collect()
    };
    while parts.last().is_some_and(String::is_empty) {
      parts.pop();
    }
    let (data, multiple) = self
      .root
      .lookup(&parts, 0, &format!("{http_method}{verb}"))?;
    if multiple {
      return None;
    }
    let registered = &self.methods[data];
    let mut bindings = Vec::new();
    for v in &registered.variables {
      let end = if v.end >= 0 {
        v.end as usize
      } else {
        (parts.len() as isize + v.end + 1).max(0) as usize
      };
      let multipart = end.saturating_sub(v.start) > 1 || v.end < 0;
      let spec = if multipart {
        self.unescape
      } else {
        Unescape::All
      };
      let mut value = String::new();
      for i in v.start .. end {
        value.push_str(&unescape(
          parts.get(i).map_or("", String::as_str),
          spec,
          false,
        ));
        if i + 1 < end {
          value.push('/');
        }
      }
      bindings.push(Binding {
        field_path: v.field_path.clone(),
        value,
      });
    }
    for param in query.split('&') {
      let Some(pos) = param.find('=').filter(|&p| p != 0) else {
        continue;
      };
      let name = &param[.. pos];
      if registered.system_params.contains(name) {
        continue;
      }
      bindings.push(Binding {
        field_path: name.split('.').map(str::to_string).collect(),
        value: unescape(&param[pos + 1 ..], Unescape::All, self.unescape_plus),
      });
    }
    Some(Matched {
      method: &registered.method,
      bindings,
      body: &registered.body,
    })
  }
}
