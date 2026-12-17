//! The `envoy.path.match.uri_template.uri_template_matcher` and
//! `envoy.path.rewrite.uri_template.uri_template_rewriter` extensions, ported from v1's
//! `source/extensions/path/uri_template_lib`.

use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::path::r#match::uri_template::v3::UriTemplateMatchConfig;
use envoy_types::pb::envoy::extensions::path::rewrite::uri_template::v3::UriTemplateRewriteConfig;
use prost::{Message, Name};
use regex::Regex;

const MAX_VARIABLES: usize = 5;
const MAX_NAME_LEN: usize = 16;
const LITERAL_CLASS: &str = r"a-zA-Z0-9\-._~%!$&'()+,;:@=*";
const MATCHER: &str = "envoy.path.match.uri_template.uri_template_matcher";
const REWRITER: &str = "envoy.path.rewrite.uri_template.uri_template_rewriter";

#[derive(Debug, Clone, Copy, PartialEq)]
enum Operator {
  PathGlob,
  TextGlob,
}

#[derive(Debug)]
enum Item {
  Operator(Operator),
  Literal(String),
}

#[derive(Debug)]
struct Variable {
  name: String,
  matches: Vec<Item>,
  prefix: String,
  suffix: String,
}

#[derive(Debug)]
enum Segment {
  Literal(String),
  Operator(Operator),
  Variable(Variable),
}

/// A `path_match_policy`'s `path_template`.
#[derive(Debug)]
pub struct PathTemplate {
  template: String,
  /// `None` when RE2 would not compile the template's regex, so that nothing matches.
  regex: Option<Regex>,
  /// The text that every path that matches starts with.
  prefix: Box<str>,
}

impl PathTemplate {
  pub fn new(config: &TypedExtensionConfig) -> Result<Self, String> {
    let c: UriTemplateMatchConfig = decode(config)?;
    let template = c.path_template;
    if template.is_empty() || template.len() > 256 {
      return Err("path_match_policy.path_template must be 1 to 256 bytes long".to_string());
    }
    let regex = to_regex(&template)
      .map_err(|e| format!("path_match_policy.path_template {template} is invalid: {e}"))?;
    let prefix = super::matcher::literal_prefix(&regex).into();
    let regex = compile(&regex);
    Ok(Self {
      template,
      regex,
      prefix,
    })
  }

  /// The text that every path that matches starts with.
  pub fn literal_prefix(&self) -> &str {
    &self.prefix
  }

  /// Whether `path`, without its query and fragment, matches.
  pub fn matches(&self, path: &str) -> bool {
    self.regex.as_ref().is_some_and(|re| re.is_match(path))
  }

  pub fn template(&self) -> &str {
    &self.template
  }
}

#[derive(Debug, PartialEq)]
enum Piece {
  Literal(String),
  Variable(String),
}

/// A `path_rewrite_policy`'s `path_template_rewrite`.
pub struct PathRewrite {
  pattern: String,
  pieces: Vec<Piece>,
}

impl PathRewrite {
  pub fn new(config: &TypedExtensionConfig) -> Result<Self, String> {
    let c: UriTemplateRewriteConfig = decode(config)?;
    let pattern = c.path_template_rewrite;
    if pattern.is_empty() || pattern.len() > 256 {
      return Err(
        "path_rewrite_policy.path_template_rewrite must be 1 to 256 bytes long".to_string(),
      );
    }
    let pieces = parse_rewrite(&pattern)
      .map_err(|_| format!("path_rewrite_policy.path_template_rewrite {pattern} is invalid"))?;
    Ok(Self { pattern, pieces })
  }

  /// `UriTemplateRewriter::isCompatiblePathMatcher`.
  pub fn check(&self, matcher: Option<&PathTemplate>) -> Result<(), String> {
    let Some(matcher) = matcher else {
      return Err(format!(
        "unable to use {REWRITER} extension without {MATCHER} extension"
      ));
    };
    let shared = matcher.regex.as_ref().is_some_and(|re| {
      self.pieces.iter().all(|p| match p {
        Piece::Literal(_) => true,
        Piece::Variable(v) => re.capture_names().flatten().any(|n| n == v),
      })
    });
    if !shared {
      return Err(format!(
        "mismatch between variables in path_match_policy {} and path_rewrite_policy {}",
        matcher.template, self.pattern
      ));
    }
    Ok(())
  }

  /// `UriTemplateRewriter::rewritePath`: the new path for `path`, without its query and
  /// fragment, or `None` when it does not match or the new path is empty.
  pub fn rewrite(&self, matcher: &PathTemplate, path: &str) -> Option<String> {
    let captures = matcher.regex.as_ref()?.captures(path)?;
    let mut new_path = String::new();
    for p in &self.pieces {
      match p {
        Piece::Literal(l) => new_path.push_str(l),
        Piece::Variable(v) => new_path.push_str(captures.name(v).map_or("", |m| m.as_str())),
      }
    }
    (!new_path.is_empty()).then_some(new_path)
  }
}

fn decode<M: Message + Name + Default>(config: &TypedExtensionConfig) -> Result<M, String> {
  let any = config.typed_config.as_ref();
  let type_url = any.map_or("", |a| a.type_url.as_str());
  if type_url != M::type_url() {
    return Err(format!(
      "Didn't find a registered implementation for '{}' with type URL: '{}'",
      config.name,
      type_url
        .strip_prefix("type.googleapis.com/")
        .unwrap_or(type_url)
    ));
  }
  M::decode(any.map_or(&[][..], |a| &a.value[..])).map_err(|e| format!("{}: {e}", config.name))
}

/// RE2 rejects stacked repetition operators such as `a**`, which literals allow, and so
/// matches nothing.
fn compile(regex: &str) -> Option<Regex> {
  if regex.contains("**") {
    return None;
  }
  Regex::new(&format!("^(?:{regex})$")).ok()
}

fn is_literal(s: &str, slash: bool) -> bool {
  !s.is_empty()
    && s.bytes().all(|b| {
      b.is_ascii_alphanumeric() || b"-._~%!$&'()+,;:@=*".contains(&b) || slash && b == b'/'
    })
}

fn is_variable_name(s: &str) -> bool {
  let mut bytes = s.bytes();
  bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
    && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_literal(pattern: &str) -> Result<(String, &str), String> {
  let end = pattern.find('/').unwrap_or(pattern.len());
  let literal = &pattern[.. end];
  if !is_literal(literal, false) {
    return Err(format!("Invalid literal: \"{literal}\""));
  }
  Ok((literal.to_string(), &pattern[end ..]))
}

fn parse_operator(pattern: &str) -> Result<(Operator, &str), String> {
  if let Some(rest) = pattern.strip_prefix("**") {
    return Ok((Operator::TextGlob, rest));
  }
  if let Some(rest) = pattern.strip_prefix('*') {
    return Ok((Operator::PathGlob, rest));
  }
  Err(format!("Invalid Operator: \"{pattern}\""))
}

fn parse_variable(pattern: &str) -> Result<(Variable, &str), String> {
  if pattern.len() < 2 || !pattern.starts_with('{') {
    return Err(format!("Invalid variable: \"{pattern}\""));
  }
  let Some((inner, rest)) = pattern[1 ..].split_once('}') else {
    return Err(format!("Unmatched variable bracket in \"{pattern}\""));
  };
  let (name, items) = match inner.split_once('=') {
    Some((name, items)) => (name, Some(items)),
    None => (inner, None),
  };
  if !is_variable_name(name) {
    return Err(format!("Invalid variable name: \"{name}\""));
  }
  let mut var = Variable {
    name: name.to_string(),
    matches: Vec::new(),
    prefix: String::new(),
    suffix: String::new(),
  };
  let Some(mut items) = items else {
    return Ok((var, rest));
  };
  if items.is_empty() {
    return Err("Empty variable match".to_string());
  }
  while !items.is_empty() {
    if items.starts_with('*') {
      let (op, unparsed) = parse_operator(items)?;
      var.matches.push(Item::Operator(op));
      items = unparsed;
    } else {
      let (literal, unparsed) = parse_literal(items)?;
      var.matches.push(Item::Literal(literal));
      items = unparsed;
    }
    if !items.is_empty() {
      if !items.starts_with('/') || items.len() == 1 {
        return Err(format!("Invalid variable match: \"{items}\""));
      }
      items = &items[1 ..];
    }
  }
  Ok((var, rest))
}

fn parse_mixed_variable(pattern: &str) -> Result<(Variable, &str), String> {
  let Some(start) = pattern.find('{') else {
    return Err(format!("No variable found in mixed pattern: \"{pattern}\""));
  };
  let Some(end) = pattern[start ..].find('}').map(|i| start + i) else {
    return Err(format!(
      "Unmatched variable bracket in mixed pattern: \"{pattern}\""
    ));
  };
  let prefix = &pattern[.. start];
  let (suffix, rest) = match pattern[end + 1 ..].find('/') {
    Some(i) => (&pattern[end + 1 .. end + 1 + i], &pattern[end + 1 + i ..]),
    None => (&pattern[end + 1 ..], ""),
  };
  if !prefix.is_empty() && !is_literal(prefix, false) {
    return Err(format!("Invalid prefix literal: \"{prefix}\""));
  }
  if !suffix.is_empty() && !is_literal(suffix, false) {
    return Err(format!("Invalid suffix literal: \"{suffix}\""));
  }
  let (mut var, _) = parse_variable(&pattern[start ..= end])?;
  var.prefix = prefix.to_string();
  var.suffix = suffix.to_string();
  Ok((var, rest))
}

/// `parsePathPatternSyntax`, with the `uri_template_mixed_variable_literals` runtime guard on.
fn parse(path: &str) -> Result<(Vec<Segment>, String), String> {
  if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic()) {
    return Err(format!("Invalid pattern: \"{path}\""));
  }
  let mut segments = Vec::new();
  let mut suffix = String::new();
  let mut path = &path[1 ..];
  while !path.is_empty() {
    let until_slash = &path[.. path.find('/').unwrap_or(path.len())];
    let (segment, rest) = if path.starts_with('*') {
      let (op, rest) = parse_operator(path)?;
      (Segment::Operator(op), rest)
    } else if path.starts_with('{') || until_slash.contains('{') && until_slash.contains('}') {
      let (var, rest) = parse_mixed_variable(path)?;
      (Segment::Variable(var), rest)
    } else {
      let (literal, rest) = parse_literal(path)?;
      (Segment::Literal(literal), rest)
    };
    segments.push(segment);
    path = rest;
    if path.is_empty() {
      break;
    }
    if path == "/" {
      segments.push(Segment::Literal(String::new()));
      break;
    }
    if let Some(rest) = path.strip_prefix('/') {
      path = rest;
      continue;
    }
    let (literal, rest) = parse_literal(path)?;
    if !rest.is_empty() {
      return Err("Prefix match not supported.".to_string());
    }
    suffix = literal;
    break;
  }
  let mut names: Vec<&str> = Vec::new();
  for s in &segments {
    let Segment::Variable(v) = s else { continue };
    if names.len() >= MAX_VARIABLES {
      return Err(format!("Exceeded variable count limit ({MAX_VARIABLES})"));
    }
    if v.name.is_empty() || v.name.len() > MAX_NAME_LEN {
      return Err(format!(
        "Invalid variable name length (length of \"{}\" should be at least 1 and no more than \
         {MAX_NAME_LEN})",
        v.name
      ));
    }
    if names.contains(&v.name.as_str()) {
      return Err(format!("Repeated variable name: \"{}\"", v.name));
    }
    names.push(&v.name);
  }
  let mut seen_text_glob = false;
  for s in &segments {
    let ops: Vec<Operator> = match s {
      Segment::Literal(_) => continue,
      Segment::Operator(op) => vec![*op],
      Segment::Variable(v) if v.matches.is_empty() => {
        if seen_text_glob {
          return Err("Implicit variable path glob after text glob.".to_string());
        }
        continue;
      },
      Segment::Variable(v) => v
        .matches
        .iter()
        .filter_map(|m| match m {
          Item::Operator(op) => Some(*op),
          Item::Literal(_) => None,
        })
        .collect(),
    };
    for op in ops {
      if seen_text_glob {
        return Err("Glob after text glob.".to_string());
      }
      seen_text_glob = op == Operator::TextGlob;
    }
  }
  Ok((segments, suffix))
}

fn literal_regex(s: &str) -> String {
  let mut out = String::with_capacity(s.len());
  for c in s.chars() {
    if matches!(c, '$' | '(' | ')' | '+' | '.') {
      out.push('\\');
    }
    out.push(c);
  }
  out
}

fn operator_regex(op: Operator) -> String {
  match op {
    Operator::PathGlob => format!("[{LITERAL_CLASS}]+"),
    Operator::TextGlob => format!("[{LITERAL_CLASS}/]*"),
  }
}

/// `convertPathPatternSyntaxToRegex`.
fn to_regex(template: &str) -> Result<String, String> {
  let (segments, suffix) = parse(template)?;
  let segments: Vec<String> = segments
    .iter()
    .map(|s| match s {
      Segment::Literal(l) => literal_regex(l),
      Segment::Operator(op) => operator_regex(*op),
      Segment::Variable(v) => {
        let inner = if v.matches.is_empty() {
          operator_regex(Operator::PathGlob)
        } else {
          v.matches
            .iter()
            .map(|m| match m {
              Item::Operator(op) => operator_regex(*op),
              Item::Literal(l) => literal_regex(l),
            })
            .collect::<Vec<_>>()
            .join("/")
        };
        format!(
          "{}(?P<{}>{inner}){}",
          literal_regex(&v.prefix),
          v.name,
          literal_regex(&v.suffix)
        )
      },
    })
    .collect();
  Ok(format!("/{}{}", segments.join("/"), literal_regex(&suffix)))
}

/// `parseRewritePattern`.
fn parse_rewrite(mut pattern: &str) -> Result<Vec<Piece>, String> {
  if !pattern.starts_with('/') {
    return Err("Invalid rewrite variable placement".to_string());
  }
  if pattern.contains("//") {
    return Err("Invalid rewrite literal".to_string());
  }
  let mut pieces = Vec::new();
  while !pattern.is_empty() {
    let (literal, rest) = match pattern.split_once('{') {
      Some((literal, rest)) => (literal, Some(rest)),
      None => (pattern, None),
    };
    if !literal.is_empty() {
      if !is_literal(literal, true) {
        return Err("Invalid rewrite literal pattern".to_string());
      }
      pieces.push(Piece::Literal(literal.to_string()));
    }
    let Some(rest) = rest else { break };
    let Some((name, rest)) = rest.split_once('}') else {
      return Err("Unmatched variable bracket".to_string());
    };
    if !is_variable_name(name) {
      return Err("Invalid variable name".to_string());
    }
    pieces.push(Piece::Variable(name.to_string()));
    pattern = rest;
  }
  Ok(pieces)
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use envoy_types::pb::google::protobuf::Any;

  pub(crate) fn matcher_config(template: &str) -> TypedExtensionConfig {
    let mut c = UriTemplateMatchConfig::default();
    c.path_template = template.to_string();
    typed(
      MATCHER,
      UriTemplateMatchConfig::type_url(),
      c.encode_to_vec(),
    )
  }

  pub(crate) fn rewrite_config(pattern: &str) -> TypedExtensionConfig {
    let mut c = UriTemplateRewriteConfig::default();
    c.path_template_rewrite = pattern.to_string();
    typed(
      REWRITER,
      UriTemplateRewriteConfig::type_url(),
      c.encode_to_vec(),
    )
  }

  fn typed(name: &str, type_url: String, value: Vec<u8>) -> TypedExtensionConfig {
    let mut any = Any::default();
    any.type_url = type_url;
    any.value = value;
    let mut t = TypedExtensionConfig::default();
    t.name = name.to_string();
    t.typed_config = Some(any);
    t
  }

  fn template(t: &str) -> PathTemplate {
    PathTemplate::new(&matcher_config(t)).unwrap()
  }

  fn rewriter(p: &str, matcher: Option<&PathTemplate>) -> Result<PathRewrite, String> {
    let r = PathRewrite::new(&rewrite_config(p))?;
    r.check(matcher)?;
    Ok(r)
  }

  fn error(t: &str) -> String {
    match PathTemplate::new(&matcher_config(t)) {
      Ok(_) => panic!("{t} parsed"),
      Err(e) => e,
    }
  }

  #[test]
  fn regexes() {
    let class = LITERAL_CLASS;
    let cases = [
      ("/a/b", "/a/b".to_string()),
      ("/*", format!("/[{class}]+")),
      ("/**", format!("/[{class}/]*")),
      ("/{x}", format!("/(?P<x>[{class}]+)")),
      ("/{x=a/*/**}", format!("/(?P<x>a/[{class}]+/[{class}/]*)")),
      ("/p-{x}.m3u8", format!("/p-(?P<x>[{class}]+)\\.m3u8")),
      ("/{x}/", format!("/(?P<x>[{class}]+)/")),
      ("/*.txt", format!("/[{class}]+\\.txt")),
      ("/a/*b", format!("/a/[{class}]+b")),
      ("/a$(b)+c", "/a\\$\\(b\\)\\+c".to_string()),
      ("/", "/".to_string()),
    ];
    for (t, want) in cases {
      assert_eq!(to_regex(t).unwrap(), want, "{t}");
    }
  }

  #[test]
  fn matching() {
    let t = template("/videos/{id}/{lang=**}.vtt");
    assert!(t.matches("/videos/1/en/us.vtt"));
    assert!(t.matches("/videos/1/.vtt"));
    assert!(!t.matches("/videos/1"));
    assert!(!t.matches("/videos//en.vtt"));
    assert!(!t.matches("/Videos/1/en.vtt"));
    let t = template("/a/*");
    assert!(t.matches("/a/b"));
    assert!(!t.matches("/a/b/c"));
    assert!(!t.matches("/a/"));
    let t = template("/a/{x}/");
    assert!(t.matches("/a/b/"));
    assert!(!t.matches("/a/b"));
    // `*` in a literal repeats the character before it, as in v1's regex.
    let t = template("/ab*");
    assert!(t.matches("/a"));
    assert!(t.matches("/abbb"));
    // RE2 rejects `**` after a character, so nothing matches.
    let t = template("/ab**");
    assert!(!t.matches("/ab"));
    assert!(!t.matches("/abb"));
    let t = template("/***");
    assert!(!t.matches("/a"));
  }

  #[test]
  fn template_errors() {
    let cases = [
      ("a", "Invalid pattern: \"a\""),
      ("/a b", "Invalid pattern: \"/a b\""),
      ("/a//b", "Invalid literal: \"\""),
      ("/a?", "Invalid literal: \"a?\""),
      ("/*a/b", "Prefix match not supported."),
      ("/{}", "Invalid variable name: \"\""),
      ("/{1}", "Invalid variable name: \"1\""),
      ("/{a", "Unmatched variable bracket in mixed pattern: \"{a\""),
      ("/{a=}", "Empty variable match"),
      ("/{a=*b}", "Invalid variable match: \"b\""),
      ("/{a=b/}", "Invalid variable match: \"/\""),
      ("/x}{a}", "Invalid prefix literal: \"x}\""),
      ("/{a}x?", "Invalid suffix literal: \"x?\""),
      ("/{a}/{a}", "Repeated variable name: \"a\""),
      (
        "/{a}/{b}/{c}/{d}/{e}/{f}",
        "Exceeded variable count limit (5)",
      ),
      (
        "/{abcdefghijklmnopq}",
        "Invalid variable name length (length of \"abcdefghijklmnopq\" should be at least 1 and \
         no more than 16)",
      ),
      ("/**/*", "Glob after text glob."),
      ("/**/{a}", "Implicit variable path glob after text glob."),
      ("/{a=**}/{b=*}", "Glob after text glob."),
    ];
    for (t, want) in cases {
      assert_eq!(
        error(t),
        format!("path_match_policy.path_template {t} is invalid: {want}"),
        "{t}"
      );
    }
    assert_eq!(
      error(""),
      "path_match_policy.path_template must be 1 to 256 bytes long"
    );
    assert!(error(&format!("/{}", "a".repeat(256))).contains("1 to 256"));
    let mut wrong = matcher_config("/a");
    wrong.typed_config.as_mut().unwrap().type_url = "type.googleapis.com/x.Y".to_string();
    assert_eq!(
      PathTemplate::new(&wrong).err().unwrap(),
      format!("Didn't find a registered implementation for '{MATCHER}' with type URL: 'x.Y'")
    );
    let mut bad = matcher_config("/a");
    bad.typed_config.as_mut().unwrap().value = vec![0xff];
    assert!(PathTemplate::new(&bad).is_err());
  }

  #[test]
  fn rewriting() {
    let t = template("/videos/{id}/{lang=**}.vtt");
    let r = rewriter("/{lang}/{id}.srt", Some(&t)).unwrap();
    assert_eq!(
      r.rewrite(&t, "/videos/1/en/us.vtt").as_deref(),
      Some("/en/us/1.srt")
    );
    assert_eq!(r.rewrite(&t, "/other"), None);
    let r = rewriter("/{lang}", Some(&t)).unwrap();
    assert_eq!(r.rewrite(&t, "/videos/1/.vtt").as_deref(), Some("/"));
    let t = template("/{a=**}");
    let r = rewriter("{a}", Some(&t));
    assert!(r.is_err());
    assert_eq!(
      parse_rewrite("/x{a}y{b}").unwrap(),
      vec![
        Piece::Literal("/x".to_string()),
        Piece::Variable("a".to_string()),
        Piece::Literal("y".to_string()),
        Piece::Variable("b".to_string()),
      ]
    );
  }

  #[test]
  fn rewrite_errors() {
    let t = template("/{a}/{b}");
    let err = |p: &str| rewriter(p, Some(&t)).err().unwrap();
    for p in ["a", "{a}", "/a//b", "/a?", "/{a", "/{1}", "/{}"] {
      assert_eq!(
        err(p),
        format!("path_rewrite_policy.path_template_rewrite {p} is invalid"),
        "{p}"
      );
    }
    assert_eq!(
      err("/{c}"),
      "mismatch between variables in path_match_policy /{a}/{b} and path_rewrite_policy /{c}"
    );
    assert!(err("").contains("1 to 256"));
    assert_eq!(
      rewriter("/{a}", None).err().unwrap(),
      format!("unable to use {REWRITER} extension without {MATCHER} extension")
    );
    let broken = template("/ab**/{a}");
    assert!(rewriter("/{a}", Some(&broken))
      .err()
      .unwrap()
      .starts_with("mismatch"));
    let mut wrong = rewrite_config("/{a}");
    wrong.typed_config = None;
    assert_eq!(
      PathRewrite::new(&wrong).err().unwrap(),
      format!("Didn't find a registered implementation for '{REWRITER}' with type URL: ''")
    );
  }
}
