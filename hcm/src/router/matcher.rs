//! Envoy's string, header and query parameter matchers (`source/common/common/matchers.cc`,
//! `source/common/http/header_utility.cc`, `source/common/router/config_utility.cc`).

use crate::filter_state::FilterState;
use crate::headers::HeaderMap;
use crate::metadata::{self, Metadata, Step};
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::config::route::v3::{
  query_parameter_matcher,
  CookieMatcher as CookieMatcherProto,
  HeaderMatcher as HeaderMatcherProto,
  QueryParameterMatcher as QueryParameterMatcherProto,
};
use envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::path_segment;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  double_matcher,
  filter_state_matcher,
  list_matcher,
  value_matcher,
  FilterStateMatcher as FilterStateMatcherProto,
  MetadataMatcher as MetadataMatcherProto,
  RegexMatcher,
  StringMatcher as StringMatcherProto,
  ValueMatcher as ValueMatcherProto,
};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::Value;
use regex::Regex;
use std::borrow::Cow;

/// A regex that must match the whole input, as RE2's `FullMatch`.
pub fn full_regex(m: &RegexMatcher) -> Result<FullRegex, String> {
  let re = Regex::new(&format!("^(?:{})$", m.regex))
    .map_err(|e| format!("invalid regex '{}': {e}", m.regex))?;
  Ok(FullRegex {
    prefix: literal_prefix(&m.regex).into(),
    re,
  })
}

/// A regex that matches whole inputs, with the text all of them start with. A list of routes or
/// virtual clusters often has a regex each, of which a request matches one: the others are ruled
/// out by their first characters, without running them.
#[derive(Debug, Clone)]
pub struct FullRegex {
  prefix: Box<str>,
  re: Regex,
}

impl FullRegex {
  pub fn is_match(&self, input: &str) -> bool {
    input.starts_with(&*self.prefix) && self.re.is_match(input)
  }

  /// The text that every input that matches starts with.
  pub fn literal_prefix(&self) -> &str {
    &self.prefix
  }

  /// `is_match` for bytes, which match as their lossy UTF-8 does.
  pub fn is_match_bytes(&self, input: &[u8]) -> bool {
    input.starts_with(self.prefix.as_bytes()) && self.re.is_match(&String::from_utf8_lossy(input))
  }
}

impl std::ops::Deref for FullRegex {
  type Target = Regex;

  fn deref(&self) -> &Regex {
    &self.re
  }
}

/// The text that every match of the whole of `pattern` starts with: its characters up to the
/// first that could mean something to the regex syntax, for patterns without an alternation,
/// whose branches may start otherwise, and without flags, which change what a character matches.
/// It is empty when in doubt.
pub(super) fn literal_prefix(pattern: &str) -> &str {
  let flags = pattern
    .match_indices("(?")
    .any(|(at, _)| !pattern[at + 2 ..].starts_with([':', 'P', '<']));
  if flags || pattern.contains('|') {
    return "";
  }
  let literal = |c: char| c.is_ascii_alphanumeric() || "/-_=:,;%@!<>'\" ".contains(c);
  let end = pattern.find(|c| !literal(c)).unwrap_or(pattern.len());
  // A repetition is of the character before it, which a match may then lack.
  if pattern[end ..].starts_with(['*', '?', '+', '{']) {
    &pattern[.. end.saturating_sub(1)]
  } else {
    &pattern[.. end]
  }
}

#[derive(Debug, Clone)]
pub enum StringMatcher {
  Exact(String, bool),
  Prefix(String, bool),
  Suffix(String, bool),
  Contains(String, bool),
  Regex(FullRegex),
}

impl StringMatcher {
  pub fn new(m: &StringMatcherProto) -> Result<Self, String> {
    let ic = m.ignore_case;
    let lower = |s: &str| {
      if ic {
        s.to_ascii_lowercase()
      } else {
        s.to_string()
      }
    };
    Ok(match &m.match_pattern {
      Some(MatchPattern::Exact(s)) => Self::Exact(lower(s), ic),
      Some(MatchPattern::Prefix(s)) => Self::Prefix(lower(s), ic),
      Some(MatchPattern::Suffix(s)) => Self::Suffix(lower(s), ic),
      Some(MatchPattern::Contains(s)) => Self::Contains(lower(s), ic),
      Some(MatchPattern::SafeRegex(r)) => {
        if ic {
          return Err("ignore_case has no effect for safe_regex".to_string());
        }
        Self::Regex(full_regex(r)?)
      },
      Some(_) => return Err("custom string matchers are not supported".to_string()),
      None => return Err("string matcher has no pattern".to_string()),
    })
  }

  /// Matches the value's bytes as they are, as Envoy does, without a copy of them: a route's
  /// matchers run for every request that reaches the route.
  pub fn matches(&self, value: &[u8]) -> bool {
    match self {
      Self::Exact(s, false) => value == s.as_bytes(),
      Self::Exact(s, true) => value.eq_ignore_ascii_case(s.as_bytes()),
      Self::Prefix(s, false) => value.starts_with(s.as_bytes()),
      Self::Prefix(s, true) => value
        .get(.. s.len())
        .is_some_and(|v| v.eq_ignore_ascii_case(s.as_bytes())),
      Self::Suffix(s, false) => value.ends_with(s.as_bytes()),
      Self::Suffix(s, true) => value
        .len()
        .checked_sub(s.len())
        .is_some_and(|at| value[at ..].eq_ignore_ascii_case(s.as_bytes())),
      Self::Contains(s, false) => match std::str::from_utf8(value) {
        Ok(v) => v.contains(s.as_str()),
        Err(_) => s.is_empty() || value.windows(s.len()).any(|w| w == s.as_bytes()),
      },
      Self::Contains(s, true) => {
        s.is_empty()
          || value
            .windows(s.len())
            .any(|w| w.eq_ignore_ascii_case(s.as_bytes()))
      },
      Self::Regex(r) => r.is_match_bytes(value),
    }
  }
}

impl PartialEq for StringMatcher {
  fn eq(&self, other: &Self) -> bool {
    match (self, other) {
      (Self::Exact(a, x), Self::Exact(b, y))
      | (Self::Prefix(a, x), Self::Prefix(b, y))
      | (Self::Suffix(a, x), Self::Suffix(b, y))
      | (Self::Contains(a, x), Self::Contains(b, y)) => a == b && x == y,
      (Self::Regex(a), Self::Regex(b)) => a.as_str() == b.as_str(),
      _ => false,
    }
  }
}

impl Eq for StringMatcher {}

#[derive(Debug, Clone)]
enum HeaderMatch {
  Present(bool),
  String(StringMatcher),
  Range(i64, i64),
  /// The deprecated `exact_match: ""`, which matches any value.
  Any,
}

/// `Http::HeaderUtility::HeaderData`.
#[derive(Debug, Clone)]
pub struct HeaderMatcher {
  name: Vec<u8>,
  kind: HeaderMatch,
  invert: bool,
  treat_missing_as_empty: bool,
}

impl HeaderMatcher {
  pub fn new(m: &HeaderMatcherProto) -> Result<Self, String> {
    let s = |p: MatchPattern| {
      let mut proto = StringMatcherProto::default();
      proto.match_pattern = Some(p);
      StringMatcher::new(&proto)
    };
    #[allow(deprecated)]
    let kind = match &m.header_match_specifier {
      None => HeaderMatch::Present(true),
      Some(HeaderMatchSpecifier::PresentMatch(p)) => HeaderMatch::Present(*p),
      Some(HeaderMatchSpecifier::StringMatch(sm)) => HeaderMatch::String(StringMatcher::new(sm)?),
      Some(HeaderMatchSpecifier::ExactMatch(v)) if v.is_empty() => HeaderMatch::Any,
      Some(HeaderMatchSpecifier::ExactMatch(v)) => {
        HeaderMatch::String(s(MatchPattern::Exact(v.clone()))?)
      },
      Some(HeaderMatchSpecifier::PrefixMatch(v)) => {
        HeaderMatch::String(s(MatchPattern::Prefix(v.clone()))?)
      },
      Some(HeaderMatchSpecifier::SuffixMatch(v)) => {
        HeaderMatch::String(s(MatchPattern::Suffix(v.clone()))?)
      },
      Some(HeaderMatchSpecifier::ContainsMatch(v)) => {
        HeaderMatch::String(s(MatchPattern::Contains(v.clone()))?)
      },
      Some(HeaderMatchSpecifier::SafeRegexMatch(r)) => {
        HeaderMatch::String(StringMatcher::Regex(full_regex(r)?))
      },
      Some(HeaderMatchSpecifier::RangeMatch(r)) => HeaderMatch::Range(r.start, r.end),
      Some(_) => return Err("this header match is not supported".to_string()),
    };
    Ok(Self {
      name: m.name.to_ascii_lowercase().into_bytes(),
      kind,
      invert: m.invert_match,
      treat_missing_as_empty: m.treat_missing_header_as_empty,
    })
  }

  /// `HeaderUtility::HeaderDataBaseImpl::matchesHeaders`: each value of a repeated header is
  /// matched on its own (`match_headers_individually`).
  pub fn matches(&self, headers: &HeaderMap) -> bool {
    let mut values = headers.values(&self.name);
    let Some(first) = values.next() else {
      if !self.treat_missing_as_empty {
        return match self.kind {
          HeaderMatch::Present(present) => self.invert == present,
          _ => false,
        };
      }
      return self.specific(b"") != self.invert;
    };
    let any = self.specific(first) || values.any(|v| self.specific(v));
    any != self.invert
  }

  fn specific(&self, value: &[u8]) -> bool {
    match &self.kind {
      HeaderMatch::Present(present) => *present,
      HeaderMatch::Any => true,
      HeaderMatch::String(m) => m.matches(value),
      HeaderMatch::Range(start, end) => std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|v| v >= *start && v < *end),
    }
  }
}

impl HeaderMatcher {
  /// The header's name and the value that one of its values must be for this to match, if
  /// there is such a value.
  pub(super) fn exact(&self) -> Option<(&[u8], &[u8])> {
    match &self.kind {
      HeaderMatch::String(StringMatcher::Exact(value, false))
        if !self.invert && !self.treat_missing_as_empty =>
      {
        Some((&self.name, value.as_bytes()))
      },
      _ => None,
    }
  }
}

pub fn headers_match(matchers: &[HeaderMatcher], headers: &HeaderMap) -> bool {
  matchers.iter().all(|m| m.matches(headers))
}

#[derive(Debug, Clone)]
enum QueryMatch {
  Present(bool),
  Value(Option<StringMatcher>),
}

/// `Router::ConfigUtility::QueryParameterMatcher`.
#[derive(Debug, Clone)]
pub struct QueryParameterMatcher {
  name: String,
  kind: QueryMatch,
}

impl QueryParameterMatcher {
  pub fn new(m: &QueryParameterMatcherProto) -> Result<Self, String> {
    use query_parameter_matcher::QueryParameterMatchSpecifier as Specifier;
    let kind = match &m.query_parameter_match_specifier {
      Some(Specifier::StringMatch(sm)) => QueryMatch::Value(Some(StringMatcher::new(sm)?)),
      Some(Specifier::PresentMatch(p)) => QueryMatch::Present(*p),
      _ => QueryMatch::Value(None),
    };
    Ok(Self {
      name: m.name.clone(),
      kind,
    })
  }

  /// The parameter's name and the value that its first value must be for this to match, if
  /// there is such a value.
  pub(super) fn exact(&self) -> Option<(&str, &str)> {
    match &self.kind {
      QueryMatch::Value(Some(StringMatcher::Exact(value, false))) => Some((&self.name, value)),
      _ => None,
    }
  }

  /// Matches the parameter's first value.
  pub fn matches<K: AsRef<str>, V: AsRef<str>>(&self, params: &[(K, V)]) -> bool {
    let value = params
      .iter()
      .find(|(k, _)| k.as_ref() == self.name)
      .map(|(_, v)| v.as_ref());
    match (&self.kind, value) {
      (QueryMatch::Present(present), v) => {
        v.is_some()
          == (*present
            || !crate::runtime_feature!(
              "envoy.reloadable_features.enable_new_query_param_present_match_behavior",
            ))
      },
      (QueryMatch::Value(_), None) => false,
      (QueryMatch::Value(m), Some(v)) => m.as_ref().is_none_or(|m| m.matches(v.as_bytes())),
    }
  }
}

/// `Router::ConfigUtility::CookieMatcher`.
#[derive(Debug, Clone)]
pub struct CookieMatcher {
  name: String,
  value: StringMatcher,
  invert: bool,
}

impl CookieMatcher {
  pub fn new(m: &CookieMatcherProto) -> Result<Self, String> {
    let value = m
      .string_match
      .as_ref()
      .ok_or("cookie matcher needs a string_match")?;
    Ok(Self {
      name: m.name.clone(),
      value: StringMatcher::new(value)?,
      invert: m.invert_match,
    })
  }

  /// An absent cookie does not match, so it matches when inverted.
  pub fn matches(&self, cookies: &[(&[u8], &[u8])]) -> bool {
    let value = cookies
      .iter()
      .find(|(k, _)| *k == self.name.as_bytes())
      .map(|(_, v)| *v);
    value.is_some_and(|v| self.value.matches(v)) != self.invert
  }
}

/// The cookies of the `cookie` headers, as `Http::Utility::forEachCookie` reads them: a cookie
/// without `=` is skipped, and a value in double quotes loses them. Earlier cookies come first.
pub fn cookies(headers: &HeaderMap) -> Vec<(&[u8], &[u8])> {
  let mut out = Vec::new();
  for header in headers.get_all(b"cookie") {
    for s in header.split(|&c| c == b';').filter(|s| !s.is_empty()) {
      let Some(eq) = s.iter().position(|&c| c == b'=') else {
        continue;
      };
      let start = s.iter().position(|&c| c != b' ').unwrap_or(0).min(eq);
      let mut v = &s[eq + 1 ..];
      if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
        v = &v[1 .. v.len() - 1];
      }
      out.push((&s[start .. eq], v));
    }
  }
  out
}

/// The query parameters of `path`, as `Http::Utility::QueryParamsMulti::parseQueryString` reads
/// them: everything after the first `?`, fragment included, not decoded. An empty parameter
/// between two `&` counts; a trailing `&` does not.
pub fn query_params(path: &[u8]) -> Vec<(String, String)> {
  query_pairs(&String::from_utf8_lossy(path))
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// [`query_params`] as parts of `path`, without a copy of any: a virtual host's routes match the
/// one list.
pub fn query_pairs(path: &str) -> QueryPairs<'_> {
  let Some((_, query)) = path.split_once('?') else {
    return QueryPairs::new();
  };
  // A trailing `&` ends the last parameter; it does not start an empty one.
  let query = match query.strip_suffix('&') {
    Some(query) => query,
    None if query.is_empty() => return QueryPairs::new(),
    None => query,
  };
  query
    .split('&')
    .map(|p| p.split_once('=').unwrap_or((p, "")))
    .collect()
}

/// A request's query parameters, in the path they are from.
pub type QueryPairs<'a> = smallvec::SmallVec<[(&'a str, &'a str); 8]>;

/// `Matchers::ValueMatcher`, matching a metadata value; `None` is a value that is not set.
#[derive(Debug, Clone)]
pub enum ValueMatcher {
  Null,
  DoubleRange(f64, f64),
  DoubleExact(f64),
  String(StringMatcher),
  Bool(bool),
  Present(bool),
  List(Box<ValueMatcher>),
  Or(Vec<ValueMatcher>),
}

impl ValueMatcher {
  pub fn new(m: &ValueMatcherProto) -> Result<Self, String> {
    Ok(match &m.match_pattern {
      Some(value_matcher::MatchPattern::NullMatch(_)) => Self::Null,
      Some(value_matcher::MatchPattern::DoubleMatch(d)) => match &d.match_pattern {
        Some(double_matcher::MatchPattern::Range(r)) => Self::DoubleRange(r.start, r.end),
        Some(double_matcher::MatchPattern::Exact(v)) => Self::DoubleExact(*v),
        _ => return Err("double matcher has no pattern".to_string()),
      },
      Some(value_matcher::MatchPattern::StringMatch(s)) => Self::String(StringMatcher::new(s)?),
      Some(value_matcher::MatchPattern::BoolMatch(b)) => Self::Bool(*b),
      Some(value_matcher::MatchPattern::PresentMatch(p)) => Self::Present(*p),
      Some(value_matcher::MatchPattern::ListMatch(l)) => match &l.match_pattern {
        Some(list_matcher::MatchPattern::OneOf(v)) => Self::List(Box::new(Self::new(v)?)),
        _ => return Err("list matcher has no pattern".to_string()),
      },
      Some(value_matcher::MatchPattern::OrMatch(o)) => {
        if o.value_matchers.len() < 2 {
          return Err("or_match needs at least 2 value matchers".to_string());
        }
        Self::Or(
          o.value_matchers
            .iter()
            .map(Self::new)
            .collect::<Result<_, _>>()?,
        )
      },
      _ => return Err("value matcher has no pattern".to_string()),
    })
  }

  pub fn matches(&self, value: Option<&Value>) -> bool {
    let kind = value.and_then(|v| v.kind.as_ref());
    match (self, kind) {
      (Self::Null, Some(Kind::NullValue(_))) => true,
      (Self::DoubleRange(start, end), Some(Kind::NumberValue(v))) => start <= v && v < end,
      (Self::DoubleExact(e), Some(Kind::NumberValue(v))) => e == v,
      (Self::String(m), Some(Kind::StringValue(s))) => m.matches(s.as_bytes()),
      (Self::Bool(b), Some(Kind::BoolValue(v))) => b == v,
      (Self::Present(p), k) => *p && k.is_some(),
      (Self::List(m), Some(Kind::ListValue(l))) => l.values.iter().any(|v| m.matches(Some(v))),
      (Self::Or(list), _) => list.iter().any(|m| m.matches(value)),
      _ => false,
    }
  }
}

/// `Matchers::MetadataMatcher`: the value at a path of keys in one namespace.
#[derive(Debug, Clone)]
pub struct MetadataMatcher {
  filter: String,
  path: Vec<String>,
  value: ValueMatcher,
  invert: bool,
}

impl MetadataMatcher {
  pub fn new(m: &MetadataMatcherProto) -> Result<Self, String> {
    if m.filter.is_empty() {
      return Err("metadata matcher has no filter".to_string());
    }
    if m.path.is_empty() {
      return Err("metadata matcher has no path".to_string());
    }
    let path = m
      .path
      .iter()
      .map(|s| match &s.segment {
        Some(path_segment::Segment::Key(k)) => Ok(k.clone()),
        _ => Err("metadata matcher path segment has no key".to_string()),
      })
      .collect::<Result<_, _>>()?;
    let value = ValueMatcher::new(
      m.value
        .as_ref()
        .ok_or("metadata matcher has no value matcher")?,
    )?;
    Ok(Self {
      filter: m.filter.clone(),
      path,
      value,
      invert: m.invert,
    })
  }

  pub fn matches(&self, metadata: &Metadata) -> bool {
    self.value_matches(self.lookup(metadata)) ^ self.invert
  }

  /// The value at the path, or `None` without one.
  pub fn lookup<'m>(&self, metadata: &'m Metadata) -> Option<&'m Value> {
    let path: smallvec::SmallVec<[_; 4]> = self
      .path
      .iter()
      .map(|k| Step::Key(Cow::Borrowed(k.as_str())))
      .collect();
    metadata::lookup(metadata, &self.filter, &path)
  }

  /// Whether the value matcher matches `value`, whatever `invert`.
  pub fn value_matches(&self, value: Option<&Value>) -> bool {
    self.value.matches(value)
  }
}

/// `Matchers::FilterStateMatcher` of a string: the serialization of the object under the key.
#[derive(Debug, Clone)]
pub struct FilterStateMatcher {
  key: String,
  matcher: StringMatcher,
}

impl FilterStateMatcher {
  pub fn new(m: &FilterStateMatcherProto) -> Result<Self, String> {
    if m.key.is_empty() {
      return Err("filter_state matcher has no key".to_string());
    }
    match &m.matcher {
      Some(filter_state_matcher::Matcher::StringMatch(s)) => Ok(Self {
        key: m.key.clone(),
        matcher: StringMatcher::new(s)?,
      }),
      Some(filter_state_matcher::Matcher::AddressMatch(_)) => {
        Err("filter_state address_match is not supported yet".to_string())
      },
      _ => Err("filter_state matcher has no matcher".to_string()),
    }
  }

  pub fn matches(&self, filter_state: Option<&FilterState>) -> bool {
    filter_state
      .and_then(|s| s.serialized(&self.key))
      .is_some_and(|v| self.matcher.matches(&v))
  }
}
