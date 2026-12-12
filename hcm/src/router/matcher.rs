//! Envoy's string, header and query parameter matchers (`source/common/common/matchers.cc`,
//! `source/common/http/header_utility.cc`, `source/common/router/config_utility.cc`).

use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::config::route::v3::{
  query_parameter_matcher,
  HeaderMatcher as HeaderMatcherProto,
  QueryParameterMatcher as QueryParameterMatcherProto,
};
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  RegexMatcher,
  StringMatcher as StringMatcherProto,
};
use regex::Regex;

/// A regex that must match the whole input, as RE2's `FullMatch`.
pub fn full_regex(m: &RegexMatcher) -> Result<Regex, String> {
  Regex::new(&format!("^(?:{})$", m.regex)).map_err(|e| format!("invalid regex '{}': {e}", m.regex))
}

#[derive(Debug, Clone)]
pub enum StringMatcher {
  Exact(String, bool),
  Prefix(String, bool),
  Suffix(String, bool),
  Contains(String, bool),
  Regex(Regex),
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

  pub fn matches(&self, value: &[u8]) -> bool {
    let value = String::from_utf8_lossy(value);
    let folded = |ic: bool| {
      if ic {
        value.to_ascii_lowercase()
      } else {
        value.to_string()
      }
    };
    match self {
      Self::Exact(s, ic) => folded(*ic) == *s,
      Self::Prefix(s, ic) => folded(*ic).starts_with(s.as_str()),
      Self::Suffix(s, ic) => folded(*ic).ends_with(s.as_str()),
      Self::Contains(s, ic) => folded(*ic).contains(s.as_str()),
      Self::Regex(r) => r.is_match(&value),
    }
  }
}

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
    let values = headers.get_all(&self.name);
    if values.is_empty() {
      if !self.treat_missing_as_empty {
        return match self.kind {
          HeaderMatch::Present(present) => self.invert == present,
          _ => false,
        };
      }
      return self.specific(b"") != self.invert;
    }
    let any = values.iter().any(|v| self.specific(v));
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

  /// Matches the parameter's first value.
  pub fn matches(&self, params: &[(String, String)]) -> bool {
    let value = params.iter().find(|(k, _)| *k == self.name).map(|(_, v)| v);
    match (&self.kind, value) {
      (QueryMatch::Present(present), v) => v.is_some() == *present,
      (QueryMatch::Value(_), None) => false,
      (QueryMatch::Value(m), Some(v)) => m.as_ref().is_none_or(|m| m.matches(v.as_bytes())),
    }
  }
}

/// The query parameters of `path`, as `Http::Utility::QueryParamsMulti::parseQueryString` reads
/// them: everything after the first `?`, fragment included, not decoded. An empty parameter
/// between two `&` counts; a trailing `&` does not.
pub fn query_params(path: &[u8]) -> Vec<(String, String)> {
  let path = String::from_utf8_lossy(path);
  let Some((_, query)) = path.split_once('?') else {
    return Vec::new();
  };
  let mut pieces: Vec<&str> = query.split('&').collect();
  if pieces.last() == Some(&"") {
    pieces.pop();
  }
  pieces
    .into_iter()
    .map(|p| match p.split_once('=') {
      Some((k, v)) => (k.to_string(), v.to_string()),
      None => (p.to_string(), String::new()),
    })
    .collect()
}
