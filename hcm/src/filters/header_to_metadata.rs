//! Envoy's header to metadata filter (`envoy.filters.http.header_to_metadata`): sets the stream's
//! dynamic metadata from request and response headers and cookies.

use crate::filter::{FilterCallbacks, HeaderKind, HeadersStatus, HttpFilter, HttpFilterFactory};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::router::matcher::cookies;
use crate::router::{substitution, RouteConfig};
use envoy_types::pb::envoy::extensions::filters::http::header_to_metadata::v3 as proto;
use envoy_types::pb::envoy::r#type::matcher::v3::RegexMatchAndSubstitute;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Value};
use prost::Message;
use proto::config::{KeyValuePair, Rule as ProtoRule, ValueEncode, ValueType};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.header_to_metadata.v3.Config";
pub const ROUTE_TYPE_URL: &str = TYPE_URL;
const DEFAULT_NAMESPACE: &str = "envoy.filters.http.header_to_metadata";
const MAX_HEADER_VALUE_LEN: usize = 8 * 1024;

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  invalid(
    message,
    field,
    &format!("embedded message failed validation | caused by {cause}"),
  )
}

/// The `well_known_regex` of a non-strict header name or value: no NUL, CR or LF.
fn no_line_breaks(message: &str, field: &str, v: &str) -> Result<(), String> {
  if v.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
    return Err(invalid(
      message,
      field,
      "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
    ));
  }
  Ok(())
}

fn validate_rewrite(r: &RegexMatchAndSubstitute) -> Result<(), String> {
  const M: &str = "RegexMatchAndSubstitute";
  let Some(pattern) = &r.pattern else {
    return Err(invalid(M, "Pattern", "value is required"));
  };
  if pattern.regex.is_empty() {
    return Err(embedded(
      M,
      "Pattern",
      invalid(
        "RegexMatcher",
        "Regex",
        "value length must be at least 1 characters",
      ),
    ));
  }
  no_line_breaks(M, "Substitution", &r.substitution)
}

fn validate_pair(p: &KeyValuePair) -> Result<(), String> {
  const M: &str = "KeyValuePair";
  if p.key.is_empty() {
    return Err(invalid(
      M,
      "Key",
      "value length must be at least 1 characters",
    ));
  }
  if let Some(r) = &p.regex_value_rewrite {
    validate_rewrite(r).map_err(|e| embedded(M, "RegexValueRewrite", e))?;
  }
  if ValueType::try_from(p.r#type).is_err() {
    return Err(invalid(
      M,
      "Type",
      "value must be one of the defined enum values",
    ));
  }
  Ok(())
}

fn validate_rule(r: &ProtoRule) -> Result<(), String> {
  const M: &str = "Rule";
  no_line_breaks(M, "Header", &r.header)?;
  no_line_breaks(M, "Cookie", &r.cookie)?;
  if let Some(p) = &r.on_header_present {
    validate_pair(p).map_err(|e| embedded(M, "OnHeaderPresent", e))?;
  }
  if let Some(p) = &r.on_header_missing {
    validate_pair(p).map_err(|e| embedded(M, "OnHeaderMissing", e))?;
  }
  Ok(())
}

/// Validates the configuration as its constraints say.
fn validate(c: &proto::Config) -> Result<(), String> {
  for (field, rules) in [
    ("RequestRules", &c.request_rules),
    ("ResponseRules", &c.response_rules),
  ] {
    for (i, r) in rules.iter().enumerate() {
      validate_rule(r).map_err(|e| {
        format!(
          "Proto constraint validation failed ({})",
          embedded("Config", &format!("{field}[{i}]"), e)
        )
      })?;
    }
  }
  Ok(())
}

#[derive(Debug)]
enum Selector {
  Header { name: Vec<u8>, remove: bool },
  Cookie(String),
}

impl Selector {
  /// `extract`: a header's values joined with `,`, removed with `remove`; a cookie's value, unless
  /// it is empty.
  fn extract(&self, headers: &mut HeaderMap) -> Option<Vec<u8>> {
    match self {
      Self::Header { name, remove } => {
        let values = headers.get_all(name);
        if values.is_empty() {
          return None;
        }
        let value = values.join(&b","[..]);
        if *remove {
          headers.remove(name);
        }
        Some(value)
      },
      Self::Cookie(name) => cookies(headers)
        .into_iter()
        .find(|(k, _)| *k == name.as_bytes())
        .map(|(_, v)| v.to_vec())
        .filter(|v| !v.is_empty()),
    }
  }
}

#[derive(Debug)]
struct Pair {
  namespace: String,
  key: String,
  value: String,
  kind: ValueType,
  base64: bool,
}

impl Pair {
  fn new(p: &KeyValuePair) -> Self {
    Self {
      namespace: if p.metadata_namespace.is_empty() {
        DEFAULT_NAMESPACE.to_string()
      } else {
        p.metadata_namespace.clone()
      },
      key: p.key.clone(),
      value: p.value.clone(),
      kind: ValueType::try_from(p.r#type).unwrap_or(ValueType::String),
      base64: p.encode == ValueEncode::Base64 as i32,
    }
  }
}

#[derive(Debug)]
struct Rule {
  selector: Selector,
  on_present: Option<Pair>,
  on_missing: Option<Pair>,
  rewrite: Option<(Regex, String)>,
}

impl Rule {
  fn new(r: &ProtoRule) -> Result<Self, String> {
    if !r.cookie.is_empty() && !r.header.is_empty() {
      return Err("Cannot specify both header and cookie in the same rule".to_string());
    }
    let (selector, name) = if !r.header.is_empty() {
      let name = r.header.to_ascii_lowercase();
      (
        Selector::Header {
          name: name.clone().into_bytes(),
          remove: r.remove,
        },
        format!("header '{name}'"),
      )
    } else if !r.cookie.is_empty() {
      (
        Selector::Cookie(r.cookie.clone()),
        format!("cookie '{}'", r.cookie),
      )
    } else {
      return Err("One of Cookie or Header option needs to be specified".to_string());
    };
    if r.on_header_present.is_none() && r.on_header_missing.is_none() {
      return Err(format!(
        "header to metadata filter: rule for {name} has neither `on_header_present` nor \
         `on_header_missing` set"
      ));
    }
    let rewrite = r
      .on_header_present
      .as_ref()
      .and_then(|p| p.regex_value_rewrite.as_ref());
    if r
      .on_header_present
      .as_ref()
      .is_some_and(|p| !p.value.is_empty())
      && rewrite.is_some()
    {
      return Err("Cannot specify both value and regex_value_rewrite".to_string());
    }
    if !r.cookie.is_empty() && r.remove {
      return Err("Cannot specify remove for cookie".to_string());
    }
    if r
      .on_header_missing
      .as_ref()
      .is_some_and(|p| p.value.is_empty())
    {
      return Err("Cannot specify on_header_missing rule with an empty value".to_string());
    }
    Ok(Self {
      selector,
      on_present: r.on_header_present.as_ref().map(Pair::new),
      on_missing: r.on_header_missing.as_ref().map(Pair::new),
      rewrite: rewrite.map(substitution).transpose()?,
    })
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
  Request,
  Response,
}

/// `HeaderToMetadataFilterStats`, under `http_filter_name.<stat_prefix>.`.
#[derive(Debug)]
struct Stats {
  request_rules_processed: Counter,
  response_rules_processed: Counter,
  request_metadata_added: Counter,
  response_metadata_added: Counter,
  request_header_not_found: Counter,
  response_header_not_found: Counter,
  base64_decode_failed: Counter,
  header_value_too_long: Counter,
  regex_substitution_failed: Counter,
}

impl Stats {
  fn new(prefix: &str) -> Self {
    let counter = |name: &str| Counter::define(&format!("http_filter_name.{prefix}.{name}"));
    Self {
      request_rules_processed: counter("request_rules_processed"),
      response_rules_processed: counter("response_rules_processed"),
      request_metadata_added: counter("request_metadata_added"),
      response_metadata_added: counter("response_metadata_added"),
      request_header_not_found: counter("request_header_not_found"),
      response_header_not_found: counter("response_header_not_found"),
      base64_decode_failed: counter("base64_decode_failed"),
      header_value_too_long: counter("header_value_too_long"),
      regex_substitution_failed: counter("regex_substitution_failed"),
    }
  }
}

/// A counter of [`Stats`].
type StatOf = fn(&Stats) -> &Counter;

#[derive(Debug)]
struct Config {
  request_rules: Vec<Rule>,
  response_rules: Vec<Rule>,
  stats: Option<Stats>,
}

impl Config {
  fn new(bytes: &[u8], per_route: bool) -> Result<Self, String> {
    let c = proto::Config::decode(bytes).map_err(|e| e.to_string())?;
    validate(&c)?;
    let rules = |rules: &[ProtoRule]| rules.iter().map(Rule::new).collect::<Result<Vec<_>, _>>();
    let request_rules = rules(&c.request_rules)?;
    let response_rules = rules(&c.response_rules)?;
    let stats = (!c.stat_prefix.is_empty()).then(|| Stats::new(&c.stat_prefix));
    if per_route && request_rules.is_empty() && response_rules.is_empty() {
      return Err(
        "header_to_metadata_filter: Per filter configs must at least specify either request or \
         response rules"
          .to_string(),
      );
    }
    Ok(Self {
      request_rules,
      response_rules,
      stats,
    })
  }

  fn count(&self, f: impl FnOnce(&Stats) -> &Counter) {
    if let Some(s) = &self.stats {
      f(s).inc();
    }
  }

  /// `writeHeaderToMetadata`.
  fn write(&self, headers: &mut HeaderMap, direction: Direction) -> BTreeMap<String, Struct> {
    let (rules, processed, not_found): (_, StatOf, StatOf) = match direction {
      Direction::Request => (
        &self.request_rules,
        |s| &s.request_rules_processed,
        |s| &s.request_header_not_found,
      ),
      Direction::Response => (
        &self.response_rules,
        |s| &s.response_rules_processed,
        |s| &s.response_header_not_found,
      ),
    };
    let mut out = BTreeMap::new();
    for rule in rules {
      let value = rule.selector.extract(headers);
      self.count(processed);
      match (value, &rule.on_present, &rule.on_missing) {
        (Some(value), Some(pair), _) => self.apply(value, rule, pair, direction, &mut out),
        (None, _, Some(pair)) => {
          self.count(not_found);
          self.apply(Vec::new(), rule, pair, direction, &mut out);
        },
        _ => {},
      }
    }
    out
  }

  /// `applyKeyValue`.
  fn apply(
    &self,
    value: Vec<u8>,
    rule: &Rule,
    pair: &Pair,
    direction: Direction,
    out: &mut BTreeMap<String, Struct>,
  ) {
    let value = if !pair.value.is_empty() {
      pair.value.clone().into_bytes()
    } else if let Some((re, sub)) = &rule.rewrite {
      let rewritten = re
        .replace_all(&String::from_utf8_lossy(&value), sub.as_str())
        .into_owned()
        .into_bytes();
      if !value.is_empty() && rewritten.is_empty() {
        self.count(|s| &s.regex_substitution_failed);
      }
      rewritten
    } else {
      value
    };
    if !value.is_empty() {
      self.add(out, pair, value, direction);
    }
  }

  /// `addMetadata`.
  fn add(&self, out: &mut BTreeMap<String, Struct>, pair: &Pair, value: Vec<u8>, d: Direction) {
    if value.len() >= MAX_HEADER_VALUE_LEN {
      self.count(|s| &s.header_value_too_long);
      return;
    }
    let value = if pair.base64 {
      match decode_without_padding(&value) {
        Some(v) => v,
        None => {
          self.count(|s| &s.base64_decode_failed);
          return;
        },
      }
    } else {
      value
    };
    let kind = match pair.kind {
      ValueType::Number => match simple_atod(&value) {
        Some(n) => Some(Kind::NumberValue(n)),
        None => return,
      },
      ValueType::ProtobufValue => match Value::decode(&value[..]) {
        Ok(v) => v.kind,
        Err(_) => return,
      },
      _ => Some(Kind::StringValue(
        String::from_utf8_lossy(&value).into_owned(),
      )),
    };
    out
      .entry(pair.namespace.clone())
      .or_default()
      .fields
      .insert(pair.key.clone(), crate::with(|v: &mut Value| v.kind = kind));
    self.count(|s| match d {
      Direction::Request => &s.request_metadata_added,
      Direction::Response => &s.response_metadata_added,
    });
  }
}

/// `Base64::decodeWithoutPadding`: up to two trailing `=` dropped, then standard base64 without
/// padding whose unused bits are 0. Nothing for an empty result.
fn decode_without_padding(v: &[u8]) -> Option<Vec<u8>> {
  use base64::Engine;
  let v = v.strip_suffix(b"=").unwrap_or(v);
  let v = v.strip_suffix(b"=").unwrap_or(v);
  base64::engine::general_purpose::STANDARD_NO_PAD
    .decode(v)
    .ok()
    .filter(|d| !d.is_empty())
}

/// `absl::SimpleAtod` of the value trimmed of whitespace.
fn simple_atod(v: &[u8]) -> Option<f64> {
  let s = std::str::from_utf8(v).ok()?;
  s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b')
    .parse()
    .ok()
}

pub fn new_route_config(bytes: &[u8]) -> Result<RouteConfig, String> {
  Ok(Arc::new(Config::new(bytes, true)?))
}

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  Ok(Box::new(Factory(Arc::new(Config::new(config, false)?))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      effective: None,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The configuration of the stream's most specific route level, else the filter's, once read.
  effective: Option<Arc<Config>>,
}

impl Filter {
  fn effective(&mut self, cb: &mut dyn FilterCallbacks) -> Arc<Config> {
    self
      .effective
      .get_or_insert_with(|| {
        cb.route_config()
          .and_then(|r| r.downcast::<Config>().ok())
          .unwrap_or_else(|| self.config.clone())
      })
      .clone()
  }

  fn write(&mut self, cb: &mut dyn FilterCallbacks, kind: HeaderKind, direction: Direction) {
    let config = self.effective(cb);
    let Some(headers) = cb.headers_mut(kind) else {
      return;
    };
    let structs = config.write(headers, direction);
    if let Some(m) = cb.dynamic_metadata_mut() {
      for (namespace, s) in structs {
        crate::metadata::merge(m, &namespace, s);
      }
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    self.write(cb, HeaderKind::RequestHeaders, Direction::Request);
    HeadersStatus::Continue
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    self.write(cb, HeaderKind::ResponseHeaders, Direction::Response);
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
