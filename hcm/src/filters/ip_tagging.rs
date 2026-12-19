//! Envoy's IP tagging filter (`envoy.filters.http.ip_tagging`): tags a request with the names of
//! the address ranges its downstream address is in, in `x-envoy-ip-tags` or a header of the
//! configuration's.

use super::compressor::{embedded, failed, invalid};
use super::FactoryContext;
use crate::filter::{FilterCallbacks, HeaderKind, HeadersStatus, HttpFilter, HttpFilterFactory};
use crate::metrics::Counter;
use crate::request_headers::CidrRange;
use crate::runtime;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::extensions::filters::http::ip_tagging::v3 as proto;
use prost::Message;
use proto::ip_tagging::ip_tag_header::HeaderAction;
use proto::ip_tagging::RequestType;
use std::net::IpAddr;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ip_tagging.v3.IPTagging";

const ENABLED: &str = "ip_tagging.http_filter_enabled";

/// A tag: its name, the ranges it covers and the counter of its hits.
#[derive(Debug)]
struct Tag {
  name: String,
  ranges: Vec<CidrRange>,
  hit: Counter,
}

/// What a header of the configuration's gets.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Action {
  /// The tags, in place of what it had; it is removed if there are none.
  Sanitize,
  /// The tags, appended to what it has.
  Append,
}

#[derive(Debug)]
struct Config {
  /// Whether internal requests are tagged, and whether external ones are.
  internal: bool,
  external: bool,
  /// The header the tags go in instead of `x-envoy-ip-tags`, and what is done to it.
  header: Option<(Vec<u8>, Action)>,
  tags: Vec<Tag>,
  no_hit: Counter,
  total: Counter,
}

impl Config {
  /// `LcTrie::getData`: the names of the tags whose ranges hold `ip`, each once. Envoy's order
  /// is that of a hash set; these are in the order of the configuration.
  fn tags(&self, ip: IpAddr) -> Vec<&Tag> {
    let mut found: Vec<&Tag> = Vec::new();
    for tag in &self.tags {
      if tag.ranges.iter().any(|r| r.contains(ip)) && !found.iter().any(|t| t.name == tag.name) {
        found.push(tag);
      }
    }
    found
  }
}

/// The constraints Envoy's validation checks.
fn validate(c: &proto::IpTagging) -> Result<(), String> {
  const M: &str = "IPTagging";
  if RequestType::try_from(c.request_type).is_err() {
    return Err(failed(invalid(
      M,
      "RequestType",
      "value must be one of the defined enum values",
    )));
  }
  if let Some(h) = &c.ip_tag_header {
    let reason = if h.header.is_empty() {
      Some("value length must be at least 1 characters")
    } else if h.header.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
      Some("value does not match regex pattern \"^[^\\x00\\n\\r]*$\"")
    } else {
      None
    };
    if let Some(reason) = reason {
      let cause = invalid("IpTagHeader", "Header", reason);
      return Err(failed(embedded(M, "IpTagHeader", cause)));
    }
  }
  Ok(())
}

/// The tags of the configuration, or of the file of its data source.
fn ip_tags(c: &proto::IpTagging) -> Result<Vec<proto::ip_tagging::IpTag>, String> {
  match (&c.ip_tags_datasource, c.ip_tags.is_empty()) {
    (None, true) => Err(
      "HTTP IP Tagging Filter requires either ip_tags or ip_tags_datasource to be specified."
        .to_string(),
    ),
    (Some(_), false) => {
      Err("Only one of ip_tags or ip_tags_datasource can be configured.".to_string())
    },
    (None, false) => Ok(c.ip_tags.clone()),
    (Some(source), true) => {
      let Some(Specifier::Filename(path)) = &source.specifier else {
        return Err("Cannot load tags from empty filename in datasource.".to_string());
      };
      if path.is_empty() {
        return Err("Cannot load tags from empty filename in datasource.".to_string());
      }
      if !path.ends_with(".yaml") && !path.ends_with(".json") {
        return Err(format!(
          "Unsupported file format, unable to parse ip tags from file {path}"
        ));
      }
      if path.ends_with(".yaml") {
        return Err(format!(
          "HCM v2 reads ip tags only from JSON files, not {path}"
        ));
      }
      if source.watched_directory.is_some() {
        return Err(format!(
          "HCM v2 does not watch the ip tags file {path} for changes"
        ));
      }
      let data = crate::data_source::read_file(path, false, 0)
        .map_err(|_| format!("unable to create data source 'Invalid path: {path}'"))?;
      parse_json(&data).map_err(|e| format!("unable to create data source '{e}'"))
    },
  }
}

/// The value of `object`'s field by its proto name or its JSON name.
fn field<'a>(
  object: &'a serde_json::Map<String, serde_json::Value>,
  name: &str,
  json_name: &str,
) -> Option<&'a serde_json::Value> {
  object
    .get(name)
    .or_else(|| object.get(json_name))
    .filter(|v| !v.is_null())
}

/// `MessageUtil::loadFromJson` of an `IPTags`: fields by their proto or JSON names, others
/// ignored.
fn parse_json(data: &[u8]) -> Result<Vec<proto::ip_tagging::IpTag>, String> {
  use serde_json::Value;
  let bad = |what: &str| format!("invalid {what} in ip tags file");
  let root: Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
  let root = root.as_object().ok_or_else(|| bad("message"))?;
  let mut tags = Vec::new();
  let Some(list) = field(root, "ip_tags", "ipTags") else {
    return Ok(tags);
  };
  for tag in list.as_array().ok_or_else(|| bad("ip_tags"))? {
    let tag = tag.as_object().ok_or_else(|| bad("ip_tags"))?;
    let name = match field(tag, "ip_tag_name", "ipTagName") {
      Some(n) => n.as_str().ok_or_else(|| bad("ip_tag_name"))?.to_string(),
      None => String::new(),
    };
    let mut ip_list = Vec::new();
    if let Some(list) = field(tag, "ip_list", "ipList") {
      for range in list.as_array().ok_or_else(|| bad("ip_list"))? {
        let range = range.as_object().ok_or_else(|| bad("ip_list"))?;
        let prefix = match field(range, "address_prefix", "addressPrefix") {
          Some(p) => p.as_str().ok_or_else(|| bad("address_prefix"))?.to_string(),
          None => String::new(),
        };
        let len = match field(range, "prefix_len", "prefixLen") {
          Some(Value::Number(n)) => n.as_u64(),
          Some(Value::String(s)) => s.parse().ok(),
          Some(_) => None,
          None => Some(0),
        };
        let len = len
          .and_then(|l| u32::try_from(l).ok())
          .ok_or_else(|| bad("prefix_len"))?;
        ip_list.push(crate::with(
          |r: &mut envoy_types::pb::envoy::config::core::v3::CidrRange| {
            r.address_prefix = prefix;
            r.prefix_len = Some(crate::with(
              |v: &mut envoy_types::pb::google::protobuf::UInt32Value| v.value = len,
            ));
          },
        ));
      }
    }
    tags.push(crate::with(|t: &mut proto::ip_tagging::IpTag| {
      t.ip_tag_name = name;
      t.ip_list = ip_list;
    }));
  }
  Ok(tags)
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::IpTagging::decode(config).map_err(|e| e.to_string())?;
  validate(&c)?;
  let prefix = format!("http.{}.ip_tagging.", ctx.stat_prefix);
  let counter = |name: &str| Counter::define(&format!("{prefix}{name}"));
  let mut tags = Vec::new();
  for tag in ip_tags(&c)? {
    let mut ranges = Vec::new();
    for r in &tag.ip_list {
      let len = r.prefix_len.as_ref().map_or(0, |l| l.value);
      let range = CidrRange::new(&r.address_prefix, len).map_err(|_| {
        format!(
          "invalid ip/mask combo '{}/{len}' (format is <ip>/<# mask bits>)",
          r.address_prefix
        )
      })?;
      ranges.push(range);
    }
    tags.push(Tag {
      hit: counter(&format!("{}.hit", tag.ip_tag_name)),
      name: tag.ip_tag_name,
      ranges,
    });
  }
  runtime::declare_integer(ENABLED);
  let header = c.ip_tag_header.as_ref().map(|h| {
    let action = match HeaderAction::try_from(h.action) {
      Ok(HeaderAction::AppendIfExistsOrAdd) => Action::Append,
      _ => Action::Sanitize,
    };
    (h.header.to_ascii_lowercase().into_bytes(), action)
  });
  let request_type = RequestType::try_from(c.request_type);
  let config = Config {
    internal: request_type != Ok(RequestType::External),
    external: request_type != Ok(RequestType::Internal),
    header,
    tags,
    no_hit: counter("no_hit"),
    total: counter("total"),
  };
  Ok(Box::new(Factory(Arc::new(config))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let config = &self.0;
    let remote = cb.stream_info().and_then(|i| i.remote).map(|a| a.ip());
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    let internal = h.get(b"x-envoy-internal") == Some(b"true".as_slice());
    let skipped = if internal {
      !config.internal
    } else {
      !config.external
    };
    let random = || uuid::Uuid::new_v4().as_u64_pair().0;
    if skipped || !runtime::percent_enabled(ENABLED, 100, random) {
      return HeadersStatus::Continue;
    }
    let tags = remote.map(|ip| config.tags(ip)).unwrap_or_default();
    let clear_route_cache = if tags.is_empty() {
      match &config.header {
        Some((name, Action::Sanitize)) => h.remove(name),
        _ => false,
      }
    } else {
      let joined = tags
        .iter()
        .map(|t| t.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
      match &config.header {
        None => h.append_value(b"x-envoy-ip-tags", joined.as_bytes(), b","),
        Some((name, Action::Sanitize)) => h.set(name, joined.as_bytes()),
        Some((name, Action::Append)) => h.append_value(name, joined.as_bytes(), b","),
      }
      true
    };
    if clear_route_cache {
      cb.clear_route_cache();
    }
    for tag in &tags {
      tag.hit.inc();
    }
    if tags.is_empty() {
      config.no_hit.inc();
    }
    config.total.inc();
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
