//! Rate limit descriptors, as Envoy's `Filters::Common::RateLimit::RateLimitConfig` produces them
//! with the actions of `envoy.config.route.v3.RateLimit`.

use crate::filters::header_mutation::QueryParams;
use crate::format::{Context, Format, StreamInfo};
use crate::headers::HeaderMap;
use crate::metadata::{self, Metadata, Step};
use crate::request_headers::CidrRange;
use crate::router::matcher::{headers_match, HeaderMatcher, QueryParameterMatcher};
use envoy_types::pb::envoy::config::route::v3::rate_limit::action::meta_data::Source;
use envoy_types::pb::envoy::config::route::v3::rate_limit::action::ActionSpecifier;
use envoy_types::pb::envoy::config::route::v3::rate_limit::r#override::OverrideSpecifier;
use envoy_types::pb::envoy::config::route::v3::rate_limit::XRateLimitOption;
use envoy_types::pb::envoy::config::route::v3::RateLimit;
use envoy_types::pb::envoy::r#type::metadata::v3::metadata_key::path_segment::Segment;
use envoy_types::pb::envoy::r#type::metadata::v3::MetadataKey;
use envoy_types::pb::envoy::r#type::v3::RateLimitUnit;
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

const MAX_HITS_ADDEND: f64 = 1e9;

static LOCAL_CLUSTER: OnceLock<String> = OnceLock::new();

/// Sets the server node's cluster, which `source_cluster` actions name.
pub fn set_local_cluster(cluster: &str) {
  let _ = LOCAL_CLUSTER.set(cluster.to_string());
}

fn local_cluster() -> &'static str {
  LOCAL_CLUSTER.get().map_or("", String::as_str)
}

/// `RateLimit::Descriptor`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Descriptor {
  pub entries: Vec<(String, Vec<u8>)>,
  pub hits_addend: Option<u64>,
  /// The addend came from a format rather than a number.
  pub hits_addend_formatted: bool,
  pub is_negative_hits: bool,
  pub x_ratelimit_option: XRateLimitOption,
  pub limit: Option<Limit>,
}

/// `RateLimit::RateLimitOverride`: the limit a descriptor asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
  pub requests_per_unit: u32,
  /// A `RateLimitUnit`.
  pub unit: i32,
}

/// `RateLimitOverrideAction`.
#[derive(Debug)]
enum Override {
  Static(Limit),
  /// A struct of the dynamic metadata, with a number `requests_per_unit` and a `unit` name.
  Metadata(String, Vec<String>),
}

impl Override {
  fn new(c: &RateLimit) -> Option<Self> {
    match c.limit.as_ref()?.override_specifier.as_ref()? {
      OverrideSpecifier::RateLimit(l) => Some(Self::Static(Limit {
        requests_per_unit: l.requests_per_unit,
        unit: l.unit,
      })),
      OverrideSpecifier::DynamicMetadata(d) => {
        let k = d.metadata_key.as_ref()?;
        let path = k
          .path
          .iter()
          .filter_map(|s| match &s.segment {
            Some(Segment::Key(key)) => Some(key.clone()),
            _ => None,
          })
          .collect();
        Some(Self::Metadata(k.key.clone(), path))
      },
      #[allow(unreachable_patterns)]
      _ => None,
    }
  }

  fn limit(&self, r: &Request) -> Option<Limit> {
    use envoy_types::pb::google::protobuf::value::Kind;
    let (namespace, path) = match self {
      Self::Static(l) => return Some(*l),
      Self::Metadata(namespace, path) => (namespace, path),
    };
    let steps: Vec<_> = path
      .iter()
      .map(|k| Step::Key(Cow::Borrowed(k.as_str())))
      .collect();
    let value = metadata::lookup(r.info.dynamic_metadata?, namespace, &steps)?;
    let Some(Kind::StructValue(s)) = &value.kind else {
      return None;
    };
    let Some(Kind::NumberValue(n)) = s.fields.get("requests_per_unit")?.kind else {
      return None;
    };
    let Some(Kind::StringValue(unit)) = &s.fields.get("unit")?.kind else {
      return None;
    };
    Some(Limit {
      requests_per_unit: (n as i64) as u32,
      unit: RateLimitUnit::from_str_name(unit)? as i32,
    })
  }
}

/// What actions read of a stream.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
  pub headers: &'a HeaderMap,
  pub response_headers: Option<&'a HeaderMap>,
  pub info: StreamInfo<'a>,
  /// The route's cluster, without a route that has one.
  pub cluster: Option<&'a str>,
  pub route_metadata: Option<&'a Metadata>,
}

impl Request<'_> {
  fn context(&self) -> Context<'_> {
    Context {
      request_headers: Some(self.headers),
      info: self.info,
      ..Default::default()
    }
  }

  fn remote_ip(&self) -> Option<IpAddr> {
    self.info.remote.map(|a| a.ip())
  }
}

#[derive(Debug)]
enum Value {
  Literal(String),
  Format(Format),
}

/// The condition of the actions that produce a value.
#[derive(Debug)]
enum Condition {
  Always,
  Headers(Vec<HeaderMatcher>, bool),
  QueryParameters(Vec<QueryParameterMatcher>, bool),
  RemoteAddress(Vec<CidrRange>, bool),
}

impl Condition {
  fn applies(&self, r: &Request) -> bool {
    match self {
      Condition::Always => true,
      Condition::Headers(m, expect) => headers_match(m, r.headers) == *expect,
      Condition::QueryParameters(m, expect) => {
        let params =
          QueryParams::parse_and_decode(r.headers.get(b":path").unwrap_or_default()).pairs();
        m.iter().all(|m| m.matches(&params)) == *expect
      },
      Condition::RemoteAddress(ranges, invert) => r
        .remote_ip()
        .is_some_and(|ip| ranges.iter().any(|c| c.contains(ip)) != *invert),
    }
  }
}

#[derive(Debug)]
enum Action {
  SourceCluster,
  DestinationCluster,
  RequestHeaders {
    name: Vec<u8>,
    key: String,
    skip_if_absent: bool,
  },
  QueryParameters {
    name: Vec<u8>,
    key: String,
    skip_if_absent: bool,
  },
  RemoteAddress,
  MaskedRemoteAddress {
    v4: u32,
    v6: u32,
  },
  Metadata {
    key: String,
    namespace: String,
    path: Vec<String>,
    default: String,
    route: bool,
    skip_if_absent: bool,
  },
  /// `generic_key`, `header_value_match`, `query_parameter_value_match` and
  /// `remote_address_match`.
  Value {
    key: String,
    value: Value,
    default: String,
    condition: Condition,
  },
}

/// The outcome of an action: `None` fails the descriptor, `Some(None)` adds no entry.
type Entry = Option<Option<(String, Vec<u8>)>>;

fn entry(key: &str, value: impl Into<Vec<u8>>) -> Entry {
  Some(Some((key.to_string(), value.into())))
}

fn masked(ip: IpAddr, v4: u32, v6: u32) -> String {
  match ip {
    IpAddr::V4(a) => {
      let len = v4.min(32);
      let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
      format!("{}/{len}", Ipv4Addr::from(u32::from(a) & mask))
    },
    IpAddr::V6(a) => {
      let len = v6.min(128);
      let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
      format!("{}/{len}", Ipv6Addr::from(u128::from(a) & mask))
    },
  }
}

impl Action {
  fn populate(&self, r: &Request) -> Entry {
    match self {
      Action::SourceCluster => entry("source_cluster", local_cluster()),
      Action::DestinationCluster => entry("destination_cluster", r.cluster?),
      Action::RequestHeaders {
        name,
        key,
        skip_if_absent,
      } => match r.headers.get(name) {
        Some(v) => entry(key, v),
        None => skip_if_absent.then_some(None),
      },
      Action::QueryParameters {
        name,
        key,
        skip_if_absent,
      } => {
        let params = QueryParams::parse_and_decode(r.headers.get(b":path").unwrap_or_default());
        match params.first(name) {
          Some(v) => entry(key, v),
          None => skip_if_absent.then_some(None),
        }
      },
      Action::RemoteAddress => entry("remote_address", r.remote_ip()?.to_string()),
      Action::MaskedRemoteAddress { v4, v6 } => {
        entry("masked_remote_address", masked(r.remote_ip()?, *v4, *v6))
      },
      Action::Metadata {
        key,
        namespace,
        path,
        default,
        route,
        skip_if_absent,
      } => {
        let source = if *route {
          r.route_metadata
        } else {
          r.info.dynamic_metadata
        };
        let steps: Vec<_> = path
          .iter()
          .map(|k| Step::Key(Cow::Borrowed(k.as_str())))
          .collect();
        let value = source
          .and_then(|m| metadata::lookup(m, namespace, &steps))
          .and_then(|v| match &v.kind {
            Some(envoy_types::pb::google::protobuf::value::Kind::StringValue(s)) => Some(s),
            _ => None,
          })
          .filter(|s| !s.is_empty());
        match value {
          Some(v) => entry(key, v.as_str()),
          None if !default.is_empty() => entry(key, default.as_str()),
          None => skip_if_absent.then_some(None),
        }
      },
      Action::Value {
        key,
        value,
        default,
        condition,
      } => {
        if !condition.applies(r) {
          return None;
        }
        let v = match value {
          Value::Literal(s) => return entry(key, s.as_str()),
          Value::Format(f) => f.format(&r.context()),
        };
        if !v.is_empty() {
          entry(key, v)
        } else if !default.is_empty() {
          entry(key, default.as_str())
        } else {
          None
        }
      },
    }
  }
}

#[derive(Debug)]
enum HitsAddend {
  None,
  Number(u64),
  Format(Format),
}

/// `RateLimitPolicy`.
#[derive(Debug)]
struct Policy {
  actions: Vec<Action>,
  hits_addend: HitsAddend,
  is_negative_hits: bool,
  apply_on_stream_done: bool,
  x_ratelimit_option: XRateLimitOption,
  limit: Option<Override>,
}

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

fn min_len(message: &str, field: &str, value: &str) -> Result<(), String> {
  if value.is_empty() {
    return Err(invalid(
      message,
      field,
      "value length must be at least 1 characters",
    ));
  }
  Ok(())
}

fn metadata_key(message: &str, k: Option<&MetadataKey>) -> Result<(String, Vec<String>), String> {
  let Some(k) = k else {
    return Err(invalid(message, "MetadataKey", "value is required"));
  };
  let key_error = |field: &str, reason: &str| {
    embedded(
      message,
      "MetadataKey",
      invalid("MetadataKey", field, reason),
    )
  };
  if k.key.is_empty() {
    return Err(key_error(
      "Key",
      "value length must be at least 1 characters",
    ));
  }
  if k.path.is_empty() {
    return Err(key_error("Path", "value must contain at least 1 item(s)"));
  }
  let path = k
    .path
    .iter()
    .enumerate()
    .map(|(i, s)| match &s.segment {
      Some(Segment::Key(key)) if !key.is_empty() => Ok(key.clone()),
      Some(_) => Err(key_error(
        &format!("Path[{i}]"),
        "embedded message failed validation | caused by \
         MetadataKey_PathSegmentValidationError.Key: value length must be at least 1 characters",
      )),
      None => Err(key_error(
        &format!("Path[{i}]"),
        "embedded message failed validation | caused by \
         MetadataKey_PathSegmentValidationError.Segment: value is required",
      )),
    })
    .collect::<Result<_, _>>()?;
  Ok((k.key.clone(), path))
}

fn or_default(key: &str, default: &str) -> String {
  if key.is_empty() {
    default.to_string()
  } else {
    key.to_string()
  }
}

/// The value of an action, a format with the runtime feature that makes it one.
fn descriptor_value(value: &str) -> Result<Value, String> {
  if crate::runtime_feature!(
    "envoy.reloadable_features.enable_formatter_for_ratelimit_action_descriptor_value",
  ) {
    Ok(Value::Format(Format::parse(value, true)?))
  } else {
    Ok(Value::Literal(value.to_string()))
  }
}

#[allow(deprecated)]
fn action(
  a: &envoy_types::pb::envoy::config::route::v3::rate_limit::Action,
) -> Result<Action, String> {
  const ACTION: &str = "RateLimit_Action";
  let Some(specifier) = &a.action_specifier else {
    return Err(invalid(ACTION, "ActionSpecifier", "value is required"));
  };
  Ok(match specifier {
    ActionSpecifier::SourceCluster(_) => Action::SourceCluster,
    ActionSpecifier::DestinationCluster(_) => Action::DestinationCluster,
    ActionSpecifier::RequestHeaders(h) => {
      const M: &str = "RateLimit_Action_RequestHeaders";
      let check = || {
        min_len(M, "HeaderName", &h.header_name)?;
        if h
          .header_name
          .bytes()
          .any(|b| matches!(b, 0 | b'\r' | b'\n'))
        {
          return Err(invalid(
            M,
            "HeaderName",
            "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
          ));
        }
        min_len(M, "DescriptorKey", &h.descriptor_key)
      };
      check().map_err(|e| embedded(ACTION, "RequestHeaders", e))?;
      Action::RequestHeaders {
        name: h.header_name.to_ascii_lowercase().into_bytes(),
        key: h.descriptor_key.clone(),
        skip_if_absent: h.skip_if_absent,
      }
    },
    ActionSpecifier::QueryParameters(q) => {
      const M: &str = "RateLimit_Action_QueryParameters";
      min_len(M, "QueryParameterName", &q.query_parameter_name)
        .and_then(|_| min_len(M, "DescriptorKey", &q.descriptor_key))
        .map_err(|e| embedded(ACTION, "QueryParameters", e))?;
      Action::QueryParameters {
        name: q.query_parameter_name.clone().into_bytes(),
        key: q.descriptor_key.clone(),
        skip_if_absent: q.skip_if_absent,
      }
    },
    ActionSpecifier::RemoteAddress(_) => Action::RemoteAddress,
    ActionSpecifier::MaskedRemoteAddress(m) => {
      const M: &str = "RateLimit_Action_MaskedRemoteAddress";
      let v4 = m.v4_prefix_mask_len.map_or(32, |v| v.value);
      let v6 = m.v6_prefix_mask_len.map_or(128, |v| v.value);
      if v4 > 32 {
        return Err(embedded(
          ACTION,
          "MaskedRemoteAddress",
          invalid(
            M,
            "V4PrefixMaskLen",
            "value must be less than or equal to 32",
          ),
        ));
      }
      if v6 > 128 {
        return Err(embedded(
          ACTION,
          "MaskedRemoteAddress",
          invalid(
            M,
            "V6PrefixMaskLen",
            "value must be less than or equal to 128",
          ),
        ));
      }
      Action::MaskedRemoteAddress { v4, v6 }
    },
    ActionSpecifier::GenericKey(g) => {
      min_len(
        "RateLimit_Action_GenericKey",
        "DescriptorValue",
        &g.descriptor_value,
      )
      .map_err(|e| embedded(ACTION, "GenericKey", e))?;
      Action::Value {
        key: or_default(&g.descriptor_key, "generic_key"),
        value: descriptor_value(&g.descriptor_value)?,
        default: g.default_value.clone(),
        condition: Condition::Always,
      }
    },
    ActionSpecifier::HeaderValueMatch(h) => {
      const M: &str = "RateLimit_Action_HeaderValueMatch";
      min_len(M, "DescriptorValue", &h.descriptor_value)
        .map_err(|e| embedded(ACTION, "HeaderValueMatch", e))?;
      if h.headers.is_empty() {
        return Err(embedded(
          ACTION,
          "HeaderValueMatch",
          invalid(M, "Headers", "value must contain at least 1 item(s)"),
        ));
      }
      Action::Value {
        key: or_default(&h.descriptor_key, "header_match"),
        value: descriptor_value(&h.descriptor_value)?,
        default: h.default_value.clone(),
        condition: Condition::Headers(
          h.headers
            .iter()
            .map(HeaderMatcher::new)
            .collect::<Result<_, _>>()?,
          h.expect_match.as_ref().is_none_or(|v| v.value),
        ),
      }
    },
    ActionSpecifier::DynamicMetadata(d) => {
      const M: &str = "RateLimit_Action_DynamicMetaData";
      min_len(M, "DescriptorKey", &d.descriptor_key)
        .map_err(|e| embedded(ACTION, "DynamicMetadata", e))?;
      let (namespace, path) = metadata_key(M, d.metadata_key.as_ref())
        .map_err(|e| embedded(ACTION, "DynamicMetadata", e))?;
      Action::Metadata {
        key: d.descriptor_key.clone(),
        namespace,
        path,
        default: d.default_value.clone(),
        route: false,
        skip_if_absent: false,
      }
    },
    ActionSpecifier::Metadata(m) => {
      const M: &str = "RateLimit_Action_MetaData";
      min_len(M, "DescriptorKey", &m.descriptor_key)
        .map_err(|e| embedded(ACTION, "Metadata", e))?;
      let (namespace, path) =
        metadata_key(M, m.metadata_key.as_ref()).map_err(|e| embedded(ACTION, "Metadata", e))?;
      let route = match Source::try_from(m.source) {
        Ok(Source::Dynamic) => false,
        Ok(Source::RouteEntry) => true,
        Ok(_) => {
          return Err(format!(
            "rate limit metadata action source {} is not supported",
            Source::try_from(m.source).map_or("", |s| s.as_str_name())
          ))
        },
        Err(_) => {
          return Err(embedded(
            ACTION,
            "Metadata",
            invalid(M, "Source", "value must be one of the defined enum values"),
          ))
        },
      };
      Action::Metadata {
        key: m.descriptor_key.clone(),
        namespace,
        path,
        default: m.default_value.clone(),
        route,
        skip_if_absent: m.skip_if_absent,
      }
    },
    ActionSpecifier::Extension(e) => {
      return Err(format!(
        "rate limit action extension '{}' is not supported",
        e.name
      ))
    },
    ActionSpecifier::QueryParameterValueMatch(q) => {
      const M: &str = "RateLimit_Action_QueryParameterValueMatch";
      min_len(M, "DescriptorValue", &q.descriptor_value)
        .map_err(|e| embedded(ACTION, "QueryParameterValueMatch", e))?;
      if q.query_parameters.is_empty() {
        return Err(embedded(
          ACTION,
          "QueryParameterValueMatch",
          invalid(
            M,
            "QueryParameters",
            "value must contain at least 1 item(s)",
          ),
        ));
      }
      Action::Value {
        key: or_default(&q.descriptor_key, "query_match"),
        value: descriptor_value(&q.descriptor_value)?,
        default: q.default_value.clone(),
        condition: Condition::QueryParameters(
          q.query_parameters
            .iter()
            .map(QueryParameterMatcher::new)
            .collect::<Result<_, _>>()?,
          q.expect_match.as_ref().is_none_or(|v| v.value),
        ),
      }
    },
    ActionSpecifier::RemoteAddressMatch(m) => {
      const M: &str = "RateLimit_Action_RemoteAddressMatch";
      min_len(M, "DescriptorValue", &m.descriptor_value)
        .map_err(|e| embedded(ACTION, "RemoteAddressMatch", e))?;
      let Some(matcher) = &m.address_matcher else {
        return Err(embedded(
          ACTION,
          "RemoteAddressMatch",
          invalid(M, "AddressMatcher", "value is required"),
        ));
      };
      let ranges = matcher
        .ranges
        .iter()
        .map(|r| {
          let len = r.prefix_len.as_ref().map_or(0, |v| v.value);
          CidrRange::new(&r.address_prefix, len).map_err(|_| {
            format!(
              "invalid ip/mask combo '{}/{len}' (format is <ip>/<# mask bits>)",
              r.address_prefix
            )
          })
        })
        .collect::<Result<_, _>>()?;
      Action::Value {
        key: or_default(&m.descriptor_key, "remote_address_match"),
        value: Value::Format(Format::parse(&m.descriptor_value, true)?),
        default: m.default_value.clone(),
        condition: Condition::RemoteAddress(ranges, matcher.invert_match),
      }
    },
    _ => return Err("unknown rate limit action".to_string()),
  })
}

/// Validates a rate limit as its constraints say.
fn validate(c: &RateLimit) -> Result<(), String> {
  const M: &str = "RateLimit";
  if c.stage.is_some_and(|s| s.value > 10) {
    return Err(invalid(
      M,
      "Stage",
      "value must be less than or equal to 10",
    ));
  }
  if c.actions.is_empty() {
    return Err(invalid(
      M,
      "Actions",
      "value must contain at least 1 item(s)",
    ));
  }
  if let Some(o) = &c.limit {
    const O: &str = "RateLimit_Override";
    match &o.override_specifier {
      None => {
        return Err(embedded(
          M,
          "Limit",
          invalid(O, "OverrideSpecifier", "value is required"),
        ))
      },
      Some(OverrideSpecifier::DynamicMetadata(d)) => {
        metadata_key(
          "RateLimit_Override_DynamicMetadata",
          d.metadata_key.as_ref(),
        )
        .map_err(|e| embedded(M, "Limit", embedded(O, "DynamicMetadata", e)))?;
      },
      Some(_) => {},
    }
  }
  if let Some(h) = &c.hits_addend {
    let addend_error = |field: &str, reason: &str| {
      embedded(
        M,
        "HitsAddend",
        invalid("RateLimit_HitsAddend", field, reason),
      )
    };
    if h.number.is_some_and(|n| n.value > 1_000_000_000) {
      return Err(addend_error(
        "Number",
        "value must be less than or equal to 1000000000",
      ));
    }
    if !h.format.is_empty() && !h.format.starts_with('%') {
      return Err(addend_error("Format", "value does not have prefix \"%\""));
    }
    if !h.format.is_empty() && !h.format.ends_with('%') {
      return Err(addend_error("Format", "value does not have suffix \"%\""));
    }
  }
  Ok(())
}

fn actions(c: &RateLimit) -> Result<Vec<Action>, String> {
  c.actions
    .iter()
    .enumerate()
    .map(|(i, a)| {
      action(a).map_err(|e| {
        if e.contains("ValidationError.") {
          embedded("RateLimit", &format!("Actions[{i}]"), e)
        } else {
          e
        }
      })
    })
    .collect()
}

impl Policy {
  /// `RateLimitPolicy` of a filter, which takes a `limit` unless `no_limit`.
  fn new(c: &RateLimit, no_limit: bool) -> Result<Self, String> {
    validate(c)?;
    let mut hits = HitsAddend::None;
    let mut is_negative_hits = false;
    if let Some(h) = &c.hits_addend {
      hits = match (h.format.is_empty(), h.number) {
        (false, None) => {
          let f = Format::parse(&h.format, true)?;
          if f.pieces() != 1 {
            return Err("hits_addend format must contain exactly one substitution".to_string());
          }
          HitsAddend::Format(f)
        },
        (true, Some(n)) => HitsAddend::Number(n.value),
        _ => return Err("hits_addend must contain either a format or a number".to_string()),
      };
      is_negative_hits = h.is_negative_hits;
    }
    if c.stage.is_some() || !c.disable_key.is_empty() {
      return Err("'stage' field and 'disable_key' field are not supported".to_string());
    }
    if c.limit.is_some() && no_limit {
      return Err("'limit' field is not supported".to_string());
    }
    Ok(Self {
      actions: actions(c)?,
      hits_addend: hits,
      is_negative_hits,
      apply_on_stream_done: c.apply_on_stream_done,
      x_ratelimit_option: XRateLimitOption::try_from(c.x_ratelimit_option).unwrap_or_default(),
      limit: Override::new(c),
    })
  }

  /// Adds the descriptor of the actions, unless one fails.
  fn populate(&self, r: &Request, out: &mut Vec<Descriptor>) {
    let Some(entries) = entries(&self.actions, r) else {
      return;
    };
    let mut d = Descriptor {
      entries,
      ..Default::default()
    };
    match &self.hits_addend {
      HitsAddend::None => {},
      HitsAddend::Number(n) => d.hits_addend = Some(*n),
      HitsAddend::Format(f) => {
        let ctx = Context {
          response_headers: r.response_headers,
          ..r.context()
        };
        let Some(n) = hits_addend(&f.format(&ctx)) else {
          return;
        };
        d.hits_addend = Some(n);
        d.hits_addend_formatted = true;
      },
    }
    d.is_negative_hits = self.is_negative_hits;
    d.limit = self.limit.as_ref().and_then(|l| l.limit(r));
    d.x_ratelimit_option = self.x_ratelimit_option;
    out.push(d);
  }
}

/// A formatted addend, as `absl::SimpleAtod` reads it, from 0 to `MAX_HITS_ADDEND`.
fn hits_addend(v: &[u8]) -> Option<u64> {
  let n: f64 = std::str::from_utf8(v).ok()?.trim_ascii().parse().ok()?;
  (0.0 ..= MAX_HITS_ADDEND).contains(&n).then_some(n as u64)
}

/// `RateLimitPolicyEntryImpl`: a rate limit of a route or virtual host.
#[derive(Debug)]
struct RoutePolicy {
  stage: u32,
  disable_key: String,
  apply_on_stream_done: bool,
  actions: Vec<Action>,
  x_ratelimit_option: XRateLimitOption,
  limit: Option<Override>,
}

fn disable_key_runtime(key: &str) -> String {
  format!("ratelimit.{key}.http_filter_enabled")
}

/// `RateLimitPolicyImpl`: the rate limits of a route or virtual host.
#[derive(Debug, Default)]
pub struct RoutePolicies(Vec<RoutePolicy>);

impl RoutePolicies {
  /// The rate limits; this declares the runtime keys of their `disable_key`s, so it must be called
  /// on the main thread.
  pub fn new(c: &[RateLimit]) -> Result<Self, String> {
    let policies = c
      .iter()
      .map(|r| {
        validate(r)?;
        Ok(RoutePolicy {
          stage: r.stage.map_or(0, |s| s.value),
          disable_key: r.disable_key.clone(),
          apply_on_stream_done: r.apply_on_stream_done,
          actions: actions(r)?,
          x_ratelimit_option: XRateLimitOption::try_from(r.x_ratelimit_option).unwrap_or_default(),
          limit: Override::new(r),
        })
      })
      .collect::<Result<Vec<_>, String>>()?;
    for p in policies.iter().filter(|p| !p.disable_key.is_empty()) {
      crate::runtime::declare_integer(&disable_key_runtime(&p.disable_key));
    }
    Ok(Self(policies))
  }

  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  /// Adds the descriptors of the rate limits of `stage` without a `disable_key`, as the local
  /// rate limit filter takes them.
  pub fn populate_local(&self, r: &Request, stage: u32, out: &mut Vec<Descriptor>) {
    for p in self
      .0
      .iter()
      .filter(|p| p.stage == stage && p.disable_key.is_empty())
    {
      if let Some(entries) = entries(&p.actions, r) {
        out.push(Descriptor {
          entries,
          x_ratelimit_option: p.x_ratelimit_option,
          ..Default::default()
        });
      }
    }
  }

  /// Adds the descriptors of the rate limits of `stage` that apply on the request, or once the
  /// stream is done, as the global rate limit filter takes them: those with a `disable_key` only
  /// while `ratelimit.<disable_key>.http_filter_enabled` enables them, which `random` decides.
  pub fn populate_global(
    &self,
    r: &Request,
    stage: u32,
    on_stream_done: bool,
    random: &mut dyn FnMut() -> u64,
    out: &mut Vec<Descriptor>,
  ) {
    for p in self.0.iter().filter(|p| p.stage == stage) {
      if !p.disable_key.is_empty()
        && !crate::runtime::percent_enabled(&disable_key_runtime(&p.disable_key), 100, &mut *random)
      {
        continue;
      }
      if p.apply_on_stream_done != on_stream_done {
        continue;
      }
      let limit = p.limit.as_ref().and_then(|l| l.limit(r));
      if let Some(entries) = entries(&p.actions, r) {
        out.push(Descriptor {
          entries,
          limit,
          x_ratelimit_option: p.x_ratelimit_option,
          ..Default::default()
        });
      }
    }
  }
}

/// The entries of the actions, without those of empty keys, unless one fails.
fn entries(actions: &[Action], r: &Request) -> Option<Vec<(String, Vec<u8>)>> {
  let mut out = Vec::new();
  for a in actions {
    let (key, value) = a.populate(r)?.unwrap_or_default();
    if !key.is_empty() {
      out.push((key, value));
    }
  }
  Some(out)
}

/// `RateLimitConfig`: the rate limits of a filter.
#[derive(Debug, Default)]
pub struct Policies(Vec<Policy>);

impl Policies {
  /// The rate limits, without a `limit`, or the error of the first invalid one, with its index.
  pub fn new(c: &[RateLimit]) -> Result<Self, (usize, String)> {
    Self::build(c, true)
  }

  /// The rate limits, which may have a `limit`.
  pub fn with_limits(c: &[RateLimit]) -> Result<Self, (usize, String)> {
    Self::build(c, false)
  }

  fn build(c: &[RateLimit], no_limit: bool) -> Result<Self, (usize, String)> {
    c.iter()
      .enumerate()
      .map(|(i, r)| Policy::new(r, no_limit).map_err(|e| (i, e)))
      .collect::<Result<_, _>>()
      .map(Self)
  }

  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  /// Some rate limit applies once the stream is done.
  pub fn on_stream_done(&self) -> bool {
    self.0.iter().any(|p| p.apply_on_stream_done)
  }

  /// The descriptors of the rate limits that apply on the request, or once the stream is done.
  pub fn populate(&self, r: &Request, on_stream_done: bool) -> Vec<Descriptor> {
    let mut out = Vec::new();
    for p in self
      .0
      .iter()
      .filter(|p| p.apply_on_stream_done == on_stream_done)
    {
      p.populate(r, &mut out);
    }
    out
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
  use envoy_types::pb::envoy::config::route::v3::rate_limit::action::{
    self as action,
    DestinationCluster,
    RemoteAddress,
    SourceCluster,
  };
  use envoy_types::pb::envoy::config::route::v3::rate_limit::{
    r#override,
    Action as ActionProto,
    HitsAddend,
    Override,
  };
  use envoy_types::pb::envoy::config::route::v3::{
    query_parameter_matcher as query_matcher,
    HeaderMatcher as HeaderMatcherProto,
    QueryParameterMatcher as QueryParameterMatcherProto,
  };
  use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::{
    AddressMatcher,
    StringMatcher as StringMatcherProto,
  };
  use envoy_types::pb::envoy::r#type::metadata::v3::metadata_key::PathSegment;
  use envoy_types::pb::google::protobuf::value::Kind;
  use envoy_types::pb::google::protobuf::{BoolValue, UInt32Value, UInt64Value};
  use envoy_types::pb::xds::core::v3::CidrRange as CidrRangeProto;
  use std::net::SocketAddr;

  fn act(a: ActionSpecifier) -> ActionProto {
    with(|x: &mut ActionProto| x.action_specifier = Some(a))
  }

  fn rate_limit(actions: Vec<ActionSpecifier>) -> RateLimit {
    with(|r: &mut RateLimit| r.actions = actions.into_iter().map(act).collect())
  }

  fn request_headers(name: &str, key: &str, skip_if_absent: bool) -> ActionSpecifier {
    ActionSpecifier::RequestHeaders(with(|h: &mut action::RequestHeaders| {
      h.header_name = name.to_string();
      h.descriptor_key = key.to_string();
      h.skip_if_absent = skip_if_absent;
    }))
  }

  fn generic_key(value: &str, key: &str, default: &str) -> ActionSpecifier {
    ActionSpecifier::GenericKey(with(|g: &mut action::GenericKey| {
      g.descriptor_value = value.to_string();
      g.descriptor_key = key.to_string();
      g.default_value = default.to_string();
    }))
  }

  fn metadata_key(ns: &str, path: &[&str]) -> Option<MetadataKey> {
    Some(with(|k: &mut MetadataKey| {
      k.key = ns.to_string();
      k.path = path
        .iter()
        .map(|p| with(|s: &mut PathSegment| s.segment = Some(Segment::Key(p.to_string()))))
        .collect();
    }))
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  struct Stream {
    headers: HeaderMap,
    response: Option<HeaderMap>,
    remote: Option<SocketAddr>,
    cluster: Option<&'static str>,
    route_metadata: Option<Metadata>,
    dynamic_metadata: Option<Metadata>,
  }

  fn stream(pairs: &[(&str, &str)]) -> Stream {
    Stream {
      headers: headers(pairs),
      response: None,
      remote: Some("10.1.2.3:5000".parse().unwrap()),
      cluster: Some("backend"),
      route_metadata: None,
      dynamic_metadata: None,
    }
  }

  impl Stream {
    fn request(&self) -> Request<'_> {
      Request {
        headers: &self.headers,
        response_headers: self.response.as_ref(),
        info: StreamInfo {
          remote: self.remote,
          dynamic_metadata: self.dynamic_metadata.as_ref(),
          ..Default::default()
        },
        cluster: self.cluster,
        route_metadata: self.route_metadata.as_ref(),
      }
    }

    fn populate(&self, limits: &[RateLimit], on_stream_done: bool) -> Vec<Descriptor> {
      Policies::new(limits)
        .unwrap()
        .populate(&self.request(), on_stream_done)
    }

    /// The entries and `x_ratelimit_option` of the descriptors of a route's rate limits.
    fn populate_local(
      &self,
      limits: &[RateLimit],
      stage: u32,
    ) -> Vec<(Vec<(String, String)>, XRateLimitOption)> {
      let mut out = Vec::new();
      RoutePolicies::new(limits)
        .unwrap()
        .populate_local(&self.request(), stage, &mut out);
      out
        .into_iter()
        .map(|d| {
          assert_eq!(d.hits_addend, None);
          let entries = d
            .entries
            .into_iter()
            .map(|(k, v)| (k, String::from_utf8(v).unwrap()))
            .collect();
          (entries, d.x_ratelimit_option)
        })
        .collect()
    }

    /// The entries of the descriptors of one rate limit with `actions`.
    fn entries(&self, actions: Vec<ActionSpecifier>) -> Option<Vec<(String, String)>> {
      let d = self.populate(&[rate_limit(actions)], false);
      assert!(d.len() <= 1);
      d.into_iter().next().map(|d| {
        d.entries
          .into_iter()
          .map(|(k, v)| (k, String::from_utf8(v).unwrap()))
          .collect()
      })
    }
  }

  fn e(pairs: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
    Some(
      pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    )
  }

  #[test]
  fn clusters_and_addresses_name_the_stream() {
    set_local_cluster("local");
    let s = stream(&[]);
    assert_eq!(
      s.entries(vec![
        ActionSpecifier::SourceCluster(SourceCluster::default()),
        ActionSpecifier::DestinationCluster(DestinationCluster::default()),
        ActionSpecifier::RemoteAddress(RemoteAddress::default()),
        ActionSpecifier::MaskedRemoteAddress(Default::default()),
        ActionSpecifier::MaskedRemoteAddress(with(|m: &mut action::MaskedRemoteAddress| {
          m.v4_prefix_mask_len = Some(with(|v: &mut UInt32Value| v.value = 16));
        })),
      ]),
      e(&[
        ("source_cluster", "local"),
        ("destination_cluster", "backend"),
        ("remote_address", "10.1.2.3"),
        ("masked_remote_address", "10.1.2.3/32"),
        ("masked_remote_address", "10.1.0.0/16"),
      ])
    );
    let v6 = Stream {
      remote: Some("[2001:db8:1:2::3]:80".parse().unwrap()),
      ..stream(&[])
    };
    assert_eq!(
      v6.entries(vec![
        ActionSpecifier::RemoteAddress(RemoteAddress::default()),
        ActionSpecifier::MaskedRemoteAddress(Default::default()),
        ActionSpecifier::MaskedRemoteAddress(with(|m: &mut action::MaskedRemoteAddress| {
          m.v6_prefix_mask_len = Some(with(|v: &mut UInt32Value| v.value = 48));
          m.v4_prefix_mask_len = Some(with(|v: &mut UInt32Value| v.value = 0));
        })),
      ]),
      e(&[
        ("remote_address", "2001:db8:1:2::3"),
        ("masked_remote_address", "2001:db8:1:2::3/128"),
        ("masked_remote_address", "2001:db8:1::/48"),
      ])
    );
    let nowhere = Stream {
      remote: None,
      cluster: None,
      ..stream(&[])
    };
    for a in [
      ActionSpecifier::DestinationCluster(DestinationCluster::default()),
      ActionSpecifier::RemoteAddress(RemoteAddress::default()),
      ActionSpecifier::MaskedRemoteAddress(Default::default()),
    ] {
      assert_eq!(nowhere.entries(vec![a]), None);
    }
  }

  #[test]
  fn request_headers_and_query_parameters_give_their_first_value() {
    let s = stream(&[
      (":path", "/p?a=1&b=x%20y&a=2"),
      ("x-user", "alice"),
      ("x-user", "bob"),
    ]);
    let query = |name: &str, skip: bool| {
      ActionSpecifier::QueryParameters(with(|q: &mut action::QueryParameters| {
        q.query_parameter_name = name.to_string();
        q.descriptor_key = format!("q_{name}");
        q.skip_if_absent = skip;
      }))
    };
    assert_eq!(
      s.entries(vec![
        request_headers("X-User", "user", false),
        query("a", false),
        query("b", false),
        request_headers("x-none", "none", true),
        query("none", true),
      ]),
      e(&[("user", "alice"), ("q_a", "1"), ("q_b", "x y"),])
    );
    assert_eq!(
      s.entries(vec![request_headers("x-none", "none", false)]),
      None
    );
    assert_eq!(s.entries(vec![query("none", false)]), None);
    assert_eq!(stream(&[]).entries(vec![query("a", true)]), e(&[]));
  }

  #[test]
  fn generic_keys_are_literal_unless_the_runtime_feature_formats_them() {
    let s = stream(&[("x-tenant", "t1")]);
    assert_eq!(
      s.entries(vec![
        generic_key("%REQ(x-tenant)%", "", ""),
        generic_key("v", "k", ""),
      ]),
      e(&[("generic_key", "%REQ(x-tenant)%"), ("k", "v")])
    );
    use crate::runtime::tests::{with_values, Value as RuntimeValue};
    let formatted = [(
      "envoy.reloadable_features.enable_formatter_for_ratelimit_action_descriptor_value",
      RuntimeValue::Bool(true),
    )];
    with_values(&formatted, || {
      assert_eq!(
        s.entries(vec![generic_key("%REQ(x-tenant)%", "", "")]),
        e(&[("generic_key", "t1")])
      );
      assert_eq!(
        s.entries(vec![generic_key("%REQ(x-none)%", "", "fallback")]),
        e(&[("generic_key", "fallback")])
      );
      assert_eq!(s.entries(vec![generic_key("%REQ(x-none)%", "", "")]), None);
    });
  }

  #[test]
  fn metadata_gives_string_values_else_the_default() {
    let mut dynamic = Metadata::default();
    metadata::set(&mut dynamic, "ns", "user", Kind::StringValue("u1".into()));
    metadata::set(&mut dynamic, "ns", "n", Kind::NumberValue(1.0));
    metadata::set(
      &mut dynamic,
      "ns",
      "empty",
      Kind::StringValue(String::new()),
    );
    let mut route = Metadata::default();
    metadata::set(&mut route, "ns", "user", Kind::StringValue("r1".into()));
    let s = Stream {
      dynamic_metadata: Some(dynamic),
      route_metadata: Some(route),
      ..stream(&[])
    };
    let meta = |path: &str, source: Source, default: &str, skip: bool| {
      ActionSpecifier::Metadata(with(|m: &mut action::MetaData| {
        m.descriptor_key = path.to_string();
        m.metadata_key = metadata_key("ns", &[path]);
        m.source = source as i32;
        m.default_value = default.to_string();
        m.skip_if_absent = skip;
      }))
    };
    #[allow(deprecated)]
    let dynamic_meta = |path: &str| {
      ActionSpecifier::DynamicMetadata(with(|m: &mut action::DynamicMetaData| {
        m.descriptor_key = "d".to_string();
        m.metadata_key = metadata_key("ns", &[path]);
      }))
    };
    assert_eq!(
      s.entries(vec![
        meta("user", Source::Dynamic, "", false),
        meta("user", Source::RouteEntry, "", false),
        meta("n", Source::Dynamic, "dflt", false),
        meta("empty", Source::Dynamic, "dflt", false),
        meta("none", Source::Dynamic, "", true),
        dynamic_meta("user"),
      ]),
      e(&[
        ("user", "u1"),
        ("user", "r1"),
        ("n", "dflt"),
        ("empty", "dflt"),
        ("d", "u1"),
      ])
    );
    assert_eq!(
      s.entries(vec![meta("none", Source::Dynamic, "", false)]),
      None
    );
    assert_eq!(s.entries(vec![dynamic_meta("none")]), None);
    assert_eq!(
      stream(&[]).entries(vec![meta("user", Source::RouteEntry, "", false)]),
      None
    );
  }

  #[test]
  fn match_actions_add_their_value_when_they_match_as_expected() {
    let s = stream(&[(":path", "/?debug=1"), ("x-env", "prod")]);
    let header_match = |value: &str, expect: Option<bool>| {
      ActionSpecifier::HeaderValueMatch(with(|h: &mut action::HeaderValueMatch| {
        h.descriptor_value = "matched".to_string();
        h.headers = vec![with(|m: &mut HeaderMatcherProto| {
          m.name = "x-env".to_string();
          m.header_match_specifier = Some(HeaderMatchSpecifier::StringMatch(with(
            |sm: &mut StringMatcherProto| {
              sm.match_pattern = Some(MatchPattern::Exact(value.to_string()))
            },
          )));
        })];
        h.expect_match = expect.map(|v| with(|b: &mut BoolValue| b.value = v));
      }))
    };
    let query_match = |name: &str, expect: Option<bool>| {
      ActionSpecifier::QueryParameterValueMatch(with(|q: &mut action::QueryParameterValueMatch| {
        q.descriptor_value = "q".to_string();
        q.descriptor_key = "qk".to_string();
        q.query_parameters = vec![with(|m: &mut QueryParameterMatcherProto| {
          m.name = name.to_string();
          m.query_parameter_match_specifier = Some(
            query_matcher::QueryParameterMatchSpecifier::PresentMatch(true),
          );
        })];
        q.expect_match = expect.map(|v| with(|b: &mut BoolValue| b.value = v));
      }))
    };
    assert_eq!(
      s.entries(vec![
        header_match("prod", None),
        header_match("dev", Some(false)),
        query_match("debug", Some(true)),
        query_match("trace", Some(false)),
      ]),
      e(&[
        ("header_match", "matched"),
        ("header_match", "matched"),
        ("qk", "q"),
        ("qk", "q"),
      ])
    );
    assert_eq!(s.entries(vec![header_match("dev", None)]), None);
    assert_eq!(s.entries(vec![header_match("prod", Some(false))]), None);
    assert_eq!(s.entries(vec![query_match("trace", None)]), None);
    let both = ActionSpecifier::QueryParameterValueMatch(with(
      |q: &mut action::QueryParameterValueMatch| {
        q.descriptor_value = "q".to_string();
        q.query_parameters = ["debug", "trace"]
          .iter()
          .map(|name| {
            with(|m: &mut QueryParameterMatcherProto| {
              m.name = name.to_string();
              m.query_parameter_match_specifier = Some(
                query_matcher::QueryParameterMatchSpecifier::PresentMatch(true),
              );
            })
          })
          .collect();
      },
    ));
    assert_eq!(s.entries(vec![both]), None);
  }

  #[test]
  fn remote_address_matches_format_their_value() {
    let range = |prefix: &str, len: u32| {
      with(|r: &mut CidrRangeProto| {
        r.address_prefix = prefix.to_string();
        r.prefix_len = Some(with(|v: &mut UInt32Value| v.value = len));
      })
    };
    let address_match = |value: &str, default: &str, invert: bool| {
      ActionSpecifier::RemoteAddressMatch(with(|m: &mut action::RemoteAddressMatch| {
        m.descriptor_value = value.to_string();
        m.default_value = default.to_string();
        m.address_matcher = Some(with(|a: &mut AddressMatcher| {
          a.ranges = vec![range("10.0.0.0", 8), range("192.168.0.0", 16)];
          a.invert_match = invert;
        }));
      }))
    };
    let s = stream(&[("x-v", "header")]);
    assert_eq!(
      s.entries(vec![
        address_match("internal", "", false),
        address_match("%REQ(x-v)%", "", false),
        address_match("%REQ(x-none)%", "dflt", false),
      ]),
      e(&[
        ("remote_address_match", "internal"),
        ("remote_address_match", "header"),
        ("remote_address_match", "dflt"),
      ])
    );
    assert_eq!(s.entries(vec![address_match("x", "", true)]), None);
    assert_eq!(
      s.entries(vec![address_match("%REQ(x-none)%", "", false)]),
      None
    );
    let outside = Stream {
      remote: Some("8.8.8.8:1".parse().unwrap()),
      ..stream(&[])
    };
    assert_eq!(
      outside.entries(vec![address_match("external", "", true)]),
      e(&[("remote_address_match", "external")])
    );
    let unknown = Stream {
      remote: None,
      ..stream(&[])
    };
    assert_eq!(unknown.entries(vec![address_match("x", "", true)]), None);
  }

  #[test]
  fn hits_addends_come_from_a_number_or_a_format_in_range() {
    let with_hits = |h: HitsAddend| {
      with(|r: &mut RateLimit| {
        r.actions = vec![act(generic_key("v", "", ""))];
        r.hits_addend = Some(h);
      })
    };
    let number = |n: u64, negative: bool| {
      with_hits(with(|h: &mut HitsAddend| {
        h.number = Some(with(|v: &mut UInt64Value| v.value = n));
        h.is_negative_hits = negative;
      }))
    };
    let format = |f: &str| with_hits(with(|h: &mut HitsAddend| h.format = f.to_string()));
    let mut s = stream(&[("x-hits", " 3 "), ("x-big", "1000000001"), ("x-neg", "-1")]);
    s.response = Some(headers(&[("x-cost", "2.9")]));
    let d = s.populate(
      &[
        number(5, true),
        format("%REQ(x-hits)%"),
        format("%RESP(x-cost)%"),
        format("%REQ(x-big)%"),
        format("%REQ(x-neg)%"),
        format("%REQ(x-none)%"),
        rate_limit(vec![generic_key("plain", "", "")]),
      ],
      false,
    );
    let got: Vec<_> = d
      .iter()
      .map(|d| (d.hits_addend, d.hits_addend_formatted, d.is_negative_hits))
      .collect();
    assert_eq!(
      got,
      [
        (Some(5), false, true),
        (Some(3), true, false),
        (Some(2), true, false),
        (None, false, false),
      ]
    );
    s.response = None;
    assert_eq!(s.populate(&[format("%RESP(x-cost)%")], false), []);
  }

  #[test]
  fn rate_limits_apply_on_the_request_or_once_the_stream_is_done() {
    let s = stream(&[("x-a", "a")]);
    let done = with(|r: &mut RateLimit| {
      r.actions = vec![act(generic_key("done", "", ""))];
      r.apply_on_stream_done = true;
      r.x_ratelimit_option = XRateLimitOption::Off as i32;
    });
    let limits = [
      rate_limit(vec![generic_key("req", "", "")]),
      done,
      // A failed action drops its descriptor, not the others.
      rate_limit(vec![
        generic_key("x", "", ""),
        request_headers("x-none", "n", false),
      ]),
    ];
    let request = s.populate(&limits, false);
    assert_eq!(request.len(), 1);
    assert_eq!(
      request[0].entries,
      [("generic_key".to_string(), b"req".to_vec())]
    );
    assert_eq!(request[0].x_ratelimit_option, XRateLimitOption::Unspecified);
    let done = s.populate(&limits, true);
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].entries[0].1, b"done");
    assert_eq!(done[0].x_ratelimit_option, XRateLimitOption::Off);
    assert!(Policies::new(&limits).unwrap().on_stream_done());
    assert!(!Policies::new(&limits[.. 1]).unwrap().on_stream_done());
    assert!(Policies::default().is_empty());
  }

  fn static_limit() -> Override {
    with(|o: &mut Override| {
      o.override_specifier = Some(OverrideSpecifier::RateLimit(Default::default()))
    })
  }

  fn dynamic_limit(key: Option<MetadataKey>) -> Override {
    with(|o: &mut Override| {
      o.override_specifier = Some(OverrideSpecifier::DynamicMetadata(with(
        |d: &mut r#override::DynamicMetadata| d.metadata_key = key,
      )))
    })
  }

  #[test]
  #[allow(deprecated)]
  fn route_rate_limits_take_stages_disable_keys_and_limits() {
    let s = stream(&[("x-user", "a")]);
    let staged = |stage: u32, actions| {
      with(|r: &mut RateLimit| {
        *r = rate_limit(actions);
        r.stage = Some(with(|v: &mut UInt32Value| v.value = stage));
      })
    };
    let limits = [
      with(|r: &mut RateLimit| {
        *r = rate_limit(vec![
          request_headers("x-user", "user", false),
          request_headers("x-absent", "absent", true),
          generic_key("v", "", ""),
        ]);
        r.limit = Some(static_limit());
        r.hits_addend = Some(with(|h: &mut HitsAddend| {
          h.number = Some(with(|v: &mut UInt64Value| v.value = 3))
        }));
        r.x_ratelimit_option = XRateLimitOption::Off as i32;
      }),
      staged(1, vec![generic_key("one", "", "")]),
      with(|r: &mut RateLimit| {
        *r = staged(1, vec![generic_key("disabled", "", "")]);
        r.disable_key = "k".to_string();
      }),
      rate_limit(vec![request_headers("x-absent", "absent", false)]),
      with(|r: &mut RateLimit| {
        *r = rate_limit(vec![generic_key("dynamic", "", "")]);
        r.limit = Some(dynamic_limit(metadata_key("ns", &["a"])));
      }),
    ];
    let pairs = |p: &[(&str, &str)]| {
      p.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect::<Vec<_>>()
    };
    assert_eq!(
      s.populate_local(&limits, 0),
      [
        (
          pairs(&[("user", "a"), ("generic_key", "v")]),
          XRateLimitOption::Off
        ),
        (
          pairs(&[("generic_key", "dynamic")]),
          XRateLimitOption::Unspecified
        ),
      ]
    );
    assert_eq!(
      s.populate_local(&limits, 1),
      [(
        pairs(&[("generic_key", "one")]),
        XRateLimitOption::Unspecified
      )]
    );
    assert_eq!(s.populate_local(&limits, 10), []);
    assert!(RoutePolicies::new(&[]).unwrap().is_empty());
    assert!(!RoutePolicies::new(&limits).unwrap().is_empty());

    let error = |r: RateLimit| {
      RoutePolicies::new(&[rate_limit(vec![generic_key("v", "", "")]), r])
        .err()
        .unwrap()
    };
    assert_eq!(
      error(staged(11, vec![generic_key("v", "", "")])),
      "RateLimitValidationError.Stage: value must be less than or equal to 10"
    );
    assert_eq!(
      error(rate_limit(vec![])),
      "RateLimitValidationError.Actions: value must contain at least 1 item(s)"
    );
    assert!(error(with(|r: &mut RateLimit| {
      *r = rate_limit(vec![generic_key("v", "", "")]);
      r.limit = Some(Default::default());
    }))
    .contains("OverrideSpecifier: value is required"));
    assert!(error(rate_limit(vec![request_headers("", "k", false)]))
      .contains("RateLimitValidationError.Actions[0]: embedded message failed validation"));
    assert_eq!(
      error(rate_limit(vec![ActionSpecifier::Extension(
        Default::default()
      )])),
      "rate limit action extension '' is not supported"
    );
  }

  #[test]
  fn invalid_rate_limits_are_rejected() {
    let error = |r: RateLimit| Policies::new(&[rate_limit(vec![]), r]).err().unwrap();
    let (i, e) = error(rate_limit(vec![]));
    assert_eq!(i, 0);
    assert!(e.contains("RateLimitValidationError.Actions: value must contain at least 1"));
    let error = |r: RateLimit| {
      Policies::new(&[rate_limit(vec![generic_key("v", "", "")]), r])
        .err()
        .unwrap()
    };
    let (i, e) = error(with(|r: &mut RateLimit| {
      r.actions = vec![ActionProto::default()]
    }));
    assert_eq!(i, 1);
    assert!(
      e.contains(
        "Actions[0]: embedded message failed validation | caused by \
         RateLimit_ActionValidationError.ActionSpecifier: value is required"
      ),
      "{e}"
    );
    let one = |a: ActionSpecifier| error(rate_limit(vec![a])).1;
    assert!(one(request_headers("", "k", false)).contains("HeaderName: value length"));
    assert!(one(request_headers("a\nb", "k", false)).contains("HeaderName: value does not match"));
    assert!(one(request_headers("x", "", false)).contains("DescriptorKey"));
    assert!(
      one(ActionSpecifier::QueryParameters(Default::default())).contains("QueryParameterName")
    );
    assert!(one(generic_key("", "", "")).contains("GenericKeyValidationError.DescriptorValue"));
    assert!(one(ActionSpecifier::MaskedRemoteAddress(with(
      |m: &mut action::MaskedRemoteAddress| {
        m.v4_prefix_mask_len = Some(with(|v: &mut UInt32Value| v.value = 33));
      }
    )))
    .contains("V4PrefixMaskLen"));
    assert!(one(ActionSpecifier::MaskedRemoteAddress(with(
      |m: &mut action::MaskedRemoteAddress| {
        m.v6_prefix_mask_len = Some(with(|v: &mut UInt32Value| v.value = 129));
      }
    )))
    .contains("V6PrefixMaskLen"));
    assert!(one(ActionSpecifier::HeaderValueMatch(with(
      |h: &mut action::HeaderValueMatch| {
        h.descriptor_value = "v".to_string();
      }
    )))
    .contains("Headers: value must contain at least 1"));
    assert!(one(ActionSpecifier::QueryParameterValueMatch(with(
      |h: &mut action::QueryParameterValueMatch| h.descriptor_value = "v".to_string()
    )))
    .contains("QueryParameters: value must contain at least 1"));
    assert!(one(ActionSpecifier::RemoteAddressMatch(with(
      |h: &mut action::RemoteAddressMatch| {
        h.descriptor_value = "v".to_string();
      }
    )))
    .contains("AddressMatcher: value is required"));
    assert_eq!(
      one(ActionSpecifier::RemoteAddressMatch(with(
        |h: &mut action::RemoteAddressMatch| {
          h.descriptor_value = "v".to_string();
          h.address_matcher = Some(with(|a: &mut AddressMatcher| {
            a.ranges = vec![with(|r: &mut CidrRangeProto| {
              r.address_prefix = "nope".to_string()
            })];
          }));
        }
      ))),
      "invalid ip/mask combo 'nope/0' (format is <ip>/<# mask bits>)"
    );
    let meta = |f: &dyn Fn(&mut action::MetaData)| {
      one(ActionSpecifier::Metadata(with(
        |m: &mut action::MetaData| {
          m.descriptor_key = "k".to_string();
          m.metadata_key = metadata_key("ns", &["a"]);
          f(m)
        },
      )))
    };
    assert!(meta(&|m| m.descriptor_key.clear()).contains("MetaDataValidationError.DescriptorKey"));
    assert!(meta(&|m| m.metadata_key = None).contains("MetadataKey: value is required"));
    assert!(meta(&|m| m.metadata_key = metadata_key("", &["a"]))
      .contains("MetadataKeyValidationError.Key"));
    assert!(meta(&|m| m.metadata_key = metadata_key("ns", &[]))
      .contains("MetadataKeyValidationError.Path"));
    assert!(meta(&|m| m.metadata_key = metadata_key("ns", &[""]))
      .contains("PathSegmentValidationError.Key"));
    assert!(
      meta(&|m| m.metadata_key.as_mut().unwrap().path[0].segment = None)
        .contains("Segment: value is required")
    );
    assert!(
      meta(&|m| m.source = 9).contains("Source: value must be one of the defined enum values")
    );
    assert_eq!(
      meta(&|m| m.source = Source::ClusterEntry as i32),
      "rate limit metadata action source CLUSTER_ENTRY is not supported"
    );
    #[allow(deprecated)]
    let dynamic = one(ActionSpecifier::DynamicMetadata(Default::default()));
    assert!(dynamic.contains("DynamicMetaDataValidationError.DescriptorKey"));
    assert_eq!(
      one(ActionSpecifier::Extension(with(
        |t: &mut envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig| {
          t.name = "custom".to_string()
        }
      ))),
      "rate limit action extension 'custom' is not supported"
    );

    let limit = |f: &dyn Fn(&mut RateLimit)| {
      error(with(|r: &mut RateLimit| {
        r.actions = vec![act(generic_key("v", "", ""))];
        f(r)
      }))
      .1
    };
    assert!(limit(&|r| r.stage = Some(with(|v: &mut UInt32Value| v.value = 11))).contains("Stage"));
    assert_eq!(
      limit(&|r| r.stage = Some(UInt32Value::default())),
      "'stage' field and 'disable_key' field are not supported"
    );
    assert_eq!(
      limit(&|r| r.disable_key = "k".to_string()),
      "'stage' field and 'disable_key' field are not supported"
    );
    assert_eq!(
      limit(&|r| r.limit = Some(Default::default())),
      "RateLimitValidationError.Limit: embedded message failed validation | caused by \
       RateLimit_OverrideValidationError.OverrideSpecifier: value is required"
    );
    assert_eq!(
      limit(&|r| r.limit = Some(static_limit())),
      "'limit' field is not supported"
    );
    assert!(limit(&|r| r.limit = Some(dynamic_limit(None))).contains(
      "RateLimitValidationError.Limit: embedded message failed validation | caused by \
       RateLimit_OverrideValidationError.DynamicMetadata: embedded message failed validation | \
       caused by RateLimit_Override_DynamicMetadataValidationError.MetadataKey: value is required"
    ));
    assert!(
      limit(&|r| r.limit = Some(dynamic_limit(metadata_key("", &["a"]))))
        .contains("MetadataKeyValidationError.Key")
    );
    let hits = |f: &dyn Fn(&mut HitsAddend)| {
      limit(&|r| r.hits_addend = Some(with(|h: &mut HitsAddend| f(h))))
    };
    assert_eq!(
      hits(&|_| {}),
      "hits_addend must contain either a format or a number"
    );
    assert_eq!(
      hits(&|h| {
        h.format = "%REQ(x)%".to_string();
        h.number = Some(UInt64Value::default());
      }),
      "hits_addend must contain either a format or a number"
    );
    assert_eq!(
      hits(&|h| h.format = "%REQ(x)%%REQ(y)%".to_string()),
      "hits_addend format must contain exactly one substitution"
    );
    assert!(hits(&|h| h.format = "REQ(x)%".to_string()).contains("prefix"));
    assert!(hits(&|h| h.format = "%REQ(x)".to_string()).contains("suffix"));
    assert!(
      hits(&|h| h.number = Some(with(|v: &mut UInt64Value| v.value = 1_000_000_001)))
        .contains("Number")
    );
  }

  fn limited(o: Override) -> RateLimit {
    with(|r: &mut RateLimit| {
      *r = rate_limit(vec![generic_key("v", "", "")]);
      r.limit = Some(o);
    })
  }

  fn static_of(requests_per_unit: u32, unit: i32) -> Override {
    with(|o: &mut Override| {
      o.override_specifier = Some(OverrideSpecifier::RateLimit(with(
        |l: &mut r#override::RateLimitOverride| {
          l.requests_per_unit = requests_per_unit;
          l.unit = unit;
        },
      )))
    })
  }

  #[test]
  fn filter_rate_limits_take_a_limit_only_when_allowed() {
    let limits = [limited(static_of(5, RateLimitUnit::Minute as i32))];
    assert_eq!(
      Policies::new(&limits).err().unwrap(),
      (0, "'limit' field is not supported".to_string())
    );
    let s = stream(&[]);
    let d = Policies::with_limits(&limits)
      .unwrap()
      .populate(&s.request(), false);
    assert_eq!(
      d[0].limit,
      Some(Limit {
        requests_per_unit: 5,
        unit: RateLimitUnit::Minute as i32
      })
    );
    // Units the enum does not define pass through, as Envoy's open enums do.
    let d = Policies::with_limits(&[limited(static_of(1, 42))])
      .unwrap()
      .populate(&s.request(), false);
    assert_eq!(d[0].limit.unwrap().unit, 42);
    // A failed hits addend drops the descriptor before its limit is read.
    let failed = with(|r: &mut RateLimit| {
      *r = limited(static_of(5, 1));
      r.hits_addend = Some(with(|h: &mut HitsAddend| {
        h.format = "%REQ(x-cost)%".to_string()
      }));
    });
    assert_eq!(
      Policies::with_limits(&[failed])
        .unwrap()
        .populate(&s.request(), false),
      []
    );
  }

  #[test]
  fn dynamic_limits_need_a_number_and_a_unit_name() {
    use envoy_types::pb::google::protobuf::Struct;
    let limits = [limited(dynamic_limit(metadata_key("ns", &["a", "b"])))];
    let policies = Policies::with_limits(&limits).unwrap();
    let routes = RoutePolicies::new(&limits).unwrap();
    let limit_of = |value: Option<Kind>| {
      let mut s = stream(&[]);
      if let Some(v) = value {
        let mut m = Metadata::default();
        let inner = with(|st: &mut Struct| {
          st.fields.insert("b".to_string(), metadata::value(v));
        });
        metadata::set(&mut m, "ns", "a", Kind::StructValue(inner));
        s.dynamic_metadata = Some(m);
      }
      let filter = policies.populate(&s.request(), false)[0].limit;
      let mut out = Vec::new();
      routes.populate_global(&s.request(), 0, false, &mut || 0, &mut out);
      assert_eq!(out[0].limit, filter);
      filter
    };
    let fields = |pairs: Vec<(&str, Kind)>| {
      Some(Kind::StructValue(with(|st: &mut Struct| {
        for (k, v) in pairs {
          st.fields.insert(k.to_string(), metadata::value(v));
        }
      })))
    };
    assert_eq!(
      limit_of(fields(vec![
        ("requests_per_unit", Kind::NumberValue(7.9)),
        ("unit", Kind::StringValue("HOUR".to_string())),
      ])),
      Some(Limit {
        requests_per_unit: 7,
        unit: RateLimitUnit::Hour as i32
      })
    );
    assert_eq!(limit_of(None), None);
    assert_eq!(limit_of(Some(Kind::StringValue("x".to_string()))), None);
    assert_eq!(
      limit_of(fields(vec![(
        "unit",
        Kind::StringValue("HOUR".to_string())
      )])),
      None
    );
    assert_eq!(
      limit_of(fields(vec![("requests_per_unit", Kind::NumberValue(1.0))])),
      None
    );
    assert_eq!(
      limit_of(fields(vec![
        ("requests_per_unit", Kind::StringValue("1".to_string())),
        ("unit", Kind::StringValue("HOUR".to_string())),
      ])),
      None
    );
    assert_eq!(
      limit_of(fields(vec![
        ("requests_per_unit", Kind::NumberValue(1.0)),
        ("unit", Kind::NumberValue(1.0)),
      ])),
      None
    );
    assert_eq!(
      limit_of(fields(vec![
        ("requests_per_unit", Kind::NumberValue(1.0)),
        ("unit", Kind::StringValue("hour".to_string())),
      ])),
      None
    );
  }

  #[test]
  #[allow(deprecated)]
  fn global_route_rate_limits_take_disable_keys_from_runtime_and_stream_done_ones_apart() {
    use crate::runtime::tests::{with_values, Value as RuntimeValue};
    let s = stream(&[]);
    let keyed = |value: &str, key: &str| {
      with(|r: &mut RateLimit| {
        *r = rate_limit(vec![generic_key(value, "", "")]);
        r.disable_key = key.to_string();
      })
    };
    let limits = [
      keyed("plain", ""),
      keyed("keyed", "k"),
      with(|r: &mut RateLimit| {
        *r = limited(static_of(3, 1));
        r.apply_on_stream_done = true;
        r.x_ratelimit_option = XRateLimitOption::DraftVersion03 as i32;
      }),
      with(|r: &mut RateLimit| {
        *r = rate_limit(vec![generic_key("staged", "", "")]);
        r.stage = Some(with(|v: &mut UInt32Value| v.value = 2));
      }),
    ];
    let policies = RoutePolicies::new(&limits).unwrap();
    let values = |stage: u32, on_stream_done: bool, random: u64| {
      let mut out = Vec::new();
      policies.populate_global(
        &s.request(),
        stage,
        on_stream_done,
        &mut || random,
        &mut out,
      );
      out
        .iter()
        .map(|d| String::from_utf8(d.entries[0].1.clone()).unwrap())
        .collect::<Vec<_>>()
    };
    assert_eq!(values(0, false, 0), ["plain", "keyed"]);
    assert_eq!(values(2, false, 0), ["staged"]);
    let done = {
      let mut out = Vec::new();
      policies.populate_global(&s.request(), 0, true, &mut || 0, &mut out);
      out
    };
    assert_eq!(done.len(), 1);
    assert_eq!(
      done[0].limit,
      Some(Limit {
        requests_per_unit: 3,
        unit: 1
      })
    );
    assert_eq!(done[0].x_ratelimit_option, XRateLimitOption::DraftVersion03);
    let key = "ratelimit.k.http_filter_enabled";
    with_values(&[(key, RuntimeValue::Int(0))], || {
      assert_eq!(values(0, false, 0), ["plain"]);
    });
    with_values(&[(key, RuntimeValue::Int(30))], || {
      assert_eq!(values(0, false, 29), ["plain", "keyed"]);
      assert_eq!(values(0, false, 30), ["plain"]);
      assert_eq!(values(0, false, 130), ["plain"]);
    });
    // The local filter leaves out every rate limit with a disable key.
    let mut out = Vec::new();
    policies.populate_local(&s.request(), 0, &mut out);
    assert_eq!(out.len(), 2);
  }
}
