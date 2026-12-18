//! `envoy.access_loggers.open_telemetry` over gRPC: each stream's OpenTelemetry `LogRecord`, as
//! `AccessLog::emitLog` fills it in, goes in a batch of an `ExportLogsServiceRequest` to the
//! collector's `LogsService.Export`.

use super::grpc::{Call, Logger, Settings, Stats, Threads};
use super::http_grpc::{check_service, local_node};
use crate::format::{sanitize_utf8, Commands, Context, Format};
use crate::tracing::CustomTag;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::Node;
use envoy_types::pb::envoy::extensions::access_loggers::open_telemetry::v3 as otel;
use envoy_types::pb::opentelemetry::proto::common::v1::any_value::Value;
use envoy_types::pb::opentelemetry::proto::common::v1::{
  AnyValue,
  ArrayValue,
  KeyValue,
  KeyValueList,
};
use otel::OpenTelemetryAccessLogConfig;
use prost::Message;
use std::sync::Arc;
use std::time::Duration;

/// `OtlpAccessLogStatsPrefix`.
const STATS_PREFIX: &str = "access_logs.open_telemetry_access_log.";

/// `opentelemetry.proto.logs.v1.LogRecord`, of the fields Envoy sets.
#[derive(Clone, PartialEq, prost::Message)]
struct LogRecord {
  #[prost(fixed64, tag = "1")]
  time_unix_nano: u64,
  #[prost(message, optional, tag = "5")]
  body: Option<AnyValue>,
  #[prost(message, repeated, tag = "6")]
  attributes: Vec<KeyValue>,
  #[prost(bytes = "vec", tag = "9")]
  trace_id: Vec<u8>,
  #[prost(bytes = "vec", tag = "10")]
  span_id: Vec<u8>,
}

/// The fields of `OpenTelemetryAccessLogConfig` that the API crate does not have yet.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Newer {
  #[prost(uint32, tag = "16")]
  pub max_formatted_value_length: u32,
}

/// `opentelemetry.proto.resource.v1.Resource`.
#[derive(Clone, PartialEq, prost::Message)]
struct Resource {
  #[prost(message, repeated, tag = "1")]
  attributes: Vec<KeyValue>,
}

/// A value of `body` or `attributes`, whose strings are formats: `OpenTelemetryFormatter`.
#[derive(Debug, Clone)]
enum Template {
  String(Format),
  List(Vec<Template>),
  Map(Vec<(String, Template)>),
}

const ONLY: &str = "Only string values, nested key value lists and array values are supported in \
                    OpenTelemetry access log format.";

impl Template {
  fn new(v: &AnyValue, c: &Commands) -> Result<Self, String> {
    match &v.value {
      Some(Value::StringValue(s)) => Ok(Self::String(Format::parse_with(s.as_bytes(), false, c)?)),
      Some(Value::KvlistValue(l)) => Self::map(l, c),
      Some(Value::ArrayValue(a)) => Ok(Self::List(
        a.values
          .iter()
          .map(|v| Self::new(v, c))
          .collect::<Result<_, _>>()?,
      )),
      _ => Err(ONLY.to_string()),
    }
  }

  fn map(l: &KeyValueList, c: &Commands) -> Result<Self, String> {
    Ok(Self::Map(
      l.values
        .iter()
        .map(|kv| {
          let value = kv.value.as_ref().ok_or_else(|| ONLY.to_string())?;
          Ok((kv.key.clone(), Self::new(value, c)?))
        })
        .collect::<Result<_, String>>()?,
    ))
  }

  fn format(&self, ctx: &Context, max_length: usize) -> AnyValue {
    let value = match self {
      Self::String(f) => {
        let formatted = f.format(ctx);
        let text = if max_length > 0 {
          sanitize_and_truncate_utf8(&formatted, max_length)
        } else {
          sanitize_utf8(&formatted)
        };
        Value::StringValue(String::from_utf8(text).unwrap_or_default())
      },
      Self::List(l) => Value::ArrayValue(with(|a: &mut ArrayValue| {
        a.values = l.iter().map(|t| t.format(ctx, max_length)).collect()
      })),
      Self::Map(m) => Value::KvlistValue(with(|l: &mut KeyValueList| {
        l.values = m
          .iter()
          .map(|(k, t)| key_value(k, t.format(ctx, max_length)))
          .collect()
      })),
    };
    with(|v: &mut AnyValue| v.value = Some(value))
  }
}

fn key_value(key: &str, value: AnyValue) -> KeyValue {
  with(|kv: &mut KeyValue| {
    kv.key = key.to_string();
    kv.value = Some(value);
  })
}

fn string_value(s: String) -> AnyValue {
  with(|v: &mut AnyValue| v.value = Some(Value::StringValue(s)))
}

/// `MessageUtil::sanitizeAndTruncateUtf8String`: what comes before the `max` bytes, sanitized, cut
/// short of a character that would not fit whole.
fn sanitize_and_truncate_utf8(value: &[u8], max: usize) -> Vec<u8> {
  if value.len() <= max {
    return sanitize_utf8(value);
  }
  // A character that starts before `max` ends at most 3 bytes after it.
  let window = max + (value.len() - max).min(3);
  let mut out = value[.. window].to_vec();
  let mut pos = 0;
  while pos < max {
    pos += match std::str::from_utf8(&out[pos .. window]) {
      Ok(s) => s.len(),
      Err(e) => e.valid_up_to(),
    };
    if pos >= max {
      let mut cut = max;
      if cut < pos {
        while cut > 0 && out[cut] & 0xC0 == 0x80 {
          cut -= 1;
        }
      }
      out.truncate(cut);
      return out;
    }
    out[pos] = b'!';
    pos += 1;
  }
  out.truncate(max);
  out
}

/// `populateTraceContext`: the IDs of the stream's span, of 16 and 8 bytes; a trace ID of 8 bytes
/// gets 8 zeros before it.
fn trace_context(trace: &str, span: &str) -> (Vec<u8>, Vec<u8>) {
  let bytes = |hex: &str| {
    (0 .. hex.len() / 2)
      .map(|i| u8::from_str_radix(hex.get(i * 2 .. i * 2 + 2).unwrap_or(""), 16).unwrap_or(0))
      .collect::<Vec<u8>>()
  };
  let trace = match trace.len() {
    32 => bytes(trace),
    16 => [vec![0; 8], bytes(trace)].concat(),
    _ => Vec::new(),
  };
  (trace, bytes(span))
}

/// `initOtlpMessageRoot`'s resource: the built-in labels, then `resource_attributes`, each of
/// which takes the place of a label of its key.
fn resource(c: &OpenTelemetryAccessLogConfig) -> Vec<u8> {
  let mut attributes: Vec<KeyValue> = Vec::new();
  let mut add = |kv: KeyValue| match attributes.iter_mut().find(|a| a.key == kv.key) {
    Some(a) => *a = kv,
    None => attributes.push(kv),
  };
  if !c.disable_builtin_labels {
    let node = Node::decode(local_node()).unwrap_or_default();
    let zone = node.locality.map(|l| l.zone).unwrap_or_default();
    for (key, value) in [
      ("log_name", c.log_name.clone()),
      ("zone_name", zone),
      ("cluster_name", node.cluster),
      ("node_name", node.id),
    ] {
      add(key_value(key, string_value(value)));
    }
  }
  for kv in c.resource_attributes.iter().flat_map(|a| &a.values) {
    add(kv.clone());
  }
  Resource { attributes }.encode_to_vec()
}

/// `AccessLog` of the OpenTelemetry access logger.
pub struct OpenTelemetry {
  logger: Arc<Logger>,
  body: Option<Template>,
  attributes: Vec<(String, Template)>,
  max_length: usize,
  filter_states: Vec<String>,
  custom_tags: Vec<CustomTag>,
}

impl std::fmt::Debug for OpenTelemetry {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("OpenTelemetry").finish_non_exhaustive()
  }
}

/// What a configuration's formats are.
struct Templates {
  body: Option<Template>,
  attributes: Vec<(String, Template)>,
  custom_tags: Vec<CustomTag>,
}

fn templates(c: &OpenTelemetryAccessLogConfig) -> Result<Templates, String> {
  crate::deprecated::open_telemetry_access_log(c)?;
  match (&c.grpc_service, &c.http_service) {
    (None, None) => {
      return Err(
        "OpenTelemetry access logger requires one of: grpc_service, http_service, or \
         common_config.grpc_service to be configured."
          .to_string(),
      )
    },
    (Some(_), Some(_)) => {
      return Err(
        "OpenTelemetry access logger can only have one transport configured. Specify exactly one \
         of: grpc_service, http_service, or common_config.grpc_service."
          .to_string(),
      )
    },
    (None, Some(_)) => {
      return Err("the http_service of the OpenTelemetry access logger is not supported yet".into())
    },
    (Some(s), None) => check_service(s).map_err(|e| {
      format!(
        "OpenTelemetryAccessLogConfigValidationError.GrpcService: embedded message failed \
         validation | caused by {e}"
      )
    })?,
  }
  if !c.resource_detectors.is_empty() {
    return Err(
      "the resource_detectors of the OpenTelemetry access logger are not supported yet".into(),
    );
  }
  let commands = Commands::new(&c.formatters)?;
  let body = match &c.body {
    Some(b) if b.value.is_some() => Some(Template::new(b, &commands)?),
    _ => None,
  };
  let attributes = match c.attributes.as_ref().map(|a| Template::map(a, &commands)) {
    Some(Ok(Template::Map(m))) => m,
    Some(Err(e)) => return Err(e),
    _ => Vec::new(),
  };
  let custom_tags = c
    .custom_tags
    .iter()
    .map(crate::tracing::custom_tag)
    .collect::<Result<_, _>>()?;
  Ok(Templates {
    body,
    attributes,
    custom_tags,
  })
}

/// Checks an `OpenTelemetryAccessLogConfig`.
pub fn check(c: &OpenTelemetryAccessLogConfig) -> Result<(), String> {
  templates(c).map(|_| ())
}

impl OpenTelemetry {
  pub fn new(
    c: &OpenTelemetryAccessLogConfig,
    newer: &Newer,
    threads: Arc<dyn Threads>,
  ) -> Result<Self, String> {
    let t = templates(c)?;
    // A record has the IDs of the stream's span.
    crate::tracing::want_ids();
    let prefix = match c.stat_prefix.as_str() {
      "" => STATS_PREFIX.to_string(),
      p if p.ends_with('.') => format!("{STATS_PREFIX}{p}"),
      p => format!("{STATS_PREFIX}{p}."),
    };
    // `GrpcAccessLoggerCacheImpl` keys its loggers by their whole configuration. Their buffers
    // and retries are those of `common_config`, which is not set: the defaults.
    let key = [
      b"open_telemetry:".as_slice(),
      &c.encode_to_vec(),
      &newer.encode_to_vec(),
    ]
    .concat();
    let logger = Logger::shared(threads, key, || Settings {
      grpc_service: c
        .grpc_service
        .as_ref()
        .map(Message::encode_to_vec)
        .unwrap_or_default(),
      service: "opentelemetry.proto.collector.logs.v1.LogsService",
      method: "Export",
      retry_policy: Vec::new(),
      call: Call::Unary {
        resource: resource(c),
        schema_url: String::new(),
        stats: Stats::define(&prefix),
      },
      flush_interval: Duration::from_millis(1000),
      max_buffer_bytes: 16384,
      checked: true,
      stats: Stats::default(),
    });
    Ok(Self {
      logger,
      body: t.body,
      attributes: t.attributes,
      max_length: newer.max_formatted_value_length as usize,
      filter_states: c.filter_state_objects_to_log.clone(),
      custom_tags: t.custom_tags,
    })
  }

  pub fn logger(&self) -> &Arc<Logger> {
    &self.logger
  }

  /// `AccessLog::emitLog`.
  pub fn log(&self, ctx: &Context) {
    self.logger.log(self.record(ctx).encode_to_vec());
  }

  fn record(&self, ctx: &Context) -> LogRecord {
    let info = ctx.info;
    let mut attributes: Vec<KeyValue> = self
      .attributes
      .iter()
      .map(|(k, t)| key_value(k, t.format(ctx, self.max_length)))
      .collect();
    if let Some(state) = info.filter_state {
      for key in &self.filter_states {
        if let Some(json) = state.serialized(key) {
          let json = String::from_utf8_lossy(&json).into_owned();
          attributes.push(key_value(key, string_value(json)));
        }
      }
    }
    // `addCustomTagsToAttributes`, through the map of an `AccessLogCommon`.
    let mut tags: Vec<(String, String)> = Vec::new();
    for tag in &self.custom_tags {
      let value = tag.value(ctx, info.route_metadata);
      if !value.is_empty() && !tags.iter().any(|(k, _)| *k == tag.name) {
        tags.push((
          tag.name.clone(),
          String::from_utf8_lossy(&value).into_owned(),
        ));
      }
    }
    attributes.extend(
      tags
        .into_iter()
        .map(|(k, v)| key_value(&k, string_value(v))),
    );
    let (trace_id, span_id) = info.trace_ids.map_or((Vec::new(), Vec::new()), |ids| {
      trace_context(&ids.trace, &ids.span)
    });
    LogRecord {
      time_unix_nano: info.start_ms * 1_000_000,
      body: self.body.as_ref().map(|b| b.format(ctx, self.max_length)),
      attributes,
      trace_id,
      span_id,
    }
  }
}

#[cfg(test)]
mod tests;
