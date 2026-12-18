//! Access log filters (`source/common/access_log/access_log_impl.cc`).

use crate::cel::{Options, Program};
use crate::format::Context;
use crate::headers::HeaderMap;
use crate::response_flags::ResponseFlag;
use crate::router::matcher::{HeaderMatcher, MetadataMatcher};
use envoy_types::pb::envoy::config::accesslog::v3::access_log_filter::FilterSpecifier;
use envoy_types::pb::envoy::config::accesslog::v3::comparison_filter::Op;
use envoy_types::pb::envoy::config::accesslog::v3::extension_filter::ConfigType;
use envoy_types::pb::envoy::config::accesslog::v3::{
  AccessLogFilter,
  ComparisonFilter,
  ExtensionFilter,
};
use envoy_types::pb::envoy::extensions::access_loggers::filters::cel::v3::ExpressionFilter;
use prost::Message;
use std::sync::Arc;

/// `AccessLog::FilterFactory`: the access log filters HCM v2 can evaluate.
#[derive(Debug, Clone)]
pub enum Filter {
  StatusCode(Comparison),
  Duration(Comparison),
  NotHealthCheck,
  Traceable,
  Runtime {
    key: String,
    numerator: u64,
    denominator: u64,
    independent: bool,
  },
  And(Vec<Filter>),
  Or(Vec<Filter>),
  Header(HeaderMatcher),
  GrpcStatus {
    statuses: Vec<i32>,
    exclude: bool,
  },
  LogType {
    types: Vec<i32>,
    exclude: bool,
  },
  /// Any of the flags, or any flag at all if there are none.
  ResponseFlag(Vec<ResponseFlag>),
  /// Whether the matcher's value matches the stream's dynamic metadata, ignoring its `invert`
  /// as Envoy does, or `if_missing` without the value.
  Metadata {
    matcher: Option<MetadataMatcher>,
    if_missing: bool,
  },
  /// `envoy.access_loggers.extension_filters.cel`: a CEL expression that is true of the stream.
  Cel(Arc<Program>),
}

const CEL_FILTER: &str =
  "type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter";

/// `CELAccessLogExtensionFilterFactory::createFilter`.
fn cel_filter(f: &ExtensionFilter) -> Result<Filter, String> {
  let any = match &f.config_type {
    Some(ConfigType::TypedConfig(any)) => Some(any),
    _ => None,
  };
  let type_url = any.map_or("", |a| a.type_url.as_str());
  if type_url != CEL_FILTER {
    return Err(format!(
      "Didn't find a registered implementation for '{}' with type URL: '{}'",
      f.name,
      type_url
        .strip_prefix("type.googleapis.com/")
        .unwrap_or(type_url)
    ));
  }
  let config = ExpressionFilter::decode(any.map_or(&[][..], |a| &a.value[..]))
    .map_err(|e| format!("extension_filter '{}': {e}", f.name))?;
  let options = Options::new(config.cel_config.as_ref())?;
  let expression = crate::cel::parser::parse(&config.expression)
    .map_err(|e| format!("Not able to parse filter expression: {e}"))?;
  let program = Program::new(&expression, options)
    .map_err(|e| format!("failed to create an expression: {e}"))?;
  Ok(Filter::Cel(Arc::new(program)))
}

#[derive(Debug, Clone, Copy)]
pub enum CompareOp {
  Eq,
  Ge,
  Le,
  Ne,
}

#[derive(Debug, Clone)]
pub struct Comparison {
  op: CompareOp,
  value: u64,
  /// The runtime key that overrides `value`.
  runtime_key: String,
}

impl Comparison {
  fn new(c: Option<&ComparisonFilter>) -> Result<Self, String> {
    let c = c.ok_or("access log filter has no comparison")?;
    let op = match Op::try_from(c.op) {
      Ok(Op::Eq) => CompareOp::Eq,
      Ok(Op::Ge) => CompareOp::Ge,
      Ok(Op::Le) => CompareOp::Le,
      Ok(Op::Ne) => CompareOp::Ne,
      _ => return Err(format!("comparison op {} is invalid", c.op)),
    };
    let value = c
      .value
      .as_ref()
      .ok_or("access log comparison has no value")?;
    crate::runtime::declare_integer(&value.runtime_key);
    Ok(Self {
      op,
      value: u64::from(value.default_value),
      runtime_key: value.runtime_key.clone(),
    })
  }

  fn compare(&self, lhs: u64) -> bool {
    let value = if self.runtime_key.is_empty() {
      self.value
    } else {
      crate::runtime::integer(&self.runtime_key, self.value)
    };
    match self.op {
      CompareOp::Eq => lhs == value,
      CompareOp::Ge => lhs >= value,
      CompareOp::Le => lhs <= value,
      CompareOp::Ne => lhs != value,
    }
  }
}

impl Filter {
  pub fn new(config: &AccessLogFilter) -> Result<Self, String> {
    let operands = |filters: &[AccessLogFilter]| {
      if filters.len() < 2 {
        return Err("and_filter and or_filter need at least 2 filters".to_string());
      }
      filters.iter().map(Filter::new).collect()
    };
    Ok(match &config.filter_specifier {
      Some(FilterSpecifier::StatusCodeFilter(f)) => {
        Self::StatusCode(Comparison::new(f.comparison.as_ref())?)
      },
      Some(FilterSpecifier::DurationFilter(f)) => {
        Self::Duration(Comparison::new(f.comparison.as_ref())?)
      },
      Some(FilterSpecifier::NotHealthCheckFilter(_)) => Self::NotHealthCheck,
      Some(FilterSpecifier::TraceableFilter(_)) => Self::Traceable,
      Some(FilterSpecifier::RuntimeFilter(f)) => {
        if f.runtime_key.is_empty() {
          return Err("runtime_filter has no runtime_key".to_string());
        }
        let (numerator, denominator) = f
          .percent_sampled
          .as_ref()
          .map_or((0, 100), crate::router::fractional_percent);
        crate::runtime::declare_integer(&f.runtime_key);
        Self::Runtime {
          key: f.runtime_key.clone(),
          numerator,
          denominator,
          independent: f.use_independent_randomness,
        }
      },
      Some(FilterSpecifier::AndFilter(f)) => Self::And(operands(&f.filters)?),
      Some(FilterSpecifier::OrFilter(f)) => Self::Or(operands(&f.filters)?),
      Some(FilterSpecifier::HeaderFilter(f)) => Self::Header(HeaderMatcher::new(
        f.header.as_ref().ok_or("header_filter has no header")?,
      )?),
      Some(FilterSpecifier::GrpcStatusFilter(f)) => {
        if let Some(s) = f.statuses.iter().find(|s| !(0 ..= 16).contains(*s)) {
          return Err(format!("grpc_status_filter status {s} is invalid"));
        }
        Self::GrpcStatus {
          statuses: f.statuses.clone(),
          exclude: f.exclude,
        }
      },
      Some(FilterSpecifier::LogTypeFilter(f)) => Self::LogType {
        types: f.types.clone(),
        exclude: f.exclude,
      },
      Some(FilterSpecifier::ResponseFlagFilter(f)) => Self::ResponseFlag(
        f.flags
          .iter()
          .map(|name| {
            ResponseFlag::from_short(name)
              .ok_or_else(|| format!("response_flag_filter flag '{name}' is invalid"))
          })
          .collect::<Result<_, _>>()?,
      ),
      Some(FilterSpecifier::MetadataFilter(f)) => Self::Metadata {
        matcher: f.matcher.as_ref().map(MetadataMatcher::new).transpose()?,
        if_missing: f.match_if_key_not_found.is_none_or(|v| v.value),
      },
      Some(FilterSpecifier::ExtensionFilter(f)) => cel_filter(f)?,
      _ => return Err("access log filter has no filter_specifier".to_string()),
    })
  }

  pub fn evaluate(&self, ctx: &Context, random: &mut dyn FnMut() -> u64) -> bool {
    let info = &ctx.info;
    match self {
      Self::StatusCode(c) => c.compare(u64::from(info.response_code.unwrap_or(0))),
      Self::Duration(c) => c.compare(info.duration_ms()),
      Self::NotHealthCheck => !info.health_check,
      Self::Traceable => info.trace_reason == crate::tracing::Reason::ServiceForced,
      Self::Runtime {
        key,
        numerator,
        denominator,
        independent,
      } => {
        let id = ctx
          .request_headers
          .and_then(|h| h.get(b"x-request-id"))
          .filter(|_| !independent)
          .and_then(crate::tracing::request_id_integer);
        let value = id.map_or_else(&mut *random, |v| v % denominator);
        value % denominator < crate::runtime::integer(key, *numerator).min(*denominator)
      },
      Self::And(filters) => filters.iter().all(|f| f.evaluate(ctx, random)),
      Self::Or(filters) => filters.iter().any(|f| f.evaluate(ctx, random)),
      Self::Header(m) => m.matches(ctx.request_headers.unwrap_or(&HeaderMap::new())),
      Self::GrpcStatus { statuses, exclude } => {
        // Unknown when no status can be found.
        let status = grpc_status(ctx).unwrap_or(2);
        statuses.contains(&status) != *exclude
      },
      Self::LogType { types, exclude } => types.contains(&(info.log_type as i32)) != *exclude,
      Self::ResponseFlag(flags) => info.response_flags.is_some_and(|set| {
        if flags.is_empty() {
          !set.is_empty()
        } else {
          flags.iter().any(|f| set.has(*f))
        }
      }),
      Self::Metadata {
        matcher,
        if_missing,
      } => {
        let value = matcher
          .as_ref()
          .zip(info.dynamic_metadata)
          .and_then(|(m, metadata)| Some((m, m.lookup(metadata)?)))
          .filter(|(_, v)| v.kind.is_some());
        value.map_or(*if_missing, |(m, v)| m.value_matches(Some(v)))
      },
      Self::Cel(program) => program.matches(ctx),
    }
  }
}

/// `UUIDRequestIDExtension::toInteger`: the request id's first 8 characters, as hex.
/// `Grpc::Common::getGrpcStatus` of the trailers, the headers, then the response code.
pub(crate) fn grpc_status(ctx: &Context) -> Option<i32> {
  let from = |h: Option<&HeaderMap>| {
    let v = h?.get(b"grpc-status")?;
    let status = std::str::from_utf8(v)
      .ok()
      .and_then(|v| v.parse::<u64>().ok());
    Some(status.filter(|s| *s <= 16).map_or(-1, |s| s as i32))
  };
  from(ctx.response_trailers)
    .or_else(|| from(ctx.response_headers))
    .or_else(|| {
      ctx
        .info
        .response_code
        .map(|c| crate::filter_chain::http_to_grpc_status(c) as i32)
    })
}
