//! `local_reply_config`, as Envoy's `LocalReply::LocalReplyImpl`: mappers that match a local
//! reply and change its status, body and headers, and the format of its body.

use crate::format::{Context, Formatter, StreamInfo};
use crate::headers::HeaderMap;
use crate::router::matcher::HeaderMatcher;
use crate::router::mutation::HeaderMutations;
use envoy_types::pb::envoy::config::accesslog::v3::access_log_filter::FilterSpecifier;
use envoy_types::pb::envoy::config::accesslog::v3::comparison_filter::Op;
use envoy_types::pb::envoy::config::accesslog::v3::{AccessLogFilter, ComparisonFilter};
use envoy_types::pb::envoy::config::core::v3::SubstitutionFormatString;
use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
  LocalReplyConfig as LocalReplyConfigProto,
  ResponseMapper,
};

#[derive(Debug, Clone, Default)]
pub struct LocalReplyConfig {
  mappers: Vec<Mapper>,
  body_format: BodyFormat,
}

/// `BodyFormatter`: without a format, the body stays as it is.
#[derive(Debug, Clone)]
struct BodyFormat {
  formatter: Option<Formatter>,
  content_type: Vec<u8>,
}

impl Default for BodyFormat {
  fn default() -> Self {
    Self {
      formatter: None,
      content_type: b"text/plain".to_vec(),
    }
  }
}

impl BodyFormat {
  fn new(config: &SubstitutionFormatString) -> Result<Self, String> {
    let formatter = Formatter::new(config)?;
    let content_type = if !config.content_type.is_empty() {
      config.content_type.as_bytes().to_vec()
    } else if formatter.is_json() {
      b"application/json".to_vec()
    } else {
      b"text/plain".to_vec()
    };
    Ok(Self {
      formatter: Some(formatter),
      content_type,
    })
  }
}

#[derive(Debug, Clone)]
struct Mapper {
  filter: Filter,
  status_code: Option<u32>,
  body: Option<Vec<u8>>,
  headers: HeaderMutations,
  body_format: Option<BodyFormat>,
}

impl Mapper {
  fn new(config: &ResponseMapper) -> Result<Self, String> {
    let filter = Filter::new(
      config
        .filter
        .as_ref()
        .ok_or("local_reply_config mapper has no filter")?,
    )?;
    let status_code = config.status_code.map(|c| c.value);
    if let Some(code) = status_code {
      if !(200 .. 600).contains(&code) {
        return Err(format!(
          "local_reply_config mapper status_code {code} is invalid"
        ));
      }
    }
    if config.headers_to_add.len() > 1000 {
      return Err("local_reply_config mapper has more than 1000 headers_to_add".to_string());
    }
    Ok(Self {
      filter,
      status_code,
      body: config
        .body
        .as_ref()
        .map(|b| crate::data_source::read(b, true, 0))
        .transpose()?,
      headers: HeaderMutations::new(&config.headers_to_add, &[])?,
      body_format: config
        .body_format_override
        .as_ref()
        .map(BodyFormat::new)
        .transpose()?,
    })
  }
}

/// The subset of `AccessLog::FilterFactory` that a local reply can be matched with.
#[derive(Debug, Clone)]
enum Filter {
  StatusCode(Comparison),
  Duration(Comparison),
  /// HCM v2 has no health checks and no tracing, so these are constant.
  Constant(bool),
  Runtime {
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
}

#[derive(Debug, Clone, Copy)]
enum CompareOp {
  Eq,
  Ge,
  Le,
  Ne,
}

#[derive(Debug, Clone)]
struct Comparison {
  op: CompareOp,
  value: u64,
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
    Ok(Self {
      op,
      value: u64::from(value.default_value),
    })
  }

  fn compare(&self, lhs: u64) -> bool {
    match self.op {
      CompareOp::Eq => lhs == self.value,
      CompareOp::Ge => lhs >= self.value,
      CompareOp::Le => lhs <= self.value,
      CompareOp::Ne => lhs != self.value,
    }
  }
}

impl Filter {
  fn new(config: &AccessLogFilter) -> Result<Self, String> {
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
      Some(FilterSpecifier::NotHealthCheckFilter(_)) => Self::Constant(true),
      Some(FilterSpecifier::TraceableFilter(_)) => Self::Constant(false),
      Some(FilterSpecifier::RuntimeFilter(f)) => {
        if f.runtime_key.is_empty() {
          return Err("runtime_filter has no runtime_key".to_string());
        }
        let (numerator, denominator) = f
          .percent_sampled
          .as_ref()
          .map_or((0, 100), crate::router::fractional_percent);
        Self::Runtime {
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
      Some(FilterSpecifier::ResponseFlagFilter(_)) => {
        return Err("response_flag_filter is not supported yet".to_string())
      },
      Some(FilterSpecifier::MetadataFilter(_)) => {
        return Err("metadata_filter is not supported yet".to_string())
      },
      Some(FilterSpecifier::ExtensionFilter(_)) => {
        return Err("extension_filter is not supported yet".to_string())
      },
      _ => return Err("access log filter has no filter_specifier".to_string()),
    })
  }

  fn evaluate(&self, ctx: &Context, random: &mut dyn FnMut() -> u64) -> bool {
    let info = &ctx.info;
    match self {
      Self::StatusCode(c) => c.compare(u64::from(info.response_code.unwrap_or(0))),
      Self::Duration(c) => c.compare(info.now_ms.saturating_sub(info.start_ms)),
      Self::Constant(v) => *v,
      Self::Runtime {
        numerator,
        denominator,
        independent,
      } => {
        let id = ctx
          .request_headers
          .and_then(|h| h.get(b"x-request-id"))
          .filter(|_| !independent)
          .and_then(request_id_integer);
        let value = id.map_or_else(&mut *random, |v| v % denominator);
        value % denominator < (*numerator).min(*denominator)
      },
      Self::And(filters) => filters.iter().all(|f| f.evaluate(ctx, random)),
      Self::Or(filters) => filters.iter().any(|f| f.evaluate(ctx, random)),
      Self::Header(m) => m.matches(ctx.request_headers.unwrap_or(&HeaderMap::new())),
      Self::GrpcStatus { statuses, exclude } => {
        // Unknown when no status can be found.
        let status = grpc_status(ctx).unwrap_or(2);
        statuses.contains(&status) != *exclude
      },
      // A local reply's format context has no access log type: `NotSet`.
      Self::LogType { types, exclude } => types.contains(&0) != *exclude,
    }
  }
}

/// `UUIDRequestIDExtension::toInteger`: the request id's first 8 characters, as hex.
fn request_id_integer(id: &[u8]) -> Option<u64> {
  let head = std::str::from_utf8(id.get(.. 8)?).ok()?;
  u64::from_str_radix(head, 16).ok()
}

/// `Grpc::Common::getGrpcStatus` of the trailers, the headers, then the response code.
fn grpc_status(ctx: &Context) -> Option<i32> {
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

/// What `rewrite` gives the local reply.
pub struct Rewritten {
  pub content_type: Vec<u8>,
}

impl LocalReplyConfig {
  pub fn new(config: &LocalReplyConfigProto) -> Result<Self, String> {
    Ok(Self {
      mappers: config
        .mappers
        .iter()
        .map(Mapper::new)
        .collect::<Result<_, _>>()?,
      body_format: config
        .body_format
        .as_ref()
        .map(BodyFormat::new)
        .transpose()?
        .unwrap_or_default(),
    })
  }

  /// `LocalReplyImpl::rewrite`: the first mapper that matches changes the reply, then the body
  /// is formatted. `info` has the reply's details; its response code becomes `code`.
  pub fn rewrite(
    &self,
    request: &HeaderMap,
    response: &mut HeaderMap,
    info: &StreamInfo,
    code: &mut u32,
    body: &mut Vec<u8>,
    random: &mut dyn FnMut() -> u64,
  ) -> Rewritten {
    response.set_in_place(b":status", code.to_string().as_bytes());
    let mut info = StreamInfo {
      response_code: Some(*code),
      ..*info
    };
    let trailers = HeaderMap::new();
    let mut format = &self.body_format;
    for m in &self.mappers {
      let ctx = Context {
        request_headers: Some(request),
        response_headers: Some(response),
        response_trailers: Some(&trailers),
        local_reply_body: b"",
        info,
      };
      if !m.filter.evaluate(&ctx, random) {
        continue;
      }
      if let Some(b) = &m.body {
        body.clone_from(b);
      }
      m.headers.apply_to_response(response, request, &info);
      if let Some(c) = m.status_code {
        if c != *code {
          *code = c;
          response.set_in_place(b":status", c.to_string().as_bytes());
          info.response_code = Some(c);
        }
      }
      if let Some(f) = &m.body_format {
        format = f;
      }
      break;
    }
    if let Some(f) = &format.formatter {
      let ctx = Context {
        request_headers: Some(request),
        response_headers: Some(response),
        response_trailers: Some(&trailers),
        local_reply_body: body,
        info,
      };
      *body = f.format(&ctx);
    }
    Rewritten {
      content_type: format.content_type.clone(),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::config::accesslog::v3::{
    AndFilter,
    DurationFilter,
    ExtensionFilter,
    GrpcStatusFilter,
    HeaderFilter,
    LogTypeFilter,
    MetadataFilter,
    NotHealthCheckFilter,
    OrFilter,
    ResponseFlagFilter,
    RuntimeFilter,
    StatusCodeFilter,
    TraceableFilter,
  };
  use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
  use envoy_types::pb::envoy::config::core::v3::substitution_format_string::Format as FormatCase;
  use envoy_types::pb::envoy::config::core::v3::{
    DataSource,
    HeaderValue,
    HeaderValueOption,
    RuntimeUInt32,
    TypedExtensionConfig,
  };
  use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
  use envoy_types::pb::envoy::config::route::v3::HeaderMatcher as HeaderMatcherProto;
  use envoy_types::pb::envoy::r#type::v3::FractionalPercent;
  use envoy_types::pb::google::protobuf::UInt32Value;

  fn u32_value(value: u32) -> UInt32Value {
    let mut v = UInt32Value::default();
    v.value = value;
    v
  }

  fn filter(spec: FilterSpecifier) -> AccessLogFilter {
    let mut f = AccessLogFilter::default();
    f.filter_specifier = Some(spec);
    f
  }

  fn header(name: &str, exact: &str) -> AccessLogFilter {
    let mut m = HeaderMatcherProto::default();
    m.name = name.to_string();
    #[allow(deprecated)]
    {
      m.header_match_specifier = Some(HeaderMatchSpecifier::ExactMatch(exact.to_string()));
    }
    let mut h = HeaderFilter::default();
    h.header = Some(m);
    filter(FilterSpecifier::HeaderFilter(h))
  }

  fn comparison(op: Op, value: u32) -> ComparisonFilter {
    let mut v = RuntimeUInt32::default();
    v.default_value = value;
    v.runtime_key = "ignored".to_string();
    let mut c = ComparisonFilter::default();
    c.op = op as i32;
    c.value = Some(v);
    c
  }

  fn status(op: Op, value: u32) -> AccessLogFilter {
    let mut f = StatusCodeFilter::default();
    f.comparison = Some(comparison(op, value));
    filter(FilterSpecifier::StatusCodeFilter(f))
  }

  fn and(filters: Vec<AccessLogFilter>) -> AccessLogFilter {
    let mut f = AndFilter::default();
    f.filters = filters;
    filter(FilterSpecifier::AndFilter(f))
  }

  fn or(filters: Vec<AccessLogFilter>) -> AccessLogFilter {
    let mut f = OrFilter::default();
    f.filters = filters;
    filter(FilterSpecifier::OrFilter(f))
  }

  fn runtime(numerator: u32, independent: bool) -> AccessLogFilter {
    let mut p = FractionalPercent::default();
    p.numerator = numerator;
    let mut f = RuntimeFilter::default();
    f.runtime_key = "sampled".to_string();
    f.percent_sampled = Some(p);
    f.use_independent_randomness = independent;
    filter(FilterSpecifier::RuntimeFilter(f))
  }

  fn grpc(statuses: &[i32], exclude: bool) -> AccessLogFilter {
    let mut f = GrpcStatusFilter::default();
    f.statuses = statuses.to_vec();
    f.exclude = exclude;
    filter(FilterSpecifier::GrpcStatusFilter(f))
  }

  fn text(format: &str) -> SubstitutionFormatString {
    let mut f = SubstitutionFormatString::default();
    #[allow(deprecated)]
    {
      f.format = Some(FormatCase::TextFormat(format.to_string()));
    }
    f
  }

  fn inline(s: &str) -> DataSource {
    let mut d = DataSource::default();
    d.specifier = Some(Specifier::InlineString(s.to_string()));
    d
  }

  fn mapper(f: AccessLogFilter) -> ResponseMapper {
    let mut m = ResponseMapper::default();
    m.filter = Some(f);
    m
  }

  fn add(key: &str, value: &str) -> HeaderValueOption {
    let mut h = HeaderValue::default();
    h.key = key.to_string();
    h.value = value.to_string();
    let mut o = HeaderValueOption::default();
    o.header = Some(h);
    o
  }

  fn config(
    mappers: Vec<ResponseMapper>,
    body_format: Option<SubstitutionFormatString>,
  ) -> LocalReplyConfig {
    let mut c = LocalReplyConfigProto::default();
    c.mappers = mappers;
    c.body_format = body_format;
    LocalReplyConfig::new(&c).unwrap()
  }

  fn error(m: ResponseMapper) -> String {
    let mut c = LocalReplyConfigProto::default();
    c.mappers = vec![m];
    LocalReplyConfig::new(&c).unwrap_err()
  }

  struct Reply {
    code: u32,
    body: String,
    headers: HeaderMap,
    content_type: String,
  }

  fn rewrite_with(
    c: &LocalReplyConfig,
    request: &[(&str, &str)],
    code: u32,
    body: &str,
    response: &[(&str, &str)],
    random: u64,
  ) -> Reply {
    let mut req = HeaderMap::new();
    for (k, v) in request {
      req.add(k.as_bytes(), v.as_bytes());
    }
    let mut headers = HeaderMap::new();
    headers.add(b":status", code.to_string().as_bytes());
    for (k, v) in response {
      headers.add(k.as_bytes(), v.as_bytes());
    }
    let info = StreamInfo {
      start_ms: 1000,
      now_ms: 1250,
      response_code_details: Some("route_not_found"),
      ..Default::default()
    };
    let (mut code, mut body) = (code, body.as_bytes().to_vec());
    let r = c.rewrite(&req, &mut headers, &info, &mut code, &mut body, &mut || {
      random
    });
    Reply {
      code,
      body: String::from_utf8(body).unwrap(),
      headers,
      content_type: String::from_utf8(r.content_type).unwrap(),
    }
  }

  fn rewrite(c: &LocalReplyConfig, request: &[(&str, &str)], code: u32, body: &str) -> Reply {
    rewrite_with(c, request, code, body, &[], 0)
  }

  #[test]
  fn without_a_config_the_reply_stays() {
    let r = rewrite(&LocalReplyConfig::default(), &[], 404, "nope");
    assert_eq!((r.code, r.body.as_str()), (404, "nope"));
    assert_eq!(r.content_type, "text/plain");
    assert_eq!(r.headers.get(b":status"), Some(&b"404"[..]));
  }

  #[test]
  fn the_first_matching_mapper_rewrites() {
    let mut first = mapper(and(vec![header("x-lr", "a"), status(Op::Eq, 404)]));
    first.status_code = Some(u32_value(410));
    first.body = Some(inline("gone"));
    first.headers_to_add = vec![add("x-mapped", "%RESPONSE_CODE%|%RESP(:status)%")];
    let mut second = mapper(header("x-lr", "a"));
    second.body = Some(inline("second"));
    let mut third = mapper(header("x-lr", "b"));
    third.body_format_override = Some(text("[%RESPONSE_CODE%] %LOCAL_REPLY_BODY%"));
    let c = config(
      vec![first, second, third],
      Some(text("%LOCAL_REPLY_BODY% (%RESPONSE_CODE%)")),
    );

    let r = rewrite(&c, &[("x-lr", "a")], 404, "nope");
    assert_eq!((r.code, r.body.as_str()), (410, "gone (410)"));
    assert_eq!(r.headers.get(b":status"), Some(&b"410"[..]));
    // Headers are added before the status changes.
    assert_eq!(r.headers.get(b"x-mapped"), Some(&b"404|404"[..]));

    let r = rewrite(&c, &[("x-lr", "a")], 503, "unavailable");
    assert_eq!((r.code, r.body.as_str()), (503, "second (503)"));

    let r = rewrite(&c, &[("x-lr", "b")], 503, "unavailable");
    assert_eq!(r.body, "[503] unavailable");
    let r = rewrite(&c, &[], 503, "");
    assert_eq!(r.body, " (503)");
    assert_eq!(r.content_type, "text/plain");
  }

  #[test]
  fn content_types() {
    let mut json = SubstitutionFormatString::default();
    let mut s = envoy_types::pb::google::protobuf::Struct::default();
    let mut v = envoy_types::pb::google::protobuf::Value::default();
    v.kind = Some(envoy_types::pb::google::protobuf::value::Kind::StringValue(
      "%RESPONSE_CODE%".to_string(),
    ));
    s.fields.insert("code".to_string(), v);
    json.format = Some(FormatCase::JsonFormat(s));
    let r = rewrite(&config(vec![], Some(json.clone())), &[], 404, "");
    assert_eq!(
      (r.body.as_str(), r.content_type.as_str()),
      ("{\"code\":404}\n", "application/json")
    );
    json.content_type = "application/problem+json".to_string();
    let r = rewrite(&config(vec![], Some(json)), &[], 404, "");
    assert_eq!(r.content_type, "application/problem+json");
  }

  #[test]
  fn filters() {
    let matches = |f: AccessLogFilter,
                   request: &[(&str, &str)],
                   code: u32,
                   response: &[(&str, &str)],
                   random: u64| {
      let mut m = mapper(f);
      m.body = Some(inline("matched"));
      let c = config(vec![m], None);
      rewrite_with(&c, request, code, "", response, random).body == "matched"
    };
    let d = |op, v| {
      let mut f = DurationFilter::default();
      f.comparison = Some(comparison(op, v));
      filter(FilterSpecifier::DurationFilter(f))
    };
    assert!(matches(status(Op::Ge, 500), &[], 503, &[], 0));
    assert!(!matches(status(Op::Ge, 500), &[], 404, &[], 0));
    assert!(matches(status(Op::Le, 404), &[], 404, &[], 0));
    assert!(matches(status(Op::Ne, 404), &[], 400, &[], 0));
    assert!(!matches(status(Op::Ne, 404), &[], 404, &[], 0));
    assert!(matches(d(Op::Eq, 250), &[], 404, &[], 0));
    assert!(!matches(d(Op::Ge, 251), &[], 404, &[], 0));
    let not_health_check = filter(FilterSpecifier::NotHealthCheckFilter(
      NotHealthCheckFilter::default(),
    ));
    assert!(matches(not_health_check, &[], 404, &[], 0));
    let traceable = filter(FilterSpecifier::TraceableFilter(TraceableFilter::default()));
    assert!(!matches(traceable.clone(), &[], 404, &[], 0));
    assert!(matches(
      or(vec![traceable, header("x", "1")]),
      &[("x", "1")],
      404,
      &[],
      0
    ));
    assert!(!matches(
      and(vec![status(Op::Eq, 404), header("x", "1")]),
      &[],
      404,
      &[],
      0
    ));

    // The request id's first 8 characters, as hex, mod the denominator; else a random number.
    let id = [("x-request-id", "00000063-0000-4000-8000-000000000000")];
    assert!(matches(runtime(100, false), &id, 404, &[], 0));
    assert!(!matches(runtime(99, false), &id, 404, &[], 0));
    assert!(matches(runtime(99, true), &id, 404, &[], 98));
    assert!(!matches(
      runtime(99, false),
      &[("x-request-id", "zz")],
      404,
      &[],
      99
    ));
    assert!(matches(
      runtime(99, false),
      &[("x-request-id", "short")],
      404,
      &[],
      98
    ));
    assert!(!matches(runtime(0, true), &[], 404, &[], 0));

    // A gRPC status from the response headers, else from the response code; else Unknown.
    assert!(matches(grpc(&[14], false), &[], 503, &[], 0));
    assert!(matches(grpc(&[12], false), &[], 404, &[], 0));
    assert!(matches(grpc(&[2], false), &[], 418, &[], 0));
    assert!(matches(
      grpc(&[5], false),
      &[],
      503,
      &[("grpc-status", "5")],
      0
    ));
    assert!(!matches(
      grpc(&[14], false),
      &[],
      503,
      &[("grpc-status", "99")],
      0
    ));
    assert!(!matches(grpc(&[14], true), &[], 503, &[], 0));
    assert!(matches(grpc(&[14], true), &[], 404, &[], 0));

    let log_type = |types: &[i32], exclude| {
      let mut f = LogTypeFilter::default();
      f.types = types.to_vec();
      f.exclude = exclude;
      filter(FilterSpecifier::LogTypeFilter(f))
    };
    assert!(matches(log_type(&[0], false), &[], 404, &[], 0));
    assert!(!matches(log_type(&[1], false), &[], 404, &[], 0));
    assert!(matches(log_type(&[1], true), &[], 404, &[], 0));
  }

  #[test]
  fn config_errors() {
    assert_eq!(
      error(ResponseMapper::default()),
      "local_reply_config mapper has no filter"
    );
    for code in [199, 600] {
      let mut m = mapper(status(Op::Eq, 404));
      m.status_code = Some(u32_value(code));
      assert_eq!(
        error(m),
        format!("local_reply_config mapper status_code {code} is invalid")
      );
    }
    let mut m = mapper(status(Op::Eq, 404));
    m.headers_to_add = vec![add("x", "1"); 1001];
    assert!(error(m).contains("more than 1000"));
    assert!(error(mapper(and(vec![status(Op::Eq, 404)]))).contains("at least 2"));
    assert!(error(mapper(or(vec![]))).contains("at least 2"));
    assert_eq!(
      error(mapper(AccessLogFilter::default())),
      "access log filter has no filter_specifier"
    );
    let unsupported = [
      (
        FilterSpecifier::ResponseFlagFilter(ResponseFlagFilter::default()),
        "response_flag_filter",
      ),
      (
        FilterSpecifier::MetadataFilter(MetadataFilter::default()),
        "metadata_filter",
      ),
      (
        FilterSpecifier::ExtensionFilter(ExtensionFilter::default()),
        "extension_filter",
      ),
    ];
    for (spec, name) in unsupported {
      assert_eq!(
        error(mapper(filter(spec))),
        format!("{name} is not supported yet")
      );
    }
    let no_comparison = filter(FilterSpecifier::StatusCodeFilter(
      StatusCodeFilter::default(),
    ));
    assert_eq!(
      error(mapper(no_comparison)),
      "access log filter has no comparison"
    );
    let mut bad_op = StatusCodeFilter::default();
    bad_op.comparison = Some(comparison(Op::Eq, 1));
    bad_op.comparison.as_mut().unwrap().op = 9;
    assert_eq!(
      error(mapper(filter(FilterSpecifier::StatusCodeFilter(bad_op)))),
      "comparison op 9 is invalid"
    );
    let mut no_value = StatusCodeFilter::default();
    no_value.comparison = Some(ComparisonFilter::default());
    assert_eq!(
      error(mapper(filter(FilterSpecifier::StatusCodeFilter(no_value)))),
      "access log comparison has no value"
    );
    let no_header = filter(FilterSpecifier::HeaderFilter(HeaderFilter::default()));
    assert_eq!(error(mapper(no_header)), "header_filter has no header");
    assert_eq!(
      error(mapper(grpc(&[17], false))),
      "grpc_status_filter status 17 is invalid"
    );
    let no_key = filter(FilterSpecifier::RuntimeFilter(RuntimeFilter::default()));
    assert_eq!(error(mapper(no_key)), "runtime_filter has no runtime_key");

    let mut m = mapper(status(Op::Eq, 404));
    m.body_format_override = Some(text("%NOPE%"));
    assert_eq!(error(m), "Not supported field in StreamInfo: NOPE");
    let mut extension = text("%RESPONSE_CODE%");
    extension.formatters = vec![TypedExtensionConfig::default()];
    let mut m = mapper(status(Op::Eq, 404));
    m.body_format_override = Some(extension);
    assert_eq!(error(m), "formatter extensions are not supported yet");
    let mut m = mapper(status(Op::Eq, 404));
    let mut env = DataSource::default();
    env.specifier = Some(Specifier::EnvironmentVariable(
      "HCM_V2_UNSET_VARIABLE".to_string(),
    ));
    m.body = Some(env);
    assert_eq!(
      error(m),
      "Environment variable doesn't exist: HCM_V2_UNSET_VARIABLE"
    );
    let mut c = LocalReplyConfigProto::default();
    c.body_format = Some(SubstitutionFormatString::default());
    assert_eq!(
      LocalReplyConfig::new(&c).unwrap_err(),
      "SubstitutionFormatString has no format"
    );
  }
}
