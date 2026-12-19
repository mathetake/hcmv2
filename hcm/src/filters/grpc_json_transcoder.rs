//! `envoy.filters.http.grpc_json_transcoder`: JSON over HTTP made gRPC by the methods' HTTP rules
//! in a descriptor set, and gRPC responses made JSON.

pub(crate) mod descriptor;
pub(crate) mod json;
mod path;
pub(crate) mod request;
mod response;
#[cfg(test)]
mod tests;

use crate::filter::{
  BodyKind,
  DataStatus,
  FilterCallbacks,
  HeaderKind,
  HeaderMap,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  TrailersStatus,
};
use crate::filters::grpc_web::is_grpc_response;
use crate::filters::FactoryContext;
use crate::metrics::Gauge;
use crate::router::{is_grpc_request, RouteConfig};
use api::grpc_json_transcoder::DescriptorSet;
use api::GrpcJsonTranscoder;
use descriptor::{any_file, status_file, Field, FileDescriptorSet, Kind, Method, Pool};
use envoy_types::pb::envoy::extensions::filters::http::grpc_json_transcoder::v3 as api;
use envoy_types::pb::google::api::http_rule::Pattern;
use envoy_types::pb::google::api::HttpRule;
use path::{is_escaped, unescape, PathMatcher, Unescape};
use prost::Message;
use request::{put_bytes, put_tag, put_varint, Bound, JsonRequestTranslator, RequestInfo};
use response::{PrintOptions, ResponseTranslator};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.grpc_json_transcoder.v3.GrpcJsonTranscoder";

const UNKNOWN_QUERY_PARAMS: &str =
  "type.googleapis.com/envoy.extensions.filters.http.grpc_json_transcoder.v3.UnknownQueryParams";
const HTTP_BODY: &str = "google.api.HttpBody";
const MAX_STREAMED_PIECE: usize = 1024 * 1024;
const EARLY_FAILURE: &str = "early_grpc_json_transcode_failure";
const FAILURE: &str = "grpc_json_transcode_failure";
/// `WellKnownGrpcStatus::InvalidCode`.
const INVALID_CODE: u64 = u64::MAX;

fn invalid(field: &str, reason: &str) -> String {
  format!(
    "Proto constraint validation failed (GrpcJsonTranscoderValidationError.{field}: {reason})"
  )
}

/// `MethodInfo`: a method and where its request and response bodies are.
struct MethodInfo {
  method: Method,
  request_body_field_path: Vec<Field>,
  request_type_is_http_body: bool,
  response_body_field_path: Vec<Field>,
  response_type_is_http_body: bool,
}

/// `JsonTranscoderConfig`.
pub struct Config {
  disabled: bool,
  pool: Arc<Pool>,
  matcher: PathMatcher<Arc<MethodInfo>>,
  print: PrintOptions,
  newline_delimited: bool,
  sse: bool,
  match_incoming_request_route: bool,
  ignore_unknown_query_parameters: bool,
  capture_unknown_query_parameters: bool,
  reject_unknown_method: bool,
  reject_unknown_query_parameters: bool,
  reject_collisions: bool,
  case_insensitive_enums: bool,
  convert_grpc_status: bool,
  max_request_body_size: Option<u64>,
  max_response_body_size: Option<u64>,
}

/// `TypeHelper::FindField`: by the name, else by the name unescaped.
fn find_field<'a>(pool: &'a Pool, ty: usize, name: &str) -> Option<&'a Field> {
  let t = &pool.messages[ty];
  t.find_field(name).or_else(|| {
    if is_escaped(name) {
      t.find_field(&unescape(name, Unescape::All, false))
    } else {
      None
    }
  })
}

/// `TypeHelper::ResolveFieldPath`.
fn resolve_field_path(
  pool: &Pool,
  ty: usize,
  names: &[impl AsRef<str>],
) -> Result<Vec<Field>, String> {
  let mut current = ty;
  let mut path = Vec::with_capacity(names.len());
  for (i, name) in names.iter().enumerate() {
    let name = name.as_ref();
    let Some(field) = find_field(pool, current, name) else {
      return Err(format!(
        "Could not find field \"{name}\" in the type \"{}\".",
        pool.messages[current].full_name
      ));
    };
    if i + 1 < names.len() {
      let Kind::Message(m) = field.kind else {
        return Err(format!(
          "Encountered a non-leaf field \"{}\" that is not a message while parsing a field path",
          field.name
        ));
      };
      current = m;
    }
    path.push(field.clone());
  }
  Ok(path)
}

/// `JsonTranscoderConfig::resolveField`: the fields of a body path and whether it is an
/// `HttpBody`.
fn resolve_body(pool: &Pool, ty: usize, body: &str) -> Result<(Vec<Field>, bool), String> {
  let body = if body == "*" { "" } else { body };
  let names: Vec<&str> = body.split('.').filter(|n| !n.is_empty()).collect();
  let path = resolve_field_path(pool, ty, &names)?;
  let http_body = match path.last() {
    None => pool.messages[ty].full_name == HTTP_BODY,
    Some(f) => matches!(f.kind, Kind::Message(m) if pool.messages[m].full_name == HTTP_BODY),
  };
  Ok((path, http_body))
}

/// `PathMatcherUtility::RegisterByHttpRule`.
fn register(
  matcher: &mut PathMatcher<Arc<MethodInfo>>,
  rule: &HttpRule,
  system_params: &HashSet<String>,
  method: &Arc<MethodInfo>,
) -> bool {
  let ok = match &rule.pattern {
    Some(Pattern::Get(p)) => matcher.register("GET", p, &rule.body, system_params, method.clone()),
    Some(Pattern::Put(p)) => matcher.register("PUT", p, &rule.body, system_params, method.clone()),
    Some(Pattern::Post(p)) => {
      matcher.register("POST", p, &rule.body, system_params, method.clone())
    },
    Some(Pattern::Delete(p)) => {
      matcher.register("DELETE", p, &rule.body, system_params, method.clone())
    },
    Some(Pattern::Patch(p)) => {
      matcher.register("PATCH", p, &rule.body, system_params, method.clone())
    },
    Some(Pattern::Custom(c)) => {
      matcher.register(&c.kind, &c.path, &rule.body, system_params, method.clone())
    },
    _ => true,
  };
  ok && rule
    .additional_bindings
    .iter()
    .all(|b| register(matcher, b, system_params, method))
}

impl Config {
  fn new(c: &GrpcJsonTranscoder) -> Result<Config, String> {
    if c.descriptor_set.is_none() {
      return Err(
        "Proto constraint validation failed (field: \"descriptor_set\", reason: is required)"
          .to_string(),
      );
    }
    if !(0 ..= 2).contains(&c.url_unescape_spec) {
      return Err(invalid(
        "UrlUnescapeSpec",
        "value must be one of the defined enum values",
      ));
    }
    if c.max_request_body_size.is_some_and(|v| v.value == 0) {
      return Err(invalid(
        "MaxRequestBodySize",
        "value must be greater than 0",
      ));
    }
    if c.max_response_body_size.is_some_and(|v| v.value == 0) {
      return Err(invalid(
        "MaxResponseBodySize",
        "value must be greater than 0",
      ));
    }
    let print = c.print_options.unwrap_or_default();
    let validation = c.request_validation_options.unwrap_or_default();
    let mut config = Config {
      disabled: c.services.is_empty(),
      pool: Arc::new(Pool::default()),
      matcher: PathMatcher::default(),
      print: PrintOptions {
        add_whitespace: print.add_whitespace,
        always_print_fields_with_no_presence: print.always_print_primitive_fields,
        always_print_enums_as_ints: print.always_print_enums_as_ints,
        preserve_proto_field_names: print.preserve_proto_field_names,
      },
      newline_delimited: print.stream_newline_delimited,
      sse: print.stream_sse_style_delimited,
      match_incoming_request_route: c.match_incoming_request_route,
      ignore_unknown_query_parameters: c.ignore_unknown_query_parameters,
      capture_unknown_query_parameters: c.capture_unknown_query_parameters,
      reject_unknown_method: validation.reject_unknown_method,
      reject_unknown_query_parameters: validation.reject_unknown_query_parameters,
      reject_collisions: validation.reject_binding_body_field_collisions,
      case_insensitive_enums: c.case_insensitive_enum_parsing,
      convert_grpc_status: c.convert_grpc_status,
      max_request_body_size: c.max_request_body_size.map(|v| u64::from(v.value)),
      max_response_body_size: c.max_response_body_size.map(|v| u64::from(v.value)),
    };
    if config.disabled {
      return Ok(config);
    }
    let bytes = match &c.descriptor_set {
      Some(DescriptorSet::ProtoDescriptor(path)) => crate::data_source::read_file(path, true, 0)?,
      Some(DescriptorSet::ProtoDescriptorBin(b)) => b.clone(),
      _ => return Err("transcoding_filter: descriptor not set".to_string()),
    };
    let set = FileDescriptorSet::decode(bytes.as_slice())
      .map_err(|_| "transcoding_filter: Unable to parse proto descriptor".to_string())?;
    let mut pool = Pool::default();
    for file in set.file {
      pool.build_file(file)?;
    }
    if c.convert_grpc_status {
      if !pool.has_symbol("google.protobuf.Any") {
        pool.build_file(any_file())?;
      }
      if !pool.has_symbol("google.rpc.Status") {
        pool.build_file(status_file())?;
      }
    }
    let system_params: HashSet<String> = c.ignored_query_parameters.iter().cloned().collect();
    let mut matcher = PathMatcher::default();
    for name in &c.services {
      let Some(methods) = pool.service(name) else {
        return Err(format!(
          "transcoding_filter: Could not find '{name}' in the proto descriptor"
        ));
      };
      for method in methods {
        let rule = match &method.http {
          Some(rule) => rule.clone(),
          None if c.auto_mapping => {
            let mut rule = HttpRule::default();
            rule.pattern = Some(Pattern::Post(format!(
              "/{}/{}",
              method.service, method.name
            )));
            rule.body = "*".to_string();
            rule
          },
          None => HttpRule::default(),
        };
        let cannot_register = |e: String| {
          format!(
            "transcoding_filter: Cannot register '{}': {e}",
            method.full_name
          )
        };
        let (request_body_field_path, request_type_is_http_body) =
          resolve_body(&pool, method.input, &rule.body).map_err(cannot_register)?;
        let (response_body_field_path, response_type_is_http_body) =
          resolve_body(&pool, method.output, &rule.response_body).map_err(cannot_register)?;
        if !response_body_field_path.is_empty() && !response_type_is_http_body {
          return Err(cannot_register(format!(
            "Setting \"response_body\" is not supported yet for non-HttpBody fields: {}",
            method.full_name
          )));
        }
        let info = Arc::new(MethodInfo {
          method: method.clone(),
          request_body_field_path,
          request_type_is_http_body,
          response_body_field_path,
          response_type_is_http_body,
        });
        if !register(&mut matcher, &rule, &system_params, &info) {
          return Err(format!(
            "transcoding_filter: Cannot register '{}' to path matcher",
            method.full_name
          ));
        }
      }
    }
    matcher.unescape = match c.url_unescape_spec {
      1 => Unescape::AllExceptSlash,
      2 => Unescape::All,
      _ => Unescape::AllExceptReserved,
    };
    matcher.unescape_plus = c.query_param_unescape_plus;
    matcher.match_unregistered_verb = c.match_unregistered_custom_verb;
    config.pool = Arc::new(pool);
    config.matcher = matcher;
    Ok(config)
  }

  /// `createTranscoder`: the method of the request and its translators, or the gRPC code and
  /// message of why there is none.
  fn create(&self, h: &HeaderMap) -> Result<Transcoder, (u64, String)> {
    let method = String::from_utf8_lossy(h.get(b":method").unwrap_or_default()).into_owned();
    let full = String::from_utf8_lossy(h.get(b":path").unwrap_or_default()).into_owned();
    let (path, args) = full.split_once('?').unwrap_or((&full, ""));
    let Some(matched) = self.matcher.lookup(&method, path, args) else {
      return Err((5, format!("Could not resolve {path} to a method.")));
    };
    let info = matched.method.clone();
    let mut bindings = Vec::new();
    let mut unknown: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for b in matched.bindings {
      let resolved = match resolve_field_path(&self.pool, info.method.input, &b.field_path) {
        Ok(resolved) => resolved,
        Err(e) => {
          if self.capture_unknown_query_parameters {
            unknown
              .entry(b.field_path.join("."))
              .or_default()
              .push(b.value);
            continue;
          }
          if self.ignore_unknown_query_parameters {
            continue;
          }
          return Err((3, e));
        },
      };
      let body = &info.request_body_field_path;
      let inside_http_body = info.request_type_is_http_body
        && resolved.len() >= body.len()
        && resolved.iter().zip(body).all(|(a, b)| a.number == b.number);
      if !inside_http_body {
        bindings.push(Bound {
          path: resolved,
          value: b.value,
        });
      }
    }
    let request_info = RequestInfo {
      message_type: info.method.input,
      body: matched.body.to_string(),
      bindings,
      reject_collisions: self.reject_collisions,
      case_insensitive_enums: self.case_insensitive_enums,
    };
    let response = ResponseTranslator::new(
      info.method.output,
      info.method.server_streaming,
      self.newline_delimited,
      self.sse,
      self.print,
    );
    let (request, initial, initial_status) = if info.request_type_is_http_body {
      let (initial, status) = request::bindings_message(self.pool.clone(), request_info);
      (None, initial, status)
    } else {
      let streaming = info.method.client_streaming;
      (
        Some(JsonRequestTranslator::new(
          self.pool.clone(),
          request_info,
          streaming,
        )),
        Vec::new(),
        None,
      )
    };
    Ok(Transcoder {
      info,
      request,
      initial,
      initial_status,
      response,
      unknown: encode_unknown(&unknown),
    })
  }
}

/// `UnknownQueryParams`, its keys in order.
fn encode_unknown(params: &BTreeMap<String, Vec<String>>) -> Vec<u8> {
  let mut out = Vec::new();
  for (key, values) in params {
    let mut v = Vec::new();
    for value in values {
      put_bytes(&mut v, 1, value.as_bytes());
    }
    let mut entry = Vec::new();
    put_bytes(&mut entry, 1, key.as_bytes());
    put_bytes(&mut entry, 2, &v);
    put_bytes(&mut out, 1, &entry);
  }
  out
}

/// `HttpBodyUtils::appendHttpBodyEnvelope`: the `HttpBody` at the body's path, up to its data.
fn http_body_envelope(
  path: &[Field],
  content_type: &[u8],
  content_length: usize,
  unknown: &[u8],
) -> Vec<u8> {
  let mut envelope = Vec::new();
  if !content_type.is_empty() {
    put_bytes(&mut envelope, 1, content_type);
  }
  if !unknown.is_empty() {
    let mut any = Vec::new();
    put_bytes(&mut any, 1, UNKNOWN_QUERY_PARAMS.as_bytes());
    put_bytes(&mut any, 2, unknown);
    put_bytes(&mut envelope, 3, &any);
  }
  put_tag(&mut envelope, 2, 2);
  put_varint(&mut envelope, content_length as u64);
  for field in path.iter().rev() {
    let mut outer = Vec::new();
    put_tag(&mut outer, field.number, 2);
    put_varint(&mut outer, (envelope.len() + content_length) as u64);
    outer.append(&mut envelope);
    envelope = outer;
  }
  envelope
}

/// `Grpc::Utility::grpcToHttpStatus`.
fn grpc_to_http(code: u64) -> u32 {
  match code {
    0 => 200,
    1 => 499,
    3 | 9 | 11 => 400,
    4 => 504,
    5 => 404,
    6 | 10 => 409,
    7 => 403,
    8 => 429,
    12 => 501,
    14 => 503,
    16 => 401,
    _ => 500,
  }
}

/// `MessageUtil::codeEnumToString` of the codes the filter fails with.
fn code_name(code: u64) -> &'static str {
  match code {
    3 => "INVALID_ARGUMENT",
    5 => "NOT_FOUND",
    13 => "INTERNAL",
    _ => "UNKNOWN",
  }
}

/// `Grpc::Common::getGrpcStatus` with user-defined codes allowed.
fn grpc_status(h: &HeaderMap) -> Option<u64> {
  let v = h.get(b"grpc-status").filter(|v| !v.is_empty())?;
  let parsed = std::str::from_utf8(v)
    .ok()
    .map(|s| s.trim_matches(|c: char| c.is_ascii_whitespace()))
    .and_then(|s| s.strip_prefix('+').unwrap_or(s).parse::<u64>().ok());
  Some(parsed.unwrap_or(INVALID_CODE))
}

/// `Grpc::Common::getGrpcStatusDetailsBin`: the `google.rpc.Status` the header has, as bytes.
fn status_details(h: &HeaderMap) -> Option<Vec<u8>> {
  use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
  use base64::engine::DecodePaddingMode;
  use base64::Engine;
  let value = h.get(b"grpc-status-details-bin")?;
  let engine = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
  );
  let decoded = engine.decode(value).ok().filter(|d| !d.is_empty())?;
  envoy_types::pb::google::rpc::Status::decode(decoded.as_slice()).ok()?;
  Some(decoded)
}

/// Envoy's `Grpc::Decoder`: gRPC frames from chunks, a frame cut short kept for the next.
#[derive(Default)]
struct FrameDecoder {
  /// 0 for the flags, 1 to 4 for the bytes of the length, 5 for the data.
  state: u8,
  length: [u8; 4],
  remaining: usize,
  frame: Vec<u8>,
}

impl FrameDecoder {
  /// The messages of the frames the chunk ends, and false if a frame has flags other than the
  /// compressed one, where decoding stops.
  fn decode(&mut self, mut data: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new();
    while let Some(&c) = data.first() {
      match self.state {
        0 => {
          if c & !1 != 0 {
            return (out, false);
          }
          self.state = 1;
          data = &data[1 ..];
        },
        1 ..= 3 => {
          self.length[usize::from(self.state) - 1] = c;
          self.state += 1;
          data = &data[1 ..];
        },
        4 => {
          self.length[3] = c;
          self.remaining = u32::from_be_bytes(self.length) as usize;
          data = &data[1 ..];
          if self.remaining == 0 {
            out.push(Vec::new());
            self.state = 0;
          } else {
            self.state = 5;
          }
        },
        _ => {
          let n = self.remaining.min(data.len());
          self.frame.extend_from_slice(&data[.. n]);
          data = &data[n ..];
          self.remaining -= n;
          if self.remaining == 0 {
            out.push(std::mem::take(&mut self.frame));
            self.state = 0;
          }
        },
      }
    }
    (out, true)
  }
}

/// The translators of one request and its response.
struct Transcoder {
  info: Arc<MethodInfo>,
  /// The translator of a JSON request.
  request: Option<JsonRequestTranslator>,
  /// The bindings of an `HttpBody` request, as the message its body is added to.
  initial: Vec<u8>,
  initial_status: Option<String>,
  response: ResponseTranslator,
  unknown: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Stats {
  request_buffer_bytes: Gauge,
  response_buffer_bytes: Gauge,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = GrpcJsonTranscoder::decode(config).map_err(|e| e.to_string())?;
  let config = Arc::new(Config::new(&c)?);
  Ok(Box::new(Factory {
    config,
    stats: Stats {
      request_buffer_bytes: ctx.gauge("transcoder_request_buffer_bytes"),
      response_buffer_bytes: ctx.gauge("transcoder_response_buffer_bytes"),
    },
  }))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = GrpcJsonTranscoder::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Config::new(&c)?))
}

struct Factory {
  config: Arc<Config>,
  stats: Stats,
}

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.config.clone(),
      stats: self.stats,
      per_route: None,
      transcoder: None,
      error: false,
      content_type: Vec::new(),
      request_data: Vec::new(),
      first_request_sent: false,
      response_data: Vec::new(),
      frames: FrameDecoder::default(),
      has_body: false,
      http_body_response_headers_set: false,
    })
  }
}

/// `JsonTranscoderFilter`.
struct Filter {
  config: Arc<Config>,
  stats: Stats,
  per_route: Option<Arc<Config>>,
  transcoder: Option<Transcoder>,
  error: bool,
  content_type: Vec<u8>,
  /// The body of an `HttpBody` request not yet sent.
  request_data: Vec<u8>,
  first_request_sent: bool,
  /// The JSON of a unary response, until its end.
  response_data: Vec<u8>,
  /// The gRPC frames of an `HttpBody` response.
  frames: FrameDecoder,
  has_body: bool,
  http_body_response_headers_set: bool,
}

fn take_body(cb: &mut dyn FilterCallbacks, kind: BodyKind) -> Vec<u8> {
  cb.body_mut(kind).map(std::mem::take).unwrap_or_default()
}

fn put_body(cb: &mut dyn FilterCallbacks, kind: BodyKind, data: Vec<u8>) {
  if let Some(b) = cb.body_mut(kind) {
    *b = data;
  }
}

impl Filter {
  fn config(&self) -> &Config {
    self.per_route.as_deref().unwrap_or(&self.config)
  }

  fn info(&self) -> Option<Arc<MethodInfo>> {
    self.transcoder.as_ref().map(|t| t.info.clone())
  }

  fn reject_request(&mut self, cb: &mut dyn FilterCallbacks, details: &str, message: Vec<u8>) {
    self.error = true;
    cb.send_local_reply(LocalReply {
      status: 400,
      body: message,
      details: format!("{details}{{INVALID_ARGUMENT}}"),
      ..Default::default()
    });
  }

  /// `checkAndRejectIfRequestTranscoderFailed`.
  fn request_failed(&mut self, cb: &mut dyn FilterCallbacks, details: &str) -> bool {
    let status = match &self.transcoder {
      Some(Transcoder {
        request: Some(r), ..
      }) => r.status().map(<[u8]>::to_vec),
      Some(t) => t.initial_status.clone().map(String::into_bytes),
      None => None,
    };
    match status {
      Some(e) => {
        self.reject_request(cb, details, e);
        true
      },
      None => false,
    }
  }

  /// `checkAndRejectIfResponseTranscoderFailed`.
  fn response_failed(&mut self, cb: &mut dyn FilterCallbacks) -> bool {
    let Some((code, message)) = self
      .transcoder
      .as_ref()
      .and_then(|t| t.response.status.clone())
    else {
      return false;
    };
    self.error = true;
    cb.send_local_reply(LocalReply {
      status: 502,
      body: message.into_bytes(),
      details: format!("{FAILURE}{{{code}}}"),
      ..Default::default()
    });
    true
  }

  fn decoder_limit_reached(&mut self, cb: &mut dyn FilterCallbacks, len: usize) -> bool {
    let max = self
      .config()
      .max_request_body_size
      .unwrap_or_else(|| cb.buffer_limit());
    if len as u64 <= max {
      return false;
    }
    self.error = true;
    cb.send_local_reply(LocalReply {
      status: 413,
      body: b"Request rejected because the transcoder's internal buffer size exceeds the configured limit."
        .to_vec(),
      details: format!("{FAILURE}{{request_buffer_size_limit_reached}}"),
      ..Default::default()
    });
    true
  }

  fn encoder_limit_reached(&mut self, cb: &mut dyn FilterCallbacks, len: usize) -> bool {
    let max = self
      .config()
      .max_response_body_size
      .unwrap_or_else(|| cb.buffer_limit());
    if len as u64 <= max {
      return false;
    }
    self.error = true;
    cb.send_local_reply(LocalReply {
      status: 500,
      body: b"Response not transcoded because the transcoder's internal buffer size exceeds the configured limit."
        .to_vec(),
      details: format!("{FAILURE}{{response_buffer_size_limit_reached}}"),
      ..Default::default()
    });
    true
  }

  /// `maybeSendHttpBodyRequestMessage`: the message of the body so far, added to `out` or, with
  /// none, to the buffered request.
  fn send_http_body_message(&mut self, cb: &mut dyn FilterCallbacks, out: Option<&mut Vec<u8>>) {
    if self.first_request_sent && self.request_data.is_empty() {
      return;
    }
    let Some(t) = &mut self.transcoder else {
      return;
    };
    let mut payload = std::mem::take(&mut t.initial);
    self.stats.request_buffer_bytes.sub(payload.len() as u64);
    let content_type = std::mem::take(&mut self.content_type);
    payload.extend_from_slice(&http_body_envelope(
      &t.info.request_body_field_path,
      &content_type,
      self.request_data.len(),
      &t.unknown,
    ));
    self
      .stats
      .request_buffer_bytes
      .sub(self.request_data.len() as u64);
    payload.append(&mut self.request_data);
    let framed = request::frame(&payload);
    match out {
      Some(out) => out.extend_from_slice(&framed),
      None => {
        cb.append_body(BodyKind::BufferedRequest, &framed);
      },
    }
    self.first_request_sent = true;
  }

  /// Reads the request translation's output: `readToBuffer` with the gauge kept.
  fn read_request(&mut self) -> Vec<u8> {
    let Some(r) = self.transcoder.as_mut().and_then(|t| t.request.as_mut()) else {
      return Vec::new();
    };
    let before = r.stored();
    let out = r.translate();
    self
      .stats
      .request_buffer_bytes
      .sub((before - r.stored()) as u64);
    out
  }

  /// Reads the response translation's output into `response_data`.
  fn read_response(&mut self) {
    let pool = self.config().pool.clone();
    let Some(t) = &mut self.transcoder else {
      return;
    };
    let before = t.response.stored();
    let out = t.response.translate(&pool);
    self.stats.response_buffer_bytes.add(out.len() as u64);
    self
      .stats
      .response_buffer_bytes
      .sub((before - t.response.stored()) as u64);
    self.response_data.extend_from_slice(&out);
  }

  /// `buildResponseFromHttpBodyOutput`: whether a frame was read. The chunk is drained unless
  /// its frames did not decode.
  fn http_body_output(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    data: Vec<u8>,
    info: &MethodInfo,
  ) -> bool {
    let (messages, decoded) = self.frames.decode(&data);
    let mut out = if decoded { Vec::new() } else { data };
    let processed = self.http_body_frames(cb, &messages, info, &mut out);
    put_body(cb, BodyKind::ReceivedResponse, out);
    processed
  }

  fn http_body_frames(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    messages: &[Vec<u8>],
    info: &MethodInfo,
    out: &mut Vec<u8>,
  ) -> bool {
    if messages.is_empty() {
      return false;
    }
    let path: Vec<u32> = info
      .response_body_field_path
      .iter()
      .map(|f| f.number)
      .collect();
    for message in messages.iter().filter(|m| !m.is_empty()) {
      let Some((content_type, body)) = response::http_body(message, &path) else {
        cb.reset_stream();
        return true;
      };
      out.extend_from_slice(&body);
      if !info.method.server_streaming {
        if let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) {
          h.set_in_place(b"content-type", &content_type);
          h.set_in_place_num(b"content-length", body.len() as u64);
        }
        return true;
      }
      if !self.http_body_response_headers_set {
        if let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) {
          h.set_in_place(b"content-type", &content_type);
        }
        self.http_body_response_headers_set = true;
      }
    }
    true
  }

  /// `maybeConvertGrpcStatus`.
  fn convert_grpc_status(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    status: u64,
    kind: HeaderKind,
  ) -> bool {
    let config = self
      .per_route
      .clone()
      .unwrap_or_else(|| self.config.clone());
    if !config.convert_grpc_status || self.has_body || status == 0 || status == INVALID_CODE {
      return false;
    }
    let Some(h) = cb.headers(kind) else {
      return false;
    };
    let details = status_details(h).unwrap_or_else(|| {
      let mut s = Vec::new();
      let code = status as i32;
      if code != 0 {
        put_tag(&mut s, 1, 0);
        put_varint(&mut s, i64::from(code) as u64);
      }
      if let Some(m) = h.get(b"grpc-message") {
        let message = crate::format::percent_decode(m);
        if !message.is_empty() {
          put_bytes(&mut s, 2, &message);
        }
      }
      s
    });
    let Some(ty) = config.pool.message_named("google.rpc.Status") else {
      return false;
    };
    let Ok(json) = response::binary_to_json(&config.pool, ty, &details, config.print) else {
      return false;
    };
    let trailers_only = kind == HeaderKind::ResponseHeaders;
    let http2 = cb.stream_info().is_some_and(|i| i.http2);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return false;
    };
    h.set_in_place_num(b":status", grpc_to_http(status));
    if trailers_only {
      h.remove(b"grpc-status");
      h.remove(b"grpc-message");
      h.remove(b"grpc-status-details-bin");
    }
    if !http2 {
      h.remove(b"trailer");
    }
    h.set_in_place(b"content-type", b"application/json");
    h.set_in_place_num(b"content-length", json.len() as u64);
    cb.append_body(BodyKind::BufferedResponse, json.as_bytes());
    true
  }

  /// `doTrailers`, of the trailers or of the headers of a trailers-only response.
  fn do_trailers(&mut self, cb: &mut dyn FilterCallbacks, kind: HeaderKind) {
    if self.error || self.config().disabled {
      return;
    }
    let Some(info) = self.info() else {
      return;
    };
    if let Some(t) = &mut self.transcoder {
      t.response.finish();
    }
    let status = cb.headers(kind).and_then(grpc_status);
    if let Some(s) = status {
      if self.convert_grpc_status(cb, s, kind) {
        return;
      }
    }
    if !info.response_type_is_http_body {
      self.read_response();
      if self.response_failed(cb) {
        return;
      }
      if !self.response_data.is_empty() {
        let data = std::mem::take(&mut self.response_data);
        cb.append_body(BodyKind::BufferedResponse, &data);
      }
    }
    let trailers_only = kind == HeaderKind::ResponseHeaders;
    if info.method.server_streaming && !trailers_only {
      return;
    }
    let message = cb
      .headers(kind)
      .and_then(|h| h.get(b"grpc-message"))
      .map(<[u8]>::to_vec);
    let http2 = cb.stream_info().is_some_and(|i| i.http2);
    let buffered = cb.body(BodyKind::BufferedResponse).map_or(0, <[u8]>::len);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return;
    };
    match status {
      None | Some(INVALID_CODE) => h.set_in_place_num(b":status", 503u32),
      Some(s) => {
        h.set_in_place_num(b":status", grpc_to_http(s));
        if !trailers_only {
          h.set_in_place_num(b"grpc-status", s);
        }
      },
    }
    if !trailers_only {
      if let Some(m) = message {
        h.set_in_place(b"grpc-message", &m);
      }
    }
    if !http2 {
      h.remove(b"trailer");
    }
    if !info.method.server_streaming {
      h.set_in_place_num(b"content-length", buffered as u64);
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.per_route = cb
      .route_config()
      .and_then(|r| r.downcast::<Config>().ok())
      .or_else(|| Some(self.config.clone()));
    let config = self
      .per_route
      .clone()
      .unwrap_or_else(|| self.config.clone());
    if config.disabled {
      return HeadersStatus::Continue;
    }
    let Some(h) = cb.headers(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    if is_grpc_request(h) {
      return HeadersStatus::Continue;
    }
    let content_type = h.get(b"content-type").map(<[u8]>::to_vec);
    let transcoder = match config.create(h) {
      Ok(t) => t,
      Err((code, message)) => {
        if code == 5 && !config.reject_unknown_method {
          return HeadersStatus::Continue;
        }
        if code == 3 && !config.reject_unknown_query_parameters {
          return HeadersStatus::Continue;
        }
        self.error = true;
        cb.send_local_reply(LocalReply {
          status: grpc_to_http(code),
          body: message.into_bytes(),
          details: format!("{EARLY_FAILURE}{{{}}}", code_name(code)),
          ..Default::default()
        });
        return HeadersStatus::StopIteration;
      },
    };
    let info = transcoder.info.clone();
    self
      .stats
      .request_buffer_bytes
      .add(transcoder.initial.len() as u64);
    self.transcoder = Some(transcoder);
    // `maybeExpandBufferLimits`.
    for max in [config.max_request_body_size, config.max_response_body_size]
      .into_iter()
      .flatten()
    {
      if max > cb.buffer_limit() {
        cb.set_buffer_limit(max);
      }
    }
    if info.request_type_is_http_body {
      if let Some(ct) = content_type {
        self.content_type = ct;
      }
      if self.request_failed(cb, FAILURE) {
        return HeadersStatus::StopIteration;
      }
    }
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    h.remove(b"content-length");
    h.set_in_place(b"content-type", b"application/grpc");
    let path = h.get(b":path").unwrap_or_default().to_vec();
    h.set_in_place(b"x-envoy-original-path", &path);
    let method = h.get(b":method").unwrap_or_default().to_vec();
    h.add(b"x-envoy-original-method", &method);
    let grpc_path = format!("/{}/{}", info.method.service, info.method.name);
    h.set_in_place(b":path", grpc_path.as_bytes());
    h.set_in_place(b":method", b"POST");
    h.set_in_place(b"te", b"trailers");
    if !config.match_incoming_request_route {
      cb.clear_route_cache();
    }
    if end_stream && info.request_type_is_http_body {
      self.send_http_body_message(cb, None);
    } else if end_stream {
      if let Some(r) = self.transcoder.as_mut().and_then(|t| t.request.as_mut()) {
        r.finish();
      }
      let data = self.read_request();
      if self.request_failed(cb, EARLY_FAILURE) {
        return HeadersStatus::StopIteration;
      }
      if !data.is_empty() {
        cb.append_body(BodyKind::BufferedRequest, &data);
      }
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(info) = self.info() else {
      return DataStatus::Continue;
    };
    if self.error {
      return DataStatus::Continue;
    }
    let data = take_body(cb, BodyKind::ReceivedRequest);
    if info.request_type_is_http_body {
      self.stats.request_buffer_bytes.add(data.len() as u64);
      self.request_data.extend_from_slice(&data);
      let streaming = info.method.client_streaming;
      if !streaming && self.decoder_limit_reached(cb, self.request_data.len()) {
        return DataStatus::StopIterationNoBuffer;
      }
      let mut out = Vec::new();
      if streaming {
        let mut remaining = std::mem::take(&mut self.request_data);
        while !self.first_request_sent || !remaining.is_empty() {
          let n = remaining.len().min(MAX_STREAMED_PIECE);
          self.request_data = remaining.drain(.. n).collect();
          self.send_http_body_message(cb, Some(&mut out));
        }
      } else if end_stream {
        self.send_http_body_message(cb, Some(&mut out));
      } else {
        return DataStatus::StopIterationAndBuffer;
      }
      put_body(cb, BodyKind::ReceivedRequest, out);
    } else {
      self.stats.request_buffer_bytes.add(data.len() as u64);
      let stored = match self.transcoder.as_mut().and_then(|t| t.request.as_mut()) {
        Some(r) => {
          r.add(&data);
          r.stored()
        },
        None => 0,
      };
      if self.decoder_limit_reached(cb, stored) {
        return DataStatus::StopIterationNoBuffer;
      }
      if end_stream {
        if let Some(r) = self.transcoder.as_mut().and_then(|t| t.request.as_mut()) {
          r.finish();
        }
      }
      let out = self.read_request();
      put_body(cb, BodyKind::ReceivedRequest, out);
    }
    if self.request_failed(cb, FAILURE) {
      return DataStatus::StopIterationNoBuffer;
    }
    DataStatus::Continue
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    let Some(info) = self.info() else {
      return TrailersStatus::Continue;
    };
    if info.request_type_is_http_body {
      self.send_http_body_message(cb, None);
    } else {
      if let Some(r) = self.transcoder.as_mut().and_then(|t| t.request.as_mut()) {
        r.finish();
      }
      let data = self.read_request();
      if !data.is_empty() {
        cb.append_body(BodyKind::BufferedRequest, &data);
      }
    }
    TrailersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if self.error {
      return HeadersStatus::Continue;
    }
    let Some(info) = self.info() else {
      return HeadersStatus::Continue;
    };
    let sse = self.config().sse;
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    if !is_grpc_response(h, end_stream) {
      self.error = true;
      return HeadersStatus::Continue;
    }
    let streaming = info.method.server_streaming;
    let content_type: &[u8] = if streaming && sse {
      b"text/event-stream"
    } else {
      b"application/json"
    };
    if end_stream {
      if streaming {
        h.set_in_place(b"content-type", content_type);
      }
      self.do_trailers(cb, HeaderKind::ResponseHeaders);
      return HeadersStatus::Continue;
    }
    h.set_in_place(b"content-type", content_type);
    if streaming && !info.response_type_is_http_body {
      return HeadersStatus::Continue;
    }
    HeadersStatus::StopIteration
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.error {
      return DataStatus::Continue;
    }
    let Some(info) = self.info() else {
      return DataStatus::Continue;
    };
    self.has_body = true;
    let data = take_body(cb, BodyKind::ReceivedResponse);
    if info.response_type_is_http_body {
      let processed = self.http_body_output(cb, data, &info);
      if !info.method.server_streaming {
        return DataStatus::StopIterationAndBuffer;
      }
      if !self.http_body_response_headers_set && !processed {
        return DataStatus::StopIterationAndBuffer;
      }
      return DataStatus::Continue;
    }
    self.stats.response_buffer_bytes.add(data.len() as u64);
    let stored = match &mut self.transcoder {
      Some(t) => {
        t.response.add(&data);
        t.response.stored()
      },
      None => 0,
    };
    if self.encoder_limit_reached(cb, stored + self.response_data.len()) {
      return DataStatus::StopIterationNoBuffer;
    }
    if end_stream {
      if let Some(t) = &mut self.transcoder {
        t.response.finish();
      }
    }
    self.read_response();
    if self.response_failed(cb) {
      return DataStatus::StopIterationNoBuffer;
    }
    if !info.method.server_streaming && !end_stream {
      return DataStatus::StopIterationNoBuffer;
    }
    let out = std::mem::take(&mut self.response_data);
    put_body(cb, BodyKind::ReceivedResponse, out);
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.do_trailers(cb, HeaderKind::ResponseTrailers);
    TrailersStatus::Continue
  }

  fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {
    let request = self.request_data.len()
      + self
        .transcoder
        .as_ref()
        .and_then(|t| t.request.as_ref())
        .map_or(0, JsonRequestTranslator::stored);
    self.stats.request_buffer_bytes.sub(request as u64);
    let response =
      self.response_data.len() + self.transcoder.as_ref().map_or(0, |t| t.response.stored());
    self.stats.response_buffer_bytes.sub(response as u64);
  }
}

/// What the fuzz targets of `hcm/fuzz` drive: requests and responses of the compat suite's
/// `hcmv2.test.Library`, transcoded by each of a few configurations.
#[cfg(fuzzing)]
pub mod fuzzing {
  use super::*;
  use std::sync::LazyLock;

  const LIBRARY: &[u8] = include_bytes!("../../../testing/compat/transcoder/library.pb");

  static CONFIGS: LazyLock<Vec<Config>> = LazyLock::new(|| {
    let base = || {
      let mut c = GrpcJsonTranscoder::default();
      c.services = vec!["hcmv2.test.Library".to_string()];
      c.descriptor_set = Some(DescriptorSet::ProtoDescriptorBin(LIBRARY.to_vec()));
      c.convert_grpc_status = true;
      c
    };
    let plain = base();
    let mut options = base();
    let mut print = api::grpc_json_transcoder::PrintOptions::default();
    print.add_whitespace = true;
    print.always_print_primitive_fields = true;
    print.always_print_enums_as_ints = true;
    print.preserve_proto_field_names = true;
    print.stream_newline_delimited = true;
    options.print_options = Some(print);
    options.auto_mapping = true;
    options.url_unescape_spec = 2;
    options.query_param_unescape_plus = true;
    options.match_unregistered_custom_verb = true;
    options.case_insensitive_enum_parsing = true;
    options.capture_unknown_query_parameters = true;
    let mut sse = base();
    let mut print = api::grpc_json_transcoder::PrintOptions::default();
    print.stream_sse_style_delimited = true;
    sse.print_options = Some(print);
    sse.ignore_unknown_query_parameters = true;
    [plain, options, sse]
      .iter()
      .map(|c| Config::new(c).expect("the fuzzing configurations are valid"))
      .collect()
  });

  const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "PURGE"];

  /// The transcoder `data` asks for, and the rest of it: its first byte picks the configuration
  /// and the method, and the path ends at the first NUL.
  fn transcoder(data: &[u8]) -> Option<(&'static Config, Transcoder, &[u8], u8)> {
    let (&pick, rest) = data.split_first()?;
    let config = &CONFIGS[usize::from(pick) % CONFIGS.len()];
    let method = METHODS[usize::from(pick / 3) % METHODS.len()];
    let (path, rest) = match rest.iter().position(|&b| b == 0) {
      Some(i) => (&rest[.. i], &rest[i + 1 ..]),
      None => (rest, &[][..]),
    };
    let mut h = HeaderMap::default();
    h.add(b":method", method.as_bytes());
    h.add(b":path", path);
    let t = config.create(&h).ok()?;
    Some((config, t, rest, pick))
  }

  /// A request: its body is the rest, in chunks split at each 0xff.
  pub fn request(data: &[u8]) {
    let Some((_, mut t, body, _)) = transcoder(data) else {
      return;
    };
    if t.info.request_type_is_http_body {
      let _ = http_body_envelope(
        &t.info.request_body_field_path,
        body,
        body.len(),
        &t.unknown,
      );
      return;
    }
    let Some(r) = t.request.as_mut() else {
      return;
    };
    for chunk in body.split(|&b| b == 0xff) {
      r.add(chunk);
      let _ = r.translate();
      if r.status().is_some() {
        return;
      }
    }
    r.finish();
    let _ = r.translate();
  }

  /// The response to a request: the gRPC frames of the rest, in chunks split at each 0xfe.
  pub fn response(data: &[u8]) {
    let Some((config, mut t, frames, pick)) = transcoder(data) else {
      return;
    };
    let mut decoder = FrameDecoder::default();
    for chunk in frames.split(|&b| b == 0xfe) {
      if t.info.response_type_is_http_body {
        let path: Vec<u32> = t
          .info
          .response_body_field_path
          .iter()
          .map(|f| f.number)
          .collect();
        for message in decoder.decode(chunk).0 {
          let _ = response::http_body(&message, &path);
        }
        continue;
      }
      t.response.add(chunk);
      let _ = t.response.translate(&config.pool);
    }
    if pick & 0x80 != 0 {
      t.response.finish();
      let _ = t.response.translate(&config.pool);
    }
  }
}
