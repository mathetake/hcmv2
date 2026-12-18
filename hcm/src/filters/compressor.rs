//! Envoy's compressor filter (`envoy.filters.http.compressor`): compresses the body of a response
//! with its library's encoding if the request accepts it, and that of a request if so
//! configured, as the body comes. The compressor filters of a stream settle among them on the one
//! whose encoding the request's `accept-encoding` asks for most.

mod library;

use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  FilterCallbacks,
  FilterState,
  HeaderKind,
  HeaderMap,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use crate::metrics::Counter;
use crate::router::matcher::StringMatcher;
use crate::router::RouteConfig;
use crate::runtime;
use crate::upgrade::is_upgrade;
use envoy_types::pb::envoy::config::core::v3::{RuntimeFeatureFlag, TypedExtensionConfig};
use envoy_types::pb::envoy::extensions::filters::http::compressor::v3 as proto;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
use library::{Compressor, Library};
use prost::Message;
use proto::compressor::CommonDirectionConfig;
use proto::compressor_per_route::Override;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.CompressorPerRoute";

/// The filter state key of the stream's compressor filters, as Envoy names it.
const REGISTRY: &str = "compressors";
/// The filter state key of the encoding the stream's compressor filters settled on.
const DECISION: &str = "encoding_decision";

const DEFAULT_MIN_CONTENT_LENGTH: u64 = 30;
/// The content types that are compressed unless the configuration names its own.
const DEFAULT_CONTENT_TYPES: [&str; 20] = [
  "text/html",
  "text/plain",
  "text/css",
  "application/javascript",
  "application/x-javascript",
  "text/javascript",
  "text/x-javascript",
  "text/ecmascript",
  "text/js",
  "text/jscript",
  "text/x-js",
  "application/ecmascript",
  "application/x-json",
  "application/xml",
  "application/json",
  "image/svg+xml",
  "text/xml",
  "application/xhtml+xml",
  "application/grpc-web",
  "application/grpc-web+proto",
];

const STATUS_HEADER: &[u8] = b"x-envoy-compression-status";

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

/// A validation error as Envoy reports it.
fn failed(cause: String) -> String {
  format!("Proto constraint validation failed ({cause})")
}

/// `StringUtil::trim`.
fn trim(mut v: &[u8]) -> &[u8] {
  const WHITESPACE: &[u8] = b" \t\x0c\x0b\n\r";
  while let [first, rest @ ..] = v {
    if !WHITESPACE.contains(first) {
      break;
    }
    v = rest;
  }
  while let [rest @ .., last] = v {
    if !WHITESPACE.contains(last) {
      break;
    }
    v = rest;
  }
  v
}

/// `StringUtil::cropRight`: what comes before the first `delimiter`.
fn crop_right(v: &[u8], delimiter: u8) -> &[u8] {
  v.split(|b| *b == delimiter).next().unwrap_or_default()
}

/// `StringUtil::cropLeft`, if it crops: what comes after the first `delimiter`.
fn crop_left(v: &[u8], delimiter: u8) -> Option<&[u8]> {
  let at = v.iter().position(|b| *b == delimiter)?;
  Some(&v[at + 1 ..])
}

/// `absl::SimpleAtoi` to an unsigned number.
fn number(v: &[u8]) -> Option<u64> {
  std::str::from_utf8(trim(v)).ok()?.parse().ok()
}

/// `absl::SimpleAtof`: a decimal number, an infinity or a NaN, with a sign if any.
fn float(v: &[u8]) -> Option<f32> {
  std::str::from_utf8(trim(v)).ok()?.parse().ok()
}

/// The stats of either direction.
#[derive(Debug, Clone, Copy, Default)]
struct DirectionStats {
  compressed: Counter,
  not_compressed: Counter,
  total_uncompressed_bytes: Counter,
  total_compressed_bytes: Counter,
  content_length_too_small: Counter,
}

impl DirectionStats {
  fn new(ctx: &FactoryContext, prefix: &str) -> Self {
    let counter = |name: &str| ctx.counter(&format!("{prefix}{name}"));
    Self {
      compressed: counter("compressed"),
      not_compressed: counter("not_compressed"),
      total_uncompressed_bytes: counter("total_uncompressed_bytes"),
      total_compressed_bytes: counter("total_compressed_bytes"),
      content_length_too_small: counter("content_length_too_small"),
    }
  }
}

/// The stats of responses only.
#[derive(Debug, Clone, Copy, Default)]
struct ResponseStats {
  no_accept_header: Counter,
  header_identity: Counter,
  header_compressor_used: Counter,
  header_compressor_overshadowed: Counter,
  header_wildcard: Counter,
  header_not_valid: Counter,
  not_compressed_etag: Counter,
}

impl ResponseStats {
  fn new(ctx: &FactoryContext, prefix: &str) -> Self {
    let counter = |name: &str| ctx.counter(&format!("{prefix}{name}"));
    Self {
      no_accept_header: counter("no_accept_header"),
      header_identity: counter("header_identity"),
      header_compressor_used: counter("header_compressor_used"),
      header_compressor_overshadowed: counter("header_compressor_overshadowed"),
      header_wildcard: counter("header_wildcard"),
      header_not_valid: counter("header_not_valid"),
      not_compressed_etag: counter("not_compressed_etag"),
    }
  }
}

/// `CompressorFilterConfig::DirectionConfig`.
#[derive(Debug)]
struct Direction {
  /// The configuration has the direction's own message.
  set: bool,
  /// The runtime key and default of `enabled`, without which the direction is enabled.
  enabled: Option<(String, bool)>,
  min_content_length: u64,
  content_types: Vec<StringMatcher>,
  stats: DirectionStats,
}

impl Direction {
  fn new(
    common: Option<&CommonDirectionConfig>,
    set: bool,
    stats: DirectionStats,
  ) -> Result<Self, String> {
    let enabled = common.and_then(|c| c.enabled.as_ref()).map(|f| {
      runtime::declare_boolean(&f.runtime_key);
      (
        f.runtime_key.clone(),
        f.default_value.is_none_or(|v| v.value),
      )
    });
    let min_content_length = common
      .and_then(|c| c.min_content_length)
      .map(|v| u64::from(v.value))
      .filter(|v| *v > 0)
      .unwrap_or(DEFAULT_MIN_CONTENT_LENGTH);
    let exact = |content_type: &&str| {
      StringMatcher::new(&crate::with(|m: &mut StringMatcherProto| {
        m.match_pattern = Some(MatchPattern::Exact(content_type.to_string()));
        m.ignore_case = true;
      }))
    };
    let content_types: Result<Vec<_>, String> = match common.map(|c| &c.content_type_matcher[..]) {
      Some(matchers) if !matchers.is_empty() => matchers.iter().map(StringMatcher::new).collect(),
      _ => DEFAULT_CONTENT_TYPES.iter().map(exact).collect(),
    };
    Ok(Self {
      set,
      enabled,
      min_content_length,
      content_types: content_types?,
      stats,
    })
  }

  /// `compression_enabled_.enabled()`.
  fn runtime_enabled(&self) -> bool {
    self
      .enabled
      .as_ref()
      .is_none_or(|(key, default)| runtime::boolean(key, *default))
  }

  /// `isMinimumContentLength`, which counts a `content-length` that is too small.
  fn is_minimum_content_length(&self, h: &HeaderMap) -> bool {
    let Some(length) = h.get(b"content-length") else {
      return true;
    };
    let enough = number(length).is_some_and(|n| n >= self.min_content_length);
    if !enough {
      self.stats.content_length_too_small.inc();
    }
    enough
  }

  /// `isContentTypeAllowed`.
  fn is_content_type_allowed(&self, content_type: Option<&[u8]>) -> bool {
    let Some(content_type) = content_type.filter(|_| !self.content_types.is_empty()) else {
      return true;
    };
    let value = trim(crop_right(content_type, b';'));
    self.content_types.iter().any(|m| m.matches(value))
  }
}

/// `CompressorFilterConfig`.
#[derive(Debug)]
pub struct Config {
  library: Library,
  request: Direction,
  response: Direction,
  disable_on_etag_header: bool,
  weaken_etag_on_compress: bool,
  remove_accept_encoding_header: bool,
  status_header_enabled: bool,
  uncompressible_response_codes: Vec<u32>,
  response_stats: ResponseStats,
  choose_first: bool,
}

/// The constraints of a `RuntimeFeatureFlag`.
fn validate_flag(flag: &RuntimeFeatureFlag) -> Result<(), String> {
  const M: &str = "RuntimeFeatureFlag";
  if flag.default_value.is_none() {
    return Err(invalid(M, "DefaultValue", "value is required"));
  }
  if flag.runtime_key.is_empty() {
    let reason = "value length must be at least 1 characters";
    return Err(invalid(M, "RuntimeKey", reason));
  }
  Ok(())
}

/// The constraints of a `CommonDirectionConfig`, as the cause of its message's failure.
fn validate_common(message: &str, common: Option<&CommonDirectionConfig>) -> Result<(), String> {
  let Some(flag) = common.and_then(|c| c.enabled.as_ref()) else {
    return Ok(());
  };
  validate_flag(flag).map_err(|cause| {
    let cause = embedded("CommonDirectionConfig", "Enabled", cause);
    embedded(message, "CommonConfig", cause)
  })
}

/// The constraints of a `TypedExtensionConfig`.
fn validate_library(library: &TypedExtensionConfig) -> Result<(), String> {
  const M: &str = "TypedExtensionConfig";
  if library.name.is_empty() {
    let reason = "value length must be at least 1 characters";
    return Err(invalid(M, "Name", reason));
  }
  if library.typed_config.is_none() {
    return Err(invalid(M, "TypedConfig", "value is required"));
  }
  Ok(())
}

/// The constraints of the filter's configuration, and its library.
fn validate(c: &proto::Compressor) -> Result<&TypedExtensionConfig, String> {
  const M: &str = "Compressor";
  let Some(library) = &c.compressor_library else {
    return Err(invalid(M, "CompressorLibrary", "value is required"));
  };
  validate_library(library).map_err(|cause| embedded(M, "CompressorLibrary", cause))?;
  if let Some(request) = &c.request_direction_config {
    validate_common("RequestDirectionConfig", request.common_config.as_ref())
      .map_err(|cause| embedded(M, "RequestDirectionConfig", cause))?;
  }
  if let Some(response) = &c.response_direction_config {
    const R: &str = "ResponseDirectionConfig";
    let codes = &response.uncompressible_response_codes;
    let code = codes.iter().enumerate().find_map(|(i, code)| {
      let field = format!("UncompressibleResponseCodes[{i}]");
      if codes[.. i].contains(code) {
        Some(invalid(
          R,
          &field,
          "repeated value must contain unique items",
        ))
      } else if !(200 .. 600).contains(code) {
        Some(invalid(R, &field, "value must be inside range [200, 600)"))
      } else {
        None
      }
    });
    validate_common(R, response.common_config.as_ref())
      .and(code.map_or(Ok(()), Err))
      .map_err(|cause| embedded(M, "ResponseDirectionConfig", cause))?;
  }
  Ok(library)
}

impl Config {
  fn new(ctx: &FactoryContext, c: &proto::Compressor) -> Result<Self, String> {
    crate::deprecated::compressor(c)?;
    let library_config = validate(c).map_err(failed)?;
    let library = Library::new(library_config, false)?;
    // The stats of responses are under `response.` only if the configuration has their message,
    // but for those of responses alone, which never are.
    let prefix = format!(
      "compressor.{}.{}",
      library_config.name,
      library.stats_prefix()
    );
    let response = c.response_direction_config.as_ref();
    let response_prefix = match response {
      Some(_) => format!("{prefix}response."),
      None => prefix.clone(),
    };
    let request = c.request_direction_config.as_ref();
    Ok(Self {
      library,
      request: Direction::new(
        request.and_then(|r| r.common_config.as_ref()),
        request.is_some(),
        DirectionStats::new(ctx, &format!("{prefix}request.")),
      )?,
      response: Direction::new(
        response.and_then(|r| r.common_config.as_ref()),
        response.is_some(),
        DirectionStats::new(ctx, &response_prefix),
      )?,
      disable_on_etag_header: response.is_some_and(|r| r.disable_on_etag_header),
      weaken_etag_on_compress: response.is_some_and(|r| r.weaken_etag_on_compress),
      remove_accept_encoding_header: response.is_some_and(|r| r.remove_accept_encoding_header),
      status_header_enabled: response.is_some_and(|r| r.status_header_enabled),
      uncompressible_response_codes: response
        .map(|r| r.uncompressible_response_codes.clone())
        .unwrap_or_default(),
      response_stats: ResponseStats::new(ctx, &prefix),
      choose_first: c.choose_first,
    })
  }

  /// `isResponseCodeCompressible`.
  fn is_response_code_compressible(&self, h: &HeaderMap) -> bool {
    if self.uncompressible_response_codes.is_empty() {
      return true;
    }
    match h.get(b":status").and_then(number) {
      Some(code) => !self
        .uncompressible_response_codes
        .iter()
        .any(|c| u64::from(*c) == code),
      None => true,
    }
  }

  /// `isEtagAllowed`: weakening the ETag takes precedence over not compressing for it.
  fn is_etag_allowed(&self, h: &HeaderMap) -> bool {
    self.weaken_etag_on_compress || !(self.disable_on_etag_header && h.contains(b"etag"))
  }
}

/// `CompressorPerRouteFilterConfig`.
#[derive(Debug)]
struct PerRoute {
  response_enabled: Option<bool>,
  remove_accept_encoding_header: Option<bool>,
  library: Option<Library>,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::Compressor::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config::new(ctx, &c)?))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  const M: &str = "CompressorPerRoute";
  let c = proto::CompressorPerRoute::decode(config).map_err(|e| e.to_string())?;
  let overrides = match &c.r#override {
    Some(Override::Disabled(true)) => {
      return Ok(Arc::new(PerRoute {
        response_enabled: Some(false),
        remove_accept_encoding_header: None,
        library: None,
      }))
    },
    Some(Override::Disabled(false)) => {
      return Err(failed(invalid(M, "Disabled", "value must equal true")))
    },
    Some(Override::Overrides(overrides)) => overrides,
    _ => return Err(failed(invalid(M, "Override", "value is required"))),
  };
  let library = match &overrides.compressor_library {
    Some(library) => {
      validate_library(library).map_err(|cause| {
        let cause = embedded("CompressorOverrides", "CompressorLibrary", cause);
        failed(embedded(M, "Overrides", cause))
      })?;
      Some(Library::new(library, true)?)
    },
    None => None,
  };
  // The presence of the response's overrides enables compression, whatever they say.
  let response = overrides.response_direction_config.as_ref();
  Ok(Arc::new(PerRoute {
    response_enabled: response.map(|_| true),
    remove_accept_encoding_header: response
      .and_then(|r| r.remove_accept_encoding_header)
      .map(|v| v.value),
    library,
  }))
}

/// `CompressorRegistry`: the configurations of the stream's compressor filters, in their order.
struct Registry(Vec<Arc<Config>>);

/// How the `accept-encoding` of the request named the encoding its stream's filters settled on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderStat {
  NotValid,
  Identity,
  Wildcard,
  ValidCompressor,
}

/// `EncodingDecision`.
#[derive(Debug, PartialEq, Eq)]
struct Decision {
  encoding: Vec<u8>,
  stat: HeaderStat,
}

impl Decision {
  fn new(encoding: &[u8], stat: HeaderStat) -> Self {
    Self {
      encoding: encoding.to_vec(),
      stat,
    }
  }
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      accept_encoding: None,
      per_route: None,
      request_compressor: None,
      response_compressor: None,
      pending_request: false,
      pending_response: false,
    })
  }

  /// `setDecoderFilterCallbacks`: the filter joins the stream's compressor filters, which need to
  /// know of each other to settle on one encoding.
  fn create_in(&self, state: &mut FilterState) -> Box<dyn HttpFilter> {
    let mut configs = match state.internal::<Registry>(REGISTRY) {
      Some(registry) => registry.0.clone(),
      None => Vec::with_capacity(1),
    };
    configs.push(self.0.clone());
    state.set_internal(REGISTRY, Arc::new(Registry(configs)));
    self.create()
  }
}

struct Filter {
  config: Arc<Config>,
  /// The request's `accept-encoding`, as it was before this filter removed it.
  accept_encoding: Option<Vec<u8>>,
  /// The route's configuration, looked for until there is one.
  per_route: Option<Arc<PerRoute>>,
  request_compressor: Option<Box<dyn Compressor>>,
  response_compressor: Option<Box<dyn Compressor>>,
  /// The request headers are held until the body shows it is not empty.
  pending_request: bool,
  pending_response: bool,
}

/// `compressAndUpdateStats`.
fn compress(
  compressor: &mut dyn Compressor,
  stats: &DirectionStats,
  data: &mut Vec<u8>,
  end_stream: bool,
) {
  stats.total_uncompressed_bytes.add(data.len() as u64);
  compressor.compress(data, end_stream);
  stats.total_compressed_bytes.add(data.len() as u64);
}

/// `hasCacheControlNoTransform`.
fn has_no_transform(h: &HeaderMap) -> bool {
  h.get(b"cache-control").is_some_and(|v| {
    v.split(|b| *b == b',')
      .any(|t| trim(t).eq_ignore_ascii_case(b"no-transform"))
  })
}

/// `isWeakEtag`.
fn is_weak(etag: &[u8]) -> bool {
  matches!(etag, [b'w' | b'W', b'/', ..])
}

/// `insertVaryHeader`. The token is looked for as it is written here.
fn insert_vary(h: &mut HeaderMap) {
  const TOKEN: &[u8] = b"Accept-Encoding";
  match h.get(b"vary") {
    Some(vary) if vary.split(|b| *b == b',').any(|t| trim(t) == TOKEN) => {},
    Some(vary) => {
      let vary = [vary, b", ", TOKEN].concat();
      h.set_in_place(b"vary", &vary);
    },
    None => h.add(b"vary", TOKEN),
  }
}

/// `insertEnvoyCompressionStatusHeader`.
fn insert_status(h: &mut HeaderMap, encoding: &str, status: &str) {
  h.add(STATUS_HEADER, format!("{encoding};{status}").as_bytes());
}

impl Filter {
  /// `initPerRouteConfig`.
  fn init_per_route(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.per_route.is_none() {
      self.per_route = cb.route_config().and_then(|c| c.downcast().ok());
    }
  }

  /// `getCompressorFactory`: the route's library, or else the filter's.
  fn library(&self) -> &Library {
    let route = self.per_route.as_ref().and_then(|r| r.library.as_ref());
    route.unwrap_or(&self.config.library)
  }

  /// `getContentEncoding`.
  fn content_encoding(&self) -> &'static str {
    self.library().content_encoding()
  }

  /// `compressionEnabled` of responses.
  fn response_enabled(&self) -> bool {
    let route = self.per_route.as_ref().and_then(|r| r.response_enabled);
    route.unwrap_or_else(|| self.config.response.runtime_enabled())
  }

  /// `removeAcceptEncodingHeader`.
  fn removes_accept_encoding(&self) -> bool {
    let route = self.per_route.as_ref();
    route
      .and_then(|r| r.remove_accept_encoding_header)
      .unwrap_or(self.config.remove_accept_encoding_header)
  }

  /// `isTransferEncodingAllowed`: the message is not compressed yet, with an encoding Envoy knows
  /// or this filter's own.
  fn is_transfer_encoding_allowed(&self, h: &HeaderMap) -> bool {
    let Some(transfer_encoding) = h.get(b"transfer-encoding") else {
      return true;
    };
    let own = self.content_encoding().as_bytes();
    let known = [&b"gzip"[..], b"br", b"deflate", b"compress", b"zstd", own];
    !transfer_encoding
      .split(|b| *b == b',')
      .any(|v| known.iter().any(|k| trim(v).eq_ignore_ascii_case(k)))
  }

  /// `chooseEncoding`: the encoding the request accepts most among those of the stream's
  /// compressor filters that compress the response's content type.
  fn choose_encoding(
    &self,
    registry: &[Arc<Config>],
    accept_encoding: &[u8],
    content_type: Option<&[u8]>,
  ) -> Decision {
    // The encodings on offer in the order of their filters, and whether each is chosen first.
    let mut allowed: Vec<(&[u8], bool)> = Vec::new();
    for config in registry {
      if !config.response.is_content_type_allowed(content_type) {
        continue;
      }
      // This filter's encoding is its route's; the other filters' routes are not known here.
      let encoding = if Arc::ptr_eq(config, &self.config) {
        self.content_encoding()
      } else {
        config.library.content_encoding()
      };
      if !allowed.iter().any(|(e, _)| *e == encoding.as_bytes()) {
        allowed.push((encoding.as_bytes(), config.choose_first));
      }
    }
    // What the client accepts, with its q-values.
    let mut pairs: Vec<(&[u8], f32)> = Vec::new();
    for token in accept_encoding.split(|b| *b == b',') {
      if token.is_empty() {
        continue;
      }
      let mut pair = (trim(crop_right(token, b';')), 1.0f32);
      let q = crop_left(token, b';')
        .and_then(|params| Some((params, crop_left(params, b'=')?)))
        .filter(|(params, _)| trim(crop_right(params, b'=')).eq_ignore_ascii_case(b"q"));
      if let Some((_, q)) = q {
        match float(q) {
          Some(q) => pair.1 = q,
          None => continue,
        }
      }
      pairs.push(pair);
      // An encoding with `q=0` is not acceptable, but stays among what the client named.
      if pair.1 == 0.0 {
        allowed.retain(|(e, _)| *e != pair.0);
      }
    }
    if pairs.is_empty() || allowed.is_empty() {
      return Decision::new(b"identity", HeaderStat::NotValid);
    }
    let mut choice: (&[u8], f32) = (b"identity", 0.0);
    for pair in &pairs {
      let registered = allowed.iter().find(|(e, _)| *e == pair.0);
      if registered.is_none() && pair.0 != b"identity" && pair.0 != b"*" {
        continue;
      }
      if pair.1 > choice.1 || (pair.1 == choice.1 && registered.is_some_and(|(_, first)| *first)) {
        choice = *pair;
      }
    }
    if choice.1 == 0.0 {
      return Decision::new(b"identity", HeaderStat::NotValid);
    }
    match choice.0 {
      b"identity" => Decision::new(b"identity", HeaderStat::Identity),
      // A wildcard takes the encoding of the first filter.
      b"*" => Decision::new(allowed[0].0, HeaderStat::Wildcard),
      encoding => Decision::new(encoding, HeaderStat::ValidCompressor),
    }
  }

  /// `shouldCompress`: whether this filter's encoding is the one settled on, counting how the
  /// request's `accept-encoding` named it.
  fn should_compress(&self, decision: &Decision) -> bool {
    let should = self
      .content_encoding()
      .as_bytes()
      .eq_ignore_ascii_case(&decision.encoding);
    let stats = &self.config.response_stats;
    match decision.stat {
      HeaderStat::ValidCompressor if should => stats.header_compressor_used.inc(),
      HeaderStat::ValidCompressor => stats.header_compressor_overshadowed.inc(),
      HeaderStat::Identity => stats.header_identity.inc(),
      HeaderStat::Wildcard => stats.header_wildcard.inc(),
      HeaderStat::NotValid => stats.header_not_valid.inc(),
    }
    should
  }

  /// `isAcceptEncodingAllowed`: the first of the stream's compressor filters to ask settles on
  /// the encoding, which the others then find in the filter state.
  fn is_accept_encoding_allowed(&self, cb: &mut dyn FilterCallbacks) -> bool {
    let Some(accept_encoding) = &self.accept_encoding else {
      self.config.response_stats.no_accept_header.inc();
      return false;
    };
    if let Some(decision) = cb.filter_state().and_then(|s| s.internal(DECISION)) {
      return self.should_compress(decision);
    }
    let content_type = cb
      .headers(HeaderKind::ResponseHeaders)
      .and_then(|h| h.get(b"content-type"));
    let registry = cb
      .filter_state()
      .and_then(|s| s.internal::<Registry>(REGISTRY));
    let registry = registry.map_or(&[][..], |r| &r.0[..]);
    let decision = self.choose_encoding(registry, accept_encoding, content_type);
    let should = self.should_compress(&decision);
    if let Some(state) = cb.filter_state_mut() {
      state.set_internal(DECISION, Arc::new(decision));
    }
    should
  }

  /// `startRequestCompression`.
  fn start_request(&mut self, h: &mut HeaderMap) {
    h.remove(b"content-length");
    h.set_in_place(b"content-encoding", self.content_encoding().as_bytes());
    self.config.request.stats.compressed.inc();
    self.request_compressor = Some(self.library().create());
  }

  /// `startResponseCompression`.
  fn start_response(&mut self, h: &mut HeaderMap) {
    // A strong ETag does not hold for the compressed body: it is weakened or removed.
    match h.get(b"etag").filter(|etag| !is_weak(etag)) {
      Some(etag) if self.config.weaken_etag_on_compress => {
        let weak = [&b"W/"[..], etag].concat();
        h.set_in_place(b"etag", &weak);
      },
      Some(_) => {
        h.remove(b"etag");
      },
      None => {},
    }
    let encoding = self.content_encoding();
    let content_length = h.get(b"content-length").unwrap_or_default().to_vec();
    h.remove(b"content-length");
    h.set_in_place(b"content-encoding", encoding.as_bytes());
    self.config.response.stats.compressed.inc();
    // With the status header, the compressor is the filter's own, whatever the route's library.
    self.response_compressor = Some(
      if self.config.status_header_enabled {
        let length = String::from_utf8_lossy(&content_length);
        let status = format!("Compressed;OriginalLength={length}");
        insert_status(h, encoding, &status);
        self.config.library.create()
      } else {
        self.library().create()
      },
    );
  }

  /// `encodeHeadersWithStatusHeader`: the checks in the order that names the reason a response
  /// is not compressed, which the status header then says.
  fn response_headers_with_status(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    let enabled = self.response_enabled();
    let encoding = self.content_encoding();
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    let config = &self.config;
    let stats = &config.response.stats;
    let content_type_allowed = |h: &HeaderMap| {
      config
        .response
        .is_content_type_allowed(h.get(b"content-type"))
    };
    let meets_base =
      enabled && !is_upgrade(h) && !has_no_transform(h) && !h.contains(b"content-encoding");
    let compressible = meets_base
      && config.response.is_minimum_content_length(h)
      && content_type_allowed(h)
      && config.is_etag_allowed(h)
      && config.is_response_code_compressible(h);
    // A cache in front learns that the response can be had compressed, even if this one is not.
    if compressible {
      insert_vary(h);
    }
    if end_stream || !meets_base || !self.is_transfer_encoding_allowed(h) {
      stats.not_compressed.inc();
      return HeadersStatus::Continue;
    }
    let reason = if !config.response.is_minimum_content_length(h) {
      Some("ContentLengthTooSmall")
    } else if !content_type_allowed(h) {
      Some("ContentTypeNotAllowed")
    } else if !config.is_etag_allowed(h) {
      config.response_stats.not_compressed_etag.inc();
      Some("EtagNotAllowed")
    } else if !config.is_response_code_compressible(h) {
      Some("StatusCodeNotAllowed")
    } else {
      None
    };
    if let Some(reason) = reason {
      insert_status(h, encoding, reason);
      stats.not_compressed.inc();
      return HeadersStatus::Continue;
    }
    if !self.is_accept_encoding_allowed(cb) {
      self.config.response.stats.not_compressed.inc();
      return HeadersStatus::Continue;
    }
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    if !h.contains(b"content-length") {
      self.pending_response = true;
      return HeadersStatus::StopIteration;
    }
    self.start_response(h);
    HeadersStatus::Continue
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.init_per_route(cb);
    let remove = self.response_enabled() && self.removes_accept_encoding();
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    // Kept for the response, which is compressed only with an encoding the request accepts.
    self.accept_encoding = h.get(b"accept-encoding").map(<[u8]>::to_vec);
    if remove {
      h.remove(b"accept-encoding");
    }
    let request = &self.config.request;
    let compress = !end_stream
      && request.set
      && request.runtime_enabled()
      && !is_upgrade(h)
      && request.is_minimum_content_length(h)
      && request.is_content_type_allowed(h.get(b"content-type"))
      && !h.contains(b"content-encoding")
      && self.is_transfer_encoding_allowed(h);
    if !compress {
      request.stats.not_compressed.inc();
    } else if h.contains(b"content-length") {
      self.start_request(h);
    } else {
      // A body that turns out to be empty is not compressed.
      self.pending_request = true;
      return HeadersStatus::StopIteration;
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.pending_request {
      let empty = cb
        .body(BodyKind::ReceivedRequest)
        .is_none_or(<[u8]>::is_empty);
      if empty && !end_stream {
        return DataStatus::StopIterationNoBuffer;
      }
      match cb.headers_mut(HeaderKind::RequestHeaders) {
        Some(h) if !empty => self.start_request(h),
        _ => self.config.request.stats.not_compressed.inc(),
      }
      self.pending_request = false;
    }
    if let Some(compressor) = &mut self.request_compressor {
      if let Some(body) = cb.body_mut(BodyKind::ReceivedRequest) {
        let stats = &self.config.request.stats;
        compress(compressor.as_mut(), stats, body, end_stream);
      }
    }
    DataStatus::Continue
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if std::mem::take(&mut self.pending_request) {
      self.config.request.stats.not_compressed.inc();
    }
    // Trailers end the body without a last piece of it, so the compressed stream ends here.
    if let Some(compressor) = &mut self.request_compressor {
      let mut last = Vec::new();
      let stats = &self.config.request.stats;
      compress(compressor.as_mut(), stats, &mut last, true);
      cb.append_body(BodyKind::BufferedRequest, &last);
    }
    TrailersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.init_per_route(cb);
    if self.config.status_header_enabled {
      return self.response_headers_with_status(cb, end_stream);
    }
    let enabled = self.response_enabled();
    let Some(h) = cb.headers(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    let config = &self.config;
    let enabled_and_long_enough = enabled && config.response.is_minimum_content_length(h);
    let etag_allowed = |h: &HeaderMap| {
      let allowed = config.is_etag_allowed(h);
      if !allowed {
        config.response_stats.not_compressed_etag.inc();
      }
      allowed
    };
    let compressible = enabled_and_long_enough
      && !is_upgrade(h)
      && config
        .response
        .is_content_type_allowed(h.get(b"content-type"))
      && !has_no_transform(h)
      && etag_allowed(h)
      && !h.contains(b"content-encoding")
      && config.is_response_code_compressible(h);
    // The request's `accept-encoding` counts in the stats only if the response could be
    // compressed as far as its length goes.
    let accepted = !end_stream && enabled_and_long_enough && self.is_accept_encoding_allowed(cb);
    let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    if !(accepted && compressible && self.is_transfer_encoding_allowed(h)) {
      self.config.response.stats.not_compressed.inc();
    } else if h.contains(b"content-length") {
      self.start_response(h);
    } else {
      // A body that turns out to be empty is not compressed.
      self.pending_response = true;
      insert_vary(h);
      return HeadersStatus::StopIteration;
    }
    // A cache in front learns that the response can be had compressed, even if this one is not
    // for the encodings its request accepts.
    if compressible {
      insert_vary(h);
    }
    HeadersStatus::Continue
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.pending_response {
      let empty = cb
        .body(BodyKind::ReceivedResponse)
        .is_none_or(<[u8]>::is_empty);
      if empty && !end_stream {
        return DataStatus::StopIterationNoBuffer;
      }
      match cb.headers_mut(HeaderKind::ResponseHeaders) {
        Some(h) if !empty => self.start_response(h),
        _ => self.config.response.stats.not_compressed.inc(),
      }
      self.pending_response = false;
    }
    if let Some(compressor) = &mut self.response_compressor {
      if let Some(body) = cb.body_mut(BodyKind::ReceivedResponse) {
        let stats = &self.config.response.stats;
        compress(compressor.as_mut(), stats, body, end_stream);
      }
    }
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if std::mem::take(&mut self.pending_response) {
      self.config.response.stats.not_compressed.inc();
    }
    if let Some(compressor) = &mut self.response_compressor {
      let mut last = Vec::new();
      let stats = &self.config.response.stats;
      compress(compressor.as_mut(), stats, &mut last, true);
      cb.append_body(BodyKind::BufferedResponse, &last);
    }
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
