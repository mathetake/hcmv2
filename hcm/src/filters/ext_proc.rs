//! Envoy's external processing filter (`envoy.filters.http.ext_proc`) with a gRPC processing
//! service: the stream's headers, bodies in every mode but GRPC, and trailers go to the
//! service on one gRPC stream, and its answers change them, or reply in the stream's place.

use super::ext_authz::{
  key_matcher,
  name_is_valid,
  value_is_valid,
  Check,
  KeyMatcher,
  MutationRules,
  Operation,
};
use super::grpc::{self, Closed, GrpcClient, Reader};
use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  Direction,
  FilterCallbacks,
  FilterScheduler,
  HeaderKind,
  HeadersStatus,
  HttpCalloutError,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  TrailersStatus,
};
use crate::headers::HeaderMap;
use crate::metadata;
use crate::metrics::Counter;
use crate::router::{millis, simple_atoi_u64, RouteConfig};
use crate::timers::{TimerService, Timers};
use config::ext_proc_per_route::Override;
use config::external_processor::RouteCacheAction;
use config::metadata_options::MetadataNamespaces;
use config::processing_mode::{BodySendMode, HeaderSendMode};
use config::{ExtProcPerRoute, ExternalProcessor, MetadataOptions, ProcessingMode};
use envoy_types::pb::envoy::config::core::v3::{GrpcService, HeaderValue, Metadata};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3 as config;
use envoy_types::pb::envoy::r#type::v3::{HttpStatus, StatusCode};
use envoy_types::pb::envoy::service::ext_proc::v3::body_mutation::Mutation as BodyMutationKind;
use envoy_types::pb::envoy::service::ext_proc::v3::common_response::ResponseStatus;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response;
use envoy_types::pb::envoy::service::ext_proc::v3::{
  BodyMutation,
  BodyResponse,
  CommonResponse,
  HeaderMutation,
  HeadersResponse,
  HttpBody,
  HttpHeaders,
  HttpTrailers,
  ImmediateResponse,
  ProcessingRequest,
  ProcessingResponse,
  ProtocolConfiguration,
  TrailersResponse,
};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Duration as ProtoDuration, Struct};
use prost::Message;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute";

const PROCESS_PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";
const DEFAULT_MESSAGE_TIMEOUT_MS: u64 = 200;
/// `DEFAULT_DEFERRED_CLOSE_TIMEOUT_MS`.
const DEFAULT_DEFERRED_CLOSE_TIMEOUT_MS: u64 = 5000;
/// `RemoteCloseTimeout`, with its default.
const REMOTE_CLOSE_TIMEOUT: &str = "envoy.filters.http.ext_proc.remote_close_timeout_milliseconds";
const DEFAULT_REMOTE_CLOSE_TIMEOUT_MS: u64 = 1000;
/// The connection manager's default header limits, which filters cannot read.
const MAX_HEADERS_COUNT: usize = 100;
const MAX_HEADERS_BYTES: usize = 60 * 1024;
use grpc::UNAVAILABLE;
const DEADLINE_EXCEEDED_REPLY: u32 = 504;

const DEC: usize = 0;
const ENC: usize = 1;

fn pgv(e: String) -> String {
  if crate::validation::is_cause(&e) {
    format!("Proto constraint validation failed ({e})")
  } else {
    e
  }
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

/// `StringUtil::replaceAllEmptySpace`.
fn replace_all_empty_space(s: &str) -> String {
  s.chars()
    .map(|c| {
      if c.is_ascii_whitespace() || c == '\x0b' {
        '_'
      } else {
        c
      }
    })
    .collect()
}

/// A `ProcessingMode`, its enums as numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Mode {
  request_header: i32,
  response_header: i32,
  request_body: i32,
  response_body: i32,
  request_trailer: i32,
  response_trailer: i32,
}

const SEND: i32 = HeaderSendMode::Send as i32;
const SKIP: i32 = HeaderSendMode::Skip as i32;
const DEFAULT_MODE: i32 = HeaderSendMode::Default as i32;
const NONE: i32 = BodySendMode::None as i32;
const BUFFERED: i32 = BodySendMode::Buffered as i32;
const STREAMED: i32 = BodySendMode::Streamed as i32;
const FULL_DUPLEX: i32 = BodySendMode::FullDuplexStreamed as i32;
const BUFFERED_PARTIAL: i32 = BodySendMode::BufferedPartial as i32;

impl Mode {
  fn new(m: &ProcessingMode) -> Self {
    Self {
      request_header: m.request_header_mode,
      response_header: m.response_header_mode,
      request_body: m.request_body_mode,
      response_body: m.response_body_mode,
      request_trailer: m.request_trailer_mode,
      response_trailer: m.response_trailer_mode,
    }
  }

  /// The mode's PGV constraints, as an embedded message of `field`.
  fn validate(m: &ProcessingMode) -> Result<(), String> {
    let headers = |v: i32| HeaderSendMode::try_from(v).is_ok();
    let body = |v: i32| BodySendMode::try_from(v).is_ok();
    for (field, ok) in [
      ("RequestHeaderMode", headers(m.request_header_mode)),
      ("ResponseHeaderMode", headers(m.response_header_mode)),
      ("RequestBodyMode", body(m.request_body_mode)),
      ("ResponseBodyMode", body(m.response_body_mode)),
      ("RequestTrailerMode", headers(m.request_trailer_mode)),
      ("ResponseTrailerMode", headers(m.response_trailer_mode)),
    ] {
      if !ok {
        return Err(invalid(
          "ProcessingMode",
          field,
          "value must be one of the defined enum values",
        ));
      }
    }
    Ok(())
  }

  /// `effectiveModeOverride`: `o`'s header and trailer modes that are not `DEFAULT`, and both of
  /// its body modes, over this mode.
  fn overridden(self, o: &ProcessingMode) -> Self {
    let pick = |mine: i32, theirs: i32| if theirs == DEFAULT_MODE { mine } else { theirs };
    Self {
      request_header: pick(self.request_header, o.request_header_mode),
      response_header: pick(self.response_header, o.response_header_mode),
      request_trailer: pick(self.request_trailer, o.request_trailer_mode),
      response_trailer: pick(self.response_trailer, o.response_trailer_mode),
      request_body: o.request_body_mode,
      response_body: o.response_body_mode,
    }
  }

  /// `AllowedOverrideModesSet::processingModeToInt`, which leaves out the request header mode.
  fn key(&self) -> i64 {
    i64::from(self.response_header) * 10
      + i64::from(self.request_body) * 100
      + i64::from(self.response_body) * 1000
      + i64::from(self.request_trailer) * 10000
      + i64::from(self.response_trailer) * 100000
  }

  /// The body modes this port does not support yet.
  fn unsupported_body(&self) -> Option<&'static str> {
    let supported = |m: i32| m != BodySendMode::Grpc as i32;
    if !supported(self.request_body) {
      Some("request_body_mode")
    } else if !supported(self.response_body) {
      Some("response_body_mode")
    } else {
      None
    }
  }
}

/// Which metadata namespaces go to the service, or are taken from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Namespaces {
  untyped: Vec<String>,
  typed: Vec<String>,
}

impl Namespaces {
  fn new(n: &MetadataNamespaces) -> Self {
    Self {
      untyped: n.untyped.clone(),
      typed: n.typed.clone(),
    }
  }
}

/// The `metadata_options`, each set only if its message is.
#[derive(Debug, Clone, Default)]
struct MetadataSettings {
  forwarding: Option<Namespaces>,
  receiving: Option<Namespaces>,
}

impl MetadataSettings {
  fn new(o: &Option<MetadataOptions>) -> Result<Self, String> {
    let Some(o) = o else {
      return Ok(Self::default());
    };
    if o
      .cluster_metadata_forwarding_namespaces
      .as_ref()
      .is_some_and(|n| !n.untyped.is_empty() || !n.typed.is_empty())
    {
      return Err("ext_proc: cluster_metadata_forwarding_namespaces is not supported".to_string());
    }
    Ok(Self {
      forwarding: o.forwarding_namespaces.as_ref().map(Namespaces::new),
      receiving: o.receiving_namespaces.as_ref().map(Namespaces::new),
    })
  }
}

#[derive(Debug)]
struct Stats {
  streams_started: Counter,
  stream_msgs_sent: Counter,
  stream_msgs_received: Counter,
  spurious_msgs_received: Counter,
  streams_closed: Counter,
  streams_failed: Counter,
  failure_mode_allowed: Counter,
  message_timeouts: Counter,
  rejected_header_mutations: Counter,
  override_message_timeout_received: Counter,
  override_message_timeout_ignored: Counter,
  clear_route_cache_ignored: Counter,
  clear_route_cache_disabled: Counter,
  immediate_responses_sent: Counter,
  server_half_closed: Counter,
}

impl Stats {
  /// `<stat_prefix>ext_proc.<filter stat_prefix>[.]<stat>`, with a dot only if the filter's prefix
  /// is not empty and does not end with one.
  fn new(ctx: &FactoryContext, prefix: &str) -> Self {
    let counter = |name: &str| {
      ctx.counter(
        &if prefix.is_empty() || prefix.ends_with('.') {
          format!("ext_proc.{prefix}{name}")
        } else {
          format!("ext_proc.{prefix}.{name}")
        },
      )
    };
    for name in [
      "clear_route_cache_upstream_ignored",
      "http_not_ok_resp_received",
      "downstream_flow_control_pushback_skipped",
    ] {
      counter(name);
    }
    Self {
      streams_started: counter("streams_started"),
      stream_msgs_sent: counter("stream_msgs_sent"),
      stream_msgs_received: counter("stream_msgs_received"),
      spurious_msgs_received: counter("spurious_msgs_received"),
      streams_closed: counter("streams_closed"),
      streams_failed: counter("streams_failed"),
      failure_mode_allowed: counter("failure_mode_allowed"),
      message_timeouts: counter("message_timeouts"),
      rejected_header_mutations: counter("rejected_header_mutations"),
      override_message_timeout_received: counter("override_message_timeout_received"),
      override_message_timeout_ignored: counter("override_message_timeout_ignored"),
      clear_route_cache_ignored: counter("clear_route_cache_ignored"),
      clear_route_cache_disabled: counter("clear_route_cache_disabled"),
      immediate_responses_sent: counter("immediate_responses_sent"),
      server_half_closed: counter("server_half_closed"),
    }
  }
}

/// `FilterConfig`.
struct Config {
  service: GrpcService,
  /// The client, or why `getOrCreateRawAsyncClientWithHashKey` fails to make it.
  client: Result<Arc<GrpcClient>, String>,
  failure_mode_allow: bool,
  emit_client_span: bool,
  mode: Mode,
  message_timeout_ms: u64,
  max_message_timeout_ms: u64,
  rules: MutationRules,
  route_cache_action: i32,
  allowed_headers: Option<KeyMatcher>,
  disallowed_headers: Option<KeyMatcher>,
  allow_mode_override: bool,
  disable_immediate_response: bool,
  forwarding: Namespaces,
  receiving: Namespaces,
  send_body_without_waiting: bool,
  allow_content_length_header: bool,
  max_streamed_body_chunk_size: Option<u32>,
  allowed_override_modes: Vec<i64>,
  status_on_error: u32,
  /// `request_attributes` and `response_attributes`: each expression once, with its text.
  attributes: [Vec<(String, crate::cel::Program)>; 2],
  /// The messages go to the processor, which is not waited for and whose answers are ignored.
  observability_mode: bool,
  /// How long the stream to the processor stays open after the filter goes, in observability
  /// mode.
  deferred_close_timeout_ms: u64,
  /// How long a stream the filter half-closed waits for the processor to close it.
  remote_close_timeout_ms: u64,
  stats: Stats,
  timers: Arc<dyn Timers>,
}

/// The key of the attributes in a `ProcessingRequest`.
const FILTER_NAME: &str = "envoy.filters.http.ext_proc";

/// `ExpressionManager::initExpressions`.
fn attributes(expressions: &[String]) -> Result<Vec<(String, crate::cel::Program)>, String> {
  let mut out: Vec<(String, crate::cel::Program)> = Vec::new();
  for text in expressions {
    if out.iter().any(|(known, _)| known == text) {
      continue;
    }
    let tree = crate::cel::parser::parse(text)
      .map_err(|e| format!("Unable to parse descriptor expression: {e}"))?;
    let program = crate::cel::Program::new(&tree, crate::cel::Options::default())
      .map_err(|e| format!("failed to create an expression: {e}"))?;
    out.push((text.clone(), program));
  }
  Ok(out)
}

/// The PGV constraints of a `message_timeout` or `max_message_timeout`.
fn validate_timeout(field: &str, d: &Option<ProtoDuration>) -> Result<(), String> {
  let Some(d) = d else {
    return Ok(());
  };
  let negative = d.seconds < 0 || (d.seconds == 0 && d.nanos < 0);
  if negative || d.seconds > 3600 || (d.seconds == 3600 && d.nanos > 0) {
    return Err(invalid(
      "ExternalProcessor",
      field,
      "value must be inside range [0s, 1h0m0s]",
    ));
  }
  Ok(())
}

fn validate_chunk_size(message: &str, v: Option<u32>) -> Result<(), String> {
  if v.is_some_and(|v| v < 1024) {
    return Err(invalid(
      message,
      "MaxStreamedBodyChunkSize",
      "value must be greater than or equal to 1024",
    ));
  }
  Ok(())
}

/// `toErrorCode`: only 4xx and 5xx statuses are kept.
fn error_code(s: &Option<HttpStatus>) -> u32 {
  match s.as_ref().map(|s| s.code) {
    Some(c @ 400 ..= 599) => c as u32,
    _ => 500,
  }
}

/// A gRPC client of `s`, whose streams have no timeout.
fn stream_client(s: &GrpcService) -> Result<GrpcClient, String> {
  let mut client = GrpcClient::new(s, 0)?;
  client.set_timeout(0);
  Ok(client)
}

/// Checks `s` as it loads. Its `initial_metadata` is checked only as a stream starts, when Envoy
/// makes the client.
fn check_service(s: &GrpcService) -> Result<(), String> {
  let mut s = s.clone();
  s.initial_metadata.clear();
  stream_client(&s).map(|_| ())
}

/// Validates the configuration as its constraints and `verifyFilterConfig` say.
fn validate(c: &ExternalProcessor) -> Result<(), String> {
  const M: &str = "ExternalProcessor";
  if let Some(s) = &c.grpc_service {
    check_service(s).map_err(|e| {
      if crate::validation::is_cause(&e) {
        embedded(M, "GrpcService", e)
      } else {
        e
      }
    })?;
  }
  if let Some(m) = &c.processing_mode {
    Mode::validate(m).map_err(|e| embedded(M, "ProcessingMode", e))?;
  }
  validate_timeout("MessageTimeout", &c.message_timeout)?;
  validate_timeout("MaxMessageTimeout", &c.max_message_timeout)?;
  if let Some(rules) = &c.forward_rules {
    for (field, list) in [
      ("AllowedHeaders", &rules.allowed_headers),
      ("DisallowedHeaders", &rules.disallowed_headers),
    ] {
      if let Some(list) = list {
        key_matcher("HeaderForwardingRules", field, Some(list), &[])
          .map_err(|e| embedded(M, "ForwardRules", e))?;
      }
    }
  }
  for (i, m) in c.allowed_override_modes.iter().enumerate() {
    Mode::validate(m).map_err(|e| embedded(M, &format!("AllowedOverrideModes[{i}]"), e))?;
  }
  if let Some(s) = &c.status_on_error {
    let reason = match s.code {
      0 => Some("value must not be in list [Empty]"),
      c if StatusCode::try_from(c).is_err() => Some("value must be one of the defined enum values"),
      _ => None,
    };
    if let Some(reason) = reason {
      return Err(embedded(
        M,
        "StatusOnError",
        invalid("HttpStatus", "Code", reason),
      ));
    }
  }
  validate_chunk_size(M, c.max_streamed_body_chunk_size.map(|v| v.value))?;
  Ok(())
}

/// `verifyFilterConfig`, then what this port does not support.
fn verify(c: &ExternalProcessor) -> Result<(), String> {
  let mode = c
    .processing_mode
    .as_ref()
    .map(Mode::new)
    .unwrap_or_default();
  if c.grpc_service.is_some() == c.http_service.is_some() {
    return Err("One and only one of grpc_service or http_service must be configured".to_string());
  }
  if c.disable_clear_route_cache && c.route_cache_action != RouteCacheAction::Default as i32 {
    return Err(
      "disable_clear_route_cache and route_cache_action can not be set to none-default at the \
       same time."
        .to_string(),
    );
  }
  if c.http_service.is_some()
    && (mode.request_body != NONE
      || mode.response_body != NONE
      || mode.request_trailer == SEND
      || mode.response_trailer == SEND)
  {
    return Err(
      "If the ext_proc filter is configured with http_service instead of gRPC service, then the \
       processing modes of this filter can not be configured to send body or trailer."
        .to_string(),
    );
  }
  for (body, trailer, direction) in [
    (mode.request_body, mode.request_trailer, "request"),
    (mode.response_body, mode.response_trailer, "response"),
  ] {
    if body == FULL_DUPLEX && trailer != SEND {
      return Err(format!(
        "If the ext_proc filter has the {direction}_body_mode set to FULL_DUPLEX_STREAMED, then \
         the {direction}_trailer_mode has to be set to SEND"
      ));
    }
  }
  let unsupported = |what: &str| Err(format!("ext_proc: {what} is not supported"));
  if c.http_service.is_some() {
    return unsupported("http_service");
  }
  if c.processing_request_modifier.is_some() {
    return unsupported("processing_request_modifier");
  }
  if c.on_processing_response.is_some() {
    return unsupported("on_processing_response");
  }
  if let Some(field) = mode.unsupported_body() {
    return unsupported(&format!("a GRPC {field}"));
  }
  Ok(())
}

impl Config {
  fn new(ctx: &FactoryContext, bytes: &[u8]) -> Result<Self, String> {
    let c = ExternalProcessor::decode(bytes).map_err(|e| e.to_string())?;
    validate(&c).map_err(pgv)?;
    verify(&c)?;
    let service = c.grpc_service.clone().unwrap_or_default();
    check_service(&service)?;
    let client = stream_client(&service).map(Arc::new);
    let rules = MutationRules::new(&c.mutation_rules.clone().unwrap_or_default())?;
    let forward = c.forward_rules.clone().unwrap_or_default();
    let matcher = |list: &Option<_>| -> Result<Option<KeyMatcher>, String> {
      list
        .as_ref()
        .map(|l| KeyMatcher::new(Some(l), &[]))
        .transpose()
    };
    let metadata = MetadataSettings::new(&c.metadata_options)?;
    let route_cache_action = if c.disable_clear_route_cache {
      RouteCacheAction::Retain as i32
    } else {
      c.route_cache_action
    };
    Ok(Self {
      service,
      client,
      failure_mode_allow: c.failure_mode_allow,
      emit_client_span: c.emit_client_span.as_ref().is_none_or(|v| v.value),
      mode: c
        .processing_mode
        .as_ref()
        .map(Mode::new)
        .unwrap_or_default(),
      message_timeout_ms: c
        .message_timeout
        .as_ref()
        .map_or(DEFAULT_MESSAGE_TIMEOUT_MS, millis),
      max_message_timeout_ms: c.max_message_timeout.as_ref().map_or(0, millis),
      rules,
      route_cache_action,
      allowed_headers: matcher(&forward.allowed_headers)?,
      disallowed_headers: matcher(&forward.disallowed_headers)?,
      allow_mode_override: c.allow_mode_override,
      disable_immediate_response: c.disable_immediate_response,
      forwarding: metadata.forwarding.unwrap_or_default(),
      receiving: metadata.receiving.unwrap_or_default(),
      send_body_without_waiting: c.send_body_without_waiting_for_header_response,
      allow_content_length_header: c.allow_content_length_header,
      max_streamed_body_chunk_size: c.max_streamed_body_chunk_size.map(|v| v.value),
      allowed_override_modes: c
        .allowed_override_modes
        .iter()
        .map(|m| Mode::new(m).key())
        .collect(),
      status_on_error: error_code(&c.status_on_error),
      attributes: [
        attributes(&c.request_attributes)?,
        attributes(&c.response_attributes)?,
      ],
      observability_mode: c.observability_mode,
      deferred_close_timeout_ms: c
        .deferred_close_timeout
        .as_ref()
        .map_or(DEFAULT_DEFERRED_CLOSE_TIMEOUT_MS, millis),
      remote_close_timeout_ms: crate::runtime::integer(
        REMOTE_CLOSE_TIMEOUT,
        DEFAULT_REMOTE_CLOSE_TIMEOUT_MS,
      ),
      stats: Stats::new(ctx, &c.stat_prefix),
      timers: TimerService::global().clone(),
    })
  }

  /// `headerCanBeForwarded`.
  fn forwards(&self, key: &[u8]) -> bool {
    if self
      .disallowed_headers
      .as_ref()
      .is_some_and(|m| m.matches(key))
    {
      return false;
    }
    self.allowed_headers.as_ref().is_none_or(|m| m.matches(key))
  }
}

/// `FilterConfigPerRoute`.
#[derive(Debug, Clone, Default)]
pub(crate) struct PerRoute {
  disabled: bool,
  mode: Option<Mode>,
  grpc_service: Option<GrpcService>,
  initial_metadata: Vec<HeaderValue>,
  metadata: MetadataSettingsPerRoute,
  failure_mode_allow: Option<bool>,
  max_streamed_body_chunk_size: Option<u32>,
  emit_client_span: Option<bool>,
}

#[derive(Debug, Clone, Default)]
struct MetadataSettingsPerRoute {
  forwarding: Option<Namespaces>,
  receiving: Option<Namespaces>,
}

/// `mergeHeaderValues`: replaces every entry of `header`'s key, or appends it.
fn merge_header_value(metadata: &mut Vec<HeaderValue>, header: &HeaderValue) {
  let mut found = false;
  for h in metadata.iter_mut().filter(|h| h.key == header.key) {
    *h = header.clone();
    found = true;
  }
  if !found {
    metadata.push(header.clone());
  }
}

impl PerRoute {
  fn new(bytes: &[u8]) -> Result<Self, String> {
    const M: &str = "ExtProcPerRoute";
    let c = ExtProcPerRoute::decode(bytes).map_err(|e| e.to_string())?;
    let o = match c.r#override {
      None => {
        return Err(
          "Proto constraint validation failed (field: \"override\", reason: is required)"
            .to_string(),
        )
      },
      Some(Override::Disabled(false)) => {
        return Err(pgv(invalid(M, "Disabled", "value must equal true")));
      },
      Some(Override::Disabled(true)) => {
        return Ok(Self {
          disabled: true,
          ..Self::default()
        })
      },
      Some(Override::Overrides(o)) => o,
      Some(_) => return Err(pgv("field: \"override\", reason: is required".to_string())),
    };
    let overrides = |e: String| pgv(embedded(M, "Overrides", e));
    const O: &str = "ExtProcOverrides";
    if let Some(m) = &o.processing_mode {
      Mode::validate(m).map_err(|e| overrides(embedded(O, "ProcessingMode", e)))?;
    }
    if let Some(s) = &o.grpc_service {
      check_service(s).map_err(|e| {
        if crate::validation::is_cause(&e) {
          overrides(embedded(O, "GrpcService", e))
        } else {
          e
        }
      })?;
    }
    for (i, h) in o.grpc_initial_metadata.iter().enumerate() {
      if h.key.is_empty() {
        let key = invalid(
          "HeaderValue",
          "Key",
          "value length must be at least 1 characters",
        );
        return Err(overrides(embedded(
          O,
          &format!("GrpcInitialMetadata[{i}]"),
          key,
        )));
      }
    }
    validate_chunk_size(O, o.max_streamed_body_chunk_size.map(|v| v.value)).map_err(overrides)?;
    let mode = o.processing_mode.as_ref().map(Mode::new);
    if let Some(field) = mode.as_ref().and_then(Mode::unsupported_body) {
      return Err(format!("ext_proc: a GRPC {field} is not supported"));
    }
    if o.processing_request_modifier.is_some() {
      return Err("ext_proc: processing_request_modifier is not supported".to_string());
    }
    let metadata = MetadataSettings::new(&o.metadata_options)?;
    Ok(Self {
      disabled: false,
      mode,
      grpc_service: o.grpc_service.clone(),
      initial_metadata: o.grpc_initial_metadata.clone(),
      metadata: MetadataSettingsPerRoute {
        forwarding: metadata.forwarding,
        receiving: metadata.receiving,
      },
      failure_mode_allow: o.failure_mode_allow.map(|v| v.value),
      max_streamed_body_chunk_size: o.max_streamed_body_chunk_size.map(|v| v.value),
      emit_client_span: o.emit_client_span.map(|v| v.value),
    })
  }

  /// `FilterConfigPerRoute(less_specific, more_specific)`.
  fn merged(less: &Self, more: &Self) -> Self {
    let mut initial_metadata = less.initial_metadata.clone();
    for h in &more.initial_metadata {
      merge_header_value(&mut initial_metadata, h);
    }
    Self {
      disabled: more.disabled,
      mode: if more.disabled {
        None
      } else {
        more.mode.or(less.mode)
      },
      grpc_service: more.grpc_service.clone().or(less.grpc_service.clone()),
      initial_metadata,
      metadata: MetadataSettingsPerRoute {
        forwarding: more
          .metadata
          .forwarding
          .clone()
          .or(less.metadata.forwarding.clone()),
        receiving: more
          .metadata
          .receiving
          .clone()
          .or(less.metadata.receiving.clone()),
      },
      failure_mode_allow: more.failure_mode_allow.or(less.failure_mode_allow),
      max_streamed_body_chunk_size: more
        .max_streamed_body_chunk_size
        .or(less.max_streamed_body_chunk_size),
      emit_client_span: more.emit_client_span.or(less.emit_client_span),
    }
  }
}

pub fn new_route_config(bytes: &[u8]) -> Result<RouteConfig, String> {
  Ok(Arc::new(PerRoute::new(bytes)?))
}

struct Factory(Arc<Config>);

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  Ok(Box::new(Factory(Arc::new(Config::new(ctx, config)?))))
}

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter::new(self.0.clone()))
  }
}

/// What a direction waits for from the service: `ProcessorState::CallbackState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Waiting {
  #[default]
  Idle,
  Headers,
  BufferedBody,
  StreamedBody,
  BufferedPartialBody,
  Trailers,
}

/// `ProcessorState`: one direction's processing.
#[derive(Debug, Default)]
struct DirState {
  waiting: Waiting,
  send_headers: bool,
  send_trailers: bool,
  body_mode: i32,
  /// A hook of this direction stopped iteration, to be continued.
  paused: bool,
  no_body: bool,
  /// `body_received_`: a chunk that is not empty, or ends the body, came.
  body_received: bool,
  complete_body_available: bool,
  /// A CONTINUE_AND_REPLACE response replaced the body, so what comes after is dropped.
  body_replaced: bool,
  /// The direction's headers may still change.
  headers_held: bool,
  /// The direction's trailers came and may still change.
  trailers_held: bool,
  trailers_sent: bool,
  /// `chunk_queue_`: the streamed chunks the service has yet to answer, with their end_stream.
  chunks: VecDeque<(Vec<u8>, bool)>,
  /// `eos_sent_to_server_with_body_`.
  eos_sent_with_body: bool,
  /// `partial_body_processed_`: the service answered the partial body, so the rest passes.
  partial_body_processed: bool,
  /// `watermark_requested_`: the kept chunks raised this direction's watermark.
  watermark_requested: bool,
  last_response: bool,
  /// `attributes_sent_`: a message of the direction took the direction's attributes.
  attributes_sent: bool,
  /// The message timer, as (handle, event ID).
  timer: Option<(u64, u64)>,
  new_timeout_received: bool,
}

impl DirState {
  fn set_mode(&mut self, headers: i32, body: i32, trailers: i32) {
    self.send_headers = headers != SKIP;
    self.send_trailers = trailers == SEND;
    self.body_mode = body;
  }

  fn no_external_process(&self) -> bool {
    !self.send_headers && !self.send_trailers && self.body_mode == NONE
  }

  fn no_more_external_process(&self) -> bool {
    self.no_external_process() || self.last_response
  }

  /// `isLastResponseAfterBodyResp`.
  fn last_after_body(&self, eos_seen: bool) -> bool {
    self.waiting == Waiting::Idle && (eos_seen || (!self.send_trailers && self.trailers_held))
  }

  /// `eosSeenInBody`, before the answer is handled: whether the streamed chunk, or the
  /// processor's full-duplex answer, ends the body.
  fn eos_seen_in_body(&self, r: &BodyResponse) -> bool {
    match self.body_mode {
      STREAMED => self.chunks.front().is_some_and(|c| c.1),
      FULL_DUPLEX => {
        let m = r.response.as_ref().and_then(|c| c.body_mutation.as_ref());
        matches!(
          m.and_then(|m| m.mutation.as_ref()),
          Some(BodyMutationKind::StreamedResponse(b)) if b.end_of_stream
        )
      },
      _ => false,
    }
  }

  /// `consolidateStreamedChunks`: the kept chunks as one, with the last one's end_stream.
  fn consolidate(&mut self) -> (Vec<u8>, bool) {
    let end_stream = self.chunks.back().is_some_and(|c| c.1);
    let body: Vec<u8> = self.chunks.drain(..).flat_map(|c| c.0).collect();
    self.chunks.push_back((body.clone(), end_stream));
    (body, end_stream)
  }

  /// `canFailOpen`: a full-duplex body the service took cannot pass unprocessed.
  fn can_fail_open(&self) -> bool {
    self.body_mode != FULL_DUPLEX || !self.body_received
  }

  /// `isLastResponseAfterHeaderResp`.
  fn last_after_headers(&self) -> bool {
    if self.waiting != Waiting::Idle {
      return false;
    }
    if self.no_body {
      return true;
    }
    match (self.body_mode == NONE, self.send_trailers) {
      (true, false) => true,
      (true, true) => self.complete_body_available && !self.trailers_held,
      (false, false) => self.trailers_held,
      (false, true) => false,
    }
  }
}

/// The open gRPC stream to the service.
#[derive(Debug)]
struct Side {
  id: u64,
  reader: Reader,
  span: grpc::StreamSpan,
}

/// The per-stream settings, from the route's configurations over the filter's.
struct Effective {
  /// The client, or why `getOrCreateRawAsyncClientWithHashKey` fails to make it.
  client: Result<Arc<GrpcClient>, String>,
  failure_mode_allow: bool,
  forwarding: Namespaces,
  receiving: Namespaces,
  max_streamed_body_chunk_size: Option<u32>,
  /// Whether the span of the stream to the service is sampled as the request is, and not at all
  /// otherwise.
  emit_client_span: bool,
}

/// How `openStream` went.
enum Open {
  Ok,
  /// Processing is over; the hook goes on.
  Ignore,
  /// The filter replied; the hook stops.
  Error,
}

/// Why a response was not applied: `FailedPrecondition` for one the filter did not expect, which
/// may fail open, and otherwise an error that never does.
enum Failure {
  Spurious(&'static str),
  Error(&'static str),
}

struct Filter {
  config: Arc<Config>,
  merged: bool,
  effective: Effective,
  dirs: [DirState; 2],
  side: Option<Side>,
  processing_complete: bool,
  sent_immediate_response: bool,
  protocol_config_sent: bool,
  scheduler: Option<Arc<FilterScheduler>>,
  next_event: u64,
}

fn kind_of(d: usize, trailers: bool) -> HeaderKind {
  match (d, trailers) {
    (DEC, false) => HeaderKind::RequestHeaders,
    (DEC, true) => HeaderKind::RequestTrailers,
    (_, false) => HeaderKind::ResponseHeaders,
    (_, true) => HeaderKind::ResponseTrailers,
  }
}

fn buffered_kind(d: usize) -> BodyKind {
  if d == DEC {
    BodyKind::BufferedRequest
  } else {
    BodyKind::BufferedResponse
  }
}

fn received_kind(d: usize) -> BodyKind {
  if d == DEC {
    BodyKind::ReceivedRequest
  } else {
    BodyKind::ReceivedResponse
  }
}

fn direction_of(d: usize) -> Direction {
  if d == DEC {
    Direction::Decode
  } else {
    Direction::Encode
  }
}

/// `MutationUtils::applyBodyMutations`.
fn apply_body_mutation(m: &BodyMutation, body: &mut Vec<u8>) {
  match &m.mutation {
    Some(BodyMutationKind::Body(b)) => {
      body.clear();
      body.extend_from_slice(b);
    },
    Some(BodyMutationKind::ClearBody(true)) => body.clear(),
    _ => {},
  }
}

/// `HeaderMapImpl::byteSize`.
fn byte_size(h: &HeaderMap) -> usize {
  h.iter().map(|(k, v)| k.len() + v.len()).sum()
}

impl Filter {
  fn new(config: Arc<Config>) -> Self {
    let mut dirs: [DirState; 2] = Default::default();
    let m = config.mode;
    dirs[DEC].set_mode(m.request_header, m.request_body, m.request_trailer);
    dirs[ENC].set_mode(m.response_header, m.response_body, m.response_trailer);
    Self {
      effective: Effective {
        client: config.client.clone(),
        failure_mode_allow: config.failure_mode_allow,
        forwarding: config.forwarding.clone(),
        receiving: config.receiving.clone(),
        max_streamed_body_chunk_size: config.max_streamed_body_chunk_size,
        emit_client_span: config.emit_client_span,
      },
      config,
      merged: false,
      dirs,
      side: None,
      processing_complete: false,
      sent_immediate_response: false,
      protocol_config_sent: false,
      scheduler: None,
      next_event: 0,
    }
  }

  fn set_mode(&mut self, m: Mode) {
    self.dirs[DEC].set_mode(m.request_header, m.request_body, m.request_trailer);
    self.dirs[ENC].set_mode(m.response_header, m.response_body, m.response_trailer);
  }

  /// `mergePerRouteConfig`, once per stream.
  fn merge_per_route(&mut self, cb: &mut dyn FilterCallbacks) {
    if std::mem::replace(&mut self.merged, true) {
      return;
    }
    let routes = cb.route_configs();
    let Some(merged) = routes
      .iter()
      .filter_map(|r| r.downcast_ref::<PerRoute>())
      .fold(None, |acc: Option<PerRoute>, more| {
        Some(match acc {
          None => more.clone(),
          Some(less) => PerRoute::merged(&less, more),
        })
      })
    else {
      return;
    };
    if merged.disabled {
      for d in &mut self.dirs {
        d.set_mode(SKIP, NONE, SKIP);
      }
      return;
    }
    if let Some(m) = merged.mode {
      self.set_mode(m);
    }
    let mut service = merged.grpc_service.clone();
    if !merged.initial_metadata.is_empty() {
      let s = service.get_or_insert_with(|| self.config.service.clone());
      for h in &merged.initial_metadata {
        merge_header_value(&mut s.initial_metadata, h);
      }
    }
    if let Some(s) = &service {
      self.effective.client = stream_client(s).map(Arc::new);
    }
    if let Some(n) = merged.metadata.forwarding {
      self.effective.forwarding = n;
    }
    if let Some(n) = merged.metadata.receiving {
      self.effective.receiving = n;
    }
    if let Some(f) = merged.failure_mode_allow {
      self.effective.failure_mode_allow = f;
    }
    if let Some(n) = merged.max_streamed_body_chunk_size {
      self.effective.max_streamed_body_chunk_size = Some(n);
    }
    if let Some(emit) = merged.emit_client_span {
      self.effective.emit_client_span = emit;
    }
  }

  /// `failureModeAllow`.
  fn failure_mode_allow(&self) -> bool {
    self.dirs.iter().all(DirState::can_fail_open) && self.effective.failure_mode_allow
  }

  /// `openStream`: the stream is started before the first message that needs it, and never
  /// again once processing is over.
  fn open_stream(&mut self, cb: &mut dyn FilterCallbacks) -> Open {
    if self.processing_complete {
      return Open::Ignore;
    }
    if self.side.is_some() {
      return Open::Ok;
    }
    let client = match &self.effective.client {
      Ok(client) => client.clone(),
      Err(e) => {
        let e = e.clone();
        self.on_grpc_error(cb, grpc::INTERNAL, &e);
        return self.open_failed();
      },
    };
    let sampled = (!self.effective.emit_client_span).then_some(false);
    let (callout, mut span) = client.start(cb, PROCESS_PATH, sampled);
    match cb.start_http_stream(callout, false) {
      Ok(id) => {
        self.side = Some(Side {
          id,
          reader: client.reader(),
          span,
        });
        self.config.stats.streams_started.inc();
        Open::Ok
      },
      Err(e) => {
        span.remote_close(UNAVAILABLE);
        let message = match e {
          HttpCalloutError::ClusterNotFound => "Cluster not available",
          // The async client's router answers at once for want of a host.
          HttpCalloutError::CannotCreateRequest => "no healthy upstream{no_healthy_upstream}",
          HttpCalloutError::MissingRequiredHeaders => "",
        };
        self.on_grpc_error(cb, UNAVAILABLE, message);
        self.open_failed()
      },
    }
  }

  fn open_failed(&self) -> Open {
    if self.sent_immediate_response {
      Open::Error
    } else {
      Open::Ignore
    }
  }

  /// `sendRequest`, with the protocol configuration on the stream's first message but in
  /// observability mode.
  fn send(&mut self, cb: &mut dyn FilterCallbacks, mut request: ProcessingRequest) {
    if !self.config.observability_mode && !std::mem::replace(&mut self.protocol_config_sent, true) {
      request.protocol_config = Some(crate::with(|p: &mut ProtocolConfiguration| {
        p.request_body_mode = self.dirs[DEC].body_mode;
        p.response_body_mode = self.dirs[ENC].body_mode;
        p.send_body_without_waiting_for_header_response = self.config.send_body_without_waiting;
      }));
    }
    if let Some(side) = &self.side {
      cb.http_stream_send_data(side.id, &grpc::frame(&request.encode_to_vec()), false);
    }
    self.config.stats.stream_msgs_sent.inc();
  }

  /// `addAttributes`: what the direction's expressions are of the stream, for the first message
  /// of the direction. An expression that fails has no value.
  fn attributes(&mut self, cb: &dyn FilterCallbacks, d: usize) -> Option<Struct> {
    use crate::cel::value::Value;
    let config = self.config.clone();
    let expressions = &config.attributes[d];
    if expressions.is_empty() || std::mem::replace(&mut self.dirs[d].attributes_sent, true) {
      return None;
    }
    let info = cb.stream_info().unwrap_or_default();
    // A request's attributes are read without a response.
    let response = |kind| cb.headers(kind).filter(|_| d == ENC);
    let ctx = crate::format::Context {
      request_headers: cb.headers(HeaderKind::RequestHeaders),
      request_trailers: None,
      response_headers: response(HeaderKind::ResponseHeaders),
      response_trailers: response(HeaderKind::ResponseTrailers),
      local_reply_body: &[],
      info: &info,
    };
    let mut out = Struct::default();
    for (text, program) in expressions {
      let value = program.evaluate(&ctx);
      let kind = match &value {
        Value::Bool(b) => Kind::BoolValue(*b),
        Value::Int(i) => Kind::NumberValue(*i as f64),
        Value::Uint(u) => Kind::NumberValue(*u as f64),
        value => match crate::cel::export::print(value) {
          Some(text) => Kind::StringValue(String::from_utf8_lossy(&text).into_owned()),
          None => continue,
        },
      };
      out.fields.insert(text.clone(), metadata::value(kind));
    }
    Some(out)
  }

  /// `addDynamicMetadata`: the forwarding namespaces of the stream's dynamic metadata.
  fn metadata_context(&self, cb: &dyn FilterCallbacks) -> Metadata {
    let n = &self.effective.forwarding;
    crate::with(|m: &mut Metadata| {
      let Some(source) = cb.dynamic_metadata() else {
        return;
      };
      for ns in &n.untyped {
        if let Some(v) = source.filter_metadata.get(ns) {
          m.filter_metadata.insert(ns.clone(), v.clone());
        }
      }
      for ns in &n.typed {
        if let Some(v) = source.typed_filter_metadata.get(ns) {
          m.typed_filter_metadata.insert(ns.clone(), v.clone());
        }
      }
    })
  }

  /// `headersToProto`: the headers that may be forwarded, by raw value.
  fn headers_proto(
    &self,
    h: Option<&HeaderMap>,
  ) -> envoy_types::pb::envoy::config::core::v3::HeaderMap {
    crate::with(
      |m: &mut envoy_types::pb::envoy::config::core::v3::HeaderMap| {
        for (k, v) in h.into_iter().flat_map(HeaderMap::iter) {
          if self.config.forwards(k) {
            m.headers.push(crate::with(|h: &mut HeaderValue| {
              h.key = String::from_utf8_lossy(k).into_owned();
              h.raw_value = v.to_vec();
            }));
          }
        }
      },
    )
  }

  /// `onStartProcessorCall`: the direction waits, under its message timer.
  fn start_call(&mut self, cb: &mut dyn FilterCallbacks, d: usize, waiting: Waiting) {
    self.dirs[d].waiting = waiting;
    self.dirs[d].new_timeout_received = false;
    if self.dirs[d].body_mode != FULL_DUPLEX {
      self.arm_timer(cb, d, self.config.message_timeout_ms);
    }
  }

  /// `onFinishProcessorCall`.
  fn finish_call(&mut self, d: usize, next: Waiting) {
    self.cancel_timer(d);
    self.dirs[d].waiting = next;
    self.dirs[d].new_timeout_received = false;
  }

  fn finish_calls(&mut self) {
    self.finish_call(DEC, Waiting::Idle);
    self.finish_call(ENC, Waiting::Idle);
  }

  fn arm_timer(&mut self, cb: &mut dyn FilterCallbacks, d: usize, ms: u64) {
    self.cancel_timer(d);
    if self.scheduler.is_none() {
      self.scheduler = cb.new_scheduler().map(Arc::new);
    }
    let Some(scheduler) = self.scheduler.clone() else {
      return;
    };
    self.next_event += 1;
    let event = self.next_event << 1 | d as u64;
    let handle = self
      .config
      .timers
      .schedule(Duration::from_millis(ms), scheduler, event);
    self.dirs[d].timer = Some((handle, event));
  }

  fn cancel_timer(&mut self, d: usize) {
    if let Some((handle, _)) = self.dirs[d].timer.take() {
      self.config.timers.cancel(handle);
    }
  }

  fn continue_if_necessary(&mut self, cb: &mut dyn FilterCallbacks, d: usize) {
    if std::mem::take(&mut self.dirs[d].paused) {
      if d == DEC {
        cb.continue_decoding();
      } else {
        cb.continue_encoding();
      }
    }
  }

  /// `clearAsyncState`: both directions stop waiting and go on.
  fn clear_async_state(&mut self, cb: &mut dyn FilterCallbacks) {
    for d in [DEC, ENC] {
      self.finish_call(d, Waiting::Idle);
      // The streamed chunks the service did not answer go on as they came.
      let chunks = std::mem::take(&mut self.dirs[d].chunks);
      let end_stream = chunks.back().is_some_and(|c| c.1);
      let data: Vec<u8> = chunks.into_iter().flat_map(|(c, _)| c).collect();
      if !data.is_empty() {
        cb.inject_data(direction_of(d), data, end_stream);
      }
      self.clear_watermark(cb, d);
      self.continue_if_necessary(cb, d);
    }
  }

  /// `closeStream`: the stream is reset, unless the service closed it.
  fn close_stream(&mut self, cb: &mut dyn FilterCallbacks) {
    if let Some(mut side) = self.side.take() {
      side.span.close();
      cb.reset_http_stream(side.id);
      self.config.stats.streams_closed.inc();
    }
  }

  /// `closeStreamMaybeGraceful`, then `halfCloseAndDeleteOnRemoteClose`: the request ends, and
  /// the stream goes on without the filter until the service closes it or the remote close
  /// timeout passes.
  fn close_stream_gracefully(&mut self, cb: &mut dyn FilterCallbacks) {
    self.processing_complete = true;
    if let Some(mut side) = self.side.take() {
      side.span.close();
      cb.http_stream_send_data(side.id, &[], true);
      cb.detach_http_stream(side.id, self.config.remote_close_timeout_ms, None);
      self.config.stats.streams_closed.inc();
    }
  }

  fn log_fail_open(&self) {
    self.config.stats.failure_mode_allowed.inc();
  }

  /// `sendImmediateResponse`.
  fn send_immediate_response(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    status: u32,
    details: &str,
    body: Vec<u8>,
    grpc_status: Option<u32>,
    mutation: Option<&HeaderMutation>,
  ) {
    let mut reply = LocalReply {
      status: if status < 200 { 200 } else { status },
      body,
      details: replace_all_empty_space(details),
      grpc_status,
      ..LocalReply::default()
    };
    if let Some(m) = mutation {
      self.local_reply_mutation(m, &mut reply);
    }
    self.sent_immediate_response = true;
    self.config.stats.immediate_responses_sent.inc();
    cb.send_local_reply(reply);
  }

  /// The reply's headers after `m`, applied as `applyHeaderMutations` applies it to headers that
  /// have only the status; its errors only end it early.
  fn local_reply_mutation(&self, m: &HeaderMutation, reply: &mut LocalReply) {
    let mut h = HeaderMap::new();
    h.add(b":status", reply.status.to_string().as_bytes());
    let _ = self.apply_mutation(&mut h, m, false, HeaderKind::ResponseHeaders, false);
    let status = h
      .get(b":status")
      .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u32>().ok());
    if let Some(s) = status {
      reply.status = s;
    }
    let mut touched: Vec<Vec<u8>> = m
      .remove_headers
      .iter()
      .map(|k| k.to_ascii_lowercase().into_bytes())
      .collect();
    touched.extend(
      m.set_headers
        .iter()
        .filter_map(|s| s.header.as_ref())
        .map(|hv| hv.key.to_ascii_lowercase().into_bytes()),
    );
    touched.retain(|k| k != b":status");
    touched.dedup();
    reply.remove_headers = touched.clone();
    reply.headers = h
      .iter()
      .filter(|(k, _)| touched.iter().any(|t| t == k))
      .map(|(k, v)| (k.to_vec(), v.to_vec()))
      .collect();
  }

  /// `MutationUtils::applyHeaderMutations`, but for the deprecated `append` of a header to set,
  /// the way a processor asks for a value to be added to those the header has: a mutation that
  /// sets it fails as a whole, rather than replace what it meant to keep.
  fn apply_mutation(
    &self,
    h: &mut HeaderMap,
    m: &HeaderMutation,
    replacing: bool,
    kind: HeaderKind,
    skip_content_length: bool,
  ) -> Result<(), Failure> {
    let rejected = &self.config.stats.rejected_header_mutations;
    if m
      .set_headers
      .iter()
      .any(|s| crate::deprecated::header_value_option(s).is_err())
    {
      rejected.inc();
      return Err(Failure::Error("header_mutation_set_uses_deprecated_append"));
    }
    if m.remove_headers.len() > MAX_HEADERS_COUNT || m.set_headers.len() > MAX_HEADERS_COUNT {
      rejected.inc();
      return Err(Failure::Error(
        "header_mutation_operation_count_exceeds_limit",
      ));
    }
    for name in &m.remove_headers {
      if !name_is_valid(name.as_bytes()) {
        rejected.inc();
        return Err(Failure::Error(
          "header_mutation_remove_contains_invalid_character",
        ));
      }
      let key = name.to_ascii_lowercase();
      match self
        .config
        .rules
        .check(Operation::Remove, key.as_bytes(), b"")
      {
        Check::Ok => {
          h.remove(key.as_bytes());
        },
        Check::Ignore => rejected.inc(),
        Check::Fail => {
          rejected.inc();
          return Err(Failure::Error("header_mutation_remove_headers_failed"));
        },
      }
    }
    for s in &m.set_headers {
      let Some(hv) = &s.header else {
        continue;
      };
      if skip_content_length && hv.key.eq_ignore_ascii_case("content-length") {
        continue;
      }
      let value = &hv.raw_value[..];
      if !name_is_valid(hv.key.as_bytes()) || !value_is_valid(value) {
        rejected.inc();
        return Err(Failure::Error(
          "header_mutation_set_contains_invalid_character",
        ));
      }
      let key = hv.key.to_ascii_lowercase();
      let key = key.as_bytes();
      let check = if replacing && key == b":method" {
        Check::Ok
      } else {
        self.config.rules.check(Operation::Set, key, value)
      };
      match check {
        Check::Ok => {
          h.remove(key);
          match kind {
            HeaderKind::RequestHeaders => h.add_request_header(key, value),
            HeaderKind::ResponseHeaders => h.add_response_header(key, value),
            HeaderKind::ResponseTrailers => h.add_response_trailer(key, value),
            HeaderKind::RequestTrailers => h.add(key, value),
          }
        },
        Check::Ignore => rejected.inc(),
        Check::Fail => {
          rejected.inc();
          return Err(Failure::Error("header_mutation_set_headers_failed"));
        },
      }
    }
    if byte_size(h) > MAX_HEADERS_BYTES || h.len() > MAX_HEADERS_COUNT {
      rejected.inc();
      return Err(Failure::Error("header_mutation_result_exceeds_limit"));
    }
    Ok(())
  }

  /// Applies `m` to the stream's headers or trailers of `kind`, if it has them.
  fn mutate(
    &self,
    cb: &mut dyn FilterCallbacks,
    kind: HeaderKind,
    m: &HeaderMutation,
    replacing: bool,
  ) -> Result<(), Failure> {
    let Some(h) = cb.headers_mut(kind) else {
      return Ok(());
    };
    let mut copy = h.clone();
    // `processHeaderMutation` keeps a content-length out of headers it would remove.
    let skip_content_length = match kind {
      HeaderKind::RequestHeaders => self.should_remove_content_length(DEC),
      HeaderKind::ResponseHeaders => self.should_remove_content_length(ENC),
      _ => false,
    };
    let result = self.apply_mutation(&mut copy, m, replacing, kind, skip_content_length);
    if let Some(h) = cb.headers_mut(kind) {
      *h = copy;
    }
    result
  }

  /// `onHeaders`.
  fn on_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    end_stream: bool,
  ) -> HeadersStatus {
    match self.open_stream(cb) {
      Open::Error => return HeadersStatus::StopIteration,
      Open::Ignore => return HeadersStatus::Continue,
      Open::Ok => {},
    }
    self.dirs[d].headers_held = true;
    self.dirs[d].no_body = end_stream;
    let request = self.headers_request(cb, d, end_stream);
    self.start_call(cb, d, Waiting::Headers);
    self.send(cb, request);
    self.dirs[d].paused = true;
    HeadersStatus::StopIteration
  }

  /// `buildHeaderRequest`.
  fn headers_request(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    end_stream: bool,
  ) -> ProcessingRequest {
    let headers = crate::with(|h: &mut HttpHeaders| {
      h.headers = Some(self.headers_proto(cb.headers(kind_of(d, false))));
      h.end_of_stream = end_stream;
    });
    let attributes = self.attributes(cb, d);
    crate::with(|r: &mut ProcessingRequest| {
      r.attributes
        .extend(attributes.map(|a| (FILTER_NAME.to_string(), a)));
      r.metadata_context = Some(self.metadata_context(cb));
      r.request = Some(
        if d == DEC {
          Request::RequestHeaders(headers)
        } else {
          Request::ResponseHeaders(headers)
        },
      );
    })
  }

  /// `sendHeadersInObservabilityMode`: the headers go, and the filter chain goes on.
  fn observe_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    end_stream: bool,
  ) -> HeadersStatus {
    match self.open_stream(cb) {
      Open::Error => return HeadersStatus::StopIteration,
      Open::Ignore => return HeadersStatus::Continue,
      Open::Ok => {},
    }
    let mut request = self.headers_request(cb, d, end_stream);
    request.observability_mode = true;
    self.send(cb, request);
    HeadersStatus::Continue
  }

  /// `sendDataInObservabilityMode`: a streamed body goes as it comes; the other modes but none
  /// send nothing.
  fn observe_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    end_stream: bool,
  ) -> DataStatus {
    if self.dirs[d].body_mode != STREAMED {
      return DataStatus::Continue;
    }
    match self.open_stream(cb) {
      Open::Error => return DataStatus::StopIterationNoBuffer,
      Open::Ignore => return DataStatus::Continue,
      Open::Ok => {},
    }
    let body = cb
      .body_mut(received_kind(d))
      .map(|b| b.clone())
      .unwrap_or_default();
    let mut request = self.body_request(cb, d, body, end_stream);
    request.observability_mode = true;
    self.send(cb, request);
    DataStatus::Continue
  }

  /// `onData`, for the body modes this port supports.
  fn on_data(&mut self, cb: &mut dyn FilterCallbacks, d: usize, end_stream: bool) -> DataStatus {
    if end_stream || cb.body_mut(received_kind(d)).is_some_and(|b| !b.is_empty()) {
      self.dirs[d].body_received = true;
    }
    if self.config.observability_mode {
      return self.observe_data(cb, d, end_stream);
    }
    if end_stream {
      self.dirs[d].complete_body_available = true;
    }
    if self.dirs[d].body_replaced {
      if let Some(b) = cb.body_mut(received_kind(d)) {
        b.clear();
      }
      return DataStatus::Continue;
    }
    if self.processing_complete {
      return DataStatus::Continue;
    }
    let s = &mut self.dirs[d];
    if s.waiting == Waiting::Headers
      && !(s.body_mode == STREAMED && self.config.send_body_without_waiting)
      && s.body_mode != FULL_DUPLEX
    {
      s.paused = true;
      return if s.body_mode == BUFFERED {
        DataStatus::StopIterationAndBuffer
      } else {
        DataStatus::StopIterationAndWatermark
      };
    }
    if s.body_mode == STREAMED || s.body_mode == FULL_DUPLEX {
      return self.on_streamed_data(cb, d, end_stream);
    }
    if s.body_mode == BUFFERED_PARTIAL {
      return self.on_partial_data(cb, d, end_stream);
    }
    if s.body_mode != BUFFERED {
      return DataStatus::Continue;
    }
    // `handleDataBufferedMode`.
    if !end_stream {
      s.paused = true;
      return DataStatus::StopIterationAndBuffer;
    }
    match self.open_stream(cb) {
      Open::Error => return DataStatus::StopIterationNoBuffer,
      Open::Ignore => return DataStatus::Continue,
      Open::Ok => {},
    }
    // The chunk joins the buffered body once the hook returns; a chunk that is the buffered
    // body handed on by an earlier filter is the whole body.
    let chunk = cb.body_mut(received_kind(d)).cloned().unwrap_or_default();
    let body = if cb.received_buffered_body(direction_of(d)) {
      chunk
    } else {
      let mut body = cb.body_mut(buffered_kind(d)).cloned().unwrap_or_default();
      body.extend_from_slice(&chunk);
      body
    };
    self.send_body(cb, d, body, true);
    self.dirs[d].paused = true;
    DataStatus::StopIterationAndBuffer
  }

  /// `handleDataStreamedMode`: each chunk goes to the service, and on once it answers.
  fn on_streamed_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    end_stream: bool,
  ) -> DataStatus {
    let empty = cb.body_mut(received_kind(d)).is_none_or(|b| b.is_empty());
    if !empty || end_stream {
      match self.open_stream(cb) {
        Open::Error => return DataStatus::StopIterationNoBuffer,
        Open::Ignore => return DataStatus::Continue,
        Open::Ok => {},
      }
      let waiting = if self.dirs[d].waiting == Waiting::Headers {
        Waiting::Headers
      } else {
        Waiting::StreamedBody
      };
      let chunk = cb
        .body_mut(received_kind(d))
        .map(std::mem::take)
        .unwrap_or_default();
      self.send_streamed_chunk(cb, d, chunk, waiting, end_stream);
    }
    // `getBodyCallbackResultInStreamedMode`, with `ext_proc_return_stop_iteration` on.
    self.dirs[d].paused = true;
    DataStatus::StopIterationNoBuffer
  }

  /// `handleDataBufferedPartialMode`: chunks are kept until the body ends or they pass the buffer
  /// limit, and then go to the service as one; once it answers, the rest of the body passes.
  fn on_partial_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    end_stream: bool,
  ) -> DataStatus {
    if self.dirs[d].partial_body_processed {
      self.dirs[d].headers_held = false;
      return DataStatus::Continue;
    }
    let chunk = cb
      .body_mut(received_kind(d))
      .map(std::mem::take)
      .unwrap_or_default();
    self.enqueue(cb, d, chunk, end_stream);
    if self.dirs[d].waiting == Waiting::BufferedPartialBody {
      self.dirs[d].paused = true;
      return DataStatus::StopIterationNoBuffer;
    }
    if end_stream || self.queue_over_limit(cb, d) {
      // `sendStreamChunk`. Paused first: a stream that fails open sends the kept chunks on, this
      // one's included, and then releases what this hook holds back.
      self.dirs[d].paused = true;
      match self.open_stream(cb) {
        Open::Error => self.dirs[d].paused = false,
        Open::Ignore => {},
        Open::Ok => self.send_partial(cb, d, end_stream),
      }
    }
    DataStatus::StopIterationNoBuffer
  }

  /// `queueOverHighLimit`.
  fn queue_over_limit(&self, cb: &dyn FilterCallbacks, d: usize) -> bool {
    self.kept(d) > cb.buffer_limit()
  }

  fn kept(&self, d: usize) -> u64 {
    self.dirs[d].chunks.iter().map(|c| c.0.len() as u64).sum()
  }

  /// `enqueueStreamingChunk`.
  fn enqueue(&mut self, cb: &mut dyn FilterCallbacks, d: usize, chunk: Vec<u8>, end_stream: bool) {
    self.dirs[d].chunks.push_back((chunk, end_stream));
    if self.queue_over_limit(cb, d)
      && !std::mem::replace(&mut self.dirs[d].watermark_requested, true)
    {
      cb.watermark(direction_of(d), true);
    }
  }

  /// `clearWatermark`.
  fn clear_watermark(&mut self, cb: &mut dyn FilterCallbacks, d: usize) {
    if std::mem::take(&mut self.dirs[d].watermark_requested) {
      cb.watermark(direction_of(d), false);
    }
  }

  /// `queueBelowLowLimit`, then `clearWatermark`.
  fn clear_watermark_below_half(&mut self, cb: &mut dyn FilterCallbacks, d: usize) {
    if self.kept(d) < cb.buffer_limit() / 2 {
      self.clear_watermark(cb, d);
    }
  }

  /// The kept chunks go to the service as one, and stay kept until it answers.
  fn send_partial(&mut self, cb: &mut dyn FilterCallbacks, d: usize, end_stream: bool) {
    let (body, _) = self.dirs[d].consolidate();
    let request = self.body_request(cb, d, body, end_stream);
    self.start_call(cb, d, Waiting::BufferedPartialBody);
    self.send(cb, request);
  }

  /// `sendStreamedBodyChunk`: in pieces of at most `max_streamed_body_chunk_size`.
  fn send_streamed_chunk(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    mut data: Vec<u8>,
    waiting: Waiting,
    end_stream: bool,
  ) {
    let max = self
      .effective
      .max_streamed_body_chunk_size
      .map_or(usize::MAX, |m| m as usize);
    if data.len() <= max {
      self.send_chunk(cb, d, data, waiting, end_stream);
      return;
    }
    while !data.is_empty() {
      let rest = data.split_off(max.min(data.len()));
      let chunk = std::mem::replace(&mut data, rest);
      let chunk_end_stream = data.is_empty() && end_stream;
      self.send_chunk(cb, d, chunk, waiting, chunk_end_stream);
    }
  }

  fn send_chunk(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    chunk: Vec<u8>,
    waiting: Waiting,
    end_stream: bool,
  ) {
    if self.dirs[d].body_mode == FULL_DUPLEX {
      // The service answers with what goes on, so nothing is kept.
      let request = self.body_request(cb, d, chunk, end_stream);
      self.start_call(cb, d, waiting);
      self.send(cb, request);
      return;
    }
    let request = self.body_request(cb, d, chunk.clone(), end_stream);
    self.enqueue(cb, d, chunk, end_stream);
    self.start_call(cb, d, waiting);
    self.send(cb, request);
  }

  /// `sendBufferedDataInStreamedMode`: what the filter chain holds goes as a chunk.
  fn send_buffered_streamed(&mut self, cb: &mut dyn FilterCallbacks, d: usize, end_stream: bool) {
    let eos_sent = self.dirs[d].eos_sent_with_body;
    if let Some(buffered) = cb.body_mut(buffered_kind(d)) {
      if !buffered.is_empty() || (end_stream && !eos_sent) {
        let chunk = std::mem::take(buffered);
        self.send_streamed_chunk(cb, d, chunk, Waiting::StreamedBody, end_stream);
      }
    }
    self.clear_watermark_below_half(cb, d);
  }

  /// `sendBodyChunk`, for a buffered body.
  fn send_body(&mut self, cb: &mut dyn FilterCallbacks, d: usize, body: Vec<u8>, end_stream: bool) {
    let request = self.body_request(cb, d, body, end_stream);
    self.start_call(cb, d, Waiting::BufferedBody);
    self.send(cb, request);
  }

  /// `setupBodyChunk`.
  fn body_request(
    &mut self,
    cb: &dyn FilterCallbacks,
    d: usize,
    body: Vec<u8>,
    end_stream: bool,
  ) -> ProcessingRequest {
    self.dirs[d].eos_sent_with_body |= end_stream;
    let body = crate::with(|b: &mut HttpBody| {
      b.body = body;
      b.end_of_stream = end_stream;
    });
    let attributes = self.attributes(cb, d);
    crate::with(|r: &mut ProcessingRequest| {
      r.attributes
        .extend(attributes.map(|a| (FILTER_NAME.to_string(), a)));
      r.metadata_context = Some(self.metadata_context(cb));
      r.request = Some(
        if d == DEC {
          Request::RequestBody(body)
        } else {
          Request::ResponseBody(body)
        },
      );
    })
  }

  /// `shouldRemoveContentLength`, for the body modes this port supports.
  fn should_remove_content_length(&self, d: usize) -> bool {
    let s = &self.dirs[d];
    !self.config.allow_content_length_header
      && (s.body_mode == STREAMED
        || s.body_mode == FULL_DUPLEX
        || s.body_mode == BUFFERED_PARTIAL
        || (s.body_mode == BUFFERED && !s.send_headers))
  }

  /// Removes the `content-length` of headers whose body the service may change unseen.
  fn remove_content_length(&self, cb: &mut dyn FilterCallbacks, d: usize) {
    if self.processing_complete || !self.should_remove_content_length(d) {
      return;
    }
    if let Some(h) = cb.headers_mut(kind_of(d, false)) {
      h.remove(b"content-length");
    }
  }

  /// `onTrailers`.
  fn on_trailers(&mut self, cb: &mut dyn FilterCallbacks, d: usize) -> TrailersStatus {
    if self.processing_complete {
      return TrailersStatus::Continue;
    }
    if self.dirs[d].send_trailers && self.config.observability_mode {
      match self.open_stream(cb) {
        Open::Error => return TrailersStatus::StopIteration,
        Open::Ignore => return TrailersStatus::Continue,
        Open::Ok => {},
      }
      self.send_trailers(cb, d, true);
      return TrailersStatus::Continue;
    }
    let s = &mut self.dirs[d];
    let body_delivered = std::mem::replace(&mut s.complete_body_available, true);
    s.trailers_held = true;
    if s.waiting != Waiting::Idle && s.body_mode != FULL_DUPLEX {
      s.paused = true;
      return TrailersStatus::StopIteration;
    }
    let buffered = (!body_delivered && s.body_mode == BUFFERED)
      .then(|| cb.body_mut(buffered_kind(d)).cloned())
      .flatten();
    if let Some(body) = buffered {
      // The trailers say the buffered body is complete.
      match self.open_stream(cb) {
        Open::Error => return TrailersStatus::StopIteration,
        Open::Ignore => return TrailersStatus::Continue,
        Open::Ok => {},
      }
      self.send_body(cb, d, body, false);
      self.dirs[d].paused = true;
      return TrailersStatus::StopIteration;
    }
    let s = &self.dirs[d];
    if !body_delivered && s.body_mode == BUFFERED_PARTIAL && !s.chunks.is_empty() {
      // The trailers say the kept chunks are all of the body. Paused first, as for a chunk.
      self.dirs[d].paused = true;
      match self.open_stream(cb) {
        Open::Error => self.dirs[d].paused = false,
        Open::Ignore => {},
        Open::Ok => self.send_partial(cb, d, false),
      }
      return TrailersStatus::StopIteration;
    }
    let s = &mut self.dirs[d];
    if !s.send_trailers {
      return TrailersStatus::Continue;
    }
    match self.open_stream(cb) {
      Open::Error => return TrailersStatus::StopIteration,
      Open::Ignore => return TrailersStatus::Continue,
      Open::Ok => {},
    }
    self.send_trailers(cb, d, false);
    self.dirs[d].paused = true;
    TrailersStatus::StopIteration
  }

  /// `sendTrailers`, at most once per direction.
  fn send_trailers(&mut self, cb: &mut dyn FilterCallbacks, d: usize, observability_mode: bool) {
    if std::mem::replace(&mut self.dirs[d].trailers_sent, true) {
      return;
    }
    let trailers = crate::with(|t: &mut HttpTrailers| {
      t.trailers = Some(self.headers_proto(cb.headers(kind_of(d, true))));
    });
    let attributes = self.attributes(cb, d);
    let request = crate::with(|r: &mut ProcessingRequest| {
      r.observability_mode = observability_mode;
      r.attributes
        .extend(attributes.map(|a| (FILTER_NAME.to_string(), a)));
      r.metadata_context = Some(self.metadata_context(cb));
      r.request = Some(
        if d == DEC {
          Request::RequestTrailers(trailers)
        } else {
          Request::ResponseTrailers(trailers)
        },
      );
    });
    if !observability_mode {
      let waiting = match self.dirs[d].waiting {
        Waiting::Idle => Waiting::Trailers,
        w => w,
      };
      self.start_call(cb, d, waiting);
    }
    self.send(cb, request);
  }

  /// `setDynamicMetadata`: the response's metadata of the receiving namespaces, merged.
  fn set_dynamic_metadata(&self, cb: &mut dyn FilterCallbacks, r: &ProcessingResponse) {
    let n = &self.effective.receiving;
    let Some(m) = cb.dynamic_metadata_mut() else {
      return;
    };
    if let Some(s) = &r.dynamic_metadata {
      for (ns, v) in &s.fields {
        if n.untyped.contains(ns) {
          let fields = match &v.kind {
            Some(envoy_types::pb::google::protobuf::value::Kind::StructValue(s)) => s.clone(),
            _ => Default::default(),
          };
          metadata::merge(m, ns, fields);
        }
      }
    }
    for (ns, any) in &r.typed_dynamic_metadata {
      if n.typed.contains(ns) {
        metadata::merge_typed(m, ns, any.clone());
      }
    }
  }

  /// `clearRouteCache`, which only the request's responses do.
  fn clear_route_cache(&self, cb: &mut dyn FilterCallbacks, d: usize, common: &CommonResponse) {
    if d != DEC {
      return;
    }
    let stats = &self.config.stats;
    if common.header_mutation.is_none() {
      if common.clear_route_cache {
        stats.clear_route_cache_ignored.inc();
      }
      return;
    }
    match RouteCacheAction::try_from(self.config.route_cache_action) {
      Ok(RouteCacheAction::Default) if common.clear_route_cache => cb.clear_route_cache(),
      Ok(RouteCacheAction::Clear) => cb.clear_route_cache(),
      Ok(RouteCacheAction::Retain) if common.clear_route_cache => {
        stats.clear_route_cache_disabled.inc();
      },
      _ => {},
    }
  }

  /// `handleHeadersResponse`.
  fn handle_headers_response(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    r: &HeadersResponse,
  ) -> Result<(), Failure> {
    if self.dirs[d].waiting != Waiting::Headers {
      return Err(Failure::Spurious("spurious message"));
    }
    let common = r.response.clone().unwrap_or_default();
    let replacing = common.status == ResponseStatus::ContinueAndReplace as i32;
    if let Some(m) = &common.header_mutation {
      if self.dirs[d].headers_held {
        self.mutate(cb, kind_of(d, false), m, replacing)?;
      }
    }
    self.clear_route_cache(cb, d, &common);
    let s = &self.dirs[d];
    // `getCallbackStateAfterHeaderResp`.
    let next = if replacing {
      Waiting::Idle
    } else if (s.body_mode == STREAMED
      && self.config.send_body_without_waiting
      && !s.chunks.is_empty())
      || (s.body_mode == FULL_DUPLEX && s.body_received)
    {
      Waiting::StreamedBody
    } else if s.body_mode == FULL_DUPLEX && s.trailers_held {
      Waiting::Trailers
    } else {
      Waiting::Idle
    };
    self.finish_call(d, next);
    if replacing {
      // `handleHeaderContinueAndReplace`: nothing more of this direction goes to the service.
      if let Some(m) = &common.body_mutation {
        if let Some(h) = cb.headers_mut(kind_of(d, false)) {
          h.remove(b"content-length");
        }
        self.dirs[d].body_replaced = true;
        match cb.body_mut(buffered_kind(d)) {
          Some(body) => apply_body_mutation(m, body),
          None => {
            let mut body = Vec::new();
            apply_body_mutation(m, &mut body);
            cb.append_body(buffered_kind(d), &body);
          },
        }
      }
      let s = &mut self.dirs[d];
      s.chunks.clear();
      s.body_mode = NONE;
      s.send_trailers = false;
      self.clear_watermark(cb, d);
      self.dirs[d].headers_held = false;
      self.continue_if_necessary(cb, d);
      return Ok(());
    }
    // `handleHeaderContinue`.
    let s = &self.dirs[d];
    if !s.no_body && s.complete_body_available && s.body_mode != NONE {
      // `handleCompleteBodyAvailable`: the body came while the headers were with the service.
      let end_stream = !s.trailers_held;
      if s.waiting != Waiting::Idle {
        // Streamed chunks are with the service: what the chain holds follows them.
        self.send_buffered_streamed(cb, d, end_stream);
        return Ok(());
      }
      if let Some(body) = cb.body_mut(buffered_kind(d)).cloned() {
        if s.body_mode == STREAMED && self.effective.max_streamed_body_chunk_size.is_some() {
          self.send_buffered_streamed(cb, d, end_stream);
        } else {
          self.send_body(cb, d, body, end_stream);
        }
        self.clear_watermark(cb, d);
        return Ok(());
      }
    } else if !s.no_body && s.body_mode == BUFFERED {
      // The headers wait for the body, which may still change them.
      self.clear_watermark(cb, d);
      return Ok(());
    } else if !s.no_body && s.body_mode == BUFFERED_PARTIAL {
      // `handleBufferedPartialMode`: what the chain holds joins the kept chunks.
      if let Some(b) = cb.body_mut(buffered_kind(d)).filter(|b| !b.is_empty()) {
        let chunk = std::mem::take(b);
        self.enqueue(cb, d, chunk, false);
      }
      if self.queue_over_limit(cb, d) {
        self.send_partial(cb, d, false);
      } else {
        self.clear_watermark(cb, d);
      }
      return Ok(());
    } else if !s.no_body && (s.body_mode == STREAMED || s.body_mode == FULL_DUPLEX) {
      self.send_buffered_streamed(cb, d, false);
      self.dirs[d].headers_held = false;
      cb.inject_headers(direction_of(d), false);
      return Ok(());
    }
    self.trailers_and_cleanup(cb, d);
    Ok(())
  }

  /// `handleTrailersAndCleanup`.
  fn trailers_and_cleanup(&mut self, cb: &mut dyn FilterCallbacks, d: usize) {
    let s = &mut self.dirs[d];
    if s.send_trailers && s.trailers_held {
      self.send_trailers(cb, d, false);
      self.clear_watermark(cb, d);
      return;
    }
    s.headers_held = false;
    self.continue_if_necessary(cb, d);
    self.clear_watermark(cb, d);
  }

  /// `handleBodyResponse`.
  fn handle_body_response(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    r: &BodyResponse,
  ) -> Result<(), Failure> {
    let common = r.response.clone().unwrap_or_default();
    let should_continue = match self.dirs[d].waiting {
      Waiting::BufferedBody => {
        self.handle_buffered_body(cb, d, &common)?;
        true
      },
      Waiting::StreamedBody => self.handle_streamed_body(cb, d, &common)?,
      Waiting::BufferedPartialBody => self.handle_partial_body(cb, d, &common)?,
      _ => return Err(Failure::Spurious("spurious message")),
    };
    self.clear_route_cache(cb, d, &common);
    // `finalizeBodyResponse`.
    let s = &mut self.dirs[d];
    s.headers_held = false;
    if s.send_trailers && s.trailers_held && s.chunks.is_empty() {
      self.send_trailers(cb, d, false);
    } else if should_continue || (s.trailers_held && s.chunks.is_empty()) {
      self.continue_if_necessary(cb, d);
    }
    Ok(())
  }

  /// `handleBufferedBodyCallback`.
  fn handle_buffered_body(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    common: &CommonResponse,
  ) -> Result<(), Failure> {
    if let Some(m) = &common.header_mutation {
      if self.dirs[d].headers_held {
        let replacing = common.status == ResponseStatus::ContinueAndReplace as i32;
        self.mutate(cb, kind_of(d, false), m, replacing)?;
      }
    }
    if let Some(m) = &common.body_mutation {
      self.validate_content_length(cb, d, m)?;
      if let Some(body) = cb.body_mut(buffered_kind(d)) {
        apply_body_mutation(m, body);
      }
    }
    self.clear_watermark(cb, d);
    self.finish_call(d, Waiting::Idle);
    Ok(())
  }

  /// `handleBufferedPartialBodyCallback`: the answer to the kept chunks, which go on with what
  /// came since; the rest of the body passes.
  fn handle_partial_body(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    common: &CommonResponse,
  ) -> Result<bool, Failure> {
    let Some((mut chunk, end_stream)) = self.dirs[d].chunks.pop_front() else {
      return Err(Failure::Error("Invalid chunk in partial body callback"));
    };
    self.clear_watermark_below_half(cb, d);
    if let Some(m) = &common.header_mutation {
      if self.dirs[d].headers_held {
        let replacing = common.status == ResponseStatus::ContinueAndReplace as i32;
        self.mutate(cb, kind_of(d, false), m, replacing)?;
      }
    }
    if let Some(m) = &common.body_mutation {
      apply_body_mutation(m, &mut chunk);
    }
    if !chunk.is_empty() {
      cb.inject_data(direction_of(d), chunk, end_stream);
    }
    self.finish_call(d, Waiting::Idle);
    let s = &mut self.dirs[d];
    if s.chunks.iter().any(|c| !c.0.is_empty()) {
      let (rest, end_stream) = s.consolidate();
      s.chunks.clear();
      if !end_stream {
        // As Envoy's queue keeps the merged chunk without its data: held trailers pass
        // unprocessed, and later ones first send the service an empty body.
        s.chunks.push_back((Vec::new(), false));
      }
      cb.inject_data(direction_of(d), rest, end_stream);
    }
    self.clear_watermark(cb, d);
    self.dirs[d].partial_body_processed = true;
    Ok(true)
  }

  /// `handleStreamedBodyCallback`: the answer to the oldest chunk, which then goes on. Whether it
  /// ended the body.
  fn handle_streamed_body(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    common: &CommonResponse,
  ) -> Result<bool, Failure> {
    let mutation = common.body_mutation.as_ref();
    if let Some(BodyMutationKind::StreamedResponse(r)) = mutation.and_then(|m| m.mutation.as_ref())
    {
      if self.dirs[d].body_mode != FULL_DUPLEX {
        return Err(Failure::Spurious(
          "spurious message: streamed_response is received while body_mode_ is not \
           FULL_DUPLEX_STREAMED",
        ));
      }
      // `handleDuplexStreamedBodyResponse`: the answer goes on as it is.
      cb.inject_data(direction_of(d), r.body.clone(), r.end_of_stream);
      let next = if r.end_of_stream {
        Waiting::Idle
      } else {
        Waiting::StreamedBody
      };
      self.finish_call(d, next);
      return Ok(r.end_of_stream);
    }
    if self.dirs[d].body_mode == FULL_DUPLEX {
      return Err(Failure::Spurious(
        "spurious message: Normal body mutation response is received while body_mode_ is \
         FULL_DUPLEX_STREAMED",
      ));
    }
    let Some((mut chunk, end_stream)) = self.dirs[d].chunks.pop_front() else {
      return Ok(false);
    };
    self.clear_watermark_below_half(cb, d);
    if let Some(m) = mutation {
      apply_body_mutation(m, &mut chunk);
    }
    cb.inject_data(direction_of(d), chunk, end_stream);
    let next = if self.dirs[d].chunks.is_empty() {
      Waiting::Idle
    } else {
      Waiting::StreamedBody
    };
    self.finish_call(d, next);
    Ok(end_stream)
  }

  /// `validateContentLength`: a new body must be as long as the held headers say.
  fn validate_content_length(
    &self,
    cb: &dyn FilterCallbacks,
    d: usize,
    m: &BodyMutation,
  ) -> Result<(), Failure> {
    if !self.dirs[d].headers_held {
      return Ok(());
    }
    let Some(length) = cb
      .headers(kind_of(d, false))
      .and_then(|h| h.get(b"content-length"))
      .and_then(simple_atoi_u64)
    else {
      return Ok(());
    };
    let body = match &m.mutation {
      Some(BodyMutationKind::Body(b)) => b.len(),
      _ => 0,
    };
    if length != body as u64 {
      return Err(Failure::Error(
        "mismatch between content length and the length of the mutated body",
      ));
    }
    Ok(())
  }

  /// `handleTrailersResponse`.
  fn handle_trailers_response(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    d: usize,
    r: &TrailersResponse,
  ) -> Result<(), Failure> {
    if self.dirs[d].waiting != Waiting::Trailers && self.dirs[d].body_mode != FULL_DUPLEX {
      return Err(Failure::Spurious("spurious message"));
    }
    self.dirs[d].waiting = Waiting::Trailers;
    if let Some(m) = &r.header_mutation {
      if self.dirs[d].trailers_held {
        self.mutate(cb, kind_of(d, true), m, false)?;
      }
    }
    self.dirs[d].trailers_held = false;
    self.finish_call(d, Waiting::Idle);
    self.continue_if_necessary(cb, d);
    Ok(())
  }

  /// `onNewTimeout`.
  fn on_new_timeout(&mut self, cb: &mut dyn FilterCallbacks, t: &ProtoDuration) {
    let config = self.config.clone();
    let stats = &config.stats;
    let ms = (t.seconds >= 0 && t.nanos >= 0 && t.seconds <= i64::MAX / 1000).then(|| millis(t));
    let Some(ms) = ms.filter(|ms| *ms >= 1 && *ms <= self.config.max_message_timeout_ms) else {
      stats.override_message_timeout_ignored.inc();
      return;
    };
    let mut restarted = false;
    for d in [DEC, ENC] {
      if self.dirs[d].timer.is_some() && !self.dirs[d].new_timeout_received {
        self.arm_timer(cb, d, ms);
        self.dirs[d].new_timeout_received = true;
        restarted = true;
      }
    }
    if restarted {
      stats.override_message_timeout_received.inc();
    } else {
      stats.override_message_timeout_ignored.inc();
    }
  }

  /// The response's `mode_override`, if the filter allows one now: whether it did, and so what the
  /// request body mode was.
  fn apply_mode_override(&mut self, r: &ProcessingResponse) -> Option<i32> {
    let c = &self.config;
    let o = r.mode_override.as_ref()?;
    if !c.allow_mode_override
      || c.send_body_without_waiting
      || c.mode.request_body == FULL_DUPLEX
      || c.mode.response_body == FULL_DUPLEX
      || !self.dirs.iter().any(|d| d.waiting == Waiting::Headers)
    {
      return None;
    }
    let m = c.mode.overridden(o);
    if !c.allowed_override_modes.is_empty() && !c.allowed_override_modes.contains(&m.key()) {
      return None;
    }
    if m.unsupported_body().is_some() {
      return None;
    }
    let old = self.dirs[DEC].body_mode;
    self.set_mode(m);
    Some(old)
  }

  /// `handleStandaloneModeOverride`: an override alone may turn the request body full-duplex
  /// while its headers are with the service, and what the chain holds goes to it at once.
  fn standalone_override(&mut self, cb: &mut dyn FilterCallbacks, old_body: i32) -> bool {
    let s = &self.dirs[DEC];
    if s.waiting != Waiting::Headers
      || (old_body != STREAMED && old_body != NONE)
      || s.body_mode != FULL_DUPLEX
      || !s.send_trailers
    {
      return false;
    }
    let end_stream = s.complete_body_available && !s.trailers_held;
    self.cancel_timer(DEC);
    if let Some(b) = cb.body_mut(buffered_kind(DEC)) {
      if !b.is_empty() || end_stream {
        let chunk = std::mem::take(b);
        self.send_streamed_chunk(cb, DEC, chunk, Waiting::Headers, end_stream);
      }
    }
    if self.dirs[DEC].trailers_held {
      self.send_trailers(cb, DEC, false);
    }
    true
  }

  /// `onReceiveMessage`.
  fn on_receive_message(&mut self, cb: &mut dyn FilterCallbacks, r: ProcessingResponse) {
    if self.config.observability_mode || self.processing_complete {
      return;
    }
    if let Some(t) = &r.override_message_timeout {
      self.on_new_timeout(cb, t);
      return;
    }
    if let Some(old_body) = self.apply_mode_override(&r) {
      if r.response.is_none() && self.standalone_override(cb, old_body) {
        return;
      }
    }
    let eos_seen = match &r.response {
      Some(Response::RequestBody(b)) => self.dirs[DEC].eos_seen_in_body(b),
      Some(Response::ResponseBody(b)) => self.dirs[ENC].eos_seen_in_body(b),
      _ => false,
    };
    let result = match &r.response {
      Some(Response::RequestHeaders(h)) => {
        self.set_dynamic_metadata(cb, &r);
        self.handle_headers_response(cb, DEC, h)
      },
      Some(Response::ResponseHeaders(h)) => {
        self.set_dynamic_metadata(cb, &r);
        self.handle_headers_response(cb, ENC, h)
      },
      Some(Response::RequestTrailers(t)) => {
        self.set_dynamic_metadata(cb, &r);
        self.handle_trailers_response(cb, DEC, t)
      },
      Some(Response::ResponseTrailers(t)) => {
        self.set_dynamic_metadata(cb, &r);
        self.handle_trailers_response(cb, ENC, t)
      },
      Some(Response::RequestBody(b)) => {
        self.set_dynamic_metadata(cb, &r);
        self.handle_body_response(cb, DEC, b)
      },
      Some(Response::ResponseBody(b)) => {
        self.set_dynamic_metadata(cb, &r);
        self.handle_body_response(cb, ENC, b)
      },
      Some(Response::StreamedImmediateResponse(_)) => {
        self.set_dynamic_metadata(cb, &r);
        Err(Failure::Spurious("unhandled message"))
      },
      Some(Response::ImmediateResponse(i)) => {
        if self.config.disable_immediate_response {
          Err(Failure::Spurious(
            "unhandled immediate response due to config disabled it",
          ))
        } else {
          self.set_dynamic_metadata(cb, &r);
          self.processing_complete = true;
          self.finish_calls();
          self.close_stream_gracefully(cb);
          self.config.stats.stream_msgs_received.inc();
          self.immediate_response(cb, i);
          return;
        }
      },
      _ => Err(Failure::Spurious("unhandled message")),
    };
    match result {
      Ok(()) => {
        self.config.stats.stream_msgs_received.inc();
        self.close_if_last_response(cb, &r, eos_seen);
      },
      Err(Failure::Spurious(message)) => {
        self.config.stats.spurious_msgs_received.inc();
        if self.failure_mode_allow() {
          self.log_fail_open();
          self.close_stream(cb);
          self.clear_async_state(cb);
          self.processing_complete = true;
        } else {
          self.handle_error_response(cb, message);
        }
      },
      Err(Failure::Error(message)) => {
        self.config.stats.stream_msgs_received.inc();
        self.handle_error_response(cb, message);
      },
    }
  }

  fn immediate_response(&mut self, cb: &mut dyn FilterCallbacks, i: &ImmediateResponse) {
    let status = i.status.as_ref().map_or(200, |s| s.code.max(0) as u32);
    let grpc_status = i.grpc_status.as_ref().map(|s| s.status);
    self.send_immediate_response(
      cb,
      status,
      &i.details,
      i.body.clone(),
      grpc_status,
      i.headers.as_ref(),
    );
  }

  /// `handleErrorResponse`.
  fn handle_error_response(&mut self, cb: &mut dyn FilterCallbacks, message: &str) {
    self.processing_complete = true;
    self.finish_calls();
    self.close_stream(cb);
    let status = self.config.status_on_error;
    self.send_immediate_response(cb, status, message, Vec::new(), None, None);
  }

  /// `closeGrpcStreamIfLastRespReceived`.
  fn close_if_last_response(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    r: &ProcessingResponse,
    eos_seen: bool,
  ) {
    if self.side.is_none() {
      return;
    }
    let (d, last) = match &r.response {
      Some(Response::RequestHeaders(_)) => (DEC, self.dirs[DEC].last_after_headers()),
      Some(Response::ResponseHeaders(_)) => (ENC, self.dirs[ENC].last_after_headers()),
      Some(Response::RequestBody(_)) => (DEC, self.dirs[DEC].last_after_body(eos_seen)),
      Some(Response::ResponseBody(_)) => (ENC, self.dirs[ENC].last_after_body(eos_seen)),
      Some(Response::RequestTrailers(_)) => (DEC, true),
      Some(Response::ResponseTrailers(_)) => (ENC, true),
      _ => return,
    };
    self.dirs[d].last_response = last;
    if last && self.dirs[1 - d].no_more_external_process() {
      self.close_stream_gracefully(cb);
    }
  }

  /// `onGrpcError`.
  fn on_grpc_error(&mut self, cb: &mut dyn FilterCallbacks, status: u32, message: &str) {
    let stats = &self.config.stats;
    stats.streams_failed.inc();
    if self.processing_complete {
      return;
    }
    stats.server_half_closed.inc();
    if self.failure_mode_allow() {
      self.on_grpc_close(cb);
      self.log_fail_open();
      return;
    }
    self.processing_complete = true;
    self.finish_calls();
    self.close_stream(cb);
    let code = if status == grpc::INVALID_CODE {
      "-1".to_string()
    } else {
      status.to_string()
    };
    let details = format!("ext_proc_error_gRPC_error_{code}{{{message}}}");
    let status = self.config.status_on_error;
    self.send_immediate_response(cb, status, &details, Vec::new(), None, None);
  }

  /// `onGrpcCloseWithStatus`: the stream is over, and the stream goes on unprocessed.
  fn on_grpc_close(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.processing_complete {
      return;
    }
    self.processing_complete = true;
    self.config.stats.streams_closed.inc();
    self.config.stats.server_half_closed.inc();
    self.close_stream(cb);
    self.clear_async_state(cb);
  }

  /// `onMessageTimeout`.
  fn on_message_timeout(&mut self, cb: &mut dyn FilterCallbacks) {
    self.config.stats.message_timeouts.inc();
    self.processing_complete = true;
    self.close_stream(cb);
    if self.failure_mode_allow() {
      self.log_fail_open();
      self.clear_async_state(cb);
      return;
    }
    self.finish_calls();
    self.send_immediate_response(
      cb,
      DEADLINE_EXCEEDED_REPLY,
      "ext_proc_error_per-message_timeout_exceeded",
      Vec::new(),
      None,
      None,
    );
  }

  /// `onRemoteClose`, with the message that `enhancedGrpcMessage` adds the stream's response
  /// code details to.
  fn on_closed(&mut self, cb: &mut dyn FilterCallbacks, closed: Closed) {
    let Some(mut side) = self.side.take() else {
      return;
    };
    side.span.remote_close(closed.status);
    if closed.reset {
      cb.reset_http_stream(side.id);
    }
    if closed.status == 0 {
      self.on_grpc_close(cb);
      return;
    }
    let details = cb.http_stream_details(side.id).unwrap_or_default();
    let message = match (closed.message.is_empty(), details.is_empty()) {
      (true, _) => details,
      (false, true) => closed.message,
      (false, false) => format!("{}{{{details}}}", closed.message),
    };
    self.on_grpc_error(cb, closed.status, &message);
  }

  fn side_is(&self, id: u64) -> bool {
    self.side.as_ref().is_some_and(|s| s.id == id)
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.merge_per_route(cb);
    if self.dirs[DEC].send_headers && self.config.observability_mode {
      return self.observe_headers(cb, DEC, end_stream);
    }
    if end_stream {
      self.dirs[DEC].complete_body_available = true;
    }
    let status = if self.dirs[DEC].send_headers {
      self.on_headers(cb, DEC, end_stream)
    } else {
      HeadersStatus::Continue
    };
    self.remove_content_length(cb, DEC);
    status
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    self.on_data(cb, DEC, end_stream)
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.on_trailers(cb, DEC)
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.merge_per_route(cb);
    if self.dirs[ENC].send_headers && self.config.observability_mode {
      return self.observe_headers(cb, ENC, end_stream);
    }
    if end_stream {
      self.dirs[ENC].complete_body_available = true;
    }
    let status = if !self.processing_complete && self.dirs[ENC].send_headers {
      self.on_headers(cb, ENC, end_stream)
    } else {
      HeadersStatus::Continue
    };
    self.remove_content_length(cb, ENC);
    if self.dirs[ENC].no_external_process() && self.dirs[DEC].no_more_external_process() {
      self.close_stream_gracefully(cb);
    }
    status
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    self.on_data(cb, ENC, end_stream)
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.on_trailers(cb, ENC)
  }

  fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
    let Some(d) = [DEC, ENC]
      .into_iter()
      .find(|d| self.dirs[*d].timer.is_some_and(|(_, e)| e == event_id))
    else {
      return;
    };
    self.dirs[d].timer = None;
    self.on_message_timeout(cb);
  }

  fn on_http_stream_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    headers: &HeaderMap,
    end_stream: bool,
  ) {
    let Some(side) = self.side.as_mut().filter(|s| s.id == stream_id) else {
      return;
    };
    if let Some(closed) = side.reader.on_headers(headers, end_stream) {
      self.on_closed(cb, closed);
    }
  }

  fn on_http_stream_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
  ) {
    let Some(side) = self.side.as_mut().filter(|s| s.id == stream_id) else {
      return;
    };
    let (messages, mut closed) = side.reader.on_data(data, end_stream);
    for m in messages {
      if !self.side_is(stream_id) {
        return;
      }
      match ProcessingResponse::decode(&m[..]) {
        Ok(r) => self.on_receive_message(cb, r),
        Err(_) => {
          closed = Some(Closed {
            status: grpc::INTERNAL,
            message: String::new(),
            reset: !end_stream,
          });
          break;
        },
      }
    }
    if let Some(c) = closed.filter(|_| self.side_is(stream_id)) {
      self.on_closed(cb, c);
    }
  }

  fn on_http_stream_trailers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    trailers: &HeaderMap,
  ) {
    if self.side_is(stream_id) {
      self.on_closed(cb, Reader::on_trailers(trailers));
    }
  }

  fn on_http_stream_reset(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    if self.side_is(stream_id) {
      self.on_closed(
        cb,
        Closed {
          status: grpc::INTERNAL,
          message: String::new(),
          reset: false,
        },
      );
    }
  }

  fn on_http_stream_complete(&mut self, _: &mut dyn FilterCallbacks, stream_id: u64) {
    if self.side_is(stream_id) {
      self.side = None;
    }
  }

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    self.processing_complete = true;
    self.cancel_timer(DEC);
    self.cancel_timer(ENC);
    if !self.config.observability_mode {
      self.close_stream_gracefully(cb);
      return;
    }
    // `deferredCloseStream`: what was sent may not be at the processor yet, so the stream stays
    // open for a while once the filter is gone.
    if let Some(mut side) = self.side.take() {
      side.span.close();
      let closed = Some(self.config.stats.streams_closed);
      cb.detach_http_stream(side.id, self.config.deferred_close_timeout_ms, closed);
    }
  }
}

#[cfg(test)]
mod tests;
