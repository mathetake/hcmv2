//! The HCM's tracing: the sampling decision of `mutateTracingRequestHeader`, which the UUID
//! request ID carries, the route decorator's `x-envoy-decorator-operation`, the `tracing.*`
//! stats, and the spans, which Envoy's tracer of the `provider` starts and reports. Without a
//! provider there is Envoy's null tracer, whose span does nothing.

use crate::connection::UpstreamId;
use crate::format::{Context, Format, StreamInfo};
use crate::headers::HeaderMap;
use crate::metadata::Metadata;
use crate::response_flags::ResponseFlags;
use envoy_types::pb::envoy::r#type::metadata::v3::metadata_key::path_segment::Segment;
use envoy_types::pb::envoy::r#type::metadata::v3::metadata_kind::Kind as MetadataKindProto;
use envoy_types::pb::envoy::r#type::tracing::v3::custom_tag::{Type as TagProto, ValueType};
use envoy_types::pb::envoy::r#type::tracing::v3::CustomTag as CustomTagProto;
use envoy_types::pb::google::protobuf::value::Kind;
use std::sync::Arc;

const DECORATOR_OPERATION: &[u8] = b"x-envoy-decorator-operation";

/// The runtime keys that override the sampling.
pub const CLIENT_ENABLED: &str = "tracing.client_enabled";
pub const RANDOM_SAMPLING: &str = "tracing.random_sampling";
pub const GLOBAL_ENABLED: &str = "tracing.global_enabled";

/// Where a UUID request ID carries the trace reason.
const TRACE_BYTE: usize = 14;

/// `Tracing::Reason`; a health check's `HealthCheck` is `NotTraceable`, as it is charged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Reason {
  #[default]
  NotTraceable,
  Sampling,
  ServiceForced,
  ClientForced,
}

impl Reason {
  /// `shouldTraceRequest`.
  pub fn traced(self) -> bool {
    self != Reason::NotTraceable
  }
}

/// A `FractionalPercent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fraction {
  pub numerator: u64,
  pub denominator: u64,
}

impl Fraction {
  pub const ALL: Fraction = Fraction {
    numerator: 100,
    denominator: 100,
  };

  /// `featureEnabled` with the fraction as the default of runtime `key`.
  fn enabled(self, key: &str, value: u64) -> bool {
    crate::runtime::fraction_enabled(key, (self.numerator, self.denominator), value)
  }
}

/// The sampling of the HCM's `tracing`, or a route's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sampling {
  pub client: Fraction,
  pub random: Fraction,
  pub overall: Fraction,
  /// `operation` is set, so the route's decorator is not applied.
  pub operation: bool,
}

impl Default for Sampling {
  fn default() -> Self {
    Self {
      client: Fraction::ALL,
      random: Fraction::ALL,
      overall: Fraction::ALL,
      operation: false,
    }
  }
}

/// `Tracing::DefaultMaxPathTagLength`.
pub const DEFAULT_MAX_PATH_TAG_LENGTH: u32 = 256;

/// The HCM's `tracing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracingConfig {
  pub sampling: Sampling,
  /// The UUID request ID extension's `use_request_id_for_trace_sampling`; when off, every request
  /// is sampled.
  pub request_id_sampling: bool,
  /// The serialized `provider`, whose tracer the spans are reported to. Without one there is the
  /// null tracer, and nothing below has an effect.
  pub provider: Option<Vec<u8>>,
  pub verbose: bool,
  pub max_path_tag_length: u32,
  /// The upstream request of each try has a span of its own.
  pub spawn_upstream_span: bool,
  /// Spans are reported, but the trace context is not put into the upstream requests' headers.
  pub no_context_propagation: bool,
  pub tags: SpanTags,
}

impl Default for TracingConfig {
  fn default() -> Self {
    Self {
      sampling: Sampling::default(),
      request_id_sampling: false,
      provider: None,
      verbose: false,
      max_path_tag_length: DEFAULT_MAX_PATH_TAG_LENGTH,
      spawn_upstream_span: false,
      no_context_propagation: false,
      tags: SpanTags::default(),
    }
  }
}

/// The type the value of a span's tag is of, `Tracing::TagValueType`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TagType {
  #[default]
  String,
  Int,
  Double,
  Bool,
}

/// Whose metadata a custom tag reads, `MetadataKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataKind {
  Request,
  Route,
  Cluster,
  Host,
}

/// Where the value of a custom tag comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagSource {
  /// A `literal`, or an `environment` variable as it was when the configuration was read.
  Literal(String),
  RequestHeader {
    name: Vec<u8>,
    default: String,
  },
  Metadata {
    kind: MetadataKind,
    namespace: String,
    path: Vec<String>,
    default: String,
  },
  /// A `value`, formatted as an access log's.
  Format(Format),
}

/// A `CustomTag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomTag {
  pub name: String,
  pub value_type: TagType,
  pub source: TagSource,
}

/// What `modifySpan` gives a span, from the HCM's `tracing` or a route's: the custom tags, one of
/// a name, and the names of the operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpanTags {
  pub custom: Vec<CustomTag>,
  pub operation: Option<Format>,
  pub upstream_operation: Option<Format>,
}

impl SpanTags {
  /// `ConnectionManagerTracingConfig` and `RouteTracingImpl`, for what they read alike.
  pub fn new(
    custom_tags: &[CustomTagProto],
    operation: &str,
    upstream_operation: &str,
  ) -> Result<Self, String> {
    let mut custom: Vec<CustomTag> = Vec::new();
    for tag in custom_tags {
      let tag = custom_tag(tag)?;
      // `custom_tags_.emplace`: the first of a name stays.
      if !custom.iter().any(|t| t.name == tag.name) {
        custom.push(tag);
      }
    }
    let format = |name: &str, f: &str| match f {
      "" => Ok(None),
      f => Format::parse(f, true)
        .map(Some)
        .map_err(|e| format!("{name}: {e}")),
    };
    Ok(Self {
      custom,
      operation: format("operation", operation)?,
      upstream_operation: format("upstream_operation", upstream_operation)?,
    })
  }
}

/// `CustomTagUtility::createCustomTag`.
pub(crate) fn custom_tag(tag: &CustomTagProto) -> Result<CustomTag, String> {
  if tag.tag.is_empty() {
    return Err("custom_tags: tag: value length must be at least 1 characters".to_string());
  }
  let value_type = match ValueType::try_from(tag.value_type) {
    Ok(ValueType::Int) => TagType::Int,
    Ok(ValueType::Double) => TagType::Double,
    Ok(ValueType::Bool) => TagType::Bool,
    _ => TagType::String,
  };
  let source = match &tag.r#type {
    Some(TagProto::Literal(l)) => {
      if l.value.is_empty() {
        return Err(format!(
          "custom_tags: {}: literal: value length must be at least 1 characters",
          tag.tag
        ));
      }
      TagSource::Literal(l.value.clone())
    },
    Some(TagProto::Environment(e)) => {
      if e.name.is_empty() {
        return Err(format!(
          "custom_tags: {}: environment: name length must be at least 1 characters",
          tag.tag
        ));
      }
      TagSource::Literal(std::env::var(&e.name).unwrap_or_else(|_| e.default_value.clone()))
    },
    Some(TagProto::RequestHeader(h)) => {
      if h.name.is_empty() || !crate::format::header_name_is_valid(&h.name) {
        return Err(format!(
          "custom_tags: {}: request_header: name is not a valid header name",
          tag.tag
        ));
      }
      TagSource::RequestHeader {
        name: h.name.to_ascii_lowercase().into_bytes(),
        default: h.default_value.clone(),
      }
    },
    Some(TagProto::Metadata(m)) => {
      let kind = match m.kind.as_ref().and_then(|k| k.kind.as_ref()) {
        Some(MetadataKindProto::Request(_)) => MetadataKind::Request,
        Some(MetadataKindProto::Route(_)) => MetadataKind::Route,
        Some(MetadataKindProto::Cluster(_)) => MetadataKind::Cluster,
        Some(MetadataKindProto::Host(_)) => MetadataKind::Host,
        _ => {
          return Err(format!(
            "custom_tags: {}: metadata: kind is required",
            tag.tag
          ))
        },
      };
      let key = m.metadata_key.clone().unwrap_or_default();
      TagSource::Metadata {
        kind,
        namespace: key.key,
        // `MetadataKey` reads the key of each segment, which one with an index does not have.
        path: key
          .path
          .into_iter()
          .map(|p| match p.segment {
            Some(Segment::Key(k)) => k,
            _ => String::new(),
          })
          .collect(),
        default: m.default_value.clone(),
      }
    },
    Some(TagProto::Value(v)) => TagSource::Format(
      Format::parse(v, true).map_err(|e| format!("custom_tags: {}: value: {e}", tag.tag))?,
    ),
    _ => return Err(format!("custom_tags: {}: type is required", tag.tag)),
  };
  Ok(CustomTag {
    name: tag.tag.clone(),
    value_type,
    source,
  })
}

/// A change a tracer made to the request headers it was given: the one header of the key set to
/// a value, as `setCopy` sets it, or the headers of the key removed.
pub type HeaderChange = (Vec<u8>, Option<Vec<u8>>);

/// What a tracer reads of `Tracing::Config` when it starts a span.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpanKind {
  /// `OperationName::Egress`, for a listener of outbound traffic.
  pub egress: bool,
  pub spawn_upstream_span: bool,
}

/// Envoy's tracer of the HCM's `tracing.provider`, with the spans it started for the connection's
/// streams. A span is known by its ID until it is finished.
pub trait Tracer {
  /// `Tracer::startSpan`, with `traced` and the reason of it as `shouldTraceRequest` decides.
  /// Gives the span and the changes the tracer made to `headers`.
  fn start_span(
    &mut self,
    headers: &HeaderMap,
    kind: SpanKind,
    reason: Reason,
    health_check: bool,
    start_ns: u64,
  ) -> Option<(u64, Vec<HeaderChange>)>;
  fn set_operation(&mut self, span: u64, operation: &str);
  fn set_tag(&mut self, span: u64, name: &str, value: &[u8], value_type: TagType);
  /// `Span::log` of `event` at `timestamp_ns`, in nanoseconds since the epoch.
  fn log(&mut self, span: u64, timestamp_ns: u64, event: &str);
  fn set_sampled(&mut self, span: u64, sampled: bool);
  fn use_local_decision(&mut self, span: u64) -> bool;
  /// `Span::disableLocalDecision`: the span keeps the decision it is given from now on.
  fn disable_local_decision(&mut self, span: u64);
  /// `Span::getBaggage`, if the span's baggage has a value for `key`.
  fn baggage(&mut self, span: u64, key: &str) -> Option<String>;
  fn set_baggage(&mut self, span: u64, key: &str, value: &str);
  /// `exportedSpan`: the span is reported, so its tags are worth setting.
  fn is_exported(&mut self, span: u64) -> bool;
  fn spawn_child(&mut self, span: u64, kind: SpanKind, name: &str, start_ns: u64) -> Option<u64>;
  /// `Span::injectContext` into the request with `headers` that goes to the upstream connection
  /// `upstream`. Gives the changes the span made to the headers.
  fn inject_context(
    &mut self,
    span: u64,
    headers: &HeaderMap,
    upstream: Option<UpstreamId>,
  ) -> Vec<HeaderChange>;
  fn trace_id(&mut self, span: u64) -> Option<String>;
  fn span_id(&mut self, span: u64) -> Option<String>;
  fn finish(&mut self, span: u64);
}

/// Runs `f` with the tracer of the connection being driven, if it has one.
fn with_tracer<R>(f: impl FnOnce(&mut dyn Tracer) -> R) -> Option<R> {
  crate::downstream::with_connection(|c| c.tracer().map(f)).flatten()
}

fn apply_changes(h: &mut HeaderMap, changes: Vec<HeaderChange>) {
  for (key, value) in changes {
    match value {
      Some(value) => h.set(&key, &value),
      None => {
        h.remove(&key);
      },
    }
  }
}

/// A span of Envoy's tracer. It is finished when dropped, so that Envoy does not keep the span of
/// a stream that is gone.
#[derive(Debug, PartialEq, Eq)]
pub struct Span(u64);

impl Span {
  /// `Tracer::startSpan` for the request with headers `h`, which the tracer may change.
  pub fn start(
    h: &mut HeaderMap,
    kind: SpanKind,
    reason: Reason,
    health_check: bool,
    start_ns: u64,
  ) -> Option<Span> {
    let (id, changes) =
      with_tracer(|t| t.start_span(h, kind, reason, health_check, start_ns)).flatten()?;
    apply_changes(h, changes);
    Some(Span(id))
  }

  pub fn set_operation(&self, operation: &[u8]) {
    with_tracer(|t| t.set_operation(self.0, &String::from_utf8_lossy(operation)));
  }

  pub fn tag(&self, name: &str, value: impl AsRef<[u8]>) {
    self.typed_tag(name, value.as_ref(), TagType::String);
  }

  pub fn typed_tag(&self, name: &str, value: &[u8], value_type: TagType) {
    with_tracer(|t| t.set_tag(self.0, name, value, value_type));
  }

  pub fn log(&self, timestamp_ns: u64, event: &str) {
    with_tracer(|t| t.log(self.0, timestamp_ns, event));
  }

  pub fn set_sampled(&self, sampled: bool) {
    with_tracer(|t| t.set_sampled(self.0, sampled));
  }

  pub fn use_local_decision(&self) -> bool {
    with_tracer(|t| t.use_local_decision(self.0)).unwrap_or(false)
  }

  pub fn is_exported(&self) -> bool {
    with_tracer(|t| t.is_exported(self.0)).unwrap_or(false)
  }

  pub fn disable_local_decision(&self) {
    with_tracer(|t| t.disable_local_decision(self.0));
  }

  pub fn baggage(&self, key: &str) -> Option<String> {
    with_tracer(|t| t.baggage(self.0, key)).flatten()
  }

  pub fn set_baggage(&self, key: &str, value: &str) {
    with_tracer(|t| t.set_baggage(self.0, key, value));
  }

  /// What Envoy knows the span by, for a holder that is not this crate's: a dynamic module.
  pub fn id(&self) -> u64 {
    self.0
  }

  /// Gives the span to a holder that knows it by its ID, which is to finish it with
  /// [`Span::of`].
  pub fn into_id(self) -> u64 {
    std::mem::ManuallyDrop::new(self).0
  }

  /// The span that `id` is of, which is finished when dropped.
  pub fn of(id: u64) -> Span {
    Span(id)
  }

  /// The span that `id` is of, for a caller that does not finish it.
  pub fn borrowed(id: u64) -> std::mem::ManuallyDrop<Span> {
    std::mem::ManuallyDrop::new(Span(id))
  }

  /// `Span::spawnChild`, as the router does for an upstream request.
  pub fn spawn_child(&self, kind: SpanKind, name: &str, start_ns: u64) -> Option<Span> {
    with_tracer(|t| t.spawn_child(self.0, kind, name, start_ns))
      .flatten()
      .map(Span)
  }

  /// `Span::injectContext` into the request headers `h` of the try on `upstream`. Says whether
  /// the span changed them.
  pub fn inject_context(&self, h: &mut HeaderMap, upstream: Option<UpstreamId>) -> bool {
    let changes = with_tracer(|t| t.inject_context(self.0, h, upstream)).unwrap_or_default();
    let changed = !changes.is_empty();
    apply_changes(h, changes);
    changed
  }

  pub fn trace_id(&self) -> Option<String> {
    with_tracer(|t| t.trace_id(self.0)).flatten()
  }

  pub fn span_id(&self) -> Option<String> {
    with_tracer(|t| t.span_id(self.0)).flatten()
  }

  /// The span's IDs, if a format reads them.
  pub fn ids(&self) -> Option<Box<TraceIds>> {
    if !IDS_WANTED.load(std::sync::atomic::Ordering::Relaxed) {
      return None;
    }
    Some(Box::new(TraceIds {
      trace: self.trace_id().unwrap_or_default(),
      span: self.span_id().unwrap_or_default(),
    }))
  }

  /// `Span::finishSpan`: the span is reported, if it is sampled.
  pub fn finish(self) {}

  /// Lets go of a span that Envoy would destroy unfinished. Envoy keeps a span of this
  /// connection until it is finished, so the span is finished, as one that is not sampled, which
  /// a tracer does not report.
  pub fn abandon(self) {
    self.set_sampled(false);
  }
}

impl Drop for Span {
  fn drop(&mut self) {
    with_tracer(|t| t.finish(self.0));
  }
}

/// What a span is finished with: the HCM's `tracing`, the route's, and the stream as its filters
/// left it, whose headers and info the custom tags and the operation names read.
pub struct Finish<'a> {
  pub config: &'a TracingConfig,
  pub route: Option<&'a SpanTags>,
  pub request_headers: Option<&'a HeaderMap>,
  pub response_headers: Option<&'a HeaderMap>,
  pub response_trailers: Option<&'a HeaderMap>,
  pub info: &'a StreamInfo<'a>,
  pub route_metadata: Option<&'a Metadata>,
}

impl Finish<'_> {
  fn ctx(&self) -> Context<'_> {
    Context {
      request_headers: self.request_headers,
      request_trailers: None,
      response_headers: self.response_headers,
      response_trailers: self.response_trailers,
      local_reply_body: &[],
      info: self.info,
    }
  }
}

/// The IDs of a span, as `%TRACE_ID%` and `%SPAN_ID%` give them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceIds {
  pub trace: String,
  pub span: String,
}

/// Some format reads the IDs of spans, so the spans are asked for theirs.
static IDS_WANTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A format reads `%TRACE_ID%` or `%SPAN_ID%`.
pub fn want_ids() {
  IDS_WANTED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// `HttpTracerUtility::finalizeDownstreamSpan`.
pub fn finalize_downstream(span: Span, f: &Finish) {
  if !span.is_exported() {
    return span.finish();
  }
  let info = f.info;
  if let Some(h) = f.request_headers {
    if let Some(id) = h.get(b"x-request-id") {
      span.tag("guid:x-request-id", id);
    }
    span.tag("http.url", original_uri(h, f.config.max_path_tag_length));
    span.tag("http.method", h.get(b":method").unwrap_or_default());
    span.tag(
      "downstream_cluster",
      h.get(b"x-envoy-downstream-service-cluster").unwrap_or(b"-"),
    );
    span.tag("user_agent", h.get(b"user-agent").unwrap_or(b"-"));
    span.tag("http.protocol", protocol(info));
    if let Some(remote) = info.direct_remote {
      span.tag("peer.address", remote.ip().to_string());
    }
    if let Some(id) = h.get(b"x-client-trace-id") {
      span.tag("guid:x-client-trace-id", id);
    }
    if crate::router::is_grpc_request(h) {
      for (tag, header) in [
        ("grpc.path", &b":path"[..]),
        ("grpc.authority", b":authority"),
        ("grpc.content_type", b"content-type"),
        ("grpc.timeout", b"grpc-timeout"),
      ] {
        if let Some(v) = h.get(header) {
          span.tag(tag, v);
        }
      }
    }
  }
  span.tag("request_size", info.bytes_received.to_string());
  span.tag("response_size", info.bytes_sent.to_string());
  common_tags(&span, Some(f), info, false);
  grpc_response_tags(&span, f.response_headers);
  grpc_response_tags(&span, f.response_trailers);
  span.finish();
}

/// `HttpTracerUtility::finalizeUpstreamSpan`, with `info` the upstream request's.
pub fn finalize_upstream(span: Span, f: &Finish, info: &StreamInfo) {
  span.tag("http.protocol", protocol(info));
  if let Some(host) = info.upstream_host {
    span.tag("upstream_address", host.address());
    span.tag("peer.address", host.address());
  }
  common_tags(&span, Some(f), info, true);
  span.finish();
}

/// `child_span_` of a request of the async client, a child of the stream's span, and what the
/// info of the request's stream has for it when it is finished.
#[derive(Debug)]
pub struct AsyncSpan {
  span: Span,
  pub host: Option<Arc<crate::format::UpstreamHost>>,
  pub response_code: Option<u32>,
  pub flags: ResponseFlags,
}

impl AsyncSpan {
  /// `AsyncRequestSharedImpl` and its `initialize`: the span under `active` named `name`,
  /// sampled as `sampled` says if it does, whose context goes into the request's `headers`.
  pub fn start(
    active: &Span,
    name: &str,
    sampled: Option<bool>,
    headers: &mut HeaderMap,
  ) -> Option<Self> {
    let span = active.spawn_child(
      SpanKind {
        egress: true,
        spawn_upstream_span: false,
      },
      name,
      0,
    )?;
    if let Some(sampled) = sampled {
      span.set_sampled(sampled);
    }
    span.inject_context(headers, None);
    Some(Self {
      span,
      host: None,
      response_code: None,
      flags: ResponseFlags::default(),
    })
  }

  pub fn tag(&self, name: &str, value: impl AsRef<[u8]>) {
    self.span.tag(name, value);
  }

  /// The router of the async client's stream ends the request for a failure of its upstream
  /// request: with a reply of `status` if no response started, and with a reset otherwise.
  pub fn answer_or_reset(&mut self, started: bool, status: u32) {
    if started {
      self.span.tag("error.reason", "Reset");
    } else {
      self.response_code = Some(status);
    }
  }

  /// The request never was: its span is not reported.
  pub fn abandon(self) {
    self.span.abandon();
  }

  /// `finalizeUpstreamSpan` of the request to `cluster`, whose stream speaks `protocol` and has
  /// the egress tracing configuration, which gives a span nothing of its own.
  pub fn finish(self, protocol: &str, cluster: &str) {
    let info = StreamInfo {
      cluster: Some(cluster),
      response_code: self.response_code,
      response_flags: Some(&self.flags),
      upstream_host: self.host.as_deref(),
      ..StreamInfo::default()
    };
    self.span.tag("http.protocol", protocol);
    if let Some(host) = info.upstream_host {
      self.span.tag("upstream_address", host.address());
      self.span.tag("peer.address", host.address());
    }
    common_tags(&self.span, None, &info, true);
    self.span.finish();
  }
}

/// `HttpTracerUtility::onUpstreamResponseHeaders` and `onUpstreamResponseTrailers`.
pub fn grpc_response_tags(span: &Span, h: Option<&HeaderMap>) {
  let Some(h) = h.filter(|h| h.contains(b"grpc-status")) else {
    return;
  };
  let status = h.get(b"grpc-status").unwrap_or_default();
  span.tag("grpc.status_code", status);
  if let Some(message) = h.get(b"grpc-message") {
    span.tag("grpc.message", message);
  }
  // `Grpc::Common::getGrpcStatus`: the statuses that say the upstream failed.
  let status = std::str::from_utf8(status).ok().and_then(|s| {
    let s = s.trim_matches(|c: char| c.is_ascii_whitespace());
    s.strip_prefix('+').unwrap_or(s).parse::<u64>().ok()
  });
  if matches!(status, Some(2 | 4 | 8 | 12 | 13 | 14 | 15)) {
    span.tag("error", "true");
  }
}

/// `HttpTracerUtility::setCommonTags`.
fn common_tags(span: &Span, f: Option<&Finish>, info: &StreamInfo, upstream: bool) {
  span.tag("component", "proxy");
  if let Some(cluster) = info.cluster.filter(|c| !c.is_empty()) {
    span.tag("upstream_cluster", cluster);
    span.tag("upstream_cluster.name", cluster);
  }
  match info.response_code {
    Some(code) => span.tag("http.status_code", code.to_string()),
    None => span.tag("http.status_code", "0"),
  }
  match info.response_flags.filter(|flags| !flags.is_empty()) {
    Some(flags) => span.tag("response_flags", flags.format(false)),
    None => span.tag("response_flags", "-"),
  }
  if f.is_some_and(|f| f.config.verbose) {
    annotate_verbose(span, info);
  }
  if info.response_code.is_none_or(|c| (500 .. 600).contains(&c)) {
    span.tag("error", "true");
  }
  if let Some(f) = f {
    modify_span(span, f, upstream);
  }
}

/// `annotateVerbose`.
fn annotate_verbose(span: &Span, info: &StreamInfo) {
  let t = &info.timing;
  for (at, event) in [
    (t.last_downstream_rx, "last_downstream_rx_byte_received"),
    (t.first_upstream_tx, "first_upstream_tx_byte_sent"),
    (t.last_upstream_tx, "last_upstream_tx_byte_sent"),
    (t.first_upstream_rx, "first_upstream_rx_byte_received"),
    (t.last_upstream_rx, "last_upstream_rx_byte_received"),
    (t.first_downstream_tx, "first_downstream_tx_byte_sent"),
    (t.last_downstream_tx, "last_downstream_tx_byte_sent"),
  ] {
    if let Some(at) = at {
      span.log(
        info.start_ms * 1_000_000 + at.saturating_sub(t.start),
        event,
      );
    }
  }
}

/// `ActiveStream::modifySpan`: the route's custom tags, the HCM's that the route does not have,
/// and the operation's name.
fn modify_span(span: &Span, f: &Finish, upstream: bool) {
  let route = f.route.map_or(&[][..], |r| &r.custom);
  for tag in route {
    apply_custom_tag(span, tag, f);
  }
  for tag in &f.config.tags.custom {
    if !route.iter().any(|t| t.name == tag.name) {
      apply_custom_tag(span, tag, f);
    }
  }
  fn of(tags: &SpanTags, upstream: bool) -> Option<&Format> {
    if upstream {
      tags.upstream_operation.as_ref()
    } else {
      tags.operation.as_ref()
    }
  }
  let operation = f
    .route
    .and_then(|tags| of(tags, upstream))
    .or_else(|| of(&f.config.tags, upstream));
  if let Some(operation) = operation.map(|o| o.format(&f.ctx())) {
    if !operation.is_empty() {
      span.set_operation(&operation);
    }
  }
}

/// `CustomTag::applySpan`.
fn apply_custom_tag(span: &Span, tag: &CustomTag, f: &Finish) {
  let value = tag.value(&f.ctx(), f.route_metadata);
  if !value.is_empty() {
    span.typed_tag(&tag.name, &value, tag.value_type);
  }
}

impl CustomTag {
  /// `CustomTag::value`, of a stream whose route has `route_metadata`.
  pub(crate) fn value<'a>(
    &'a self,
    ctx: &Context<'a>,
    route_metadata: Option<&'a Metadata>,
  ) -> std::borrow::Cow<'a, [u8]> {
    match &self.source {
      TagSource::Literal(v) => v.as_bytes().into(),
      TagSource::RequestHeader { name, default } => ctx
        .request_headers
        .and_then(|h| h.get(name))
        .unwrap_or(default.as_bytes())
        .into(),
      TagSource::Metadata {
        kind,
        namespace,
        path,
        default,
      } => {
        let metadata = match kind {
          MetadataKind::Request => ctx.info.dynamic_metadata,
          MetadataKind::Route => route_metadata,
          // Envoy keeps the metadata of clusters and of their hosts.
          MetadataKind::Cluster | MetadataKind::Host => None,
        };
        match metadata.and_then(|m| metadata_text(m, namespace, path)) {
          Some(v) => v.into_bytes().into(),
          None => default.as_bytes().into(),
        }
      },
      TagSource::Format(format) => format.format(ctx).into(),
    }
  }
}

/// `MetadataCustomTag::metadataToString` of `Metadata::metadataValue`.
fn metadata_text(metadata: &Metadata, namespace: &str, path: &[String]) -> Option<String> {
  let mut fields = Some(&metadata.filter_metadata.get(namespace)?.fields);
  let mut value = None;
  for key in path {
    let v = fields?.get(key)?;
    fields = match &v.kind {
      Some(Kind::StructValue(s)) => Some(&s.fields),
      _ => None,
    };
    value = Some(v);
  }
  let value = value?;
  match value.kind.as_ref()? {
    Kind::BoolValue(b) => Some(b.to_string()),
    Kind::NumberValue(n) => Some(six_digits(*n)),
    Kind::StringValue(s) => Some(s.clone()),
    Kind::ListValue(_) | Kind::StructValue(_) => {
      let mut out = Vec::new();
      crate::format::json::value_json(value, &mut out);
      String::from_utf8(out).ok()
    },
    _ => None,
  }
}

/// `absl::StrCat` of a double: six significant digits, as `%g` prints them.
fn six_digits(n: f64) -> String {
  if n.is_nan() {
    return "nan".to_string();
  }
  if n.is_infinite() {
    return if n > 0.0 { "inf" } else { "-inf" }.to_string();
  }
  if n == 0.0 {
    return if n.is_sign_negative() { "-0" } else { "0" }.to_string();
  }
  let scientific = format!("{n:.5e}");
  let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
  let exponent: i32 = exponent.parse().unwrap_or(0);
  let trimmed = |digits: &str| match digits.contains('.') {
    true => digits
      .trim_end_matches('0')
      .trim_end_matches('.')
      .to_string(),
    false => digits.to_string(),
  };
  if (-4 .. 6).contains(&exponent) {
    trimmed(&format!("{n:.*}", (5 - exponent) as usize))
  } else {
    format!(
      "{}e{}{:02}",
      trimmed(mantissa),
      if exponent < 0 { '-' } else { '+' },
      exponent.unsigned_abs()
    )
  }
}

/// `protocolToStringOrDefault` of the info's protocol.
fn protocol(info: &StreamInfo) -> &'static str {
  if info.no_protocol {
    "-"
  } else {
    info.protocol()
  }
}

/// `Http::Utility::buildOriginalUri`.
fn original_uri(h: &HeaderMap, max_path_length: u32) -> Vec<u8> {
  let Some(path) = h.get(b":path") else {
    return Vec::new();
  };
  let path = h.get(b"x-envoy-original-path").unwrap_or(path);
  let path = &path[.. path.len().min(max_path_length as usize)];
  [
    h.get(b":scheme").unwrap_or_default(),
    b"://",
    h.get(b":authority").unwrap_or_default(),
    path,
  ]
  .concat()
}

/// A route's `decorator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decorator {
  pub operation: String,
  pub propagate: bool,
}

/// `mutateTracingRequestHeader`: the sampling decision, from the trace reason the request ID
/// carries, else the client's or the service's ask or random sampling by the request ID, and then
/// overall sampling, with the route's sampling if it has any. With `pack`, the request ID carries
/// the decision on.
pub fn decide(
  h: &mut HeaderMap,
  config: &TracingConfig,
  route: Option<&Sampling>,
  pack: bool,
  random: &mut dyn FnMut() -> u64,
) -> Reason {
  if !config.request_id_sampling {
    return Reason::Sampling;
  }
  let Some(id) = h.get(b"x-request-id").and_then(request_id_integer) else {
    return Reason::NotTraceable;
  };
  let result = id % 10000;
  let sampling = route.unwrap_or(&config.sampling);
  let mut reason = trace_reason(h, pack);
  if reason == Reason::NotTraceable {
    if h.contains(b"x-client-trace-id") && sampling.client.enabled(CLIENT_ENABLED, random()) {
      reason = Reason::ClientForced;
      set_trace_reason(h, reason, pack);
    } else if h.contains(b"x-envoy-force-trace") {
      reason = Reason::ServiceForced;
      set_trace_reason(h, reason, pack);
    } else if sampling.random.enabled(RANDOM_SAMPLING, result) {
      reason = Reason::Sampling;
      set_trace_reason(h, reason, pack);
    }
  }
  if reason != Reason::NotTraceable && !sampling.overall.enabled(GLOBAL_ENABLED, result) {
    reason = Reason::NotTraceable;
    set_trace_reason(h, reason, pack);
  }
  reason
}

/// `UUIDRequestIDExtension::getInteger`: the first 8 characters of the request ID in hex, as
/// `strtoull` reads them.
pub(crate) fn request_id_integer(id: &[u8]) -> Option<u64> {
  let mut s = id.get(.. 8)?;
  while let [first, rest @ ..] = s {
    if !matches!(first, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
      break;
    }
    s = rest;
  }
  let negative = s.first() == Some(&b'-');
  if let [b'+' | b'-', rest @ ..] = s {
    s = rest;
  }
  if let [b'0', b'x' | b'X', rest @ ..] = s {
    if rest.first().is_some_and(u8::is_ascii_hexdigit) {
      s = rest;
    }
  }
  if s.is_empty() || !s.iter().all(u8::is_ascii_hexdigit) {
    return None;
  }
  let value = u64::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()?;
  Some(
    if negative {
      value.wrapping_neg()
    } else {
      value
    },
  )
}

/// `UUIDRequestIDExtension::getTraceReason`.
fn trace_reason(h: &HeaderMap, pack: bool) -> Reason {
  let Some(id) = h.get(b"x-request-id").filter(|id| pack && id.len() == 36) else {
    return Reason::NotTraceable;
  };
  match id[TRACE_BYTE] {
    b'a' => Reason::ServiceForced,
    b'9' => Reason::Sampling,
    b'b' => Reason::ClientForced,
    _ => Reason::NotTraceable,
  }
}

/// `UUIDRequestIDExtension::setTraceReason`.
pub fn set_trace_reason(h: &mut HeaderMap, reason: Reason, pack: bool) {
  let Some(id) = h.get(b"x-request-id").filter(|id| pack && id.len() == 36) else {
    return;
  };
  let mut id = id.to_vec();
  id[TRACE_BYTE] = match reason {
    Reason::ServiceForced => b'a',
    Reason::ClientForced => b'b',
    Reason::Sampling => b'9',
    Reason::NotTraceable => b'4',
  };
  h.set_in_place(b"x-request-id", &id);
}

/// What a stream with a span keeps of it and of the route's decorator and tracing.
#[derive(Debug, PartialEq, Eq)]
pub struct StreamTracing {
  /// `active_span_`, unless it is the null tracer's.
  pub span: Option<Span>,
  pub decorator: Option<Decorator>,
  /// `route_tracing_`: the custom tags and operations of the route's `tracing`.
  pub route_tags: Option<Arc<SpanTags>>,
  /// An `operation` of the HCM or the route, which the decorator gives way to.
  pub operation: bool,
  /// `decorated_propagate_`.
  pub propagate: bool,
  /// `decorator_overriden_`: an ingress request named the operation itself.
  pub overridden: bool,
}

impl Default for StreamTracing {
  fn default() -> Self {
    Self {
      span: None,
      decorator: None,
      route_tags: None,
      operation: false,
      propagate: true,
      overridden: false,
    }
  }
}

impl StreamTracing {
  /// `traceRequest` and `refreshTracing` with the stream's route: `setRequestDecorator` unless an
  /// operation is configured.
  pub fn decorate_request(
    &mut self,
    h: &mut HeaderMap,
    egress: bool,
    decorator: Option<Decorator>,
    operation: bool,
  ) {
    self.decorator = decorator;
    self.operation = operation;
    if operation {
      return;
    }
    let mut decorated = "";
    if let Some(d) = &self.decorator {
      decorated = &d.operation;
      // `DecoratorImpl::apply`.
      if let Some(span) = self.span.as_ref().filter(|_| !decorated.is_empty()) {
        span.set_operation(decorated.as_bytes());
      }
      self.propagate = d.propagate;
    }
    if egress {
      if !decorated.is_empty() && self.propagate {
        let decorated = decorated.as_bytes().to_vec();
        h.set_in_place(DECORATOR_OPERATION, &decorated);
      }
      return;
    }
    if let Some(operation) = h.get(DECORATOR_OPERATION).filter(|v| !v.is_empty()) {
      if let Some(span) = &self.span {
        span.set_operation(operation);
      }
      self.overridden = true;
    }
    h.remove(DECORATOR_OPERATION);
  }

  /// `setResponseDecorator`, unless an operation is configured.
  pub fn decorate_response(&self, h: &mut HeaderMap, egress: bool) {
    if self.operation {
      return;
    }
    if egress {
      if let Some(operation) = h.get(DECORATOR_OPERATION).filter(|v| !v.is_empty()) {
        if let Some(span) = &self.span {
          span.set_operation(operation);
        }
      }
      h.remove(DECORATOR_OPERATION);
      return;
    }
    let decorated = self.decorator.as_ref().map_or("", |d| d.operation.as_str());
    if self.propagate && !self.overridden && !decorated.is_empty() {
      h.set_in_place(DECORATOR_OPERATION, decorated.as_bytes());
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const ID: &str = "12345678-1234-4234-8234-123456789012";

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn id(h: &HeaderMap) -> String {
    String::from_utf8(h.get(b"x-request-id").unwrap().to_vec()).unwrap()
  }

  fn config() -> TracingConfig {
    TracingConfig {
      request_id_sampling: true,
      ..TracingConfig::default()
    }
  }

  fn decide_with(h: &mut HeaderMap, config: &TracingConfig, route: Option<&Sampling>) -> Reason {
    decide(h, config, route, true, &mut || 0)
  }

  fn fraction(numerator: u64, denominator: u64) -> Fraction {
    Fraction {
      numerator,
      denominator,
    }
  }

  #[test]
  fn requests_are_sampled_by_default_and_the_request_id_says_so() {
    let mut h = headers(&[("x-request-id", ID)]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::Sampling);
    assert_eq!(id(&h), "12345678-1234-9234-8234-123456789012");
    assert_eq!(
      decide_with(&mut h, &config(), None),
      Reason::Sampling,
      "and stays so"
    );
  }

  #[test]
  fn the_client_and_the_service_can_force_a_trace() {
    let mut h = headers(&[("x-request-id", ID), ("x-client-trace-id", "")]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::ClientForced);
    assert_eq!(&id(&h)[14 .. 15], "b");
    let mut h = headers(&[("x-request-id", ID), ("x-envoy-force-trace", "")]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::ServiceForced);
    assert_eq!(&id(&h)[14 .. 15], "a");
  }

  #[test]
  fn client_sampling_is_random_and_falls_back_to_the_others() {
    let config = TracingConfig {
      sampling: Sampling {
        client: fraction(50, 100),
        random: fraction(0, 10000),
        ..Sampling::default()
      },
      ..config()
    };
    for (random, reason) in [(49, Reason::ClientForced), (50, Reason::NotTraceable)] {
      let mut h = headers(&[("x-request-id", ID), ("x-client-trace-id", "1")]);
      assert_eq!(decide(&mut h, &config, None, true, &mut || random), reason);
    }
    let mut h = headers(&[
      ("x-request-id", ID),
      ("x-client-trace-id", "1"),
      ("x-envoy-force-trace", "1"),
    ]);
    assert_eq!(
      decide(&mut h, &config, None, true, &mut || 99),
      Reason::ServiceForced
    );
  }

  #[test]
  fn random_and_overall_sampling_go_by_the_request_id() {
    // 0x12345678 % 10000 is 9896.
    for (numerator, reason) in [(9897, Reason::Sampling), (9896, Reason::NotTraceable)] {
      let config = TracingConfig {
        sampling: Sampling {
          random: fraction(numerator, 10000),
          ..Sampling::default()
        },
        ..config()
      };
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(decide_with(&mut h, &config, None), reason, "{numerator}");
    }
    let config = TracingConfig {
      sampling: Sampling {
        overall: fraction(9896, 10000),
        ..Sampling::default()
      },
      ..config()
    };
    let forced = "12345678-1234-a234-8234-123456789012";
    let mut h = headers(&[("x-request-id", forced)]);
    assert_eq!(decide_with(&mut h, &config, None), Reason::NotTraceable);
    assert_eq!(&id(&h)[14 .. 15], "4");
  }

  #[test]
  fn the_route_sampling_takes_the_place_of_the_hcms() {
    let route = Sampling {
      random: fraction(0, 100),
      ..Sampling::default()
    };
    let mut h = headers(&[("x-request-id", ID)]);
    assert_eq!(
      decide_with(&mut h, &config(), Some(&route)),
      Reason::NotTraceable
    );
    assert_eq!(id(&h), ID);
  }

  #[test]
  fn without_a_usable_request_id_nothing_is_traced() {
    for given in [None, Some(""), Some("1234567"), Some("1234567g-rest")] {
      let mut h = headers(&[("x-envoy-force-trace", "1")]);
      if let Some(v) = given {
        h.add(b"x-request-id", v.as_bytes());
      }
      assert_eq!(
        decide_with(&mut h, &config(), None),
        Reason::NotTraceable,
        "{given:?}"
      );
    }
  }

  #[test]
  fn request_ids_that_are_no_uuid_are_sampled_but_carry_nothing() {
    let mut h = headers(&[("x-request-id", "abc12345")]);
    assert_eq!(decide_with(&mut h, &config(), None), Reason::Sampling);
    assert_eq!(id(&h), "abc12345");
  }

  #[test]
  fn the_request_id_is_read_as_strtoull_reads_it() {
    for (given, value) in [
      ("1234abcd", Some(0x1234abcd)),
      ("  0x12ab", Some(0x12ab)),
      ("+0X1fff1", Some(0x1fff1)),
      ("+0X1fff-", None),
      ("-0000001", Some(1u64.wrapping_neg())),
      ("0x      ", None),
      ("        ", None),
      ("12 34567", None),
    ] {
      assert_eq!(request_id_integer(given.as_bytes()), value, "{given}");
    }
  }

  #[test]
  fn without_packing_the_request_id_carries_no_reason() {
    let forced = "12345678-1234-a234-8234-123456789012";
    let mut h = headers(&[("x-request-id", forced)]);
    assert_eq!(
      decide(&mut h, &config(), None, false, &mut || 0),
      Reason::Sampling
    );
    assert_eq!(id(&h), forced);
  }

  #[test]
  fn without_request_id_sampling_every_request_is_sampled_as_it_is() {
    let config = TracingConfig {
      request_id_sampling: false,
      ..config()
    };
    let mut h = headers(&[("x-request-id", ID)]);
    assert_eq!(decide_with(&mut h, &config, None), Reason::Sampling);
    assert_eq!(id(&h), ID);
  }

  fn decorator(operation: &str, propagate: bool) -> Option<Decorator> {
    Some(Decorator {
      operation: operation.to_string(),
      propagate,
    })
  }

  #[test]
  fn ingress_responses_name_the_decorated_operation() {
    let mut t = StreamTracing::default();
    let mut request = headers(&[("x-envoy-decorator-operation", "")]);
    t.decorate_request(&mut request, false, decorator("op", true), false);
    assert!(!request.contains(b"x-envoy-decorator-operation"));
    let mut response = HeaderMap::new();
    t.decorate_response(&mut response, false);
    assert_eq!(
      response.get(b"x-envoy-decorator-operation"),
      Some(&b"op"[..])
    );
  }

  #[test]
  fn an_ingress_request_naming_the_operation_keeps_it_from_the_response() {
    let mut t = StreamTracing::default();
    let mut request = headers(&[("x-envoy-decorator-operation", "mine")]);
    t.decorate_request(&mut request, false, decorator("op", true), false);
    assert!(!request.contains(b"x-envoy-decorator-operation"));
    let mut response = HeaderMap::new();
    t.decorate_response(&mut response, false);
    assert!(!response.contains(b"x-envoy-decorator-operation"));
  }

  #[test]
  fn egress_requests_carry_the_decorated_operation_and_responses_do_not() {
    let mut t = StreamTracing::default();
    let mut request = HeaderMap::new();
    t.decorate_request(&mut request, true, decorator("op", true), false);
    assert_eq!(
      request.get(b"x-envoy-decorator-operation"),
      Some(&b"op"[..])
    );
    let mut response = headers(&[("x-envoy-decorator-operation", "theirs")]);
    t.decorate_response(&mut response, true);
    assert!(!response.contains(b"x-envoy-decorator-operation"));
  }

  #[test]
  fn an_operation_that_is_not_propagated_stays_and_so_does_its_choice() {
    let mut t = StreamTracing::default();
    let mut request = HeaderMap::new();
    t.decorate_request(&mut request, true, decorator("op", false), false);
    assert!(request.is_empty());
    t.decorate_request(&mut request, true, None, false);
    assert!(request.is_empty(), "a later route without one keeps it");
    let mut response = HeaderMap::new();
    t.decorate_response(&mut response, false);
    assert!(response.is_empty());
  }

  #[test]
  fn runtime_overrides_the_sampling_as_percentages() {
    use crate::runtime::tests::{with_values, Value};
    let decided = |values: &[(&str, Value)], extra: &[(&str, &str)]| {
      with_values(values, || {
        let mut h = headers(&[("x-request-id", ID)]);
        for (k, v) in extra {
          h.add(k.as_bytes(), v.as_bytes());
        }
        decide_with(&mut h, &config(), None)
      })
    };
    assert_eq!(
      decided(&[("tracing.random_sampling", Value::Int(0))], &[]),
      Reason::NotTraceable
    );
    assert_eq!(
      decided(
        &[("tracing.global_enabled", Value::Int(0))],
        &[("x-envoy-force-trace", "1")]
      ),
      Reason::NotTraceable
    );
    assert_eq!(
      decided(
        &[
          ("tracing.client_enabled", Value::Int(0)),
          ("tracing.random_sampling", Value::Int(0))
        ],
        &[("x-client-trace-id", "c")]
      ),
      Reason::NotTraceable
    );
    let none = TracingConfig {
      sampling: Sampling {
        random: fraction(0, 100),
        ..Sampling::default()
      },
      ..config()
    };
    with_values(&[("tracing.random_sampling", Value::Int(101))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(
        decide_with(&mut h, &none, None),
        Reason::Sampling,
        "over 100 always samples"
      );
    });
    // 0x12345678 % 10000 is 9896.
    with_values(&[("tracing.random_sampling", Value::Int(99))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(decide_with(&mut h, &config(), None), Reason::Sampling);
    });
    with_values(&[("tracing.random_sampling", Value::Int(98))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(
        decide_with(&mut h, &config(), None),
        Reason::Sampling,
        "a percentage compares the value modulo 100: 96 < 98"
      );
    });
    with_values(&[("tracing.random_sampling", Value::Int(96))], || {
      let mut h = headers(&[("x-request-id", ID)]);
      assert_eq!(decide_with(&mut h, &config(), None), Reason::NotTraceable);
    });
  }

  #[test]
  fn a_configured_operation_leaves_the_headers_alone() {
    let mut t = StreamTracing::default();
    let mut request = headers(&[("x-envoy-decorator-operation", "mine")]);
    t.decorate_request(&mut request, false, decorator("op", true), true);
    assert!(request.contains(b"x-envoy-decorator-operation"));
    let mut response = headers(&[("x-envoy-decorator-operation", "theirs")]);
    t.decorate_response(&mut response, true);
    assert!(response.contains(b"x-envoy-decorator-operation"));
  }

  mod spans {
    use super::*;
    use crate::downstream::tests::{FakeConnection, FakeTracer};
    use crate::format::{Timing, UpstreamHost};
    use crate::response_flags::{ResponseFlag, ResponseFlags};
    use envoy_types::pb::google::protobuf::{ListValue, Struct, Value};

    /// Runs `f` with a tracer, and gives what the tracer was asked to do.
    fn traced(tracer: FakeTracer, f: impl FnOnce()) -> Vec<String> {
      let mut d = FakeConnection {
        tracer: Some(tracer),
        ..FakeConnection::default()
      };
      crate::downstream::scoped(&mut d, f);
      d.tracer.unwrap().calls
    }

    fn started() -> Span {
      Span::start(
        &mut HeaderMap::new(),
        SpanKind::default(),
        Reason::Sampling,
        false,
        0,
      )
      .unwrap()
    }

    fn finish<'a>(
      config: &'a TracingConfig,
      request: &'a HeaderMap,
      info: &'a StreamInfo<'a>,
    ) -> Finish<'a> {
      Finish {
        config,
        route: None,
        request_headers: Some(request),
        response_headers: None,
        response_trailers: None,
        info,
        route_metadata: None,
      }
    }

    fn literal(name: &str, value: &str) -> CustomTag {
      CustomTag {
        name: name.to_string(),
        value_type: TagType::String,
        source: TagSource::Literal(value.to_string()),
      }
    }

    #[test]
    fn a_span_starts_with_the_headers_its_tracer_changes_and_ends_when_dropped() {
      let tracer = FakeTracer {
        start_changes: vec![
          (b"x-trace".to_vec(), Some(b"t".to_vec())),
          (b"x-gone".to_vec(), None),
        ],
        ..FakeTracer::default()
      };
      let mut h = headers(&[(":path", "/p"), ("x-gone", "1"), ("x-gone", "2")]);
      let calls = traced(tracer, || {
        let kind = SpanKind {
          egress: true,
          spawn_upstream_span: true,
        };
        let span = Span::start(&mut h, kind, Reason::ClientForced, true, 5).unwrap();
        assert_eq!(span.trace_id().as_deref(), Some("trace-of-1"));
        assert_eq!(span.span_id().as_deref(), Some("span-1"));
        assert!(span.use_local_decision() && span.is_exported());
        span.set_sampled(false);
      });
      assert_eq!(
        calls,
        [
          "start 1 /p egress spawn health-check ClientForced at=5",
          "sampled 1 false",
          "finish 1"
        ]
      );
      assert_eq!(h.get(b"x-trace"), Some(&b"t"[..]));
      assert!(!h.contains(b"x-gone"));
    }

    #[test]
    fn without_a_tracer_or_a_span_of_it_there_is_no_span() {
      let mut h = HeaderMap::new();
      let start =
        |h: &mut HeaderMap| Span::start(h, SpanKind::default(), Reason::Sampling, false, 0);
      assert_eq!(start(&mut h), None);
      crate::downstream::scoped(&mut FakeConnection::default(), || {
        assert_eq!(start(&mut h), None)
      });
      let tracer = FakeTracer {
        no_span: true,
        ..FakeTracer::default()
      };
      assert_eq!(
        traced(tracer, || assert_eq!(start(&mut h), None)),
        ["start none"]
      );
    }

    #[test]
    fn a_child_span_puts_its_context_into_the_request() {
      let tracer = FakeTracer {
        inject_changes: vec![(b"x-b3".to_vec(), Some(b"ctx".to_vec()))],
        ..FakeTracer::default()
      };
      let mut h = headers(&[(":path", "/p"), ("x-b3", "old"), ("x-b3", "older")]);
      let calls = traced(tracer, || {
        let span = started();
        let child = span.spawn_child(SpanKind::default(), "router c egress", 9);
        let child = child.unwrap();
        assert!(child.inject_context(&mut h, Some(3)));
        child.finish();
        span.finish();
      });
      assert_eq!(
        calls,
        [
          "start 1 - Sampling at=0",
          "child 2 of 1 \"router c egress\" at=9",
          "inject 2 /p upstream=Some(3)",
          "finish 2",
          "finish 1"
        ]
      );
      assert_eq!(h.get_all(b"x-b3"), vec![&b"ctx"[..]]);
      // A span that changes nothing says so.
      traced(FakeTracer::default(), || {
        assert!(!started().inject_context(&mut h, None));
      });
    }

    #[test]
    fn a_downstream_span_is_finished_with_what_the_stream_was() {
      let request = headers(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "h"),
        (":path", "/a/very/long/path?q=1"),
        ("x-request-id", "id"),
        ("x-client-trace-id", "client"),
        ("x-envoy-downstream-service-cluster", "front"),
        ("user-agent", "curl"),
      ]);
      let response = headers(&[(":status", "503")]);
      let flags = {
        let mut f = ResponseFlags::default();
        f.set(ResponseFlag::UpstreamConnectionFailure);
        f
      };
      let info = StreamInfo {
        direct_remote: Some("10.1.2.3:4567".parse().unwrap()),
        cluster: Some("backend"),
        response_code: Some(503),
        response_flags: Some(&flags),
        bytes_received: 12,
        bytes_sent: 34,
        ..StreamInfo::default()
      };
      let config = TracingConfig {
        max_path_tag_length: 7,
        ..TracingConfig::default()
      };
      let calls = traced(FakeTracer::default(), || {
        let mut f = finish(&config, &request, &info);
        f.response_headers = Some(&response);
        finalize_downstream(started(), &f);
      });
      assert_eq!(
        calls[1 ..],
        [
          "tag 1 guid:x-request-id=id",
          "tag 1 http.url=http://h/a/very",
          "tag 1 http.method=GET",
          "tag 1 downstream_cluster=front",
          "tag 1 user_agent=curl",
          "tag 1 http.protocol=HTTP/1.1",
          "tag 1 peer.address=10.1.2.3",
          "tag 1 guid:x-client-trace-id=client",
          "tag 1 request_size=12",
          "tag 1 response_size=34",
          "tag 1 component=proxy",
          "tag 1 upstream_cluster=backend",
          "tag 1 upstream_cluster.name=backend",
          "tag 1 http.status_code=503",
          "tag 1 response_flags=UF",
          "tag 1 error=true",
          "finish 1"
        ]
      );
    }

    #[test]
    fn a_stream_with_little_to_say_has_the_defaults() {
      let request = headers(&[(":method", "POST")]);
      let info = StreamInfo::default();
      let config = TracingConfig::default();
      let calls = traced(FakeTracer::default(), || {
        finalize_downstream(started(), &finish(&config, &request, &info));
      });
      assert_eq!(
        calls[1 ..],
        [
          "tag 1 http.url=",
          "tag 1 http.method=POST",
          "tag 1 downstream_cluster=-",
          "tag 1 user_agent=-",
          "tag 1 http.protocol=HTTP/1.1",
          "tag 1 request_size=0",
          "tag 1 response_size=0",
          "tag 1 component=proxy",
          "tag 1 http.status_code=0",
          "tag 1 response_flags=-",
          "tag 1 error=true",
          "finish 1"
        ]
      );
      // Without the request's headers, only what the stream's info says.
      let calls = traced(FakeTracer::default(), || {
        let mut f = finish(&config, &request, &info);
        f.request_headers = None;
        finalize_downstream(started(), &f);
      });
      assert_eq!(calls[1], "tag 1 request_size=0");
    }

    #[test]
    fn a_span_that_is_not_reported_gets_no_tags() {
      let tracer = FakeTracer {
        not_exported: true,
        ..FakeTracer::default()
      };
      let (request, info, config) = (
        HeaderMap::new(),
        StreamInfo::default(),
        TracingConfig::default(),
      );
      let calls = traced(tracer, || {
        finalize_downstream(started(), &finish(&config, &request, &info));
      });
      assert_eq!(calls[1 ..], ["finish 1"]);
    }

    #[test]
    fn the_original_path_is_the_url_and_it_is_cut_to_the_length() {
      let h = headers(&[
        (":scheme", "https"),
        (":authority", "h:8443"),
        (":path", "/rewritten"),
        ("x-envoy-original-path", "/original"),
      ]);
      assert_eq!(original_uri(&h, 256), b"https://h:8443/original");
      assert_eq!(original_uri(&h, 3), b"https://h:8443/or");
      assert_eq!(original_uri(&h, 0), b"https://h:8443");
      assert_eq!(original_uri(&headers(&[(":authority", "h")]), 256), b"");
    }

    #[test]
    fn grpc_requests_and_responses_have_tags_of_their_own() {
      let request = headers(&[
        (":method", "POST"),
        (":path", "/svc/Method"),
        (":authority", "grpc.host"),
        ("content-type", "application/grpc"),
        ("grpc-timeout", "5S"),
      ]);
      let response = headers(&[(":status", "200")]);
      let trailers = headers(&[("grpc-status", "14"), ("grpc-message", "down")]);
      let info = StreamInfo {
        response_code: Some(200),
        http2: true,
        ..StreamInfo::default()
      };
      let config = TracingConfig::default();
      let calls = traced(FakeTracer::default(), || {
        let mut f = finish(&config, &request, &info);
        f.response_headers = Some(&response);
        f.response_trailers = Some(&trailers);
        finalize_downstream(started(), &f);
      });
      let grpc: Vec<&str> = calls
        .iter()
        .map(String::as_str)
        .filter(|c| c.contains("grpc") || c.contains("error") || c.contains("protocol"))
        .collect();
      assert_eq!(
        grpc,
        [
          "tag 1 http.url=://grpc.host/svc/Method",
          "tag 1 http.protocol=HTTP/2",
          "tag 1 grpc.path=/svc/Method",
          "tag 1 grpc.authority=grpc.host",
          "tag 1 grpc.content_type=application/grpc",
          "tag 1 grpc.timeout=5S",
          "tag 1 grpc.status_code=14",
          "tag 1 grpc.message=down",
          "tag 1 error=true"
        ]
      );
      // The statuses that are the caller's doing are no error, and neither is one that is none.
      for (status, error) in [
        ("0", false),
        ("5", false),
        ("2", true),
        ("4", true),
        ("8", true),
        ("12", true),
        ("13", true),
        ("15", true),
        ("16", false),
        ("x", false),
        ("99", false),
      ] {
        let h = headers(&[("grpc-status", status)]);
        let calls = traced(FakeTracer::default(), || {
          grpc_response_tags(&started(), Some(&h));
        });
        assert_eq!(
          calls.contains(&"tag 1 error=true".to_string()),
          error,
          "{status}"
        );
        assert_eq!(calls[1], format!("tag 1 grpc.status_code={status}"));
      }
      // Headers without a status say nothing.
      let h = headers(&[("grpc-message", "m")]);
      let calls = traced(FakeTracer::default(), || {
        let span = started();
        grpc_response_tags(&span, Some(&h));
        grpc_response_tags(&span, None);
      });
      assert_eq!(calls.len(), 2);
    }

    #[test]
    fn an_upstream_span_is_finished_with_its_request_and_host() {
      let request = headers(&[(":path", "/p")]);
      let stream = StreamInfo::default();
      let host = UpstreamHost::new("10.0.0.9:8080".to_string(), String::new(), 1);
      let upstream = StreamInfo {
        http2: true,
        upstream_host: Some(&host),
        cluster: Some("backend"),
        response_code: Some(200),
        ..StreamInfo::default()
      };
      let config = TracingConfig {
        tags: SpanTags {
          custom: vec![literal("k", "v")],
          operation: Some(Format::parse("down", true).unwrap()),
          upstream_operation: Some(Format::parse("up %REQ(:path)%", true).unwrap()),
        },
        ..TracingConfig::default()
      };
      let calls = traced(FakeTracer::default(), || {
        finalize_upstream(started(), &finish(&config, &request, &stream), &upstream);
      });
      assert_eq!(
        calls[1 ..],
        [
          "tag 1 http.protocol=HTTP/2",
          "tag 1 upstream_address=10.0.0.9:8080",
          "tag 1 peer.address=10.0.0.9:8080",
          "tag 1 component=proxy",
          "tag 1 upstream_cluster=backend",
          "tag 1 upstream_cluster.name=backend",
          "tag 1 http.status_code=200",
          "tag 1 response_flags=-",
          "tag 1 k=v",
          "operation 1 up /p",
          "finish 1"
        ]
      );
      // A try without a connection has no protocol.
      let upstream = StreamInfo {
        no_protocol: true,
        ..StreamInfo::default()
      };
      let config = TracingConfig::default();
      let calls = traced(FakeTracer::default(), || {
        finalize_upstream(started(), &finish(&config, &request, &stream), &upstream);
      });
      assert_eq!(calls[1], "tag 1 http.protocol=-");
    }

    #[test]
    fn verbose_spans_log_when_the_bytes_went() {
      let request = HeaderMap::new();
      let info = StreamInfo {
        start_ms: 1_000,
        response_code: Some(200),
        timing: Timing {
          start: 500,
          last_downstream_rx: Some(600),
          first_upstream_tx: Some(700),
          last_upstream_tx: Some(800),
          first_upstream_rx: Some(900),
          last_upstream_rx: Some(1_000),
          first_downstream_tx: Some(1_100),
          last_downstream_tx: None,
          ..Timing::default()
        },
        ..StreamInfo::default()
      };
      let config = TracingConfig {
        verbose: true,
        ..TracingConfig::default()
      };
      let calls = traced(FakeTracer::default(), || {
        finalize_downstream(started(), &finish(&config, &request, &info));
      });
      let logs: Vec<&str> = calls
        .iter()
        .map(String::as_str)
        .filter(|c| c.starts_with("log "))
        .collect();
      assert_eq!(
        logs,
        [
          "log 1 last_downstream_rx_byte_received at=1000000100",
          "log 1 first_upstream_tx_byte_sent at=1000000200",
          "log 1 last_upstream_tx_byte_sent at=1000000300",
          "log 1 first_upstream_rx_byte_received at=1000000400",
          "log 1 last_upstream_rx_byte_received at=1000000500",
          "log 1 first_downstream_tx_byte_sent at=1000000600"
        ]
      );
    }

    #[test]
    fn custom_tags_of_the_route_come_before_the_ones_of_the_hcm() {
      let request = headers(&[(":path", "/p"), ("x-tag", "from-header"), ("x-empty", "")]);
      let mut dynamic = Metadata::default();
      dynamic.filter_metadata.insert(
        "ns".to_string(),
        crate::with(|s: &mut Struct| {
          let value = |kind| crate::with(|v: &mut Value| v.kind = Some(kind));
          s.fields
            .insert("text".to_string(), value(Kind::StringValue("t".into())));
          s.fields
            .insert("flag".to_string(), value(Kind::BoolValue(true)));
          s.fields
            .insert("number".to_string(), value(Kind::NumberValue(1.5)));
          s.fields
            .insert("null".to_string(), value(Kind::NullValue(0)));
          s.fields.insert(
            "list".to_string(),
            value(Kind::ListValue(crate::with(|l: &mut ListValue| {
              l.values = vec![value(Kind::NumberValue(1.0))];
            }))),
          );
          s.fields.insert(
            "inner".to_string(),
            value(Kind::StructValue(crate::with(|i: &mut Struct| {
              i.fields
                .insert("leaf".to_string(), value(Kind::StringValue("l".into())));
            }))),
          );
        }),
      );
      let info = StreamInfo {
        response_code: Some(200),
        dynamic_metadata: Some(&dynamic),
        ..StreamInfo::default()
      };
      let metadata = |name: &str, kind, path: &[&str], default: &str| CustomTag {
        name: name.to_string(),
        value_type: TagType::String,
        source: TagSource::Metadata {
          kind,
          namespace: "ns".to_string(),
          path: path.iter().map(|p| p.to_string()).collect(),
          default: default.to_string(),
        },
      };
      let header = |name: &str, header: &str, default: &str| CustomTag {
        name: name.to_string(),
        value_type: TagType::String,
        source: TagSource::RequestHeader {
          name: header.as_bytes().to_vec(),
          default: default.to_string(),
        },
      };
      let config = TracingConfig {
        tags: SpanTags {
          custom: vec![
            literal("shared", "of the hcm"),
            literal("hcm", "h"),
            header("header", "x-tag", "d"),
            header("no-header", "x-none", "default"),
            header("nothing", "x-none", ""),
            // An empty header is there, and says nothing.
            header("empty", "x-empty", "default"),
            metadata("text", MetadataKind::Request, &["text"], ""),
            metadata("flag", MetadataKind::Request, &["flag"], ""),
            metadata("number", MetadataKind::Request, &["number"], ""),
            metadata("null", MetadataKind::Request, &["null"], "nulled"),
            metadata("list", MetadataKind::Request, &["list"], ""),
            metadata("leaf", MetadataKind::Request, &["inner", "leaf"], ""),
            metadata("struct", MetadataKind::Request, &["inner"], ""),
            metadata("missing", MetadataKind::Request, &["none"], "m"),
            metadata("no-path", MetadataKind::Request, &[], "p"),
            metadata("past-a-leaf", MetadataKind::Request, &["text", "x"], ""),
            metadata("route", MetadataKind::Route, &["text"], "r"),
            metadata("cluster", MetadataKind::Cluster, &["text"], "c"),
            metadata("host", MetadataKind::Host, &["text"], ""),
            CustomTag {
              name: "typed".to_string(),
              value_type: TagType::Int,
              source: TagSource::Literal("7".to_string()),
            },
            CustomTag {
              name: "format".to_string(),
              value_type: TagType::String,
              source: TagSource::Format(Format::parse("%REQ(:path)%!", true).unwrap()),
            },
            CustomTag {
              name: "no-format".to_string(),
              value_type: TagType::String,
              source: TagSource::Format(Format::parse("%REQ(x-none)%", true).unwrap()),
            },
          ],
          operation: Some(Format::parse("hcm-op", true).unwrap()),
          upstream_operation: None,
        },
        ..TracingConfig::default()
      };
      let route = SpanTags {
        custom: vec![
          literal("shared", "of the route"),
          literal("route-only", "r"),
        ],
        operation: Some(Format::parse("%REQ(x-none)%", true).unwrap()),
        upstream_operation: None,
      };
      let calls = traced(FakeTracer::default(), || {
        let mut f = finish(&config, &request, &info);
        f.route = Some(&route);
        f.route_metadata = Some(&dynamic);
        finalize_downstream(started(), &f);
      });
      let at = calls.iter().position(|c| c.contains("shared")).unwrap();
      assert_eq!(
        calls[at ..],
        [
          "tag 1 shared=of the route",
          "tag 1 route-only=r",
          "tag 1 hcm=h",
          "tag 1 header=from-header",
          "tag 1 no-header=default",
          "tag 1 text=t",
          "tag 1 flag=true",
          "tag 1 number=1.5",
          "tag 1 null=nulled",
          "tag 1 list=[1]",
          "tag 1 leaf=l",
          "tag 1 struct={\"leaf\":\"l\"}",
          "tag 1 missing=m",
          "tag 1 no-path=p",
          "tag 1 route=t",
          "tag 1 cluster=c",
          "tag 1 typed=7 (Int)",
          "tag 1 format=/p!",
          // The route's operation says nothing, and the HCM's is not asked.
          "finish 1"
        ]
      );
    }

    #[test]
    fn numbers_read_as_six_digits() {
      for (n, text) in [
        (0.0, "0"),
        (1.0, "1"),
        (-2.5, "-2.5"),
        (0.1, "0.1"),
        (100000.0, "100000"),
        (1234567.0, "1.23457e+06"),
        (0.0001, "0.0001"),
        (0.00001234, "1.234e-05"),
        (123.456789, "123.457"),
        (1e21, "1e+21"),
        (f64::INFINITY, "inf"),
        (f64::NEG_INFINITY, "-inf"),
        (f64::NAN, "nan"),
      ] {
        assert_eq!(six_digits(n), text);
      }
    }

    #[test]
    fn decorators_name_the_spans_operation() {
      let decorator = Some(Decorator {
        operation: "op".to_string(),
        propagate: true,
      });
      // The route's decorator, then an ingress request's own.
      let mut h = headers(&[("x-envoy-decorator-operation", "client-op")]);
      let calls = traced(FakeTracer::default(), || {
        let mut t = StreamTracing {
          span: Some(started()),
          ..StreamTracing::default()
        };
        t.decorate_request(&mut h, false, decorator.clone(), false);
        assert!(t.overridden);
        std::mem::forget(t);
      });
      assert_eq!(calls[1 ..], ["operation 1 op", "operation 1 client-op"]);
      // An egress response names it.
      let mut h = headers(&[("x-envoy-decorator-operation", "upstream-op")]);
      let calls = traced(FakeTracer::default(), || {
        let t = StreamTracing {
          span: Some(started()),
          ..StreamTracing::default()
        };
        t.decorate_response(&mut h, true);
        std::mem::forget(t);
      });
      assert_eq!(calls[1 ..], ["operation 1 upstream-op"]);
      assert!(!h.contains(b"x-envoy-decorator-operation"));
      // A configured operation takes the place of the decorators.
      let mut h = headers(&[("x-envoy-decorator-operation", "client-op")]);
      let calls = traced(FakeTracer::default(), || {
        let mut t = StreamTracing {
          span: Some(started()),
          ..StreamTracing::default()
        };
        t.decorate_request(&mut h, false, decorator.clone(), true);
        t.decorate_response(&mut h, true);
        std::mem::forget(t);
      });
      assert_eq!(calls.len(), 1);
    }

    #[test]
    fn the_ids_of_a_span_are_asked_for_once_a_format_reads_them() {
      crate::downstream::scoped(
        &mut FakeConnection {
          tracer: Some(FakeTracer::default()),
          ..FakeConnection::default()
        },
        || {
          let span = started();
          Format::parse("%TRACE_ID% %SPAN_ID%", false).unwrap();
          assert_eq!(
            span.ids().as_deref(),
            Some(&TraceIds {
              trace: "trace-of-1".to_string(),
              span: "span-1".to_string(),
            })
          );
        },
      );
    }
  }
}
