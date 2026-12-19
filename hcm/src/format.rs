//! Envoy's substitution formatter: the `%COMMAND(argument):length%` commands of header values,
//! local replies and access logs.

use crate::filter_state::{FilterState, Object};
use crate::headers::HeaderMap;
use crate::metadata::{self, Metadata, Step};
use crate::request_headers::{url_encode, Certificates};
use crate::response_flags::ResponseFlags;
use envoy_types::pb::envoy::config::core::v3::substitution_format_string::Format as FormatCase;
use envoy_types::pb::envoy::config::core::v3::{SubstitutionFormatString, TypedExtensionConfig};
use envoy_types::pb::envoy::data::accesslog::v3::AccessLogType;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::Value;
use regex::Regex;
use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

pub mod json;

/// `MessageUtil::sanitizeUtf8String`: each byte that starts an invalid sequence becomes `!`.
pub fn sanitize_utf8(value: &[u8]) -> Vec<u8> {
  let mut out = value.to_vec();
  let mut pos = 0;
  while let Err(e) = std::str::from_utf8(&out[pos ..]) {
    pos += e.valid_up_to();
    out[pos] = b'!';
    pos += 1;
  }
  out
}

/// What the stream knows when a format is evaluated, as Envoy's `StreamInfo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StreamInfo<'a> {
  /// When the stream started, in milliseconds since the epoch.
  pub start_ms: u64,
  /// Why the stream is traced, or not, as `shouldTraceRequest` decides.
  pub trace_reason: crate::tracing::Reason,
  /// The IDs of the stream's span, where the context has the span.
  pub trace_ids: Option<&'a crate::tracing::TraceIds>,
  /// A filter took the stream for a health check.
  pub health_check: bool,
  /// `%PROTOCOL%` is `HTTP/1.0` rather than `HTTP/1.1`.
  pub http10: bool,
  /// `%PROTOCOL%` is `HTTP/2`.
  pub http2: bool,
  /// `%PROTOCOL%` is not known, as for a try without a connection.
  pub no_protocol: bool,
  /// When the format is evaluated, in milliseconds since the epoch.
  pub now_ms: u64,
  /// The client's address: trusted from `x-forwarded-for`, or the connection's peer.
  pub remote: Option<SocketAddr>,
  pub direct_remote: Option<SocketAddr>,
  /// The connection's remote address, as listener filters such as the PROXY protocol leave it.
  pub connection_remote: Option<SocketAddr>,
  pub local: Option<SocketAddr>,
  /// The local address before a listener filter restored another.
  pub direct_local: Option<SocketAddr>,
  pub connection_id: u64,
  pub requested_server_name: &'a str,
  /// The stream info has the request headers, which `%REQUESTED_SERVER_NAME%` reads the host of.
  pub request_headers_set: bool,
  /// What the handshake of a TLS connection settled.
  pub certificates: Option<&'a Certificates>,
  /// The name of the filter chain the connection matched, empty if it has none.
  pub filter_chain_name: &'a str,
  /// The listener's `traffic_direction`.
  pub listener_direction: Option<i64>,
  /// The name of the picked route's virtual host, if a route is picked.
  pub virtual_host_name: Option<&'a str>,
  /// The picked route's name, if a route is picked.
  pub route_name: Option<&'a str>,
  pub cluster: Option<&'a str>,
  pub attempt_count: Option<u32>,
  pub response_code: Option<u32>,
  pub response_code_details: Option<&'a str>,
  pub response_flags: Option<&'a ResponseFlags>,
  /// Filters' custom flags, comma-separated.
  pub custom_flags: &'a str,
  /// The request body bytes received from the client.
  pub bytes_received: u64,
  /// The response body bytes sent to the client.
  pub bytes_sent: u64,
  pub timing: Timing,
  /// When the format is evaluated, on the monotonic clock in nanoseconds.
  pub now_ns: u64,
  pub upstream_transport_failure_reason: Option<&'a str>,
  pub log_type: AccessLogType,
  /// The host the load balancer picked for the try's upstream connection.
  pub upstream_host: Option<&'a UpstreamHost>,
  /// The try's upstream connection is ready.
  pub upstream_ready: bool,
  /// The try's request goes over HTTP/2.
  pub upstream_http2: bool,
  /// The try goes over a TCP connection pool, which has no HTTP protocol.
  pub upstream_tcp: bool,
  pub upstream_local: Option<SocketAddr>,
  pub dynamic_metadata: Option<&'a Metadata>,
  /// The `metadata` of the stream's route, and of the virtual host the route is of.
  pub route_metadata: Option<&'a Metadata>,
  pub virtual_host_metadata: Option<&'a Metadata>,
  pub filter_state: Option<&'a FilterState>,
  pub virtual_cluster_name: Option<&'a str>,
  /// `routeResolutionCount` and `routeResolutionTime`, in nanoseconds.
  pub route_resolutions: u32,
  pub route_resolution_ns: u64,
  /// The router made an upstream request, which gave the stream an upstream info.
  pub upstream_info: bool,
}

/// An upstream host, as Envoy's `HostDescription` describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamHost {
  /// The address as Envoy formats it, such as `10.0.0.1:80`.
  address: String,
  pub hostname: String,
  /// Identifies the host among the hosts that exist.
  pub id: u64,
  /// `address` as an IP address and port, if it is one, read once as formats ask for it often.
  socket: Option<SocketAddr>,
  /// Whether connections to the host are over TLS, which is asked of Envoy only for
  /// `scheme_header_transformation.match_upstream`.
  pub tls: bool,
}

impl UpstreamHost {
  pub fn new(address: String, hostname: String, id: u64) -> Self {
    let socket = address.parse().ok();
    Self {
      address,
      hostname,
      id,
      socket,
      tls: false,
    }
  }

  pub fn with_tls(mut self, tls: bool) -> Self {
    self.tls = tls;
    self
  }

  pub fn address(&self) -> &str {
    &self.address
  }

  pub fn socket_address(&self) -> Option<SocketAddr> {
    self.socket
  }

  /// `hostname()`, else the address.
  fn name(&self) -> &str {
    if self.hostname.is_empty() {
      &self.address
    } else {
      &self.hostname
    }
  }
}

impl StreamInfo<'_> {
  /// `%PROTOCOL%`: the downstream protocol.
  pub fn protocol(&self) -> &'static str {
    if self.http2 {
      "HTTP/2"
    } else if self.http10 {
      "HTTP/1.0"
    } else {
      "HTTP/1.1"
    }
  }

  /// `currentDuration`: until the stream ended, or until now.
  pub fn duration_ms(&self) -> u64 {
    let end = self.timing.end.unwrap_or(self.now_ns);
    end.saturating_sub(self.timing.start) / 1_000_000
  }
}

/// When the stream reached its milestones, on the monotonic clock in nanoseconds, as Envoy's
/// `DownstreamTiming` and `UpstreamTiming` record them. The upstream ones are of the last try.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timing {
  pub start: u64,
  pub downstream_connection_begin: Option<u64>,
  pub last_downstream_header_rx: Option<u64>,
  pub last_downstream_rx: Option<u64>,
  /// When the try's upstream connection was asked for, and when it was ready.
  pub upstream_connect_start: Option<u64>,
  pub upstream_connect_complete: Option<u64>,
  pub first_upstream_tx: Option<u64>,
  pub last_upstream_tx: Option<u64>,
  pub first_upstream_rx: Option<u64>,
  pub first_upstream_rx_body: Option<u64>,
  pub last_upstream_rx: Option<u64>,
  pub first_downstream_tx: Option<u64>,
  pub last_downstream_tx: Option<u64>,
  /// When the downstream connection closed with the stream still in it.
  pub downstream_connection_end: Option<u64>,
  /// `connectionPoolCallbackLatency`: from the try's connection being asked for until it was
  /// ready or failed.
  pub connection_pool_callback_latency: Option<u64>,
  /// `final_time_`: when the stream ended.
  pub end: Option<u64>,
}

impl Timing {
  /// Trades the upstream timings with `other`'s.
  pub fn swap_upstream(&mut self, other: &mut Timing) {
    use std::mem::swap;
    swap(
      &mut self.upstream_connect_start,
      &mut other.upstream_connect_start,
    );
    swap(
      &mut self.upstream_connect_complete,
      &mut other.upstream_connect_complete,
    );
    swap(&mut self.first_upstream_tx, &mut other.first_upstream_tx);
    swap(&mut self.last_upstream_tx, &mut other.last_upstream_tx);
    swap(&mut self.first_upstream_rx, &mut other.first_upstream_rx);
    swap(
      &mut self.first_upstream_rx_body,
      &mut other.first_upstream_rx_body,
    );
    swap(&mut self.last_upstream_rx, &mut other.last_upstream_rx);
    swap(
      &mut self.connection_pool_callback_latency,
      &mut other.connection_pool_callback_latency,
    );
  }

  /// A new try has upstream timings of its own.
  pub fn reset_upstream(&mut self) {
    self.upstream_connect_start = None;
    self.upstream_connect_complete = None;
    self.first_upstream_tx = None;
    self.last_upstream_tx = None;
    self.first_upstream_rx = None;
    self.first_upstream_rx_body = None;
    self.last_upstream_rx = None;
    self.connection_pool_callback_latency = None;
  }

  fn since_start(&self, t: Option<u64>) -> Option<u64> {
    Some(t?.saturating_sub(self.start) / 1_000_000)
  }
}

/// The HTTP parts a format can refer to, as Envoy's `Formatter::Context`.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
  pub request_headers: Option<&'a HeaderMap>,
  /// The request's trailers, which only the stream's own access logs have.
  pub request_trailers: Option<&'a HeaderMap>,
  pub response_headers: Option<&'a HeaderMap>,
  pub response_trailers: Option<&'a HeaderMap>,
  pub local_reply_body: &'a [u8],
  /// Borrowed: a context is made for every value that is formatted, and the stream's values are
  /// many.
  pub info: &'a StreamInfo<'a>,
}

impl Default for Context<'_> {
  fn default() -> Self {
    thread_local! {
      /// A stream that nothing is known of, for the formats that read no stream.
      static NONE: &'static StreamInfo<'static> = Box::leak(Box::default());
    }
    Self {
      request_headers: None,
      request_trailers: None,
      response_headers: None,
      response_trailers: None,
      local_reply_body: &[],
      info: NONE.with(|none| *none),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
  Request,
  Response,
  Trailers,
}

/// Where `%REQUESTED_SERVER_NAME%` takes the name from: the SNI, or the request's host if there is
/// none, or the other way around.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SniSource {
  SniOnly,
  SniFirst,
  HostFirst,
}

/// Which of the request's hosts `%REQUESTED_SERVER_NAME%` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostOption {
  OriginalOrHost,
  Host,
  Original,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathOption {
  OriginalOrPath,
  Path,
  Original,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Address {
  Remote,
  DirectRemote,
  Local,
  DirectLocal,
  UpstreamHost,
  UpstreamRemote,
  UpstreamLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostPart {
  Name,
  NameWithoutPort,
  Attempted,
  AttemptedWithoutPort,
  NamesAttempted,
  NamesAttemptedWithoutPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressPart {
  WithPort,
  WithoutPort(Option<i32>),
  Port,
}

/// Whose metadata a command gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataSource {
  /// The stream's dynamic metadata.
  Dynamic,
  Route,
  VirtualHost,
}

impl MetadataSource {
  fn of<'a>(self, info: &StreamInfo<'a>) -> Option<&'a Metadata> {
    match self {
      Self::Dynamic => info.dynamic_metadata,
      Self::Route => info.route_metadata,
      Self::VirtualHost => info.virtual_host_metadata,
    }
  }
}

/// `%CEL(expression)%` or `%TYPED_CEL(expression)%`.
#[derive(Clone)]
struct CelPiece {
  text: String,
  program: std::sync::Arc<crate::cel::Program>,
  max_length: Option<usize>,
  /// Whether a typed format gets the value with its type, rather than its text.
  typed: bool,
}

impl PartialEq for CelPiece {
  fn eq(&self, other: &Self) -> bool {
    (&self.text, self.max_length, self.typed) == (&other.text, other.max_length, other.typed)
  }
}

impl Eq for CelPiece {}

impl std::fmt::Debug for CelPiece {
  fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
    write!(
      f,
      "Cel({:?}, {:?}, {})",
      self.text, self.max_length, self.typed
    )
  }
}

/// A command a module's formatter parsed, which is equal only to itself.
#[derive(Debug, Clone)]
struct ModuleCommand(Arc<crate::filters::dynamic_modules::formatter::Provider>);

impl PartialEq for ModuleCommand {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for ModuleCommand {}

const DYNAMIC_MODULE_FORMATTER: &str =
  "type.googleapis.com/envoy.extensions.formatter.dynamic_modules.v3.DynamicModuleFormatter";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
  /// `envoy.formatter.dynamic_modules`: what the module gives.
  Module(ModuleCommand),
  Literal(Vec<u8>),
  Cel(CelPiece),
  Header {
    source: Source,
    main: Vec<u8>,
    alternative: Vec<u8>,
    max_length: Option<usize>,
    multi: bool,
  },
  /// A request header up to its `?`.
  ReqWithoutQuery {
    main: Vec<u8>,
    alternative: Vec<u8>,
    max_length: Option<usize>,
  },
  HeadersBytes(Source),
  LocalReplyBody,
  QueryParam {
    key: String,
    max_length: Option<usize>,
  },
  Path {
    with_query: bool,
    option: PathOption,
    max_length: Option<usize>,
  },
  Protocol,
  ResponseCode,
  ResponseCodeDetails {
    allow_whitespaces: bool,
  },
  RouteName,
  VirtualClusterName,
  UpstreamCluster,
  AttemptCount,
  Address(Address, AddressPart),
  UpstreamHost(HostPart),
  ConnectionId,
  RequestedServerName(SniSource, HostOption),
  FilterChainName,
  Tls(TlsField),
  Hostname(Option<String>),
  UniqueId,
  StreamId,
  Time {
    format: TimeFormat,
    local: bool,
    emit: bool,
  },
  /// `DOWNSTREAM_PEER_CERT_V_START` or, with `end`, `DOWNSTREAM_PEER_CERT_V_END`.
  PeerCertTime {
    format: TimeFormat,
    end: bool,
  },
  Constant(Vec<u8>),
  BytesReceived,
  BytesSent,
  Duration,
  /// Milliseconds from the start of the stream to a milestone.
  SinceStart(Milestone),
  ResponseTxDuration,
  ResponseFlags {
    long: bool,
  },
  CustomFlags,
  UpstreamTransportFailureReason,
  AccessLogType,
  GrpcStatus(GrpcStatusFormat),
  QueryParams {
    decoded: bool,
    max_length: Option<usize>,
  },
  CommonDuration {
    begin: TimePoint,
    end: TimePoint,
    precision: Precision,
  },
  UpstreamProtocol,
  RouteResolutionTime,
  RouteResolutionCount,
  ConnectionPoolReadyDuration,
  /// `DOWNSTREAM_DETECTED_CLOSE_TYPE`, or `UPSTREAM_DETECTED_CLOSE_TYPE` if `upstream`: the HCM's
  /// streams never detect a close type other than `Normal`.
  DetectedCloseType {
    upstream: bool,
  },
  /// What only the connection's or QUIC's stream info has: a stream of the HCM never has a value.
  Unset,
  /// `BYTES_RETRANSMITTED` and `PACKETS_RETRANSMITTED`, which only QUIC counts.
  Retransmitted,
  /// The first of the pieces that has a value, which an empty one is.
  Coalesce {
    pieces: Vec<Piece>,
    max_length: Option<usize>,
  },
  /// The metadata of a namespace, or the value at a path of keys in it.
  Metadata {
    source: MetadataSource,
    namespace: String,
    path: Vec<String>,
    max_length: Option<usize>,
  },
  /// The object under a key of the filter state.
  FilterState {
    key: String,
    serialization: FilterStateSerialization,
    max_length: Option<usize>,
  },
  /// `%TRACE_ID%` and `%SPAN_ID%` of the stream's span.
  TraceId,
  SpanId,
  /// A command HCM v2 knows no value for.
  Nothing,
}

/// What a `DOWNSTREAM_*` TLS command reads of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsField {
  PeerUriSan,
  PeerDnsSan,
  LocalUriSan,
  PeerSubject,
  LocalSubject,
  PeerIssuer,
  Version,
  PeerFingerprint256,
  PeerCert,
  PeerCertChain,
  PeerFingerprint1,
  PeerSerial,
  PeerChainFingerprints256,
  PeerChainFingerprints1,
  PeerChainSerials,
  PeerIpSan,
  PeerEmailSan,
  PeerOthernameSan,
}

/// How `%FILTER_STATE%` gives an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterStateSerialization {
  /// `serializeAsString`.
  Plain,
  /// `serializeAsProto`: strings are `google.protobuf.StringValue`s.
  Typed,
  /// `getField`, which no object HCM v2 knows has.
  Field,
}

/// `GrpcStatusFormatter::Format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrpcStatusFormat {
  CamelString,
  SnakeString,
  Number,
}

/// The time points of `%COMMON_DURATION%`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimePoint {
  DownstreamRxBegin,
  DownstreamRxHeadersEnd,
  DownstreamRxEnd,
  DownstreamConnectionBegin,
  DownstreamConnectionEnd,
  UpstreamConnectBegin,
  UpstreamConnectEnd,
  UpstreamTxBegin,
  UpstreamTxEnd,
  UpstreamRxBegin,
  UpstreamRxBodyBegin,
  UpstreamRxEnd,
  DownstreamTxBegin,
  DownstreamTxEnd,
  /// The TLS handshakes' time points, and those filters name, which HCM v2 does not know.
  Unknown,
}

impl TimePoint {
  fn new(name: &str) -> Self {
    match name {
      "DS_RX_BEG" => Self::DownstreamRxBegin,
      "DS_RX_HDR_END" => Self::DownstreamRxHeadersEnd,
      "DS_RX_END" => Self::DownstreamRxEnd,
      "DS_CX_BEG" => Self::DownstreamConnectionBegin,
      "DS_CX_END" => Self::DownstreamConnectionEnd,
      "US_CX_BEG" => Self::UpstreamConnectBegin,
      "US_CX_END" => Self::UpstreamConnectEnd,
      "US_TX_BEG" => Self::UpstreamTxBegin,
      "US_TX_END" => Self::UpstreamTxEnd,
      "US_RX_BEG" => Self::UpstreamRxBegin,
      "US_RX_BODY_BEG" => Self::UpstreamRxBodyBegin,
      "US_RX_END" => Self::UpstreamRxEnd,
      "DS_TX_BEG" => Self::DownstreamTxBegin,
      "DS_TX_END" => Self::DownstreamTxEnd,
      _ => Self::Unknown,
    }
  }

  fn at(self, t: &Timing) -> Option<u64> {
    match self {
      Self::DownstreamRxBegin => Some(t.start),
      Self::DownstreamRxHeadersEnd => t.last_downstream_header_rx,
      Self::DownstreamRxEnd => t.last_downstream_rx,
      Self::DownstreamConnectionBegin => Some(t.downstream_connection_begin.unwrap_or(t.start)),
      Self::DownstreamConnectionEnd => t.downstream_connection_end,
      Self::UpstreamConnectBegin => t.upstream_connect_start,
      Self::UpstreamConnectEnd => t.upstream_connect_complete,
      Self::UpstreamTxBegin => t.first_upstream_tx,
      Self::UpstreamTxEnd => t.last_upstream_tx,
      Self::UpstreamRxBegin => t.first_upstream_rx,
      Self::UpstreamRxBodyBegin => t.first_upstream_rx_body,
      Self::UpstreamRxEnd => t.last_upstream_rx,
      Self::DownstreamTxBegin => t.first_downstream_tx,
      Self::DownstreamTxEnd => t.last_downstream_tx,
      Self::Unknown => None,
    }
  }
}

/// `DurationPrecision`, as the nanoseconds in one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Precision(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Milestone {
  LastDownstreamRx,
  LastUpstreamTx,
  FirstUpstreamRx,
}

/// The length of the last text a format gave, which the next one starts with the room for. It takes
/// no part in comparing formats.
#[derive(Debug, Default)]
struct LengthHint(std::sync::atomic::AtomicUsize);

impl Clone for LengthHint {
  fn clone(&self) -> Self {
    Self(self.0.load(std::sync::atomic::Ordering::Relaxed).into())
  }
}

impl PartialEq for LengthHint {
  fn eq(&self, _: &Self) -> bool {
    true
  }
}

impl Eq for LengthHint {}

/// A parsed format string, as Envoy's `FormatterImpl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Format {
  pieces: Vec<Piece>,
  omit_empty_values: bool,
  length: LengthHint,
}

impl Format {
  /// `FormatterImpl::create`. Without `omit_empty_values`, a command with no value gives `-`.
  pub fn parse(format: &str, omit_empty_values: bool) -> Result<Self, String> {
    Self::parse_bytes(format.as_bytes(), omit_empty_values)
  }

  /// [`Format::parse`] of a format that need not be text: what is between its commands is
  /// given as it is, whatever bytes it is.
  pub fn parse_bytes(format: &[u8], omit_empty_values: bool) -> Result<Self, String> {
    Self::parse_with(format, omit_empty_values, &Commands::default())
  }

  /// [`Format::parse_bytes`] with the commands that the format's `formatters` add.
  pub(crate) fn parse_with(
    format: &[u8],
    omit_empty_values: bool,
    c: &Commands,
  ) -> Result<Self, String> {
    Ok(Self {
      pieces: parse(format, c)?,
      omit_empty_values,
      length: LengthHint::default(),
    })
  }

  /// The number of commands and literal texts, as `SubstitutionFormatParser::parse` counts its
  /// providers.
  pub fn pieces(&self) -> usize {
    self.pieces.len()
  }

  /// The format has no commands.
  pub fn is_literal(&self) -> bool {
    self.pieces.iter().all(|p| matches!(p, Piece::Literal(_)))
  }

  /// The format reads more of the stream than the context's headers and local reply body, so its
  /// context needs the stream's [`StreamInfo`].
  pub fn reads_stream(&self) -> bool {
    !self.pieces.iter().all(|p| {
      matches!(
        p,
        Piece::Literal(_)
          | Piece::Constant(_)
          | Piece::Header { .. }
          | Piece::ReqWithoutQuery { .. }
          | Piece::HeadersBytes(_)
          | Piece::LocalReplyBody
      )
    })
  }

  /// [`Format::format`], borrowing the text of a format without commands.
  pub fn format_cow(&self, ctx: &Context) -> Cow<'_, [u8]> {
    match self.pieces.as_slice() {
      [] => Cow::Borrowed(&[]),
      [Piece::Literal(s)] => Cow::Borrowed(s),
      _ => Cow::Owned(self.format(ctx)),
    }
  }

  pub fn format(&self, ctx: &Context) -> Vec<u8> {
    let mut out = Vec::new();
    self.format_into(ctx, &mut out);
    out
  }

  /// [`Format::format`], appended to `out`.
  pub fn format_into(&self, ctx: &Context, out: &mut Vec<u8>) {
    use std::sync::atomic::Ordering::Relaxed;
    out.reserve(self.length.0.load(Relaxed).min(8192));
    let start = out.len();
    for p in &self.pieces {
      if let Piece::Literal(s) = p {
        crate::append::append(out, s);
      } else if put(p, ctx, out).is_none() && !self.omit_empty_values {
        out.push(b'-');
      }
    }
    self.length.0.store(out.len() - start, Relaxed);
  }
}

/// A `SubstitutionFormatString`, as `SubstitutionFormatStringUtils::fromProtoConfig` builds it.
#[derive(Debug, Clone, PartialEq)]
pub enum Formatter {
  Text(Format),
  Json(json::JsonFormat),
}

/// What the `formatters` of a format add to its commands.
#[derive(Debug, Clone, Default)]
pub(crate) struct Commands {
  /// `envoy.formatter.req_without_query`: `%REQ_WITHOUT_QUERY(header)%`.
  req_without_query: bool,
  /// `envoy.formatter.cel` with a `cel_config`, which `%CEL()%` and `%TYPED_CEL()%` then follow.
  cel: Option<crate::cel::Options>,
  /// `envoy.formatter.dynamic_modules`: modules that parse commands before the built-in ones do.
  modules: Vec<Arc<crate::filters::dynamic_modules::formatter::FormatterConfig>>,
}

impl Commands {
  /// `SubstitutionFormatStringUtils::parseFormatters`.
  pub(crate) fn new(formatters: &[TypedExtensionConfig]) -> Result<Self, String> {
    use envoy_types::pb::envoy::extensions::formatter::cel::v3::Cel;
    use envoy_types::pb::envoy::extensions::formatter::metadata::v3::Metadata;
    use envoy_types::pb::envoy::extensions::formatter::req_without_query::v3::ReqWithoutQuery;
    use prost::{Message, Name};
    let mut commands = Self::default();
    for formatter in formatters {
      let any = formatter.typed_config.as_ref();
      let type_url = any.map_or("", |a| a.type_url.as_str());
      let value = any.map_or(&[][..], |a| a.value.as_slice());
      if type_url == ReqWithoutQuery::type_url() {
        commands.req_without_query = true;
      } else if type_url == Metadata::type_url() {
        // `%METADATA()%` is a command without it.
      } else if type_url == Cel::type_url() {
        let cel = Cel::decode(value).map_err(|e| format!("formatter '{}': {e}", formatter.name))?;
        // Without a `cel_config` it changes nothing, and the first that has one is followed.
        if let (Some(config), None) = (&cel.cel_config, commands.cel) {
          commands.cel = Some(crate::cel::Options::new(Some(config))?);
        }
      } else if type_url == DYNAMIC_MODULE_FORMATTER {
        let config = crate::filters::dynamic_modules::formatter::new(value)?;
        commands.modules.push(config);
      } else if type_url.is_empty() {
        return Err(format!("Formatter not found: {}", formatter.name));
      } else {
        return Err(format!(
          "formatter '{}' of type '{type_url}' is not supported yet",
          formatter.name
        ));
      }
    }
    Ok(commands)
  }
}

impl Formatter {
  pub fn new(config: &SubstitutionFormatString) -> Result<Self, String> {
    let commands = Commands::new(&config.formatters)?;
    crate::deprecated::substitution_format(config)?;
    let omit = config.omit_empty_values;
    match &config.format {
      Some(FormatCase::JsonFormat(f)) => {
        Ok(Self::Json(json::JsonFormat::with(f, omit, &commands)?))
      },
      Some(FormatCase::TextFormatSource(source)) => {
        let f = crate::data_source::read(source, true, 0)?;
        Ok(Self::Text(Format::parse_with(&f, omit, &commands)?))
      },
      _ => Err("SubstitutionFormatString has no format".to_string()),
    }
  }

  pub fn is_json(&self) -> bool {
    matches!(self, Self::Json(_))
  }

  pub fn format(&self, ctx: &Context) -> Vec<u8> {
    let mut out = Vec::new();
    self.format_into(ctx, &mut out);
    out
  }

  /// [`Formatter::format`], appended to `out`.
  pub fn format_into(&self, ctx: &Context, out: &mut Vec<u8>) {
    match self {
      Self::Text(f) => f.format_into(ctx, out),
      Self::Json(f) => f.format_into(ctx, out),
    }
  }
}

fn command_regex() -> &'static regex::bytes::Regex {
  static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
  RE.get_or_init(|| {
    regex::bytes::Regex::new(r"^%([A-Z0-9_]+)(?:\((.*?)\))?(?::([0-9]+))?%").unwrap()
  })
}

/// `SubstitutionFormatParser::parse`.
fn parse(bytes: &[u8], commands: &Commands) -> Result<Vec<Piece>, String> {
  let mut pieces = Vec::new();
  let mut literal = Vec::new();
  let mut pos = 0;
  while pos < bytes.len() {
    if bytes[pos] != b'%' {
      literal.push(bytes[pos]);
      pos += 1;
      continue;
    }
    if bytes.get(pos + 1) == Some(&b'%') {
      literal.push(b'%');
      pos += 2;
      continue;
    }
    if !literal.is_empty() {
      pieces.push(Piece::Literal(std::mem::take(&mut literal)));
    }
    let invalid = || {
      let format = String::from_utf8_lossy(bytes);
      format!("Incorrect configuration: {format}. Couldn't find valid command at position {pos}")
    };
    let caps = command_regex()
      .captures(&bytes[pos ..])
      .ok_or_else(invalid)?;
    // A command, its argument and its length are text: the pattern matches nothing else.
    let text = |group: usize| {
      let found = caps.get(group).map_or(&b""[..], |m| m.as_bytes());
      std::str::from_utf8(found).map_err(|_| invalid())
    };
    let max_length = match caps.get(3) {
      Some(_) => Some(text(3)?.parse::<usize>().map_err(|_| invalid())?),
      None => None,
    };
    pieces.push(parse_command(text(1)?, text(2)?, max_length, commands)?);
    pos += caps[0].len();
  }
  if !literal.is_empty() || bytes.is_empty() {
    pieces.push(Piece::Literal(literal));
  }
  Ok(pieces)
}

/// `CommandSyntaxChecker` flags.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
  CommandOnly,
  ParamsOptional,
  ParamsOptionalLength,
  ParamsRequired,
  ParamsRequiredLength,
}

fn verify(syntax: Syntax, command: &str, arg: &str, len: Option<usize>) -> Result<(), String> {
  if syntax == Syntax::CommandOnly && (!arg.is_empty() || len.is_some()) {
    return Err(format!("{command} does not take any parameters or length"));
  }
  if matches!(
    syntax,
    Syntax::ParamsRequired | Syntax::ParamsRequiredLength
  ) && arg.is_empty()
  {
    return Err(format!("{command} requires parameters"));
  }
  if !matches!(
    syntax,
    Syntax::ParamsOptionalLength | Syntax::ParamsRequiredLength
  ) && len.is_some()
  {
    return Err(format!("{command} does not allow length to be specified."));
  }
  Ok(())
}

/// The commands Envoy knows that HCM v2 cannot give a value for.
const UNSUPPORTED: &[&str] = &[
  "PER_REQUEST_STATE",
  "DOWNSTREAM_HANDSHAKE_DURATION",
  "DOWNSTREAM_CX_RTT",
  "UPSTREAM_WIRE_BYTES_RECEIVED",
  "UPSTREAM_HEADER_BYTES_RECEIVED",
  "UPSTREAM_DECOMPRESSED_HEADER_BYTES_RECEIVED",
  "DOWNSTREAM_WIRE_BYTES_RECEIVED",
  "DOWNSTREAM_HEADER_BYTES_RECEIVED",
  "DOWNSTREAM_DECOMPRESSED_HEADER_BYTES_RECEIVED",
  "UPSTREAM_WIRE_BYTES_SENT",
  "UPSTREAM_HEADER_BYTES_SENT",
  "UPSTREAM_DECOMPRESSED_HEADER_BYTES_SENT",
  "DOWNSTREAM_WIRE_BYTES_SENT",
  "DOWNSTREAM_HEADER_BYTES_SENT",
  "DOWNSTREAM_DECOMPRESSED_HEADER_BYTES_SENT",
  "UPSTREAM_CONNECTION_ID",
  "UPSTREAM_CONNECTION_IDS_ATTEMPTED",
  "UPSTREAM_REMOTE_ADDRESS_ENDPOINT_ID",
  "UPSTREAM_TLS_CIPHER",
  "UPSTREAM_TLS_GROUP",
  "UPSTREAM_TLS_VERSION",
  "UPSTREAM_TLS_SESSION_ID",
  "UPSTREAM_SERVER_NAME",
  "UPSTREAM_PEER_ISSUER",
  "UPSTREAM_PEER_CERT",
  "UPSTREAM_PEER_SUBJECT",
  "DOWNSTREAM_LOCAL_ADDRESS_ENDPOINT_ID",
  "DOWNSTREAM_DIRECT_LOCAL_ADDRESS_ENDPOINT_ID",
  "UPSTREAM_PEER_URI_SAN",
  "UPSTREAM_PEER_DNS_SAN",
  "UPSTREAM_PEER_IP_SAN",
  "UPSTREAM_LOCAL_URI_SAN",
  "UPSTREAM_LOCAL_DNS_SAN",
  "UPSTREAM_LOCAL_IP_SAN",
  "DOWNSTREAM_LOCAL_DNS_SAN",
  "DOWNSTREAM_LOCAL_IP_SAN",
  "DOWNSTREAM_LOCAL_EMAIL_SAN",
  "DOWNSTREAM_LOCAL_OTHERNAME_SAN",
  "DOWNSTREAM_TLS_SESSION_ID",
  "DOWNSTREAM_TLS_CIPHER",
  "DOWNSTREAM_TLS_GROUP",
  "DOWNSTREAM_PEER_ISSUER_SERIAL",
  "ENVOY_VERSION",
  "LISTENER_NAME",
  "CLUSTER_METADATA",
  "UPSTREAM_METADATA",
  "UPSTREAM_FILTER_STATE",
  "UPSTREAM_PEER_CERT_V_START",
  "UPSTREAM_PEER_CERT_V_END",
];

fn parse_command(
  command: &str,
  arg: &str,
  len: Option<usize>,
  commands: &Commands,
) -> Result<Piece, String> {
  use Syntax::*;
  // The formatters' parsers come first, so that they may take a built-in command.
  for module in &commands.modules {
    if let Some(provider) = module.parse(command, arg, len) {
      return Ok(Piece::Module(ModuleCommand(Arc::new(provider))));
    }
  }
  let header = |source, multi| -> Result<Piece, String> {
    verify(ParamsRequiredLength, command, arg, len)?;
    let (main, alternative) = header_pair(arg)?;
    Ok(Piece::Header {
      source,
      main,
      alternative,
      max_length: len,
      multi,
    })
  };
  let address = |which, part| -> Result<Piece, String> {
    match part {
      AddressPart::WithoutPort(_) => {
        verify(ParamsOptional, command, arg, len)?;
        Ok(Piece::Address(
          which,
          AddressPart::WithoutPort(arg.parse::<i32>().ok()),
        ))
      },
      _ => {
        verify(CommandOnly, command, arg, len)?;
        Ok(Piece::Address(which, part))
      },
    }
  };
  let only = |piece: Piece| -> Result<Piece, String> {
    verify(CommandOnly, command, arg, len)?;
    Ok(piece)
  };
  match command {
    "REQ" | "REQUEST_HEADER" | "STREAM_INFO_REQ" => header(Source::Request, false),
    "REQ_MULTI" | "REQUEST_HEADER_MULTI" => header(Source::Request, true),
    "RESP" | "RESPONSE_HEADER" => header(Source::Response, false),
    "RESP_MULTI" | "RESPONSE_HEADER_MULTI" => header(Source::Response, true),
    "TRAILER" | "RESPONSE_TRAILER" => header(Source::Trailers, false),
    "TRAILER_MULTI" | "RESPONSE_TRAILER_MULTI" => header(Source::Trailers, true),
    "LOCAL_REPLY_BODY" => only(Piece::LocalReplyBody),
    "REQUEST_HEADERS_BYTES" => only(Piece::HeadersBytes(Source::Request)),
    "RESPONSE_HEADERS_BYTES" => only(Piece::HeadersBytes(Source::Response)),
    "RESPONSE_TRAILERS_BYTES" => only(Piece::HeadersBytes(Source::Trailers)),
    "DYNAMIC_METADATA" => {
      verify(ParamsRequiredLength, command, arg, len)?;
      let mut parts = arg.split(':');
      Ok(Piece::Metadata {
        source: MetadataSource::Dynamic,
        namespace: parts.next().unwrap_or_default().to_string(),
        path: parts.map(str::to_string).collect(),
        max_length: len,
      })
    },
    // `ReqWithoutQueryCommandParser`, of a format that names its formatter.
    "REQ_WITHOUT_QUERY" if commands.req_without_query => {
      let (main, alternative) = header_pair(arg)?;
      Ok(Piece::ReqWithoutQuery {
        main,
        alternative,
        max_length: len,
      })
    },
    // `MetadataFormatterCommandParser`: whose metadata, then as `DYNAMIC_METADATA`.
    "METADATA" => {
      let mut parts = arg.split(':');
      let source = match parts.next().unwrap_or_default() {
        "DYNAMIC" => MetadataSource::Dynamic,
        "ROUTE" => MetadataSource::Route,
        "VIRTUAL_HOST" => MetadataSource::VirtualHost,
        kind @ ("CLUSTER" | "UPSTREAM_HOST" | "LISTENER" | "LISTENER_FILTER_CHAIN") => {
          return Err(format!("%METADATA({kind})% is not supported yet"))
        },
        kind => return Err(format!("{kind} is not supported type of metadata")),
      };
      Ok(Piece::Metadata {
        source,
        namespace: parts.next().unwrap_or_default().to_string(),
        path: parts.map(str::to_string).collect(),
        max_length: len,
      })
    },
    "FILTER_STATE" => {
      verify(ParamsOptionalLength, command, arg, len)?;
      let mut parts = arg.split(':');
      let key = parts.next().unwrap_or_default();
      let serialization = parts.next().unwrap_or_default();
      let field = parts.next().unwrap_or_default();
      if key.is_empty() {
        return Err("Invalid filter state configuration, key cannot be empty.".to_string());
      }
      let serialization = match serialization {
        "PLAIN" => FilterStateSerialization::Plain,
        "TYPED" | "" => FilterStateSerialization::Typed,
        "FIELD" => FilterStateSerialization::Field,
        _ => {
          return Err(
            "Invalid filter state serialize type, only support PLAIN/TYPED/FIELD.".to_string(),
          )
        },
      };
      if (serialization == FilterStateSerialization::Field) == field.is_empty() {
        return Err(
          "Invalid filter state serialize type, FIELD should be used with the field name."
            .to_string(),
        );
      }
      Ok(Piece::FilterState {
        key: key.to_string(),
        serialization,
        max_length: len,
      })
    },
    "QUERY_PARAM" => {
      verify(ParamsRequiredLength, command, arg, len)?;
      Ok(Piece::QueryParam {
        key: arg.to_string(),
        max_length: len,
      })
    },
    "PATH" => {
      verify(ParamsOptionalLength, command, arg, len)?;
      let mut parts = arg.split(':');
      let query = parts.next().unwrap_or("");
      let option = parts.next().unwrap_or("");
      let with_query = match query {
        "WQ" | "" => true,
        "NQ" => false,
        _ => {
          return Err(format!(
            "Invalid PATH option: '{query}', only 'WQ'/'NQ' are allowed"
          ))
        },
      };
      let option = match option {
        "ORIG" => PathOption::Original,
        "PATH" => PathOption::Path,
        "ORIG_OR_PATH" | "" => PathOption::OriginalOrPath,
        _ => {
          return Err(format!(
            "Invalid PATH option: '{option}', only 'ORIG'/'PATH'/'ORIG_OR_PATH' are allowed"
          ))
        },
      };
      Ok(Piece::Path {
        with_query,
        option,
        max_length: len,
      })
    },
    "PROTOCOL" => only(Piece::Protocol),
    "RESPONSE_CODE" => only(Piece::ResponseCode),
    "RESPONSE_CODE_DETAILS" => {
      verify(ParamsOptional, command, arg, len)?;
      Ok(Piece::ResponseCodeDetails {
        allow_whitespaces: arg == "ALLOW_WHITESPACES",
      })
    },
    "ROUTE_NAME" => only(Piece::RouteName),
    "VIRTUAL_CLUSTER_NAME" => only(Piece::VirtualClusterName),
    "CUSTOM_FLAGS" => only(Piece::CustomFlags),
    "UPSTREAM_CLUSTER" | "UPSTREAM_CLUSTER_RAW" => only(Piece::UpstreamCluster),
    "UPSTREAM_REQUEST_ATTEMPT_COUNT" => only(Piece::AttemptCount),
    "DOWNSTREAM_REMOTE_ADDRESS" => address(Address::Remote, AddressPart::WithPort),
    "DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT" => {
      address(Address::Remote, AddressPart::WithoutPort(None))
    },
    "DOWNSTREAM_REMOTE_PORT" => address(Address::Remote, AddressPart::Port),
    "DOWNSTREAM_DIRECT_REMOTE_ADDRESS" => address(Address::DirectRemote, AddressPart::WithPort),
    "DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT" => {
      address(Address::DirectRemote, AddressPart::WithoutPort(None))
    },
    "DOWNSTREAM_DIRECT_REMOTE_PORT" => address(Address::DirectRemote, AddressPart::Port),
    "DOWNSTREAM_DIRECT_LOCAL_ADDRESS" => address(Address::DirectLocal, AddressPart::WithPort),
    "DOWNSTREAM_DIRECT_LOCAL_ADDRESS_WITHOUT_PORT" => {
      address(Address::DirectLocal, AddressPart::WithoutPort(None))
    },
    "DOWNSTREAM_DIRECT_LOCAL_PORT" => address(Address::DirectLocal, AddressPart::Port),
    "DOWNSTREAM_LOCAL_ADDRESS" => address(Address::Local, AddressPart::WithPort),
    "DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT" => {
      address(Address::Local, AddressPart::WithoutPort(None))
    },
    "DOWNSTREAM_LOCAL_PORT" => address(Address::Local, AddressPart::Port),
    "UPSTREAM_HOST" => address(Address::UpstreamHost, AddressPart::WithPort),
    "UPSTREAM_REMOTE_ADDRESS" => address(Address::UpstreamRemote, AddressPart::WithPort),
    "UPSTREAM_REMOTE_ADDRESS_WITHOUT_PORT" => {
      address(Address::UpstreamRemote, AddressPart::WithoutPort(None))
    },
    "UPSTREAM_REMOTE_PORT" => address(Address::UpstreamRemote, AddressPart::Port),
    "UPSTREAM_LOCAL_ADDRESS" => address(Address::UpstreamLocal, AddressPart::WithPort),
    "UPSTREAM_LOCAL_ADDRESS_WITHOUT_PORT" => {
      address(Address::UpstreamLocal, AddressPart::WithoutPort(None))
    },
    "UPSTREAM_LOCAL_PORT" => address(Address::UpstreamLocal, AddressPart::Port),
    "UPSTREAM_HOST_NAME" => only(Piece::UpstreamHost(HostPart::Name)),
    "UPSTREAM_HOST_NAME_WITHOUT_PORT" => only(Piece::UpstreamHost(HostPart::NameWithoutPort)),
    "UPSTREAM_HOSTS_ATTEMPTED" => only(Piece::UpstreamHost(HostPart::Attempted)),
    "UPSTREAM_HOSTS_ATTEMPTED_WITHOUT_PORT" => {
      only(Piece::UpstreamHost(HostPart::AttemptedWithoutPort))
    },
    "UPSTREAM_HOST_NAMES_ATTEMPTED" => only(Piece::UpstreamHost(HostPart::NamesAttempted)),
    "UPSTREAM_HOST_NAMES_ATTEMPTED_WITHOUT_PORT" => {
      only(Piece::UpstreamHost(HostPart::NamesAttemptedWithoutPort))
    },
    "CONNECTION_ID" => only(Piece::ConnectionId),
    "DOWNSTREAM_PEER_URI_SAN" => only(Piece::Tls(TlsField::PeerUriSan)),
    "DOWNSTREAM_PEER_DNS_SAN" => only(Piece::Tls(TlsField::PeerDnsSan)),
    "DOWNSTREAM_LOCAL_URI_SAN" => only(Piece::Tls(TlsField::LocalUriSan)),
    "DOWNSTREAM_PEER_SUBJECT" => only(Piece::Tls(TlsField::PeerSubject)),
    "DOWNSTREAM_LOCAL_SUBJECT" => only(Piece::Tls(TlsField::LocalSubject)),
    "DOWNSTREAM_PEER_ISSUER" => only(Piece::Tls(TlsField::PeerIssuer)),
    "DOWNSTREAM_TLS_VERSION" => only(Piece::Tls(TlsField::Version)),
    "DOWNSTREAM_PEER_FINGERPRINT_256" => only(Piece::Tls(TlsField::PeerFingerprint256)),
    "DOWNSTREAM_PEER_CERT" => only(Piece::Tls(TlsField::PeerCert)),
    "DOWNSTREAM_PEER_CERT_CHAIN" => only(Piece::Tls(TlsField::PeerCertChain)),
    "DOWNSTREAM_PEER_FINGERPRINT_1" => only(Piece::Tls(TlsField::PeerFingerprint1)),
    "DOWNSTREAM_PEER_SERIAL" => only(Piece::Tls(TlsField::PeerSerial)),
    "DOWNSTREAM_PEER_CHAIN_FINGERPRINTS_256" => {
      only(Piece::Tls(TlsField::PeerChainFingerprints256))
    },
    "DOWNSTREAM_PEER_CHAIN_FINGERPRINTS_1" => only(Piece::Tls(TlsField::PeerChainFingerprints1)),
    "DOWNSTREAM_PEER_CHAIN_SERIALS" => only(Piece::Tls(TlsField::PeerChainSerials)),
    "DOWNSTREAM_PEER_IP_SAN" => only(Piece::Tls(TlsField::PeerIpSan)),
    "DOWNSTREAM_PEER_EMAIL_SAN" => only(Piece::Tls(TlsField::PeerEmailSan)),
    "DOWNSTREAM_PEER_OTHERNAME_SAN" => only(Piece::Tls(TlsField::PeerOthernameSan)),
    "DOWNSTREAM_PEER_CERT_V_START" | "DOWNSTREAM_PEER_CERT_V_END" => {
      verify(ParamsOptional, command, arg, len)?;
      Ok(Piece::PeerCertTime {
        format: TimeFormat::new(arg, false),
        end: command.ends_with("END"),
      })
    },
    "REQUESTED_SERVER_NAME" => {
      verify(ParamsOptional, command, arg, len)?;
      let (source, option) = arg.split_once(':').unwrap_or((arg, ""));
      let source = match source {
        "" | "SNI_ONLY" => SniSource::SniOnly,
        "SNI_FIRST" => SniSource::SniFirst,
        "HOST_FIRST" => SniSource::HostFirst,
        _ => {
          return Err(format!(
            "Invalid REQUESTED_SERVER_NAME option: '{source}', only \
             'SNI_ONLY'/'SNI_FIRST'/'HOST_FIRST' are allowed"
          ))
        },
      };
      let option = match option {
        "" | "ORIG_OR_HOST" => HostOption::OriginalOrHost,
        "HOST" => HostOption::Host,
        "ORIG" => HostOption::Original,
        _ => {
          return Err(format!(
            "Invalid REQUESTED_SERVER_NAME option: '{option}', only 'ORIG_OR_HOST'/'HOST'/'ORIG' \
             are allowed"
          ))
        },
      };
      Ok(Piece::RequestedServerName(source, option))
    },
    "FILTER_CHAIN_NAME" => only(Piece::FilterChainName),
    "HOSTNAME" => only(Piece::Hostname(hostname())),
    "UNIQUE_ID" => only(Piece::UniqueId),
    "STREAM_ID" => only(Piece::StreamId),
    "START_TIME" | "START_TIME_LOCAL" | "EMIT_TIME" | "EMIT_TIME_LOCAL" => {
      verify(ParamsOptional, command, arg, len)?;
      if has_newline_specifier(arg) {
        return Err("Invalid header configuration. Format string contains newline.".to_string());
      }
      let local = command.ends_with("_LOCAL");
      Ok(Piece::Time {
        format: TimeFormat::new(arg, local),
        local,
        emit: command.starts_with("EMIT"),
      })
    },
    "BYTES_RECEIVED" => only(Piece::BytesReceived),
    "BYTES_SENT" => only(Piece::BytesSent),
    "DURATION" => only(Piece::Duration),
    "REQUEST_DURATION" => only(Piece::SinceStart(Milestone::LastDownstreamRx)),
    "REQUEST_TX_DURATION" => only(Piece::SinceStart(Milestone::LastUpstreamTx)),
    "RESPONSE_DURATION" => only(Piece::SinceStart(Milestone::FirstUpstreamRx)),
    "RESPONSE_TX_DURATION" => only(Piece::ResponseTxDuration),
    "ROUTE_RESOLUTION_TIME_US" => only(Piece::RouteResolutionTime),
    "ROUTE_RESOLUTION_COUNT" => only(Piece::RouteResolutionCount),
    "UPSTREAM_CONNECTION_POOL_READY_DURATION" => only(Piece::ConnectionPoolReadyDuration),
    "DOWNSTREAM_DETECTED_CLOSE_TYPE" => only(Piece::DetectedCloseType { upstream: false }),
    "UPSTREAM_DETECTED_CLOSE_TYPE" => only(Piece::DetectedCloseType { upstream: true }),
    "DOWNSTREAM_LOCAL_CLOSE_REASON"
    | "DOWNSTREAM_TRANSPORT_FAILURE_REASON"
    | "UPSTREAM_LOCAL_CLOSE_REASON"
    | "ROUNDTRIP_DURATION" => only(Piece::Unset),
    "BYTES_RETRANSMITTED" | "PACKETS_RETRANSMITTED" => only(Piece::Retransmitted),
    "RESPONSE_FLAGS" => only(Piece::ResponseFlags { long: false }),
    "RESPONSE_FLAGS_LONG" => only(Piece::ResponseFlags { long: true }),
    "UPSTREAM_TRANSPORT_FAILURE_REASON" => only(Piece::UpstreamTransportFailureReason),
    "ACCESS_LOG_TYPE" => only(Piece::AccessLogType),
    "GRPC_STATUS" => {
      verify(ParamsOptional, command, arg, len)?;
      Ok(Piece::GrpcStatus(match arg {
        "" | "CAMEL_STRING" => GrpcStatusFormat::CamelString,
        "SNAKE_STRING" => GrpcStatusFormat::SnakeString,
        "NUMBER" => GrpcStatusFormat::Number,
        _ => {
          return Err(format!(
            "GrpcStatusFormatter only supports CAMEL_STRING, SNAKE_STRING or NUMBER. Got: {arg}"
          ))
        },
      }))
    },
    "GRPC_STATUS_NUMBER" => only(Piece::GrpcStatus(GrpcStatusFormat::Number)),
    "QUERY_PARAMS" => {
      verify(ParamsOptionalLength, command, arg, len)?;
      let decoded = match arg {
        "" | "ORIG" => false,
        "DECODED" => true,
        _ => {
          return Err(format!(
            "Invalid QUERY_PARAMS option: '{arg}', only 'ORIG'/'DECODED' are allowed"
          ))
        },
      };
      Ok(Piece::QueryParams {
        decoded,
        max_length: len,
      })
    },
    "COMMON_DURATION" => {
      verify(ParamsRequired, command, arg, len)?;
      let parts: Vec<&str> = arg.split(':').collect();
      if !(2 ..= 3).contains(&parts.len()) {
        return Err(format!("Invalid common duration configuration: {arg}."));
      }
      let precision = match parts.get(2).copied().unwrap_or("ms") {
        "ms" => Precision(1_000_000),
        "us" => Precision(1_000),
        "ns" => Precision(1),
        p => return Err(format!("Invalid common duration precision: {p}.")),
      };
      Ok(Piece::CommonDuration {
        begin: TimePoint::new(parts[0]),
        end: TimePoint::new(parts[1]),
        precision,
      })
    },
    "UPSTREAM_PROTOCOL" => only(Piece::UpstreamProtocol),
    "COALESCE" => {
      verify(ParamsRequiredLength, command, arg, len)?;
      coalesce(arg, len)
    },
    // The HCM never sets the stream's connection termination details.
    "CONNECTION_TERMINATION_DETAILS" => only(Piece::Nothing),
    // Without a tracer the active span is the null tracer's, whose IDs are empty.
    "TRACE_ID" => {
      crate::tracing::want_ids();
      only(Piece::TraceId)
    },
    "SPAN_ID" => {
      crate::tracing::want_ids();
      only(Piece::SpanId)
    },
    "ENVIRONMENT" => {
      verify(ParamsRequiredLength, command, arg, len)?;
      let value = std::env::var_os(arg).map_or(b"-".to_vec(), |v| {
        let mut v = v.into_encoded_bytes();
        v.truncate(len.unwrap_or(usize::MAX));
        v
      });
      Ok(Piece::Constant(value))
    },
    // `CELFormatterCommandParser`.
    "CEL" | "TYPED_CEL" => {
      let tree =
        crate::cel::parser::parse(arg).map_err(|e| format!("Not able to parse expression: {e}"))?;
      let program = crate::cel::Program::new(&tree, commands.cel.unwrap_or_default())
        .map_err(|e| format!("failed to create an expression: {e}"))?;
      Ok(Piece::Cel(CelPiece {
        text: arg.to_string(),
        program: std::sync::Arc::new(program),
        max_length: len,
        typed: command == "TYPED_CEL",
      }))
    },
    _ if UNSUPPORTED.contains(&command) => Err(format!("command %{command}% is not supported yet")),
    _ => Err(format!("Not supported field in StreamInfo: {command}")),
  }
}

/// `CoalesceFormatter::create`: the commands of a JSON configuration's `operators`.
fn coalesce(config: &str, max_length: Option<usize>) -> Result<Piece, String> {
  let json: serde_json::Value = serde_json::from_str(config)
    .map_err(|e| format!("COALESCE: failed to parse JSON configuration: {e}"))?;
  let Some(operators) = json.get("operators") else {
    return Err("COALESCE: JSON configuration must contain 'operators' array".to_string());
  };
  let Some(operators) = operators.as_array() else {
    return Err("COALESCE: 'operators' must be an array".to_string());
  };
  if operators.is_empty() {
    return Err("COALESCE: 'operators' array must not be empty".to_string());
  }
  let pieces = operators
    .iter()
    .enumerate()
    .map(|(i, entry)| {
      coalesced_operator(entry)
        .map_err(|e| format!("COALESCE: failed to parse operator at index {i}: {e}"))
    })
    .collect::<Result<_, _>>()?;
  Ok(Piece::Coalesce { pieces, max_length })
}

/// `CoalesceFormatter::parseOperatorEntry`: a command's name, or an object with its `command`, and
/// its `param` and `max_length` if it has them.
fn coalesced_operator(entry: &serde_json::Value) -> Result<Piece, String> {
  let (command, param, max_length) = match entry {
    serde_json::Value::String(command) => (command.as_str(), "", None),
    serde_json::Value::Object(o) => {
      let command = o
        .get("command")
        .and_then(serde_json::Value::as_str)
        .ok_or("operator object must have 'command' field")?;
      let param = match o.get("param") {
        None => "",
        Some(p) => p.as_str().ok_or("'param' field must be a string")?,
      };
      let max_length = match o.get("max_length") {
        None => None,
        Some(m) => {
          let m = m.as_i64().ok_or("'max_length' field must be an integer")?;
          if m <= 0 {
            return Err("'max_length' must be a positive integer".to_string());
          }
          Some(m as usize)
        },
      };
      (command, param, max_length)
    },
    _ => {
      return Err(
        "operator entry must be either a string (command name) or an object with 'command' field"
          .to_string(),
      )
    },
  };
  match parse_command(command, param, max_length, &Commands::default()) {
    Err(e) if e.starts_with("Not supported field in StreamInfo") => {
      Err(format!("unknown command: '{command}'"))
    },
    piece => piece,
  }
}

/// `SubstitutionFormatUtils::parseSubcommandHeaders`.
fn header_pair(arg: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
  let mut parts = arg.split('?');
  let main = parts.next().unwrap_or("").to_ascii_lowercase();
  let alternative = parts.next().unwrap_or("").to_ascii_lowercase();
  if parts.next().is_some() {
    return Err(format!(
      "More than 1 alternative header specified in token: {arg}"
    ));
  }
  if !header_name_is_valid(&main) || !header_name_is_valid(&alternative) {
    return Err(
      "Invalid header configuration. Format string contains invalid characters.".to_string(),
    );
  }
  Ok((main.into_bytes(), alternative.into_bytes()))
}

/// `HeaderUtility::headerNameIsValid`.
pub(crate) fn header_name_is_valid(name: &str) -> bool {
  let name = match name.strip_prefix(':') {
    Some("") => return false,
    Some(rest) => rest,
    None => name,
  };
  name
    .bytes()
    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

fn has_newline_specifier(format: &str) -> bool {
  static RE: OnceLock<Regex> = OnceLock::new();
  RE.get_or_init(|| Regex::new(r"%[-_0^#]*[1-9]*(E|O)?n").unwrap())
    .is_match(format)
}

fn hostname() -> Option<String> {
  let mut buf = [0u8; 256];
  // SAFETY: the buffer is valid for its length, and gethostname writes at most that many bytes.
  let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
  if rc != 0 {
    return None;
  }
  let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
  Some(String::from_utf8_lossy(&buf[.. end]).into_owned())
}

/// The commands whose `formatValueTo` gives a number.
fn is_number(p: &Piece) -> bool {
  matches!(
    p,
    Piece::HeadersBytes(_)
      | Piece::ResponseCode
      | Piece::AttemptCount
      | Piece::ConnectionId
      | Piece::Address(_, AddressPart::Port)
      | Piece::BytesReceived
      | Piece::BytesSent
      | Piece::Duration
      | Piece::SinceStart(_)
      | Piece::ResponseTxDuration
      | Piece::GrpcStatus(GrpcStatusFormat::Number)
      | Piece::CommonDuration { .. }
      | Piece::RouteResolutionTime
      | Piece::RouteResolutionCount
      | Piece::ConnectionPoolReadyDuration
      | Piece::Retransmitted
  )
}

fn truncate(v: &[u8], max_length: Option<usize>) -> &[u8] {
  &v[.. max_length.map_or(v.len(), |l| l.min(v.len()))]
}

fn headers<'a>(ctx: &Context<'a>, source: Source) -> Option<&'a HeaderMap> {
  match source {
    Source::Request => ctx.request_headers,
    Source::Response => ctx.response_headers,
    Source::Trailers => ctx.response_trailers,
  }
}

/// A string as protobuf's JSON printer writes it: quoted, with what it must escape escaped and
/// bytes that are not UTF-8 as spaces.
pub fn proto_json_string(bytes: &[u8]) -> String {
  use std::fmt::Write;
  let mut out = String::from("\"");
  for chunk in bytes.utf8_chunks() {
    for c in chunk.valid().chars() {
      let escaped = match c {
        '\n' => "\\n",
        '\r' => "\\r",
        '\t' => "\\t",
        '"' => "\\\"",
        '\u{c}' => "\\f",
        '\u{8}' => "\\b",
        '\\' => "\\\\",
        _ => "",
      };
      if !escaped.is_empty() {
        out.push_str(escaped);
        continue;
      }
      let u = u32::from(c);
      let unicode_escaped = matches!(
        u,
        0x3c
          | 0x3e
          | 0xfeff
          | 0xfff9
          | 0xfffa
          | 0xfffb
          | 0xad
          | 0x6dd
          | 0x70f
          | 0x17b4
          | 0x17b5
          | 0xe0001
      ) || [
        (0x0, 0x1f),
        (0x7f, 0x9f),
        (0x600, 0x603),
        (0x200b, 0x200f),
        (0x2028, 0x202e),
        (0x2060, 0x2064),
        (0x206a, 0x206f),
        (0x1d173, 0x1d17a),
        (0xe0020, 0xe007f),
      ]
      .iter()
      .any(|(lo, hi)| (*lo ..= *hi).contains(&u));
      if !unicode_escaped {
        out.push(c);
        continue;
      }
      let mut units = [0u16; 2];
      for unit in c.encode_utf16(&mut units) {
        let _ = write!(out, "\\u{unit:04x}");
      }
    }
    out.extend(std::iter::repeat_n(' ', chunk.invalid().len().min(1)));
  }
  out.push('"');
  out
}

/// `MetadataFormatter::formatMetadataValue`: the namespace as a struct, or the value at the path;
/// none for a null. With a maximum length, only strings are truncated.
fn metadata_value<'a>(
  metadata: &'a Metadata,
  namespace: &str,
  path: &[String],
  max_length: Option<usize>,
) -> Option<Cow<'a, Value>> {
  let v = if path.is_empty() {
    Cow::Owned(metadata::value(Kind::StructValue(
      metadata.filter_metadata.get(namespace)?.clone(),
    )))
  } else {
    let path: smallvec::SmallVec<[Step; 4]> = path
      .iter()
      .map(|k| Step::Key(Cow::Borrowed(k.as_str())))
      .collect();
    Cow::Borrowed(metadata::lookup(metadata, namespace, &path)?)
  };
  match &v.kind {
    None | Some(Kind::NullValue(_)) => None,
    Some(Kind::StringValue(s)) if max_length.is_some_and(|l| s.len() > l) => {
      let s = String::from_utf8_lossy(truncate(s.as_bytes(), max_length)).into_owned();
      Some(Cow::Owned(metadata::value(Kind::StringValue(s))))
    },
    _ => Some(v),
  }
}

/// The serialization of the object under `key`, or none for an object that has none.
fn filter_state_value(
  ctx: &Context,
  key: &str,
  serialization: &FilterStateSerialization,
) -> Option<Vec<u8>> {
  match serialization {
    FilterStateSerialization::Field => None,
    _ => ctx.info.filter_state?.serialized(key),
  }
}

/// The message of the stream's object under `key`, if it has one of its own.
fn filter_state_message<'a>(ctx: &Context<'a>, key: &str) -> Option<(&'a [u8], &'a Value)> {
  match ctx.info.filter_state?.get(key)? {
    Object::Message { json, value, .. } => Some((json, value)),
    _ => None,
  }
}

/// Whether the stream's object under `key` serializes to a `BoolValue`.
fn is_bool_filter_state(ctx: &Context, key: &str) -> bool {
  ctx
    .info
    .filter_state
    .and_then(|s| s.get(key))
    .is_some_and(|o| matches!(o, Object::Bool(_)))
}

/// `%FILTER_STATE%` in a typed format: a string, which only `PLAIN` truncates, or the boolean of
/// a `TYPED` boolean object.
fn typed_filter_state(
  ctx: &Context,
  key: &str,
  serialization: &FilterStateSerialization,
  max_length: Option<usize>,
) -> Option<Value> {
  let mut v = filter_state_value(ctx, key, serialization)?;
  match serialization {
    FilterStateSerialization::Plain => v.truncate(max_length.unwrap_or(usize::MAX)),
    _ if filter_state_message(ctx, key).is_some() => {
      return filter_state_message(ctx, key).map(|(_, value)| value.clone())
    },
    _ if is_bool_filter_state(ctx, key) => {
      return Some(metadata::value(Kind::BoolValue(v == b"true")))
    },
    _ => {},
  }
  Some(metadata::value(Kind::StringValue(
    String::from_utf8_lossy(&v).into_owned(),
  )))
}

/// What `formatValue` gives a piece in a typed format.
enum Typed<'a> {
  /// A number, as its text.
  Number(Cow<'a, [u8]>),
  Str(Cow<'a, [u8]>),
  Value(Value),
}

/// `formatValue`: the piece's value with its type, if it has one.
fn typed<'a>(p: &'a Piece, ctx: &Context<'a>) -> Option<Typed<'a>> {
  match p {
    Piece::FilterState {
      key,
      serialization,
      max_length,
    } => typed_filter_state(ctx, key, serialization, *max_length).map(Typed::Value),
    Piece::Metadata {
      source,
      namespace,
      path,
      max_length,
    } => metadata_value(source.of(ctx.info)?, namespace, path, *max_length)
      .map(|v| Typed::Value(v.into_owned())),
    Piece::Cel(cel) if cel.typed => {
      let value = cel.program.evaluate(ctx);
      let mut value = crate::cel::export::export(&value, ctx)?;
      match &mut value.kind {
        // A value that is null is no value.
        None | Some(Kind::NullValue(_)) => return None,
        Some(Kind::StringValue(s)) => {
          if let Some(l) = cel.max_length.filter(|l| *l < s.len()) {
            s.truncate(s.floor_char_boundary(l));
          }
        },
        _ => {},
      }
      Some(Typed::Value(value))
    },
    Piece::Coalesce { pieces, max_length } => pieces.iter().find_map(|p| match typed(p, ctx)? {
      Typed::Value(Value {
        kind: None | Some(Kind::NullValue(_)),
        ..
      }) => None,
      Typed::Value(Value {
        kind: Some(Kind::StringValue(mut s)),
        ..
      }) => {
        if let Some(l) = max_length.filter(|l| *l < s.len()) {
          s.truncate(s.floor_char_boundary(l));
        }
        Some(Typed::Value(metadata::value(Kind::StringValue(s))))
      },
      Typed::Str(s) => Some(Typed::Str(Cow::Owned(truncate(&s, *max_length).to_vec()))),
      t => Some(t),
    }),
    _ => {
      let v = value(p, ctx)?.into_cow();
      Some(
        if is_number(p) {
          Typed::Number(v)
        } else {
          Typed::Str(v)
        },
      )
    },
  }
}

/// The most bytes of a number or an address as text: an IPv6 address with a zone and a port.
const MOST_ADDRESS_TEXT: usize = 64;

/// A piece's value: bytes, or a number or an address, which a line takes without a string of its
/// own.
enum Val<'a> {
  Bytes(Cow<'a, [u8]>),
  Number(u64),
  Socket(SocketAddr),
  Ip(IpAddr),
}

impl<'a> Val<'a> {
  /// Puts the value at the end of `out`, as `Display` writes a number or an address.
  fn write_to(&self, out: &mut Vec<u8>) {
    use std::io::Write;
    match self {
      Val::Bytes(b) => out.extend_from_slice(b),
      Val::Number(n) => push_number(out, *n),
      Val::Socket(SocketAddr::V4(a)) => {
        push_ipv4(out, a.ip());
        out.push(b':');
        push_number(out, u64::from(a.port()));
      },
      Val::Ip(IpAddr::V4(ip)) => push_ipv4(out, ip),
      Val::Socket(a) => {
        let _ = write!(out, "{a}");
      },
      Val::Ip(ip) => {
        let _ = write!(out, "{ip}");
      },
    }
  }

  /// Gives the value to `sink` as it is.
  fn put(self, sink: &mut impl Sink<'a>) -> Option<()> {
    match self {
      Val::Bytes(b) => sink.bytes(b),
      Val::Number(n) => sink.number(n),
      Val::Socket(a) => sink.socket(a),
      Val::Ip(ip) => sink.ip(ip),
    }
  }

  fn into_cow(self) -> Cow<'a, [u8]> {
    match self {
      Val::Bytes(b) => b,
      v => {
        let mut out = Vec::new();
        v.write_to(&mut out);
        Cow::Owned(out)
      },
    }
  }
}

/// Where [`put`] puts a piece's value. Each method gives `Some`, for the piece has a value.
trait Sink<'a> {
  fn bytes(&mut self, b: Cow<'a, [u8]>) -> Option<()>;
  fn number(&mut self, n: u64) -> Option<()>;
  fn socket(&mut self, a: SocketAddr) -> Option<()>;
  fn ip(&mut self, ip: IpAddr) -> Option<()>;

  /// The text of a number or an address, cut at `max_length` bytes.
  fn cut(&mut self, v: Val<'a>, max_length: Option<usize>) -> Option<()> {
    let mut v = v.into_cow().into_owned();
    v.truncate(truncate(&v, max_length).len());
    self.bytes(Cow::Owned(v))
  }
}

/// A line, which takes each value as it is put rather than as a [`Val`] of its own.
impl<'a> Sink<'a> for Vec<u8> {
  fn bytes(&mut self, b: Cow<'a, [u8]>) -> Option<()> {
    crate::append::append(self, &b);
    Some(())
  }

  fn number(&mut self, n: u64) -> Option<()> {
    push_number(self, n);
    Some(())
  }

  fn socket(&mut self, a: SocketAddr) -> Option<()> {
    Val::Socket(a).write_to(self);
    Some(())
  }

  fn ip(&mut self, ip: IpAddr) -> Option<()> {
    Val::Ip(ip).write_to(self);
    Some(())
  }

  /// Written where it goes and cut there, without a string of its own.
  fn cut(&mut self, v: Val<'a>, max_length: Option<usize>) -> Option<()> {
    let start = self.len();
    v.write_to(self);
    let cut = truncate(&self[start ..], max_length).len();
    self.truncate(start + cut);
    Some(())
  }
}

impl<'a> Sink<'a> for Option<Val<'a>> {
  fn bytes(&mut self, b: Cow<'a, [u8]>) -> Option<()> {
    *self = Some(Val::Bytes(b));
    Some(())
  }

  fn number(&mut self, n: u64) -> Option<()> {
    *self = Some(Val::Number(n));
    Some(())
  }

  fn socket(&mut self, a: SocketAddr) -> Option<()> {
    *self = Some(Val::Socket(a));
    Some(())
  }

  fn ip(&mut self, ip: IpAddr) -> Option<()> {
    *self = Some(Val::Ip(ip));
    Some(())
  }
}

/// Puts `n` in decimal at the end of `out`.
fn push_number(out: &mut Vec<u8>, mut n: u64) {
  let mut digits = [0u8; 20];
  let mut at = digits.len();
  loop {
    at -= 1;
    digits[at] = b'0' + (n % 10) as u8;
    n /= 10;
    if n == 0 {
      break;
    }
  }
  crate::append::append(out, &digits[at ..]);
}

fn push_ipv4(out: &mut Vec<u8>, ip: &std::net::Ipv4Addr) {
  for (i, octet) in ip.octets().into_iter().enumerate() {
    if i > 0 {
      out.push(b'.');
    }
    push_number(out, u64::from(octet));
  }
}

fn value<'a>(p: &'a Piece, ctx: &Context<'a>) -> Option<Val<'a>> {
  let mut v = None;
  put(p, ctx, &mut v)?;
  v
}

/// Puts a piece's value in `sink`, if it has one.
fn put<'a>(p: &'a Piece, ctx: &Context<'a>, sink: &mut impl Sink<'a>) -> Option<()> {
  let info = &ctx.info;
  let owned = |s: String| Some(Cow::Owned(s.into_bytes()));
  let bytes: Option<Cow<'a, [u8]>> = match p {
    Piece::Metadata {
      source,
      namespace,
      path,
      max_length,
    } => {
      let v = metadata_value(source.of(info)?, namespace, path, *max_length)?;
      // A string is no longer than the maximum length already.
      if let Cow::Borrowed(Value {
        kind: Some(Kind::StringValue(s)),
        ..
      }) = v
      {
        return sink.bytes(Cow::Borrowed(s.as_bytes()));
      }
      let mut out = Vec::new();
      match &v.kind {
        Some(Kind::StringValue(s)) => out.extend_from_slice(s.as_bytes()),
        _ => json::value_json(&v, &mut out),
      }
      out.truncate(max_length.unwrap_or(usize::MAX));
      Some(Cow::Owned(out))
    },
    Piece::FilterState {
      key,
      serialization,
      max_length,
    } => {
      let v = filter_state_value(ctx, key, serialization)?;
      let mut out = match (serialization, filter_state_message(ctx, key)) {
        (FilterStateSerialization::Typed, Some((json, _))) => json.to_vec(),
        (FilterStateSerialization::Typed, None) if !is_bool_filter_state(ctx, key) => {
          proto_json_string(&v).into_bytes()
        },
        _ => v,
      };
      out.truncate(max_length.unwrap_or(usize::MAX));
      Some(Cow::Owned(out))
    },
    Piece::Literal(s) | Piece::Constant(s) => Some(Cow::Borrowed(s)),
    Piece::Cel(cel) => {
      let mut out = crate::cel::export::print(&cel.program.evaluate(ctx))?;
      out.truncate(cel.max_length.unwrap_or(usize::MAX));
      Some(Cow::Owned(out))
    },
    Piece::Header {
      source,
      main,
      alternative,
      max_length,
      multi,
    } => {
      let map = headers(ctx, *source)?;
      let name = if map.contains(main) {
        main
      } else if !alternative.is_empty() && map.contains(alternative) {
        alternative
      } else {
        return None;
      };
      if *multi {
        let joined = map.get_all(name).join(&b","[..]);
        Some(Cow::Owned(truncate(&joined, *max_length).to_vec()))
      } else {
        Some(Cow::Borrowed(truncate(map.get(name)?, *max_length)))
      }
    },
    Piece::ReqWithoutQuery {
      main,
      alternative,
      max_length,
    } => {
      let map = ctx.request_headers?;
      let value = match map.get(main) {
        Some(value) => value,
        None if !alternative.is_empty() => map.get(alternative)?,
        None => return None,
      };
      let path = value.split(|b| *b == b'?').next().unwrap_or_default();
      Some(Cow::Borrowed(truncate(path, *max_length)))
    },
    Piece::HeadersBytes(source) => {
      let size: usize =
        headers(ctx, *source).map_or(0, |m| m.iter().map(|(k, v)| k.len() + v.len()).sum());
      return sink.number(size as u64);
    },
    Piece::LocalReplyBody => Some(Cow::Borrowed(ctx.local_reply_body)),
    Piece::TraceId => ctx
      .info
      .trace_ids
      .filter(|ids| !ids.trace.is_empty())
      .map(|ids| Cow::Borrowed(ids.trace.as_bytes())),
    Piece::SpanId => ctx
      .info
      .trace_ids
      .filter(|ids| !ids.span.is_empty())
      .map(|ids| Cow::Borrowed(ids.span.as_bytes())),
    Piece::QueryParam { key, max_length } => {
      let path = ctx.request_headers?.get(b":path")?;
      let (_, v) = crate::router::matcher::query_params(path)
        .into_iter()
        .find(|(k, _)| percent_decode(k.as_bytes()) == key.as_bytes())?;
      Some(Cow::Owned(
        truncate(&percent_decode(v.as_bytes()), *max_length).to_vec(),
      ))
    },
    Piece::Path {
      with_query,
      option,
      max_length,
    } => {
      let h = ctx.request_headers?;
      let original = h.get(b"x-envoy-original-path").unwrap_or_default();
      let path = h.get(b":path").unwrap_or_default();
      let mut v = match option {
        PathOption::OriginalOrPath if original.is_empty() => path,
        PathOption::OriginalOrPath | PathOption::Original => original,
        PathOption::Path => path,
      };
      if v.is_empty() {
        return None;
      }
      if !with_query {
        if let Some(i) = v.iter().position(|&c| c == b'?') {
          v = &v[.. i];
        }
      }
      Some(Cow::Borrowed(truncate(v, *max_length)))
    },
    Piece::Protocol if info.no_protocol => None,
    Piece::Protocol => Some(Cow::Borrowed(info.protocol().as_bytes())),
    Piece::ResponseCode => return sink.number(u64::from(info.response_code.unwrap_or(0))),
    Piece::ResponseCodeDetails { allow_whitespaces } => {
      let d = info.response_code_details?;
      if *allow_whitespaces || !d.bytes().any(|c| c.is_ascii_whitespace() || c == 0x0b) {
        return sink.bytes(Cow::Borrowed(d.as_bytes()));
      }
      Some(Cow::Owned(
        d.bytes()
          .map(|c| {
            if c.is_ascii_whitespace() || c == 0x0b {
              b'_'
            } else {
              c
            }
          })
          .collect(),
      ))
    },
    Piece::CustomFlags => Some(Cow::Borrowed(info.custom_flags.as_bytes())),
    Piece::RouteName => info
      .route_name
      .filter(|n| !n.is_empty())
      .map(|n| Cow::Borrowed(n.as_bytes())),
    Piece::VirtualClusterName => info
      .virtual_cluster_name
      .map(|n| Cow::Borrowed(n.as_bytes())),
    Piece::UpstreamCluster => info
      .cluster
      .filter(|c| !c.is_empty())
      .map(|c| Cow::Borrowed(c.as_bytes())),
    Piece::AttemptCount => return sink.number(u64::from(info.attempt_count.unwrap_or(0))),
    Piece::Address(which, part) => {
      let a = match which {
        Address::Remote => info.remote,
        Address::DirectRemote => info.direct_remote,
        Address::DirectLocal => info.direct_local,
        Address::Local => info.local,
        Address::UpstreamHost => {
          let host = info.upstream_host?;
          match host.socket_address() {
            Some(a) => Some(a),
            // An address that is not an IP one, such as a pipe, has no port.
            None if *part == AddressPart::WithPort => {
              return sink.bytes(Cow::Borrowed(host.address.as_bytes()))
            },
            None => None,
          }
        },
        // The connection's peer, which is the host's address.
        Address::UpstreamRemote => info
          .upstream_host
          .filter(|_| info.upstream_ready)
          .and_then(UpstreamHost::socket_address),
        Address::UpstreamLocal => info.upstream_local,
      }?;
      return match part {
        AddressPart::WithPort => sink.socket(a),
        AddressPart::WithoutPort(None) => sink.ip(a.ip()),
        AddressPart::WithoutPort(Some(len)) => {
          sink.bytes(Cow::Owned(masked(a.ip(), *len).into_bytes()))
        },
        AddressPart::Port => sink.number(u64::from(a.port())),
      };
    },
    Piece::UpstreamHost(part) => {
      let host = info.upstream_host?;
      // The router records a host as attempted once the try has a connection to it.
      let attempted = info.upstream_ready;
      let name = match part {
        HostPart::Name => host.name(),
        HostPart::NameWithoutPort => strip_port(host.name()),
        HostPart::Attempted if attempted => &host.address,
        HostPart::AttemptedWithoutPort if attempted => match host.socket_address() {
          Some(a) => return sink.ip(a.ip()),
          None => &host.address,
        },
        HostPart::NamesAttempted if attempted => host.name(),
        HostPart::NamesAttemptedWithoutPort if attempted => strip_port(host.name()),
        _ => return None,
      };
      (!name.is_empty()).then_some(Cow::Borrowed(name.as_bytes()))
    },
    Piece::ConnectionId => return sink.number(info.connection_id),
    Piece::Tls(field) => {
      let c = info.certificates?;
      let value = match field {
        TlsField::PeerUriSan => c.peer_uri_sans.join(","),
        TlsField::PeerDnsSan => c.peer_dns_sans.join(","),
        TlsField::LocalUriSan => c.local_uri_sans.join(","),
        TlsField::PeerSubject => c.peer_subject.clone(),
        TlsField::LocalSubject => c.local_subject.clone(),
        TlsField::PeerIssuer => c.peer_issuer.clone(),
        TlsField::Version => c.tls_version.clone(),
        TlsField::PeerFingerprint256 => c.peer_digest.clone(),
        TlsField::PeerCert => url_encode(&c.peer_certificate),
        TlsField::PeerCertChain => c.peer_chain.iter().map(url_encode).collect(),
        TlsField::PeerFingerprint1 => c.peer_certificate_details()?.sha1.clone(),
        TlsField::PeerSerial => c.peer_certificate_details()?.serial.clone(),
        TlsField::PeerChainFingerprints256 => join(c.peer_details(), |d| &d.sha256),
        TlsField::PeerChainFingerprints1 => join(c.peer_details(), |d| &d.sha1),
        TlsField::PeerChainSerials => join(c.peer_details(), |d| &d.serial),
        TlsField::PeerIpSan => c.peer_certificate_details()?.ip_sans.join(","),
        TlsField::PeerEmailSan => c.peer_certificate_details()?.email_sans.join(","),
        TlsField::PeerOthernameSan => c.peer_certificate_details()?.othername_sans.join(","),
      };
      (!value.is_empty()).then(|| Cow::Owned(value.into_bytes()))
    },
    Piece::FilterChainName => {
      let name = info.filter_chain_name;
      (!name.is_empty()).then_some(Cow::Borrowed(name.as_bytes()))
    },
    Piece::RequestedServerName(source, option) => {
      let sni = || {
        let sni = info.requested_server_name;
        if sni.is_empty() {
          return None;
        }
        let valid = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_');
        if sni.bytes().all(valid) {
          return Some(Cow::Borrowed(sni.as_bytes()));
        }
        let mut v = b"invalid:".to_vec();
        v.extend(sni.bytes().map(|c| if valid(c) { c } else { b'_' }));
        Some(Cow::Owned(v))
      };
      // The host as the request has it, unchecked; an empty one is a value too.
      let host = || {
        if !info.request_headers_set {
          return None;
        }
        let h = ctx.request_headers?;
        let original = || h.get(b"x-envoy-original-host");
        let host = match option {
          HostOption::Host => h.get(b":authority"),
          HostOption::Original => original(),
          HostOption::OriginalOrHost => original().or_else(|| h.get(b":authority")),
        };
        host.map(Cow::Borrowed)
      };
      match source {
        SniSource::SniOnly => sni(),
        SniSource::SniFirst => sni().or_else(host),
        SniSource::HostFirst => host().or_else(sni),
      }
    },
    Piece::Hostname(h) => h.as_ref().map(|h| Cow::Borrowed(h.as_bytes())),
    Piece::UniqueId => owned(uuid::Uuid::new_v4().to_string()),
    Piece::StreamId => {
      let id = ctx.request_headers?.get(b"x-request-id")?;
      (!id.is_empty()).then_some(Cow::Borrowed(id))
    },
    Piece::Time {
      format,
      local,
      emit,
    } => {
      let ms = if *emit { info.now_ms } else { info.start_ms };
      owned(format.format(ms, *local))
    },
    Piece::PeerCertTime { format, end } => {
      let d = info.certificates?.peer_certificate_details()?;
      let seconds = if *end { d.not_after } else { d.not_before }?;
      owned(format.format(u64::try_from(seconds).ok()? * 1000, false))
    },
    Piece::BytesReceived => return sink.number(info.bytes_received),
    Piece::BytesSent => return sink.number(info.bytes_sent),
    Piece::Duration => return sink.number(info.duration_ms()),
    Piece::SinceStart(m) => {
      let t = &info.timing;
      let at = match m {
        Milestone::LastDownstreamRx => t.last_downstream_rx,
        Milestone::LastUpstreamTx => t.last_upstream_tx,
        Milestone::FirstUpstreamRx => t.first_upstream_rx,
      };
      return sink.number(t.since_start(at)?);
    },
    Piece::ResponseTxDuration => {
      let t = &info.timing;
      let (Some(from), Some(to)) = (t.first_upstream_rx, t.last_downstream_tx) else {
        return None;
      };
      return sink.number(to.saturating_sub(from) / 1_000_000);
    },
    Piece::ResponseFlags { long } => match info.response_flags {
      Some(flags) if !flags.is_empty() => owned(flags.format(*long)),
      _ => Some(Cow::Borrowed(&b"-"[..])),
    },
    Piece::UpstreamTransportFailureReason => {
      let reason = info
        .upstream_transport_failure_reason
        .filter(|r| !r.is_empty())?;
      owned(reason.replace(' ', "_"))
    },
    Piece::AccessLogType => Some(Cow::Borrowed(info.log_type.as_str_name().as_bytes())),
    Piece::Module(ModuleCommand(provider)) => provider.format(ctx).map(Cow::Owned),
    Piece::GrpcStatus(format) => {
      let status = grpc_status(ctx)?;
      let name = match format {
        GrpcStatusFormat::CamelString => GRPC_STATUS_NAMES.get(status as usize).map(|n| n.0),
        GrpcStatusFormat::SnakeString => GRPC_STATUS_NAMES.get(status as usize).map(|n| n.1),
        GrpcStatusFormat::Number => None,
      };
      match (name, u64::try_from(status)) {
        (Some(n), _) => Some(Cow::Borrowed(n.as_bytes())),
        (None, Ok(n)) => return sink.number(n),
        (None, Err(_)) => owned(status.to_string()),
      }
    },
    Piece::QueryParams {
      decoded,
      max_length,
    } => {
      let path = ctx.request_headers?.get(b":path").unwrap_or_default();
      let i = path.iter().position(|&c| c == b'?')?;
      let query = &path[i + 1 ..];
      if *decoded {
        let mut v = url_decode_query_parameter(query);
        v.truncate(max_length.unwrap_or(usize::MAX));
        Some(Cow::Owned(v))
      } else {
        Some(Cow::Borrowed(truncate(query, *max_length)))
      }
    },
    Piece::CommonDuration {
      begin,
      end,
      precision,
    } => {
      let (begin, end) = (begin.at(&info.timing)?, end.at(&info.timing)?);
      return sink.number(end.checked_sub(begin)? / precision.0);
    },
    Piece::UpstreamProtocol if !info.upstream_ready || info.upstream_tcp => None,
    Piece::UpstreamProtocol if info.upstream_http2 => Some(Cow::Borrowed(b"HTTP/2")),
    Piece::UpstreamProtocol => Some(Cow::Borrowed(b"HTTP/1.1")),
    Piece::RouteResolutionTime if info.route_resolutions == 0 => None,
    Piece::RouteResolutionTime => return sink.number(info.route_resolution_ns / 1_000),
    Piece::RouteResolutionCount => return sink.number(u64::from(info.route_resolutions)),
    Piece::DetectedCloseType { upstream: true } if !info.upstream_info => None,
    Piece::DetectedCloseType { .. } => Some(Cow::Borrowed(b"Normal")),
    Piece::Unset => None,
    Piece::Retransmitted => Some(Cow::Borrowed(b"0")),
    Piece::ConnectionPoolReadyDuration => {
      return sink.number(info.timing.connection_pool_callback_latency? / 1_000_000);
    },
    Piece::Coalesce { pieces, max_length } => {
      for p in pieces {
        let v = match value(p, ctx) {
          None => continue,
          // A number or an address, never empty, goes as it is unless the limit may cut it.
          Some(v @ (Val::Number(_) | Val::Socket(_) | Val::Ip(_)))
            if max_length.is_none_or(|l| l >= MOST_ADDRESS_TEXT) =>
          {
            return v.put(sink);
          },
          Some(v @ (Val::Number(_) | Val::Socket(_) | Val::Ip(_))) => {
            return sink.cut(v, *max_length);
          },
          Some(v) => v.into_cow(),
        };
        return sink.bytes(match v {
          Cow::Borrowed(v) => Cow::Borrowed(truncate(v, *max_length)),
          Cow::Owned(mut v) => {
            v.truncate(truncate(&v, *max_length).len());
            Cow::Owned(v)
          },
        });
      }
      None
    },
    Piece::Nothing => None,
  };
  sink.bytes(bytes?)
}

/// `Grpc::Utility::grpcStatusToString` and `absl::StatusCodeToString` of each well known status.
const GRPC_STATUS_NAMES: [(&str, &str); 17] = [
  ("OK", "OK"),
  ("Canceled", "CANCELLED"),
  ("Unknown", "UNKNOWN"),
  ("InvalidArgument", "INVALID_ARGUMENT"),
  ("DeadlineExceeded", "DEADLINE_EXCEEDED"),
  ("NotFound", "NOT_FOUND"),
  ("AlreadyExists", "ALREADY_EXISTS"),
  ("PermissionDenied", "PERMISSION_DENIED"),
  ("ResourceExhausted", "RESOURCE_EXHAUSTED"),
  ("FailedPrecondition", "FAILED_PRECONDITION"),
  ("Aborted", "ABORTED"),
  ("OutOfRange", "OUT_OF_RANGE"),
  ("Unimplemented", "UNIMPLEMENTED"),
  ("Internal", "INTERNAL"),
  ("Unavailable", "UNAVAILABLE"),
  ("DataLoss", "DATA_LOSS"),
  ("Unauthenticated", "UNAUTHENTICATED"),
];

/// `GrpcStatusFormatter::getGrpcStatus`: for a gRPC request, the `grpc-status` of the trailers,
/// else of the headers, else the response code's, with statuses beyond the known ones allowed.
fn grpc_status(ctx: &Context) -> Option<i64> {
  if !ctx
    .request_headers
    .is_some_and(crate::router::is_grpc_request)
  {
    return None;
  }
  let of = |h: Option<&HeaderMap>| -> Option<i64> {
    let v = h?.get(b"grpc-status").filter(|v| !v.is_empty())?;
    // `InvalidCode`, for a value that is not a number.
    Some(
      std::str::from_utf8(v)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(-1, |s| s as i64),
    )
  };
  of(ctx.response_trailers)
    .or_else(|| of(ctx.response_headers))
    .or_else(|| {
      let code = ctx.info.response_code?;
      Some(i64::from(crate::filter_chain::http_to_grpc_status(code)))
    })
}

/// `Http::Utility::PercentEncoding::urlDecodeQueryParameter`: decodes only the characters a URL
/// may carry as they are, and drops a `%` that no hex digits follow.
fn url_decode_query_parameter(s: &[u8]) -> Vec<u8> {
  let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
  let decodable = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'()*+,-./:;=?@[]_`~".contains(&c);
  let mut out = Vec::with_capacity(s.len());
  let mut i = 0;
  while i < s.len() {
    if s[i] == b'%' && i + 2 < s.len() {
      if let (Some(hi), Some(lo)) = (hex(s[i + 1]), hex(s[i + 2])) {
        let c = hi * 16 + lo;
        if decodable(c) {
          out.push(c);
        } else {
          out.extend_from_slice(&s[i .. i + 3]);
        }
        i += 2;
      }
    } else {
      out.push(s[i]);
    }
    i += 1;
  }
  out
}

/// `Http::Utility::PercentEncoding::decode`.
pub(crate) fn percent_decode(s: &[u8]) -> Vec<u8> {
  let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
  let mut out = Vec::with_capacity(s.len());
  let mut i = 0;
  while i < s.len() {
    if s[i] == b'%' && i + 2 < s.len() {
      if let (Some(hi), Some(lo)) = (hex(s[i + 1]), hex(s[i + 2])) {
        out.push(hi * 16 + lo);
        i += 3;
        continue;
      }
    }
    out.push(s[i]);
    i += 1;
  }
  out
}

/// `CidrRange::asString` of the address masked to `len` bits.
/// `HeaderUtility::stripPortFromHost`.
fn strip_port(host: &str) -> &str {
  match host.rfind(':') {
    Some(i) if host.rfind(']').is_none_or(|v6_end| v6_end < i) => &host[.. i],
    _ => host,
  }
}

fn masked(ip: IpAddr, len: i32) -> String {
  match ip {
    IpAddr::V4(v4) => {
      let Ok(len @ 0 ..= 32) = u32::try_from(len) else {
        return String::new();
      };
      let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
      format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(v4) & mask))
    },
    IpAddr::V6(v6) => {
      let Ok(len @ 0 ..= 128) = u32::try_from(len) else {
        return String::new();
      };
      let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
      format!("{}/{len}", std::net::Ipv6Addr::from(u128::from(v6) & mask))
    },
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subsecond {
  /// `%f`, `%3f` and `%*f`.
  Envoy,
  /// `%E3S` and `%E*S`: the dot and digits after the seconds.
  AbslS,
  /// `%E3f` and `%E*f`.
  AbslF,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TimeSpec {
  Strftime(String),
  Seconds,
  /// Digits of the subseconds; a width of 0 keeps the significant ones.
  Subseconds(Subsecond, u8),
}

/// A value of each certificate of a chain, joined with commas.
fn join(
  chain: &[crate::x509::Certificate],
  value: impl Fn(&crate::x509::Certificate) -> &String,
) -> String {
  chain
    .iter()
    .map(|c| value(c).as_str())
    .collect::<Vec<_>>()
    .join(",")
}

/// Envoy's `DateFormatter`: `strftime` with Envoy's `%s` and subsecond specifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeFormat(Vec<TimeSpec>);

impl TimeFormat {
  fn new(format: &str, local: bool) -> Self {
    if format.is_empty() {
      return Self::parse(
        if local {
          "%Y-%m-%dT%H:%M:%E3S%z"
        } else {
          "%Y-%m-%dT%H:%M:%E3SZ"
        },
      );
    }
    Self::parse(format)
  }

  fn parse(format: &str) -> Self {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"%[1-9*]?f|%s|%E[1-9*][Sf]").unwrap());
    let mut specs = Vec::new();
    let mut rest = format;
    while let Some(m) = re.find(rest) {
      let mut prefix = rest[.. m.start()].to_string();
      let s = m.as_str().as_bytes();
      let width = |c: u8| if c == b'*' { 0 } else { c - b'0' };
      let spec = match s.len() {
        2 if s[1] == b's' => TimeSpec::Seconds,
        2 => TimeSpec::Subseconds(Subsecond::Envoy, 9),
        3 => TimeSpec::Subseconds(Subsecond::Envoy, width(s[1])),
        _ if s[3] == b'S' => {
          prefix.push_str("%S");
          TimeSpec::Subseconds(Subsecond::AbslS, width(s[2]))
        },
        _ => TimeSpec::Subseconds(Subsecond::AbslF, width(s[2])),
      };
      if !prefix.is_empty() {
        specs.push(TimeSpec::Strftime(prefix));
      }
      specs.push(spec);
      rest = &rest[m.end() ..];
    }
    if !rest.is_empty() {
      specs.push(TimeSpec::Strftime(rest.to_string()));
    }
    Self(specs)
  }

  fn format(&self, ms: u64, local: bool) -> String {
    let secs = ms / 1000;
    let nanos = format!("{:09}", (ms % 1000) * 1_000_000);
    let mut out = String::new();
    for spec in &self.0 {
      match spec {
        TimeSpec::Strftime(f) => out.push_str(&strftime(f, secs, local)),
        TimeSpec::Seconds => out.push_str(&secs.to_string()),
        TimeSpec::Subseconds(kind, width) => {
          let width = match *width {
            0 => nanos.trim_end_matches('0').len(),
            w => usize::from(w),
          };
          if *kind == Subsecond::AbslS {
            if width > 0 {
              out.push('.');
              out.push_str(&nanos[.. width]);
            }
          } else {
            out.push_str(&nanos[.. width.max(1)]);
          }
        },
      }
    }
    out
  }
}

/// `absl::FormatTime` of a format without subsecond specifiers.
fn strftime(format: &str, secs: u64, local: bool) -> String {
  if !format.contains('%') {
    return format.to_string();
  }
  let Ok(t) = libc::time_t::try_from(secs) else {
    return String::new();
  };
  // SAFETY: tm is plain data that gmtime_r and localtime_r fill in.
  let mut tm: libc::tm = unsafe { std::mem::zeroed() };
  // SAFETY: both pointers are valid for the call.
  unsafe {
    if local {
      libc::localtime_r(&t, &mut tm);
    } else {
      libc::gmtime_r(&t, &mut tm);
    }
  }
  let offset = if local { tm.tm_gmtoff } else { 0 };
  let sign = if offset < 0 { '-' } else { '+' };
  let format = format
    .replace(
      "%Ez",
      &format!(
        "{sign}{:02}:{:02}",
        offset.abs() / 3600,
        offset.abs() / 60 % 60
      ),
    )
    .replace("%E4Y", &format!("{:04}", i64::from(tm.tm_year) + 1900));
  let format = if local {
    format
  } else {
    format.replace("%Z", "UTC")
  };
  let Ok(c) = std::ffi::CString::new(format) else {
    return String::new();
  };
  let mut buf = vec![0u8; 256];
  loop {
    // SAFETY: the buffer is valid for its length and tm was filled in above.
    let n = unsafe { libc::strftime(buf.as_mut_ptr().cast(), buf.len(), c.as_ptr(), &tm) };
    if n > 0 || buf.len() >= 64 * 1024 {
      buf.truncate(n);
      return String::from_utf8_lossy(&buf).into_owned();
    }
    let len = buf.len();
    buf.resize(len * 4, 0);
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use crate::response_flags::ResponseFlag;

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn info() -> StreamInfo<'static> {
    StreamInfo {
      // 2024-03-05T06:07:08.009Z
      start_ms: 1_709_618_828_009,
      now_ms: 1_709_618_829_120,
      remote: Some("10.1.2.3:0".parse().unwrap()),
      direct_remote: Some("127.0.0.1:5555".parse().unwrap()),
      local: Some("[::1]:10000".parse().unwrap()),
      direct_local: Some("127.0.0.1:10001".parse().unwrap()),
      connection_id: 7,
      requested_server_name: "sni.example.com",
      route_name: Some("r1"),
      cluster: Some("backend"),
      attempt_count: Some(2),
      response_code: Some(503),
      response_code_details: Some("upstream reset before response"),
      ..StreamInfo::default()
    }
  }

  #[test]
  fn cel_commands() {
    let info = info();
    let request = headers(&[(":path", "/p?q=1"), (":method", "GET"), ("x-n", "5")]);
    let ctx = Context {
      info: &info,
      request_headers: Some(&request),
      ..Context::default()
    };
    let run =
      |format: &str| String::from_utf8(Format::parse(format, false).unwrap().format(&ctx)).unwrap();
    assert_eq!(
      run(
        "%CEL(request.path)%|%CEL(request.path):2%|%CEL(response.code)%|%CEL(1 / \
         0)%|%TYPED_CEL([1])%|%CEL(size(request.path) % 4)%|%CEL(int(request.headers['x-n']) + \
         1)%|%CEL(request.headers['nope'])%|%CEL(xds.route_name)%|%CEL(1.5)%|%CEL(null)%|%\
         CEL(duration('90s'))%"
      ),
      "/p?q=1|/p|503|-|CelList value|2|6|-|r1|1.5|NULL|1m30s"
    );
    let omitted = Format::parse("[%CEL(1 / 0)%]", true).unwrap();
    assert_eq!(omitted.format(&ctx), b"[]");
    let err = |format: &str| Format::parse(format, false).unwrap_err();
    for format in ["%CEL%", "%CEL()%", "%CEL(1 +)%", "%TYPED_CEL(a b)%"] {
      let e = err(format);
      assert!(e.starts_with("Not able to parse expression: "), "{e}");
    }
    assert_eq!(
      err("%CEL(nope(1))%"),
      "failed to create an expression: No overload found in reference resolve step for nope"
    );
    assert_eq!(
      err("%CEL(xds.node)%"),
      "failed to create an expression: the attribute xds.node is not supported yet"
    );
    assert_eq!(
      Format::parse("%CEL(1)%", false),
      Format::parse("%CEL(1)%", false)
    );
    assert_ne!(
      Format::parse("%CEL(1)%", false),
      Format::parse("%TYPED_CEL(1)%", false)
    );
  }

  #[test]
  fn metadata_of_the_route_and_of_its_virtual_host() {
    let dynamic = sample_metadata();
    let of = |text: &str| {
      let mut m = Metadata::default();
      metadata::set(&mut m, "ns", "s", Kind::StringValue(text.to_string()));
      m
    };
    let (route, vhost) = (of("of the route"), of("of the virtual host"));
    let mut info = info();
    info.dynamic_metadata = Some(&dynamic);
    let run = |format: &str, info: &StreamInfo| {
      let ctx = Context {
        info,
        ..Context::default()
      };
      String::from_utf8(Format::parse(format, false).unwrap().format(&ctx)).unwrap()
    };
    let format = "%METADATA(DYNAMIC:ns:s)%|%METADATA(ROUTE:ns:s)%|%METADATA(ROUTE:ns:s):6%|%\
                  METADATA(VIRTUAL_HOST:ns)%|%METADATA(ROUTE:nope)%|%CEL(xds.route_metadata.\
                  filter_metadata['ns']['s'])%|%CEL(xds.virtual_host_metadata.filter_metadata.ns.\
                  s)%";
    assert_eq!(run(format, &info), "hello|-|-|-|-|-|-");
    info.route_metadata = Some(&route);
    info.virtual_host_metadata = Some(&vhost);
    assert_eq!(
      run(format, &info),
      "hello|of the route|of the|{\"s\":\"of the virtual host\"}|-|of the route|of the virtual \
       host"
    );
    let err = |format: &str| Format::parse(format, false).unwrap_err();
    assert_eq!(
      err("%METADATA(NOPE:ns)%"),
      "NOPE is not supported type of metadata"
    );
    assert_eq!(err("%METADATA%"), " is not supported type of metadata");
    for kind in [
      "CLUSTER",
      "UPSTREAM_HOST",
      "LISTENER",
      "LISTENER_FILTER_CHAIN",
    ] {
      assert_eq!(
        err(&format!("%METADATA({kind}:ns)%")),
        format!("%METADATA({kind})% is not supported yet")
      );
    }
  }

  #[test]
  fn formatters_add_commands() {
    use envoy_types::pb::google::protobuf::Any;
    let config = |format: &str, formatters: &[(&str, Vec<u8>)]| {
      crate::with(|f: &mut SubstitutionFormatString| {
        f.format = Some(FormatCase::TextFormatSource(crate::with(
          |d: &mut envoy_types::pb::envoy::config::core::v3::DataSource| {
            use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
            d.specifier = Some(Specifier::InlineString(format.to_string()));
          },
        )));
        f.formatters = formatters
          .iter()
          .map(|(type_url, value)| {
            crate::with(|e: &mut TypedExtensionConfig| {
              e.name = "f".to_string();
              e.typed_config = Some(crate::with(|a: &mut Any| {
                a.type_url = type_url.to_string();
                a.value = value.clone();
              }));
            })
          })
          .collect();
      })
    };
    const PREFIX: &str = "type.googleapis.com/envoy.extensions.formatter";
    let without_query = format!("{PREFIX}.req_without_query.v3.ReqWithoutQuery");
    let metadata = format!("{PREFIX}.metadata.v3.Metadata");
    let cel = format!("{PREFIX}.cel.v3.Cel");
    let request = headers(&[(":path", "/p?q=1#f"), ("x-plain", "plain"), ("x-q", "?q")]);
    let info = info();
    let ctx = Context {
      info: &info,
      request_headers: Some(&request),
      ..Context::default()
    };
    let run = |format: &str, formatters: &[(&str, Vec<u8>)]| {
      Formatter::new(&config(format, formatters))
        .map(|f| String::from_utf8(f.format(&ctx)).unwrap())
    };
    // The command is one only of a format that names its formatter.
    let format = "%REQ_WITHOUT_QUERY(:PATH)%|%REQ_WITHOUT_QUERY(X-NOPE?:PATH):1%|%\
                  REQ_WITHOUT_QUERY(x-plain)%|%REQ_WITHOUT_QUERY(x-q)%|%REQ_WITHOUT_QUERY(x-nope)%";
    assert_eq!(
      run(format, &[(&without_query, vec![])]).unwrap(),
      "/p|/|plain||-"
    );
    assert_eq!(
      run(format, &[]).unwrap_err(),
      "Not supported field in StreamInfo: REQ_WITHOUT_QUERY"
    );
    assert_eq!(
      run(format, &[(&metadata, vec![])]).unwrap_err(),
      "Not supported field in StreamInfo: REQ_WITHOUT_QUERY"
    );
    assert_eq!(
      run("%METADATA(ROUTE:ns)%", &[(&metadata, vec![])]).unwrap(),
      "-"
    );
    // A CEL formatter's `cel_config` is that of the format's expressions.
    use envoy_types::pb::envoy::config::core::v3::CelExpressionConfig;
    use envoy_types::pb::envoy::extensions::formatter::cel::v3::Cel;
    use prost::Message;
    let conversions = crate::with(|c: &mut Cel| {
      c.cel_config = Some(crate::with(|c: &mut CelExpressionConfig| {
        c.enable_string_conversion = true;
      }));
    })
    .encode_to_vec();
    assert_eq!(
      run("%CEL(string(1))%", &[(&cel, conversions)]).unwrap(),
      "1"
    );
    for formatters in [&[][..], &[(cel.as_str(), vec![])][..]] {
      assert_eq!(
        run("%CEL(string(1))%", formatters).unwrap_err(),
        "failed to create an expression: No overload found in reference resolve step for string"
      );
    }
    assert_eq!(
      run("x", &[("type.googleapis.com/x.Y", vec![])]).unwrap_err(),
      "formatter 'f' of type 'type.googleapis.com/x.Y' is not supported yet"
    );
  }

  #[test]
  fn a_format_need_not_be_text() {
    let info = info();
    let ctx = Context {
      info: &info,
      ..Context::default()
    };
    let run = |format: &[u8]| Format::parse_bytes(format, false).map(|f| f.format(&ctx));
    assert_eq!(
      run(b"\xff\xfe%RESPONSE_CODE%\x00\xc3(%%\x89").unwrap(),
      b"\xff\xfe503\x00\xc3(%\x89"
    );
    assert_eq!(run(b"\xff").unwrap(), b"\xff");
    assert_eq!(run(b"").unwrap(), b"");
    // A command is text, and so is what it is given.
    assert_eq!(
      run(b"\xff%REQ(\xff)%").unwrap_err(),
      "Incorrect configuration: \u{fffd}%REQ(\u{fffd})%. Couldn't find valid command at position 1"
    );
    assert_eq!(
      run(b"\xff%\xff").unwrap_err(),
      "Incorrect configuration: \u{fffd}%\u{fffd}. Couldn't find valid command at position 1"
    );
    // A source of a format is read as the bytes it is.
    let source = |bytes: &[u8]| {
      use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
      crate::with(|f: &mut SubstitutionFormatString| {
        f.format = Some(FormatCase::TextFormatSource(crate::with(
          |d: &mut envoy_types::pb::envoy::config::core::v3::DataSource| {
            d.specifier = Some(Specifier::InlineBytes(bytes.to_vec()));
          },
        )));
      })
    };
    let formatter = Formatter::new(&source(b"\x89PNG\r\n\x1a\n%RESPONSE_CODE%")).unwrap();
    assert_eq!(formatter.format(&ctx), b"\x89PNG\r\n\x1a\n503");
  }

  #[test]
  fn access_log_commands() {
    let mut flags = ResponseFlags::default();
    let run = |format: &str, info: StreamInfo| {
      String::from_utf8(Format::parse(format, false).unwrap().format(&Context {
        info: &info,
        ..Context::default()
      }))
      .unwrap()
    };
    let none = StreamInfo::default();
    assert_eq!(
      run(
        "%BYTES_RECEIVED% %BYTES_SENT% %DURATION% %REQUEST_DURATION% %REQUEST_TX_DURATION% \
         %RESPONSE_DURATION% %RESPONSE_TX_DURATION% %RESPONSE_FLAGS% %RESPONSE_FLAGS_LONG% \
         %UPSTREAM_TRANSPORT_FAILURE_REASON% %CONNECTION_TERMINATION_DETAILS% %UPSTREAM_HOST% \
         %ACCESS_LOG_TYPE% %TRACE_ID% %SPAN_ID%",
        none
      ),
      "0 0 0 - - - - - - - - - NotSet - -"
    );
    flags.set(ResponseFlag::UpstreamRetryLimitExceeded);
    flags.set(ResponseFlag::UpstreamConnectionFailure);
    let timed = StreamInfo {
      bytes_received: 10,
      bytes_sent: 20,
      timing: Timing {
        start: 1_000_000_000,
        last_downstream_rx: Some(1_001_999_999),
        last_upstream_tx: Some(1_003_000_000),
        first_upstream_rx: Some(1_010_500_000),
        last_downstream_tx: Some(1_020_400_000),
        ..Timing::default()
      },
      now_ns: 1_030_000_000,
      response_flags: Some(&flags),
      upstream_transport_failure_reason: Some("delayed connect error: 111"),
      log_type: AccessLogType::DownstreamEnd,
      ..StreamInfo::default()
    };
    assert_eq!(
      run(
        "%BYTES_RECEIVED% %BYTES_SENT% %DURATION% %REQUEST_DURATION% %REQUEST_TX_DURATION% \
         %RESPONSE_DURATION% %RESPONSE_TX_DURATION% %RESPONSE_FLAGS% %RESPONSE_FLAGS_LONG% \
         %UPSTREAM_TRANSPORT_FAILURE_REASON% %ACCESS_LOG_TYPE%",
        timed
      ),
      "10 20 30 1 3 10 9 URX,UF UpstreamRetryLimitExceeded,UpstreamConnectionFailure \
       delayed_connect_error:_111 DownstreamEnd"
    );
    let ended = StreamInfo {
      timing: Timing {
        end: Some(1_025_000_000),
        ..timed.timing
      },
      ..timed
    };
    assert_eq!(run("%DURATION%", ended), "25");
    assert_eq!(
      Format::parse("%DURATION(x)%", false).unwrap_err(),
      "DURATION does not take any parameters or length"
    );
    assert_eq!(
      Format::parse("%DOWNSTREAM_HANDSHAKE_DURATION%", false).unwrap_err(),
      "command %DOWNSTREAM_HANDSHAKE_DURATION% is not supported yet"
    );
  }

  fn fmt(format: &str) -> String {
    let req = headers(&[
      (":path", "/a/b?x=1&y=%20z"),
      ("x-request-id", "rid"),
      ("x-multi", "1"),
      ("x-multi", "2"),
    ]);
    let resp = headers(&[(":status", "503"), ("x-resp", "rv")]);
    let ctx = Context {
      request_headers: Some(&req),
      request_trailers: None,
      response_headers: Some(&resp),
      response_trailers: None,
      local_reply_body: b"body",
      info: &info(),
    };
    String::from_utf8(Format::parse(format, false).unwrap().format(&ctx)).unwrap()
  }

  pub(crate) fn sample_metadata() -> Metadata {
    use envoy_types::pb::google::protobuf::{ListValue, Struct};
    let mut m = Metadata::default();
    metadata::set(&mut m, "ns", "s", Kind::StringValue("hello".into()));
    metadata::set(&mut m, "ns", "n", Kind::NumberValue(2.0));
    metadata::set(&mut m, "ns", "b", Kind::BoolValue(true));
    metadata::set(&mut m, "ns", "null", Kind::NullValue(0));
    metadata::set(
      &mut m,
      "ns",
      "st",
      Kind::StructValue(crate::with(|s: &mut Struct| {
        s.fields
          .insert("z".into(), metadata::value(Kind::NumberValue(1.5)));
        s.fields
          .insert("a".into(), metadata::value(Kind::StringValue("x\"".into())));
      })),
    );
    metadata::set(
      &mut m,
      "ns",
      "l",
      Kind::ListValue(crate::with(|l: &mut ListValue| {
        l.values
          .push(metadata::value(Kind::StringValue("x".into())));
        l.values.push(metadata::value(Kind::NumberValue(1.0)));
      })),
    );
    m
  }

  #[test]
  fn dynamic_metadata_is_formatted_as_text() {
    let m = sample_metadata();
    let run = |format: &str, m: Option<&Metadata>| {
      let ctx = Context {
        info: &StreamInfo {
          dynamic_metadata: m,
          ..info()
        },
        ..Default::default()
      };
      String::from_utf8(Format::parse(format, false).unwrap().format(&ctx)).unwrap()
    };
    let text = |format: &str| run(format, Some(&m));
    assert_eq!(text("%DYNAMIC_METADATA(ns:s)%"), "hello");
    assert_eq!(text("%DYNAMIC_METADATA(ns:s):3%"), "hel");
    assert_eq!(text("%DYNAMIC_METADATA(ns:n)%"), "2");
    assert_eq!(text("%DYNAMIC_METADATA(ns:b)%"), "true");
    assert_eq!(text("%DYNAMIC_METADATA(ns:null)%"), "-");
    assert_eq!(text("%DYNAMIC_METADATA(ns:missing)%"), "-");
    assert_eq!(text("%DYNAMIC_METADATA(ns:)%"), "-");
    assert_eq!(text("%DYNAMIC_METADATA(other)%"), "-");
    assert_eq!(text("%DYNAMIC_METADATA(ns:st)%"), r#"{"a":"x\"","z":1.5}"#);
    assert_eq!(text("%DYNAMIC_METADATA(ns:st:a)%"), "x\"");
    assert_eq!(text("%DYNAMIC_METADATA(ns:st:a:deeper)%"), "-");
    assert_eq!(text("%DYNAMIC_METADATA(ns:st):5%"), r#"{"a":"#);
    assert_eq!(text("%DYNAMIC_METADATA(ns:l)%"), r#"["x",1]"#);
    assert_eq!(
      text("%DYNAMIC_METADATA(ns)%"),
      r#"{"b":true,"l":["x",1],"n":2,"null":null,"s":"hello","st":{"a":"x\"","z":1.5}}"#
    );
    assert_eq!(run("%DYNAMIC_METADATA(ns:s)%", None), "-");
    assert!(err("%DYNAMIC_METADATA%").contains("DYNAMIC_METADATA"));
  }

  pub(crate) fn sample_filter_state() -> FilterState {
    use crate::filter_state::{LifeSpan, ModuleObject, Object};
    let mut s = FilterState::default();
    s.set(
      "s",
      Object::Bytes(b"a<\"b\"\n\x7f".to_vec()),
      LifeSpan::FilterChain,
    );
    s.set("t", Object::Typed(b"10.0.0.1".to_vec()), LifeSpan::Request);
    s.set("b", Object::Bool(true), LifeSpan::FilterChain);
    let object = ModuleObject {
      ptr: std::ptr::null_mut(),
      destructor: None,
    };
    s.set(
      "m",
      Object::Module(std::sync::Arc::new(object)),
      LifeSpan::FilterChain,
    );
    s
  }

  #[test]
  fn filter_state_is_formatted_as_text() {
    let state = sample_filter_state();
    let run = |format: &str, state: Option<&FilterState>| {
      let ctx = Context {
        info: &StreamInfo {
          filter_state: state,
          ..info()
        },
        ..Default::default()
      };
      String::from_utf8(Format::parse(format, false).unwrap().format(&ctx)).unwrap()
    };
    let text = |format: &str| run(format, Some(&state));
    assert_eq!(text("%FILTER_STATE(s:PLAIN)%"), "a<\"b\"\n\x7f");
    assert_eq!(text("%FILTER_STATE(s:PLAIN):2%"), "a<");
    assert_eq!(text("%FILTER_STATE(s)%"), r#""a\u003c\"b\"\n\u007f""#);
    assert_eq!(text("%FILTER_STATE(s:TYPED):3%"), r#""a\"#);
    assert_eq!(text("%FILTER_STATE(t)%"), r#""10.0.0.1""#);
    assert_eq!(text("%FILTER_STATE(t:PLAIN)%"), "10.0.0.1");
    assert_eq!(
      text("%FILTER_STATE(b)% %FILTER_STATE(b:PLAIN)% %FILTER_STATE(b):2%"),
      "true true tr"
    );
    assert_eq!(text("%FILTER_STATE(s:FIELD:f)%"), "-");
    assert_eq!(text("%FILTER_STATE(m:PLAIN)% %FILTER_STATE(m)%"), "- -");
    assert_eq!(text("%FILTER_STATE(missing)%"), "-");
    assert_eq!(run("%FILTER_STATE(s:PLAIN)%", None), "-");
    assert_eq!(
      err("%FILTER_STATE()%"),
      "Invalid filter state configuration, key cannot be empty."
    );
    assert_eq!(
      err("%FILTER_STATE(s:JSON)%"),
      "Invalid filter state serialize type, only support PLAIN/TYPED/FIELD."
    );
    for bad in [
      "%FILTER_STATE(s:FIELD)%",
      "%FILTER_STATE(s:PLAIN:f)%",
      "%FILTER_STATE(s:PLAIN:extra:more)%",
    ] {
      assert_eq!(
        err(bad),
        "Invalid filter state serialize type, FIELD should be used with the field name."
      );
    }
  }

  #[test]
  fn strings_are_escaped_as_protobuf_does() {
    assert_eq!(proto_json_string(b""), r#""""#);
    assert_eq!(proto_json_string(b"/\\\t\r\x08\x0c&"), r#""/\\\t\r\b\f&""#);
    assert_eq!(
      proto_json_string("é\u{2028}>".as_bytes()),
      r#""é\u2028\u003e""#
    );
    assert_eq!(
      proto_json_string("\u{e0041}".as_bytes()),
      r#""\udb40\udc41""#
    );
    assert_eq!(proto_json_string(b"a\xffb"), r#""a b""#);
  }

  fn err(format: &str) -> String {
    Format::parse(format, false).unwrap_err()
  }

  #[test]
  fn headers_and_alternatives() {
    assert_eq!(fmt("%REQ(:PATH)%"), "/a/b?x=1&y=%20z");
    assert_eq!(fmt("%REQ(:path):4%"), "/a/b");
    assert_eq!(fmt("%REQ(x-none?x-request-id)%"), "rid");
    assert_eq!(fmt("%REQ(x-none)%|%REQ(x-none):3%"), "-|-");
    assert_eq!(fmt("%REQ(x-multi)% %REQ_MULTI(x-multi)%"), "1 1,2");
    assert_eq!(fmt("%RESP(x-resp)% %RESPONSE_HEADER(x-resp):1%"), "rv r");
    assert_eq!(fmt("%TRAILER(x)%"), "-");
    assert_eq!(fmt("%LOCAL_REPLY_BODY%"), "body");
    assert_eq!(
      fmt("%REQUEST_HEADERS_BYTES% %RESPONSE_TRAILERS_BYTES%"),
      "51 0"
    );
  }

  #[test]
  fn query_and_path() {
    assert_eq!(
      fmt("%QUERY_PARAM(x)% %QUERY_PARAM(y)% %QUERY_PARAM(z)%"),
      "1  z -"
    );
    assert_eq!(
      fmt("%PATH% %PATH(NQ)% %PATH(WQ:ORIG)%"),
      "/a/b?x=1&y=%20z /a/b -"
    );
    assert_eq!(fmt("%PATH(NQ:PATH):2%"), "/a");
    assert_eq!(
      err("%PATH(XQ)%"),
      "Invalid PATH option: 'XQ', only 'WQ'/'NQ' are allowed"
    );
    assert_eq!(
      err("%PATH(WQ:NOPE)%"),
      "Invalid PATH option: 'NOPE', only 'ORIG'/'PATH'/'ORIG_OR_PATH' are allowed"
    );
  }

  #[test]
  fn stream_info_values() {
    assert_eq!(
      fmt("%PROTOCOL% %RESPONSE_CODE% %ROUTE_NAME% %UPSTREAM_CLUSTER% %UPSTREAM_CLUSTER_RAW%"),
      "HTTP/1.1 503 r1 backend backend"
    );
    let virtual_cluster = |name| {
      Format::parse("%VIRTUAL_CLUSTER_NAME%", false)
        .unwrap()
        .format(&Context {
          info: &StreamInfo {
            virtual_cluster_name: name,
            ..info()
          },
          ..Context::default()
        })
    };
    assert_eq!(virtual_cluster(None), b"-");
    assert_eq!(virtual_cluster(Some("vc")), b"vc");
    assert!(Format::parse("%VIRTUAL_CLUSTER_NAME(x)%", false).is_err());
    let ctx = Context {
      request_headers: None,
      request_trailers: None,
      response_headers: None,
      response_trailers: None,
      local_reply_body: b"",
      info: &StreamInfo {
        http10: true,
        ..info()
      },
    };
    assert_eq!(
      Format::parse("%PROTOCOL%", false).unwrap().format(&ctx),
      b"HTTP/1.0"
    );
    assert_eq!(
      Format::parse("[%CUSTOM_FLAGS%]", false)
        .unwrap()
        .format(&ctx),
      b"[]"
    );
    let flagged = Context {
      info: &StreamInfo {
        custom_flags: "A,B",
        ..info()
      },
      ..ctx
    };
    assert_eq!(
      Format::parse("%CUSTOM_FLAGS%", false)
        .unwrap()
        .format(&flagged),
      b"A,B"
    );
    assert!(Format::parse("%CUSTOM_FLAGS(X)%", false).is_err());
    assert_eq!(
      fmt("%RESPONSE_CODE_DETAILS%|%RESPONSE_CODE_DETAILS(ALLOW_WHITESPACES)%"),
      "upstream_reset_before_response|upstream reset before response"
    );
    assert_eq!(
      fmt("%UPSTREAM_REQUEST_ATTEMPT_COUNT% %CONNECTION_ID% %REQUESTED_SERVER_NAME% %STREAM_ID%"),
      "2 7 sni.example.com rid"
    );
    let mut request = HeaderMap::new();
    request.add(b":authority", b"host.example.com");
    let names = "%REQUESTED_SERVER_NAME(SNI_FIRST)% %REQUESTED_SERVER_NAME(HOST_FIRST)% \
                 %REQUESTED_SERVER_NAME(HOST_FIRST:ORIG)% %REQUESTED_SERVER_NAME(SNI_ONLY:HOST)%";
    let names = Format::parse(names, false).unwrap();
    let checked = StreamInfo {
      request_headers_set: true,
      ..info()
    };
    let with_host = Context {
      request_headers: Some(&request),
      info: &checked,
      ..ctx
    };
    assert_eq!(
      String::from_utf8(names.format(&with_host)).unwrap(),
      "sni.example.com host.example.com sni.example.com sni.example.com"
    );
    // A request the HCM rejected before its stream info took the headers has no host there.
    let rejected = Context {
      request_headers: Some(&request),
      ..ctx
    };
    assert_eq!(
      String::from_utf8(names.format(&rejected)).unwrap(),
      "sni.example.com sni.example.com sni.example.com sni.example.com"
    );
    request.add(b"x-envoy-original-host", b"orig.example.com");
    let without_sni = Context {
      request_headers: Some(&request),
      info: &StreamInfo {
        requested_server_name: "",
        request_headers_set: true,
        ..info()
      },
      ..ctx
    };
    assert_eq!(
      String::from_utf8(names.format(&without_sni)).unwrap(),
      "orig.example.com orig.example.com orig.example.com -"
    );
    assert_eq!(fmt("%UNIQUE_ID%").len(), 36);
    assert!(!fmt("%HOSTNAME%").is_empty());
    // A connection of no named filter chain has none.
    assert_eq!(fmt("%FILTER_CHAIN_NAME%"), "-");
    let chained = Context {
      info: &StreamInfo {
        filter_chain_name: "chain",
        ..info()
      },
      ..ctx
    };
    assert_eq!(
      Format::parse("%FILTER_CHAIN_NAME%", false)
        .unwrap()
        .format(&chained),
      b"chain"
    );
  }

  #[test]
  fn upstream_hosts() {
    let run = |format: &str, info: StreamInfo| {
      String::from_utf8(Format::parse(format, false).unwrap().format(&Context {
        info: &info,
        ..Context::default()
      }))
      .unwrap()
    };
    let all = "%UPSTREAM_HOST% %UPSTREAM_HOST_NAME% %UPSTREAM_HOST_NAME_WITHOUT_PORT% \
               %UPSTREAM_HOSTS_ATTEMPTED% %UPSTREAM_HOSTS_ATTEMPTED_WITHOUT_PORT% \
               %UPSTREAM_HOST_NAMES_ATTEMPTED% %UPSTREAM_HOST_NAMES_ATTEMPTED_WITHOUT_PORT% \
               %UPSTREAM_REMOTE_ADDRESS% %UPSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(24)% \
               %UPSTREAM_REMOTE_PORT% %UPSTREAM_LOCAL_ADDRESS% \
               %UPSTREAM_LOCAL_ADDRESS_WITHOUT_PORT% %UPSTREAM_LOCAL_PORT%";
    assert_eq!(run(all, StreamInfo::default()), "- - - - - - - - - - - - -");
    let host = UpstreamHost::new("10.0.0.1:80".to_string(), "backend:8080".to_string(), 0);
    let picked = StreamInfo {
      upstream_host: Some(&host),
      ..StreamInfo::default()
    };
    assert_eq!(
      run(all, picked),
      "10.0.0.1:80 backend:8080 backend - - - - - - - - - -"
    );
    let ready = StreamInfo {
      upstream_ready: true,
      upstream_local: Some("10.0.0.2:5000".parse().unwrap()),
      ..picked
    };
    assert_eq!(
      run(all, ready),
      "10.0.0.1:80 backend:8080 backend 10.0.0.1:80 10.0.0.1 backend:8080 backend 10.0.0.1:80 \
       10.0.0.0/24 80 10.0.0.2:5000 10.0.0.2 5000"
    );
    // A pipe has no port, and no IP to strip one from.
    let pipe = UpstreamHost::new("/tmp/sock".to_string(), String::new(), 0);
    let piped = StreamInfo {
      upstream_host: Some(&pipe),
      upstream_ready: true,
      ..StreamInfo::default()
    };
    assert_eq!(
      run(all, piped),
      "/tmp/sock /tmp/sock /tmp/sock /tmp/sock /tmp/sock /tmp/sock /tmp/sock - - - - - -"
    );
    assert_eq!(strip_port("[::1]:80"), "[::1]");
    assert_eq!(strip_port("[::1]"), "[::1]");
    assert_eq!(strip_port("::1"), ":");
    assert_eq!(strip_port("h"), "h");
  }

  #[test]
  fn tls() {
    let certificates = Certificates {
      tls_version: "TLSv1.3".to_string(),
      local_subject: "CN=proxy".to_string(),
      local_uri_sans: vec!["spiffe://l".to_string()],
      peer_digest: "abcd".to_string(),
      peer_subject: "CN=client".to_string(),
      peer_issuer: "CN=ca".to_string(),
      peer_uri_sans: vec!["spiffe://a".to_string(), "spiffe://b".to_string()],
      peer_dns_sans: vec!["a.example.com".to_string()],
      peer_certificate: "-----BEGIN CERT-----\nAB+/=\n".to_string(),
      peer_chain: vec!["c 1\n".to_string(), "c2".to_string()],
      ..Certificates::default()
    };
    let format = |info: StreamInfo| {
      let ctx = Context {
        info: &info,
        ..Context::default()
      };
      let f = Format::parse(
        "%DOWNSTREAM_TLS_VERSION%|%DOWNSTREAM_LOCAL_SUBJECT%|%DOWNSTREAM_LOCAL_URI_SAN%|%\
         DOWNSTREAM_PEER_FINGERPRINT_256%|%DOWNSTREAM_PEER_SUBJECT%|%DOWNSTREAM_PEER_ISSUER%|%\
         DOWNSTREAM_PEER_URI_SAN%|%DOWNSTREAM_PEER_DNS_SAN%|%DOWNSTREAM_PEER_CERT%|%\
         DOWNSTREAM_PEER_CERT_CHAIN%",
        false,
      )
      .unwrap();
      String::from_utf8(f.format(&ctx)).unwrap()
    };
    assert_eq!(
      format(StreamInfo {
        certificates: Some(&certificates),
        ..info()
      }),
      "TLSv1.3|CN=proxy|spiffe://l|abcd|CN=client|CN=ca|spiffe://a,spiffe://b|a.example.\
       com|-----BEGIN%20CERT-----%0AAB%2B%2F%3D%0A|c%201%0Ac2"
    );
    let without_peer = Certificates {
      tls_version: "TLSv1.2".to_string(),
      ..Certificates::default()
    };
    assert_eq!(
      format(StreamInfo {
        certificates: Some(&without_peer),
        ..info()
      }),
      "TLSv1.2|-|-|-|-|-|-|-|-|-"
    );
    assert_eq!(format(info()), "-|-|-|-|-|-|-|-|-|-");
    assert!(err("%DOWNSTREAM_PEER_CERT(x)%").contains("DOWNSTREAM_PEER_CERT"));
  }

  #[test]
  fn numbers_and_addresses_are_written_as_their_strings_are() {
    let info = StreamInfo {
      bytes_received: u64::MAX,
      bytes_sent: 0,
      connection_id: 1_000_000,
      response_code: Some(200),
      response_code_details: Some("via_upstream"),
      remote: Some("255.0.10.100:65535".parse().unwrap()),
      local: Some("[fe80::1%3]:80".parse().unwrap()),
      ..info()
    };
    let ctx = Context {
      info: &info,
      ..Context::default()
    };
    let format =
      |f: &str| String::from_utf8(Format::parse(f, false).unwrap().format(&ctx)).unwrap();
    assert_eq!(
      format(
        "%BYTES_RECEIVED% %BYTES_SENT% %CONNECTION_ID% %RESPONSE_CODE% %RESPONSE_CODE_DETAILS%"
      ),
      "18446744073709551615 0 1000000 200 via_upstream"
    );
    assert_eq!(
      format(
        "%DOWNSTREAM_REMOTE_ADDRESS% %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% \
         %DOWNSTREAM_REMOTE_PORT% %DOWNSTREAM_LOCAL_ADDRESS% \
         %DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT%"
      ),
      "255.0.10.100:65535 255.0.10.100 65535 [fe80::1%3]:80 fe80::1"
    );
    assert_eq!(
      format(
        r#"%COALESCE({"operators":["BYTES_RECEIVED"]}):4%|%COALESCE({"operators":["DOWNSTREAM_REMOTE_ADDRESS"]})%"#
      ),
      "1844|255.0.10.100:65535"
    );
    // A number or an address goes as it is, unless a limit shorter than its text may cut it.
    assert_eq!(
      format(
        r#"%COALESCE({"operators":["BYTES_RECEIVED"]})%|%COALESCE({"operators":["RESPONSE_CODE"]}):64%|%COALESCE({"operators":["DOWNSTREAM_LOCAL_ADDRESS"]}):63%|%COALESCE({"operators":["DOWNSTREAM_LOCAL_ADDRESS"]}):9%|%COALESCE({"operators":["DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT"]}):100%"#
      ),
      "18446744073709551615|200|[fe80::1%3]:80|[fe80::1%|255.0.10.100"
    );
  }

  #[test]
  fn addresses() {
    assert_eq!(
      fmt(
        "%DOWNSTREAM_REMOTE_ADDRESS% %DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT% \
         %DOWNSTREAM_REMOTE_PORT%"
      ),
      "10.1.2.3:0 10.1.2.3 0"
    );
    assert_eq!(
      fmt("%DOWNSTREAM_DIRECT_REMOTE_ADDRESS% %DOWNSTREAM_DIRECT_REMOTE_PORT%"),
      "127.0.0.1:5555 5555"
    );
    assert_eq!(
      fmt(
        "%DOWNSTREAM_LOCAL_ADDRESS% %DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT% \
         %DOWNSTREAM_LOCAL_PORT%"
      ),
      "[::1]:10000 ::1 10000"
    );
    assert_eq!(
      fmt(
        "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(16)%|%DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT(8)%"
      ),
      "10.1.0.0/16|::/8"
    );
    assert_eq!(
      fmt(
        "%DOWNSTREAM_DIRECT_LOCAL_ADDRESS% %DOWNSTREAM_DIRECT_LOCAL_ADDRESS_WITHOUT_PORT% \
         %DOWNSTREAM_DIRECT_LOCAL_PORT%"
      ),
      "127.0.0.1:10001 127.0.0.1 10001"
    );
    assert_eq!(fmt("%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(33)%"), "");
    assert_eq!(
      fmt("%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT(x)%"),
      "10.1.2.3"
    );
  }

  #[test]
  fn times() {
    assert_eq!(fmt("%START_TIME%"), "2024-03-05T06:07:08.009Z");
    assert_eq!(fmt("%EMIT_TIME(%s)%"), "1709618829");
    assert_eq!(fmt("%START_TIME(%s.%3f)%"), "1709618828.009");
    assert_eq!(
      fmt("%START_TIME(%f|%*f|%E*S|%E6S|%E2f)%"),
      "009000000|009|08.009|08.009000|00"
    );
    assert_eq!(
      fmt("%START_TIME(%Y/%m/%d %H:%M:%S %Z %z %Ez)%"),
      "2024/03/05 06:07:08 UTC +0000 +00:00"
    );
    assert_eq!(
      err("%START_TIME(%Y%n)%"),
      "Invalid header configuration. Format string contains newline."
    );
  }

  #[test]
  fn literals_escapes_and_empty_values() {
    assert_eq!(fmt(""), "");
    assert_eq!(fmt("100%% %%REQ(x)%%"), "100% %REQ(x)%");
    let ctx = Context::default();
    let f = Format::parse("a%ROUTE_NAME%b%RESPONSE_CODE%", true).unwrap();
    assert_eq!(f.format(&ctx), b"ab0");
    assert!(Format::parse("plain", true).unwrap().is_literal());
    assert!(!Format::parse("%PROTOCOL%", true).unwrap().is_literal());
  }

  #[test]
  fn a_format_of_headers_alone_reads_nothing_else_of_the_stream() {
    let reads = |f: &str| Format::parse(f, true).unwrap().reads_stream();
    for f in [
      "plain",
      "%REQ(:path)%",
      "a %REQ(x?y):3% %RESP(z)% %TRAILER(t)%",
      "%REQUEST_HEADERS_BYTES%",
      "%LOCAL_REPLY_BODY%",
    ] {
      assert!(!reads(f), "{f}");
    }
    for f in [
      "%RESPONSE_CODE%",
      "%REQ(x)% %START_TIME%",
      "%PROTOCOL%",
      "%DOWNSTREAM_REMOTE_ADDRESS%",
      "%FILTER_STATE(a)%",
    ] {
      assert!(reads(f), "{f}");
    }
  }

  #[test]
  fn a_format_without_commands_lends_its_text() {
    let ctx = Context::default();
    let plain = Format::parse("rc", true).unwrap();
    assert!(matches!(plain.format_cow(&ctx), Cow::Borrowed(b"rc")));
    let empty = Format::parse("", true).unwrap();
    assert!(matches!(empty.format_cow(&ctx), Cow::Borrowed(b"")));
    let escaped = Format::parse("100%%", true).unwrap();
    assert_eq!(&*escaped.format_cow(&ctx), b"100%");
    for command in ["%RESPONSE_CODE%", "a%RESPONSE_CODE%", "%ROUTE_NAME%"] {
      let f = Format::parse(command, true).unwrap();
      let value = f.format_cow(&ctx);
      assert!(matches!(value, Cow::Owned(_)), "{command}");
      assert_eq!(*value, *f.format(&ctx), "{command}");
    }
  }

  #[test]
  fn environment() {
    assert_eq!(fmt("%ENVIRONMENT(HCM_V2_FORMAT_TEST_UNSET)%"), "-");
    let path = std::env::var("PATH").unwrap_or_default();
    assert_eq!(fmt("%ENVIRONMENT(PATH):3%"), &path[.. 3.min(path.len())]);
  }

  #[test]
  fn syntax_errors() {
    assert_eq!(
      err("a %REQ(x"),
      "Incorrect configuration: a %REQ(x. Couldn't find valid command at position 2"
    );
    assert_eq!(err("%NOPE%"), "Not supported field in StreamInfo: NOPE");
    assert_eq!(
      err("%UPSTREAM_WIRE_BYTES_SENT%"),
      "command %UPSTREAM_WIRE_BYTES_SENT% is not supported yet"
    );
    assert_eq!(
      err("%PROTOCOL(x)%"),
      "PROTOCOL does not take any parameters or length"
    );
    assert_eq!(
      err("%PROTOCOL:3%"),
      "PROTOCOL does not take any parameters or length"
    );
    assert_eq!(err("%REQ%"), "REQ requires parameters");
    assert_eq!(
      err("%START_TIME:3%"),
      "START_TIME does not allow length to be specified."
    );
    assert_eq!(
      err("%REQ(a?b?c)%"),
      "More than 1 alternative header specified in token: a?b?c"
    );
    assert_eq!(
      err("%REQ(a b)%"),
      "Invalid header configuration. Format string contains invalid characters."
    );
    assert_eq!(
      err("%REQ(:)%"),
      "Invalid header configuration. Format string contains invalid characters."
    );
    assert_eq!(
      err("%REQUESTED_SERVER_NAME(x)%"),
      "Invalid REQUESTED_SERVER_NAME option: 'x', only 'SNI_ONLY'/'SNI_FIRST'/'HOST_FIRST' are \
       allowed"
    );
    assert_eq!(
      err("%REQUESTED_SERVER_NAME(SNI_FIRST:x)%"),
      "Invalid REQUESTED_SERVER_NAME option: 'x', only 'ORIG_OR_HOST'/'HOST'/'ORIG' are allowed"
    );
  }

  fn with_headers(
    format: &str,
    request: &[(&str, &str)],
    response: Option<&[(&str, &str)]>,
    trailers: Option<&[(&str, &str)]>,
    info: StreamInfo,
  ) -> String {
    let req = headers(request);
    let resp = response.map(headers);
    let trail = trailers.map(headers);
    let ctx = Context {
      request_headers: (!request.is_empty()).then_some(&req),
      request_trailers: None,
      response_headers: resp.as_ref(),
      response_trailers: trail.as_ref(),
      local_reply_body: b"",
      info: &info,
    };
    String::from_utf8(Format::parse(format, false).unwrap().format(&ctx)).unwrap()
  }

  const GRPC: &[(&str, &str)] = &[(":path", "/s/m"), ("content-type", "application/grpc")];
  const ALL_GRPC: &str = "%GRPC_STATUS% %GRPC_STATUS(CAMEL_STRING)% %GRPC_STATUS(SNAKE_STRING)% \
                          %GRPC_STATUS(NUMBER)% %GRPC_STATUS_NUMBER%";

  #[test]
  fn grpc_status_comes_from_trailers_then_headers_then_the_response_code() {
    let code = |c| StreamInfo {
      response_code: c,
      ..StreamInfo::default()
    };
    let run = |response, trailers, info| with_headers(ALL_GRPC, GRPC, response, trailers, info);
    assert_eq!(
      run(
        Some(&[("grpc-status", "5")]),
        Some(&[("grpc-status", "1")]),
        code(Some(200))
      ),
      "Canceled Canceled CANCELLED 1 1"
    );
    assert_eq!(
      run(Some(&[("grpc-status", "16")]), None, code(Some(200))),
      "Unauthenticated Unauthenticated UNAUTHENTICATED 16 16"
    );
    assert_eq!(
      run(
        Some(&[("grpc-status", "0")]),
        Some(&[("grpc-status", "")]),
        code(Some(200))
      ),
      "OK OK OK 0 0"
    );
    assert_eq!(
      run(None, None, code(Some(503))),
      "Unavailable Unavailable UNAVAILABLE 14 14"
    );
    assert_eq!(
      run(Some(&[]), None, code(Some(200))),
      "Unknown Unknown UNKNOWN 2 2",
      "a code with no status of its own is Unknown"
    );
    assert_eq!(run(None, None, code(None)), "- - - - -");
  }

  #[test]
  fn grpc_status_beyond_the_known_ones_is_a_number() {
    let run = |status| {
      with_headers(
        ALL_GRPC,
        GRPC,
        None,
        Some(&[("grpc-status", status)]),
        info(),
      )
    };
    assert_eq!(run("17"), "17 17 17 17 17");
    assert_eq!(run("abc"), "-1 -1 -1 -1 -1", "InvalidCode");
    assert_eq!(run("-3"), "-1 -1 -1 -1 -1");
    assert_eq!(
      run("18446744073709551615"),
      "-1 -1 -1 -1 -1",
      "the largest value wraps as in Envoy's cast"
    );
  }

  #[test]
  fn grpc_status_is_only_for_grpc_requests() {
    let resp: &[(&str, &str)] = &[("grpc-status", "3")];
    for request in [
      &[(":path", "/s/m"), ("content-type", "application/json")][..],
      &[(":path", "/s/m"), ("content-type", "application/grpc-web")][..],
      &[("content-type", "application/grpc")][..],
      &[][..],
    ] {
      assert_eq!(
        with_headers(ALL_GRPC, request, Some(resp), None, info()),
        "- - - - -",
        "{request:?}"
      );
    }
    let proto: &[(&str, &str)] = &[
      (":path", "/s/m"),
      ("content-type", "application/grpc+proto"),
    ];
    assert_eq!(
      with_headers(ALL_GRPC, proto, Some(resp), None, info()),
      "InvalidArgument InvalidArgument INVALID_ARGUMENT 3 3"
    );
  }

  #[test]
  fn grpc_status_commands_are_checked() {
    let err = |f| Format::parse(f, false).unwrap_err();
    assert_eq!(
      err("%GRPC_STATUS(LOWER)%"),
      "GrpcStatusFormatter only supports CAMEL_STRING, SNAKE_STRING or NUMBER. Got: LOWER"
    );
    assert_eq!(
      err("%GRPC_STATUS:3%"),
      "GRPC_STATUS does not allow length to be specified."
    );
    assert_eq!(
      err("%GRPC_STATUS_NUMBER(NUMBER)%"),
      "GRPC_STATUS_NUMBER does not take any parameters or length"
    );
  }

  #[test]
  fn query_params_are_what_follows_the_question_mark() {
    let run =
      |format: &str, path: &str| with_headers(format, &[(":path", path)], None, None, info());
    let path = "/p?a=%20b%2Fc&d=%zz%e2%82%ac&e=%41%4";
    assert_eq!(
      run("%QUERY_PARAMS%", path),
      "a=%20b%2Fc&d=%zz%e2%82%ac&e=%41%4"
    );
    assert_eq!(
      run("%QUERY_PARAMS(ORIG)%", path),
      run("%QUERY_PARAMS%", path)
    );
    assert_eq!(
      run("%QUERY_PARAMS(DECODED)%", path),
      "a=%20b/c&d=zz%e2%82%ac&e=A%4",
      "only what a URL carries as it is decodes, and a `%` without hex digits goes"
    );
    assert_eq!(run("%QUERY_PARAMS:5%", path), "a=%20");
    assert_eq!(run("%QUERY_PARAMS(DECODED):5%", path), "a=%20");
    assert_eq!(run("%QUERY_PARAMS(DECODED):3%", "/p?a=%2Fc"), "a=/");
    assert_eq!(run("[%QUERY_PARAMS%]", "/p?"), "[]");
    assert_eq!(run("%QUERY_PARAMS%", "/p"), "-");
    assert_eq!(with_headers("%QUERY_PARAMS%", &[], None, None, info()), "-");
    assert_eq!(
      Format::parse("%QUERY_PARAMS(RAW)%", false).unwrap_err(),
      "Invalid QUERY_PARAMS option: 'RAW', only 'ORIG'/'DECODED' are allowed"
    );
  }

  #[test]
  fn common_duration_is_between_two_time_points() {
    let timing = Timing {
      start: 10_000_000_000,
      downstream_connection_begin: Some(9_000_000_000),
      last_downstream_header_rx: Some(10_000_001_500),
      last_downstream_rx: Some(10_002_000_000),
      upstream_connect_start: Some(10_003_000_000),
      upstream_connect_complete: Some(10_004_000_000),
      first_upstream_tx: Some(10_005_000_000),
      last_upstream_tx: Some(10_006_000_000),
      first_upstream_rx: Some(10_007_000_000),
      first_upstream_rx_body: Some(10_008_000_000),
      last_upstream_rx: Some(10_009_000_000),
      first_downstream_tx: Some(10_010_000_000),
      last_downstream_tx: Some(10_011_000_000),
      downstream_connection_end: Some(10_012_000_000),
      connection_pool_callback_latency: None,
      end: Some(10_013_000_000),
    };
    let run = |format: &str, timing| {
      with_headers(
        format,
        &[],
        None,
        None,
        StreamInfo {
          timing,
          ..StreamInfo::default()
        },
      )
    };
    assert_eq!(
      run(
        "%COMMON_DURATION(DS_RX_BEG:DS_RX_HDR_END)% %COMMON_DURATION(DS_RX_BEG:DS_RX_HDR_END:ms)% \
         %COMMON_DURATION(DS_RX_BEG:DS_RX_HDR_END:us)% \
         %COMMON_DURATION(DS_RX_BEG:DS_RX_HDR_END:ns)%",
        timing
      ),
      "0 0 1 1500"
    );
    assert_eq!(
      run(
        "%COMMON_DURATION(DS_CX_BEG:DS_RX_BEG)% %COMMON_DURATION(DS_RX_BEG:DS_RX_END)% \
         %COMMON_DURATION(DS_RX_END:US_CX_BEG)% %COMMON_DURATION(US_CX_BEG:US_CX_END)% \
         %COMMON_DURATION(US_CX_END:US_TX_BEG)% %COMMON_DURATION(US_TX_BEG:US_TX_END)% \
         %COMMON_DURATION(US_TX_END:US_RX_BEG)% %COMMON_DURATION(US_RX_BEG:US_RX_BODY_BEG)% \
         %COMMON_DURATION(US_RX_BODY_BEG:US_RX_END)% %COMMON_DURATION(US_RX_END:DS_TX_BEG)% \
         %COMMON_DURATION(DS_TX_BEG:DS_TX_END)% %COMMON_DURATION(DS_TX_END:DS_CX_END)%",
        timing
      ),
      "1000 2 1 1 1 1 1 1 1 1 1 1"
    );
    assert_eq!(
      run("%COMMON_DURATION(DS_RX_END:DS_RX_BEG)%", timing),
      "-",
      "an end before the beginning has no duration"
    );
    assert_eq!(
      run(
        "%COMMON_DURATION(DS_RX_BEG:DS_RX_BEG:ns)% %COMMON_DURATION(DS_HS_BEG:DS_HS_END)% \
         %COMMON_DURATION(DS_RX_BEG:US_HS_END)% %COMMON_DURATION(DS_RX_BEG:custom)% \
         %COMMON_DURATION(:DS_RX_END)%",
        timing
      ),
      "0 - - - -"
    );
    let early = Timing {
      start: 5,
      ..Timing::default()
    };
    assert_eq!(
      run(
        "%COMMON_DURATION(DS_CX_BEG:DS_RX_BEG:ns)% %COMMON_DURATION(DS_RX_BEG:DS_RX_END)% \
         %COMMON_DURATION(DS_RX_BEG:DS_CX_END)%",
        early
      ),
      "0 - -",
      "the connection begins with the stream when nothing else says when"
    );
  }

  #[test]
  fn route_resolution_is_how_often_and_how_long_the_route_was_picked() {
    let run = |route_resolutions, route_resolution_ns| {
      with_headers(
        "%ROUTE_RESOLUTION_COUNT% %ROUTE_RESOLUTION_TIME_US%",
        &[],
        None,
        None,
        StreamInfo {
          route_resolutions,
          route_resolution_ns,
          ..StreamInfo::default()
        },
      )
    };
    assert_eq!(run(0, 0), "0 -");
    assert_eq!(run(1, 0), "1 0");
    assert_eq!(run(2, 2_500_999), "2 2500");
  }

  #[test]
  fn connection_pool_ready_duration_is_until_the_pool_answered() {
    let run = |connection_pool_callback_latency| {
      with_headers(
        "%UPSTREAM_CONNECTION_POOL_READY_DURATION%",
        &[],
        None,
        None,
        StreamInfo {
          timing: Timing {
            connection_pool_callback_latency,
            ..Timing::default()
          },
          ..StreamInfo::default()
        },
      )
    };
    assert_eq!(run(None), "-");
    assert_eq!(run(Some(0)), "0");
    assert_eq!(run(Some(3_999_999)), "3");
  }

  #[test]
  fn close_types_reasons_and_retransmits_are_what_a_stream_of_the_hcm_has() {
    let run = |upstream_info| {
      with_headers(
        "%DOWNSTREAM_DETECTED_CLOSE_TYPE% %UPSTREAM_DETECTED_CLOSE_TYPE% \
         %DOWNSTREAM_LOCAL_CLOSE_REASON% %DOWNSTREAM_TRANSPORT_FAILURE_REASON% \
         %UPSTREAM_LOCAL_CLOSE_REASON% %ROUNDTRIP_DURATION% %BYTES_RETRANSMITTED% \
         %PACKETS_RETRANSMITTED%",
        &[],
        None,
        None,
        StreamInfo {
          upstream_info,
          ..StreamInfo::default()
        },
      )
    };
    assert_eq!(run(false), "Normal - - - - - 0 0");
    assert_eq!(run(true), "Normal Normal - - - - 0 0");
    let err = |f: &str| Format::parse(f, false).unwrap_err();
    for command in [
      "DOWNSTREAM_DETECTED_CLOSE_TYPE",
      "UPSTREAM_DETECTED_CLOSE_TYPE",
      "DOWNSTREAM_LOCAL_CLOSE_REASON",
      "DOWNSTREAM_TRANSPORT_FAILURE_REASON",
      "UPSTREAM_LOCAL_CLOSE_REASON",
      "ROUNDTRIP_DURATION",
      "BYTES_RETRANSMITTED",
      "PACKETS_RETRANSMITTED",
    ] {
      assert_eq!(
        err(&format!("%{command}(x)%")),
        format!("{command} does not take any parameters or length")
      );
    }
  }

  #[test]
  fn route_resolution_and_pool_ready_commands_take_nothing() {
    let err = |f: &str| Format::parse(f, false).unwrap_err();
    for command in [
      "ROUTE_RESOLUTION_COUNT",
      "ROUTE_RESOLUTION_TIME_US",
      "UPSTREAM_CONNECTION_POOL_READY_DURATION",
    ] {
      assert_eq!(
        err(&format!("%{command}(x)%")),
        format!("{command} does not take any parameters or length")
      );
      assert_eq!(
        err(&format!("%{command}:2%")),
        format!("{command} does not take any parameters or length")
      );
    }
  }

  #[test]
  fn common_duration_is_checked() {
    let err = |f| Format::parse(f, false).unwrap_err();
    assert_eq!(
      err("%COMMON_DURATION(DS_RX_BEG)%"),
      "Invalid common duration configuration: DS_RX_BEG."
    );
    assert_eq!(
      err("%COMMON_DURATION(A:B:ms:x)%"),
      "Invalid common duration configuration: A:B:ms:x."
    );
    assert_eq!(
      err("%COMMON_DURATION(A:B:s)%"),
      "Invalid common duration precision: s."
    );
    assert_eq!(
      err("%COMMON_DURATION(A:B:)%"),
      "Invalid common duration precision: ."
    );
    assert_eq!(
      err("%COMMON_DURATION%"),
      "COMMON_DURATION requires parameters"
    );
    assert_eq!(
      err("%COMMON_DURATION(A:B):3%"),
      "COMMON_DURATION does not allow length to be specified."
    );
  }

  #[test]
  fn upstream_protocol_is_the_ready_connection_s() {
    let run = |ready, http2, tcp| {
      with_headers(
        "%UPSTREAM_PROTOCOL%",
        &[],
        None,
        None,
        StreamInfo {
          upstream_ready: ready,
          upstream_http2: http2,
          upstream_tcp: tcp,
          ..StreamInfo::default()
        },
      )
    };
    assert_eq!(run(false, false, false), "-");
    assert_eq!(run(true, false, false), "HTTP/1.1");
    assert_eq!(run(true, true, false), "HTTP/2");
    assert_eq!(
      run(true, false, true),
      "-",
      "a TCP pool has no HTTP protocol"
    );
    assert_eq!(
      Format::parse("%UPSTREAM_PROTOCOL(x)%", false).unwrap_err(),
      "UPSTREAM_PROTOCOL does not take any parameters or length"
    );
  }

  #[test]
  fn coalesce_gives_the_first_value() {
    let run = |format: &str| {
      with_headers(
        format,
        &[(":path", "/p"), ("x-request-id", "rid"), ("x-empty", "")],
        None,
        None,
        StreamInfo {
          cluster: None,
          ..info()
        },
      )
    };
    assert_eq!(
      run(r#"%COALESCE({"operators":["UPSTREAM_CLUSTER","ROUTE_NAME"]})%"#),
      "r1"
    );
    assert_eq!(
      run(
        r#"%COALESCE({"operators":[{"command":"REQ","param":"x-missing"},{"command":"REQ","param":"x-request-id","max_length":2}]})%"#
      ),
      "ri"
    );
    assert_eq!(
      run(r#"%COALESCE({"operators":[{"command":"REQ","param":"x-gone?x-request-id"}]}):1%"#),
      "r"
    );
    assert_eq!(
      run(r#"[%COALESCE({"operators":[{"command":"REQ","param":"x-empty"},"ROUTE_NAME"]})%]"#),
      "[]",
      "an empty value counts"
    );
    assert_eq!(
      run(
        r#"%COALESCE({"operators":[{"command":"REQ","param":"x-missing"},"UPSTREAM_CLUSTER"]})%"#
      ),
      "-"
    );
    assert_eq!(
      run(
        r#"%COALESCE({"operators":[{"command":"COALESCE","param":"{\"operators\":[\"UPSTREAM_CLUSTER\"]}"},"RESPONSE_CODE"]})%"#
      ),
      "503"
    );
    // A number a limit cuts in a value of its own.
    assert_eq!(
      run(
        r#"%COALESCE({"operators":[{"command":"COALESCE","param":"{\"operators\":[\"RESPONSE_CODE\"]}","max_length":2}]})%"#
      ),
      "50"
    );
  }

  #[test]
  fn coalesce_configurations_are_checked() {
    let err = |config: &str| Format::parse(&format!("%COALESCE({config})%"), false).unwrap_err();
    assert_eq!(
      Format::parse("%COALESCE%", false).unwrap_err(),
      "COALESCE requires parameters"
    );
    assert!(err("{").starts_with("COALESCE: failed to parse JSON configuration: "));
    assert_eq!(
      err("{}"),
      "COALESCE: JSON configuration must contain 'operators' array"
    );
    assert_eq!(
      err("[1]"),
      "COALESCE: JSON configuration must contain 'operators' array"
    );
    assert_eq!(
      err(r#"{"operators":1}"#),
      "COALESCE: 'operators' must be an array"
    );
    assert_eq!(
      err(r#"{"operators":[]}"#),
      "COALESCE: 'operators' array must not be empty"
    );
    let at = |i: usize, e: &str| format!("COALESCE: failed to parse operator at index {i}: {e}");
    assert_eq!(
      err(r#"{"operators":["ROUTE_NAME",1]}"#),
      at(
        1,
        "operator entry must be either a string (command name) or an object with 'command' field"
      )
    );
    assert_eq!(
      err(r#"{"operators":[{"param":"x"}]}"#),
      at(0, "operator object must have 'command' field")
    );
    assert_eq!(
      err(r#"{"operators":[{"command":1}]}"#),
      at(0, "operator object must have 'command' field")
    );
    assert_eq!(
      err(r#"{"operators":[{"command":"REQ","param":1}]}"#),
      at(0, "'param' field must be a string")
    );
    assert_eq!(
      err(r#"{"operators":[{"command":"REQ","param":"a","max_length":"2"}]}"#),
      at(0, "'max_length' field must be an integer")
    );
    assert_eq!(
      err(r#"{"operators":[{"command":"REQ","param":"a","max_length":1.5}]}"#),
      at(0, "'max_length' field must be an integer")
    );
    assert_eq!(
      err(r#"{"operators":[{"command":"REQ","param":"a","max_length":0}]}"#),
      at(0, "'max_length' must be a positive integer")
    );
    assert_eq!(
      err(r#"{"operators":["NOPE"]}"#),
      at(0, "unknown command: 'NOPE'")
    );
    assert_eq!(
      err(r#"{"operators":["REQ"]}"#),
      at(0, "REQ requires parameters")
    );
    assert_eq!(
      err(r#"{"operators":[{"command":"PROTOCOL","max_length":2}]}"#),
      at(0, "PROTOCOL does not take any parameters or length")
    );
    assert_eq!(
      err(r#"{"operators":["DOWNSTREAM_HANDSHAKE_DURATION"]}"#),
      at(
        0,
        "command %DOWNSTREAM_HANDSHAKE_DURATION% is not supported yet"
      )
    );
  }
}
