//! `envoy.access_loggers.http_grpc` and `envoy.access_loggers.tcp_grpc`: each stream's
//! `HTTPAccessLogEntry`, as `HttpGrpcAccessLog` fills it in, or `TCPAccessLogEntry`, as
//! `TcpGrpcAccessLog` does, goes to the `StreamAccessLogs` stream of the access log service.

use super::grpc::{put_bytes, Call, Logger, Settings, Stats, Threads};
use crate::format::{sanitize_utf8, Context};
use crate::headers::HeaderMap;
use crate::response_flags::ResponseFlag;
use crate::tracing::CustomTag;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::grpc_service::TargetSpecifier;
use envoy_types::pb::envoy::config::core::v3::{
  address,
  socket_address,
  Address,
  ApiVersion,
  GrpcService,
  RequestMethod,
  SocketAddress,
};
use envoy_types::pb::envoy::data::accesslog::v3::http_access_log_entry::HttpVersion;
use envoy_types::pb::envoy::data::accesslog::v3::response_flags::{unauthorized, Unauthorized};
use envoy_types::pb::envoy::data::accesslog::v3::tls_properties::certificate_properties::{
  subject_alt_name,
  SubjectAltName,
};
use envoy_types::pb::envoy::data::accesslog::v3::tls_properties::{
  CertificateProperties,
  TlsVersion,
};
use envoy_types::pb::envoy::data::accesslog::v3::{
  AccessLogCommon,
  ConnectionProperties,
  HttpAccessLogEntry,
  HttpRequestProperties,
  HttpResponseProperties,
  ResponseFlags,
  TcpAccessLogEntry,
  TlsProperties,
};
use envoy_types::pb::envoy::extensions::access_loggers::grpc::v3::{
  CommonGrpcAccessLogConfig,
  HttpGrpcAccessLogConfig,
  TcpGrpcAccessLogConfig,
};
use envoy_types::pb::google::protobuf::{
  Any,
  BoolValue,
  Duration as ProtoDuration,
  StringValue,
  Timestamp,
  UInt32Value,
};
use prost::{Message, Name};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// `GRPC_LOG_STATS_PREFIX`.
const STATS_PREFIX: &str = "access_logs.grpc_access_log.";

/// The server's node, as Envoy's gRPC access loggers identify it.
static LOCAL_NODE: OnceLock<Vec<u8>> = OnceLock::new();

/// Sets the server's node, a serialized `envoy.config.core.v3.Node`, once.
pub fn set_local_node(node: Vec<u8>) {
  let _ = LOCAL_NODE.set(node);
}

/// The server's node, serialized, once it is set.
pub fn local_node() -> &'static [u8] {
  LOCAL_NODE.get().map_or(&[][..], Vec::as_slice)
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

/// The checks of `CommonGrpcAccessLogConfig` and its `GrpcService` that its validation makes.
pub fn check_common(c: &CommonGrpcAccessLogConfig) -> Result<(), String> {
  const COMMON: &str = "CommonGrpcAccessLogConfig";
  if c.log_name.is_empty() {
    return Err(invalid(
      COMMON,
      "LogName",
      "value length must be at least 1 characters",
    ));
  }
  let Some(service) = &c.grpc_service else {
    return Err(invalid(COMMON, "GrpcService", "value is required"));
  };
  check_service(service).map_err(|e| embedded(COMMON, "GrpcService", e))?;
  if ApiVersion::try_from(c.transport_api_version).is_err() {
    return Err(invalid(
      COMMON,
      "TransportApiVersion",
      "value must be one of the defined enum values",
    ));
  }
  if c
    .buffer_flush_interval
    .as_ref()
    .is_some_and(|d| d.seconds < 0 || (d.seconds == 0 && d.nanos <= 0))
  {
    return Err(invalid(
      COMMON,
      "BufferFlushInterval",
      "value must be greater than 0s",
    ));
  }
  if crate::deprecated::is_api_v2(c.transport_api_version) {
    return Err(
      "V2 xDS transport protocol version is deprecated in the gRPC access log. The v2 xDS major \
       version has been removed and is no longer supported. See the advice in \
       https://www.envoyproxy.io/docs/envoy/latest/faq/api/envoy_v3."
        .to_string(),
    );
  }
  Ok(())
}

/// The checks of a `GrpcService`'s validation.
pub fn check_service(s: &GrpcService) -> Result<(), String> {
  match &s.target_specifier {
    Some(TargetSpecifier::EnvoyGrpc(t)) if t.cluster_name.is_empty() => Err(embedded(
      "GrpcService",
      "EnvoyGrpc",
      invalid(
        "EnvoyGrpc",
        "ClusterName",
        "value length must be at least 1 characters",
      ),
    )),
    Some(TargetSpecifier::GoogleGrpc(g)) if g.target_uri.is_empty() => Err(embedded(
      "GrpcService",
      "GoogleGrpc",
      invalid(
        "GoogleGrpc",
        "TargetUri",
        "value length must be at least 1 characters",
      ),
    )),
    Some(TargetSpecifier::GoogleGrpc(g)) if g.stat_prefix.is_empty() => Err(embedded(
      "GrpcService",
      "GoogleGrpc",
      invalid(
        "GoogleGrpc",
        "StatPrefix",
        "value length must be at least 1 characters",
      ),
    )),
    Some(_) => Ok(()),
    None => Err(invalid(
      "GrpcService",
      "TargetSpecifier",
      "value is required",
    )),
  }
}

/// `CommonPropertiesConfig`.
#[derive(Debug, Clone)]
pub struct CommonProperties {
  filter_states: Vec<String>,
  custom_tags: Vec<CustomTag>,
}

impl CommonProperties {
  pub fn new(c: &CommonGrpcAccessLogConfig) -> Result<Self, String> {
    Ok(Self {
      filter_states: c.filter_state_objects_to_log.clone(),
      custom_tags: c
        .custom_tags
        .iter()
        .map(crate::tracing::custom_tag)
        .collect::<Result<_, _>>()?,
    })
  }
}

/// The settings of a logger of `CommonGrpcAccessLogConfig`, `GrpcAccessLoggerImpl`'s, whose entries
/// are field `entries_field` of its messages.
fn settings(c: &CommonGrpcAccessLogConfig, entries_field: u32) -> Settings {
  let mut identifier = Vec::new();
  put_bytes(&mut identifier, 1, local_node());
  if !c.log_name.is_empty() {
    put_bytes(&mut identifier, 2, c.log_name.as_bytes());
  }
  Settings {
    grpc_service: c
      .grpc_service
      .as_ref()
      .map(Message::encode_to_vec)
      .unwrap_or_default(),
    service: "envoy.service.accesslog.v3.AccessLogService",
    method: "StreamAccessLogs",
    retry_policy: c
      .grpc_stream_retry_policy
      .as_ref()
      .map(Message::encode_to_vec)
      .unwrap_or_default(),
    call: Call::Streaming {
      identifier,
      entries_field,
    },
    flush_interval: c
      .buffer_flush_interval
      .as_ref()
      .map_or(Duration::from_millis(1000), |d| {
        Duration::from_millis(crate::router::millis(d))
      }),
    max_buffer_bytes: c.buffer_size_bytes.map_or(16384, |v| u64::from(v.value)),
    // `http_logs`.
    checked: entries_field == 2,
    stats: Stats::define(STATS_PREFIX),
  }
}

/// `HttpGrpcAccessLog` or `TcpGrpcAccessLog`.
pub struct GrpcLog {
  logger: Arc<Logger>,
  common: CommonProperties,
  entry: Entry,
}

/// What a log's entries are.
enum Entry {
  /// `HTTPAccessLogEntry`, with the headers and trailers it names.
  Http {
    request_headers: Vec<Vec<u8>>,
    response_headers: Vec<Vec<u8>>,
    response_trailers: Vec<Vec<u8>>,
  },
  /// `TCPAccessLogEntry`.
  Tcp,
}

impl std::fmt::Debug for GrpcLog {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("GrpcLog").finish_non_exhaustive()
  }
}

/// Checks the `common_config` of a `message`.
fn check_config(message: &str, common: Option<&CommonGrpcAccessLogConfig>) -> Result<(), String> {
  let Some(common) = common else {
    return Err(invalid(message, "CommonConfig", "value is required"));
  };
  check_common(common).map_err(|e| {
    if e.contains("ValidationError.") {
      embedded(message, "CommonConfig", e)
    } else {
      e
    }
  })?;
  CommonProperties::new(common)?;
  Ok(())
}

/// Checks an `HttpGrpcAccessLogConfig`.
pub fn check(c: &HttpGrpcAccessLogConfig) -> Result<(), String> {
  check_config("HttpGrpcAccessLogConfig", c.common_config.as_ref())
}

/// Checks a `TcpGrpcAccessLogConfig`.
pub fn check_tcp(c: &TcpGrpcAccessLogConfig) -> Result<(), String> {
  check_config("TcpGrpcAccessLogConfig", c.common_config.as_ref())
}

fn lower(names: &[String]) -> Vec<Vec<u8>> {
  names
    .iter()
    .map(|n| n.to_ascii_lowercase().into_bytes())
    .collect()
}

impl GrpcLog {
  pub fn http(c: &HttpGrpcAccessLogConfig, threads: Arc<dyn Threads>) -> Result<Self, String> {
    check(c)?;
    let entry = Entry::Http {
      request_headers: lower(&c.additional_request_headers_to_log),
      response_headers: lower(&c.additional_response_headers_to_log),
      response_trailers: lower(&c.additional_response_trailers_to_log),
    };
    Self::new(c.common_config.as_ref(), entry, threads)
  }

  pub fn tcp(c: &TcpGrpcAccessLogConfig, threads: Arc<dyn Threads>) -> Result<Self, String> {
    check_tcp(c)?;
    Self::new(c.common_config.as_ref(), Entry::Tcp, threads)
  }

  fn new(
    common: Option<&CommonGrpcAccessLogConfig>,
    entry: Entry,
    threads: Arc<dyn Threads>,
  ) -> Result<Self, String> {
    let common = common.cloned().unwrap_or_default();
    // `GrpcAccessLoggerCacheImpl` keys its loggers by their configuration and type, and their
    // entries are `http_logs` or `tcp_logs`.
    let (kind, entries_field) = match entry {
      Entry::Http { .. } => ("http", 2),
      Entry::Tcp => ("tcp", 3),
    };
    let key = [kind.as_bytes(), b":", &common.encode_to_vec()].concat();
    Ok(Self {
      logger: Logger::shared(threads, key, || settings(&common, entries_field)),
      common: CommonProperties::new(&common)?,
      entry,
    })
  }

  pub fn logger(&self) -> &Arc<Logger> {
    &self.logger
  }

  /// `HttpGrpcAccessLog::emitLog` or `TcpGrpcAccessLog::emitLog`.
  pub fn log(&self, ctx: &Context) {
    let entry = match &self.entry {
      Entry::Http {
        request_headers,
        response_headers,
        response_trailers,
      } => self
        .http_entry(ctx, request_headers, response_headers, response_trailers)
        .encode_to_vec(),
      Entry::Tcp => with(|e: &mut TcpAccessLogEntry| {
        e.common_properties = Some(common_properties(&self.common, ctx));
        e.connection_properties = Some(with(|p: &mut ConnectionProperties| {
          p.received_bytes = ctx.info.bytes_received;
          p.sent_bytes = ctx.info.bytes_sent;
        }));
      })
      .encode_to_vec(),
    };
    self.logger.log(entry);
  }

  fn http_entry(
    &self,
    ctx: &Context,
    request_header_names: &[Vec<u8>],
    response_header_names: &[Vec<u8>],
    response_trailer_names: &[Vec<u8>],
  ) -> HttpAccessLogEntry {
    let info = ctx.info;
    let empty = HeaderMap::default();
    let request_headers = ctx.request_headers.unwrap_or(&empty);
    let text = |v: &[u8]| String::from_utf8(sanitize_utf8(v)).unwrap_or_default();
    let header = |name: &[u8]| request_headers.get(name).map(text).unwrap_or_default();
    let logged = |headers: &HeaderMap, names: &[Vec<u8>]| {
      names
        .iter()
        .filter_map(|n| {
          let values = headers.get_all(n);
          (!values.is_empty()).then(|| {
            (
              String::from_utf8_lossy(n).into_owned(),
              text(&values.join(&b","[..])),
            )
          })
        })
        .collect()
    };
    let request = with(|r: &mut HttpRequestProperties| {
      r.scheme = header(b":scheme");
      r.authority = header(b":authority");
      r.path = header(b":path");
      r.user_agent = header(b"user-agent");
      r.referer = header(b"referer");
      r.forwarded_for = header(b"x-forwarded-for");
      r.request_id = header(b"x-request-id");
      r.original_path = header(b"x-envoy-original-path");
      r.request_headers_bytes = byte_size(request_headers);
      r.request_body_bytes = info.bytes_received;
      if let Some(m) = request_headers.get(b":method") {
        r.request_method = RequestMethod::from_str_name(&text(m)).map_or(0, |m| m as i32);
      }
      r.request_headers = logged(request_headers, request_header_names);
    });
    let response_headers = ctx.response_headers.unwrap_or(&empty);
    let response_trailers = ctx.response_trailers.unwrap_or(&empty);
    let response = with(|r: &mut HttpResponseProperties| {
      r.response_code = info
        .response_code
        .map(|code| with(|v: &mut UInt32Value| v.value = code));
      r.response_code_details = info.response_code_details.unwrap_or("").to_string();
      r.response_headers_bytes = byte_size(response_headers);
      r.response_body_bytes = info.bytes_sent;
      r.response_headers = logged(response_headers, response_header_names);
      r.response_trailers = logged(response_trailers, response_trailer_names);
    });
    with(|e: &mut HttpAccessLogEntry| {
      e.common_properties = Some(common_properties(&self.common, ctx));
      e.protocol_version = if info.http2 {
        HttpVersion::Http2
      } else if info.http10 {
        HttpVersion::Http10
      } else {
        HttpVersion::Http11
      } as i32;
      e.request = Some(request);
      e.response = Some(response);
    })
  }
}

/// `HeaderMap::byteSize`: the sizes of the keys and values.
fn byte_size(h: &HeaderMap) -> u64 {
  h.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum()
}

/// `Network::Utility::addressToProtobufAddress`.
pub fn address(a: SocketAddr) -> Address {
  with(|address: &mut Address| {
    address.address = Some(address::Address::SocketAddress(with(
      |s: &mut SocketAddress| {
        s.address = a.ip().to_string();
        s.port_specifier = Some(socket_address::PortSpecifier::PortValue(u32::from(
          a.port(),
        )));
      },
    )))
  })
}

fn duration(ns: u64) -> ProtoDuration {
  with(|d: &mut ProtoDuration| {
    d.seconds = (ns / 1_000_000_000) as i64;
    d.nanos = (ns % 1_000_000_000) as i32;
  })
}

/// `Utility::extractCommonAccessLogProperties`.
pub fn common_properties(config: &CommonProperties, ctx: &Context) -> AccessLogCommon {
  let info = ctx.info;
  let mut c = AccessLogCommon::default();
  c.downstream_remote_address = info.remote.map(address);
  c.downstream_direct_remote_address = info.direct_remote.map(address);
  c.downstream_local_address = info.local.map(address);
  c.start_time = Some(with(|t: &mut Timestamp| {
    t.seconds = (info.start_ms / 1000) as i64;
    t.nanos = ((info.start_ms % 1000) * 1_000_000) as i32;
  }));
  let mut tls = None::<TlsProperties>;
  if !info.requested_server_name.is_empty() {
    tls.get_or_insert_with(Default::default).tls_sni_hostname =
      String::from_utf8(sanitize_utf8(info.requested_server_name.as_bytes())).unwrap_or_default();
  }
  if let Some(certs) = info.certificates {
    let t = tls.get_or_insert_with(Default::default);
    let sans = |sans: &[String]| {
      sans
        .iter()
        .map(|s| {
          with(|san: &mut SubjectAltName| {
            san.san = Some(subject_alt_name::San::Uri(
              String::from_utf8(sanitize_utf8(s.as_bytes())).unwrap_or_default(),
            ))
          })
        })
        .collect()
    };
    t.local_certificate_properties = Some(with(|p: &mut CertificateProperties| {
      p.subject_alt_name = sans(&certs.local_uri_sans);
      p.subject =
        String::from_utf8(sanitize_utf8(certs.local_subject.as_bytes())).unwrap_or_default();
    }));
    t.peer_certificate_properties = Some(with(|p: &mut CertificateProperties| {
      p.subject_alt_name = sans(&certs.peer_uri_sans);
      p.subject = certs.peer_subject.clone();
      p.issuer = String::from_utf8(sanitize_utf8(certs.peer_issuer.as_bytes())).unwrap_or_default();
    }));
    t.tls_version = match certs.tls_version.as_str() {
      "TLSv1" => TlsVersion::TlSv1,
      "TLSv1.1" => TlsVersion::TlSv11,
      "TLSv1.2" => TlsVersion::TlSv12,
      "TLSv1.3" => TlsVersion::TlSv13,
      _ => TlsVersion::VersionUnspecified,
    } as i32;
  }
  c.tls_properties = tls;
  let timing = &info.timing;
  let since_start = |t: Option<u64>| t.map(|t| duration(t.saturating_sub(timing.start)));
  c.duration = since_start(timing.end);
  c.time_to_last_rx_byte = since_start(timing.last_downstream_rx);
  c.time_to_first_upstream_tx_byte = since_start(timing.first_upstream_tx);
  c.time_to_last_upstream_tx_byte = since_start(timing.last_upstream_tx);
  c.time_to_first_upstream_rx_byte = since_start(timing.first_upstream_rx);
  c.time_to_last_upstream_rx_byte = since_start(timing.last_upstream_rx);
  c.time_to_first_downstream_tx_byte = since_start(timing.first_downstream_tx);
  c.time_to_last_downstream_tx_byte = since_start(timing.last_downstream_tx);
  if info.upstream_info {
    if let Some(host) = info.upstream_host {
      c.upstream_remote_address = host.socket_address().map(address);
      c.upstream_cluster = info.cluster.unwrap_or("").to_string();
    }
    c.upstream_local_address = info.upstream_local.map(address);
    c.upstream_transport_failure_reason = info
      .upstream_transport_failure_reason
      .unwrap_or("")
      .to_string();
  }
  c.route_name = info.route_name.unwrap_or("").to_string();
  c.upstream_request_attempt_count = info.attempt_count.unwrap_or(0);
  let flags = response_flags(info.response_flags);
  if flags != ResponseFlags::default() {
    c.response_flags = Some(flags);
  }
  if let Some(m) = info
    .dynamic_metadata
    .filter(|m| !m.filter_metadata.is_empty())
  {
    c.metadata = Some(m.clone());
  }
  if let Some(state) = info.filter_state {
    for key in &config.filter_states {
      if let Some(any) = filter_state_any(state, key) {
        c.filter_state_objects.insert(key.clone(), any);
      }
    }
  }
  for tag in &config.custom_tags {
    let value = tag.value(ctx, info.route_metadata);
    if !value.is_empty() {
      c.custom_tags
        .entry(tag.name.clone())
        .or_insert_with(|| String::from_utf8_lossy(&value).into_owned());
    }
  }
  if let Some(id) = ctx.request_headers.and_then(|h| h.get(b"x-request-id")) {
    c.stream_id = String::from_utf8_lossy(id).into_owned();
  }
  c.access_log_type = info.log_type as i32;
  c
}

/// `serializeAsProto` of a filter state object, packed.
fn filter_state_any(state: &crate::filter_state::FilterState, key: &str) -> Option<Any> {
  use crate::filter_state::Object;
  let pack = |type_url: String, value: Vec<u8>| {
    with(|a: &mut Any| {
      a.type_url = type_url;
      a.value = value;
    })
  };
  let string = |b: &[u8]| {
    with(|v: &mut StringValue| v.value = String::from_utf8_lossy(b).into_owned()).encode_to_vec()
  };
  match state.get(key) {
    Some(Object::Bytes(b) | Object::HashableBytes(b)) => {
      Some(pack(StringValue::type_url(), string(b)))
    },
    Some(Object::Bool(value)) => Some(pack(
      BoolValue::type_url(),
      with(|v: &mut BoolValue| v.value = *value).encode_to_vec(),
    )),
    Some(_) => None,
    None => state
      .bytes(key)
      .map(|b| pack(StringValue::type_url(), string(&b))),
  }
}

/// `responseFlagsToAccessLogResponseFlags`.
fn response_flags(flags: Option<&crate::response_flags::ResponseFlags>) -> ResponseFlags {
  let mut f = ResponseFlags::default();
  let Some(flags) = flags else {
    return f;
  };
  for flag in flags.iter() {
    use ResponseFlag::*;
    match flag {
      FailedLocalHealthCheck => f.failed_local_healthcheck = true,
      NoHealthyUpstream => f.no_healthy_upstream = true,
      UpstreamRequestTimeout => f.upstream_request_timeout = true,
      LocalReset => f.local_reset = true,
      UpstreamRemoteReset => f.upstream_remote_reset = true,
      UpstreamConnectionFailure => f.upstream_connection_failure = true,
      UpstreamConnectionTermination => f.upstream_connection_termination = true,
      UpstreamOverflow => f.upstream_overflow = true,
      NoRouteFound => f.no_route_found = true,
      DelayInjected => f.delay_injected = true,
      FaultInjected => f.fault_injected = true,
      RateLimited => f.rate_limited = true,
      UnauthorizedExternalService => {
        f.unauthorized_details = Some(with(|u: &mut Unauthorized| {
          u.reason = unauthorized::Reason::ExternalService as i32
        }))
      },
      RateLimitServiceError => f.rate_limit_service_error = true,
      DownstreamConnectionTermination => f.downstream_connection_termination = true,
      UpstreamRetryLimitExceeded => f.upstream_retry_limit_exceeded = true,
      StreamIdleTimeout => f.stream_idle_timeout = true,
      InvalidEnvoyRequestHeaders => f.invalid_envoy_request_headers = true,
      DownstreamProtocolError => f.downstream_protocol_error = true,
      UpstreamMaxStreamDurationReached => f.upstream_max_stream_duration_reached = true,
      ResponseFromCacheFilter => f.response_from_cache_filter = true,
      NoFilterConfigFound => f.no_filter_config_found = true,
      DurationTimeout => f.duration_timeout = true,
      UpstreamProtocolError => f.upstream_protocol_error = true,
      NoClusterFound => f.no_cluster_found = true,
      OverloadManager => f.overload_manager = true,
      DnsResolutionFailed => f.dns_resolution_failure = true,
      DownstreamRemoteReset => f.downstream_remote_reset = true,
      DropOverLoad | UnconditionalDropOverload => {},
    }
  }
  f
}

#[cfg(test)]
mod tests;
