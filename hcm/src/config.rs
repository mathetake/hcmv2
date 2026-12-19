//! The configuration of HCM v2 is Envoy's `HttpConnectionManager`, given as the network filter's
//! `filter_config` with its `@type` as is. Envoy hands the module the serialized proto.
//!
//! Fields that HCM v2 does not act on yet are reported by [`Config::unsupported`] rather than
//! rejected, so that existing configurations load.

use crate::codec::http1::Http1Settings;
use crate::codec::UnderscoreAction;
use crate::request_headers::{
  CidrRange,
  ClientCertDetails,
  ForwardClientCert,
  ForwardClientCertMatcher,
  HeaderSettings,
  InternalAddresses,
  IpDetection,
  UserAgent,
};
use crate::path::{EscapedSlashes, PathSettings, StripPort};
use crate::proxy_status::ProxyStatus;
use crate::router::mutation::HeaderMutationRules;
use crate::router::match_tree::{typed_value, unknown_extension, Inputs, MatchTree};
use crate::router::scoped::{Extract, HeaderValueExtractor, ScopeConfig, ScopedRoutesConfig};
use crate::router::{self, millis, RouterSettings, StrictHeader};
use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutation;
use crate::runtime;
use crate::upgrade::UpgradeConfig;
use envoy_types::pb::envoy::config::accesslog::v3::AccessLog;
use envoy_types::pb::envoy::config::core::v3::http1_protocol_options as http1;
use envoy_types::pb::envoy::config::core::v3::http_protocol_options::HeadersWithUnderscoresAction;
use envoy_types::pb::envoy::config::core::v3::scheme_header_transformation::Transformation;
use envoy_types::pb::envoy::config::route::v3::RouteConfiguration;
use envoy_types::pb::envoy::r#type::v3::Percent;
use envoy_types::pb::envoy::extensions::http::original_ip_detection::{
  custom_header::v3::CustomHeaderConfig,
  xff::v3::XffConfig,
};
use envoy_types::pb::envoy::extensions::filters::http::router::v3::Router;
use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
  http_connection_manager::{
    CodecType,
    ForwardClientCertConfig,
    ForwardClientCertDetails,
    ForwardClientCertFormat,
    PathWithEscapedSlashesAction,
    RouteSpecifier,
    ServerHeaderTransformation,
    SetCurrentClientCertDetails,
    StripPortMode,
  },
  http_filter::ConfigType,
  HttpConnectionManager,
  HttpFilter as HttpFilterProto,
  LocalReplyConfig,
  scoped_routes,
  ScopedRoutes,
};
use envoy_types::pb::xds::r#type::matcher::v3::Matcher as XdsMatcher;
use prost::{Message, Name};
use std::time::Duration;

pub const ROUTER_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";

/// The server's node, which `add_user_agent` and `proxy_status_config.use_node_id` name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalNode {
  pub id: String,
  pub cluster: String,
  /// Its IP address as Envoy writes it, empty if its address is not an IP address, and none
  /// where Envoy gave no node.
  pub address: Option<Box<str>>,
}

/// `rds`: the route configuration that a config source serves.
#[derive(Debug, Clone, PartialEq)]
pub struct Rds {
  /// The serialized `config_source`.
  pub config_source: Vec<u8>,
  pub route_config_name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
  pub stat_prefix: String,
  /// The `server` response header.
  pub server_name: String,
  /// The static `route_config`, or empty under `rds` or `scoped_routes`.
  pub route_config: RouteConfiguration,
  pub rds: Option<Rds>,
  pub scoped_routes: Option<ScopedRoutesConfig>,
  /// The HTTP filters before the router, which HCM v2 itself stands for.
  pub http_filters: Vec<HttpFilter>,
  pub router: RouterSettings,
  pub headers: HeaderSettings,
  /// `tracing`, with Envoy's null tracer.
  pub tracing: Option<crate::tracing::TracingConfig>,
  pub server_header: ServerHeader,
  pub path: PathSettings,
  pub max_request_headers_kb: u32,
  pub max_request_headers_count: u32,
  pub headers_with_underscores: UnderscoreAction,
  /// `common_http_protocol_options.max_requests_per_connection`, 0 for no limit.
  pub max_requests_per_connection: u32,
  /// How long the connection waits for the client to close first after an error reply.
  pub delayed_close_timeout: Duration,
  /// Upstream PROXY protocol transport sockets send the downstream connection's addresses.
  pub add_proxy_protocol_connection_state: bool,
  pub timeouts: TimeoutSettings,
  /// `upgrade_configs`.
  pub upgrades: Vec<UpgradeConfig>,
  /// The filters before the router that upgrade configs have for their types instead of
  /// `http_filters`.
  pub upgrade_filters: Vec<(String, Vec<HttpFilter>)>,
  /// Checked by [`crate::local_reply::LocalReplyConfig::new`].
  pub local_reply_config: Option<LocalReplyConfig>,
  /// Checked by [`crate::access_log::parse`].
  pub access_log: Vec<AccessLog>,
  /// The router's `upstream_log`, checked by [`crate::access_log::parse`].
  pub upstream_log: Vec<AccessLog>,
  /// The `upstream_log` of the router of each of `upgrade_filters`, in its order.
  pub upgrade_upstream_logs: Vec<Vec<AccessLog>>,
  /// `http_protocol_options`.
  pub http1: Http1Settings,
  pub http2: crate::codec::http2::Http2Settings,
  pub codec_type: crate::multiplex::CodecType,
  /// Upstream informational responses reach the client, which HCM v2 otherwise answers itself.
  pub proxy_100_continue: bool,
  pub append_local_overload: bool,
  /// `proxy_status_config`.
  pub proxy_status: Option<ProxyStatus>,
  pub access_log_flush: AccessLogFlush,
  /// The mutations of `early_header_mutation_extensions`, checked by
  /// [`HeaderMutationRules::new`].
  pub early_header_mutations: Vec<HeaderMutation>,
  /// The names of the fields that are set but that HCM v2 does not act on yet.
  pub unsupported: Vec<&'static str>,
  /// The route configuration fields that are set but not acted on.
  pub ignored_route_fields: Vec<String>,
}

/// The connection and stream timeouts in milliseconds, 0 for none, as the HCM defaults them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutSettings {
  /// `common_http_protocol_options.idle_timeout`: an idle connection drains, then closes.
  pub idle_ms: u64,
  /// `common_http_protocol_options.max_connection_duration`.
  pub max_connection_duration_ms: u64,
  /// `common_http_protocol_options.max_connection_duration_jitter`: the most the duration is
  /// extended by, at random.
  pub max_connection_duration_jitter_ms: u64,
  /// `http1_safe_max_connection_duration`: the connection closes after its next request instead
  /// of draining.
  pub http1_safe_max_connection_duration: bool,
  /// `drain_timeout`: how long a draining connection stays open.
  pub drain_ms: u64,
  /// `drain_timeout_jitter`: the most a connection's drain is extended by, at random.
  pub drain_jitter_ms: u64,
  /// `stream_idle_timeout`.
  pub stream_idle_ms: u64,
  /// `stream_flush_timeout`, or else the stream idle timeout: how long the rest of an HTTP/2
  /// response may wait for the client's window once it ended.
  pub stream_flush_ms: u64,
  /// `request_timeout`: until the request is complete.
  pub request_ms: u64,
  /// `request_headers_timeout`: until the request headers are complete.
  pub request_headers_ms: u64,
  /// `common_http_protocol_options.max_stream_duration`.
  pub max_stream_duration_ms: u64,
}

impl Default for TimeoutSettings {
  fn default() -> Self {
    Self {
      idle_ms: 3_600_000,
      max_connection_duration_ms: 0,
      max_connection_duration_jitter_ms: 0,
      http1_safe_max_connection_duration: false,
      drain_ms: 5000,
      drain_jitter_ms: 0,
      stream_idle_ms: 300_000,
      stream_flush_ms: 300_000,
      request_ms: 0,
      request_headers_ms: 0,
      max_stream_duration_ms: 0,
    }
  }
}

impl TimeoutSettings {
  /// No timeouts at all.
  pub fn none() -> Self {
    Self {
      idle_ms: 0,
      stream_idle_ms: 0,
      stream_flush_ms: 0,
      ..Default::default()
    }
  }

  fn new(hcm: &HttpConnectionManager) -> Self {
    type Pb = envoy_types::pb::google::protobuf::Duration;
    let ms = |d: &Option<Pb>, default: u64| d.as_ref().map_or(default, millis);
    let common = hcm.common_http_protocol_options.unwrap_or_default();
    let d = Self::default();
    let jitter = |ms: u64, percent: &Option<Percent>| match percent {
      Some(p) if p.value > 0.0 => (ms as f64 * p.value / 100.0).ceil() as u64,
      _ => 0,
    };
    let drain_ms = ms(&hcm.drain_timeout, d.drain_ms);
    let duration_ms = ms(&common.max_connection_duration, 0);
    let stream_idle_ms = ms(&hcm.stream_idle_timeout, d.stream_idle_ms);
    Self {
      idle_ms: ms(&common.idle_timeout, d.idle_ms),
      max_connection_duration_ms: duration_ms,
      max_connection_duration_jitter_ms: jitter(
        duration_ms,
        &common.max_connection_duration_jitter,
      ),
      http1_safe_max_connection_duration: hcm.http1_safe_max_connection_duration,
      drain_ms,
      drain_jitter_ms: jitter(drain_ms, &hcm.drain_timeout_jitter),
      stream_idle_ms,
      stream_flush_ms: ms(&hcm.stream_flush_timeout, stream_idle_ms),
      request_ms: ms(&hcm.request_timeout, 0),
      request_headers_ms: ms(&hcm.request_headers_timeout, 0),
      max_stream_duration_ms: ms(&common.max_stream_duration, 0),
    }
  }
}

/// `server_header_transformation`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ServerHeader {
  #[default]
  Overwrite,
  AppendIfAbsent,
  PassThrough,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HttpFilter {
  pub name: String,
  pub type_url: String,
  /// The serialized `typed_config`.
  pub config: Vec<u8>,
  pub is_optional: bool,
  /// Disabled unless a route enables it.
  pub disabled: bool,
}

impl Config {
  pub fn parse(bytes: &[u8], node: &LocalNode) -> Result<Self, String> {
    let bytes = crate::typed_struct::expand(
      "envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
      bytes,
    )?;
    let hcm = HttpConnectionManager::decode(&bytes[..]).map_err(|e| {
      format!("invalid hcm_v2 configuration: not a serialized HttpConnectionManager: {e}")
    })?;
    crate::deprecated::http_connection_manager(&hcm)?;
    let codec_type = match CodecType::try_from(hcm.codec_type) {
      Ok(CodecType::Auto) => crate::multiplex::CodecType::Auto,
      Ok(CodecType::Http1) => crate::multiplex::CodecType::Http1,
      Ok(CodecType::Http2) => crate::multiplex::CodecType::Http2,
      _ => {
        return Err(format!(
          "codec_type {} is not supported yet: HCM v2 speaks HTTP/1.1 and HTTP/2",
          CodecType::try_from(hcm.codec_type).map_or("unknown", |c| c.as_str_name())
        ))
      },
    };
    // Envoy builds without the universal header validator.
    if let Some(v) = &hcm.typed_header_validation_config {
      return Err(format!(
        "This Envoy binary does not support header validator extensions.: '{}'",
        v.name
      ));
    }
    if hcm
      .common_http_protocol_options
      .as_ref()
      .is_some_and(|o| o.max_response_headers_kb.is_some())
    {
      return Err(
        "Error: max_response_headers_kb cannot be set on http_connection_manager.".to_string(),
      );
    }
    let mut scoped_routes = None;
    let (route_config, rds) = match &hcm.route_specifier {
      Some(RouteSpecifier::RouteConfig(rc)) => (rc.clone(), None),
      Some(RouteSpecifier::Rds(rds)) => {
        // `validateRds`. A name of the xDS-TP scheme takes its config source from the
        // bootstrap, which a module cannot read.
        let Some(source) = &rds.config_source else {
          if rds.route_config_name.starts_with("xdstp:") {
            return Err(
              "rds: an xDS-TP based 'route_config_name' needs a 'config_source': the bootstrap's \
               config sources are out of HCM v2's reach"
                .to_string(),
            );
          }
          return Err(
            "An RDS config must have either a 'config_source' or an xDS-TP based \
             'route_config_name'"
              .to_string(),
          );
        };
        let rds = Rds {
          config_source: source.encode_to_vec(),
          route_config_name: rds.route_config_name.clone(),
        };
        (RouteConfiguration::default(), Some(rds))
      },
      Some(RouteSpecifier::ScopedRoutes(sr)) => {
        scoped_routes = Some(scoped(sr).map_err(|e| format!("scoped_routes: {e}"))?);
        (RouteConfiguration::default(), None)
      },
      None => return Err("route_config is required".to_string()),
      Some(_) => return Err("this route specifier is not supported yet".to_string()),
    };
    let (http_filters, router) = http_filters(&hcm.http_filters)?;
    let (upgrades, upgrade_chains) = upgrades(&hcm)?;
    let without_logs = |r: &Router| {
      let mut r = r.clone();
      r.upstream_log.clear();
      r
    };
    let upgrade_routers = upgrade_chains
      .iter()
      .any(|(_, _, r)| without_logs(r) != without_logs(&router));
    let mut upgrade_upstream_logs = Vec::new();
    for (t, _, r) in &upgrade_chains {
      for c in &r.upstream_log {
        crate::access_log::parse(c)
          .map_err(|e| format!("upgrade_configs '{t}': router: upstream_log: {e}"))?;
      }
      upgrade_upstream_logs.push(r.upstream_log.clone());
    }
    let upgrade_filters = upgrade_chains
      .into_iter()
      .map(|(t, filters, _)| (t, filters))
      .collect();
    let common = hcm.common_http_protocol_options.unwrap_or_default();
    let mut headers = header_settings(&hcm)?;
    headers.node_address = node.address.clone();
    if hcm.add_user_agent.as_ref().is_some_and(|v| v.value) {
      headers.user_agent = Some(UserAgent {
        cluster: node.cluster.clone(),
        node: node.id.clone(),
      });
    }
    if let Some(c) = &hcm.local_reply_config {
      crate::local_reply::LocalReplyConfig::new(c)
        .map_err(|e| format!("local_reply_config: {e}"))?;
    }
    for c in &hcm.access_log {
      crate::access_log::parse(c).map_err(|e| format!("access_log: {e}"))?;
    }
    for c in &router.upstream_log {
      crate::access_log::parse(c).map_err(|e| format!("router: upstream_log: {e}"))?;
    }
    let upstream_log_options = router.upstream_log_options.unwrap_or_default();
    let upstream_log_flush_interval_ms = match &upstream_log_options.upstream_log_flush_interval {
      Some(d) if millis(d) == 0 => {
        return Err("router: upstream_log_flush_interval must be at least 1ms".to_string())
      },
      Some(d) => millis(d),
      None => 0,
    };
    let server_name = if hcm.server_name.is_empty() {
      "envoy".to_string()
    } else {
      hcm.server_name.clone()
    };
    Ok(Self {
      stat_prefix: hcm.stat_prefix.clone(),
      early_header_mutations: early_header_mutations(&hcm)?,
      access_log_flush: access_log_flush(&hcm)?,
      proxy_status: hcm
        .proxy_status_config
        .as_ref()
        .map(|c| ProxyStatus::new(c, &server_name, &node.id)),
      server_name,
      ignored_route_fields: match &scoped_routes {
        Some(s) => s
          .scopes
          .iter()
          .flat_map(|scope| router::ignored_fields(&scope.route_configuration))
          .fold(Vec::new(), |mut fields, field| {
            if !fields.contains(&field) {
              fields.push(field);
            }
            fields
          }),
        None => router::ignored_fields(&route_config),
      },
      route_config,
      rds,
      scoped_routes,
      http_filters,
      router: RouterSettings {
        suppress_envoy_headers: router.suppress_envoy_headers,
        respect_expected_rq_timeout: router.respect_expected_rq_timeout,
        dynamic_stats_disabled: router.dynamic_stats.as_ref().is_some_and(|v| !v.value),
        suppress_grpc_request_failure_code_stats: router.suppress_grpc_request_failure_code_stats,
        strict_check_headers: strict_check_headers(&router)?,
        upstream_log_on_stream: upstream_log_options.flush_upstream_log_on_upstream_stream,
        upstream_log_flush_interval_ms,
        reject_connect_request_early_data: router
          .reject_connect_request_early_data
          .as_ref()
          .is_some_and(|v| v.value),
      },
      headers,
      tracing: tracing(&hcm)?,
      server_header: match ServerHeaderTransformation::try_from(hcm.server_header_transformation) {
        Ok(ServerHeaderTransformation::AppendIfAbsent) => ServerHeader::AppendIfAbsent,
        Ok(ServerHeaderTransformation::PassThrough) => ServerHeader::PassThrough,
        _ => ServerHeader::Overwrite,
      },
      path: path_settings(&hcm)?,
      max_request_headers_kb: hcm.max_request_headers_kb.as_ref().map_or(60, |v| v.value),
      max_request_headers_count: common.max_headers_count.as_ref().map_or(100, |v| v.value),
      headers_with_underscores: underscore_action(common.headers_with_underscores_action),
      max_requests_per_connection: common
        .max_requests_per_connection
        .as_ref()
        .map_or(0, |v| v.value),
      delayed_close_timeout: hcm.delayed_close_timeout.as_ref().map_or(
        Duration::from_secs(1),
        |d| {
          Duration::new(
            u64::try_from(d.seconds).unwrap_or(0),
            u32::try_from(d.nanos).unwrap_or(0),
          )
        },
      ),
      add_proxy_protocol_connection_state: hcm
        .add_proxy_protocol_connection_state
        .as_ref()
        .is_none_or(|v| v.value),
      timeouts: TimeoutSettings::new(&hcm),
      upgrades,
      upgrade_filters,
      local_reply_config: hcm.local_reply_config.clone(),
      access_log: hcm.access_log.clone(),
      upstream_log: router.upstream_log.clone(),
      upgrade_upstream_logs,
      http1: Http1Settings {
        // Newer than the generated types: `http_protocol_options` (8) is read for it as it was
        // sent.
        reject_obsolete_line_folding: wrapped_bool(&bytes, &[8, 12]).unwrap_or(false),
        ..http1_settings(&hcm)?
      },
      http2: http2_settings(&hcm)?,
      codec_type,
      proxy_100_continue: hcm.proxy_100_continue,
      append_local_overload: hcm.append_local_overload,
      unsupported: unsupported_http1_fields(&hcm)
        .into_iter()
        .chain(unsupported_fields(hcm))
        .chain(unsupported_router_fields(router))
        .chain(upgrade_routers.then_some("upgrade_configs.filters (router)"))
        .collect(),
    })
  }
}

/// An upgrade config's own filters and router.
type UpgradeChain = (String, Vec<HttpFilter>, Router);

fn upgrades(
  hcm: &HttpConnectionManager,
) -> Result<(Vec<UpgradeConfig>, Vec<UpgradeChain>), String> {
  let mut upgrades: Vec<UpgradeConfig> = Vec::new();
  let mut chains = Vec::new();
  for u in &hcm.upgrade_configs {
    let name = &u.upgrade_type;
    if upgrades
      .iter()
      .any(|c| c.upgrade_type.eq_ignore_ascii_case(name))
    {
      return Err(format!(
        "Error: multiple upgrade configs with the same name: '{name}'"
      ));
    }
    if !u.filters.is_empty() {
      let (filters, router) =
        http_filters(&u.filters).map_err(|e| format!("upgrade_configs '{name}': {e}"))?;
      chains.push((name.clone(), filters, router));
    }
    upgrades.push(UpgradeConfig {
      upgrade_type: name.clone(),
      enabled: u.enabled.as_ref().is_none_or(|v| v.value),
    });
  }
  Ok((upgrades, chains))
}

fn path_settings(hcm: &HttpConnectionManager) -> Result<PathSettings, String> {
  let strip_any = matches!(
    hcm.strip_port_mode,
    Some(StripPortMode::StripAnyHostPort(true))
  );
  if strip_any && hcm.strip_matching_host_port {
    return Err(
      "Error: Only one of `strip_matching_host_port` or `strip_any_host_port` can be set."
        .to_string(),
    );
  }
  let random = || uuid::Uuid::new_v4().as_u64_pair().0;
  let escaped_slashes_enabled = runtime::fraction_enabled(
    "http_connection_manager.path_with_escaped_slashes_action_enabled",
    (100, 100),
    random(),
  );
  let action = PathWithEscapedSlashesAction::try_from(hcm.path_with_escaped_slashes_action);
  Ok(PathSettings {
    normalize_path: match &hcm.normalize_path {
      Some(v) => v.value,
      None => runtime::percent_enabled("http_connection_manager.normalize_path", 0, random),
    },
    merge_slashes: hcm.merge_slashes,
    escaped_slashes: match action {
      _ if !escaped_slashes_enabled => EscapedSlashes::KeepUnchanged,
      Ok(PathWithEscapedSlashesAction::ImplementationSpecificDefault) => {
        match runtime::integer(
          "http_connection_manager.path_with_escaped_slashes_action",
          0,
        ) {
          2 => EscapedSlashes::Reject,
          3 => EscapedSlashes::UnescapeAndRedirect,
          4 => EscapedSlashes::UnescapeAndForward,
          _ => EscapedSlashes::KeepUnchanged,
        }
      },
      Ok(PathWithEscapedSlashesAction::RejectRequest) => EscapedSlashes::Reject,
      Ok(PathWithEscapedSlashesAction::UnescapeAndRedirect) => EscapedSlashes::UnescapeAndRedirect,
      Ok(PathWithEscapedSlashesAction::UnescapeAndForward) => EscapedSlashes::UnescapeAndForward,
      _ => EscapedSlashes::KeepUnchanged,
    },
    strip_trailing_host_dot: hcm.strip_trailing_host_dot,
    strip_port: if strip_any {
      StripPort::Any
    } else if hcm.strip_matching_host_port {
      StripPort::Matching
    } else {
      StripPort::None
    },
  })
}

fn header_settings(hcm: &HttpConnectionManager) -> Result<HeaderSettings, String> {
  let internal_addresses = match &hcm.internal_address_config {
    None => None,
    Some(c) => Some(InternalAddresses {
      cidr_ranges: c
        .cidr_ranges
        .iter()
        .map(|r| {
          CidrRange::new(
            &r.address_prefix,
            r.prefix_len.as_ref().map_or(0, |v| v.value),
          )
        })
        .collect::<Result<_, _>>()
        .map_err(|e| format!("internal_address_config: {e}"))?,
    }),
  };
  let scheme_to_set = match hcm
    .scheme_header_transformation
    .as_ref()
    .and_then(|t| t.transformation.as_ref())
  {
    Some(Transformation::SchemeToOverwrite(s)) => {
      if s != "http" && s != "https" {
        return Err(format!(
          "scheme_header_transformation: scheme_to_overwrite must be http or https, not '{s}'"
        ));
      }
      Some(s.clone())
    },
    _ => None,
  };
  // "match_upstream and scheme_to_overwrite both set, using scheme_to_overwrite".
  let match_upstream_scheme = scheme_to_set.is_none()
    && hcm
      .scheme_header_transformation
      .as_ref()
      .is_some_and(|t| t.match_upstream);
  let use_remote_address = hcm.use_remote_address.as_ref().is_some_and(|v| v.value);
  Ok(HeaderSettings {
    use_remote_address,
    xff_num_trusted_hops: hcm.xff_num_trusted_hops,
    skip_xff_append: hcm.skip_xff_append,
    ip_detection: ip_detection(hcm, use_remote_address)?,
    via: hcm.via.clone(),
    internal_addresses,
    scheme_to_set,
    match_upstream_scheme,
    append_x_forwarded_port: hcm.append_x_forwarded_port,
    generate_request_id: hcm.generate_request_id.as_ref().is_none_or(|v| v.value),
    preserve_external_request_id: hcm.preserve_external_request_id,
    always_set_request_id_in_response: hcm.always_set_request_id_in_response,
    pack_trace_reason: request_id_options(hcm)?.0,
    forward_client_cert: forward_client_cert(hcm.forward_client_cert_details),
    client_cert_details: client_cert_details(hcm.set_current_client_cert_details.as_ref()),
    forward_client_cert_matcher: hcm
      .forward_client_cert_matcher
      .as_ref()
      .map(forward_client_cert_matcher)
      .transpose()
      .map_err(|e| format!("forward_client_cert_matcher: {e}"))?,
    user_agent: None,
    node_address: None,
    https_destination_ports: hcm
      .forward_proto_config
      .as_ref()
      .map_or_else(Vec::new, |c| c.https_destination_ports.clone()),
    http_destination_ports: hcm
      .forward_proto_config
      .as_ref()
      .map_or_else(Vec::new, |c| c.http_destination_ports.clone()),
  })
}

/// When streams are logged besides at their end: `access_log_options`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccessLogFlush {
  pub on_new_request: bool,
  pub on_tunnel_established: bool,
  /// 0 for no periodic logs.
  pub interval_ms: u64,
}

fn access_log_flush(hcm: &HttpConnectionManager) -> Result<AccessLogFlush, String> {
  let Some(o) = &hcm.access_log_options else {
    return Ok(AccessLogFlush::default());
  };
  let interval = o.access_log_flush_interval.as_ref();
  let interval_ms = interval.map_or(0, millis);
  if interval.is_some() && interval_ms == 0 {
    return Err("access_log_flush_interval must be at least 1ms".to_string());
  }
  Ok(AccessLogFlush {
    on_new_request: o.flush_access_log_on_new_request,
    on_tunnel_established: o.flush_log_on_tunnel_successfully_established,
    interval_ms,
  })
}

const EARLY_HEADER_MUTATION: &str = "type.googleapis.com/envoy.extensions.http.\
                                     early_header_mutation.header_mutation.v3.HeaderMutation";
const UUID_REQUEST_ID: &str =
  "type.googleapis.com/envoy.extensions.request_id.uuid.v3.UuidRequestIdConfig";

/// The UUID request ID extension's `pack_trace_reason` and `use_request_id_for_trace_sampling`,
/// which are on by default, as for the other extensions, which HCM v2 does not load.
fn request_id_options(hcm: &HttpConnectionManager) -> Result<(bool, bool), String> {
  use envoy_types::pb::envoy::extensions::request_id::uuid::v3::UuidRequestIdConfig;
  let Some(any) = hcm
    .request_id_extension
    .as_ref()
    .and_then(|r| r.typed_config.as_ref())
    .filter(|a| a.type_url == UUID_REQUEST_ID)
  else {
    return Ok((true, true));
  };
  let c = UuidRequestIdConfig::decode(&any.value[..])
    .map_err(|e| format!("request_id_extension: {e}"))?;
  Ok((
    c.pack_trace_reason.as_ref().is_none_or(|v| v.value),
    c.use_request_id_for_trace_sampling
      .as_ref()
      .is_none_or(|v| v.value),
  ))
}

/// `tracing`, as `ConnectionManagerTracingConfig` reads it. Without a `provider` there is the
/// null tracer, and only the sampling and the decorators have an effect.
fn tracing(hcm: &HttpConnectionManager) -> Result<Option<crate::tracing::TracingConfig>, String> {
  use crate::tracing::{Fraction, Sampling, SpanTags, TracingConfig};
  let Some(t) = &hcm.tracing else {
    return Ok(None);
  };
  let percent = |name: &str, p: &Option<Percent>| match p {
    Some(p) if !(0.0 ..= 100.0).contains(&p.value) => Err(format!(
      "tracing.{name}: value must be inside range [0, 100]"
    )),
    Some(p) => Ok(Some(p.value)),
    None => Ok(None),
  };
  // `PROTOBUF_PERCENT_TO_ROUNDED_INTEGER_OR_DEFAULT` truncates.
  let of_ten_thousand = |name: &str, p: &Option<Percent>| -> Result<Fraction, String> {
    Ok(Fraction {
      numerator: percent(name, p)?.map_or(10000, |v| (10000.0 * (v / 100.0)) as u64),
      denominator: 10000,
    })
  };
  Ok(Some(TracingConfig {
    sampling: Sampling {
      client: Fraction {
        numerator: percent("client_sampling", &t.client_sampling)?.map_or(100, |v| v as u64),
        denominator: 100,
      },
      random: of_ten_thousand("random_sampling", &t.random_sampling)?,
      overall: of_ten_thousand("overall_sampling", &t.overall_sampling)?,
      operation: !t.operation.is_empty(),
    },
    request_id_sampling: request_id_options(hcm)?.1,
    provider: t.provider.as_ref().map(Message::encode_to_vec),
    verbose: t.verbose,
    max_path_tag_length: t
      .max_path_tag_length
      .as_ref()
      .map_or(crate::tracing::DEFAULT_MAX_PATH_TAG_LENGTH, |v| v.value),
    spawn_upstream_span: t.spawn_upstream_span.as_ref().is_some_and(|v| v.value),
    no_context_propagation: t.no_context_propagation,
    tags: SpanTags::new(&t.custom_tags, &t.operation, &t.upstream_operation)
      .map_err(|e| format!("tracing.{e}"))?,
  }))
}

/// `early_header_mutation_extensions`, as one list: the header mutation extension never stops the
/// ones after it.
fn early_header_mutations(hcm: &HttpConnectionManager) -> Result<Vec<HeaderMutation>, String> {
  use early::header_mutation::v3::HeaderMutation as Extension;
  use envoy_types::pb::envoy::extensions::http::early_header_mutation as early;
  let mut mutations = Vec::new();
  for e in &hcm.early_header_mutation_extensions {
    let any = e.typed_config.clone().unwrap_or_default();
    if any.type_url != EARLY_HEADER_MUTATION {
      return Err(format!(
        "early header mutation extension '{}' of type '{}' is not supported",
        e.name,
        crate::any::extension_type(&any)
      ));
    }
    let invalid = |err: String| format!("early header mutation extension '{}': {err}", e.name);
    let c = Extension::decode(&any.value[..]).map_err(|err| invalid(err.to_string()))?;
    if c.mutations.is_empty() {
      return Err(invalid("mutations must not be empty".to_string()));
    }
    if !c.formatters.is_empty() {
      return Err(invalid("formatters are not supported".to_string()));
    }
    HeaderMutationRules::new(&c.mutations).map_err(invalid)?;
    mutations.extend(c.mutations);
  }
  Ok(mutations)
}

const XFF_IP_DETECTION: &str =
  "type.googleapis.com/envoy.extensions.http.original_ip_detection.xff.v3.XffConfig";
const CUSTOM_HEADER_IP_DETECTION: &str = "type.googleapis.com/envoy.extensions.http.\
                                          original_ip_detection.custom_header.v3.\
                                          CustomHeaderConfig";

/// `original_ip_detection_extensions`, which cannot be mixed with `use_remote_address` or
/// `xff_num_trusted_hops`.
fn ip_detection(
  hcm: &HttpConnectionManager,
  use_remote_address: bool,
) -> Result<Vec<IpDetection>, String> {
  let extensions = &hcm.original_ip_detection_extensions;
  if extensions.is_empty() {
    return Ok(Vec::new());
  }
  if use_remote_address {
    return Err(
      "Original IP detection extensions and use_remote_address may not be mixed".to_string(),
    );
  }
  if hcm.xff_num_trusted_hops > 0 {
    return Err(
      "Original IP detection extensions and xff_num_trusted_hops may not be mixed".to_string(),
    );
  }
  extensions
    .iter()
    .map(|e| {
      let any = e.typed_config.as_ref();
      let value = any.map_or(&[][..], |a| &a.value[..]);
      let invalid =
        |err: prost::DecodeError| format!("original IP detection extension '{}': {err}", e.name);
      match any.map_or("", |a| a.type_url.as_str()) {
        XFF_IP_DETECTION => {
          let c = XffConfig::decode(value).map_err(invalid)?;
          if c.xff_trusted_cidrs.is_some() && c.xff_num_trusted_hops > 0 {
            return Err("Cannot set both xff_num_trusted_hops and xff_trusted_cidrs".to_string());
          }
          Ok(IpDetection::Xff {
            num_trusted_hops: c.xff_num_trusted_hops,
            // As in Envoy, a malformed range is skipped.
            trusted_cidrs: c
              .xff_trusted_cidrs
              .iter()
              .flat_map(|t| &t.cidrs)
              .filter_map(|r| {
                CidrRange::new(
                  &r.address_prefix,
                  r.prefix_len.as_ref().map_or(0, |v| v.value),
                )
                .ok()
              })
              .collect(),
            skip_xff_append: c.skip_xff_append.as_ref().is_none_or(|v| v.value),
          })
        },
        CUSTOM_HEADER_IP_DETECTION => {
          let c = CustomHeaderConfig::decode(value).map_err(invalid)?;
          if c.header_name.is_empty() {
            return Err(format!(
              "original IP detection extension '{}': header_name is required",
              e.name
            ));
          }
          Ok(IpDetection::CustomHeader {
            name: c.header_name.to_ascii_lowercase().into_bytes(),
            allow_trusted_address_checks: c.allow_extension_to_set_address_as_trusted,
            reject_status: c.reject_with_status.map(|s| {
              u32::try_from(s.code)
                .ok()
                .filter(|c| (400 ..= 511).contains(c))
                .unwrap_or(403)
            }),
          })
        },
        _ => Err(format!(
          "Original IP detection extension not found: '{}'",
          e.name
        )),
      }
    })
    .collect()
}

/// The filters before the router, and the router's own configuration. As in Envoy, an empty list
/// means the router alone, and the router must come last.
fn http_filters(list: &[HttpFilterProto]) -> Result<(Vec<HttpFilter>, Router), String> {
  let mut filters = Vec::new();
  let mut router = Router::default();
  let mut saw_router = list.is_empty();
  for (i, f) in list.iter().enumerate() {
    if saw_router {
      return Err(format!(
        "HTTP filter '{}' follows the router, which must be the last filter",
        f.name
      ));
    }
    if f.disabled && i + 1 == list.len() {
      return Err(format!(
        "Error: the last (terminal) filter ({}) in the chain cannot be disabled by default.",
        f.name
      ));
    }
    let any = match &f.config_type {
      Some(ConfigType::TypedConfig(any)) => any,
      Some(ConfigType::ConfigDiscovery(_)) => {
        return Err(format!(
          "HTTP filter '{}': config_discovery is not supported yet",
          f.name
        ))
      },
      None => return Err(format!("HTTP filter '{}' has no typed_config", f.name)),
      Some(_) => {
        return Err(format!(
          "HTTP filter '{}': this config type is not supported yet",
          f.name
        ))
      },
    };
    if any.type_url == ROUTER_TYPE_URL {
      router = Router::decode(any.value.as_slice()).map_err(|e| {
        format!(
          "HTTP filter '{}': invalid router configuration: {e}",
          f.name
        )
      })?;
      crate::deprecated::router(&router)?;
      saw_router = true;
      continue;
    }
    filters.push(HttpFilter {
      name: f.name.clone(),
      type_url: any.type_url.clone(),
      config: any.value.clone(),
      is_optional: f.is_optional,
      disabled: f.disabled,
    });
  }
  if !saw_router {
    return Err("the last HTTP filter must be the router".to_string());
  }
  Ok((filters, router))
}

fn strict_check_headers(router: &Router) -> Result<Vec<StrictHeader>, String> {
  let mut headers = router
    .strict_check_headers
    .iter()
    .map(|h| {
      StrictHeader::parse(h).ok_or_else(|| format!("router: invalid strict_check_headers '{h}'"))
    })
    .collect::<Result<Vec<_>, _>>()?;
  headers.sort_unstable();
  headers.dedup();
  Ok(headers)
}

/// `headers_with_underscores_action`, for either codec.
fn underscore_action(action: i32) -> UnderscoreAction {
  match HeadersWithUnderscoresAction::try_from(action) {
    Ok(HeadersWithUnderscoresAction::RejectRequest) => UnderscoreAction::Reject,
    Ok(HeadersWithUnderscoresAction::DropHeader) => UnderscoreAction::Drop,
    _ => UnderscoreAction::Allow,
  }
}

/// `Http2::Utility::initializeAndValidateOptions`, for what the codec applies.
fn http2_settings(
  hcm: &HttpConnectionManager,
) -> Result<crate::codec::http2::Http2Settings, String> {
  let common = hcm.common_http_protocol_options.as_ref();
  let mut s = crate::codec::http2::Http2Settings {
    max_header_list_size: hcm
      .max_request_headers_kb
      .as_ref()
      .map_or(60 * 1024, |v| v.value.saturating_mul(1024)),
    max_headers_count: common
      .and_then(|c| c.max_headers_count.as_ref())
      .map_or(100, |v| v.value),
    underscores: underscore_action(common.map_or(0, |c| c.headers_with_underscores_action)),
    // `Http2::Utility::initializeAndValidateOptions`: the connection manager's own setting is
    // the default of the codec's.
    stream_error_on_invalid_http_message: hcm
      .stream_error_on_invalid_http_message
      .as_ref()
      .is_some_and(|v| v.value),
    ..Default::default()
  };
  let Some(o) = &hcm.http2_protocol_options else {
    return Ok(s);
  };
  if let Some(v) = &o.override_stream_error_on_invalid_http_message {
    s.stream_error_on_invalid_http_message = v.value;
  }
  s.plain_strings = o.enable_huffman_encoding.as_ref().is_some_and(|v| !v.value);
  if let Some(v) = &o.stream_reset_burst {
    s.stream_reset_burst = v.value;
  }
  if let Some(v) = &o.stream_reset_rate {
    s.stream_reset_rate = v.value;
  }
  if let Some(v) = &o.max_header_field_size_kb {
    if !(64 ..= 256).contains(&v.value) {
      return Err(format!(
        "http2_protocol_options.max_header_field_size_kb: value must be inside range [64, 256], \
         not {}",
        v.value
      ));
    }
    if v.value > s.max_header_list_size / 1024 {
      return Err("max_header_field_size_kb must not exceed max_request_headers_kb".to_string());
    }
    s.max_header_field = v.value as usize * 1024;
  }
  if let Some(k) = &o.connection_keepalive {
    const NAME: &str = "http2_protocol_options.connection_keepalive";
    let at_least_1ms = |name: &str, d: &envoy_types::pb::google::protobuf::Duration| {
      if d.seconds > 0 || (d.seconds == 0 && d.nanos >= 1_000_000) {
        Ok(millis(d))
      } else {
        Err(format!(
          "{NAME}.{name}: value must be greater than or equal to 1ms"
        ))
      }
    };
    let timeout_ms = match &k.timeout {
      Some(d) => at_least_1ms("timeout", d)?,
      None => return Err(format!("{NAME}.timeout: value is required")),
    };
    let interval_ms = k
      .interval
      .as_ref()
      .map_or(Ok(0), |d| at_least_1ms("interval", d))?;
    let percent = k.interval_jitter.as_ref().map_or(15.0, |p| p.value);
    if !(0.0 ..= 100.0).contains(&percent) {
      return Err(format!(
        "{NAME}.interval_jitter: value must be inside range [0, 100]"
      ));
    }
    s.keepalive = Some(crate::codec::http2::Keepalive {
      interval_ms,
      jitter_ms: (percent * interval_ms as f64 / 100.0) as u64,
      timeout_ms,
    });
  }
  if let Some(v) = &o.hpack_table_size {
    s.hpack_table_size = v.value;
  }
  if let Some(v) = &o.max_concurrent_streams {
    s.max_concurrent_streams = v.value;
  }
  if let Some(v) = &o.initial_stream_window_size {
    s.initial_stream_window_size = v.value;
  }
  if let Some(v) = &o.initial_connection_window_size {
    s.initial_connection_window_size = v.value;
  }
  s.allow_connect = o.allow_connect;
  s.custom_settings = custom_settings(o)?;
  if let Some(v) = &o.max_consecutive_inbound_frames_with_empty_payload {
    s.max_empty_frames = v.value;
  }
  if let Some(v) = &o.max_inbound_priority_frames_per_stream {
    s.max_priority_frames_per_stream = v.value;
  }
  if let Some(v) = &o.max_inbound_window_update_frames_per_data_frame_sent {
    const NAME: &str = "max_inbound_window_update_frames_per_data_frame_sent";
    if v.value < 1 {
      return Err(format!(
        "http2_protocol_options.{NAME}: value must be greater than or equal to 1"
      ));
    }
    s.max_window_updates_per_data_frame = v.value;
  }
  for (name, value, limit) in [
    (
      "max_outbound_frames",
      &o.max_outbound_frames,
      &mut s.max_outbound_frames,
    ),
    (
      "max_outbound_control_frames",
      &o.max_outbound_control_frames,
      &mut s.max_outbound_control_frames,
    ),
  ] {
    let Some(v) = value else { continue };
    if v.value < 1 {
      return Err(format!(
        "http2_protocol_options.{name}: value must be greater than or equal to 1"
      ));
    }
    *limit = v.value;
  }
  Ok(s)
}

/// `custom_settings_parameters`, checked as `validateCustomSettingsParameters` checks them, with
/// the first of each identifier kept.
fn custom_settings(
  o: &envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions,
) -> Result<Vec<(u16, u32)>, String> {
  let mut settings: Vec<(u16, u32)> = Vec::new();
  let mut inconsistent: Vec<String> = Vec::new();
  let mut named: Vec<&str> = Vec::new();
  for (i, p) in o.custom_settings_parameters.iter().enumerate() {
    let field =
      |name: &str| format!("http2_protocol_options.custom_settings_parameters[{i}].{name}");
    let Some(id) = &p.identifier else {
      return Err(format!("{}: value is required", field("identifier")));
    };
    let id = u16::try_from(id.value).map_err(|_| {
      format!(
        "{}: value must be less than or equal to 65535",
        field("identifier")
      )
    })?;
    let Some(value) = &p.value else {
      return Err(format!("{}: value is required", field("value")));
    };
    let value = value.value;
    match settings.iter().find(|(i, _)| *i == id) {
      Some((_, first)) if *first != value => inconsistent.push(format!("0x{id:02x}")),
      Some(_) => {},
      None => settings.push((id, value)),
    }
    match id {
      0x2 if value == 1 => {
        return Err(
          "server push is not supported by Envoy and can not be enabled via a SETTINGS parameter."
            .to_string(),
        )
      },
      0x8 => {
        return Err(
          "the \"allow_connect\" SETTINGS parameter must only be configured through the named \
           field"
            .to_string(),
        )
      },
      0x1 if o.hpack_table_size.is_some() => named.push("hpack_table_size"),
      0x3 if o.max_concurrent_streams.is_some() => named.push("max_concurrent_streams"),
      0x4 if o.initial_stream_window_size.is_some() => named.push("initial_stream_window_size"),
      _ => {},
    }
  }
  if !inconsistent.is_empty() {
    return Err(format!(
      "inconsistent HTTP/2 custom SETTINGS parameter(s) detected; identifiers = {{{}}}",
      inconsistent.join(",")
    ));
  }
  if !named.is_empty() {
    return Err(format!(
      "the {{{}}} HTTP/2 SETTINGS parameter(s) can not be configured through both named and \
       custom parameters",
      named.join(",")
    ));
  }
  // nghttp2 sends no `SETTINGS` frame at all when one of its parameters has a value it does not
  // take, which leaves the client waiting for the server's preface.
  for &(id, value) in &settings {
    let valid = match id {
      0x2 | 0x9 => value <= 1,
      0x4 => value <= 0x7fff_ffff,
      0x5 => (16_384 ..= 16_777_215).contains(&value),
      _ => true,
    };
    if !valid {
      return Err(format!(
        "http2_protocol_options.custom_settings_parameters: nghttp2 does not send SETTINGS \
         parameter 0x{id:02x} with the value {value}"
      ));
    }
  }
  Ok(settings)
}

/// `Http1::parseHttp1Settings` for the downstream codec.
fn http1_settings(hcm: &HttpConnectionManager) -> Result<Http1Settings, String> {
  let stream_error = hcm
    .stream_error_on_invalid_http_message
    .as_ref()
    .is_some_and(|v| v.value);
  // The HCM checks the scheme of absolute URLs at the edge.
  let validate_scheme =
    hcm.use_remote_address.as_ref().is_some_and(|v| v.value) && hcm.xff_num_trusted_hops == 0;
  let Some(o) = &hcm.http_protocol_options else {
    return Ok(Http1Settings {
      stream_error_on_invalid_http_message: stream_error,
      validate_scheme,
      ..Http1Settings::default()
    });
  };
  let ignore_upgrades = o
    .ignore_http_11_upgrade
    .iter()
    .map(crate::router::matcher::StringMatcher::new)
    .collect::<Result<_, _>>()
    .map_err(|e| format!("http_protocol_options.ignore_http_11_upgrade: {e}"))?;
  Ok(Http1Settings {
    stream_error_on_invalid_http_message: o
      .override_stream_error_on_invalid_http_message
      .as_ref()
      .map_or(stream_error, |v| v.value),
    accept_http_10: o.accept_http_10,
    default_host_for_http_10: o.default_host_for_http_10.as_bytes().to_vec(),
    enable_trailers: o.enable_trailers,
    allow_absolute_url: o.allow_absolute_url.as_ref().is_none_or(|v| v.value),
    allow_chunked_length: o.allow_chunked_length,
    allow_custom_methods: o.allow_custom_methods,
    proper_case_header_keys: matches!(
      o.header_key_format
        .as_ref()
        .and_then(|f| f.header_format.as_ref()),
      Some(http1::header_key_format::HeaderFormat::ProperCaseWords(_))
    ),
    preserve_header_key_case: match o
      .header_key_format
      .as_ref()
      .and_then(|f| f.header_format.as_ref())
    {
      Some(http1::header_key_format::HeaderFormat::StatefulFormatter(f)) => {
        stateful_formatter(f)
          .map_err(|e| format!("http_protocol_options.header_key_format.stateful_formatter: {e}"))?
      },
      _ => None,
    },
    ignore_upgrades,
    reject_obsolete_line_folding: false,
    validate_scheme,
  })
}

/// The type of the dynamic modules header formatter, which HCM v2 does not have.
const MODULE_FORMATTER: &str = "type.googleapis.com/envoy.extensions.http.header_formatters.\
                                dynamic_modules.v3.DynamicModuleHeaderFormatter";

/// What a `stateful_formatter` asks for. Envoy's `preserve_case` formatter keeps the keys a
/// request's headers came with: `Some`, with whether the keys that did not come with the request
/// go out in proper case. Its `forward_reason_phrase` says nothing of a request.
fn stateful_formatter(
  f: &envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig,
) -> Result<Option<bool>, String> {
  use envoy_types::pb::envoy::extensions::http::header_formatters::preserve_case::v3::{
    preserve_case_formatter_config::FormatterTypeOnEnvoyHeaders,
    PreserveCaseFormatterConfig,
  };
  let type_url = f.typed_config.as_ref().map_or("", |a| a.type_url.as_str());
  if type_url == MODULE_FORMATTER {
    return Ok(None);
  }
  if type_url != PreserveCaseFormatterConfig::type_url() {
    return Err(format!(
      "Didn't find a registered implementation for '{}' with type URL: '{}'",
      f.name,
      type_url
        .strip_prefix("type.googleapis.com/")
        .unwrap_or(type_url)
    ));
  }
  let value = f.typed_config.as_ref().map_or(&[][..], |a| &a.value[..]);
  let c = PreserveCaseFormatterConfig::decode(value).map_err(|e| format!("{}: {e}", f.name))?;
  match FormatterTypeOnEnvoyHeaders::try_from(c.formatter_type_on_envoy_headers) {
    Ok(t) => Ok(Some(t == FormatterTypeOnEnvoyHeaders::ProperCase)),
    Err(_) => Err(
      "PreserveCaseFormatterConfigValidationError.FormatterTypeOnEnvoyHeaders: value must be one \
       of the defined enum values"
        .to_string(),
    ),
  }
}

fn forward_client_cert(details: i32) -> ForwardClientCert {
  match ForwardClientCertDetails::try_from(details) {
    Ok(ForwardClientCertDetails::ForwardOnly) => ForwardClientCert::ForwardOnly,
    Ok(ForwardClientCertDetails::AppendForward) => ForwardClientCert::AppendForward,
    Ok(ForwardClientCertDetails::SanitizeSet) => ForwardClientCert::SanitizeSet,
    Ok(ForwardClientCertDetails::AlwaysForwardOnly) => ForwardClientCert::AlwaysForwardOnly,
    _ => ForwardClientCert::Sanitize,
  }
}

/// `createForwardClientCertMatcher`, whose actions are `ForwardClientCertConfig`s.
fn forward_client_cert_matcher(m: &XdsMatcher) -> Result<ForwardClientCertMatcher, String> {
  let mut actions = Vec::new();
  let tree = MatchTree::with_actions(m, Inputs::Connection, &mut |a| {
    let (type_url, value) = typed_value(a);
    if type_url != ForwardClientCertConfig::type_url() {
      return Err(unknown_extension(a));
    }
    let config =
      ForwardClientCertConfig::decode(value).map_err(|e| format!("action '{}': {e}", a.name))?;
    if ForwardClientCertDetails::try_from(config.forward_client_cert_details).is_err() {
      return Err(format!(
        "action '{}': unknown forward_client_cert_details {}",
        a.name, config.forward_client_cert_details
      ));
    }
    actions.push((
      forward_client_cert(config.forward_client_cert_details),
      client_cert_details(config.set_current_client_cert_details.as_ref()),
    ));
    Ok(vec![actions.len() - 1])
  })?;
  Ok(ForwardClientCertMatcher::new(tree, actions))
}

fn client_cert_details(d: Option<&SetCurrentClientCertDetails>) -> ClientCertDetails {
  let Some(d) = d else {
    return ClientCertDetails::default();
  };
  ClientCertDetails {
    cert: d.cert,
    chain: d.chain,
    subject: d.subject.as_ref().is_some_and(|v| v.value),
    uri: d.uri,
    dns: d.dns,
    issuer: d.issuer,
    json: d.format == ForwardClientCertFormat::Json as i32,
  }
}

/// The `http_protocol_options` that the downstream codec does not act on.
/// `send_fully_qualified_url` is for upstream codecs only.
fn unsupported_http1_fields(hcm: &HttpConnectionManager) -> Vec<&'static str> {
  let Some(o) = &hcm.http_protocol_options else {
    return Vec::new();
  };
  let mut fields = Vec::new();
  if let Some(http1::header_key_format::HeaderFormat::StatefulFormatter(f)) = o
    .header_key_format
    .as_ref()
    .and_then(|f| f.header_format.as_ref())
  {
    if f.typed_config.as_ref().map(|a| a.type_url.as_str()) == Some(MODULE_FORMATTER) {
      fields.push("http_protocol_options.header_key_format.stateful_formatter");
    }
  }
  fields
}

fn unsupported_router_fields(router: Router) -> Vec<&'static str> {
  let mut fields = Vec::new();
  if !router.upstream_http_filters.is_empty() {
    fields.push("router.upstream_http_filters");
  }
  fields
}

/// `scoped_routes` with the scopes listed in it, each with its route configuration, as Envoy
/// takes them: it fetches no route configuration of a listed scope by name, nor scopes from SRDS.
fn scoped(sr: &ScopedRoutes) -> Result<ScopedRoutesConfig, String> {
  use envoy_types::pb::envoy::config::route::v3::scoped_route_configuration::key::fragment;
  use scoped_routes::scope_key_builder::fragment_builder::header_value_extractor::ExtractType;
  use scoped_routes::scope_key_builder::fragment_builder::Type;
  use scoped_routes::ConfigSpecifier;
  if sr.name.is_empty() {
    return Err("name is required".to_string());
  }
  let builder = sr
    .scope_key_builder
    .as_ref()
    .ok_or("scope_key_builder is required")?;
  if builder.fragments.is_empty() {
    return Err("scope_key_builder needs a fragment".to_string());
  }
  let key = builder
    .fragments
    .iter()
    .map(|f| {
      let Some(Type::HeaderValueExtractor(h)) = &f.r#type else {
        return Err("a fragment builder needs header_value_extractor".to_string());
      };
      if h.name.is_empty() {
        return Err("header_value_extractor needs a name".to_string());
      }
      let extract = match &h.extract_type {
        Some(ExtractType::Index(i)) if *i != 0 && h.element_separator.is_empty() => {
          return Err("Index > 0 for empty string element separator.".to_string())
        },
        Some(ExtractType::Index(i)) => Extract::Index(*i),
        Some(ExtractType::Element(e)) if e.separator.is_empty() || e.key.is_empty() => {
          return Err("element needs a separator and a key".to_string())
        },
        Some(ExtractType::Element(e)) => Extract::Element {
          separator: e.separator.clone(),
          key: e.key.clone(),
        },
        _ => return Err("HeaderValueExtractor extract_type not set.".to_string()),
      };
      Ok(HeaderValueExtractor {
        name: h.name.to_ascii_lowercase(),
        element_separator: h.element_separator.clone(),
        extract,
      })
    })
    .collect::<Result<_, String>>()?;
  let list = match &sr.config_specifier {
    Some(ConfigSpecifier::ScopedRouteConfigurationsList(list)) => list,
    Some(ConfigSpecifier::ScopedRds(_)) => {
      return Err("scoped_rds is not supported yet".to_string())
    },
    _ => return Err("scoped_route_configurations_list is required".to_string()),
  };
  if list.scoped_route_configurations.is_empty() {
    return Err("scoped_route_configurations_list needs a scope".to_string());
  }
  let scopes = list
    .scoped_route_configurations
    .iter()
    .map(|c| {
      if c.name.is_empty() {
        return Err("a scope needs a name".to_string());
      }
      if !c.route_configuration_name.is_empty() {
        return Err(
          "Fetching routes via RDS (route_configuration_name) is not supported with inline scoped \
           routes."
            .to_string(),
        );
      }
      let Some(route_configuration) = c.route_configuration.clone() else {
        return Err(
          "You must specify a route_configuration with inline scoped routes.".to_string(),
        );
      };
      let fragments = c
        .key
        .as_ref()
        .map(|k| k.fragments.as_slice())
        .unwrap_or_default();
      if fragments.is_empty() {
        return Err(format!("scope '{}' needs a key fragment", c.name));
      }
      let key = fragments
        .iter()
        .map(|f| match &f.r#type {
          Some(fragment::Type::StringKey(k)) => Ok(k.clone()),
          _ => Err(format!(
            "a key fragment of scope '{}' needs string_key",
            c.name
          )),
        })
        .collect::<Result<_, String>>()?;
      Ok(ScopeConfig {
        name: c.name.clone(),
        key,
        route_configuration,
      })
    })
    .collect::<Result<_, String>>()?;
  Ok(ScopedRoutesConfig { key, scopes })
}

/// `HttpConnectionManager` field numbers and names.
const FIELDS: &[(u32, &str)] = &[
  (1, "codec_type"),
  (2, "stat_prefix"),
  (3, "rds"),
  (4, "route_config"),
  (5, "http_filters"),
  (6, "add_user_agent"),
  (7, "tracing"),
  (8, "http_protocol_options"),
  (9, "http2_protocol_options"),
  (10, "server_name"),
  (12, "drain_timeout"),
  (13, "access_log"),
  (14, "use_remote_address"),
  (15, "generate_request_id"),
  (16, "forward_client_cert_details"),
  (17, "set_current_client_cert_details"),
  (18, "proxy_100_continue"),
  (19, "xff_num_trusted_hops"),
  (20, "represent_ipv4_remote_address_as_ipv4_mapped_ipv6"),
  (21, "skip_xff_append"),
  (22, "via"),
  (23, "upgrade_configs"),
  (24, "stream_idle_timeout"),
  (25, "internal_address_config"),
  (26, "delayed_close_timeout"),
  (28, "request_timeout"),
  (29, "max_request_headers_kb"),
  (30, "normalize_path"),
  (31, "scoped_routes"),
  (32, "preserve_external_request_id"),
  (33, "merge_slashes"),
  (34, "server_header_transformation"),
  (35, "common_http_protocol_options"),
  (36, "request_id_extension"),
  (37, "always_set_request_id_in_response"),
  (38, "local_reply_config"),
  (39, "strip_matching_host_port"),
  (40, "stream_error_on_invalid_http_message"),
  (41, "request_headers_timeout"),
  (42, "strip_any_host_port"),
  (43, "path_normalization_options"),
  (44, "http3_protocol_options"),
  (45, "path_with_escaped_slashes_action"),
  (46, "original_ip_detection_extensions"),
  (47, "strip_trailing_host_dot"),
  (49, "proxy_status_config"),
  (50, "typed_header_validation_config"),
  (51, "append_x_forwarded_port"),
  (52, "early_header_mutation_extensions"),
  (53, "add_proxy_protocol_connection_state"),
  (54, "access_log_flush_interval"),
  (55, "flush_access_log_on_new_request"),
  (56, "access_log_options"),
  (57, "append_local_overload"),
  (58, "http1_safe_max_connection_duration"),
  (59, "stream_flush_timeout"),
  (60, "forward_client_cert_matcher"),
  (61, "forward_proto_config"),
  (62, "drain_timeout_jitter"),
  (63, "record_route_resolution_stats"),
];

fn unsupported_fields(mut hcm: HttpConnectionManager) -> Vec<&'static str> {
  hcm.codec_type = 0;
  hcm.http_protocol_options = None;
  hcm.proxy_100_continue = false;
  hcm.stat_prefix.clear();
  hcm.route_specifier = None;
  hcm.http_filters.clear();
  hcm.server_name.clear();
  hcm.generate_request_id = None;
  hcm.use_remote_address = None;
  hcm.xff_num_trusted_hops = 0;
  hcm.skip_xff_append = false;
  hcm.via.clear();
  if hcm
    .internal_address_config
    .as_ref()
    .is_some_and(|c| !c.unix_sockets)
  {
    hcm.internal_address_config = None;
  }
  hcm.scheme_header_transformation = None;
  hcm.upgrade_configs.clear();
  hcm.append_x_forwarded_port = false;
  hcm.local_reply_config = None;
  hcm.access_log.clear();
  hcm.original_ip_detection_extensions.clear();
  hcm.preserve_external_request_id = false;
  hcm.always_set_request_id_in_response = false;
  hcm.forward_client_cert_details = 0;
  hcm.set_current_client_cert_details = None;
  hcm.forward_client_cert_matcher = None;
  // Envoy does not implement `path_normalization_options`, and reads `http3_protocol_options` only
  // for the HTTP/3 codec, which HCM v2 rejects.
  hcm.path_normalization_options = None;
  hcm.http3_protocol_options = None;
  hcm.server_header_transformation = 0;
  hcm.normalize_path = None;
  hcm.merge_slashes = false;
  hcm.path_with_escaped_slashes_action = 0;
  hcm.strip_trailing_host_dot = false;
  hcm.strip_matching_host_port = false;
  hcm.strip_port_mode = None;
  hcm.forward_proto_config = None;
  hcm.max_request_headers_kb = None;
  if let Some(o) = &mut hcm.http2_protocol_options {
    o.hpack_table_size = None;
    o.max_concurrent_streams = None;
    o.initial_stream_window_size = None;
    o.initial_connection_window_size = None;
    o.allow_connect = false;
    o.connection_keepalive = None;
    o.max_consecutive_inbound_frames_with_empty_payload = None;
    o.max_inbound_priority_frames_per_stream = None;
    o.max_inbound_window_update_frames_per_data_frame_sent = None;
    o.max_outbound_frames = None;
    o.max_outbound_control_frames = None;
    o.override_stream_error_on_invalid_http_message = None;
    o.enable_huffman_encoding = None;
    o.stream_reset_burst = None;
    o.stream_reset_rate = None;
    o.max_header_field_size_kb = None;
    o.custom_settings_parameters.clear();
    // `max_metadata_size` is read only with `allow_metadata`, and `disallow_obs_text` only by
    // oghttp2, which Envoy's codec is not by default.
    o.max_metadata_size = None;
    o.disallow_obs_text = None;
    if *o == Default::default() {
      hcm.http2_protocol_options = None;
    }
  }
  hcm.delayed_close_timeout = None;
  hcm.add_proxy_protocol_connection_state = None;
  hcm.drain_timeout = None;
  hcm.drain_timeout_jitter = None;
  hcm.stream_flush_timeout = None;
  hcm.represent_ipv4_remote_address_as_ipv4_mapped_ipv6 = false;
  hcm.stream_idle_timeout = None;
  hcm.request_timeout = None;
  hcm.request_headers_timeout = None;
  hcm.http1_safe_max_connection_duration = false;
  hcm.early_header_mutation_extensions.clear();
  hcm.access_log_options = None;
  // Of the request ID extensions, HCM v2 has the UUID one.
  if hcm.request_id_extension.as_ref().is_none_or(|r| {
    r.typed_config
      .as_ref()
      .is_none_or(|a| a.type_url == UUID_REQUEST_ID)
  }) {
    hcm.request_id_extension = None;
  }
  hcm.proxy_status_config = None;
  hcm.tracing = None;
  hcm.add_user_agent = None;
  hcm.stream_error_on_invalid_http_message = None;
  hcm.append_local_overload = false;
  hcm.record_route_resolution_stats = false;
  if let Some(common) = &mut hcm.common_http_protocol_options {
    common.max_headers_count = None;
    common.headers_with_underscores_action = 0;
    common.max_requests_per_connection = None;
    common.idle_timeout = None;
    common.max_connection_duration = None;
    common.max_connection_duration_jitter = None;
    common.max_stream_duration = None;
    if *common == Default::default() {
      hcm.common_http_protocol_options = None;
    }
  }
  let mut numbers = field_numbers(&hcm.encode_to_vec());
  numbers.sort_unstable();
  numbers.dedup();
  numbers
    .into_iter()
    .map(|n| {
      FIELDS
        .iter()
        .find(|(f, _)| *f == n)
        .map_or("unknown field", |(_, name)| *name)
    })
    .collect()
}

/// The value of the `google.protobuf.BoolValue` that the field numbers of `path` lead to in a
/// serialized message, if it is set, as protobuf decodes it: the occurrences of a message merge,
/// and the last value is the one that counts.
fn wrapped_bool(message: &[u8], path: &[u32]) -> Option<bool> {
  let Some((&number, rest)) = path.split_first() else {
    let value = raw_fields(message, 1).filter_map(|(wire_type, v)| match wire_type {
      prost::encoding::WireType::Varint => prost::encoding::decode_varint(&mut &v[..]).ok(),
      _ => None,
    });
    return value.last().map(|v| v != 0);
  };
  let mut found = None;
  for (wire_type, field) in raw_fields(message, number) {
    if wire_type == prost::encoding::WireType::LengthDelimited {
      found = wrapped_bool(field, rest).or(found);
    }
  }
  found
}

/// The fields of `number` in a serialized message, in order, with their wire types: the payload of
/// a length-delimited one, and the bytes of the others.
fn raw_fields(
  mut buf: &[u8],
  number: u32,
) -> impl Iterator<Item = (prost::encoding::WireType, &[u8])> {
  std::iter::from_fn(move || {
    while !buf.is_empty() {
      let key = prost::encoding::decode_varint(&mut buf).ok()?;
      let wire_type = prost::encoding::WireType::try_from(key & 7).ok()?;
      let n = (key >> 3) as u32;
      let start = buf;
      if wire_type == prost::encoding::WireType::LengthDelimited {
        let len = usize::try_from(prost::encoding::decode_varint(&mut buf).ok()?).ok()?;
        let payload = buf.get(.. len)?;
        buf = &buf[len ..];
        if n == number {
          return Some((wire_type, payload));
        }
        continue;
      }
      prost::encoding::skip_field(wire_type, n, &mut buf, Default::default()).ok()?;
      if n == number {
        return Some((wire_type, &start[.. start.len() - buf.len()]));
      }
    }
    None
  })
}

/// The field numbers in a serialized message, in order.
fn field_numbers(mut buf: &[u8]) -> Vec<u32> {
  let mut numbers = Vec::new();
  while !buf.is_empty() {
    let Ok(key) = prost::encoding::decode_varint(&mut buf) else {
      break;
    };
    let Ok(wire_type) = prost::encoding::WireType::try_from(key & 7) else {
      break;
    };
    let number = (key >> 3) as u32;
    if prost::encoding::skip_field(
      wire_type,
      number,
      &mut buf,
      prost::encoding::DecodeContext::default(),
    )
    .is_err()
    {
      break;
    }
    numbers.push(number);
  }
  numbers
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::{
    CidrRange as ProtoCidrRange,
    HttpProtocolOptions,
    SchemeHeaderTransformation,
  };
  use envoy_types::pb::envoy::config::route::v3::{
    route::Action,
    route_action::ClusterSpecifier,
    Route,
    RouteAction,
    VirtualHost,
  };
  use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
    ForwardProtoConfig,
    http_connection_manager::{
      HcmAccessLogOptions,
      InternalAddressConfig,
      proxy_status_config,
      ProxyStatusConfig,
      SetCurrentClientCertDetails,
      Tracing,
      UpgradeConfig as UpgradeConfigProto,
    },
    HttpFilter as ProtoHttpFilter,
    RequestIdExtension,
  };
  use envoy_types::pb::google::protobuf::{Any, BoolValue, UInt32Value};

  fn route_config(clusters: &[&str]) -> RouteConfiguration {
    let routes = clusters
      .iter()
      .map(|c| {
        with(|r: &mut Route| {
          r.name = format!("to_{c}");
          r.action = Some(Action::Route(with(|a: &mut RouteAction| {
            a.cluster_specifier = Some(ClusterSpecifier::Cluster(c.to_string()));
          })));
        })
      })
      .collect();
    with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![with(|vh: &mut VirtualHost| {
        vh.name = "vh".to_string();
        vh.domains = vec!["*".to_string()];
        vh.routes = routes;
      })];
    })
  }

  fn filter(name: &str, type_url: &str) -> ProtoHttpFilter {
    with(|f: &mut ProtoHttpFilter| {
      f.name = name.to_string();
      f.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
        a.type_url = type_url.to_string();
        a.value = b"cfg".to_vec();
      })));
    })
  }

  fn router() -> ProtoHttpFilter {
    router_with(Router::default())
  }

  fn router_with(config: Router) -> ProtoHttpFilter {
    with(|f: &mut ProtoHttpFilter| {
      f.name = "envoy.filters.http.router".to_string();
      f.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
        a.type_url = ROUTER_TYPE_URL.to_string();
        a.value = config.encode_to_vec();
      })));
    })
  }

  #[test]
  fn router_settings() {
    use envoy_types::pb::envoy::extensions::filters::http::router::v3::router;
    use envoy_types::pb::google::protobuf::Duration as ProtoDuration;
    use router::UpstreamAccessLogOptions;
    let mut h = base();
    h.http_filters = vec![router_with(with(|r: &mut Router| {
      r.suppress_envoy_headers = true;
      r.respect_expected_rq_timeout = true;
      r.dynamic_stats = Some(with(|v: &mut BoolValue| v.value = false));
      r.suppress_grpc_request_failure_code_stats = true;
      r.strict_check_headers = vec![
        "x-envoy-retry-on".to_string(),
        "x-envoy-max-retries".to_string(),
        "x-envoy-retry-on".to_string(),
      ];
      r.upstream_http_filters = vec![router()];
      r.reject_connect_request_early_data = Some(with(|v: &mut BoolValue| v.value = true));
      r.upstream_log_options = Some(with(|o: &mut UpstreamAccessLogOptions| {
        o.flush_upstream_log_on_upstream_stream = true;
        o.upstream_log_flush_interval = Some(with(|d: &mut ProtoDuration| d.nanos = 1_000_000));
      }));
    }))];
    let c = parse(&h).unwrap();
    assert_eq!(
      c.router,
      RouterSettings {
        suppress_envoy_headers: true,
        respect_expected_rq_timeout: true,
        dynamic_stats_disabled: true,
        suppress_grpc_request_failure_code_stats: true,
        strict_check_headers: vec![StrictHeader::MaxRetries, StrictHeader::RetryOn],
        upstream_log_on_stream: true,
        upstream_log_flush_interval_ms: 1,
        reject_connect_request_early_data: true,
      }
    );
    h.http_filters = vec![router_with(with(|r: &mut Router| {
      r.upstream_log_options = Some(with(|o: &mut UpstreamAccessLogOptions| {
        o.upstream_log_flush_interval = Some(with(|d: &mut ProtoDuration| d.nanos = 999_999));
      }));
    }))];
    assert_eq!(
      parse(&h).unwrap_err(),
      "router: upstream_log_flush_interval must be at least 1ms"
    );
    h.http_filters = vec![router_with(with(|r: &mut Router| {
      r.upstream_log = vec![Default::default()];
    }))];
    assert_eq!(
      parse(&h).unwrap_err(),
      "router: upstream_log: access log '' has no typed_config"
    );
    assert_eq!(c.unsupported, vec!["router.upstream_http_filters"]);
    h.http_filters = vec![router_with(with(|r: &mut Router| {
      r.strict_check_headers = vec!["X-Envoy-Max-Retries".to_string()];
    }))];
    assert_eq!(
      parse(&h).unwrap_err(),
      "router: invalid strict_check_headers 'X-Envoy-Max-Retries'"
    );
    assert_eq!(parse(&base()).unwrap().router, RouterSettings::default());
    h.http_filters = vec![router_with(with(|r: &mut Router| {
      r.dynamic_stats = Some(with(|v: &mut BoolValue| v.value = true));
    }))];
    assert_eq!(parse(&h).unwrap().router, RouterSettings::default());
    h.http_filters = vec![filter("r", ROUTER_TYPE_URL)];
    assert!(parse(&h)
      .unwrap_err()
      .contains("'r': invalid router configuration"));
  }

  fn base() -> HttpConnectionManager {
    with(|h: &mut HttpConnectionManager| {
      h.stat_prefix = "ingress".to_string();
      h.route_specifier = Some(RouteSpecifier::RouteConfig(route_config(&["backend"])));
      h.http_filters = vec![router()];
    })
  }

  fn parse(hcm: &HttpConnectionManager) -> Result<Config, String> {
    Config::parse(&hcm.encode_to_vec(), &LocalNode::default())
  }

  #[test]
  fn the_scheme_is_validated_at_the_edge() {
    let validated = |remote: bool, hops: u32, options: bool| {
      let mut hcm = base();
      hcm.use_remote_address = Some(with(|v: &mut BoolValue| v.value = remote));
      hcm.xff_num_trusted_hops = hops;
      if options {
        hcm.http_protocol_options = Some(Default::default());
      }
      parse(&hcm).unwrap().http1.validate_scheme
    };
    for options in [false, true] {
      assert!(validated(true, 0, options));
      assert!(!validated(true, 1, options));
      assert!(!validated(false, 0, options));
    }
  }

  #[test]
  fn reject_obsolete_line_folding_is_read_from_the_bytes() {
    let hcm = base();
    let bytes = |extra: &[u8]| {
      let mut b = hcm.encode_to_vec();
      b.extend_from_slice(extra);
      Config::parse(&b, &LocalNode::default()).unwrap().http1
    };
    // `http_protocol_options` (8) with `reject_obsolete_line_folding` (12) set, as protobuf
    // writes it.
    let on = [0x42, 0x04, 0x62, 0x02, 0x08, 0x01];
    let off = [0x42, 0x04, 0x62, 0x02, 0x08, 0x00];
    let unset = [0x42, 0x02, 0x62, 0x00];
    assert!(!bytes(&[]).reject_obsolete_line_folding);
    assert!(bytes(&on).reject_obsolete_line_folding);
    assert!(!bytes(&off).reject_obsolete_line_folding);
    assert!(bytes(&[&on[..], &unset[..]].concat()).reject_obsolete_line_folding);
    assert!(!bytes(&[&on[..], &off[..]].concat()).reject_obsolete_line_folding);
    // Other options of the message are still read.
    let trailers = [0x42, 0x06, 0x28, 0x01, 0x62, 0x02, 0x08, 0x01];
    let s = bytes(&trailers);
    assert!(s.reject_obsolete_line_folding && s.enable_trailers);
  }

  #[test]
  fn rds() {
    use envoy_types::pb::envoy::config::core::v3::config_source::ConfigSourceSpecifier;
    use envoy_types::pb::envoy::config::core::v3::ConfigSource;
    use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::Rds;
    let source = with(|s: &mut ConfigSource| {
      s.config_source_specifier = Some(ConfigSourceSpecifier::Ads(Default::default()));
    });
    let mut hcm = base();
    hcm.route_specifier = Some(RouteSpecifier::Rds(with(|r: &mut Rds| {
      r.config_source = Some(source.clone());
      r.route_config_name = "routes".to_string();
    })));
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.rds,
      Some(super::Rds {
        config_source: source.encode_to_vec(),
        route_config_name: "routes".to_string(),
      })
    );
    assert_eq!(c.route_config, RouteConfiguration::default());
    assert!(c.ignored_route_fields.is_empty());
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(parse(&base()).unwrap().rds, None);
  }

  #[test]
  fn scoped_routes() {
    use super::scoped_routes::scope_key_builder::fragment_builder::header_value_extractor::{
      ExtractType,
      KvElement,
    };
    use super::scoped_routes::scope_key_builder::fragment_builder::{
      HeaderValueExtractor as Extractor,
      Type,
    };
    use super::scoped_routes::scope_key_builder::FragmentBuilder;
    use super::scoped_routes::{ConfigSpecifier, ScopeKeyBuilder};
    use crate::router::scoped::{Extract, HeaderValueExtractor, ScopeConfig, ScopedRoutesConfig};
    use envoy_types::pb::envoy::config::route::v3::scoped_route_configuration::{key, Key};
    use envoy_types::pb::envoy::config::route::v3::ScopedRouteConfiguration;
    use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
      ScopedRds,
      ScopedRouteConfigurationsList,
      ScopedRoutes,
    };
    let extractor = |name: &str, separator: &str, extract: Option<ExtractType>| {
      with(|f: &mut FragmentBuilder| {
        f.r#type = Some(Type::HeaderValueExtractor(with(|h: &mut Extractor| {
          h.name = name.to_string();
          h.element_separator = separator.to_string();
          h.extract_type = extract;
        })))
      })
    };
    let element = |separator: &str, key: &str| {
      Some(ExtractType::Element(with(|e: &mut KvElement| {
        e.separator = separator.to_string();
        e.key = key.to_string();
      })))
    };
    let scope = |name: &str, key: &[&str], routes: Option<RouteConfiguration>| {
      with(|s: &mut ScopedRouteConfiguration| {
        s.name = name.to_string();
        s.key = Some(with(|k: &mut Key| {
          k.fragments = key
            .iter()
            .map(|f| {
              with(|x: &mut key::Fragment| {
                x.r#type = Some(key::fragment::Type::StringKey(f.to_string()))
              })
            })
            .collect();
        }));
        s.route_configuration = routes;
      })
    };
    let mut ignored = route_config(&["b"]);
    ignored.virtual_hosts[0].request_mirror_policies = vec![with(
      |p: &mut envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy| {
        p.cluster = "b".to_string();
        p.stat_prefix = "m".to_string();
      },
    )];
    let scoped = |f: &dyn Fn(&mut ScopedRoutes)| {
      let mut hcm = base();
      hcm.route_specifier = Some(RouteSpecifier::ScopedRoutes(with(
        |s: &mut ScopedRoutes| {
          s.name = "scopes".to_string();
          s.scope_key_builder = Some(with(|b: &mut ScopeKeyBuilder| {
            b.fragments = vec![
              extractor("X-Tenant", "", Some(ExtractType::Index(0))),
              extractor("x-route", ";", element("=", "r")),
            ];
          }));
          s.config_specifier = Some(ConfigSpecifier::ScopedRouteConfigurationsList(with(
            |l: &mut ScopedRouteConfigurationsList| {
              l.scoped_route_configurations = vec![
                scope("a", &["t", "1"], Some(route_config(&["a"]))),
                scope("b", &["t", "2"], Some(ignored.clone())),
                scope("c", &["u", "1"], Some(ignored.clone())),
              ];
            },
          )));
          f(s);
        },
      )));
      parse(&hcm)
    };
    let c = scoped(&|_| {}).unwrap();
    assert_eq!(
      c.scoped_routes,
      Some(ScopedRoutesConfig {
        key: vec![
          HeaderValueExtractor {
            name: "x-tenant".to_string(),
            element_separator: String::new(),
            extract: Extract::Index(0),
          },
          HeaderValueExtractor {
            name: "x-route".to_string(),
            element_separator: ";".to_string(),
            extract: Extract::Element {
              separator: "=".to_string(),
              key: "r".to_string(),
            },
          },
        ],
        scopes: vec![
          ScopeConfig {
            name: "a".to_string(),
            key: vec!["t".to_string(), "1".to_string()],
            route_configuration: route_config(&["a"]),
          },
          ScopeConfig {
            name: "b".to_string(),
            key: vec!["t".to_string(), "2".to_string()],
            route_configuration: ignored.clone(),
          },
          ScopeConfig {
            name: "c".to_string(),
            key: vec!["u".to_string(), "1".to_string()],
            route_configuration: ignored.clone(),
          },
        ],
      })
    );
    assert_eq!(c.route_config, RouteConfiguration::default());
    assert_eq!(c.rds, None);
    assert_eq!(
      c.ignored_route_fields,
      ["virtual_host.request_mirror_policies.stat_prefix"]
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(parse(&base()).unwrap().scoped_routes, None);

    let err = |f: &dyn Fn(&mut ScopedRoutes)| scoped(f).err().unwrap();
    fn list(s: &mut ScopedRoutes) -> &mut Vec<ScopedRouteConfiguration> {
      match &mut s.config_specifier {
        Some(ConfigSpecifier::ScopedRouteConfigurationsList(l)) => {
          &mut l.scoped_route_configurations
        },
        _ => unreachable!(),
      }
    }
    fn key(s: &mut ScopedRoutes) -> &mut Vec<FragmentBuilder> {
      &mut s.scope_key_builder.as_mut().unwrap().fragments
    }
    for (f, e) in [
      (
        &(|s: &mut ScopedRoutes| s.name.clear()) as &dyn Fn(&mut ScopedRoutes),
        "name is required",
      ),
      (
        &|s| s.scope_key_builder = None,
        "scope_key_builder is required",
      ),
      (&|s| key(s).clear(), "scope_key_builder needs a fragment"),
      (
        &|s| key(s)[0].r#type = None,
        "a fragment builder needs header_value_extractor",
      ),
      (
        &|s| key(s)[1] = extractor("", ";", element("=", "r")),
        "header_value_extractor needs a name",
      ),
      (
        &|s| key(s)[0] = extractor("x", "", Some(ExtractType::Index(1))),
        "Index > 0 for empty string element separator.",
      ),
      (
        &|s| key(s)[0] = extractor("x", "", None),
        "HeaderValueExtractor extract_type not set.",
      ),
      (
        &|s| key(s)[1] = extractor("x", ";", element("", "r")),
        "element needs a separator and a key",
      ),
      (
        &|s| key(s)[1] = extractor("x", ";", element("=", "")),
        "element needs a separator and a key",
      ),
      (
        &|s| s.config_specifier = None,
        "scoped_route_configurations_list is required",
      ),
      (
        &|s| s.config_specifier = Some(ConfigSpecifier::ScopedRds(ScopedRds::default())),
        "scoped_rds is not supported yet",
      ),
      (
        &|s| list(s).clear(),
        "scoped_route_configurations_list needs a scope",
      ),
      (&|s| list(s)[1].name.clear(), "a scope needs a name"),
      (
        &|s| list(s)[1].route_configuration_name = "rds".to_string(),
        "Fetching routes via RDS (route_configuration_name) is not supported with inline scoped \
         routes.",
      ),
      (
        &|s| list(s)[2].route_configuration = None,
        "You must specify a route_configuration with inline scoped routes.",
      ),
      (&|s| list(s)[0].key = None, "scope 'a' needs a key fragment"),
      (
        &|s| list(s)[0].key.as_mut().unwrap().fragments[1].r#type = None,
        "a key fragment of scope 'a' needs string_key",
      ),
    ] {
      assert_eq!(err(f), format!("scoped_routes: {e}"));
    }
    // An index into the only element is allowed without a separator.
    assert!(scoped(&|s| key(s)[0] = extractor("x", "", Some(ExtractType::Index(0)))).is_ok());
  }

  fn u32_value(value: u32) -> Option<UInt32Value> {
    Some(with(|v: &mut UInt32Value| v.value = value))
  }

  #[test]
  fn defaults() {
    let c = parse(&base()).unwrap();
    assert_eq!(c.stat_prefix, "ingress");
    assert_eq!(c.server_name, "envoy");
    assert_eq!(c.route_config, route_config(&["backend"]));
    assert!(c.http_filters.is_empty());
    assert!(c.headers.generate_request_id);
    assert_eq!(c.max_request_headers_kb, 60);
    assert_eq!(c.max_request_headers_count, 100);
    assert_eq!(c.delayed_close_timeout, Duration::from_secs(1));
    assert_eq!(c.timeouts, TimeoutSettings::default());
    assert_eq!(c.headers_with_underscores, UnderscoreAction::Allow);
    assert_eq!(c.max_requests_per_connection, 0);
    assert!(c.unsupported.is_empty());
  }

  #[test]
  fn http_protocol_options() {
    use envoy_types::pb::envoy::config::core::v3::{Http1ProtocolOptions, TypedExtensionConfig};
    use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
    use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
    use envoy_types::pb::google::protobuf::BoolValue;
    use http1::header_key_format::ProperCaseWords;
    use http1::HeaderKeyFormat;
    let mut hcm = base();
    assert_eq!(parse(&hcm).unwrap().http1, Http1Settings::default());
    assert!(Http1Settings::default().allow_absolute_url);
    let format = |f| Some(with(|k: &mut HeaderKeyFormat| k.header_format = Some(f)));
    hcm.http_protocol_options = Some(with(|o: &mut Http1ProtocolOptions| {
      o.accept_http_10 = true;
      o.default_host_for_http_10 = "d".to_string();
      o.enable_trailers = true;
      o.allow_absolute_url = Some(with(|v: &mut BoolValue| v.value = false));
      o.allow_chunked_length = true;
      o.allow_custom_methods = true;
      o.send_fully_qualified_url = true;
      o.header_key_format = format(http1::header_key_format::HeaderFormat::ProperCaseWords(
        ProperCaseWords::default(),
      ));
    }));
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.http1,
      Http1Settings {
        accept_http_10: true,
        default_host_for_http_10: b"d".to_vec(),
        enable_trailers: true,
        allow_absolute_url: false,
        allow_chunked_length: true,
        allow_custom_methods: true,
        proper_case_header_keys: true,
        preserve_header_key_case: None,
        stream_error_on_invalid_http_message: false,
        ignore_upgrades: Vec::new(),
        reject_obsolete_line_folding: false,
        validate_scheme: false,
      }
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);

    let on = || Some(with(|v: &mut BoolValue| v.value = true));
    hcm.stream_error_on_invalid_http_message = on();
    assert!(
      parse(&hcm)
        .unwrap()
        .http1
        .stream_error_on_invalid_http_message
    );
    hcm.http_protocol_options = None;
    let c = parse(&hcm).unwrap();
    assert!(c.http1.stream_error_on_invalid_http_message);
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    hcm.http_protocol_options = Some(with(|o: &mut Http1ProtocolOptions| {
      o.override_stream_error_on_invalid_http_message = Some(BoolValue::default());
    }));
    assert!(
      !parse(&hcm)
        .unwrap()
        .http1
        .stream_error_on_invalid_http_message,
      "the codec's override wins"
    );
    hcm.stream_error_on_invalid_http_message = None;
    hcm.http_protocol_options = Some(with(|o: &mut Http1ProtocolOptions| {
      o.override_stream_error_on_invalid_http_message = on();
    }));
    assert!(
      parse(&hcm)
        .unwrap()
        .http1
        .stream_error_on_invalid_http_message
    );

    // The `preserve_case` formatter keeps the keys of a request's headers; the dynamic modules
    // formatter is ignored and named, and any other is no formatter.
    use envoy_types::pb::envoy::extensions::http::header_formatters::preserve_case::v3 as preserve;
    use preserve::PreserveCaseFormatterConfig;
    let stateful = |type_url: &str, value: Vec<u8>| {
      let mut hcm = hcm.clone();
      hcm.http_protocol_options = Some(with(|o: &mut Http1ProtocolOptions| {
        o.header_key_format = format(http1::header_key_format::HeaderFormat::StatefulFormatter(
          with(|t: &mut TypedExtensionConfig| {
            t.name = "f".to_string();
            t.typed_config = Some(with(|a: &mut envoy_types::pb::google::protobuf::Any| {
              a.type_url = type_url.to_string();
              a.value = value.clone();
            }));
          }),
        ));
        o.override_stream_error_on_invalid_http_message = Some(BoolValue::default());
      }));
      parse(&hcm)
    };
    let preserve = |c: PreserveCaseFormatterConfig| {
      stateful(&PreserveCaseFormatterConfig::type_url(), c.encode_to_vec())
    };
    let c = preserve(PreserveCaseFormatterConfig::default()).unwrap();
    assert!(!c.http1.proper_case_header_keys);
    assert_eq!(c.http1.preserve_header_key_case, Some(false));
    assert!(c.unsupported.is_empty());
    let c = preserve(with(|c: &mut PreserveCaseFormatterConfig| {
      c.forward_reason_phrase = true;
      c.formatter_type_on_envoy_headers = 1;
    }))
    .unwrap();
    assert_eq!(c.http1.preserve_header_key_case, Some(true));
    assert_eq!(
      preserve(with(|c: &mut PreserveCaseFormatterConfig| {
        c.formatter_type_on_envoy_headers = 2
      }))
      .err()
      .unwrap(),
      "http_protocol_options.header_key_format.stateful_formatter: \
       PreserveCaseFormatterConfigValidationError.FormatterTypeOnEnvoyHeaders: value must be one \
       of the defined enum values"
    );
    let c = stateful(MODULE_FORMATTER, Vec::new()).unwrap();
    assert_eq!(c.http1.preserve_header_key_case, None);
    assert_eq!(
      c.unsupported,
      ["http_protocol_options.header_key_format.stateful_formatter"]
    );
    assert_eq!(
      stateful("type.googleapis.com/x.Y", Vec::new())
        .err()
        .unwrap(),
      "http_protocol_options.header_key_format.stateful_formatter: Didn't find a registered \
       implementation for 'f' with type URL: 'x.Y'"
    );

    hcm.http_protocol_options = Some(with(|o: &mut Http1ProtocolOptions| {
      o.ignore_http_11_upgrade = vec![with(|m: &mut StringMatcherProto| {
        m.match_pattern = Some(MatchPattern::Prefix("tls/".to_string()));
      })];
    }));
    let c = parse(&hcm).unwrap();
    assert!(c.http1.ignore_upgrades[0].matches(b"tls/1.2"));
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    hcm.http_protocol_options = Some(with(|o: &mut Http1ProtocolOptions| {
      o.ignore_http_11_upgrade = vec![StringMatcherProto::default()];
    }));
    assert_eq!(
      parse(&hcm).err().unwrap(),
      "http_protocol_options.ignore_http_11_upgrade: string matcher has no pattern"
    );
  }

  #[test]
  fn access_logs_are_checked() {
    use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
    use envoy_types::pb::envoy::extensions::access_loggers::stream::v3::StdoutAccessLog;
    use prost::Name;
    let log = |type_url: String| {
      with(|l: &mut AccessLog| {
        l.name = "l".to_string();
        l.config_type = Some(ConfigType::TypedConfig(with(
          |a: &mut envoy_types::pb::google::protobuf::Any| a.type_url = type_url,
        )));
      })
    };
    let mut hcm = base();
    hcm.access_log = vec![log(StdoutAccessLog::type_url())];
    let c = parse(&hcm).unwrap();
    assert_eq!(c.access_log.len(), 1);
    assert_eq!(c.access_log_flush, AccessLogFlush::default());
    hcm
      .access_log
      .push(log("type.googleapis.com/x.Y".to_string()));
    assert_eq!(
      parse(&hcm).unwrap_err(),
      "access_log: access log 'l' of type 'type.googleapis.com/x.Y' is not supported yet"
    );
  }

  #[test]
  fn connection_limits() {
    for (action, want) in [
      (
        HeadersWithUnderscoresAction::RejectRequest,
        UnderscoreAction::Reject,
      ),
      (
        HeadersWithUnderscoresAction::DropHeader,
        UnderscoreAction::Drop,
      ),
      (HeadersWithUnderscoresAction::Allow, UnderscoreAction::Allow),
    ] {
      let mut hcm = base();
      hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
        o.headers_with_underscores_action = action as i32;
        o.max_requests_per_connection = u32_value(3);
      }));
      let c = parse(&hcm).unwrap();
      assert_eq!(c.headers_with_underscores, want);
      assert_eq!(c.max_requests_per_connection, 3);
      assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    }
    let mut hcm = base();
    hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
      o.headers_with_underscores_action = 99;
    }));
    assert_eq!(
      parse(&hcm).unwrap().headers_with_underscores,
      UnderscoreAction::Allow,
      "an unknown action allows, as the HCM's default"
    );
  }

  #[test]
  fn timeouts() {
    let pb = |ms: i64| {
      Some(with(
        |d: &mut envoy_types::pb::google::protobuf::Duration| {
          d.seconds = ms / 1000;
          d.nanos = (ms % 1000 * 1_000_000) as i32;
        },
      ))
    };
    let mut hcm = base();
    hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
      o.idle_timeout = pb(0);
      o.max_connection_duration = pb(2500);
      o.max_connection_duration_jitter = Some(with(|p: &mut Percent| p.value = 10.0));
      o.max_stream_duration = pb(1500);
    }));
    hcm.http1_safe_max_connection_duration = true;
    hcm.drain_timeout = pb(100);
    hcm.drain_timeout_jitter = Some(with(|p: &mut Percent| p.value = 2.5));
    hcm.stream_flush_timeout = pb(10);
    hcm.represent_ipv4_remote_address_as_ipv4_mapped_ipv6 = true;
    hcm.stream_idle_timeout = pb(0);
    hcm.request_timeout = pb(7000);
    hcm.request_headers_timeout = pb(250);
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.timeouts,
      TimeoutSettings {
        idle_ms: 0,
        max_connection_duration_ms: 2500,
        max_connection_duration_jitter_ms: 250,
        http1_safe_max_connection_duration: true,
        drain_ms: 100,
        drain_jitter_ms: 3,
        stream_idle_ms: 0,
        stream_flush_ms: 10,
        request_ms: 7000,
        request_headers_ms: 250,
        max_stream_duration_ms: 1500,
      }
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);

    hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
      o.max_connection_duration = pb(2500);
    }));
    let c = parse(&hcm).unwrap();
    assert_eq!(c.timeouts.idle_ms, 3_600_000);
    hcm.stream_flush_timeout = None;
    hcm.stream_idle_timeout = pb(40);
    assert_eq!(
      parse(&hcm).unwrap().timeouts.stream_flush_ms,
      40,
      "the stream idle timeout stands in"
    );
    hcm.stream_idle_timeout = None;
    assert_eq!(parse(&hcm).unwrap().timeouts.stream_flush_ms, 300_000);
    hcm.drain_timeout_jitter = Some(with(|p: &mut Percent| p.value = 0.0));
    assert_eq!(parse(&hcm).unwrap().timeouts.drain_jitter_ms, 0);
    hcm.drain_timeout = pb(0);
    hcm.drain_timeout_jitter = Some(with(|p: &mut Percent| p.value = 50.0));
    assert_eq!(parse(&hcm).unwrap().timeouts.drain_jitter_ms, 0);
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
  }

  #[test]
  fn supported_fields() {
    let mut hcm = base();
    hcm.codec_type = CodecType::Http1 as i32;
    hcm.server_name = "custom".to_string();
    hcm.generate_request_id = Some(with(|v: &mut BoolValue| v.value = false));
    hcm.max_request_headers_kb = u32_value(8);
    hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
      o.max_headers_count = u32_value(7);
    }));
    hcm.delayed_close_timeout = Some(Default::default());
    let mut disabled = filter("off", "type.googleapis.com/b.B");
    disabled.disabled = true;
    let mut optional = filter("b", "type.googleapis.com/b.B");
    optional.is_optional = true;
    hcm.http_filters = vec![
      filter("a", "type.googleapis.com/a.A"),
      disabled,
      optional,
      router(),
    ];
    let c = parse(&hcm).unwrap();
    assert_eq!(c.server_name, "custom");
    assert!(!c.headers.generate_request_id);
    assert_eq!(c.max_request_headers_kb, 8);
    assert_eq!(c.max_request_headers_count, 7);
    assert_eq!(c.delayed_close_timeout, Duration::ZERO);
    assert_eq!(
      c.http_filters,
      vec![
        HttpFilter {
          name: "a".to_string(),
          type_url: "type.googleapis.com/a.A".to_string(),
          config: b"cfg".to_vec(),
          is_optional: false,
          disabled: false,
        },
        HttpFilter {
          name: "off".to_string(),
          type_url: "type.googleapis.com/b.B".to_string(),
          config: b"cfg".to_vec(),
          is_optional: false,
          disabled: true,
        },
        HttpFilter {
          name: "b".to_string(),
          type_url: "type.googleapis.com/b.B".to_string(),
          config: b"cfg".to_vec(),
          is_optional: true,
          disabled: false,
        },
      ]
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
  }

  #[test]
  fn the_router_cannot_be_disabled_by_default() {
    let mut hcm = base();
    let mut r = router();
    r.disabled = true;
    hcm.http_filters = vec![filter("a", "type.googleapis.com/a.A"), r];
    assert_eq!(
      parse(&hcm).err().unwrap(),
      "Error: the last (terminal) filter (envoy.filters.http.router) in the chain cannot be \
       disabled by default."
    );
  }

  fn upgrade(name: &str, enabled: Option<bool>) -> UpgradeConfigProto {
    with(|u: &mut UpgradeConfigProto| {
      u.upgrade_type = name.to_string();
      u.enabled = enabled.map(|value| with(|v: &mut BoolValue| v.value = value));
    })
  }

  #[test]
  fn upgrade_configs() {
    let mut hcm = base();
    assert!(parse(&hcm).unwrap().upgrades.is_empty());
    hcm.upgrade_configs = vec![upgrade("WebSocket", None), upgrade("foo", Some(false))];
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.upgrades,
      vec![
        UpgradeConfig {
          upgrade_type: "WebSocket".to_string(),
          enabled: true
        },
        UpgradeConfig {
          upgrade_type: "foo".to_string(),
          enabled: false
        },
      ]
    );
    assert!(c.unsupported.is_empty());

    hcm.upgrade_configs.push(upgrade("websocket", None));
    assert_eq!(
      parse(&hcm).unwrap_err(),
      "Error: multiple upgrade configs with the same name: 'websocket'"
    );

    let chained = |filters| {
      vec![with(|u: &mut UpgradeConfigProto| {
        u.upgrade_type = "websocket".to_string();
        u.filters = filters;
      })]
    };
    hcm.upgrade_configs = chained(vec![filter("ws", "type.googleapis.com/a.A"), router()]);
    let c = parse(&hcm).unwrap();
    assert_eq!(c.upgrade_filters.len(), 1);
    assert_eq!(c.upgrade_filters[0].0, "websocket");
    assert_eq!(
      c.upgrade_filters[0]
        .1
        .iter()
        .map(|f| f.name.as_str())
        .collect::<Vec<_>>(),
      ["ws"]
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    hcm.upgrade_configs = chained(vec![router_with(with(|r: &mut Router| {
      r.suppress_envoy_headers = true
    }))]);
    assert_eq!(
      parse(&hcm).unwrap().unsupported,
      ["upgrade_configs.filters (router)"],
      "an upgrade's router is the connection manager's own"
    );
    let log = |type_url: String| {
      use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
      with(|l: &mut AccessLog| {
        l.name = "l".to_string();
        l.config_type = Some(ConfigType::TypedConfig(with(
          |a: &mut envoy_types::pb::google::protobuf::Any| a.type_url = type_url,
        )));
      })
    };
    let stdout = || {
      use envoy_types::pb::envoy::extensions::access_loggers::stream::v3::StdoutAccessLog;
      use prost::Name;
      log(StdoutAccessLog::type_url())
    };
    hcm.upgrade_configs = chained(vec![router_with(with(|r: &mut Router| {
      r.upstream_log = vec![stdout(), stdout()]
    }))]);
    let c = parse(&hcm).unwrap();
    assert!(
      c.unsupported.is_empty(),
      "an upgrade's router has upstream logs of its own: {:?}",
      c.unsupported
    );
    assert!(c.upstream_log.is_empty());
    assert_eq!(c.upgrade_upstream_logs.len(), 1);
    assert_eq!(c.upgrade_upstream_logs[0].len(), 2);
    hcm.upgrade_configs = chained(vec![router_with(with(|r: &mut Router| {
      r.upstream_log = vec![log("type.googleapis.com/x.Y".to_string())]
    }))]);
    assert_eq!(
      parse(&hcm).unwrap_err(),
      "upgrade_configs 'websocket': router: upstream_log: access log 'l' of type \
       'type.googleapis.com/x.Y' is not supported yet"
    );
    hcm.upgrade_configs = chained(vec![filter("ws", "type.googleapis.com/a.A")]);
    assert_eq!(
      parse(&hcm).unwrap_err(),
      "upgrade_configs 'websocket': the last HTTP filter must be the router"
    );
    hcm.upgrade_configs = chained(vec![router(), filter("ws", "type.googleapis.com/a.A")]);
    assert!(parse(&hcm)
      .unwrap_err()
      .starts_with("upgrade_configs 'websocket': HTTP filter 'ws' follows the router"));

    hcm.upgrade_configs = vec![upgrade("websocket", None), upgrade("CONNECT", None)];
    let c = parse(&hcm).unwrap();
    assert_eq!(c.upgrades[1].upgrade_type, "CONNECT");
    assert!(c.unsupported.is_empty());
  }

  #[test]
  fn http2_keepalive_takes_its_interval_jitter_and_timeout() {
    use crate::codec::http2::Keepalive;
    use envoy_types::pb::envoy::config::core::v3::{Http2ProtocolOptions, KeepaliveSettings};
    use envoy_types::pb::google::protobuf::Duration;
    let ms = |ms: i64| {
      Some(with(|d: &mut Duration| {
        d.seconds = ms / 1000;
        d.nanos = (ms % 1000 * 1_000_000) as i32;
      }))
    };
    let keepalive = |k: KeepaliveSettings| {
      let mut hcm = base();
      hcm.http2_protocol_options = Some(with(|o: &mut Http2ProtocolOptions| {
        o.connection_keepalive = Some(k)
      }));
      parse(&hcm)
    };
    let c = keepalive(with(|k: &mut KeepaliveSettings| {
      k.interval = ms(1000);
      k.timeout = ms(2500);
    }))
    .unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(
      c.http2.keepalive,
      Some(Keepalive {
        interval_ms: 1000,
        jitter_ms: 150,
        timeout_ms: 2500
      })
    );
    let c = keepalive(with(|k: &mut KeepaliveSettings| {
      k.interval = ms(999);
      k.interval_jitter = Some(with(|p: &mut Percent| p.value = 50.0));
      k.timeout = ms(1);
    }))
    .unwrap();
    assert_eq!(
      c.http2.keepalive,
      Some(Keepalive {
        interval_ms: 999,
        jitter_ms: 499,
        timeout_ms: 1
      })
    );
    let c = keepalive(with(|k: &mut KeepaliveSettings| k.timeout = ms(5))).unwrap();
    assert_eq!(c.http2.keepalive.unwrap().interval_ms, 0);
    let error = |k| keepalive(k).err().unwrap();
    assert_eq!(
      error(KeepaliveSettings::default()),
      "http2_protocol_options.connection_keepalive.timeout: value is required"
    );
    assert_eq!(
      error(with(|k: &mut KeepaliveSettings| {
        k.timeout = Some(with(|d: &mut Duration| d.nanos = 999_999))
      })),
      "http2_protocol_options.connection_keepalive.timeout: value must be greater than or equal \
       to 1ms"
    );
    assert_eq!(
      error(with(|k: &mut KeepaliveSettings| {
        k.timeout = ms(5);
        k.interval = Some(Duration::default());
      })),
      "http2_protocol_options.connection_keepalive.interval: value must be greater than or equal \
       to 1ms"
    );
    assert_eq!(
      error(with(|k: &mut KeepaliveSettings| {
        k.timeout = ms(5);
        k.interval_jitter = Some(with(|p: &mut Percent| p.value = 100.5));
      })),
      "http2_protocol_options.connection_keepalive.interval_jitter: value must be inside range \
       [0, 100]"
    );
  }

  #[test]
  fn http2_flood_limits_are_envoys_unless_set() {
    use envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions;
    use envoy_types::pb::google::protobuf::UInt32Value;
    let limits = |o: Http2ProtocolOptions| {
      let mut hcm = base();
      hcm.http2_protocol_options = Some(o);
      parse(&hcm).map(|c| {
        assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
        let s = c.http2;
        (
          s.max_empty_frames,
          s.max_priority_frames_per_stream,
          s.max_window_updates_per_data_frame,
        )
      })
    };
    let n = |value: u32| Some(with(|v: &mut UInt32Value| v.value = value));
    assert_eq!(limits(Default::default()).unwrap(), (1, 100, 10));
    assert_eq!(
      limits(with(|o: &mut Http2ProtocolOptions| {
        o.max_consecutive_inbound_frames_with_empty_payload = n(0);
        o.max_inbound_priority_frames_per_stream = n(7);
        o.max_inbound_window_update_frames_per_data_frame_sent = n(3);
      }))
      .unwrap(),
      (0, 7, 3)
    );
    assert_eq!(
      limits(with(|o: &mut Http2ProtocolOptions| {
        o.max_inbound_window_update_frames_per_data_frame_sent = n(0);
      }))
      .unwrap_err(),
      "http2_protocol_options.max_inbound_window_update_frames_per_data_frame_sent: value must be \
       greater than or equal to 1"
    );
  }

  #[test]
  fn http2_stream_errors_and_huffman_coding_are_as_the_codec_options_say() {
    use envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions;
    let b = |value: bool| Some(with(|v: &mut BoolValue| v.value = value));
    let settings = |stream_error: Option<bool>, o: Http2ProtocolOptions| {
      let mut hcm = base();
      hcm.stream_error_on_invalid_http_message = stream_error.and_then(b);
      hcm.http2_protocol_options = Some(o);
      let c = parse(&hcm).unwrap();
      assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
      (
        c.http2.stream_error_on_invalid_http_message,
        c.http2.plain_strings,
      )
    };
    assert_eq!(settings(None, Default::default()), (false, false));
    assert_eq!(settings(Some(true), Default::default()), (true, false));
    // The codec's own setting wins over the connection manager's.
    let own = |value: bool| {
      with(|o: &mut Http2ProtocolOptions| {
        o.override_stream_error_on_invalid_http_message = b(value);
      })
    };
    assert_eq!(settings(Some(true), own(false)), (false, false));
    assert_eq!(settings(None, own(true)), (true, false));
    let huffman =
      |value: bool| with(|o: &mut Http2ProtocolOptions| o.enable_huffman_encoding = b(value));
    assert_eq!(settings(None, huffman(true)), (false, false));
    assert_eq!(settings(None, huffman(false)), (false, true));
  }

  #[test]
  fn the_http2_limit_on_resets_is_nghttp2s_unless_set() {
    use envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions;
    use envoy_types::pb::google::protobuf::UInt64Value;
    let n = |value: u64| Some(with(|v: &mut UInt64Value| v.value = value));
    let limit = |o: Http2ProtocolOptions| {
      let mut hcm = base();
      hcm.http2_protocol_options = Some(o);
      let c = parse(&hcm).unwrap();
      assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
      (c.http2.stream_reset_burst, c.http2.stream_reset_rate)
    };
    assert_eq!(limit(Default::default()), (1000, 33));
    assert_eq!(
      limit(with(
        |o: &mut Http2ProtocolOptions| o.stream_reset_burst = n(5)
      )),
      (5, 33)
    );
    assert_eq!(
      limit(with(
        |o: &mut Http2ProtocolOptions| o.stream_reset_rate = n(0)
      )),
      (1000, 0)
    );
    assert_eq!(
      limit(with(|o: &mut Http2ProtocolOptions| {
        o.stream_reset_burst = n(0);
        o.stream_reset_rate = n(7);
      })),
      (0, 7)
    );
  }

  #[test]
  fn the_size_of_an_http2_header_is_nghttp2s_unless_set() {
    use envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions;
    let n = |value: u32| Some(with(|v: &mut UInt32Value| v.value = value));
    let field = |headers_kb: Option<u32>, field_kb: Option<u32>| {
      let mut hcm = base();
      hcm.max_request_headers_kb = headers_kb.and_then(n);
      hcm.http2_protocol_options = Some(with(|o: &mut Http2ProtocolOptions| {
        o.max_header_field_size_kb = field_kb.and_then(n)
      }));
      parse(&hcm).map(|c| {
        assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
        c.http2.max_header_field
      })
    };
    assert_eq!(field(None, None), Ok(65536));
    assert_eq!(field(Some(600), None), Ok(65536));
    assert_eq!(field(Some(64), Some(64)), Ok(65536));
    assert_eq!(field(Some(600), Some(128)), Ok(128 * 1024));
    assert_eq!(field(Some(256), Some(256)), Ok(256 * 1024));
    // It is no more than the headers may take, which is 60 KiB unless set.
    for (headers, size) in [(None, 64), (Some(127), 128)] {
      assert_eq!(
        field(headers, Some(size)).unwrap_err(),
        "max_header_field_size_kb must not exceed max_request_headers_kb"
      );
    }
    for size in [0, 63, 257] {
      assert!(field(Some(600), Some(size))
        .unwrap_err()
        .contains("must be inside range [64, 256]"));
    }
  }

  #[test]
  fn http2_custom_settings_are_checked_as_envoy_checks_them() {
    use envoy_types::pb::envoy::config::core::v3::http2_protocol_options::SettingsParameter;
    use envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions;
    let n = |value: u32| Some(with(|v: &mut UInt32Value| v.value = value));
    let custom = |params: &[(u32, u32)], named: fn(&mut Http2ProtocolOptions)| {
      let mut hcm = base();
      hcm.http2_protocol_options = Some(with(|o: &mut Http2ProtocolOptions| {
        o.custom_settings_parameters = params
          .iter()
          .map(|&(id, value)| {
            with(|p: &mut SettingsParameter| {
              p.identifier = n(id);
              p.value = n(value);
            })
          })
          .collect();
        o.max_metadata_size = Some(Default::default());
        o.disallow_obs_text = Some(Default::default());
        named(o);
      }));
      parse(&hcm).map(|c| {
        assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
        c.http2.custom_settings
      })
    };
    let none = |_: &mut Http2ProtocolOptions| {};
    assert_eq!(
      custom(&[(0x99, 1), (0x5, 32_768), (0x99, 1), (0x2, 0)], none),
      Ok(vec![(0x99, 1), (0x5, 32_768), (0x2, 0)])
    );
    // A named parameter that is not set leaves its identifier to the custom ones.
    assert_eq!(
      custom(&[(0x1, 1), (0x3, 2)], none),
      Ok(vec![(0x1, 1), (0x3, 2)])
    );
    assert_eq!(
      custom(&[(0x10, 1), (0x5, 32_768), (0x10, 2), (0x5, 20_000)], none).unwrap_err(),
      "inconsistent HTTP/2 custom SETTINGS parameter(s) detected; identifiers = {0x10,0x05}"
    );
    assert_eq!(
      custom(&[(0x4, 1), (0x1, 1)], |o| {
        o.hpack_table_size = Some(with(|v: &mut UInt32Value| v.value = 1));
        o.initial_stream_window_size = Some(with(|v: &mut UInt32Value| v.value = 65_535));
      })
      .unwrap_err(),
      "the {initial_stream_window_size,hpack_table_size} HTTP/2 SETTINGS parameter(s) can not be \
       configured through both named and custom parameters"
    );
    // A pushed or a CONNECT setting fails at once, before the identifiers seen twice.
    assert_eq!(
      custom(&[(0x10, 1), (0x10, 2), (0x2, 1)], none).unwrap_err(),
      "server push is not supported by Envoy and can not be enabled via a SETTINGS parameter."
    );
    assert_eq!(
      custom(&[(0x8, 0)], none).unwrap_err(),
      "the \"allow_connect\" SETTINGS parameter must only be configured through the named field"
    );
    assert_eq!(
      custom(&[(0x1_0000, 0)], none).unwrap_err(),
      "http2_protocol_options.custom_settings_parameters[0].identifier: value must be less than \
       or equal to 65535"
    );
    for (id, value) in [(0x5, 16_383), (0x5, 1 << 24), (0x4, 1 << 31), (0x9, 2)] {
      assert!(
        custom(&[(id, value)], none)
          .unwrap_err()
          .contains("nghttp2 does not send SETTINGS parameter"),
        "{id:#x} {value}"
      );
    }
    let mut hcm = base();
    hcm.http2_protocol_options = Some(with(|o: &mut Http2ProtocolOptions| {
      o.custom_settings_parameters = vec![with(|p: &mut SettingsParameter| p.identifier = n(1))];
    }));
    assert_eq!(
      parse(&hcm).unwrap_err(),
      "http2_protocol_options.custom_settings_parameters[0].value: value is required"
    );
  }

  #[test]
  fn http2_limits_on_what_waits_to_be_written_are_envoys_unless_set() {
    use envoy_types::pb::envoy::config::core::v3::Http2ProtocolOptions;
    let n = |value: u32| Some(with(|v: &mut UInt32Value| v.value = value));
    let limits = |o: Http2ProtocolOptions| {
      let mut hcm = base();
      hcm.http2_protocol_options = Some(o);
      let c = parse(&hcm)?;
      assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
      let s = c.http2;
      Ok::<_, String>((s.max_outbound_frames, s.max_outbound_control_frames))
    };
    assert_eq!(limits(Default::default()).unwrap(), (10000, 1000));
    assert_eq!(
      limits(with(|o: &mut Http2ProtocolOptions| {
        o.max_outbound_frames = n(5);
        o.max_outbound_control_frames = n(3);
      }))
      .unwrap(),
      (5, 3)
    );
    for (name, o) in [
      (
        "max_outbound_frames",
        with(|o: &mut Http2ProtocolOptions| o.max_outbound_frames = n(0)),
      ),
      (
        "max_outbound_control_frames",
        with(|o: &mut Http2ProtocolOptions| o.max_outbound_control_frames = n(0)),
      ),
    ] {
      assert_eq!(
        limits(o).unwrap_err(),
        format!("http2_protocol_options.{name}: value must be greater than or equal to 1")
      );
    }
  }

  #[test]
  fn tracing_takes_its_sampling_as_envoy_rounds_it() {
    use crate::tracing::{Fraction, Sampling, TracingConfig};
    let mut hcm = base();
    assert_eq!(parse(&hcm).unwrap().tracing, None);
    hcm.tracing = Some(Tracing::default());
    let c = parse(&hcm).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(
      c.tracing,
      Some(TracingConfig {
        sampling: Sampling {
          client: Fraction::ALL,
          random: Fraction {
            numerator: 10000,
            denominator: 10000
          },
          overall: Fraction {
            numerator: 10000,
            denominator: 10000
          },
          operation: false,
        },
        request_id_sampling: true,
        ..TracingConfig::default()
      })
    );
    let percent = |value| Some(with(|p: &mut Percent| p.value = value));
    hcm.tracing = Some(with(|t: &mut Tracing| {
      t.client_sampling = percent(50.9);
      t.random_sampling = percent(12.345);
      t.overall_sampling = percent(0.0);
      t.operation = "%REQ(:path)%".to_string();
      t.verbose = true;
    }));
    let sampling = parse(&hcm).unwrap().tracing.unwrap().sampling;
    assert_eq!(
      (
        sampling.client,
        sampling.random,
        sampling.overall,
        sampling.operation
      ),
      (
        Fraction {
          numerator: 50,
          denominator: 100
        },
        Fraction {
          numerator: 1234,
          denominator: 10000
        },
        Fraction {
          numerator: 0,
          denominator: 10000
        },
        true
      )
    );
    for bad in [-1.0, 100.5, f64::NAN] {
      hcm.tracing = Some(with(|t: &mut Tracing| t.random_sampling = percent(bad)));
      assert_eq!(
        parse(&hcm).unwrap_err(),
        "tracing.random_sampling: value must be inside range [0, 100]",
        "{bad}"
      );
    }
    hcm.tracing = Some(Tracing::default());
    hcm.request_id_extension = Some(with(|r: &mut RequestIdExtension| {
      use envoy_types::pb::envoy::extensions::request_id::uuid::v3::UuidRequestIdConfig;
      r.typed_config = Some(with(|a: &mut Any| {
        a.type_url = UUID_REQUEST_ID.to_string();
        a.value = with(|c: &mut UuidRequestIdConfig| {
          c.use_request_id_for_trace_sampling = Some(BoolValue::default());
        })
        .encode_to_vec();
      }));
    }));
    let c = parse(&hcm).unwrap();
    assert!(!c.tracing.unwrap().request_id_sampling);
    assert!(c.headers.pack_trace_reason);
  }

  #[test]
  fn tracing_takes_its_provider_and_what_its_spans_are_given() {
    use crate::tracing::{CustomTag, MetadataKind, TagSource, TagType, TracingConfig};
    use envoy_types::pb::envoy::config::trace::v3::tracing::Http;
    use envoy_types::pb::envoy::r#type::metadata::v3::metadata_key::path_segment::Segment;
    use envoy_types::pb::envoy::r#type::metadata::v3::metadata_key::PathSegment;
    use envoy_types::pb::envoy::r#type::metadata::v3::metadata_kind::{Kind, Route};
    use envoy_types::pb::envoy::r#type::metadata::v3::{MetadataKey, MetadataKind as KindProto};
    use envoy_types::pb::envoy::r#type::tracing::v3::custom_tag::{
      Environment,
      Header,
      Literal,
      Metadata,
      Type,
      ValueType,
    };
    use envoy_types::pb::envoy::r#type::tracing::v3::CustomTag as TagProto;
    let tag = |name: &str, value_type: ValueType, t: Type| {
      with(|c: &mut TagProto| {
        c.tag = name.to_string();
        c.value_type = value_type as i32;
        c.r#type = Some(t);
      })
    };
    let literal = |v: &str| Type::Literal(with(|l: &mut Literal| l.value = v.to_string()));
    let mut hcm = base();
    let provider = with(|p: &mut Http| p.name = "envoy.tracers.zipkin".to_string());
    hcm.tracing = Some(with(|t: &mut Tracing| {
      t.provider = Some(provider.clone());
      t.verbose = true;
      t.max_path_tag_length = u32_value(7);
      t.spawn_upstream_span = Some(with(|b: &mut BoolValue| b.value = true));
      t.no_context_propagation = true;
      t.operation = "%REQ(:method)%".to_string();
      t.upstream_operation = "to %UPSTREAM_CLUSTER%".to_string();
      t.custom_tags = vec![
        tag("a", ValueType::Unspecified, literal("one")),
        tag("a", ValueType::String, literal("two")),
        tag("n", ValueType::Int, literal("3")),
        tag(
          "e",
          ValueType::Bool,
          Type::Environment(with(|e: &mut Environment| {
            e.name = "HCM_V2_NO_SUCH_VARIABLE".to_string();
            e.default_value = "unset".to_string();
          })),
        ),
        tag(
          "h",
          ValueType::Double,
          Type::RequestHeader(with(|h: &mut Header| {
            h.name = "X-Tag".to_string();
            h.default_value = "none".to_string();
          })),
        ),
        tag(
          "m",
          ValueType::String,
          Type::Metadata(with(|m: &mut Metadata| {
            m.kind = Some(with(|k: &mut KindProto| {
              k.kind = Some(Kind::Route(Route::default()));
            }));
            m.metadata_key = Some(with(|k: &mut MetadataKey| {
              k.key = "ns".to_string();
              k.path = vec![with(|p: &mut PathSegment| {
                p.segment = Some(Segment::Key("k".to_string()));
              })];
            }));
            m.default_value = "d".to_string();
          })),
        ),
        tag("v", ValueType::String, Type::Value("%REQ(x)%".to_string())),
      ];
    }));
    let c = parse(&hcm).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    let t = c.tracing.unwrap();
    assert_eq!(t.provider, Some(provider.encode_to_vec()));
    assert!(t.verbose && t.spawn_upstream_span && t.no_context_propagation);
    assert_eq!(t.max_path_tag_length, 7);
    assert!(t.tags.operation.is_some() && t.tags.upstream_operation.is_some());
    let parsed = |name: &str, value_type, v: &str| CustomTag {
      name: name.to_string(),
      value_type,
      source: TagSource::Literal(v.to_string()),
    };
    assert_eq!(
      t.tags.custom[.. 5],
      [
        // The first tag of a name stays.
        parsed("a", TagType::String, "one"),
        parsed("n", TagType::Int, "3"),
        parsed("e", TagType::Bool, "unset"),
        CustomTag {
          name: "h".to_string(),
          value_type: TagType::Double,
          source: TagSource::RequestHeader {
            name: b"x-tag".to_vec(),
            default: "none".to_string(),
          },
        },
        CustomTag {
          name: "m".to_string(),
          value_type: TagType::String,
          source: TagSource::Metadata {
            kind: MetadataKind::Route,
            namespace: "ns".to_string(),
            path: vec!["k".to_string()],
            default: "d".to_string(),
          },
        },
      ]
    );
    assert!(matches!(t.tags.custom[5].source, TagSource::Format(_)));
    assert_eq!(t.tags.custom.len(), 6);

    // Without any of it, the spans are the null tracer's.
    hcm.tracing = Some(Tracing::default());
    let t = parse(&hcm).unwrap().tracing.unwrap();
    assert_eq!(
      (t.provider, t.verbose, t.max_path_tag_length),
      (None, false, 256)
    );
    assert_eq!(t.tags, TracingConfig::default().tags);

    for (tracing, error) in [
      (
        with(|t: &mut Tracing| t.custom_tags = vec![TagProto::default()]),
        "tracing.custom_tags: tag: value length must be at least 1 characters",
      ),
      (
        with(|t: &mut Tracing| {
          t.custom_tags = vec![with(|c: &mut TagProto| c.tag = "t".to_string())];
        }),
        "tracing.custom_tags: t: type is required",
      ),
      (
        with(|t: &mut Tracing| t.custom_tags = vec![tag("t", ValueType::String, literal(""))]),
        "tracing.custom_tags: t: literal: value length must be at least 1 characters",
      ),
    ] {
      hcm.tracing = Some(tracing);
      assert_eq!(parse(&hcm).unwrap_err(), error);
    }
  }

  #[test]
  fn the_routers_start_child_span_is_rejected() {
    let mut h = base();
    h.http_filters = vec![router_with(with(|r: &mut Router| {
      #[allow(deprecated)]
      {
        r.start_child_span = true;
      }
    }))];
    assert_eq!(
      parse(&h).unwrap_err(),
      crate::deprecated::unsupported(
        "envoy.extensions.filters.http.router.v3.Router.start_child_span"
      )
    );
  }

  #[test]
  fn no_filters_means_the_router_alone() {
    let mut hcm = base();
    hcm.http_filters.clear();
    assert!(parse(&hcm).unwrap().http_filters.is_empty());
  }

  #[test]
  fn unsupported_fields_are_reported() {
    let mut hcm = base();
    hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
      o.max_headers_count = u32_value(7);
    }));
    hcm.internal_address_config = Some(with(|c: &mut InternalAddressConfig| c.unix_sockets = true));
    hcm.append_local_overload = true;
    hcm.record_route_resolution_stats = true;
    hcm.path_normalization_options = Some(Default::default());
    hcm.http3_protocol_options = Some(Default::default());
    assert_eq!(
      parse(&hcm).unwrap().unsupported,
      vec!["internal_address_config"]
    );
  }

  #[test]
  fn access_log_options() {
    let duration = |seconds, nanos| {
      Some(with(
        |d: &mut envoy_types::pb::google::protobuf::Duration| {
          d.seconds = seconds;
          d.nanos = nanos;
        },
      ))
    };
    let mut hcm = base();
    hcm.access_log_options = Some(with(|o: &mut HcmAccessLogOptions| {
      o.flush_access_log_on_new_request = true;
      o.flush_log_on_tunnel_successfully_established = true;
      o.access_log_flush_interval = duration(1, 500_000_000);
    }));
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.access_log_flush,
      AccessLogFlush {
        on_new_request: true,
        on_tunnel_established: true,
        interval_ms: 1500,
      }
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);

    let interval = |d| {
      let mut hcm = base();
      hcm.access_log_options = Some(with(|o: &mut HcmAccessLogOptions| {
        o.access_log_flush_interval = d;
      }));
      parse(&hcm).map(|c| c.access_log_flush)
    };
    assert_eq!(
      interval(duration(0, 1_000_000)).unwrap(),
      AccessLogFlush {
        on_new_request: false,
        on_tunnel_established: false,
        interval_ms: 1,
      }
    );
    for short in [duration(0, 999_999), duration(-1, 0)] {
      assert_eq!(
        interval(short).unwrap_err(),
        "access_log_flush_interval must be at least 1ms"
      );
    }
    assert_eq!(
      parse(&base()).unwrap().access_log_flush,
      AccessLogFlush::default()
    );
  }

  #[test]
  fn early_header_mutation_extensions() {
    use early::header_mutation::v3::HeaderMutation as Extension;
    use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::Action;
    use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
    use envoy_types::pb::envoy::extensions::http::early_header_mutation as early;
    let remove =
      |name: &str| with(|m: &mut HeaderMutation| m.action = Some(Action::Remove(name.to_string())));
    let extension = |type_url: &str, value: Vec<u8>| {
      with(|e: &mut TypedExtensionConfig| {
        e.name = "e".to_string();
        e.typed_config = Some(with(|a: &mut Any| {
          a.type_url = type_url.to_string();
          a.value = value;
        }));
      })
    };
    let mutations = |m: Vec<HeaderMutation>| {
      extension(
        EARLY_HEADER_MUTATION,
        with(|e: &mut Extension| e.mutations = m).encode_to_vec(),
      )
    };
    let mut hcm = base();
    hcm.early_header_mutation_extensions = vec![
      mutations(vec![remove("a"), remove("b")]),
      mutations(vec![remove("c")]),
    ];
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.early_header_mutations,
      [remove("a"), remove("b"), remove("c")]
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);

    let err = |e: TypedExtensionConfig| {
      let mut hcm = base();
      hcm.early_header_mutation_extensions = vec![e];
      parse(&hcm).unwrap_err()
    };
    assert_eq!(
      err(extension("type.googleapis.com/x.Y", Vec::new())),
      "early header mutation extension 'e' of type 'x.Y' is not supported"
    );
    assert!(err(TypedExtensionConfig::default()).contains("is not supported"));
    assert_eq!(
      err(mutations(Vec::new())),
      "early header mutation extension 'e': mutations must not be empty"
    );
    assert_eq!(
      err(mutations(vec![HeaderMutation::default()])),
      "early header mutation extension 'e': header mutation without an action"
    );
    assert!(err(extension(EARLY_HEADER_MUTATION, vec![0xff]))
      .starts_with("early header mutation extension 'e': failed to decode"));
    let formatters = with(|e: &mut Extension| {
      e.mutations = vec![remove("a")];
      e.formatters = vec![TypedExtensionConfig::default()];
    });
    assert_eq!(
      err(extension(EARLY_HEADER_MUTATION, formatters.encode_to_vec())),
      "early header mutation extension 'e': formatters are not supported"
    );
  }

  #[test]
  fn request_id_extension() {
    let mut hcm = base();
    let id = |type_url: Option<&str>| {
      Some(with(|r: &mut RequestIdExtension| {
        r.typed_config = type_url.map(|t| with(|a: &mut Any| a.type_url = t.to_string()));
      }))
    };
    for accepted in [None, Some(UUID_REQUEST_ID)] {
      hcm.request_id_extension = id(accepted);
      assert!(parse(&hcm).unwrap().unsupported.is_empty(), "{accepted:?}");
    }
    hcm.request_id_extension = id(Some("type.googleapis.com/x.Y"));
    assert_eq!(parse(&hcm).unwrap().unsupported, ["request_id_extension"]);
  }

  #[test]
  fn proxy_status_config() {
    let mut hcm = base();
    assert_eq!(parse(&hcm).unwrap().proxy_status, None);
    hcm.server_name = "s".to_string();
    hcm.proxy_status_config = Some(with(|c: &mut ProxyStatusConfig| {
      c.remove_details = true;
      c.remove_connection_termination_details = true;
      c.remove_response_flags = true;
      c.set_recommended_response_code = true;
    }));
    let c = parse(&hcm).unwrap();
    assert_eq!(
      c.proxy_status,
      Some(ProxyStatus {
        proxy_name: "s".to_string(),
        remove_details: true,
        remove_response_flags: true,
        set_recommended_response_code: true,
      })
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    hcm.proxy_status_config = Some(with(|c: &mut ProxyStatusConfig| {
      c.proxy_name = Some(proxy_status_config::ProxyName::LiteralProxyName(
        "p".to_string(),
      ));
    }));
    let c = parse(&hcm).unwrap();
    assert_eq!(c.proxy_status.unwrap().proxy_name, "p");
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    hcm.proxy_status_config = Some(with(|c: &mut ProxyStatusConfig| {
      c.proxy_name = Some(proxy_status_config::ProxyName::UseNodeId(true));
    }));
    let c = parse(&hcm).unwrap();
    assert_eq!(c.proxy_status.unwrap().proxy_name, "");
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    let node = LocalNode {
      id: "node-1".to_string(),
      cluster: "cluster-1".to_string(),
      address: Some("10.9.8.7".into()),
    };
    let c = Config::parse(&hcm.encode_to_vec(), &node).unwrap();
    assert_eq!(c.headers.node_address.as_deref(), Some("10.9.8.7"));
    assert_eq!(c.proxy_status.unwrap().proxy_name, "node-1");
  }

  #[test]
  fn add_user_agent_names_the_node() {
    use crate::headers::HeaderMap;
    use crate::request_headers::{mutate_request_headers, DownstreamConnection};
    let node = LocalNode {
      id: "node-1".to_string(),
      cluster: "cluster-1".to_string(),
      address: None,
    };
    let mut hcm = base();
    assert_eq!(
      Config::parse(&hcm.encode_to_vec(), &node)
        .unwrap()
        .headers
        .user_agent,
      None
    );
    hcm.add_user_agent = Some(with(|v: &mut BoolValue| v.value = true));
    let c = Config::parse(&hcm.encode_to_vec(), &node).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    let run = |settings: &HeaderSettings, given: &[(&str, &str)]| {
      let mut h = HeaderMap::new();
      h.add(b":path", b"/");
      for (k, v) in given {
        h.add(k.as_bytes(), v.as_bytes());
      }
      let conn = DownstreamConnection {
        remote: Some("8.8.8.8:5".parse().unwrap()),
        ..Default::default()
      };
      mutate_request_headers(&mut h, &conn, settings, &[], String::new).unwrap();
      let get = |k: &str| {
        h.get(k.as_bytes())
          .map(|v| String::from_utf8_lossy(v).into_owned())
      };
      (
        get("user-agent"),
        get("x-envoy-downstream-service-cluster"),
        get("x-envoy-downstream-service-node"),
      )
    };
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
      run(&c.headers, &[]),
      (some("cluster-1"), some("cluster-1"), some("node-1"))
    );
    assert_eq!(
      run(
        &c.headers,
        &[
          ("user-agent", "curl"),
          ("x-envoy-downstream-service-cluster", "spoofed")
        ]
      ),
      (some("curl"), some("cluster-1"), some("node-1"))
    );
    assert_eq!(
      run(&c.headers, &[("user-agent", "")]),
      (some("cluster-1"), some("cluster-1"), some("node-1"))
    );
    let nameless = Config::parse(&hcm.encode_to_vec(), &LocalNode::default()).unwrap();
    assert_eq!(
      run(
        &nameless.headers,
        &[("x-envoy-downstream-service-node", "spoofed")]
      ),
      (some(""), some(""), some("spoofed"))
    );
  }

  #[test]
  fn original_ip_detection_extensions() {
    use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
    use envoy_types::pb::envoy::extensions::http::original_ip_detection::xff::v3::XffTrustedCidrs;
    use envoy_types::pb::envoy::r#type::v3::HttpStatus;
    let extension = |name: &str, type_url: &str, m: &dyn Fn() -> Vec<u8>| {
      with(|e: &mut TypedExtensionConfig| {
        e.name = name.to_string();
        e.typed_config = Some(with(|a: &mut Any| {
          a.type_url = type_url.to_string();
          a.value = m();
        }));
      })
    };
    let cidr = |prefix: &str, len: u32| {
      with(|r: &mut ProtoCidrRange| {
        r.address_prefix = prefix.to_string();
        r.prefix_len = u32_value(len);
      })
    };
    let xff = |c: XffConfig| extension("xff", XFF_IP_DETECTION, &move || c.encode_to_vec());
    let custom = |c: CustomHeaderConfig| {
      extension("custom", CUSTOM_HEADER_IP_DETECTION, &move || {
        c.encode_to_vec()
      })
    };
    let status = |code: i32| Some(with(|s: &mut HttpStatus| s.code = code));
    let mut hcm = base();
    hcm.original_ip_detection_extensions = vec![
      custom(with(|c: &mut CustomHeaderConfig| {
        c.header_name = "X-Real-IP".to_string();
        c.allow_extension_to_set_address_as_trusted = true;
        c.reject_with_status = status(429);
      })),
      custom(with(|c: &mut CustomHeaderConfig| {
        c.header_name = "x-other".to_string();
        c.reject_with_status = status(200);
      })),
      custom(with(|c: &mut CustomHeaderConfig| {
        c.header_name = "x-third".to_string()
      })),
      xff(with(|c: &mut XffConfig| {
        c.xff_trusted_cidrs = Some(with(|t: &mut XffTrustedCidrs| {
          t.cidrs = vec![cidr("10.0.0.0", 8), cidr("bad", 8), cidr("::1", 128)];
        }));
        c.skip_xff_append = Some(with(|v: &mut BoolValue| v.value = false));
      })),
      xff(with(|c: &mut XffConfig| c.xff_num_trusted_hops = 2)),
    ];
    let c = parse(&hcm).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(
      c.headers.ip_detection,
      vec![
        IpDetection::CustomHeader {
          name: b"x-real-ip".to_vec(),
          allow_trusted_address_checks: true,
          reject_status: Some(429),
        },
        IpDetection::CustomHeader {
          name: b"x-other".to_vec(),
          allow_trusted_address_checks: false,
          reject_status: Some(403),
        },
        IpDetection::CustomHeader {
          name: b"x-third".to_vec(),
          allow_trusted_address_checks: false,
          reject_status: None,
        },
        IpDetection::Xff {
          num_trusted_hops: 0,
          trusted_cidrs: vec![
            CidrRange::new("10.0.0.0", 8).unwrap(),
            CidrRange::new("::1", 128).unwrap(),
          ],
          skip_xff_append: false,
        },
        IpDetection::Xff {
          num_trusted_hops: 2,
          trusted_cidrs: Vec::new(),
          skip_xff_append: true,
        },
      ]
    );
    for code in [0, 399, 512, -1] {
      hcm.original_ip_detection_extensions = vec![custom(with(|c: &mut CustomHeaderConfig| {
        c.header_name = "x".to_string();
        c.reject_with_status = status(code);
      }))];
      assert!(matches!(
        parse(&hcm).unwrap().headers.ip_detection[..],
        [IpDetection::CustomHeader {
          reject_status: Some(403),
          ..
        }]
      ));
    }

    let err = |hcm: &HttpConnectionManager| parse(hcm).unwrap_err();
    let mut remote = hcm.clone();
    remote.use_remote_address = Some(with(|v: &mut BoolValue| v.value = true));
    assert_eq!(
      err(&remote),
      "Original IP detection extensions and use_remote_address may not be mixed"
    );
    let mut hops = hcm.clone();
    hops.xff_num_trusted_hops = 1;
    assert_eq!(
      err(&hops),
      "Original IP detection extensions and xff_num_trusted_hops may not be mixed"
    );
    let mut both = hcm.clone();
    both.original_ip_detection_extensions = vec![xff(with(|c: &mut XffConfig| {
      c.xff_num_trusted_hops = 1;
      c.xff_trusted_cidrs = Some(XffTrustedCidrs::default());
    }))];
    assert_eq!(
      err(&both),
      "Cannot set both xff_num_trusted_hops and xff_trusted_cidrs"
    );
    let mut unnamed = hcm.clone();
    unnamed.original_ip_detection_extensions = vec![custom(CustomHeaderConfig::default())];
    assert_eq!(
      err(&unnamed),
      "original IP detection extension 'custom': header_name is required"
    );
    let mut unknown = hcm.clone();
    unknown.original_ip_detection_extensions = vec![
      extension("other", "type.googleapis.com/a.A", &Vec::new),
      with(|e: &mut TypedExtensionConfig| e.name = "untyped".to_string()),
    ];
    assert_eq!(
      err(&unknown),
      "Original IP detection extension not found: 'other'"
    );
    unknown.original_ip_detection_extensions.remove(0);
    assert_eq!(
      err(&unknown),
      "Original IP detection extension not found: 'untyped'"
    );
    let mut malformed = hcm;
    malformed.original_ip_detection_extensions =
      vec![extension("xff", XFF_IP_DETECTION, &|| vec![0xff])];
    assert!(err(&malformed).starts_with("original IP detection extension 'xff': "));
  }

  #[test]
  fn forward_client_cert_matcher() {
    use crate::headers::HeaderMap;
    use crate::request_headers::{mutate_request_headers, Certificates, DownstreamConnection};
    use crate::router::match_tree::tests::{exact, list, typed};
    use envoy_types::pb::xds::r#type::matcher::v3::matcher::{on_match, OnMatch};
    use std::sync::Arc;
    use ForwardClientCertDetails::{AlwaysForwardOnly, AppendForward, ForwardOnly};

    let action = |details: ForwardClientCertDetails, uri: bool| {
      let config = with(|c: &mut ForwardClientCertConfig| {
        c.forward_client_cert_details = details as i32;
        c.set_current_client_cert_details =
          uri.then(|| with(|d: &mut SetCurrentClientCertDetails| d.uri = true));
      });
      with(|o: &mut OnMatch| {
        o.on_match = Some(on_match::OnMatch::Action(typed(
          "xfcc",
          ForwardClientCertConfig::type_url(),
          config.encode_to_vec(),
        )))
      })
    };
    let mut hcm = base();
    hcm.forward_client_cert_details = ForwardOnly as i32;
    hcm.forward_client_cert_matcher = Some(list(
      vec![
        (exact("x-xfcc", "append"), action(AppendForward, true)),
        (exact("x-xfcc", "keep"), action(AlwaysForwardOnly, false)),
      ],
      None,
    ));
    let parsed = parse(&hcm).unwrap();
    assert!(parsed.unsupported.is_empty(), "{:?}", parsed.unsupported);
    let settings = parsed.headers;
    let conn = DownstreamConnection {
      ssl: true,
      peer_certificate_presented: true,
      certificates: Some(Arc::new(Certificates {
        local_uri_sans: vec!["spiffe://e/proxy".into()],
        peer_digest: "abcd".into(),
        peer_uri_sans: vec!["spiffe://e/a".into()],
        ..Default::default()
      })),
      ..Default::default()
    };
    let xfcc = |mode: &str, conn: &DownstreamConnection| {
      let mut h = HeaderMap::new();
      h.add(b":path", b"/");
      h.add(b"x-xfcc", mode.as_bytes());
      h.add(b"x-forwarded-client-cert", b"old");
      mutate_request_headers(&mut h, conn, &settings, &[], String::new).unwrap();
      h.get(b"x-forwarded-client-cert")
        .map(|v| String::from_utf8(v.to_vec()).unwrap())
    };
    assert_eq!(
      xfcc("append", &conn).as_deref(),
      Some("old,By=spiffe://e/proxy;Hash=abcd;URI=spiffe://e/a")
    );
    assert_eq!(xfcc("other", &conn).as_deref(), Some("old"));
    let plaintext = DownstreamConnection::default();
    assert_eq!(xfcc("keep", &plaintext).as_deref(), Some("old"));
    assert_eq!(xfcc("other", &plaintext), None);

    let mut unknown = base();
    unknown.forward_client_cert_matcher = Some(list(
      vec![(
        exact("x-xfcc", "a"),
        with(|o: &mut OnMatch| {
          o.on_match = Some(on_match::OnMatch::Action(typed(
            "other",
            "type.googleapis.com/x.Y".to_string(),
            Vec::new(),
          )))
        }),
      )],
      None,
    ));
    assert_eq!(
      parse(&unknown).unwrap_err(),
      "forward_client_cert_matcher: Didn't find a registered implementation for 'other' with type \
       URL: 'x.Y'"
    );

    let mut undefined = base();
    let mut bad = action(AppendForward, false);
    if let Some(on_match::OnMatch::Action(a)) = &mut bad.on_match {
      a.typed_config.as_mut().unwrap().value = with(|c: &mut ForwardClientCertConfig| {
        c.forward_client_cert_details = 9;
      })
      .encode_to_vec();
    }
    undefined.forward_client_cert_matcher = Some(list(vec![(exact("x-xfcc", "a"), bad)], None));
    assert_eq!(
      parse(&undefined).unwrap_err(),
      "forward_client_cert_matcher: action 'xfcc': unknown forward_client_cert_details 9"
    );
  }

  #[test]
  fn header_settings() {
    let mut hcm = base();
    hcm.forward_proto_config = Some(with(|c: &mut ForwardProtoConfig| {
      c.https_destination_ports = vec![443, 8443];
      c.http_destination_ports = vec![80];
    }));
    hcm.use_remote_address = Some(with(|v: &mut BoolValue| v.value = true));
    hcm.xff_num_trusted_hops = 2;
    hcm.skip_xff_append = true;
    hcm.via = "proxy".to_string();
    hcm.internal_address_config = Some(with(|c: &mut InternalAddressConfig| {
      c.cidr_ranges = vec![with(|r: &mut ProtoCidrRange| {
        r.address_prefix = "10.0.0.0".to_string();
        r.prefix_len = u32_value(8);
      })];
    }));
    hcm.scheme_header_transformation = Some(with(|t: &mut SchemeHeaderTransformation| {
      t.transformation = Some(Transformation::SchemeToOverwrite("https".to_string()));
    }));
    hcm.append_x_forwarded_port = true;
    hcm.preserve_external_request_id = true;
    hcm.always_set_request_id_in_response = true;
    hcm.forward_client_cert_details = ForwardClientCertDetails::AlwaysForwardOnly as i32;
    hcm.server_header_transformation = ServerHeaderTransformation::PassThrough as i32;
    hcm.request_id_extension = Some(with(|r: &mut RequestIdExtension| {
      use envoy_types::pb::envoy::extensions::request_id::uuid::v3::UuidRequestIdConfig;
      r.typed_config = Some(with(|a: &mut Any| {
        a.type_url = UUID_REQUEST_ID.to_string();
        a.value = with(|c: &mut UuidRequestIdConfig| {
          c.pack_trace_reason = Some(BoolValue::default());
        })
        .encode_to_vec();
      }));
    }));
    let c = parse(&hcm).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(c.server_header, ServerHeader::PassThrough);
    assert_eq!(
      c.headers,
      HeaderSettings {
        use_remote_address: true,
        xff_num_trusted_hops: 2,
        skip_xff_append: true,
        ip_detection: Vec::new(),
        via: "proxy".to_string(),
        internal_addresses: Some(InternalAddresses {
          cidr_ranges: vec![CidrRange::new("10.0.0.0", 8).unwrap()],
        }),
        scheme_to_set: Some("https".to_string()),
        match_upstream_scheme: false,
        append_x_forwarded_port: true,
        generate_request_id: true,
        preserve_external_request_id: true,
        always_set_request_id_in_response: true,
        pack_trace_reason: false,
        forward_client_cert: ForwardClientCert::AlwaysForwardOnly,
        client_cert_details: ClientCertDetails::default(),
        forward_client_cert_matcher: None,
        user_agent: None,
        node_address: None,
        https_destination_ports: vec![443, 8443],
        http_destination_ports: vec![80],
      }
    );
    assert_eq!(parse(&base()).unwrap().headers, HeaderSettings::default());
    assert_eq!(
      parse(&base()).unwrap().server_header,
      ServerHeader::Overwrite
    );
    hcm.server_header_transformation = ServerHeaderTransformation::AppendIfAbsent as i32;
    hcm.forward_client_cert_details = ForwardClientCertDetails::ForwardOnly as i32;
    let c = parse(&hcm).unwrap();
    assert_eq!(c.server_header, ServerHeader::AppendIfAbsent);
    assert_eq!(
      c.headers.forward_client_cert,
      ForwardClientCert::ForwardOnly
    );
    assert_eq!(c.headers.client_cert_details, ClientCertDetails::default());

    let mut set = hcm.clone();
    set.forward_client_cert_details = ForwardClientCertDetails::SanitizeSet as i32;
    set.set_current_client_cert_details = Some(with(|d: &mut SetCurrentClientCertDetails| {
      d.subject = Some(with(|v: &mut BoolValue| v.value = true));
      d.chain = true;
      d.issuer = true;
      d.format = ForwardClientCertFormat::Json as i32;
    }));
    let c = parse(&set).unwrap();
    assert!(c.unsupported.is_empty());
    assert_eq!(
      c.headers.forward_client_cert,
      ForwardClientCert::SanitizeSet
    );
    assert_eq!(
      c.headers.client_cert_details,
      ClientCertDetails {
        chain: true,
        subject: true,
        issuer: true,
        json: true,
        ..Default::default()
      }
    );
    set.forward_client_cert_details = ForwardClientCertDetails::AppendForward as i32;
    set.set_current_client_cert_details = Some(with(|d: &mut SetCurrentClientCertDetails| {
      d.subject = Some(BoolValue::default());
      d.cert = true;
      d.uri = true;
      d.dns = true;
    }));
    let c = parse(&set).unwrap();
    assert_eq!(
      c.headers.forward_client_cert,
      ForwardClientCert::AppendForward
    );
    assert_eq!(
      c.headers.client_cert_details,
      ClientCertDetails {
        cert: true,
        uri: true,
        dns: true,
        ..Default::default()
      }
    );

    // `match_upstream` is read unless the scheme is overwritten.
    let mut matched = hcm.clone();
    matched.scheme_header_transformation = Some(with(|t: &mut SchemeHeaderTransformation| {
      t.match_upstream = true;
    }));
    let c = parse(&matched).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert!(c.headers.match_upstream_scheme);
    assert_eq!(c.headers.scheme_to_set, None);
    matched.scheme_header_transformation = Some(with(|t: &mut SchemeHeaderTransformation| {
      t.transformation = Some(Transformation::SchemeToOverwrite("http".to_string()));
      t.match_upstream = true;
    }));
    let c = parse(&matched).unwrap();
    assert!(!c.headers.match_upstream_scheme);
    assert_eq!(c.headers.scheme_to_set.as_deref(), Some("http"));
    let mut bad = hcm.clone();
    bad.scheme_header_transformation = Some(with(|t: &mut SchemeHeaderTransformation| {
      t.transformation = Some(Transformation::SchemeToOverwrite("ftp".to_string()));
    }));
    assert!(parse(&bad)
      .unwrap_err()
      .contains("must be http or https, not 'ftp'"));
    let mut bad = hcm;
    bad.internal_address_config = Some(with(|c: &mut InternalAddressConfig| {
      c.cidr_ranges = vec![with(|r: &mut ProtoCidrRange| {
        r.address_prefix = "x".to_string()
      })];
    }));
    assert!(parse(&bad)
      .unwrap_err()
      .contains("internal_address_config: malformed IP address: x"));
  }

  #[test]
  fn errors() {
    let err = |f: &dyn Fn(&mut HttpConnectionManager)| {
      let mut hcm = base();
      f(&mut hcm);
      parse(&hcm).err().unwrap()
    };
    assert!(Config::parse(b"\xff\xff", &LocalNode::default())
      .err()
      .unwrap()
      .contains("not a serialized"));
    assert_eq!(
      err(&|h| h.route_specifier = None),
      "route_config is required"
    );
    assert!(err(&|h| h.codec_type = CodecType::Http3 as i32)
      .contains("codec_type HTTP3 is not supported yet"));
    assert_eq!(
      err(&|h| {
        h.typed_header_validation_config = Some(with(
          |t: &mut envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig| {
            t.name = "uhv".to_string()
          },
        ))
      }),
      "This Envoy binary does not support header validator extensions.: 'uhv'"
    );
    assert_eq!(
      err(&|h| h.route_specifier = Some(RouteSpecifier::Rds(Default::default()))),
      "An RDS config must have either a 'config_source' or an xDS-TP based 'route_config_name'"
    );
    assert!(err(&|h| {
      use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::Rds;
      h.route_specifier = Some(RouteSpecifier::Rds(with(|r: &mut Rds| {
        r.route_config_name = "xdstp://a/envoy.config.route.v3.RouteConfiguration/r".to_string()
      })))
    })
    .contains("needs a 'config_source'"));
    assert_eq!(
      err(&|h| {
        h.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
          o.max_response_headers_kb = u32_value(1)
        }))
      }),
      "Error: max_response_headers_kb cannot be set on http_connection_manager."
    );
    assert!(
      err(&|h| h.http_filters = vec![filter("a", "type.googleapis.com/a.A")])
        .contains("must be the router")
    );
    assert!(err(&|h| {
      h.http_filters = vec![router(), filter("late", "type.googleapis.com/a.A")]
    })
    .contains("'late' follows the router"));
    assert!(err(&|h| {
      h.http_filters = vec![
        with(|f: &mut ProtoHttpFilter| f.name = "empty".to_string()),
        router(),
      ]
    })
    .contains("'empty' has no typed_config"));
  }

  #[test]
  fn field_numbers_of_a_message() {
    let hcm = with(|h: &mut HttpConnectionManager| {
      h.stat_prefix = "s".to_string();
      h.xff_num_trusted_hops = 2;
    });
    assert_eq!(field_numbers(&hcm.encode_to_vec()), vec![2, 19]);
    assert_eq!(field_numbers(b""), Vec::<u32>::new());
    // A truncated message stops the scan.
    assert_eq!(field_numbers(b"\x12\x05ab"), Vec::<u32>::new());
  }

  #[test]
  fn path_settings() {
    assert_eq!(parse(&base()).unwrap().path, PathSettings::default());
    let mut hcm = base();
    hcm.normalize_path = Some(with(|v: &mut BoolValue| v.value = true));
    hcm.merge_slashes = true;
    hcm.path_with_escaped_slashes_action = PathWithEscapedSlashesAction::UnescapeAndRedirect as i32;
    hcm.strip_trailing_host_dot = true;
    hcm.strip_matching_host_port = true;
    let c = parse(&hcm).unwrap();
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
    assert_eq!(
      c.path,
      PathSettings {
        normalize_path: true,
        merge_slashes: true,
        escaped_slashes: EscapedSlashes::UnescapeAndRedirect,
        strip_trailing_host_dot: true,
        strip_port: StripPort::Matching,
      }
    );
    for (action, expected) in [
      (
        PathWithEscapedSlashesAction::ImplementationSpecificDefault,
        EscapedSlashes::KeepUnchanged,
      ),
      (
        PathWithEscapedSlashesAction::KeepUnchanged,
        EscapedSlashes::KeepUnchanged,
      ),
      (
        PathWithEscapedSlashesAction::RejectRequest,
        EscapedSlashes::Reject,
      ),
      (
        PathWithEscapedSlashesAction::UnescapeAndForward,
        EscapedSlashes::UnescapeAndForward,
      ),
    ] {
      hcm.path_with_escaped_slashes_action = action as i32;
      assert_eq!(parse(&hcm).unwrap().path.escaped_slashes, expected);
    }
    hcm.path_with_escaped_slashes_action = 99;
    assert_eq!(
      parse(&hcm).unwrap().path.escaped_slashes,
      EscapedSlashes::KeepUnchanged
    );
    hcm.strip_port_mode = Some(StripPortMode::StripAnyHostPort(false));
    assert_eq!(parse(&hcm).unwrap().path.strip_port, StripPort::Matching);
    hcm.strip_port_mode = Some(StripPortMode::StripAnyHostPort(true));
    assert_eq!(
      parse(&hcm).unwrap_err(),
      "Error: Only one of `strip_matching_host_port` or `strip_any_host_port` can be set."
    );
    hcm.strip_matching_host_port = false;
    assert_eq!(parse(&hcm).unwrap().path.strip_port, StripPort::Any);
  }

  #[test]
  fn runtime_sets_path_defaults() {
    use crate::runtime::tests::{with_values, Value};
    let parsed = |hcm: &HttpConnectionManager| parse(hcm).unwrap().path;
    let mut hcm = base();
    with_values(
      &[
        ("http_connection_manager.normalize_path", Value::Int(100)),
        (
          "http_connection_manager.path_with_escaped_slashes_action",
          Value::Int(3),
        ),
      ],
      || {
        let p = parsed(&hcm);
        assert!(p.normalize_path);
        assert_eq!(p.escaped_slashes, EscapedSlashes::UnescapeAndRedirect);
        hcm.normalize_path = Some(with(|v: &mut BoolValue| v.value = false));
        hcm.path_with_escaped_slashes_action = PathWithEscapedSlashesAction::RejectRequest as i32;
        let p = parsed(&hcm);
        assert!(!p.normalize_path, "the configuration wins");
        assert_eq!(p.escaped_slashes, EscapedSlashes::Reject);
      },
    );
    for (value, expected) in [
      (2, EscapedSlashes::Reject),
      (4, EscapedSlashes::UnescapeAndForward),
      (1, EscapedSlashes::KeepUnchanged),
      (9, EscapedSlashes::KeepUnchanged),
    ] {
      let values = [(
        "http_connection_manager.path_with_escaped_slashes_action",
        Value::Int(value),
      )];
      with_values(&values, || {
        assert_eq!(parsed(&base()).escaped_slashes, expected, "{value}");
      });
    }
    with_values(
      &[(
        "http_connection_manager.path_with_escaped_slashes_action_enabled",
        Value::Int(0),
      )],
      || assert_eq!(parsed(&hcm).escaped_slashes, EscapedSlashes::KeepUnchanged),
    );
  }
}
