//! The configuration of HCM v2 is Envoy's `HttpConnectionManager`, given as the network filter's
//! `filter_config` with its `@type` as is. Envoy hands the module the serialized proto.
//!
//! Fields that HCM v2 does not act on yet are reported by [`Config::unsupported`] rather than
//! rejected, so that existing configurations load.

use envoy_types::pb::envoy::config::route::v3::route::Action;
use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
use envoy_types::pb::envoy::config::route::v3::RouteConfiguration;
use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
  http_connection_manager::{CodecType, RouteSpecifier},
  http_filter::ConfigType,
  HttpConnectionManager,
};
use prost::Message;
use std::collections::BTreeSet;
use std::time::Duration;

pub const ROUTER_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
  pub stat_prefix: String,
  /// The `server` response header.
  pub server_name: String,
  /// The cluster every request goes to: the one cluster the route configuration names.
  pub cluster: String,
  /// The HTTP filters before the router, which HCM v2 itself stands for.
  pub http_filters: Vec<HttpFilter>,
  pub generate_request_id: bool,
  pub max_request_headers_kb: u32,
  pub max_request_headers_count: u32,
  /// How long the connection waits for the client to close first after an error reply.
  pub delayed_close_timeout: Duration,
  /// The names of the fields that are set but that HCM v2 does not act on yet.
  pub unsupported: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HttpFilter {
  pub name: String,
  pub type_url: String,
  /// The serialized `typed_config`.
  pub config: Vec<u8>,
  pub is_optional: bool,
}

impl Config {
  pub fn parse(bytes: &[u8]) -> Result<Self, String> {
    let hcm = HttpConnectionManager::decode(bytes).map_err(|e| {
      format!("invalid hcm_v2 configuration: not a serialized HttpConnectionManager: {e}")
    })?;
    match CodecType::try_from(hcm.codec_type) {
      Ok(CodecType::Auto | CodecType::Http1) => {},
      _ => {
        return Err(format!(
          "codec_type {} is not supported yet: HCM v2 speaks HTTP/1.1 only",
          CodecType::try_from(hcm.codec_type).map_or("unknown", |c| c.as_str_name())
        ))
      },
    }
    let cluster = match &hcm.route_specifier {
      Some(RouteSpecifier::RouteConfig(rc)) => single_cluster(rc)?,
      Some(RouteSpecifier::Rds(_)) => return Err("rds is not supported yet".to_string()),
      Some(RouteSpecifier::ScopedRoutes(_)) => {
        return Err("scoped_routes is not supported yet".to_string())
      },
      None => return Err("route_config is required".to_string()),
      Some(_) => return Err("this route specifier is not supported yet".to_string()),
    };
    let http_filters = http_filters(&hcm)?;
    let common = hcm.common_http_protocol_options.unwrap_or_default();
    Ok(Self {
      stat_prefix: hcm.stat_prefix.clone(),
      server_name: if hcm.server_name.is_empty() {
        "envoy".to_string()
      } else {
        hcm.server_name.clone()
      },
      cluster,
      http_filters,
      generate_request_id: hcm.generate_request_id.as_ref().is_none_or(|v| v.value),
      max_request_headers_kb: hcm.max_request_headers_kb.as_ref().map_or(60, |v| v.value),
      max_request_headers_count: common.max_headers_count.as_ref().map_or(100, |v| v.value),
      delayed_close_timeout: hcm.delayed_close_timeout.as_ref().map_or(
        Duration::from_secs(1),
        |d| {
          Duration::new(
            u64::try_from(d.seconds).unwrap_or(0),
            u32::try_from(d.nanos).unwrap_or(0),
          )
        },
      ),
      unsupported: unsupported_fields(hcm),
    })
  }
}

/// The cluster of every route. Until HCM v2 routes each request itself, they must all be the same.
fn single_cluster(rc: &RouteConfiguration) -> Result<String, String> {
  let mut clusters = BTreeSet::new();
  for vh in &rc.virtual_hosts {
    for r in &vh.routes {
      match &r.action {
        Some(Action::Route(ra)) => match &ra.cluster_specifier {
          Some(ClusterSpecifier::Cluster(c)) => {
            clusters.insert(c.clone());
          },
          _ => {
            return Err(format!(
              "route '{}' in virtual host '{}': only a fixed cluster is supported yet",
              r.name, vh.name
            ))
          },
        },
        _ => {
          return Err(format!(
            "route '{}' in virtual host '{}': only route actions are supported yet",
            r.name, vh.name
          ))
        },
      }
    }
  }
  let mut clusters = clusters.into_iter();
  match (clusters.next(), clusters.next()) {
    (Some(c), None) => Ok(c),
    (None, _) => Err("route_config routes to no cluster".to_string()),
    (Some(_), Some(_)) => {
      Err("route_config routes to more than one cluster, which is not supported yet".to_string())
    },
  }
}

/// The filters before the router. As in Envoy, an empty list means the router alone, and the
/// router must come last.
fn http_filters(hcm: &HttpConnectionManager) -> Result<Vec<HttpFilter>, String> {
  let mut filters = Vec::new();
  let mut saw_router = hcm.http_filters.is_empty();
  for f in &hcm.http_filters {
    if saw_router {
      return Err(format!(
        "HTTP filter '{}' follows the router, which must be the last filter",
        f.name
      ));
    }
    if f.disabled {
      continue;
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
      saw_router = true;
      continue;
    }
    filters.push(HttpFilter {
      name: f.name.clone(),
      type_url: any.type_url.clone(),
      config: any.value.clone(),
      is_optional: f.is_optional,
    });
  }
  if !saw_router {
    return Err("the last HTTP filter must be the router".to_string());
  }
  Ok(filters)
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
  (48, "scheme_header_transformation"),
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
  hcm.stat_prefix.clear();
  hcm.route_specifier = None;
  hcm.http_filters.clear();
  hcm.server_name.clear();
  hcm.generate_request_id = None;
  hcm.max_request_headers_kb = None;
  hcm.delayed_close_timeout = None;
  if let Some(common) = &mut hcm.common_http_protocol_options {
    common.max_headers_count = None;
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
  use envoy_types::pb::envoy::config::core::v3::HttpProtocolOptions;
  use envoy_types::pb::envoy::config::route::v3::{Route, RouteAction, VirtualHost};
  use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
    http_connection_manager::Tracing,
    HttpFilter as ProtoHttpFilter,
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
    filter("envoy.filters.http.router", ROUTER_TYPE_URL)
  }

  fn base() -> HttpConnectionManager {
    with(|h: &mut HttpConnectionManager| {
      h.stat_prefix = "ingress".to_string();
      h.route_specifier = Some(RouteSpecifier::RouteConfig(route_config(&["backend"])));
      h.http_filters = vec![router()];
    })
  }

  fn parse(hcm: &HttpConnectionManager) -> Result<Config, String> {
    Config::parse(&hcm.encode_to_vec())
  }

  fn u32_value(value: u32) -> Option<UInt32Value> {
    Some(with(|v: &mut UInt32Value| v.value = value))
  }

  #[test]
  fn defaults() {
    let c = parse(&base()).unwrap();
    assert_eq!(c.stat_prefix, "ingress");
    assert_eq!(c.server_name, "envoy");
    assert_eq!(c.cluster, "backend");
    assert!(c.http_filters.is_empty());
    assert!(c.generate_request_id);
    assert_eq!(c.max_request_headers_kb, 60);
    assert_eq!(c.max_request_headers_count, 100);
    assert_eq!(c.delayed_close_timeout, Duration::from_secs(1));
    assert!(c.unsupported.is_empty());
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
    assert!(!c.generate_request_id);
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
        },
        HttpFilter {
          name: "b".to_string(),
          type_url: "type.googleapis.com/b.B".to_string(),
          config: b"cfg".to_vec(),
          is_optional: true,
        },
      ]
    );
    assert!(c.unsupported.is_empty(), "{:?}", c.unsupported);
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
    hcm.via = "proxy".to_string();
    hcm.tracing = Some(Tracing::default());
    hcm.xff_num_trusted_hops = 1;
    hcm.common_http_protocol_options = Some(with(|o: &mut HttpProtocolOptions| {
      o.max_headers_count = u32_value(7);
      o.max_requests_per_connection = u32_value(1);
    }));
    assert_eq!(
      parse(&hcm).unwrap().unsupported,
      vec![
        "tracing",
        "xff_num_trusted_hops",
        "via",
        "common_http_protocol_options"
      ]
    );
  }

  #[test]
  fn errors() {
    let err = |f: &dyn Fn(&mut HttpConnectionManager)| {
      let mut hcm = base();
      f(&mut hcm);
      parse(&hcm).err().unwrap()
    };
    assert!(Config::parse(b"\xff\xff")
      .err()
      .unwrap()
      .contains("not a serialized"));
    assert_eq!(
      err(&|h| h.route_specifier = None),
      "route_config is required"
    );
    assert!(err(&|h| h.codec_type = CodecType::Http2 as i32)
      .contains("codec_type HTTP2 is not supported yet"));
    assert!(
      err(&|h| h.route_specifier = Some(RouteSpecifier::Rds(Default::default())))
        .contains("rds is not supported yet")
    );
    assert!(err(&|h| {
      h.route_specifier = Some(RouteSpecifier::RouteConfig(route_config(&["a", "b"])))
    })
    .contains("more than one cluster"));
    assert!(
      err(&|h| h.route_specifier = Some(RouteSpecifier::RouteConfig(route_config(&[]))))
        .contains("no cluster")
    );
    assert!(err(&|h| {
      let mut rc = route_config(&["a"]);
      rc.virtual_hosts[0].routes[0].action = None;
      h.route_specifier = Some(RouteSpecifier::RouteConfig(rc));
    })
    .contains("only route actions are supported yet"));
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
}
