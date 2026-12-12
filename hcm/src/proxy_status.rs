//! `proxy_status_config`: the `proxy-status` response header (RFC 9209) that
//! `ConnectionManagerUtility::setProxyStatusHeader` writes.

use crate::headers::HeaderMap;
use crate::response_flags::{ResponseFlag as F, ResponseFlags};
use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3 as hcm;
use hcm::http_connection_manager::proxy_status_config::ProxyName;
use hcm::http_connection_manager::ProxyStatusConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyStatus {
  /// `ProxyStatusUtils::makeProxyName`.
  pub proxy_name: String,
  pub remove_details: bool,
  pub remove_response_flags: bool,
  pub set_recommended_response_code: bool,
}

impl ProxyStatus {
  pub fn new(c: &ProxyStatusConfig, server_name: &str, node_id: &str) -> Self {
    Self {
      proxy_name: match &c.proxy_name {
        Some(ProxyName::LiteralProxyName(name)) => name.clone(),
        Some(ProxyName::UseNodeId(_)) => node_id.to_string(),
        _ => server_name.to_string(),
      },
      remove_details: c.remove_details,
      remove_response_flags: c.remove_response_flags,
      set_recommended_response_code: c.set_recommended_response_code,
    }
  }

  /// Appends the header for a stream with these flags, which name its error, if any.
  pub fn apply(&self, h: &mut HeaderMap, flags: &ResponseFlags, details: Option<&str>) {
    let Some(&(_, error, status)) = ERRORS.iter().find(|(f, ..)| flags.has(*f)) else {
      return;
    };
    let mut value = format!("{}; error={error}", self.proxy_name);
    if let Some(details) = details.filter(|_| !self.remove_details) {
      let mut d = details.to_string();
      if !self.remove_response_flags {
        d.push_str("; ");
        d.push_str(&flags.format(false));
      }
      value.push_str("; details=\"");
      for c in d.chars() {
        match c {
          '\r' => value.push_str("\\r"),
          '\n' => value.push_str("\\n"),
          '\t' => value.push_str("\\t"),
          '"' => value.push_str("\\\""),
          c => value.push(c),
        }
      }
      value.push('"');
    }
    h.append_value(b"proxy-status", value.as_bytes(), b", ");
    if let Some(status) = status.filter(|_| self.set_recommended_response_code) {
      h.set_in_place(b":status", status.to_string().as_bytes());
    }
  }
}

/// `ProxyStatusUtils::fromStreamInfo` in its order of precedence, with
/// `recommendedHttpStatusCode`.
const ERRORS: &[(F, &str, Option<u32>)] = &[
  (
    F::FailedLocalHealthCheck,
    "destination_unavailable",
    Some(503),
  ),
  (F::NoHealthyUpstream, "destination_unavailable", Some(503)),
  (
    F::UpstreamRequestTimeout,
    "http_response_timeout",
    Some(504),
  ),
  (F::DurationTimeout, "connection_timeout", Some(504)),
  (F::LocalReset, "connection_timeout", Some(504)),
  (F::UpstreamRemoteReset, "connection_terminated", Some(502)),
  (
    F::UpstreamConnectionFailure,
    "connection_refused",
    Some(502),
  ),
  (
    F::UnauthorizedExternalService,
    "connection_refused",
    Some(502),
  ),
  (
    F::UpstreamConnectionTermination,
    "connection_terminated",
    Some(502),
  ),
  (F::OverloadManager, "connection_limit_reached", Some(503)),
  (F::DropOverLoad, "connection_limit_reached", Some(503)),
  (F::FaultInjected, "http_request_error", None),
  (
    F::DownstreamConnectionTermination,
    "connection_terminated",
    Some(502),
  ),
  (F::DownstreamRemoteReset, "connection_terminated", Some(502)),
  (F::UpstreamOverflow, "connection_limit_reached", Some(503)),
  (F::NoRouteFound, "destination_not_found", Some(500)),
  (F::RateLimited, "connection_limit_reached", Some(503)),
  (
    F::RateLimitServiceError,
    "connection_limit_reached",
    Some(503),
  ),
  (
    F::UpstreamRetryLimitExceeded,
    "destination_unavailable",
    Some(503),
  ),
  (F::StreamIdleTimeout, "http_response_timeout", Some(504)),
  (F::InvalidEnvoyRequestHeaders, "http_request_error", None),
  (F::DownstreamProtocolError, "http_request_error", None),
  (
    F::UpstreamMaxStreamDurationReached,
    "http_response_timeout",
    Some(504),
  ),
  (
    F::NoFilterConfigFound,
    "proxy_configuration_error",
    Some(500),
  ),
  (F::UpstreamProtocolError, "http_protocol_error", Some(502)),
  (F::NoClusterFound, "destination_unavailable", Some(503)),
  (F::DnsResolutionFailed, "dns_error", Some(502)),
];

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;

  fn status(f: impl FnOnce(&mut ProxyStatusConfig)) -> ProxyStatus {
    ProxyStatus::new(&with(f), "envoy", "node")
  }

  fn flags(list: &[F]) -> ResponseFlags {
    let mut flags = ResponseFlags::default();
    for f in list {
      flags.set(*f);
    }
    flags
  }

  fn applied(s: &ProxyStatus, h: &mut HeaderMap, list: &[F], details: Option<&str>) -> String {
    s.apply(h, &flags(list), details);
    String::from_utf8(h.get(b"proxy-status").unwrap_or_default().to_vec()).unwrap()
  }

  #[test]
  fn the_header_names_the_proxy_the_error_and_its_details() {
    let s = status(|_| {});
    let mut h = HeaderMap::new();
    h.add(b":status", b"404");
    assert_eq!(
      applied(&s, &mut h, &[F::NoRouteFound], Some("route_not_found")),
      "envoy; error=destination_not_found; details=\"route_not_found; NR\""
    );
    assert_eq!(h.get(b":status"), Some(&b"404"[..]));

    let mut h = HeaderMap::new();
    assert_eq!(
      applied(&s, &mut h, &[F::UpstreamConnectionFailure], None),
      "envoy; error=connection_refused",
      "no details without response code details"
    );
  }

  #[test]
  fn streams_without_an_error_flag_get_no_header() {
    let s = status(|_| {});
    let mut h = HeaderMap::new();
    s.apply(&mut h, &flags(&[]), Some("via_upstream"));
    s.apply(&mut h, &flags(&[F::DelayInjected]), Some("via_upstream"));
    s.apply(
      &mut h,
      &flags(&[F::ResponseFromCacheFilter]),
      Some("via_upstream"),
    );
    assert_eq!(h.get(b"proxy-status"), None);
  }

  #[test]
  fn the_first_error_in_order_names_the_error_but_details_list_every_flag() {
    let s = status(|_| {});
    let mut h = HeaderMap::new();
    assert_eq!(
      applied(
        &s,
        &mut h,
        &[F::UpstreamRetryLimitExceeded, F::UpstreamConnectionFailure],
        Some("d")
      ),
      "envoy; error=connection_refused; details=\"d; URX,UF\""
    );
  }

  #[test]
  fn details_and_flags_can_be_removed() {
    let s = status(|c| c.remove_response_flags = true);
    let mut h = HeaderMap::new();
    assert_eq!(
      applied(&s, &mut h, &[F::NoRouteFound], Some("d")),
      "envoy; error=destination_not_found; details=\"d\""
    );
    let s = status(|c| {
      c.remove_details = true;
      c.remove_connection_termination_details = true;
    });
    let mut h = HeaderMap::new();
    assert_eq!(
      applied(&s, &mut h, &[F::NoRouteFound], Some("d")),
      "envoy; error=destination_not_found"
    );
  }

  #[test]
  fn details_are_escaped() {
    let s = status(|_| {});
    let mut h = HeaderMap::new();
    assert_eq!(
      applied(&s, &mut h, &[F::FaultInjected], Some("a\"b\\c\td")),
      "envoy; error=http_request_error; details=\"a\\\"b\\c\\td; FI\""
    );
  }

  #[test]
  fn the_proxy_is_named_by_literal_node_id_or_server_name() {
    let s = status(|c| c.proxy_name = Some(ProxyName::LiteralProxyName("p".to_string())));
    assert_eq!(s.proxy_name, "p");
    let s = ProxyStatus::new(
      &with(|c: &mut ProxyStatusConfig| {
        c.proxy_name = Some(ProxyName::UseNodeId(true));
      }),
      "server",
      "node",
    );
    assert_eq!(s.proxy_name, "node");
    assert_eq!(status(|_| {}).proxy_name, "envoy");
  }

  #[test]
  fn a_header_already_there_is_appended_to() {
    let s = status(|_| {});
    let mut h = HeaderMap::new();
    h.add(b"proxy-status", b"upstream; error=http_request_error");
    assert_eq!(
      applied(&s, &mut h, &[F::UpstreamRequestTimeout], None),
      "upstream; error=http_request_error, envoy; error=http_response_timeout"
    );
  }

  #[test]
  fn the_recommended_status_replaces_the_status_if_asked() {
    let s = status(|c| c.set_recommended_response_code = true);
    let cases = [
      (F::UpstreamRequestTimeout, "504"),
      (F::UpstreamConnectionFailure, "502"),
      (F::NoRouteFound, "500"),
      (F::NoHealthyUpstream, "503"),
      (F::FaultInjected, "418"),
      (F::DownstreamProtocolError, "418"),
    ];
    for (flag, want) in cases {
      let mut h = HeaderMap::new();
      h.add(b":status", b"418");
      s.apply(&mut h, &flags(&[flag]), None);
      assert_eq!(h.get(b":status"), Some(want.as_bytes()), "{flag:?}");
    }
  }

  #[test]
  fn every_error_flag_maps_as_v1_does() {
    let none: Vec<_> = F::ALL
      .iter()
      .filter(|f| !ERRORS.iter().any(|(e, ..)| e == *f))
      .collect();
    assert_eq!(
      none,
      [
        &F::DelayInjected,
        &F::ResponseFromCacheFilter,
        &F::UnconditionalDropOverload
      ]
    );
  }
}
