//! Envoy's `ConnectionManagerUtility::mutateRequestHeaders` and `mutateResponseHeaders`
//! (`source/common/http/conn_manager_utility.cc`): the HCM's own changes to request headers before
//! the route is picked, and to every response. Among them: `x-forwarded-for` and
//! `x-forwarded-proto`, whether a request is internal or comes from the edge, and stripping the
//! `x-envoy-*` headers that an external client must not set.

use crate::filter_state::FilterState;
use crate::headers::HeaderMap;
use crate::router::match_tree::{Data, MatchTree, Network};
use crate::upgrade;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

/// The downstream connection, as the HCM sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownstreamConnection {
  pub remote: Option<SocketAddr>,
  /// The peer before the proxy protocol changed it.
  pub direct_remote: Option<SocketAddr>,
  pub local: Option<SocketAddr>,
  /// The local address before a listener filter restored another.
  pub direct_local: Option<SocketAddr>,
  /// A listener filter, such as the PROXY protocol filter, restored the local address.
  pub local_address_restored: bool,
  pub ssl: bool,
  /// Whether the peer presented a certificate on the TLS connection.
  pub peer_certificate_presented: bool,
  pub id: u64,
  /// The SNI of a TLS connection.
  pub requested_server_name: Arc<str>,
  /// The application protocol that the TLS handshake negotiated, empty if none.
  pub negotiated_protocol: Arc<str>,
  /// What the handshake of a TLS connection settled.
  pub certificates: Option<Arc<Certificates>>,
  /// The listener's `traffic_direction` is `OUTBOUND`.
  pub outbound: bool,
  /// The listener's `traffic_direction`: 0 unspecified, 1 inbound, 2 outbound.
  pub listener_direction: Option<i64>,
  /// The name of the filter chain the connection matched, empty if it has none.
  pub filter_chain_name: Arc<str>,
}

/// A TLS connection's version and certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Certificates {
  pub tls_version: String,
  pub local_subject: String,
  pub local_uri_sans: Vec<String>,
  /// The local certificate's first DNS SAN, empty if it has none.
  pub local_dns_san: String,
  /// The hex SHA-256 digest of the peer certificate.
  pub peer_digest: String,
  pub peer_subject: String,
  pub peer_issuer: String,
  pub peer_uri_sans: Vec<String>,
  pub peer_dns_sans: Vec<String>,
  /// PEM encoded.
  pub peer_certificate: String,
  /// PEM encoded, the peer certificate first.
  pub peer_chain: Vec<String>,
  /// The certificates of `peer_chain`, read when first asked for.
  pub parsed_chain: std::sync::OnceLock<Vec<crate::x509::Certificate>>,
}

impl Certificates {
  /// The details of the peer certificate and the rest of its chain, in its order. A certificate
  /// that cannot be read has none.
  pub fn peer_details(&self) -> &[crate::x509::Certificate] {
    self.parsed_chain.get_or_init(|| {
      self
        .peer_chain
        .iter()
        .map(|pem| crate::x509::Certificate::from_pem(pem).unwrap_or_default())
        .collect()
    })
  }

  /// The details of the peer certificate, if there is one.
  pub fn peer_certificate_details(&self) -> Option<&crate::x509::Certificate> {
    self.peer_details().first()
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrRange {
  addr: IpAddr,
  prefix_len: u32,
}

impl CidrRange {
  /// `Network::Address::CidrRange::create`: the prefix is truncated to the address family.
  pub fn new(address_prefix: &str, prefix_len: u32) -> Result<Self, String> {
    let addr: IpAddr = address_prefix
      .parse()
      .map_err(|_| format!("malformed IP address: {address_prefix}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    Ok(Self {
      addr,
      prefix_len: prefix_len.min(max),
    })
  }

  pub fn contains(&self, ip: IpAddr) -> bool {
    match (self.addr, ip) {
      (IpAddr::V4(net), IpAddr::V4(ip)) => {
        let mask = u32::MAX.checked_shl(32 - self.prefix_len).unwrap_or(0);
        u32::from(net) & mask == u32::from(ip) & mask
      },
      (IpAddr::V6(net), IpAddr::V6(ip)) => {
        let mask = u128::MAX.checked_shl(128 - self.prefix_len).unwrap_or(0);
        u128::from(net) & mask == u128::from(ip) & mask
      },
      _ => false,
    }
  }
}

/// The HCM's `internal_address_config`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InternalAddresses {
  pub cidr_ranges: Vec<CidrRange>,
}

impl InternalAddresses {
  fn is_internal(&self, ip: IpAddr) -> bool {
    if !self.cidr_ranges.is_empty() {
      return self.cidr_ranges.iter().any(|r| r.contains(ip));
    }
    is_private_address(ip)
  }
}

/// `Network::Utility::isInternalAddress`: RFC 1918, 127.0.0.1, fd00::/8 and ::1.
fn is_private_address(ip: IpAddr) -> bool {
  match ip {
    IpAddr::V4(v4) => {
      let [a, b, ..] = v4.octets();
      a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16 ..= 31).contains(&b))
        || v4 == Ipv4Addr::LOCALHOST
    },
    IpAddr::V6(v6) => v6.octets()[0] == 0xfd || v6 == Ipv6Addr::LOCALHOST,
  }
}

/// `Network::Utility::isLoopbackAddress`: only 127.0.0.1 and ::1.
fn is_loopback(ip: IpAddr) -> bool {
  match ip {
    IpAddr::V4(v4) => v4 == Ipv4Addr::LOCALHOST,
    IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
  }
}

/// `forward_client_cert_details`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ForwardClientCert {
  #[default]
  Sanitize,
  ForwardOnly,
  AppendForward,
  SanitizeSet,
  AlwaysForwardOnly,
}

/// `set_current_client_cert_details`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientCertDetails {
  pub cert: bool,
  pub chain: bool,
  pub subject: bool,
  pub uri: bool,
  pub dns: bool,
  pub issuer: bool,
  pub json: bool,
}

/// `forward_client_cert_matcher`: the `ForwardClientCertConfig` of the action a request matches
/// replaces `forward_client_cert_details` and `set_current_client_cert_details`.
#[derive(Clone)]
pub struct ForwardClientCertMatcher(Arc<(MatchTree, Vec<(ForwardClientCert, ClientCertDetails)>)>);

impl ForwardClientCertMatcher {
  pub fn new(tree: MatchTree, actions: Vec<(ForwardClientCert, ClientCertDetails)>) -> Self {
    Self(Arc::new((tree, actions)))
  }

  fn config(&self, data: Data) -> Option<(ForwardClientCert, ClientCertDetails)> {
    let (tree, actions) = &*self.0;
    tree.actions(data)?.first().map(|&i| actions[i])
  }
}

impl std::fmt::Debug for ForwardClientCertMatcher {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_list().entries(&self.0 .1).finish()
  }
}

impl PartialEq for ForwardClientCertMatcher {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for ForwardClientCertMatcher {}

/// `add_user_agent`: the server's node, which requests name as their downstream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserAgent {
  pub cluster: String,
  pub node: String,
}

/// An `original_ip_detection_extensions` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpDetection {
  /// `XffIPDetection`.
  Xff {
    num_trusted_hops: u32,
    trusted_cidrs: Vec<CidrRange>,
    skip_xff_append: bool,
  },
  /// `CustomHeaderIPDetection`.
  CustomHeader {
    name: Vec<u8>,
    allow_trusted_address_checks: bool,
    reject_status: Option<u32>,
  },
}

/// `OriginalIPDetectionResult`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Detection {
  address: Option<IpAddr>,
  allow_trusted_address_checks: bool,
  reject_status: Option<u32>,
  skip_xff_append: bool,
}

impl IpDetection {
  fn detect(&self, h: &HeaderMap, peer: Option<IpAddr>) -> Detection {
    match self {
      Self::Xff {
        trusted_cidrs,
        skip_xff_append,
        ..
      } if !trusted_cidrs.is_empty() => {
        if !peer.is_some_and(|ip| trusted_cidrs.iter().any(|c| c.contains(ip))) {
          return Detection::default();
        }
        let (address, single) = last_non_trusted_address_from_xff(h, trusted_cidrs);
        Detection {
          address,
          allow_trusted_address_checks: single,
          reject_status: None,
          skip_xff_append: *skip_xff_append,
        }
      },
      Self::Xff {
        num_trusted_hops,
        skip_xff_append,
        ..
      } => {
        let (address, single) = last_address_from_xff(h, *num_trusted_hops);
        Detection {
          address,
          allow_trusted_address_checks: single,
          reject_status: None,
          skip_xff_append: *skip_xff_append,
        }
      },
      Self::CustomHeader {
        name,
        allow_trusted_address_checks,
        reject_status,
      } => {
        let address = h
          .get(name)
          .and_then(|v| std::str::from_utf8(v).ok())
          .and_then(|v| v.parse::<IpAddr>().ok());
        Detection {
          address,
          allow_trusted_address_checks: address.is_some() && *allow_trusted_address_checks,
          reject_status: if address.is_some() {
            None
          } else {
            *reject_status
          },
          skip_xff_append: true,
        }
      },
    }
  }
}

/// The HCM settings that change request and response headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderSettings {
  pub use_remote_address: bool,
  pub xff_num_trusted_hops: u32,
  pub skip_xff_append: bool,
  /// `original_ip_detection_extensions`; without any, the XFF extension with
  /// `xff_num_trusted_hops`, which does not append.
  pub ip_detection: Vec<IpDetection>,
  pub via: String,
  /// Without `internal_address_config`, no address is internal.
  pub internal_addresses: Option<InternalAddresses>,
  /// `scheme_header_transformation.scheme_to_overwrite`.
  pub scheme_to_set: Option<String>,
  /// `scheme_header_transformation.match_upstream`, which `scheme_to_overwrite` turns off: the
  /// router sets `:scheme` to that of the upstream host.
  pub match_upstream_scheme: bool,
  pub append_x_forwarded_port: bool,
  pub generate_request_id: bool,
  pub preserve_external_request_id: bool,
  pub always_set_request_id_in_response: bool,
  /// The UUID request ID extension's `pack_trace_reason`: the request ID carries the trace reason.
  pub pack_trace_reason: bool,
  pub forward_client_cert: ForwardClientCert,
  pub client_cert_details: ClientCertDetails,
  pub forward_client_cert_matcher: Option<ForwardClientCertMatcher>,
  pub user_agent: Option<UserAgent>,
  /// The node's IP address as Envoy writes it, empty if its address is not an IP address, and
  /// none where Envoy gave no node.
  pub node_address: Option<Box<str>>,
  /// `forward_proto_config`: the restored local ports that name the scheme.
  pub https_destination_ports: Vec<u32>,
  pub http_destination_ports: Vec<u32>,
}

impl Default for HeaderSettings {
  fn default() -> Self {
    Self {
      use_remote_address: false,
      xff_num_trusted_hops: 0,
      skip_xff_append: false,
      ip_detection: Vec::new(),
      via: String::new(),
      internal_addresses: None,
      scheme_to_set: None,
      match_upstream_scheme: false,
      append_x_forwarded_port: false,
      generate_request_id: true,
      preserve_external_request_id: false,
      always_set_request_id_in_response: false,
      pack_trace_reason: true,
      forward_client_cert: ForwardClientCert::Sanitize,
      client_cert_details: ClientCertDetails::default(),
      forward_client_cert_matcher: None,
      user_agent: None,
      node_address: None,
      https_destination_ports: Vec::new(),
      http_destination_ports: Vec::new(),
    }
  }
}

/// What `mutate_request_headers` learned about the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestOrigin {
  pub internal: bool,
  /// From an external client to this, the front proxy.
  pub edge: bool,
  /// The client's address: trusted from `x-forwarded-for` or an original IP detection extension,
  /// or the connection's peer.
  pub remote: Option<IpAddr>,
  /// The same as the stream's downstream remote address: port 0 when detected from a header.
  pub remote_address: Option<SocketAddr>,
}

/// `ConnectionManagerUtility::mutateRequestHeaders`. An original IP detection extension that
/// rejects the request gives the status of the reply, with the headers changed only up to it.
pub fn mutate_request_headers<Id: AsRef<[u8]>>(
  h: &mut HeaderMap,
  conn: &DownstreamConnection,
  settings: &HeaderSettings,
  internal_only_headers: &[Vec<u8>],
  request_id: impl FnOnce() -> Id,
) -> Result<RequestOrigin, u32> {
  let upgrade = upgrade::is_upgrade(h);
  if !upgrade {
    h.remove(b"connection");
    h.remove(b"upgrade");
    sanitize_te(h);
  }
  h.remove(b"x-envoy-internal");
  h.remove(b"keep-alive");
  h.remove(b"proxy-connection");
  h.remove(b"transfer-encoding");
  if h.count(b"referer") > 1 || h.get(b"referer").is_some_and(|v| !is_valid_referer(v)) {
    h.remove(b"referer");
  }

  let peer = conn.remote.map(|a| a.ip());
  let connection_scheme: &[u8] = if conn.ssl { b"https" } else { b"http" };
  let mut remote = None;
  let from_xff;
  let mut allow_trusted_address_checks = false;
  if settings.use_remote_address {
    allow_trusted_address_checks = !h.contains(b"x-forwarded-for");
    if settings.xff_num_trusted_hops > 0 {
      remote = last_address_from_xff(h, settings.xff_num_trusted_hops - 1).0;
    }
    from_xff = remote.is_some();
    if remote.is_none() {
      remote = peer;
    }
    if !settings.skip_xff_append {
      append_xff(h, conn, settings);
    }
    if settings.xff_num_trusted_hops == 0 || !h.contains(b"x-forwarded-proto") {
      h.set_in_place(b"x-forwarded-proto", forwarded_scheme(conn, settings));
    }
    if settings.append_x_forwarded_port
      && (settings.xff_num_trusted_hops == 0 || !h.contains(b"x-forwarded-port"))
    {
      set_forwarded_port(h, conn);
    }
  } else {
    let default = [IpDetection::Xff {
      num_trusted_hops: settings.xff_num_trusted_hops,
      trusted_cidrs: Vec::new(),
      skip_xff_append: true,
    }];
    let detections = if settings.ip_detection.is_empty() {
      &default[..]
    } else {
      &settings.ip_detection[..]
    };
    for detection in detections {
      let found = detection.detect(h, peer);
      if let Some(status) = found.reject_status {
        return Err(status);
      }
      if !found.skip_xff_append {
        append_xff(h, conn, settings);
      }
      if found.address.is_some() {
        remote = found.address;
        allow_trusted_address_checks = found.allow_trusted_address_checks;
        break;
      }
    }
    from_xff = remote.is_some();
  }

  if !h.contains(b"x-forwarded-proto") {
    h.set_in_place(b"x-forwarded-proto", forwarded_scheme(conn, settings));
  }
  if settings.append_x_forwarded_port && !h.contains(b"x-forwarded-port") {
    set_forwarded_port(h, conn);
  }
  if let Some(scheme) = &settings.scheme_to_set {
    h.set_in_place(b":scheme", scheme.as_bytes());
    h.set_in_place(b"x-forwarded-proto", scheme.as_bytes());
  }
  if !h.contains(b":scheme") {
    let proto = h.get(b"x-forwarded-proto").unwrap_or_default();
    let mut copy = [0; 5];
    let scheme = if proto.eq_ignore_ascii_case(b"http") || proto.eq_ignore_ascii_case(b"https") {
      copy[.. proto.len()].copy_from_slice(proto);
      &copy[.. proto.len()]
    } else {
      connection_scheme
    };
    h.set_in_place(b":scheme", scheme);
  }
  if h
    .get(b":scheme")
    .is_some_and(|s| s.iter().any(u8::is_ascii_uppercase))
  {
    let scheme = h.get(b":scheme").unwrap_or_default().to_ascii_lowercase();
    h.set_in_place(b":scheme", &scheme);
  }

  let internal = allow_trusted_address_checks
    && remote.is_some_and(|ip| {
      settings
        .internal_addresses
        .as_ref()
        .is_some_and(|c| c.is_internal(ip))
    });
  let remote_address = match remote {
    Some(ip) if from_xff => Some(SocketAddr::new(ip, 0)),
    _ => conn.remote,
  };
  if remote.is_none() {
    remote = peer;
  }
  let edge = !internal && settings.use_remote_address;
  if internal {
    h.set_in_place(b"x-envoy-internal", b"true");
  } else {
    clean_internal_headers(h, edge, internal_only_headers);
  }

  if let Some(user_agent) = &settings.user_agent {
    h.set_in_place(
      b"x-envoy-downstream-service-cluster",
      user_agent.cluster.as_bytes(),
    );
    if h.get(b"user-agent").is_none_or(|v| v.is_empty()) {
      h.set_in_place(b"user-agent", user_agent.cluster.as_bytes());
    }
    if !user_agent.node.is_empty() {
      h.set_in_place(
        b"x-envoy-downstream-service-node",
        user_agent.node.as_bytes(),
      );
    }
  }

  if !settings.via.is_empty() {
    h.append_value(b"via", settings.via.as_bytes(), b", ");
  }
  if edge {
    if let Some(ip) = remote {
      with_display(&ip, |v| h.set_in_place(b"x-envoy-external-address", v));
    }
  }
  // `UUIDRequestIDExtension::set`: an external request ID that is kept carries no trace reason.
  if settings.generate_request_id {
    let missing = h.get(b"x-request-id").is_none_or(|v| v.is_empty());
    if missing || (edge && !settings.preserve_external_request_id) {
      h.set_in_place(b"x-request-id", request_id().as_ref());
    } else if edge {
      crate::tracing::set_trace_reason(
        h,
        crate::tracing::Reason::NotTraceable,
        settings.pack_trace_reason,
      );
    }
  }
  // The stream still has the connection's addresses: the one this found for the request is the
  // stream's only once the headers are mutated.
  let (mode, details) = settings
    .forward_client_cert_matcher
    .as_ref()
    .and_then(|m| {
      m.config(Data {
        headers: h,
        filter_state: Some(&FilterState::default()),
        network: Some(&Network {
          local: conn.local,
          remote: conn.remote,
          direct_remote: conn.direct_remote,
          server_name: &conn.requested_server_name,
          dynamic_metadata: crate::metadata::empty(),
          certificates: conn.certificates.as_deref(),
        }),
        response: None,
        request_missing: false,
        request_trailers: None,
        response_trailers: None,
        stream: None,
      })
    })
    .unwrap_or((settings.forward_client_cert, settings.client_cert_details));
  forward_client_cert(h, conn, mode, details);
  Ok(RequestOrigin {
    internal,
    edge,
    remote,
    remote_address,
  })
}

/// `getSchemeFromProxyProtocolOrConnection`: a restored local port of `forward_proto_config` names
/// the scheme, else the connection's TLS does.
fn forwarded_scheme(conn: &DownstreamConnection, settings: &HeaderSettings) -> &'static [u8] {
  if let Some(port) = conn
    .local
    .filter(|_| conn.local_address_restored)
    .map(|a| u32::from(a.port()))
  {
    if settings.https_destination_ports.contains(&port) {
      return b"https";
    }
    if settings.http_destination_ports.contains(&port) {
      return b"http";
    }
  }
  if conn.ssl {
    b"https"
  } else {
    b"http"
  }
}

/// `applyForwardClientCertConfig`.
fn forward_client_cert(
  h: &mut HeaderMap,
  conn: &DownstreamConnection,
  mode: ForwardClientCert,
  details: ClientCertDetails,
) {
  const XFCC: &[u8] = b"x-forwarded-client-cert";
  if mode == ForwardClientCert::AlwaysForwardOnly {
    return;
  }
  if mode == ForwardClientCert::Sanitize || !(conn.ssl && conn.peer_certificate_presented) {
    h.remove(XFCC);
    return;
  }
  if mode == ForwardClientCert::ForwardOnly {
    return;
  }
  let none = Certificates::default();
  let certificates = conn.certificates.as_deref().unwrap_or(&none);
  let existing = match mode {
    ForwardClientCert::AppendForward => h.get(XFCC).unwrap_or_default().to_vec(),
    _ => Vec::new(),
  };
  let json = if existing.is_empty() {
    details.json
  } else {
    existing.first() == Some(&b'[') && existing.last() == Some(&b']')
  };
  if json {
    let mut value = if existing.is_empty() {
      b"[".to_vec()
    } else {
      let mut v = existing[.. existing.len() - 1].to_vec();
      v.push(b',');
      v
    };
    xfcc_json(certificates, details, &mut value);
    value.push(b']');
    h.set_in_place(XFCC, &value);
    return;
  }
  let value = xfcc_text(certificates, details);
  if mode == ForwardClientCert::AppendForward {
    h.append_value(XFCC, value.as_bytes(), b",");
  } else {
    h.set_in_place(XFCC, value.as_bytes());
  }
}

fn xfcc_text(c: &Certificates, details: ClientCertDetails) -> String {
  let mut parts: Vec<String> = c.local_uri_sans.iter().map(|u| format!("By={u}")).collect();
  if !c.peer_digest.is_empty() {
    parts.push(format!("Hash={}", c.peer_digest));
  }
  if details.cert && !c.peer_certificate.is_empty() {
    parts.push(format!("Cert=\"{}\"", url_encode(&c.peer_certificate)));
  }
  if details.chain && !c.peer_chain.is_empty() {
    let chain: String = c.peer_chain.iter().map(url_encode).collect();
    parts.push(format!("Chain=\"{chain}\""));
  }
  if details.subject {
    parts.push(format!("Subject=\"{}\"", c.peer_subject));
  }
  if details.uri {
    if c.peer_uri_sans.is_empty() {
      parts.push("URI=".to_string());
    }
    parts.extend(c.peer_uri_sans.iter().map(|u| format!("URI={u}")));
  }
  if details.dns {
    parts.extend(c.peer_dns_sans.iter().map(|d| format!("DNS={d}")));
  }
  if details.issuer {
    parts.push(format!("Issuer=\"{}\"", c.peer_issuer));
  }
  parts.join(";")
}

/// `appendXfccJsonObject`.
fn xfcc_json(c: &Certificates, details: ClientCertDetails, out: &mut Vec<u8>) {
  use crate::format::json::quote;
  let mut first = true;
  let mut key = |name: &str, out: &mut Vec<u8>| {
    if !std::mem::take(&mut first) {
      out.push(b',');
    }
    quote(name.as_bytes(), out);
    out.push(b':');
  };
  let array = |values: &[String], out: &mut Vec<u8>| {
    out.push(b'[');
    for (i, v) in values.iter().enumerate() {
      if i > 0 {
        out.push(b',');
      }
      quote(v.as_bytes(), out);
    }
    out.push(b']');
  };
  out.push(b'{');
  if !c.local_uri_sans.is_empty() {
    key("by", out);
    array(&c.local_uri_sans, out);
  }
  let strings = [
    (true, "hash", &c.peer_digest),
    (details.cert, "cert", &c.peer_certificate),
  ];
  for (wanted, name, value) in strings {
    if wanted && !value.is_empty() {
      key(name, out);
      quote(value.as_bytes(), out);
    }
  }
  if details.chain && !c.peer_chain.is_empty() {
    key("chain", out);
    array(&c.peer_chain, out);
  }
  if details.subject && !c.peer_subject.is_empty() {
    key("subject", out);
    quote(c.peer_subject.as_bytes(), out);
  }
  let arrays = [
    (details.uri, "uri", &c.peer_uri_sans),
    (details.dns, "dns", &c.peer_dns_sans),
  ];
  for (wanted, name, values) in arrays {
    if wanted && !values.is_empty() {
      key(name, out);
      array(values, out);
    }
  }
  if details.issuer && !c.peer_issuer.is_empty() {
    key("issuer", out);
    quote(c.peer_issuer.as_bytes(), out);
  }
  out.push(b'}');
}

/// `PercentEncoding::urlEncode`: every byte but alphanumerics and `*-._` is percent-encoded.
pub(crate) fn url_encode(s: impl AsRef<[u8]>) -> String {
  let s = s.as_ref();
  let mut out = String::with_capacity(s.len());
  for &b in s {
    if b.is_ascii_alphanumeric() || b"*-._".contains(&b) {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

/// `ConnectionManagerUtility::mutateResponseHeaders` for an HTTP/1 response.
pub fn mutate_response_headers(
  h: &mut HeaderMap,
  request: Option<&HeaderMap>,
  settings: &HeaderSettings,
) {
  if request.is_some_and(upgrade::is_upgrade) && upgrade::is_upgrade(h) {
    let informational = h.get(b":status").is_some_and(|s| s.starts_with(b"1"));
    if !informational && !h.contains(b"transfer-encoding") && !h.contains(b"content-length") {
      h.set_in_place(b"content-length", b"0");
    }
  } else {
    h.remove(b"connection");
    h.remove(b"upgrade");
  }
  h.remove(b"transfer-encoding");
  h.remove(b"proxy-connection");
  if let Some(request) = request {
    if settings.always_set_request_id_in_response || request.contains(b"x-envoy-force-trace") {
      if let Some(id) = request.get(b"x-request-id").filter(|v| !v.is_empty()) {
        let id = id.to_vec();
        h.set_in_place(b"x-request-id", &id);
      }
    }
  }
  if !settings.via.is_empty() {
    h.append_value(b"via", settings.via.as_bytes(), b", ");
  }
}

/// `sanitizeTEHeader`: keeps only `trailers`.
fn sanitize_te(h: &mut HeaderMap) {
  let Some(te) = h.get(b"te").filter(|v| !v.is_empty()) else {
    return;
  };
  if te
    .split(|b| *b == b',')
    .any(|v| v.trim_ascii() == b"trailers")
  {
    h.set_in_place(b"te", b"trailers");
  } else {
    h.remove(b"te");
  }
}

/// `cleanInternalHeaders`.
fn clean_internal_headers(h: &mut HeaderMap, edge: bool, internal_only: &[Vec<u8>]) {
  const EDGE: [&[u8]; 5] = [
    b"x-envoy-decorator-operation",
    b"x-envoy-downstream-service-cluster",
    b"x-envoy-downstream-service-node",
    b"x-envoy-original-path",
    b"x-envoy-original-host",
  ];
  const ALWAYS: [&[u8]; 14] = [
    b"x-envoy-retriable-status-codes",
    b"x-envoy-retriable-header-names",
    b"x-envoy-retry-on",
    b"x-envoy-retry-grpc-on",
    b"x-envoy-max-retries",
    b"x-envoy-upstream-alt-stat-name",
    b"x-envoy-upstream-rq-timeout-ms",
    b"x-envoy-upstream-rq-per-try-timeout-ms",
    b"x-envoy-upstream-rq-timeout-alt-response",
    b"x-envoy-expected-rq-timeout-ms",
    b"x-envoy-force-trace",
    b"x-envoy-ip-tags",
    b"x-envoy-original-url",
    b"x-envoy-hedge-on-per-try-timeout",
  ];
  let is = |k: &[u8], names: &[&[u8]]| names.iter().any(|n| k.eq_ignore_ascii_case(n));
  // One pass: the names above all begin `x-envoy-`, which few headers do.
  h.remove_if(|k| {
    let envoy = k.len() > 8 && k[.. 8].eq_ignore_ascii_case(b"x-envoy-");
    (envoy
      && ((edge && is(k, &EDGE))
        || is(k, &ALWAYS)
        || k.eq_ignore_ascii_case(b"x-envoy-upstream-stream-duration-ms")))
      || internal_only.iter().any(|n| k.eq_ignore_ascii_case(n))
  });
}

/// `ConnectionManagerUtility::appendXff`: the peer's address, or for a loopback peer the node's.
fn append_xff(h: &mut HeaderMap, conn: &DownstreamConnection, settings: &HeaderSettings) {
  let Some(peer) = conn.remote else {
    return;
  };
  if is_loopback(peer.ip()) {
    return append_node_xff(h, settings, conn.local);
  }
  with_display(&peer.ip(), |v| h.append_value(b"x-forwarded-for", v, b","));
}

/// `Utility::appendXff` with the address of the local info: the node's address, or nothing if it
/// is not an IP address. Where Envoy gave no node, it is the address that the connection came to.
pub fn append_node_xff(h: &mut HeaderMap, settings: &HeaderSettings, local: Option<SocketAddr>) {
  match (&settings.node_address, local) {
    (Some(node), _) if node.is_empty() => {},
    (Some(node), _) => h.append_value(b"x-forwarded-for", node.as_bytes(), b","),
    (None, Some(local)) => {
      with_display(&local.ip(), |v| h.append_value(b"x-forwarded-for", v, b","));
    },
    (None, None) => {},
  }
}

/// Calls `f` with what `value` displays as, which is kept off the heap if it is short.
fn with_display<R>(value: &impl std::fmt::Display, f: impl FnOnce(&[u8]) -> R) -> R {
  use std::io::Write;
  let mut buf = [0_u8; 64];
  let mut cursor = &mut buf[..];
  if write!(cursor, "{value}").is_ok() {
    let left = cursor.len();
    return f(&buf[.. 64 - left]);
  }
  f(value.to_string().as_bytes())
}

fn set_forwarded_port(h: &mut HeaderMap, conn: &DownstreamConnection) {
  if let Some(local) = conn.local {
    h.set_in_place_num(b"x-forwarded-port", local.port());
  }
}

/// `Utility::getLastAddressFromXFF`: the address `num_to_skip` entries from the end of
/// `x-forwarded-for`, and whether it is the header's only address.
pub(crate) fn last_address_from_xff(h: &HeaderMap, num_to_skip: u32) -> (Option<IpAddr>, bool) {
  let Some(xff) = h.get(b"x-forwarded-for") else {
    return (None, false);
  };
  let mut xff = xff;
  for _ in 0 .. num_to_skip {
    match xff.iter().rposition(|b| *b == b',') {
      Some(i) => xff = &xff[.. i],
      None => return (None, false),
    }
  }
  let last_comma = xff.iter().rposition(|b| *b == b',');
  if let Some(i) = last_comma {
    if i + 1 < xff.len() {
      xff = &xff[i + 1 ..];
    }
  }
  let address = std::str::from_utf8(xff.trim_ascii())
    .ok()
    .and_then(|s| s.parse::<IpAddr>().ok());
  match address {
    Some(ip) => (Some(ip), last_comma.is_none() && num_to_skip == 0),
    None => (None, false),
  }
}

/// `Utility::getLastNonTrustedAddressFromXFF`: the last address of `x-forwarded-for` outside
/// `trusted`, or its first if all are in it, and whether it is the header's only address.
fn last_non_trusted_address_from_xff(
  h: &HeaderMap,
  trusted: &[CidrRange],
) -> (Option<IpAddr>, bool) {
  let xff = h.get(b"x-forwarded-for").unwrap_or_default();
  let entries: Vec<&[u8]> = xff.split(|b| *b == b',').collect();
  if entries.len() > 20 {
    return (None, false);
  }
  let single = entries.len() == 1;
  let mut last = None;
  for entry in entries.iter().rev() {
    let Some(ip) = std::str::from_utf8(entry.trim_ascii())
      .ok()
      .and_then(|s| s.parse::<IpAddr>().ok())
    else {
      return (None, false);
    };
    last = Some(ip);
    if !trusted.iter().any(|c| c.contains(ip)) {
      return (last, single);
    }
  }
  (last, single)
}

/// `Utility::isValidRefererValue`: an absolute URL without userinfo or fragment, or a relative
/// reference without a fragment.
fn is_valid_referer(v: &[u8]) -> bool {
  if let Some(valid) = absolute_url_referer(v) {
    return valid;
  }
  let mut seen_slash = false;
  for &c in v {
    match c {
      b':' if !seen_slash => return false,
      b':' => {},
      b'/' => seen_slash = true,
      c if c.is_ascii_alphanumeric() || b"?@-._~%!$&'()*+,;=".contains(&c) => {},
      _ => return false,
    }
  }
  true
}

/// For a value that parses as an absolute URL (`scheme://authority...`), whether it is a valid
/// referer.
fn absolute_url_referer(v: &[u8]) -> Option<bool> {
  let scheme_end = v.iter().position(|b| !b.is_ascii_alphabetic())?;
  if scheme_end == 0 || !v[scheme_end ..].starts_with(b"://") {
    return None;
  }
  if v.iter().any(|b| *b <= b' ' || *b == 0x7f) {
    return None;
  }
  let rest = &v[scheme_end + 3 ..];
  let authority_end = rest
    .iter()
    .position(|b| matches!(b, b'/' | b'?' | b'#'))
    .unwrap_or(rest.len());
  if authority_end == 0 {
    return None;
  }
  Some(!rest[.. authority_end].contains(&b'@') && !v.contains(&b'#'))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn conn(remote: &str) -> DownstreamConnection {
    DownstreamConnection {
      remote: Some(remote.parse().unwrap()),
      local: Some("10.0.0.1:8080".parse().unwrap()),
      ..Default::default()
    }
  }

  #[test]
  fn restored_local_ports_name_the_forwarded_proto() {
    let settings = HeaderSettings {
      https_destination_ports: vec![443],
      http_destination_ports: vec![80],
      ..Default::default()
    };
    let proto =
      |local: &str, restored: bool, ssl: bool, given: Option<&str>, s: &HeaderSettings| {
        let mut h = headers(&[]);
        if let Some(v) = given {
          h.add(b"x-forwarded-proto", v.as_bytes());
        }
        let c = DownstreamConnection {
          local: Some(local.parse().unwrap()),
          local_address_restored: restored,
          ssl,
          ..conn("1.2.3.4:5")
        };
        run(&mut h, &c, s);
        (
          String::from_utf8_lossy(h.get(b"x-forwarded-proto").unwrap()).into_owned(),
          String::from_utf8_lossy(h.get(b":scheme").unwrap()).into_owned(),
        )
      };
    let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(
      proto("192.0.2.1:443", true, false, None, &settings),
      pair("https", "https")
    );
    assert_eq!(
      proto("192.0.2.1:80", true, true, None, &settings),
      pair("http", "http")
    );
    assert_eq!(
      proto("192.0.2.1:9000", true, true, None, &settings),
      pair("https", "https")
    );
    assert_eq!(
      proto("192.0.2.1:443", false, false, None, &settings),
      pair("http", "http")
    );
    assert_eq!(
      proto(
        "192.0.2.1:443",
        true,
        false,
        None,
        &HeaderSettings::default()
      ),
      pair("http", "http")
    );
    assert_eq!(
      proto("192.0.2.1:443", true, false, Some("http"), &settings),
      pair("http", "http")
    );
    let edge = HeaderSettings {
      use_remote_address: true,
      ..settings.clone()
    };
    assert_eq!(
      proto("192.0.2.1:443", true, false, Some("http"), &edge),
      pair("https", "https")
    );
    let ipv6 = proto("[2001:db8::1]:443", true, false, None, &edge);
    assert_eq!(ipv6, pair("https", "https"));
  }

  fn run(
    h: &mut HeaderMap,
    conn: &DownstreamConnection,
    settings: &HeaderSettings,
  ) -> RequestOrigin {
    mutate_request_headers(h, conn, settings, &[], || "generated".to_string()).unwrap()
  }

  fn internal() -> Option<InternalAddresses> {
    Some(InternalAddresses::default())
  }

  #[test]
  fn hop_by_hop_headers_are_removed_unless_upgrading() {
    let mut h = headers(&[
      (":authority", "a"),
      ("connection", "keep-alive"),
      ("keep-alive", "1"),
      ("proxy-connection", "x"),
      ("transfer-encoding", "chunked"),
      ("te", "gzip, trailers"),
      ("x-envoy-internal", "true"),
    ]);
    run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default());
    for name in [
      "connection",
      "keep-alive",
      "proxy-connection",
      "transfer-encoding",
      "x-envoy-internal",
    ] {
      assert!(!h.contains(name.as_bytes()), "{name}");
    }
    assert_eq!(h.get(b"te"), Some(&b"trailers"[..]));

    let mut h = headers(&[
      ("te", "gzip"),
      ("connection", "Upgrade"),
      ("upgrade", "websocket"),
    ]);
    run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default());
    assert!(h.contains(b"connection") && h.contains(b"upgrade") && h.contains(b"te"));

    let mut h = headers(&[("te", "gzip")]);
    run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default());
    assert!(!h.contains(b"te"));
  }

  #[test]
  fn without_remote_address_requests_are_external_but_not_edge() {
    let mut h = headers(&[
      ("x-envoy-upstream-rq-timeout-ms", "5"),
      ("x-envoy-expected-rq-timeout-ms", "5"),
      ("x-envoy-original-path", "/kept"),
      ("x-secret", "s"),
      ("x-request-id", "given"),
    ]);
    let origin = mutate_request_headers(
      &mut h,
      &conn("10.1.1.1:5"),
      &HeaderSettings::default(),
      &[b"x-secret".to_vec()],
      || "generated".to_string(),
    )
    .unwrap();
    assert_eq!(
      origin,
      RequestOrigin {
        internal: false,
        edge: false,
        remote: Some("10.1.1.1".parse().unwrap()),
        remote_address: Some("10.1.1.1:5".parse().unwrap()),
      }
    );
    assert!(!h.contains(b"x-envoy-upstream-rq-timeout-ms"));
    assert!(!h.contains(b"x-envoy-expected-rq-timeout-ms"));
    assert!(!h.contains(b"x-secret"));
    assert_eq!(h.get(b"x-envoy-original-path"), Some(&b"/kept"[..]));
    assert_eq!(h.get(b"x-request-id"), Some(&b"given"[..]));
    assert!(!h.contains(b"x-forwarded-for"));
    assert_eq!(h.get(b"x-forwarded-proto"), Some(&b"http"[..]));
    assert_eq!(h.get(b":scheme"), Some(&b"http"[..]));
  }

  #[test]
  fn the_upstream_stream_duration_is_sanitized() {
    let mut h = headers(&[("x-envoy-upstream-stream-duration-ms", "5")]);
    run(&mut h, &conn("10.1.1.1:5"), &HeaderSettings::default());
    assert!(!h.contains(b"x-envoy-upstream-stream-duration-ms"));
  }

  #[test]
  fn a_single_internal_xff_address_makes_the_request_internal() {
    let settings = HeaderSettings {
      internal_addresses: internal(),
      ..Default::default()
    };
    let mut h = headers(&[
      ("x-forwarded-for", " 10.0.0.2 "),
      ("x-envoy-retry-on", "5xx"),
    ]);
    let origin = run(&mut h, &conn("1.2.3.4:5"), &settings);
    assert!(origin.internal && !origin.edge);
    assert_eq!(origin.remote, Some("10.0.0.2".parse().unwrap()));
    assert_eq!(h.get(b"x-envoy-internal"), Some(&b"true"[..]));
    assert_eq!(h.get(b"x-envoy-retry-on"), Some(&b"5xx"[..]));

    let mut h = headers(&[("x-forwarded-for", "1.1.1.1, 10.0.0.2")]);
    assert!(!run(&mut h, &conn("1.2.3.4:5"), &settings).internal);
    let mut h = headers(&[("x-forwarded-for", "8.8.8.8")]);
    assert!(!run(&mut h, &conn("1.2.3.4:5"), &settings).internal);
    let mut h = headers(&[("x-forwarded-for", "garbage")]);
    let origin = run(&mut h, &conn("1.2.3.4:5"), &settings);
    assert!(!origin.internal);
    assert_eq!(origin.remote, Some("1.2.3.4".parse().unwrap()));
    // Without internal_address_config no address is internal.
    let mut h = headers(&[("x-forwarded-for", "10.0.0.2")]);
    assert!(!run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default()).internal);
  }

  fn detecting(ip_detection: Vec<IpDetection>) -> HeaderSettings {
    HeaderSettings {
      internal_addresses: internal(),
      ip_detection,
      ..Default::default()
    }
  }

  fn trusted_cidrs(skip_xff_append: bool) -> IpDetection {
    IpDetection::Xff {
      num_trusted_hops: 0,
      trusted_cidrs: vec![CidrRange::new("10.0.0.0", 8).unwrap()],
      skip_xff_append,
    }
  }

  fn custom_header(allow: bool, reject_status: Option<u32>) -> IpDetection {
    IpDetection::CustomHeader {
      name: b"x-real-ip".to_vec(),
      allow_trusted_address_checks: allow,
      reject_status,
    }
  }

  #[test]
  fn xff_trusted_cidrs_apply_to_a_trusted_peer_only() {
    let settings = detecting(vec![trusted_cidrs(false)]);
    let trusted = conn("10.1.1.1:5");
    let mut h = headers(&[("x-forwarded-for", "1.2.3.4, 10.0.0.2")]);
    let origin = run(&mut h, &trusted, &settings);
    assert_eq!(origin.remote, Some("1.2.3.4".parse().unwrap()));
    assert_eq!(origin.remote_address, Some("1.2.3.4:0".parse().unwrap()));
    assert!(!origin.internal);
    assert_eq!(
      h.get(b"x-forwarded-for"),
      Some(&b"1.2.3.4, 10.0.0.2,10.1.1.1"[..])
    );

    // A single address, all trusted: it is the client's, and checked as internal before the
    // append.
    let mut h = headers(&[("x-forwarded-for", "10.0.0.5")]);
    let origin = run(&mut h, &trusted, &settings);
    assert_eq!(origin.remote, Some("10.0.0.5".parse().unwrap()));
    assert!(origin.internal);
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"10.0.0.5,10.1.1.1"[..]));
    let mut h = headers(&[("x-forwarded-for", "10.0.0.5, 10.0.0.6")]);
    let origin = run(&mut h, &trusted, &settings);
    assert_eq!(origin.remote, Some("10.0.0.5".parse().unwrap()));
    assert!(!origin.internal);

    // An untrusted peer appends whatever skip_xff_append says, and is the client.
    for skip in [false, true] {
      let mut h = headers(&[("x-forwarded-for", "1.2.3.4")]);
      let origin = run(
        &mut h,
        &conn("8.8.8.8:5"),
        &detecting(vec![trusted_cidrs(skip)]),
      );
      assert_eq!(origin.remote, Some("8.8.8.8".parse().unwrap()));
      assert_eq!(origin.remote_address, Some("8.8.8.8:5".parse().unwrap()));
      assert_eq!(h.get(b"x-forwarded-for"), Some(&b"1.2.3.4,8.8.8.8"[..]));
    }
    let mut h = headers(&[("x-forwarded-for", "1.2.3.4")]);
    run(&mut h, &trusted, &detecting(vec![trusted_cidrs(true)]));
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"1.2.3.4"[..]));

    let many = vec!["1.1.1.1"; 21].join(",");
    let twenty = vec!["1.1.1.1"; 20].join(",");
    for (xff, remote) in [
      ("garbage, 10.0.0.2", "10.1.1.1"),
      ("1.2.3.4,", "10.1.1.1"),
      ("", "10.1.1.1"),
      (many.as_str(), "10.1.1.1"),
      (twenty.as_str(), "1.1.1.1"),
    ] {
      let mut h = headers(&[("x-forwarded-for", xff)]);
      let origin = run(&mut h, &trusted, &detecting(vec![trusted_cidrs(true)]));
      assert_eq!(origin.remote, Some(remote.parse().unwrap()), "{xff}");
    }
    let mut h = HeaderMap::new();
    let origin = run(&mut h, &trusted, &detecting(vec![trusted_cidrs(true)]));
    assert_eq!(origin.remote_address, Some("10.1.1.1:5".parse().unwrap()));
    let unix = DownstreamConnection::default();
    let mut h = headers(&[("x-forwarded-for", "1.2.3.4")]);
    assert_eq!(
      run(&mut h, &unix, &detecting(vec![trusted_cidrs(true)])).remote,
      None
    );
  }

  #[test]
  fn a_custom_header_gives_the_address_or_rejects_the_request() {
    let settings = detecting(vec![custom_header(true, Some(401))]);
    let mut h = headers(&[("x-real-ip", "10.2.2.2"), ("x-forwarded-for", "1.1.1.1")]);
    let origin = run(&mut h, &conn("1.2.3.4:5"), &settings);
    assert_eq!(origin.remote, Some("10.2.2.2".parse().unwrap()));
    assert_eq!(origin.remote_address, Some("10.2.2.2:0".parse().unwrap()));
    assert!(origin.internal);
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"1.1.1.1"[..]));
    let mut h = headers(&[("x-real-ip", "::1")]);
    assert_eq!(
      run(&mut h, &conn("1.2.3.4:5"), &settings).remote,
      Some("::1".parse().unwrap())
    );

    let mut h = headers(&[("x-real-ip", "10.2.2.2")]);
    let origin = run(
      &mut h,
      &conn("1.2.3.4:5"),
      &detecting(vec![custom_header(false, None)]),
    );
    assert_eq!(origin.remote, Some("10.2.2.2".parse().unwrap()));
    assert!(!origin.internal);

    for value in [None, Some("nope"), Some("10.2.2.2:80"), Some("[::1]")] {
      let mut h = headers(&[("connection", "close"), ("x-request-id", "")]);
      if let Some(v) = value {
        h.add(b"x-real-ip", v.as_bytes());
      }
      let r = mutate_request_headers(&mut h, &conn("1.2.3.4:5"), &settings, &[], || {
        "generated".to_string()
      });
      assert_eq!(r, Err(401), "{value:?}");
      assert!(!h.contains(b"connection"));
      assert!(!h.contains(b"x-forwarded-proto"));
      assert_eq!(h.get(b"x-request-id"), Some(&b""[..]));
    }
  }

  #[test]
  fn detection_extensions_run_in_order_until_one_finds_the_address() {
    let settings = detecting(vec![
      custom_header(true, None),
      trusted_cidrs(false),
      IpDetection::Xff {
        num_trusted_hops: 1,
        trusted_cidrs: Vec::new(),
        skip_xff_append: true,
      },
    ]);
    // The untrusted peer's address, appended by the second, is the first one the third skips.
    let mut h = headers(&[("x-forwarded-for", "1.1.1.1, 2.2.2.2")]);
    let origin = run(&mut h, &conn("8.8.8.8:5"), &settings);
    assert_eq!(origin.remote, Some("2.2.2.2".parse().unwrap()));
    assert_eq!(
      h.get(b"x-forwarded-for"),
      Some(&b"1.1.1.1, 2.2.2.2,8.8.8.8"[..])
    );
    let mut h = headers(&[("x-forwarded-for", "1.1.1.1"), ("x-real-ip", "3.3.3.3")]);
    assert_eq!(
      run(&mut h, &conn("8.8.8.8:5"), &settings).remote,
      Some("3.3.3.3".parse().unwrap())
    );
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"1.1.1.1"[..]));

    let rejecting = detecting(vec![trusted_cidrs(false), custom_header(false, Some(403))]);
    let mut h = headers(&[("x-forwarded-for", "1.1.1.1")]);
    let r = mutate_request_headers(&mut h, &conn("8.8.8.8:5"), &rejecting, &[], String::new);
    assert_eq!(r, Err(403));
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"1.1.1.1,8.8.8.8"[..]));
  }

  #[test]
  fn edge_requests_append_xff_and_are_sanitized() {
    let settings = HeaderSettings {
      use_remote_address: true,
      internal_addresses: internal(),
      via: "proxy".to_string(),
      ..Default::default()
    };
    let mut h = headers(&[
      ("x-forwarded-proto", "https"),
      ("x-envoy-original-path", "/p"),
      ("x-envoy-decorator-operation", "op"),
      ("x-request-id", "client"),
      ("via", "1.1 a"),
    ]);
    let origin = run(&mut h, &conn("8.8.8.8:5"), &settings);
    assert!(origin.edge && !origin.internal);
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"8.8.8.8"[..]));
    assert_eq!(h.get(b"x-forwarded-proto"), Some(&b"http"[..]));
    assert_eq!(h.get(b"x-envoy-external-address"), Some(&b"8.8.8.8"[..]));
    assert_eq!(h.get(b"x-request-id"), Some(&b"generated"[..]));
    assert_eq!(h.get(b"via"), Some(&b"1.1 a, proxy"[..]));
    assert!(!h.contains(b"x-envoy-original-path"));
    assert!(!h.contains(b"x-envoy-decorator-operation"));

    let mut h = headers(&[("x-request-id", "client")]);
    let keep = HeaderSettings {
      preserve_external_request_id: true,
      ..settings.clone()
    };
    run(&mut h, &conn("8.8.8.8:5"), &keep);
    assert_eq!(h.get(b"x-request-id"), Some(&b"client"[..]));
    // A kept external UUID loses its trace reason, unless the reason is not packed.
    const FORCED: &str = "12345678-1234-a234-1234-123456789012";
    let mut h = headers(&[("x-request-id", FORCED)]);
    run(&mut h, &conn("8.8.8.8:5"), &keep);
    assert_eq!(
      h.get(b"x-request-id"),
      Some(&b"12345678-1234-4234-1234-123456789012"[..])
    );
    let mut h = headers(&[("x-request-id", FORCED)]);
    let unpacked = HeaderSettings {
      pack_trace_reason: false,
      ..keep.clone()
    };
    run(&mut h, &conn("8.8.8.8:5"), &unpacked);
    assert_eq!(h.get(b"x-request-id"), Some(FORCED.as_bytes()));
    let mut h = headers(&[("x-request-id", FORCED)]);
    run(&mut h, &conn("127.0.0.1:5"), &keep);
    assert_eq!(
      h.get(b"x-request-id"),
      Some(FORCED.as_bytes()),
      "not an edge request"
    );

    // A loopback peer is replaced by the node's address, by none if that is no IP address, and
    // where Envoy gave no node by the local address; an internal peer is internal.
    for (node_address, expected) in [
      (Some("192.168.7.7"), "9.9.9.9,192.168.7.7"),
      (Some("fd00::7"), "9.9.9.9,fd00::7"),
      (Some(""), "9.9.9.9"),
      (None, "9.9.9.9,10.0.0.1"),
    ] {
      let settings = HeaderSettings {
        node_address: node_address.map(Into::into),
        ..settings.clone()
      };
      for peer in ["127.0.0.1:5", "[::1]:5"] {
        let mut h = headers(&[("x-forwarded-for", "9.9.9.9")]);
        run(&mut h, &conn(peer), &settings);
        assert_eq!(h.get(b"x-forwarded-for"), Some(expected.as_bytes()));
      }
      // Another peer is appended itself.
      let mut h = headers(&[("x-forwarded-for", "9.9.9.9")]);
      run(&mut h, &conn("127.0.0.2:5"), &settings);
      assert_eq!(h.get(b"x-forwarded-for"), Some(&b"9.9.9.9,127.0.0.2"[..]));
    }
    let mut h = headers(&[("x-forwarded-for", "9.9.9.9")]);
    let origin = run(&mut h, &conn("127.0.0.1:5"), &settings);
    assert!(
      origin.edge,
      "a request with XFF is not checked for internal"
    );
    let mut h = HeaderMap::new();
    let origin = run(&mut h, &conn("127.0.0.1:5"), &settings);
    assert!(origin.internal && !origin.edge);
  }

  #[test]
  fn trusted_hops_pick_the_client_from_xff() {
    let settings = HeaderSettings {
      use_remote_address: true,
      xff_num_trusted_hops: 1,
      skip_xff_append: true,
      ..Default::default()
    };
    let mut h = headers(&[
      ("x-forwarded-for", "1.1.1.1,2.2.2.2"),
      ("x-forwarded-proto", "https"),
    ]);
    let origin = run(&mut h, &conn("8.8.8.8:5"), &settings);
    assert_eq!(origin.remote, Some("2.2.2.2".parse().unwrap()));
    assert_eq!(h.get(b"x-forwarded-for"), Some(&b"1.1.1.1,2.2.2.2"[..]));
    assert_eq!(h.get(b"x-forwarded-proto"), Some(&b"https"[..]));

    let settings = HeaderSettings {
      xff_num_trusted_hops: 2,
      ..settings
    };
    let mut h = headers(&[("x-forwarded-for", "2.2.2.2")]);
    let origin = run(&mut h, &conn("8.8.8.8:5"), &settings);
    assert_eq!(origin.remote, Some("8.8.8.8".parse().unwrap()));
    assert_eq!(origin.remote_address, Some("8.8.8.8:5".parse().unwrap()));
  }

  #[test]
  fn the_remote_address_from_xff_has_port_0() {
    for use_remote_address in [false, true] {
      let settings = HeaderSettings {
        use_remote_address,
        xff_num_trusted_hops: 1,
        ..Default::default()
      };
      let mut h = headers(&[("x-forwarded-for", "7.7.7.7,8.8.8.8")]);
      let origin = run(&mut h, &conn("8.8.8.8:5"), &settings);
      let expected = if use_remote_address {
        "8.8.8.8:0"
      } else {
        "7.7.7.7:0"
      };
      assert_eq!(origin.remote_address, Some(expected.parse().unwrap()));
    }
    let mut none = headers(&[]);
    let origin = run(&mut none, &conn("1.1.1.1:5"), &HeaderSettings::default());
    assert_eq!(origin.remote_address, Some("1.1.1.1:5".parse().unwrap()));
  }

  #[test]
  fn scheme_and_port() {
    let settings = HeaderSettings {
      append_x_forwarded_port: true,
      ..Default::default()
    };
    let mut h = headers(&[("x-forwarded-proto", "HTTPS")]);
    let tls = DownstreamConnection {
      ssl: true,
      ..conn("1.2.3.4:5")
    };
    run(&mut h, &tls, &settings);
    assert_eq!(h.get(b":scheme"), Some(&b"https"[..]));
    assert_eq!(h.get(b"x-forwarded-port"), Some(&b"8080"[..]));

    let mut h = headers(&[("x-forwarded-proto", "gopher"), (":scheme", "HTTP")]);
    run(&mut h, &tls, &HeaderSettings::default());
    assert_eq!(h.get(b":scheme"), Some(&b"http"[..]));
    let mut h = headers(&[("x-forwarded-proto", "gopher")]);
    run(&mut h, &tls, &HeaderSettings::default());
    assert_eq!(h.get(b":scheme"), Some(&b"https"[..]));

    let mut h = headers(&[(":scheme", "http")]);
    let set = HeaderSettings {
      scheme_to_set: Some("https".to_string()),
      match_upstream_scheme: false,
      ..Default::default()
    };
    run(&mut h, &conn("1.2.3.4:5"), &set);
    assert_eq!(h.get(b":scheme"), Some(&b"https"[..]));
    assert_eq!(h.get(b"x-forwarded-proto"), Some(&b"https"[..]));
  }

  #[test]
  fn request_id_and_client_cert() {
    let mut h = headers(&[("x-request-id", ""), ("x-forwarded-client-cert", "c")]);
    run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default());
    assert_eq!(h.get(b"x-request-id"), Some(&b"generated"[..]));
    assert!(!h.contains(b"x-forwarded-client-cert"));

    let mut h = headers(&[("x-forwarded-client-cert", "c")]);
    let settings = HeaderSettings {
      generate_request_id: false,
      forward_client_cert: ForwardClientCert::AlwaysForwardOnly,
      ..Default::default()
    };
    run(&mut h, &conn("1.2.3.4:5"), &settings);
    assert!(!h.contains(b"x-request-id"));
    assert!(h.contains(b"x-forwarded-client-cert"));
  }

  #[test]
  fn forward_only_keeps_the_client_cert_of_mutual_tls() {
    let forward_only = HeaderSettings {
      forward_client_cert: ForwardClientCert::ForwardOnly,
      ..Default::default()
    };
    let mtls = DownstreamConnection {
      ssl: true,
      peer_certificate_presented: true,
      ..conn("1.2.3.4:5")
    };
    let mut h = headers(&[("x-forwarded-client-cert", "c")]);
    run(&mut h, &mtls, &forward_only);
    assert_eq!(h.get(b"x-forwarded-client-cert"), Some(&b"c"[..]));

    let tls = DownstreamConnection {
      peer_certificate_presented: false,
      ..mtls.clone()
    };
    let mut h = headers(&[("x-forwarded-client-cert", "c")]);
    run(&mut h, &tls, &forward_only);
    assert!(!h.contains(b"x-forwarded-client-cert"));
  }

  fn mtls_with(certificates: Certificates) -> DownstreamConnection {
    DownstreamConnection {
      ssl: true,
      peer_certificate_presented: true,
      certificates: Some(Arc::new(certificates)),
      ..conn("1.2.3.4:5")
    }
  }

  fn certificates() -> Certificates {
    Certificates {
      tls_version: "TLSv1.3".into(),
      local_subject: "CN=proxy".into(),
      local_uri_sans: vec!["spiffe://e/proxy".into()],
      peer_digest: "abcd".into(),
      peer_subject: "CN=client,O=test".into(),
      peer_issuer: "CN=CA".into(),
      peer_uri_sans: vec!["spiffe://e/a".into(), "spiffe://e/b".into()],
      peer_dns_sans: vec!["a.example".into()],
      peer_certificate: "-----BEGIN C-----\nX+/=\n".into(),
      peer_chain: vec!["leaf\n".into(), "ca\n".into()],
      ..Certificates::default()
    }
  }

  fn xfcc(
    existing: Option<&str>,
    conn: &DownstreamConnection,
    mode: ForwardClientCert,
    details: ClientCertDetails,
  ) -> Option<String> {
    let mut h = headers(&[]);
    if let Some(v) = existing {
      h.add(b"x-forwarded-client-cert", v.as_bytes());
    }
    let settings = HeaderSettings {
      forward_client_cert: mode,
      client_cert_details: details,
      ..Default::default()
    };
    run(&mut h, conn, &settings);
    h.get(b"x-forwarded-client-cert")
      .map(|v| String::from_utf8(v.to_vec()).unwrap())
  }

  #[test]
  fn sanitize_set_and_append_forward_describe_the_client_cert() {
    use ForwardClientCert::{AppendForward, SanitizeSet};
    let conn = mtls_with(certificates());
    let none = ClientCertDetails::default();
    assert_eq!(
      xfcc(Some("old"), &conn, SanitizeSet, none).as_deref(),
      Some("By=spiffe://e/proxy;Hash=abcd")
    );
    assert_eq!(
      xfcc(Some("old"), &conn, AppendForward, none).as_deref(),
      Some("old,By=spiffe://e/proxy;Hash=abcd")
    );
    assert_eq!(
      xfcc(Some(""), &conn, AppendForward, none).as_deref(),
      Some("By=spiffe://e/proxy;Hash=abcd")
    );
    assert_eq!(
      xfcc(None, &conn, AppendForward, none).as_deref(),
      Some("By=spiffe://e/proxy;Hash=abcd")
    );
    let all = ClientCertDetails {
      cert: true,
      chain: true,
      subject: true,
      uri: true,
      dns: true,
      issuer: true,
      json: false,
    };
    assert_eq!(
      xfcc(None, &conn, SanitizeSet, all).as_deref(),
      Some(
        "By=spiffe://e/proxy;Hash=abcd;Cert=\"-----BEGIN%20C-----%0AX%2B%2F%3D%0A\";Chain=\"leaf%\
         0Aca%0A\";Subject=\"CN=client,O=test\";URI=spiffe://e/a;URI=spiffe://e/b;DNS=a.example;\
         Issuer=\"CN=CA\""
      )
    );
    // Subject, URI and Issuer keys stay when empty; the others go.
    let bare = mtls_with(Certificates::default());
    assert_eq!(
      xfcc(None, &bare, SanitizeSet, all).as_deref(),
      Some("Subject=\"\";URI=;Issuer=\"\"")
    );
    // Without mutual TLS, the header goes.
    let tls = DownstreamConnection {
      peer_certificate_presented: false,
      ..conn.clone()
    };
    assert_eq!(xfcc(Some("old"), &tls, AppendForward, all), None);
    assert_eq!(xfcc(Some("old"), &tls, SanitizeSet, all), None);
  }

  #[test]
  fn client_cert_json_matches_the_existing_format() {
    use ForwardClientCert::{AppendForward, SanitizeSet};
    let conn = mtls_with(certificates());
    let json = ClientCertDetails {
      json: true,
      ..Default::default()
    };
    let all = ClientCertDetails {
      cert: true,
      chain: true,
      subject: true,
      uri: true,
      dns: true,
      issuer: true,
      json: true,
    };
    assert_eq!(
      xfcc(Some("old"), &conn, SanitizeSet, all).as_deref(),
      Some(
        r#"[{"by":["spiffe://e/proxy"],"hash":"abcd","cert":"-----BEGIN C-----\nX+/=\n","chain":["leaf\n","ca\n"],"subject":"CN=client,O=test","uri":["spiffe://e/a","spiffe://e/b"],"dns":["a.example"],"issuer":"CN=CA"}]"#
      )
    );
    let bare = mtls_with(Certificates::default());
    assert_eq!(xfcc(None, &bare, SanitizeSet, all).as_deref(), Some("[{}]"));
    // An existing JSON value takes the new object; an existing text value takes text.
    assert_eq!(
      xfcc(
        Some(r#"[{"hash":"x"}]"#),
        &conn,
        AppendForward,
        ClientCertDetails::default()
      )
      .as_deref(),
      Some(r#"[{"hash":"x"},{"by":["spiffe://e/proxy"],"hash":"abcd"}]"#)
    );
    assert_eq!(
      xfcc(Some("Hash=x"), &conn, AppendForward, json).as_deref(),
      Some("Hash=x,By=spiffe://e/proxy;Hash=abcd")
    );
    assert_eq!(
      xfcc(None, &conn, AppendForward, json).as_deref(),
      Some(r#"[{"by":["spiffe://e/proxy"],"hash":"abcd"}]"#)
    );
    // Only a value in brackets is JSON, and the object follows whatever is in them, as in v1.
    assert_eq!(
      xfcc(Some("[x"), &conn, AppendForward, json).as_deref(),
      Some("[x,By=spiffe://e/proxy;Hash=abcd")
    );
    assert_eq!(
      xfcc(
        Some("[]"),
        &conn,
        AppendForward,
        ClientCertDetails::default()
      )
      .as_deref(),
      Some(r#"[,{"by":["spiffe://e/proxy"],"hash":"abcd"}]"#)
    );
  }

  #[test]
  fn referer() {
    for valid in ["https://a.example/p?q", "/relative/p:x", "rel", ""] {
      assert!(is_valid_referer(valid.as_bytes()), "{valid}");
    }
    for invalid in [
      "https://user@a.example/",
      "https://a.example/#frag",
      "about:blank",
      "a:b",
      "/p#f",
      "/p q",
    ] {
      assert!(!is_valid_referer(invalid.as_bytes()), "{invalid}");
    }
    let mut h = headers(&[("referer", "/a"), ("referer", "/b")]);
    run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default());
    assert!(!h.contains(b"referer"));
    let mut h = headers(&[("referer", "/a")]);
    run(&mut h, &conn("1.2.3.4:5"), &HeaderSettings::default());
    assert!(h.contains(b"referer"));
  }

  #[test]
  fn cidr_ranges() {
    let r = CidrRange::new("192.168.0.0", 16).unwrap();
    assert!(r.contains("192.168.4.5".parse().unwrap()));
    assert!(!r.contains("192.169.0.1".parse().unwrap()));
    assert!(!r.contains("::1".parse().unwrap()));
    assert!(CidrRange::new("0.0.0.0", 0)
      .unwrap()
      .contains("8.8.8.8".parse().unwrap()));
    assert!(CidrRange::new("2001:db8::", 200)
      .unwrap()
      .contains("2001:db8::".parse().unwrap()));
    assert!(CidrRange::new("nope", 8).is_err());
    let custom = InternalAddresses {
      cidr_ranges: vec![CidrRange::new("8.8.0.0", 16).unwrap()],
    };
    assert!(custom.is_internal("8.8.8.8".parse().unwrap()));
    assert!(!custom.is_internal("10.0.0.1".parse().unwrap()));
    let default = InternalAddresses::default();
    for ip in [
      "10.1.2.3",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "127.0.0.1",
      "fd00::1",
      "::1",
    ] {
      assert!(default.is_internal(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["172.32.0.1", "127.0.0.2", "8.8.8.8", "fc00::1"] {
      assert!(!default.is_internal(ip.parse().unwrap()), "{ip}");
    }
  }

  #[test]
  fn response_headers() {
    let settings = HeaderSettings {
      via: "proxy".to_string(),
      always_set_request_id_in_response: true,
      ..Default::default()
    };
    let request = headers(&[("x-request-id", "rid")]);
    let mut h = headers(&[
      ("connection", "x"),
      ("keep-alive", "timeout=5"),
      ("transfer-encoding", "chunked"),
    ]);
    mutate_response_headers(&mut h, Some(&request), &settings);
    assert!(!h.contains(b"connection") && !h.contains(b"transfer-encoding"));
    assert_eq!(h.get(b"keep-alive"), Some(&b"timeout=5"[..]));
    assert_eq!(h.get(b"x-request-id"), Some(&b"rid"[..]));
    assert_eq!(h.get(b"via"), Some(&b"proxy"[..]));

    let mut h = HeaderMap::new();
    let forced = headers(&[("x-request-id", "rid"), ("x-envoy-force-trace", "1")]);
    mutate_response_headers(&mut h, Some(&forced), &HeaderSettings::default());
    assert_eq!(h.get(b"x-request-id"), Some(&b"rid"[..]));
    let mut h = HeaderMap::new();
    mutate_response_headers(&mut h, Some(&request), &HeaderSettings::default());
    assert!(!h.contains(b"x-request-id"));
  }
}
