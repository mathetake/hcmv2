//! The attributes a module reads with `get_attribute_string`, `get_attribute_int` and
//! `get_attribute_bool`, as Envoy's dynamic-module HTTP filter gives them.

use crate::downstream::with_connection;
use crate::filter::{FilterCallbacks, HeaderKind};
use crate::format::StreamInfo;
use crate::headers::HeaderMap;
use envoy_proxy_dynamic_modules_rust_sdk::abi::envoy_dynamic_module_type_attribute_id as Id;

/// What a module reads attributes of: the stream of its filter, or the context of a format.
pub trait Source {
  /// The header map of `kind`, if there is one.
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap>;
  fn stream_info(&self) -> Option<StreamInfo<'_>>;
}

impl<T: FilterCallbacks + ?Sized> Source for T {
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    FilterCallbacks::headers(self, kind)
  }

  fn stream_info(&self) -> Option<StreamInfo<'_>> {
    FilterCallbacks::stream_info(self)
  }
}

/// The attribute `raw` names, if it names one.
pub fn id(raw: u32) -> Option<Id> {
  // SAFETY: the enum's values run from 0 to its last, `UpstreamProtocol`, without gaps.
  (raw <= Id::UpstreamProtocol as u32).then(|| unsafe { std::mem::transmute::<u32, Id>(raw) })
}

fn request_header(cb: &(impl Source + ?Sized), name: &[u8]) -> Option<Vec<u8>> {
  Some(cb.headers(HeaderKind::RequestHeaders)?.get(name)?.to_vec())
}

/// The request's `:path`, or empty when it has none.
fn path(cb: &(impl Source + ?Sized)) -> Option<&[u8]> {
  Some(
    cb.headers(HeaderKind::RequestHeaders)?
      .get(b":path")
      .unwrap_or_default(),
  )
}

/// `HeaderMap::byteSize`: the length of every key and value.
fn byte_size(h: Option<&HeaderMap>) -> u64 {
  h.map_or(0, |h| {
    h.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum()
  })
}

/// `get_attribute_string`.
pub fn string(cb: &(impl Source + ?Sized), id: Id) -> Option<Vec<u8>> {
  let text = |s: &str| Some(s.as_bytes().to_vec());
  match id {
    Id::RequestPath => request_header(cb, b":path"),
    Id::RequestHost => request_header(cb, b":authority"),
    Id::RequestMethod => request_header(cb, b":method"),
    Id::RequestScheme => request_header(cb, b":scheme"),
    Id::RequestReferer => request_header(cb, b"referer"),
    Id::RequestUserAgent => request_header(cb, b"user-agent"),
    Id::RequestId => request_header(cb, b"x-request-id"),
    Id::RequestUrlPath => {
      let p = path(cb)?;
      Some(p[.. p.iter().position(|&b| b == b'?').unwrap_or(p.len())].to_vec())
    },
    Id::RequestQuery => {
      let p = path(cb)?;
      let query = &p[p.iter().position(|&b| b == b'?')? + 1 ..];
      Some(query[.. query.iter().position(|&b| b == b'#').unwrap_or(query.len())].to_vec())
    },
    Id::XdsFilterChainName
    | Id::ConnectionTlsVersion
    | Id::ConnectionSubjectLocalCertificate
    | Id::ConnectionSubjectPeerCertificate
    | Id::ConnectionDnsSanLocalCertificate
    | Id::ConnectionDnsSanPeerCertificate
    | Id::ConnectionUriSanLocalCertificate
    | Id::ConnectionUriSanPeerCertificate
    | Id::ConnectionSha256PeerCertificateDigest => {
      with_connection(|c| c.attribute_string(id)).flatten()
    },
    _ => {
      let info = cb.stream_info()?;
      match id {
        Id::RequestProtocol => text(info.protocol()),
        Id::UpstreamProtocol => info.upstream_ready.then(|| {
          if info.upstream_http2 {
            b"HTTP/2".to_vec()
          } else {
            b"HTTP/1.1".to_vec()
          }
        }),
        Id::ResponseCodeDetails => info.response_code_details.and_then(text),
        Id::XdsRouteName => info.route_name.and_then(text),
        Id::XdsVirtualHostName => info.virtual_host_name.and_then(text),
        Id::XdsVirtualClusterName => info.virtual_cluster_name.and_then(text),
        Id::XdsClusterName => info
          .cluster
          .filter(|c| crate::downstream::cluster_exists(c))
          .and_then(text),
        Id::SourceAddress => info.remote.map(|a| a.to_string().into_bytes()),
        Id::DestinationAddress => info.local.map(|a| a.to_string().into_bytes()),
        Id::ConnectionRequestedServerName => {
          (!info.requested_server_name.is_empty()).then(|| text(info.requested_server_name))?
        },
        Id::UpstreamAddress => info.upstream_host.and_then(|h| text(h.address())),
        Id::UpstreamLocalAddress => info.upstream_local.map(|a| a.to_string().into_bytes()),
        Id::UpstreamTransportFailureReason => info
          .upstream_transport_failure_reason
          .filter(|r| !r.is_empty())
          .and_then(text),
        _ => None,
      }
    },
  }
}

/// `Grpc::Common::getGrpcStatus` of a header or trailer map: none without a `grpc-status`, and
/// `InvalidCode` for one that is not a known status.
fn grpc_status_of(h: Option<&HeaderMap>) -> Option<u64> {
  let v = h?.get(b"grpc-status").filter(|v| !v.is_empty())?;
  Some(
    std::str::from_utf8(v)
      .ok()
      .and_then(|v| v.parse::<u64>().ok())
      .filter(|s| *s <= 16)
      .unwrap_or(u64::MAX),
  )
}

/// `Grpc::Utility::httpToGrpcStatus`.
fn grpc_status_of_http(status: u32) -> u64 {
  match status {
    400 => 13,
    401 => 16,
    403 => 7,
    404 => 12,
    429 | 502 | 503 | 504 => 14,
    _ => 2,
  }
}

/// `get_attribute_int`.
pub fn int(cb: &(impl Source + ?Sized), id: Id) -> Option<u64> {
  if id == Id::XdsListenerDirection {
    return with_connection(|c| c.attribute_int(id)).flatten();
  }
  let request_headers = byte_size(cb.headers(HeaderKind::RequestHeaders));
  let request_trailers = byte_size(cb.headers(HeaderKind::RequestTrailers));
  let response_headers = byte_size(cb.headers(HeaderKind::ResponseHeaders));
  let response_trailers = byte_size(cb.headers(HeaderKind::ResponseTrailers));
  let grpc_status = grpc_status_of(cb.headers(HeaderKind::ResponseTrailers))
    .or_else(|| grpc_status_of(cb.headers(HeaderKind::ResponseHeaders)));
  let info = cb.stream_info()?;
  let port = |a: Option<std::net::SocketAddr>| a.map(|a| u64::from(a.port()));
  match id {
    Id::ResponseCode => info.response_code.map(u64::from),
    Id::ResponseFlags => Some(info.response_flags.map_or(0, |f| {
      f.iter().fold(0, |bits, flag| bits | 1 << flag as u64)
    })),
    Id::ResponseGrpcStatus => grpc_status.or(info.response_code.map(grpc_status_of_http)),
    Id::RequestSize => Some(info.bytes_received),
    Id::RequestTotalSize => Some(info.bytes_received + request_headers + request_trailers),
    Id::ResponseSize => Some(info.bytes_sent),
    Id::ResponseTotalSize => Some(info.bytes_sent + response_headers + response_trailers),
    Id::SourcePort => port(info.remote),
    Id::DestinationPort => port(info.local),
    Id::ConnectionId => Some(info.connection_id),
    Id::UpstreamPort => port(info.upstream_host.and_then(|h| h.socket_address())),
    Id::UpstreamRequestAttemptCount => Some(info.attempt_count.map_or(0, u64::from)),
    _ => None,
  }
}

/// `get_attribute_bool`.
pub fn boolean(cb: &(impl Source + ?Sized), id: Id) -> Option<bool> {
  match id {
    Id::ConnectionMtls => with_connection(|c| c.attribute_bool(id)).flatten(),
    Id::HealthCheck => cb.stream_info().map(|i| i.health_check),
    _ => None,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::downstream::scoped;
  use crate::downstream::tests::FakeConnection;
  use crate::filter::{BodyKind, Direction, LocalReply};
  use crate::format::{StreamInfo, UpstreamHost};
  use crate::response_flags::{ResponseFlag, ResponseFlags};

  #[derive(Default)]
  struct Cb {
    headers: [Option<HeaderMap>; 4],
    info: Option<StreamInfo<'static>>,
  }

  fn slot(kind: HeaderKind) -> usize {
    match kind {
      HeaderKind::RequestHeaders => 0,
      HeaderKind::RequestTrailers => 1,
      HeaderKind::ResponseHeaders => 2,
      HeaderKind::ResponseTrailers => 3,
    }
  }

  impl FilterCallbacks for Cb {
    fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
      self.headers[slot(kind)].as_ref()
    }

    fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
      self.headers[slot(kind)].as_mut()
    }

    fn body_mut(&mut self, _: BodyKind) -> Option<&mut Vec<u8>> {
      None
    }

    fn body(&self, _: BodyKind) -> Option<&[u8]> {
      None
    }

    fn append_body(&mut self, _: BodyKind, _: &[u8]) -> bool {
      false
    }

    fn received_buffered_body(&self, _: Direction) -> bool {
      false
    }

    fn send_local_reply(&mut self, _: LocalReply) {}

    fn continue_decoding(&mut self) {}

    fn continue_encoding(&mut self) {}

    fn stream_info(&self) -> Option<StreamInfo<'_>> {
      self.info
    }
  }

  fn map(entries: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::default();
    for (k, v) in entries {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn with_request(entries: &[(&str, &str)]) -> Cb {
    Cb {
      headers: [Some(map(entries)), None, None, None],
      info: Some(StreamInfo::default()),
    }
  }

  fn s(cb: &Cb, id: Id) -> Option<String> {
    string(cb, id).map(|v| String::from_utf8(v).unwrap())
  }

  #[test]
  fn ids_past_the_last_name_nothing() {
    assert_eq!(id(0), Some(Id::RequestPath));
    assert_eq!(id(70), Some(Id::UpstreamProtocol));
    assert_eq!(id(71), None);
    assert_eq!(id(u32::MAX), None);
  }

  #[test]
  fn request_attributes_come_from_its_headers() {
    let cb = with_request(&[
      (":path", "/a/b?x=1&y=2#frag"),
      (":authority", "host"),
      (":method", "GET"),
      (":scheme", "http"),
      ("referer", "r"),
      ("user-agent", "ua"),
      ("x-request-id", "id"),
    ]);
    assert_eq!(
      s(&cb, Id::RequestPath).as_deref(),
      Some("/a/b?x=1&y=2#frag")
    );
    assert_eq!(s(&cb, Id::RequestUrlPath).as_deref(), Some("/a/b"));
    assert_eq!(s(&cb, Id::RequestQuery).as_deref(), Some("x=1&y=2"));
    assert_eq!(s(&cb, Id::RequestHost).as_deref(), Some("host"));
    assert_eq!(s(&cb, Id::RequestMethod).as_deref(), Some("GET"));
    assert_eq!(s(&cb, Id::RequestScheme).as_deref(), Some("http"));
    assert_eq!(s(&cb, Id::RequestReferer).as_deref(), Some("r"));
    assert_eq!(s(&cb, Id::RequestUserAgent).as_deref(), Some("ua"));
    assert_eq!(s(&cb, Id::RequestId).as_deref(), Some("id"));
  }

  #[test]
  fn url_path_and_query_edges() {
    let cb = with_request(&[(":path", "/a")]);
    assert_eq!(s(&cb, Id::RequestUrlPath).as_deref(), Some("/a"));
    assert_eq!(s(&cb, Id::RequestQuery), None);
    let cb = with_request(&[(":path", "/a?")]);
    assert_eq!(s(&cb, Id::RequestQuery).as_deref(), Some(""));
    let cb = with_request(&[(":path", "/a?#f")]);
    assert_eq!(s(&cb, Id::RequestQuery).as_deref(), Some(""));
    let cb = with_request(&[(":path", "?q")]);
    assert_eq!(s(&cb, Id::RequestUrlPath).as_deref(), Some(""));
    assert_eq!(s(&cb, Id::RequestQuery).as_deref(), Some("q"));
    let cb = with_request(&[]);
    assert_eq!(s(&cb, Id::RequestPath), None);
    assert_eq!(s(&cb, Id::RequestUrlPath).as_deref(), Some(""));
    assert_eq!(s(&cb, Id::RequestQuery), None);
    assert_eq!(s(&cb, Id::RequestReferer), None);
    let cb = Cb::default();
    assert_eq!(s(&cb, Id::RequestUrlPath), None);
    assert_eq!(s(&cb, Id::RequestProtocol), None);
    assert_eq!(int(&cb, Id::RequestSize), None);
    assert_eq!(boolean(&cb, Id::HealthCheck), None);
  }

  #[test]
  fn stream_attributes_come_from_its_info() {
    let flags: &'static ResponseFlags = Box::leak(Box::default());
    let mut cb = with_request(&[]);
    let upstream: &'static UpstreamHost = Box::leak(Box::new(UpstreamHost::new(
      "10.0.0.1:8080".into(),
      String::new(),
      0,
    )));
    cb.info = Some(StreamInfo {
      http10: true,
      remote: Some("1.2.3.4:5".parse().unwrap()),
      local: Some("[::1]:80".parse().unwrap()),
      connection_id: 7,
      requested_server_name: "sni",
      virtual_host_name: Some("vh"),
      route_name: Some(""),
      virtual_cluster_name: Some("vc"),
      cluster: Some("c"),
      attempt_count: Some(2),
      response_code: Some(503),
      response_code_details: Some("d"),
      response_flags: Some(flags),
      bytes_received: 3,
      bytes_sent: 4,
      upstream_host: Some(upstream),
      upstream_ready: true,
      upstream_local: Some("10.0.0.2:9".parse().unwrap()),
      upstream_transport_failure_reason: Some(""),
      ..StreamInfo::default()
    });
    assert_eq!(s(&cb, Id::RequestProtocol).as_deref(), Some("HTTP/1.0"));
    assert_eq!(s(&cb, Id::UpstreamProtocol).as_deref(), Some("HTTP/1.1"));
    assert_eq!(s(&cb, Id::ResponseCodeDetails).as_deref(), Some("d"));
    assert_eq!(s(&cb, Id::XdsRouteName).as_deref(), Some(""));
    assert_eq!(s(&cb, Id::XdsVirtualHostName).as_deref(), Some("vh"));
    assert_eq!(s(&cb, Id::XdsVirtualClusterName).as_deref(), Some("vc"));
    assert_eq!(s(&cb, Id::XdsClusterName).as_deref(), Some("c"));
    assert_eq!(s(&cb, Id::SourceAddress).as_deref(), Some("1.2.3.4:5"));
    assert_eq!(s(&cb, Id::DestinationAddress).as_deref(), Some("[::1]:80"));
    assert_eq!(
      s(&cb, Id::ConnectionRequestedServerName).as_deref(),
      Some("sni")
    );
    assert_eq!(
      s(&cb, Id::UpstreamAddress).as_deref(),
      Some("10.0.0.1:8080")
    );
    assert_eq!(
      s(&cb, Id::UpstreamLocalAddress).as_deref(),
      Some("10.0.0.2:9")
    );
    assert_eq!(s(&cb, Id::UpstreamTransportFailureReason), None);
    assert_eq!(s(&cb, Id::RequestTime), None);
    assert_eq!(int(&cb, Id::ResponseCode), Some(503));
    assert_eq!(int(&cb, Id::ResponseFlags), Some(0));
    assert_eq!(int(&cb, Id::ResponseGrpcStatus), Some(14));
    assert_eq!(int(&cb, Id::SourcePort), Some(5));
    assert_eq!(int(&cb, Id::DestinationPort), Some(80));
    assert_eq!(int(&cb, Id::UpstreamPort), Some(8080));
    assert_eq!(int(&cb, Id::ConnectionId), Some(7));
    assert_eq!(int(&cb, Id::UpstreamRequestAttemptCount), Some(2));
    assert_eq!(int(&cb, Id::RequestDuration), None);
    assert_eq!(boolean(&cb, Id::HealthCheck), Some(false));
    assert_eq!(boolean(&cb, Id::ConnectionMtls), None);
    let mut health_check = with_request(&[]);
    health_check.info = Some(StreamInfo {
      health_check: true,
      ..StreamInfo::default()
    });
    assert_eq!(boolean(&health_check, Id::HealthCheck), Some(true));
  }

  #[test]
  fn a_request_over_http2_upstream_says_so() {
    let mut cb = with_request(&[]);
    cb.info = Some(StreamInfo {
      http2: true,
      upstream_ready: true,
      upstream_http2: true,
      ..StreamInfo::default()
    });
    assert_eq!(s(&cb, Id::RequestProtocol).as_deref(), Some("HTTP/2"));
    assert_eq!(s(&cb, Id::UpstreamProtocol).as_deref(), Some("HTTP/2"));
    cb.info = Some(StreamInfo {
      upstream_http2: true,
      ..StreamInfo::default()
    });
    assert_eq!(s(&cb, Id::UpstreamProtocol), None);
  }

  #[test]
  fn a_stream_without_a_route_or_upstream_has_none_of_theirs() {
    let cb = with_request(&[]);
    assert_eq!(s(&cb, Id::XdsRouteName), None);
    assert_eq!(s(&cb, Id::XdsVirtualHostName), None);
    assert_eq!(s(&cb, Id::XdsVirtualClusterName), None);
    assert_eq!(s(&cb, Id::XdsClusterName), None);
    assert_eq!(s(&cb, Id::UpstreamProtocol), None);
    assert_eq!(s(&cb, Id::UpstreamAddress), None);
    assert_eq!(s(&cb, Id::ResponseCodeDetails), None);
    assert_eq!(s(&cb, Id::ConnectionRequestedServerName), None);
    assert_eq!(s(&cb, Id::RequestProtocol).as_deref(), Some("HTTP/1.1"));
    assert_eq!(int(&cb, Id::ResponseCode), None);
    assert_eq!(int(&cb, Id::ResponseGrpcStatus), None);
    assert_eq!(int(&cb, Id::UpstreamPort), None);
    assert_eq!(int(&cb, Id::UpstreamRequestAttemptCount), Some(0));
    let mut cb = with_request(&[]);
    cb.info = Some(StreamInfo {
      virtual_host_name: Some("vh"),
      ..StreamInfo::default()
    });
    assert_eq!(s(&cb, Id::XdsVirtualHostName).as_deref(), Some("vh"));
    assert_eq!(s(&cb, Id::XdsRouteName), None);
  }

  #[test]
  fn sizes_add_the_headers_and_trailers() {
    let mut cb = with_request(&[(":path", "/ab")]);
    cb.headers[1] = Some(map(&[("t", "12")]));
    cb.headers[2] = Some(map(&[(":status", "200")]));
    cb.headers[3] = Some(map(&[("x", "y")]));
    cb.info = Some(StreamInfo {
      bytes_received: 10,
      bytes_sent: 20,
      ..StreamInfo::default()
    });
    assert_eq!(int(&cb, Id::RequestSize), Some(10));
    assert_eq!(int(&cb, Id::RequestTotalSize), Some(10 + 8 + 3));
    assert_eq!(int(&cb, Id::ResponseSize), Some(20));
    assert_eq!(int(&cb, Id::ResponseTotalSize), Some(20 + 10 + 2));
  }

  #[test]
  fn flags_are_one_bit_each_in_envoys_order() {
    let mut flags = ResponseFlags::default();
    flags.set(ResponseFlag::NoHealthyUpstream);
    flags.set(ResponseFlag::UpstreamRemoteReset);
    let flags: &'static ResponseFlags = Box::leak(Box::new(flags));
    let mut cb = with_request(&[]);
    cb.info = Some(StreamInfo {
      response_flags: Some(flags),
      ..StreamInfo::default()
    });
    assert_eq!(int(&cb, Id::ResponseFlags), Some(0b10010));
  }

  #[test]
  fn grpc_status_prefers_trailers_then_headers_then_the_http_status() {
    let status = |code: u32, headers: Option<&str>, trailers: Option<&str>| {
      let mut cb = with_request(&[]);
      cb.headers[2] = headers.map(|v| map(&[("grpc-status", v)]));
      cb.headers[3] = trailers.map(|v| map(&[("grpc-status", v)]));
      cb.info = Some(StreamInfo {
        response_code: Some(code),
        ..StreamInfo::default()
      });
      int(&cb, Id::ResponseGrpcStatus)
    };
    assert_eq!(status(200, Some("3"), Some("5")), Some(5));
    assert_eq!(status(200, Some("3"), None), Some(3));
    assert_eq!(status(200, Some(""), None), Some(2));
    assert_eq!(status(200, Some("17"), None), Some(u64::MAX));
    assert_eq!(status(200, Some("x"), None), Some(u64::MAX));
    assert_eq!(status(200, Some("-1"), None), Some(u64::MAX));
    for (code, grpc) in [
      (400, 13),
      (401, 16),
      (403, 7),
      (404, 12),
      (429, 14),
      (502, 14),
      (503, 14),
      (504, 14),
      (500, 2),
      (200, 2),
    ] {
      assert_eq!(status(code, None, None), Some(grpc), "{code}");
    }
  }

  #[test]
  fn connection_attributes_come_from_the_downstream_connection() {
    let cb = with_request(&[]);
    assert_eq!(s(&cb, Id::XdsFilterChainName), None);
    assert_eq!(int(&cb, Id::XdsListenerDirection), None);
    let mut connection = FakeConnection::default();
    connection
      .strings
      .insert(Id::XdsFilterChainName, b"chain".to_vec());
    connection
      .strings
      .insert(Id::ConnectionTlsVersion, b"TLSv1.3".to_vec());
    connection.ints.insert(Id::XdsListenerDirection, 1);
    connection.bools.insert(Id::ConnectionMtls, true);
    let cb = Cb {
      info: Some(StreamInfo {
        cluster: Some("gone"),
        ..StreamInfo::default()
      }),
      ..with_request(&[])
    };
    assert_eq!(s(&cb, Id::XdsClusterName).as_deref(), Some("gone"));
    connection.missing_clusters.push("gone".to_string());
    scoped(&mut connection, || {
      assert_eq!(s(&cb, Id::XdsClusterName), None);
      assert_eq!(s(&cb, Id::XdsFilterChainName).as_deref(), Some("chain"));
      assert_eq!(s(&cb, Id::ConnectionTlsVersion).as_deref(), Some("TLSv1.3"));
      assert_eq!(s(&cb, Id::ConnectionSubjectPeerCertificate), None);
      assert_eq!(int(&cb, Id::XdsListenerDirection), Some(1));
      assert_eq!(boolean(&cb, Id::ConnectionMtls), Some(true));
    });
  }
}
