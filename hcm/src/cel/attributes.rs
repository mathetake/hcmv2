//! The attributes of a stream that expressions read, as Envoy's
//! `source/extensions/filters/common/expr/context.cc` gives them: `request`, `response`,
//! `connection`, `upstream`, `source`, `destination`, `metadata`, `filter_state` and `xds`.

use super::value::{Attributes, Map, Value};
use crate::format::Context;
use crate::headers::HeaderMap;
use crate::metadata::Metadata;
use std::borrow::Cow;
use std::net::SocketAddr;

/// A set of attributes, which an expression names with an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
  Request,
  Response,
  Connection,
  Upstream,
  Source,
  Destination,
  FilterState,
  Xds,
  UpstreamFilterState,
}

impl Root {
  /// The set that the identifier `name` names, of those that are maps.
  pub fn named(name: &str) -> Option<Self> {
    Some(match name {
      "request" => Self::Request,
      "response" => Self::Response,
      "connection" => Self::Connection,
      "upstream" => Self::Upstream,
      "source" => Self::Source,
      "destination" => Self::Destination,
      "filter_state" => Self::FilterState,
      "xds" => Self::Xds,
      "upstream_filter_state" => Self::UpstreamFilterState,
      _ => return None,
    })
  }

  /// Whether `key` is an attribute of the set that Envoy has and HCM v2 has not. An expression
  /// that names one is refused, rather than left never to be true where Envoy's may be.
  pub fn lacks(self, key: &str) -> bool {
    match self {
      // Whether the peer's certificate was validated is not known here. The termination details
      // and transport failure reason are of the connection's own stream info, never of a
      // stream's: they are not there, as for any key Envoy does not have.
      Self::Connection => key == "peer_certificate_valid",
      Self::Upstream => matches!(
        key,
        "tls_version"
          | "subject_local_certificate"
          | "subject_peer_certificate"
          | "uri_san_local_certificate"
          | "uri_san_peer_certificate"
          | "dns_san_local_certificate"
          | "dns_san_peer_certificate"
          | "sha256_peer_certificate_digest"
          | "peer_certificate"
          | "locality"
          | "num_endpoints"
          | "server_name"
      ),
      Self::Xds => matches!(
        key,
        "node"
          | "cluster_metadata"
          | "upstream_host_metadata"
          | "upstream_host_locality_metadata"
          | "listener_metadata"
      ),
      _ => false,
    }
  }
}

/// `HeaderMap::byteSize`: the lengths of the names and the values.
fn byte_size(headers: Option<&HeaderMap>) -> i64 {
  headers.map_or(0, |h| {
    h.iter().map(|(k, v)| (k.len() + v.len()) as i64).sum()
  })
}

fn header<'a>(headers: Option<&'a HeaderMap>, name: &[u8]) -> Option<Value<'a>> {
  headers?.get(name).map(Value::text)
}

fn duration<'a>(from: u64, to: u64) -> Value<'a> {
  Value::Duration(i128::from(to) - i128::from(from))
}

/// `absl::SimpleAtoi` for an `int64_t`: a decimal number, which may have a sign and blanks
/// around it.
pub fn simple_atoi(text: &str) -> Option<i64> {
  let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
  let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
  if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  text.parse().ok()
}

fn address<'a>(a: Option<SocketAddr>) -> Option<Value<'a>> {
  a.map(|a| Value::String(Cow::Owned(a.to_string())))
}

fn port<'a>(a: Option<SocketAddr>) -> Option<Value<'a>> {
  a.map(|a| Value::Int(i64::from(a.port())))
}

fn first<'a>(list: &'a [String]) -> Option<Value<'a>> {
  list.first().map(|s| Value::str(s))
}

fn non_empty(s: &str) -> Option<Value<'_>> {
  (!s.is_empty()).then(|| Value::str(s))
}

impl<'a> Attributes<'a> for Context<'a> {
  fn metadata(&self) -> Option<&'a Metadata> {
    self.info.dynamic_metadata
  }

  fn has(&self, root: Root) -> bool {
    // The upstream's filter state comes with the upstream request. Its objects are not kept
    // here, so it is a map without entries.
    root != Root::UpstreamFilterState || self.info.upstream_info
  }

  fn attribute(&self, root: Root, key: &str) -> Option<Value<'a>> {
    let info = self.info;
    match root {
      Root::Request => {
        let headers = self.request_headers;
        let path = || headers.map(|h| h.get(b":path").unwrap_or_default());
        match key {
          "headers" => Some(Value::Map(Map::Headers(headers, true))),
          "headers_bytes" => Some(Value::Int(byte_size(headers))),
          "time" => Some(Value::Timestamp(i128::from(info.start_ms) * 1_000_000)),
          "size" => match headers.and_then(|h| h.get(b"content-length")) {
            // A length that is no number is no size.
            Some(length) => std::str::from_utf8(length)
              .ok()
              .and_then(simple_atoi)
              .map(Value::Int),
            None => Some(Value::Int(info.bytes_received as i64)),
          },
          "total_size" => Some(Value::Int(info.bytes_received as i64 + byte_size(headers))),
          "duration" => info.timing.end.map(|end| duration(info.timing.start, end)),
          "protocol" => (!info.no_protocol).then(|| Value::str(info.protocol())),
          "path" => header(headers, b":path"),
          "url_path" => path().map(|p| {
            let end = p.iter().position(|b| *b == b'?').unwrap_or(p.len());
            Value::text(&p[.. end])
          }),
          "host" => header(headers, b":authority"),
          "scheme" => header(headers, b":scheme"),
          "method" => header(headers, b":method"),
          "referer" => header(headers, b"referer"),
          "id" => header(headers, b"x-request-id"),
          "useragent" => header(headers, b"user-agent"),
          "query" => path().map(|p| match p.iter().position(|b| *b == b'?') {
            None => Value::str(""),
            Some(at) => {
              let query = &p[at + 1 ..];
              let end = query.iter().position(|b| *b == b'#').unwrap_or(query.len());
              Value::text(&query[.. end])
            },
          }),
          _ => None,
        }
      },
      Root::Response => {
        let (headers, trailers) = (self.response_headers, self.response_trailers);
        match key {
          "code" => info.response_code.map(|c| Value::Int(i64::from(c))),
          "size" => Some(Value::Int(info.bytes_sent as i64)),
          "headers" => Some(Value::Map(Map::Headers(headers, false))),
          "headers_bytes" => Some(Value::Int(byte_size(headers))),
          "trailers" => Some(Value::Map(Map::Headers(trailers, false))),
          // `legacyResponseFlags`: a bit for each of the core flags, in their order.
          "flags" => Some(Value::Int(info.response_flags.map_or(0, |flags| {
            flags.iter().fold(0, |bits, flag| bits | 1i64 << flag as u8)
          }))),
          "grpc_status" => {
            crate::access_log::filter::grpc_status(self).map(|s| Value::Int(i64::from(s)))
          },
          "total_size" => Some(Value::Int(
            info.bytes_sent as i64 + byte_size(headers) + byte_size(trailers),
          )),
          "code_details" => info.response_code_details.map(Value::str),
          "backend_latency" => {
            let timing = info.timing;
            let (sent, received) = (timing.first_upstream_tx?, timing.last_upstream_rx?);
            Some(duration(sent, received))
          },
          _ => None,
        }
      },
      Root::Connection => {
        let tls = info.certificates;
        match key {
          "mtls" => Some(Value::Bool(tls.is_some_and(|c| !c.peer_digest.is_empty()))),
          "requested_server_name" => Some(Value::str(info.requested_server_name)),
          "id" => Some(Value::Uint(info.connection_id)),
          "tls_version" => tls.map(|c| Value::str(&c.tls_version)),
          "subject_local_certificate" => tls.map(|c| Value::str(&c.local_subject)),
          "subject_peer_certificate" => tls.map(|c| Value::str(&c.peer_subject)),
          "uri_san_local_certificate" => first(&tls?.local_uri_sans),
          "uri_san_peer_certificate" => first(&tls?.peer_uri_sans),
          "dns_san_peer_certificate" => first(&tls?.peer_dns_sans),
          "dns_san_local_certificate" => non_empty(&tls?.local_dns_san),
          "sha256_peer_certificate_digest" => non_empty(&tls?.peer_digest),
          "peer_certificate" => non_empty(&tls?.peer_certificate),
          _ => None,
        }
      },
      Root::Upstream => {
        if key == "request_attempt_count" {
          return Some(Value::Uint(u64::from(info.attempt_count.unwrap_or(0))));
        }
        if !info.upstream_info {
          return None;
        }
        let host = info.upstream_host;
        match key {
          "address" => host.map(|h| Value::str(h.address())),
          "port" => port(host?.socket_address()),
          "local_address" => address(info.upstream_local),
          "transport_failure_reason" => Some(Value::str(
            info.upstream_transport_failure_reason.unwrap_or_default(),
          )),
          "cx_pool_ready_duration" => info
            .timing
            .connection_pool_callback_latency
            .map(|ns| Value::Duration(i128::from(ns))),
          _ => None,
        }
      },
      Root::Source | Root::Destination => {
        let peer = if root == Root::Source {
          info.remote
        } else {
          info.local
        };
        match key {
          "address" => address(peer),
          "port" => port(peer),
          _ => None,
        }
      },
      Root::FilterState => {
        let state = info.filter_state?;
        match state.get(key) {
          Some(object) => object.serialized().map(|b| Value::Bytes(Cow::Borrowed(b))),
          None => state.serialized(key).map(|b| Value::Bytes(Cow::Owned(b))),
        }
      },
      Root::Xds => match key {
        "cluster_name" => info.cluster.map(Value::str),
        "route_name" => info.route_name.map(Value::str),
        "virtual_host_name" => info.virtual_host_name.map(Value::str),
        "route_metadata" => info.route_metadata.map(Value::Metadata),
        "virtual_host_metadata" => info.virtual_host_metadata.map(Value::Metadata),
        "filter_chain_name" => Some(Value::str(info.filter_chain_name)),
        "listener_direction" => info.listener_direction.map(Value::Int),
        _ => None,
      },
      Root::UpstreamFilterState => None,
    }
  }
}
