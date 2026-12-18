//! The backend's gRPC access log service, on its HTTP/2 port: each message of a `StreamAccessLogs`
//! stream is logged as lines of text, `als identify` with the server it names, if it does, and
//! `als entry` for each HTTP entry, with what differs from run to run masked: times are only
//! present or not, ports of the client and of Envoy's listeners and upstream connections are 0,
//! and request IDs are masked. The stream is never answered.

use crate::masked_request_id;
use envoy_types::pb::envoy::config::core::v3::{address, socket_address, Address};
use envoy_types::pb::envoy::data::accesslog::v3::{AccessLogCommon, HttpAccessLogEntry};
use envoy_types::pb::envoy::service::accesslog::v3::stream_access_logs_message::LogEntries;
use envoy_types::pb::envoy::service::accesslog::v3::StreamAccessLogsMessage;
use prost::Message;
use std::collections::BTreeMap;
use std::fmt::Write;

pub(crate) const STREAM_ACCESS_LOGS: &str =
  "/envoy.service.accesslog.v3.AccessLogService/StreamAccessLogs";

/// The messages of a stream, as they come.
#[derive(Default)]
pub(crate) struct Stream {
  buf: Vec<u8>,
}

impl Stream {
  /// The lines of the messages that `data` completes.
  pub(crate) fn feed(&mut self, data: &[u8]) -> Vec<String> {
    self.buf.extend_from_slice(data);
    let mut lines = Vec::new();
    while self.buf.len() >= 5 {
      let len = u32::from_be_bytes(self.buf[1 .. 5].try_into().unwrap()) as usize;
      if self.buf.len() < 5 + len {
        break;
      }
      let message: Vec<u8> = self.buf.drain(.. 5 + len).skip(5).collect();
      lines.extend(describe(&message));
    }
    lines
  }
}

fn describe(message: &[u8]) -> Vec<String> {
  let Ok(m) = StreamAccessLogsMessage::decode(message) else {
    return vec!["als message that does not decode".to_string()];
  };
  let mut lines = Vec::new();
  if let Some(id) = &m.identifier {
    let node = id.node.clone().unwrap_or_default();
    lines.push(format!(
      "als identify node={} cluster={} agent={} locality={:?} log={}",
      node.id,
      node.cluster,
      node.user_agent_name,
      node.locality.map(|l| l.zone),
      id.log_name
    ));
  }
  match m.log_entries {
    Some(LogEntries::HttpLogs(h)) => lines.extend(h.log_entry.iter().map(entry)),
    Some(LogEntries::TcpLogs(t)) => lines.extend(t.log_entry.iter().map(|e| {
      let p = e.connection_properties.unwrap_or_default();
      format!(
        "als entry tcp received={} sent={}{}",
        p.received_bytes,
        p.sent_bytes,
        common(&e.common_properties.clone().unwrap_or_default())
      )
    })),
    Some(_) => lines.push("als other entries".to_string()),
    None => lines.push("als message without entries".to_string()),
  }
  lines
}

/// An address, with its port masked unless `port`.
fn addr(a: &Option<Address>, port: bool) -> String {
  match a.as_ref().and_then(|a| a.address.as_ref()) {
    Some(address::Address::SocketAddress(s)) => {
      let p = match s.port_specifier {
        Some(socket_address::PortSpecifier::PortValue(p)) if port => p,
        _ => 0,
      };
      format!("{}:{p}", s.address)
    },
    Some(other) => format!("{other:?}"),
    None => "-".to_string(),
  }
}

fn sorted<V: std::fmt::Debug>(m: &std::collections::HashMap<String, V>) -> String {
  format!("{:?}", m.iter().collect::<BTreeMap<_, _>>())
}

fn entry(e: &HttpAccessLogEntry) -> String {
  let mut out = format!("als entry protocol={}", e.protocol_version);
  let r = e.request.clone().unwrap_or_default();
  let _ = write!(
    out,
    " | {} {} {}://{}{} ua={:?} referer={:?} xff={:?} id={} original={:?} header_bytes={} body={} \
     headers={}",
    r.request_method,
    r.scheme,
    r.scheme,
    r.authority,
    r.path,
    r.user_agent,
    r.referer,
    r.forwarded_for,
    masked_request_id(&r.request_id),
    r.original_path,
    r.request_headers_bytes,
    r.request_body_bytes,
    sorted(&r.request_headers),
  );
  let p = e.response.clone().unwrap_or_default();
  let _ = write!(
    out,
    " | {:?} {} body={} headers={} trailers={}",
    p.response_code.map(|c| c.value),
    p.response_code_details,
    p.response_body_bytes,
    sorted(&p.response_headers),
    sorted(&p.response_trailers),
  );
  out.push_str(&common(&e.common_properties.clone().unwrap_or_default()));
  out
}

fn common(c: &AccessLogCommon) -> String {
  let times = [
    ("start", c.start_time.is_some()),
    ("duration", c.duration.is_some()),
    ("last_rx", c.time_to_last_rx_byte.is_some()),
    ("first_up_tx", c.time_to_first_upstream_tx_byte.is_some()),
    ("last_up_tx", c.time_to_last_upstream_tx_byte.is_some()),
    ("first_up_rx", c.time_to_first_upstream_rx_byte.is_some()),
    ("last_up_rx", c.time_to_last_upstream_rx_byte.is_some()),
    ("first_tx", c.time_to_first_downstream_tx_byte.is_some()),
    ("last_tx", c.time_to_last_downstream_tx_byte.is_some()),
  ]
  .iter()
  .filter(|(_, present)| *present)
  .map(|(n, _)| *n)
  .collect::<Vec<_>>()
  .join(",");
  let metadata = c
    .metadata
    .as_ref()
    .map(|m| {
      m.filter_metadata
        .iter()
        .map(|(ns, s)| (ns.clone(), s.fields.keys().cloned().collect::<Vec<_>>()))
        .map(|(ns, mut keys)| {
          keys.sort();
          (ns, keys)
        })
        .collect::<BTreeMap<_, _>>()
    })
    .unwrap_or_default();
  let tls = c.tls_properties.as_ref().map(|t| {
    let sans = |p: &Option<_>| {
      let p: &Option<
        envoy_types::pb::envoy::data::accesslog::v3::tls_properties::CertificateProperties,
      > = p;
      p.as_ref().map(|p| {
        (
          p.subject.clone(),
          p.issuer.clone(),
          p.subject_alt_name.len(),
        )
      })
    };
    format!(
      "sni={:?} version={} local={:?} peer={:?}",
      t.tls_sni_hostname,
      t.tls_version,
      sans(&t.local_certificate_properties),
      sans(&t.peer_certificate_properties)
    )
  });
  format!(
    " | remote={} direct={} local={} upstream={} upstream_local={} cluster={:?} route={:?} \
     attempts={} flags={:?} failure={:?} tls={tls:?} times={times} metadata={metadata:?} \
     filter_state={:?} tags={} type={} stream_id={}",
    addr(&c.downstream_remote_address, false),
    addr(&c.downstream_direct_remote_address, false),
    addr(&c.downstream_local_address, false),
    addr(&c.upstream_remote_address, true),
    addr(&c.upstream_local_address, false),
    c.upstream_cluster,
    c.route_name,
    c.upstream_request_attempt_count,
    c.response_flags,
    c.upstream_transport_failure_reason,
    c.filter_state_objects
      .iter()
      .map(|(k, v)| (k.clone(), v.type_url.clone(), v.value.clone()))
      .collect::<std::collections::BTreeSet<_>>(),
    sorted(&c.custom_tags),
    c.access_log_type,
    masked_request_id(&c.stream_id),
  )
}
