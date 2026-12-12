//! PROXY protocol headers, as Envoy's TCP upstream starts a `CONNECT` tunnel with them.

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
  V1,
  V2,
}

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// `generateProxyProtoHeader`: the header naming `source`, the downstream connection's peer, and
/// `destination`, its local address. The source's address family names both.
pub fn header(version: Version, source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
  match version {
    Version::V1 => format!(
      "PROXY {} {} {} {} {}\r\n",
      if source.is_ipv4() { "TCP4" } else { "TCP6" },
      source.ip(),
      destination.ip(),
      source.port(),
      destination.port()
    )
    .into_bytes(),
    Version::V2 => {
      let mut out = V2_SIGNATURE.to_vec();
      // Version 2, `PROXY`; a stream over IPv4 or IPv6.
      out.push(0x21);
      let (family, source_ip, destination_ip) = match (source.ip(), destination.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (0x11, s.octets().to_vec(), d.octets().to_vec()),
        (IpAddr::V4(s), IpAddr::V6(d)) => (0x11, s.octets().to_vec(), d.octets()[12 ..].to_vec()),
        (IpAddr::V6(s), d) => (0x21, s.octets().to_vec(), v6(d).to_vec()),
      };
      out.push(family);
      let length = (source_ip.len() * 2 + 4) as u16;
      out.extend_from_slice(&length.to_be_bytes());
      out.extend_from_slice(&source_ip);
      out.extend_from_slice(&destination_ip);
      out.extend_from_slice(&source.port().to_be_bytes());
      out.extend_from_slice(&destination.port().to_be_bytes());
      out
    },
  }
}

fn v6(ip: IpAddr) -> [u8; 16] {
  match ip {
    IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
    IpAddr::V6(v6) => v6.octets(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
  }

  #[test]
  fn v1_headers_name_the_peer_first() {
    assert_eq!(
      header(Version::V1, addr("1.2.3.4:5678"), addr("10.0.0.1:443")),
      b"PROXY TCP4 1.2.3.4 10.0.0.1 5678 443\r\n"
    );
    assert_eq!(
      header(Version::V1, addr("[::1]:1"), addr("[fe80::2]:2")),
      b"PROXY TCP6 ::1 fe80::2 1 2\r\n"
    );
  }

  #[test]
  fn v2_headers_are_binary() {
    let h = header(Version::V2, addr("1.2.3.4:5678"), addr("10.0.0.1:443"));
    let mut want = V2_SIGNATURE.to_vec();
    want.extend_from_slice(&[
      0x21, 0x11, 0, 12, 1, 2, 3, 4, 10, 0, 0, 1, 0x16, 0x2e, 0x01, 0xbb,
    ]);
    assert_eq!(h, want);
    let h = header(Version::V2, addr("[::1]:1"), addr("127.0.0.1:2"));
    assert_eq!(&h[12 .. 16], &[0x21, 0x21, 0, 36]);
    assert_eq!(h.len(), 16 + 36);
    assert_eq!(
      &h[32 .. 48],
      &std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets()
    );
    assert_eq!(&h[48 ..], &[0, 1, 0, 2]);
    let h = header(Version::V2, addr("1.2.3.4:1"), addr("[::ffff:5.6.7.8]:2"));
    assert_eq!(&h[20 .. 24], &[5, 6, 7, 8]);
  }
}
