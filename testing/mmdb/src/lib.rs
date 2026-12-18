//! Writes small MaxMind DB files, in the format libmaxminddb reads, for the tests of the geoip
//! filter: a search tree of 24, 28 or 32-bit records, a data section in which a string that
//! repeats is a pointer to its first, and the metadata.

use std::collections::HashMap;
use std::net::IpAddr;

/// A value of the data section.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
  String(String),
  Double(f64),
  Bytes(Vec<u8>),
  U16(u16),
  U32(u32),
  Map(Vec<(String, Value)>),
  I32(i32),
  U64(u64),
  Array(Vec<Value>),
  Bool(bool),
  Float(f32),
}

impl Value {
  /// A map of `pairs`.
  pub fn map<const N: usize>(pairs: [(&str, Value); N]) -> Self {
    Self::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
  }

  pub fn string(s: &str) -> Self {
    Self::String(s.to_string())
  }
}

/// A child of a node of the search tree.
#[derive(Clone, Copy, PartialEq)]
enum Record {
  Empty,
  Node(usize),
  Data(usize),
}

/// A database being written.
pub struct Writer {
  ip_version: u16,
  record_size: u16,
  database_type: String,
  build_epoch: u64,
  nodes: Vec<[Record; 2]>,
  data: Vec<Value>,
}

impl Writer {
  /// An empty database of `ip_version` 4 or 6.
  pub fn new(ip_version: u16, database_type: &str, build_epoch: u64) -> Self {
    Self {
      ip_version,
      record_size: 24,
      database_type: database_type.to_string(),
      build_epoch,
      nodes: vec![[Record::Empty; 2]],
      data: Vec::new(),
    }
  }

  /// Makes the search tree's records `record_size` bits: 24, 28 or 32.
  pub fn record_size(&mut self, record_size: u16) -> &mut Self {
    assert!([24, 28, 32].contains(&record_size));
    self.record_size = record_size;
    self
  }

  /// Maps the network `address/prefix` to `value`. An IPv4 network of an IPv6 database is under
  /// `::/96`, where libmaxminddb looks IPv4 addresses up.
  pub fn insert(&mut self, address: IpAddr, prefix: u32, value: Value) -> &mut Self {
    let (bits, prefix) = match (address, self.ip_version) {
      (IpAddr::V4(a), 4) => (u128::from(u32::from(a)) << 96, prefix),
      (IpAddr::V4(a), _) => (u128::from(u32::from(a)), prefix + 96),
      (IpAddr::V6(a), _) => (u128::from(a), prefix),
    };
    let width = if self.ip_version == 4 { 32 } else { 128 };
    let bits = if self.ip_version == 4 {
      bits >> 96
    } else {
      bits
    };
    let bit = |i: u32| ((bits >> (width - 1 - i)) & 1) as usize;
    self.data.push(value);
    let data = Record::Data(self.data.len() - 1);
    let mut node = 0;
    for i in 0 .. prefix {
      let side = bit(i);
      if i + 1 == prefix {
        self.nodes[node][side] = data;
        break;
      }
      node = match self.nodes[node][side] {
        Record::Node(next) => next,
        // A network inside a shorter one: the rest of the shorter one keeps its value.
        inherited => {
          self.nodes.push([inherited; 2]);
          let next = self.nodes.len() - 1;
          self.nodes[node][side] = Record::Node(next);
          next
        },
      };
    }
    self
  }

  /// The database's bytes.
  pub fn build(&self) -> Vec<u8> {
    let node_count = self.nodes.len();
    let mut data = Vec::new();
    let mut strings = HashMap::new();
    let offsets: Vec<usize> = self
      .data
      .iter()
      .map(|v| {
        let offset = data.len();
        encode(v, &mut data, Some(&mut strings));
        offset
      })
      .collect();
    let record = |r: Record| match r {
      Record::Empty => node_count,
      Record::Node(n) => n,
      Record::Data(d) => node_count + 16 + offsets[d],
    };
    let mut out = Vec::new();
    for [left, right] in &self.nodes {
      let (left, right) = (record(*left) as u64, record(*right) as u64);
      assert!(
        left.max(right) < 1 << self.record_size,
        "too big for the records"
      );
      match self.record_size {
        24 => {
          out.extend_from_slice(&left.to_be_bytes()[5 ..]);
          out.extend_from_slice(&right.to_be_bytes()[5 ..]);
        },
        28 => {
          out.extend_from_slice(&left.to_be_bytes()[5 ..]);
          out.push((((left >> 24) as u8) << 4) | (right >> 24) as u8);
          out.extend_from_slice(&right.to_be_bytes()[5 ..]);
        },
        _ => {
          out.extend_from_slice(&left.to_be_bytes()[4 ..]);
          out.extend_from_slice(&right.to_be_bytes()[4 ..]);
        },
      }
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    encode(
      &Value::map([
        ("binary_format_major_version", Value::U16(2)),
        ("binary_format_minor_version", Value::U16(0)),
        ("build_epoch", Value::U64(self.build_epoch)),
        ("database_type", Value::String(self.database_type.clone())),
        (
          "description",
          Value::map([("en", Value::string("A database of the tests"))]),
        ),
        ("ip_version", Value::U16(self.ip_version)),
        ("languages", Value::Array(vec![Value::string("en")])),
        ("node_count", Value::U32(node_count as u32)),
        ("record_size", Value::U16(self.record_size)),
      ]),
      &mut out,
      None,
    );
    out
  }
}

/// The control byte of a value of `kind` and `size`, and the bytes that extend them.
fn control(kind: u8, size: usize, out: &mut Vec<u8>) {
  let (bits, extra): (u8, Vec<u8>) = match size {
    0 ..= 28 => (size as u8, vec![]),
    29 ..= 284 => (29, vec![(size - 29) as u8]),
    285 ..= 65820 => (30, ((size - 285) as u16).to_be_bytes().to_vec()),
    _ => (31, ((size - 65821) as u32).to_be_bytes()[1 ..].to_vec()),
  };
  if kind < 8 {
    out.push((kind << 5) | bits);
  } else {
    out.push(bits);
    out.push(kind - 7);
  }
  out.extend_from_slice(&extra);
}

/// The big-endian bytes of `value` without its leading zeros.
fn minimal(value: &[u8]) -> &[u8] {
  let zeros = value.iter().take_while(|b| **b == 0).count();
  &value[zeros ..]
}

/// A pointer to `offset` of the data section.
fn pointer(offset: usize, out: &mut Vec<u8>) {
  let bytes = (offset as u32).to_be_bytes();
  match offset {
    0 ..= 2047 => out.extend_from_slice(&[0x20 | bytes[2], bytes[3]]),
    2048 ..= 526_335 => {
      let o = ((offset - 2048) as u32).to_be_bytes();
      out.extend_from_slice(&[0x28 | o[1], o[2], o[3]]);
    },
    526_336 ..= 134_744_063 => {
      let o = ((offset - 526_336) as u32).to_be_bytes();
      out.extend_from_slice(&[0x30 | o[0], o[1], o[2], o[3]]);
    },
    _ => out.extend_from_slice(&[0x38, bytes[0], bytes[1], bytes[2], bytes[3]]),
  }
}

/// Encodes `value`, with a string that `strings` has a pointer to where it first is.
fn encode(value: &Value, out: &mut Vec<u8>, mut strings: Option<&mut HashMap<String, usize>>) {
  match value {
    Value::String(s) => {
      if let Some(strings) = strings {
        if let Some(offset) = strings.get(s) {
          pointer(*offset, out);
          return;
        }
        strings.insert(s.clone(), out.len());
      }
      control(2, s.len(), out);
      out.extend_from_slice(s.as_bytes());
    },
    Value::Double(d) => {
      control(3, 8, out);
      out.extend_from_slice(&d.to_be_bytes());
    },
    Value::Bytes(b) => {
      control(4, b.len(), out);
      out.extend_from_slice(b);
    },
    Value::U16(n) => {
      let bytes = n.to_be_bytes();
      control(5, minimal(&bytes).len(), out);
      out.extend_from_slice(minimal(&bytes));
    },
    Value::U32(n) => {
      let bytes = n.to_be_bytes();
      control(6, minimal(&bytes).len(), out);
      out.extend_from_slice(minimal(&bytes));
    },
    Value::Map(pairs) => {
      control(7, pairs.len(), out);
      for (k, v) in pairs {
        encode(&Value::String(k.clone()), out, strings.as_deref_mut());
        encode(v, out, strings.as_deref_mut());
      }
    },
    Value::I32(n) => {
      control(8, 4, out);
      out.extend_from_slice(&n.to_be_bytes());
    },
    Value::U64(n) => {
      let bytes = n.to_be_bytes();
      control(9, minimal(&bytes).len(), out);
      out.extend_from_slice(minimal(&bytes));
    },
    Value::Array(values) => {
      control(11, values.len(), out);
      for v in values {
        encode(v, out, strings.as_deref_mut());
      }
    },
    Value::Bool(b) => control(14, usize::from(*b), out),
    Value::Float(f) => {
      control(15, 4, out);
      out.extend_from_slice(&f.to_be_bytes());
    },
  }
}

/// A city database as `GeoLite2-City` has its records, of the networks `81.2.69.0/24`, in London,
/// and `2001:218::/32`, in Tokyo, with 24-bit records.
pub fn city(ip_version: u16) -> Vec<u8> {
  city_with_records(ip_version, 24)
}

/// [`city`] with records of `record_size` bits.
pub fn city_with_records(ip_version: u16, record_size: u16) -> Vec<u8> {
  let record = |country: &str, city: &str, subdivision: &str, latitude: f64, longitude: f64| {
    Value::map([
      (
        "city",
        Value::map([
          ("geoname_id", Value::U32(2643743)),
          ("names", Value::map([("en", Value::string(city))])),
        ]),
      ),
      (
        "continent",
        Value::map([("geoname_id", Value::U32(6255148))]),
      ),
      (
        "country",
        Value::map([
          ("geoname_id", Value::U32(2635167)),
          ("iso_code", Value::string(country)),
          (
            "names",
            Value::map([("en", Value::string("United Kingdom"))]),
          ),
        ]),
      ),
      (
        "location",
        Value::map([
          ("latitude", Value::Double(latitude)),
          ("longitude", Value::Double(longitude)),
          ("metro_code", Value::U16(0)),
          ("time_zone", Value::string("Europe/London")),
        ]),
      ),
      ("postal", Value::map([("code", Value::string("E1"))])),
      (
        "subdivisions",
        Value::Array(vec![
          Value::map([
            ("geoname_id", Value::U32(6269131)),
            ("iso_code", Value::string(subdivision)),
            ("names", Value::map([("en", Value::string("England"))])),
          ]),
          Value::map([("geoname_id", Value::U32(2648110))]),
        ]),
      ),
    ])
  };
  let mut w = Writer::new(ip_version, "GeoLite2-City", 1_700_000_000);
  w.record_size(record_size);
  w.insert(
    "81.2.69.0".parse().unwrap(),
    24,
    record("GB", "London", "ENG", 51.5142, -0.0931),
  );
  if ip_version == 6 {
    w.insert(
      "2001:218::".parse().unwrap(),
      32,
      record("JP", "Tokyo", "13", 35.68536, 139.753_09),
    );
  }
  w.build()
}

/// An anonymous IP database, as `GeoIP2-Anonymous-IP` has its records, of `1.2.0.0/16`, which is
/// a VPN and a hosting provider, and `71.160.223.0/24`, which is a public proxy.
pub fn anonymous(ip_version: u16) -> Vec<u8> {
  let mut w = Writer::new(ip_version, "GeoIP2-Anonymous-IP", 1_700_000_001);
  w.insert(
    "1.2.0.0".parse().unwrap(),
    16,
    Value::map([
      ("is_anonymous", Value::Bool(true)),
      ("is_anonymous_vpn", Value::Bool(true)),
      ("is_hosting_provider", Value::Bool(true)),
    ]),
  );
  w.insert(
    "71.160.223.0".parse().unwrap(),
    24,
    Value::map([
      ("is_anonymous", Value::Bool(true)),
      ("is_public_proxy", Value::Bool(true)),
      ("is_tor_exit_node", Value::Bool(false)),
    ]),
  );
  w.build()
}

/// An ISP database, as `GeoIP2-ISP` has its records, of `1.128.0.0/11`, and `17.0.0.0/8`, which
/// is iCloud Private Relay's.
pub fn isp(ip_version: u16) -> Vec<u8> {
  let mut w = Writer::new(ip_version, "GeoIP2-ISP", 1_700_000_002);
  w.insert(
    "1.128.0.0".parse().unwrap(),
    11,
    Value::map([
      ("autonomous_system_number", Value::U32(1221)),
      (
        "autonomous_system_organization",
        Value::string("Telstra Pty Ltd"),
      ),
      ("isp", Value::string("Telstra Internet")),
      ("organization", Value::string("Telstra Internet")),
    ]),
  );
  w.insert(
    "17.0.0.0".parse().unwrap(),
    8,
    Value::map([
      ("autonomous_system_number", Value::U32(714)),
      ("isp", Value::string("iCloud Private Relay")),
    ]),
  );
  w.build()
}

/// An ASN database, as `GeoLite2-ASN` has its records, of `1.128.0.0/11`.
pub fn asn(ip_version: u16) -> Vec<u8> {
  let mut w = Writer::new(ip_version, "GeoLite2-ASN", 1_700_000_003);
  w.insert(
    "1.128.0.0".parse().unwrap(),
    11,
    Value::map([
      ("autonomous_system_number", Value::U32(1221)),
      (
        "autonomous_system_organization",
        Value::string("Telstra Pty Ltd"),
      ),
    ]),
  );
  w.build()
}

/// A country database, as `GeoLite2-Country` has its records, of `81.2.69.0/24`.
pub fn country(ip_version: u16) -> Vec<u8> {
  let mut w = Writer::new(ip_version, "GeoLite2-Country", 1_700_000_004);
  w.insert(
    "81.2.69.0".parse().unwrap(),
    24,
    Value::map([
      (
        "continent",
        Value::map([("geoname_id", Value::U32(6255148))]),
      ),
      (
        "country",
        Value::map([
          ("geoname_id", Value::U32(2635167)),
          ("iso_code", Value::string("GB")),
          (
            "names",
            Value::map([("en", Value::string("United Kingdom"))]),
          ),
        ]),
      ),
    ]),
  );
  w.build()
}
