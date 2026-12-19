//! Reads MaxMind DB files as libmaxminddb does: the metadata, the search tree and the values of
//! the data section that a lookup path names. A file is read into memory whole, so that a file
//! written over in place later changes nothing.

use std::net::IpAddr;

/// `MMDB_strerror` of what failed to open a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
  FileOpen,
  InvalidMetadata,
  UnknownDatabaseFormat,
  Io,
}

impl OpenError {
  pub fn message(self) -> &'static str {
    match self {
      Self::FileOpen => "Error opening the specified MaxMind DB file",
      Self::InvalidMetadata => "The MaxMind DB file contains invalid metadata",
      Self::UnknownDatabaseFormat => {
        "The MaxMind DB file is in a format this library can't handle (unknown record size or \
         binary format version)"
      },
      Self::Io => "An attempt to read data from the MaxMind DB file failed",
    }
  }
}

/// What a lookup can fail with, as `MMDB_lookup_sockaddr` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
  /// An IPv6 address in a database of IPv4 networks.
  Ipv6InIpv4Database,
  /// A record of the search tree that is neither a node nor in the data section.
  CorruptSearchTree,
}

/// An open database.
pub struct Database {
  bytes: Vec<u8>,
  node_count: u32,
  record_size: u16,
  ip_version: u16,
  /// Where the data section starts.
  data_start: usize,
  /// Where the metadata marker starts, which ends the data section.
  data_end: usize,
  /// The node at which IPv4 addresses are looked up in a database of IPv6 networks: where 96
  /// zero bits lead.
  ipv4_start: u32,
  pub build_epoch: u64,
}

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// How far from the end of the file libmaxminddb looks for the metadata.
const METADATA_MAX_SIZE: usize = 128 * 1024;
/// How deep values can nest.
const MAX_DEPTH: u32 = 512;

/// A value of the data section, as `MMDB_entry_data_s` has it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value<'a> {
  String(&'a [u8]),
  Double(f64),
  Bytes(&'a [u8]),
  U16(u16),
  U32(u32),
  /// A map of `size` pairs whose first key is at `offset` of the data section.
  Map {
    size: usize,
    offset: usize,
  },
  I32(i32),
  U64(u64),
  U128(u128),
  /// An array of `size` values whose first is at `offset` of the data section.
  Array {
    size: usize,
    offset: usize,
  },
  Bool(bool),
  Float(f32),
}

impl Database {
  /// `MMDB_open` of the file at `path`.
  pub fn open(path: &str) -> Result<Self, OpenError> {
    // As `data_source::read_file`.
    if cfg!(fuzzing) {
      return Err(OpenError::FileOpen);
    }
    let bytes = std::fs::read(path).map_err(|e| match e.kind() {
      std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => OpenError::FileOpen,
      _ if std::fs::metadata(path).is_err() => OpenError::FileOpen,
      _ => OpenError::Io,
    })?;
    Self::new(bytes)
  }

  fn new(bytes: Vec<u8>) -> Result<Self, OpenError> {
    let all = &bytes[..];
    let tail_start = all.len().saturating_sub(METADATA_MAX_SIZE);
    let marker = all[tail_start ..]
      .windows(METADATA_MARKER.len())
      .rposition(|w| w == METADATA_MARKER)
      .map(|i| tail_start + i)
      .ok_or(OpenError::InvalidMetadata)?;
    let metadata_start = marker + METADATA_MARKER.len();
    let metadata = Decoder {
      section: &all[metadata_start ..],
    };
    let Ok((Value::Map { size, offset }, _)) = metadata.decode(0, 0) else {
      return Err(OpenError::InvalidMetadata);
    };
    let field = |name: &str| metadata.map_get(size, offset, name.as_bytes(), 0);
    let uint = |name: &str| match field(name) {
      Some(Value::U16(v)) => Some(u64::from(v)),
      Some(Value::U32(v)) => Some(u64::from(v)),
      Some(Value::U64(v)) => Some(v),
      _ => None,
    };
    let major = uint("binary_format_major_version").ok_or(OpenError::InvalidMetadata)?;
    if major != 2 {
      return Err(OpenError::UnknownDatabaseFormat);
    }
    let record_size = uint("record_size").ok_or(OpenError::InvalidMetadata)? as u16;
    if ![24, 28, 32].contains(&record_size) {
      return Err(OpenError::UnknownDatabaseFormat);
    }
    let node_count = uint("node_count").ok_or(OpenError::InvalidMetadata)?;
    let ip_version = uint("ip_version").ok_or(OpenError::InvalidMetadata)? as u16;
    if ![4, 6].contains(&ip_version) || node_count > u64::from(u32::MAX) {
      return Err(OpenError::InvalidMetadata);
    }
    let build_epoch = uint("build_epoch").ok_or(OpenError::InvalidMetadata)?;
    if !matches!(field("database_type"), Some(Value::String(_))) {
      return Err(OpenError::InvalidMetadata);
    }
    let tree_size = node_count as usize * usize::from(record_size) * 2 / 8;
    if tree_size + 16 > marker {
      return Err(OpenError::InvalidMetadata);
    }
    let mut db = Self {
      node_count: node_count as u32,
      record_size,
      ip_version,
      data_start: tree_size + 16,
      data_end: marker,
      ipv4_start: 0,
      build_epoch,
      bytes,
    };
    if ip_version == 6 {
      let mut node = 0;
      for _ in 0 .. 96 {
        if node >= db.node_count {
          break;
        }
        node = db.record(node, 0);
      }
      db.ipv4_start = node;
    }
    Ok(db)
  }

  /// The left (`side` 0) or right record of `node`.
  fn record(&self, node: u32, side: usize) -> u32 {
    let bytes = &self.bytes;
    let size = usize::from(self.record_size) * 2 / 8;
    let at = &bytes[node as usize * size ..][.. size];
    let be = |b: &[u8]| b.iter().fold(0u32, |acc, x| (acc << 8) | u32::from(*x));
    match (self.record_size, side) {
      (24, 0) => be(&at[.. 3]),
      (24, _) => be(&at[3 .. 6]),
      (28, 0) => (u32::from(at[3] & 0xf0) << 20) | be(&at[.. 3]),
      (28, _) => (u32::from(at[3] & 0x0f) << 24) | be(&at[4 .. 7]),
      (_, 0) => be(&at[.. 4]),
      (..) => be(&at[4 .. 8]),
    }
  }

  fn decoder(&self) -> Decoder<'_> {
    Decoder {
      section: &self.bytes[self.data_start .. self.data_end],
    }
  }

  /// `MMDB_lookup_sockaddr`: the offset in the data section of the entry of `ip`'s network, if
  /// the database has it.
  pub fn lookup(&self, ip: IpAddr) -> Result<Option<usize>, LookupError> {
    let (bits, width, mut node) = match ip {
      IpAddr::V4(a) if self.ip_version == 6 => (u128::from(u32::from(a)), 32, self.ipv4_start),
      IpAddr::V4(a) => (u128::from(u32::from(a)), 32, 0),
      IpAddr::V6(_) if self.ip_version == 4 => return Err(LookupError::Ipv6InIpv4Database),
      IpAddr::V6(a) => (u128::from(a), 128, 0),
    };
    let mut i = 0;
    while i < width && node < self.node_count {
      let bit = ((bits >> (width - 1 - i)) & 1) as usize;
      node = self.record(node, bit);
      i += 1;
    }
    if node == self.node_count {
      return Ok(None);
    }
    if node < self.node_count {
      // Every bit was used without reaching a record that is not a node.
      return Err(LookupError::CorruptSearchTree);
    }
    let offset = (node - self.node_count) as usize;
    let section = self.data_end - self.data_start;
    match offset.checked_sub(16) {
      Some(offset) if offset < section => Ok(Some(offset)),
      _ => Err(LookupError::CorruptSearchTree),
    }
  }

  /// `MMDB_get_entry_data_list` succeeds: the entry at `offset` and every value in it decode.
  pub fn entry_is_valid(&self, offset: usize) -> bool {
    self.decoder().validate(offset, 0).is_ok()
  }

  /// `MMDB_aget_value`: the value at `path` in the entry at `offset`, if it has one.
  pub fn get(&self, offset: usize, path: &[&str]) -> Option<Value<'_>> {
    let d = self.decoder();
    let (mut value, _) = d.decode(offset, 0).ok()?;
    for key in path {
      value = match value {
        Value::Map { size, offset } => d.map_get(size, offset, key.as_bytes(), 0)?,
        Value::Array { size, offset } => {
          let index: i64 = key.parse().ok()?;
          let index = if index < 0 {
            size.checked_sub(index.unsigned_abs() as usize)?
          } else {
            index as usize
          };
          if index >= size {
            return None;
          }
          let mut at = offset;
          for _ in 0 .. index {
            at = d.skip(at, 0).ok()?;
          }
          d.decode(at, 0).ok()?.0
        },
        _ => return None,
      };
    }
    Some(value)
  }
}

/// Decodes the values of a section: the data section, or the metadata.
struct Decoder<'a> {
  section: &'a [u8],
}

type Decoded<'a> = Result<(Value<'a>, usize), ()>;

impl<'a> Decoder<'a> {
  fn byte(&self, at: usize) -> Result<u8, ()> {
    self.section.get(at).copied().ok_or(())
  }

  fn slice(&self, at: usize, len: usize) -> Result<&'a [u8], ()> {
    self
      .section
      .get(at .. at.checked_add(len).ok_or(())?)
      .ok_or(())
  }

  /// The value at `at`, with a pointer followed, and where what follows it starts.
  fn decode(&self, at: usize, depth: u32) -> Decoded<'a> {
    if depth > MAX_DEPTH {
      return Err(());
    }
    let ctrl = self.byte(at)?;
    let mut next = at + 1;
    let mut kind = ctrl >> 5;
    if kind == 1 {
      // A pointer, to a value that is not one.
      let (target, next) = self.pointer(at)?;
      if self.byte(target)? >> 5 == 1 {
        return Err(());
      }
      let (value, _) = self.decode(target, depth + 1)?;
      return Ok((value, next));
    }
    if kind == 0 {
      kind = 7 + self.byte(next)?;
      next += 1;
      if kind < 8 {
        return Err(());
      }
    }
    let mut size = usize::from(ctrl & 0x1f);
    if size >= 29 {
      let n = size - 28;
      let b = self.slice(next, n)?;
      let be = b.iter().fold(0usize, |acc, x| (acc << 8) | usize::from(*x));
      size = match n {
        1 => 29 + be,
        2 => 285 + be,
        _ => 65_821 + be,
      };
      next += n;
    }
    let uint = |len: usize, max: usize| -> Result<u128, ()> {
      if len > max {
        return Err(());
      }
      Ok(
        self
          .slice(next, len)?
          .iter()
          .fold(0u128, |acc, x| (acc << 8) | u128::from(*x)),
      )
    };
    let value = match kind {
      2 => Value::String(self.slice(next, size)?),
      3 => {
        if size != 8 {
          return Err(());
        }
        Value::Double(f64::from_be_bytes(self.slice(next, 8)?.try_into().unwrap()))
      },
      4 => Value::Bytes(self.slice(next, size)?),
      5 => Value::U16(uint(size, 2)? as u16),
      6 => Value::U32(uint(size, 4)? as u32),
      7 => return Ok((Value::Map { size, offset: next }, next)),
      8 => {
        let v = uint(size, 4)? as u32;
        Value::I32(v as i32)
      },
      9 => Value::U64(uint(size, 8)? as u64),
      10 => Value::U128(uint(size, 16)?),
      11 => return Ok((Value::Array { size, offset: next }, next)),
      14 => {
        if size > 1 {
          return Err(());
        }
        return Ok((Value::Bool(size == 1), next));
      },
      15 => {
        if size != 4 {
          return Err(());
        }
        Value::Float(f32::from_be_bytes(self.slice(next, 4)?.try_into().unwrap()))
      },
      _ => return Err(()),
    };
    Ok((value, next + size))
  }

  /// Where what follows the value at `at`, with what it holds, starts.
  fn skip(&self, at: usize, depth: u32) -> Result<usize, ()> {
    if depth > MAX_DEPTH {
      return Err(());
    }
    // A pointer is skipped without what it points to.
    if self.byte(at)? >> 5 == 1 {
      return Ok(self.pointer(at)?.1);
    }
    let (value, mut next) = self.decode(at, depth)?;
    match value {
      Value::Map { size, .. } => {
        for _ in 0 .. size * 2 {
          next = self.skip(next, depth + 1)?;
        }
      },
      Value::Array { size, .. } => {
        for _ in 0 .. size {
          next = self.skip(next, depth + 1)?;
        }
      },
      _ => {},
    }
    Ok(next)
  }

  /// Decodes the value at `at` and every value in it.
  fn validate(&self, at: usize, depth: u32) -> Result<usize, ()> {
    if depth > MAX_DEPTH {
      return Err(());
    }
    if self.byte(at)? >> 5 == 1 {
      let (target, next) = self.pointer(at)?;
      if self.byte(target)? >> 5 == 1 {
        return Err(());
      }
      self.validate(target, depth + 1)?;
      return Ok(next);
    }
    let (value, mut next) = self.decode(at, depth)?;
    match value {
      Value::Map { size, .. } => {
        for _ in 0 .. size {
          let (key, _) = self.decode(next, depth + 1)?;
          if !matches!(key, Value::String(_)) {
            return Err(());
          }
          next = self.skip(next, depth + 1)?;
          next = self.validate(next, depth + 1)?;
        }
      },
      Value::Array { size, .. } => {
        for _ in 0 .. size {
          next = self.validate(next, depth + 1)?;
        }
      },
      _ => {},
    }
    Ok(next)
  }

  /// Where the pointer at `at` points, and where what follows it starts.
  fn pointer(&self, at: usize) -> Result<(usize, usize), ()> {
    let ctrl = self.byte(at)?;
    let ss = usize::from((ctrl >> 3) & 0x3);
    let vvv = usize::from(ctrl & 0x7);
    let b = self.slice(at + 1, ss + 1)?;
    let be = b.iter().fold(0usize, |acc, x| (acc << 8) | usize::from(*x));
    let target = match ss {
      0 => (vvv << 8) | be,
      1 => ((vvv << 16) | be) + 2048,
      2 => ((vvv << 24) | be) + 526_336,
      _ => be,
    };
    Ok((target, at + 1 + ss + 1))
  }

  /// The value of `key` in the map of `size` pairs at `offset`.
  fn map_get(&self, size: usize, offset: usize, key: &[u8], depth: u32) -> Option<Value<'a>> {
    let mut at = offset;
    for _ in 0 .. size {
      let (k, _) = self.decode(at, depth + 1).ok()?;
      at = self.skip(at, depth + 1).ok()?;
      if k == Value::String(key) {
        return self.decode(at, depth + 1).ok().map(|(v, _)| v);
      }
      at = self.skip(at, depth + 1).ok()?;
    }
    None
  }
}
