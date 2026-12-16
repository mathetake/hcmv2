//! HPACK (RFC 7541), the header compression of HTTP/2: a decoder of what the peer sends and an
//! encoder of what goes to it, each with its dynamic table.

use bytes::BufMut;
use std::collections::VecDeque;

/// A header block the decoder cannot read, which is a `COMPRESSION_ERROR` of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpackError;

/// The static table (Appendix A); index `i` is entry `i + 1`.
const STATIC: [(&[u8], &[u8]); 61] = [
  (b":authority", b""),
  (b":method", b"GET"),
  (b":method", b"POST"),
  (b":path", b"/"),
  (b":path", b"/index.html"),
  (b":scheme", b"http"),
  (b":scheme", b"https"),
  (b":status", b"200"),
  (b":status", b"204"),
  (b":status", b"206"),
  (b":status", b"304"),
  (b":status", b"400"),
  (b":status", b"404"),
  (b":status", b"500"),
  (b"accept-charset", b""),
  (b"accept-encoding", b"gzip, deflate"),
  (b"accept-language", b""),
  (b"accept-ranges", b""),
  (b"accept", b""),
  (b"access-control-allow-origin", b""),
  (b"age", b""),
  (b"allow", b""),
  (b"authorization", b""),
  (b"cache-control", b""),
  (b"content-disposition", b""),
  (b"content-encoding", b""),
  (b"content-language", b""),
  (b"content-length", b""),
  (b"content-location", b""),
  (b"content-range", b""),
  (b"content-type", b""),
  (b"cookie", b""),
  (b"date", b""),
  (b"etag", b""),
  (b"expect", b""),
  (b"expires", b""),
  (b"from", b""),
  (b"host", b""),
  (b"if-match", b""),
  (b"if-modified-since", b""),
  (b"if-none-match", b""),
  (b"if-range", b""),
  (b"if-unmodified-since", b""),
  (b"last-modified", b""),
  (b"link", b""),
  (b"location", b""),
  (b"max-forwards", b""),
  (b"proxy-authenticate", b""),
  (b"proxy-authorization", b""),
  (b"range", b""),
  (b"referer", b""),
  (b"refresh", b""),
  (b"retry-after", b""),
  (b"server", b""),
  (b"set-cookie", b""),
  (b"strict-transport-security", b""),
  (b"transfer-encoding", b""),
  (b"user-agent", b""),
  (b"vary", b""),
  (b"via", b""),
  (b"www-authenticate", b""),
];

/// The index of the static entry of `name` and `value`, if there is one.
fn static_entry(name: &[u8], value: &[u8]) -> Option<usize> {
  Some(match (name, value) {
    (b":method", b"GET") => 2,
    (b":method", b"POST") => 3,
    (b":path", b"/") => 4,
    (b":path", b"/index.html") => 5,
    (b":scheme", b"http") => 6,
    (b":scheme", b"https") => 7,
    (b":status", b"200") => 8,
    (b":status", b"204") => 9,
    (b":status", b"206") => 10,
    (b":status", b"304") => 11,
    (b":status", b"400") => 12,
    (b":status", b"404") => 13,
    (b":status", b"500") => 14,
    (b"accept-encoding", b"gzip, deflate") => 16,
    _ => return None,
  })
}

/// The index of the first static entry named `name`, if there is one.
fn static_name(name: &[u8]) -> Option<usize> {
  if name.first() == Some(&b':') {
    return Some(match name {
      b":authority" => 1,
      b":method" => 2,
      b":path" => 4,
      b":scheme" => 6,
      b":status" => 8,
      _ => return None,
    });
  }
  STATIC[14 ..]
    .iter()
    .position(|(n, _)| *n == name)
    .map(|i| i + 15)
}

/// An entry of a dynamic table: its name and value in one allocation.
struct Entry {
  bytes: Box<[u8]>,
  name_len: usize,
}

impl Entry {
  fn new(name: &[u8], value: &[u8]) -> Self {
    let mut bytes = Vec::with_capacity(name.len() + value.len());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(value);
    Self {
      bytes: bytes.into_boxed_slice(),
      name_len: name.len(),
    }
  }

  fn name(&self) -> &[u8] {
    &self.bytes[.. self.name_len]
  }

  fn value(&self) -> &[u8] {
    &self.bytes[self.name_len ..]
  }

  /// What the entry counts toward the table's size (Section 4.1).
  fn size(&self) -> usize {
    self.bytes.len() + 32
  }
}

/// A dynamic table, newest entry first.
struct Table {
  entries: VecDeque<Entry>,
  size: usize,
  max: usize,
}

impl Table {
  fn new(max: usize) -> Self {
    Self {
      entries: VecDeque::new(),
      size: 0,
      max,
    }
  }

  fn insert(&mut self, entry: Entry) {
    let size = entry.size();
    if size > self.max {
      self.entries.clear();
      self.size = 0;
      return;
    }
    while self.size + size > self.max {
      self.evict();
    }
    self.size += size;
    self.entries.push_front(entry);
  }

  fn resize(&mut self, max: usize) {
    self.max = max;
    while self.size > self.max {
      self.evict();
    }
  }

  fn evict(&mut self) {
    if let Some(e) = self.entries.pop_back() {
      self.size -= e.size();
    }
  }

  /// The name and value at `index` of the whole address space: the static table, then this one.
  fn get(&self, index: usize) -> Result<(&[u8], &[u8]), HpackError> {
    match index {
      0 => Err(HpackError),
      1 ..= 61 => Ok(STATIC[index - 1]),
      _ => self
        .entries
        .get(index - 62)
        .map(|e| (e.name(), e.value()))
        .ok_or(HpackError),
    }
  }
}

/// Reads an integer with an `n`-bit prefix (Section 5.1) at `*at`, moving past it.
fn read_int(block: &[u8], at: &mut usize, n: u32) -> Result<usize, HpackError> {
  let mask = (1usize << n) - 1;
  let first = *block.get(*at).ok_or(HpackError)? as usize & mask;
  *at += 1;
  if first < mask {
    return Ok(first);
  }
  let mut value = mask;
  let mut shift = 0;
  loop {
    let b = *block.get(*at).ok_or(HpackError)?;
    *at += 1;
    // Nothing this codec reads comes near 2^28; more is a peer trying to overflow.
    if shift > 21 {
      return Err(HpackError);
    }
    value += usize::from(b & 0x7f) << shift;
    shift += 7;
    if b & 0x80 == 0 {
      return Ok(value);
    }
  }
}

/// Reads a string literal (Section 5.2) at `*at`, moving past it: in place, or decoded into
/// `scratch` if it is Huffman coded.
fn read_string<'a>(
  block: &'a [u8],
  at: &mut usize,
  scratch: &'a mut Vec<u8>,
) -> Result<&'a [u8], HpackError> {
  let huffman = block.get(*at).ok_or(HpackError)? & 0x80 != 0;
  let len = read_int(block, at, 7)?;
  let raw = block.get(*at .. *at + len).ok_or(HpackError)?;
  *at += len;
  if !huffman {
    return Ok(raw);
  }
  scratch.clear();
  huffman_decode(raw, scratch)?;
  Ok(scratch)
}

fn write_int(out: &mut impl BufMut, value: usize, n: u32, first: u8) {
  let mask = (1usize << n) - 1;
  if value < mask {
    out.put_u8(first | value as u8);
    return;
  }
  out.put_u8(first | mask as u8);
  let mut rest = value - mask;
  while rest >= 0x80 {
    out.put_u8((rest & 0x7f) as u8 | 0x80);
    rest >>= 7;
  }
  out.put_u8(rest as u8);
}

/// Writes `s` as a string literal, Huffman coded when that is shorter.
fn write_string(out: &mut impl BufMut, s: &[u8]) {
  let coded = huffman_len(s);
  if coded < s.len() {
    write_int(out, coded, 7, 0x80);
    huffman_encode(s, out);
  } else {
    write_int(out, s.len(), 7, 0);
    out.put_slice(s);
  }
}

/// What reads the peer's header blocks.
pub struct Decoder {
  table: Table,
  /// The largest table size the peer may pick: what our `SETTINGS_HEADER_TABLE_SIZE` says.
  limit: usize,
  name: Vec<u8>,
  value: Vec<u8>,
}

impl Decoder {
  pub fn new(limit: usize) -> Self {
    Self {
      table: Table::new(limit),
      limit,
      name: Vec::new(),
      value: Vec::new(),
    }
  }

  /// Reads the header block `block`, giving each header to `f` in order. The table follows the
  /// block even if `f` does not care for its headers.
  pub fn decode(
    &mut self,
    block: &[u8],
    mut f: impl FnMut(&[u8], &[u8]),
  ) -> Result<(), HpackError> {
    let mut at = 0;
    // A table size update comes only before the first header of a block.
    let mut headers = false;
    while at < block.len() {
      let b = block[at];
      if b & 0x80 != 0 {
        let index = read_int(block, &mut at, 7)?;
        let (name, value) = self.table.get(index)?;
        f(name, value);
        headers = true;
      } else if b & 0x40 != 0 {
        let index = read_int(block, &mut at, 6)?;
        let entry = {
          let name = if index == 0 {
            read_string(block, &mut at, &mut self.name)?
          } else {
            self.table.get(index)?.0
          };
          let value = read_string(block, &mut at, &mut self.value)?;
          Entry::new(name, value)
        };
        f(entry.name(), entry.value());
        self.table.insert(entry);
        headers = true;
      } else if b & 0x20 != 0 {
        let size = read_int(block, &mut at, 5)?;
        if headers || size > self.limit {
          return Err(HpackError);
        }
        self.table.resize(size);
      } else {
        let index = read_int(block, &mut at, 4)?;
        let name = if index == 0 {
          read_string(block, &mut at, &mut self.name)?
        } else {
          self.table.get(index)?.0
        };
        let value = read_string(block, &mut at, &mut self.value)?;
        f(name, value);
        headers = true;
      }
    }
    Ok(())
  }
}

/// How the encoder writes a header that is not in a table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Indexing {
  /// It goes in the dynamic table, for the next ones like it.
  Index,
  /// Its value differs from one message to the next.
  Not,
  /// Its value is a secret no intermediary should keep in a table.
  Never,
}

fn indexing(name: &[u8], value: &[u8], max: usize) -> Indexing {
  match name {
    b"authorization" | b"proxy-authorization" | b"set-cookie" | b"cookie" => Indexing::Never,
    b":path" | b"content-length" | b"etag" | b"if-modified-since" | b"if-none-match"
    | b"last-modified" | b"location" | b"age" | b"link" | b"x-request-id" => Indexing::Not,
    _ if (name.len() + value.len() + 32) * 4 > max * 3 => Indexing::Not,
    _ => Indexing::Index,
  }
}

/// What writes the header blocks the peer reads.
pub struct Encoder {
  table: Table,
  /// The table sizes the next block must announce: the smallest since the last block, and the
  /// last.
  pending: Option<(usize, usize)>,
}

/// The largest dynamic table the encoder keeps, however large the peer allows.
const ENCODER_TABLE: usize = 4096;

impl Default for Encoder {
  fn default() -> Self {
    Self {
      table: Table::new(ENCODER_TABLE),
      pending: None,
    }
  }
}

impl Encoder {
  /// The peer's `SETTINGS_HEADER_TABLE_SIZE`.
  pub fn set_limit(&mut self, limit: usize) {
    let size = limit.min(ENCODER_TABLE);
    let current = self.pending.map_or(self.table.max, |(_, last)| last);
    if size == current {
      return;
    }
    let smallest = self.pending.map_or(self.table.max, |(s, _)| s).min(size);
    self.pending = Some((smallest, size));
  }

  /// Starts a header block in `out`, with the table size updates it owes.
  pub fn begin(&mut self, out: &mut impl BufMut) {
    let Some((smallest, last)) = self.pending.take() else {
      return;
    };
    if smallest < self.table.max && smallest < last {
      write_int(out, smallest, 5, 0x20);
      self.table.resize(smallest);
    }
    write_int(out, last, 5, 0x20);
    self.table.resize(last);
  }

  /// Writes one header of the block `out` holds.
  pub fn encode(&mut self, name: &[u8], value: &[u8], out: &mut impl BufMut) {
    if let Some(i) = static_entry(name, value) {
      return write_int(out, i, 7, 0x80);
    }
    let mut named = static_name(name);
    for (i, e) in self.table.entries.iter().enumerate() {
      if e.name() == name {
        if e.value() == value {
          return write_int(out, 62 + i, 7, 0x80);
        }
        named = named.or(Some(62 + i));
      }
    }
    let how = indexing(name, value, self.table.max);
    let (n, first) = match how {
      Indexing::Index => (6, 0x40),
      Indexing::Not => (4, 0),
      Indexing::Never => (4, 0x10),
    };
    match named {
      Some(i) => write_int(out, i, n, first),
      None => {
        out.put_u8(first);
        write_string(out, name);
      },
    }
    write_string(out, value);
    if how == Indexing::Index {
      self.table.insert(Entry::new(name, value));
    }
  }
}

/// The HPACK Huffman code of each byte (RFC 7541, Appendix B): its bits and their count.
const CODES: [(u32, u8); 256] = [
  (0x1ff8, 13),
  (0x7fffd8, 23),
  (0xfffffe2, 28),
  (0xfffffe3, 28),
  (0xfffffe4, 28),
  (0xfffffe5, 28),
  (0xfffffe6, 28),
  (0xfffffe7, 28),
  (0xfffffe8, 28),
  (0xffffea, 24),
  (0x3ffffffc, 30),
  (0xfffffe9, 28),
  (0xfffffea, 28),
  (0x3ffffffd, 30),
  (0xfffffeb, 28),
  (0xfffffec, 28),
  (0xfffffed, 28),
  (0xfffffee, 28),
  (0xfffffef, 28),
  (0xffffff0, 28),
  (0xffffff1, 28),
  (0xffffff2, 28),
  (0x3ffffffe, 30),
  (0xffffff3, 28),
  (0xffffff4, 28),
  (0xffffff5, 28),
  (0xffffff6, 28),
  (0xffffff7, 28),
  (0xffffff8, 28),
  (0xffffff9, 28),
  (0xffffffa, 28),
  (0xffffffb, 28),
  (0x14, 6),
  (0x3f8, 10),
  (0x3f9, 10),
  (0xffa, 12),
  (0x1ff9, 13),
  (0x15, 6),
  (0xf8, 8),
  (0x7fa, 11),
  (0x3fa, 10),
  (0x3fb, 10),
  (0xf9, 8),
  (0x7fb, 11),
  (0xfa, 8),
  (0x16, 6),
  (0x17, 6),
  (0x18, 6),
  (0x0, 5),
  (0x1, 5),
  (0x2, 5),
  (0x19, 6),
  (0x1a, 6),
  (0x1b, 6),
  (0x1c, 6),
  (0x1d, 6),
  (0x1e, 6),
  (0x1f, 6),
  (0x5c, 7),
  (0xfb, 8),
  (0x7ffc, 15),
  (0x20, 6),
  (0xffb, 12),
  (0x3fc, 10),
  (0x1ffa, 13),
  (0x21, 6),
  (0x5d, 7),
  (0x5e, 7),
  (0x5f, 7),
  (0x60, 7),
  (0x61, 7),
  (0x62, 7),
  (0x63, 7),
  (0x64, 7),
  (0x65, 7),
  (0x66, 7),
  (0x67, 7),
  (0x68, 7),
  (0x69, 7),
  (0x6a, 7),
  (0x6b, 7),
  (0x6c, 7),
  (0x6d, 7),
  (0x6e, 7),
  (0x6f, 7),
  (0x70, 7),
  (0x71, 7),
  (0x72, 7),
  (0xfc, 8),
  (0x73, 7),
  (0xfd, 8),
  (0x1ffb, 13),
  (0x7fff0, 19),
  (0x1ffc, 13),
  (0x3ffc, 14),
  (0x22, 6),
  (0x7ffd, 15),
  (0x3, 5),
  (0x23, 6),
  (0x4, 5),
  (0x24, 6),
  (0x5, 5),
  (0x25, 6),
  (0x26, 6),
  (0x27, 6),
  (0x6, 5),
  (0x74, 7),
  (0x75, 7),
  (0x28, 6),
  (0x29, 6),
  (0x2a, 6),
  (0x7, 5),
  (0x2b, 6),
  (0x76, 7),
  (0x2c, 6),
  (0x8, 5),
  (0x9, 5),
  (0x2d, 6),
  (0x77, 7),
  (0x78, 7),
  (0x79, 7),
  (0x7a, 7),
  (0x7b, 7),
  (0x7ffe, 15),
  (0x7fc, 11),
  (0x3ffd, 14),
  (0x1ffd, 13),
  (0xffffffc, 28),
  (0xfffe6, 20),
  (0x3fffd2, 22),
  (0xfffe7, 20),
  (0xfffe8, 20),
  (0x3fffd3, 22),
  (0x3fffd4, 22),
  (0x3fffd5, 22),
  (0x7fffd9, 23),
  (0x3fffd6, 22),
  (0x7fffda, 23),
  (0x7fffdb, 23),
  (0x7fffdc, 23),
  (0x7fffdd, 23),
  (0x7fffde, 23),
  (0xffffeb, 24),
  (0x7fffdf, 23),
  (0xffffec, 24),
  (0xffffed, 24),
  (0x3fffd7, 22),
  (0x7fffe0, 23),
  (0xffffee, 24),
  (0x7fffe1, 23),
  (0x7fffe2, 23),
  (0x7fffe3, 23),
  (0x7fffe4, 23),
  (0x1fffdc, 21),
  (0x3fffd8, 22),
  (0x7fffe5, 23),
  (0x3fffd9, 22),
  (0x7fffe6, 23),
  (0x7fffe7, 23),
  (0xffffef, 24),
  (0x3fffda, 22),
  (0x1fffdd, 21),
  (0xfffe9, 20),
  (0x3fffdb, 22),
  (0x3fffdc, 22),
  (0x7fffe8, 23),
  (0x7fffe9, 23),
  (0x1fffde, 21),
  (0x7fffea, 23),
  (0x3fffdd, 22),
  (0x3fffde, 22),
  (0xfffff0, 24),
  (0x1fffdf, 21),
  (0x3fffdf, 22),
  (0x7fffeb, 23),
  (0x7fffec, 23),
  (0x1fffe0, 21),
  (0x1fffe1, 21),
  (0x3fffe0, 22),
  (0x1fffe2, 21),
  (0x7fffed, 23),
  (0x3fffe1, 22),
  (0x7fffee, 23),
  (0x7fffef, 23),
  (0xfffea, 20),
  (0x3fffe2, 22),
  (0x3fffe3, 22),
  (0x3fffe4, 22),
  (0x7ffff0, 23),
  (0x3fffe5, 22),
  (0x3fffe6, 22),
  (0x7ffff1, 23),
  (0x3ffffe0, 26),
  (0x3ffffe1, 26),
  (0xfffeb, 20),
  (0x7fff1, 19),
  (0x3fffe7, 22),
  (0x7ffff2, 23),
  (0x3fffe8, 22),
  (0x1ffffec, 25),
  (0x3ffffe2, 26),
  (0x3ffffe3, 26),
  (0x3ffffe4, 26),
  (0x7ffffde, 27),
  (0x7ffffdf, 27),
  (0x3ffffe5, 26),
  (0xfffff1, 24),
  (0x1ffffed, 25),
  (0x7fff2, 19),
  (0x1fffe3, 21),
  (0x3ffffe6, 26),
  (0x7ffffe0, 27),
  (0x7ffffe1, 27),
  (0x3ffffe7, 26),
  (0x7ffffe2, 27),
  (0xfffff2, 24),
  (0x1fffe4, 21),
  (0x1fffe5, 21),
  (0x3ffffe8, 26),
  (0x3ffffe9, 26),
  (0xffffffd, 28),
  (0x7ffffe3, 27),
  (0x7ffffe4, 27),
  (0x7ffffe5, 27),
  (0xfffec, 20),
  (0xfffff3, 24),
  (0xfffed, 20),
  (0x1fffe6, 21),
  (0x3fffe9, 22),
  (0x1fffe7, 21),
  (0x1fffe8, 21),
  (0x7ffff3, 23),
  (0x3fffea, 22),
  (0x3fffeb, 22),
  (0x1ffffee, 25),
  (0x1ffffef, 25),
  (0xfffff4, 24),
  (0xfffff5, 24),
  (0x3ffffea, 26),
  (0x7ffff4, 23),
  (0x3ffffeb, 26),
  (0x7ffffe6, 27),
  (0x3ffffec, 26),
  (0x3ffffed, 26),
  (0x7ffffe7, 27),
  (0x7ffffe8, 27),
  (0x7ffffe9, 27),
  (0x7ffffea, 27),
  (0x7ffffeb, 27),
  (0xffffffe, 28),
  (0x7ffffec, 27),
  (0x7ffffed, 27),
  (0x7ffffee, 27),
  (0x7ffffef, 27),
  (0x7fffff0, 27),
  (0x3ffffee, 26),
];

/// The bytes `s` takes Huffman coded.
fn huffman_len(s: &[u8]) -> usize {
  let bits: usize = s
    .iter()
    .map(|&b| usize::from(CODES[usize::from(b)].1))
    .sum();
  bits.div_ceil(8)
}

fn huffman_encode(s: &[u8], out: &mut impl BufMut) {
  let mut acc = 0u64;
  let mut bits = 0u32;
  for &b in s {
    let (code, len) = CODES[usize::from(b)];
    acc = (acc << len) | u64::from(code);
    bits += u32::from(len);
    while bits >= 8 {
      bits -= 8;
      out.put_u8((acc >> bits) as u8);
    }
  }
  if bits > 0 {
    // The rest of the last byte is the start of the end-of-string code: all ones.
    out.put_u8(((acc << (8 - bits)) as u8) | (0xff >> bits));
  }
}

/// A node of the code tree is internal below this; above, it is the leaf of byte `node - LEAF`,
/// or of the end-of-string code at `LEAF + 256`.
const LEAF: u16 = 256;
const EOS: (u32, u8) = (0x3fff_ffff, 30);

/// The code tree: for each of its 256 internal nodes, the root first, its two children.
const TREE: [[u16; 2]; 256] = {
  let mut tree = [[0u16; 2]; 256];
  let mut nodes = 1u16;
  let mut sym = 0;
  while sym <= 256 {
    let (code, len) = if sym == 256 { EOS } else { CODES[sym] };
    let mut node = 0usize;
    let mut bit = len as u32;
    while bit > 1 {
      bit -= 1;
      let b = ((code >> bit) & 1) as usize;
      if tree[node][b] == 0 {
        tree[node][b] = nodes;
        nodes += 1;
      }
      node = tree[node][b] as usize;
    }
    tree[node][(code & 1) as usize] = LEAF + sym as u16;
    sym += 1;
  }
  tree
};

const EMIT: u8 = 1;
const FAIL: u8 = 2;
/// A string may end here: what was read since the last byte is a run of fewer than eight ones,
/// the start of the end-of-string code (Section 5.2).
const ACCEPT: u8 = 4;

/// Decodes four bits at a time: for each internal node and the next four bits, the node they lead
/// to, the byte they complete if any, and flags. No code is shorter than five bits, so four bits
/// complete at most one.
const DECODE: [[(u8, u8, u8); 16]; 256] = {
  let mut accept = [false; 256];
  let mut node = 0usize;
  let mut ones = 0;
  while ones < 8 {
    accept[node] = true;
    let next = TREE[node][1];
    if next >= LEAF {
      break;
    }
    node = next as usize;
    ones += 1;
  }
  let mut table = [[(0u8, 0u8, 0u8); 16]; 256];
  let mut start = 0;
  while start < 256 {
    let mut nibble = 0;
    while nibble < 16 {
      let mut node = start;
      let mut sym = 0u8;
      let mut flags = 0u8;
      let mut bit = 4;
      while bit > 0 {
        bit -= 1;
        let next = TREE[node][(nibble >> bit) & 1];
        if next == 0 || next == LEAF + 256 {
          flags |= FAIL;
          break;
        }
        if next >= LEAF {
          sym = (next - LEAF) as u8;
          flags |= EMIT;
          node = 0;
        } else {
          node = next as usize;
        }
      }
      if accept[node] {
        flags |= ACCEPT;
      }
      table[start][nibble] = (node as u8, sym, flags);
      nibble += 1;
    }
    start += 1;
  }
  table
};

fn huffman_decode(coded: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
  out.reserve(coded.len() * 8 / 5);
  let mut node = 0usize;
  let mut accept = true;
  for &b in coded {
    for nibble in [b >> 4, b & 0x0f] {
      let (next, sym, flags) = DECODE[node][usize::from(nibble)];
      if flags & FAIL != 0 {
        return Err(HpackError);
      }
      if flags & EMIT != 0 {
        out.push(sym);
      }
      node = usize::from(next);
      accept = flags & ACCEPT != 0;
    }
  }
  if accept {
    Ok(())
  } else {
    Err(HpackError)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0 .. s.len())
      .step_by(2)
      .map(|i| u8::from_str_radix(&s[i .. i + 2], 16).unwrap())
      .collect()
  }

  fn decoded(d: &mut Decoder, block: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    d.decode(block, |n, v| {
      out.push((
        String::from_utf8(n.to_vec()).unwrap(),
        String::from_utf8(v.to_vec()).unwrap(),
      ))
    })
    .unwrap();
    out
  }

  fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
      .map(|(n, v)| (n.to_string(), v.to_string()))
      .collect()
  }

  #[test]
  fn the_requests_of_the_rfc_decode_without_huffman() {
    let mut d = Decoder::new(4096);
    assert_eq!(
      decoded(
        &mut d,
        &hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d")
      ),
      pairs(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "www.example.com"),
      ])
    );
    assert_eq!(d.table.size, 57);
    assert_eq!(
      decoded(&mut d, &hex("8286 84be 5808 6e6f 2d63 6163 6865")),
      pairs(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "www.example.com"),
        ("cache-control", "no-cache"),
      ])
    );
    assert_eq!(d.table.size, 110);
  }

  #[test]
  fn the_requests_of_the_rfc_decode_with_huffman() {
    let mut d = Decoder::new(4096);
    assert_eq!(
      decoded(&mut d, &hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")),
      pairs(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "www.example.com"),
      ])
    );
    assert_eq!(
      decoded(&mut d, &hex("8286 84be 5886 a8eb 1064 9cbf")),
      pairs(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "www.example.com"),
        ("cache-control", "no-cache"),
      ])
    );
    assert_eq!(
      decoded(
        &mut d,
        &hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")
      ),
      pairs(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/index.html"),
        (":authority", "www.example.com"),
        ("custom-key", "custom-value"),
      ])
    );
    assert_eq!(d.table.size, 164);
  }

  #[test]
  fn huffman_round_trips_every_byte() {
    let all: Vec<u8> = (0 ..= 255).collect();
    for s in [&all[..], b"", b"a", b"www.example.com", b"\xff\x00\xfe"] {
      let mut coded = Vec::new();
      huffman_encode(s, &mut coded);
      assert_eq!(coded.len(), huffman_len(s));
      let mut back = Vec::new();
      huffman_decode(&coded, &mut back).unwrap();
      assert_eq!(back, s);
    }
    let mut coded = Vec::new();
    huffman_encode(b"no-cache", &mut coded);
    assert_eq!(coded, hex("a8eb 1064 9cbf"));
  }

  #[test]
  fn bad_huffman_padding_and_the_end_of_string_code_fail() {
    let mut out = Vec::new();
    // Eight ones of padding.
    assert_eq!(huffman_decode(&hex("1fff"), &mut out), Err(HpackError));
    // Padding that is not all ones: '0' is 00000, then 000.
    assert_eq!(huffman_decode(&hex("00"), &mut out), Err(HpackError));
    // The end-of-string code itself.
    assert_eq!(huffman_decode(&hex("ffff ffff"), &mut out), Err(HpackError));
    out.clear();
    assert_eq!(huffman_decode(&hex("07"), &mut out), Ok(()));
    assert_eq!(out, b"0");
  }

  #[test]
  fn malformed_blocks_fail() {
    for block in [
      &hex("80")[..],
      &hex("ff 00")[..],
      &hex("bf")[..],
      &hex("41")[..],
      &hex("41 05 61")[..],
      &hex("ff ff ff ff ff ff 01")[..],
      &hex("82 20")[..],
      &hex("3f e2 1f")[..],
    ] {
      assert_eq!(
        Decoder::new(4096).decode(block, |_, _| {}),
        Err(HpackError),
        "{block:?}"
      );
    }
  }

  #[test]
  fn table_size_updates_evict_and_are_bounded() {
    let mut d = Decoder::new(4096);
    decoded(&mut d, &hex("40 01 61 01 62"));
    assert_eq!(d.table.entries.len(), 1);
    assert_eq!(decoded(&mut d, &hex("20 3f e1 1f")), vec![]);
    assert_eq!(d.table.entries.len(), 0);
    assert_eq!(d.table.max, 4096);
    // An entry bigger than the table empties it.
    let mut d = Decoder::new(40);
    decoded(&mut d, &hex("40 01 61 01 62 40 01 63 01 64"));
    assert_eq!(d.table.entries.len(), 1);
    assert_eq!(d.table.get(62).unwrap(), (&b"c"[..], &b"d"[..]));
    decoded(&mut d, &hex("40 01 61 09 616161616161616161"));
    assert_eq!(d.table.entries.len(), 0);
  }

  fn round_trip(e: &mut Encoder, d: &mut Decoder, headers: &[(&str, &str)]) -> usize {
    let mut block = Vec::new();
    e.begin(&mut block);
    for (n, v) in headers {
      e.encode(n.as_bytes(), v.as_bytes(), &mut block);
    }
    assert_eq!(decoded(d, &block), pairs(headers));
    block.len()
  }

  #[test]
  fn what_the_encoder_writes_decodes_and_repeats_shrink() {
    let mut e = Encoder::default();
    let mut d = Decoder::new(4096);
    let headers = [
      (":status", "200"),
      ("content-type", "text/plain"),
      ("server", "envoy"),
      ("content-length", "12"),
      ("x-custom", "value"),
      ("set-cookie", "secret"),
      ("x-big", &"z".repeat(5000)),
    ];
    let first = round_trip(&mut e, &mut d, &headers);
    let second = round_trip(&mut e, &mut d, &headers);
    assert!(second < first - 20, "{second} vs {first}");
    assert_eq!(e.table.size, d.table.size);
  }

  #[test]
  fn the_encoder_announces_a_smaller_table() {
    let mut e = Encoder::default();
    let mut d = Decoder::new(4096);
    round_trip(&mut e, &mut d, &[("x-a", "1"), ("x-b", "2")]);
    e.set_limit(0);
    e.set_limit(100);
    let mut block = Vec::new();
    e.begin(&mut block);
    assert_eq!(block, hex("20 3f 45"));
    assert_eq!(decoded(&mut d, &block), vec![]);
    round_trip(&mut e, &mut d, &[("x-a", "1")]);
    assert_eq!(d.table.max, 100);
    assert_eq!(e.table.size, d.table.size);
    e.set_limit(1 << 20);
    let mut block = Vec::new();
    e.begin(&mut block);
    assert_eq!(block, hex("3f e1 1f"));
    e.set_limit(4096);
    let mut block = Vec::new();
    e.begin(&mut block);
    assert!(block.is_empty());
  }
}
