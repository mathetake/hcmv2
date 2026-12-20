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
  Some(match name {
    b":authority" => 1,
    b":method" => 2,
    b":path" => 4,
    b":scheme" => 6,
    b":status" => 8,
    b"accept-charset" => 15,
    b"accept-encoding" => 16,
    b"accept-language" => 17,
    b"accept-ranges" => 18,
    b"accept" => 19,
    b"access-control-allow-origin" => 20,
    b"age" => 21,
    b"allow" => 22,
    b"authorization" => 23,
    b"cache-control" => 24,
    b"content-disposition" => 25,
    b"content-encoding" => 26,
    b"content-language" => 27,
    b"content-length" => 28,
    b"content-location" => 29,
    b"content-range" => 30,
    b"content-type" => 31,
    b"cookie" => 32,
    b"date" => 33,
    b"etag" => 34,
    b"expect" => 35,
    b"expires" => 36,
    b"from" => 37,
    b"host" => 38,
    b"if-match" => 39,
    b"if-modified-since" => 40,
    b"if-none-match" => 41,
    b"if-range" => 42,
    b"if-unmodified-since" => 43,
    b"last-modified" => 44,
    b"link" => 45,
    b"location" => 46,
    b"max-forwards" => 47,
    b"proxy-authenticate" => 48,
    b"proxy-authorization" => 49,
    b"range" => 50,
    b"referer" => 51,
    b"refresh" => 52,
    b"retry-after" => 53,
    b"server" => 54,
    b"set-cookie" => 55,
    b"strict-transport-security" => 56,
    b"transfer-encoding" => 57,
    b"user-agent" => 58,
    b"vary" => 59,
    b"via" => 60,
    b"www-authenticate" => 61,
    _ => return None,
  })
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

  /// The last index of the whole address space.
  fn top(&self) -> usize {
    STATIC.len() + self.entries.len()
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

/// Why a field of a block was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
  /// The bytes end within it.
  Short,
  /// It is not one.
  Bad,
}

impl From<HpackError> for Unread {
  fn from(_: HpackError) -> Self {
    Unread::Bad
  }
}

/// Reads an integer with an `n`-bit prefix (Section 5.1) at `*at`, moving past it. One over `max`
/// is an error, as soon as what has come of it is, as with nghttp2's `hd_inflate_read_len`.
fn read_int(block: &[u8], at: &mut usize, n: u32, max: usize) -> Result<usize, Unread> {
  let mask = (1usize << n) - 1;
  let first = *block.get(*at).ok_or(Unread::Short)? as usize & mask;
  *at += 1;
  if first > max {
    return Err(Unread::Bad);
  }
  if first < mask {
    return Ok(first);
  }
  let mut value = mask as u64;
  let mut shift = 0;
  loop {
    let b = *block.get(*at).ok_or(Unread::Short)?;
    *at += 1;
    // As nghttp2's `decode_length` has it, the value must fit 32 bits, whatever bytes it takes.
    let add = u64::from(b & 0x7f);
    if shift >= 32 || u64::from(u32::MAX) >> shift < add {
      return Err(Unread::Bad);
    }
    value += add << shift;
    shift += 7;
    if value > u64::from(u32::MAX) || value > max as u64 {
      return Err(Unread::Bad);
    }
    if b & 0x80 == 0 {
      return Ok(value as usize);
    }
  }
}

/// Reads a string literal (Section 5.2) at `*at`, moving past it: in place, or decoded into
/// `scratch` if it is Huffman coded. One that takes more than `max` bytes in the block is an
/// error, which shows before all of it has come.
fn read_string<'a>(
  block: &'a [u8],
  at: &mut usize,
  scratch: &'a mut Vec<u8>,
  max: usize,
) -> Result<&'a [u8], Unread> {
  let huffman = block.get(*at).ok_or(Unread::Short)? & 0x80 != 0;
  let len = read_int(block, at, 7, max)?;
  let raw = block.get(*at .. *at + len).ok_or(Unread::Short)?;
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

/// Writes `s` as a string literal, Huffman coded when that is shorter, if `huffman`.
fn write_string(out: &mut impl BufMut, s: &[u8], huffman: bool) {
  let coded = if huffman { huffman_len(s) } else { s.len() };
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
  /// The largest table size the peer may pick: what the `SETTINGS_HEADER_TABLE_SIZE` it last
  /// acknowledged says.
  limit: usize,
  /// The peer's next block must begin by picking a table size, as the table it had is larger
  /// than the limit it acknowledged.
  owed: bool,
  /// The most bytes a name or a value may take in a block.
  max_string: usize,
  name: Vec<u8>,
  value: Vec<u8>,
}

impl Decoder {
  pub fn new(limit: usize) -> Self {
    Self {
      table: Table::new(limit),
      limit,
      owed: false,
      max_string: usize::MAX,
      name: Vec::new(),
      value: Vec::new(),
    }
  }

  /// The peer acknowledged a `SETTINGS_HEADER_TABLE_SIZE` of `limit`, which is from then on the
  /// largest table it may pick. As `nghttp2_hd_inflate_change_table_size` has it, a table larger
  /// than that is that large at once, and the peer's next block must begin by picking a size; a
  /// smaller one stays as it is until the peer picks another.
  pub fn set_limit(&mut self, limit: usize) {
    self.limit = limit;
    if self.table.max > limit {
      self.owed = true;
      self.table.resize(limit);
    }
  }

  /// Makes a name or a value that takes more than `max` bytes in a block an error of the block,
  /// as nghttp2's `max_nv` does.
  pub fn set_max_string(&mut self, max: usize) {
    self.max_string = max;
  }

  /// Reads the header block `block`, giving each header to `f` in order. The table follows the
  /// block even if `f` does not care for its headers.
  #[cfg(test)]
  pub fn decode(
    &mut self,
    block: &[u8],
    mut f: impl FnMut(&[u8], &[u8]),
  ) -> Result<(), HpackError> {
    let mut at = 0;
    let mut headers = false;
    while at < block.len() {
      self
        .field(block, &mut at, &mut headers, &mut f)
        .map_err(|_| HpackError)?;
    }
    Ok(())
  }

  /// Reads the fields that are whole in `bytes`, which go on from where the bytes of the block
  /// read before them ended, and tells how many bytes they are: the rest is the start of a field
  /// whose end has not come. `headers` is whether the block had a header yet, which it keeps
  /// between the calls for one block.
  pub fn decode_part(
    &mut self,
    bytes: &[u8],
    headers: &mut bool,
    mut f: impl FnMut(&[u8], &[u8]),
  ) -> Result<usize, HpackError> {
    let mut at = 0;
    while at < bytes.len() {
      let mut next = at;
      match self.field(bytes, &mut next, headers, &mut f) {
        Ok(()) => at = next,
        Err(Unread::Short) => break,
        Err(Unread::Bad) => return Err(HpackError),
      }
    }
    Ok(at)
  }

  /// Reads the field at `*at`, moving past it. The table changes only once all of the field is
  /// read. A table size update comes only before the first header of a block.
  #[inline(always)]
  fn field(
    &mut self,
    block: &[u8],
    at: &mut usize,
    headers: &mut bool,
    f: &mut impl FnMut(&[u8], &[u8]),
  ) -> Result<(), Unread> {
    let max = self.max_string;
    let b = block[*at];
    if self.owed && b & 0xe0 != 0x20 {
      return Err(Unread::Bad);
    }
    if b & 0x80 != 0 {
      let index = read_int(block, at, 7, self.table.top())?;
      let (name, value) = self.table.get(index)?;
      f(name, value);
      *headers = true;
    } else if b & 0x40 != 0 {
      let index = read_int(block, at, 6, self.table.top())?;
      let entry = {
        let name = if index == 0 {
          read_string(block, at, &mut self.name, max)?
        } else {
          self.table.get(index)?.0
        };
        let value = read_string(block, at, &mut self.value, max)?;
        Entry::new(name, value)
      };
      f(entry.name(), entry.value());
      self.table.insert(entry);
      *headers = true;
    } else if b & 0x20 != 0 {
      // nghttp2 fails one after a header at its first byte.
      if *headers {
        return Err(Unread::Bad);
      }
      let size = read_int(block, at, 5, self.limit)?;
      self.table.resize(size);
      self.owed = false;
    } else {
      let index = read_int(block, at, 4, self.table.top())?;
      let name = if index == 0 {
        read_string(block, at, &mut self.name, max)?
      } else {
        self.table.get(index)?.0
      };
      let value = read_string(block, at, &mut self.value, max)?;
      f(name, value);
      *headers = true;
    }
    Ok(())
  }
}

/// How many bytes the field that `bytes` begins with takes at least, by the lengths it has read
/// of it so far, and at any rate more than `bytes`: all the field takes, once its lengths are
/// all in `bytes`. Its strings are not read, so a field that comes a few bytes at a time need
/// not be read again for each of them.
pub fn field_needs(bytes: &[u8]) -> usize {
  let more = bytes.len() + 1;
  let Some(&b) = bytes.first() else {
    return more;
  };
  let (prefix, strings) = match b {
    0x80 ..= 0xff => (7, false),
    0x40 ..= 0x7f => (6, true),
    0x20 ..= 0x3f => (5, false),
    _ => (4, true),
  };
  let mut at = 0;
  let Ok(index) = read_int(bytes, &mut at, prefix, usize::MAX) else {
    return more;
  };
  if !strings {
    return at.max(more);
  }
  for _ in 0 .. if index == 0 { 2 } else { 1 } {
    let Ok(len) = read_int(bytes, &mut at, 7, usize::MAX) else {
      return more.max(at + 1);
    };
    at = at.saturating_add(len);
  }
  at.max(more)
}

/// How far [`check_partial`] read a field: the bytes from the field's start, and the node of the
/// code tree its Huffman coded string had reached there.
#[derive(Clone, Copy, Default)]
pub struct Checked {
  at: usize,
  node: u16,
}

/// Reads the Huffman coded strings of the field that `bytes` begins with, which has not all
/// come, from where `checked` says they were read to on: one with the end-of-string code, or
/// whose end leaves other than padding, makes the field an error. nghttp2 decodes a string as
/// its bytes come, so the error shows before the rest of the field does.
pub fn check_partial(bytes: &[u8], checked: &mut Checked) -> Result<(), HpackError> {
  let Some(&b) = bytes.first() else {
    return Ok(());
  };
  let prefix = match b {
    0x80 ..= 0xff | 0x20 ..= 0x3f => return Ok(()),
    0x40 ..= 0x7f => 6,
    _ => 4,
  };
  let mut at = 0;
  let Ok(index) = read_int(bytes, &mut at, prefix, usize::MAX) else {
    return Ok(());
  };
  for _ in 0 .. if index == 0 { 2 } else { 1 } {
    let Some(&first) = bytes.get(at) else {
      return Ok(());
    };
    let Ok(len) = read_int(bytes, &mut at, 7, usize::MAX) else {
      return Ok(());
    };
    let end = at.saturating_add(len);
    // A string read to its end before is not read again.
    if first & 0x80 != 0 && checked.at <= end {
      if checked.at < at {
        *checked = Checked { at, node: 0 };
      }
      for &byte in &bytes[checked.at .. end.min(bytes.len())] {
        for nibble in [byte >> 4, byte & 0xf] {
          checked.node = NIBBLE[checked.node as usize][nibble as usize];
          if checked.node == FAILED {
            return Err(HpackError);
          }
        }
      }
      checked.at = checked.at.max(end.min(bytes.len()));
      if end <= bytes.len() && !PADDING[checked.node as usize] {
        return Err(HpackError);
      }
    }
    if end > bytes.len() {
      return Ok(());
    }
    at = end;
  }
  Ok(())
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

/// A tag of `s` by which it is told from most others without reading them: of its length and
/// its first and last eight bytes, so of all of it if it is no longer than those.
#[inline]
fn tag(s: &[u8]) -> u32 {
  let n = s.len();
  let (first, last) = if n >= 8 {
    (
      u64::from_le_bytes(s[.. 8].try_into().unwrap()),
      u64::from_le_bytes(s[n - 8 ..].try_into().unwrap()),
    )
  } else if n >= 4 {
    (
      u64::from(u32::from_le_bytes(s[.. 4].try_into().unwrap())),
      u64::from(u32::from_le_bytes(s[n - 4 ..].try_into().unwrap())),
    )
  } else if n > 0 {
    (
      u64::from(s[0]) | u64::from(s[n / 2]) << 8,
      u64::from(s[n - 1]),
    )
  } else {
    (0, 0)
  };
  let mixed = (first ^ last.rotate_left(29) ^ (n as u64) << 56).wrapping_mul(0x9E37_79B9_7F4A_7C15);
  (mixed >> 32) as u32
}

/// The first index of `tags` that holds `tag` and that `is` takes.
#[inline]
fn find(tags: &[u32], tag: u32, mut is: impl FnMut(usize) -> bool) -> Option<usize> {
  let (chunks, rest) = tags.as_chunks::<16>();
  for (c, chunk) in chunks.iter().enumerate() {
    // A chunk is compared whole, which the compiler does with vector instructions, and most
    // chunks do not hold the tag.
    if !chunk.iter().fold(false, |any, &t| any | (t == tag)) {
      continue;
    }
    for (i, &t) in chunk.iter().enumerate() {
      if t == tag && is(c * 16 + i) {
        return Some(c * 16 + i);
      }
    }
  }
  let from = chunks.len() * 16;
  for (i, &t) in rest.iter().enumerate() {
    if t == tag && is(from + i) {
      return Some(from + i);
    }
  }
  None
}

/// What writes the header blocks the peer reads.
pub struct Encoder {
  table: Table,
  /// The [`tag`] of each entry's name, in the table's order: a header is looked for among these,
  /// and only an entry whose tag is the header's is read.
  names: Vec<u32>,
  /// A tag of each entry's name and value, likewise.
  fields: Vec<u32>,
  /// The table sizes the next block must announce: the smallest since the last block, and the
  /// last.
  pending: Option<(usize, usize)>,
  /// Strings are written as they are, never Huffman coded.
  plain: bool,
  /// The largest dynamic table the encoder keeps, however large the peer allows.
  cap: usize,
  /// The peer's `SETTINGS_HEADER_TABLE_SIZE`.
  limit: usize,
}

/// The dynamic table both sides start with, and the largest the encoder keeps unless told
/// another.
const DEFAULT_TABLE: usize = 4096;

impl Default for Encoder {
  fn default() -> Self {
    Self {
      table: Table::new(DEFAULT_TABLE),
      names: Vec::new(),
      fields: Vec::new(),
      pending: None,
      plain: false,
      cap: DEFAULT_TABLE,
      limit: DEFAULT_TABLE,
    }
  }
}

impl Encoder {
  /// Whether strings are Huffman coded when that is shorter, which they are unless this says
  /// not: `enable_huffman_encoding`.
  pub fn set_huffman(&mut self, huffman: bool) {
    self.plain = !huffman;
  }

  /// The largest dynamic table the encoder keeps, however large the peer allows, as
  /// `nghttp2_option_set_max_deflate_dynamic_table_size` sets it: `hpack_table_size`.
  pub fn set_cap(&mut self, cap: usize) {
    self.cap = cap;
    self.set_limit(self.limit);
  }

  /// The peer's `SETTINGS_HEADER_TABLE_SIZE`.
  pub fn set_limit(&mut self, limit: usize) {
    self.limit = limit;
    let size = limit.min(self.cap);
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
    self.follow();
  }

  /// Leaves the tags of the entries the table still has, which are its newest.
  fn follow(&mut self) {
    let entries = self.table.entries.len();
    self.names.truncate(entries);
    self.fields.truncate(entries);
  }

  /// Writes one header of the block `out` holds.
  pub fn encode(&mut self, name: &[u8], value: &[u8], out: &mut impl BufMut) {
    if let Some(i) = static_entry(name, value) {
      return write_int(out, i, 7, 0x80);
    }
    let entries = &self.table.entries;
    let name_tag = tag(name);
    let field_tag = name_tag ^ tag(value).rotate_left(16);
    let field = find(&self.fields, field_tag, |i| {
      entries[i].name() == name && entries[i].value() == value
    });
    if let Some(i) = field {
      return write_int(out, 62 + i, 7, 0x80);
    }
    let named = static_name(name)
      .or_else(|| find(&self.names, name_tag, |i| entries[i].name() == name).map(|i| 62 + i));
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
        write_string(out, name, !self.plain);
      },
    }
    write_string(out, value, !self.plain);
    if how == Indexing::Index {
      self.table.insert(Entry::new(name, value));
      self.names.insert(0, name_tag);
      self.fields.insert(0, field_tag);
      self.follow();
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

/// What [`NIBBLE`] leads to once the end-of-string code is read.
const FAILED: u16 = 256;

/// The node of [`TREE`] four bits lead to from each node, the root once they end a code, as
/// nghttp2's decoding table has it; or [`FAILED`].
const NIBBLE: [[u16; 16]; 256] = {
  let mut table = [[0u16; 16]; 256];
  let mut from = 0;
  while from < 256 {
    let mut nibble = 0;
    while nibble < 16 {
      let mut node = from;
      let mut bit = 4;
      while bit > 0 {
        bit -= 1;
        let next = TREE[node][(nibble >> bit) & 1];
        if next == LEAF + 256 {
          node = FAILED as usize;
          break;
        }
        node = if next >= LEAF { 0 } else { next as usize };
      }
      table[from][nibble] = node as u16;
      nibble += 1;
    }
    from += 1;
  }
  table
};

/// The nodes a string may end at: the root, or up to seven ones from it, which is padding.
const PADDING: [bool; 256] = {
  let mut table = [false; 256];
  let mut node = 0;
  let mut ones = 0;
  while ones < 8 {
    table[node] = true;
    node = TREE[node][1] as usize;
    ones += 1;
  }
  table
};

/// The bits looked at at once.
const PEEK_BITS: u32 = 12;
/// The bits of an entry of [`PEEK`] that count the codes it completes, none if the code is longer.
const COUNT: u32 = 3 << 11;

/// Decodes the next [`PEEK_BITS`] bits: the one or two codes they start with if they are whole,
/// as `bits | first code's bits << 6 | count << 11 | first byte << 16 | second byte << 24`, so
/// that the bits taken are the low six; or else, as the code is longer, the tree node the bits
/// lead to, as `node << 16`. Codes are five bits or longer, so twelve bits complete at most two.
const PEEK: [u32; 1 << PEEK_BITS] = {
  let mut table = [0u32; 1 << PEEK_BITS];
  let mut bits = 0;
  while bits < 1 << PEEK_BITS {
    let mut node = 0usize;
    let mut used = 0;
    let mut count = 0u32;
    let mut syms = [0u32; 2];
    let mut lens = [0u32; 2];
    let mut start = 0;
    while used < PEEK_BITS && count < 2 {
      let next = TREE[node][(bits >> (PEEK_BITS - 1 - used)) & 1];
      used += 1;
      if next == LEAF + 256 {
        break;
      }
      if next >= LEAF {
        syms[count as usize] = (next - LEAF) as u32;
        lens[count as usize] = used - start;
        start = used;
        count += 1;
        node = 0;
      } else {
        node = next as usize;
      }
    }
    table[bits] = if count == 0 {
      (node as u32) << 16
    } else {
      (lens[0] + lens[1]) | lens[0] << 6 | count << 11 | syms[0] << 16 | syms[1] << 24
    };
    bits += 1;
  }
  table
};

/// The coded bits not yet decoded, from the most significant bit of `acc` on.
struct Bits<'a> {
  coded: &'a [u8],
  /// The next byte of `coded` that `left` does not count.
  next: usize,
  acc: u64,
  /// How many bits at the front of `acc` are of the bytes before `next`.
  left: u32,
}

impl Bits<'_> {
  /// Takes in the eight bytes at `next`, which must be there, leaving at least 56 bits counted
  /// and all 64 bits of `acc` those that come next.
  #[inline(always)]
  fn refill(&mut self) {
    let word: [u8; 8] = self.coded[self.next .. self.next + 8].try_into().unwrap();
    self.acc |= u64::from_be_bytes(word) >> self.left;
    self.next += ((63 - self.left) >> 3) as usize;
    self.left |= 56;
  }

  /// Takes in what is left of the last bytes, one at a time, which leaves `acc` past them as it
  /// is: a code that reaches past them fails or ends the string whatever bits it has there.
  #[inline(always)]
  fn refill_end(&mut self) {
    while self.left <= 56 && self.next < self.coded.len() {
      self.acc |= u64::from(self.coded[self.next]) << (56 - self.left);
      self.next += 1;
      self.left += 8;
    }
  }

  /// The byte of the code at the front, longer than [`PEEK_BITS`], or 256 for the end-of-string
  /// code, and its length, from the node `entry` of [`PEEK`] leads to.
  #[cold]
  fn long(&self, entry: u32) -> (u16, u32) {
    let mut node = (entry >> 16) as usize;
    let mut len = PEEK_BITS;
    loop {
      let next = TREE[node][((self.acc >> (63 - len)) & 1) as usize];
      len += 1;
      if next >= LEAF {
        return (next - LEAF, len);
      }
      node = next as usize;
    }
  }

  #[inline(always)]
  fn take(&mut self, bits: u32) {
    self.acc <<= bits;
    self.left -= bits;
  }
}

#[cfg(test)]
thread_local! {
  /// How many bytes this thread decoded from their Huffman code, for the tests of how often a
  /// string is read.
  pub static HUFFMAN_DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn huffman_decode(coded: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
  #[cfg(test)]
  HUFFMAN_DECODED.with(|n| n.set(n.get() + coded.len()));
  // Each table entry writes two bytes, of which the second only counts if the entry completes
  // two codes; there is room for both, as no code is shorter than five bits.
  out.reserve(coded.len() * 8 / 5 + 2);
  let start = out.len();
  // SAFETY: `start` is the length, within the capacity.
  let at = unsafe { out.as_mut_ptr().add(start) };
  let mut len = 0;
  let mut bits = Bits {
    coded,
    next: 0,
    acc: 0,
    left: 0,
  };
  'refill: while bits.next + 8 <= coded.len() {
    bits.refill();
    // A refill leaves at least 56 bits, two entries take at most 24 of them, and no code is longer
    // than 30 bits. All of them are coded bits.
    for _ in 0 .. 3 {
      let entry = PEEK[(bits.acc >> (64 - PEEK_BITS)) as usize];
      if entry & COUNT == 0 {
        let (byte, code) = bits.long(entry);
        if byte == 256 {
          return Err(HpackError);
        }
        // SAFETY: `len` is at most the codes decoded so far, which is within the room reserved.
        unsafe { at.add(len).write(byte as u8) };
        len += 1;
        bits.take(code);
        continue 'refill;
      }
      // SAFETY: as above, with the room for the byte that does not count.
      unsafe {
        at.add(len)
          .cast::<u16>()
          .write_unaligned((entry >> 16) as u16)
      };
      len += ((entry & COUNT) >> 11) as usize;
      // The low six bits of the entry are the bits it takes, and the shift takes only those.
      bits.acc = bits.acc.wrapping_shl(entry);
      bits.left -= entry & 0x3f;
    }
  }
  let mut coded_left = bits.left + (coded.len() - bits.next) as u32 * 8;
  while coded_left > 0 {
    bits.refill_end();
    let entry = PEEK[(bits.acc >> (64 - PEEK_BITS)) as usize];
    let (taken, count, end_of_string) = if entry & COUNT == 0 {
      let (byte, code) = bits.long(entry);
      // SAFETY: as above.
      unsafe { at.add(len).write(byte as u8) };
      (code, 1, byte == 256)
    } else {
      // SAFETY: as above.
      unsafe {
        at.add(len)
          .cast::<u16>()
          .write_unaligned((entry >> 16) as u16)
      };
      let both = entry & 0x3f;
      if both <= coded_left {
        (both, ((entry & COUNT) >> 11) as usize, false)
      } else {
        ((entry >> 6) & 0x3f, 1, false)
      }
    };
    if taken > coded_left {
      // The bits left must be padding: fewer than eight ones, the start of the end-of-string code
      // (Section 5.2).
      if coded_left < 8 && bits.acc >> (64 - coded_left) == (1 << coded_left) - 1 {
        break;
      }
      return Err(HpackError);
    }
    if end_of_string {
      return Err(HpackError);
    }
    len += count;
    coded_left -= taken;
    bits.take(taken);
  }
  // SAFETY: the first `len` bytes after `start` were written above, within the room reserved.
  unsafe { out.set_len(start + len) };
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  /// One bit at a time down the tree, the reference the decoder is checked against.
  fn decode_bitwise(coded: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
    let mut node = 0usize;
    let mut depth = 0;
    let mut ones = true;
    for i in 0 .. coded.len() * 8 {
      let b = usize::from((coded[i / 8] >> (7 - i % 8)) & 1);
      ones &= b == 1;
      depth += 1;
      let next = TREE[node][b];
      if next >= LEAF {
        if next == LEAF + 256 {
          return Err(HpackError);
        }
        out.push((next - LEAF) as u8);
        node = 0;
        depth = 0;
        ones = true;
      } else {
        node = next as usize;
      }
    }
    if depth < 8 && ones {
      Ok(())
    } else {
      Err(HpackError)
    }
  }

  #[test]
  fn huffman_decoders_agree() {
    // Every node has both children, which the decoder takes as given.
    assert!(TREE.iter().flatten().all(|&next| next != 0));
    let mut seed = 7u64;
    let mut rnd = move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    };
    for round in 0 .. 100_000 {
      let n = (rnd() % if rnd() % 8 == 0 { 300 } else { 40 }) as usize;
      let coded: Vec<u8> = if round % 2 == 0 {
        (0 .. n).map(|_| rnd() as u8).collect()
      } else {
        let s: Vec<u8> = (0 .. n)
          .map(|_| {
            if rnd() % 8 == 0 {
              rnd() as u8
            } else {
              b'a' + (rnd() % 26) as u8
            }
          })
          .collect();
        let mut c = Vec::new();
        huffman_encode(&s, &mut c);
        if rnd() % 4 == 0 && !c.is_empty() {
          let i = (rnd() as usize) % c.len();
          c[i] ^= 1 << (rnd() % 8);
        }
        if rnd() % 8 == 0 {
          c.push(rnd() as u8);
        }
        c
      };
      let (mut want, mut got) = (Vec::new(), Vec::new());
      let result = decode_bitwise(&coded, &mut want);
      assert_eq!(huffman_decode(&coded, &mut got), result, "{coded:02x?}");
      if result.is_ok() {
        assert_eq!(got, want, "{coded:02x?}");
      }
    }
  }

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
    // The end-of-string code itself, and with a string that may end after it.
    assert_eq!(huffman_decode(&hex("ffff ffff"), &mut out), Err(HpackError));
    assert_eq!(
      huffman_decode(&hex("ffff fffc 07"), &mut out),
      Err(HpackError)
    );
    // The end-of-string code within a long string, and eight ones of padding after one.
    let mut coded = Vec::new();
    huffman_encode(&b"a".repeat(16), &mut coded);
    let long = coded.clone();
    coded.extend_from_slice(&hex("ffff fffc"));
    huffman_encode(&b"a".repeat(32), &mut coded);
    assert_eq!(huffman_decode(&coded, &mut out), Err(HpackError));
    let mut coded = long.repeat(2);
    coded.push(0xff);
    assert_eq!(huffman_decode(&coded, &mut out), Err(HpackError));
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
  fn a_block_read_in_pieces_is_the_block() {
    let headers = [
      (":method", "GET"),
      (":path", "/a/long/path?with=a&query=string"),
      ("x-custom", "value"),
      ("cookie", "a=b"),
      ("x-custom", "value"),
      ("x-big", &"z~".repeat(200)),
      ("x-empty", ""),
    ];
    // Twice, the second with what the first left in the table.
    let mut e = Encoder::default();
    let mut blocks = Vec::new();
    for _ in 0 .. 2 {
      let mut block = Vec::new();
      e.begin(&mut block);
      for (n, v) in &headers {
        e.encode(n.as_bytes(), v.as_bytes(), &mut block);
      }
      blocks.push(block);
    }
    for cut in 1 .. blocks[0].len().max(blocks[1].len()) {
      let mut d = Decoder::new(4096);
      for block in &blocks {
        let mut got = Vec::new();
        let mut started = false;
        // What is left of a piece goes before the next.
        let mut rest: Vec<u8> = Vec::new();
        for piece in block.chunks(cut) {
          rest.extend_from_slice(piece);
          let n = d
            .decode_part(&rest, &mut started, |n, v| {
              got.push((
                String::from_utf8(n.to_vec()).unwrap(),
                String::from_utf8(v.to_vec()).unwrap(),
              ));
            })
            .unwrap();
          rest.drain(.. n);
        }
        assert!(rest.is_empty(), "{cut}");
        assert_eq!(got, pairs(&headers), "{cut}");
      }
      assert_eq!(d.table.size, e.table.size);
    }
  }

  #[test]
  fn what_an_unfinished_field_needs_is_read_off_its_lengths() {
    // A literal with a new name of 3 bytes and a value of 200: a byte for what it is, one
    // for the name's length, two for the value's.
    let mut field = vec![0x00, 0x03];
    field.extend(b"x-a");
    field.extend([0x7f, 0x49]);
    field.extend([b'v'; 200]);
    let all = field.len();
    assert_eq!(all, 1 + 1 + 3 + 2 + 200);
    for have in 0 .. all {
      let needs = field_needs(&field[.. have]);
      assert!(needs > have && needs <= all, "{have}: {needs}");
      // All of it, once the lengths are in.
      if have >= 7 {
        assert_eq!(needs, all, "{have}");
      }
    }
    // Before the value's length shows, what the name takes and a byte.
    assert_eq!(field_needs(&field[.. 2]), 6);
    // A name from a table, with an index that takes two bytes.
    let mut field = vec![0x0f, 0x2f, 0x05];
    field.extend(b"hello");
    assert_eq!(field_needs(&field[.. 1]), 2);
    assert_eq!(field_needs(&field[.. 2]), 3);
    assert_eq!(field_needs(&field[.. 3]), 8);
    // A field that is all there needs more only for the next: what decodes it says so first.
    assert_eq!(field_needs(&[0x82]), 2);
    assert_eq!(field_needs(&[]), 1);
    // Lengths that are no lengths ask for another byte, at which the block fails.
    assert_eq!(field_needs(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), 8);
  }

  /// The bytes of `coded` after which decoding it one bit at a time fails: once the end-of-string
  /// code is in, or at its end if it ends with other than padding.
  fn fails_after(coded: &[u8]) -> Option<usize> {
    let mut node = 0usize;
    for i in 0 .. coded.len() * 8 {
      let next = TREE[node][usize::from((coded[i / 8] >> (7 - i % 8)) & 1)];
      if next == LEAF + 256 {
        return Some(i / 8 + 1);
      }
      node = if next >= LEAF { 0 } else { next as usize };
    }
    decode_bitwise(coded, &mut Vec::new())
      .is_err()
      .then_some(coded.len())
  }

  #[test]
  fn an_unfinished_string_fails_once_the_bytes_that_make_it_bad_are_in() {
    let mut seed = 11u64;
    let mut rnd = move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    };
    let string = |rnd: &mut dyn FnMut() -> u64| -> Vec<u8> {
      let n = (rnd() % 200) as usize;
      let mut c = Vec::new();
      if rnd().is_multiple_of(2) {
        c = (0 .. n).map(|_| rnd() as u8).collect();
      } else {
        let s: Vec<u8> = (0 .. n).map(|_| b'a' + (rnd() % 26) as u8).collect();
        huffman_encode(&s, &mut c);
        if rnd().is_multiple_of(3) && !c.is_empty() {
          let i = (rnd() as usize) % c.len();
          c[i] |= 0xff >> (rnd() % 8);
        }
      }
      c
    };
    for _ in 0 .. 20_000 {
      // A literal with a new name, both Huffman coded, or a name from the static table.
      let (name, value) = (string(&mut rnd), string(&mut rnd));
      let mut field = Vec::new();
      let mut want = None;
      if rnd().is_multiple_of(2) {
        field.push(0x00);
        write_int(&mut field, name.len(), 7, 0x80);
        let start = field.len();
        field.extend(&name);
        want = fails_after(&name).map(|n| start + n);
      } else {
        field.push(0x01);
      }
      write_int(&mut field, value.len(), 7, 0x80);
      let start = field.len();
      field.extend(&value);
      want = want.or(fails_after(&value).map(|n| start + n));
      // The field comes a few bytes at a time.
      let mut checked = Checked::default();
      let mut have = 0;
      let mut got = None;
      while have < field.len() {
        have = (have + 1 + (rnd() % 9) as usize).min(field.len());
        if check_partial(&field[.. have], &mut checked).is_err() {
          got = Some(have);
          break;
        }
      }
      // It fails with the read that brings the byte that makes it bad.
      match want {
        Some(at) => assert!(
          got.is_some_and(|got| got >= at && got < at + 9),
          "{field:02x?}"
        ),
        None => assert_eq!(got, None, "{field:02x?}"),
      }
      // A field read whole fails as the decoder fails it.
      let whole = Decoder::new(4096).decode(&field, |_, _| {}).is_err();
      assert_eq!(whole, want.is_some(), "{field:02x?}");
    }
    // The end-of-string code, thirty ones, fails a value long before its end.
    let mut field = vec![0x01, 0xff, 0x30];
    field.extend([0xff; 4]);
    let mut checked = Checked::default();
    assert!(check_partial(&field[.. 6], &mut checked).is_ok());
    assert!(check_partial(&field[.. 7], &mut checked).is_err());
    // Fields with no string pass, and a plain string is not read.
    let mut checked = Checked::default();
    assert!(check_partial(&[0xbf], &mut checked).is_ok());
    assert!(check_partial(&[0x3f, 0xe1], &mut checked).is_ok());
    assert!(check_partial(&[0x01, 0x10, 0xff, 0xff, 0xff, 0xff], &mut checked).is_ok());
  }

  #[test]
  fn a_piece_of_a_block_fails_as_soon_as_it_shows_the_block_is_bad() {
    let mut d = Decoder::new(4096);
    d.set_max_string(100);
    let read =
      |d: &mut Decoder, bytes: &[u8], started: &mut bool| d.decode_part(bytes, started, |_, _| {});
    // The start of a name, and of one that is too long whatever comes.
    assert_eq!(read(&mut d, &[0x00, 100, b'a'], &mut false), Ok(0));
    assert_eq!(
      read(&mut d, &[0x00, 101, b'a'], &mut false),
      Err(HpackError)
    );
    assert_eq!(
      read(&mut d, &[0x00, 1, b'a', 101], &mut false),
      Err(HpackError)
    );
    // An index of nothing, after a header that is read.
    let mut started = false;
    assert_eq!(
      read(&mut d, &[0x82, 0xff, 0x00], &mut started),
      Err(HpackError)
    );
    assert!(started);
    // A table size update is the block's first, in whatever piece.
    assert_eq!(read(&mut d, &[0x20], &mut false), Ok(1));
    assert_eq!(read(&mut d, &[0x20], &mut true), Err(HpackError));
    // One that comes later fails at its first byte.
    assert_eq!(read(&mut d, &[0x3f], &mut true), Err(HpackError));
    // An integer that never ends is short until it is too long: five bytes after its prefix are
    // as many as nghttp2 reads, as long as its value fits 32 bits. Bytes of nothing count.
    assert_eq!(read(&mut d, &[0x0f, 0x80, 0x80], &mut false), Ok(0));
    assert_eq!(
      read(&mut d, &[0x0f, 0x80, 0x80, 0x80, 0x80, 0x80], &mut false),
      Ok(0)
    );
    assert_eq!(
      read(
        &mut d,
        &[0x0f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80],
        &mut false
      ),
      Err(HpackError)
    );
    assert_eq!(
      read(&mut d, &[0x3f, 0x9f, 0x80, 0x80, 0x80, 0x00], &mut false),
      Ok(6)
    );
    // A length of 2^32 or more fails at the byte that makes it so.
    let mut free = Decoder::new(4096);
    let long = [0x00, 0xff, 0x80, 0x80, 0x80, 0x80, 0x0f];
    assert_eq!(read(&mut free, &long, &mut false), Ok(0));
    let past = [0x00, 0xff, 0x80, 0x80, 0x80, 0x80, 0x10];
    assert_eq!(read(&mut free, &past, &mut false), Err(HpackError));
    // One past its most is an error before it ends, as with nghttp2: an index past the tables,
    // a table size over the limit.
    assert_eq!(read(&mut d, &[0xff, 0x80], &mut false), Err(HpackError));
    assert_eq!(read(&mut d, &[0x3e], &mut false), Ok(1));
    assert_eq!(
      read(&mut d, &[0x3f, 0xff, 0xff], &mut false),
      Err(HpackError)
    );
  }

  #[test]
  fn a_static_name_is_the_first_entry_of_that_name() {
    for (name, _) in STATIC {
      let first = STATIC.iter().position(|(n, _)| n == &name).unwrap() + 1;
      assert_eq!(static_name(name), Some(first), "{}", name.escape_ascii());
      // Not what starts with it or what it starts with.
      assert_eq!(static_name(&name[.. name.len() - 1]), None);
      assert_eq!(static_name(&[name, b"e"].concat()), None);
    }
    for name in [&b""[..], b"x-custom", b":protocol", b"Server"] {
      assert_eq!(static_name(name), None);
    }
  }

  /// What the encoder writes for a header: by a search of the whole of each table.
  fn by_search(e: &Encoder, name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(i) = STATIC
      .iter()
      .position(|&(n, v)| n == name && v == value && !v.is_empty())
    {
      write_int(&mut out, i + 1, 7, 0x80);
      return out;
    }
    let mut named = STATIC.iter().position(|(n, _)| *n == name).map(|i| i + 1);
    for (i, entry) in e.table.entries.iter().enumerate() {
      if entry.name() == name {
        if entry.value() == value {
          write_int(&mut out, 62 + i, 7, 0x80);
          return out;
        }
        named = named.or(Some(62 + i));
      }
    }
    let (n, first) = match indexing(name, value, e.table.max) {
      Indexing::Index => (6, 0x40),
      Indexing::Not => (4, 0),
      Indexing::Never => (4, 0x10),
    };
    match named {
      Some(i) => write_int(&mut out, i, n, first),
      None => {
        out.push(first);
        write_string(&mut out, name, true);
      },
    }
    write_string(&mut out, value, true);
    out
  }

  #[test]
  fn a_limit_the_peer_acknowledges_is_the_limit_of_its_table_from_then_on() {
    let keep: &[u8] = &[0x40, 0x03, b'x', b'-', b'a', 0x01, b'1'];
    let read = |d: &mut Decoder, block: &[u8]| {
      let mut fields = Vec::new();
      d.decode(block, |n, v| fields.push((n.to_vec(), v.to_vec())))
        .map(|()| fields.len())
    };
    // Until then the table is as large as it was, and no larger a size can be picked.
    let mut d = Decoder::new(4096);
    assert_eq!(read(&mut d, keep), Ok(1));
    assert_eq!(read(&mut d, &[0xbe]), Ok(1));
    assert_eq!(read(&mut d, &[0x3f, 0xe1, 0xff, 0x03]), Err(HpackError));

    // A smaller limit empties the table of what does not fit, and the next block must begin by
    // picking a size, no larger than the limit.
    for (block, read_as) in [
      (&[0x20][..], Ok(0)),
      (&[0x20, 0x82], Ok(1)),
      (&[0x20, 0x20, 0x3f, 0x13, 0x82], Ok(1)),
      (&[0x3f, 0x13], Ok(0)),
      (&[0x3f, 0x14], Err(HpackError)),
      (&[0x82], Err(HpackError)),
      (&[0xbe], Err(HpackError)),
      (&[0x20, 0xbe], Err(HpackError)),
      (keep, Err(HpackError)),
    ] {
      let mut d = Decoder::new(4096);
      assert_eq!(read(&mut d, keep), Ok(1));
      d.set_limit(50);
      assert_eq!(read(&mut d, block), read_as, "{block:x?}");
      if read_as.is_ok() {
        // The size is picked once.
        assert_eq!(read(&mut d, &[0x82]), Ok(1));
      }
    }
    // What fits is kept.
    let mut d = Decoder::new(4096);
    assert_eq!(read(&mut d, keep), Ok(1));
    d.set_limit(50);
    assert_eq!(read(&mut d, &[0x3f, 0x13, 0xbe]), Ok(1));
    let mut d = Decoder::new(4096);
    assert_eq!(read(&mut d, keep), Ok(1));
    d.set_limit(30);
    assert_eq!(read(&mut d, &[0x3e, 0xbe]), Err(HpackError));

    // A size that comes in pieces is still the size that was owed.
    let mut d = Decoder::new(4096);
    d.set_limit(50);
    let mut headers = false;
    assert_eq!(d.decode_part(&[0x3f], &mut headers, |_, _| {}), Ok(0));
    assert_eq!(
      d.decode_part(&[0x3f, 0x13, 0x82], &mut headers, |_, _| {}),
      Ok(3)
    );
    assert!(headers);

    // A larger limit leaves the table as it is, and a size up to it can be picked.
    let mut d = Decoder::new(4096);
    assert_eq!(read(&mut d, keep), Ok(1));
    d.set_limit(65536);
    assert_eq!(d.table.max, 4096);
    assert_eq!(read(&mut d, &[0xbe]), Ok(1));
    assert_eq!(read(&mut d, &[0x3f, 0xe1, 0xff, 0x03, 0xbe]), Ok(1));
    assert_eq!(d.table.max, 65536);
    assert_eq!(read(&mut d, &[0x3f, 0xe2, 0xff, 0x03]), Err(HpackError));
  }

  #[test]
  fn the_encoder_keeps_no_larger_a_table_than_it_is_told() {
    // Each block is the two headers, and is read back as them.
    let headers: &[(&[u8], &[u8])] = &[(b"x-custom", b"some value"), (b"server", b"envoy")];
    let blocks = |e: &mut Encoder, d: &mut Decoder| -> Vec<usize> {
      (0 .. 2)
        .map(|_| {
          let mut out = Vec::new();
          e.begin(&mut out);
          for (name, value) in headers {
            e.encode(name, value, &mut out);
          }
          let mut read = Vec::new();
          d.decode(&out, |n, v| read.push((n.to_vec(), v.to_vec())))
            .unwrap();
          let read: Vec<(&[u8], &[u8])> = read.iter().map(|(n, v)| (&n[..], &v[..])).collect();
          assert_eq!(read, headers);
          out.len()
        })
        .collect()
    };
    // With a table, the second block is two indexes.
    let mut e = Encoder::default();
    let sizes = blocks(&mut e, &mut Decoder::new(4096));
    assert_eq!(sizes[1], 2);
    // With none, it starts by saying so, and each block has the headers in full.
    let mut e = Encoder::default();
    e.set_cap(0);
    let sizes = blocks(&mut e, &mut Decoder::new(4096));
    assert_eq!(sizes[0], sizes[1] + 1);
    assert!(sizes[1] > 10);
    // What the peer allows later does not raise it.
    e.set_limit(65536);
    let sizes = blocks(&mut e, &mut Decoder::new(4096));
    assert_eq!(sizes[0], sizes[1]);
    assert!(sizes[1] > 10);
    // A larger one is used as far as the peer allows.
    let mut e = Encoder::default();
    e.set_cap(65536);
    assert_eq!(e.table.max, 4096);
    let mut d = Decoder::new(65536);
    e.set_limit(65536);
    let sizes = blocks(&mut e, &mut d);
    assert_eq!(e.table.max, 65536);
    assert_eq!(sizes[1], 2);
    e.set_limit(100);
    blocks(&mut e, &mut d);
    assert_eq!(e.table.max, 100);
  }

  #[test]
  fn strings_are_written_as_they_are_if_huffman_coding_is_off() {
    let headers: &[(&[u8], &[u8])] = &[
      (b"x-custom", b"a value that is shorter coded"),
      (b"etag", b"v"),
    ];
    let block = |huffman: bool| {
      let mut e = Encoder::default();
      e.set_huffman(huffman);
      let mut out = Vec::new();
      e.begin(&mut out);
      for (name, value) in headers {
        e.encode(name, value, &mut out);
      }
      out
    };
    let (coded, plain) = (block(true), block(false));
    assert!(coded.len() < plain.len());
    // The strings are in the block as they are.
    let has = |block: &[u8], s: &[u8]| block.windows(s.len()).any(|w| w == s);
    assert!(has(&plain, b"x-custom") && has(&plain, b"a value that is shorter coded"));
    assert!(!has(&coded, b"x-custom"));
    // Both are the same headers to who reads them.
    for block in [coded, plain] {
      let mut read = Vec::new();
      Decoder::new(4096)
        .decode(&block, |n, v| read.push((n.to_vec(), v.to_vec())))
        .unwrap();
      let read: Vec<(&[u8], &[u8])> = read.iter().map(|(n, v)| (&n[..], &v[..])).collect();
      assert_eq!(read, headers);
    }
  }

  #[test]
  fn the_encoder_finds_in_its_table_what_a_search_of_it_does() {
    let mut seed = 11u64;
    let mut rnd = move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    };
    // Names and values of which many have one length, or differ only past their first and last
    // bytes, so that their tags are the same.
    let mut names: Vec<String> = [
      ":status",
      "content-type",
      "server",
      "date",
      "content-length",
      "set-cookie",
      "x",
      "xy",
      "x-a",
    ]
    .map(String::from)
    .to_vec();
    let mut values: Vec<String> = ["", "200", "404", "envoy", "text/plain", "0", "ab"]
      .map(String::from)
      .to_vec();
    for i in 0 .. 30 {
      names.push(format!("x-tenant-{i}"));
      names.push(format!("x-prefix-{i:04}-suffix-x"));
      values.push(format!("value-{i}"));
      values.push(format!("the-start-{i:04}-and-the-end"));
      values.push("v".repeat(i * 9));
    }
    let mut e = Encoder::default();
    let mut d = Decoder::new(4096);
    let (mut indexed, mut named, mut evicted) = (0, 0, 0);
    for _ in 0 .. 3000 {
      if rnd() % 50 == 0 {
        e.set_limit([0, 64, 100, 300, 1000, 4096, 1 << 20][(rnd() % 7) as usize]);
      }
      let mut block = Vec::new();
      e.begin(&mut block);
      let mut headers = Vec::new();
      for _ in 0 .. rnd() % 12 {
        // Half are of a few that repeat, so that the table has them.
        let (name, value) = if rnd() % 2 == 0 {
          let i = (rnd() % 40) as usize;
          (i * 5 % names.len(), i * 7 % values.len())
        } else {
          (
            (rnd() % names.len() as u64) as usize,
            (rnd() % values.len() as u64) as usize,
          )
        };
        let (name, value) = (&names[name], &values[value]);
        let expected = by_search(&e, name.as_bytes(), value.as_bytes());
        let (from, entries) = (block.len(), e.table.entries.len());
        e.encode(name.as_bytes(), value.as_bytes(), &mut block);
        assert_eq!(block[from ..], expected, "{name}: {value}");
        indexed += usize::from(expected[0] >= 0x80 + 62);
        named += usize::from((0x40 + 62 .. 0x80).contains(&expected[0]));
        evicted += usize::from(e.table.entries.len() < entries);
        headers.push((name.clone(), value.clone()));
        // The tags are those of the entries.
        assert_eq!(e.names.len(), e.table.entries.len());
        assert_eq!(e.fields.len(), e.table.entries.len());
        for (i, entry) in e.table.entries.iter().enumerate() {
          assert_eq!(e.names[i], tag(entry.name()));
          assert_eq!(
            e.fields[i],
            tag(entry.name()) ^ tag(entry.value()).rotate_left(16)
          );
        }
      }
      assert_eq!(decoded(&mut d, &block), headers);
      assert_eq!(e.table.size, d.table.size);
    }
    // Each way a header is written came up, and entries went.
    assert!(
      indexed > 500 && named > 500 && evicted > 100,
      "{indexed} {named} {evicted}"
    );
    // Names with one tag are told apart.
    assert_eq!(
      tag(b"x-prefix-0001-suffix-x"),
      tag(b"x-prefix-0002-suffix-x")
    );
    assert_ne!(tag(b"x-tenant-1"), tag(b"x-tenant-2"));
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
