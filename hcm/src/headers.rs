//! An ordered, multi-valued header map with the same ordering rules as Envoy's `HeaderMapImpl`:
//! names are stored lower-cased, and pseudo-headers (names starting with `:`) are kept ahead of
//! regular headers in insertion order.
//!
//! The bytes of every name and value live in one buffer, which the entries index, so a map costs
//! two allocations to build or clone, however many headers it has, and none once the worker kept
//! those of maps that went. Replaced and removed bytes stay in the buffer as garbage until there is
//! enough of it to compact.

use smallvec::SmallVec;

#[derive(Clone, Copy, Debug)]
/// A header in the buffer. Its `tag` is the length of the name, then whether it is a
/// pseudo-header and a mix of three of its bytes, so that a lookup passes over most names
/// without reading them.
struct Entry {
  key: u32,
  tag: u32,
  value: u32,
  value_len: u32,
}

impl Entry {
  fn key_len(&self) -> u32 {
    self.tag >> 8
  }
}

/// The bit of a `tag` that pseudo-headers have.
const PSEUDO: u32 = 0x80;

/// The `tag` of a name in any case. The first, middle and last bytes of the name go into it:
/// names of one length that a configuration numbers, such as `x-tenant-1` and `x-tenant-2`, or
/// that share a prefix, mostly differ in one of them, and a lookup among them then reads no name
/// but its own.
#[inline]
const fn tag_of(name: &[u8]) -> u32 {
  debug_assert!(name.len() < 1 << 24);
  if name.is_empty() {
    return 0;
  }
  let (first, middle, last) = (name[0], name[name.len() / 2], name[name.len() - 1]);
  // A letter's two cases differ in this bit alone, and the names compared are in either case.
  let mix = (first | 0x20) ^ (last | 0x20).rotate_left(3) ^ (middle | 0x20).rotate_left(5);
  let pseudo = if first == b':' { PSEUDO } else { 0 };
  (name.len() as u32) << 8 | pseudo | (mix & 0x7f) as u32
}

/// The bit of [`HeaderMap`]'s `present` for names with `tag`.
#[inline]
fn bit(tag: u32) -> u64 {
  1 << (tag.wrapping_mul(0x9E37_79B9) >> 26)
}

/// The headers the entries a map takes have room for at least, as most maps have about as many.
const LEAST_ENTRIES: usize = 8;

/// The most headers the entries a worker keeps have room for, so that one long map does not stay.
const MOST_ENTRIES: usize = 64;

/// The entries of maps a worker keeps, as many as the maps of a burst of streams take.
const SPARE_ENTRIES: usize = 512;

thread_local! {
  /// The entries of maps that went, for the next maps.
  static ENTRIES: std::cell::RefCell<Vec<Vec<Entry>>> =
    const { std::cell::RefCell::new(Vec::new()) };
}

/// Empty entries with room for `n`: ones this worker kept if it has some.
fn kept_entries_for(n: usize) -> Vec<Entry> {
  let mut entries = ENTRIES
    .try_with(|e| e.borrow_mut().pop())
    .ok()
    .flatten()
    .unwrap_or_default();
  entries.reserve(n.max(LEAST_ENTRIES));
  entries
}

/// Headers in insertion order. The map is small, as what holds it moves: its entries, like its
/// bytes, are in a vector the worker keeps for the next map once it goes.
#[derive(Default)]
pub struct HeaderMap {
  data: Vec<u8>,
  entries: Vec<Entry>,
  /// The bytes of `data` that no entry uses.
  garbage: usize,
  /// The bits of the names the map has, and may have had, so that a lookup of a name it does not
  /// have mostly skips the scan.
  present: u64,
  /// The keys the headers came with, when they are to go out as they came.
  case: Option<Box<KeyCase>>,
}

/// The keys a request's headers came with, which an HTTP/1 upstream then gets them with:
/// `header_key_format.stateful_formatter` with Envoy's `preserve_case` formatter. The map's own
/// names stay in lower case.
#[derive(Clone, Debug, Default)]
pub struct KeyCase {
  /// The keys as they came, one after another: the first of each name.
  bytes: Vec<u8>,
  /// The tag of each key and where it starts in `bytes`.
  keys: Vec<(u32, u32)>,
  /// `formatter_type_on_envoy_headers: PROPER_CASE`: a key that did not come with the request
  /// goes out in proper case, not as it is.
  proper_case: bool,
}

impl KeyCase {
  pub fn new(proper_case: bool) -> Self {
    Self {
      proper_case,
      ..Self::default()
    }
  }

  /// The key that came for the name of `key`.
  fn find(&self, key: &[u8]) -> Option<&[u8]> {
    let tag = tag_of(key);
    self
      .keys
      .iter()
      .filter(|(t, _)| *t == tag)
      .map(|(_, start)| &self.bytes[*start as usize ..][.. key.len()])
      .find(|k| k.eq_ignore_ascii_case(key))
  }

  /// `processKey`: keeps `key` unless one of its name came before, in whatever case.
  pub fn remember(&mut self, key: &[u8]) {
    if self.find(key).is_none() {
      self.keys.push((tag_of(key), self.bytes.len() as u32));
      self.bytes.extend_from_slice(key);
    }
  }

  /// `format`: writes `key` as it came, or else as Envoy's own headers are to go out.
  pub fn write(&self, key: &[u8], out: &mut Vec<u8>) {
    match self.find(key) {
      Some(came) => out.extend_from_slice(came),
      None if self.proper_case => write_proper_case(key, out),
      None => out.extend_from_slice(key),
    }
  }
}

/// Writes `key` in proper case (`ProperCaseHeaderKeyFormatter`): the first letter and every
/// letter after a character that is neither a letter nor a digit is upper case.
pub fn write_proper_case(key: &[u8], out: &mut Vec<u8>) {
  let mut capitalize = true;
  for &c in key {
    out.push(
      if capitalize {
        c.to_ascii_uppercase()
      } else {
        c
      },
    );
    capitalize = !c.is_ascii_alphanumeric();
  }
}

impl Clone for HeaderMap {
  fn clone(&self) -> Self {
    let mut map = HeaderMap::with_capacity(self.entries.len(), self.data.len());
    map.data.extend_from_slice(&self.data);
    map.entries.extend_from_slice(&self.entries);
    map.garbage = self.garbage;
    map.present = self.present;
    map.case = self.case.clone();
    map
  }
}

impl Drop for HeaderMap {
  /// The worker keeps the map's buffer and spilled entries for the next maps.
  fn drop(&mut self) {
    if self.data.capacity() > 0 {
      crate::spare::keep_buffer(std::mem::take(&mut self.data));
    }
    if self.entries.capacity() > 0 && self.entries.capacity() <= MOST_ENTRIES {
      let mut entries = std::mem::take(&mut self.entries);
      entries.clear();
      let _ = ENTRIES.try_with(|e| {
        let mut e = e.borrow_mut();
        if e.capacity() == 0 {
          e.reserve_exact(SPARE_ENTRIES);
        }
        if e.len() < SPARE_ENTRIES {
          e.push(entries);
        }
      });
    }
  }
}

/// The decimal digits of `n`, written at the end of `buf`.
pub(crate) fn digits(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
  let mut at = buf.len();
  loop {
    at -= 1;
    buf[at] = b'0' + (n % 10) as u8;
    n /= 10;
    if n == 0 {
      return &buf[at ..];
    }
  }
}

/// A map with no headers, for borrowing where there is none.
pub static NO_HEADERS: HeaderMap = HeaderMap::new();

impl PartialEq for HeaderMap {
  fn eq(&self, other: &Self) -> bool {
    self.iter().eq(other.iter())
  }
}

impl Eq for HeaderMap {}

impl std::fmt::Debug for HeaderMap {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("HeaderMap")
      .field(
        "entries",
        &self
          .iter()
          .map(|(k, v)| (String::from_utf8_lossy(k), String::from_utf8_lossy(v)))
          .collect::<Vec<_>>(),
      )
      .finish()
  }
}

/// Whether two header names are the same, ignoring case. Most names that are compared differ, and
/// most of those in their first letter or length, which this finds before it reads the rest.
#[inline]
fn name_eq(a: &[u8], b: &[u8]) -> bool {
  match (a.first(), b.first()) {
    (Some(x), Some(y)) => {
      a.len() == b.len() && (x | 0x20) == (y | 0x20) && (a == b || a.eq_ignore_ascii_case(b))
    },
    _ => a.is_empty() && b.is_empty(),
  }
}

impl HeaderMap {
  pub const fn new() -> Self {
    Self {
      data: Vec::new(),
      entries: Vec::new(),
      garbage: 0,
      present: 0,
      case: None,
    }
  }

  /// A map with room for `headers` headers of `bytes` bytes in all.
  pub fn with_capacity(headers: usize, bytes: usize) -> Self {
    Self {
      data: if bytes > 0 {
        crate::spare::buffer(bytes)
      } else {
        Vec::new()
      },
      entries: if headers > 0 {
        kept_entries_for(headers)
      } else {
        Vec::new()
      },
      garbage: 0,
      present: 0,
      case: None,
    }
  }

  /// Room for `n` more bytes in the buffer, one the worker kept if the map has none yet.
  #[inline]
  fn room(&mut self, n: usize) {
    if self.data.capacity() == 0 {
      self.data = crate::spare::buffer(n);
    } else {
      self.data.reserve(n);
    }
  }

  /// Room for one more header, in entries the worker kept if the map has none yet.
  #[inline]
  fn room_for_entry(&mut self) {
    if self.entries.capacity() == 0 {
      self.entries = kept_entries_for(LEAST_ENTRIES);
    }
  }

  /// The keys the headers came with, when they are to go out as they came.
  pub fn key_case(&self) -> Option<&KeyCase> {
    self.case.as_deref()
  }

  /// Sets, or with `None` forgets, the keys the headers came with.
  pub fn set_key_case(&mut self, case: Option<KeyCase>) {
    self.case = case.map(Box::new);
  }

  pub fn len(&self) -> usize {
    self.entries.len()
  }

  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  /// Whether `e` is the header `key` names, in any case.
  #[inline]
  fn matches(&self, e: &Entry, tag: u32, key: &[u8]) -> bool {
    e.tag == tag && {
      let name = self.key_of(e);
      name == key || name.eq_ignore_ascii_case(key)
    }
  }

  fn key_of(&self, e: &Entry) -> &[u8] {
    &self.data[e.key as usize .. (e.key + e.key_len()) as usize]
  }

  fn value_of(&self, e: &Entry) -> &[u8] {
    &self.data[e.value as usize .. (e.value + e.value_len) as usize]
  }

  /// The headers as owned name and value pairs.
  pub fn pairs(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
    self.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
  }

  pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
    self
      .entries
      .iter()
      .map(|e| (self.key_of(e), self.value_of(e)))
  }

  fn pseudo_end(&self) -> usize {
    self
      .entries
      .iter()
      .position(|e| e.tag & PSEUDO == 0)
      .unwrap_or(self.entries.len())
  }

  /// Appends `key`, lower-cased, and `value` to the buffer.
  fn push_bytes(&mut self, key: &[u8], value: &[u8]) -> Entry {
    let start = self.data.len();
    self.room(key.len() + value.len());
    // The name is copied, then lower-cased where it is, several bytes at a time.
    crate::append::append(&mut self.data, key);
    self.data[start ..].make_ascii_lowercase();
    crate::append::append(&mut self.data, value);
    Entry {
      key: start as u32,
      tag: tag_of(key),
      value: (start + key.len()) as u32,
      value_len: value.len() as u32,
    }
  }

  /// [`HeaderMap::add`] with a number, written without an allocation.
  pub fn add_num(&mut self, key: &[u8], value: impl Into<u64>) {
    self.add(key, digits(value.into(), &mut [0; 20]));
  }

  /// [`HeaderMap::set_in_place`] with a number, written without an allocation.
  pub fn set_in_place_num(&mut self, key: &[u8], value: impl Into<u64>) {
    self.set_in_place(key, digits(value.into(), &mut [0; 20]));
  }

  pub fn add(&mut self, key: &[u8], value: &[u8]) {
    let entry = self.push_bytes(key, value);
    self.room_for_entry();
    self.present |= bit(entry.tag);
    // Pseudo-headers mostly come before the others, which they otherwise go ahead of.
    let pseudo = |e: &Entry| e.tag & PSEUDO != 0;
    if key.first() == Some(&b':') && !self.entries.last().is_none_or(pseudo) {
      let at = self.pseudo_end();
      self.entries.insert(at, entry);
    } else {
      self.entries.push(entry);
    }
  }

  /// Replaces every value of `key` with a single `value`, appended in insertion order as Envoy's
  /// `setCopy` does.
  pub fn set(&mut self, key: &[u8], value: &[u8]) {
    self.remove(key);
    self.add(key, value);
  }

  /// Gives the entry at `pos` the value `value`, in place when it fits.
  fn replace_value(&mut self, pos: usize, value: &[u8]) {
    let e = self.entries[pos];
    if value.len() <= e.value_len as usize {
      let at = e.value as usize;
      self.data[at .. at + value.len()].copy_from_slice(value);
      self.garbage += e.value_len as usize - value.len();
      self.entries[pos].value_len = value.len() as u32;
    } else {
      self.garbage += e.value_len as usize;
      self.entries[pos].value = self.data.len() as u32;
      self.entries[pos].value_len = value.len() as u32;
      self.data.extend_from_slice(value);
    }
    self.compact_if_needed();
  }

  /// Appends `delimiter` and `value` to the value of the entry at `pos`.
  fn extend_value(&mut self, pos: usize, delimiter: &[u8], value: &[u8]) {
    let e = self.entries[pos];
    let start = self.data.len();
    self
      .data
      .extend_from_within(e.value as usize .. (e.value + e.value_len) as usize);
    self.data.extend_from_slice(delimiter);
    self.data.extend_from_slice(value);
    self.garbage += e.value_len as usize;
    self.entries[pos].value = start as u32;
    self.entries[pos].value_len = (self.data.len() - start) as u32;
    self.compact_if_needed();
  }

  fn compact_if_needed(&mut self) {
    if self.garbage < 256 || self.garbage * 2 < self.data.len() {
      return;
    }
    let mut data = crate::spare::buffer(self.data.len() - self.garbage);
    for e in &mut self.entries {
      let key = data.len();
      data.extend_from_slice(&self.data[e.key as usize .. (e.key + e.key_len()) as usize]);
      let value = data.len();
      data.extend_from_slice(&self.data[e.value as usize .. (e.value + e.value_len) as usize]);
      e.key = key as u32;
      e.value = value as u32;
    }
    crate::spare::keep_buffer(std::mem::replace(&mut self.data, data));
    self.garbage = 0;
  }

  /// Replaces the value of the first `key` in place, or adds it. Used for pseudo-headers and
  /// framing headers that keep their position, as Envoy's inline `setReference*` setters do.
  pub fn set_in_place(&mut self, key: &[u8], value: &[u8]) {
    if let Some(pos) = self.position(key) {
      self.replace_value(pos, value);
      let tag = tag_of(key);
      let mut i = pos + 1;
      while i < self.entries.len() {
        if self.matches(&self.entries[i], tag, key) {
          self.remove_at(i);
        } else {
          i += 1;
        }
      }
    } else {
      self.add(key, value);
    }
  }

  fn remove_at(&mut self, i: usize) {
    let e = self.entries.remove(i);
    self.garbage += (e.key_len() + e.value_len) as usize;
  }

  /// Adds a header Envoy keeps inline: a repeated value joins the first after `,`, as
  /// `HeaderMapImpl::addCopy` does for inline headers. An empty repeated value is dropped.
  pub fn add_inline(&mut self, key: &[u8], value: &[u8]) {
    match self.position(key) {
      Some(_) if value.is_empty() => {},
      Some(pos) if self.entries[pos].value_len == 0 => self.replace_value(pos, value),
      Some(pos) => self.extend_value(pos, b",", value),
      None => self.add(key, value),
    }
  }

  /// Adds a request header, joining repeated values of headers Envoy keeps inline.
  pub fn add_request_header(&mut self, key: &[u8], value: &[u8]) {
    if INLINE_REQUEST.has(key) {
      self.add_inline(key, value);
    } else {
      self.add(key, value);
    }
  }

  /// [`HeaderMap::add_request_header`], telling what Envoy's `HeaderMapImpl::byteSize` grows by
  /// for it: the name and the value, or what the value adds to the one it joins.
  pub fn add_request_header_sized(&mut self, key: &[u8], value: &[u8]) -> usize {
    self.add_sized(INLINE_REQUEST.has(key), key, value)
  }

  /// [`HeaderMap::add_response_header`], telling what Envoy's `byteSize` grows by for it.
  pub fn add_response_header_sized(&mut self, key: &[u8], value: &[u8]) -> usize {
    self.add_sized(INLINE_RESPONSE.has(key), key, value)
  }

  /// [`HeaderMap::add_response_trailer`], telling what Envoy's `byteSize` grows by for it.
  pub fn add_response_trailer_sized(&mut self, key: &[u8], value: &[u8]) -> usize {
    self.add_sized(is_inline(&["grpc-message", "grpc-status"], key), key, value)
  }

  fn add_sized(&mut self, inline: bool, key: &[u8], value: &[u8]) -> usize {
    if !inline {
      self.add(key, value);
      return key.len() + value.len();
    }
    match self.position(key) {
      Some(_) if value.is_empty() => 0,
      Some(pos) if self.entries[pos].value_len == 0 => {
        self.replace_value(pos, value);
        value.len()
      },
      Some(pos) => {
        self.extend_value(pos, b",", value);
        value.len() + 1
      },
      None => {
        self.add(key, value);
        key.len() + value.len()
      },
    }
  }

  /// Adds a response header, joining repeated values of headers Envoy keeps inline.
  pub fn add_response_header(&mut self, key: &[u8], value: &[u8]) {
    if INLINE_RESPONSE.has(key) {
      self.add_inline(key, value);
    } else {
      self.add(key, value);
    }
  }

  /// Adds a response trailer; only the gRPC status and message are inline in trailers.
  pub fn add_response_trailer(&mut self, key: &[u8], value: &[u8]) {
    if is_inline(&["grpc-message", "grpc-status"], key) {
      self.add_inline(key, value);
    } else {
      self.add(key, value);
    }
  }

  /// Appends `value` to the first `key`'s value after `delimiter`, or adds it, as Envoy's
  /// inline `append*` setters do.
  pub fn append_value(&mut self, key: &[u8], value: &[u8], delimiter: &[u8]) {
    match self.position(key) {
      Some(pos) if self.entries[pos].value_len != 0 => self.extend_value(pos, delimiter, value),
      Some(pos) => self.replace_value(pos, value),
      None => self.add(key, value),
    }
  }

  pub fn remove(&mut self, key: &[u8]) -> bool {
    if self.position(key).is_none() {
      return false;
    }
    self.remove_if(|k| name_eq(k, key));
    true
  }

  /// Removes the headers whose names `f` picks.
  pub fn remove_if(&mut self, mut f: impl FnMut(&[u8]) -> bool) {
    let (data, garbage) = (&self.data, &mut self.garbage);
    let before = self.entries.len();
    let mut present = 0;
    self.entries.retain(|e| {
      let key = &data[e.key as usize .. (e.key + e.key_len()) as usize];
      let drop = f(key);
      if drop {
        *garbage += (e.key_len() + e.value_len) as usize;
      } else {
        present |= bit(e.tag);
      }
      !drop
    });
    self.present = present;
    if before != self.entries.len() {
      self.compact_if_needed();
    }
  }

  /// The entries a lookup of names with `tag` scans: none when no name the map has shares its
  /// bit.
  #[inline]
  fn scanned(&self, tag: u32) -> &[Entry] {
    if self.present & bit(tag) == 0 {
      &[]
    } else {
      &self.entries
    }
  }

  fn position(&self, key: &[u8]) -> Option<usize> {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .position(|e| self.matches(e, tag, key))
  }

  pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .find(|e| self.matches(e, tag, key))
      .map(|e| self.value_of(e))
  }

  pub fn get_nth(&self, key: &[u8], index: usize) -> Option<&[u8]> {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .filter(|e| self.matches(e, tag, key))
      .nth(index)
      .map(|e| self.value_of(e))
  }

  /// [`HeaderMap::get_nth`] and [`HeaderMap::count`], in one pass.
  pub fn nth_and_count(&self, key: &[u8], index: usize) -> (Option<&[u8]>, usize) {
    let tag = tag_of(key);
    let mut nth = None;
    let mut count = 0;
    for e in self
      .scanned(tag)
      .iter()
      .filter(|e| self.matches(e, tag, key))
    {
      if count == index {
        nth = Some(self.value_of(e));
      }
      count += 1;
    }
    (nth, count)
  }

  pub fn get_all(&self, key: &[u8]) -> Vec<&[u8]> {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .filter(|e| self.matches(e, tag, key))
      .map(|e| self.value_of(e))
      .collect()
  }

  /// The values of the headers `key` names, in order, without a vector of them: what looks at
  /// each value once, as a route's header matchers do for every request, allocates nothing.
  pub fn values<'a>(&'a self, key: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .filter(move |e| self.matches(e, tag, key))
      .map(|e| self.value_of(e))
  }

  /// [`HeaderMap::get_all`], without allocating for the first two.
  pub fn get_all_inline(&self, key: &[u8]) -> SmallVec<[&[u8]; 2]> {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .filter(|e| self.matches(e, tag, key))
      .map(|e| self.value_of(e))
      .collect()
  }

  pub fn count(&self, key: &[u8]) -> usize {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .filter(|e| self.matches(e, tag, key))
      .count()
  }

  pub fn contains(&self, key: &[u8]) -> bool {
    self.position(key).is_some()
  }

  /// Returns whether any comma-separated token of any `key` value equals `token`,
  /// case-insensitively.
  pub fn has_token(&self, key: &[u8], token: &[u8]) -> bool {
    let tag = tag_of(key);
    self
      .scanned(tag)
      .iter()
      .filter(|e| self.matches(e, tag, key))
      .any(|e| {
        self
          .value_of(e)
          .split(|b| *b == b',')
          .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
      })
  }
}

fn is_inline(list: &[&str], key: &[u8]) -> bool {
  list
    .binary_search_by(|n| n.bytes().cmp(key.iter().map(u8::to_ascii_lowercase)))
    .is_ok()
}

/// A sorted list of names with the bits of their tags, by which a key that is none of them is
/// mostly told without a search.
struct Names {
  names: &'static [&'static str],
  tags: [u64; 4],
}

impl Names {
  const fn new(names: &'static [&'static str]) -> Self {
    let mut tags = [0; 4];
    let mut i = 0;
    while i < names.len() {
      let slot = Self::slot(names[i].as_bytes());
      tags[slot >> 6] |= 1 << (slot & 63);
      i += 1;
    }
    Self { names, tags }
  }

  /// One of 256 bits for the tag of `key`.
  #[inline]
  const fn slot(key: &[u8]) -> usize {
    (tag_of(key).wrapping_mul(0x9E37_79B9) >> 24) as usize
  }

  /// Whether `key`, in any case, is one of the names.
  #[inline]
  fn has(&self, key: &[u8]) -> bool {
    let slot = Self::slot(key);
    self.tags[slot >> 6] & (1 << (slot & 63)) != 0 && is_inline(self.names, key)
  }
}

static INLINE_REQUEST: Names = Names::new(INLINE_REQUEST_HEADERS);
static INLINE_RESPONSE: Names = Names::new(INLINE_RESPONSE_HEADERS);

/// The request headers Envoy keeps inline: its built-in ones and those its extensions register
/// with `RegisterCustomInlineHeader`. Sorted.
const INLINE_REQUEST_HEADERS: &[&str] = &[
  ":authority",
  ":method",
  ":path",
  ":protocol",
  ":scheme",
  "accept",
  "accept-encoding",
  "access-control-request-headers",
  "access-control-request-method",
  "access-control-request-private-network",
  "authentication",
  "authorization",
  "cache-control",
  "cdn-loop",
  "connection",
  "content-encoding",
  "content-length",
  "content-type",
  "expect",
  "grpc-accept-encoding",
  "grpc-timeout",
  "if-match",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "if-unmodified-since",
  "keep-alive",
  "origin",
  "pragma",
  "proxy-connection",
  "proxy-status",
  "referer",
  "te",
  "transfer-encoding",
  "upgrade",
  "user-agent",
  "via",
  "x-client-trace-id",
  "x-envoy-attempt-count",
  "x-envoy-decorator-operation",
  "x-envoy-downstream-service-cluster",
  "x-envoy-downstream-service-node",
  "x-envoy-expected-rq-timeout-ms",
  "x-envoy-external-address",
  "x-envoy-force-trace",
  "x-envoy-hedge-on-per-try-timeout",
  "x-envoy-internal",
  "x-envoy-ip-tags",
  "x-envoy-is-timeout-retry",
  "x-envoy-max-retries",
  "x-envoy-original-host",
  "x-envoy-original-path",
  "x-envoy-original-url",
  "x-envoy-retriable-header-names",
  "x-envoy-retriable-status-codes",
  "x-envoy-retry-grpc-on",
  "x-envoy-retry-on",
  "x-envoy-upstream-alt-stat-name",
  "x-envoy-upstream-rq-per-try-timeout-ms",
  "x-envoy-upstream-rq-timeout-alt-response",
  "x-envoy-upstream-rq-timeout-ms",
  "x-envoy-upstream-stream-duration-ms",
  "x-forwarded-client-cert",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-port",
  "x-forwarded-proto",
  "x-request-id",
];

/// The response headers Envoy keeps inline, as for requests. Sorted.
const INLINE_RESPONSE_HEADERS: &[&str] = &[
  ":status",
  "access-control-allow-credentials",
  "access-control-allow-headers",
  "access-control-allow-methods",
  "access-control-allow-origin",
  "access-control-allow-private-network",
  "access-control-expose-headers",
  "access-control-max-age",
  "age",
  "cache-control",
  "connection",
  "content-encoding",
  "content-length",
  "content-type",
  "date",
  "etag",
  "expires",
  "grpc-message",
  "grpc-status",
  "keep-alive",
  "last-modified",
  "location",
  "proxy-connection",
  "proxy-status",
  "server",
  "transfer-encoding",
  "upgrade",
  "vary",
  "via",
  "x-envoy-attempt-count",
  "x-envoy-decorator-operation",
  "x-envoy-degraded",
  "x-envoy-immediate-health-check-fail",
  "x-envoy-ratelimited",
  "x-envoy-upstream-canary",
  "x-envoy-upstream-healthchecked-cluster",
  "x-envoy-upstream-service-time",
  "x-request-id",
];

#[cfg(test)]
mod tests {

  #[test]
  fn key_case_keeps_the_first_key_of_each_name() {
    let mut case = KeyCase::new(false);
    for key in ["Host", "X-Foo", "x-foo", "x-bar", "X-Bar", "X-FOO", "X-Fop"] {
      case.remember(key.as_bytes());
    }
    let written = |case: &KeyCase, key: &str| {
      let mut out = Vec::new();
      case.write(key.as_bytes(), &mut out);
      String::from_utf8(out).unwrap()
    };
    assert_eq!(written(&case, "host"), "Host");
    assert_eq!(written(&case, "x-foo"), "X-Foo");
    // The first of a name came in lower case, so the name goes out so.
    assert_eq!(written(&case, "x-bar"), "x-bar");
    assert_eq!(written(&case, "x-fop"), "X-Fop");
    // A key that did not come goes out as it is, or in proper case if asked.
    assert_eq!(written(&case, "x-envoy-added"), "x-envoy-added");
    let mut proper = KeyCase::new(true);
    proper.remember(b"X-fOO");
    assert_eq!(written(&proper, "x-foo"), "X-fOO");
    assert_eq!(written(&proper, "x-envoy-added_by1x"), "X-Envoy-Added_By1x");
  }

  #[test]
  fn a_copy_of_a_map_keeps_the_keys_it_came_with() {
    let mut h = HeaderMap::new();
    h.add(b"X-Foo", b"1");
    assert!(h.key_case().is_none());
    let mut case = KeyCase::new(false);
    case.remember(b"X-Foo");
    h.set_key_case(Some(case));
    let copy = h.clone();
    assert_eq!(copy, h);
    let mut out = Vec::new();
    copy.key_case().unwrap().write(b"x-foo", &mut out);
    assert_eq!(out, b"X-Foo");
    // The names of the map itself stay in lower case.
    assert_eq!(copy.iter().next(), Some((&b"x-foo"[..], &b"1"[..])));
    h.set_key_case(None);
    assert!(h.key_case().is_none());
  }

  use super::*;
  use crate::spare::kept_buffers;

  fn kept_entries() -> usize {
    ENTRIES.with_borrow(Vec::len)
  }

  fn numbered(n: u64) -> HeaderMap {
    let mut map = HeaderMap::new();
    for i in 0 .. n {
      map.add_num(b"x-n", i);
    }
    map
  }

  #[test]
  fn a_map_takes_the_buffer_and_entries_of_one_that_went() {
    let map = numbered(8);
    assert!(map.entries.capacity() >= LEAST_ENTRIES);
    assert_eq!((kept_buffers(), kept_entries()), (0, 0));
    drop(map);
    assert_eq!((kept_buffers(), kept_entries()), (1, 1));
    let next = numbered(8);
    assert_eq!((kept_buffers(), kept_entries()), (0, 0), "built one by one");
    let copy = next.clone();
    assert_eq!(copy, next);
    drop(next);
    let sized = HeaderMap::with_capacity(16, 100);
    assert_eq!(
      (kept_buffers(), kept_entries()),
      (0, 0),
      "with room for them"
    );
    assert!(sized.entries.capacity() >= 16 && sized.data.capacity() >= 100);
    drop((copy, sized));
    assert_eq!((kept_buffers(), kept_entries()), (2, 2));
    // A map of one header takes kept entries too, and gives them back; the entries a map of too
    // many grew are not kept.
    let one = numbered(1);
    assert_eq!((kept_buffers(), kept_entries()), (1, 1));
    assert!(one.entries.capacity() >= LEAST_ENTRIES);
    drop(one);
    assert_eq!((kept_buffers(), kept_entries()), (2, 2));
    drop(numbered(MOST_ENTRIES as u64 + 1));
    assert_eq!((kept_buffers(), kept_entries()), (2, 1));
    // Nothing is taken for a map with nothing in it.
    let empty = HeaderMap::with_capacity(0, 0);
    assert_eq!((empty.data.capacity(), kept_buffers()), (0, 2));
    assert_eq!(empty.clone().data.capacity(), 0);
  }

  #[test]
  fn compacting_a_map_moves_its_bytes_to_a_kept_buffer_and_keeps_the_old_one() {
    let mut map = HeaderMap::new();
    map.add(b"a", &[b'x'; 300]);
    map.add(b"b", b"y");
    drop(numbered(1));
    let was = kept_buffers();
    map.remove(b"a");
    assert_eq!(map.garbage, 0, "compacted");
    assert_eq!(kept_buffers(), was, "one taken, one kept");
    assert_eq!(map.get(b"b"), Some(&b"y"[..]));
  }

  #[test]
  fn names_compare_without_case_and_only_whole() {
    assert!(name_eq(b"Content-Length", b"content-length"));
    assert!(name_eq(b":path", b":PATH"));
    assert!(name_eq(b"", b""));
    assert!(!name_eq(b"", b"a"));
    assert!(!name_eq(b"a", b""));
    assert!(!name_eq(b"x-a", b"x-ab"));
    assert!(!name_eq(b"x-a", b"x-b"));
    // Bytes that differ from a letter by the case bit alone are not that letter.
    assert!(!name_eq(b"@", b"`"));
    assert!(!name_eq(b"[x", b"{x"));
  }

  #[test]
  fn removing_a_name_that_is_absent_changes_nothing() {
    let mut h = HeaderMap::new();
    h.add(b"a", b"1");
    h.add(b"B", b"2");
    assert!(!h.remove(b"c"));
    assert!(h.remove(b"b"));
    assert!(!h.remove(b"b"));
    assert_eq!(h.pairs().len(), 1);
  }

  #[test]
  fn inline_headers_join_repeated_values() {
    let mut h = HeaderMap::new();
    h.add_request_header(b"Cache-Control", b"a");
    h.add_request_header(b"x-other", b"1");
    h.add_request_header(b"cache-control", b"b");
    h.add_request_header(b"cache-control", b"");
    h.add_request_header(b"x-other", b"2");
    h.add_request_header(b"accept", b"");
    h.add_request_header(b"accept", b"x");
    h.add_request_header(b"date", b"d1");
    h.add_request_header(b"date", b"d2");
    assert_eq!(
      h.pairs(),
      [
        (b"cache-control".to_vec(), b"a,b".to_vec()),
        (b"x-other".to_vec(), b"1".to_vec()),
        (b"x-other".to_vec(), b"2".to_vec()),
        (b"accept".to_vec(), b"x".to_vec()),
        (b"date".to_vec(), b"d1".to_vec()),
        (b"date".to_vec(), b"d2".to_vec()),
      ]
    );
    let mut h = HeaderMap::new();
    h.add_response_header(b"date", b"d1");
    h.add_response_header(b"date", b"d2");
    h.add_response_header(b"user-agent", b"u1");
    h.add_response_header(b"user-agent", b"u2");
    h.add_response_trailer(b"grpc-status", b"0");
    h.add_response_trailer(b"grpc-status", b"1");
    h.add_response_trailer(b"vary", b"a");
    h.add_response_trailer(b"vary", b"b");
    assert_eq!(h.get(b"date"), Some(&b"d1,d2"[..]));
    assert_eq!(h.count(b"user-agent"), 2);
    assert_eq!(h.get(b"grpc-status"), Some(&b"0,1"[..]));
    assert_eq!(h.count(b"vary"), 2);
  }

  #[test]
  fn inline_header_lists_are_sorted() {
    for list in [INLINE_REQUEST_HEADERS, INLINE_RESPONSE_HEADERS] {
      assert!(list.windows(2).all(|w| w[0] < w[1]));
    }
  }

  #[test]
  fn pseudo_headers_stay_first() {
    let mut h = HeaderMap::new();
    h.add(b"Host", b"a");
    h.add(b":method", b"GET");
    h.add(b"x", b"1");
    h.add(b":path", b"/");
    let keys: Vec<&[u8]> = h.iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![&b":method"[..], b":path", b"host", b"x"]);
    let mut h = HeaderMap::new();
    h.add(b":method", b"GET");
    h.add(b":path", b"/");
    h.add(b"host", b"a");
    h.add(b":scheme", b"http");
    h.add(b"x", b"1");
    let keys: Vec<&[u8]> = h.iter().map(|(k, _)| k).collect();
    assert_eq!(
      keys,
      vec![&b":method"[..], b":path", b":scheme", b"host", b"x"]
    );
    assert_eq!(h.get(b":scheme"), Some(&b"http"[..]));
  }

  #[test]
  fn set_replaces_all_values_and_appends() {
    let mut h = HeaderMap::new();
    h.add(b"a", b"1");
    h.add(b"b", b"2");
    h.add(b"a", b"3");
    h.set(b"A", b"4");
    assert_eq!(
      h.pairs(),
      [
        (b"b".to_vec(), b"2".to_vec()),
        (b"a".to_vec(), b"4".to_vec())
      ]
    );
  }

  #[test]
  fn set_in_place_keeps_position() {
    let mut h = HeaderMap::new();
    h.add(b"a", b"1");
    h.add(b"b", b"2");
    h.add(b"a", b"3");
    h.set_in_place(b"a", b"4");
    assert_eq!(
      h.pairs(),
      [
        (b"a".to_vec(), b"4".to_vec()),
        (b"b".to_vec(), b"2".to_vec())
      ]
    );
    h.set_in_place(b"c", b"5");
    assert_eq!(h.get(b"c"), Some(&b"5"[..]));
  }

  #[test]
  fn numbers_are_written_as_decimal() {
    let mut h = HeaderMap::new();
    for (i, n) in [0_u64, 7, 10, 99, 1234567890, u64::MAX]
      .into_iter()
      .enumerate()
    {
      h.add_num(format!("a{i}").as_bytes(), n);
      h.set_in_place_num(format!("b{i}").as_bytes(), n);
      assert_eq!(
        h.get(format!("a{i}").as_bytes()),
        Some(n.to_string().as_bytes())
      );
      assert_eq!(
        h.get(format!("b{i}").as_bytes()),
        Some(n.to_string().as_bytes())
      );
    }
    h.set_in_place_num(b"a1", 8_u32);
    assert_eq!(h.get(b"a1"), Some(&b"8"[..]));
  }

  #[test]
  fn compaction_keeps_order_and_values() {
    let mut h = HeaderMap::new();
    h.add(b":path", b"/");
    for i in 0 .. 50 {
      h.add(format!("x-{i}").as_bytes(), &[b'a'; 40]);
    }
    for round in 0 .. 20 {
      h.set_in_place(b"x-3", &vec![b'0' + (round % 10) as u8; 100 + round]);
      h.append_value(b"x-4", b"more", b",");
    }
    for i in 10 .. 50 {
      h.remove(format!("x-{i}").as_bytes());
    }
    assert!(h.garbage < h.data.len());
    assert_eq!(h.len(), 11);
    assert_eq!(h.iter().next().unwrap().0, b":path");
    assert_eq!(h.get(b"x-3").unwrap().len(), 119);
    assert_eq!(h.get(b"x-4").unwrap().len(), 40 + 20 * 5);
    assert_eq!(h.get(b"x-9"), Some(&[b'a'; 40][..]));
    assert_eq!(h.clone(), h);
  }

  #[test]
  fn shorter_values_replace_in_place_and_empty_values_work() {
    let mut h = HeaderMap::new();
    h.add(b"a", b"long-value");
    h.set_in_place(b"a", b"x");
    assert_eq!(h.get(b"a"), Some(&b"x"[..]));
    h.set_in_place(b"a", b"");
    assert_eq!(h.get(b"a"), Some(&b""[..]));
    h.append_value(b"a", b"v", b",");
    assert_eq!(h.get(b"a"), Some(&b"v"[..]));
    h.add(b"", b"empty-name");
    assert_eq!(h.get(b""), Some(&b"empty-name"[..]));
  }

  #[test]
  fn the_nth_value_and_the_count_come_in_one_pass() {
    let mut h = HeaderMap::new();
    assert_eq!(h.nth_and_count(b"x-foo", 0), (None, 0));
    h.add(b"X-Foo", b"1");
    h.add(b"x-bar", b"b");
    h.add(b"x-foo", b"2");
    h.add(b"x-fo", b"short");
    for index in 0 .. 3 {
      assert_eq!(
        h.nth_and_count(b"X-FOO", index),
        (h.get_nth(b"x-foo", index), h.count(b"x-foo")),
        "{index}"
      );
    }
    assert_eq!(h.nth_and_count(b"x-foo", 1), (Some(&b"2"[..]), 2));
    assert_eq!(h.nth_and_count(b"x-foo", 2), (None, 2));
    assert_eq!(h.nth_and_count(b"x-missing", 0), (None, 0));
    h.add(b"x-foo", b"3");
    for key in [&b"x-foo"[..], b"X-Bar", b"x-missing"] {
      assert_eq!(h.get_all_inline(key).as_slice(), h.get_all(key).as_slice());
      assert_eq!(h.values(key).collect::<Vec<_>>(), h.get_all(key));
    }
    assert!(h.get_all_inline(b"x-foo").spilled(), "a third value spills");
  }

  #[test]
  fn lookups_are_case_insensitive() {
    let mut h = HeaderMap::new();
    h.add(b"X-Foo", b"1");
    h.add(b"x-foo", b"2");
    assert_eq!(h.get(b"X-FOO"), Some(&b"1"[..]));
    assert_eq!(h.get_nth(b"x-foo", 1), Some(&b"2"[..]));
    assert_eq!(h.get_nth(b"x-foo", 2), None);
    assert_eq!(h.count(b"x-foo"), 2);
    assert_eq!(h.get_all(b"x-foo"), vec![&b"1"[..], b"2"]);
    assert!(h.remove(b"X-Foo"));
    assert!(!h.remove(b"x-foo"));
    assert!(h.is_empty());
  }

  #[test]
  fn lookups_find_what_a_scan_finds_as_names_come_and_go() {
    let names: Vec<Vec<u8>> = (0 .. 120u32)
      .map(|i| {
        let mut n = vec![b"axXc:-"[(i % 6) as usize]];
        n.extend(std::iter::repeat_n(b'a' + (i % 7) as u8, (i % 23) as usize));
        if i % 5 == 0 {
          n.make_ascii_uppercase();
        }
        n
      })
      .collect();
    let mut model: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut h = HeaderMap::new();
    let mut seed = 7u64;
    for step in 0 .. 3000u32 {
      seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
      let name = &names[(seed >> 33) as usize % names.len()];
      let lower = name.to_ascii_lowercase();
      let value = step.to_string().into_bytes();
      match (seed >> 20) % 8 {
        0 ..= 2 => {
          h.add(name, &value);
          model.push((lower.clone(), value));
        },
        3 => {
          h.remove(name);
          model.retain(|(k, _)| *k != lower);
        },
        4 => {
          let first = lower.first().copied();
          h.remove_if(|k| k.first().copied() == first);
          model.retain(|(k, _)| k.first().copied() != first);
        },
        5 => h = h.clone(),
        6 if model.len() > 12 => {
          h.remove_if(|_| true);
          model.clear();
          assert_eq!(h.present, 0);
        },
        _ => {},
      }
      for n in &names {
        let l = n.to_ascii_lowercase();
        let all: Vec<&[u8]> = model
          .iter()
          .filter(|(k, _)| *k == l)
          .map(|(_, v)| &v[..])
          .collect();
        assert_eq!(h.get(n), all.first().copied(), "step {step}");
        assert_eq!(h.get_all(n), all);
        assert_eq!(h.get_all_inline(n).to_vec(), all);
        assert_eq!(h.count(n), all.len());
        assert_eq!(h.contains(n), !all.is_empty());
        assert_eq!(h.get_nth(n, 1), all.get(1).copied());
        assert_eq!(h.nth_and_count(n, 0), (all.first().copied(), all.len()));
      }
    }
  }

  #[test]
  fn tags_tell_numbered_names_apart_in_any_case() {
    for name in [&b"x-tenant-7"[..], b":path", b"a", b"te", b"Content-Length"] {
      assert_eq!(tag_of(name), tag_of(&name.to_ascii_uppercase()));
      assert_eq!(tag_of(name), tag_of(&name.to_ascii_lowercase()));
      assert_eq!(tag_of(name) >> 8, name.len() as u32);
      assert_eq!(tag_of(name) & PSEUDO != 0, name[0] == b':');
    }
    assert_eq!(tag_of(b""), 0);
    let tags: std::collections::BTreeSet<u32> = (0 .. 10)
      .map(|i| tag_of(format!("x-m-{i}").as_bytes()))
      .collect();
    assert_eq!(tags.len(), 10);
    // A regular header is not taken for a pseudo-header, whatever its bytes mix to.
    let mut h = HeaderMap::new();
    h.add(b"x-first", b"1");
    h.add(b":path", b"/");
    h.add(b"\xff\xff\xff", b"2");
    h.add(b":method", b"GET");
    let names: Vec<&[u8]> = h.iter().map(|(n, _)| n).collect();
    assert_eq!(names[.. 2], [&b":path"[..], b":method"]);
  }

  #[test]
  fn names_a_map_has_not_had_are_not_scanned_for() {
    let mut h = HeaderMap::new();
    assert!(h.scanned(tag_of(b"x-foo")).is_empty());
    h.add(b"x-foo", b"1");
    assert_eq!(h.scanned(tag_of(b"X-FOO")).len(), 1);
    let absent = [
      &b"x-envoy-internal"[..],
      b"te",
      b"via",
      b"x-request-id",
      b"authorization",
    ];
    assert!(absent
      .iter()
      .all(|n| bit(tag_of(n)) != bit(tag_of(b"x-foo"))));
    for n in absent {
      assert!(h.scanned(tag_of(n)).is_empty());
    }
    h.add(b"te", b"trailers");
    assert!(h.remove(b"x-foo"));
    assert!(h.scanned(tag_of(b"x-foo")).is_empty());
    assert_eq!(h.scanned(tag_of(b"te")).len(), 1);
    h.add(b"x-foo", b"1");
    h.add(b"x-bar", b"2");
    let copy = h.clone();
    assert_eq!(copy.present, h.present);
    assert_eq!(copy.get(b"x-bar"), Some(&b"2"[..]));
  }

  #[test]
  fn has_token_splits_on_commas() {
    let mut h = HeaderMap::new();
    h.add(b"connection", b"keep-alive, Close");
    assert!(h.has_token(b"connection", b"close"));
    assert!(!h.has_token(b"connection", b"upgrade"));
    assert!(!h.has_token(b"missing", b"close"));
  }
}
