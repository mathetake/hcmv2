//! An ordered, multi-valued header map with the same ordering rules as Envoy's `HeaderMapImpl`:
//! names are stored lower-cased, and pseudo-headers (names starting with `:`) are kept ahead of
//! regular headers in insertion order.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderMap {
  entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl HeaderMap {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn len(&self) -> usize {
    self.entries.len()
  }

  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  pub fn entries(&self) -> &[(Vec<u8>, Vec<u8>)] {
    &self.entries
  }

  pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
    self
      .entries
      .iter()
      .map(|(k, v)| (k.as_slice(), v.as_slice()))
  }

  fn pseudo_end(&self) -> usize {
    self
      .entries
      .iter()
      .position(|(k, _)| !k.starts_with(b":"))
      .unwrap_or(self.entries.len())
  }

  pub fn add(&mut self, key: &[u8], value: &[u8]) {
    let key = key.to_ascii_lowercase();
    if key.starts_with(b":") {
      let at = self.pseudo_end();
      self.entries.insert(at, (key, value.to_vec()));
    } else {
      self.entries.push((key, value.to_vec()));
    }
  }

  /// Replaces every value of `key` with a single `value`, appended in insertion order as Envoy's
  /// `setCopy` does.
  pub fn set(&mut self, key: &[u8], value: &[u8]) {
    self.remove(key);
    self.add(key, value);
  }

  /// Replaces the value of the first `key` in place, or adds it. Used for pseudo-headers and
  /// framing headers that keep their position, as Envoy's inline `setReference*` setters do.
  pub fn set_in_place(&mut self, key: &[u8], value: &[u8]) {
    if let Some(pos) = self.position(key) {
      self.entries[pos].1 = value.to_vec();
      let mut i = pos + 1;
      while i < self.entries.len() {
        if self.entries[i].0.eq_ignore_ascii_case(key) {
          self.entries.remove(i);
        } else {
          i += 1;
        }
      }
    } else {
      self.add(key, value);
    }
  }

  /// Appends `value` to the first `key`'s value after `delimiter`, or adds it, as Envoy's
  /// inline `append*` setters do.
  pub fn append_value(&mut self, key: &[u8], value: &[u8], delimiter: &[u8]) {
    match self.position(key) {
      Some(pos) if !self.entries[pos].1.is_empty() => {
        let v = &mut self.entries[pos].1;
        v.extend_from_slice(delimiter);
        v.extend_from_slice(value);
      },
      Some(pos) => self.entries[pos].1 = value.to_vec(),
      None => self.add(key, value),
    }
  }

  pub fn remove(&mut self, key: &[u8]) -> bool {
    let before = self.entries.len();
    self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
    before != self.entries.len()
  }

  fn position(&self, key: &[u8]) -> Option<usize> {
    self
      .entries
      .iter()
      .position(|(k, _)| k.eq_ignore_ascii_case(key))
  }

  pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
    self.get_nth(key, 0)
  }

  pub fn get_nth(&self, key: &[u8], index: usize) -> Option<&[u8]> {
    self
      .entries
      .iter()
      .filter(|(k, _)| k.eq_ignore_ascii_case(key))
      .nth(index)
      .map(|(_, v)| v.as_slice())
  }

  pub fn get_all(&self, key: &[u8]) -> Vec<&[u8]> {
    self
      .entries
      .iter()
      .filter(|(k, _)| k.eq_ignore_ascii_case(key))
      .map(|(_, v)| v.as_slice())
      .collect()
  }

  pub fn count(&self, key: &[u8]) -> usize {
    self
      .entries
      .iter()
      .filter(|(k, _)| k.eq_ignore_ascii_case(key))
      .count()
  }

  pub fn contains(&self, key: &[u8]) -> bool {
    self.position(key).is_some()
  }

  /// Returns whether any comma-separated token of any `key` value equals `token`,
  /// case-insensitively.
  pub fn has_token(&self, key: &[u8], token: &[u8]) -> bool {
    self.get_all(key).iter().any(|v| {
      v.split(|b| *b == b',')
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pseudo_headers_stay_first() {
    let mut h = HeaderMap::new();
    h.add(b"Host", b"a");
    h.add(b":method", b"GET");
    h.add(b"x", b"1");
    h.add(b":path", b"/");
    let keys: Vec<&[u8]> = h.iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![&b":method"[..], b":path", b"host", b"x"]);
  }

  #[test]
  fn set_replaces_all_values_and_appends() {
    let mut h = HeaderMap::new();
    h.add(b"a", b"1");
    h.add(b"b", b"2");
    h.add(b"a", b"3");
    h.set(b"A", b"4");
    assert_eq!(
      h.entries(),
      &[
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
      h.entries(),
      &[
        (b"a".to_vec(), b"4".to_vec()),
        (b"b".to_vec(), b"2".to_vec())
      ]
    );
    h.set_in_place(b"c", b"5");
    assert_eq!(h.get(b"c"), Some(&b"5"[..]));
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
  fn has_token_splits_on_commas() {
    let mut h = HeaderMap::new();
    h.add(b"connection", b"keep-alive, Close");
    assert!(h.has_token(b"connection", b"close"));
    assert!(!h.has_token(b"connection", b"upgrade"));
    assert!(!h.has_token(b"missing", b"close"));
  }
}
