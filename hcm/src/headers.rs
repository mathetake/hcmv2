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

  /// Adds a header Envoy keeps inline: a repeated value joins the first after `,`, as
  /// `HeaderMapImpl::addCopy` does for inline headers. An empty repeated value is dropped.
  pub fn add_inline(&mut self, key: &[u8], value: &[u8]) {
    match self.position(key) {
      Some(_) if value.is_empty() => {},
      Some(pos) => {
        let v = &mut self.entries[pos].1;
        if !v.is_empty() {
          v.push(b',');
        }
        v.extend_from_slice(value);
      },
      None => self.add(key, value),
    }
  }

  /// Adds a request header, joining repeated values of headers Envoy keeps inline.
  pub fn add_request_header(&mut self, key: &[u8], value: &[u8]) {
    if is_inline(INLINE_REQUEST_HEADERS, key) {
      self.add_inline(key, value);
    } else {
      self.add(key, value);
    }
  }

  /// Adds a response header, joining repeated values of headers Envoy keeps inline.
  pub fn add_response_header(&mut self, key: &[u8], value: &[u8]) {
    if is_inline(INLINE_RESPONSE_HEADERS, key) {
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

  /// Removes the headers whose names `f` picks.
  pub fn remove_if(&mut self, mut f: impl FnMut(&[u8]) -> bool) {
    self.entries.retain(|(k, _)| !f(k));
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


fn is_inline(list: &[&str], key: &[u8]) -> bool {
  let key = key.to_ascii_lowercase();
  list.binary_search_by(|n| n.as_bytes().cmp(&key)).is_ok()
}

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
  "keep-alive",
  "origin",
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
  "cache-control",
  "connection",
  "content-encoding",
  "content-length",
  "content-type",
  "date",
  "etag",
  "grpc-message",
  "grpc-status",
  "keep-alive",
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
  use super::*;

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
      h.entries(),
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
