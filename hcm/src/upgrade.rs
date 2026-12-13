//! HTTP/1.1 upgrades (`Upgrade:` requests such as WebSocket), as Envoy's HTTP connection manager,
//! codec and router handle them.

use crate::headers::HeaderMap;
use crate::router::matcher::StringMatcher;
use base64::Engine;

/// An entry of `upgrade_configs` in the `HttpConnectionManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeConfig {
  pub upgrade_type: String,
  pub enabled: bool,
}

/// `Utility::isUpgrade`: an `upgrade` header, and `upgrade` among the `connection` tokens.
pub fn is_upgrade(h: &HeaderMap) -> bool {
  h.contains(b"upgrade") && h.has_token(b"connection", b"upgrade")
}

/// `HeaderUtility::isConnect`.
pub fn is_connect(h: &HeaderMap) -> bool {
  h.get(b":method") == Some(b"CONNECT")
}

/// `is_tunneling_`: the response switches protocols or accepts a `CONNECT` with a 200.
pub fn is_tunnel(response: &HeaderMap, request: Option<&HeaderMap>) -> bool {
  is_upgrade(response)
    || (request.is_some_and(is_connect) && response.get(b":status") == Some(b"200"))
}

/// `Utility::isWebSocketUpgradeRequest`.
pub fn is_websocket(h: &HeaderMap) -> bool {
  is_upgrade(h)
    && h
      .get(b"upgrade")
      .is_some_and(|v| v.eq_ignore_ascii_case(b"websocket"))
}

/// The HTTP/1 codec ignores `h2c` upgrade requests, removing what asks for them.
pub fn strip_h2c(h: &mut HeaderMap) {
  if !is_upgrade(h)
    || !h
      .get(b"upgrade")
      .is_some_and(|v| v.eq_ignore_ascii_case(b"h2c"))
  {
    return;
  }
  h.remove(b"upgrade");
  remove_connection_tokens(h, &[b"upgrade", b"http2-settings"]);
  h.remove(b"http2-settings");
}

/// `ignore_http_11_upgrade`, `Utility::removeUpgrade`: the codec drops the upgrade protocols a
/// matcher matches, and the `connection` header's `upgrade` with the last of them, so that what is
/// left of the request may be an ordinary one.
pub fn ignore(h: &mut HeaderMap, matchers: &[StringMatcher]) {
  if matchers.is_empty() || !is_upgrade(h) {
    return;
  }
  let Some(value) = h.get(b"upgrade") else {
    return;
  };
  let kept: Vec<&[u8]> = value
    .split(|b| *b == b',')
    .map(<[u8]>::trim_ascii)
    .filter(|t| !t.is_empty() && !matchers.iter().any(|m| m.matches(t)))
    .collect();
  let kept = kept.join(&b","[..]);
  if kept.is_empty() {
    h.remove(b"upgrade");
    remove_connection_tokens(h, &[b"upgrade"]);
  } else {
    h.set_in_place(b"upgrade", &kept);
  }
}

/// `Utility::removeConnectionUpgrade`.
pub fn remove_connection_tokens(h: &mut HeaderMap, tokens: &[&[u8]]) {
  let Some(value) = h.get(b"connection") else {
    return;
  };
  let kept: Vec<&[u8]> = value
    .split(|b| *b == b',')
    .map(<[u8]>::trim_ascii)
    .filter(|t| !t.is_empty() && !tokens.iter().any(|r| t.eq_ignore_ascii_case(r)))
    .collect();
  let kept = kept.join(&b","[..]);
  if kept.is_empty() {
    h.remove(b"connection");
  } else {
    h.set_in_place(b"connection", &kept);
  }
}

/// `createUpgradeFilterChain`: whether to accept the upgrade `upgrade_type`, given what the route
/// says about it, if anything, and the `HttpConnectionManager` configuration.
pub fn accepted(upgrade_type: &[u8], route: Option<bool>, configs: &[UpgradeConfig]) -> bool {
  match route {
    Some(enabled) => enabled,
    None => configs
      .iter()
      .find(|c| c.upgrade_type.as_bytes().eq_ignore_ascii_case(upgrade_type))
      .is_some_and(|c| c.enabled),
  }
}

/// `WebSocket::generateKey` from 16 random bytes.
pub fn generate_key(random: [u64; 2]) -> String {
  let mut nonce = [0u8; 16];
  nonce[.. 8].copy_from_slice(&random[0].to_le_bytes());
  nonce[8 ..].copy_from_slice(&random[1].to_le_bytes());
  base64::engine::general_purpose::STANDARD.encode(nonce)
}

/// `WebSocket::computeAccept`: the `sec-websocket-accept` that answers `key` (RFC 6455).
pub fn compute_accept(key: &[u8]) -> String {
  let mut sha = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
  sha.update(key);
  sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
  base64::engine::general_purpose::STANDARD.encode(sha.finish())
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add_request_header(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn render(h: &HeaderMap) -> Vec<String> {
    h.iter()
      .map(|(k, v)| {
        format!(
          "{}={}",
          String::from_utf8_lossy(k),
          String::from_utf8_lossy(v)
        )
      })
      .collect()
  }

  #[test]
  fn upgrades_need_both_headers() {
    assert!(is_upgrade(&headers(&[
      ("connection", "keep-alive, Upgrade"),
      ("upgrade", "foo")
    ])));
    assert!(is_upgrade(&headers(&[
      ("connection", "keep-alive"),
      ("connection", "upgrade"),
      ("upgrade", "")
    ])));
    assert!(!is_upgrade(&headers(&[("upgrade", "websocket")])));
    assert!(!is_upgrade(&headers(&[("connection", "upgrade")])));
    assert!(!is_upgrade(&headers(&[
      ("connection", "upgraded"),
      ("upgrade", "websocket")
    ])));
  }

  #[test]
  fn websocket_is_the_whole_upgrade_value() {
    let ws = |v| is_websocket(&headers(&[("connection", "upgrade"), ("upgrade", v)]));
    assert!(ws("WebSocket"));
    assert!(!ws("websocket, foo"));
    assert!(!ws("h2c"));
    assert!(!is_websocket(&headers(&[("upgrade", "websocket")])));
  }

  fn matchers(patterns: &[MatchPattern]) -> Vec<StringMatcher> {
    patterns
      .iter()
      .map(|p| {
        StringMatcher::new(&crate::with(|m: &mut StringMatcherProto| {
          m.match_pattern = Some(p.clone());
          m.ignore_case = true;
        }))
        .unwrap()
      })
      .collect()
  }

  #[test]
  fn ignored_upgrades_are_dropped_with_the_connection_upgrade_after_the_last() {
    let ignored = matchers(&[
      MatchPattern::Exact("websocket".to_string()),
      MatchPattern::Prefix("tls/".to_string()),
    ]);
    let mut h = headers(&[
      ("connection", "keep-alive, Upgrade"),
      ("upgrade", "WebSocket"),
      ("x-a", "1"),
    ]);
    ignore(&mut h, &ignored);
    assert_eq!(render(&h), vec!["connection=keep-alive", "x-a=1"]);

    let mut h = headers(&[
      ("connection", "upgrade"),
      ("upgrade", " TLS/1.2 , custom,, websocket "),
    ]);
    ignore(&mut h, &ignored);
    assert_eq!(render(&h), vec!["connection=upgrade", "upgrade=custom"]);

    let mut h = headers(&[("connection", "Upgrade"), ("upgrade", "websocket")]);
    ignore(&mut h, &ignored);
    assert!(h.is_empty());
  }

  #[test]
  fn upgrades_are_kept_without_matchers_or_an_upgrade_request() {
    let untouched = headers(&[("connection", "upgrade"), ("upgrade", "websocket")]);
    let mut h = untouched.clone();
    ignore(&mut h, &[]);
    assert_eq!(h, untouched);
    let ignored = matchers(&[MatchPattern::Exact("websocket".to_string())]);
    let untouched = headers(&[("connection", "keep-alive"), ("upgrade", "websocket")]);
    let mut h = untouched.clone();
    ignore(&mut h, &ignored);
    assert_eq!(h, untouched);
    let untouched = headers(&[("connection", "upgrade"), ("upgrade", "custom")]);
    let mut h = untouched.clone();
    ignore(&mut h, &ignored);
    assert_eq!(h, untouched);
  }

  #[test]
  fn h2c_upgrades_are_stripped() {
    let mut h = headers(&[
      ("connection", "keep-alive, Upgrade, HTTP2-Settings"),
      ("upgrade", "H2C"),
      ("http2-settings", "AAMAAABkAAQAAP__"),
      ("x-a", "1"),
    ]);
    strip_h2c(&mut h);
    assert_eq!(render(&h), vec!["connection=keep-alive", "x-a=1"]);

    let mut h = headers(&[
      ("connection", "Upgrade, HTTP2-Settings"),
      ("upgrade", "h2c"),
    ]);
    strip_h2c(&mut h);
    assert!(h.is_empty());

    let untouched = headers(&[("connection", "upgrade"), ("upgrade", "websocket")]);
    let mut h = untouched.clone();
    strip_h2c(&mut h);
    assert_eq!(h, untouched);
    let mut h = headers(&[("upgrade", "h2c"), ("http2-settings", "x")]);
    strip_h2c(&mut h);
    assert_eq!(render(&h), vec!["upgrade=h2c", "http2-settings=x"]);
  }

  #[test]
  fn routes_decide_before_the_connection_manager() {
    let configs = vec![
      UpgradeConfig {
        upgrade_type: "WebSocket".to_string(),
        enabled: true,
      },
      UpgradeConfig {
        upgrade_type: "off".to_string(),
        enabled: false,
      },
    ];
    assert!(accepted(b"websocket", None, &configs));
    assert!(!accepted(b"websocket", Some(false), &configs));
    assert!(!accepted(b"off", None, &configs));
    assert!(accepted(b"off", Some(true), &configs));
    assert!(!accepted(b"other", None, &configs));
    assert!(accepted(b"other", Some(true), &configs));
    assert!(!accepted(b"websocket", None, &[]));
  }

  #[test]
  fn accept_follows_rfc_6455() {
    assert_eq!(
      compute_accept(b"dGhlIHNhbXBsZSBub25jZQ=="),
      "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert_eq!(generate_key([0, 0]), "AAAAAAAAAAAAAAAAAAAAAA==");
    assert_eq!(generate_key([1, u64::MAX]).len(), 24);
  }
}
