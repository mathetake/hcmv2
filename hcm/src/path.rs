//! `ConnectionManagerUtility::maybeNormalizePath` and `maybeNormalizeHost`.

use crate::headers::HeaderMap;
use crate::router::{parse_ms, port_start};
use std::borrow::Cow;

/// `path_with_escaped_slashes_action`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EscapedSlashes {
  #[default]
  KeepUnchanged,
  Reject,
  UnescapeAndRedirect,
  UnescapeAndForward,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StripPort {
  #[default]
  None,
  /// `strip_matching_host_port`: only the listener's port.
  Matching,
  /// `strip_any_host_port`.
  Any,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathSettings {
  pub normalize_path: bool,
  pub merge_slashes: bool,
  pub escaped_slashes: EscapedSlashes,
  pub strip_trailing_host_dot: bool,
  pub strip_port: StripPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAction {
  Continue,
  Reject,
  /// Redirect the client to the request's new `:path`.
  Redirect,
}

fn split_query(path: &[u8]) -> (&[u8], &[u8]) {
  path.split_at(path.iter().position(|c| *c == b'?').unwrap_or(path.len()))
}

pub fn normalize_path(h: &mut HeaderMap, s: &PathSettings) -> PathAction {
  match h.get(b":path") {
    Some(path) if !is_normal(path, s) => normalize_copy(h, s),
    _ => PathAction::Continue,
  }
}

/// Whether normalizing `full` leaves it as it is: an absolute path of characters that need no
/// escaping, which `%` and `\` do, with no segment starting with a dot, no fragment and, where
/// slashes merge, no empty segment.
fn is_normal(full: &[u8], s: &PathSettings) -> bool {
  let (path, query) = split_query(full);
  if path.first() != Some(&b'/') || query.contains(&b'#') {
    return false;
  }
  // One pass: the flags of every character, and whether one follows a slash that makes a
  // segment to normalize. A path that is not normal is told a piece at a time.
  let (mut flags, mut after_slash, mut segments) = (0, false, false);
  for piece in path.chunks(64) {
    for &c in piece {
      flags |= path_char_flags(c);
      segments |= after_slash && (c == b'.' || (c == b'/' && s.merge_slashes));
      after_slash = c == b'/';
    }
    if flags & (ESCAPE_BIT | INVALID_BIT) != 0 || segments {
      return false;
    }
  }
  true
}

fn normalize_copy(h: &mut HeaderMap, s: &PathSettings) -> PathAction {
  let Some(original) = h.get(b":path") else {
    return PathAction::Continue;
  };
  if original.contains(&b'#') {
    return PathAction::Reject;
  }
  // Each step makes a path of its own only if it changes the path, and a request that a step
  // rejects keeps the path as the steps before left it.
  let mut path = Cow::Borrowed(original);
  let mut action = PathAction::Continue;
  if s.escaped_slashes != EscapedSlashes::KeepUnchanged {
    if let Some(unescaped) = unescape_slashes(&path) {
      path = Cow::Owned(unescaped);
      match s.escaped_slashes {
        EscapedSlashes::Reject => action = PathAction::Reject,
        EscapedSlashes::UnescapeAndRedirect => action = PathAction::Redirect,
        _ => {},
      }
    }
  }
  if action != PathAction::Reject && s.normalize_path {
    match canonical_path(&path) {
      Some(p) => path = Cow::Owned(p),
      None => action = PathAction::Reject,
    }
  }
  if action != PathAction::Reject && s.merge_slashes {
    if let Some(merged) = merge_slashes(&path) {
      path = Cow::Owned(merged);
    }
  }
  if let Cow::Owned(path) = path {
    h.set_in_place(b":path", &path);
  }
  action
}

/// `PathUtil::unescapeSlashes`: `%2F` and `%5C`, in either case, in the path but not the query.
/// `None` when there are none.
fn unescape_slashes(full: &[u8]) -> Option<Vec<u8>> {
  let (path, query) = split_query(full);
  if !path.contains(&b'%') {
    return None;
  }
  let mut out = Vec::with_capacity(full.len());
  let mut i = 0;
  while i < path.len() {
    let escape = path.get(i .. i + 3).and_then(|e| match e {
      b"%2F" | b"%2f" => Some(b'/'),
      b"%5C" | b"%5c" => Some(b'\\'),
      _ => None,
    });
    match escape {
      Some(c) => {
        out.push(c);
        i += 3;
      },
      None => {
        out.push(path[i]);
        i += 1;
      },
    }
  }
  if out.len() == path.len() {
    return None;
  }
  out.extend_from_slice(query);
  Some(out)
}

/// `PathUtil::mergeSlashes`. `None` when no slash follows another.
fn merge_slashes(full: &[u8]) -> Option<Vec<u8>> {
  let (path, query) = split_query(full);
  if !path.windows(2).any(|w| w[0] == b'/' && w[1] == b'/') {
    return None;
  }
  let mut out = Vec::with_capacity(full.len());
  if path.iter().all(|&c| c == b'/') {
    // Envoy joins the segments, here none, between the path's first and last slash.
    out.extend_from_slice(b"//");
  } else {
    // A slash after a slash is left out, which is the segments that are not empty joined.
    let mut after_slash = false;
    for &c in path {
      if !(after_slash && c == b'/') {
        out.push(c);
      }
      after_slash = c == b'/';
    }
  }
  out.extend_from_slice(query);
  Some(out)
}

/// `PathUtil::stripParametersFromDotSegments`, on by default before canonicalization.
fn strip_parameters_from_dot_segments(path: &[u8]) -> Cow<'_, [u8]> {
  if !path.windows(2).any(|w| w[0] == b'.' && w[1] == b';') {
    return Cow::Borrowed(path);
  }
  let segments: Vec<&[u8]> = path
    .split(|c| *c == b'/')
    .map(|s| {
      if s.starts_with(b"..;") {
        &b".."[..]
      } else if s.starts_with(b".;") {
        &b"."[..]
      } else {
        s
      }
    })
    .collect();
  Cow::Owned(segments.join(&b'/'))
}

/// `PathUtil::canonicalPath`: the path, without the query, canonicalized as googleurl's
/// `CanonicalizePath` does. `None` when the path is invalid.
pub fn canonical_path(full: &[u8]) -> Option<Vec<u8>> {
  let end = full
    .iter()
    .position(|c| *c == b'?' || *c == b'#')
    .unwrap_or(full.len());
  let stripped = strip_parameters_from_dot_segments(&full[.. end]);
  // What follows is the query, after a fragment, if any, that is canonicalized with the path.
  let (fragment, query) = split_query(&full[end ..]);
  let mut out = if fragment.is_empty() {
    canonicalize(&stripped)?
  } else {
    canonicalize(&[&stripped[..], fragment].concat())?
  };
  out.extend_from_slice(query);
  Some(out)
}

const PASS: u8 = 0;
const SPECIAL: u8 = 1;
const ESCAPE_BIT: u8 = 2;
const ESCAPE: u8 = ESCAPE_BIT | SPECIAL;
const UNESCAPE: u8 = 4;
const INVALID_BIT: u8 = 8;
const INVALID: u8 = INVALID_BIT | SPECIAL;

/// googleurl's `kPathCharLookup`.
#[inline]
fn path_char_flags(c: u8) -> u8 {
  PATH_CHAR_FLAGS[usize::from(c)]
}

static PATH_CHAR_FLAGS: [u8; 256] = {
  let mut flags = [0; 256];
  let mut c = 0;
  while c < 256 {
    flags[c] = match c as u8 {
      0 => INVALID,
      b'!' | b'$' | b'&' ..= b',' | b'/' | b':' | b';' | b'=' | b'@' | b'[' | b']' => PASS,
      b'-' | b'0' ..= b'9' | b'A' ..= b'Z' | b'_' | b'a' ..= b'z' | b'~' => UNESCAPE,
      b'.' => SPECIAL,
      _ => ESCAPE,
    };
    c += 1;
  }
  flags
};

fn hex_value(c: u8) -> Option<u8> {
  (c as char).to_digit(16).map(|d| d as u8)
}

fn decode_escaped(s: &[u8], i: usize) -> Option<u8> {
  let hi = hex_value(*s.get(i + 1)?)?;
  let lo = hex_value(*s.get(i + 2)?)?;
  Some((hi << 4) | lo)
}

/// googleurl's `IsDot`: `.` or `%2e`.
fn dot_len(s: &[u8], i: usize) -> usize {
  if s[i] == b'.' {
    1
  } else if s
    .get(i .. i + 3)
    .is_some_and(|e| e.eq_ignore_ascii_case(b"%2e"))
  {
    3
  } else {
    0
  }
}

fn is_slash(c: u8) -> bool {
  c == b'/' || c == b'\\'
}

enum Dot {
  NotADirectory,
  Current,
  Up,
}

fn classify_after_dot(s: &[u8], after: usize) -> (Dot, usize) {
  if after == s.len() {
    return (Dot::Current, 0);
  }
  if is_slash(s[after]) {
    return (Dot::Current, 1);
  }
  let second = dot_len(s, after);
  if second > 0 {
    let after_second = after + second;
    if after_second == s.len() {
      return (Dot::Up, second);
    }
    if is_slash(s[after_second]) {
      return (Dot::Up, second + 1);
    }
  }
  (Dot::NotADirectory, 0)
}

fn push_escaped(out: &mut Vec<u8>, c: u8) {
  const HEX: &[u8; 16] = b"0123456789ABCDEF";
  out.extend_from_slice(&[b'%', HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
}

fn back_up_to_previous_slash(out: &mut Vec<u8>) {
  let mut i = out.len() - 1;
  if i == 0 {
    return;
  }
  loop {
    i -= 1;
    if out[i] == b'/' || i == 0 {
      break;
    }
  }
  out.truncate(i + 1);
}

/// googleurl's `CheckForNestedEscapes`: an unescaped character must not complete an escape with
/// an earlier stray `%`, so that `%` becomes `%25`.
fn check_for_nested_escapes(s: &[u8], next: usize, last_invalid_percent: usize, out: &mut Vec<u8>) {
  let length = out.len();
  let last_unescaped = out[length - 1];
  let append_next = last_invalid_percent == length - 2;
  if append_next {
    if next == s.len() || s[next] >= 0x80 {
      return;
    }
    out.push(s[next]);
  }
  if decode_escaped(out, last_invalid_percent).is_some() {
    if !append_next {
      let c = out[last_invalid_percent + 1];
      out.push(c);
    }
    out[last_invalid_percent + 1] = b'2';
    out[last_invalid_percent + 2] = b'5';
    out.push(last_unescaped);
  } else if append_next {
    out.truncate(length);
  }
}

/// googleurl's `DoPath` for 8-bit input.
fn canonicalize(s: &[u8]) -> Option<Vec<u8>> {
  let mut out = Vec::with_capacity(s.len() + 1);
  if s.is_empty() {
    out.push(b'/');
    return Some(out);
  }
  if !is_slash(s[0]) {
    out.push(b'/');
  }
  let mut last_invalid_percent: Option<usize> = None;
  let mut success = true;
  let mut i = 0;
  while i < s.len() {
    // The characters up to the next special one pass as they are.
    let run = s[i ..]
      .iter()
      .position(|&c| path_char_flags(c) & SPECIAL != 0)
      .unwrap_or(s.len() - i);
    out.extend_from_slice(&s[i .. i + run]);
    i += run;
    if i == s.len() {
      break;
    }
    let c = s[i];
    let flags = path_char_flags(c);
    let dots = dot_len(s, i);
    if dots > 0 {
      if out.last() == Some(&b'/') {
        let (kind, consumed) = classify_after_dot(s, i + dots);
        match kind {
          Dot::NotADirectory => {
            out.push(b'.');
            i += dots;
          },
          Dot::Current => i += dots + consumed,
          Dot::Up => {
            back_up_to_previous_slash(&mut out);
            if last_invalid_percent.is_some_and(|p| p >= out.len()) {
              last_invalid_percent = None;
            }
            i += dots + consumed;
          },
        }
      } else {
        out.push(b'.');
        i += dots;
      }
      continue;
    }
    if c == b'\\' {
      out.push(b'/');
    } else if c == b'%' {
      match decode_escaped(s, i) {
        Some(value) => {
          let value_flags = path_char_flags(value);
          if value_flags & UNESCAPE != 0 {
            out.push(value);
            if let Some(p) = last_invalid_percent.filter(|p| p + 3 >= out.len()) {
              check_for_nested_escapes(s, i + 3, p, &mut out);
            }
          } else {
            out.extend_from_slice(&s[i .. i + 3]);
            if value_flags & INVALID_BIT != 0 {
              success = false;
            }
          }
          i += 2;
        },
        None => {
          last_invalid_percent = Some(out.len());
          out.push(b'%');
        },
      }
    } else if flags & INVALID_BIT != 0 {
      push_escaped(&mut out, c);
      success = false;
    } else if flags & ESCAPE_BIT != 0 {
      push_escaped(&mut out, c);
    }
    i += 1;
  }
  success.then_some(out)
}

/// `maybeNormalizeHost`, which returns the port it strips. `listener_port` is the downstream
/// connection's local port.
pub fn normalize_host(
  h: &mut HeaderMap,
  s: &PathSettings,
  listener_port: Option<u16>,
) -> Option<u64> {
  if s.strip_trailing_host_dot {
    strip_trailing_host_dot(h);
  }
  let only = match s.strip_port {
    StripPort::None => return None,
    StripPort::Any => None,
    StripPort::Matching => Some(u64::from(listener_port?)),
  };
  let host = String::from_utf8_lossy(h.get(b":authority").unwrap_or_default()).into_owned();
  let start = port_start(&host)?;
  let port = parse_ms(&host.as_bytes()[start + 1 ..]).filter(|p| *p <= u64::from(u32::MAX))?;
  if only.is_some_and(|p| p != port) {
    return None;
  }
  h.set_in_place(b":authority", &host.as_bytes()[.. start]);
  Some(port)
}

/// `OriginalConnectPort`: the router puts the port it stripped back on a `CONNECT` authority.
pub fn restore_connect_port(h: &mut HeaderMap, port: u64) {
  let host = String::from_utf8_lossy(h.get(b":authority").unwrap_or_default()).into_owned();
  if port_start(&host).is_none() {
    h.set_in_place(b":authority", format!("{host}:{port}").as_bytes());
  }
}

/// `HeaderUtility::stripTrailingHostDot`.
fn strip_trailing_host_dot(h: &mut HeaderMap) {
  let host = h.get(b":authority").unwrap_or_default().to_vec();
  let Some(dot) = host.iter().rposition(|c| *c == b'.') else {
    return;
  };
  if dot == host.len() - 1 {
    h.set_in_place(b":authority", &host[.. dot]);
  } else if host[dot + 1] == b':' {
    let mut new = host[.. dot].to_vec();
    new.extend_from_slice(&host[dot + 1 ..]);
    h.set_in_place(b":authority", &new);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_normal_path_is_one_normalizing_leaves_as_it_is() {
    let settings = [
      PathSettings::default(),
      PathSettings {
        normalize_path: true,
        ..Default::default()
      },
      PathSettings {
        normalize_path: true,
        merge_slashes: true,
        escaped_slashes: EscapedSlashes::UnescapeAndRedirect,
        ..Default::default()
      },
      PathSettings {
        merge_slashes: true,
        escaped_slashes: EscapedSlashes::Reject,
        ..Default::default()
      },
    ];
    let alphabet = b"/.a%2f;?#\\~\x80 ";
    let mut paths: Vec<Vec<u8>> = vec![Vec::new()];
    let mut last = paths.clone();
    for _ in 0 .. 4 {
      last = last
        .iter()
        .flat_map(|p| alphabet.iter().map(move |c| [p.as_slice(), &[*c]].concat()))
        .collect();
      paths.extend(last.iter().cloned());
    }
    let mut normal = 0;
    for s in &settings {
      for p in &paths {
        let mut h = HeaderMap::new();
        h.add(b":path", p);
        let action = normalize_copy(&mut h, s);
        if is_normal(p, s) {
          normal += 1;
          assert_eq!(
            action,
            PathAction::Continue,
            "{:?} {s:?}",
            String::from_utf8_lossy(p)
          );
          assert_eq!(h.get(b":path"), Some(&p[..]), "{s:?}");
        }
      }
    }
    assert!(normal > 1000, "{normal}");
    for p in ["/", "/a/b.html?x=/./&y=..", "/api/v1;k=v/x~y", "/a.b.c/d."] {
      assert!(is_normal(p.as_bytes(), &settings[2]), "{p}");
    }
    for p in [
      "",
      "a/b",
      "/a/../b",
      "/a/./b",
      "/.well-known",
      "/a//b",
      "/a%2Fb",
      "/a#f",
      "/a?b#c",
      "/a\\b",
      "/a b",
      "/\u{e9}",
    ] {
      assert!(!is_normal(p.as_bytes(), &settings[2]), "{p}");
    }
    assert!(is_normal(b"/a//b", &settings[1]));
  }

  #[test]
  fn long_paths_normalize_as_short_ones() {
    let s = PathSettings {
      normalize_path: true,
      merge_slashes: true,
      ..Default::default()
    };
    let normalized = |p: &[u8]| {
      let mut h = HeaderMap::new();
      h.add(b":path", p);
      assert_eq!(normalize_path(&mut h, &s), PathAction::Continue);
      h.get(b":path").unwrap().to_vec()
    };
    // What makes a path not normal is found wherever it is in the path: at the end of a piece
    // the check reads, at the start of the next, and across the two.
    for at in 55 .. 140 {
      let plain = [&b"/"[..], &b"a".repeat(at)].concat();
      assert!(is_normal(&plain, &s));
      assert_eq!(normalized(&plain), plain);
      for (odd, to) in [
        (&b"/./b"[..], &b"/b"[..]),
        (b"//b", b"/b"),
        (b"/c/../b", b"/b"),
        (b"%41/b", b"A/b"),
        (b"\\b", b"/b"),
        (b" b", b"%20b"),
      ] {
        let path = [&plain[..], odd, b"/tail?q=//./"].concat();
        assert!(!is_normal(&path, &s), "{at}");
        assert_eq!(
          normalized(&path),
          [&plain[..], to, b"/tail?q=//./"].concat(),
          "{at} {:?}",
          String::from_utf8_lossy(odd)
        );
      }
    }
    // Envoy joins the segments between a first and a last slash, which are both kept when there
    // is no segment.
    assert_eq!(merge_slashes(b"///?a//b"), Some(b"//?a//b".to_vec()));
    assert_eq!(
      merge_slashes(b"//a///b//?a//b"),
      Some(b"/a/b/?a//b".to_vec())
    );
    assert_eq!(merge_slashes(b"/a/b/?a//b"), None);
  }

  fn canon(p: &str) -> Option<String> {
    canonical_path(p.as_bytes()).map(|v| String::from_utf8(v).unwrap())
  }

  #[test]
  fn canonicalizes_like_googleurl() {
    for (input, expected) in [
      ("/", "/"),
      ("", "/"),
      ("a/b", "/a/b"),
      ("/a/./b/../c", "/a/c"),
      ("/a/b/..", "/a/"),
      ("/a/b/.", "/a/b/"),
      ("/../../a", "/a"),
      ("/a/%2e%2E/b", "/b"),
      ("/a/.%2e/b", "/b"),
      ("/a/...", "/a/..."),
      ("/a/.b", "/a/.b"),
      ("/a.", "/a."),
      ("\\a\\b", "/a/b"),
      ("/%41%7a%2d%5f%7e%30", "/Az-_~0"),
      ("/%2f%3F%23%2a", "/%2f%3F%23%2a"),
      ("/a b\"<>`{|}^", "/a%20b%22%3C%3E%60%7B%7C%7D%5E"),
      ("/\t", "/%09"),
      ("/%zz%", "/%zz%"),
      ("/%%30%30", "/%2500"),
      ("/%%300", "/%2500"),
      ("/%%3", "/%%3"),
      ("/a/..;x/b", "/b"),
      ("/a/.;x/b", "/a/b"),
      ("/a;x/b", "/a;x/b"),
      ("/a/../b?x/../y%41", "/b?x/../y%41"),
      ("/!$&'()*+,;=:@[]", "/!$&'()*+,;=:@[]"),
    ] {
      assert_eq!(canon(input).as_deref(), Some(expected), "{input}");
    }
    assert_eq!(canon("/%00"), None);
    assert_eq!(canon("/a\0"), None);
  }

  fn path_after(p: &str, s: &PathSettings) -> (PathAction, String) {
    let mut h = HeaderMap::new();
    h.add(b":path", p.as_bytes());
    let action = normalize_path(&mut h, s);
    (
      action,
      String::from_utf8_lossy(h.get(b":path").unwrap()).into_owned(),
    )
  }

  #[test]
  fn normalizes_paths() {
    let default = PathSettings::default();
    assert_eq!(
      path_after("/a/../b//c", &default),
      (PathAction::Continue, "/a/../b//c".into())
    );
    assert_eq!(path_after("/a#b", &default).0, PathAction::Reject);
    assert_eq!(path_after("#", &default).0, PathAction::Reject);
    let mut h = HeaderMap::new();
    assert_eq!(normalize_path(&mut h, &default), PathAction::Continue);

    let all = PathSettings {
      normalize_path: true,
      merge_slashes: true,
      ..Default::default()
    };
    assert_eq!(
      path_after("/a/../b//c/?q//", &all),
      (PathAction::Continue, "/b/c/?q//".into())
    );
    assert_eq!(path_after("/a%00", &all).0, PathAction::Reject);
    let merge = PathSettings {
      merge_slashes: true,
      ..Default::default()
    };
    assert_eq!(path_after("//a//b", &merge).1, "/a/b");
    assert_eq!(path_after("/a/", &merge).1, "/a/");
    assert_eq!(
      path_after("//", &merge).1,
      "//",
      "a lone root keeps its slashes"
    );

    let escaped = |action| PathSettings {
      escaped_slashes: action,
      ..Default::default()
    };
    assert_eq!(
      path_after(
        "/a%2Fb%5cc?%2F",
        &escaped(EscapedSlashes::UnescapeAndForward)
      ),
      (PathAction::Continue, "/a/b\\c?%2F".into())
    );
    assert_eq!(
      path_after("/a%2fb", &escaped(EscapedSlashes::UnescapeAndRedirect)),
      (PathAction::Redirect, "/a/b".into())
    );
    assert_eq!(
      path_after("/a%2fb", &escaped(EscapedSlashes::Reject)).0,
      PathAction::Reject
    );
    assert_eq!(
      path_after("/a%25b", &escaped(EscapedSlashes::Reject)),
      (PathAction::Continue, "/a%25b".into())
    );
    assert_eq!(
      path_after("/a%2fb", &escaped(EscapedSlashes::KeepUnchanged)).1,
      "/a%2fb"
    );
  }

  fn host_after(host: &str, s: &PathSettings, port: Option<u16>) -> String {
    let mut h = HeaderMap::new();
    h.add(b":authority", host.as_bytes());
    normalize_host(&mut h, s, port);
    String::from_utf8_lossy(h.get(b":authority").unwrap()).into_owned()
  }

  #[test]
  fn normalizes_hosts() {
    let dot = PathSettings {
      strip_trailing_host_dot: true,
      ..Default::default()
    };
    assert_eq!(host_after("a.com.", &dot, None), "a.com");
    assert_eq!(host_after("a.com.:80", &dot, None), "a.com:80");
    assert_eq!(host_after("a.com", &dot, None), "a.com");
    assert_eq!(host_after("a", &dot, None), "a");
    let any = PathSettings {
      strip_port: StripPort::Any,
      ..Default::default()
    };
    assert_eq!(host_after("a.com:8080", &any, None), "a.com");
    assert_eq!(host_after("[::1]:80", &any, None), "[::1]");
    assert_eq!(host_after("[::1]", &any, None), "[::1]");
    assert_eq!(host_after("a:x", &any, None), "a:x");
    assert_eq!(host_after("a:", &any, None), "a:");
    assert_eq!(host_after("a:99999999999", &any, None), "a:99999999999");
    let matching = PathSettings {
      strip_port: StripPort::Matching,
      ..Default::default()
    };
    assert_eq!(host_after("a:80", &matching, Some(80)), "a");
    assert_eq!(host_after("a:81", &matching, Some(80)), "a:81");
    assert_eq!(host_after("a:80", &matching, None), "a:80");
  }

  #[test]
  fn stripped_ports_are_returned_and_restored() {
    let any = PathSettings {
      strip_port: StripPort::Any,
      ..Default::default()
    };
    let mut h = HeaderMap::new();
    h.add(b":authority", b"a.com:443");
    assert_eq!(normalize_host(&mut h, &any, None), Some(443));
    assert_eq!(normalize_host(&mut h, &any, None), None);
    restore_connect_port(&mut h, 443);
    assert_eq!(h.get(b":authority"), Some(&b"a.com:443"[..]));
    restore_connect_port(&mut h, 80);
    assert_eq!(
      h.get(b":authority"),
      Some(&b"a.com:443"[..]),
      "a port is kept"
    );
    let mut h = HeaderMap::new();
    h.add(b":authority", b"[::1]:80");
    assert_eq!(normalize_host(&mut h, &any, None), Some(80));
    restore_connect_port(&mut h, 80);
    assert_eq!(h.get(b":authority"), Some(&b"[::1]:80"[..]));
    let mut h = HeaderMap::new();
    h.add(b":authority", b"a.com:80");
    assert_eq!(normalize_host(&mut h, &PathSettings::default(), None), None);
  }
}
