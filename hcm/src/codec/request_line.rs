//! Request line checks of Envoy's HTTP/1 codec: `BalsaParser`'s method, URL and version checks,
//! and `ServerConnectionImpl::handlePath` with `Utility::Url` for absolute URLs.

/// The methods `BalsaParser` accepts without `allow_custom_methods`.
const METHODS: &[&[u8]] = &[
  b"ACL",
  b"BIND",
  b"CHECKOUT",
  b"CONNECT",
  b"COPY",
  b"DELETE",
  b"GET",
  b"HEAD",
  b"LINK",
  b"LOCK",
  b"MERGE",
  b"MKACTIVITY",
  b"MKCALENDAR",
  b"MKCOL",
  b"MOVE",
  b"MSEARCH",
  b"NOTIFY",
  b"OPTIONS",
  b"PATCH",
  b"POST",
  b"PROPFIND",
  b"PROPPATCH",
  b"PURGE",
  b"PUT",
  b"QUERY",
  b"REBIND",
  b"REPORT",
  b"SEARCH",
  b"SOURCE",
  b"SUBSCRIBE",
  b"TRACE",
  b"UNBIND",
  b"UNLINK",
  b"UNLOCK",
  b"UNSUBSCRIBE",
];

pub fn method_is_valid(method: &[u8]) -> bool {
  METHODS.contains(&method)
    && (method != b"QUERY"
      || crate::runtime_feature!("envoy.reloadable_features.http1_allow_query_method"))
}

/// `isUrlValid`, which matches http-parser's URL characters.
pub fn url_is_valid(url: &[u8], is_connect: bool) -> bool {
  let path_query_char = |c: &u8| *c == 9 || *c == 12 || (b'!' ..= b'~').contains(c);
  let Some(&first) = url.first() else {
    return false;
  };
  if first == b'/' || first == b'*' {
    return url[1 ..].iter().all(path_query_char);
  }
  let mut rest = url;
  if !is_connect {
    if !first.is_ascii_alphabetic() {
      return false;
    }
    let scheme_end = rest[1 ..]
      .iter()
      .position(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')))
      .map_or(rest.len(), |i| i + 1);
    rest = &rest[scheme_end ..];
    let Some(r) = rest.strip_prefix(b"://") else {
      return false;
    };
    rest = r;
  }
  let split = rest
    .iter()
    .position(|c| matches!(c, b'/' | b'?'))
    .unwrap_or(rest.len());
  let (host, path_query) = rest.split_at(split);
  let host_char = |c: &u8| {
    c.is_ascii_alphanumeric()
      || matches!(
        c,
        b'!'
          | b'$'
          | b'%'
          | b'&'
          | b'\''
          | b'('
          | b')'
          | b'*'
          | b'+'
          | b','
          | b'-'
          | b'.'
          | b':'
          | b';'
          | b'='
          | b'@'
          | b'['
          | b']'
          | b'_'
          | b'~'
      )
  };
  host.iter().all(host_char)
    && !host.windows(2).any(|w| w == b"@@")
    && path_query.iter().all(path_query_char)
}

/// The request line's version is `HTTP/d.d`, as `isVersionValid` requires.
pub fn version_is_valid(version: &[u8]) -> bool {
  match version.strip_prefix(b"HTTP/") {
    Some([major, b'.', minor]) => major.is_ascii_digit() && minor.is_ascii_digit(),
    _ => false,
  }
}

/// An absolute-form request target, as `Utility::Url` splits it.
#[derive(Debug, PartialEq, Eq)]
pub struct AbsoluteUrl<'a> {
  pub scheme: &'a [u8],
  pub host_and_port: &'a [u8],
  pub path_and_query: &'a [u8],
}

fn is_mark(c: u8) -> bool {
  matches!(
    c,
    b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
  )
}

fn is_userinfo_char(c: u8) -> bool {
  c.is_ascii_alphanumeric()
    || is_mark(c)
    || matches!(c, b'%' | b';' | b':' | b'&' | b'=' | b'+' | b'$' | b',')
}

fn is_host_char(c: u8) -> bool {
  c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')
}

/// `Utility::Url::initialize`, which uses `http_parser_parse_url`, for a request that is not
/// `CONNECT`. `url` has passed `url_is_valid`.
pub fn parse_absolute_url(url: &[u8]) -> Option<AbsoluteUrl<'_>> {
  let scheme_len = url.iter().position(|c| !c.is_ascii_alphabetic())?;
  if scheme_len == 0 {
    return None;
  }
  let scheme = &url[.. scheme_len];
  let authority_start = scheme_len + url[scheme_len ..].strip_prefix(b"://").map(|_| 3)?;
  let rest = &url[authority_start ..];
  let authority_len = rest
    .iter()
    .position(|c| matches!(c, b'/' | b'?'))
    .unwrap_or(rest.len());
  let authority = &rest[.. authority_len];
  let mut chars = authority.iter().peekable();
  while let Some(&c) = chars.next() {
    let ok = match c {
      b'@' => chars.peek() != Some(&&b'@'),
      b'[' | b']' => true,
      c => is_userinfo_char(c),
    };
    if !ok {
      return None;
    }
  }
  let host_start = match authority.iter().position(|c| *c == b'@') {
    Some(at) => {
      if !authority[.. at].iter().all(|c| is_userinfo_char(*c)) {
        return None;
      }
      at + 1
    },
    None => 0,
  };
  let host_and_port = &authority[host_start ..];
  port_of(host_and_port)?;
  let path_and_query = &rest[authority_len ..];
  Some(AbsoluteUrl {
    scheme,
    host_and_port,
    path_and_query: if path_and_query.is_empty() {
      b"/"
    } else {
      path_and_query
    },
  })
}

/// `Utility::Url::initialize` for `CONNECT`: http-parser takes only `host:port`.
pub fn connect_target_is_valid(url: &[u8]) -> bool {
  url
    .iter()
    .all(|c| *c != b'@' && (is_userinfo_char(*c) || matches!(c, b'[' | b']')))
    && matches!(port_of(url), Some(Some(_)))
}

/// The port of a valid `host[:port]`, if any; `None` if it is not valid.
fn port_of(host_and_port: &[u8]) -> Option<Option<&[u8]>> {
  let port = if host_and_port.first() == Some(&b'[') {
    let end = host_and_port.iter().position(|c| *c == b']')?;
    let address = std::str::from_utf8(&host_and_port[1 .. end]).ok()?;
    address.parse::<std::net::Ipv6Addr>().ok()?;
    match &host_and_port[end + 1 ..] {
      [] => None,
      [b':', port @ ..] => Some(port),
      _ => return None,
    }
  } else {
    let host_len = host_and_port
      .iter()
      .position(|c| !is_host_char(*c))
      .unwrap_or(host_and_port.len());
    if host_len == 0 {
      return None;
    }
    match &host_and_port[host_len ..] {
      [] => None,
      [b':', port @ ..] => Some(port),
      _ => return None,
    }
  };
  if let Some(port) = port {
    if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
      return None;
    }
    let value = port.iter().try_fold(0u32, |v, d| {
      v.checked_mul(10)?.checked_add(u32::from(d - b'0'))
    })?;
    if value > 0xffff {
      return None;
    }
  }
  Some(port)
}

/// `HeaderUtility::authorityIsValid`.
pub fn authority_is_valid(value: &[u8]) -> bool {
  value.iter().all(|c| {
    c.is_ascii_alphanumeric()
      || matches!(
        c,
        b'!'
          | b'$'
          | b'%'
          | b'&'
          | b'\''
          | b'('
          | b')'
          | b'*'
          | b'+'
          | b','
          | b'-'
          | b'.'
          | b':'
          | b';'
          | b'='
          | b'@'
          | b'['
          | b']'
          | b'_'
          | b'~'
      )
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn methods() {
    assert!(method_is_valid(b"GET") && method_is_valid(b"QUERY") && method_is_valid(b"MSEARCH"));
    assert!(!method_is_valid(b"get") && !method_is_valid(b"FOO") && !method_is_valid(b""));
    let no_query = [(
      "envoy.reloadable_features.http1_allow_query_method",
      crate::runtime::tests::Value::Bool(false),
    )];
    crate::runtime::tests::with_values(&no_query, || {
      assert!(!method_is_valid(b"QUERY") && method_is_valid(b"GET"));
    });
  }

  #[test]
  fn connect_targets() {
    for url in [&b"h:80"[..], b"a.b-c_d:443", b"[::1]:8443", b"1.2.3.4:0"] {
      assert!(
        connect_target_is_valid(url),
        "{}",
        String::from_utf8_lossy(url)
      );
    }
    for url in [
      &b"h"[..],
      b"h:",
      b":80",
      b"h:65536",
      b"h:8a",
      b"u@h:80",
      b"http://h:80",
      b"/h:80",
      b"h:80/",
      b"h:80?q",
      b"[::1]",
      b"[zz]:80",
      b"",
    ] {
      assert!(
        !connect_target_is_valid(url),
        "{}",
        String::from_utf8_lossy(url)
      );
    }
  }

  #[test]
  fn urls() {
    for url in [
      &b"/"[..],
      b"/a?b#c",
      b"*",
      b"/\t",
      b"http://a.com",
      b"h+t.p://x/y",
      b"http://u@a:1?x",
      b"http://a@b@c/",
    ] {
      assert!(url_is_valid(url, false), "{}", String::from_utf8_lossy(url));
    }
    for url in [
      &b""[..],
      b"abc",
      b"/\xc3\xa9",
      b"/ ",
      b"1http://a/",
      b"http:/a",
      b"http://a@@b/",
      b"http://a#b",
      b"http://a b/",
    ] {
      assert!(
        !url_is_valid(url, false),
        "{}",
        String::from_utf8_lossy(url)
      );
    }
    assert!(url_is_valid(b"example.com:443", true));
    assert!(!url_is_valid(b"example.com:443", false));
  }

  #[test]
  fn versions() {
    assert!(version_is_valid(b"HTTP/1.1") && version_is_valid(b"HTTP/2.0"));
    assert!(
      !version_is_valid(b"HTTP/1.10")
        && !version_is_valid(b"HTTP/1")
        && !version_is_valid(b"http/1.1")
    );
  }

  #[test]
  fn absolute_urls() {
    let parse = |url: &str| {
      parse_absolute_url(url.as_bytes()).map(|u| {
        (
          String::from_utf8_lossy(u.scheme).into_owned(),
          String::from_utf8_lossy(u.host_and_port).into_owned(),
          String::from_utf8_lossy(u.path_and_query).into_owned(),
        )
      })
    };
    let ok = |s: &str, h: &str, p: &str| Some((s.to_string(), h.to_string(), p.to_string()));
    assert_eq!(
      parse("http://Other.example.com:8080/a?b"),
      ok("http", "Other.example.com:8080", "/a?b")
    );
    assert_eq!(parse("HTTPS://a"), ok("HTTPS", "a", "/"));
    assert_eq!(parse("http://u:p@b.com/x"), ok("http", "b.com", "/x"));
    assert_eq!(parse("http://b.com?x=1"), ok("http", "b.com", "?x=1"));
    assert_eq!(parse("http://[::1]:80/"), ok("http", "[::1]:80", "/"));
    assert_eq!(parse("http://a_b/"), ok("http", "a_b", "/"));
    assert_eq!(parse("ftp://a/"), ok("ftp", "a", "/"));
    for bad in [
      "http:///a",
      "http://a:/",
      "http://a:x/",
      "http://a:65536/",
      "http://[::1/",
      "http://[zz]/",
      "http://[::1]x/",
      "http://a@b@c/",
      "http://a!b/",
      "http://@/",
      "h1://a/",
      "http//a",
    ] {
      assert_eq!(parse(bad), None, "{bad}");
    }
    assert_eq!(parse("http://a:65535/"), ok("http", "a:65535", "/"));
  }

  #[test]
  fn authorities() {
    assert!(
      authority_is_valid(b"user@a.com:80")
        && authority_is_valid(b"[::1]")
        && authority_is_valid(b"")
    );
    assert!(
      !authority_is_valid(b"a/b")
        && !authority_is_valid(b"a b")
        && !authority_is_valid(b"a\xc3\xa9")
    );
  }
}
