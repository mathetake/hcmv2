//! `request_headers_to_add` and friends: Envoy's `Router::HeaderParser`.

use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::HeaderValueOption;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppendAction {
  AppendIfExistsOrAdd,
  AddIfAbsent,
  OverwriteIfExistsOrAdd,
  OverwriteIfExists,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
  Literal(String),
  /// `%REQ(name?alternative):max_length%` and `%RESP(...)%`.
  Header {
    response: bool,
    names: Vec<Vec<u8>>,
    max_length: Option<usize>,
  },
  Protocol,
}

#[derive(Debug, Clone)]
struct HeaderToAdd {
  key: Vec<u8>,
  value: Vec<Piece>,
  action: AppendAction,
  keep_empty_value: bool,
}

/// The values a header value format can refer to.
struct FormatContext<'a> {
  request_headers: Option<&'a HeaderMap>,
  response_headers: Option<&'a HeaderMap>,
}

/// One level's headers to add and remove.
#[derive(Debug, Clone, Default)]
pub struct HeaderMutations {
  add: Vec<HeaderToAdd>,
  remove: Vec<Vec<u8>>,
}

impl HeaderMutations {
  pub fn new(add: &[HeaderValueOption], remove: &[String]) -> Result<Self, String> {
    let mut out = Self::default();
    for name in remove {
      let name = name.to_ascii_lowercase();
      if name.starts_with(':') || name == "host" {
        return Err(format!("cannot remove header '{name}'"));
      }
      out.remove.push(name.into_bytes());
    }
    for option in add {
      let Some(header) = &option.header else {
        return Err("header value option without a header".to_string());
      };
      let key = header.key.to_ascii_lowercase();
      if key.starts_with(':') || key == "host" {
        return Err(format!("cannot add header '{key}'"));
      }
      let raw = if header.raw_value.is_empty() {
        header.value.clone()
      } else {
        String::from_utf8_lossy(&header.raw_value).into_owned()
      };
      #[allow(deprecated)]
      let action = match &option.append {
        Some(append) => {
          if option.append_action != HeaderAppendAction::AppendIfExistsOrAdd as i32 {
            return Err("both append and append_action are set".to_string());
          }
          if append.value {
            AppendAction::AppendIfExistsOrAdd
          } else {
            AppendAction::OverwriteIfExistsOrAdd
          }
        },
        None => match HeaderAppendAction::try_from(option.append_action) {
          Ok(HeaderAppendAction::AppendIfExistsOrAdd) => AppendAction::AppendIfExistsOrAdd,
          Ok(HeaderAppendAction::AddIfAbsent) => AppendAction::AddIfAbsent,
          Ok(HeaderAppendAction::OverwriteIfExistsOrAdd) => AppendAction::OverwriteIfExistsOrAdd,
          Ok(HeaderAppendAction::OverwriteIfExists) => AppendAction::OverwriteIfExists,
          _ => return Err(format!("unknown append_action {}", option.append_action)),
        },
      };
      out.add.push(HeaderToAdd {
        key: key.into_bytes(),
        value: parse_format(&raw)?,
        action,
        keep_empty_value: option.keep_empty_value,
      });
    }
    Ok(out)
  }

  pub fn is_empty(&self) -> bool {
    self.add.is_empty() && self.remove.is_empty()
  }

  /// `HeaderParser::evaluateHeaders` on request headers: removes, then overwrites, then appends.
  /// Values are formatted against the headers as they are after the removals.
  pub fn apply_to_request(&self, headers: &mut HeaderMap) {
    self.apply(headers, None);
  }

  /// The same on response headers, of a response to `request`.
  pub fn apply_to_response(&self, headers: &mut HeaderMap, request: &HeaderMap) {
    self.apply(headers, Some(request));
  }

  fn apply(&self, headers: &mut HeaderMap, request: Option<&HeaderMap>) {
    if self.is_empty() {
      return;
    }
    for name in &self.remove {
      headers.remove(name);
    }
    let current = headers.clone();
    let ctx = match request {
      None => FormatContext {
        request_headers: Some(&current),
        response_headers: None,
      },
      Some(request) => FormatContext {
        request_headers: Some(request),
        response_headers: Some(&current),
      },
    };
    let mut overwrite = Vec::new();
    let mut append = Vec::new();
    for h in &self.add {
      let value = format(&h.value, &ctx);
      if value.is_empty() && !h.keep_empty_value {
        continue;
      }
      match h.action {
        AppendAction::AppendIfExistsOrAdd => append.push((&h.key, value)),
        AppendAction::AddIfAbsent => {
          if !headers.contains(&h.key) {
            append.push((&h.key, value));
          }
        },
        AppendAction::OverwriteIfExists => {
          if headers.contains(&h.key) {
            overwrite.push((&h.key, value));
          }
        },
        AppendAction::OverwriteIfExistsOrAdd => overwrite.push((&h.key, value)),
      }
    }
    for (k, v) in overwrite {
      headers.set(k, &v);
    }
    for (k, v) in append {
      if request.is_none() {
        headers.add_request_header(k, &v);
      } else {
        headers.add_response_header(k, &v);
      }
    }
  }
}

fn format(pieces: &[Piece], ctx: &FormatContext) -> Vec<u8> {
  let mut out = Vec::new();
  for p in pieces {
    match p {
      Piece::Literal(s) => out.extend_from_slice(s.as_bytes()),
      Piece::Protocol => out.extend_from_slice(b"HTTP/1.1"),
      Piece::Header {
        response,
        names,
        max_length,
      } => {
        let map = if *response {
          ctx.response_headers
        } else {
          ctx.request_headers
        };
        let value = map.and_then(|m| names.iter().find_map(|n| m.get(n)));
        if let Some(v) = value {
          let v = &v[.. max_length.map_or(v.len(), |l| l.min(v.len()))];
          out.extend_from_slice(v);
        }
      },
    }
  }
  out
}

/// Parses a header value format: literal text, `%%` for `%`, and the commands HCM v2 supports.
fn parse_format(s: &str) -> Result<Vec<Piece>, String> {
  let mut pieces = Vec::new();
  let mut literal = String::new();
  let mut rest = s;
  while let Some(i) = rest.find('%') {
    literal.push_str(&rest[.. i]);
    rest = &rest[i + 1 ..];
    if let Some(r) = rest.strip_prefix('%') {
      literal.push('%');
      rest = r;
      continue;
    }
    let Some(end) = rest.find('%') else {
      return Err(format!(
        "invalid header value format '{s}': unterminated command"
      ));
    };
    let command = &rest[.. end];
    rest = &rest[end + 1 ..];
    if !literal.is_empty() {
      pieces.push(Piece::Literal(std::mem::take(&mut literal)));
    }
    pieces.push(parse_command(command).ok_or_else(|| {
      format!("header value format '{s}': command %{command}% is not supported yet")
    })?);
  }
  literal.push_str(rest);
  if !literal.is_empty() {
    pieces.push(Piece::Literal(literal));
  }
  Ok(pieces)
}

fn parse_command(command: &str) -> Option<Piece> {
  if command == "PROTOCOL" {
    return Some(Piece::Protocol);
  }
  let (response, rest) = match command.strip_prefix("REQ(") {
    Some(r) => (false, r),
    None => (true, command.strip_prefix("RESP(")?),
  };
  let (args, tail) = rest.split_once(')')?;
  let max_length = match tail {
    "" => None,
    t => Some(t.strip_prefix(':')?.parse().ok()?),
  };
  let names: Vec<Vec<u8>> = args
    .split('?')
    .map(|n| n.trim().to_ascii_lowercase().into_bytes())
    .collect();
  if names.is_empty() || names.len() > 2 || names.iter().any(|n| n.is_empty()) {
    return None;
  }
  Some(Piece::Header {
    response,
    names,
    max_length,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::HeaderValue;
  use envoy_types::pb::google::protobuf::BoolValue;

  fn option(key: &str, value: &str, action: HeaderAppendAction) -> HeaderValueOption {
    with(|o: &mut HeaderValueOption| {
      o.header = Some(with(|h: &mut HeaderValue| {
        h.key = key.to_string();
        h.value = value.to_string();
      }));
      o.append_action = action as i32;
    })
  }

  fn entries(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect()
  }

  fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect()
  }

  fn err(add: &[HeaderValueOption], remove: &[&str]) -> String {
    let remove: Vec<String> = remove.iter().map(|s| s.to_string()).collect();
    HeaderMutations::new(add, &remove).err().unwrap()
  }

  #[test]
  fn append_actions() {
    use HeaderAppendAction::*;
    let m = HeaderMutations::new(
      &[
        option("X-Over", "new", OverwriteIfExistsOrAdd),
        option("x-append", "2", AppendIfExistsOrAdd),
        option("x-absent", "added", AddIfAbsent),
        option("x-present", "ignored", AddIfAbsent),
        option("x-missing", "ignored", OverwriteIfExists),
        option("x-present", "replaced", OverwriteIfExists),
      ],
      &["x-gone".to_string()],
    )
    .unwrap();
    let mut h = map(&[
      ("x-over", "old"),
      ("x-gone", "1"),
      ("x-present", "p"),
      ("x-append", "1"),
      ("x-over", "old2"),
      ("last", "l"),
    ]);
    m.apply_to_request(&mut h);
    assert_eq!(
      entries(&h),
      pairs(&[
        ("x-append", "1"),
        ("last", "l"),
        ("x-over", "new"),
        ("x-present", "replaced"),
        ("x-append", "2"),
        ("x-absent", "added"),
      ]),
      "overwrites move to the end, then appends follow"
    );
  }

  #[test]
  fn formatted_values() {
    use HeaderAppendAction::AppendIfExistsOrAdd as Add;
    let mut keep = option("x-kept", "%REQ(x-none)%", Add);
    keep.keep_empty_value = true;
    let m = HeaderMutations::new(
      &[
        option("x-copy", "<%REQ(X-Src)%>", Add),
        option("x-alt", "%REQ(x-none?x-src)%", Add),
        option("x-short", "%REQ(x-src):3%", Add),
        option("x-long", "%REQ(x-src):100%", Add),
        option("x-empty", "%REQ(x-none)%", Add),
        option("x-removed", "%REQ(x-drop)%", Add),
        keep,
        option("x-literal", "100%% %PROTOCOL%", Add),
      ],
      &["x-drop".to_string()],
    )
    .unwrap();
    let mut h = map(&[("x-src", "value"), ("x-drop", "d")]);
    m.apply_to_request(&mut h);
    assert_eq!(
      entries(&h),
      pairs(&[
        ("x-src", "value"),
        ("x-copy", "<value>"),
        ("x-alt", "value"),
        ("x-short", "val"),
        ("x-long", "value"),
        ("x-kept", ""),
        ("x-literal", "100% HTTP/1.1"),
      ])
    );
  }

  #[test]
  fn response_values_read_both_maps() {
    let m = HeaderMutations::new(
      &[option(
        "x-both",
        "%REQ(x-req)%/%RESP(x-resp)%",
        HeaderAppendAction::AppendIfExistsOrAdd,
      )],
      &[],
    )
    .unwrap();
    let request = map(&[("x-req", "q"), ("x-resp", "wrong")]);
    let mut response = map(&[("x-resp", "s")]);
    m.apply_to_response(&mut response, &request);
    assert_eq!(
      entries(&response),
      pairs(&[("x-resp", "s"), ("x-both", "q/s")])
    );
    let mut request_only = map(&[("x-req", "q")]);
    m.apply_to_request(&mut request_only);
    assert_eq!(entries(&request_only).last().unwrap().1, "q/");
  }

  #[test]
  #[allow(deprecated)]
  fn deprecated_append_and_raw_value() {
    let mut append = option("x-a", "2", HeaderAppendAction::AppendIfExistsOrAdd);
    append.append = Some(with(|b: &mut BoolValue| b.value = true));
    let mut replace = option("x-b", "ignored", HeaderAppendAction::AppendIfExistsOrAdd);
    replace.append = Some(BoolValue::default());
    replace.header.as_mut().unwrap().raw_value = b"raw".to_vec();
    let m = HeaderMutations::new(&[append, replace], &[]).unwrap();
    let mut h = map(&[("x-a", "1"), ("x-b", "old")]);
    m.apply_to_request(&mut h);
    assert_eq!(
      entries(&h),
      pairs(&[("x-a", "1"), ("x-b", "raw"), ("x-a", "2")])
    );
    assert!(HeaderMutations::new(&[], &[]).unwrap().is_empty());
  }

  #[test]
  #[allow(deprecated)]
  fn config_errors() {
    use HeaderAppendAction::AppendIfExistsOrAdd as Add;
    assert!(err(&[option("x", "%REQ(a)", Add)], &[]).contains("unterminated command"));
    assert!(err(&[option("x", "50%", Add)], &[]).contains("unterminated command"));
    for command in [
      "%START_TIME%",
      "%REQ()%",
      "%REQ(a?b?c)%",
      "%REQ(a):x%",
      "%REQ(a)x%",
      "%REQ(a%",
    ] {
      assert!(
        err(&[option("x", command, Add)], &[]).contains("is not supported yet"),
        "{command}"
      );
    }
    assert_eq!(
      err(&[option(":path", "/", Add)], &[]),
      "cannot add header ':path'"
    );
    assert_eq!(
      err(&[option("Host", "h", Add)], &[]),
      "cannot add header 'host'"
    );
    assert_eq!(
      err(&[], &[":authority"]),
      "cannot remove header ':authority'"
    );
    assert_eq!(err(&[], &["HOST"]), "cannot remove header 'host'");
    assert!(err(&[HeaderValueOption::default()], &[]).contains("without a header"));
    let mut both = option("x", "v", HeaderAppendAction::AddIfAbsent);
    both.append = Some(BoolValue::default());
    assert!(err(&[both], &[]).contains("both append and append_action"));
    let mut unknown = option("x", "v", Add);
    unknown.append_action = 42;
    assert!(err(&[unknown], &[]).contains("unknown append_action 42"));
  }
}
