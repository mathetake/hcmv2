//! `request_headers_to_add` and friends: Envoy's `Router::HeaderParser`.

use crate::format::{Context, Format, StreamInfo};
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

#[derive(Debug, Clone)]
struct HeaderToAdd {
  key: Vec<u8>,
  value: Format,
  action: AppendAction,
  keep_empty_value: bool,
}

/// One level's headers to add and remove.
#[derive(Debug, Clone, Default)]
pub struct HeaderMutations {
  add: Vec<HeaderToAdd>,
  remove: Vec<Vec<u8>>,
}

/// `HeaderUtility::isModifiableHeader`.
fn modifiable(name: &str) -> bool {
  !name.starts_with(':') && !name.eq_ignore_ascii_case("host")
}

impl HeaderMutations {
  pub fn new(add: &[HeaderValueOption], remove: &[String]) -> Result<Self, String> {
    let mut out = Self::default();
    for option in add {
      let Some(header) = &option.header else {
        return Err("header value option without a header".to_string());
      };
      #[allow(deprecated)]
      let action = match &option.append {
        Some(append) => {
          if option.append_action != HeaderAppendAction::AppendIfExistsOrAdd as i32 {
            return Err("Both append and append_action are set and it's not allowed".to_string());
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
      if !modifiable(&header.key) {
        return Err(":-prefixed or host headers may not be modified".to_string());
      }
      out.add.push(HeaderToAdd {
        key: header.key.to_ascii_lowercase().into_bytes(),
        value: Format::parse(&header.value, true)?,
        action,
        keep_empty_value: option.keep_empty_value,
      });
    }
    for name in remove {
      if !modifiable(name) {
        return Err(":-prefixed or host headers may not be removed".to_string());
      }
      out.remove.push(name.to_ascii_lowercase().into_bytes());
    }
    Ok(out)
  }

  pub fn is_empty(&self) -> bool {
    self.add.is_empty() && self.remove.is_empty()
  }

  /// `HeaderParser::evaluateHeaders` on request headers: removes, then overwrites, then appends.
  /// Values are formatted against the headers as they are after the removals.
  pub fn apply_to_request(&self, headers: &mut HeaderMap, info: &StreamInfo) {
    self.apply(headers, None, info);
  }

  /// Only the removals, which informational responses get.
  pub fn remove_from(&self, headers: &mut HeaderMap) {
    for name in &self.remove {
      headers.remove(name);
    }
  }

  /// The same on response headers, of a response to `request`.
  pub fn apply_to_response(&self, headers: &mut HeaderMap, request: &HeaderMap, info: &StreamInfo) {
    self.apply(headers, Some(request), info);
  }

  fn apply(&self, headers: &mut HeaderMap, request: Option<&HeaderMap>, info: &StreamInfo) {
    if self.is_empty() {
      return;
    }
    for name in &self.remove {
      headers.remove(name);
    }
    let current = headers.clone();
    let ctx = Context {
      request_headers: Some(request.unwrap_or(&current)),
      response_headers: request.map(|_| &current),
      info: *info,
      ..Context::default()
    };
    let mut overwrite = Vec::new();
    let mut append = Vec::new();
    for h in &self.add {
      let value = h.value.format(&ctx);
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
    m.apply_to_request(&mut h, &StreamInfo::default());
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
    m.apply_to_request(&mut h, &StreamInfo::default());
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
    m.apply_to_response(&mut response, &request, &StreamInfo::default());
    assert_eq!(
      entries(&response),
      pairs(&[("x-resp", "s"), ("x-both", "q/s")])
    );
    let mut request_only = map(&[("x-req", "q")]);
    m.apply_to_request(&mut request_only, &StreamInfo::default());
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
    m.apply_to_request(&mut h, &StreamInfo::default());
    assert_eq!(
      entries(&h),
      pairs(&[("x-a", "1"), ("x-b", "ignored"), ("x-a", "2")]),
      "the router reads value only"
    );
    assert!(HeaderMutations::new(&[], &[]).unwrap().is_empty());
  }

  #[test]
  #[allow(deprecated)]
  fn config_errors() {
    use HeaderAppendAction::AppendIfExistsOrAdd as Add;
    assert_eq!(
      err(&[option("x", "%REQ(a)", Add)], &[]),
      "Incorrect configuration: %REQ(a). Couldn't find valid command at position 0"
    );
    assert!(err(&[option("x", "50%", Add)], &[]).contains("Couldn't find valid command"));
    assert_eq!(
      err(&[option("x", "%BYTES_RETRANSMITTED%", Add)], &[]),
      "command %BYTES_RETRANSMITTED% is not supported yet"
    );
    assert_eq!(
      err(&[option("x", "%REQ()%", Add)], &[]),
      "REQ requires parameters"
    );
    for key in [":path", "Host"] {
      assert_eq!(
        err(&[option(key, "v", Add)], &[]),
        ":-prefixed or host headers may not be modified"
      );
    }
    for name in [":authority", "HOST"] {
      assert_eq!(
        err(&[], &[name]),
        ":-prefixed or host headers may not be removed"
      );
    }
    assert!(err(&[HeaderValueOption::default()], &[]).contains("without a header"));
    let mut both = option("x", "v", HeaderAppendAction::AddIfAbsent);
    both.append = Some(BoolValue::default());
    assert!(err(&[both], &[]).contains("Both append and append_action are set"));
    let mut unknown = option("x", "v", Add);
    unknown.append_action = 42;
    assert!(err(&[unknown], &[]).contains("unknown append_action 42"));
  }
}
