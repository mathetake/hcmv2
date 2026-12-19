//! `request_headers_to_add` and friends: Envoy's `Router::HeaderParser`.

use super::matcher::StringMatcher;
use crate::format::{Context, Format, StreamInfo};
use crate::headers::HeaderMap;
use crate::stream::HeaderKind;
use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::Action;
use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutation;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
use smallvec::SmallVec;
use std::borrow::Cow;

/// The formatted values of one level's headers to add, before they change the map.
type Values<'a> = SmallVec<[(&'a Vec<u8>, Cow<'a, [u8]>); 4]>;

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

/// The constraints of a `HeaderValue`: a key, and neither a key nor a value that is longer than
/// 16 KiB or has a NUL or a line break.
fn valid_header(key: &str, value: &str) -> Result<(), String> {
  let invalid = |field: &str, reason: &str| {
    Err(format!(
      "Proto constraint validation failed (HeaderValueValidationError.{field}: {reason})"
    ))
  };
  let bad = |text: &str| text.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'));
  if key.is_empty() {
    return invalid("Key", "value length must be at least 1 characters");
  }
  if key.len() > 16384 {
    return invalid("Key", "value length must be at most 16384 bytes");
  }
  if bad(key) {
    return invalid(
      "Key",
      "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
    );
  }
  if value.len() > 16384 {
    return invalid("Value", "value length must be at most 16384 bytes");
  }
  if bad(value) {
    return invalid(
      "Value",
      "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"",
    );
  }
  Ok(())
}

/// `HeaderUtility::isModifiableHeader`.
fn modifiable(name: &str) -> bool {
  !name.starts_with(':') && !name.eq_ignore_ascii_case("host")
}

impl HeaderMutations {
  pub fn new(add: &[HeaderValueOption], remove: &[String]) -> Result<Self, String> {
    Self::build(add, remove, true)
  }

  /// A value to add reads more of the stream than its headers.
  pub fn reads_stream(&self) -> bool {
    self.add.iter().any(|h| h.value.reads_stream())
  }

  fn build(add: &[HeaderValueOption], remove: &[String], check: bool) -> Result<Self, String> {
    let mut out = Self::default();
    for option in add {
      let Some(header) = &option.header else {
        return Err("header value option without a header".to_string());
      };
      crate::deprecated::header_value_option(option)?;
      valid_header(&header.key, &header.value)?;
      let action = match HeaderAppendAction::try_from(option.append_action) {
        Ok(HeaderAppendAction::AppendIfExistsOrAdd) => AppendAction::AppendIfExistsOrAdd,
        Ok(HeaderAppendAction::AddIfAbsent) => AppendAction::AddIfAbsent,
        Ok(HeaderAppendAction::OverwriteIfExistsOrAdd) => AppendAction::OverwriteIfExistsOrAdd,
        Ok(HeaderAppendAction::OverwriteIfExists) => AppendAction::OverwriteIfExists,
        _ => return Err(format!("unknown append_action {}", option.append_action)),
      };
      if check && !modifiable(&header.key) {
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
      if check && !modifiable(name) {
        return Err(":-prefixed or host headers may not be removed".to_string());
      }
      out.remove.push(name.to_ascii_lowercase().into_bytes());
    }
    Ok(out)
  }

  pub fn is_empty(&self) -> bool {
    self.add.is_empty() && self.remove.is_empty()
  }

  /// `HeaderParser::configure` of header values, which overwrite headers or add them.
  pub fn overwriting(values: &[HeaderValue]) -> Result<Self, String> {
    let options: Vec<HeaderValueOption> = values
      .iter()
      .map(|v| {
        crate::with(|o: &mut HeaderValueOption| {
          o.header = Some(v.clone());
          o.append_action = HeaderAppendAction::OverwriteIfExistsOrAdd as i32;
        })
      })
      .collect();
    Self::build(&options, &[], true)
  }
}

#[derive(Debug, Clone)]
enum Rule {
  Remove(Vec<u8>),
  Append(HeaderMutations),
  RemoveOnMatch(StringMatcher),
}

/// `Http::HeaderMutations`: `mutation_rules.v3.HeaderMutation` entries, applied in order to
/// request headers. Unlike `HeaderParser`, they may change pseudo-headers and `host`.
#[derive(Debug, Clone, Default)]
pub struct HeaderMutationRules(Vec<Rule>);

impl HeaderMutationRules {
  /// A value to append reads more of the stream than its headers.
  pub fn reads_stream(&self) -> bool {
    self.0.iter().any(|r| match r {
      Rule::Append(m) => m.reads_stream(),
      Rule::Remove(_) | Rule::RemoveOnMatch(_) => false,
    })
  }

  pub fn new(rules: &[HeaderMutation]) -> Result<Self, String> {
    rules
      .iter()
      .map(|m| {
        Ok(match &m.action {
          Some(Action::Remove(name)) => Rule::Remove(name.to_ascii_lowercase().into_bytes()),
          Some(Action::Append(option)) => Rule::Append(HeaderMutations::build(
            std::slice::from_ref(option),
            &[],
            false,
          )?),
          Some(Action::RemoveOnMatch(r)) => Rule::RemoveOnMatch(StringMatcher::new(
            r.key_matcher
              .as_ref()
              .ok_or("remove_on_match without a key_matcher")?,
          )?),
          Some(_) => return Err("unknown header mutation action".to_string()),
          None => return Err("header mutation without an action".to_string()),
        })
      })
      .collect::<Result<_, String>>()
      .map(Self)
  }

  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  pub fn apply(&self, headers: &mut HeaderMap, info: &StreamInfo) {
    let base = Context {
      info,
      ..Context::default()
    };
    self.evaluate(headers, HeaderKind::RequestHeaders, &base);
  }

  /// `HeaderMutations::evaluateHeaders` on the stream's map of `kind`. Each value is formatted
  /// against `base` with the map as it is then, except request trailers, which formats do not see.
  pub fn evaluate(&self, headers: &mut HeaderMap, kind: HeaderKind, base: &Context) {
    for rule in &self.0 {
      match rule {
        Rule::Remove(name) => {
          headers.remove(name);
        },
        Rule::Append(add) => {
          for h in &add.add {
            h.evaluate(headers, kind, base);
          }
        },
        Rule::RemoveOnMatch(m) => headers.remove_if(|k| m.matches(k)),
      }
    }
  }
}

impl HeaderToAdd {
  /// `AppendMutation::evaluateHeaders`.
  fn evaluate(&self, headers: &mut HeaderMap, kind: HeaderKind, base: &Context) {
    let present = headers.contains(&self.key);
    if (self.action == AppendAction::AddIfAbsent && present)
      || (self.action == AppendAction::OverwriteIfExists && !present)
    {
      return;
    }
    let current: &HeaderMap = headers;
    let mut ctx = *base;
    match kind {
      HeaderKind::RequestHeaders => ctx.request_headers = Some(current),
      HeaderKind::ResponseHeaders => ctx.response_headers = Some(current),
      HeaderKind::ResponseTrailers => ctx.response_trailers = Some(current),
      HeaderKind::RequestTrailers => {},
    }
    let value = self.value.format_cow(&ctx);
    if value.is_empty() && !self.keep_empty_value {
      return;
    }
    match (self.action, kind) {
      (AppendAction::OverwriteIfExists | AppendAction::OverwriteIfExistsOrAdd, _) => {
        headers.set(&self.key, &value)
      },
      (_, HeaderKind::RequestHeaders) => headers.add_request_header(&self.key, &value),
      (_, HeaderKind::ResponseHeaders) => headers.add_response_header(&self.key, &value),
      (_, HeaderKind::ResponseTrailers) => headers.add_response_trailer(&self.key, &value),
      (_, HeaderKind::RequestTrailers) => headers.add(&self.key, &value),
    }
  }
}

impl HeaderMutations {
  /// `HeaderParser::evaluateHeaders` on request headers: removes, then overwrites, then appends.
  /// Values are formatted against the headers as they are after the removals.
  pub fn apply_to_request(&self, headers: &mut HeaderMap, info: &StreamInfo) {
    self.apply(headers, None, true, info);
  }

  /// Only the removals, which informational responses get.
  pub fn remove_from(&self, headers: &mut HeaderMap) {
    for name in &self.remove {
      headers.remove(name);
    }
  }

  /// The same on response headers, of a response to `request`.
  pub fn apply_to_response(&self, headers: &mut HeaderMap, request: &HeaderMap, info: &StreamInfo) {
    self.apply(headers, Some(request), true, info);
  }

  /// The same on the headers of a local reply to `request`, formatted without them, as
  /// `HeaderParser::evaluateHeaders` with the stream info alone formats.
  pub fn apply_to_local_reply(
    &self,
    headers: &mut HeaderMap,
    request: &HeaderMap,
    info: &StreamInfo,
  ) {
    self.apply(headers, Some(request), false, info);
  }

  fn apply(
    &self,
    headers: &mut HeaderMap,
    request: Option<&HeaderMap>,
    formats_target: bool,
    info: &StreamInfo,
  ) {
    if self.is_empty() {
      return;
    }
    for name in &self.remove {
      headers.remove(name);
    }
    let current: &HeaderMap = headers;
    let ctx = Context {
      request_headers: Some(request.unwrap_or(current)),
      response_headers: request.map(|_| current).filter(|_| formats_target),
      info,
      ..Context::default()
    };
    let mut overwrite: Values = SmallVec::new();
    let mut append: Values = SmallVec::new();
    for h in &self.add {
      let value = h.value.format_cow(&ctx);
      if value.is_empty() && !h.keep_empty_value {
        continue;
      }
      match h.action {
        AppendAction::AppendIfExistsOrAdd => append.push((&h.key, value)),
        AppendAction::AddIfAbsent => {
          if !current.contains(&h.key) {
            append.push((&h.key, value));
          }
        },
        AppendAction::OverwriteIfExists => {
          if current.contains(&h.key) {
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

  #[test]
  fn headers_to_add_are_validated_as_header_values() {
    let add = |key: &str, value: &str| {
      let option = option(key, value, HeaderAppendAction::AppendIfExistsOrAdd);
      HeaderMutations::new(&[option], &[]).map(|_| ())
    };
    let err = |key: &str, value: &str| add(key, value).err().unwrap();
    let failed = |reason: &str| {
      format!("Proto constraint validation failed (HeaderValueValidationError.{reason})")
    };
    assert_eq!(
      err("", "v"),
      failed("Key: value length must be at least 1 characters")
    );
    let pattern = "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"";
    for key in ["a\nb", "a\rb", "a\0b"] {
      assert_eq!(err(key, "v"), failed(&format!("Key: {pattern}")));
    }
    for value in ["a\nb", "a\rb", "a\0b"] {
      assert_eq!(err("k", value), failed(&format!("Value: {pattern}")));
    }
    let long = "x".repeat(16385);
    assert_eq!(
      err(&long, "v"),
      failed("Key: value length must be at most 16384 bytes")
    );
    assert_eq!(
      err("k", &long),
      failed("Value: value length must be at most 16384 bytes")
    );
    assert!(add(&long[1 ..], &long[1 ..]).is_ok());
    assert!(add("k", "").is_ok());
  }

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
    let mut reply = map(&[("x-resp", "s")]);
    m.apply_to_local_reply(&mut reply, &request, &StreamInfo::default());
    assert_eq!(entries(&reply), pairs(&[("x-resp", "s"), ("x-both", "q/")]));
  }

  #[test]
  fn the_raw_value_is_not_read() {
    let mut replace = option("x-b", "ignored", HeaderAppendAction::OverwriteIfExistsOrAdd);
    replace.header.as_mut().unwrap().raw_value = b"raw".to_vec();
    let m = HeaderMutations::new(&[replace], &[]).unwrap();
    let mut h = map(&[("x-a", "1"), ("x-b", "old")]);
    m.apply_to_request(&mut h, &StreamInfo::default());
    assert_eq!(
      entries(&h),
      pairs(&[("x-a", "1"), ("x-b", "ignored")]),
      "the router reads value only"
    );
    assert!(HeaderMutations::new(&[], &[]).unwrap().is_empty());
  }

  #[test]
  fn config_errors() {
    use HeaderAppendAction::AppendIfExistsOrAdd as Add;
    assert_eq!(
      err(&[option("x", "%REQ(a)", Add)], &[]),
      "Incorrect configuration: %REQ(a). Couldn't find valid command at position 0"
    );
    assert!(err(&[option("x", "50%", Add)], &[]).contains("Couldn't find valid command"));
    assert_eq!(
      err(&[option("x", "%UPSTREAM_WIRE_BYTES_SENT%", Add)], &[]),
      "command %UPSTREAM_WIRE_BYTES_SENT% is not supported yet"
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
    let mut unknown = option("x", "v", Add);
    unknown.append_action = 42;
    assert!(err(&[unknown], &[]).contains("unknown append_action 42"));
  }

  #[test]
  fn mutation_rules_apply_in_order_and_may_change_any_header() {
    use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::RemoveOnMatch;
    use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
    use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
    let rule = |action| with(|m: &mut HeaderMutation| m.action = Some(action));
    let append = |key: &str, value: &str, a| rule(Action::Append(option(key, value, a)));
    let prefix = |p: &str| {
      rule(Action::RemoveOnMatch(with(|r: &mut RemoveOnMatch| {
        r.key_matcher = Some(with(|m: &mut StringMatcherProto| {
          m.match_pattern = Some(MatchPattern::Prefix(p.to_string()));
        }));
      })))
    };
    let rules = HeaderMutationRules::new(&[
      append(
        "x-copy",
        "%REQ(x-in)%",
        HeaderAppendAction::AppendIfExistsOrAdd,
      ),
      prefix("x-in"),
      rule(Action::Remove("X-Gone".to_string())),
      append(":path", "/new", HeaderAppendAction::OverwriteIfExistsOrAdd),
      append("host", "h", HeaderAppendAction::AddIfAbsent),
    ])
    .unwrap();
    assert!(!rules.is_empty());
    let mut h = HeaderMap::new();
    for (k, v) in [
      (":path", "/"),
      ("x-in", "1"),
      ("x-in-2", "2"),
      ("x-gone", "g"),
    ] {
      h.add(k.as_bytes(), v.as_bytes());
    }
    rules.apply(&mut h, &StreamInfo::default());
    assert_eq!(
      entries(&h),
      [(":path", "/new"), ("x-copy", "1"), ("host", "h")]
        .map(|(k, v)| (k.to_string(), v.to_string()))
    );
  }

  #[test]
  fn mutation_rules_need_an_action_and_a_matcher() {
    use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::RemoveOnMatch;
    assert!(HeaderMutationRules::new(&[]).unwrap().is_empty());
    assert_eq!(
      HeaderMutationRules::new(&[HeaderMutation::default()]).unwrap_err(),
      "header mutation without an action"
    );
    let no_matcher = with(|m: &mut HeaderMutation| {
      m.action = Some(Action::RemoveOnMatch(RemoveOnMatch::default()))
    });
    assert_eq!(
      HeaderMutationRules::new(&[no_matcher]).unwrap_err(),
      "remove_on_match without a key_matcher"
    );
    let bad_format = with(|m: &mut HeaderMutation| {
      m.action = Some(Action::Append(option(
        "x",
        "%NOT_A_COMMAND%",
        HeaderAppendAction::AppendIfExistsOrAdd,
      )))
    });
    assert!(HeaderMutationRules::new(&[bad_format]).is_err());
  }
}
