//! Envoy's `JsonFormatterImpl` and `OmitEmptyJsonFormatterImpl`: a `json_format` struct whose
//! string values may be format strings.

use super::{parse, typed, value, Commands, Context, Piece, Typed};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Value};

#[derive(Debug, Clone, PartialEq)]
enum Node {
  Null,
  /// Serialized when the format is parsed.
  Constant(Vec<u8>),
  Template(Vec<Piece>),
  /// Keys serialized as `"key":`, sorted.
  Object(Vec<(Vec<u8>, Node)>),
  List(Vec<Node>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonFormat {
  root: Vec<(Vec<u8>, Node)>,
  omit_empty_values: bool,
}

impl JsonFormat {
  pub fn new(format: &Struct, omit_empty_values: bool) -> Result<Self, String> {
    Self::with(format, omit_empty_values, &Commands::default())
  }

  /// [`JsonFormat::new`] with the commands that the format's `formatters` add.
  pub(super) fn with(format: &Struct, omit: bool, commands: &Commands) -> Result<Self, String> {
    Ok(Self {
      root: object(format, commands)?,
      omit_empty_values: omit,
    })
  }

  pub fn format(&self, ctx: &Context) -> Vec<u8> {
    let mut out = Vec::new();
    self.format_into(ctx, &mut out);
    out
  }

  /// [`JsonFormat::format`], appended to `out`.
  pub fn format_into(&self, ctx: &Context, out: &mut Vec<u8>) {
    if !emit_object(&self.root, ctx, self.omit_empty_values, out) {
      out.extend_from_slice(b"{}");
    }
    out.push(b'\n');
  }
}

fn object(s: &Struct, commands: &Commands) -> Result<Vec<(Vec<u8>, Node)>, String> {
  let mut fields: Vec<_> = s.fields.iter().collect();
  fields.sort_by(|a, b| a.0.cmp(b.0));
  fields
    .into_iter()
    .map(|(k, v)| {
      let mut key = Vec::new();
      quote(k.as_bytes(), &mut key);
      key.push(b':');
      Ok((key, node(v, commands)?))
    })
    .collect()
}

fn node(v: &Value, commands: &Commands) -> Result<Node, String> {
  Ok(match &v.kind {
    None | Some(Kind::NullValue(_)) => Node::Null,
    Some(Kind::NumberValue(n)) => Node::Constant(serialize_double(*n).into_bytes()),
    Some(Kind::StringValue(s)) if s.contains('%') => Node::Template(parse(s.as_bytes(), commands)?),
    Some(Kind::StringValue(s)) => {
      let mut out = Vec::new();
      quote(s.as_bytes(), &mut out);
      Node::Constant(out)
    },
    Some(Kind::BoolValue(b)) => Node::Constant(b.to_string().into_bytes()),
    Some(Kind::StructValue(s)) => Node::Object(object(s, commands)?),
    Some(Kind::ListValue(l)) => {
      let nodes = l.values.iter().map(|v| node(v, commands));
      Node::List(nodes.collect::<Result<_, _>>()?)
    },
    Some(_) => Node::Null,
  })
}

/// Writes the node; false, writing nothing, for a value the omit-empty formatter drops.
fn emit(node: &Node, ctx: &Context, omit: bool, out: &mut Vec<u8>) -> bool {
  match node {
    Node::Null if omit => return false,
    Node::Null => out.extend_from_slice(b"null"),
    Node::Constant(c) => out.extend_from_slice(c),
    Node::Template(pieces) if pieces.len() == 1 => match typed(&pieces[0], ctx) {
      None if omit => return false,
      None => out.extend_from_slice(b"null"),
      Some(Typed::Number(v)) => out.extend_from_slice(&v),
      Some(Typed::Str(v)) => quote(&v, out),
      Some(Typed::Value(v)) => value_json(&v, out),
    },
    Node::Template(pieces) => {
      out.push(b'"');
      for p in pieces {
        match value(p, ctx) {
          Some(v) => sanitize(&v.into_cow(), out),
          None if !omit => out.push(b'-'),
          None => {},
        }
      }
      out.push(b'"');
    },
    Node::Object(fields) => return emit_object(fields, ctx, omit, out),
    Node::List(items) => {
      out.push(b'[');
      let mut any = false;
      for item in items {
        let mark = out.len();
        if any {
          out.push(b',');
        }
        if emit(item, ctx, omit, out) {
          any = true;
        } else {
          out.truncate(mark);
        }
      }
      out.push(b']');
    },
  }
  true
}

fn emit_object(fields: &[(Vec<u8>, Node)], ctx: &Context, omit: bool, out: &mut Vec<u8>) -> bool {
  let start = out.len();
  out.push(b'{');
  let mut any = false;
  for (key, v) in fields {
    let mark = out.len();
    if any {
      out.push(b',');
    }
    out.extend_from_slice(key);
    if emit(v, ctx, omit, out) {
      any = true;
    } else {
      out.truncate(mark);
    }
  }
  if omit && !any {
    out.truncate(start);
    return false;
  }
  out.push(b'}');
  true
}

/// `Json::Utility::appendValueToString`: struct keys sorted, unset values null.
pub(crate) fn value_json(v: &Value, out: &mut Vec<u8>) {
  match &v.kind {
    Some(Kind::NumberValue(n)) => out.extend_from_slice(serialize_double(*n).as_bytes()),
    Some(Kind::StringValue(s)) => quote(s.as_bytes(), out),
    Some(Kind::BoolValue(b)) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    Some(Kind::StructValue(s)) => {
      let mut fields: Vec<_> = s.fields.iter().collect();
      fields.sort_by(|a, b| a.0.cmp(b.0));
      out.push(b'{');
      for (i, (k, v)) in fields.into_iter().enumerate() {
        if i > 0 {
          out.push(b',');
        }
        quote(k.as_bytes(), out);
        out.push(b':');
        value_json(v, out);
      }
      out.push(b'}');
    },
    Some(Kind::ListValue(l)) => {
      out.push(b'[');
      for (i, v) in l.values.iter().enumerate() {
        if i > 0 {
          out.push(b',');
        }
        value_json(v, out);
      }
      out.push(b']');
    },
    _ => out.extend_from_slice(b"null"),
  }
}

pub(crate) fn quote(s: &[u8], out: &mut Vec<u8>) {
  out.push(b'"');
  sanitize(s, out);
  out.push(b'"');
}

/// `Json::sanitize`: valid UTF-8 escapes control characters, `"` and `\` as JSON does;
/// otherwise every control, `"`, `\`, DEL and non-ASCII byte becomes `\u00xx`.
fn sanitize(s: &[u8], out: &mut Vec<u8>) {
  let flagged = |c: u8| c < 0x20 || c == b'"' || c == b'\\' || c >= 0x7f;
  if !s.iter().any(|&c| flagged(c)) {
    out.extend_from_slice(s);
    return;
  }
  let valid = std::str::from_utf8(s).is_ok();
  for &c in s {
    let short: &[u8] = match c {
      _ if !valid && flagged(c) => &[],
      0x08 => b"\\b",
      b'\t' => b"\\t",
      b'\n' => b"\\n",
      0x0c => b"\\f",
      b'\r' => b"\\r",
      b'"' => b"\\\"",
      b'\\' => b"\\\\",
      0x00 ..= 0x1f => &[],
      _ => {
        out.push(c);
        continue;
      },
    };
    if short.is_empty() {
      out.extend_from_slice(format!("\\u{c:04x}").as_bytes());
    } else {
      out.extend_from_slice(short);
    }
  }
}

/// `Buffer::Util::serializeDouble` with libc++'s `std::to_chars`: the shortest digits that
/// round-trip, in fixed or scientific notation, whichever is shorter.
fn serialize_double(d: f64) -> String {
  if d.is_nan() {
    return "null".to_string();
  }
  if d.is_infinite() {
    return if d > 0.0 { "inf" } else { "-inf" }.to_string();
  }
  let sci = format!("{d:e}");
  let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
  let exp: i32 = exp.parse().unwrap_or(0);
  let sci = format!(
    "{mantissa}e{}{:02}",
    if exp < 0 { '-' } else { '+' },
    exp.unsigned_abs()
  );
  let fixed = if d.fract() == 0.0 && d.abs() < 1e38 {
    // The exact integer, where `Display` would pad the shortest digits with zeros.
    let v = d as i128;
    if v == 0 && d.is_sign_negative() {
      "-0".to_string()
    } else {
      v.to_string()
    }
  } else {
    d.to_string()
  };
  if fixed.len() <= sci.len() {
    fixed
  } else {
    sci
  }
}

#[cfg(test)]
mod tests {
  use super::super::StreamInfo;
  use super::*;
  use crate::headers::HeaderMap;
  use envoy_types::pb::google::protobuf::ListValue;

  fn kind(k: Option<Kind>) -> Value {
    let mut v = Value::default();
    v.kind = k;
    v
  }

  fn s(v: &str) -> Value {
    kind(Some(Kind::StringValue(v.to_string())))
  }

  fn n(v: f64) -> Value {
    kind(Some(Kind::NumberValue(v)))
  }

  fn obj(fields: &[(&str, Value)]) -> Struct {
    let mut s = Struct::default();
    s.fields = fields
      .iter()
      .map(|(k, v)| (k.to_string(), v.clone()))
      .collect();
    s
  }

  fn sv(fields: &[(&str, Value)]) -> Value {
    kind(Some(Kind::StructValue(obj(fields))))
  }

  fn list(values: Vec<Value>) -> Value {
    let mut l = ListValue::default();
    l.values = values;
    kind(Some(Kind::ListValue(l)))
  }

  fn run(format: &Struct, omit: bool) -> String {
    let mut req = HeaderMap::new();
    req.add(b":path", b"/p?q=1");
    req.add(b"x-empty", b"");
    req.add(b"x-ctl", b"a\"b\\c\n\x01\x7f");
    req.add(b"x-bad", b"\xff\"");
    let info = StreamInfo {
      response_code: Some(503),
      response_code_details: Some("no healthy"),
      route_name: Some("r"),
      ..Default::default()
    };
    let ctx = Context {
      request_headers: Some(&req),
      local_reply_body: b"upstream failed",
      info: &info,
      ..Default::default()
    };
    String::from_utf8(JsonFormat::new(format, omit).unwrap().format(&ctx)).unwrap()
  }

  #[test]
  fn cel_values_keep_their_types() {
    let f = obj(&[
      ("int", s("%TYPED_CEL(1 + 1)%")),
      ("text", s("%CEL(1 + 1)%")),
      ("list", s("%TYPED_CEL([1, 'a', true, null])%")),
      ("map", s("%TYPED_CEL({'b': 1, 'a': [2u], 3: 1.5})%")),
      ("bytes", s("%TYPED_CEL(b'ab')%")),
      ("short", s("%TYPED_CEL('abcdef'):3%")),
      ("path", s("%TYPED_CEL(request.path)%")),
      ("error", s("%TYPED_CEL(1 / 0)%")),
      ("set", s("%TYPED_CEL(request)%")),
      ("key", s("%TYPED_CEL({true: 1})%")),
      ("type", s("%TYPED_CEL([type(1)])%")),
      ("null", s("%TYPED_CEL(null)%")),
      ("mixed", s("n=%TYPED_CEL(1)%")),
      ("duration", s("%TYPED_CEL(duration('1.5s'))%")),
      (
        "time",
        s("%TYPED_CEL(timestamp('2024-03-05T06:07:08.009Z'))%"),
      ),
    ]);
    assert_eq!(
      run(&f, false),
      concat!(
        r#"{"bytes":"YWI=","duration":"1.500s","error":null,"int":2,"key":null,"#,
        r#""list":[1,"a",true,null],"map":{"3":1.5,"a":[2],"b":1},"mixed":"n=1","#,
        r#""null":null,"path":"/p?q=1","set":null,"short":"abc","text":"2","#,
        r#""time":"2024-03-05T06:07:08.009Z","type":null}"#,
        "\n"
      )
    );
  }

  #[test]
  fn dynamic_metadata_keeps_its_type() {
    let m = crate::format::tests::sample_metadata();
    let f = obj(&[
      ("st", s("%DYNAMIC_METADATA(ns:st)%")),
      ("n", s("%DYNAMIC_METADATA(ns:n)%")),
      ("b", s("%DYNAMIC_METADATA(ns:b)%")),
      ("l", s("%DYNAMIC_METADATA(ns:l)%")),
      ("short", s("%DYNAMIC_METADATA(ns:s):2%")),
      ("short_struct", s("%DYNAMIC_METADATA(ns:st):2%")),
      ("missing", s("%DYNAMIC_METADATA(ns:x)%")),
      ("null", s("%DYNAMIC_METADATA(ns:null)%")),
      ("mixed", s("n=%DYNAMIC_METADATA(ns:n)%")),
    ]);
    let run = |omit| {
      let ctx = Context {
        info: &StreamInfo {
          dynamic_metadata: Some(&m),
          ..Default::default()
        },
        ..Default::default()
      };
      String::from_utf8(JsonFormat::new(&f, omit).unwrap().format(&ctx)).unwrap()
    };
    assert_eq!(
      run(false),
      concat!(
        r#"{"b":true,"l":["x",1],"missing":null,"mixed":"n=2","n":2,"null":null,"#,
        r#""short":"he","short_struct":{"a":"x\"","z":1.5},"st":{"a":"x\"","z":1.5}}"#,
        "\n"
      )
    );
    assert_eq!(
      run(true),
      concat!(
        r#"{"b":true,"l":["x",1],"mixed":"n=2","n":2,"#,
        r#""short":"he","short_struct":{"a":"x\"","z":1.5},"st":{"a":"x\"","z":1.5}}"#,
        "\n"
      )
    );
  }

  #[test]
  fn filter_state_is_a_string() {
    let state = crate::format::tests::sample_filter_state();
    let f = obj(&[
      ("plain", s("%FILTER_STATE(t:PLAIN)%")),
      ("short", s("%FILTER_STATE(t:PLAIN):2%")),
      ("typed", s("%FILTER_STATE(t):2%")),
      ("escaped", s("%FILTER_STATE(s:PLAIN)%")),
      ("field", s("%FILTER_STATE(t:FIELD:x)%")),
      ("module", s("%FILTER_STATE(m)%")),
      ("flag", s("%FILTER_STATE(b):2%")),
      ("flag_plain", s("%FILTER_STATE(b:PLAIN)%")),
    ]);
    let ctx = Context {
      info: &StreamInfo {
        filter_state: Some(&state),
        ..Default::default()
      },
      ..Default::default()
    };
    assert_eq!(
      String::from_utf8(JsonFormat::new(&f, false).unwrap().format(&ctx)).unwrap(),
      concat!(
        "{\"escaped\":\"a<\\\"b\\\"\\n\u{7f}\",\"field\":null,",
        r#""flag":true,"flag_plain":"true","module":null,"#,
        r#""plain":"10.0.0.1","#,
        r#""short":"10","typed":"10.0.0.1"}"#,
        "\n"
      )
    );
  }

  #[test]
  fn grpc_status_numbers_and_durations_are_numbers() {
    let mut req = HeaderMap::new();
    req.add(b":path", b"/s/m?a=%41");
    req.add(b"content-type", b"application/grpc");
    let info = StreamInfo {
      response_code: Some(503),
      timing: crate::format::Timing {
        start: 1_000_000,
        last_downstream_rx: Some(3_000_000),
        ..Default::default()
      },
      upstream_ready: true,
      ..Default::default()
    };
    let ctx = Context {
      request_headers: Some(&req),
      info: &info,
      ..Default::default()
    };
    let f = obj(&[
      ("camel", s("%GRPC_STATUS%")),
      ("snake", s("%GRPC_STATUS(SNAKE_STRING)%")),
      ("number", s("%GRPC_STATUS(NUMBER)%")),
      ("number2", s("%GRPC_STATUS_NUMBER%")),
      ("duration", s("%COMMON_DURATION(DS_RX_BEG:DS_RX_END)%")),
      ("none", s("%COMMON_DURATION(DS_RX_BEG:US_TX_END)%")),
      ("query", s("%QUERY_PARAMS(DECODED)%")),
      ("protocol", s("%UPSTREAM_PROTOCOL%")),
    ]);
    assert_eq!(
      String::from_utf8(JsonFormat::new(&f, false).unwrap().format(&ctx)).unwrap(),
      concat!(
        r#"{"camel":"Unavailable","duration":2,"none":null,"number":14,"number2":14,"#,
        r#""protocol":"HTTP/1.1","query":"a=A","snake":"UNAVAILABLE"}"#,
        "\n"
      )
    );
  }

  #[test]
  fn route_resolutions_and_pool_ready_durations_are_numbers() {
    let ctx = Context {
      info: &StreamInfo {
        route_resolutions: 2,
        route_resolution_ns: 7_000,
        timing: crate::format::Timing {
          connection_pool_callback_latency: Some(4_000_000),
          ..Default::default()
        },
        ..Default::default()
      },
      ..Default::default()
    };
    let f = obj(&[
      ("count", s("%ROUTE_RESOLUTION_COUNT%")),
      ("time", s("%ROUTE_RESOLUTION_TIME_US%")),
      ("pool", s("%UPSTREAM_CONNECTION_POOL_READY_DURATION%")),
      ("bytes", s("%BYTES_RETRANSMITTED%")),
      ("close", s("%DOWNSTREAM_DETECTED_CLOSE_TYPE%")),
      ("rtt", s("%ROUNDTRIP_DURATION%")),
    ]);
    assert_eq!(
      String::from_utf8(JsonFormat::new(&f, false).unwrap().format(&ctx)).unwrap(),
      concat!(
        r#"{"bytes":0,"close":"Normal","count":2,"pool":4,"rtt":null,"time":7}"#,
        "\n"
      )
    );
  }

  #[test]
  fn coalesce_keeps_the_type_of_the_value_it_gives() {
    let m = crate::format::tests::sample_metadata();
    let mut req = HeaderMap::new();
    req.add(b"x-id", b"abcdef");
    let ctx = Context {
      request_headers: Some(&req),
      info: &StreamInfo {
        response_code: Some(503),
        dynamic_metadata: Some(&m),
        ..Default::default()
      },
      ..Default::default()
    };
    let f = obj(&[
      (
        "code",
        s(r#"%COALESCE({"operators":["UPSTREAM_CLUSTER","RESPONSE_CODE"]})%"#),
      ),
      (
        "id",
        s(r#"%COALESCE({"operators":[{"command":"REQ","param":"x-id"}]}):3%"#),
      ),
      (
        "meta",
        s(
          r#"%COALESCE({"operators":[{"command":"DYNAMIC_METADATA","param":"ns:null"},{"command":"DYNAMIC_METADATA","param":"ns:s"}]}):4%"#,
        ),
      ),
      (
        "number",
        s(r#"%COALESCE({"operators":[{"command":"DYNAMIC_METADATA","param":"ns:n"}]}):1%"#),
      ),
      (
        "none",
        s(r#"%COALESCE({"operators":[{"command":"REQ","param":"x-gone"}]})%"#),
      ),
      (
        "text",
        s(r#"c=%COALESCE({"operators":["RESPONSE_CODE"]})%"#),
      ),
    ]);
    assert_eq!(
      String::from_utf8(JsonFormat::new(&f, false).unwrap().format(&ctx)).unwrap(),
      concat!(
        r#"{"code":503,"id":"abc","meta":"hell","none":null,"number":2,"text":"c=503"}"#,
        "\n"
      )
    );
  }

  #[test]
  fn typed_values_sorted_keys_and_constants() {
    let f = obj(&[
      ("status", s("%RESPONSE_CODE%")),
      ("body", s("%LOCAL_REPLY_BODY%")),
      ("details", s("%RESPONSE_CODE_DETAILS%")),
      ("missing", s("%REQ(x-missing)%")),
      ("empty", s("%REQ(x-empty)%")),
      ("mixed", s("code=%RESPONSE_CODE% %REQ(x-missing)%")),
      ("percent", s("100%%")),
      ("constant", n(400.0)),
      ("flag", kind(Some(Kind::BoolValue(true)))),
      ("none", kind(Some(Kind::NullValue(0)))),
      (
        "nested",
        sv(&[
          ("b", s("%ROUTE_NAME%")),
          ("a", list(vec![s("%REQ(x-missing)%"), n(0.5)])),
        ]),
      ),
      ("B", s("upper")),
    ]);
    assert_eq!(
      run(&f, false),
      concat!(
        r#"{"B":"upper","body":"upstream failed","constant":400,"details":"no_healthy","#,
        r#""empty":"","flag":true,"missing":null,"mixed":"code=503 -","#,
        r#""nested":{"a":[null,0.5],"b":"r"},"none":null,"percent":"100%","status":503}"#,
        "\n"
      )
    );
  }

  #[test]
  fn omit_empty_values_drops_what_has_no_value() {
    let f = obj(&[
      ("status", s("%RESPONSE_CODE%")),
      ("missing", s("%REQ(x-missing)%")),
      ("empty", s("%REQ(x-empty)%")),
      ("mixed", s("%REQ(x-missing)%-%REQ(x-missing)%")),
      ("none", kind(None)),
      ("gone", sv(&[("a", s("%REQ(x-missing)%"))])),
      ("literal_empty", sv(&[])),
      ("items", list(vec![s("%REQ(x-missing)%"), sv(&[]), n(1.0)])),
      ("no_items", list(vec![s("%REQ(x-missing)%")])),
    ]);
    assert_eq!(
      run(&f, true),
      "{\"empty\":\"\",\"items\":[1],\"mixed\":\"-\",\"no_items\":[],\"status\":503}\n"
    );
    assert_eq!(run(&obj(&[("a", s("%REQ(x-missing)%"))]), true), "{}\n");
    assert_eq!(run(&obj(&[]), false), "{}\n");
    assert_eq!(
      run(&obj(&[("e", sv(&[])), ("n", kind(None))]), false),
      "{\"e\":{},\"n\":null}\n"
    );
  }

  #[test]
  fn strings_are_sanitized() {
    let f = obj(&[
      ("ctl", s("%REQ(x-ctl)%")),
      ("bad", s("%REQ(x-bad)%")),
      ("split", s("%REQ(x-bad)%%REQ(x-ctl)%")),
      ("k\"ey", s("v\u{3bb}\t")),
    ]);
    assert_eq!(
      run(&f, false),
      concat!(
        r#"{"bad":"\u00ff\u0022","ctl":"a\"b\\c\n\u0001"#,
        "\x7f",
        r#"","k\"ey":"v"#,
        "\u{3bb}",
        r#"\t","split":"\u00ff\u0022a\"b\\c\n\u0001"#,
        "\x7f",
        "\"}\n"
      )
    );
  }

  #[test]
  fn numbers_follow_to_chars() {
    for (v, want) in [
      (0.0, "0"),
      (-0.0, "-0"),
      (2.0, "2"),
      (0.5, "0.5"),
      (-2.5, "-2.5"),
      (10000.0, "10000"),
      (100000.0, "1e+05"),
      (1200000.0, "1200000"),
      (12000000.0, "1.2e+07"),
      (1e15, "1e+15"),
      (0.001, "0.001"),
      (0.0001, "1e-04"),
      (1e-300, "1e-300"),
      (1.234567891, "1.234567891"),
      (-989282.1087, "-989282.1087"),
      (1.23456789012345e+67, "1.23456789012345e+67"),
      (1152921504606846976.0, "1152921504606846976"),
      (f64::NAN, "null"),
      (f64::INFINITY, "inf"),
    ] {
      assert_eq!(serialize_double(v), want, "{v}");
    }
  }

  #[test]
  fn bad_templates_fail() {
    let err = JsonFormat::new(&obj(&[("a", s("50%"))]), false).unwrap_err();
    assert!(
      err.contains("Couldn't find valid command at position 2"),
      "{err}"
    );
    let err = JsonFormat::new(&obj(&[("a", s("%NOPE%"))]), false).unwrap_err();
    assert_eq!(err, "Not supported field in StreamInfo: NOPE");
  }
}
