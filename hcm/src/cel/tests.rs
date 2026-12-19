use super::ast::{Constant, Expr};
use super::parser::parse;
use super::value::{Error, Value};
use super::{Options, Program};
use crate::format::{Context, StreamInfo};
use crate::headers::HeaderMap;
use crate::with;
use envoy_types::pb::cel::expr::{CheckedExpr, ParsedExpr};
use envoy_types::pb::envoy::config::core::v3::CelExpressionConfig;
use envoy_types::pb::xds::r#type::v3::cel_expression::ExprSpecifier;
use envoy_types::pb::xds::r#type::v3::CelExpression;

fn headers(list: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in list {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

/// What an expression's value is, shown as CEL would write it.
fn shown(v: &Value) -> String {
  match v {
    Value::Null => "null".to_string(),
    Value::Bool(b) => b.to_string(),
    Value::Int(i) => i.to_string(),
    Value::Uint(u) => format!("{u}u"),
    Value::Double(d) => format!("{d:?}"),
    Value::String(s) => format!("{s:?}"),
    Value::Bytes(b) => format!("b{:?}", String::from_utf8_lossy(b)),
    Value::Duration(d) => format!("duration({d}ns)"),
    Value::Timestamp(t) => format!("timestamp({t}ns)"),
    Value::List(l) => format!("[{}]", l.iter().map(shown).collect::<Vec<_>>().join(", ")),
    Value::Map(_) => "map".to_string(),
    Value::Metadata(_) => "metadata".to_string(),
    Value::Type(t) => format!("type({t:?})"),
    Value::Error(e) => format!("error({e:?})"),
  }
}

/// The value of `text` for a stream that nothing is known of.
fn eval(text: &str) -> String {
  let program = Program::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
  let ctx = Context::default();
  let value = program.evaluate(&ctx);
  shown(&value)
}

fn rejected(text: &str) -> String {
  Program::parse(text)
    .err()
    .unwrap_or_else(|| panic!("{text} is accepted"))
}

#[test]
fn literals() {
  for (text, value) in [
    ("1", "1"),
    ("-1", "-1"),
    ("0x1F", "31"),
    ("-0x10", "-16"),
    ("9223372036854775807", "9223372036854775807"),
    ("-9223372036854775808", "-9223372036854775808"),
    ("1u", "1u"),
    ("0xFFu", "255u"),
    ("18446744073709551615u", "18446744073709551615u"),
    ("1.5", "1.5"),
    ("-1.5", "-1.5"),
    ("1e3", "1000.0"),
    ("1.5e-3", "0.0015"),
    (".5", "0.5"),
    ("true", "true"),
    ("false", "false"),
    ("null", "null"),
    ("'a'", "\"a\""),
    ("\"a'b\"", "\"a'b\""),
    ("'''a\n'b'''", "\"a\\n'b\""),
    ("'a\\n\\t\\\\\\'\\\"'", "\"a\\n\\t\\\\'\\\"\""),
    ("'\\x41\\u00e9\\U0001F600\\101'", "\"Aé😀A\""),
    ("r'a\\n'", "\"a\\\\n\""),
    ("b'a\\xff'", "b\"a\u{fffd}\""),
    ("[1, 2u, 'a',]", "[1, 2u, \"a\"]"),
    ("[]", "[]"),
    ("{}", "map"),
  ] {
    assert_eq!(eval(text), value, "{text}");
  }
  for text in [
    "9223372036854775808",
    "18446744073709551616u",
    "'a",
    "'a\nb'",
    "'\\q'",
    "'\\x4'",
    "1 +",
    "(1",
    "[1",
    "{1}",
    "{1: 2",
    "a.",
    "a.1",
    "1 2",
    "$",
    "for",
    "in",
    "has(a)",
    "has(a.b, c)",
    "a ? b",
  ] {
    rejected(text);
  }
}

#[test]
fn the_tree_of_an_expression() {
  let ident = |name: &str| Expr::Ident(name.to_string());
  let int = |v: i64| Expr::Const(Constant::Int(v));
  assert_eq!(
    parse("a.b[1] + 2 * -c").unwrap(),
    Expr::call(
      "_+_",
      vec![
        Expr::call(
          "_[_]",
          vec![
            Expr::Select {
              operand: Box::new(ident("a")),
              field: "b".to_string(),
              test_only: false,
            },
            int(1),
          ]
        ),
        Expr::call("_*_", vec![int(2), Expr::call("-_", vec![ident("c")])]),
      ]
    )
  );
  assert_eq!(
    parse("a || b && !c ? 1 : 2 // rest").unwrap(),
    Expr::call(
      "_?_:_",
      vec![
        Expr::call(
          "_||_",
          vec![
            ident("a"),
            Expr::call("_&&_", vec![ident("b"), Expr::call("!_", vec![ident("c")])]),
          ]
        ),
        int(1),
        int(2),
      ]
    )
  );
  assert_eq!(
    parse("has(a.b) && a.f(1) in [x]").unwrap(),
    Expr::call(
      "_&&_",
      vec![
        Expr::Select {
          operand: Box::new(ident("a")),
          field: "b".to_string(),
          test_only: true,
        },
        Expr::call(
          "@in",
          vec![
            Expr::Call {
              function: "f".to_string(),
              target: Some(Box::new(ident("a"))),
              args: vec![int(1)],
            },
            Expr::List(vec![ident("x")]),
          ]
        ),
      ]
    )
  );
  assert_eq!(parse("1 - -1").unwrap(), parse("1 - (-1)").unwrap());
  assert_eq!(parse("[1].all(x, x > 0)").unwrap(), Expr::Comprehension);
  assert_eq!(
    parse("a.b.C{d: 1}").unwrap(),
    Expr::Message("a.b.C".to_string())
  );
}

#[test]
fn operators() {
  for (text, value) in [
    ("1 + 2 * 3", "7"),
    ("(1 + 2) * 3", "9"),
    ("7 / 2", "3"),
    ("-7 / 2", "-3"),
    ("7 % 3", "1"),
    ("-7 % 3", "-1"),
    ("7u / 2u", "3u"),
    ("1.0 / 2.0", "0.5"),
    ("1.0 / 0.0", "inf"),
    ("1 / 0", "error(DivideByZero)"),
    ("1 % 0", "error(DivideByZero)"),
    ("1u / 0u", "error(DivideByZero)"),
    ("9223372036854775807 + 1", "error(Overflow)"),
    ("-9223372036854775808 - 1", "error(Overflow)"),
    ("-9223372036854775808 / -1", "error(Overflow)"),
    ("-(-9223372036854775808)", "error(Overflow)"),
    ("0u - 1u", "error(Overflow)"),
    ("--1", "1"),
    ("-1u", "error(NoSuchOverload)"),
    ("1 + 1u", "error(NoSuchOverload)"),
    ("1 + 1.0", "error(NoSuchOverload)"),
    ("'a' + 'b'", "error(NoSuchOverload)"),
    ("[1] + [2]", "error(NoSuchOverload)"),
    ("!true", "false"),
    ("!!true", "true"),
    ("!1", "error(NoSuchOverload)"),
    ("1 == 1", "true"),
    ("1 == 1u", "true"),
    ("1 == 1.0", "true"),
    ("1u == 1.5", "false"),
    ("1 != 2", "true"),
    ("'a' == 'a'", "true"),
    ("'a' == 1", "false"),
    ("'a' != 1", "true"),
    ("null == null", "true"),
    ("null == 0", "false"),
    ("[1, 2] == [1.0, 2u]", "true"),
    ("[1, 2] == [1]", "false"),
    ("{'a': 1} == {'a': 1.0}", "true"),
    ("{'a': 1} == {'b': 1}", "false"),
    ("b'a' == b'a'", "true"),
    ("b'a' == 'a'", "false"),
    ("0.0 / 0.0 == 0.0 / 0.0", "false"),
    ("0.0 / 0.0 != 0.0 / 0.0", "true"),
    ("1 < 2", "true"),
    ("2 <= 2", "true"),
    ("1 > 2", "false"),
    ("2 >= 3", "false"),
    ("1 < 2u", "true"),
    ("-1 < 0u", "true"),
    ("1u < 1.5", "true"),
    // An integer is compared with a double as the double nearest to it.
    ("9223372036854775807 < 9223372036854775808.0", "false"),
    ("9223372036854775807 == 9223372036854775808.0", "true"),
    ("18446744073709551615u < 18446744073709551616.0", "false"),
    ("18446744073709551615u == 18446744073709551615.0", "true"),
    ("-1 == 18446744073709551615u", "false"),
    ("9223372036854775807 < 1e19", "true"),
    ("-9223372036854775808 > -1e19", "true"),
    ("1u > -0.5", "true"),
    ("1 < 0.0 / 0.0", "false"),
    ("'a' < 'b'", "true"),
    ("'a' < 'B'", "false"),
    ("b'a' < b'b'", "true"),
    ("false < true", "true"),
    ("'a' < 1", "error(NoSuchOverload)"),
    ("[1] < [2]", "error(NoSuchOverload)"),
    ("true ? 1 : 2", "1"),
    ("false ? 1 : 2", "2"),
    ("true ? 1 : 1 / 0", "1"),
    ("1 ? 1 : 2", "error(NoSuchOverload)"),
    ("1 / 0 > 0 ? 1 : 2", "error(DivideByZero)"),
  ] {
    assert_eq!(eval(text), value, "{text}");
  }
}

#[test]
fn logic_lets_the_value_that_decides_win_over_an_error() {
  for (text, value) in [
    ("true && true", "true"),
    ("true && false", "false"),
    ("false && 1 / 0 > 0", "false"),
    ("1 / 0 > 0 && false", "false"),
    ("1 / 0 > 0 && true", "error(DivideByZero)"),
    ("true && 1 / 0 > 0", "error(DivideByZero)"),
    ("true && 1", "error(NoSuchOverload)"),
    ("1 && false", "false"),
    ("true || 1 / 0 > 0", "true"),
    ("1 / 0 > 0 || true", "true"),
    ("1 / 0 > 0 || false", "error(DivideByZero)"),
    ("false || false", "false"),
    ("false || 1", "error(NoSuchOverload)"),
    ("1 || true", "true"),
    ("true && true && nope && false", "false"),
    ("false || nope || true", "true"),
    ("nope", "error(NoSuchAttribute)"),
    ("nope.a.b", "error(NoSuchAttribute)"),
    ("!nope", "error(NoSuchAttribute)"),
  ] {
    assert_eq!(eval(text), value, "{text}");
  }
}

#[test]
fn functions() {
  for (text, value) in [
    ("size('héllo')", "5"),
    ("'héllo'.size()", "5"),
    ("size(b'h\\xc3\\xa9')", "3"),
    ("size([1, 2])", "2"),
    ("size({'a': 1})", "1"),
    ("size(1)", "error(NoSuchOverload)"),
    ("'hello'.contains('ell')", "true"),
    ("contains('hello', 'x')", "false"),
    ("'hello'.startsWith('he')", "true"),
    ("'hello'.endsWith('lo')", "true"),
    ("'hello'.startsWith(1)", "error(NoSuchOverload)"),
    ("'hello'.matches('^h.*o$')", "true"),
    ("'hello'.matches('ell')", "true"),
    ("matches('hello', 'x')", "false"),
    ("'hello'.matches('h' + 'x')", "error(NoSuchOverload)"),
    ("1 in [1, 2]", "true"),
    ("1.0 in [1, 2]", "true"),
    ("3 in [1, 2]", "false"),
    ("'a' in [1]", "false"),
    ("'a' in {'a': 1}", "true"),
    ("'b' in {'a': 1}", "false"),
    ("1 in {1u: 1}", "true"),
    ("1.0 in {1: 1}", "true"),
    ("1.5 in {1: 1}", "false"),
    ("1 in 1", "error(NoSuchOverload)"),
    ("[1, 2][1]", "2"),
    ("[1, 2][1u]", "2"),
    ("[1, 2][1.0]", "2"),
    ("[1, 2][2]", "error(NoSuchKey)"),
    ("[1, 2][-1]", "error(NoSuchKey)"),
    ("[1, 2]['a']", "error(NoSuchOverload)"),
    ("{'a': 1}['a']", "1"),
    ("{'a': 1}['b']", "error(NoSuchKey)"),
    ("{'a': 1}.a", "1"),
    ("{'a': 1}.b", "error(NoSuchKey)"),
    ("has({'a': 1}.a)", "true"),
    ("has({'a': 1}.b)", "false"),
    ("{1: 'a', 2u: 'b', true: 'c'}[2]", "\"b\""),
    ("{1.5: 1}", "error(Invalid)"),
    ("{1: 1, 1: 2}", "error(Invalid)"),
    // A key is one of a type: these are two, and a number finds the one of its type first.
    ("{1: 1, 1u: 2}[1]", "1"),
    ("{1: 1, 1u: 2}[1u]", "2"),
    ("{1u: 2, 1: 1}[1.0]", "1"),
    ("{1u: 2}[1]", "2"),
    ("size({1: 1, 1u: 2})", "2"),
    ("1.a", "error(NoSuchField)"),
    ("'a'[0]", "error(NoSuchOverload)"),
    ("int(1)", "1"),
    ("int(1u)", "1"),
    ("int(18446744073709551615u)", "error(Overflow)"),
    ("int(1.9)", "1"),
    ("int(-1.9)", "-1"),
    ("int(1e30)", "error(Overflow)"),
    ("int(0.0 / 0.0)", "error(Overflow)"),
    ("int('12')", "12"),
    ("int(' -12 ')", "-12"),
    ("int('1.5')", "error(Invalid)"),
    ("int('a')", "error(Invalid)"),
    ("int(true)", "1"),
    ("uint(1)", "1u"),
    ("uint(-1)", "error(Overflow)"),
    ("uint(1.9)", "1u"),
    ("uint(-0.5)", "error(Overflow)"),
    ("uint(-0.0)", "0u"),
    ("uint(-1.0)", "error(Overflow)"),
    ("uint(18446744073709551616.0)", "error(Overflow)"),
    ("uint('12')", "12u"),
    ("uint('-1')", "error(Invalid)"),
    ("double(1)", "1.0"),
    ("double(1u)", "1.0"),
    ("double('1.5')", "1.5"),
    ("double('1e3')", "1000.0"),
    ("double('a')", "error(Invalid)"),
    ("double('0x10')", "16.0"),
    ("double('0X1.8p1')", "3.0"),
    ("double('-0x10')", "-16.0"),
    ("double('0x')", "error(Invalid)"),
    ("double('inf')", "inf"),
    ("double('-Infinity')", "-inf"),
    ("double('nan') == double('nan')", "false"),
    ("double('nan(1)') != 1.0", "true"),
    ("double('nan(') != 1.0", "error(Invalid)"),
    ("double('infinit')", "error(Invalid)"),
    ("double('1,5')", "error(Invalid)"),
    ("bool(true)", "true"),
    ("bool('true')", "true"),
    ("bool('f')", "false"),
    ("bool('yes')", "error(Invalid)"),
    ("bool(1)", "error(NoSuchOverload)"),
    ("bytes('a')", "b\"a\""),
    ("bytes(b'a')", "b\"a\""),
    ("dyn(1)", "1"),
    ("type(1)", "type(Int)"),
    ("type(1) == type(2)", "true"),
    ("type(1) == type(1u)", "false"),
    ("type('a') == type(type(1))", "false"),
    ("type(1) == int", "true"),
    ("type('a') == string", "true"),
    ("type(type(1)) == type", "true"),
    ("type(null) == null_type", "true"),
    ("type([]) == list && type({}) == map", "true"),
    ("int == uint", "false"),
    ("duration", "error(NoSuchAttribute)"),
    ("re.extract('a-b', '(.*)-(.*)', '\\\\2-\\\\1')", "\"b-a\""),
    ("re.capture('a-b', '(.*)-.*')", "\"a\""),
    ("re.captureN('a-b', '(?P<x>.*)-(.*)')['x']", "\"a\""),
    ("re.captureN('a-b', '(?P<x>.*)-(.*)')['2']", "\"b\""),
  ] {
    assert_eq!(eval(text), value, "{text}");
  }
  for text in [
    "string(1)",
    "nope(1)",
    "size(1, 2)",
    "1.contains()",
    "int()",
    "'a'.int()",
    "[1].all(x, x > 0)",
    "[1].exists(x, x > 0)",
    "[1].map(x, x)",
    "[1].filter(x, true)",
    "a.B{c: 1}",
    "'a'.matches('(')",
  ] {
    rejected(text);
  }
}

#[test]
fn times() {
  for (text, value) in [
    ("duration('1h30m')", "duration(5400000000000ns)"),
    ("duration('-1.5s')", "duration(-1500000000ns)"),
    ("duration('1ms1us1ns')", "duration(1001001ns)"),
    ("duration('0')", "duration(0ns)"),
    ("duration('1')", "error(Invalid)"),
    ("duration('s')", "error(Invalid)"),
    ("duration('1d')", "error(Invalid)"),
    ("duration('')", "error(Invalid)"),
    (
      "duration('1h') + duration('1m')",
      "duration(3660000000000ns)",
    ),
    (
      "duration('1h') - duration('1m')",
      "duration(3540000000000ns)",
    ),
    ("duration('1h') < duration('2h')", "true"),
    ("duration('90m').getHours()", "1"),
    ("duration('90m').getMinutes()", "90"),
    ("duration('90m').getSeconds()", "5400"),
    ("duration('1.5s').getMilliseconds()", "500"),
    ("duration('1h').getDate()", "error(NoSuchOverload)"),
    (
      "timestamp('1970-01-01T00:00:01Z')",
      "timestamp(1000000000ns)",
    ),
    ("timestamp('1970-01-01T01:00:00+01:00')", "timestamp(0ns)"),
    (
      "timestamp('1970-01-01T00:00:00.5Z')",
      "timestamp(500000000ns)",
    ),
    ("timestamp(1)", "timestamp(1000000000ns)"),
    ("timestamp('nope')", "error(Invalid)"),
    // The year has as many digits as it has, and the other fields one or two.
    ("timestamp('1970-1-1T0:0:1Z')", "timestamp(1000000000ns)"),
    ("timestamp('10000-01-01T00:00:00Z') > timestamp(0)", "true"),
    ("timestamp('1970-01-01T00:00:01.Z')", "error(Invalid)"),
    ("timestamp('1970-01-01T01:00:00+01')", "timestamp(0ns)"),
    ("timestamp('1970-01-01T01:00:00+0100')", "timestamp(0ns)"),
    (
      "timestamp('1970-01-01T01:00:01+01:00:01')",
      "timestamp(0ns)",
    ),
    ("timestamp('1970-01-01T01:00:00+1:00')", "error(Invalid)"),
    ("timestamp('1970-01-01T00:00:00+24:00')", "error(Invalid)"),
    ("timestamp('1970-01-01T00:00:00')", "error(Invalid)"),
    ("timestamp('1970-13-01T00:00:00Z')", "error(Invalid)"),
    ("timestamp('1970-02-30T00:00:00Z')", "error(Invalid)"),
    ("int(timestamp('1970-01-01T00:01:00Z'))", "60"),
    ("timestamp(0) + duration('1s')", "timestamp(1000000000ns)"),
    ("duration('1s') + timestamp(0)", "timestamp(1000000000ns)"),
    ("timestamp(10) - duration('1s')", "timestamp(9000000000ns)"),
    ("timestamp(10) - timestamp(4)", "duration(6000000000ns)"),
    ("timestamp(1) < timestamp(2)", "true"),
    (
      "timestamp('2024-02-29T12:34:56.789Z').getFullYear()",
      "2024",
    ),
    ("timestamp('2024-02-29T12:34:56.789Z').getMonth()", "1"),
    ("timestamp('2024-02-29T12:34:56.789Z').getDayOfYear()", "59"),
    (
      "timestamp('2024-02-29T12:34:56.789Z').getDayOfMonth()",
      "28",
    ),
    ("timestamp('2024-02-29T12:34:56.789Z').getDate()", "29"),
    ("timestamp('2024-02-29T12:34:56.789Z').getDayOfWeek()", "4"),
    ("timestamp('2024-02-29T12:34:56.789Z').getHours()", "12"),
    ("timestamp('2024-02-29T12:34:56.789Z').getMinutes()", "34"),
    ("timestamp('2024-02-29T12:34:56.789Z').getSeconds()", "56"),
    (
      "timestamp('2024-02-29T12:34:56.789Z').getMilliseconds()",
      "789",
    ),
    ("timestamp('2024-02-29T23:30:00Z').getDate('+01:00')", "1"),
    ("timestamp('2024-02-29T23:30:00Z').getHours('-02:30')", "21"),
    ("timestamp('2024-02-29T23:30:00Z').getHours('UTC')", "23"),
    ("timestamp('2024-02-29T23:30:00Z').getHours('GMT')", "23"),
    ("timestamp('2024-02-29T23:30:00Z').getHours('')", "23"),
    // A zone with a colon is read as hours and minutes, whatever else it has.
    ("timestamp('2024-02-29T23:30:00Z').getHours('02:00')", "1"),
    ("timestamp('2024-02-29T23:30:00Z').getHours('1:30')", "1"),
    ("timestamp('2024-02-29T23:30:00Z').getHours('99:00')", "2"),
    (
      "timestamp('2024-02-29T23:30:00Z').getHours('+2')",
      "error(Invalid)",
    ),
    (
      "timestamp('2024-02-29T23:30:00Z').getHours('1:')",
      "error(Invalid)",
    ),
    (
      "timestamp('2024-02-29T23:30:00Z').getHours('America/New_York')",
      "error(Invalid)",
    ),
    ("timestamp('1969-12-31T23:59:59Z').getFullYear()", "1969"),
    ("timestamp('1969-12-31T23:59:59Z').getDayOfWeek()", "3"),
    ("timestamp('0001-01-01T00:00:00Z').getFullYear()", "1"),
  ] {
    assert_eq!(eval(text), value, "{text}");
  }
}

#[test]
fn attributes_of_a_stream() {
  let request = headers(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/a/b?x=1&y=2#frag"),
    ("user-agent", "curl"),
    ("referer", "https://from/"),
    ("x-request-id", "id-1"),
    ("x-multi", "a"),
    ("x-multi", "b"),
  ]);
  let response = headers(&[(":status", "503"), ("content-type", "text/plain")]);
  let trailers = headers(&[("grpc-status", "7")]);
  let info = StreamInfo {
    start_ms: 1_700_000_000_000,
    response_code: Some(503),
    response_code_details: Some("via_upstream"),
    bytes_received: 10,
    bytes_sent: 20,
    requested_server_name: "sni.example.com",
    connection_id: 7,
    remote: Some("10.0.0.1:1234".parse().unwrap()),
    local: Some("[::1]:443".parse().unwrap()),
    route_name: Some("route"),
    virtual_host_name: Some("vhost"),
    cluster: Some("cluster"),
    attempt_count: Some(2),
    ..StreamInfo::default()
  };
  let ctx = Context {
    request_headers: Some(&request),
    request_trailers: None,
    response_headers: Some(&response),
    response_trailers: Some(&trailers),
    local_reply_body: &[],
    info: &info,
  };
  for (text, value) in [
    ("request.method", "\"GET\""),
    ("request.scheme", "\"https\""),
    ("request.host", "\"example.com\""),
    ("request.path", "\"/a/b?x=1&y=2#frag\""),
    ("request.url_path", "\"/a/b\""),
    ("request.query", "\"x=1&y=2\""),
    ("request.useragent", "\"curl\""),
    ("request.referer", "\"https://from/\""),
    ("request.id", "\"id-1\""),
    ("request.protocol", "\"HTTP/1.1\""),
    ("request.size", "10"),
    ("request.total_size > 10", "true"),
    ("request.time == timestamp(1700000000)", "true"),
    ("request.time.getFullYear()", "2023"),
    ("has(request.duration)", "false"),
    ("request.headers['user-agent']", "\"curl\""),
    ("request.headers['User-Agent']", "\"curl\""),
    ("request.headers['x-multi']", "\"a,b\""),
    ("request.headers['nope']", "error(NoSuchKey)"),
    ("request.headers[1]", "error(NoSuchKey)"),
    ("'x-multi' in request.headers", "true"),
    ("'nope' in request.headers", "false"),
    ("'bad name' in request.headers", "false"),
    ("has(request.headers.referer)", "true"),
    ("size(request.headers)", "8"),
    ("size(request)", "0"),
    ("'path' in request", "true"),
    ("'nope' in request", "false"),
    ("request.nope", "error(NoSuchKey)"),
    ("has(request.nope)", "false"),
    ("request['method']", "\"GET\""),
    ("response.code", "503"),
    ("response.code >= 500 && response.code <= 599", "true"),
    ("response.code_details", "\"via_upstream\""),
    ("response.size", "20"),
    ("response.flags", "0"),
    ("response.grpc_status", "7"),
    ("response.headers['content-type']", "\"text/plain\""),
    ("response.trailers['grpc-status']", "\"7\""),
    ("has(response.backend_latency)", "false"),
    ("connection.requested_server_name", "\"sni.example.com\""),
    ("connection.id", "7u"),
    ("connection.mtls", "false"),
    ("has(connection.tls_version)", "false"),
    ("source.address", "\"10.0.0.1:1234\""),
    ("source.port", "1234"),
    ("destination.address", "\"[::1]:443\""),
    ("destination.port", "443"),
    ("upstream.request_attempt_count", "2u"),
    ("has(upstream.address)", "false"),
    ("xds.route_name", "\"route\""),
    ("xds.virtual_host_name", "\"vhost\""),
    ("xds.cluster_name", "\"cluster\""),
    ("has(xds.nope)", "false"),
    ("has(filter_state.nope)", "false"),
    ("metadata", "error(NoSuchAttribute)"),
    // The maps of attributes say they have no size, and equal the maps without entries.
    ("request == request", "true"),
    ("request == {}", "true"),
    ("request == response", "true"),
    ("request == {'a': 1}", "false"),
    ("request.headers == request.headers", "true"),
    ("request.headers == {}", "false"),
    // The request's `host` is its authority.
    ("request.headers['host']", "\"example.com\""),
    ("request.headers.Host", "\"example.com\""),
    ("'host' in request.headers", "true"),
    ("'host' in response.headers", "false"),
    ("upstream_filter_state", "error(NoSuchAttribute)"),
  ] {
    let program = Program::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(shown(&program.evaluate(&ctx)), value, "{text}");
  }
  // A stream without the messages has the maps, which are empty.
  let none = Context::default();
  for (text, value) in [
    ("has(request.path)", "false"),
    ("request.headers['a']", "error(NoSuchKey)"),
    ("size(request.headers)", "0"),
    ("request.size", "0"),
    ("has(response.code)", "false"),
    ("response.code == 200", "error(NoSuchKey)"),
    ("request.query", "error(NoSuchKey)"),
  ] {
    let program = Program::parse(text).unwrap();
    assert_eq!(shown(&program.evaluate(&none)), value, "{text}");
  }
  assert!(Program::parse("response.code == 503")
    .unwrap()
    .matches(&ctx));
  assert!(!Program::parse("response.code").unwrap().matches(&ctx));
  assert!(!Program::parse("nope").unwrap().matches(&ctx));
  assert_eq!(
    Program::parse("1 / 0").unwrap().evaluate(&ctx).kind(),
    None,
    "{:?}",
    Error::DivideByZero
  );
}

/// What a control plane sends for `text`: the tree its parser made of it.
pub(crate) fn parsed(text: &str) -> CelExpression {
  let expr = parse(text).unwrap().to_proto();
  with(|e: &mut CelExpression| {
    e.cel_expr_parsed = Some(with(|p: &mut ParsedExpr| p.expr = Some(expr)))
  })
}

#[test]
fn the_tree_a_control_plane_sends_is_the_one_a_parser_makes() {
  for text in [
    "response.code >= 500 && response.code <= 599",
    "has(request.headers.a) ? [1, 2u, 3.5, null, true] : {'a': b'x', 2: -1}",
    "request.headers['x-a'].startsWith('a') || size(request.path) > 2 || !('a' in [])",
    "timestamp('2024-01-01T00:00:00Z').getFullYear('+01:00') == 2024",
  ] {
    let tree = parse(text).unwrap();
    assert_eq!(Expr::from_proto(&tree.to_proto()).unwrap(), tree, "{text}");
  }
  assert_eq!(
    Expr::from_proto(&Default::default()).err().unwrap(),
    "expression has no kind"
  );
}

#[test]
#[allow(deprecated)]
fn an_xds_expression_is_its_checked_tree_or_else_its_parsed_one() {
  let is = |e: &CelExpression| {
    let program = Program::of_xds(e, Options::default())?;
    Ok::<_, String>(shown(&program.evaluate(&Context::default())))
  };
  assert_eq!(is(&parsed("1 + 1")).unwrap(), "2");
  let mut both = parsed("1 + 1");
  both.cel_expr_checked = Some(with(|c: &mut CheckedExpr| {
    c.expr = Some(parse("'checked'").unwrap().to_proto())
  }));
  assert_eq!(is(&both).unwrap(), "\"checked\"");
  // The text is not read, nor is it missed where there is a tree.
  both.cel_expr_string = "'text'".to_string();
  assert_eq!(is(&both).unwrap(), "\"checked\"");
  let text = with(|e: &mut CelExpression| e.cel_expr_string = "1".to_string());
  assert_eq!(is(&text).err().unwrap(), "CEL expression not set.");
  assert_eq!(
    is(&CelExpression::default()).err().unwrap(),
    "CEL expression not set."
  );
  // The fields these replaced are read only without them, and then they are refused.
  let mut legacy = parsed("1");
  legacy.expr_specifier = Some(ExprSpecifier::ParsedExpr(Default::default()));
  assert_eq!(is(&legacy).unwrap(), "1");
  legacy.cel_expr_parsed = None;
  assert_eq!(
    is(&legacy).err().unwrap(),
    "xds.type.v3.CelExpression.parsed_expr is deprecated and HCM v2 does not support it"
  );
  legacy.expr_specifier = Some(ExprSpecifier::CheckedExpr(Default::default()));
  assert_eq!(
    is(&legacy).err().unwrap(),
    "xds.type.v3.CelExpression.checked_expr is deprecated and HCM v2 does not support it"
  );
  // What the tree asks for is checked as an expression's text is.
  assert_eq!(
    is(&parsed("nope(1)")).err().unwrap(),
    "No overload found in reference resolve step for nope"
  );
  assert_eq!(
    is(&with(
      |e: &mut CelExpression| e.cel_expr_parsed = Some(Default::default())
    ))
    .err()
    .unwrap(),
    "expression has no kind"
  );
}

#[test]
fn a_configuration_turns_on_conversions_to_strings_and_their_concatenation() {
  let config = |conversion: bool, concat: bool| {
    with(|c: &mut CelExpressionConfig| {
      c.enable_string_conversion = conversion;
      c.enable_string_concat = concat;
    })
  };
  let is = |text: &str, config: Option<&CelExpressionConfig>| {
    let program = Program::new(&parse(text).unwrap(), Options::new(config).unwrap())?;
    Ok::<_, String>(shown(&program.evaluate(&Context::default())))
  };
  assert_eq!(Options::new(None).unwrap(), Options::default());
  assert_eq!(
    is("string(1)", None).err().unwrap(),
    "No overload found in reference resolve step for string"
  );
  assert_eq!(
    is("string(1)", Some(&config(false, true))).err().unwrap(),
    "No overload found in reference resolve step for string"
  );
  let conversion = config(true, false);
  for (text, value) in [
    ("string(1)", "\"1\""),
    ("string(2u)", "\"2\""),
    ("string(true)", "\"true\""),
    ("string('a')", "\"a\""),
    ("string(b'ab')", "\"ab\""),
    ("string(1.5)", "\"1.5\""),
    // A double is written with the fewest digits that read back as it, as `%g` would lay
    // them out.
    ("string(1.0)", "\"1\""),
    ("string(-0.0)", "\"-0\""),
    ("string(0.1 + 0.2)", "\"0.30000000000000004\""),
    ("string(100000.0)", "\"100000\""),
    ("string(123456.7)", "\"123456.7\""),
    ("string(1000000.0)", "\"1e+06\""),
    ("string(1234567.8)", "\"1.2345678e+06\""),
    ("string(123456789012345680.0)", "\"1.2345678901234568e+17\""),
    ("string(0.0001)", "\"0.0001\""),
    ("string(0.00001)", "\"1e-05\""),
    ("string(1e-7)", "\"1e-07\""),
    ("string(1e300)", "\"1e+300\""),
    ("string(1e308 * 10.0)", "\"inf\""),
    ("string(-1e308 * 10.0)", "\"-inf\""),
    ("string(double('nan'))", "\"nan\""),
    ("string(double('-nan'))", "\"-nan(ind)\""),
  ] {
    assert_eq!(is(text, Some(&conversion)).unwrap(), value, "{text}");
  }
  // Without concatenation `+` is of numbers and times only.
  assert_eq!(is("'a' + 'b'", None).unwrap(), "error(NoSuchOverload)");
  assert_eq!(
    is("'a' + 'b'", Some(&conversion)).unwrap(),
    "error(NoSuchOverload)"
  );
  let concat = config(false, true);
  assert_eq!(is("'a' + 'b'", Some(&concat)).unwrap(), "\"ab\"");
  assert_eq!(is("b'a' + b'b'", Some(&concat)).unwrap(), "b\"ab\"");
  assert_eq!(is("1 + 2", Some(&concat)).unwrap(), "3");
  assert_eq!(
    is("'a' + 1", Some(&concat)).unwrap(),
    "error(NoSuchOverload)"
  );
}

/// The strings extension, which `enable_string_functions` turns on, as cel-cpp has it: positions
/// count code points, and an out-of-range one is an error.
#[test]
fn a_configuration_turns_on_the_string_functions() {
  let functions = with(|c: &mut CelExpressionConfig| c.enable_string_functions = true);
  let is = |text: &str| {
    let program = Program::new(
      &parse(text).unwrap(),
      Options::new(Some(&functions)).unwrap(),
    )
    .unwrap_or_else(|e| panic!("{text}: {e}"));
    shown(&program.evaluate(&Context::default()))
  };
  for (text, value) in [
    ("'a,b,,c'.split(',')", r#"["a", "b", "", "c"]"#),
    ("'a,b,c'.split(',', 2)", r#"["a", "b,c"]"#),
    ("'a,b,c'.split(',', 0)", "[]"),
    ("'a,b,c'.split(',', -1)", r#"["a", "b", "c"]"#),
    ("'a,'.split(',')", r#"["a", ""]"#),
    ("''.split(',')", r#"[""]"#),
    ("'a©b'.split('')", r#"["a", "©", "b"]"#),
    ("'abc'.split('', 2)", r#"["a", "bc"]"#),
    ("''.split('')", r#"[""]"#),
    ("'TacoCat'.lowerAscii()", r#""tacocat""#),
    ("'TacoCÆt'.upperAscii()", r#""TACOCÆT""#),
    ("'aXbXc'.replace('X', '-')", r#""a-b-c""#),
    ("'aXbXc'.replace('X', '-', 1)", r#""a-bXc""#),
    ("'aXbXc'.replace('X', '-', 0)", r#""aXbXc""#),
    ("'abc'.replace('', '-')", r#""-a-b-c-""#),
    ("'abc'.replace('', '-', 2)", r#""-a-bc""#),
    ("''.replace('', '-')", r#""-""#),
    ("'tacocat'.charAt(3)", r#""o""#),
    ("'ta©o'.charAt(2)", r#""©""#),
    ("'tacocat'.charAt(7)", r#""""#),
    ("'tacocat'.charAt(8)", "error(Invalid)"),
    ("'tacocat'.charAt(-1)", "error(Invalid)"),
    ("'tacocat'.indexOf('c')", "2"),
    ("'tacocat'.indexOf('c', 3)", "4"),
    ("'tacocat'.indexOf('c', -9)", "error(Invalid)"),
    ("'tacocat'.indexOf('x')", "-1"),
    ("'tacocat'.indexOf('')", "0"),
    ("'tacocat'.indexOf('', 7)", "7"),
    ("'tacocat'.indexOf('c', 8)", "error(Invalid)"),
    ("'ta©o©'.indexOf('©', 3)", "4"),
    ("'tacocat'.lastIndexOf('c')", "4"),
    ("'tacocat'.lastIndexOf('c', 3)", "2"),
    ("'tacocat'.lastIndexOf('')", "7"),
    ("'tacocat'.lastIndexOf('c', -1)", "error(Invalid)"),
    ("'tacocat'.lastIndexOf('c', 8)", "error(Invalid)"),
    ("'tacocat'.lastIndexOf('cat', 6)", "4"),
    ("'tacocat'.substring(4)", r#""cat""#),
    ("'tacocat'.substring(7)", r#""""#),
    ("'tacocat'.substring(8)", "error(Invalid)"),
    ("'tacocat'.substring(-1)", "error(Invalid)"),
    ("'tacocat'.substring(0, 4)", r#""taco""#),
    ("'tacocat'.substring(4, 4)", r#""""#),
    ("'ta©o©αT'.substring(2, 6)", r#""©o©α""#),
    ("'tacocat'.substring(7, 7)", r#""""#),
    // cel-cpp finds an end only before the string's end.
    ("'tacocat'.substring(4, 7)", "error(Invalid)"),
    ("'tacocat'.substring(3, 2)", "error(Invalid)"),
    (r"' \t a b \u3000'.trim()", r#""a b""#),
    ("'  '.trim()", r#""""#),
    (r#"strings.quote('a"b\\c\nd')"#, r#""\"a\\\"b\\\\c\\nd\"""#),
    ("['a', 'b'].join()", r#""ab""#),
    ("['a', 'b'].join('-')", r#""a-b""#),
    ("[].join('-')", r#""""#),
    ("['a', 1].join('-')", "error(NoSuchOverload)"),
    ("'ta©o'.reverse()", r#""o©at""#),
    ("'%s, %d%%'.format(['a', 1])", r#""a, 1%""#),
    (
      "'%s'.format([[1, 'a', 2.5, true, null]])",
      r#""[1, a, 2.5, true, null]""#,
    ),
    ("'%s'.format([{'b': 1, 'a': [2]}])", r#""{a: [2], b: 1}""#),
    ("'%s %s'.format([1.0, 1234567.0])", r#""1 1.23457e+06""#),
    (
      "'%s %s %s'.format([0.0001, 0.00001, -0.0])",
      r#""0.0001 1e-05 -0""#,
    ),
    ("'%s'.format([double('nan')])", r#""NaN""#),
    (
      "'%s %s'.format([duration('1.5s'), timestamp('2024-01-02T03:04:05.5Z')])",
      r#""1.500s 2024-01-02T03:04:05.5Z""#,
    ),
    (
      "'%s %s'.format([type(1), type(duration('1s'))])",
      r#""int google.protobuf.Duration""#,
    ),
    ("'%d %d'.format([-3, 4u])", r#""-3 4""#),
    ("'%d'.format([1.5])", r#""1.500000""#),
    (
      "'%f %.2f %.0f'.format([1.5, 2.675, 2.5])",
      r#""1.500000 2.67 2""#,
    ),
    (
      "'%e %.2e'.format([1234.5, 0.0])",
      r#""1.234500e+03 0.00e+00""#,
    ),
    ("'%f %e'.format(['NaN', '-Infinity'])", r#""NaN -Infinity""#),
    ("'%f'.format(['nan'])", "error(Invalid)"),
    ("'%b %b %b'.format([5, -5, true])", r#""101 -101 1""#),
    ("'%x %X %x'.format([255, -255, 'hi'])", r#""ff -FF 6869""#),
    ("'%o'.format([8])", r#""10""#),
    ("'%s'.format([])", "error(Invalid)"),
    ("'%'.format([1])", "error(Invalid)"),
    ("'%q'.format([1])", "error(Invalid)"),
    ("'%.f'.format([1.0])", "error(Invalid)"),
    ("'%.1001f'.format([1.0])", "error(Invalid)"),
    ("'%.3'.format([1.0])", "error(Invalid)"),
    ("'%d'.format(['a'])", "error(Invalid)"),
  ] {
    assert_eq!(is(text), value, "{text}");
  }
  // Without the option none of them is there.
  assert_eq!(
    Program::parse("'a'.trim()").err().unwrap(),
    "No overload found in reference resolve step for trim"
  );
}

#[test]
fn an_expression_says_whether_it_read_the_response() {
  let decide = |text: &str| Program::parse(text).unwrap().decide(&Context::default());
  assert_eq!(decide("true"), (true, false));
  assert_eq!(decide("1"), (false, false));
  assert_eq!(decide("request.path == '/'"), (false, false));
  assert_eq!(decide("response.code == 200"), (false, true));
  assert_eq!(decide("has(response.code)"), (false, true));
  assert_eq!(decide("!has(response.code)"), (true, true));
  // What is not evaluated is not read.
  assert_eq!(decide("false && response.code == 200"), (false, false));
  assert_eq!(decide("true || response.code == 200"), (true, false));
  assert_eq!(
    decide("true ? 1 == 1 : response.code == 200"),
    (true, false)
  );
  assert_eq!(decide("response.code == 200 || true"), (true, true));
}

/// An expression as deep as one may be is read, made ready, evaluated and dropped on a stack
/// of the size a thread has by default; one that is deeper is refused.
#[test]
fn nesting_is_bounded() {
  use super::ast::MAX_DEPTH;
  let nested = |depth: usize, wrap: &dyn Fn(Expr) -> Expr| {
    let mut e = Expr::Const(Constant::Int(1));
    for _ in 0 .. depth {
      e = wrap(e);
    }
    e
  };
  type Wrap = Box<dyn Fn(Expr) -> Expr>;
  let wraps: [(&str, Wrap); 4] = [
    ("negation", Box::new(|e| Expr::call("-_", vec![e]))),
    ("list", Box::new(|e| Expr::List(vec![e]))),
    (
      "select",
      Box::new(|e| Expr::Select {
        operand: Box::new(e),
        field: "a".to_string(),
        test_only: false,
      }),
    ),
    (
      "ternary",
      Box::new(|e| {
        Expr::call(
          "_?_:_",
          vec![
            Expr::Const(Constant::Bool(true)),
            e,
            Expr::Const(Constant::Null),
          ],
        )
      }),
    ),
  ];
  for (name, wrap) in &wraps {
    let deepest = nested(MAX_DEPTH, wrap).to_proto();
    let tree = Expr::from_proto(&deepest).unwrap_or_else(|e| panic!("{name}: {e}"));
    let program = Program::new(&tree, Options::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
    let ctx = Context::default();
    // What it evaluates to does not matter here: that it does is the test.
    let _ = shown(&program.evaluate(&ctx));
    assert_eq!(
      Expr::from_proto(&nested(MAX_DEPTH + 1, wrap).to_proto())
        .err()
        .unwrap(),
      "expression is nested too deep",
      "{name}"
    );
    assert_eq!(
      Program::new(&nested(MAX_DEPTH + 1, wrap), Options::default())
        .err()
        .unwrap(),
      "expression is nested too deep",
      "{name}"
    );
  }
  // Text nests less: the parser has its own bound, which is of what it reads within what.
  let within = |open: &str, close: &str, depth: usize| {
    format!("{}1{}", open.repeat(depth), close.repeat(depth))
  };
  assert_eq!(eval(&within("(", ")", 60)), "1");
  for (open, close) in [
    ("(", ")"),
    ("[", "]"),
    ("{1: ", "}"),
    ("size(", ")"),
    ("a[", "]"),
    ("-(", ")"),
    ("(true ? ", " : 2)"),
  ] {
    assert!(parse(&within(open, close, 60)).is_ok(), "{open}");
    for depth in [65, 5000, 50_000] {
      assert_eq!(
        parse(&within(open, close, depth)).err().unwrap(),
        "expression is nested too deep",
        "{open}"
      );
    }
  }
  // A chain is not nested in the text, but its tree is as deep as the chain is long, unless
  // it is of `&&` or of `||`, which are one node however many they are.
  let ready = |text: &str| Program::new(&parse(text)?, Options::default());
  for operator in [" && ", " || "] {
    let chain = vec!["true"; 50_000].join(operator);
    let program = ready(&chain).unwrap();
    assert!(program.matches(&Context::default()), "{operator}");
  }
  let sum = |terms: usize| vec!["1"; terms].join(" + ");
  assert_eq!(eval(&sum(100)), "100");
  let chains = [
    sum(50_000),
    vec!["1"; 50_000].join(" * "),
    vec!["1"; 50_000].join(" < "),
    format!("a{}", ".b".repeat(50_000)),
    format!("a{}", "[0]".repeat(50_000)),
    format!("a{}", ".size()".repeat(50_000)),
    format!("{}true", "!".repeat(50_000)),
    format!("{}a", "-".repeat(50_000)),
  ];
  for chain in &chains {
    assert_eq!(
      ready(chain).err().unwrap(),
      "expression is nested too deep",
      "{}",
      &chain[.. 20]
    );
  }
  // A chain that ends in what cannot be read leaves no tree behind, however deep it got.
  for chain in &chains {
    assert!(parse(&format!("{chain} )")).is_err());
  }
}

/// The connection's filter chain, listener direction and local DNS SAN, which Envoy reads from
/// the connection.
#[test]
fn attributes_of_the_connection_s_listener_and_certificate() {
  let certificates = crate::request_headers::Certificates {
    local_dns_san: "proxy.example.com".to_string(),
    ..Default::default()
  };
  let value = |info: &StreamInfo, text: &str| {
    let ctx = Context {
      info,
      ..Context::default()
    };
    shown(&Program::parse(text).unwrap().evaluate(&ctx))
  };
  let info = StreamInfo {
    filter_chain_name: "chain",
    listener_direction: Some(1),
    certificates: Some(&certificates),
    ..StreamInfo::default()
  };
  assert_eq!(value(&info, "xds.filter_chain_name"), "\"chain\"");
  assert_eq!(value(&info, "xds.listener_direction"), "1");
  assert_eq!(
    value(&info, "connection.dns_san_local_certificate"),
    "\"proxy.example.com\""
  );
  // A connection of no filter chain has an empty name, and one of no TLS no DNS SAN.
  let plain = StreamInfo::default();
  assert_eq!(value(&plain, "xds.filter_chain_name"), "\"\"");
  assert_eq!(value(&plain, "has(xds.listener_direction)"), "false");
  assert_eq!(
    value(&plain, "has(connection.dns_san_local_certificate)"),
    "false"
  );
}

#[test]
fn an_attribute_that_is_not_there_to_read_is_refused() {
  let ready = |text: &str| Program::parse(text).map(|_| ()).err();
  for attribute in [
    "connection.peer_certificate_valid",
    "upstream.tls_version",
    "upstream.subject_peer_certificate",
    "upstream.locality",
    "upstream.num_endpoints",
    "upstream.server_name",
    "xds.node",
    "xds.listener_metadata",
    "xds.cluster_metadata",
    "xds.upstream_host_metadata",
    "metadata.typed_filter_metadata",
  ] {
    let refused = Some(format!("the attribute {attribute} is not supported yet"));
    assert_eq!(ready(&format!("{attribute} == 1")), refused, "{attribute}");
    assert_eq!(ready(&format!("has({attribute})")), refused, "{attribute}");
    assert_eq!(
      ready(&format!("true || {attribute}.a")),
      refused,
      "{attribute}"
    );
    let (set, key) = attribute.split_once('.').unwrap();
    assert_eq!(
      ready(&format!("{set}['{key}'] == 1")),
      refused,
      "{attribute}"
    );
  }
  // What Envoy has not either is only not there, and so is what has a name of these under
  // another set.
  for text in [
    "has(xds.nope)",
    "has(connection.nope)",
    "has(request.node)",
    "has(connection.locality)",
    "has(upstream.termination_details)",
    "has(connection.termination_details)",
    "has(connection.transport_failure_reason)",
    "metadata.filter_metadata",
    "{'node': 1}.node == 1",
    "connection[request.path] == 1",
  ] {
    assert_eq!(ready(text), None, "{text}");
  }
}
