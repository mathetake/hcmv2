//! Unit tests of the gRPC-JSON transcoder, with the compat suite's `hcmv2.test.Library`.

use super::*;
use crate::headers::HeaderMap as Headers;

const LIBRARY: &[u8] = include_bytes!("../../../../testing/compat/transcoder/library.pb");

fn library() -> GrpcJsonTranscoder {
  let mut c = GrpcJsonTranscoder::default();
  c.services = vec!["hcmv2.test.Library".to_string()];
  c.descriptor_set = Some(DescriptorSet::ProtoDescriptorBin(LIBRARY.to_vec()));
  c
}

fn config_with(f: impl FnOnce(&mut GrpcJsonTranscoder)) -> Config {
  let mut c = library();
  c.convert_grpc_status = true;
  f(&mut c);
  Config::new(&c).unwrap()
}

fn config() -> Config {
  config_with(|_| {})
}

fn headers(method: &str, path: &str) -> Headers {
  let mut h = Headers::default();
  h.add(b":method", method.as_bytes());
  h.add(b":path", path.as_bytes());
  h
}

/// The gRPC frames the request makes, or the error it fails with.
fn request(config: &Config, method: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
  let mut t = config.create(&headers(method, path)).map_err(|(_, e)| e)?;
  if t.info.request_type_is_http_body {
    if let Some(e) = t.initial_status {
      return Err(e);
    }
    let mut payload = t.initial.clone();
    payload.extend_from_slice(&http_body_envelope(
      &t.info.request_body_field_path,
      b"",
      body.len(),
      &t.unknown,
    ));
    payload.extend_from_slice(body);
    return Ok(request::frame(&payload));
  }
  let r = t.request.as_mut().unwrap();
  r.add(body);
  r.finish();
  let out = r.translate();
  match r.status() {
    Some(e) => Err(e.to_string()),
    None => Ok(out),
  }
}

/// The messages of gRPC frames.
fn messages(mut frames: &[u8]) -> Vec<Vec<u8>> {
  let mut out = Vec::new();
  while frames.len() >= 5 {
    let len = u32::from_be_bytes([frames[1], frames[2], frames[3], frames[4]]) as usize;
    out.push(frames[5 .. 5 + len].to_vec());
    frames = &frames[5 + len ..];
  }
  out
}

fn json(config: &Config, ty: &str, message: &[u8]) -> Result<String, String> {
  let ty = config.pool.message_named(ty).unwrap();
  response::binary_to_json(&config.pool, ty, message, config.print)
}

/// JSON to the message of `Echo` and back.
fn round_trip(config: &Config, body: &str) -> Result<String, String> {
  let frames = request(config, "POST", "/echo", body.as_bytes())?;
  let m = messages(&frames);
  assert_eq!(m.len(), 1, "{body}");
  json(config, "hcmv2.test.Everything", &m[0])
}

#[test]
fn scalars_round_trip() {
  let c = config();
  assert_eq!(
    round_trip(
      &c,
      r#"{"d":1.5,"f":0.1,"i64":"-9007199254740993","u64":18446744073709551615,"i32":-7,
          "fx64":"5","fx32":6,"b":true,"s":"héllo <\u0001>","by":"aGk=","u32":4294967295,
          "e":"HISTORY","sfx32":-1,"sfx64":"-2","si32":-3,"si64":"-4"}"#
    )
    .unwrap(),
    r#"{"d":1.5,"f":0.1,"i64":"-9007199254740993","u64":"18446744073709551615","i32":-7,"fx64":"5","fx32":6,"b":true,"s":"héllo \u003c\u0001\u003e","by":"aGk=","u32":4294967295,"e":"HISTORY","sfx32":-1,"sfx64":"-2","si32":-3,"si64":"-4"}"#
  );
}

#[test]
fn names_and_lenient_json() {
  let c = config();
  assert_eq!(
    round_trip(
      &c,
      "{snake_case_name: 'a', snakeCaseName2: 1, customName: \"b\", 'ri32': [1, 2,], }"
    )
    .unwrap(),
    r#"{"ri32":[1,2],"snakeCaseName":"a","customName":"b"}"#
  );
  assert_eq!(
    round_trip(&c, r#"{"json_named":"x","unknown":{"a":[1,{"b":2}]}}"#).unwrap(),
    r#"{"customName":"x"}"#
  );
}

#[test]
fn well_known_types() {
  let c = config();
  assert_eq!(
    round_trip(
      &c,
      r#"{"ts":"1970-01-01T00:00:01.500+01:00","du":"-1.000000001s","fm":"a.bC,dE",
          "st":{"k":[1,"x",null,true,{"n":{}}]},"v":2,"lv":[1],"w32":5,"ws":"s","wb":false,
          "wby":"AA==","wd":"NaN","wu64":"7","empty":{},
          "any":{"@type":"type.googleapis.com/hcmv2.test.Book","id":"3","title":"t"}}"#
    )
    .unwrap(),
    r#"{"ts":"1969-12-31T23:00:01.500Z","du":"-1.000000001s","fm":"a.bC,dE","st":{"k":[1,"x",null,true,{"n":{}}]},"v":2,"lv":[1],"any":{"@type":"type.googleapis.com/hcmv2.test.Book","id":"3","title":"t"},"w32":5,"ws":"s","wb":false,"wby":"AA==","wd":"NaN","wu64":"7","empty":{}}"#
  );
}

#[test]
fn maps_oneofs_and_repeated() {
  let c = config();
  assert_eq!(
    round_trip(
      &c,
      r#"{"m":{"a":1,"b":2},"mn":{"5":{"s":"x"}},"mb":{"true":"y"},"oi":3,"opt":0,
          "rn":[{"i32":1},{}],"re":["FICTION",2],"rs":"one","mv":{"k":"v"},"rv":[1]}"#
    )
    .unwrap(),
    r#"{"rs":["one"],"rn":[{"i32":1},{}],"re":["FICTION","HISTORY"],"m":{"a":1,"b":2},"mn":{"5":{"s":"x"}},"mb":{"true":"y"},"oi":3,"opt":0,"rv":[1],"mv":{"k":"v"}}"#
  );
  assert_eq!(
    round_trip(&c, r#"{"os":"a","oi":1}"#).unwrap_err(),
    ": invalid value oneof field 'choice' is already set. Cannot set 'oi' for type oneof"
  );
}

#[test]
fn invalid_values_and_parse_errors() {
  let c = config();
  assert_eq!(
    round_trip(&c, r#"{"i32":"x"}"#).unwrap_err(),
    "i32: invalid value \"x\" for type TYPE_INT32"
  );
  assert_eq!(
    round_trip(&c, r#"{"nested":{"rn":[{"u32":-1}]}}"#).unwrap_err(),
    "nested.rn[0].u32: invalid value -1 for type TYPE_UINT32"
  );
  assert_eq!(
    round_trip(&c, r#"{"e":"NOPE"}"#).unwrap_err(),
    "e: invalid value \"NOPE\" for type type.googleapis.com/hcmv2.test.Genre"
  );
  assert_eq!(
    round_trip(&c, r#"{"i32": 1,, }"#).unwrap_err(),
    "Expected an object key or }.\n{\"i32\": 1,, }\n          ^"
  );
  assert_eq!(
    round_trip(&c, "{\"s\": \"abc").unwrap_err(),
    "Closing quote expected in string.\n\n^"
  );
  assert_eq!(
    round_trip(&c, r#"{"s":1}"#).unwrap_err(),
    "s: invalid value 1 for type TYPE_STRING"
  );
}

#[test]
fn proto2_required_fields() {
  let c = config();
  let legacy = |path: &str, body: &str| request(&c, "POST", path, body.as_bytes());
  assert!(legacy(
    "/legacy",
    r#"{"id":1,"inner":{"v":"a"},"items":[{"v":"b"}]}"#
  )
  .is_ok());
  assert_eq!(
    legacy("/legacy", r#"{"inner":{"v":"a"}}"#).unwrap_err(),
    ": missing field id"
  );
  assert_eq!(
    legacy("/legacy", r#"{"id":1,"inner":{}}"#).unwrap_err(),
    "inner: missing field v"
  );
  assert_eq!(
    legacy("/legacy", r#"{"id":1,"inner":{"v":"a"},"items":[{}]}"#).unwrap_err(),
    "items[0]: missing field v"
  );
  assert_eq!(
    legacy("/legacy", r#"{"id":null,"inner":{"v":"a"}}"#).unwrap_err(),
    ": missing field id"
  );
  assert!(legacy("/legacy?id=2", r#"{"inner":{"v":"a"}}"#).is_ok());
  assert!(legacy("/legacy?inner.v=q", r#"{"id":3}"#).is_ok());
}

#[test]
fn bindings() {
  let c = config();
  let frames = request(
    &c,
    "GET",
    "/shelves/12?theme=a%20b&books.title=t&genre=FICTION",
    b"",
  )
  .unwrap();
  assert_eq!(
    json(&c, "hcmv2.test.Shelf", &messages(&frames)[0]).unwrap(),
    r#"{"id":"12","theme":"a b","books":[{"title":"t"}],"genre":"FICTION"}"#
  );
  let frames = request(
    &c,
    "PATCH",
    "/shelves/3/books/4",
    br#"{"title":"x","id":9}"#,
  )
  .unwrap();
  assert_eq!(
    json(&c, "hcmv2.test.UpdateBookRequest", &messages(&frames)[0]).unwrap(),
    r#"{"shelf":"3","book":{"id":"9","title":"x"}}"#
  );
  let frames = request(&c, "GET", "/files/a/b%2Fc/d", b"").unwrap();
  assert_eq!(
    json(&c, "hcmv2.test.File", &messages(&frames)[0]).unwrap(),
    r#"{"path":"a/b%2Fc/d"}"#
  );
  assert_eq!(
    request(&c, "GET", "/shelves/1?nope=1", b"").unwrap_err(),
    "Could not find field \"nope\" in the type \"hcmv2.test.Shelf\"."
  );
  assert_eq!(
    request(&c, "GET", "/nothing", b"").unwrap_err(),
    "Could not resolve /nothing to a method."
  );
}

#[test]
fn streams() {
  let c = config();
  let frames = request(&c, "POST", "/shelves:batch", br#"[{"id":1},{"theme":"x"}]"#).unwrap();
  let m = messages(&frames);
  assert_eq!(m.len(), 2);
  assert_eq!(
    json(&c, "hcmv2.test.Shelf", &m[1]).unwrap(),
    r#"{"theme":"x"}"#
  );
  assert_eq!(
    request(&c, "POST", "/shelves:batch", br#"{"id":1}"#).unwrap_err(),
    "Expected an array instead of an object"
  );
  let mut t = c.create(&headers("GET", "/shelves/1/books")).unwrap();
  let mut frames = request::frame(b"\x08\x01");
  frames.extend(request::frame(b""));
  t.response.add(&frames);
  t.response.finish();
  assert_eq!(t.response.translate(&c.pool), br#"[{"id":"1"},{}]"#);
}

#[test]
fn whitespace_and_options() {
  let c = config_with(|c| {
    let mut p = super::api::grpc_json_transcoder::PrintOptions::default();
    p.add_whitespace = true;
    p.always_print_primitive_fields = true;
    p.always_print_enums_as_ints = true;
    p.preserve_proto_field_names = true;
    c.print_options = Some(p);
  });
  assert_eq!(
    json(&c, "hcmv2.test.Book", b"\x08\x01").unwrap(),
    "{\n \"id\": \"1\",\n \"title\": \"\",\n \"author_name\": \"\"\n}\n"
  );
  assert_eq!(
    json(&c, "hcmv2.test.Shelf", b"\x20\x02").unwrap(),
    "{\n \"id\": \"0\",\n \"theme\": \"\",\n \"books\": [],\n \"genre\": 2\n}\n"
  );
}

#[test]
fn numbers_print_as_protobuf_does() {
  assert_eq!(response::simple_dtoa(0.1), "0.1");
  assert_eq!(response::simple_dtoa(1e21), "1e+21");
  assert_eq!(response::simple_dtoa(1.0 / 3.0), "0.33333333333333331");
  assert_eq!(response::simple_ftoa(0.1), "0.1");
  assert_eq!(response::simple_ftoa(16777217.0), "16777216");
}

#[test]
fn config_errors() {
  let err = |f: fn(&mut GrpcJsonTranscoder)| {
    let mut c = library();
    f(&mut c);
    Config::new(&c).err().unwrap_or_default()
  };
  assert_eq!(
    err(|c| c.services = vec!["nope.Svc".to_string()]),
    "transcoding_filter: Could not find 'nope.Svc' in the proto descriptor"
  );
  assert_eq!(
    err(|c| c.descriptor_set = Some(DescriptorSet::ProtoDescriptorBin(b"\xff".to_vec()))),
    "transcoding_filter: Unable to parse proto descriptor"
  );
  assert_eq!(
    err(|c| c.descriptor_set = None),
    "Proto constraint validation failed (GrpcJsonTranscoderValidationError.DescriptorSet: value \
     is required)"
  );
  assert_eq!(err(|c| c.services.clear()), "");
}
