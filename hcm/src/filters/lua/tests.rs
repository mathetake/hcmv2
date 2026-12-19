use super::api::Owner;
use super::*;
use crate::filter::{HttpCalloutResult, LocalReply};
use crate::filters::testing::FakeCallbacks;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::google::protobuf::value::Kind;

fn source(code: &str) -> DataSource {
  let mut d = DataSource::default();
  d.specifier = Some(Specifier::InlineString(code.to_string()));
  d
}

fn config(code: &str, f: impl FnOnce(&mut LuaProto)) -> Vec<u8> {
  let mut c = LuaProto {
    default_source_code: Some(source(code)),
    ..LuaProto::default()
  };
  f(&mut c);
  c.encode_to_vec()
}

fn factory(code: &str) -> Box<dyn HttpFilterFactory> {
  let ctx = FactoryContext {
    stat_prefix: "test",
    filter_name: "envoy.filters.http.lua",
    ..FactoryContext::default()
  };
  new_factory(&ctx, &config(code, |_| {})).unwrap()
}

fn error_of(code: &str, f: impl FnOnce(&mut LuaProto)) -> String {
  match new_factory(&FactoryContext::default(), &config(code, f)) {
    Ok(_) => panic!("no error"),
    Err(e) => e,
  }
}

fn route_error(c: LuaPerRouteProto) -> String {
  match new_route_config(&c.encode_to_vec()) {
    Ok(_) => panic!("no error"),
    Err(e) => e,
  }
}

fn request(pairs: &[(&str, &str)]) -> FakeCallbacks {
  let mut cb = FakeCallbacks::with_request(pairs);
  cb.can_buffer = true;
  cb
}

#[test]
fn a_configuration_is_checked() {
  assert!(error_of("function (", |_| {}).starts_with("script load error: "));
  assert!(error_of("error('top')", |_| {}).contains("top"));
  assert_eq!(
    error_of("", |c| c.inline_code = "x = 1".into()),
    "envoy.extensions.filters.http.lua.v3.Lua.inline_code is deprecated and HCM v2 does not \
     support it"
  );
  assert_eq!(
    error_of("", |c| c.package_paths = vec!["a".into(), String::new()]),
    "LuaValidationError.PackagePaths[1]: value length must be at least 1 characters"
  );
  assert_eq!(
    route_error(LuaPerRouteProto {
      r#override: Some(Override::Disabled(false)),
      ..LuaPerRouteProto::default()
    }),
    "LuaPerRouteValidationError.Disabled: value must equal true"
  );
  assert_eq!(
    route_error(LuaPerRouteProto {
      r#override: Some(Override::Name(String::new())),
      ..LuaPerRouteProto::default()
    }),
    "LuaPerRouteValidationError.Name: value length must be at least 1 characters"
  );
  assert!(route_error(LuaPerRouteProto {
    r#override: Some(Override::SourceCode(source("x ="))),
    ..LuaPerRouteProto::default()
  })
  .starts_with("script load error: "));
}

#[test]
fn package_paths_come_before_the_default_ones() {
  let code = "assert(package.path:sub(1, 8) == '/a/?.lua' and package.path:find(';', 1, true))";
  assert!(new_factory(
    &FactoryContext::default(),
    &config(code, |c| c.package_paths = vec!["/a/?.lua".into()])
  )
  .is_ok());
}

#[test]
fn scripts_with_a_shared_vm_id_share_their_states() {
  let a = Script::new(b"x = 1".to_vec(), &[], &[], "one").unwrap();
  let b = Script::new(b"x = 1".to_vec(), &[], &[], "one").unwrap();
  let c = Script::new(b"x = 2".to_vec(), &[], &[], "one").unwrap();
  let d = Script::new(b"x = 1".to_vec(), &[], &[], "").unwrap();
  let e = Script::new(b"x = 1".to_vec(), &["/p/?.lua".into()], &[], "one").unwrap();
  assert!(Arc::ptr_eq(&a, &b));
  assert!(!Arc::ptr_eq(&a, &c));
  assert!(!Arc::ptr_eq(&a, &d));
  assert!(!Arc::ptr_eq(&a, &e));
  assert!(Rc::ptr_eq(&State::of(&a).unwrap(), &State::of(&b).unwrap()));
  assert!(!Rc::ptr_eq(
    &State::of(&a).unwrap(),
    &State::of(&d).unwrap()
  ));
}

#[test]
fn a_script_changes_the_request_headers() {
  let f = factory(
    "function envoy_on_request(h)
       h:headers():add('X-Added', 'a')
       h:headers():replace('x-replaced', h:headers():get('x-in') .. '!')
       h:headers():remove('x-gone')
     end",
  );
  let mut cb = request(&[(":path", "/"), ("x-in", "v"), ("x-gone", "g")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::Continue
  );
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-added"), Some(&b"a"[..]));
  assert_eq!(h.get(b"x-replaced"), Some(&b"v!"[..]));
  assert_eq!(h.get(b"x-gone"), None);
  // Each change of the request's headers clears the route cache.
  assert_eq!(cb.cleared_route_cache, 3);
}

#[test]
fn a_script_waits_for_the_whole_body() {
  let f = factory(
    "function envoy_on_request(h)
       local b = h:body()
       h:headers():add('x-body', b:getBytes(0, b:length()))
       b:setBytes('replaced')
     end",
  );
  let mut cb = request(&[(":path", "/"), ("content-length", "4")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  cb.received = Some(b"ab".to_vec());
  assert_eq!(
    filter.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndBuffer
  );
  // The chain buffers the chunk the filter held back.
  cb.buffered = cb.received.take();
  cb.received = Some(b"cd".to_vec());
  assert_eq!(filter.on_request_body(&mut cb, true), DataStatus::Continue);
  assert_eq!(cb.buffered.as_deref(), Some(&b"replaced"[..]));
  assert_eq!(cb.received.as_deref(), Some(&b""[..]));
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-body"), Some(&b"abcd"[..]));
  assert_eq!(h.get(b"content-length"), Some(&b"8"[..]));
}

#[test]
fn a_script_reads_body_chunks() {
  let f = factory(
    "function envoy_on_request(h)
       local seen = {}
       for c in h:bodyChunks() do
         seen[#seen + 1] = c:getBytes(0, c:length())
         c:setBytes(string.upper(seen[#seen]))
       end
       h:streamInfo():dynamicMetadata():set('lua', 'seen', table.concat(seen, ','))
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  cb.received = Some(b"ab".to_vec());
  assert_eq!(filter.on_request_body(&mut cb, false), DataStatus::Continue);
  assert_eq!(cb.received.as_deref(), Some(&b"AB"[..]));
  cb.received = Some(b"cd".to_vec());
  assert_eq!(filter.on_request_body(&mut cb, true), DataStatus::Continue);
  let seen = crate::metadata::lookup(
    &cb.dynamic_metadata,
    "lua",
    &[crate::metadata::Step::Key("seen".into())],
  );
  assert_eq!(
    seen,
    Some(&crate::metadata::value(Kind::StringValue("ab,cd".into())))
  );
}

#[test]
fn a_script_waits_for_trailers() {
  let f = factory(
    "function envoy_on_request(h)
       local t = h:trailers()
       t:add('x-seen', t:get('x-t'))
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  cb.received = Some(b"ab".to_vec());
  assert_eq!(filter.on_request_body(&mut cb, false), DataStatus::Continue);
  let mut trailers = HeaderMap::default();
  trailers.add(b"x-t", b"tv");
  cb.request_trailers = Some(trailers);
  assert_eq!(
    filter.on_request_trailers(&mut cb),
    TrailersStatus::Continue
  );
  let t = cb.request_trailers.as_ref().unwrap();
  assert_eq!(t.get(b"x-seen"), Some(&b"tv"[..]));
}

#[test]
fn a_script_calls_a_cluster() {
  let f = factory(
    "function envoy_on_request(h)
       local headers, body = h:httpCall('c', {[':method'] = 'GET', [':path'] = '/x',
         [':authority'] = 'a', ['x-many'] = {'1', '2'}}, 'payload', 250)
       h:headers():add('x-status', headers[':status'])
       h:headers():add('x-body', body)
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::StopIteration
  );
  let call = &cb.callouts[0];
  assert_eq!(call.cluster, "c");
  assert_eq!(call.timeout_ms, 250);
  assert_eq!(call.body, b"payload");
  let mut sent: Vec<_> = call.headers.clone();
  sent.sort();
  assert_eq!(
    sent,
    [
      (b":authority".to_vec(), b"a".to_vec()),
      (b":method".to_vec(), b"GET".to_vec()),
      (b":path".to_vec(), b"/x".to_vec()),
      (b"content-length".to_vec(), b"7".to_vec()),
      (b"x-many".to_vec(), b"1".to_vec()),
      (b"x-many".to_vec(), b"2".to_vec()),
    ]
  );
  let mut headers = HeaderMap::default();
  headers.add(b":status", b"201");
  filter.on_http_callout_done(
    &mut cb,
    1,
    HttpCalloutResult::Success {
      headers,
      body: b"done".to_vec(),
    },
  );
  assert_eq!(cb.continued_decoding, 1);
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-status"), Some(&b"201"[..]));
  assert_eq!(h.get(b"x-body"), Some(&b"done"[..]));
}

#[test]
fn a_failed_call_is_a_503() {
  let f = factory(
    "function envoy_on_request(h)
       local headers, body = h:httpCall('c', {[':method'] = 'GET', [':path'] = '/x',
         [':authority'] = 'a'}, nil, 0)
       h:respond({[':status'] = '200', ['x-status'] = headers[':status']}, body)
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::StopIteration
  );
  filter.on_http_callout_done(&mut cb, 1, HttpCalloutResult::Reset);
  assert_eq!(cb.continued, 0);
  assert_eq!(
    cb.replies,
    [LocalReply {
      status: 200,
      headers: vec![
        (b"x-status".to_vec(), b"503".to_vec()),
        (b"content-length".to_vec(), b"16".to_vec()),
      ],
      body: b"upstream failure".to_vec(),
      details: "lua_response".to_string(),
      ..LocalReply::default()
    }]
  );
}

#[test]
fn an_asynchronous_call_is_handed_to_the_connection() {
  let f = factory(
    "function envoy_on_request(h)
       h:httpCall('c', {[':method'] = 'GET', [':path'] = '/x', [':authority'] = 'a'}, nil,
         {asynchronous = true, timeout_ms = 30})
       h:headers():add('x-after', '1')
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::Continue
  );
  assert_eq!(cb.streams, [(1, true)]);
  assert_eq!(cb.detached_streams.len(), 1);
  assert_eq!(cb.detached_streams[0].1, 30);
  assert!(cb.request_headers.as_ref().unwrap().contains(b"x-after"));
}

#[test]
fn a_script_responds() {
  let f = factory(
    "function envoy_on_request(h)
       h:respond({[':status'] = 403, ['x-a'] = {'1', '2'}}, 'no')
       h:headers():add('x-never', '1')
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  assert_eq!(cb.replies.len(), 1);
  let reply = &cb.replies[0];
  assert_eq!(reply.status, 403);
  assert_eq!(reply.body, b"no");
  assert!(!reply.headers.iter().any(|(k, _)| k == b":status"));
  assert!(!cb.request_headers.as_ref().unwrap().contains(b"x-never"));
  // The body that comes next is dropped.
  cb.received = Some(b"x".to_vec());
  assert_eq!(
    filter.on_request_body(&mut cb, true),
    DataStatus::StopIterationNoBuffer
  );
}

#[test]
fn an_error_lets_the_stream_go_on() {
  let f = factory(
    "function envoy_on_request(h) error('boom') end
     function envoy_on_response(h) h:headers():add('x-response', '1') end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::Continue
  );
  let mut response = HeaderMap::default();
  response.add(b":status", b"200");
  cb.response_headers = Some(response);
  assert_eq!(
    filter.on_response_headers(&mut cb, true),
    HeadersStatus::Continue
  );
  assert!(cb
    .response_headers
    .as_ref()
    .unwrap()
    .contains(b"x-response"));
}

#[test]
fn what_a_handle_gives_dies_when_its_coroutine_yields() {
  let f = factory(
    "function envoy_on_request(h)
       local headers = h:headers()
       local b = h:body()
       h:headers():add('x-fresh', '1')
       headers:add('x-stale', '1')
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  cb.received = Some(b"ab".to_vec());
  assert_eq!(filter.on_request_body(&mut cb, true), DataStatus::Continue);
  let h = cb.request_headers.as_ref().unwrap();
  assert!(h.contains(b"x-fresh"));
  assert!(!h.contains(b"x-stale"));
}

#[test]
fn a_kept_handle_is_dead() {
  let f = factory(
    "function envoy_on_request(h)
       if kept then
         kept:headers():add('x-kept', '1')
       end
       kept = h
       h:headers():add('x-ran', '1')
     end",
  );
  let mut first = request(&[(":path", "/")]);
  f.create().on_request_headers(&mut first, true);
  let mut second = request(&[(":path", "/")]);
  f.create().on_request_headers(&mut second, true);
  let h = second.request_headers.as_ref().unwrap();
  assert!(!h.contains(b"x-kept"));
  assert!(!h.contains(b"x-ran"));
}

#[test]
fn headers_cannot_change_while_iterated() {
  let f = factory(
    "function envoy_on_request(h)
       local keys = {}
       for k, v in pairs(h:headers()) do
         keys[#keys + 1] = k
       end
       h:headers():add('x-keys', table.concat(keys, ','))
       pcall(function()
         for k in pairs(h:headers()) do
           h:headers():add('x-in-loop', k)
         end
       end)
     end",
  );
  let mut cb = request(&[(":path", "/"), ("x-a", "1")]);
  f.create().on_request_headers(&mut cb, true);
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-keys"), Some(&b":path,x-a"[..]));
  assert!(!h.contains(b"x-in-loop"));
}

#[test]
fn a_route_picks_its_script() {
  let f = factory("function envoy_on_request(h) h:headers():add('x-default', '1') end");
  let run = |route: LuaPerRouteProto| {
    let mut cb = request(&[(":path", "/")]);
    cb.route = Some(new_route_config(&route.encode_to_vec()).unwrap());
    f.create().on_request_headers(&mut cb, true);
    cb.request_headers.unwrap()
  };
  let off = run(LuaPerRouteProto {
    r#override: Some(Override::Disabled(true)),
    ..LuaPerRouteProto::default()
  });
  assert!(!off.contains(b"x-default"));
  let own = run(LuaPerRouteProto {
    r#override: Some(Override::SourceCode(source(
      "function envoy_on_request(h) h:headers():add('x-own', h:filterContext():get('k')) end",
    ))),
    filter_context: Some({
      let mut s = Struct::default();
      s.fields.insert(
        "k".to_string(),
        crate::metadata::value(Kind::StringValue("v".into())),
      );
      s
    }),
    ..LuaPerRouteProto::default()
  });
  assert_eq!(own.get(b"x-own"), Some(&b"v"[..]));
  assert!(!own.contains(b"x-default"));
  let missing = run(LuaPerRouteProto {
    r#override: Some(Override::Name("nope".into())),
    ..LuaPerRouteProto::default()
  });
  assert!(!missing.contains(b"x-default"));
  assert!(run(LuaPerRouteProto::default()).contains(b"x-default"));
}

#[test]
fn dynamic_metadata_takes_lua_values() {
  let f = factory(
    "function envoy_on_request(h)
       local m = h:streamInfo():dynamicMetadata()
       m:set('ns', 'list', {1, 'two', true})
       m:set('ns', 'map', {a = {b = 1}})
       m:set('ns', 'none', nil)
       m:set('ns', 'empty', {})
       h:headers():add('x-read', tostring(m:get('ns').list[2]))
       h:headers():add('x-bad', tostring(pcall(function() m:set('ns', 'bad', {[1.5] = 1}) end)))
     end",
  );
  let mut cb = request(&[(":path", "/")]);
  f.create().on_request_headers(&mut cb, true);
  let ns = &cb.dynamic_metadata.filter_metadata["ns"].fields;
  assert!(matches!(&ns["list"].kind, Some(Kind::ListValue(l)) if l.values.len() == 3));
  assert!(matches!(&ns["map"].kind, Some(Kind::StructValue(_))));
  assert!(matches!(&ns["none"].kind, Some(Kind::NullValue(_))));
  assert!(matches!(&ns["empty"].kind, Some(Kind::StructValue(s)) if s.fields.is_empty()));
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-read"), Some(&b"two"[..]));
  assert_eq!(h.get(b"x-bad"), Some(&b"false"[..]));
}

#[test]
fn an_owner_is_dead_once_its_side_stops() {
  let config = Arc::new(Config {
    default: None,
    named: HashMap::new(),
    clear_route_cache: true,
    filter_context: Arc::default(),
    stats: Stats {
      errors: Counter::define("lua_test.errors"),
      executions: Counter::define("lua_test.executions"),
    },
    filter_name: "lua".into(),
  });
  let side = Rc::new(Side::new(
    Rc::new(Stream::new(config)),
    Direction::Decode,
    true,
  ));
  side.set_alive(true);
  let owner = Owner::of(&side);
  assert!(owner.alive());
  side.mark_dead();
  side.set_alive(true);
  assert!(!owner.alive());
  assert!(Owner::of(&side).alive());
}

/// `s` as a Lua string literal.
fn lua_string(s: &[u8]) -> String {
  let mut out = String::from("\"");
  for b in s {
    out.push_str(&format!("\\{b}"));
  }
  out.push('"');
  out
}

#[test]
fn a_script_verifies_a_signature_with_an_imported_key() {
  use ring::rand::SystemRandom;
  use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
  let rng = SystemRandom::new();
  let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
  let pair =
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
  let der = super::crypto::tests::p256_spki(pair.public_key().as_ref());
  let signature = pair.sign(&rng, b"hello").unwrap();
  let f = factory(&format!(
    "function envoy_on_request(h)
       local der, sig = {}, {}
       local key = h:importPublicKey(der, string.len(der)):get()
       local ok, err = h:verifySignature('SHA256', key, sig, string.len(sig), 'hello!', 5)
       local bad, why = h:verifySignature('sha256', key, sig, string.len(sig), 'hellO', 5)
       -- Until the coroutine stops, every import gives the first key.
       local again = h:importPublicKey('x', 1):get()
       local called, e = pcall(h.verifySignature, h, 'sha256', 'x', sig, 1, 'a', 1)
       h:headers():add('x-ok', tostring(ok) .. ' ' .. tostring(err))
       h:headers():add('x-bad', tostring(bad) .. ' ' .. why)
       h:headers():add('x-again', tostring(again == key))
       h:headers():add('x-invalid', tostring(called) .. ' ' .. tostring(tostring(e):find('invalid \
     public key') ~= nil))
     end
     function envoy_on_response(h)
       h:headers():add('x-none', tostring(h:importPublicKey('not a key', 9):get()))
     end",
    lua_string(&der),
    lua_string(signature.as_ref())
  ));
  let mut cb = request(&[(":path", "/")]);
  let mut filter = f.create();
  assert_eq!(
    filter.on_request_headers(&mut cb, true),
    HeadersStatus::Continue
  );
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-ok"), Some(&b"true nil"[..]));
  assert_eq!(
    h.get(b"x-bad"),
    Some(&b"false Failed to verify digest. Error code: 0"[..])
  );
  assert_eq!(h.get(b"x-again"), Some(&b"true"[..]));
  assert_eq!(h.get(b"x-invalid"), Some(&b"false true"[..]));
  let mut response = HeaderMap::new();
  response.add(b":status", b"200");
  cb.response_headers = Some(response);
  filter.on_response_headers(&mut cb, true);
  let h = cb.response_headers.as_ref().unwrap();
  assert_eq!(h.get(b"x-none"), Some(&b"nil"[..]));
}
