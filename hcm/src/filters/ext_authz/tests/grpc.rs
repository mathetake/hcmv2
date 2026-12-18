//! The filter with a gRPC authorization service.

use super::*;
use crate::request_headers::Certificates;
use auth::attribute_context::Peer;
use auth::check_response::HttpResponse;
use auth::{CheckRequest, CheckResponse, DeniedHttpResponse, OkHttpResponse};
use envoy_types::pb::envoy::config::core::v3::grpc_service::{EnvoyGrpc, TargetSpecifier};
use envoy_types::pb::envoy::config::core::v3::QueryParameter;
use envoy_types::pb::google::protobuf::Any;
use envoy_types::pb::google::rpc::Status as RpcStatus;

fn grpc_service(cluster: &str) -> GrpcService {
  with(|s: &mut GrpcService| {
    s.target_specifier = Some(TargetSpecifier::EnvoyGrpc(with(|t: &mut EnvoyGrpc| {
      t.cluster_name = cluster.to_string()
    })));
  })
}

fn grpc_config(f: impl FnOnce(&mut ExtAuthz)) -> Result<Config, String> {
  let mut c = with(|c: &mut ExtAuthz| c.services = Some(Services::GrpcService(grpc_service("g"))));
  f(&mut c);
  let mut config = Config::new(&ctx(), &c.encode_to_vec())?;
  config.random = || 42;
  Ok(config)
}

fn grpc_filter(f: impl FnOnce(&mut ExtAuthz)) -> Filter {
  Filter::new(Arc::new(grpc_config(f).unwrap()))
}

/// The check request of the stream's only call.
fn sent(cb: &FakeCallbacks) -> CheckRequest {
  assert_eq!(cb.streams, vec![(1, true)]);
  CheckRequest::decode(&cb.callouts[0].body[5 ..]).unwrap()
}

fn http(cb: &FakeCallbacks) -> auth::attribute_context::HttpRequest {
  sent(cb).attributes.unwrap().request.unwrap().http.unwrap()
}

fn frame(message: &[u8]) -> Vec<u8> {
  let mut f = vec![0];
  f.extend_from_slice(&(message.len() as u32).to_be_bytes());
  f.extend_from_slice(message);
  f
}

fn status_ok() -> HeaderMap {
  let mut h = HeaderMap::new();
  h.add(b":status", b"200");
  h
}

fn grpc_status(code: &str) -> HeaderMap {
  let mut t = HeaderMap::new();
  t.add(b"grpc-status", code.as_bytes());
  t
}

/// The service answers the stream's only call with `r`.
fn reply(f: &mut Filter, cb: &mut FakeCallbacks, r: &CheckResponse) {
  f.on_http_stream_headers(cb, 1, &status_ok(), false);
  f.on_http_stream_data(cb, 1, &frame(&r.encode_to_vec()), false);
  f.on_http_stream_trailers(cb, 1, &grpc_status("0"));
}

fn grpc_check(f: &mut Filter, cb: &mut FakeCallbacks, r: CheckResponse) {
  assert_eq!(
    f.on_request_headers(cb, true),
    HeadersStatus::StopAllIterationAndWatermark
  );
  reply(f, cb, &r);
}

fn ok(f: impl FnOnce(&mut OkHttpResponse)) -> CheckResponse {
  with(|r: &mut CheckResponse| r.http_response = Some(HttpResponse::OkResponse(with(f))))
}

fn status(code: i32) -> Option<RpcStatus> {
  Some(with(|s: &mut RpcStatus| s.code = code))
}

fn header(k: &str, v: &str) -> HeaderValue {
  with(|h: &mut HeaderValue| {
    h.key = k.to_string();
    h.value = v.to_string();
  })
}

fn option(k: &str, v: &str, f: impl FnOnce(&mut HeaderValueOption)) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| {
    o.header = Some(header(k, v));
    f(o)
  })
}

/// A header with the deprecated `append`.
fn appended(k: &str, v: &str, append: bool) -> HeaderValueOption {
  option(k, v, |o| crate::deprecated::testing::append(o, append))
}

fn http_status(code: StatusCode) -> Option<HttpStatus> {
  Some(with(|s: &mut HttpStatus| s.code = code as i32))
}

fn response_headers(
  cb: &mut FakeCallbacks,
  f: &mut Filter,
  pairs: &[(&str, &str)],
) -> Vec<(String, String)> {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  cb.response_headers = Some(h);
  f.on_response_headers(cb, false);
  super::pairs(&cb.response_headers.as_ref().unwrap().pairs())
}

#[test]
fn grpc_services_are_validated() {
  let e = grpc_config(|c| {
    c.services = Some(Services::GrpcService(with(|s: &mut GrpcService| {
      s.target_specifier = Some(TargetSpecifier::GoogleGrpc(Default::default()))
    })))
  });
  assert_eq!(e.err().unwrap(), "google_grpc is not supported");
  let e = grpc_config(|c| c.transport_api_version = 1).err().unwrap();
  assert!(
    e.starts_with("V2 xDS transport protocol version is deprecated")
      && e.ends_with("https://www.envoyproxy.io/docs/envoy/latest/faq/api/envoy_v3."),
    "{e}"
  );
  assert!(grpc_config(|c| c.transport_api_version = 2).is_ok());
  let e = grpc_config(|c| c.services = Some(Services::GrpcService(grpc_service(""))));
  assert!(e.err().unwrap().contains(
    "ExtAuthzValidationError.GrpcService: embedded message failed validation | caused by \
     GrpcServiceValidationError.EnvoyGrpc"
  ));
}

#[test]
fn the_check_goes_to_the_grpc_service() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  assert_eq!(
    f.on_request_headers(&mut cb, true),
    HeadersStatus::StopAllIterationAndWatermark
  );
  let c = &cb.callouts[0];
  assert_eq!(c.cluster, "g");
  assert_eq!(c.timeout_ms, 200);
  assert!(!c.skip_xff && !c.skip_internal);
  assert_eq!(
    pairs(&c.headers),
    expect(&[
      (":method", "POST"),
      (":path", "/envoy.service.auth.v3.Authorization/Check"),
      (":authority", "g"),
      ("te", "trailers"),
      ("grpc-timeout", "200m"),
      ("content-type", "application/grpc"),
    ])
  );
  let h = http(&cb);
  assert_eq!(h.id, "42");
  assert_eq!(h.method, "GET");
  assert_eq!(h.path, "/a?b");
  assert_eq!(h.host, "host");
  assert_eq!(h.scheme, "");
  assert_eq!(h.protocol, "HTTP/1.1");
  assert_eq!(h.body, "");
  assert!(h.header_map.is_none());
  // Without allowed headers, the service sees them all.
  assert_eq!(h.headers.len(), 3);
  assert_eq!(h.headers[":authority"], "host");
}

#[test]
fn the_check_describes_the_peers_and_the_connection() {
  let mut f = grpc_filter(|c| {
    c.include_peer_certificate = true;
    c.include_tls_session = true;
  });
  let mut cb = stream(&[
    (":method", "POST"),
    (":path", "/"),
    (":authority", "h"),
    (":scheme", "https"),
    ("x-envoy-downstream-service-cluster", "front\u{1}"),
  ]);
  cb.connection_remote = Some("10.0.0.1:1234".parse().unwrap());
  cb.remote = Some("192.0.2.1:1".parse().unwrap());
  cb.local = Some("[::1]:443".parse().unwrap());
  cb.requested_server_name = "sni.example.com".to_string();
  cb.certificates = Some(Certificates {
    peer_uri_sans: vec!["spiffe://client".to_string()],
    peer_dns_sans: vec!["client.example.com".to_string()],
    peer_subject: "CN=client".to_string(),
    peer_certificate: "-----BEGIN CERT-----\nAB+/=\n".to_string(),
    local_subject: "CN=server".to_string(),
    ..Certificates::default()
  });
  f.on_request_headers(&mut cb, true);
  let a = sent(&cb).attributes.unwrap();
  let addr = |p: &Peer| match p.address.as_ref().unwrap().address.as_ref().unwrap() {
    AddressKind::SocketAddress(s) => (s.address.clone(), s.port_specifier.clone()),
    _ => panic!(),
  };
  let source = a.source.unwrap();
  assert_eq!(
    addr(&source),
    ("10.0.0.1".to_string(), Some(PortSpecifier::PortValue(1234)))
  );
  assert_eq!(source.principal, "spiffe://client");
  assert_eq!(
    source.certificate,
    "-----BEGIN%20CERT-----%0AAB%2B%2F%3D%0A"
  );
  assert_eq!(source.service, "front\u{1}");
  let destination = a.destination.unwrap();
  assert_eq!(
    addr(&destination),
    ("::1".to_string(), Some(PortSpecifier::PortValue(443)))
  );
  assert_eq!(destination.principal, "CN=server");
  assert!(destination.certificate.is_empty() && destination.labels.is_empty());
  assert_eq!(a.tls_session.unwrap().sni, "sni.example.com");
  let h = a.request.unwrap().http.unwrap();
  assert_eq!(h.scheme, "https");

  // DNS SANs come before the subject, and the certificate needs asking for.
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  cb.certificates = Some(Certificates {
    peer_dns_sans: vec!["client.example.com".to_string()],
    peer_subject: "CN=client".to_string(),
    peer_certificate: "PEM".to_string(),
    local_uri_sans: vec!["spiffe://server".to_string()],
    ..Certificates::default()
  });
  f.on_request_headers(&mut cb, true);
  let a = sent(&cb).attributes.unwrap();
  let source = a.source.unwrap();
  assert_eq!(source.principal, "client.example.com");
  assert_eq!(source.certificate, "");
  assert_eq!(source.service, "");
  assert!(source.address.is_none());
  assert_eq!(a.destination.unwrap().principal, "spiffe://server");
  assert!(a.tls_session.is_none());

  // Without TLS, there are no principals; a TLS session without SNI is still there.
  let mut f = grpc_filter(|c| c.include_tls_session = true);
  let mut cb = get();
  f.on_request_headers(&mut cb, true);
  let a = sent(&cb).attributes.unwrap();
  assert_eq!(a.source.unwrap().principal, "");
  assert_eq!(a.tls_session.unwrap().sni, "");
}

#[test]
fn the_check_carries_the_stream_s_time_size_and_protocol() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  cb.start_ms = 1_700_000_000_123;
  cb.bytes_received = 9;
  cb.http2 = true;
  f.on_request_headers(&mut cb, true);
  let r = sent(&cb).attributes.unwrap().request.unwrap();
  let t = r.time.unwrap();
  assert_eq!((t.seconds, t.nanos), (1_700_000_000, 123_000_000));
  let h = r.http.unwrap();
  assert_eq!(h.size, 9);
  assert_eq!(h.protocol, "HTTP/2");
}

#[test]
fn allowed_headers_of_a_grpc_service_add_none() {
  let mut f = grpc_filter(|c| {
    c.allowed_headers = exacts(&["x-a"]);
    c.disallowed_headers = exacts(&["x-b"]);
  });
  let mut cb = get();
  let h = cb.request_headers.as_mut().unwrap();
  h.add(b"x-a", b"1");
  h.add(b"x-a", b"\xff");
  h.add(b"x-b", b"2");
  f.on_request_headers(&mut cb, true);
  let headers = http(&cb).headers;
  assert_eq!(headers.len(), 1);
  assert_eq!(headers["x-a"], "1,!");
  let mut f = grpc_filter(|c| c.disallowed_headers = exacts(&["x-b"]));
  let mut cb = get();
  cb.request_headers.as_mut().unwrap().add(b"x-b", b"2");
  f.on_request_headers(&mut cb, true);
  assert_eq!(http(&cb).headers.len(), 3);
}

#[test]
fn raw_headers_go_in_a_header_map() {
  let mut f = grpc_filter(|c| {
    c.encode_raw_headers = true;
    c.allowed_headers = exacts(&["x-a"]);
    c.with_request_body = body(2, true);
  });
  let mut cb = get();
  let h = cb.request_headers.as_mut().unwrap();
  h.add(b"x-a", b"1");
  h.add(b"x-a", b"\xff");
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  cb.received = Some(b"abc".to_vec());
  f.on_request_body(&mut cb, false);
  let h = http(&cb);
  assert!(h.headers.is_empty());
  let map: Vec<(String, Vec<u8>)> = h
    .header_map
    .unwrap()
    .headers
    .into_iter()
    .map(|h| (h.key, h.raw_value))
    .collect();
  assert_eq!(
    map,
    vec![
      ("x-a".to_string(), b"1".to_vec()),
      ("x-a".to_string(), b"\xff".to_vec()),
      ("x-envoy-auth-partial-body".to_string(), b"true".to_vec()),
    ]
  );
  assert_eq!(h.body, "ab");
  assert!(h.raw_body.is_empty());
}

#[test]
fn bodies_are_sanitized_unless_packed_as_bytes() {
  for pack in [false, true] {
    let mut f = grpc_filter(|c| {
      c.with_request_body = Some(with(|b: &mut BufferSettings| {
        b.max_request_bytes = 10;
        b.pack_as_bytes = pack;
      }))
    });
    let mut cb = get();
    f.on_request_headers(&mut cb, false);
    cb.received = Some(b"a\xffb".to_vec());
    f.on_request_body(&mut cb, true);
    let h = http(&cb);
    if pack {
      assert_eq!((h.body.as_str(), &h.raw_body[..]), ("", &b"a\xffb"[..]));
    } else {
      assert_eq!((h.body.as_str(), &h.raw_body[..]), ("a!b", &b""[..]));
    }
    assert_eq!(h.headers["x-envoy-auth-partial-body"], "false");
  }
}

#[test]
fn context_extensions_merge_from_the_least_specific_route_config() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  let level = |pairs: &[(&str, &str)]| {
    let pairs: Vec<(String, String)> = pairs
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect();
    check_settings(|s| s.context_extensions = pairs.into_iter().collect())
  };
  let most = level(&[("b", "route"), ("c", "route")]);
  cb.route = Some(most.clone());
  cb.routes = vec![level(&[("a", "vh"), ("b", "vh")]), most];
  f.on_request_headers(&mut cb, true);
  let mut ext: Vec<_> = sent(&cb)
    .attributes
    .unwrap()
    .context_extensions
    .into_iter()
    .collect();
  ext.sort();
  assert_eq!(
    ext,
    vec![
      ("a".to_string(), "vh".to_string()),
      ("b".to_string(), "route".to_string()),
      ("c".to_string(), "route".to_string()),
    ]
  );
}

#[test]
fn metadata_contexts_take_the_listed_namespaces() {
  let mut f = grpc_filter(|c| {
    c.metadata_context_namespaces = vec!["a".to_string(), "missing".to_string()];
    c.typed_metadata_context_namespaces = vec!["t".to_string()];
    c.route_metadata_context_namespaces = vec!["r".to_string()];
    c.route_typed_metadata_context_namespaces = vec!["rt".to_string()];
  });
  let mut cb = get();
  metadata::set(
    &mut cb.dynamic_metadata,
    "a",
    "k",
    Kind::StringValue("v".to_string()),
  );
  metadata::set(
    &mut cb.dynamic_metadata,
    "b",
    "k",
    Kind::StringValue("v".to_string()),
  );
  let any = with(|a: &mut Any| a.type_url = "t".to_string());
  cb.dynamic_metadata
    .typed_filter_metadata
    .insert("t".to_string(), any.clone());
  let mut route = Metadata::default();
  metadata::set(&mut route, "r", "k", Kind::BoolValue(true));
  metadata::set(&mut route, "a", "k", Kind::BoolValue(true));
  route
    .typed_filter_metadata
    .insert("rt".to_string(), any.clone());
  cb.route_metadata = Some(route);
  f.on_request_headers(&mut cb, true);
  let a = sent(&cb).attributes.unwrap();
  let m = a.metadata_context.unwrap();
  let keys: Vec<_> = m.filter_metadata.keys().collect();
  assert_eq!(keys, ["a"]);
  assert_eq!(m.typed_filter_metadata["t"], any);
  let r = a.route_metadata_context.unwrap();
  let keys: Vec<_> = r.filter_metadata.keys().collect();
  assert_eq!(keys, ["r"]);
  assert_eq!(r.typed_filter_metadata["rt"], any);

  // Both contexts are there, if empty, with nothing listed.
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  f.on_request_headers(&mut cb, true);
  let a = sent(&cb).attributes.unwrap();
  assert_eq!(a.metadata_context, Some(Metadata::default()));
  assert_eq!(a.route_metadata_context, Some(Metadata::default()));
}

#[test]
fn routes_can_ask_another_grpc_or_http_service() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  set_route(
    &mut cb,
    check_settings(|s| {
      s.service_override = Some(ServiceOverride::GrpcService(with(|g: &mut GrpcService| {
        *g = grpc_service("other");
        g.timeout = Some(with(|d: &mut ProtoDuration| d.seconds = 1));
      })))
    }),
  );
  f.on_request_headers(&mut cb, true);
  assert_eq!(cb.callouts[0].cluster, "other");
  assert_eq!(cb.callouts[0].timeout_ms, 1000);
  // An HTTP service of a route sees every header, as the gRPC service would.
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  cb.request_headers.as_mut().unwrap().add(b"x-any", b"1");
  set_route(
    &mut cb,
    check_settings(|s| s.service_override = Some(ServiceOverride::HttpService(service(|_| {})))),
  );
  f.on_request_headers(&mut cb, true);
  assert!(cb.streams.is_empty());
  assert!(pairs(&cb.callouts[0].headers).contains(&("x-any".to_string(), "1".to_string())));
  f.on_http_callout_done(&mut cb, 1, answer(&[(":status", "200")], ""));
  assert_eq!(cb.continued, 1);
  // A gRPC service of a route under an HTTP filter.
  let mut f = filter(|_| {});
  let mut cb = get();
  set_route(
    &mut cb,
    check_settings(|s| s.service_override = Some(ServiceOverride::GrpcService(grpc_service("g")))),
  );
  f.on_request_headers(&mut cb, true);
  assert_eq!(cb.streams, vec![(1, true)]);
  reply(&mut f, &mut cb, &ok(|_| {}));
  assert_eq!(cb.continued, 1);
}

#[test]
fn ok_answers_change_the_request() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  let h = cb.request_headers.as_mut().unwrap();
  h.add(b"x-set", b"old");
  h.add(b"x-kept", b"old");
  h.add(b"x-gone", b"1");
  grpc_check(
    &mut f,
    &mut cb,
    ok(|o| {
      o.headers = vec![
        option("X-Set", "new", |_| {}),
        option("x-plain", "p", |_| {}),
      ];
      o.headers_to_remove = vec!["x-gone".to_string(), "host".to_string()];
    }),
  );
  assert_eq!(cb.continued, 1);
  assert_eq!(
    request_headers(&cb),
    expect(&[
      (":method", "GET"),
      (":path", "/a?b"),
      (":authority", "host"),
      ("x-kept", "old"),
      ("x-set", "new"),
      ("x-plain", "p"),
    ])
  );
}

#[test]
fn ok_answers_change_the_response() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  let action = |a: HeaderAppendAction| move |o: &mut HeaderValueOption| o.append_action = a as i32;
  grpc_check(
    &mut f,
    &mut cb,
    ok(|o| {
      o.response_headers_to_add = vec![
        option("x-add", "1", |_| {}),
        option(
          "x-set",
          "1",
          action(HeaderAppendAction::OverwriteIfExistsOrAdd),
        ),
        option("x-add", "2", |_| {}),
        option("x-absent", "1", action(HeaderAppendAction::AddIfAbsent)),
        option("x-there", "new", action(HeaderAppendAction::AddIfAbsent)),
        option(
          "x-there",
          "over",
          action(HeaderAppendAction::OverwriteIfExists),
        ),
        option(
          "x-missing",
          "1",
          action(HeaderAppendAction::OverwriteIfExists),
        ),
        option(
          "X-Set2",
          "2",
          action(HeaderAppendAction::OverwriteIfExistsOrAdd),
        ),
        option("x-bad", "1", |o| o.append_action = 9),
      ];
    }),
  );
  assert_eq!(cb.continued, 1);
  assert_eq!(
    response_headers(
      &mut cb,
      &mut f,
      &[
        (":status", "200"),
        ("x-set", "up"),
        ("x-there", "up"),
        ("x-set2", "up")
      ]
    ),
    expect(&[
      (":status", "200"),
      ("x-add", "1"),
      ("x-add", "2"),
      ("x-set", "1"),
      ("x-set2", "2"),
      ("x-absent", "1"),
      ("x-there", "over"),
    ])
  );
}

#[test]
fn invalid_append_actions_are_rejected_when_validated() {
  let answer =
    || ok(|o| o.response_headers_to_add = vec![option("x-bad", "1", |o| o.append_action = 9)]);
  let mut f = grpc_filter(|c| c.validate_mutations = true);
  let mut cb = get();
  grpc_check(&mut f, &mut cb, answer());
  assert_eq!(cb.replies, vec![invalid_mutation()]);
  assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
}

#[test]
fn answers_that_set_a_deprecated_field_are_not_followed() {
  let meta = || {
    let mut s = Struct::default();
    s.fields
      .insert("k".to_string(), metadata::value(Kind::BoolValue(true)));
    s
  };
  // An OK response is a failed check, whichever of its deprecated fields it sets.
  let answers: [fn(&mut OkHttpResponse); 3] = [
    |o| o.headers = vec![option("x-a", "1", |_| {}), appended("x-b", "2", true)],
    |o| o.response_headers_to_add = vec![appended("x-a", "1", false)],
    |o| o.headers = vec![option("x-a", "1", |_| {})],
  ];
  for (i, answer) in answers.into_iter().enumerate() {
    let mut f = grpc_filter(|_| {});
    let mut cb = get();
    let mut r = ok(answer);
    if i == 2 {
      let Some(HttpResponse::OkResponse(o)) = &mut r.http_response else {
        panic!()
      };
      crate::deprecated::testing::ok_dynamic_metadata(o, meta());
    }
    r.dynamic_metadata = Some(meta());
    grpc_check(&mut f, &mut cb, r);
    assert_eq!(
      cb.replies,
      vec![LocalReply {
        status: 403,
        details: ERROR.to_string(),
        ..LocalReply::default()
      }],
      "{i}"
    );
    assert_eq!(cb.flags, [ResponseFlag::UnauthorizedExternalService]);
    assert!(!request_headers(&cb).iter().any(|(k, _)| k == "x-a"), "{i}");
    assert!(cb.dynamic_metadata.filter_metadata.is_empty(), "{i}");
  }
  // As any failed check, it lets the request go as it is in failure mode.
  let mut f = grpc_filter(|c| c.failure_mode_allow = true);
  let mut cb = get();
  grpc_check(
    &mut f,
    &mut cb,
    ok(|o| o.headers = vec![option("x-a", "1", |_| {}), appended("x-b", "2", true)]),
  );
  assert_eq!((cb.continued, cb.replies.len()), (1, 0));
  assert!(!request_headers(&cb).iter().any(|(k, _)| k == "x-a"));
  // A denial stays a denial, and an error an error, without what the response gives them.
  for (code, kind, details) in [
    (
      7,
      HttpResponse::DeniedResponse as fn(DeniedHttpResponse) -> HttpResponse,
      DENIED,
    ),
    (13, HttpResponse::ErrorResponse, ERROR),
  ] {
    let mut f = grpc_filter(|c| c.failure_mode_allow = code == 7);
    let mut cb = get();
    grpc_check(
      &mut f,
      &mut cb,
      with(|r: &mut CheckResponse| {
        r.status = status(code);
        r.http_response = Some(kind(with(|d: &mut DeniedHttpResponse| {
          d.status = http_status(StatusCode::Unauthorized);
          d.headers = vec![option("x-a", "1", |_| {}), appended("x-b", "2", false)];
          d.body = "no".to_string();
        })));
      }),
    );
    assert_eq!(
      cb.replies,
      vec![LocalReply {
        status: 403,
        details: details.to_string(),
        ..LocalReply::default()
      }],
      "{code}"
    );
  }
}

#[test]
fn invalid_response_headers_are_rejected_when_validated() {
  for (i, append_action) in [
    HeaderAppendAction::AppendIfExistsOrAdd,
    HeaderAppendAction::OverwriteIfExistsOrAdd,
    HeaderAppendAction::AddIfAbsent,
    HeaderAppendAction::OverwriteIfExists,
  ]
  .into_iter()
  .enumerate()
  {
    let mut f = grpc_filter(|c| c.validate_mutations = true);
    let mut cb = get();
    grpc_check(
      &mut f,
      &mut cb,
      ok(|o| {
        o.response_headers_to_add = vec![
          option("x-first", "1", |_| {}),
          option("x-bad", "a\nb", |o| o.append_action = append_action as i32),
        ]
      }),
    );
    assert_eq!(cb.replies, vec![invalid_mutation()], "{append_action:?}");
    // The lists before the invalid one are already taken, as Envoy takes them.
    let first = if i == 0 {
      vec![]
    } else {
      vec![("x-first", "1")]
    };
    let mut want = vec![(":status", "500")];
    want.extend(first);
    assert_eq!(
      response_headers(&mut cb, &mut f, &[(":status", "500")]),
      expect(&want)
    );
  }
}

#[test]
fn query_parameters_change_the_path() {
  let param = |k: &str, v: &str| {
    with(|q: &mut QueryParameter| {
      q.key = k.to_string();
      q.value = v.to_string();
    })
  };
  let run = |validate: bool, path: Option<&str>, set: Vec<QueryParameter>, remove: &[&str]| {
    let mut f = grpc_filter(|c| c.validate_mutations = validate);
    let mut cb = get();
    match path {
      Some(p) => {
        cb.request_headers
          .as_mut()
          .unwrap()
          .set_in_place(b":path", p.as_bytes());
      },
      None => {
        cb.request_headers.as_mut().unwrap().remove(b":path");
      },
    }
    grpc_check(
      &mut f,
      &mut cb,
      ok(|o| {
        o.query_parameters_to_set = set;
        o.query_parameters_to_remove = remove.iter().map(|r| r.to_string()).collect();
      }),
    );
    match cb.replies.pop() {
      Some(r) => Err(r),
      None => Ok(
        cb.request_headers
          .as_ref()
          .unwrap()
          .get(b":path")
          .map(|p| String::from_utf8_lossy(p).into_owned()),
      ),
    }
  };
  assert_eq!(
    run(
      false,
      Some("/p?b=1&a=2&b=3&c"),
      vec![param("b", "9"), param("d", "%")],
      &["c", "x"]
    ),
    Ok(Some("/p?a=2&b=9&d=%".to_string()))
  );
  assert_eq!(
    run(true, Some("/p?a%20=1"), vec![param("k", "v.1-_*")], &[]),
    Ok(Some("/p?a%20=1&k=v.1-_*".to_string()))
  );
  assert_eq!(
    run(false, Some("/p?a=1"), vec![], &["a"]),
    Ok(Some("/p".to_string()))
  );
  assert_eq!(
    run(false, Some("/p?a=1"), vec![], &[]),
    Ok(Some("/p?a=1".to_string()))
  );
  for bad in [param("k", "a b"), param("k", "%20"), param("k/", "v")] {
    assert_eq!(
      run(true, Some("/p"), vec![bad], &[]),
      Err(invalid_mutation())
    );
  }
  assert_eq!(run(false, None, vec![], &["a"]), Ok(None));
  assert_eq!(run(true, None, vec![], &["a"]), Err(invalid_mutation()));
}

#[test]
fn denials_answer_with_the_service_s_reply() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  grpc_check(
    &mut f,
    &mut cb,
    with(|r: &mut CheckResponse| r.status = status(7)),
  );
  assert_eq!(
    cb.replies,
    vec![LocalReply {
      status: 403,
      details: DENIED.to_string(),
      ..LocalReply::default()
    }]
  );
  assert_eq!(cb.charged, [("backend".to_string(), 403)]);
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  grpc_check(
    &mut f,
    &mut cb,
    with(|r: &mut CheckResponse| {
      r.status = status(16);
      r.http_response = Some(HttpResponse::DeniedResponse(with(
        |d: &mut DeniedHttpResponse| {
          d.status = http_status(StatusCode::Unauthorized);
          d.headers = vec![option("X-Set", "1", |_| {})];
          d.body = "no".to_string();
        },
      )));
    }),
  );
  assert_eq!(
    cb.replies,
    vec![LocalReply {
      status: 401,
      body: b"no".to_vec(),
      headers: vec![(b"x-set".to_vec(), b"1".to_vec())],
      remove_headers: vec![b"x-set".to_vec()],
      details: DENIED.to_string(),
      grpc_status: None,
    }]
  );
  // An OK status allows the request whatever else the answer says.
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  grpc_check(
    &mut f,
    &mut cb,
    with(|r: &mut CheckResponse| {
      r.http_response = Some(HttpResponse::DeniedResponse(DeniedHttpResponse::default()));
    }),
  );
  assert_eq!((cb.continued, cb.replies.len()), (1, 0));
}

#[test]
fn error_answers_fail_with_the_service_s_reply() {
  let error = |f: &mut dyn FnMut(&mut DeniedHttpResponse)| {
    with(|r: &mut CheckResponse| {
      r.status = status(13);
      r.http_response = Some(HttpResponse::ErrorResponse(with(
        |d: &mut DeniedHttpResponse| f(d),
      )));
    })
  };
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  grpc_check(
    &mut f,
    &mut cb,
    error(&mut |d| {
      d.status = http_status(StatusCode::ServiceUnavailable);
      d.headers = vec![option("X-Set", "1", |_| {})];
      d.body = "down".to_string();
    }),
  );
  assert_eq!(
    cb.replies,
    vec![LocalReply {
      status: 503,
      body: b"down".to_vec(),
      headers: vec![(b"x-set".to_vec(), b"1".to_vec())],
      remove_headers: vec![b"x-set".to_vec()],
      details: ERROR.to_string(),
      grpc_status: None,
    }]
  );
  assert!(cb.charged.is_empty());
  // Without a status, `status_on_error` answers.
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  grpc_check(&mut f, &mut cb, error(&mut |_| {}));
  assert_eq!(cb.replies[0].status, 403);
  // Invalid headers make it the plain error reply when validated.
  for header in [
    option("x-bad", "a\rb", |_| {}),
    option("bad header", "1", |_| {}),
  ] {
    let mut f = grpc_filter(|c| c.validate_mutations = true);
    let mut cb = get();
    grpc_check(
      &mut f,
      &mut cb,
      error(&mut |d| {
        d.status = http_status(StatusCode::ServiceUnavailable);
        d.headers = vec![option("x-good", "1", |_| {}), header.clone()];
        d.body = "down".to_string();
      }),
    );
    assert_eq!(
      cb.replies,
      vec![LocalReply {
        status: 403,
        details: ERROR.to_string(),
        ..LocalReply::default()
      }]
    );
  }
  // Failure mode lets the request go.
  let mut f = grpc_filter(|c| c.failure_mode_allow = true);
  let mut cb = get();
  grpc_check(&mut f, &mut cb, error(&mut |_| {}));
  assert_eq!((cb.continued, cb.replies.len()), (1, 0));
}

#[test]
fn failed_calls_are_errors() {
  let fail = |deliver: &dyn Fn(&mut Filter, &mut FakeCallbacks)| {
    let mut f = grpc_filter(|c| c.status_on_error = Some(with(|s: &mut HttpStatus| s.code = 429)));
    let mut cb = get();
    f.on_request_headers(&mut cb, true);
    deliver(&mut f, &mut cb);
    assert_eq!(
      cb.replies,
      vec![LocalReply {
        status: 429,
        details: ERROR.to_string(),
        ..LocalReply::default()
      }]
    );
    cb
  };
  fail(&|f, cb| {
    let mut h = status_ok();
    h.add(b"grpc-status", b"14");
    f.on_http_stream_headers(cb, 1, &h, true);
  });
  fail(&|f, cb| f.on_http_stream_reset(cb, 1));
  fail(&|f, cb| {
    f.on_http_stream_headers(cb, 1, &status_ok(), false);
    f.on_http_stream_data(cb, 1, &frame(b"\xff\xff"), false);
    f.on_http_stream_trailers(cb, 1, &grpc_status("0"));
  });
  let cb = fail(&|f, cb| {
    let mut h = HeaderMap::new();
    h.add(b":status", b"503");
    f.on_http_stream_headers(cb, 1, &h, false);
  });
  assert_eq!(cb.reset_streams, vec![1]);
  fail(&|f, cb| {
    f.on_http_stream_headers(cb, 1, &status_ok(), false);
    f.on_http_stream_data(cb, 1, &frame(&ok(|_| {}).encode_to_vec()), false);
    f.on_http_stream_trailers(cb, 1, &grpc_status("2"));
  });
  // A call that cannot start fails at once.
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  cb.callout_error = Some(HttpCalloutError::ClusterNotFound);
  assert_eq!(
    f.on_request_headers(&mut cb, true),
    HeadersStatus::StopAllIterationAndWatermark
  );
  assert_eq!(cb.replies[0].status, 403);
}

#[test]
fn other_streams_and_answers_after_the_end_are_ignored() {
  let mut f = grpc_filter(|_| {});
  let mut cb = get();
  f.on_request_headers(&mut cb, true);
  f.on_http_stream_reset(&mut cb, 2);
  f.on_http_stream_headers(&mut cb, 2, &status_ok(), true);
  f.on_http_callout_done(&mut cb, 1, answer(&[(":status", "200")], ""));
  assert_eq!((cb.continued, cb.replies.len()), (0, 0));
  reply(&mut f, &mut cb, &ok(|_| {}));
  assert_eq!(cb.continued, 1);
  f.on_http_stream_reset(&mut cb, 1);
  f.on_http_stream_trailers(&mut cb, 1, &grpc_status("0"));
  assert_eq!((cb.continued, cb.replies.len()), (1, 0));
}

#[test]
fn dynamic_metadata_comes_from_the_answer() {
  let meta = |k: &str| {
    let mut s = Struct::default();
    s.fields
      .insert(k.to_string(), metadata::value(Kind::BoolValue(true)));
    s
  };
  let keys = |r: CheckResponse| {
    let mut f = grpc_filter(|_| {});
    let mut cb = get();
    grpc_check(&mut f, &mut cb, r);
    let mut keys: Vec<String> = cb
      .dynamic_metadata
      .filter_metadata
      .get(METADATA_NAMESPACE)
      .map(|s| s.fields.keys().cloned().collect())
      .unwrap_or_default();
    keys.sort();
    keys
  };
  assert_eq!(
    keys(with(
      |r: &mut CheckResponse| r.dynamic_metadata = Some(meta("outer"))
    )),
    ["ext_authz_duration", "outer"]
  );
  let mut r = ok(|_| {});
  r.dynamic_metadata = Some(meta("outer"));
  assert_eq!(keys(r), ["ext_authz_duration", "outer"]);
  let mut r = ok(|_| {});
  r.dynamic_metadata = Some(meta("outer"));
  r.status = status(7);
  assert_eq!(keys(r), ["outer"]);
}

#[test]
fn raw_header_values_are_read_when_asked() {
  let raw = |read: bool| {
    let mut f = grpc_filter(|c| c.read_raw_header_value = read);
    let mut cb = get();
    grpc_check(
      &mut f,
      &mut cb,
      ok(|o| {
        o.headers = vec![
          option("x-raw", "value", |o| {
            o.header.as_mut().unwrap().raw_value = b"raw".to_vec()
          }),
          option("x-plain", "value", |_| {}),
        ]
      }),
    );
    request_headers(&cb)[3 ..].to_vec()
  };
  assert_eq!(raw(true), expect(&[("x-raw", "raw"), ("x-plain", "value")]));
  assert_eq!(
    raw(false),
    expect(&[("x-raw", "value"), ("x-plain", "value")])
  );
}

#[test]
fn shadow_mode_records_grpc_decisions() {
  let mut f = grpc_filter(|c| c.shadow_mode = true);
  let mut cb = get();
  grpc_check(
    &mut f,
    &mut cb,
    with(|r: &mut CheckResponse| {
      r.status = status(7);
      r.http_response = Some(HttpResponse::DeniedResponse(with(
        |d: &mut DeniedHttpResponse| d.headers = vec![option("x-a", "1", |_| {})],
      )));
    }),
  );
  assert_eq!(cb.continued, 1);
  assert_eq!(
    shadow(&cb),
    "{\"check_result\":\"DENIED\",\"status_code\":403,\"response_headers\":[{\"key\":\"x-a\",\"\
     value\":\"1\"}]}"
  );
}

#[test]
fn grpc_responses_ignore_values_they_do_not_know() {
  let r = grpc_response(
    with(|r: &mut CheckResponse| {
      r.status = status(-1);
      r.http_response = Some(HttpResponse::DeniedResponse(with(
        |d: &mut DeniedHttpResponse| d.status = Some(with(|s: &mut HttpStatus| s.code = -5)),
      )));
    }),
    false,
  );
  assert_eq!((r.status, r.status_code), (Status::Denied, 403));
}

#[test]
fn the_check_s_span_says_what_the_service_answered() {
  use crate::filters::testing::traced;
  // The span is sampled as the request is, whether client spans are emitted or not.
  let ends = |end: &dyn Fn(&mut Filter, &mut FakeCallbacks)| {
    let mut f = grpc_filter(|c| c.emit_client_span = Some(no()));
    let calls = traced(&mut get(), move |cb| {
      f.on_request_headers(cb, true);
      end(&mut f, cb);
    });
    assert_eq!(
      calls[.. 5],
      [
        "child 2 of 1 \"async envoy.service.auth.v3.Authorization.Check egress\" egress",
        "tag 2 upstream_cluster=g",
        "tag 2 upstream_address=g",
        "tag 2 component=proxy",
        "inject 2 /envoy.service.auth.v3.Authorization/Check upstream=None",
      ]
    );
    calls[5 ..].join(", ")
  };
  assert_eq!(
    ends(&|f, cb| reply(f, cb, &ok(|_| {}))),
    "tag 2 grpc.status_code=0, tag 2 ext_authz_status=ext_authz_ok, finish 2"
  );
  assert_eq!(
    ends(&|f, cb| reply(f, cb, &with(|r: &mut CheckResponse| r.status = status(7)))),
    "tag 2 grpc.status_code=0, tag 2 ext_authz_status=ext_authz_unauthorized, finish 2"
  );
  // An answer that is no check response is a failure, which says nothing of the check.
  assert_eq!(
    ends(&|f, cb| {
      f.on_http_stream_headers(cb, 1, &status_ok(), false);
      f.on_http_stream_data(cb, 1, &frame(&[0xff, 0xff]), false);
      f.on_http_stream_trailers(cb, 1, &grpc_status("0"));
    }),
    "tag 2 grpc.status_code=0, finish 2"
  );
  assert_eq!(
    ends(&|f, cb| f.on_http_stream_trailers(cb, 1, &grpc_status("14"))),
    "tag 2 grpc.status_code=14, tag 2 error=true, finish 2"
  );
  assert_eq!(
    ends(&|f, cb| {
      f.on_http_stream_headers(cb, 1, &status_ok(), false);
      f.on_http_stream_reset(cb, 1);
    }),
    "tag 2 grpc.status_code=13, tag 2 error=true, finish 2"
  );
  // The stream ends while the check is on its way.
  assert_eq!(ends(&|_, _| {}), "tag 2 status=canceled, finish 2");
}
