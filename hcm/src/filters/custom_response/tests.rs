use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filter::FilterState;
use crate::filters::testing::FakeCallbacks;
use crate::metrics::Update;
use crate::request_headers::Certificates;
use crate::router::match_tree::tests::{
  cel_is,
  exact,
  headers,
  is,
  list,
  response_header,
  single,
  status_is,
  typed,
};
use crate::with;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::substitution_format_string::Format;
use envoy_types::pb::envoy::config::core::v3::{
  DataSource,
  HeaderValue,
  HeaderValueOption,
  SubstitutionFormatString,
  TypedExtensionConfig as CoreExtension,
};
use envoy_types::pb::envoy::config::route::v3::redirect_action::{
  PathRewriteSpecifier,
  SchemeRewriteSpecifier,
};
use envoy_types::pb::envoy::config::route::v3::RedirectAction;
use envoy_types::pb::envoy::extensions::matching::common_inputs::network::v3::NetworkNamespaceInput;
use envoy_types::pb::envoy::r#type::matcher::v3::RegexMatchAndSubstitute;
use envoy_types::pb::google::protobuf::UInt32Value;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::Predicate;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::{on_match, OnMatch};
use envoy_types::pb::xds::r#type::matcher::v3::Matcher;
use std::collections::BTreeMap;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "envoy.filters.http.custom_response",
  local_cluster: "",
};

fn action(name: &str, type_url: &str, value: Vec<u8>) -> OnMatch {
  with(|o: &mut OnMatch| {
    o.on_match = Some(on_match::OnMatch::Action(typed(
      name,
      type_url.to_string(),
      value,
    )))
  })
}

/// A local response policy.
fn local(set: impl FnOnce(&mut LocalResponsePolicy)) -> OnMatch {
  action("local", LOCAL_RESPONSE_POLICY, with(set).encode_to_vec())
}

/// A redirect policy.
fn redirect(set: impl FnOnce(&mut RedirectPolicyProto)) -> OnMatch {
  action("redirect", REDIRECT_POLICY, with(set).encode_to_vec())
}

fn uri(uri: &str) -> Option<RedirectActionSpecifier> {
  Some(RedirectActionSpecifier::Uri(uri.to_string()))
}

fn redirect_action(set: impl FnOnce(&mut RedirectAction)) -> Option<RedirectActionSpecifier> {
  Some(RedirectActionSpecifier::RedirectAction(with(set)))
}

fn inline(text: &str) -> Option<DataSource> {
  Some(with(|d: &mut DataSource| {
    d.specifier = Some(Specifier::InlineString(text.to_string()))
  }))
}

fn text_format(format: &str) -> Option<SubstitutionFormatString> {
  Some(with(|f: &mut SubstitutionFormatString| {
    f.format = Some(Format::TextFormatSource(inline(format).unwrap()));
  }))
}

fn code(value: u32) -> Option<UInt32Value> {
  Some(with(|v: &mut UInt32Value| v.value = value))
}

fn header(key: &str, value: &str) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| {
    o.header = Some(with(|h: &mut HeaderValue| {
      h.key = key.to_string();
      h.value = value.to_string();
    }))
  })
}

/// A filter's or a level's configuration, whose tree is a list of `matchers`.
fn config(matchers: Vec<(Predicate, OnMatch)>) -> CustomResponse {
  with(|c: &mut CustomResponse| c.custom_response_matcher = Some(list(matchers, None)))
}

fn level(matchers: Vec<(Predicate, OnMatch)>) -> RouteConfig {
  new_route_config(&config(matchers).encode_to_vec()).unwrap()
}

/// A stream with a request and the response to it.
fn stream(request: &[(&str, &str)], response: &[(&str, &str)]) -> FakeCallbacks {
  FakeCallbacks {
    request_headers: Some(headers(request)),
    response_headers: Some(headers(response)),
    ..FakeCallbacks::default()
  }
}

fn shown(h: Option<&HeaderMap>) -> Vec<(String, String)> {
  let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
  h.map(|h| h.iter().map(|(k, v)| (text(k), text(v))).collect())
    .unwrap_or_default()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
  list
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// A connection manager's custom response filter.
struct Harness {
  factory: Box<dyn HttpFilterFactory>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

impl Harness {
  fn new(c: &CustomResponse) -> Self {
    Self::with_levels(c, Vec::new).0
  }

  /// The filter, and the configurations of the levels, which are made with it as a route
  /// configuration's are made with the connection manager.
  fn with_levels(
    c: &CustomResponse,
    levels: impl FnOnce() -> Vec<RouteConfig>,
  ) -> (Self, Vec<RouteConfig>) {
    let mut env = FakeConfigEnv::default();
    let (factory, levels) = scoped(&mut env, || {
      (new_factory(&CTX, &c.encode_to_vec()).unwrap(), levels())
    });
    let harness = Self {
      factory,
      env,
      conn: FakeConnection::default(),
    };
    (harness, levels)
  }

  /// A stream's filter, which the request's headers got to unless `early` is set, as when a
  /// filter before this one answers.
  fn filter(&mut self, cb: &mut FakeCallbacks, early: bool) -> Box<dyn HttpFilter> {
    let mut filter = self.factory.create();
    if !early {
      let status = filter.on_request_headers(cb, true);
      assert_eq!(status, HeadersStatus::Continue);
    }
    filter
  }

  /// What the filter makes of the stream's response headers.
  fn respond(&mut self, cb: &mut FakeCallbacks) -> HeadersStatus {
    let mut filter = self.filter(cb, false);
    self.encode(&mut filter, cb)
  }

  fn encode(&mut self, filter: &mut Box<dyn HttpFilter>, cb: &mut FakeCallbacks) -> HeadersStatus {
    crate::downstream::scoped(&mut self.conn, || filter.on_response_headers(cb, false))
  }

  /// What was counted since this was last asked, by the names of the stats.
  fn counted(&mut self) -> BTreeMap<String, u64> {
    let mut counted = BTreeMap::new();
    for (id, update) in std::mem::take(&mut self.conn.metrics) {
      let name = &self.env.defined[id - 10].1;
      let Update::Increment(n) = update else {
        panic!("{name} is not a counter");
      };
      *counted.entry(name.clone()).or_default() += n;
    }
    counted
  }
}

/// The error of a filter configuration with `on_match` as its tree's only action.
fn rejected(on_match: OnMatch) -> String {
  let c = config(vec![(status_is("503"), on_match)]);
  let mut env = FakeConfigEnv::default();
  scoped(&mut env, || {
    new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
  })
}

fn reply(status: u32, body: &str, details: &str) -> LocalReply {
  LocalReply {
    status,
    body: body.as_bytes().to_vec(),
    details: details.to_string(),
    ..LocalReply::default()
  }
}

#[test]
fn a_local_policy_answers_the_responses_its_tree_matches() {
  let mut h = Harness::new(&config(vec![
    (status_is("503"), local(|p| p.body = inline("unavailable"))),
    (
      exact("x-custom", "yes"),
      local(|p| p.body = inline("as asked")),
    ),
    (
      single(response_header("x-up"), is("teapot")),
      local(|p| p.body = inline("teapot")),
    ),
  ]));
  let mut cb = stream(&[(":path", "/")], &[(":status", "503"), ("x-up", "teapot")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
  assert_eq!(cb.replies, [reply(503, "unavailable", "")]);
  // The reply's headers are the policy's to change, even if it changes none.
  assert_eq!(cb.reply_mutations.len(), 1);
  assert!(cb.reply_mutations[0].1.is_empty());

  let mut cb = stream(&[("x-custom", "yes")], &[(":status", "200")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
  assert_eq!(cb.replies, [reply(200, "as asked", "")]);

  let mut cb = stream(&[], &[(":status", "404"), ("x-up", "teapot")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
  assert_eq!(cb.replies, [reply(404, "teapot", "")]);

  // Other responses pass.
  let mut cb = stream(&[("x-custom", "no")], &[(":status", "500")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
  assert!(cb.replies.is_empty());
  assert_eq!(
    shown(cb.response_headers.as_ref()),
    pairs(&[(":status", "500")])
  );
  // A stream without response headers has nothing to match.
  let mut cb = FakeCallbacks::default();
  assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
  assert!(cb.replies.is_empty());
}

#[test]
fn a_tree_matches_ranges_of_statuses_with_expressions() {
  // As Envoy Gateway writes a range of statuses.
  let mut h = Harness::new(&config(vec![
    (
      cel_is("response.code >= 500 && response.code <= 599"),
      local(|p| p.body = inline("server")),
    ),
    (
      cel_is("response.code >= 400 && response.code <= 499"),
      local(|p| p.body = inline("client")),
    ),
    (
      cel_is("request.headers['x-custom'] == 'yes' && response.headers['x-up'] == 'teapot'"),
      local(|p| p.body = inline("both")),
    ),
  ]));
  let mut respond = |request: &[(&str, &str)], response: &[(&str, &str)], code: u32| {
    let mut cb = stream(request, response);
    cb.response_code = Some(code);
    (h.respond(&mut cb), cb.replies)
  };
  assert_eq!(
    respond(&[], &[(":status", "503")], 503),
    (HeadersStatus::StopIteration, vec![reply(503, "server", "")])
  );
  assert_eq!(
    respond(&[], &[(":status", "404")], 404),
    (HeadersStatus::StopIteration, vec![reply(404, "client", "")])
  );
  assert_eq!(
    respond(
      &[("x-custom", "yes")],
      &[(":status", "200"), ("x-up", "teapot")],
      200
    ),
    (HeadersStatus::StopIteration, vec![reply(200, "both", "")])
  );
  assert_eq!(
    respond(&[("x-custom", "yes")], &[(":status", "200")], 200),
    (HeadersStatus::Continue, vec![])
  );
}

#[test]
fn a_filter_without_a_tree_passes_every_response() {
  let mut h = Harness::new(&CustomResponse::default());
  let mut cb = stream(&[], &[(":status", "503")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
  assert!(cb.replies.is_empty());
  // A tree without matchers leads to what it has for no match.
  let c = with(|c: &mut CustomResponse| {
    c.custom_response_matcher = Some(with(|m: &mut Matcher| {
      m.on_no_match = Some(Box::new(local(|p| p.body = inline("every"))));
    }));
  });
  let mut h = Harness::new(&c);
  assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
  assert_eq!(cb.replies, [reply(503, "every", "")]);
}

#[test]
fn a_local_policy_s_status_is_its_own_or_the_response_s() {
  let by_header = || single(response_header("x-up"), is("1"));
  let mut h = Harness::new(&config(vec![
    (status_is("503"), local(|p| p.status_code = code(299))),
    (by_header(), local(|_| {})),
  ]));
  let mut cb = stream(&[], &[(":status", "503")]);
  h.respond(&mut cb);
  assert_eq!(cb.replies, [reply(299, "", "")]);
  let mut cb = stream(&[], &[(":status", "418"), ("x-up", "1")]);
  h.respond(&mut cb);
  assert_eq!(cb.replies, [reply(418, "", "")]);
  // A response without a status that is a number is answered 500.
  for response in [&[("x-up", "1")][..], &[(":status", "ok"), ("x-up", "1")]] {
    let mut cb = stream(&[], response);
    h.respond(&mut cb);
    assert_eq!(cb.replies, [reply(500, "", "")]);
  }
}

#[test]
fn a_local_policy_formats_its_body_or_that_of_the_local_reply() {
  let format = "[%LOCAL_REPLY_BODY%] %REQ(x-req)% %RESP(x-up)%";
  let mut h = Harness::new(&config(vec![
    (
      status_is("500"),
      local(|p| {
        p.body = inline("own");
        p.body_format = text_format(format);
      }),
    ),
    (
      status_is("503"),
      local(|p| p.body_format = text_format(format)),
    ),
  ]));
  let request: &[(&str, &str)] = &[("x-req", "asked")];
  // The policy's own body is the one that is formatted, whatever the local reply's was.
  let mut cb = stream(request, &[(":status", "500"), ("x-up", "up")]);
  let mut filter = h.filter(&mut cb, false);
  filter.on_local_reply(&mut cb, 500, "details", b"original", false);
  assert_eq!(h.encode(&mut filter, &mut cb), HeadersStatus::StopIteration);
  assert_eq!(cb.replies, [reply(500, "[own] asked up", "")]);

  // Without one, that of the local reply that this response is.
  let mut cb = stream(request, &[(":status", "503")]);
  let mut filter = h.filter(&mut cb, false);
  filter.on_local_reply(&mut cb, 503, "details", b"original", false);
  h.encode(&mut filter, &mut cb);
  assert_eq!(cb.replies, [reply(503, "[original] asked -", "")]);
  // An upstream's response is no local reply, and has no such body.
  let mut cb = stream(&[], &[(":status", "503"), ("x-up", "up")]);
  h.respond(&mut cb);
  assert_eq!(cb.replies, [reply(503, "[] - up", "")]);
}

#[test]
fn a_local_policy_sets_keeps_or_clears_the_details() {
  let mut h = Harness::new(&config(vec![
    (status_is("500"), local(|_| {})),
    (
      status_is("502"),
      local(|p| {
        let keep = ResponseCodeDetailsAction::PreserveResponseCodeDetails(true);
        p.response_code_details_action = Some(keep);
      }),
    ),
    (
      status_is("503"),
      local(|p| {
        let own = ResponseCodeDetailsAction::ResponseCodeDetails("custom".to_string());
        p.response_code_details_action = Some(own);
      }),
    ),
  ]));
  for (status, details) in [("500", ""), ("502", "via_upstream"), ("503", "custom")] {
    let mut cb = stream(&[], &[(":status", status)]);
    cb.response_code_details = Some("via_upstream".to_string());
    h.respond(&mut cb);
    assert_eq!(cb.replies[0].details, details, "{status}");
  }
  // A stream without details has none to keep.
  let mut cb = stream(&[], &[(":status", "502")]);
  h.respond(&mut cb);
  assert_eq!(cb.replies[0].details, "");
}

#[test]
fn a_local_policy_s_headers_are_evaluated_on_the_reply() {
  let mut h = Harness::new(&config(vec![(
    status_is("503"),
    local(|p| {
      p.response_headers_to_add = vec![
        header("content-type", "application/json"),
        header("x-req", "%REQ(x-req)%"),
        // The response that is answered is not the reply, and cannot be read.
        header("x-up", "%RESP(x-up)%"),
      ];
    }),
  )]));
  let mut cb = stream(&[("x-req", "asked")], &[(":status", "503"), ("x-up", "up")]);
  h.respond(&mut cb);
  let (index, mutations) = &cb.reply_mutations[0];
  assert_eq!(*index, 0);
  let mut reply_headers = headers(&[(":status", "503"), ("x-vh", "1")]);
  let info = cb.stream_info().unwrap();
  let request = cb.request_headers.as_ref().unwrap();
  mutations.apply_to_local_reply(&mut reply_headers, request, &info);
  assert_eq!(
    shown(Some(&reply_headers)),
    pairs(&[
      (":status", "503"),
      ("x-vh", "1"),
      ("content-type", "application/json"),
      ("x-req", "asked"),
    ])
  );
}

#[test]
fn the_most_specific_level_that_matches_wins_and_the_filter_s_own_is_last() {
  let own = config(vec![
    (status_is("503"), local(|p| p.body = inline("filter 503"))),
    (status_is("500"), local(|p| p.body = inline("filter 500"))),
  ]);
  let (mut h, levels) = Harness::with_levels(&own, || {
    vec![
      level(vec![
        (
          status_is("503"),
          local(|p| p.body = inline("virtual host 503")),
        ),
        (
          status_is("404"),
          local(|p| p.body = inline("virtual host 404")),
        ),
      ]),
      level(vec![(
        status_is("503"),
        local(|p| p.body = inline("route 503")),
      )]),
    ]
  });
  let answer = |h: &mut Harness, routes: Vec<RouteConfig>, status: &str| {
    let mut cb = stream(&[], &[(":status", status)]);
    cb.routes = routes;
    h.respond(&mut cb);
    cb.replies
      .first()
      .map(|r| String::from_utf8_lossy(&r.body).into_owned())
  };
  let text = |s: &str| Some(s.to_string());
  assert_eq!(answer(&mut h, levels.clone(), "503"), text("route 503"));
  assert_eq!(
    answer(&mut h, levels.clone(), "404"),
    text("virtual host 404")
  );
  // Only a response that no level matches is the filter's own to match.
  assert_eq!(answer(&mut h, levels.clone(), "500"), text("filter 500"));
  assert_eq!(answer(&mut h, levels.clone(), "200"), None);
  assert_eq!(
    answer(&mut h, vec![levels[0].clone()], "503"),
    text("virtual host 503")
  );
  assert_eq!(answer(&mut h, Vec::new(), "503"), text("filter 503"));
  // A level without a tree, or with another filter's configuration, has no say.
  let empty = new_route_config(&CustomResponse::default().encode_to_vec()).unwrap();
  let other: RouteConfig = Arc::new(7u8);
  let routes = vec![levels[1].clone(), empty, other];
  assert_eq!(answer(&mut h, routes, "503"), text("route 503"));
}

#[test]
fn a_tree_that_reads_the_request_cannot_tell_without_its_headers() {
  let mut h = Harness::new(&config(vec![
    (
      exact("x-custom", "yes"),
      local(|p| p.body = inline("asked")),
    ),
    (status_is("400"), local(|p| p.body = inline("bad request"))),
  ]));
  // A request that is answered before it has headers.
  let mut cb = FakeCallbacks {
    response_headers: Some(headers(&[(":status", "400")])),
    ..FakeCallbacks::default()
  };
  let mut filter = h.filter(&mut cb, true);
  filter.on_local_reply(&mut cb, 400, "http1.codec_error", b"Bad Request", false);
  assert_eq!(h.encode(&mut filter, &mut cb), HeadersStatus::Continue);
  assert!(cb.replies.is_empty());
  // With headers, the tree goes on to the status.
  let mut cb = stream(&[], &[(":status", "400")]);
  h.respond(&mut cb);
  assert_eq!(cb.replies, [reply(400, "bad request", "")]);
}

#[test]
fn local_policies_are_validated() {
  assert_eq!(
    rejected(action("x", "type.googleapis.com/x.Y", Vec::new())),
    "Didn't find a registered implementation for 'x' with type URL: 'x.Y'"
  );
  assert!(
    rejected(action("local", LOCAL_RESPONSE_POLICY, vec![0xff])).starts_with("action 'local': ")
  );
  let invalid = |field: &str, reason: &str| {
    format!(
      "Proto constraint validation failed (LocalResponsePolicyValidationError.{field}: {reason})"
    )
  };
  for status in [199, 600] {
    assert_eq!(
      rejected(local(|p| p.status_code = code(status))),
      invalid("StatusCode", "value must be inside range [200, 600)")
    );
  }
  assert_eq!(
    rejected(local(
      |p| p.response_headers_to_add = vec![header("a", "b"); 1001]
    )),
    invalid(
      "ResponseHeadersToAdd",
      "value must contain no more than 1000 item(s)"
    )
  );
  assert_eq!(
    rejected(local(|p| {
      let keep = ResponseCodeDetailsAction::PreserveResponseCodeDetails(false);
      p.response_code_details_action = Some(keep);
    })),
    invalid("PreserveResponseCodeDetails", "value must equal true")
  );
  assert_eq!(
    rejected(local(|p| {
      let own = ResponseCodeDetailsAction::ResponseCodeDetails(String::new());
      p.response_code_details_action = Some(own);
    })),
    invalid(
      "ResponseCodeDetails",
      "value length must be at least 1 characters"
    )
  );
  assert!(!rejected(local(|p| p.body_format = text_format("%NOPE%"))).is_empty());
  assert!(!rejected(local(|p| p.response_headers_to_add = vec![header("", "b")])).is_empty());

  // The tree reads what a tree on a response may read, and has no `keep_matching`.
  let namespace = single(
    crate::router::match_tree::tests::input(&NetworkNamespaceInput::default()),
    is("1"),
  );
  let c = config(vec![(namespace, local(|_| {}))]);
  let mut env = FakeConfigEnv::default();
  let error = scoped(&mut env, || {
    new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
  });
  assert_eq!(
    error,
    "match tree input \
     type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.NetworkNamespaceInput \
     is not supported yet"
  );
  let mut skipped = local(|_| {});
  skipped.keep_matching = true;
  assert_eq!(
    rejected(skipped),
    "requirement violation while creating match tree: INVALID_ARGUMENT: keep_matching is not \
     supported in this context"
  );
  // A level's configuration is validated as the filter's is.
  let bad = config(vec![(status_is("503"), local(|p| p.status_code = code(1)))]);
  assert!(new_route_config(&bad.encode_to_vec()).is_err());
  assert!(new_route_config(&[0xff]).is_err());
}

const REQUEST: &[(&str, &str)] = &[
  (":method", "POST"),
  (":scheme", "http"),
  (":authority", "example.com"),
  (":path", "/old?q=0"),
  ("content-length", "5"),
  ("x-kept", "1"),
];

/// A redirect policy with `set`, for a 503.
fn redirecting(set: impl FnOnce(&mut RedirectPolicyProto)) -> Harness {
  Harness::new(&config(vec![(status_is("503"), redirect(set))]))
}

#[test]
fn a_redirect_policy_recreates_the_stream_for_its_uri() {
  let mut h = redirecting(|p| {
    p.redirect_action_specifier = uri("https://fallback.example.com:8443/new/path?q=1#fragment");
    p.request_headers_to_add = vec![header("x-from", "%REQ(:path)%|%REQ(:method)%")];
    p.response_headers_to_add = vec![header("x-redirected", "%REQ(:authority)%")];
  });
  let mut cb = stream(REQUEST, &[(":status", "503")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
  // The request is a `GET` of the URI, without its fragment, and the stream starts over.
  assert_eq!(
    shown(cb.request_headers.as_ref()),
    pairs(&[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "fallback.example.com:8443"),
      (":path", "/new/path?q=1"),
      ("x-kept", "1"),
      // The request's headers are changed before its method is.
      ("x-from", "/new/path?q=1|POST"),
    ])
  );
  assert_eq!(cb.recreated, [None]);
  assert_eq!(cb.cleared_route_cache, 1);
  assert!(cb.replies.is_empty());
  assert!(h.counted().is_empty());

  // The stream that takes its place is left the policy and the response's status: its response
  // gets both, and is not matched again.
  let mut next = stream(
    &[(":authority", "fallback.example.com:8443")],
    &[(":status", "503"), ("x-up", "1")],
  );
  next.filter_state = cb.filter_state.take_for_recreated_stream();
  assert_eq!(h.respond(&mut next), HeadersStatus::Continue);
  assert_eq!(
    shown(next.response_headers.as_ref()),
    pairs(&[
      (":status", "503"),
      ("x-up", "1"),
      ("x-redirected", "fallback.example.com:8443"),
    ])
  );
  assert!(next.recreated.is_empty() && next.replies.is_empty());
  let mut next = stream(&[], &[(":status", "200")]);
  next.filter_state = cb.filter_state.clone();
  assert_eq!(h.respond(&mut next), HeadersStatus::Continue);
  assert_eq!(
    shown(next.response_headers.as_ref()),
    pairs(&[(":status", "200")]),
    "the first stream keeps nothing of the policy"
  );
}

#[test]
fn a_redirected_response_takes_the_policy_s_status_or_the_original_one() {
  for (policy_status, original, expected) in [
    (None, "503", "503"),
    (Some(299), "503", "299"),
    (Some(999), "503", "999"),
  ] {
    let mut h = redirecting(|p| {
      p.redirect_action_specifier = uri("http://fallback.example.com/");
      p.status_code = policy_status.and_then(code);
    });
    let mut cb = stream(REQUEST, &[(":status", original)]);
    assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
    let mut next = stream(&[], &[(":status", "200")]);
    next.filter_state = cb.filter_state.take_for_recreated_stream();
    assert_eq!(h.respond(&mut next), HeadersStatus::Continue);
    assert_eq!(
      shown(next.response_headers.as_ref()),
      pairs(&[(":status", expected)])
    );
  }
}

#[test]
fn a_redirect_action_rewrites_the_request_s_own_uri() {
  let redirected = |set: &dyn Fn(&mut RedirectAction), request: &[(&str, &str)]| {
    let mut h = redirecting(|p| p.redirect_action_specifier = redirect_action(set));
    let mut cb = stream(request, &[(":status", "503")]);
    assert_eq!(h.respond(&mut cb), HeadersStatus::StopIteration);
    let h = cb.request_headers.as_ref().unwrap();
    let text = |name: &[u8]| String::from_utf8_lossy(h.get(name).unwrap()).into_owned();
    format!(
      "{}://{}{}",
      text(b":scheme"),
      text(b":authority"),
      text(b":path")
    )
  };
  assert_eq!(
    redirected(
      &|a| a.host_redirect = "other.example.com".to_string(),
      REQUEST
    ),
    "http://other.example.com/old?q=0"
  );
  assert_eq!(
    redirected(
      &|a| {
        let path = PathRewriteSpecifier::PathRedirect("/new".to_string());
        a.path_rewrite_specifier = Some(path);
        a.strip_query = true;
      },
      REQUEST
    ),
    "http://example.com/new"
  );
  assert_eq!(
    redirected(
      &|a| {
        let path = PathRewriteSpecifier::PathRedirect("/new?n=1".to_string());
        a.path_rewrite_specifier = Some(path);
      },
      REQUEST
    ),
    "http://example.com/new?n=1"
  );
  assert_eq!(
    redirected(
      &|a| {
        a.scheme_rewrite_specifier = Some(SchemeRewriteSpecifier::HttpsRedirect(true));
        a.port_redirect = 8443;
      },
      REQUEST
    ),
    "https://example.com:8443/old?q=0"
  );
  // A formatted path takes the place of the request's, and an empty one does not.
  let formatted = |a: &mut RedirectAction| {
    let path = PathRewriteSpecifier::PathRewrite("%REQ(x-to)%".to_string());
    a.path_rewrite_specifier = Some(path);
  };
  let mut request = REQUEST.to_vec();
  assert_eq!(
    redirected(&formatted, &request),
    "http://example.com/old?q=0"
  );
  request.push(("x-to", "/to/here"));
  assert_eq!(
    redirected(&formatted, &request),
    "http://example.com/to/here?q=0"
  );
}

#[test]
fn a_redirect_without_a_route_leaves_the_response() {
  let policy = |p: &mut RedirectPolicyProto| {
    p.redirect_action_specifier = uri("https://nowhere.example.com/gone");
    p.request_headers_to_add = vec![header("x-from", "%REQ(:path)%")];
  };
  for (tls, scheme, restored) in [
    (false, "http", "http"),
    // A connection without TLS is taken for `http`, whatever the request said.
    (false, "https", "http"),
    (true, "https", "https"),
    (true, "http", "http"),
  ] {
    let mut h = redirecting(policy);
    let mut request = REQUEST.to_vec();
    request[1] = (":scheme", scheme);
    let mut cb = stream(&request, &[(":status", "503")]);
    cb.no_route = true;
    cb.certificates = tls.then(Certificates::default);
    assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
    // The request is the one it was, but for the policy's own changes of its headers.
    let mut expected = pairs(&request);
    expected[1].1 = restored.to_string();
    expected.push(("x-from".to_string(), "/gone".to_string()));
    assert_eq!(
      shown(cb.request_headers.as_ref()),
      expected,
      "{tls} {scheme}"
    );
    assert!(cb.recreated.is_empty() && cb.replies.is_empty());
    assert_eq!(cb.cleared_route_cache, 1);
    assert!(FilterState::internal::<Redirected>(&cb.filter_state, FILTER_STATE).is_none());
    assert_eq!(
      h.counted(),
      BTreeMap::from([(
        "http.ingress.custom_response_redirect_no_route".to_string(),
        1
      )])
    );
  }
  // A request without a scheme keeps the one the redirect gave it.
  let mut h = redirecting(policy);
  let mut cb = stream(
    &[(":authority", "example.com"), (":path", "/")],
    &[(":status", "503")],
  );
  cb.no_route = true;
  assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
  assert_eq!(
    shown(cb.request_headers.as_ref()),
    pairs(&[
      (":authority", "example.com"),
      (":path", "/"),
      (":scheme", "https"),
      ("x-from", "/gone"),
    ])
  );
}

#[test]
fn a_redirect_to_what_is_no_uri_leaves_the_response() {
  // The request's own authority makes the URI, and this one makes none.
  let mut h = redirecting(|p| {
    let path = PathRewriteSpecifier::PathRedirect("/new".to_string());
    p.redirect_action_specifier = redirect_action(|a| a.path_rewrite_specifier = Some(path));
  });
  let mut request = REQUEST.to_vec();
  request[2] = (":authority", "not a host");
  let mut cb = stream(&request, &[(":status", "503")]);
  assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
  assert_eq!(shown(cb.request_headers.as_ref()), pairs(&request));
  assert!(cb.recreated.is_empty());
  assert_eq!(cb.cleared_route_cache, 0);
  assert_eq!(
    h.counted(),
    BTreeMap::from([("http.ingress.custom_response_invalid_uri".to_string(), 1)])
  );
}

#[test]
fn a_redirect_needs_the_request_s_headers_to_have_got_to_the_filter() {
  let mut h = redirecting(|p| p.redirect_action_specifier = uri("http://fallback.example.com/"));
  // A filter before this one answered the request.
  let mut cb = stream(REQUEST, &[(":status", "503")]);
  let mut filter = h.filter(&mut cb, true);
  filter.on_local_reply(
    &mut cb,
    503,
    "fault_filter_abort",
    b"fault filter abort",
    false,
  );
  assert_eq!(h.encode(&mut filter, &mut cb), HeadersStatus::Continue);
  assert_eq!(shown(cb.request_headers.as_ref()), pairs(REQUEST));
  assert!(cb.recreated.is_empty());
  // A local reply to a request that did get here is redirected as any response is.
  let mut cb = stream(REQUEST, &[(":status", "503")]);
  let mut filter = h.filter(&mut cb, false);
  filter.on_local_reply(
    &mut cb,
    503,
    "no_healthy_upstream",
    b"no healthy upstream",
    false,
  );
  assert_eq!(h.encode(&mut filter, &mut cb), HeadersStatus::StopIteration);
  assert_eq!(cb.recreated, [None]);
}

#[test]
fn a_level_s_redirect_policy_counts_without_the_connection_manager_s_prefix() {
  let (mut h, levels) = Harness::with_levels(&CustomResponse::default(), || {
    vec![level(vec![(
      status_is("503"),
      redirect(|p| p.redirect_action_specifier = uri("http://nowhere.example.com/")),
    )])]
  });
  let mut cb = stream(REQUEST, &[(":status", "503")]);
  cb.routes = levels;
  cb.no_route = true;
  assert_eq!(h.respond(&mut cb), HeadersStatus::Continue);
  assert_eq!(
    h.counted(),
    BTreeMap::from([("custom_response_redirect_no_route".to_string(), 1)])
  );
}

#[test]
fn redirect_policies_are_validated() {
  let invalid = |field: &str, reason: &str| {
    format!("Proto constraint validation failed (RedirectPolicyValidationError.{field}: {reason})")
  };
  assert_eq!(
    rejected(redirect(|_| {})),
    "Proto constraint validation failed (field: \"redirect_action_specifier\", reason: is \
     required)"
  );
  assert_eq!(
    rejected(redirect(|p| p.redirect_action_specifier = uri(""))),
    invalid("Uri", "value length must be at least 1 characters")
  );
  for bad in ["/relative", "not a uri", "http://"] {
    assert_eq!(
      rejected(redirect(|p| p.redirect_action_specifier = uri(bad))),
      format!("Invalid uri specified for redirection for custom response: {bad}")
    );
  }
  let valid =
    |p: &mut RedirectPolicyProto| p.redirect_action_specifier = uri("http://fallback.example.com/");
  for status in [199, 1000] {
    assert_eq!(
      rejected(redirect(|p| {
        valid(p);
        p.status_code = code(status);
      })),
      invalid("StatusCode", "value must be inside range [200, 999]")
    );
  }
  let many = vec![header("a", "b"); 1001];
  assert_eq!(
    rejected(redirect(|p| {
      valid(p);
      p.response_headers_to_add = many.clone();
    })),
    invalid(
      "ResponseHeadersToAdd",
      "value must contain no more than 1000 item(s)"
    )
  );
  assert_eq!(
    rejected(redirect(|p| {
      valid(p);
      p.request_headers_to_add = many.clone();
    })),
    invalid(
      "RequestHeadersToAdd",
      "value must contain no more than 1000 item(s)"
    )
  );
  // A redirect that is no route's has no matched path to rewrite, and no fragment.
  let with_path = |path: PathRewriteSpecifier| {
    rejected(redirect(|p| {
      p.redirect_action_specifier = redirect_action(|a| a.path_rewrite_specifier = Some(path));
    }))
  };
  assert_eq!(
    with_path(PathRewriteSpecifier::PrefixRewrite("/p".to_string())),
    "prefix_rewrite is not supported for Custom Response"
  );
  assert_eq!(
    with_path(PathRewriteSpecifier::RegexRewrite(
      RegexMatchAndSubstitute::default()
    )),
    "regex_rewrite is not supported for Custom Response"
  );
  assert_eq!(
    with_path(PathRewriteSpecifier::PathRedirect("/a#b".to_string())),
    "#fragment is not supported for custom response. Specified path_redirect is /a#b"
  );
  assert!(
    with_path(PathRewriteSpecifier::PathRewrite("%NOPE%".to_string()))
      .starts_with("Failed to create path_rewrite formatter: ")
  );
  // Envoy has no action that modifies the request's headers to configure.
  assert_eq!(
    rejected(redirect(|p| {
      valid(p);
      p.modify_request_headers_action = Some(with(|e: &mut CoreExtension| {
        e.name = "modify".to_string();
        e.typed_config = typed("", "type.googleapis.com/x.Y".to_string(), Vec::new()).typed_config;
      }));
    })),
    "Didn't find a registered implementation for 'modify' with type URL: 'x.Y'"
  );
}
