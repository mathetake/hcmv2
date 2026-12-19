use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::filters::testing::FakeCallbacks;
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::filters::common::matcher::action::v3::SkipFilter;
use envoy_types::pb::envoy::extensions::filters::http::buffer::v3::Buffer;
use envoy_types::pb::envoy::extensions::filters::http::composite::v3::ExecuteFilterAction;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  HttpRequestHeaderMatchInput,
  HttpResponseHeaderMatchInput,
};
use envoy_types::pb::google::protobuf::{Any, UInt32Value};
use envoy_types::pb::xds::core::v3::TypedExtensionConfig as XdsExtension;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_tree::{MatchMap, TreeType};
use envoy_types::pb::xds::r#type::matcher::v3::matcher::{
  on_match,
  MatcherTree,
  MatcherType,
  OnMatch,
};
use envoy_types::pb::xds::r#type::matcher::v3::Matcher;
use std::sync::Mutex;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "wrapper",
  local_cluster: "",
};

type Log = Arc<Mutex<Vec<&'static str>>>;

/// A filter that logs its hooks.
struct Probe(Log);

impl Probe {
  fn log(&self, what: &'static str) {
    self.0.lock().unwrap().push(what);
  }
}

impl HttpFilter for Probe {
  fn on_request_headers(&mut self, _cb: &mut dyn FilterCallbacks, _end: bool) -> HeadersStatus {
    self.log("request_headers");
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, _cb: &mut dyn FilterCallbacks, _end: bool) -> DataStatus {
    self.log("request_body");
    DataStatus::Continue
  }

  fn on_response_headers(&mut self, _cb: &mut dyn FilterCallbacks, _end: bool) -> HeadersStatus {
    self.log("response_headers");
    HeadersStatus::Continue
  }

  fn on_response_trailers(&mut self, _cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.log("response_trailers");
    TrailersStatus::Continue
  }

  fn on_local_reply(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _code: u32,
    _details: &str,
    _body: &[u8],
    _reset_imminent: bool,
  ) -> LocalReplyStatus {
    self.log("local_reply");
    LocalReplyStatus::Continue
  }

  fn on_match_action(&mut self, _cb: &mut dyn FilterCallbacks, action: &Action) {
    self.log(match action {
      Action::Skip => "skip",
      Action::Execute(_) => "execute",
    });
  }

  fn on_scheduled(&mut self, _cb: &mut dyn FilterCallbacks, _event_id: u64) {
    self.log("scheduled");
  }

  fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {
    self.log("complete");
  }
}

fn extension(name: &str, any: Any) -> XdsExtension {
  crate::with(|e: &mut XdsExtension| {
    e.name = name.to_string();
    e.typed_config = Some(any);
  })
}

/// A matcher on the header `x-skip` of the request, or of the response, whose value `yes` skips
/// the filter and `run` hands it an action that runs a buffer filter.
fn matcher(response: bool) -> Matcher {
  let input = match response {
    false => crate::pack(&crate::with(|h: &mut HttpRequestHeaderMatchInput| {
      h.header_name = "x-skip".to_string()
    })),
    true => crate::pack(&crate::with(|h: &mut HttpResponseHeaderMatchInput| {
      h.header_name = "x-skip".to_string()
    })),
  };
  let skip = crate::pack(&SkipFilter::default());
  let buffer = crate::with(|t: &mut TypedExtensionConfig| {
    t.name = "buffer".to_string();
    t.typed_config = Some(crate::pack(&crate::with(|b: &mut Buffer| {
      b.max_request_bytes = Some(crate::with(|v: &mut UInt32Value| v.value = 10));
    })));
  });
  let run = crate::pack(&crate::with(|e: &mut ExecuteFilterAction| {
    e.typed_config = Some(buffer)
  }));
  let on = |action: XdsExtension| {
    crate::with(|o: &mut OnMatch| o.on_match = Some(on_match::OnMatch::Action(action)))
  };
  crate::with(|m: &mut Matcher| {
    m.matcher_type = Some(MatcherType::MatcherTree(crate::with(
      |t: &mut MatcherTree| {
        t.input = Some(extension("in", input));
        t.tree_type = Some(TreeType::ExactMatchMap(crate::with(|m: &mut MatchMap| {
          m.map = [
            ("yes".to_string(), on(extension("skip", skip))),
            ("run".to_string(), on(extension("run", run))),
          ]
          .into();
        })));
      },
    )));
  })
}

fn filter(log: &Log, tree: Option<Matcher>) -> Filter {
  let tree = tree.map(|m| Arc::new(Tree::new(&CTX, &m).unwrap()));
  Filter {
    inner: Box::new(Probe(log.clone())),
    tree,
    evaluated: false,
    skip: false,
  }
}

fn logged(log: &Log) -> Vec<&'static str> {
  std::mem::take(&mut *log.lock().unwrap())
}

/// Runs a stream with the request headers `request` and response headers `response` through
/// `f`.
fn run(f: &mut Filter, request: &[(&str, &str)], response: &[(&str, &str)]) {
  let mut cb = FakeCallbacks::with_request(request);
  f.on_request_headers(&mut cb, false);
  f.on_request_body(&mut cb, true);
  let mut h = HeaderMap::new();
  for (k, v) in response {
    h.add(k.as_bytes(), v.as_bytes());
  }
  cb.response_headers = Some(h);
  f.on_response_headers(&mut cb, false);
  cb.response_trailers = Some(HeaderMap::new());
  f.on_response_trailers(&mut cb);
  f.on_local_reply(&mut cb, 503, "", b"", false);
  f.on_scheduled(&mut cb, 1);
  f.on_stream_complete(&mut cb);
}

#[test]
fn a_skipped_filter_gets_only_local_replies_and_its_own_events() {
  let log = Log::default();
  let mut f = filter(&log, Some(matcher(false)));
  run(&mut f, &[(":path", "/"), ("x-skip", "yes")], &[]);
  assert_eq!(logged(&log), ["local_reply", "scheduled", "complete"]);
  // A request the tree has no action for gets the filter.
  let mut f = filter(&log, Some(matcher(false)));
  run(&mut f, &[(":path", "/")], &[]);
  assert_eq!(
    logged(&log),
    [
      "request_headers",
      "request_body",
      "response_headers",
      "response_trailers",
      "local_reply",
      "scheduled",
      "complete"
    ]
  );
}

#[test]
fn a_tree_on_the_response_decides_once_the_response_is_there() {
  let log = Log::default();
  let mut f = filter(&log, Some(matcher(true)));
  run(&mut f, &[(":path", "/")], &[("x-skip", "yes")]);
  assert_eq!(
    logged(&log),
    [
      "request_headers",
      "request_body",
      "local_reply",
      "scheduled",
      "complete"
    ]
  );
}

#[test]
fn a_filter_without_a_tree_is_skipped_unless_the_route_has_one() {
  let log = Log::default();
  let mut f = filter(&log, None);
  run(&mut f, &[(":path", "/")], &[]);
  assert_eq!(logged(&log), ["local_reply", "scheduled", "complete"]);
  let mut f = filter(&log, None);
  let route = new_route_config(
    &crate::with(|c: &mut proto::ExtensionWithMatcherPerRoute| {
      c.xds_matcher = Some(matcher(false))
    })
    .encode_to_vec(),
  )
  .unwrap();
  let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
  cb.route = Some(route);
  f.on_request_headers(&mut cb, true);
  assert_eq!(logged(&log), ["request_headers"]);
}

#[test]
fn any_other_action_goes_to_the_filter() {
  let log = Log::default();
  let mut f = filter(&log, Some(matcher(false)));
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-skip", "run")]);
  f.on_request_headers(&mut cb, true);
  assert_eq!(logged(&log), ["execute", "request_headers"]);
}

#[test]
fn bad_configurations_are_rejected() {
  let error = |c: proto::ExtensionWithMatcher| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  let inner = |any: Option<Any>| {
    Some(crate::with(|t: &mut TypedExtensionConfig| {
      t.name = "inner".to_string();
      t.typed_config = any;
    }))
  };
  let cases = [
    (
      crate::with(|_: &mut proto::ExtensionWithMatcher| {}),
      "Proto constraint validation failed (ExtensionWithMatcherValidationError.ExtensionConfig: \
       value is required)",
    ),
    (
      crate::with(|c: &mut proto::ExtensionWithMatcher| c.extension_config = inner(None)),
      "Proto constraint validation failed (ExtensionWithMatcherValidationError.ExtensionConfig: \
       embedded message failed validation | caused by \
       TypedExtensionConfigValidationError.TypedConfig: value is required)",
    ),
    (
      crate::with(|c: &mut proto::ExtensionWithMatcher| {
        c.extension_config = inner(Some(crate::with(|a: &mut Any| {
          a.type_url = "type.googleapis.com/google.protobuf.Empty".to_string()
        })))
      }),
      "Didn't find a registered implementation for 'inner' with type URL: 'google.protobuf.Empty'",
    ),
    (
      crate::with(|c: &mut proto::ExtensionWithMatcher| {
        c.extension_config = inner(Some(crate::pack(&Buffer::default())))
      }),
      "Proto constraint validation failed (BufferValidationError.MaxRequestBytes: value is \
       required and must not be nil.)",
    ),
    (
      crate::with(|c: &mut proto::ExtensionWithMatcher| {
        c.extension_config = inner(Some(crate::pack(&Buffer::default())));
        crate::deprecated::testing::extension_with_matcher_matcher(c);
      }),
      "envoy.extensions.common.matching.v3.ExtensionWithMatcher.matcher is deprecated and HCM v2 \
       does not support it",
    ),
  ];
  for (c, expected) in cases {
    assert_eq!(error(c), expected);
  }
}
