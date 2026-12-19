use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::filters::testing::FakeCallbacks;
use crate::scheduler::FilterEvents;
use envoy_types::pb::xds::core::v3::TypedExtensionConfig as XdsExtension;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_tree::{MatchMap, TreeType};
use envoy_types::pb::xds::r#type::matcher::v3::matcher::{
  on_match,
  MatcherTree,
  MatcherType,
  OnMatch,
};

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "comp",
  local_cluster: "",
};

type Log = Arc<Mutex<Vec<String>>>;

/// A filter that logs its hooks, and on the request's headers schedules the event 5, sends a
/// callout, and stops if it is to.
struct Probe {
  name: &'static str,
  log: Log,
  stop: bool,
  scheduler: Option<FilterScheduler>,
}

impl Probe {
  fn log(&self, what: String) {
    self
      .log
      .lock()
      .unwrap()
      .push(format!("{}:{what}", self.name));
  }
}

impl HttpFilter for Probe {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _end: bool) -> HeadersStatus {
    self.log("request_headers".into());
    self.scheduler = cb.new_scheduler();
    self.scheduler.as_ref().unwrap().commit(5);
    let id = cb.http_callout(HttpCallout::default()).unwrap();
    self.log(format!("callout {id}"));
    match self.stop {
      true => HeadersStatus::StopIteration,
      false => HeadersStatus::Continue,
    }
  }

  fn on_response_headers(&mut self, _cb: &mut dyn FilterCallbacks, _end: bool) -> HeadersStatus {
    self.log("response_headers".into());
    HeadersStatus::Continue
  }

  fn on_local_reply(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _code: u32,
    _details: &str,
    _body: &[u8],
    _reset_imminent: bool,
  ) -> crate::filter::LocalReplyStatus {
    self.log("local_reply".into());
    crate::filter::LocalReplyStatus::Continue
  }

  fn on_scheduled(&mut self, _cb: &mut dyn FilterCallbacks, event_id: u64) {
    self.log(format!("scheduled {event_id}"));
  }

  fn on_http_callout_done(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    _result: HttpCalloutResult,
  ) {
    self.log(format!("callout_done {callout_id}"));
  }

  fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {
    self.log("complete".into());
  }
}

struct ProbeFactory {
  name: &'static str,
  log: Log,
  stop: bool,
}

impl HttpFilterFactory for ProbeFactory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Probe {
      name: self.name,
      log: self.log.clone(),
      stop: self.stop,
      scheduler: None,
    })
  }
}

fn probe(log: &Log, name: &'static str, stop: bool) -> Box<dyn HttpFilterFactory> {
  Box::new(ProbeFactory {
    name,
    log: log.clone(),
    stop,
  })
}

fn execute(name: &str, delegates: Delegates) -> Action {
  Action::Execute(ExecuteAction {
    name: name.to_string(),
    sample: None,
    delegates,
  })
}

/// A matcher on the request header `x-delegate`, with an action for each key.
fn matcher(keys: &[&str]) -> Matcher {
  use envoy_types::pb::envoy::r#type::matcher::v3::HttpRequestHeaderMatchInput;
  let input = crate::with(|e: &mut XdsExtension| {
    e.name = "in".to_string();
    e.typed_config = Some(crate::pack(&crate::with(
      |h: &mut HttpRequestHeaderMatchInput| h.header_name = "x-delegate".to_string(),
    )));
  });
  let map = keys
    .iter()
    .map(|k| {
      let action = crate::with(|e: &mut XdsExtension| e.name = k.to_string());
      let on_match = crate::with(|o: &mut OnMatch| {
        o.on_match = Some(on_match::OnMatch::Action(action));
      });
      (k.to_string(), on_match)
    })
    .collect();
  crate::with(|m: &mut Matcher| {
    m.matcher_type = Some(MatcherType::MatcherTree(crate::with(
      |t: &mut MatcherTree| {
        t.input = Some(input);
        t.tree_type = Some(TreeType::ExactMatchMap(crate::with(|m: &mut MatchMap| {
          m.map = map;
        })));
      },
    )));
  })
}

/// A tree on `x-delegate` whose keys have the actions.
fn tree(actions: Vec<(&str, Action)>) -> Arc<Tree> {
  let keys: Vec<&str> = actions.iter().map(|(k, _)| *k).collect();
  let mut sorted = keys.clone();
  sorted.sort();
  // The tree adds the keys' actions in their order.
  let mut next = 0;
  let tree = MatchTree::with_actions(&matcher(&keys), Inputs::Response, &mut |a| {
    let i = keys.iter().position(|k| *k == a.name).unwrap();
    next += 1;
    Ok(vec![i])
  })
  .unwrap();
  assert_eq!(next, sorted.len());
  Arc::new(Tree {
    tree,
    actions: actions.into_iter().map(|(_, a)| a).collect(),
  })
}

fn filter(tree: Option<Arc<Tree>>, named: Vec<(&str, Vec<Box<dyn HttpFilterFactory>>)>) -> Filter {
  let config = Config {
    name: "comp".to_string(),
    named_filter_chains: named.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
    tree: tree.clone(),
    delegated: Counter::default(),
  };
  Filter {
    config: Arc::new(config),
    tree,
    resolved: false,
    evaluated: false,
    delegated: None,
  }
}

fn logged(log: &Log) -> Vec<String> {
  std::mem::take(&mut *log.lock().unwrap())
}

#[test]
fn a_chain_runs_in_order_and_each_filter_gets_its_own_events() {
  let log = Log::default();
  let chain = Delegates::Filters(vec![probe(&log, "a", false), probe(&log, "b", false)]);
  let mut f = filter(
    Some(tree(vec![("chain", execute("filter_chain", chain))])),
    vec![],
  );
  let events = Arc::new(FilterEvents::default());
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-delegate", "chain")]);
  cb.events = Some(events.clone());
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  assert_eq!(
    logged(&log),
    [
      "a:request_headers",
      "a:callout 1",
      "b:request_headers",
      "b:callout 2"
    ]
  );
  // Both scheduled the event 5, which comes back to each under an ID of its own.
  let ids: Vec<u64> = events.take().iter().map(|(_, _, id)| *id).collect();
  assert_eq!(ids.len(), 2);
  for id in ids.iter().rev() {
    f.on_scheduled(&mut cb, *id);
  }
  f.on_scheduled(&mut cb, ids[0]);
  assert_eq!(logged(&log), ["b:scheduled 5", "a:scheduled 5"]);
  let done = HttpCalloutResult::Reset;
  f.on_http_callout_done(&mut cb, 2, done.clone());
  f.on_http_callout_done(&mut cb, 1, done.clone());
  f.on_http_callout_done(&mut cb, 1, done);
  assert_eq!(logged(&log), ["b:callout_done 2", "a:callout_done 1"]);
  // The response goes through the chain from its end.
  cb.response_headers = Some(HeaderMap::new());
  f.on_response_headers(&mut cb, true);
  // A local reply is not for the delegated filters.
  f.on_local_reply(&mut cb, 503, "", b"", false);
  f.on_stream_complete(&mut cb);
  assert_eq!(
    logged(&log),
    [
      "b:response_headers",
      "a:response_headers",
      "a:complete",
      "b:complete"
    ]
  );
}

#[test]
fn a_filter_of_a_chain_that_stops_stops_the_chain() {
  let log = Log::default();
  let chain = Delegates::Filters(vec![probe(&log, "a", true), probe(&log, "b", false)]);
  let mut f = filter(
    Some(tree(vec![("chain", execute("filter_chain", chain))])),
    vec![],
  );
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-delegate", "chain")]);
  assert_eq!(
    f.on_request_headers(&mut cb, true),
    HeadersStatus::StopIteration
  );
  assert_eq!(logged(&log), ["a:request_headers", "a:callout 1"]);
}

#[test]
fn a_single_filter_gets_the_stream_as_it_is() {
  let log = Log::default();
  let one = Delegates::Filters(vec![probe(&log, "a", false)]);
  let mut f = filter(Some(tree(vec![("one", execute("probe", one))])), vec![]);
  let events = Arc::new(FilterEvents::default());
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-delegate", "one")]);
  cb.events = Some(events.clone());
  f.on_request_headers(&mut cb, true);
  assert_eq!(events.take()[..], [(0, 0, 5)]);
  f.on_scheduled(&mut cb, 5);
  f.on_http_callout_done(&mut cb, 1, HttpCalloutResult::Reset);
  assert_eq!(
    logged(&log),
    [
      "a:request_headers",
      "a:callout 1",
      "a:scheduled 5",
      "a:callout_done 1"
    ]
  );
  let Some(Object::Message { plain, json, .. }) = cb.filter_state.get(MATCHED_ACTIONS) else {
    panic!("no matched actions");
  };
  assert_eq!(plain, br#"{"comp":"probe"}"#);
  assert_eq!(json, br#"{"comp":"probe"}"#);
}

#[test]
fn the_matched_actions_of_several_filters_add_up() {
  let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
  set_matched_action(&mut cb, "z", "second");
  set_matched_action(&mut cb, "a", "first \"quoted\"");
  let Some(Object::Message { plain, .. }) = cb.filter_state.get(MATCHED_ACTIONS) else {
    panic!("no matched actions");
  };
  assert_eq!(
    String::from_utf8_lossy(plain),
    r#"{"a":"first \"quoted\"","z":"second"}"#
  );
}

#[test]
fn named_chains_and_actions_that_do_nothing() {
  let log = Log::default();
  for (value, expected) in [
    ("named", vec!["n:request_headers", "n:callout 1"]),
    ("missing", vec![]),
    ("skip", vec![]),
    ("other", vec![]),
  ] {
    let actions = vec![
      ("named", execute("named", Delegates::Named)),
      ("missing", execute("missing", Delegates::Named)),
      ("skip", Action::Skip),
    ];
    let named = vec![("named", vec![probe(&log, "n", false)])];
    let mut f = filter(Some(tree(actions)), named);
    let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-delegate", value)]);
    f.on_request_headers(&mut cb, true);
    assert_eq!(logged(&log), expected, "{value}");
    assert_eq!(
      cb.filter_state.get(MATCHED_ACTIONS).is_some(),
      value == "named"
    );
  }
}

#[test]
fn a_route_tree_takes_the_place_of_the_filters_and_an_outer_action_needs_no_tree() {
  let log = Log::default();
  let route = tree(vec![(
    "x",
    execute(
      "route",
      Delegates::Filters(vec![probe(&log, "route", false)]),
    ),
  )]);
  let own = tree(vec![(
    "x",
    execute("own", Delegates::Filters(vec![probe(&log, "own", false)])),
  )]);
  let mut f = filter(Some(own.clone()), vec![]);
  let mut cb = FakeCallbacks::with_request(&[(":path", "/"), ("x-delegate", "x")]);
  cb.route = Some(Arc::new(RouteTree(route)));
  f.on_request_headers(&mut cb, true);
  assert_eq!(logged(&log), ["route:request_headers", "route:callout 1"]);

  // With a tree of its own, the action of an `ExtensionWithMatcher` is not taken.
  let outer = execute(
    "outer",
    Delegates::Filters(vec![probe(&log, "outer", false)]),
  );
  let mut f = filter(Some(own), vec![]);
  let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
  f.on_match_action(&mut cb, &outer);
  f.on_request_headers(&mut cb, true);
  assert!(logged(&log).is_empty());
  let mut f = filter(None, vec![]);
  f.on_match_action(&mut cb, &outer);
  f.on_request_headers(&mut cb, true);
  assert_eq!(logged(&log), ["outer:request_headers", "outer:callout 1"]);
}

#[test]
fn a_tree_on_the_response_matches_once_the_response_is_there() {
  use envoy_types::pb::envoy::r#type::matcher::v3::HttpResponseHeaderMatchInput;
  let log = Log::default();
  let mut m = matcher(&["x"]);
  if let Some(MatcherType::MatcherTree(t)) = &mut m.matcher_type {
    let input = t.input.as_mut().unwrap();
    input.typed_config = Some(crate::pack(&crate::with(
      |h: &mut HttpResponseHeaderMatchInput| h.header_name = "x-delegate".to_string(),
    )));
  }
  let tree = MatchTree::with_actions(&m, Inputs::Response, &mut |_| Ok(vec![0])).unwrap();
  let tree = Arc::new(Tree {
    tree,
    actions: vec![execute(
      "p",
      Delegates::Filters(vec![probe(&log, "p", false)]),
    )],
  });
  let mut f = filter(Some(tree), vec![]);
  let mut cb = FakeCallbacks::with_request(&[(":path", "/")]);
  f.on_request_headers(&mut cb, true);
  assert!(logged(&log).is_empty());
  let mut response = HeaderMap::new();
  response.add(b"x-delegate", b"x");
  cb.response_headers = Some(response);
  f.on_response_headers(&mut cb, true);
  assert_eq!(logged(&log), ["p:response_headers"]);
}

#[test]
fn bad_configurations_are_rejected() {
  use envoy_types::pb::envoy::config::core::v3::RuntimeFractionalPercent;
  let error = |c: proto::Composite| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  // A composite filter whose tree has the action `e` for any request.
  let with_action = |e: proto::ExecuteFilterAction| {
    let action = crate::with(|x: &mut XdsExtension| {
      x.name = "act".to_string();
      x.typed_config = Some(crate::pack(&e));
    });
    crate::with(|c: &mut proto::Composite| {
      c.matcher = Some(crate::with(|m: &mut Matcher| {
        m.on_no_match = Some(Box::new(crate::with(|o: &mut OnMatch| {
          o.on_match = Some(on_match::OnMatch::Action(action));
        })));
      }));
    })
  };
  let extension = |name: &str, any: Option<envoy_types::pb::google::protobuf::Any>| {
    crate::with(|t: &mut TypedExtensionConfig| {
      t.name = name.to_string();
      t.typed_config = any;
    })
  };
  let empty = Some(crate::with(
    |a: &mut envoy_types::pb::google::protobuf::Any| {
      a.type_url = "type.googleapis.com/google.protobuf.Empty".to_string();
    },
  ));
  let typed = |c: TypedExtensionConfig| {
    with_action(crate::with(|e: &mut proto::ExecuteFilterAction| {
      e.typed_config = Some(c)
    }))
  };
  let action = "Proto constraint validation failed (ExecuteFilterActionValidationError.";
  let cases = vec![
    (
      typed(extension("buf", None)),
      format!(
        "{action}TypedConfig: embedded message failed validation | caused by \
         TypedExtensionConfigValidationError.TypedConfig: value is required)"
      ),
    ),
    (
      typed(extension("", empty.clone())),
      format!(
        "{action}TypedConfig: embedded message failed validation | caused by \
         TypedExtensionConfigValidationError.Name: value length must be at least 1 characters)"
      ),
    ),
    (
      with_action(crate::with(|_: &mut proto::ExecuteFilterAction| {})),
      "Didn't find a registered implementation for '' with type URL: ''".to_string(),
    ),
    (
      typed(extension("u", empty.clone())),
      "Didn't find a registered implementation for 'u' with type URL: 'google.protobuf.Empty'"
        .to_string(),
    ),
    (
      with_action(crate::with(|e: &mut proto::ExecuteFilterAction| {
        e.dynamic_config = Some(crate::with(|_: &mut proto::DynamicConfig| {}));
      })),
      format!(
        "{action}DynamicConfig: embedded message failed validation | caused by \
         DynamicConfigValidationError.Name: value length must be at least 1 characters)"
      ),
    ),
    (
      with_action(crate::with(|e: &mut proto::ExecuteFilterAction| {
        e.dynamic_config = Some(crate::with(|d: &mut proto::DynamicConfig| {
          d.name = "d".to_string()
        }));
      })),
      "ExecuteFilterAction dynamic_config is not supported yet".to_string(),
    ),
    (
      with_action(crate::with(|e: &mut proto::ExecuteFilterAction| {
        e.filter_chain = Some(crate::with(|_: &mut proto::FilterChainConfiguration| {}));
      })),
      "filter_chain must contain at least one filter.".to_string(),
    ),
    (
      with_action(crate::with(|e: &mut proto::ExecuteFilterAction| {
        e.filter_chain = Some(crate::with(|f: &mut proto::FilterChainConfiguration| {
          f.typed_config = vec![extension("x", None)];
        }));
      })),
      format!(
        "{action}FilterChain: embedded message failed validation | caused by \
         FilterChainConfigurationValidationError.TypedConfig[0]: embedded message failed \
         validation | caused by TypedExtensionConfigValidationError.TypedConfig: value is \
         required)"
      ),
    ),
    (
      with_action(crate::with(|e: &mut proto::ExecuteFilterAction| {
        e.filter_chain_name = "c".to_string();
        e.sample_percent = Some(crate::with(|_: &mut RuntimeFractionalPercent| {}));
      })),
      format!(
        "{action}SamplePercent: embedded message failed validation | caused by \
         RuntimeFractionalPercentValidationError.DefaultValue: value is required)"
      ),
    ),
    (
      crate::with(|c: &mut proto::Composite| {
        c.named_filter_chains.insert(
          "c".to_string(),
          crate::with(|_: &mut proto::FilterChainConfiguration| {}),
        );
      }),
      "Named filter chain 'c' must contain at least one filter.".to_string(),
    ),
    (
      crate::with(|c: &mut proto::Composite| {
        c.named_filter_chains.insert(
          "c".to_string(),
          crate::with(|f: &mut proto::FilterChainConfiguration| {
            f.typed_config = vec![extension("u", empty.clone())];
          }),
        );
      }),
      "Didn't find a registered implementation for 'u' with type URL: 'google.protobuf.Empty'"
        .to_string(),
    ),
  ];
  for (c, expected) in cases {
    assert_eq!(error(c), expected);
  }
  let route = new_route_config(&proto::CompositePerRoute::default().encode_to_vec());
  assert_eq!(
    route.err().unwrap(),
    "Proto constraint validation failed (CompositePerRouteValidationError.Matcher: value is \
     required)"
  );
}
