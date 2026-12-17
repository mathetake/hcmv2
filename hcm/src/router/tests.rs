use super::*;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier as DataSpecifier;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::substitution_format_string::Format as FormatCase;
use envoy_types::pb::envoy::config::core::v3::{
  DataSource,
  HeaderValue,
  HeaderValueOption,
  RuntimeFractionalPercent,
  SubstitutionFormatString,
};
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::config::route::v3::weighted_cluster::ClusterWeight;
use envoy_types::pb::envoy::config::route::v3::{
  query_parameter_matcher,
  retry_policy,
  DirectResponseAction,
  HeaderMatcher as HeaderMatcherProto,
  HedgePolicy,
  QueryParameterMatcher as QueryParameterMatcherProto,
  RetryPolicy,
  RouteMatch,
  VirtualCluster,
  WeightedCluster as WeightedClusterProto,
};
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  RegexMatcher,
  StringMatcher as StringMatcherProto,
};
use envoy_types::pb::envoy::r#type::v3::{FractionalPercent, Int64Range};
use envoy_types::pb::google::protobuf::{BoolValue, Duration, UInt32Value, UInt64Value};
use matcher::StringMatcher;

fn prefix(p: &str) -> PathSpecifier {
  PathSpecifier::Prefix(p.to_string())
}

fn to(cluster: &str) -> Action {
  Action::Route(with(|a: &mut RouteAction| {
    a.cluster_specifier = Some(ClusterSpecifier::Cluster(cluster.to_string()));
  }))
}

fn forward(f: impl FnOnce(&mut RouteAction)) -> Action {
  Action::Route(with(|a: &mut RouteAction| {
    a.cluster_specifier = Some(ClusterSpecifier::Cluster("c".to_string()));
    f(a);
  }))
}

fn route(path: PathSpecifier, action: Action) -> RouteProto {
  route_with(path, action, |_| {})
}

fn route_with(path: PathSpecifier, action: Action, m: impl FnOnce(&mut RouteMatch)) -> RouteProto {
  with(|r: &mut RouteProto| {
    r.r#match = Some(with(|rm: &mut RouteMatch| {
      rm.path_specifier = Some(path);
      m(rm);
    }));
    r.action = Some(action);
  })
}

fn vhost(name: &str, domains: &[&str], routes: Vec<RouteProto>) -> VirtualHostProto {
  with(|v: &mut VirtualHostProto| {
    v.name = name.to_string();
    v.domains = domains.iter().map(|d| d.to_string()).collect();
    v.routes = routes;
  })
}

fn config(vhosts: Vec<VirtualHostProto>) -> RouteConfiguration {
  with(|rc: &mut RouteConfiguration| rc.virtual_hosts = vhosts)
}

fn table(vhosts: Vec<VirtualHostProto>) -> RouteTable {
  RouteTable::new(&config(vhosts)).unwrap()
}

fn one_route(r: RouteProto) -> RouteTable {
  table(vec![vhost("vh", &["*"], vec![r])])
}

fn req(authority: &str, path: &str) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.add(b":authority", authority.as_bytes());
  h.add(b":path", path.as_bytes());
  h.add(b":method", b"GET");
  h.add(b":scheme", b"http");
  h.add(b"x-forwarded-proto", b"http");
  h
}

fn header(key: &str, value: &str, action: HeaderAppendAction) -> HeaderValueOption {
  with(|o: &mut HeaderValueOption| {
    o.header = Some(with(|h: &mut HeaderValue| {
      h.key = key.to_string();
      h.value = value.to_string();
    }));
    o.append_action = action as i32;
  })
}

fn add(key: &str, value: &str) -> HeaderValueOption {
  header(key, value, HeaderAppendAction::AppendIfExistsOrAdd)
}

fn ms(millis: i64) -> Option<Duration> {
  Some(with(|d: &mut Duration| {
    d.seconds = millis / 1000;
    d.nanos = (millis % 1000 * 1_000_000) as i32;
  }))
}

fn vhost_of(t: &RouteTable, authority: &str) -> Option<usize> {
  t.route(&req(authority, "/"), 0).map(|s| s.vhost)
}

impl PartialEq for Decision {
  fn eq(&self, other: &Self) -> bool {
    format!("{self:?}") == format!("{other:?}")
  }
}

fn decide(t: &RouteTable, h: &mut HeaderMap) -> Decision {
  decide_with(t, h, &RouterSettings::default())
}

fn decide_with(t: &RouteTable, h: &mut HeaderMap, settings: &RouterSettings) -> Decision {
  decide_in_virtual_cluster(t, h, settings).0
}

fn decide_in_virtual_cluster(
  t: &RouteTable,
  h: &mut HeaderMap,
  settings: &RouterSettings,
) -> (Decision, Option<String>) {
  let selected = t.route(h, 0);
  let mut virtual_cluster = None;
  let decision = t.decide(
    selected.as_ref(),
    h,
    settings,
    StreamInfo::default(),
    &mut virtual_cluster,
  );
  (decision, virtual_cluster)
}

fn reply_headers(d: &Decision) -> Vec<(String, String)> {
  match d {
    Decision::Reply { headers, .. } => headers
      .iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect(),
    Decision::Forward { .. } => panic!("forwarded: {d:?}"),
  }
}

fn location(t: &RouteTable, h: &mut HeaderMap) -> String {
  reply_headers(&decide(t, h))
    .into_iter()
    .find(|(k, _)| k == "location")
    .map(|(_, v)| v)
    .unwrap_or_default()
}

fn get(h: &HeaderMap, name: &str) -> Option<String> {
  h.get(name.as_bytes())
    .map(|v| String::from_utf8_lossy(v).into_owned())
}

#[test]
fn virtual_host_precedence() {
  let t = table(vec![
    vhost(
      "exact",
      &["foo.example.com"],
      vec![route(prefix("/"), to("c"))],
    ),
    vhost(
      "short_suffix",
      &["*.com"],
      vec![route(prefix("/"), to("c"))],
    ),
    vhost(
      "long_suffix",
      &["*.example.com"],
      vec![route(prefix("/"), to("c"))],
    ),
    vhost(
      "prefix",
      &["foo.*", "foo.example.*"],
      vec![route(prefix("/"), to("c"))],
    ),
    vhost("default", &["*"], vec![route(prefix("/"), to("c"))]),
  ]);
  assert_eq!(vhost_of(&t, "FOO.example.com"), Some(0));
  assert_eq!(vhost_of(&t, "bar.example.com"), Some(2));
  assert_eq!(vhost_of(&t, "bar.com"), Some(1));
  // A matching suffix wins over a longer matching prefix.
  assert_eq!(vhost_of(&t, "foo.example.org"), Some(3));
  assert_eq!(vhost_of(&t, "foo.example.com:80"), Some(3));
  // A wildcard must match at least one character.
  assert_eq!(vhost_of(&t, "example.com"), Some(1));
  assert_eq!(vhost_of(&t, ".com"), Some(4));
  assert_eq!(vhost_of(&t, "foo."), Some(4));
  assert_eq!(vhost_of(&t, "other.org"), Some(4));
  assert!(t.route(&req("", "/"), 0).is_some());
}

#[test]
fn virtual_host_without_default() {
  let t = table(vec![vhost(
    "a",
    &["a.com"],
    vec![route(prefix("/"), to("c"))],
  )]);
  assert_eq!(vhost_of(&t, "a.com"), Some(0));
  assert_eq!(vhost_of(&t, "b.com"), None);
  // Ports are part of the authority unless ignored.
  assert_eq!(vhost_of(&t, "a.com:8080"), None);
  let mut rc = config(vec![vhost(
    "a",
    &["a.com", "[::1]"],
    vec![route(prefix("/"), to("c"))],
  )]);
  rc.ignore_port_in_host_matching = true;
  let t = RouteTable::new(&rc).unwrap();
  assert_eq!(vhost_of(&t, "a.com:8080"), Some(0));
  assert_eq!(vhost_of(&t, "A.Com:8080"), Some(0));
  assert_eq!(vhost_of(&t, "a.com:"), Some(0));
  assert_eq!(vhost_of(&t, "[::1]:443"), Some(0));
  assert_eq!(vhost_of(&t, "[::1]"), Some(0));
}

#[test]
fn only_default_vhost_ignores_the_authority() {
  let t = one_route(route(prefix("/"), to("c")));
  let mut h = req("x", "/");
  h.remove(b":authority");
  assert!(t.route(&h, 0).is_some());
}

#[test]
fn domain_errors() {
  let err = |vhosts| RouteTable::new(&config(vhosts)).err().unwrap();
  assert!(err(vec![
    vhost("a", &["x.com"], vec![]),
    vhost("b", &["X.com"], vec![]),
  ])
  .contains("Duplicate entry of domain x.com"));
  assert!(err(vec![vhost("a", &["*", "*"], vec![])]).contains("single wildcard"));
  assert!(err(vec![vhost("a", &["*.a", "*.a"], vec![])]).contains("Duplicate"));
  assert!(err(vec![vhost("a", &["a.*", "a.*"], vec![])]).contains("Duplicate"));
  let mut rc = config(vec![]);
  rc.vhds = Some(Default::default());
  assert!(RouteTable::new(&rc).err().unwrap().contains("vhds"));
}

#[test]
fn missing_forwarded_proto_means_no_route() {
  let t = one_route(route(prefix("/"), to("c")));
  let mut h = req("a", "/");
  h.set(b"x-forwarded-proto", b"");
  assert!(t.route(&h, 0).is_none());
  h.remove(b"x-forwarded-proto");
  assert!(t.route(&h, 0).is_none());
}

#[test]
fn path_matchers() {
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![
      route(PathSpecifier::Path("/exact".to_string()), to("exact")),
      route(
        PathSpecifier::SafeRegex(with(|r: &mut RegexMatcher| {
          r.regex = "/re/[0-9]+".to_string()
        })),
        to("regex"),
      ),
      route(
        PathSpecifier::PathSeparatedPrefix("/sep".to_string()),
        to("sep"),
      ),
      route_with(prefix("/Case"), to("caseless"), |m| {
        m.case_sensitive = Some(with(|v: &mut BoolValue| v.value = false));
      }),
      route(prefix("/p"), to("prefix")),
    ],
  )]);
  let cluster = |path: &str| {
    t.route(&req("a", path), 0)
      .and_then(|s| s.cluster().map(str::to_string))
  };
  assert_eq!(cluster("/exact").as_deref(), Some("exact"));
  assert_eq!(cluster("/exact?x=1").as_deref(), Some("exact"));
  assert_eq!(cluster("/exact#f").as_deref(), Some("exact"));
  assert_eq!(cluster("/EXACT"), None);
  assert_eq!(cluster("/exact/"), None);
  assert_eq!(cluster("/re/12").as_deref(), Some("regex"));
  assert_eq!(cluster("/re/12?q").as_deref(), Some("regex"));
  assert_eq!(
    cluster("/re/12a"),
    None,
    "the regex must match the whole path"
  );
  assert_eq!(cluster("/sep").as_deref(), Some("sep"));
  assert_eq!(cluster("/sep/x").as_deref(), Some("sep"));
  assert_eq!(cluster("/sepx"), None);
  assert_eq!(cluster("/case/X").as_deref(), Some("caseless"));
  assert_eq!(cluster("/case/x").as_deref(), Some("caseless"));
  assert_eq!(cluster("/CASE").as_deref(), Some("caseless"));
  assert_eq!(cluster("/pq").as_deref(), Some("prefix"));
  // A prefix is matched against the path without its query.
  assert_eq!(cluster("/x?/p"), None);
}

#[test]
fn only_connect_matchers_match_requests_without_a_path() {
  let connect = |m: &str| {
    let mut h = HeaderMap::new();
    h.add(b":authority", b"a:443");
    h.add(b":method", m.as_bytes());
    h.add(b"x-forwarded-proto", b"http");
    h
  };
  let cluster =
    |t: &RouteTable, h: &HeaderMap| t.route(h, 0).and_then(|s| s.cluster().map(str::to_string));
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![
      route(
        PathSpecifier::ConnectMatcher(Default::default()),
        to("connect"),
      ),
      route(prefix("/"), to("slash")),
    ],
  )]);
  assert_eq!(cluster(&t, &connect("CONNECT")).as_deref(), Some("connect"));
  assert_eq!(cluster(&t, &req("a", "/")).as_deref(), Some("slash"));
  let mut udp = req("a", "/");
  udp.add(b"upgrade", b"CONNECT-UDP");
  assert_eq!(cluster(&t, &udp).as_deref(), Some("connect"));
  assert_eq!(cluster(&t, &connect("GET")), None);

  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![route(prefix("/"), to("slash"))],
  )]);
  assert_eq!(cluster(&t, &connect("CONNECT")), None);
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![route(prefix(""), to("any"))],
  )]);
  assert_eq!(cluster(&t, &connect("CONNECT")), None);
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![route(
      PathSpecifier::SafeRegex(with(|r: &mut RegexMatcher| r.regex = ".*".to_string())),
      to("regex"),
    )],
  )]);
  assert_eq!(cluster(&t, &connect("CONNECT")), None);
  let mut with_path = connect("CONNECT");
  with_path.add(b":path", b"/x");
  assert_eq!(cluster(&t, &with_path).as_deref(), Some("regex"));
}

#[test]
fn path_parameters_can_be_ignored() {
  let mut rc = config(vec![vhost(
    "vh",
    &["*"],
    vec![route(PathSpecifier::Path("/a/b".to_string()), to("c"))],
  )]);
  let t = RouteTable::new(&rc).unwrap();
  assert!(t.route(&req("h", "/a;x=1/b;y"), 0).is_none());
  rc.ignore_path_parameters_in_path_matching = true;
  let t = RouteTable::new(&rc).unwrap();
  assert!(t.route(&req("h", "/a;x=1/b;y?q;z"), 0).is_some());
  assert_eq!(remove_path_parameters("/a;b/c;d;e/"), "/a/c/");
  assert!(matches!(
    remove_path_parameters("/a/c"),
    std::borrow::Cow::Borrowed("/a/c")
  ));
  assert_eq!(remove_path_parameters(";"), "");
  let legacy = [(
    "envoy.reloadable_features.strip_path_parameters_per_segment",
    crate::runtime::tests::Value::Bool(false),
  )];
  crate::runtime::tests::with_values(&legacy, || {
    assert_eq!(remove_path_parameters("/a;b/c;d;e/"), "/a");
    assert_eq!(remove_path_parameters("/a/c"), "/a/c");
    assert!(t.route(&req("h", "/a/b;y"), 0).is_some());
    assert!(t.route(&req("h", "/a;x=1/b"), 0).is_none());
  });
}

#[test]
fn route_config_errors() {
  let err = |r: RouteProto| {
    RouteTable::new(&config(vec![vhost("vh", &["*"], vec![r])]))
      .err()
      .unwrap()
  };
  assert!(err(route(
    PathSpecifier::PathSeparatedPrefix("/a/".to_string()),
    to("c")
  ))
  .contains("path_separated_prefix '/a/' is invalid"));
  assert!(err(route(
    PathSpecifier::PathSeparatedPrefix("/a?b".to_string()),
    to("c")
  ))
  .contains("is invalid"));
  assert!(err(route(
    PathSpecifier::SafeRegex(with(|r: &mut RegexMatcher| r.regex = "(".to_string())),
    to("c")
  ))
  .contains("invalid regex"));
  assert!(err(with(|r: &mut RouteProto| r.action = Some(to("c")))).contains("match is required"));
  assert!(err(with(|r: &mut RouteProto| {
    r.r#match = Some(with(|m: &mut RouteMatch| {
      m.path_specifier = Some(prefix("/"))
    }));
  }))
  .contains("route has no action"));
  assert!(err(route(
    prefix("/"),
    forward(|a| {
      a.prefix_rewrite = "/x".to_string();
      a.regex_rewrite = Some(with(|r: &mut RegexMatchAndSubstitute| {
        r.pattern = Some(with(|p: &mut RegexMatcher| p.regex = "a".to_string()));
      }));
    })
  ))
  .contains("Specify only one of prefix_rewrite, regex_rewrite"));
  let weighted = |name: &str, header: &str| {
    forward(|a| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = vec![with(|c: &mut ClusterWeight| {
            c.name = name.to_string();
            c.cluster_header = header.to_string();
            c.weight = Some(with(|v: &mut UInt32Value| v.value = 1));
          })];
        },
      )));
    })
  };
  assert!(
    err(route(prefix("/"), weighted("", ""))).contains("At least one of name or cluster_header")
  );
  assert!(
    err(route(prefix("/"), weighted("c", "x-c"))).contains("Only one of name or cluster_header")
  );
  assert!(err(route(
    PathSpecifier::SafeRegex(with(|r: &mut RegexMatcher| r.regex = "/.*".to_string())),
    forward(|a| a.prefix_rewrite = "/x".to_string())
  ))
  .contains("prefix_rewrite is not supported with safe_regex"));
  assert!(err(route(
    prefix("/"),
    Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 99))
  ))
  .contains("status 99 is invalid"));
  let mut bad_header = route(prefix("/"), to("c"));
  bad_header.request_headers_to_add = vec![add(":path", "/x")];
  assert!(err(bad_header).contains(":-prefixed or host headers may not be modified"));
  assert!(err(route(
    prefix("/"),
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = vec![with(|c: &mut ClusterWeight| c.name = "a".to_string())];
        },
      )));
    }))
  ))
  .contains("sum of weights"));
  assert!(
    err(route(prefix("/"), Action::Route(RouteAction::default()))).contains("no cluster specifier")
  );
}

#[test]
fn runtime_fraction_and_grpc() {
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![
      route_with(prefix("/"), to("grpc"), |m| {
        m.grpc = Some(Default::default())
      }),
      route_with(prefix("/"), to("tenth"), |m| {
        m.runtime_fraction = Some(with(|f: &mut RuntimeFractionalPercent| {
          f.default_value = Some(with(|p: &mut FractionalPercent| p.numerator = 10));
          f.runtime_key = "routing.tenth".to_string();
        }));
      }),
      route(prefix("/"), to("rest")),
    ],
  )]);
  let cluster = |h: &HeaderMap, random| {
    t.route(h, random)
      .and_then(|s| s.cluster().map(str::to_string))
      .unwrap()
  };
  let plain = req("a", "/");
  assert_eq!(cluster(&plain, 9), "tenth");
  assert_eq!(cluster(&plain, 109), "tenth");
  assert_eq!(cluster(&plain, 10), "rest");
  let mut grpc = req("a", "/");
  grpc.add(b"content-type", b"application/grpc+proto");
  assert_eq!(cluster(&grpc, 50), "grpc");
  let mut web = req("a", "/");
  web.add(b"content-type", b"application/grpc-web");
  assert_eq!(cluster(&web, 50), "rest");
  use crate::runtime::tests::{with_values, Value};
  with_values(&[("routing.tenth", Value::Int(50))], || {
    assert_eq!(cluster(&plain, 49), "tenth");
    assert_eq!(cluster(&plain, 50), "rest");
  });
  with_values(&[("routing.tenth", Value::Int(0))], || {
    assert_eq!(cluster(&plain, 0), "rest");
  });
}

#[test]
fn auto_host_rewrite_waits_for_the_upstream_host() {
  let with_auto = |value: bool, append_xfh: bool| {
    one_route(route(
      prefix("/"),
      forward(|a| {
        a.host_rewrite_specifier = Some(HostRewriteSpecifier::AutoHostRewrite(with(
          |b: &mut BoolValue| b.value = value,
        )));
        a.append_x_forwarded_host = append_xfh;
      }),
    ))
  };
  let get = |h: &HeaderMap, k: &str| {
    h.get(k.as_bytes())
      .map(|v| String::from_utf8_lossy(v).into_owned())
  };
  let t = with_auto(true, true);
  let mut h = req("orig.com", "/");
  let selected = t.route(&h, 0).unwrap();
  decide(&t, &mut h);
  assert_eq!(
    get(&h, ":authority").as_deref(),
    Some("orig.com"),
    "not until it is ready"
  );
  assert!(!t.auto_host_rewrite(&selected, &mut h, "", &RouterSettings::default()));
  assert_eq!(
    get(&h, ":authority").as_deref(),
    Some("orig.com"),
    "a host without a hostname"
  );
  assert!(t.auto_host_rewrite(
    &selected,
    &mut h,
    "backend.local",
    &RouterSettings::default()
  ));
  assert_eq!(get(&h, ":authority").as_deref(), Some("backend.local"));
  assert_eq!(get(&h, "x-forwarded-host").as_deref(), Some("orig.com"));
  assert_eq!(
    get(&h, "x-envoy-original-host").as_deref(),
    Some("orig.com")
  );
  // Another try rewrites again, from the host the last one rewrote to.
  assert!(t.auto_host_rewrite(&selected, &mut h, "other.local", &RouterSettings::default()));
  assert_eq!(
    get(&h, "x-forwarded-host").as_deref(),
    Some("orig.com,backend.local")
  );

  let suppressed = RouterSettings {
    suppress_envoy_headers: true,
    ..RouterSettings::default()
  };
  let t = with_auto(true, false);
  let mut h = req("orig.com", "/");
  let selected = t.route(&h, 0).unwrap();
  assert!(t.auto_host_rewrite(&selected, &mut h, "backend.local", &suppressed));
  assert_eq!(get(&h, ":authority").as_deref(), Some("backend.local"));
  assert_eq!(get(&h, "x-forwarded-host"), None);
  assert_eq!(get(&h, "x-envoy-original-host"), None);

  let t = with_auto(false, true);
  let mut h = req("orig.com", "/");
  let selected = t.route(&h, 0).unwrap();
  assert!(!t.auto_host_rewrite(
    &selected,
    &mut h,
    "backend.local",
    &RouterSettings::default()
  ));
  assert_eq!(get(&h, ":authority").as_deref(), Some("orig.com"));
}

#[test]
fn cookie_matches() {
  use envoy_types::pb::envoy::config::route::v3::CookieMatcher as CookieMatcherProto;
  let cookie = |name: &str, exact: &str, invert: bool| {
    with(|c: &mut CookieMatcherProto| {
      c.name = name.to_string();
      c.string_match = Some(with(|m: &mut StringMatcherProto| {
        m.match_pattern = Some(MatchPattern::Exact(exact.to_string()));
      }));
      c.invert_match = invert;
    })
  };
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![
      route_with(prefix("/"), to("both"), |m| {
        m.cookies = vec![cookie("a", "1", false), cookie("b", "x y", false)];
      }),
      route_with(prefix("/"), to("not-c"), |m| {
        m.cookies = vec![cookie("c", "1", true)];
      }),
      route(prefix("/"), to("other")),
    ],
  )]);
  let cluster = |cookies: &[&str]| {
    let mut h = req("x", "/");
    for c in cookies {
      h.add(b"cookie", c.as_bytes());
    }
    t.route(&h, 0).unwrap().cluster().unwrap().to_string()
  };
  assert_eq!(cluster(&["a=1; b=\"x y\""]), "both");
  assert_eq!(cluster(&["a=1", "b=x y"]), "both");
  assert_eq!(cluster(&["junk;;  a=1;b=x y"]), "both");
  assert_eq!(cluster(&["a=1; a=2; b=x y"]), "both");
  assert_eq!(cluster(&["a=2; a=1; b=x y"]), "not-c");
  assert_eq!(cluster(&["a=1; b=x y "]), "not-c");
  assert_eq!(cluster(&["a=1; b=\""]), "not-c");
  assert_eq!(cluster(&[]), "not-c");
  assert_eq!(cluster(&["c=1"]), "other");
  assert_eq!(cluster(&["c=2"]), "not-c");
  assert_eq!(cluster(&[" =1; c=1"]), "other");
}

#[test]
fn header_and_query_matches() {
  let hm = |name: &str, spec: Option<HeaderMatchSpecifier>, f: fn(&mut HeaderMatcherProto)| {
    with(|m: &mut HeaderMatcherProto| {
      m.name = name.to_string();
      m.header_match_specifier = spec;
      f(m);
    })
  };
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![
      route_with(prefix("/"), to("absent"), |m| {
        m.headers = vec![hm(
          "x-a",
          Some(HeaderMatchSpecifier::PresentMatch(false)),
          |_| {},
        )];
      }),
      route_with(prefix("/"), to("range"), |m| {
        m.headers = vec![hm(
          "x-a",
          Some(HeaderMatchSpecifier::RangeMatch(with(
            |r: &mut Int64Range| {
              r.start = 10;
              r.end = 20;
            },
          ))),
          |_| {},
        )];
      }),
      route_with(prefix("/"), to("not-b"), |m| {
        #[allow(deprecated)]
        let spec = HeaderMatchSpecifier::ExactMatch("b".to_string());
        m.headers = vec![hm("x-a", Some(spec), |m| m.invert_match = true)];
      }),
      route_with(prefix("/"), to("query"), |m| {
        m.query_parameters = vec![
          with(|q: &mut QueryParameterMatcherProto| {
            q.name = "k".to_string();
            q.query_parameter_match_specifier = Some(
              query_parameter_matcher::QueryParameterMatchSpecifier::StringMatch(with(
                |s: &mut StringMatcherProto| {
                  s.match_pattern = Some(MatchPattern::Prefix("v".to_string()))
                },
              )),
            );
          }),
          with(|q: &mut QueryParameterMatcherProto| {
            q.name = "gone".to_string();
            q.query_parameter_match_specifier =
              Some(query_parameter_matcher::QueryParameterMatchSpecifier::PresentMatch(false));
          }),
        ];
      }),
      route(prefix("/"), to("rest")),
    ],
  )]);
  let cluster = |path: &str, headers: &[(&str, &str)]| {
    let mut h = req("a", path);
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    t.route(&h, 0)
      .and_then(|s| s.cluster().map(str::to_string))
      .unwrap()
  };
  assert_eq!(cluster("/", &[]), "absent");
  assert_eq!(cluster("/", &[("x-a", "15")]), "range");
  assert_eq!(cluster("/", &[("x-a", "20")]), "not-b");
  assert_eq!(cluster("/", &[("x-a", "b")]), "rest");
  // Repeated headers match one by one: one value in the range is enough, and an inverted match
  // fails if any value matches.
  assert_eq!(cluster("/", &[("x-a", "1"), ("x-a", "12")]), "range");
  assert_eq!(cluster("/", &[("x-a", "c"), ("x-a", "b")]), "rest");
  assert_eq!(cluster("/?k=val", &[("x-a", "b")]), "query");
  assert_eq!(cluster("/?k=val&gone", &[("x-a", "b")]), "rest");
  assert_eq!(
    cluster("/?k=x&k=val", &[("x-a", "b")]),
    "rest",
    "only the first value counts"
  );
  assert_eq!(cluster("/?gone=1&k=v", &[("x-a", "b")]), "rest");
  let legacy = [(
    "envoy.reloadable_features.enable_new_query_param_present_match_behavior",
    crate::runtime::tests::Value::Bool(false),
  )];
  crate::runtime::tests::with_values(&legacy, || {
    assert_eq!(
      cluster("/?k=val", &[("x-a", "b")]),
      "rest",
      "any present_match needs the parameter"
    );
    assert_eq!(cluster("/?k=val&gone", &[("x-a", "b")]), "query");
  });
}

#[test]
fn header_matcher_variants() {
  let matcher = |spec: Option<HeaderMatchSpecifier>, f: fn(&mut HeaderMatcherProto)| {
    HeaderMatcher::new(&with(|m: &mut HeaderMatcherProto| {
      m.name = "X-H".to_string();
      m.header_match_specifier = spec;
      f(m);
    }))
    .unwrap()
  };
  let with_value = |v: &str| {
    let mut h = HeaderMap::new();
    h.add(b"x-h", v.as_bytes());
    h
  };
  let none = HeaderMap::new();
  #[allow(deprecated)]
  {
    let any = matcher(
      Some(HeaderMatchSpecifier::ExactMatch(String::new())),
      |_| {},
    );
    assert!(any.matches(&with_value("whatever")));
    assert!(!any.matches(&none));
    let prefix = matcher(
      Some(HeaderMatchSpecifier::PrefixMatch("ab".to_string())),
      |_| {},
    );
    assert!(prefix.matches(&with_value("abc")) && !prefix.matches(&with_value("ABc")));
    let suffix = matcher(
      Some(HeaderMatchSpecifier::SuffixMatch("bc".to_string())),
      |_| {},
    );
    assert!(suffix.matches(&with_value("abc")));
    let contains = matcher(
      Some(HeaderMatchSpecifier::ContainsMatch("b".to_string())),
      |_| {},
    );
    assert!(contains.matches(&with_value("abc")) && !contains.matches(&with_value("ac")));
  }
  let present = matcher(None, |_| {});
  assert!(present.matches(&with_value("")) && !present.matches(&none));
  let inverted_present = matcher(Some(HeaderMatchSpecifier::PresentMatch(true)), |m| {
    m.invert_match = true
  });
  assert!(inverted_present.matches(&none));
  let missing_as_empty = matcher(
    Some(HeaderMatchSpecifier::StringMatch(with(
      |s: &mut StringMatcherProto| {
        s.match_pattern = Some(MatchPattern::Exact(String::new()));
      },
    ))),
    |m| m.treat_missing_header_as_empty = true,
  );
  assert!(missing_as_empty.matches(&none));
  let present_missing_as_empty = matcher(Some(HeaderMatchSpecifier::PresentMatch(true)), |m| {
    m.treat_missing_header_as_empty = true
  });
  assert!(present_missing_as_empty.matches(&none));
  #[allow(deprecated)]
  let regex = matcher(
    Some(HeaderMatchSpecifier::SafeRegexMatch(with(
      |r: &mut RegexMatcher| r.regex = "[a-c]+".to_string(),
    ))),
    |_| {},
  );
  assert!(regex.matches(&with_value("abc")) && !regex.matches(&with_value("abcd")));
  let range = matcher(
    Some(HeaderMatchSpecifier::RangeMatch(with(
      |r: &mut Int64Range| {
        r.start = -5;
        r.end = 5;
      },
    ))),
    |_| {},
  );
  assert!(range.matches(&with_value("-5")) && !range.matches(&with_value("5")));
  assert!(!range.matches(&with_value("1.5")));

  let string = |p: MatchPattern, ignore_case: bool| {
    StringMatcher::new(&with(|s: &mut StringMatcherProto| {
      s.match_pattern = Some(p);
      s.ignore_case = ignore_case;
    }))
  };
  assert!(string(MatchPattern::Exact("AbC".to_string()), true)
    .unwrap()
    .matches(b"abc"));
  assert!(string(MatchPattern::Suffix("C".to_string()), true)
    .unwrap()
    .matches(b"abc"));
  assert!(string(MatchPattern::Contains("B".to_string()), true)
    .unwrap()
    .matches(b"abc"));
  assert!(!string(MatchPattern::Contains("B".to_string()), false)
    .unwrap()
    .matches(b"abc"));
  assert!(string(
    MatchPattern::SafeRegex(with(|r: &mut RegexMatcher| r.regex = "a".to_string())),
    true
  )
  .err()
  .unwrap()
  .contains("ignore_case has no effect"));
  assert!(StringMatcher::new(&StringMatcherProto::default())
    .err()
    .unwrap()
    .contains("no pattern"));
}

#[test]
fn a_regex_is_ruled_out_by_the_text_its_matches_start_with() {
  let re = |pattern: &str| {
    full_regex(&with(|m: &mut RegexMatcher| m.regex = pattern.to_string())).unwrap()
  };
  // What a pattern's prefix rules out, the pattern does not match either.
  for (pattern, inputs) in [
    (
      "/vc012/.*",
      &["/vc012/x", "/vc013/x", "/vc012", "", "/"][..],
    ),
    ("value-[0-9]+", &["value-12", "value-", "valu", "other-1"]),
    ("ab*", &["a", "abbb", "b", ""]),
    ("ab?c", &["ac", "abc", "bc"]),
    ("ab+", &["ab", "abb", "a"]),
    ("ab{0,2}c", &["ac", "abbc", "abbbc"]),
    ("a|b", &["a", "b", "c"]),
    ("abc|abd", &["abc", "abd", "ab"]),
    ("(?i)abc", &["ABC", "abc", "abd"]),
    ("ab(?i)c", &["abC", "ABC"]),
    ("(?:ab)c", &["abc", "ab"]),
    ("a.c", &["abc", "a.c", "ac"]),
    ("a\\.c", &["a.c", "abc"]),
    ("", &["", "a"]),
    ("plain", &["plain", "plai", "plainer"]),
    ("é+", &["é", "éé", "e"]),
  ] {
    let (full, plain) = (
      re(pattern),
      Regex::new(&format!("^(?:{pattern})$")).unwrap(),
    );
    for input in inputs {
      assert_eq!(
        full.is_match(input),
        plain.is_match(input),
        "{pattern}: {input}"
      );
      assert_eq!(
        full.is_match_bytes(input.as_bytes()),
        plain.is_match(input),
        "{pattern}: {input}"
      );
    }
  }
  // Bytes that are not UTF-8 match as their lossy text does.
  assert!(re("ab.*").is_match_bytes(b"ab\xff"));
  assert!(!re("ab.*").is_match_bytes(b"a\xffb"));
  assert!(StringMatcher::Regex(re("/vc1/.*")).matches(b"/vc1/x"));
  assert!(!StringMatcher::Regex(re("/vc1/.*")).matches(b"/vc2/x"));
}

#[test]
fn query_parameter_parsing() {
  let q = |p: &str| {
    let params = matcher::query_params(p.as_bytes());
    let pairs: Vec<(String, String)> = query_pairs(p)
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect();
    assert_eq!(params, pairs, "{p}");
    params
  };
  assert!(q("/a").is_empty());
  assert!(q("/a?").is_empty());
  assert_eq!(q("/a?&"), vec![(String::new(), String::new())]);
  assert_eq!(q("/a?x=1&"), vec![("x".into(), "1".into())]);
  assert_eq!(q("/a?x=1&&").len(), 2);
  assert_eq!(
    q("/a?x=1&y"),
    vec![("x".into(), "1".into()), ("y".into(), String::new())]
  );
  assert_eq!(
    q("/a?x&&y&"),
    vec![
      ("x".into(), String::new()),
      (String::new(), String::new()),
      ("y".into(), String::new())
    ]
  );
  assert_eq!(q("/a?x=%20+#f"), vec![("x".into(), "%20+#f".into())]);
}

#[test]
fn weighted_and_header_clusters() {
  let weighted = |header: Option<&str>| {
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = [("a", 30), ("b", 0), ("c", 70)]
            .iter()
            .map(|(n, weight)| {
              with(|c: &mut ClusterWeight| {
                c.name = n.to_string();
                c.weight = Some(with(|v: &mut UInt32Value| v.value = *weight));
              })
            })
            .collect();
          w.random_value_specifier =
            header.map(|h| RandomValueSpecifier::HeaderName(h.to_string()));
        },
      )));
    }))
  };
  let t = one_route(route(prefix("/"), weighted(None)));
  let cluster = |t: &RouteTable, h: &HeaderMap, random| {
    t.route(h, random).unwrap().cluster.unwrap().to_string()
  };
  assert_eq!(cluster(&t, &req("a", "/"), 29), "a");
  assert_eq!(cluster(&t, &req("a", "/"), 30), "c");
  assert_eq!(cluster(&t, &req("a", "/"), 129), "a");
  let t = one_route(route(prefix("/"), weighted(Some("X-Pick"))));
  let mut h = req("a", "/");
  h.add(b"x-pick", b"35");
  assert_eq!(cluster(&t, &h, 0), "c");
  h.set(b"x-pick", b"nope");
  assert_eq!(
    cluster(&t, &h, 5),
    "a",
    "an unparsable value falls back to the random value"
  );
  h.set(b"x-pick", b" +35 ");
  assert_eq!(cluster(&t, &h, 5), "c", "absl::SimpleAtoi");
  h.add(b"x-pick", b"35");
  assert_eq!(
    cluster(&t, &h, 5),
    "a",
    "a header of more than one value falls back to the random value"
  );

  let t = one_route(route(
    prefix("/"),
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::ClusterHeader("X-Cluster".to_string()));
    })),
  ));
  let mut h = req("a", "/");
  h.add(b"x-cluster", b"picked");
  assert_eq!(cluster(&t, &h, 0), "picked");
  assert_eq!(cluster(&t, &req("a", "/"), 0), "");
}

#[test]
fn runtime_overrides_weighted_cluster_weights() {
  use crate::runtime::tests::{with_values, Value};
  let t = one_route(route(
    prefix("/"),
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.runtime_key_prefix = "rt".to_string();
          w.clusters = [("a", 30), ("b", 70)]
            .iter()
            .map(|(n, weight)| {
              with(|c: &mut ClusterWeight| {
                c.name = n.to_string();
                c.weight = Some(with(|v: &mut UInt32Value| v.value = *weight));
              })
            })
            .collect();
        },
      )));
    })),
  ));
  let cluster = |random| {
    t.route(&req("a", "/"), random)
      .and_then(|s| s.cluster)
      .map(|c| c.to_string())
  };
  assert_eq!(cluster(29).as_deref(), Some("a"));
  assert_eq!(cluster(30).as_deref(), Some("b"));
  with_values(&[("rt.a", Value::Int(1)), ("rt.b", Value::Int(1))], || {
    assert_eq!(cluster(0).as_deref(), Some("a"));
    assert_eq!(cluster(1).as_deref(), Some("b"));
    assert_eq!(cluster(2).as_deref(), Some("a"));
  });
  with_values(&[("rt.a", Value::Int(0)), ("rt.b", Value::Int(0))], || {
    assert_eq!(cluster(0), None, "a total of 0 picks no cluster");
  });
  let big = u64::from(u32::MAX);
  with_values(
    &[("rt.a", Value::Int(big)), ("rt.b", Value::Int(1))],
    || {
      assert_eq!(cluster(0), None, "a total over u32::MAX picks no cluster");
    },
  );
  with_values(
    &[("rt.a", Value::Int(u64::MAX)), ("rt.b", Value::Int(1))],
    || {
      assert_eq!(cluster(0), None);
    },
  );
}

#[test]
fn weighted_clusters_may_be_picked_with_the_hash_policy() {
  use envoy_types::pb::envoy::config::route::v3::route_action::hash_policy::{
    ConnectionProperties,
    Cookie,
    Header,
    PolicySpecifier,
  };
  use envoy_types::pb::envoy::config::route::v3::route_action::HashPolicy;
  let t = |policy: Option<PolicySpecifier>, use_hash_policy: bool| {
    one_route(route(
      prefix("/"),
      Action::Route(with(|a: &mut RouteAction| {
        a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
          |w: &mut WeightedClusterProto| {
            w.clusters = ["a", "b", "c"]
              .iter()
              .map(|n| {
                with(|c: &mut ClusterWeight| {
                  c.name = n.to_string();
                  c.weight = Some(with(|v: &mut UInt32Value| v.value = 1));
                })
              })
              .collect();
            w.random_value_specifier = Some(RandomValueSpecifier::UseHashPolicy(with(
              |v: &mut BoolValue| v.value = use_hash_policy,
            )));
          },
        )));
        a.hash_policy = policy
          .into_iter()
          .map(|p| with(|h: &mut HashPolicy| h.policy_specifier = Some(p.clone())))
          .collect();
      })),
    ))
  };
  let cluster = |t: &RouteTable, h: &HeaderMap, random, connection| {
    t.route_on(h, random, connection, StreamMatch::none())
      .unwrap()
      .cluster
      .unwrap()
      .to_string()
  };
  let by_hash = |key: &[u8]| ["a", "b", "c"][(hash::xxh64(key, 0) % 3) as usize];
  let user = PolicySpecifier::Header(with(|h: &mut Header| h.header_name = "x-user".into()));
  let mut h = req("a", "/");
  h.add(b"x-user", b"u1");
  let none = ConnectionMatch::default();
  let hashed = t(Some(user.clone()), true);
  for random in 0 .. 3 {
    assert_eq!(cluster(&hashed, &h, random, none), by_hash(b"u1"));
  }
  assert_eq!(cluster(&hashed, &req("a", "/"), 1, none), "b");
  assert_eq!(cluster(&t(Some(user), false), &h, 1, none), "b");
  assert_eq!(cluster(&t(None, true), &h, 1, none), "b");

  let source_ip =
    PolicySpecifier::ConnectionProperties(with(|c: &mut ConnectionProperties| c.source_ip = true));
  let remote = ConnectionMatch {
    remote: Some("10.0.0.7:1234".parse().unwrap()),
    ..Default::default()
  };
  assert_eq!(
    cluster(&t(Some(source_ip), true), &h, 1, remote),
    by_hash(b"10.0.0.7")
  );

  // Picking a cluster generates no cookie.
  let cookie = PolicySpecifier::Cookie(with(|c: &mut Cookie| {
    c.name = "sticky".into();
    c.ttl = Some(Default::default());
  }));
  let remote = ConnectionMatch {
    remote: Some("10.0.0.7:1234".parse().unwrap()),
    ..Default::default()
  };
  assert_eq!(cluster(&t(Some(cookie.clone()), true), &h, 1, remote), "b");
  h.add(b"cookie", b"sticky=v");
  assert_eq!(
    cluster(&t(Some(cookie), true), &h, 1, remote),
    by_hash(b"v")
  );
}

#[test]
fn retries_pick_the_clusters_they_have_not_tried() {
  let t = one_route(route(
    prefix("/"),
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = ["a", "b", "c"]
            .iter()
            .map(|n| {
              with(|c: &mut ClusterWeight| {
                c.name = n.to_string();
                c.weight = Some(with(|v: &mut UInt32Value| v.value = 1));
              })
            })
            .collect();
        },
      )));
    })),
  ));
  let h = req("a", "/");
  let mut s = t.route(&h, 0).unwrap();
  let mut tried = Vec::new();
  let mut picks = vec![s.cluster().unwrap().to_string()];
  for _ in 0 .. 4 {
    t.refresh_cluster(&mut s, &h, 0, Default::default(), None, &mut tried);
    picks.push(s.cluster().unwrap().to_string());
  }
  assert_eq!(picks, ["a", "b", "c", "a", "b"]);

  let t = one_route(route(
    prefix("/"),
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::ClusterHeader("x-cluster".to_string()));
    })),
  ));
  let mut h = req("a", "/");
  h.add(b"x-cluster", b"first");
  let mut s = t.route(&h, 0).unwrap();
  h.set(b"x-cluster", b"second");
  t.refresh_cluster(&mut s, &h, 0, Default::default(), None, &mut Vec::new());
  assert_eq!(s.cluster(), Some("second"));

  let t = one_route(route(prefix("/"), to("fixed")));
  let mut s = t.route(&h, 0).unwrap();
  t.refresh_cluster(&mut s, &h, 0, Default::default(), None, &mut Vec::new());
  assert_eq!(s.cluster(), Some("fixed"));
}

#[test]
fn cluster_specifier_plugins_name_the_cluster() {
  use cluster_specifier::tests::{action, env, matcher, plugin};
  let named = |name: &str| {
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::ClusterSpecifierPlugin(name.to_string()));
    }))
  };
  let mut rc = config(vec![vhost(
    "vh",
    &["*"],
    vec![
      route(prefix("/optional"), named("unknown")),
      route(prefix("/optional"), to("fallback")),
      route(prefix("/named"), named("p")),
      route(
        prefix("/inline"),
        Action::Route(with(|a: &mut RouteAction| {
          a.cluster_specifier = Some(ClusterSpecifier::InlineClusterSpecifierPlugin(matcher(
            env(vec![("dev", action("inline-dev"))]),
          )));
        })),
      ),
    ],
  )]);
  let mut unknown = plugin("type.googleapis.com/x.Y".to_string(), Vec::new(), true);
  unknown.extension.as_mut().unwrap().name = "unknown".to_string();
  rc.cluster_specifier_plugins = vec![
    matcher(env(vec![("prod", action("prod")), ("dev", action("dev"))])),
    matcher(env(vec![("prod", action("shadowed"))])),
    unknown,
  ];
  let t = RouteTable::new(&rc).unwrap();
  let cluster = |path: &str, env: Option<&str>| {
    let mut h = req("a", path);
    if let Some(v) = env {
      h.add(b"x-env", v.as_bytes());
    }
    t.route(&h, 0).map(|s| s.cluster.map(|c| c.to_string()))
  };
  assert_eq!(
    cluster("/named", Some("prod")),
    Some(Some("prod".to_string()))
  );
  assert_eq!(
    cluster("/named", Some("dev")),
    Some(Some("dev".to_string()))
  );
  assert_eq!(cluster("/named", None), Some(Some(String::new())));
  assert_eq!(
    cluster("/inline", Some("dev")),
    Some(Some("inline-dev".to_string()))
  );
  assert_eq!(
    cluster("/optional", Some("prod")),
    Some(Some("fallback".to_string()))
  );

  let mut h = req("a", "/named");
  h.add(b"x-env", b"prod");
  let mut s = t.route(&h, 0).unwrap();
  h.set(b"x-env", b"dev");
  t.refresh_cluster(&mut s, &h, 0, Default::default(), None, &mut Vec::new());
  assert_eq!(s.cluster(), Some("dev"));

  let mut missing = rc.clone();
  missing.cluster_specifier_plugins.clear();
  assert!(RouteTable::new(&missing)
    .err()
    .unwrap()
    .ends_with("Unknown cluster specifier plugin name: unknown is used in the route"));
  let mut required = rc;
  required.cluster_specifier_plugins[2].is_optional = false;
  assert_eq!(
    RouteTable::new(&required).err().unwrap(),
    "Didn't find a registered implementation for 'unknown' with type URL: 'x.Y'"
  );
}

#[test]
fn tls_redirect() {
  let mut all = vhost("vh", &["*"], vec![route(prefix("/"), to("c"))]);
  all.require_tls = TlsRequirementType::All as i32;
  all.response_headers_to_add = vec![add("x-vh", "1")];
  let t = table(vec![all.clone()]);
  let mut h = req("a.com:8080", "/p?q");
  let d = decide(&t, &mut h);
  assert_eq!(
    d,
    Decision::Reply {
      status: 301,
      body: Vec::new(),
      headers: vec![(b"location".to_vec(), b"https://a.com:8080/p?q".to_vec())],
      details: "direct_response",
    }
  );
  let s = t.route(&h, 0).unwrap();
  assert!(!t.is_route_entry(&s));
  assert_eq!(s.cluster(), None);
  let mut response = HeaderMap::new();
  t.finalize_response_headers(&s, &mut response, &h, &StreamInfo::default());
  assert!(
    response.is_empty(),
    "the TLS redirect adds no route headers"
  );
  let mut h = req("a", "/");
  h.set(b"x-forwarded-proto", b"HTTPS");
  assert!(matches!(
    decide(&t, &mut h),
    Decision::Reply { status: 301, .. }
  ));
  h.set(b"x-forwarded-proto", b"https");
  assert!(matches!(decide(&t, &mut h), Decision::Forward { .. }));

  let mut external = all;
  external.require_tls = TlsRequirementType::ExternalOnly as i32;
  let t = table(vec![external]);
  let mut h = req("a", "/");
  assert!(matches!(
    decide(&t, &mut h),
    Decision::Reply { status: 301, .. }
  ));
  h.add(b"x-envoy-internal", b"true");
  assert!(matches!(decide(&t, &mut h), Decision::Forward { .. }));
}

#[test]
fn no_route_is_404() {
  let t = table(vec![vhost(
    "a",
    &["a.com"],
    vec![route(prefix("/a"), to("c"))],
  )]);
  for (authority, path) in [("b.com", "/a"), ("a.com", "/b")] {
    let d = decide(&t, &mut req(authority, path));
    assert_eq!(
      d,
      Decision::Reply {
        status: 404,
        body: Vec::new(),
        headers: Vec::new(),
        details: "route_not_found",
      }
    );
  }
}

#[test]
fn direct_responses() {
  let direct = |status: u32, body: &str| {
    let mut r = route(
      prefix("/"),
      Action::DirectResponse(with(|d: &mut DirectResponseAction| {
        d.status = status;
        d.body = (!body.is_empty()).then(|| {
          with(|s: &mut DataSource| {
            s.specifier = Some(DataSpecifier::InlineString(body.to_string()))
          })
        });
      })),
    );
    r.response_headers_to_add = vec![add("x-route", "1")];
    one_route(r)
  };
  let d = decide(&direct(418, "tea"), &mut req("a", "/x"));
  assert_eq!(
    d,
    Decision::Reply {
      status: 418,
      body: b"tea".to_vec(),
      headers: vec![(b"x-route".to_vec(), b"1".to_vec())],
      details: "direct_response",
    }
  );
  // A 3xx or 201 direct response points at the request's own URL.
  for status in [201, 302] {
    assert_eq!(
      reply_headers(&decide(&direct(status, ""), &mut req("a:80", "/x?y"))),
      vec![
        ("location".to_string(), "http://a:80/x?y".to_string()),
        ("x-route".to_string(), "1".to_string()),
      ]
    );
  }
  let mut no_path = req("a", "/");
  no_path.remove(b":path");
  let t = direct(302, "");
  let s = Selected {
    vhost: 0,
    route: Some(0),
    weighted: None,
    cluster: None,
  };
  assert_eq!(
    reply_headers(&t.decide(
      Some(&s),
      &mut no_path,
      &RouterSettings::default(),
      StreamInfo::default(),
      &mut None,
    )),
    vec![("x-route".to_string(), "1".to_string())]
  );
  assert!(!t.is_route_entry(&s));
  assert_eq!(t.cluster_not_found_status(&s), 503);
}

fn direct_with(
  f: impl FnOnce(&mut DirectResponseAction),
  max_body: Option<u32>,
) -> Result<RouteTable, String> {
  let mut r = route(
    prefix("/"),
    Action::DirectResponse(with(|d: &mut DirectResponseAction| {
      d.status = 200;
      f(d);
    })),
  );
  r.name = "r".to_string();
  let mut rc = config(vec![vhost("vh", &["*"], vec![r])]);
  rc.max_direct_response_body_size_bytes =
    max_body.map(|v| with(|u: &mut UInt32Value| u.value = v));
  RouteTable::new(&rc)
}

fn source(s: DataSpecifier) -> Option<DataSource> {
  Some(with(|d: &mut DataSource| d.specifier = Some(s)))
}

#[test]
fn direct_response_body_formats() {
  #[allow(deprecated)]
  let text = |f: &str, content_type: &str| {
    Some(with(|s: &mut SubstitutionFormatString| {
      s.format = Some(FormatCase::TextFormat(f.to_string()));
      s.content_type = content_type.to_string();
    }))
  };
  let inline = |s: &str| source(DataSpecifier::InlineString(s.to_string()));
  let t = direct_with(
    |d| {
      d.body = inline("tea");
      d.body_format = text(
        "%LOCAL_REPLY_BODY%|%REQ(x-a)%|%RESPONSE_CODE%|%RESPONSE_CODE_DETAILS%|%ROUTE_NAME%",
        "",
      );
    },
    None,
  )
  .unwrap();
  let mut h = req("a", "/");
  h.add(b"x-a", b"1");
  let Decision::Reply { body, headers, .. } = decide(&t, &mut h) else {
    panic!("not a reply");
  };
  // The status and details are not set yet; the content type stays the local reply's.
  assert_eq!(String::from_utf8(body).unwrap(), "tea|1|0|-|r");
  assert!(headers.is_empty());

  let t = direct_with(
    |d| d.body_format = text("%LOCAL_REPLY_BODY%.", "text/x"),
    None,
  )
  .unwrap();
  let Decision::Reply { body, headers, .. } = decide(&t, &mut req("a", "/")) else {
    panic!("not a reply");
  };
  assert_eq!(body, b".");
  assert_eq!(
    headers,
    vec![(b"content-type".to_vec(), b"text/x".to_vec())]
  );

  let json = with(|s: &mut SubstitutionFormatString| {
    let mut fields = envoy_types::pb::google::protobuf::Struct::default();
    let mut v = envoy_types::pb::google::protobuf::Value::default();
    v.kind = Some(envoy_types::pb::google::protobuf::value::Kind::StringValue(
      "%LOCAL_REPLY_BODY%".to_string(),
    ));
    fields.fields.insert("b".to_string(), v);
    s.format = Some(FormatCase::JsonFormat(fields));
  });
  let t = direct_with(
    |d| {
      d.body = inline("x");
      d.body_format = Some(json);
    },
    None,
  )
  .unwrap();
  let Decision::Reply { body, headers, .. } = decide(&t, &mut req("a", "/")) else {
    panic!("not a reply");
  };
  assert_eq!(body, b"{\"b\":\"x\"}\n");
  assert_eq!(
    headers,
    vec![(b"content-type".to_vec(), b"application/json".to_vec())]
  );

  let err = direct_with(|d| d.body_format = text("%NOPE%", ""), None)
    .err()
    .unwrap();
  assert!(
    err.ends_with("Not supported field in StreamInfo: NOPE"),
    "{err}"
  );
}

#[test]
fn direct_response_body_sources_and_size() {
  let body = |b: Option<DataSource>, max| direct_with(|d| d.body = b, max);
  let reply_body = |t: &RouteTable| match decide(t, &mut req("a", "/")) {
    Decision::Reply { body, .. } => body,
    d => panic!("{d:?}"),
  };
  let big = "x".repeat(4097);
  let err = body(source(DataSpecifier::InlineString(big.clone())), None)
    .err()
    .unwrap();
  assert!(
    err.ends_with("response body size is 4097 bytes; maximum is 4096"),
    "{err}"
  );
  assert!(body(source(DataSpecifier::InlineString(big.clone())), Some(5000)).is_ok());
  assert!(body(source(DataSpecifier::InlineString(big)), Some(0)).is_ok());
  let t = body(source(DataSpecifier::InlineBytes(b"\x00b".to_vec())), None).unwrap();
  assert_eq!(reply_body(&t), b"\x00b");
  let t = body(
    source(DataSpecifier::EnvironmentVariable("PATH".to_string())),
    None,
  )
  .unwrap();
  assert!(!reply_body(&t).is_empty());

  let dir = std::env::temp_dir().join(format!("hcm_v2_direct_{}", std::process::id()));
  std::fs::create_dir_all(&dir).unwrap();
  let file = dir.join("body");
  std::fs::write(&file, b"from a file").unwrap();
  let name = file.to_str().unwrap().to_string();
  let t = body(source(DataSpecifier::Filename(name.clone())), None).unwrap();
  assert_eq!(reply_body(&t), b"from a file");
  let err = body(source(DataSpecifier::Filename(name.clone())), Some(4))
    .err()
    .unwrap();
  assert!(
    err.ends_with(&format!("file {name} size is 11 bytes; maximum is 4")),
    "{err}"
  );
  std::fs::remove_dir_all(&dir).unwrap();
}

fn redirect_route(f: impl FnOnce(&mut RedirectAction)) -> RouteTable {
  one_route(route(prefix("/old"), Action::Redirect(with(f))))
}

#[test]
fn redirect_locations() {
  let t = redirect_route(|r| r.host_redirect = "new.com".to_string());
  assert_eq!(
    location(&t, &mut req("a.com:8080", "/old/x?q")),
    "http://new.com/old/x?q"
  );

  let t = redirect_route(|r| r.port_redirect = 8443);
  assert_eq!(
    location(&t, &mut req("a.com:80", "/old")),
    "http://a.com:8443/old"
  );
  assert_eq!(
    location(&t, &mut req("[::1]:80", "/old")),
    "http://[::1]:8443/old"
  );
  let t = redirect_route(|r| {
    r.port_redirect = 80;
    r.host_redirect = "b".to_string();
  });
  assert_eq!(
    location(&t, &mut req("a", "/old")),
    "http://b:80/old",
    "a default port is kept"
  );

  // A scheme change drops only the old scheme's default port.
  let t = redirect_route(|r| {
    r.scheme_rewrite_specifier = Some(SchemeRewriteSpecifier::HttpsRedirect(true))
  });
  assert_eq!(
    location(&t, &mut req("a.com:8080", "/old")),
    "https://a.com:8080/old"
  );
  assert_eq!(
    location(&t, &mut req("a.com:80", "/old")),
    "https://a.com/old"
  );
  let mut tls = req("a.com:443", "/old");
  tls.set(b"x-forwarded-proto", b"https");
  tls.set(b":scheme", b"https");
  assert_eq!(location(&t, &mut tls), "https://a.com:443/old");
  let t = redirect_route(|r| {
    r.scheme_rewrite_specifier = Some(SchemeRewriteSpecifier::SchemeRedirect("http".to_string()))
  });
  assert_eq!(location(&t, &mut tls), "http://a.com/old");

  let t = redirect_route(|r| {
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::PathRedirect("/new".to_string()))
  });
  assert_eq!(location(&t, &mut req("a", "/old?q=1")), "http://a/new?q=1");
  let t = redirect_route(|r| {
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::PathRedirect("new?x".to_string()));
    r.strip_query = true;
  });
  assert_eq!(
    location(&t, &mut req("a", "/old?q=1")),
    "http://a/new?x",
    "the path's own query is kept"
  );
  let t = redirect_route(|r| r.strip_query = true);
  assert_eq!(location(&t, &mut req("a", "/old?q=1")), "http://a/old");
}

#[test]
fn redirect_path_rewrites_change_the_request() {
  let t = redirect_route(|r| {
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::PrefixRewrite("/new".to_string()))
  });
  let mut h = req("a", "/old/x?q");
  assert_eq!(location(&t, &mut h), "http://a/new/x?q");
  assert_eq!(get(&h, ":path").as_deref(), Some("/new/x?q"));
  assert_eq!(
    get(&h, "x-envoy-original-path").as_deref(),
    Some("/old/x?q")
  );

  let t = redirect_route(|r| {
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::RegexRewrite(with(
      |s: &mut RegexMatchAndSubstitute| {
        s.pattern = Some(with(|p: &mut RegexMatcher| {
          p.regex = "^/old/(.*)$".to_string()
        }));
        s.substitution = "/v2/\\1".to_string();
      },
    )));
    r.response_code = RedirectResponseCode::PermanentRedirect as i32;
  });
  let mut h = req("a", "/old/x?q");
  let settings = RouterSettings {
    suppress_envoy_headers: true,
    ..Default::default()
  };
  let d = decide_with(&t, &mut h, &settings);
  assert!(matches!(d, Decision::Reply { status: 308, .. }));
  assert_eq!(
    reply_headers(&d),
    vec![("location".to_string(), "http://a/v2/x?q".to_string())]
  );
  assert_eq!(get(&h, "x-envoy-original-path"), None);

  assert!(RouteTable::new(&config(vec![vhost(
    "vh",
    &["*"],
    vec![route(
      prefix("/"),
      Action::Redirect(with(|r: &mut RedirectAction| r.response_code = 99)),
    )],
  )]))
  .err()
  .unwrap()
  .contains("unknown redirect response_code 99"));
}

#[test]
fn timeouts() {
  let t = one_route(route(
    prefix("/"),
    forward(|a| {
      a.timeout = ms(3000);
      a.retry_policy = Some(with(|p: &mut RetryPolicy| p.per_try_timeout = ms(1000)));
    }),
  ));
  let expected = |t: &RouteTable, headers: &[(&str, &str)], settings: &RouterSettings| {
    let mut h = req("a", "/");
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    decide_with(t, &mut h, settings);
    assert!(!h.contains(b"x-envoy-upstream-rq-timeout-ms"));
    get(&h, "x-envoy-expected-rq-timeout-ms")
  };
  let default = RouterSettings::default();
  assert_eq!(expected(&t, &[], &default).as_deref(), Some("1000"));
  assert_eq!(
    expected(
      &t,
      &[("x-envoy-upstream-rq-per-try-timeout-ms", "5000")],
      &default
    )
    .as_deref(),
    Some("3000"),
    "a per-try timeout at least the global one is ignored"
  );
  assert_eq!(
    expected(
      &t,
      &[
        ("x-envoy-upstream-rq-timeout-ms", "500"),
        ("x-envoy-upstream-rq-per-try-timeout-ms", "200")
      ],
      &default
    )
    .as_deref(),
    Some("200")
  );
  assert_eq!(
    expected(&t, &[("x-envoy-upstream-rq-timeout-ms", "bad")], &default).as_deref(),
    Some("1000")
  );
  let respect = RouterSettings {
    respect_expected_rq_timeout: true,
    ..Default::default()
  };
  assert_eq!(
    expected(
      &t,
      &[
        ("x-envoy-expected-rq-timeout-ms", "700"),
        ("x-envoy-upstream-rq-per-try-timeout-ms", "0")
      ],
      &respect
    )
    .as_deref(),
    Some("700")
  );
  let suppress = RouterSettings {
    suppress_envoy_headers: true,
    ..Default::default()
  };
  assert_eq!(expected(&t, &[], &suppress), None);

  let none = one_route(route(prefix("/"), forward(|a| a.timeout = ms(0))));
  assert_eq!(expected(&none, &[], &default), None);
  let vh_retry = {
    let mut v = vhost(
      "vh",
      &["*"],
      vec![route(prefix("/"), forward(|a| a.timeout = ms(0)))],
    );
    v.retry_policy = Some(with(|p: &mut RetryPolicy| p.per_try_timeout = ms(250)));
    table(vec![v])
  };
  assert_eq!(expected(&vh_retry, &[], &default).as_deref(), Some("250"));
  assert_eq!(
    expected(&one_route(route(prefix("/"), to("c"))), &[], &default).as_deref(),
    Some("15000")
  );
}

#[test]
fn grpc_timeouts() {
  #[allow(deprecated)]
  let t = one_route(route(
    prefix("/"),
    forward(|a| {
      a.max_grpc_timeout = ms(10_000);
      a.grpc_timeout_offset = ms(100);
    }),
  ));
  let run = |timeout: Option<&str>, content_type: &str| {
    let mut h = req("a", "/");
    h.add(b"content-type", content_type.as_bytes());
    if let Some(t) = timeout {
      h.add(b"grpc-timeout", t.as_bytes());
    }
    decide(&t, &mut h);
    (
      get(&h, "x-envoy-expected-rq-timeout-ms"),
      get(&h, "grpc-timeout"),
    )
  };
  assert_eq!(
    run(Some("2S"), "application/grpc"),
    (Some("1900".into()), Some("1900m".into()))
  );
  assert_eq!(
    run(Some("1H"), "application/grpc"),
    (Some("10000".into()), Some("10000m".into()))
  );
  assert_eq!(
    run(None, "application/grpc"),
    (Some("10000".into()), Some("10000m".into()))
  );
  assert_eq!(
    run(Some("50m"), "application/grpc"),
    (Some("50".into()), Some("50m".into()))
  );
  assert_eq!(
    run(Some("2S"), "application/json"),
    (Some("15000".into()), Some("2S".into()))
  );

  let mut h = HeaderMap::new();
  for (value, expected) in [
    ("1H", Some(3_600_000)),
    ("2M", Some(120_000)),
    ("3S", Some(3000)),
    ("4m", Some(4)),
    ("1500u", Some(2)),
    ("1n", Some(1)),
    ("1x", None),
    ("", None),
    ("123456789S", None),
    ("-1S", None),
  ] {
    h.set(b"grpc-timeout", value.as_bytes());
    assert_eq!(grpc_timeout_ms(&h), expected, "{value}");
  }
  assert_eq!(grpc_timeout_value(99_999_999), "99999999m");
  assert_eq!(grpc_timeout_value(100_000_000), "100000S");
  assert_eq!(grpc_timeout_value(u64::MAX), "99999999H");
  assert_eq!(parse_ms(b" +12 "), Some(12));
  assert_eq!(parse_ms(b"1 2"), None);
  assert_eq!(parse_ms(b""), None);
}

#[test]
fn host_and_path_rewrites() {
  let run = |action: Action, r: fn(&mut RouteProto), headers: &[(&str, &str)]| {
    let mut proto = route(prefix("/api"), action);
    r(&mut proto);
    let t = one_route(proto);
    let mut h = req("orig.com", "/api/x?q");
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    assert!(matches!(decide(&t, &mut h), Decision::Forward { .. }));
    h
  };
  let h = run(
    forward(|a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewriteLiteral(
        "new.com".to_string(),
      ));
      a.append_x_forwarded_host = true;
    }),
    |_| {},
    &[("x-forwarded-host", "first,orig.com")],
  );
  assert_eq!(get(&h, ":authority").as_deref(), Some("new.com"));
  assert_eq!(
    get(&h, "x-envoy-original-host").as_deref(),
    Some("orig.com")
  );
  assert_eq!(
    get(&h, "x-forwarded-host").as_deref(),
    Some("first,orig.com"),
    "already last"
  );
  // Like v1, the last value is compared untrimmed.
  let h = run(
    forward(|a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewriteLiteral(
        "new.com".to_string(),
      ));
      a.append_x_forwarded_host = true;
    }),
    |_| {},
    &[("x-forwarded-host", "first, orig.com, ")],
  );
  assert_eq!(
    get(&h, "x-forwarded-host").as_deref(),
    Some("first, orig.com, ,orig.com")
  );
  let h = run(
    forward(|a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewriteLiteral(
        "new.com".to_string(),
      ));
      a.append_x_forwarded_host = true;
    }),
    |_| {},
    &[],
  );
  assert_eq!(get(&h, "x-forwarded-host").as_deref(), Some("orig.com"));

  // The header rewrite reads the request after the route's header changes.
  let h = run(
    forward(|a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewriteHeader(
        "X-Host".to_string(),
      ));
    }),
    |r| r.request_headers_to_add = vec![add("x-host", "added.com")],
    &[],
  );
  assert_eq!(get(&h, ":authority").as_deref(), Some("added.com"));
  let h = run(
    forward(|a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewriteHeader(
        "x-host".to_string(),
      ));
    }),
    |_| {},
    &[("x-host", "")],
  );
  assert_eq!(
    get(&h, ":authority").as_deref(),
    Some("orig.com"),
    "an empty value is no rewrite"
  );
  assert_eq!(get(&h, "x-envoy-original-host"), None);

  let h = run(
    forward(|a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewritePathRegex(with(
        |s: &mut RegexMatchAndSubstitute| {
          s.pattern = Some(with(|p: &mut RegexMatcher| {
            p.regex = "^/api/([a-z]+)$".to_string()
          }));
          s.substitution = "\\1.svc".to_string();
        },
      )));
      a.prefix_rewrite = "/v1".to_string();
    }),
    |_| {},
    &[],
  );
  assert_eq!(get(&h, ":authority").as_deref(), Some("x.svc"));
  assert_eq!(get(&h, ":path").as_deref(), Some("/v1/x?q"));
  assert_eq!(
    get(&h, "x-envoy-original-path").as_deref(),
    Some("/api/x?q")
  );

  let h = run(
    forward(|a| {
      a.regex_rewrite = Some(with(|s: &mut RegexMatchAndSubstitute| {
        s.pattern = Some(with(|p: &mut RegexMatcher| p.regex = "nomatch".to_string()));
        s.substitution = "y".to_string();
      }));
    }),
    |_| {},
    &[],
  );
  assert_eq!(get(&h, ":path").as_deref(), Some("/api/x?q"));
  assert_eq!(
    get(&h, "x-envoy-original-path").as_deref(),
    Some("/api/x?q"),
    "a regex rewrite that changes nothing still counts"
  );
  assert_eq!(rewrite_path("/a", "/a", None, None), None);
  assert_eq!(
    rewrite_path("/A/b", "/a", Some("/x"), None).as_deref(),
    Some("/x/b")
  );
  assert_eq!(rewrite_path("/b", "/a", Some("/x"), None), None);
  assert_eq!(rewrite_path("/", "/long", Some("/x"), None), None);
  assert_eq!(
    rewrite_path(
      "/a?q",
      "/a",
      None,
      Some(&(Regex::new(".*").unwrap(), String::new()))
    ),
    None,
    "an empty result is no rewrite"
  );
}

#[test]
fn a_weighted_cluster_can_name_its_cluster_with_a_header() {
  let cluster = |name: &str, header: &str, weight: u32| {
    with(|c: &mut ClusterWeight| {
      c.name = name.to_string();
      c.cluster_header = header.to_string();
      c.weight = Some(with(|v: &mut UInt32Value| v.value = weight));
    })
  };
  let t = one_route(route(
    prefix("/"),
    Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = vec![cluster("", "X-Cluster", 1), cluster("named", "", 1)];
        },
      )));
    })),
  ));
  let mut h = req("a", "/");
  h.add(b"x-cluster", b"first");
  h.add(b"x-cluster", b"second");
  assert_eq!(t.route(&h, 0).unwrap().cluster(), Some("first"));
  assert_eq!(t.route(&h, 1).unwrap().cluster(), Some("named"));
  assert_eq!(t.route(&req("a", "/"), 0).unwrap().cluster(), Some(""));
}

#[test]
fn weighted_cluster_host_rewrite_comes_first() {
  let weighted = |route_host: Option<&str>| {
    let a = Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = vec![with(|c: &mut ClusterWeight| {
            c.name = "w".to_string();
            c.weight = Some(with(|v: &mut UInt32Value| v.value = 1));
            c.host_rewrite_specifier = Some(
              cluster_weight::HostRewriteSpecifier::HostRewriteLiteral("weighted.com".to_string()),
            );
            c.request_headers_to_add = vec![add("x-w", "1")];
            c.response_headers_to_add = vec![add("x-w-resp", "1")];
          })];
        },
      )));
      a.host_rewrite_specifier =
        route_host.map(|h| HostRewriteSpecifier::HostRewriteLiteral(h.to_string()));
    }));
    let mut r = route(prefix("/"), a);
    r.request_headers_to_add = vec![add("x-r", "1")];
    r.response_headers_to_add = vec![add("x-r-resp", "1")];
    one_route(r)
  };
  let t = weighted(None);
  let mut h = req("orig.com", "/");
  decide(&t, &mut h);
  assert_eq!(get(&h, ":authority").as_deref(), Some("weighted.com"));
  assert_eq!(get(&h, "x-envoy-original-host"), None);
  let names: Vec<_> = h
    .iter()
    .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
    .collect();
  assert!(
    names.ends_with(&["x-w".to_string(), "x-r".to_string()]),
    "{names:?}"
  );
  let s = t.route(&h, 0).unwrap();
  assert!(t.is_route_entry(&s));
  let mut response = HeaderMap::new();
  t.finalize_response_headers(&s, &mut response, &h, &StreamInfo::default());
  assert_eq!(response.pairs()[0].0, b"x-w-resp");
  assert_eq!(response.pairs()[1].0, b"x-r-resp");

  let t = weighted(Some("route.com"));
  let mut h = req("orig.com", "/");
  decide(&t, &mut h);
  assert_eq!(get(&h, ":authority").as_deref(), Some("route.com"));
  assert_eq!(
    get(&h, "x-envoy-original-host").as_deref(),
    Some("weighted.com")
  );
}

#[test]
fn header_mutation_levels() {
  let build = |most_specific_wins: bool| {
    let mut r = route(prefix("/"), to("c"));
    r.request_headers_to_add = vec![header(
      "x-level",
      "route",
      HeaderAppendAction::OverwriteIfExistsOrAdd,
    )];
    r.response_headers_to_add = vec![header(
      "x-level",
      "route",
      HeaderAppendAction::OverwriteIfExistsOrAdd,
    )];
    let mut v = vhost("vh", &["*"], vec![r]);
    v.request_headers_to_add = vec![header(
      "x-level",
      "vhost",
      HeaderAppendAction::OverwriteIfExistsOrAdd,
    )];
    v.response_headers_to_remove = vec!["x-level".to_string()];
    let mut rc = config(vec![v]);
    rc.request_headers_to_add = vec![header(
      "x-level",
      "global",
      HeaderAppendAction::OverwriteIfExistsOrAdd,
    )];
    rc.most_specific_header_mutations_wins = most_specific_wins;
    RouteTable::new(&rc).unwrap()
  };
  let level = |t: &RouteTable| {
    let mut h = req("a", "/");
    decide(t, &mut h);
    get(&h, "x-level")
  };
  assert_eq!(level(&build(false)).as_deref(), Some("global"));
  assert_eq!(level(&build(true)).as_deref(), Some("route"));
  let response = |t: &RouteTable| {
    let h = req("a", "/");
    let s = t.route(&h, 0).unwrap();
    let mut r = HeaderMap::new();
    t.finalize_response_headers(&s, &mut r, &h, &StreamInfo::default());
    get(&r, "x-level")
  };
  assert_eq!(
    response(&build(false)),
    None,
    "the vhost removes what the route added"
  );
  assert_eq!(response(&build(true)).as_deref(), Some("route"));
}

#[test]
fn a_route_that_does_not_forward_has_no_cluster() {
  use crate::downstream::scoped;
  use crate::downstream::tests::FakeConnection;
  use envoy_types::pb::envoy::config::route::v3::{FilterAction, NonForwardingAction};
  for action in [
    Action::NonForwardingAction(NonForwardingAction::default()),
    Action::FilterAction(FilterAction::default()),
  ] {
    let mut r = route(prefix("/"), action);
    r.request_headers_to_add = vec![add("x-added", "1")];
    let t = one_route(r);
    let mut h = req("a", "/");
    let mut connection = FakeConnection {
      missing_clusters: vec![String::new()],
      ..FakeConnection::default()
    };
    scoped(&mut connection, || {
      assert_eq!(
        decide(&t, &mut h),
        Decision::Reply {
          status: 503,
          body: Vec::new(),
          headers: Vec::new(),
          details: "cluster_not_found",
        }
      );
    });
  }
}

#[test]
fn a_missing_cluster_is_replied_to_before_the_route_changes_the_request() {
  use crate::downstream::scoped;
  use crate::downstream::tests::FakeConnection;
  let mut r = route(
    prefix("/"),
    forward(|a| a.cluster_not_found_response_code = ClusterNotFoundResponseCode::NotFound as i32),
  );
  r.request_headers_to_add = vec![add("x-added", "1")];
  let t = one_route(r);
  let mut h = req("a", "/");
  h.add(b"x-envoy-retry-on", b"bogus");
  let before = h.clone();
  let strict = RouterSettings {
    strict_check_headers: vec![StrictHeader::RetryOn],
    ..RouterSettings::default()
  };
  let mut connection = FakeConnection {
    missing_clusters: vec!["c".to_string()],
    ..FakeConnection::default()
  };
  scoped(&mut connection, || {
    assert_eq!(
      decide_with(&t, &mut h, &strict),
      Decision::Reply {
        status: 404,
        body: Vec::new(),
        headers: Vec::new(),
        details: "cluster_not_found",
      }
    );
  });
  assert_eq!(h, before);
  let mut connection = FakeConnection::default();
  scoped(&mut connection, || {
    assert!(matches!(decide(&t, &mut h), Decision::Forward { .. }));
  });
  assert_eq!(h.get(b"x-added"), Some(&b"1"[..]));
}

#[test]
fn the_virtual_host_is_picked_even_when_none_of_its_routes_match() {
  let t = table(vec![
    vhost("first", &["a"], vec![route(prefix("/x"), to("c"))]),
    vhost("second", &["*"], vec![route(prefix("/"), to("c"))]),
  ]);
  let (picked, selected) = t.pick(
    &req("a", "/y"),
    0,
    ConnectionMatch::default(),
    StreamMatch::none(),
  );
  assert_eq!(picked.map(|v| t.virtual_host_name(v)), Some("first"));
  assert!(selected.is_none());
  let mut no_proto = req("a", "/x");
  no_proto.remove(b"x-forwarded-proto");
  let (picked, selected) = t.pick(
    &no_proto,
    0,
    ConnectionMatch::default(),
    StreamMatch::none(),
  );
  assert_eq!(picked.map(|v| t.virtual_host_name(v)), Some("first"));
  assert!(selected.is_none());
  let only = table(vec![vhost("only", &["a"], vec![])]);
  let (picked, selected) = only.pick(
    &req("b", "/"),
    0,
    ConnectionMatch::default(),
    StreamMatch::none(),
  );
  assert!(picked.is_none() && selected.is_none());
}

#[test]
fn cluster_not_found_status() {
  let status = |code: ClusterNotFoundResponseCode| {
    let t = one_route(route(
      prefix("/"),
      forward(|a| a.cluster_not_found_response_code = code as i32),
    ));
    let s = t.route(&req("a", "/"), 0).unwrap();
    t.cluster_not_found_status(&s)
  };
  assert_eq!(status(ClusterNotFoundResponseCode::ServiceUnavailable), 503);
  assert_eq!(status(ClusterNotFoundResponseCode::NotFound), 404);
  assert_eq!(
    status(ClusterNotFoundResponseCode::InternalServerError),
    500
  );
}

#[test]
fn update_authority_without_a_host() {
  let mut h = HeaderMap::new();
  update_authority(&mut h, b"new", true, true);
  assert_eq!(get(&h, ":authority").as_deref(), Some("new"));
  assert!(!h.contains(b"x-envoy-original-host") && !h.contains(b"x-forwarded-host"));
  assert_eq!(request_host("", "http", "https", ""), "");
  assert_eq!(port_start("a:b]"), None);
  assert_eq!(port_start("::1"), Some(1));
}

#[test]
fn vhost_header_replaces_the_authority() {
  let mut rc = config(vec![
    vhost("a", &["a.com"], vec![route(prefix("/"), to("a"))]),
    vhost("default", &["*"], vec![route(prefix("/"), to("d"))]),
  ]);
  let t = RouteTable::new(&rc).unwrap();
  let mut h = req("a.com", "/");
  assert_eq!(t.route(&h, 0).unwrap().vhost, 0);
  h.remove(b":authority");
  assert!(
    t.route(&h, 0).is_none(),
    "no authority means no virtual host"
  );
  rc.vhost_header = "X-Vhost".to_string();
  let t = RouteTable::new(&rc).unwrap();
  let mut h = req("other.com", "/");
  assert!(t.route(&h, 0).is_none(), "the header must be present");
  h.add(b"x-vhost", b"A.com");
  assert_eq!(t.route(&h, 0).unwrap().vhost, 0);
  h.set(b"x-vhost", b"");
  assert_eq!(t.route(&h, 0).unwrap().vhost, 1);
}

#[test]
fn route_rewrite_errors() {
  let err = |f: fn(&mut RouteAction)| {
    RouteTable::new(&config(vec![vhost(
      "vh",
      &["*"],
      vec![route(prefix("/"), forward(f))],
    )]))
    .err()
    .unwrap()
  };
  assert!(err(|a| a.path_rewrite_policy = Some(Default::default()))
    .ends_with("Didn't find a registered implementation for '' with type URL: ''"));
  let only_one = "Specify only one of prefix_rewrite, regex_rewrite or path_rewrite_policy";
  assert!(err(|a| {
    a.path_rewrite = "/x".to_string();
    a.prefix_rewrite = "/y".to_string();
  })
  .ends_with(only_one));
  assert!(err(|a| {
    a.prefix_rewrite = "/y".to_string();
    a.regex_rewrite = Some(Default::default());
  })
  .ends_with(only_one));
  assert!(err(|a| a.path_rewrite = "/%NOPE%".to_string())
    .ends_with("Failed to create path rewrite formatter: Not supported field in StreamInfo: NOPE"));
  assert!(err(|a| {
    a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewrite("%NOPE%".to_string()))
  })
  .ends_with("Failed to create host rewrite formatter: Not supported field in StreamInfo: NOPE"));
}

#[test]
fn virtual_host_matchers() {
  use envoy_types::pb::envoy::config::route::v3::RouteList;
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::{on_match, OnMatch};
  use match_tree::tests::{exact, list, typed};
  use prost::Message;
  let action = |routes: Vec<RouteProto>| {
    let l = with(|l: &mut RouteList| l.routes = routes);
    with(|o: &mut OnMatch| {
      o.on_match = Some(on_match::OnMatch::Action(typed(
        "routes",
        "type.googleapis.com/envoy.config.route.v3.RouteList".to_string(),
        l.encode_to_vec(),
      )))
    })
  };
  let mut vh = vhost("vh", &["*"], vec![]);
  vh.matcher = Some(list(
    vec![(
      exact("x-tenant", "a"),
      action(vec![
        route(prefix("/api"), to("api")),
        route(prefix("/"), to("a")),
      ]),
    )],
    Some(action(vec![route(prefix("/static"), to("static"))])),
  ));
  let t = table(vec![vh.clone()]);
  let cluster = |path: &str, tenant: Option<&str>| {
    let mut h = req("a.com", path);
    if let Some(v) = tenant {
      h.add(b"x-tenant", v.as_bytes());
    }
    t.route(&h, 0)
      .and_then(|s| s.cluster)
      .map(|c| c.to_string())
  };
  assert_eq!(cluster("/api/x", Some("a")).as_deref(), Some("api"));
  assert_eq!(cluster("/x", Some("a")).as_deref(), Some("a"));
  assert_eq!(cluster("/static/x", None).as_deref(), Some("static"));
  // The routes of the action still have their own matches.
  assert_eq!(cluster("/x", None), None);
  assert_eq!(cluster("/x", Some("b")), None);

  let err = |vh: VirtualHostProto| RouteTable::new(&config(vec![vh])).err().unwrap();
  let mut both = vh.clone();
  both.routes = vec![route(prefix("/"), to("c"))];
  assert!(err(both).ends_with("cannot set both matcher and routes on virtual host"));
  let mut bad_route = vh;
  bad_route.matcher = Some(list(
    vec![(
      exact("x-tenant", "a"),
      action(vec![with(|r: &mut RouteProto| {
        r.name = "nomatch".to_string()
      })]),
    )],
    None,
  ));
  assert!(err(bad_route).ends_with("route 'nomatch': match is required"));
}

#[test]
fn tls_context_matches() {
  use envoy_types::pb::envoy::config::route::v3::route_match::TlsContextMatchOptions;
  let presented = |v: bool| {
    route_with(
      prefix("/"),
      to(if v { "mtls" } else { "plain" }),
      move |m| {
        m.tls_context = Some(with(|t: &mut TlsContextMatchOptions| {
          t.presented = Some(with(|b: &mut BoolValue| b.value = v));
        }))
      },
    )
  };
  let t = one_route(presented(true));
  let h = req("a.com", "/");
  assert!(t.route(&h, 0).is_none());
  let mtls = ConnectionMatch {
    peer_certificate_presented: true,
    ..Default::default()
  };
  assert_eq!(
    t.route_on(&h, 0, mtls, StreamMatch::none())
      .unwrap()
      .cluster
      .as_deref(),
    Some("mtls")
  );
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![presented(false), presented(true)],
  )]);
  assert_eq!(t.route(&h, 0).unwrap().cluster.as_deref(), Some("plain"));
  assert_eq!(
    t.route_on(&h, 0, mtls, StreamMatch::none())
      .unwrap()
      .cluster
      .as_deref(),
    Some("mtls")
  );
  // An empty tls_context matches any connection.
  let t = one_route(route_with(prefix("/"), to("c"), |m| {
    m.tls_context = Some(Default::default())
  }));
  assert!(t.route(&h, 0).is_some());

  let err = |f: fn(&mut RouteMatch)| {
    RouteTable::new(&config(vec![vhost(
      "vh",
      &["*"],
      vec![route_with(prefix("/"), to("c"), f)],
    )]))
    .err()
    .unwrap()
  };
  assert!(err(|m| {
    m.tls_context = Some(with(|t: &mut TlsContextMatchOptions| {
      t.validated = Some(Default::default())
    }))
  })
  .ends_with("tls_context.validated is not supported yet"));
  assert!(err(|m| m.dynamic_metadata = vec![Default::default()])
    .ends_with("metadata matcher has no filter"));
  assert!(
    err(|m| m.filter_state = vec![Default::default()]).ends_with("filter_state matcher has no key")
  );
}

mod metadata_matches {
  use super::*;
  use crate::metadata;
  use envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::{path_segment, PathSegment};
  use envoy_types::pb::envoy::r#type::matcher::v3::value_matcher::{MatchPattern as V, NullMatch};
  use envoy_types::pb::envoy::r#type::matcher::v3::{
    double_matcher,
    list_matcher,
    DoubleMatcher,
    ListMatcher,
    MetadataMatcher as MetadataMatcherProto,
    OrMatcher,
    ValueMatcher as ValueMatcherProto,
  };
  use envoy_types::pb::envoy::r#type::v3::DoubleRange;
  use envoy_types::pb::google::protobuf::value::Kind;
  use envoy_types::pb::google::protobuf::{ListValue, NullValue, Struct};
  use matcher::{MetadataMatcher, ValueMatcher};

  fn value_matcher(p: V) -> ValueMatcherProto {
    with(|v: &mut ValueMatcherProto| v.match_pattern = Some(p))
  }

  fn string(s: &str) -> V {
    V::StringMatch(with(|m: &mut StringMatcherProto| {
      m.match_pattern = Some(MatchPattern::Exact(s.into()))
    }))
  }

  fn double(p: double_matcher::MatchPattern) -> V {
    V::DoubleMatch(with(|d: &mut DoubleMatcher| d.match_pattern = Some(p)))
  }

  fn metadata_matcher(path: &[&str], v: V, invert: bool) -> MetadataMatcherProto {
    with(|m: &mut MetadataMatcherProto| {
      m.filter = "ns".into();
      m.path = path
        .iter()
        .map(|k| {
          with(|s: &mut PathSegment| s.segment = Some(path_segment::Segment::Key(k.to_string())))
        })
        .collect();
      m.value = Some(value_matcher(v));
      m.invert = invert;
    })
  }

  fn sample() -> Metadata {
    let mut m = Metadata::default();
    metadata::set(&mut m, "ns", "s", Kind::StringValue("v".into()));
    metadata::set(&mut m, "ns", "n", Kind::NumberValue(2.0));
    metadata::set(&mut m, "ns", "b", Kind::BoolValue(true));
    metadata::set(
      &mut m,
      "ns",
      "null",
      Kind::NullValue(NullValue::NullValue as i32),
    );
    metadata::set(
      &mut m,
      "ns",
      "l",
      Kind::ListValue(with(|l: &mut ListValue| {
        l.values
          .push(metadata::value(Kind::StringValue("x".into())));
        l.values.push(metadata::value(Kind::NumberValue(5.0)));
      })),
    );
    metadata::set(
      &mut m,
      "ns",
      "st",
      Kind::StructValue(with(|s: &mut Struct| {
        s.fields.insert(
          "inner".into(),
          metadata::value(Kind::StringValue("deep".into())),
        );
      })),
    );
    m
  }

  #[test]
  fn values_match_by_kind() {
    let m = sample();
    let check = |path: &[&str], v: V| {
      MetadataMatcher::new(&metadata_matcher(path, v, false))
        .unwrap()
        .matches(&m)
    };
    assert!(check(&["s"], string("v")));
    assert!(!check(&["s"], string("w")));
    assert!(!check(&["n"], string("2")));
    assert!(check(
      &["n"],
      double(double_matcher::MatchPattern::Exact(2.0))
    ));
    let range = |start, end| {
      double(double_matcher::MatchPattern::Range(with(
        |r: &mut DoubleRange| {
          r.start = start;
          r.end = end;
        },
      )))
    };
    assert!(check(&["n"], range(2.0, 3.0)));
    assert!(!check(&["n"], range(1.0, 2.0)), "the end is excluded");
    assert!(!check(&["s"], range(0.0, 9.0)));
    assert!(check(&["b"], V::BoolMatch(true)));
    assert!(!check(&["b"], V::BoolMatch(false)));
    assert!(!check(&["s"], V::BoolMatch(true)));
    assert!(check(&["null"], V::NullMatch(NullMatch::default())));
    assert!(!check(&["missing"], V::NullMatch(NullMatch::default())));
    assert!(check(&["s"], V::PresentMatch(true)));
    assert!(check(&["st"], V::PresentMatch(true)));
    assert!(!check(&["missing"], V::PresentMatch(true)));
    assert!(!check(&["s"], V::PresentMatch(false)));
    assert!(!check(&["missing"], V::PresentMatch(false)));
    let list = |v: V| {
      V::ListMatch(Box::new(with(|l: &mut ListMatcher| {
        l.match_pattern = Some(list_matcher::MatchPattern::OneOf(Box::new(value_matcher(
          v,
        ))))
      })))
    };
    assert!(check(&["l"], list(string("x"))));
    assert!(check(
      &["l"],
      list(double(double_matcher::MatchPattern::Exact(5.0)))
    ));
    assert!(!check(&["l"], list(string("y"))));
    assert!(!check(&["s"], list(string("v"))));
    let or = |a: V, b: V| {
      V::OrMatch(with(|o: &mut OrMatcher| {
        o.value_matchers = vec![value_matcher(a), value_matcher(b)]
      }))
    };
    assert!(check(&["s"], or(string("w"), string("v"))));
    assert!(!check(&["s"], or(string("w"), V::BoolMatch(true))));
    assert!(check(&["st", "inner"], string("deep")));
    assert!(!check(&["st", "inner", "more"], V::PresentMatch(true)));
    assert!(!check(&["s", "inner"], V::PresentMatch(true)));
    let inverted = MetadataMatcher::new(&metadata_matcher(&["s"], string("w"), true)).unwrap();
    assert!(inverted.matches(&m));
    assert!(inverted.matches(&Metadata::default()));
  }

  #[test]
  fn malformed_matchers_are_refused() {
    let err = |m: MetadataMatcherProto| MetadataMatcher::new(&m).unwrap_err();
    assert_eq!(err(Default::default()), "metadata matcher has no filter");
    let mut m = metadata_matcher(&[], string("v"), false);
    assert_eq!(err(m.clone()), "metadata matcher has no path");
    m.path = vec![PathSegment::default()];
    assert_eq!(err(m), "metadata matcher path segment has no key");
    let mut m = metadata_matcher(&["s"], string("v"), false);
    m.value = None;
    assert_eq!(err(m), "metadata matcher has no value matcher");
    let value_err = |p: Option<V>| {
      ValueMatcher::new(&with(|v: &mut ValueMatcherProto| v.match_pattern = p)).unwrap_err()
    };
    assert_eq!(value_err(None), "value matcher has no pattern");
    assert_eq!(
      value_err(Some(V::DoubleMatch(DoubleMatcher::default()))),
      "double matcher has no pattern"
    );
    assert_eq!(
      value_err(Some(V::ListMatch(Box::default()))),
      "list matcher has no pattern"
    );
    assert_eq!(
      value_err(Some(V::OrMatch(with(|o: &mut OrMatcher| {
        o.value_matchers = vec![value_matcher(string("v"))]
      })))),
      "or_match needs at least 2 value matchers"
    );
  }

  #[test]
  fn routes_match_the_dynamic_metadata() {
    let t = table(vec![vhost(
      "vh",
      &["*"],
      vec![
        route_with(prefix("/"), to("tagged"), |m| {
          m.dynamic_metadata = vec![
            metadata_matcher(&["s"], string("v"), false),
            metadata_matcher(&["b"], V::BoolMatch(true), false),
          ]
        }),
        route(prefix("/"), to("plain")),
      ],
    )]);
    let h = req("a.com", "/");
    let pick = |m: &Metadata| {
      let stream = StreamMatch {
        dynamic_metadata: m,
        filter_state: None,
      };
      t.route_on(&h, 0, ConnectionMatch::default(), stream)
        .unwrap()
        .cluster
        .unwrap()
        .to_string()
    };
    assert_eq!(pick(&sample()), "tagged");
    assert_eq!(pick(&Metadata::default()), "plain");
    let mut partial = Metadata::default();
    metadata::set(&mut partial, "ns", "s", Kind::StringValue("v".into()));
    assert_eq!(pick(&partial), "plain", "every matcher must match");
    assert_eq!(t.route(&h, 0).unwrap().cluster.unwrap().as_ref(), "plain");
  }
}

mod filter_state_matches {
  use super::*;
  use crate::downstream::scoped;
  use crate::downstream::tests::FakeConnection;
  use crate::filter_state::{FilterState, LifeSpan, ModuleObject, Object};
  use envoy_types::pb::envoy::r#type::matcher::v3::{
    filter_state_matcher,
    AddressMatcher,
    FilterStateMatcher as FilterStateMatcherProto,
  };
  use envoy_types::pb::xds::core::v3::CidrRange;
  use matcher::FilterStateMatcher;

  fn exact(key: &str, value: &str) -> FilterStateMatcherProto {
    with(|m: &mut FilterStateMatcherProto| {
      m.key = key.into();
      m.matcher = Some(filter_state_matcher::Matcher::StringMatch(with(
        |s: &mut StringMatcherProto| s.match_pattern = Some(MatchPattern::Exact(value.into())),
      )));
    })
  }

  #[test]
  fn objects_match_by_their_serialization() {
    let m = FilterStateMatcher::new(&exact("k", "v")).unwrap();
    let mut s = FilterState::default();
    assert!(!m.matches(None));
    assert!(!m.matches(Some(&s)));
    assert!(s.set("k", Object::Bytes(b"v".to_vec()), LifeSpan::FilterChain));
    assert!(m.matches(Some(&s)));
    assert!(s.set("k", Object::Bytes(b"w".to_vec()), LifeSpan::FilterChain));
    assert!(!m.matches(Some(&s)));
    let typed = FilterStateMatcher::new(&exact("t", "v")).unwrap();
    assert!(s.set("t", Object::Typed(b"v".to_vec()), LifeSpan::Request));
    assert!(typed.matches(Some(&s)));
    // A module's object cannot be serialized, so it never matches.
    let module = FilterStateMatcher::new(&exact("m", "")).unwrap();
    let object = Object::Module(std::sync::Arc::new(ModuleObject {
      ptr: std::ptr::null_mut(),
      destructor: None,
    }));
    assert!(s.set("m", object, LifeSpan::FilterChain));
    assert!(!module.matches(Some(&s)));
    // The connection's objects match too.
    let conn = FilterStateMatcher::new(&exact("conn", "c")).unwrap();
    let mut connection = FakeConnection::default();
    connection.typed.insert("conn".into(), b"c".to_vec());
    assert!(!conn.matches(Some(&s)));
    scoped(&mut connection, || assert!(conn.matches(Some(&s))));
  }

  #[test]
  fn malformed_matchers_are_refused() {
    let error = |m: FilterStateMatcherProto| FilterStateMatcher::new(&m).unwrap_err();
    assert_eq!(error(exact("", "v")), "filter_state matcher has no key");
    let mut none = exact("k", "v");
    none.matcher = None;
    assert_eq!(error(none), "filter_state matcher has no matcher");
    let mut address = exact("k", "v");
    address.matcher = Some(filter_state_matcher::Matcher::AddressMatch(with(
      |a: &mut AddressMatcher| a.ranges = vec![CidrRange::default()],
    )));
    assert_eq!(
      error(address),
      "filter_state address_match is not supported yet"
    );
    let mut bad = exact("k", "v");
    bad.matcher = Some(filter_state_matcher::Matcher::StringMatch(
      StringMatcherProto::default(),
    ));
    assert_eq!(error(bad), "string matcher has no pattern");
  }

  #[test]
  fn routes_match_the_filter_state() {
    let t = table(vec![vhost(
      "vh",
      &["*"],
      vec![
        route_with(prefix("/"), to("tagged"), |m| {
          m.filter_state = vec![exact("a", "1"), exact("b", "2")]
        }),
        route(prefix("/"), to("plain")),
      ],
    )]);
    let h = req("a.com", "/");
    let pick = |s: &FilterState| {
      let stream = StreamMatch {
        dynamic_metadata: crate::metadata::empty(),
        filter_state: Some(s),
      };
      t.route_on(&h, 0, ConnectionMatch::default(), stream)
        .unwrap()
        .cluster
        .unwrap()
        .to_string()
    };
    let mut s = FilterState::default();
    assert_eq!(pick(&s), "plain");
    s.set("a", Object::Bytes(b"1".to_vec()), LifeSpan::FilterChain);
    assert_eq!(pick(&s), "plain", "every matcher must match");
    s.set("b", Object::Bytes(b"2".to_vec()), LifeSpan::FilterChain);
    assert_eq!(pick(&s), "tagged");
    assert_eq!(t.route(&h, 0).unwrap().cluster.unwrap().as_ref(), "plain");
  }
}

fn template(t: &str) -> PathSpecifier {
  PathSpecifier::PathMatchPolicy(uri_template::tests::matcher_config(t))
}

#[test]
fn path_template_routes() {
  let t = one_route(route(template("/videos/{id}/{lang=**}.vtt"), to("c")));
  let matches = |path: &str| t.route(&req("a.com", path), 0).is_some();
  assert!(matches("/videos/1/en/us.vtt"));
  // The query and fragment are not matched, and neither case nor path parameters are folded.
  assert!(matches("/videos/1/en.vtt?a=/b.txt"));
  assert!(matches("/videos/1/en.vtt#x"));
  assert!(matches("/videos/1;p/en.vtt"));
  assert!(!matches("/Videos/1/en.vtt"));
  assert!(!matches("/videos/1/en.txt"));
  assert!(!matches("/videos/en.vtt"));

  let rewrite = |r: &str, path: &str| {
    let r = r.to_string();
    let t = one_route(route(
      template("/videos/{id}/{lang=**}.vtt"),
      forward(move |a| a.path_rewrite_policy = Some(uri_template::tests::rewrite_config(&r))),
    ));
    let mut h = req("a.com", path);
    assert!(matches!(decide(&t, &mut h), Decision::Forward { .. }));
    (get(&h, ":path"), get(&h, "x-envoy-original-path"))
  };
  assert_eq!(
    rewrite("/{lang}/{id}.srt", "/videos/1/en/us.vtt?q=1#f"),
    (
      Some("/en/us/1.srt?q=1#f".to_string()),
      Some("/videos/1/en/us.vtt?q=1#f".to_string())
    )
  );
  assert_eq!(
    rewrite("/{lang}", "/videos/1/.vtt"),
    (Some("/".to_string()), Some("/videos/1/.vtt".to_string()))
  );
}

#[test]
fn path_template_errors() {
  let err = |path: PathSpecifier, action: Action| {
    RouteTable::new(&config(vec![vhost(
      "vh",
      &["*"],
      vec![route(path, action)],
    )]))
    .err()
    .unwrap()
  };
  let policy = |p: &str| Some(uri_template::tests::rewrite_config(p));
  assert!(err(
    template("/{a}"),
    forward(|a| a.prefix_rewrite = "/x".to_string())
  )
  .ends_with("Cannot use prefix_rewrite with matcher extension"));
  assert!(err(
    template("/{a}"),
    Action::Redirect(with(|r: &mut RedirectAction| {
      r.path_rewrite_specifier = Some(PathRewriteSpecifier::PrefixRewrite("/x".to_string()))
    }))
  )
  .ends_with("Cannot use redirect.prefix_rewrite with path_match_policy"));
  assert!(err(
    prefix("/"),
    forward(|a| a.path_rewrite_policy = policy("/{a}"))
  )
  .ends_with(
    "unable to use envoy.path.rewrite.uri_template.uri_template_rewriter extension without \
     envoy.path.match.uri_template.uri_template_matcher extension"
  ));
  assert!(err(
    template("/{a}"),
    forward(|a| a.path_rewrite_policy = policy("/{b}"))
  )
  .ends_with("mismatch between variables in path_match_policy /{a} and path_rewrite_policy /{b}"));
  assert!(err(
    template("/{a}"),
    forward(|a| {
      a.path_rewrite_policy = policy("/{a}");
      a.regex_rewrite = Some(Default::default());
    })
  )
  .ends_with("Specify only one of prefix_rewrite, regex_rewrite or path_rewrite_policy"));
  assert!(err(template("/{a"), to("c")).contains("path_match_policy.path_template /{a is invalid"));
}

#[test]
fn formatted_path_and_host_rewrites() {
  let run = |f: fn(&mut RouteAction), path: &str| {
    let mut proto = route(prefix("/api"), forward(f));
    proto.name = "r1".to_string();
    proto.request_headers_to_add = vec![add("x-added", "added")];
    let t = one_route(proto);
    let mut h = req("orig.com", path);
    h.add(b"x-v", b"v2");
    assert!(matches!(decide(&t, &mut h), Decision::Forward { .. }));
    h
  };
  // The new path keeps the query and fragment, and sees headers the route added.
  let h = run(
    |a| a.path_rewrite = "/new/%REQ(x-v)%/%REQ(x-added)%/%ROUTE_NAME%".to_string(),
    "/api/x?q=1#f",
  );
  assert_eq!(get(&h, ":path").as_deref(), Some("/new/v2/added/r1?q=1#f"));
  assert_eq!(
    get(&h, "x-envoy-original-path").as_deref(),
    Some("/api/x?q=1#f")
  );
  let h = run(
    |a| a.path_rewrite = "/p%REQ(x-missing)%".to_string(),
    "/api/x#f?q",
  );
  assert_eq!(get(&h, ":path").as_deref(), Some("/p#f?q"));
  // An empty result keeps the path.
  let h = run(
    |a| a.path_rewrite = "%REQ(x-missing)%".to_string(),
    "/api/x",
  );
  assert_eq!(get(&h, ":path").as_deref(), Some("/api/x"));
  assert_eq!(get(&h, "x-envoy-original-path"), None);

  let h = run(
    |a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewrite(
        "%REQ(x-v)%.example.com".to_string(),
      ))
    },
    "/api",
  );
  assert_eq!(get(&h, ":authority").as_deref(), Some("v2.example.com"));
  assert_eq!(
    get(&h, "x-envoy-original-host").as_deref(),
    Some("orig.com")
  );
  // Without omitting empty values, a missing header is `-`.
  let h = run(
    |a| {
      a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewrite(
        "h-%REQ(x-missing)%".to_string(),
      ))
    },
    "/api",
  );
  assert_eq!(get(&h, ":authority").as_deref(), Some("h--"));
  let h = run(
    |a| a.host_rewrite_specifier = Some(HostRewriteSpecifier::HostRewrite(String::new())),
    "/api",
  );
  assert_eq!(get(&h, ":authority").as_deref(), Some("orig.com"));
}

#[test]
fn formatted_redirect_paths() {
  let t = redirect_route(|r| {
    r.host_redirect = "new.com".to_string();
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::PathRewrite(
      "/v/%REQ(x-v)%".to_string(),
    ));
  });
  let mut h = req("a.com", "/old/x?q");
  h.add(b"x-v", b"2");
  assert_eq!(location(&t, &mut h), "http://new.com/v/2?q");
  let t = redirect_route(|r| {
    r.strip_query = true;
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::PathRewrite(
      "/v?%REQ(x-v)%".to_string(),
    ));
  });
  let mut h = req("a.com", "/old/x?q");
  h.add(b"x-v", b"2");
  assert_eq!(location(&t, &mut h), "http://a.com/v?2");
  // An empty path keeps the request's.
  let t = redirect_route(|r| {
    r.path_rewrite_specifier = Some(PathRewriteSpecifier::PathRewrite(
      "%REQ(x-missing)%".to_string(),
    ));
  });
  assert_eq!(
    location(&t, &mut req("a.com", "/old/x?q")),
    "http://a.com/old/x?q"
  );
  let err = RouteTable::new(&config(vec![vhost(
    "vh",
    &["*"],
    vec![route(
      prefix("/"),
      Action::Redirect(with(|r: &mut RedirectAction| {
        r.path_rewrite_specifier = Some(PathRewriteSpecifier::PathRewrite("%NOPE%".to_string()))
      })),
    )],
  )]))
  .err()
  .unwrap();
  assert!(
    err.ends_with(
      "Failed to create path_rewrite formatter: Not supported field in StreamInfo: NOPE"
    ),
    "{err}"
  );
}

#[test]
fn attempt_count_headers() {
  let mut vh = vhost(
    "vh",
    &["*"],
    vec![
      route(
        prefix("/direct"),
        Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
      ),
      with(|r: &mut RouteProto| {
        *r = route(prefix("/"), to("c"));
        r.request_headers_to_add = vec![add("x-seen", "%REQ(x-envoy-attempt-count)%")];
      }),
    ],
  );
  vh.include_request_attempt_count = true;
  vh.include_attempt_count_in_response = true;
  let t = table(vec![vh.clone()]);
  let settings = RouterSettings {
    suppress_envoy_headers: true,
    ..Default::default()
  };
  let mut h = req("a", "/");
  h.add(b"x-envoy-attempt-count", b"7");
  decide_with(&t, &mut h, &settings);
  assert_eq!(get(&h, "x-envoy-attempt-count").as_deref(), Some("1"));
  assert_eq!(get(&h, "x-seen").as_deref(), Some("1"));
  let s = t.route(&h, 0).unwrap();
  assert!(t.attempt_count_in_response(&s));

  let mut h = req("a", "/direct");
  decide(&t, &mut h);
  assert_eq!(get(&h, "x-envoy-attempt-count"), None);
  let s = t.route(&h, 0).unwrap();
  assert!(!t.attempt_count_in_response(&s));

  vh.include_request_attempt_count = false;
  vh.include_attempt_count_in_response = false;
  let t = table(vec![vh]);
  let mut h = req("a", "/");
  h.add(b"x-envoy-attempt-count", b"7");
  decide(&t, &mut h);
  assert_eq!(get(&h, "x-envoy-attempt-count").as_deref(), Some("7"));
  assert!(!t.attempt_count_in_response(&t.route(&h, 0).unwrap()));
}

#[test]
fn strict_header_checks() {
  let t = table(vec![vhost(
    "vh",
    &["*"],
    vec![
      route(
        prefix("/direct"),
        Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
      ),
      route(prefix("/"), to("c")),
    ],
  )]);
  let all = RouterSettings {
    strict_check_headers: vec![
      StrictHeader::UpstreamRqTimeoutMs,
      StrictHeader::UpstreamRqPerTryTimeoutMs,
      StrictHeader::MaxRetries,
      StrictHeader::RetryOn,
      StrictHeader::RetryGrpcOn,
    ],
    ..Default::default()
  };
  let check = |path: &str, headers: &[(&str, &str)], settings: &RouterSettings| {
    let mut h = req("a", path);
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    match decide_with(&t, &mut h, settings) {
      Decision::Forward { .. } => None,
      Decision::Reply {
        status,
        body,
        details,
        ..
      } => Some((status, String::from_utf8(body).unwrap(), details)),
    }
  };
  for valid in [
    ("x-envoy-upstream-rq-timeout-ms", " +18446744073709551615 "),
    ("x-envoy-upstream-rq-per-try-timeout-ms", "0"),
    ("x-envoy-max-retries", "3"),
    (
      "x-envoy-retry-on",
      "5xx, gateway-error,,reset-before-request",
    ),
    ("x-envoy-retry-on", ""),
    (
      "x-envoy-retry-grpc-on",
      "cancelled,deadline-exceeded,resource-exhausted",
    ),
    ("x-envoy-retry-grpc-on", " unavailable , internal"),
  ] {
    assert_eq!(check("/", &[valid], &all), None, "{valid:?}");
  }
  for (name, value) in [
    ("x-envoy-upstream-rq-timeout-ms", "18446744073709551616"),
    ("x-envoy-upstream-rq-timeout-ms", "-1"),
    ("x-envoy-upstream-rq-per-try-timeout-ms", "1.5"),
    ("x-envoy-max-retries", ""),
    ("x-envoy-retry-on", "5xx,cancelled"),
    ("x-envoy-retry-on", "5XX"),
    ("x-envoy-retry-grpc-on", "5xx"),
  ] {
    assert_eq!(
      check("/", &[(name, value)], &all),
      Some((
        400,
        format!("invalid header '{name}' with value '{value}'"),
        STRICT_CHECK_DETAILS[StrictHeader::parse(name).unwrap() as usize]
      )),
      "{name}: {value}"
    );
    assert_eq!(
      check("/", &[(name, value)], &RouterSettings::default()),
      None
    );
    assert_eq!(
      check("/direct", &[(name, value)], &all).unwrap().2,
      "direct_response"
    );
  }
  let bad = [("x-envoy-retry-grpc-on", "x"), ("x-envoy-max-retries", "x")];
  assert_eq!(
    check("/", &bad, &all).unwrap().2,
    "request_headers_failed_strict_check{x-envoy-max-retries}",
    "checked in the router's order"
  );
  let only_retry_on = RouterSettings {
    strict_check_headers: vec![StrictHeader::RetryOn],
    ..Default::default()
  };
  assert_eq!(check("/", &bad, &only_retry_on), None);
}

#[test]
fn hedging_on_per_try_timeouts_expects_the_global_timeout() {
  let policy = |hedge: bool| {
    Some(with(|p: &mut HedgePolicy| {
      p.hedge_on_per_try_timeout = hedge
    }))
  };
  let route_with_hedge = |hedge: Option<bool>| {
    route(
      prefix("/"),
      forward(|a| {
        a.timeout = ms(3000);
        a.retry_policy = Some(with(|p: &mut RetryPolicy| p.per_try_timeout = ms(1000)));
        a.hedge_policy = hedge.and_then(policy);
      }),
    )
  };
  let expected = |vh_hedge: Option<bool>, route_hedge: Option<bool>, header: Option<&str>| {
    let mut vh = vhost("vh", &["*"], vec![route_with_hedge(route_hedge)]);
    vh.hedge_policy = vh_hedge.and_then(policy);
    let t = table(vec![vh]);
    let mut h = req("a", "/");
    if let Some(v) = header {
      h.add(b"x-envoy-hedge-on-per-try-timeout", v.as_bytes());
    }
    decide(&t, &mut h);
    assert!(!h.contains(b"x-envoy-hedge-on-per-try-timeout"));
    get(&h, "x-envoy-expected-rq-timeout-ms").unwrap()
  };
  assert_eq!(expected(None, None, None), "1000");
  assert_eq!(expected(Some(true), None, None), "3000");
  assert_eq!(expected(Some(true), Some(false), None), "1000");
  assert_eq!(expected(None, Some(true), None), "3000");
  assert_eq!(expected(None, None, Some("true")), "3000");
  assert_eq!(expected(None, Some(true), Some("false")), "1000");
  assert_eq!(expected(None, Some(true), Some("TRUE")), "3000");
}

#[test]
fn the_router_consumes_its_request_headers() {
  let t = one_route(route(
    prefix("/"),
    forward(|a| a.cluster_specifier = Some(ClusterSpecifier::Cluster("c".to_string()))),
  ));
  let mut h = req("a", "/");
  for name in CONSUMED_HEADERS {
    h.add(name, b"1");
  }
  h.add(b"x-envoy-other", b"1");
  decide(&t, &mut h);
  for name in CONSUMED_HEADERS {
    assert!(!h.contains(name), "{}", String::from_utf8_lossy(name));
  }
  assert!(h.contains(b"x-envoy-other"));
}

fn forwarded(d: Decision) -> (Option<RetryState>, Option<u64>) {
  match d {
    Decision::Forward {
      retry,
      buffer_limit,
      ..
    } => (retry, buffer_limit),
    Decision::Reply { .. } => panic!("replied: {d:?}"),
  }
}

#[test]
fn the_route_retry_policy_wins() {
  let policy = |retry_on: &str| {
    Some(with(|p: &mut RetryPolicy| {
      p.retry_on = retry_on.to_string()
    }))
  };
  let mut vh = vhost(
    "vh",
    &["*"],
    vec![
      route(prefix("/own"), forward(|a| a.retry_policy = policy("5xx"))),
      route(prefix("/none"), forward(|a| a.retry_policy = policy(""))),
      route(prefix("/"), to("c")),
    ],
  );
  vh.retry_policy = policy("reset");
  let t = table(vec![vh]);
  let status = |code: &str| {
    let mut h = HeaderMap::new();
    h.add(b":status", code.as_bytes());
    h
  };
  let (retry, _) = forwarded(decide(&t, &mut req("a", "/own")));
  assert!(retry.unwrap().would_retry_headers(&status("500")));
  assert!(forwarded(decide(&t, &mut req("a", "/none"))).0.is_none());
  let (retry, _) = forwarded(decide(&t, &mut req("a", "/")));
  let retry = retry.unwrap();
  assert!(!retry.would_retry_headers(&status("500")));
  assert!(retry.would_retry_reset(ResetReason::LocalReset, true));
}

#[test]
fn retry_headers_are_read_then_removed() {
  let t = one_route(route(prefix("/"), to("c")));
  let mut h = req("a", "/");
  h.add(b"x-envoy-retry-on", b"5xx");
  h.add(b"x-envoy-retriable-status-codes", b"418");
  let (retry, _) = forwarded(decide(&t, &mut h));
  assert!(retry.is_some());
  assert!(!h.contains(b"x-envoy-retry-on"));
  assert!(!h.contains(b"x-envoy-retriable-status-codes"));
  assert!(forwarded(decide(&t, &mut req("a", "/"))).0.is_none());
}

#[test]
#[allow(deprecated)]
fn request_body_buffer_limits() {
  let limits =
    |vh_new: Option<u64>, vh_old: Option<u32>, r_new: Option<u64>, r_old: Option<u32>| {
      let mut r = route(prefix("/"), to("c"));
      r.request_body_buffer_limit = r_new.map(|v| with(|w: &mut UInt64Value| w.value = v));
      r.per_request_buffer_limit_bytes = r_old.map(|v| with(|w: &mut UInt32Value| w.value = v));
      let mut vh = vhost("vh", &["*"], vec![r]);
      vh.request_body_buffer_limit = vh_new.map(|v| with(|w: &mut UInt64Value| w.value = v));
      vh.per_request_buffer_limit_bytes = vh_old.map(|v| with(|w: &mut UInt32Value| w.value = v));
      let t = table(vec![vh]);
      let mut h = req("a", "/");
      let selected = t.route(&h, 0).unwrap();
      let limit = forwarded(decide(&t, &mut h)).1;
      assert_eq!(t.request_body_buffer_limit(&selected), limit);
      limit
    };
  assert_eq!(limits(None, None, None, None), None);
  assert_eq!(limits(None, Some(4), None, None), Some(4));
  assert_eq!(limits(None, Some(4), None, Some(3)), Some(3));
  assert_eq!(limits(Some(2), Some(4), None, Some(3)), Some(2));
  assert_eq!(limits(Some(2), Some(4), Some(1), Some(3)), Some(1));
}

#[test]
#[allow(deprecated)]
fn only_a_route_that_forwards_has_a_buffer_limit() {
  let mut r = route(
    prefix("/"),
    Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
  );
  r.request_body_buffer_limit = Some(with(|w: &mut UInt64Value| w.value = 9));
  let mut vh = vhost("vh", &["*"], vec![r]);
  vh.per_request_buffer_limit_bytes = Some(with(|w: &mut UInt32Value| w.value = 4));
  let t = table(vec![vh]);
  let selected = t.route(&req("a", "/"), 0).unwrap();
  assert_eq!(t.request_body_buffer_limit(&selected), None);
}

#[test]
fn invalid_retry_policies_are_errors() {
  let bad = Some(with(|p: &mut RetryPolicy| {
    p.retry_back_off = Some(with(|b: &mut retry_policy::RetryBackOff| {
      b.base_interval = ms(10);
      b.max_interval = ms(5);
    }));
  }));
  let r = route(prefix("/"), forward(|a| a.retry_policy = bad.clone()));
  let e = RouteTable::new(&config(vec![vhost("vh", &["*"], vec![r])]))
    .err()
    .unwrap();
  assert!(e.contains("max_interval must greater than or equal"), "{e}");
  let mut vh = vhost("vh", &["*"], vec![]);
  vh.retry_policy = bad;
  assert!(RouteTable::new(&config(vec![vh])).is_err());
}

fn attempt(count: u32, timeout_retry: bool, elapsed_ms: u64) -> Attempt {
  Attempt {
    count,
    timeout_retry,
    elapsed_ms,
  }
}

#[test]
fn retries_tell_the_upstream_what_changed() {
  let mut vh = vhost("vh", &["*"], vec![route(prefix("/"), to("c"))]);
  vh.include_request_attempt_count = true;
  vh.include_is_timeout_retry_header = true;
  let t = table(vec![vh]);
  let mut h = req("a", "/");
  let s = t.route(&h, 0).unwrap();
  let timeouts = Timeouts {
    global_ms: 1000,
    per_try_ms: 300,
    ..Default::default()
  };
  let settings = RouterSettings::default();
  t.prepare_retry(&s, &mut h, &attempt(2, true, 0), &timeouts, &settings);
  assert_eq!(get(&h, "x-envoy-attempt-count").as_deref(), Some("2"));
  assert_eq!(get(&h, "x-envoy-is-timeout-retry").as_deref(), Some("true"));
  assert_eq!(
    get(&h, "x-envoy-expected-rq-timeout-ms").as_deref(),
    Some("300")
  );
  t.prepare_retry(&s, &mut h, &attempt(3, false, 800), &timeouts, &settings);
  assert_eq!(
    get(&h, "x-envoy-is-timeout-retry").as_deref(),
    Some("false")
  );
  assert_eq!(
    get(&h, "x-envoy-expected-rq-timeout-ms").as_deref(),
    Some("200")
  );
  t.prepare_retry(&s, &mut h, &attempt(4, false, 1000), &timeouts, &settings);
  assert_eq!(
    get(&h, "x-envoy-expected-rq-timeout-ms").as_deref(),
    Some("1"),
    "out of time"
  );
  let hedged = Timeouts {
    hedge_on_per_try_timeout: true,
    ..timeouts
  };
  t.prepare_retry(&s, &mut h, &attempt(5, false, 100), &hedged, &settings);
  assert_eq!(
    get(&h, "x-envoy-expected-rq-timeout-ms").as_deref(),
    Some("900")
  );
  let none = Timeouts::default();
  let mut h = req("a", "/");
  let suppress = RouterSettings {
    suppress_envoy_headers: true,
    ..Default::default()
  };
  t.prepare_retry(&s, &mut h, &attempt(2, false, 0), &timeouts, &suppress);
  assert!(!h.contains(b"x-envoy-expected-rq-timeout-ms"));
  t.prepare_retry(&s, &mut h, &attempt(2, false, 0), &none, &settings);
  assert!(!h.contains(b"x-envoy-expected-rq-timeout-ms"));

  let t = one_route(route(prefix("/"), to("c")));
  let mut h = req("a", "/");
  let s = t.route(&h, 0).unwrap();
  t.prepare_retry(&s, &mut h, &attempt(2, true, 0), &none, &settings);
  assert!(!h.contains(b"x-envoy-attempt-count"));
  assert!(!h.contains(b"x-envoy-is-timeout-retry"));
}

fn max_duration(
  f: impl FnOnce(&mut envoy_types::pb::envoy::config::route::v3::route_action::MaxStreamDuration),
) -> RouteTable {
  one_route(route(
    prefix("/"),
    forward(|a| a.max_stream_duration = Some(with(f))),
  ))
}

fn grpc_req(timeout: Option<&str>) -> HeaderMap {
  let mut h = req("a", "/");
  h.add(b"content-type", b"application/grpc");
  if let Some(t) = timeout {
    h.add(b"grpc-timeout", t.as_bytes());
  }
  h
}

fn stream_duration(
  t: &RouteTable,
  h: &mut HeaderMap,
  hcm_max: u64,
  exists: bool,
) -> StreamDuration {
  let s = t.route(h, 0).unwrap();
  t.stream_duration(&s, h, hcm_max, exists)
}

#[test]
fn stream_durations() {
  let plain = one_route(route(prefix("/"), to("c")));
  assert!(!plain.has_max_stream_durations());
  let mut h = req("a", "/");
  assert_eq!(
    stream_duration(&plain, &mut h, 0, false),
    StreamDuration::Disable
  );
  assert_eq!(
    stream_duration(&plain, &mut h, 700, true),
    StreamDuration::Arm(700)
  );
  let mut h = grpc_req(Some("5S"));
  assert_eq!(
    stream_duration(&plain, &mut h, 700, true),
    StreamDuration::Arm(700),
    "grpc-timeout needs grpc_timeout_header_max"
  );
  assert_eq!(get(&h, "grpc-timeout").as_deref(), Some("5S"));

  let direct = one_route(route(
    prefix("/"),
    Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
  ));
  assert_eq!(
    stream_duration(&direct, &mut req("a", "/"), 700, true),
    StreamDuration::Keep
  );

  let t = max_duration(|d| d.max_stream_duration = ms(300));
  assert!(t.has_max_stream_durations());
  assert_eq!(
    stream_duration(&t, &mut req("a", "/"), 700, true),
    StreamDuration::Arm(300)
  );
  let mut h = grpc_req(None);
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(300)
  );
  assert_eq!(
    get(&h, "grpc-timeout").as_deref(),
    Some("300m"),
    "the upstream learns it"
  );

  let t = max_duration(|d| d.max_stream_duration = ms(0));
  assert_eq!(
    stream_duration(&t, &mut req("a", "/"), 700, true),
    StreamDuration::Disable
  );
  let mut h = grpc_req(Some("1S"));
  assert_eq!(
    stream_duration(&t, &mut h, 700, false),
    StreamDuration::Disable
  );
  assert_eq!(
    get(&h, "grpc-timeout").as_deref(),
    Some("1S"),
    "no timer, so no change"
  );
  assert_eq!(
    stream_duration(&t, &mut h, 700, true),
    StreamDuration::Disable
  );
  assert_eq!(get(&h, "grpc-timeout"), None);

  let t = max_duration(|_| {});
  assert_eq!(
    stream_duration(&t, &mut req("a", "/"), 700, true),
    StreamDuration::Arm(700)
  );
  assert_eq!(
    stream_duration(&t, &mut req("a", "/"), 0, false),
    StreamDuration::Disable
  );
}

#[test]
fn grpc_timeout_headers_set_the_stream_duration() {
  let t = max_duration(|d| {
    d.max_stream_duration = ms(9000);
    d.grpc_timeout_header_max = ms(1000);
  });
  let mut h = grpc_req(Some("5S"));
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(1000)
  );
  assert_eq!(get(&h, "grpc-timeout").as_deref(), Some("1000m"));
  let mut h = grpc_req(Some("200m"));
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(200)
  );
  let mut h = grpc_req(Some("bad"));
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(9000),
    "an invalid grpc-timeout is no timeout"
  );

  let t = max_duration(|d| {
    d.grpc_timeout_header_max = ms(0);
    d.grpc_timeout_header_offset = ms(100);
  });
  let mut h = grpc_req(Some("5S"));
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(4900),
    "0 is no cap"
  );
  let mut h = grpc_req(Some("50m"));
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(0)
  );
  assert_eq!(get(&h, "grpc-timeout").as_deref(), Some("0m"));
  let mut h = grpc_req(Some("0m"));
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(0)
  );

  let mut h = req("a", "/");
  h.add(b"grpc-timeout", b"5S");
  assert_eq!(
    stream_duration(&t, &mut h, 0, false),
    StreamDuration::Arm(4900)
  );
  assert_eq!(
    get(&h, "grpc-timeout").as_deref(),
    Some("5S"),
    "not a gRPC request"
  );
}

#[test]
#[allow(deprecated)]
fn a_max_stream_duration_turns_off_the_route_timeouts() {
  let t = one_route(route(
    prefix("/"),
    forward(|a| {
      a.timeout = ms(3000);
      a.max_grpc_timeout = ms(1000);
      a.max_stream_duration = Some(Default::default());
    }),
  ));
  let mut h = grpc_req(Some("5S"));
  let Decision::Forward { timeouts, .. } = decide(&t, &mut h) else {
    panic!()
  };
  assert_eq!((timeouts.global_ms, timeouts.grpc_timeout), (0, false));
  assert_eq!(get(&h, "x-envoy-expected-rq-timeout-ms"), None);
  assert_eq!(get(&h, "grpc-timeout").as_deref(), Some("5S"));
}

#[test]
fn route_idle_timeouts() {
  let t = one_route(route(prefix("/"), forward(|a| a.idle_timeout = ms(300))));
  let h = req("a", "/");
  assert_eq!(t.stream_idle_timeout(&t.route(&h, 0).unwrap()), Some(300));
  let t = one_route(route(prefix("/"), to("c")));
  assert_eq!(t.stream_idle_timeout(&t.route(&h, 0).unwrap()), None);
}

mod per_filter_configs {
  use super::*;
  use envoy_types::pb::envoy::config::route::v3::FilterConfig;
  use envoy_types::pb::google::protobuf::Any;
  use prost::Message;
  use std::sync::Arc;

  fn known(value: &str) -> Any {
    with(|a: &mut Any| {
      a.type_url = "type.googleapis.com/test.Known".to_string();
      a.value = value.as_bytes().to_vec();
    })
  }

  fn filter_config(disabled: bool, config: Option<Any>, is_optional: bool) -> Any {
    with(|a: &mut Any| {
      a.type_url = "type.googleapis.com/envoy.config.route.v3.FilterConfig".to_string();
      a.value = with(|f: &mut FilterConfig| {
        f.disabled = disabled;
        f.config = config;
        f.is_optional = is_optional;
      })
      .encode_to_vec();
    })
  }

  fn new_config(type_name: &str, value: &[u8]) -> Option<Result<RouteConfig, String>> {
    (type_name == "test.Known")
      .then(|| Ok(Arc::new(String::from_utf8_lossy(value).into_owned()) as RouteConfig))
  }

  fn configs(entries: &[(&str, Any)]) -> std::collections::HashMap<String, Any> {
    entries
      .iter()
      .map(|(k, v)| (k.to_string(), v.clone()))
      .collect()
  }

  fn value(t: &RouteTable, s: &Selected, name: &str) -> Option<String> {
    t.filter_config(s, name)
      .map(|c| c.downcast_ref::<String>().unwrap().clone())
  }

  /// Every level configures `f`; `g` is set on the virtual host and the route configuration
  /// only; `h` only on the route configuration, where it is disabled.
  fn levels() -> RouteTable {
    let weighted = forward(|a| {
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = vec![
            with(|c: &mut ClusterWeight| {
              c.name = "a".to_string();
              c.weight = Some(with(|v: &mut UInt32Value| v.value = 1));
              c.typed_per_filter_config = configs(&[("f", known("cluster"))]);
            }),
            with(|c: &mut ClusterWeight| {
              c.name = "b".to_string();
              c.weight = Some(with(|v: &mut UInt32Value| v.value = 1));
            }),
          ];
        },
      )));
    });
    let mut weighted = route(prefix("/weighted"), weighted);
    weighted.typed_per_filter_config = configs(&[("f", known("weighted-route"))]);
    let mut plain = route(prefix("/route"), to("c"));
    plain.typed_per_filter_config = configs(&[
      ("f", known("route")),
      ("g", filter_config(false, Some(Any::default()), false)),
      ("h", filter_config(false, None, false)),
    ]);
    plain.typed_per_filter_config.remove("h");
    let mut direct = route(
      prefix("/direct"),
      Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
    );
    direct.typed_per_filter_config = configs(&[(
      "f",
      filter_config(
        false,
        Some(with(|a: &mut Any| {
          a.type_url = "type.googleapis.com/test.Unknown".to_string()
        })),
        true,
      ),
    )]);
    let mut vh = vhost(
      "vh",
      &["*"],
      vec![weighted, plain, direct, route(prefix("/"), to("c"))],
    );
    vh.typed_per_filter_config = configs(&[
      ("f", known("vhost")),
      ("g", filter_config(true, None, false)),
    ]);
    let mut secure = vhost("secure", &["secure.example.com"], vec![]);
    secure.require_tls = TlsRequirementType::All as i32;
    let mut rc = config(vec![vh, secure]);
    rc.typed_per_filter_config = configs(&[
      ("f", known("rc")),
      ("g", known("rc-g")),
      ("h", filter_config(true, None, false)),
    ]);
    RouteTable::with_filter_configs(&rc, &new_config).unwrap()
  }

  #[test]
  fn the_most_specific_level_with_a_config_wins() {
    let t = levels();
    let at = |path: &str, random: u64| t.route(&req("x", path), random).unwrap();
    assert_eq!(
      value(&t, &at("/weighted", 0), "f").as_deref(),
      Some("cluster")
    );
    assert_eq!(
      value(&t, &at("/weighted", 1), "f").as_deref(),
      Some("weighted-route")
    );
    assert_eq!(value(&t, &at("/route", 0), "f").as_deref(), Some("route"));
    assert_eq!(value(&t, &at("/other", 0), "f").as_deref(), Some("vhost"));
    // An optional filter of unknown type, or one only enabled, has no config at its level.
    assert_eq!(value(&t, &at("/direct", 0), "f").as_deref(), Some("vhost"));
    assert_eq!(value(&t, &at("/route", 0), "g").as_deref(), Some("rc-g"));
    assert_eq!(value(&t, &at("/other", 0), "g").as_deref(), Some("rc-g"));
    assert_eq!(value(&t, &at("/other", 0), "unset"), None);
  }

  #[test]
  fn every_level_with_a_config_is_given_least_specific_first() {
    let t = levels();
    let all = |path: &str, random: u64, name: &str| {
      t.filter_configs(&t.route(&req("x", path), random).unwrap(), name)
        .into_iter()
        .map(|c| c.downcast_ref::<String>().unwrap().clone())
        .collect::<Vec<_>>()
    };
    assert_eq!(
      all("/weighted", 0, "f"),
      ["rc", "vhost", "weighted-route", "cluster"]
    );
    assert_eq!(all("/weighted", 1, "f"), ["rc", "vhost", "weighted-route"]);
    assert_eq!(all("/direct", 0, "f"), ["rc", "vhost"]);
    assert_eq!(all("/route", 0, "g"), ["rc-g"]);
    assert!(all("/other", 0, "unset").is_empty());
    let s = t.route(&req("secure.example.com", "/"), 0).unwrap();
    assert!(t.filter_configs(&s, "f").is_empty());
  }

  #[test]
  fn the_most_specific_level_naming_a_filter_enables_or_disables_it() {
    let t = levels();
    let at = |path: &str| t.route(&req("x", path), 0).unwrap();
    assert_eq!(t.filter_disabled(&at("/route"), "g"), Some(false));
    assert_eq!(t.filter_disabled(&at("/other"), "g"), Some(true));
    assert_eq!(t.filter_disabled(&at("/route"), "h"), Some(true));
    assert_eq!(t.filter_disabled(&at("/direct"), "f"), Some(false));
    assert_eq!(t.filter_disabled(&at("/other"), "unset"), None);
  }

  #[test]
  fn the_tls_redirect_has_no_filter_configs() {
    let t = levels();
    let s = t.route(&req("secure.example.com", "/"), 0).unwrap();
    assert_eq!(value(&t, &s, "f"), None);
    assert_eq!(t.filter_disabled(&s, "h"), None);
  }

  #[test]
  fn errors_name_the_level() {
    let mut r = route(prefix("/"), to("c"));
    r.typed_per_filter_config = configs(&[("f", filter_config(false, None, false))]);
    r.name = "r".to_string();
    let rc = config(vec![vhost("vh", &["*"], vec![r])]);
    assert_eq!(
      RouteTable::with_filter_configs(&rc, &new_config)
        .err()
        .unwrap(),
      "virtual host 'vh': route 'r': Empty route/virtual host per filter configuration for f \
       filter"
    );
  }
}

#[test]
fn routes_enable_and_disable_upgrades() {
  use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig;
  let upgrade = |name: &str, enabled: Option<bool>| {
    with(|u: &mut UpgradeConfig| {
      u.upgrade_type = name.to_string();
      u.enabled = enabled.map(|value| with(|v: &mut BoolValue| v.value = value));
    })
  };
  let table = |upgrades: Vec<UpgradeConfig>| {
    RouteTable::new(&config(vec![vhost(
      "vh",
      &["*"],
      vec![
        route(prefix("/ws"), forward(|a| a.upgrade_configs = upgrades)),
        route(
          prefix("/"),
          Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
        ),
      ],
    )]))
  };
  let t = table(vec![
    upgrade("WebSocket", Some(false)),
    upgrade("foo", None),
  ])
  .unwrap();
  let ws = t.route(&req("h", "/ws"), 0).unwrap();
  assert_eq!(t.upgrade_enabled(&ws, b"websocket"), Some(false));
  assert_eq!(t.upgrade_enabled(&ws, b"FOO"), Some(true));
  assert_eq!(t.upgrade_enabled(&ws, b"bar"), None);
  let direct = t.route(&req("h", "/"), 0).unwrap();
  assert_eq!(t.upgrade_enabled(&direct, b"websocket"), None);

  assert_eq!(
    table(vec![upgrade("foo", None), upgrade("FOO", Some(false))])
      .err()
      .unwrap(),
    "virtual host 'vh': route '': Duplicate upgrade FOO"
  );
  let mut connect = upgrade("websocket", None);
  connect.connect_config = Some(Default::default());
  assert_eq!(
    table(vec![connect]).err().unwrap(),
    "virtual host 'vh': route '': Non-CONNECT upgrade type websocket has ConnectConfig"
  );
}

#[test]
fn connect_configs_of_either_connect_type_end_tunnels_at_the_proxy() {
  use crate::proxy_protocol::Version;
  use envoy_types::pb::envoy::config::core::v3::{proxy_protocol_config, ProxyProtocolConfig};
  use envoy_types::pb::envoy::config::route::v3::route_action::upgrade_config::ConnectConfig as Pb;
  use envoy_types::pb::envoy::config::route::v3::route_action::UpgradeConfig;
  let table = |upgrade_type: &str, connect: Option<Pb>| {
    RouteTable::new(&config(vec![vhost(
      "vh",
      &["*"],
      vec![route(
        prefix("/"),
        forward(|a| {
          a.upgrade_configs = vec![with(|u: &mut UpgradeConfig| {
            u.upgrade_type = upgrade_type.into();
            u.enabled = Some(with(|v: &mut BoolValue| v.value = false));
            u.connect_config = connect;
          })]
        }),
      )],
    )]))
    .unwrap()
  };
  let connect_config = |t: &RouteTable| t.connect_config(&t.route(&req("h", "/"), 0).unwrap());
  let pb = |version: Option<proxy_protocol_config::Version>, allow_post: bool| {
    Some(with(|c: &mut Pb| {
      c.proxy_protocol_config =
        version.map(|v| with(|p: &mut ProxyProtocolConfig| p.version = v as i32));
      c.allow_post = allow_post;
    }))
  };
  assert_eq!(connect_config(&table("CONNECT", None)), None);
  assert_eq!(
    connect_config(&table("connect", pb(None, false))),
    Some(ConnectConfig {
      proxy_protocol: None,
      allow_post: false
    }),
    "even when the upgrade is disabled"
  );
  assert_eq!(
    connect_config(&table(
      "CONNECT-UDP",
      pb(Some(proxy_protocol_config::Version::V1), true)
    )),
    Some(ConnectConfig {
      proxy_protocol: Some(Version::V1),
      allow_post: true
    })
  );
  assert_eq!(
    connect_config(&table(
      "CONNECT",
      pb(Some(proxy_protocol_config::Version::V2), false)
    ))
    .and_then(|c| c.proxy_protocol),
    Some(Version::V2)
  );
}

fn lb_struct(pairs: &[(&str, &str)]) -> Struct {
  with(|s: &mut Struct| {
    for (k, v) in pairs {
      s.fields.insert(
        k.to_string(),
        with(|value: &mut envoy_types::pb::google::protobuf::Value| {
          value.kind = Some(envoy_types::pb::google::protobuf::value::Kind::StringValue(
            v.to_string(),
          ))
        }),
      );
    }
  })
}

fn lb_metadata_of(filter: &str, pairs: &[(&str, &str)]) -> Option<Metadata> {
  Some(with(|m: &mut Metadata| {
    m.filter_metadata
      .insert(filter.to_string(), lb_struct(pairs));
  }))
}

#[test]
fn metadata_match_merges_weighted_clusters_over_the_route() {
  let weighted = |name: &str, metadata: Option<Metadata>| {
    with(|c: &mut ClusterWeight| {
      c.name = name.to_string();
      c.weight = Some(with(|w: &mut UInt32Value| w.value = 1));
      c.metadata_match = metadata;
    })
  };
  let t = one_route(route(
    prefix("/"),
    forward(|a| {
      a.metadata_match = lb_metadata_of("envoy.lb", &[("version", "v1"), ("stage", "prod")]);
      a.cluster_specifier = Some(ClusterSpecifier::WeightedClusters(with(
        |w: &mut WeightedClusterProto| {
          w.clusters = vec![
            weighted(
              "a",
              lb_metadata_of("envoy.lb", &[("version", "v2"), ("zone", "z")]),
            ),
            weighted("b", None),
            weighted("c", lb_metadata_of("other", &[("version", "v3")])),
          ];
        },
      )));
    }),
  ));
  let matched = |random: u64| {
    let s = t.route(&req("a", "/"), random).unwrap();
    t.metadata_match(&s).map(|m| {
      let mut fields: Vec<_> = Struct::decode(m)
        .unwrap()
        .fields
        .into_iter()
        .map(|(k, v)| match v.kind {
          Some(envoy_types::pb::google::protobuf::value::Kind::StringValue(v)) => {
            format!("{k}={v}")
          },
          _ => k,
        })
        .collect();
      fields.sort();
      fields
    })
  };
  assert_eq!(
    matched(0),
    Some(vec![
      "stage=prod".to_string(),
      "version=v2".to_string(),
      "zone=z".to_string()
    ])
  );
  let route_only = Some(vec!["stage=prod".to_string(), "version=v1".to_string()]);
  assert_eq!(matched(1), route_only);
  assert_eq!(matched(2), route_only, "only envoy.lb counts");

  let t = one_route(route(
    prefix("/"),
    forward(|a| a.metadata_match = lb_metadata_of("other", &[("version", "v1")])),
  ));
  let s = t.route(&req("a", "/"), 0).unwrap();
  assert_eq!(t.metadata_match(&s), None);
  assert!(!t.high_priority(&s));

  let t = one_route(route(
    prefix("/"),
    forward(|a| {
      a.metadata_match = lb_metadata_of("envoy.lb", &[]);
      a.priority = RoutingPriority::High as i32;
    }),
  ));
  let s = t.route(&req("a", "/"), 0).unwrap();
  assert_eq!(t.metadata_match(&s), Some(&[][..]), "empty, but there");
  assert!(t.high_priority(&s));
}

fn virtual_cluster(name: &str, headers: &[(&str, HeaderMatchSpecifier)]) -> VirtualCluster {
  with(|c: &mut VirtualCluster| {
    c.name = name.to_string();
    c.headers = headers
      .iter()
      .map(|(header, spec)| {
        with(|m: &mut HeaderMatcherProto| {
          m.name = header.to_string();
          m.header_match_specifier = Some(spec.clone());
        })
      })
      .collect();
  })
}

fn string_header(pattern: MatchPattern) -> HeaderMatchSpecifier {
  HeaderMatchSpecifier::StringMatch(with(|m: &mut StringMatcherProto| {
    m.match_pattern = Some(pattern)
  }))
}

fn exact_header(value: &str) -> HeaderMatchSpecifier {
  string_header(MatchPattern::Exact(value.to_string()))
}

fn prefix_header(value: &str) -> HeaderMatchSpecifier {
  string_header(MatchPattern::Prefix(value.to_string()))
}

#[test]
fn the_first_virtual_cluster_whose_headers_all_match_is_picked() {
  use crate::downstream::scoped;
  use crate::downstream::tests::FakeConnection;
  let mut vh = vhost(
    "vh",
    &["a"],
    vec![
      route(
        prefix("/direct"),
        Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
      ),
      route(prefix("/missing"), to("missing")),
      route(prefix("/"), to("c")),
    ],
  );
  vh.virtual_clusters = vec![
    virtual_cluster(
      "get-api",
      &[
        (":path", prefix_header("/api")),
        (":method", exact_header("GET")),
      ],
    ),
    virtual_cluster("posts", &[(":method", exact_header("POST"))]),
    virtual_cluster("api", &[(":path", prefix_header("/api"))]),
  ];
  let t = table(vec![
    vh,
    vhost("plain", &["plain"], vec![route(prefix("/"), to("c"))]),
  ]);
  let strict = RouterSettings {
    strict_check_headers: vec![StrictHeader::RetryOn],
    ..RouterSettings::default()
  };
  let pick = |authority: &str, method: &str, path: &str, extra: &[(&str, &str)]| {
    let mut h = req(authority, path);
    h.set(b":method", method.as_bytes());
    for (k, v) in extra {
      h.add(k.as_bytes(), v.as_bytes());
    }
    let mut connection = FakeConnection {
      missing_clusters: vec!["missing".to_string()],
      ..FakeConnection::default()
    };
    scoped(&mut connection, || {
      let (decision, name) = decide_in_virtual_cluster(&t, &mut h, &strict);
      (matches!(decision, Decision::Forward { .. }), name)
    })
  };
  let named = |name: &str| Some(name.to_string());
  assert_eq!(pick("a", "GET", "/api/x", &[]), (true, named("get-api")));
  assert_eq!(pick("a", "POST", "/api/x", &[]), (true, named("posts")));
  assert_eq!(pick("a", "PUT", "/api/x", &[]), (true, named("api")));
  assert_eq!(
    pick("a", "GET", "/other", &[]),
    (true, None),
    "the catch-all has no name"
  );
  assert_eq!(
    pick("a", "POST", "/api", &[("x-envoy-retry-on", "bogus")]),
    (false, named("posts")),
    "picked before the strict header check"
  );
  assert_eq!(pick("a", "POST", "/missing", &[]), (false, None));
  assert_eq!(pick("a", "POST", "/direct", &[]), (false, None));
  assert_eq!(pick("plain", "POST", "/api", &[]), (true, None));
  assert_eq!(pick("nowhere", "POST", "/api", &[]), (false, None));
}

#[test]
fn forwarded_requests_name_their_stats() {
  let mut named = route(prefix("/named"), to("c"));
  named.stat_prefix = "rt".to_string();
  let mut vh = vhost("vh", &["a"], vec![named, route(prefix("/"), to("c"))]);
  vh.virtual_clusters = vec![virtual_cluster(
    "posts",
    &[(":method", exact_header("POST"))],
  )];
  let t = table(vec![
    vh,
    vhost("plain", &["plain"], vec![route(prefix("/"), to("c"))]),
  ]);
  let suppress = RouterSettings {
    suppress_grpc_request_failure_code_stats: true,
    ..RouterSettings::default()
  };
  let names = |authority: &str, method: &str, path: &str, extra: &[(&str, &str)], settings| {
    let mut h = req(authority, path);
    h.set(b":method", method.as_bytes());
    for (k, v) in extra {
      h.add(k.as_bytes(), v.as_bytes());
    }
    match decide_with(&t, &mut h, settings) {
      Decision::Forward { stat_names, .. } => (std::sync::Arc::unwrap_or_clone(stat_names), h),
      d => panic!("not forwarded: {d:?}"),
    }
  };
  let defaults = RouterSettings::default();
  let (n, _) = names("a", "POST", "/named", &[], &defaults);
  assert_eq!(
    n,
    StatNames {
      virtual_host: "vh".to_string(),
      virtual_cluster: "posts".to_string(),
      route: "rt".to_string(),
      ..StatNames::default()
    }
  );
  let (n, _) = names("a", "GET", "/", &[], &defaults);
  assert_eq!(
    (n.virtual_cluster.as_str(), n.route.as_str()),
    ("other", "")
  );
  // Without a virtual cluster or a route stat prefix, no stat goes under the virtual host, and
  // requests share the worker's empty names.
  let (n, _) = names("plain", "GET", "/", &[], &defaults);
  assert_eq!(n, StatNames::default());
  let shared = || match decide_with(&t, &mut req("plain", "/"), &defaults) {
    Decision::Forward { stat_names, .. } => stat_names,
    d => panic!("not forwarded: {d:?}"),
  };
  assert!(std::sync::Arc::ptr_eq(&shared(), &shared()));

  let internal = [
    ("x-envoy-internal", "true"),
    ("x-envoy-upstream-alt-stat-name", "alt"),
  ];
  let (n, h) = names("plain", "GET", "/", &internal, &defaults);
  assert_eq!((n.alt.as_deref(), n.internal), (Some("alt"), true));
  assert!(
    !h.contains(b"x-envoy-upstream-alt-stat-name"),
    "the router takes the alt stat name off the request"
  );
  let (n, _) = names("plain", "GET", "/", &[("x-envoy-internal", "1")], &defaults);
  assert_eq!((n.alt, n.internal), (None, false));

  let grpc = [("content-type", "application/grpc")];
  assert!(
    !names("plain", "POST", "/", &grpc, &defaults)
      .0
      .exclude_code_stats
  );
  assert!(
    names("plain", "POST", "/", &grpc, &suppress)
      .0
      .exclude_code_stats
  );
  assert!(
    !names("plain", "POST", "/", &[], &suppress)
      .0
      .exclude_code_stats
  );
}

#[test]
fn virtual_cluster_errors() {
  let err = |c: VirtualCluster| {
    let mut vh = vhost("vh", &["*"], vec![]);
    vh.virtual_clusters = vec![c];
    RouteTable::new(&config(vec![vh])).err().unwrap()
  };
  assert!(err(virtual_cluster("vc", &[])).contains("virtual clusters must define 'headers'"));
  assert!(
    err(virtual_cluster("", &[(":method", exact_header("GET"))]))
      .contains("virtual cluster has no name")
  );
  let bad_regex = string_header(MatchPattern::SafeRegex(with(|r: &mut RegexMatcher| {
    r.regex = "(".to_string();
  })));
  assert!(!err(virtual_cluster("vc", &[(":path", bad_regex)])).is_empty());
}

#[test]
fn internal_only_headers_are_lowercased() {
  let rc = with(|rc: &mut RouteConfiguration| {
    rc.internal_only_headers = vec!["X-Secret".to_string(), "x-other".to_string()];
  });
  let t = RouteTable::new(&rc).unwrap();
  assert_eq!(
    t.internal_only_headers(),
    &[b"x-secret".to_vec(), b"x-other".to_vec()]
  );
  assert!(table(Vec::new()).internal_only_headers().is_empty());
}

#[test]
fn every_thread_sees_a_replaced_table() {
  let routes = std::sync::Arc::new(Routes::new(one_route(route(prefix("/"), to("old")))));
  let cluster = |routes: &Routes| {
    let t = routes.snapshot();
    decide(&t, &mut req("h", "/"))
  };
  let name = |d: Decision| match d {
    Decision::Forward { cluster, .. } => cluster.to_string(),
    _ => panic!("not forwarded"),
  };
  assert_eq!(name(cluster(&routes)), "old");
  assert_eq!(name(cluster(&routes)), "old");
  let other = routes.clone();
  let on_thread = std::thread::spawn(move || name(cluster(&other)));
  assert_eq!(on_thread.join().unwrap(), "old");
  routes.replace(one_route(route(prefix("/"), to("new"))));
  assert_eq!(name(cluster(&routes)), "new");
  let other = routes.clone();
  let on_thread = std::thread::spawn(move || name(cluster(&other)));
  assert_eq!(on_thread.join().unwrap(), "new");
  routes.replace(one_route(route(prefix("/"), to("newer"))));
  assert_eq!(name(cluster(&routes)), "newer");
}

#[test]
fn a_thread_serves_many_route_sets_past_its_memory_of_them() {
  let all: Vec<_> = (0 .. 200)
    .map(|i| Routes::new(one_route(route(prefix("/"), to(&format!("c{i}"))))))
    .collect();
  for round in 0 .. 2 {
    for (i, routes) in all.iter().enumerate() {
      let t = routes.snapshot();
      match decide(&t, &mut req("h", "/")) {
        Decision::Forward { cluster, .. } => assert_eq!(&*cluster, format!("c{i}"), "{round}"),
        _ => panic!("not forwarded"),
      }
    }
  }
}

#[test]
fn snapshots_outlive_replaced_tables() {
  let routes = Routes::new(one_route(route(prefix("/"), to("old"))));
  let before = routes.snapshot();
  routes.replace(one_route(route(prefix("/"), to("new"))));
  let after = routes.snapshot();
  let cluster = |t: &RouteTable| match decide(t, &mut req("h", "/")) {
    Decision::Forward { cluster, .. } => cluster.to_string(),
    _ => panic!("not forwarded"),
  };
  assert_eq!(cluster(&before), "old");
  assert_eq!(cluster(&after), "new");
  assert!(!Arc::ptr_eq(&before, &after));
}

#[test]
#[allow(deprecated)]
fn rate_limits_of_routes_and_virtual_hosts() {
  use envoy_types::pb::envoy::config::route::v3::rate_limit::action::{
    ActionSpecifier,
    GenericKey,
  };
  use envoy_types::pb::envoy::config::route::v3::rate_limit::Action as RateLimitAction;
  use envoy_types::pb::envoy::config::route::v3::RateLimit;
  let rate_limit = |value: &str| {
    with(|r: &mut RateLimit| {
      r.actions = vec![with(|a: &mut RateLimitAction| {
        a.action_specifier = Some(ActionSpecifier::GenericKey(with(|g: &mut GenericKey| {
          g.descriptor_value = value.to_string()
        })))
      })]
    })
  };
  let mut vh = vhost(
    "vh",
    &["*"],
    vec![
      route(
        prefix("/included"),
        forward(|a| {
          a.rate_limits = vec![rate_limit("route")];
          a.include_vh_rate_limits = Some(with(|b: &mut BoolValue| b.value = true));
        }),
      ),
      route(prefix("/plain"), to("c")),
      route(
        prefix("/direct"),
        Action::DirectResponse(with(|d: &mut DirectResponseAction| d.status = 200)),
      ),
    ],
  );
  vh.rate_limits = vec![rate_limit("vh")];
  let t = table(vec![vh.clone()]);
  let limits = |path: &str| {
    let s = t.route(&req("a", path), 0).unwrap();
    t.rate_limits(&s).map(|r| {
      (
        r.route.is_empty(),
        r.virtual_host.is_empty(),
        r.include_virtual_host,
      )
    })
  };
  assert_eq!(limits("/included"), Some((false, false, true)));
  assert_eq!(limits("/plain"), Some((true, false, false)));
  assert_eq!(limits("/direct"), None);

  let error = |vh: VirtualHostProto| RouteTable::new(&config(vec![vh])).err().unwrap();
  let mut invalid = vh.clone();
  invalid.rate_limits = vec![RateLimit::default()];
  assert!(
    error(invalid).contains("RateLimitValidationError.Actions"),
    "virtual host"
  );
  let mut invalid = vh;
  invalid.routes[1] = route(
    prefix("/plain"),
    forward(|a| a.rate_limits = vec![RateLimit::default()]),
  );
  assert!(
    error(invalid).contains("RateLimitValidationError.Actions"),
    "route"
  );
}
