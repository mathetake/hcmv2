//! The index finds the route that trying every route finds, among thousands of them.

use super::super::*;
use super::*;
use crate::with;
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::config::route::v3::{
  query_parameter_matcher,
  HeaderMatcher as HeaderMatcherProto,
  QueryParameterMatcher as QueryParameterMatcherProto,
  RouteMatch,
};
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  RegexMatcher,
  StringMatcher as StringMatcherProto,
};
use envoy_types::pb::google::protobuf::BoolValue;
use query_parameter_matcher::QueryParameterMatchSpecifier;
use std::collections::HashSet;

/// The same numbers every run.
struct Random(u64);

impl Random {
  fn next(&mut self) -> u64 {
    self.0 ^= self.0 << 13;
    self.0 ^= self.0 >> 7;
    self.0 ^= self.0 << 17;
    self.0
  }

  fn below(&mut self, n: usize) -> usize {
    (self.next() % n as u64) as usize
  }

  fn one_in(&mut self, n: usize) -> bool {
    self.below(n) == 0
  }

  fn of<'a>(&mut self, choices: &[&'a str]) -> &'a str {
    choices[self.below(choices.len())]
  }
}

fn regex(re: &str) -> PathSpecifier {
  PathSpecifier::SafeRegex(with(|r: &mut RegexMatcher| r.regex = re.to_string()))
}

fn template(t: &str) -> PathSpecifier {
  PathSpecifier::PathMatchPolicy(uri_template::tests::matcher_config(t))
}

fn string(pattern: MatchPattern, ignore_case: bool) -> StringMatcherProto {
  with(|m: &mut StringMatcherProto| {
    m.match_pattern = Some(pattern);
    m.ignore_case = ignore_case;
  })
}

fn exact(value: &str) -> StringMatcherProto {
  string(MatchPattern::Exact(value.to_string()), false)
}

fn header(name: &str, spec: HeaderMatchSpecifier) -> HeaderMatcherProto {
  with(|m: &mut HeaderMatcherProto| {
    m.name = name.to_string();
    m.header_match_specifier = Some(spec);
  })
}

fn header_is(name: &str, value: &str) -> HeaderMatcherProto {
  header(name, HeaderMatchSpecifier::StringMatch(exact(value)))
}

fn query_is(name: &str, value: &str) -> QueryParameterMatcherProto {
  with(|m: &mut QueryParameterMatcherProto| {
    m.name = name.to_string();
    m.query_parameter_match_specifier =
      Some(QueryParameterMatchSpecifier::StringMatch(exact(value)));
  })
}

/// A route to the cluster `name`.
fn route(name: &str, path: PathSpecifier, m: impl FnOnce(&mut RouteMatch)) -> RouteProto {
  with(|r: &mut RouteProto| {
    r.r#match = Some(with(|rm: &mut RouteMatch| {
      rm.path_specifier = Some(path);
      m(rm);
    }));
    r.action = Some(Action::Route(with(|a: &mut RouteAction| {
      a.cluster_specifier = Some(ClusterSpecifier::Cluster(name.to_string()));
    })));
  })
}

fn caseless(m: &mut RouteMatch) {
  m.case_sensitive = Some(with(|v: &mut BoolValue| v.value = false));
}

fn config(routes: Vec<RouteProto>, f: impl FnOnce(&mut RouteConfiguration)) -> RouteConfiguration {
  with(|rc: &mut RouteConfiguration| {
    rc.virtual_hosts = vec![with(|v: &mut VirtualHostProto| {
      v.name = "vh".to_string();
      v.domains = vec!["*".to_string()];
      v.routes = routes;
    })];
    f(rc);
  })
}

/// The routes' table as it is, with its index, and as it was without one, which tries the routes
/// one after another.
fn tables(rc: &RouteConfiguration) -> (RouteTable, RouteTable) {
  let indexed = RouteTable::new(rc).unwrap();
  assert!(indexed.vhosts[0].index.is_some());
  let mut one_by_one = RouteTable::new(rc).unwrap();
  one_by_one.vhosts[0].index = None;
  (indexed, one_by_one)
}

fn request(method: &str, path: Option<&str>) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.add(b":authority", b"example.com");
  if let Some(path) = path {
    h.add(b":path", path.as_bytes());
  }
  h.add(b":method", method.as_bytes());
  h.add(b":scheme", b"http");
  h.add(b"x-forwarded-proto", b"http");
  h
}

fn get(path: &str) -> HeaderMap {
  request("GET", Some(path))
}

fn cluster(t: &RouteTable, h: &HeaderMap) -> Option<String> {
  t.route(h, 0).and_then(|s| s.cluster().map(str::to_string))
}

/// The routes that the index leaves to try for a request of a path without a query, in the order
/// it gives them.
fn left(t: &RouteTable, h: &HeaderMap) -> Vec<usize> {
  let path = h.get(b":path").map(String::from_utf8_lossy);
  let (folded, query, cookies) = Default::default();
  let request_path = RequestPath {
    full: path.as_deref(),
    stripped: path.as_deref(),
    path: path.as_deref(),
    folded: &folded,
    query: &query,
    cookies: &cookies,
  };
  let mut left = Vec::new();
  let index = t.vhosts[0].index.as_ref().unwrap();
  index.find(h, &request_path, |i| {
    left.push(*i);
    false
  });
  left
}

const SERVICES: usize = 1000;

/// One of thousands of routes of every kind of match, many of which match the same requests.
fn any_route(r: &mut Random, i: usize) -> RouteProto {
  let (service, item) = (r.below(SERVICES), r.below(8));
  let mixed = r.one_in(5);
  let svc = if mixed { "/SVC-" } else { "/svc-" };
  let path = match r.below(40) {
    0 ..= 9 => PathSpecifier::Prefix(format!("{svc}{service}/")),
    10 ..= 13 => PathSpecifier::Prefix(format!("{svc}{service}/v{item}")),
    14 ..= 21 => PathSpecifier::Path(format!("{svc}{service}/item/{item}")),
    22 ..= 25 => PathSpecifier::PathSeparatedPrefix(format!("{svc}{service}/sep{item}")),
    26 ..= 29 => regex(&format!("/svc-{service}/re/[0-9]+/x{item}")),
    30 => regex(&format!("/svc-{service}/v{item}.*")),
    31 => regex(r.of(&[
      r".*\.jpg",
      "/(svc-1|svc-2)/.*",
      "/svc-7/re/1|/svc-8/item/2",
      "(?i)/svc-9/.*",
      "/svc-1?0/v.*",
      "/[a-z]+-11/item/[0-3]",
    ])),
    32 ..= 35 => template(&format!("/svc-{service}/t/{{id}}/x{item}")),
    36 => template(&format!("/svc-{service}/t/{{id=*}}/**")),
    37 | 38 => PathSpecifier::Prefix(r.of(&["/", "/svc-", "/s", "/svc-1", "/SVC-2"]).to_string()),
    _ => PathSpecifier::ConnectMatcher(Default::default()),
  };
  let tenant = format!("t{}", r.below(40));
  let mut headers = Vec::new();
  // A route that every path matches has a header to match, or it would hide the routes after it.
  let every = matches!(&path, PathSpecifier::Prefix(p) if p.len() < 7)
    || matches!(&path, PathSpecifier::ConnectMatcher(_));
  if every || r.one_in(3) {
    headers.push(header_is("x-tenant", &tenant));
  }
  if !every && r.one_in(12) {
    headers.push(with(|m: &mut HeaderMatcherProto| {
      *m = header_is("x-tenant", &tenant);
      m.invert_match = true;
    }));
  }
  if !every && r.one_in(12) {
    headers.push(with(|m: &mut HeaderMatcherProto| {
      *m = header_is("x-tenant", r.of(&["", "t1"]));
      m.treat_missing_header_as_empty = true;
    }));
  }
  if r.one_in(12) {
    headers.push(header(
      "x-tenant",
      HeaderMatchSpecifier::StringMatch(string(MatchPattern::Exact("T3".to_string()), true)),
    ));
  }
  if r.one_in(10) {
    headers.push(header(
      "x-flag",
      HeaderMatchSpecifier::PresentMatch(r.one_in(2)),
    ));
  }
  if r.one_in(10) {
    headers.push(header(
      "x-user",
      HeaderMatchSpecifier::StringMatch(string(MatchPattern::Prefix("u1".to_string()), false)),
    ));
  }
  if r.one_in(6) {
    headers.push(header_is("x-region", r.of(&["r0", "r1", "r2", ""])));
  }
  if r.one_in(15) {
    headers.push(header_is(":method", r.of(&["GET", "POST"])));
  }
  let mut query = Vec::new();
  if r.one_in(6) {
    query.push(query_is("v", r.of(&["0", "1", "2", "a b", ""])));
  }
  if r.one_in(15) {
    query.push(with(|m: &mut QueryParameterMatcherProto| {
      m.name = "q".to_string();
      m.query_parameter_match_specifier = Some(QueryParameterMatchSpecifier::PresentMatch(true));
    }));
  }
  let grpc = r.one_in(25);
  route(&format!("c{i}"), path, |m| {
    if mixed {
      caseless(m);
    }
    m.headers = headers;
    m.query_parameters = query;
    if grpc {
      m.grpc = Some(Default::default());
    }
  })
}

/// A request that some of the routes of [`any_route`] may match.
fn any_request(r: &mut Random) -> HeaderMap {
  let (service, item) = (r.below(SERVICES + 5), r.below(9));
  let svc = if r.one_in(6) { "/SVC-" } else { "/svc-" };
  let mut path = match r.below(12) {
    0 => format!("{svc}{service}/"),
    1 => format!("{svc}{service}/v{item}/more"),
    2 | 3 => format!("{svc}{service}/item/{item}"),
    4 => format!("{svc}{service}/sep{item}{}", r.of(&["", "/", "/x", "x"])),
    5 => format!("{svc}{service}/re/{}/x{item}", r.below(1000)),
    6 => format!("{svc}{service}/t/{}/x{item}", r.of(&["id", "a;b=c", "A"])),
    7 => format!("{svc}{service}/t/id/x/y.jpg"),
    8 => format!("{svc}{service}"),
    9 => r
      .of(&["/", "/s", "/svc-", "/other", "/svc-7/re/1", "/Svc-9/x"])
      .to_string(),
    10 => format!("{svc}{service}/item/{item};p=1"),
    _ => format!("{svc}{service}/unknown/{item}"),
  };
  if r.one_in(3) {
    path += r.of(&[
      "?v=0", "?v=1", "?v=2&v=0", "?q", "?q=1&v=1", "?v=a%20b", "?v=", "?x=1", "#v=1", "?",
    ]);
  }
  let mut h = match r.below(30) {
    0 => request("CONNECT", None),
    1 => request("CONNECT", Some(&path)),
    2 => request("POST", Some(&path)),
    _ => request("GET", Some(&path)),
  };
  for _ in 0 .. r.below(3) {
    let tenant = format!("t{}", r.below(42));
    h.add(b"x-tenant", r.of(&[&tenant, "", "T3", "t3"]).as_bytes());
  }
  if r.one_in(4) {
    h.add(b"x-flag", b"1");
  }
  if r.one_in(4) {
    h.add(b"x-user", r.of(&["u1", "u12", "u2"]).as_bytes());
  }
  if r.one_in(2) {
    h.add(b"x-region", r.of(&["r0", "r1", "r2", "r3", ""]).as_bytes());
  }
  if r.one_in(10) {
    h.add(b"content-type", b"application/grpc");
  }
  h
}

/// Thousands of routes of every kind give each of thousands of requests the route that trying
/// them one after another gives it.
fn the_index_finds_what_trying_every_route_finds(seed: u64, ignore_path_parameters: bool) {
  let mut r = Random(seed);
  let mut routes: Vec<RouteProto> = (0 .. 4999).map(|i| any_route(&mut r, i)).collect();
  routes.push(route(
    "rest",
    PathSpecifier::Prefix("/svc-".to_string()),
    |_| {},
  ));
  let rc = config(routes, |rc| {
    rc.ignore_path_parameters_in_path_matching = ignore_path_parameters
  });
  let (indexed, one_by_one) = tables(&rc);
  let (mut found, mut none) = (HashSet::new(), 0);
  for n in 0 .. 8000 {
    let h = any_request(&mut r);
    let random = r.next();
    let expected = one_by_one.route(&h, random);
    assert_eq!(
      indexed.route(&h, random),
      expected,
      "request {n} of seed {seed}: {h:?}"
    );
    match expected.and_then(|s| s.route) {
      Some(route) => drop(found.insert(route)),
      None => none += 1,
    }
  }
  // The requests reach far into the routes, and some reach none.
  assert!(found.len() > 400, "{} routes", found.len());
  assert!(found.contains(&4999));
  assert!(none > 10, "{none} without a route");
}

#[test]
fn thousands_of_routes_of_every_kind_match_as_one_by_one() {
  for seed in [1, 41191] {
    the_index_finds_what_trying_every_route_finds(seed, false);
  }
}

#[test]
fn thousands_of_routes_match_as_one_by_one_without_path_parameters() {
  the_index_finds_what_trying_every_route_finds(7, true);
}

/// Ten thousand routes that differ in one thing each, which the index tells apart by it: a
/// request is tried against the routes of its own key and the ones every request is left.
#[test]
fn a_request_is_tried_against_few_of_ten_thousand_routes() {
  const ROUTES: usize = 10_000;
  let last = ROUTES - 1;
  let tables_of = |route: &dyn Fn(usize) -> RouteProto| {
    let mut routes: Vec<RouteProto> = (0 .. last).map(route).collect();
    routes.push(self::route(
      "fallback",
      PathSpecifier::Prefix("/".to_string()),
      |_| {},
    ));
    tables(&config(routes, |_| {}))
  };
  let check = |(indexed, one_by_one): &(RouteTable, RouteTable), h: &HeaderMap, expected: &str| {
    assert_eq!(cluster(indexed, h).as_deref(), Some(expected), "{h:?}");
    assert_eq!(cluster(one_by_one, h).as_deref(), Some(expected), "{h:?}");
  };
  let name = |i: usize| format!("c{i}");

  // Prefixes, some of which other prefixes start with: `/p1/` is not what `/p10/` starts with.
  let t = tables_of(&|i| route(&name(i), PathSpecifier::Prefix(format!("/p{i}/")), |_| {}));
  for i in [0, 1, 10, 4242, last - 1] {
    let h = get(&format!("/p{i}/x"));
    check(&t, &h, &name(i));
    assert_eq!(left(&t.0, &h), [i, last]);
  }
  check(&t, &get("/p1"), "fallback");
  assert_eq!(left(&t.0, &get("/p1")), [last]);
  assert_eq!(left(&t.0, &get("/q")), [last]);

  // Paths.
  let t = tables_of(&|i| route(&name(i), PathSpecifier::Path(format!("/p{i}")), |_| {}));
  for i in [0, 1, 10, 4242, last - 1] {
    let h = get(&format!("/p{i}"));
    check(&t, &h, &name(i));
    assert_eq!(left(&t.0, &h), [i, last]);
  }
  check(&t, &get("/p1/"), "fallback");
  assert_eq!(left(&t.0, &get("/p1/")), [last]);

  // Regexes, by the text they start with.
  let t = tables_of(&|i| route(&name(i), regex(&format!("/p{i}/[0-9]+")), |_| {}));
  for i in [0, 1, 10, 4242, last - 1] {
    let h = get(&format!("/p{i}/123"));
    check(&t, &h, &name(i));
    assert_eq!(left(&t.0, &h), [i, last]);
  }
  check(&t, &get("/p1/x"), "fallback");
  assert_eq!(left(&t.0, &get("/p1/x")), [1, last]);

  // Templates, likewise.
  let t = tables_of(&|i| route(&name(i), template(&format!("/p{i}/{{id}}")), |_| {}));
  for i in [0, 1, 10, 4242, last - 1] {
    let h = get(&format!("/p{i}/123"));
    check(&t, &h, &name(i));
    assert_eq!(left(&t.0, &h), [i, last]);
  }

  // Routes of `/` that a header tells apart, which the index keeps under the header's values
  // and not under `/`, which they share.
  let t = tables_of(&|i| {
    route(&name(i), PathSpecifier::Prefix("/".to_string()), |m| {
      m.headers = vec![header_is(":method", "GET"), header_is("x-tenant", &name(i))];
    })
  });
  for i in [0, 1, 10, 4242, last - 1] {
    let mut h = get("/any");
    h.add(b"x-tenant", name(i).as_bytes());
    check(&t, &h, &name(i));
    assert_eq!(left(&t.0, &h), [i, last]);
  }
  check(&t, &get("/any"), "fallback");
  assert_eq!(left(&t.0, &get("/any")), [last]);
  // Any of a header's values may be the route's, and the first route of them is the request's.
  let mut h = get("/any");
  for tenant in ["c77", "unknown", "c5", "c77"] {
    h.add(b"x-tenant", tenant.as_bytes());
  }
  check(&t, &h, "c5");
  assert_eq!(left(&t.0, &h), [5, 77, last]);

  // Routes of one path that a query parameter tells apart, by its first value.
  let t = tables_of(&|i| {
    route(&name(i), PathSpecifier::Path("/search".to_string()), |m| {
      m.query_parameters = vec![query_is("tenant", &name(i))];
    })
  });
  for i in [0, 1, 10, 4242, last - 1] {
    let h = get(&format!("/search?a=b&tenant=c{i}&tenant=c3"));
    check(&t, &h, &name(i));
  }
  check(&t, &get("/search?tenant=unknown"), "fallback");
  check(&t, &get("/search"), "fallback");
}

/// The order of the routes decides between the routes that match, whatever each is kept under.
#[test]
fn the_first_of_the_routes_that_match_is_found() {
  let fill = |routes: &mut Vec<RouteProto>| {
    for i in 0 .. 10 {
      routes.push(route(
        "filler",
        PathSpecifier::Path(format!("/filler/{i}")),
        |_| {},
      ));
    }
  };
  // The routes of the issue: a prefix, a regex, and paths that the first two also match.
  let mut routes = vec![
    route("foo", PathSpecifier::Prefix("/foo".to_string()), |_| {}),
    route("regex", regex("/(.+)"), |_| {}),
    route(
      "baz",
      PathSpecifier::Path("/foo/bar/baz".to_string()),
      |_| {},
    ),
    route("bar", PathSpecifier::Path("/bar".to_string()), |_| {}),
  ];
  fill(&mut routes);
  let (indexed, one_by_one) = tables(&config(routes, |_| {}));
  for (path, expected) in [
    ("/foo/bar/baz", Some("foo")),
    ("/bar", Some("regex")),
    ("/foo", Some("foo")),
    ("/filler/3", Some("regex")),
    ("/", None),
  ] {
    assert_eq!(cluster(&indexed, &get(path)).as_deref(), expected, "{path}");
    assert_eq!(
      cluster(&one_by_one, &get(path)).as_deref(),
      expected,
      "{path}"
    );
  }

  // A path first, then what also matches it: a header's route, a prefix that ignores case, and
  // the rest.
  let mut routes = vec![
    route("path", PathSpecifier::Path("/a/b".to_string()), |m| {
      m.query_parameters = vec![query_is("v", "1")];
    }),
    route("header", PathSpecifier::Prefix("/".to_string()), |m| {
      m.headers = vec![header_is("x-h", "1")];
    }),
    route(
      "caseless",
      PathSpecifier::Prefix("/A/".to_string()),
      caseless,
    ),
    route(
      "separated",
      PathSpecifier::PathSeparatedPrefix("/a".to_string()),
      |_| {},
    ),
    route(
      "connect",
      PathSpecifier::ConnectMatcher(Default::default()),
      |_| {},
    ),
    route("rest", PathSpecifier::Prefix("/".to_string()), |_| {}),
  ];
  fill(&mut routes);
  let (indexed, one_by_one) = tables(&config(routes, |_| {}));
  let with_header = |path: &str| {
    let mut h = get(path);
    h.add(b"x-h", b"1");
    h
  };
  for (h, expected) in [
    (get("/a/b?v=1"), "path"),
    (with_header("/a/b?v=1"), "path"),
    (with_header("/a/b?v=2"), "header"),
    (get("/a/b?v=2"), "caseless"),
    (get("/A/B"), "caseless"),
    (get("/a"), "separated"),
    (get("/ab"), "rest"),
    (get("/A"), "rest"),
    (request("CONNECT", Some("/a")), "separated"),
    (request("CONNECT", Some("/x")), "connect"),
    (request("CONNECT", None), "connect"),
    (with_header("/x"), "header"),
    (get("/filler/3"), "rest"),
  ] {
    assert_eq!(cluster(&indexed, &h).as_deref(), Some(expected), "{h:?}");
    assert_eq!(cluster(&one_by_one, &h).as_deref(), Some(expected), "{h:?}");
  }
}

/// A few routes are tried one after another, without an index.
#[test]
fn few_routes_have_no_index() {
  let routes = |n: usize| {
    (0 .. n)
      .map(|i| route("c", PathSpecifier::Path(format!("/{i}")), |_| {}))
      .collect()
  };
  let table = |n: usize| RouteTable::new(&config(routes(n), |_| {})).unwrap();
  assert!(table(MIN_ROUTES - 1).vhosts[0].index.is_none());
  assert!(table(MIN_ROUTES).vhosts[0].index.is_some());
}

/// Routes are kept under at most [`MAX_NAMES`] header names, those that most routes have, and
/// the routes of the other names are kept under their paths.
#[test]
fn a_request_is_looked_up_for_a_few_header_names() {
  let mut routes = Vec::new();
  for i in 0 .. 200 {
    // Each name tells ten routes apart, and the first names tell ten more.
    let name = format!("x-h{}", i % 20 % (MAX_NAMES + 6));
    routes.push(route(
      &format!("c{i}"),
      PathSpecifier::Prefix("/".to_string()),
      |m| {
        m.headers = vec![header_is(&name, &format!("v{i}"))];
      },
    ));
  }
  let (indexed, one_by_one) = tables(&config(routes, |_| {}));
  let index = indexed.vhosts[0].index.as_ref().unwrap();
  assert_eq!(index.headers.len(), MAX_NAMES);
  for i in 0 .. 200 {
    let mut h = get("/");
    h.add(
      format!("x-h{}", i % 20 % (MAX_NAMES + 6)).as_bytes(),
      format!("v{i}").as_bytes(),
    );
    assert_eq!(cluster(&indexed, &h), Some(format!("c{i}")));
    assert_eq!(cluster(&one_by_one, &h), Some(format!("c{i}")));
  }
}

#[test]
fn a_trie_gives_the_routes_of_the_texts_a_path_starts_with() {
  let mut trie = Trie::default();
  assert!(trie.is_empty());
  let texts = [
    "/abc", "/ab", "", "/abd", "/", "/abc", "/abcdef", "/x/y", "/abc/",
  ];
  for (i, text) in texts.iter().enumerate() {
    trie.insert(text.as_bytes(), i as u32);
  }
  for path in [
    "", "/", "/a", "/ab", "/abc", "/abcd", "/abcdef", "/abcdefg", "/abd/", "/x", "/x/y",
  ] {
    let mut found = Found::new();
    trie.walk(path.as_bytes(), &mut found);
    let mut found: Vec<u32> = found.concat();
    found.sort_unstable();
    let expected: Vec<u32> = (0 .. texts.len() as u32)
      .filter(|i| path.starts_with(texts[*i as usize]))
      .collect();
    assert_eq!(found, expected, "{path}");
  }
}

fn header_regex(name: &str, re: &str) -> HeaderMatcherProto {
  let re = with(|r: &mut RegexMatcher| r.regex = re.to_string());
  header(
    name,
    HeaderMatchSpecifier::StringMatch(string(MatchPattern::SafeRegex(re), false)),
  )
}

fn header_starts(name: &str, text: &str, ignore_case: bool) -> HeaderMatcherProto {
  header(
    name,
    HeaderMatchSpecifier::StringMatch(string(MatchPattern::Prefix(text.to_string()), ignore_case)),
  )
}

/// The headers of one of thousands of virtual clusters of every kind, many of which match the
/// same requests.
fn any_virtual_cluster(r: &mut Random) -> Vec<HeaderMatcherProto> {
  let (service, item) = (r.below(SERVICES), r.below(8));
  let one = |r: &mut Random, kind: usize| match kind {
    0 ..= 4 => header_starts(":path", &format!("/svc-{service}/"), false),
    5 | 6 => header_starts(":path", &format!("/svc-{service}/item/{item}"), false),
    7 => header_starts(":path", &format!("/SVC-{service}/"), true),
    8 ..= 11 => header_regex(":path", &format!("/svc-{service}/re/[0-9]+/x{item}")),
    12 => header_regex(
      ":path",
      r.of(&[
        r".*\.jpg",
        "/(svc-1|svc-2)/.*",
        "(?i)/svc-9/.*",
        "/svc-1?0/v.*",
      ]),
    ),
    13 | 14 => header_is(":path", &format!("/svc-{service}/item/{item}")),
    15 | 16 => header_is(":method", r.of(&["GET", "POST"])),
    17 | 18 => header_is("x-tenant", &format!("t{}", r.below(40))),
    19 => header(
      r.of(&["x-flag", "x-user"]),
      HeaderMatchSpecifier::PresentMatch(r.one_in(2)),
    ),
    20 => with(|m: &mut HeaderMatcherProto| {
      *m = header_is("x-region", r.of(&["r0", "r1", ""]));
      m.invert_match = r.one_in(2);
      m.treat_missing_header_as_empty = r.one_in(2);
    }),
    21 => header_starts("x-user", r.of(&["u1", "u", ""]), false),
    _ => header_starts(":path", r.of(&["/", "/svc-", "/svc-1"]), false),
  };
  let kinds: Vec<usize> = (0 .. 1 + r.below(3)).map(|_| r.below(24)).collect();
  let mut all: Vec<_> = kinds.iter().map(|kind| one(r, *kind)).collect();
  // One that most requests match has a tenant to match, or it would hide those after it.
  if kinds.iter().all(|kind| *kind == 12 || *kind >= 15) {
    all.push(header_is("x-tenant", &format!("t{}", r.below(40))));
  }
  all
}

/// The matchers of the virtual clusters, and their index.
fn virtual_clusters(all: &[Vec<HeaderMatcherProto>]) -> (Vec<Vec<HeaderMatcher>>, HeadersIndex) {
  let all: Vec<Vec<HeaderMatcher>> = all
    .iter()
    .map(|c| c.iter().map(|m| HeaderMatcher::new(m).unwrap()).collect())
    .collect();
  let index = HeadersIndex::new(&all.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap();
  (all, index)
}

/// The virtual cluster that the index finds, and how many it tried.
fn picked(
  all: &[Vec<HeaderMatcher>],
  index: &HeadersIndex,
  h: &HeaderMap,
) -> (Option<usize>, usize) {
  let mut tried = 0;
  let found = index.find(h, |i| {
    tried += 1;
    all[*i].iter().all(|m| m.matches(h))
  });
  (found, tried)
}

#[test]
fn thousands_of_virtual_clusters_match_as_one_by_one() {
  for seed in [1, 41191] {
    let mut r = Random(seed);
    let protos: Vec<_> = (0 .. 5000).map(|_| any_virtual_cluster(&mut r)).collect();
    let (all, index) = virtual_clusters(&protos);
    let (mut found, mut none, mut tries, mut one_by_one) = (HashSet::new(), 0, 0, 0);
    for n in 0 .. 8000 {
      let h = any_request(&mut r);
      let expected = all.iter().position(|c| c.iter().all(|m| m.matches(&h)));
      let (picked, tried) = picked(&all, &index, &h);
      assert_eq!(picked, expected, "request {n} of seed {seed}: {h:?}");
      match expected {
        Some(c) => drop(found.insert(c)),
        None => none += 1,
      }
      tries += tried;
      one_by_one += expected.map_or(all.len(), |c| c + 1);
    }
    // The requests reach far into the virtual clusters, some reach none, and the index spares
    // most of those before the one that is found.
    assert!(found.len() > 200, "{} virtual clusters", found.len());
    assert!(found.iter().any(|c| *c > 1000));
    assert!(none > 10, "{none} without a virtual cluster");
    assert!(tries * 2 < one_by_one, "{tries} of {one_by_one}");
  }
}

#[test]
fn a_request_is_tried_against_few_of_ten_thousand_virtual_clusters() {
  // Every one is of GET requests, and each of a path of its own: the path tells them apart.
  let protos: Vec<_> = (0 .. 10_000)
    .map(|i| {
      let path = match i % 3 {
        0 => header_regex(":path", &format!("/vc{i}/.*")),
        1 => header_starts(":path", &format!("/vc{i}/"), false),
        _ => header_is(":path", &format!("/vc{i}/x")),
      };
      vec![header_is(":method", "GET"), path]
    })
    .collect();
  let (all, index) = virtual_clusters(&protos);
  for i in [0, 1, 2, 4999, 9999] {
    let h = get(&format!("/vc{i}/x"));
    assert_eq!(picked(&all, &index, &h), (Some(i), 1));
  }
  assert_eq!(picked(&all, &index, &get("/vc10000/x")), (None, 0));
  let post = request("POST", Some("/vc7/x"));
  assert_eq!(picked(&all, &index, &post), (None, 1));
  // A text that another starts with: both are tried, in their order.
  assert_eq!(picked(&all, &index, &get("/vc1/")), (Some(1), 1));
  assert_eq!(picked(&all, &index, &get("/vc10/x")), (Some(10), 1));
}

#[test]
fn the_first_of_the_virtual_clusters_that_match_is_found() {
  let protos: Vec<_> = (0 .. 40)
    .map(|i| match i {
      10 => vec![header_starts(":path", "/a/b", false)],
      20 => vec![header(":path", HeaderMatchSpecifier::PresentMatch(true))],
      30 => vec![header_starts(":path", "/a", false)],
      _ if i % 2 == 0 => vec![header_is("x-tenant", &format!("t{i}"))],
      _ => vec![header("x-none", HeaderMatchSpecifier::PresentMatch(true))],
    })
    .collect();
  let (all, index) = virtual_clusters(&protos);
  // Those without a text before it are tried first.
  assert_eq!(picked(&all, &index, &get("/a/b/c")), (Some(10), 6));
  assert_eq!(picked(&all, &index, &get("/a/c")), (Some(20), 11));
  assert_eq!(picked(&all, &index, &get("/x")), (Some(20), 11));
  let mut twice = get("/x");
  twice.add(b"x-tenant", b"t8");
  twice.add(b"x-tenant", b"t8");
  twice.add(b"x-tenant", b"t4");
  assert_eq!(picked(&all, &index, &twice), (Some(4), 3));
}

#[test]
fn few_virtual_clusters_or_those_without_texts_have_no_index() {
  let of = |n: usize, f: fn(usize) -> HeaderMatcherProto| {
    let all: Vec<Vec<HeaderMatcher>> = (0 .. n)
      .map(|i| vec![HeaderMatcher::new(&f(i)).unwrap()])
      .collect();
    HeadersIndex::new(&all.iter().map(Vec::as_slice).collect::<Vec<_>>()).is_some()
  };
  let tenant = |i: usize| header_is("x-tenant", &format!("t{i}"));
  assert!(!of(MIN_ROUTES - 1, tenant));
  assert!(of(MIN_ROUTES, tenant));
  assert!(!of(100, |_| header(
    "x-flag",
    HeaderMatchSpecifier::PresentMatch(true)
  )));
  assert!(!of(100, |_| header_regex(":path", ".*/x")));
}

/// Many small tables of routes and of virtual clusters, just over the size an index starts at,
/// each against a few hundred requests: `INDEX_SEEDS` of them (300).
#[test]
fn small_tables_of_many_seeds_match_as_one_by_one() {
  let seeds: u64 = std::env::var("INDEX_SEEDS")
    .ok()
    .and_then(|s| s.parse().ok())
    .unwrap_or(300);
  for seed in 1 ..= seeds {
    let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let n = 8 + r.below(57);
    let routes: Vec<RouteProto> = (0 .. n).map(|i| any_route(&mut r, i)).collect();
    let ignore = r.one_in(4);
    let rc = config(routes, |rc| {
      rc.ignore_path_parameters_in_path_matching = ignore
    });
    let (indexed, one_by_one) = tables(&rc);
    let protos: Vec<_> = (0 .. n).map(|_| any_virtual_cluster(&mut r)).collect();
    let (all, index) = virtual_clusters(&protos);
    for k in 0 .. 300 {
      let h = any_request(&mut r);
      let random = r.next();
      assert_eq!(
        indexed.route(&h, random),
        one_by_one.route(&h, random),
        "request {k} of seed {seed} ({n} routes): {h:?}"
      );
      assert_eq!(
        picked(&all, &index, &h).0,
        all.iter().position(|c| c.iter().all(|m| m.matches(&h))),
        "request {k} of seed {seed} ({n} virtual clusters): {h:?}"
      );
    }
  }
}
