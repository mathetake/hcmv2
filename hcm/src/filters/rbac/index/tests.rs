//! The index finds the policy that trying every policy finds, among thousands of them.

use super::super::*;
use super::*;
use crate::filters::testing::FakeCallbacks;
use crate::request_headers::Certificates;
use crate::with;
use envoy_types::pb::envoy::config::rbac::v3::{permission, principal};
use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
use envoy_types::pb::envoy::config::route::v3::HeaderMatcher as HeaderMatcherProto;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as StringMatcherProto;
use std::cell::Cell;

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

/// More names than the index looks up.
const NAMES: [&str; 12] = [
  "x-user", "x-team", "x-org", "x-a", "x-b", "x-c", "x-d", "x-e", "x-f", "x-g", "x-h", "x-i",
];
const PATHS: [&str; 6] = ["/", "/a", "/a/b", "/users", "/users/1", "/admin"];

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

fn header_exact(name: &str, value: &str) -> HeaderMatcherProto {
  header(name, HeaderMatchSpecifier::StringMatch(exact(value)))
}

fn url_path(m: StringMatcherProto) -> PathMatcher {
  with(|p: &mut PathMatcher| p.rule = Some(PathRule::Path(m)))
}

fn perm(rule: Rule) -> Permission {
  with(|p: &mut Permission| p.rule = Some(rule))
}

fn princ(id: Identifier) -> Principal {
  with(|p: &mut Principal| p.identifier = Some(id))
}

fn policy(permissions: Vec<Permission>, principals: Vec<Principal>) -> PolicyProto {
  with(|p: &mut PolicyProto| {
    p.permissions = permissions;
    p.principals = principals;
  })
}

fn value(random: &mut Random) -> String {
  format!("v{}", random.below(150))
}

/// A path of the few, or one of many.
fn a_path(random: &mut Random) -> String {
  match random.one_in(5) {
    true => random.of(&PATHS).to_string(),
    false => format!("/users/{}", random.below(80)),
  }
}

/// A header matcher of every kind: most need one value, some do not.
fn any_header(random: &mut Random) -> HeaderMatcherProto {
  let name = if random.one_in(6) {
    ":method"
  } else {
    random.of(&NAMES)
  };
  let value = if name == ":method" {
    random.of(&["GET", "POST"]).to_string()
  } else {
    value(random)
  };
  let mut m = match random.below(12) {
    0 => header(name, HeaderMatchSpecifier::PresentMatch(random.one_in(2))),
    1 => header(
      name,
      HeaderMatchSpecifier::StringMatch(string(MatchPattern::Prefix(value), false)),
    ),
    2 => header(
      name,
      HeaderMatchSpecifier::StringMatch(string(MatchPattern::Exact(value), true)),
    ),
    _ => header_exact(name, &value),
  };
  m.invert_match = random.one_in(15);
  m.treat_missing_header_as_empty = random.one_in(15);
  m
}

fn any_path(random: &mut Random) -> PathMatcher {
  let path = a_path(random);
  url_path(match random.below(4) {
    0 => string(MatchPattern::Prefix(path), false),
    1 => string(MatchPattern::Exact(path.to_uppercase()), true),
    _ => exact(&path),
  })
}

fn any_permission(random: &mut Random, depth: usize) -> Permission {
  let set = |random: &mut Random| {
    with(|s: &mut permission::Set| {
      s.rules = (0 .. 1 + random.below(3))
        .map(|_| any_permission(random, depth + 1))
        .collect()
    })
  };
  perm(match random.below(if depth < 3 { 16 } else { 12 }) {
    0 => Rule::Any(true),
    1 ..= 3 => Rule::UrlPath(any_path(random)),
    4 ..= 11 => Rule::Header(any_header(random)),
    12 | 13 => Rule::AndRules(set(random)),
    14 => Rule::OrRules(set(random)),
    _ => Rule::NotRule(Box::new(any_permission(random, depth + 1))),
  })
}

/// A permission that few requests have: it needs a value, or one of a few, whatever else.
fn few_permission(random: &mut Random, depth: usize) -> Permission {
  let name = random.of(&NAMES);
  perm(match random.below(if depth < 2 { 10 } else { 6 }) {
    0 => Rule::UrlPath(url_path(exact(&a_path(random)))),
    1 ..= 5 => Rule::Header(header_exact(name, &value(random))),
    6 | 7 => Rule::AndRules(with(|s: &mut permission::Set| {
      s.rules = vec![
        any_permission(random, depth + 1),
        few_permission(random, depth + 1),
        any_permission(random, depth + 1),
      ]
    })),
    _ => Rule::OrRules(with(|s: &mut permission::Set| {
      s.rules = (0 .. 1 + random.below(3))
        .map(|_| few_permission(random, depth + 1))
        .collect()
    })),
  })
}

fn authenticated(name: Option<StringMatcherProto>) -> Identifier {
  Identifier::Authenticated(with(|a: &mut principal::Authenticated| {
    a.principal_name = name
  }))
}

fn account(random: &mut Random) -> String {
  format!("spiffe://cluster/sa/{}", random.below(120))
}

fn any_principal(random: &mut Random, depth: usize) -> Principal {
  let set = |random: &mut Random| {
    with(|s: &mut principal::Set| {
      s.ids = (0 .. 1 + random.below(3))
        .map(|_| any_principal(random, depth + 1))
        .collect()
    })
  };
  let name = account(random);
  princ(match random.below(if depth < 3 { 18 } else { 14 }) {
    0 => Identifier::Any(true),
    1 => Identifier::UrlPath(any_path(random)),
    2 => authenticated(None),
    3 => authenticated(Some(string(MatchPattern::Prefix(name), false))),
    4 ..= 8 => authenticated(Some(exact(&name))),
    9 ..= 13 => Identifier::Header(any_header(random)),
    14 | 15 => Identifier::AndIds(set(random)),
    16 => Identifier::OrIds(set(random)),
    _ => Identifier::NotId(Box::new(any_principal(random, depth + 1))),
  })
}

/// As [`few_permission`], of principals.
fn few_principal(random: &mut Random, depth: usize) -> Principal {
  let name = random.of(&NAMES);
  princ(match random.below(if depth < 2 { 10 } else { 6 }) {
    0 ..= 2 => authenticated(Some(exact(&account(random)))),
    3 ..= 5 => Identifier::Header(header_exact(name, &value(random))),
    6 | 7 => Identifier::AndIds(with(|s: &mut principal::Set| {
      s.ids = vec![
        any_principal(random, depth + 1),
        few_principal(random, depth + 1),
        any_principal(random, depth + 1),
      ]
    })),
    _ => Identifier::OrIds(with(|s: &mut principal::Set| {
      s.ids = (0 .. 1 + random.below(3))
        .map(|_| few_principal(random, depth + 1))
        .collect()
    })),
  })
}

/// A policy of any kind: most are of few requests, by their permissions, their principals or
/// both.
fn any_policy(random: &mut Random) -> PolicyProto {
  let kind = random.below(100);
  let (few_permissions, few_principals) = (kind < 80, !(20 .. 60).contains(&kind));
  let some = |random: &mut Random| 1 + random.below(2);
  policy(
    (0 .. some(random))
      .map(|_| match few_permissions {
        true => few_permission(random, 0),
        false => any_permission(random, 0),
      })
      .collect(),
    (0 .. some(random))
      .map(|_| match few_principals {
        true => few_principal(random, 0),
        false => any_principal(random, 0),
      })
      .collect(),
  )
}

fn engine(policies: impl IntoIterator<Item = PolicyProto>) -> PolicyEngine {
  PolicyEngine::new(&with(|r: &mut RbacRules| {
    r.policies = policies
      .into_iter()
      .enumerate()
      .map(|(i, p)| (format!("p{i:05}"), p))
      .collect();
  }))
  .unwrap()
}

/// A stream with headers of the policies' names, some of them twice, a path of theirs and, most
/// of the time, a peer certificate.
fn any_stream(random: &mut Random) -> FakeCallbacks {
  let path = match random.below(4) {
    0 => format!("{}?q=1", a_path(random)),
    1 => format!("{};p=1", a_path(random)),
    _ => a_path(random),
  };
  let mut pairs = vec![
    (
      ":method".to_string(),
      random.of(&["GET", "POST"]).to_string(),
    ),
    (":path".to_string(), path),
  ];
  for _ in 0 .. random.below(8) {
    pairs.push((random.of(&NAMES).to_string(), value(random)));
  }
  let pairs: Vec<(&str, &str)> = pairs
    .iter()
    .map(|(k, v)| (k.as_str(), v.as_str()))
    .collect();
  let mut cb = FakeCallbacks::with_request(&pairs);
  cb.ignore_path_parameters = random.one_in(2);
  if !random.one_in(4) {
    cb.certificates = Some(Certificates {
      peer_uri_sans: vec![account(random)],
      peer_dns_sans: vec![account(random), account(random)],
      peer_subject: account(random),
      ..Default::default()
    });
  }
  cb
}

/// What the matchers of a stream read.
fn request(cb: &FakeCallbacks) -> Request<'_> {
  Request {
    headers: cb.request_headers.as_ref().unwrap(),
    info: cb.stream_info().unwrap(),
    route_metadata: cb.route_metadata(),
    dynamic_metadata: &cb.dynamic_metadata,
    filter_state: Some(&cb.filter_state),
    ignore_path_parameters: cb.ignore_path_parameters,
    path: OnceCell::new(),
  }
}

/// The policy that the engine finds, and how many policies it tried.
fn found(engine: &PolicyEngine, cb: &FakeCallbacks) -> (Option<usize>, usize) {
  let r = request(cb);
  let tried = Cell::new(0);
  let matches = |i: usize| {
    tried.set(tried.get() + 1);
    engine.policies[i].1.matches(&r)
  };
  let found = engine.index.as_ref().unwrap().find(&r, matches);
  (found, tried.get())
}

fn one_by_one(engine: &PolicyEngine, cb: &FakeCallbacks) -> Option<usize> {
  let r = request(cb);
  engine.policies.iter().position(|(_, p)| p.matches(&r))
}

#[test]
fn thousands_of_policies_of_every_kind_match_as_one_by_one() {
  for seed in [1, 41191] {
    let mut random = Random(seed);
    let engine = engine((0 .. 3000).map(|_| any_policy(&mut random)));
    let (mut matched, mut tried, mut later, mut linear) = (0, 0, 0, 0);
    for _ in 0 .. 4000 {
      let cb = any_stream(&mut random);
      let expected = one_by_one(&engine, &cb);
      let (found, tries) = found(&engine, &cb);
      assert_eq!(found, expected, "seed {seed}");
      // What the filter decides is the same.
      let (allowed, name) = engine.allows(&request(&cb), &mut None);
      assert_eq!(name, expected.map(|i| engine.policies[i].0.as_str()));
      assert_eq!(allowed, expected.is_some());
      matched += usize::from(expected.is_some());
      later += usize::from(expected.is_some_and(|i| i > 100));
      tried += tries;
      linear += expected.map_or(engine.policies.len(), |i| i + 1);
    }
    // The requests are of every kind too: some match no policy, most a late one, and the index
    // spares most of the policies that come before it.
    assert!(matched > 3000 && matched < 3950, "{matched}");
    assert!(later > 2000, "{later}");
    assert!(tried * 2 < linear, "{tried} of {linear}");
  }
}

/// Many small sets of policies, just over the number an index starts at, each against a few
/// hundred requests: `INDEX_SEEDS` of them (300).
#[test]
fn small_sets_of_many_seeds_match_as_one_by_one() {
  let seeds: u64 = std::env::var("INDEX_SEEDS")
    .ok()
    .and_then(|s| s.parse().ok())
    .unwrap_or(300);
  for seed in 1 ..= seeds {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let n = MIN_POLICIES + random.below(57);
    let engine = engine((0 .. n).map(|_| any_policy(&mut random)));
    for k in 0 .. 300 {
      let cb = any_stream(&mut random);
      let expected = one_by_one(&engine, &cb);
      assert_eq!(
        found(&engine, &cb).0,
        expected,
        "request {k} of seed {seed} ({n} policies)"
      );
    }
  }
}

#[test]
fn a_request_is_tried_against_few_of_ten_thousand_policies() {
  // Every policy needs the method, and each a user of its own: the user tells them apart.
  let users = engine((0 .. 10_000).map(|i| {
    let method = perm(Rule::Header(header_exact(":method", "GET")));
    let path = perm(Rule::UrlPath(url_path(string(
      MatchPattern::Prefix("/".to_string()),
      false,
    ))));
    let both = with(|s: &mut permission::Set| s.rules = vec![method, path]);
    policy(
      vec![perm(Rule::AndRules(both))],
      vec![princ(Identifier::Header(header_exact(
        "x-user",
        &format!("u{i}"),
      )))],
    )
  }));
  let cb = FakeCallbacks::with_request(&[(":method", "GET"), (":path", "/p"), ("x-user", "u9999")]);
  assert_eq!(found(&users, &cb), (Some(9999), 1));
  let cb = FakeCallbacks::with_request(&[(":method", "GET"), (":path", "/p"), ("x-user", "none")]);
  assert_eq!(found(&users, &cb), (None, 0));
  let cb = FakeCallbacks::with_request(&[(":method", "POST"), (":path", "/p"), ("x-user", "u7")]);
  assert_eq!(found(&users, &cb), (None, 1));

  // Policies of two service accounts each, and a certificate with one of them in any place.
  let accounts = engine((0 .. 10_000).map(|i| {
    let name = |n: usize| princ(authenticated(Some(exact(&format!("sa-{n}")))));
    let either = with(|s: &mut principal::Set| s.ids = vec![name(2 * i), name(2 * i + 1)]);
    policy(
      vec![perm(Rule::Any(true))],
      vec![princ(Identifier::OrIds(either))],
    )
  }));
  let with_certificate = |c: Certificates| {
    let mut cb = FakeCallbacks::with_request(&[(":path", "/p")]);
    cb.certificates = Some(c);
    cb
  };
  let uri = with_certificate(Certificates {
    peer_uri_sans: vec!["sa-19999".to_string()],
    ..Default::default()
  });
  assert_eq!(found(&accounts, &uri), (Some(9999), 1));
  let dns = with_certificate(Certificates {
    peer_dns_sans: vec!["other".to_string(), "sa-4000".to_string()],
    ..Default::default()
  });
  assert_eq!(found(&accounts, &dns), (Some(2000), 1));
  let subject = with_certificate(Certificates {
    peer_subject: "sa-3".to_string(),
    ..Default::default()
  });
  assert_eq!(found(&accounts, &subject), (Some(1), 1));
  // Both names of a policy, and the names of two policies: the first policy is found.
  let both = with_certificate(Certificates {
    peer_uri_sans: vec!["sa-41".to_string(), "sa-40".to_string()],
    peer_dns_sans: vec!["sa-8".to_string()],
    ..Default::default()
  });
  assert_eq!(found(&accounts, &both), (Some(4), 1));
  let plain = FakeCallbacks::with_request(&[(":path", "/p")]);
  assert_eq!(found(&accounts, &plain), (None, 0));

  // Policies of a path each.
  let paths = engine((0 .. 10_000).map(|i| {
    policy(
      vec![perm(Rule::UrlPath(url_path(exact(&format!("/{i}")))))],
      vec![princ(Identifier::Any(true))],
    )
  }));
  let cb = FakeCallbacks::with_request(&[(":path", "/777?q=1")]);
  assert_eq!(found(&paths, &cb), (Some(777), 1));
}

#[test]
fn the_first_of_the_policies_that_match_is_found() {
  // Policies with keys among policies without: the request has the key of the 30th and of the
  // 10th, and the 20th matches any request.
  let engine = engine((0 .. 40).map(|i| {
    let user = |u: &str| princ(Identifier::Header(header_exact("x-user", u)));
    let principal = match i {
      10 => user("b"),
      20 => princ(Identifier::Any(true)),
      30 => user("a"),
      _ if i % 2 == 0 => user(&format!("u{i}")),
      _ => princ(Identifier::Header(header(
        "x-none",
        HeaderMatchSpecifier::PresentMatch(true),
      ))),
    };
    policy(vec![perm(Rule::Any(true))], vec![principal])
  }));
  let stream = |users: &[&str]| {
    let mut pairs = vec![(":path", "/p")];
    pairs.extend(users.iter().map(|u| ("x-user", *u)));
    FakeCallbacks::with_request(&pairs)
  };
  // The policies without keys before it are tried first.
  assert_eq!(found(&engine, &stream(&["a", "b"])), (Some(10), 6));
  assert_eq!(found(&engine, &stream(&["a"])), (Some(20), 11));
  assert_eq!(found(&engine, &stream(&[])), (Some(20), 11));
  // A value that the header has twice gives its policy once.
  assert_eq!(found(&engine, &stream(&["u38", "u38"])), (Some(20), 11));
}

#[test]
fn few_policies_or_policies_without_keys_have_no_index() {
  let user = |i: usize| {
    policy(
      vec![perm(Rule::Any(true))],
      vec![princ(Identifier::Header(header_exact(
        "x-user",
        &format!("u{i}"),
      )))],
    )
  };
  assert!(engine((0 .. MIN_POLICIES - 1).map(user)).index.is_none());
  assert!(engine((0 .. MIN_POLICIES).map(user)).index.is_some());
  let any = |_| {
    policy(
      vec![perm(Rule::Any(true))],
      vec![princ(Identifier::Any(true))],
    )
  };
  assert!(engine((0 .. 100).map(any)).index.is_none());
}

#[test]
fn a_request_is_looked_up_for_a_few_header_names() {
  // Twenty names of twenty policies each, and one name of five: the five are kept under no key.
  let engine = engine((0 .. 405).map(|i| {
    let name = if i < 400 {
      format!("x-{:02}", i % 20)
    } else {
      "x-few".to_string()
    };
    policy(
      vec![perm(Rule::Any(true))],
      vec![princ(Identifier::Header(header_exact(
        &name,
        &format!("v{i}"),
      )))],
    )
  }));
  let index = engine.index.as_ref().unwrap();
  assert_eq!(index.headers.len(), MAX_NAMES);
  assert_eq!(index.rest.len(), 405 - 20 * MAX_NAMES);
  for i in [0, 7, 19, 250, 399, 404] {
    let name = if i < 400 {
      format!("x-{:02}", i % 20)
    } else {
      "x-few".to_string()
    };
    let value = format!("v{i}");
    let cb = FakeCallbacks::with_request(&[(":path", "/p"), (&name, &value)]);
    assert_eq!(found(&engine, &cb).0, Some(i));
    assert_eq!(one_by_one(&engine, &cb), Some(i));
  }
}
