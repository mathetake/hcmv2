//! The route's `hash_policy`, as `Http::HashPolicyImpl` evaluates it for the load balancer.

use super::matcher::{cookies, query_pairs, query_params, QueryPairs};
use super::substitution;
use crate::filter_state::FilterState;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::route::v3::route_action::hash_policy::PolicySpecifier;
use envoy_types::pb::envoy::config::route::v3::route_action::HashPolicy as HashPolicyProto;
use regex::Regex;
use std::net::SocketAddr;

pub struct HashPolicy {
  methods: Vec<(Method, bool)>,
}

enum Method {
  Header {
    name: Vec<u8>,
    rewrite: Option<(Regex, String)>,
  },
  Cookie {
    name: String,
    path: String,
    ttl_s: Option<i64>,
    attributes: Vec<(String, String)>,
  },
  SourceIp,
  QueryParameter(String),
  /// The hash of the `Hashable` filter state object under the key.
  FilterState(String),
}

/// What a hash policy reads besides the request headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct HashInput<'a> {
  /// The stream's downstream remote address, which may come from `x-forwarded-for`.
  pub remote: Option<SocketAddr>,
  /// The downstream connection's remote and local addresses, which a generated cookie hashes.
  pub connection: Option<(SocketAddr, SocketAddr)>,
  pub filter_state: Option<&'a FilterState>,
}

/// The hash key, and the `set-cookie` values for the cookies the policy generated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hash {
  pub key: Option<u64>,
  pub set_cookies: Vec<Vec<u8>>,
}

impl HashPolicy {
  pub fn new(policies: &[HashPolicyProto]) -> Result<Option<Self>, String> {
    let mut methods = Vec::new();
    for p in policies {
      let method = match p.policy_specifier.as_ref().ok_or("hash policy not set")? {
        PolicySpecifier::Header(h) => Method::Header {
          name: h.header_name.to_ascii_lowercase().into_bytes(),
          rewrite: h.regex_rewrite.as_ref().map(substitution).transpose()?,
        },
        PolicySpecifier::Cookie(c) => Method::Cookie {
          name: c.name.clone(),
          path: c.path.clone(),
          ttl_s: c.ttl.as_ref().map(|d| d.seconds),
          attributes: c
            .attributes
            .iter()
            .map(|a| (a.name.clone(), a.value.clone()))
            .collect(),
        },
        PolicySpecifier::ConnectionProperties(c) if c.source_ip => Method::SourceIp,
        PolicySpecifier::ConnectionProperties(_) => continue,
        PolicySpecifier::QueryParameter(q) => Method::QueryParameter(q.name.clone()),
        PolicySpecifier::FilterState(f) => Method::FilterState(f.key.clone()),
        _ => return Err("unknown hash policy".to_string()),
      };
      methods.push((method, p.terminal));
    }
    Ok((!policies.is_empty()).then_some(Self { methods }))
  }

  /// `HashPolicyImpl::generateHash`: each method's hash is mixed into the ones before it, until a
  /// terminal method has a hash.
  pub fn generate(&self, headers: &HeaderMap, input: &HashInput) -> Hash {
    let mut out = Hash::default();
    let mut read = Read::default();
    for (method, terminal) in &self.methods {
      if let Some(new) = method.evaluate(headers, input, &mut read, &mut out.set_cookies) {
        let old = out.key.map_or(0, |h| h.rotate_left(1));
        out.key = Some(old ^ new);
      }
      if *terminal && out.key.is_some() {
        break;
      }
    }
    out
  }
}

/// The request's cookies and query parameters, read once for the methods of a policy that hash
/// one of them.
#[derive(Default)]
struct Read<'a> {
  cookies: Option<Vec<(&'a [u8], &'a [u8])>>,
  /// `None` within for a path that is not UTF-8, which is then read for each method.
  query: Option<Option<QueryPairs<'a>>>,
}

impl Method {
  fn evaluate<'a>(
    &self,
    headers: &'a HeaderMap,
    input: &HashInput,
    read: &mut Read<'a>,
    set_cookies: &mut Vec<Vec<u8>>,
  ) -> Option<u64> {
    match self {
      Method::Header { name, rewrite } => {
        let first = headers.get(name)?;
        if rewrite.is_none() && headers.get_nth(name, 1).is_none() {
          return Some(xxh64(first, 0));
        }
        let values = headers.get_all(name);
        let mut values: Vec<Vec<u8>> = match rewrite {
          Some((re, sub)) => values
            .iter()
            .map(|v| {
              re.replace_all(&String::from_utf8_lossy(v), sub.as_str())
                .into_owned()
                .into_bytes()
            })
            .collect(),
          None => values.iter().map(|v| v.to_vec()).collect(),
        };
        values.sort();
        Some(values.iter().fold(0, |seed, v| xxh64(v, seed)))
      },
      Method::Cookie {
        name,
        path,
        ttl_s,
        attributes,
      } => {
        let existing = read
          .cookies
          .get_or_insert_with(|| cookies(headers))
          .iter()
          .find(|(k, _)| *k == name.as_bytes())
          .map(|(_, v)| *v)
          .unwrap_or_default();
        if !existing.is_empty() {
          return Some(xxh64(existing, 0));
        }
        let ttl_s = (*ttl_s)?;
        let (remote, local) = input.connection?;
        let value = format!("{:016x}", xxh64(format!("{remote}{local}").as_bytes(), 0));
        set_cookies.push(set_cookie(name, &value, path, ttl_s, attributes));
        Some(xxh64(value.as_bytes(), 0))
      },
      Method::SourceIp => input
        .remote
        .map(|a| xxh64(a.ip().to_string().as_bytes(), 0)),
      Method::QueryParameter(name) => {
        let path = headers.get(b":path").unwrap_or_default();
        let pairs = read
          .query
          .get_or_insert_with(|| std::str::from_utf8(path).ok().map(query_pairs));
        match pairs {
          Some(pairs) => pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| xxh64(v.as_bytes(), 0)),
          None => query_params(path)
            .into_iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| xxh64(v.as_bytes(), 0)),
        }
      },
      Method::FilterState(key) => input.filter_state?.hash(key),
    }
  }
}

/// `Http::Utility::makeSetCookieValue` with `httponly`.
pub(crate) fn set_cookie(
  name: &str,
  value: &str,
  path: &str,
  max_age_s: i64,
  attributes: &[(String, String)],
) -> Vec<u8> {
  let mut out = format!("{name}=\"{value}\"");
  if max_age_s != 0 {
    out.push_str(&format!("; Max-Age={max_age_s}"));
  }
  if !path.is_empty() {
    out.push_str(&format!("; Path={path}"));
  }
  for (name, value) in attributes {
    if value.is_empty() {
      out.push_str(&format!("; {name}"));
    } else {
      out.push_str(&format!("; {name}={value}"));
    }
  }
  out.push_str("; HttpOnly");
  out.into_bytes()
}

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn read64(b: &[u8]) -> u64 {
  u64::from_le_bytes(b[.. 8].try_into().unwrap())
}

fn read32(b: &[u8]) -> u64 {
  u32::from_le_bytes(b[.. 4].try_into().unwrap()) as u64
}

fn round(acc: u64, input: u64) -> u64 {
  acc
    .wrapping_add(input.wrapping_mul(P2))
    .rotate_left(31)
    .wrapping_mul(P1)
}

fn merge_round(acc: u64, value: u64) -> u64 {
  (acc ^ round(0, value)).wrapping_mul(P1).wrapping_add(P4)
}

/// XXH64, the hash Envoy's `HashUtil::xxHash64` uses.
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
  let mut p = input;
  let mut h = if p.len() >= 32 {
    let mut v = [
      seed.wrapping_add(P1).wrapping_add(P2),
      seed.wrapping_add(P2),
      seed,
      seed.wrapping_sub(P1),
    ];
    while p.len() >= 32 {
      for (i, v) in v.iter_mut().enumerate() {
        *v = round(*v, read64(&p[i * 8 ..]));
      }
      p = &p[32 ..];
    }
    let mut h = v[0]
      .rotate_left(1)
      .wrapping_add(v[1].rotate_left(7))
      .wrapping_add(v[2].rotate_left(12))
      .wrapping_add(v[3].rotate_left(18));
    for v in v {
      h = merge_round(h, v);
    }
    h
  } else {
    seed.wrapping_add(P5)
  };
  h = h.wrapping_add(input.len() as u64);
  while p.len() >= 8 {
    h ^= round(0, read64(p));
    h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
    p = &p[8 ..];
  }
  if p.len() >= 4 {
    h ^= read32(p).wrapping_mul(P1);
    h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
    p = &p[4 ..];
  }
  for &b in p {
    h ^= (b as u64).wrapping_mul(P5);
    h = h.rotate_left(11).wrapping_mul(P1);
  }
  h ^= h >> 33;
  h = h.wrapping_mul(P2);
  h ^= h >> 29;
  h = h.wrapping_mul(P3);
  h ^ (h >> 32)
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::config::route::v3::route_action::hash_policy::{
    ConnectionProperties,
    Cookie,
    CookieAttribute,
    FilterState as FilterStatePolicy,
    Header,
    QueryParameter,
  };
  use envoy_types::pb::envoy::r#type::matcher::v3::{RegexMatchAndSubstitute, RegexMatcher};
  use envoy_types::pb::google::protobuf::Duration;

  #[test]
  fn xxh64_matches_envoy() {
    // test/common/common/hash_test.cc.
    assert_eq!(xxh64(b"foo", 0), 3728699739546630719);
    assert_eq!(xxh64(b"bar", 0), 5234164152756840025);
    assert_eq!(xxh64(b"foo\nbar", 0), 8917841378505826757);
    assert_eq!(xxh64(b"lyft", 0), 4400747396090729504);
    assert_eq!(xxh64(b"", 0), 17241709254077376921);
    // Long enough for the four lanes, from the reference implementation.
    assert_eq!(
      xxh64(b"Nobody inspects the spammish repetition", 0),
      0xfbcea83c8a378bf1
    );
    assert_eq!(xxh64(b"xxhash", 20141025), 0xb559b98d844e0635);
  }

  fn policy(specifier: PolicySpecifier, terminal: bool) -> HashPolicyProto {
    crate::with(|p: &mut HashPolicyProto| {
      p.policy_specifier = Some(specifier.clone());
      p.terminal = terminal;
    })
  }

  fn header(name: &str) -> PolicySpecifier {
    PolicySpecifier::Header(crate::with(|h: &mut Header| {
      h.header_name = name.to_string()
    }))
  }

  fn cookie(name: &str, ttl_s: Option<i64>, path: &str) -> PolicySpecifier {
    PolicySpecifier::Cookie(crate::with(|c: &mut Cookie| {
      c.name = name.to_string();
      c.ttl = ttl_s.map(|s| crate::with(|d: &mut Duration| d.seconds = s));
      c.path = path.to_string();
    }))
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn generate(policies: &[HashPolicyProto], h: &HeaderMap, input: &HashInput) -> Hash {
    HashPolicy::new(policies)
      .unwrap()
      .unwrap()
      .generate(h, input)
  }

  #[test]
  fn no_policies() {
    assert!(HashPolicy::new(&[]).unwrap().is_none());
  }

  #[test]
  fn header_values_are_sorted_and_chained() {
    let p = [policy(header("X-Key"), false)];
    let one = generate(&p, &headers(&[("x-key", "foo")]), &HashInput::default());
    assert_eq!(one.key, Some(xxh64(b"foo", 0)));
    let two = generate(
      &p,
      &headers(&[("x-key", "foo"), ("x-key", "bar")]),
      &HashInput::default(),
    );
    assert_eq!(two.key, Some(xxh64(b"foo", xxh64(b"bar", 0))));
    let swapped = generate(
      &p,
      &headers(&[("x-key", "bar"), ("x-key", "foo")]),
      &HashInput::default(),
    );
    assert_eq!(swapped, two);
    assert_eq!(generate(&p, &headers(&[]), &HashInput::default()).key, None);
  }

  #[test]
  fn header_values_can_be_rewritten() {
    let rewrite = crate::with(|r: &mut RegexMatchAndSubstitute| {
      r.pattern = Some(crate::with(|m: &mut RegexMatcher| {
        m.regex = "^/(\\w+)/.*".to_string()
      }));
      r.substitution = "\\1".to_string();
    });
    let specifier = PolicySpecifier::Header(crate::with(|h: &mut Header| {
      h.header_name = ":path".to_string();
      h.regex_rewrite = Some(rewrite.clone());
    }));
    let hash = generate(
      &[policy(specifier, false)],
      &headers(&[(":path", "/users/1")]),
      &HashInput::default(),
    );
    assert_eq!(hash.key, Some(xxh64(b"users", 0)));
  }

  #[test]
  fn hashes_are_mixed_until_a_terminal_one() {
    let h = headers(&[("a", "1"), ("b", "2"), ("c", "3")]);
    let (a, b, c) = (xxh64(b"1", 0), xxh64(b"2", 0), xxh64(b"3", 0));
    let mixed = generate(
      &[policy(header("a"), false), policy(header("b"), false)],
      &h,
      &HashInput::default(),
    );
    assert_eq!(mixed.key, Some(a.rotate_left(1) ^ b));
    // A terminal method without a hash does not stop the rest.
    let terminal = generate(
      &[
        policy(header("missing"), true),
        policy(header("a"), true),
        policy(header("c"), false),
      ],
      &h,
      &HashInput::default(),
    );
    assert_eq!(terminal.key, Some(a));
    let missing = generate(
      &[policy(header("missing"), false), policy(header("c"), false)],
      &h,
      &HashInput::default(),
    );
    assert_eq!(missing.key, Some(c));
  }

  #[test]
  fn an_existing_cookie_is_hashed() {
    let p = [policy(cookie("session", Some(60), "/"), false)];
    let hash = generate(
      &p,
      &headers(&[
        ("cookie", "a=b; session=\"abc\""),
        ("cookie", "session=other"),
      ]),
      &HashInput::default(),
    );
    assert_eq!(
      hash,
      Hash {
        key: Some(xxh64(b"abc", 0)),
        set_cookies: Vec::new()
      }
    );
  }

  #[test]
  fn a_missing_cookie_is_generated_with_a_ttl() {
    let input = HashInput {
      remote: None,
      filter_state: None,
      connection: Some((
        "10.0.0.1:1234".parse().unwrap(),
        "10.0.0.2:80".parse().unwrap(),
      )),
    };
    let value = format!("{:016x}", xxh64(b"10.0.0.1:123410.0.0.2:80", 0));
    let attributes = PolicySpecifier::Cookie(crate::with(|c: &mut Cookie| {
      c.name = "session".to_string();
      c.ttl = Some(crate::with(|d: &mut Duration| d.seconds = 60));
      c.path = "/app".to_string();
      c.attributes = vec![
        crate::with(|a: &mut CookieAttribute| a.name = "Secure".to_string()),
        crate::with(|a: &mut CookieAttribute| {
          a.name = "SameSite".to_string();
          a.value = "Strict".to_string();
        }),
      ];
    }));
    let hash = generate(&[policy(attributes, false)], &headers(&[]), &input);
    assert_eq!(hash.key, Some(xxh64(value.as_bytes(), 0)));
    assert_eq!(
      String::from_utf8(hash.set_cookies[0].clone()).unwrap(),
      format!("session=\"{value}\"; Max-Age=60; Path=/app; Secure; SameSite=Strict; HttpOnly")
    );
    // A zero TTL makes a session cookie; an empty value counts as missing.
    let session = generate(
      &[policy(cookie("session", Some(0), ""), false)],
      &headers(&[("cookie", "session=")]),
      &input,
    );
    assert_eq!(
      String::from_utf8(session.set_cookies[0].clone()).unwrap(),
      format!("session=\"{value}\"; HttpOnly")
    );
    // Without a TTL, or a connection, there is nothing to hash.
    let none = generate(
      &[policy(cookie("session", None, ""), false)],
      &headers(&[]),
      &input,
    );
    assert_eq!(none, Hash::default());
    let none = generate(
      &[policy(cookie("session", Some(60), ""), false)],
      &headers(&[]),
      &HashInput::default(),
    );
    assert_eq!(none, Hash::default());
  }

  #[test]
  fn source_ip() {
    let p = [policy(
      PolicySpecifier::ConnectionProperties(crate::with(|c: &mut ConnectionProperties| {
        c.source_ip = true
      })),
      false,
    )];
    let input = HashInput {
      remote: Some("[::1]:1234".parse().unwrap()),
      ..HashInput::default()
    };
    assert_eq!(
      generate(&p, &headers(&[]), &input).key,
      Some(xxh64(b"::1", 0))
    );
    assert_eq!(generate(&p, &headers(&[]), &HashInput::default()).key, None);
    // Without source_ip, the policy does nothing.
    let off = HashPolicy::new(&[policy(
      PolicySpecifier::ConnectionProperties(ConnectionProperties::default()),
      false,
    )])
    .unwrap()
    .unwrap();
    assert_eq!(off.generate(&headers(&[]), &input).key, None);
  }

  #[test]
  fn query_parameter() {
    let p = [policy(
      PolicySpecifier::QueryParameter(crate::with(|q: &mut QueryParameter| {
        q.name = "user".to_string()
      })),
      false,
    )];
    let hash = |path: &str| generate(&p, &headers(&[(":path", path)]), &HashInput::default()).key;
    assert_eq!(hash("/?a=1&user=b%20c&user=d"), Some(xxh64(b"b%20c", 0)));
    assert_eq!(hash("/?user"), Some(xxh64(b"", 0)));
    assert_eq!(hash("/?users=1"), None);
    assert_eq!(hash("/user=1"), None);
  }

  #[test]
  fn methods_of_one_policy_hash_as_each_alone() {
    let query = |name: &str| {
      PolicySpecifier::QueryParameter(crate::with(|q: &mut QueryParameter| {
        q.name = name.to_string()
      }))
    };
    let specifiers = [
      cookie("a", None, ""),
      query("q"),
      header("x-one"),
      cookie("b", None, ""),
      query("missing"),
      header("x-two"),
      cookie("missing", None, ""),
      query("r"),
      header("x-missing"),
    ];
    let mut h = headers(&[
      (":path", "/p?q=1&r=2&q=3"),
      ("cookie", "a=1; b=\"2\""),
      ("x-one", "v"),
      ("x-two", "b"),
      ("x-two", "a"),
      ("cookie", "b=3"),
    ]);
    let input = HashInput::default();
    for path in [&b"/p?q=1&r=2&q=3"[..], b"/p?q=\xff&r=2"] {
      h.set_in_place(b":path", path);
      let all: Vec<_> = specifiers
        .iter()
        .map(|s| policy(s.clone(), false))
        .collect();
      let each = specifiers
        .iter()
        .filter_map(|s| generate(&[policy(s.clone(), false)], &h, &input).key)
        .fold(None, |key: Option<u64>, new| {
          Some(key.map_or(0, |k| k.rotate_left(1)) ^ new)
        });
      assert!(each.is_some());
      assert_eq!(generate(&all, &h, &input).key, each);
    }
    // One value of a header hashes as it is, and more than one sorted and chained.
    assert_eq!(
      generate(&[policy(header("x-one"), false)], &h, &input).key,
      Some(xxh64(b"v", 0))
    );
    assert_eq!(
      generate(&[policy(header("x-two"), false)], &h, &input).key,
      Some(xxh64(b"b", xxh64(b"a", 0)))
    );
  }

  #[test]
  fn hashable_filter_state_objects_hash() {
    use crate::filter_state::{LifeSpan, Object};
    let p = [policy(
      PolicySpecifier::FilterState(crate::with(|f: &mut FilterStatePolicy| {
        f.key = "k".to_string()
      })),
      false,
    )];
    let hash = |state: Option<&FilterState>| {
      let input = HashInput {
        filter_state: state,
        ..HashInput::default()
      };
      generate(&p, &headers(&[]), &input).key
    };
    assert_eq!(hash(None), None);
    let mut state = FilterState::default();
    assert_eq!(hash(Some(&state)), None);
    state.set("k", Object::Bytes(b"v".to_vec()), LifeSpan::FilterChain);
    assert_eq!(hash(Some(&state)), None, "strings are not hashable");
    state.set(
      "k",
      Object::HashableBytes(b"v".to_vec()),
      LifeSpan::FilterChain,
    );
    assert_eq!(hash(Some(&state)), Some(xxh64(b"v", 0)));
  }

  #[test]
  fn an_unset_policy_is_an_error() {
    assert!(HashPolicy::new(&[HashPolicyProto::default()]).is_err());
  }
}
