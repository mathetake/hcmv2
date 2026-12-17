//! An index of an engine's policies, which finds the first of them that matches a request
//! without trying them all.
//!
//! Policies match in the order of their names, and the index keeps that, as the route index
//! (`router::index`) does of routes: it only rules policies out. A policy is kept under values of
//! which a request must have one for the policy to match, its keys: values of headers, the path,
//! or names of the peer certificate. The keys a request has give the policies that may match it,
//! which are tried in their order, as all the policies would be.
//!
//! A policy that could be kept under several sets of keys, such as the method all its permissions
//! need or the header each of its principals needs, is kept under the set that fewest of the
//! other policies share.

use super::{Matcher, Policy, Request};
use crate::router::matcher::StringMatcher;
use smallvec::SmallVec;
use std::collections::HashMap;

/// Fewer policies than this are tried one after another, which is as fast.
const MIN_POLICIES: usize = 8;

/// The most header names that policies are kept under: each is looked up in every request.
const MAX_NAMES: usize = 8;

/// What a request may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key<'a> {
  /// A header and one of its values.
  Header(&'a [u8], &'a [u8]),
  /// The path, as the matchers read it.
  Path(&'a str),
  /// A name of the peer certificate: a URI SAN, a DNS SAN or the subject.
  Principal(&'a str),
}

/// How many policies have each key.
type Shared<'a> = HashMap<Key<'a>, usize>;

/// Every key under `m`, whether or not `m` needs it.
fn all<'a>(m: &'a Matcher, out: &mut Vec<Key<'a>>) {
  match m {
    Matcher::And(ms) | Matcher::Or(ms) => ms.iter().for_each(|m| all(m, out)),
    _ => out.extend(own(m)),
  }
}

/// The key that `m` itself is.
fn own(m: &Matcher) -> Option<Key<'_>> {
  match m {
    Matcher::Header(h) => h.exact().map(|(name, value)| Key::Header(name, value)),
    Matcher::Path(StringMatcher::Exact(path, false)) => Some(Key::Path(path)),
    Matcher::Authenticated(Some(StringMatcher::Exact(name, false))) => Some(Key::Principal(name)),
    _ => None,
  }
}

/// How many policies a request with one of `keys` is tried against for them.
fn cost(keys: &[Key], shared: &Shared) -> usize {
  keys
    .iter()
    .map(|k| shared.get(k).copied().unwrap_or(0))
    .sum()
}

/// Keys of which a request must have one for `m` to match it, if there are such keys: those that
/// fewest policies share.
fn needed<'a>(m: &'a Matcher, shared: &Shared) -> Option<Vec<Key<'a>>> {
  match m {
    Matcher::And(ms) => ms
      .iter()
      .filter_map(|m| needed(m, shared))
      .min_by_key(|keys| cost(keys, shared)),
    Matcher::Or(ms) => any(ms, shared),
    _ => own(m).map(|key| vec![key]),
  }
}

/// [`needed`], for any of `ms` to match.
fn any<'a>(ms: &'a [Matcher], shared: &Shared) -> Option<Vec<Key<'a>>> {
  let mut keys = Vec::new();
  for m in ms {
    keys.extend(needed(m, shared)?);
  }
  Some(keys)
}

/// [`needed`], for the policy: one of its permissions and one of its principals must match.
fn policy<'a>(p: &'a Policy, shared: &Shared) -> Option<Vec<Key<'a>>> {
  [any(&p.permissions, shared), any(&p.principals, shared)]
    .into_iter()
    .flatten()
    .min_by_key(|keys| cost(keys, shared))
}

/// The policies of one key, in their order.
type Policies = Vec<u32>;

/// The policies of each value.
type Values<T> = HashMap<T, Policies>;

/// The policies of each value that a header of a name must have.
#[derive(Debug)]
struct Header {
  name: Box<[u8]>,
  values: Values<Box<[u8]>>,
}

#[derive(Debug)]
pub(super) struct Index {
  /// The header names, each with the policies of its values.
  headers: Vec<Header>,
  paths: Values<Box<str>>,
  principals: Values<Box<str>>,
  /// The policies that are kept under no key, which every request is tried against.
  rest: Policies,
}

impl Index {
  /// The index of `policies`, when they are enough, and enough of them have keys, for one to be
  /// worth it.
  pub(super) fn new(policies: &[(String, Policy)]) -> Option<Self> {
    if policies.len() < MIN_POLICIES {
      return None;
    }
    let mut shared = Shared::new();
    for (_, p) in policies {
      let mut keys = Vec::new();
      p.permissions.iter().for_each(|m| all(m, &mut keys));
      p.principals.iter().for_each(|m| all(m, &mut keys));
      keys.sort_unstable_by_key(|k| match *k {
        Key::Header(name, value) => (0, name, value),
        Key::Path(path) => (1, path.as_bytes(), &[][..]),
        Key::Principal(name) => (2, name.as_bytes(), &[][..]),
      });
      keys.dedup();
      for key in keys {
        *shared.entry(key).or_default() += 1;
      }
    }
    let needed: Vec<Option<Vec<Key>>> = policies.iter().map(|(_, p)| policy(p, &shared)).collect();
    // The header names that most policies are kept under are the ones looked up.
    let mut names: HashMap<&[u8], usize> = HashMap::new();
    for keys in needed.iter().flatten() {
      let mut of_policy: Vec<&[u8]> = keys
        .iter()
        .filter_map(|k| match k {
          Key::Header(name, _) => Some(*name),
          _ => None,
        })
        .collect();
      of_policy.sort_unstable();
      of_policy.dedup();
      for name in of_policy {
        *names.entry(name).or_default() += 1;
      }
    }
    let mut names: Vec<(&[u8], usize)> = names.into_iter().collect();
    names.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    names.truncate(MAX_NAMES);

    let mut index = Self {
      headers: names
        .iter()
        .map(|(name, _)| Header {
          name: (*name).into(),
          values: HashMap::new(),
        })
        .collect(),
      paths: HashMap::new(),
      principals: HashMap::new(),
      rest: Vec::new(),
    };
    for (i, keys) in needed.into_iter().enumerate() {
      let i = i as u32;
      let looked_up = |k: &Key| match k {
        Key::Header(name, _) => names.iter().any(|(n, _)| n == name),
        _ => true,
      };
      let Some(keys) = keys.filter(|keys| keys.iter().all(looked_up)) else {
        index.rest.push(i);
        continue;
      };
      for key in keys {
        let policies = match key {
          Key::Header(name, value) => {
            let at = names.iter().position(|(n, _)| *n == name);
            let values = &mut index.headers[at.unwrap_or(0)].values;
            values.entry(value.into()).or_default()
          },
          Key::Path(path) => index.paths.entry(path.into()).or_default(),
          Key::Principal(name) => index.principals.entry(name.into()).or_default(),
        };
        // A policy may have a key twice.
        if policies.last() != Some(&i) {
          policies.push(i);
        }
      }
    }
    (index.rest.len() < policies.len()).then_some(index)
  }

  /// The first policy that `matches`, of the policies that the request's keys leave, in their
  /// order.
  pub(super) fn find(&self, r: &Request, mut matches: impl FnMut(usize) -> bool) -> Option<usize> {
    let mut found: SmallVec<[&[u32]; 16]> = SmallVec::new();
    found.push(&self.rest);
    for header in &self.headers {
      for value in r.headers.values(&header.name) {
        found.extend(header.values.get(value).map(Vec::as_slice));
      }
    }
    if !self.paths.is_empty() {
      found.extend(r.path().and_then(|p| self.paths.get(p)).map(Vec::as_slice));
    }
    if !self.principals.is_empty() {
      if let Some(c) = r.info.certificates {
        let names = c.peer_uri_sans.iter().chain(&c.peer_dns_sans);
        for name in names.chain(std::iter::once(&c.peer_subject)) {
          found.extend(self.principals.get(name.as_str()).map(Vec::as_slice));
        }
      }
    }
    loop {
      let next = found.iter().filter_map(|l| l.first()).min().copied()?;
      if matches(next as usize) {
        return Some(next as usize);
      }
      // A policy is in the lists of all its keys that the request has.
      for list in &mut found {
        if list.first() == Some(&next) {
          *list = &list[1 ..];
        }
      }
    }
  }
}

#[cfg(test)]
mod tests;
