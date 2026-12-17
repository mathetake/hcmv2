//! An index of a virtual host's routes, which finds the first of them that matches a request
//! without trying them all (<https://github.com/envoyproxy/envoy/issues/41191>).
//!
//! Routes match in their order, and the index keeps that: it only rules routes out. Each route is
//! kept under one thing that a request must have for the route to match, its key: the path, the
//! text that the path starts with, or the value of a header or of a query parameter. The keys a
//! request has give the routes that may match it, which are tried in their order, as all the
//! routes would be. So the route found is the one that trying them all finds, whatever the keys.
//!
//! A route that has several such things is kept under the one that fewest of the other routes
//! have, which fewest requests are then tried against: a thousand routes of `/` that differ in a
//! header are told apart by the header, and a thousand paths that all need the same header by
//! their paths.

use super::matcher::{query_pairs, HeaderMatcher};
use super::{PathMatcher, RequestPath, Route};
use crate::headers::HeaderMap;
use smallvec::SmallVec;
use std::collections::HashMap;

/// Fewer routes than this are tried one after another, which is as fast.
const MIN_ROUTES: usize = 8;

/// The most header names, and the most query parameter names, that routes are kept under: each is
/// looked up in every request.
const MAX_NAMES: usize = 8;

/// What a request must have for a route to match it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key<'a> {
  /// The path, and whether it is in lower case, for a route that ignores case.
  Path(&'a str, bool),
  /// The text that the path starts with, likewise. Every path starts with the empty text, which
  /// is the key of a route that nothing here tells apart.
  Prefix(&'a str, bool),
  /// A header and one of its values.
  Header(&'a [u8], &'a [u8]),
  /// A query parameter and its first value.
  Query(&'a str, &'a str),
}

impl<'a> Key<'a> {
  /// The key of the route's path.
  fn of_path(route: &'a Route, ignore_path_parameters: bool) -> Self {
    let folded = !route.case_sensitive;
    match &route.path {
      PathMatcher::Path(p) => Key::Path(p, folded),
      PathMatcher::Prefix(p) | PathMatcher::SeparatedPrefix(p) => Key::Prefix(p, folded),
      // A regex matches the path as the request has it, whatever the route's case.
      PathMatcher::Regex(re) => Key::Prefix(re.literal_prefix(), false),
      // A template matches the path with its parameters, which the path here is without when
      // they are ignored.
      PathMatcher::Template(t) if !ignore_path_parameters => Key::Prefix(t.literal_prefix(), false),
      PathMatcher::Template(_) | PathMatcher::Connect => Key::Prefix("", false),
    }
  }

  /// The keys of the route's headers and query parameters that must have one value.
  fn of_values(route: &'a Route) -> impl Iterator<Item = Self> + 'a {
    let headers = route
      .headers
      .iter()
      .filter_map(|h| h.exact())
      .map(|(name, value)| Key::Header(name, value));
    let query = route
      .query_parameters
      .iter()
      .filter_map(|q| q.exact())
      .map(|(name, value)| Key::Query(name, value));
    headers.chain(query)
  }

  /// The name of a header's key.
  fn header(&self) -> Option<&'a [u8]> {
    match self {
      Key::Header(name, _) => Some(name),
      _ => None,
    }
  }

  /// The name of a query parameter's key.
  fn query(&self) -> Option<&'a [u8]> {
    match self {
      Key::Query(name, _) => Some(name.as_bytes()),
      _ => None,
    }
  }

  /// Which key to take of two that as many routes have: the more telling kind.
  fn rank(&self) -> u8 {
    match self {
      Key::Path(..) => 0,
      Key::Header(..) => 1,
      Key::Query(..) => 2,
      Key::Prefix(..) => 3,
    }
  }
}

/// The names that most of the keys have, as `name` gives them: at most [`MAX_NAMES`].
fn most<'a>(keys: &[Key<'a>], name: fn(&Key<'a>) -> Option<&'a [u8]>) -> Vec<Vec<u8>> {
  let mut names: HashMap<&[u8], usize> = HashMap::new();
  for key in keys {
    if let Some(name) = name(key) {
      *names.entry(name).or_default() += 1;
    }
  }
  let mut names: Vec<(&[u8], usize)> = names.into_iter().collect();
  names.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
  names.truncate(MAX_NAMES);
  names.into_iter().map(|(n, _)| n.to_vec()).collect()
}

/// The routes of one key, in their order.
type Routes = Vec<u32>;

/// The routes of each text.
type Values<T> = HashMap<T, Routes>;

/// The routes of each value that a header or a query parameter of a name must have.
struct Named<T> {
  name: T,
  values: Values<T>,
}

/// The routes of `value` of `name`, which get `route`.
fn named<T: std::hash::Hash + Eq>(all: &mut Vec<Named<T>>, name: T, value: T) -> &mut Routes {
  let at = match all.iter().position(|n| n.name == name) {
    Some(at) => at,
    None => {
      all.push(Named {
        name,
        values: HashMap::new(),
      });
      all.len() - 1
    },
  };
  all[at].values.entry(value).or_default()
}

/// The routes of the keys a request has.
type Found<'a> = SmallVec<[&'a [u32]; 16]>;

pub(super) struct RouteIndex {
  /// Routes by the text their paths start with, as requests have it.
  prefixes: Trie,
  /// Likewise for the routes that ignore case, by the text in lower case.
  folded_prefixes: Trie,
  paths: Values<Box<str>>,
  folded_paths: Values<Box<str>>,
  headers: Vec<Named<Box<[u8]>>>,
  query: Vec<Named<Box<str>>>,
  /// The `connect_matcher` routes, which alone match a request without a path.
  connect: Routes,
}

impl RouteIndex {
  /// The index of `routes`, when they are enough for one to be worth it.
  pub(super) fn new(routes: &[Route], ignore_path_parameters: bool) -> Option<Self> {
    if routes.len() < MIN_ROUTES {
      return None;
    }
    let path_keys: Vec<Key> = routes
      .iter()
      .map(|r| Key::of_path(r, ignore_path_parameters))
      .collect();
    // How many routes have each key. A request that starts with a text has the keys of all the
    // texts that it starts with, so a text counts the routes whose paths start with it.
    let mut shared: HashMap<Key, usize> = HashMap::new();
    for (route, path) in routes.iter().zip(&path_keys) {
      for key in Key::of_values(route).chain(matches!(path, Key::Path(..)).then_some(*path)) {
        *shared.entry(key).or_default() += 1;
      }
    }
    let mut texts: Vec<String> = path_keys
      .iter()
      .filter_map(|key| match key {
        Key::Path(text, _) | Key::Prefix(text, _) => Some(text.to_ascii_lowercase()),
        Key::Header(..) | Key::Query(..) => None,
      })
      .collect();
    texts.sort_unstable();
    let share = |key: &Key| match key {
      Key::Prefix(text, _) => {
        let text = text.to_ascii_lowercase();
        let from = texts.partition_point(|t| t.as_str() < text.as_str());
        texts[from ..].partition_point(|t| t.starts_with(&text))
      },
      _ => shared[key],
    };
    // A route takes the key that fewest routes have, among the names that `allowed` leaves it.
    let choose = |allowed: &dyn Fn(&Key) -> bool| -> Vec<Key> {
      routes
        .iter()
        .zip(&path_keys)
        .map(|(route, path)| {
          std::iter::once(*path)
            .chain(Key::of_values(route).filter(|k| allowed(k)))
            .min_by_key(|k| (share(k), k.rank()))
            .unwrap_or(*path)
        })
        .collect()
    };
    // The names that most routes would be kept under are the ones looked up, headers first.
    let headers = most(&choose(&|_| true), Key::header);
    let in_headers = |key: &Key| key.header().is_none_or(|n| headers.iter().any(|h| h == n));
    let queries = most(&choose(&in_headers), Key::query);
    let in_names =
      |key: &Key| in_headers(key) && key.query().is_none_or(|n| queries.iter().any(|q| q == n));

    let mut index = Self {
      prefixes: Trie::default(),
      folded_prefixes: Trie::default(),
      paths: HashMap::new(),
      folded_paths: HashMap::new(),
      headers: Vec::new(),
      query: Vec::new(),
      connect: Vec::new(),
    };
    for (i, (route, key)) in routes.iter().zip(choose(&in_names)).enumerate() {
      let i = i as u32;
      if matches!(route.path, PathMatcher::Connect) {
        index.connect.push(i);
      }
      match key {
        Key::Path(text, false) => index.paths.entry(text.into()).or_default().push(i),
        Key::Path(text, true) => index.folded_paths.entry(text.into()).or_default().push(i),
        Key::Prefix(text, false) => index.prefixes.insert(text.as_bytes(), i),
        Key::Prefix(text, true) => index.folded_prefixes.insert(text.as_bytes(), i),
        Key::Header(name, value) => named(&mut index.headers, name.into(), value.into()).push(i),
        Key::Query(name, value) => named(&mut index.query, name.into(), value.into()).push(i),
      }
    }
    Some(index)
  }

  /// The first route that `matches`, of the routes that the request's keys leave, in their order.
  pub(super) fn find(
    &self,
    headers: &HeaderMap,
    request: &RequestPath<'_, '_>,
    mut matches: impl FnMut(&usize) -> bool,
  ) -> Option<usize> {
    let Some(path) = request.path else {
      return self
        .connect
        .iter()
        .map(|r| *r as usize)
        .find(|r| matches(r));
    };
    let mut found = Found::new();
    self.prefixes.walk(path.as_bytes(), &mut found);
    if !self.paths.is_empty() {
      found.extend(self.paths.get(path).map(Vec::as_slice));
    }
    if !self.folded_prefixes.is_empty() || !self.folded_paths.is_empty() {
      let folded = request.lower(path);
      self.folded_prefixes.walk(folded.as_bytes(), &mut found);
      found.extend(self.folded_paths.get(folded).map(Vec::as_slice));
    }
    for header in &self.headers {
      for value in headers.values(&header.name) {
        found.extend(header.values.get(value).map(Vec::as_slice));
      }
    }
    if !self.query.is_empty() {
      let params = request
        .query
        .get_or_init(|| query_pairs(request.full.unwrap_or_default()));
      for parameter in &self.query {
        let value = params.iter().find(|(k, _)| **k == *parameter.name);
        found.extend(value.and_then(|(_, v)| parameter.values.get(*v).map(Vec::as_slice)));
      }
    }
    first(found, matches)
  }
}

/// The first of `found` that `matches`, in their order.
fn first(mut found: Found<'_>, mut matches: impl FnMut(&usize) -> bool) -> Option<usize> {
  loop {
    let next = found.iter().filter_map(|l| l.first()).min().copied()?;
    if matches(&(next as usize)) {
      return Some(next as usize);
    }
    // A header that has a value twice gives its routes twice.
    for list in &mut found {
      if list.first() == Some(&next) {
        *list = &list[1 ..];
      }
    }
  }
}

/// Whether a header must be the text or only start with it, the header's name and the text.
pub(crate) type Text<'a> = (bool, &'a [u8], &'a [u8]);

/// The texts of which a request must have each for all the matchers to match it.
pub(crate) fn texts(matchers: &[HeaderMatcher]) -> Vec<Text<'_>> {
  let exact = matchers.iter().filter_map(HeaderMatcher::exact);
  let starts = matchers.iter().filter_map(HeaderMatcher::start);
  exact
    .map(|(name, value)| (true, name, value))
    .chain(starts.map(|(name, text)| (false, name, text)))
    .collect()
}

/// An index of what headers pick, such as a virtual host's virtual clusters: each is a list of
/// header matchers that must all match, and the first of them that does is picked. As with
/// routes, each is kept under one thing that a request must have for it to match: a value of a
/// header, or the text that one starts with.
pub(crate) struct HeadersIndex {
  headers: Vec<Texts>,
  /// Those kept under nothing, which every request is tried against.
  rest: Routes,
}

/// What a header of a name must be, or start with.
struct Texts {
  name: Box<[u8]>,
  values: Values<Box<[u8]>>,
  starts: Trie,
}

impl HeadersIndex {
  /// The index of `all`, when they are enough, and enough of them have such a thing, for one to
  /// be worth it.
  pub(super) fn new(all: &[&[HeaderMatcher]]) -> Option<Self> {
    Self::of(
      &all
        .iter()
        .map(|matchers| texts(matchers))
        .collect::<Vec<_>>(),
    )
  }

  /// [`HeadersIndex::new`], of the texts of which a request must have each to be picked.
  pub(crate) fn of(all: &[Vec<Text<'_>>]) -> Option<Self> {
    if all.len() < MIN_ROUTES {
      return None;
    }
    let mut shared: HashMap<Text, usize> = HashMap::new();
    for texts in all {
      let mut texts = texts.clone();
      texts.sort_unstable();
      texts.dedup();
      for text in texts {
        *shared.entry(text).or_default() += 1;
      }
    }
    // Each takes the text that fewest of them have, of the names that `allowed` leaves it.
    let choose = |allowed: &dyn Fn(&[u8]) -> bool| -> Vec<Option<Text>> {
      all
        .iter()
        .map(|texts| {
          let texts = texts.iter().copied();
          texts
            .filter(|(_, name, _)| allowed(name))
            .min_by_key(|text| (shared[text], !text.0))
        })
        .collect()
    };
    let mut names: HashMap<&[u8], usize> = HashMap::new();
    for (_, name, _) in choose(&|_| true).into_iter().flatten() {
      *names.entry(name).or_default() += 1;
    }
    let mut names: Vec<(&[u8], usize)> = names.into_iter().collect();
    names.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    names.truncate(MAX_NAMES);

    let mut index = Self {
      headers: names
        .iter()
        .map(|(name, _)| Texts {
          name: (*name).into(),
          values: HashMap::new(),
          starts: Trie::default(),
        })
        .collect(),
      rest: Vec::new(),
    };
    let chosen = choose(&|name| names.iter().any(|(n, _)| *n == name));
    for (i, text) in chosen.into_iter().enumerate() {
      let i = i as u32;
      let header =
        text.and_then(|t| Some((index.headers.iter_mut().find(|h| *h.name == *t.1)?, t)));
      match header {
        Some((header, (true, _, value))) => header.values.entry(value.into()).or_default().push(i),
        Some((header, (false, _, text))) => header.starts.insert(text, i),
        None => index.rest.push(i),
      }
    }
    (index.rest.len() < all.len()).then_some(index)
  }

  /// The first that `matches`, of those that the request's headers leave, in their order.
  pub(crate) fn find(
    &self,
    headers: &HeaderMap,
    matches: impl FnMut(&usize) -> bool,
  ) -> Option<usize> {
    let mut found = Found::new();
    found.push(&self.rest);
    for header in &self.headers {
      for value in headers.values(&header.name) {
        found.extend(header.values.get(value).map(Vec::as_slice));
        header.starts.walk(value, &mut found);
      }
    }
    first(found, matches)
  }
}

/// Routes by a text, which finds the routes of all the texts that a path starts with in one pass
/// over the path: a radix tree.
#[derive(Default)]
struct Trie {
  /// The first is the root, of the empty text.
  nodes: Vec<Node>,
}

struct Node {
  /// Its text after its parent's.
  label: Box<[u8]>,
  routes: Routes,
  /// Its children by the first bytes of their labels, in the bytes' order.
  children: Vec<(u8, u32)>,
}

impl Node {
  fn new(label: &[u8]) -> Self {
    Self {
      label: label.into(),
      routes: Vec::new(),
      children: Vec::new(),
    }
  }
}

impl Trie {
  fn is_empty(&self) -> bool {
    self.nodes.is_empty()
  }

  /// Adds a route, after the routes that the text has.
  fn insert(&mut self, text: &[u8], route: u32) {
    if self.nodes.is_empty() {
      self.nodes.push(Node::new(b""));
    }
    let (mut at, mut rest) = (0, text);
    while let Some(&first) = rest.first() {
      let slot = self.nodes[at]
        .children
        .binary_search_by_key(&first, |c| c.0);
      match slot {
        Err(slot) => {
          let new = self.nodes.len();
          self.nodes.push(Node::new(rest));
          self.nodes[at].children.insert(slot, (first, new as u32));
          (at, rest) = (new, b"");
        },
        Ok(slot) => {
          let child = self.nodes[at].children[slot].1 as usize;
          let label = &self.nodes[child].label;
          let common = label.iter().zip(rest).take_while(|(a, b)| a == b).count();
          if common == label.len() {
            at = child;
          } else {
            // The text leaves the child's part way: a node of what they share takes the child's
            // place, and the child follows it.
            let (shared, own) = label.split_at(common);
            let mut middle = Node::new(shared);
            middle.children.push((own[0], child as u32));
            let own: Box<[u8]> = own.into();
            self.nodes[child].label = own;
            let new = self.nodes.len();
            self.nodes.push(middle);
            self.nodes[at].children[slot].1 = new as u32;
            at = new;
          }
          rest = &rest[common ..];
        },
      }
    }
    self.nodes[at].routes.push(route);
  }

  /// Gives `found` the routes of each text that `path` starts with.
  fn walk<'a>(&'a self, path: &[u8], found: &mut Found<'a>) {
    let Some(mut node) = self.nodes.first() else {
      return;
    };
    let mut rest = path;
    loop {
      if !node.routes.is_empty() {
        found.push(&node.routes);
      }
      let Some(first) = rest.first() else {
        return;
      };
      let Ok(slot) = node.children.binary_search_by_key(first, |c| c.0) else {
        return;
      };
      let child = &self.nodes[node.children[slot].1 as usize];
      if !rest.starts_with(&child.label) {
        return;
      }
      rest = &rest[child.label.len() ..];
      node = child;
    }
  }
}

#[cfg(test)]
mod tests;
