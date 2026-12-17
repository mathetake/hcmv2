//! An xDS match tree on request headers and filter state, as `source/common/matcher` evaluates
//! it: a virtual host's `matcher`, whose actions are routes (`RouteMatchAction` and
//! `RouteListMatchAction`), or the matcher cluster specifier plugin's, whose actions name clusters.

use super::matcher::StringMatcher;
use crate::filter_state::FilterState;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::route::v3::{Route as RouteProto, RouteList};
use envoy_types::pb::envoy::extensions::matching::common_inputs::network::v3::FilterStateInput;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  HttpRequestHeaderMatchInput,
  RegexMatcher,
  StringMatcher as StringMatcherProto,
};
use envoy_types::pb::xds::core::v3::TypedExtensionConfig;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::predicate::{
  single_predicate,
  MatchType,
  SinglePredicate,
};
use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::Predicate as PredicateProto;
use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_tree::{MatchMap, TreeType};
use envoy_types::pb::xds::r#type::matcher::v3::matcher::{
  on_match,
  MatcherType,
  OnMatch as OnMatchProto,
};
use envoy_types::pb::xds::r#type::matcher::v3::string_matcher::MatchPattern as XdsPattern;
use envoy_types::pb::xds::r#type::matcher::v3::{Matcher, StringMatcher as XdsStringMatcher};
use prost::{Message, Name};
use std::borrow::Cow;
use std::collections::HashMap;

/// Adds a route of an action to the virtual host and returns its index.
pub type AddRoute<'a> = dyn FnMut(&RouteProto) -> Result<usize, String> + 'a;

/// Keeps what an action gives and returns its indexes.
pub type AddAction<'a> = dyn FnMut(&TypedExtensionConfig) -> Result<Vec<usize>, String> + 'a;

/// What a tree's inputs may be.
#[derive(Clone, Copy)]
pub enum Inputs {
  /// A route table's, which `RouteActionValidationVisitor` limits to request headers, filter
  /// state and dynamic modules.
  RouteTable,
  /// Any HTTP input, of which HCM v2 takes request headers and filter state.
  Http,
}

/// What a tree's inputs read: `HttpMatchingData`.
#[derive(Clone, Copy)]
pub struct Data<'a> {
  pub headers: &'a HeaderMap,
  pub filter_state: Option<&'a FilterState>,
}

#[derive(PartialEq)]
enum Input {
  /// `HttpRequestHeaderMatchInput`, by the lowercased header name.
  Header(Vec<u8>),
  /// `FilterStateInput`, by key.
  FilterState(String),
}

impl Input {
  /// `DataInput::get`: the header's values joined, or the filter state object's serialization.
  fn value<'a>(&'a self, data: Data<'a>) -> Option<Cow<'a, [u8]>> {
    match self {
      Input::Header(name) => input_value(data.headers, name),
      Input::FilterState(key) => data.filter_state?.serialized(key).map(Cow::Owned),
    }
  }
}

pub struct MatchTree {
  kind: Kind,
  on_no_match: Option<OnMatch>,
}

enum Kind {
  /// A tree without a matcher, whose result is always `on_no_match`.
  Any,
  List(Vec<(Predicate, OnMatch)>),
  Exact(Input, HashMap<Vec<u8>, OnMatch>),
  /// Prefixes, longest first.
  Prefix(Input, Vec<(Vec<u8>, OnMatch)>),
}

struct OnMatch {
  keep_matching: bool,
  then: Then,
}

enum Then {
  Tree(Box<MatchTree>),
  Actions(Vec<usize>),
}

enum Predicate {
  Single(Input, StringMatcher),
  Or(Vec<Predicate>),
  And(Vec<Predicate>),
  Not(Box<Predicate>),
}

impl MatchTree {
  /// A virtual host's tree, whose actions are routes.
  pub fn new(m: &Matcher, add: &mut AddRoute) -> Result<Self, String> {
    Self::with_actions(m, Inputs::RouteTable, &mut |a| route_action(a, add))
  }

  pub fn with_actions(m: &Matcher, inputs: Inputs, add: &mut AddAction) -> Result<Self, String> {
    let kind = match &m.matcher_type {
      None => Kind::Any,
      Some(MatcherType::MatcherList(list)) => {
        if list.matchers.is_empty() {
          return Err("matcher_list has no matchers".to_string());
        }
        let mut matchers = Vec::with_capacity(list.matchers.len());
        for f in &list.matchers {
          let predicate = f
            .predicate
            .as_ref()
            .ok_or("field matcher has no predicate")?;
          let on_match = f.on_match.as_ref().ok_or("field matcher has no on_match")?;
          matchers.push((
            Predicate::new(predicate, inputs)?,
            OnMatch::new(on_match, inputs, add)?,
          ));
        }
        Kind::List(matchers)
      },
      Some(MatcherType::MatcherTree(tree)) => {
        let input = data_input(
          tree.input.as_ref().ok_or("matcher_tree has no input")?,
          inputs,
        )?;
        match &tree.tree_type {
          Some(TreeType::ExactMatchMap(map)) => {
            let mut children = HashMap::new();
            for (key, on_match) in sorted(map)? {
              children.insert(
                key.as_bytes().to_vec(),
                OnMatch::new(on_match, inputs, add)?,
              );
            }
            Kind::Exact(input, children)
          },
          Some(TreeType::PrefixMatchMap(map)) => {
            let mut children = Vec::new();
            for (key, on_match) in sorted(map)? {
              children.push((
                key.as_bytes().to_vec(),
                OnMatch::new(on_match, inputs, add)?,
              ));
            }
            children.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
            Kind::Prefix(input, children)
          },
          Some(TreeType::CustomMatch(c)) => {
            return Err(format!(
              "matcher_tree custom_match '{}' is not supported yet",
              c.name
            ))
          },
          Some(_) | None => return Err("matcher_tree has no tree_type".to_string()),
        }
      },
      Some(_) => return Err("this matcher type is not supported yet".to_string()),
    };
    let on_no_match = m
      .on_no_match
      .as_ref()
      .map(|o| OnMatch::new(o, inputs, add))
      .transpose()?;
    Ok(Self { kind, on_no_match })
  }

  /// The indexes of the action the request matches, if any.
  pub fn actions(&self, data: Data) -> Option<&[usize]> {
    let on_no_match = || resolve(self.on_no_match.as_ref(), data);
    match &self.kind {
      Kind::Any => on_no_match(),
      Kind::List(matchers) => {
        // A predicate that reads the input that the one before it read takes what that one got:
        // a list is often of one header.
        let mut last: Option<(&Input, Option<Cow<[u8]>>)> = None;
        for (p, on_match) in matchers {
          let matches = match p {
            Predicate::Single(input, m) => {
              if !last.as_ref().is_some_and(|(read, _)| *read == input) {
                last = Some((input, input.value(data)));
              }
              let value = last.as_ref().and_then(|(_, value)| value.as_deref());
              value.is_some_and(|value| m.matches(value))
            },
            _ => p.matches(data),
          };
          if let Some(found) = matches.then(|| resolve(Some(on_match), data)).flatten() {
            return Some(found);
          }
        }
        on_no_match()
      },
      Kind::Exact(input, children) => {
        let Some(value) = input.value(data) else {
          return on_no_match();
        };
        resolve(children.get(&*value), data).or_else(on_no_match)
      },
      Kind::Prefix(input, children) => {
        let Some(value) = input.value(data) else {
          return on_no_match();
        };
        children
          .iter()
          .filter(|(k, _)| value.starts_with(k))
          .find_map(|(_, o)| resolve(Some(o), data))
          .or_else(on_no_match)
      },
    }
  }
}

/// `handleRecursionAndSkips`: `keep_matching` skips a match.
fn resolve<'a>(on_match: Option<&'a OnMatch>, data: Data) -> Option<&'a [usize]> {
  let on_match = on_match?;
  let routes = match &on_match.then {
    Then::Tree(tree) => tree.actions(data)?,
    Then::Actions(actions) => actions,
  };
  (!on_match.keep_matching).then_some(routes)
}

fn sorted(map: &MatchMap) -> Result<Vec<(&String, &OnMatchProto)>, String> {
  if map.map.is_empty() {
    return Err("match map is empty".to_string());
  }
  let mut entries: Vec<_> = map.map.iter().collect();
  entries.sort_by(|a, b| a.0.cmp(b.0));
  Ok(entries)
}

impl OnMatch {
  fn new(o: &OnMatchProto, inputs: Inputs, add: &mut AddAction) -> Result<Self, String> {
    let then = match &o.on_match {
      Some(on_match::OnMatch::Matcher(m)) => {
        Then::Tree(Box::new(MatchTree::with_actions(m, inputs, add)?))
      },
      Some(on_match::OnMatch::Action(a)) => Then::Actions(add(a)?),
      Some(_) | None => return Err("on_match has neither a matcher nor an action".to_string()),
    };
    Ok(Self {
      keep_matching: o.keep_matching,
      then,
    })
  }
}

fn route_action(a: &TypedExtensionConfig, add: &mut AddRoute) -> Result<Vec<usize>, String> {
  let (type_url, value) = typed_value(a);
  let decode_error = |e: prost::DecodeError| format!("action '{}': {e}", a.name);
  if type_url == RouteProto::type_url() {
    let route = RouteProto::decode(value).map_err(decode_error)?;
    return Ok(vec![add(&route)?]);
  }
  if type_url == RouteList::type_url() {
    let list = RouteList::decode(value).map_err(decode_error)?;
    return list.routes.iter().map(add).collect();
  }
  Err(unknown_extension(a))
}

/// The type URL and value of an extension's typed config.
pub fn typed_value(a: &TypedExtensionConfig) -> (&str, &[u8]) {
  let any = a.typed_config.as_ref();
  (
    any.map_or("", |a| a.type_url.as_str()),
    any.map_or(&[][..], |a| &a.value[..]),
  )
}

/// Envoy's error for an extension of a type it has no factory for.
pub fn unknown_extension(a: &TypedExtensionConfig) -> String {
  let (type_url, _) = typed_value(a);
  format!(
    "Didn't find a registered implementation for '{}' with type URL: '{}'",
    a.name,
    type_url
      .strip_prefix("type.googleapis.com/")
      .unwrap_or(type_url)
  )
}

const FILTER_STATE_INPUT: &str =
  "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.FilterStateInput";
const DYNAMIC_MODULE_INPUTS: [&str; 2] = [
  "type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.\
   HttpDynamicModuleMatchInput",
  "type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.DynamicModuleDataInput",
];

/// An `HttpRequestHeaderMatchInput` or a `FilterStateInput`, the inputs HCM v2 takes of those
/// `RouteActionValidationVisitor` allows, or of any HTTP input. The `field` of a
/// `FilterStateInput` is not used, as the objects HCM v2 reads have no fields.
fn data_input(input: &TypedExtensionConfig, inputs: Inputs) -> Result<Input, String> {
  let any = input.typed_config.as_ref();
  let type_url = any.map_or("", |a| a.type_url.as_str());
  if type_url == FILTER_STATE_INPUT {
    let f = FilterStateInput::decode(any.map_or(&[][..], |a| &a.value[..]))
      .map_err(|e| format!("input '{}': {e}", input.name))?;
    if f.key.is_empty() {
      return Err("FilterStateInput has no key".to_string());
    }
    return Ok(Input::FilterState(f.key));
  }
  if type_url == HttpRequestHeaderMatchInput::type_url() {
    let h = HttpRequestHeaderMatchInput::decode(any.map_or(&[][..], |a| &a.value[..]))
      .map_err(|e| format!("input '{}': {e}", input.name))?;
    if h.header_name.is_empty()
      || h
        .header_name
        .bytes()
        .any(|b| matches!(b, 0 | b'\r' | b'\n'))
    {
      return Err(format!(
        "HttpRequestHeaderMatchInput header_name '{}' is invalid",
        h.header_name
      ));
    }
    return Ok(Input::Header(
      h.header_name.to_ascii_lowercase().into_bytes(),
    ));
  }
  if matches!(inputs, Inputs::Http) {
    return Err(format!("match tree input {type_url} is not supported yet"));
  }
  if DYNAMIC_MODULE_INPUTS.contains(&type_url) {
    return Err(format!(
      "route match tree input {type_url} is not supported yet"
    ));
  }
  Err(format!(
    "requirement violation while creating route match tree: Route table can only match on request \
     headers, saw {type_url}"
  ))
}

/// `HeaderUtility::getAllOfHeaderAsString`: the values of a repeated header, joined by commas.
/// A header that is not repeated is read where it is: a list of predicates reads its input for
/// each of them.
fn input_value<'a>(headers: &'a HeaderMap, name: &'a [u8]) -> Option<Cow<'a, [u8]>> {
  let mut values = headers.values(name);
  let first = values.next()?;
  let Some(second) = values.next() else {
    return Some(Cow::Borrowed(first));
  };
  let mut joined = [first, second].join(&b","[..]);
  for value in values {
    joined.push(b',');
    joined.extend_from_slice(value);
  }
  Some(Cow::Owned(joined))
}

impl Predicate {
  fn new(p: &PredicateProto, inputs: Inputs) -> Result<Self, String> {
    Ok(match &p.match_type {
      Some(MatchType::SinglePredicate(s)) => single(s, inputs)?,
      Some(MatchType::OrMatcher(l)) | Some(MatchType::AndMatcher(l)) => {
        if l.predicate.len() < 2 {
          return Err("or_matcher and and_matcher need at least 2 predicates".to_string());
        }
        let list = l
          .predicate
          .iter()
          .map(|p| Predicate::new(p, inputs))
          .collect::<Result<_, _>>()?;
        if matches!(p.match_type, Some(MatchType::OrMatcher(_))) {
          Self::Or(list)
        } else {
          Self::And(list)
        }
      },
      Some(MatchType::NotMatcher(p)) => Self::Not(Box::new(Predicate::new(p, inputs)?)),
      Some(_) | None => return Err("predicate has no match_type".to_string()),
    })
  }

  fn matches(&self, data: Data) -> bool {
    match self {
      Self::Single(input, m) => input.value(data).is_some_and(|v| m.matches(&v)),
      Self::Or(list) => list.iter().any(|p| p.matches(data)),
      Self::And(list) => list.iter().all(|p| p.matches(data)),
      Self::Not(p) => !p.matches(data),
    }
  }
}

fn single(s: &SinglePredicate, inputs: Inputs) -> Result<Predicate, String> {
  let input = data_input(
    s.input.as_ref().ok_or("single_predicate has no input")?,
    inputs,
  )?;
  match &s.matcher {
    Some(single_predicate::Matcher::ValueMatch(m)) => {
      Ok(Predicate::Single(input, string_matcher(m)?))
    },
    Some(single_predicate::Matcher::CustomMatch(c)) => Err(format!(
      "single_predicate custom_match '{}' is not supported yet",
      c.name
    )),
    Some(_) | None => Err("single_predicate has no matcher".to_string()),
  }
}

/// An `xds.type.matcher.v3.StringMatcher`, which Envoy matches as its own `StringMatcher`.
fn string_matcher(m: &XdsStringMatcher) -> Result<StringMatcher, String> {
  let mut p = StringMatcherProto::default();
  p.ignore_case = m.ignore_case;
  p.match_pattern = match &m.match_pattern {
    Some(XdsPattern::Exact(s)) => Some(MatchPattern::Exact(s.clone())),
    Some(XdsPattern::Prefix(s)) => Some(MatchPattern::Prefix(s.clone())),
    Some(XdsPattern::Suffix(s)) => Some(MatchPattern::Suffix(s.clone())),
    Some(XdsPattern::Contains(s)) => Some(MatchPattern::Contains(s.clone())),
    Some(XdsPattern::SafeRegex(r)) => {
      let mut regex = RegexMatcher::default();
      regex.regex = r.regex.clone();
      Some(MatchPattern::SafeRegex(regex))
    },
    Some(_) => return Err("custom string matchers are not supported".to_string()),
    None => None,
  };
  StringMatcher::new(&p)
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::google::protobuf::Any;
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::predicate::PredicateList;
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::FieldMatcher;
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::{MatcherList, MatcherTree};

  pub(crate) fn typed(name: &str, type_url: String, value: Vec<u8>) -> TypedExtensionConfig {
    with(|t: &mut TypedExtensionConfig| {
      t.name = name.to_string();
      t.typed_config = Some(with(|a: &mut Any| {
        a.type_url = type_url;
        a.value = value;
      }));
    })
  }

  pub(crate) fn header(name: &str) -> TypedExtensionConfig {
    let input = with(|h: &mut HttpRequestHeaderMatchInput| h.header_name = name.to_string());
    typed(
      "h",
      HttpRequestHeaderMatchInput::type_url(),
      input.encode_to_vec(),
    )
  }

  pub(crate) fn exact(name: &str, value: &str) -> PredicateProto {
    with(|p: &mut PredicateProto| {
      p.match_type = Some(MatchType::SinglePredicate(with(
        |s: &mut SinglePredicate| {
          s.input = Some(header(name));
          s.matcher = Some(single_predicate::Matcher::ValueMatch(with(
            |m: &mut XdsStringMatcher| m.match_pattern = Some(XdsPattern::Exact(value.to_string())),
          )));
        },
      )))
    })
  }

  pub(crate) fn routes(names: &[&str]) -> OnMatchProto {
    let list = with(|l: &mut RouteList| {
      l.routes = names
        .iter()
        .map(|n| with(|r: &mut RouteProto| r.name = n.to_string()))
        .collect();
    });
    with(|o: &mut OnMatchProto| {
      o.on_match = Some(on_match::OnMatch::Action(typed(
        "routes",
        RouteList::type_url(),
        list.encode_to_vec(),
      )))
    })
  }

  pub(crate) fn route(name: &str) -> OnMatchProto {
    let r = with(|r: &mut RouteProto| r.name = name.to_string());
    with(|o: &mut OnMatchProto| {
      o.on_match = Some(on_match::OnMatch::Action(typed(
        "route",
        RouteProto::type_url(),
        r.encode_to_vec(),
      )))
    })
  }

  fn nested(m: Matcher) -> OnMatchProto {
    with(|o: &mut OnMatchProto| o.on_match = Some(on_match::OnMatch::Matcher(Box::new(m))))
  }

  fn skipped(mut o: OnMatchProto) -> OnMatchProto {
    o.keep_matching = true;
    o
  }

  pub(crate) fn list(
    matchers: Vec<(PredicateProto, OnMatchProto)>,
    on_no_match: Option<OnMatchProto>,
  ) -> Matcher {
    with(|m: &mut Matcher| {
      m.matcher_type = Some(MatcherType::MatcherList(with(|l: &mut MatcherList| {
        l.matchers = matchers
          .into_iter()
          .map(|(p, o)| {
            with(|f: &mut FieldMatcher| {
              f.predicate = Some(p);
              f.on_match = Some(o);
            })
          })
          .collect();
      })));
      m.on_no_match = on_no_match.map(Box::new);
    })
  }

  fn tree(
    name: &str,
    prefix: bool,
    entries: Vec<(&str, OnMatchProto)>,
    on_no_match: Option<OnMatchProto>,
  ) -> Matcher {
    let map = with(|m: &mut MatchMap| {
      m.map = entries
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    });
    with(|m: &mut Matcher| {
      m.matcher_type = Some(MatcherType::MatcherTree(with(|t: &mut MatcherTree| {
        t.input = Some(header(name));
        t.tree_type = Some(
          if prefix {
            TreeType::PrefixMatchMap(map)
          } else {
            TreeType::ExactMatchMap(map)
          },
        );
      })));
      m.on_no_match = on_no_match.map(Box::new);
    })
  }

  fn combine(or: bool, predicates: Vec<PredicateProto>) -> PredicateProto {
    let l = with(|l: &mut PredicateList| l.predicate = predicates);
    with(|p: &mut PredicateProto| {
      p.match_type = Some(
        if or {
          MatchType::OrMatcher(l)
        } else {
          MatchType::AndMatcher(l)
        },
      )
    })
  }

  fn not(p: PredicateProto) -> PredicateProto {
    with(|n: &mut PredicateProto| n.match_type = Some(MatchType::NotMatcher(Box::new(p))))
  }

  /// The tree and the names of its routes, by index.
  fn build(m: &Matcher) -> Result<(MatchTree, Vec<String>), String> {
    let mut names = Vec::new();
    let tree = MatchTree::new(m, &mut |r| {
      names.push(r.name.clone());
      Ok(names.len() - 1)
    })?;
    Ok((tree, names))
  }

  fn picks(m: &Matcher, headers: &[(&str, &str)]) -> Option<Vec<String>> {
    let (tree, names) = build(m).unwrap();
    let mut h = HeaderMap::new();
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    tree
      .actions(Data {
        headers: &h,
        filter_state: None,
      })
      .map(|r| r.iter().map(|i| names[*i].clone()).collect())
  }

  fn filter_state(key: &str) -> TypedExtensionConfig {
    let input = with(|f: &mut FilterStateInput| f.key = key.to_string());
    typed("f", FILTER_STATE_INPUT.to_string(), input.encode_to_vec())
  }

  #[test]
  fn filter_state_inputs() {
    use crate::filter_state::{LifeSpan, Object};
    let mut by_state = exact("unused", "prod");
    if let Some(MatchType::SinglePredicate(s)) = &mut by_state.match_type {
      s.input = Some(filter_state("env"));
    }
    let listed = list(vec![(by_state, route("listed"))], Some(route("default")));
    let mut mapped = tree("unused", false, vec![("v1", route("mapped"))], None);
    if let Some(MatcherType::MatcherTree(t)) = &mut mapped.matcher_type {
      t.input = Some(filter_state("version"));
    }
    let h = HeaderMap::new();
    let mut state = FilterState::default();
    let pick = |m: &Matcher, state: Option<&FilterState>| {
      let (tree, names) = build(m).unwrap();
      tree
        .actions(Data {
          headers: &h,
          filter_state: state,
        })
        .map(|r| names[r[0]].clone())
    };
    assert_eq!(pick(&listed, None).as_deref(), Some("default"));
    assert_eq!(pick(&listed, Some(&state)).as_deref(), Some("default"));
    assert_eq!(pick(&mapped, Some(&state)), None);
    state.set(
      "env",
      Object::Bytes(b"prod".to_vec()),
      LifeSpan::FilterChain,
    );
    state.set("version", Object::Bytes(b"v1".to_vec()), LifeSpan::Request);
    assert_eq!(pick(&listed, Some(&state)).as_deref(), Some("listed"));
    assert_eq!(pick(&mapped, Some(&state)).as_deref(), Some("mapped"));
    let mut state = FilterState::default();
    state.set("env", Object::Bool(true), LifeSpan::FilterChain);
    assert_eq!(pick(&listed, Some(&state)).as_deref(), Some("default"));
  }

  fn names(n: &[&str]) -> Option<Vec<String>> {
    Some(n.iter().map(|s| s.to_string()).collect())
  }

  #[test]
  fn lists() {
    let m = list(
      vec![
        (exact("x-a", "1"), routes(&["a1", "a2"])),
        (exact("x-a", "2"), route("b")),
      ],
      Some(route("default")),
    );
    assert_eq!(picks(&m, &[("x-a", "1")]), names(&["a1", "a2"]));
    assert_eq!(picks(&m, &[("x-a", "2")]), names(&["b"]));
    assert_eq!(picks(&m, &[("x-a", "3")]), names(&["default"]));
    assert_eq!(picks(&m, &[]), names(&["default"]));
    // Repeated values are joined with commas.
    assert_eq!(
      picks(&m, &[("x-a", "1"), ("x-a", "2")]),
      names(&["default"])
    );
    let joined = list(vec![(exact("x-a", "1,2"), route("j"))], None);
    assert_eq!(picks(&joined, &[("x-a", "1"), ("x-a", "2")]), names(&["j"]));
    assert_eq!(picks(&joined, &[("x-a", "1")]), None);
    // Predicates of one input and of another, in turn.
    let mixed = list(
      vec![
        (exact("x-a", "1"), route("a1")),
        (exact("x-a", "2"), route("a2")),
        (exact("x-b", "2"), route("b2")),
        (exact("x-b", "1"), route("b1")),
        (exact("x-a", "3"), route("a3")),
      ],
      None,
    );
    assert_eq!(picks(&mixed, &[("x-a", "2"), ("x-b", "2")]), names(&["a2"]));
    assert_eq!(picks(&mixed, &[("x-a", "3"), ("x-b", "1")]), names(&["b1"]));
    assert_eq!(picks(&mixed, &[("x-a", "3"), ("x-b", "3")]), names(&["a3"]));
    assert_eq!(picks(&mixed, &[("x-b", "2")]), names(&["b2"]));
    assert_eq!(picks(&mixed, &[("x-a", "3")]), names(&["a3"]));
    assert_eq!(picks(&mixed, &[("x-a", "4"), ("x-b", "4")]), None);
    let three = list(vec![(exact("x-a", "1,2,3"), route("t"))], None);
    let values = [("x-a", "1"), ("x-b", "0"), ("x-a", "2"), ("x-a", "3")];
    assert_eq!(picks(&three, &values), names(&["t"]));
    assert_eq!(picks(&three, &values[.. 3]), None);
  }

  #[test]
  fn keep_matching_and_nested_matchers() {
    let m = list(
      vec![
        (exact("x-a", "1"), skipped(route("skipped"))),
        (
          exact("x-a", "1"),
          nested(list(vec![(exact("x-b", "1"), route("nested"))], None)),
        ),
        (
          exact("x-a", "1"),
          skipped(nested(list(vec![(exact("x-c", "1"), route("c"))], None))),
        ),
        (exact("x-a", "1"), route("last")),
      ],
      None,
    );
    assert_eq!(picks(&m, &[("x-a", "1"), ("x-b", "1")]), names(&["nested"]));
    assert_eq!(picks(&m, &[("x-a", "1"), ("x-c", "1")]), names(&["last"]));
    assert_eq!(picks(&m, &[("x-a", "1")]), names(&["last"]));
    assert_eq!(picks(&m, &[]), None);
    let all_skipped = list(
      vec![(exact("x-a", "1"), skipped(route("a")))],
      Some(skipped(route("b"))),
    );
    assert_eq!(picks(&all_skipped, &[("x-a", "1")]), None);
  }

  #[test]
  fn maps() {
    let m = tree(
      "x-a",
      false,
      vec![
        ("one", route("one")),
        (
          "nested",
          nested(list(vec![(exact("x-b", "1"), route("b"))], None)),
        ),
      ],
      Some(route("default")),
    );
    assert_eq!(picks(&m, &[("x-a", "one")]), names(&["one"]));
    assert_eq!(picks(&m, &[("x-a", "ONE")]), names(&["default"]));
    assert_eq!(picks(&m, &[]), names(&["default"]));
    assert_eq!(picks(&m, &[("x-a", "nested"), ("x-b", "1")]), names(&["b"]));
    assert_eq!(picks(&m, &[("x-a", "nested")]), names(&["default"]));

    let m = tree(
      "x-a",
      true,
      vec![
        ("", route("any")),
        ("/a", route("a")),
        (
          "/a/b",
          nested(list(vec![(exact("x-b", "1"), route("ab"))], None)),
        ),
      ],
      Some(route("default")),
    );
    assert_eq!(
      picks(&m, &[("x-a", "/a/b/c"), ("x-b", "1")]),
      names(&["ab"])
    );
    // The longest prefix whose action matches wins.
    assert_eq!(picks(&m, &[("x-a", "/a/b/c")]), names(&["a"]));
    assert_eq!(picks(&m, &[("x-a", "/x")]), names(&["any"]));
    assert_eq!(picks(&m, &[("x-a", "")]), names(&["any"]));
    assert_eq!(picks(&m, &[]), names(&["default"]));
  }

  #[test]
  fn predicates() {
    let m = list(
      vec![
        (
          combine(false, vec![exact("x-a", "1"), not(exact("x-b", "1"))]),
          route("and"),
        ),
        (
          combine(true, vec![exact("x-a", "2"), exact("x-b", "2")]),
          route("or"),
        ),
      ],
      None,
    );
    assert_eq!(picks(&m, &[("x-a", "1")]), names(&["and"]));
    assert_eq!(picks(&m, &[("x-a", "1"), ("x-b", "1")]), None);
    assert_eq!(picks(&m, &[("x-b", "2")]), names(&["or"]));
    assert_eq!(picks(&m, &[("x-a", "2")]), names(&["or"]));
    // A tree without a matcher type always takes on_no_match.
    let m = with(|m: &mut Matcher| m.on_no_match = Some(Box::new(route("default"))));
    assert_eq!(picks(&m, &[]), names(&["default"]));
  }

  #[test]
  fn errors() {
    let err = |m: Matcher| build(&m).err().unwrap();
    assert_eq!(err(list(vec![], None)), "matcher_list has no matchers");
    assert_eq!(
      err(list(
        vec![(combine(true, vec![exact("a", "1")]), route("r"))],
        None
      )),
      "or_matcher and and_matcher need at least 2 predicates"
    );
    assert_eq!(
      err(list(
        vec![(exact("a", "1"), with(|_: &mut OnMatchProto| {}))],
        None
      )),
      "on_match has neither a matcher nor an action"
    );
    assert_eq!(err(tree("a", false, vec![], None)), "match map is empty");
    let mut query = exact("a", "1");
    if let Some(MatchType::SinglePredicate(s)) = &mut query.match_type {
      s.input = Some(typed(
        "q",
        "type.googleapis.com/envoy.type.matcher.v3.HttpRequestQueryParamMatchInput".to_string(),
        vec![],
      ));
    }
    assert_eq!(
      err(list(vec![(query, route("r"))], None)),
      "requirement violation while creating route match tree: Route table can only match on \
       request headers, saw \
       type.googleapis.com/envoy.type.matcher.v3.HttpRequestQueryParamMatchInput"
    );
    let mut state = exact("a", "1");
    if let Some(MatchType::SinglePredicate(s)) = &mut state.match_type {
      s.input = Some(typed("f", FILTER_STATE_INPUT.to_string(), vec![]));
    }
    assert_eq!(
      err(list(vec![(state, route("r"))], None)),
      "FilterStateInput has no key"
    );
    let mut state = exact("a", "1");
    if let Some(MatchType::SinglePredicate(s)) = &mut state.match_type {
      s.input = Some(typed("f", FILTER_STATE_INPUT.to_string(), vec![0xff]));
    }
    assert!(err(list(vec![(state, route("r"))], None)).starts_with("input 'f': "));
    let mut module = exact("a", "1");
    if let Some(MatchType::SinglePredicate(s)) = &mut module.match_type {
      s.input = Some(typed("m", DYNAMIC_MODULE_INPUTS[1].to_string(), vec![]));
    }
    assert!(err(list(vec![(module, route("r"))], None)).ends_with("is not supported yet"));
    let mut custom = exact("a", "1");
    if let Some(MatchType::SinglePredicate(s)) = &mut custom.match_type {
      s.matcher = Some(single_predicate::Matcher::CustomMatch(typed(
        "ip",
        String::new(),
        vec![],
      )));
    }
    assert_eq!(
      err(list(vec![(custom, route("r"))], None)),
      "single_predicate custom_match 'ip' is not supported yet"
    );
    assert_eq!(
      err(list(vec![(exact("", "1"), route("r"))], None)),
      "HttpRequestHeaderMatchInput header_name '' is invalid"
    );
    let unknown = with(|o: &mut OnMatchProto| {
      o.on_match = Some(on_match::OnMatch::Action(typed(
        "x",
        "type.googleapis.com/x.Y".to_string(),
        vec![],
      )))
    });
    assert_eq!(
      err(list(vec![(exact("a", "1"), unknown)], None)),
      "Didn't find a registered implementation for 'x' with type URL: 'x.Y'"
    );
    let bad = with(|o: &mut OnMatchProto| {
      o.on_match = Some(on_match::OnMatch::Action(typed(
        "r",
        RouteProto::type_url(),
        vec![0xff],
      )))
    });
    assert!(err(list(vec![(exact("a", "1"), bad)], None)).starts_with("action 'r': "));
  }
}
