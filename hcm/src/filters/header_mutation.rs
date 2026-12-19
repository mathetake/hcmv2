//! Envoy's header mutation filter (`envoy.filters.http.header_mutation`): mutates the request and
//! response headers and trailers, and the request's query parameters, with the filter's mutations
//! and those of every level of the route.

use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use crate::format::{percent_decode, Context, Format};
use crate::headers::HeaderMap;
use crate::request_headers::url_encode;
use crate::router::mutation::HeaderMutationRules;
use crate::router::RouteConfig;
use envoy_types::pb::envoy::config::core::v3::key_value_append::KeyValueAppendAction;
use envoy_types::pb::envoy::config::core::v3::KeyValueMutation;
use envoy_types::pb::envoy::extensions::filters::http::header_mutation::v3 as proto;
use envoy_types::pb::google::protobuf::value::Kind;
use prost::Message;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutationPerRoute";

/// `Mutations.formatters`, field 6, which the generated types do not have yet.
#[derive(Clone, PartialEq, Message)]
struct WithFormatters {
  #[prost(message, optional, tag = "1")]
  mutations: Option<Formatters>,
}

#[derive(Clone, PartialEq, Message)]
struct Formatters {
  #[prost(bytes = "vec", repeated, tag = "6")]
  formatters: Vec<Vec<u8>>,
}

#[derive(Debug)]
enum QueryMutation {
  Append {
    key: Vec<u8>,
    value: Format,
    action: KeyValueAppendAction,
  },
  Remove(Vec<u8>),
}

#[derive(Debug, Default)]
struct Mutations {
  request: HeaderMutationRules,
  query: Vec<QueryMutation>,
  response: HeaderMutationRules,
  response_trailers: HeaderMutationRules,
  request_trailers: HeaderMutationRules,
}

impl Mutations {
  fn new(m: Option<&proto::Mutations>, raw: &[u8]) -> Result<Self, String> {
    let formatters = WithFormatters::decode(raw).map_err(|e| e.to_string())?;
    if formatters
      .mutations
      .is_some_and(|m| !m.formatters.is_empty())
    {
      return Err("formatters are not supported".to_string());
    }
    let Some(m) = m else {
      return Ok(Self::default());
    };
    Ok(Self {
      request: HeaderMutationRules::new(&m.request_mutations)?,
      query: m
        .query_parameter_mutations
        .iter()
        .map(query_mutation)
        .collect::<Result<_, _>>()?,
      response: HeaderMutationRules::new(&m.response_mutations)?,
      response_trailers: HeaderMutationRules::new(&m.response_trailers_mutations)?,
      request_trailers: HeaderMutationRules::new(&m.request_trailers_mutations)?,
    })
  }

  fn rules(&self, kind: HeaderKind) -> &HeaderMutationRules {
    match kind {
      HeaderKind::RequestHeaders => &self.request,
      HeaderKind::RequestTrailers => &self.request_trailers,
      HeaderKind::ResponseHeaders => &self.response,
      HeaderKind::ResponseTrailers => &self.response_trailers,
    }
  }

  /// The values the level formats for `kind` read more of the stream than its headers.
  fn reads_stream(&self, kind: HeaderKind) -> bool {
    self.rules(kind).reads_stream()
      || kind == HeaderKind::RequestHeaders
        && self.query.iter().any(|q| match q {
          QueryMutation::Append { value, .. } => value.reads_stream(),
          QueryMutation::Remove(_) => false,
        })
  }

  fn is_empty(&self, kind: HeaderKind) -> bool {
    self.rules(kind).is_empty() && (kind != HeaderKind::RequestHeaders || self.query.is_empty())
  }

  /// `Mutations::mutate*`: the header mutations, then, on request headers with a path, the query
  /// parameter mutations.
  fn mutate(&self, headers: &mut HeaderMap, kind: HeaderKind, base: &Context) {
    self.rules(kind).evaluate(headers, kind, base);
    if kind != HeaderKind::RequestHeaders || self.query.is_empty() {
      return;
    }
    let Some(path) = headers.get(b":path").map(<[u8]>::to_vec) else {
      return;
    };
    let mut params = QueryParams::parse_and_decode(&path);
    let current: &HeaderMap = headers;
    for q in &self.query {
      match q {
        QueryMutation::Append { key, value, action } => {
          let ctx = Context {
            request_headers: Some(current),
            ..*base
          };
          let present = params.0.contains_key(key);
          let value = || url_encode(value.format(&ctx)).into_bytes();
          match action {
            KeyValueAppendAction::AppendIfExistsOrAdd => params.add(key, value()),
            KeyValueAppendAction::AddIfAbsent if !present => params.add(key, value()),
            KeyValueAppendAction::OverwriteIfExists if present => {
              params.0.insert(key.clone(), vec![value()]);
            },
            KeyValueAppendAction::OverwriteIfExistsOrAdd => {
              params.0.insert(key.clone(), vec![value()]);
            },
            _ => {},
          }
        },
        QueryMutation::Remove(key) => {
          params.0.remove(key);
        },
      }
    }
    headers.set(b":path", &params.replace_query_string(&path));
  }
}

fn query_mutation(m: &KeyValueMutation) -> Result<QueryMutation, String> {
  let Some(append) = &m.append else {
    if m.remove.is_empty() {
      return Err("One of 'append'/'remove' must be specified.".to_string());
    }
    return Ok(QueryMutation::Remove(m.remove.as_bytes().to_vec()));
  };
  if !m.remove.is_empty() {
    return Err("Only one of 'append'/'remove can be specified.".to_string());
  }
  let Some(record) = &append.record else {
    return Err("No record specified for append mutation.".to_string());
  };
  let Some(Kind::StringValue(value)) = record.value.as_ref().and_then(|v| v.kind.as_ref()) else {
    return Err("Only string value is allowed for record value.".to_string());
  };
  Ok(QueryMutation::Append {
    key: record.key.as_bytes().to_vec(),
    value: Format::parse(value, true)?,
    action: KeyValueAppendAction::try_from(append.action)
      .map_err(|_| format!("unknown append action {}", append.action))?,
  })
}

/// `Http::Utility::QueryParamsMulti`: parameters by name, in name order.
pub(crate) struct QueryParams(BTreeMap<Vec<u8>, Vec<Vec<u8>>>);

impl QueryParams {
  /// `parseAndDecodeQueryString`: every parameter after the first `?`, its name and value
  /// percent-decoded. An empty parameter between two `&` counts; a trailing `&` does not.
  pub(crate) fn parse_and_decode(path: &[u8]) -> Self {
    Self::parse_parameters(path, percent_decode)
  }

  /// `parseQueryString`: as `parse_and_decode`, with names and values as they are.
  pub(crate) fn parse(path: &[u8]) -> Self {
    Self::parse_parameters(path, <[u8]>::to_vec)
  }

  fn parse_parameters(path: &[u8], percent_decode: fn(&[u8]) -> Vec<u8>) -> Self {
    let mut params = Self(BTreeMap::new());
    let Some(start) = path.iter().position(|&c| c == b'?') else {
      return params;
    };
    let mut pieces: Vec<&[u8]> = path[start + 1 ..].split(|&c| c == b'&').collect();
    if pieces.last().is_some_and(|p| p.is_empty()) {
      pieces.pop();
    }
    for p in pieces {
      match p.iter().position(|&c| c == b'=') {
        Some(eq) => params.add(&percent_decode(&p[.. eq]), percent_decode(&p[eq + 1 ..])),
        None => params.add(&percent_decode(p), Vec::new()),
      }
    }
    params
  }

  fn add(&mut self, key: &[u8], value: Vec<u8>) {
    self.0.entry(key.to_vec()).or_default().push(value);
  }

  /// `overwrite`: `value` becomes the only value of `key`.
  pub(crate) fn overwrite(&mut self, key: &[u8], value: &[u8]) {
    self.0.insert(key.to_vec(), vec![value.to_vec()]);
  }

  pub(crate) fn remove(&mut self, key: &[u8]) {
    self.0.remove(key);
  }

  /// `getFirstValue`.
  pub(crate) fn first(&self, key: &[u8]) -> Option<&[u8]> {
    self.0.get(key).and_then(|v| v.first()).map(Vec::as_slice)
  }

  /// The parameters as `QueryParameterMatcher` matches them.
  pub(crate) fn pairs(&self) -> Vec<(String, String)> {
    self
      .0
      .iter()
      .flat_map(|(k, values)| {
        values.iter().map(move |v| {
          (
            String::from_utf8_lossy(k).into_owned(),
            String::from_utf8_lossy(v).into_owned(),
          )
        })
      })
      .collect()
  }

  /// `replaceQueryString`: the path without its query, then the parameters as they are, unless
  /// there are none.
  pub(crate) fn replace_query_string(&self, path: &[u8]) -> Vec<u8> {
    let end = path.iter().position(|&c| c == b'?').unwrap_or(path.len());
    let mut out = path[.. end].to_vec();
    let mut delim = b'?';
    for (k, values) in &self.0 {
      for v in values {
        out.push(delim);
        out.extend_from_slice(k);
        out.push(b'=');
        out.extend_from_slice(v);
        delim = b'&';
      }
    }
    out
  }
}

struct Config {
  mutations: Mutations,
  most_specific_header_mutations_wins: bool,
}

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::HeaderMutation::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config {
    mutations: Mutations::new(c.mutations.as_ref(), config)?,
    most_specific_header_mutations_wins: c.most_specific_header_mutations_wins,
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = proto::HeaderMutationPerRoute::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Mutations::new(c.mutations.as_ref(), config)?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      routes: None,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The route's levels, in the order their mutations apply, from when the filter first ran.
  routes: Option<Vec<RouteConfig>>,
}

impl Filter {
  fn mutate(&mut self, cb: &mut dyn FilterCallbacks, kind: HeaderKind) {
    let routes = self.routes.get_or_insert_with(|| {
      let mut routes = cb.route_configs();
      routes.retain(|r| r.is::<Mutations>());
      if !self.config.most_specific_header_mutations_wins {
        routes.reverse();
      }
      routes
    });
    let levels = || {
      std::iter::once(&self.config.mutations)
        .chain(routes.iter().filter_map(|r| r.downcast_ref::<Mutations>()))
        .filter(|m| !m.is_empty(kind))
    };
    if levels().next().is_none() {
      return;
    }
    // The headers leave the stream while the levels change them, as nothing else of the stream
    // is theirs to change meanwhile: no copy of them, or of the others the formats read.
    let Some(mut target) = cb.headers_mut(kind).map(std::mem::take) else {
      return;
    };
    {
      // The stream's values, which take a while to gather, only if a format reads them.
      let info = levels()
        .any(|m| m.reads_stream(kind))
        .then(|| cb.stream_info().unwrap_or_default());
      let other = |k: HeaderKind| cb.headers(k).filter(|_| k != kind);
      let none = Context::default();
      let base = Context {
        request_headers: other(HeaderKind::RequestHeaders),
        response_headers: match kind {
          HeaderKind::ResponseTrailers => other(HeaderKind::ResponseHeaders),
          _ => None,
        },
        info: info.as_ref().unwrap_or(none.info),
        ..none
      };
      for m in levels() {
        m.mutate(&mut target, kind, &base);
      }
    }
    if let Some(h) = cb.headers_mut(kind) {
      *h = target;
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    self.mutate(cb, HeaderKind::RequestHeaders);
    HeadersStatus::Continue
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.mutate(cb, HeaderKind::RequestTrailers);
    TrailersStatus::Continue
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    self.mutate(cb, HeaderKind::ResponseHeaders);
    HeadersStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.mutate(cb, HeaderKind::ResponseTrailers);
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::{
    Action,
    RemoveOnMatch,
  };
  use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutation as Rule;
  use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
  use envoy_types::pb::envoy::config::core::v3::{
    HeaderValue,
    HeaderValueOption,
    KeyValueAppend,
    KeyValuePair,
  };
  use envoy_types::pb::envoy::r#type::matcher::v3::{string_matcher, StringMatcher};
  use envoy_types::pb::google::protobuf::Value;

  fn append(key: &str, value: &str, action: HeaderAppendAction) -> Rule {
    with(|r: &mut Rule| {
      r.action = Some(Action::Append(with(|o: &mut HeaderValueOption| {
        o.header = Some(with(|h: &mut HeaderValue| {
          h.key = key.to_string();
          h.value = value.to_string();
        }));
        o.append_action = action as i32;
      })))
    })
  }

  fn add(key: &str, value: &str) -> Rule {
    append(key, value, HeaderAppendAction::AppendIfExistsOrAdd)
  }

  fn set(key: &str, value: &str) -> Rule {
    append(key, value, HeaderAppendAction::OverwriteIfExistsOrAdd)
  }

  fn remove(key: &str) -> Rule {
    with(|r: &mut Rule| r.action = Some(Action::Remove(key.to_string())))
  }

  fn query(key: &str, value: &str, action: KeyValueAppendAction) -> KeyValueMutation {
    with(|m: &mut KeyValueMutation| {
      m.append = Some(with(|a: &mut KeyValueAppend| {
        a.record = Some(with(|r: &mut KeyValuePair| {
          r.key = key.to_string();
          r.value = Some(with(|v: &mut Value| {
            v.kind = Some(Kind::StringValue(value.to_string()))
          }));
        }));
        a.action = action as i32;
      }))
    })
  }

  fn query_remove(key: &str) -> KeyValueMutation {
    with(|m: &mut KeyValueMutation| m.remove = key.to_string())
  }

  fn mutations(f: impl FnOnce(&mut proto::Mutations)) -> proto::Mutations {
    with(f)
  }

  fn filter_of(m: proto::Mutations, most_specific_wins: bool) -> Box<dyn HttpFilter> {
    let c = with(|c: &mut proto::HeaderMutation| {
      c.mutations = Some(m);
      c.most_specific_header_mutations_wins = most_specific_wins;
    });
    new_factory(&c.encode_to_vec()).unwrap().create()
  }

  fn filter(m: proto::Mutations) -> Box<dyn HttpFilter> {
    filter_of(m, false)
  }

  fn route(m: proto::Mutations) -> RouteConfig {
    let c = with(|c: &mut proto::HeaderMutationPerRoute| c.mutations = Some(m));
    new_route_config(&c.encode_to_vec()).unwrap()
  }

  fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn list(h: &Option<HeaderMap>) -> Vec<(String, String)> {
    h.as_ref()
      .unwrap()
      .iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect()
  }

  fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect()
  }

  fn path_after(q: Vec<KeyValueMutation>, path: &str) -> String {
    let mut f = filter(mutations(|m| m.query_parameter_mutations = q));
    let mut cb = FakeCallbacks::with_request(&[(":path", path), ("x", "a b")]);
    f.on_request_headers(&mut cb, true);
    String::from_utf8_lossy(cb.request_headers.unwrap().get(b":path").unwrap()).into_owned()
  }

  fn err(m: proto::Mutations) -> String {
    let c = with(|c: &mut proto::HeaderMutation| c.mutations = Some(m));
    new_factory(&c.encode_to_vec()).err().unwrap()
  }

  #[test]
  fn request_mutations_apply_in_order_and_see_the_headers_as_they_are() {
    let mut f = filter(mutations(|m| {
      m.request_mutations = vec![
        set(":authority", "changed"),
        remove("gone"),
        add("copy", "%REQ(:authority)%"),
        append("keep", "no", HeaderAppendAction::AddIfAbsent),
        append("y", "yes", HeaderAppendAction::AddIfAbsent),
        append("x", "over", HeaderAppendAction::OverwriteIfExists),
        append("z", "no", HeaderAppendAction::OverwriteIfExists),
        add("empty", "%REQ(missing)%"),
        add("x-a", "1"),
        with(|r: &mut Rule| {
          r.action = Some(Action::RemoveOnMatch(with(|m: &mut RemoveOnMatch| {
            m.key_matcher = Some(with(|s: &mut StringMatcher| {
              s.match_pattern = Some(string_matcher::MatchPattern::Prefix("x-".to_string()))
            }))
          })))
        }),
      ]
    }));
    let mut cb = FakeCallbacks::with_request(&[
      (":authority", "a"),
      ("gone", "1"),
      ("x", "1"),
      ("x-b", "2"),
      ("keep", "1"),
    ]);
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert_eq!(
      list(&cb.request_headers),
      pairs(&[
        (":authority", "changed"),
        ("keep", "1"),
        ("copy", "changed"),
        ("y", "yes"),
        ("x", "over")
      ])
    );
  }

  #[test]
  fn response_headers_and_trailers_are_formatted_with_the_stream_s_other_headers() {
    let mut f = filter(mutations(|m| {
      m.response_mutations = vec![add("r", "%REQ(q)% %RESP(s)%"), add("s", "2")];
      m.response_trailers_mutations = vec![add("t", "%REQ(q)% %RESP(s)% %TRAILER(u)%")];
      m.request_trailers_mutations = vec![add("v", "%REQ(q)%"), remove("w")];
    }));
    let mut cb = FakeCallbacks::with_request(&[("q", "1")]);
    cb.request_trailers = Some(map(&[("w", "1")]));
    cb.response_headers = Some(map(&[("s", "1")]));
    cb.response_trailers = Some(map(&[("u", "3")]));
    assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
    assert_eq!(list(&cb.request_trailers), pairs(&[("v", "1")]));
    assert_eq!(
      f.on_response_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    assert_eq!(
      list(&cb.response_headers),
      pairs(&[("s", "1"), ("r", "1 1"), ("s", "2")])
    );
    assert_eq!(f.on_response_trailers(&mut cb), TrailersStatus::Continue);
    assert_eq!(
      list(&cb.response_trailers),
      pairs(&[("u", "3"), ("t", "1 1 3")])
    );
  }

  #[test]
  fn inline_headers_join_their_values() {
    let mut f = filter(mutations(|m| {
      m.request_mutations = vec![add("user-agent", "b")];
      m.response_mutations = vec![add("cache-control", "b")];
    }));
    let mut cb = FakeCallbacks::with_request(&[("user-agent", "a")]);
    cb.response_headers = Some(map(&[("cache-control", "a")]));
    f.on_request_headers(&mut cb, true);
    f.on_response_headers(&mut cb, true);
    assert_eq!(list(&cb.request_headers), pairs(&[("user-agent", "a,b")]));
    assert_eq!(
      list(&cb.response_headers),
      pairs(&[("cache-control", "a,b")])
    );
  }

  #[test]
  fn query_parameters_are_decoded_sorted_and_appended_encoded() {
    use KeyValueAppendAction::*;
    let q = |k, v, a| query(k, v, a);
    assert_eq!(
      path_after(
        vec![
          q("b", "%REQ(x)%", AppendIfExistsOrAdd),
          q("a", "no", AddIfAbsent),
          q("new", "1", AddIfAbsent),
          q("c", "over", OverwriteIfExists),
          q("none", "no", OverwriteIfExists),
          q("d", "set", OverwriteIfExistsOrAdd),
          query_remove("gone"),
        ],
        "/p?c=1&b=%41&a=1&gone=1&c=2&b"
      ),
      "/p?a=1&b=A&b=&b=a%20b&c=over&d=set&new=1"
    );
  }

  #[test]
  fn query_parameter_edges() {
    use KeyValueAppendAction::*;
    assert_eq!(path_after(vec![query_remove("a")], "/p?a=1"), "/p");
    assert_eq!(path_after(vec![query_remove("a")], "/p?"), "/p");
    assert_eq!(path_after(vec![query_remove("a")], "/p?b=1&"), "/p?b=1");
    assert_eq!(
      path_after(vec![query_remove("a")], "/p?b&&c="),
      "/p?=&b=&c="
    );
    assert_eq!(
      path_after(vec![query("a", "%REQ(missing)%", AddIfAbsent)], "/p"),
      "/p?a="
    );
    assert_eq!(
      path_after(vec![query_remove("x")], "/p?a=%2F%zz%4"),
      "/p?a=/%zz%4"
    );
    let mut f = filter(mutations(|m| {
      m.query_parameter_mutations = vec![query("a", "1", AddIfAbsent)]
    }));
    let mut cb = FakeCallbacks::with_request(&[(":method", "GET")]);
    f.on_request_headers(&mut cb, true);
    assert_eq!(list(&cb.request_headers), pairs(&[(":method", "GET")]));
  }

  #[test]
  fn query_mutations_follow_their_level_s_header_mutations() {
    let mut f = filter(mutations(|m| {
      m.request_mutations = vec![set(":path", "/rewritten?b=1")];
      m.query_parameter_mutations = vec![query(
        "a",
        "%REQ(:path)%",
        KeyValueAppendAction::AddIfAbsent,
      )];
    }));
    let mut cb = FakeCallbacks::with_request(&[(":path", "/p")]);
    cb.routes = vec![route(mutations(|m| {
      m.request_mutations = vec![add("seen", "%REQ(:path)%")];
    }))];
    f.on_request_headers(&mut cb, true);
    assert_eq!(
      list(&cb.request_headers),
      pairs(&[
        (":path", "/rewritten?a=%2Frewritten%3Fb%3D1&b=1"),
        ("seen", "/rewritten?a=%2Frewritten%3Fb%3D1&b=1")
      ])
    );
  }

  fn levels(most_specific_wins: bool) -> Vec<(String, String)> {
    let mut f = filter_of(
      mutations(|m| m.response_mutations = vec![set("a", "filter"), set("b", "filter")]),
      most_specific_wins,
    );
    let mut cb = FakeCallbacks {
      response_headers: Some(HeaderMap::new()),
      ..FakeCallbacks::default()
    };
    cb.routes = vec![
      route(mutations(|m| {
        m.response_mutations = vec![set("a", "config"), add("l", "config")]
      })),
      Arc::new(7u32),
      route(mutations(|m| {
        m.response_mutations = vec![set("a", "route"), add("l", "route")]
      })),
    ];
    f.on_response_headers(&mut cb, true);
    list(&cb.response_headers)
  }

  #[test]
  fn the_least_specific_level_wins_unless_configured_otherwise() {
    assert_eq!(
      levels(false),
      pairs(&[
        ("b", "filter"),
        ("l", "route"),
        ("a", "config"),
        ("l", "config")
      ])
    );
    assert_eq!(
      levels(true),
      pairs(&[
        ("b", "filter"),
        ("l", "config"),
        ("a", "route"),
        ("l", "route")
      ])
    );
  }

  #[test]
  fn the_route_s_levels_are_read_once() {
    let mut f = filter(proto::Mutations::default());
    let mut cb = FakeCallbacks::with_request(&[]);
    f.on_request_headers(&mut cb, true);
    cb.routes = vec![route(mutations(|m| {
      m.response_mutations = vec![add("a", "1")]
    }))];
    cb.response_headers = Some(HeaderMap::new());
    f.on_response_headers(&mut cb, true);
    assert_eq!(list(&cb.response_headers), pairs(&[]));
  }

  #[test]
  fn a_hook_without_its_headers_does_nothing() {
    let mut f = filter(mutations(|m| {
      m.response_trailers_mutations = vec![add("a", "1")]
    }));
    let mut cb = FakeCallbacks::default();
    assert_eq!(f.on_response_trailers(&mut cb), TrailersStatus::Continue);
    assert!(cb.response_trailers.is_none());
  }

  #[test]
  fn configurations_that_envoy_rejects_are_rejected() {
    let q = |m: KeyValueMutation| err(mutations(|x| x.query_parameter_mutations = vec![m]));
    assert_eq!(
      q(KeyValueMutation::default()),
      "One of 'append'/'remove' must be specified."
    );
    let mut both = query("a", "1", KeyValueAppendAction::AddIfAbsent);
    both.remove = "a".to_string();
    assert_eq!(q(both), "Only one of 'append'/'remove can be specified.");
    assert_eq!(
      q(with(
        |m: &mut KeyValueMutation| m.append = Some(KeyValueAppend::default())
      )),
      "No record specified for append mutation."
    );
    let mut number = query("a", "1", KeyValueAppendAction::AddIfAbsent);
    number
      .append
      .as_mut()
      .unwrap()
      .record
      .as_mut()
      .unwrap()
      .value = Some(with(|v: &mut Value| v.kind = Some(Kind::NumberValue(1.0))));
    assert_eq!(q(number), "Only string value is allowed for record value.");
    let mut unset = query("a", "1", KeyValueAppendAction::AddIfAbsent);
    unset
      .append
      .as_mut()
      .unwrap()
      .record
      .as_mut()
      .unwrap()
      .value = None;
    assert_eq!(q(unset), "Only string value is allowed for record value.");
    assert!(q(query("a", "%BAD%", KeyValueAppendAction::AddIfAbsent)).contains("BAD"));
    assert_eq!(
      err(mutations(|m| m.response_mutations = vec![Rule::default()])),
      "header mutation without an action"
    );
    assert!(new_factory(b"\xff").is_err());
    assert!(new_route_config(b"\xff").is_err());

    // Field 1, the mutations, with an empty formatter in field 6, which both messages share.
    let mut raw = mutations(|m| m.request_mutations = vec![add("a", "1")]).encode_to_vec();
    raw.extend_from_slice(&[0x32, 0x00]);
    let mut config = vec![0x0a, raw.len() as u8];
    config.extend_from_slice(&raw);
    let unsupported = Some("formatters are not supported".to_string());
    assert_eq!(new_route_config(&config).err(), unsupported);
    assert_eq!(new_factory(&config).err(), unsupported);
    assert!(new_factory(&[]).is_ok());
  }
}
