//! `scoped_routes`: route configurations of scopes, of which a key built from the request headers
//! picks one, as Envoy's `ScopedConfigImpl` and `ScopeKeyBuilderImpl` do.

use super::RouteTable;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::route::v3::RouteConfiguration;
use std::collections::HashMap;
use std::sync::Arc;

/// `HeaderValueExtractor`: a fragment of the scope key from a request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderValueExtractor {
  pub name: String,
  pub element_separator: String,
  pub extract: Extract,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extract {
  /// The element at the index.
  Index(u32),
  /// The value of the element with the key, `KvElement`.
  Element { separator: String, key: String },
}

/// `scoped_routes` with `scoped_route_configurations_list`.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedRoutesConfig {
  pub key: Vec<HeaderValueExtractor>,
  pub scopes: Vec<ScopeConfig>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScopeConfig {
  pub name: String,
  pub key: Vec<String>,
  pub route_configuration: RouteConfiguration,
}

impl HeaderValueExtractor {
  /// `HeaderValueExtractorImpl::computeFragment`: only the first value of the header counts.
  fn fragment(&self, headers: &HeaderMap) -> Option<String> {
    let value = headers.get(self.name.as_bytes())?;
    let value = String::from_utf8_lossy(value);
    let elements: Vec<&str> = if self.element_separator.is_empty() {
      vec![&value]
    } else {
      value.split(self.element_separator.as_str()).collect()
    };
    match &self.extract {
      Extract::Index(i) => elements.get(*i as usize).map(|e| e.to_string()),
      Extract::Element { separator, key } => elements.iter().find_map(|e| {
        let (k, v) = e.split_once(separator.as_str()).unwrap_or((e, ""));
        (k == key).then(|| v.to_string())
      }),
    }
  }
}

/// The scopes as they were when a stream started.
pub struct Scopes {
  key: Vec<HeaderValueExtractor>,
  by_key: HashMap<Vec<String>, Arc<RouteTable>>,
  /// `NullConfigImpl`, for a request whose key picks no scope.
  none: Arc<RouteTable>,
}

impl Scopes {
  pub fn new(config: &ScopedRoutesConfig) -> Result<Self, String> {
    // `addOrUpdateRoutingScopes`: a scope replaces the one of its name, and takes its key from
    // any other.
    let mut by_name: HashMap<&str, &[String]> = HashMap::new();
    let mut by_key = HashMap::new();
    for scope in &config.scopes {
      let table = RouteTable::new(&scope.route_configuration)
        .map_err(|e| format!("scope '{}': {e}", scope.name))?;
      if let Some(key) = by_name.insert(&scope.name, &scope.key) {
        by_key.remove(key);
      }
      by_key.insert(scope.key.clone(), Arc::new(table));
    }
    Ok(Self {
      key: config.key.clone(),
      by_key,
      none: Arc::new(RouteTable::new(&RouteConfiguration::default())?),
    })
  }

  /// `computeScopeKey`: no key if any fragment is missing.
  fn key_of(&self, headers: &HeaderMap) -> Option<Vec<String>> {
    self.key.iter().map(|f| f.fragment(headers)).collect()
  }

  /// `getRouteConfig`: the route table of the scope the request headers pick, or one without
  /// routes.
  pub fn table(&self, headers: &HeaderMap) -> Arc<RouteTable> {
    self
      .key_of(headers)
      .and_then(|k| self.by_key.get(&k).cloned())
      .unwrap_or_else(|| self.none.clone())
  }

  /// A route table without routes, for a stream without request headers.
  pub fn none(&self) -> Arc<RouteTable> {
    self.none.clone()
  }

  pub fn has_max_stream_durations(&self) -> bool {
    self.by_key.values().any(|t| t.has_max_stream_durations())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::config::route::v3::route_action::ClusterSpecifier;
  use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
  use envoy_types::pb::envoy::config::route::v3::{
    route,
    Route,
    RouteAction,
    RouteMatch,
    VirtualHost,
  };

  fn to(cluster: &str) -> RouteConfiguration {
    crate::with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![crate::with(|vh: &mut VirtualHost| {
        vh.domains = vec!["*".to_string()];
        vh.routes = vec![crate::with(|r: &mut Route| {
          r.r#match = Some(crate::with(|m: &mut RouteMatch| {
            m.path_specifier = Some(PathSpecifier::Prefix("/".to_string()));
          }));
          r.action = Some(route::Action::Route(crate::with(|a: &mut RouteAction| {
            a.cluster_specifier = Some(ClusterSpecifier::Cluster(cluster.to_string()));
          })));
        })];
      })];
    })
  }

  fn scope(name: &str, key: &[&str], cluster: &str) -> ScopeConfig {
    ScopeConfig {
      name: name.to_string(),
      key: key.iter().map(|k| k.to_string()).collect(),
      route_configuration: to(cluster),
    }
  }

  fn index(name: &str, separator: &str, i: u32) -> HeaderValueExtractor {
    HeaderValueExtractor {
      name: name.to_string(),
      element_separator: separator.to_string(),
      extract: Extract::Index(i),
    }
  }

  fn element(name: &str, separator: &str, kv: &str, key: &str) -> HeaderValueExtractor {
    HeaderValueExtractor {
      name: name.to_string(),
      element_separator: separator.to_string(),
      extract: Extract::Element {
        separator: kv.to_string(),
        key: key.to_string(),
      },
    }
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.add(b":authority", b"h");
    h.add(b":path", b"/");
    h.add(b"x-forwarded-proto", b"http");
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn fragment(f: &HeaderValueExtractor, pairs: &[(&str, &str)]) -> Option<String> {
    f.fragment(&headers(pairs))
  }

  #[test]
  fn an_index_fragment_is_the_element_at_the_index() {
    let whole = index("x", "", 0);
    assert_eq!(fragment(&whole, &[("x", "a,b")]), Some("a,b".to_string()));
    assert_eq!(fragment(&whole, &[("x", "")]), Some(String::new()));
    assert_eq!(fragment(&whole, &[]), None);
    let second = index("x", ",", 1);
    assert_eq!(fragment(&second, &[("x", "a,b,c")]), Some("b".to_string()));
    assert_eq!(fragment(&second, &[("x", "a,,c")]), Some(String::new()));
    assert_eq!(fragment(&second, &[("x", "a")]), None);
    assert_eq!(
      fragment(&index("x", "::", 2), &[("x", "a::b::c")]),
      Some("c".to_string())
    );
  }

  #[test]
  fn only_the_first_value_of_the_header_counts() {
    let second = index("x", ",", 1);
    assert_eq!(fragment(&second, &[("x", "a"), ("x", "b")]), None);
    assert_eq!(
      fragment(&index("x", "", 0), &[("x", "a"), ("x", "b")]),
      Some("a".to_string())
    );
  }

  #[test]
  fn an_element_fragment_is_the_value_of_the_first_element_with_the_key() {
    let f = element("x", ";", "=", "k");
    assert_eq!(fragment(&f, &[("x", "a=1;k=2;k=3")]), Some("2".to_string()));
    assert_eq!(fragment(&f, &[("x", "k=a=b")]), Some("a=b".to_string()));
    assert_eq!(fragment(&f, &[("x", "k=")]), Some(String::new()));
    assert_eq!(fragment(&f, &[("x", "k")]), Some(String::new()));
    assert_eq!(fragment(&f, &[("x", "kk=1;a=k")]), None);
    assert_eq!(fragment(&f, &[("x", "")]), None);
    assert_eq!(fragment(&f, &[]), None);
    let whole = element("x", "", "=", "k");
    assert_eq!(
      fragment(&whole, &[("x", "k=1;j=2")]),
      Some("1;j=2".to_string())
    );
  }

  fn cluster(scopes: &Scopes, pairs: &[(&str, &str)]) -> Option<String> {
    scopes
      .table(&headers(pairs))
      .route(&headers(pairs), 0)
      .and_then(|s| s.cluster().map(str::to_string))
  }

  #[test]
  fn the_key_picks_the_scope_and_a_missing_fragment_picks_none() {
    let scopes = Scopes::new(&ScopedRoutesConfig {
      key: vec![index("x", "", 0), element("y", ",", "=", "k")],
      scopes: vec![scope("a", &["1", "a"], "ca"), scope("b", &["1", "b"], "cb")],
    })
    .unwrap();
    assert_eq!(
      cluster(&scopes, &[("x", "1"), ("y", "k=a")]),
      Some("ca".into())
    );
    assert_eq!(
      cluster(&scopes, &[("x", "1"), ("y", "j=0,k=b")]),
      Some("cb".into())
    );
    assert_eq!(cluster(&scopes, &[("x", "2"), ("y", "k=a")]), None);
    assert_eq!(cluster(&scopes, &[("x", "1")]), None);
    assert_eq!(cluster(&scopes, &[("y", "k=a")]), None);
    assert!(Arc::ptr_eq(&scopes.table(&headers(&[])), &scopes.none()));
    assert!(!scopes.has_max_stream_durations());
  }

  #[test]
  fn a_scope_replaces_the_scope_of_its_name_and_the_key_of_another() {
    let scopes = |list: Vec<ScopeConfig>| {
      Scopes::new(&ScopedRoutesConfig {
        key: vec![index("x", "", 0)],
        scopes: list,
      })
      .unwrap()
    };
    let s = scopes(vec![
      scope("a", &["1"], "first"),
      scope("b", &["1"], "second"),
    ]);
    assert_eq!(cluster(&s, &[("x", "1")]), Some("second".into()));
    let s = scopes(vec![
      scope("a", &["1"], "first"),
      scope("a", &["2"], "again"),
    ]);
    assert_eq!(cluster(&s, &[("x", "1")]), None);
    assert_eq!(cluster(&s, &[("x", "2")]), Some("again".into()));
    // As Envoy's `addOrUpdateRoutingScopes` does, replacing `a` drops its old key, which `b` took.
    let s = scopes(vec![
      scope("a", &["1"], "first"),
      scope("b", &["1"], "second"),
      scope("a", &["2"], "again"),
    ]);
    assert_eq!(cluster(&s, &[("x", "1")]), None);
    assert_eq!(cluster(&s, &[("x", "2")]), Some("again".into()));
  }

  #[test]
  fn a_bad_route_configuration_names_its_scope() {
    let mut bad = scope("bad", &["1"], "c");
    bad.route_configuration.virtual_hosts[0].domains = vec!["*".into(), "*".into()];
    let err = Scopes::new(&ScopedRoutesConfig {
      key: vec![index("x", "", 0)],
      scopes: vec![scope("a", &["2"], "c"), bad],
    })
    .err()
    .unwrap();
    assert!(err.starts_with("scope 'bad': "), "{err}");
  }
}
