//! Internal redirects: `InternalRedirectPolicyImpl` (`source/common/router/config_impl.cc`) and the
//! redirect predicates (`source/extensions/internal_redirect/`).

use crate::filter_state::{FilterState, Object};
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::config::route::v3::RouteAction;
use envoy_types::pb::envoy::extensions::internal_redirect::allow_listed_routes::v3 as allow_listed;
use envoy_types::pb::envoy::extensions::internal_redirect::filter_state::v3::FilterStateConfig;
use prost::Message;
use std::collections::{HashMap, HashSet};

const ALLOW_LISTED_ROUTES: &str = "type.googleapis.com/envoy.extensions.internal_redirect.\
                                   allow_listed_routes.v3.AllowListedRoutesConfig";
const PREVIOUS_ROUTES: &str =
  "type.googleapis.com/envoy.extensions.internal_redirect.previous_routes.v3.PreviousRoutesConfig";
const SAFE_CROSS_SCHEME: &str = "type.googleapis.com/envoy.extensions.internal_redirect.\
                                 safe_cross_scheme.v3.SafeCrossSchemeConfig";
const FILTER_STATE: &str =
  "type.googleapis.com/envoy.extensions.internal_redirect.filter_state.v3.FilterStateConfig";

#[derive(Debug)]
pub struct InternalRedirectPolicy {
  codes: Vec<u32>,
  pub max_internal_redirects: u32,
  pub allow_cross_scheme_redirect: bool,
  pub response_headers_to_copy: Vec<Vec<u8>>,
  predicates: Vec<Predicate>,
}

#[derive(Debug)]
enum Predicate {
  AllowListedRoutes(HashSet<String>),
  PreviousRoutes,
  SafeCrossScheme,
  /// `FilterStatePredicate`: the `envoy.bool` object of the key, else whether to redirect without
  /// one.
  FilterState {
    key: String,
    if_absent: bool,
  },
}

/// What the redirects of one request have used up, which the HCM keeps in the request's filter
/// state across the streams it recreates.
#[derive(Debug, Default)]
pub struct RedirectState {
  pub count: u32,
  /// The routes each route's `previous_routes` predicate has let a redirect target.
  previous_routes: HashMap<String, HashSet<String>>,
}

impl InternalRedirectPolicy {
  /// `buildInternalRedirectPolicy`: the route's policy.
  pub fn new(ra: &RouteAction) -> Result<Option<Self>, String> {
    let Some(p) = &ra.internal_redirect_policy else {
      return Ok(None);
    };
    let codes = if p.redirect_response_codes.is_empty() {
      vec![302]
    } else {
      p.redirect_response_codes
        .iter()
        .copied()
        .filter(|c| [301, 302, 303, 307, 308].contains(c))
        .collect()
    };
    let predicates = p
      .predicates
      .iter()
      .map(Predicate::new)
      .collect::<Result<_, _>>()?;
    let mut response_headers_to_copy = Vec::new();
    for h in &p.response_headers_to_copy {
      if h.is_empty() || h.starts_with(':') || h.eq_ignore_ascii_case("host") {
        return Err(":-prefixed headers or Hosts may not be specified here.".to_string());
      }
      response_headers_to_copy.push(h.to_ascii_lowercase().into_bytes());
    }
    Ok(Some(Self {
      codes,
      max_internal_redirects: p.max_internal_redirects.as_ref().map_or(1, |v| v.value),
      allow_cross_scheme_redirect: p.allow_cross_scheme_redirect,
      response_headers_to_copy,
      predicates,
    }))
  }

  pub fn redirects(&self, status: u32) -> bool {
    self.codes.contains(&status)
  }

  /// Whether every predicate accepts the redirect from `current_route` to `target_route`; each
  /// runs until one rejects it, as their `acceptTargetRoute` does.
  pub fn accepts(
    &self,
    state: &mut RedirectState,
    filter_state: &FilterState,
    current_route: &str,
    target_route: &str,
    downstream_is_https: bool,
    target_is_https: bool,
  ) -> bool {
    self.predicates.iter().all(|p| match p {
      Predicate::AllowListedRoutes(allowed) => allowed.contains(target_route),
      Predicate::PreviousRoutes => state
        .previous_routes
        .entry(current_route.to_string())
        .or_default()
        .insert(target_route.to_string()),
      Predicate::SafeCrossScheme => downstream_is_https || !target_is_https,
      Predicate::FilterState { key, if_absent } => match filter_state.get(key) {
        None => *if_absent,
        Some(Object::Bool(b)) => *b,
        Some(_) => false,
      },
    })
  }
}

impl Predicate {
  fn new(config: &TypedExtensionConfig) -> Result<Self, String> {
    let any = config.typed_config.as_ref();
    let type_url = any.map_or("", |a| a.type_url.as_str());
    match type_url {
      ALLOW_LISTED_ROUTES => {
        let c =
          allow_listed::AllowListedRoutesConfig::decode(any.map_or(&[][..], |a| &a.value[..]))
            .map_err(|e| format!("internal redirect predicate '{}': {e}", config.name))?;
        Ok(Self::AllowListedRoutes(
          c.allowed_route_names.into_iter().collect(),
        ))
      },
      PREVIOUS_ROUTES => Ok(Self::PreviousRoutes),
      SAFE_CROSS_SCHEME => Ok(Self::SafeCrossScheme),
      FILTER_STATE => {
        let c = FilterStateConfig::decode(any.map_or(&[][..], |a| &a.value[..]))
          .map_err(|e| format!("internal redirect predicate '{}': {e}", config.name))?;
        if c.redirect_enabled_key.is_empty() {
          return Err(
            "Proto constraint validation failed \
             (FilterStateConfigValidationError.RedirectEnabledKey: value length must be at least \
             1 characters)"
              .to_string(),
          );
        }
        Ok(Self::FilterState {
          key: c.redirect_enabled_key,
          if_absent: c.redirect_if_absent,
        })
      },
      _ => Err(format!(
        "Didn't find a registered implementation for '{}' with type URL: '{}'",
        config.name,
        type_url
          .strip_prefix("type.googleapis.com/")
          .unwrap_or(type_url)
      )),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filter_state::LifeSpan;
  use crate::with;
  use envoy_types::pb::envoy::config::route::v3::InternalRedirectPolicy as Proto;
  use envoy_types::pb::google::protobuf::Any;

  fn predicate(type_url: &str, value: Vec<u8>) -> TypedExtensionConfig {
    with(|c: &mut TypedExtensionConfig| {
      c.name = "p".to_string();
      c.typed_config = Some(with(|a: &mut Any| {
        a.type_url = type_url.to_string();
        a.value = value;
      }));
    })
  }

  fn policy(f: impl FnOnce(&mut Proto)) -> Result<Option<InternalRedirectPolicy>, String> {
    InternalRedirectPolicy::new(&with(|ra: &mut RouteAction| {
      ra.internal_redirect_policy = Some(with(f));
    }))
  }

  #[test]
  fn policies_come_from_the_route() {
    assert!(InternalRedirectPolicy::new(&RouteAction::default())
      .unwrap()
      .is_none());
    let p = policy(|_| {}).unwrap().unwrap();
    assert!(p.redirects(302) && !p.redirects(303));
    assert_eq!(p.max_internal_redirects, 1);
    let p = policy(|p| p.redirect_response_codes = vec![301, 200, 308, 304])
      .unwrap()
      .unwrap();
    assert!(p.redirects(301) && p.redirects(308));
    assert!(!p.redirects(200) && !p.redirects(304) && !p.redirects(302));
  }

  #[test]
  fn copied_headers_cannot_be_pseudo_headers_or_host() {
    for bad in [":path", "Host", ""] {
      assert_eq!(
        policy(|p| p.response_headers_to_copy = vec![bad.to_string()]).unwrap_err(),
        ":-prefixed headers or Hosts may not be specified here."
      );
    }
    let p = policy(|p| p.response_headers_to_copy = vec!["X-A".to_string()])
      .unwrap()
      .unwrap();
    assert_eq!(p.response_headers_to_copy, vec![b"x-a".to_vec()]);
  }

  #[test]
  fn predicates_run_until_one_rejects() {
    let allowed = with(|c: &mut allow_listed::AllowListedRoutesConfig| {
      c.allowed_route_names = vec!["a".to_string(), "b".to_string()]
    });
    let p = policy(|p| {
      p.predicates = vec![
        predicate(ALLOW_LISTED_ROUTES, allowed.encode_to_vec()),
        predicate(PREVIOUS_ROUTES, Vec::new()),
        predicate(SAFE_CROSS_SCHEME, Vec::new()),
      ]
    })
    .unwrap()
    .unwrap();
    let mut state = RedirectState::default();
    let none = FilterState::default();
    assert!(
      !p.accepts(&mut state, &none, "r", "c", false, false),
      "not allowed"
    );
    assert!(p.accepts(&mut state, &none, "r", "a", false, false));
    assert!(
      !p.accepts(&mut state, &none, "r", "a", false, false),
      "visited"
    );
    assert!(
      p.accepts(&mut state, &none, "other", "a", false, false),
      "per route"
    );
    assert!(
      !p.accepts(&mut state, &none, "r", "b", false, true),
      "http to https"
    );
    assert!(
      !p.accepts(&mut state, &none, "r", "b", true, false),
      "the previous predicate took b"
    );
    let p = policy(|p| p.predicates = vec![predicate(SAFE_CROSS_SCHEME, Vec::new())])
      .unwrap()
      .unwrap();
    assert!(p.accepts(&mut state, &none, "r", "x", true, false));
    assert!(p.accepts(&mut state, &none, "r", "x", true, true));
    assert!(p.accepts(&mut state, &none, "r", "x", false, false));
  }

  #[test]
  fn the_filter_state_predicate_reads_a_bool() {
    let config = |key: &str, if_absent: bool| {
      let c = with(|c: &mut FilterStateConfig| {
        c.redirect_enabled_key = key.to_string();
        c.redirect_if_absent = if_absent;
      });
      policy(|p| p.predicates = vec![predicate(FILTER_STATE, c.encode_to_vec())])
    };
    assert_eq!(
      config("", false).unwrap_err(),
      "Proto constraint validation failed (FilterStateConfigValidationError.RedirectEnabledKey: \
       value length must be at least 1 characters)"
    );
    let with_go = |object: Option<Object>| {
      let mut fs = FilterState::default();
      if let Some(o) = object {
        assert!(fs.set("go", o, LifeSpan::FilterChain));
      }
      fs
    };
    let accepts = |p: &InternalRedirectPolicy, fs: &FilterState| {
      p.accepts(&mut RedirectState::default(), fs, "r", "t", false, false)
    };
    let absent = config("go", true).unwrap().unwrap();
    let gated = config("go", false).unwrap().unwrap();
    assert!(accepts(&absent, &with_go(None)));
    assert!(!accepts(&gated, &with_go(None)));
    assert!(accepts(&gated, &with_go(Some(Object::Bool(true)))));
    assert!(!accepts(&absent, &with_go(Some(Object::Bool(false)))));
    assert!(
      !accepts(&absent, &with_go(Some(Object::Bytes(b"true".to_vec())))),
      "not a bool"
    );
  }

  #[test]
  fn unknown_predicates_are_rejected() {
    assert_eq!(
      policy(|p| p.predicates = vec![predicate("type.googleapis.com/x.Y", Vec::new())])
        .unwrap_err(),
      "Didn't find a registered implementation for 'p' with type URL: 'x.Y'"
    );
  }
}
