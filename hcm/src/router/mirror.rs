//! Request mirroring: `ShadowPolicyImpl` (`source/common/router/config_impl.cc`) and the headers
//! of the shadow request (`Filter::applyShadowPolicyHeaders` and `shadow_writer_impl.cc`).

use super::mutation::HeaderMutations;
use crate::format::StreamInfo;
use crate::headers::HeaderMap;
use envoy_types::pb::envoy::config::common::mutation_rules::v3::header_mutation::Action as Mutate;
use envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy;

#[derive(Debug, Clone)]
enum Target {
  Cluster(String),
  /// The request header that names the cluster.
  Header(Vec<u8>),
}

#[derive(Debug, Clone)]
enum Mutation {
  Remove(Vec<u8>),
  Append(HeaderMutations),
}

#[derive(Debug, Clone)]
pub struct MirrorPolicy {
  target: Target,
  /// The fraction of requests mirrored, as `numerator / denominator`, and the runtime key that
  /// overrides it.
  fraction: (u64, u64),
  runtime_key: String,
  host_suffix: bool,
  host_rewrite: Option<Vec<u8>>,
  mutations: Vec<Mutation>,
}

impl MirrorPolicy {
  pub fn new(p: &RequestMirrorPolicy) -> Result<Self, String> {
    let target = match (p.cluster.is_empty(), p.cluster_header.is_empty()) {
      (false, true) => Target::Cluster(p.cluster.clone()),
      (true, false) => Target::Header(p.cluster_header.to_ascii_lowercase().into_bytes()),
      (false, false) => {
        return Err(format!(
          "Only one of cluster '{}' or cluster_header '{}' in request mirror policy can be \
           specified",
          p.cluster, p.cluster_header
        ))
      },
      (true, true) => {
        return Err(
          "Exactly one of cluster or cluster_header in request mirror policy need to be specified"
            .to_string(),
        )
      },
    };
    // Without a runtime fraction every request is mirrored; one without a default mirrors none.
    let fraction = p.runtime_fraction.as_ref().map_or((100, 100), |f| {
      f.default_value
        .as_ref()
        .map_or((0, 100), super::fractional_percent)
    });
    let mut mutations = Vec::new();
    for m in &p.request_headers_mutations {
      mutations.push(match &m.action {
        Some(Mutate::Remove(name)) => Mutation::Remove(name.to_ascii_lowercase().into_bytes()),
        Some(Mutate::Append(option)) => {
          Mutation::Append(HeaderMutations::new(std::slice::from_ref(option), &[])?)
        },
        Some(_) => {
          return Err("request_headers_mutations remove_on_match is not supported yet".to_string())
        },
        None => return Err("request_headers_mutations entry without an action".to_string()),
      });
    }
    let runtime_key = p
      .runtime_fraction
      .as_ref()
      .map(|f| f.runtime_key.clone())
      .unwrap_or_default();
    crate::runtime::declare_integer(&runtime_key);
    Ok(Self {
      target,
      fraction,
      runtime_key,
      // A rewritten host gets no suffix.
      host_suffix: !p.disable_shadow_host_suffix_append && p.host_rewrite_literal.is_empty(),
      host_rewrite: (!p.host_rewrite_literal.is_empty())
        .then(|| p.host_rewrite_literal.clone().into_bytes()),
      mutations,
    })
  }

  /// `FilterUtility::shouldShadow`, with the stream's random value.
  pub fn sampled(&self, random: u64) -> bool {
    crate::runtime::fraction_enabled(&self.runtime_key, self.fraction, random)
  }

  /// The cluster and headers of the shadow of a request with `headers`, as the router finalized
  /// them; none if the cluster header names no cluster.
  pub fn request(&self, headers: &HeaderMap, info: &StreamInfo) -> Option<(String, HeaderMap)> {
    let cluster = match &self.target {
      Target::Cluster(c) => c.clone(),
      Target::Header(h) => {
        String::from_utf8(headers.get(h).filter(|v| !v.is_empty())?.to_vec()).ok()?
      },
    };
    let mut h = headers.clone();
    for m in &self.mutations {
      match m {
        Mutation::Remove(name) => {
          h.remove(name);
        },
        Mutation::Append(add) => add.apply_to_request(&mut h, info),
      }
    }
    if let Some(host) = &self.host_rewrite {
      h.set_in_place(b":authority", host);
    }
    if self.host_suffix {
      let host = String::from_utf8_lossy(h.get(b":authority").unwrap_or_default()).into_owned();
      let shadow = match super::port_start(&host) {
        Some(i) => format!("{}-shadow{}", &host[.. i], &host[i ..]),
        None => format!("{host}-shadow"),
      };
      h.set_in_place(b":authority", shadow.as_bytes());
    }
    Some((cluster, h))
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;
  use envoy_types::pb::envoy::config::common::mutation_rules::v3::HeaderMutation;
  use envoy_types::pb::envoy::config::core::v3::{
    HeaderValue,
    HeaderValueOption,
    RuntimeFractionalPercent,
  };
  use envoy_types::pb::envoy::r#type::v3::FractionalPercent;

  fn policy(f: impl FnOnce(&mut RequestMirrorPolicy)) -> Result<MirrorPolicy, String> {
    MirrorPolicy::new(&with(|p: &mut RequestMirrorPolicy| {
      p.cluster = "mirror".to_string();
      f(p)
    }))
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  #[test]
  fn a_policy_names_one_cluster() {
    assert_eq!(
      policy(|p| p.cluster_header = "x-c".to_string()).unwrap_err(),
      "Only one of cluster 'mirror' or cluster_header 'x-c' in request mirror policy can be \
       specified"
    );
    assert_eq!(
      policy(|p| p.cluster.clear()).unwrap_err(),
      "Exactly one of cluster or cluster_header in request mirror policy need to be specified"
    );
    let p = policy(|p| {
      p.cluster.clear();
      p.cluster_header = "X-C".to_string();
    })
    .unwrap();
    let (cluster, _) = p
      .request(
        &headers(&[(":authority", "h"), ("x-c", "c1")]),
        &StreamInfo::default(),
      )
      .unwrap();
    assert_eq!(cluster, "c1");
    assert!(p
      .request(&headers(&[(":authority", "h")]), &StreamInfo::default())
      .is_none());
    assert!(p
      .request(
        &headers(&[(":authority", "h"), ("x-c", "")]),
        &StreamInfo::default()
      )
      .is_none());
  }

  #[test]
  fn requests_are_sampled_by_the_runtime_fraction_default() {
    assert!((0 .. 100).all(|r| policy(|_| {}).unwrap().sampled(r)));
    let p = policy(|p| {
      p.runtime_fraction = Some(with(|f: &mut RuntimeFractionalPercent| {
        f.default_value = Some(with(|d: &mut FractionalPercent| d.numerator = 30));
      }))
    })
    .unwrap();
    assert!(p.sampled(129) && !p.sampled(130));
    let p = policy(|p| p.runtime_fraction = Some(Default::default())).unwrap();
    assert!(!p.sampled(0));
    let p = policy(|p| {
      p.runtime_fraction = Some(with(|f: &mut RuntimeFractionalPercent| {
        f.runtime_key = "mirror.k".to_string();
      }))
    })
    .unwrap();
    use crate::runtime::tests::{with_values, Value};
    assert!(!p.sampled(0));
    with_values(&[("mirror.k", Value::Int(40))], || {
      assert!(p.sampled(139) && !p.sampled(140));
    });
  }

  #[test]
  fn the_shadow_host_gets_a_suffix_before_the_port() {
    let p = policy(|_| {}).unwrap();
    for (host, shadow) in [
      ("h", "h-shadow"),
      ("h:8080", "h-shadow:8080"),
      ("[::1]:80", "[::1]-shadow:80"),
      ("[::1]", "[::1]-shadow"),
    ] {
      let (_, h) = p
        .request(&headers(&[(":authority", host)]), &StreamInfo::default())
        .unwrap();
      assert_eq!(h.get(b":authority"), Some(shadow.as_bytes()), "{host}");
    }
    let p = policy(|p| p.disable_shadow_host_suffix_append = true).unwrap();
    let (_, h) = p
      .request(&headers(&[(":authority", "h")]), &StreamInfo::default())
      .unwrap();
    assert_eq!(h.get(b":authority"), Some(&b"h"[..]));
    let p = policy(|p| p.host_rewrite_literal = "other".to_string()).unwrap();
    let (_, h) = p
      .request(&headers(&[(":authority", "h")]), &StreamInfo::default())
      .unwrap();
    assert_eq!(h.get(b":authority"), Some(&b"other"[..]));
  }

  #[test]
  fn header_mutations_apply_in_order() {
    let append = |key: &str, value: &str| {
      with(|m: &mut HeaderMutation| {
        m.action = Some(Mutate::Append(with(|o: &mut HeaderValueOption| {
          o.header = Some(with(|h: &mut HeaderValue| {
            h.key = key.to_string();
            h.value = value.to_string();
          }));
        })))
      })
    };
    let remove =
      |key: &str| with(|m: &mut HeaderMutation| m.action = Some(Mutate::Remove(key.to_string())));
    let p = policy(|p| {
      p.request_headers_mutations = vec![
        append("x-a", "1"),
        remove("X-A"),
        append("x-b", "%REQ(x-c)%"),
      ]
    })
    .unwrap();
    let (_, h) = p
      .request(
        &headers(&[(":authority", "h"), ("x-a", "0"), ("x-c", "c")]),
        &StreamInfo::default(),
      )
      .unwrap();
    assert_eq!(h.get(b"x-a"), None);
    assert_eq!(h.get(b"x-b"), Some(&b"c"[..]));
    assert_eq!(
      policy(|p| p.request_headers_mutations = vec![Default::default()]).unwrap_err(),
      "request_headers_mutations entry without an action"
    );
  }
}
