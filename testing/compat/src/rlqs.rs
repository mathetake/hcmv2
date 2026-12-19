//! The backend's rate limit quota service, on its HTTP/2 port.
//!
//! A `StreamRateLimitQuotas` stream gets each usage report with buckets it has not seen logged as
//! text, and those buckets assigned by what the `user` of their IDs contains: `deny` denies all
//! for an hour, `allow` allows all, `tb` is a token bucket of 2 tokens that fills one an hour,
//! `short` denies all for a second, `abandon` is abandoned, which the next report of the bucket
//! shows as new again, and `silent` is not answered. A bucket is answered once. Reports of buckets
//! it saw already, which Envoy sends every 5 seconds, are not logged.
use crate::extproc::Action;
use envoy_types::pb::envoy::r#type::v3::rate_limit_strategy::{BlanketRule, Strategy};
use envoy_types::pb::envoy::r#type::v3::{RateLimitStrategy, TokenBucket};
use envoy_types::pb::envoy::service::rate_limit_quota::v3 as service;
use envoy_types::pb::google::protobuf::{Duration, UInt32Value};
use prost::Message;
use service::rate_limit_quota_response::bucket_action::{
  AbandonAction,
  BucketAction as Kind,
  QuotaAssignmentAction,
};
use service::rate_limit_quota_response::BucketAction;
use service::{BucketId, RateLimitQuotaResponse, RateLimitQuotaUsageReports};
use std::collections::{BTreeMap, HashSet};

pub(crate) const STREAM: &str =
  "/envoy.service.rate_limit_quota.v3.RateLimitQuotaService/StreamRateLimitQuotas";

#[derive(Default)]
pub(crate) struct Session {
  buf: Vec<u8>,
  /// The buckets reported so far, by their sorted entries.
  seen: HashSet<Vec<(String, String)>>,
  answered: HashSet<Vec<(String, String)>>,
}

fn with<T: Default>(f: impl FnOnce(&mut T)) -> T {
  let mut t = T::default();
  f(&mut t);
  t
}

fn seconds(s: i64) -> Duration {
  with(|d: &mut Duration| d.seconds = s)
}

fn strategy(s: Strategy) -> RateLimitStrategy {
  with(|r: &mut RateLimitStrategy| r.strategy = Some(s))
}

/// The assignment of a bucket whose ID has `entries`, if it gets one.
fn assignment(entries: &[(String, String)]) -> Option<Kind> {
  let has = |word: &str| entries.iter().any(|(k, v)| k == "user" && v.contains(word));
  let quota = |s: RateLimitStrategy, ttl: i64| {
    Some(Kind::QuotaAssignmentAction(with(
      |q: &mut QuotaAssignmentAction| {
        q.rate_limit_strategy = Some(s);
        q.assignment_time_to_live = Some(seconds(ttl));
      },
    )))
  };
  if has("silent") {
    None
  } else if has("abandon") {
    Some(Kind::AbandonAction(AbandonAction::default()))
  } else if has("short") {
    quota(
      strategy(Strategy::BlanketRule(BlanketRule::DenyAll as i32)),
      1,
    )
  } else if has("deny") {
    quota(
      strategy(Strategy::BlanketRule(BlanketRule::DenyAll as i32)),
      3600,
    )
  } else if has("allow") {
    quota(
      strategy(Strategy::BlanketRule(BlanketRule::AllowAll as i32)),
      3600,
    )
  } else if has("tb") {
    let bucket = with(|t: &mut TokenBucket| {
      t.max_tokens = 2;
      t.tokens_per_fill = Some(with(|v: &mut UInt32Value| v.value = 1));
      t.fill_interval = Some(seconds(3600));
    });
    quota(strategy(Strategy::TokenBucket(bucket)), 3600)
  } else {
    None
  }
}

impl Session {
  /// Takes what the client sent: for each whole message with new buckets, its description and
  /// the answer.
  pub(crate) fn feed(&mut self, data: &[u8]) -> Vec<(String, Vec<Action>)> {
    self.buf.extend_from_slice(data);
    let mut out = Vec::new();
    while self.buf.len() >= 5 {
      let len = u32::from_be_bytes(self.buf[1 .. 5].try_into().unwrap()) as usize;
      if self.buf.len() < 5 + len {
        break;
      }
      let framed: Vec<u8> = self.buf.drain(.. 5 + len).collect();
      let Ok(r) = RateLimitQuotaUsageReports::decode(&framed[5 ..]) else {
        out.push((format!("rlqs undecodable {framed:?}"), vec![]));
        continue;
      };
      let mut lines = Vec::new();
      let mut actions = Vec::new();
      let mut usages: Vec<_> = r
        .bucket_quota_usages
        .iter()
        .map(|u| {
          let entries: BTreeMap<_, _> = u.bucket_id.iter().flat_map(|i| i.bucket.clone()).collect();
          (entries.into_iter().collect::<Vec<_>>(), u)
        })
        .collect();
      usages.sort_by(|a, b| a.0.cmp(&b.0));
      for (entries, u) in usages {
        if !self.seen.insert(entries.clone()) {
          continue;
        }
        let elapsed = u.time_elapsed.as_ref().map_or(-1, |d| d.seconds);
        lines.push(format!(
          "rlqs report domain={} bucket={entries:?} allowed={} denied={} elapsed={elapsed}",
          r.domain, u.num_requests_allowed, u.num_requests_denied
        ));
        if !self.answered.insert(entries.clone()) {
          continue;
        }
        let Some(kind) = assignment(&entries) else {
          continue;
        };
        if matches!(kind, Kind::AbandonAction(_)) {
          self.seen.remove(&entries);
        }
        actions.push(with(|a: &mut BucketAction| {
          a.bucket_id = Some(with(|i: &mut BucketId| {
            i.bucket = entries.iter().cloned().collect();
          }));
          a.bucket_action = Some(kind);
        }));
      }
      if lines.is_empty() {
        continue;
      }
      let answers = match actions.is_empty() {
        true => vec![],
        false => {
          let response = with(|r: &mut RateLimitQuotaResponse| r.bucket_action = actions);
          vec![Action::Message(response.encode_to_vec())]
        },
      };
      out.push((lines.join("\r\n"), answers));
    }
    out
  }
}
