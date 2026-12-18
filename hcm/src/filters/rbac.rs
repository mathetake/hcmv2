//! Envoy's RBAC filter (`envoy.filters.http.rbac`): the policies of `rules`, or the match tree
//! of `matcher`, decide whether a request may go on, and those of `shadow_rules` or
//! `shadow_matcher` only count and record what they would decide.

use super::FactoryContext;
use crate::cel;
use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
};
use crate::filter_state::FilterState;
use crate::format::{Context, StreamInfo};
use crate::headers::HeaderMap;
use crate::metrics::Counter;
use crate::request_headers::CidrRange;
use crate::router::match_tree::{self, MatchTree};
use crate::router::matcher::{FilterStateMatcher, HeaderMatcher, MetadataMatcher, StringMatcher};
use crate::router::uri_template::PathTemplate;
use crate::router::RouteConfig;
use envoy_types::pb::envoy::config::core::v3::{CidrRange as CidrRangeProto, Metadata};
use envoy_types::pb::envoy::config::rbac::v3::permission::Rule;
use envoy_types::pb::envoy::config::rbac::v3::principal::Identifier;
use envoy_types::pb::envoy::config::rbac::v3::rbac::Action;
use envoy_types::pb::envoy::config::rbac::v3::{
  Action as MatchAction,
  MetadataSource,
  Permission,
  Policy as PolicyProto,
  Principal,
  Rbac as RbacRules,
};
use envoy_types::pb::envoy::extensions::filters::http::rbac::v3::{Rbac, RbacPerRoute};
use envoy_types::pb::envoy::r#type::matcher::v3::path_matcher::Rule as PathRule;
use envoy_types::pb::envoy::r#type::matcher::v3::PathMatcher;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::Value;
use envoy_types::pb::xds::r#type::matcher::v3::Matcher as MatcherProto;
use prost::{Message, Name};
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

mod index;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute";

const METADATA_NAMESPACE: &str = "envoy.filters.http.rbac";
const COMMON_NAMESPACE: &str = "envoy.common";
const ACCESS_LOG_HINT: &str = "access_log_hint";
const ALLOWED: &str = "allowed";
const DENIED: &str = "denied";

/// What the matchers of a request read.
struct Request<'a> {
  headers: &'a HeaderMap,
  info: StreamInfo<'a>,
  route_metadata: Option<&'a Metadata>,
  dynamic_metadata: &'a Metadata,
  filter_state: Option<&'a FilterState>,
  ignore_path_parameters: bool,
  /// What `path` gave: every policy may read it.
  path: OnceCell<Option<Cow<'a, str>>>,
}

#[derive(Debug, Clone, Copy)]
enum Address {
  Local,
  DirectRemote,
  Remote,
}

/// `Filters::Common::RBAC::Matcher`, of permissions and principals alike.
#[derive(Debug)]
enum Matcher {
  And(Vec<Matcher>),
  Or(Vec<Matcher>),
  Not(Box<Matcher>),
  Any,
  Header(HeaderMatcher),
  Path(StringMatcher),
  /// `uri_template`: the template that the path, without its query and fragment, must match.
  Template(Box<PathTemplate>),
  Ip(CidrRange, Address),
  Port(u32),
  /// `[start, end)`.
  PortRange(i32, i32),
  Metadata(MetadataMatcher, MetadataSource),
  ServerName(StringMatcher),
  /// The principal name that a URI SAN, a DNS SAN or the subject of the peer certificate must
  /// match; any TLS connection without one.
  Authenticated(Option<StringMatcher>),
  FilterState(FilterStateMatcher),
}

/// A validation error as Envoy reports it.
fn pgv(e: String) -> String {
  if e.contains("ValidationError.") {
    format!("Proto constraint validation failed ({e})")
  } else {
    e
  }
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("{message}ValidationError.{field}: {reason}")
}

fn embedded(message: &str, field: &str, cause: String) -> String {
  format!(
    "{message}ValidationError.{field}: embedded message failed validation | caused by {cause}"
  )
}

fn cidr(m: &str, field: &str, c: &CidrRangeProto, address: Address) -> Result<Matcher, String> {
  if c.address_prefix.is_empty() {
    return Err(embedded(
      m,
      field,
      invalid(
        "CidrRange",
        "AddressPrefix",
        "value length must be at least 1 characters",
      ),
    ));
  }
  let len = c.prefix_len.map_or(0, |l| l.value);
  if len > 128 {
    return Err(embedded(
      m,
      field,
      invalid(
        "CidrRange",
        "PrefixLen",
        "value must be less than or equal to 128",
      ),
    ));
  }
  Ok(Matcher::Ip(
    CidrRange::new(&c.address_prefix, len)?,
    address,
  ))
}

fn path(m: &str, p: &PathMatcher) -> Result<Matcher, String> {
  match &p.rule {
    Some(PathRule::Path(s)) => Ok(Matcher::Path(StringMatcher::new(s)?)),
    None => Err(embedded(
      m,
      "UrlPath",
      invalid("PathMatcher", "Rule", "value is required"),
    )),
    Some(_) => Err("this url_path rule is not supported".to_string()),
  }
}

/// The matchers of a `Set` of permissions (`rules`) or principals (`ids`).
fn set<T>(
  (m, field, items_field): (&str, &str, &str),
  items: &[T],
  new: fn(&T) -> Result<Matcher, String>,
) -> Result<Vec<Matcher>, String> {
  if items.is_empty() {
    return Err(embedded(
      m,
      field,
      invalid(
        &format!("{m}_Set"),
        items_field,
        "value must contain at least 1 item(s)",
      ),
    ));
  }
  items.iter().map(new).collect()
}

impl Matcher {
  fn permission(p: &Permission) -> Result<Self, String> {
    const M: &str = "Permission";
    crate::deprecated::rbac_permission(p)?;
    Ok(match &p.rule {
      None => return Err(invalid(M, "Rule", "value is required")),
      Some(Rule::AndRules(s)) => {
        Self::And(set((M, "AndRules", "Rules"), &s.rules, Self::permission)?)
      },
      Some(Rule::OrRules(s)) => Self::Or(set((M, "OrRules", "Rules"), &s.rules, Self::permission)?),
      Some(Rule::NotRule(p)) => Self::Not(Box::new(Self::permission(p)?)),
      Some(Rule::Any(any)) => {
        if !any {
          return Err(invalid(M, "Any", "value must equal true"));
        }
        Self::Any
      },
      Some(Rule::Header(h)) => Self::Header(HeaderMatcher::new(h)?),
      Some(Rule::UrlPath(p)) => path(M, p)?,
      Some(Rule::DestinationIp(c)) => cidr(M, "DestinationIp", c, Address::Local)?,
      Some(Rule::DestinationPort(port)) => {
        if *port > 65535 {
          return Err(invalid(
            M,
            "DestinationPort",
            "value must be less than or equal to 65535",
          ));
        }
        Self::Port(*port)
      },
      Some(Rule::DestinationPortRange(r)) => {
        for (name, v) in [("start", r.start), ("end", r.end)] {
          if !(0 ..= 65536).contains(&v) {
            return Err(format!("range {name} {v} is out of bounds"));
          }
        }
        if r.start >= r.end {
          return Err(format!(
            "range start {} cannot be greater or equal than range end {}",
            r.start, r.end
          ));
        }
        Self::PortRange(r.start, r.end)
      },
      Some(Rule::SourcedMetadata(s)) => sourced_metadata(M, s)?,
      Some(Rule::RequestedServerName(s)) => Self::ServerName(StringMatcher::new(s)?),
      Some(Rule::Matcher(e)) => {
        return Err(format!(
          "RBAC permission matcher '{}' is not supported",
          e.name
        ))
      },
      Some(Rule::UriTemplate(t)) => Self::Template(Box::new(PathTemplate::new(t)?)),
      Some(_) => return Err("this RBAC permission is not supported".to_string()),
    })
  }

  fn principal(p: &Principal) -> Result<Self, String> {
    const M: &str = "Principal";
    crate::deprecated::rbac_principal(p)?;
    Ok(match &p.identifier {
      None => return Err(invalid(M, "Identifier", "value is required")),
      Some(Identifier::AndIds(s)) => Self::And(set((M, "AndIds", "Ids"), &s.ids, Self::principal)?),
      Some(Identifier::OrIds(s)) => Self::Or(set((M, "OrIds", "Ids"), &s.ids, Self::principal)?),
      Some(Identifier::NotId(p)) => Self::Not(Box::new(Self::principal(p)?)),
      Some(Identifier::Any(any)) => {
        if !any {
          return Err(invalid(M, "Any", "value must equal true"));
        }
        Self::Any
      },
      Some(Identifier::Authenticated(a)) => Self::Authenticated(
        a.principal_name
          .as_ref()
          .map(StringMatcher::new)
          .transpose()?,
      ),
      Some(Identifier::DirectRemoteIp(c)) => cidr(M, "DirectRemoteIp", c, Address::DirectRemote)?,
      Some(Identifier::RemoteIp(c)) => cidr(M, "RemoteIp", c, Address::Remote)?,
      Some(Identifier::Header(h)) => Self::Header(HeaderMatcher::new(h)?),
      Some(Identifier::UrlPath(p)) => path(M, p)?,
      Some(Identifier::SourcedMetadata(s)) => sourced_metadata(M, s)?,
      Some(Identifier::FilterState(f)) => Self::FilterState(FilterStateMatcher::new(f)?),
      Some(Identifier::Custom(e)) => {
        return Err(format!("RBAC principal '{}' is not supported", e.name))
      },
      Some(_) => return Err("this RBAC principal is not supported".to_string()),
    })
  }

  fn matches(&self, r: &Request) -> bool {
    match self {
      Self::And(m) => m.iter().all(|m| m.matches(r)),
      Self::Or(m) => m.iter().any(|m| m.matches(r)),
      Self::Not(m) => !m.matches(r),
      Self::Any => true,
      Self::Header(h) => h.matches(r.headers),
      Self::Path(m) => r.path().is_some_and(|p| m.matches(p.as_bytes())),
      Self::Template(t) => {
        let path = String::from_utf8_lossy(r.headers.get(b":path").unwrap_or_default());
        t.matches(&path[.. path.find(['?', '#']).unwrap_or(path.len())])
      },
      Self::Ip(range, address) => r.address(*address).is_some_and(|a| range.contains(a.ip())),
      Self::Port(port) => r.info.local.is_some_and(|a| u32::from(a.port()) == *port),
      Self::PortRange(start, end) => r
        .info
        .local
        .is_some_and(|a| (*start .. *end).contains(&i32::from(a.port()))),
      Self::Metadata(m, MetadataSource::Route) => r.route_metadata.is_some_and(|md| m.matches(md)),
      Self::Metadata(m, _) => m.matches(r.dynamic_metadata),
      Self::ServerName(m) => m.matches(r.info.requested_server_name.as_bytes()),
      Self::Authenticated(name) => {
        let Some(c) = r.info.certificates else {
          return false;
        };
        let Some(name) = name else {
          return true;
        };
        c.peer_uri_sans.iter().any(|s| name.matches(s.as_bytes()))
          || c.peer_dns_sans.iter().any(|s| name.matches(s.as_bytes()))
          || name.matches(c.peer_subject.as_bytes())
      },
      Self::FilterState(m) => m.matches(r.filter_state),
    }
  }
}

fn sourced_metadata(
  m: &str,
  s: &envoy_types::pb::envoy::config::rbac::v3::SourcedMetadata,
) -> Result<Matcher, String> {
  let Some(matcher) = &s.metadata_matcher else {
    return Err(embedded(
      m,
      "SourcedMetadata",
      invalid("SourcedMetadata", "MetadataMatcher", "value is required"),
    ));
  };
  let Ok(source) = MetadataSource::try_from(s.metadata_source) else {
    return Err(embedded(
      m,
      "SourcedMetadata",
      invalid(
        "SourcedMetadata",
        "MetadataSource",
        "value must be one of the defined enum values",
      ),
    ));
  };
  Ok(Matcher::Metadata(MetadataMatcher::new(matcher)?, source))
}

impl Request<'_> {
  /// The path without its query and fragment, and without path parameters if the route
  /// configuration ignores them.
  fn path(&self) -> Option<&str> {
    let path = self.path.get_or_init(|| {
      let mut path = String::from_utf8_lossy(self.headers.get(b":path")?);
      let end = path.find(['?', '#']).unwrap_or(path.len());
      match &mut path {
        Cow::Borrowed(p) => *p = &p[.. end],
        Cow::Owned(p) => p.truncate(end),
      }
      if !self.ignore_path_parameters || !path.contains(';') {
        return Some(path);
      }
      Some(Cow::Owned(
        path
          .split('/')
          .map(|segment| segment.split(';').next().unwrap_or(""))
          .collect::<Vec<_>>()
          .join("/"),
      ))
    });
    path.as_deref()
  }

  fn address(&self, address: Address) -> Option<SocketAddr> {
    match address {
      Address::Local => self.info.local,
      Address::DirectRemote => self.info.direct_remote,
      Address::Remote => self.info.remote,
    }
  }

  /// What a condition reads: the stream and the request's headers, as `Expr::matches` gives
  /// them, without a response.
  fn attributes(&self) -> Context<'_> {
    Context {
      request_headers: Some(self.headers),
      response_headers: None,
      response_trailers: None,
      local_reply_body: &[],
      info: &self.info,
    }
  }
}

/// `PolicyMatcher`: any of its permissions and any of its principals, and its condition if it
/// has one.
#[derive(Debug)]
struct Policy {
  permissions: Vec<Matcher>,
  principals: Vec<Matcher>,
  condition: Option<cel::Program>,
}

impl Policy {
  /// `shared` is what the engine's policies all take of the language, where the engine has
  /// one builder for them, rather than what each policy's `cel_config` says.
  fn new(p: &PolicyProto, shared: Option<cel::Options>) -> Result<Self, String> {
    const M: &str = "Policy";
    if p.permissions.is_empty() {
      return Err(invalid(
        M,
        "Permissions",
        "value must contain at least 1 item(s)",
      ));
    }
    if p.principals.is_empty() {
      return Err(invalid(
        M,
        "Principals",
        "value must contain at least 1 item(s)",
      ));
    }
    // Envoy does not read a checked condition, so the policy would match without it.
    if p.checked_condition.is_some() {
      return Err("RBAC policy checked_condition is not supported".to_string());
    }
    let condition = p
      .condition
      .as_ref()
      .map(|condition| {
        let options = match shared {
          Some(options) => options,
          None => cel::Options::new(p.cel_config.as_ref())?,
        };
        // `CompiledExpression::Create` of a `google.api.expr.v1alpha1.Expr`: the same bytes
        // read as a `cel.expr.Expr`.
        let expression = Message::decode(&condition.encode_to_vec()[..])
          .map_err(|_| "Failed to convert to cel::expr expression.".to_string())
          .and_then(|e| cel::ast::Expr::from_proto(&e))
          .and_then(|e| cel::Program::new(&e, options));
        expression.map_err(|e| format!("failed to create an expression: {e}"))
      })
      .transpose()?;
    let wrap = |field: &'static str, i: usize| {
      move |e: String| {
        if e.contains("ValidationError.") {
          embedded(M, &format!("{field}[{i}]"), e)
        } else {
          e
        }
      }
    };
    Ok(Self {
      permissions: p
        .permissions
        .iter()
        .enumerate()
        .map(|(i, p)| Matcher::permission(p).map_err(wrap("Permissions", i)))
        .collect::<Result<_, _>>()?,
      principals: p
        .principals
        .iter()
        .enumerate()
        .map(|(i, p)| Matcher::principal(p).map_err(wrap("Principals", i)))
        .collect::<Result<_, _>>()?,
      condition,
    })
  }

  fn matches(&self, r: &Request) -> bool {
    self.permissions.iter().any(|m| m.matches(r))
      && self.principals.iter().any(|m| m.matches(r))
      && self
        .condition
        .as_ref()
        .is_none_or(|c| c.matches(&r.attributes()))
  }
}

/// `RoleBasedAccessControlEngineImpl`.
#[derive(Debug)]
struct PolicyEngine {
  action: Action,
  /// By name, as Envoy's ordered map has them.
  policies: Vec<(String, Policy)>,
  index: Option<index::Index>,
}

impl PolicyEngine {
  fn new(rules: &RbacRules) -> Result<Self, String> {
    const M: &str = "RBAC";
    let Ok(action) = Action::try_from(rules.action) else {
      return Err(invalid(
        M,
        "Action",
        "value must be one of the defined enum values",
      ));
    };
    if let Some(a) = &rules.audit_logging_options {
      if !a.logger_configs.is_empty() {
        return Err("RBAC audit loggers are not supported".to_string());
      }
    }
    // A condition without a `cel_config` gives the engine one builder with the defaults, which
    // every policy's condition is then built with, whatever its own `cel_config` says.
    let shared = rules
      .policies
      .values()
      .any(|p| p.condition.is_some() && p.cel_config.is_none())
      .then(cel::Options::default);
    let mut policies = rules
      .policies
      .iter()
      .map(|(name, p)| {
        let p = Policy::new(p, shared).map_err(|e| {
          if e.contains("ValidationError.") {
            embedded(M, &format!("Policies[{name}]"), e)
          } else {
            e
          }
        })?;
        Ok((name.clone(), p))
      })
      .collect::<Result<Vec<_>, String>>()?;
    policies.sort_by(|a, b| a.0.cmp(&b.0));
    let index = index::Index::new(&policies);
    Ok(Self {
      action,
      policies,
      index,
    })
  }

  /// `handleAction`: whether the request is allowed, and the policy that matched. The log
  /// action sets `log` to whether one did.
  fn allows<'a>(&'a self, r: &Request, log: &mut Option<bool>) -> (bool, Option<&'a str>) {
    let matches = |i: usize| self.policies[i].1.matches(r);
    let matched = match &self.index {
      Some(index) => index.find(r, matches),
      None => (0 .. self.policies.len()).find(|i| matches(*i)),
    };
    let matched = matched.map(|i| self.policies[i].0.as_str());
    let allowed = match self.action {
      Action::Allow => matched.is_some(),
      Action::Deny => matched.is_none(),
      _ => {
        *log = Some(matched.is_some());
        true
      },
    };
    (allowed, matched)
  }
}

/// `RoleBasedAccessControlMatcherEngineImpl`: a match tree whose actions allow, deny or log.
struct Tree {
  tree: MatchTree,
  /// The name and the action of each action of the tree.
  actions: Vec<(String, Action)>,
  /// One of them logs, so every match says whether it does.
  logs: bool,
}

impl std::fmt::Debug for Tree {
  fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
    f.debug_struct("Tree")
      .field("actions", &self.actions)
      .finish_non_exhaustive()
  }
}

impl Tree {
  fn new(m: &MatcherProto) -> Result<Self, String> {
    let mut actions = Vec::new();
    let tree = MatchTree::with_actions(m, match_tree::Inputs::Rbac, &mut |a| {
      let (type_url, value) = match_tree::typed_value(a);
      if type_url != MatchAction::type_url() {
        return Err(match_tree::unknown_extension(a));
      }
      let action = MatchAction::decode(value).map_err(|e| format!("action '{}': {e}", a.name))?;
      if action.name.is_empty() {
        return Err(invalid(
          "Action",
          "Name",
          "value length must be at least 1 characters",
        ));
      }
      let Ok(kind) = Action::try_from(action.action) else {
        return Err(format!(
          "RBAC action '{}' has the unknown action {}",
          action.name, action.action
        ));
      };
      actions.push((action.name, kind));
      Ok(vec![actions.len() - 1])
    })?;
    let logs = actions.iter().any(|(_, a)| *a == Action::Log);
    Ok(Self {
      tree,
      actions,
      logs,
    })
  }

  /// `handleAction`: the action the request matches allows it unless it denies, and a request
  /// that matches none is denied.
  fn allows<'a>(&'a self, r: &Request, log: &mut Option<bool>) -> (bool, Option<&'a str>) {
    let network = match_tree::Network {
      local: r.info.local,
      remote: r.info.remote,
      direct_remote: r.info.direct_remote,
      server_name: r.info.requested_server_name,
      dynamic_metadata: r.dynamic_metadata,
      certificates: r.info.certificates,
    };
    let matched = self.tree.actions(match_tree::Data {
      headers: r.headers,
      filter_state: r.filter_state,
      network: Some(&network),
      response: None,
      request_missing: false,
      stream: Some(&r.info),
    });
    let Some((name, action)) = matched.and_then(|a| a.first()).map(|i| &self.actions[*i]) else {
      return (false, None);
    };
    if self.logs {
      *log = Some(*action == Action::Log);
    }
    (*action != Action::Deny, Some(name))
  }
}

/// What decides: the policies of `rules`, or the tree of `matcher`.
#[derive(Debug)]
enum Engine {
  Policies(PolicyEngine),
  Tree(Tree),
}

impl Engine {
  fn allows<'a>(&'a self, r: &Request, log: &mut Option<bool>) -> (bool, Option<&'a str>) {
    match self {
      Self::Policies(p) => p.allows(r, log),
      Self::Tree(t) => t.allows(r, log),
    }
  }

  /// The names a decision of the engine may have.
  fn names(&self) -> Vec<&str> {
    match self {
      Self::Policies(p) => p.policies.iter().map(|(name, _)| name.as_str()).collect(),
      Self::Tree(t) => t.actions.iter().map(|(name, _)| name.as_str()).collect(),
    }
  }
}

/// The engines and options of a configuration: the filter's, or a route's.
#[derive(Debug)]
struct Rules {
  enforced: Option<Engine>,
  shadow: Option<Engine>,
  /// The dynamic metadata fields of the enforced engine's policy and result; none for a route's
  /// configuration without `rules_stat_prefix`, which takes the filter's.
  enforced_fields: Option<(String, String)>,
  shadow_fields: Option<(String, String)>,
  per_rule_stats: bool,
}

/// `createEngine` and `createShadowEngine`: the matcher's engine if there is a matcher, whose
/// rules are then not read.
fn engine(
  rules: Option<&RbacRules>,
  matcher: Option<&MatcherProto>,
  field: &str,
) -> Result<Option<Engine>, String> {
  if let Some(m) = matcher {
    return Tree::new(m).map(|t| Some(Engine::Tree(t)));
  }
  rules
    .map(|r| {
      PolicyEngine::new(r).map(Engine::Policies).map_err(|e| {
        if e.contains("ValidationError.") {
          embedded("RBAC", &field_name(field), e)
        } else {
          e
        }
      })
    })
    .transpose()
}

/// `shadow_rules` as PGV names it: `ShadowRules`.
fn field_name(field: &str) -> String {
  field
    .split('_')
    .map(|w| {
      let mut c = w.chars();
      c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
    })
    .collect()
}

fn fields(prefix: &str, mode: &str) -> (String, String) {
  (
    format!("{prefix}{mode}_effective_policy_id"),
    format!("{prefix}{mode}_engine_result"),
  )
}

impl Rules {
  fn new(c: &Rbac, route: bool) -> Result<Self, String> {
    let fields =
      |prefix: &str, mode: &str| (!route || !prefix.is_empty()).then(|| fields(prefix, mode));
    Ok(Self {
      enforced: engine(c.rules.as_ref(), c.matcher.as_ref(), "rules")?,
      shadow: engine(
        c.shadow_rules.as_ref(),
        c.shadow_matcher.as_ref(),
        "shadow_rules",
      )?,
      enforced_fields: fields(&c.rules_stat_prefix, "enforced"),
      shadow_fields: fields(&c.shadow_rules_stat_prefix, "shadow"),
      per_rule_stats: c.track_per_rule_stats,
    })
  }
}

/// The counters of one policy, enforced or shadow.
#[derive(Debug, Default)]
struct PolicyCounters {
  allowed: Counter,
  denied: Counter,
}

#[derive(Debug, Default)]
struct Stats {
  allowed: Counter,
  denied: Counter,
  shadow_allowed: Counter,
  shadow_denied: Counter,
  /// Of the policies of the filter's configuration, with `track_per_rule_stats`.
  policies: HashMap<String, PolicyCounters>,
  shadow_policies: HashMap<String, PolicyCounters>,
}

/// `<rbac>[.<group>]`: the prefix of a group of stats, without the trailing dots of the group's
/// prefix.
fn group(prefix: &str) -> String {
  match prefix.trim_end_matches('.') {
    "" => "rbac".to_string(),
    p => format!("rbac.{p}"),
  }
}

impl Stats {
  fn new(ctx: &FactoryContext, c: &Rbac, engines: &Rules) -> Self {
    let rules = group(&c.rules_stat_prefix);
    let shadow = group(&c.shadow_rules_stat_prefix);
    let policies = |group: &str, engine: Option<&Engine>, (allowed, denied): (&str, &str)| {
      let names = engine.filter(|_| c.track_per_rule_stats).map(Engine::names);
      names
        .into_iter()
        .flatten()
        .map(|name| {
          let counter = |leaf: &str| ctx.counter(&format!("{group}.policy.{name}.{leaf}"));
          (
            name.to_string(),
            PolicyCounters {
              allowed: counter(allowed),
              denied: counter(denied),
            },
          )
        })
        .collect()
    };
    Self {
      allowed: ctx.counter(&format!("{rules}.allowed")),
      denied: ctx.counter(&format!("{rules}.denied")),
      shadow_allowed: ctx.counter(&format!("{shadow}.shadow_allowed")),
      shadow_denied: ctx.counter(&format!("{shadow}.shadow_denied")),
      policies: policies(&rules, engines.enforced.as_ref(), ("allowed", "denied")),
      shadow_policies: policies(
        &shadow,
        engines.shadow.as_ref(),
        ("shadow_allowed", "shadow_denied"),
      ),
    }
  }
}

struct Config {
  stats: Stats,
  rules: Rules,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = Rbac::decode(config).map_err(|e| e.to_string())?;
  let rules = Rules::new(&c, false).map_err(pgv)?;
  Ok(Box::new(Factory(Arc::new(Config {
    stats: Stats::new(ctx, &c, &rules),
    rules,
  }))))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = RbacPerRoute::decode(config).map_err(|e| e.to_string())?;
  let rules = Rules::new(&c.rbac.unwrap_or_default(), true).map_err(|e| {
    pgv(
      if e.contains("ValidationError.") {
        embedded("RBACPerRoute", "Rbac", e)
      } else {
        e
      },
    )
  })?;
  Ok(Arc::new(rules))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

/// What an engine decided.
struct Decision {
  allowed: bool,
  policy: Option<String>,
}

fn decide(engine: Option<&Engine>, r: &Request, log: &mut Option<bool>) -> Option<Decision> {
  let (allowed, policy) = engine?.allows(r, log);
  Some(Decision {
    allowed,
    policy: policy.map(str::to_string),
  })
}

/// `StringUtil::replaceAllEmptySpace`.
fn sanitized(policy: &str) -> String {
  policy
    .chars()
    .map(|c| {
      if c.is_ascii_whitespace() || c == '\x0b' {
        '_'
      } else {
        c
      }
    })
    .collect()
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    let config = &*self.0;
    let route = cb.route_config();
    let rules = route
      .as_ref()
      .and_then(|r| r.downcast_ref::<Rules>())
      .unwrap_or(&config.rules);
    let per_rule_stats = rules.per_rule_stats;
    let mut log = None;
    let (shadow, enforced) = {
      let empty = HeaderMap::new();
      let r = Request {
        headers: cb.headers(HeaderKind::RequestHeaders).unwrap_or(&empty),
        info: cb.stream_info().unwrap_or_default(),
        route_metadata: cb.route_metadata(),
        dynamic_metadata: cb.dynamic_metadata().unwrap_or(crate::metadata::empty()),
        filter_state: cb.filter_state(),
        ignore_path_parameters: cb.ignores_path_parameters(),
        path: OnceCell::new(),
      };
      let shadow = decide(rules.shadow.as_ref(), &r, &mut None);
      let enforced = decide(rules.enforced.as_ref(), &r, &mut log);
      (shadow, enforced)
    };
    let stats = &config.stats;
    let count = |d: &Decision,
                 (allowed, denied): (&Counter, &Counter),
                 policies: &HashMap<String, PolicyCounters>| {
      if d.allowed {
        allowed.inc()
      } else {
        denied.inc()
      }
      if let Some(p) = d
        .policy
        .as_ref()
        .filter(|_| per_rule_stats)
        .and_then(|p| policies.get(p))
      {
        if d.allowed {
          p.allowed.inc()
        } else {
          p.denied.inc()
        }
      }
    };
    if let Some(d) = &shadow {
      count(
        d,
        (&stats.shadow_allowed, &stats.shadow_denied),
        &stats.shadow_policies,
      );
    }
    if let Some(log) = log {
      if let Some(md) = cb.dynamic_metadata_mut() {
        md.filter_metadata
          .entry(COMMON_NAMESPACE.to_string())
          .or_default()
          .fields
          .insert(ACCESS_LOG_HINT.to_string(), value(Kind::BoolValue(log)));
      }
    }
    let mut status = HeadersStatus::Continue;
    if let Some(d) = &enforced {
      if !d.allowed {
        let policy = d.policy.as_deref().unwrap_or("none");
        cb.send_local_reply(LocalReply {
          status: 403,
          body: b"RBAC: access denied".to_vec(),
          details: format!("rbac_access_denied_matched_policy[{}]", sanitized(policy)),
          ..Default::default()
        });
        status = HeadersStatus::StopIteration;
      }
      count(d, (&stats.allowed, &stats.denied), &stats.policies);
    }
    let field_names = |route_fields: Option<&Option<(String, String)>>,
                       own: &Option<(String, String)>| {
      route_fields.and_then(Option::clone).or_else(|| own.clone())
    };
    let route_rules = route.as_ref().and_then(|r| r.downcast_ref::<Rules>());
    let writes = [
      (
        shadow,
        field_names(
          route_rules.map(|r| &r.shadow_fields),
          &config.rules.shadow_fields,
        ),
      ),
      (
        enforced,
        field_names(
          route_rules.map(|r| &r.enforced_fields),
          &config.rules.enforced_fields,
        ),
      ),
    ];
    if writes.iter().all(|(d, _)| d.is_none()) {
      return status;
    }
    let Some(md) = cb.dynamic_metadata_mut() else {
      return status;
    };
    let fields = &mut md
      .filter_metadata
      .entry(METADATA_NAMESPACE.to_string())
      .or_default()
      .fields;
    for (d, names) in writes {
      let (Some(d), Some((policy_field, result_field))) = (d, names) else {
        continue;
      };
      if let Some(p) = d.policy {
        fields.insert(policy_field, value(Kind::StringValue(p)));
      }
      let result = if d.allowed { ALLOWED } else { DENIED };
      fields.insert(result_field, value(Kind::StringValue(result.to_string())));
    }
    status
  }
}

fn value(kind: Kind) -> Value {
  crate::with(|v: &mut Value| v.kind = Some(kind))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filter_state::{LifeSpan, Object};
  use crate::filters::testing::FakeCallbacks;
  use crate::request_headers::Certificates;
  use crate::router::match_tree::tests::{cel_is, exact as header_is, list, typed};
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::{CelExpressionConfig, TypedExtensionConfig};
  use envoy_types::pb::envoy::config::rbac::v3::principal::Authenticated;
  use envoy_types::pb::envoy::config::rbac::v3::{permission, principal, SourcedMetadata};
  use envoy_types::pb::envoy::config::route::v3::header_matcher::HeaderMatchSpecifier;
  use envoy_types::pb::envoy::config::route::v3::HeaderMatcher as HeaderMatcherProto;
  use envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::path_segment::Segment;
  use envoy_types::pb::envoy::r#type::matcher::v3::metadata_matcher::PathSegment;
  use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::value_matcher::MatchPattern as ValuePattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::{
    filter_state_matcher,
    FilterStateMatcher as FilterStateMatcherProto,
    MetadataMatcher as MetadataMatcherProto,
    StringMatcher as StringMatcherProto,
    ValueMatcher,
  };
  use envoy_types::pb::envoy::r#type::v3::Int32Range;
  use envoy_types::pb::google::protobuf::{Struct, UInt32Value};
  use envoy_types::pb::xds::r#type::matcher::v3::matcher::{on_match, OnMatch as OnMatchProto};

  fn exact(s: &str) -> StringMatcherProto {
    with(|m: &mut StringMatcherProto| m.match_pattern = Some(MatchPattern::Exact(s.to_string())))
  }

  fn present(name: &str) -> HeaderMatcherProto {
    with(|h: &mut HeaderMatcherProto| {
      h.name = name.to_string();
      h.header_match_specifier = Some(HeaderMatchSpecifier::PresentMatch(true));
    })
  }

  fn perm(rule: Rule) -> Permission {
    with(|p: &mut Permission| p.rule = Some(rule))
  }

  fn princ(id: Identifier) -> Principal {
    with(|p: &mut Principal| p.identifier = Some(id))
  }

  fn any_perm() -> Permission {
    perm(Rule::Any(true))
  }

  fn any_princ() -> Principal {
    princ(Identifier::Any(true))
  }

  fn policy(permissions: Vec<Permission>, principals: Vec<Principal>) -> PolicyProto {
    with(|p: &mut PolicyProto| {
      p.permissions = permissions;
      p.principals = principals;
    })
  }

  /// A policy that matches requests with the header.
  fn with_header(name: &str) -> PolicyProto {
    policy(vec![perm(Rule::Header(present(name)))], vec![any_princ()])
  }

  fn rules(action: Action, policies: Vec<(&str, PolicyProto)>) -> RbacRules {
    with(|r: &mut RbacRules| {
      r.action = action as i32;
      r.policies = policies
        .into_iter()
        .map(|(n, p)| (n.to_string(), p))
        .collect();
    })
  }

  fn config(f: impl FnOnce(&mut Rbac)) -> Rbac {
    with(f)
  }

  fn factory(f: impl FnOnce(&mut Rbac)) -> Box<dyn HttpFilterFactory> {
    new_factory(&FactoryContext::default(), &config(f).encode_to_vec()).unwrap()
  }

  /// The error, without the wrapper of validation errors.
  fn error(f: impl FnOnce(&mut Rbac)) -> String {
    match new_factory(&FactoryContext::default(), &config(f).encode_to_vec()) {
      Err(e) => unwrapped(e),
      Ok(_) => panic!("accepted"),
    }
  }

  fn unwrapped(e: String) -> String {
    e.strip_prefix("Proto constraint validation failed (")
      .and_then(|e| e.strip_suffix(')'))
      .map_or(e.clone(), str::to_string)
  }

  fn stream(headers: &[(&str, &str)]) -> FakeCallbacks {
    let mut pairs = vec![(":path", "/p")];
    pairs.extend_from_slice(headers);
    FakeCallbacks::with_request(&pairs)
  }

  fn run(f: &dyn HttpFilterFactory, mut cb: FakeCallbacks) -> (HeadersStatus, FakeCallbacks) {
    let status = f.create().on_request_headers(&mut cb, true);
    (status, cb)
  }

  fn field(cb: &FakeCallbacks, namespace: &str, key: &str) -> Option<Kind> {
    cb.dynamic_metadata
      .filter_metadata
      .get(namespace)?
      .fields
      .get(key)?
      .kind
      .clone()
  }

  fn string(cb: &FakeCallbacks, key: &str) -> Option<String> {
    match field(cb, METADATA_NAMESPACE, key)? {
      Kind::StringValue(s) => Some(s),
      _ => None,
    }
  }

  fn details(cb: &FakeCallbacks) -> Vec<(u32, String, String)> {
    cb.replies
      .iter()
      .map(|r| {
        (
          r.status,
          String::from_utf8_lossy(&r.body).into_owned(),
          r.details.clone(),
        )
      })
      .collect()
  }

  #[test]
  fn the_policies_allow_or_deny_as_the_action_says() {
    let f = factory(|c| {
      c.rules = Some(rules(
        Action::Allow,
        vec![
          ("b", with_header("x-a")),
          ("a", with_header("x-a")),
          ("c", with_header("x-c")),
        ],
      ))
    });
    // The first policy by name that matches is the effective one.
    let (status, cb) = run(&*f, stream(&[("x-a", "1"), ("x-c", "1")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.replies.is_empty());
    assert_eq!(
      string(&cb, "enforced_effective_policy_id").as_deref(),
      Some("a")
    );
    assert_eq!(
      string(&cb, "enforced_engine_result").as_deref(),
      Some("allowed")
    );
    assert_eq!(string(&cb, "shadow_engine_result"), None);
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(
      details(&cb),
      [(
        403,
        "RBAC: access denied".to_string(),
        "rbac_access_denied_matched_policy[none]".to_string()
      )]
    );
    assert_eq!(string(&cb, "enforced_effective_policy_id"), None);
    assert_eq!(
      string(&cb, "enforced_engine_result").as_deref(),
      Some("denied")
    );

    let f = factory(|c| {
      c.rules = Some(rules(
        Action::Deny,
        vec![("deny me\tnow", with_header("x-a"))],
      ))
    });
    let (status, cb) = run(&*f, stream(&[("x-a", "1")]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(
      details(&cb)[0].2,
      "rbac_access_denied_matched_policy[deny_me_now]"
    );
    assert_eq!(
      string(&cb, "enforced_effective_policy_id").as_deref(),
      Some("deny me\tnow")
    );
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      string(&cb, "enforced_engine_result").as_deref(),
      Some("allowed")
    );

    // An ALLOW without policies denies everything.
    let f = factory(|c| c.rules = Some(rules(Action::Allow, vec![])));
    assert_eq!(run(&*f, stream(&[])).0, HeadersStatus::StopIteration);
    // Without rules, everything goes on and nothing is recorded.
    let f = factory(|_| {});
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  }

  #[test]
  fn shadow_rules_only_record_what_they_decide() {
    let f = factory(|c| {
      c.shadow_rules = Some(rules(Action::Deny, vec![("s", with_header("x-a"))]));
      c.shadow_rules_stat_prefix = "sp.".to_string();
      c.rules = Some(rules(Action::Allow, vec![("e", with_header("x-e"))]));
      c.rules_stat_prefix = "ep.".to_string();
    });
    let (status, cb) = run(&*f, stream(&[("x-a", "1"), ("x-e", "1")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      string(&cb, "sp.shadow_effective_policy_id").as_deref(),
      Some("s")
    );
    assert_eq!(
      string(&cb, "sp.shadow_engine_result").as_deref(),
      Some("denied")
    );
    assert_eq!(
      string(&cb, "ep.enforced_effective_policy_id").as_deref(),
      Some("e")
    );
    assert_eq!(
      string(&cb, "ep.enforced_engine_result").as_deref(),
      Some("allowed")
    );
    // A denial still records the shadow decision.
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(
      string(&cb, "sp.shadow_engine_result").as_deref(),
      Some("allowed")
    );
    assert_eq!(string(&cb, "sp.shadow_effective_policy_id"), None);
    assert_eq!(
      string(&cb, "ep.enforced_engine_result").as_deref(),
      Some("denied")
    );

    // Shadow rules alone never deny.
    let f = factory(|c| c.shadow_rules = Some(rules(Action::Allow, vec![])));
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      string(&cb, "shadow_engine_result").as_deref(),
      Some("denied")
    );
    assert_eq!(string(&cb, "enforced_engine_result"), None);
  }

  #[test]
  fn the_log_action_allows_and_hints_the_access_log() {
    let f = factory(|c| c.rules = Some(rules(Action::Log, vec![("l", with_header("x-a"))])));
    let hint = |cb: &FakeCallbacks| field(cb, COMMON_NAMESPACE, ACCESS_LOG_HINT);
    let (status, cb) = run(&*f, stream(&[("x-a", "1")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(hint(&cb), Some(Kind::BoolValue(true)));
    assert_eq!(
      string(&cb, "enforced_effective_policy_id").as_deref(),
      Some("l")
    );
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(hint(&cb), Some(Kind::BoolValue(false)));
    assert_eq!(
      string(&cb, "enforced_engine_result").as_deref(),
      Some("allowed")
    );
    // Shadow rules give no hint.
    let f = factory(|c| c.shadow_rules = Some(rules(Action::Log, vec![("l", with_header("x-a"))])));
    let (_, cb) = run(&*f, stream(&[("x-a", "1")]));
    assert_eq!(hint(&cb), None);
    assert_eq!(
      string(&cb, "shadow_engine_result").as_deref(),
      Some("allowed")
    );
  }

  fn acts(action: envoy_types::pb::xds::core::v3::TypedExtensionConfig) -> OnMatchProto {
    with(|o: &mut OnMatchProto| o.on_match = Some(on_match::OnMatch::Action(action)))
  }

  /// What a tree does on a match: the RBAC action of the name.
  fn does(name: &str, action: Action) -> OnMatchProto {
    let a = with(|a: &mut MatchAction| {
      a.name = name.to_string();
      a.action = action as i32;
    });
    acts(typed("a", MatchAction::type_url(), a.encode_to_vec()))
  }

  /// The `google.api.expr.v1alpha1.Expr` that a parser makes of `text`: the bytes of the
  /// `cel.expr.Expr`.
  fn condition(text: &str) -> envoy_types::pb::google::api::expr::v1alpha1::Expr {
    let e = crate::cel::parser::parse(text).unwrap().to_proto();
    Message::decode(&e.encode_to_vec()[..]).unwrap()
  }

  /// A policy of every request of which `text` is true.
  fn with_condition(text: &str) -> PolicyProto {
    let mut p = policy(vec![any_perm()], vec![any_princ()]);
    p.condition = Some(condition(text));
    p
  }

  #[test]
  fn a_policy_s_condition_is_an_expression_over_the_stream() {
    let mut both = with_header("x-both");
    both.condition = Some(condition("request.method == 'POST'"));
    let f = factory(|c| {
      c.rules = Some(rules(
        Action::Allow,
        vec![
          (
            "a admin",
            with_condition(
              "request.headers['x-user'] == 'alice' && request.url_path.startsWith('/admin')",
            ),
          ),
          ("b both", both),
          (
            "c metadata",
            with_condition("metadata.filter_metadata['ns']['k'] == 'v'"),
          ),
          ("d state", with_condition("filter_state['k'] == b'v'")),
          (
            "e server name",
            with_condition("connection.requested_server_name.endsWith('.internal')"),
          ),
          // What is no bool, an error, and what is not there are not true.
          ("f no bool", with_condition("request.path")),
          (
            "g error",
            with_condition("request.headers['x-g'] == request.headers['nope']"),
          ),
          (
            "h response",
            with_condition("has(request.headers.x_h) || response.code == 200"),
          ),
        ],
      ))
    });
    let policy_of = |cb: FakeCallbacks| {
      let (_, cb) = run(&*f, cb);
      string(&cb, "enforced_effective_policy_id")
    };
    let of = |headers: &[(&str, &str)]| policy_of(FakeCallbacks::with_request(headers));
    assert_eq!(
      of(&[(":path", "/admin/x?y"), ("x-user", "alice")]).as_deref(),
      Some("a admin")
    );
    assert_eq!(of(&[(":path", "/admin/x"), ("x-user", "bob")]), None);
    assert_eq!(of(&[(":path", "/x"), ("x-user", "alice")]), None);
    // The permissions, the principals and the condition must all hold.
    assert_eq!(
      of(&[(":method", "POST"), ("x-both", "1")]).as_deref(),
      Some("b both")
    );
    assert_eq!(of(&[(":method", "GET"), ("x-both", "1")]), None);
    assert_eq!(of(&[(":method", "POST")]), None);
    let mut cb = stream(&[]);
    cb.dynamic_metadata = metadata("ns", "k", "v");
    assert_eq!(policy_of(cb).as_deref(), Some("c metadata"));
    let mut cb = stream(&[]);
    cb.filter_state
      .set("k", Object::Bytes(b"v".to_vec()), LifeSpan::FilterChain);
    assert_eq!(policy_of(cb).as_deref(), Some("d state"));
    let mut cb = stream(&[]);
    cb.requested_server_name = "a.internal".to_string();
    assert_eq!(policy_of(cb).as_deref(), Some("e server name"));
    assert_eq!(of(&[(":path", "/p"), ("x-g", "1")]), None);
    // `response.code` is the code the stream's info has, which a filter before this one may
    // have set; the response's headers are never there for a condition to read.
    let mut cb = stream(&[]);
    cb.response_code = Some(200);
    assert_eq!(policy_of(cb).as_deref(), Some("h response"));
    assert_eq!(of(&[]), None);
  }

  #[test]
  fn an_engine_s_conditions_share_the_defaults_once_one_has_no_cel_config() {
    let converting = |text: &str| {
      let mut p = with_condition(text);
      p.cel_config = Some(with(|c: &mut CelExpressionConfig| {
        c.enable_string_conversion = true;
        c.enable_string_concat = true;
      }));
      p
    };
    let text = "string(1) + 'a' == '1a'";
    // Alone, or beside policies without a condition, a policy's condition is built as its
    // `cel_config` says.
    let f = factory(|c| {
      c.rules = Some(rules(
        Action::Allow,
        vec![("a", converting(text)), ("b", with_header("x-b"))],
      ))
    });
    let (status, _) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      error(|c| c.rules = Some(rules(Action::Allow, vec![("a", with_condition(text))]))),
      "failed to create an expression: No overload found in reference resolve step for string"
    );
    // Beside a condition without one, it is built with the defaults, as that one is.
    assert_eq!(
      error(|c| {
        c.rules = Some(rules(
          Action::Allow,
          vec![("a", converting(text)), ("b", with_condition("true"))],
        ))
      }),
      "failed to create an expression: No overload found in reference resolve step for string"
    );
    // The shadow rules are another engine.
    let f = factory(|c| {
      c.rules = Some(rules(Action::Allow, vec![("a", converting(text))]));
      c.shadow_rules = Some(rules(Action::Allow, vec![("b", with_condition("true"))]));
    });
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      string(&cb, "shadow_effective_policy_id").as_deref(),
      Some("b")
    );
  }

  #[test]
  fn a_matcher_reads_the_stream_s_attributes_with_an_expression() {
    let f = factory(|c| {
      c.matcher = Some(list(
        vec![
          (
            cel_is("request.headers['x-user'] == 'alice' && request.method == 'GET'"),
            does("allow alice", Action::Allow),
          ),
          (
            cel_is("request.headers['x-user'] == 'bob' && response.code == 200"),
            does("allow bob", Action::Allow),
          ),
        ],
        Some(does("others", Action::Allow)),
      ));
    });
    let decided = |headers: &[(&str, &str)]| {
      let (status, cb) = run(&*f, FakeCallbacks::with_request(headers));
      (status, string(&cb, "enforced_effective_policy_id"))
    };
    assert_eq!(
      decided(&[(":method", "GET"), ("x-user", "alice")]),
      (HeadersStatus::Continue, Some("allow alice".to_string()))
    );
    assert_eq!(
      decided(&[(":method", "GET"), ("x-user", "carol")]),
      (HeadersStatus::Continue, Some("others".to_string()))
    );
    // An expression that needs the response cannot tell before there is one, and so the tree
    // gives no action, which denies.
    assert_eq!(
      decided(&[(":method", "GET"), ("x-user", "bob")]),
      (HeadersStatus::StopIteration, None)
    );
  }

  #[test]
  fn a_matcher_decides_by_the_action_it_matches() {
    let hint = |cb: &FakeCallbacks| field(cb, COMMON_NAMESPACE, ACCESS_LOG_HINT);
    let f = factory(|c| {
      c.matcher = Some(list(
        vec![
          (
            header_is("x-user", "alice"),
            does("allow alice", Action::Allow),
          ),
          (header_is("x-user", "bob"), does("deny bob", Action::Deny)),
          (header_is("x-user", "alice"), does("late", Action::Deny)),
        ],
        Some(does("others", Action::Deny)),
      ));
      c.rules_stat_prefix = "t.".to_string();
      // Rules beside a matcher are not read.
      c.rules = Some(rules(Action::Deny, vec![("r", with_header("x-user"))]));
    });
    let (status, cb) = run(&*f, stream(&[("x-user", "alice")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.replies.is_empty());
    assert_eq!(
      string(&cb, "t.enforced_effective_policy_id").as_deref(),
      Some("allow alice")
    );
    assert_eq!(
      string(&cb, "t.enforced_engine_result").as_deref(),
      Some("allowed")
    );
    // No action logs, so nothing hints the access log.
    assert_eq!(hint(&cb), None);
    for (user, policy, detail) in [
      (Some("bob"), "deny bob", "deny_bob"),
      (Some("carol"), "others", "others"),
      (None, "others", "others"),
    ] {
      let headers: Vec<_> = user.iter().map(|u| ("x-user", *u)).collect();
      let (status, cb) = run(&*f, stream(&headers));
      assert_eq!(status, HeadersStatus::StopIteration);
      assert_eq!(
        details(&cb),
        [(
          403,
          "RBAC: access denied".to_string(),
          format!("rbac_access_denied_matched_policy[{detail}]")
        )]
      );
      assert_eq!(
        string(&cb, "t.enforced_effective_policy_id").as_deref(),
        Some(policy)
      );
      assert_eq!(
        string(&cb, "t.enforced_engine_result").as_deref(),
        Some("denied")
      );
    }

    // A request no action matches is denied, by no policy.
    let allow_alice = || {
      list(
        vec![(header_is("x-user", "alice"), does("a", Action::Allow))],
        None,
      )
    };
    for m in [allow_alice(), Default::default()] {
      let f = factory(|c| c.matcher = Some(m));
      let (status, cb) = run(&*f, stream(&[]));
      assert_eq!(status, HeadersStatus::StopIteration);
      assert_eq!(details(&cb)[0].2, "rbac_access_denied_matched_policy[none]");
      assert_eq!(string(&cb, "enforced_effective_policy_id"), None);
      assert_eq!(
        string(&cb, "enforced_engine_result").as_deref(),
        Some("denied")
      );
      assert_eq!(hint(&cb), None);
    }

    // With an action that logs, each match says whether the access log is hinted.
    let f = factory(|c| {
      c.matcher = Some(list(
        vec![
          (header_is("x-user", "alice"), does("a", Action::Allow)),
          (header_is("x-user", "bob"), does("b", Action::Deny)),
        ],
        Some(does("l", Action::Log)),
      ))
    });
    let (status, cb) = run(&*f, stream(&[]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(hint(&cb), Some(Kind::BoolValue(true)));
    assert_eq!(
      string(&cb, "enforced_effective_policy_id").as_deref(),
      Some("l")
    );
    assert_eq!(
      string(&cb, "enforced_engine_result").as_deref(),
      Some("allowed")
    );
    let (status, cb) = run(&*f, stream(&[("x-user", "alice")]));
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(hint(&cb), Some(Kind::BoolValue(false)));
    let (status, cb) = run(&*f, stream(&[("x-user", "bob")]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(hint(&cb), Some(Kind::BoolValue(false)));
  }

  #[test]
  fn a_shadow_matcher_only_records_what_it_decides() {
    let f = factory(|c| {
      c.shadow_matcher = Some(list(
        vec![
          (header_is("x-user", "bob"), does("s-deny", Action::Deny)),
          (header_is("x-user", "carol"), does("s-log", Action::Log)),
        ],
        None,
      ));
      c.shadow_rules_stat_prefix = "sp.".to_string();
      // Shadow rules beside a shadow matcher are not read.
      c.shadow_rules = Some(rules(Action::Allow, vec![("r", with_header("x-user"))]));
    });
    for (user, policy, result) in [
      (Some("bob"), Some("s-deny"), "denied"),
      (Some("carol"), Some("s-log"), "allowed"),
      (Some("dave"), None, "denied"),
      (None, None, "denied"),
    ] {
      let headers: Vec<_> = user.iter().map(|u| ("x-user", *u)).collect();
      let (status, cb) = run(&*f, stream(&headers));
      assert_eq!(status, HeadersStatus::Continue);
      assert!(cb.replies.is_empty());
      assert_eq!(
        string(&cb, "sp.shadow_effective_policy_id").as_deref(),
        policy
      );
      assert_eq!(
        string(&cb, "sp.shadow_engine_result").as_deref(),
        Some(result)
      );
      assert_eq!(string(&cb, "enforced_engine_result"), None);
      // A shadow engine gives the access log no hint.
      assert_eq!(field(&cb, COMMON_NAMESPACE, ACCESS_LOG_HINT), None);
    }

    // Beside rules, which still decide.
    let f = factory(|c| {
      c.rules = Some(rules(Action::Deny, vec![("e", with_header("x-e"))]));
      c.shadow_matcher = Some(list(
        vec![(header_is("x-e", "1"), does("s", Action::Allow))],
        None,
      ));
    });
    let (status, cb) = run(&*f, stream(&[("x-e", "1")]));
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(
      string(&cb, "shadow_effective_policy_id").as_deref(),
      Some("s")
    );
    assert_eq!(
      string(&cb, "shadow_engine_result").as_deref(),
      Some("allowed")
    );
    assert_eq!(
      string(&cb, "enforced_engine_result").as_deref(),
      Some("denied")
    );
  }

  #[test]
  fn a_matcher_reads_the_connection_and_the_dynamic_metadata() {
    use envoy_types::pb::envoy::extensions::matching::common_inputs::network::v3 as inputs;
    use envoy_types::pb::envoy::extensions::matching::input_matchers::ip::v3::Ip;
    use envoy_types::pb::envoy::extensions::matching::input_matchers::metadata::v3 as matchers;
    use envoy_types::pb::xds::r#type::matcher::v3::matcher::matcher_list::predicate::{
      single_predicate,
      MatchType,
    };
    let with_input = |input, matcher| {
      let mut p = header_is("unused", "unused");
      if let Some(MatchType::SinglePredicate(s)) = &mut p.match_type {
        s.input = Some(input);
        s.matcher = Some(single_predicate::Matcher::CustomMatch(matcher));
      }
      p
    };
    let ip = with(|ip: &mut Ip| {
      ip.stat_prefix = "ip".to_string();
      ip.cidr_ranges = vec![cidr("10.0.0.0", 8)];
    });
    let source = with_input(
      typed("i", inputs::SourceIpInput::type_url(), vec![]),
      typed("m", Ip::type_url(), ip.encode_to_vec()),
    );
    let claim = with(|d: &mut inputs::DynamicMetadataInput| {
      d.filter = "claims".to_string();
      d.path = vec![with(
        |s: &mut inputs::dynamic_metadata_input::PathSegment| {
          s.segment = Some(inputs::dynamic_metadata_input::path_segment::Segment::Key(
            "role".to_string(),
          ))
        },
      )];
    });
    let admin = with(|m: &mut matchers::Metadata| {
      m.value = Some(with(|v: &mut ValueMatcher| {
        v.match_pattern = Some(ValuePattern::StringMatch(exact("admin")))
      }))
    });
    let role = with_input(
      typed(
        "i",
        inputs::DynamicMetadataInput::type_url(),
        claim.encode_to_vec(),
      ),
      typed("m", matchers::Metadata::type_url(), admin.encode_to_vec()),
    );
    let f = factory(|c| {
      c.matcher = Some(list(
        vec![
          (source, does("by-ip", Action::Allow)),
          (role, does("by-role", Action::Allow)),
        ],
        None,
      ))
    });
    let policy = |cb: FakeCallbacks| {
      let (status, cb) = run(&*f, cb);
      let allowed = status == HeadersStatus::Continue;
      assert_eq!(
        string(&cb, "enforced_engine_result").as_deref(),
        Some(if allowed { "allowed" } else { "denied" })
      );
      string(&cb, "enforced_effective_policy_id")
    };
    assert_eq!(policy(stream(&[])), None);
    let mut cb = stream(&[]);
    cb.remote = Some("10.1.2.3:80".parse().unwrap());
    assert_eq!(policy(cb).as_deref(), Some("by-ip"));
    // The address a trusted `x-forwarded-for` gave, not the peer's.
    let mut cb = stream(&[]);
    cb.direct_remote = Some("10.1.2.3:80".parse().unwrap());
    cb.remote = Some("192.0.2.1:80".parse().unwrap());
    assert_eq!(policy(cb), None);
    let mut cb = stream(&[]);
    cb.dynamic_metadata = metadata("claims", "role", "admin");
    assert_eq!(policy(cb).as_deref(), Some("by-role"));
    let mut cb = stream(&[]);
    cb.dynamic_metadata = metadata("claims", "role", "user");
    assert_eq!(policy(cb), None);
  }

  #[test]
  fn a_route_s_configuration_takes_the_place_of_the_filter_s() {
    let f = factory(|c| {
      c.rules = Some(rules(Action::Allow, vec![("f", with_header("x-f"))]));
      c.rules_stat_prefix = "f.".to_string();
    });
    let route = |f: &dyn Fn(&mut Rbac)| {
      let c = with(|r: &mut RbacPerRoute| r.rbac = Some(config(f)));
      new_route_config(&c.encode_to_vec()).unwrap()
    };
    // Without rules, a route's configuration lets everything go on.
    let mut cb = stream(&[]);
    cb.route = Some(route(&|_| {}));
    let (status, cb) = run(&*f, cb);
    assert_eq!(status, HeadersStatus::Continue);
    assert!(cb.dynamic_metadata.filter_metadata.is_empty());
    let none = with(|r: &mut RbacPerRoute| r.rbac = None);
    let mut cb = stream(&[]);
    cb.route = Some(new_route_config(&none.encode_to_vec()).unwrap());
    assert_eq!(run(&*f, cb).0, HeadersStatus::Continue);
    // Its rules decide with the filter's field names, unless it has its own prefix.
    let mut cb = stream(&[("x-r", "1")]);
    cb.route = Some(route(&|c| {
      c.rules = Some(rules(Action::Allow, vec![("r", with_header("x-r"))]))
    }));
    let (status, cb) = run(&*f, cb);
    assert_eq!(status, HeadersStatus::Continue);
    assert_eq!(
      string(&cb, "f.enforced_effective_policy_id").as_deref(),
      Some("r")
    );
    let mut cb = stream(&[("x-f", "1")]);
    cb.route = Some(route(&|c| {
      c.rules = Some(rules(Action::Allow, vec![("r", with_header("x-r"))]));
      c.rules_stat_prefix = "r.".to_string();
      c.shadow_rules = Some(rules(Action::Allow, vec![("s", with_header("x-f"))]));
    }));
    let (status, cb) = run(&*f, cb);
    assert_eq!(status, HeadersStatus::StopIteration);
    assert_eq!(
      string(&cb, "r.enforced_engine_result").as_deref(),
      Some("denied")
    );
    assert_eq!(string(&cb, "f.enforced_engine_result"), None);
    assert_eq!(
      string(&cb, "shadow_effective_policy_id").as_deref(),
      Some("s")
    );
  }

  #[test]
  fn the_filter_matches_what_the_stream_has() {
    let sourced = |source: MetadataSource| {
      perm(Rule::SourcedMetadata(with(|s: &mut SourcedMetadata| {
        s.metadata_matcher = Some(metadata_matcher("ns", "k", "v"));
        s.metadata_source = source as i32;
      })))
    };
    let f = factory(|c| {
      c.rules = Some(rules(
        Action::Allow,
        vec![
          (
            "path",
            policy(
              vec![perm(Rule::UrlPath(url_path(exact("/a/b"))))],
              vec![any_princ()],
            ),
          ),
          (
            "route",
            policy(vec![sourced(MetadataSource::Route)], vec![any_princ()]),
          ),
          (
            "dynamic",
            policy(vec![sourced(MetadataSource::Dynamic)], vec![any_princ()]),
          ),
          (
            "state",
            policy(
              vec![any_perm()],
              vec![princ(Identifier::FilterState(with(
                |m: &mut FilterStateMatcherProto| {
                  m.key = "k".to_string();
                  m.matcher = Some(filter_state_matcher::Matcher::StringMatch(exact("v")));
                },
              )))],
            ),
          ),
        ],
      ))
    });
    let policy_of = |cb: FakeCallbacks| string(&run(&*f, cb).1, "enforced_effective_policy_id");
    let mut cb = stream(&[]);
    cb.request_headers.as_mut().unwrap().remove(b":path");
    cb.request_headers
      .as_mut()
      .unwrap()
      .add(b":path", b"/a;p/b");
    let mut ignoring = stream(&[]);
    ignoring.request_headers = cb.request_headers.clone();
    ignoring.ignore_path_parameters = true;
    assert_eq!(policy_of(cb), None);
    assert_eq!(policy_of(ignoring).as_deref(), Some("path"));
    let mut cb = stream(&[]);
    cb.route_metadata = Some(metadata("ns", "k", "v"));
    assert_eq!(policy_of(cb).as_deref(), Some("route"));
    let mut cb = stream(&[]);
    cb.dynamic_metadata = metadata("ns", "k", "v");
    assert_eq!(policy_of(cb).as_deref(), Some("dynamic"));
    let mut cb = stream(&[]);
    cb.filter_state
      .set("k", Object::Bytes(b"v".to_vec()), LifeSpan::FilterChain);
    assert_eq!(policy_of(cb).as_deref(), Some("state"));
  }

  /// Whether a permission and a principal match the stream.
  fn matches(m: Result<Matcher, String>, cb: &FakeCallbacks) -> bool {
    let empty = HeaderMap::new();
    let r = Request {
      headers: cb.request_headers.as_ref().unwrap_or(&empty),
      info: cb.stream_info().unwrap(),
      route_metadata: cb.route_metadata(),
      dynamic_metadata: &cb.dynamic_metadata,
      filter_state: Some(&cb.filter_state),
      ignore_path_parameters: cb.ignore_path_parameters,
      path: OnceCell::new(),
    };
    m.unwrap().matches(&r)
  }

  fn cidr(prefix: &str, len: u32) -> CidrRangeProto {
    with(|c: &mut CidrRangeProto| {
      c.address_prefix = prefix.to_string();
      c.prefix_len = Some(with(|v: &mut UInt32Value| v.value = len));
    })
  }

  fn url_path(s: StringMatcherProto) -> PathMatcher {
    with(|p: &mut PathMatcher| p.rule = Some(PathRule::Path(s)))
  }

  fn metadata_matcher(namespace: &str, key: &str, value: &str) -> MetadataMatcherProto {
    with(|m: &mut MetadataMatcherProto| {
      m.filter = namespace.to_string();
      m.path = vec![with(|p: &mut PathSegment| {
        p.segment = Some(Segment::Key(key.to_string()))
      })];
      m.value = Some(with(|v: &mut ValueMatcher| {
        v.match_pattern = Some(ValuePattern::StringMatch(exact(value)))
      }));
    })
  }

  fn metadata(namespace: &str, key: &str, value: &str) -> Metadata {
    with(|m: &mut Metadata| {
      m.filter_metadata.insert(
        namespace.to_string(),
        with(|s: &mut Struct| {
          s.fields.insert(
            key.to_string(),
            super::value(Kind::StringValue(value.to_string())),
          );
        }),
      );
    })
  }

  #[test]
  fn permissions_match_the_request() {
    let p = |rule: Rule| Matcher::permission(&perm(rule));
    let mut cb = stream(&[("x-a", "1")]);
    cb.request_headers.as_mut().unwrap().remove(b":path");
    cb.request_headers
      .as_mut()
      .unwrap()
      .add(b":path", b"/a;x=1/b?q=1#f");
    let set = |rules: Vec<Permission>| with(|s: &mut permission::Set| s.rules = rules);
    let header = |n: &str| perm(Rule::Header(present(n)));
    assert!(matches(
      p(Rule::AndRules(set(vec![header("x-a"), any_perm()]))),
      &cb
    ));
    assert!(!matches(
      p(Rule::AndRules(set(vec![header("x-a"), header("x-b")]))),
      &cb
    ));
    assert!(matches(
      p(Rule::OrRules(set(vec![header("x-b"), header("x-a")]))),
      &cb
    ));
    assert!(!matches(p(Rule::OrRules(set(vec![header("x-b")]))), &cb));
    assert!(matches(p(Rule::NotRule(Box::new(header("x-b")))), &cb));
    assert!(!matches(p(Rule::NotRule(Box::new(header("x-a")))), &cb));

    // The path without its query and fragment, and without parameters as the route
    // configuration says.
    let path = |s: &str| p(Rule::UrlPath(url_path(exact(s))));
    assert!(matches(path("/a;x=1/b"), &cb));
    assert!(!matches(path("/a/b"), &cb));
    cb.ignore_path_parameters = true;
    assert!(matches(path("/a/b"), &cb));
    let mut no_path = stream(&[]);
    no_path.request_headers.as_mut().unwrap().remove(b":path");
    assert!(!matches(path(""), &no_path));

    // A template matches the path without its query and fragment, with its parameters whatever
    // the route configuration says.
    let template = |t: &str| {
      p(Rule::UriTemplate(
        crate::router::uri_template::tests::matcher_config(t),
      ))
    };
    assert!(matches(template("/{first}/b"), &cb));
    assert!(matches(template("/a;x=1/*"), &cb));
    assert!(!matches(template("/a/*"), &cb));
    assert!(!matches(template("/{first}"), &cb));
    assert!(matches(template("/{first=**}"), &cb));
    assert!(!matches(template("/{first=**}"), &no_path));
    let mut fragment = stream(&[]);
    fragment.request_headers.as_mut().unwrap().remove(b":path");
    fragment
      .request_headers
      .as_mut()
      .unwrap()
      .add(b":path", b"/c#f?q");
    assert!(matches(path("/c"), &fragment));

    // The local address.
    assert!(!matches(p(Rule::DestinationIp(cidr("10.0.0.0", 8))), &cb));
    assert!(!matches(p(Rule::DestinationPort(80)), &cb));
    cb.local = Some("10.1.2.3:80".parse().unwrap());
    assert!(matches(p(Rule::DestinationIp(cidr("10.0.0.0", 8))), &cb));
    assert!(!matches(p(Rule::DestinationIp(cidr("11.0.0.0", 8))), &cb));
    assert!(matches(p(Rule::DestinationPort(80)), &cb));
    assert!(!matches(p(Rule::DestinationPort(81)), &cb));
    let range = |start: i32, end: i32| {
      p(Rule::DestinationPortRange(with(|r: &mut Int32Range| {
        r.start = start;
        r.end = end;
      })))
    };
    assert!(matches(range(80, 81), &cb));
    assert!(!matches(range(79, 80), &cb));
    assert!(!matches(range(81, 90), &cb));

    // Metadata, dynamic or of the route.
    cb.dynamic_metadata = metadata("ns", "k", "v");
    let sourced = |value: &str, source: MetadataSource| {
      p(Rule::SourcedMetadata(with(|s: &mut SourcedMetadata| {
        s.metadata_matcher = Some(metadata_matcher("ns", "k", value));
        s.metadata_source = source as i32;
      })))
    };
    assert!(matches(sourced("v", MetadataSource::Dynamic), &cb));
    assert!(!matches(sourced("w", MetadataSource::Dynamic), &cb));
    assert!(!matches(sourced("r", MetadataSource::Route), &cb));
    assert!(!matches(sourced("r", MetadataSource::Dynamic), &cb));
    cb.route_metadata = Some(metadata("ns", "k", "r"));
    assert!(matches(sourced("r", MetadataSource::Route), &cb));
    cb.dynamic_metadata = metadata("ns", "k", "r");
    assert!(matches(sourced("r", MetadataSource::Dynamic), &cb));

    cb.requested_server_name = "sni.example".to_string();
    assert!(matches(
      p(Rule::RequestedServerName(exact("sni.example"))),
      &cb
    ));
    assert!(!matches(p(Rule::RequestedServerName(exact("other"))), &cb));
  }

  #[test]
  fn principals_match_the_downstream() {
    let p = |id: Identifier| Matcher::principal(&princ(id));
    let mut cb = stream(&[("x-a", "1")]);
    let set = |ids: Vec<Principal>| with(|s: &mut principal::Set| s.ids = ids);
    let header = |n: &str| princ(Identifier::Header(present(n)));
    assert!(matches(
      p(Identifier::AndIds(set(vec![header("x-a"), any_princ()]))),
      &cb
    ));
    assert!(!matches(
      p(Identifier::AndIds(set(vec![header("x-a"), header("x-b")]))),
      &cb
    ));
    assert!(matches(
      p(Identifier::OrIds(set(vec![header("x-b"), header("x-a")]))),
      &cb
    ));
    assert!(matches(p(Identifier::NotId(Box::new(header("x-b")))), &cb));
    assert!(matches(p(Identifier::UrlPath(url_path(exact("/p")))), &cb));

    // Each address its own.
    let ip = |f: fn(CidrRangeProto) -> Identifier| p(f(cidr("10.0.0.1", 32)));
    for f in [Identifier::DirectRemoteIp, Identifier::RemoteIp] {
      assert!(!matches(ip(f), &cb));
    }
    cb.direct_remote = Some("10.0.0.1:1".parse().unwrap());
    assert!(matches(ip(Identifier::DirectRemoteIp), &cb));
    assert!(!matches(ip(Identifier::RemoteIp), &cb));
    cb.remote = Some("10.0.0.1:1".parse().unwrap());
    assert!(matches(ip(Identifier::RemoteIp), &cb));

    // The peer certificate's URI SANs, then its DNS SANs, then its subject.
    let authenticated = |name: Option<&str>| {
      p(Identifier::Authenticated(with(|a: &mut Authenticated| {
        a.principal_name = name.map(exact)
      })))
    };
    assert!(!matches(authenticated(None), &cb));
    cb.certificates = Some(Certificates::default());
    assert!(matches(authenticated(None), &cb));
    assert!(matches(authenticated(Some("")), &cb));
    assert!(!matches(authenticated(Some("spiffe://a")), &cb));
    cb.certificates = Some(Certificates {
      peer_uri_sans: vec!["spiffe://x".to_string(), "spiffe://a".to_string()],
      peer_dns_sans: vec!["a.example".to_string()],
      peer_subject: "CN=a".to_string(),
      ..Default::default()
    });
    for name in ["spiffe://a", "a.example", "CN=a"] {
      assert!(matches(authenticated(Some(name)), &cb), "{name}");
    }
    assert!(!matches(authenticated(Some("CN=b")), &cb));

    let filter_state = || {
      p(Identifier::FilterState(with(
        |m: &mut FilterStateMatcherProto| {
          m.key = "k".to_string();
          m.matcher = Some(filter_state_matcher::Matcher::StringMatch(exact("v")));
        },
      )))
    };
    assert!(!matches(filter_state(), &cb));
    cb.filter_state
      .set("k", Object::Bytes(b"v".to_vec()), LifeSpan::FilterChain);
    assert!(matches(filter_state(), &cb));
  }

  #[test]
  fn invalid_configurations_are_rejected() {
    let with_policy =
      |p: PolicyProto| error(move |c| c.rules = Some(rules(Action::Allow, vec![("p", p.clone())])));
    let with_permission = |rule: Option<Rule>| {
      with_policy(policy(
        vec![with(|p: &mut Permission| p.rule = rule.clone())],
        vec![any_princ()],
      ))
    };
    let with_principal = |id: Option<Identifier>| {
      with_policy(policy(
        vec![any_perm()],
        vec![with(|p: &mut Principal| p.identifier = id.clone())],
      ))
    };
    assert_eq!(
      with_permission(None),
      "RBACValidationError.Rules: embedded message failed validation | caused by \
       RBACValidationError.Policies[p]: embedded message failed validation | caused by \
       PolicyValidationError.Permissions[0]: embedded message failed validation | caused by \
       PermissionValidationError.Rule: value is required"
    );
    assert!(with_permission(Some(Rule::Any(false)))
      .ends_with("PermissionValidationError.Any: value must equal true"));
    assert!(with_permission(Some(Rule::DestinationPort(65536)))
      .contains("DestinationPort: value must be less"));
    let range = |start: i32, end: i32| {
      with_permission(Some(Rule::DestinationPortRange(with(
        |r: &mut Int32Range| {
          r.start = start;
          r.end = end;
        },
      ))))
    };
    assert_eq!(range(-1, 2), "range start -1 is out of bounds");
    assert_eq!(range(1, 65537), "range end 65537 is out of bounds");
    assert_eq!(
      range(2, 2),
      "range start 2 cannot be greater or equal than range end 2"
    );
    assert!(
      with_permission(Some(Rule::AndRules(Default::default()))).ends_with(
        "PermissionValidationError.AndRules: embedded message failed validation | caused by \
         Permission_SetValidationError.Rules: value must contain at least 1 item(s)"
      )
    );
    assert!(with_permission(Some(Rule::DestinationIp(cidr("", 1))))
      .contains("CidrRangeValidationError.AddressPrefix"));
    assert!(
      with_permission(Some(Rule::DestinationIp(cidr("1.2.3.4", 129))))
        .contains("CidrRangeValidationError.PrefixLen")
    );
    assert_eq!(
      with_permission(Some(Rule::DestinationIp(cidr("x", 1)))),
      "malformed IP address: x"
    );
    assert!(with_permission(Some(Rule::UrlPath(Default::default())))
      .contains("PathMatcherValidationError.Rule"));
    assert!(
      with_permission(Some(Rule::SourcedMetadata(Default::default())))
        .contains("SourcedMetadataValidationError.MetadataMatcher")
    );
    assert_eq!(
      with_permission(Some(Rule::Matcher(with(|t: &mut TypedExtensionConfig| {
        t.name = "m".to_string()
      })))),
      "RBAC permission matcher 'm' is not supported"
    );
    assert_eq!(
      with_permission(Some(Rule::UriTemplate(with(
        |t: &mut TypedExtensionConfig| { t.name = "t".to_string() }
      )))),
      "Didn't find a registered implementation for 't' with type URL: ''"
    );
    let template = crate::router::uri_template::tests::matcher_config("/a/{b");
    assert!(with_permission(Some(Rule::UriTemplate(template))).contains("/a/{b is invalid"));
    assert!(
      with_principal(None).ends_with("PrincipalValidationError.Identifier: value is required")
    );
    assert!(with_principal(Some(Identifier::Any(false)))
      .ends_with("PrincipalValidationError.Any: value must equal true"));
    assert!(with_principal(Some(Identifier::OrIds(Default::default())))
      .ends_with("Principal_SetValidationError.Ids: value must contain at least 1 item(s)"));
    assert!(with_principal(Some(Identifier::RemoteIp(cidr("", 1))))
      .contains("PrincipalValidationError.RemoteIp"));
    assert_eq!(
      with_principal(Some(Identifier::Custom(with(
        |t: &mut TypedExtensionConfig| t.name = "c".to_string()
      )))),
      "RBAC principal 'c' is not supported"
    );
    assert!(with_policy(policy(vec![], vec![any_princ()]))
      .ends_with("PolicyValidationError.Permissions: value must contain at least 1 item(s)"));
    assert!(with_policy(policy(vec![any_perm()], vec![]))
      .ends_with("PolicyValidationError.Principals: value must contain at least 1 item(s)"));
    let mut conditioned = policy(vec![any_perm()], vec![any_princ()]);
    conditioned.condition = Some(Default::default());
    assert_eq!(
      with_policy(conditioned),
      "failed to create an expression: expression has no kind"
    );
    assert_eq!(
      with_policy(with_condition("nope(1)")),
      "failed to create an expression: No overload found in reference resolve step for nope"
    );
    assert_eq!(
      with_policy(with_condition("[1].exists(x, x == 1)")),
      "failed to create an expression: Comprehension support is disabled"
    );
    let mut functions = with_condition("true");
    functions.cel_config = Some(with(|c: &mut CelExpressionConfig| {
      c.enable_string_functions = true
    }));
    assert_eq!(
      with_policy(functions),
      "cel_config enable_string_functions is not supported yet"
    );
    let mut checked = policy(vec![any_perm()], vec![any_princ()]);
    checked.checked_condition = Some(Default::default());
    assert_eq!(
      with_policy(checked),
      "RBAC policy checked_condition is not supported"
    );
    assert!(
      error(|c| c.rules = Some(with(|r: &mut RbacRules| r.action = 9)))
        .ends_with("RBACValidationError.Action: value must be one of the defined enum values")
    );
    assert!(
      error(|c| c.shadow_rules = Some(with(|r: &mut RbacRules| r.action = 9)))
        .starts_with("RBACValidationError.ShadowRules: embedded")
    );
    // Of a matcher: its actions, and what the tree may not have.
    let with_matcher = |on_match: OnMatchProto| {
      let m = list(vec![(header_is("x-a", "1"), on_match)], None);
      let shadow = m.clone();
      let e = error(move |c| c.matcher = Some(m));
      assert_eq!(e, error(move |c| c.shadow_matcher = Some(shadow)));
      e
    };
    assert_eq!(
      with_matcher(does("", Action::Allow)),
      "ActionValidationError.Name: value length must be at least 1 characters"
    );
    let mut unknown = with(|a: &mut MatchAction| a.name = "a".to_string());
    unknown.action = 9;
    assert_eq!(
      with_matcher(acts(typed(
        "a",
        MatchAction::type_url(),
        unknown.encode_to_vec()
      ))),
      "RBAC action 'a' has the unknown action 9"
    );
    assert_eq!(
      with_matcher(acts(typed(
        "skip",
        "type.googleapis.com/envoy.extensions.filters.common.matcher.action.v3.SkipFilter"
          .to_string(),
        vec![]
      ))),
      "Didn't find a registered implementation for 'skip' with type URL: \
       'envoy.extensions.filters.common.matcher.action.v3.SkipFilter'"
    );
    assert!(
      with_matcher(acts(typed("a", MatchAction::type_url(), vec![0xff])))
        .starts_with("action 'a': ")
    );
    let mut skipped = does("a", Action::Allow);
    skipped.keep_matching = true;
    assert_eq!(
      with_matcher(skipped),
      "requirement violation while creating RBAC match tree: INVALID_ARGUMENT: keep_matching is \
       not supported in this context"
    );
    assert_eq!(
      error(|c| {
        c.rules = Some(with(|r: &mut RbacRules| {
          r.audit_logging_options = Some(with(
            |a: &mut envoy_types::pb::envoy::config::rbac::v3::rbac::AuditLoggingOptions| {
              a.logger_configs = vec![Default::default()]
            },
          ))
        }))
      }),
      "RBAC audit loggers are not supported"
    );
    let route = with(|r: &mut RbacPerRoute| {
      r.rbac = Some(config(|c| {
        c.rules = Some(with(|r: &mut RbacRules| r.action = 9))
      }))
    });
    assert!(
      unwrapped(new_route_config(&route.encode_to_vec()).err().unwrap()).starts_with(
        "RBACPerRouteValidationError.Rbac: embedded message failed validation | caused by \
         RBACValidationError.Rules"
      )
    );
    assert!(new_factory(
      &FactoryContext::default(),
      &config(|c| c.rules = Some(with(|r: &mut RbacRules| r.action = 9))).encode_to_vec()
    )
    .err()
    .unwrap()
    .starts_with("Proto constraint validation failed (RBACValidationError.Rules: "));
    assert!(new_factory(&FactoryContext::default(), b"\xff").is_err());
    assert!(new_route_config(b"\xff").is_err());
  }
}
