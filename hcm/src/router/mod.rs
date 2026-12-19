//! Envoy's routing (`source/common/router/config_impl.cc`): a `RouteConfiguration` picks a virtual
//! host by the request's authority, then the first of its routes that matches the request. The
//! route's action forwards the request to a cluster, redirects it, or answers it directly.

mod cluster_specifier;
pub mod hash;
mod ignored;
mod index;
pub(crate) use index::{texts as header_texts, HeadersIndex, Text as HeaderText};
pub mod internal_redirect;
pub(crate) mod match_tree;
use match_tree::Data;
use std::borrow::Cow;
pub mod matcher;
pub mod mirror;
pub mod mutation;
pub mod per_filter;
mod retry;
pub mod scoped;
pub(crate) mod uri_template;

use crate::filter_state::FilterState;
use crate::format::{Context, Format, Formatter, StreamInfo};
use crate::headers::HeaderMap;
use cluster_specifier::ClusterPlugin;
use envoy_types::pb::envoy::config::core::v3::{Metadata, RoutingPriority};
use envoy_types::pb::envoy::config::route::v3::redirect_action::{
  PathRewriteSpecifier,
  RedirectResponseCode,
  SchemeRewriteSpecifier,
};
use envoy_types::pb::envoy::config::route::v3::route::Action;
use envoy_types::pb::envoy::config::route::v3::route_action::{
  ClusterNotFoundResponseCode,
  ClusterSpecifier,
  HostRewriteSpecifier,
};
use envoy_types::pb::envoy::config::route::v3::route_match::PathSpecifier;
use envoy_types::pb::envoy::config::route::v3::virtual_host::TlsRequirementType;
use envoy_types::pb::envoy::config::route::v3::weighted_cluster::{
  cluster_weight,
  RandomValueSpecifier,
};
use envoy_types::pb::envoy::config::route::v3::{
  RedirectAction,
  Route as RouteProto,
  RouteAction,
  RouteConfiguration,
  VirtualHost as VirtualHostProto,
};
use envoy_types::pb::envoy::r#type::matcher::v3::RegexMatchAndSubstitute;
use envoy_types::pb::envoy::r#type::v3::fractional_percent::DenominatorType;
use envoy_types::pb::google::protobuf::Struct;
pub use ignored::ignored_fields;
use matcher::{
  cookies,
  full_regex,
  headers_match,
  query_pairs,
  CookieMatcher,
  FilterStateMatcher,
  HeaderMatcher,
  MetadataMatcher,
  QueryParameterMatcher,
};
use mutation::HeaderMutations;
use per_filter::PerFilterConfigs;
pub use per_filter::{NewRouteConfig, RouteConfig};
use prost::Message;
use regex::Regex;
pub use retry::{
  CalloutRetryPolicy,
  ResetReason,
  RetryHostSelection,
  RetryPolicy,
  RetryState,
  RetryStatus,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

/// The route timeout when a route sets none.
const DEFAULT_TIMEOUT_MS: u64 = 15_000;

pub struct RouteTable {
  vhosts: Vec<VirtualHost>,
  exact: HashMap<String, usize>,
  /// `*suffix` domains.
  suffixes: Wildcards,
  /// `prefix*` domains.
  prefixes: Wildcards,
  default: Option<usize>,
  ignore_port: bool,
  ignore_path_parameters: bool,
  /// `vhost_header`, or `:authority`.
  host_header: Vec<u8>,
  request_mutations: HeaderMutations,
  response_mutations: HeaderMutations,
  most_specific_wins: bool,
  /// Some route has a `max_stream_duration`.
  max_stream_durations: bool,
  filter_configs: PerFilterConfigs,
  mirrors: Vec<mirror::MirrorPolicy>,
  /// `internal_only_headers`, lowercased.
  internal_only_headers: Vec<Vec<u8>>,
}

/// The wildcard domains of one kind, by the length of what they have besides the `*`, longest
/// first: `findWildcardVirtualHost` looks a host up once for each length, however many domains
/// there are.
#[derive(Default)]
struct Wildcards(Vec<(usize, Domains)>);

/// Virtual hosts by the text of their domains.
type Domains = HashMap<Box<[u8]>, usize>;

impl Wildcards {
  /// Adds a domain's text for a virtual host, unless the text is there already.
  fn insert(&mut self, text: &str, vhost: usize) -> bool {
    let at = match self.0.binary_search_by(|(len, _)| text.len().cmp(len)) {
      Ok(at) => at,
      Err(at) => {
        self.0.insert(at, (text.len(), HashMap::new()));
        at
      },
    };
    self.0[at].1.insert(text.as_bytes().into(), vhost).is_none()
  }

  /// The virtual host of the longest domain whose text is the `part` of that length of `host`,
  /// which is longer than the text.
  fn find<'a>(&self, host: &'a [u8], part: impl Fn(usize) -> &'a [u8]) -> Option<usize> {
    self
      .0
      .iter()
      .filter(|(len, _)| *len < host.len())
      .find_map(|(len, domains)| domains.get(part(*len)).copied())
  }
}

/// The route table, which RDS updates replace; a stream keeps the table it started with.
pub enum Routes {
  Table(crate::swap::Swap<RouteTable>),
  Scoped(Arc<scoped::Scopes>),
}

/// The route configuration a stream starts with: its route table, and the scopes that pick it
/// again when the route cache is cleared.
#[derive(Clone)]
pub struct Snapshot {
  pub table: Arc<RouteTable>,
  pub scopes: Option<Arc<scoped::Scopes>>,
}

impl From<Arc<RouteTable>> for Snapshot {
  fn from(table: Arc<RouteTable>) -> Self {
    Self {
      table,
      scopes: None,
    }
  }
}

impl Routes {
  pub fn new(table: RouteTable) -> Self {
    Self::Table(crate::swap::Swap::new(table))
  }

  pub fn scoped(scopes: scoped::Scopes) -> Self {
    Self::Scoped(Arc::new(scopes))
  }

  /// The route table of a stream without request headers.
  pub fn snapshot(&self) -> Arc<RouteTable> {
    match self {
      Self::Table(t) => t.get(),
      Self::Scoped(s) => s.none(),
    }
  }

  /// The route configuration of a stream with `headers`.
  pub fn snapshot_for(&self, headers: &HeaderMap) -> Snapshot {
    match self {
      Self::Table(_) => Snapshot {
        table: self.snapshot(),
        scopes: None,
      },
      Self::Scoped(s) => Snapshot {
        table: s.table(headers),
        scopes: Some(s.clone()),
      },
    }
  }

  pub fn replace(&self, table: RouteTable) {
    if let Self::Table(t) = self {
      t.set(table);
    }
  }

  pub fn has_max_stream_durations(&self) -> bool {
    match self {
      Self::Table(_) => self.snapshot().has_max_stream_durations(),
      Self::Scoped(s) => s.has_max_stream_durations(),
    }
  }
}

struct VirtualHost {
  name: String,
  metadata: Metadata,
  routes: Vec<Route>,
  /// `matcher`, whose actions are indexes into `routes`.
  matcher: Option<match_tree::MatchTree>,
  /// The routes by what requests must have to match them, when there are many and no `matcher`.
  index: Option<index::RouteIndex>,
  require_tls: TlsRequirementType,
  /// The virtual host's retry policy's `per_try_timeout`, for routes without a retry policy.
  per_try_timeout_ms: Option<u64>,
  /// The virtual host's retry policy's `per_try_idle_timeout`, likewise.
  per_try_idle_timeout_ms: Option<u64>,
  retry_policy: Option<RetryPolicy>,
  hedge_on_per_try_timeout: Option<bool>,
  attempt_count_in_request: bool,
  attempt_count_in_response: bool,
  timeout_retry_header: bool,
  request_body_buffer_limit: Option<u64>,
  request_mutations: HeaderMutations,
  response_mutations: HeaderMutations,
  filter_configs: PerFilterConfigs,
  mirrors: Vec<mirror::MirrorPolicy>,
  /// `virtual_clusters`: names and the headers that pick them.
  virtual_clusters: Vec<(String, Vec<HeaderMatcher>)>,
  /// Which of them a request's headers leave, when they are many.
  virtual_cluster_index: Option<index::HeadersIndex>,
}

struct Route {
  path: PathMatcher,
  case_sensitive: bool,
  headers: Vec<HeaderMatcher>,
  query_parameters: Vec<QueryParameterMatcher>,
  cookies: Vec<CookieMatcher>,
  /// A fraction of requests: the runtime key that overrides it, and its default as
  /// `numerator / denominator`.
  runtime_fraction: Option<(String, (u64, u64))>,
  grpc: bool,
  /// `tls_context.presented`.
  peer_certificate_presented: Option<bool>,
  action: RouteActionKind,
  request_mutations: HeaderMutations,
  response_mutations: HeaderMutations,
  request_body_buffer_limit: Option<u64>,
  filter_configs: PerFilterConfigs,
  name: Arc<str>,
  /// `stat_prefix`, which names the route's stats; empty for none.
  stat_prefix: String,
  metadata: Arc<Metadata>,
  dynamic_metadata: Vec<MetadataMatcher>,
  filter_state: Vec<FilterStateMatcher>,
  /// `tracing`, whose sampling takes the place of the HCM's.
  tracing: Option<crate::tracing::Sampling>,
  /// The custom tags and operations of `tracing`.
  span_tags: Option<Arc<crate::tracing::SpanTags>>,
  decorator: Option<crate::tracing::Decorator>,
}

/// What routes match of the stream besides its request headers.
#[derive(Clone, Copy)]
pub struct StreamMatch<'a> {
  pub dynamic_metadata: &'a Metadata,
  pub filter_state: Option<&'a FilterState>,
}

impl StreamMatch<'_> {
  /// A stream without dynamic metadata or filter state.
  pub fn none() -> StreamMatch<'static> {
    StreamMatch {
      dynamic_metadata: crate::metadata::empty(),
      filter_state: None,
    }
  }
}

/// What route matches see of the downstream connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectionMatch {
  /// Whether the connection is TLS and the peer presented a certificate.
  pub peer_certificate_presented: bool,
  /// The stream's downstream remote address, which may come from `x-forwarded-for`, for weighted
  /// clusters picked with the hash policy.
  pub remote: Option<SocketAddr>,
}

enum PathMatcher {
  Prefix(String),
  Path(String),
  Regex(matcher::FullRegex),
  SeparatedPrefix(String),
  Template(Box<uri_template::PathTemplate>),
  /// `connect_matcher`: `CONNECT` requests, and `CONNECT-UDP` upgrades.
  Connect,
}

enum RouteActionKind {
  Forward(Box<Forward>),
  Redirect(Box<Redirect>),
  DirectResponse(Box<DirectResponse>),
}

struct DirectResponse {
  status: u32,
  body: Vec<u8>,
  /// `body_format`, with its content type, if any.
  format: Option<(Formatter, Option<Vec<u8>>)>,
}

/// A route's `connect_config`: a `CONNECT`, or a `POST` if allowed, ends at the proxy, which
/// tunnels the rest to the upstream over TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectConfig {
  /// `proxy_protocol_config`: the PROXY protocol header the tunnel starts with.
  pub proxy_protocol: Option<crate::proxy_protocol::Version>,
  pub allow_post: bool,
}

struct Forward {
  clusters: Clusters,
  prefix_rewrite: Option<String>,
  regex_rewrite: Option<(Regex, String)>,
  /// `path_rewrite`: the new path, without the query.
  path_format: Option<Format>,
  path_rewrite: Option<uri_template::PathRewrite>,
  host_rewrite: HostRewrite,
  append_x_forwarded_host: bool,
  timeout_ms: u64,
  /// The route's retry policy's `per_try_timeout`, if the route has a retry policy.
  per_try_timeout_ms: Option<u64>,
  /// The route's retry policy's `per_try_idle_timeout`, likewise.
  per_try_idle_timeout_ms: Option<u64>,
  retry_policy: Option<RetryPolicy>,
  hedge_on_per_try_timeout: Option<bool>,
  /// `idle_timeout`, which takes the place of the stream idle timeout; 0 turns it off.
  idle_timeout_ms: Option<u64>,
  /// `flush_timeout`, which takes the place of the stream flush timeout.
  flush_timeout_ms: Option<u64>,
  /// `max_stream_duration`, which also turns off the route timeout.
  max_stream_duration: Option<MaxStreamDuration>,
  cluster_not_found_status: u32,
  /// `upgrade_configs`: lowercased upgrade types and whether they are enabled.
  upgrades: Vec<(String, bool)>,
  connect: Option<ConnectConfig>,
  internal_redirect: Option<internal_redirect::InternalRedirectPolicy>,
  mirrors: Vec<mirror::MirrorPolicy>,
  hash_policy: Option<hash::HashPolicy>,
  /// The `envoy.lb` metadata of `metadata_match`, serialized.
  metadata_match: Option<Vec<u8>>,
  /// `priority: HIGH`.
  high_priority: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct MaxStreamDuration {
  max_ms: Option<u64>,
  header_max_ms: Option<u64>,
  header_offset_ms: Option<u64>,
}

/// The route configuration's cluster specifier plugins, by name.
type Plugins = HashMap<String, ClusterPlugin>;

enum Clusters {
  Name(Arc<str>),
  Header(Vec<u8>),
  /// A cluster specifier plugin, which may name no cluster.
  Plugin(ClusterPlugin),
  Weighted {
    clusters: Vec<WeightedCluster>,
    header: Option<Vec<u8>>,
    use_hash_policy: bool,
  },
}

struct WeightedCluster {
  name: Arc<str>,
  /// The request header that names the cluster in place of `name`; only its first value counts.
  header: Option<Vec<u8>>,
  weight: u64,
  /// The runtime key that overrides `weight`: `runtime_key_prefix.<name>`.
  runtime_key: Option<String>,
  host_rewrite: Option<String>,
  request_mutations: HeaderMutations,
  response_mutations: HeaderMutations,
  filter_configs: PerFilterConfigs,
  /// The route's `envoy.lb` metadata of `metadata_match` with this cluster's merged over it,
  /// serialized.
  metadata_match: Option<Vec<u8>>,
}

/// The `envoy.lb` metadata of a `metadata_match`.
fn lb_metadata(m: &Option<Metadata>) -> Option<&Struct> {
  m.as_ref()?.filter_metadata.get("envoy.lb")
}

enum HostRewrite {
  None,
  /// `auto_host_rewrite`: the hostname of the upstream host, once the connection is ready.
  Auto,
  Literal(String),
  Header(Vec<u8>),
  PathRegex(Regex, String),
  Format(Format),
}

/// `Http::Utility::RedirectConfig`.
#[derive(Clone, Default)]
struct Redirect {
  scheme: Option<String>,
  host: Option<String>,
  /// `:port`.
  port: Option<String>,
  path: Option<String>,
  path_has_query: bool,
  prefix_rewrite: Option<String>,
  regex_rewrite: Option<(Regex, String)>,
  /// `path_rewrite`, which formats the redirect's path.
  path_format: Option<Format>,
  strip_query: bool,
  status: u32,
}

/// The router filter's settings, `envoy.extensions.filters.http.router.v3.Router`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterSettings {
  pub suppress_envoy_headers: bool,
  pub respect_expected_rq_timeout: bool,
  /// `dynamic_stats` is false: the router charges no response codes or times.
  pub dynamic_stats_disabled: bool,
  pub suppress_grpc_request_failure_code_stats: bool,
  /// `strict_check_headers`, in the order the router checks them.
  pub strict_check_headers: Vec<StrictHeader>,
  /// `flush_upstream_log_on_upstream_stream`.
  pub upstream_log_on_stream: bool,
  /// `upstream_log_flush_interval`, or 0.
  pub upstream_log_flush_interval_ms: u64,
  /// `reject_connect_request_early_data`: a `CONNECT` request's data before the response is
  /// answered `400`.
  pub reject_connect_request_early_data: bool,
}

/// The headers `strict_check_headers` can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrictHeader {
  UpstreamRqTimeoutMs,
  UpstreamRqPerTryTimeoutMs,
  MaxRetries,
  RetryOn,
  RetryGrpcOn,
}

impl StrictHeader {
  pub fn parse(name: &str) -> Option<Self> {
    Some(match name {
      "x-envoy-upstream-rq-timeout-ms" => Self::UpstreamRqTimeoutMs,
      "x-envoy-upstream-rq-per-try-timeout-ms" => Self::UpstreamRqPerTryTimeoutMs,
      "x-envoy-max-retries" => Self::MaxRetries,
      "x-envoy-retry-on" => Self::RetryOn,
      "x-envoy-retry-grpc-on" => Self::RetryGrpcOn,
      _ => return None,
    })
  }

  fn name(self) -> &'static [u8] {
    match self {
      Self::UpstreamRqTimeoutMs => b"x-envoy-upstream-rq-timeout-ms",
      Self::UpstreamRqPerTryTimeoutMs => b"x-envoy-upstream-rq-per-try-timeout-ms",
      Self::MaxRetries => b"x-envoy-max-retries",
      Self::RetryOn => b"x-envoy-retry-on",
      Self::RetryGrpcOn => b"x-envoy-retry-grpc-on",
    }
  }

  fn is_valid(self, v: &[u8]) -> bool {
    const RETRY_ON: &[&[u8]] = &[
      b"5xx",
      b"gateway-error",
      b"connect-failure",
      b"envoy-ratelimited",
      b"retriable-4xx",
      b"refused-stream",
      b"retriable-status-codes",
      b"retriable-headers",
      b"reset",
      b"reset-before-request",
      b"http3-post-connect-failure",
    ];
    const RETRY_GRPC_ON: &[&[u8]] = &[
      b"cancelled",
      b"deadline-exceeded",
      b"resource-exhausted",
      b"unavailable",
      b"internal",
    ];
    let tokens_in = |allowed: &[&[u8]]| {
      v.split(|b| *b == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|t| !t.is_empty())
        .all(|t| allowed.contains(&t))
    };
    match self {
      Self::UpstreamRqTimeoutMs | Self::UpstreamRqPerTryTimeoutMs | Self::MaxRetries => {
        simple_atoi_u64(v).is_some()
      },
      Self::RetryOn => tokens_in(RETRY_ON),
      Self::RetryGrpcOn => tokens_in(RETRY_GRPC_ON),
    }
  }
}

/// The router's `checkStrictHeaders`: a 400 naming the first configured header with an invalid
/// value.
fn check_strict_headers(h: &HeaderMap, settings: &RouterSettings) -> Option<Decision> {
  settings.strict_check_headers.iter().find_map(|header| {
    let name = header.name();
    let value = h.get(name)?;
    if header.is_valid(value) {
      return None;
    }
    let name = String::from_utf8_lossy(name);
    Some(Decision::Reply {
      status: 400,
      body: format!(
        "invalid header '{name}' with value '{}'",
        String::from_utf8_lossy(value)
      )
      .into_bytes(),
      headers: Vec::new(),
      details: STRICT_CHECK_DETAILS[*header as usize],
    })
  })
}

const STRICT_CHECK_DETAILS: [&str; 5] = [
  "request_headers_failed_strict_check{x-envoy-upstream-rq-timeout-ms}",
  "request_headers_failed_strict_check{x-envoy-upstream-rq-per-try-timeout-ms}",
  "request_headers_failed_strict_check{x-envoy-max-retries}",
  "request_headers_failed_strict_check{x-envoy-retry-on}",
  "request_headers_failed_strict_check{x-envoy-retry-grpc-on}",
];

/// `absl::SimpleAtoi` into a `uint64_t`: surrounding whitespace and a `+` are allowed.
pub(crate) fn simple_atoi_u64(v: &[u8]) -> Option<u64> {
  let v = std::str::from_utf8(v).ok()?.trim_ascii();
  let v = v.strip_prefix('+').unwrap_or(v);
  if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  v.parse::<u64>().ok()
}

impl Forward {
  /// The value weighted clusters are picked with: the header's, if it has a single value that is
  /// a number, else the hash policy's, if the clusters use it and it gives one without generating
  /// a cookie, else `random`.
  fn weighted_value(
    &self,
    headers: &HeaderMap,
    random: u64,
    connection: ConnectionMatch,
    filter_state: Option<&FilterState>,
  ) -> u64 {
    let Clusters::Weighted {
      header,
      use_hash_policy,
      ..
    } = &self.clusters
    else {
      return random;
    };
    let from_header = header
      .as_ref()
      .map(|h| headers.get_all(h))
      .filter(|values| values.len() == 1)
      .and_then(|values| simple_atoi_u64(values[0]));
    let from_hash = || {
      let policy = self.hash_policy.as_ref().filter(|_| *use_hash_policy)?;
      let input = hash::HashInput {
        remote: connection.remote,
        connection: None,
        filter_state,
      };
      policy.generate(headers, &input).key
    };
    from_header.or_else(from_hash).unwrap_or(random)
  }
}

/// `pickClusterIndex`: the candidate whose share of their total weight `value` falls in. A total
/// of 0 or over `u32::MAX`, which only runtime weights give, picks none.
fn pick_weighted(
  clusters: &[WeightedCluster],
  candidates: impl Iterator<Item = usize>,
  value: u64,
) -> Option<usize> {
  let weights: Vec<(usize, u64)> = candidates.map(|i| (i, clusters[i].weight())).collect();
  let total = weights
    .iter()
    .try_fold(0u64, |t, (_, w)| t.checked_add(*w))
    .filter(|t| (1 ..= u64::from(u32::MAX)).contains(t))?;
  let value = value % total;
  let mut end = 0;
  weights.into_iter().find_map(|(i, w)| {
    end += w;
    (value < end).then_some(i)
  })
}

impl WeightedCluster {
  fn weight(&self) -> u64 {
    match &self.runtime_key {
      Some(key) => crate::runtime::integer(key, self.weight),
      None => self.weight,
    }
  }

  fn cluster_name(&self, headers: &HeaderMap) -> Arc<str> {
    match &self.header {
      Some(h) => String::from_utf8_lossy(headers.get(h).unwrap_or_default()).into(),
      None => self.name.clone(),
    }
  }
}

/// The route a request takes: indices into the table, with the cluster it picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
  vhost: usize,
  /// `None` for the virtual host's TLS redirect, Envoy's `SslRedirectRoute`.
  route: Option<usize>,
  weighted: Option<usize>,
  cluster: Option<Arc<str>>,
}

impl Selected {
  /// The cluster the request is forwarded to, if the route forwards it.
  pub fn cluster(&self) -> Option<&str> {
    self.cluster.as_deref()
  }

  /// [`Selected::cluster`], shared.
  pub fn shared_cluster(&self) -> Option<Arc<str>> {
    self.cluster.clone()
  }
}

/// The router's timers for a forwarded request, `TimeoutData` and `timeout_response_code_`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timeouts {
  /// The route timeout in milliseconds, from the end of the request to the end of the response;
  /// 0 for none.
  pub global_ms: u64,
  /// The per-try timeout in milliseconds, from when the request is complete and has an upstream
  /// connection; 0 for none.
  pub per_try_ms: u64,
  /// The per-try idle timeout in milliseconds, which each read from the upstream restarts; 0 for
  /// none.
  pub per_try_idle_ms: u64,
  /// A per-try timeout does not end the try, since the router would hedge.
  pub hedge_on_per_try_timeout: bool,
  /// A timeout replies 204 instead of 504, for `x-envoy-upstream-rq-timeout-alt-response`.
  pub alt_response: bool,
  /// How long each try's upstream stream may last, from `x-envoy-upstream-stream-duration-ms`,
  /// once it has a connection; 0 for no limit.
  pub upstream_stream_duration_ms: Option<u64>,
}

/// A retry of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
  /// The attempt count, 2 for the first retry.
  pub count: u32,
  /// The retry follows a per-try timeout.
  pub timeout_retry: bool,
  /// The time since the request was complete.
  pub elapsed_ms: u64,
}

/// What the HCM's `refreshDurationTimeout` does with the stream's max duration timer once the
/// stream has a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDuration {
  /// The route does not forward; the timer stays as it is.
  Keep,
  Disable,
  /// Arm the timer for this long from the start of the stream.
  Arm(u64),
}

/// What the router does with a request.
#[derive(Debug, Clone)]
pub enum Decision {
  /// Send the request, as the route changed it, to the cluster.
  Forward {
    cluster: Arc<str>,
    timeouts: Timeouts,
    /// The request's retries, if it may be retried.
    retry: Option<RetryState>,
    /// The route's request body buffer limit, which `calculateEffectiveBufferLimit` prefers to
    /// the stream's for the body the router keeps for retries.
    buffer_limit: Option<u64>,
    stat_names: Arc<StatNames>,
  },
  /// Reply locally, as the router's `sendLocalReply` does.
  Reply {
    status: u32,
    body: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    details: &'static str,
  },
}

/// The names that the router's stats of a forwarded request go under.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatNames {
  pub virtual_host: String,
  /// The virtual cluster's name, `other` for a request that matches none of the virtual host's
  /// virtual clusters, or empty if it has none.
  pub virtual_cluster: String,
  /// The route's `stat_prefix`, or empty.
  pub route: String,
  /// `x-envoy-upstream-alt-stat-name`, which the router also charges the cluster's stats under.
  pub alt: Option<String>,
  /// The request is internal, `x-envoy-internal: true`.
  pub internal: bool,
  /// `exclude_http_code_stats_`: the request is gRPC and
  /// `suppress_grpc_request_failure_code_stats` is set.
  pub exclude_code_stats: bool,
}

impl StatNames {
  /// The names in an `Arc`, which for the names of a request with none is the worker's one.
  pub fn shared(self) -> Arc<StatNames> {
    thread_local! {
      static NONE: Arc<StatNames> = Arc::default();
    }
    if self == StatNames::default() {
      NONE.with(Arc::clone)
    } else {
      Arc::new(self)
    }
  }
}

pub const IS_TIMEOUT_RETRY: &[u8] = b"x-envoy-is-timeout-retry";

impl RouteTable {
  /// A table whose `typed_per_filter_config` values are created by the filters HCM v2 runs.
  pub fn new(rc: &RouteConfiguration) -> Result<Self, String> {
    Self::with_filter_configs(rc, &crate::filters::new_route_config)
  }

  pub fn with_filter_configs(
    rc: &RouteConfiguration,
    new_config: NewRouteConfig,
  ) -> Result<Self, String> {
    if rc.vhds.is_some() {
      return Err("vhds is not supported".to_string());
    }
    let mut plugins = Plugins::new();
    for p in &rc.cluster_specifier_plugins {
      let name = p.extension.as_ref().map_or("", |e| e.name.as_str());
      let plugin = ClusterPlugin::new(p)?;
      plugins.entry(name.to_string()).or_insert(plugin);
    }
    let mut table = Self {
      vhosts: Vec::new(),
      exact: HashMap::new(),
      suffixes: Wildcards::default(),
      prefixes: Wildcards::default(),
      default: None,
      ignore_port: rc.ignore_port_in_host_matching,
      host_header: if rc.vhost_header.is_empty() {
        b":authority".to_vec()
      } else {
        rc.vhost_header.to_ascii_lowercase().into_bytes()
      },
      ignore_path_parameters: rc.ignore_path_parameters_in_path_matching,
      request_mutations: HeaderMutations::new(
        &rc.request_headers_to_add,
        &rc.request_headers_to_remove,
      )?,
      response_mutations: HeaderMutations::new(
        &rc.response_headers_to_add,
        &rc.response_headers_to_remove,
      )?,
      most_specific_wins: rc.most_specific_header_mutations_wins,
      max_stream_durations: false,
      filter_configs: PerFilterConfigs::new(&rc.typed_per_filter_config, new_config)?,
      mirrors: mirrors(&rc.request_mirror_policies)?,
      internal_only_headers: rc
        .internal_only_headers
        .iter()
        .map(|h| h.to_ascii_lowercase().into_bytes())
        .collect(),
    };
    let max_body = rc
      .max_direct_response_body_size_bytes
      .as_ref()
      .map_or(4096, |v| u64::from(v.value));
    for vh in &rc.virtual_hosts {
      let index = table.vhosts.len();
      table.vhosts.push(
        VirtualHost::new(
          vh,
          new_config,
          max_body,
          &plugins,
          table.ignore_path_parameters,
        )
        .map_err(|e| format!("virtual host '{}': {e}", vh.name))?,
      );
      for domain in &vh.domains {
        table.add_domain(&domain.to_ascii_lowercase(), index, &vh.name)?;
      }
    }
    table.max_stream_durations =
      table.vhosts.iter().flat_map(|v| &v.routes).any(
        |r| matches!(&r.action, RouteActionKind::Forward(f) if f.max_stream_duration.is_some()),
      );
    Ok(table)
  }

  fn add_domain(&mut self, domain: &str, index: usize, name: &str) -> Result<(), String> {
    let duplicate = || {
      Err(format!(
        "Only unique values for domains are permitted. Duplicate entry of domain {domain} in \
         route {name}"
      ))
    };
    if domain == "*" {
      if self.default.is_some() {
        return Err(format!(
          "Only a single wildcard domain is permitted in route {name}"
        ));
      }
      self.default = Some(index);
    } else if let Some(suffix) = domain.strip_prefix('*') {
      if !self.suffixes.insert(suffix, index) {
        return duplicate();
      }
    } else if let Some(prefix) = domain.strip_suffix('*') {
      if !self.prefixes.insert(prefix, index) {
        return duplicate();
      }
    } else if self.exact.insert(domain.to_string(), index).is_some() {
      return duplicate();
    }
    Ok(())
  }

  fn virtual_host(&self, headers: &HeaderMap) -> Option<usize> {
    if self.exact.is_empty() && self.suffixes.0.is_empty() && self.prefixes.0.is_empty() {
      return self.default;
    }
    let raw = headers.get(&self.host_header)?;
    let lowered;
    let mut host = match std::str::from_utf8(raw) {
      Ok(host) if !host.bytes().any(|b| b.is_ascii_uppercase()) => host,
      _ => {
        lowered = String::from_utf8_lossy(raw).to_ascii_lowercase();
        lowered.as_str()
      },
    };
    if self.ignore_port {
      if let Some(i) = port_start(host) {
        host = &host[.. i];
      }
    }
    if let Some(&i) = self.exact.get(host) {
      return Some(i);
    }
    let host = host.as_bytes();
    self
      .suffixes
      .find(host, |len| &host[host.len() - len ..])
      .or_else(|| self.prefixes.find(host, |len| &host[.. len]))
      .or(self.default)
  }

  /// The route of a request with these headers. `random` picks among weighted clusters and
  /// samples runtime fractions, as Envoy's stream ID does.
  pub fn route(&self, headers: &HeaderMap, random: u64) -> Option<Selected> {
    self.route_on(
      headers,
      random,
      ConnectionMatch::default(),
      StreamMatch::none(),
    )
  }

  /// `route`, for a request on a connection with these properties, and of a stream with this
  /// dynamic metadata and filter state.
  pub fn route_on(
    &self,
    headers: &HeaderMap,
    random: u64,
    connection: ConnectionMatch,
    stream: StreamMatch,
  ) -> Option<Selected> {
    self.pick(headers, random, connection, stream).1
  }

  /// `route_on`, with the virtual host the request is for, which Envoy keeps even when none of
  /// its routes match.
  pub fn pick(
    &self,
    headers: &HeaderMap,
    random: u64,
    connection: ConnectionMatch,
    stream: StreamMatch,
  ) -> (Option<usize>, Option<Selected>) {
    let Some(vhost) = self.virtual_host(headers) else {
      return (None, None);
    };
    (
      Some(vhost),
      self.route_in(vhost, headers, random, connection, stream),
    )
  }

  fn route_in(
    &self,
    vhost: usize,
    headers: &HeaderMap,
    random: u64,
    connection: ConnectionMatch,
    stream: StreamMatch,
  ) -> Option<Selected> {
    let vh = &self.vhosts[vhost];
    if headers
      .get(b"x-forwarded-proto")
      .is_none_or(|p| p.is_empty())
    {
      return None;
    }
    if vh.requires_tls_redirect(headers) {
      return Some(Selected {
        vhost,
        route: None,
        weighted: None,
        cluster: None,
      });
    }
    let full = headers.get(b":path").map(String::from_utf8_lossy);
    let stripped = full.as_deref().map(strip_query);
    let params_removed = match stripped {
      Some(p) if self.ignore_path_parameters => Some(remove_path_parameters(p)),
      _ => None,
    };
    let (folded, query, cookies) = Default::default();
    let request_path = RequestPath {
      full: full.as_deref(),
      stripped,
      path: params_removed.as_deref().or(stripped),
      folded: &folded,
      query: &query,
      cookies: &cookies,
    };
    let matches =
      |i: &usize| vh.routes[*i].matches(headers, &request_path, random, connection, stream);
    let matches = |i: &usize| {
      matches(i)
        && !matches!(
          &vh.routes[*i].action,
          RouteActionKind::Forward(f) if matches!(f.clusters, Clusters::Plugin(ClusterPlugin::Null))
        )
    };
    let route = match (&vh.matcher, &vh.index) {
      (Some(m), _) => m
        .actions(Data {
          headers,
          filter_state: stream.filter_state,
          network: None,
          response: None,
          request_missing: false,
          request_trailers: None,
          response_trailers: None,
          stream: None,
        })?
        .iter()
        .copied()
        .find(matches)?,
      (None, Some(index)) => index.find(headers, &request_path, matches)?,
      (None, None) => (0 .. vh.routes.len()).find(matches)?,
    };
    let (weighted, cluster) = match &vh.routes[route].action {
      RouteActionKind::Forward(f) => match &f.clusters {
        Clusters::Name(c) => (None, Some(c.clone())),
        Clusters::Header(h) => (
          None,
          Some(String::from_utf8_lossy(headers.get(h).unwrap_or_default()).into()),
        ),
        Clusters::Plugin(p) => (None, plugin_cluster(p, headers, stream.filter_state)),
        Clusters::Weighted { clusters, .. } => {
          let value = f.weighted_value(headers, random, connection, stream.filter_state);
          let i = pick_weighted(clusters, 0 .. clusters.len(), value)?;
          (Some(i), Some(clusters[i].cluster_name(headers)))
        },
      },
      _ => (None, None),
    };
    Some(Selected {
      vhost,
      route: Some(route),
      weighted,
      cluster,
    })
  }

  /// `refreshRouteCluster`: picks the cluster of a retry again, from the request's headers. A
  /// weighted cluster is picked among those that `tried` does not have, which gets the one picked
  /// before, until it has them all and starts over.
  pub fn refresh_cluster(
    &self,
    s: &mut Selected,
    headers: &HeaderMap,
    random: u64,
    connection: ConnectionMatch,
    filter_state: Option<&FilterState>,
    tried: &mut Vec<usize>,
  ) {
    let Some((_, f)) = self.forward(s) else {
      return;
    };
    match &f.clusters {
      Clusters::Name(_) => {},
      Clusters::Header(h) => {
        s.cluster = Some(String::from_utf8_lossy(headers.get(h).unwrap_or_default()).into())
      },
      Clusters::Plugin(p) => s.cluster = plugin_cluster(p, headers, filter_state),
      Clusters::Weighted { clusters, .. } => {
        let Some(current) = s.weighted else {
          return;
        };
        if !tried.contains(&current) {
          tried.push(current);
        }
        if tried.len() == clusters.len() {
          tried.clear();
        }
        let value = f.weighted_value(headers, random, connection, filter_state);
        let candidates = (0 .. clusters.len()).filter(|i| !tried.contains(i));
        if let Some(i) = pick_weighted(clusters, candidates, value) {
          s.weighted = Some(i);
          s.cluster = Some(clusters[i].cluster_name(headers));
        }
      },
    }
  }

  fn forward(&self, s: &Selected) -> Option<(&Route, &Forward)> {
    let route = &self.vhosts[s.vhost].routes[s.route?];
    match &route.action {
      RouteActionKind::Forward(f) => Some((route, f)),
      _ => None,
    }
  }

  /// The `typed_per_filter_config` of a route's levels, most specific first: its weighted
  /// cluster, the route, its virtual host and the route configuration. The TLS redirect has none.
  fn filter_config_levels(&self, s: &Selected) -> [Option<&PerFilterConfigs>; 4] {
    let Some(r) = s.route else {
      return [None; 4];
    };
    let vh = &self.vhosts[s.vhost];
    let route = &vh.routes[r];
    let weighted = match (&route.action, s.weighted) {
      (RouteActionKind::Forward(f), Some(i)) => match &f.clusters {
        Clusters::Weighted { clusters, .. } => clusters.get(i).map(|c| &c.filter_configs),
        _ => None,
      },
      _ => None,
    };
    [
      weighted,
      Some(&route.filter_configs),
      Some(&vh.filter_configs),
      Some(&self.filter_configs),
    ]
  }

  /// `mostSpecificPerFilterConfig`: the filter's configuration from the most specific level that
  /// has one.
  pub fn filter_config(&self, s: &Selected, name: &str) -> Option<&RouteConfig> {
    self
      .filter_config_levels(s)
      .into_iter()
      .flatten()
      .find_map(|c| c.get(name))
  }

  /// `perFilterConfigs`: the filter's configurations from every level that has one, least
  /// specific first.
  pub fn filter_configs(&self, s: &Selected, name: &str) -> Vec<&RouteConfig> {
    let mut configs: Vec<_> = self
      .filter_config_levels(s)
      .into_iter()
      .flatten()
      .filter_map(|c| c.get(name))
      .collect();
    configs.reverse();
    configs
  }

  /// `filterDisabled`: whether the most specific level that names the filter disables it.
  pub fn filter_disabled(&self, s: &Selected, name: &str) -> Option<bool> {
    self
      .filter_config_levels(s)
      .into_iter()
      .flatten()
      .find_map(|c| c.disabled(name))
  }

  /// `requestBodyBufferLimit`: the request body buffer limit the route that forwards sets, if any.
  pub fn request_body_buffer_limit(&self, s: &Selected) -> Option<u64> {
    let (route, _) = self.forward(s)?;
    let vh = &self.vhosts[s.vhost];
    route
      .request_body_buffer_limit
      .or(vh.request_body_buffer_limit)
  }

  /// The route's `tracing` sampling and `decorator`; the TLS redirect has neither.
  pub fn tracing(
    &self,
    s: &Selected,
  ) -> (
    Option<&crate::tracing::Sampling>,
    Option<&crate::tracing::Decorator>,
  ) {
    match s.route.map(|r| &self.vhosts[s.vhost].routes[r]) {
      Some(route) => (route.tracing.as_ref(), route.decorator.as_ref()),
      None => (None, None),
    }
  }

  /// The custom tags and operations of the route's `tracing`, if it has one.
  pub fn span_tags(&self, s: &Selected) -> Option<&Arc<crate::tracing::SpanTags>> {
    self.vhosts[s.vhost].routes[s.route?].span_tags.as_ref()
  }

  /// The route's `idle_timeout`, which takes the place of the stream idle timeout.
  pub fn stream_idle_timeout(&self, s: &Selected) -> Option<u64> {
    self.forward(s).and_then(|(_, f)| f.idle_timeout_ms)
  }

  /// The route's `flush_timeout`, if it forwards and has one.
  pub fn flush_timeout(&self, s: &Selected) -> Option<u64> {
    self.forward(s).and_then(|(_, f)| f.flush_timeout_ms)
  }

  /// The headers that only internal requests may carry.
  pub fn internal_only_headers(&self) -> &[Vec<u8>] {
    &self.internal_only_headers
  }

  /// Whether any route has a `max_stream_duration`.
  pub fn has_max_stream_durations(&self) -> bool {
    self.max_stream_durations
  }

  /// The HCM's `refreshDurationTimeout`: the stream's max duration under the route, from the
  /// route's `max_stream_duration` and `grpc-timeout`, or else `hcm_max_ms`. The route may also
  /// set or remove the request's `grpc-timeout`; `timer_exists` says whether the stream has a max
  /// duration timer yet.
  pub fn stream_duration(
    &self,
    s: &Selected,
    h: &mut HeaderMap,
    hcm_max_ms: u64,
    timer_exists: bool,
  ) -> StreamDuration {
    let Some((_, f)) = self.forward(s) else {
      return StreamDuration::Keep;
    };
    let msd = f.max_stream_duration.unwrap_or_default();
    let new_timeouts = f.max_stream_duration.is_some();
    let timeout = match (grpc_timeout_ms(h), msd.header_max_ms) {
      (Some(mut timeout), Some(max)) => {
        if timeout > max && max != 0 {
          timeout = max;
        }
        if let Some(offset) = msd.header_offset_ms.filter(|_| timeout != 0) {
          timeout = timeout.saturating_sub(offset);
        }
        Some(timeout)
      },
      _ => match msd.max_ms {
        Some(0) => None,
        Some(ms) => Some(ms),
        None => (hcm_max_ms != 0).then_some(hcm_max_ms),
      },
    };
    let Some(timeout) = timeout else {
      if timer_exists && new_timeouts && is_grpc_request(h) {
        h.remove(b"grpc-timeout");
      }
      return StreamDuration::Disable;
    };
    if new_timeouts && is_grpc_request(h) {
      h.set_in_place(b"grpc-timeout", grpc_timeout_value(timeout).as_bytes());
    }
    StreamDuration::Arm(timeout)
  }

  /// Whether the route forwards requests, Envoy's `Route::routeEntry`. Only such a route changes
  /// the headers of the stream's other local replies.
  pub fn is_route_entry(&self, s: &Selected) -> bool {
    self.forward(s).is_some()
  }

  /// Whether the router's responses, from upstream or its own, carry `x-envoy-attempt-count`.
  pub fn attempt_count_in_response(&self, s: &Selected) -> bool {
    self.is_route_entry(s) && self.vhosts[s.vhost].attempt_count_in_response
  }

  /// Whether the route enables or disables the upgrade `upgrade_type`, if it says.
  pub fn upgrade_enabled(&self, s: &Selected, upgrade_type: &[u8]) -> Option<bool> {
    self
      .forward(s)?
      .1
      .upgrades
      .iter()
      .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(upgrade_type))
      .map(|(_, enabled)| *enabled)
  }

  /// The route's `connect_config`, if any.
  pub fn connect_config(&self, s: &Selected) -> Option<ConnectConfig> {
    self.forward(s)?.1.connect
  }

  /// The route's internal redirect policy, if it handles redirects.
  pub fn internal_redirect_policy(
    &self,
    s: &Selected,
  ) -> Option<&internal_redirect::InternalRedirectPolicy> {
    self.forward(s)?.1.internal_redirect.as_ref()
  }

  /// `auto_host_rewrite`, when the upstream connection to a host with `hostname` is ready: the
  /// request goes to the hostname instead. Returns whether the headers changed.
  pub fn auto_host_rewrite(
    &self,
    s: &Selected,
    h: &mut HeaderMap,
    hostname: &str,
    settings: &RouterSettings,
  ) -> bool {
    let Some((_, f)) = self.forward(s) else {
      return false;
    };
    if !matches!(f.host_rewrite, HostRewrite::Auto) || hostname.is_empty() {
      return false;
    }
    update_authority(
      h,
      hostname.as_bytes(),
      f.append_x_forwarded_host,
      !settings.suppress_envoy_headers,
    );
    true
  }

  /// The hash key of the request for the load balancer, the router's `computeHashKey`.
  pub fn hash(&self, s: &Selected, headers: &HeaderMap, input: &hash::HashInput) -> hash::Hash {
    self
      .forward(s)
      .and_then(|(_, f)| f.hash_policy.as_ref())
      .map(|p| p.generate(headers, input))
      .unwrap_or_default()
  }

  /// The serialized `envoy.lb` metadata the load balancer matches hosts with: the weighted
  /// cluster's, else the route's.
  pub fn metadata_match(&self, s: &Selected) -> Option<&[u8]> {
    let (_, f) = self.forward(s)?;
    match (&f.clusters, s.weighted) {
      (Clusters::Weighted { clusters, .. }, Some(i)) => clusters.get(i)?.metadata_match.as_deref(),
      _ => f.metadata_match.as_deref(),
    }
  }

  /// Whether the route uses the high priority connection pools.
  pub fn high_priority(&self, s: &Selected) -> bool {
    self.forward(s).is_some_and(|(_, f)| f.high_priority)
  }

  /// The request mirror policies of the route, else of its virtual host, else of the table.
  pub fn mirror_policies(&self, s: &Selected) -> &[mirror::MirrorPolicy] {
    let Some((_, f)) = self.forward(s) else {
      return &[];
    };
    [&f.mirrors, &self.vhosts[s.vhost].mirrors, &self.mirrors]
      .into_iter()
      .find(|m| !m.is_empty())
      .map_or(&[], |m| m.as_slice())
  }

  /// The name of the virtual host `pick` gives.
  pub fn virtual_host_name(&self, vhost: usize) -> &str {
    &self.vhosts[vhost].name
  }

  /// `info` with the route's virtual host, name and cluster, as the HCM sets them when it picks
  /// the route.
  pub fn route_info<'a>(&'a self, s: &'a Selected, info: &StreamInfo<'a>) -> StreamInfo<'a> {
    let mut info = *info;
    self.add_route_info(s, &mut info);
    info
  }

  /// Gives `info` the virtual host, the route and the cluster that `s` picked.
  pub fn add_route_info<'a>(&'a self, s: &'a Selected, info: &mut StreamInfo<'a>) {
    info.virtual_host_name = Some(&self.vhosts[s.vhost].name);
    info.virtual_host_metadata = Some(&self.vhosts[s.vhost].metadata);
    info.route_name = Some(self.route_name(s));
    info.route_metadata = Some(self.route_metadata(s));
    info.cluster = s.cluster.as_deref();
  }

  /// The `metadata` of a virtual host.
  pub fn virtual_host_metadata(&self, vhost: usize) -> &Metadata {
    &self.vhosts[vhost].metadata
  }

  /// [`RouteTable::route_metadata`], shared; none for the virtual host's TLS redirect.
  pub fn shared_route_metadata(&self, s: &Selected) -> Option<Arc<Metadata>> {
    s.route
      .map(|r| self.vhosts[s.vhost].routes[r].metadata.clone())
  }

  /// The route's `metadata`; none for the virtual host's TLS redirect, as Envoy's
  /// `SslRedirectRoute` has.
  pub fn route_metadata(&self, s: &Selected) -> &Metadata {
    match s.route {
      Some(r) => &self.vhosts[s.vhost].routes[r].metadata,
      None => crate::metadata::empty(),
    }
  }

  /// `ignore_path_parameters_in_path_matching` of the route configuration.
  pub fn ignores_path_parameters(&self) -> bool {
    self.ignore_path_parameters
  }

  /// The route's `name`; empty for the virtual host's TLS redirect.
  pub fn route_name(&self, s: &Selected) -> &str {
    s.route.map_or("", |r| &self.vhosts[s.vhost].routes[r].name)
  }

  /// [`RouteTable::route_name`], shared.
  pub fn shared_route_name(&self, s: &Selected) -> Arc<str> {
    s.route.map_or_else(
      || "".into(),
      |r| self.vhosts[s.vhost].routes[r].name.clone(),
    )
  }

  /// The reply status when the route's cluster does not exist.
  pub fn cluster_not_found_status(&self, s: &Selected) -> u32 {
    self
      .forward(s)
      .map_or(503, |(_, f)| f.cluster_not_found_status)
  }

  /// What the router does with the request, as the router filter's `decodeHeaders` does. For a
  /// forwarded request, also changes its headers as the route says. Sets `virtual_cluster` once
  /// the route's cluster exists, as `decodeHeaders` sets the stream's virtual cluster name.
  pub fn decide<'a>(
    &'a self,
    selected: Option<&'a Selected>,
    headers: &mut HeaderMap,
    settings: &RouterSettings,
    mut info: StreamInfo<'a>,
    virtual_cluster: &mut Option<String>,
  ) -> Decision {
    let Some(s) = selected else {
      return Decision::Reply {
        status: 404,
        body: Vec::new(),
        headers: Vec::new(),
        details: "route_not_found",
      };
    };
    let vh = &self.vhosts[s.vhost];
    let Some(route_index) = s.route else {
      let mut location = b"https://".to_vec();
      location.extend_from_slice(headers.get(b":authority").unwrap_or_default());
      location.extend_from_slice(headers.get(b":path").unwrap_or_default());
      return Decision::Reply {
        status: 301,
        body: Vec::new(),
        headers: vec![(b"location".to_vec(), location)],
        details: "direct_response",
      };
    };
    let route = &vh.routes[route_index];
    let (status, body, redirect) = match &route.action {
      RouteActionKind::Forward(f) => {
        let cluster = s.cluster.clone().unwrap_or_default();
        if !crate::downstream::cluster_exists(&cluster) {
          return Decision::Reply {
            status: f.cluster_not_found_status,
            body: Vec::new(),
            headers: Vec::new(),
            details: "cluster_not_found",
          };
        }
        *virtual_cluster = vh.virtual_cluster(headers).map(str::to_string);
        let mut stat_names = StatNames {
          virtual_cluster: match virtual_cluster {
            Some(name) => name.clone(),
            None if !vh.virtual_clusters.is_empty() => "other".to_string(),
            None => String::new(),
          },
          route: route.stat_prefix.clone(),
          ..StatNames::default()
        };
        // Only the virtual cluster's and the route's stats go under the virtual host's name.
        if !stat_names.virtual_cluster.is_empty() || !stat_names.route.is_empty() {
          stat_names.virtual_host = vh.name.clone();
        }
        if let Some(reply) = check_strict_headers(headers, settings) {
          return reply;
        }
        stat_names.alt = headers
          .get(b"x-envoy-upstream-alt-stat-name")
          .map(|v| String::from_utf8_lossy(v).into_owned());
        headers.remove(b"x-envoy-upstream-alt-stat-name");
        stat_names.internal = headers.get(b"x-envoy-internal") == Some(&b"true"[..]);
        stat_names.exclude_code_stats =
          settings.suppress_grpc_request_failure_code_stats && is_grpc_request(headers);
        info.attempt_count = Some(1);
        self.add_route_info(s, &mut info);
        let (timeouts, retry) =
          self.finalize_request_headers(s, route, f, headers, settings, &info);
        let buffer_limit = route
          .request_body_buffer_limit
          .or(vh.request_body_buffer_limit);
        return Decision::Forward {
          cluster,
          timeouts,
          retry,
          buffer_limit,
          stat_names: stat_names.shared(),
        };
      },
      RouteActionKind::DirectResponse(d) => {
        let body = match &d.format {
          Some((f, _)) => f.format(&Context {
            request_headers: Some(headers),
            response_headers: Some(&HeaderMap::new()),
            local_reply_body: &d.body,
            info: &self.route_info(s, &info),
            ..Context::default()
          }),
          None => d.body.clone(),
        };
        (d.status, body, None)
      },
      RouteActionKind::Redirect(r) => (r.status, Vec::new(), Some(r.as_ref())),
    };
    if let Some(r) = redirect {
      let path = String::from_utf8_lossy(headers.get(b":path").unwrap_or_default()).into_owned();
      if let Some(new_path) = rewrite_path(
        &path,
        route.matched_path(&path),
        r.prefix_rewrite.as_deref(),
        r.regex_rewrite.as_ref(),
      ) {
        if !settings.suppress_envoy_headers {
          headers.set_in_place(b"x-envoy-original-path", path.as_bytes());
        }
        headers.set_in_place(b":path", new_path.as_bytes());
      }
    }
    self.add_route_info(s, &mut info);
    info.response_code_details = Some("direct_response");
    let mut response = HeaderMap::new();
    if (status == 201 || (300 .. 400).contains(&status)) && headers.contains(b":path") {
      // `Http::Utility::newUriWithFormatter`: a formatted path takes the place of the
      // redirect's.
      let formatted = redirect.and_then(|r| {
        let ctx = Context {
          request_headers: Some(headers),
          info: &info,
          ..Context::default()
        };
        let path = r.path_format.as_ref()?.format(&ctx);
        (!path.is_empty()).then(|| {
          let path = String::from_utf8_lossy(&path).into_owned();
          Redirect {
            path_has_query: path.contains('?'),
            path: Some(path),
            ..r.clone()
          }
        })
      });
      response.add(
        b"location",
        &new_uri(formatted.as_ref().or(redirect), headers),
      );
    }
    self.finalize_response_headers(s, &mut response, headers, &info);
    if let RouteActionKind::DirectResponse(d) = &route.action {
      if let Some((_, Some(content_type))) = &d.format {
        response.set_in_place(b"content-type", content_type);
      }
    }
    Decision::Reply {
      status,
      body,
      headers: response.pairs(),
      details: "direct_response",
    }
  }

  /// `RouteEntryImplBase::finalizeRequestHeaders`, after the router's `finalTimeout`. `info` has
  /// the route's.
  fn finalize_request_headers(
    &self,
    s: &Selected,
    route: &Route,
    f: &Forward,
    h: &mut HeaderMap,
    settings: &RouterSettings,
    info: &StreamInfo,
  ) -> (Timeouts, Option<RetryState>) {
    let vh = &self.vhosts[s.vhost];
    let per_try_timeout_ms = f.per_try_timeout_ms.or(vh.per_try_timeout_ms).unwrap_or(0);
    let mut hedge_on_per_try_timeout = f
      .hedge_on_per_try_timeout
      .or(vh.hedge_on_per_try_timeout)
      .unwrap_or(false);
    const HEDGE: &[u8] = b"x-envoy-hedge-on-per-try-timeout";
    match h.get(HEDGE) {
      Some(b"true") => hedge_on_per_try_timeout = true,
      Some(b"false") => hedge_on_per_try_timeout = false,
      _ => {},
    }
    h.remove(HEDGE);
    let (global_ms, per_try_ms) =
      final_timeout(f, per_try_timeout_ms, hedge_on_per_try_timeout, h, settings);
    if vh.attempt_count_in_request {
      h.set_in_place(ATTEMPT_COUNT, b"1");
    }

    if let Some(Clusters::Weighted { clusters, .. }) = s.weighted.map(|_| &f.clusters) {
      if let Some(w) = s.weighted.and_then(|i| clusters.get(i)) {
        w.request_mutations.apply_to_request(h, info);
        if let Some(host) = &w.host_rewrite {
          h.set_in_place(b":authority", host.as_bytes());
        }
      }
    }
    let mut levels = [
      &route.request_mutations,
      &vh.request_mutations,
      &self.request_mutations,
    ];
    if self.most_specific_wins {
      levels.reverse();
    }
    for m in levels {
      m.apply_to_request(h, info);
    }

    let hostname = match &f.host_rewrite {
      HostRewrite::None | HostRewrite::Auto => None,
      HostRewrite::Literal(host) => Some(host.as_bytes().to_vec()),
      HostRewrite::Header(name) => h.get(name).map(<[u8]>::to_vec),
      HostRewrite::PathRegex(re, sub) => {
        let path = String::from_utf8_lossy(h.get(b":path").unwrap_or_default());
        let path = strip_query(&path);
        Some(re.replace_all(path, sub.as_str()).into_owned().into_bytes())
      },
      HostRewrite::Format(f) => Some(f.format(&Context {
        request_headers: Some(h),
        info,
        ..Context::default()
      })),
    };
    if let Some(hostname) = hostname.filter(|v| !v.is_empty()) {
      update_authority(
        h,
        &hostname,
        f.append_x_forwarded_host,
        !settings.suppress_envoy_headers,
      );
    }

    let rewrites = f.path_format.is_some()
      || f.path_rewrite.is_some()
      || f.prefix_rewrite.is_some()
      || f.regex_rewrite.is_some();
    let path = match rewrites {
      true => String::from_utf8_lossy(h.get(b":path").unwrap_or_default()).into_owned(),
      false => String::new(),
    };
    let new_path = match &f.path_format {
      _ if !rewrites => None,
      Some(format) => {
        let new = format.format(&Context {
          request_headers: Some(h),
          info,
          ..Context::default()
        });
        (!new.is_empty()).then(|| {
          let rest = path.find(['?', '#']).map_or("", |i| &path[i ..]);
          format!("{}{rest}", String::from_utf8_lossy(&new))
        })
      },
      None => match (&f.path_rewrite, &route.path) {
        (Some(rewrite), PathMatcher::Template(t)) => {
          let end = path.find(['?', '#']).unwrap_or(path.len());
          rewrite
            .rewrite(t, &path[.. end])
            .map(|new| format!("{new}{}", &path[end ..]))
        },
        _ => rewrite_path(
          &path,
          route.matched_path(&path),
          f.prefix_rewrite.as_deref(),
          f.regex_rewrite.as_ref(),
        ),
      },
    };
    if let Some(new_path) = new_path {
      if !settings.suppress_envoy_headers {
        h.set_in_place(b"x-envoy-original-path", path.as_bytes());
      }
      h.set_in_place(b":path", new_path.as_bytes());
    }

    let alt_response = h.contains(b"x-envoy-upstream-rq-timeout-alt-response");
    let upstream_stream_duration_ms = h
      .get(b"x-envoy-upstream-stream-duration-ms")
      .and_then(parse_ms);
    let default_policy = RetryPolicy::default();
    let policy = f
      .retry_policy
      .as_ref()
      .or(vh.retry_policy.as_ref())
      .unwrap_or(&default_policy);
    let retry = RetryState::new(policy, h);
    // The router consumes these after choosing a host, so they never reach the upstream.
    for consumed in CONSUMED_HEADERS {
      h.remove(consumed);
    }
    let timeouts = Timeouts {
      global_ms,
      per_try_ms,
      per_try_idle_ms: f
        .per_try_idle_timeout_ms
        .or(vh.per_try_idle_timeout_ms)
        .unwrap_or(0),
      hedge_on_per_try_timeout,
      alt_response,
      upstream_stream_duration_ms,
    };
    (timeouts, retry)
  }

  /// The router's `continueDoRetry`: readies the request headers for another try. Says whether
  /// the request had no `x-envoy-is-timeout-retry` and has one now: the router adds it once the
  /// try's upstream request is made, after what that put into the headers.
  pub fn prepare_retry(
    &self,
    s: &Selected,
    h: &mut HeaderMap,
    attempt: &Attempt,
    timeouts: &Timeouts,
    settings: &RouterSettings,
  ) -> bool {
    let vh = &self.vhosts[s.vhost];
    if vh.attempt_count_in_request {
      h.set_in_place_num(ATTEMPT_COUNT, attempt.count);
    }
    let added = vh.timeout_retry_header && !h.contains(IS_TIMEOUT_RETRY);
    if vh.timeout_retry_header {
      h.set_in_place(
        IS_TIMEOUT_RETRY,
        if attempt.timeout_retry {
          b"true"
        } else {
          b"false"
        },
      );
    }
    set_timeout_headers(timeouts, attempt.elapsed_ms, h, settings);
    added
  }

  /// Changes response headers as the route says, as `finalizeResponseHeaders` does, with `info`
  /// of the route. The TLS redirect changes none.
  /// `response_headers_to_remove` of every level, for an informational response.
  pub fn remove_response_headers(&self, s: &Selected, h: &mut HeaderMap) {
    let vh = &self.vhosts[s.vhost];
    let Some(route_index) = s.route else {
      return;
    };
    let route = &vh.routes[route_index];
    if let (Some(i), RouteActionKind::Forward(f)) = (s.weighted, &route.action) {
      if let Clusters::Weighted { clusters, .. } = &f.clusters {
        clusters[i].response_mutations.remove_from(h);
      }
    }
    for m in [
      &route.response_mutations,
      &vh.response_mutations,
      &self.response_mutations,
    ] {
      m.remove_from(h);
    }
  }

  pub fn finalize_response_headers(
    &self,
    s: &Selected,
    h: &mut HeaderMap,
    request: &HeaderMap,
    info: &StreamInfo,
  ) {
    let vh = &self.vhosts[s.vhost];
    let Some(route_index) = s.route else {
      return;
    };
    let route = &vh.routes[route_index];
    if let (Some(i), RouteActionKind::Forward(f)) = (s.weighted, &route.action) {
      if let Clusters::Weighted { clusters, .. } = &f.clusters {
        clusters[i]
          .response_mutations
          .apply_to_response(h, request, info);
      }
    }
    let mut levels = [
      &route.response_mutations,
      &vh.response_mutations,
      &self.response_mutations,
    ];
    if self.most_specific_wins {
      levels.reverse();
    }
    for m in levels {
      m.apply_to_response(h, request, info);
    }
  }
}

/// `continueDecodeHeaders` and `RetryStateImpl::create` remove these.
const CONSUMED_HEADERS: &[&[u8]] = &[
  b"x-envoy-upstream-stream-duration-ms",
  b"x-envoy-upstream-rq-timeout-alt-response",
  b"x-envoy-retry-on",
  b"x-envoy-retry-grpc-on",
  b"x-envoy-max-retries",
  b"x-envoy-hedge-on-per-try-timeout",
  b"x-envoy-retriable-header-names",
  b"x-envoy-retriable-status-codes",
  b"x-envoy-upstream-rq-per-try-timeout-ms",
];

pub const ATTEMPT_COUNT: &[u8] = b"x-envoy-attempt-count";

/// `FilterUtility::setTimeoutHeaders`: tells the upstream how long it has.
fn set_timeout_headers(
  t: &Timeouts,
  elapsed_ms: u64,
  h: &mut HeaderMap,
  settings: &RouterSettings,
) {
  let mut expected = if t.per_try_ms == 0 || t.hedge_on_per_try_timeout {
    t.global_ms
  } else {
    t.per_try_ms
  };
  if expected == 0 {
    return;
  }
  if t.global_ms > 0 {
    expected = if elapsed_ms >= t.global_ms {
      1
    } else {
      expected.min(t.global_ms - elapsed_ms)
    };
  }
  if !settings.suppress_envoy_headers {
    h.set_in_place_num(b"x-envoy-expected-rq-timeout-ms", expected);
  }
}

/// The router's `FilterUtility::finalTimeout` and `setTimeoutHeaders` for a first try: the
/// route's timeout, overridden by the request's timeout headers, which are then removed. The
/// upstream learns the timeout from `x-envoy-expected-rq-timeout-ms`.
fn final_timeout(
  f: &Forward,
  per_try_timeout_ms: u64,
  hedge_on_per_try_timeout: bool,
  h: &mut HeaderMap,
  settings: &RouterSettings,
) -> (u64, u64) {
  // A route with `max_stream_duration` uses it instead of the route timeout.
  let global = if f.max_stream_duration.is_some() {
    0
  } else {
    f.timeout_ms
  };
  final_timeout_of(
    global,
    per_try_timeout_ms,
    hedge_on_per_try_timeout,
    h,
    settings,
  )
}

/// The timeouts of a request that a cluster's async client sends, whose route has `timeout_ms`
/// for a timeout and `per_try_timeout_ms` from its retry policy, 0 for none: the request's headers
/// override them as they do a route's, and the retry state can then be made of `h`, before
/// [`remove_consumed_headers`].
pub fn async_timeouts(timeout_ms: u64, per_try_timeout_ms: u64, h: &mut HeaderMap) -> Timeouts {
  let (global_ms, per_try_ms) = final_timeout_of(
    timeout_ms,
    per_try_timeout_ms,
    false,
    h,
    &RouterSettings::default(),
  );
  Timeouts {
    global_ms,
    per_try_ms,
    ..Default::default()
  }
}

/// `setTimeoutHeaders` for a retry of an async client's request, `elapsed_ms` after the request
/// was complete.
pub fn set_async_timeout_headers(t: &Timeouts, elapsed_ms: u64, h: &mut HeaderMap) {
  set_timeout_headers(t, elapsed_ms, h, &RouterSettings::default());
}

/// The headers the router reads of a request and does not send on.
pub fn remove_consumed_headers(h: &mut HeaderMap) {
  for consumed in CONSUMED_HEADERS {
    h.remove(consumed);
  }
}

fn final_timeout_of(
  timeout_ms: u64,
  per_try_timeout_ms: u64,
  hedge_on_per_try_timeout: bool,
  h: &mut HeaderMap,
  settings: &RouterSettings,
) -> (u64, u64) {
  let mut global = timeout_ms;
  let mut per_try = per_try_timeout_ms;
  const UPSTREAM: &[u8] = b"x-envoy-upstream-rq-timeout-ms";
  const EXPECTED: &[u8] = b"x-envoy-expected-rq-timeout-ms";
  const PER_TRY: &[u8] = b"x-envoy-upstream-rq-per-try-timeout-ms";
  if settings.respect_expected_rq_timeout && h.contains(EXPECTED) {
    if let Some(ms) = h.get(EXPECTED).and_then(parse_ms) {
      global = ms;
    }
  } else if let Some(v) = h.get(UPSTREAM) {
    if let Some(ms) = parse_ms(v) {
      global = ms;
    }
    h.remove(UPSTREAM);
  }
  if let Some(v) = h.get(PER_TRY).filter(|v| !v.is_empty()) {
    if let Some(ms) = parse_ms(v) {
      per_try = ms;
    }
    h.remove(PER_TRY);
  }
  if per_try >= global && global != 0 {
    per_try = 0;
  }
  let timeouts = Timeouts {
    global_ms: global,
    per_try_ms: per_try,
    hedge_on_per_try_timeout,
    ..Default::default()
  };
  set_timeout_headers(&timeouts, 0, h, settings);
  (global, per_try)
}

/// `absl::SimpleAtoi` of a millisecond count.
pub(crate) fn parse_ms(v: &[u8]) -> Option<u64> {
  let v = std::str::from_utf8(v).ok()?.trim_ascii();
  let v = v.strip_prefix('+').unwrap_or(v);
  if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  v.parse::<u64>().ok().filter(|ms| *ms <= i64::MAX as u64)
}

const MAX_GRPC_TIMEOUT_VALUE: u64 = 99_999_999;

/// `Grpc::Common::isGrpcRequestHeaders`.
pub(crate) fn is_grpc_request(h: &HeaderMap) -> bool {
  if !h.contains(b":path") {
    return false;
  }
  let ct = h.get(b"content-type").unwrap_or_default();
  ct.strip_prefix(b"application/grpc")
    .is_some_and(|rest| rest.is_empty() || rest[0] == b'+')
}

/// `Grpc::Common::getGrpcTimeout`, in milliseconds rounded up.
fn grpc_timeout_ms(h: &HeaderMap) -> Option<u64> {
  let v = std::str::from_utf8(h.get(b"grpc-timeout")?).ok()?;
  let (digits, unit) = v.split_at(v.len().checked_sub(1)?);
  let n = parse_ms(digits.as_bytes()).filter(|n| *n <= MAX_GRPC_TIMEOUT_VALUE)?;
  Some(match unit {
    "H" => n * 3_600_000,
    "M" => n * 60_000,
    "S" => n * 1000,
    "m" => n,
    "u" => n.div_ceil(1000),
    "n" => n.div_ceil(1_000_000),
    _ => return None,
  })
}

/// `Grpc::Common::toGrpcTimeout`.
pub(crate) fn grpc_timeout_value(ms: u64) -> String {
  let units = ['m', 'S', 'M', 'H'];
  let mut unit = 0;
  let mut time = ms;
  if time > MAX_GRPC_TIMEOUT_VALUE {
    time /= 1000;
    unit = 1;
  }
  while time > MAX_GRPC_TIMEOUT_VALUE {
    if unit == 3 {
      time = MAX_GRPC_TIMEOUT_VALUE;
    } else {
      time /= 60;
      unit += 1;
    }
  }
  format!("{time}{}", units[unit])
}

/// `Http::Utility::updateAuthority`.
fn update_authority(h: &mut HeaderMap, hostname: &[u8], append_xfh: bool, keep_old: bool) {
  if let Some(host) = h
    .get(b":authority")
    .filter(|v| !v.is_empty())
    .map(<[u8]>::to_vec)
  {
    if keep_old {
      h.set_in_place(b"x-envoy-original-host", &host);
    }
    if append_xfh {
      let xfh = h.get(b"x-forwarded-host").unwrap_or_default();
      let last = xfh
        .split(|b| *b == b',')
        .rfind(|s| !s.iter().all(u8::is_ascii_whitespace));
      if last != Some(host.as_slice()) {
        h.append_value(b"x-forwarded-host", &host, b",");
      }
    }
  }
  h.set_in_place(b":authority", hostname);
}

/// `Http::Utility::newUri`: where a redirect, or a direct response that is one, sends the client.
fn new_uri(redirect: Option<&Redirect>, headers: &HeaderMap) -> Vec<u8> {
  let text =
    |name: &[u8]| String::from_utf8_lossy(headers.get(name).unwrap_or_default()).into_owned();
  let scheme = redirect
    .and_then(|r| r.scheme.clone())
    .unwrap_or_else(|| text(b":scheme"));
  let port = redirect.and_then(|r| r.port.clone()).unwrap_or_default();
  let host = match redirect.and_then(|r| r.host.clone()) {
    Some(host) => host,
    None => request_host(
      &text(b":authority"),
      &text(b"x-forwarded-proto"),
      &scheme,
      &port,
    ),
  };
  let current = text(b":path");
  let mut path = match redirect.and_then(|r| r.path.as_ref().map(|p| (p, r.path_has_query))) {
    Some((p, true)) => p.clone(),
    Some((p, false)) => match current.find('?') {
      Some(i) => format!("{p}{}", &current[i ..]),
      None => p.clone(),
    },
    None => current,
  };
  if !path.starts_with('/') {
    path.insert(0, '/');
  }
  if redirect.is_some_and(|r| !r.path_has_query && r.strip_query) {
    if let Some(i) = path.find('?') {
      path.truncate(i);
    }
  }
  format!("{scheme}://{host}{port}{path}").into_bytes()
}

/// `processRequestHost`: the request's authority, without its port when the redirect sets one,
/// or when the scheme changes from one whose default port it is.
fn request_host(host: &str, forwarded_proto: &str, new_scheme: &str, new_port: &str) -> String {
  if host.is_empty() {
    return String::new();
  }
  let end = if host.starts_with('[') {
    host.rfind("]:").map(|i| i + 1)
  } else {
    host.rfind(':')
  };
  if let Some(end) = end {
    let port = &host[end ..];
    let mut remove = !new_port.is_empty();
    if new_scheme != forwarded_proto {
      remove |= forwarded_proto == "https" && port == ":443";
      remove |= forwarded_proto == "http" && port == ":80";
    }
    if remove {
      return host[.. end].to_string();
    }
  }
  host.to_string()
}

/// `rewritePathByPrefixOrRegex`: `prefix_rewrite` replaces the matched part of the path,
/// `regex_rewrite` rewrites the path without its query.
fn rewrite_path(
  path: &str,
  matched: &str,
  prefix_rewrite: Option<&str>,
  regex_rewrite: Option<&(Regex, String)>,
) -> Option<String> {
  if let Some(prefix) = prefix_rewrite {
    let head = path.get(.. matched.len())?;
    if !head.eq_ignore_ascii_case(matched) {
      return None;
    }
    return Some(format!("{prefix}{}", &path[matched.len() ..]));
  }
  let (re, sub) = regex_rewrite?;
  let end = path.find(['?', '#']).unwrap_or(path.len());
  let new_path = re.replace_all(&path[.. end], sub.as_str());
  if new_path.is_empty() {
    return None;
  }
  Some(format!("{new_path}{}", &path[end ..]))
}

/// The retry policy of a virtual host or route: `retry_policy`, or `retry_policy_typed_config`,
/// which Envoy's one retry policy extension, `envoy.router.retry_policy.default`, takes as a
/// `RetryPolicy` too.
pub(crate) fn retry_policy_proto<'a>(
  plain: Option<&'a envoy_types::pb::envoy::config::route::v3::RetryPolicy>,
  typed: Option<&envoy_types::pb::google::protobuf::Any>,
  owner: &str,
) -> Result<Option<Cow<'a, envoy_types::pb::envoy::config::route::v3::RetryPolicy>>, String> {
  use prost::Message;
  let Some(typed) = typed else {
    return Ok(plain.map(Cow::Borrowed));
  };
  if plain.is_some() {
    return Err(format!(
      "Cannot set both retry_policy and retry_policy_typed_config in {owner}."
    ));
  }
  let type_name = crate::any::extension_type(typed);
  if type_name != "envoy.config.route.v3.RetryPolicy" {
    return Err(format!(
      "Didn't find a registered RetryPolicyFactory implementation for type: '{type_name}'"
    ));
  }
  envoy_types::pb::envoy::config::route::v3::RetryPolicy::decode(&typed.value[..])
    .map(|p| Some(Cow::Owned(p)))
    .map_err(|e| format!("Unable to unpack as {type_name}: {e}"))
}

impl VirtualHost {
  fn new(
    vh: &VirtualHostProto,
    new_config: NewRouteConfig,
    max_body: u64,
    plugins: &Plugins,
    ignore_path_parameters: bool,
  ) -> Result<Self, String> {
    crate::deprecated::virtual_host(vh)?;
    // Envoy builds a virtual host's retry policy before its routes.
    let retry_policy = retry_policy_proto(
      vh.retry_policy.as_ref(),
      vh.retry_policy_typed_config.as_ref(),
      "VirtualHost",
    )?;
    if vh.matcher.is_some() && !vh.routes.is_empty() {
      return Err("cannot set both matcher and routes on virtual host".to_string());
    }
    let new_route = |r: &RouteProto| {
      Route::new(r, new_config, max_body, plugins).map_err(|e| format!("route '{}': {e}", r.name))
    };
    let mut routes = Vec::new();
    let matcher = match &vh.matcher {
      Some(m) => Some(match_tree::MatchTree::new(m, &mut |r| {
        routes.push(new_route(r)?);
        Ok(routes.len() - 1)
      })?),
      None => {
        routes = vh.routes.iter().map(new_route).collect::<Result<_, _>>()?;
        None
      },
    };
    let virtual_clusters: Vec<(String, Vec<HeaderMatcher>)> = vh
      .virtual_clusters
      .iter()
      .map(|c| {
        if c.name.is_empty() {
          return Err("virtual cluster has no name".to_string());
        }
        if c.headers.is_empty() {
          return Err("virtual clusters must define 'headers'".to_string());
        }
        let headers = c
          .headers
          .iter()
          .map(HeaderMatcher::new)
          .collect::<Result<_, _>>()?;
        Ok((c.name.clone(), headers))
      })
      .collect::<Result<_, String>>()?;
    let matchers: Vec<&[HeaderMatcher]> = virtual_clusters
      .iter()
      .map(|(_, matchers)| matchers.as_slice())
      .collect();
    let virtual_cluster_index = index::HeadersIndex::new(&matchers);
    Ok(Self {
      name: vh.name.clone(),
      metadata: vh.metadata.clone().unwrap_or_default(),
      index: match matcher {
        Some(_) => None,
        None => index::RouteIndex::new(&routes, ignore_path_parameters),
      },
      routes,
      matcher,
      require_tls: TlsRequirementType::try_from(vh.require_tls).unwrap_or(TlsRequirementType::None),
      per_try_timeout_ms: retry_policy
        .as_ref()
        .map(|p| p.per_try_timeout.as_ref().map_or(0, millis)),
      per_try_idle_timeout_ms: retry_policy
        .as_ref()
        .map(|p| p.per_try_idle_timeout.as_ref().map_or(0, millis)),
      retry_policy: retry_policy.as_deref().map(RetryPolicy::new).transpose()?,
      hedge_on_per_try_timeout: vh.hedge_policy.as_ref().map(|p| p.hedge_on_per_try_timeout),
      attempt_count_in_request: vh.include_request_attempt_count,
      attempt_count_in_response: vh.include_attempt_count_in_response,
      timeout_retry_header: vh.include_is_timeout_retry_header,
      request_body_buffer_limit: vh.request_body_buffer_limit.as_ref().map(|v| v.value),
      request_mutations: HeaderMutations::new(
        &vh.request_headers_to_add,
        &vh.request_headers_to_remove,
      )?,
      response_mutations: HeaderMutations::new(
        &vh.response_headers_to_add,
        &vh.response_headers_to_remove,
      )?,
      filter_configs: PerFilterConfigs::new(&vh.typed_per_filter_config, new_config)?,
      mirrors: mirrors(&vh.request_mirror_policies)?,
      virtual_clusters,
      virtual_cluster_index,
    })
  }

  /// `virtualCluster`: the first virtual cluster whose headers all match; none for the catch-all.
  fn virtual_cluster(&self, headers: &HeaderMap) -> Option<&str> {
    let all = &self.virtual_clusters;
    let matches = |i: &usize| all[*i].1.iter().all(|m| m.matches(headers));
    let found = match &self.virtual_cluster_index {
      Some(index) => index.find(headers, matches),
      None => (0 .. all.len()).find(matches),
    };
    found.map(|i| all[i].0.as_str())
  }

  /// `require_tls` redirects a request whose `x-forwarded-proto` is not https; `EXTERNAL_ONLY`
  /// spares internal requests.
  fn requires_tls_redirect(&self, headers: &HeaderMap) -> bool {
    let https = headers.get(b"x-forwarded-proto") == Some(&b"https"[..]);
    match self.require_tls {
      TlsRequirementType::All => !https,
      TlsRequirementType::ExternalOnly => {
        !https && headers.get(b"x-envoy-internal") != Some(&b"true"[..])
      },
      _ => false,
    }
  }
}

pub(crate) fn millis(d: &envoy_types::pb::google::protobuf::Duration) -> u64 {
  (d.seconds.max(0) as u64)
    .saturating_mul(1000)
    .saturating_add((d.nanos.max(0) as u64) / 1_000_000)
}

impl Route {
  fn new(
    r: &RouteProto,
    new_config: NewRouteConfig,
    max_body: u64,
    plugins: &Plugins,
  ) -> Result<Self, String> {
    crate::deprecated::route(r)?;
    let m = r.r#match.as_ref().ok_or("match is required")?;
    let case_sensitive = m.case_sensitive.as_ref().is_none_or(|v| v.value);
    let fold = |s: &str| {
      if case_sensitive {
        s.to_string()
      } else {
        s.to_ascii_lowercase()
      }
    };
    let path = match &m.path_specifier {
      Some(PathSpecifier::Prefix(p)) => PathMatcher::Prefix(fold(p)),
      Some(PathSpecifier::Path(p)) => PathMatcher::Path(fold(p)),
      Some(PathSpecifier::SafeRegex(re)) => PathMatcher::Regex(full_regex(re)?),
      Some(PathSpecifier::PathSeparatedPrefix(p)) => {
        if p.contains(['?', '#']) || p.ends_with('/') {
          return Err(format!("path_separated_prefix '{p}' is invalid"));
        }
        PathMatcher::SeparatedPrefix(fold(p))
      },
      Some(PathSpecifier::ConnectMatcher(_)) => PathMatcher::Connect,
      Some(PathSpecifier::PathMatchPolicy(p)) => {
        PathMatcher::Template(Box::new(uri_template::PathTemplate::new(p)?))
      },
      Some(_) => return Err("this path specifier is not supported yet".to_string()),
      None => return Err("match has no path specifier".to_string()),
    };
    if m
      .tls_context
      .as_ref()
      .is_some_and(|t| t.validated.is_some())
    {
      return Err("tls_context.validated is not supported yet".to_string());
    }
    let runtime_fraction = m.runtime_fraction.as_ref().and_then(|f| {
      let default = fractional_percent(f.default_value.as_ref()?);
      crate::runtime::declare_integer(&f.runtime_key);
      Some((f.runtime_key.clone(), default))
    });
    let action = match &r.action {
      Some(Action::Route(ra)) => {
        RouteActionKind::Forward(Box::new(Forward::new(ra, &path, new_config, plugins)?))
      },
      Some(Action::Redirect(ra)) => RouteActionKind::Redirect(Box::new(Redirect::new(ra, &path)?)),
      Some(Action::DirectResponse(d)) => {
        if !(200 ..= 599).contains(&d.status) {
          return Err(format!("direct_response status {} is invalid", d.status));
        }
        let body = match &d.body {
          Some(b) => {
            let body = crate::data_source::read(b, true, max_body)?;
            if max_body > 0 && body.len() as u64 > max_body {
              return Err(format!(
                "response body size is {} bytes; maximum is {max_body}",
                body.len()
              ));
            }
            body
          },
          None => Vec::new(),
        };
        let format = match &d.body_format {
          Some(f) => {
            let formatter = Formatter::new(f)?;
            let content_type = if !f.content_type.is_empty() {
              Some(f.content_type.clone().into_bytes())
            } else if formatter.is_json() {
              Some(b"application/json".to_vec())
            } else {
              None
            };
            Some((formatter, content_type))
          },
          None => None,
        };
        RouteActionKind::DirectResponse(Box::new(DirectResponse {
          status: d.status,
          body,
          format,
        }))
      },
      // Envoy makes a route entry of the default route action, whose cluster is empty.
      Some(Action::NonForwardingAction(_) | Action::FilterAction(_)) => {
        let ra = crate::with(|a: &mut RouteAction| {
          a.cluster_specifier = Some(ClusterSpecifier::Cluster(String::new()))
        });
        RouteActionKind::Forward(Box::new(Forward::new(&ra, &path, new_config, plugins)?))
      },
      Some(_) => return Err("this route action is not supported yet".to_string()),
      None => return Err("route has no action".to_string()),
    };
    Ok(Self {
      path,
      case_sensitive,
      headers: m
        .headers
        .iter()
        .map(HeaderMatcher::new)
        .collect::<Result<_, _>>()?,
      query_parameters: m
        .query_parameters
        .iter()
        .map(QueryParameterMatcher::new)
        .collect::<Result<_, _>>()?,
      cookies: m
        .cookies
        .iter()
        .map(CookieMatcher::new)
        .collect::<Result<_, _>>()?,
      runtime_fraction,
      grpc: m.grpc.is_some(),
      peer_certificate_presented: m
        .tls_context
        .as_ref()
        .and_then(|t| t.presented.as_ref())
        .map(|v| v.value),
      action,
      request_mutations: HeaderMutations::new(
        &r.request_headers_to_add,
        &r.request_headers_to_remove,
      )?,
      response_mutations: HeaderMutations::new(
        &r.response_headers_to_add,
        &r.response_headers_to_remove,
      )?,
      request_body_buffer_limit: r.request_body_buffer_limit.as_ref().map(|v| v.value),
      filter_configs: PerFilterConfigs::new(&r.typed_per_filter_config, new_config)?,
      name: r.name.as_str().into(),
      stat_prefix: r.stat_prefix.clone(),
      metadata: Arc::new(r.metadata.clone().unwrap_or_default()),
      dynamic_metadata: m
        .dynamic_metadata
        .iter()
        .map(MetadataMatcher::new)
        .collect::<Result<_, _>>()?,
      filter_state: m
        .filter_state
        .iter()
        .map(FilterStateMatcher::new)
        .collect::<Result<_, _>>()?,
      tracing: r.tracing.as_ref().map(|t| {
        let fraction = |p: &Option<_>| {
          p.as_ref().map_or(crate::tracing::Fraction::ALL, |p| {
            let (numerator, denominator) = fractional_percent(p);
            crate::tracing::Fraction {
              numerator,
              denominator,
            }
          })
        };
        crate::tracing::Sampling {
          client: fraction(&t.client_sampling),
          random: fraction(&t.random_sampling),
          overall: fraction(&t.overall_sampling),
          operation: !t.operation.is_empty(),
        }
      }),
      span_tags: match &r.tracing {
        Some(t) => Some(Arc::new(
          crate::tracing::SpanTags::new(&t.custom_tags, &t.operation, &t.upstream_operation)
            .map_err(|e| format!("tracing: {e}"))?,
        )),
        None => None,
      },
      decorator: match &r.decorator {
        Some(d) if d.operation.is_empty() => {
          return Err("decorator: operation must not be empty".to_string())
        },
        Some(d) => Some(crate::tracing::Decorator {
          operation: d.operation.clone(),
          propagate: d.propagate.as_ref().is_none_or(|v| v.value),
        }),
        None => None,
      },
    })
  }

  fn matches<'a>(
    &self,
    headers: &'a HeaderMap,
    request_path: &RequestPath<'a, '_>,
    random: u64,
    connection: ConnectionMatch,
    stream: StreamMatch,
  ) -> bool {
    if self
      .peer_certificate_presented
      .is_some_and(|p| p != connection.peer_certificate_presented)
    {
      return false;
    }
    // `supportsPathlessHeaders`: only a `connect_matcher` matches a request without a path.
    let (full_path, path, stripped) = match request_path.path {
      Some(path) => (
        request_path.full.unwrap_or_default(),
        path,
        request_path.stripped.unwrap_or_default(),
      ),
      None if matches!(self.path, PathMatcher::Connect) => ("", "", ""),
      None => return false,
    };
    let folded: &str = if self.case_sensitive {
      path
    } else {
      request_path.lower(path)
    };
    let path_matches = match &self.path {
      PathMatcher::Prefix(p) => folded.starts_with(p.as_str()),
      PathMatcher::Path(p) => folded == *p,
      PathMatcher::Regex(re) => re.is_match(path),
      PathMatcher::SeparatedPrefix(p) => {
        folded == *p || folded.starts_with(p.as_str()) && folded.as_bytes()[p.len()] == b'/'
      },
      PathMatcher::Template(t) => t.matches(stripped),
      PathMatcher::Connect => {
        crate::upgrade::is_connect(headers)
          || headers
            .get(b"upgrade")
            .is_some_and(|u| u.eq_ignore_ascii_case(b"connect-udp"))
      },
    };
    if !path_matches {
      return false;
    }
    if let Some((key, default)) = &self.runtime_fraction {
      if !crate::runtime::fraction_enabled(key, *default, random) {
        return false;
      }
    }
    if self.grpc && !is_grpc_request(headers) {
      return false;
    }
    if !headers_match(&self.headers, headers) {
      return false;
    }
    if !self.query_parameters.is_empty() {
      let params = request_path.query.get_or_init(|| query_pairs(full_path));
      if !self.query_parameters.iter().all(|m| m.matches(params)) {
        return false;
      }
    }
    if !self.cookies.is_empty() {
      let cookies = request_path.cookies.get_or_init(|| cookies(headers));
      if !self.cookies.iter().all(|m| m.matches(cookies)) {
        return false;
      }
    }
    self
      .dynamic_metadata
      .iter()
      .all(|m| m.matches(stream.dynamic_metadata))
      && self
        .filter_state
        .iter()
        .all(|m| m.matches(stream.filter_state))
  }

  /// The part of `path` that `prefix_rewrite` replaces: the configured prefix or path, or for a
  /// regex the whole path without its query.
  fn matched_path<'a>(&'a self, path: &'a str) -> &'a str {
    match &self.path {
      PathMatcher::Prefix(p) | PathMatcher::Path(p) | PathMatcher::SeparatedPrefix(p) => p,
      PathMatcher::Regex(_) | PathMatcher::Connect => {
        &path[.. path.find(['?', '#']).unwrap_or(path.len())]
      },
      PathMatcher::Template(t) => t.template(),
    }
  }
}

/// The cluster a plugin names for the request.
fn plugin_cluster(
  p: &ClusterPlugin,
  headers: &HeaderMap,
  filter_state: Option<&FilterState>,
) -> Option<Arc<str>> {
  match p {
    ClusterPlugin::Null => None,
    ClusterPlugin::Matcher(m) => Some(
      m.cluster(Data {
        headers,
        filter_state,
        network: None,
        response: None,
        request_missing: false,
        request_trailers: None,
        response_trailers: None,
        stream: None,
      })
      .into(),
    ),
  }
}

impl Forward {
  fn new(
    ra: &RouteAction,
    path: &PathMatcher,
    new_config: NewRouteConfig,
    plugins: &Plugins,
  ) -> Result<Self, String> {
    crate::deprecated::route_action(ra)?;
    let retry_policy = retry_policy_proto(
      ra.retry_policy.as_ref(),
      ra.retry_policy_typed_config.as_ref(),
      "RouteAction",
    )?;
    // Envoy's one early data policy is the default one, which HCM v2 has no need of: its upstream
    // connections never send early data.
    if let Some(policy) = &ra.early_data_policy {
      let type_name = policy
        .typed_config
        .as_ref()
        .map(crate::any::extension_type)
        .unwrap_or_default();
      if type_name != "envoy.extensions.early_data.v3.DefaultEarlyDataPolicy" {
        return Err(format!(
          "Didn't find a registered implementation for '{}' with type URL: '{type_name}'",
          policy.name
        ));
      }
    }
    let route_metadata = lb_metadata(&ra.metadata_match);
    let clusters = match &ra.cluster_specifier {
      Some(ClusterSpecifier::Cluster(c)) => Clusters::Name(c.as_str().into()),
      Some(ClusterSpecifier::ClusterHeader(h)) => {
        Clusters::Header(h.to_ascii_lowercase().into_bytes())
      },
      Some(ClusterSpecifier::WeightedClusters(w)) => {
        let mut clusters = Vec::new();
        for c in &w.clusters {
          match (c.name.is_empty(), c.cluster_header.is_empty()) {
            (true, true) => {
              return Err("At least one of name or cluster_header need to be specified".to_string())
            },
            (false, false) => {
              return Err("Only one of name or cluster_header can be specified".to_string())
            },
            _ => {},
          }
          clusters.push(WeightedCluster {
            name: c.name.as_str().into(),
            header: (!c.cluster_header.is_empty())
              .then(|| c.cluster_header.to_ascii_lowercase().into_bytes()),
            weight: c.weight.as_ref().map_or(0, |w| u64::from(w.value)),
            runtime_key: (!w.runtime_key_prefix.is_empty()).then(|| {
              let key = format!("{}.{}", w.runtime_key_prefix, c.name);
              crate::runtime::declare_integer(&key);
              key
            }),
            host_rewrite: match &c.host_rewrite_specifier {
              Some(cluster_weight::HostRewriteSpecifier::HostRewriteLiteral(h)) => Some(h.clone()),
              _ => None,
            },
            request_mutations: HeaderMutations::new(
              &c.request_headers_to_add,
              &c.request_headers_to_remove,
            )?,
            response_mutations: HeaderMutations::new(
              &c.response_headers_to_add,
              &c.response_headers_to_remove,
            )?,
            filter_configs: PerFilterConfigs::new(&c.typed_per_filter_config, new_config)?,
            metadata_match: match (route_metadata, lb_metadata(&c.metadata_match)) {
              (Some(route), Some(cluster)) => {
                let mut merged = route.clone();
                merged.fields.extend(cluster.fields.clone());
                Some(merged.encode_to_vec())
              },
              (route, cluster) => cluster.or(route).map(Message::encode_to_vec),
            },
          });
        }
        let total: u64 = clusters.iter().map(WeightedCluster::weight).sum();
        if total == 0 {
          return Err("sum of weights in weighted_clusters must be greater than 0".to_string());
        }
        let header = match &w.random_value_specifier {
          Some(RandomValueSpecifier::HeaderName(h)) => Some(h.to_ascii_lowercase().into_bytes()),
          _ => None,
        };
        let use_hash_policy = matches!(
          &w.random_value_specifier,
          Some(RandomValueSpecifier::UseHashPolicy(v)) if v.value
        );
        Clusters::Weighted {
          clusters,
          header,
          use_hash_policy,
        }
      },
      Some(ClusterSpecifier::ClusterSpecifierPlugin(name)) => {
        Clusters::Plugin(plugins.get(name).cloned().ok_or_else(|| {
          format!("Unknown cluster specifier plugin name: {name} is used in the route")
        })?)
      },
      Some(ClusterSpecifier::InlineClusterSpecifierPlugin(p)) => {
        Clusters::Plugin(ClusterPlugin::new(p)?)
      },
      Some(_) => return Err("this cluster specifier is not supported yet".to_string()),
      None => return Err("route action has no cluster specifier".to_string()),
    };
    let path_rewrite = ra
      .path_rewrite_policy
      .as_ref()
      .map(uri_template::PathRewrite::new)
      .transpose()?;
    let rewrites = [
      path_rewrite.is_some(),
      !ra.prefix_rewrite.is_empty(),
      ra.regex_rewrite.is_some(),
      !ra.path_rewrite.is_empty(),
    ];
    if rewrites.into_iter().filter(|r| *r).count() > 1 {
      return Err(
        "Specify only one of prefix_rewrite, regex_rewrite or path_rewrite_policy".to_string(),
      );
    }
    let path_format = (!ra.path_rewrite.is_empty())
      .then(|| Format::parse(&ra.path_rewrite, true))
      .transpose()
      .map_err(|e| format!("Failed to create path rewrite formatter: {e}"))?;
    if !ra.prefix_rewrite.is_empty() && matches!(path, PathMatcher::Template(_)) {
      return Err("Cannot use prefix_rewrite with matcher extension".to_string());
    }
    if !ra.prefix_rewrite.is_empty() && matches!(path, PathMatcher::Regex(_)) {
      return Err("prefix_rewrite is not supported with safe_regex".to_string());
    }
    if let Some(r) = &path_rewrite {
      r.check(match path {
        PathMatcher::Template(t) => Some(t),
        _ => None,
      })?;
    }
    let host_rewrite = match &ra.host_rewrite_specifier {
      None => HostRewrite::None,
      Some(HostRewriteSpecifier::HostRewriteLiteral(h)) => HostRewrite::Literal(h.clone()),
      Some(HostRewriteSpecifier::HostRewriteHeader(h)) => {
        HostRewrite::Header(h.to_ascii_lowercase().into_bytes())
      },
      Some(HostRewriteSpecifier::HostRewritePathRegex(r)) => {
        let (re, sub) = substitution(r)?;
        HostRewrite::PathRegex(re, sub)
      },
      Some(HostRewriteSpecifier::HostRewrite(f)) if f.is_empty() => HostRewrite::None,
      Some(HostRewriteSpecifier::HostRewrite(f)) => HostRewrite::Format(
        Format::parse(f, false)
          .map_err(|e| format!("Failed to create host rewrite formatter: {e}"))?,
      ),
      Some(HostRewriteSpecifier::AutoHostRewrite(v)) if !v.value => HostRewrite::None,
      Some(HostRewriteSpecifier::AutoHostRewrite(_)) => HostRewrite::Auto,
      Some(_) => return Err("this host rewrite is not supported yet".to_string()),
    };
    let mut upgrades: Vec<(String, bool)> = Vec::new();
    let mut connect = None;
    for u in &ra.upgrade_configs {
      let name = u.upgrade_type.to_ascii_lowercase();
      if upgrades.iter().any(|(n, _)| *n == name) {
        return Err(format!("Duplicate upgrade {}", u.upgrade_type));
      }
      if let Some(c) = &u.connect_config {
        // Either type's config serves both, as `connect_config_` does.
        if name == "connect" || name == "connect-udp" {
          use envoy_types::pb::envoy::config::core::v3::proxy_protocol_config::Version;
          connect = Some(ConnectConfig {
            proxy_protocol: c.proxy_protocol_config.as_ref().map(|p| {
              if p.version == Version::V2 as i32 {
                crate::proxy_protocol::Version::V2
              } else {
                crate::proxy_protocol::Version::V1
              }
            }),
            allow_post: c.allow_post,
          });
        } else {
          return Err(format!(
            "Non-CONNECT upgrade type {} has ConnectConfig",
            u.upgrade_type
          ));
        }
      }
      upgrades.push((name, u.enabled.as_ref().is_none_or(|v| v.value)));
    }
    Ok(Self {
      clusters,
      prefix_rewrite: (!ra.prefix_rewrite.is_empty()).then(|| ra.prefix_rewrite.clone()),
      regex_rewrite: ra.regex_rewrite.as_ref().map(substitution).transpose()?,
      path_format,
      path_rewrite,
      host_rewrite,
      append_x_forwarded_host: ra.append_x_forwarded_host,
      timeout_ms: ra.timeout.as_ref().map_or(DEFAULT_TIMEOUT_MS, millis),
      per_try_timeout_ms: retry_policy
        .as_ref()
        .map(|p| p.per_try_timeout.as_ref().map_or(0, millis)),
      per_try_idle_timeout_ms: retry_policy
        .as_ref()
        .map(|p| p.per_try_idle_timeout.as_ref().map_or(0, millis)),
      retry_policy: retry_policy.as_deref().map(RetryPolicy::new).transpose()?,
      hedge_on_per_try_timeout: ra.hedge_policy.as_ref().map(|p| p.hedge_on_per_try_timeout),
      idle_timeout_ms: ra.idle_timeout.as_ref().map(millis),
      flush_timeout_ms: ra.flush_timeout.as_ref().map(millis),
      max_stream_duration: ra.max_stream_duration.as_ref().map(|d| MaxStreamDuration {
        max_ms: d.max_stream_duration.as_ref().map(millis),
        header_max_ms: d.grpc_timeout_header_max.as_ref().map(millis),
        header_offset_ms: d.grpc_timeout_header_offset.as_ref().map(millis),
      }),
      cluster_not_found_status: match ClusterNotFoundResponseCode::try_from(
        ra.cluster_not_found_response_code,
      ) {
        Ok(ClusterNotFoundResponseCode::NotFound) => 404,
        Ok(ClusterNotFoundResponseCode::InternalServerError) => 500,
        _ => 503,
      },
      upgrades,
      connect,
      internal_redirect: internal_redirect::InternalRedirectPolicy::new(ra)?,
      mirrors: mirrors(&ra.request_mirror_policies)?,
      hash_policy: hash::HashPolicy::new(&ra.hash_policy)?,
      metadata_match: route_metadata.map(Message::encode_to_vec),
      high_priority: ra.priority == RoutingPriority::High as i32,
    })
  }
}

impl Redirect {
  fn new(r: &RedirectAction, path: &PathMatcher) -> Result<Self, String> {
    let status = match RedirectResponseCode::try_from(r.response_code) {
      Ok(RedirectResponseCode::MovedPermanently) => 301,
      Ok(RedirectResponseCode::Found) => 302,
      Ok(RedirectResponseCode::SeeOther) => 303,
      Ok(RedirectResponseCode::TemporaryRedirect) => 307,
      Ok(RedirectResponseCode::PermanentRedirect) => 308,
      _ => {
        return Err(format!(
          "unknown redirect response_code {}",
          r.response_code
        ))
      },
    };
    let mut redirect = Self {
      scheme: match &r.scheme_rewrite_specifier {
        Some(SchemeRewriteSpecifier::SchemeRedirect(s)) if !s.is_empty() => Some(s.clone()),
        Some(SchemeRewriteSpecifier::HttpsRedirect(true)) => Some("https".to_string()),
        _ => None,
      },
      host: (!r.host_redirect.is_empty()).then(|| r.host_redirect.clone()),
      port: (r.port_redirect != 0).then(|| format!(":{}", r.port_redirect)),
      strip_query: r.strip_query,
      status,
      ..Default::default()
    };
    match &r.path_rewrite_specifier {
      None => {},
      Some(PathRewriteSpecifier::PathRedirect(p)) => {
        if !p.is_empty() {
          redirect.path_has_query = p.contains('?');
          redirect.path = Some(p.clone());
        }
      },
      Some(PathRewriteSpecifier::PrefixRewrite(p))
        if !p.is_empty() && matches!(path, PathMatcher::Template(_)) =>
      {
        return Err("Cannot use redirect.prefix_rewrite with path_match_policy".to_string());
      },
      Some(PathRewriteSpecifier::PrefixRewrite(p)) => {
        if matches!(path, PathMatcher::Regex(_)) {
          return Err("prefix_rewrite is not supported with safe_regex".to_string());
        }
        redirect.prefix_rewrite = (!p.is_empty()).then(|| p.clone());
      },
      Some(PathRewriteSpecifier::RegexRewrite(r)) => {
        redirect.regex_rewrite = Some(substitution(r)?);
      },
      Some(PathRewriteSpecifier::PathRewrite(f)) => {
        redirect.path_format = (!f.is_empty())
          .then(|| Format::parse(f, true))
          .transpose()
          .map_err(|e| format!("Failed to create path_rewrite formatter: {e}"))?;
      },
      Some(_) => return Err("this redirect path rewrite is not supported yet".to_string()),
    }
    Ok(redirect)
  }
}

/// A `RedirectAction` that is no route's, as the custom response filter's redirect policy has
/// one: where it sends a request, which is `Http::Utility::newUriWithFormatter`.
pub struct RedirectUri(Redirect);

impl RedirectUri {
  /// `createRedirectConfig`: a redirect without a route has no matched path to rewrite.
  pub fn new(r: &RedirectAction) -> Result<Self, String> {
    match &r.path_rewrite_specifier {
      Some(PathRewriteSpecifier::RegexRewrite(_)) => {
        return Err("regex_rewrite is not supported for Custom Response".to_string())
      },
      Some(PathRewriteSpecifier::PrefixRewrite(_)) => {
        return Err("prefix_rewrite is not supported for Custom Response".to_string())
      },
      _ => {},
    }
    let redirect = Redirect::new(r, &PathMatcher::Prefix(String::new()))?;
    if let Some(path) = redirect.path.as_ref().filter(|p| p.contains('#')) {
      return Err(format!(
        "#fragment is not supported for custom response. Specified path_redirect is {path}"
      ));
    }
    Ok(Self(redirect))
  }

  /// The URI a request with `headers` is redirected to.
  pub fn uri(&self, headers: &HeaderMap, info: &StreamInfo) -> Vec<u8> {
    let formatted = self.0.path_format.as_ref().and_then(|format| {
      let path = format.format(&Context {
        request_headers: Some(headers),
        info,
        ..Context::default()
      });
      (!path.is_empty()).then(|| {
        let path = String::from_utf8_lossy(&path).into_owned();
        Redirect {
          path_has_query: path.contains('?'),
          path: Some(path),
          ..self.0.clone()
        }
      })
    });
    new_uri(Some(formatted.as_ref().unwrap_or(&self.0)), headers)
  }
}

/// A `RegexMatchAndSubstitute`, with the substitution's `\N` references in the `regex` crate's
/// syntax.
pub(crate) fn substitution(r: &RegexMatchAndSubstitute) -> Result<(Regex, String), String> {
  let pattern = r.pattern.as_ref().ok_or("regex rewrite has no pattern")?;
  crate::deprecated::regex_matcher(pattern)?;
  let re =
    Regex::new(&pattern.regex).map_err(|e| format!("invalid regex '{}': {e}", pattern.regex))?;
  let mut sub = String::new();
  let mut chars = r.substitution.chars().peekable();
  while let Some(c) = chars.next() {
    match c {
      '\\' => match chars.next() {
        Some(d) if d.is_ascii_digit() => sub.push_str(&format!("${{{d}}}")),
        Some(other) => sub.push(other),
        None => sub.push('\\'),
      },
      '$' => sub.push_str("$$"),
      c => sub.push(c),
    }
  }
  Ok((re, sub))
}

fn mirrors(
  policies: &[envoy_types::pb::envoy::config::route::v3::route_action::RequestMirrorPolicy],
) -> Result<Vec<mirror::MirrorPolicy>, String> {
  policies.iter().map(mirror::MirrorPolicy::new).collect()
}

/// A fractional percent as `numerator / denominator`.
pub(crate) fn fractional_percent(
  p: &envoy_types::pb::envoy::r#type::v3::FractionalPercent,
) -> (u64, u64) {
  let denominator = match DenominatorType::try_from(p.denominator) {
    Ok(DenominatorType::TenThousand) => 10_000,
    Ok(DenominatorType::Million) => 1_000_000,
    _ => 100,
  };
  (u64::from(p.numerator), denominator)
}

/// `HeaderUtility::getPortStart`: the last `:`, unless a `]` follows it. The port is not checked.
pub(crate) fn port_start(host: &str) -> Option<usize> {
  let i = host.rfind(':')?;
  (!host[i ..].contains(']')).then_some(i)
}

/// `PathUtil::removePathParameters`: drops each segment's `;parameters`.
fn remove_path_parameters(path: &str) -> Cow<'_, str> {
  if !path.contains(';') {
    return Cow::Borrowed(path);
  }
  let mut out = String::with_capacity(path.len());
  for (i, segment) in path.split('/').enumerate() {
    if i > 0 {
      out.push('/');
    }
    out.push_str(segment.split(';').next().unwrap_or(""));
  }
  Cow::Owned(out)
}

fn strip_query(path: &str) -> &str {
  // Both are ASCII, so the bytes are searched, which a search for characters is slower than.
  let end = path.bytes().position(|b| b == b'?' || b == b'#');
  &path[.. end.unwrap_or(path.len())]
}

/// A request's path, worked out once for all the routes that try it.
struct RequestPath<'a, 'c> {
  /// With its query.
  full: Option<&'a str>,
  /// Without its query.
  stripped: Option<&'a str>,
  /// What the routes match: without the query, and without its path parameters if they are
  /// ignored.
  path: Option<&'a str>,
  /// `path` in lower case, once a route needs it.
  folded: &'c std::cell::OnceCell<Cow<'a, str>>,
  /// The query parameters of `full`, once a route matches them.
  query: &'c std::cell::OnceCell<matcher::QueryPairs<'a>>,
  /// The request's cookies, once a route matches them.
  cookies: &'c std::cell::OnceCell<Vec<(&'a [u8], &'a [u8])>>,
}

impl<'a> RequestPath<'a, '_> {
  /// `path`, which is the request's, in lower case.
  fn lower(&self, path: &'a str) -> &str {
    self
      .folded
      .get_or_init(|| match path.bytes().any(|b| b.is_ascii_uppercase()) {
        true => Cow::Owned(path.to_ascii_lowercase()),
        false => Cow::Borrowed(path),
      })
  }
}

#[cfg(test)]
mod tests;
