//! An xDS match tree on request headers and filter state, as `source/common/matcher` evaluates
//! it: a virtual host's `matcher`, whose actions are routes (`RouteMatchAction` and
//! `RouteListMatchAction`), the matcher cluster specifier plugin's, whose actions name clusters,
//! the RBAC filter's, whose actions allow or deny and whose inputs may be the connection's
//! addresses and the stream's dynamic metadata as well, or the custom response filter's, whose
//! actions are responses and whose inputs may be the response's headers and status.

use super::matcher::{StringMatcher, ValueMatcher};
use crate::cel;
use crate::filter_state::FilterState;
use crate::filters::dynamic_modules::matcher as module_matcher;
use crate::headers::HeaderMap;
use crate::metadata::Step;
use crate::metrics::Counter;
use crate::request_headers::{Certificates, CidrRange};
use env::Config as EnvironmentVariable;
use envoy_types::pb::envoy::config::core::v3::Metadata;
use envoy_types::pb::envoy::config::route::v3::{Route as RouteProto, RouteList};
use envoy_types::pb::envoy::extensions::matching::common_inputs::environment_variable::v3 as env;
use envoy_types::pb::envoy::extensions::matching::common_inputs::network::v3::{
  dynamic_metadata_input,
  DestinationIpInput,
  DestinationPortInput,
  DirectSourceIpInput,
  DynamicMetadataInput,
  FilterStateInput,
  NetworkNamespaceInput,
  ServerNameInput,
  SourceIpInput,
  SourcePortInput,
  SourceTypeInput,
};
use envoy_types::pb::envoy::extensions::matching::common_inputs::ssl::v3::{
  DnsSanInput,
  SubjectInput,
  UriSanInput,
};
use envoy_types::pb::envoy::extensions::matching::http::dynamic_modules::v3 as module_inputs;
use envoy_types::pb::envoy::extensions::matching::input_matchers::consistent_hashing::v3 as hashing;
use envoy_types::pb::envoy::extensions::matching::input_matchers::dynamic_modules::v3 as modules;
use envoy_types::pb::envoy::extensions::matching::input_matchers::ip::v3::Ip;
use envoy_types::pb::envoy::extensions::matching::input_matchers::metadata::v3 as metadata_matcher;
use envoy_types::pb::envoy::extensions::matching::input_matchers::runtime_fraction::v3 as fraction;
use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
use envoy_types::pb::envoy::r#type::matcher::v3::{
  HttpRequestHeaderMatchInput,
  HttpRequestQueryParamMatchInput,
  HttpRequestTrailerMatchInput,
  HttpResponseHeaderMatchInput,
  HttpResponseLocalReplyMatchInput,
  HttpResponseStatusCodeClassMatchInput,
  HttpResponseStatusCodeMatchInput,
  HttpResponseTrailerMatchInput,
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
use envoy_types::pb::xds::r#type::v3::CelExpression;
use fraction::RuntimeFraction;
use hashing::ConsistentHashing;
use module_inputs::HttpDynamicModuleMatchInput;
use modules::DynamicModuleMatcher;
use prost::{Message, Name};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Adds a route of an action to the virtual host and returns its index.
pub type AddRoute<'a> = dyn FnMut(&RouteProto) -> Result<usize, String> + 'a;

/// Keeps what an action gives and returns its indexes.
pub type AddAction<'a> = dyn FnMut(&TypedExtensionConfig) -> Result<Vec<usize>, String> + 'a;

/// `xds.type.matcher.v3.CelMatcher`, which the generated types leave out.
#[derive(Clone, PartialEq, Message)]
pub struct CelMatcher {
  #[prost(message, optional, tag = "1")]
  pub expr_match: Option<CelExpression>,
  #[prost(string, tag = "2")]
  pub description: String,
}

pub const CEL_MATCHER: &str = "type.googleapis.com/xds.type.matcher.v3.CelMatcher";

/// `xds.type.matcher.v3.IPMatcher`, which the generated types leave out.
#[derive(Clone, PartialEq, Message)]
struct IpMatcher {
  #[prost(message, repeated, tag = "1")]
  range_matchers: Vec<IpRangeMatcher>,
}

/// `xds.type.matcher.v3.IPMatcher.IPRangeMatcher`.
#[derive(Clone, PartialEq, Message)]
struct IpRangeMatcher {
  #[prost(message, repeated, tag = "1")]
  ranges: Vec<envoy_types::pb::xds::core::v3::CidrRange>,
  #[prost(message, optional, tag = "2")]
  on_match: Option<OnMatchProto>,
  #[prost(bool, tag = "3")]
  exclusive: bool,
}

const IP_MATCHER: &str = "type.googleapis.com/xds.type.matcher.v3.IPMatcher";
/// `xds.type.matcher.v3.HttpAttributesCelMatchInput`, which has no fields.
pub const CEL_INPUT: &str = "type.googleapis.com/xds.type.matcher.v3.HttpAttributesCelMatchInput";

/// What a tree's inputs may be.
#[derive(Clone, Copy)]
pub enum Inputs {
  /// A route table's, which `RouteActionValidationVisitor` limits to request headers, filter
  /// state and dynamic modules.
  RouteTable,
  /// Any HTTP input, of which HCM v2 takes request headers, query parameters, filter state and
  /// `HttpDynamicModuleMatchInput`.
  Http,
  /// Any HTTP input, where HCM v2 also takes the connection's addresses, server name and
  /// certificates, and whether the client is local.
  Connection,
  /// The RBAC filter's, which its `ActionValidationVisitor` limits to the inputs a request has
  /// with its headers: of those HCM v2 takes request headers, filter state, the connection's
  /// addresses, server name and certificates, and dynamic metadata.
  Rbac,
  /// Any HTTP input, for a tree that is asked once the response's headers are there: HCM v2
  /// takes what it takes of a connection's, the response's headers and status, whether it is a
  /// local reply, and trailers, which are never there by then.
  Response,
}

/// What a tree's inputs read: `HttpMatchingData`.
#[derive(Clone, Copy)]
pub struct Data<'a> {
  pub headers: &'a HeaderMap,
  pub filter_state: Option<&'a FilterState>,
  /// What the network and metadata inputs read, for a tree that may have them.
  pub network: Option<&'a Network<'a>>,
  /// The response's headers, for a tree that may read them.
  pub response: Option<&'a HeaderMap>,
  /// The request's and the response's trailers, for a tree that may read them.
  pub request_trailers: Option<&'a HeaderMap>,
  pub response_trailers: Option<&'a HeaderMap>,
  /// The stream has no request headers, and `headers` are none: an input that reads them cannot
  /// tell, which is not the same as a header that is not there.
  pub request_missing: bool,
  /// What the stream knows, which the attributes of a CEL expression read.
  pub stream: Option<&'a crate::format::StreamInfo<'a>>,
}

/// The connection and the dynamic metadata of a stream, as `HttpMatchingData` has them: the
/// addresses are the stream's, which the connection manager may have set from the request.
#[derive(Clone, Copy)]
pub struct Network<'a> {
  pub local: Option<SocketAddr>,
  pub remote: Option<SocketAddr>,
  pub direct_remote: Option<SocketAddr>,
  pub server_name: &'a str,
  pub dynamic_metadata: &'a Metadata,
  /// The connection's certificates, if it is a TLS connection.
  pub certificates: Option<&'a Certificates>,
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Address {
  Local,
  Remote,
  DirectRemote,
}

#[derive(PartialEq, Debug)]
enum Input {
  /// `HttpRequestHeaderMatchInput`, by the lowercased header name.
  Header(Vec<u8>),
  /// `FilterStateInput`, by key.
  FilterState(String),
  /// `DestinationIPInput`, `SourceIPInput` and `DirectSourceIPInput`.
  Ip(Address),
  /// `DestinationPortInput` and `SourcePortInput`.
  Port(Address),
  /// `ServerNameInput`.
  ServerName,
  /// `UriSanInput`: the peer certificate's URI SANs, joined by commas.
  UriSan,
  /// `DnsSanInput`: the peer certificate's DNS SANs, joined by commas.
  DnsSan,
  /// `SubjectInput`: the peer certificate's subject.
  Subject,
  /// `DynamicMetadataInput`: the namespace and the keys of the path in it. Its value is no
  /// string, so only a metadata matcher matches it.
  DynamicMetadata(String, Vec<String>),
  /// `HttpResponseHeaderMatchInput`, by the lowercased header name.
  ResponseHeader(Vec<u8>),
  /// `HttpResponseStatusCodeMatchInput`: the status as a number.
  StatusCode,
  /// `HttpResponseStatusCodeClassMatchInput`: `1xx` to `5xx`.
  StatusCodeClass,
  /// `HttpRequestTrailerMatchInput`, by the lowercased trailer name.
  RequestTrailer(Vec<u8>),
  /// `HttpResponseTrailerMatchInput`, by the lowercased trailer name.
  ResponseTrailer(Vec<u8>),
  /// `HttpAttributesCelMatchInput`: the stream's attributes, which only a CEL matcher reads.
  Cel,
  /// `HttpDynamicModuleMatchInput`: the request's headers and the response's headers and
  /// trailers, which only a dynamic module matcher reads.
  DynamicModule,
  /// `HttpRequestQueryParamMatchInput`: the first value of the query parameter, decoded.
  QueryParam(Vec<u8>),
  /// `SourceTypeInput`: `local` for a peer on a loopback address or the local address's IP.
  SourceType,
  /// `HttpResponseLocalReplyMatchInput`: whether the response is not the upstream's, by its
  /// response code details.
  LocalReply,
  /// `envoy.matching.common_inputs.environment_variable`: the variable's value when the input was
  /// created, if it was set.
  Environment(Option<Vec<u8>>),
}

/// An HTTP input on its own, as a rate limit action takes one: what it reads of a request, which
/// has no response yet.
#[derive(Debug)]
pub struct RequestInput(Input);

impl RequestInput {
  /// The input of `config`, of those a tree of the connection's inputs takes.
  pub fn new(config: &TypedExtensionConfig) -> Result<Self, String> {
    if typed_value(config).0.is_empty() {
      return Err(unknown_extension(config));
    }
    data_input(config, Inputs::Connection).map(Self)
  }

  /// `DataInputGetResult::stringData`: the input's value, if it is available and a string.
  pub fn value<'a>(&'a self, data: Data<'a>) -> Option<Cow<'a, [u8]>> {
    if self.0.unavailable(data) {
      return None;
    }
    self.0.value(data)
  }
}

/// `Utility::getResponseStatusOrNullopt`.
pub fn status(response: &HeaderMap) -> Option<u64> {
  std::str::from_utf8(response.get(b":status")?)
    .ok()?
    .parse()
    .ok()
}

impl Network<'_> {
  fn address(&self, address: Address) -> Option<SocketAddr> {
    match address {
      Address::Local => self.local,
      Address::Remote => self.remote,
      Address::DirectRemote => self.direct_remote,
    }
  }
}

impl Input {
  /// `DataInput::get`: the header's values joined, the filter state object's serialization, or a
  /// part of an address as a string. An address that is not an IP address is no data.
  fn value<'a>(&'a self, data: Data<'a>) -> Option<Cow<'a, [u8]>> {
    let owned = |s: String| Some(Cow::Owned(s.into_bytes()));
    match self {
      Input::Header(name) => input_value(data.headers, name),
      Input::FilterState(key) => data.filter_state?.serialized(key).map(Cow::Owned),
      Input::Ip(a) => owned(data.network?.address(*a)?.ip().to_string()),
      Input::Port(a) => owned(data.network?.address(*a)?.port().to_string()),
      Input::ServerName => Some(data.network?.server_name)
        .filter(|name| !name.is_empty())
        .map(|name| Cow::Borrowed(name.as_bytes())),
      Input::UriSan | Input::DnsSan => {
        let c = data.network?.certificates?;
        let sans = match self {
          Input::UriSan => &c.peer_uri_sans,
          _ => &c.peer_dns_sans,
        };
        (!sans.is_empty()).then(|| Cow::Owned(sans.join(",").into_bytes()))
      },
      Input::Subject => Some(&data.network?.certificates?.peer_subject)
        .filter(|s| !s.is_empty())
        .map(|s| Cow::Borrowed(s.as_bytes())),
      Input::DynamicMetadata(..) | Input::Cel | Input::DynamicModule => None,
      Input::QueryParam(name) => {
        let path = data.headers.get(b":path")?;
        crate::filters::header_mutation::QueryParams::parse_and_decode(path)
          .first(name)
          .map(|v| Cow::Owned(v.to_vec()))
      },
      Input::SourceType => {
        let n = data.network?;
        let remote = n.remote?.ip();
        (remote.is_loopback() || n.local.is_some_and(|l| l.ip() == remote))
          .then_some(Cow::Borrowed(&b"local"[..]))
      },
      Input::LocalReply => {
        let details = data.stream?.response_code_details?;
        Some(Cow::Borrowed(
          if details == "via_upstream" {
            &b"false"[..]
          } else {
            &b"true"[..]
          },
        ))
      },
      Input::Environment(value) => value.as_deref().map(Cow::Borrowed),
      Input::RequestTrailer(name) => input_value(data.request_trailers?, name),
      Input::ResponseTrailer(name) => input_value(data.response_trailers?, name),
      Input::ResponseHeader(name) => input_value(data.response?, name),
      Input::StatusCode => owned(status(data.response?)?.to_string()),
      Input::StatusCodeClass => {
        let class: &[u8] = match status(data.response?)? {
          100 ..= 199 => b"1xx",
          200 ..= 299 => b"2xx",
          300 ..= 399 => b"3xx",
          400 ..= 499 => b"4xx",
          500 ..= 599 => b"5xx",
          _ => return None,
        };
        Some(Cow::Borrowed(class))
      },
    }
  }

  /// `DataAvailability::NotAvailable`: what the input reads is not there to be read, so a
  /// matcher of it can say neither yes nor no.
  fn unavailable(&self, data: Data) -> bool {
    match self {
      Input::Header(_) => data.request_missing,
      Input::QueryParam(_) => data.request_missing || data.headers.get(b":path").is_none(),
      Input::LocalReply => data
        .stream
        .is_none_or(|s| s.response_code_details.is_none()),
      Input::ResponseHeader(_) | Input::StatusCode | Input::StatusCodeClass => {
        data.response.is_none()
      },
      Input::RequestTrailer(_) => data.request_trailers.is_none(),
      Input::ResponseTrailer(_) => data.response_trailers.is_none(),
      // A connection that is not a TLS connection.
      Input::UriSan | Input::DnsSan | Input::Subject => {
        data.network.is_none_or(|n| n.certificates.is_none())
      },
      _ => false,
    }
  }

  /// The address an IP matcher reads: the connection's as it is, and any other string parsed
  /// as `parseInternetAddressNoThrow` parses it. A string that is no address is counted in
  /// `failed`, if there is one, unless it is empty.
  fn ip(&self, data: Data, failed: Option<&Counter>) -> Option<IpAddr> {
    if let Input::Ip(a) = self {
      return Some(data.network?.address(*a)?.ip());
    }
    let value = self.value(data).filter(|v| !v.is_empty())?;
    let ip = std::str::from_utf8(&value)
      .ok()
      .and_then(|s| s.parse().ok());
    if let (None, Some(failed)) = (ip, failed) {
      failed.inc();
    }
    ip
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
  /// `envoy.matching.custom_matchers.ip_range_matcher`: the ranges, each with the index of its
  /// range matcher, by the longest prefix length and then in their order; and the range
  /// matchers, whether each is exclusive and what it does.
  IpRange(Input, Vec<(CidrRange, usize)>, Vec<(bool, OnMatch)>),
}

struct OnMatch {
  then: Then,
}

enum Then {
  Tree(Box<MatchTree>),
  Actions(Vec<usize>),
}

enum Predicate {
  Single(Input, StringMatcher),
  /// `envoy.matching.matchers.ip`: the input is an address in one of the ranges. The counter is
  /// the matcher's `ip_parsing_failed`.
  Ip(Input, Vec<CidrRange>, Counter),
  /// `envoy.matching.matchers.metadata_matcher`: the value a `DynamicMetadataInput` reads
  /// matches, or does not if the matcher inverts.
  Metadata(Input, ValueMatcher, bool),
  /// `envoy.matching.matchers.cel_matcher`: the expression is true of the stream's attributes.
  Cel(cel::Program),
  /// `envoy.matching.matchers.consistent_hashing` and `runtime_fraction`: the xxHash64 of the
  /// input's value, with the seed, decides.
  Hashed(Input, u64, Hashed),
  /// `envoy.matching.matchers.dynamic_modules`: the module decides on what a
  /// `HttpDynamicModuleMatchInput` gives it.
  Module(Arc<module_matcher::MatcherConfig>),
  Or(Vec<Predicate>),
  And(Vec<Predicate>),
  Not(Box<Predicate>),
}

/// What decides on the hash of a `Predicate::Hashed`.
enum Hashed {
  /// The hash modulo `modulo` is at least `threshold`.
  Modulo { threshold: u32, modulo: u32 },
  /// `featureEnabled` of the runtime key and its default, with the hash for the random value.
  Runtime { key: String, default: (u64, u64) },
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
        let ip_range = match &tree.tree_type {
          Some(TreeType::CustomMatch(c)) => typed_value(c).0 == IP_MATCHER,
          _ => false,
        };
        if matches!(input, Input::Cel | Input::DynamicModule) {
          return Err(format!(
            "{}, currently only string type is supported in {}",
            unsupported_type(&input),
            if ip_range {
              "IP range matcher"
            } else {
              "map matcher"
            }
          ));
        }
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
          Some(TreeType::CustomMatch(c)) if ip_range => ip_range_tree(input, c, inputs, add)?,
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
    self.find(data).ok().flatten()
  }

  /// `evaluateMatch`: the indexes of the action the request matches, if any, or `None` when an
  /// input read what is not there yet, so that the match is not complete.
  pub fn evaluate(&self, data: Data) -> Option<Option<&[usize]>> {
    self.find(data).ok()
  }

  /// `MatchTree::match`: the action that matches, none, or the tree's inability to tell for want
  /// of what one of its inputs reads, which ends the match without an action.
  fn find(&self, data: Data) -> Result<Option<&[usize]>, UnableToMatch> {
    let on_no_match = || resolve(self.on_no_match.as_ref(), data);
    match &self.kind {
      Kind::Any => on_no_match(),
      Kind::List(matchers) => {
        // A predicate that reads the input that the one before it read takes what that one got:
        // a list is often of one header.
        let mut last: Option<(&Input, Option<Cow<[u8]>>)> = None;
        for (p, on_match) in matchers {
          let matches = match p {
            Predicate::Single(input, _) if input.unavailable(data) => return Err(UnableToMatch),
            Predicate::Single(input, m) => {
              if !last.as_ref().is_some_and(|(read, _)| *read == input) {
                last = Some((input, input.value(data)));
              }
              let value = last.as_ref().and_then(|(_, value)| value.as_deref());
              value.is_some_and(|value| m.matches(value))
            },
            _ => p.decide(data)?,
          };
          if !matches {
            continue;
          }
          if let Some(found) = resolve(Some(on_match), data)? {
            return Ok(Some(found));
          }
        }
        on_no_match()
      },
      Kind::Exact(input, _) | Kind::Prefix(input, _) | Kind::IpRange(input, ..)
        if input.unavailable(data) =>
      {
        Err(UnableToMatch)
      },
      Kind::Exact(input, children) => {
        let Some(value) = input.value(data) else {
          return on_no_match();
        };
        match resolve(children.get(&*value), data)? {
          Some(found) => Ok(Some(found)),
          None => on_no_match(),
        }
      },
      Kind::Prefix(input, children) => {
        let Some(value) = input.value(data) else {
          return on_no_match();
        };
        for (_, on_match) in children.iter().filter(|(k, _)| value.starts_with(k)) {
          if let Some(found) = resolve(Some(on_match), data)? {
            return Ok(Some(found));
          }
        }
        on_no_match()
      },
      // Past the range that matches first, an exclusive range matcher is not asked.
      Kind::IpRange(input, ranges, matchers) => {
        let Some(ip) = input.ip(data, None) else {
          return on_no_match();
        };
        let mut first = true;
        for (_, i) in ranges.iter().filter(|(range, _)| range.contains(ip)) {
          let (exclusive, on_match) = &matchers[*i];
          if !first && *exclusive {
            continue;
          }
          if let Some(found) = resolve(Some(on_match), data)? {
            return Ok(Some(found));
          }
          first = false;
        }
        on_no_match()
      },
    }
  }
}

/// `MatchState::UnableToMatch`: an input read what is not there to be read.
struct UnableToMatch;

/// `handleRecursionAndSkips`, without the skips of `keep_matching`, which no tree here may have.
fn resolve<'a>(
  on_match: Option<&'a OnMatch>,
  data: Data,
) -> Result<Option<&'a [usize]>, UnableToMatch> {
  match on_match.map(|o| &o.then) {
    Some(Then::Tree(tree)) => tree.find(data),
    Some(Then::Actions(actions)) => Ok(Some(actions)),
    None => Ok(None),
  }
}

/// `IpRangeMatcherFactoryBase::createCustomMatcherFactoryCb`.
fn ip_range_tree(
  input: Input,
  c: &TypedExtensionConfig,
  inputs: Inputs,
  add: &mut AddAction,
) -> Result<Kind, String> {
  let m = IpMatcher::decode(typed_value(c).1).map_err(|e| format!("matcher '{}': {e}", c.name))?;
  const FAILED: &str = "Proto constraint validation failed (IPMatcherValidationError.RangeMatchers";
  for (i, r) in m.range_matchers.iter().enumerate() {
    let cause = if r.ranges.is_empty() {
      "IPMatcher_IPRangeMatcherValidationError.Ranges: value must contain at least 1 item(s)"
        .to_string()
    } else if let Some((j, range)) = r.ranges.iter().enumerate().find(|(_, range)| {
      range.address_prefix.is_empty() || range.prefix_len.as_ref().is_some_and(|l| l.value > 128)
    }) {
      let reason = if range.address_prefix.is_empty() {
        "AddressPrefix: value length must be at least 1 characters"
      } else {
        "PrefixLen: value must be less than or equal to 128"
      };
      format!(
        "IPMatcher_IPRangeMatcherValidationError.Ranges[{j}]: embedded message failed validation \
         | caused by CidrRangeValidationError.{reason}"
      )
    } else {
      continue;
    };
    return Err(format!(
      "{FAILED}[{i}]: embedded message failed validation | caused by {cause})"
    ));
  }
  let mut matchers = Vec::with_capacity(m.range_matchers.len());
  for r in &m.range_matchers {
    let on_match = r.on_match.as_ref().ok_or("on_match has no on_match")?;
    matchers.push((r.exclusive, OnMatch::new(on_match, inputs, add)?));
  }
  let mut ranges = Vec::new();
  for (i, r) in m.range_matchers.iter().enumerate() {
    for range in &r.ranges {
      let length = range.prefix_len.as_ref().map_or(0, |l| l.value);
      ranges.push((length, i, CidrRange::new(&range.address_prefix, length)?));
    }
  }
  // The longest prefix first, and then in their order.
  ranges.sort_by_key(|&(length, i, _)| (std::cmp::Reverse(length), i));
  let ranges = ranges.into_iter().map(|(_, i, range)| (range, i)).collect();
  Ok(Kind::IpRange(input, ranges, matchers))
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
    // `validateOnMatch`. Envoy reports the violation for a route table and the RBAC filter's
    // tree. For the others it does not, and leaves this `on_match` and those after it without an
    // action instead, so that the tree no longer does what it says; HCM v2 rejects it there too.
    if o.keep_matching {
      let violation = "INVALID_ARGUMENT: keep_matching is not supported in this context";
      return Err(match inputs {
        Inputs::RouteTable => {
          format!("requirement violation while creating route match tree: {violation}")
        },
        Inputs::Rbac => {
          format!("requirement violation while creating RBAC match tree: {violation}")
        },
        Inputs::Http | Inputs::Connection | Inputs::Response => {
          format!("requirement violation while creating match tree: {violation}")
        },
      });
    }
    let then = match &o.on_match {
      Some(on_match::OnMatch::Matcher(m)) => {
        Then::Tree(Box::new(MatchTree::with_actions(m, inputs, add)?))
      },
      Some(on_match::OnMatch::Action(a)) => Then::Actions(add(a)?),
      Some(_) | None => return Err("on_match has neither a matcher nor an action".to_string()),
    };
    Ok(Self { then })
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
  unknown_extension_of(&a.name, type_url)
}

/// Envoy's error for an extension named `name` of a type it has no factory for.
pub fn unknown_extension_of(name: &str, type_url: &str) -> String {
  format!(
    "Didn't find a registered implementation for '{}' with type URL: '{}'",
    name,
    type_url
      .strip_prefix("type.googleapis.com/")
      .unwrap_or(type_url)
  )
}

const FILTER_STATE_INPUT: &str =
  "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.FilterStateInput";
/// `envoy.matching.inputs.dynamic_module_string_data_input`, which is alpha.
const DYNAMIC_MODULE_STRING_INPUT: &str =
  "type.googleapis.com/envoy.extensions.matching.http.dynamic_modules.v3.DynamicModuleDataInput";

/// An `HttpRequestHeaderMatchInput` or a `FilterStateInput`, the inputs HCM v2 takes of those
/// `RouteActionValidationVisitor` allows, or of any HTTP input. The `field` of a
/// `FilterStateInput` is not used, as the objects HCM v2 reads have no fields.
fn data_input(input: &TypedExtensionConfig, inputs: Inputs) -> Result<Input, String> {
  let any = input.typed_config.as_ref();
  let type_url = any.map_or("", |a| a.type_url.as_str());
  // A common input, which every tree takes: its validation is only of the inputs of a protocol.
  if type_url == EnvironmentVariable::type_url() {
    let e = EnvironmentVariable::decode(any.map_or(&[][..], |a| &a.value[..]))
      .map_err(|e| format!("input '{}': {e}", input.name))?;
    if e.name.is_empty() {
      return Err(
        "Proto constraint validation failed (ConfigValidationError.Name: value length must be at \
         least 1 characters)"
          .to_string(),
      );
    }
    // `getenv`, which finds no name with an `=` or a NUL.
    let value = (!e.name.contains(['=', '\0']))
      .then(|| std::env::var_os(&e.name))
      .flatten()
      .map(|v| v.into_encoded_bytes());
    return Ok(Input::Environment(value));
  }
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
    return Ok(Input::Header(header_name(
      "HttpRequestHeaderMatchInput",
      &h.header_name,
    )?));
  }
  // Envoy takes the input wherever it takes any HTTP input. HCM v2 takes it where it has the
  // stream to read the attributes of.
  if type_url == CEL_INPUT && matches!(inputs, Inputs::Rbac | Inputs::Response) {
    return Ok(Input::Cel);
  }
  if type_url == HttpRequestQueryParamMatchInput::type_url()
    && matches!(inputs, Inputs::Http | Inputs::Connection | Inputs::Response)
  {
    let q = HttpRequestQueryParamMatchInput::decode(any.map_or(&[][..], |a| &a.value[..]))
      .map_err(|e| format!("input '{}': {e}", input.name))?;
    if q.query_param.is_empty() {
      return Err("HttpRequestQueryParamMatchInput has no query_param".to_string());
    }
    return Ok(Input::QueryParam(q.query_param.into_bytes()));
  }
  if matches!(inputs, Inputs::Rbac) {
    return rbac_input(input, type_url);
  }
  if type_url == HttpDynamicModuleMatchInput::type_url() {
    return Ok(Input::DynamicModule);
  }
  if matches!(inputs, Inputs::Response) {
    if let Some(found) = response_input(input, type_url)? {
      return Ok(found);
    }
  }
  if let (Inputs::Connection | Inputs::Response, Some(found)) = (inputs, network_input(type_url)) {
    return Ok(found);
  }
  if matches!(inputs, Inputs::Http | Inputs::Connection | Inputs::Response) {
    return Err(format!("match tree input {type_url} is not supported yet"));
  }
  if type_url == DYNAMIC_MODULE_STRING_INPUT {
    return Err(format!(
      "route match tree input {type_url} is not supported yet"
    ));
  }
  Err(format!(
    "requirement violation while creating route match tree: INVALID_ARGUMENT: Route table can \
     only match on request headers, saw {type_url}"
  ))
}

/// The lowercased `header_name` of an input of `kind`, which must not have a NUL, a CR or an LF.
fn header_name(kind: &str, name: &str) -> Result<Vec<u8>, String> {
  if name.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
    return Err(format!(
      "Proto constraint validation failed ({kind}ValidationError.HeaderName: value does not match \
       regex pattern \"^[^\\x00\\n\\r]*$\")"
    ));
  }
  Ok(name.to_ascii_lowercase().into_bytes())
}

/// An input of the response: a header, the status code or its class, or a trailer.
fn response_input(input: &TypedExtensionConfig, type_url: &str) -> Result<Option<Input>, String> {
  let (_, value) = typed_value(input);
  Ok(Some(
    if type_url == HttpResponseHeaderMatchInput::type_url() {
      let h = HttpResponseHeaderMatchInput::decode(value)
        .map_err(|e| format!("input '{}': {e}", input.name))?;
      Input::ResponseHeader(header_name("HttpResponseHeaderMatchInput", &h.header_name)?)
    } else if type_url == HttpResponseStatusCodeMatchInput::type_url() {
      Input::StatusCode
    } else if type_url == HttpResponseStatusCodeClassMatchInput::type_url() {
      Input::StatusCodeClass
    } else if type_url == HttpResponseLocalReplyMatchInput::type_url() {
      Input::LocalReply
    } else if type_url == HttpRequestTrailerMatchInput::type_url() {
      let h = HttpRequestTrailerMatchInput::decode(value)
        .map_err(|e| format!("input '{}': {e}", input.name))?;
      Input::RequestTrailer(header_name("HttpRequestTrailerMatchInput", &h.header_name)?)
    } else if type_url == HttpResponseTrailerMatchInput::type_url() {
      let h = HttpResponseTrailerMatchInput::decode(value)
        .map_err(|e| format!("input '{}': {e}", input.name))?;
      Input::ResponseTrailer(header_name(
        "HttpResponseTrailerMatchInput",
        &h.header_name,
      )?)
    } else {
      return Ok(None);
    },
  ))
}

/// An input of the connection: one of its addresses, a port of one, or its server name.
fn network_input(type_url: &str) -> Option<Input> {
  let network = [
    (DestinationIpInput::type_url(), Input::Ip(Address::Local)),
    (
      DestinationPortInput::type_url(),
      Input::Port(Address::Local),
    ),
    (SourceIpInput::type_url(), Input::Ip(Address::Remote)),
    (SourcePortInput::type_url(), Input::Port(Address::Remote)),
    (
      DirectSourceIpInput::type_url(),
      Input::Ip(Address::DirectRemote),
    ),
    (ServerNameInput::type_url(), Input::ServerName),
    (UriSanInput::type_url(), Input::UriSan),
    (DnsSanInput::type_url(), Input::DnsSan),
    (SubjectInput::type_url(), Input::Subject),
    (SourceTypeInput::type_url(), Input::SourceType),
  ];
  network
    .into_iter()
    .find(|(url, _)| url == type_url)
    .map(|(_, found)| found)
}

/// A network input or a `DynamicMetadataInput`, the inputs HCM v2 takes of those the RBAC
/// filter's `ActionValidationVisitor` allows besides request headers and filter state. It allows
/// no input outside its list, as no input factory says by when its data is there.
fn rbac_input(input: &TypedExtensionConfig, type_url: &str) -> Result<Input, String> {
  if let Some(found) = network_input(type_url).filter(|i| *i != Input::SourceType) {
    return Ok(found);
  }
  if type_url == NetworkNamespaceInput::type_url() {
    return Err(format!(
      "RBAC match tree input {type_url} is not supported yet"
    ));
  }
  if type_url != DynamicMetadataInput::type_url() {
    return Err(format!(
      "requirement violation while creating RBAC match tree: INVALID_ARGUMENT: RBAC HTTP filter \
       cannot match on '{type_url}'"
    ));
  }
  let (_, value) = typed_value(input);
  let d =
    DynamicMetadataInput::decode(value).map_err(|e| format!("input '{}': {e}", input.name))?;
  if d.filter.is_empty() {
    return Err("DynamicMetadataInput has no filter".to_string());
  }
  if d.path.is_empty() {
    return Err("DynamicMetadataInput has no path".to_string());
  }
  let path = d
    .path
    .into_iter()
    .map(|segment| match segment.segment {
      Some(dynamic_metadata_input::path_segment::Segment::Key(key)) if !key.is_empty() => Ok(key),
      _ => Err("DynamicMetadataInput path segment has no key".to_string()),
    })
    .collect::<Result<_, _>>()?;
  Ok(Input::DynamicMetadata(d.filter, path))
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

  /// `FieldMatcher::match`: whether the predicate matches, unless it cannot tell.
  fn decide(&self, data: Data) -> Result<bool, UnableToMatch> {
    match self {
      Self::Cel(program) => {
        let Some(info) = data.stream else {
          return Ok(false);
        };
        let context = crate::format::Context {
          request_headers: (!data.request_missing).then_some(data.headers),
          request_trailers: None,
          response_headers: data.response,
          response_trailers: None,
          local_reply_body: &[],
          info,
        };
        // `CelInputMatcher::match`: an expression that is not true and read a response that is
        // not there yet cannot tell.
        match program.decide(&context) {
          (false, true) if data.response.is_none() => Err(UnableToMatch),
          (matched, _) => Ok(matched),
        }
      },
      Self::Single(input, _)
      | Self::Ip(input, ..)
      | Self::Metadata(input, ..)
      | Self::Hashed(input, ..)
        if input.unavailable(data) =>
      {
        Err(UnableToMatch)
      },
      // One that matches is enough, whatever the others cannot tell.
      Self::Or(list) => {
        let mut unable = false;
        for p in list {
          match p.decide(data) {
            Ok(true) => return Ok(true),
            Ok(false) => {},
            Err(UnableToMatch) => unable = true,
          }
        }
        if unable {
          Err(UnableToMatch)
        } else {
          Ok(false)
        }
      },
      Self::And(list) => {
        for p in list {
          if !p.decide(data)? {
            return Ok(false);
          }
        }
        Ok(true)
      },
      Self::Not(p) => Ok(!p.decide(data)?),
      _ => Ok(self.matches(data)),
    }
  }

  fn matches(&self, data: Data) -> bool {
    match self {
      Self::Single(input, m) => input.value(data).is_some_and(|v| m.matches(&v)),
      Self::Ip(input, ranges, failed) => input
        .ip(data, Some(failed))
        .is_some_and(|ip| ranges.iter().any(|r| r.contains(ip))),
      Self::Hashed(input, seed, hashed) => input.value(data).is_some_and(|value| {
        let hash = super::hash::xxh64(&value, *seed);
        match hashed {
          Hashed::Modulo { threshold, modulo } => {
            hash % u64::from(*modulo) >= u64::from(*threshold)
          },
          Hashed::Runtime { key, default } => crate::runtime::fraction_enabled(key, *default, hash),
        }
      }),
      Self::Metadata(Input::DynamicMetadata(filter, path), m, invert) => {
        let Some(network) = data.network else {
          return false;
        };
        let path: smallvec::SmallVec<[_; 4]> = path
          .iter()
          .map(|key| Step::Key(Cow::Borrowed(key.as_str())))
          .collect();
        m.matches(crate::metadata::lookup(
          network.dynamic_metadata,
          filter,
          &path,
        )) ^ invert
      },
      // What another input reads is no metadata value.
      Self::Metadata(..) => false,
      Self::Cel(_) => self.decide(data).unwrap_or(false),
      Self::Module(m) => m.matches(
        (!data.request_missing).then_some(data.headers),
        data.response,
        data.response_trailers,
      ),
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
      let m = string_matcher(m)?;
      if matches!(input, Input::Cel | Input::DynamicModule) {
        return Err(unsupported_type(&input));
      }
      Ok(Predicate::Single(input, m))
    },
    Some(single_predicate::Matcher::CustomMatch(c)) => custom_match(input, c),
    Some(_) | None => Err("single_predicate has no matcher".to_string()),
  }
}

/// `SingleFieldMatcher::create`'s error for a matcher that does not read what its input gives:
/// the stream's attributes, or a string as every other input gives.
fn unsupported_type(input: &Input) -> String {
  let kind = match input {
    Input::Cel => "cel_data_input",
    Input::DynamicModule => "dynamic_module_data_input",
    _ => "string",
  };
  format!("Unsupported data input type: {kind}")
}

/// The input matchers of Envoy's: the IP, metadata, CEL, consistent hashing, runtime fraction
/// and dynamic module matchers.
fn custom_match(input: Input, c: &TypedExtensionConfig) -> Result<Predicate, String> {
  let (type_url, value) = typed_value(c);
  let decode_error = |e: prost::DecodeError| format!("matcher '{}': {e}", c.name);
  if type_url == CEL_MATCHER {
    let m = CelMatcher::decode(value).map_err(decode_error)?;
    let Some(expression) = &m.expr_match else {
      return Err(
        "Proto constraint validation failed (CelMatcherValidationError.ExprMatch: value is \
         required)"
          .to_string(),
      );
    };
    let program = cel::Program::of_xds(expression, cel::Options::default())
      .map_err(|e| format!("failed to create an expression: {e}"))?;
    if input != Input::Cel {
      return Err(unsupported_type(&input));
    }
    return Ok(Predicate::Cel(program));
  }
  if type_url == DynamicModuleMatcher::type_url() {
    if input != Input::DynamicModule {
      return Err(unsupported_type(&input));
    }
    return Ok(Predicate::Module(module_matcher::new(value)?));
  }
  if matches!(input, Input::Cel | Input::DynamicModule)
    && [
      Ip::type_url(),
      metadata_matcher::Metadata::type_url(),
      ConsistentHashing::type_url(),
      RuntimeFraction::type_url(),
    ]
    .contains(&type_url.to_string())
  {
    return Err(unsupported_type(&input));
  }
  if type_url == ConsistentHashing::type_url() {
    let h = ConsistentHashing::decode(value).map_err(decode_error)?;
    if h.modulo == 0 {
      return Err(
        "Proto constraint validation failed (ConsistentHashingValidationError.Modulo: value must \
         be greater than 0)"
          .to_string(),
      );
    }
    if h.threshold > h.modulo {
      return Err(format!(
        "threshold cannot be greater than modulo: {} > {}",
        h.threshold, h.modulo
      ));
    }
    let hashed = Hashed::Modulo {
      threshold: h.threshold,
      modulo: h.modulo,
    };
    return Ok(Predicate::Hashed(input, h.seed, hashed));
  }
  if type_url == RuntimeFraction::type_url() {
    let r = RuntimeFraction::decode(value).map_err(decode_error)?;
    const FAILED: &str =
      "Proto constraint validation failed (RuntimeFractionValidationError.RuntimeFraction:";
    let Some(fraction) = &r.runtime_fraction else {
      return Err(format!("{FAILED} value is required)"));
    };
    let Some(default) = &fraction.default_value else {
      return Err(format!(
        "{FAILED} embedded message failed validation | caused by \
         RuntimeFractionalPercentValidationError.DefaultValue: value is required)"
      ));
    };
    crate::runtime::declare_integer(&fraction.runtime_key);
    let hashed = Hashed::Runtime {
      key: fraction.runtime_key.clone(),
      default: super::fractional_percent(default),
    };
    return Ok(Predicate::Hashed(input, r.seed, hashed));
  }
  if type_url == Ip::type_url() {
    let ip = Ip::decode(value).map_err(decode_error)?;
    if ip.cidr_ranges.is_empty() {
      return Err("IP matcher has no cidr_ranges".to_string());
    }
    if ip.stat_prefix.is_empty() {
      return Err("IP matcher has no stat_prefix".to_string());
    }
    let ranges = ip
      .cidr_ranges
      .iter()
      .map(|r| {
        CidrRange::new(
          &r.address_prefix,
          r.prefix_len.as_ref().map_or(0, |l| l.value),
        )
      })
      .collect::<Result<_, _>>()?;
    // `statPrefixJoin`.
    let dot = if ip.stat_prefix.ends_with('.') {
      ""
    } else {
      "."
    };
    let failed = Counter::define(&format!("{}{dot}ip_parsing_failed", ip.stat_prefix));
    return Ok(Predicate::Ip(input, ranges, failed));
  }
  if type_url == metadata_matcher::Metadata::type_url() {
    let m = metadata_matcher::Metadata::decode(value).map_err(decode_error)?;
    let value = m.value.as_ref().ok_or("metadata matcher has no value")?;
    return Ok(Predicate::Metadata(
      input,
      ValueMatcher::new(value)?,
      m.invert,
    ));
  }
  Err(format!(
    "single_predicate custom_match '{}' is not supported yet",
    c.name
  ))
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
  use envoy_types::pb::envoy::config::core::v3::CidrRange as CidrRangeProto;
  use envoy_types::pb::envoy::r#type::matcher::v3::value_matcher::MatchPattern as ValuePattern;
  use envoy_types::pb::envoy::r#type::matcher::v3::ValueMatcher as ValueMatcherProto;
  use envoy_types::pb::google::protobuf::value::Kind;
  use envoy_types::pb::google::protobuf::{Any, Struct, UInt32Value, Value};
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
    build_as(m, Inputs::RouteTable)
  }

  /// A tree of routes that takes the inputs of `inputs`.
  fn build_as(m: &Matcher, inputs: Inputs) -> Result<(MatchTree, Vec<String>), String> {
    let mut names = Vec::new();
    let tree = MatchTree::with_actions(m, inputs, &mut |a| {
      route_action(a, &mut |r| {
        names.push(r.name.clone());
        Ok(names.len() - 1)
      })
    })?;
    Ok((tree, names))
  }

  fn picks(m: &Matcher, headers: &[(&str, &str)]) -> Option<Vec<String>> {
    picks_as(m, Inputs::RouteTable, headers)
  }

  fn picks_as(m: &Matcher, inputs: Inputs, headers: &[(&str, &str)]) -> Option<Vec<String>> {
    let (tree, names) = build_as(m, inputs).unwrap();
    let mut h = HeaderMap::new();
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    tree
      .actions(Data {
        headers: &h,
        filter_state: None,
        network: None,
        response: None,
        request_missing: false,
        request_trailers: None,
        response_trailers: None,
        stream: None,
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
          network: None,
          response: None,
          request_missing: false,
          request_trailers: None,
          response_trailers: None,
          stream: None,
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
  fn nested_matchers() {
    let m = list(
      vec![
        (
          exact("x-a", "1"),
          nested(list(vec![(exact("x-b", "1"), route("nested"))], None)),
        ),
        (exact("x-a", "1"), route("last")),
      ],
      None,
    );
    assert_eq!(picks(&m, &[("x-a", "1"), ("x-b", "1")]), names(&["nested"]));
    assert_eq!(picks(&m, &[("x-a", "1")]), names(&["last"]));
    assert_eq!(picks(&m, &[]), None);
  }

  #[test]
  fn keep_matching_is_rejected() {
    let trees = [
      list(vec![(exact("x-a", "1"), skipped(route("a")))], None),
      list(
        vec![(exact("x-a", "1"), route("a"))],
        Some(skipped(route("b"))),
      ),
      list(
        vec![(
          exact("x-a", "1"),
          skipped(nested(list(vec![(exact("x-c", "1"), route("c"))], None))),
        )],
        None,
      ),
      list(
        vec![(
          exact("x-a", "1"),
          nested(list(vec![(exact("x-c", "1"), skipped(route("c")))], None)),
        )],
        None,
      ),
      tree("x-a", false, vec![("1", skipped(route("a")))], None),
    ];
    for (inputs, kind) in [
      (Inputs::RouteTable, "route match tree"),
      (Inputs::Rbac, "RBAC match tree"),
      (Inputs::Http, "match tree"),
      (Inputs::Connection, "match tree"),
    ] {
      for m in &trees {
        assert_eq!(
          build_as(m, inputs).err().unwrap(),
          format!(
            "requirement violation while creating {kind}: INVALID_ARGUMENT: keep_matching is not \
             supported in this context"
          )
        );
      }
    }
  }

  /// A predicate of an input other than a header.
  pub(crate) fn single(
    input: TypedExtensionConfig,
    matcher: single_predicate::Matcher,
  ) -> PredicateProto {
    with(|p: &mut PredicateProto| {
      p.match_type = Some(MatchType::SinglePredicate(with(
        |s: &mut SinglePredicate| {
          s.input = Some(input);
          s.matcher = Some(matcher);
        },
      )))
    })
  }

  pub(crate) fn input<M: Message + Name>(m: &M) -> TypedExtensionConfig {
    typed("i", M::type_url(), m.encode_to_vec())
  }

  pub(crate) fn is(value: &str) -> single_predicate::Matcher {
    single_predicate::Matcher::ValueMatch(with(|m: &mut XdsStringMatcher| {
      m.match_pattern = Some(XdsPattern::Exact(value.to_string()))
    }))
  }

  fn in_ranges(ranges: &[(&str, u32)]) -> single_predicate::Matcher {
    let ip = with(|ip: &mut Ip| {
      ip.stat_prefix = "ip".to_string();
      ip.cidr_ranges = ranges
        .iter()
        .map(|(prefix, len)| {
          with(|r: &mut CidrRangeProto| {
            r.address_prefix = prefix.to_string();
            r.prefix_len = Some(with(|l: &mut UInt32Value| l.value = *len));
          })
        })
        .collect();
    });
    single_predicate::Matcher::CustomMatch(input(&ip))
  }

  fn metadata_is(value: &str, invert: bool) -> single_predicate::Matcher {
    let m = with(|m: &mut metadata_matcher::Metadata| {
      m.value = Some(with(|v: &mut ValueMatcherProto| {
        v.match_pattern = Some(ValuePattern::StringMatch(with(
          |s: &mut StringMatcherProto| {
            s.match_pattern = Some(MatchPattern::Exact(value.to_string()))
          },
        )))
      }));
      m.invert = invert;
    });
    single_predicate::Matcher::CustomMatch(input(&m))
  }

  fn dynamic_metadata(filter: &str, path: &[&str]) -> TypedExtensionConfig {
    input(&with(|d: &mut DynamicMetadataInput| {
      d.filter = filter.to_string();
      d.path = path
        .iter()
        .map(|key| {
          with(|s: &mut dynamic_metadata_input::PathSegment| {
            s.segment = Some(dynamic_metadata_input::path_segment::Segment::Key(
              key.to_string(),
            ))
          })
        })
        .collect();
    }))
  }

  /// The metadata `{filter: {key: {inner: value}}}`.
  fn nested_metadata(filter: &str, key: &str, inner: &str, value: &str) -> Metadata {
    let string = with(|v: &mut Value| v.kind = Some(Kind::StringValue(value.to_string())));
    let object =
      |key: &str, v: Value| with(|s: &mut Struct| drop(s.fields.insert(key.to_string(), v)));
    let inner = with(|v: &mut Value| v.kind = Some(Kind::StructValue(object(inner, string))));
    with(|m: &mut Metadata| {
      m.filter_metadata
        .insert(filter.to_string(), object(key, inner));
    })
  }

  /// Whether the RBAC filter's tree of the one predicate matches the connection.
  fn rbac_matches(p: PredicateProto, headers: &[(&str, &str)], network: &Network) -> bool {
    let (tree, _) = build_as(&list(vec![(p, route("r"))], None), Inputs::Rbac).unwrap();
    let mut h = HeaderMap::new();
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    tree
      .actions(Data {
        headers: &h,
        filter_state: None,
        network: Some(network),
        response: None,
        request_missing: false,
        request_trailers: None,
        response_trailers: None,
        stream: None,
      })
      .is_some()
  }

  fn network<'a>(server_name: &'a str, dynamic_metadata: &'a Metadata) -> Network<'a> {
    Network {
      local: Some("10.0.0.1:443".parse().unwrap()),
      remote: Some("192.0.2.7:5000".parse().unwrap()),
      direct_remote: Some("[2001:db8::9]:6000".parse().unwrap()),
      server_name,
      dynamic_metadata,
      certificates: None,
    }
  }

  #[test]
  fn network_inputs() {
    let none = Metadata::default();
    let n = network("sni.example", &none);
    let matches =
      |i: TypedExtensionConfig, value: &str| rbac_matches(single(i, is(value)), &[], &n);
    assert!(matches(input(&DestinationIpInput::default()), "10.0.0.1"));
    assert!(!matches(input(&DestinationIpInput::default()), "192.0.2.7"));
    assert!(matches(input(&DestinationPortInput::default()), "443"));
    assert!(matches(input(&SourceIpInput::default()), "192.0.2.7"));
    assert!(matches(input(&SourcePortInput::default()), "5000"));
    assert!(matches(
      input(&DirectSourceIpInput::default()),
      "2001:db8::9"
    ));
    assert!(!matches(
      input(&DirectSourceIpInput::default()),
      "192.0.2.7"
    ));
    assert!(matches(input(&ServerNameInput::default()), "sni.example"));
    assert!(!matches(
      input(&ServerNameInput::default()),
      "other.example"
    ));

    // An address the connection has not, and a server name it did not ask for, are no data.
    let unknown = Network {
      local: None,
      remote: None,
      direct_remote: None,
      server_name: "",
      dynamic_metadata: &none,
      certificates: None,
    };
    for i in [
      input(&DestinationIpInput::default()),
      input(&DestinationPortInput::default()),
      input(&SourceIpInput::default()),
      input(&SourcePortInput::default()),
      input(&DirectSourceIpInput::default()),
      input(&ServerNameInput::default()),
    ] {
      assert!(!rbac_matches(single(i.clone(), is("")), &[], &unknown));
      assert!(rbac_matches(not(single(i, is(""))), &[], &unknown));
    }

    // Not every tree takes them.
    let m = list(
      vec![(
        single(input(&SourceIpInput::default()), is("192.0.2.7")),
        route("r"),
      )],
      None,
    );
    for inputs in [Inputs::RouteTable, Inputs::Http] {
      assert!(build_as(&m, inputs).is_err());
    }
    let (tree, _) = build_as(&m, Inputs::Connection).unwrap();
    let h = HeaderMap::new();
    let data = |network| Data {
      headers: &h,
      filter_state: None,
      network,
      response: None,
      request_missing: false,
      request_trailers: None,
      response_trailers: None,
      stream: None,
    };
    assert!(tree.actions(data(Some(&n))).is_some());
    assert!(tree.actions(data(Some(&unknown))).is_none());
    assert!(tree.actions(data(None)).is_none());
    // Dynamic metadata is the RBAC filter's alone.
    let m = list(
      vec![(single(dynamic_metadata("f", &["a"]), is("x")), route("r"))],
      None,
    );
    assert_eq!(
      build_as(&m, Inputs::Connection).err().unwrap(),
      format!(
        "match tree input {} is not supported yet",
        DynamicMetadataInput::type_url()
      )
    );
  }

  /// A range matcher's ranges, whether it is exclusive, and what it does.
  type RangeEntry<'a> = (&'a [(&'a str, u32)], bool, OnMatchProto);

  /// A tree of `envoy.matching.custom_matchers.ip_range_matcher` on the `x-ip` header.
  fn ip_range(entries: Vec<RangeEntry>, on_no_match: Option<OnMatchProto>) -> Matcher {
    let m = IpMatcher {
      range_matchers: entries
        .into_iter()
        .map(|(ranges, exclusive, on_match)| IpRangeMatcher {
          ranges: ranges
            .iter()
            .map(|(prefix, len)| {
              with(|r: &mut envoy_types::pb::xds::core::v3::CidrRange| {
                r.address_prefix = prefix.to_string();
                r.prefix_len = Some(with(|l: &mut UInt32Value| l.value = *len));
              })
            })
            .collect(),
          on_match: Some(on_match),
          exclusive,
        })
        .collect(),
    };
    with(|t: &mut Matcher| {
      t.matcher_type = Some(MatcherType::MatcherTree(with(|t: &mut MatcherTree| {
        t.input = Some(header("x-ip"));
        t.tree_type = Some(TreeType::CustomMatch(typed(
          "ip",
          IP_MATCHER.to_string(),
          m.encode_to_vec(),
        )));
      })));
      t.on_no_match = on_no_match.map(Box::new);
    })
  }

  #[test]
  fn ip_range_trees() {
    let m = ip_range(
      vec![
        (&[("10.0.0.0", 8)], false, route("wide")),
        (
          &[("10.1.0.0", 16), ("2001:db8::", 32)],
          false,
          route("narrow"),
        ),
      ],
      Some(route("none")),
    );
    // The longest prefix that has the address, whatever the order.
    assert_eq!(picks(&m, &[("x-ip", "10.1.2.3")]), names(&["narrow"]));
    assert_eq!(picks(&m, &[("x-ip", "10.2.2.3")]), names(&["wide"]));
    assert_eq!(picks(&m, &[("x-ip", "2001:db8::1")]), names(&["narrow"]));
    for none in ["192.0.2.1", "::ffff:10.1.2.3", "10.1.2.3:80", "nothing", ""] {
      assert_eq!(picks(&m, &[("x-ip", none)]), names(&["none"]), "{none}");
    }
    assert_eq!(picks(&m, &[]), names(&["none"]));

    // A range whose matcher does not match leaves the address to the shorter ranges, of which
    // an exclusive one is not asked then.
    let inner = || nested(list(vec![(exact("x-a", "1"), route("narrow"))], None));
    let fallback = |exclusive| {
      ip_range(
        vec![
          (&[("10.0.0.0", 8)], exclusive, route("wide")),
          (&[("10.1.0.0", 16)], false, inner()),
        ],
        None,
      )
    };
    let a = [("x-ip", "10.1.2.3"), ("x-a", "1")];
    assert_eq!(picks(&fallback(false), &a), names(&["narrow"]));
    assert_eq!(picks(&fallback(false), &a[.. 1]), names(&["wide"]));
    assert_eq!(picks(&fallback(true), &a[.. 1]), None);
    assert_eq!(
      picks(&fallback(true), &[("x-ip", "10.2.2.3")]),
      names(&["wide"])
    );
    // Of ranges of one length, the one declared first.
    let same = ip_range(
      vec![
        (&[("10.0.0.0", 8)], false, route("a")),
        (&[("10.9.9.9", 8)], false, route("b")),
      ],
      None,
    );
    assert_eq!(picks(&same, &[("x-ip", "10.0.0.1")]), names(&["a"]));

    let error = |m: Matcher| build(&m).err().unwrap();
    assert_eq!(
      error(ip_range(vec![(&[], false, route("a"))], None)),
      "Proto constraint validation failed (IPMatcherValidationError.RangeMatchers[0]: embedded \
       message failed validation | caused by IPMatcher_IPRangeMatcherValidationError.Ranges: \
       value must contain at least 1 item(s))"
    );
    assert_eq!(
      error(ip_range(vec![(&[("nope", 8)], false, route("a"))], None)),
      "malformed IP address: nope"
    );
    assert!(error(ip_range(
      vec![(&[("10.0.0.0", 129)], false, route("a"))],
      None
    ))
    .contains("CidrRangeValidationError.PrefixLen: value must be less than or equal to 128"));
  }

  #[test]
  fn hashing_matchers() {
    let hash = super::super::hash::xxh64(b"user-1", 7) % 100;
    let consistent = |threshold: u32, modulo: u32| {
      let m = with(|h: &mut ConsistentHashing| {
        h.threshold = threshold;
        h.modulo = modulo;
        h.seed = 7;
      });
      list(
        vec![(
          single(
            header("x-user"),
            single_predicate::Matcher::CustomMatch(input(&m)),
          ),
          route("in"),
        )],
        None,
      )
    };
    let user = [("x-user", "user-1")];
    assert_eq!(picks(&consistent(hash as u32, 100), &user), names(&["in"]));
    assert_eq!(picks(&consistent(hash as u32 + 1, 100), &user), None);
    assert_eq!(picks(&consistent(0, 100), &[]), None);
    let error = |m: Matcher| build(&m).err().unwrap();
    assert_eq!(
      error(consistent(101, 100)),
      "threshold cannot be greater than modulo: 101 > 100"
    );
    assert!(error(consistent(0, 0)).contains("Modulo: value must be greater than 0"));

    // A runtime key that is not set leaves it to the default percentage.
    let fraction = |numerator: u32, default: bool| {
      let m = with(|r: &mut RuntimeFraction| {
        r.seed = 7;
        r.runtime_fraction = Some(with(
          |f: &mut envoy_types::pb::envoy::config::core::v3::RuntimeFractionalPercent| {
            f.runtime_key = "hcm.test.unset".to_string();
            f.default_value = default.then(|| {
              with(
                |p: &mut envoy_types::pb::envoy::r#type::v3::FractionalPercent| {
                  p.numerator = numerator
                },
              )
            });
          },
        ));
      });
      list(
        vec![(
          single(
            header("x-user"),
            single_predicate::Matcher::CustomMatch(input(&m)),
          ),
          route("in"),
        )],
        None,
      )
    };
    assert_eq!(
      picks(&fraction(hash as u32 + 1, true), &user),
      names(&["in"])
    );
    assert_eq!(picks(&fraction(hash as u32, true), &user), None);
    assert!(error(fraction(0, false)).contains("DefaultValue: value is required"));
  }

  #[test]
  fn environment_variable_input() {
    let variable = |name: &str| {
      input(&with(|c: &mut EnvironmentVariable| {
        c.name = name.to_string()
      }))
    };
    let path = std::env::var("PATH").unwrap();
    let m = list(
      vec![
        (single(variable("PATH"), is(&path)), route("set")),
        (
          single(
            variable("HCM_V2_NO_SUCH_VARIABLE"),
            single_predicate::Matcher::ValueMatch(with(|m: &mut XdsStringMatcher| {
              m.match_pattern = Some(XdsPattern::Prefix(String::new()))
            })),
          ),
          route("unset"),
        ),
      ],
      Some(route("none")),
    );
    assert_eq!(picks(&m, &[]), names(&["set"]));
    // RBAC takes it, as a common input.
    assert!(build_as(&m, Inputs::Rbac).is_ok());
    let unset = list(
      vec![(
        single(variable("HCM_V2_NO_SUCH_VARIABLE"), is("")),
        route("unset"),
      )],
      Some(route("none")),
    );
    assert_eq!(picks(&unset, &[]), names(&["none"]));
    assert!(build(&list(
      vec![(single(variable(""), is("")), route("r"))],
      None
    ))
    .err()
    .unwrap()
    .contains("ConfigValidationError.Name"));
  }

  #[test]
  fn ip_matchers() {
    let none = Metadata::default();
    let n = network("", &none);
    let source = |ranges: &[(&str, u32)]| {
      rbac_matches(
        single(input(&SourceIpInput::default()), in_ranges(ranges)),
        &[],
        &n,
      )
    };
    assert!(source(&[("192.0.2.0", 24)]));
    assert!(source(&[("10.0.0.0", 8), ("192.0.2.7", 32)]));
    assert!(!source(&[("10.0.0.0", 8)]));
    assert!(!source(&[("2001:db8::", 32)]));
    assert!(rbac_matches(
      single(
        input(&DirectSourceIpInput::default()),
        in_ranges(&[("2001:db8::", 32)])
      ),
      &[],
      &n
    ));

    // Any other string is parsed, and one that is no address matches nothing.
    let by_header = |value: Option<&str>| {
      let p = single(
        header("x-client"),
        in_ranges(&[("192.0.2.0", 24), ("2001:db8::", 32)]),
      );
      let headers: Vec<_> = value.iter().map(|v| ("x-client", *v)).collect();
      rbac_matches(p, &headers, &n)
    };
    assert!(by_header(Some("192.0.2.9")));
    assert!(by_header(Some("2001:db8::1")));
    for no in [
      "192.0.3.9",
      "::ffff:192.0.2.9",
      "192.0.2.9:80",
      "[2001:db8::1]",
      "192.0.2.9,192.0.2.10",
      " 192.0.2.9",
      "nothing",
      "",
    ] {
      assert!(!by_header(Some(no)), "{no}");
    }
    assert!(!by_header(None));
    assert!(!rbac_matches(
      single(
        input(&SourcePortInput::default()),
        in_ranges(&[("0.0.0.0", 0)])
      ),
      &[],
      &n
    ));
    // The value of dynamic metadata is no string.
    let m = nested_metadata("f", "a", "b", "192.0.2.9");
    assert!(!rbac_matches(
      single(
        dynamic_metadata("f", &["a", "b"]),
        in_ranges(&[("0.0.0.0", 0)])
      ),
      &[],
      &network("", &m)
    ));

    // A route table has the matcher too.
    let m = list(
      vec![(
        single(header("x-client"), in_ranges(&[("192.0.2.0", 24)])),
        route("r"),
      )],
      None,
    );
    assert_eq!(picks(&m, &[("x-client", "192.0.2.9")]), names(&["r"]));
    assert_eq!(picks(&m, &[("x-client", "192.0.3.9")]), None);

    let err = |m: single_predicate::Matcher| {
      let m = list(vec![(single(header("a"), m), route("r"))], None);
      build_as(&m, Inputs::Rbac).err().unwrap()
    };
    assert_eq!(err(in_ranges(&[])), "IP matcher has no cidr_ranges");
    assert_eq!(
      err(single_predicate::Matcher::CustomMatch(input(&with(
        |ip: &mut Ip| ip.cidr_ranges = vec![Default::default()]
      )))),
      "IP matcher has no stat_prefix"
    );
    assert!(err(in_ranges(&[("nothing", 8)])).contains("nothing"));
  }

  #[test]
  fn metadata_matchers() {
    let m = nested_metadata("f", "a", "b", "x");
    let n = network("", &m);
    let matches = |path: &[&str], value: &str, invert: bool| {
      rbac_matches(
        single(dynamic_metadata("f", path), metadata_is(value, invert)),
        &[],
        &n,
      )
    };
    assert!(matches(&["a", "b"], "x", false));
    assert!(!matches(&["a", "b"], "y", false));
    assert!(!matches(&["a"], "x", false));
    assert!(!matches(&["a", "b", "c"], "x", false));
    assert!(!matches(&["a", "c"], "x", false));
    // A matcher that inverts matches what is not there.
    assert!(!matches(&["a", "b"], "x", true));
    assert!(matches(&["a", "b"], "y", true));
    assert!(matches(&["a", "c"], "x", true));
    assert!(rbac_matches(
      single(dynamic_metadata("g", &["a"]), metadata_is("x", true)),
      &[],
      &n
    ));

    // The metadata's value is no string, and a string is no metadata.
    assert!(!rbac_matches(
      single(dynamic_metadata("f", &["a", "b"]), is("x")),
      &[],
      &n
    ));
    assert!(rbac_matches(
      not(single(dynamic_metadata("f", &["a", "b"]), is("x"))),
      &[],
      &n
    ));
    for invert in [false, true] {
      assert!(!rbac_matches(
        single(header("x-a"), metadata_is("x", invert)),
        &[("x-a", "x")],
        &n
      ));
      assert!(!rbac_matches(
        single(
          input(&SourceIpInput::default()),
          metadata_is("192.0.2.7", invert)
        ),
        &[],
        &n
      ));
    }

    let err = |i: TypedExtensionConfig, m: single_predicate::Matcher| {
      let m = list(vec![(single(i, m), route("r"))], None);
      build_as(&m, Inputs::Rbac).err().unwrap()
    };
    assert_eq!(
      err(dynamic_metadata("", &["a"]), is("x")),
      "DynamicMetadataInput has no filter"
    );
    assert_eq!(
      err(dynamic_metadata("f", &[]), is("x")),
      "DynamicMetadataInput has no path"
    );
    assert_eq!(
      err(dynamic_metadata("f", &["a", ""]), is("x")),
      "DynamicMetadataInput path segment has no key"
    );
    assert_eq!(
      err(
        dynamic_metadata("f", &["a"]),
        single_predicate::Matcher::CustomMatch(input(&metadata_matcher::Metadata::default()))
      ),
      "metadata matcher has no value"
    );
    // The inputs Envoy's RBAC filter has that HCM v2 has not.
    let ns = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.\
              NetworkNamespaceInput";
    assert_eq!(
      err(typed("ns", ns.to_string(), vec![]), is("x")),
      format!("RBAC match tree input {ns} is not supported yet")
    );
    // Dynamic metadata is an input of the RBAC filter's tree only.
    let m = list(
      vec![(single(dynamic_metadata("f", &["a"]), is("x")), route("r"))],
      None,
    );
    assert!(build_as(&m, Inputs::RouteTable).is_err());
  }

  #[test]
  fn certificate_inputs() {
    let none = Metadata::default();
    let tls = Certificates {
      peer_subject: "CN=client".to_string(),
      peer_uri_sans: vec!["spiffe://a".to_string(), "spiffe://b".to_string()],
      peer_dns_sans: vec!["a.example".to_string()],
      ..Default::default()
    };
    let with = |certificates| Network {
      certificates,
      ..network("", &none)
    };
    let no_certificate = Certificates::default();
    let (n, no_peer, plain) = (with(Some(&tls)), with(Some(&no_certificate)), with(None));
    let matches = |i: TypedExtensionConfig, value: &str, network: &Network| {
      rbac_matches(single(i, is(value)), &[], network)
    };
    assert!(matches(
      input(&UriSanInput::default()),
      "spiffe://a,spiffe://b",
      &n
    ));
    assert!(matches(input(&DnsSanInput::default()), "a.example", &n));
    assert!(matches(input(&SubjectInput::default()), "CN=client", &n));
    // A TLS connection without a peer certificate has no data, which only an empty string
    // matcher does not match.
    for i in [
      input(&UriSanInput::default()),
      input(&DnsSanInput::default()),
      input(&SubjectInput::default()),
    ] {
      assert!(!matches(i.clone(), "", &no_peer));
      assert!(rbac_matches(not(single(i.clone(), is(""))), &[], &no_peer));
      // On a connection that is not a TLS connection, the input is not available: neither the
      // matcher nor its negation matches.
      assert!(!matches(i.clone(), "", &plain));
      assert!(!rbac_matches(not(single(i, is(""))), &[], &plain));
    }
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
      "requirement violation while creating route match tree: INVALID_ARGUMENT: Route table can \
       only match on request headers, saw \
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
      s.input = Some(typed("m", DYNAMIC_MODULE_STRING_INPUT.to_string(), vec![]));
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
      err(list(vec![(exact("a\rb", "1"), route("r"))], None)),
      "Proto constraint validation failed (HttpRequestHeaderMatchInputValidationError.HeaderName: \
       value does not match regex pattern \"^[^\\x00\\n\\r]*$\")"
    );
    // An empty name is a header no request has.
    let m = list(vec![(exact("", ""), route("r"))], Some(route("d")));
    assert_eq!(picks(&m, &[("a", "")]), names(&["d"]));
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

  pub(crate) fn headers(list: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in list {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  /// What a tree that may read the response picks for a response to a request, either of which
  /// may not be there.
  fn response_picks(
    m: &Matcher,
    request: Option<&[(&str, &str)]>,
    response: Option<&[(&str, &str)]>,
  ) -> Option<Vec<String>> {
    let (tree, names) = build_as(m, Inputs::Response).unwrap();
    let (request, response) = (request.map(headers), response.map(headers));
    let none = HeaderMap::new();
    tree
      .actions(Data {
        headers: request.as_ref().unwrap_or(&none),
        filter_state: None,
        network: None,
        response: response.as_ref(),
        request_missing: request.is_none(),
        request_trailers: None,
        response_trailers: None,
        stream: None,
      })
      .map(|a| a.iter().map(|i| names[*i].clone()).collect())
  }

  pub(crate) fn status_is(code: &str) -> PredicateProto {
    single(
      input(&HttpResponseStatusCodeMatchInput::default()),
      is(code),
    )
  }

  fn class_is(class: &str) -> PredicateProto {
    single(
      input(&HttpResponseStatusCodeClassMatchInput::default()),
      is(class),
    )
  }

  pub(crate) fn response_header(name: &str) -> TypedExtensionConfig {
    input(&with(|h: &mut HttpResponseHeaderMatchInput| {
      h.header_name = name.to_string()
    }))
  }

  /// `HttpRequestQueryParamMatchInput` reads the first value of a parameter, decoded, wherever
  /// Envoy takes an HTTP input but in a route table.
  #[test]
  fn query_param_input() {
    let q = |name: &str| {
      input(&with(|i: &mut HttpRequestQueryParamMatchInput| {
        i.query_param = name.to_string()
      }))
    };
    let m = list(
      vec![
        (single(q("q"), is("a b")), route("q")),
        (single(q("e"), is("")), route("empty")),
      ],
      Some(route("default")),
    );
    for inputs in [Inputs::Http, Inputs::Connection, Inputs::Response] {
      let picks = |path: &str| picks_as(&m, inputs, &[(":path", path)]);
      assert_eq!(picks("/a?q=a%20b&q=c"), names(&["q"]));
      assert_eq!(picks("/a?q=c&q=a%20b"), names(&["default"]));
      assert_eq!(picks("/a?e"), names(&["empty"]));
      assert_eq!(picks("/a"), names(&["default"]));
    }
    // A request with no path cannot tell, so the tree cannot match.
    assert_eq!(picks_as(&m, Inputs::Http, &[]), None);
    assert!(build_as(&m, Inputs::RouteTable)
      .err()
      .is_some_and(|e| e.contains("Route table can only match on request headers")));
    // The RBAC filter takes no input that is not on its list.
    assert!(build_as(&m, Inputs::Rbac)
      .err()
      .is_some_and(|e| e.ends_with(
        "RBAC HTTP filter cannot match on \
         'type.googleapis.com/envoy.type.matcher.v3.HttpRequestQueryParamMatchInput'"
      )));
    let empty = list(vec![(single(q(""), is("")), route("r"))], None);
    assert!(build_as(&empty, Inputs::Http).is_err());
  }

  /// `SourceTypeInput`: `local` for a peer on a loopback address or on the local IP, and nothing
  /// for any other.
  #[test]
  fn source_type_input() {
    let none = Metadata::default();
    let m = list(
      vec![(
        single(input(&SourceTypeInput::default()), is("local")),
        route("local"),
      )],
      Some(route("other")),
    );
    let (tree, names_of) = build_as(&m, Inputs::Connection).unwrap();
    let h = HeaderMap::new();
    let pick = |remote: &str| {
      let mut n = network("", &none);
      n.remote = Some(remote.parse().unwrap());
      tree
        .actions(Data {
          headers: &h,
          filter_state: None,
          network: Some(&n),
          response: None,
          request_missing: false,
          request_trailers: None,
          response_trailers: None,
          stream: None,
        })
        .map(|a| a.iter().map(|i| names_of[*i].clone()).collect::<Vec<_>>())
    };
    assert_eq!(pick("127.0.0.1:1"), names(&["local"]));
    assert_eq!(pick("127.9.9.9:1"), names(&["local"]));
    assert_eq!(pick("[::1]:1"), names(&["local"]));
    assert_eq!(
      pick("10.0.0.1:9"),
      names(&["local"]),
      "the local address's IP"
    );
    assert_eq!(pick("192.0.2.7:5000"), names(&["other"]));
    assert_eq!(pick("[::ffff:127.0.0.1]:1"), names(&["other"]));
    // The RBAC filter does not take it.
    assert!(build_as(&m, Inputs::Rbac)
      .err()
      .is_some_and(|e| e.ends_with(
        "RBAC HTTP filter cannot match on \
         'type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.SourceTypeInput'"
      )));
  }

  /// `HttpResponseLocalReplyMatchInput`: `false` for the upstream's response, `true` for any
  /// other, by the response code details, which a response that has none yet cannot tell.
  #[test]
  fn local_reply_input() {
    let m = list(
      vec![
        (
          single(
            input(&HttpResponseLocalReplyMatchInput::default()),
            is("true"),
          ),
          route("local"),
        ),
        (
          single(
            input(&HttpResponseLocalReplyMatchInput::default()),
            is("false"),
          ),
          route("upstream"),
        ),
      ],
      Some(route("default")),
    );
    let (tree, names_of) = build_as(&m, Inputs::Response).unwrap();
    let h = HeaderMap::new();
    let response = headers(&[(":status", "503")]);
    let pick = |details: Option<&str>| {
      let info = crate::format::StreamInfo {
        response_code_details: details,
        ..Default::default()
      };
      tree
        .actions(Data {
          headers: &h,
          filter_state: None,
          network: None,
          response: Some(&response),
          request_missing: false,
          request_trailers: None,
          response_trailers: None,
          stream: Some(&info),
        })
        .map(|a| a.iter().map(|i| names_of[*i].clone()).collect::<Vec<_>>())
    };
    assert_eq!(pick(Some("via_upstream")), names(&["upstream"]));
    assert_eq!(
      pick(Some("upstream_reset_before_response_started")),
      names(&["local"])
    );
    assert_eq!(pick(None), None);
    for inputs in [
      Inputs::RouteTable,
      Inputs::Http,
      Inputs::Connection,
      Inputs::Rbac,
    ] {
      assert!(build_as(&m, inputs).is_err());
    }
  }

  #[test]
  fn response_inputs() {
    let m = list(
      vec![
        (status_is("503"), route("unavailable")),
        (class_is("4xx"), route("client")),
        (single(response_header("X-Up"), is("a,b")), route("joined")),
        (exact("x-req", "1"), route("request")),
        (class_is("1xx"), route("informational")),
        (class_is("2xx"), route("ok")),
      ],
      Some(route("default")),
    );
    let picks = |request: &[(&str, &str)], response: &[(&str, &str)]| {
      response_picks(&m, Some(request), Some(response))
    };
    assert_eq!(picks(&[], &[(":status", "503")]), names(&["unavailable"]));
    assert_eq!(picks(&[], &[(":status", "404")]), names(&["client"]));
    assert_eq!(picks(&[], &[(":status", "499")]), names(&["client"]));
    // A header that is repeated reads as its values joined.
    assert_eq!(
      picks(&[], &[(":status", "500"), ("x-up", "a"), ("x-up", "b")]),
      names(&["joined"])
    );
    assert_eq!(
      picks(&[("x-req", "1")], &[(":status", "500"), ("x-up", "a")]),
      names(&["request"])
    );
    assert_eq!(picks(&[], &[(":status", "199")]), names(&["informational"]));
    assert_eq!(picks(&[], &[(":status", "200")]), names(&["ok"]));
    assert_eq!(picks(&[], &[(":status", "500")]), names(&["default"]));
    // A status that is no number, or none of a class, reads as nothing, which matches nothing.
    for status in ["abc", "600", "99", ""] {
      assert_eq!(picks(&[], &[(":status", status)]), names(&["default"]));
    }
    assert_eq!(picks(&[], &[]), names(&["default"]));

    // Only a tree that is asked with the response may read it.
    for inputs in [
      Inputs::RouteTable,
      Inputs::Http,
      Inputs::Connection,
      Inputs::Rbac,
    ] {
      for p in [
        status_is("503"),
        class_is("5xx"),
        single(response_header("a"), is("1")),
      ] {
        assert!(build_as(&list(vec![(p, route("r"))], None), inputs).is_err());
      }
    }
    // Such a tree reads the connection too.
    let m = list(
      vec![(
        single(input(&DestinationPortInput::default()), is("80")),
        route("r"),
      )],
      None,
    );
    assert!(build_as(&m, Inputs::Response).is_ok());
    let m = list(
      vec![(single(response_header("a\nb"), is("1")), route("r"))],
      None,
    );
    assert_eq!(
      build_as(&m, Inputs::Response).err().unwrap(),
      "Proto constraint validation failed \
       (HttpResponseHeaderMatchInputValidationError.HeaderName: value does not match regex \
       pattern \"^[^\\x00\\n\\r]*$\")"
    );
  }

  pub(crate) fn cel_input() -> TypedExtensionConfig {
    typed("attributes", CEL_INPUT.to_string(), vec![])
  }

  /// A CEL matcher of the tree that a parser makes of `text`.
  pub(crate) fn cel(text: &str) -> single_predicate::Matcher {
    let m = CelMatcher {
      expr_match: Some(crate::cel::tests::parsed(text)),
      description: String::new(),
    };
    single_predicate::Matcher::CustomMatch(typed("cel", CEL_MATCHER.to_string(), m.encode_to_vec()))
  }

  pub(crate) fn cel_is(text: &str) -> PredicateProto {
    single(cel_input(), cel(text))
  }

  /// What a tree picks for a stream whose info has `code` as its response's status.
  fn stream_picks(
    m: &Matcher,
    inputs: Inputs,
    request: &[(&str, &str)],
    response: Option<&[(&str, &str)]>,
    code: Option<u32>,
  ) -> Option<Vec<String>> {
    let (tree, names) = build_as(m, inputs).unwrap();
    let (request, response) = (headers(request), response.map(headers));
    let info = crate::format::StreamInfo {
      response_code: code,
      ..Default::default()
    };
    tree
      .actions(Data {
        headers: &request,
        filter_state: None,
        network: None,
        response: response.as_ref(),
        request_missing: false,
        request_trailers: None,
        response_trailers: None,
        stream: Some(&info),
      })
      .map(|a| a.iter().map(|i| names[*i].clone()).collect())
  }

  #[test]
  fn cel_matchers() {
    // The first two are what Envoy Gateway makes of ranges of statuses.
    let m = list(
      vec![
        (
          cel_is("response.code >= 500 && response.code <= 599"),
          route("server"),
        ),
        (
          cel_is("response.code >= 400 && response.code <= 499"),
          route("client"),
        ),
        (
          cel_is("request.headers['x-a'] == 'b' && response.headers['x-up'] == '1'"),
          route("headers"),
        ),
        // Only an expression that is true matches: not a value that is no bool, nor an error.
        (cel_is("request.path"), route("no bool")),
        (cel_is("1 / 0 == 1"), route("error")),
      ],
      Some(route("default")),
    );
    let picks = |request: &[(&str, &str)], response: &[(&str, &str)], code: Option<u32>| {
      stream_picks(&m, Inputs::Response, request, Some(response), code)
    };
    assert_eq!(picks(&[], &[], Some(503)), names(&["server"]));
    assert_eq!(picks(&[], &[], Some(500)), names(&["server"]));
    assert_eq!(picks(&[], &[], Some(499)), names(&["client"]));
    assert_eq!(picks(&[], &[], Some(600)), names(&["default"]));
    assert_eq!(
      picks(&[("x-a", "b")], &[("x-up", "1")], Some(200)),
      names(&["headers"])
    );
    assert_eq!(picks(&[("x-a", "b")], &[], Some(200)), names(&["default"]));
    assert_eq!(
      picks(&[(":path", "/")], &[], Some(200)),
      names(&["default"])
    );
    // The status is the one the stream's info has, not the header's.
    assert_eq!(picks(&[], &[(":status", "503")], None), names(&["default"]));
    // Without the stream there are no attributes to read.
    assert_eq!(
      response_picks(&m, Some(&[]), Some(&[(":status", "503")])),
      names(&["default"])
    );

    // An expression that is not true and read the response cannot tell before there is one,
    // as in the RBAC filter's tree. One that is true, or did not read it, can.
    let m = list(
      vec![
        (cel_is("request.path == '/a'"), route("path")),
        (
          cel_is("request.path == '/b' && response.code == 200"),
          route("status"),
        ),
        (cel_is("request.path == '/c'"), route("after")),
      ],
      Some(route("default")),
    );
    let picks = |path: &str| stream_picks(&m, Inputs::Rbac, &[(":path", path)], None, None);
    assert_eq!(picks("/a"), names(&["path"]));
    assert_eq!(picks("/b"), None);
    assert_eq!(picks("/c"), names(&["after"]));
    assert_eq!(picks("/d"), names(&["default"]));
    let m = list(
      vec![(cel_is("!has(response.code)"), route("none"))],
      Some(route("default")),
    );
    assert_eq!(
      stream_picks(&m, Inputs::Rbac, &[], None, None),
      names(&["none"])
    );
    assert_eq!(stream_picks(&m, Inputs::Rbac, &[], None, Some(200)), None);
    // With predicates around it, it is as any predicate that cannot tell.
    let m = list(
      vec![(
        combine(true, vec![cel_is("response.code == 200"), exact("a", "1")]),
        route("either"),
      )],
      Some(route("default")),
    );
    let picks = |request: &[(&str, &str)]| stream_picks(&m, Inputs::Rbac, request, None, None);
    assert_eq!(picks(&[("a", "1")]), names(&["either"]));
    assert_eq!(picks(&[]), None);
  }

  #[test]
  fn cel_matchers_and_inputs_are_checked() {
    const INPUT: &str = "type.googleapis.com/xds.type.matcher.v3.HttpAttributesCelMatchInput";
    let err = |inputs: Inputs, p: PredicateProto| {
      build_as(&list(vec![(p, route("r"))], None), inputs)
        .err()
        .unwrap()
    };
    // The trees that may read the attributes: Envoy's route table may not, and HCM v2 has no
    // stream for the others.
    assert_eq!(
      err(Inputs::RouteTable, cel_is("true")),
      format!(
        "requirement violation while creating route match tree: INVALID_ARGUMENT: Route table can \
         only match on request headers, saw {INPUT}"
      )
    );
    for inputs in [Inputs::Http, Inputs::Connection] {
      assert_eq!(
        err(inputs, cel_is("true")),
        format!("match tree input {INPUT} is not supported yet")
      );
    }
    let matcher = |m: CelMatcher| {
      single_predicate::Matcher::CustomMatch(typed(
        "cel",
        CEL_MATCHER.to_string(),
        m.encode_to_vec(),
      ))
    };
    for inputs in [Inputs::Rbac, Inputs::Response] {
      assert!(build_as(&list(vec![(cel_is("true"), route("r"))], None), inputs).is_ok());
      // A matcher reads the kind of input it is for.
      for other in [
        is("x"),
        in_ranges(&[("10.0.0.0", 8)]),
        metadata_is("x", false),
      ] {
        assert_eq!(
          err(inputs, single(cel_input(), other)),
          "Unsupported data input type: cel_data_input"
        );
      }
      assert_eq!(
        err(inputs, single(header("a"), cel("true"))),
        "Unsupported data input type: string"
      );
      // The expression is made before that is checked.
      for input in [cel_input(), header("a")] {
        assert_eq!(
          err(inputs, single(input, cel("nope(1)"))),
          "failed to create an expression: No overload found in reference resolve step for nope"
        );
      }
      assert_eq!(
        err(inputs, single(cel_input(), cel("[1].all(x, x > 0)"))),
        "failed to create an expression: Comprehension support is disabled"
      );
      assert_eq!(
        err(inputs, single(cel_input(), matcher(CelMatcher::default()))),
        "Proto constraint validation failed (CelMatcherValidationError.ExprMatch: value is \
         required)"
      );
      let empty = CelMatcher {
        expr_match: Some(Default::default()),
        description: "none".to_string(),
      };
      assert_eq!(
        err(inputs, single(cel_input(), matcher(empty))),
        "failed to create an expression: CEL expression not set."
      );
      // A map's keys are strings.
      let mut map = tree("a", false, vec![("x", route("r"))], None);
      let Some(MatcherType::MatcherTree(t)) = &mut map.matcher_type else {
        unreachable!()
      };
      t.input = Some(cel_input());
      assert_eq!(
        build_as(&map, inputs).err().unwrap(),
        "Unsupported data input type: cel_data_input, currently only string type is supported in \
         map matcher"
      );
    }
  }

  #[test]
  fn dynamic_module_matchers_and_inputs_are_checked() {
    let err = |inputs: Inputs, p: PredicateProto| {
      build_as(&list(vec![(p, route("r"))], None), inputs)
        .err()
        .unwrap()
    };
    let input = || typed("m", HttpDynamicModuleMatchInput::type_url(), vec![]);
    let module = || {
      single_predicate::Matcher::CustomMatch(typed("mm", DynamicModuleMatcher::type_url(), vec![]))
    };
    // The RBAC filter may not read it, as Envoy's reads no input that may come after the
    // request's headers.
    assert_eq!(
      err(Inputs::Rbac, single(input(), is("x"))),
      format!(
        "requirement violation while creating RBAC match tree: INVALID_ARGUMENT: RBAC HTTP filter \
         cannot match on '{}'",
        HttpDynamicModuleMatchInput::type_url()
      )
    );
    for inputs in [
      Inputs::RouteTable,
      Inputs::Http,
      Inputs::Connection,
      Inputs::Response,
    ] {
      // A matcher reads the kind of input it is for.
      for other in [is("x"), in_ranges(&[("10.0.0.0", 8)])] {
        assert_eq!(
          err(inputs, single(input(), other)),
          "Unsupported data input type: dynamic_module_data_input"
        );
      }
      assert_eq!(
        err(inputs, single(header("a"), module())),
        "Unsupported data input type: string"
      );
      // As Envoy's factory, which does not validate the proto.
      assert_eq!(
        err(inputs, single(input(), module())),
        "Either 'name' or 'module' must be specified in dynamic_module_config"
      );
      let mut map = tree("a", false, vec![("x", route("r"))], None);
      let Some(MatcherType::MatcherTree(t)) = &mut map.matcher_type else {
        unreachable!()
      };
      t.input = Some(input());
      assert_eq!(
        build_as(&map, inputs).err().unwrap(),
        "Unsupported data input type: dynamic_module_data_input, currently only string type is \
         supported in map matcher"
      );
    }
  }

  /// A tree whose input reads what is not there to be read can say neither yes nor no, and
  /// picks nothing, its `on_no_match` included.
  #[test]
  fn inputs_that_cannot_be_read() {
    let bad_request: &[(&str, &str)] = &[(":status", "400")];
    let m = list(
      vec![
        (exact("a", "1"), route("request")),
        (status_is("400"), route("status")),
      ],
      Some(route("default")),
    );
    assert_eq!(response_picks(&m, None, Some(bad_request)), None);
    assert_eq!(
      response_picks(&m, Some(&[]), Some(bad_request)),
      names(&["status"])
    );
    assert_eq!(
      response_picks(&m, Some(&[("a", "1")]), Some(bad_request)),
      names(&["request"])
    );
    // What was matched before the input that cannot be read stands.
    let m = list(
      vec![
        (status_is("400"), route("status")),
        (exact("a", "1"), route("request")),
      ],
      Some(route("default")),
    );
    assert_eq!(
      response_picks(&m, None, Some(bad_request)),
      names(&["status"])
    );
    assert_eq!(response_picks(&m, None, Some(&[(":status", "500")])), None);
    // The response's inputs cannot be read without the response.
    assert_eq!(response_picks(&m, Some(&[("a", "1")]), None), None);

    // One predicate that matches is enough for an `or_matcher`; without one, a predicate that
    // cannot tell leaves it unable to.
    let either = |a: PredicateProto, b: PredicateProto| {
      list(
        vec![(combine(true, vec![a, b]), route("either"))],
        Some(route("default")),
      )
    };
    for m in [
      either(exact("a", "1"), status_is("400")),
      either(status_is("400"), exact("a", "1")),
    ] {
      assert_eq!(
        response_picks(&m, None, Some(bad_request)),
        names(&["either"])
      );
      assert_eq!(response_picks(&m, None, Some(&[(":status", "500")])), None);
    }
    // An `and_matcher` stops at the first predicate that does not match or cannot tell.
    let both = |a: PredicateProto, b: PredicateProto| {
      list(
        vec![(combine(false, vec![a, b]), route("both"))],
        Some(route("default")),
      )
    };
    let m = both(status_is("400"), exact("a", "1"));
    assert_eq!(response_picks(&m, None, Some(bad_request)), None);
    assert_eq!(
      response_picks(&m, None, Some(&[(":status", "500")])),
      names(&["default"])
    );
    let m = both(exact("a", "1"), status_is("400"));
    assert_eq!(response_picks(&m, None, Some(&[(":status", "500")])), None);
    // What cannot be told cannot be negated.
    let m = list(
      vec![(not(exact("a", "1")), route("not"))],
      Some(route("default")),
    );
    assert_eq!(response_picks(&m, None, Some(bad_request)), None);
    assert_eq!(
      response_picks(&m, Some(&[]), Some(bad_request)),
      names(&["not"])
    );

    // A trailer cannot be told until the trailers are there.
    let request_trailer = input(&with(|h: &mut HttpRequestTrailerMatchInput| {
      h.header_name = "T".to_string()
    }));
    let response_trailer = input(&with(|h: &mut HttpResponseTrailerMatchInput| {
      h.header_name = "t".to_string()
    }));
    for (trailer, of_response) in [(request_trailer, false), (response_trailer, true)] {
      let m = list(
        vec![(single(trailer.clone(), is("1")), route("trailer"))],
        Some(route("default")),
      );
      assert_eq!(response_picks(&m, Some(&[]), Some(bad_request)), None);
      let picks = |trailers: &[(&str, &str)]| {
        let (tree, names) = build_as(&m, Inputs::Response).unwrap();
        let (trailers, none) = (headers(trailers), HeaderMap::new());
        let found = tree.actions(Data {
          headers: &none,
          filter_state: None,
          network: None,
          response: None,
          request_missing: false,
          request_trailers: (!of_response).then_some(&trailers),
          response_trailers: of_response.then_some(&trailers),
          stream: None,
        });
        found.map(|a| a.iter().map(|i| names[*i].clone()).collect::<Vec<_>>())
      };
      assert_eq!(picks(&[("t", "1")]), names(&["trailer"]));
      assert_eq!(picks(&[("t", "2")]), names(&["default"]));
      assert_eq!(picks(&[]), names(&["default"]));
      let m = either(single(trailer, is("1")), status_is("400"));
      assert_eq!(
        response_picks(&m, Some(&[]), Some(bad_request)),
        names(&["either"])
      );
    }
    let bad = input(&with(|h: &mut HttpResponseTrailerMatchInput| {
      h.header_name = "a\0".to_string()
    }));
    let m = list(vec![(single(bad, is("1")), route("t"))], None);
    assert_eq!(
      build_as(&m, Inputs::Response).err().unwrap(),
      "Proto constraint validation failed \
       (HttpResponseTrailerMatchInputValidationError.HeaderName: value does not match regex \
       pattern \"^[^\\x00\\n\\r]*$\")"
    );

    // A map's input, and a tree that a match leads to.
    let m = tree(
      "a",
      false,
      vec![("1", route("one"))],
      Some(route("default")),
    );
    assert_eq!(
      response_picks(&m, Some(&[]), Some(bad_request)),
      names(&["default"])
    );
    assert_eq!(response_picks(&m, None, Some(bad_request)), None);
    let m = tree("a", true, vec![("1", route("one"))], Some(route("default")));
    assert_eq!(response_picks(&m, None, Some(bad_request)), None);
    let inner = list(
      vec![(exact("a", "1"), route("inner"))],
      Some(route("inner default")),
    );
    let m = list(
      vec![
        (status_is("400"), nested(inner)),
        (status_is("400"), route("next")),
      ],
      Some(route("default")),
    );
    assert_eq!(response_picks(&m, None, Some(bad_request)), None);
    assert_eq!(
      response_picks(&m, Some(&[]), Some(bad_request)),
      names(&["inner default"])
    );
  }
}
