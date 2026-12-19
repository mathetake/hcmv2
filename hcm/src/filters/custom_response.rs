//! The custom response filter, `envoy.filters.http.custom_response`, as Envoy's
//! `source/extensions/filters/http/custom_response`: a match tree on the response, and the
//! request it answers, picks a policy, which replaces the response with a local reply or with
//! the response to another request, which the stream is recreated for.

use crate::codec::request_line;
use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeaderMap,
  HeaderMutations,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  LocalReplyStatus,
  RouteConfig,
};
use crate::filters::FactoryContext;
use crate::format::{Context, Formatter};
use crate::metrics::Counter;
use crate::router::match_tree::{self, Inputs, MatchTree};
use crate::router::RedirectUri;
use envoy_types::pb::envoy::extensions::filters::http::custom_response::v3::CustomResponse;
use envoy_types::pb::envoy::extensions::http::custom_response::local_response_policy::v3 as local;
use envoy_types::pb::envoy::extensions::http::custom_response::redirect_policy::v3 as redirect;
use envoy_types::pb::xds::core::v3::TypedExtensionConfig;
use local::local_response_policy::ResponseCodeDetailsAction;
use local::LocalResponsePolicy;
use prost::Message;
use redirect::redirect_policy::RedirectActionSpecifier;
use redirect::RedirectPolicy as RedirectPolicyProto;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.custom_response.v3.CustomResponse";
const LOCAL_RESPONSE_POLICY: &str = "type.googleapis.com/envoy.extensions.http.custom_response.\
                                     local_response_policy.v3.LocalResponsePolicy";
const REDIRECT_POLICY: &str =
  "type.googleapis.com/envoy.extensions.http.custom_response.redirect_policy.v3.RedirectPolicy";
/// `CustomResponseFilterState::kFilterStateName`.
const FILTER_STATE: &str = "envoy.filters.http.custom_response";

/// A violation of a message's constraints, worded as Envoy's validation words it.
fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

/// `FilterConfig`: the match tree of the filter, or of a route, a virtual host or a route
/// configuration, and the policies that are its actions.
pub struct Config {
  tree: Option<MatchTree>,
  policies: Vec<Arc<Policy>>,
}

impl Config {
  /// `stats_prefix` is that of the policies' stats: the connection manager's for the filter's
  /// own configuration, and none for a route's.
  fn new(c: &CustomResponse, stats_prefix: &str) -> Result<Self, String> {
    let mut policies = Vec::new();
    // A configuration may have no matcher: a route's may be the only one that has.
    let tree = c
      .custom_response_matcher
      .as_ref()
      .map(|m| {
        MatchTree::with_actions(m, Inputs::Response, &mut |a| {
          policies.push(Arc::new(Policy::new(a, stats_prefix)?));
          Ok(vec![policies.len() - 1])
        })
      })
      .transpose()?;
    Ok(Self { tree, policies })
  }

  /// `getPolicy`: the policy of the action the response matches. The tree reads the request's
  /// headers too, which a stream that was answered before it had any does not have.
  fn policy(&self, cb: &dyn FilterCallbacks, response: &HeaderMap) -> Option<Arc<Policy>> {
    let tree = self.tree.as_ref()?;
    let info = cb.stream_info().unwrap_or_default();
    let network = match_tree::Network {
      local: info.local,
      remote: info.remote,
      direct_remote: info.direct_remote,
      server_name: info.requested_server_name,
      dynamic_metadata: cb.dynamic_metadata().unwrap_or(crate::metadata::empty()),
      certificates: info.certificates,
    };
    let request = cb.headers(HeaderKind::RequestHeaders);
    let none = HeaderMap::new();
    let found = tree.actions(match_tree::Data {
      headers: request.unwrap_or(&none),
      filter_state: cb.filter_state(),
      network: Some(&network),
      response: Some(response),
      request_missing: request.is_none(),
      request_trailers: None,
      response_trailers: None,
      stream: Some(&info),
    })?;
    self.policies.get(*found.first()?).cloned()
  }
}

/// A `Policy`, which is the action of a match.
enum Policy {
  Local(LocalPolicy),
  Redirect(Box<RedirectPolicy>),
}

impl Policy {
  fn new(action: &TypedExtensionConfig, stats_prefix: &str) -> Result<Self, String> {
    let (type_url, value) = match_tree::typed_value(action);
    let decode_error = |e: prost::DecodeError| format!("action '{}': {e}", action.name);
    match type_url {
      LOCAL_RESPONSE_POLICY => {
        let c = LocalResponsePolicy::decode(value).map_err(decode_error)?;
        Ok(Self::Local(LocalPolicy::new(&c)?))
      },
      REDIRECT_POLICY => {
        let c = RedirectPolicyProto::decode(value).map_err(decode_error)?;
        let policy = RedirectPolicy::new(&c, stats_prefix)?;
        Ok(Self::Redirect(Box::new(policy)))
      },
      _ => Err(match_tree::unknown_extension(action)),
    }
  }

  fn encode_headers(
    self: &Arc<Self>,
    filter: &Filter,
    cb: &mut dyn FilterCallbacks,
  ) -> HeadersStatus {
    match &**self {
      Self::Local(policy) => policy.encode_headers(filter, cb),
      Self::Redirect(policy) => policy.encode_headers(self, filter, cb),
    }
  }
}

/// `CustomResponseFilterState`: what the stream that a redirect policy recreated is left, which
/// is the policy and the status of the response it took the place of.
struct Redirected {
  policy: Arc<Policy>,
  original_status: Option<u32>,
}

/// The status of a response, if it has one that is a number.
fn status_of(response: Option<&HeaderMap>) -> Option<u32> {
  response
    .and_then(match_tree::status)
    .and_then(|s| s.try_into().ok())
}

/// What the response code details of a local response become.
enum Details {
  /// Neither is set: the details are empty.
  Empty,
  /// `preserve_response_code_details`: those the stream has.
  Preserved,
  /// `response_code_details`.
  Replaced(String),
}

/// `LocalResponsePolicy`: the response is a local reply.
struct LocalPolicy {
  body: Option<Vec<u8>>,
  body_format: Option<Formatter>,
  status: Option<u32>,
  headers: Arc<HeaderMutations>,
  details: Details,
}

impl LocalPolicy {
  fn new(c: &LocalResponsePolicy) -> Result<Self, String> {
    const M: &str = "LocalResponsePolicy";
    let status = c.status_code.map(|s| s.value);
    if status.is_some_and(|s| !(200 .. 600).contains(&s)) {
      return Err(invalid(
        M,
        "StatusCode",
        "value must be inside range [200, 600)",
      ));
    }
    if c.response_headers_to_add.len() > 1000 {
      let reason = "value must contain no more than 1000 item(s)";
      return Err(invalid(M, "ResponseHeadersToAdd", reason));
    }
    let details = match &c.response_code_details_action {
      None => Details::Empty,
      Some(ResponseCodeDetailsAction::PreserveResponseCodeDetails(true)) => Details::Preserved,
      Some(ResponseCodeDetailsAction::PreserveResponseCodeDetails(false)) => {
        let reason = "value must equal true";
        return Err(invalid(M, "PreserveResponseCodeDetails", reason));
      },
      Some(ResponseCodeDetailsAction::ResponseCodeDetails(d)) if d.is_empty() => {
        let reason = "value length must be at least 1 characters";
        return Err(invalid(M, "ResponseCodeDetails", reason));
      },
      Some(ResponseCodeDetailsAction::ResponseCodeDetails(d)) => Details::Replaced(d.clone()),
      Some(_) => return Err("this response_code_details_action is not supported yet".to_string()),
    };
    Ok(Self {
      body: c
        .body
        .as_ref()
        .map(|b| crate::data_source::read(b, true, 0))
        .transpose()?,
      body_format: c.body_format.as_ref().map(Formatter::new).transpose()?,
      status,
      headers: Arc::new(HeaderMutations::new(&c.response_headers_to_add, &[])?),
      details,
    })
  }

  /// `LocalResponsePolicy::encodeHeaders`: a local reply with the policy's body, formatted if it
  /// has a format, and its status, or else the response's. The reply goes out as it is, past
  /// the filters the response has yet to pass.
  fn encode_headers(&self, filter: &Filter, cb: &mut dyn FilterCallbacks) -> HeadersStatus {
    let info = cb.stream_info().unwrap_or_default();
    let response = cb.headers(HeaderKind::ResponseHeaders);
    // `getStatusCodeForLocalReply`.
    let status = self.status.or_else(|| status_of(response)).unwrap_or(500);
    // A format without a body of the policy's own formats the body of the local reply that
    // this response is, if it is one.
    let mut body = match (&self.body, &self.body_format) {
      (Some(body), _) => body.clone(),
      (None, Some(_)) => filter.local_reply_body.clone(),
      (None, None) => Vec::new(),
    };
    if let Some(format) = &self.body_format {
      body = format.format(&Context {
        request_headers: cb.headers(HeaderKind::RequestHeaders),
        request_trailers: None,
        response_headers: response,
        response_trailers: None,
        local_reply_body: &body,
        info: &info,
      });
    }
    let details = match &self.details {
      Details::Empty => String::new(),
      Details::Preserved => info.response_code_details.unwrap_or_default().to_string(),
      Details::Replaced(details) => details.clone(),
    };
    let reply = LocalReply {
      status,
      body,
      details,
      ..Default::default()
    };
    cb.send_local_reply_with(reply, self.headers.clone());
    HeadersStatus::StopIteration
  }
}

/// `RedirectPolicy`: the response is that to another request, which the stream is recreated
/// for.
struct RedirectPolicy {
  /// `uri`, or else `redirect_action`.
  uri: Option<String>,
  redirect: Option<RedirectUri>,
  status: Option<u32>,
  response_headers: HeaderMutations,
  request_headers: HeaderMutations,
  no_route: Counter,
  invalid_uri: Counter,
}

impl RedirectPolicy {
  fn new(c: &RedirectPolicyProto, stats_prefix: &str) -> Result<Self, String> {
    const M: &str = "RedirectPolicy";
    let (uri, redirect) = match &c.redirect_action_specifier {
      Some(RedirectActionSpecifier::Uri(uri)) if uri.is_empty() => {
        let reason = "value length must be at least 1 characters";
        return Err(invalid(M, "Uri", reason));
      },
      Some(RedirectActionSpecifier::Uri(uri)) => {
        if !request_line::url_is_valid(uri.as_bytes(), false)
          || request_line::parse_absolute_url(uri.as_bytes()).is_none()
        {
          return Err(format!(
            "Invalid uri specified for redirection for custom response: {uri}"
          ));
        }
        (Some(uri.clone()), None)
      },
      Some(RedirectActionSpecifier::RedirectAction(action)) => {
        (None, Some(RedirectUri::new(action)?))
      },
      _ => {
        return Err(
          "Proto constraint validation failed (field: \"redirect_action_specifier\", reason: is \
           required)"
            .to_string(),
        )
      },
    };
    let status = c.status_code.map(|s| s.value);
    if status.is_some_and(|s| !(200 ..= 999).contains(&s)) {
      let reason = "value must be inside range [200, 999]";
      return Err(invalid(M, "StatusCode", reason));
    }
    for (field, headers) in [
      ("ResponseHeadersToAdd", &c.response_headers_to_add),
      ("RequestHeadersToAdd", &c.request_headers_to_add),
    ] {
      if headers.len() > 1000 {
        let reason = "value must contain no more than 1000 item(s)";
        return Err(invalid(M, field, reason));
      }
    }
    // Envoy has no action that modifies the request's headers but those tests register.
    if let Some(action) = &c.modify_request_headers_action {
      let type_url = action
        .typed_config
        .as_ref()
        .map_or("", |a| a.type_url.as_str());
      return Err(format!(
        "Didn't find a registered implementation for '{}' with type URL: '{}'",
        action.name,
        type_url
          .strip_prefix("type.googleapis.com/")
          .unwrap_or(type_url)
      ));
    }
    let counter = |name: &str| Counter::define(&format!("{stats_prefix}{name}"));
    Ok(Self {
      uri,
      redirect,
      status,
      response_headers: HeaderMutations::new(&c.response_headers_to_add, &[])?,
      request_headers: HeaderMutations::new(&c.request_headers_to_add, &[])?,
      no_route: counter("custom_response_redirect_no_route"),
      invalid_uri: counter("custom_response_invalid_uri"),
    })
  }

  /// `RedirectPolicy::encodeHeaders` on the response that the tree matched: the request's
  /// headers become those of a `GET` of the policy's URI, and the stream is recreated with
  /// them, if they have a route.
  fn encode_headers(
    &self,
    policy: &Arc<Policy>,
    filter: &Filter,
    cb: &mut dyn FilterCallbacks,
  ) -> HeadersStatus {
    // A local reply that was sent before the request's headers got to this filter, which is
    // the only response to a stream without them.
    if !filter.has_downstream {
      return HeadersStatus::Continue;
    }
    let original_status = status_of(cb.headers(HeaderKind::ResponseHeaders));
    let plaintext = cb.stream_info().is_none_or(|i| i.certificates.is_none());
    let Some(mut request) = cb
      .headers_mut(HeaderKind::RequestHeaders)
      .map(std::mem::take)
    else {
      return HeadersStatus::Continue;
    };
    let value = |name: &[u8]| request.get(name).map(<[u8]>::to_vec);
    let (host, path, scheme) = (value(b":authority"), value(b":path"), value(b":scheme"));
    let redirected = self.redirect(&mut request, cb);
    if let Some(headers) = cb.headers_mut(HeaderKind::RequestHeaders) {
      *headers = request;
    }
    if !redirected {
      return HeadersStatus::Continue;
    }
    // The request's headers have a route only now that they are the stream's again. Without
    // one the request is the one it was, but for the policy's own changes of its headers: the
    // scheme is the original request's, which is `http` unless the client said otherwise over
    // TLS.
    if !cb.has_route() {
      self.no_route.inc();
      if let Some(request) = cb.headers_mut(HeaderKind::RequestHeaders) {
        request.set_in_place(b":authority", &host.unwrap_or_default());
        request.set_in_place(b":path", &path.unwrap_or_default());
        if let Some(scheme) = scheme {
          let http = scheme == b"http" || plaintext;
          request.set_in_place(b":scheme", if http { b"http" } else { b"https" });
        }
      }
      return HeadersStatus::Continue;
    }
    if let Some(request) = cb.headers_mut(HeaderKind::RequestHeaders) {
      request.set_in_place(b":method", b"GET");
      request.remove(b"content-length");
    }
    if let Some(state) = cb.filter_state_mut() {
      let redirected = Redirected {
        policy: policy.clone(),
        original_status,
      };
      state.set_internal_for_request(FILTER_STATE, Arc::new(redirected));
    }
    // What the filter returns does not depend on whether the stream could be recreated.
    cb.recreate_stream(None);
    HeadersStatus::StopIteration
  }

  /// Points `request` at the policy's URI, and applies the policy's changes of the request's
  /// headers. False if the URI is none.
  fn redirect(&self, request: &mut HeaderMap, cb: &mut dyn FilterCallbacks) -> bool {
    let uri = {
      let info = cb.stream_info().unwrap_or_default();
      match (&self.uri, &self.redirect) {
        (Some(uri), _) => uri.clone().into_bytes(),
        (None, Some(redirect)) => redirect.uri(request, &info),
        (None, None) => Vec::new(),
      }
    };
    let Some(url) = Some(&uri[..])
      .filter(|uri| request_line::url_is_valid(uri, false))
      .and_then(request_line::parse_absolute_url)
    else {
      self.invalid_uri.inc();
      return false;
    };
    request.set_in_place(b":scheme", url.scheme);
    request.set_in_place(b":authority", url.host_and_port);
    // A request with a fragment in its path is rejected, so the URI's does not go along.
    let path = url.path_and_query;
    let end = path.iter().position(|b| *b == b'#').unwrap_or(path.len());
    request.set_in_place(b":path", &path[.. end]);
    cb.clear_route_cache();
    let info = cb.stream_info().unwrap_or_default();
    self.request_headers.apply_to_request(request, &info);
    true
  }

  /// `RedirectPolicy::encodeHeaders` on the response to the request the policy redirected to:
  /// it gets the policy's headers, and its status, or else that of the response it takes the
  /// place of.
  fn encode_redirected(
    &self,
    original_status: Option<u32>,
    cb: &mut dyn FilterCallbacks,
  ) -> HeadersStatus {
    let Some(mut response) = cb
      .headers_mut(HeaderKind::ResponseHeaders)
      .map(std::mem::take)
    else {
      return HeadersStatus::Continue;
    };
    {
      let none = HeaderMap::new();
      let request = cb.headers(HeaderKind::RequestHeaders).unwrap_or(&none);
      let info = cb.stream_info().unwrap_or_default();
      self
        .response_headers
        .apply_to_local_reply(&mut response, request, &info);
    }
    if let Some(status) = self.status.or(original_status) {
      response.set_in_place(b":status", status.to_string().as_bytes());
    }
    if let Some(headers) = cb.headers_mut(HeaderKind::ResponseHeaders) {
      *headers = response;
    }
    HeadersStatus::Continue
  }
}

/// `CustomResponseFilter`.
struct Filter {
  config: Arc<Config>,
  /// `downstream_headers_` is set: the request's headers got to the filter, and they are not
  /// those of a request that a policy redirected.
  has_downstream: bool,
  /// The body of the local reply, which `on_local_reply` is given.
  local_reply_body: Vec<u8>,
}

impl Filter {
  /// What a policy that redirected the request left the stream.
  fn redirected(cb: &dyn FilterCallbacks) -> Option<&Redirected> {
    cb.filter_state()?.internal(FILTER_STATE)
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    // The request a policy redirected to is not matched again, nor redirected.
    self.has_downstream = Self::redirected(cb).is_none();
    HeadersStatus::Continue
  }

  fn on_local_reply(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _code: u32,
    _details: &str,
    body: &[u8],
    _reset_imminent: bool,
  ) -> LocalReplyStatus {
    self.local_reply_body = body.to_vec();
    LocalReplyStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    // The response to the request a policy redirected to is that policy's to change.
    if let Some(redirected) = Self::redirected(cb) {
      let (policy, original_status) = (redirected.policy.clone(), redirected.original_status);
      return match &*policy {
        Policy::Redirect(policy) => policy.encode_redirected(original_status, cb),
        Policy::Local(_) => HeadersStatus::Continue,
      };
    }
    // Every level's configuration is asked, least specific first, and the most specific one
    // that has a match wins. The filter's own is asked only if none of them has.
    let levels = cb.route_configs();
    let policy = {
      let Some(response) = cb.headers(HeaderKind::ResponseHeaders) else {
        return HeadersStatus::Continue;
      };
      levels
        .iter()
        .filter_map(|level| level.downcast_ref::<Config>())
        .filter_map(|level| level.policy(cb, response))
        .last()
        .or_else(|| self.config.policy(cb, response))
    };
    match policy {
      Some(policy) => policy.encode_headers(self, cb),
      None => HeadersStatus::Continue,
    }
  }
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      has_downstream: false,
      local_reply_body: Vec::new(),
    })
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = CustomResponse::decode(config).map_err(|e| e.to_string())?;
  let stats_prefix = format!("http.{}.", ctx.stat_prefix);
  Ok(Box::new(Factory(Arc::new(Config::new(&c, &stats_prefix)?))))
}

/// A route's, a virtual host's or a route configuration's `CustomResponse`.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = CustomResponse::decode(config).map_err(|e| e.to_string())?;
  Ok(Arc::new(Config::new(&c, "")?))
}

#[cfg(test)]
mod tests;
