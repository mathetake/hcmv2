//! Envoy's composite filter (`envoy.filters.http.composite`): the action of a match, of an
//! `ExtensionWithMatcher` around the filter or of its own match tree, names filters, which it
//! creates for the stream and hands every later hook to.

use super::compressor::{embedded, failed, invalid};
use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  Direction,
  FilterCallbacks,
  FilterScheduler,
  FilterState,
  GrpcStat,
  GrpcStatNames,
  HeaderKind,
  HeaderMap,
  HeaderMutations,
  HeadersStatus,
  HttpCallout,
  HttpCalloutError,
  HttpCalloutResult,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
  Metadata,
  ResponseFlag,
  ResponseFrame,
  RouteConfig,
  StreamInfo,
  TrailersStatus,
};
use crate::filter_state::{LifeSpan, Object};
use crate::metadata;
use crate::metrics::Counter;
use crate::router::match_tree::{self, Data, Inputs, MatchTree, Network};
use crate::router::per_filter::type_name;
use crate::runtime::Fraction;
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::filters::http::composite::v3 as proto;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::Struct;
use envoy_types::pb::xds::r#type::matcher::v3::Matcher;
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.composite.v3.Composite";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.composite.v3.CompositePerRoute";
const EXECUTE_FILTER_ACTION: &str =
  "type.googleapis.com/envoy.extensions.filters.http.composite.v3.ExecuteFilterAction";
const SKIP_FILTER: &str =
  "type.googleapis.com/envoy.extensions.filters.common.matcher.action.v3.SkipFilter";
/// The filter state object of the actions taken, by the names of the filters that took them.
pub const MATCHED_ACTIONS: &str = "envoy.extensions.filters.http.composite.matched_actions";

/// The action of a match tree of an HTTP filter.
pub enum Action {
  /// `SkipFilter`: the filter the tree is of runs no more.
  Skip,
  /// `ExecuteFilterAction`.
  Execute(ExecuteAction),
}

/// `ExecuteFilterAction`: filters for the composite filter to hand the stream to.
pub struct ExecuteAction {
  /// The name of the action in the filter state: the filter's, `filter_chain`, or the named
  /// chain's.
  name: String,
  /// Takes the action for this fraction of streams only.
  sample: Option<Fraction>,
  delegates: Delegates,
}

enum Delegates {
  /// The filter of `typed_config`, or those of `filter_chain`.
  Filters(Vec<Box<dyn HttpFilterFactory>>),
  /// The composite filter's named chain, looked up when the action is taken.
  Named,
}

impl ExecuteAction {
  fn new(ctx: &FactoryContext, e: &proto::ExecuteFilterAction) -> Result<Self, String> {
    validate_action(e)?;
    let sample = e.sample_percent.as_ref().map(Fraction::new);
    // `filter_chain`, then `filter_chain_name`, then `dynamic_config`, then `typed_config`.
    let (name, delegates) = if let Some(chain) = &e.filter_chain {
      if chain.typed_config.is_empty() {
        return Err("filter_chain must contain at least one filter.".to_string());
      }
      let filters = chain
        .typed_config
        .iter()
        .map(|c| super::factory_of(ctx, c))
        .collect::<Result<_, _>>()?;
      ("filter_chain".to_string(), Delegates::Filters(filters))
    } else if !e.filter_chain_name.is_empty() {
      (e.filter_chain_name.clone(), Delegates::Named)
    } else if e.dynamic_config.is_some() {
      return Err("ExecuteFilterAction dynamic_config is not supported yet".to_string());
    } else {
      let config = e
        .typed_config
        .clone()
        .unwrap_or_else(|| crate::with(|_: &mut TypedExtensionConfig| {}));
      let filter = super::factory_of(ctx, &config)?;
      (config.name, Delegates::Filters(vec![filter]))
    };
    Ok(Self {
      name,
      sample,
      delegates,
    })
  }

  /// `actionSkip`: the stream is not in the sample.
  fn skipped(&self) -> bool {
    self.sample.as_ref().is_some_and(|s| !s.enabled())
  }
}

/// The constraints Envoy's validation checks of an `ExecuteFilterAction`.
fn validate_action(e: &proto::ExecuteFilterAction) -> Result<(), String> {
  const M: &str = "ExecuteFilterAction";
  if let Some(c) = &e.typed_config {
    validate_extension(c).map_err(|cause| failed(embedded(M, "TypedConfig", cause)))?;
  }
  if e.dynamic_config.as_ref().is_some_and(|d| d.name.is_empty()) {
    let cause = invalid(
      "DynamicConfig",
      "Name",
      "value length must be at least 1 characters",
    );
    return Err(failed(embedded(M, "DynamicConfig", cause)));
  }
  if let Some(chain) = &e.filter_chain {
    for (i, c) in chain.typed_config.iter().enumerate() {
      validate_extension(c).map_err(|cause| {
        let cause = embedded(
          "FilterChainConfiguration",
          &format!("TypedConfig[{i}]"),
          cause,
        );
        failed(embedded(M, "FilterChain", cause))
      })?;
    }
  }
  if e
    .sample_percent
    .as_ref()
    .is_some_and(|s| s.default_value.is_none())
  {
    let cause = invalid(
      "RuntimeFractionalPercent",
      "DefaultValue",
      "value is required",
    );
    return Err(failed(embedded(M, "SamplePercent", cause)));
  }
  Ok(())
}

/// The constraints of a `TypedExtensionConfig`.
pub(super) fn validate_extension(c: &TypedExtensionConfig) -> Result<(), String> {
  const M: &str = "TypedExtensionConfig";
  if c.name.is_empty() {
    return Err(invalid(
      M,
      "Name",
      "value length must be at least 1 characters",
    ));
  }
  if c.typed_config.is_none() {
    return Err(invalid(M, "TypedConfig", "value is required"));
  }
  Ok(())
}

/// The action an HTTP filter's match tree has for `a`.
fn action(
  ctx: &FactoryContext,
  a: &envoy_types::pb::xds::core::v3::TypedExtensionConfig,
) -> Result<Action, String> {
  let (type_url, value) = match_tree::typed_value(a);
  if type_name(type_url) == type_name(SKIP_FILTER) {
    return Ok(Action::Skip);
  }
  if type_name(type_url) == type_name(EXECUTE_FILTER_ACTION) {
    let e = proto::ExecuteFilterAction::decode(value).map_err(|e| e.to_string())?;
    return Ok(Action::Execute(ExecuteAction::new(ctx, &e)?));
  }
  Err(match_tree::unknown_extension(a))
}

/// A match tree of an HTTP filter, on anything a stream has, and its actions.
pub struct Tree {
  tree: MatchTree,
  actions: Vec<Action>,
}

impl Tree {
  pub fn new(ctx: &FactoryContext, m: &Matcher) -> Result<Self, String> {
    let mut actions = Vec::new();
    let tree = MatchTree::with_actions(m, Inputs::Response, &mut |a| {
      actions.push(action(ctx, a)?);
      Ok(vec![actions.len() - 1])
    })?;
    Ok(Self { tree, actions })
  }

  /// `evaluateMatch` of what the stream has so far: the action of the match, if any, or `None`
  /// while what an input reads is not there yet.
  pub fn evaluate(&self, cb: &dyn FilterCallbacks) -> Option<Option<&Action>> {
    let info = cb.stream_info().unwrap_or_default();
    let network = Network {
      local: info.local,
      remote: info.remote,
      direct_remote: info.direct_remote,
      server_name: info.requested_server_name,
      dynamic_metadata: cb.dynamic_metadata().unwrap_or(metadata::empty()),
      certificates: info.certificates,
    };
    let request = cb.headers(HeaderKind::RequestHeaders);
    let none = HeaderMap::new();
    let found = self.tree.evaluate(Data {
      headers: request.unwrap_or(&none),
      filter_state: cb.filter_state(),
      network: Some(&network),
      response: cb.headers(HeaderKind::ResponseHeaders),
      request_missing: request.is_none(),
      request_trailers: cb.headers(HeaderKind::RequestTrailers),
      response_trailers: cb.headers(HeaderKind::ResponseTrailers),
      stream: Some(&info),
    })?;
    Some(found.and_then(|a| self.actions.get(*a.first()?)))
  }
}

struct Config {
  /// The filter's name, under which the filter state has its action.
  name: String,
  named_filter_chains: HashMap<String, Vec<Box<dyn HttpFilterFactory>>>,
  tree: Option<Arc<Tree>>,
  /// `filter_delegation_success`.
  delegated: Counter,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::Composite::decode(config).map_err(|e| e.to_string())?;
  let mut named_filter_chains = HashMap::new();
  let mut names: Vec<_> = c.named_filter_chains.keys().collect();
  names.sort();
  for name in names {
    let chain = &c.named_filter_chains[name];
    if chain.typed_config.is_empty() {
      return Err(format!(
        "Named filter chain '{name}' must contain at least one filter."
      ));
    }
    let filters = chain
      .typed_config
      .iter()
      .map(|f| super::factory_of(ctx, f))
      .collect::<Result<_, _>>()?;
    named_filter_chains.insert(name.clone(), filters);
  }
  let tree = c
    .matcher
    .as_ref()
    .map(|m| Tree::new(ctx, m).map(Arc::new))
    .transpose()?;
  // Creating the filters of an action never fails here, so the errors are never counted.
  ctx.counter("composite.filter_delegation_error");
  Ok(Box::new(Factory(Arc::new(Config {
    name: ctx.filter_name.to_string(),
    named_filter_chains,
    tree,
    delegated: ctx.counter("composite.filter_delegation_success"),
  }))))
}

/// `CompositePerRoute`: the tree of the route, in place of the filter's.
struct RouteTree(Arc<Tree>);

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = proto::CompositePerRoute::decode(config).map_err(|e| e.to_string())?;
  let Some(m) = &c.matcher else {
    return Err(failed(invalid(
      "CompositePerRoute",
      "Matcher",
      "value is required",
    )));
  };
  // A route's tree has the server's stats scope, which has no prefix.
  let ctx = FactoryContext::default();
  Ok(Arc::new(RouteTree(Arc::new(Tree::new(&ctx, m)?))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      tree: self.0.tree.clone(),
      resolved: false,
      evaluated: false,
      delegated: None,
    })
  }
}

struct Filter {
  config: Arc<Config>,
  /// The filter's tree, or the route's once it is resolved.
  tree: Option<Arc<Tree>>,
  /// The route's tree was looked for.
  resolved: bool,
  /// The tree's match is complete.
  evaluated: bool,
  delegated: Option<Delegated>,
}

impl Filter {
  /// `resolvePerRouteConfig`.
  fn resolve(&mut self, cb: &mut dyn FilterCallbacks) {
    if std::mem::replace(&mut self.resolved, true) {
      return;
    }
    if let Some(route) = cb
      .route_config()
      .and_then(|c| c.downcast::<RouteTree>().ok())
    {
      self.tree = Some(route.0.clone());
    }
  }

  /// `matchAndHandleActions`.
  fn match_and_handle(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.evaluated || self.delegated.is_some() {
      return;
    }
    let Some(tree) = self.tree.clone() else {
      return;
    };
    let Some(found) = tree.evaluate(cb) else {
      return;
    };
    self.evaluated = true;
    if let Some(action) = found {
      self.handle(cb, action);
    }
  }

  /// `handleAction`: creates the filters of an action that executes some.
  fn handle(&mut self, cb: &mut dyn FilterCallbacks, action: &Action) {
    // Only an `ExecuteFilterAction` is for this filter.
    let Action::Execute(a) = action else {
      return;
    };
    if a.skipped() {
      return;
    }
    let factories = match &a.delegates {
      Delegates::Filters(filters) => filters,
      // A chain that is not there does nothing.
      Delegates::Named => match self.config.named_filter_chains.get(&a.name) {
        Some(filters) => filters,
        None => return,
      },
    };
    let filters: Vec<_> = factories
      .iter()
      .map(|f| match cb.filter_state_mut() {
        Some(state) => f.create_in(state),
        None => f.create(),
      })
      .collect();
    self.config.delegated.inc();
    set_matched_action(cb, &self.config.name, &a.name);
    self.delegated = Some(Delegated::new(filters));
  }
}

/// Records in the filter state that the filter `filter` took the action `action`.
fn set_matched_action(cb: &mut dyn FilterCallbacks, filter: &str, action: &str) {
  let Some(state) = cb.filter_state_mut() else {
    return;
  };
  let mut actions: BTreeMap<String, String> = BTreeMap::new();
  if let Some(Object::Message { value, .. }) = state.get(MATCHED_ACTIONS) {
    if let Some(Kind::StructValue(s)) = &value.kind {
      for (k, v) in &s.fields {
        if let Some(Kind::StringValue(v)) = &v.kind {
          actions.insert(k.clone(), v.clone());
        }
      }
    }
  }
  actions.insert(filter.to_string(), action.to_string());
  let json = serde_json::to_vec(&actions).unwrap_or_default();
  let message = crate::with(|m: &mut Struct| {
    m.fields = actions
      .into_iter()
      .map(|(k, v)| (k, metadata::value(Kind::StringValue(v))))
      .collect();
  });
  state.set(
    MATCHED_ACTIONS,
    Object::Message {
      plain: json.clone(),
      json,
      proto: crate::pack(&message),
      value: metadata::value(Kind::StructValue(message)),
    },
    LifeSpan::FilterChain,
  );
}

/// The filters a stream was handed to, which take the hooks in order from the request and in
/// the reverse order from the response, until one stops.
struct Delegated {
  filters: Vec<Box<dyn HttpFilter>>,
  /// Which of several filters started each callout and HTTP stream, and scheduled each event,
  /// by the ID the stream knows it by.
  owners: Arc<Mutex<Owners>>,
}

#[derive(Default)]
struct Owners {
  calls: HashMap<u64, usize>,
  /// The events, by the IDs given in their place: the filter and its event ID.
  events: HashMap<u64, (usize, u64)>,
  next_event: u64,
}

impl Delegated {
  fn new(filters: Vec<Box<dyn HttpFilter>>) -> Self {
    Self {
      filters,
      owners: Arc::default(),
    }
  }

  /// Runs `f` on each filter in turn, from the last if `reverse`, until one does not continue.
  fn each<S: PartialEq>(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    reverse: bool,
    go_on: S,
    mut f: impl FnMut(&mut dyn HttpFilter, &mut dyn FilterCallbacks) -> S,
  ) -> S {
    if let [filter] = &mut self.filters[..] {
      return f(filter.as_mut(), cb);
    }
    let n = self.filters.len();
    for i in 0 .. n {
      let index = if reverse { n - 1 - i } else { i };
      let mut tagged = Tagged {
        inner: cb,
        index,
        owners: &self.owners,
      };
      let status = f(self.filters[index].as_mut(), &mut tagged);
      if status != go_on {
        return status;
      }
    }
    go_on
  }

  /// Runs `f` on the filter that owns the call `id`, or on the only filter.
  fn owner_of_call(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    id: u64,
    done: bool,
    f: impl FnOnce(&mut dyn HttpFilter, &mut dyn FilterCallbacks),
  ) {
    if let [filter] = &mut self.filters[..] {
      return f(filter.as_mut(), cb);
    }
    let index = {
      let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
      match done {
        true => owners.calls.remove(&id),
        false => owners.calls.get(&id).copied(),
      }
    };
    if let Some(index) = index {
      let mut tagged = Tagged {
        inner: cb,
        index,
        owners: &self.owners,
      };
      f(self.filters[index].as_mut(), &mut tagged);
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.resolve(cb);
    self.match_and_handle(cb);
    match &mut self.delegated {
      Some(d) => d.each(cb, false, HeadersStatus::Continue, |f, cb| {
        f.on_request_headers(cb, end_stream)
      }),
      None => HeadersStatus::Continue,
    }
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    match &mut self.delegated {
      Some(d) => d.each(cb, false, DataStatus::Continue, |f, cb| {
        f.on_request_body(cb, end_stream)
      }),
      None => DataStatus::Continue,
    }
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.match_and_handle(cb);
    match &mut self.delegated {
      Some(d) => d.each(cb, false, TrailersStatus::Continue, |f, cb| {
        f.on_request_trailers(cb)
      }),
      None => TrailersStatus::Continue,
    }
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.match_and_handle(cb);
    match &mut self.delegated {
      Some(d) => d.each(cb, true, HeadersStatus::Continue, |f, cb| {
        f.on_response_headers(cb, end_stream)
      }),
      None => HeadersStatus::Continue,
    }
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    match &mut self.delegated {
      Some(d) => d.each(cb, true, DataStatus::Continue, |f, cb| {
        f.on_response_body(cb, end_stream)
      }),
      None => DataStatus::Continue,
    }
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    match &mut self.delegated {
      Some(d) => d.each(cb, true, TrailersStatus::Continue, |f, cb| {
        f.on_response_trailers(cb)
      }),
      None => TrailersStatus::Continue,
    }
  }

  fn on_match_action(&mut self, cb: &mut dyn FilterCallbacks, action: &Action) {
    self.resolve(cb);
    // A tree of the filter's own is the one that decides.
    if self.tree.is_some() {
      return;
    }
    self.evaluated = true;
    self.handle(cb, action);
  }

  fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
    let Some(d) = &mut self.delegated else {
      return;
    };
    if let [filter] = &mut d.filters[..] {
      return filter.on_scheduled(cb, event_id);
    }
    let found = {
      let mut owners = d.owners.lock().unwrap_or_else(|e| e.into_inner());
      owners.events.remove(&event_id)
    };
    if let Some((index, event_id)) = found {
      let mut tagged = Tagged {
        inner: cb,
        index,
        owners: &d.owners,
      };
      d.filters[index].on_scheduled(&mut tagged, event_id);
    }
  }

  fn on_http_callout_done(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    result: HttpCalloutResult,
  ) {
    if let Some(d) = &mut self.delegated {
      d.owner_of_call(cb, callout_id, true, |f, cb| {
        f.on_http_callout_done(cb, callout_id, result)
      });
    }
  }

  fn on_http_stream_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    headers: &HeaderMap,
    end_stream: bool,
  ) {
    if let Some(d) = &mut self.delegated {
      d.owner_of_call(cb, stream_id, false, |f, cb| {
        f.on_http_stream_headers(cb, stream_id, headers, end_stream)
      });
    }
  }

  fn on_http_stream_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
  ) {
    if let Some(d) = &mut self.delegated {
      d.owner_of_call(cb, stream_id, false, |f, cb| {
        f.on_http_stream_data(cb, stream_id, data, end_stream)
      });
    }
  }

  fn on_http_stream_trailers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    trailers: &HeaderMap,
  ) {
    if let Some(d) = &mut self.delegated {
      d.owner_of_call(cb, stream_id, false, |f, cb| {
        f.on_http_stream_trailers(cb, stream_id, trailers)
      });
    }
  }

  fn on_http_stream_complete(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    if let Some(d) = &mut self.delegated {
      d.owner_of_call(cb, stream_id, true, |f, cb| {
        f.on_http_stream_complete(cb, stream_id)
      });
    }
  }

  fn on_http_stream_reset(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    if let Some(d) = &mut self.delegated {
      d.owner_of_call(cb, stream_id, true, |f, cb| {
        f.on_http_stream_reset(cb, stream_id)
      });
    }
  }

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    if let Some(d) = &mut self.delegated {
      d.each(cb, false, (), |f, cb| f.on_stream_complete(cb));
    }
  }
}

/// The callbacks of one of several filters a stream was handed to: what it starts and schedules
/// comes back to it alone.
struct Tagged<'a> {
  inner: &'a mut dyn FilterCallbacks,
  index: usize,
  owners: &'a Arc<Mutex<Owners>>,
}

impl Tagged<'_> {
  fn own(&self, id: Result<u64, HttpCalloutError>) -> Result<u64, HttpCalloutError> {
    if let Ok(id) = id {
      let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
      owners.calls.insert(id, self.index);
    }
    id
  }
}

impl FilterCallbacks for Tagged<'_> {
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    self.inner.headers(kind)
  }
  fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
    self.inner.headers_mut(kind)
  }
  fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>> {
    self.inner.body_mut(kind)
  }
  fn body(&self, kind: BodyKind) -> Option<&[u8]> {
    self.inner.body(kind)
  }
  fn append_body(&mut self, kind: BodyKind, data: &[u8]) -> bool {
    self.inner.append_body(kind, data)
  }
  fn received_buffered_body(&self, direction: Direction) -> bool {
    self.inner.received_buffered_body(direction)
  }
  fn send_local_reply(&mut self, reply: LocalReply) {
    self.inner.send_local_reply(reply)
  }
  fn send_local_reply_with(&mut self, reply: LocalReply, mutations: Arc<HeaderMutations>) {
    self.inner.send_local_reply_with(reply, mutations)
  }
  fn send_response(&mut self, frame: ResponseFrame) {
    self.inner.send_response(frame)
  }
  fn reset_stream(&mut self) {
    self.inner.reset_stream()
  }
  fn send_go_away_and_close(&mut self, graceful: bool) {
    self.inner.send_go_away_and_close(graceful)
  }
  fn drain_connection_upon_completion(&mut self) {
    self.inner.drain_connection_upon_completion()
  }
  fn recreate_stream(&mut self, response: Option<HeaderMap>) -> bool {
    self.inner.recreate_stream(response)
  }
  fn continue_decoding(&mut self) {
    self.inner.continue_decoding()
  }
  fn continue_encoding(&mut self) {
    self.inner.continue_encoding()
  }
  fn inject_headers(&mut self, direction: Direction, end_stream: bool) {
    self.inner.inject_headers(direction, end_stream)
  }
  fn inject_data(&mut self, direction: Direction, data: Vec<u8>, end_stream: bool) {
    self.inner.inject_data(direction, data, end_stream)
  }
  fn add_trailers(&mut self, direction: Direction) -> bool {
    self.inner.add_trailers(direction)
  }
  fn clear_route_cache(&mut self) {
    self.inner.clear_route_cache()
  }
  fn has_route(&mut self) -> bool {
    self.inner.has_route()
  }
  fn refresh_route_cluster(&mut self) {
    self.inner.refresh_route_cluster()
  }
  fn add_custom_flag(&mut self, flag: &str) {
    self.inner.add_custom_flag(flag)
  }
  fn set_response_flag(&mut self, flag: ResponseFlag) {
    self.inner.set_response_flag(flag)
  }
  fn set_health_check(&mut self) {
    self.inner.set_health_check()
  }
  fn charge_cluster_response_code(&mut self, cluster: &str, status: u32) {
    self.inner.charge_cluster_response_code(cluster, status)
  }
  fn charge_cluster_counter(&mut self, cluster: &str, name: &Arc<str>) {
    self.inner.charge_cluster_counter(cluster, name)
  }
  fn charge_cluster_grpc_stat(&mut self, names: &Arc<GrpcStatNames>, web: bool, stat: GrpcStat) {
    self.inner.charge_cluster_grpc_stat(names, web, stat)
  }
  fn cluster_name(&mut self) -> Option<&str> {
    self.inner.cluster_name()
  }
  fn buffer_limit(&self) -> u64 {
    self.inner.buffer_limit()
  }
  fn set_buffer_limit(&mut self, limit: u64) {
    self.inner.set_buffer_limit(limit)
  }
  fn watermark(&mut self, direction: Direction, above: bool) {
    self.inner.watermark(direction, above)
  }
  fn new_scheduler(&mut self) -> Option<FilterScheduler> {
    let (owners, index) = (Arc::downgrade(self.owners), self.index);
    let map = move |event_id: u64| {
      let Some(owners) = owners.upgrade() else {
        return event_id;
      };
      let mut owners = owners.lock().unwrap_or_else(|e| e.into_inner());
      owners.next_event += 1;
      let id = owners.next_event;
      owners.events.insert(id, (index, event_id));
      id
    };
    Some(self.inner.new_scheduler()?.mapped(Arc::new(map)))
  }
  fn route_config(&mut self) -> Option<RouteConfig> {
    self.inner.route_config()
  }
  fn route_configs(&mut self) -> Vec<RouteConfig> {
    self.inner.route_configs()
  }
  fn set_upstream_override_host(&mut self, host: &str, strict: bool) -> bool {
    self.inner.set_upstream_override_host(host, strict)
  }
  fn dynamic_metadata(&self) -> Option<&Metadata> {
    self.inner.dynamic_metadata()
  }
  fn dynamic_metadata_mut(&mut self) -> Option<&mut Metadata> {
    self.inner.dynamic_metadata_mut()
  }
  fn route_metadata(&self) -> Option<&Metadata> {
    self.inner.route_metadata()
  }
  fn ignores_path_parameters(&self) -> bool {
    self.inner.ignores_path_parameters()
  }
  fn stream_info(&self) -> Option<StreamInfo<'_>> {
    self.inner.stream_info()
  }
  fn active_span(&self) -> Option<&crate::tracing::Span> {
    self.inner.active_span()
  }
  fn http_callout(&mut self, callout: HttpCallout) -> Result<u64, HttpCalloutError> {
    let id = self.inner.http_callout(callout);
    self.own(id)
  }
  fn start_http_stream(
    &mut self,
    request: HttpCallout,
    end_stream: bool,
  ) -> Result<u64, HttpCalloutError> {
    let id = self.inner.start_http_stream(request, end_stream);
    self.own(id)
  }
  fn http_stream_send_data(&mut self, stream_id: u64, data: &[u8], end_stream: bool) -> bool {
    self
      .inner
      .http_stream_send_data(stream_id, data, end_stream)
  }
  fn http_stream_send_trailers(
    &mut self,
    stream_id: u64,
    trailers: Vec<(Vec<u8>, Vec<u8>)>,
  ) -> bool {
    self.inner.http_stream_send_trailers(stream_id, trailers)
  }
  fn reset_http_stream(&mut self, stream_id: u64) {
    self.inner.reset_http_stream(stream_id)
  }
  fn detach_http_stream(
    &mut self,
    stream_id: u64,
    close_after_ms: u64,
    closed: Option<Counter>,
  ) -> bool {
    self
      .inner
      .detach_http_stream(stream_id, close_after_ms, closed)
  }
  fn http_stream_details(&self, stream_id: u64) -> Option<String> {
    self.inner.http_stream_details(stream_id)
  }
  fn filter_state(&self) -> Option<&FilterState> {
    self.inner.filter_state()
  }
  fn filter_state_mut(&mut self) -> Option<&mut FilterState> {
    self.inner.filter_state_mut()
  }
}

#[cfg(test)]
mod tests;
