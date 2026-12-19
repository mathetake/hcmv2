//! The HTTP filter API. Every HTTP filter implements [`HttpFilter`], and an [`HttpFilterFactory`]
//! creates one instance per stream. Filters are configured by name (see [`crate::filters`]); HTTP
//! filters built as dynamic modules run through the `envoy.filters.http.dynamic_modules` filter.
//!
//! The hooks and statuses are those of Envoy's HTTP filters, and the chain iterates with the
//! semantics of Envoy's `FilterManager` (see [`crate::filter_chain`]). Request hooks run in
//! configuration order, response hooks in reverse.

pub use crate::filter_state::FilterState;
pub use crate::format::StreamInfo;
pub use crate::headers::HeaderMap;
pub use crate::metadata::Metadata;
pub use crate::response_flags::ResponseFlag;
pub use crate::router::mutation::HeaderMutations;
pub use crate::router::RouteConfig;
pub use crate::scheduler::FilterScheduler;
pub use crate::stream::{BodyKind, Direction, HeaderKind, ResponseFrame, Resume};

/// What names the gRPC stats a filter charges for a request: the cluster whose stats they are,
/// and the service and the method of the request, without which the stats are those of all of the
/// cluster's requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcStatNames {
  pub cluster: String,
  /// The service and the method.
  pub method: Option<(Vec<u8>, Vec<u8>)>,
  /// Whether the service and the method are named by the configuration and not by the request.
  /// Envoy keeps the names of the configuration for good, as its filter does those of
  /// `individual_method_stats_allowlist`, which makes them the same stats as that filter's.
  pub configured: bool,
}

/// One of the gRPC stats of a cluster, as `Grpc::Context` charges them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcStat {
  /// A response with this `grpc-status`: the counter the status names, `success` for `0` and
  /// `failure` for another, and `total`.
  Status(Vec<u8>),
  /// A response without a `grpc-status`: `success` or `failure`, and `total`.
  Completed { success: bool },
  /// `request_message_count`.
  RequestMessages(u64),
  /// `response_message_count`.
  ResponseMessages(u64),
  /// The milliseconds of `upstream_rq_time`.
  UpstreamTime(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersStatus {
  Continue,
  StopIteration,
  ContinueAndDontEndStream,
  StopAllIterationAndBuffer,
  StopAllIterationAndWatermark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataStatus {
  Continue,
  StopIterationAndBuffer,
  StopIterationAndWatermark,
  StopIterationNoBuffer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrailersStatus {
  Continue,
  StopIteration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalReplyStatus {
  Continue,
  ContinueAndResetStream,
}

/// A response that a filter sends instead of the upstream's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalReply {
  pub status: u32,
  /// Added to the response headers, as `Http::Utility::sendLocalReply` does.
  pub headers: Vec<(Vec<u8>, Vec<u8>)>,
  pub body: Vec<u8>,
  /// The response code details.
  pub details: String,
  /// The `grpc-status` of the reply to a gRPC request; mapped from `status` when unset.
  pub grpc_status: Option<u32>,
  /// Removed from the response headers before `headers` are added.
  pub remove_headers: Vec<Vec<u8>>,
}

/// A request a filter sends to a cluster on its own, as Envoy's `AsyncClient::send` does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpCallout {
  pub cluster: String,
  /// Must include `:method`, `:path` and `host`, which is `:authority`.
  pub headers: Vec<(Vec<u8>, Vec<u8>)>,
  pub body: Vec<u8>,
  /// The route timeout of the request; 0 for none.
  pub timeout_ms: u64,
  /// Leaves out the `x-forwarded-for` the async client adds, as `setSendXff(false)` does.
  pub skip_xff: bool,
  /// Leaves out the `x-envoy-internal` the async client adds, as `setSendInternal(false)` does.
  pub skip_internal: bool,
  /// `setParentSpan` with the stream's span: the request has a span of its own under it, if the
  /// stream has one. An HTTP stream has none, whatever this says.
  pub span: Option<CalloutSpan>,
  /// `setRetryPolicy`: how the async client's router retries the request.
  pub retry: Option<crate::router::CalloutRetryPolicy>,
}

/// The span of a callout, `child_span_` of the async client's request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CalloutSpan {
  /// `setChildSpanName`.
  pub name: String,
  /// `setSampled`: whether the span is sampled; the stream's own decision stands if not set.
  pub sampled: Option<bool>,
  /// The span is finished as the external authorization client finishes its own, with the
  /// status of the check as the service's response gives it.
  pub ext_authz: bool,
}

impl CalloutSpan {
  /// `RawHttpClientImpl::onBeforeFinalizeUpstreamSpan` for a response of `status`.
  pub(crate) fn tag_ext_authz(span: &crate::tracing::AsyncSpan, status: u32) {
    span.tag("ext_authz_http_status", crate::codec::reason_phrase(status));
    span.tag(
      "ext_authz_status",
      if status == 200 {
        "ext_authz_ok"
      } else {
        "ext_authz_unauthorized"
      },
    );
  }
}

/// Why a callout could not be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpCalloutError {
  MissingRequiredHeaders,
  ClusterNotFound,
  CannotCreateRequest,
}

/// How a callout ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpCalloutResult {
  /// The response, the upstream's or the router's local reply.
  Success { headers: HeaderMap, body: Vec<u8> },
  /// The stream was reset once the response started.
  Reset,
  /// The response body went over the async client's buffer limit.
  ExceedResponseBufferLimit,
}

/// What a filter can see and do while one of its hooks runs.
pub trait FilterCallbacks {
  /// The header map of `kind`, if the stream has it yet.
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap>;
  fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap>;
  /// The body of `kind`, if the running hook has it: the received body in a body hook, the
  /// buffered body in any hook of its direction, or in an event of the filter's own, once the
  /// filter buffers. Changes are passed on.
  fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>>;
  /// The body [`FilterCallbacks::body_mut`] finds, to read: a body piece shared with what the
  /// codec read is not copied for it.
  fn body(&self, kind: BodyKind) -> Option<&[u8]>;
  /// Appends to the body of `kind`, starting a buffered body if the hook may, or if an event of
  /// the filter's own comes while it holds the direction back. Returns whether the body was there
  /// to append to.
  fn append_body(&mut self, kind: BodyKind, data: &[u8]) -> bool;
  /// Whether the running body hook was handed the body buffered so far rather than a new chunk.
  fn received_buffered_body(&self, direction: Direction) -> bool;
  /// Ends the stream with a local reply once the hook returns. Only the first reply counts, and
  /// none is sent from `on_local_reply` or after the stream completed.
  fn send_local_reply(&mut self, reply: LocalReply);
  /// `send_local_reply` with mutations of the reply's headers that are evaluated once the reply
  /// has the route's, as a `HeaderParser` in the `modify_headers` of Envoy's `sendLocalReply`.
  fn send_local_reply_with(
    &mut self,
    reply: LocalReply,
    _mutations: std::sync::Arc<HeaderMutations>,
  ) {
    self.send_local_reply(reply);
  }
  /// Sends a part of the filter's own response. Every encoder filter runs on it, this one's
  /// included, as on a local reply, and the upstream's response, if any, is dropped.
  fn send_response(&mut self, _frame: ResponseFrame) {}
  /// Resets the stream; for HTTP/1 the connection closes.
  fn reset_stream(&mut self) {}
  /// Starts draining the connection, or closes it at once.
  fn send_go_away_and_close(&mut self, _graceful: bool) {}
  /// Closes the connection once the stream completes, if the response headers are not out yet.
  fn drain_connection_upon_completion(&mut self) {}
  /// Ends the stream once the hook returns and starts a new one with the request's headers and
  /// buffered body, with `response`, if any, logged as the old stream's response headers. Only
  /// once the whole request is in.
  fn recreate_stream(&mut self, _response: Option<crate::headers::HeaderMap>) -> bool {
    false
  }
  /// Resumes request iteration that this filter stopped, once the hook returns.
  fn continue_decoding(&mut self);
  /// Resumes response iteration that this filter stopped, once the hook returns.
  fn continue_encoding(&mut self);
  /// `injectDecodedHeadersToFilterChain`/`injectEncodedHeadersToFilterChain`, once the hook or
  /// event returns: the headers this filter holds back in `direction` go on to the filters after
  /// it, if they have not, while what else it holds stays.
  fn inject_headers(&mut self, _direction: Direction, _end_stream: bool) {}
  /// `injectDecodedDataToFilterChain`/`injectEncodedDataToFilterChain`, once the hook or event
  /// returns: `data` goes to the filters after this one, after the headers it holds back, which
  /// then do not end the stream. A filter drops data after the end of the stream it saw.
  fn inject_data(&mut self, _direction: Direction, _data: Vec<u8>, _end_stream: bool) {}
  /// `addDecodedTrailers`/`addEncodedTrailers`: gives the message in `direction` trailers, empty
  /// at first, from the body hook that got the end of its stream. The data then does not end the
  /// stream for the filters after this one, and the trailers follow it as trailers of the message
  /// do. False if the message has trailers or another hook is running.
  fn add_trailers(&mut self, _direction: Direction) -> bool {
    false
  }
  /// Makes the router pick the route again from the request headers as they are then. The route
  /// is first picked when the request headers arrive, before any filter runs.
  fn clear_route_cache(&mut self) {}
  /// Whether the request has a route, which is picked now if the route cache was cleared, as
  /// `route()` picks it.
  fn has_route(&mut self) -> bool {
    false
  }
  /// Makes the router pick the cluster of the route again, as `refreshRouteCluster` does: a
  /// cluster header is read again, and another weighted cluster than those picked is picked.
  fn refresh_route_cluster(&mut self) {}
  /// `addCustomFlag`: a flag for `%CUSTOM_FLAGS%`.
  fn add_custom_flag(&mut self, _flag: &str) {}
  /// `setResponseFlag`.
  fn set_response_flag(&mut self, _flag: ResponseFlag) {}
  /// Takes the stream for a health check, as `StreamInfo::healthCheck(true)` does: it is not
  /// traced, its responses are not charged to the downstream or cluster stats, and
  /// `not_health_check_filter` does not match it.
  fn set_health_check(&mut self) {}
  /// `chargeResponseStat` of an internal request's response `status` in the stats of `cluster`.
  fn charge_cluster_response_code(&mut self, _cluster: &str, _status: u32) {}
  /// Adds one to the counter `name` of `cluster`'s stats, `cluster.<cluster>.<name>`, which is
  /// made when it is first charged: `name` must be one of a bounded number. A cluster that Envoy
  /// does not have is charged nothing.
  fn charge_cluster_counter(&mut self, _cluster: &str, _name: &std::sync::Arc<str>) {}
  /// Charges one of the gRPC stats of the cluster of `names`, under `grpc-web.` if `web` and
  /// under `grpc.` if not. A cluster that Envoy does not have is charged nothing.
  fn charge_cluster_grpc_stat(
    &mut self,
    _names: &std::sync::Arc<GrpcStatNames>,
    _web: bool,
    _stat: GrpcStat,
  ) {
  }
  /// The cluster the request is routed to, if its route forwards it.
  fn cluster_name(&mut self) -> Option<&str> {
    None
  }
  /// How much a filter may buffer in either direction before the stream ends with a 413 for the
  /// request or a 500 for the response; 0 for no limit.
  fn buffer_limit(&self) -> u64 {
    0
  }
  /// Sets the stream's buffer limit for both directions.
  fn set_buffer_limit(&mut self, _limit: u64) {}
  /// `onDecoderFilterAboveWriteBufferHighWatermark` and
  /// `onEncoderFilterAboveWriteBufferHighWatermark` with `above`, or their low counterparts
  /// without: data the filter keeps of its own pushes back on what sends it, the downstream for
  /// the request and the tries' upstream connections for the response. Each raise needs a
  /// lowering of its own.
  fn watermark(&mut self, _direction: Direction, _above: bool) {}
  /// A scheduler that runs this filter's `on_scheduled` hook on the stream's worker thread, which
  /// any thread can commit events to.
  fn new_scheduler(&mut self) -> Option<FilterScheduler> {
    None
  }
  /// This filter's configuration for the stream's route, from the most specific of its weighted
  /// cluster, route, virtual host and route configuration that sets one by the filter's name.
  fn route_config(&mut self) -> Option<RouteConfig> {
    None
  }
  /// This filter's configurations for the stream's route from every level that sets one by the
  /// filter's name, least specific first: the route configuration, virtual host, route and
  /// weighted cluster.
  fn route_configs(&mut self) -> Vec<RouteConfig> {
    Vec::new()
  }
  /// Makes the request's first try go to `host`, the address of a host of the cluster, before
  /// the load balancer picks one; with `strict`, to no other host. Returns false if there is no
  /// stream to set it on.
  fn set_upstream_override_host(&mut self, _host: &str, _strict: bool) -> bool {
    false
  }
  /// The stream's dynamic metadata.
  fn dynamic_metadata(&self) -> Option<&Metadata> {
    None
  }
  fn dynamic_metadata_mut(&mut self) -> Option<&mut Metadata> {
    None
  }
  /// The `metadata` of the stream's route, as last picked: a cleared route cache is not picked
  /// again for it, as Envoy's `StreamInfo::route` is not.
  fn route_metadata(&self) -> Option<&Metadata> {
    None
  }
  /// Whether the stream has a route, as last picked, of a route configuration that ignores path
  /// parameters in path matching.
  fn ignores_path_parameters(&self) -> bool {
    false
  }
  /// What the stream's info says as of now, with its route as last picked.
  fn stream_info(&self) -> Option<StreamInfo<'_>> {
    None
  }
  /// `activeSpan`: the stream's span, if a tracer gave it one.
  fn active_span(&self) -> Option<&crate::tracing::Span> {
    None
  }
  /// Sends `callout`, whose result goes to this filter's `on_http_callout_done` with the ID
  /// returned, unless the stream ends first.
  fn http_callout(&mut self, _callout: HttpCallout) -> Result<u64, HttpCalloutError> {
    Err(HttpCalloutError::CannotCreateRequest)
  }
  /// Starts a stream to `request.cluster`, as Envoy's `AsyncClient::start` does, sending its
  /// headers and body, and ending the request if `end_stream`. Its response goes to this filter's
  /// `on_http_stream_*` hooks with the ID returned, unless the stream ends first. IDs are shared
  /// with callouts.
  fn start_http_stream(
    &mut self,
    _request: HttpCallout,
    _end_stream: bool,
  ) -> Result<u64, HttpCalloutError> {
    Err(HttpCalloutError::CannotCreateRequest)
  }
  /// Sends more of an HTTP stream's request; false if the stream is not this filter's or is over.
  fn http_stream_send_data(&mut self, _stream_id: u64, _data: &[u8], _end_stream: bool) -> bool {
    false
  }
  /// Ends an HTTP stream's request with trailers; false if the stream is not this filter's or is
  /// over.
  fn http_stream_send_trailers(
    &mut self,
    _stream_id: u64,
    _trailers: Vec<(Vec<u8>, Vec<u8>)>,
  ) -> bool {
    false
  }
  /// Resets one of this filter's HTTP streams, whose `on_http_stream_reset` follows.
  fn reset_http_stream(&mut self, _stream_id: u64) {}
  /// Hands one of this filter's HTTP streams to the connection, as ext_proc's
  /// `ThreadLocalStreamManager::deferredErase` does: none of its events come to the filter any
  /// more, and the stream goes on, until its response ends or `close_after_ms` passes, when its
  /// request is ended and the stream reset, and `closed`, if given, is added one to. False if the
  /// stream is not this filter's or is over.
  fn detach_http_stream(
    &mut self,
    _stream_id: u64,
    _close_after_ms: u64,
    _closed: Option<crate::metrics::Counter>,
  ) -> bool {
    false
  }
  /// The response code details of one of this filter's HTTP streams, as its async stream's stream
  /// info has them: `via_upstream` once the upstream's response started, else the router's.
  fn http_stream_details(&self, _stream_id: u64) -> Option<String> {
    None
  }
  /// The stream's filter state.
  fn filter_state(&self) -> Option<&FilterState> {
    None
  }
  fn filter_state_mut(&mut self) -> Option<&mut FilterState> {
    None
  }
}

/// One filter instance for one stream. Every hook has a default that continues.
pub trait HttpFilter {
  fn on_request_headers(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, _cb: &mut dyn FilterCallbacks, _end_stream: bool) -> DataStatus {
    DataStatus::Continue
  }

  fn on_request_trailers(&mut self, _cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    TrailersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    HeadersStatus::Continue
  }

  fn on_response_body(&mut self, _cb: &mut dyn FilterCallbacks, _end_stream: bool) -> DataStatus {
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, _cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    TrailersStatus::Continue
  }

  /// Called on every filter before a local reply is sent, with the body it was asked to have,
  /// which is `LocalReplyData::body_`.
  fn on_local_reply(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _code: u32,
    _details: &str,
    _body: &[u8],
    _reset_imminent: bool,
  ) -> LocalReplyStatus {
    LocalReplyStatus::Continue
  }

  /// `onMatchCallback`: the action of the match tree of an `ExtensionWithMatcher` around this
  /// filter, other than skipping it.
  fn on_match_action(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _action: &crate::filters::composite::Action,
  ) {
  }

  /// Called on the stream's worker thread for each event committed to a scheduler of this
  /// filter, until the stream completes.
  fn on_scheduled(&mut self, _cb: &mut dyn FilterCallbacks, _event_id: u64) {}

  /// Called with the result of a callout this filter sent, until the stream completes.
  fn on_http_callout_done(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _callout_id: u64,
    _result: HttpCalloutResult,
  ) {
  }

  /// Called with the response headers of an HTTP stream this filter started.
  fn on_http_stream_headers(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _stream_id: u64,
    _headers: &HeaderMap,
    _end_stream: bool,
  ) {
  }

  /// Called with response body of an HTTP stream this filter started.
  fn on_http_stream_data(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _stream_id: u64,
    _data: &[u8],
    _end_stream: bool,
  ) {
  }

  /// Called with the response trailers of an HTTP stream this filter started.
  fn on_http_stream_trailers(
    &mut self,
    _cb: &mut dyn FilterCallbacks,
    _stream_id: u64,
    _trailers: &HeaderMap,
  ) {
  }

  /// Called once an HTTP stream this filter started has its whole response.
  fn on_http_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks, _stream_id: u64) {}

  /// Called when an HTTP stream this filter started is reset, by the filter or otherwise.
  fn on_http_stream_reset(&mut self, _cb: &mut dyn FilterCallbacks, _stream_id: u64) {}

  /// Called once when the stream ends, however it ends.
  fn on_stream_complete(&mut self, _cb: &mut dyn FilterCallbacks) {}
}

/// Creates a configured filter for each stream. Shared by all worker threads.
pub trait HttpFilterFactory: Send + Sync {
  fn create(&self) -> Box<dyn HttpFilter>;

  /// Creates the filter of a stream whose filter state is `state`, as a filter that sets
  /// something up in `setDecoderFilterCallbacks` needs.
  fn create_in(&self, _state: &mut FilterState) -> Box<dyn HttpFilter> {
    self.create()
  }
}
