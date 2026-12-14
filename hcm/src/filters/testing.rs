//! A stream's callbacks for the tests of the filters ported from Envoy.

use crate::filter::{
  BodyKind,
  Direction,
  FilterCallbacks,
  HeaderKind,
  HeaderMap,
  LocalReply,
  ResponseFlag,
  ResponseFrame,
  RouteConfig,
  StreamInfo,
};
use crate::filters::rate_limit::RoutePolicies;
use crate::router::RouteRateLimits;

#[derive(Default)]
pub struct FakeCallbacks {
  pub request_headers: Option<HeaderMap>,
  pub request_trailers: Option<HeaderMap>,
  pub response_headers: Option<HeaderMap>,
  pub response_trailers: Option<HeaderMap>,
  /// The body chunk the running body hook got.
  pub received: Option<Vec<u8>>,
  pub route: Option<RouteConfig>,
  /// Every level's route configuration, least specific first.
  pub routes: Vec<RouteConfig>,
  pub buffer_limit: Option<u64>,
  pub replies: Vec<LocalReply>,
  pub sent: Vec<ResponseFrame>,
  pub continued: usize,
  /// The cluster of the route, if it forwards.
  pub cluster: Option<String>,
  /// The monotonic clock of the stream's info, in nanoseconds.
  pub now_ns: u64,
  pub flags: Vec<ResponseFlag>,
  /// The `rate_limits` of the route, of its virtual host, and `include_vh_rate_limits`.
  pub rate_limits: Option<(RoutePolicies, RoutePolicies, bool)>,
}

impl FakeCallbacks {
  pub fn with_request(pairs: &[(&str, &str)]) -> Self {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    Self {
      request_headers: Some(h),
      ..Self::default()
    }
  }
}

impl FilterCallbacks for FakeCallbacks {
  fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_ref(),
      HeaderKind::RequestTrailers => self.request_trailers.as_ref(),
      HeaderKind::ResponseHeaders => self.response_headers.as_ref(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_ref(),
    }
  }

  fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_mut(),
      HeaderKind::RequestTrailers => self.request_trailers.as_mut(),
      HeaderKind::ResponseHeaders => self.response_headers.as_mut(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_mut(),
    }
  }

  fn body_mut(&mut self, kind: BodyKind) -> Option<&mut Vec<u8>> {
    match kind {
      BodyKind::ReceivedRequest | BodyKind::ReceivedResponse => self.received.as_mut(),
      _ => None,
    }
  }

  fn append_body(&mut self, _kind: BodyKind, _data: &[u8]) -> bool {
    false
  }

  fn received_buffered_body(&self, _direction: Direction) -> bool {
    false
  }

  fn send_local_reply(&mut self, reply: LocalReply) {
    self.replies.push(reply);
  }

  fn continue_decoding(&mut self) {
    self.continued += 1;
  }

  fn continue_encoding(&mut self) {
    self.continued += 1;
  }

  fn set_buffer_limit(&mut self, limit: u64) {
    self.buffer_limit = Some(limit);
  }

  fn route_config(&mut self) -> Option<RouteConfig> {
    self.route.clone()
  }

  fn route_configs(&mut self) -> Vec<RouteConfig> {
    self.routes.clone()
  }

  fn send_response(&mut self, frame: ResponseFrame) {
    self.sent.push(frame);
  }

  fn cluster_name(&mut self) -> Option<&str> {
    self.cluster.as_deref()
  }

  fn stream_info(&self) -> Option<StreamInfo<'_>> {
    Some(StreamInfo {
      now_ns: self.now_ns,
      ..StreamInfo::default()
    })
  }

  fn route_rate_limits(&self) -> Option<RouteRateLimits<'_>> {
    let (route, virtual_host, include_virtual_host) = self.rate_limits.as_ref()?;
    Some(RouteRateLimits {
      route,
      virtual_host,
      include_virtual_host: *include_virtual_host,
    })
  }

  fn set_response_flag(&mut self, flag: ResponseFlag) {
    self.flags.push(flag);
  }
}
