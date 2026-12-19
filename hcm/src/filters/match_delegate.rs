//! Envoy's `ExtensionWithMatcher`: a filter whose match tree decides, as the stream's headers
//! and trailers come, whether the filter is skipped from then on, or hands it an action, as the
//! composite filter takes one.

use super::composite::{validate_extension, Action, Tree};
use super::compressor::{embedded, failed, invalid};
use super::FactoryContext;
use crate::filter::{
  DataStatus,
  FilterCallbacks,
  HeaderMap,
  HeadersStatus,
  HttpCalloutResult,
  HttpFilter,
  HttpFilterFactory,
  LocalReplyStatus,
  RouteConfig,
  TrailersStatus,
};
use crate::filter_state::FilterState;
use envoy_types::pb::envoy::extensions::common::matching::v3 as proto;
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcherPerRoute";

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::ExtensionWithMatcher::decode(config).map_err(|e| e.to_string())?;
  crate::deprecated::extension_with_matcher(&c)?;
  const M: &str = "ExtensionWithMatcher";
  let Some(extension) = &c.extension_config else {
    return Err(failed(invalid(M, "ExtensionConfig", "value is required")));
  };
  validate_extension(extension).map_err(|cause| failed(embedded(M, "ExtensionConfig", cause)))?;
  let inner = super::factory_of(ctx, extension)?;
  let tree = c
    .xds_matcher
    .as_ref()
    .map(|m| Tree::new(ctx, m).map(Arc::new))
    .transpose()?;
  Ok(Box::new(Factory { inner, tree }))
}

/// `FilterConfigPerRoute`: the tree of the route, in place of the filter's.
struct RouteTree(Arc<Tree>);

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let c = proto::ExtensionWithMatcherPerRoute::decode(config).map_err(|e| e.to_string())?;
  // Envoy checks the inputs of the tree against those a route's may have, but does not act on
  // what it finds; HCM v2 does not check them.
  let ctx = FactoryContext::default();
  let m = c.xds_matcher.unwrap_or_else(|| {
    crate::with(|_: &mut envoy_types::pb::xds::r#type::matcher::v3::Matcher| {})
  });
  Ok(Arc::new(RouteTree(Arc::new(Tree::new(&ctx, &m)?))))
}

struct Factory {
  inner: Box<dyn HttpFilterFactory>,
  tree: Option<Arc<Tree>>,
}

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    self.filter(self.inner.create())
  }

  fn create_in(&self, state: &mut FilterState) -> Box<dyn HttpFilter> {
    self.filter(self.inner.create_in(state))
  }
}

impl Factory {
  fn filter(&self, inner: Box<dyn HttpFilter>) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      inner,
      tree: self.tree.clone(),
      evaluated: false,
      skip: false,
    })
  }
}

/// `DelegatingStreamFilter`.
struct Filter {
  inner: Box<dyn HttpFilter>,
  tree: Option<Arc<Tree>>,
  /// The tree's match is complete.
  evaluated: bool,
  /// The filter is skipped from now on.
  skip: bool,
}

impl Filter {
  /// `evaluateMatchTree` with what the stream has so far.
  fn evaluate(&mut self, cb: &mut dyn FilterCallbacks) {
    if self.evaluated {
      return;
    }
    // A filter without a tree is skipped.
    let Some(tree) = self.tree.clone() else {
      self.skip = true;
      self.evaluated = true;
      return;
    };
    let Some(found) = tree.evaluate(cb) else {
      return;
    };
    self.evaluated = true;
    match found {
      Some(Action::Skip) => self.skip = true,
      Some(action) => self.inner.on_match_action(cb, action),
      None => {},
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if let Some(route) = cb
      .route_config()
      .and_then(|c| c.downcast::<RouteTree>().ok())
    {
      self.tree = Some(route.0.clone());
    }
    self.evaluate(cb);
    match self.skip {
      true => HeadersStatus::Continue,
      false => self.inner.on_request_headers(cb, end_stream),
    }
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    match self.skip {
      true => DataStatus::Continue,
      false => self.inner.on_request_body(cb, end_stream),
    }
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.evaluate(cb);
    match self.skip {
      true => TrailersStatus::Continue,
      false => self.inner.on_request_trailers(cb),
    }
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    self.evaluate(cb);
    match self.skip {
      true => HeadersStatus::Continue,
      false => self.inner.on_response_headers(cb, end_stream),
    }
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    match self.skip {
      true => DataStatus::Continue,
      false => self.inner.on_response_body(cb, end_stream),
    }
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.evaluate(cb);
    match self.skip {
      true => TrailersStatus::Continue,
      false => self.inner.on_response_trailers(cb),
    }
  }

  fn on_local_reply(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    code: u32,
    details: &str,
    body: &[u8],
    reset_imminent: bool,
  ) -> LocalReplyStatus {
    self
      .inner
      .on_local_reply(cb, code, details, body, reset_imminent)
  }

  fn on_match_action(&mut self, cb: &mut dyn FilterCallbacks, action: &Action) {
    self.inner.on_match_action(cb, action);
  }

  fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
    self.inner.on_scheduled(cb, event_id);
  }

  fn on_http_callout_done(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    callout_id: u64,
    result: HttpCalloutResult,
  ) {
    self.inner.on_http_callout_done(cb, callout_id, result);
  }

  fn on_http_stream_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    headers: &HeaderMap,
    end_stream: bool,
  ) {
    self
      .inner
      .on_http_stream_headers(cb, stream_id, headers, end_stream);
  }

  fn on_http_stream_data(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    data: &[u8],
    end_stream: bool,
  ) {
    self
      .inner
      .on_http_stream_data(cb, stream_id, data, end_stream);
  }

  fn on_http_stream_trailers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    stream_id: u64,
    trailers: &HeaderMap,
  ) {
    self.inner.on_http_stream_trailers(cb, stream_id, trailers);
  }

  fn on_http_stream_complete(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    self.inner.on_http_stream_complete(cb, stream_id);
  }

  fn on_http_stream_reset(&mut self, cb: &mut dyn FilterCallbacks, stream_id: u64) {
    self.inner.on_http_stream_reset(cb, stream_id);
  }

  fn on_stream_complete(&mut self, cb: &mut dyn FilterCallbacks) {
    self.inner.on_stream_complete(cb);
  }
}

#[cfg(test)]
mod tests;
