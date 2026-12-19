//! Envoy's buffer filter (`envoy.filters.http.buffer`): holds a request until its body is whole,
//! within a limit over which the connection manager replies 413, and gives it a `content-length`
//! if it has none.

use crate::filter::{
  BodyKind,
  DataStatus,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use crate::router::RouteConfig;
use envoy_types::pb::envoy::extensions::filters::http::buffer::v3::buffer_per_route::Override;
use envoy_types::pb::envoy::extensions::filters::http::buffer::v3::{Buffer, BufferPerRoute};
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer";
pub const ROUTE_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settings {
  disabled: bool,
  max_request_bytes: u64,
}

const MAX_REQUEST_BYTES_REQUIRED: &str =
  "BufferValidationError.MaxRequestBytes: value is required and must not be nil.";

/// A validation error as Envoy reports it.
fn failed(cause: &str) -> String {
  format!("Proto constraint validation failed ({cause})")
}

fn max_request_bytes(b: &Buffer) -> Result<u64, &'static str> {
  b.max_request_bytes
    .map(|v| u64::from(v.value))
    .ok_or(MAX_REQUEST_BYTES_REQUIRED)
}

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let b = Buffer::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Settings {
    disabled: false,
    max_request_bytes: max_request_bytes(&b).map_err(failed)?,
  })))
}

pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let b = BufferPerRoute::decode(config).map_err(|e| e.to_string())?;
  let settings = match b.r#override {
    Some(Override::Disabled(true)) => Settings {
      disabled: true,
      max_request_bytes: 0,
    },
    Some(Override::Disabled(false)) => {
      return Err(failed(
        "BufferPerRouteValidationError.Disabled: value must equal true",
      ))
    },
    Some(Override::Buffer(b)) => Settings {
      disabled: false,
      max_request_bytes: max_request_bytes(&b).map_err(|cause| {
        failed(&format!(
          "BufferPerRouteValidationError.Buffer: embedded message failed validation | caused by \
           {cause}"
        ))
      })?,
    },
    _ => return Err(failed("field: \"override\", reason: is required")),
  };
  Ok(Arc::new(settings))
}

struct Factory(Settings);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      settings: self.0,
      content_length: 0,
      buffering: false,
    })
  }
}

struct Filter {
  settings: Settings,
  content_length: u64,
  /// The request headers are held, so they get a `content-length` once the body is whole.
  buffering: bool,
}

impl Filter {
  fn maybe_add_content_length(&self, cb: &mut dyn FilterCallbacks) {
    if !self.buffering {
      return;
    }
    if let Some(h) = cb
      .headers_mut(HeaderKind::RequestHeaders)
      .filter(|h| !h.contains(b"content-length"))
    {
      h.add(
        b"content-length",
        self.content_length.to_string().as_bytes(),
      );
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if end_stream {
      return HeadersStatus::Continue;
    }
    if let Some(route) = cb.route_config() {
      if let Some(s) = route.downcast_ref::<Settings>() {
        self.settings = *s;
      }
    }
    if self.settings.disabled {
      return HeadersStatus::Continue;
    }
    cb.set_buffer_limit(self.settings.max_request_bytes);
    self.buffering = true;
    HeadersStatus::StopIteration
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    self.content_length += cb
      .body_mut(BodyKind::ReceivedRequest)
      .map_or(0, |b| b.len() as u64);
    if end_stream || self.settings.disabled {
      self.maybe_add_content_length(cb);
      return DataStatus::Continue;
    }
    DataStatus::StopIterationAndBuffer
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    self.maybe_add_content_length(cb);
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::google::protobuf::UInt32Value;

  fn buffer(max: u32) -> Buffer {
    with(|b: &mut Buffer| b.max_request_bytes = Some(with(|v: &mut UInt32Value| v.value = max)))
  }

  fn filter(max: u32) -> Box<dyn HttpFilter> {
    new_factory(&buffer(max).encode_to_vec()).unwrap().create()
  }

  fn per_route(o: Option<Override>) -> Result<RouteConfig, String> {
    new_route_config(&with(|r: &mut BufferPerRoute| r.r#override = o).encode_to_vec())
  }

  fn data(cb: &mut FakeCallbacks, f: &mut dyn HttpFilter, d: &str, end: bool) -> DataStatus {
    cb.received = Some(d.as_bytes().to_vec());
    f.on_request_body(cb, end)
  }

  #[test]
  fn configurations_that_envoy_rejects_are_rejected() {
    assert_eq!(
      new_factory(&Buffer::default().encode_to_vec()).err(),
      Some(failed(MAX_REQUEST_BYTES_REQUIRED))
    );
    assert!(new_factory(b"\xff").is_err());
    assert_eq!(
      per_route(None).err(),
      Some(failed("field: \"override\", reason: is required"))
    );
    assert_eq!(
      per_route(Some(Override::Disabled(false))).err(),
      Some(failed(
        "BufferPerRouteValidationError.Disabled: value must equal true"
      ))
    );
    assert_eq!(
      per_route(Some(Override::Buffer(Buffer::default()))).err(),
      Some(failed(&format!(
        "BufferPerRouteValidationError.Buffer: embedded message failed validation | caused by \
         {MAX_REQUEST_BYTES_REQUIRED}"
      )))
    );
    assert!(new_route_config(b"\xff").is_err());
  }

  #[test]
  fn a_request_is_held_until_its_body_is_whole_and_gets_its_length() {
    let mut f = filter(8);
    let mut cb = FakeCallbacks::with_request(&[(":method", "POST")]);
    assert_eq!(
      f.on_request_headers(&mut cb, false),
      HeadersStatus::StopIteration
    );
    assert_eq!(cb.buffer_limit, Some(8));
    assert_eq!(
      data(&mut cb, &mut *f, "abc", false),
      DataStatus::StopIterationAndBuffer
    );
    assert_eq!(data(&mut cb, &mut *f, "de", true), DataStatus::Continue);
    let h = cb.request_headers.as_ref().unwrap();
    assert_eq!(h.get(b"content-length"), Some(&b"5"[..]));
  }

  #[test]
  fn a_length_the_request_has_is_kept() {
    let mut f = filter(8);
    let mut cb = FakeCallbacks::with_request(&[("content-length", "7")]);
    f.on_request_headers(&mut cb, false);
    data(&mut cb, &mut *f, "abc", true);
    let h = cb.request_headers.as_ref().unwrap();
    assert_eq!(h.get_all(b"content-length"), [&b"7"[..]]);
  }

  #[test]
  fn trailers_end_the_body() {
    let mut f = filter(8);
    let mut cb = FakeCallbacks::with_request(&[]);
    f.on_request_headers(&mut cb, false);
    data(&mut cb, &mut *f, "abc", false);
    assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
    let h = cb.request_headers.as_ref().unwrap();
    assert_eq!(h.get(b"content-length"), Some(&b"3"[..]));
  }

  #[test]
  fn a_request_without_a_body_is_not_held() {
    let mut f = filter(8);
    let mut cb = FakeCallbacks::with_request(&[]);
    assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
    assert_eq!(cb.buffer_limit, None);
    assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
    assert!(!cb.request_headers.unwrap().contains(b"content-length"));
  }

  #[test]
  fn the_route_s_configuration_wins() {
    let mut f = filter(8);
    let mut cb = FakeCallbacks::with_request(&[]);
    cb.route = Some(per_route(Some(Override::Buffer(buffer(3)))).unwrap());
    f.on_request_headers(&mut cb, false);
    assert_eq!(cb.buffer_limit, Some(3));

    let mut f = filter(8);
    let mut cb = FakeCallbacks::with_request(&[]);
    cb.route = Some(per_route(Some(Override::Disabled(true))).unwrap());
    assert_eq!(
      f.on_request_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    assert_eq!(cb.buffer_limit, None);
    assert_eq!(data(&mut cb, &mut *f, "abc", false), DataStatus::Continue);
    assert!(!cb.request_headers.unwrap().contains(b"content-length"));
  }
}
