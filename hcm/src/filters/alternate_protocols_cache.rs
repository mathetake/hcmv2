//! Envoy's alternate protocols cache filter
//! (`source/extensions/filters/http/alternate_protocols_cache/`).
//!
//! It stores the `alt-svc` of an upstream response in the alternate protocols cache of the
//! request's cluster, for the connection pools that go by it to pick HTTP/3. HCM v2's upstream
//! connections never are HTTP/3 and a module cannot reach the cache, so the filter leaves every
//! request and response as it is, as Envoy's does.

use crate::filter::{HttpFilter, HttpFilterFactory};
use envoy_types::pb::envoy::extensions::filters::http::alternate_protocols_cache::v3::FilterConfig;
use prost::Message;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.alternate_protocols_cache.v3.FilterConfig";

/// The configuration's one field, `alternate_protocols_cache_options`, is one Envoy ignores.
pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  FilterConfig::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory))
}

struct Factory;

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter)
  }
}

struct Filter;

impl HttpFilter for Filter {}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::filter::{DataStatus, HeadersStatus};
  use crate::filters::testing::FakeCallbacks;
  use crate::headers::HeaderMap;

  #[test]
  fn passes_everything() {
    let factory = new_factory(&[]).unwrap();
    let mut f = factory.create();
    let mut headers = HeaderMap::new();
    headers.add(b":status", b"200");
    headers.add(b"alt-svc", b"h3=\":443\"; ma=86400");
    let mut cb = FakeCallbacks {
      response_headers: Some(headers),
      ..Default::default()
    };
    assert_eq!(
      f.on_request_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
    assert_eq!(
      f.on_response_headers(&mut cb, false),
      HeadersStatus::Continue
    );
    assert_eq!(f.on_response_body(&mut cb, true), DataStatus::Continue);
    let h = cb.response_headers.as_ref().unwrap();
    assert_eq!(h.get(b"alt-svc"), Some(&b"h3=\":443\"; ma=86400"[..]));
    assert!(cb.replies.is_empty());
  }

  #[test]
  fn rejects_what_does_not_parse() {
    assert!(new_factory(b"\xff").is_err());
  }
}
