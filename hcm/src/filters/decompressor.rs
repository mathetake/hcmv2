//! Envoy's decompressor filter (`envoy.filters.http.decompressor`): decompresses the body of a
//! request or response whose `content-encoding` starts with its library's encoding, as the body
//! comes, and tells in trailers how many bytes it read and made.

mod library;

use super::compressor::{
  crop_left,
  crop_right,
  embedded,
  failed,
  invalid,
  trim,
  validate_flag,
  validate_library,
};
use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  Direction,
  FilterCallbacks,
  HeaderKind,
  HeaderMap,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use crate::metrics::Counter;
use crate::runtime;
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::filters::http::decompressor::v3 as proto;
use library::{Decompressor, Library};
use prost::Message;
use proto::decompressor::CommonDirectionConfig;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor";

/// The stats of either direction.
#[derive(Debug, Clone, Copy)]
struct Stats {
  decompressed: Counter,
  not_decompressed: Counter,
  total_uncompressed_bytes: Counter,
  total_compressed_bytes: Counter,
}

/// `DecompressorFilterConfig::DirectionConfig`.
#[derive(Debug)]
struct DirectionConfig {
  /// The runtime key and default of `enabled`, without which the direction is enabled.
  enabled: Option<(String, bool)>,
  ignore_no_transform_header: bool,
  stats: Stats,
}

impl DirectionConfig {
  fn new(ctx: &FactoryContext, common: Option<&CommonDirectionConfig>, prefix: &str) -> Self {
    let enabled = common.and_then(|c| c.enabled.as_ref()).map(|f| {
      runtime::declare_boolean(&f.runtime_key);
      (
        f.runtime_key.clone(),
        f.default_value.is_none_or(|v| v.value),
      )
    });
    let counter = |name: &str| ctx.counter(&format!("{prefix}{name}"));
    Self {
      enabled,
      ignore_no_transform_header: common.is_some_and(|c| c.ignore_no_transform_header),
      stats: Stats {
        decompressed: counter("decompressed"),
        not_decompressed: counter("not_decompressed"),
        total_uncompressed_bytes: counter("total_uncompressed_bytes"),
        total_compressed_bytes: counter("total_compressed_bytes"),
      },
    }
  }

  /// `decompressionEnabled`.
  fn enabled(&self) -> bool {
    self
      .enabled
      .as_ref()
      .is_none_or(|(key, default)| runtime::boolean(key, *default))
  }
}

/// `DecompressorFilterConfig`.
#[derive(Debug)]
pub struct Config {
  library: Library,
  request: DirectionConfig,
  response: DirectionConfig,
  advertise_accept_encoding: bool,
  compressed_bytes_trailer: Vec<u8>,
  uncompressed_bytes_trailer: Vec<u8>,
}

/// The constraints of a `CommonDirectionConfig`, as the cause of its message's failure.
fn validate_common(message: &str, common: Option<&CommonDirectionConfig>) -> Result<(), String> {
  let Some(flag) = common.and_then(|c| c.enabled.as_ref()) else {
    return Ok(());
  };
  validate_flag(flag).map_err(|cause| {
    let cause = embedded("CommonDirectionConfig", "Enabled", cause);
    embedded(message, "CommonConfig", cause)
  })
}

/// The constraints of the filter's configuration, and its library.
fn validate(c: &proto::Decompressor) -> Result<&TypedExtensionConfig, String> {
  const M: &str = "Decompressor";
  let Some(library) = &c.decompressor_library else {
    return Err(invalid(M, "DecompressorLibrary", "value is required"));
  };
  validate_library(library).map_err(|cause| embedded(M, "DecompressorLibrary", cause))?;
  if let Some(request) = &c.request_direction_config {
    validate_common("RequestDirectionConfig", request.common_config.as_ref())
      .map_err(|cause| embedded(M, "RequestDirectionConfig", cause))?;
  }
  if let Some(response) = &c.response_direction_config {
    validate_common("ResponseDirectionConfig", response.common_config.as_ref())
      .map_err(|cause| embedded(M, "ResponseDirectionConfig", cause))?;
  }
  Ok(library)
}

impl Config {
  fn new(ctx: &FactoryContext, c: &proto::Decompressor) -> Result<Self, String> {
    let library_config = validate(c).map_err(failed)?;
    let type_url = library_config
      .typed_config
      .as_ref()
      .map_or("", |any| any.type_url.as_str());
    let prefix = format!(
      "decompressor.{}.{}",
      library_config.name,
      Library::stats_prefix(type_url)
    );
    let library = Library::new(
      library_config,
      ctx,
      &format!("{prefix}decompressor_library."),
    )?;
    let request = c.request_direction_config.as_ref();
    let response = c.response_direction_config.as_ref();
    let trailer = |what: &str| {
      format!("x-envoy-decompressor-{}-{what}", library_config.name)
        .to_ascii_lowercase()
        .into_bytes()
    };
    Ok(Self {
      library,
      request: DirectionConfig::new(
        ctx,
        request.and_then(|r| r.common_config.as_ref()),
        &format!("{prefix}request."),
      ),
      response: DirectionConfig::new(
        ctx,
        response.and_then(|r| r.common_config.as_ref()),
        &format!("{prefix}response."),
      ),
      advertise_accept_encoding: request
        .and_then(|r| r.advertise_accept_encoding)
        .is_none_or(|v| v.value),
      compressed_bytes_trailer: trailer("compressed-bytes"),
      uncompressed_bytes_trailer: trailer("uncompressed-bytes"),
    })
  }

  /// `maybeInitDecompress`: the decompressor of a message with headers `h`, if it is
  /// decompressed, whose headers then say what it becomes.
  fn start(&self, direction: &DirectionConfig, h: &mut HeaderMap) -> Option<Box<dyn Decompressor>> {
    let decompress = direction.enabled()
      && (direction.ignore_no_transform_header || !h.has_token(b"cache-control", b"no-transform"))
      && self.content_encoding_matches(h);
    if !decompress {
      direction.stats.not_decompressed.inc();
      return None;
    }
    direction.stats.decompressed.inc();
    h.remove(b"content-length");
    // `modifyContentEncoding`: the first coding is undone.
    let all = trim(h.get(b"content-encoding").unwrap_or_default());
    let remaining = trim(crop_left(all, b',').unwrap_or(all));
    if remaining != all {
      let remaining = remaining.to_vec();
      h.set_in_place(b"content-encoding", &remaining);
    } else {
      h.remove(b"content-encoding");
    }
    Some(self.library.create())
  }

  /// `contentEncodingMatches`.
  fn content_encoding_matches(&self, h: &HeaderMap) -> bool {
    h.get(b"content-encoding").is_some_and(|v| {
      trim(crop_right(v, b',')).eq_ignore_ascii_case(self.library.content_encoding().as_bytes())
    })
  }
}

/// `HeaderUtility::addEncodingToAcceptEncoding`: the codings of `header` but for `encoding`, with
/// or without parameters, and then `encoding`.
fn add_encoding_to_accept_encoding(header: &[u8], encoding: &[u8]) -> Vec<u8> {
  let mut codings: Vec<&[u8]> = header
    .split(|b| *b == b',')
    .map(trim)
    .filter(|c| !c.is_empty() && trim(crop_right(c, b';')) != encoding)
    .collect();
  codings.push(encoding);
  codings.join(&b","[..])
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = proto::Decompressor::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config::new(ctx, &c)?))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      request: None,
      response: None,
    })
  }
}

/// A direction that is decompressed: its decompressor and `ByteTracker`.
struct Decompressing {
  decompressor: Box<dyn Decompressor>,
  compressed_bytes: u64,
  uncompressed_bytes: u64,
}

impl Decompressing {
  /// `decompress`: replaces the body chunk of `kind` with what it decompresses to.
  fn decompress(&mut self, cb: &mut dyn FilterCallbacks, kind: BodyKind, stats: &Stats) {
    let Some(body) = cb.body_mut(kind) else {
      return;
    };
    let output = self.decompressor.decompress(body);
    let (read, made) = (body.len() as u64, output.len() as u64);
    *body = output;
    self.compressed_bytes += read;
    self.uncompressed_bytes += made;
    stats.total_compressed_bytes.add(read);
    stats.total_uncompressed_bytes.add(made);
  }

  /// `reportTotalBytes`.
  fn report(&self, config: &Config, trailers: Option<&mut HeaderMap>) {
    if let Some(trailers) = trailers {
      trailers.add_num(&config.compressed_bytes_trailer, self.compressed_bytes);
      trailers.add_num(&config.uncompressed_bytes_trailer, self.uncompressed_bytes);
    }
  }
}

struct Filter {
  config: Arc<Config>,
  request: Option<Decompressing>,
  response: Option<Decompressing>,
}

fn decompressing(decompressor: Box<dyn Decompressor>) -> Decompressing {
  Decompressing {
    decompressor,
    compressed_bytes: 0,
    uncompressed_bytes: 0,
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    let config = &self.config;
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    if config.response.enabled() && config.advertise_accept_encoding {
      let encoding = config.library.content_encoding().as_bytes();
      let value =
        add_encoding_to_accept_encoding(h.get(b"accept-encoding").unwrap_or_default(), encoding);
      h.set_in_place(b"accept-encoding", &value);
    }
    if !end_stream {
      self.request = config.start(&config.request, h).map(decompressing);
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(request) = &mut self.request else {
      return DataStatus::Continue;
    };
    let trailers = end_stream && cb.add_trailers(Direction::Decode);
    request.decompress(cb, BodyKind::ReceivedRequest, &self.config.request.stats);
    if trailers {
      request.report(&self.config, cb.headers_mut(HeaderKind::RequestTrailers));
    }
    DataStatus::Continue
  }

  fn on_request_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if let Some(request) = &self.request {
      request.report(&self.config, cb.headers_mut(HeaderKind::RequestTrailers));
    }
    TrailersStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    if end_stream {
      return HeadersStatus::Continue;
    }
    let config = &self.config;
    if let Some(h) = cb.headers_mut(HeaderKind::ResponseHeaders) {
      self.response = config.start(&config.response, h).map(decompressing);
    }
    HeadersStatus::Continue
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(response) = &mut self.response else {
      return DataStatus::Continue;
    };
    let trailers = end_stream && cb.add_trailers(Direction::Encode);
    response.decompress(cb, BodyKind::ReceivedResponse, &self.config.response.stats);
    if trailers {
      response.report(&self.config, cb.headers_mut(HeaderKind::ResponseTrailers));
    }
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if let Some(response) = &self.response {
      response.report(&self.config, cb.headers_mut(HeaderKind::ResponseTrailers));
    }
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
