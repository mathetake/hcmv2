//! Envoy's bandwidth limit filter (`envoy.filters.http.bandwidth_limit`): holds the bodies of the
//! requests, the responses or both of a listener or a route to a number of bytes a second, which
//! the streams share through one token bucket.

use super::stream_rate_limiter::{
  Clock,
  SharedTokenBucket,
  StreamRateLimiter,
  Tick,
  TokenBucket,
  DEFAULT_FILL_INTERVAL,
};
use super::FactoryContext;
use crate::filter::{
  BodyKind,
  DataStatus,
  Direction,
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use crate::metrics::{Counter, Gauge, Histogram};
use crate::router::RouteConfig;
use crate::runtime;
use crate::timers::{TimerService, Timers};
use envoy_types::pb::envoy::extensions::filters::http::bandwidth_limit::v3::BandwidthLimit;
use prost::Message;
use std::sync::Arc;
use std::time::Duration;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.bandwidth_limit.v3.BandwidthLimit";
/// Route configurations are of the filter's own type.
pub const ROUTE_TYPE_URL: &str = TYPE_URL;

/// `EnableMode`'s bits.
const REQUEST: i32 = 1;
const RESPONSE: i32 = 2;

/// The events the token timers wake the filter with.
const REQUEST_TOKENS: u64 = 1;
const RESPONSE_TOKENS: u64 = 2;

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

#[derive(Debug)]
struct Stats {
  request_enabled: Counter,
  response_enabled: Counter,
  request_enforced: Counter,
  response_enforced: Counter,
  request_pending: Gauge,
  response_pending: Gauge,
  request_incoming_size: Gauge,
  response_incoming_size: Gauge,
  request_allowed_size: Gauge,
  response_allowed_size: Gauge,
  request_incoming_total_size: Counter,
  response_incoming_total_size: Counter,
  request_allowed_total_size: Counter,
  response_allowed_total_size: Counter,
  request_transfer_duration: Histogram,
  response_transfer_duration: Histogram,
}

impl Stats {
  /// `<stat_prefix>.http_bandwidth_limit.<stat>` in the server's scope, for the filter's
  /// configuration as for a route's: the connection manager's prefix is not in the names.
  fn new(stat_prefix: &str) -> Self {
    let name = |stat: &str| format!("{stat_prefix}.http_bandwidth_limit.{stat}");
    let counter = |stat: &str| Counter::define(&name(stat));
    let gauge = |stat: &str| Gauge::define(&name(stat));
    let histogram = |stat: &str| Histogram::define(&name(stat));
    Self {
      request_enabled: counter("request_enabled"),
      response_enabled: counter("response_enabled"),
      request_enforced: counter("request_enforced"),
      response_enforced: counter("response_enforced"),
      request_pending: gauge("request_pending"),
      response_pending: gauge("response_pending"),
      request_incoming_size: gauge("request_incoming_size"),
      response_incoming_size: gauge("response_incoming_size"),
      request_allowed_size: gauge("request_allowed_size"),
      response_allowed_size: gauge("response_allowed_size"),
      request_incoming_total_size: counter("request_incoming_total_size"),
      response_incoming_total_size: counter("response_incoming_total_size"),
      request_allowed_total_size: counter("request_allowed_total_size"),
      response_allowed_total_size: counter("response_allowed_total_size"),
      request_transfer_duration: histogram("request_transfer_duration"),
      response_transfer_duration: histogram("response_transfer_duration"),
    }
  }
}

/// `FilterConfig`, of the filter or of a route.
struct Config {
  enable_mode: i32,
  fill_interval: Duration,
  /// The `runtime_enabled` flag's key and default.
  enabled: Option<(String, bool)>,
  stats: Stats,
  /// The response trailers with how long the request took, how long the filter held it, and the
  /// two for the response.
  request_delay_trailer: Vec<u8>,
  response_delay_trailer: Vec<u8>,
  request_filter_delay_trailer: Vec<u8>,
  response_filter_delay_trailer: Vec<u8>,
  enable_response_trailers: bool,
  /// The bucket every stream of the configuration takes its tokens from.
  bucket: SharedTokenBucket,
  clock: Clock,
  timers: Arc<dyn Timers>,
}

impl Config {
  fn new(
    config: &[u8],
    per_route: bool,
    clock: Clock,
    timers: Arc<dyn Timers>,
  ) -> Result<Self, String> {
    const M: &str = "BandwidthLimit";
    let c = BandwidthLimit::decode(config).map_err(|e| e.to_string())?;
    if c.stat_prefix.is_empty() {
      let reason = "value length must be at least 1 characters";
      return Err(invalid(M, "StatPrefix", reason));
    }
    if !(0 ..= 3).contains(&c.enable_mode) {
      let reason = "value must be one of the defined enum values";
      return Err(invalid(M, "EnableMode", reason));
    }
    let limit_kbps = c.limit_kbps.as_ref().map(|l| l.value);
    if limit_kbps == Some(0) {
      let reason = "value must be greater than or equal to 1";
      return Err(invalid(M, "LimitKbps", reason));
    }
    let fill_interval = match &c.fill_interval {
      None => DEFAULT_FILL_INTERVAL,
      Some(d) => {
        let nanos = i128::from(d.seconds) * 1_000_000_000 + i128::from(d.nanos);
        if !(20_000_000 ..= 1_000_000_000).contains(&nanos) {
          let reason = "value must be inside range [20ms, 1s]";
          return Err(invalid(M, "FillInterval", reason));
        }
        // Whole milliseconds, as `PROTOBUF_GET_MS_OR_DEFAULT` reads it.
        Duration::from_millis((nanos / 1_000_000) as u64)
      },
    };
    let enabled = match &c.runtime_enabled {
      None => None,
      Some(flag) => {
        let Some(default) = &flag.default_value else {
          return Err(invalid(
            M,
            "RuntimeEnabled",
            "embedded message failed validation | caused by \
             RuntimeFeatureFlagValidationError.DefaultValue: value is required",
          ));
        };
        runtime::declare_boolean(&flag.runtime_key);
        Some((flag.runtime_key.clone(), default.value))
      },
    };
    if c
      .response_trailer_prefix
      .bytes()
      .any(|b| matches!(b, 0 | b'\n' | b'\r'))
    {
      let reason = "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"";
      return Err(invalid(M, "ResponseTrailerPrefix", reason));
    }
    if per_route && limit_kbps.is_none() {
      return Err("limit must be set for per route filter config".to_string());
    }
    let trailer = |name: &str| {
      let name = if c.response_trailer_prefix.is_empty() {
        name.to_string()
      } else {
        format!("{}-{name}", c.response_trailer_prefix)
      };
      name.to_ascii_lowercase().into_bytes()
    };
    Ok(Self {
      enable_mode: c.enable_mode,
      fill_interval,
      enabled,
      stats: Stats::new(&c.stat_prefix),
      request_delay_trailer: trailer("bandwidth-request-delay-ms"),
      response_delay_trailer: trailer("bandwidth-response-delay-ms"),
      request_filter_delay_trailer: trailer("bandwidth-request-filter-delay-ms"),
      response_filter_delay_trailer: trailer("bandwidth-response-filter-delay-ms"),
      enable_response_trailers: c.enable_response_trailers,
      bucket: TokenBucket::shared(limit_kbps.unwrap_or(0), fill_interval, clock()),
      clock,
      timers,
    })
  }

  /// Whether the filter limits `direction`, as the runtime has it now.
  fn limits(&self, direction: i32) -> bool {
    let enabled = match &self.enabled {
      None => true,
      Some((key, default)) => runtime::boolean(key, *default),
    };
    enabled && self.enable_mode & direction != 0
  }
}

fn clock() -> Clock {
  Arc::new(crate::clock::monotonic)
}

pub fn new_factory(
  _: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let timers = TimerService::global().clone();
  let config = Config::new(config, false, clock(), timers)?;
  Ok(Box::new(Factory(Arc::new(config))))
}

/// A route's configuration has a bucket and stats of its own.
pub fn new_route_config(config: &[u8]) -> Result<RouteConfig, String> {
  let timers = TimerService::global().clone();
  Ok(Arc::new(Config::new(config, true, clock(), timers)?))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter::new(self.0.clone()))
  }
}

/// One direction of a stream that the filter limits.
struct Limited {
  /// The configuration the stream had when the direction's headers came.
  config: Arc<Config>,
  limiter: StreamRateLimiter,
  /// When the direction's first data came, until its last went on.
  started: Option<Duration>,
  /// How long the filter held data back.
  delay: Duration,
}

impl Limited {
  fn new(
    cb: &mut dyn FilterCallbacks,
    config: Arc<Config>,
    direction: Direction,
    event_id: u64,
  ) -> Option<Self> {
    let limiter = StreamRateLimiter::new(
      cb,
      direction,
      event_id,
      config.bucket.clone(),
      config.fill_interval,
      config.clock.clone(),
      config.timers.clone(),
    )?;
    Some(Self {
      config,
      limiter,
      started: None,
      delay: Duration::ZERO,
    })
  }

  /// Notes the direction's first data; true for the first.
  fn start(&mut self) -> bool {
    if self.started.is_some() {
      return false;
    }
    self.started = Some((self.config.clock)());
    true
  }

  /// How long the direction took, in whole milliseconds, once: when its last data went on.
  fn finish(&mut self) -> Option<u64> {
    let started = self.started.take()?;
    Some((self.config.clock)().saturating_sub(started).as_millis() as u64)
  }
}

struct Filter {
  config: Arc<Config>,
  request: Option<Limited>,
  response: Option<Limited>,
  /// How long the request took, for the response's trailers.
  request_duration_ms: u64,
  /// The response has trailers, its own or the filter's, for the filter to add to.
  has_trailers: bool,
}

impl Filter {
  fn new(config: Arc<Config>) -> Self {
    Self {
      config,
      request: None,
      response: None,
      request_duration_ms: 0,
      has_trailers: false,
    }
  }

  /// `getConfig`: the route's configuration, or the filter's.
  fn resolve(&self, cb: &mut dyn FilterCallbacks) -> Arc<Config> {
    cb.route_config()
      .and_then(|r| r.downcast::<Config>().ok())
      .unwrap_or_else(|| self.config.clone())
  }

  /// `updateStatsOnDecodeFinish`.
  fn finish_request(&mut self) {
    let Some(r) = &mut self.request else {
      return;
    };
    if let Some(ms) = r.finish() {
      self.request_duration_ms = ms;
      r.config.stats.request_transfer_duration.record(ms);
      r.config.stats.request_pending.dec();
    }
  }

  /// `updateStatsOnEncodeFinish`: the response's trailers get the delays.
  fn finish_response(&mut self, cb: &mut dyn FilterCallbacks) {
    let Some(r) = &mut self.response else {
      return;
    };
    let Some(ms) = r.finish() else {
      return;
    };
    let config = r.config.clone();
    let trailers = cb
      .headers_mut(HeaderKind::ResponseTrailers)
      .filter(|_| config.enable_response_trailers && self.has_trailers);
    if let Some(trailers) = trailers {
      let mut set = |name: &[u8], ms: u64| {
        if ms > 0 {
          trailers.set(name, ms.to_string().as_bytes());
        }
      };
      set(&config.request_delay_trailer, self.request_duration_ms);
      if let Some(request) = &mut self.request {
        let delay = std::mem::take(&mut request.delay);
        set(
          &config.request_filter_delay_trailer,
          delay.as_millis() as u64,
        );
      }
      set(&config.response_delay_trailer, ms);
      let delay = std::mem::take(&mut r.delay);
      set(
        &config.response_filter_delay_trailer,
        delay.as_millis() as u64,
      );
    }
    config.stats.response_transfer_duration.record(ms);
    config.stats.response_pending.dec();
  }
}

/// Takes the data the running body hook got.
fn take_received(cb: &mut dyn FilterCallbacks, kind: BodyKind) -> Vec<u8> {
  cb.body_mut(kind).map(std::mem::take).unwrap_or_default()
}

impl HttpFilter for Filter {
  fn on_request_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    let config = self.resolve(cb);
    if config.limits(REQUEST) {
      config.stats.request_enabled.inc();
      self.request = Limited::new(cb, config, Direction::Decode, REQUEST_TOKENS);
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(r) = &mut self.request else {
      return DataStatus::Continue;
    };
    let started = r.start();
    let stats = &r.config.stats;
    if started {
      stats.request_pending.inc();
    }
    let data = take_received(cb, BodyKind::ReceivedRequest);
    stats.request_incoming_size.set(data.len() as u64);
    stats.request_incoming_total_size.add(data.len() as u64);
    r.limiter.write_data(cb, data, end_stream, false);
    DataStatus::StopIterationNoBuffer
  }

  fn on_request_trailers(&mut self, _: &mut dyn FilterCallbacks) -> TrailersStatus {
    let Some(r) = &mut self.request else {
      return TrailersStatus::Continue;
    };
    if r.limiter.on_trailers() {
      return TrailersStatus::StopIteration;
    }
    self.finish_request();
    TrailersStatus::Continue
  }

  fn on_response_headers(&mut self, cb: &mut dyn FilterCallbacks, _: bool) -> HeadersStatus {
    let config = self.resolve(cb);
    if config.limits(RESPONSE) {
      config.stats.response_enabled.inc();
      self.response = Limited::new(cb, config, Direction::Encode, RESPONSE_TOKENS);
    }
    HeadersStatus::Continue
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    let Some(r) = &mut self.response else {
      return DataStatus::Continue;
    };
    // The filter's trailers, which a response that has its own gets them in instead.
    let trailer_added =
      end_stream && r.config.enable_response_trailers && cb.add_trailers(Direction::Encode);
    self.has_trailers |= trailer_added;
    let started = r.start();
    let stats = &r.config.stats;
    if started {
      stats.response_pending.inc();
    }
    let data = take_received(cb, BodyKind::ReceivedResponse);
    stats.response_incoming_size.set(data.len() as u64);
    stats.response_incoming_total_size.add(data.len() as u64);
    r.limiter.write_data(cb, data, end_stream, trailer_added);
    DataStatus::StopIterationNoBuffer
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    let Some(r) = &mut self.response else {
      return TrailersStatus::Continue;
    };
    self.has_trailers = true;
    if r.limiter.on_trailers() {
      return TrailersStatus::StopIteration;
    }
    self.finish_response(cb);
    TrailersStatus::Continue
  }

  fn on_scheduled(&mut self, cb: &mut dyn FilterCallbacks, event_id: u64) {
    let limited = match event_id {
      REQUEST_TOKENS => &mut self.request,
      RESPONSE_TOKENS => &mut self.response,
      _ => return,
    };
    let Some(l) = limited.as_mut().filter(|l| l.limiter.expects(event_id)) else {
      return;
    };
    let Tick {
      written,
      buffered,
      end_stream,
      continue_iteration,
    } = l.limiter.on_timer(cb);
    let stats = &l.config.stats;
    let (allowed, total, enforced) = if event_id == REQUEST_TOKENS {
      (
        &stats.request_allowed_size,
        &stats.request_allowed_total_size,
        &stats.request_enforced,
      )
    } else {
      (
        &stats.response_allowed_size,
        &stats.response_allowed_total_size,
        &stats.response_enforced,
      )
    };
    allowed.set(written);
    total.add(written);
    if buffered > 0 {
      enforced.inc();
      l.delay += l.config.fill_interval;
    }
    if !end_stream && !continue_iteration {
      return;
    }
    if event_id == REQUEST_TOKENS {
      self.finish_request();
      if continue_iteration {
        cb.continue_decoding();
      }
    } else {
      self.finish_response(cb);
      if continue_iteration {
        cb.continue_encoding();
      }
    }
  }

  fn on_stream_complete(&mut self, _: &mut dyn FilterCallbacks) {
    for limited in [&mut self.request, &mut self.response]
      .into_iter()
      .flatten()
    {
      limited.limiter.destroy();
    }
  }
}

#[cfg(test)]
mod tests;
