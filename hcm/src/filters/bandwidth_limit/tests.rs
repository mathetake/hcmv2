use super::*;
use crate::filters::testing::{FakeCallbacks, FakeTimers};
use crate::runtime::tests::{with_values, Value as RuntimeValue};
use crate::stream::Resume;
use envoy_types::pb::envoy::config::core::v3::RuntimeFeatureFlag;
use envoy_types::pb::google::protobuf::{BoolValue, Duration as DurationProto, UInt64Value};
use std::sync::atomic::{AtomicU64, Ordering};

/// A second's fill interval starts the bucket of a kilobyte a second full.
const SLOW: fn(&mut BandwidthLimit) = |c| {
  c.limit_kbps = Some(crate::with(|l: &mut UInt64Value| l.value = 1));
  c.fill_interval = Some(crate::with(|d: &mut DurationProto| d.seconds = 1));
};

fn encode(f: impl FnOnce(&mut BandwidthLimit)) -> Vec<u8> {
  crate::with(|c: &mut BandwidthLimit| {
    c.stat_prefix = "bw".to_string();
    f(c)
  })
  .encode_to_vec()
}

struct Harness {
  config: Arc<Config>,
  timers: Arc<FakeTimers>,
  /// The clock, in milliseconds.
  now: Arc<AtomicU64>,
}

impl Harness {
  fn new(f: impl FnOnce(&mut BandwidthLimit)) -> Self {
    let timers = Arc::new(FakeTimers::default());
    let now = Arc::new(AtomicU64::new(0));
    let config = Arc::new(Self::config(&now, &timers, false, f).unwrap());
    Self {
      config,
      timers,
      now,
    }
  }

  fn config(
    now: &Arc<AtomicU64>,
    timers: &Arc<FakeTimers>,
    per_route: bool,
    f: impl FnOnce(&mut BandwidthLimit),
  ) -> Result<Config, String> {
    let now = now.clone();
    let clock: Clock = Arc::new(move || Duration::from_millis(now.load(Ordering::Relaxed)));
    Config::new(&encode(f), per_route, clock, timers.clone())
  }

  /// A route's configuration, on the harness's clock and timers.
  fn route(&self, f: impl FnOnce(&mut BandwidthLimit)) -> RouteConfig {
    Arc::new(Self::config(&self.now, &self.timers, true, f).unwrap())
  }

  fn filter(&self) -> Filter {
    Filter::new(self.config.clone())
  }

  fn advance(&self, ms: u64) {
    self.now.fetch_add(ms, Ordering::Relaxed);
  }

  fn scheduled(&self) -> Vec<(Duration, u64)> {
    self.timers.scheduled.lock().unwrap().clone()
  }
}

fn error(f: impl FnOnce(&mut BandwidthLimit)) -> String {
  let (now, timers) = Default::default();
  Harness::config(&now, &timers, false, f).err().unwrap()
}

/// What the filter let on since the last call: the direction, the bytes and whether they ended
/// the stream.
fn injected(cb: &mut FakeCallbacks) -> Vec<(Direction, usize, bool)> {
  std::mem::take(&mut cb.injected)
    .into_iter()
    .map(|(direction, resume)| match resume {
      Resume::Data(data, end_stream) => (direction, data.len(), end_stream),
      other => panic!("{other:?}"),
    })
    .collect()
}

fn request_body(f: &mut Filter, cb: &mut FakeCallbacks, n: usize, end_stream: bool) -> DataStatus {
  cb.received = Some(vec![b'a'; n]);
  let status = f.on_request_body(cb, end_stream);
  assert!(cb.received.as_ref().is_none_or(Vec::is_empty) || status == DataStatus::Continue);
  status
}

fn response_body(f: &mut Filter, cb: &mut FakeCallbacks, n: usize, end_stream: bool) -> DataStatus {
  cb.received = Some(vec![b'a'; n]);
  cb.ending_body = end_stream;
  let status = f.on_response_body(cb, end_stream);
  cb.ending_body = false;
  status
}

fn trailers(cb: &FakeCallbacks) -> Vec<(String, String)> {
  let lossy = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
  cb.response_trailers
    .as_ref()
    .map(|t| t.iter().map(|(k, v)| (lossy(k), lossy(v))).collect())
    .unwrap_or_default()
}

#[test]
fn configurations_are_validated() {
  let invalid = |field: &str, reason: &str| {
    format!("Proto constraint validation failed (BandwidthLimitValidationError.{field}: {reason})")
  };
  assert_eq!(
    error(|c| c.stat_prefix.clear()),
    invalid("StatPrefix", "value length must be at least 1 characters")
  );
  assert_eq!(
    error(|c| c.enable_mode = 4),
    invalid("EnableMode", "value must be one of the defined enum values")
  );
  assert_eq!(
    error(|c| c.limit_kbps = Some(UInt64Value::default())),
    invalid("LimitKbps", "value must be greater than or equal to 1")
  );
  for nanos in [19_999_999, 1_000_000_001] {
    assert_eq!(
      error(|c| {
        c.fill_interval = Some(crate::with(|d: &mut DurationProto| {
          d.seconds = i64::from(nanos / 1_000_000_000);
          d.nanos = nanos % 1_000_000_000;
        }))
      }),
      invalid("FillInterval", "value must be inside range [20ms, 1s]")
    );
  }
  assert_eq!(
    error(|c| c.runtime_enabled = Some(RuntimeFeatureFlag::default())),
    invalid(
      "RuntimeEnabled",
      "embedded message failed validation | caused by \
       RuntimeFeatureFlagValidationError.DefaultValue: value is required"
    )
  );
  assert_eq!(
    error(|c| c.response_trailer_prefix = "a\nb".to_string()),
    invalid(
      "ResponseTrailerPrefix",
      "value does not match regex pattern \"^[^\\000\\n\\r]*$\""
    )
  );
  // A route's configuration needs a limit, where the filter's without one lets nothing on.
  let (now, timers) = Default::default();
  assert_eq!(
    Harness::config(&now, &timers, true, |_| {}).err().unwrap(),
    "limit must be set for per route filter config"
  );
  assert!(Harness::config(&now, &timers, false, |_| {}).is_ok());
  assert!(Harness::config(&now, &timers, true, SLOW).is_ok());
}

#[test]
fn a_request_goes_on_as_the_bucket_fills() {
  let h = Harness::new(|c| {
    c.enable_mode = REQUEST;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  assert_eq!(
    request_body(&mut f, &mut cb, 700, false),
    DataStatus::StopIterationNoBuffer
  );
  assert_eq!(
    request_body(&mut f, &mut cb, 800, true),
    DataStatus::StopIterationNoBuffer
  );
  // Nothing goes on before the worker gets to the timer, which is not one of the timers'.
  assert!(cb.injected.is_empty());
  assert!(h.scheduled().is_empty());
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert!(cb.injected.is_empty());
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Decode, 1024, false)]);
  assert_eq!(h.scheduled(), [(Duration::from_secs(1), REQUEST_TOKENS)]);
  // The bucket was full, so it fills again from when it was made.
  h.advance(1000);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Decode, 476, true)]);
  assert_eq!(h.scheduled().len(), 1);
  assert_eq!(cb.continued, 0);
  // The timer fires once.
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  assert!(cb.injected.is_empty());
  // The response is not limited.
  assert_eq!(
    f.on_response_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  assert_eq!(
    response_body(&mut f, &mut cb, 5000, true),
    DataStatus::Continue
  );
  assert_eq!(cb.received.as_ref().map(Vec::len), Some(5000));
  assert_eq!(f.on_response_trailers(&mut cb), TrailersStatus::Continue);
}

#[test]
fn what_the_bucket_lacks_waits_a_fill_interval_at_a_time() {
  let h = Harness::new(|c| {
    c.enable_mode = RESPONSE;
    c.limit_kbps = Some(crate::with(|l: &mut UInt64Value| l.value = 1));
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_request_headers(&mut cb, true);
  assert_eq!(request_body(&mut f, &mut cb, 9, true), DataStatus::Continue);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 200, true);
  // A fill interval's tokens are there at first: 1024 a second for 50 milliseconds.
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 51, false)]);
  assert_eq!(h.scheduled(), [(DEFAULT_FILL_INTERVAL, RESPONSE_TOKENS)]);
  // A timer that fires late finds more tokens.
  h.advance(100);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 102, false)]);
  h.advance(50);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 47, true)]);
  assert_eq!(h.scheduled().len(), 2);
}

#[test]
fn streams_of_a_configuration_share_its_bucket() {
  let h = Harness::new(|c| {
    c.enable_mode = RESPONSE;
    SLOW(c);
  });
  let mut streams: Vec<(Filter, FakeCallbacks)> = (0 .. 2)
    .map(|_| (h.filter(), FakeCallbacks::with_request(&[])))
    .collect();
  for (f, cb) in &mut streams {
    f.on_response_headers(cb, false);
    response_body(f, cb, 600, true);
  }
  // A bucket drawn from while full does not note when, so it fills once more at once.
  h.advance(5000);
  let mut let_on = Vec::new();
  for (f, cb) in &mut streams {
    f.on_scheduled(cb, RESPONSE_TOKENS);
    let_on.extend(injected(cb));
  }
  assert_eq!(
    let_on,
    [
      (Direction::Encode, 600, true),
      (Direction::Encode, 600, true)
    ]
  );
  // Then it has what is left and what the time since brought.
  let (mut f, mut cb) = (h.filter(), FakeCallbacks::with_request(&[]));
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 600, true);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 424, false)]);
  h.advance(100);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 102, false)]);
}

#[test]
fn request_trailers_wait_for_the_data() {
  let h = Harness::new(|c| {
    c.enable_mode = REQUEST;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_request_headers(&mut cb, false);
  request_body(&mut f, &mut cb, 1500, false);
  assert_eq!(
    f.on_request_trailers(&mut cb),
    TrailersStatus::StopIteration
  );
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Decode, 1024, false)]);
  assert_eq!(cb.continued_decoding, 0);
  h.advance(1000);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  // The trailers end the stream, not the data.
  assert_eq!(injected(&mut cb), [(Direction::Decode, 476, false)]);
  assert_eq!(cb.continued_decoding, 1);

  // Trailers that find nothing held go on at once.
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_request_headers(&mut cb, false);
  request_body(&mut f, &mut cb, 10, false);
  h.advance(5000);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Decode, 10, false)]);
  assert_eq!(f.on_request_trailers(&mut cb), TrailersStatus::Continue);
  assert_eq!(cb.continued_decoding, 0);
}

#[test]
fn response_trailers_tell_how_long_the_bodies_took() {
  let h = Harness::new(|c| {
    c.enable_mode = REQUEST | RESPONSE;
    c.enable_response_trailers = true;
    c.response_trailer_prefix = "X-Eg".to_string();
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_request_headers(&mut cb, false);
  request_body(&mut f, &mut cb, 1500, true);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  h.advance(1003);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  assert_eq!(
    injected(&mut cb),
    [
      (Direction::Decode, 1024, false),
      (Direction::Decode, 476, true)
    ]
  );
  // The response gets trailers with its last data, which then does not end it.
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 1000, false);
  assert!(cb.response_trailers.is_none());
  h.advance(2000);
  response_body(&mut f, &mut cb, 2000, true);
  assert_eq!(trailers(&cb), []);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 1024, false)]);
  for _ in 0 .. 2 {
    h.advance(1001);
    f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  }
  assert_eq!(
    injected(&mut cb),
    [
      (Direction::Encode, 1024, false),
      (Direction::Encode, 952, false)
    ]
  );
  assert_eq!(cb.continued_encoding, 1);
  // How long each body took from its first data to its last, and how long the filter held it:
  // a fill interval for each time it had data left.
  let expected = [
    ("x-eg-bandwidth-request-delay-ms", "1003"),
    ("x-eg-bandwidth-request-filter-delay-ms", "1000"),
    ("x-eg-bandwidth-response-delay-ms", "4002"),
    ("x-eg-bandwidth-response-filter-delay-ms", "2000"),
  ];
  let expected: Vec<_> = expected
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
  assert_eq!(trailers(&cb), expected);
}

#[test]
fn the_response_s_own_trailers_get_the_filter_s() {
  let h = Harness::new(|c| {
    c.enable_mode = RESPONSE;
    c.enable_response_trailers = true;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 1500, false);
  let mut own = crate::headers::HeaderMap::new();
  own.add(b"x-own", b"1");
  cb.response_trailers = Some(own);
  assert_eq!(
    f.on_response_trailers(&mut cb),
    TrailersStatus::StopIteration
  );
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  h.advance(1000);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(cb.continued_encoding, 1);
  let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
  assert_eq!(
    trailers(&cb),
    [
      pair("x-own", "1"),
      pair("bandwidth-response-delay-ms", "1000"),
      pair("bandwidth-response-filter-delay-ms", "1000"),
    ]
  );

  // Without `enable_response_trailers` the response gets none, and its own stay as they are.
  let h = Harness::new(|c| {
    c.enable_mode = RESPONSE;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 1500, true);
  assert!(cb.response_trailers.is_none());
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  h.advance(1000);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(
    injected(&mut cb),
    [
      (Direction::Encode, 1024, false),
      (Direction::Encode, 476, true)
    ]
  );
  assert_eq!(cb.continued_encoding, 0);
}

#[test]
fn what_is_held_over_the_buffer_limit_pushes_back() {
  let h = Harness::new(|c| {
    c.enable_mode = RESPONSE;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  cb.buffer_limit = Some(600);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 600, false);
  assert!(cb.watermarks.is_empty());
  response_body(&mut f, &mut cb, 1000, false);
  response_body(&mut f, &mut cb, 100, true);
  assert_eq!(cb.watermarks, [(Direction::Encode, true)]);
  // 676 are left, over half the limit.
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(cb.watermarks.len(), 1);
  h.advance(400);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(
    cb.watermarks,
    [(Direction::Encode, true), (Direction::Encode, false)]
  );
  // A stream without a limit never pushes back.
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 100_000, true);
  assert!(cb.watermarks.is_empty());
}

#[test]
fn the_mode_and_the_runtime_decide_what_is_limited() {
  let limited = |h: &Harness| {
    let mut f = h.filter();
    let mut cb = FakeCallbacks::with_request(&[]);
    f.on_request_headers(&mut cb, false);
    f.on_response_headers(&mut cb, false);
    (
      request_body(&mut f, &mut cb, 10, true) == DataStatus::StopIterationNoBuffer,
      response_body(&mut f, &mut cb, 10, true) == DataStatus::StopIterationNoBuffer,
    )
  };
  for (mode, expected) in [
    (0, (false, false)),
    (REQUEST, (true, false)),
    (RESPONSE, (false, true)),
    (REQUEST | RESPONSE, (true, true)),
  ] {
    let h = Harness::new(|c| {
      c.enable_mode = mode;
      SLOW(c);
    });
    assert_eq!(limited(&h), expected, "{mode}");
  }
  let flagged = |default: bool| {
    Harness::new(|c| {
      c.enable_mode = REQUEST | RESPONSE;
      c.runtime_enabled = Some(crate::with(|f: &mut RuntimeFeatureFlag| {
        f.runtime_key = "bw.enabled".to_string();
        f.default_value = Some(crate::with(|b: &mut BoolValue| b.value = default));
      }));
      SLOW(c);
    })
  };
  assert_eq!(limited(&flagged(true)), (true, true));
  assert_eq!(limited(&flagged(false)), (false, false));
  with_values(&[("bw.enabled", RuntimeValue::Bool(true))], || {
    assert_eq!(limited(&flagged(false)), (true, true));
  });
  with_values(&[("bw.enabled", RuntimeValue::Bool(false))], || {
    assert_eq!(limited(&flagged(true)), (false, false));
  });
}

#[test]
fn a_route_s_configuration_is_used_in_place_of_the_filter_s() {
  let h = Harness::new(|c| c.enable_mode = 0);
  let route = h.route(|c| {
    c.enable_mode = RESPONSE;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  cb.route = Some(route.clone());
  f.on_request_headers(&mut cb, false);
  assert_eq!(
    request_body(&mut f, &mut cb, 10, true),
    DataStatus::Continue
  );
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 2000, true);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 1024, false)]);
  // The route's bucket, which the next stream of the route finds as this one left it: empty,
  // and filling since it was made.
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  cb.route = Some(route);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 2000, true);
  h.advance(250);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 256, false)]);
  h.advance(250);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert_eq!(injected(&mut cb), [(Direction::Encode, 256, false)]);
  // A route configuration of another filter is not this one's.
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  cb.route = Some(Arc::new(7u8));
  f.on_response_headers(&mut cb, false);
  assert_eq!(
    response_body(&mut f, &mut cb, 10, true),
    DataStatus::Continue
  );
}

#[test]
fn a_stream_that_ends_stops_its_timers() {
  let h = Harness::new(|c| {
    c.enable_mode = REQUEST | RESPONSE;
    SLOW(c);
  });
  let mut f = h.filter();
  let mut cb = FakeCallbacks::with_request(&[]);
  f.on_request_headers(&mut cb, false);
  request_body(&mut f, &mut cb, 2000, true);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  f.on_response_headers(&mut cb, false);
  response_body(&mut f, &mut cb, 2000, true);
  assert_eq!(h.scheduled(), [(Duration::from_secs(1), REQUEST_TOKENS)]);
  f.on_stream_complete(&mut cb);
  // The request's timer waited; the response's was to fire at once, and finds nothing to do.
  assert_eq!(*h.timers.canceled.lock().unwrap(), [1]);
  injected(&mut cb);
  f.on_scheduled(&mut cb, REQUEST_TOKENS);
  f.on_scheduled(&mut cb, RESPONSE_TOKENS);
  assert!(cb.injected.is_empty());
}
