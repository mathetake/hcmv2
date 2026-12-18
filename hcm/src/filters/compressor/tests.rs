use super::library::tests::{brotli_config, gunzip, gunzip_so_far, gzip_config, text, unbrotli};
use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::testing::FakeCallbacks;
use crate::metrics::Update;
use crate::runtime::tests::{with_values, Value};
use envoy_types::pb::envoy::config::core::v3::RuntimeFeatureFlag;
use envoy_types::pb::google::protobuf::{BoolValue, UInt32Value};
use proto::compressor::{RequestDirectionConfig, ResponseDirectionConfig};
use proto::{CompressorOverrides, CompressorPerRoute, ResponseDirectionOverrides};
use std::collections::BTreeMap;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "compressor",
  local_cluster: "",
};

/// A filter with the gzip library, named `gzip`.
fn gzip(set: impl FnOnce(&mut proto::Compressor)) -> proto::Compressor {
  crate::with(|c: &mut proto::Compressor| {
    c.compressor_library = Some(gzip_config(|_| {}));
    set(c);
  })
}

/// A filter with the Brotli library, named `brotli`.
fn brotli(set: impl FnOnce(&mut proto::Compressor)) -> proto::Compressor {
  crate::with(|c: &mut proto::Compressor| {
    c.compressor_library = Some(brotli_config(|_| {}));
    set(c);
  })
}

/// The configuration of responses, which a filter has only if it is set.
fn response(set: impl FnOnce(&mut ResponseDirectionConfig)) -> Option<ResponseDirectionConfig> {
  Some(crate::with(set))
}

fn common(set: impl FnOnce(&mut CommonDirectionConfig)) -> Option<CommonDirectionConfig> {
  Some(crate::with(set))
}

fn flag(key: &str, default: bool) -> Option<RuntimeFeatureFlag> {
  Some(crate::with(|f: &mut RuntimeFeatureFlag| {
    f.runtime_key = key.to_string();
    f.default_value = Some(crate::with(|v: &mut BoolValue| v.value = default));
  }))
}

fn exact(value: &str) -> StringMatcherProto {
  crate::with(|m: &mut StringMatcherProto| {
    m.match_pattern = Some(MatchPattern::Exact(value.to_string()));
  })
}

fn per_route(set: impl FnOnce(&mut CompressorPerRoute)) -> RouteConfig {
  new_route_config(&crate::with(set).encode_to_vec()).unwrap()
}

fn overrides(set: impl FnOnce(&mut CompressorOverrides)) -> RouteConfig {
  per_route(|c| c.r#override = Some(Override::Overrides(crate::with(set))))
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (name, value) in pairs {
    h.add(name.as_bytes(), value.as_bytes());
  }
  h
}

fn shown(h: &HeaderMap, name: &str) -> Option<String> {
  h.get(name.as_bytes())
    .map(|v| String::from_utf8_lossy(v).to_string())
}

/// The filters of a connection manager, in their order.
struct Harness {
  factories: Vec<Box<dyn HttpFilterFactory>>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
  Request,
  Response,
}

impl Harness {
  fn new(configs: &[proto::Compressor]) -> Self {
    let mut env = FakeConfigEnv::default();
    let factories = scoped(&mut env, || {
      configs
        .iter()
        .map(|c| new_factory(&CTX, &c.encode_to_vec()).unwrap())
        .collect()
    });
    Self {
      factories,
      env,
      conn: FakeConnection::default(),
    }
  }

  /// The filters of a stream, which learn of each other through its filter state.
  fn stream(&self, cb: &mut FakeCallbacks) -> Vec<Box<dyn HttpFilter>> {
    self
      .factories
      .iter()
      .map(|f| f.create_in(&mut cb.filter_state))
      .collect()
  }

  /// What the filters counted since this was last asked, by the names of their stats after
  /// `http.ingress.compressor.`.
  fn counted(&mut self) -> BTreeMap<String, u64> {
    let mut counted = BTreeMap::new();
    for (id, update) in std::mem::take(&mut self.conn.metrics) {
      let name = &self.env.defined[id - 10].1;
      let name = name.strip_prefix("http.ingress.compressor.").unwrap();
      let Update::Increment(n) = update else {
        panic!("{name} is not a counter");
      };
      *counted.entry(name.to_string()).or_default() += n;
    }
    counted
  }

  /// Passes a message through `filters` as the filter manager does, a request from the first
  /// filter and a response from the last: its headers, each piece of `body`, the last of which
  /// ends the stream unless `trailers` do. Returns the pieces that come out.
  fn pass(
    &mut self,
    filters: &mut [Box<dyn HttpFilter>],
    cb: &mut FakeCallbacks,
    way: Way,
    body: &[&[u8]],
    trailers: bool,
  ) -> Vec<Vec<u8>> {
    let on_headers = |f: &mut Box<dyn HttpFilter>, cb: &mut FakeCallbacks, end: bool| match way {
      Way::Request => f.on_request_headers(cb, end),
      Way::Response => f.on_response_headers(cb, end),
    };
    let order: Vec<usize> = match way {
      Way::Request => (0 .. filters.len()).collect(),
      Way::Response => (0 .. filters.len()).rev().collect(),
    };
    cb.can_buffer = true;
    crate::downstream::scoped(&mut self.conn, || {
      // How many of the filters have passed the headers on: the next one holds them back.
      let mut passed = 0;
      let end = body.is_empty() && !trailers;
      while passed < order.len()
        && on_headers(&mut filters[order[passed]], cb, end) == HeadersStatus::Continue
      {
        passed += 1;
      }
      // A filter that held the headers lets them go: those after it see them.
      let release =
        |filters: &mut [Box<dyn HttpFilter>], cb: &mut FakeCallbacks, passed: &mut usize| {
          *passed += 1;
          while *passed < order.len() {
            let status = on_headers(&mut filters[order[*passed]], cb, false);
            assert_eq!(status, HeadersStatus::Continue, "headers are held once");
            *passed += 1;
          }
        };
      let mut out = Vec::new();
      for (k, piece) in body.iter().enumerate() {
        let end = k + 1 == body.len() && !trailers;
        cb.received = Some(piece.to_vec());
        let mut dropped = false;
        let mut at = 0;
        while at < order.len() && at <= passed {
          let filter = &mut filters[order[at]];
          let status = match way {
            Way::Request => filter.on_request_body(cb, end),
            Way::Response => filter.on_response_body(cb, end),
          };
          if status != DataStatus::Continue {
            assert_eq!(status, DataStatus::StopIterationNoBuffer);
            dropped = true;
            break;
          }
          if at == passed {
            release(filters, cb, &mut passed);
          }
          at += 1;
        }
        if !dropped {
          out.push(cb.received.take().unwrap());
        }
      }
      if trailers {
        for at in 0 .. order.len() {
          let filter = &mut filters[order[at]];
          let status = match way {
            Way::Request => filter.on_request_trailers(cb),
            Way::Response => filter.on_response_trailers(cb),
          };
          assert_eq!(status, TrailersStatus::Continue);
          if at == passed {
            release(filters, cb, &mut passed);
          }
        }
        let buffered = match way {
          Way::Request => cb.buffered.take(),
          Way::Response => cb.buffered_response.take(),
        };
        out.extend(buffered);
      }
      assert_eq!(passed, order.len(), "the headers are let go by the end");
      out
    })
  }

  /// A whole exchange: a bodiless request with `request` headers, and a response with `response`
  /// headers and `body`. Returns the response's headers and body as they come out.
  fn exchange(
    &mut self,
    request: &[(&str, &str)],
    response: &[(&str, &str)],
    body: &[&[u8]],
  ) -> (HeaderMap, Vec<u8>) {
    let mut cb = FakeCallbacks::with_request(request);
    self.exchange_on(&mut cb, response, body)
  }

  fn exchange_on(
    &mut self,
    cb: &mut FakeCallbacks,
    response: &[(&str, &str)],
    body: &[&[u8]],
  ) -> (HeaderMap, Vec<u8>) {
    let mut filters = self.stream(cb);
    self.pass(&mut filters, cb, Way::Request, &[], false);
    cb.response_headers = Some(headers(response));
    let out = self.pass(&mut filters, cb, Way::Response, body, false);
    (cb.response_headers.take().unwrap(), out.concat())
  }
}

/// The stats that say a response was compressed, of `bytes` bytes.
fn compressed(prefix: &str, bytes: usize) -> Vec<(String, u64)> {
  vec![
    (format!("{prefix}compressed"), 1),
    (format!("{prefix}total_uncompressed_bytes"), bytes as u64),
  ]
}

/// What was counted but for the bytes that came out, which are checked to be fewer than `plain`.
fn without_compressed_bytes(
  mut counted: BTreeMap<String, u64>,
  plain: usize,
) -> Vec<(String, u64)> {
  let key = counted
    .keys()
    .find(|k| k.ends_with("total_compressed_bytes"))
    .cloned();
  if let Some(key) = key {
    let bytes = counted.remove(&key).unwrap();
    assert!(bytes > 0 && bytes < plain as u64, "{bytes} of {plain}");
  }
  counted.into_iter().collect()
}

fn named(stats: &[(&str, u64)]) -> Vec<(String, u64)> {
  let mut stats: Vec<_> = stats.iter().map(|(n, v)| (n.to_string(), *v)).collect();
  stats.sort();
  stats
}

const TEXT: (&str, &str) = ("content-type", "text/plain");

#[test]
fn a_response_is_compressed_for_a_request_that_accepts_the_encoding() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(1000);
  let (headers, body) = h.exchange(
    &[("accept-encoding", "gzip")],
    &[(":status", "200"), TEXT, ("content-length", "1000")],
    &[&plain],
  );
  assert_eq!(shown(&headers, "content-encoding").as_deref(), Some("gzip"));
  assert_eq!(shown(&headers, "vary").as_deref(), Some("Accept-Encoding"));
  assert_eq!(shown(&headers, "content-length"), None);
  assert_eq!(shown(&headers, STATUS_HEADER_NAME), None);
  assert_eq!(gunzip(&body), plain);
  assert_eq!(
    without_compressed_bytes(h.counted(), 1000),
    named(&[
      ("gzip.gzip.compressed", 1),
      ("gzip.gzip.header_compressor_used", 1),
      ("gzip.gzip.request.not_compressed", 1),
      ("gzip.gzip.total_uncompressed_bytes", 1000),
    ])
  );
}

const STATUS_HEADER_NAME: &str = "x-envoy-compression-status";

#[test]
fn each_piece_of_a_body_can_be_read_as_soon_as_it_is_out() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let mut cb = FakeCallbacks::with_request(&[("accept-encoding", "gzip")]);
  let mut filters = h.stream(&mut cb);
  h.pass(&mut filters, &mut cb, Way::Request, &[], false);
  cb.response_headers = Some(headers(&[(":status", "200"), TEXT]));
  let plain = text(9000);
  let pieces: Vec<&[u8]> = plain.chunks(3000).collect();
  let out = h.pass(&mut filters, &mut cb, Way::Response, &pieces, false);
  assert_eq!(out.len(), 3);
  assert_eq!(gunzip_so_far(&out[0]), &plain[.. 3000]);
  assert_eq!(gunzip_so_far(&out[.. 2].concat()), &plain[.. 6000]);
  assert_eq!(gunzip(&out.concat()), plain);
  let counted = h.counted();
  assert_eq!(counted["gzip.gzip.total_uncompressed_bytes"], 9000);
  assert_eq!(
    counted["gzip.gzip.total_compressed_bytes"],
    out.concat().len() as u64
  );
}

#[test]
fn the_filters_of_a_stream_settle_on_the_encoding_its_request_wants_most() {
  // What a request accepts, the encoding of the response, and how each filter counts it.
  let cases: &[(&str, Option<&str>, &str, &str)] = &[
    ("gzip", Some("gzip"), "used", "overshadowed"),
    ("br", Some("br"), "overshadowed", "used"),
    ("gzip, br", Some("gzip"), "used", "overshadowed"),
    ("br, gzip", Some("br"), "overshadowed", "used"),
    ("gzip;q=0.5, br;q=0.9", Some("br"), "overshadowed", "used"),
    ("gzip;q=0.9, br;q=0.5", Some("gzip"), "used", "overshadowed"),
    (
      " gzip ; q=0.1 , br ; q = 0.2",
      Some("br"),
      "overshadowed",
      "used",
    ),
    ("gzip;Q=0.1, br;q=0.2", Some("br"), "overshadowed", "used"),
    (
      "deflate, gzip;q=0.2, identity;q=0.1",
      Some("gzip"),
      "used",
      "overshadowed",
    ),
    // A parameter other than `q` does not weigh, and a `q` that is not a number drops its
    // encoding.
    ("gzip;level=5", Some("gzip"), "used", "overshadowed"),
    ("gzip;q=abc, br;q=0.1", Some("br"), "overshadowed", "used"),
    ("gzip;q=, br", Some("br"), "overshadowed", "used"),
    // A wildcard is the first filter's encoding that the request does not refuse.
    ("*", Some("gzip"), "wildcard", "wildcard"),
    ("gzip;q=0, *", Some("br"), "wildcard", "wildcard"),
    ("*;q=0.5, br;q=0.1", Some("gzip"), "wildcard", "wildcard"),
    // The identity is no compression, whether asked for or all that is left.
    ("identity", None, "identity", "identity"),
    ("identity;q=0.5, gzip;q=0.2", None, "identity", "identity"),
    ("gzip, identity", Some("gzip"), "used", "overshadowed"),
    ("identity, gzip", None, "identity", "identity"),
    // Nothing a filter offers is wanted.
    ("deflate", None, "not_valid", "not_valid"),
    ("GZIP", None, "not_valid", "not_valid"),
    ("gzip;q=0", None, "not_valid", "not_valid"),
    ("gzip;q=0, br;q=0, *", None, "not_valid", "not_valid"),
    ("*;q=0", None, "not_valid", "not_valid"),
    ("", None, "not_valid", "not_valid"),
    (",,", None, "not_valid", "not_valid"),
  ];
  let mut h = Harness::new(&[gzip(|_| {}), brotli(|_| {})]);
  let plain = text(500);
  for (accept, encoding, gzip_stat, brotli_stat) in cases {
    let (headers, body) = h.exchange(
      &[("accept-encoding", accept)],
      &[(":status", "200"), TEXT, ("content-length", "500")],
      &[&plain],
    );
    assert_eq!(
      shown(&headers, "content-encoding").as_deref(),
      *encoding,
      "{accept:?}"
    );
    // The response can be had compressed, whatever this request accepts.
    assert_eq!(shown(&headers, "vary").as_deref(), Some("Accept-Encoding"));
    match encoding {
      Some("gzip") => assert_eq!(gunzip(&body), plain),
      Some(_) => assert_eq!(unbrotli(&body), plain),
      None => assert_eq!(body, plain),
    }
    let counted = h.counted();
    let stat = |library: &str, stat: &str| {
      let stat = match stat {
        "used" => "header_compressor_used",
        "overshadowed" => "header_compressor_overshadowed",
        "wildcard" => "header_wildcard",
        "identity" => "header_identity",
        _ => "header_not_valid",
      };
      counted.get(&format!("{library}.{stat}")).copied()
    };
    assert_eq!(
      stat("gzip.gzip", gzip_stat),
      Some(1),
      "{accept:?}: {counted:?}"
    );
    assert_eq!(
      stat("brotli.brotli", brotli_stat),
      Some(1),
      "{accept:?}: {counted:?}"
    );
    let compressed = |library: &str| counted.get(&format!("{library}.compressed")).copied();
    assert_eq!(
      compressed("gzip.gzip"),
      (*encoding == Some("gzip")).then_some(1)
    );
    assert_eq!(
      compressed("brotli.brotli"),
      (*encoding == Some("br")).then_some(1)
    );
    let not = |library: &str| counted.get(&format!("{library}.not_compressed")).copied();
    assert_eq!(not("gzip.gzip"), (*encoding != Some("gzip")).then_some(1));
    assert_eq!(not("brotli.brotli"), (*encoding != Some("br")).then_some(1));
  }
}

#[test]
fn a_request_without_accept_encoding_gets_no_compression() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(500);
  let (headers, body) = h.exchange(
    &[],
    &[(":status", "200"), TEXT, ("content-length", "500")],
    &[&plain],
  );
  assert_eq!(shown(&headers, "content-encoding"), None);
  assert_eq!(shown(&headers, "content-length").as_deref(), Some("500"));
  assert_eq!(shown(&headers, "vary").as_deref(), Some("Accept-Encoding"));
  assert_eq!(body, plain);
  assert_eq!(
    without_compressed_bytes(h.counted(), 500),
    named(&[
      ("gzip.gzip.no_accept_header", 1),
      ("gzip.gzip.not_compressed", 1),
      ("gzip.gzip.request.not_compressed", 1),
    ])
  );
}

#[test]
fn a_filter_that_goes_first_wins_a_tie() {
  let mut h = Harness::new(&[gzip(|_| {}), brotli(|c| c.choose_first = true)]);
  let plain = text(500);
  for (accept, encoding) in [
    ("gzip, br", "br"),
    ("gzip;q=0.5, br;q=0.5", "br"),
    ("gzip;q=0.6, br;q=0.5", "gzip"),
    ("gzip", "gzip"),
  ] {
    let (headers, _) = h.exchange(
      &[("accept-encoding", accept)],
      &[(":status", "200"), TEXT, ("content-length", "500")],
      &[&plain],
    );
    assert_eq!(
      shown(&headers, "content-encoding").as_deref(),
      Some(encoding),
      "{accept}"
    );
  }
}

#[test]
fn only_the_filters_that_compress_a_content_type_offer_their_encoding() {
  let css = |c: &mut proto::Compressor| {
    c.response_direction_config = response(|r| {
      r.common_config = common(|c| c.content_type_matcher = vec![exact("text/css")]);
    });
  };
  let mut h = Harness::new(&[gzip(|_| {}), brotli(css)]);
  let plain = text(500);
  for (content_type, encoding) in [("text/css", Some("br")), ("text/plain", None)] {
    let (headers, _) = h.exchange(
      &[("accept-encoding", "br")],
      &[
        (":status", "200"),
        ("content-type", content_type),
        ("content-length", "500"),
      ],
      &[&plain],
    );
    assert_eq!(
      shown(&headers, "content-encoding").as_deref(),
      encoding,
      "{content_type}"
    );
  }
}

#[test]
fn a_response_that_must_stay_as_it_is_is_not_compressed() {
  // The response's headers besides its status, whether it ends with them, whether it could be
  // compressed for another request, and what is counted besides `not_compressed`.
  type Case<'a> = (&'a [(&'a str, &'a str)], bool, bool, &'a [&'a str]);
  let used = "header_compressor_used";
  // A filter that does not compress the response's content type does not offer its encoding.
  let invalid = "header_not_valid";
  let cases: &[Case] = &[
    (
      &[TEXT, ("content-length", "29")],
      false,
      false,
      &["content_length_too_small"],
    ),
    (
      &[TEXT, ("content-length", "x")],
      false,
      false,
      &["content_length_too_small"],
    ),
    (
      &[("content-type", "image/png"), ("content-length", "500")],
      false,
      false,
      &[invalid],
    ),
    (
      &[("content-type", "text/plainer"), ("content-length", "500")],
      false,
      false,
      &[invalid],
    ),
    (
      &[TEXT, ("cache-control", "no-transform")],
      false,
      false,
      &[used],
    ),
    (
      &[TEXT, ("cache-control", "public,  No-Transform ")],
      false,
      false,
      &[used],
    ),
    (
      &[TEXT, ("content-encoding", "deflate")],
      false,
      false,
      &[used],
    ),
    (&[TEXT, ("content-encoding", "")], false, false, &[used]),
    (
      &[TEXT, ("transfer-encoding", "chunked, GZip")],
      false,
      true,
      &[used],
    ),
    (
      &[TEXT, ("transfer-encoding", "deflate")],
      false,
      true,
      &[used],
    ),
    (
      &[TEXT, ("connection", "upgrade"), ("upgrade", "websocket")],
      false,
      false,
      &[used],
    ),
    // A response without a body.
    (&[TEXT, ("content-length", "500")], true, true, &[]),
  ];
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(500);
  for (response, ends, compressible, stats) in cases {
    let mut all = vec![(":status", "200")];
    all.extend_from_slice(response);
    let body: &[&[u8]] = if *ends { &[] } else { &[&plain] };
    let (headers, body) = h.exchange(&[("accept-encoding", "gzip")], &all, body);
    assert_eq!(body, if *ends { Vec::new() } else { plain.clone() });
    let encoding = response.iter().find(|(n, _)| *n == "content-encoding");
    assert_eq!(
      shown(&headers, "content-encoding").as_deref(),
      encoding.map(|(_, v)| *v),
      "{response:?}"
    );
    let vary = compressible.then_some("Accept-Encoding");
    assert_eq!(shown(&headers, "vary").as_deref(), vary, "{response:?}");
    let mut expected = vec![
      ("gzip.gzip.not_compressed".to_string(), 1),
      ("gzip.gzip.request.not_compressed".to_string(), 1),
    ];
    expected.extend(stats.iter().map(|s| (format!("gzip.gzip.{s}"), 1)));
    expected.sort();
    assert_eq!(
      without_compressed_bytes(h.counted(), 500),
      expected,
      "{response:?}"
    );
  }
}

#[test]
fn content_types_are_matched_without_their_parameters() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(500);
  for (content_type, compressed) in [
    (Some("application/json; charset=utf-8"), true),
    (Some("TEXT/HTML"), true),
    (Some("  text/css  ;x"), true),
    (Some("application/grpc-web+proto"), true),
    (Some("application/grpc"), false),
    (Some(""), false),
    // A response that does not say what it is is compressed.
    (None, true),
  ] {
    let mut response = vec![(":status", "200"), ("content-length", "500")];
    response.extend(content_type.map(|c| ("content-type", c)));
    let (headers, _) = h.exchange(&[("accept-encoding", "gzip")], &response, &[&plain]);
    assert_eq!(
      shown(&headers, "content-encoding").is_some(),
      compressed,
      "{content_type:?}"
    );
  }
}

#[test]
fn vary_gains_accept_encoding_once() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(500);
  for (vary, expected) in [
    ("Origin", "Origin, Accept-Encoding"),
    ("Accept-Encoding", "Accept-Encoding"),
    ("Origin , Accept-Encoding", "Origin , Accept-Encoding"),
    // The token is looked for as it is written.
    ("accept-encoding", "accept-encoding, Accept-Encoding"),
    ("*", "*, Accept-Encoding"),
  ] {
    for body_has_length in [true, false] {
      let mut response = vec![(":status", "200"), TEXT, ("vary", vary)];
      if body_has_length {
        response.push(("content-length", "500"));
      }
      let (headers, body) = h.exchange(&[("accept-encoding", "gzip")], &response, &[&plain]);
      assert_eq!(shown(&headers, "vary").as_deref(), Some(expected));
      assert_eq!(gunzip(&body), plain);
    }
  }
}

#[test]
fn a_strong_etag_does_not_outlive_compression() {
  let weaken = gzip(|c| {
    c.response_direction_config = response(|r| {
      r.weaken_etag_on_compress = true;
      // Weakening comes before not compressing.
      r.disable_on_etag_header = true;
    })
  });
  let disable =
    gzip(|c| c.response_direction_config = response(|r| r.disable_on_etag_header = true));
  // The ETag of the response, and what is left of it once compressed, if it is compressed.
  let cases: [(proto::Compressor, &str, Option<Option<&str>>); 9] = [
    (gzip(|_| {}), "\"strong\"", Some(None)),
    (gzip(|_| {}), "W/\"weak\"", Some(Some("W/\"weak\""))),
    (gzip(|_| {}), "w/\"weak\"", Some(Some("w/\"weak\""))),
    (gzip(|_| {}), "W", Some(None)),
    (weaken.clone(), "\"strong\"", Some(Some("W/\"strong\""))),
    (weaken.clone(), "W/\"weak\"", Some(Some("W/\"weak\""))),
    (weaken, "", Some(Some("W/"))),
    (disable.clone(), "\"strong\"", None),
    (disable, "W/\"weak\"", None),
  ];
  let plain = text(500);
  for (config, etag, expected) in cases {
    let under_response = config.response_direction_config.is_some();
    let mut h = Harness::new(&[config]);
    let (headers, _) = h.exchange(
      &[("accept-encoding", "gzip")],
      &[
        (":status", "200"),
        TEXT,
        ("etag", etag),
        ("content-length", "500"),
      ],
      &[&plain],
    );
    let counted = h.counted();
    match expected {
      Some(left) => {
        assert_eq!(shown(&headers, "content-encoding").as_deref(), Some("gzip"));
        assert_eq!(shown(&headers, "etag").as_deref(), left, "{etag}");
        assert!(!counted.contains_key("gzip.gzip.not_compressed_etag"));
      },
      None => {
        assert_eq!(shown(&headers, "content-encoding"), None);
        assert_eq!(shown(&headers, "etag").as_deref(), Some(etag));
        assert_eq!(shown(&headers, "vary"), None);
        // The stats of responses alone are not under `response.`, as the others are here.
        assert!(under_response);
        assert_eq!(counted["gzip.gzip.not_compressed_etag"], 1);
        assert_eq!(counted["gzip.gzip.response.not_compressed"], 1);
      },
    }
  }
}

#[test]
fn the_codes_of_responses_that_are_not_compressed_can_be_named() {
  let mut h = Harness::new(&[gzip(|c| {
    c.response_direction_config = response(|r| r.uncompressible_response_codes = vec![404, 206]);
  })]);
  let plain = text(500);
  for (status, compressed) in [("200", true), ("404", false), ("206", false), ("500", true)] {
    let (headers, _) = h.exchange(
      &[("accept-encoding", "gzip")],
      &[(":status", status), TEXT, ("content-length", "500")],
      &[&plain],
    );
    assert_eq!(
      shown(&headers, "content-encoding").is_some(),
      compressed,
      "{status}"
    );
    assert_eq!(shown(&headers, "vary").is_some(), compressed, "{status}");
  }
}

#[test]
fn a_body_without_a_length_is_compressed_once_it_shows_it_is_not_empty() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(600);
  let response = [(":status", "200"), TEXT];
  let accept = [("accept-encoding", "gzip")];
  // Empty pieces say nothing yet, and do not go on.
  let mut cb = FakeCallbacks::with_request(&accept);
  let mut filters = h.stream(&mut cb);
  h.pass(&mut filters, &mut cb, Way::Request, &[], false);
  cb.response_headers = Some(headers(&response));
  let pieces: [&[u8]; 4] = [b"", b"", &plain[.. 300], &plain[300 ..]];
  let out = h.pass(&mut filters, &mut cb, Way::Response, &pieces, false);
  assert_eq!(out.len(), 2);
  assert_eq!(gunzip(&out.concat()), plain);
  let headers_out = cb.response_headers.take().unwrap();
  assert_eq!(
    shown(&headers_out, "content-encoding").as_deref(),
    Some("gzip")
  );
  assert_eq!(
    shown(&headers_out, "vary").as_deref(),
    Some("Accept-Encoding")
  );
  assert_eq!(h.counted()["gzip.gzip.compressed"], 1);

  // A body that ends empty is not compressed, though the response says it could have been.
  for trailers in [false, true] {
    let mut cb = FakeCallbacks::with_request(&accept);
    let mut filters = h.stream(&mut cb);
    h.pass(&mut filters, &mut cb, Way::Request, &[], false);
    cb.response_headers = Some(headers(&response));
    let pieces: &[&[u8]] = if trailers { &[] } else { &[b""] };
    let out = h.pass(&mut filters, &mut cb, Way::Response, pieces, trailers);
    assert!(out.concat().is_empty());
    let headers_out = cb.response_headers.take().unwrap();
    assert_eq!(shown(&headers_out, "content-encoding"), None);
    assert_eq!(
      shown(&headers_out, "vary").as_deref(),
      Some("Accept-Encoding")
    );
    let counted = h.counted();
    assert_eq!(counted["gzip.gzip.not_compressed"], 1);
    assert!(!counted.contains_key("gzip.gzip.compressed"));
  }
}

#[test]
fn trailers_end_the_compressed_body() {
  let mut h = Harness::new(&[gzip(|_| {}), brotli(|_| {})]);
  let plain = text(600);
  for (accept, decode) in [
    ("gzip", gunzip as fn(&[u8]) -> Vec<u8>),
    ("br", unbrotli as fn(&[u8]) -> Vec<u8>),
  ] {
    for length in [None, Some("600")] {
      let mut cb = FakeCallbacks::with_request(&[("accept-encoding", accept)]);
      let mut filters = h.stream(&mut cb);
      h.pass(&mut filters, &mut cb, Way::Request, &[], false);
      let mut response = vec![(":status", "200"), TEXT];
      response.extend(length.map(|l| ("content-length", l)));
      cb.response_headers = Some(headers(&response));
      let pieces: [&[u8]; 2] = [&plain[.. 300], &plain[300 ..]];
      let out = h.pass(&mut filters, &mut cb, Way::Response, &pieces, true);
      // The end of the compressed stream comes after the pieces, as more of the body.
      assert_eq!(out.len(), 3, "{accept}");
      assert_eq!(decode(&out.concat()), plain, "{accept}");
      h.counted();
    }
  }
}

#[test]
fn the_status_header_says_what_became_of_a_response() {
  let config = gzip(|c| {
    c.response_direction_config = response(|r| {
      r.status_header_enabled = true;
      r.disable_on_etag_header = true;
      r.uncompressible_response_codes = vec![404];
    })
  });
  type Case<'a> = (
    &'a [(&'a str, &'a str)],
    &'a [(&'a str, &'a str)],
    Option<&'a str>,
  );
  let accept: &[(&str, &str)] = &[("accept-encoding", "gzip")];
  let cases: &[Case] = &[
    (
      accept,
      &[(":status", "200"), TEXT, ("content-length", "500")],
      Some("gzip;Compressed;OriginalLength=500"),
    ),
    (
      accept,
      &[(":status", "200"), TEXT],
      Some("gzip;Compressed;OriginalLength="),
    ),
    (
      accept,
      &[(":status", "200"), TEXT, ("content-length", "5")],
      Some("gzip;ContentLengthTooSmall"),
    ),
    (
      accept,
      &[(":status", "200"), ("content-type", "image/png")],
      Some("gzip;ContentTypeNotAllowed"),
    ),
    (
      accept,
      &[(":status", "200"), TEXT, ("etag", "\"e\"")],
      Some("gzip;EtagNotAllowed"),
    ),
    (
      accept,
      &[(":status", "404"), TEXT],
      Some("gzip;StatusCodeNotAllowed"),
    ),
    // The first reason in this order is the one that is given.
    (
      accept,
      &[
        (":status", "404"),
        ("content-type", "image/png"),
        ("content-length", "5"),
        ("etag", "\"e\""),
      ],
      Some("gzip;ContentLengthTooSmall"),
    ),
    (
      accept,
      &[
        (":status", "404"),
        ("content-type", "image/png"),
        ("etag", "\"e\""),
      ],
      Some("gzip;ContentTypeNotAllowed"),
    ),
    // Nothing is said of a response that is left alone for what it or its request is.
    (
      accept,
      &[(":status", "200"), TEXT, ("cache-control", "no-transform")],
      None,
    ),
    (
      accept,
      &[(":status", "200"), TEXT, ("content-encoding", "br")],
      None,
    ),
    (
      accept,
      &[(":status", "200"), TEXT, ("transfer-encoding", "gzip")],
      None,
    ),
    (&[], &[(":status", "200"), TEXT], None),
    (
      &[("accept-encoding", "br")],
      &[(":status", "200"), TEXT],
      None,
    ),
  ];
  let plain = text(500);
  let mut h = Harness::new(&[config]);
  for (request, response, status) in cases {
    let (headers, body) = h.exchange(request, response, &[&plain]);
    assert_eq!(
      shown(&headers, STATUS_HEADER_NAME).as_deref(),
      *status,
      "{response:?}"
    );
    let compressed = status.is_some_and(|s| s.contains("Compressed"));
    assert_eq!(
      shown(&headers, "content-encoding").as_deref() == Some("gzip"),
      compressed
    );
    if compressed {
      assert_eq!(gunzip(&body), plain);
    } else {
      assert_eq!(body, plain);
    }
    let counted = h.counted();
    assert_eq!(
      counted.get("gzip.gzip.response.compressed").copied(),
      compressed.then_some(1)
    );
    assert_eq!(
      counted.get("gzip.gzip.response.not_compressed").copied(),
      (!compressed).then_some(1)
    );
    let etag = status.is_some_and(|s| s.contains("Etag"));
    assert_eq!(
      counted.get("gzip.gzip.not_compressed_etag").copied(),
      etag.then_some(1)
    );
  }
}

#[test]
fn a_request_body_is_compressed_if_requests_are_configured() {
  let config = gzip(|c| {
    c.request_direction_config = Some(crate::with(|r: &mut RequestDirectionConfig| {
      r.common_config = common(|c| {
        c.min_content_length = Some(crate::with(|v: &mut UInt32Value| v.value = 100));
      });
    }));
  });
  let plain = text(400);
  let post = [(":method", "POST"), TEXT];
  // The request's headers after those of every request here, its body, whether trailers end it,
  // and whether it is compressed.
  type Case<'a> = (&'a [(&'a str, &'a str)], &'a [&'a [u8]], bool, bool);
  let cases: &[Case] = &[
    (&[("content-length", "400")], &[&plain], false, true),
    (
      &[("content-length", "400")],
      &[&plain[.. 100], &plain[100 ..]],
      false,
      true,
    ),
    (&[("content-length", "400")], &[&plain], true, true),
    (&[], &[&plain], false, true),
    (&[], &[b"", &plain[.. 10], &plain[10 ..]], true, true),
    // A body without a length may be shorter than the least that is compressed.
    (&[], &[&plain[.. 3]], false, true),
    (&[("content-length", "99")], &[&plain[.. 99]], false, false),
    (&[("content-encoding", "identity")], &[&plain], false, false),
    (&[("transfer-encoding", "gzip")], &[&plain], false, false),
    (
      &[("connection", "upgrade"), ("upgrade", "websocket")],
      &[&plain],
      false,
      false,
    ),
    (&[], &[b""], false, false),
    (&[], &[], true, false),
    (&[], &[], false, false),
  ];
  let mut h = Harness::new(&[config]);
  for (extra, body, trailers, compressed) in cases {
    let mut all = post.to_vec();
    all.extend_from_slice(extra);
    let mut cb = FakeCallbacks::with_request(&all);
    let mut filters = h.stream(&mut cb);
    let out = h
      .pass(&mut filters, &mut cb, Way::Request, body, *trailers)
      .concat();
    let sent = cb.request_headers.take().unwrap();
    let whole = body.concat();
    let counted = h.counted();
    let stat = |name: &str| counted.get(&format!("gzip.gzip.request.{name}")).copied();
    if *compressed {
      assert_eq!(
        shown(&sent, "content-encoding").as_deref(),
        Some("gzip"),
        "{extra:?}"
      );
      assert_eq!(shown(&sent, "content-length"), None);
      assert_eq!(gunzip(&out), whole, "{extra:?}");
      assert_eq!(stat("compressed"), Some(1));
      assert_eq!(stat("not_compressed"), None);
      assert_eq!(stat("total_uncompressed_bytes"), Some(whole.len() as u64));
      assert_eq!(stat("total_compressed_bytes"), Some(out.len() as u64));
    } else {
      let encoding = extra.iter().find(|(n, _)| *n == "content-encoding");
      assert_eq!(
        shown(&sent, "content-encoding").as_deref(),
        encoding.map(|(_, v)| *v)
      );
      assert_eq!(out, whole, "{extra:?}");
      assert_eq!(stat("compressed"), None, "{extra:?}");
      assert_eq!(stat("not_compressed"), Some(1), "{extra:?}");
    }
  }
}

#[test]
fn requests_are_left_alone_unless_configured() {
  let mut h = Harness::new(&[gzip(|_| {})]);
  let plain = text(400);
  let mut cb = FakeCallbacks::with_request(&[(":method", "POST"), TEXT, ("content-length", "400")]);
  let mut filters = h.stream(&mut cb);
  let out = h.pass(&mut filters, &mut cb, Way::Request, &[&plain], false);
  assert_eq!(out.concat(), plain);
  assert_eq!(
    without_compressed_bytes(h.counted(), 400),
    named(&[("gzip.gzip.request.not_compressed", 1)])
  );
}

#[test]
fn accept_encoding_is_removed_from_the_request_if_so_configured() {
  let config = gzip(|c| {
    c.response_direction_config = response(|r| r.remove_accept_encoding_header = true);
  });
  let keep = overrides(|o| {
    o.response_direction_config = Some(crate::with(|r: &mut ResponseDirectionOverrides| {
      r.remove_accept_encoding_header = Some(crate::with(|v: &mut BoolValue| v.value = false));
    }));
  });
  let disabled = per_route(|c| c.r#override = Some(Override::Disabled(true)));
  let plain = text(500);
  // The route's configuration, whether the request keeps its `accept-encoding`, and whether the
  // response is compressed with what it said all the same.
  for (route, kept, compressed) in [
    (None, false, true),
    (Some(keep), true, true),
    (Some(disabled), true, false),
  ] {
    let mut h = Harness::new(std::slice::from_ref(&config));
    let mut cb = FakeCallbacks::with_request(&[("accept-encoding", "gzip")]);
    cb.route = route;
    let mut filters = h.stream(&mut cb);
    h.pass(&mut filters, &mut cb, Way::Request, &[], false);
    let sent = cb.request_headers.as_ref().unwrap();
    assert_eq!(sent.contains(b"accept-encoding"), kept);
    cb.response_headers = Some(headers(&[
      (":status", "200"),
      TEXT,
      ("content-length", "500"),
    ]));
    h.pass(&mut filters, &mut cb, Way::Response, &[&plain], false);
    let headers = cb.response_headers.take().unwrap();
    assert_eq!(shown(&headers, "content-encoding").is_some(), compressed);
  }
}

#[test]
fn a_route_turns_compression_off_or_on_and_picks_the_library() {
  let off_by_default = gzip(|c| {
    c.response_direction_config = response(|r| {
      r.common_config = common(|c| c.enabled = flag("z.enabled", false));
    });
  });
  let on = overrides(|o| o.response_direction_config = Some(ResponseDirectionOverrides::default()));
  let nothing = overrides(|_| {});
  let own = overrides(|o| {
    o.compressor_library = Some(brotli_config(|b| {
      b.quality = Some(crate::with(|v: &mut UInt32Value| v.value = 9))
    }))
  });
  let disabled = per_route(|c| c.r#override = Some(Override::Disabled(true)));
  let plain = text(500);
  let cases: [(proto::Compressor, Option<RouteConfig>, &str, Option<&str>); 8] = [
    (gzip(|_| {}), None, "gzip", Some("gzip")),
    (gzip(|_| {}), Some(disabled.clone()), "gzip", None),
    (gzip(|_| {}), Some(nothing.clone()), "gzip", Some("gzip")),
    (gzip(|_| {}), Some(own.clone()), "br", Some("br")),
    (gzip(|_| {}), Some(own), "gzip", None),
    (off_by_default.clone(), None, "gzip", None),
    (off_by_default.clone(), Some(nothing), "gzip", None),
    (off_by_default, Some(on), "gzip", Some("gzip")),
  ];
  for (config, route, accept, encoding) in cases {
    let mut h = Harness::new(&[config]);
    let mut cb = FakeCallbacks::with_request(&[("accept-encoding", accept)]);
    cb.route = route;
    let (headers, body) = h.exchange_on(
      &mut cb,
      &[(":status", "200"), TEXT, ("content-length", "500")],
      &[&plain],
    );
    assert_eq!(shown(&headers, "content-encoding").as_deref(), encoding);
    match encoding {
      Some("gzip") => assert_eq!(gunzip(&body), plain),
      Some(_) => assert_eq!(unbrotli(&body), plain),
      None => assert_eq!(body, plain),
    }
  }
}

#[test]
fn the_runtime_turns_a_direction_off_or_on() {
  let config = gzip(|c| {
    c.request_direction_config = Some(crate::with(|r: &mut RequestDirectionConfig| {
      r.common_config = common(|c| c.enabled = flag("z.request", true));
    }));
    c.response_direction_config = response(|r| {
      r.common_config = common(|c| c.enabled = flag("z.response", false));
    });
  });
  let plain = text(500);
  let run = |values: &[(&str, Value)]| {
    with_values(values, || {
      let mut h = Harness::new(std::slice::from_ref(&config));
      let mut cb = FakeCallbacks::with_request(&[
        (":method", "POST"),
        TEXT,
        ("content-length", "500"),
        ("accept-encoding", "gzip"),
      ]);
      let mut filters = h.stream(&mut cb);
      h.pass(&mut filters, &mut cb, Way::Request, &[&plain], false);
      let request = shown(cb.request_headers.as_ref().unwrap(), "content-encoding").is_some();
      cb.response_headers = Some(headers(&[
        (":status", "200"),
        TEXT,
        ("content-length", "500"),
      ]));
      h.pass(&mut filters, &mut cb, Way::Response, &[&plain], false);
      let response = shown(cb.response_headers.as_ref().unwrap(), "content-encoding").is_some();
      (request, response)
    })
  };
  assert_eq!(run(&[]), (true, false));
  assert_eq!(run(&[("z.request", Value::Bool(false))]), (false, false));
  assert_eq!(run(&[("z.response", Value::Bool(true))]), (true, true));
}

#[test]
fn the_stats_of_responses_are_under_response_only_if_responses_are_configured() {
  let plain = text(500);
  for (config, prefix) in [
    (gzip(|_| {}), "gzip.gzip."),
    (
      gzip(|c| c.response_direction_config = response(|_| {})),
      "gzip.gzip.response.",
    ),
  ] {
    let mut h = Harness::new(&[config]);
    h.exchange(
      &[("accept-encoding", "gzip")],
      &[(":status", "200"), TEXT, ("content-length", "500")],
      &[&plain],
    );
    let mut expected = compressed(prefix, 500);
    expected.push(("gzip.gzip.header_compressor_used".to_string(), 1));
    expected.push(("gzip.gzip.request.not_compressed".to_string(), 1));
    expected.sort();
    assert_eq!(without_compressed_bytes(h.counted(), 500), expected);
    // Every stat is defined with the filter, whether or not it ever counts.
    let defined: Vec<&str> = h
      .env
      .defined
      .iter()
      .map(|(_, name)| {
        name
          .strip_prefix("http.ingress.compressor.gzip.gzip.")
          .unwrap()
      })
      .collect();
    assert_eq!(defined.len(), 17);
    assert!(defined.contains(&"request.total_compressed_bytes"));
    assert!(defined.contains(&"header_wildcard"));
    assert_eq!(
      defined.contains(&"response.content_length_too_small"),
      prefix.ends_with("response.")
    );
    assert_eq!(
      defined.contains(&"content_length_too_small"),
      !prefix.ends_with("response.")
    );
  }
}

#[test]
fn a_configuration_that_envoy_rejects_is_rejected() {
  let error = |c: proto::Compressor| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || new_factory(&CTX, &c.encode_to_vec()))
      .err()
      .unwrap()
  };
  let failed = |cause: &str| format!("Proto constraint validation failed ({cause})");
  assert_eq!(
    error(proto::Compressor::default()),
    failed("CompressorValidationError.CompressorLibrary: value is required")
  );
  assert_eq!(
    error(gzip(|c| c
      .compressor_library
      .as_mut()
      .unwrap()
      .name
      .clear())),
    failed(
      "CompressorValidationError.CompressorLibrary: embedded message failed validation | caused \
       by TypedExtensionConfigValidationError.Name: value length must be at least 1 characters"
    )
  );
  assert_eq!(
    error(gzip(|c| c
      .compressor_library
      .as_mut()
      .unwrap()
      .typed_config = None)),
    failed(
      "CompressorValidationError.CompressorLibrary: embedded message failed validation | caused \
       by TypedExtensionConfigValidationError.TypedConfig: value is required"
    )
  );
  let codes = |codes: &[u32]| {
    let codes = codes.to_vec();
    error(gzip(|c| {
      c.response_direction_config = response(|r| r.uncompressible_response_codes = codes);
    }))
  };
  let response_failed = |cause: &str| {
    failed(&format!(
      "CompressorValidationError.ResponseDirectionConfig: embedded message failed validation | \
       caused by ResponseDirectionConfigValidationError.{cause}"
    ))
  };
  assert_eq!(
    codes(&[200, 404, 200]),
    response_failed("UncompressibleResponseCodes[2]: repeated value must contain unique items")
  );
  assert_eq!(
    codes(&[200, 600]),
    response_failed("UncompressibleResponseCodes[1]: value must be inside range [200, 600)")
  );
  assert_eq!(
    codes(&[199]),
    response_failed("UncompressibleResponseCodes[0]: value must be inside range [200, 600)")
  );
  let flagged = |flag: Option<RuntimeFeatureFlag>| {
    error(gzip(|c| {
      c.response_direction_config = response(|r| r.common_config = common(|c| c.enabled = flag));
    }))
  };
  assert_eq!(
    flagged(flag("", true)),
    response_failed(
      "CommonConfig: embedded message failed validation | caused by \
       CommonDirectionConfigValidationError.Enabled: embedded message failed validation | caused \
       by RuntimeFeatureFlagValidationError.RuntimeKey: value length must be at least 1 characters"
    )
  );
  assert_eq!(
    flagged(Some(crate::with(|f: &mut RuntimeFeatureFlag| f
      .runtime_key =
      "k".to_string()))),
    response_failed(
      "CommonConfig: embedded message failed validation | caused by \
       CommonDirectionConfigValidationError.Enabled: embedded message failed validation | caused \
       by RuntimeFeatureFlagValidationError.DefaultValue: value is required"
    )
  );
  // The library's own configuration, and a library that is not ported.
  let e = error(gzip(|c| {
    c.compressor_library = Some(gzip_config(|g| {
      g.memory_level = Some(crate::with(|v: &mut UInt32Value| v.value = 10));
    }));
  }));
  assert_eq!(
    e,
    failed("GzipValidationError.MemoryLevel: value must be inside range [1, 9]")
  );
  let e = error(gzip(|c| {
    let library = c.compressor_library.as_mut().unwrap();
    library.typed_config.as_mut().unwrap().type_url =
      "type.googleapis.com/envoy.extensions.compression.qatzstd.compressor.v3alpha.Qatzstd"
        .to_string();
  }));
  assert_eq!(
    e,
    "Didn't find a registered implementation for type: \
     'envoy.extensions.compression.qatzstd.compressor.v3alpha.Qatzstd'"
  );
}

#[test]
fn deprecated_fields_are_rejected() {
  type Set = fn(&mut proto::Compressor);
  let error = |set: Set| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || new_factory(&CTX, &gzip(set).encode_to_vec()))
      .err()
      .unwrap()
  };
  const M: &str = "envoy.extensions.filters.http.compressor.v3.Compressor";
  let deprecated =
    |field: &str| format!("{M}.{field} is deprecated and HCM v2 does not support it");
  #[allow(deprecated)]
  let cases: [(Set, &str); 6] = [
    (
      |c| c.content_length = Some(UInt32Value::default()),
      "content_length",
    ),
    (
      |c| c.content_type = vec!["text/css".to_string()],
      "content_type",
    ),
    (
      |c| c.disable_on_etag_header = true,
      "disable_on_etag_header",
    ),
    (
      |c| c.remove_accept_encoding_header = true,
      "remove_accept_encoding_header",
    ),
    (|c| c.runtime_enabled = flag("k", true), "runtime_enabled"),
    (
      |c| {
        c.request_direction_config = Some(crate::with(|r: &mut RequestDirectionConfig| {
          r.common_config = common(|c| c.content_type = vec!["text/css".to_string()]);
        }))
      },
      "CommonDirectionConfig.content_type",
    ),
  ];
  for (set, field) in cases {
    assert_eq!(error(set), deprecated(field));
  }
}

#[test]
fn a_route_s_configuration_that_envoy_rejects_is_rejected() {
  let error = |set: fn(&mut CompressorPerRoute)| {
    new_route_config(&crate::with(set).encode_to_vec())
      .err()
      .unwrap()
  };
  let failed = |cause: &str| format!("Proto constraint validation failed ({cause})");
  assert_eq!(
    error(|_| {}),
    failed("CompressorPerRouteValidationError.Override: value is required")
  );
  assert_eq!(
    error(|c| c.r#override = Some(Override::Disabled(false))),
    failed("CompressorPerRouteValidationError.Disabled: value must equal true")
  );
  assert_eq!(
    error(|c| {
      c.r#override = Some(Override::Overrides(crate::with(
        |o: &mut CompressorOverrides| {
          o.compressor_library = Some(crate::with(|l: &mut TypedExtensionConfig| {
            l.name = "x".to_string();
          }));
        },
      )));
    }),
    failed(
      "CompressorPerRouteValidationError.Overrides: embedded message failed validation | caused \
       by CompressorOverridesValidationError.CompressorLibrary: embedded message failed \
       validation | caused by TypedExtensionConfigValidationError.TypedConfig: value is required"
    )
  );
  assert_eq!(
    error(|c| {
      c.r#override = Some(Override::Overrides(crate::with(
        |o: &mut CompressorOverrides| {
          let mut library = gzip_config(|_| {});
          library.typed_config.as_mut().unwrap().type_url =
            "type.googleapis.com/envoy.extensions.compression.qatzstd.compressor.v3alpha.Qatzstd"
              .to_string();
          o.compressor_library = Some(library);
        },
      )));
    }),
    "Didn't find a registered implementation for per-route compressor type: \
     'envoy.extensions.compression.qatzstd.compressor.v3alpha.Qatzstd'"
  );
}

#[test]
fn numbers_and_tokens_are_read_as_envoy_reads_them() {
  assert_eq!(trim(b" \t gzip \r\n"), b"gzip");
  assert_eq!(trim(b"  "), b"");
  assert_eq!(crop_right(b"gzip;q=1;x", b';'), b"gzip");
  assert_eq!(crop_right(b"gzip", b';'), b"gzip");
  assert_eq!(crop_left(b"gzip;q=1;x", b';'), Some(&b"q=1;x"[..]));
  assert_eq!(crop_left(b"gzip", b';'), None);
  assert_eq!(number(b" 42 "), Some(42));
  assert_eq!(number(b"-1"), None);
  assert_eq!(number(b"4x"), None);
  assert_eq!(float(b" 0.5 "), Some(0.5));
  assert_eq!(float(b".6"), Some(0.6));
  assert_eq!(float(b"+0.5"), Some(0.5));
  assert_eq!(float(b"1e-9"), Some(1e-9));
  assert_eq!(float(b""), None);
  assert_eq!(float(b"abc"), None);
  assert!(float(b"nan").unwrap().is_nan());
}
