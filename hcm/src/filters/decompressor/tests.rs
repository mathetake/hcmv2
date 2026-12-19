use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::compressor::library::tests::{dictionary, library, records, text};
use crate::filters::compressor::library::Library as CompressorLibrary;
use crate::filters::testing::FakeCallbacks;
use crate::metrics::Update;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::{DataSource, RuntimeFeatureFlag};
use envoy_types::pb::envoy::extensions::compression::{brotli, gzip, zstd};
use envoy_types::pb::google::protobuf::{BoolValue, UInt32Value};
use proto::decompressor::{RequestDirectionConfig, ResponseDirectionConfig};
use std::collections::BTreeMap;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "decompressor",
  local_cluster: "",
};

const GZIP: &str = "envoy.extensions.compression.gzip.decompressor.v3.Gzip";
const BROTLI: &str = "envoy.extensions.compression.brotli.decompressor.v3.Brotli";
const ZSTD: &str = "envoy.extensions.compression.zstd.decompressor.v3.Zstd";

fn number(value: u32) -> Option<UInt32Value> {
  Some(crate::with(|v: &mut UInt32Value| v.value = value))
}

fn gzip_library(set: impl FnOnce(&mut gzip::decompressor::v3::Gzip)) -> TypedExtensionConfig {
  library("gz", GZIP, crate::with(set).encode_to_vec())
}

fn brotli_library() -> TypedExtensionConfig {
  library(
    "br",
    BROTLI,
    brotli::decompressor::v3::Brotli::default().encode_to_vec(),
  )
}

fn zstd_library(set: impl FnOnce(&mut zstd::decompressor::v3::Zstd)) -> TypedExtensionConfig {
  library("zst", ZSTD, crate::with(set).encode_to_vec())
}

/// `plain` compressed whole by the compressor filter's library of type `type_name`, with
/// `value` as its configuration.
fn compressed(type_name: &str, value: Vec<u8>, plain: &[u8]) -> Vec<u8> {
  let config = library("c", type_name, value);
  let mut data = plain.to_vec();
  CompressorLibrary::new(&config, false)
    .unwrap()
    .create()
    .compress(&mut data, true);
  data
}

fn gzipped(plain: &[u8]) -> Vec<u8> {
  compressed(
    "envoy.extensions.compression.gzip.compressor.v3.Gzip",
    Vec::new(),
    plain,
  )
}

fn brotlied(plain: &[u8]) -> Vec<u8> {
  compressed(
    "envoy.extensions.compression.brotli.compressor.v3.Brotli",
    Vec::new(),
    plain,
  )
}

fn zstded(plain: &[u8], with_dictionary: bool) -> Vec<u8> {
  let config = crate::with(|c: &mut zstd::compressor::v3::Zstd| {
    if with_dictionary {
      c.dictionary = Some(inline(dictionary()));
    }
  });
  compressed(
    "envoy.extensions.compression.zstd.compressor.v3.Zstd",
    config.encode_to_vec(),
    plain,
  )
}

fn inline(bytes: Vec<u8>) -> DataSource {
  crate::with(|d: &mut DataSource| d.specifier = Some(Specifier::InlineBytes(bytes)))
}

fn filter_config(
  library: TypedExtensionConfig,
  set: impl FnOnce(&mut proto::Decompressor),
) -> proto::Decompressor {
  crate::with(|c: &mut proto::Decompressor| {
    c.decompressor_library = Some(library);
    set(c);
  })
}

fn flag(key: &str, default: bool) -> Option<RuntimeFeatureFlag> {
  Some(crate::with(|f: &mut RuntimeFeatureFlag| {
    f.runtime_key = key.to_string();
    f.default_value = Some(crate::with(|v: &mut BoolValue| v.value = default));
  }))
}

fn common(set: impl FnOnce(&mut CommonDirectionConfig)) -> Option<CommonDirectionConfig> {
  Some(crate::with(set))
}

fn shown(h: &HeaderMap, name: &str) -> Option<String> {
  h.get(name.as_bytes())
    .map(|v| String::from_utf8_lossy(v).to_string())
}

/// One decompressor filter, and what it counts.
struct Harness {
  factory: Box<dyn HttpFilterFactory>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

impl Harness {
  fn new(config: &proto::Decompressor) -> Self {
    let mut env = FakeConfigEnv::default();
    let factory = scoped(&mut env, || {
      new_factory(&CTX, &config.encode_to_vec()).unwrap()
    });
    Self {
      factory,
      env,
      conn: FakeConnection::default(),
    }
  }

  /// What was counted since this was last asked, by the names of the stats after
  /// `http.ingress.decompressor.`.
  fn counted(&mut self) -> BTreeMap<String, u64> {
    let mut counted = BTreeMap::new();
    for (id, update) in std::mem::take(&mut self.conn.metrics) {
      let name = &self.env.defined[id - 10].1;
      let name = name.strip_prefix("http.ingress.decompressor.").unwrap();
      let Update::Increment(n) = update else {
        panic!("{name} is not a counter");
      };
      *counted.entry(name.to_string()).or_default() += n;
    }
    counted
  }

  /// A request with `headers` and the pieces of `body`, the last of which ends it unless it has
  /// trailers. Returns its headers, body and trailers as they come out.
  fn request(
    &mut self,
    headers: &[(&str, &str)],
    body: &[&[u8]],
    trailers: bool,
  ) -> (HeaderMap, Vec<u8>, Option<HeaderMap>) {
    let mut cb = FakeCallbacks::with_request(headers);
    let mut filter = self.factory.create();
    let mut out = Vec::new();
    crate::downstream::scoped(&mut self.conn, || {
      let end = body.is_empty() && !trailers;
      assert_eq!(
        filter.on_request_headers(&mut cb, end),
        HeadersStatus::Continue
      );
      for (k, piece) in body.iter().enumerate() {
        let end = k + 1 == body.len() && !trailers;
        cb.received = Some(piece.to_vec());
        cb.ending_body = end;
        assert_eq!(filter.on_request_body(&mut cb, end), DataStatus::Continue);
        out.extend(cb.received.take().unwrap());
      }
      cb.ending_body = false;
      if trailers {
        cb.request_trailers = Some(HeaderMap::new());
        assert_eq!(
          filter.on_request_trailers(&mut cb),
          TrailersStatus::Continue
        );
      }
    });
    (
      cb.request_headers.take().unwrap(),
      out,
      cb.request_trailers.take(),
    )
  }

  /// A bodiless request with `request` headers, and a response with `response` headers and the
  /// pieces of `body`. Returns the request's headers and the response's headers, body and
  /// trailers as they come out.
  fn exchange(
    &mut self,
    request: &[(&str, &str)],
    response: &[(&str, &str)],
    body: &[&[u8]],
  ) -> (HeaderMap, HeaderMap, Vec<u8>, Option<HeaderMap>) {
    let mut cb = FakeCallbacks::with_request(request);
    let mut filter = self.factory.create();
    let mut out = Vec::new();
    crate::downstream::scoped(&mut self.conn, || {
      filter.on_request_headers(&mut cb, true);
      let mut h = HeaderMap::new();
      for (k, v) in response {
        h.add(k.as_bytes(), v.as_bytes());
      }
      cb.response_headers = Some(h);
      filter.on_response_headers(&mut cb, body.is_empty());
      for (k, piece) in body.iter().enumerate() {
        let end = k + 1 == body.len();
        cb.received = Some(piece.to_vec());
        cb.ending_body = end;
        filter.on_response_body(&mut cb, end);
        out.extend(cb.received.take().unwrap());
      }
    });
    (
      cb.request_headers.take().unwrap(),
      cb.response_headers.take().unwrap(),
      out,
      cb.response_trailers.take(),
    )
  }
}

/// Letters that compress to about half.
fn noise(len: usize) -> Vec<u8> {
  let mut x = 7u64;
  (0 .. len)
    .map(|_| {
      x = x
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
      b"abcdefghijklmnop"[(x >> 60) as usize]
    })
    .collect()
}

fn counts(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
  pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

#[test]
fn a_gzip_request_is_decompressed_as_it_comes() {
  let plain = text(50_000);
  let coded = gzipped(&plain);
  let (first, second) = coded.split_at(coded.len() / 3);
  let mut harness = Harness::new(&filter_config(gzip_library(|_| {}), |_| {}));
  let (h, body, trailers) = harness.request(
    &[
      ("content-encoding", "GZIP"),
      ("content-length", &coded.len().to_string()),
    ],
    &[first, second],
    false,
  );
  assert_eq!(body, plain);
  assert_eq!(shown(&h, "content-encoding"), None);
  assert_eq!(shown(&h, "content-length"), None);
  // The request offers the encoding for the response too.
  assert_eq!(shown(&h, "accept-encoding").as_deref(), Some("gzip"));
  let trailers = trailers.unwrap();
  let compressed_bytes = coded.len().to_string();
  let plain_bytes = plain.len().to_string();
  assert_eq!(
    shown(&trailers, "x-envoy-decompressor-gz-compressed-bytes"),
    Some(compressed_bytes)
  );
  assert_eq!(
    shown(&trailers, "x-envoy-decompressor-gz-uncompressed-bytes"),
    Some(plain_bytes)
  );
  assert_eq!(
    harness.counted(),
    counts(&[
      ("gz.gzip.request.decompressed", 1),
      ("gz.gzip.request.total_compressed_bytes", coded.len() as u64),
      (
        "gz.gzip.request.total_uncompressed_bytes",
        plain.len() as u64
      ),
    ])
  );
}

#[test]
fn only_the_first_coding_is_undone() {
  let plain = text(1000);
  let coded = brotlied(&plain);
  let mut harness = Harness::new(&filter_config(brotli_library(), |_| {}));
  let (_, h, body, _) = harness.exchange(&[], &[("content-encoding", " br , gzip")], &[&coded]);
  assert_eq!(body, plain);
  assert_eq!(shown(&h, "content-encoding").as_deref(), Some("gzip"));
  // A trailing comma leaves an empty value.
  let (_, h, ..) = harness.exchange(&[], &[("content-encoding", "br,")], &[&coded]);
  assert_eq!(shown(&h, "content-encoding").as_deref(), Some(""));
  // Another coding first is not this filter's.
  let (_, h, body, trailers) =
    harness.exchange(&[], &[("content-encoding", "gzip, br")], &[&coded]);
  assert_eq!(body, coded);
  assert_eq!(shown(&h, "content-encoding").as_deref(), Some("gzip, br"));
  assert!(trailers.is_none());
  harness.counted();
}

#[test]
fn no_transform_keeps_a_message_as_it_is_unless_ignored() {
  let plain = text(1000);
  let coded = gzipped(&plain);
  let headers = [
    ("content-encoding", "gzip"),
    ("cache-control", "max-age=1, No-Transform"),
  ];
  let mut harness = Harness::new(&filter_config(gzip_library(|_| {}), |_| {}));
  let (_, h, body, _) = harness.exchange(&[], &headers, &[&coded]);
  assert_eq!(body, coded);
  assert_eq!(shown(&h, "content-encoding").as_deref(), Some("gzip"));
  assert_eq!(
    harness.counted(),
    counts(&[("gz.gzip.response.not_decompressed", 1)])
  );
  let mut harness = Harness::new(&filter_config(gzip_library(|_| {}), |c| {
    c.response_direction_config = Some(crate::with(|r: &mut ResponseDirectionConfig| {
      r.common_config = common(|c| c.ignore_no_transform_header = true);
    }));
  }));
  let (_, _, body, _) = harness.exchange(&[], &headers, &[&coded]);
  assert_eq!(body, plain);
}

#[test]
fn accept_encoding_offers_the_encoding_once_and_first_in_rank() {
  let mut harness = Harness::new(&filter_config(gzip_library(|_| {}), |_| {}));
  for (accept, offered) in [
    ("br;q=0.5, gzip;q=0.3", "br;q=0.5,gzip"),
    (" gzip , deflate ,, ", "deflate,gzip"),
    ("GZIP", "GZIP,gzip"),
    ("gzip ;q=0", "gzip"),
    ("", "gzip"),
  ] {
    let (h, ..) = harness.exchange(&[("accept-encoding", accept)], &[], &[]);
    assert_eq!(
      shown(&h, "accept-encoding").as_deref(),
      Some(offered),
      "{accept}"
    );
  }
  // Not if asked not to, nor if responses are not decompressed.
  for config in [
    filter_config(gzip_library(|_| {}), |c| {
      c.request_direction_config = Some(crate::with(|r: &mut RequestDirectionConfig| {
        r.advertise_accept_encoding = Some(crate::with(|v: &mut BoolValue| v.value = false));
      }));
    }),
    filter_config(gzip_library(|_| {}), |c| {
      c.response_direction_config = Some(crate::with(|r: &mut ResponseDirectionConfig| {
        r.common_config = common(|c| c.enabled = flag("decompress.response", false));
      }));
    }),
  ] {
    let mut harness = Harness::new(&config);
    let (h, ..) = harness.exchange(&[("accept-encoding", "br")], &[], &[]);
    assert_eq!(shown(&h, "accept-encoding").as_deref(), Some("br"));
  }
}

#[test]
fn trailers_of_a_message_get_the_byte_counts() {
  let plain = text(3000);
  let coded = zstded(&plain, false);
  let mut harness = Harness::new(&filter_config(zstd_library(|_| {}), |_| {}));
  let (_, body, trailers) = harness.request(&[("content-encoding", "zstd")], &[&coded], true);
  assert_eq!(body, plain);
  let trailers = trailers.unwrap();
  assert_eq!(
    shown(&trailers, "x-envoy-decompressor-zst-uncompressed-bytes"),
    Some(plain.len().to_string())
  );
  // A message without a body is left alone, and not counted.
  let (h, body, trailers) = harness.request(&[("content-encoding", "zstd")], &[], false);
  assert!(body.is_empty() && trailers.is_none());
  assert_eq!(shown(&h, "content-encoding").as_deref(), Some("zstd"));
  assert_eq!(
    harness.counted(),
    counts(&[
      ("zst.zstd.request.decompressed", 1),
      (
        "zst.zstd.request.total_compressed_bytes",
        coded.len() as u64
      ),
      (
        "zst.zstd.request.total_uncompressed_bytes",
        plain.len() as u64
      ),
    ])
  );
}

#[test]
fn gzip_stops_at_output_over_its_ratio() {
  // Zeros compress over a thousand times.
  let plain = vec![0; 1 << 20];
  let coded = gzipped(&plain);
  let mut harness = Harness::new(&filter_config(gzip_library(|_| {}), |_| {}));
  let (_, _, body, _) = harness.exchange(&[], &[("content-encoding", "gzip")], &[&coded]);
  // The chunks up to the first that goes over 100 times the input.
  let limit = 100 * coded.len();
  assert_eq!(body.len(), (limit / 4096 + 1) * 4096);
  assert!(plain.starts_with(&body));
  let counted = harness.counted();
  assert_eq!(counted["gz.gzip.decompressor_library.zlib_data_error"], 1);
  // A larger ratio takes it all.
  let mut harness = Harness::new(&filter_config(
    gzip_library(|g| g.max_inflate_ratio = number(1032)),
    |_| {},
  ));
  let (_, _, body, _) = harness.exchange(&[], &[("content-encoding", "gzip")], &[&coded]);
  assert_eq!(body, plain);
}

#[test]
fn broken_input_is_counted_and_what_came_before_kept() {
  let plain = noise(20_000);
  let mut coded = gzipped(&plain);
  let at = coded.len() / 2;
  coded[at] ^= 0x55;
  coded[at + 1] ^= 0x55;
  let mut harness = Harness::new(&filter_config(gzip_library(|_| {}), |_| {}));
  let (_, _, body, _) = harness.exchange(&[], &[("content-encoding", "gzip")], &[&coded]);
  assert_ne!(body, plain);
  assert_eq!(
    harness.counted()["gz.gzip.decompressor_library.zlib_data_error"],
    1
  );

  let mut coded = brotlied(&plain);
  coded.extend_from_slice(b"more");
  let mut harness = Harness::new(&filter_config(brotli_library(), |_| {}));
  let (_, _, body, _) = harness.exchange(&[], &[("content-encoding", "br")], &[&coded]);
  assert_eq!(body, plain);
  let counted = harness.counted();
  assert_eq!(counted["br.brotli.decompressor_library.brotli_error"], 1);
  assert_eq!(
    counted["br.brotli.decompressor_library.brotli_redundant_input"],
    1
  );
}

#[test]
fn zstd_finds_the_dictionary_of_the_first_frame() {
  let plain = records(3, 40);
  let coded = zstded(&plain, true);
  let with = zstd_library(|z| z.dictionaries = vec![inline(dictionary())]);
  let mut harness = Harness::new(&filter_config(with, |_| {}));
  let (_, _, body, _) = harness.exchange(&[], &[("content-encoding", "zstd")], &[&coded]);
  assert_eq!(body, plain);
  // Without it the frame is not decompressed.
  let mut harness = Harness::new(&filter_config(zstd_library(|_| {}), |_| {}));
  let (_, _, body, _) = harness.exchange(&[], &[("content-encoding", "zstd")], &[&coded]);
  assert!(body.is_empty());
  assert_eq!(
    harness.counted()["zst.zstd.decompressor_library.zstd_dictionary_error"],
    1
  );
}

#[test]
fn bad_configurations_fail_as_envoy_says() {
  let fails = |c: proto::Decompressor| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  assert_eq!(
    fails(proto::Decompressor::default()),
    "Proto constraint validation failed (DecompressorValidationError.DecompressorLibrary: value \
     is required)"
  );
  assert_eq!(
    fails(filter_config(gzip_library(|_| {}), |c| {
      c.response_direction_config = Some(crate::with(|r: &mut ResponseDirectionConfig| {
        r.common_config = common(|c| {
          c.enabled = Some(crate::with(|f: &mut RuntimeFeatureFlag| {
            f.runtime_key = "k".to_string();
          }))
        });
      }));
    })),
    "Proto constraint validation failed (DecompressorValidationError.ResponseDirectionConfig: \
     embedded message failed validation | caused by \
     ResponseDirectionConfigValidationError.CommonConfig: embedded message failed validation | \
     caused by CommonDirectionConfigValidationError.Enabled: embedded message failed validation | \
     caused by RuntimeFeatureFlagValidationError.DefaultValue: value is required)"
  );
  assert_eq!(
    fails(filter_config(
      gzip_library(|g| g.window_bits = number(8)),
      |_| {}
    )),
    "Proto constraint validation failed (GzipValidationError.WindowBits: value must be inside \
     range [9, 15])"
  );
  assert_eq!(
    fails(filter_config(
      zstd_library(|z| z.max_inflate_ratio = number(0)),
      |_| {}
    )),
    "Proto constraint validation failed (ZstdValidationError.MaxInflateRatio: value must be \
     greater than or equal to 1)"
  );
  assert_eq!(
    fails(filter_config(
      zstd_library(|z| z.dictionaries = vec![inline(b"not a dictionary".to_vec())]),
      |_| {}
    )),
    "Illegal Zstd dictionary"
  );
  assert_eq!(
    fails(filter_config(
      library(
        "c",
        "envoy.extensions.compression.gzip.compressor.v3.Gzip",
        Vec::new()
      ),
      |_| {}
    )),
    "Didn't find a registered implementation for type: \
     'envoy.extensions.compression.gzip.compressor.v3.Gzip'"
  );
}
