//! The compressor libraries of the compressor filter (`envoy.compression.*.compressor`): gzip,
//! which zlib-rs deflates, Brotli and Zstandard.

use crate::brotli::{Encoder, Operation};
use crate::router::per_filter::type_name;
use brotlic_sys::*;
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::compression::brotli::compressor::v3::Brotli as BrotliProto;
use envoy_types::pb::envoy::extensions::compression::gzip::compressor::v3::Gzip as GzipProto;
use envoy_types::pb::envoy::extensions::compression::zstd::compressor::v3::Zstd as ZstdProto;
use prost::Message;
use zlib_rs::{Deflate, DeflateConfig, DeflateFlush, Method, Status, Strategy};
use zstd_safe::zstd_sys::ZSTD_EndDirective;
use zstd_safe::{CCtx, CDict, CParameter, InBuffer, OutBuffer};

const GZIP: &str = "envoy.extensions.compression.gzip.compressor.v3.Gzip";
const BROTLI: &str = "envoy.extensions.compression.brotli.compressor.v3.Brotli";
const ZSTD: &str = "envoy.extensions.compression.zstd.compressor.v3.Zstd";

/// One stream's compressor, `Envoy::Compression::Compressor::Compressor`.
pub trait Compressor {
  /// Replaces `data` with what it compresses to, together with what the compressor held back of
  /// the data before it, so that a reader can decode all of the data so far. With `finish` the
  /// compressed stream ends, and the compressor takes no more data.
  fn compress(&mut self, data: &mut Vec<u8>, finish: bool);
}

/// A configured compressor library, which makes the compressors of the streams.
#[derive(Debug, Clone)]
pub struct Library {
  kind: Kind,
  /// How much room the compressor makes for its output at a time.
  chunk: usize,
}

#[derive(Debug, Clone)]
enum Kind {
  Gzip(DeflateConfig),
  Brotli {
    quality: u32,
    window_bits: u32,
    input_block_bits: u32,
    /// Brotli's `BrotliEncoderMode`.
    mode: u32,
    disable_literal_context_modeling: bool,
  },
  Zstd {
    /// The level, which a dictionary has in it and a stream is not given then.
    level: i32,
    checksum: bool,
    /// Zstandard's number of the strategy, 0 for the level's own.
    strategy: u32,
    dictionary: Option<Dictionary>,
  },
}

/// A Zstandard dictionary that is ready for compressing with, which the streams share.
#[derive(Clone)]
struct Dictionary(CDict<'static>);

impl std::fmt::Debug for Dictionary {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "Dictionary({:?})", self.0.get_dict_id())
  }
}

pub(in crate::filters) fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

/// The value of a wrapped number that must be within `min ..= max`, or `default` without one.
pub(in crate::filters) fn within(
  (message, field): (&str, &str),
  value: Option<u32>,
  default: u32,
  (min, max): (u32, u32),
) -> Result<u32, String> {
  match value {
    None => Ok(default),
    Some(v) if (min ..= max).contains(&v) => Ok(v),
    Some(_) if min == 0 => Err(invalid(
      message,
      field,
      &format!("value must be less than or equal to {max}"),
    )),
    Some(_) => Err(invalid(
      message,
      field,
      &format!("value must be inside range [{min}, {max}]"),
    )),
  }
}

fn defined(message: &str, field: &str, value: i32, max: i32) -> Result<i32, String> {
  if (0 ..= max).contains(&value) {
    Ok(value)
  } else {
    let reason = "value must be one of the defined enum values";
    Err(invalid(message, field, reason))
  }
}

fn chunk_size(message: &str, value: Option<u32>) -> Result<usize, String> {
  within((message, "ChunkSize"), value, 4096, (4096, 65536)).map(|v| v as usize)
}

impl Library {
  /// The library a `compressor_library` configures, a route's if `per_route`.
  pub fn new(library: &TypedExtensionConfig, per_route: bool) -> Result<Self, String> {
    let (type_url, value) = match &library.typed_config {
      Some(any) => (any.type_url.as_str(), &any.value[..]),
      None => ("", &[][..]),
    };
    match type_name(type_url) {
      GZIP => Self::gzip(&GzipProto::decode(value).map_err(|e| e.to_string())?),
      BROTLI => Self::brotli(&BrotliProto::decode(value).map_err(|e| e.to_string())?),
      ZSTD => Self::zstd(&ZstdProto::decode(value).map_err(|e| e.to_string())?),
      name if per_route => Err(format!(
        "Didn't find a registered implementation for per-route compressor type: '{name}'"
      )),
      name => Err(format!(
        "Didn't find a registered implementation for type: '{name}'"
      )),
    }
  }

  fn gzip(c: &GzipProto) -> Result<Self, String> {
    const M: &str = "Gzip";
    let number = |v: &Option<_>| {
      v.as_ref()
        .map(|v: &envoy_types::pb::google::protobuf::UInt32Value| v.value)
    };
    let mem_level = within((M, "MemoryLevel"), number(&c.memory_level), 5, (1, 9))?;
    // `DEFAULT_COMPRESSION` is zlib's own default, and the levels are zlib's.
    let level = match defined(M, "CompressionLevel", c.compression_level, 9)? {
      0 => -1,
      level => level,
    };
    let strategy = match defined(M, "CompressionStrategy", c.compression_strategy, 4)? {
      1 => Strategy::Filtered,
      2 => Strategy::HuffmanOnly,
      3 => Strategy::Rle,
      4 => Strategy::Fixed,
      _ => Strategy::Default,
    };
    let window_bits = within((M, "WindowBits"), number(&c.window_bits), 12, (9, 15))?;
    let chunk = chunk_size(M, number(&c.chunk_size))?;
    Ok(Self {
      kind: Kind::Gzip(DeflateConfig {
        level,
        method: Method::Deflated,
        // 16 more than the window's bits asks for a gzip header and trailer.
        window_bits: window_bits as i32 + 16,
        mem_level: mem_level as i32,
        strategy,
      }),
      chunk,
    })
  }

  fn brotli(c: &BrotliProto) -> Result<Self, String> {
    const M: &str = "Brotli";
    let number = |v: &Option<_>| {
      v.as_ref()
        .map(|v: &envoy_types::pb::google::protobuf::UInt32Value| v.value)
    };
    let quality = within((M, "Quality"), number(&c.quality), 3, (0, 11))?;
    let mode = match defined(M, "EncoderMode", c.encoder_mode, 3)? {
      2 => BrotliEncoderMode_BROTLI_MODE_TEXT,
      3 => BrotliEncoderMode_BROTLI_MODE_FONT,
      _ => BrotliEncoderMode_BROTLI_MODE_GENERIC,
    };
    let window_bits = within((M, "WindowBits"), number(&c.window_bits), 18, (10, 24))?;
    let input_block_bits = within(
      (M, "InputBlockBits"),
      number(&c.input_block_bits),
      24,
      (16, 24),
    )?;
    let chunk = chunk_size(M, number(&c.chunk_size))?;
    Ok(Self {
      kind: Kind::Brotli {
        quality,
        window_bits,
        input_block_bits,
        mode: mode as u32,
        disable_literal_context_modeling: c.disable_literal_context_modeling,
      },
      chunk,
    })
  }

  /// `ZstdCompressorFactory`.
  fn zstd(c: &ZstdProto) -> Result<Self, String> {
    const M: &str = "Zstd";
    let number = |v: &Option<_>| {
      v.as_ref()
        .map(|v: &envoy_types::pb::google::protobuf::UInt32Value| v.value)
    };
    // Zstandard itself brings a level into its range, and takes 0 for its default.
    let level = number(&c.compression_level).map_or(zstd_safe::CLEVEL_DEFAULT, |v| v as i32);
    let strategy = defined(M, "Strategy", c.strategy, 9)? as u32;
    let chunk = match number(&c.chunk_size) {
      None => CCtx::out_size(),
      value => chunk_size(M, value)?,
    };
    let dictionary = match &c.dictionary {
      None => None,
      Some(source) => {
        let bytes = crate::data_source::read(source, false, 0)?;
        let dictionary = CDict::try_create(&bytes, level).ok_or("Illegal Zstd dictionary")?;
        // Without an ID it is not a dictionary that Zstandard made.
        if dictionary.get_dict_id().is_none() {
          return Err("Illegal Zstd dictionary".to_string());
        }
        Some(Dictionary(dictionary))
      },
    };
    Ok(Self {
      kind: Kind::Zstd {
        level,
        checksum: c.enable_checksum,
        strategy,
        dictionary,
      },
      chunk,
    })
  }

  /// `CompressorFactory::contentEncoding`.
  pub fn content_encoding(&self) -> &'static str {
    match self.kind {
      Kind::Gzip(_) => "gzip",
      Kind::Brotli { .. } => "br",
      Kind::Zstd { .. } => "zstd",
    }
  }

  /// `CompressorFactory::statsPrefix`.
  pub fn stats_prefix(&self) -> &'static str {
    match self.kind {
      Kind::Gzip(_) => "gzip.",
      Kind::Brotli { .. } => "brotli.",
      Kind::Zstd { .. } => "zstd.",
    }
  }

  /// `CompressorFactory::createCompressor`.
  pub fn create(&self) -> Box<dyn Compressor> {
    match &self.kind {
      Kind::Gzip(config) => Box::new(Gzip {
        deflate: Deflate::new_with_config(*config),
        chunk: self.chunk,
      }),
      Kind::Brotli {
        quality,
        window_bits,
        input_block_bits,
        mode,
        disable_literal_context_modeling,
      } => {
        let mut encoder = Encoder::new();
        // The configuration keeps each value within Brotli's range.
        for (parameter, value) in [
          (BrotliEncoderParameter_BROTLI_PARAM_QUALITY, *quality),
          (BrotliEncoderParameter_BROTLI_PARAM_LGWIN, *window_bits),
          (
            BrotliEncoderParameter_BROTLI_PARAM_LGBLOCK,
            *input_block_bits,
          ),
          (
            BrotliEncoderParameter_BROTLI_PARAM_DISABLE_LITERAL_CONTEXT_MODELING,
            u32::from(*disable_literal_context_modeling),
          ),
          (BrotliEncoderParameter_BROTLI_PARAM_MODE, *mode),
        ] {
          encoder.set(parameter, value);
        }
        Box::new(Brotli {
          encoder: Some(encoder),
          chunk: vec![0; self.chunk],
        })
      },
      Kind::Zstd {
        level,
        checksum,
        strategy,
        dictionary,
      } => {
        let mut cctx = CCtx::create();
        // Zstandard takes every value of these, so none of them fails.
        let _ = cctx.set_parameter(CParameter::ChecksumFlag(*checksum));
        if let Some(strategy) = zstd_strategy(*strategy) {
          let _ = cctx.set_parameter(CParameter::Strategy(strategy));
        }
        let _ = match dictionary {
          Some(dictionary) => cctx.ref_cdict(&dictionary.0),
          None => cctx.set_parameter(CParameter::CompressionLevel(*level)),
        };
        Box::new(Zstd {
          cctx: Some(cctx),
          chunk: self.chunk,
        })
      },
    }
  }
}

/// `ZlibCompressorImpl`.
struct Gzip {
  deflate: Deflate,
  chunk: usize,
}

impl Compressor for Gzip {
  fn compress(&mut self, data: &mut Vec<u8>, finish: bool) {
    let input = std::mem::take(data);
    let mut rest = &input[..];
    // A sync flush ends the block at a byte boundary, so the reader has all of the data so far.
    let flush = if finish {
      DeflateFlush::Finish
    } else {
      DeflateFlush::SyncFlush
    };
    loop {
      data.reserve(self.chunk);
      let room = data.spare_capacity_mut();
      let (room_len, read, written) = (
        room.len(),
        self.deflate.total_in(),
        self.deflate.total_out(),
      );
      let status = self.deflate.compress_uninit(rest, room, flush);
      let read = (self.deflate.total_in() - read) as usize;
      let written = (self.deflate.total_out() - written) as usize;
      // SAFETY: the deflater wrote `written` bytes, no more than the room, right after the data.
      unsafe { data.set_len(data.len() + written.min(room_len)) };
      rest = &rest[read.min(rest.len()) ..];
      // The flush is complete once it leaves room, and the stream once the deflater says so.
      let more = match status {
        Ok(Status::Ok) => finish || written == room_len || !rest.is_empty(),
        Ok(Status::BufError | Status::StreamEnd) | Err(_) => false,
      };
      if !more {
        return;
      }
    }
  }
}

/// `BrotliCompressorImpl`. The encoder is gone once the stream is finished.
struct Brotli {
  encoder: Option<Encoder>,
  /// `Common::BrotliContext`'s chunk, which goes to the output whenever it is full.
  chunk: Vec<u8>,
}

impl Compressor for Brotli {
  fn compress(&mut self, data: &mut Vec<u8>, finish: bool) {
    let Some(encoder) = &mut self.encoder else {
      data.clear();
      return;
    };
    let mut output = Vec::new();
    let mut next_out = 0;
    // `process`; Envoy asserts that Brotli succeeds.
    let mut process = |encoder: &mut Encoder, operation, input: &[u8], next_in: &mut usize| {
      let ok = encoder.compress_stream(operation, input, next_in, &mut self.chunk, &mut next_out);
      if next_out == self.chunk.len() {
        output.extend_from_slice(&self.chunk);
        next_out = 0;
      }
      ok
    };
    let mut next_in = 0;
    while next_in < data.len() {
      if !process(encoder, Operation::Process, data, &mut next_in) {
        break;
      }
    }
    let operation = if finish {
      Operation::Finish
    } else {
      Operation::Flush
    };
    // The encoder may hold more than the chunk has room for.
    while process(encoder, operation, &[], &mut 0) && encoder.has_more_output() {}
    output.extend_from_slice(&self.chunk[.. next_out]);
    *data = output;
    if finish {
      self.encoder = None;
    }
  }
}

fn zstd_strategy(number: u32) -> Option<zstd_safe::Strategy> {
  use zstd_safe::Strategy::*;
  Some(match number {
    1 => ZSTD_fast,
    2 => ZSTD_dfast,
    3 => ZSTD_greedy,
    4 => ZSTD_lazy,
    5 => ZSTD_lazy2,
    6 => ZSTD_btlazy2,
    7 => ZSTD_btopt,
    8 => ZSTD_btultra,
    9 => ZSTD_btultra2,
    _ => return None,
  })
}

/// `ZstdCompressorImpl`. The context is gone once the stream is finished.
struct Zstd {
  cctx: Option<CCtx<'static>>,
  chunk: usize,
}

impl Zstd {
  /// Runs the compressor until it has taken all of `input` or, to flush or to end the stream,
  /// until it has written out all that it holds.
  fn process(&mut self, input: &mut InBuffer<'_>, out: &mut Vec<u8>, mode: ZSTD_EndDirective) {
    let Some(cctx) = &mut self.cctx else {
      return;
    };
    loop {
      out.reserve(self.chunk);
      let at = out.len();
      let mut room = OutBuffer::around_pos(out, at);
      let Ok(held) = cctx.compress_stream2(&mut room, input, mode) else {
        return;
      };
      let done = match mode {
        ZSTD_EndDirective::ZSTD_e_continue => input.pos() == input.src.len(),
        _ => held == 0,
      };
      if done {
        return;
      }
    }
  }
}

impl Compressor for Zstd {
  fn compress(&mut self, data: &mut Vec<u8>, finish: bool) {
    let input = std::mem::take(data);
    let mut rest = InBuffer::around(&input);
    if !input.is_empty() {
      self.process(&mut rest, data, ZSTD_EndDirective::ZSTD_e_continue);
    }
    // A flush writes out what the compressor holds, so the reader has all of the data so far.
    let mode = if finish {
      ZSTD_EndDirective::ZSTD_e_end
    } else {
      ZSTD_EndDirective::ZSTD_e_flush
    };
    self.process(&mut InBuffer::around(&[]), data, mode);
    if finish {
      self.cctx = None;
    }
  }
}

#[cfg(test)]
pub mod tests {
  use super::*;
  use envoy_types::pb::google::protobuf::{Any, UInt32Value};

  pub fn gzip_config(set: impl FnOnce(&mut GzipProto)) -> TypedExtensionConfig {
    library("gzip", GZIP, crate::with(set).encode_to_vec())
  }

  pub fn brotli_config(set: impl FnOnce(&mut BrotliProto)) -> TypedExtensionConfig {
    library("brotli", BROTLI, crate::with(set).encode_to_vec())
  }

  pub fn zstd_config(set: impl FnOnce(&mut ZstdProto)) -> TypedExtensionConfig {
    library("zstd", ZSTD, crate::with(set).encode_to_vec())
  }

  pub fn library(name: &str, type_name: &str, value: Vec<u8>) -> TypedExtensionConfig {
    crate::with(|l: &mut TypedExtensionConfig| {
      l.name = name.to_string();
      l.typed_config = Some(crate::with(|a: &mut Any| {
        a.type_url = format!("type.googleapis.com/{type_name}");
        a.value = value;
      }));
    })
  }

  pub fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 1 << 22];
    let config = zlib_rs::InflateConfig {
      window_bits: 15 + 16,
    };
    let (plain, code) = zlib_rs::decompress_slice(&mut out, data, config);
    assert_eq!(code, zlib_rs::ReturnCode::Ok);
    plain.to_vec()
  }

  /// What a reader has of a gzip stream that is not finished yet.
  pub fn gunzip_so_far(data: &[u8]) -> Vec<u8> {
    let mut inflate = zlib_rs::Inflate::new(true, 15 + 16);
    let mut out = vec![0; 1 << 22];
    let status = inflate.decompress(data, &mut out, zlib_rs::InflateFlush::SyncFlush);
    assert!(status.is_ok(), "{status:?}");
    out.truncate(inflate.total_out() as usize);
    out
  }

  pub fn unbrotli(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::BrotliDecompress(&mut &data[..], &mut out).unwrap();
    out
  }

  /// What a reader that has `dictionary`, if it is not empty, gets of a Zstandard stream, and
  /// whether the stream is whole.
  pub fn unzstd(data: &[u8], dictionary: &[u8]) -> Result<(Vec<u8>, bool), usize> {
    let mut dctx = zstd_safe::DCtx::create();
    if !dictionary.is_empty() {
      dctx.load_dictionary(dictionary)?;
    }
    let mut out = Vec::with_capacity(1 << 22);
    let mut input = InBuffer::around(data);
    let mut whole = data.is_empty();
    while input.pos() < data.len() {
      let at = out.len();
      let mut room = OutBuffer::around_pos(&mut out, at);
      whole = dctx.decompress_stream(&mut room, &mut input)? == 0;
    }
    Ok((out, whole))
  }

  /// A dictionary that Zstandard makes of records like the ones of [`records`].
  pub fn dictionary() -> Vec<u8> {
    let samples: Vec<Vec<u8>> = (0 .. 400).map(|i| records(i, 8)).collect();
    let sizes: Vec<usize> = samples.iter().map(Vec::len).collect();
    let mut dictionary = Vec::with_capacity(8192);
    zstd_safe::train_from_buffer(&mut dictionary, &samples.concat(), &sizes).unwrap();
    dictionary
  }

  /// `count` records that are alike, which differ with `seed`.
  pub fn records(seed: usize, count: usize) -> Vec<u8> {
    const WORDS: [&str; 8] = [
      "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
    ];
    (0 .. count)
      .map(|i| {
        let n = seed * 31 + i * 17;
        format!(
          "{{\"id\": {}, \"name\": \"{}-{}\", \"kind\": \"{}\", \"enabled\": {}}}\n",
          n * 7919 % 100_000,
          WORDS[n % 8],
          WORDS[n / 8 % 8],
          WORDS[n / 3 % 8],
          n.is_multiple_of(3),
        )
      })
      .collect::<String>()
      .into_bytes()
  }

  fn number(value: u32) -> Option<UInt32Value> {
    Some(crate::with(|v: &mut UInt32Value| v.value = value))
  }

  /// Text that compresses, but not to nothing.
  pub fn text(len: usize) -> Vec<u8> {
    (0 .. len)
      .map(|i| b"the quick brown fox jumps over the lazy dog "[(i * 7 + i / 13) % 44])
      .collect()
  }

  #[test]
  fn gzip_compresses_what_it_is_given_as_it_comes() {
    let library = Library::new(&gzip_config(|_| {}), false).unwrap();
    assert_eq!(library.content_encoding(), "gzip");
    assert_eq!(library.stats_prefix(), "gzip.");
    let mut compressor = library.create();
    let plain = text(100_000);
    let mut all = Vec::new();
    for (i, chunk) in plain.chunks(30_000).enumerate() {
      let mut data = chunk.to_vec();
      compressor.compress(&mut data, false);
      assert!(!data.is_empty() && data.len() < chunk.len());
      all.append(&mut data);
      // Each piece can be decoded as soon as it is out.
      let so_far = gunzip_so_far(&all);
      assert_eq!(so_far, plain[.. (30_000 * (i + 1)).min(plain.len())]);
    }
    // Nothing new to flush puts nothing out.
    let mut data = Vec::new();
    compressor.compress(&mut data, false);
    assert_eq!(data, b"");
    compressor.compress(&mut data, true);
    assert!(!data.is_empty());
    all.append(&mut data);
    assert_eq!(gunzip(&all), plain);
    // A finished compressor puts out nothing more.
    let mut data = b"more".to_vec();
    compressor.compress(&mut data, true);
    assert_eq!(data, b"");
  }

  #[test]
  fn gzip_ends_a_stream_at_once() {
    let mut compressor = Library::new(&gzip_config(|_| {}), false).unwrap().create();
    let mut data = b"hello".to_vec();
    compressor.compress(&mut data, true);
    assert_eq!(&data[.. 2], [0x1f, 0x8b]);
    assert_eq!(gunzip(&data), b"hello");
    let mut compressor = Library::new(&gzip_config(|_| {}), false).unwrap().create();
    let mut data = Vec::new();
    compressor.compress(&mut data, true);
    assert_eq!(gunzip(&data), b"");
  }

  #[test]
  fn gzip_takes_every_setting_within_its_ranges() {
    let plain = text(20_000);
    for level in 0 ..= 9 {
      for strategy in 0 ..= 4 {
        for (window_bits, memory_level) in [(9, 1), (9, 9), (12, 5), (15, 1), (15, 9), (10, 8)] {
          let config = gzip_config(|c| {
            c.compression_level = level;
            c.compression_strategy = strategy;
            c.window_bits = number(window_bits);
            c.memory_level = number(memory_level);
            c.chunk_size = number(4096 + level as u32 * 6000);
          });
          let mut compressor = Library::new(&config, false).unwrap().create();
          let (first, second) = plain.split_at(7000);
          let mut data = first.to_vec();
          compressor.compress(&mut data, false);
          let mut rest = second.to_vec();
          compressor.compress(&mut rest, true);
          data.append(&mut rest);
          let what = (level, strategy, window_bits, memory_level);
          assert_eq!(gunzip(&data), plain, "{what:?}");
        }
      }
    }
  }

  #[test]
  fn gzip_rejects_settings_outside_of_their_ranges() {
    let error = |set: fn(&mut GzipProto)| Library::new(&gzip_config(set), false).unwrap_err();
    let failed = |cause: &str| format!("Proto constraint validation failed ({cause})");
    assert_eq!(
      error(|c| c.memory_level = number(0)),
      failed("GzipValidationError.MemoryLevel: value must be inside range [1, 9]")
    );
    assert_eq!(
      error(|c| c.memory_level = number(10)),
      failed("GzipValidationError.MemoryLevel: value must be inside range [1, 9]")
    );
    assert_eq!(
      error(|c| c.window_bits = number(8)),
      failed("GzipValidationError.WindowBits: value must be inside range [9, 15]")
    );
    assert_eq!(
      error(|c| c.chunk_size = number(4095)),
      failed("GzipValidationError.ChunkSize: value must be inside range [4096, 65536]")
    );
    assert_eq!(
      error(|c| c.compression_level = 10),
      failed("GzipValidationError.CompressionLevel: value must be one of the defined enum values")
    );
    assert_eq!(
      error(|c| c.compression_strategy = 5),
      failed(
        "GzipValidationError.CompressionStrategy: value must be one of the defined enum values"
      )
    );
  }

  #[test]
  fn brotli_compresses_what_it_is_given_as_it_comes() {
    let library = Library::new(&brotli_config(|_| {}), false).unwrap();
    assert_eq!(library.content_encoding(), "br");
    assert_eq!(library.stats_prefix(), "brotli.");
    let mut compressor = library.create();
    let plain = text(100_000);
    let mut all = Vec::new();
    for chunk in plain.chunks(30_000) {
      let mut data = chunk.to_vec();
      compressor.compress(&mut data, false);
      assert!(!data.is_empty() && data.len() < chunk.len());
      all.append(&mut data);
    }
    let mut data = Vec::new();
    compressor.compress(&mut data, false);
    assert_eq!(data, b"");
    compressor.compress(&mut data, true);
    assert!(!data.is_empty());
    all.append(&mut data);
    assert_eq!(unbrotli(&all), plain);
    let mut data = b"more".to_vec();
    compressor.compress(&mut data, true);
    assert_eq!(data, b"");
  }

  #[test]
  fn brotli_takes_every_setting_within_its_ranges() {
    let plain = text(20_000);
    for quality in 0 ..= 11 {
      for mode in 0 ..= 3 {
        for (window_bits, input_block_bits) in [(10, 16), (18, 24), (24, 16), (24, 24)] {
          let config = brotli_config(|c| {
            c.quality = number(quality);
            c.encoder_mode = mode;
            c.window_bits = number(window_bits);
            c.input_block_bits = number(input_block_bits);
            c.disable_literal_context_modeling = quality % 2 == 1;
            c.chunk_size = number(4096 + quality * 5000);
          });
          let mut compressor = Library::new(&config, false).unwrap().create();
          let (first, second) = plain.split_at(7000);
          let mut data = first.to_vec();
          compressor.compress(&mut data, false);
          let mut rest = second.to_vec();
          compressor.compress(&mut rest, true);
          data.append(&mut rest);
          let what = (quality, mode, window_bits, input_block_bits);
          assert_eq!(unbrotli(&data), plain, "{what:?}");
        }
      }
    }
  }

  #[test]
  fn brotli_rejects_settings_outside_of_their_ranges() {
    let error = |set: fn(&mut BrotliProto)| Library::new(&brotli_config(set), false).unwrap_err();
    let failed = |cause: &str| format!("Proto constraint validation failed ({cause})");
    assert_eq!(
      error(|c| c.quality = number(12)),
      failed("BrotliValidationError.Quality: value must be less than or equal to 11")
    );
    assert_eq!(
      error(|c| c.window_bits = number(9)),
      failed("BrotliValidationError.WindowBits: value must be inside range [10, 24]")
    );
    assert_eq!(
      error(|c| c.input_block_bits = number(25)),
      failed("BrotliValidationError.InputBlockBits: value must be inside range [16, 24]")
    );
    assert_eq!(
      error(|c| c.chunk_size = number(65537)),
      failed("BrotliValidationError.ChunkSize: value must be inside range [4096, 65536]")
    );
    assert_eq!(
      error(|c| c.encoder_mode = 4),
      failed("BrotliValidationError.EncoderMode: value must be one of the defined enum values")
    );
  }

  #[test]
  fn zstd_compresses_what_it_is_given_as_it_comes() {
    let library = Library::new(&zstd_config(|_| {}), false).unwrap();
    assert_eq!(library.content_encoding(), "zstd");
    assert_eq!(library.stats_prefix(), "zstd.");
    let mut compressor = library.create();
    let plain = text(400_000);
    let mut all = Vec::new();
    for (i, chunk) in plain.chunks(150_000).enumerate() {
      let mut data = chunk.to_vec();
      compressor.compress(&mut data, false);
      assert!(!data.is_empty() && data.len() < chunk.len());
      all.append(&mut data);
      // Each piece can be decoded as soon as it is out, and the stream is not at its end.
      let (so_far, whole) = unzstd(&all, b"").unwrap();
      assert_eq!(so_far, plain[.. (150_000 * (i + 1)).min(plain.len())]);
      assert!(!whole);
    }
    // Nothing new to flush puts nothing out.
    let mut data = Vec::new();
    compressor.compress(&mut data, false);
    assert_eq!(data, b"");
    compressor.compress(&mut data, true);
    assert!(!data.is_empty());
    all.append(&mut data);
    assert_eq!(unzstd(&all, b"").unwrap(), (plain, true));
    // A finished compressor puts out nothing more.
    let mut data = b"more".to_vec();
    compressor.compress(&mut data, true);
    assert_eq!(data, b"");
    compressor.compress(&mut data, false);
    assert_eq!(data, b"");
  }

  #[test]
  fn zstd_ends_a_stream_at_once() {
    let mut compressor = Library::new(&zstd_config(|_| {}), false).unwrap().create();
    let mut data = b"hello".to_vec();
    compressor.compress(&mut data, true);
    assert_eq!(&data[.. 4], [0x28, 0xb5, 0x2f, 0xfd]);
    assert_eq!(unzstd(&data, b"").unwrap(), (b"hello".to_vec(), true));
    let mut compressor = Library::new(&zstd_config(|_| {}), false).unwrap().create();
    let mut data = Vec::new();
    compressor.compress(&mut data, true);
    assert_eq!(&data[.. 4], [0x28, 0xb5, 0x2f, 0xfd]);
    assert_eq!(unzstd(&data, b"").unwrap(), (Vec::new(), true));
  }

  #[test]
  fn zstd_takes_every_setting_within_its_ranges() {
    let plain = text(20_000);
    // Zstandard brings a level into its range, and takes the ones past a signed number as the
    // negative levels that they are to it.
    for level in [
      None,
      Some(0),
      Some(1),
      Some(3),
      Some(19),
      Some(22),
      Some(1000),
      Some(u32::MAX),
    ] {
      for strategy in 0 ..= 9 {
        for (checksum, chunk_size) in [(false, None), (true, Some(4096)), (false, Some(65536))] {
          let config = zstd_config(|c| {
            c.compression_level = level.and_then(number);
            c.strategy = strategy;
            c.enable_checksum = checksum;
            c.chunk_size = chunk_size.and_then(number);
          });
          let mut compressor = Library::new(&config, false).unwrap().create();
          let (first, second) = plain.split_at(7000);
          let mut data = first.to_vec();
          compressor.compress(&mut data, false);
          let mut rest = second.to_vec();
          compressor.compress(&mut rest, true);
          data.append(&mut rest);
          let what = (level, strategy, checksum, chunk_size);
          assert_eq!(
            unzstd(&data, b"").unwrap(),
            (plain.clone(), true),
            "{what:?}"
          );
          // The frame's header says whether a checksum of the content ends the frame.
          assert_eq!(data[4] & 4 != 0, checksum, "{what:?}");
        }
      }
    }
  }

  #[test]
  fn zstd_levels_and_strategies_change_what_comes_out() {
    let plain = records(1, 2000);
    let size = |set: fn(&mut ZstdProto)| {
      let mut compressor = Library::new(&zstd_config(set), false).unwrap().create();
      let mut data = plain.clone();
      compressor.compress(&mut data, true);
      assert_eq!(unzstd(&data, b"").unwrap(), (plain.clone(), true));
      data.len()
    };
    let default = size(|_| {});
    assert_eq!(size(|c| c.compression_level = number(0)), default);
    assert_eq!(size(|c| c.compression_level = number(3)), default);
    assert!(size(|c| c.compression_level = number(19)) < default);
    assert!(size(|c| c.compression_level = number(u32::MAX)) > default);
    assert_eq!(
      size(|c| c.compression_level = number(1000)),
      size(|c| c.compression_level = number(22))
    );
    assert!(size(|c| c.strategy = 1) > default);
    assert_eq!(size(|c| c.enable_checksum = true), default + 4);
  }

  #[test]
  fn zstd_rejects_settings_outside_of_their_ranges() {
    use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
    use envoy_types::pb::envoy::config::core::v3::DataSource;
    let error = |set: fn(&mut ZstdProto)| Library::new(&zstd_config(set), false).unwrap_err();
    let failed = |cause: &str| format!("Proto constraint validation failed ({cause})");
    assert_eq!(
      error(|c| c.strategy = 10),
      failed("ZstdValidationError.Strategy: value must be one of the defined enum values")
    );
    assert_eq!(
      error(|c| c.chunk_size = number(4095)),
      failed("ZstdValidationError.ChunkSize: value must be inside range [4096, 65536]")
    );
    assert_eq!(
      error(|c| c.chunk_size = number(65537)),
      failed("ZstdValidationError.ChunkSize: value must be inside range [4096, 65536]")
    );
    let inline = |bytes: &[u8]| {
      let bytes = bytes.to_vec();
      zstd_config(|c| {
        c.dictionary = Some(crate::with(|d: &mut DataSource| {
          d.specifier = Some(Specifier::InlineBytes(bytes));
        }));
      })
    };
    assert_eq!(
      Library::new(&inline(b""), false).unwrap_err(),
      "DataSource cannot be empty"
    );
    // Bytes that Zstandard did not make a dictionary of have no ID.
    assert_eq!(
      Library::new(&inline(b"not a dictionary"), false).unwrap_err(),
      "Illegal Zstd dictionary"
    );
    assert_eq!(
      error(|c| c.dictionary = Some(DataSource::default())),
      "Unexpected DataSource::specifier_case(): 0"
    );
  }

  #[test]
  fn zstd_compresses_with_its_dictionary() {
    use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
    use envoy_types::pb::envoy::config::core::v3::DataSource;
    let dictionary = dictionary();
    let id = zstd_safe::get_dict_id_from_dict(&dictionary).unwrap();
    let with = |level: Option<u32>| {
      let bytes = dictionary.clone();
      Library::new(
        &zstd_config(|c| {
          c.compression_level = level.and_then(number);
          c.dictionary = Some(crate::with(|d: &mut DataSource| {
            d.specifier = Some(Specifier::InlineBytes(bytes));
          }));
        }),
        false,
      )
      .unwrap()
    };
    let library = with(None);
    assert_eq!(
      format!("{:?}", library.kind)
        .matches(&format!("Dictionary(Some({id}))"))
        .count(),
      1
    );
    let plain = records(100_000, 3);
    let without = {
      let mut data = plain.clone();
      Library::new(&zstd_config(|_| {}), false)
        .unwrap()
        .create()
        .compress(&mut data, true);
      data
    };
    // The streams of a library share its dictionary, which makes little of records like its own.
    for _ in 0 .. 2 {
      let mut compressor = library.clone().create();
      let (first, second) = plain.split_at(100);
      let mut data = first.to_vec();
      compressor.compress(&mut data, false);
      let mut rest = second.to_vec();
      compressor.compress(&mut rest, true);
      data.append(&mut rest);
      assert!(
        data.len() < without.len() * 3 / 4,
        "{} {}",
        data.len(),
        without.len()
      );
      assert_eq!(unzstd(&data, &dictionary).unwrap(), (plain.clone(), true));
      // The frame names the dictionary, and a reader without it cannot read the frame.
      assert_eq!(zstd_safe::get_dict_id_from_frame(&data), Some(id));
      assert!(unzstd(&data, b"").is_err());
    }
    // The dictionary is made for the level.
    let mut data = plain.clone();
    with(Some(19)).create().compress(&mut data, true);
    assert_eq!(unzstd(&data, &dictionary).unwrap(), (plain, true));
  }

  #[test]
  fn other_libraries_are_not_found() {
    let other = library("x", "envoy.extensions.compression.x.v3.X", Vec::new());
    assert_eq!(
      Library::new(&other, false).unwrap_err(),
      "Didn't find a registered implementation for type: 'envoy.extensions.compression.x.v3.X'"
    );
    assert_eq!(
      Library::new(&other, true).unwrap_err(),
      "Didn't find a registered implementation for per-route compressor type: \
       'envoy.extensions.compression.x.v3.X'"
    );
    assert_eq!(
      Library::new(&TypedExtensionConfig::default(), false).unwrap_err(),
      "Didn't find a registered implementation for type: ''"
    );
  }
}
