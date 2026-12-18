//! The compressor libraries of the compressor filter (`envoy.compression.*.compressor`): gzip,
//! which zlib-rs deflates, and Brotli.

use crate::router::per_filter::type_name;
use brotli::enc::backward_references::BrotliEncoderMode;
use brotli::enc::BrotliEncoderParams;
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::compression::brotli::compressor::v3::Brotli as BrotliProto;
use envoy_types::pb::envoy::extensions::compression::gzip::compressor::v3::Gzip as GzipProto;
use prost::Message;
use std::io::Write;
use zlib_rs::{Deflate, DeflateConfig, DeflateFlush, Method, Status, Strategy};

const GZIP: &str = "envoy.extensions.compression.gzip.compressor.v3.Gzip";
const BROTLI: &str = "envoy.extensions.compression.brotli.compressor.v3.Brotli";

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
    quality: i32,
    window_bits: i32,
    input_block_bits: i32,
    mode: BrotliEncoderMode,
    disable_literal_context_modeling: bool,
  },
}

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

/// The value of a wrapped number that must be within `min ..= max`, or `default` without one.
fn within(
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
      2 => BrotliEncoderMode::BROTLI_MODE_TEXT,
      3 => BrotliEncoderMode::BROTLI_MODE_FONT,
      _ => BrotliEncoderMode::BROTLI_MODE_GENERIC,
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
        quality: quality as i32,
        window_bits: window_bits as i32,
        input_block_bits: input_block_bits as i32,
        mode,
        disable_literal_context_modeling: c.disable_literal_context_modeling,
      },
      chunk,
    })
  }

  /// `CompressorFactory::contentEncoding`.
  pub fn content_encoding(&self) -> &'static str {
    match self.kind {
      Kind::Gzip(_) => "gzip",
      Kind::Brotli { .. } => "br",
    }
  }

  /// `CompressorFactory::statsPrefix`.
  pub fn stats_prefix(&self) -> &'static str {
    match self.kind {
      Kind::Gzip(_) => "gzip.",
      Kind::Brotli { .. } => "brotli.",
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
        let params = BrotliEncoderParams {
          quality: *quality,
          lgwin: *window_bits,
          lgblock: *input_block_bits,
          mode: *mode,
          disable_literal_context_modeling: i32::from(*disable_literal_context_modeling),
          ..BrotliEncoderParams::default()
        };
        let writer = brotli::CompressorWriter::with_params(Vec::new(), self.chunk, &params);
        Box::new(Brotli(Some(writer)))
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

/// `BrotliCompressorImpl`. The writer is gone once the stream is finished.
struct Brotli(Option<brotli::CompressorWriter<Vec<u8>>>);

impl Compressor for Brotli {
  fn compress(&mut self, data: &mut Vec<u8>, finish: bool) {
    let Some(writer) = &mut self.0 else {
      data.clear();
      return;
    };
    // Writing to a vector does not fail.
    let _ = writer.write_all(data);
    data.clear();
    if finish {
      if let Some(writer) = self.0.take() {
        *data = writer.into_inner();
      }
    } else {
      let _ = writer.flush();
      std::mem::swap(data, writer.get_mut());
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
