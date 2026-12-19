//! The decompressor libraries of the decompressor filter (`envoy.compression.*.decompressor`):
//! gzip, which zlib-rs inflates, Brotli and Zstandard. Each stops a call on the output it finds
//! too much for the call's input at the step Envoy's does.

use super::super::compressor::library::{invalid, within};
use super::super::FactoryContext;
use crate::metrics::Counter;
use crate::router::per_filter::type_name;
use brotli_decompressor::{
  BrotliDecoderHasMoreOutput,
  BrotliDecoderParameter,
  BrotliDecompressStream,
  BrotliResult,
  BrotliState,
  StandardAlloc,
};
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::compression::{brotli, gzip, zstd};
use envoy_types::pb::google::protobuf::UInt32Value;
use prost::Message;
use std::collections::HashMap;
use std::sync::Arc;
use zlib_rs::{Inflate, InflateError, InflateFlush, Status};
use zstd_safe::zstd_sys::{ZSTD_ErrorCode, ZSTD_getErrorCode};
use zstd_safe::{DCtx, DDict, InBuffer, OutBuffer};

const GZIP: &str = "envoy.extensions.compression.gzip.decompressor.v3.Gzip";
const BROTLI: &str = "envoy.extensions.compression.brotli.decompressor.v3.Brotli";
const ZSTD: &str = "envoy.extensions.compression.zstd.decompressor.v3.Zstd";

/// One stream's decompressor, `Envoy::Compression::Decompressor::Decompressor`.
pub trait Decompressor {
  /// What `input` decompresses to, up to an error or to the output that is too much for it.
  fn decompress(&mut self, input: &[u8]) -> Vec<u8>;
}

/// A configured decompressor library, which makes the decompressors of the streams.
#[derive(Debug, Clone)]
pub struct Library {
  kind: Kind,
  /// How much room the decompressor makes for its output at a time.
  chunk: usize,
}

#[derive(Debug, Clone)]
enum Kind {
  Gzip {
    /// The window's bits, with 16 more that ask for a gzip header and trailer.
    window_bits: u8,
    max_inflate_ratio: u64,
    stats: GzipStats,
  },
  Brotli {
    disable_ring_buffer_reallocation: bool,
    stats: BrotliStats,
  },
  Zstd {
    max_inflate_ratio: u64,
    max_block_size: u64,
    /// The dictionaries by their IDs, if the configuration has any.
    dictionaries: Option<Arc<Dictionaries>>,
    stats: ZstdStats,
  },
}

#[derive(Debug, Clone, Copy)]
struct GzipStats {
  stream_error: Counter,
  data_error: Counter,
  mem_error: Counter,
  buf_error: Counter,
}

#[derive(Debug, Clone, Copy)]
struct BrotliStats {
  error: Counter,
  output_overflow: Counter,
  redundant_input: Counter,
}

#[derive(Debug, Clone, Copy)]
struct ZstdStats {
  generic_error: Counter,
  dictionary_error: Counter,
  checksum_wrong_error: Counter,
  memory_error: Counter,
}

/// Zstandard dictionaries that are ready for decompressing with, which the streams share.
struct Dictionaries(HashMap<u32, DDict<'static>>);

impl std::fmt::Debug for Dictionaries {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let mut ids: Vec<_> = self.0.keys().collect();
    ids.sort();
    write!(f, "Dictionaries({ids:?})")
  }
}

fn number(v: &Option<UInt32Value>) -> Option<u32> {
  v.as_ref().map(|v| v.value)
}

fn chunk_size(message: &str, value: Option<u32>) -> Result<usize, String> {
  within((message, "ChunkSize"), value, 4096, (4096, 65536)).map(|v| v as usize)
}

impl Library {
  /// The library a `decompressor_library` configures, whose stats are under `stats_prefix`.
  pub fn new(
    library: &TypedExtensionConfig,
    ctx: &FactoryContext,
    stats_prefix: &str,
  ) -> Result<Self, String> {
    let (type_url, value) = match &library.typed_config {
      Some(any) => (any.type_url.as_str(), &any.value[..]),
      None => ("", &[][..]),
    };
    let counter = |name: &str| ctx.counter(&format!("{stats_prefix}{name}"));
    match type_name(type_url) {
      GZIP => Self::gzip(
        &gzip::decompressor::v3::Gzip::decode(value).map_err(|e| e.to_string())?,
        GzipStats {
          stream_error: counter("zlib_stream_error"),
          data_error: counter("zlib_data_error"),
          mem_error: counter("zlib_mem_error"),
          buf_error: counter("zlib_buf_error"),
        },
      ),
      BROTLI => Self::brotli(
        &brotli::decompressor::v3::Brotli::decode(value).map_err(|e| e.to_string())?,
        BrotliStats {
          error: counter("brotli_error"),
          output_overflow: counter("brotli_output_overflow"),
          redundant_input: counter("brotli_redundant_input"),
        },
      ),
      ZSTD => Self::zstd(
        &zstd::decompressor::v3::Zstd::decode(value).map_err(|e| e.to_string())?,
        ZstdStats {
          generic_error: counter("zstd_generic_error"),
          dictionary_error: counter("zstd_dictionary_error"),
          checksum_wrong_error: counter("zstd_checksum_wrong_error"),
          memory_error: counter("zstd_memory_error"),
        },
      ),
      name => Err(format!(
        "Didn't find a registered implementation for type: '{name}'"
      )),
    }
  }

  fn gzip(c: &gzip::decompressor::v3::Gzip, stats: GzipStats) -> Result<Self, String> {
    const M: &str = "Gzip";
    let window_bits = within((M, "WindowBits"), number(&c.window_bits), 15, (9, 15))?;
    let chunk = chunk_size(M, number(&c.chunk_size))?;
    let ratio = within(
      (M, "MaxInflateRatio"),
      number(&c.max_inflate_ratio),
      100,
      (1, 1032),
    )?;
    Ok(Self {
      kind: Kind::Gzip {
        window_bits: window_bits as u8 | 16,
        max_inflate_ratio: u64::from(ratio),
        stats,
      },
      chunk,
    })
  }

  fn brotli(c: &brotli::decompressor::v3::Brotli, stats: BrotliStats) -> Result<Self, String> {
    Ok(Self {
      kind: Kind::Brotli {
        disable_ring_buffer_reallocation: c.disable_ring_buffer_reallocation,
        stats,
      },
      chunk: chunk_size("Brotli", number(&c.chunk_size))?,
    })
  }

  /// `ZstdDecompressorFactory`.
  fn zstd(c: &zstd::decompressor::v3::Zstd, stats: ZstdStats) -> Result<Self, String> {
    const M: &str = "Zstd";
    let chunk = match number(&c.chunk_size) {
      None => DCtx::out_size(),
      value => chunk_size(M, value)?,
    };
    let ratio = match number(&c.max_inflate_ratio) {
      Some(0) => {
        let reason = "value must be greater than or equal to 1";
        return Err(invalid(M, "MaxInflateRatio", reason));
      },
      ratio => ratio.unwrap_or(100),
    };
    let max_block_size = within(
      (M, "MaxBlockSize"),
      number(&c.max_block_size),
      0,
      (0, 131_072),
    )?;
    let mut dictionaries = HashMap::new();
    for source in &c.dictionaries {
      let bytes = crate::data_source::read(source, false, 0)?;
      // Without an ID it is not a dictionary that Zstandard made.
      let dictionary = DDict::try_create(&bytes).filter(|d| d.get_dict_id().is_some());
      let Some(dictionary) = dictionary else {
        return Err("Illegal Zstd dictionary".to_string());
      };
      let id = dictionary.get_dict_id().map_or(0, |id| id.get());
      // The first of the dictionaries with an ID is the one used.
      dictionaries.entry(id).or_insert(dictionary);
    }
    Ok(Self {
      kind: Kind::Zstd {
        max_inflate_ratio: u64::from(ratio),
        max_block_size: u64::from(max_block_size),
        dictionaries: (!c.dictionaries.is_empty()).then(|| Arc::new(Dictionaries(dictionaries))),
        stats,
      },
      chunk,
    })
  }

  /// `DecompressorFactory::contentEncoding`.
  pub fn content_encoding(&self) -> &'static str {
    match self.kind {
      Kind::Gzip { .. } => "gzip",
      Kind::Brotli { .. } => "br",
      Kind::Zstd { .. } => "zstd",
    }
  }

  /// `DecompressorFactory::statsPrefix`.
  pub fn stats_prefix(type_url: &str) -> &'static str {
    match type_name(type_url) {
      BROTLI => "brotli.",
      ZSTD => "zstd.",
      _ => "gzip.",
    }
  }

  /// `DecompressorFactory::createDecompressor`.
  pub fn create(&self) -> Box<dyn Decompressor> {
    match &self.kind {
      Kind::Gzip {
        window_bits,
        max_inflate_ratio,
        stats,
      } => Box::new(Gzip {
        inflate: Inflate::new(true, *window_bits),
        chunk: vec![0; self.chunk],
        filled: 0,
        max_inflate_ratio: *max_inflate_ratio,
        stats: *stats,
      }),
      Kind::Brotli {
        disable_ring_buffer_reallocation,
        stats,
      } => {
        let mut state = BrotliState::new(
          StandardAlloc::default(),
          StandardAlloc::default(),
          StandardAlloc::default(),
        );
        // Brotli's own decoder takes no streams of large windows unless asked to.
        state.set_parameter(BrotliDecoderParameter::BROTLI_DECODER_PARAM_LARGE_WINDOW, 0);
        state.set_parameter(
          BrotliDecoderParameter::BROTLI_DECODER_PARAM_DISABLE_RING_BUFFER_REALLOCATION,
          u32::from(*disable_ring_buffer_reallocation),
        );
        Box::new(Brotli {
          state,
          chunk: vec![0; self.chunk],
          stats: *stats,
        })
      },
      Kind::Zstd {
        max_inflate_ratio,
        max_block_size,
        dictionaries,
        stats,
      } => Box::new(Zstd {
        dctx: DCtx::create(),
        dictionaries: dictionaries.clone(),
        dictionary_set: false,
        chunk: vec![0; self.chunk],
        filled: 0,
        max_inflate_ratio: *max_inflate_ratio,
        max_block_size: *max_block_size,
        stats: *stats,
      }),
    }
  }
}

/// `ZlibDecompressorImpl`.
struct Gzip {
  inflate: Inflate,
  chunk: Vec<u8>,
  /// How much of `chunk` holds output, which a call that stops for too much output leaves there
  /// for the next.
  filled: usize,
  max_inflate_ratio: u64,
  stats: GzipStats,
}

impl Decompressor for Gzip {
  fn decompress(&mut self, input: &[u8]) -> Vec<u8> {
    let limit = self.max_inflate_ratio * input.len() as u64;
    let mut output = Vec::new();
    let mut rest = input;
    // `inflateNext`, until it says to stop, for input that there is.
    while !input.is_empty() {
      let (read, written) = (self.inflate.total_in(), self.inflate.total_out());
      let result =
        self
          .inflate
          .decompress(rest, &mut self.chunk[self.filled ..], InflateFlush::NoFlush);
      rest = &rest[(self.inflate.total_in() - read) as usize ..];
      self.filled += (self.inflate.total_out() - written) as usize;
      let more = match result {
        Ok(Status::Ok) => true,
        // The end of the stream, after which nothing more is read, or more input is needed.
        Ok(Status::StreamEnd) => false,
        Ok(Status::BufError) if rest.is_empty() => false,
        Ok(Status::BufError) => {
          self.stats.buf_error.inc();
          false
        },
        Err(InflateError::StreamError) => {
          self.stats.stream_error.inc();
          false
        },
        Err(InflateError::DataError) => {
          self.stats.data_error.inc();
          false
        },
        Err(InflateError::MemError) => {
          self.stats.mem_error.inc();
          false
        },
        // A gzip stream does not ask for a dictionary.
        Err(InflateError::NeedDict { .. }) => false,
      };
      if !more {
        break;
      }
      if self.filled == self.chunk.len() {
        output.extend_from_slice(&self.chunk);
        self.filled = 0;
      }
      if output.len() as u64 > limit {
        self.stats.data_error.inc();
        return output;
      }
    }
    output.extend_from_slice(&self.chunk[.. self.filled]);
    self.filled = 0;
    output
  }
}

/// `BrotliDecompressorImpl`.
struct Brotli {
  state: BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>,
  chunk: Vec<u8>,
  stats: BrotliStats,
}

/// `Common::BrotliContext`: where a call is in its input and in the chunk of output.
struct BrotliContext {
  avail_in: usize,
  next_in: usize,
  avail_out: usize,
  next_out: usize,
  max_output: usize,
}

impl Brotli {
  /// `BrotliDecompressorImpl::process`: whether to go on.
  fn process(&mut self, ctx: &mut BrotliContext, input: &[u8], output: &mut Vec<u8>) -> bool {
    let mut total_out = 0;
    let result = BrotliDecompressStream(
      &mut ctx.avail_in,
      &mut ctx.next_in,
      input,
      &mut ctx.avail_out,
      &mut ctx.next_out,
      &mut self.chunk,
      &mut total_out,
      &mut self.state,
    );
    match result {
      BrotliResult::ResultSuccess if ctx.avail_in > 0 => {
        self.stats.error.inc();
        self.stats.redundant_input.inc();
        false
      },
      BrotliResult::ResultFailure => {
        self.stats.error.inc();
        false
      },
      _ if output.len() > ctx.max_output => {
        self.stats.error.inc();
        self.stats.output_overflow.inc();
        false
      },
      _ => {
        if ctx.avail_out == 0 {
          output.extend_from_slice(&self.chunk);
          ctx.avail_out = self.chunk.len();
          ctx.next_out = 0;
        }
        true
      },
    }
  }
}

impl Decompressor for Brotli {
  fn decompress(&mut self, input: &[u8]) -> Vec<u8> {
    let mut ctx = BrotliContext {
      avail_in: input.len(),
      next_in: 0,
      avail_out: self.chunk.len(),
      next_out: 0,
      // A 32-bit number in Envoy.
      max_output: (100 * input.len() as u64) as u32 as usize,
    };
    let mut output = Vec::new();
    let mut done = false;
    while ctx.avail_in > 0 {
      if !self.process(&mut ctx, input, &mut output) {
        done = true;
        break;
      }
    }
    while !done {
      done =
        !self.process(&mut ctx, input, &mut output) || !BrotliDecoderHasMoreOutput(&self.state);
    }
    // `finalizeOutput`.
    let n = self.chunk.len() - ctx.avail_out;
    output.extend_from_slice(&self.chunk[.. n]);
    output
  }
}

/// `ZstdDecompressorImpl`.
struct Zstd {
  /// Declared before the dictionaries, so that it is dropped before the one it refers to.
  dctx: DCtx<'static>,
  dictionaries: Option<Arc<Dictionaries>>,
  /// Whether the first frame's dictionary was looked up.
  dictionary_set: bool,
  chunk: Vec<u8>,
  /// How much of `chunk` holds output, which a failed step leaves there for the next.
  filled: usize,
  max_inflate_ratio: u64,
  max_block_size: u64,
  stats: ZstdStats,
}

impl Zstd {
  /// `isError`: whether `result` is an error, which is counted.
  fn is_error(&self, result: Result<usize, usize>) -> bool {
    let Err(code) = result else {
      return false;
    };
    // SAFETY: Zstandard tells the code of any result.
    match unsafe { ZSTD_getErrorCode(code) } {
      ZSTD_ErrorCode::ZSTD_error_no_error => return false,
      ZSTD_ErrorCode::ZSTD_error_memory_allocation => self.stats.memory_error.inc(),
      ZSTD_ErrorCode::ZSTD_error_dictionary_corrupted
      | ZSTD_ErrorCode::ZSTD_error_dictionary_wrong => self.stats.dictionary_error.inc(),
      ZSTD_ErrorCode::ZSTD_error_checksum_wrong => self.stats.checksum_wrong_error.inc(),
      _ => self.stats.generic_error.inc(),
    }
    true
  }
}

impl Decompressor for Zstd {
  fn decompress(&mut self, input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    if input.is_empty() {
      return output;
    }
    let size = input.len() as u64;
    let limit = match self.max_inflate_ratio > (u64::MAX - self.max_block_size) / size {
      true => u64::MAX,
      false => size * self.max_inflate_ratio + self.max_block_size,
    };
    if let Some(dictionaries) = self.dictionaries.as_ref().filter(|_| !self.dictionary_set) {
      self.dictionary_set = true;
      if let Some(id) = zstd_safe::get_dict_id_from_frame(input) {
        let Some(dictionary) = dictionaries.0.get(&id.get()) else {
          self.stats.dictionary_error.inc();
          return output;
        };
        // SAFETY: the dictionary is in `self.dictionaries`, which `self.dctx` is dropped before.
        let dictionary: &'static DDict<'static> = unsafe { &*std::ptr::from_ref(dictionary) };
        let result = self.dctx.ref_ddict(dictionary);
        if self.is_error(result) {
          return output;
        }
      }
    }
    let mut input = InBuffer::around(input);
    while input.pos() < input.src.len() {
      let mut out = OutBuffer::around_pos(&mut self.chunk[..], self.filled);
      let result = self.dctx.decompress_stream(&mut out, &mut input);
      self.filled = out.pos();
      if self.is_error(result) {
        return output;
      }
      // `getOutput`.
      output.extend_from_slice(&self.chunk[.. self.filled]);
      self.filled = 0;
      if output.len() as u64 > limit {
        self.stats.generic_error.inc();
        return output;
      }
    }
    output
  }
}
