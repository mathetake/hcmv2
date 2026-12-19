//! Brotli's C library, which Envoy's Brotli compressor and decompressor are built on: an encoder
//! and a decoder, each destroyed with its owner.

use brotlic_sys::*;
use std::ptr::NonNull;

/// `BrotliEncoderOperation`.
#[derive(Clone, Copy)]
pub enum Operation {
  Process,
  Flush,
  Finish,
}

/// A `BrotliEncoderState`.
pub struct Encoder(NonNull<BrotliEncoderState>);

// SAFETY: Brotli keeps an encoder's state in its instance alone, which `&mut self` gives one
// thread at a time.
unsafe impl Send for Encoder {}

impl Default for Encoder {
  fn default() -> Self {
    Self::new()
  }
}

impl Encoder {
  pub fn new() -> Self {
    // SAFETY: with neither allocator function, Brotli allocates with malloc.
    let state = unsafe { BrotliEncoderCreateInstance(None, None, std::ptr::null_mut()) };
    Self(NonNull::new(state).expect("Brotli allocates an encoder"))
  }

  /// `BrotliEncoderSetParameter`: whether Brotli takes the value.
  pub fn set(&mut self, parameter: BrotliEncoderParameter, value: u32) -> bool {
    // SAFETY: the instance is live.
    unsafe { BrotliEncoderSetParameter(self.0.as_ptr(), parameter, value) != 0 }
  }

  /// `BrotliEncoderCompressStream` from `input[*next_in ..]` to `output[*next_out ..]`, which it
  /// moves past what it reads and writes: whether it succeeded.
  pub fn compress_stream(
    &mut self,
    operation: Operation,
    input: &[u8],
    next_in: &mut usize,
    output: &mut [u8],
    next_out: &mut usize,
  ) -> bool {
    let operation = match operation {
      Operation::Process => BrotliEncoderOperation_BROTLI_OPERATION_PROCESS,
      Operation::Flush => BrotliEncoderOperation_BROTLI_OPERATION_FLUSH,
      Operation::Finish => BrotliEncoderOperation_BROTLI_OPERATION_FINISH,
    };
    let input = &input[*next_in ..];
    let output = &mut output[*next_out ..];
    let (mut available_in, mut in_ptr) = (input.len(), input.as_ptr());
    let (mut available_out, mut out_ptr) = (output.len(), output.as_mut_ptr());
    // SAFETY: the pointers and lengths are of the two slices, which Brotli reads and writes
    // within.
    let ok = unsafe {
      BrotliEncoderCompressStream(
        self.0.as_ptr(),
        operation,
        &mut available_in,
        &mut in_ptr,
        &mut available_out,
        &mut out_ptr,
        std::ptr::null_mut(),
      )
    };
    *next_in += input.len() - available_in;
    *next_out += output.len() - available_out;
    ok != 0
  }

  /// `BrotliEncoderHasMoreOutput`.
  pub fn has_more_output(&self) -> bool {
    // SAFETY: the instance is live.
    unsafe { BrotliEncoderHasMoreOutput(self.0.as_ptr()) != 0 }
  }
}

impl Drop for Encoder {
  fn drop(&mut self) {
    // SAFETY: the instance is live, and nothing uses it after this.
    unsafe { BrotliEncoderDestroyInstance(self.0.as_ptr()) }
  }
}

/// `BrotliDecoderResult`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecoderResult {
  Error,
  Success,
  NeedsMoreInput,
  NeedsMoreOutput,
}

/// A `BrotliDecoderState`.
pub struct Decoder(NonNull<BrotliDecoderState>);

// SAFETY: as for `Encoder`.
unsafe impl Send for Decoder {}

impl Default for Decoder {
  fn default() -> Self {
    Self::new()
  }
}

impl Decoder {
  pub fn new() -> Self {
    // SAFETY: with neither allocator function, Brotli allocates with malloc.
    let state = unsafe { BrotliDecoderCreateInstance(None, None, std::ptr::null_mut()) };
    Self(NonNull::new(state).expect("Brotli allocates a decoder"))
  }

  /// `BrotliDecoderSetParameter` of `BROTLI_DECODER_PARAM_DISABLE_RING_BUFFER_REALLOCATION`.
  pub fn disable_ring_buffer_reallocation(&mut self, disable: bool) {
    // SAFETY: the instance is live. Brotli takes either value of the flag.
    unsafe {
      BrotliDecoderSetParameter(
        self.0.as_ptr(),
        BrotliDecoderParameter_BROTLI_DECODER_PARAM_DISABLE_RING_BUFFER_REALLOCATION,
        u32::from(disable),
      );
    }
  }

  /// `BrotliDecoderDecompressStream` from `input[*next_in ..]` to `output[*next_out ..]`, which
  /// it moves past what it reads and writes.
  pub fn decompress_stream(
    &mut self,
    input: &[u8],
    next_in: &mut usize,
    output: &mut [u8],
    next_out: &mut usize,
  ) -> DecoderResult {
    let input = &input[*next_in ..];
    let output = &mut output[*next_out ..];
    let (mut available_in, mut in_ptr) = (input.len(), input.as_ptr());
    let (mut available_out, mut out_ptr) = (output.len(), output.as_mut_ptr());
    // SAFETY: as in `Encoder::compress_stream`.
    let result = unsafe {
      BrotliDecoderDecompressStream(
        self.0.as_ptr(),
        &mut available_in,
        &mut in_ptr,
        &mut available_out,
        &mut out_ptr,
        std::ptr::null_mut(),
      )
    };
    *next_in += input.len() - available_in;
    *next_out += output.len() - available_out;
    [
      (
        BrotliDecoderResult_BROTLI_DECODER_RESULT_SUCCESS,
        DecoderResult::Success,
      ),
      (
        BrotliDecoderResult_BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT,
        DecoderResult::NeedsMoreInput,
      ),
      (
        BrotliDecoderResult_BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT,
        DecoderResult::NeedsMoreOutput,
      ),
    ]
    .into_iter()
    .find_map(|(value, r)| (value == result).then_some(r))
    .unwrap_or(DecoderResult::Error)
  }

  /// `BrotliDecoderHasMoreOutput`.
  pub fn has_more_output(&self) -> bool {
    // SAFETY: the instance is live.
    unsafe { BrotliDecoderHasMoreOutput(self.0.as_ptr()) != 0 }
  }
}

impl Drop for Decoder {
  fn drop(&mut self) {
    // SAFETY: the instance is live, and nothing uses it after this.
    unsafe { BrotliDecoderDestroyInstance(self.0.as_ptr()) }
  }
}
