//! HTTP/1 message body framing shared by the request and response decoders.

use super::CodecError;
use crate::body::Body;
use crate::headers::HeaderMap;
use smallvec::SmallVec;
use std::io::Write;
use std::ops::Range;

/// How many trailers are read without a list of their own.
const STACK_TRAILERS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
  /// The message has no body.
  None,
  Length(u64),
  Chunked,
  /// The body ends when the peer closes the connection (responses only).
  UntilClose,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BodyEvent {
  /// Body bytes decoded by one `decode` call, mirroring Envoy's one `decodeData` per dispatch.
  /// Like Envoy's HTTP/1 codec, the end of a body without trailers is its own empty event with
  /// `end_stream` set.
  Data {
    data: Body,
    end_stream: bool,
  },
  Trailers(HeaderMap),
}

#[derive(Debug)]
enum ChunkState {
  /// In the digits of a chunk's size, with the size so far and whether a digit came.
  Size(u64, bool),
  /// In the rest of the line of a chunk's size, with the size and whether its `\r` came.
  SizeEnd(u64, bool),
  Data(u64),
  /// After a chunk's data, with whether its `\r` came, which only strict parsing checks.
  DataEnd(bool),
  Trailers,
}

#[derive(Debug)]
enum State {
  Length(u64),
  Chunked(ChunkState),
  UntilClose,
  /// The bytes after an upgrade, which have no framing and no end.
  Raw,
  Done,
}

/// The details Envoy's HTTP/1 codec gives most malformed messages.
const CODEC_ERROR: &str = "http1.codec_error";
/// The details of a message rejected for a line that goes on the one before it.
pub const OBSOLETE_LINE_FOLDING: &str = "http1.obsolete_line_folding";
/// The details of a message whose head or trailers have a control character in them.
pub const INVALID_CHARACTERS: &str = "http1.invalid_characters";

/// The details of a head or trailers the parser could not read. Envoy's codec checks every byte
/// of them, to the empty line that ends them, before anything else: a control character but a tab
/// and the line breaks, or a DEL, fails them with `http1.invalid_characters`.
pub fn malformed(block: &[u8]) -> &'static str {
  let end = block
    .iter()
    .enumerate()
    .position(|(i, c)| *c == b'\n' && matches!(block[i + 1 ..], [b'\n', ..] | [b'\r', b'\n', ..]))
    .map_or(block.len(), |i| i + 1);
  let invalid = |c: &u8| (*c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r')) || *c == 0x7f;
  if block[.. end].iter().any(invalid) {
    INVALID_CHARACTERS
  } else {
    CODEC_ERROR
  }
}

#[derive(Debug)]
pub struct BodyDecoder {
  state: State,
  keep_trailers: bool,
  /// `envoy.reloadable_features.strict_chunk_parsing`: a chunk's data ends with exactly `\r\n`.
  strict_chunks: bool,
  /// A premature close found after body bytes that were handed over first.
  error: Option<CodecError>,
  /// A raw body passes on the empty read Envoy's codec gets when the peer closes.
  dispatch_on_close: bool,
  /// The last bytes carry the end of the body, as a TCP upstream's do.
  end_with_data: bool,
  /// The most bytes the trailers may take, with the line that ends them: what the head of a
  /// message may take.
  max_trailer_bytes: usize,
  /// The most trailers there may be when they are kept: as many as a head may have headers.
  max_trailers: usize,
  /// `reject_obsolete_line_folding`: trailers whose lines go on in the next fail the message.
  reject_folds: bool,
  /// The trailers had lines that go on in the next (`obs-fold`), which were joined.
  folded: bool,
  /// The lone `\r`s of the trailers' values are taken out, as of a response's.
  lone_crs: bool,
}

impl BodyDecoder {
  /// Returns `None` for `Framing::None`, since there is nothing to decode. Trailers are parsed but
  /// dropped unless `keep_trailers`, as Envoy does without `enable_trailers`.
  pub fn new(framing: Framing, keep_trailers: bool) -> Option<Self> {
    let state = match framing {
      Framing::None | Framing::Length(0) => return None,
      Framing::Length(n) => State::Length(n),
      Framing::Chunked => State::Chunked(ChunkState::Size(0, false)),
      Framing::UntilClose => State::UntilClose,
    };
    Some(Self {
      state,
      keep_trailers,
      strict_chunks: framing == Framing::Chunked
        && crate::runtime_feature!("envoy.reloadable_features.strict_chunk_parsing"),
      error: None,
      dispatch_on_close: false,
      end_with_data: false,
      max_trailer_bytes: usize::MAX,
      max_trailers: usize::MAX,
      reject_folds: false,
      folded: false,
      lone_crs: false,
    })
  }

  /// The trailers may take `bytes` at most and, when they are kept, be `count` at most, as
  /// Envoy's codec bounds them by what it allows a head.
  pub fn bounded(mut self, bytes: usize, count: usize) -> Self {
    self.max_trailer_bytes = bytes;
    self.max_trailers = count;
    self
  }

  /// Trailers whose lines go on in the next (`obs-fold`) fail the message with
  /// `http1.obsolete_line_folding`, rather than being joined.
  pub fn rejecting_folds(mut self, reject: bool) -> Self {
    self.reject_folds = reject;
    self
  }

  /// The lone `\r`s of the trailers' values are taken out once all of them are in, as Envoy's
  /// codec takes them out of a response's, rather than failing the message.
  pub fn taking_lone_crs(mut self) -> Self {
    self.lone_crs = true;
    self
  }

  /// Whether the trailers had lines that go on in the next. Asking forgets it.
  pub fn take_folded(&mut self) -> bool {
    std::mem::take(&mut self.folded)
  }

  /// A TCP upstream's bytes, which end with the connection, as `TcpUpstream::onUpstreamData` hands
  /// them over: the last ones with the end of stream.
  pub fn tcp() -> Self {
    Self {
      end_with_data: true,
      max_trailer_bytes: usize::MAX,
      max_trailers: usize::MAX,
      ..Self::new(Framing::UntilClose, false).unwrap()
    }
  }

  /// The rest of an upgraded connection: every byte is body, and a close is premature.
  pub fn raw() -> Self {
    Self {
      state: State::Raw,
      keep_trailers: false,
      strict_chunks: false,
      error: None,
      dispatch_on_close: true,
      end_with_data: false,
      max_trailer_bytes: usize::MAX,
      max_trailers: usize::MAX,
      reject_folds: false,
      folded: false,
      lone_crs: false,
    }
  }

  /// A raw body on a connection that Envoy half-closes, as it does a `CONNECT`'s upstream: the
  /// peer's close reaches the codec as no read at all.
  pub fn raw_half_closed() -> Self {
    Self {
      dispatch_on_close: false,
      ..Self::raw()
    }
  }

  pub fn is_done(&self) -> bool {
    matches!(self.state, State::Done)
  }

  /// Takes `len` bytes of a body only its length frames, when more than them are to come: all a
  /// decode of them would do, which then has nothing else to say of them.
  pub fn take_within(&mut self, len: usize) -> bool {
    match &mut self.state {
      State::Length(remaining) if self.error.is_none() && *remaining > len as u64 => {
        *remaining -= len as u64;
        true
      },
      _ => false,
    }
  }

  /// Decodes as much of `buf` as possible, removing consumed bytes. `eof` reports that the peer
  /// closed its side, which ends an `UntilClose` body and truncates any other. As in Envoy's codec,
  /// a malformed body drops the bytes decoded with it, and a premature close returns them first and
  /// the error from the next call.
  pub fn decode(&mut self, buf: &mut Vec<u8>, eof: bool) -> Result<BodyEvents, CodecError> {
    if let Some(e) = self.error.take() {
      return Err(e);
    }
    let scan = self.scan(buf, eof)?;
    let data = match scan.ranges.as_slice() {
      [(0, n)] if *n == buf.len() && scan.consumed == buf.len() => Body::Owned(std::mem::take(buf)),
      ranges => joined(buf, ranges),
    };
    buf.drain(.. scan.consumed.min(buf.len()));
    self.events(data, scan.trailers, eof)
  }

  /// [`BodyDecoder::decode`] of bytes the codec does not keep, of which it returns how many it
  /// consumed: a body that is one piece of them shares what Envoy lent, or `kept`, which they are
  /// a part of.
  pub fn decode_lent(
    &mut self,
    input: &[u8],
    kept: Option<&bytes::Bytes>,
    eof: bool,
  ) -> Result<(BodyEvents, usize), CodecError> {
    if let Some(e) = self.error.take() {
      return Err(e);
    }
    let scan = self.scan(input, eof)?;
    let data = match (scan.ranges.as_slice(), kept) {
      ([(a, b)], Some(kept)) => Body::Shared(kept.slice_ref(&input[*a .. *b])),
      ([(a, b)], None) => Body::lent(&input[*a .. *b]),
      (ranges, kept) => pieces(input, ranges, kept),
    };
    Ok((self.events(data, scan.trailers, eof)?, scan.consumed))
  }

  /// Finds the body bytes in `input`, and how much of it they and their framing take.
  fn scan(&mut self, input: &[u8], eof: bool) -> Result<Scan, CodecError> {
    let mut ranges = SmallVec::new();
    let mut consumed = 0;
    let mut trailers = None;
    loop {
      let rest = &input[consumed ..];
      match &mut self.state {
        State::Done => break,
        State::Length(remaining) => {
          let n = (*remaining).min(rest.len() as u64) as usize;
          push_range(&mut ranges, consumed, n);
          consumed += n;
          *remaining -= n as u64;
          if *remaining == 0 {
            self.state = State::Done;
          }
          break;
        },
        State::UntilClose => {
          push_range(&mut ranges, consumed, rest.len());
          consumed += rest.len();
          if eof {
            self.state = State::Done;
          }
          break;
        },
        State::Raw => {
          push_range(&mut ranges, consumed, rest.len());
          consumed += rest.len();
          break;
        },
        State::Chunked(chunk) => match chunk {
          // As Envoy's parser reads the line of a chunk's size, a byte at a time: the size is
          // hexadecimal digits, one at least, that a space, a tab, `;` or the line's end follows.
          ChunkState::Size(size, any) => {
            let digits = rest
              .iter()
              .position(|b| !b.is_ascii_hexdigit())
              .unwrap_or(rest.len());
            for &b in &rest[.. digits] {
              let digit = (b as char).to_digit(16).unwrap_or_default() as u64;
              *size = size
                .checked_mul(16)
                .map(|size| size + digit)
                .ok_or(CodecError::BadRequest(CODEC_ERROR))?;
            }
            *any |= digits > 0;
            consumed += digits;
            match rest.get(digits) {
              None => break,
              Some(b'\t' | b'\n' | b'\r' | b' ' | b';') if *any => {
                *chunk = ChunkState::SizeEnd(*size, false);
              },
              Some(_) => return Err(CodecError::BadRequest(CODEC_ERROR)),
            }
          },
          // What the rest of the line has is not read, an extension or not, but that the line
          // ends with `\r\n`: a `\r` or a `\n` on its own is refused.
          ChunkState::SizeEnd(size, saw_cr) => {
            let size = *size;
            let ended = if *saw_cr {
              match rest.first() {
                None => break,
                Some(b'\n') => {
                  consumed += 1;
                  *chunk = match size {
                    0 => ChunkState::Trailers,
                    size => ChunkState::Data(size),
                  };
                  true
                },
                Some(_) => false,
              }
            } else {
              match rest.iter().position(|&b| b == b'\r' || b == b'\n') {
                None => {
                  consumed += rest.len();
                  break;
                },
                Some(at) if rest[at] == b'\r' => {
                  consumed += at + 1;
                  *saw_cr = true;
                  true
                },
                Some(_) => false,
              }
            };
            if !ended {
              if size != 0 || ranges.is_empty() {
                return Err(CodecError::BadRequest(CODEC_ERROR));
              }
              // Envoy's codec hands the body over once it read the size of the last chunk: what
              // is wrong after that comes after the body.
              self.error = Some(CodecError::BadRequest(CODEC_ERROR));
              break;
            }
          },
          ChunkState::Data(remaining) => {
            if rest.is_empty() {
              break;
            }
            let n = (*remaining).min(rest.len() as u64) as usize;
            push_range(&mut ranges, consumed, n);
            consumed += n;
            *remaining -= n as u64;
            if *remaining == 0 {
              *chunk = ChunkState::DataEnd(false);
            }
          },
          ChunkState::DataEnd(saw_cr) if self.strict_chunks => match rest.first() {
            None => break,
            Some(b'\r') if !*saw_cr => {
              consumed += 1;
              *saw_cr = true;
            },
            Some(b'\n') if *saw_cr => {
              consumed += 1;
              *chunk = ChunkState::Size(0, false);
            },
            Some(_) => return Err(CodecError::BadRequest(CODEC_ERROR)),
          },
          // Otherwise Envoy skips anything before the line feed that ends a chunk.
          ChunkState::DataEnd(_) => match rest.iter().position(|&b| b == b'\n') {
            Some(i) => {
              consumed += i + 1;
              *chunk = ChunkState::Size(0, false);
            },
            None => {
              consumed += rest.len();
              break;
            },
          },
          ChunkState::Trailers => {
            // `READING_LAST_CHUNK_TERM`: after the line of the last chunk, Balsa takes the `\r`s
            // and `\n`s that could still end the body, as `\n\r\n` or `\n\n` with the line's
            // `\n`, and the trailers begin at the first other byte. A request's trailers keep
            // theirs, as their lone `\r`s fail it.
            let rest = if self.lone_crs {
              let mut term = u32::from(b'\n');
              let mut ended = None;
              let crlf = rest
                .iter()
                .position(|&b| !matches!(b, b'\r' | b'\n'))
                .unwrap_or(rest.len());
              for (i, &b) in rest[.. crlf].iter().enumerate() {
                term = (term << 8 | u32::from(b)) & 0xff_ffff;
                if term == 0x0a_0d_0a || term & 0xffff == 0x0a_0a {
                  ended = Some(i + 1);
                  break;
                }
              }
              match ended {
                Some(n) => {
                  consumed += n;
                  self.state = State::Done;
                  continue;
                },
                None if crlf == rest.len() => break,
                None => {
                  consumed += crlf;
                  &rest[crlf ..]
                },
              }
            } else {
              rest
            };
            // Lines that go on in the next are joined, as Envoy's codec joins them.
            let folds = folds(rest, 0);
            let joined;
            let block = if folds.is_empty() {
              rest
            } else {
              self.folded = true;
              joined = without(rest, &folds);
              &joined[..]
            };
            let mut removed: usize = folds.iter().map(|f| f.len()).sum();
            let crs = if self.lone_crs {
              lone_crs(block, 0)
            } else {
              Some(SmallVec::new())
            };
            let stripped;
            let block = match &crs {
              Some(crs) if !crs.is_empty() => {
                removed += crs.len();
                stripped = without(block, crs);
                &stripped[..]
              },
              _ => block,
            };
            let mut stack = [httparse::EMPTY_HEADER; STACK_TRAILERS];
            let mut heap;
            let mut parsed = if crs.is_none() {
              // Balsa reads none of the trailers before the line that ends them.
              Ok(httparse::Status::Partial)
            } else {
              httparse::parse_headers(block, &mut stack)
            };
            if parsed == Err(httparse::Error::TooManyHeaders) {
              let lines = block.iter().filter(|&&b| b == b'\n').count();
              heap = vec![httparse::EMPTY_HEADER; lines];
              parsed = httparse::parse_headers(block, &mut heap);
            }
            // As Envoy's parser, which reads the trailers to their end before it reads each: they
            // are too many bytes before they are too many, and those that are not kept are not
            // counted.
            let too_large = CodecError::HeadersTooLarge("http1.headers_too_large");
            let error = match parsed {
              Ok(httparse::Status::Complete((n, _))) if n + removed > self.max_trailer_bytes => {
                too_large
              },
              Ok(httparse::Status::Complete(_)) if removed > 0 && self.reject_folds => {
                CodecError::BadRequest(OBSOLETE_LINE_FOLDING)
              },
              Ok(httparse::Status::Complete((_, parsed)))
                if self.keep_trailers && parsed.len() > self.max_trailers =>
              {
                CodecError::HeadersTooLarge("http1.too_many_headers")
              },
              Ok(httparse::Status::Complete((n, parsed))) => {
                consumed += n + removed;
                if self.keep_trailers && !parsed.is_empty() {
                  let mut map = HeaderMap::new();
                  for h in parsed {
                    map.add(h.name.as_bytes(), h.value);
                  }
                  trailers = Some(map);
                }
                self.state = State::Done;
                continue;
              },
              Ok(httparse::Status::Partial) if rest.len() > self.max_trailer_bytes => too_large,
              Ok(httparse::Status::Partial) => break,
              Err(_) => CodecError::BadRequest(malformed(block)),
            };
            if ranges.is_empty() {
              return Err(error);
            }
            // As with the line of the last chunk, the body before the trailers comes first.
            self.error = Some(error);
            break;
          },
        },
      }
    }
    Ok(Scan {
      ranges,
      consumed,
      trailers,
    })
  }

  /// The events of one decode, of `data` and `trailers`.
  fn events(
    &mut self,
    data: Body,
    trailers: Option<HeaderMap>,
    eof: bool,
  ) -> Result<BodyEvents, CodecError> {
    if eof && !self.is_done() {
      let mut events = BodyEvents::new();
      if !data.is_empty() {
        events.push(BodyEvent::Data {
          data,
          end_stream: false,
        });
      }
      if matches!(self.state, State::Raw) && self.dispatch_on_close {
        // Envoy's codec client dispatches nothing when the peer closes, which a raw body passes
        // on.
        events.push(BodyEvent::Data {
          data: Body::default(),
          end_stream: false,
        });
      }
      if events.is_empty() {
        return Err(CodecError::PrematureClose);
      }
      self.error = Some(CodecError::PrematureClose);
      return Ok(events);
    }

    let mut events = BodyEvents::new();
    let done = self.is_done();
    match trailers {
      Some(t) => {
        if !data.is_empty() {
          events.push(BodyEvent::Data {
            data,
            end_stream: false,
          });
        }
        events.push(BodyEvent::Trailers(t));
      },
      None if done && self.end_with_data && !data.is_empty() => {
        events.push(BodyEvent::Data {
          data,
          end_stream: true,
        });
      },
      None => {
        if !data.is_empty() {
          events.push(BodyEvent::Data {
            data,
            end_stream: false,
          });
        }
        if done {
          events.push(BodyEvent::Data {
            data: Body::default(),
            end_stream: true,
          });
        }
      },
    }
    Ok(events)
  }
}

/// What one decode found: at most a piece of the body and its end, or the body and trailers.
pub type BodyEvents = SmallVec<[BodyEvent; 2]>;

/// The body bytes one decode found, and how much of its input they and their framing took.
/// The line breaks in a head or trailers before the lines that go on a header's value
/// (`obs-fold`: a line that starts with a space or a tab), from the line that starts at `from` to
/// the empty line that ends them, or as far as they have come.
pub fn folds(block: &[u8], from: usize) -> SmallVec<[Range<usize>; 2]> {
  let mut folds = SmallVec::new();
  let mut line = from;
  // Whether a header's line comes before, which a line that starts with whitespace goes on.
  let mut header = false;
  while let Some(&first) = block.get(line) {
    if header && (first == b' ' || first == b'\t') {
      let lf = line - 1;
      let start = if lf > 0 && block[lf - 1] == b'\r' {
        lf - 1
      } else {
        lf
      };
      folds.push(start .. line);
    } else if first == b'\n' || (first == b'\r' && block.get(line + 1) == Some(&b'\n')) {
      break;
    }
    header = true;
    match block[line ..].iter().position(|c| *c == b'\n') {
      Some(n) => line += n + 1,
      None => break,
    }
  }
  folds
}

/// The lone `\r`s of the values of the header lines of `block` from `from` on: each `\r` after the
/// first `:` of its line that a byte other than `\n` follows. `None` until the blank line that
/// ends the lines is in, as what follows a `\r` that ends what is in is not known yet. Balsa
/// refuses none in a response, and Envoy's codec takes every `\r` and `\n` out of a value.
pub fn lone_crs(block: &[u8], from: usize) -> Option<SmallVec<[Range<usize>; 2]>> {
  let mut crs = SmallVec::new();
  let mut line = from;
  while let Some(n) = block.get(line ..)?.iter().position(|c| *c == b'\n') {
    let text = &block[line .. line + n];
    if text.is_empty() || text == b"\r" {
      return Some(crs);
    }
    if let Some(colon) = text.iter().position(|c| *c == b':') {
      // The last byte is the line's own `\r`, if it is one.
      let value = colon + 1 .. (text.len() - 1).max(colon + 1);
      for (i, c) in text[value.clone()].iter().enumerate() {
        if *c == b'\r' {
          let at = line + value.start + i;
          crs.push(at .. at + 1);
        }
      }
    }
    line += n + 1;
  }
  None
}

/// `block` without the bytes of `ranges`, which are in order and apart.
pub fn without(block: &[u8], ranges: &[Range<usize>]) -> Vec<u8> {
  let mut out = Vec::with_capacity(block.len());
  let mut at = 0;
  for r in ranges {
    out.extend_from_slice(&block[at .. r.start]);
    at = r.end;
  }
  out.extend_from_slice(&block[at ..]);
  out
}

struct Scan {
  ranges: SmallVec<[(usize, usize); 2]>,
  consumed: usize,
  trailers: Option<HeaderMap>,
}

/// Adds `len` bytes at `at` to the body bytes found.
fn push_range(ranges: &mut SmallVec<[(usize, usize); 2]>, at: usize, len: usize) {
  if len > 0 {
    ranges.push((at, at + len));
  }
}

/// The body bytes of several pieces of `input` as one body, as Envoy's codec hands them over in
/// one `decodeData`: each piece shares `kept` or what Envoy lent, and only pieces of neither are
/// copied.
fn pieces(input: &[u8], ranges: &[(usize, usize)], kept: Option<&bytes::Bytes>) -> Body {
  if kept.is_none() && !crate::body::lending() {
    return joined(input, ranges);
  }
  let parts = ranges
    .iter()
    .map(|&(a, b)| {
      let piece = &input[a .. b];
      kept
        .map(|k| k.slice_ref(piece))
        .or_else(|| crate::body::borrow(piece))
        .unwrap_or_else(|| bytes::Bytes::copy_from_slice(piece))
    })
    .collect();
  Body::from_parts(parts)
}

/// The body bytes of several pieces of `input`, joined as Envoy's codec hands them over in one
/// `decodeData`.
fn joined(input: &[u8], ranges: &[(usize, usize)]) -> Body {
  let mut data = Vec::with_capacity(ranges.iter().map(|(a, b)| b - a).sum());
  for &(a, b) in ranges {
    data.extend_from_slice(&input[a .. b]);
  }
  Body::Owned(data)
}

/// Encodes body bytes for the peer according to `framing`.
pub fn encode_data(framing: Framing, data: &[u8], end_stream: bool, out: &mut Vec<u8>) {
  match framing {
    Framing::Chunked => {
      if !data.is_empty() {
        out.reserve(data.len() + 24);
        let _ = write!(out, "{:x}\r\n", data.len());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
      }
      if end_stream {
        out.extend_from_slice(b"0\r\n\r\n");
      }
    },
    Framing::Length(_) | Framing::UntilClose => out.extend_from_slice(data),
    Framing::None => {},
  }
}

/// The framing around a piece of a body that is written as it is: what goes before it into
/// `head`, and after it into `tail`. Returns whether the piece itself goes.
pub fn frame_data(
  framing: Framing,
  len: usize,
  end_stream: bool,
  head: &mut Vec<u8>,
  tail: &mut Vec<u8>,
) -> bool {
  match framing {
    Framing::Chunked => {
      // The framing goes in buffers the worker keeps, which come back once written: the tail has
      // room for the next chunk's size line, which then goes with this chunk's end.
      let kept = |b: &mut Vec<u8>| {
        if b.capacity() == 0 {
          *b = crate::spare::head_buffer();
        }
      };
      if len > 0 {
        kept(head);
        let _ = write!(head, "{len:x}\r\n");
        kept(tail);
        tail.extend_from_slice(b"\r\n");
      }
      if end_stream {
        kept(tail);
        tail.extend_from_slice(b"0\r\n\r\n");
      }
      true
    },
    Framing::Length(_) | Framing::UntilClose => true,
    Framing::None => false,
  }
}

/// [`encode_data`] for data the caller owns, which an empty `out` takes whole where the framing
/// adds nothing to it.
pub fn encode_data_owned(framing: Framing, data: Vec<u8>, end_stream: bool, out: &mut Vec<u8>) {
  if out.is_empty() && matches!(framing, Framing::Length(_) | Framing::UntilClose) {
    *out = data;
  } else {
    encode_data(framing, &data, end_stream, out);
  }
}

/// Encodes trailers, which end the message. They are only representable with chunked framing.
/// Unless `enabled`, they end the body without being sent, as Envoy does without
/// `enable_trailers`. Their keys are written as they are, whatever the format of header keys:
/// Envoy's codec formats no trailer.
pub fn encode_trailers(framing: Framing, trailers: &HeaderMap, enabled: bool, out: &mut Vec<u8>) {
  if !enabled {
    return encode_data(framing, &[], true, out);
  }
  if framing != Framing::Chunked {
    return;
  }
  out.extend_from_slice(b"0\r\n");
  for (k, v) in trailers.iter() {
    write_header(out, k, v, false);
  }
  out.extend_from_slice(b"\r\n");
}

/// Writes a header line, with its key in proper case (`ProperCaseHeaderKeyFormatter`) if asked:
/// the first letter and every letter after a character that is neither a letter nor a digit is
/// upper case.
pub fn write_header(out: &mut Vec<u8>, key: &[u8], value: &[u8], proper_case: bool) {
  if proper_case {
    crate::headers::write_proper_case(key, out);
  } else {
    crate::append::append(out, key);
  }
  out.extend_from_slice(b": ");
  crate::append::append(out, value);
  out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
  use super::*;

  fn data(d: &[u8], end_stream: bool) -> BodyEvent {
    BodyEvent::Data {
      data: d.to_vec().into(),
      end_stream,
    }
  }

  #[test]
  fn chunks_read_at_once_share_what_they_were_read_into() {
    let input = bytes::Bytes::from_static(b"2\r\nab\r\n3\r\ncde\r\n");
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let (events, consumed) = d.decode_lent(&input, Some(&input), false).unwrap();
    assert_eq!(consumed, input.len());
    let [BodyEvent::Data {
      data,
      end_stream: false,
    }] = events.as_slice()
    else {
      panic!("one piece of data");
    };
    let parts: Vec<&[u8]> = data.parts().collect();
    assert_eq!(parts, [&b"ab"[..], &b"cde"[..]]);
    assert!(std::ptr::eq(parts[0].as_ptr(), input[3 ..].as_ptr()));
    assert!(std::ptr::eq(parts[1].as_ptr(), input[10 ..].as_ptr()));
  }

  #[test]
  fn chunks_read_at_once_that_nothing_lends_are_joined() {
    let input = b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n";
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let (events, consumed) = d.decode_lent(input, None, false).unwrap();
    assert_eq!(consumed, input.len());
    let [BodyEvent::Data { data, .. }, ..] = events.as_slice() else {
      panic!("data first");
    };
    assert!(matches!(data, Body::Owned(v) if v == b"abcde"));
  }

  #[test]
  fn a_body_that_fills_the_buffer_is_handed_over_whole() {
    let mut d = BodyDecoder::new(Framing::Length(6), false).unwrap();
    let mut buf = b"abcd".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"abcd", false)]
    );
    assert!(buf.is_empty());
    let mut buf = b"efGET /".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"ef", false), data(b"", true)]
    );
    assert_eq!(buf, b"GET /");
  }

  #[test]
  fn raw_and_until_close_bodies_empty_the_buffer() {
    let mut d = BodyDecoder::new(Framing::UntilClose, false).unwrap();
    let mut buf = b"xyz".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"xyz", false)]
    );
    assert!(buf.is_empty());
    assert_eq!(
      d.decode(&mut buf, true).unwrap().into_vec(),
      vec![data(b"", true)]
    );
  }

  #[test]
  fn owned_data_moves_into_an_empty_output_only_without_framing_bytes() {
    let mut out = Vec::new();
    encode_data_owned(Framing::Length(2), b"ab".to_vec(), false, &mut out);
    assert_eq!(out, b"ab");
    encode_data_owned(Framing::Length(2), b"cd".to_vec(), false, &mut out);
    assert_eq!(out, b"abcd");
    let mut out = Vec::new();
    encode_data_owned(Framing::Chunked, b"ab".to_vec(), true, &mut out);
    assert_eq!(out, b"2\r\nab\r\n0\r\n\r\n");
    let mut out = Vec::new();
    encode_data_owned(Framing::None, b"ab".to_vec(), false, &mut out);
    assert!(out.is_empty());
  }

  #[test]
  fn none_and_zero_length_have_no_decoder() {
    assert!(BodyDecoder::new(Framing::None, false).is_none());
    assert!(BodyDecoder::new(Framing::Length(0), false).is_none());
  }

  #[test]
  fn content_length_across_reads() {
    let mut d = BodyDecoder::new(Framing::Length(5), false).unwrap();
    let mut buf = b"he".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"he", false)]
    );
    buf.extend_from_slice(b"lloEXTRA");
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"llo", false), data(b"", true)]
    );
    assert_eq!(buf, b"EXTRA");
    assert!(d.is_done());
  }

  #[test]
  fn content_length_with_no_new_bytes_emits_nothing() {
    let mut d = BodyDecoder::new(Framing::Length(5), false).unwrap();
    let mut buf = Vec::new();
    assert!(d.decode(&mut buf, false).unwrap().into_vec().is_empty());
  }

  #[test]
  fn premature_close_is_an_error() {
    let mut d = BodyDecoder::new(Framing::Length(5), false).unwrap();
    let mut buf = b"he".to_vec();
    assert_eq!(
      d.decode(&mut buf, true).map(|e| e.into_vec()),
      Ok(vec![data(b"he", false)])
    );
    assert_eq!(
      d.decode(&mut buf, true).map(|e| e.into_vec()),
      Err(CodecError::PrematureClose)
    );
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    assert_eq!(d.decode(&mut vec![], true), Err(CodecError::PrematureClose));
  }

  #[test]
  fn until_close_ends_on_eof() {
    let mut d = BodyDecoder::new(Framing::UntilClose, false).unwrap();
    let mut buf = b"abc".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"abc", false)]
    );
    assert_eq!(
      d.decode(&mut buf, true).unwrap().into_vec(),
      vec![data(b"", true)]
    );
  }

  #[test]
  fn tcp_bytes_end_with_the_last_of_them() {
    let mut d = BodyDecoder::tcp();
    let mut buf = b"abc".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"abc", false)]
    );
    buf.extend_from_slice(b"de");
    assert_eq!(
      d.decode(&mut buf, true).unwrap().into_vec(),
      vec![data(b"de", true)]
    );
    assert!(d.is_done());

    let mut d = BodyDecoder::tcp();
    assert_eq!(
      d.decode(&mut Vec::new(), true).unwrap().into_vec(),
      vec![data(b"", true)],
      "an end alone"
    );
  }

  #[test]
  fn chunked_in_one_read() {
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let mut buf = b"3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\nNEXT".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).unwrap().into_vec(),
      vec![data(b"abcde", false), data(b"", true)]
    );
    assert_eq!(buf, b"NEXT");
  }

  #[test]
  fn chunked_byte_by_byte() {
    let input = b"a\r\n0123456789\r\n0\r\n\r\n";
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let mut buf = Vec::new();
    let mut got = Vec::new();
    let mut ended = false;
    for b in input {
      buf.push(*b);
      for e in d.decode(&mut buf, false).unwrap().into_vec() {
        if let BodyEvent::Data { data, end_stream } = e {
          got.extend_from_slice(&data);
          ended |= end_stream;
        }
      }
    }
    assert_eq!(got, b"0123456789");
    assert!(ended);
    assert!(buf.is_empty());
  }

  /// What a decoder makes of `input`, read at once or a byte at a time: the body, whether it
  /// ended, and the error, if any.
  fn read(mut d: BodyDecoder, input: &[u8], at_once: bool) -> (Vec<u8>, bool, Option<CodecError>) {
    let (mut body, mut ended) = (Vec::new(), false);
    let mut buf = Vec::new();
    let pieces: Vec<&[u8]> = if at_once {
      vec![input]
    } else {
      input.chunks(1).collect()
    };
    for piece in pieces {
      buf.extend_from_slice(piece);
      // A decode that got somewhere is followed by another, as the codecs decode.
      loop {
        match d.decode(&mut buf, false) {
          Ok(events) if events.is_empty() => break,
          Ok(events) => {
            for e in events.into_vec() {
              if let BodyEvent::Data { data, end_stream } = e {
                body.extend_from_slice(&data);
                ended |= end_stream;
              }
            }
          },
          Err(e) => return (body, ended, Some(e)),
        }
        if ended {
          break;
        }
      }
    }
    (body, ended, None)
  }

  /// The line of a chunk's size is read as Envoy's parser reads it.
  #[test]
  fn the_line_of_a_chunk_size() {
    let bad = Some(CodecError::BadRequest(CODEC_ERROR));
    // (the body as it is sent, what is read of it, whether it ended, the error)
    type Case<'a> = (&'a [u8], &'a [u8], bool, Option<CodecError>);
    let cases: [Case; 22] = [
      (b"5\r\nhello\r\n0\r\n\r\n", b"hello", true, None),
      (b"A\r\nhelloworld\r\n00\r\n\r\n", b"helloworld", true, None),
      // An extension is not read, whatever it has, nor what follows a space or a tab.
      (
        b"5;x=\"a\\\"b\";y\r\nhello\r\n0;z\r\n\r\n",
        b"hello",
        true,
        None,
      ),
      (b"5;\r\nhello\r\n0\r\n\r\n", b"hello", true, None),
      (b"5 \t;x\r\nhello\r\n0\r\n\r\n", b"hello", true, None),
      (b"5 12312\r\nhello\r\n0\r\n\r\n", b"hello", true, None),
      // As many digits as there are, while the size fits.
      (
        b"00000000000000005\r\nhello\r\n0\r\n\r\n",
        b"hello",
        true,
        None,
      ),
      (b"FFFFFFFFFFFFFFFF0\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      // A size has a digit at least, and nothing before it.
      (b"\r\n0\r\n\r\n", b"", false, bad),
      (b";x\r\n0\r\n\r\n", b"", false, bad),
      (b" 5\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      (b"0x5\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      (b"+5\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      (b"-1\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      (b"1_0\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      // The line ends with `\r\n`: neither ends it alone, in an extension or without one.
      (b"5\nhello\r\n0\r\n\r\n", b"", false, bad),
      (b"5;x\nABCDE\r\n0\r\n\r\n", b"", false, bad),
      (b"5\rhello\r\n0\r\n\r\n", b"", false, bad),
      (b"5;a\rX\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      (b"5;a\r\r\nhello\r\n0\r\n\r\n", b"", false, bad),
      // After a chunk too, where what is before the line feed that ends the chunk is skipped.
      (b"5\r\nhello0\r\n\r\n", b"", false, bad),
      (b"5\r\nhello!!\r\n0\r\n\r\n", b"hello", true, None),
    ];
    for (i, (input, body, ended, error)) in cases.into_iter().enumerate() {
      for at_once in [true, false] {
        let d = BodyDecoder::new(Framing::Chunked, false).unwrap();
        let (got, got_ended, got_error) = read(d, input, at_once);
        assert_eq!(
          (got_ended, &got_error),
          (ended, &error),
          "case {i} {at_once}"
        );
        // A body that came in the read that the error came in is dropped with it.
        if at_once || error.is_none() {
          assert_eq!(got, body, "case {i} {at_once}");
        }
      }
    }
  }

  /// Envoy's codec hands the body over once it read the size of the last chunk, so what is wrong
  /// after it, in that line or in the trailers, comes after the body.
  #[test]
  fn the_body_comes_before_what_is_wrong_after_the_size_of_the_last_chunk() {
    let bad = Some(CodecError::BadRequest(CODEC_ERROR));
    for input in [
      &b"5\r\nhello\r\n0\n\r\n"[..],
      b"5\r\nhello\r\n0;x\n\r\n",
      b"5\r\nhello\r\n0\r\nbad\r\n\r\n",
      b"5\r\nhello\r\n0\r\nx y: 1\r\n\r\n",
    ] {
      for at_once in [true, false] {
        let d = BodyDecoder::new(Framing::Chunked, false).unwrap();
        assert_eq!(read(d, input, at_once), (b"hello".to_vec(), false, bad));
      }
    }
    // What is wrong before that size takes the body read with it.
    let d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    assert_eq!(
      read(d, b"5\r\nhello\r\nzz\r\n", true),
      (Vec::new(), false, bad)
    );
  }

  /// Trailers take the bytes a head may take at most, and those that are kept are as many as a
  /// head may have headers at most. Those that are not kept are not counted.
  /// A response's trailers have the lone `\r`s of their values taken out once they are all in;
  /// a request's are refused for them.
  #[test]
  fn lone_crs_are_taken_out_of_a_responses_trailers() {
    let input = b"2\r\nok\r\n0\r\nx: a\rb\r\ny: c\r\n\r\n";
    for at_once in [true, false] {
      let d = BodyDecoder::new(Framing::Chunked, false).unwrap();
      assert_eq!(
        read(d.taking_lone_crs(), input, at_once),
        (b"ok".to_vec(), true, None)
      );
      let d = BodyDecoder::new(Framing::Chunked, false).unwrap();
      assert!(read(d, input, at_once).2.is_some());
    }
    let mut d = BodyDecoder::new(Framing::Chunked, true)
      .unwrap()
      .taking_lone_crs();
    let mut buf = input.to_vec();
    let events = d.decode(&mut buf, false).unwrap();
    let Some(BodyEvent::Trailers(t)) = events.last() else {
      panic!("{events:?}");
    };
    assert_eq!(t.get(b"x"), Some(&b"ab"[..]));
    assert_eq!(t.get(b"y"), Some(&b"c"[..]));
    assert!(buf.is_empty());
  }

  #[test]
  fn trailers_are_bounded() {
    let too_large = Some(CodecError::HeadersTooLarge("http1.headers_too_large"));
    let too_many = Some(CodecError::HeadersTooLarge("http1.too_many_headers"));
    let with = |trailers: &str| format!("2\r\nok\r\n0\r\n{trailers}\r\n").into_bytes();
    let padded = |n: usize| {
      with(&format!(
        "x-t: {}\r\n",
        "a".repeat(n - "x-t: \r\n\r\n".len())
      ))
    };
    let ok = (b"ok".to_vec(), true, None);
    for keep in [true, false] {
      for at_once in [true, false] {
        let d = || {
          BodyDecoder::new(Framing::Chunked, keep)
            .unwrap()
            .bounded(64, 3)
        };
        assert_eq!(read(d(), &padded(64), at_once), ok, "{keep} {at_once}");
        assert_eq!(
          read(d(), &padded(65), at_once),
          (b"ok".to_vec(), false, too_large),
          "{keep} {at_once}"
        );
        // Trailers that never end are refused once they are too many bytes.
        let endless = with(&"x-t: 1\r\n".repeat(20));
        let endless = &endless[.. endless.len() - 2];
        assert_eq!(read(d(), endless, at_once).2, too_large);
        assert_eq!(read(d(), &with(&"a: 1\r\n".repeat(3)), at_once), ok);
        let four = read(d(), &with(&"a: 1\r\n".repeat(4)), at_once);
        if keep {
          assert_eq!(four, (b"ok".to_vec(), false, too_many));
        } else {
          assert_eq!(four, ok);
        }
      }
    }
    // More trailers than are read without a list of their own.
    let many = with(&"a: 1\r\n".repeat(STACK_TRAILERS + 50));
    let d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    assert_eq!(read(d, &many, true), ok);
    let d = BodyDecoder::new(Framing::Chunked, true)
      .unwrap()
      .bounded(usize::MAX, STACK_TRAILERS + 50);
    assert_eq!(read(d, &many, true), ok);
    let d = BodyDecoder::new(Framing::Chunked, true)
      .unwrap()
      .bounded(usize::MAX, STACK_TRAILERS + 49);
    assert_eq!(read(d, &many, true), (b"ok".to_vec(), false, too_many));
  }

  #[test]
  fn chunked_with_trailers() {
    let input = b"1\r\nx\r\n0\r\nX-T: v\r\n\r\n";
    let mut d = BodyDecoder::new(Framing::Chunked, true).unwrap();
    let events = d.decode(&mut input.to_vec(), false).unwrap().into_vec();
    let mut t = HeaderMap::new();
    t.add(b"x-t", b"v");
    assert_eq!(events, vec![data(b"x", false), BodyEvent::Trailers(t)]);

    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let events = d.decode(&mut input.to_vec(), false).unwrap().into_vec();
    assert_eq!(events, vec![data(b"x", false), data(b"", true)]);
  }

  #[test]
  fn kept_but_empty_trailers_end_with_data() {
    let mut d = BodyDecoder::new(Framing::Chunked, true).unwrap();
    let events = d
      .decode(&mut b"0\r\n\r\n".to_vec(), false)
      .unwrap()
      .into_vec();
    assert_eq!(events, vec![data(b"", true)]);
  }

  #[test]
  fn chunked_errors() {
    let error = Err(CodecError::BadRequest("http1.codec_error"));
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let mut buf = b"zz\r\n".to_vec();
    assert_eq!(d.decode(&mut buf, false).map(|e| e.into_vec()), error);

    // The chunk decoded with the error is dropped.
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let mut buf = b"1\r\nx\r\nzz\r\n".to_vec();
    assert_eq!(d.decode(&mut buf, false).map(|e| e.into_vec()), error);

    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let mut buf = b"0\r\nbad header\r\n\r\n".to_vec();
    assert_eq!(d.decode(&mut buf, false).map(|e| e.into_vec()), error);
  }

  #[test]
  fn strict_chunks_end_with_exactly_a_crlf() {
    let strict = [(
      "envoy.reloadable_features.strict_chunk_parsing",
      crate::runtime::tests::Value::Bool(true),
    )];
    crate::runtime::tests::with_values(&strict, || {
      let error = Err(CodecError::BadRequest("http1.codec_error"));
      for stray in [
        &b"1\r\nxY\r\n"[..],
        b"1\r\nx\n",
        b"1\r\nx\r\r\n",
        b"1\r\nx\rY",
      ] {
        let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
        assert_eq!(d.decode(&mut stray.to_vec(), false), error, "{stray:?}");
      }
      let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
      let mut events = Vec::new();
      for part in [&b"1\r\nx\r"[..], b"\n0\r\n\r\n"] {
        let mut buf = part.to_vec();
        events.extend(d.decode(&mut buf, false).unwrap().into_vec());
        assert!(buf.is_empty());
      }
      assert_eq!(events, vec![data(b"x", false), data(b"", true)]);
      assert!(BodyDecoder::raw()
        .decode(&mut b"xY".to_vec(), false)
        .is_ok());
    });
  }

  #[test]
  fn bytes_before_the_line_feed_after_a_chunk_are_skipped() {
    let mut d = BodyDecoder::new(Framing::Chunked, false).unwrap();
    let mut buf = b"1\r\nxYY".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).map(|e| e.into_vec()),
      Ok(vec![data(b"x", false)])
    );
    assert!(buf.is_empty());
    let mut buf = b"Z\n1\r\nyAB\r\r\n0\r\n\r\n".to_vec();
    assert_eq!(
      d.decode(&mut buf, false).map(|e| e.into_vec()),
      Ok(vec![data(b"y", false), data(b"", true)])
    );
  }

  #[test]
  fn the_framing_of_a_chunk_goes_in_buffers_the_worker_keeps() {
    use crate::spare::{keep_buffer, kept_buffers};
    for _ in 0 .. 3 {
      keep_buffer(Vec::with_capacity(crate::spare::HEAD_BUFFER));
    }
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    assert!(frame_data(
      Framing::Chunked,
      0x4000,
      false,
      &mut head,
      &mut tail
    ));
    assert_eq!((&head[..], &tail[..]), (&b"4000\r\n"[..], &b"\r\n"[..]));
    assert!(head.capacity() >= crate::spare::HEAD_BUFFER);
    assert!(tail.capacity() >= crate::spare::HEAD_BUFFER);
    assert_eq!(kept_buffers(), 1);

    // The end of the body alone has no head.
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    assert!(frame_data(Framing::Chunked, 0, true, &mut head, &mut tail));
    assert_eq!((head.capacity(), &tail[..]), (0, &b"0\r\n\r\n"[..]));
    assert_eq!(kept_buffers(), 0);

    // What has room already takes no buffer.
    let (mut head, mut tail) = (Vec::with_capacity(8), Vec::with_capacity(8));
    assert!(frame_data(Framing::Chunked, 1, true, &mut head, &mut tail));
    assert_eq!(
      (&head[..], &tail[..]),
      (&b"1\r\n"[..], &b"\r\n0\r\n\r\n"[..])
    );
    assert_eq!(head.capacity(), 8);
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    assert!(frame_data(
      Framing::Length(9),
      9,
      true,
      &mut head,
      &mut tail
    ));
    assert!(!frame_data(Framing::None, 9, true, &mut head, &mut tail));
    assert_eq!((head.capacity(), tail.capacity()), (0, 0));
  }

  #[test]
  fn encodes_chunks_and_trailers() {
    let mut out = Vec::new();
    encode_data(Framing::Chunked, b"hello", false, &mut out);
    encode_data(Framing::Chunked, b"", true, &mut out);
    assert_eq!(out, b"5\r\nhello\r\n0\r\n\r\n");

    let mut out = Vec::new();
    let mut t = HeaderMap::new();
    t.add(b"a", b"b");
    encode_trailers(Framing::Chunked, &t, true, &mut out);
    assert_eq!(out, b"0\r\na: b\r\n\r\n");

    let mut out = Vec::new();
    encode_trailers(Framing::Chunked, &t, false, &mut out);
    assert_eq!(out, b"0\r\n\r\n");

    let mut out = Vec::new();
    encode_trailers(Framing::Length(1), &t, true, &mut out);
    encode_trailers(Framing::Length(1), &t, false, &mut out);
    encode_data(Framing::None, b"x", true, &mut out);
    assert!(out.is_empty());
    encode_data(Framing::Length(1), b"x", true, &mut out);
    assert_eq!(out, b"x");
  }
}
