//! HTTP/1.1 codecs built on `httparse`. Framing follows Envoy's `Http1::ConnectionImpl`:
//! requests with both `transfer-encoding` and `content-length` are rejected, a headers-only message
//! gets `content-length: 0`, and otherwise chunked encoding is used when no length is known.

use super::body::{self, BodyDecoder, BodyEvent, Framing};
use super::{
  reason_phrase,
  request_line,
  CodecError,
  ServerCodec,
  ServerEvent,
  StreamId,
  UnderscoreAction,
};
use crate::body::Body;
use crate::headers::HeaderMap;
use crate::queue::Queue;
use crate::router::matcher::StringMatcher;
use crate::upgrade;
use bytes::Bytes;
use std::collections::VecDeque;

pub const DEFAULT_MAX_HEADERS: usize = 100;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 60 * 1024;
/// The most bytes the head of a response may take, and its trailers: Envoy's
/// `MAX_RESPONSE_HEADERS_KB` of an HTTP/1 client codec.
const MAX_RESPONSE_HEADER_BYTES: usize = 80 * 1024;

/// `Http1Settings`: the HCM's `http_protocol_options`, as the downstream codec applies them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http1Settings {
  /// Serve HTTP/1.0 requests instead of answering them with `426`.
  pub accept_http_10: bool,
  /// The authority of an HTTP/1.0 request without a `host` header.
  pub default_host_for_http_10: Vec<u8>,
  /// Decode and encode trailers instead of dropping them.
  pub enable_trailers: bool,
  /// Read an absolute-form request target as a URL rather than as the path.
  pub allow_absolute_url: bool,
  /// Serve a chunked request that also has a `content-length` header, dropping the header.
  pub allow_chunked_length: bool,
  /// Accept any method that is a token.
  pub allow_custom_methods: bool,
  /// Write header keys in proper case (`header_key_format.proper_case_words`).
  pub proper_case_header_keys: bool,
  /// Keep the keys a request's headers came with, for an HTTP/1 upstream to get them so
  /// (`header_key_format.stateful_formatter` with the `preserve_case` formatter). With
  /// `Some(true)` the keys that did not come with the request go out in proper case
  /// (`formatter_type_on_envoy_headers`).
  pub preserve_header_key_case: Option<bool>,
  /// `stream_error_on_invalid_http_message`: a `400` local reply leaves the connection open.
  pub stream_error_on_invalid_http_message: bool,
  /// `ignore_http_11_upgrade`: the upgrade protocols that are dropped from requests.
  pub ignore_upgrades: Vec<StringMatcher>,
  /// `reject_obsolete_line_folding`: a request whose header lines go on in the next (`obs-fold`)
  /// is answered `400` rather than having them joined.
  pub reject_obsolete_line_folding: bool,
  /// An absolute-form `https` URL on a connection without TLS is answered `403`. The HCM checks
  /// this at the edge: with `use_remote_address` and no trusted hops.
  pub validate_scheme: bool,
}

impl Default for Http1Settings {
  fn default() -> Self {
    Self {
      accept_http_10: false,
      default_host_for_http_10: Vec::new(),
      enable_trailers: false,
      allow_absolute_url: true,
      allow_chunked_length: false,
      allow_custom_methods: false,
      proper_case_header_keys: false,
      preserve_header_key_case: None,
      stream_error_on_invalid_http_message: false,
      ignore_upgrades: Vec::new(),
      reject_obsolete_line_folding: false,
      validate_scheme: false,
    }
  }
}

/// `ServerConnectionImpl::handlePath`: an origin-form target is the path; an absolute-form one,
/// which the HCM allows by default, replaces the authority and sets the scheme and path.
fn handle_path(
  headers: &mut HeaderMap,
  method: &[u8],
  url: &[u8],
  allow_absolute_url: bool,
  reject_https: bool,
) -> Result<(), CodecError> {
  if method == b"CONNECT" {
    if !request_line::connect_target_is_valid(url) {
      return Err(CodecError::BadRequest("http1.invalid_url"));
    }
    if headers.contains(b":authority") {
      headers.set_in_place(b":authority", url);
    } else {
      headers.add(b":authority", url);
    }
    return Ok(());
  }
  if url[0] == b'/' || (method == b"OPTIONS" && url[0] == b'*') || !allow_absolute_url {
    headers.add(b":path", url);
    return Ok(());
  }
  let absolute =
    request_line::parse_absolute_url(url).ok_or(CodecError::BadRequest("http1.invalid_url"))?;
  let scheme = absolute.scheme.to_ascii_lowercase();
  if scheme != b"http" && scheme != b"https" {
    return Err(CodecError::BadRequest("http1.invalid_scheme"));
  }
  if reject_https && scheme == b"https" {
    return Err(CodecError::Forbidden(
      "http1.https_url_on_plaintext_connection",
    ));
  }
  if headers.contains(b":authority") {
    headers.set_in_place(b":authority", absolute.host_and_port);
  } else {
    headers.add(b":authority", absolute.host_and_port);
  }
  headers.add(b":scheme", &scheme);
  headers.add(b":path", absolute.path_and_query);
  Ok(())
}

/// The error for a request line `httparse` rejects for its version: Envoy's codec accepts any
/// `HTTP/d.d` and asks for an upgrade from versions other than 1.1.
fn unsupported_version(buf: &[u8], allow_custom_methods: bool) -> CodecError {
  let line = buf.split(|c| *c == b'\n').next().unwrap_or_default();
  let line = line.strip_suffix(b"\r").unwrap_or(line);
  let parts: Vec<&[u8]> = line.split(|c| *c == b' ').collect();
  match parts[..] {
    [method, url, version]
      if (allow_custom_methods || request_line::method_is_valid(method))
        && request_line::url_is_valid(url, method == b"CONNECT")
        && request_line::version_is_valid(version) =>
    {
      CodecError::UpgradeRequired("low_version")
    },
    _ => CodecError::BadRequest("http1.codec_error"),
  }
}

/// Returns the message framing from the `transfer-encoding` and `content-length` headers. With
/// `allow_chunked_length`, a chunked message may also have a `content-length`, which the caller
/// drops.
fn request_or_response_framing(
  headers: &HeaderMap,
  allow_chunked_length: bool,
) -> Result<Option<Framing>, CodecError> {
  let te = headers.get_all_inline(b"transfer-encoding");
  let cl = headers.get_all_inline(b"content-length");
  if !te.is_empty() {
    let chunked = te.len() == 1 && te[0].trim_ascii().eq_ignore_ascii_case(b"chunked");
    if !cl.is_empty() && !(allow_chunked_length && chunked) {
      return Err(CodecError::BadRequest(
        "http1.content_length_and_chunked_not_allowed",
      ));
    }
    if !chunked {
      return Err(CodecError::NotImplemented(
        "http1.invalid_transfer_encoding",
      ));
    }
    return Ok(Some(Framing::Chunked));
  }
  // Envoy's codec refuses a message with more than one length, the same one twice too, and one
  // whose length is not a number, as its parser's own errors.
  match cl[..] {
    [] => Ok(None),
    [one] => parse_content_length(one)
      .map(|n| Some(Framing::Length(n)))
      .ok_or(CodecError::BadRequest("http1.codec_error")),
    _ => Err(CodecError::BadRequest("http1.codec_error")),
  }
}

/// `Http::Utility::sanitizeConnectionHeader`: removes the headers that `connection` nominates,
/// keeping `te` only as `trailers`. Returns false for a request to reject.
fn sanitize_connection_header(headers: &mut HeaderMap) -> bool {
  const MAX_NOMINATED_HEADERS: usize = 10;
  const MAX_TE_VALUE_SIZE: usize = 256;
  // Most requests nominate only headers that stay, which takes no copy of the header.
  let (mut count, mut plain) = (0, true);
  for value in headers.get_all_inline(b"connection") {
    for token in value.split(|b| *b == b',').filter(|t| !t.is_empty()) {
      count += 1;
      let token = token.trim_ascii();
      plain &= [&b"close"[..], b"http2-settings", b"keep-alive", b"upgrade"]
        .iter()
        .any(|kept| token.eq_ignore_ascii_case(kept));
    }
  }
  if count >= MAX_NOMINATED_HEADERS {
    return false;
  }
  if plain {
    return true;
  }
  let value = headers.get_all(b"connection").join(&b","[..]);
  let tokens: Vec<&[u8]> = value
    .split(|b| *b == b',')
    .filter(|t| !t.is_empty())
    .collect();
  let mut removed: Vec<Vec<u8>> = Vec::new();
  for token in &tokens {
    let token = token.trim_ascii();
    let name = token.to_ascii_lowercase();
    match name.as_slice() {
      b"close" | b"http2-settings" | b"keep-alive" | b"upgrade" => continue,
      b"connection" => {
        removed.push(name);
        continue;
      },
      b"x-forwarded-for" | b"x-forwarded-host" | b"x-forwarded-proto" => return false,
      _ if token.starts_with(b":") => return false,
      _ => {},
    }
    if name == b"te" {
      if let Some(te) = headers.get(b"te") {
        if te.len() >= MAX_TE_VALUE_SIZE {
          return false;
        }
        if te
          .split(|b| *b == b',')
          .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"trailers"))
        {
          headers.set_in_place(b"te", b"trailers");
          continue;
        }
      }
    }
    headers.remove(&name);
    removed.push(name);
  }
  if !removed.is_empty() {
    let kept: Vec<&[u8]> = value
      .split(|b| *b == b',')
      .map(<[u8]>::trim_ascii)
      .filter(|t| !t.is_empty() && !removed.contains(&t.to_ascii_lowercase()))
      .collect();
    if kept.is_empty() {
      headers.remove(b"connection");
    } else {
      headers.set_in_place(b"connection", &kept.join(&b","[..]));
    }
  }
  true
}

/// What Balsa reads of a `content-length` value, once the bytes up to a space around it are
/// trimmed: all digits, or the digits before something else or before they run past `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
  Valid(u64),
  Invalid(u64),
  Overflow(u64),
}

impl Length {
  fn of(v: &[u8]) -> Self {
    let start = v.iter().position(|c| *c > b' ').unwrap_or(v.len());
    let end = v.iter().rposition(|c| *c > b' ').map_or(start, |i| i + 1);
    let mut n: u64 = 0;
    for c in &v[start .. end] {
      if !c.is_ascii_digit() {
        return Self::Invalid(n);
      }
      match n
        .checked_mul(10)
        .and_then(|m| m.checked_add(u64::from(c - b'0')))
      {
        Some(m) => n = m,
        None => return Self::Overflow(n),
      }
    }
    if start == end {
      Self::Invalid(0)
    } else {
      Self::Valid(n)
    }
  }
}

/// Balsa's reading of the `content-length` values of a response, in their order, or `Err` for
/// `MULTIPLE_CONTENT_LENGTH_KEYS`: a value after the first passes only when it reads as the first
/// does, and that is no valid length.
fn balsa_lengths<'a>(values: impl Iterator<Item = &'a [u8]>) -> Result<Option<Length>, ()> {
  let mut first = None;
  for v in values {
    let length = Length::of(v);
    match first {
      None => first = Some(length),
      Some(f) if f == length && !matches!(f, Length::Valid(_)) => {},
      Some(_) => return Err(()),
    }
  }
  Ok(first)
}

/// The values of the header lines named `name` of `block` from `from` on, to its blank line.
fn raw_values<'a>(
  block: &'a [u8],
  from: usize,
  name: &'static [u8],
) -> impl Iterator<Item = &'a [u8]> {
  block[from ..]
    .split(|c| *c == b'\n')
    .take_while(|line| !line.is_empty() && *line != b"\r")
    .filter_map(move |line| {
      let colon = line.iter().position(|c| *c == b':')?;
      line[.. colon]
        .eq_ignore_ascii_case(name)
        .then(|| &line[colon + 1 ..])
    })
}

/// `BalsaFrame::ProcessTransferEncodingLine`: whether Balsa reads a response as chunked, from the
/// value of its last `transfer-encoding` line as it came, of which the bytes up to a space at
/// either end are no part.
fn balsa_chunked<'a>(values: impl Iterator<Item = &'a [u8]>) -> bool {
  values.last().is_some_and(|v| {
    let start = v.iter().position(|c| *c > b' ').unwrap_or(v.len());
    let end = v.iter().rposition(|c| *c > b' ').map_or(start, |i| i + 1);
    v[start .. end].eq_ignore_ascii_case(b"chunked")
  })
}

fn parse_content_length(v: &[u8]) -> Option<u64> {
  let v = v.trim_ascii();
  if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
    return None;
  }
  std::str::from_utf8(v).ok()?.parse().ok()
}

/// Writes the head of a request to an upstream. The keys go out as they are, or as the request
/// came with them if its headers kept that, those the codec adds included, as Envoy's codec
/// formats every key with the formatter of the request's headers.
fn write_request_head(
  headers: &HeaderMap,
  websocket_key: Option<&str>,
  framing_header: Option<(&[u8], &[u8])>,
  out: &mut Vec<u8>,
) {
  let case = headers.key_case();
  let write_header = |out: &mut Vec<u8>, key: &[u8], value: &[u8]| match case {
    None => body::write_header(out, key, value, false),
    Some(case) => {
      case.write(key, out);
      out.extend_from_slice(b": ");
      crate::append::append(out, value);
      out.extend_from_slice(b"\r\n");
    },
  };
  let method = headers.get(b":method").unwrap_or(b"GET");
  crate::append::append(out, method);
  out.push(b' ');
  crate::append::append(
    out,
    if method == b"CONNECT" {
      headers.get(b":authority").unwrap_or_default()
    } else {
      headers.get(b":path").unwrap_or(b"/")
    },
  );
  out.extend_from_slice(b" HTTP/1.1\r\n");
  for (k, v) in headers.iter() {
    if k == b":authority" {
      write_header(out, b"host", v);
    } else if !k.starts_with(b":") {
      write_header(out, k, v);
    }
  }
  if let Some(key) = websocket_key {
    write_header(out, b"sec-websocket-key", key.as_bytes());
  }
  if let Some((k, v)) = framing_header {
    write_header(out, k, v);
  }
  out.extend_from_slice(b"\r\n");
}

/// A response's status line as Envoy's codec reads it with Balsa once the head is all in: a control
/// character but a tab or a carriage return fails the line (`CheckHeaderLinesForInvalidChars`),
/// and the rest is as `status_words` reads it. Returns whether the response is HTTP/1.1, and its
/// status.
fn status_line(line: &[u8]) -> Option<(bool, u16)> {
  if line
    .iter()
    .any(|c| (*c < 0x20 && !matches!(c, b'\t' | b'\r' | b'\n')) || *c == 0x7f)
  {
    return None;
  }
  status_words(line)
}

/// A response's status line as Balsa reads it as soon as it is in (`ParseHTTPFirstLine`,
/// `BalsaParser::OnResponseFirstLineInput`): words are split at any byte up to a space, the version
/// is `HTTP/`, a digit, a dot and a digit, and the status is an optional `+` and digits that fit 64
/// bits, of which the low 16 are kept. Balsa reads the status with what parts it from the next
/// word, of which `absl::SimpleAtoi` takes only ASCII whitespace.
fn status_words(line: &[u8]) -> Option<(bool, u16)> {
  let end = line
    .iter()
    .rposition(|c| !matches!(c, b'\r' | b'\n'))
    .map_or(0, |i| i + 1);
  let line = &line[.. end];
  // The word from `from` on, and where the next begins.
  let word = |from: usize| {
    let start = line[from ..]
      .iter()
      .position(|c| *c > b' ')
      .map_or(line.len(), |i| from + i);
    let end = line[start ..]
      .iter()
      .position(|c| *c <= b' ')
      .map_or(line.len(), |i| start + i);
    (start, end)
  };
  let (version_start, version_end) = word(0);
  let (status_start, status_end) = word(version_end);
  let (next, _) = word(status_end);
  let version = &line[version_start .. version_end];
  let status = &line[status_start .. status_end];
  if status.is_empty()
    || !line[status_end .. next]
      .iter()
      .all(|c| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
  {
    return None;
  }
  let digits = status.strip_prefix(b"+").unwrap_or(status);
  if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
    return None;
  }
  let code = digits.iter().try_fold(0u64, |n, d| {
    n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
  })?;
  let valid = matches!(version, [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
    if major.is_ascii_digit() && minor.is_ascii_digit());
  valid.then_some((version == b"HTTP/1.1", code as u16))
}

/// `HTTP/1.1 200 OK\r\n`, or with `HTTP/1.0`.
fn write_status_line(http10: bool, status: u32, out: &mut Vec<u8>) {
  out.extend_from_slice(if http10 { b"HTTP/1.0 " } else { b"HTTP/1.1 " });
  let mut digits = [0u8; 20];
  crate::append::append(out, crate::headers::digits(u64::from(status), &mut digits));
  out.push(b' ');
  crate::append::append(out, reason_phrase(status).as_bytes());
  out.extend_from_slice(b"\r\n");
}

fn status_of(headers: &HeaderMap) -> u32 {
  headers
    .get(b":status")
    .and_then(|s| std::str::from_utf8(s).ok())
    .and_then(|s| s.parse().ok())
    .unwrap_or(200)
}

#[derive(Debug)]
enum ServerState {
  Head,
  Body(StreamId, BodyDecoder),
  WaitResponse(StreamId),
  Closed,
}

#[derive(Debug, Clone, Copy)]
struct ActiveRequest {
  id: StreamId,
  is_head: bool,
  keep_alive: bool,
  /// An HTTP/1.0 request, answered in HTTP/1.0.
  http10: bool,
  /// The request upgrades the connection: everything after its head is raw bytes.
  upgrade: bool,
  /// A `CONNECT` request, whose successful response opens a tunnel.
  connect: bool,
}

/// Where in `data` the head that `before` begins ends: just past the empty line that ends it.
fn head_end(before: &[u8], data: &[u8]) -> Option<usize> {
  let at = |i: usize, back: usize| -> Option<u8> {
    match i.checked_sub(back) {
      Some(j) => data.get(j).copied(),
      None => before.len().checked_sub(back - i).map(|j| before[j]),
    }
  };
  data
    .iter()
    .enumerate()
    .filter(|(_, &b)| b == b'\n')
    .find(|&(i, _)| match at(i, 1) {
      Some(b'\n') => true,
      Some(b'\r') => at(i, 2) == Some(b'\n'),
      _ => false,
    })
    .map(|(i, _)| i + 1)
}

/// The headers of a request head parsed without allocating, when the limit allows.
const STACK_HEADERS: usize = 128;

/// The downstream codec's `http1.*` counts since they were last taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Http1Counts {
  pub dropped_headers_with_underscores: u64,
  pub requests_rejected_with_underscores_in_headers: u64,
  /// Requests whose head or trailers had lines that go on in the next (`obs-fold`).
  pub obsolete_line_folding: u64,
}

pub struct Http1Server {
  buf: Vec<u8>,
  /// What the connection lends from its read and the codec has not consumed yet, when `buf` is
  /// empty: a body read from it shares it. [`Http1Server::settle`] copies what is left into `buf`
  /// before the read goes away, or keeps it, if it is of a body.
  lent: &'static [u8],
  /// What Envoy handed over of the reads that came while a body was not all read, after `buf`:
  /// they are kept to be read rather than copied.
  kept: VecDeque<Bytes>,
  /// `lent` is what is left of the first of `kept`, rather than of the connection's read.
  lent_kept: bool,
  eof: bool,
  state: ServerState,
  /// A read's events: a message's head, its body, and the end of it on its own.
  pending: Queue<[Option<ServerEvent>; 3]>,
  next_id: StreamId,
  max_headers: usize,
  max_header_bytes: usize,
  active: Option<ActiveRequest>,
  response_framing: Framing,
  settings: Http1Settings,
  underscores: UnderscoreAction,
  counts: Http1Counts,
  /// How many bytes of line breaks were taken out of the head being read, to join its folded
  /// lines, if it has any.
  unfolded: Option<usize>,
  /// The request being read had folded lines, which were counted.
  folded: bool,
  /// The connection has TLS.
  tls: bool,
}

/// Joins the header lines of the head in `buf` that go on in the lines after them (`obs-fold`),
/// as Envoy's codec does: the line breaks before those lines are taken out, and their whitespace
/// stays. Returns how many bytes were taken out.
fn unfold(buf: &mut Vec<u8>) -> usize {
  let Some(start_line) = buf.iter().position(|c| *c == b'\n') else {
    return 0;
  };
  let folds = body::folds(buf, start_line + 1);
  for f in folds.iter().rev() {
    buf.drain(f.clone());
  }
  folds.iter().map(|f| f.len()).sum()
}

impl Default for Http1Server {
  fn default() -> Self {
    Self::new(DEFAULT_MAX_HEADERS, DEFAULT_MAX_HEADER_BYTES)
  }
}

impl Http1Server {
  pub fn encode_data_owned(&mut self, data: Vec<u8>, end_stream: bool, out: &mut Vec<u8>) {
    body::encode_data_owned(self.response_framing, data, end_stream, out);
  }

  /// [`body::frame_data`] of a response body piece.
  pub fn frame_response_data(
    &self,
    len: usize,
    end_stream: bool,
    head: &mut Vec<u8>,
    tail: &mut Vec<u8>,
  ) -> bool {
    body::frame_data(self.response_framing, len, end_stream, head, tail)
  }

  pub fn new(max_headers: usize, max_header_bytes: usize) -> Self {
    Self {
      buf: Vec::new(),
      lent: &[],
      kept: VecDeque::new(),
      lent_kept: false,
      eof: false,
      state: ServerState::Head,
      pending: Queue::new(),
      next_id: 1,
      max_headers,
      max_header_bytes,
      active: None,
      response_framing: Framing::None,
      settings: Http1Settings::default(),
      underscores: UnderscoreAction::Allow,
      counts: Http1Counts::default(),
      unfolded: None,
      folded: false,
      tls: false,
    }
  }

  /// Whether the connection has TLS.
  pub fn set_tls(&mut self, tls: bool) {
    self.tls = tls;
  }

  /// The `http1.*` counts since they were last taken.
  pub fn take_counts(&mut self) -> Http1Counts {
    std::mem::take(&mut self.counts)
  }

  pub fn set_underscore_action(&mut self, action: UnderscoreAction) {
    self.underscores = action;
  }

  pub fn set_settings(&mut self, settings: Http1Settings) {
    self.settings = settings;
  }

  /// Decode and encode trailers instead of dropping them, like `enable_trailers` in Envoy.
  pub fn set_enable_trailers(&mut self, enabled: bool) {
    self.settings.enable_trailers = enabled;
  }

  /// `encode1xxHeaders`: an informational response before the response of the active stream.
  pub fn encode_informational(&self, headers: &HeaderMap, out: &mut Vec<u8>) {
    write_status_line(self.http10(), status_of(headers), out);
    for (k, v) in headers.iter() {
      if !k.starts_with(b":") {
        body::write_header(out, k, v, self.settings.proper_case_header_keys);
      }
    }
    out.extend_from_slice(b"\r\n");
  }

  /// Whether the active request is HTTP/1.0.
  pub fn http10(&self) -> bool {
    self.active.is_some_and(|a| a.http10)
  }

  /// Whether the connection can serve another request after the current one.
  pub fn keep_alive(&self) -> bool {
    !matches!(self.state, ServerState::Closed) && self.active.is_none_or(|a| a.keep_alive)
  }

  /// Whether the request of the active stream has been fully decoded.
  /// The whole request reached the connection manager: its body is decoded and given out.
  pub fn request_complete(&self) -> bool {
    !matches!(self.state, ServerState::Body(..))
      && !self
        .pending
        .iter()
        .any(|e| matches!(e, ServerEvent::Data { .. } | ServerEvent::Trailers { .. }))
  }

  /// Whether the codec is between requests with no buffered bytes.
  pub fn is_idle(&self) -> bool {
    matches!(self.state, ServerState::Head)
      && self.buf.is_empty()
      && self.lent.is_empty()
      && self.kept.is_empty()
      && self.pending.is_empty()
  }

  /// Copies what is left of the lent read into `buf`, as the read is going away, or keeps it if it
  /// is of a body.
  pub fn settle(&mut self) {
    if self.lent.is_empty() {
      return;
    }
    if self.lent_kept {
      if let Some(first) = self.kept.front_mut() {
        *first = first.slice_ref(self.lent);
      }
      self.lent_kept = false;
    } else if matches!(self.state, ServerState::Body(..)) {
      self.kept.push_back(Body::lent(self.lent).into_bytes());
    } else {
      self.buf.extend_from_slice(self.lent);
    }
    self.lent = &[];
  }

  /// What was kept of the reads past the body they came for is copied, to be read as the next
  /// request.
  fn unkeep(&mut self) {
    self.settle();
    for kept in std::mem::take(&mut self.kept) {
      self.buf.extend_from_slice(&kept);
    }
  }

  /// Reads the first of `kept` as it is lent, if nothing comes before it.
  fn lend_kept(&mut self) {
    if self.buf.is_empty() && self.lent.is_empty() {
      if let Some(first) = self.kept.front() {
        // SAFETY: the bytes stay where they are while `kept` holds them, which it does until
        // `lent` is all read or `settle` is done with it.
        self.lent = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(first.as_ref()) };
        self.lent_kept = true;
      }
    }
  }

  /// `n` bytes of what is lent were read: the first of `kept` goes once it is all read.
  fn lent_read(&mut self, n: usize) {
    self.lent = &self.lent[n ..];
    if self.lent_kept && self.lent.is_empty() {
      self.kept.pop_front();
      self.lent_kept = false;
    }
  }

  /// No more of a body can be read from what comes first, which ends in the middle of framing:
  /// it is copied with the read after it, if there is one, to be read as one.
  fn join_kept(&mut self) -> bool {
    if self.kept.len() <= usize::from(self.lent_kept) {
      return false;
    }
    if self.lent_kept {
      self.buf.extend_from_slice(self.lent);
      self.lent = &[];
      self.lent_kept = false;
      self.kept.pop_front();
    }
    if let Some(next) = self.kept.pop_front() {
      self.buf.extend_from_slice(&next);
    }
    true
  }

  /// Drops `n` bytes read from where the bytes are.
  fn consume(&mut self, n: usize) {
    if self.buf.is_empty() {
      self.lent = &self.lent[n ..];
    } else {
      self.buf.drain(.. n);
      if !self.buf.is_empty() {
        // What is lent comes after what is left.
        self.settle();
      }
    }
  }

  pub fn saw_end_stream(&self) -> bool {
    self.eof
  }

  pub fn is_closed(&self) -> bool {
    matches!(self.state, ServerState::Closed)
  }

  fn parse_head(&mut self) -> Result<bool, CodecError> {
    let mut stack = [httparse::EMPTY_HEADER; STACK_HEADERS];
    let mut heap;
    let raw: &mut [httparse::Header<'_>] = if self.max_headers <= STACK_HEADERS {
      &mut stack[.. self.max_headers]
    } else {
      heap = vec![httparse::EMPTY_HEADER; self.max_headers];
      &mut heap
    };
    let mut all;
    let mut req = httparse::Request::new(raw);
    let input: &[u8] = if self.buf.is_empty() {
      self.lent
    } else {
      &self.buf
    };
    let mut parsed = req.parse(input);
    if parsed == Err(httparse::Error::TooManyHeaders) && self.underscores != UnderscoreAction::Allow
    {
      // Envoy's codec checks each header for underscores before it counts the headers, and
      // does not count those it drops, so the limit is checked below instead.
      all = vec![httparse::EMPTY_HEADER; self.max_header_bytes / 3 + 1];
      req = httparse::Request::new(&mut all);
      parsed = req.parse(input);
    }
    let consumed = match parsed {
      Ok(httparse::Status::Complete(n)) => n,
      Ok(httparse::Status::Partial) => {
        if !self.buf.is_empty() && !self.lent.is_empty() {
          // The head did not end where it seemed to, and goes on in what is lent.
          self.settle();
          return self.parse_head();
        }
        // The rest of the head comes with a later read.
        self.settle();
        if self.buf.len() + self.unfolded.unwrap_or(0) > self.max_header_bytes {
          return Err(CodecError::HeadersTooLarge("http1.headers_too_large"));
        }
        return Ok(false);
      },
      Err(httparse::Error::TooManyHeaders) => {
        return Err(CodecError::HeadersTooLarge("http1.too_many_headers"));
      },
      Err(httparse::Error::Version) => {
        let e = unsupported_version(input, self.settings.allow_custom_methods);
        if matches!(e, CodecError::UpgradeRequired(_)) {
          // Envoy's codec reads any version but HTTP/1.1 as HTTP/1.0: it serves it as such or,
          // once the head is read and its headers checked, asks for an upgrade.
          self.settle();
          self.rewrite_version_as_http10();
          return self.parse_head();
        }
        return Err(e);
      },
      Err(_) => {
        // Header lines that go on in the next are joined, as Envoy's codec joins them.
        self.settle();
        let n = unfold(&mut self.buf);
        if n == 0 {
          return Err(CodecError::BadRequest(body::malformed(&self.buf)));
        }
        *self.unfolded.get_or_insert(0) += n;
        return self.parse_head();
      },
    };
    if consumed + self.unfolded.unwrap_or(0) > self.max_header_bytes {
      return Err(CodecError::HeadersTooLarge("http1.headers_too_large"));
    }
    self.folded = self.unfolded.is_some();
    if self.folded {
      self.counts.obsolete_line_folding += 1;
    }
    let method = req.method.unwrap_or_default().as_bytes();
    let path = req.path.unwrap_or_default().as_bytes();
    let is_connect = method == b"CONNECT";
    if !(self.settings.allow_custom_methods || request_line::method_is_valid(method))
      || !request_line::url_is_valid(path, is_connect)
    {
      return Err(CodecError::BadRequest("http1.codec_error"));
    }
    if self.folded && self.settings.reject_obsolete_line_folding {
      return Err(CodecError::BadRequest(body::OBSOLETE_LINE_FOLDING));
    }

    let mut wire = HeaderMap::with_capacity(req.headers.len(), consumed);
    let mut case = self
      .settings
      .preserve_header_key_case
      .map(crate::headers::KeyCase::new);
    for h in req.headers.iter() {
      if self.underscores != UnderscoreAction::Allow && h.name.contains('_') {
        if self.underscores == UnderscoreAction::Reject {
          self.counts.requests_rejected_with_underscores_in_headers += 1;
          return Err(CodecError::BadRequest("http1.unexpected_underscore"));
        }
        self.counts.dropped_headers_with_underscores += 1;
        continue;
      }
      if wire.len() == self.max_headers {
        return Err(CodecError::HeadersTooLarge("http1.too_many_headers"));
      }
      if let Some(case) = &mut case {
        case.remember(h.name.as_bytes());
      }
      wire.add(h.name.as_bytes(), h.value);
    }
    if is_connect {
      // A body of a `CONNECT` request has no meaning.
      let lengths = wire.get_all(b"content-length");
      if lengths == [b"0"] {
        wire.remove(b"content-length");
      } else if !lengths.is_empty() && lengths.iter().all(|v| parse_content_length(v).is_some()) {
        return Err(CodecError::BadRequest("http1.body_disallowed"));
      }
    }
    let framing = request_or_response_framing(&wire, self.settings.allow_chunked_length)?
      .unwrap_or(Framing::None);
    if is_connect && framing == Framing::Chunked {
      return Err(CodecError::NotImplemented(
        "http1.invalid_transfer_encoding",
      ));
    }
    if framing == Framing::Chunked {
      wire.remove(b"content-length");
    }
    // `HeaderUtility::shouldCloseConnection`.
    let http10 = req.version == Some(0);
    let keep_alive = if http10 {
      wire.has_token(b"connection", b"keep-alive")
    } else {
      !wire.has_token(b"connection", b"close")
    } && !wire.has_token(b"proxy-connection", b"close");

    let mut headers = HeaderMap::with_capacity(wire.len() + 5, consumed + path.len() + 64);
    for (k, v) in wire.iter() {
      headers.add_request_header(if k == b"host" { b":authority" } else { k }, v);
    }
    headers.set_key_case(case);
    upgrade::strip_h2c(&mut headers);
    upgrade::ignore(&mut headers, &self.settings.ignore_upgrades);
    let upgrade = upgrade::is_upgrade(&headers) || is_connect;
    if !upgrade && headers.contains(b"connection") && !sanitize_connection_header(&mut headers) {
      return Err(CodecError::BadRequest("http1.connection_header_rejected"));
    }
    handle_path(
      &mut headers,
      method,
      path,
      self.settings.allow_absolute_url,
      self.settings.validate_scheme && !self.tls,
    )?;
    headers.add(b":method", method);
    if req.version != Some(1) && !(http10 && self.settings.accept_http_10) {
      return Err(CodecError::UpgradeRequired("low_version"));
    }
    if http10
      && !headers.contains(b":authority")
      && !self.settings.default_host_for_http_10.is_empty()
    {
      headers.add(b":authority", &self.settings.default_host_for_http_10);
    }
    // RFC 9112 asks for a 400 to a request with more than one `Host` line and to one whose `Host`
    // is no host and port, as one with userinfo is none. Envoy's codec joins the lines and takes
    // the userinfo, and the upstream reads the result as it will.
    let hosts = wire.get_all(b"host");
    if hosts.len() > 1
      || hosts.iter().any(|host| host.contains(&b'@'))
      || !headers
        .get(b":authority")
        .is_none_or(request_line::authority_is_valid)
    {
      return Err(CodecError::BadRequest("http.invalid_authority"));
    }

    let is_head = method == b"HEAD";
    self.consume(consumed);
    let id = self.next_id;
    self.next_id += 1;
    self.active = Some(ActiveRequest {
      id,
      is_head,
      keep_alive: keep_alive && !upgrade,
      http10,
      upgrade,
      connect: is_connect,
    });
    let decoder = if upgrade {
      Some(BodyDecoder::raw())
    } else {
      BodyDecoder::new(framing, self.settings.enable_trailers).map(|d| {
        d.bounded(self.max_header_bytes, self.max_headers)
          .rejecting_folds(self.settings.reject_obsolete_line_folding)
      })
    };
    self.pending.push_back(ServerEvent::Headers {
      stream: id,
      headers,
      end_stream: decoder.is_none(),
    });
    if upgrade && self.buf.is_empty() && self.lent.is_empty() {
      // Envoy's codec passes what follows an upgrade head on at the end of each read, even if
      // nothing does.
      self.pending.push_back(ServerEvent::Data {
        stream: id,
        data: Body::default(),
        end_stream: false,
        more: false,
      });
    }
    self.state = match decoder {
      Some(d) => ServerState::Body(id, d),
      None => ServerState::WaitResponse(id),
    };
    Ok(true)
  }

  /// Replaces the `HTTP/d.d` that ends the request line, which [`unsupported_version`] checked.
  fn rewrite_version_as_http10(&mut self) {
    let end = self
      .buf
      .iter()
      .position(|c| *c == b'\n')
      .unwrap_or(self.buf.len());
    let end = if self.buf[.. end].ends_with(b"\r") {
      end - 1
    } else {
      end
    };
    self.buf[end - 8 .. end].copy_from_slice(b"HTTP/1.0");
  }

  fn fail(&mut self, e: CodecError) -> Option<ServerEvent> {
    self.state = ServerState::Closed;
    self.buf.clear();
    self.lent = &[];
    Some(ServerEvent::Error(e))
  }

  fn next_event(&mut self) -> Option<ServerEvent> {
    loop {
      if let Some(e) = self.pending.pop_front() {
        return Some(e);
      }
      match &mut self.state {
        ServerState::Head => {
          if !self.kept.is_empty() {
            self.unkeep();
          }
          if self.buf.is_empty() && self.lent.is_empty() {
            return None;
          }
          let parsed = self.parse_head();
          if !matches!(parsed, Ok(false)) {
            self.unfolded = None;
          }
          match parsed {
            Ok(true) => continue,
            Ok(false) => return None,
            Err(e) => return self.fail(e),
          }
        },
        ServerState::Body(..) => {
          if let Some((stream, data)) = self.body_piece() {
            return Some(ServerEvent::Data {
              stream,
              data,
              end_stream: false,
              more: false,
            });
          }
          match self.decode_body() {
            Ok(true) => {},
            Ok(false) => return None,
            Err(e) => return self.fail(e),
          }
        },
        ServerState::WaitResponse(_) | ServerState::Closed => return None,
      }
    }
  }

  /// The next piece of a body as it is, what is lent or the first of `kept`, when only the body's
  /// length frames it and more of it is to come: what decoding it would give, without its events.
  fn body_piece(&mut self) -> Option<(StreamId, Body)> {
    let ServerState::Body(id, decoder) = &mut self.state else {
      return None;
    };
    if self.eof || !self.buf.is_empty() || !self.pending.is_empty() {
      return None;
    }
    let len = match (self.lent.len(), self.kept.front()) {
      (0, Some(first)) => first.len(),
      (n, _) => n,
    };
    if len == 0 || !decoder.take_within(len) {
      return None;
    }
    let piece = if self.lent.is_empty() {
      Body::Shared(self.kept.pop_front()?)
    } else if self.lent_kept {
      self.lent_kept = false;
      let first = self.kept.pop_front()?;
      Body::Shared(first.slice_ref(std::mem::take(&mut self.lent)))
    } else {
      Body::lent(std::mem::take(&mut self.lent))
    };
    Some((*id, piece))
  }

  /// Decodes what it can of the body, and returns whether that got anywhere.
  fn decode_body(&mut self) -> Result<bool, CodecError> {
    let ServerState::Body(id, decoder) = &mut self.state else {
      return Ok(false);
    };
    let id = *id;
    // A close ends an upgraded connection rather than its request.
    if self.buf.is_empty() && self.lent.is_empty() && !self.kept.is_empty() {
      self.lend_kept();
      return Ok(true);
    }
    // The close ends what comes last, not what comes before it.
    let last = if self.buf.is_empty() {
      !self.lent_kept || self.kept.len() == 1
    } else {
      self.lent.is_empty() && self.kept.is_empty()
    };
    let eof = last && self.eof && !self.active.is_some_and(|a| a.upgrade);
    let decoded = if self.buf.is_empty() {
      let kept = self.kept.front().filter(|_| self.lent_kept);
      decoder
        .decode_lent(self.lent, kept, eof)
        .map(|(events, n)| (events, Some(n)))
    } else {
      decoder.decode(&mut self.buf, eof).map(|e| (e, None))
    };
    if decoder.take_folded() && !std::mem::replace(&mut self.folded, true) {
      self.counts.obsolete_line_folding += 1;
    }
    let (events, n) = decoded?;
    if decoder.is_done() {
      self.state = ServerState::WaitResponse(id);
    }
    if let Some(n) = n {
      self.lent_read(n);
    }
    if events.is_empty() {
      return Ok(self.join_kept());
    }
    self.pending.extend(events.into_iter().map(|e| match e {
      BodyEvent::Data { data, end_stream } => ServerEvent::Data {
        stream: id,
        data,
        end_stream,
        more: false,
      },
      BodyEvent::Trailers(trailers) => ServerEvent::Trailers {
        stream: id,
        trailers,
      },
    }));
    Ok(true)
  }
}

impl ServerCodec for Http1Server {
  fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    if !self.kept.is_empty()
      && matches!(self.state, ServerState::Head | ServerState::WaitResponse(_))
    {
      // What was kept of the reads past the body they came for came before `data`.
      self.unkeep();
    }
    if matches!(self.state, ServerState::Head) && !self.lent.is_empty() && !data.is_empty() {
      // A read in pieces: the head in what came before is read now, so that the body after it is
      // kept as it was read rather than copied.
      if let Err(e) = self.parse_head() {
        let e = self.fail(e);
        self.pending.extend(e);
      }
    }
    if !matches!(self.state, ServerState::Closed) {
      // A head that began in an earlier read has only its rest copied, so that what follows it
      // is lent.
      let head = if !self.buf.is_empty() && self.lent.is_empty() {
        matches!(self.state, ServerState::Head)
          .then(|| head_end(&self.buf, data))
          .flatten()
      } else {
        None
      };
      if let Some(end) = head {
        self.buf.extend_from_slice(&data[.. end]);
        // SAFETY: as below.
        self.lent = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(&data[end ..]) };
      } else if self.buf.is_empty() && self.lent.is_empty() && self.kept.is_empty() {
        // SAFETY: the connection settles the codec, which copies what is left of `data`, before
        // `data` goes away, and nothing keeps a reference to it past that: a body shares it only
        // through what Envoy hands over.
        self.lent = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(data) };
      } else if matches!(self.state, ServerState::Body(..)) {
        // A body that came before is not all read: what Envoy read is kept, not copied.
        self.settle();
        if !data.is_empty() {
          self.kept.push_back(Body::lent(data).into_bytes());
        }
      } else {
        self.settle();
        self.buf.extend_from_slice(data);
      }
    }
    self.eof |= end_stream;
  }

  fn poll(&mut self) -> Option<ServerEvent> {
    let mut event = self.next_event()?;
    // What has come of a body goes on as one, as Envoy's codec passes on what a dispatch has of a
    // body, with its end on its own.
    if let ServerEvent::Data {
      data, end_stream, ..
    } = &mut event
    {
      while !*end_stream {
        if let Some((_, more)) = self.body_piece() {
          data.append(more);
          continue;
        }
        if self.pending.is_empty() {
          match self.decode_body() {
            Ok(true) => continue,
            Ok(false) => break,
            Err(e) => {
              let e = self.fail(e);
              self.pending.extend(e);
              break;
            },
          }
        }
        match self.pending.front() {
          Some(ServerEvent::Data { data: more, .. }) if !more.is_empty() => {},
          _ => break,
        }
        let Some(ServerEvent::Data {
          data: more,
          end_stream: end,
          ..
        }) = self.pending.pop_front()
        else {
          unreachable!()
        };
        data.append(more);
        *end_stream = end;
      }
    }
    Some(event)
  }

  fn encode_headers(
    &mut self,
    _stream: StreamId,
    headers: &HeaderMap,
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    let is_head = self.active.is_some_and(|a| a.is_head);
    let connect = self.active.is_some_and(|a| a.connect);
    let http10 = self.http10();
    let proper_case = self.settings.proper_case_header_keys;
    let write_header = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
      body::write_header(out, k, v, proper_case);
    };
    let status = status_of(headers);
    if http10 && !headers.contains(b"content-length") {
      // `setShouldDrainConnectionUponCompletion`: without a length, an HTTP/1.0 response may end
      // with the connection.
      if let Some(a) = self.active.as_mut() {
        a.keep_alive = false;
      }
    }
    write_status_line(http10, status, out);
    for (k, v) in headers.iter() {
      if !k.starts_with(b":") {
        write_header(out, k, v);
      }
    }
    self.response_framing = if let Some(cl) = headers.get(b"content-length") {
      if is_head {
        Framing::None
      } else {
        Framing::Length(parse_content_length(cl).unwrap_or(0))
      }
    } else if status == 101 && !is_head {
      Framing::UntilClose
    } else if status < 200 || status == 204 || status == 304 {
      // Envoy's codec frames no body of these, and writes what it is given of one as it is.
      if is_head {
        Framing::None
      } else {
        Framing::UntilClose
      }
    } else if end_stream && !is_head {
      write_header(out, b"content-length", b"0");
      Framing::None
    } else if http10 {
      // HTTP/1.0 has no chunked encoding, so the body ends with the connection.
      if is_head {
        Framing::None
      } else {
        Framing::UntilClose
      }
    } else if connect && status < 300 {
      // The tunnel's bytes are passed through as they are.
      Framing::UntilClose
    } else {
      write_header(out, b"transfer-encoding", b"chunked");
      if is_head {
        Framing::None
      } else if upgrade::is_upgrade(headers) {
        // The body of an upgrade is passed through as is.
        Framing::UntilClose
      } else {
        Framing::Chunked
      }
    };
    out.extend_from_slice(b"\r\n");
  }

  fn encode_data(&mut self, _stream: StreamId, data: &[u8], end_stream: bool, out: &mut Vec<u8>) {
    body::encode_data(self.response_framing, data, end_stream, out);
  }

  fn encode_trailers(&mut self, _stream: StreamId, trailers: &HeaderMap, out: &mut Vec<u8>) {
    body::encode_trailers(
      self.response_framing,
      trailers,
      self.settings.enable_trailers,
      out,
    );
  }

  fn on_stream_complete(&mut self, stream: StreamId) {
    let keep_alive = self.active.is_some_and(|a| a.id == stream && a.keep_alive);
    self.state = match self.state {
      ServerState::WaitResponse(id) if id == stream && keep_alive => ServerState::Head,
      _ => ServerState::Closed,
    };
    self.active = None;
    self.response_framing = Framing::None;
  }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClientEvent {
  Headers {
    headers: HeaderMap,
    end_stream: bool,
  },
  Data {
    data: Body,
    end_stream: bool,
  },
  Trailers(HeaderMap),
  /// `decode1xxHeaders`: 100, 102, 103 or 104 before the response.
  Informational(HeaderMap),
  Error(CodecError),
}

#[derive(Debug)]
enum ClientState {
  Head,
  Body(BodyDecoder),
  Closed,
}

/// A request whose response has not started.
#[derive(Debug)]
struct SentRequest {
  head: bool,
  upgrade: bool,
  connect: bool,
  /// The `sec-websocket-key` the codec added, which the response must answer.
  websocket_key: Option<String>,
  /// The framing header the codec added.
  framing_header: Option<(&'static [u8], &'static [u8])>,
}

/// The events decoded from what an upstream connection read: a response's head, its body, and the
/// end of it on its own.
type ClientEvents = Queue<[Option<ClientEvent>; 3]>;

/// The upstream side: encodes requests and decodes their responses in order.
pub struct Http1Client {
  buf: Vec<u8>,
  /// What a dispatch lends and the codec has not consumed yet, when `buf` is empty. The dispatch
  /// decodes what it can of it, and copies what is left into `buf`.
  lent: &'static [u8],
  eof: bool,
  state: ClientState,
  pending: ClientEvents,
  sent: Queue<[Option<SentRequest>; 1]>,
  websocket_nonce: Option<[u64; 2]>,
  request_framing: Framing,
  /// What the head of the request promised of its body and is not written: the bytes of its
  /// length, or one for the end of its chunks. The connection carries no other request while
  /// there is any, as the upstream would read it as the rest of this one.
  request_owed: u64,
  max_headers: usize,
  enable_trailers: bool,
  /// Whether the last response let the connection carry another request.
  keep_alive: bool,
  /// The upstream switched protocols; the rest of the connection is raw bytes.
  upgraded: bool,
  /// What Balsa read of the lengths of the head being read, before its lone `\r`s were taken out.
  lengths: Option<Result<Option<Length>, ()>>,
  /// Whether Balsa read the head being read as chunked, before its lone `\r`s were taken out.
  balsa_chunked: Option<bool>,
}

impl Default for Http1Client {
  fn default() -> Self {
    Self {
      buf: Vec::new(),
      lent: &[],
      eof: false,
      state: ClientState::Head,
      pending: Queue::new(),
      sent: Queue::new(),
      websocket_nonce: None,
      request_framing: Framing::None,
      request_owed: 0,
      max_headers: DEFAULT_MAX_HEADERS,
      enable_trailers: false,
      keep_alive: false,
      upgraded: false,
      lengths: None,
      balsa_chunked: None,
    }
  }
}

/// `event`, with the body pieces right after it that were decoded with it: a body read at once goes
/// on as one, as Envoy's HTTP/1 codec passes on what a read has of a body, with its end on its own.
fn merge_data(mut event: ClientEvent, next: &mut ClientEvents) -> ClientEvent {
  if let ClientEvent::Data { data, end_stream } = &mut event {
    while !*end_stream {
      let Some(ClientEvent::Data { data: more, .. }) = next.front() else {
        break;
      };
      if more.is_empty() {
        break;
      }
      let Some(ClientEvent::Data {
        data: more,
        end_stream: end,
      }) = next.pop_front()
      else {
        unreachable!()
      };
      data.append(more);
      *end_stream = end;
    }
  }
  event
}

/// Queues `event`; a body piece joins the piece before it that waits, as [`merge_data`] joins them,
/// so that the queue does not grow by a piece for each chunk of a read.
fn push_merged(pending: &mut ClientEvents, event: ClientEvent) {
  let event = match event {
    ClientEvent::Data {
      data: more,
      end_stream: end,
    } if !more.is_empty() => {
      if let Some(ClientEvent::Data { data, end_stream }) = pending.back_mut() {
        if !*end_stream {
          data.append(more);
          *end_stream = end;
          return;
        }
      }
      ClientEvent::Data {
        data: more,
        end_stream: end,
      }
    },
    event => event,
  };
  pending.push_back(event);
}

impl Http1Client {
  /// Decode and encode trailers instead of dropping them, like `enable_trailers` in Envoy.
  pub fn set_enable_trailers(&mut self, enabled: bool) {
    self.enable_trailers = enabled;
  }

  /// The random bytes of the `sec-websocket-key` for the next WebSocket request without one.
  pub fn set_websocket_nonce(&mut self, nonce: [u64; 2]) {
    self.websocket_nonce = Some(nonce);
  }

  pub fn encode_request_headers(
    &mut self,
    headers: &HeaderMap,
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    let method = headers.get(b":method").unwrap_or(b"GET");
    let connect = method == b"CONNECT";
    let upgrade = upgrade::is_upgrade(headers);
    let nonce = self.websocket_nonce.take();
    let websocket_key = (upgrade::is_websocket(headers) && !headers.contains(b"sec-websocket-key"))
      .then(|| upgrade::generate_key(nonce.unwrap_or_default()));
    let bodiless = matches!(method, b"GET" | b"HEAD" | b"DELETE" | b"TRACE" | b"CONNECT");
    let (framing, framing_header): (_, Option<(&'static [u8], &'static [u8])>) =
      if let Some(cl) = headers.get(b"content-length") {
        (Framing::Length(parse_content_length(cl).unwrap_or(0)), None)
      } else if end_stream {
        (
          Framing::None,
          (!bodiless).then_some((b"content-length", b"0")),
        )
      } else if upgrade || connect {
        // The body of an upgrade request is passed through as is.
        (Framing::UntilClose, None)
      } else {
        (Framing::Chunked, Some((b"transfer-encoding", b"chunked")))
      };
    self.request_framing = framing;
    self.request_owed = match framing {
      Framing::Length(n) => n,
      Framing::Chunked => 1,
      _ => 0,
    };
    write_request_head(headers, websocket_key.as_deref(), framing_header, out);
    self.sent.push_back(SentRequest {
      head: method == b"HEAD",
      upgrade,
      connect,
      websocket_key,
      framing_header,
    });
  }

  /// Starts a TCP tunnel instead of a request, as Envoy's TCP upstream does: `head` (a PROXY
  /// protocol header, if any) goes first, a 200 answers at once, and the rest is raw bytes both
  /// ways until a side closes.
  pub fn encode_tunnel(&mut self, head: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(head);
    self.request_framing = Framing::UntilClose;
    self.request_owed = 0;
    self.keep_alive = false;
    let mut headers = HeaderMap::new();
    headers.add(b":status", b"200");
    self.pending.push_back(ClientEvent::Headers {
      headers,
      end_stream: false,
    });
    self.state = ClientState::Body(BodyDecoder::tcp());
  }

  /// Encodes the head of the last request again, with changed headers but the same framing.
  pub fn reencode_request_head(&self, headers: &HeaderMap, out: &mut Vec<u8>) {
    let sent = self.sent.back();
    write_request_head(
      headers,
      sent.and_then(|r| r.websocket_key.as_deref()),
      sent.and_then(|r| r.framing_header),
      out,
    );
  }

  /// `len` bytes of the request's body are written, with its end if `end_stream`.
  fn request_written(&mut self, len: usize, end_stream: bool) {
    match self.request_framing {
      Framing::Length(_) => self.request_owed = self.request_owed.saturating_sub(len as u64),
      Framing::Chunked if end_stream => self.request_owed = 0,
      _ => {},
    }
  }

  pub fn encode_request_data(&mut self, data: &[u8], end_stream: bool, out: &mut Vec<u8>) {
    self.request_written(data.len(), end_stream);
    body::encode_data(self.request_framing, data, end_stream, out);
  }

  /// Whether the request body goes out in chunks.
  pub fn request_chunked(&self) -> bool {
    self.request_framing == Framing::Chunked
  }

  pub fn encode_request_data_owned(&mut self, data: Vec<u8>, end_stream: bool, out: &mut Vec<u8>) {
    self.request_written(data.len(), end_stream);
    body::encode_data_owned(self.request_framing, data, end_stream, out);
  }

  /// [`body::frame_data`] of a request body piece.
  pub fn frame_request_data(
    &mut self,
    len: usize,
    end_stream: bool,
    head: &mut Vec<u8>,
    tail: &mut Vec<u8>,
  ) -> bool {
    self.request_written(len, end_stream);
    body::frame_data(self.request_framing, len, end_stream, head, tail)
  }

  pub fn encode_request_trailers(&mut self, trailers: &HeaderMap, out: &mut Vec<u8>) {
    self.request_written(0, true);
    body::encode_trailers(self.request_framing, trailers, self.enable_trailers, out);
  }

  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    self.eof |= end_stream;
    if matches!(self.state, ClientState::Closed) {
      return;
    }
    let mut data = data;
    if !self.buf.is_empty() {
      // A head that began in an earlier read has only its rest copied, so that what follows it
      // is lent.
      match matches!(self.state, ClientState::Head)
        .then(|| head_end(&self.buf, data))
        .flatten()
      {
        Some(end) => {
          self.buf.extend_from_slice(&data[.. end]);
          data = &data[end ..];
        },
        None => {
          self.buf.extend_from_slice(data);
          return;
        },
      }
    }
    // SAFETY: the bytes are decoded and what is left of them copied before this returns, and a
    // body shares them only through what Envoy hands over.
    self.lent = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(data) };
    while self.advance() {}
    if !self.lent.is_empty() {
      self.buf.extend_from_slice(self.lent);
    }
    self.lent = &[];
  }

  /// The bytes to decode from.
  fn input(&self) -> &[u8] {
    if self.buf.is_empty() {
      self.lent
    } else {
      &self.buf
    }
  }

  /// Drops `n` bytes decoded from where the bytes are.
  fn consume(&mut self, n: usize) {
    if self.buf.is_empty() {
      self.lent = &self.lent[n ..];
    } else {
      self.buf.drain(.. n);
      if !self.buf.is_empty() && !self.lent.is_empty() {
        // What is lent comes after what is left.
        self.buf.extend_from_slice(self.lent);
        self.lent = &[];
      }
    }
  }

  /// Whether the upstream switched protocols.
  pub fn upgraded(&self) -> bool {
    self.upgraded
  }

  /// Whether a response is in progress or bytes are buffered.
  pub fn is_idle(&self) -> bool {
    matches!(self.state, ClientState::Head)
      && self.buf.is_empty()
      && self.lent.is_empty()
      && self.pending.is_empty()
  }

  /// Whether the connection can carry another request: the last response allowed it and ended by
  /// its own framing, nothing else was read, and the last request was written whole.
  pub fn reusable(&self) -> bool {
    self.keep_alive && self.is_idle() && !self.eof && self.sent.is_empty() && self.request_owed == 0
  }

  /// Ends the connection's decoding with `e`, which is the next event.
  fn fail(&mut self, e: CodecError) -> bool {
    self.state = ClientState::Closed;
    self.buf.clear();
    self.lent = &[];
    self.pending.push_back(ClientEvent::Error(e));
    true
  }

  pub fn poll(&mut self) -> Option<ClientEvent> {
    loop {
      if let Some(e) = self.pending.pop_front() {
        return Some(merge_data(e, &mut self.pending));
      }
      if !self.advance() {
        return None;
      }
    }
  }

  /// Decodes what it can of the bytes into events, and returns whether that got anywhere.
  fn advance(&mut self) -> bool {
    {
      match &mut self.state {
        ClientState::Head => {
          if self.input().is_empty() {
            if self.eof && !self.sent.is_empty() {
              return self.fail(CodecError::PrematureClose);
            }
            return false;
          }
          let mut stack = [httparse::EMPTY_HEADER; STACK_HEADERS];
          let mut heap;
          let raw: &mut [httparse::Header<'_>] = if self.max_headers <= STACK_HEADERS {
            &mut stack[.. self.max_headers]
          } else {
            heap = vec![httparse::EMPTY_HEADER; self.max_headers];
            &mut heap
          };
          let input: &[u8] = if self.buf.is_empty() {
            self.lent
          } else {
            &self.buf
          };
          // `BalsaParser::execute`: a response begins with `H`.
          if input[0] != b'H' {
            return self.fail(CodecError::BadRequest("upstream.codec_error"));
          }
          // The status line is read as Balsa reads it, as soon as it is in and once the head is
          // all in; the headers as `httparse` reads them.
          let line_end = input.iter().position(|c| *c == b'\n');
          if line_end.is_some_and(|i| status_words(&input[.. i]).is_none()) {
            return self.fail(CodecError::BadRequest("upstream.codec_error"));
          }
          let parsed = match line_end {
            Some(i) => httparse::parse_headers(&input[i + 1 ..], raw).map(|s| match s {
              httparse::Status::Complete((n, headers)) => {
                httparse::Status::Complete((i + 1 + n, headers))
              },
              httparse::Status::Partial => httparse::Status::Partial,
            }),
            None => Ok(httparse::Status::Partial),
          };
          let (consumed, parsed_headers) = match parsed {
            Ok(httparse::Status::Complete((n, headers))) if n <= MAX_RESPONSE_HEADER_BYTES => {
              (n, headers)
            },
            Ok(httparse::Status::Partial) if input.len() <= MAX_RESPONSE_HEADER_BYTES => {
              if self.eof {
                // Envoy's codec reports a close in a response head as a protocol error.
                return self.fail(CodecError::BadRequest("upstream.codec_error"));
              }
              return false;
            },
            // A head of more bytes than a response's may take.
            Ok(_) => return self.fail(CodecError::BadRequest("upstream.codec_error")),
            Err(_) => {
              // Header lines that go on in the next are joined, as Envoy's codec joins them, and
              // the lone `\r`s of values are taken out once the head is all in, as Balsa refuses
              // none in a response and Envoy's codec takes every `\r` out of a value.
              let lent = std::mem::take(&mut self.lent);
              self.buf.extend_from_slice(lent);
              let folds = unfold(&mut self.buf);
              let from = self
                .buf
                .iter()
                .position(|c| *c == b'\n')
                .map_or(0, |i| i + 1);
              return match body::lone_crs(&self.buf, from) {
                Some(crs) if !crs.is_empty() => {
                  self.lengths = Some(balsa_lengths(raw_values(
                    &self.buf,
                    from,
                    b"content-length",
                  )));
                  self.balsa_chunked = Some(balsa_chunked(raw_values(
                    &self.buf,
                    from,
                    b"transfer-encoding",
                  )));
                  self.buf = body::without(&self.buf, &crs);
                  true
                },
                Some(_) | None if folds > 0 => true,
                Some(_) => self.fail(CodecError::BadRequest("upstream.codec_error")),
                None if self.eof || self.buf.len() > MAX_RESPONSE_HEADER_BYTES => {
                  self.fail(CodecError::BadRequest("upstream.codec_error"))
                },
                None => false,
              };
            },
          };
          let Some((http11, status)) = line_end.and_then(|i| status_line(&input[.. i])) else {
            return self.fail(CodecError::BadRequest("upstream.codec_error"));
          };
          let status = u32::from(status);
          let balsa_chunked = self.balsa_chunked.take();
          let lengths = self.lengths.take().unwrap_or_else(|| {
            balsa_lengths(
              parsed_headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
                .map(|h| h.value),
            )
          });
          let Ok(lengths) = lengths else {
            return self.fail(CodecError::BadRequest("upstream.codec_error"));
          };
          let mut headers = HeaderMap::new();
          headers.add_num(b":status", status);
          for h in parsed_headers.iter() {
            headers.add_response_header(h.name.as_bytes(), h.value);
          }
          self.consume(consumed);
          if status == 101 {
            if let Some(key) = self.sent.front().and_then(|r| r.websocket_key.as_ref()) {
              let accept = headers.get_all(b"sec-websocket-accept");
              if !upgrade::is_websocket(&headers)
                || accept.len() != 1
                || accept[0] != upgrade::compute_accept(key.as_bytes()).as_bytes()
              {
                return self.fail(CodecError::BadRequest("http1.invalid_websocket_handshake"));
              }
              // The accept answers a key the downstream never sent.
              headers.remove(b"sec-websocket-accept");
            }
          }
          // A length of nothing that Envoy's codec takes out still ends the response for Balsa.
          let mut no_length = false;
          if status < 200 || status == 204 {
            if headers.contains(b"transfer-encoding") {
              return self.fail(CodecError::BadRequest(
                "http1.transfer_encoding_not_allowed",
              ));
            }
            if let Some(cl) = headers.get(b"content-length") {
              if cl != b"0" {
                return self.fail(CodecError::BadRequest("http1.content_length_not_allowed"));
              }
              headers.remove(b"content-length");
              no_length = true;
            }
          }
          if (100 .. 200).contains(&status) && status != 101 {
            // `isSpecial1xx`: other informational responses are dropped.
            if matches!(status, 100 | 102 | 103 | 104) {
              self.pending.push_back(ClientEvent::Informational(headers));
            }
            return true;
          }
          let sent = self.sent.pop_front();
          let is_head = sent.as_ref().is_some_and(|r| r.head);
          let connect = sent
            .as_ref()
            .is_some_and(|r| r.connect && (200 .. 300).contains(&status));
          if connect || sent.is_some_and(|r| r.upgrade && upgrade::is_upgrade(&headers)) {
            // The upstream switched protocols: the rest is raw bytes, and the connection is
            // never reused.
            self.keep_alive = false;
            self.upgraded = true;
            self.pending.push_back(ClientEvent::Headers {
              headers,
              end_stream: false,
            });
            if self.input().is_empty() {
              self.pending.push_back(ClientEvent::Data {
                data: Body::default(),
                end_stream: false,
              });
            }
            self.state = ClientState::Body(
              if connect {
                BodyDecoder::raw_half_closed()
              } else {
                BodyDecoder::raw()
              },
            );
            return true;
          }
          let framing = match request_or_response_framing(&headers, false) {
            // A length Balsa reads as no number, whatever it came to once its `\r`s were out.
            Ok(Some(Framing::Length(_)))
              if matches!(lengths, Some(Length::Invalid(_) | Length::Overflow(_))) =>
            {
              Err(CodecError::BadRequest("http1.codec_error"))
            },
            // A coding that came to `chunked` only once its `\r`s were out is one Balsa does not
            // know, and does not refuse: the response is read to its close.
            Ok(Some(Framing::Chunked)) if balsa_chunked == Some(false) => Ok(None),
            framing => framing,
          };
          let framing = match framing {
            // No body follows, but Envoy's codec reads the headers that frame one all the same,
            Ok(_) if is_head || status == 204 || status == 304 || no_length => Framing::None,
            // but for the lengths of a 304, which Balsa does not read as numbers once they pass.
            Err(_) if status == 304 && !headers.contains(b"transfer-encoding") => Framing::None,
            Ok(Some(f)) => f,
            Ok(None) => Framing::UntilClose,
            Err(e) => return self.fail(e),
          };
          self.keep_alive = framing != Framing::UntilClose
            && if http11 {
              !headers.has_token(b"connection", b"close")
            } else {
              headers.has_token(b"connection", b"keep-alive")
            };
          if (no_length || status == 101) && !is_head && status != 204 {
            // `cannotHaveBody` holds of none under 200: Envoy's codec passes the headers on as of
            // a response with a body, which the length of nothing, or the end of an informational
            // response in Balsa, ends at once.
            self.pending.push_back(ClientEvent::Headers {
              headers,
              end_stream: false,
            });
            self.pending.push_back(ClientEvent::Data {
              data: Body::default(),
              end_stream: true,
            });
            return true;
          }
          let decoder = BodyDecoder::new(framing, self.enable_trailers).map(|d| {
            d.bounded(MAX_RESPONSE_HEADER_BYTES, self.max_headers)
              .taking_lone_crs()
          });
          self.pending.push_back(ClientEvent::Headers {
            headers,
            end_stream: decoder.is_none(),
          });
          if let Some(d) = decoder {
            self.state = ClientState::Body(d);
          }
          true
        },
        ClientState::Body(decoder) => {
          // A piece of a body only its length frames, when more of it is to come, goes on as it is.
          if self.buf.is_empty() && !self.eof {
            if self.lent.is_empty() {
              // Nothing to decode, and nothing ends.
              return false;
            }
            if decoder.take_within(self.lent.len()) {
              let data = Body::lent(std::mem::take(&mut self.lent));
              match self.pending.back_mut() {
                Some(ClientEvent::Data {
                  data: before,
                  end_stream: false,
                }) => before.append(data),
                _ => self.pending.push_back(ClientEvent::Data {
                  data,
                  end_stream: false,
                }),
              }
              return true;
            }
          }
          let decoded = if self.buf.is_empty() {
            decoder
              .decode_lent(self.lent, None, self.eof)
              .map(|(events, n)| {
                self.lent = &self.lent[n ..];
                events
              })
          } else {
            decoder.decode(&mut self.buf, self.eof)
          };
          match decoded {
            Ok(events) => {
              if decoder.is_done() {
                self.state = ClientState::Head;
              }
              if events.is_empty() {
                return false;
              }
              for e in events {
                push_merged(
                  &mut self.pending,
                  match e {
                    BodyEvent::Data { data, end_stream } => ClientEvent::Data { data, end_stream },
                    BodyEvent::Trailers(t) => ClientEvent::Trailers(t),
                  },
                );
              }
              true
            },
            Err(e) => self.fail(e),
          }
        },
        ClientState::Closed => false,
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::codec::random::{any_rest, damaged, fair_rest, one};

  #[test]
  fn status_lines_name_the_version_code_and_reason() {
    for (http10, status, line) in [
      (false, 200, &b"HTTP/1.1 200 OK\r\n"[..]),
      (true, 404, b"HTTP/1.0 404 Not Found\r\n"),
      (false, 799, b"HTTP/1.1 799 Unknown\r\n"),
      (false, 0, b"HTTP/1.1 0 Unknown\r\n"),
      (false, 1_000_000, b"HTTP/1.1 1000000 Unknown\r\n"),
    ] {
      let mut out = b"x".to_vec();
      write_status_line(http10, status, &mut out);
      assert_eq!(out[1 ..], *line, "{status}");
    }
  }

  fn drain(s: &mut Http1Server) -> Vec<ServerEvent> {
    std::iter::from_fn(|| s.poll()).collect()
  }

  fn keys(h: &HeaderMap) -> Vec<String> {
    h.iter()
      .map(|(k, v)| {
        format!(
          "{}={}",
          String::from_utf8_lossy(k),
          String::from_utf8_lossy(v)
        )
      })
      .collect()
  }

  #[test]
  fn get_request_headers_only() {
    let mut s = Http1Server::default();
    s.dispatch(
      b"GET /a?b HTTP/1.1\r\nHost: example.com\r\nX-Foo: bar\r\n\r\n",
      false,
    );
    let events = drain(&mut s);
    assert_eq!(events.len(), 1);
    let ServerEvent::Headers {
      stream,
      headers,
      end_stream,
    } = &events[0]
    else {
      panic!("{events:?}")
    };
    assert_eq!(*stream, 1);
    assert!(*end_stream);
    assert_eq!(
      keys(headers),
      vec![
        ":authority=example.com",
        ":path=/a?b",
        ":method=GET",
        "x-foo=bar"
      ]
    );
    assert!(s.request_complete());
  }

  fn decode(request: &[u8]) -> Result<Vec<String>, CodecError> {
    let mut s = Http1Server::default();
    s.dispatch(request, false);
    match drain(&mut s).into_iter().next() {
      Some(ServerEvent::Headers { headers, .. }) => Ok(keys(&headers)),
      Some(ServerEvent::Error(e)) => Err(e),
      other => panic!("{other:?}"),
    }
  }

  fn with(settings: &Http1Settings, request: &[u8]) -> (Http1Server, Vec<ServerEvent>) {
    let mut s = Http1Server::default();
    s.set_settings(settings.clone());
    s.dispatch(request, false);
    let events = drain(&mut s);
    (s, events)
  }

  fn head_keys(events: &[ServerEvent]) -> Result<Vec<String>, u32> {
    match events.first() {
      Some(ServerEvent::Headers { headers, .. }) => Ok(keys(headers)),
      Some(ServerEvent::Error(e)) => Err(e.status()),
      other => panic!("{other:?}"),
    }
  }

  fn encode(s: &mut Http1Server, response: &[(&str, &str)], end_stream: bool) -> String {
    let mut h = HeaderMap::new();
    for (k, v) in response {
      h.add(k.as_bytes(), v.as_bytes());
    }
    let mut out = Vec::new();
    s.encode_headers(1, &h, end_stream, &mut out);
    String::from_utf8(out).unwrap()
  }

  /// Envoy's codec frames no body of a response under 200, a 204 or a 304, and writes what it is
  /// given of one as it is; of a response to `HEAD`, nothing.
  #[test]
  fn bodies_of_responses_without_framing_go_out_as_they_are() {
    for (method, status, body) in [
      ("GET", "99", "hi"),
      ("GET", "1", "hi"),
      ("GET", "204", "hi"),
      ("GET", "304", "hi"),
      ("HEAD", "99", ""),
    ] {
      let (mut s, _) = with(
        &Http1Settings::default(),
        format!("{method} / HTTP/1.1\r\nhost: h\r\n\r\n").as_bytes(),
      );
      let head = encode(&mut s, &[(":status", status)], false);
      assert!(!head.contains("transfer-encoding"), "{head}");
      let mut out = Vec::new();
      s.encode_data(1, b"hi", true, &mut out);
      assert_eq!(out, body.as_bytes(), "{method} {status}");
    }
  }

  #[test]
  fn http10_requests_need_accept_http_10() {
    let accept = Http1Settings {
      accept_http_10: true,
      ..Default::default()
    };
    let request = b"GET / HTTP/1.0\r\nhost: h\r\n\r\n";
    let (s, events) = with(&Http1Settings::default(), request);
    assert_eq!(head_keys(&events), Err(426));
    assert!(s.is_closed());

    let (s, events) = with(&accept, request);
    assert_eq!(
      head_keys(&events),
      Ok(vec![
        ":authority=h".to_string(),
        ":path=/".to_string(),
        ":method=GET".to_string()
      ])
    );
    assert!(s.http10());
    assert!(
      !s.keep_alive(),
      "HTTP/1.0 closes unless asked to keep alive"
    );

    let (s, _) = with(
      &accept,
      b"GET / HTTP/1.0\r\nhost: h\r\nconnection: Keep-Alive\r\n\r\n",
    );
    assert!(s.keep_alive());

    let (_, events) = with(&accept, b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(
      head_keys(&events),
      Ok(vec![":path=/".to_string(), ":method=GET".to_string()]),
      "without a default host, the HCM rejects the request for its missing host"
    );
    let default_host = Http1Settings {
      default_host_for_http_10: b"d".to_vec(),
      ..accept.clone()
    };
    let (_, events) = with(&default_host, b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(
      head_keys(&events),
      Ok(vec![
        ":path=/".to_string(),
        ":method=GET".to_string(),
        ":authority=d".to_string()
      ])
    );
    let (_, events) = with(&default_host, b"GET http://a/ HTTP/1.0\r\n\r\n");
    assert!(head_keys(&events)
      .unwrap()
      .contains(&":authority=a".to_string()));
    let (s, _) = with(&default_host, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n");
    assert!(!s.http10());

    for version in ["HTTP/0.9", "HTTP/1.2", "HTTP/2.0"] {
      let request = format!("GET / {version}\r\nhost: h\r\n\r\n");
      let (s, events) = with(&accept, request.as_bytes());
      assert!(head_keys(&events).is_ok(), "{version}: {events:?}");
      assert!(s.http10(), "{version} is served as HTTP/1.0");
      let (_, events) = with(&Http1Settings::default(), request.as_bytes());
      assert_eq!(head_keys(&events), Err(426), "{version}");
    }
    // Envoy's codec asks for the upgrade once the head is read and its headers are checked.
    for version in ["HTTP/1.0", "HTTP/2.1"] {
      let partial = format!("GET / {version}\r\nhost: h\r\n");
      let (s, events) = with(&Http1Settings::default(), partial.as_bytes());
      assert!(events.is_empty() && !s.is_closed(), "{version}: {events:?}");
      let malformed = format!("GET / {version}\r\nno colon\r\n\r\n");
      let (_, events) = with(&Http1Settings::default(), malformed.as_bytes());
      assert_eq!(head_keys(&events), Err(400), "{version}");
    }
    assert_eq!(
      head_keys(&with(&accept, b"GET / HTTP/1.x\r\nhost: h\r\n\r\n").1),
      Err(400)
    );
  }

  #[test]
  fn http10_responses_end_with_the_connection_without_a_length() {
    let accept = Http1Settings {
      accept_http_10: true,
      ..Default::default()
    };
    let keep_alive = b"GET / HTTP/1.0\r\nhost: h\r\nconnection: keep-alive\r\n\r\n";
    let (mut s, _) = with(&accept, keep_alive);
    assert_eq!(
      encode(
        &mut s,
        &[(":status", "200"), ("content-length", "2")],
        false
      ),
      "HTTP/1.0 200 OK\r\ncontent-length: 2\r\n\r\n"
    );
    assert!(s.keep_alive());

    let (mut s, _) = with(&accept, keep_alive);
    assert_eq!(
      encode(&mut s, &[(":status", "200")], false),
      "HTTP/1.0 200 OK\r\n\r\n",
      "no chunked encoding"
    );
    assert!(!s.keep_alive());
    let mut out = Vec::new();
    s.encode_data(1, b"ab", false, &mut out);
    s.encode_data(1, b"", true, &mut out);
    assert_eq!(out, b"ab");
    s.on_stream_complete(1);
    assert!(s.is_closed());

    for (response, end_stream, wire) in [
      (
        &[(":status", "204")][..],
        true,
        "HTTP/1.0 204 No Content\r\n\r\n",
      ),
      (
        &[(":status", "200")][..],
        true,
        "HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n",
      ),
    ] {
      let (mut s, _) = with(&accept, keep_alive);
      assert_eq!(encode(&mut s, response, end_stream), wire);
      assert!(!s.keep_alive(), "{wire:?}");
    }

    let (mut s, _) = with(
      &accept,
      b"HEAD / HTTP/1.0\r\nhost: h\r\nconnection: keep-alive\r\n\r\n",
    );
    assert_eq!(
      encode(&mut s, &[(":status", "200")], false),
      "HTTP/1.0 200 OK\r\n\r\n"
    );
    let mut out = Vec::new();
    s.encode_data(1, b"ab", true, &mut out);
    assert!(out.is_empty());
  }

  #[test]
  fn custom_methods() {
    let allow = Http1Settings {
      allow_custom_methods: true,
      ..Default::default()
    };
    let request = b"FOO-BAR / HTTP/1.1\r\nhost: h\r\n\r\n";
    assert_eq!(
      head_keys(&with(&Http1Settings::default(), request).1),
      Err(400)
    );
    assert!(head_keys(&with(&allow, request).1)
      .unwrap()
      .contains(&":method=FOO-BAR".to_string()));
    let bad_version = b"FOO / HTTP/1.2\r\nhost: h\r\n\r\n";
    assert_eq!(
      head_keys(&with(&Http1Settings::default(), bad_version).1),
      Err(400)
    );
    assert_eq!(head_keys(&with(&allow, bad_version).1), Err(426));
    assert_eq!(
      head_keys(&with(&allow, b"F(O / HTTP/1.1\r\nhost: h\r\n\r\n").1),
      Err(400),
      "a method must be a token"
    );
  }

  #[test]
  fn absolute_urls_can_be_paths() {
    let deny = Http1Settings {
      allow_absolute_url: false,
      ..Default::default()
    };
    assert_eq!(
      head_keys(&with(&deny, b"GET http://a/b HTTP/1.1\r\nhost: h\r\n\r\n").1),
      Ok(vec![
        ":authority=h".to_string(),
        ":path=http://a/b".to_string(),
        ":method=GET".to_string()
      ])
    );
    assert_eq!(
      head_keys(&with(&deny, b"GET ftp://a/b HTTP/1.1\r\nhost: h\r\n\r\n").1).map(|k| k[1].clone()),
      Ok(":path=ftp://a/b".to_string()),
      "the scheme is not checked either"
    );
  }

  #[test]
  fn chunked_requests_with_a_length() {
    let allow = Http1Settings {
      allow_chunked_length: true,
      ..Default::default()
    };
    let request = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\ntransfer-encoding: \
      chunked\r\n\r\n1\r\na\r\n0\r\n\r\n";
    assert_eq!(
      head_keys(&with(&Http1Settings::default(), request).1),
      Err(400)
    );
    let (_, events) = with(&allow, request);
    assert_eq!(
      head_keys(&events),
      Ok(vec![
        ":authority=h".to_string(),
        ":path=/".to_string(),
        ":method=POST".to_string(),
        "transfer-encoding=chunked".to_string()
      ])
    );
    assert!(matches!(&events[1], ServerEvent::Data { data, .. } if data == b"a"));
    assert_eq!(
      head_keys(
        &with(
          &allow,
          b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 1\r\ntransfer-encoding: gzip\r\n\r\n"
        )
        .1
      ),
      Err(400),
      "only a chunked request may have a length"
    );
  }

  #[test]
  fn proper_case_header_keys() {
    let proper = Http1Settings {
      proper_case_header_keys: true,
      enable_trailers: true,
      ..Default::default()
    };
    let (mut s, _) = with(&proper, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n");
    assert_eq!(
      encode(
        &mut s,
        &[(":status", "200"), ("x-foo_bar", "1"), ("a1b-2c", "2")],
        false
      ),
      "HTTP/1.1 200 OK\r\nX-Foo_Bar: 1\r\nA1b-2c: 2\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let mut t = HeaderMap::new();
    t.add(b"x-t", b"1");
    let mut out = Vec::new();
    s.encode_trailers(1, &t, &mut out);
    // Envoy's codec formats no trailer.
    assert_eq!(out, b"0\r\nx-t: 1\r\n\r\n");
  }

  #[test]
  fn the_keys_a_request_came_with_go_upstream() {
    let request: &[u8] = b"POST /p HTTP/1.1\r\nHost: h\r\nX-Foo: 1\r\nx-bar: 2\r\nX-Bar: \
                           3\r\nUser-Agent: u\r\nSec-WebSocket-Version: 13\r\nContent-Length: \
                           0\r\n\r\n";
    let upstream = |settings: &Http1Settings, end_stream: bool, change: &dyn Fn(&mut HeaderMap)| {
      let (_, events) = with(settings, request);
      let Some(ServerEvent::Headers { mut headers, .. }) = events.into_iter().next() else {
        panic!();
      };
      // The names of the map are in lower case, as without the kept keys.
      assert!(keys(&headers).contains(&"x-foo=1".to_string()));
      change(&mut headers);
      let mut out = Vec::new();
      Http1Client::default().encode_request_headers(&headers, end_stream, &mut out);
      String::from_utf8(out).unwrap()
    };
    // Without the formatter, the keys go out in lower case.
    assert_eq!(
      upstream(&Http1Settings::default(), true, &|_| {}),
      "POST /p HTTP/1.1\r\nhost: h\r\nx-foo: 1\r\nx-bar: 2\r\nx-bar: 3\r\nuser-agent: \
       u\r\nsec-websocket-version: 13\r\ncontent-length: 0\r\n\r\n"
    );
    // With it they go out as the first of each name came, and those that did not come as they
    // are.
    let preserve = Http1Settings {
      preserve_header_key_case: Some(false),
      ..Default::default()
    };
    assert_eq!(
      upstream(&preserve, true, &|h| {
        h.add(b"x-added", b"a");
        h.remove(b"x-foo");
        h.add(b"x-foo", b"again");
      }),
      "POST /p HTTP/1.1\r\nHost: h\r\nx-bar: 2\r\nx-bar: 3\r\nUser-Agent: \
       u\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nx-added: a\r\nX-Foo: again\r\n\r\n"
    );
    // The headers the codec adds are formatted too: those for the framing and the WebSocket key.
    let proper = Http1Settings {
      preserve_header_key_case: Some(true),
      ..Default::default()
    };
    assert_eq!(
      upstream(&proper, false, &|h| {
        h.remove(b"content-length");
        h.add(b"x-added", b"a");
      }),
      "POST /p HTTP/1.1\r\nHost: h\r\nX-Foo: 1\r\nx-bar: 2\r\nx-bar: 3\r\nUser-Agent: \
       u\r\nSec-WebSocket-Version: 13\r\nX-Added: a\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    assert_eq!(
      upstream(&proper, true, &|h| {
        h.remove(b"content-length");
      }),
      "POST /p HTTP/1.1\r\nHost: h\r\nX-Foo: 1\r\nx-bar: 2\r\nx-bar: 3\r\nUser-Agent: \
       u\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n"
    );
    let websocket = upstream(&proper, false, &|h| {
      h.set_in_place(b":method", b"GET");
      h.remove(b"content-length");
      h.add(b"upgrade", b"websocket");
      h.add(b"connection", b"upgrade");
    });
    assert!(websocket.contains("\r\nSec-Websocket-Key: "), "{websocket}");
    assert!(websocket.contains("\r\nUpgrade: websocket\r\nConnection: upgrade\r\n"));
  }

  #[test]
  fn control_characters_in_a_head_or_trailers_are_invalid_characters() {
    let invalid = Err(CodecError::BadRequest("http1.invalid_characters"));
    for request in [
      &b"GET / HTTP/1.1\r\nhost: h\r\nx: a\x01b\r\n\r\n"[..],
      b"GET / HTTP/1.1\r\nhost: h\r\nx: a\x7fb\r\n\r\n",
      b"GET / HTTP/1.1\r\nhost: h\r\nx\x0by: v\r\n\r\n",
      b"GET /a\x00b HTTP/1.1\r\nhost: h\r\n\r\n",
      b"G\x01T / HTTP/1.1\r\nhost: h\r\n\r\n",
      // Before any other error the parser finds.
      b"GET / HTTP/1.1\r\nx(y: v\r\nhost: h\r\nx: \x01\r\n\r\n",
    ] {
      assert_eq!(decode(request), invalid, "{request:?}");
    }
    // Not after the head, and not tabs or bytes past ASCII.
    let codec_error = Err(CodecError::BadRequest("http1.codec_error"));
    assert_eq!(decode(b"GET / HTTP/1.1\r\nx(y: v\r\n\r\n\x01"), codec_error);
    assert!(decode(b"GET / HTTP/1.1\r\nhost: h\r\nx: a\tb\x80\xff\r\n\r\n").is_ok());
    for trailers in [&b"x: a\x01b\r\n\r\n"[..], b"x\x01y: v\r\n\r\n"] {
      let mut request =
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n0\r\n".to_vec();
      request.extend_from_slice(trailers);
      let mut s = Http1Server::default();
      s.dispatch(&request, false);
      let errors: Vec<_> = drain(&mut s)
        .into_iter()
        .filter_map(|e| match e {
          ServerEvent::Error(e) => Some(e),
          _ => None,
        })
        .collect();
      assert_eq!(
        errors,
        [CodecError::BadRequest("http1.invalid_characters")],
        "{trailers:?}"
      );
    }
  }

  #[test]
  fn https_urls_on_a_plaintext_connection_are_forbidden_when_the_scheme_is_validated() {
    let validate = Http1Settings {
      validate_scheme: true,
      ..Default::default()
    };
    let forbidden = Some(CodecError::Forbidden(
      "http1.https_url_on_plaintext_connection",
    ));
    let first_error = |events: Vec<ServerEvent>| {
      events.into_iter().find_map(|e| match e {
        ServerEvent::Error(e) => Some(e),
        _ => None,
      })
    };
    for url in ["https://h/", "HTTPS://h/"] {
      let request = format!("GET {url} HTTP/1.1\r\nhost: h\r\n\r\n");
      let (_, events) = with(&validate, request.as_bytes());
      assert_eq!(first_error(events), forbidden, "{url}");
      // Not checked unless asked, and not on a connection with TLS.
      let (_, events) = with(&Http1Settings::default(), request.as_bytes());
      assert_eq!(first_error(events), None, "{url}");
      let mut s = Http1Server::default();
      s.set_settings(validate.clone());
      s.set_tls(true);
      s.dispatch(request.as_bytes(), false);
      assert_eq!(first_error(drain(&mut s)), None, "{url}");
    }
    for request in [
      &b"GET http://h/ HTTP/1.1\r\nhost: h\r\n\r\n"[..],
      b"CONNECT h:443 HTTP/1.1\r\nhost: h:443\r\n\r\n",
    ] {
      let (_, events) = with(&validate, request);
      assert_eq!(first_error(events), None);
    }
  }

  #[test]
  fn a_dropped_key_is_not_kept() {
    let mut s = Http1Server::default();
    s.set_settings(Http1Settings {
      preserve_header_key_case: Some(false),
      ..Default::default()
    });
    s.set_underscore_action(UnderscoreAction::Drop);
    s.dispatch(
      b"GET / HTTP/1.1\r\nHost: h\r\nX_Under: 1\r\nX-Kept: 2\r\n\r\n",
      false,
    );
    let Some(ServerEvent::Headers { mut headers, .. }) = drain(&mut s).into_iter().next() else {
      panic!();
    };
    headers.add(b"x_under", b"added");
    let mut out = Vec::new();
    Http1Client::default().encode_request_headers(&headers, true, &mut out);
    assert_eq!(
      String::from_utf8(out).unwrap(),
      "GET / HTTP/1.1\r\nHost: h\r\nX-Kept: 2\r\nx_under: added\r\n\r\n"
    );
  }

  #[test]
  fn proxy_connection_close_closes_the_connection() {
    let (s, _) = with(
      &Http1Settings::default(),
      b"GET / HTTP/1.1\r\nhost: h\r\nproxy-connection: Close\r\n\r\n",
    );
    assert!(!s.keep_alive());
  }

  #[test]
  fn repeated_inline_headers_are_joined() {
    assert_eq!(
      decode(
        b"GET / HTTP/1.1\r\nHost: a\r\nx-a: 1\r\nUser-Agent: u\r\nx-a: 2\r\nuser-agent: v\r\n\r\n"
      ),
      Ok(vec![
        ":authority=a".to_string(),
        ":path=/".to_string(),
        ":method=GET".to_string(),
        "x-a=1".to_string(),
        "user-agent=u,v".to_string(),
        "x-a=2".to_string(),
      ])
    );
  }

  #[test]
  fn absolute_urls_replace_the_authority() {
    assert_eq!(
      decode(b"GET http://u@Other.com:8080/a?b HTTP/1.1\r\nHost: x\r\nx-a: 1\r\n\r\n"),
      Ok(vec![
        ":authority=Other.com:8080".to_string(),
        ":scheme=http".to_string(),
        ":path=/a?b".to_string(),
        ":method=GET".to_string(),
        "x-a=1".to_string(),
      ])
    );
    assert_eq!(
      decode(b"GET HTTPS://b.com HTTP/1.1\r\n\r\n"),
      Ok(vec![
        ":authority=b.com".to_string(),
        ":scheme=https".to_string(),
        ":path=/".to_string(),
        ":method=GET".to_string(),
      ])
    );
    assert_eq!(
      decode(b"OPTIONS * HTTP/1.1\r\nhost: h\r\n\r\n").unwrap()[1],
      ":path=*"
    );
  }

  #[test]
  fn request_line_errors() {
    use CodecError::*;
    for (request, expected) in [
      (
        &b"FOO / HTTP/1.1\r\nhost: h\r\n\r\n"[..],
        BadRequest("http1.codec_error"),
      ),
      (
        b"get / HTTP/1.1\r\nhost: h\r\n\r\n",
        BadRequest("http1.codec_error"),
      ),
      (
        b"GET abc HTTP/1.1\r\nhost: h\r\n\r\n",
        BadRequest("http1.codec_error"),
      ),
      (
        b"GET /\xc3\xa9 HTTP/1.1\r\nhost: h\r\n\r\n",
        BadRequest("http1.codec_error"),
      ),
      (
        b"GET ftp://a/ HTTP/1.1\r\nhost: h\r\n\r\n",
        BadRequest("http1.invalid_scheme"),
      ),
      (
        b"GET ftp://a/ HTTP/1.0\r\nhost: h\r\n\r\n",
        BadRequest("http1.invalid_scheme"),
      ),
      (
        b"GET http:///a HTTP/1.1\r\nhost: h\r\n\r\n",
        BadRequest("http1.invalid_url"),
      ),
      (
        b"GET * HTTP/1.1\r\nhost: h\r\n\r\n",
        BadRequest("http1.invalid_url"),
      ),
      (
        b"GET / HTTP/1.0\r\nhost: h\r\n\r\n",
        UpgradeRequired("low_version"),
      ),
      (
        b"GET / HTTP/1.2\r\nhost: h\r\n\r\n",
        UpgradeRequired("low_version"),
      ),
      (b"GET / HTTP/2.0\r\n\r\n", UpgradeRequired("low_version")),
      (b"FOO / HTTP/1.2\r\n\r\n", BadRequest("http1.codec_error")),
      (b"GET / HTTP/1.10\r\n\r\n", BadRequest("http1.codec_error")),
      (b"GET / HTTPS/1.1\r\n\r\n", BadRequest("http1.codec_error")),
      (
        b"GET / HTTP/1.1\r\nhost: a/b\r\n\r\n",
        BadRequest("http.invalid_authority"),
      ),
      // More than one `Host`, the same one too, and one with userinfo.
      (
        b"GET / HTTP/1.1\r\nhost: a\r\nHost: b\r\n\r\n",
        BadRequest("http.invalid_authority"),
      ),
      (
        b"GET / HTTP/1.1\r\nhost: a\r\nhost: a\r\n\r\n",
        BadRequest("http.invalid_authority"),
      ),
      (
        b"GET http://b/ HTTP/1.1\r\nhost: a\r\nhost: a\r\n\r\n",
        BadRequest("http.invalid_authority"),
      ),
      (
        b"GET / HTTP/1.1\r\nhost: user@a\r\n\r\n",
        BadRequest("http.invalid_authority"),
      ),
      (
        b"GET / HTTP/1.1\r\nhost: user:pw@a:80\r\n\r\n",
        BadRequest("http.invalid_authority"),
      ),
    ] {
      assert_eq!(
        decode(request),
        Err(expected),
        "{}",
        String::from_utf8_lossy(request)
      );
    }
  }

  #[test]
  fn post_with_content_length_in_two_reads() {
    let mut s = Http1Server::default();
    s.dispatch(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhe",
      false,
    );
    let events = drain(&mut s);
    assert!(matches!(
      events[0],
      ServerEvent::Headers {
        end_stream: false,
        ..
      }
    ));
    assert_eq!(
      events[1],
      ServerEvent::Data {
        stream: 1,
        data: b"he".to_vec().into(),
        end_stream: false,
        more: false
      }
    );
    assert!(!s.request_complete());
    s.dispatch(b"llo", false);
    assert_eq!(
      drain(&mut s),
      vec![
        ServerEvent::Data {
          stream: 1,
          data: b"llo".to_vec().into(),
          end_stream: false,
          more: false
        },
        ServerEvent::Data {
          stream: 1,
          data: Body::default(),
          end_stream: true,
          more: false
        }
      ]
    );
    assert!(s.request_complete());
  }

  #[test]
  fn zero_content_length_ends_on_headers() {
    let mut s = Http1Server::default();
    s.dispatch(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 0\r\n\r\n",
      false,
    );
    assert!(matches!(
      drain(&mut s)[0],
      ServerEvent::Headers {
        end_stream: true,
        ..
      }
    ));
  }

  #[test]
  fn chunked_request_with_trailers() {
    let input =
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-t: \
                  1\r\n\r\n";
    let mut s = Http1Server::default();
    s.dispatch(input, false);
    let events = drain(&mut s);
    assert!(
      matches!(&events[2], ServerEvent::Data { data, end_stream: true, .. } if data.is_empty()),
      "trailers are dropped by default: {events:?}"
    );

    let mut s = Http1Server::default();
    s.set_enable_trailers(true);
    s.dispatch(input, false);
    let events = drain(&mut s);
    assert_eq!(events.len(), 3);
    let ServerEvent::Headers { headers, .. } = &events[0] else {
      panic!()
    };
    assert_eq!(headers.get(b"transfer-encoding"), Some(&b"chunked"[..]));
    assert!(
      matches!(&events[1], ServerEvent::Data { data, end_stream: false, .. } if data == b"abc")
    );
    assert!(matches!(&events[2], ServerEvent::Trailers { .. }));
  }

  #[test]
  fn pipelined_requests_wait_for_completion() {
    let mut s = Http1Server::default();
    s.dispatch(
      b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nGET /2 HTTP/1.1\r\nhost: h\r\n\r\n",
      false,
    );
    assert_eq!(drain(&mut s).len(), 1);
    assert!(s.poll().is_none());
    s.on_stream_complete(1);
    let events = drain(&mut s);
    assert!(matches!(events[0], ServerEvent::Headers { stream: 2, .. }));
    s.on_stream_complete(2);
    assert!(s.is_idle());
    assert!(s.keep_alive());
  }

  /// Runs `f` with `read` lent from `source`, which Envoy hands over when asked.
  fn lending<R>(source: crate::body::ReadSource, read: &[u8], f: impl FnOnce() -> R) -> (R, u32) {
    lending_reads(source, &[read], f)
  }

  /// `lending`, with a read in the pieces Envoy has it in.
  fn lending_reads<R>(
    source: crate::body::ReadSource,
    reads: &[&[u8]],
    f: impl FnOnce() -> R,
  ) -> (R, u32) {
    let mut connection = crate::downstream::tests::FakeConnection {
      read: Some((
        source,
        reads
          .iter()
          .map(|r| (r.as_ptr() as usize, r.len()))
          .collect(),
      )),
      ..Default::default()
    };
    let spans: Vec<(*const u8, usize)> = reads.iter().map(|r| (r.as_ptr(), r.len())).collect();
    let r = crate::downstream::scoped(&mut connection, || crate::body::lend(source, &spans, f));
    (r, connection.reads_taken)
  }

  /// The body bytes of `events`, and whether each piece shares `read`.
  fn shared_pieces(events: &[ServerEvent], read: &[u8]) -> Vec<(Vec<u8>, bool)> {
    let range = read.as_ptr_range();
    events
      .iter()
      .filter_map(|e| match e {
        ServerEvent::Data { data, .. } if !data.is_empty() => Some((
          data.to_vec(),
          matches!(data, Body::Shared(b) if range.contains(&b.as_ptr())),
        )),
        _ => None,
      })
      .collect()
  }

  #[test]
  fn a_request_body_in_a_lent_read_shares_it() {
    use crate::body::ReadSource::Downstream;
    let read = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody".to_vec();
    let mut s = Http1Server::default();
    let (events, taken) = lending(Downstream, &read, || {
      s.dispatch(&read, false);
      let events = drain(&mut s);
      s.settle();
      events
    });
    assert_eq!(taken, 1);
    assert!(matches!(events[0], ServerEvent::Headers { stream: 1, .. }));
    assert_eq!(shared_pieces(&events, &read), [(b"body".to_vec(), true)]);
    assert!(matches!(
      events.last(),
      Some(ServerEvent::Data {
        end_stream: true,
        ..
      })
    ));
    assert!(!s.is_idle());
    s.on_stream_complete(1);
    assert!(s.is_idle());
  }

  /// The body bytes of `events`, piece by piece, with the read each piece shares, if any.
  fn request_pieces(events: &[ServerEvent], reads: &[&[u8]]) -> Vec<Vec<(String, Option<usize>)>> {
    events
      .iter()
      .filter_map(|e| match e {
        ServerEvent::Data { data, .. } if !data.is_empty() => Some(
          data
            .parts()
            .map(|p| {
              let read = reads
                .iter()
                .position(|r| r.as_ptr_range().contains(&p.as_ptr()));
              (String::from_utf8_lossy(p).into_owned(), read)
            })
            .collect(),
        ),
        _ => None,
      })
      .collect()
  }

  fn server_kinds(events: &[ServerEvent]) -> Vec<String> {
    events
      .iter()
      .map(|e| match e {
        ServerEvent::Headers { stream, .. } => format!("headers({stream})"),
        ServerEvent::Data {
          data, end_stream, ..
        } => format!("data({},{end_stream})", data.len()),
        ServerEvent::Trailers { .. } => "trailers".to_string(),
        other => format!("{other:?}"),
      })
      .collect()
  }

  #[test]
  fn a_request_body_cut_short_by_a_close_in_a_read_of_pieces_fails_after_what_came() {
    use crate::body::ReadSource::Downstream;
    let head = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 20\r\n\r\nabcd".to_vec();
    let (efgh, ijkl) = (b"efgh".to_vec(), b"ijkl".to_vec());
    let reads: [&[u8]; 3] = [&head, &efgh, &ijkl];
    let mut s = Http1Server::default();
    let (events, _) = lending_reads(Downstream, &reads, || {
      s.dispatch(&head, false);
      s.dispatch(&efgh, false);
      s.dispatch(&ijkl, true);
      let events = drain(&mut s);
      s.settle();
      events
    });
    let kinds = server_kinds(&events);
    assert_eq!(kinds[.. 2], ["headers(1)", "data(12,false)"], "{kinds:?}");
    assert_eq!(kinds.len(), 3, "{kinds:?}");
    assert!(kinds[2].starts_with("Error"), "{kinds:?}");
    assert_eq!(
      request_pieces(&events, &reads),
      [vec![
        ("abcd".to_string(), Some(0)),
        ("efgh".to_string(), Some(1)),
        ("ijkl".to_string(), Some(2))
      ]]
    );
  }

  #[test]
  fn a_request_body_read_at_once_comes_up_as_one_in_the_pieces_it_was_read_in() {
    use crate::body::ReadSource::Downstream;
    let decode = |reads: &[&[u8]], trailers: bool| {
      let mut s = Http1Server::default();
      s.set_enable_trailers(trailers);
      let joins = crate::body::joins();
      let (events, _) = lending_reads(Downstream, reads, || {
        for r in reads {
          s.dispatch(r, false);
        }
        let events = drain(&mut s);
        s.settle();
        events
      });
      assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
      let pieces = request_pieces(&events, reads);
      (server_kinds(&events), pieces, s)
    };
    let head = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 12\r\n\r\nabcd".to_vec();
    let (efgh, ijkl) = (b"efgh".to_vec(), b"ijkl".to_vec());
    let (kinds, pieces, mut s) = decode(&[&head, &efgh, &ijkl], false);
    // The end comes on its own, as Envoy's codec passes it on.
    assert_eq!(kinds, ["headers(1)", "data(12,false)", "data(0,true)"]);
    assert_eq!(
      pieces,
      [vec![
        ("abcd".to_string(), Some(0)),
        ("efgh".to_string(), Some(1)),
        ("ijkl".to_string(), Some(2))
      ]]
    );
    s.on_stream_complete(1);
    assert!(s.is_idle());

    let head =
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n4\r\nabcd\r\n".to_vec();
    let rest = b"3\r\nefg\r\n0\r\nx: y\r\n\r\n".to_vec();
    let (kinds, pieces, _) = decode(&[&head, &rest], true);
    assert_eq!(kinds, ["headers(1)", "data(7,false)", "trailers"]);
    assert_eq!(
      pieces,
      [vec![
        ("abcd".to_string(), Some(0)),
        ("efg".to_string(), Some(1))
      ]]
    );

    // A head in pieces is read whole; the body after it is still shared.
    let (start, end) = (
      b"POST / HTTP/1.1\r\nhost: h\r\n".to_vec(),
      b"content-length: 4\r\n\r\nab".to_vec(),
    );
    let cd = b"cd".to_vec();
    let (kinds, pieces, _) = decode(&[&start, &end, &cd], false);
    assert_eq!(kinds, ["headers(1)", "data(4,false)", "data(0,true)"]);
    assert_eq!(
      pieces,
      [vec![
        ("ab".to_string(), Some(1)),
        ("cd".to_string(), Some(2))
      ]]
    );

    // A body does not run into the next request, which waits for the first to complete.
    let first = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nab".to_vec();
    let second = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\ncd".to_vec();
    let (kinds, pieces, mut s) = decode(&[&first, &second], false);
    assert_eq!(kinds, ["headers(1)", "data(2,false)", "data(0,true)"]);
    assert_eq!(pieces, [vec![("ab".to_string(), Some(0))]]);
    s.on_stream_complete(1);
    assert_eq!(
      server_kinds(&drain(&mut s)),
      ["headers(2)", "data(2,false)", "data(0,true)"]
    );

    // A bad head in pieces fails the connection once, and what comes after is not read.
    let bad = b"BAD\x01 / HTTP/1.1\r\n\r\n".to_vec();
    let more = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nab".to_vec();
    let (kinds, pieces, s) = decode(&[&bad, &more], false);
    assert_eq!(kinds.len(), 1, "{kinds:?}");
    assert!(kinds[0].starts_with("Error"), "{kinds:?}");
    assert!(pieces.is_empty());
    assert!(s.is_closed());

    // Without a body, what follows a head waits for the request to complete.
    let get = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n".to_vec();
    let next = b"GET /next HTTP/1.1\r\nhost: h\r\n\r\n".to_vec();
    let (kinds, _, mut s) = decode(&[&get, &next], false);
    assert_eq!(kinds, ["headers(1)"]);
    s.on_stream_complete(1);
    assert_eq!(server_kinds(&drain(&mut s)), ["headers(2)"]);
  }

  #[test]
  fn a_body_that_waits_keeps_what_envoy_read_for_it_rather_than_copying_it() {
    use crate::body::ReadSource::Downstream;
    let mut s = Http1Server::default();
    let first = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 6\r\n\r\nab".to_vec();
    let (head, taken) = lending(Downstream, &first, || {
      s.dispatch(&first, false);
      // The stream waits after its head, as for its upstream connection.
      let head = s.poll();
      s.settle();
      head
    });
    assert!(matches!(head, Some(ServerEvent::Headers { stream: 1, .. })));
    assert_eq!(taken, 1, "what is left of the read is handed over");
    let second = b"cd".to_vec();
    let (_, taken) = lending(Downstream, &second, || {
      s.dispatch(&second, false);
      s.settle();
    });
    assert_eq!(taken, 1);
    let third = b"ef".to_vec();
    let (events, _) = lending(Downstream, &third, || {
      s.dispatch(&third, false);
      let events = drain(&mut s);
      s.settle();
      events
    });
    let reads = [&first[first.len() - 2 ..], &second[..], &third[..]];
    // What waited goes on as one, in the pieces it was read in.
    let bodies: Vec<&Body> = events
      .iter()
      .filter_map(|e| match e {
        ServerEvent::Data { data, .. } if !data.is_empty() => Some(data),
        _ => None,
      })
      .collect();
    assert_eq!(bodies.len(), 1, "{events:?}");
    let pieces: Vec<&[u8]> = bodies[0].parts().collect();
    assert_eq!(pieces.len(), reads.len(), "{events:?}");
    for (piece, read) in pieces.iter().zip(reads) {
      assert_eq!(&piece[..], read);
      assert_eq!(piece.as_ptr(), read.as_ptr(), "{piece:?} is not shared");
    }
    assert!(matches!(
      events.last(),
      Some(ServerEvent::Data {
        end_stream: true,
        ..
      })
    ));
    s.on_stream_complete(1);
    assert!(s.is_idle());
  }

  /// `events` with the data of each stretch of them joined.
  fn summary(events: &[ServerEvent]) -> Vec<String> {
    let mut out = Vec::new();
    let mut data = Vec::new();
    let flush = |data: &mut Vec<u8>, out: &mut Vec<String>, end: bool| {
      if !data.is_empty() || end {
        out.push(format!(
          "data {:?} end={end}",
          String::from_utf8_lossy(data)
        ));
        data.clear();
      }
    };
    for e in events {
      if let ServerEvent::Data {
        data: d,
        end_stream,
        ..
      } = e
      {
        data.extend_from_slice(d);
        if *end_stream {
          flush(&mut data, &mut out, true);
        }
        continue;
      }
      flush(&mut data, &mut out, false);
      out.push(match e {
        ServerEvent::Headers { stream, .. } => format!("headers {stream}"),
        ServerEvent::Trailers { trailers, .. } => format!("trailers {:?}", keys(trailers)),
        ServerEvent::Error(e) => format!("error {e:?}"),
        ServerEvent::Data { .. } => unreachable!(),
      });
    }
    flush(&mut data, &mut out, false);
    out
  }

  #[test]
  fn a_body_read_while_its_stream_waits_is_read_as_it_is_at_once() {
    let requests: [(&[u8], bool); 6] = [
      (b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 6\r\n\r\nabcdef", false),
      (b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 6\r\n\r\nabcd", true),
      (
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n",
        false,
      ),
      (
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\nzz\r\n",
        false,
      ),
      (
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n",
        true,
      ),
      (
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nabGET /2 HTTP/1.1\r\nhost: h\r\n\r\n",
        false,
      ),
    ];
    // Each read is a copy that goes away once the codec settles, as Envoy's read does.
    let run = |reads: &[&[u8]], eof: bool| {
      let mut s = Http1Server::default();
      let mut events = Vec::new();
      for (i, read) in reads.iter().enumerate() {
        let read = read.to_vec();
        let last = i + 1 == reads.len();
        s.dispatch(&read, eof && last);
        if last {
          events.extend(drain(&mut s));
        } else if i == 0 {
          // The stream waits after its head, as for its upstream connection.
          events.extend(s.poll());
        }
        s.settle();
      }
      s.on_stream_complete(1);
      events.extend(drain(&mut s));
      summary(&events)
    };
    for (input, eof) in requests {
      let head = input.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
      let whole = run(&[input], eof);
      for a in head .. input.len() {
        for b in a ..= input.len() {
          let reads = [&input[.. a], &input[a .. b], &input[b ..]];
          let got = run(&reads, eof);
          let context = format!("{:?} read as {reads:?}", String::from_utf8_lossy(input));
          if whole.last().is_some_and(|e| e.starts_with("error")) {
            // As in Envoy, a malformed body drops what was read of it with the error, but not
            // what came in reads before.
            assert_eq!(got.first(), whole.first(), "{context}");
            assert_eq!(got.last(), whole.last(), "{context}");
            assert!(got.len() <= whole.len() + 1, "{got:?} {context}");
          } else {
            assert_eq!(got, whole, "{context}");
          }
        }
      }
    }
  }

  #[test]
  fn a_head_split_across_reads_has_only_its_head_copied() {
    use crate::body::ReadSource::Downstream;
    let mut s = Http1Server::default();
    let first = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-le".to_vec();
    let (events, taken) = lending(Downstream, &first, || {
      s.dispatch(&first, false);
      let events = drain(&mut s);
      s.settle();
      events
    });
    assert!(events.is_empty());
    assert_eq!(taken, 0);
    drop(first);
    let second = b"ngth: 3\r\n\r\nabc".to_vec();
    let (events, taken) = lending(Downstream, &second, || {
      s.dispatch(&second, false);
      let events = drain(&mut s);
      s.settle();
      events
    });
    assert_eq!(taken, 1);
    assert_eq!(request_path(&events), "/");
    assert_eq!(shared_pieces(&events, &second), [(b"abc".to_vec(), true)]);
  }

  #[test]
  fn a_head_that_seems_to_end_early_goes_on_in_the_lent_read() {
    let mut s = Http1Server::default();
    // Empty lines before a request line are skipped, so the first empty line does not end it.
    s.dispatch(b"\r\n", false);
    s.settle();
    assert!(drain(&mut s).is_empty());
    let rest = b"\r\nGET /x HTTP/1.1\r\nhost: h\r\n\r\n".to_vec();
    s.dispatch(&rest, false);
    let events = drain(&mut s);
    s.settle();
    drop(rest);
    assert_eq!(request_path(&events), "/x");
    s.on_stream_complete(1);
    assert!(s.is_idle());
  }

  #[test]
  fn what_is_left_of_a_lent_read_is_kept() {
    let mut s = Http1Server::default();
    let read = b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nGET /2 HTTP/1.1\r\nho".to_vec();
    s.dispatch(&read, false);
    assert_eq!(drain(&mut s).len(), 1);
    s.settle();
    drop(read);
    s.on_stream_complete(1);
    assert!(drain(&mut s).is_empty());
    s.dispatch(b"st: h\r\n\r\n", false);
    let events = drain(&mut s);
    s.settle();
    assert_eq!(request_path(&events), "/2");
  }

  /// A request that came while the body before it was not read is read before what comes after
  /// it, as the client sent them.
  #[test]
  fn what_is_kept_is_read_before_what_comes_after_it() {
    let mut s = Http1Server::default();
    // The read goes away with the body in it not read, as while the connection waits for its
    // upstream.
    s.dispatch(
      b"POST /1 HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\nbody",
      false,
    );
    assert!(matches!(
      s.poll(),
      Some(ServerEvent::Headers { stream: 1, .. })
    ));
    s.settle();
    s.dispatch(b"GET /2 HTTP/1.1\r\nhost: h\r\n\r\n", false);
    s.settle();
    // The body is read, and more comes before the response ends.
    drain(&mut s);
    s.dispatch(b"GET /3 HTTP/1.1\r\n", false);
    s.settle();
    s.on_stream_complete(1);
    let events = drain(&mut s);
    s.settle();
    assert_eq!(request_path(&events), "/2");
    s.on_stream_complete(2);
    s.dispatch(b"host: h\r\n\r\n", false);
    assert_eq!(request_path(&drain(&mut s)), "/3");
  }

  #[test]
  fn head_ends_are_found_across_reads() {
    assert_eq!(head_end(b"", b"GET / HTTP/1.1\r\n\r\nbody"), Some(18));
    assert_eq!(head_end(b"GET / HTTP/1.1\r\n", b"\r\nbody"), Some(2));
    assert_eq!(head_end(b"GET / HTTP/1.1\r\n\r", b"\nbody"), Some(1));
    assert_eq!(head_end(b"GET / HTTP/1.1\n", b"\nbody"), Some(1));
    assert_eq!(head_end(b"GET / HTTP/1.1", b"\r\nhost: h\r\n"), None);
    assert_eq!(head_end(b"", b"\nx"), None);
    assert_eq!(head_end(b"", b""), None);
  }

  /// The `:path` of the request headers in `events`.
  fn request_path(events: &[ServerEvent]) -> String {
    events
      .iter()
      .find_map(|e| match e {
        ServerEvent::Headers { headers, .. } => headers
          .get(b":path")
          .map(|p| String::from_utf8_lossy(p).into_owned()),
        _ => None,
      })
      .unwrap_or_default()
  }

  #[test]
  fn a_response_body_in_a_lent_read_shares_it() {
    use crate::body::ReadSource::Upstream;
    let mut c = Http1Client::default();
    request(
      &mut c,
      &[(":method", "GET"), (":path", "/"), (":authority", "h")],
      true,
    );
    let head = b"HTTP/1.1 200 OK\r\ncontent-le".to_vec();
    let (_, taken) = lending(Upstream(3), &head, || c.dispatch(&head, false));
    assert_eq!(taken, 0);
    drop(head);
    let read = b"ngth: 5\r\n\r\nhello".to_vec();
    let (events, taken) = lending(Upstream(3), &read, || {
      c.dispatch(&read, false);
      drain_client(&mut c)
    });
    assert_eq!(taken, 1);
    assert!(matches!(&events[0], ClientEvent::Headers { .. }));
    let range = read.as_ptr_range();
    assert!(
      matches!(&events[1], ClientEvent::Data { data: Body::Shared(b), end_stream: false }
        if b == &b"hello"[..] && range.contains(&b.as_ptr())),
      "{events:?}"
    );
    assert!(matches!(&events[2], ClientEvent::Data { data, end_stream: true } if data.is_empty()));
    assert!(c.reusable());
  }

  /// The body bytes of `events`, piece by piece, with the read each piece shares, if any.
  fn response_pieces(events: &[ClientEvent], reads: &[&[u8]]) -> Vec<Vec<(String, Option<usize>)>> {
    events
      .iter()
      .filter_map(|e| match e {
        ClientEvent::Data { data, .. } if !data.is_empty() => Some(
          data
            .parts()
            .map(|p| {
              let read = reads
                .iter()
                .position(|r| r.as_ptr_range().contains(&p.as_ptr()));
              (String::from_utf8_lossy(p).into_owned(), read)
            })
            .collect(),
        ),
        _ => None,
      })
      .collect()
  }

  #[test]
  fn queued_body_pieces_join_only_the_piece_before_them_that_has_not_ended() {
    let data = |d: &[u8], end_stream: bool| ClientEvent::Data {
      data: d.to_vec().into(),
      end_stream,
    };
    let mut q = ClientEvents::new();
    push_merged(&mut q, data(b"ab", false));
    push_merged(&mut q, data(b"cd", false));
    // An empty piece, as an end on its own is, waits as it is.
    push_merged(&mut q, data(b"", false));
    push_merged(&mut q, data(b"ef", true));
    // Nothing joins a piece that ended.
    push_merged(&mut q, data(b"gh", false));
    push_merged(&mut q, ClientEvent::Trailers(HeaderMap::new()));
    push_merged(&mut q, data(b"ij", false));
    let got: Vec<String> = q
      .iter()
      .map(|e| match e {
        ClientEvent::Data { data, end_stream } => {
          format!("{}:{end_stream}", String::from_utf8_lossy(data))
        },
        other => format!("{other:?}"),
      })
      .collect();
    assert_eq!(got.len(), 5, "{got:?}");
    assert_eq!(got[0], "abcd:false");
    assert_eq!(got[1], "ef:true");
    assert_eq!(got[2], "gh:false");
    assert_eq!(got[4], "ij:false");
  }

  #[test]
  fn a_response_body_cut_short_by_a_close_in_a_read_of_pieces_fails_after_what_came() {
    use crate::body::ReadSource::Upstream;
    let mut c = Http1Client::default();
    request(
      &mut c,
      &[(":method", "GET"), (":path", "/"), (":authority", "h")],
      true,
    );
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 20\r\n\r\nabcd".to_vec();
    let (efgh, ijkl) = (b"efgh".to_vec(), b"ijkl".to_vec());
    let reads: [&[u8]; 3] = [&head, &efgh, &ijkl];
    let (events, _) = lending_reads(Upstream(3), &reads, || {
      c.dispatch(&head, false);
      c.dispatch(&efgh, false);
      c.dispatch(&ijkl, true);
      drain_client(&mut c)
    });
    let kinds: Vec<String> = events
      .iter()
      .map(|e| match e {
        ClientEvent::Headers { .. } => "headers".to_string(),
        ClientEvent::Data { data, end_stream } => format!("data({},{end_stream})", data.len()),
        other => format!("{other:?}"),
      })
      .collect();
    assert_eq!(kinds[.. 2], ["headers", "data(12,false)"], "{kinds:?}");
    assert_eq!(kinds.len(), 3, "{kinds:?}");
    assert!(kinds[2].starts_with("Error"), "{kinds:?}");
    assert_eq!(
      response_pieces(&events, &reads),
      [vec![
        ("abcd".to_string(), Some(0)),
        ("efgh".to_string(), Some(1)),
        ("ijkl".to_string(), Some(2))
      ]]
    );
    assert!(!c.reusable());
  }

  #[test]
  fn empty_reads_in_a_response_body_change_nothing_of_what_comes_up() {
    use crate::body::ReadSource::Upstream;
    let kinds = |events: &[ClientEvent]| -> Vec<String> {
      events
        .iter()
        .map(|e| match e {
          ClientEvent::Headers { .. } => "headers".to_string(),
          ClientEvent::Data { data, end_stream } => format!("data({},{end_stream})", data.len()),
          other => format!("{other:?}"),
        })
        .collect()
    };
    let run = |length: usize, last: &[u8], end: bool, empty: bool| {
      let mut c = Http1Client::default();
      request(
        &mut c,
        &[(":method", "GET"), (":path", "/"), (":authority", "h")],
        true,
      );
      let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\nabcd").into_bytes();
      let efgh = b"efgh".to_vec();
      let reads: [&[u8]; 3] = [&head, &efgh, last];
      let ((first, rest), _) = lending_reads(Upstream(3), &reads, || {
        c.dispatch(&head, false);
        if empty {
          c.dispatch(&[], false);
        }
        c.dispatch(&efgh, false);
        let first = drain_client(&mut c);
        if empty {
          c.dispatch(&[], false);
        }
        c.dispatch(last, end);
        (kinds(&first), kinds(&drain_client(&mut c)))
      });
      (first, rest, c.reusable())
    };
    for (length, last, end) in [
      (12, &b"ijkl"[..], false),
      (12, &b"ij"[..], false),
      (12, &b""[..], true),
      (20, &b"ijkl"[..], true),
      (20, &b"ijkl"[..], false),
    ] {
      let with = run(length, last, end, true);
      assert_eq!(
        with.0,
        ["headers", "data(8,false)"],
        "{length} {last:?} {end}"
      );
      assert_eq!(
        with,
        run(length, last, end, false),
        "{length} {last:?} {end}"
      );
    }
  }

  #[test]
  fn a_response_body_read_at_once_comes_up_as_one_in_the_pieces_it_was_read_in() {
    use crate::body::ReadSource::Upstream;
    let get = [(":method", "GET"), (":path", "/"), (":authority", "h")];
    let decode = |reads: &[&[u8]], trailers: bool| {
      let mut c = Http1Client::default();
      c.set_enable_trailers(trailers);
      request(&mut c, &get, true);
      let joins = crate::body::joins();
      let (events, _) = lending_reads(Upstream(3), reads, || {
        for r in reads {
          c.dispatch(r, false);
        }
        drain_client(&mut c)
      });
      assert_eq!(crate::body::joins(), joins, "nothing joined the pieces");
      let pieces = response_pieces(&events, reads);
      (events, pieces)
    };
    let kinds = |events: &[ClientEvent]| -> Vec<String> {
      events
        .iter()
        .map(|e| match e {
          ClientEvent::Headers { .. } => "headers".to_string(),
          ClientEvent::Data { data, end_stream } => format!("data({},{end_stream})", data.len()),
          ClientEvent::Trailers(_) => "trailers".to_string(),
          other => format!("{other:?}"),
        })
        .collect()
    };
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\nabcd".to_vec();
    let (efgh, ijkl) = (b"efgh".to_vec(), b"ijkl".to_vec());
    let reads: [&[u8]; 3] = [&head, &efgh, &ijkl];
    let (events, pieces) = decode(&reads, false);
    // The end comes on its own, as Envoy's codec passes it on.
    assert_eq!(
      kinds(&events),
      ["headers", "data(12,false)", "data(0,true)"]
    );
    assert_eq!(
      pieces,
      [vec![
        ("abcd".to_string(), Some(0)),
        ("efgh".to_string(), Some(1)),
        ("ijkl".to_string(), Some(2))
      ]]
    );

    let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nabcd\r\n".to_vec();
    let rest = b"3\r\nefg\r\n0\r\nx: y\r\n\r\n".to_vec();
    let reads: [&[u8]; 2] = [&head, &rest];
    let (events, pieces) = decode(&reads, true);
    assert_eq!(kinds(&events), ["headers", "data(7,false)", "trailers"]);
    assert_eq!(
      pieces,
      [vec![
        ("abcd".to_string(), Some(0)),
        ("efg".to_string(), Some(1))
      ]]
    );

    // A body does not run into the next response's.
    let first = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nab".to_vec();
    let second = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\ncd".to_vec();
    let reads: [&[u8]; 2] = [&first, &second];
    let mut c = Http1Client::default();
    request(&mut c, &get, true);
    request(&mut c, &get, true);
    let (events, _) = lending_reads(Upstream(3), &reads, || {
      for r in reads {
        c.dispatch(r, false);
      }
      drain_client(&mut c)
    });
    assert_eq!(
      kinds(&events),
      [
        "headers",
        "data(2,false)",
        "data(0,true)",
        "headers",
        "data(2,false)",
        "data(0,true)"
      ]
    );
  }

  #[test]
  fn connection_close_disables_keep_alive() {
    let mut s = Http1Server::default();
    s.dispatch(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      false,
    );
    drain(&mut s);
    assert!(!s.keep_alive());
    s.on_stream_complete(1);
    assert!(s.is_closed());
  }

  #[test]
  fn completing_before_request_body_closes() {
    let mut s = Http1Server::default();
    s.dispatch(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\nab",
      false,
    );
    drain(&mut s);
    s.on_stream_complete(1);
    assert!(s.is_closed());
    s.dispatch(b"more", false);
    assert!(s.poll().is_none());
  }

  #[test]
  fn protocol_errors() {
    let cases: Vec<(&[u8], u32)> = vec![
      (b"GARBAGE\r\n\r\n", 400),
      (b"GET / HTTP/1.0\r\n\r\n", 426),
      (
        b"POST / HTTP/1.1\r\ncontent-length: 1\r\ntransfer-encoding: chunked\r\n\r\n",
        400,
      ),
      (b"POST / HTTP/1.1\r\ntransfer-encoding: gzip\r\n\r\n", 501),
      (b"POST / HTTP/1.1\r\ncontent-length: abc\r\n\r\n", 400),
      (
        b"POST / HTTP/1.1\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\n",
        400,
      ),
      // The same length twice is refused too, as Envoy's codec refuses it.
      (
        b"POST / HTTP/1.1\r\ncontent-length: 2\r\ncontent-length: 2\r\n\r\nab",
        400,
      ),
      (b"POST / HTTP/1.1\r\ncontent-length: 2, 2\r\n\r\nab", 400),
      (
        b"POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
        400,
      ),
    ];
    for (input, status) in cases {
      let mut s = Http1Server::default();
      s.dispatch(input, false);
      let events = drain(&mut s);
      let Some(ServerEvent::Error(e)) = events.last() else {
        panic!("{:?}: {events:?}", String::from_utf8_lossy(input))
      };
      assert_eq!(e.status(), status, "{:?}", String::from_utf8_lossy(input));
      assert!(s.is_closed());
    }
  }

  fn request_headers(input: &[u8]) -> HeaderMap {
    let mut s = Http1Server::default();
    s.dispatch(input, false);
    match drain(&mut s).into_iter().next() {
      Some(ServerEvent::Headers { headers, .. }) => headers,
      other => panic!("{other:?}"),
    }
  }

  #[test]
  fn connection_nominated_headers_are_removed() {
    let h = request_headers(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: keep-alive, X-Custom, connection\r\nx-custom: \
        1\r\nx-other: 2\r\n\r\n",
    );
    assert!(!h.contains(b"x-custom"));
    assert_eq!(h.get(b"x-other"), Some(&b"2"[..]));
    assert_eq!(h.get(b"connection"), Some(&b"keep-alive"[..]));

    let h = request_headers(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: te, x-a\r\nte: deflate, Trailers\r\n\r\n",
    );
    assert_eq!(h.get(b"te"), Some(&b"trailers"[..]));
    assert_eq!(h.get(b"connection"), Some(&b"te"[..]));

    let h = request_headers(b"GET / HTTP/1.1\r\nhost: h\r\nconnection: te\r\nte: deflate\r\n\r\n");
    assert!(!h.contains(b"te"));
    assert!(!h.contains(b"connection"));

    let h = request_headers(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: upgrade, x-a\r\nupgrade: ws\r\nx-a: 1\r\n\r\n",
    );
    assert_eq!(h.get(b"x-a"), Some(&b"1"[..]), "upgrades are not sanitized");

    let h = request_headers(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: Close ,  KEEP-ALIVE\r\nx-a: 1\r\n\r\n",
    );
    assert_eq!(h.get(b"connection"), Some(&b"Close ,  KEEP-ALIVE"[..]));
    assert_eq!(h.get(b"x-a"), Some(&b"1"[..]));

    let h = request_headers(
      b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\nconnection: x-a\r\nx-a: 1\r\n\r\n",
    );
    assert!(
      !h.contains(b"x-a"),
      "a later connection header nominates too"
    );
    assert_eq!(h.get_all(b"connection"), [&b"close"[..]]);
  }

  #[test]
  fn invalid_connection_nominations_are_rejected() {
    let te = format!("te: {}\r\n", "a".repeat(256));
    let too_large_te = format!("GET / HTTP/1.1\r\nconnection: te\r\n{te}\r\n");
    let cases: Vec<&[u8]> = vec![
      b"GET / HTTP/1.1\r\nconnection: x-forwarded-for\r\n\r\n",
      b"GET / HTTP/1.1\r\nconnection: X-Forwarded-Proto\r\n\r\n",
      b"GET / HTTP/1.1\r\nconnection: x-forwarded-host\r\n\r\n",
      b"GET / HTTP/1.1\r\nconnection: :path\r\n\r\n",
      b"GET / HTTP/1.1\r\nconnection: a,b,c,d,e,f,g,h,i,j\r\n\r\n",
      b"GET / HTTP/1.1\r\nconnection: close,close,close,close,close\r\nconnection: \
        keep-alive,keep-alive,keep-alive,keep-alive,keep-alive\r\n\r\n",
      too_large_te.as_bytes(),
    ];
    for input in cases {
      let mut s = Http1Server::default();
      s.dispatch(input, false);
      let events = drain(&mut s);
      assert_eq!(
        events,
        vec![ServerEvent::Error(CodecError::BadRequest(
          "http1.connection_header_rejected"
        ))],
        "{:?}",
        String::from_utf8_lossy(input)
      );
    }
  }

  fn decode_with(
    action: UnderscoreAction,
    max_headers: usize,
    request: &[u8],
  ) -> Result<Vec<String>, CodecError> {
    let mut s = Http1Server::new(max_headers, 1024);
    s.set_underscore_action(action);
    s.dispatch(request, false);
    match drain(&mut s).into_iter().next() {
      Some(ServerEvent::Headers { headers, .. }) => Ok(
        keys(&headers)
          .into_iter()
          .filter(|k| !k.starts_with(':'))
          .collect(),
      ),
      Some(ServerEvent::Error(e)) => Err(e),
      other => panic!("{other:?}"),
    }
  }

  #[test]
  fn headers_with_underscores() {
    use UnderscoreAction::*;
    let req = b"GET / HTTP/1.1\r\nhost: h\r\nx_a: 1\r\nx-b: c_d\r\n\r\n";
    assert_eq!(decode_with(Allow, 100, req).unwrap(), ["x_a=1", "x-b=c_d"]);
    assert_eq!(decode_with(Drop, 100, req).unwrap(), ["x-b=c_d"]);
    assert_eq!(
      decode_with(Reject, 100, req),
      Err(CodecError::BadRequest("http1.unexpected_underscore"))
    );
  }

  #[test]
  fn dropped_headers_do_not_count_toward_the_limit() {
    use UnderscoreAction::*;
    let req = b"GET / HTTP/1.1\r\na: 1\r\nx_1: 1\r\nx_2: 1\r\nx_3: 1\r\nb: 2\r\n\r\n";
    assert_eq!(decode_with(Drop, 2, req).unwrap(), ["a=1", "b=2"]);
    assert_eq!(
      decode_with(Allow, 2, req),
      Err(CodecError::HeadersTooLarge("http1.too_many_headers"))
    );
    let req = b"GET / HTTP/1.1\r\na: 1\r\nx_1: 1\r\nb: 2\r\nc: 3\r\n\r\n";
    assert_eq!(
      decode_with(Drop, 2, req),
      Err(CodecError::HeadersTooLarge("http1.too_many_headers"))
    );
  }

  #[test]
  fn the_first_of_too_many_headers_and_an_underscore_wins() {
    use UnderscoreAction::*;
    let req = b"GET / HTTP/1.1\r\na: 1\r\nb: 2\r\nc: 3\r\nx_d: 4\r\n\r\n";
    assert_eq!(
      decode_with(Reject, 2, req),
      Err(CodecError::HeadersTooLarge("http1.too_many_headers"))
    );
    let req = b"GET / HTTP/1.1\r\nx_a: 1\r\nb: 2\r\nc: 3\r\nd: 4\r\n\r\n";
    assert_eq!(
      decode_with(Reject, 2, req),
      Err(CodecError::BadRequest("http1.unexpected_underscore"))
    );
  }

  #[test]
  fn too_many_headers_and_too_large() {
    let mut s = Http1Server::new(2, 1024);
    s.dispatch(b"GET / HTTP/1.1\r\na: 1\r\nb: 2\r\nc: 3\r\n\r\n", false);
    assert!(matches!(
      drain(&mut s)[0],
      ServerEvent::Error(CodecError::HeadersTooLarge(_))
    ));

    let mut s = Http1Server::new(100, 16);
    s.dispatch(b"GET / HTTP/1.1\r\nx-long: aaaaaaaaaaaaaaaa", false);
    assert!(matches!(
      drain(&mut s)[0],
      ServerEvent::Error(CodecError::HeadersTooLarge(_))
    ));
  }

  #[test]
  fn partial_head_waits() {
    let mut s = Http1Server::default();
    s.dispatch(b"GET / HTTP/1.1\r\nhost", false);
    assert!(s.poll().is_none());
    assert!(!s.is_idle());
  }

  fn response(s: &mut Http1Server, headers: &[(&str, &str)], end_stream: bool) -> String {
    let mut h = HeaderMap::new();
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    let mut out = Vec::new();
    s.encode_headers(1, &h, end_stream, &mut out);
    String::from_utf8(out).unwrap()
  }

  #[test]
  fn response_framing() {
    let mut s = Http1Server::default();
    s.dispatch(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    drain(&mut s);
    assert_eq!(
      response(&mut s, &[(":status", "200"), ("a", "b")], true),
      "HTTP/1.1 200 OK\r\na: b\r\ncontent-length: 0\r\n\r\n"
    );
    assert_eq!(
      response(&mut s, &[(":status", "404")], false),
      "HTTP/1.1 404 Not Found\r\ntransfer-encoding: chunked\r\n\r\n"
    );
    let mut out = Vec::new();
    s.encode_data(1, b"abc", true, &mut out);
    assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
    assert_eq!(
      response(&mut s, &[(":status", "204")], true),
      "HTTP/1.1 204 No Content\r\n\r\n"
    );
    assert_eq!(
      response(
        &mut s,
        &[(":status", "200"), ("content-length", "3")],
        false
      ),
      "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n"
    );
    let mut out = Vec::new();
    s.encode_data(1, b"abc", true, &mut out);
    let mut t = HeaderMap::new();
    t.add(b"x", b"y");
    s.encode_trailers(1, &t, &mut out);
    assert_eq!(out, b"abc");
  }

  #[test]
  fn head_response_framing() {
    let mut s = Http1Server::default();
    s.dispatch(b"HEAD / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    drain(&mut s);
    assert_eq!(
      response(&mut s, &[(":status", "200")], true),
      "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"
    );
    let mut out = Vec::new();
    s.encode_data(1, b"ignored", true, &mut out);
    assert!(out.is_empty());
  }

  fn request(c: &mut Http1Client, headers: &[(&str, &str)], end_stream: bool) -> String {
    let mut h = HeaderMap::new();
    for (k, v) in headers {
      h.add(k.as_bytes(), v.as_bytes());
    }
    let mut out = Vec::new();
    c.encode_request_headers(&h, end_stream, &mut out);
    String::from_utf8(out).unwrap()
  }

  #[test]
  fn request_heads_are_reencoded_with_the_same_framing() {
    let headers = |host: &str| {
      let mut h = HeaderMap::new();
      for (k, v) in [(":method", "PUT"), (":path", "/"), (":authority", host)] {
        h.add(k.as_bytes(), v.as_bytes());
      }
      h
    };
    let mut c = Http1Client::default();
    let mut out = Vec::new();
    c.reencode_request_head(&headers("a"), &mut out);
    assert_eq!(
      out, b"PUT / HTTP/1.1\r\nhost: a\r\n\r\n",
      "nothing was sent"
    );
    for (end_stream, framing) in [
      (false, "transfer-encoding: chunked\r\n"),
      (true, "content-length: 0\r\n"),
    ] {
      let mut out = Vec::new();
      c.encode_request_headers(&headers("a"), end_stream, &mut out);
      let mut again = Vec::new();
      let mut changed = headers("b");
      changed.add(b"x", b"y");
      c.reencode_request_head(&changed, &mut again);
      assert_eq!(
        String::from_utf8(again).unwrap(),
        format!("PUT / HTTP/1.1\r\nhost: b\r\nx: y\r\n{framing}\r\n")
      );
    }
    let mut out = Vec::new();
    c.encode_request_data(b"hi", true, &mut out);
    assert!(out.is_empty(), "the framing is the last request's");
  }

  #[test]
  fn request_encoding() {
    let mut c = Http1Client::default();
    assert_eq!(
      request(
        &mut c,
        &[
          (":authority", "h"),
          (":path", "/x"),
          (":method", "GET"),
          ("a", "b")
        ],
        true
      ),
      "GET /x HTTP/1.1\r\nhost: h\r\na: b\r\n\r\n"
    );
    assert_eq!(
      request(&mut c, &[(":path", "/"), (":method", "POST")], true),
      "POST / HTTP/1.1\r\ncontent-length: 0\r\n\r\n"
    );
    assert_eq!(
      request(&mut c, &[(":path", "/"), (":method", "PUT")], false),
      "PUT / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n"
    );
    let mut out = Vec::new();
    c.encode_request_data(b"hi", false, &mut out);
    let mut t = HeaderMap::new();
    t.add(b"x", b"y");
    c.encode_request_trailers(&t, &mut out);
    assert_eq!(
      out, b"2\r\nhi\r\n0\r\n\r\n",
      "trailers are dropped by default"
    );

    c.set_enable_trailers(true);
    request(&mut c, &[(":path", "/"), (":method", "PUT")], false);
    let mut out = Vec::new();
    c.encode_request_trailers(&t, &mut out);
    assert_eq!(out, b"0\r\nx: y\r\n\r\n");
  }

  fn drain_client(c: &mut Http1Client) -> Vec<ClientEvent> {
    std::iter::from_fn(|| c.poll()).collect()
  }

  #[test]
  fn a_message_read_at_once_takes_no_allocation_for_its_events() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
    let mut events = 0;
    while c.poll().is_some() {
      assert!(!c.pending.spilled());
      events += 1;
    }
    assert_eq!(events, 3);
    let mut s = Http1Server::default();
    s.dispatch(
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\n\r\nok",
      false,
    );
    let mut events = 0;
    while s.poll().is_some() {
      assert!(!s.pending.spilled());
      events += 1;
    }
    assert_eq!(events, 3);
  }

  #[test]
  fn informational_responses() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(
      b"HTTP/1.1 100 Continue\r\nX-A: 1\r\n\r\nHTTP/1.1 199 Misc\r\nx-b: 2\r\n\r\nHTTP/1.1 102 \
        Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </a>\r\ncontent-length: \
        0\r\n\r\nHTTP/1.1 104 Upload Resumption\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
      false,
    );
    let events = drain_client(&mut c);
    let statuses: Vec<_> = events
      .iter()
      .map(|e| match e {
        ClientEvent::Informational(h) => keys(h).join(" "),
        ClientEvent::Headers { headers, .. } => keys(headers).join(" "),
        e => panic!("{e:?}"),
      })
      .collect();
    assert_eq!(
      statuses,
      [
        ":status=100 x-a=1",
        ":status=102",
        ":status=103 link=</a>",
        ":status=104",
        ":status=204"
      ]
    );
    assert!(c.reusable());
  }

  #[test]
  fn informational_responses_are_encoded_on_their_own() {
    let mut s = Http1Server::default();
    s.dispatch(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    let Some(ServerEvent::Headers { stream, .. }) = s.poll() else {
      panic!()
    };
    let headers = |pairs: &[(&str, &str)]| {
      let mut h = HeaderMap::new();
      for (k, v) in pairs {
        h.add(k.as_bytes(), v.as_bytes());
      }
      h
    };
    let mut out = Vec::new();
    s.encode_informational(&headers(&[(":status", "103"), ("link", "</a>")]), &mut out);
    s.encode_headers(stream, &headers(&[(":status", "200")]), false, &mut out);
    s.encode_data(stream, b"ok", true, &mut out);
    assert_eq!(
      String::from_utf8(out).unwrap(),
      "HTTP/1.1 103 Unknown\r\nlink: </a>\r\n\r\nHTTP/1.1 200 OK\r\ntransfer-encoding: \
       chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
    );
    s.on_stream_complete(stream);
    assert!(s.keep_alive());
  }

  #[test]
  fn response_decoding() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(
      b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nX: y\r\nVary: \
        a\r\nX: z\r\nvary: b\r\n\r\nok",
      false,
    );
    let mut events = drain_client(&mut c);
    assert!(matches!(events.remove(0), ClientEvent::Informational(_)));
    let ClientEvent::Headers {
      headers,
      end_stream: false,
    } = &events[0]
    else {
      panic!("{events:?}")
    };
    assert_eq!(
      keys(headers),
      vec![":status=200", "content-length=2", "x=y", "vary=a,b", "x=z"]
    );
    assert_eq!(
      events[1 ..],
      [
        ClientEvent::Data {
          data: b"ok".to_vec().into(),
          end_stream: false
        },
        ClientEvent::Data {
          data: Body::default(),
          end_stream: true
        }
      ]
    );
    assert!(c.is_idle());
  }

  #[test]
  fn chunked_and_close_delimited_responses() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(
      b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\nHTTP/1.1 200 \
        OK\r\n\r\nrest",
      false,
    );
    let events = drain_client(&mut c);
    let ClientEvent::Headers { headers, .. } = &events[0] else {
      panic!()
    };
    assert_eq!(headers.get(b"transfer-encoding"), Some(&b"chunked"[..]));
    assert!(matches!(&events[1], ClientEvent::Data { data, end_stream: false } if data == b"ab"));
    assert!(matches!(&events[2], ClientEvent::Data { data, end_stream: true } if data.is_empty()));
    assert!(matches!(
      &events[3],
      ClientEvent::Headers {
        end_stream: false,
        ..
      }
    ));
    assert!(matches!(&events[4], ClientEvent::Data { data, end_stream: false } if data == b"rest"));
    c.dispatch(b"", true);
    assert_eq!(
      drain_client(&mut c),
      vec![ClientEvent::Data {
        data: Body::default(),
        end_stream: true
      }]
    );
  }

  /// Balsa reads the status line as soon as it is in, and one that is none fails then; the control
  /// characters of one fail it only once the head is all in, as those of any header line.
  #[test]
  fn a_status_line_that_is_none_fails_as_soon_as_it_is_in() {
    for (line, at_once) in [
      (&b"H\n"[..], true),
      (b"HTTP/1.x 200 OK\r\n", true),
      (b"HTTP/1.1 OK\r\n", true),
      (b"HTTP/1.1 18446744073709551616 OK\r\n", true),
      (b"HTTP/1.1 200\x00 OK\r\n", true),
      (b"HTTP/1.1 20\x14 OK\r\n", true),
      (b"HTTP/1.1 200 O\x00K\r\n", false),
      (b"HTTP/1.1 20\x0b OK\r\n", false),
      (b"HTTP/1.1 200 O\x01K\r\n", false),
      (b"HTTP/1.1 200 OK\r\n", false),
    ] {
      let mut c = Http1Client::default();
      request(&mut c, &[(":path", "/"), (":method", "GET")], true);
      c.dispatch(line, false);
      let events = drain_client(&mut c);
      let name = String::from_utf8_lossy(line);
      assert_eq!(
        matches!(events[..], [ClientEvent::Error(_)]),
        at_once,
        "{name:?}: {events:?}"
      );
      if !at_once {
        assert_eq!(events, [], "{name:?}");
      }
    }
  }

  /// A status line is read as Envoy's codec reads it with Balsa: any version of a digit, a dot and
  /// a digit, a status of an optional `+` and digits whose low 16 bits are kept, words apart by
  /// any whitespace; and a response that does not begin with `H` fails, the one after an
  /// interim response too.
  #[test]
  fn status_lines_are_read_as_balsa_reads_them() {
    for (line, read) in [
      (&b"HTTP/1.1 200 OK"[..], Some((true, 200))),
      (b"HTTP/1.0 200 OK", Some((false, 200))),
      (b"HTTP/1.2 200 OK", Some((false, 200))),
      (b"HTTP/9.9 200", Some((false, 200))),
      (b"HTTP/1.1 0200 OK", Some((true, 200))),
      (b"HTTP/1.1 +200 OK", Some((true, 200))),
      (b"HTTP/1.1 2009 OK", Some((true, 2009))),
      (b"HTTP/1.1 65736 OK", Some((true, 200))),
      (b"HTTP/1.1 1", Some((true, 1))),
      (b"HTTP/1.1\t \t200 O\rK \x94", Some((true, 200))),
      (b"HTTP/1.1 200 \r\n", Some((true, 200))),
      (b"HTTP/1.10 200 OK", None),
      (b"HTTP/1 200 OK", None),
      (b"HTTP/x.y 200 OK", None),
      (b"HTTPS/1.1 200 OK", None),
      (b"HTTP/1.1 -200 OK", None),
      (b"HTTP/1.1 + OK", None),
      (b"HTTP/1.1 20x OK", None),
      (b"HTTP/1.1 OK", None),
      (b"HTTP/1.1", None),
      (b"HTTP/1.1 18446744073709551616 OK", None),
      (b"HTTP/1.1 200 O\x00K", None),
      (b"HTTP/1.1 200\x0bOK", None),
      (b"HTTP/1.1 200\x00 OK", None),
      (b"HTTP/1.1 200 \x01OK", None),
      (b"HTTP/1.1 200\x00", None),
      (b"HTTP/1.1 200\x0c\x0b OK", None),
    ] {
      assert_eq!(
        status_line(line),
        read,
        "{:?}",
        String::from_utf8_lossy(line)
      );
    }
    for (response, read) in [
      (&b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"[..], true),
      (b"\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false),
      (
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
        true,
      ),
      (
        b"HTTP/1.1 100 Continue\r\n\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
        false,
      ),
    ] {
      let mut c = Http1Client::default();
      request(&mut c, &[(":path", "/"), (":method", "GET")], true);
      c.dispatch(response, false);
      let events = drain_client(&mut c);
      assert_eq!(
        matches!(
          events.last(),
          Some(ClientEvent::Headers {
            end_stream: true,
            ..
          })
        ),
        read,
        "{:?} {events:?}",
        String::from_utf8_lossy(response)
      );
    }
  }

  /// Balsa refuses no lone `\r` in a response's header values, and Envoy's codec takes each out,
  /// but for one inside a length, which Balsa reads as no number. Lengths that repeat pass only
  /// when Balsa reads them as the same number it is not, and then only in a 304. A head reads the
  /// same at once and a byte at a time.
  #[test]
  fn a_responses_lone_crs_and_lengths_read_as_balsa_reads_them() {
    let x = |v: &str| Some(("x", v.to_string()));
    let length = |v: &str| Some(("content-length", v.to_string()));
    type Want = Option<(&'static str, String)>;
    let cases: Vec<(&[u8], Want)> = vec![
      (b"200 OK\r\nx: a\rb\r\ncontent-length: 0\r\n", x("ab")),
      (b"200 OK\r\nx:\rab\r\ncontent-length: 0\r\n", x("ab")),
      (b"200 OK\r\nx: ab \r \r\r\ncontent-length: 0\r\n", x("ab")),
      (
        b"200 OK\r\nx: a\r\n b\rc\r\ncontent-length: 0\r\n",
        x("a bc"),
      ),
      (b"200 OK\nx: a\rb\ncontent-length: 0\n", x("ab")),
      (b"200 OK\r\nx\ry: ab\r\ncontent-length: 0\r\n", None),
      (b"200 OK\r\ncontent-length:\r0 \r\r\n", length("0")),
      (b"200 OK\r\ncontent-length: 0\r0\r\n", None),
      (b"304 OK\r\ncontent-length: 2\r3\r\n", length("23")),
      (
        b"304 OK\r\ncontent-length: 1x\r\ncontent-length: 1y\r\n",
        length("1x,1y"),
      ),
      (b"304 OK\r\ncontent-length: 1,1\r\n", length("1,1")),
      (
        b"304 OK\r\ncontent-length: 1x\r\ncontent-length: 2y\r\n",
        None,
      ),
      (
        b"304 OK\r\ncontent-length: 1\r\ncontent-length: 1x\r\n",
        None,
      ),
      (
        b"304 OK\r\ncontent-length: 1\r\ncontent-length: 1\r\n",
        None,
      ),
      (b"200 OK\r\ncontent-length:\r\ncontent-length: 0\r\n", None),
      (
        b"200 OK\r\ncontent-length: 1x\r\ncontent-length: 1x\r\n",
        None,
      ),
    ];
    for (head, want) in cases {
      for at_once in [true, false] {
        let mut c = Http1Client::default();
        request(&mut c, &[(":path", "/"), (":method", "GET")], true);
        let response = [b"HTTP/1.1 ", head, b"\r\n"].concat();
        let mut events = Vec::new();
        for piece in response.chunks(if at_once { response.len() } else { 1 }) {
          c.dispatch(piece, false);
          events.extend(drain_client(&mut c));
        }
        let name = String::from_utf8_lossy(head);
        match (&events[..], &want) {
          ([ClientEvent::Headers { headers, .. }, ..], Some((key, value))) => {
            assert_eq!(
              headers.get(key.as_bytes()),
              Some(value.as_bytes()),
              "{name:?}"
            );
          },
          ([ClientEvent::Error(_)], None) => {},
          _ => panic!("{name:?} {at_once}: {events:?}"),
        }
      }
    }
  }

  /// After a response's last chunk, Balsa takes the `\r`s and `\n`s that could still end the body
  /// before it reads any trailer: a `\r` that begins the first trailer line is no part of it, and
  /// `\r\r\n\r\n` ends the body with no trailers. A `\r` inside a trailer's name still fails it.
  #[test]
  fn a_responses_trailers_begin_past_the_crs_balsa_takes() {
    for (trailers, kept) in [
      (&b"\rx: 1\r\n\r\n"[..], Some(Some("1"))),
      (b"\r\rx: 1\r\n\r\n", Some(Some("1"))),
      (b"\r\r\n\r\n", Some(None)),
      (b"\n", Some(None)),
      (b"x: 1\r\n\r\n", Some(Some("1"))),
      (b"x\ry: 1\r\n\r\n", None),
      (b" x: 1\r\n\r\n", None),
    ] {
      for (enable, at_once) in [(false, true), (true, true), (true, false)] {
        let mut c = Http1Client {
          enable_trailers: enable,
          ..Default::default()
        };
        request(&mut c, &[(":path", "/"), (":method", "GET")], true);
        let response = [
          &b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n0\r\n"[..],
          trailers,
        ]
        .concat();
        let mut events = Vec::new();
        for piece in response.chunks(if at_once { response.len() } else { 1 }) {
          c.dispatch(piece, false);
          events.extend(drain_client(&mut c));
        }
        let name = String::from_utf8_lossy(trailers);
        let got = match events.last() {
          Some(ClientEvent::Trailers(t)) => Some(t.get(b"x").map(|v| v.to_vec())),
          Some(ClientEvent::Data {
            end_stream: true, ..
          }) => Some(None),
          Some(ClientEvent::Error(_)) => None,
          _ => panic!("{name:?} {enable} {at_once}: {events:?}"),
        };
        let want = kept.map(|v| v.filter(|_| enable).map(|v| v.as_bytes().to_vec()));
        assert_eq!(got, want, "{name:?} {enable} {at_once}: {events:?}");
      }
    }
  }

  /// Balsa reads a coding with a lone `\r` inside as one it does not know, and so a response with
  /// no length, which is read to its close; one with the `\r` at an end as `chunked`.
  #[test]
  fn a_coding_with_a_lone_cr_inside_is_not_chunked() {
    for (coding, chunked) in [
      (&b"chunke\rd"[..], false),
      (b"c\rhunked", false),
      (b"\rchunked", true),
      (b"chunked\r \r", true),
    ] {
      let mut c = Http1Client::default();
      request(&mut c, &[(":path", "/"), (":method", "GET")], true);
      let head = [
        &b"HTTP/1.1 200 OK\r\ntransfer-encoding: "[..],
        coding,
        b"\r\n\r\n1\r\na\r\n0\r\n\r\n",
      ]
      .concat();
      c.dispatch(&head, !chunked);
      let events = drain_client(&mut c);
      let body: Vec<u8> = events
        .iter()
        .filter_map(|e| match e {
          ClientEvent::Data { data, .. } => Some(data.to_vec()),
          _ => None,
        })
        .flatten()
        .collect();
      let name = String::from_utf8_lossy(coding);
      let want: &[u8] = if chunked {
        b"a"
      } else {
        b"1\r\na\r\n0\r\n\r\n"
      };
      assert_eq!(body, want, "{name:?}: {events:?}");
      assert!(
        matches!(
          events.last(),
          Some(ClientEvent::Data {
            end_stream: true,
            ..
          })
        ),
        "{name:?}: {events:?}"
      );
      assert_eq!(c.reusable(), chunked, "{name:?}");
    }
  }

  /// A `101` to a request that is no upgrade ends with its head, whatever follows it, as any
  /// informational response does in Balsa.
  #[test]
  fn a_switch_of_protocols_to_no_upgrade_ends_with_its_head() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"HTTP/1.1 101 x\r\nupgrade: websocket\r\n\r\nxyz", false);
    let events = drain_client(&mut c);
    // What follows is no response, as Envoy's codec finds it extraneous.
    assert!(
      matches!(
        &events[..],
        [
          ClientEvent::Headers {
            end_stream: false,
            ..
          },
          ClientEvent::Data {
            end_stream: true,
            ..
          },
          ClientEvent::Error(_)
        ]
      ),
      "{events:?}"
    );
  }

  /// A response of a status under 100 whose length of nothing Envoy's codec takes out ends there,
  /// with an empty body after its headers.
  #[test]
  fn a_status_under_100_with_no_length_ends_after_its_head() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"HTTP/1.1 99 x\r\ncontent-length: 0\r\n\r\n", false);
    let events = drain_client(&mut c);
    match &events[..] {
      [ClientEvent::Headers {
        headers,
        end_stream: false,
      }, ClientEvent::Data {
        end_stream: true, ..
      }] => {
        assert_eq!(headers.get(b":status"), Some(&b"99"[..]));
        assert!(!headers.contains(b"content-length"));
      },
      _ => panic!("{events:?}"),
    }
    assert!(c.reusable());
  }

  /// A response without a body is refused for the headers that would frame one, as Envoy's codec
  /// refuses it: any but a 304 whose length is not a number.
  #[test]
  fn a_response_without_a_body_is_refused_for_its_framing_headers() {
    let two = "content-length: 1\r\ncontent-length: 2\r\n";
    let twice = "content-length: 2\r\ncontent-length: 2\r\n";
    let both = "content-length: 1\r\ntransfer-encoding: chunked\r\n";
    for (method, status, headers, refused) in [
      ("GET", "200 OK", twice, true),
      ("HEAD", "200 OK", twice, true),
      ("GET", "304 Not Modified", twice, true),
      ("HEAD", "200 OK", "content-length: -1\r\n", true),
      ("HEAD", "200 OK", "content-length: abc\r\n", true),
      ("HEAD", "200 OK", two, true),
      ("HEAD", "200 OK", both, true),
      ("HEAD", "200 OK", "transfer-encoding: gzip\r\n", true),
      ("GET", "304 Not Modified", two, true),
      ("GET", "304 Not Modified", both, true),
      (
        "GET",
        "304 Not Modified",
        "transfer-encoding: gzip\r\n",
        true,
      ),
      ("GET", "304 Not Modified", "content-length: -1\r\n", false),
      ("GET", "304 Not Modified", "content-length: 10\r\n", false),
      ("HEAD", "200 OK", "content-length: 10\r\n", false),
      ("HEAD", "200 OK", "transfer-encoding: chunked\r\n", false),
    ] {
      let mut c = Http1Client::default();
      request(&mut c, &[(":path", "/"), (":method", method)], true);
      c.dispatch(
        format!("HTTP/1.1 {status}\r\n{headers}\r\n").as_bytes(),
        false,
      );
      let events = drain_client(&mut c);
      if refused {
        assert!(
          matches!(events[..], [ClientEvent::Error(_)]),
          "{status} {headers:?}"
        );
      } else {
        assert!(
          matches!(
            events[..],
            [ClientEvent::Headers {
              end_stream: true,
              ..
            }]
          ),
          "{status} {headers:?}"
        );
        assert!(c.reusable(), "{status} {headers:?}");
      }
    }
  }

  /// A connection carries another request only once the body its last request's head promised
  /// is all written.
  #[test]
  fn a_connection_whose_request_is_not_whole_is_not_reused() {
    let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
    let post = [(":path", "/"), (":method", "POST")];
    let with_length = [(":path", "/"), (":method", "POST"), ("content-length", "4")];
    type Headers<'a> = &'a [(&'a str, &'a str)];
    type Pieces<'a> = &'a [(&'a [u8], bool)];
    // (the request's headers, whether they end it, the pieces of its body, whether trailers
    // follow, whether the connection is reusable)
    let cases: [(Headers, bool, Pieces, bool, bool); 8] = [
      (&with_length, true, &[], false, false),
      (&with_length, false, &[(b"bo", false)], false, false),
      (
        &with_length,
        false,
        &[(b"bo", false), (b"dy", true)],
        false,
        true,
      ),
      (&with_length, false, &[(b"body", false)], false, true),
      (&post, false, &[(b"bo", false)], false, false),
      (&post, false, &[(b"bo", false), (b"", true)], false, true),
      (&post, false, &[(b"bo", false)], true, true),
      (&post, true, &[], false, true),
    ];
    for (i, (headers, end, pieces, trailers, reusable)) in cases.into_iter().enumerate() {
      let mut c = Http1Client::default();
      request(&mut c, headers, end);
      let mut out = Vec::new();
      for (j, (piece, end)) in pieces.iter().enumerate() {
        // Each way a piece is written counts it.
        match j % 3 {
          0 => c.encode_request_data(piece, *end, &mut out),
          1 => c.encode_request_data_owned(piece.to_vec(), *end, &mut out),
          _ => {
            c.frame_request_data(piece.len(), *end, &mut out, &mut Vec::new());
          },
        }
      }
      if trailers {
        c.encode_request_trailers(&HeaderMap::new(), &mut out);
      }
      c.dispatch(ok, false);
      assert_eq!(drain_client(&mut c).len(), 1, "case {i}");
      assert_eq!(c.reusable(), reusable, "case {i}");
    }
  }

  #[test]
  fn head_and_no_content_responses_have_no_body() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "HEAD")], true);
    c.dispatch(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n", false);
    assert!(matches!(
      drain_client(&mut c)[0],
      ClientEvent::Headers {
        end_stream: true,
        ..
      }
    ));

    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"HTTP/1.1 204 No Content\r\n\r\n", false);
    assert!(matches!(
      drain_client(&mut c)[0],
      ClientEvent::Headers {
        end_stream: true,
        ..
      }
    ));
  }

  #[test]
  fn response_errors() {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"NOT HTTP\r\n\r\n", false);
    assert!(matches!(drain_client(&mut c)[0], ClientEvent::Error(_)));

    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"HTTP/1.1 200 OK\r\n", true);
    assert_eq!(
      drain_client(&mut c),
      vec![ClientEvent::Error(CodecError::BadRequest(
        "upstream.codec_error"
      ))]
    );

    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"", true);
    assert_eq!(
      drain_client(&mut c),
      vec![ClientEvent::Error(CodecError::PrematureClose)]
    );

    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", "GET")], true);
    c.dispatch(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab", true);
    let events = drain_client(&mut c);
    assert_eq!(
      events.last(),
      Some(&ClientEvent::Error(CodecError::PrematureClose))
    );
  }

  fn reusable_after(method: &str, response: &[u8], end_stream: bool) -> bool {
    let mut c = Http1Client::default();
    request(&mut c, &[(":path", "/"), (":method", method)], true);
    c.dispatch(response, end_stream);
    drain_client(&mut c);
    c.reusable()
  }

  #[test]
  fn reusable() {
    assert!(!Http1Client::default().reusable());
    let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    assert!(reusable_after("GET", ok, false));
    assert!(!reusable_after("GET", ok, true));
    assert!(!reusable_after("GET", &ok[.. ok.len() - 1], false));
    assert!(!reusable_after(
      "GET",
      b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nokX",
      false
    ));
    assert!(!reusable_after(
      "GET",
      b"HTTP/1.1 200 OK\r\nConnection: Close\r\ncontent-length: 0\r\n\r\n",
      false
    ));
    assert!(!reusable_after(
      "GET",
      b"HTTP/1.1 200 OK\r\n\r\nbody",
      false
    ));
    assert!(reusable_after(
      "GET",
      b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
      false
    ));
    assert!(reusable_after(
      "GET",
      b"HTTP/1.1 204 No Content\r\n\r\n",
      false
    ));
    assert!(reusable_after(
      "HEAD",
      b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n",
      false
    ));
    assert!(!reusable_after(
      "GET",
      b"HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n",
      false
    ));
    assert!(reusable_after(
      "GET",
      b"HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n",
      false
    ));
    assert!(!reusable_after(
      "GET",
      b"HTTP/1.0 200 OK\r\nconnection: keep-alive\r\n\r\n",
      false
    ));
    assert!(reusable_after(
      "GET",
      b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
      false
    ));
    assert!(!reusable_after(
      "GET",
      b"HTTP/1.1 100 Continue\r\n\r\n",
      false
    ));
  }

  mod upgrades {
    use super::*;

    const WS: &[u8] =
      b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Upgrade\r\nUpgrade: \
      websocket\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\n";

    #[test]
    fn upgrade_requests_switch_to_raw_bytes() {
      let mut s = Http1Server::default();
      let mut request = WS.to_vec();
      request.extend_from_slice(b"0\r\n\r\nraw");
      s.dispatch(&request, false);
      let events = drain(&mut s);
      let ServerEvent::Headers {
        headers,
        end_stream: false,
        ..
      } = &events[0]
      else {
        panic!("{events:?}")
      };
      assert_eq!(
        keys(headers),
        vec![
          ":authority=h",
          ":path=/ws",
          ":method=GET",
          "connection=keep-alive, Upgrade",
          "upgrade=websocket",
          "transfer-encoding=chunked",
          "x-a=1"
        ]
      );
      assert_eq!(
        events[1 ..],
        [ServerEvent::Data {
          stream: 1,
          data: b"0\r\n\r\nraw".to_vec().into(),
          end_stream: false,
          more: false
        }]
      );
      s.dispatch(b"GET / HTTP/1.1\r\n\r\n", true);
      assert_eq!(
        drain(&mut s),
        [ServerEvent::Data {
          stream: 1,
          data: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
          end_stream: false,
          more: false
        }]
      );
      assert!(!s.request_complete());
      assert!(!s.keep_alive());
    }

    #[test]
    fn an_upgrade_head_alone_is_followed_by_empty_data() {
      let mut s = Http1Server::default();
      s.dispatch(WS, false);
      let events = drain(&mut s);
      assert!(
        matches!(events[0], ServerEvent::Headers { .. }),
        "{events:?}"
      );
      assert_eq!(
        events[1 ..],
        [ServerEvent::Data {
          stream: 1,
          data: Body::default(),
          end_stream: false,
          more: false
        }]
      );
      s.dispatch(b"x", false);
      assert_eq!(
        drain(&mut s),
        [ServerEvent::Data {
          stream: 1,
          data: b"x".to_vec().into(),
          end_stream: false,
          more: false
        }]
      );
    }

    #[test]
    fn upgrade_requests_keep_their_framing_checks() {
      let mut s = Http1Server::default();
      s.dispatch(
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: foo\r\nContent-Length: \
          1\r\nTransfer-Encoding: chunked\r\n\r\n",
        false,
      );
      assert_eq!(
        drain(&mut s),
        [ServerEvent::Error(CodecError::BadRequest(
          "http1.content_length_and_chunked_not_allowed"
        ))]
      );
      let mut s = Http1Server::default();
      s.dispatch(
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: foo\r\nContent-Length: \
          3\r\n\r\nabcdef",
        false,
      );
      let events = drain(&mut s);
      assert!(matches!(
        events[0],
        ServerEvent::Headers {
          end_stream: false,
          ..
        }
      ));
      assert!(
        matches!(&events[1], ServerEvent::Data { data, end_stream: false, .. } if data == b"abcdef")
      );
    }

    #[test]
    fn ignored_upgrades_are_ordinary_requests() {
      use envoy_types::pb::envoy::r#type::matcher::v3::string_matcher::MatchPattern;
      use envoy_types::pb::envoy::r#type::matcher::v3::StringMatcher as Proto;
      let settings = Http1Settings {
        ignore_upgrades: vec![StringMatcher::new(&crate::with(|m: &mut Proto| {
          m.match_pattern = Some(MatchPattern::Exact("websocket".to_string()));
          m.ignore_case = true;
        }))
        .unwrap()],
        ..Http1Settings::default()
      };
      let (s, events) = with(
        &settings,
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Upgrade\r\nUpgrade: \
          WebSocket\r\nSec-WebSocket-Key: k\r\n\r\nGET",
      );
      let ServerEvent::Headers {
        headers,
        end_stream: true,
        ..
      } = &events[0]
      else {
        panic!("{events:?}");
      };
      assert_eq!(
        keys(headers),
        [
          ":authority=h",
          ":path=/",
          ":method=GET",
          "connection=keep-alive",
          "sec-websocket-key=k"
        ]
      );
      assert!(s.keep_alive());
      let (_, events) = with(
        &settings,
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: custom\r\n\r\n",
      );
      let ServerEvent::Headers {
        headers,
        end_stream: false,
        ..
      } = &events[0]
      else {
        panic!("{events:?}");
      };
      assert_eq!(headers.get(b"upgrade"), Some(&b"custom"[..]));
    }

    #[test]
    fn h2c_upgrades_are_ordinary_requests() {
      assert_eq!(
        decode(
          b"GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade, HTTP2-Settings, x-drop\r\nUpgrade: \
            h2c\r\nHTTP2-Settings: AAMA\r\nx-drop: 1\r\n\r\n"
        ),
        Ok(vec![
          ":authority=h".to_string(),
          ":path=/".to_string(),
          ":method=GET".to_string()
        ])
      );
      let mut s = Http1Server::default();
      s.dispatch(
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\nGET",
        false,
      );
      assert!(matches!(
        drain(&mut s)[0],
        ServerEvent::Headers {
          end_stream: true,
          ..
        }
      ));
      assert!(s.keep_alive());
    }

    #[test]
    fn connect_requests_name_only_their_authority_and_switch_to_raw_bytes() {
      let mut s = Http1Server::default();
      s.dispatch(
        b"CONNECT a.com:443 HTTP/1.1\r\nHost: b.com:443\r\nContent-Length: 0\r\n\
          Connection: keep-alive\r\n\r\nraw",
        false,
      );
      let events = drain(&mut s);
      let ServerEvent::Headers {
        headers,
        end_stream: false,
        ..
      } = &events[0]
      else {
        panic!("{events:?}")
      };
      assert_eq!(
        keys(headers),
        vec![
          ":authority=a.com:443",
          ":method=CONNECT",
          "connection=keep-alive"
        ]
      );
      assert_eq!(
        events[1 ..],
        [ServerEvent::Data {
          stream: 1,
          data: b"raw".to_vec().into(),
          end_stream: false,
          more: false
        }]
      );
      assert!(!s.keep_alive());
      s.dispatch(b"", true);
      assert_eq!(drain(&mut s), []);
      assert_eq!(
        decode(b"CONNECT a.com:443 HTTP/1.1\r\n\r\n"),
        Ok(vec![
          ":authority=a.com:443".to_string(),
          ":method=CONNECT".to_string()
        ])
      );
    }

    #[test]
    fn connect_requests_without_host_and_port_or_with_a_body_are_rejected() {
      for (request, error) in [
        (
          &b"CONNECT a.com HTTP/1.1\r\nHost: a.com\r\n\r\n"[..],
          CodecError::BadRequest("http1.invalid_url"),
        ),
        (
          b"CONNECT /a HTTP/1.1\r\nHost: a.com\r\n\r\n",
          CodecError::BadRequest("http1.invalid_url"),
        ),
        (
          b"CONNECT http://a.com:80 HTTP/1.1\r\nHost: a.com\r\n\r\n",
          CodecError::BadRequest("http1.invalid_url"),
        ),
        (
          b"CONNECT a.com:80 HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
          CodecError::BadRequest("http1.body_disallowed"),
        ),
        (
          b"CONNECT a.com:80 HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: \
            chunked\r\n\r\n",
          CodecError::BadRequest("http1.body_disallowed"),
        ),
        (
          b"CONNECT a.com:80 HTTP/1.1\r\nContent-Length: x\r\n\r\n",
          CodecError::BadRequest("http1.codec_error"),
        ),
        (
          b"CONNECT a.com:80 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
          CodecError::NotImplemented("http1.invalid_transfer_encoding"),
        ),
        (
          b"CONNECT a.com:80 HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: \
            chunked\r\n\r\n",
          CodecError::NotImplemented("http1.invalid_transfer_encoding"),
        ),
      ] {
        assert_eq!(
          decode(request),
          Err(error),
          "{}",
          String::from_utf8_lossy(request)
        );
      }
    }

    fn connected_server() -> Http1Server {
      let mut s = Http1Server::default();
      s.dispatch(b"CONNECT a.com:443 HTTP/1.1\r\n\r\n", false);
      drain(&mut s);
      s
    }

    #[test]
    fn a_successful_connect_response_is_never_chunked() {
      let mut s = connected_server();
      assert_eq!(
        response(&mut s, &[(":status", "200")], false),
        "HTTP/1.1 200 OK\r\n\r\n"
      );
      let mut out = Vec::new();
      s.encode_data(1, b"raw", false, &mut out);
      s.encode_data(1, b"", true, &mut out);
      assert_eq!(out, b"raw");
      let mut s = connected_server();
      assert_eq!(
        response(&mut s, &[(":status", "200")], true),
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"
      );
      let mut s = connected_server();
      assert_eq!(
        response(&mut s, &[(":status", "403")], false),
        "HTTP/1.1 403 Forbidden\r\ntransfer-encoding: chunked\r\n\r\n"
      );
      let mut out = Vec::new();
      s.encode_data(1, b"no", true, &mut out);
      assert_eq!(out, b"2\r\nno\r\n0\r\n\r\n");
    }

    #[test]
    fn connect_requests_name_their_authority_and_tunnel_after_any_2xx() {
      let connect = [(":authority", "a.com:443"), (":method", "CONNECT")];
      let mut c = Http1Client::default();
      assert_eq!(
        request(&mut c, &connect, false),
        "CONNECT a.com:443 HTTP/1.1\r\nhost: a.com:443\r\n\r\n"
      );
      let mut out = Vec::new();
      c.encode_request_data(b"raw", false, &mut out);
      assert_eq!(out, b"raw");
      c.dispatch(
        b"HTTP/1.1 202 Accepted\r\ntransfer-encoding: chunked\r\n\r\nb\r\n",
        false,
      );
      let events = drain_client(&mut c);
      assert!(
        matches!(
          &events[0],
          ClientEvent::Headers {
            end_stream: false,
            ..
          }
        ),
        "{events:?}"
      );
      assert_eq!(
        events[1 ..],
        [ClientEvent::Data {
          data: b"b\r\n".to_vec().into(),
          end_stream: false
        }]
      );
      assert!(c.upgraded() && !c.reusable());

      let mut c = Http1Client::default();
      request(&mut c, &connect, false);
      c.dispatch(
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno",
        false,
      );
      let events = drain_client(&mut c);
      assert_eq!(
        events[1 ..],
        [
          ClientEvent::Data {
            data: b"no".to_vec().into(),
            end_stream: false
          },
          ClientEvent::Data {
            data: Body::default(),
            end_stream: true
          }
        ]
      );
      assert!(!c.upgraded());
    }

    #[test]
    fn a_connect_tunnel_s_close_is_no_read() {
      let mut c = Http1Client::default();
      request(
        &mut c,
        &[(":authority", "a:1"), (":method", "CONNECT")],
        false,
      );
      c.dispatch(b"HTTP/1.1 200 OK\r\n\r\nbye", false);
      assert_eq!(drain_client(&mut c).len(), 2);
      c.dispatch(b"", true);
      assert_eq!(
        drain_client(&mut c),
        [ClientEvent::Error(CodecError::PrematureClose)]
      );
    }

    fn upgraded_server() -> Http1Server {
      let mut s = Http1Server::default();
      s.dispatch(WS, false);
      drain(&mut s);
      s
    }

    #[test]
    fn switching_protocols_passes_bytes_through() {
      let mut s = upgraded_server();
      assert_eq!(
        response(
          &mut s,
          &[
            (":status", "101"),
            ("connection", "upgrade"),
            ("upgrade", "websocket")
          ],
          false
        ),
        "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n"
      );
      let mut out = Vec::new();
      s.encode_data(1, b"raw", false, &mut out);
      s.encode_data(1, b"", true, &mut out);
      assert_eq!(out, b"raw");
    }

    #[test]
    fn upgrade_responses_are_never_chunked() {
      let mut s = upgraded_server();
      assert_eq!(
        response(
          &mut s,
          &[
            (":status", "200"),
            ("connection", "upgrade"),
            ("upgrade", "websocket")
          ],
          false
        ),
        "HTTP/1.1 200 OK\r\nconnection: upgrade\r\nupgrade: websocket\r\ntransfer-encoding: \
         chunked\r\n\r\n"
      );
      let mut out = Vec::new();
      s.encode_data(1, b"raw", false, &mut out);
      assert_eq!(out, b"raw");
      let mut s = upgraded_server();
      response(&mut s, &[(":status", "403")], false);
      let mut out = Vec::new();
      s.encode_data(1, b"no", true, &mut out);
      assert_eq!(out, b"2\r\nno\r\n0\r\n\r\n");
    }

    fn ws_request(c: &mut Http1Client, extra: &[(&str, &str)]) -> String {
      let mut h = vec![
        (":authority", "h"),
        (":path", "/ws"),
        (":method", "GET"),
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
      ];
      h.extend_from_slice(extra);
      request(c, &h, false)
    }

    #[test]
    fn upgrade_requests_are_not_chunked() {
      let mut c = Http1Client::default();
      assert_eq!(
        ws_request(&mut c, &[("sec-websocket-key", "k")]),
        "GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
         websocket\r\nsec-websocket-key: k\r\n\r\n"
      );
      let mut out = Vec::new();
      c.encode_request_data(b"raw", false, &mut out);
      assert_eq!(out, b"raw");
      let mut c = Http1Client::default();
      assert_eq!(
        request(
          &mut c,
          &[
            (":path", "/"),
            (":method", "POST"),
            ("connection", "upgrade"),
            ("upgrade", "foo"),
            ("content-length", "2")
          ],
          false
        ),
        "POST / HTTP/1.1\r\nconnection: upgrade\r\nupgrade: foo\r\ncontent-length: 2\r\n\r\n"
      );
    }

    #[test]
    fn websocket_requests_without_a_key_get_one() {
      let mut c = Http1Client::default();
      c.set_websocket_nonce([0, 0]);
      assert_eq!(
        ws_request(&mut c, &[]),
        "GET /ws HTTP/1.1\r\nhost: h\r\nconnection: Upgrade\r\nupgrade: \
         websocket\r\nsec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
      );
      let accept = crate::upgrade::compute_accept(b"AAAAAAAAAAAAAAAAAAAAAA==");
      c.dispatch(
        format!(
          "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \
           websocket\r\nSec-WebSocket-Accept: {accept}\r\nX: y\r\n\r\nraw"
        )
        .as_bytes(),
        false,
      );
      let events = drain_client(&mut c);
      let ClientEvent::Headers {
        headers,
        end_stream: false,
      } = &events[0]
      else {
        panic!("{events:?}")
      };
      assert_eq!(
        keys(headers),
        vec![
          ":status=101",
          "connection=Upgrade",
          "upgrade=websocket",
          "x=y"
        ]
      );
      assert_eq!(
        events[1 ..],
        [ClientEvent::Data {
          data: b"raw".to_vec().into(),
          end_stream: false
        }]
      );
    }

    #[test]
    fn a_generated_key_needs_a_matching_accept() {
      let accept = crate::upgrade::compute_accept(b"AAAAAAAAAAAAAAAAAAAAAA==");
      for response in [
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
          .to_string(),
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \
         websocket\r\nSec-WebSocket-Accept: nope\r\n\r\n"
          .to_string(),
        format!(
          "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \
           websocket\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        ),
        format!(
          "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \
           foo\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        ),
      ] {
        let mut c = Http1Client::default();
        c.set_websocket_nonce([0, 0]);
        ws_request(&mut c, &[]);
        c.dispatch(response.as_bytes(), false);
        assert_eq!(
          drain_client(&mut c),
          [ClientEvent::Error(CodecError::BadRequest(
            "http1.invalid_websocket_handshake"
          ))],
          "{response}"
        );
      }
      let mut c = Http1Client::default();
      ws_request(&mut c, &[("sec-websocket-key", "k")]);
      c.dispatch(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \
          websocket\r\nSec-WebSocket-Accept: nope\r\n\r\n",
        false,
      );
      let ClientEvent::Headers { headers, .. } = &drain_client(&mut c)[0] else {
        panic!()
      };
      assert_eq!(headers.get(b"sec-websocket-accept"), Some(&b"nope"[..]));
      let mut c = Http1Client::default();
      c.set_websocket_nonce([0, 0]);
      ws_request(&mut c, &[]);
      c.dispatch(
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n",
        false,
      );
      assert!(matches!(
        drain_client(&mut c)[0],
        ClientEvent::Headers {
          end_stream: true,
          ..
        }
      ));
    }

    #[test]
    fn upgrade_responses_are_raw_until_the_upstream_closes() {
      let mut c = Http1Client::default();
      ws_request(&mut c, &[("sec-websocket-key", "k")]);
      c.dispatch(
        b"HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: \
          1\r\n\r\nabc",
        false,
      );
      let events = drain_client(&mut c);
      assert!(matches!(
        events[0],
        ClientEvent::Headers {
          end_stream: false,
          ..
        }
      ));
      assert!(
        matches!(&events[1], ClientEvent::Data { data, end_stream: false } if data == b"abc")
      );
      assert!(!c.reusable());
      c.dispatch(b"de", true);
      assert_eq!(
        drain_client(&mut c),
        [
          ClientEvent::Data {
            data: b"de".to_vec().into(),
            end_stream: false
          },
          ClientEvent::Data {
            data: Body::default(),
            end_stream: false
          },
          ClientEvent::Error(CodecError::PrematureClose)
        ]
      );
    }

    #[test]
    fn what_an_upgraded_connection_reads_at_once_comes_up_as_one() {
      let mut c = Http1Client::default();
      ws_request(&mut c, &[("sec-websocket-key", "k")]);
      let head = b"HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nab".to_vec();
      let more = b"cd".to_vec();
      let reads: [&[u8]; 2] = [&head, &more];
      let (events, _) = super::lending_reads(crate::body::ReadSource::Upstream(3), &reads, || {
        for r in reads {
          c.dispatch(r, false);
        }
        drain_client(&mut c)
      });
      assert_eq!(
        super::response_pieces(&events, &reads),
        [vec![
          ("ab".to_string(), Some(0)),
          ("cd".to_string(), Some(1))
        ]]
      );
      c.dispatch(b"", true);
      // What ends the tunnel stays on its own.
      assert_eq!(
        drain_client(&mut c),
        [
          ClientEvent::Data {
            data: Body::default(),
            end_stream: false
          },
          ClientEvent::Error(CodecError::PrematureClose)
        ]
      );
    }

    #[test]
    fn a_switch_alone_is_followed_by_empty_data() {
      let mut c = Http1Client::default();
      ws_request(&mut c, &[("sec-websocket-key", "k")]);
      c.dispatch(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        true,
      );
      let events = drain_client(&mut c);
      assert!(
        matches!(events[0], ClientEvent::Headers { .. }),
        "{events:?}"
      );
      assert_eq!(
        events[1 ..],
        [
          ClientEvent::Data {
            data: Body::default(),
            end_stream: false
          },
          ClientEvent::Data {
            data: Body::default(),
            end_stream: false
          },
          ClientEvent::Error(CodecError::PrematureClose)
        ],
        "Envoy's codec client dispatches nothing when the upstream closes"
      );
    }

    #[test]
    fn responses_without_upgrade_headers_keep_their_framing() {
      let mut c = Http1Client::default();
      ws_request(&mut c, &[("sec-websocket-key", "k")]);
      c.dispatch(
        b"HTTP/1.1 426 Upgrade Required\r\ncontent-length: 2\r\n\r\nno",
        false,
      );
      let events = drain_client(&mut c);
      assert!(matches!(&events[1], ClientEvent::Data { data, end_stream: false } if data == b"no"));
      assert!(matches!(
        &events[2],
        ClientEvent::Data {
          end_stream: true,
          ..
        }
      ));
      let mut c = Http1Client::default();
      request(&mut c, &[(":path", "/"), (":method", "GET")], true);
      c.dispatch(
        b"HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: \
          1\r\n\r\nabc",
        false,
      );
      assert!(matches!(&drain_client(&mut c)[1], ClientEvent::Data { data, .. } if data == b"a"));
    }

    #[test]
    fn informational_and_no_content_responses_have_no_framing_headers() {
      for (response, error) in [
        (
          &b"HTTP/1.1 204 No Content\r\ncontent-length: 1\r\n\r\n"[..],
          Some("http1.content_length_not_allowed"),
        ),
        (
          b"HTTP/1.1 204 No Content\r\ntransfer-encoding: chunked\r\n\r\n",
          Some("http1.transfer_encoding_not_allowed"),
        ),
        (
          b"HTTP/1.1 100 Continue\r\ncontent-length: 1\r\n\r\n",
          Some("http1.content_length_not_allowed"),
        ),
        (
          b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n",
          None,
        ),
      ] {
        let mut c = Http1Client::default();
        request(&mut c, &[(":path", "/"), (":method", "GET")], true);
        c.dispatch(response, false);
        let events = drain_client(&mut c);
        match error {
          Some(e) => assert_eq!(events, [ClientEvent::Error(CodecError::BadRequest(e))]),
          None => {
            let ClientEvent::Headers {
              headers,
              end_stream: true,
            } = &events[0]
            else {
              panic!("{events:?}")
            };
            assert!(!headers.contains(b"content-length"));
          },
        }
      }
    }
  }

  /// The settings at random.
  fn any_settings(rnd: &mut impl FnMut() -> u64) -> Http1Settings {
    Http1Settings {
      accept_http_10: rnd().is_multiple_of(2),
      default_host_for_http_10: one(rnd, &[&b""[..], b"default"]).to_vec(),
      enable_trailers: rnd().is_multiple_of(2),
      allow_absolute_url: !rnd().is_multiple_of(4),
      allow_chunked_length: rnd().is_multiple_of(2),
      allow_custom_methods: rnd().is_multiple_of(2),
      proper_case_header_keys: rnd().is_multiple_of(4),
      preserve_header_key_case: one(rnd, &[None, None, Some(false), Some(true)]),
      stream_error_on_invalid_http_message: rnd().is_multiple_of(2),
      ignore_upgrades: Vec::new(),
      reject_obsolete_line_folding: rnd().is_multiple_of(4),
      validate_scheme: rnd().is_multiple_of(4),
    }
  }

  fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  /// Connections of requests at random, most of them what a client sends or nearly, in the pieces
  /// a connection reads, with the responses a connection manager writes: the codec reads them or
  /// fails.
  #[test]
  fn requests_at_random_are_read_or_refused() {
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut rnd = move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    };
    let rnd = &mut rnd;
    let responses = [
      map(&[(":status", "200"), ("content-length", "4")]),
      map(&[(":status", "200"), ("content-length", "4")]),
      map(&[(":status", "200"), ("content-length", "4")]),
      map(&[(":status", "200")]),
      map(&[(":status", "200")]),
      map(&[(":status", "200")]),
      map(&[(":status", "204")]),
      map(&[(":status", "304"), ("content-length", "4")]),
      map(&[
        (":status", "101"),
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
      ]),
      map(&[(":status", "400"), ("connection", "close")]),
      map(&[("x-no-status", "1")]),
    ];
    let trailers = map(&[("x-trailer", "1")]);
    let (mut requests, mut bodies, mut ends, mut errors) = (0, 0, 0, 0);
    for _ in 0 .. 20_000 {
      let mut s = Http1Server::new(
        one(rnd, &[100, 100, 100, 5]),
        one(rnd, &[60 << 10, 60 << 10, 300]),
      );
      s.set_settings(any_settings(rnd));
      s.set_underscore_action(one(
        rnd,
        &[
          UnderscoreAction::Allow,
          UnderscoreAction::Reject,
          UnderscoreAction::Drop,
        ],
      ));
      let mut bytes = Vec::new();
      for _ in 0 .. 1 + rnd() % 4 {
        let methods = [
          "GET", "GET", "GET", "POST", "POST", "HEAD", "PUT", "CONNECT", "OPTIONS", "get", "G ET",
          "", "QUERY", "PRI",
        ];
        let targets = [
          "/",
          "/",
          "/",
          "/a?b=c",
          "*",
          "http://h/p",
          "http://h",
          "h:443",
          "",
          "/ a",
          "/\u{e9}",
          "//",
          "/a#f",
        ];
        let versions = [
          "HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/2.0", "HTTP/1.2",
          "HTP/1.1", "http/1.1", "",
        ];
        // One request in six is one no client sends.
        if !rnd().is_multiple_of(6) {
          let method = one(rnd, &["GET", "GET", "POST", "HEAD", "PUT"]);
          let target = one(rnd, &["/", "/a?b=c", "http://h/p"]);
          let version = one(rnd, &["HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0"]);
          bytes.extend_from_slice(format!("{method} {target} {version}\r\n").as_bytes());
          fair_rest(rnd, &mut bytes);
          continue;
        }
        let eol = one(rnd, &["\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\n", "\r"]);
        let mut request = format!(
          "{} {} {}{eol}",
          one(rnd, &methods),
          one(rnd, &targets),
          one(rnd, &versions)
        )
        .into_bytes();
        any_rest(rnd, eol, &mut request);
        bytes.extend(damaged(rnd, request));
      }
      let mut rest = &bytes[..];
      let mut out = Vec::new();
      let mut active = None;
      let mut last = false;
      while !last {
        let n = if rnd().is_multiple_of(3) {
          (rnd() % (rest.len() as u64 + 1)) as usize
        } else {
          rest.len()
        };
        last = n == rest.len();
        s.dispatch(&rest[.. n], last && rnd().is_multiple_of(2));
        rest = &rest[n ..];
        while let Some(event) = s.poll() {
          match event {
            ServerEvent::Headers { stream, .. } => {
              requests += 1;
              active = Some(stream);
            },
            ServerEvent::Data { end_stream, .. } => {
              bodies += 1;
              ends += usize::from(end_stream);
            },
            ServerEvent::Trailers { .. } => ends += 1,
            ServerEvent::Error(_) => errors += 1,
          }
          // The response, before or after the request ends.
          let Some(stream) = active.filter(|_| rnd().is_multiple_of(3) || s.request_complete())
          else {
            continue;
          };
          if rnd().is_multiple_of(8) {
            s.encode_informational(&map(&[(":status", "100")]), &mut out);
          }
          let end = rnd().is_multiple_of(3);
          s.encode_headers(stream, one(rnd, &responses.each_ref()), end, &mut out);
          if !end {
            let end = !rnd().is_multiple_of(4);
            s.encode_data(stream, b"body", end, &mut out);
            if !end {
              s.encode_trailers(stream, &trailers, &mut out);
            }
          }
          if s.request_complete() || rnd().is_multiple_of(4) {
            s.on_stream_complete(stream);
            active = None;
          }
          out.clear();
        }
        s.settle();
      }
    }
    // Requests were read whole, one after another, and connections failed.
    assert!(
      requests > 20_000 && bodies > 5000 && ends > 3000 && errors > 3000,
      "{requests} {bodies} {ends} {errors}"
    );
  }

  /// Connections of responses at random, most of them what a server sends or nearly, to the
  /// requests a router writes: the codec reads them or fails.
  #[test]
  fn responses_at_random_are_read_or_refused() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = move || {
      seed ^= seed << 13;
      seed ^= seed >> 7;
      seed ^= seed << 17;
      seed
    };
    let rnd = &mut rnd;
    let get = [(":method", "GET"), (":path", "/"), (":authority", "h")];
    let requests = [
      map(&get),
      map(&get),
      map(&[(":method", "HEAD"), (":path", "/"), (":authority", "h")]),
      map(&[(":method", "POST"), (":path", "/"), (":authority", "h")]),
      map(&[(":method", "CONNECT"), (":authority", "h:443")]),
      map(
        &[
          &get[..],
          &[("connection", "upgrade"), ("upgrade", "websocket")],
        ]
        .concat(),
      ),
    ];
    let (mut responses, mut bodies, mut ends, mut errors, mut reused) = (0, 0, 0, 0, 0);
    for _ in 0 .. 20_000 {
      let mut c = Http1Client::default();
      c.set_enable_trailers(rnd().is_multiple_of(2));
      let mut out = Vec::new();
      for _ in 0 .. 1 + rnd() % 3 {
        let end = rnd().is_multiple_of(2);
        c.encode_request_headers(one(rnd, &requests.each_ref()), end, &mut out);
        if !end {
          c.encode_request_data(b"body", true, &mut out);
        }
        let versions = [
          "HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/2.0", "HTP/1.1", "",
        ];
        let statuses = [
          "200", "200", "200", "204", "304", "100", "101", "102", "103", "199", "404", "500", "99",
          "1000", "abc", "", "600",
        ];
        let eol = one(rnd, &["\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\n", "\r"]);
        let mut bytes = Vec::new();
        // Informational responses first, now and then.
        for _ in 0 .. one(rnd, &[0, 0, 0, 0, 1, 2]) {
          let status = one(rnd, &["100", "102", "103", "104", "199"]);
          bytes.extend_from_slice(format!("HTTP/1.1 {status} Early{eol}{eol}").as_bytes());
        }
        // One response in six is one no server sends.
        if !rnd().is_multiple_of(6) {
          let status = one(rnd, &["200 OK", "200 OK", "404 Not Found", "500 "]);
          let version = one(rnd, &["HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0"]);
          bytes.extend_from_slice(format!("{version} {status}\r\n").as_bytes());
          fair_rest(rnd, &mut bytes);
        } else {
          let mut response = format!(
            "{} {} {}{eol}",
            one(rnd, &versions),
            one(rnd, &statuses),
            one(rnd, &["OK", "OK", "", "Not Found", "a\tb"])
          )
          .into_bytes();
          any_rest(rnd, eol, &mut response);
          bytes.extend(damaged(rnd, response));
        }
        let mut rest = &bytes[..];
        let mut last = false;
        while !last {
          let n = if rnd().is_multiple_of(3) {
            (rnd() % (rest.len() as u64 + 1)) as usize
          } else {
            rest.len()
          };
          last = n == rest.len();
          c.dispatch(&rest[.. n], last && rnd().is_multiple_of(4));
          rest = &rest[n ..];
          while let Some(event) = c.poll() {
            match event {
              ClientEvent::Headers { end_stream, .. } => {
                responses += 1;
                ends += usize::from(end_stream);
              },
              ClientEvent::Data { end_stream, .. } => {
                bodies += 1;
                ends += usize::from(end_stream);
              },
              ClientEvent::Trailers(_) => ends += 1,
              ClientEvent::Informational(_) => {},
              ClientEvent::Error(_) => errors += 1,
            }
          }
        }
        // The next request goes on the connection only if the codec says it may.
        c.upgraded();
        if !c.reusable() {
          break;
        }
        reused += 1;
        out.clear();
      }
    }
    assert!(
      responses > 10_000 && bodies > 3000 && ends > 5000 && errors > 3000 && reused > 2000,
      "{responses} {bodies} {ends} {errors} {reused}"
    );
  }

  fn header_of(events: &[ServerEvent], key: &[u8]) -> Option<Vec<u8>> {
    events.iter().find_map(|e| match e {
      ServerEvent::Headers { headers, .. } => headers.get(key).map(<[u8]>::to_vec),
      _ => None,
    })
  }

  #[test]
  fn folded_header_lines_are_joined() {
    let (mut s, events) = with(
      &Http1Settings::default(),
      b"GET / HTTP/1.1\r\nHost: h\r\nX-Fold: a\r\n  b \r\n\tc\r\nX-Lf: d\n e\n\
        X-Blank: f\r\n   \r\nX-After: 1\r\n\r\n",
    );
    assert_eq!(header_of(&events, b"x-fold").unwrap(), b"a  b \tc");
    assert_eq!(header_of(&events, b"x-lf").unwrap(), b"d e");
    assert_eq!(header_of(&events, b"x-blank").unwrap(), b"f");
    assert_eq!(header_of(&events, b"x-after").unwrap(), b"1");
    // One count for the request, however many of its lines are folded.
    assert_eq!(s.take_counts().obsolete_line_folding, 1);
    assert_eq!(s.take_counts(), Http1Counts::default());
  }

  #[test]
  fn a_folded_line_in_a_later_read_is_joined() {
    let mut s = Http1Server::default();
    s.dispatch(b"GET / HTTP/1.1\r\nHost: h\r\nX-Fold: a\r\n", false);
    assert!(drain(&mut s).is_empty());
    s.settle();
    s.dispatch(b" b\r\nX-Fold-2: c\r\n", false);
    assert!(drain(&mut s).is_empty());
    s.settle();
    s.dispatch(b"\td\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n", false);
    let events = drain(&mut s);
    assert_eq!(header_of(&events, b"x-fold").unwrap(), b"a b");
    assert_eq!(header_of(&events, b"x-fold-2").unwrap(), b"c\td");
    assert_eq!(s.take_counts().obsolete_line_folding, 1);
  }

  #[test]
  fn folded_lines_count_toward_the_head_limit() {
    // 37 bytes as they came, 35 once joined.
    let mut s = Http1Server::new(DEFAULT_MAX_HEADERS, 37);
    s.dispatch(b"GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n", false);
    assert!(matches!(&drain(&mut s)[..], [ServerEvent::Headers { .. }]));
    let mut s = Http1Server::new(DEFAULT_MAX_HEADERS, 36);
    s.dispatch(b"GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n", false);
    assert!(matches!(
      &drain(&mut s)[..],
      [ServerEvent::Error(CodecError::HeadersTooLarge(
        "http1.headers_too_large"
      ))]
    ));
  }

  #[test]
  fn a_line_that_starts_with_whitespace_goes_on_no_header_after_the_request_line() {
    let (_, events) = with(
      &Http1Settings::default(),
      b"GET / HTTP/1.1\r\n X: a\r\nHost: h\r\n\r\n",
    );
    assert!(matches!(
      &events[..],
      [ServerEvent::Error(CodecError::BadRequest(
        "http1.codec_error"
      ))]
    ));
  }

  #[test]
  fn reject_obsolete_line_folding_rejects_folded_heads_and_trailers() {
    let reject = Http1Settings {
      reject_obsolete_line_folding: true,
      enable_trailers: true,
      ..Default::default()
    };
    let (mut s, events) = with(&reject, b"GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n");
    assert!(matches!(
      &events[..],
      [ServerEvent::Error(CodecError::BadRequest(
        "http1.obsolete_line_folding"
      ))]
    ));
    assert_eq!(s.take_counts().obsolete_line_folding, 1);
    // A bad method fails the request first.
    let (_, events) = with(&reject, b"G@T / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n");
    assert!(matches!(
      &events[..],
      [ServerEvent::Error(CodecError::BadRequest(
        "http1.codec_error"
      ))]
    ));
    let (mut s, events) = with(
      &reject,
      b"POST / HTTP/1.1\r\nHost: h\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\
        x-t: a\r\n b\r\n\r\n",
    );
    assert!(
      matches!(
        events.last(),
        Some(ServerEvent::Error(CodecError::BadRequest(
          "http1.obsolete_line_folding"
        )))
      ),
      "{events:?}"
    );
    assert_eq!(s.take_counts().obsolete_line_folding, 1);
  }

  #[test]
  fn folded_trailers_are_joined_and_counted_once_with_the_head() {
    let keep = Http1Settings {
      enable_trailers: true,
      ..Default::default()
    };
    let (mut s, events) = with(
      &keep,
      b"POST / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\ntransfer-encoding: chunked\r\n\r\n\
        2\r\nhi\r\n0\r\nx-t: c\r\n d\r\nx-u: e\r\n\r\n",
    );
    let trailers = events
      .iter()
      .find_map(|e| match e {
        ServerEvent::Trailers { trailers, .. } => Some(keys(trailers)),
        _ => None,
      })
      .unwrap();
    assert_eq!(trailers, ["x-t=c d", "x-u=e"]);
    assert_eq!(s.take_counts().obsolete_line_folding, 1);
  }

  #[test]
  fn underscores_are_counted() {
    let mut s = Http1Server::default();
    s.set_underscore_action(UnderscoreAction::Drop);
    s.dispatch(
      b"GET / HTTP/1.1\r\nHost: h\r\nX_A: 1\r\nX_B: 2\r\n\r\n",
      false,
    );
    drain(&mut s);
    assert_eq!(s.take_counts().dropped_headers_with_underscores, 2);
    let mut s = Http1Server::default();
    s.set_underscore_action(UnderscoreAction::Reject);
    s.dispatch(b"GET / HTTP/1.1\r\nHost: h\r\nX_A: 1\r\n\r\n", false);
    drain(&mut s);
    assert_eq!(
      s.take_counts()
        .requests_rejected_with_underscores_in_headers,
      1
    );
  }

  #[test]
  fn folded_response_lines_are_joined() {
    let mut c = Http1Client::default();
    request(
      &mut c,
      &[(":method", "GET"), (":path", "/"), (":authority", "h")],
      true,
    );
    c.dispatch(b"HTTP/1.1 200 OK\r\nx-f: a\r\n", false);
    assert!(drain_client(&mut c).is_empty());
    c.dispatch(b"  b\r\nx-g: c\n\td\r\ncontent-length: 2\r\n\r\nok", false);
    let events = drain_client(&mut c);
    let Some(ClientEvent::Headers { headers, .. }) = events.first() else {
      panic!("{events:?}");
    };
    assert_eq!(headers.get(b"x-f").unwrap(), b"a  b");
    assert_eq!(headers.get(b"x-g").unwrap(), b"c\td");
    let body: Vec<u8> = events
      .iter()
      .filter_map(|e| match e {
        ClientEvent::Data { data, .. } => Some(data.to_vec()),
        _ => None,
      })
      .flatten()
      .collect();
    assert_eq!(body, b"ok");
  }
}
