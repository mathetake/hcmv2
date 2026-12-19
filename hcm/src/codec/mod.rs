//! Sans-IO codecs. A server codec turns downstream bytes into per-stream events and encodes
//! per-stream responses; HTTP/1 has one active stream at a time, and an HTTP/2 codec can implement
//! the same trait with many.

pub mod body;
mod hpack;
pub mod http1;
pub mod http2;
#[cfg(test)]
pub(crate) mod random;
pub(crate) mod request_line;
pub mod stream;
pub mod upstream;

use crate::body::Body;
use crate::headers::HeaderMap;

pub type StreamId = u64;

/// What the server codec does with a request header whose name has an underscore, as
/// `headers_with_underscores_action` says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnderscoreAction {
  #[default]
  Allow,
  Reject,
  Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
  BadRequest(&'static str),
  Forbidden(&'static str),
  HeadersTooLarge(&'static str),
  NotImplemented(&'static str),
  UpgradeRequired(&'static str),
  /// The peer closed the connection in the middle of a message.
  PrematureClose,
  /// The HTTP/2 peer reset the stream.
  RemoteReset,
  /// The HTTP/2 peer refused the stream, before it processed any of it.
  RemoteRefusedStreamReset,
}

impl CodecError {
  pub fn status(&self) -> u32 {
    match self {
      CodecError::BadRequest(_) | CodecError::PrematureClose => 400,
      CodecError::RemoteReset | CodecError::RemoteRefusedStreamReset => 503,
      CodecError::Forbidden(_) => 403,
      CodecError::HeadersTooLarge(_) => 431,
      CodecError::NotImplemented(_) => 501,
      CodecError::UpgradeRequired(_) => 426,
    }
  }

  pub fn details(&self) -> &'static str {
    match self {
      CodecError::BadRequest(d)
      | CodecError::Forbidden(d)
      | CodecError::HeadersTooLarge(d)
      | CodecError::NotImplemented(d)
      | CodecError::UpgradeRequired(d) => d,
      CodecError::PrematureClose => "http1.premature_close",
      CodecError::RemoteReset => "http2.remote_reset",
      CodecError::RemoteRefusedStreamReset => "http2.remote_refuse",
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ServerEvent {
  Headers {
    stream: StreamId,
    headers: HeaderMap,
    end_stream: bool,
  },
  Data {
    stream: StreamId,
    data: Body,
    end_stream: bool,
    /// More of the data Envoy's codec passes on at once follows: the rest of an HTTP/2 frame.
    more: bool,
  },
  Trailers {
    stream: StreamId,
    trailers: HeaderMap,
  },
  /// A protocol error. The connection can't be reused after it.
  Error(CodecError),
}

pub trait ServerCodec {
  /// Feeds downstream bytes. `end_stream` reports that the downstream half-closed.
  fn dispatch(&mut self, data: &[u8], end_stream: bool);
  /// Returns the next decoded event, or `None` until more bytes arrive or a stream completes.
  fn poll(&mut self) -> Option<ServerEvent>;
  fn encode_headers(
    &mut self,
    stream: StreamId,
    headers: &HeaderMap,
    end_stream: bool,
    out: &mut Vec<u8>,
  );
  fn encode_data(&mut self, stream: StreamId, data: &[u8], end_stream: bool, out: &mut Vec<u8>);
  fn encode_trailers(&mut self, stream: StreamId, trailers: &HeaderMap, out: &mut Vec<u8>);
  /// Reports that both directions of `stream` are complete, so the codec can decode the next one.
  fn on_stream_complete(&mut self, stream: StreamId);
}

/// The reason phrase Envoy writes for `code` (`CodeUtility::toString`).
pub fn reason_phrase(code: u32) -> &'static str {
  match code {
    100 => "Continue",
    101 => "Switching Protocols",
    200 => "OK",
    201 => "Created",
    202 => "Accepted",
    203 => "Non-Authoritative Information",
    204 => "No Content",
    205 => "Reset Content",
    206 => "Partial Content",
    207 => "Multi-Status",
    208 => "Already Reported",
    226 => "IM Used",
    300 => "Multiple Choices",
    301 => "Moved Permanently",
    302 => "Found",
    303 => "See Other",
    304 => "Not Modified",
    305 => "Use Proxy",
    307 => "Temporary Redirect",
    308 => "Permanent Redirect",
    400 => "Bad Request",
    401 => "Unauthorized",
    402 => "Payment Required",
    403 => "Forbidden",
    404 => "Not Found",
    405 => "Method Not Allowed",
    406 => "Not Acceptable",
    407 => "Proxy Authentication Required",
    408 => "Request Timeout",
    409 => "Conflict",
    410 => "Gone",
    411 => "Length Required",
    412 => "Precondition Failed",
    413 => "Payload Too Large",
    414 => "URI Too Long",
    415 => "Unsupported Media Type",
    416 => "Range Not Satisfiable",
    417 => "Expectation Failed",
    421 => "Misdirected Request",
    422 => "Unprocessable Entity",
    423 => "Locked",
    424 => "Failed Dependency",
    425 => "Too Early",
    426 => "Upgrade Required",
    428 => "Precondition Required",
    429 => "Too Many Requests",
    431 => "Request Header Fields Too Large",
    500 => "Internal Server Error",
    501 => "Not Implemented",
    502 => "Bad Gateway",
    503 => "Service Unavailable",
    504 => "Gateway Timeout",
    505 => "HTTP Version Not Supported",
    506 => "Variant Also Negotiates",
    507 => "Insufficient Storage",
    508 => "Loop Detected",
    510 => "Not Extended",
    511 => "Network Authentication Required",
    599 => "Last Unassigned Server Error Code",
    _ => "Unknown",
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn codec_error_statuses() {
    assert_eq!(CodecError::BadRequest("x").status(), 400);
    assert_eq!(CodecError::PrematureClose.status(), 400);
    assert_eq!(CodecError::HeadersTooLarge("x").status(), 431);
    assert_eq!(CodecError::NotImplemented("x").status(), 501);
    assert_eq!(CodecError::UpgradeRequired("x").status(), 426);
    assert_eq!(CodecError::BadRequest("d").details(), "d");
    assert_eq!(
      CodecError::PrematureClose.details(),
      "http1.premature_close"
    );
  }

  #[test]
  fn reason_phrases() {
    assert_eq!(reason_phrase(200), "OK");
    assert_eq!(reason_phrase(403), "Forbidden");
    assert_eq!(reason_phrase(103), "Unknown");
    assert_eq!(reason_phrase(598), "Unknown");
    assert_eq!(reason_phrase(599), "Last Unassigned Server Error Code");
  }
}
