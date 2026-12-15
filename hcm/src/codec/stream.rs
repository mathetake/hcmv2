//! The codec a [`crate::connection::Connection`] serves its streams with: HTTP/1, or one stream of
//! a multiplexed connection, whose own codec decodes the stream's events and encodes what this
//! queues.

use super::http1::Http1Server;
use super::{ServerCodec, ServerEvent, StreamId};
use crate::body::Body;
use crate::headers::HeaderMap;
use std::collections::VecDeque;

/// What a stream of a multiplexed connection sends downstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamOutput {
  Informational(HeaderMap),
  Headers {
    headers: HeaderMap,
    end_stream: bool,
  },
  Data {
    data: Body,
    end_stream: bool,
  },
  Trailers(HeaderMap),
}

/// One stream of a multiplexed connection.
#[derive(Debug, Default)]
pub struct StreamCodec {
  events: VecDeque<ServerEvent>,
  output: Vec<StreamOutput>,
  request_complete: bool,
}

impl StreamCodec {
  pub fn push(&mut self, event: ServerEvent) {
    self.events.push_back(event);
  }

  pub fn take_output(&mut self) -> Vec<StreamOutput> {
    std::mem::take(&mut self.output)
  }
}

// Boxing the HTTP/1 codec would cost each connection an allocation.
#[allow(clippy::large_enum_variant)]
pub enum DownstreamCodec {
  Http1(Http1Server),
  Stream(StreamCodec),
}

impl DownstreamCodec {
  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    if let DownstreamCodec::Http1(c) = self {
      c.dispatch(data, end_stream);
    }
  }

  /// The read the codec was dispatched is going away: what the codec keeps of it is copied.
  pub fn settle(&mut self) {
    if let DownstreamCodec::Http1(c) = self {
      c.settle();
    }
  }

  pub fn poll(&mut self) -> Option<ServerEvent> {
    match self {
      DownstreamCodec::Http1(c) => c.poll(),
      DownstreamCodec::Stream(s) => {
        let event = s.events.pop_front()?;
        s.request_complete |= matches!(
          event,
          ServerEvent::Headers {
            end_stream: true,
            ..
          } | ServerEvent::Data {
            end_stream: true,
            ..
          } | ServerEvent::Trailers { .. }
        );
        Some(event)
      },
    }
  }

  pub fn saw_end_stream(&self) -> bool {
    match self {
      DownstreamCodec::Http1(c) => c.saw_end_stream(),
      DownstreamCodec::Stream(_) => false,
    }
  }

  pub fn is_idle(&self) -> bool {
    match self {
      DownstreamCodec::Http1(c) => c.is_idle(),
      DownstreamCodec::Stream(s) => s.events.is_empty(),
    }
  }

  pub fn is_closed(&self) -> bool {
    match self {
      DownstreamCodec::Http1(c) => c.is_closed(),
      DownstreamCodec::Stream(_) => false,
    }
  }

  pub fn http10(&self) -> bool {
    match self {
      DownstreamCodec::Http1(c) => c.http10(),
      DownstreamCodec::Stream(_) => false,
    }
  }

  pub fn keep_alive(&self) -> bool {
    match self {
      DownstreamCodec::Http1(c) => c.keep_alive(),
      DownstreamCodec::Stream(_) => true,
    }
  }

  pub fn request_complete(&self) -> bool {
    match self {
      DownstreamCodec::Http1(c) => c.request_complete(),
      DownstreamCodec::Stream(s) => s.request_complete,
    }
  }

  pub fn on_stream_complete(&mut self, stream: StreamId) {
    if let DownstreamCodec::Http1(c) = self {
      c.on_stream_complete(stream);
    }
  }

  pub fn encode_informational(&mut self, headers: &HeaderMap, out: &mut Vec<u8>) {
    match self {
      DownstreamCodec::Http1(c) => c.encode_informational(headers, out),
      DownstreamCodec::Stream(s) => s.output.push(StreamOutput::Informational(headers.clone())),
    }
  }

  pub fn encode_headers(
    &mut self,
    stream: StreamId,
    headers: &HeaderMap,
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    match self {
      DownstreamCodec::Http1(c) => c.encode_headers(stream, headers, end_stream, out),
      DownstreamCodec::Stream(s) => s.output.push(StreamOutput::Headers {
        headers: headers.clone(),
        end_stream,
      }),
    }
  }

  pub fn encode_data_owned(
    &mut self,
    _stream: StreamId,
    data: Vec<u8>,
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    match self {
      DownstreamCodec::Http1(c) => c.encode_data_owned(data, end_stream, out),
      DownstreamCodec::Stream(s) => s.output.push(StreamOutput::Data {
        data: data.into(),
        end_stream,
      }),
    }
  }

  /// Encodes a body piece without copying it: the framing that goes before it into `out`, and
  /// after it into `tail`. Returns the piece, if it goes between them.
  pub fn encode_body(
    &mut self,
    _stream: StreamId,
    data: Body,
    end_stream: bool,
    out: &mut Vec<u8>,
    tail: &mut Vec<u8>,
  ) -> Option<Body> {
    match self {
      DownstreamCodec::Http1(c) => c
        .frame_response_data(data.len(), end_stream, out, tail)
        .then_some(data)
        .filter(|d| !d.is_empty()),
      DownstreamCodec::Stream(s) => {
        s.output.push(StreamOutput::Data { data, end_stream });
        None
      },
    }
  }

  pub fn encode_data(
    &mut self,
    stream: StreamId,
    data: &[u8],
    end_stream: bool,
    out: &mut Vec<u8>,
  ) {
    match self {
      DownstreamCodec::Http1(c) => c.encode_data(stream, data, end_stream, out),
      DownstreamCodec::Stream(s) => s.output.push(StreamOutput::Data {
        data: data.into(),
        end_stream,
      }),
    }
  }

  pub fn encode_trailers(&mut self, stream: StreamId, trailers: &HeaderMap, out: &mut Vec<u8>) {
    match self {
      DownstreamCodec::Http1(c) => c.encode_trailers(stream, trailers, out),
      DownstreamCodec::Stream(s) => s.output.push(StreamOutput::Trailers(trailers.clone())),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn headers(end_stream: bool) -> ServerEvent {
    ServerEvent::Headers {
      stream: 1,
      headers: HeaderMap::new(),
      end_stream,
    }
  }

  #[test]
  fn a_stream_codec_hands_out_what_was_pushed() {
    let mut c = DownstreamCodec::Stream(StreamCodec::default());
    assert!(c.is_idle());
    let DownstreamCodec::Stream(s) = &mut c else {
      unreachable!()
    };
    s.push(headers(false));
    assert!(!c.is_idle());
    assert_eq!(c.poll(), Some(headers(false)));
    assert!(!c.request_complete());
    assert_eq!(c.poll(), None);
    assert!(!c.saw_end_stream() && !c.is_closed() && !c.http10() && c.keep_alive());
  }

  #[test]
  fn a_stream_request_completes_with_its_last_event() {
    for last in [
      headers(true),
      ServerEvent::Data {
        stream: 1,
        data: crate::body::Body::default(),
        end_stream: true,
        more: false,
      },
      ServerEvent::Trailers {
        stream: 1,
        trailers: HeaderMap::new(),
      },
    ] {
      let mut s = StreamCodec::default();
      s.push(last);
      let mut c = DownstreamCodec::Stream(s);
      c.poll();
      assert!(c.request_complete());
    }
  }

  #[test]
  fn a_stream_codec_queues_its_response() {
    let mut c = DownstreamCodec::Stream(StreamCodec::default());
    let mut out = Vec::new();
    let mut h = HeaderMap::new();
    h.add(b":status", b"100");
    c.encode_informational(&h, &mut out);
    c.encode_headers(1, &h, false, &mut out);
    c.encode_data(1, b"x", false, &mut out);
    c.encode_trailers(1, &h, &mut out);
    c.dispatch(b"ignored", true);
    c.on_stream_complete(1);
    assert!(out.is_empty());
    let DownstreamCodec::Stream(s) = &mut c else {
      unreachable!()
    };
    assert_eq!(
      s.take_output(),
      vec![
        StreamOutput::Informational(h.clone()),
        StreamOutput::Headers {
          headers: h.clone(),
          end_stream: false
        },
        StreamOutput::Data {
          data: b"x".to_vec().into(),
          end_stream: false
        },
        StreamOutput::Trailers(h),
      ]
    );
    assert!(s.take_output().is_empty());
  }
}
