//! The codec a [`crate::connection::Connection`] serves its streams with: HTTP/1, or one stream of
//! a multiplexed connection, whose own codec decodes the stream's events and encodes what this
//! queues.

use super::http1::Http1Server;
use super::{ServerCodec, ServerEvent, StreamId};
use crate::body::Body;
use crate::headers::HeaderMap;
use crate::queue::Queue;
use smallvec::SmallVec;
use std::sync::Arc;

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

/// What a stream sends downstream at a time: mostly its headers, its body, and its trailers or
/// the end of its body.
pub type StreamOutputs = SmallVec<[StreamOutput; 3]>;

/// The tries whose responses ended, each with the number of outputs queued before its end and its
/// cluster.
pub type EndedTries = SmallVec<[(u64, usize, Arc<str>); 1]>;

/// One stream of a multiplexed connection.
#[derive(Debug, Default)]
pub struct StreamCodec {
  events: Queue<[Option<ServerEvent>; 2]>,
  output: StreamOutputs,
  request_complete: bool,
  /// The tries whose responses ended, each with the number of outputs queued before: Envoy's codec
  /// took those while the router still had the try.
  ended: EndedTries,
}

impl StreamCodec {
  pub fn push(&mut self, event: ServerEvent) {
    self.events.push_back(event);
  }

  /// Whether there is output or an ended try to take.
  pub fn has_output(&self) -> bool {
    !self.output.is_empty() || !self.ended.is_empty()
  }

  pub fn take_output(&mut self) -> StreamOutputs {
    std::mem::take(&mut self.output)
  }

  /// The response of the try `id` to `cluster` ended: what is queued from here on reaches Envoy's
  /// codec after the router let go of the try.
  pub fn mark_ended(&mut self, id: u64, cluster: Arc<str>) {
    self.ended.push((id, self.output.len(), cluster));
  }

  /// The tries whose responses ended since this was last taken.
  pub fn take_ended(&mut self) -> EndedTries {
    std::mem::take(&mut self.ended)
  }

  /// Queues `output`. A piece of the body joins the piece before it that waits, as its frames go
  /// one after the other for them: neither is copied. A piece that comes after a try's end joins
  /// no piece from before it, unless it is empty. The end of a body that comes on its own, after
  /// data, stays on its own: Envoy's codec writes a frame for it, which counts for its limits on
  /// frames.
  fn push_output(&mut self, output: StreamOutput) {
    let after_end = self
      .ended
      .last()
      .is_some_and(|(_, at, _)| *at == self.output.len());
    let output = match (output, self.output.last_mut()) {
      (
        StreamOutput::Data { data, end_stream },
        Some(StreamOutput::Data {
          data: before,
          end_stream: ended @ false,
        }),
      ) if (!after_end || data.is_empty())
        && !(end_stream && data.is_empty() && !before.is_empty()) =>
      {
        before.append(data);
        *ended = end_stream;
        return;
      },
      (output, _) => output,
    };
    self.output.push(output);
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

  /// The HTTP/1 codec's `http1.*` counts since they were last taken.
  pub fn take_http1_counts(&mut self) -> crate::codec::http1::Http1Counts {
    match self {
      DownstreamCodec::Http1(c) => c.take_counts(),
      DownstreamCodec::Stream(_) => Default::default(),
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
      DownstreamCodec::Stream(s) => s.push_output(StreamOutput::Informational(headers.clone())),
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
      DownstreamCodec::Stream(s) => s.push_output(StreamOutput::Headers {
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
      DownstreamCodec::Stream(s) => s.push_output(StreamOutput::Data {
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
        s.push_output(StreamOutput::Data { data, end_stream });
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
      DownstreamCodec::Stream(s) => s.push_output(StreamOutput::Data {
        data: data.into(),
        end_stream,
      }),
    }
  }

  pub fn encode_trailers(&mut self, stream: StreamId, trailers: &HeaderMap, out: &mut Vec<u8>) {
    match self {
      DownstreamCodec::Http1(c) => c.encode_trailers(stream, trailers, out),
      DownstreamCodec::Stream(s) => s.push_output(StreamOutput::Trailers(trailers.clone())),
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
      s.take_output().into_vec(),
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

  #[test]
  fn a_body_in_pieces_goes_with_its_headers_and_trailers_as_three_outputs_of_its_pieces() {
    let mut s = StreamCodec::default();
    s.push_output(StreamOutput::Headers {
      headers: HeaderMap::new(),
      end_stream: false,
    });
    for piece in [&b"a"[..], b"b", b"c"] {
      s.push_output(StreamOutput::Data {
        data: Body::Shared(bytes::Bytes::from_static(piece)),
        end_stream: false,
      });
    }
    s.push_output(StreamOutput::Trailers(HeaderMap::new()));
    let out = s.take_output();
    assert_eq!((out.len(), out.spilled()), (3, false));
    let StreamOutput::Data {
      data,
      end_stream: false,
    } = &out[1]
    else {
      panic!("{out:?}");
    };
    assert_eq!(data.parts().collect::<Vec<_>>(), [b"a", b"b", b"c"]);
  }

  /// What comes after a try's end reaches the codec after the router let go of the try, so that
  /// it joins nothing from before, but for a piece with nothing in it.
  #[test]
  fn a_piece_after_a_tries_end_joins_no_piece_from_before_it_but_an_empty_one() {
    let data = |d: &[u8], end_stream| StreamOutput::Data {
      data: d.to_vec().into(),
      end_stream,
    };
    for (after, joined) in [
      (
        vec![data(b"b", false), data(b"", true)],
        vec![data(b"a", false), data(b"b", false), data(b"", true)],
      ),
      (
        vec![data(b"b", true)],
        vec![data(b"a", false), data(b"b", true)],
      ),
      (
        vec![data(b"", true)],
        vec![data(b"a", false), data(b"", true)],
      ),
      (vec![data(b"", false)], vec![data(b"a", false)]),
    ] {
      let mut s = StreamCodec::default();
      s.push_output(data(b"a", false));
      s.mark_ended(7, "backend".into());
      for output in after {
        s.push_output(output);
      }
      assert_eq!(s.take_output().into_vec(), joined);
      let ended = s.take_ended();
      assert_eq!(ended.len(), 1);
      assert_eq!((ended[0].0, ended[0].1, &*ended[0].2), (7, 1, "backend"));
      assert!(s.take_ended().is_empty());
    }
  }

  #[test]
  fn a_piece_of_a_body_joins_the_piece_before_it_that_waits() {
    let mut c = DownstreamCodec::Stream(StreamCodec::default());
    let mut out = Vec::new();
    let h = HeaderMap::new();
    let data = |d: &[u8], end_stream| StreamOutput::Data {
      data: d.to_vec().into(),
      end_stream,
    };
    c.encode_headers(1, &h, false, &mut out);
    c.encode_data(1, b"", true, &mut out);
    c.encode_data(1, b"x", false, &mut out);
    c.encode_data(1, b"", true, &mut out);
    c.encode_data(1, b"", true, &mut out);
    c.encode_data(1, b"y", false, &mut out);
    c.encode_data(1, b"z", true, &mut out);
    c.encode_data(1, b"", false, &mut out);
    c.encode_data(1, b"", true, &mut out);
    let DownstreamCodec::Stream(s) = &mut c else {
      unreachable!()
    };
    assert_eq!(
      s.take_output().into_vec(),
      vec![
        StreamOutput::Headers {
          headers: h,
          end_stream: false
        },
        data(b"", true),
        // The end of a body that comes after its data stays on its own.
        data(b"x", false),
        data(b"", true),
        data(b"", true),
        // The end that comes with data goes with what waits.
        data(b"yz", true),
        data(b"", true),
      ]
    );
  }
}
