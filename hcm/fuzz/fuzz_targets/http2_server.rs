#![no_main]
//! What a downstream sends the HTTP/2 server codec, after the connection preface and its first
//! `SETTINGS`, in reads split at each 0xff 0xfe. Each stream whose request ends is answered.

use hcm_v2::codec::http2::{Http2Event, Http2Server, Http2Settings};
use hcm_v2::headers::HeaderMap;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
  let mut codec = Http2Server::new(&Http2Settings::default());
  let mut response = HeaderMap::default();
  response.add(b":status", b"200");
  codec.dispatch(
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
    false,
  );
  let mut rest = data;
  loop {
    let (read, next) = match rest.windows(2).position(|w| w == [0xff, 0xfe]) {
      Some(i) => (&rest[.. i], Some(&rest[i + 2 ..])),
      None => (rest, None),
    };
    codec.dispatch(read, false);
    while let Some(event) = codec.poll() {
      let ended = match event {
        Http2Event::Headers {
          stream, end_stream, ..
        }
        | Http2Event::Data {
          stream, end_stream, ..
        } => end_stream.then_some(stream),
        Http2Event::Trailers { stream, .. } => Some(stream),
        _ => None,
      };
      if let Some(stream) = ended {
        if codec.has_stream(stream) {
          codec.encode_headers(stream, &response, false);
          codec.encode_data(stream, b"ok", true);
        }
      }
    }
    let _ = codec.take_pieces();
    if codec.is_closed() {
      return;
    }
    match next {
      Some(n) => rest = n,
      None => break,
    }
  }
  codec.dispatch(&[], true);
  while codec.poll().is_some() {}
});
