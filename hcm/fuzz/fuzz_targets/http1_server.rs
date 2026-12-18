#![no_main]
//! What a downstream sends the HTTP/1 server codec, in reads split at each 0xff. Each request
//! that ends is answered, so the codec goes on to the next.

use hcm_v2::codec::http1::Http1Server;
use hcm_v2::codec::{ServerCodec, ServerEvent};
use hcm_v2::headers::HeaderMap;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
  let Some((&pick, data)) = data.split_first() else {
    return;
  };
  let mut codec = Http1Server::new(100, if pick & 1 == 0 { 60 * 1024 } else { 256 });
  codec.set_enable_trailers(pick & 2 != 0);
  let mut response = HeaderMap::default();
  response.add(b":status", b"200");
  let mut out = Vec::new();
  let mut drain = |codec: &mut Http1Server| {
    while let Some(event) = codec.poll() {
      let ended = match event {
        ServerEvent::Headers {
          stream, end_stream, ..
        } => end_stream.then_some(stream),
        ServerEvent::Data {
          stream, end_stream, ..
        } => end_stream.then_some(stream),
        ServerEvent::Trailers { stream, .. } => Some(stream),
        ServerEvent::Error(_) => return false,
      };
      if let Some(stream) = ended {
        codec.encode_headers(stream, &response, false, &mut out);
        codec.encode_data(stream, b"ok", true, &mut out);
        codec.on_stream_complete(stream);
      }
    }
    true
  };
  for read in data.split(|&b| b == 0xff) {
    codec.dispatch(read, false);
    if !drain(&mut codec) {
      return;
    }
  }
  codec.dispatch(&[], true);
  drain(&mut codec);
});
