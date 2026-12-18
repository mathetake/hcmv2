#![no_main]
//! What an upstream answers a request with, to the HTTP/1 or the HTTP/2 client codec as the first
//! byte picks, in reads split at each 0xff 0xfe.

use hcm_v2::codec::http1::ClientEvent;
use hcm_v2::codec::http2::Http2Settings;
use hcm_v2::codec::upstream::UpstreamCodec;
use hcm_v2::headers::HeaderMap;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
  let Some((&pick, data)) = data.split_first() else {
    return;
  };
  let mut codec = if pick & 1 == 0 {
    UpstreamCodec::default()
  } else {
    UpstreamCodec::http2(&Http2Settings::default())
  };
  let mut request = HeaderMap::default();
  let method: &[u8] = match pick >> 1 & 3 {
    0 => b"GET",
    1 => b"HEAD",
    2 => b"POST",
    _ => b"CONNECT",
  };
  request.add(b":method", method);
  request.add(b":scheme", b"http");
  request.add(b":authority", b"a");
  request.add(b":path", b"/");
  let mut out = Vec::new();
  codec.encode_request_headers(&request, pick & 8 != 0, &mut out);
  let _ = codec.start();
  let mut rest = data;
  loop {
    let (read, next) = match rest.windows(2).position(|w| w == [0xff, 0xfe]) {
      Some(i) => (&rest[.. i], Some(&rest[i + 2 ..])),
      None => (rest, None),
    };
    codec.dispatch(read, false);
    while let Some(event) = codec.poll() {
      if matches!(event, ClientEvent::Error(_)) {
        return;
      }
    }
    let _ = codec.take_output();
    match next {
      Some(n) => rest = n,
      None => break,
    }
  }
  codec.dispatch(&[], true);
  while codec.poll().is_some() {}
});
