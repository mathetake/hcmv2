#![no_main]
//! A gRPC response to the gRPC-JSON transcoder: see `grpc_json_transcoder::fuzzing::response`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
  hcm_v2::filters::grpc_json_transcoder::fuzzing::response(data);
});
