#![no_main]
//! A JSON request to the gRPC-JSON transcoder: see `grpc_json_transcoder::fuzzing::request`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
  hcm_v2::filters::grpc_json_transcoder::fuzzing::request(data);
});
