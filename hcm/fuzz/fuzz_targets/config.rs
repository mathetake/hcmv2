#![no_main]
//! A connection manager configuration, as Envoy hands one to the module, and requests through
//! it when it loads: see `hcm_v2::fuzzing::config`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| hcm_v2::fuzzing::config(data));
