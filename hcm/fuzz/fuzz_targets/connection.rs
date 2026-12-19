#![no_main]
//! A whole connection, with routes and filters of many kinds, and what its downstream, its
//! upstreams and its timers do: see `hcm_v2::fuzzing::connection`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| hcm_v2::fuzzing::connection(data));
