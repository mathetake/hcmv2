#![no_main]
//! A whole connection, as the `connection` target runs one, with the filters that target's
//! configuration leaves out: see `hcm_v2::fuzzing::filters`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| hcm_v2::fuzzing::filters(data));
