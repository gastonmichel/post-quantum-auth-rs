#![no_main]

#[path = "../../crates/foundation/codec/tests/oracles/mod.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::set_cookie(data));
