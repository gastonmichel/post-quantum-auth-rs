#![no_main]

#[path = "../../crates/foundation/types/tests/oracles/mod.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::timestamp(data));
