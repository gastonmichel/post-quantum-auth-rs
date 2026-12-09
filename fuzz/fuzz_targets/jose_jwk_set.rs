#![no_main]

#[path = "../../crates/foundation/jose/tests/oracles/mod.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::jwk_set(data));
