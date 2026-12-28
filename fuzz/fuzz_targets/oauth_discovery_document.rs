#![no_main]

#[path = "../../crates/features/oauth-client/tests/oracles/mod.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::discovery_document(data));
