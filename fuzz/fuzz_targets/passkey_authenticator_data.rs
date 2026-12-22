#![no_main]

#[path = "../../crates/features/passkeys/tests/oracles/mod.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::authenticator_data(data));
