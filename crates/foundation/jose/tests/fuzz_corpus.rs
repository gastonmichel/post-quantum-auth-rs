//! Runs each fuzz oracle on each file of the committed corpus in `fuzz-corpus/` (QA-2).
//!
//! The fuzz targets must have a nightly compiler. This test runs the same checks on the stable compiler.
#![allow(clippy::panic, clippy::expect_used)]

mod oracles;

use std::path::PathBuf;

/// The oracle of one fuzz target.
type Oracle = fn(&[u8]);

/// The fuzz targets, with the oracle of each target.
const TARGETS: [(&str, Oracle); 3] = [
    ("jose_compact_jws", oracles::compact_jws),
    ("jose_jwt", oracles::jwt),
    ("jose_jwk_set", oracles::jwk_set),
];

#[test]
fn qa_2_each_corpus_file_passes_the_oracle_of_its_fuzz_target() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz-corpus");
    for (target, oracle) in TARGETS {
        let directory = corpus.join(target);
        let mut count = 0;
        for entry in std::fs::read_dir(&directory).expect("the corpus directory must exist") {
            let path = entry.expect("the corpus entry must be readable").path();
            let data = std::fs::read(&path).expect("the corpus file must be readable");
            oracle(&data);
            count += 1;
        }
        assert!(count > 0, "the corpus of {target} is empty");
    }
}

/// The corpus has a valid token for each verifier. Thus the fuzzer starts from inputs
/// that reach the signature check and the claim checks.
#[test]
fn qa_2_the_corpus_has_a_token_that_each_verifier_accepts() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz-corpus");
    let read = |name: &str| std::fs::read(corpus.join(name)).expect("the seed must exist");
    assert!(oracles::jws_is_accepted(&read(
        "jose_compact_jws/rfc9964-ml-dsa-65"
    )));
    assert!(oracles::jws_is_accepted(&read(
        "jose_compact_jws/rust-interop"
    )));
    assert!(oracles::jwt_is_accepted(&read("jose_jwt/rust-interop")));
}
