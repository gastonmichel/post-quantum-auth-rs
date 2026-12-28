//! Runs each fuzz oracle on each file of the committed corpus in `fuzz-corpus/` (QA-2).
//!
//! The fuzz targets need a nightly compiler. This test runs the same checks on the stable compiler.
#![allow(clippy::panic, clippy::expect_used)]

mod oracles;

use std::path::PathBuf;

/// The oracle of one fuzz target.
type Oracle = fn(&[u8]);

/// The fuzz targets, with the oracle of each target.
const TARGETS: [(&str, Oracle); 3] = [
    ("oauth_id_token", oracles::id_token),
    ("oauth_key_set", oracles::key_set),
    ("oauth_discovery_document", oracles::discovery_document),
];

#[test]
fn qa_2_oac_10_each_corpus_file_passes_the_oracle_of_its_fuzz_target() {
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

/// The corpus has a token that the oracle accepts and a key set with keys. Thus the fuzzer
/// starts from inputs that reach the claim checks and the key parser.
#[test]
fn qa_2_oac_10_the_corpus_has_a_token_and_a_key_set_that_the_oracles_accept() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz-corpus");
    let read = |name: &str| std::fs::read(corpus.join(name)).expect("the seed must exist");
    assert!(oracles::id_token_is_accepted(&read("oauth_id_token/rs256")));
    assert!(oracles::id_token_is_accepted(&read(
        "oauth_id_token/aud-permitted-azp"
    )));
    assert!(oracles::id_token_is_accepted(&read(
        "oauth_id_token/nbf-correct"
    )));
    for refused in [
        "aud-not-permitted",
        "aud-not-text",
        "aud-no-azp",
        "nbf-future",
    ] {
        assert!(!oracles::id_token_is_accepted(&read(&format!(
            "oauth_id_token/{refused}"
        ))));
    }
    for set in ["use-enc", "key-ops", "private-members"] {
        assert!(oracles::key_set_has_keys(&read(&format!(
            "oauth_key_set/{set}"
        ))));
    }
    assert!(oracles::key_set_has_keys(&read("oauth_key_set/google")));
    assert!(oracles::key_set_has_keys(&read("oauth_key_set/microsoft")));
}

/// The corpus has discovery documents that the oracle accepts, with each source of an address.
/// Thus the fuzzer starts from inputs that reach the checks of the addresses (OAC-11).
#[test]
fn qa_2_oac_11_the_corpus_has_discovery_documents_that_the_oracle_accepts() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz-corpus");
    let read = |name: &str| std::fs::read(corpus.join(name)).expect("the seed must exist");
    for name in ["standard", "google-like", "outside-origin", "other-port"] {
        let data = read(&format!("oauth_discovery_document/{name}"));
        assert!(oracles::discovery_document_is_accepted(&data), "{name}");
    }
    for name in [
        "issuer-with-slash",
        "duplicate-issuer",
        "missing-jwks",
        "user-name",
    ] {
        let data = read(&format!("oauth_discovery_document/{name}"));
        assert!(!oracles::discovery_document_is_accepted(&data), "{name}");
    }
}
