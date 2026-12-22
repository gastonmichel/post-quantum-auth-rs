//! Runs each fuzz oracle on each file of the committed corpus in `fuzz-corpus/` (QA-2).
//!
//! The fuzz targets need a nightly compiler. This test runs the same checks on the stable compiler.
#![allow(clippy::panic, clippy::expect_used)]

mod oracles;

use std::path::PathBuf;

/// The oracle of one fuzz target.
type Oracle = fn(&[u8]);

/// The fuzz targets, with the oracle of each target.
const TARGETS: [(&str, Oracle); 7] = [
    ("cookie_header", oracles::cookie_header),
    ("set_cookie", oracles::set_cookie),
    ("form_body", oracles::form_body),
    ("percent_decode", oracles::percent),
    ("origin", oracles::origin),
    ("redirect_target", oracles::redirect_target),
    ("cbor", oracles::cbor),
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
