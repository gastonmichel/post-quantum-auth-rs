//! Property tests of the CBOR decoder (PKY-5, QA-2).
//!
//! The workspace has no property-test crate. Thus a small generator with a fixed seed makes the values.
//! The tests use no real entropy, and each run examines the same values.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod oracles;

use oracles::Tree;
use pqauth_codec::cbor::{self, MAX_DEPTH};

/// The number of generated values in each test.
const CASES: usize = 3_000;

/// The integers at the boundaries of the forms of a head.
const BOUNDARIES: [u64; 11] = [
    0,
    1,
    23,
    24,
    255,
    256,
    65_535,
    65_536,
    4_294_967_295,
    4_294_967_296,
    u64::MAX,
];

/// The lengths at the boundaries of the first two forms of a head.
const LENGTHS: [usize; 6] = [0, 1, 23, 24, 255, 256];

/// Characters of one, two, three and four bytes in UTF-8.
const CHARACTERS: [char; 6] = ['a', 'Z', '\0', '\u{fc}', '\u{6c34}', '\u{10151}'];

/// A xorshift64* generator. It is deterministic, and it is not for cryptography.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn integer(&mut self) -> u64 {
        if self.below(2) == 0 {
            BOUNDARIES[self.below(BOUNDARIES.len())]
        } else {
            self.next() >> self.below(64)
        }
    }

    fn length(&mut self) -> usize {
        if self.below(4) == 0 {
            LENGTHS[self.below(LENGTHS.len())]
        } else {
            self.below(8)
        }
    }

    fn key(&mut self) -> Tree {
        match self.below(3) {
            0 => Tree::Unsigned(self.integer()),
            1 => Tree::Negative(self.integer()),
            _ => {
                let count = self.length();
                Tree::Text(
                    (0..count)
                        .map(|_| CHARACTERS[self.below(CHARACTERS.len())])
                        .collect(),
                )
            }
        }
    }

    /// Makes a value. `depth` is the number of arrays and maps that contain the value.
    fn value(&mut self, depth: usize) -> Tree {
        let kinds = if depth < MAX_DEPTH { 5 } else { 3 };
        match self.below(kinds) {
            0 | 1 => self.key(),
            2 => {
                let count = self.length();
                Tree::Bytes((0..count).map(|_| self.next() as u8).collect())
            }
            3 => {
                let count = self.below(if depth == 0 { 26 } else { 4 });
                Tree::Array((0..count).map(|_| self.value(depth + 1)).collect())
            }
            _ => {
                let count = self.below(if depth == 0 { 26 } else { 4 });
                let mut entries: Vec<(Vec<u8>, Tree, Tree)> = Vec::new();
                for _ in 0..count {
                    let key = self.key();
                    let encoded = oracles::encode(&key);
                    if entries.iter().all(|(other, _, _)| *other != encoded) {
                        entries.push((encoded, key, self.value(depth + 1)));
                    }
                }
                // The decoder gives the entries in the canonical order. The generator uses the comparison
                // of the oracle, which is independent of the decoder.
                entries.sort_by(|(a, _, _), (b, _, _)| oracles::canonical_order(a, b));
                Tree::Map(
                    entries
                        .into_iter()
                        .map(|(_, key, value)| (key, value))
                        .collect(),
                )
            }
        }
    }
}

#[test]
fn pky_5_qa_2_each_generated_value_decodes_to_the_same_value() {
    let mut generator = Generator(0x5eed_0001);
    for _ in 0..CASES {
        let value = generator.value(0);
        let bytes = oracles::encode(&value);
        let item = cbor::decode(&bytes).unwrap_or_else(|error| panic!("{error}: {value:?}"));
        assert_eq!(oracles::tree(item.value()), value);
        assert_eq!(item.bytes(), bytes);
        oracles::cbor(&bytes);
    }
}

#[test]
fn pky_5_qa_2_decode_prefix_gives_the_value_and_the_bytes_after_it() {
    let mut generator = Generator(0x5eed_0002);
    for _ in 0..CASES {
        let value = generator.value(0);
        let bytes = oracles::encode(&value);
        let after: Vec<u8> = (0..generator.length())
            .map(|_| generator.next() as u8)
            .collect();
        let input = [bytes.as_slice(), &after].concat();
        let (item, rest) = cbor::decode_prefix(&input).unwrap();
        assert_eq!(oracles::tree(item.value()), value);
        assert_eq!(item.bytes(), bytes);
        assert_eq!(rest, after);
    }
}

#[test]
fn pky_5_qa_2_changed_bytes_never_make_a_panic_and_an_accepted_input_is_canonical() {
    let mut generator = Generator(0x5eed_0003);
    for _ in 0..CASES {
        let bytes = oracles::encode(&generator.value(0));
        for _ in 0..20 {
            let mut changed = bytes.clone();
            let position = generator.below(changed.len());
            match generator.below(5) {
                0 => changed[position] ^= 1 << generator.below(8),
                1 => changed[position] = generator.next() as u8,
                2 => changed.truncate(position),
                3 => changed.insert(position, generator.next() as u8),
                _ => {
                    changed.remove(position);
                }
            }
            oracles::cbor(&changed);
        }
    }
}

#[test]
fn pky_5_qa_2_random_bytes_never_make_a_panic() {
    let mut generator = Generator(0x5eed_0004);
    for _ in 0..CASES * 10 {
        let bytes: Vec<u8> = (0..generator.below(24))
            .map(|_| generator.next() as u8)
            .collect();
        oracles::cbor(&bytes);
    }
}
