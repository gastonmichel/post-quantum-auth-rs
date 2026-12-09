//! A deterministic number generator for the round-trip tests.
//!
//! The tests must not use real entropy. This generator is `SplitMix64` with a
//! fixed seed. Thus each run of a test gets the same values.

pub(crate) struct TestRng(u64);

impl TestRng {
    pub(crate) fn with_seed(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a value in the closed range `low..=high`.
    pub(crate) fn in_range(&mut self, low: i64, high: i64) -> i64 {
        let span = high.abs_diff(low).wrapping_add(1);
        let offset = if span == 0 {
            self.next_u64()
        } else {
            self.next_u64() % span
        };
        low.wrapping_add_unsigned(offset)
    }

    pub(crate) fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0_u8; N];
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(word) {
                *dst = src;
            }
        }
        out
    }
}
