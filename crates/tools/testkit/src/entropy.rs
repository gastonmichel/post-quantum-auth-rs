//! The fake entropy source with a seed.

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{Entropy, EntropyError};

/// An entropy source that gives the same bytes for the same seed.
///
/// The generator is `SplitMix64`. It is not a cryptographic generator. Use it
/// only in tests.
#[derive(Debug)]
pub struct FakeEntropy(Mutex<u64>);

impl FakeEntropy {
    /// Makes a source with `seed`.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self(Mutex::new(seed))
    }
}

fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl Entropy for FakeEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for chunk in dest.chunks_mut(8) {
            let word = next(&mut state).to_le_bytes();
            for (byte, value) in chunk.iter_mut().zip(word) {
                *byte = value;
            }
        }
        Ok(())
    }
}

/// A change that a [`RacingEntropy`] runs.
type Change = Box<dyn FnOnce() + Send>;

/// A [`FakeEntropy`] that can run a change immediately before it gives the bytes of a token.
///
/// A flow that sends a link reads the user, then makes the token, and then writes the challenge.
/// Thus a test can change the user between the read and the write, as a different request does.
/// A clone shares the change.
#[derive(Clone)]
pub struct RacingEntropy {
    inner: Arc<FakeEntropy>,
    change: Arc<Mutex<Option<Change>>>,
}

impl RacingEntropy {
    /// The number of bytes of a token (CRY-5).
    const TOKEN: usize = 32;

    /// Makes a source with `seed`, and with no change.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            inner: Arc::new(FakeEntropy::with_seed(seed)),
            change: Arc::default(),
        }
    }

    /// Runs `change` one time, before the next token.
    pub fn before_next_token(&self, change: impl FnOnce() + Send + 'static) {
        *self.change.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(change));
    }
}

impl Entropy for RacingEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        if dest.len() == Self::TOKEN {
            let mut slot = self.change.lock().unwrap_or_else(PoisonError::into_inner);
            let change = slot.take();
            drop(slot);
            if let Some(change) = change {
                change();
            }
        }
        self.inner.fill(dest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_core::ports::Entropy;

    fn bytes(entropy: &FakeEntropy) -> [u8; 16] {
        let mut out = [0_u8; 16];
        entropy.fill(&mut out).unwrap();
        out
    }

    #[test]
    fn qa_11_the_fake_entropy_gives_the_same_bytes_for_the_same_seed() {
        let a = FakeEntropy::with_seed(7);
        let b = FakeEntropy::with_seed(7);
        assert_eq!(bytes(&a), bytes(&b));
        assert_eq!(bytes(&a), bytes(&b));
    }

    #[test]
    fn qa_11_the_fake_entropy_gives_new_bytes_on_each_call_and_for_each_seed() {
        let a = FakeEntropy::with_seed(7);
        let first = bytes(&a);
        let second = bytes(&a);
        assert_ne!(first, second);
        assert_ne!(first, bytes(&FakeEntropy::with_seed(8)));
    }

    #[test]
    fn qa_11_the_fake_entropy_fills_a_length_that_is_not_a_multiple_of_eight() {
        let entropy = FakeEntropy::with_seed(1);
        let mut out = [0_u8; 13];
        entropy.fill(&mut out).unwrap();
        assert_ne!(out[8..], [0_u8; 5]);
    }
}
