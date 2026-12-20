//! The entropy source of the operating system (ARC-10).
//!
//! A runtime crate or an adapter gives this source to the kernel. The kernel crate
//! does not depend on `getrandom`. On Workers, the source is `crypto.getRandomValues`
//! (ADP-5).

use pqauth_rt::{Entropy, EntropyError};

/// The entropy source of the operating system, through `getrandom`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(dest).map_err(|_| EntropyError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test reads no random bytes: an empty buffer does not call the operating system.
    #[test]
    fn arc_10_the_os_entropy_source_is_an_entropy_port() {
        let source: &dyn Entropy = &OsEntropy;
        assert_eq!(source.fill(&mut []), Ok(()));
    }

    /// This is the only test that reads real entropy. `spec/09-assurance.html` gives the rule
    /// "One exception for real entropy". No fake can show that this adapter fills a buffer.
    #[test]
    fn arc_10_the_os_entropy_source_fills_each_buffer_with_different_bytes() {
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        assert_eq!(OsEntropy.fill(&mut first), Ok(()));
        assert_eq!(OsEntropy.fill(&mut second), Ok(()));
        assert_ne!(first, [0_u8; 32], "the first buffer is all zeros");
        assert_ne!(second, [0_u8; 32], "the second buffer is all zeros");
        assert_ne!(first, second, "the two buffers are equal");
    }
}
