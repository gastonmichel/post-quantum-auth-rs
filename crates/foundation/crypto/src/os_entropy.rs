//! The entropy source of the operating system (ARC-10).
//!
//! A native runtime crate gives this source to the kernel. The kernel crate
//! does not depend on `getrandom`.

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
}
