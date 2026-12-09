//! The error of a check that failed.

/// A check failed: a signature, a tag, a key or a length is not valid.
///
/// The error gives no reason. Thus an attacker learns nothing from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the cryptographic check failed")
    }
}

impl std::error::Error for Invalid {}
