//! The assertions of the tests. A panic stops the full Worker, thus a test gives an error.

use std::fmt::Debug;

/// The result of a test, or of a step of a test. The error is the text of the failure.
pub(crate) type Check<T = ()> = Result<T, String>;

/// Gives an error if the two values are different.
pub(crate) fn equal<T: PartialEq + Debug>(found: &T, expected: &T) -> Check {
    if found == expected {
        return Ok(());
    }
    Err(format!("found {found:?}, expected {expected:?}"))
}

/// Gives an error if `text` does not contain `part`.
pub(crate) fn contains(text: &str, part: &str) -> Check {
    if text.contains(part) {
        return Ok(());
    }
    Err(format!("found {text:?}, expected a text with {part:?}"))
}
