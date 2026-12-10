//! The checks that the fuzz target in `fuzz/` and the corpus test do on each input (QA-2).
//!
//! Each function accepts any bytes. It panics only when a parser does not obey its contract.
//! The fuzz target includes this file with a `#[path]` attribute. Thus the two uses have the same checks.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use pqauth_types::Timestamp;

/// Returns `true` if the parser of `Timestamp` accepts the bytes.
pub fn timestamp_is_accepted(data: &[u8]) -> bool {
    core::str::from_utf8(data).is_ok_and(|text| text.parse::<Timestamp>().is_ok())
}

/// For each accepted timestamp:
///
/// - The value is in the permitted range (API-2).
/// - The text form parses back to the same value.
/// - The text form starts with the same 19 characters as the input
///   (`YYYY-MM-DDTHH:MM:SS`), and ends with `Z`.
/// - The text form is equal to the input when the input has the shortest form:
///   no fraction when the fraction is zero, else 3 digits when the last 3 of 6
///   digits are zero, else 6 digits.
pub fn timestamp(data: &[u8]) {
    let Ok(input) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(value) = input.parse::<Timestamp>() else {
        return;
    };
    let micros = value.unix_micros();
    assert!(
        (Timestamp::MIN_MICROS..=Timestamp::MAX_MICROS).contains(&micros),
        "{input:?}"
    );
    let text = value.to_string();
    assert_eq!(text.parse::<Timestamp>(), Ok(value), "{input:?}");
    assert_eq!(text[..19], input[..19], "{input:?}");
    assert!(text.ends_with('Z'), "{text:?}");
    let fraction = &input[19..input.len() - 1];
    let shortest = match fraction.len() {
        0 => true,
        // A dot and 3 digits, or a dot and 6 digits.
        4 | 7 => !fraction.ends_with("000"),
        _ => false,
    };
    if shortest {
        assert_eq!(text, input);
    }
}
