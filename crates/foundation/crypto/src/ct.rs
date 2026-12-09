//! The constant-time comparison (QA-7).

use ctutils::CtEq;

/// Compares two byte strings in constant time.
///
/// The time depends only on the lengths of `a` and `b`, not on their bytes.
/// Use this function for all comparisons of secrets (QA-7).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).to_bool()
}

#[cfg(test)]
mod tests {
    use super::ct_eq;

    #[test]
    fn qa_7_ct_eq_is_true_for_equal_bytes() {
        assert!(ct_eq(b"pqs_same-value", b"pqs_same-value"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn qa_7_ct_eq_is_false_for_a_different_byte() {
        assert!(!ct_eq(b"pqs_same-value", b"pqs_same-valuf"));
        assert!(!ct_eq(&[0x80; 33], &[0x00; 33]));
    }

    #[test]
    fn qa_7_ct_eq_is_false_for_a_different_length() {
        assert!(!ct_eq(b"pqs_value", b"pqs_value-and-more"));
        assert!(!ct_eq(b"", b"x"));
    }
}
