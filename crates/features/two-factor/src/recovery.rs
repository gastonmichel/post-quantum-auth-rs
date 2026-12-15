//! The form of a recovery code: 60 random bits in Crockford base32, as `xxxx-xxxx-xxxx`
//! (TFA-4).

use pqauth_types::Secret;

/// The count of codes in a set (TFA-4).
pub const COUNT: usize = 10;

/// The count of random bits of a code (TFA-4).
pub const BITS: u32 = 60;

/// The alphabet of Crockford base32.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Gives the code of the 60 low bits of `value` in the form `xxxx-xxxx-xxxx`, in lowercase.
#[must_use]
pub fn format(value: u64) -> Secret<String> {
    let mut text = String::with_capacity(14);
    for index in 0..12_u32 {
        if index == 4 || index == 8 {
            text.push('-');
        }
        let shift = 5 * (11 - index);
        let symbol = CROCKFORD
            .get(usize::try_from((value >> shift) & 0x1f).unwrap_or_default())
            .map_or('?', |&byte| char::from(byte.to_ascii_lowercase()));
        text.push(symbol);
    }
    Secret::new(text)
}

/// Gives the canonical form of a code that a user typed: 12 uppercase characters with no
/// hyphen (TFA-4).
///
/// The function ignores hyphens and spaces and the case of the letters. As Crockford
/// base32 permits, it reads `I` and `L` as `1`, and `O` as `0`. Gives `None` for a different
/// character or for a different count of characters.
#[must_use]
pub fn canonical(text: &str) -> Option<Secret<String>> {
    let mut out = String::with_capacity(12);
    for character in text.chars().filter(|c| *c != '-' && *c != ' ') {
        let upper = match character.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        };
        if !CROCKFORD.contains(&u8::try_from(upper).ok()?) {
            return None;
        }
        out.push(upper);
    }
    if out.len() != 12 {
        return None;
    }
    Some(Secret::new(out))
}

#[cfg(test)]
mod tests {
    use super::{canonical, format};

    #[test]
    fn tfa_4_a_code_has_the_form_xxxx_xxxx_xxxx_in_crockford_base32() {
        assert_eq!(format(0).expose_secret(), "0000-0000-0000");
        assert_eq!(format(32).expose_secret(), "0000-0000-0010");
        assert_eq!(format((1 << 60) - 1).expose_secret(), "zzzz-zzzz-zzzz");
        assert_eq!(
            format(0x0123_4567_89AB_CDEF).expose_secret(),
            "28t5-cy4t-qkff"
        );
        // Only the 60 low bits count.
        assert_eq!(format(u64::MAX).expose_secret(), "zzzz-zzzz-zzzz");
    }

    #[test]
    fn tfa_4_the_canonical_form_ignores_case_hyphens_and_the_crockford_aliases() {
        let expected = "28T5CY4TQKFF";
        for typed in ["28t5-cy4t-qkff", "28T5CY4TQKFF", " 28t5 cy4t qkff "] {
            assert_eq!(
                canonical(typed).unwrap().expose_secret(),
                expected,
                "{typed}"
            );
        }
        assert_eq!(
            canonical("ILo0-0000-0000").unwrap().expose_secret(),
            "110000000000"
        );
    }

    #[test]
    fn tfa_4_the_canonical_form_refuses_a_bad_character_or_length() {
        assert!(canonical("28t5-cy4t-qkfu").is_none());
        assert!(canonical("28t5-cy4t-qkf").is_none());
        assert!(canonical("28t5-cy4t-qkff0").is_none());
        assert!(canonical("").is_none());
    }
}
