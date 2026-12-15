//! The TOTP calculation of RFC 6238 with HMAC-SHA-256 only (TFA-2, TFA-3).
//!
//! pqauth has no SHA-1 mode (TFA-2). HMAC-SHA-256 comes from `pqauth-crypto` (WS-1).

use pqauth_crypto::ct_eq;
use pqauth_crypto::mac::hmac_sha256;
use pqauth_types::Secret;

/// The length of a TOTP secret in bytes: the length of the SHA-256 output (TFA-3).
pub const SECRET_LEN: usize = 32;

/// The count of digits of a code (TFA-3).
pub const DIGITS: u32 = 6;

/// The time step in seconds (TFA-3).
pub const STEP_SECONDS: u64 = 30;

/// The drift that the server accepts, in steps, in each direction (TFA-3).
pub const DRIFT: u64 = 1;

/// Gives the time step of `unix_seconds`, with `T0` = 0 (RFC 6238, section 4.2).
#[must_use]
pub const fn step_at(unix_seconds: u64) -> u64 {
    unix_seconds / STEP_SECONDS
}

/// Gives the code of `digits` digits of the counter `step` under `key` (RFC 4226, section 5.3,
/// with HMAC-SHA-256 as RFC 6238 permits).
///
/// Gives `None` if the HMAC fails. HMAC accepts a key of each length, thus this does not occur.
#[must_use]
pub fn code(key: &[u8], step: u64, digits: u32) -> Option<Secret<String>> {
    let digest = Secret::new(hmac_sha256(key, &step.to_be_bytes()).ok()?);
    let digest = digest.expose_secret();
    // The dynamic truncation of RFC 4226, section 5.3: the low four bits of the last byte
    // give the offset of four bytes.
    let offset = usize::from(digest.last()? & 0x0f);
    let bytes: [u8; 4] = digest.get(offset..offset + 4)?.try_into().ok()?;
    let value = u32::from_be_bytes(bytes) & 0x7fff_ffff;
    let modulus = 10_u32.checked_pow(digits)?;
    let width = usize::try_from(digits).ok()?;
    Some(Secret::new(format!("{:0width$}", value % modulus)))
}

/// Gives the step of `answer` in the window of [`DRIFT`] steps around `step`, if `answer` is
/// the code of that step (TFA-3).
///
/// The function calculates each code of the window and compares each one with `ct_eq`. Thus
/// the time does not show which step matched.
#[must_use]
pub fn matching_step(key: &[u8], step: u64, answer: &str) -> Option<u64> {
    let mut found = None;
    for candidate in step.saturating_sub(DRIFT)..=step.saturating_add(DRIFT) {
        let expected = code(key, candidate, DIGITS)?;
        if ct_eq(expected.expose_secret().as_bytes(), answer.as_bytes()) && found.is_none() {
            found = Some(candidate);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{DIGITS, code, matching_step, step_at};

    /// The 32-byte ASCII seed of the SHA-256 vectors of RFC 6238, Appendix B.
    const SEED: &[u8; 32] = b"12345678901234567890123456789012";

    /// The SHA-256 rows of the table of RFC 6238, Appendix B: the time in seconds and the
    /// 8-digit TOTP. The values come from the text of the RFC, which the test author
    /// downloaded from <https://www.rfc-editor.org/rfc/rfc6238.txt>.
    const VECTORS: [(u64, &str); 6] = [
        (59, "46119246"),
        (1_111_111_109, "68084774"),
        (1_111_111_111, "67062674"),
        (1_234_567_890, "91819424"),
        (2_000_000_000, "90698825"),
        (20_000_000_000, "77737706"),
    ];

    #[test]
    fn tfa_2_totp_gives_the_sha_256_vectors_of_rfc_6238() {
        for (time, expected) in VECTORS {
            let got = code(SEED, step_at(time), 8).unwrap();
            assert_eq!(got.expose_secret(), expected, "{time}");
        }
    }

    #[test]
    fn tfa_3_a_code_has_six_digits_the_last_digits_of_the_vectors() {
        for (time, expected) in VECTORS {
            let got = code(SEED, step_at(time), DIGITS).unwrap();
            assert_eq!(got.expose_secret().as_str(), &expected[2..], "{time}");
        }
    }

    #[test]
    fn tfa_3_the_time_step_is_30_seconds() {
        assert_eq!(step_at(59), 1);
        assert_eq!(step_at(60), 2);
        assert_eq!(step_at(1_111_111_109), 0x0235_23EC);
        assert_eq!(step_at(20_000_000_000), 0x27BC_86AA);
    }

    #[test]
    fn tfa_3_the_server_accepts_a_drift_of_one_step_in_each_direction() {
        let step = step_at(1_234_567_890);
        for offset in [step - 1, step, step + 1] {
            let answer = code(SEED, offset, DIGITS).unwrap();
            assert_eq!(
                matching_step(SEED, step, answer.expose_secret()),
                Some(offset)
            );
        }
        for offset in [step - 2, step + 2] {
            let answer = code(SEED, offset, DIGITS).unwrap();
            assert_eq!(matching_step(SEED, step, answer.expose_secret()), None);
        }
    }

    #[test]
    fn tfa_3_a_code_with_a_wrong_form_does_not_match() {
        let step = step_at(1_234_567_890);
        let answer = code(SEED, step, DIGITS).unwrap();
        let long = format!("{}0", answer.expose_secret());
        assert_eq!(matching_step(SEED, step, &long), None);
        assert_eq!(matching_step(SEED, step, ""), None);
        assert_eq!(
            matching_step(b"a different key", step, answer.expose_secret()),
            None
        );
    }
}
