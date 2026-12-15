//! A plain SHA-256 digest of public data, for example the checksum of a migration file (STO-7).

use crate::backend::{Active, Backend as _};

/// Calculates the SHA-256 digest of `data`.
///
/// Use this function only for public data. A secret token gets its digest from
/// [`crate::token::digest`] (CRY-5).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Active::sha256(data)
}

/// Calculates the 32 bytes of the PKCE `S256` challenge of `verifier` (RFC 7636, OAC-1).
///
/// The input is the ASCII text of the verifier. RFC 7636 makes SHA-256 of that text
/// necessary. The verifier is a secret with 256 random bits. Its digest is not a secret:
/// the browser carries it to the provider.
#[must_use]
pub fn pkce_s256(verifier: &str) -> [u8; 32] {
    Active::sha256(verifier.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sto_7_the_checksum_digest_is_sha_256() {
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(sha256(b"abc"), expected);
    }

    #[test]
    fn oac_1_the_s256_challenge_is_the_value_of_rfc_7636_appendix_b() {
        let digest = pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        let expected = [
            19, 211, 30, 150, 26, 26, 216, 236, 47, 22, 177, 12, 76, 152, 46, 8, 118, 168, 120,
            173, 109, 241, 68, 86, 110, 225, 137, 74, 203, 112, 249, 195,
        ];
        assert_eq!(digest, expected);
    }
}
