//! XChaCha20-Poly1305 with a 192-bit nonce (CRY-2).
//!
//! This primitive always comes from `RustCrypto`, also with a second backend,
//! because aws-lc-rs does not supply it (CRY-1). The sealed envelope of CRY-6
//! uses these functions. The caller gets the nonce from the entropy port.
#![allow(dead_code, reason = "the seal module of the envelope will call it")]

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use pqauth_types::Secret;

use crate::Invalid;

/// Encrypts `plaintext` and returns the ciphertext followed by the 16-byte tag.
///
/// # Errors
///
/// Returns `Invalid` if `plaintext` or `aad` is too long for the cipher.
pub(crate) fn seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Invalid> {
    XChaCha20Poly1305::new(<&Key>::from(key))
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Invalid)
}

/// Decrypts the ciphertext and the tag that `seal` returned.
///
/// # Errors
///
/// Returns `Invalid` if the tag is not correct for the key, the nonce, the
/// associated data and the ciphertext.
pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Secret<Vec<u8>>, Invalid> {
    XChaCha20Poly1305::new(<&Key>::from(key))
        .decrypt(&XNonce::from(*nonce), Payload { msg: sealed, aad })
        .map(Secret::new)
        .map_err(|_| Invalid)
}

#[cfg(test)]
mod tests {
    use super::{open, seal};
    use crate::test_vectors::{array, bytes, id, parse, tests, valid};

    fn array_of<const N: usize>(value: Vec<u8>) -> Option<[u8; N]> {
        value.try_into().ok()
    }

    #[test]
    fn cry_2_xchacha20_poly1305_draft_irtf_cfrg_xchacha_03() {
        let file = parse(include_str!(
            "../tests/vectors/rfc/draft_irtf_cfrg_xchacha_03_aead.json"
        ));
        let cases = array(&file, "tests");
        for test in cases {
            let key = array_of(bytes(test, "key")).unwrap();
            let nonce = array_of(bytes(test, "iv")).unwrap();
            let aad = bytes(test, "aad");
            let mut expected = bytes(test, "ct");
            expected.extend(bytes(test, "tag"));

            let sealed = seal(&key, &nonce, &aad, &bytes(test, "msg")).unwrap();
            assert_eq!(sealed, expected);
            let opened = open(&key, &nonce, &aad, &sealed).unwrap();
            assert_eq!(opened.expose_secret(), &bytes(test, "msg"));
        }
        assert_eq!(cases.len(), 1);
    }

    /// The nonce is a `[u8; 24]`. Thus a nonce of a different length cannot
    /// get to the cipher. The test makes sure that each such vector expects
    /// an invalid result.
    #[test]
    fn cry_2_xchacha20_poly1305_wycheproof() {
        let file = parse(include_str!(
            "../tests/vectors/wycheproof/xchacha20_poly1305_test.json"
        ));
        let mut count = 0;
        for (_, test) in tests(&file) {
            let key = array_of(bytes(test, "key")).unwrap();
            let Some(nonce) = array_of(bytes(test, "iv")) else {
                assert!(!valid(test), "tcId {}", id(test));
                count += 1;
                continue;
            };
            let aad = bytes(test, "aad");
            let msg = bytes(test, "msg");
            let mut ct_and_tag = bytes(test, "ct");
            ct_and_tag.extend(bytes(test, "tag"));

            let opened = open(&key, &nonce, &aad, &ct_and_tag);
            if valid(test) {
                assert_eq!(
                    seal(&key, &nonce, &aad, &msg).unwrap(),
                    ct_and_tag,
                    "tcId {}",
                    id(test)
                );
                assert_eq!(opened.unwrap().expose_secret(), &msg, "tcId {}", id(test));
            } else {
                assert!(opened.is_err(), "tcId {}", id(test));
            }
            count += 1;
        }
        assert_eq!(count, 315);
    }
}
