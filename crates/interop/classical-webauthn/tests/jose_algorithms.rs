//! The passkey verifier does not support the algorithms of the classical ID tokens (CRY-14).
//!
//! An application with only the classical passkeys must not verify an RSA signature or the
//! 64-byte form of ES256. These algorithms are in `pqauth-interop-classical-jose`.

use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_interop_classical_webauthn::ClassicalWebAuthn;

/// RFC 7515, appendix A.3: the P-256 key of the ES256 example.
const X: [u8; 32] = [
    0x7f, 0xcd, 0xce, 0x27, 0x70, 0xf6, 0xc4, 0x5d, 0x41, 0x83, 0xcb, 0xee, 0x6f, 0xdb, 0x4b, 0x7b,
    0x58, 0x07, 0x33, 0x35, 0x7b, 0xe9, 0xef, 0x13, 0xba, 0xcf, 0x6e, 0x3c, 0x7b, 0xd1, 0x54, 0x45,
];
const Y: [u8; 32] = [
    0xc7, 0xf1, 0x44, 0xcd, 0x1b, 0xbd, 0x9b, 0x7e, 0x87, 0x2c, 0xdf, 0xed, 0xb9, 0xee, 0xb9, 0xf4,
    0xb3, 0x69, 0x5d, 0x6e, 0xa9, 0x0b, 0x24, 0xad, 0x8a, 0x46, 0x23, 0x28, 0x85, 0x88, 0xe5, 0xad,
];

/// RFC 7515, appendix A.3: the JWS Signing Input and the signature R || S.
const INPUT: &[u8] = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
const R_S: [u8; 64] = [
    14, 209, 33, 83, 121, 99, 108, 72, 60, 47, 127, 21, 88, 7, 212, 2, 163, 178, 40, 3, 58, 249,
    124, 126, 23, 129, 154, 195, 22, 158, 166, 101, 197, 10, 7, 211, 140, 60, 112, 229, 216, 241,
    45, 175, 8, 74, 84, 128, 166, 101, 144, 197, 242, 147, 80, 154, 143, 63, 127, 138, 131, 163,
    84, 213,
];

#[test]
fn cry_14_the_passkey_verifier_does_not_support_the_jose_algorithms() {
    let verifier = ClassicalWebAuthn::new();
    for alg in [ForeignAlg::Rs256, ForeignAlg::Ps256, ForeignAlg::Es256Jose] {
        assert!(!verifier.supports(alg), "{alg:?}");
    }
    let key = ForeignKey::P256 { x: &X, y: &Y };
    assert_eq!(verifier.check_key(ForeignAlg::Es256, &key), Ok(()));
    // The correct JOSE signature of a correct key: the passkey verifier refuses it.
    assert_eq!(
        verifier.check_key(ForeignAlg::Es256Jose, &key),
        Err(Invalid)
    );
    assert_eq!(
        verifier.verify(ForeignAlg::Es256Jose, &key, INPUT, &R_S),
        Err(Invalid)
    );
    let (n, e) = ([0xc5; 256], [0x01, 0x00, 0x01]);
    let rsa = ForeignKey::Rsa { n: &n, e: &e };
    for alg in [ForeignAlg::Rs256, ForeignAlg::Ps256] {
        assert_eq!(verifier.check_key(alg, &rsa), Err(Invalid));
        assert_eq!(verifier.verify(alg, &rsa, INPUT, &n), Err(Invalid));
    }
}
