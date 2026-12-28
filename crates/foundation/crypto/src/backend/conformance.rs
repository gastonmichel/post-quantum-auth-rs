//! The vector tests that each backend must pass (QA-1).
//!
//! Each function is generic over the backend. The test module of a backend
//! calls each function with its own type. Thus all backends run the same
//! vectors.

use super::Backend;
use crate::test_vectors::{array, bytes, id, parse, tests, valid};
use crate::{Invalid, ct_eq};

/// NIST ACVP, SHA2-256, the AFT group.
pub(crate) fn sha256_acvp_aft<B: Backend>() {
    let file = parse(include_str!("../../tests/vectors/acvp/SHA2-256-1.0.json"));
    let mut count = 0;
    for (_, test) in tests(&file) {
        let digest = B::sha256(&bytes(test, "msg"));
        assert_eq!(digest.to_vec(), bytes(test, "md"), "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 512);
}

/// RFC 4231, the seven HMAC-SHA-256 test cases. Test case 5 gives a tag that
/// is truncated to 128 bits.
pub(crate) fn hmac_sha256_rfc_4231<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/rfc/rfc4231_hmac_sha256.json"
    ));
    let cases = array(&file, "tests");
    for test in cases {
        let tag = B::hmac_sha256(&bytes(test, "key"), &bytes(test, "data")).unwrap();
        let expected = bytes(test, "hmacSha256");
        assert_eq!(tag[..expected.len()], expected[..], "tcId {}", id(test));
    }
    assert_eq!(cases.len(), 7);
}

/// Wycheproof, HMAC-SHA-256. Some groups truncate the tag to `tagSize` bits.
pub(crate) fn hmac_sha256_wycheproof<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/wycheproof/hmac_sha256_test.json"
    ));
    let mut count = 0;
    for (group, test) in tests(&file) {
        let tag_len = usize::try_from(group["tagSize"].as_u64().unwrap() / 8).unwrap();
        let tag = B::hmac_sha256(&bytes(test, "key"), &bytes(test, "msg")).unwrap();
        let matches = ct_eq(&tag[..tag_len], &bytes(test, "tag"));
        assert_eq!(matches, valid(test), "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 174);
}

/// RFC 5869, test cases 1 to 3 (SHA-256).
pub(crate) fn hkdf_sha256_rfc_5869<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/rfc/rfc5869_hkdf_sha256.json"
    ));
    let cases = array(&file, "tests");
    for test in cases {
        let length = usize::try_from(test["length"].as_u64().unwrap()).unwrap();
        let mut okm = vec![0; length];
        B::hkdf_sha256(
            &bytes(test, "salt"),
            &bytes(test, "ikm"),
            &bytes(test, "info"),
            &mut okm,
        )
        .unwrap();
        assert_eq!(okm, bytes(test, "okm"), "tcId {}", id(test));
    }
    assert_eq!(cases.len(), 3);
}

/// Wycheproof, HKDF-SHA-256. The invalid tests ask for more than 255 × 32
/// bytes.
pub(crate) fn hkdf_sha256_wycheproof<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/wycheproof/hkdf_sha256_test.json"
    ));
    let mut count = 0;
    for (_, test) in tests(&file) {
        let size = usize::try_from(test["size"].as_u64().unwrap()).unwrap();
        let mut okm = vec![0; size];
        let result = B::hkdf_sha256(
            &bytes(test, "salt"),
            &bytes(test, "ikm"),
            &bytes(test, "info"),
            &mut okm,
        );
        if valid(test) {
            assert_eq!(result, Ok(()), "tcId {}", id(test));
            assert_eq!(okm, bytes(test, "okm"), "tcId {}", id(test));
        } else {
            assert_eq!(result, Err(Invalid), "tcId {}", id(test));
        }
        count += 1;
    }
    assert_eq!(count, 86);
}

/// Converts a vector of bytes to a fixed array, or gives `None`.
fn array_of<const N: usize>(value: Vec<u8>) -> Option<[u8; N]> {
    value.try_into().ok()
}

/// NIST ACVP, ML-DSA keyGen (FIPS 204), ML-DSA-65: the seed gives the
/// public key.
pub(crate) fn ml_dsa_65_acvp_key_gen<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/acvp/ML-DSA-keyGen-FIPS204.json"
    ));
    let mut count = 0;
    for (group, test) in tests(&file) {
        assert_eq!(group["parameterSet"], "ML-DSA-65");
        let seed = array_of(bytes(test, "seed")).unwrap();
        let public_key = B::ml_dsa_65_public_key(&seed);
        assert_eq!(public_key.to_vec(), bytes(test, "pk"), "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 25);
}

/// NIST ACVP, ML-DSA sigVer (FIPS 204), ML-DSA-65, the external interface
/// with pure ML-DSA.
pub(crate) fn ml_dsa_65_acvp_sig_ver<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/acvp/ML-DSA-sigVer-FIPS204.json"
    ));
    let mut count = 0;
    for (group, test) in tests(&file) {
        assert_eq!(group["preHash"], "pure");
        let result = B::ml_dsa_65_verify(
            &bytes(test, "pk"),
            &bytes(test, "context"),
            &bytes(test, "message"),
            &bytes(test, "signature"),
        );
        let passed = test["testPassed"].as_bool().unwrap();
        assert_eq!(result.is_ok(), passed, "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 15);
}

/// NIST ACVP, ML-DSA sigGen (FIPS 204), ML-DSA-65, the external interface
/// with pure ML-DSA: each expected signature verifies under its public key.
///
/// The sigGen vectors give the expanded private key, not the seed. The
/// backend signs only from a seed. Thus the test of a backend that can sign
/// from an expanded key is in the file of that backend.
pub(crate) fn ml_dsa_65_acvp_sig_gen_results_verify<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/acvp/ML-DSA-sigGen-FIPS204.json"
    ));
    let mut count = 0;
    for (_, test) in tests(&file) {
        let result = B::ml_dsa_65_verify(
            &bytes(test, "pk"),
            &bytes(test, "context"),
            &bytes(test, "message"),
            &bytes(test, "signature"),
        );
        assert_eq!(result, Ok(()), "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 30);
}

/// Wycheproof, ML-DSA-65 signatures from a seed.
///
/// - A test with no `rnd` uses the deterministic variant: `rnd` is 32 zero
///   bytes.
/// - The tests that give only `mu` (external mu) are not applicable. pqauth
///   signs only messages. The function counts them.
/// - A seed that is not 32 bytes cannot become a `[u8; 32]`. The function
///   makes sure that each such test expects an invalid result.
pub(crate) fn ml_dsa_65_wycheproof_sign_seed<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/wycheproof/mldsa_65_sign_seed_test.json"
    ));
    let (mut signed, mut external_mu) = (0, 0);
    for (group, test) in tests(&file) {
        let Some(seed) = array_of(bytes(group, "privateSeed")) else {
            assert!(!valid(test), "tcId {}", id(test));
            signed += 1;
            continue;
        };
        let public_key = bytes(group, "publicKey");
        assert_eq!(B::ml_dsa_65_public_key(&seed).to_vec(), public_key);
        if test.get("msg").is_none() {
            external_mu += 1;
            continue;
        }
        let ctx = test
            .get("ctx")
            .map_or_else(Vec::new, |_| bytes(test, "ctx"));
        let rnd = test
            .get("rnd")
            .map_or([0; 32], |_| array_of(bytes(test, "rnd")).unwrap());
        let msg = bytes(test, "msg");
        let result = B::ml_dsa_65_sign(&seed, &ctx, &msg, &rnd);
        if valid(test) {
            let signature = result.unwrap();
            assert_eq!(signature.to_vec(), bytes(test, "sig"), "tcId {}", id(test));
            let verified = B::ml_dsa_65_verify(&public_key, &ctx, &msg, &signature);
            assert_eq!(verified, Ok(()), "tcId {}", id(test));
        } else {
            assert_eq!(result, Err(Invalid), "tcId {}", id(test));
        }
        signed += 1;
    }
    assert_eq!((signed, external_mu), (88, 17));
}

/// Wycheproof, ML-DSA-65 verification: malformed signatures, boundary hints,
/// incorrect lengths and incorrect contexts.
pub(crate) fn ml_dsa_65_wycheproof_verify<B: Backend>() {
    let file = parse(include_str!(
        "../../tests/vectors/wycheproof/mldsa_65_verify_test.json"
    ));
    let mut count = 0;
    for (group, test) in tests(&file) {
        let ctx = test
            .get("ctx")
            .map_or_else(Vec::new, |_| bytes(test, "ctx"));
        let result = B::ml_dsa_65_verify(
            &bytes(group, "publicKey"),
            &ctx,
            &bytes(test, "msg"),
            &bytes(test, "sig"),
        );
        assert_eq!(result.is_ok(), valid(test), "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 210);
}

/// NIST ACVP, ML-DSA sigVer (FIPS 204), ML-DSA-44 and ML-DSA-87, the external interface with
/// pure ML-DSA (PKY-2). The backend verifies these sets only for a passkey or an ID token (OAC-10).
pub(crate) fn ml_dsa_44_and_87_acvp_sig_ver<B: Backend>() {
    for (verify, set, file) in [
        (
            B::ml_dsa_44_verify as fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Invalid>,
            "ML-DSA-44",
            include_str!("../../tests/vectors/acvp/ML-DSA-44-sigVer-FIPS204.json"),
        ),
        (
            B::ml_dsa_87_verify,
            "ML-DSA-87",
            include_str!("../../tests/vectors/acvp/ML-DSA-87-sigVer-FIPS204.json"),
        ),
    ] {
        let file = parse(file);
        let mut count = 0;
        for (group, test) in tests(&file) {
            assert_eq!(group["parameterSet"], set);
            assert_eq!(group["preHash"], "pure");
            let result = verify(
                &bytes(test, "pk"),
                &bytes(test, "context"),
                &bytes(test, "message"),
                &bytes(test, "signature"),
            );
            let passed = test["testPassed"].as_bool().unwrap();
            assert_eq!(result.is_ok(), passed, "{set} tcId {}", id(test));
            count += 1;
        }
        assert_eq!(count, 15, "{set}");
    }
}

/// Wycheproof, ML-DSA-44 and ML-DSA-87 verification (PKY-2): malformed signatures, boundary
/// hints, incorrect lengths and incorrect contexts.
pub(crate) fn ml_dsa_44_and_87_wycheproof_verify<B: Backend>() {
    for (verify, file, expected) in [
        (
            B::ml_dsa_44_verify as fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Invalid>,
            include_str!("../../tests/vectors/wycheproof/mldsa_44_verify_test.json"),
            180,
        ),
        (
            B::ml_dsa_87_verify,
            include_str!("../../tests/vectors/wycheproof/mldsa_87_verify_test.json"),
            241,
        ),
    ] {
        let file = parse(file);
        let mut count = 0;
        for (group, test) in tests(&file) {
            let ctx = test
                .get("ctx")
                .map_or_else(Vec::new, |_| bytes(test, "ctx"));
            let result = verify(
                &bytes(group, "publicKey"),
                &ctx,
                &bytes(test, "msg"),
                &bytes(test, "sig"),
            );
            assert_eq!(result.is_ok(), valid(test), "tcId {}", id(test));
            count += 1;
        }
        assert_eq!(count, expected);
    }
}
