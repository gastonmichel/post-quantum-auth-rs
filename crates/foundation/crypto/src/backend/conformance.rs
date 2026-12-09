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
