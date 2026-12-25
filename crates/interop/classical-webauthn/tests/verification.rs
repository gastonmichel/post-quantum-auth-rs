//! The verification of ES256 and Ed25519 with fixed vectors (PKY-14, QA-1).
//!
//! pqauth never signs with a classical algorithm (POL-5). Thus each correct signature in this
//! file comes from a published source. A refused case changes a correct vector in one place.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_interop_classical_webauthn::ClassicalWebAuthn;
use serde_json::Value;

/// The order n of the group of P-256 (SEC 2, section 2.4.2).
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

/// The order L of the group of Ed25519, little-endian (RFC 8032, section 5.1).
const ED25519_ORDER: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

/// Encodes a positive integer in DER: no leading zero, and one zero before a high bit.
fn der_integer(big_endian: &[u8]) -> Vec<u8> {
    let start = big_endian.iter().position(|b| *b != 0);
    let mut value = start.map_or(vec![0], |start| big_endian[start..].to_vec());
    if value[0] & 0x80 != 0 {
        value.insert(0, 0);
    }
    let mut out = vec![0x02, u8::try_from(value.len()).unwrap()];
    out.extend(value);
    out
}

/// Encodes the ECDSA signature `(r, s)` in strict DER (WebAuthn, section 6.5.5).
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let body = [der_integer(r), der_integer(s)].concat();
    let mut out = vec![0x30, u8::try_from(body.len()).unwrap()];
    out.extend(body);
    out
}

/// Gives `r` and `s` of a strict DER signature, each one in 32 bytes.
fn scalars(der: &[u8]) -> ([u8; 32], [u8; 32]) {
    let int = |at: usize| {
        let len = usize::from(der[at + 1]);
        let value = &der[at + 2..at + 2 + len];
        let value = value.strip_prefix(&[0]).unwrap_or(value);
        let mut out = [0; 32];
        out[32 - value.len()..].copy_from_slice(value);
        (out, at + 2 + len)
    };
    let (r, next) = int(2);
    let (s, _) = int(next);
    (r, s)
}

fn verifier() -> ClassicalWebAuthn {
    ClassicalWebAuthn::new()
}

fn vectors() -> Vec<Value> {
    let file: Value =
        serde_json::from_str(include_str!("vectors/webauthn3_section16.json")).unwrap();
    file["vectors"].as_array().unwrap().clone()
}

fn text<'a>(vector: &'a Value, field: &str) -> &'a str {
    vector[field].as_str().unwrap()
}

/// The ES256 vector of WebAuthn, section 16.2: the key, the message and the DER signature.
fn es256_vector() -> ([u8; 32], [u8; 32], Vec<u8>, Vec<u8>) {
    let vector = vectors()
        .into_iter()
        .find(|v| text(v, "section") == "16.2")
        .unwrap();
    (
        bytes32(text(&vector, "x")),
        bytes32(text(&vector, "y")),
        hex(text(&vector, "message")),
        hex(text(&vector, "signature")),
    )
}

fn es256(x: &[u8; 32], y: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), Invalid> {
    verifier().verify(
        ForeignAlg::Es256,
        &ForeignKey::P256 { x, y },
        message,
        signature,
    )
}

fn ed25519(key: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), Invalid> {
    verifier().verify(
        ForeignAlg::EdDsa,
        &ForeignKey::Ed25519(key),
        message,
        signature,
    )
}

/// RFC 8032, section 7.1, TEST 1: the public key, the empty message and the signature.
const RFC_8032_TEST_1: (&str, &str, &str) = (
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "",
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
);

#[test]
fn pky_14_the_verifier_supports_es256_and_ed25519() {
    assert!(verifier().supports(ForeignAlg::Es256));
    assert!(verifier().supports(ForeignAlg::EdDsa));
}

#[test]
fn pky_14_each_w3c_es256_and_ed25519_assertion_verifies() {
    let vectors = vectors();
    // Section 16 has ten ES256 credentials and one Ed25519 credential.
    assert_eq!(vectors.len(), 11);
    for vector in &vectors {
        let section = text(vector, "section");
        let message = hex(text(vector, "message"));
        let signature = hex(text(vector, "signature"));
        let mut changed = message.clone();
        changed[40] ^= 1;
        match text(vector, "algorithm") {
            "ES256" => {
                let (x, y) = (bytes32(text(vector, "x")), bytes32(text(vector, "y")));
                let key = ForeignKey::P256 { x: &x, y: &y };
                assert_eq!(verifier().check_key(ForeignAlg::Es256, &key), Ok(()));
                assert_eq!(es256(&x, &y, &message, &signature), Ok(()), "{section}");
                assert_eq!(es256(&x, &y, &changed, &signature), Err(Invalid));
            }
            "Ed25519" => {
                let key = bytes32(text(vector, "key"));
                let foreign = ForeignKey::Ed25519(&key);
                assert_eq!(verifier().check_key(ForeignAlg::EdDsa, &foreign), Ok(()));
                assert_eq!(ed25519(&key, &message, &signature), Ok(()), "{section}");
                assert_eq!(ed25519(&key, &changed, &signature), Err(Invalid));
            }
            other => panic!("{section}: {other}"),
        }
    }
}

#[test]
fn pky_14_the_rfc_8032_ed25519_vectors_verify() {
    // RFC 8032, section 7.1, TEST 1, TEST 2 and TEST 3.
    for (key, message, signature) in [
        RFC_8032_TEST_1,
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ] {
        let key = bytes32(key);
        let signature = hex(signature);
        assert_eq!(
            ed25519(&key, &hex(message), &signature),
            Ok(()),
            "{message}"
        );
        assert_eq!(ed25519(&key, b"x", &signature), Err(Invalid));
        let mut changed = signature.clone();
        changed[10] ^= 1;
        assert_eq!(ed25519(&key, &hex(message), &changed), Err(Invalid));
    }
}

#[test]
fn pky_14_an_es256_signature_with_a_high_s_is_correct() {
    // RFC 6979, appendix A.2.5: the P-256 key, and the signature of "sample" with SHA-256. Its
    // s is more than n / 2. Authenticators make such signatures.
    let x = bytes32("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
    let y = bytes32("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    let r = hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
    let s = hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    assert_eq!(es256(&x, &y, b"sample", &der(&r, &s)), Ok(()));
    // The same signature with the low s: n - s. ECDSA accepts the two forms.
    let low = hex("0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9");
    assert_eq!(es256(&x, &y, b"sample", &der(&r, &low)), Ok(()));
    assert_eq!(es256(&x, &y, b"test", &der(&r, &s)), Err(Invalid));
}

#[test]
fn pky_14_an_es256_signature_with_r_or_s_zero_or_not_less_than_the_order_is_refused() {
    let (x, y, message, signature) = es256_vector();
    let (r, s) = scalars(&signature);
    assert_eq!(es256(&x, &y, &message, &der(&r, &s)), Ok(()));
    let order = hex(P256_ORDER);
    let mut order_plus_one = order.clone();
    order_plus_one[31] += 1;
    for (r, s) in [
        (vec![0], s.to_vec()),
        (r.to_vec(), vec![0]),
        (order.clone(), s.to_vec()),
        (r.to_vec(), order.clone()),
        (order_plus_one.clone(), s.to_vec()),
        (r.to_vec(), order_plus_one.clone()),
        (vec![0xff; 32], s.to_vec()),
    ] {
        assert_eq!(es256(&x, &y, &message, &der(&r, &s)), Err(Invalid));
    }
}

#[test]
fn pky_14_an_es256_signature_that_is_not_strict_der_is_refused() {
    // The cases of the BER and DER classes of Project Wycheproof, test file
    // ecdsa_secp256r1_sha256_test.json, made from one correct signature.
    let (x, y, message, signature) = es256_vector();
    let (r, s) = scalars(&signature);
    let good = der(&r, &s);
    assert_eq!(good, signature, "the vector is strict DER");
    let body = &good[2..];

    let mut extra_after = good.clone();
    extra_after.push(0);
    let mut extra_inside = vec![0x30, good[1] + 1];
    extra_inside.extend(body);
    extra_inside.push(0);
    let mut long_length = vec![0x30, 0x81, good[1]];
    long_length.extend(body);
    let mut leading_zeros = vec![0x02, 0x22, 0x00, 0x00];
    leading_zeros.extend(&r);
    let leading_zeros = {
        let rest = der_integer(&s);
        let mut out = vec![
            0x30,
            u8::try_from(leading_zeros.len() + rest.len()).unwrap(),
        ];
        out.extend(&leading_zeros);
        out.extend(rest);
        out
    };
    // The integer r without the zero before its high bit is a negative integer.
    let negative = {
        let r = if r[0] & 0x80 == 0 {
            let mut r = r;
            r[0] |= 0x80;
            r
        } else {
            r
        };
        let mut int = vec![0x02, 0x20];
        int.extend(r);
        let rest = der_integer(&s);
        let mut out = vec![0x30, u8::try_from(int.len() + rest.len()).unwrap()];
        out.extend(int);
        out.extend(rest);
        out
    };
    let mut wrong_tag = good.clone();
    wrong_tag[0] = 0x31;
    let mut short_length = good.clone();
    short_length[1] -= 1;
    let raw = [r, s].concat();
    for bad in [
        extra_after,
        extra_inside,
        long_length,
        leading_zeros,
        negative,
        wrong_tag,
        short_length,
        good[..good.len() - 1].to_vec(),
        raw,
        Vec::new(),
        vec![0x30, 0x00],
    ] {
        assert_eq!(es256(&x, &y, &message, &bad), Err(Invalid), "{bad:02x?}");
    }
}

#[test]
fn pky_14_a_p256_point_that_is_not_on_the_curve_is_refused() {
    let (x, y, message, signature) = es256_vector();
    let mut off = y;
    off[31] ^= 1;
    let p_minus_one = bytes32("ffffffff00000001000000000000000000000000fffffffffffffffffffffffe");
    let p = bytes32("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    for (x, y) in [
        (x, off),
        ([0; 32], [0; 32]),
        (p, y),
        (x, p),
        (p_minus_one, [0; 32]),
    ] {
        let key = ForeignKey::P256 { x: &x, y: &y };
        assert_eq!(verifier().check_key(ForeignAlg::Es256, &key), Err(Invalid));
        assert_eq!(es256(&x, &y, &message, &signature), Err(Invalid));
    }
}

#[test]
fn pky_14_an_ed25519_key_of_small_order_is_refused() {
    // The eight encodings of a point of small order in the list of libsodium
    // (crypto_sign_ed25519, function has_small_order), and in the EdDSA cases of Wycheproof.
    for key in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ] {
        let key = bytes32(key);
        assert_eq!(
            verifier().check_key(ForeignAlg::EdDsa, &ForeignKey::Ed25519(&key)),
            Err(Invalid),
            "{key:02x?}"
        );
        // With a key of small order, the signature (R = the key, s = 0) is correct for many
        // messages in the verification that is not strict.
        let signature = [key.as_slice(), &[0; 32]].concat();
        assert_eq!(ed25519(&key, b"message", &signature), Err(Invalid));
    }
    // The first keys decode, thus the refusal is the check of the order.
    let identity = bytes32("0100000000000000000000000000000000000000000000000000000000000000");
    let decoded = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
    assert!(decoded.is_weak());
}

#[test]
fn pky_14_an_ed25519_signature_with_s_not_reduced_is_refused() {
    let (key, message, signature) = RFC_8032_TEST_1;
    let (key, message, signature) = (bytes32(key), hex(message), hex(signature));
    assert_eq!(ed25519(&key, &message, &signature), Ok(()));
    // s + L is the same scalar, but it is not reduced (RFC 8032, section 5.1.7, step 1).
    let order = hex(ED25519_ORDER);
    let mut not_reduced = signature.clone();
    let mut carry = 0_u16;
    for (byte, add) in not_reduced[32..].iter_mut().zip(&order) {
        let sum = u16::from(*byte) + u16::from(*add) + carry;
        *byte = u8::try_from(sum & 0xff).unwrap();
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_ne!(not_reduced, signature);
    assert_eq!(ed25519(&key, &message, &not_reduced), Err(Invalid));
}

// Case 2 of ed25519-speccheck ("Taming the many EdDSAs", Chalkias, Garillot and Nikolaenko,
// 2020): https://github.com/novifinancial/ed25519-speccheck, file cases.json, commit
// 65519336fda78a3d016e947df6d82848aca0c9da. The license is Apache-2.0, in
// tests/vectors/LICENSE-ed25519-speccheck. The key A has a mixed order, and the point R has a
// small order. The message, the key and the signature.
const SPECCHECK_CASE_2: (&str, &str, &str) = (
    "aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
    "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
);

#[test]
fn pky_14_an_ed25519_signature_with_r_of_small_order_is_refused() {
    let (message, key, signature) = SPECCHECK_CASE_2;
    let (message, key, signature) = (hex(message), bytes32(key), hex(signature));
    // The usual verification of ed25519-dalek accepts the vector. Thus the vector is correct
    // for the equation of RFC 8032, and only the strict check refuses it.
    let dalek = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
    let parsed = ed25519_dalek::Signature::from_slice(&signature).unwrap();
    assert!(ed25519_dalek::Verifier::verify(&dalek, &message, &parsed).is_ok());
    // The key is not of small order. Thus the refusal comes from the strict verification.
    assert!(!dalek.is_weak());
    assert_eq!(
        verifier().check_key(ForeignAlg::EdDsa, &ForeignKey::Ed25519(&key)),
        Ok(())
    );
    assert_eq!(ed25519(&key, &message, &signature), Err(Invalid));
}

#[test]
fn pky_14_a_signature_of_the_wrong_length_is_refused() {
    let (key, message, signature) = RFC_8032_TEST_1;
    let (key, message, signature) = (bytes32(key), hex(message), hex(signature));
    let mut long = signature.clone();
    long.push(0);
    for bad in [signature[..63].to_vec(), long, Vec::new()] {
        assert_eq!(ed25519(&key, &message, &bad), Err(Invalid));
    }
    // An ES256 integer of 33 bytes with no leading zero.
    let (x, y, message, signature) = es256_vector();
    let (r, s) = scalars(&signature);
    let mut long_r = vec![0x01];
    long_r.extend(r);
    assert_eq!(es256(&x, &y, &message, &der(&long_r, &s)), Err(Invalid));
}

#[test]
fn pky_14_a_key_of_a_different_algorithm_is_refused() {
    let (x, y, message, signature) = es256_vector();
    let (key, ed_message, ed_signature) = RFC_8032_TEST_1;
    let key = bytes32(key);
    let p256 = ForeignKey::P256 { x: &x, y: &y };
    let ed = ForeignKey::Ed25519(&key);
    assert_eq!(verifier().check_key(ForeignAlg::EdDsa, &p256), Err(Invalid));
    assert_eq!(verifier().check_key(ForeignAlg::Es256, &ed), Err(Invalid));
    assert_eq!(
        verifier().verify(ForeignAlg::EdDsa, &p256, &message, &signature),
        Err(Invalid)
    );
    assert_eq!(
        verifier().verify(ForeignAlg::Es256, &ed, &hex(ed_message), &hex(ed_signature)),
        Err(Invalid)
    );
}
