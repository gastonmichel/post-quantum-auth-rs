//! The verification of RS256, PS256, ES256 and `EdDSA` with fixed vectors (CRY-14, QA-1).
//!
//! pqauth never signs with a classical algorithm (POL-5). Thus each correct signature in this
//! file comes from a published source. A refused case changes a correct vector in one place, or
//! uses a key that no signature needs.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_interop_classical_jose::ClassicalJose;

/// The order n of the group of P-256 (SEC 2, section 2.4.2).
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

/// The order L of the group of Ed25519, little-endian (RFC 8032, section 5.1).
const ED25519_ORDER: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

/// The exponent 65537, the only exponent that CRY-14 permits.
const E: [u8; 3] = [0x01, 0x00, 0x01];

/// RFC 7515, appendix A.2: the modulus of the RSA key, the JWS Signing Input and the signature.
const RFC_7515_RS256: (&str, &str, &str) = (
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
    "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
);

/// RFC 7520, section 6: the modulus of figure 224, the header of figure 226, the payload of
/// figure 223 and the PS256 signature of figure 227.
const RFC_7520_PS256: (&str, &str, &str) = (
    "kNrPIBDXMU6fcyv5i-QHQAQ-K8gsC3HJb7FYhYaw8hXbNJa-t8q0lDKwLZgQXYV-ffWxXJv5GGrlZE4GU52lfMEegTDzYTrRQ3tepgKFjMGg6Iy6fkl1ZNsx2gEonsnlShfzA9GJwRTmtKPbk1s-hwx1IU5AT-AIelNqBgcF2vE5W25_SGGBoaROVdUYxqETDggM1z5cKV4ZjDZ8-lh4oVB07bkac6LQdHpJUUySH_Er20DXx30Kyi97PciXKTS-QKXnmm8ivyRCmux22ZoPUind2BKC5OiG4MwALhaL2Z2k8CsRdfy-7dg7z41Rp6D0ZeEvtaUp4bX4aKraL4rTfw",
    "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJob2JiaXRvbi5leGFtcGxlIiwiZXhwIjoxMzAwODE5MzgwLCJodHRwOi8vZXhhbXBsZS5jb20vaXNfcm9vdCI6dHJ1ZX0",
    "dPpMqwRZxFYi1UfcDAaf8M99o7kwUWtiXZ-ByvVuJih4MhJ_aZqciprz0OWaIAkIvn1qskChirjKvY9ESZNUCP4JjvfyPS-nqjJxYoA5ztWOyFk2cZNIPXjcJXSQwXPO9tEe-v4VSqgD0aKHqPxYog4N6Cz1lKph1U1sYDSI67_bLL7elg_vkjfMp5_W5l5LuUYGMeh6hxQIaIUXf9EwV2JmvTMuZ-vBOWy0Sniy1EFo72CRTvmtrIf5AROo5MNliY3KtUxeP-SOmD-LEYwW9SlkohYzMVAZDDOrVbv7KVRHpeYNaK75KEQqdCEEkS_rskZS-Qtt_nlegTWh1mEYaA",
);

/// RFC 7515, appendix A.3: the coordinates x and y, the JWS Signing Input and R || S.
const RFC_7515_ES256: (&str, &str, &str, &str) = (
    "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
);

/// RFC 8037, appendix A.4: the public key of appendix A.2, the JWS signing input and the
/// signature.
const RFC_8037_ED25519: (&str, &str, &str) = (
    "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
);

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Decodes base64url without padding (RFC 7515, section 2).
fn b64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::new();
    let (mut bits, mut count) = (0_u32, 0);
    for c in text.bytes() {
        let value = ALPHABET.iter().position(|a| *a == c).unwrap();
        bits = (bits << 6) | u32::try_from(value).unwrap();
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).unwrap());
        }
    }
    out
}

fn bytes32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().unwrap()
}

fn verifier() -> ClassicalJose {
    ClassicalJose::new()
}

fn rsa(alg: ForeignAlg, n: &[u8], e: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Invalid> {
    verifier().verify(alg, &ForeignKey::Rsa { n, e }, msg, sig)
}

fn rsa_key(alg: ForeignAlg, n: &[u8], e: &[u8]) -> Result<(), Invalid> {
    verifier().check_key(alg, &ForeignKey::Rsa { n, e })
}

fn es256(x: &[u8; 32], y: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), Invalid> {
    verifier().verify(ForeignAlg::Es256Jose, &ForeignKey::P256 { x, y }, msg, sig)
}

fn ed25519(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), Invalid> {
    verifier().verify(ForeignAlg::EdDsa, &ForeignKey::Ed25519(key), msg, sig)
}

/// The RS256 vector of RFC 7515: the modulus, the message and the signature.
fn rs256_vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (n, msg, sig) = RFC_7515_RS256;
    (b64(n), msg.as_bytes().to_vec(), b64(sig))
}

/// The PS256 vector of RFC 7520: the modulus, the message and the signature.
fn ps256_vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (n, msg, sig) = RFC_7520_PS256;
    (b64(n), msg.as_bytes().to_vec(), b64(sig))
}

/// The ES256 vector of RFC 7515: x, y, the message and R || S.
fn es256_vector() -> ([u8; 32], [u8; 32], Vec<u8>, Vec<u8>) {
    let (x, y, msg, sig) = RFC_7515_ES256;
    (
        bytes32(&b64(x)),
        bytes32(&b64(y)),
        msg.as_bytes().to_vec(),
        b64(sig),
    )
}

/// The Ed25519 vector of RFC 8037: the key, the message and the signature.
fn ed25519_vector() -> ([u8; 32], Vec<u8>, Vec<u8>) {
    let (key, msg, sig) = RFC_8037_ED25519;
    (bytes32(&b64(key)), msg.as_bytes().to_vec(), b64(sig))
}

/// An odd number of `bits` bits, big-endian, with no leading zero byte. No signature uses it:
/// the verifier must refuse it, or accept it only as a key.
fn odd_modulus(bits: usize) -> Vec<u8> {
    let mut n = vec![0xa5; bits.div_ceil(8)];
    let top = bits % 8;
    n[0] = if top == 0 { 0xc5 } else { (1 << (top - 1)) | 1 };
    *n.last_mut().unwrap() |= 1;
    n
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

#[test]
fn cry_14_the_verifier_supports_the_jose_algorithms_and_not_the_der_form() {
    for alg in [
        ForeignAlg::Rs256,
        ForeignAlg::Ps256,
        ForeignAlg::Es256Jose,
        ForeignAlg::EdDsa,
    ] {
        assert!(verifier().supports(alg), "{alg:?}");
    }
    // The DER form of WebAuthn is in pqauth-interop-classical-webauthn.
    assert!(!verifier().supports(ForeignAlg::Es256));
    let (x, y, msg, sig) = es256_vector();
    let key = ForeignKey::P256 { x: &x, y: &y };
    assert_eq!(verifier().check_key(ForeignAlg::Es256Jose, &key), Ok(()));
    assert_eq!(verifier().check_key(ForeignAlg::Es256, &key), Err(Invalid));
    let der = {
        let body = [der_integer(&sig[..32]), der_integer(&sig[32..])].concat();
        let mut out = vec![0x30, u8::try_from(body.len()).unwrap()];
        out.extend(body);
        out
    };
    for form in [&sig, &der] {
        assert_eq!(
            verifier().verify(ForeignAlg::Es256, &key, &msg, form),
            Err(Invalid)
        );
    }
}

#[test]
fn cry_14_the_rfc_7515_rs256_vector_verifies() {
    let (n, msg, sig) = rs256_vector();
    assert_eq!(n.len(), 256);
    assert_eq!(rsa_key(ForeignAlg::Rs256, &n, &E), Ok(()));
    assert_eq!(rsa(ForeignAlg::Rs256, &n, &E, &msg, &sig), Ok(()));
    let mut changed = msg.clone();
    changed[30] ^= 1;
    assert_eq!(rsa(ForeignAlg::Rs256, &n, &E, &changed, &sig), Err(Invalid));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert_eq!(rsa(ForeignAlg::Rs256, &n, &E, &msg, &bad), Err(Invalid));
}

#[test]
fn cry_14_the_rfc_7520_ps256_vector_verifies() {
    let (n, msg, sig) = ps256_vector();
    assert_eq!(n.len(), 256);
    assert_eq!(rsa_key(ForeignAlg::Ps256, &n, &E), Ok(()));
    assert_eq!(rsa(ForeignAlg::Ps256, &n, &E, &msg, &sig), Ok(()));
    let mut changed = msg.clone();
    changed[30] ^= 1;
    assert_eq!(rsa(ForeignAlg::Ps256, &n, &E, &changed, &sig), Err(Invalid));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert_eq!(rsa(ForeignAlg::Ps256, &n, &E, &msg, &bad), Err(Invalid));
}

#[test]
fn cry_14_the_rfc_7515_es256_vector_verifies() {
    let (x, y, msg, sig) = es256_vector();
    assert_eq!(es256(&x, &y, &msg, &sig), Ok(()));
    let mut changed = msg.clone();
    changed[30] ^= 1;
    assert_eq!(es256(&x, &y, &changed, &sig), Err(Invalid));
    let mut bad = sig.clone();
    bad[40] ^= 1;
    assert_eq!(es256(&x, &y, &msg, &bad), Err(Invalid));
}

#[test]
fn cry_14_the_rfc_8037_ed25519_vector_verifies() {
    let (key, msg, sig) = ed25519_vector();
    assert_eq!(
        verifier().check_key(ForeignAlg::EdDsa, &ForeignKey::Ed25519(&key)),
        Ok(())
    );
    assert_eq!(ed25519(&key, &msg, &sig), Ok(()));
    let mut changed = msg.clone();
    changed[30] ^= 1;
    assert_eq!(ed25519(&key, &changed, &sig), Err(Invalid));
}

#[test]
fn cry_14_an_rsa_modulus_outside_2048_to_4096_bits_is_refused() {
    let (_, msg, sig) = rs256_vector();
    for bits in [2048, 4096] {
        let n = odd_modulus(bits);
        assert_eq!(rsa_key(ForeignAlg::Rs256, &n, &E), Ok(()), "{bits}");
        assert_eq!(rsa_key(ForeignAlg::Ps256, &n, &E), Ok(()), "{bits}");
    }
    for bits in [1024, 2047, 4097, 8192] {
        let n = odd_modulus(bits);
        assert_ne!(n[0], 0);
        for alg in [ForeignAlg::Rs256, ForeignAlg::Ps256] {
            assert_eq!(rsa_key(alg, &n, &E), Err(Invalid), "{bits}");
            let mut long = sig.clone();
            long.resize(n.len(), 0x01);
            assert_eq!(rsa(alg, &n, &E, &msg, &long), Err(Invalid), "{bits}");
        }
    }
}

#[test]
fn cry_14_an_even_modulus_or_a_leading_zero_byte_is_refused() {
    let (n, msg, sig) = rs256_vector();
    let mut even = n.clone();
    *even.last_mut().unwrap() &= 0xfe;
    let leading_zero = [&[0][..], &n].concat();
    for bad in [even, leading_zero, Vec::new(), vec![0]] {
        for alg in [ForeignAlg::Rs256, ForeignAlg::Ps256] {
            assert_eq!(rsa_key(alg, &bad, &E), Err(Invalid));
            assert_eq!(rsa(alg, &bad, &E, &msg, &sig), Err(Invalid));
        }
    }
    // A leading zero byte before a modulus of 4,096 bits is refused too.
    let mut big = odd_modulus(4096);
    big.insert(0, 0);
    assert_eq!(rsa_key(ForeignAlg::Rs256, &big, &E), Err(Invalid));
}

#[test]
fn cry_14_an_exponent_other_than_65537_is_refused() {
    let (n, msg, sig) = rs256_vector();
    for e in [
        &[0x01][..],
        &[0x03],
        &[0x01, 0x00, 0x00],
        &[0x01, 0x00, 0x00, 0x01],
        &[0x00, 0x01, 0x00, 0x01],
        &[0x01, 0x00, 0x01, 0x00],
        &[],
        &n,
    ] {
        for alg in [ForeignAlg::Rs256, ForeignAlg::Ps256] {
            assert_eq!(rsa_key(alg, &n, e), Err(Invalid), "{e:02x?}");
            assert_eq!(rsa(alg, &n, e, &msg, &sig), Err(Invalid), "{e:02x?}");
        }
    }
}

#[test]
fn cry_14_an_rsa_signature_of_a_wrong_length_or_not_less_than_the_modulus_is_refused() {
    for (alg, (n, msg, sig)) in [
        (ForeignAlg::Rs256, rs256_vector()),
        (ForeignAlg::Ps256, ps256_vector()),
    ] {
        assert_eq!(rsa(alg, &n, &E, &msg, &sig), Ok(()));
        let short = sig[1..].to_vec();
        let long_front = [&[0][..], &sig].concat();
        let long_back = [&sig[..], &[0]].concat();
        let mut n_plus_one = n.clone();
        *n_plus_one.last_mut().unwrap() += 1;
        for bad in [
            short,
            long_front,
            long_back,
            n.clone(),
            n_plus_one,
            vec![0xff; n.len()],
            Vec::new(),
        ] {
            assert_eq!(rsa(alg, &n, &E, &msg, &bad), Err(Invalid), "{alg:?}");
        }
    }
}

#[test]
fn cry_14_an_rs256_signature_is_refused_as_ps256_and_the_opposite() {
    let (n, msg, sig) = rs256_vector();
    assert_eq!(rsa(ForeignAlg::Ps256, &n, &E, &msg, &sig), Err(Invalid));
    let (n, msg, sig) = ps256_vector();
    assert_eq!(rsa(ForeignAlg::Rs256, &n, &E, &msg, &sig), Err(Invalid));
}

#[test]
fn cry_14_an_es256_signature_with_r_or_s_zero_or_not_less_than_the_order_is_refused() {
    let (x, y, msg, sig) = es256_vector();
    let (r, s) = (sig[..32].to_vec(), sig[32..].to_vec());
    let order = hex(P256_ORDER);
    let mut order_plus_one = order.clone();
    order_plus_one[31] += 1;
    for (r, s) in [
        (vec![0; 32], s.clone()),
        (r.clone(), vec![0; 32]),
        (vec![0; 32], vec![0; 32]),
        (order.clone(), s.clone()),
        (r.clone(), order.clone()),
        (order_plus_one.clone(), s.clone()),
        (r.clone(), order_plus_one),
        (vec![0xff; 32], s.clone()),
        (r.clone(), vec![0xff; 32]),
    ] {
        assert_eq!(es256(&x, &y, &msg, &[r, s].concat()), Err(Invalid));
    }
}

#[test]
fn cry_14_an_es256_signature_with_a_high_s_is_correct() {
    // RFC 6979, appendix A.2.5: the P-256 key, and the signature of "sample" with SHA-256. Its
    // s is more than n / 2. RFC 7518 does not refuse such a signature.
    let x = bytes32(&hex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    ));
    let y = bytes32(&hex(
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ));
    let r = hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
    let s = hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    assert_eq!(
        es256(&x, &y, b"sample", &[r.clone(), s.clone()].concat()),
        Ok(())
    );
    // The same signature with the low s: n - s.
    let low = hex("0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9");
    assert_eq!(es256(&x, &y, b"sample", &[r.clone(), low].concat()), Ok(()));
    assert_eq!(es256(&x, &y, b"test", &[r, s].concat()), Err(Invalid));
}

#[test]
fn cry_14_the_der_form_is_refused_for_es256_jose() {
    let (x, y, msg, sig) = es256_vector();
    let body = [der_integer(&sig[..32]), der_integer(&sig[32..])].concat();
    let mut der = vec![0x30, u8::try_from(body.len()).unwrap()];
    der.extend(body);
    assert_eq!(es256(&x, &y, &msg, &der), Err(Invalid));
    // A signature of 63 or 65 bytes is refused.
    let short = sig[..63].to_vec();
    let long = [&sig[..], &[0]].concat();
    let front = [&[0][..], &sig].concat();
    for bad in [short, long, front, Vec::new()] {
        assert_eq!(es256(&x, &y, &msg, &bad), Err(Invalid));
    }
}

#[test]
fn cry_14_a_p256_point_that_is_not_on_the_curve_is_refused() {
    let (x, y, msg, sig) = es256_vector();
    let mut off = y;
    off[31] ^= 1;
    let p = bytes32(&hex(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ));
    for (x, y) in [(x, off), ([0; 32], [0; 32]), (p, y), (x, p)] {
        let key = ForeignKey::P256 { x: &x, y: &y };
        assert_eq!(
            verifier().check_key(ForeignAlg::Es256Jose, &key),
            Err(Invalid)
        );
        assert_eq!(es256(&x, &y, &msg, &sig), Err(Invalid));
    }
}

#[test]
fn cry_14_an_ed25519_key_of_small_order_or_an_s_not_reduced_is_refused() {
    // Two encodings of a point of small order from the list of libsodium
    // (crypto_sign_ed25519, function has_small_order): the identity and a point of order 8.
    for key in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ] {
        let key = bytes32(&hex(key));
        assert_eq!(
            verifier().check_key(ForeignAlg::EdDsa, &ForeignKey::Ed25519(&key)),
            Err(Invalid)
        );
        let signature = [key.as_slice(), &[0; 32]].concat();
        assert_eq!(ed25519(&key, b"message", &signature), Err(Invalid));
    }
    // s + L is the same scalar, but it is not reduced (RFC 8032, section 5.1.7, step 1).
    let (key, msg, sig) = ed25519_vector();
    let mut not_reduced = sig.clone();
    let mut carry = 0_u16;
    for (byte, add) in not_reduced[32..].iter_mut().zip(&hex(ED25519_ORDER)) {
        let sum = u16::from(*byte) + u16::from(*add) + carry;
        *byte = u8::try_from(sum & 0xff).unwrap();
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(ed25519(&key, &msg, &not_reduced), Err(Invalid));
    for bad in [sig[..63].to_vec(), [&sig[..], &[0]].concat()] {
        assert_eq!(ed25519(&key, &msg, &bad), Err(Invalid));
    }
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
fn cry_14_an_ed25519_signature_with_r_of_small_order_is_refused() {
    let (msg, key, sig) = SPECCHECK_CASE_2;
    let (msg, key, sig) = (hex(msg), bytes32(&hex(key)), hex(sig));
    // The usual verification of ed25519-dalek accepts the vector. Thus the vector is correct
    // for the equation of RFC 8032, and only the strict check refuses it.
    let dalek = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&sig).unwrap();
    assert!(ed25519_dalek::Verifier::verify(&dalek, &msg, &signature).is_ok());
    // The key is not of small order. Thus the refusal comes from the strict verification.
    assert!(!dalek.is_weak());
    assert_eq!(
        verifier().check_key(ForeignAlg::EdDsa, &ForeignKey::Ed25519(&key)),
        Ok(())
    );
    assert_eq!(ed25519(&key, &msg, &sig), Err(Invalid));
}

#[test]
fn cry_14_a_key_of_a_wrong_type_for_the_algorithm_is_refused() {
    let (n, rs_msg, rs_sig) = rs256_vector();
    let (x, y, es_msg, es_sig) = es256_vector();
    let (ed, ed25519_msg, ed25519_sig) = ed25519_vector();
    let rsa = ForeignKey::Rsa { n: &n, e: &E };
    let p256 = ForeignKey::P256 { x: &x, y: &y };
    let ed25519 = ForeignKey::Ed25519(&ed);
    for (alg, key, msg, sig) in [
        (ForeignAlg::Rs256, p256, &rs_msg, &rs_sig),
        (ForeignAlg::Rs256, ed25519, &rs_msg, &rs_sig),
        (ForeignAlg::Ps256, p256, &rs_msg, &rs_sig),
        (ForeignAlg::Ps256, ed25519, &rs_msg, &rs_sig),
        (ForeignAlg::Es256Jose, rsa, &es_msg, &es_sig),
        (ForeignAlg::Es256Jose, ed25519, &es_msg, &es_sig),
        (ForeignAlg::EdDsa, rsa, &ed25519_msg, &ed25519_sig),
        (ForeignAlg::EdDsa, p256, &ed25519_msg, &ed25519_sig),
        (ForeignAlg::Es256, p256, &es_msg, &es_sig),
    ] {
        assert_eq!(verifier().check_key(alg, &key), Err(Invalid), "{alg:?}");
        assert_eq!(
            verifier().verify(alg, &key, msg, sig),
            Err(Invalid),
            "{alg:?}"
        );
    }
}
