//! The verification of published classical signatures through the real verifier (OAC-10,
//! CRY-14).
//!
//! pqauth never signs with a classical algorithm (POL-5). Thus each signature in this file comes
//! from an RFC. The payloads of the RFCs are not ID tokens. Thus a correct signature gets to the
//! claims, and the first claim check refuses the token. A changed signature stops at the
//! signature check.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use core::time::Duration;

use pqauth_interop_classical_jose::ClassicalJose;
use pqauth_oauth_client::id_token::{
    self, Check, Expected, IdTokenAlg, IdTokenError, ProviderKeys,
};
use pqauth_types::Timestamp;
use serde_json::json;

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

const ALL: [IdTokenAlg; 4] = [
    IdTokenAlg::Rs256,
    IdTokenAlg::Ps256,
    IdTokenAlg::Es256,
    IdTokenAlg::EdDsa,
];

/// Verifies `token` with the real verifier. `issuer` is the `iss` of the payload of the RFC.
fn verify(token: &str, keys: &serde_json::Value, issuer: &str) -> Result<(), IdTokenError> {
    let keys = ProviderKeys::from_json(json!({ "keys": [keys] }).to_string().as_bytes()).unwrap();
    // The `exp` of the payloads of RFC 7515 and RFC 7520 is 1300819380.
    let now = Timestamp::from_unix_micros(1_300_819_000 * 1_000_000).unwrap();
    let expected = Expected::new(
        &ALL,
        issuer,
        "client-1",
        "nonce",
        Duration::from_secs(600),
        now,
    );
    id_token::verify(token, &keys, Some(&ClassicalJose::new()), &expected).map(|_| ())?;
    Ok(())
}

/// Gives the token with one changed character in the signature.
fn changed(token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let last = bytes.len() - 5;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).unwrap()
}

/// Verifies the correct token and the changed token. `first_claim_check` is the check of the
/// claims that refuses the payload of the RFC.
fn assert_signature(token: &str, keys: &serde_json::Value, issuer: &str, first_claim_check: Check) {
    assert_eq!(
        verify(token, keys, issuer),
        Err(IdTokenError::Invalid(first_claim_check))
    );
    assert_eq!(
        verify(&changed(token), keys, issuer),
        Err(IdTokenError::Invalid(Check::Signature))
    );
}

#[test]
fn oac_10_the_rfc_7515_rs256_signature_verifies_through_the_real_verifier() {
    let (n, input, signature) = RFC_7515_RS256;
    let keys = json!({ "kty": "RSA", "n": n, "e": "AQAB" });
    assert_signature(
        &format!("{input}.{signature}"),
        &keys,
        "joe",
        Check::Audience,
    );
}

#[test]
fn oac_10_the_rfc_7520_ps256_signature_verifies_through_the_real_verifier() {
    let (n, input, signature) = RFC_7520_PS256;
    // RFC 7520, figure 224: the key has a kid, and the header has none.
    let keys = json!({
        "kty": "RSA",
        "kid": "bilbo.baggins@hobbiton.example",
        "use": "sig",
        "n": n,
        "e": "AQAB",
    });
    let token = format!("{input}.{signature}");
    assert_signature(&token, &keys, "hobbiton.example", Check::Audience);
    // The same key with "alg": "RS256" does not fit a PS256 token.
    let mut rs256 = keys.clone();
    rs256["alg"] = json!("RS256");
    assert_eq!(
        verify(&token, &rs256, "hobbiton.example"),
        Err(IdTokenError::NoKeyFits)
    );
}

#[test]
fn oac_10_the_rfc_7515_es256_signature_verifies_through_the_real_verifier() {
    let (x, y, input, signature) = RFC_7515_ES256;
    let keys = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    assert_signature(
        &format!("{input}.{signature}"),
        &keys,
        "joe",
        Check::Audience,
    );
}

#[test]
fn oac_10_the_rfc_8037_ed25519_signature_verifies_through_the_real_verifier() {
    let (x, input, signature) = RFC_8037_ED25519;
    let keys = json!({ "kty": "OKP", "crv": "Ed25519", "x": x });
    // The payload of RFC 8037 is the text "Example of Ed25519 signing", not a JSON object.
    assert_signature(&format!("{input}.{signature}"), &keys, "joe", Check::Claims);
}

/// Verifies `token` with the real verifier and a key set of several keys.
fn verify_set(token: &str, keys: &[serde_json::Value]) -> Result<(), IdTokenError> {
    let keys = ProviderKeys::from_json(json!({ "keys": keys }).to_string().as_bytes()).unwrap();
    let now = Timestamp::from_unix_micros(1_300_819_000 * 1_000_000).unwrap();
    let expected = Expected::new(
        &ALL,
        "joe",
        "client-1",
        "nonce",
        Duration::from_secs(600),
        now,
    );
    id_token::verify(token, &keys, Some(&ClassicalJose::new()), &expected).map(|_| ())
}

/// Encodes bytes in base64url without padding.
fn b64url(bytes: &[u8]) -> String {
    pqauth_codec::base64url::encode(bytes)
}

#[test]
fn oac_10_an_rsa_key_that_the_verifier_refuses_does_not_fit() {
    let (n, input, signature) = RFC_7515_RS256;
    let token = format!("{input}.{signature}");
    let good = json!({ "kty": "RSA", "n": n, "e": "AQAB" });
    // An odd modulus of 1,024 bits: CRY-14 refuses it.
    let mut short = vec![0xc5; 128];
    short[127] |= 1;
    let weak = json!({ "kty": "RSA", "n": b64url(&short), "e": "AQAB" });
    // The token has no kid. Only the good key fits, thus the signature verifies.
    assert_eq!(
        verify_set(&token, &[weak.clone(), good]),
        Err(IdTokenError::Invalid(Check::Audience))
    );
    assert_eq!(verify_set(&token, &[weak]), Err(IdTokenError::NoKeyFits));
}

#[test]
fn oac_10_a_p256_point_that_is_not_on_the_curve_does_not_fit() {
    let (x, y, input, signature) = RFC_7515_ES256;
    let token = format!("{input}.{signature}");
    let good = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    let mut bad_y = pqauth_codec::base64url::decode(y).unwrap();
    bad_y[31] ^= 1;
    let off_curve = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": b64url(&bad_y) });
    assert_eq!(
        verify_set(&token, &[off_curve.clone(), good]),
        Err(IdTokenError::Invalid(Check::Audience))
    );
    assert_eq!(
        verify_set(&token, &[off_curve]),
        Err(IdTokenError::NoKeyFits)
    );
}
