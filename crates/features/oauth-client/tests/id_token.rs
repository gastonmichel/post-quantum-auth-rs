//! The parser of an ID token and of a key set, and the checks of the claims (OAC-10).
//!
//! The ML-DSA tokens have real signatures from the signer of the workspace. pqauth has no
//! classical signing code (POL-5). Thus the classical tokens of this file use the fake foreign
//! verifier of the testkit. `id_token_vectors.rs` verifies published classical signatures
//! through the real verifier.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier};
use pqauth_core::session::Strength;
use pqauth_crypto::sig::{self, SigContext, SigningKey};
use pqauth_oauth_client::id_token::{
    self, Check, Expected, IdTokenAlg, IdTokenError, KeySetError, ProviderKeys,
};
use pqauth_testkit::{FakeEntropy, FakeForeignVerifier};
use pqauth_types::Timestamp;
use serde_json::{Value, json};

const ISSUER: &str = "https://accounts.example.com";
const CLIENT: &str = "client-1";
const NONCE: &str = "n-0S6_WzA2Mj";
/// The time of the tests, in seconds since the Unix epoch.
const NOW: u64 = 1_800_000_000;
/// The maximum age of `iat` in the redirect flow (OAC-10).
const MAX_AGE: Duration = Duration::from_secs(600);

const ALL: [IdTokenAlg; 7] = [
    IdTokenAlg::MlDsa44,
    IdTokenAlg::MlDsa65,
    IdTokenAlg::MlDsa87,
    IdTokenAlg::Rs256,
    IdTokenAlg::Ps256,
    IdTokenAlg::Es256,
    IdTokenAlg::EdDsa,
];

fn now() -> Timestamp {
    Timestamp::from_unix_micros(i64::try_from(NOW).unwrap() * 1_000_000).unwrap()
}

fn expected() -> Expected<'static> {
    Expected::new(&ALL, ISSUER, CLIENT, NONCE, MAX_AGE, now())
}

fn claims() -> Value {
    json!({
        "iss": ISSUER,
        "aud": CLIENT,
        "sub": "248289761001",
        "nonce": NONCE,
        "iat": NOW - 5,
        "exp": NOW + 3600,
        "email": "ada@example.com",
    })
}

fn ml_key() -> SigningKey {
    sig::generate(&FakeEntropy::with_seed(65)).unwrap()
}

fn ml_jwk(kid: &str) -> Value {
    json!({
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "kid": kid,
        "use": "sig",
        "pub": base64url::encode(ml_key().verifying_key().as_bytes()),
    })
}

fn keys(items: Vec<Value>) -> ProviderKeys {
    let items = Value::Array(items);
    ProviderKeys::from_json(json!({ "keys": items }).to_string().as_bytes()).unwrap()
}

fn encode(value: &Value) -> String {
    base64url::encode(value.to_string().as_bytes())
}

/// Signs `header.payload` with the ML-DSA-65 key of the tests.
fn ml_sign_parts(header: &str, payload: &str) -> String {
    let input = format!("{header}.{payload}");
    let signature = sig::sign(
        &ml_key(),
        SigContext::Jws,
        input.as_bytes(),
        &FakeEntropy::with_seed(1),
    )
    .unwrap();
    format!("{input}.{}", base64url::encode(signature.as_bytes()))
}

fn ml_sign(header: &Value, payload: &Value) -> String {
    ml_sign_parts(&encode(header), &encode(payload))
}

fn ml_header() -> Value {
    json!({ "alg": "ML-DSA-65", "kid": "m1", "typ": "JWT" })
}

fn verify(token: &str, keys: &ProviderKeys) -> Result<id_token::VerifiedIdToken, IdTokenError> {
    id_token::verify(token, keys, None, &expected())
}

#[test]
fn oac_10_an_ml_dsa_65_token_verifies_and_gives_the_claims_and_the_strength() {
    let token = ml_sign(&ml_header(), &claims());
    let verified = verify(&token, &keys(vec![ml_jwk("m1")])).unwrap();
    assert_eq!(verified.subject(), "248289761001");
    assert_eq!(verified.alg(), IdTokenAlg::MlDsa65);
    assert_eq!(verified.strength(), Strength::PostQuantum);
    assert_eq!(verified.issued_at(), NOW - 5);
    assert_eq!(verified.expires_at(), NOW + 3600);
    assert_eq!(verified.claims()["email"], "ada@example.com");
}

// The classical keys of the fake verifier. The fake does not examine the curve or the modulus.

const RSA_N: [u8; 256] = [0xc5; 256];
const RSA_E: [u8; 3] = [0x01, 0x00, 0x01];
const EC_X: [u8; 32] = [0x11; 32];
const EC_Y: [u8; 32] = [0x22; 32];
const ED_X: [u8; 32] = [0x33; 32];

fn rsa_key() -> ForeignKey<'static> {
    ForeignKey::Rsa {
        n: &RSA_N,
        e: &RSA_E,
    }
}

fn rsa_jwk(kid: &str) -> Value {
    json!({
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "n": base64url::encode(&RSA_N),
        "e": base64url::encode(&RSA_E),
    })
}

fn ec_jwk(kid: &str) -> Value {
    json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "x": base64url::encode(&EC_X),
        "y": base64url::encode(&EC_Y),
    })
}

fn ed_jwk(kid: &str) -> Value {
    json!({ "kty": "OKP", "crv": "Ed25519", "kid": kid, "x": base64url::encode(&ED_X) })
}

/// Signs a token with the fake signature of `alg` and `key`.
fn fake_sign(alg: ForeignAlg, key: &ForeignKey<'_>, header: &Value, payload: &Value) -> String {
    let input = format!("{}.{}", encode(header), encode(payload));
    let signature = FakeForeignVerifier::signature(alg, key, input.as_bytes());
    format!("{input}.{}", base64url::encode(&signature))
}

fn rs256_header(kid: &str) -> Value {
    json!({ "alg": "RS256", "kid": kid, "typ": "JWT" })
}

fn verify_classical(
    token: &str,
    keys: &ProviderKeys,
) -> Result<id_token::VerifiedIdToken, IdTokenError> {
    id_token::verify(token, keys, Some(&FakeForeignVerifier::new()), &expected())
}

fn invalid(check: Check) -> Result<(), IdTokenError> {
    Err(IdTokenError::Invalid(check))
}

/// Gives the result with no value, to compare it with an error.
fn result(token: &str, keys: &ProviderKeys) -> Result<(), IdTokenError> {
    verify_classical(token, keys).map(|_| ())
}

#[test]
fn oac_10_each_classical_algorithm_verifies_through_the_verifier_of_the_application() {
    let p256 = ForeignKey::P256 { x: &EC_X, y: &EC_Y };
    let ed25519 = ForeignKey::Ed25519(&ED_X);
    let set = keys(vec![rsa_jwk("r1"), ec_jwk("e1"), ed_jwk("o1")]);
    for (name, kid, alg, key) in [
        ("RS256", "r1", ForeignAlg::Rs256, rsa_key()),
        ("PS256", "r1", ForeignAlg::Ps256, rsa_key()),
        ("ES256", "e1", ForeignAlg::Es256Jose, p256),
        ("EdDSA", "o1", ForeignAlg::EdDsa, ed25519),
    ] {
        let header = json!({ "alg": name, "kid": kid });
        let token = fake_sign(alg, &key, &header, &claims());
        let verified = verify_classical(&token, &set).unwrap();
        assert_eq!(verified.strength(), Strength::Classical, "{name}");
        assert_eq!(verified.alg(), IdTokenAlg::from_name(name).unwrap());
        // A signature of a different algorithm with the same key is refused.
        let other = if alg == ForeignAlg::Rs256 {
            ForeignAlg::Ps256
        } else {
            ForeignAlg::Rs256
        };
        let wrong = fake_sign(other, &key, &header, &claims());
        assert_eq!(result(&wrong, &set), invalid(Check::Signature), "{name}");
    }
}

#[test]
fn oac_10_a_classical_algorithm_with_no_verifier_is_refused() {
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r1"),
        &claims(),
    );
    let set = keys(vec![rsa_jwk("r1")]);
    assert_eq!(
        id_token::verify(&token, &set, None, &expected()).map(|_| ()),
        invalid(Check::NoVerifier)
    );
}

/// A verifier that supports no algorithm, as the passkey verifier for the JOSE algorithms.
struct NoAlgorithm;

impl ForeignVerifier for NoAlgorithm {
    fn supports(&self, _alg: ForeignAlg) -> bool {
        false
    }

    fn check_key(
        &self,
        _alg: ForeignAlg,
        _key: &ForeignKey<'_>,
    ) -> Result<(), pqauth_core::ports::Invalid> {
        Ok(())
    }

    fn verify(
        &self,
        _alg: ForeignAlg,
        _key: &ForeignKey<'_>,
        _msg: &[u8],
        _sig: &[u8],
    ) -> Result<(), pqauth_core::ports::Invalid> {
        Ok(())
    }
}

#[test]
fn oac_10_a_verifier_that_does_not_support_the_algorithm_is_not_used() {
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r1"),
        &claims(),
    );
    let set = keys(vec![rsa_jwk("r1")]);
    assert_eq!(
        id_token::verify(&token, &set, Some(&NoAlgorithm), &expected()).map(|_| ()),
        invalid(Check::NoVerifier)
    );
}

#[test]
fn oac_10_the_ml_dsa_algorithms_need_no_verifier_of_the_application() {
    let token = ml_sign(&ml_header(), &claims());
    let set = keys(vec![ml_jwk("m1")]);
    assert!(id_token::verify(&token, &set, Some(&NoAlgorithm), &expected()).is_ok());
    assert!(id_token::verify(&token, &set, None, &expected()).is_ok());
}

#[test]
fn oac_10_a_token_with_2_4_or_5_parts_is_refused() {
    let token = ml_sign(&ml_header(), &claims());
    let parts: Vec<&str> = token.split('.').collect();
    let set = keys(vec![ml_jwk("m1")]);
    for changed in [
        format!("{}.{}", parts[0], parts[1]),
        format!("{token}.{}", parts[2]),
        format!("{token}.{}.{}", parts[1], parts[2]),
        format!("{token}."),
        String::new(),
        "..".to_owned(),
    ] {
        assert_eq!(result(&changed, &set), invalid(Check::Malformed));
    }
}

/// Makes an ML-DSA token of exactly `len` bytes, with a claim that fills the token.
fn ml_token_of_len(len: usize) -> String {
    for kid_len in 1..4 {
        for pad in 0..len {
            let mut payload = claims();
            payload["pad"] = json!("a".repeat(pad));
            let header = json!({ "alg": "ML-DSA-65", "kid": "m".repeat(kid_len) });
            // An ML-DSA-65 signature has 3,309 bytes, thus 4,412 characters.
            let unsigned = encode(&header).len() + 1 + encode(&payload).len() + 1 + 4412;
            if unsigned == len {
                let token = ml_sign(&header, &payload);
                assert_eq!(token.len(), len);
                return token;
            }
            if unsigned > len {
                break;
            }
        }
    }
    panic!("no token has {len} bytes");
}

#[test]
fn oac_10_a_token_of_16_kib_is_accepted_and_a_token_of_one_byte_more_is_refused() {
    let set = keys(vec![ml_jwk("m"), ml_jwk("mm"), ml_jwk("mmm")]);
    let limit = ml_token_of_len(16 * 1024);
    assert!(verify(&limit, &set).is_ok());
    let longer = ml_token_of_len(16 * 1024 + 1);
    assert_eq!(result(&longer, &set), invalid(Check::TooLarge));
}

#[test]
fn oac_10_base64url_with_padding_or_with_bits_that_are_not_zero_is_refused() {
    // The header has 31 bytes. Thus its encoding has 42 characters, and the last character
    // carries 4 bits that must be zero.
    let header = r#"{"alg":"ML-DSA-65","kid":"m1" }"#;
    assert_eq!(header.len() % 3, 1);
    let header_text = base64url::encode(header.as_bytes());
    let payload_text = encode(&claims());
    let set = keys(vec![ml_jwk("m1")]);
    assert!(verify(&ml_sign_parts(&header_text, &payload_text), &set).is_ok());

    let padded = format!("{header_text}==");
    assert_eq!(
        result(&ml_sign_parts(&padded, &payload_text), &set),
        invalid(Check::Malformed)
    );
    let mut bits = header_text.clone().into_bytes();
    let last = bits.last_mut().unwrap();
    *last += 1;
    let bits = String::from_utf8(bits).unwrap();
    assert_eq!(
        result(&ml_sign_parts(&bits, &payload_text), &set),
        invalid(Check::Malformed)
    );
    let space = format!("{header_text} ");
    assert_eq!(
        result(&ml_sign_parts(&space, &payload_text), &set),
        invalid(Check::Malformed)
    );
}

#[test]
fn oac_10_a_header_or_a_payload_that_is_not_a_json_object_is_refused() {
    let set = keys(vec![ml_jwk("m1")]);
    let payload = encode(&claims());
    for header in ["[]", "\"a\"", "", "{", "{\"alg\":\"ML-DSA-65\"} {}"] {
        let token = ml_sign_parts(&base64url::encode(header.as_bytes()), &payload);
        assert_eq!(result(&token, &set), invalid(Check::Malformed), "{header}");
    }
    let header = encode(&ml_header());
    for payload in ["[]", "1", "", "{"] {
        let token = ml_sign_parts(&header, &base64url::encode(payload.as_bytes()));
        assert_eq!(result(&token, &set), invalid(Check::Claims), "{payload}");
    }
}

#[test]
fn oac_10_a_duplicate_member_in_the_header_or_in_the_payload_is_refused() {
    let set = keys(vec![ml_jwk("m1")]);
    let payload = encode(&claims());
    let header = r#"{"alg":"ML-DSA-65","kid":"m1","alg":"ML-DSA-65"}"#;
    let token = ml_sign_parts(&base64url::encode(header.as_bytes()), &payload);
    assert_eq!(result(&token, &set), invalid(Check::Malformed));

    let text = claims().to_string();
    let duplicate = text.replacen('{', r#"{"sub":"other","#, 1);
    let token = ml_sign_parts(
        &encode(&ml_header()),
        &base64url::encode(duplicate.as_bytes()),
    );
    assert_eq!(result(&token, &set), invalid(Check::Claims));
}

#[test]
fn oac_10_alg_none_and_the_hmac_algorithms_are_refused() {
    let set = keys(vec![ml_jwk("m1"), rsa_jwk("r1")]);
    let payload = encode(&claims());
    for alg in [
        json!("none"),
        json!("None"),
        json!("HS256"),
        json!("HS512"),
        json!("RS384"),
        json!("ES256K"),
        json!("ml-dsa-65"),
        json!(""),
        json!(null),
        json!(1),
    ] {
        let header = json!({ "alg": alg, "kid": "r1" });
        for signature in ["", "c2ln"] {
            let token = format!("{}.{payload}.{signature}", encode(&header));
            assert_eq!(result(&token, &set), invalid(Check::Algorithm), "{alg}");
        }
    }
    let header = json!({ "kid": "m1" });
    let token = ml_sign(&header, &claims());
    assert_eq!(result(&token, &set), invalid(Check::Algorithm));
}

#[test]
fn oac_10_an_algorithm_that_is_not_in_the_list_of_the_provider_is_refused() {
    let token = ml_sign(&ml_header(), &claims());
    let set = keys(vec![ml_jwk("m1")]);
    let only_rs256 = [IdTokenAlg::Rs256];
    let mut expected = expected();
    expected.algorithms = &only_rs256;
    assert_eq!(
        id_token::verify(&token, &set, None, &expected).map(|_| ()),
        invalid(Check::Algorithm)
    );
}

#[test]
fn oac_10_an_rsa_key_for_es256_is_not_a_key_that_fits() {
    // The token says ES256, and the key set has only an RSA key with the same kid.
    let header = json!({ "alg": "ES256", "kid": "r1" });
    let token = fake_sign(ForeignAlg::Es256Jose, &rsa_key(), &header, &claims());
    let set = keys(vec![rsa_jwk("r1")]);
    assert_eq!(result(&token, &set), Err(IdTokenError::NoKeyFits));
}

#[test]
fn oac_10_rs256_with_a_key_for_ps256_is_not_a_key_that_fits() {
    let mut jwk = rsa_jwk("r1");
    jwk["alg"] = json!("PS256");
    let set = keys(vec![jwk]);
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r1"),
        &claims(),
    );
    assert_eq!(result(&token, &set), Err(IdTokenError::NoKeyFits));
    let header = json!({ "alg": "PS256", "kid": "r1" });
    let token = fake_sign(ForeignAlg::Ps256, &rsa_key(), &header, &claims());
    assert!(verify_classical(&token, &set).is_ok());
}

#[test]
fn oac_10_an_ml_dsa_key_is_only_for_its_parameter_set() {
    let header = json!({ "alg": "ML-DSA-44", "kid": "m1" });
    let token = ml_sign(&header, &claims());
    assert_eq!(
        result(&token, &keys(vec![ml_jwk("m1")])),
        Err(IdTokenError::NoKeyFits)
    );
}

#[test]
fn oac_10_a_header_with_crit_is_refused() {
    let set = keys(vec![ml_jwk("m1")]);
    for crit in [json!(["exp"]), json!([]), json!("b64")] {
        let mut header = ml_header();
        header["crit"] = crit;
        header["exp"] = json!(NOW);
        let token = ml_sign(&header, &claims());
        assert_eq!(result(&token, &set), invalid(Check::Critical));
    }
}

#[test]
fn oac_10_the_typ_is_absent_or_jwt() {
    let set = keys(vec![ml_jwk("m1")]);
    let token = ml_sign(&json!({ "alg": "ML-DSA-65", "kid": "m1" }), &claims());
    assert!(verify(&token, &set).is_ok());
    for typ in [
        json!("at+jwt"),
        json!("jwt"),
        json!("JWT "),
        json!(""),
        json!(1),
    ] {
        let mut header = ml_header();
        header["typ"] = typ.clone();
        let token = ml_sign(&header, &claims());
        assert_eq!(result(&token, &set), invalid(Check::Type), "{typ}");
    }
}

#[test]
fn oac_10_a_key_or_a_key_location_in_the_header_is_ignored() {
    let set = keys(vec![ml_jwk("m1")]);
    // An attacker signs with a key of the attacker and puts this key in the header.
    let attacker = sig::generate(&FakeEntropy::with_seed(666)).unwrap();
    let attacker_jwk = json!({
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "pub": base64url::encode(attacker.verifying_key().as_bytes()),
    });
    let mut header = ml_header();
    header["jwk"] = attacker_jwk;
    header["jku"] = json!("https://attacker.example/keys");
    header["x5u"] = json!("https://attacker.example/cert");
    header["x5c"] = json!(["MIIB"]);
    let header_text = encode(&header);
    let payload_text = encode(&claims());
    let input = format!("{header_text}.{payload_text}");
    let signature = sig::sign(
        &attacker,
        SigContext::Jws,
        input.as_bytes(),
        &FakeEntropy::with_seed(1),
    )
    .unwrap();
    let forged = format!("{input}.{}", base64url::encode(signature.as_bytes()));
    assert_eq!(result(&forged, &set), invalid(Check::Signature));
    // The same header with a signature of the key of the set is correct.
    assert!(verify(&ml_sign(&header, &claims()), &set).is_ok());
}

#[test]
fn oac_10_a_token_with_no_kid_is_correct_only_if_one_key_fits() {
    let header = json!({ "alg": "RS256" });
    let token = fake_sign(ForeignAlg::Rs256, &rsa_key(), &header, &claims());
    // One RSA key and keys of other types: one key fits.
    let one = keys(vec![rsa_jwk("r1"), ec_jwk("e1"), ml_jwk("m1")]);
    assert!(verify_classical(&token, &one).is_ok());
    let two = keys(vec![rsa_jwk("r1"), rsa_jwk("r2")]);
    assert_eq!(result(&token, &two), invalid(Check::AmbiguousKey));
    let none = keys(vec![ec_jwk("e1")]);
    assert_eq!(result(&token, &none), Err(IdTokenError::NoKeyFits));
}

#[test]
fn oac_10_the_kid_selects_the_key() {
    let set = keys(vec![rsa_jwk("r1"), rsa_jwk("r2")]);
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r2"),
        &claims(),
    );
    assert!(verify_classical(&token, &set).is_ok());
    let unknown = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r3"),
        &claims(),
    );
    assert_eq!(result(&unknown, &set), Err(IdTokenError::NoKeyFits));
    // A key with no kid does not fit a token with a kid.
    let mut no_kid = rsa_jwk("r1");
    no_kid.as_object_mut().unwrap().remove("kid");
    let set = keys(vec![no_kid]);
    assert_eq!(result(&token, &set), Err(IdTokenError::NoKeyFits));
    let header = json!({ "alg": "RS256", "kid": 7 });
    let token = fake_sign(ForeignAlg::Rs256, &rsa_key(), &header, &claims());
    assert_eq!(result(&token, &set), invalid(Check::Malformed));
}

#[test]
fn oac_10_two_keys_with_one_kid_that_fit_refuse_the_token() {
    let set = keys(vec![rsa_jwk("k"), rsa_jwk("k")]);
    let token = fake_sign(ForeignAlg::Rs256, &rsa_key(), &rs256_header("k"), &claims());
    assert_eq!(result(&token, &set), invalid(Check::AmbiguousKey));
    // Two keys with one kid, but of different types: only one key fits.
    let set = keys(vec![rsa_jwk("k"), ec_jwk("k")]);
    assert!(verify_classical(&token, &set).is_ok());
}

#[test]
fn oac_10_a_key_set_of_256_kib_is_accepted_and_one_byte_more_is_refused() {
    let limit = 256 * 1024;
    let text = |len: usize| {
        let start = r#"{"keys":[],"pad":""#;
        let end = r#""}"#;
        format!("{start}{}{end}", "a".repeat(len - start.len() - end.len()))
    };
    assert!(ProviderKeys::from_json(text(limit).as_bytes()).is_ok());
    assert_eq!(
        ProviderKeys::from_json(text(limit + 1).as_bytes()),
        Err(KeySetError::TooLarge)
    );
}

#[test]
fn oac_10_a_key_set_of_100_keys_is_accepted_and_101_keys_are_refused() {
    let items =
        |count: usize| -> Vec<Value> { (0..count).map(|i| rsa_jwk(&format!("r{i}"))).collect() };
    let text = |count: usize| json!({ "keys": items(count) }).to_string();
    let set = ProviderKeys::from_json(text(100).as_bytes()).unwrap();
    assert_eq!(set.len(), 100);
    assert_eq!(
        ProviderKeys::from_json(text(101).as_bytes()),
        Err(KeySetError::TooManyKeys)
    );
}

#[test]
fn oac_10_a_key_set_that_is_not_an_object_with_keys_is_refused() {
    for text in [
        &b""[..],
        b"[]",
        b"{}",
        br#"{"keys":{}}"#,
        br#"{"keys":[],"keys":[]}"#,
        br#"{"keys":[{"kty":"RSA","kid":"a","kid":"b"}]}"#,
    ] {
        assert_eq!(
            ProviderKeys::from_json(text),
            Err(KeySetError::Malformed),
            "{text:?}"
        );
    }
    assert_eq!(ProviderKeys::from_json(br#"{"keys":[]}"#).unwrap().len(), 0);
}

#[test]
fn oac_10_a_key_that_pqauth_cannot_use_is_ignored() {
    let mut private = rsa_jwk("private");
    private["d"] = json!("AQAB");
    let mut ec_private = ec_jwk("ec-private");
    ec_private["d"] = json!(base64url::encode(&[7; 32]));
    let mut ml_private = ml_jwk("ml-private");
    ml_private["priv"] = json!(base64url::encode(&[7; 32]));
    let mut encryption = rsa_jwk("enc");
    encryption["use"] = json!("enc");
    let mut ops = rsa_jwk("ops");
    ops["key_ops"] = json!(["encrypt"]);
    let mut unknown_alg = rsa_jwk("rs384");
    unknown_alg["alg"] = json!("RS384");
    let mut wrong_alg = ec_jwk("ec-rs256");
    wrong_alg["alg"] = json!("RS256");
    let mut short = ml_jwk("short");
    short["pub"] = json!(base64url::encode(&[1; 32]));
    let mut bad_base64 = rsa_jwk("bad");
    bad_base64["n"] = json!("AQAB=");
    let mut bad_kid = rsa_jwk("bad-kid");
    bad_kid["kid"] = json!(3);
    let set = keys(vec![
        private,
        ec_private,
        ml_private,
        encryption,
        ops,
        unknown_alg,
        wrong_alg,
        short,
        bad_base64,
        bad_kid,
        json!({ "kty": "oct", "kid": "hmac", "k": "c2VjcmV0" }),
        json!({ "kty": "EC", "crv": "P-384", "kid": "p384", "x": "AA", "y": "AA" }),
        json!({ "kty": "OKP", "crv": "X25519", "kid": "x25519", "x": base64url::encode(&ED_X) }),
        json!({ "kty": "EC", "crv": "P-256", "kid": "short-ec", "x": "AA", "y": "AA" }),
        json!({ "kty": "AKP", "kid": "no-alg", "pub": base64url::encode(&[1; 1952]) }),
        json!("not an object"),
        json!(null),
        rsa_jwk("r1"),
    ]);
    assert_eq!(set.len(), 1);
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r1"),
        &claims(),
    );
    assert!(verify_classical(&token, &set).is_ok());
    for kid in ["private", "enc", "ops", "rs384", "bad"] {
        let token = fake_sign(ForeignAlg::Rs256, &rsa_key(), &rs256_header(kid), &claims());
        assert_eq!(result(&token, &set), Err(IdTokenError::NoKeyFits), "{kid}");
    }
    // A key with key_ops that has "verify" is a key that pqauth can use.
    let mut verify_ops = rsa_jwk("verify");
    verify_ops["key_ops"] = json!(["verify"]);
    assert_eq!(keys(vec![verify_ops]).len(), 1);
}

#[test]
fn oac_10_a_key_set_in_the_form_of_google_is_accepted() {
    // The form of https://www.googleapis.com/oauth2/v3/certs: RSA keys with "alg" and "use".
    // The modulus here is the fake modulus of the tests.
    let n = base64url::encode(&RSA_N);
    let text = format!(
        r#"{{
  "keys": [
    {{ "kid": "g1", "n": "{n}", "use": "sig", "kty": "RSA", "e": "AQAB", "alg": "RS256" }},
    {{ "alg": "RS256", "e": "AQAB", "kty": "RSA", "n": "{n}", "use": "sig", "kid": "g2" }}
  ]
}}"#
    );
    let set = ProviderKeys::from_json(text.as_bytes()).unwrap();
    assert_eq!(set.len(), 2);
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("g2"),
        &claims(),
    );
    assert!(verify_classical(&token, &set).is_ok());
}

#[test]
fn oac_10_a_key_set_in_the_form_of_microsoft_is_accepted() {
    // The form of https://login.microsoftonline.com/common/discovery/v2.0/keys: RSA keys with
    // no "alg", with "x5t", "x5c" and "issuer". pqauth ignores these members.
    let n = base64url::encode(&RSA_N);
    let text = format!(
        r#"{{
  "keys": [
    {{
      "kty": "RSA", "use": "sig", "kid": "ms1", "x5t": "ms1",
      "n": "{n}", "e": "AQAB",
      "x5c": ["MIIC/TCCAeWgAwIBAgII"],
      "cloud_instance_name": "microsoftonline.com",
      "issuer": "https://login.microsoftonline.com/{{tenantid}}/v2.0"
    }}
  ]
}}"#
    );
    let set = ProviderKeys::from_json(text.as_bytes()).unwrap();
    assert_eq!(set.len(), 1);
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("ms1"),
        &claims(),
    );
    assert!(verify_classical(&token, &set).is_ok());
    let header = json!({ "alg": "PS256", "kid": "ms1" });
    let token = fake_sign(ForeignAlg::Ps256, &rsa_key(), &header, &claims());
    assert!(verify_classical(&token, &set).is_ok());
}

#[test]
fn oac_10_the_signature_is_examined_before_the_claims() {
    let mut payload = claims();
    payload["iss"] = json!("https://attacker.example");
    let mut token = ml_sign(&ml_header(), &payload);
    token.pop();
    token.push('A');
    let set = keys(vec![ml_jwk("m1")]);
    assert_eq!(result(&token, &set), invalid(Check::Signature));
}

/// The detail of each failure. The texts are fixed here, thus a change of a text in the code
/// makes the test fail.
const DETAILS: [(IdTokenError, &str); 20] = [
    (
        IdTokenError::NoKeyFits,
        "no key of the provider fits the ID token",
    ),
    (
        IdTokenError::Invalid(Check::TooLarge),
        "the ID token is longer than 16 KiB",
    ),
    (
        IdTokenError::Invalid(Check::Malformed),
        "the ID token is not a compact JWS",
    ),
    (
        IdTokenError::Invalid(Check::Algorithm),
        "the algorithm of the ID token is not permitted",
    ),
    (
        IdTokenError::Invalid(Check::NoVerifier),
        "the algorithm of the ID token needs the classical verifier",
    ),
    (
        IdTokenError::Invalid(Check::Critical),
        "the header of the ID token has crit",
    ),
    (
        IdTokenError::Invalid(Check::Type),
        "the typ of the ID token is not JWT",
    ),
    (
        IdTokenError::Invalid(Check::AmbiguousKey),
        "more than one key fits the ID token",
    ),
    (
        IdTokenError::Invalid(Check::Signature),
        "the signature of the ID token is not correct",
    ),
    (
        IdTokenError::Invalid(Check::Claims),
        "the payload of the ID token is not a JSON object",
    ),
    (
        IdTokenError::Invalid(Check::Issuer),
        "the iss of the ID token is not the issuer of the provider",
    ),
    (
        IdTokenError::Invalid(Check::Audience),
        "the aud of the ID token is not the client or a permitted client",
    ),
    (
        IdTokenError::Invalid(Check::AuthorizedParty),
        "the azp of the ID token is missing or not permitted",
    ),
    (
        IdTokenError::Invalid(Check::Time),
        "a time of the ID token is missing or is not correct",
    ),
    (
        IdTokenError::Invalid(Check::Expired),
        "the ID token is expired",
    ),
    (
        IdTokenError::Invalid(Check::IssuedInFuture),
        "the iat of the ID token is in the future",
    ),
    (
        IdTokenError::Invalid(Check::TooOld),
        "the iat of the ID token is older than the maximum age",
    ),
    (
        IdTokenError::Invalid(Check::NotYetValid),
        "the nbf of the ID token is in the future",
    ),
    (
        IdTokenError::Invalid(Check::Nonce),
        "the nonce of the ID token is not the nonce of the flow",
    ),
    (
        IdTokenError::Invalid(Check::Subject),
        "the sub of the ID token is not 1 to 255 ASCII characters",
    ),
];

#[test]
fn oac_10_each_failure_is_invalid_token_with_a_fixed_detail() {
    use pqauth_core::ErrorCode;
    for (error, text) in DETAILS {
        let error = pqauth_core::AuthError::from(error);
        assert_eq!(error.code(), ErrorCode::InvalidToken);
        assert_eq!(error.detail(), Some(text));
    }
}

#[test]
fn oac_10_no_detail_contains_data_of_the_token() {
    use pqauth_core::ErrorCode;
    // Each token has the text SECRET in the value that its check refuses.
    let mut header = ml_header();
    header["typ"] = json!("SECRET");
    let mut tokens = vec![
        ml_sign(&header, &claims()),
        ml_sign(&json!({ "alg": "SECRET-ALG", "kid": "m1" }), &claims()),
        ml_sign(
            &json!({ "alg": "ML-DSA-65", "kid": "SECRET-KID" }),
            &claims(),
        ),
        "SECRET.SECRET".to_owned(),
    ];
    for (name, value) in [
        ("iss", json!("https://SECRET.example")),
        ("aud", json!("SECRET-AUD")),
        ("azp", json!("SECRET-AZP")),
        ("nonce", json!("SECRET-NONCE")),
        ("sub", json!("SECRET\u{1}")),
        ("exp", json!("SECRET")),
    ] {
        let mut payload = claims();
        payload[name] = value;
        tokens.push(ml_sign(&ml_header(), &payload));
    }
    let set = keys(vec![ml_jwk("m1")]);
    let texts: Vec<&str> = DETAILS.iter().map(|(_, text)| *text).collect();
    for token in &tokens {
        let error = pqauth_core::AuthError::from(verify(token, &set).unwrap_err());
        assert_eq!(error.code(), ErrorCode::InvalidToken);
        let detail = error.detail().unwrap();
        assert!(texts.contains(&detail), "{detail}");
        assert!(!detail.contains("SECRET"), "{detail}");
        for part in token.split('.') {
            assert!(!detail.contains(part), "{detail}");
        }
    }
}

/// Verifies an ML-DSA token with the claims that `change` makes.
fn with_claims(change: impl FnOnce(&mut Value)) -> Result<(), IdTokenError> {
    with_claims_and(&expected(), change)
}

fn with_claims_and(
    expected: &Expected<'_>,
    change: impl FnOnce(&mut Value),
) -> Result<(), IdTokenError> {
    let mut payload = claims();
    change(&mut payload);
    let token = ml_sign(&ml_header(), &payload);
    id_token::verify(&token, &keys(vec![ml_jwk("m1")]), None, expected).map(|_| ())
}

fn remove(payload: &mut Value, name: &str) {
    payload.as_object_mut().unwrap().remove(name);
}

#[test]
fn oac_10_iss_is_exactly_the_issuer_of_the_provider() {
    for iss in [
        json!("https://accounts.example.com/"),
        json!("https://Accounts.example.com"),
        json!("accounts.example.com"),
        json!(""),
        json!([ISSUER]),
        json!(null),
    ] {
        assert_eq!(
            with_claims(|c| c["iss"] = iss.clone()),
            invalid(Check::Issuer),
            "{iss}"
        );
    }
    assert_eq!(with_claims(|c| remove(c, "iss")), invalid(Check::Issuer));
}

#[test]
fn oac_10_aud_contains_the_client_identifier() {
    assert_eq!(with_claims(|c| c["aud"] = json!([CLIENT])), Ok(()));
    for aud in [
        json!("client-2"),
        json!(["client-2"]),
        json!([]),
        json!(["client-1 "]),
        json!([1]),
        json!(1),
        json!(null),
    ] {
        assert_eq!(
            with_claims(|c| c["aud"] = aud.clone()),
            invalid(Check::Audience),
            "{aud}"
        );
    }
    assert_eq!(with_claims(|c| remove(c, "aud")), invalid(Check::Audience));
}

#[test]
fn oac_14_aud_can_have_a_native_client_identifier_only_with_the_setting() {
    let permitted = ["ios-client"];
    let native = expected()
        .with_permitted_clients(&permitted)
        .with_any_client_in_aud();
    assert_eq!(
        with_claims_and(&native, |c| c["aud"] = json!("ios-client")),
        Ok(())
    );
    assert_eq!(
        with_claims_and(&native, |c| c["aud"] = json!(CLIENT)),
        Ok(())
    );
    assert_eq!(
        with_claims_and(&native, |c| {
            c["aud"] = json!(["ios-client", CLIENT]);
            c["azp"] = json!("ios-client");
        }),
        Ok(())
    );
    // An identifier that is not on the list is refused in aud and in azp.
    for aud in [json!("web-2"), json!(["ios-client", "web-2"]), json!([])] {
        assert_eq!(
            with_claims_and(&native, |c| {
                c["aud"] = aud.clone();
                c["azp"] = json!("ios-client");
            }),
            invalid(Check::Audience),
            "{aud}"
        );
    }
    assert_eq!(
        with_claims_and(&native, |c| {
            c["aud"] = json!("ios-client");
            c["azp"] = json!("web-2");
        }),
        invalid(Check::AuthorizedParty)
    );
    // The redirect flow: aud must contain the client identifier.
    let redirect = expected().with_permitted_clients(&permitted);
    assert_eq!(
        with_claims_and(&redirect, |c| c["aud"] = json!("ios-client")),
        invalid(Check::Audience)
    );
}

#[test]
fn oac_10_aud_with_more_than_one_value_and_no_azp_is_refused() {
    let permitted = ["android-client"];
    let expected = expected().with_permitted_clients(&permitted);
    assert_eq!(
        with_claims_and(&expected, |c| c["aud"] = json!([CLIENT, "android-client"])),
        invalid(Check::AuthorizedParty)
    );
    assert_eq!(
        with_claims_and(&expected, |c| {
            c["aud"] = json!([CLIENT, "android-client"]);
            c["azp"] = json!(CLIENT);
        }),
        Ok(())
    );
}

#[test]
fn oac_10_each_other_aud_value_is_a_client_identifier_that_the_application_permits() {
    // An audience that the application does not permit is refused, also with a correct azp.
    assert_eq!(
        with_claims(|c| {
            c["aud"] = json!([CLIENT, "https://api.example.com"]);
            c["azp"] = json!(CLIENT);
        }),
        invalid(Check::Audience)
    );
    let permitted = ["android-client"];
    let expected = expected().with_permitted_clients(&permitted);
    assert_eq!(
        with_claims_and(&expected, |c| {
            c["aud"] = json!([CLIENT, "android-client", "https://api.example.com"]);
            c["azp"] = json!(CLIENT);
        }),
        invalid(Check::Audience)
    );
}

#[test]
fn oac_10_aud_is_one_text_or_a_list_of_texts() {
    let permitted = ["android-client"];
    let expected = expected().with_permitted_clients(&permitted);
    for aud in [
        json!([CLIENT, 42]),
        json!([CLIENT, null]),
        json!([CLIENT, [CLIENT]]),
        json!([CLIENT, { "a": 1 }]),
    ] {
        assert_eq!(
            with_claims_and(&expected, |c| {
                c["aud"] = aud.clone();
                c["azp"] = json!(CLIENT);
            }),
            invalid(Check::Audience),
            "{aud}"
        );
    }
}

#[test]
fn oac_10_azp_is_a_client_identifier_that_the_application_permits() {
    assert_eq!(with_claims(|c| c["azp"] = json!(CLIENT)), Ok(()));
    assert_eq!(
        with_claims(|c| c["azp"] = json!("android-client")),
        invalid(Check::AuthorizedParty)
    );
    assert_eq!(
        with_claims(|c| c["azp"] = json!(1)),
        invalid(Check::AuthorizedParty)
    );
    let permitted = ["android-client", "ios-client"];
    let expected = expected().with_permitted_clients(&permitted);
    assert_eq!(
        with_claims_and(&expected, |c| c["azp"] = json!("ios-client")),
        Ok(())
    );
    assert_eq!(
        with_claims_and(&expected, |c| c["azp"] = json!("web-client")),
        invalid(Check::AuthorizedParty)
    );
}

#[test]
fn oac_10_exp_at_the_limit_of_the_skew_is_refused() {
    // The clock skew is 60 seconds.
    assert_eq!(with_claims(|c| c["exp"] = json!(NOW - 59)), Ok(()));
    assert_eq!(
        with_claims(|c| c["exp"] = json!(NOW - 60)),
        invalid(Check::Expired)
    );
    assert_eq!(
        with_claims(|c| c["exp"] = json!(0)),
        invalid(Check::Expired)
    );
}

#[test]
fn oac_10_iat_in_the_future_is_refused() {
    assert_eq!(with_claims(|c| c["iat"] = json!(NOW + 60)), Ok(()));
    assert_eq!(
        with_claims(|c| c["iat"] = json!(NOW + 61)),
        invalid(Check::IssuedInFuture)
    );
    assert_eq!(
        with_claims(|c| c["iat"] = json!(u64::MAX)),
        invalid(Check::IssuedInFuture)
    );
}

#[test]
fn oac_10_iat_older_than_the_maximum_age_is_refused() {
    // The maximum age is 600 seconds, and the clock skew is 60 seconds.
    assert_eq!(with_claims(|c| c["iat"] = json!(NOW - 660)), Ok(()));
    assert_eq!(
        with_claims(|c| c["iat"] = json!(NOW - 661)),
        invalid(Check::TooOld)
    );
    let mut expected = expected();
    expected.max_age = Duration::from_secs(3600);
    assert_eq!(
        with_claims_and(&expected, |c| c["iat"] = json!(NOW - 661)),
        Ok(())
    );
}

#[test]
fn oac_10_exp_and_iat_are_necessary() {
    assert_eq!(with_claims(|c| remove(c, "exp")), invalid(Check::Time));
    assert_eq!(with_claims(|c| remove(c, "iat")), invalid(Check::Time));
}

#[test]
fn oac_10_nbf_in_the_future_is_refused() {
    assert_eq!(with_claims(|c| c["nbf"] = json!(NOW + 60)), Ok(()));
    assert_eq!(
        with_claims(|c| c["nbf"] = json!(NOW + 61)),
        invalid(Check::NotYetValid)
    );
}

#[test]
fn oac_10_each_time_is_an_integer_that_is_not_negative() {
    for name in ["exp", "iat", "nbf"] {
        for value in [
            json!(1_800_000_000.0),
            json!(1_800_000_000.5),
            json!("1800000000"),
            json!(-1),
            json!(1e30),
            json!(null),
            json!(true),
        ] {
            assert_eq!(
                with_claims(|c| c[name] = value.clone()),
                invalid(Check::Time),
                "{name} {value}"
            );
        }
    }
    // A number that is too large for 64 bits is a float for the parser.
    let text = claims()
        .to_string()
        .replace(&(NOW + 3600).to_string(), "18446744073709551616");
    let token = ml_sign_parts(&encode(&ml_header()), &base64url::encode(text.as_bytes()));
    assert_eq!(
        result(&token, &keys(vec![ml_jwk("m1")])),
        invalid(Check::Time)
    );
    // The largest integer is a correct exp.
    assert_eq!(with_claims(|c| c["exp"] = json!(u64::MAX)), Ok(()));
}

#[test]
fn oac_10_the_nonce_is_necessary_and_is_the_nonce_of_the_flow() {
    for nonce in [
        json!("n-0S6_WzA2Mk"),
        json!("n-0S6_WzA2M"),
        json!("n-0S6_WzA2Mj "),
        json!(""),
        json!([NONCE]),
        json!(null),
    ] {
        assert_eq!(
            with_claims(|c| c["nonce"] = nonce.clone()),
            invalid(Check::Nonce),
            "{nonce}"
        );
    }
    assert_eq!(with_claims(|c| remove(c, "nonce")), invalid(Check::Nonce));
}

#[test]
fn oac_10_sub_has_1_to_255_ascii_characters() {
    assert_eq!(with_claims(|c| c["sub"] = json!("a".repeat(255))), Ok(()));
    assert_eq!(with_claims(|c| c["sub"] = json!("a")), Ok(()));
    for sub in [
        json!(""),
        json!("a".repeat(256)),
        json!("Zoë"),
        json!("a\u{0}b"),
        json!("a\nb"),
        json!(12),
        json!(null),
    ] {
        assert_eq!(
            with_claims(|c| c["sub"] = sub.clone()),
            invalid(Check::Subject),
            "{sub}"
        );
    }
    assert_eq!(with_claims(|c| remove(c, "sub")), invalid(Check::Subject));
}

#[test]
fn oac_10_the_debug_form_shows_no_token_and_no_nonce() {
    let token = ml_sign(&ml_header(), &claims());
    let set = keys(vec![ml_jwk("m1")]);
    let verified = verify(&token, &set).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let permitted = ["android-client"];
    let expected = expected().with_permitted_clients(&permitted);
    for text in [
        format!("{verified:?}"),
        format!("{expected:?}"),
        format!("{set:?}"),
        format!("{:?}", IdTokenError::NoKeyFits),
        format!("{:?}", IdTokenError::Invalid(Check::Nonce)),
    ] {
        assert!(!text.contains(NONCE), "{text}");
        for part in &parts {
            assert!(!text.contains(part), "{text}");
        }
    }
    assert!(format!("{expected:?}").contains(ISSUER));
}

#[test]
fn oac_10_ml_dsa_44_and_ml_dsa_87_keys_fit_and_a_wrong_signature_is_refused() {
    // pqauth never signs with ML-DSA-44 or ML-DSA-87 (CRY-2). `pqauth-crypto` verifies these
    // sets with the Wycheproof vectors of a JWS. This test shows that the key fits and that the
    // verifier examines the signature.
    for (name, key_len, signature_len) in [("ML-DSA-44", 1312, 2420), ("ML-DSA-87", 2592, 4627)] {
        let jwk = json!({ "kty": "AKP", "alg": name, "kid": "m1", "pub": base64url::encode(&vec![1; key_len]) });
        let set = keys(vec![jwk]);
        assert_eq!(set.len(), 1);
        let header = json!({ "alg": name, "kid": "m1" });
        let token = format!(
            "{}.{}.{}",
            encode(&header),
            encode(&claims()),
            base64url::encode(&vec![0; signature_len])
        );
        assert_eq!(result(&token, &set), invalid(Check::Signature), "{name}");
        // A key of the wrong length is ignored.
        let short = json!({ "kty": "AKP", "alg": name, "kid": "m1", "pub": base64url::encode(&vec![1; 1952]) });
        assert!(keys(vec![short]).is_empty(), "{name}");
    }
}

/// The fake verifier, with a count of the calls of `check_key`.
#[derive(Default)]
struct CountingVerifier {
    fake: FakeForeignVerifier,
    key_checks: std::sync::atomic::AtomicUsize,
}

impl ForeignVerifier for CountingVerifier {
    fn supports(&self, alg: ForeignAlg) -> bool {
        self.fake.supports(alg)
    }

    fn check_key(
        &self,
        alg: ForeignAlg,
        key: &ForeignKey<'_>,
    ) -> Result<(), pqauth_core::ports::Invalid> {
        self.key_checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.fake.check_key(alg, key)
    }

    fn verify(
        &self,
        alg: ForeignAlg,
        key: &ForeignKey<'_>,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), pqauth_core::ports::Invalid> {
        self.fake.verify(alg, key, msg, sig)
    }
}

#[test]
fn oac_10_the_verifier_examines_only_a_key_that_fits_in_kid_alg_and_type() {
    let mut ps256 = rsa_jwk("r2");
    ps256["alg"] = json!("PS256");
    let set = keys(vec![
        rsa_jwk("r1"),
        ps256,
        rsa_jwk("r3"),
        ec_jwk("r3"),
        ed_jwk("o1"),
    ]);
    let token = fake_sign(
        ForeignAlg::Rs256,
        &rsa_key(),
        &rs256_header("r3"),
        &claims(),
    );
    let verifier = CountingVerifier::default();
    assert!(id_token::verify(&token, &set, Some(&verifier), &expected()).is_ok());
    // Only the RSA key r3 fits. The other keys have a different kid, alg or type.
    assert_eq!(
        verifier
            .key_checks
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

#[test]
fn oac_10_a_key_that_the_fake_verifier_refuses_does_not_fit() {
    // The fake refuses a key whose first byte is FAKE_BAD_KEY_BYTE.
    let mut bad_x = ED_X;
    bad_x[0] = pqauth_testkit::FAKE_BAD_KEY_BYTE;
    let bad = json!({ "kty": "OKP", "crv": "Ed25519", "x": base64url::encode(&bad_x) });
    let mut good = ed_jwk("o1");
    good.as_object_mut().unwrap().remove("kid");
    let header = json!({ "alg": "EdDSA" });
    let token = fake_sign(
        ForeignAlg::EdDsa,
        &ForeignKey::Ed25519(&ED_X),
        &header,
        &claims(),
    );
    assert!(verify_classical(&token, &keys(vec![bad.clone(), good])).is_ok());
    assert_eq!(
        result(&token, &keys(vec![bad])),
        Err(IdTokenError::NoKeyFits)
    );
}

#[test]
fn oac_10_key_ops_is_a_list_of_different_texts_with_verify_and_only_sign_as_other_text() {
    let with_ops = |ops: Value| {
        let mut jwk = rsa_jwk("r1");
        jwk["key_ops"] = ops;
        keys(vec![jwk]).len()
    };
    for used in [json!(["verify"]), json!(["sign", "verify"])] {
        assert_eq!(with_ops(used.clone()), 1, "{used}");
    }
    for ignored in [
        json!(["verify", 42]),
        json!(["verify", "verify"]),
        json!(["verify", "encrypt"]),
        json!(["sign"]),
        json!([]),
        json!("verify"),
        json!(null),
    ] {
        assert_eq!(with_ops(ignored.clone()), 0, "{ignored}");
    }
}
