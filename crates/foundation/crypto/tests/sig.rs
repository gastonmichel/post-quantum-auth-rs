//! Vector tests of the public `sig` module (QA-1, CRY-2, CRY-4, CRY-8).
//!
//! The tests use only the public API. The entropy is a fake port that gives
//! fixed bytes. The vector tests of the backend are in `src/backend/`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Mutex;

use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_crypto::sig::{self, SigContext, Signature, VerifyingKey};
use pqauth_crypto::{Invalid, Keyring};
use pqauth_rt::{Entropy, EntropyError};
use pqauth_types::Secret;
use serde_json::Value;

/// An entropy port that gives fixed bytes and records each request.
struct FixedEntropy {
    bytes: Vec<u8>,
    requests: Mutex<Vec<usize>>,
}

impl FixedEntropy {
    fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<usize> {
        self.requests.lock().unwrap().clone()
    }
}

impl Entropy for FixedEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        self.requests.lock().unwrap().push(dest.len());
        dest.copy_from_slice(&self.bytes[..dest.len()]);
        Ok(())
    }
}

/// An entropy port that always fails.
struct FailedEntropy;

impl Entropy for FailedEntropy {
    fn fill(&self, _dest: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError)
    }
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    hex(value[field].as_str().unwrap())
}

fn tests(file: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| {
            group["tests"]
                .as_array()
                .unwrap()
                .iter()
                .map(move |test| (group, test))
        })
}

fn id(test: &Value) -> u64 {
    test["tcId"].as_u64().unwrap()
}

fn key_a() -> sig::SigningKey {
    sig::generate(&FixedEntropy::new(&[0x11; 32])).unwrap()
}

#[test]
fn cry_2_ml_dsa_65_acvp_key_gen_through_generate() {
    let file = parse(include_str!("vectors/acvp/ML-DSA-keyGen-FIPS204.json"));
    let mut count = 0;
    for (_, test) in tests(&file) {
        let entropy = FixedEntropy::new(&bytes(test, "seed"));
        let key = sig::generate(&entropy).unwrap();
        assert_eq!(entropy.requests(), vec![32], "tcId {}", id(test));
        assert_eq!(
            key.verifying_key().as_bytes(),
            bytes(test, "pk"),
            "tcId {}",
            id(test)
        );
        count += 1;
    }
    assert_eq!(count, 25);
}

/// CRY-8: a JWS uses pure ML-DSA with an empty context string. With 32 zero
/// bytes of entropy, the hedged signature is equal to the deterministic
/// signature of the vector. Thus the test also shows the context string.
#[test]
fn cry_8_ml_dsa_65_wycheproof_sign_seed_with_the_jws_context() {
    let file = parse(include_str!(
        "vectors/wycheproof/mldsa_65_sign_seed_test.json"
    ));
    let mut count = 0;
    for (group, test) in tests(&file) {
        let empty_ctx = test.get("ctx").is_none_or(|ctx| ctx == "");
        let applicable = group["privateSeed"].as_str().unwrap().len() == 64
            && test.get("msg").is_some()
            && test.get("rnd").is_none()
            && empty_ctx;
        if !applicable {
            continue;
        }
        let key = sig::generate(&FixedEntropy::new(&bytes(group, "privateSeed"))).unwrap();
        let entropy = FixedEntropy::new(&[0; 32]);
        let signature = sig::sign(&key, SigContext::Jws, &bytes(test, "msg"), &entropy).unwrap();
        assert_eq!(entropy.requests(), vec![32], "tcId {}", id(test));
        assert_eq!(
            signature.as_bytes(),
            bytes(test, "sig"),
            "tcId {}",
            id(test)
        );
        count += 1;
    }
    assert_eq!(count, 80);
}

/// CRY-8: the verifier of a JWS uses the empty context string.
#[test]
fn cry_8_ml_dsa_65_wycheproof_verify_with_the_jws_context() {
    let file = parse(include_str!("vectors/wycheproof/mldsa_65_verify_test.json"));
    let mut count = 0;
    for (group, test) in tests(&file) {
        if test.get("ctx").is_some_and(|ctx| ctx != "") {
            continue;
        }
        let valid = test["result"] == "valid";
        let result = VerifyingKey::from_bytes(&bytes(group, "publicKey")).and_then(|key| {
            sig::verify(
                &key,
                SigContext::Jws,
                &bytes(test, "msg"),
                &Signature::from_bytes(&bytes(test, "sig")),
            )
        });
        assert_eq!(result.is_ok(), valid, "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 203);
}

/// PKY-2: a WebAuthn assertion also uses pure ML-DSA with the empty context string
/// (RFC 9964, section 5). Thus the vectors with an empty context verify.
#[test]
fn pky_2_ml_dsa_65_wycheproof_verify_with_the_webauthn_context() {
    let file = parse(include_str!("vectors/wycheproof/mldsa_65_verify_test.json"));
    let mut count = 0;
    for (group, test) in tests(&file) {
        if test.get("ctx").is_some_and(|ctx| ctx != "") {
            continue;
        }
        let valid = test["result"] == "valid";
        let result = VerifyingKey::from_bytes(&bytes(group, "publicKey")).and_then(|key| {
            sig::verify(
                &key,
                SigContext::WebAuthn,
                &bytes(test, "msg"),
                &Signature::from_bytes(&bytes(test, "sig")),
            )
        });
        assert_eq!(result.is_ok(), valid, "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 203);
}

/// CRY-4: each signature is hedged and uses 32 new random bytes.
#[test]
fn cry_4_each_signature_uses_32_new_random_bytes() {
    let key = key_a();
    let msg = b"header.payload";
    let first = FixedEntropy::new(&[1; 32]);
    let second = FixedEntropy::new(&[2; 32]);
    let a = sig::sign(&key, SigContext::Jws, msg, &first).unwrap();
    let b = sig::sign(&key, SigContext::Jws, msg, &second).unwrap();
    assert_eq!(first.requests(), vec![32]);
    assert_eq!(second.requests(), vec![32]);
    assert_ne!(a, b);
    let public = key.verifying_key();
    assert_eq!(sig::verify(&public, SigContext::Jws, msg, &a), Ok(()));
    assert_eq!(sig::verify(&public, SigContext::Jws, msg, &b), Ok(()));
}

#[test]
fn cry_2_verify_refuses_a_changed_message() {
    let key = key_a();
    let signature = sig::sign(
        &key,
        SigContext::Jws,
        b"header.payload",
        &FixedEntropy::new(&[3; 32]),
    )
    .unwrap();
    let result = sig::verify(
        &key.verifying_key(),
        SigContext::Jws,
        b"header.payloaD",
        &signature,
    );
    assert_eq!(result, Err(Invalid));
}

#[test]
fn cry_2_verify_refuses_a_signature_of_a_different_key() {
    let other = sig::generate(&FixedEntropy::new(&[0x22; 32])).unwrap();
    let signature = sig::sign(
        &other,
        SigContext::Jws,
        b"msg",
        &FixedEntropy::new(&[4; 32]),
    )
    .unwrap();
    let result = sig::verify(
        &key_a().verifying_key(),
        SigContext::Jws,
        b"msg",
        &signature,
    );
    assert_eq!(result, Err(Invalid));
}

#[test]
fn cry_2_a_verifying_key_must_have_1952_bytes() {
    let encoded = key_a().verifying_key().as_bytes().to_vec();
    assert_eq!(encoded.len(), 1952);
    assert!(VerifyingKey::from_bytes(&encoded).is_ok());
    assert_eq!(VerifyingKey::from_bytes(&encoded[1..]), Err(Invalid));
    assert_eq!(
        VerifyingKey::from_bytes(&[encoded, vec![0]].concat()),
        Err(Invalid)
    );
}

#[test]
fn cry_2_a_signature_has_3309_bytes() {
    let signature = sig::sign(
        &key_a(),
        SigContext::Jws,
        b"m",
        &FixedEntropy::new(&[5; 32]),
    )
    .unwrap();
    assert_eq!(signature.as_bytes().len(), 3309);
}

/// The entropy source can fail. Then pqauth issues no key and no signature.
#[test]
fn cry_2_generate_returns_the_entropy_error() {
    assert!(matches!(sig::generate(&FailedEntropy), Err(EntropyError)));
}

#[test]
fn cry_2_sign_returns_the_entropy_error() {
    let result = sig::sign(&key_a(), SigContext::Jws, b"msg", &FailedEntropy);
    assert_eq!(result, Err(EntropyError));
}

/// POL-8: the `Debug` form of a signing key does not show the seed.
#[test]
fn pol_8_the_debug_form_of_a_signing_key_is_redacted() {
    let text = format!("{:?}", key_a());
    assert!(text.contains("REDACTED"), "text: {text}");
    assert!(!text.contains("17"), "text: {text}");
}

fn ring(versions: &[u32]) -> Keyring {
    let roots = versions.iter().map(|version| {
        let byte = u8::try_from(*version).unwrap();
        (*version, Secret::new(vec![byte; 32]))
    });
    Keyring::new(roots).unwrap()
}

/// CRY-4: the database holds only the sealed seed. The key signs again after it is opened.
#[test]
fn cry_4_a_sealed_signing_key_opens_as_the_same_key() {
    let key = key_a();
    let sealed = key
        .seal(&ring(&[1]), b"kid-1", &FixedEntropy::new(&[7; 32]))
        .unwrap();
    assert_eq!(sealed.key_version(), Some(1));
    assert!(!sealed.as_bytes().windows(32).any(|part| part == [0x11; 32]));
    // CRY-3: the key opens after a rotation of the root key.
    let opened = sig::SigningKey::open(&ring(&[1, 2]), b"kid-1", &sealed).unwrap();
    assert_eq!(opened.verifying_key(), key.verifying_key());
}

/// CRY-6: the blob of one row does not open for a different row or a different purpose.
#[test]
fn cry_4_a_sealed_signing_key_opens_only_for_its_row_and_its_purpose() {
    let entropy = FixedEntropy::new(&[7; 32]);
    let ring = ring(&[1]);
    let sealed = key_a().seal(&ring, b"kid-1", &entropy).unwrap();
    assert!(sig::SigningKey::open(&ring, b"kid-2", &sealed).is_err());
    let other = seal::seal(
        &ring,
        SealPurpose::TotpSeed,
        b"kid-1",
        &[0x11; 32],
        &entropy,
    )
    .unwrap();
    assert!(sig::SigningKey::open(&ring, b"kid-1", &other).is_err());
    let short = seal::seal(
        &ring,
        SealPurpose::SigningKey,
        b"kid-1",
        &[0x11; 31],
        &entropy,
    );
    assert!(sig::SigningKey::open(&ring, b"kid-1", &short.unwrap()).is_err());
}

/// CRY-13: the external mu is SHAKE256(SHAKE256(pk, 64) || 0 || |ctx| || ctx || msg, 64).
/// The vectors of Wycheproof give the mu of their messages.
#[test]
fn cry_13_the_external_mu_is_the_mu_of_the_vectors() {
    let file = parse(include_str!(
        "vectors/wycheproof/mldsa_65_sign_seed_test.json"
    ));
    let mut count = 0;
    for (group, test) in tests(&file) {
        let empty_ctx = test.get("ctx").is_none_or(|ctx| ctx == "");
        let seed = group["privateSeed"].as_str().unwrap();
        if seed.len() != 64 || test.get("msg").is_none() || test.get("mu").is_none() || !empty_ctx {
            continue;
        }
        let key = sig::generate(&FixedEntropy::new(&hex(seed))).unwrap();
        let mu = key
            .verifying_key()
            .external_mu(SigContext::Jws, &bytes(test, "msg"))
            .unwrap();
        assert_eq!(mu.to_vec(), bytes(test, "mu"), "tcId {}", id(test));
        count += 1;
    }
    assert_eq!(count, 81);
}
