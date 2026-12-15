//! The `Signer` port and the built-in signer (CRY-4, CRY-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_core::signer::{SealedSigner, SignInput, Signer, SignerError, SignerKey};
use pqauth_crypto::sig::{self, SigContext};
use pqauth_testkit::{FakeEntropy, fixtures, now_or_never};

#[test]
fn cry_4_the_built_in_signer_signs_with_the_sealed_seed_behind_the_port() {
    let (ring, entropy) = (fixtures::keyring(), FakeEntropy::with_seed(1));
    let key = sig::generate(&entropy).unwrap();
    let public = key.verifying_key();
    let seed = key.seal(&ring, b"kid-1", &entropy).unwrap();
    let signer = SealedSigner::new(&ring, &entropy);
    let signer: &dyn Signer = &signer;
    let key = SignerKey::Sealed {
        kid: "kid-1",
        seed: &seed,
    };
    let given = now_or_never(signer.public_key(key)).unwrap().unwrap();
    assert_eq!(given, public);

    let input = SignInput::new(&public, SigContext::Jws, b"header.payload");
    let signature = now_or_never(signer.sign(key, input)).unwrap().unwrap();
    let result = sig::verify(&public, SigContext::Jws, b"header.payload", &signature);
    assert_eq!(result, Ok(()));
}

#[test]
fn cry_4_the_built_in_signer_refuses_the_seed_of_a_different_row_and_an_external_key() {
    let (ring, entropy) = (fixtures::keyring(), FakeEntropy::with_seed(1));
    let key = sig::generate(&entropy).unwrap();
    let seed = key.seal(&ring, b"kid-1", &entropy).unwrap();
    let signer = SealedSigner::new(&ring, &entropy);
    let other = SignerKey::Sealed {
        kid: "kid-2",
        seed: &seed,
    };
    for key in [other, SignerKey::External("projects/p/keys/k")] {
        let result = now_or_never(signer.public_key(key)).unwrap();
        assert_eq!(result, Err(SignerError::Refused));
    }
}

#[test]
fn cry_13_the_input_gives_the_raw_message_and_its_external_mu() {
    let entropy = FakeEntropy::with_seed(1);
    let public = sig::generate(&entropy).unwrap().verifying_key();
    let message = vec![7; 5000];
    let input = SignInput::new(&public, SigContext::Jws, &message);
    assert_eq!(input.message(), message);
    let mu = public.external_mu(SigContext::Jws, &message).unwrap();
    assert_eq!(input.external_mu(), Ok(mu));
}

#[test]
fn pol_8_the_debug_form_of_a_sign_input_does_not_show_the_message() {
    let entropy = FakeEntropy::with_seed(1);
    let public = sig::generate(&entropy).unwrap().verifying_key();
    let input = SignInput::new(&public, SigContext::Jws, b"header.payload");
    let text = format!("{input:?}");
    assert!(text.contains("message_len: 14"), "{text}");
    assert!(!text.contains("payload") && !text.contains("112"), "{text}");
}
