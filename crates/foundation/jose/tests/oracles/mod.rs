//! The checks that the fuzz targets in `fuzz/` and the corpus test do on each input (QA-2).
//!
//! Each function accepts any bytes. It panics only when a parser does not obey its contract.
//! The fuzz targets include this file with a `#[path]` attribute. Thus the two uses have the same checks.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, LazyLock};

use pqauth_crypto::sig;
use pqauth_jose::jws::{MAX_TOKEN_LEN, verify_compact};
use pqauth_jose::{Alg, JoseError, KeySet, PublicJwk, Verifier};
use pqauth_rt::{Clock, Entropy, EntropyError};
use serde_json::Value;

/// The time of the verifier of the fuzz target, in seconds since the Unix epoch.
pub const NOW: u64 = 1_796_479_391;
/// The issuer that the verifier of the fuzz target expects.
pub const ISSUER: &str = "https://issuer.interop.example";
/// The audience that the verifier of the fuzz target expects.
pub const AUDIENCE: &str = "https://api.interop.example";

/// The RFC 9964 examples. The ML-DSA-65 key of the examples is in the key set.
const VECTORS: &str = include_str!("../vectors/rfc9964_appendix_a1.json");

/// An entropy source that gives a fixed sequence of bytes.
struct FixedEntropy(AtomicU8);

impl Entropy for FixedEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        for byte in dest {
            *byte = self.0.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// A clock that always gives `NOW`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> core::time::Duration {
        core::time::Duration::from_secs(NOW)
    }
}

/// The key set of the fuzz targets: the ML-DSA-65 key of RFC 9964, and the key of the
/// Rust side of the interoperation tests (`examples/interop.rs`, seed 0x40, 0x41, …).
static KEYS: LazyLock<KeySet> = LazyLock::new(|| {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let mut rfc_jwk = vectors["ML-DSA-65"]["jwk"].clone();
    rfc_jwk.as_object_mut().unwrap().remove("priv");
    let rfc_key = PublicJwk::from_json(&rfc_jwk.to_string()).unwrap();
    let interop_key = sig::generate(&FixedEntropy(AtomicU8::new(0x40)))
        .unwrap()
        .verifying_key();
    KeySet::new(vec![
        rfc_key,
        PublicJwk::new("pqauth-interop-1", interop_key).unwrap(),
    ])
    .unwrap()
});

/// The verifier of the fuzz target.
#[cfg(not(target_arch = "wasm32"))]
static VERIFIER: LazyLock<Verifier> = LazyLock::new(new_verifier);

fn new_verifier() -> Verifier {
    Verifier::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .token_type("at+jwt")
        .keys(KEYS.clone())
        .clock(Arc::new(FixedClock))
        .build()
        .unwrap()
}

// On wasm32, a `Verifier` is not `Sync`, because the clock port is not `Sync` there (ARC-3).
// Thus a static `LazyLock` cannot hold it. This value gives one verifier for each thread,
// with the same name. The tests on wasm32-wasip1 (QA-1) use it.
#[cfg(target_arch = "wasm32")]
static VERIFIER: LocalVerifier = LocalVerifier;

#[cfg(target_arch = "wasm32")]
struct LocalVerifier;

#[cfg(target_arch = "wasm32")]
impl core::ops::Deref for LocalVerifier {
    type Target = Verifier;

    fn deref(&self) -> &Verifier {
        thread_local! {
            static LOCAL: &'static Verifier = Box::leak(Box::new(new_verifier()));
        }
        LOCAL.with(|verifier| *verifier)
    }
}

/// A verified compact JWS has three parts, the algorithm `ML-DSA-65`, and a `kid` of the key set.
/// A token longer than 16 KiB gives `TooLarge`.
pub fn compact_jws(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let result = verify_compact(text, &KEYS);
    if text.len() > MAX_TOKEN_LEN {
        assert_eq!(result, Err(JoseError::TooLarge));
        return;
    }
    if let Ok(verified) = result {
        assert_eq!(text.split('.').count(), 3);
        assert_eq!(verified.header().alg(), Alg::MlDsa65);
        assert!(KEYS.get(verified.header().kid()).is_some());
    }
}

/// A verified JWT has the expected issuer and audience, and it is not expired.
pub fn jwt(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(claims) = VERIFIER.verify::<Value>(text) {
        assert_eq!(claims.issuer, ISSUER);
        assert!(claims.audience.iter().any(|item| item == AUDIENCE));
        assert!(claims.expires_at.saturating_add(10) > NOW);
        assert!(claims.custom.is_object());
    }
}

/// A key set or a key that parses gives the same value after it is encoded and parsed again.
pub fn jwk_set(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(set) = KeySet::from_json(text) {
        assert_eq!(KeySet::from_json(&set.to_json()), Ok(set.clone()));
        for key in set.keys() {
            assert_ne!(key.kid(), "");
            assert_eq!(set.get(key.kid()), Some(key));
        }
    }
    if let Ok(key) = PublicJwk::from_json(text) {
        assert_eq!(PublicJwk::from_json(&key.to_json()), Ok(key));
    }
}

/// Tells if the JWS layer accepts the input.
pub fn jws_is_accepted(data: &[u8]) -> bool {
    core::str::from_utf8(data).is_ok_and(|text| verify_compact(text, &KEYS).is_ok())
}

/// Tells if the verifier of the fuzz target accepts the input.
pub fn jwt_is_accepted(data: &[u8]) -> bool {
    core::str::from_utf8(data).is_ok_and(|text| VERIFIER.verify::<Value>(text).is_ok())
}
