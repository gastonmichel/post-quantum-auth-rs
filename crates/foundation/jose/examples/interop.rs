//! The Rust side of the interoperation tests (QA-1). `tests/interop/run.sh`
//! runs it.
//!
//! - `interop sign <dir>` writes `rust.jwks.json` and `rust.jwt` in `<dir>`.
//! - `interop verify <jwks file> <jwt file>` verifies the token with the
//!   verifier of this crate. It also makes sure that the verifier refuses a
//!   copy of the token with a changed signature.
//!
//! The program uses a fixed seed, a fixed entropy sequence and a fixed time.
//! It uses no real clock, no real entropy and no network.

use std::error::Error;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use pqauth_crypto::sig;
use pqauth_jose::jws::sign_compact;
use pqauth_jose::{Claims, JoseError, KeySet, PublicJwk, Verifier};
use pqauth_rt::{Clock, Entropy, EntropyError};
use serde_json::{Value, json};

/// The time of the tests, in seconds since the Unix epoch.
const NOW: u64 = 1_796_479_391;
/// The issuer of each token of the tests.
const ISSUER: &str = "https://issuer.interop.example";
/// The audience of each token of the tests.
const AUDIENCE: &str = "https://api.interop.example";
/// The type of each token of the tests (TOK-1).
const TOKEN_TYPE: &str = "at+jwt";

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

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, dir] if command == "sign" => sign(Path::new(dir)),
        [command, jwks, jwt] if command == "verify" => verify(Path::new(jwks), Path::new(jwt)),
        _ => Err("usage: interop sign <dir> | interop verify <jwks file> <jwt file>".into()),
    }
}

fn sign(dir: &Path) -> Result<(), Box<dyn Error>> {
    let key = sig::generate(&FixedEntropy(AtomicU8::new(0x40)))?;
    let kid = "pqauth-interop-1";
    let keys = KeySet::new(vec![PublicJwk::new(kid, key.verifying_key())?])?;
    let claims = json!({
        "iss": ISSUER,
        "sub": "user-from-rust",
        "aud": AUDIENCE,
        "iat": NOW,
        "exp": NOW + 300,
        "jti": "rust-1",
    });
    let token = sign_compact(
        &key,
        kid,
        Some(TOKEN_TYPE),
        claims.to_string().as_bytes(),
        &FixedEntropy(AtomicU8::new(0x80)),
    )?;
    std::fs::write(dir.join("rust.jwks.json"), keys.to_json())?;
    std::fs::write(dir.join("rust.jwt"), token)?;
    Ok(())
}

fn verify(jwks: &Path, jwt: &Path) -> Result<(), Box<dyn Error>> {
    let keys = KeySet::from_json(&std::fs::read_to_string(jwks)?)?;
    let token = std::fs::read_to_string(jwt)?;
    let verifier = Verifier::builder()
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .token_type(TOKEN_TYPE)
        .keys(keys)
        .clock(Arc::new(FixedClock))
        .build()?;

    let claims: Claims<Value> = verifier.verify(token.trim_end())?;
    if claims.expires_at != NOW + 300 || claims.subject.is_none() {
        return Err("the claims of the token are not the expected claims".into());
    }

    let changed = change_signature(token.trim_end());
    if verifier.verify::<Value>(&changed) != Err(JoseError::InvalidSignature) {
        return Err("the verifier did not refuse a changed signature".into());
    }
    Ok(())
}

/// Changes the first character of the signature part to a different character.
fn change_signature(token: &str) -> String {
    let (signed, signature) = token.rsplit_once('.').unwrap_or((token, ""));
    let mut chars = signature.chars();
    let first = match chars.next() {
        Some('A') => 'B',
        _ => 'A',
    };
    format!("{signed}.{first}{}", chars.as_str())
}
