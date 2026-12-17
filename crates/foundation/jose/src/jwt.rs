//! The JWT verifier for resource servers (TOK-3).

use core::time::Duration;
use std::sync::Arc;

use pqauth_rt::Clock;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::json::parse_object;
use crate::jws::verify_compact;
use crate::{JoseError, KeySet};

/// The default clock skew for `exp`, `nbf` and `iat` (TOK-3).
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(10);

/// The maximum clock skew that the application can set (TOK-3).
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// The claims of a verified JWT.
///
/// `custom` is the full payload, read as `T`. Thus `T` can read the
/// application claims and ignore the registered claims.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Claims<T> {
    /// The `iss` claim.
    pub issuer: String,
    /// The `sub` claim, if the token has one.
    pub subject: Option<String>,
    /// The `aud` claim. A single string gives a list with one item.
    pub audience: Vec<String>,
    /// The `exp` claim, in seconds since the Unix epoch.
    pub expires_at: u64,
    /// The `nbf` claim, if the token has one.
    pub not_before: Option<u64>,
    /// The `iat` claim, if the token has one.
    pub issued_at: Option<u64>,
    /// The `jti` claim, if the token has one.
    pub jwt_id: Option<String>,
    /// The full payload, read as `T`.
    pub custom: T,
}

/// Verifies JWTs with the necessary checks of TOK-3.
///
/// The checks are the size, the algorithm, a known `kid`, the signature, the
/// `typ`, the issuer, the audience, and the times with a limited clock skew.
/// No configuration can disable a check.
pub struct Verifier {
    issuer: String,
    audience: String,
    token_type: String,
    keys: KeySet,
    clock: Arc<dyn Clock>,
    clock_skew: Duration,
}

impl core::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Verifier")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("token_type", &self.token_type)
            .field("keys", &self.keys)
            .field("clock_skew", &self.clock_skew)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// Starts the configuration of a verifier.
    #[must_use]
    pub fn builder() -> VerifierBuilder {
        VerifierBuilder::default()
    }

    /// Replaces the key set (OAP-15).
    pub(crate) fn set_keys(&mut self, keys: KeySet) {
        self.keys = keys;
    }

    /// Verifies a JWT and gives its claims.
    ///
    /// # Errors
    ///
    /// Returns the `JoseError` of the first check that fails.
    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Result<Claims<T>, JoseError> {
        let verified = verify_compact(token, &self.keys)?;
        if verified.header().typ() != Some(self.token_type.as_str()) {
            return Err(JoseError::WrongType);
        }
        let payload = parse_object(verified.payload())?;

        let issuer = string_claim(&payload, "iss")?.ok_or(JoseError::InvalidClaims)?;
        if issuer != self.issuer {
            return Err(JoseError::WrongIssuer);
        }
        let audience = audience_claim(&payload)?;
        if !audience.contains(&self.audience) {
            return Err(JoseError::WrongAudience);
        }

        let now = self.clock.now().as_secs();
        let skew = self.clock_skew.as_secs();
        let expires_at = time_claim(&payload, "exp")?.ok_or(JoseError::InvalidClaims)?;
        if now >= expires_at.saturating_add(skew) {
            return Err(JoseError::Expired);
        }
        let not_before = time_claim(&payload, "nbf")?;
        if not_before.is_some_and(|nbf| nbf > now.saturating_add(skew)) {
            return Err(JoseError::NotYetValid);
        }
        let issued_at = time_claim(&payload, "iat")?;
        if issued_at.is_some_and(|iat| iat > now.saturating_add(skew)) {
            return Err(JoseError::IssuedInFuture);
        }
        let subject = string_claim(&payload, "sub")?;
        let jwt_id = string_claim(&payload, "jti")?;

        let custom =
            serde_json::from_value(Value::Object(payload)).map_err(|_| JoseError::InvalidClaims)?;
        Ok(Claims {
            issuer,
            subject,
            audience,
            expires_at,
            not_before,
            issued_at,
            jwt_id,
            custom,
        })
    }
}

/// Reads an optional string claim.
pub(crate) fn string_claim(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<Option<String>, JoseError> {
    match payload.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(JoseError::InvalidClaims),
    }
}

/// Reads an optional time claim. It must be a non-negative integer.
pub(crate) fn time_claim(
    payload: &Map<String, Value>,
    name: &str,
) -> Result<Option<u64>, JoseError> {
    match payload.get(name) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or(JoseError::InvalidClaims),
    }
}

/// Reads the necessary `aud` claim: a string, or an array of strings.
fn audience_claim(payload: &Map<String, Value>) -> Result<Vec<String>, JoseError> {
    match payload.get("aud") {
        Some(Value::String(text)) => Ok(vec![text.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or(JoseError::InvalidClaims)
            })
            .collect(),
        _ => Err(JoseError::InvalidClaims),
    }
}

/// The configuration of a `Verifier`.
///
/// The issuer, the audience, the token type, the key set and the clock are
/// necessary.
#[derive(Default)]
pub struct VerifierBuilder {
    issuer: Option<String>,
    audience: Option<String>,
    token_type: Option<String>,
    keys: Option<KeySet>,
    clock: Option<Arc<dyn Clock>>,
    clock_skew: Option<Duration>,
}

impl core::fmt::Debug for VerifierBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifierBuilder")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("token_type", &self.token_type)
            .field("keys", &self.keys)
            .field("clock_skew", &self.clock_skew)
            .finish_non_exhaustive()
    }
}

impl VerifierBuilder {
    /// Sets the expected `iss` claim.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Sets the audience that the `aud` claim must contain.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Sets the expected `typ` header, for example `at+jwt` (TOK-3).
    #[must_use]
    pub fn token_type(mut self, token_type: impl Into<String>) -> Self {
        self.token_type = Some(token_type.into());
        self
    }

    /// Sets the key set. The verifier selects a key of this set by `kid`.
    #[must_use]
    pub fn keys(mut self, keys: KeySet) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Sets the clock port.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Sets the clock skew. The default is 10 seconds, and the maximum is 60
    /// seconds (TOK-3).
    #[must_use]
    pub fn clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = Some(clock_skew);
        self
    }

    /// Makes the verifier.
    ///
    /// # Errors
    ///
    /// Returns `JoseError::InvalidConfig` if a necessary item is not set, or
    /// if the clock skew is more than 60 seconds.
    pub fn build(self) -> Result<Verifier, JoseError> {
        let clock_skew = self.clock_skew.unwrap_or(DEFAULT_CLOCK_SKEW);
        if clock_skew > MAX_CLOCK_SKEW {
            return Err(JoseError::InvalidConfig);
        }
        match (
            self.issuer,
            self.audience,
            self.token_type,
            self.keys,
            self.clock,
        ) {
            (Some(issuer), Some(audience), Some(token_type), Some(keys), Some(clock)) => {
                Ok(Verifier {
                    issuer,
                    audience,
                    token_type,
                    keys,
                    clock,
                    clock_skew,
                })
            }
            _ => Err(JoseError::InvalidConfig),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PublicJwk;
    use crate::jws::sign_compact;
    use crate::test_support::{FakeEntropy, FixedClock, signing_key};
    use serde_json::json;

    const NOW: u64 = 1_796_479_391;
    const ISS: &str = "https://app.example.com/auth";
    const AUD: &str = "https://api.example.com";

    fn verifier_at(now: u64) -> Verifier {
        Verifier::builder()
            .issuer(ISS)
            .audience(AUD)
            .token_type("at+jwt")
            .keys(
                KeySet::new(vec![
                    PublicJwk::new("k1", signing_key(1).verifying_key()).unwrap(),
                ])
                .unwrap(),
            )
            .clock(Arc::new(FixedClock(now)))
            .build()
            .unwrap()
    }

    fn claims() -> Value {
        json!({ "iss": ISS, "sub": "user-1", "aud": AUD, "iat": NOW, "exp": NOW + 300, "jti": "j1" })
    }

    fn sign(typ: Option<&str>, payload: &Value) -> String {
        sign_compact(
            &signing_key(1),
            "k1",
            typ,
            payload.to_string().as_bytes(),
            &FakeEntropy::new(3),
        )
        .unwrap()
    }

    fn with(name: &str, value: Value) -> Value {
        let mut claims = claims();
        claims[name] = value;
        claims
    }

    fn without(name: &str) -> Value {
        let mut claims = claims();
        claims.as_object_mut().unwrap().remove(name);
        claims
    }

    fn check(payload: &Value) -> Result<Claims<Value>, JoseError> {
        verifier_at(NOW).verify::<Value>(&sign(Some("at+jwt"), payload))
    }

    #[test]
    fn tok_3_a_valid_token_gives_its_claims() {
        let claims = check(&claims()).unwrap();
        assert_eq!(claims.issuer, ISS);
        assert_eq!(claims.subject.as_deref(), Some("user-1"));
        assert_eq!(claims.audience, vec![AUD.to_owned()]);
        assert_eq!(claims.expires_at, NOW + 300);
        assert_eq!(claims.issued_at, Some(NOW));
        assert_eq!(claims.not_before, None);
        assert_eq!(claims.jwt_id.as_deref(), Some("j1"));
        assert_eq!(claims.custom, self::claims());
    }

    #[test]
    fn tok_3_the_custom_claims_are_read_as_the_type_of_the_caller() {
        let payload = with("scope", json!("read"));
        let claims: Claims<std::collections::BTreeMap<String, Value>> = verifier_at(NOW)
            .verify(&sign(Some("at+jwt"), &payload))
            .unwrap();
        assert_eq!(claims.custom["scope"], "read");
    }

    #[test]
    fn tok_3_the_custom_claims_keep_booleans_negative_integers_and_floats() {
        let values = json!([true, false, -2, 3.5, null]);
        let claims = check(&with("ext", values.clone())).unwrap();
        assert_eq!(claims.custom["ext"], values);
    }

    #[test]
    fn tok_3_the_typ_must_be_the_kind_that_the_caller_expects() {
        let verifier = verifier_at(NOW);
        for typ in [
            None,
            Some("JWT"),
            Some("id_token+jwt"),
            Some("AT+JWT"),
            Some("application/at+jwt"),
        ] {
            assert_eq!(
                verifier.verify::<Value>(&sign(typ, &claims())),
                Err(JoseError::WrongType),
                "{typ:?}"
            );
        }
    }

    #[test]
    fn tok_3_the_issuer_must_be_the_expected_issuer() {
        assert_eq!(
            check(&with("iss", json!("https://other.example"))),
            Err(JoseError::WrongIssuer)
        );
        assert_eq!(
            check(&with("iss", json!([ISS]))),
            Err(JoseError::InvalidClaims)
        );
        assert_eq!(check(&without("iss")), Err(JoseError::InvalidClaims));
    }

    #[test]
    fn tok_3_the_audience_must_contain_the_expected_audience() {
        assert!(check(&with("aud", json!(["https://x.example", AUD]))).is_ok());
        assert_eq!(
            check(&with("aud", json!("https://x.example"))),
            Err(JoseError::WrongAudience)
        );
        assert_eq!(
            check(&with("aud", json!([]))),
            Err(JoseError::WrongAudience)
        );
        assert_eq!(
            check(&with("aud", json!([AUD, 1]))),
            Err(JoseError::InvalidClaims)
        );
        assert_eq!(check(&with("aud", json!(1))), Err(JoseError::InvalidClaims));
        assert_eq!(check(&without("aud")), Err(JoseError::InvalidClaims));
    }

    #[test]
    fn tok_3_the_expiry_is_necessary_and_has_a_skew_of_10_seconds() {
        let token = sign(Some("at+jwt"), &claims());
        let exp = NOW + 300;
        assert!(verifier_at(exp + 9).verify::<Value>(&token).is_ok());
        assert_eq!(
            verifier_at(exp + 10).verify::<Value>(&token),
            Err(JoseError::Expired)
        );
        assert_eq!(check(&without("exp")), Err(JoseError::InvalidClaims));
    }

    #[test]
    fn tok_3_not_before_has_a_skew_of_10_seconds() {
        let token = sign(Some("at+jwt"), &with("nbf", json!(NOW + 10)));
        assert!(verifier_at(NOW).verify::<Value>(&token).is_ok());
        let token = sign(Some("at+jwt"), &with("nbf", json!(NOW + 11)));
        assert_eq!(
            verifier_at(NOW).verify::<Value>(&token),
            Err(JoseError::NotYetValid)
        );
    }

    #[test]
    fn tok_3_issued_at_must_not_be_in_the_future() {
        assert!(check(&with("iat", json!(NOW + 10))).is_ok());
        assert_eq!(
            check(&with("iat", json!(NOW + 11))),
            Err(JoseError::IssuedInFuture)
        );
    }

    #[test]
    fn tok_3_a_time_claim_must_be_a_non_negative_integer() {
        for name in ["exp", "nbf", "iat"] {
            for value in [json!("1"), json!(-1), json!(1.5), json!(null)] {
                assert_eq!(
                    check(&with(name, value.clone())),
                    Err(JoseError::InvalidClaims),
                    "{name} {value}"
                );
            }
        }
    }

    #[test]
    fn tok_3_sub_and_jti_must_be_strings() {
        assert_eq!(check(&with("sub", json!(1))), Err(JoseError::InvalidClaims));
        assert_eq!(check(&with("jti", json!(1))), Err(JoseError::InvalidClaims));
    }

    #[test]
    fn tok_3_a_payload_that_is_not_a_json_object_is_refused() {
        let token = sign_compact(
            &signing_key(1),
            "k1",
            Some("at+jwt"),
            b"[1]",
            &FakeEntropy::new(3),
        )
        .unwrap();
        assert_eq!(
            verifier_at(NOW).verify::<Value>(&token),
            Err(JoseError::MalformedJson)
        );
        let token = sign_compact(
            &signing_key(1),
            "k1",
            Some("at+jwt"),
            br#"{"iss":"a","iss":"b"}"#,
            &FakeEntropy::new(3),
        )
        .unwrap();
        assert_eq!(
            verifier_at(NOW).verify::<Value>(&token),
            Err(JoseError::MalformedJson)
        );
    }

    #[test]
    fn tok_3_the_custom_claims_that_do_not_fit_the_type_are_refused() {
        assert_eq!(
            verifier_at(NOW).verify::<Vec<u8>>(&sign(Some("at+jwt"), &claims())),
            Err(JoseError::InvalidClaims)
        );
    }

    #[test]
    fn tok_3_the_signature_check_comes_from_the_jws_layer() {
        let other = sign_compact(
            &signing_key(2),
            "k1",
            Some("at+jwt"),
            claims().to_string().as_bytes(),
            &FakeEntropy::new(3),
        )
        .unwrap();
        assert_eq!(
            verifier_at(NOW).verify::<Value>(&other),
            Err(JoseError::InvalidSignature)
        );
    }

    #[test]
    fn tok_3_each_necessary_item_of_the_configuration_must_be_set() {
        let keys = KeySet::new(vec![
            PublicJwk::new("k1", signing_key(1).verifying_key()).unwrap(),
        ])
        .unwrap();
        let full = || {
            Verifier::builder()
                .issuer(ISS)
                .audience(AUD)
                .token_type("at+jwt")
                .keys(keys.clone())
                .clock(Arc::new(FixedClock(NOW)))
        };
        assert!(full().build().is_ok());
        let missing = [
            Verifier::builder()
                .audience(AUD)
                .token_type("at+jwt")
                .keys(keys.clone())
                .clock(Arc::new(FixedClock(NOW))),
            Verifier::builder()
                .issuer(ISS)
                .token_type("at+jwt")
                .keys(keys.clone())
                .clock(Arc::new(FixedClock(NOW))),
            Verifier::builder()
                .issuer(ISS)
                .audience(AUD)
                .keys(keys.clone())
                .clock(Arc::new(FixedClock(NOW))),
            Verifier::builder()
                .issuer(ISS)
                .audience(AUD)
                .token_type("at+jwt")
                .clock(Arc::new(FixedClock(NOW))),
            Verifier::builder()
                .issuer(ISS)
                .audience(AUD)
                .token_type("at+jwt")
                .keys(keys.clone()),
        ];
        for builder in missing {
            assert_eq!(builder.build().err(), Some(JoseError::InvalidConfig));
        }
    }

    #[test]
    fn tok_3_the_clock_skew_has_a_maximum_of_60_seconds() {
        let keys = KeySet::new(vec![
            PublicJwk::new("k1", signing_key(1).verifying_key()).unwrap(),
        ])
        .unwrap();
        let with_skew = |skew| {
            Verifier::builder()
                .issuer(ISS)
                .audience(AUD)
                .token_type("at+jwt")
                .keys(keys.clone())
                .clock(Arc::new(FixedClock(NOW + 300 + 60 - 1)))
                .clock_skew(skew)
                .build()
        };
        assert_eq!(
            with_skew(Duration::from_secs(61)).err(),
            Some(JoseError::InvalidConfig)
        );
        let verifier = with_skew(MAX_CLOCK_SKEW).unwrap();
        assert!(
            verifier
                .verify::<Value>(&sign(Some("at+jwt"), &claims()))
                .is_ok()
        );
    }

    #[test]
    fn tok_3_times_near_the_end_of_the_range_do_not_overflow() {
        assert!(check(&with("exp", json!(u64::MAX))).is_ok());
        assert_eq!(
            verifier_at(u64::MAX).verify::<Value>(&sign(Some("at+jwt"), &claims())),
            Err(JoseError::Expired)
        );
    }
}
