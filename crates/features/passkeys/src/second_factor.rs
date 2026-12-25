//! The passkey as a second factor and for a step-up (PKY-12).
//!
//! - `POST /v1/challenges/{id}/passkey-options` gives the options for a pending sign-in.
//! - `POST /v1/reauthenticate/passkey/options` gives the options for a step-up of the session.
//!
//! The answer goes to the routes of the kernel. The kernel calls the verifier of the method
//! `passkey`. The two-factor feature holds the choice of the user (ARC-5). Thus this module
//! knows nothing about the choice.
//!
//! The WebAuthn challenge starts with the identifier of its owner: the pending sign-in or the
//! session. Thus the answer for one owner does not operate for a different owner.

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{FactorKind, FactorProof, FactorVerifier};
use pqauth_core::feature::RawInput;
use pqauth_core::limits::count_challenge_answer;
use pqauth_core::operation::Reply;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Requirement;
use pqauth_core::session::Strength;
use pqauth_core::step_up::step_up_methods;
use pqauth_core::{AuthError, Cx, ErrorCategory, ErrorCode};
use pqauth_crypto::ct_eq;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{ChallengeId, Timestamp, UserId};
use serde::Deserialize;

use crate::client_data;
use crate::feature::PasskeysFeature;
use crate::registration::{CHALLENGE_LIFETIME, decode, digest};
use crate::sign_in::Refusal;
use crate::store::ML_DSA_ALGORITHMS;
use crate::support::{after, internal, new_id, not_found, now};
use crate::types::{AssertionCredential, CredentialDescriptor, RequestOptions};

/// The type of a WebAuthn credential.
const PUBLIC_KEY: &str = "public-key";

/// The count of the random bytes of a challenge, after the identifier of the owner.
const RANDOM_LEN: usize = 32;

/// The maximum count of answers to the challenge of a step-up (TFA-7). The kernel counts the
/// answers to a pending sign-in on the pending sign-in.
const STEP_UP_ATTEMPTS: u32 = 5;

/// A placeholder token for a missing binding. Thus each request does the same work (QA-7).
const PLACEHOLDER: &str = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn wrong() -> AuthError {
    AuthError::new(ErrorCode::InvalidCredentials)
}

/// Compares the digest of `presented` with `stored` through `ct_eq` (API-7, QA-7).
fn binding_matches(presented: Option<&str>, stored: &pqauth_core::store::TokenDigest) -> bool {
    let parsed = presented.and_then(|text| SecretToken::parse(TokenKind::OneTime, text).ok());
    let present = parsed.is_some();
    let token = parsed.or_else(|| SecretToken::parse(TokenKind::OneTime, PLACEHOLDER).ok());
    let presented = token.map_or([0; 32], |token| *token::digest(&token).as_bytes());
    ct_eq(&presented, stored.as_bytes()) && present
}

/// Gives the time from `now` to `end`, or zero.
fn until(now: Timestamp, end: Timestamp) -> Duration {
    let micros = end.unix_micros().saturating_sub(now.unix_micros());
    Duration::from_micros(u64::try_from(micros).unwrap_or(0))
}

/// The answer to a challenge or to a step-up: the kernel gives the complete body.
#[derive(Deserialize)]
struct Answer {
    credential: AssertionCredential,
}

impl PasskeysFeature {
    /// `POST /v1/challenges/{id}/passkey-options` (PKY-12).
    ///
    /// The caller must have the binding secret of the challenge (API-7). A new request ends the
    /// earlier challenge of the user. The challenge does not live longer than the pending
    /// sign-in.
    pub(crate) async fn factor_options(
        &self,
        cx: &Cx<'_>,
        id: &str,
    ) -> Result<Reply<RequestOptions>, AuthError> {
        let auth = cx.auth();
        let id: ChallengeId = id.parse().map_err(|_| not_found())?;
        let found = auth.store().find_pending_sign_in(id).await?;
        let binding = cx.caller().challenge_binding.as_ref();
        let presented = binding.map(|text| text.expose_secret().as_str());
        // API-7: the binding comes before each other check. Thus only its holder learns the
        // state of the challenge.
        let bound = found
            .as_ref()
            .is_some_and(|(_, pending)| binding_matches(presented, &pending.binding_digest));
        let (challenge, pending) = found.filter(|_| bound).ok_or_else(not_found)?;
        let at = now(auth)?;
        if challenge.consumed_at.is_some() {
            return Err(AuthError::new(ErrorCode::ChallengeConsumed));
        }
        if challenge.expires_at <= at {
            return Err(AuthError::new(ErrorCode::ChallengeExpired));
        }
        let not_accepted = || AuthError::new(ErrorCode::ValidationFailed);
        if challenge.purpose != ChallengePurpose::SignInPending
            || !pending.factors.contains(&FactorKind::Passkey)
        {
            return Err(not_accepted());
        }
        let user = challenge.user_id.ok_or_else(not_found)?;
        let expires_at = after(at, CHALLENGE_LIFETIME)?.min(challenge.expires_at);
        let purpose = ChallengePurpose::PasskeySecondFactor;
        let options = self
            .new_factor_challenge(cx, (purpose, &id.to_string()), user, (at, expires_at), 1)
            .await?;
        options.map(Reply::new).ok_or_else(not_accepted)
    }

    /// `POST /v1/reauthenticate/passkey/options` (PKY-12, SES-5).
    ///
    /// The challenge belongs to the session of the request. A new request ends the earlier
    /// challenge of the user.
    pub(crate) async fn step_up_options(
        &self,
        cx: &Cx<'_>,
    ) -> Result<Reply<RequestOptions>, AuthError> {
        let unauthenticated = || AuthError::new(ErrorCode::Unauthenticated);
        let resolved = cx.session().ok_or_else(unauthenticated)?;
        let (user, session) = (resolved.user.id, resolved.session.id);
        let at = now(cx.auth())?;
        let expires_at = after(at, CHALLENGE_LIFETIME)?;
        let purpose = ChallengePurpose::PasskeyStepUp;
        let owner = (purpose, session.to_string());
        let times = (at, expires_at);
        let attempts = STEP_UP_ATTEMPTS;
        let options = self
            .new_factor_challenge(cx, (owner.0, &owner.1), user, times, attempts)
            .await?;
        if let Some(options) = options {
            return Ok(Reply::new(options));
        }
        let methods = step_up_methods(cx, user, Requirement::FreshSession).await?;
        let error = AuthError::new(ErrorCode::ReauthenticationRequired);
        Err(error.with_methods(methods))
    }

    /// Writes a new challenge of `purpose` for `owner` and `user`, and gives its options. Gives
    /// `None`, and writes nothing, for a user with no passkey that the server can verify.
    async fn new_factor_challenge(
        &self,
        cx: &Cx<'_>,
        (purpose, owner): (ChallengePurpose, &str),
        user: UserId,
        (at, expires_at): (Timestamp, Timestamp),
        max_attempts: u32,
    ) -> Result<Option<RequestOptions>, AuthError> {
        let auth = cx.auth();
        let passkeys = self.store.list_passkeys(user).await?;
        let allowed: Vec<CredentialDescriptor> = passkeys
            .into_iter()
            .filter(|passkey| self.verifiable(passkey))
            .map(|passkey| CredentialDescriptor {
                kind: PUBLIC_KEY.to_owned(),
                id: base64url::encode(&passkey.credential_id),
                transports: passkey.transports.into_iter().collect(),
            })
            .collect();
        if allowed.is_empty() {
            return Ok(None);
        }
        let mut random = [0; RANDOM_LEN];
        auth.entropy().fill(&mut random).map_err(|_| internal())?;
        let bytes = [owner.as_bytes(), &random].concat();
        let challenge = Challenge {
            id: new_id(auth, at, ChallengeId::new)?,
            purpose,
            user_id: Some(user),
            secret_digest: Some(digest(&bytes)),
            attempts: 0,
            max_attempts,
            created_at: at,
            expires_at,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        auth.store().replace_challenge(&challenge).await?;
        let timeout = until(at, expires_at).as_millis();
        Ok(Some(RequestOptions {
            challenge: base64url::encode(&bytes),
            rp_id: self.party.id.clone(),
            timeout: u64::try_from(timeout).map_err(|_| internal())?,
            user_verification: self.config.user_verification.as_str().to_owned(),
            allow_credentials: allowed,
        }))
    }

    /// Verifies the answer `body` of `user` for the pending sign-in `pending`, or for a step-up
    /// of the session of the request if `pending` is `None` (PKY-12).
    ///
    /// The checks are the checks of a passkey sign-in (PKY-10). The server claims the challenge
    /// after the verification of the signature, and then records the use of the passkey.
    async fn verify_factor(
        &self,
        cx: &Cx<'_>,
        user: UserId,
        pending: Option<ChallengeId>,
        body: &[u8],
    ) -> Result<FactorProof, AuthError> {
        let auth = cx.auth();
        let Answer { credential } = serde_json::from_slice(body).map_err(|_| wrong())?;
        let (purpose, owner) = if let Some(id) = pending {
            (ChallengePurpose::PasskeySecondFactor, id.to_string())
        } else {
            let resolved = cx.session().filter(|resolved| resolved.user.id == user);
            let session = resolved.ok_or_else(wrong)?.session.id;
            (ChallengePurpose::PasskeyStepUp, session.to_string())
        };
        let client_data =
            decode(&credential.response.client_data, "client data").map_err(|_| wrong())?;
        let bytes = client_data::challenge(&client_data).map_err(|_| wrong())?;
        // The challenge of a different owner, also of the same user, is a wrong answer.
        if !bytes.starts_with(owner.as_bytes()) {
            return Err(wrong());
        }
        let found = self.store.find_factor_challenge(&digest(&bytes)).await?;
        let at = now(auth)?;
        let found = found
            .filter(|c| c.purpose == purpose && c.user_id == Some(user))
            .filter(|c| c.consumed_at.is_none() && c.denied_after_sign_in.is_none())
            .filter(|c| c.expires_at > at)
            .ok_or_else(wrong)?;
        let step_up = pending.is_none();
        if step_up {
            // TFA-7: the count comes before the examination. The kernel does not count a passkey
            // on the user (PKY-12). Only the error of the limit is a wrong answer. An error of
            // the server stays an error of the server.
            let window = until(at, found.expires_at);
            count_challenge_answer(cx, found.id, found.max_attempts, window)
                .await
                .map_err(|error| {
                    if error.code() == ErrorCode::ChallengeConsumed {
                        wrong()
                    } else {
                        error
                    }
                })?;
        }
        let checked = self
            .check_assertion(cx, &credential, &client_data, &found, Some(user))
            .await;
        let checked = match checked {
            Ok(checked) => checked,
            Err(Refusal::Error(error)) if error.category() == ErrorCategory::Internal => {
                return Err(error);
            }
            Err(_) => {
                if step_up {
                    auth.store().count_failure(found.id, at).await?;
                }
                return Err(wrong());
            }
        };
        // The store reads take time. Thus the claim reads the clock again (ARC-6).
        let claimed_at = now(auth)?;
        if !auth.store().claim_challenge(found.id, claimed_at).await? {
            return Err(wrong());
        }
        self.record_checked_use(cx, &checked, claimed_at).await?;
        // PKY-14: the server ignores the user verification of a classical passkey.
        if !ML_DSA_ALGORITHMS.contains(&checked.passkey.algorithm) {
            return Ok(FactorProof::new(Strength::Classical, false));
        }
        Ok(FactorProof::new(
            Strength::PostQuantum,
            checked.flags.user_verified(),
        ))
    }
}

/// The verifier of the method `passkey`, for a pending sign-in and for a step-up (PKY-12).
pub(crate) struct PasskeyVerifier(pub(crate) PasskeysFeature);

impl FactorVerifier for PasskeyVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::Passkey
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.0
                .verify_factor(cx, user, challenge, answer.body)
                .await
                .map(|_| ())
        })
    }

    fn verify_answer<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<FactorProof, AuthError>> {
        Box::pin(self.0.verify_factor(cx, user, challenge, answer.body))
    }

    /// A user with an ML-DSA passkey, or with a classical passkey that the server can verify,
    /// can answer (PKY-10, PKY-12, PKY-14).
    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let passkeys = self.0.store.list_passkeys(user).await?;
            let usable = passkeys.iter().any(|passkey| self.0.verifiable(passkey));
            Ok(usable)
        })
    }

    /// A user with a stored passkey has the factor, also if the server cannot verify the
    /// passkey at this time (PKY-14). Thus a change of the configuration does not remove a
    /// second factor.
    fn enrolled<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move { Ok(!self.0.store.list_passkeys(user).await?.is_empty()) })
    }
}
