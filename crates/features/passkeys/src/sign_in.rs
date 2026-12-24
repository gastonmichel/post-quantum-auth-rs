//! The sign-in with an ML-DSA passkey (PKY-10).
//!
//! A browser gets the challenge also in the cookie `__Host-pqauth.passkey`. The verify route
//! compares the cookie with the challenge of the response. The flow does not use the cookie of a
//! pending sign-in. Thus a request for the options does not end a pending sign-in of a different
//! tab.

use core::time::Duration;

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::Authenticated;
use pqauth_core::events::{Event, EventKind, Outcome, record};
use pqauth_core::operation::{ClientState, Reply};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{
    PASSKEY_COOKIE, SignInOutput, complete_sign_in, sign_in_reply, undo_sign_in,
};
use pqauth_core::store::StoreError;
use pqauth_core::{AuthError, Cx, ErrorCode, Transport};
use pqauth_crypto::ct_eq;
use pqauth_crypto::sig::{self, PasskeyAlgorithm};
use pqauth_types::{ChallengeId, Timestamp, UserId};

use crate::authenticator_data::AuthenticatorData;
use crate::client_data::{self, Expected};
use crate::config::UserVerification;
use crate::feature::PasskeysFeature;
use crate::registration::{CHALLENGE_LIFETIME, decode, digest, user_handle};
use crate::store::{ML_DSA_ALGORITHMS, PasskeyUse, StoredPasskey, sign_count_accepted};
use crate::support::{
    after, internal, invalid_token, new_id, now, record_event, refused, refused_by,
};
use crate::types::{AssertionCredential, PasskeySignInInput, RequestOptions};
use crate::{Ceremony, assertion, authenticator_data, cose_key};

/// The type of a WebAuthn credential.
const PUBLIC_KEY: &str = "public-key";

/// The length of an ML-DSA-65 public key. The server verifies a signature with a key of zeros
/// of this length when it has no key, thus each failure does the same work (QA-7).
const NO_KEY_LEN: usize = 1952;

impl PasskeysFeature {
    /// `POST /v1/sign-in/passkey/options` (PKY-10).
    pub(crate) async fn sign_in_options(
        &self,
        cx: &Cx<'_>,
    ) -> Result<Reply<RequestOptions>, AuthError> {
        let auth = cx.auth();
        let now = now(auth)?;
        let mut bytes = [0; 32];
        auth.entropy().fill(&mut bytes).map_err(|_| internal())?;
        let challenge = Challenge {
            id: new_id(auth, now, ChallengeId::new)?,
            purpose: ChallengePurpose::PasskeySignIn,
            user_id: None,
            secret_digest: Some(digest(&bytes)),
            attempts: 0,
            max_attempts: 1,
            created_at: now,
            expires_at: after(now, CHALLENGE_LIFETIME)?,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        auth.store().create_challenge(&challenge).await?;
        let text = base64url::encode(&bytes);
        let mut reply = Reply::new(RequestOptions {
            challenge: text.clone(),
            rp_id: self.party.id.clone(),
            timeout: u64::try_from(CHALLENGE_LIFETIME.as_millis()).map_err(|_| internal())?,
            user_verification: self.config.user_verification.as_str().to_owned(),
            allow_credentials: Vec::new(),
        });
        if cx.caller().transport == Transport::Cookie {
            reply.effects.client_state.push(ClientState {
                name: PASSKEY_COOKIE,
                value: Some(text),
                max_age: CHALLENGE_LIFETIME,
            });
        }
        Ok(reply)
    }

    /// `POST /v1/sign-in/passkey/verify` (PKY-10).
    ///
    /// The server does all the checks and verifies the signature. Then it claims the
    /// challenge, and then it records the use of the passkey. After the write of the session,
    /// it reads the passkey again.
    pub(crate) async fn sign_in_verify(
        &self,
        cx: &Cx<'_>,
        input: PasskeySignInInput,
    ) -> Result<Reply<SignInOutput>, AuthError> {
        let auth = cx.auth();
        let now = now(auth)?;
        let browser = cx.caller().transport == Transport::Cookie;
        let credential = input.credential;
        let response = &credential.response;
        let client_data = decode(&response.client_data, "client data")?;
        let found = self.open_challenge(cx, &client_data, now).await?;
        let checked = self
            .check_assertion(cx, &credential, &client_data, &found, None)
            .await;
        let checked = match checked {
            Ok(checked) => checked,
            Err(Refusal::Error(error)) => return Err(error),
            Err(Refusal::Failed(subject)) => return Err(failed(cx, subject).await),
            Err(Refusal::Classical { subject, correct }) => {
                // PKY-14: a correct signature of a classical passkey uses the challenge.
                let claimed_at = crate::support::now(auth)?;
                if !auth.store().claim_challenge(found.id, claimed_at).await? {
                    return Err(invalid_token());
                }
                let error = failed(cx, subject).await;
                if correct {
                    return Err(AuthError::new(ErrorCode::SecondFactorOnly));
                }
                return Err(error);
            }
        };

        // The store reads take time. Thus the claim reads the clock again (ARC-6).
        let claimed_at = crate::support::now(auth)?;
        if !auth.store().claim_challenge(found.id, claimed_at).await? {
            return Err(invalid_token());
        }
        self.record_checked_use(cx, &checked, claimed_at).await?;
        let Checked {
            passkey,
            flags,
            raw_id,
            ..
        } = checked;

        let attempt = Authenticated::new(passkey.user_id)
            .method(AuthMethod::Passkey, Strength::PostQuantum)
            .persistent(input.remember_me)
            .user_verified(flags.user_verified());
        let outcome = complete_sign_in(cx, attempt).await?;
        // A deletion of the passkey, a deny or a deletion of the user can come during the
        // sign-in. The read comes after the write of the session. Thus no session stays.
        let again = self.store.find_passkey(&raw_id).await?;
        if again.is_none_or(|row| row.id != passkey.id) {
            return Err(
                match undo_sign_in(cx, passkey.user_id, &outcome, claimed_at).await {
                    Err(error) if error.code() != ErrorCode::ChallengeConsumed => error,
                    _ => AuthError::new(ErrorCode::InvalidCredentials),
                },
            );
        }
        let mut reply = sign_in_reply(cx, outcome)?;
        if browser {
            reply.effects.client_state.push(ClientState {
                name: PASSKEY_COOKIE,
                value: None,
                max_age: Duration::ZERO,
            });
        }
        Ok(reply)
    }

    /// Does the checks of the assertion `credential` for the open challenge `found`, and
    /// verifies the signature (PKY-10, PKY-12). The sign-in and the second factor use these
    /// checks.
    ///
    /// `owner` is the user of a second factor or of a step-up, and `None` for a sign-in. For an
    /// owner, the passkey must belong to the owner, a missing user handle is permitted, and the
    /// first factor is a different proof. Thus user verification is not necessary.
    pub(crate) async fn check_assertion(
        &self,
        cx: &Cx<'_>,
        credential: &AssertionCredential,
        client_data: &[u8],
        found: &Challenge,
        owner: Option<UserId>,
    ) -> Result<Checked, Refusal> {
        let response = &credential.response;
        let stored = found.secret_digest.as_ref().ok_or_else(invalid_token)?;
        let origins: Vec<&str> = self.party.origins.iter().map(String::as_str).collect();
        let expected = Expected {
            ceremony: Ceremony::Assertion,
            challenge_digest: stored.as_bytes(),
            origins: &origins,
        };
        let checked = client_data::verify(client_data, &expected).map_err(refused_by)?;
        if credential.kind != PUBLIC_KEY {
            return Err(refused("the type is not public-key").into());
        }
        let auth_data = decode(&response.authenticator_data, "authenticator data")?;
        let flags =
            authenticator_data::parse_assertion(&auth_data, &self.party.id).map_err(refused_by)?;
        let required = self.config.user_verification == UserVerification::Required;
        if owner.is_none() && required && !flags.user_verified() {
            return Err(refused("the authenticator did not verify the user").into());
        }
        let id = decode(&credential.id, "id")?;
        let raw_id = decode(&credential.raw_id, "rawId")?;
        if id != raw_id {
            return Err(refused("id and rawId are not the same").into());
        }
        let signature = decode(&response.signature, "signature")?;
        let handle = match &response.user_handle {
            Some(text) => Some(decode(text, "userHandle")?),
            None => None,
        };

        // An unknown credential, a different user handle, a wrong signature and a deleted user
        // give the same error. The server does one signature verification in each case (QA-7).
        let known = self.store.find_passkey(&raw_id).await?;
        let subject = known.as_ref().map(|passkey| passkey.user_id);
        // PKY-14: a classical passkey never signs in. Only its holder learns that it is correct.
        let classical_sign_in = known.as_ref().filter(|passkey| {
            owner.is_none()
                && !ML_DSA_ALGORITHMS.contains(&passkey.algorithm)
                && self.verifiable(passkey)
        });
        if let Some(passkey) = classical_sign_in {
            let of_handle = handle.is_some()
                && usable(passkey, handle.as_deref(), Some(passkey.user_id), true)?;
            let message = [auth_data.as_slice(), checked.digest()].concat();
            let signed_by_passkey =
                of_handle && self.signed_classical(passkey, &message, &signature) == Some(true);
            // QA-7: the same work as each other failure.
            let _ = signed(None, &auth_data, checked.digest(), &signature);
            // PKY-14: a wrong passkey gives the answer of an unknown credential. Thus a second
            // request with the same challenge does not show that the credential exists.
            if !signed_by_passkey {
                return Err(Refusal::Failed(subject));
            }
            // PKY-4: a counter that goes backward can show a clone.
            let mut correct = true;
            if !sign_count_accepted(passkey.sign_count, flags.sign_count()) {
                record_event(cx, EventKind::PasskeyCloneSuspected, passkey).await;
                correct = self.config.permit_backward_counter;
            }
            return Err(Refusal::Classical { subject, correct });
        }
        let usable = match known {
            Some(passkey)
                if usable(
                    &passkey,
                    handle.as_deref(),
                    owner,
                    self.verifiable(&passkey),
                )? =>
            {
                Some(passkey)
            }
            _ => None,
        };
        // PKY-14: the foreign verifier verifies a classical passkey.
        let classical = usable
            .as_ref()
            .filter(|passkey| !ML_DSA_ALGORITHMS.contains(&passkey.algorithm));
        let verified = match classical {
            Some(passkey) => {
                let message = [auth_data.as_slice(), checked.digest()].concat();
                self.signed_classical(passkey, &message, &signature)
                    .unwrap_or_else(|| signed(None, &auth_data, checked.digest(), &signature))
            }
            None => signed(usable.as_ref(), &auth_data, checked.digest(), &signature),
        };
        let Some(passkey) = usable.filter(|_| verified) else {
            return Err(Refusal::Failed(subject));
        };

        // PKY-4: a counter that goes backward can show a clone.
        let backward = !sign_count_accepted(passkey.sign_count, flags.sign_count());
        if backward {
            record_event(cx, EventKind::PasskeyCloneSuspected, &passkey).await;
            if !self.config.permit_backward_counter {
                return Err(Refusal::Failed(subject));
            }
        }
        Ok(Checked {
            passkey,
            flags,
            raw_id,
            backward,
        })
    }

    /// Records the use of the checked passkey after the claim (PKY-4, PKY-10). With the setting,
    /// a counter that goes backward does not change the stored counter. The time of the use and
    /// the backed-up flag change.
    pub(crate) async fn record_checked_use(
        &self,
        cx: &Cx<'_>,
        checked: &Checked,
        at: Timestamp,
    ) -> Result<(), AuthError> {
        if checked.backward {
            self.record_use_keeping_counter(cx, &checked.passkey, &checked.flags, at)
                .await
        } else {
            self.record_use(cx, &checked.passkey, &checked.flags, at)
                .await
        }
    }

    /// Finds the open challenge of the client data. For a browser, it compares the challenge
    /// with the cookie (PKY-10).
    async fn open_challenge(
        &self,
        cx: &Cx<'_>,
        client_data: &[u8],
        now: Timestamp,
    ) -> Result<Challenge, AuthError> {
        // The store has only the digest of the challenge (PKY-9).
        let challenge = client_data::challenge(client_data).map_err(refused_by)?;
        let found = self
            .store
            .find_sign_in_challenge(&digest(&challenge))
            .await?;
        let found = found.ok_or_else(invalid_token)?;
        let open = found.consumed_at.is_none()
            && found.denied_after_sign_in.is_none()
            && found.expires_at > now;
        if !open {
            return Err(invalid_token());
        }
        if cx.caller().transport == Transport::Cookie {
            let sent = cx.caller().passkey_challenge.as_ref();
            let expected = base64url::encode(&challenge);
            let same = sent
                .is_some_and(|sent| ct_eq(sent.expose_secret().as_bytes(), expected.as_bytes()));
            if !same {
                return Err(AuthError::new(ErrorCode::WrongBrowser));
            }
        }
        Ok(found)
    }

    /// Records the use of `passkey` after the claim (PKY-4, PKY-10).
    async fn record_use(
        &self,
        cx: &Cx<'_>,
        passkey: &StoredPasskey,
        flags: &AuthenticatorData,
        at: Timestamp,
    ) -> Result<(), AuthError> {
        let count = flags.sign_count();
        let used = self
            .store
            .record_passkey_use(passkey.id, count, flags.backed_up(), at)
            .await?;
        match used {
            PasskeyUse::Accepted => Ok(()),
            // A request at the same time used the same counter.
            PasskeyUse::PossibleClone => {
                record_event(cx, EventKind::PasskeyCloneSuspected, passkey).await;
                if self.config.permit_backward_counter {
                    return self
                        .record_use_keeping_counter(cx, passkey, flags, at)
                        .await;
                }
                Err(failed(cx, Some(passkey.user_id)).await)
            }
            _ => Err(failed(cx, Some(passkey.user_id)).await),
        }
    }

    /// Records the time of the use and the backed-up flag of `passkey`, and keeps the stored
    /// counter (PKY-10). A passkey that is gone fails the sign-in.
    async fn record_use_keeping_counter(
        &self,
        cx: &Cx<'_>,
        passkey: &StoredPasskey,
        flags: &AuthenticatorData,
        at: Timestamp,
    ) -> Result<(), AuthError> {
        let used = self
            .store
            .record_passkey_use_keeping_counter(passkey.id, flags.backed_up(), at)
            .await?;
        if used {
            return Ok(());
        }
        Err(failed(cx, Some(passkey.user_id)).await)
    }
}

/// Verifies the signature with the key of `passkey`. With no usable key, it verifies with a key
/// of zeros and gives `false`. Thus each failure does the same work (QA-7).
///
/// The stored algorithm must be the algorithm of the key (PKY-14). If not, the key is not usable.
fn signed(
    passkey: Option<&StoredPasskey>,
    auth_data: &[u8],
    digest: &[u8; 32],
    signature: &[u8],
) -> bool {
    let key = passkey.and_then(|passkey| {
        let key = cose_key::parse(&passkey.public_key).ok()?;
        let same = key.algorithm().cose_id() == i64::from(passkey.algorithm);
        same.then_some(key)
    });
    if let Some(key) = &key {
        return assertion::verify(key, auth_data, digest, signature).is_ok();
    }
    let message = [auth_data, digest.as_slice()].concat();
    let no_key = [0; NO_KEY_LEN];
    let _ = sig::verify_passkey(PasskeyAlgorithm::MlDsa65, &no_key, &message, signature);
    false
}

/// Gives `true` if `passkey` can sign in with the user handle `handle`: an ML-DSA passkey of
/// the user of the handle (PKY-10).
///
/// For a second factor or a step-up of `owner`, the passkey must belong to `owner`. The server
/// knows the user, thus a missing user handle is permitted. A different user handle is an error
/// (PKY-12).
///
/// A classical passkey that the server can verify (`verifiable`) can answer only for an owner
/// (PKY-14).
fn usable(
    passkey: &StoredPasskey,
    handle: Option<&[u8]>,
    owner: Option<UserId>,
    verifiable: bool,
) -> Result<bool, AuthError> {
    let expected = user_handle(&passkey.user_id.to_string())?;
    let same = match handle {
        Some(handle) => ct_eq(handle, &expected),
        None => owner.is_some(),
    };
    let of_owner = owner.is_none_or(|owner| owner == passkey.user_id);
    let ml_dsa = ML_DSA_ALGORITHMS.contains(&passkey.algorithm);
    let classical = owner.is_some() && verifiable;
    Ok(same && of_owner && (ml_dsa || classical))
}

/// An assertion after the checks of [`PasskeysFeature::check_assertion`].
pub(crate) struct Checked {
    /// The passkey of the assertion.
    pub(crate) passkey: StoredPasskey,
    /// The flags and the counter of the authenticator data.
    pub(crate) flags: AuthenticatorData,
    /// The credential identifier.
    pub(crate) raw_id: Vec<u8>,
    /// `true` if the counter goes backward and the setting permits it (PKY-4).
    pub(crate) backward: bool,
}

/// The refusal of an assertion.
pub(crate) enum Refusal {
    /// An error that the caller gives as it is.
    Error(AuthError),
    /// A failed check of the credential. The value is the user of a known passkey. The caller
    /// gives one error for each such failure (QA-7).
    Failed(Option<UserId>),
    /// A sign-in with a classical passkey of a user and a correct signature (PKY-14). `correct`
    /// is `true` if also the counter is correct, or if the setting permits a counter that goes
    /// backward.
    Classical {
        /// The user of the passkey.
        subject: Option<UserId>,
        /// `true` if the passkey is correct.
        correct: bool,
    },
}

impl From<AuthError> for Refusal {
    fn from(error: AuthError) -> Self {
        Self::Error(error)
    }
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        Self::Error(error.into())
    }
}

/// Emits the failure of a passkey sign-in, and gives `invalid_credentials` (PKY-10, PLT-2).
///
/// The user of a known passkey is the subject. The event does not tell which check failed.
async fn failed(cx: &Cx<'_>, subject: Option<UserId>) -> AuthError {
    let mut event = Event::new(EventKind::SignIn, Outcome::Failure).method(AuthMethod::Passkey);
    if let Some(user) = subject {
        event = event.subject(user);
    }
    record(cx, event).await;
    AuthError::new(ErrorCode::InvalidCredentials)
}
