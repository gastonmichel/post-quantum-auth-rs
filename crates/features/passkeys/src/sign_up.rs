//! The sign-up with a passkey and no password (PKY-13).
//!
//! The person proves the address with the link of the credentials feature (CRD-4). The kernel
//! contract `SignUpLinks` gives the pending sign-up of the link. Thus this feature does not
//! depend on the credentials feature. The flow has no cookie of its own: the cookie of the link
//! binds the sign-up to its browser.

use core::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{
    Authenticated, KernelEvent, SignUpLink, accept_invitation, sign_up_link,
};
use pqauth_core::events::EventKind;
use pqauth_core::operation::Reply;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::emit;
use pqauth_core::sign_in::{SignInStatus, UserView, complete_sign_in, sign_in_reply};
use pqauth_core::store::StoreError;
use pqauth_core::users::{NewUser, create_user_with_id};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::token::{SecretToken, TokenKind};
use pqauth_types::{ChallengeId, UserId};

use crate::Ceremony;
use crate::client_data::{self, Expected};
use crate::feature::PasskeysFeature;
use crate::registration::{CHALLENGE_LIFETIME, OFFERED, decode, digest, user_handle};
use crate::store::PasskeySignUp;
use crate::support::{after, internal, invalid_token, new_id, now, record_event, refused_by};
use crate::types::{
    AuthenticatorSelection, CreationOptions, CredentialParameters, Extensions, LinkToken,
    RelyingPartyEntity, SignUpOptionsInput, SignUpStatus, SignUpVerifyInput, SignUpVerifyOutput,
    UserEntity,
};

/// The type of a WebAuthn credential.
const PUBLIC_KEY: &str = "public-key";

/// The count of the random bytes at the start of a sign-up challenge (PKY-4).
const RANDOM_LEN: usize = 32;

/// The count of the bytes of an identifier in a sign-up challenge.
const ID_LEN: usize = 16;

/// Gives the identifier of the new user and the 16 bytes of the link challenge of the bytes
/// `bytes` of a sign-up challenge (PKY-13). The digest of the challenge covers these bytes. Thus
/// nobody can change them.
fn identifiers(bytes: &[u8]) -> Result<(UserId, &[u8]), AuthError> {
    let (user, link) = match bytes.get(RANDOM_LEN..) {
        Some(rest) if rest.len() == 2 * ID_LEN => rest.split_at(ID_LEN),
        _ => return Err(invalid_token()),
    };
    let hex = user.iter().fold(String::new(), |mut text, byte| {
        // A write to a `String` does not fail.
        let _ = write!(text, "{byte:02x}");
        text
    });
    let text = match (
        hex.get(..8),
        hex.get(8..12),
        hex.get(12..16),
        hex.get(16..20),
    ) {
        (Some(a), Some(b), Some(c), Some(d)) => format!("{a}-{b}-{c}-{d}-{}", &hex[20..]),
        _ => return Err(internal()),
    };
    let user = text.parse().map_err(|_| invalid_token())?;
    Ok((user, link))
}

/// Gives the pending sign-up of the link with the token `token` (PKY-13, CRD-4).
async fn pending_link(cx: &Cx<'_>, link: &LinkToken) -> Result<SignUpLink, AuthError> {
    sign_up_link(cx, &token(link)?).await
}

impl PasskeysFeature {
    /// `POST /v1/sign-up/passkey/options` (PKY-13).
    ///
    /// The route makes the identifier of the new user, because the user handle contains it. The
    /// challenge has 32 random bytes, this identifier and the identifier of the link challenge.
    /// The store holds only the digest of all these bytes. The route does not use the link.
    pub(crate) async fn sign_up_options(
        &self,
        cx: &Cx<'_>,
        input: SignUpOptionsInput,
    ) -> Result<CreationOptions, AuthError> {
        let link = pending_link(cx, &input.token).await?;
        let auth = cx.auth();
        let now = now(auth)?;
        let user = new_id(auth, now, UserId::new)?;
        let handle = user_handle(&user.to_string())?;
        let mut bytes = vec![0; RANDOM_LEN];
        auth.entropy().fill(&mut bytes).map_err(|_| internal())?;
        bytes.extend(&handle);
        bytes.extend(user_handle(&link.challenge.to_string())?);
        // PKY-13: the challenge does not live longer than the link.
        let expires_at = after(now, CHALLENGE_LIFETIME)?.min(link.expires_at);
        let challenge = Challenge {
            id: new_id(auth, now, ChallengeId::new)?,
            purpose: ChallengePurpose::PasskeySignUp,
            user_id: None,
            secret_digest: Some(digest(&bytes)),
            attempts: 0,
            max_attempts: 1,
            created_at: now,
            expires_at,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        // PKY-13: one link can have more than one open challenge.
        auth.store().create_challenge(&challenge).await?;
        let micros = expires_at.unix_micros().saturating_sub(now.unix_micros());
        let timeout = u64::try_from(micros / 1_000).map_err(|_| internal())?;
        let name = link.email.as_str().to_owned();
        Ok(CreationOptions {
            rp: RelyingPartyEntity {
                name: self.party.name.clone(),
                id: self.party.id.clone(),
            },
            user: UserEntity {
                id: base64url::encode(&handle),
                display_name: link.name.unwrap_or_else(|| name.clone()),
                name,
            },
            challenge: base64url::encode(&bytes),
            // PKY-13: only ML-DSA, also when the server accepts classical passkeys.
            pub_key_cred_params: OFFERED
                .iter()
                .map(|&alg| CredentialParameters {
                    kind: PUBLIC_KEY.to_owned(),
                    alg,
                })
                .collect(),
            timeout,
            exclude_credentials: Vec::new(),
            authenticator_selection: AuthenticatorSelection {
                resident_key: "required".to_owned(),
                require_resident_key: true,
                user_verification: self.config.user_verification.as_str().to_owned(),
            },
            attestation: "none".to_owned(),
            extensions: Extensions { cred_props: true },
        })
    }
}

impl PasskeysFeature {
    /// `POST /v1/sign-up/passkey/verify` (PKY-13).
    ///
    /// The server first does all the checks of the response, of the invitation and of the
    /// sign-up mode, and calls the hook. An error of these steps keeps the link valid. Then one
    /// batch claims the link and the challenge, and writes the user and the passkey. The
    /// invitation is accepted before the sign-in (ORG-3). Only the browser that signed up gets a
    /// session (CRD-4).
    pub(crate) async fn sign_up_verify(
        &self,
        cx: &Cx<'_>,
        input: SignUpVerifyInput,
    ) -> Result<Reply<SignUpVerifyOutput>, AuthError> {
        let link = pending_link(cx, &input.token).await?;
        let auth = cx.auth();
        let now = now(auth)?;
        let credential = input.credential;
        let client_data = decode(&credential.response.client_data, "client data")?;
        // The store has only the digest of the challenge. Thus the server finds the challenge
        // by the digest of the bytes in the client data (PKY-9).
        let bytes = client_data::challenge(&client_data).map_err(refused_by)?;
        let found = self.store.find_sign_up_challenge(&digest(&bytes)).await?;
        let found = found.ok_or_else(invalid_token)?;
        if found.consumed_at.is_some() || found.expires_at <= now {
            return Err(invalid_token());
        }
        // PKY-13: the challenge is only for the link that asked for it.
        let (user, of_link) = identifiers(&bytes)?;
        if of_link != user_handle(&link.challenge.to_string())?.as_slice() {
            return Err(invalid_token());
        }
        let stored = found.secret_digest.as_ref().ok_or_else(invalid_token)?;
        let origins: Vec<&str> = self.party.origins.iter().map(String::as_str).collect();
        let expected = Expected {
            ceremony: Ceremony::Registration,
            challenge_digest: stored.as_bytes(),
            origins: &origins,
        };
        client_data::verify(&client_data, &expected).map_err(refused_by)?;
        let passkey = self.checked_passkey(cx, user, &credential, input.name, now)?;

        let new = NewUser {
            email: Some(link.email.clone()),
            email_verified: true,
            name: link.name.clone(),
        };
        // The batch tells why it wrote nothing. The kernel then gets a constraint error, and
        // emits no event.
        let not_written = Mutex::new(None);
        let store = &*self.store;
        let (passkey_ref, link_challenge, slot) = (&passkey, link.challenge, &not_written);
        let written = create_user_with_id(cx, user, new, link.source, |user, at| async move {
            let result = store
                .sign_up_with_passkey(&user, passkey_ref, link_challenge, found.id, at)
                .await;
            match result {
                Ok(PasskeySignUp::Created) => Ok(()),
                Ok(other) => {
                    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(other);
                    Err(StoreError::Constraint)
                }
                Err(error) => Err(error),
            }
        })
        .await;
        let not_written = not_written
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let user = match (written, not_written) {
            (Ok(user), _) => user,
            (Err(_), Some(PasskeySignUp::LinkNotClaimed)) => {
                // CRD-4: the code tells if the link is used or expired.
                return Err(match sign_up_link(cx, &token(&input.token)?).await {
                    Err(error) => error,
                    Ok(_) => AuthError::new(ErrorCode::ChallengeConsumed),
                });
            }
            (Err(_), Some(PasskeySignUp::ChallengeNotClaimed)) => return Err(invalid_token()),
            (Err(_), Some(_)) => {
                return Err(AuthError::new(ErrorCode::AlreadyExists)
                    .with_detail("the credential is registered"));
            }
            (Err(error), None) => return Err(error),
        };
        record_event(cx, EventKind::PasskeyCreated, &passkey).await;
        emit(cx, &KernelEvent::EmailVerified(user.id)).await;
        // ORG-3: the acceptance comes before the sign-in. The account stays if it fails.
        let organization_id = match &link.invitation {
            Some(digest) => accept_invitation(cx, &user, digest).await.ok().flatten(),
            None => None,
        };
        if !link.signs_in {
            return Ok(Reply::new(SignUpVerifyOutput {
                status: SignUpStatus::Verified,
                user: UserView::from(&user),
                session: None,
                challenge: None,
                organization_id,
            }));
        }
        // PKY-13: the method is passkey, and the assurance follows the user verification
        // (PKY-10). The gates of the sign-in apply.
        let attempt = Authenticated::new(user.id)
            .method(AuthMethod::Passkey, Strength::PostQuantum)
            .user_verified(passkey.user_verified_at_registration);
        let outcome = complete_sign_in(cx, attempt).await?;
        let reply = sign_in_reply(cx, outcome)?;
        let status = match reply.body.status {
            SignInStatus::Complete => SignUpStatus::Complete,
            SignInStatus::ChallengeRequired => SignUpStatus::ChallengeRequired,
        };
        Ok(Reply {
            body: SignUpVerifyOutput {
                status,
                user: UserView::from(&user),
                session: reply.body.session,
                challenge: reply.body.challenge,
                organization_id,
            },
            effects: reply.effects,
        })
    }
}

/// Parses the token of the link (CRD-4).
fn token(token: &LinkToken) -> Result<SecretToken, AuthError> {
    SecretToken::parse(TokenKind::OneTime, token.0.expose_secret()).map_err(|_| invalid_token())
}
