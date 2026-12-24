//! The sign-up with a passkey and no password (PKY-13).
//!
//! The person proves the address with the link of the credentials feature (CRD-4). The kernel
//! contract `SignUpLinks` gives the pending sign-up of the link. Thus this feature does not
//! depend on the credentials feature. The flow has no cookie of its own: the cookie of the link
//! binds the sign-up to its browser.

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::contracts::{SignUpLink, sign_up_link};
use pqauth_core::{AuthError, Cx};
use pqauth_crypto::token::{SecretToken, TokenKind};
use pqauth_types::{ChallengeId, UserId};

use crate::feature::PasskeysFeature;
use crate::registration::{CHALLENGE_LIFETIME, OFFERED, digest, user_handle};
use crate::support::{after, internal, invalid_token, new_id, now};
use crate::types::{
    AuthenticatorSelection, CreationOptions, CredentialParameters, Extensions, LinkToken,
    RelyingPartyEntity, SignUpOptionsInput, UserEntity,
};

/// The type of a WebAuthn credential.
const PUBLIC_KEY: &str = "public-key";

/// The count of the random bytes at the start of a sign-up challenge (PKY-4).
const RANDOM_LEN: usize = 32;

/// Gives the pending sign-up of the link with the token `token` (PKY-13, CRD-4).
async fn pending_link(cx: &Cx<'_>, token: &LinkToken) -> Result<SignUpLink, AuthError> {
    let Ok(token) = SecretToken::parse(TokenKind::OneTime, token.0.expose_secret()) else {
        return Err(invalid_token());
    };
    sign_up_link(cx, &token).await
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
