//! The registration of a passkey in the account (PKY-9).
//!
//! The flow has no cookie of its own. The two routes must have a fresh session of the user, and
//! the challenge belongs to that user. Thus the flow does not change the cookie of a pending
//! sign-in.

use core::time::Duration;
use std::collections::BTreeSet;

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_crypto::digest::sha256;
use pqauth_types::{ChallengeId, PasskeyId, UserId};

use crate::client_data::{self, Expected};
use crate::config::UserVerification;
use crate::feature::PasskeysFeature;
use crate::store::{MAX_TRANSPORT_CHARS, MAX_TRANSPORTS, PasskeyCreated, StoredPasskey};
use crate::support::{
    after, internal, invalid, invalid_token, new_id, not_found, now, refused, refused_by,
};
use crate::types::{
    AuthenticatorSelection, CreationOptions, CredentialDescriptor, CredentialParameters,
    Extensions, PasskeyOutput, RegistrationCredential, RelyingPartyEntity, UserEntity, VerifyInput,
};
use crate::{Ceremony, attestation_object, authenticator_data, cose_key};

/// The life of a registration challenge (PKY-4).
pub(crate) const CHALLENGE_LIFETIME: Duration = Duration::from_mins(5);

/// The algorithms that the server offers, in the sequence of PKY-2.
pub(crate) const OFFERED: [i32; 3] = [-49, -50, -48];

/// The name of a passkey when the request has no name (PKY-9).
pub(crate) const DEFAULT_NAME: &str = "Passkey";

/// The type of a WebAuthn credential.
const PUBLIC_KEY: &str = "public-key";

/// Gives the user of the fresh session of the request (PKY-9).
pub(crate) fn fresh_user<'a>(cx: &'a Cx<'a>) -> Result<&'a User, AuthError> {
    require(cx, Requirement::FreshSession)?;
    match cx.session() {
        Some(resolved) => Ok(&resolved.user),
        None => Err(AuthError::new(ErrorCode::Unauthenticated)),
    }
}

impl PasskeysFeature {
    /// `POST /v1/passkeys/registration/options` (PKY-9).
    pub(crate) async fn options(&self, cx: &Cx<'_>) -> Result<CreationOptions, AuthError> {
        let user = fresh_user(cx)?;
        let auth = cx.auth();
        let passkeys = self.store.list_passkeys(user.id).await?;
        if passkeys.len() >= usize::try_from(self.config.max_passkeys).map_err(|_| internal())? {
            return Err(limit_reached());
        }
        let now = now(auth)?;
        let mut bytes = [0; 32];
        auth.entropy().fill(&mut bytes).map_err(|_| internal())?;
        let challenge = Challenge {
            id: new_id(auth, now, ChallengeId::new)?,
            purpose: ChallengePurpose::PasskeyRegistration,
            user_id: Some(user.id),
            secret_digest: Some(digest(&bytes)),
            attempts: 0,
            max_attempts: 1,
            created_at: now,
            expires_at: after(now, CHALLENGE_LIFETIME)?,
            consumed_at: None,
            denied_after_sign_in: None,
        };
        // A new request ends the earlier challenge of the user (PKY-9).
        auth.store().replace_challenge(&challenge).await?;
        let name = match (&user.email, &user.name) {
            (Some(email), _) => email.as_str().to_owned(),
            (None, Some(name)) => name.clone(),
            (None, None) => user.id.to_string(),
        };
        let display_name = user.name.clone().unwrap_or_else(|| name.clone());
        let exclude = passkeys.into_iter().map(|passkey| CredentialDescriptor {
            kind: PUBLIC_KEY.to_owned(),
            id: base64url::encode(&passkey.credential_id),
            transports: passkey.transports.into_iter().collect(),
        });
        Ok(CreationOptions {
            rp: RelyingPartyEntity {
                name: self.party.name.clone(),
                id: self.party.id.clone(),
            },
            user: UserEntity {
                id: base64url::encode(&user_handle(&user.id.to_string())?),
                name,
                display_name,
            },
            challenge: base64url::encode(&bytes),
            pub_key_cred_params: self
                .offered()
                .into_iter()
                .map(|alg| CredentialParameters {
                    kind: PUBLIC_KEY.to_owned(),
                    alg,
                })
                .collect(),
            timeout: u64::try_from(CHALLENGE_LIFETIME.as_millis()).map_err(|_| internal())?,
            exclude_credentials: exclude.collect(),
            authenticator_selection: AuthenticatorSelection {
                resident_key: "required".to_owned(),
                require_resident_key: true,
                user_verification: self.config.user_verification.as_str().to_owned(),
            },
            attestation: "none".to_owned(),
            extensions: Extensions { cred_props: true },
        })
    }

    /// `POST /v1/passkeys/registration/verify` (PKY-9).
    ///
    /// The server first does all the checks of the response. Then one batch claims the
    /// challenge and writes the passkey. Thus one challenge creates a maximum of one passkey,
    /// and no passkey comes after a deny that ended the challenge.
    pub(crate) async fn verify(
        &self,
        cx: &Cx<'_>,
        input: VerifyInput,
    ) -> Result<(PasskeyOutput, StoredPasskey), AuthError> {
        let user = fresh_user(cx)?;
        let auth = cx.auth();
        let now = now(auth)?;
        let credential = input.credential;
        let client_data = decode(&credential.response.client_data, "client data")?;
        // The store has only the digest of the challenge. Thus the server finds the challenge
        // by the digest of the bytes in the client data. Then `client_data::verify` compares
        // the challenge with the digest of the row that the store found.
        let challenge = client_data::challenge(&client_data).map_err(refused_by)?;
        let secret = digest(&challenge);
        let found = self.store.find_registration_challenge(&secret).await?;
        let found = found.ok_or_else(invalid_token)?;
        let open = found.consumed_at.is_none() && found.expires_at > now;
        if found.user_id != Some(user.id) || !open {
            return Err(invalid_token());
        }
        let stored = found.secret_digest.as_ref().ok_or_else(invalid_token)?;
        let expected = Expected {
            ceremony: Ceremony::Registration,
            challenge_digest: stored.as_bytes(),
            origins: &self
                .party
                .origins
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        };
        client_data::verify(&client_data, &expected).map_err(refused_by)?;
        let offered = self.offered();
        let passkey =
            self.checked_passkey_of(cx, (user.id, &credential), input.name, now, &offered)?;

        // One batch claims the challenge and writes the passkey (PKY-9). The batch examines the
        // expiry at the time of the write.
        let max = self.config.max_passkeys;
        let at_write = crate::support::now(auth)?;
        match self
            .store
            .register_passkey(&passkey, max, found.id, at_write)
            .await
        {
            Ok(PasskeyCreated::Created) => {}
            Ok(PasskeyCreated::CredentialTaken) => {
                return Err(AuthError::new(ErrorCode::AlreadyExists)
                    .with_detail("the credential is registered"));
            }
            Ok(PasskeyCreated::LimitReached) => return Err(limit_reached()),
            Ok(PasskeyCreated::ChallengeNotClaimed) => return Err(invalid_token()),
            // The user was deleted after the request started.
            Err(StoreError::Deleted) => return Err(not_found()),
            Err(error) => return Err(error.into()),
        }
        Ok((PasskeyOutput::from(passkey.clone()), passkey))
    }

    /// Does the checks of the attestation, the identifiers, the extensions, the transports
    /// and the name, and gives the passkey to write (PKY-4, PKY-9).
    pub(crate) fn checked_passkey(
        &self,
        cx: &Cx<'_>,
        user: UserId,
        credential: &RegistrationCredential,
        name: Option<String>,
        now: pqauth_types::Timestamp,
    ) -> Result<StoredPasskey, AuthError> {
        self.checked_passkey_of(cx, (user, credential), name, now, &OFFERED)
    }

    /// Does the checks of [`Self::checked_passkey`]. The algorithm of the key must be one of
    /// `offered` (PKY-9, PKY-14).
    pub(crate) fn checked_passkey_of(
        &self,
        cx: &Cx<'_>,
        (user, credential): (UserId, &RegistrationCredential),
        name: Option<String>,
        now: pqauth_types::Timestamp,
        offered: &[i32],
    ) -> Result<StoredPasskey, AuthError> {
        if credential.kind != PUBLIC_KEY {
            return Err(refused("the type is not public-key"));
        }
        let object = decode(
            &credential.response.attestation_object,
            "attestation object",
        )?;
        let object = attestation_object::parse(&object).map_err(refused_by)?;
        let (flags, attested) =
            authenticator_data::parse_registration(object.auth_data(), &self.party.id)
                .map_err(refused_by)?;
        if self.config.user_verification == UserVerification::Required && !flags.user_verified() {
            return Err(refused("the authenticator did not verify the user"));
        }
        let id = decode(&credential.id, "id")?;
        let raw_id = decode(&credential.raw_id, "rawId")?;
        if id != attested.credential_id() || raw_id != attested.credential_id() {
            return Err(refused("id and rawId are not the credential id"));
        }
        let algorithm = match cose_key::parse(attested.public_key()) {
            Ok(key) => i32::try_from(key.algorithm().cose_id()).map_err(|_| internal())?,
            Err(error) => match self.classical_algorithm(attested.public_key()) {
                Some(algorithm) => algorithm?,
                None => return Err(refused_by(error)),
            },
        };
        if !offered.contains(&algorithm) {
            return Err(refused("the server did not offer the algorithm"));
        }
        let cred_props = credential.extensions.as_ref();
        let resident = cred_props
            .and_then(|e| e.cred_props.as_ref())
            .and_then(|p| p.rk);
        if resident == Some(false) {
            return Err(refused("the credential is not discoverable"));
        }
        let transports = checked_transports(credential.response.transports.as_deref())?;
        let name = checked_name(name)?;
        Ok(StoredPasskey {
            id: new_id(cx.auth(), now, PasskeyId::new)?,
            user_id: user,
            credential_id: attested.credential_id().to_vec(),
            // The exact COSE bytes of the attestation object (PKY-9).
            public_key: attested.public_key().to_vec(),
            algorithm,
            sign_count: flags.sign_count(),
            user_verified_at_registration: flags.user_verified(),
            backup_eligible: flags.backup_eligible(),
            backed_up: flags.backed_up(),
            aaguid: *attested.aaguid(),
            name,
            transports,
            created_at: now,
            last_used_at: None,
        })
    }
}

/// Gives the digest of the bytes of a challenge, as the store keeps it.
pub(crate) fn digest(bytes: &[u8]) -> TokenDigest {
    TokenDigest::from_bytes(sha256(bytes))
}

/// The error of a user with the maximum count of passkeys (PKY-4).
fn limit_reached() -> AuthError {
    AuthError::new(ErrorCode::Conflict).with_detail("the user has the maximum count of passkeys")
}

/// Decodes a base64url member of the response.
pub(crate) fn decode(text: &str, member: &'static str) -> Result<Vec<u8>, AuthError> {
    base64url::decode(text).map_err(|_| {
        AuthError::new(ErrorCode::ValidationFailed)
            .with_detail(format!("{member} is not base64url without padding"))
    })
}

/// Gives the 16 bytes of the text form of a user identifier (PKY-9).
pub(crate) fn user_handle(text: &str) -> Result<Vec<u8>, AuthError> {
    let hex: Vec<u8> = text.bytes().filter(|byte| *byte != b'-').collect();
    let nibble = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|n| u8::try_from(n).ok())
    };
    let handle: Option<Vec<u8>> = hex
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => Some(nibble(*high)? << 4 | nibble(*low)?),
            _ => None,
        })
        .collect();
    handle.filter(|h| h.len() == 16).ok_or_else(internal)
}

/// Removes a duplicate transport, and examines the limits of PKY-4.
fn checked_transports(transports: Option<&[String]>) -> Result<BTreeSet<String>, AuthError> {
    let set: BTreeSet<String> = transports.unwrap_or_default().iter().cloned().collect();
    let fits = |t: &String| (1..=MAX_TRANSPORT_CHARS).contains(&t.chars().count());
    let clean = |t: &String| !t.chars().any(char::is_control);
    if set.len() > MAX_TRANSPORTS {
        return Err(invalid("credential.response.transports", "too_many"));
    }
    if !set.iter().all(|t| fits(t) && clean(t)) {
        return Err(invalid("credential.response.transports", "invalid"));
    }
    Ok(set)
}

/// Examines a name: 1 to 64 characters, not only spaces, and no control character. The
/// default is `Passkey` (PKY-9).
pub(crate) fn checked_name(name: Option<String>) -> Result<String, AuthError> {
    let name = name.unwrap_or_else(|| DEFAULT_NAME.to_owned());
    if name.trim().is_empty() {
        return Err(invalid("name", "required"));
    }
    if name.chars().count() > crate::store::MAX_NAME_CHARS {
        return Err(invalid("name", "too_long"));
    }
    // The name goes into the messages. A control character could add a line to a message.
    if name.chars().any(char::is_control) {
        return Err(invalid("name", "invalid"));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pky_9_the_user_handle_is_the_16_bytes_of_the_user_identifier() {
        let handle = user_handle("0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70").unwrap();
        assert_eq!(
            handle,
            [
                0x01, 0x93, 0xa5, 0xe2, 0x7c, 0x3b, 0x7d, 0x4e, 0x8f, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e,
                0x6f, 0x70
            ]
        );
    }

    #[test]
    fn pky_9_a_duplicate_transport_is_removed_and_the_limits_apply() {
        let list = |items: &[&str]| items.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        let set = checked_transports(Some(&list(&["usb", "internal", "usb"]))).unwrap();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), ["internal", "usb"]);
        assert!(checked_transports(None).unwrap().is_empty());
        let many: Vec<String> = (0..17).map(|n| format!("t{n}")).collect();
        assert!(checked_transports(Some(&many)).is_err());
        let same: Vec<String> = (0..17).map(|_| "usb".to_owned()).collect();
        assert!(checked_transports(Some(&same)).is_ok());
        for wrong in ["", "x\0", &"x".repeat(33)] {
            assert!(
                checked_transports(Some(&list(&[wrong]))).is_err(),
                "{wrong}"
            );
        }
        assert!(checked_transports(Some(&list(&[&"x".repeat(32)]))).is_ok());
    }

    #[test]
    fn pky_9_the_default_name_is_passkey_and_a_name_has_1_to_64_characters() {
        assert_eq!(checked_name(None).unwrap(), "Passkey");
        assert_eq!(checked_name(Some("é".repeat(64))).unwrap(), "é".repeat(64));
        assert!(checked_name(Some("é".repeat(65))).is_err());
        assert!(checked_name(Some(" ".to_owned())).is_err());
        assert!(checked_name(Some("a\nb".to_owned())).is_err());
    }
}
