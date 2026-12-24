//! The inputs and the outputs of the routes (PKY-9, API-2).
//!
//! The options of a registration and the response of the browser use the JSON forms of WebAuthn
//! (PKY-6). Their members have the names of WebAuthn, for example `pubKeyCredParams`. The
//! macro `described!` refuses a serde rename. Thus the macro [`webauthn!`] of this module gives
//! the name on the wire of each field and the description together.

use pqauth_core::describe::{Describe, Schema, SchemaField};
use pqauth_core::described;
use pqauth_core::sign_in::{ChallengeView, SessionView, UserView};
use pqauth_types::{OrganizationId, PasskeyId, Secret, Timestamp};
use serde::{Deserialize, Deserializer, Serialize};

use crate::store::StoredPasskey;

/// Defines a struct with the name on the wire of each field, and its [`Describe`]
/// implementation (API-10).
macro_rules! webauthn {
    (@schema $type:ty) => {
        <$type as Describe>::describe()
    };
    (@schema $type:ty, absent) => {
        absent(<$type as Describe>::describe())
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $($(#[$field_meta:meta])* $field:ident: $type:ty = $wire:literal $($absent:ident)?,)*
        }
    ) => {
        $(#[$meta])*
        pub struct $name {
            $($(#[$field_meta])* #[serde(rename = $wire)] pub $field: $type,)*
        }

        impl Describe for $name {
            fn describe() -> Schema {
                Schema::Object {
                    name: stringify!($name),
                    fields: vec![$(SchemaField {
                        name: $wire,
                        schema: webauthn!(@schema $type $(, $absent)?),
                    },)*],
                }
            }
        }
    };
}

/// Describes a field of a request that the client omits, and never sends as null (API-2). The
/// transport omits a null only at the top of a body. Thus a nested field must not permit null.
fn absent(schema: Schema) -> Schema {
    match schema {
        Schema::Optional(inner) => Schema::Defaulted(inner),
        other => other,
    }
}

webauthn! {
    /// The creation options of a registration: `PublicKeyCredentialCreationOptionsJSON`
    /// (PKY-9).
    #[derive(Debug, Clone, Serialize)]
    pub struct CreationOptions {
        /// The relying party.
        rp: RelyingPartyEntity = "rp",
        /// The user.
        user: UserEntity = "user",
        /// The challenge: 32 random bytes in base64url.
        challenge: String = "challenge",
        /// The algorithms in the sequence of PKY-2.
        pub_key_cred_params: Vec<CredentialParameters> = "pubKeyCredParams",
        /// The time limit in milliseconds.
        timeout: u64 = "timeout",
        /// The passkeys of the user, thus one authenticator does not make a second one.
        exclude_credentials: Vec<CredentialDescriptor> = "excludeCredentials",
        /// The selection of the authenticator.
        authenticator_selection: AuthenticatorSelection = "authenticatorSelection",
        /// Always `none` (PKY-1).
        attestation: String = "attestation",
        /// The extensions: only `credProps`.
        extensions: Extensions = "extensions",
    }
}

webauthn! {
    /// The relying party of the options.
    #[derive(Debug, Clone, Serialize)]
    pub struct RelyingPartyEntity {
        /// The name that the authenticator shows.
        name: String = "name",
        /// The relying-party id.
        id: String = "id",
    }
}

webauthn! {
    /// The user of the options (PKY-9).
    #[derive(Debug, Clone, Serialize)]
    pub struct UserEntity {
        /// The user handle: the 16 bytes of the user identifier in base64url.
        id: String = "id",
        /// The address of the user, or the name if the user has no address.
        name: String = "name",
        /// The name of the user.
        display_name: String = "displayName",
    }
}

webauthn! {
    /// One algorithm of the options.
    #[derive(Debug, Clone, Serialize)]
    pub struct CredentialParameters {
        /// Always `public-key`.
        kind: String = "type",
        /// The COSE identifier of the algorithm.
        alg: i32 = "alg",
    }
}

webauthn! {
    /// A passkey that the authenticator must not create again.
    #[derive(Debug, Clone, Serialize)]
    pub struct CredentialDescriptor {
        /// Always `public-key`.
        kind: String = "type",
        /// The credential identifier in base64url.
        id: String = "id",
        /// The transports that the client gave at the registration.
        transports: Vec<String> = "transports",
    }
}

webauthn! {
    /// The selection of the authenticator (PKY-4).
    #[derive(Debug, Clone, Serialize)]
    pub struct AuthenticatorSelection {
        /// Always `required`: the credential must be discoverable.
        resident_key: String = "residentKey",
        /// Always `true`.
        require_resident_key: bool = "requireResidentKey",
        /// `preferred` or `required`, from the configuration.
        user_verification: String = "userVerification",
    }
}

webauthn! {
    /// The extensions of the options.
    #[derive(Debug, Clone, Serialize)]
    pub struct Extensions {
        /// Always `true`.
        cred_props: bool = "credProps",
    }
}

described! {
    /// The input of `POST /v1/passkeys/registration/verify` (PKY-9).
    #[derive(Debug, Clone, Deserialize)]
    pub struct VerifyInput {
        /// The response of the browser in the JSON form of WebAuthn.
        pub credential: RegistrationCredential,
        /// The name of the passkey: 1 to 64 characters. The default is `Passkey`.
        #[serde(default)]
        pub name: Option<String>,
    }
}

webauthn! {
    /// The response of the browser: `RegistrationResponseJSON` (PKY-9). The server ignores each
    /// other member.
    #[derive(Debug, Clone, Deserialize)]
    pub struct RegistrationCredential {
        /// The credential identifier in base64url.
        id: String = "id",
        /// The credential identifier in base64url, again.
        raw_id: String = "rawId",
        /// Must be `public-key`.
        kind: String = "type",
        /// The response of the authenticator.
        response: AttestationResponse = "response",
        /// The results of the extensions. The server reads only `credProps`.
        #[serde(default)]
        extensions: Option<ExtensionResults> = "clientExtensionResults" absent,
    }
}

webauthn! {
    /// The response of the authenticator: `AuthenticatorAttestationResponseJSON`. The server
    /// ignores `publicKey`, `publicKeyAlgorithm` and `authenticatorData`: it reads the key only
    /// from the attestation object (PKY-9).
    #[derive(Debug, Clone, Deserialize)]
    pub struct AttestationResponse {
        /// The exact bytes of the client data in base64url.
        client_data: String = "clientDataJSON",
        /// The attestation object in base64url.
        attestation_object: String = "attestationObject",
        /// The transports of the authenticator, if the browser gives them.
        #[serde(default)]
        transports: Option<Vec<String>> = "transports" absent,
    }
}

webauthn! {
    /// The results of the extensions.
    #[derive(Debug, Clone, Deserialize)]
    pub struct ExtensionResults {
        /// The result of `credProps`, if the browser gives it.
        #[serde(default)]
        cred_props: Option<CredentialProperties> = "credProps" absent,
    }
}

webauthn! {
    /// The result of `credProps`.
    #[derive(Debug, Clone, Deserialize)]
    pub struct CredentialProperties {
        /// `false` if the credential is not discoverable. A missing value is accepted.
        #[serde(default)]
        rk: Option<bool> = "rk" absent,
    }
}

described! {
    /// The input of `POST /v1/sign-in/passkey/options` (PKY-10). It has no member of its own.
    #[derive(Debug, Clone, Deserialize)]
    pub struct PasskeySignInOptionsInput {}
}

webauthn! {
    /// The request options of a passkey sign-in: `PublicKeyCredentialRequestOptionsJSON`
    /// (PKY-10).
    #[derive(Debug, Clone, Serialize)]
    pub struct RequestOptions {
        /// The challenge: 32 random bytes in base64url.
        challenge: String = "challenge",
        /// The relying-party id.
        rp_id: String = "rpId",
        /// The time limit in milliseconds.
        timeout: u64 = "timeout",
        /// `preferred` or `required`, from the configuration.
        user_verification: String = "userVerification",
        /// Always empty, because the credentials are discoverable.
        allow_credentials: Vec<CredentialDescriptor> = "allowCredentials",
    }
}

/// The default of `remember_me` (SES-2).
const fn remember() -> bool {
    true
}

described! {
    /// The input of `POST /v1/sign-in/passkey/verify` (PKY-10).
    #[derive(Debug, Clone, Deserialize)]
    pub struct PasskeySignInInput {
        /// The assertion of the browser in the JSON form of WebAuthn.
        pub credential: AssertionCredential,
        /// `false` for "do not remember me" (SES-2). The default is `true`.
        #[serde(default = "remember")]
        pub remember_me: bool,
    }
}

webauthn! {
    /// The assertion of the browser: `AuthenticationResponseJSON` (PKY-10). The server ignores
    /// each other member.
    #[derive(Debug, Clone, Deserialize)]
    pub struct AssertionCredential {
        /// The credential identifier in base64url.
        id: String = "id",
        /// The credential identifier in base64url, again.
        raw_id: String = "rawId",
        /// Must be `public-key`.
        kind: String = "type",
        /// The response of the authenticator.
        response: AssertionResponse = "response",
    }
}

webauthn! {
    /// The response of the authenticator: `AuthenticatorAssertionResponseJSON` (PKY-10).
    #[derive(Debug, Clone, Deserialize)]
    pub struct AssertionResponse {
        /// The exact bytes of the client data in base64url.
        client_data: String = "clientDataJSON",
        /// The exact bytes of the authenticator data in base64url.
        authenticator_data: String = "authenticatorData",
        /// The signature in base64url.
        signature: String = "signature",
        /// The user handle in base64url. The server refuses an assertion without it.
        #[serde(default)]
        user_handle: Option<String> = "userHandle" absent,
    }
}

described! {
    /// A passkey of the user (PKY-9). It never has the public key or the credential identifier.
    #[derive(Debug, Clone, Serialize)]
    pub struct PasskeyOutput {
        /// The identifier of the passkey.
        pub id: PasskeyId,
        /// The name of the passkey.
        pub name: String,
        /// The COSE identifier of the algorithm (PKY-2).
        pub algorithm: i32,
        /// `post_quantum` or `classical` (PKY-3).
        pub strength: String,
        /// The backup-eligible flag (PKY-4).
        pub backup_eligible: bool,
        /// The backed-up flag of the last accepted use (PKY-4).
        pub backed_up: bool,
        /// The time of the registration.
        pub created_at: Timestamp,
        /// The time of the last accepted use.
        pub last_used_at: Option<Timestamp>,
    }
}

impl From<StoredPasskey> for PasskeyOutput {
    fn from(passkey: StoredPasskey) -> Self {
        Self {
            id: passkey.id,
            name: passkey.name,
            algorithm: passkey.algorithm,
            strength: strength(passkey.algorithm).to_owned(),
            backup_eligible: passkey.backup_eligible,
            backed_up: passkey.backed_up,
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
        }
    }
}

/// Gives the strength of the algorithm `algorithm` (PKY-2, PKY-3).
pub(crate) fn strength(algorithm: i32) -> &'static str {
    match algorithm {
        -50..=-48 => "post_quantum",
        _ => "classical",
    }
}

described! {
    /// The output of `GET /v1/passkeys` (PKY-9).
    #[derive(Debug, Clone, Serialize)]
    pub struct PasskeyList {
        /// The passkeys of the user. The first registered passkey is first.
        pub passkeys: Vec<PasskeyOutput>,
    }
}

described! {
    /// The input of `PATCH /v1/passkeys/{id}` (PKY-9).
    #[derive(Debug, Clone, Deserialize)]
    pub struct RenameInput {
        /// The identifier of the passkey.
        pub id: String,
        /// The new name: 1 to 64 characters.
        pub name: String,
    }
}

described! {
    /// The path of `DELETE /v1/passkeys/{id}`.
    #[derive(Debug, Clone, Deserialize)]
    pub struct IdInput {
        /// The identifier of the passkey.
        pub id: String,
    }
}

/// The token of a link in a JSON input (PKY-13). The text goes into the secret type at once, and
/// its `Debug` form does not show it.
pub struct LinkToken(pub(crate) Secret<String>);

impl core::fmt::Debug for LinkToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for LinkToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Secret::new(text)))
    }
}

impl Describe for LinkToken {
    fn describe() -> Schema {
        Schema::String
    }
}

described! {
    /// The input of `POST /v1/sign-up/passkey/options` (PKY-13).
    #[derive(Debug, Deserialize)]
    pub struct SignUpOptionsInput {
        /// The `pqc_` token of the sign-up link (CRD-4).
        pub token: LinkToken,
    }
}

described! {
    /// The input of `POST /v1/sign-up/passkey/verify` (PKY-13).
    #[derive(Debug, Deserialize)]
    pub struct SignUpVerifyInput {
        /// The `pqc_` token of the sign-up link (CRD-4).
        pub token: LinkToken,
        /// The response of the browser in the JSON form of WebAuthn.
        pub credential: RegistrationCredential,
        /// The name of the passkey: 1 to 64 characters. The default is `Passkey`.
        #[serde(default)]
        pub name: Option<String>,
    }
}

described! {
    /// The output of `POST /v1/sign-up/passkey/verify`: the new user, and optionally a sign-in
    /// result (PKY-13, API-7).
    #[derive(Debug, Serialize)]
    pub struct SignUpVerifyOutput {
        /// The status.
        pub status: SignUpStatus,
        /// The new user.
        pub user: UserView,
        /// The session, for a complete sign-in. The token is never here.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub session: Option<SessionView>,
        /// The challenge, for a sign-in that must have a further factor.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub challenge: Option<ChallengeView>,
        /// The organization that the user joined with the invitation of the sign-up (ORG-3).
        #[serde(skip_serializing_if = "Option::is_none")]
        pub organization_id: Option<OrganizationId>,
    }
}

/// The status of a sign-up with a passkey (PKY-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignUpStatus {
    /// The user exists, and there is no session (CRD-4).
    Verified,
    /// The user exists, and the kernel issued a session.
    Complete,
    /// The user exists, and the user must answer a challenge.
    ChallengeRequired,
}

impl Describe for SignUpStatus {
    fn describe() -> Schema {
        Schema::String
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pky_3_an_ml_dsa_passkey_has_the_post_quantum_strength() {
        for algorithm in [-48, -49, -50] {
            assert_eq!(strength(algorithm), "post_quantum");
        }
        for algorithm in [-7, -8] {
            assert_eq!(strength(algorithm), "classical");
        }
    }
}
