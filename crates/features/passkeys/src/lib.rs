//! Passkeys for pqauth: a small WebAuthn relying party that asks for ML-DSA credentials first
//! (PKY-1 to PKY-8).
//!
//! The parsers and the checks of the two ceremonies are pure functions: they read no clock, no
//! entropy and no store. The module [`store`] has the repository trait.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod assertion;
pub mod attestation_object;
pub mod authenticator_data;
mod classical;
pub mod client_data;
mod config;
pub mod cose_key;
mod error;
mod feature;
mod manage;
mod registration;
mod second_factor;
mod sign_in;
mod sign_up;
pub mod store;
mod support;
mod types;

pub use config::{PasskeysConfig, UserVerification};
pub use error::PasskeyError;
pub use feature::{
    DeletePasskey, ListPasskeys, PasskeyFactorOptions, PasskeySignInOptions, PasskeySignInVerify,
    PasskeyStepUpOptions, PasskeysFeature, RegistrationOptions, RegistrationVerify, RenamePasskey,
    SignUpOptions, SignUpVerify,
};
pub use types::{
    AssertionCredential, AssertionResponse, AttestationResponse, AuthenticatorSelection,
    CreationOptions, CredentialDescriptor, CredentialParameters, CredentialProperties,
    ExtensionResults, Extensions, IdInput, PasskeyList, PasskeyOutput, PasskeySignInInput,
    PasskeySignInOptionsInput, RegistrationCredential, RelyingPartyEntity, RenameInput,
    RequestOptions, SignUpOptionsInput, SignUpStatus, SignUpVerifyInput, SignUpVerifyOutput,
    UserEntity, VerifyInput,
};

/// The two ceremonies of WebAuthn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    /// Registration: the authenticator creates a credential (`webauthn.create`).
    Registration,
    /// Authentication: the authenticator signs an assertion (`webauthn.get`).
    Assertion,
}
