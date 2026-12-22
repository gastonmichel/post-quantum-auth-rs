//! Identifiers, newtypes, timestamps, secrets and error codes of pqauth.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod email;
mod error_code;
mod id;
mod principal;
mod secret;
mod text_serde;
mod timestamp;

pub use email::Email;
pub use error_code::{ErrorCategory, ErrorCode};
pub use id::{
    ApiKeyId, ChallengeId, DeviceId, EnrollmentId, IdError, IdentityId, InvitationId, MessageId,
    OAuthClientId, OAuthConsentId, OAuthGrantId, OAuthResourceId, OrganizationId, PasskeyId,
    PrincipalId, RecoveryCodeId, SessionId, UserId,
};
pub use principal::{PrincipalKind, PrincipalKindError};
pub use secret::Secret;
pub use timestamp::{Timestamp, TimestampError};

#[cfg(test)]
mod test_rng;
