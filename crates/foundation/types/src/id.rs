//! The identifier types (STO-5) and their text form (API-2).
//!
//! Each identifier is an RFC 9562 `UUIDv7` in a different newtype. Thus the code
//! cannot use a `UserId` where it must use a `SessionId`. To add an identifier
//! type, add one line to the `identifiers!` call at the end of this file.

use core::fmt;
use core::str::FromStr;

use uuid::{Builder, Uuid, Variant, Version};

use crate::Timestamp;

fn new_v7(created: Timestamp, random: [u8; 10]) -> Result<Uuid, IdError> {
    let millis = u64::try_from(created.unix_micros().div_euclid(1_000))
        .map_err(|_| IdError::BeforeUnixEpoch)?;
    Ok(Builder::from_unix_timestamp_millis(millis, &random).into_uuid())
}

fn parse_v7(text: &str) -> Result<Uuid, IdError> {
    let value = Uuid::try_parse(text).map_err(|_| IdError::Malformed)?;
    let mut canonical = Uuid::encode_buffer();
    let is_canonical = value.hyphenated().encode_lower(&mut canonical) == text;
    if is_canonical
        && value.get_version() == Some(Version::SortRand)
        && value.get_variant() == Variant::RFC4122
    {
        Ok(value)
    } else {
        Err(IdError::Malformed)
    }
}

macro_rules! identifiers {
    ($($(#[$doc:meta])* $name:ident;)+) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Makes an identifier from the time of creation and 10 random bytes.
            ///
            /// The identifier keeps the time in milliseconds and 74 of the 80
            /// random bits. The caller gets the time from the clock port and
            /// the bytes from the entropy port.
            ///
            /// # Errors
            ///
            /// Returns [`IdError::BeforeUnixEpoch`] if `created` is before
            /// 1970-01-01T00:00:00Z. A `UUIDv7` cannot hold such a time.
            pub fn new(created: Timestamp, random: [u8; 10]) -> Result<Self, IdError> {
                new_v7(created, random).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0.hyphenated(), f)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                parse_v7(text).map(Self)
            }
        }

        crate::text_serde::text_serde!($name, "a UUIDv7 in lowercase form with hyphens");
    )+};
}

/// The error of an identifier operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdError {
    /// The text is not a `UUIDv7` in lowercase form with hyphens.
    Malformed,
    /// The time of creation is before the Unix epoch.
    BeforeUnixEpoch,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the identifier is not a UUIDv7 in lowercase form with hyphens",
            Self::BeforeUnixEpoch => "the time of the identifier is before the Unix epoch",
        })
    }
}

impl std::error::Error for IdError {}

identifiers! {
    /// The identifier of a user.
    UserId;
    /// The identifier of a session.
    SessionId;
    /// The identifier of a challenge.
    ChallengeId;
    /// The identifier of a known device.
    DeviceId;
    /// The identifier of an email message. It does not change on a retry (ADP-20).
    MessageId;
    /// The identifier of a principal: an owner of data (STO-20).
    PrincipalId;
    /// The identifier of a recovery code row (TFA-4).
    RecoveryCodeId;
    /// The identifier of one TOTP enrollment (TFA-3).
    EnrollmentId;
    /// The identifier of a provider identity that is linked to a user (OAC-5).
    IdentityId;
    /// The identifier of an API key (AKY-1).
    ApiKeyId;
    /// The identifier of an organization (ORG-1).
    OrganizationId;
    /// The identifier of an invitation to an organization (ORG-3).
    InvitationId;
    /// The identifier of a client of the OAuth provider: the `client_id` (OAP-11).
    OAuthClientId;
    /// The identifier of the row of a resource of the OAuth provider (OAP-11).
    OAuthResourceId;
    /// The identifier of a consent of a user for a client of the OAuth provider (OAP-7).
    OAuthConsentId;
    /// The identifier of a grant of the OAuth provider: the tokens of one code (OAP-12).
    OAuthGrantId;
    /// The identifier of a passkey row (PKY-4).
    PasskeyId;
}

/// The identifier of a user is the identifier of its principal (STO-20).
impl From<UserId> for PrincipalId {
    fn from(user: UserId) -> Self {
        Self(user.0)
    }
}

/// The identifier of an organization is the identifier of its principal (STO-20).
impl From<OrganizationId> for PrincipalId {
    fn from(organization: OrganizationId) -> Self {
        Self(organization.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use core::fmt::{Debug, Display};
    use core::str::FromStr;

    const CASES: usize = 10_000;

    fn random_id<T>(rng: &mut TestRng, new: fn(Timestamp, [u8; 10]) -> Result<T, IdError>) -> T {
        let micros = rng.in_range(0, Timestamp::MAX_MICROS);
        let created = Timestamp::from_unix_micros(micros).unwrap();
        new(created, rng.bytes()).unwrap()
    }

    fn assert_text_round_trip<T>(seed: u64, new: fn(Timestamp, [u8; 10]) -> Result<T, IdError>)
    where
        T: Display + FromStr<Err = IdError> + PartialEq + Debug,
    {
        let mut rng = TestRng::with_seed(seed);
        for _ in 0..CASES {
            let id = random_id(&mut rng, new);
            let text = id.to_string();
            assert_eq!(text.parse::<T>(), Ok(id), "text: {text}");
        }
    }

    #[test]
    fn sto_5_each_identifier_survives_a_round_trip_through_its_text_form() {
        assert_text_round_trip(0x5EED_0501, UserId::new);
        assert_text_round_trip(0x5EED_0502, SessionId::new);
        assert_text_round_trip(0x5EED_0503, ChallengeId::new);
        assert_text_round_trip(0x5EED_0504, DeviceId::new);
    }

    fn assert_json_round_trip<T>(seed: u64, new: fn(Timestamp, [u8; 10]) -> Result<T, IdError>)
    where
        T: Display + serde::Serialize + serde::de::DeserializeOwned + PartialEq + Debug,
    {
        let mut rng = TestRng::with_seed(seed);
        for _ in 0..CASES {
            let id = random_id(&mut rng, new);
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, format!("\"{id}\""));
            assert_eq!(
                serde_json::from_str::<T>(&json).unwrap(),
                id,
                "json: {json}"
            );
        }
    }

    #[test]
    fn api_2_each_identifier_survives_a_round_trip_through_json() {
        assert_json_round_trip(0x5EED_0201, UserId::new);
        assert_json_round_trip(0x5EED_0202, SessionId::new);
        assert_json_round_trip(0x5EED_0203, ChallengeId::new);
        assert_json_round_trip(0x5EED_0204, DeviceId::new);
    }

    #[test]
    fn api_2_malformed_identifier_in_json_is_refused() {
        for json in ["\"0193A5E2-7C3B-7D4E-8F1A-2B3C4D5E6F70\"", "42", "null"] {
            assert!(
                serde_json::from_str::<UserId>(json).is_err(),
                "json: {json}"
            );
        }
    }

    #[test]
    fn sto_5_identifier_text_form_agrees_with_the_example() {
        let text = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";
        assert_eq!(text.parse::<UserId>().unwrap().to_string(), text);
    }

    #[test]
    fn sto_5_identifier_keeps_the_time_in_milliseconds_and_the_version_7() {
        let created = Timestamp::from_unix_micros(0x0193_a5e2_7c3b * 1_000 + 999).unwrap();
        let id = UserId::new(created, [0xFF; 10]).unwrap();
        assert_eq!(id.to_string(), "0193a5e2-7c3b-7fff-bfff-ffffffffffff");
        let id = UserId::new(created, [0x00; 10]).unwrap();
        assert_eq!(id.to_string(), "0193a5e2-7c3b-7000-8000-000000000000");
    }

    #[test]
    fn sto_5_identifier_before_the_unix_epoch_is_refused() {
        let created = Timestamp::from_unix_micros(-1).unwrap();
        assert_eq!(UserId::new(created, [0; 10]), Err(IdError::BeforeUnixEpoch));
    }

    #[test]
    fn api_2_malformed_identifier_is_refused() {
        let table = [
            "",
            "0193A5E2-7C3B-7D4E-8F1A-2B3C4D5E6F70",
            "0193a5e27c3b7d4e8f1a2b3c4d5e6f70",
            "{0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70}",
            "urn:uuid:0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70",
            "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f7",
            "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f700",
            " 0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70",
            "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6g70",
            "0193a5e2-7c3b-4d4e-8f1a-2b3c4d5e6f70",
            "0193a5e2-7c3b-8d4e-8f1a-2b3c4d5e6f70",
            "0193a5e2-7c3b-7d4e-cf1a-2b3c4d5e6f70",
            "0193a5e2-7c3b-7d4e-0f1a-2b3c4d5e6f70",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ];
        for text in table {
            assert_eq!(
                text.parse::<UserId>(),
                Err(IdError::Malformed),
                "text: {text:?}"
            );
        }
    }

    #[test]
    fn sto_20_a_principal_identifier_is_an_identifier_with_a_text_form() {
        assert_text_round_trip(0x5EED_2003, PrincipalId::new);
        assert_json_round_trip(0x5EED_2004, PrincipalId::new);
    }

    #[test]
    fn sto_20_a_user_identifier_converts_to_the_principal_identifier_with_the_same_value() {
        let text = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";
        let user: UserId = text.parse().unwrap();
        let principal = PrincipalId::from(user);
        assert_eq!(principal.to_string(), text);
        assert_eq!(principal, text.parse::<PrincipalId>().unwrap());
    }

    #[test]
    fn adp_20_a_message_identifier_is_an_identifier_with_a_text_form() {
        assert_text_round_trip(0x5EED_2001, MessageId::new);
        assert_json_round_trip(0x5EED_2002, MessageId::new);
    }

    #[test]
    fn oac_5_an_identity_identifier_is_an_identifier_with_a_text_form() {
        assert_text_round_trip(0x5EED_3001, IdentityId::new);
        assert_json_round_trip(0x5EED_3002, IdentityId::new);
    }

    #[test]
    fn aky_1_an_api_key_identifier_is_an_identifier_with_a_text_form() {
        assert_text_round_trip(0x5EED_4001, ApiKeyId::new);
        assert_json_round_trip(0x5EED_4002, ApiKeyId::new);
    }

    #[test]
    fn pky_4_a_passkey_identifier_is_an_identifier_with_a_text_form() {
        assert_text_round_trip(0x5EED_7001, PasskeyId::new);
        assert_json_round_trip(0x5EED_7002, PasskeyId::new);
    }

    #[test]
    fn org_1_an_organization_identifier_is_an_identifier_with_a_text_form() {
        assert_text_round_trip(0x5EED_6001, OrganizationId::new);
        assert_json_round_trip(0x5EED_6002, OrganizationId::new);
    }

    #[test]
    fn oap_11_the_identifiers_of_a_client_and_a_resource_have_a_text_form() {
        assert_text_round_trip(0x5EED_7001, OAuthClientId::new);
        assert_json_round_trip(0x5EED_7002, OAuthClientId::new);
        assert_text_round_trip(0x5EED_7003, OAuthResourceId::new);
        assert_json_round_trip(0x5EED_7004, OAuthResourceId::new);
    }

    #[test]
    fn oap_7_the_identifier_of_a_consent_has_a_text_form() {
        assert_text_round_trip(0x5EED_7005, OAuthConsentId::new);
        assert_json_round_trip(0x5EED_7006, OAuthConsentId::new);
    }

    #[test]
    fn oap_12_the_identifier_of_a_grant_has_a_text_form() {
        assert_text_round_trip(0x5EED_7007, OAuthGrantId::new);
        assert_json_round_trip(0x5EED_7008, OAuthGrantId::new);
    }

    #[test]
    fn sto_20_an_organization_identifier_converts_to_the_principal_identifier_with_the_same_value()
    {
        let text = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";
        let organization: OrganizationId = text.parse().unwrap();
        assert_eq!(PrincipalId::from(organization), text.parse().unwrap());
    }
}
