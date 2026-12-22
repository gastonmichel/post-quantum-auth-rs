//! The authenticator data: a fixed binary layout (WebAuthn, section 6.1) (PKY-1, PKY-4).
//!
//! The layout is the relying-party id hash (32 bytes), the flags (1 byte) and the signature
//! counter (4 bytes, big-endian). The attested credential data follows if the flag AT is set.
//! The extension data follows if the flag ED is set. pqauth does not decode the extension data
//! (PKY-5).

use pqauth_codec::cbor;
use pqauth_crypto::digest::sha256;

use crate::PasskeyError;
use crate::store::{MAX_CREDENTIAL_ID_LEN, MIN_CREDENTIAL_ID_LEN};

/// The flags and the signature counter of authenticator data that passed the checks.
///
/// The user-presence flag is always set: the parser refuses data without it (PKY-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatorData {
    flags: u8,
    sign_count: u32,
}

impl AuthenticatorData {
    /// True if the authenticator verified the user (flag UV).
    #[must_use]
    pub fn user_verified(&self) -> bool {
        self.flags & UV != 0
    }

    /// True if the credential is backup eligible (flag BE).
    #[must_use]
    pub fn backup_eligible(&self) -> bool {
        self.flags & BE != 0
    }

    /// True if the credential is backed up (flag BS).
    #[must_use]
    pub fn backed_up(&self) -> bool {
        self.flags & BS != 0
    }

    /// The signature counter.
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }
}

/// The attested credential data of a registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestedCredential<'a> {
    aaguid: [u8; 16],
    credential_id: &'a [u8],
    public_key: &'a [u8],
}

impl<'a> AttestedCredential<'a> {
    /// The AAGUID of the authenticator model.
    #[must_use]
    pub fn aaguid(&self) -> &[u8; 16] {
        &self.aaguid
    }

    /// The credential id: 1 to 1,023 bytes (PKY-1).
    #[must_use]
    pub fn credential_id(&self) -> &'a [u8] {
        self.credential_id
    }

    /// The exact bytes of the COSE public key. [`crate::cose_key::parse`] reads them.
    #[must_use]
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }
}

/// The flag UP: the user is present.
const UP: u8 = 0x01;
/// The flag UV: the user is verified.
const UV: u8 = 0x04;
/// The flag BE: the credential is backup eligible.
const BE: u8 = 0x08;
/// The flag BS: the credential is backed up.
const BS: u8 = 0x10;

/// The flag AT: attested credential data follows.
const AT: u8 = 0x40;
/// The flag ED: extension data follows.
const ED: u8 = 0x80;

/// Parses and checks the authenticator data of a registration.
///
/// # Errors
///
/// A [`PasskeyError`] for the first check that fails.
pub fn parse_registration<'a>(
    bytes: &'a [u8],
    rp_id: &str,
) -> Result<(AuthenticatorData, AttestedCredential<'a>), PasskeyError> {
    let (data, rest) = fixed_part(bytes, rp_id)?;
    if data.flags & AT == 0 {
        return Err(PasskeyError::MissingAttestedCredential);
    }
    let (aaguid, rest) = split::<16>(rest)?;
    let (length, rest) = split::<2>(rest)?;
    let length = usize::from(u16::from_be_bytes(length));
    if !(MIN_CREDENTIAL_ID_LEN..=MAX_CREDENTIAL_ID_LEN).contains(&length) {
        return Err(PasskeyError::InvalidCredentialIdLength);
    }
    let (Some(credential_id), Some(rest)) = (rest.get(..length), rest.get(length..)) else {
        return Err(PasskeyError::TruncatedAuthenticatorData);
    };
    let (key, rest) =
        cbor::decode_prefix(rest).map_err(|_| PasskeyError::MalformedCredentialPublicKey)?;
    extensions(data.flags, rest)?;
    let credential = AttestedCredential {
        aaguid,
        credential_id,
        public_key: key.bytes(),
    };
    Ok((data, credential))
}

/// Parses and checks the authenticator data of an assertion.
///
/// # Errors
///
/// A [`PasskeyError`] for the first check that fails.
pub fn parse_assertion(bytes: &[u8], rp_id: &str) -> Result<AuthenticatorData, PasskeyError> {
    let (data, rest) = fixed_part(bytes, rp_id)?;
    if data.flags & AT != 0 {
        return Err(PasskeyError::UnexpectedAttestedCredential);
    }
    extensions(data.flags, rest)?;
    Ok(data)
}

/// Reads and checks the 37 bytes of the fixed part, and gives the bytes after it.
fn fixed_part<'a>(
    bytes: &'a [u8],
    rp_id: &str,
) -> Result<(AuthenticatorData, &'a [u8]), PasskeyError> {
    let (rp_id_hash, rest) = split::<32>(bytes)?;
    let ([flags], rest) = split::<1>(rest)?;
    let (sign_count, rest) = split::<4>(rest)?;
    if rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err(PasskeyError::WrongRpIdHash);
    }
    if flags & UP == 0 {
        return Err(PasskeyError::UserNotPresent);
    }
    if flags & BS != 0 && flags & BE == 0 {
        return Err(PasskeyError::BackedUpWithoutEligibility);
    }
    let data = AuthenticatorData {
        flags,
        sign_count: u32::from_be_bytes(sign_count),
    };
    Ok((data, rest))
}

/// Checks the bytes after the credential data: the extension data if the flag ED is set, and
/// no byte if it is not set. pqauth does not decode the extension data (PKY-5).
fn extensions(flags: u8, rest: &[u8]) -> Result<(), PasskeyError> {
    match (flags & ED != 0, rest.is_empty()) {
        (true, true) => Err(PasskeyError::MissingExtensionData),
        (false, false) => Err(PasskeyError::TrailingAuthenticatorData),
        _ => Ok(()),
    }
}

/// Splits `N` bytes from the start of `bytes`.
fn split<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8]), PasskeyError> {
    let (Some(head), Some(rest)) = (bytes.get(..N), bytes.get(N..)) else {
        return Err(PasskeyError::TruncatedAuthenticatorData);
    };
    let head = head
        .try_into()
        .map_err(|_| PasskeyError::TruncatedAuthenticatorData)?;
    Ok((head, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RP_ID: &str = "example.org";
    /// A COSE key with the AKP layout and a short public key. The parser of the authenticator
    /// data finds only the end of the item.
    const KEY: [u8; 9] = [0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x41, 0xaa];
    const AAGUID: [u8; 16] = [7; 16];
    /// A credential id with the minimum length (PKY-1).
    const ID: [u8; MIN_CREDENTIAL_ID_LEN] = [1; MIN_CREDENTIAL_ID_LEN];

    fn head(flags: u8, count: u32) -> Vec<u8> {
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend(count.to_be_bytes());
        data
    }

    fn registration(flags: u8, id: &[u8], key: &[u8], after: &[u8]) -> Vec<u8> {
        let mut data = head(flags | AT, 9);
        data.extend(AAGUID);
        data.extend(u16::try_from(id.len()).unwrap().to_be_bytes());
        data.extend(id);
        data.extend(key);
        data.extend(after);
        data
    }

    #[test]
    fn pky_4_registration_gives_the_flags_the_counter_and_the_attested_credential() {
        let data = registration(UP | UV | BE | BS, &ID, &KEY, &[]);
        let (flags, credential) = parse_registration(&data, RP_ID).unwrap();
        assert!(flags.user_verified());
        assert!(flags.backup_eligible());
        assert!(flags.backed_up());
        assert_eq!(flags.sign_count(), 9);
        assert_eq!(credential.aaguid(), &AAGUID);
        assert_eq!(credential.credential_id(), &ID);
        assert_eq!(credential.public_key(), &KEY);

        let data = registration(UP, &ID, &KEY, &[]);
        let (flags, _) = parse_registration(&data, RP_ID).unwrap();
        assert!(!flags.user_verified());
        assert!(!flags.backup_eligible());
        assert!(!flags.backed_up());
    }

    #[test]
    fn pky_4_an_assertion_gives_the_flags_and_the_counter() {
        let data = head(UP | UV, 0x0102_0304);
        let flags = parse_assertion(&data, RP_ID).unwrap();
        assert!(flags.user_verified());
        assert_eq!(flags.sign_count(), 0x0102_0304);
    }

    #[test]
    fn pky_4_a_different_rp_id_hash_is_refused() {
        let data = head(UP, 0);
        assert_eq!(
            parse_assertion(&data, "example.com"),
            Err(PasskeyError::WrongRpIdHash)
        );
        let data = registration(UP, &[1], &KEY, &[]);
        assert_eq!(
            parse_registration(&data, "EXAMPLE.org"),
            Err(PasskeyError::WrongRpIdHash)
        );
    }

    #[test]
    fn pky_4_the_user_presence_flag_must_be_set() {
        assert_eq!(
            parse_assertion(&head(UV, 0), RP_ID),
            Err(PasskeyError::UserNotPresent)
        );
        let data = registration(UV, &[1], &KEY, &[]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::UserNotPresent)
        );
    }

    #[test]
    fn pky_4_a_credential_that_is_backed_up_but_not_backup_eligible_is_refused() {
        assert_eq!(
            parse_assertion(&head(UP | BS, 0), RP_ID),
            Err(PasskeyError::BackedUpWithoutEligibility)
        );
        let data = registration(UP | BS, &[1], &KEY, &[]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::BackedUpWithoutEligibility)
        );
        assert!(parse_assertion(&head(UP | BE, 0), RP_ID).is_ok());
    }

    #[test]
    fn pky_4_registration_must_have_attested_credential_data() {
        assert_eq!(
            parse_registration(&head(UP, 0), RP_ID),
            Err(PasskeyError::MissingAttestedCredential)
        );
    }

    #[test]
    fn pky_4_an_assertion_must_not_contain_credential_data() {
        let data = registration(UP, &[1], &KEY, &[]);
        assert_eq!(
            parse_assertion(&data, RP_ID),
            Err(PasskeyError::UnexpectedAttestedCredential)
        );
    }

    #[test]
    fn pky_1_the_credential_id_has_16_to_1023_bytes() {
        for len in [16, 1023] {
            let data = registration(UP, &vec![0x55; len], &KEY, &[]);
            let (_, credential) = parse_registration(&data, RP_ID).unwrap();
            assert_eq!(credential.credential_id().len(), len);
        }
        for len in [0, 1, 15, 1024, 0xffff] {
            let data = registration(UP, &vec![0x55; len], &KEY, &[]);
            assert_eq!(
                parse_registration(&data, RP_ID),
                Err(PasskeyError::InvalidCredentialIdLength),
                "{len}"
            );
        }
    }

    #[test]
    fn pky_1_data_shorter_than_a_length_that_it_gives_is_refused() {
        for len in 0..37 {
            assert_eq!(
                parse_assertion(&head(UP, 0)[..len], RP_ID),
                Err(PasskeyError::TruncatedAuthenticatorData),
                "{len}"
            );
        }
        let data = registration(UP, &ID, &[], &[]);
        // The fixed part, the AAGUID, the length, and fewer bytes than the length gives.
        for len in 37..data.len() {
            assert_eq!(
                parse_registration(&data[..len], RP_ID),
                Err(PasskeyError::TruncatedAuthenticatorData),
                "{len}"
            );
        }
    }

    #[test]
    fn pky_5_the_end_of_the_cose_key_comes_from_the_strict_decoder() {
        // No key.
        let data = registration(UP, &ID, &[], &[]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::MalformedCredentialPublicKey)
        );
        // A truncated key.
        let data = registration(UP, &ID, &KEY[..8], &[]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::MalformedCredentialPublicKey)
        );
        // A key with its map keys in an order that is not canonical.
        let key = [0xa2, 0x03, 0x38, 0x30, 0x01, 0x07];
        let data = registration(UP, &ID, &key, &[]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::MalformedCredentialPublicKey)
        );
    }

    #[test]
    fn pky_5_extension_data_follows_only_with_the_flag_ed_and_is_not_decoded() {
        // A boolean is a type that the decoder refuses. pqauth does not decode these bytes.
        let data = registration(UP | ED, &ID, &KEY, &[0xa1, 0x01, 0xf5]);
        let (_, credential) = parse_registration(&data, RP_ID).unwrap();
        assert_eq!(credential.public_key(), &KEY);
        let mut data = head(UP | ED, 0);
        data.push(0xa0);
        assert!(parse_assertion(&data, RP_ID).is_ok());

        let data = registration(UP | ED, &ID, &KEY, &[]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::MissingExtensionData)
        );
        assert_eq!(
            parse_assertion(&head(UP | ED, 0), RP_ID),
            Err(PasskeyError::MissingExtensionData)
        );

        let data = registration(UP, &ID, &KEY, &[0xa0]);
        assert_eq!(
            parse_registration(&data, RP_ID),
            Err(PasskeyError::TrailingAuthenticatorData)
        );
        let mut data = head(UP, 0);
        data.push(0xa0);
        assert_eq!(
            parse_assertion(&data, RP_ID),
            Err(PasskeyError::TrailingAuthenticatorData)
        );
    }
}
