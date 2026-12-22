//! The conversions between the domain types and the SQLite types (STO-2, STO-4, STO-13).
//!
//! An identifier is TEXT, a time is INTEGER Unix microseconds, a digest is BLOB, and a
//! boolean is INTEGER 0 or 1 (STO-4). A value from a row that does not convert is
//! [`StoreError::InvalidRow`], not a panic.

use core::fmt::Display;
use core::net::IpAddr;
use core::str::FromStr;

use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::Timestamp;

/// Gives the TEXT value of an identifier of pqauth-types: the lowercase UUID form.
pub(crate) fn text<T: Display>(id: T) -> String {
    id.to_string()
}

/// Reads an identifier from a TEXT column. The type validates the `UUIDv7` form.
pub(crate) fn id<T: FromStr>(value: &str) -> Result<T, StoreError> {
    value.parse().map_err(|_| StoreError::InvalidRow)
}

/// Reads a time from an INTEGER column of Unix microseconds.
pub(crate) fn timestamp(value: i64) -> Result<Timestamp, StoreError> {
    Timestamp::from_unix_micros(value).map_err(|_| StoreError::InvalidRow)
}

/// Reads a time from a nullable INTEGER column.
pub(crate) fn optional_timestamp(value: Option<i64>) -> Result<Option<Timestamp>, StoreError> {
    value.map(timestamp).transpose()
}

/// Gives the INTEGER value of a nullable time.
pub(crate) fn optional_micros(value: Option<Timestamp>) -> Option<i64> {
    value.map(Timestamp::unix_micros)
}

/// Reads a digest of 32 bytes from a BLOB column.
pub(crate) fn digest(value: &[u8]) -> Result<TokenDigest, StoreError> {
    let bytes: [u8; 32] = value.try_into().map_err(|_| StoreError::InvalidRow)?;
    Ok(TokenDigest::from_bytes(bytes))
}

/// Gives the TEXT value of a client address (STO-13).
pub(crate) fn ip_text(value: Option<IpAddr>) -> Option<String> {
    value.map(|address| address.to_string())
}

/// Reads a client address from a TEXT column (STO-13).
pub(crate) fn ip(value: Option<String>) -> Result<Option<IpAddr>, StoreError> {
    value
        .map(|text| text.parse().map_err(|_| StoreError::InvalidRow))
        .transpose()
}

/// Reads a boolean from an INTEGER column. Only 0 and 1 are booleans.
pub(crate) fn flag(value: i64) -> Result<bool, StoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::InvalidRow),
    }
}

/// Reads the deny mark of a challenge (SES-11, STO-3). A mark that is not 0 is `true`. A
/// different program can write a corrupt mark. Then the kernel reads a deny, and no sign-in
/// completes with the challenge.
pub(crate) fn deny_mark(value: i64) -> bool {
    value != 0
}

/// Reads a small number from an INTEGER column.
pub(crate) fn small(value: i64) -> Result<u8, StoreError> {
    u8::try_from(value).map_err(|_| StoreError::InvalidRow)
}

/// Reads a count from an INTEGER column.
pub(crate) fn count(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::InvalidRow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_types::UserId;

    #[test]
    fn sto_4_an_identifier_converts_to_text_and_back() {
        let at = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
        let user = UserId::new(at, [7; 10]).unwrap();
        let value = text(user);
        assert_eq!(value.len(), 36);
        assert_eq!(value, value.to_lowercase());
        assert_eq!(id::<UserId>(&value), Ok(user));
    }

    #[test]
    fn sto_2_a_text_that_is_not_a_uuidv7_is_an_invalid_row() {
        assert_eq!(
            id::<UserId>("00000000-0000-0000-0000-000000000000"),
            Err(StoreError::InvalidRow)
        );
        assert_eq!(id::<UserId>("x"), Err(StoreError::InvalidRow));
    }

    #[test]
    fn sto_4_a_time_converts_to_unix_micros_and_back_exactly() {
        for micros in [
            Timestamp::MIN_MICROS,
            -1,
            0,
            1_796_460_191_000_001,
            Timestamp::MAX_MICROS,
        ] {
            let value = Timestamp::from_unix_micros(micros).unwrap();
            assert_eq!(timestamp(value.unix_micros()), Ok(value));
        }
        assert_eq!(
            timestamp(Timestamp::MAX_MICROS + 1),
            Err(StoreError::InvalidRow)
        );
        assert_eq!(optional_timestamp(None), Ok(None));
        assert_eq!(optional_micros(None), None);
    }

    #[test]
    fn sto_2_a_digest_that_is_not_32_bytes_is_an_invalid_row() {
        assert!(digest(&[1; 32]).is_ok());
        assert_eq!(digest(&[1; 31]).err(), Some(StoreError::InvalidRow));
    }

    #[test]
    fn sto_13_the_text_of_an_address_reads_back() {
        for address in [
            IpAddr::from([192, 0, 2, 7]),
            IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
        ] {
            assert_eq!(ip(ip_text(Some(address))), Ok(Some(address)));
        }
        assert_eq!(ip(None), Ok(None));
        assert_eq!(
            ip(Some("192.0.2.0/24".to_owned())),
            Err(StoreError::InvalidRow)
        );
    }

    #[test]
    fn sto_4_only_0_and_1_are_booleans() {
        assert_eq!(flag(0), Ok(false));
        assert_eq!(flag(1), Ok(true));
        assert_eq!(flag(2), Err(StoreError::InvalidRow));
        assert_eq!(flag(-1), Err(StoreError::InvalidRow));
    }

    #[test]
    fn sto_13_a_number_out_of_the_range_of_the_domain_type_is_an_invalid_row() {
        assert_eq!(small(2), Ok(2));
        assert_eq!(small(-1), Err(StoreError::InvalidRow));
        assert_eq!(small(256), Err(StoreError::InvalidRow));
        assert_eq!(count(-1), Err(StoreError::InvalidRow));
        assert_eq!(count(i64::from(u32::MAX) + 1), Err(StoreError::InvalidRow));
    }
}
