//! The conversions between the domain types and the Postgres types (STO-2, STO-4, STO-13).
//!
//! A value from a row that does not convert is [`StoreError::InvalidRow`], not a panic.

use core::fmt::Display;
use core::net::IpAddr;
use core::str::FromStr;

use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::Timestamp;
use sqlx::types::Uuid;
use time::OffsetDateTime;

/// Gives the `uuid` value of an identifier of pqauth-types.
pub(crate) fn uuid<T: Display>(id: T) -> Result<Uuid, StoreError> {
    Uuid::parse_str(&id.to_string()).map_err(|_| StoreError::InvalidRow)
}

/// Reads an identifier from a `uuid` column. The type validates the `UUIDv7` form.
pub(crate) fn id<T: FromStr>(value: Uuid) -> Result<T, StoreError> {
    value
        .hyphenated()
        .to_string()
        .parse()
        .map_err(|_| StoreError::InvalidRow)
}

/// Gives the `timestamptz` value of a time.
pub(crate) fn time(value: Timestamp) -> Result<OffsetDateTime, StoreError> {
    crate::offset_date_time(value.unix_micros()).map_err(|_| StoreError::InvalidRow)
}

/// Reads a time from a `timestamptz` column. The column has a precision of one microsecond.
pub(crate) fn timestamp(value: OffsetDateTime) -> Result<Timestamp, StoreError> {
    let nanos = value.unix_timestamp_nanos();
    let micros = i64::try_from(nanos.div_euclid(1_000)).map_err(|_| StoreError::InvalidRow)?;
    if nanos.rem_euclid(1_000) != 0 {
        return Err(StoreError::InvalidRow);
    }
    Timestamp::from_unix_micros(micros).map_err(|_| StoreError::InvalidRow)
}

/// Reads a time from a nullable `timestamptz` column.
pub(crate) fn optional_timestamp(
    value: Option<OffsetDateTime>,
) -> Result<Option<Timestamp>, StoreError> {
    value.map(timestamp).transpose()
}

/// Gives the `timestamptz` value of a nullable time.
pub(crate) fn optional_time(
    value: Option<Timestamp>,
) -> Result<Option<OffsetDateTime>, StoreError> {
    value.map(time).transpose()
}

/// Reads a digest of 32 bytes from a `bytea` column.
pub(crate) fn digest(value: &[u8]) -> Result<TokenDigest, StoreError> {
    let bytes: [u8; 32] = value.try_into().map_err(|_| StoreError::InvalidRow)?;
    Ok(TokenDigest::from_bytes(bytes))
}

/// Reads a client address from the text that `host(inet)` gives (STO-13).
pub(crate) fn ip(value: Option<String>) -> Result<Option<IpAddr>, StoreError> {
    value
        .map(|text| text.parse().map_err(|_| StoreError::InvalidRow))
        .transpose()
}

/// Reads a small number from a `smallint` column.
pub(crate) fn small(value: i16) -> Result<u8, StoreError> {
    u8::try_from(value).map_err(|_| StoreError::InvalidRow)
}

/// Reads a count from a `bigint` column.
pub(crate) fn count(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::InvalidRow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_types::UserId;

    #[test]
    fn sto_4_an_identifier_converts_to_uuid_and_back() {
        let at = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
        let user = UserId::new(at, [7; 10]).unwrap();
        let value = uuid(user).unwrap();
        assert_eq!(value.hyphenated().to_string(), user.to_string());
        assert_eq!(id::<UserId>(value), Ok(user));
    }

    #[test]
    fn sto_2_a_uuid_that_is_not_a_uuidv7_is_an_invalid_row() {
        assert_eq!(id::<UserId>(Uuid::nil()), Err(StoreError::InvalidRow));
    }

    #[test]
    fn sto_4_a_time_converts_to_timestamptz_and_back_exactly() {
        for micros in [
            Timestamp::MIN_MICROS,
            -1,
            0,
            1_796_460_191_000_001,
            Timestamp::MAX_MICROS,
        ] {
            let value = Timestamp::from_unix_micros(micros).unwrap();
            assert_eq!(timestamp(time(value).unwrap()), Ok(value));
        }
    }

    #[test]
    fn sto_4_a_time_with_nanoseconds_is_an_invalid_row() {
        let value = OffsetDateTime::from_unix_timestamp_nanos(1_500).unwrap();
        assert_eq!(timestamp(value), Err(StoreError::InvalidRow));
    }

    #[test]
    fn sto_2_a_digest_that_is_not_32_bytes_is_an_invalid_row() {
        assert!(digest(&[1; 32]).is_ok());
        assert_eq!(digest(&[1; 31]).err(), Some(StoreError::InvalidRow));
    }

    #[test]
    fn sto_13_the_host_text_of_an_address_reads_back() {
        assert_eq!(
            ip(Some("192.0.2.7".to_owned())),
            Ok(Some(IpAddr::from([192, 0, 2, 7])))
        );
        assert_eq!(
            ip(Some("2001:db8::1".to_owned())),
            Ok(Some(IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])))
        );
        assert_eq!(ip(None), Ok(None));
        assert_eq!(
            ip(Some("192.0.2.0/24".to_owned())),
            Err(StoreError::InvalidRow)
        );
    }

    #[test]
    fn sto_13_a_number_out_of_the_range_of_the_domain_type_is_an_invalid_row() {
        assert_eq!(small(2), Ok(2));
        assert_eq!(small(-1), Err(StoreError::InvalidRow));
        assert_eq!(count(-1), Err(StoreError::InvalidRow));
        assert_eq!(count(i64::from(u32::MAX) + 1), Err(StoreError::InvalidRow));
    }
}
