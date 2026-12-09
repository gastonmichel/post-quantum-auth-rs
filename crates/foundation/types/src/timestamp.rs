//! The `Timestamp` type and its RFC 3339 text form (API-2).

use core::fmt;
use core::str::FromStr;

use chrono::{DateTime, SecondsFormat, Utc};

/// A point in time in UTC, with a precision of one microsecond.
///
/// The value is a count of microseconds since the Unix epoch. The precision is
/// the same as the precision of the storage (STO-4). The text form is an
/// RFC 3339 UTC string, for example `2026-12-05T14:03:11Z` (API-2).
///
/// The type does not read the clock. The caller gives the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The first value that has an RFC 3339 form: `0000-01-01T00:00:00Z`.
    pub const MIN_MICROS: i64 = -62_167_219_200_000_000;

    /// The last value that has an RFC 3339 form: `9999-12-31T23:59:59.999999Z`.
    pub const MAX_MICROS: i64 = 253_402_300_799_999_999;

    /// Makes a timestamp from a count of microseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns [`TimestampError::OutOfRange`] if the value is not in the range
    /// [`Self::MIN_MICROS`] to [`Self::MAX_MICROS`].
    pub fn from_unix_micros(micros: i64) -> Result<Self, TimestampError> {
        if (Self::MIN_MICROS..=Self::MAX_MICROS).contains(&micros) {
            Ok(Self(micros))
        } else {
            Err(TimestampError::OutOfRange)
        }
    }

    /// Returns the count of microseconds since the Unix epoch.
    #[must_use]
    pub fn unix_micros(self) -> i64 {
        self.0
    }

    fn to_datetime(self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp_micros(self.0)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_datetime() {
            Some(value) => f.write_str(&value.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            None => Err(fmt::Error),
        }
    }
}

impl FromStr for Timestamp {
    type Err = TimestampError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let value = DateTime::parse_from_rfc3339(text).map_err(|_| TimestampError::Malformed)?;
        let nanos = value.timestamp_subsec_nanos();
        if value.offset().local_minus_utc() != 0 || nanos >= 1_000_000_000 || nanos % 1_000 != 0 {
            return Err(TimestampError::Malformed);
        }
        Self::from_unix_micros(value.timestamp_micros())
    }
}

/// The error of a timestamp operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampError {
    /// The text is not an RFC 3339 UTC timestamp that pqauth accepts.
    Malformed,
    /// The value is outside the years 0000 to 9999.
    OutOfRange,
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the timestamp is not a valid RFC 3339 UTC value",
            Self::OutOfRange => "the timestamp is outside the years 0000 to 9999",
        })
    }
}

impl std::error::Error for TimestampError {}

crate::text_serde::text_serde!(Timestamp, "an RFC 3339 UTC timestamp");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    const CASES: usize = 10_000;

    #[test]
    fn api_2_timestamp_survives_a_round_trip_through_its_text_form() {
        let mut rng = TestRng::with_seed(0x5EED_0002);
        for _ in 0..CASES {
            let micros = rng.in_range(Timestamp::MIN_MICROS, Timestamp::MAX_MICROS);
            let value = Timestamp::from_unix_micros(micros).unwrap();
            let text = value.to_string();
            assert_eq!(text.parse::<Timestamp>(), Ok(value), "text: {text}");
        }
    }

    #[test]
    fn api_2_timestamp_survives_a_round_trip_through_json() {
        let mut rng = TestRng::with_seed(0x5EED_0203);
        for _ in 0..CASES {
            let micros = rng.in_range(Timestamp::MIN_MICROS, Timestamp::MAX_MICROS);
            let value = Timestamp::from_unix_micros(micros).unwrap();
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(json, format!("\"{value}\""));
            assert_eq!(
                serde_json::from_str::<Timestamp>(&json).unwrap(),
                value,
                "json: {json}"
            );
        }
    }

    #[test]
    fn api_2_malformed_timestamp_in_json_is_refused() {
        for json in ["\"2026-12-05T15:03:11+01:00\"", "1796479391", "null"] {
            assert!(
                serde_json::from_str::<Timestamp>(json).is_err(),
                "json: {json}"
            );
        }
    }

    #[test]
    fn api_2_timestamp_text_form_agrees_with_the_examples() {
        let table = [
            (1_764_943_391_000_000, "2025-12-05T14:03:11Z"),
            (1_796_479_391_000_000, "2026-12-05T14:03:11Z"),
            (1_796_479_391_250_000, "2026-12-05T14:03:11.250Z"),
            (1_796_479_391_000_001, "2026-12-05T14:03:11.000001Z"),
            (0, "1970-01-01T00:00:00Z"),
            (Timestamp::MIN_MICROS, "0000-01-01T00:00:00Z"),
            (Timestamp::MAX_MICROS, "9999-12-31T23:59:59.999999Z"),
        ];
        for (micros, text) in table {
            let value = Timestamp::from_unix_micros(micros).unwrap();
            assert_eq!(value.to_string(), text);
            assert_eq!(text.parse::<Timestamp>(), Ok(value), "text: {text}");
        }
    }

    #[test]
    fn api_2_timestamp_outside_the_rfc_3339_years_is_out_of_range() {
        for micros in [
            Timestamp::MIN_MICROS - 1,
            Timestamp::MAX_MICROS + 1,
            i64::MIN,
            i64::MAX,
        ] {
            assert_eq!(
                Timestamp::from_unix_micros(micros),
                Err(TimestampError::OutOfRange)
            );
        }
    }

    #[test]
    fn api_2_timestamp_with_an_offset_that_is_not_utc_is_malformed() {
        for text in ["2026-12-05T15:03:11+01:00", "2026-12-05T09:03:11-05:00"] {
            assert_eq!(
                text.parse::<Timestamp>(),
                Err(TimestampError::Malformed),
                "text: {text}"
            );
        }
    }

    #[test]
    fn sto_4_timestamp_with_a_precision_finer_than_one_microsecond_is_malformed() {
        for text in [
            "2026-12-05T14:03:11.0000001Z",
            "2026-12-05T14:03:11.123456789Z",
        ] {
            assert_eq!(
                text.parse::<Timestamp>(),
                Err(TimestampError::Malformed),
                "text: {text}"
            );
        }
    }

    #[test]
    fn sto_4_timestamp_with_a_leap_second_is_malformed() {
        let text = "2016-12-31T23:59:60Z";
        assert_eq!(text.parse::<Timestamp>(), Err(TimestampError::Malformed));
    }
}
