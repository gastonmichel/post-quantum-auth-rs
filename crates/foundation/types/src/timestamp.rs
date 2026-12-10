//! The `Timestamp` type and its RFC 3339 text form (API-2).

use core::fmt;
use core::str::FromStr;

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
}

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;

/// The text form has 0, 3 or 6 fraction digits. It has the smallest of these
/// counts that keeps the value.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.0.div_euclid(MICROS_PER_SECOND);
        let fraction = self.0.rem_euclid(MICROS_PER_SECOND);
        let (year, month, day) = civil_from_days(seconds.div_euclid(SECONDS_PER_DAY));
        let second_of_day = seconds.rem_euclid(SECONDS_PER_DAY);
        let hour = second_of_day / 3_600;
        let minute = second_of_day / 60 % 60;
        let second = second_of_day % 60;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        if fraction == 0 {
            f.write_str("Z")
        } else if fraction % 1_000 == 0 {
            write!(f, ".{:03}Z", fraction / 1_000)
        } else {
            write!(f, ".{fraction:06}Z")
        }
    }
}

/// The parser accepts only `YYYY-MM-DDTHH:MM:SS[.F]Z`, with 1 to 6 fraction
/// digits, an uppercase `T` and an uppercase `Z` (API-2). It refuses a leap
/// second (STO-4).
impl FromStr for Timestamp {
    type Err = TimestampError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse(text.as_bytes()).ok_or(TimestampError::Malformed)
    }
}

fn parse(bytes: &[u8]) -> Option<Timestamp> {
    let (head, rest) = bytes.split_at_checked(19)?;
    let [
        y0,
        y1,
        y2,
        y3,
        b'-',
        mo0,
        mo1,
        b'-',
        d0,
        d1,
        b'T',
        h0,
        h1,
        b':',
        mi0,
        mi1,
        b':',
        s0,
        s1,
    ] = <[u8; 19]>::try_from(head).ok()?
    else {
        return None;
    };
    let year = number(&[y0, y1, y2, y3])?;
    let month = number(&[mo0, mo1])?;
    let day = number(&[d0, d1])?;
    let hour = number(&[h0, h1])?;
    let minute = number(&[mi0, mi1])?;
    let second = number(&[s0, s1])?;
    let (&b'Z', fraction) = rest.split_last()? else {
        return None;
    };
    let micros = match fraction {
        [] => 0,
        [b'.', digits @ ..] if (1..=6).contains(&digits.len()) => {
            let mut value = number(digits)?;
            for _ in digits.len()..6 {
                value *= 10;
            }
            value
        }
        _ => return None,
    };
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let seconds =
        days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second;
    Timestamp::from_unix_micros(seconds * MICROS_PER_SECOND + micros).ok()
}

/// Reads a run of ASCII digits. A sign or a different character gives `None`.
fn number(digits: &[u8]) -> Option<i64> {
    digits.iter().try_fold(0_i64, |value, &digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + i64::from(digit - b'0'))
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Gives the count of days from 1970-01-01 to a date of the proleptic
/// Gregorian calendar. This is the `days_from_civil` algorithm of Howard Hinnant.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Gives the date of the proleptic Gregorian calendar that is `days` after
/// 1970-01-01. This is the `civil_from_days` algorithm of Howard Hinnant.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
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

    fn assert_malformed(texts: &[&str]) {
        for text in texts {
            assert_eq!(
                text.parse::<Timestamp>(),
                Err(TimestampError::Malformed),
                "text: {text:?}"
            );
        }
    }

    #[test]
    fn api_2_timestamp_text_form_agrees_with_fixed_calendar_values() {
        let table = [
            (-62_162_121_600_000_000, "0000-02-29T00:00:00Z"),
            (-62_162_035_200_000_000, "0000-03-01T00:00:00Z"),
            (-62_135_596_800_000_001, "0000-12-31T23:59:59.999999Z"),
            (-62_135_596_800_000_000, "0001-01-01T00:00:00Z"),
            (Timestamp::MIN_MICROS + 1, "0000-01-01T00:00:00.000001Z"),
            (-28_502_720_984_880_000, "1066-10-14T09:30:15.120Z"),
            (-11_670_998_400_000_000, "1600-02-29T00:00:00Z"),
            (-2_203_977_600_000_000, "1900-02-28T00:00:00Z"),
            (-2_203_891_200_000_000, "1900-03-01T00:00:00Z"),
            (-1_000_000, "1969-12-31T23:59:59Z"),
            (-1, "1969-12-31T23:59:59.999999Z"),
            (951_825_600_000_000, "2000-02-29T12:00:00Z"),
            (1_709_251_199_999_999, "2024-02-29T23:59:59.999999Z"),
            (1_769_817_600_000_000, "2026-01-31T00:00:00Z"),
            (1_777_507_200_000_000, "2026-04-30T00:00:00Z"),
            (1_782_777_600_000_000, "2026-06-30T00:00:00Z"),
            (1_790_726_400_000_000, "2026-09-30T00:00:00Z"),
            (1_795_996_800_000_000, "2026-11-30T00:00:00Z"),
            (1_798_761_599_123_400, "2026-12-31T23:59:59.123400Z"),
            (2_147_483_648_000_010, "2038-01-19T03:14:08.000010Z"),
            (4_107_542_400_000_000, "2100-03-01T00:00:00Z"),
            (253_370_764_800_000_000, "9999-01-01T00:00:00Z"),
            (Timestamp::MAX_MICROS - 1, "9999-12-31T23:59:59.999998Z"),
        ];
        for (micros, text) in table {
            let value = Timestamp::from_unix_micros(micros).unwrap();
            assert_eq!(value.to_string(), text, "micros: {micros}");
            assert_eq!(text.parse::<Timestamp>(), Ok(value), "text: {text}");
        }
    }

    #[test]
    fn api_2_timestamp_with_a_day_that_the_month_does_not_have_is_malformed() {
        assert_malformed(&[
            "2025-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2024-02-30T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-09-31T00:00:00Z",
            "2026-11-31T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-13-01T00:00:00Z",
        ]);
    }

    #[test]
    fn api_2_timestamp_with_1_to_6_fraction_digits_is_accepted() {
        let value = Timestamp::from_unix_micros(1_796_479_391_250_000).unwrap();
        for text in [
            "2026-12-05T14:03:11.25Z",
            "2026-12-05T14:03:11.250Z",
            "2026-12-05T14:03:11.2500Z",
            "2026-12-05T14:03:11.25000Z",
            "2026-12-05T14:03:11.250000Z",
        ] {
            assert_eq!(text.parse::<Timestamp>(), Ok(value), "text: {text}");
        }
        let value = Timestamp::from_unix_micros(1_796_479_391_200_000).unwrap();
        assert_eq!("2026-12-05T14:03:11.2Z".parse::<Timestamp>(), Ok(value));
    }

    #[test]
    fn sto_4_timestamp_with_more_than_6_fraction_digits_is_malformed() {
        assert_malformed(&[
            "2026-12-05T14:03:11.0000000Z",
            "2026-12-05T14:03:11.2500000Z",
            "2026-12-05T14:03:11.000000000Z",
            "2026-12-05T14:03:11.0000000000Z",
        ]);
    }

    #[test]
    fn api_2_timestamp_with_a_lowercase_t_or_z_is_malformed() {
        assert_malformed(&[
            "2026-12-05t14:03:11Z",
            "2026-12-05T14:03:11z",
            "2026-12-05t14:03:11z",
        ]);
    }

    #[test]
    fn api_2_timestamp_with_a_space_in_place_of_t_is_malformed() {
        assert_malformed(&["2026-12-05 14:03:11Z", "2026-12-05 14:03:11.250Z"]);
    }

    #[test]
    fn api_2_timestamp_with_a_zero_offset_in_digits_is_malformed() {
        assert_malformed(&["2026-12-05T14:03:11+00:00", "2026-12-05T14:03:11-00:00"]);
    }

    #[test]
    fn api_2_timestamp_with_a_missing_or_extra_part_is_malformed() {
        assert_malformed(&[
            "",
            "Z",
            "2026-12-05",
            "2026-12-05T14:03Z",
            "2026-12-05T14Z",
            "2026-12-05T14:03:11",
            "2026-12-05T14:03:11.Z",
            "2026-12-05T14:03:11.250",
            "26-12-05T14:03:11Z",
            "2026-1-05T14:03:11Z",
            "2026-12-5T14:03:11Z",
            "2026-12-05T4:03:11Z",
            "2026-12-05T14:3:11Z",
            "2026-12-05T14:03:1Z",
            "+2026-12-05T14:03:11Z",
            "-0001-12-05T14:03:11Z",
            "10000-01-01T00:00:00Z",
            " 2026-12-05T14:03:11Z",
            "2026-12-05T14:03:11Z ",
            "2026-12-05T14:03:11ZZ",
            "2026/12/05T14:03:11Z",
            "2026-12-05T14.03.11Z",
            "2026-12-05T14:03:11,250Z",
            "2026-+2-05T14:03:11Z",
            "2026-12-05T14:03:+1Z",
            "2026-12-05T14:03:11.+25Z",
        ]);
    }

    #[test]
    fn api_2_timestamp_with_hour_24_or_minute_60_is_malformed() {
        assert_malformed(&[
            "2026-12-05T24:00:00Z",
            "2026-12-05T25:00:00Z",
            "2026-12-05T23:60:00Z",
            "2026-12-05T23:59:61Z",
            "2026-12-05T99:99:99Z",
        ]);
    }

    #[test]
    fn sto_4_timestamp_with_a_leap_second_at_any_time_is_malformed() {
        assert_malformed(&[
            "2026-12-05T14:03:60Z",
            "2016-12-31T23:59:60.500Z",
            "2016-12-31T23:59:60.999999Z",
        ]);
    }
}
