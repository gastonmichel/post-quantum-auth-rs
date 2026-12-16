//! The kind of a principal (STO-20).
//!
//! The kernel does not list the kinds. Each feature has its own value, for
//! example [`PrincipalKind::ORGANIZATION`]. The kernel uses only [`PrincipalKind::USER`].

use core::fmt;
use core::str::FromStr;
use std::borrow::Cow;

/// The longest text of a kind, in bytes.
const MAX_LEN: usize = 32;

/// The kind of a principal: short lowercase text (STO-20).
///
/// The text starts with a letter from `a` to `z`. The other characters are
/// letters from `a` to `z`, digits and underscores. The maximum is 32 characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalKind(Cow<'static, str>);

impl PrincipalKind {
    /// The kind of a user. The kernel writes it.
    pub const USER: Self = Self(Cow::Borrowed("user"));

    /// The kind of an organization. The organizations feature writes it (ORG-1).
    pub const ORGANIZATION: Self = Self(Cow::Borrowed("organization"));

    /// Gives the text of the kind.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_valid(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_LEN
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl fmt::Display for PrincipalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PrincipalKind {
    type Err = PrincipalKindError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_valid(text) {
            Ok(Self(Cow::Owned(text.to_owned())))
        } else {
            Err(PrincipalKindError)
        }
    }
}

crate::text_serde::text_serde!(PrincipalKind, "a principal kind in lowercase text");

/// The text is not a principal kind: short lowercase text (STO-20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalKindError;

impl fmt::Display for PrincipalKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a principal kind starts with a lowercase letter and has only lowercase \
             letters, digits and underscores, with a maximum of 32 characters",
        )
    }
}

impl std::error::Error for PrincipalKindError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sto_20_the_kind_of_a_user_is_the_text_user() {
        assert_eq!(PrincipalKind::USER.as_str(), "user");
        assert_eq!(PrincipalKind::USER.to_string(), "user");
        assert_eq!("user".parse::<PrincipalKind>(), Ok(PrincipalKind::USER));
    }

    #[test]
    fn org_1_the_kind_of_an_organization_is_the_text_organization() {
        assert_eq!(PrincipalKind::ORGANIZATION.as_str(), "organization");
        assert_eq!(
            "organization".parse::<PrincipalKind>(),
            Ok(PrincipalKind::ORGANIZATION)
        );
    }

    #[test]
    fn sto_20_a_kind_is_open_text_that_the_kernel_does_not_list() {
        for text in [
            "organization",
            "team",
            "service_account",
            "a",
            &"k".repeat(32),
        ] {
            let kind = text.parse::<PrincipalKind>().unwrap();
            assert_eq!(kind.as_str(), text);
            assert_ne!(kind, PrincipalKind::USER);
        }
    }

    #[test]
    fn sto_20_a_kind_that_is_not_short_lowercase_text_is_refused() {
        for text in [
            "",
            "User",
            "USER",
            " user",
            "user ",
            "service-account",
            "_user",
            "1user",
            "usér",
            &"k".repeat(33),
        ] {
            assert_eq!(
                text.parse::<PrincipalKind>(),
                Err(PrincipalKindError),
                "text: {text:?}"
            );
        }
    }

    #[test]
    fn sto_20_a_kind_survives_a_round_trip_through_json() {
        let kind: PrincipalKind = "organization".parse().unwrap();
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, "\"organization\"");
        assert_eq!(serde_json::from_str::<PrincipalKind>(&json).unwrap(), kind);
        assert!(serde_json::from_str::<PrincipalKind>("\"Organization\"").is_err());
    }
}
