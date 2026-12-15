//! The validated names of the engine (ACC-1).

use core::borrow::Borrow;
use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use serde::{Serialize, Serializer};

/// The longest name, in characters.
const MAX_LEN: usize = 48;

pub(crate) fn is_valid(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= MAX_LEN
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Makes a name type. The copies of one value share their text.
macro_rules! name {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// The text has 1 to 48 characters. The first character is a letter from `a` to
        /// `z`. The other characters are letters from `a` to `z`, digits and underscores.
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Arc<str>);

        impl $name {
            /// Gives the text of the name.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Makes the name with no validation. The caller did the validation, or it
            /// discards the result.
            pub(crate) fn unchecked(text: &str) -> Self {
                Self(Arc::from(text))
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = NameError;

            fn from_str(text: &str) -> Result<Self, NameError> {
                if is_valid(text) {
                    Ok(Self::unchecked(text))
                } else {
                    Err(NameError)
                }
            }
        }
    };
}

name! {
    /// The name of a resource, for example `project`.
    Resource
}
name! {
    /// The name of an action on a resource, for example `delete`.
    Action
}
name! {
    /// The name of a role, for example `owner`.
    RoleName
}

impl Serialize for RoleName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// The text is not a name of the engine (ACC-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameError;

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a name starts with a lowercase letter and has only lowercase letters, digits \
             and underscores, with a maximum of 48 characters",
        )
    }
}

impl std::error::Error for NameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acc_1_a_name_has_1_to_48_lowercase_characters() {
        for text in ["a", "project", "api_key", "v2", "a_", &"k".repeat(48)] {
            assert_eq!(text.parse::<Resource>().unwrap().as_str(), text);
            assert_eq!(text.parse::<Action>().unwrap().as_str(), text);
            assert_eq!(text.parse::<RoleName>().unwrap().as_str(), text);
        }
    }

    #[test]
    fn acc_1_a_name_with_an_incorrect_form_is_refused() {
        for text in [
            "",
            "Project",
            "pRoject",
            " project",
            "project ",
            "set-role",
            "_role",
            "1role",
            "rolé",
            "a:b",
            "a,b",
            "*",
            &"k".repeat(49),
        ] {
            assert_eq!(text.parse::<Resource>(), Err(NameError), "{text:?}");
            assert_eq!(text.parse::<Action>(), Err(NameError), "{text:?}");
            assert_eq!(text.parse::<RoleName>(), Err(NameError), "{text:?}");
        }
    }
}
