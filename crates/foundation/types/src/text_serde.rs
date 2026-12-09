//! The serde form of a type that has a text form (API-2).
//!
//! The wire value is a JSON string. It is the `Display` form of the value. The
//! parser is the `FromStr` implementation of the type.

use core::fmt;
use core::marker::PhantomData;
use core::str::FromStr;

/// Implements `Serialize` and `Deserialize` through `Display` and `FromStr`.
macro_rules! text_serde {
    ($name:ident, $expecting:literal) => {
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserializer.deserialize_str($crate::text_serde::TextVisitor::new($expecting))
            }
        }
    };
}

pub(crate) use text_serde;

pub(crate) struct TextVisitor<T> {
    expecting: &'static str,
    target: PhantomData<T>,
}

impl<T> TextVisitor<T> {
    pub(crate) fn new(expecting: &'static str) -> Self {
        Self {
            expecting,
            target: PhantomData,
        }
    }
}

impl<T> serde::de::Visitor<'_> for TextVisitor<T>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.expecting)
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<T, E> {
        text.parse().map_err(E::custom)
    }
}
