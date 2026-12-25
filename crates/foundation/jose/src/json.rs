//! A strict JSON reader: the text must be one object, with no duplicate
//! member name at any depth.
//!
//! `serde_json` keeps the last value of a duplicate name. Two parsers can then
//! read different values from the same token. Thus this reader refuses each
//! duplicate name. `serde_json` does the parsing, and it limits the depth of
//! nesting to 128 (DEP-2).

use core::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::JoseError;

/// Reads `bytes` as one JSON object with no duplicate member name.
///
/// A feature that reads a JOSE object of a different algorithm uses this reader, for example
/// an ID token (OAC-10). Thus the two readers refuse the same duplicates.
///
/// # Errors
///
/// Returns `JoseError::MalformedJson` if the text is not one JSON object, or if an object at
/// any depth has a duplicate member name.
pub fn parse_object(bytes: &[u8]) -> Result<Map<String, Value>, JoseError> {
    match serde_json::from_slice::<Strict>(bytes) {
        Ok(Strict(Value::Object(map))) => Ok(map),
        _ => Err(JoseError::MalformedJson),
    }
}

/// A JSON value that was read with no duplicate member name.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

/// The visitor of `Strict`.
struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number is not finite"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element::<Strict>()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(name) = access.next_key::<String>()? {
            if map.contains_key(&name) {
                return Err(de::Error::custom("duplicate member name"));
            }
            let Strict(value) = access.next_value::<Strict>()?;
            map.insert(name, value);
        }
        Ok(Value::Object(map))
    }
}

#[cfg(test)]
mod tests {
    use super::parse_object;
    use crate::JoseError;

    #[test]
    fn cry_8_an_object_parses() {
        let map =
            parse_object(br#"{"alg":"ML-DSA-65","n":[1,-2,3.5,true,null,{"a":{}}]}"#).unwrap();
        assert_eq!(map["alg"], "ML-DSA-65");
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn cry_8_a_duplicate_member_name_is_refused() {
        assert_eq!(
            parse_object(br#"{"alg":"ML-DSA-65","alg":"none"}"#),
            Err(JoseError::MalformedJson)
        );
    }

    #[test]
    fn cry_8_a_duplicate_member_name_in_a_nested_object_is_refused() {
        assert_eq!(
            parse_object(br#"{"a":[{"b":1,"b":2}]}"#),
            Err(JoseError::MalformedJson)
        );
        assert_eq!(
            parse_object(br#"{"a":{"b":{"c":1,"c":1}}}"#),
            Err(JoseError::MalformedJson)
        );
    }

    #[test]
    fn cry_8_a_name_with_an_escape_that_is_equal_to_an_other_name_is_a_duplicate() {
        // The name is the six characters of a JSON escape, then "lg". It decodes to "alg".
        let escaped = format!(r#""{bs}u0061lg""#, bs = '\\');
        let single = parse_object(format!("{{{escaped}:1}}").as_bytes()).unwrap();
        assert!(single.contains_key("alg"));
        let text = format!(r#"{{"alg":"ML-DSA-65",{escaped}:"none"}}"#);
        assert_eq!(parse_object(text.as_bytes()), Err(JoseError::MalformedJson));
    }

    #[test]
    fn cry_8_a_value_that_is_not_an_object_is_refused() {
        for text in [
            &b"[]"[..],
            b"1",
            b"\"a\"",
            b"null",
            b"",
            b"{",
            b"{} {}",
            b"{}x",
        ] {
            assert_eq!(
                parse_object(text),
                Err(JoseError::MalformedJson),
                "{text:?}"
            );
        }
    }

    #[test]
    fn cry_8_deep_nesting_is_refused_and_does_not_panic() {
        let mut text = Vec::from(&b"{\"a\":"[..]);
        text.extend(std::iter::repeat_n(b'[', 100_000));
        assert_eq!(parse_object(&text), Err(JoseError::MalformedJson));
    }
}
