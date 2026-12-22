//! A strict decoder for a subset of CBOR (RFC 8949), for WebAuthn (PKY-5).
//!
//! The decoder accepts only definite lengths and the canonical form of CTAP2: each integer and each
//! length is in its shortest form, and the keys of each map are in the canonical order. The types are
//! unsigned integers, negative integers, byte strings, text strings, arrays and maps. A map key is an
//! integer or a text string. The decoder refuses all other input, and this includes duplicate map keys.
//!
//! The decoder does not know WebAuthn or COSE. It does not allocate memory, and it has no recursion.
//! The values borrow their bytes from the input.

use core::cmp::Ordering;

use crate::CodecError;

/// The maximum number of arrays and maps that contain an item, plus one for each array or map item.
///
/// A WebAuthn attestation object with the format `none` has a depth of 2, and a COSE key has a depth of 1.
pub const MAX_DEPTH: usize = 4;

/// One decoded CBOR item, with its exact bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item<'a> {
    bytes: &'a [u8],
    value: Value<'a>,
}

impl<'a> Item<'a> {
    /// The exact bytes of the item in the input.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The value of the item.
    #[must_use]
    pub fn value(&self) -> Value<'a> {
        self.value
    }
}

/// The value of a CBOR item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// An unsigned integer (major type 0).
    Unsigned(u64),
    /// A negative integer (major type 1). The value is `-1 - n`. Thus the minimum is -2^64.
    Negative(u64),
    /// A byte string (major type 2).
    Bytes(&'a [u8]),
    /// A text string (major type 3).
    Text(&'a str),
    /// An array (major type 4).
    Array(Array<'a>),
    /// A map (major type 5).
    Map(Map<'a>),
}

impl Value<'_> {
    /// The value of an integer, or `None` for a different type.
    #[must_use]
    pub fn integer(&self) -> Option<i128> {
        match *self {
            Self::Unsigned(n) => Some(i128::from(n)),
            Self::Negative(n) => Some(-1 - i128::from(n)),
            _ => None,
        }
    }
}

/// The items of a decoded array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Array<'a> {
    len: usize,
    body: &'a [u8],
}

impl<'a> Array<'a> {
    /// The number of items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if the array has no items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The items, in the sequence of the input.
    #[must_use]
    pub fn items(&self) -> Items<'a> {
        Items {
            rest: self.body,
            remaining: self.len,
        }
    }
}

/// The entries of a decoded map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map<'a> {
    len: usize,
    body: &'a [u8],
}

impl<'a> Map<'a> {
    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if the map has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The key and the value of each entry, in the canonical order of the keys.
    #[must_use]
    pub fn entries(&self) -> Entries<'a> {
        Entries(Items {
            rest: self.body,
            remaining: self.len.saturating_mul(2),
        })
    }
}

/// An iterator over the items of an array.
#[derive(Debug, Clone)]
pub struct Items<'a> {
    rest: &'a [u8],
    remaining: usize,
}

impl<'a> Iterator for Items<'a> {
    type Item = Item<'a>;

    fn next(&mut self) -> Option<Item<'a>> {
        if self.remaining == 0 {
            return None;
        }
        let (item, rest) = decode_prefix(self.rest).ok()?;
        self.rest = rest;
        self.remaining -= 1;
        Some(item)
    }
}

/// An iterator over the entries of a map.
#[derive(Debug, Clone)]
pub struct Entries<'a>(Items<'a>);

impl<'a> Iterator for Entries<'a> {
    type Item = (Item<'a>, Item<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        Some((self.0.next()?, self.0.next()?))
    }
}

/// Decodes `input`, which must contain exactly one CBOR item.
///
/// # Errors
///
/// [`CodecError::TrailingCborBytes`] if bytes follow the item. The errors of [`decode_prefix`].
pub fn decode(input: &[u8]) -> Result<Item<'_>, CodecError> {
    match decode_prefix(input)? {
        (item, []) => Ok(item),
        _ => Err(CodecError::TrailingCborBytes),
    }
}

/// Decodes the first CBOR item of `input`, and gives the bytes that follow it.
///
/// # Errors
///
/// [`CodecError::MalformedCbor`], [`CodecError::UnsupportedCbor`], [`CodecError::NonCanonicalCbor`],
/// [`CodecError::DuplicateCborMapKey`] or [`CodecError::InvalidUtf8`] if the item does not obey the
/// rules of PKY-5.
pub fn decode_prefix(input: &[u8]) -> Result<(Item<'_>, &[u8]), CodecError> {
    let end = item_length(input)?;
    let (Some(bytes), Some(rest)) = (input.get(..end), input.get(end..)) else {
        return Err(CodecError::MalformedCbor);
    };
    let head = head(bytes)?;
    let body = bytes.get(head.size..).ok_or(CodecError::MalformedCbor)?;
    let len = usize::try_from(head.argument).map_err(|_| CodecError::MalformedCbor);
    let value = match head.major {
        0 => Value::Unsigned(head.argument),
        1 => Value::Negative(head.argument),
        2 => Value::Bytes(body),
        3 => Value::Text(core::str::from_utf8(body).map_err(|_| CodecError::InvalidUtf8)?),
        4 => Value::Array(Array { len: len?, body }),
        _ => Value::Map(Map { len: len?, body }),
    };
    Ok((Item { bytes, value }, rest))
}

/// The initial byte and the argument of an item (RFC 8949, section 3).
struct Head {
    major: u8,
    argument: u64,
    /// The number of bytes of the head.
    size: usize,
}

/// Reads the head at the start of `input`. It refuses the major types 6 (tags) and 7 (floating-point
/// numbers and simple values), an indefinite length, and an argument that is not in its shortest form.
fn head(input: &[u8]) -> Result<Head, CodecError> {
    let (&first, rest) = input.split_first().ok_or(CodecError::MalformedCbor)?;
    let major = first >> 5;
    if major >= 6 {
        return Err(CodecError::UnsupportedCbor);
    }
    let extra = match first & 0x1f {
        info @ 0..=23 => {
            return Ok(Head {
                major,
                argument: u64::from(info),
                size: 1,
            });
        }
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        28..=30 => return Err(CodecError::MalformedCbor),
        _ => return Err(CodecError::UnsupportedCbor),
    };
    let bytes = rest.get(..extra).ok_or(CodecError::MalformedCbor)?;
    let argument = bytes
        .iter()
        .fold(0, |sum, &byte| (sum << 8) | u64::from(byte));
    let minimum = if extra == 1 { 24 } else { 1 << (4 * extra) };
    if argument < minimum {
        return Err(CodecError::NonCanonicalCbor);
    }
    Ok(Head {
        major,
        argument,
        size: 1 + extra,
    })
}

/// An array or a map that is open during [`item_length`].
#[derive(Clone, Copy)]
struct Frame {
    /// The number of items to read. A map has two items for each entry.
    remaining: usize,
    is_map: bool,
    /// The start and the end of the last key of a map.
    last_key: Option<(usize, usize)>,
}

/// Validates the first item of `input` and gives its length in bytes.
///
/// A loop with a stack of fixed size replaces recursion. Thus the input cannot control the depth of
/// the call stack. Each item has a minimum of one byte. Thus a count that is larger than the rest of the
/// input fails before the decoder uses it.
fn item_length(input: &[u8]) -> Result<usize, CodecError> {
    let mut stack = [Frame {
        remaining: 0,
        is_map: false,
        last_key: None,
    }; MAX_DEPTH];
    let mut depth: usize = 0;
    let mut pos = 0;
    loop {
        let start = pos;
        let head = head(input.get(pos..).ok_or(CodecError::MalformedCbor)?)?;
        pos += head.size;
        let available = input.len().saturating_sub(pos);
        let count = usize::try_from(head.argument)
            .ok()
            .filter(|&count| count <= available)
            .ok_or(CodecError::MalformedCbor);
        let parent = depth.checked_sub(1).and_then(|index| stack.get(index));
        let is_key = parent.is_some_and(|frame| frame.is_map && frame.remaining % 2 == 0);
        if is_key && !matches!(head.major, 0 | 1 | 3) {
            return Err(CodecError::UnsupportedCbor);
        }
        match head.major {
            0 | 1 => {}
            2 | 3 => {
                let end = pos + count?;
                let body = input.get(pos..end).ok_or(CodecError::MalformedCbor)?;
                if head.major == 3 {
                    core::str::from_utf8(body).map_err(|_| CodecError::InvalidUtf8)?;
                }
                pos = end;
            }
            _ => {
                let is_map = head.major == 5;
                let items = if is_map {
                    count?.checked_mul(2).filter(|&items| items <= available)
                } else {
                    count.ok()
                };
                let frame = stack.get_mut(depth).ok_or(CodecError::UnsupportedCbor)?;
                *frame = Frame {
                    remaining: items.ok_or(CodecError::MalformedCbor)?,
                    is_map,
                    last_key: None,
                };
                if frame.remaining > 0 {
                    depth += 1;
                    continue;
                }
            }
        }
        if is_key {
            check_key_order(input, depth, &mut stack, (start, pos))?;
        }
        // The item is complete. Close each array and map that is complete with it.
        loop {
            let Some(index) = depth.checked_sub(1) else {
                return Ok(pos);
            };
            let frame = stack.get_mut(index).ok_or(CodecError::MalformedCbor)?;
            frame.remaining = frame.remaining.saturating_sub(1);
            if frame.remaining > 0 {
                break;
            }
            depth = index;
        }
    }
}

/// Makes sure that the key at `span` comes after the last key of the map at the top of `stack`.
///
/// The order is the canonical order of CTAP2: first the major type, then the length of the encoded
/// key, and then the bytes of the encoded key. An equal key is a duplicate.
fn check_key_order(
    input: &[u8],
    depth: usize,
    stack: &mut [Frame; MAX_DEPTH],
    span: (usize, usize),
) -> Result<(), CodecError> {
    let frame = depth
        .checked_sub(1)
        .and_then(|index| stack.get_mut(index))
        .ok_or(CodecError::MalformedCbor)?;
    let sort_key = |(start, end): (usize, usize)| {
        let bytes = input.get(start..end).unwrap_or_default();
        (bytes.first().map(|byte| byte >> 5), bytes.len(), bytes)
    };
    if let Some(last) = frame.last_key {
        match sort_key(last).cmp(&sort_key(span)) {
            Ordering::Less => {}
            Ordering::Equal => return Err(CodecError::DuplicateCborMapKey),
            Ordering::Greater => return Err(CodecError::NonCanonicalCbor),
        }
    }
    frame.last_key = Some(span);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn value_of(text: &str) -> Result<Value<'static>, CodecError> {
        let bytes: &'static [u8] = Vec::leak(hex(text));
        decode(bytes).map(|item| item.value())
    }

    fn assert_refused(cases: &[&str], error: CodecError) {
        for text in cases {
            assert_eq!(value_of(text).err(), Some(error), "{text}");
        }
    }

    #[test]
    fn pky_5_decodes_the_integer_examples_of_rfc_8949() {
        let cases: [(&str, i128); 16] = [
            ("00", 0),
            ("01", 1),
            ("0a", 10),
            ("17", 23),
            ("1818", 24),
            ("1819", 25),
            ("1864", 100),
            ("1903e8", 1000),
            ("1a000f4240", 1_000_000),
            ("1b000000e8d4a51000", 1_000_000_000_000),
            ("1bffffffffffffffff", 18_446_744_073_709_551_615),
            ("3bffffffffffffffff", -18_446_744_073_709_551_616),
            ("20", -1),
            ("29", -10),
            ("3863", -100),
            ("3903e7", -1000),
        ];
        for (text, expected) in cases {
            assert_eq!(value_of(text).unwrap().integer(), Some(expected), "{text}");
        }
        assert_eq!(value_of("20").unwrap(), Value::Negative(0));
        assert_eq!(value_of("17").unwrap(), Value::Unsigned(23));
    }

    #[test]
    fn pky_5_decodes_the_string_examples_of_rfc_8949() {
        assert_eq!(value_of("40").unwrap(), Value::Bytes(&[]));
        assert_eq!(value_of("4401020304").unwrap(), Value::Bytes(&[1, 2, 3, 4]));
        let texts = [
            ("60", ""),
            ("6161", "a"),
            ("6449455446", "IETF"),
            ("62225c", "\"\\"),
            ("62c3bc", "\u{fc}"),
            ("63e6b0b4", "\u{6c34}"),
            ("64f0908591", "\u{10151}"),
        ];
        for (text, expected) in texts {
            assert_eq!(value_of(text).unwrap(), Value::Text(expected), "{text}");
        }
    }

    /// Writes a decoded value again as the diagnostic notation of RFC 8949, section 8.
    fn diagnostic(value: Value<'_>) -> String {
        match value {
            Value::Unsigned(n) => n.to_string(),
            Value::Negative(n) => (-1 - i128::from(n)).to_string(),
            Value::Bytes(bytes) => format!(
                "h'{}'",
                bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .concat()
            ),
            Value::Text(text) => format!("{text:?}"),
            Value::Array(array) => {
                let items: Vec<String> =
                    array.items().map(|item| diagnostic(item.value())).collect();
                assert_eq!(items.len(), array.len());
                format!("[{}]", items.join(", "))
            }
            Value::Map(map) => {
                let entries: Vec<String> = map
                    .entries()
                    .map(|(key, value)| {
                        format!("{}: {}", diagnostic(key.value()), diagnostic(value.value()))
                    })
                    .collect();
                assert_eq!(entries.len(), map.len());
                format!("{{{}}}", entries.join(", "))
            }
        }
    }

    #[test]
    fn pky_5_decodes_the_array_and_map_examples_of_rfc_8949() {
        let cases = [
            ("80", "[]"),
            ("83010203", "[1, 2, 3]"),
            ("8301820203820405", "[1, [2, 3], [4, 5]]"),
            (
                "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
                "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]",
            ),
            ("a0", "{}"),
            ("a201020304", "{1: 2, 3: 4}"),
            ("a26161016162820203", "{\"a\": 1, \"b\": [2, 3]}"),
            ("826161a161626163", "[\"a\", {\"b\": \"c\"}]"),
            (
                "a56161614161626142616361436164614461656145",
                "{\"a\": \"A\", \"b\": \"B\", \"c\": \"C\", \"d\": \"D\", \"e\": \"E\"}",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(diagnostic(value_of(text).unwrap()), expected, "{text}");
        }
        assert!(matches!(value_of("80").unwrap(), Value::Array(array) if array.is_empty()));
        assert!(matches!(value_of("a0").unwrap(), Value::Map(map) if map.is_empty()));
    }

    #[test]
    fn pky_5_refuses_the_tag_float_and_simple_examples_of_rfc_8949() {
        assert_refused(
            &[
                // Bignums and other tags.
                "c249010000000000000000",
                "c349010000000000000000",
                "c074323031332d30332d32315432303a30343a30305a",
                "c11a514b67b0",
                "c1fb41d452d9ec200000",
                "d74401020304",
                "d818456449455446",
                "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
                // Floating-point numbers.
                "f90000",
                "f93c00",
                "f97bff",
                "fa47c35000",
                "fb3ff199999999999a",
                "f97c00",
                "f97e00",
                "fa7f800000",
                "fb7ff0000000000000",
                // Simple values.
                "f4",
                "f5",
                "f6",
                "f7",
                "f0",
                "f8ff",
            ],
            CodecError::UnsupportedCbor,
        );
    }

    #[test]
    fn pky_5_refuses_the_indefinite_length_examples_of_rfc_8949() {
        assert_refused(
            &[
                "5f42010243030405ff",
                "7f657374726561646d696e67ff",
                "9fff",
                "9f018202039f0405ffff",
                "9f01820203820405ff",
                "83018202039f0405ff",
                "83019f0203ff820405",
                "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff",
                "bf61610161629f0203ffff",
                "826161bf61626163ff",
                "bf6346756ef563416d7421ff",
            ],
            CodecError::UnsupportedCbor,
        );
    }

    #[test]
    fn pky_5_accepts_each_boundary_of_the_integer_forms() {
        let cases: [(&str, u64); 9] = [
            ("17", 23),
            ("1818", 24),
            ("18ff", 255),
            ("190100", 256),
            ("19ffff", 65_535),
            ("1a00010000", 65_536),
            ("1affffffff", 4_294_967_295),
            ("1b0000000100000000", 4_294_967_296),
            ("1bffffffffffffffff", u64::MAX),
        ];
        for (text, expected) in cases {
            assert_eq!(value_of(text).unwrap(), Value::Unsigned(expected), "{text}");
            let negative = format!("3{}", &text[1..]);
            assert_eq!(
                value_of(&negative).unwrap(),
                Value::Negative(expected),
                "{negative}"
            );
        }
    }

    #[test]
    fn pky_5_refuses_an_integer_that_is_not_in_its_shortest_form() {
        assert_refused(
            &[
                "1800",
                "1817",
                "190000",
                "1900ff",
                "1a00000000",
                "1a0000ffff",
                "1b0000000000000000",
                "1b00000000ffffffff",
                "3817",
                "3900ff",
                "3a0000ffff",
                "3b00000000ffffffff",
            ],
            CodecError::NonCanonicalCbor,
        );
    }

    #[test]
    fn pky_5_applies_the_shortest_form_to_each_length() {
        // The map keys 0 to 23 are one byte each.
        let keys = |count: u8| {
            (0..count)
                .map(|k| format!("{k:02x}00"))
                .collect::<Vec<_>>()
                .concat()
        };
        let accepted = [
            format!("57{}", "00".repeat(23)),
            format!("5818{}", "00".repeat(24)),
            format!("78ff{}", "61".repeat(255)),
            format!("790100{}", "61".repeat(256)),
            format!("97{}", "00".repeat(23)),
            format!("9818{}", "00".repeat(24)),
            format!("b7{}", keys(23)),
            format!("b818{}", keys(24)),
        ];
        for text in &accepted {
            assert!(value_of(text).is_ok(), "{text}");
        }
        let refused = [
            format!("5817{}", "00".repeat(23)),
            format!("590018{}", "00".repeat(24)),
            format!("7a000000ff{}", "61".repeat(255)),
            format!("9817{}", "00".repeat(23)),
            format!("b817{}", keys(23)),
            "5800".to_owned(),
            "7800".to_owned(),
            "9800".to_owned(),
            "b800".to_owned(),
        ];
        for text in &refused {
            assert_eq!(
                value_of(text).err(),
                Some(CodecError::NonCanonicalCbor),
                "{text}"
            );
        }
    }

    #[test]
    fn pky_5_refuses_a_reserved_additional_value() {
        assert_refused(
            &["1c", "1d", "1e", "3c", "5d", "7e", "9c", "bd"],
            CodecError::MalformedCbor,
        );
    }

    #[test]
    fn pky_5_refuses_a_truncated_item() {
        assert_refused(
            &[
                "",
                "18",
                "19ff",
                "1affffff",
                "1bffffffffffffff",
                "41",
                "6261",
                "82",
                "8201",
                "a1",
                "a101",
                "a16161",
            ],
            CodecError::MalformedCbor,
        );
    }

    #[test]
    fn pky_5_refuses_a_length_that_is_larger_than_the_input() {
        assert_refused(
            &[
                "5bffffffffffffffff",
                "7bffffffffffffffff",
                "9bffffffffffffffff",
                "bbffffffffffffffff",
                "bb8000000000000000",
                "7affffffff61",
                "9a7fffffff00",
                "ba4000000000",
            ],
            CodecError::MalformedCbor,
        );
    }

    #[test]
    fn pky_5_refuses_a_text_that_is_not_valid_utf8() {
        // An invalid byte, an overlong form, a surrogate, and a truncated sequence.
        assert_refused(
            &["61ff", "62c080", "63eda080", "62e6b0"],
            CodecError::InvalidUtf8,
        );
        assert_eq!(value_of("a162c08000").err(), Some(CodecError::InvalidUtf8));
    }

    #[test]
    fn pky_5_refuses_duplicate_map_keys() {
        assert_refused(
            &["a201010102", "a220002000", "a2616101616102", "a2600060ff"],
            CodecError::DuplicateCborMapKey,
        );
        assert_eq!(
            value_of("81a201000102").err(),
            Some(CodecError::DuplicateCborMapKey)
        );
    }

    #[test]
    fn pky_5_accepts_the_canonical_order_of_ctap2() {
        // Unsigned integers first, then negative integers, then text strings. In one major type, the
        // shorter key comes first, and then the bytes give the order.
        for text in [
            "a3010003002000",
            "a40a0017001818002000",
            "a3200038180039010000",
            "a361610061620062616100",
            "a31903e8002000616100",
            // A COSE key of type AKP (RFC 9964): kty (1), alg (3) and pub (-1).
            "a301070338302043010203",
        ] {
            assert!(value_of(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn pky_5_refuses_map_keys_that_are_not_in_the_canonical_order() {
        assert_refused(
            &[
                "a203000100",
                "a220000100",
                "a238182000",
                "a2616200616100",
                "a262616100616200",
                "a26161000100",
                "a26161002000",
                "a21818001700",
                // An attestation object with "authData" before "fmt".
                "a26861757468446174614063666d74646e6f6e65",
            ],
            CodecError::NonCanonicalCbor,
        );
    }

    #[test]
    fn pky_5_refuses_a_map_key_that_is_not_an_integer_or_a_text() {
        assert_refused(
            &["a1410000", "a18000", "a1a000", "a1f400", "a1c10000"],
            CodecError::UnsupportedCbor,
        );
    }

    #[test]
    fn pky_5_refuses_bytes_after_the_item() {
        assert_refused(
            &["0000", "a000", "8001", "4100ff"],
            CodecError::TrailingCborBytes,
        );
    }

    #[test]
    fn pky_5_decode_prefix_gives_the_bytes_after_the_item() {
        let input = hex("a301070338302043010203ffee");
        let (item, rest) = decode_prefix(&input).unwrap();
        assert_eq!(item.bytes(), &input[..11]);
        assert_eq!(rest, [0xff, 0xee]);
        let (item, rest) = decode_prefix(&input[..11]).unwrap();
        assert_eq!(item.bytes().len(), 11);
        assert_eq!(rest.len(), 0);
        // The bytes after the item are not examined.
        assert_eq!(decode_prefix(&hex("01ff")).unwrap().1, [0xff]);
    }

    #[test]
    fn pky_5_each_item_gives_its_exact_bytes() {
        let input = hex("a26161820102616243010203");
        let item = decode(&input).unwrap();
        assert_eq!(item.bytes(), &input[..]);
        let Value::Map(map) = item.value() else {
            panic!("not a map")
        };
        let entries: Vec<_> = map.entries().collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0.bytes(), hex("6161"));
        assert_eq!(entries[0].1.bytes(), hex("820102"));
        assert_eq!(entries[1].0.value(), Value::Text("b"));
        assert_eq!(entries[1].1.bytes(), hex("43010203"));
        assert_eq!(entries[1].1.value(), Value::Bytes(&[1, 2, 3]));
    }

    #[test]
    fn pky_5_limits_the_depth() {
        let deepest = format!("{}01", "81".repeat(MAX_DEPTH));
        assert!(value_of(&deepest).is_ok());
        let too_deep = format!("{}01", "81".repeat(MAX_DEPTH + 1));
        assert_eq!(value_of(&too_deep).err(), Some(CodecError::UnsupportedCbor));
        let maps = format!("{}a0", "a101".repeat(MAX_DEPTH - 1));
        assert!(value_of(&maps).is_ok());
        let too_deep_maps = format!("{}a0", "a101".repeat(MAX_DEPTH));
        assert_eq!(
            value_of(&too_deep_maps).err(),
            Some(CodecError::UnsupportedCbor)
        );
        // Empty arrays and maps also count.
        assert_eq!(
            value_of(&format!("{}80", "81".repeat(MAX_DEPTH))).err(),
            Some(CodecError::UnsupportedCbor)
        );
        // A long input of nested arrays does not use a deep stack.
        let long = vec![0x81; 1_000_000];
        assert_eq!(decode(&long).err(), Some(CodecError::UnsupportedCbor));
    }

    #[test]
    fn pky_5_decodes_an_attestation_object_with_the_format_none() {
        let auth_data = "00".repeat(37);
        let input = hex(&format!(
            "a363666d74646e6f6e656761747453746d74a06861757468446174615825{auth_data}"
        ));
        let Value::Map(map) = decode(&input).unwrap().value() else {
            panic!("not a map")
        };
        let entries: Vec<_> = map.entries().map(|(k, v)| (k.value(), v.value())).collect();
        assert_eq!(entries[0], (Value::Text("fmt"), Value::Text("none")));
        assert!(matches!(entries[1], (Value::Text("attStmt"), Value::Map(m)) if m.is_empty()));
        assert_eq!(
            entries[2],
            (Value::Text("authData"), Value::Bytes(&[0; 37]))
        );
    }

    #[test]
    fn pky_5_decodes_a_cose_key_of_type_akp_with_an_ml_dsa_65_public_key() {
        let public_key = "ab".repeat(1952);
        let input = hex(&format!("a30107033830205907a0{public_key}"));
        let Value::Map(map) = decode(&input).unwrap().value() else {
            panic!("not a map")
        };
        let entries: Vec<_> = map
            .entries()
            .map(|(k, v)| (k.value().integer(), v.value()))
            .collect();
        assert_eq!(entries[0], (Some(1), Value::Unsigned(7)));
        assert_eq!(entries[1].0, Some(3));
        assert_eq!(entries[1].1.integer(), Some(-49));
        assert_eq!(entries[2], (Some(-1), Value::Bytes(&[0xab; 1952])));
    }
}
