//! Helpers that read the vector files in `tests/vectors/` (QA-1).
//!
//! The tests embed each file with `include_str!`. Thus the tests read no file
//! at run time, and they also run on wasm32.

use serde_json::Value;

/// Parses the JSON text of a vector file.
pub(crate) fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// Decodes a hex string of a vector file.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Gets a hex field of a JSON object as bytes.
pub(crate) fn bytes(value: &Value, field: &str) -> Vec<u8> {
    hex(value[field]
        .as_str()
        .unwrap_or_else(|| panic!("field {field}")))
}

/// Gets the array of a JSON field.
pub(crate) fn array<'a>(value: &'a Value, field: &str) -> &'a Vec<Value> {
    value[field]
        .as_array()
        .unwrap_or_else(|| panic!("field {field}"))
}

/// Gives each test of each group of a Wycheproof or ACVP file, with its group.
pub(crate) fn tests(file: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    array(file, "testGroups")
        .iter()
        .flat_map(|group| array(group, "tests").iter().map(move |test| (group, test)))
}

/// Gives the `tcId` of a test, for the messages of failed assertions.
pub(crate) fn id(test: &Value) -> u64 {
    test["tcId"].as_u64().unwrap()
}

/// Tells if a Wycheproof test expects a valid result.
///
/// An "acceptable" result does not occur in the files that we keep. Thus this
/// function stops the test if it finds one.
pub(crate) fn valid(test: &Value) -> bool {
    match test["result"].as_str() {
        Some("valid") => true,
        Some("invalid") => false,
        other => panic!("tcId {}: unexpected result {other:?}", id(test)),
    }
}
