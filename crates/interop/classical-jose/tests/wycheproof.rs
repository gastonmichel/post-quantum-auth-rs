//! The verification with the cases of Project Wycheproof (CRY-14, QA-1).
//!
//! `tests/vectors/README.md` gives the source commit, the license and the steps that made the
//! files. Each case has the result of Wycheproof: `valid`, `invalid` or `acceptable`. The
//! verifier is strict: it refuses each case that is not `valid`, and some `valid` cases that
//! CRY-14 refuses. Each test names these cases.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeSet;

use pqauth_core::ports::{ForeignAlg, ForeignKey, ForeignVerifier, Invalid};
use pqauth_interop_classical_jose::ClassicalJose;
use serde_json::Value;

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn groups(file: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(file).unwrap();
    assert!(
        file["source"]
            .as_str()
            .unwrap()
            .ends_with("commit cb2308fa39a7451e03405ef4796d62dc9924d82d")
    );
    file["groups"].as_array().unwrap().clone()
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap()
}

fn cases(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().unwrap()
}

/// The flags of all cases, to show that each type of case is in the file.
fn flags(groups: &[Value]) -> BTreeSet<String> {
    groups
        .iter()
        .flat_map(cases)
        .flat_map(|case| case["flags"].as_array().unwrap().clone())
        .map(|flag| flag.as_str().unwrap().to_owned())
        .collect()
}

fn rsa(alg: ForeignAlg, group: &Value, case: &Value) -> Result<(), Invalid> {
    let (n, e) = (hex(text(group, "n")), hex(text(group, "e")));
    ClassicalJose::new().verify(
        alg,
        &ForeignKey::Rsa { n: &n, e: &e },
        &hex(text(case, "msg")),
        &hex(text(case, "sig")),
    )
}

fn rsa_key(alg: ForeignAlg, group: &Value) -> Result<(), Invalid> {
    let (n, e) = (hex(text(group, "n")), hex(text(group, "e")));
    ClassicalJose::new().check_key(alg, &ForeignKey::Rsa { n: &n, e: &e })
}

/// Gives the result that CRY-14 expects for a case: `Ok` only for a `valid` case with a key that
/// CRY-14 permits.
fn expected(key: Result<(), Invalid>, case: &Value) -> Result<(), Invalid> {
    key?;
    if text(case, "result") == "valid" {
        Ok(())
    } else {
        Err(Invalid)
    }
}

#[test]
fn cry_14_the_wycheproof_rs256_cases_give_the_expected_result() {
    let groups = groups(include_str!("vectors/wycheproof_rs256.json"));
    for flag in [
        "BerEncodedPadding",
        "InvalidAsnInPadding",
        "InvalidPadding",
        "InvalidSignature",
        "MissingNull",
        "ModifiedPadding",
        "NoHash",
        "ShortPadding",
        "SignatureMalleability",
        "SmallPublicKey",
        "SmallModulus",
        "WrongHash",
        "WrongPrimitive",
    ] {
        assert!(flags(&groups).contains(flag), "{flag}");
    }
    let mut correct = BTreeSet::new();
    for group in &groups {
        let file = text(group, "file");
        let key = rsa_key(ForeignAlg::Rs256, group);
        // CRY-14: only 2,048 to 4,096 bits, and only the exponent 65537.
        let permitted =
            (file.contains("_2048_") || file.contains("_4096_")) && text(group, "e") == "010001";
        assert_eq!(key.is_ok(), permitted, "{file}");
        for case in cases(group) {
            let id = case["tcId"].as_u64().unwrap();
            let result = rsa(ForeignAlg::Rs256, group, case);
            assert_eq!(result, expected(key, case), "{file} {id}");
            // An RS256 signature is never a correct PS256 signature.
            assert_eq!(rsa(ForeignAlg::Ps256, group, case), Err(Invalid));
            if result.is_ok() {
                correct.insert(format!("{file} {id}"));
            }
        }
    }
    // Two cases of 2,048 bits and one case of 4,096 bits are correct.
    assert_eq!(correct.len(), 3, "{correct:?}");
    // The cases of Bleichenbacher (2006): garbage in the padding, and a wrong DigestInfo.
    let comments: BTreeSet<&str> = groups
        .iter()
        .flat_map(cases)
        .map(|case| text(case, "comment"))
        .collect();
    for comment in [
        "appending garbage to digest",
        "prepending garbage to digest",
        "appending garbage to digestInfo",
        "prepending garbage to digestInfo",
        "wrong oid",
        "The algorithm encoded in the padding is MD5 instead of SHA-256.",
        "the signature is not reduced",
    ] {
        assert!(comments.contains(comment), "{comment}");
    }
}

#[test]
fn cry_14_the_wycheproof_ps256_cases_give_the_expected_result() {
    let groups = groups(include_str!("vectors/wycheproof_ps256.json"));
    for flag in [
        "Normal",
        "SpecialCaseHash",
        "ModifiedSignature",
        "WrongPrimitive",
    ] {
        assert!(flags(&groups).contains(flag), "{flag}");
    }
    let (mut correct, mut wrong_primitive) = (0, 0);
    for group in &groups {
        let file = text(group, "file");
        assert_eq!(rsa_key(ForeignAlg::Ps256, group), Ok(()), "{file}");
        for case in cases(group) {
            let id = case["tcId"].as_u64().unwrap();
            let result = rsa(ForeignAlg::Ps256, group, case);
            if file.contains("_mgf1_0_") {
                // CRY-14: the salt has 32 bytes. A correct signature with no salt is refused.
                assert_eq!(text(case, "result"), "valid");
                assert_eq!(result, Err(Invalid), "{file} {id}");
            } else {
                assert_eq!(result, expected(Ok(()), case), "{file} {id}");
            }
            // A PS256 signature is never a correct RS256 signature. The case WrongPrimitive is
            // a correct RS256 signature: PS256 refuses it, and RS256 accepts it.
            let rs256 = rsa(ForeignAlg::Rs256, group, case);
            if case["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "WrongPrimitive")
            {
                assert_eq!((result, rs256), (Err(Invalid), Ok(())), "{file} {id}");
                wrong_primitive += 1;
            } else {
                assert_eq!(rs256, Err(Invalid), "{file} {id}");
            }
            correct += usize::from(result.is_ok());
        }
    }
    // Six cases of 2,048 bits and two cases of 4,096 bits are correct.
    assert_eq!((correct, wrong_primitive), (8, 1));
}

#[test]
fn cry_14_the_wycheproof_es256_cases_give_the_expected_result() {
    let groups = groups(include_str!("vectors/wycheproof_es256.json"));
    for flag in [
        "ArithmeticError",
        "EdgeCasePublicKey",
        "IntegerOverflow",
        "InvalidSignature",
        "ModifiedInteger",
        "PointDuplication",
        "RangeCheck",
        "SignatureSize",
        "SmallRandS",
    ] {
        assert!(flags(&groups).contains(flag), "{flag}");
    }
    let (mut correct, mut der) = (0, 0);
    for group in &groups {
        let file = text(group, "file");
        let (x, y) = (hex(text(group, "x")), hex(text(group, "y")));
        let (x, y): ([u8; 32], [u8; 32]) = (x.try_into().unwrap(), y.try_into().unwrap());
        let key = ForeignKey::P256 { x: &x, y: &y };
        assert_eq!(
            ClassicalJose::new().check_key(ForeignAlg::Es256Jose, &key),
            Ok(())
        );
        for case in cases(group) {
            let id = case["tcId"].as_u64().unwrap();
            let result = ClassicalJose::new().verify(
                ForeignAlg::Es256Jose,
                &key,
                &hex(text(case, "msg")),
                &hex(text(case, "sig")),
            );
            if file.contains("_p1363_") {
                assert_eq!(result, expected(Ok(()), case), "{file} {id}");
                correct += usize::from(result.is_ok());
            } else {
                // The DER form of a correct signature is refused for the form of JOSE.
                assert_eq!(text(case, "result"), "valid");
                assert_eq!(result, Err(Invalid), "{file} {id}");
                der += 1;
            }
        }
    }
    assert_eq!((correct, der), (14, 1));
}
