//! The COSE public key of an ML-DSA credential (RFC 9964) (PKY-1, PKY-2).
//!
//! The key is a CBOR map with exactly three parameters: the key type 7 (AKP) with label 1, the
//! algorithm with label 3, and the public key `pub` with label -1.

use pqauth_codec::cbor::{self, Value};

use crate::PasskeyError;

/// The ML-DSA algorithms of the COSE registry (RFC 9964, PKY-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ML-DSA-44, COSE id -48.
    MlDsa44,
    /// ML-DSA-65, COSE id -49.
    MlDsa65,
    /// ML-DSA-87, COSE id -50.
    MlDsa87,
}

impl Algorithm {
    /// The COSE algorithm id.
    #[must_use]
    pub fn cose_id(self) -> i64 {
        match self {
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    /// The length of an encoded public key (FIPS 204, table 2).
    #[must_use]
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }
}

/// An ML-DSA public key from a COSE key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<'a> {
    algorithm: Algorithm,
    public_key: &'a [u8],
}

impl<'a> PublicKey<'a> {
    /// The algorithm of the key.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The encoded public key: the value of `pub`.
    #[must_use]
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }
}

/// Parses the exact bytes of a COSE key.
///
/// # Errors
///
/// [`PasskeyError::UnsupportedAlgorithm`] if the algorithm is not ML-DSA. A different
/// [`PasskeyError`] for each other check that fails.
pub fn parse(bytes: &[u8]) -> Result<PublicKey<'_>, PasskeyError> {
    let item = cbor::decode(bytes).map_err(|_| PasskeyError::MalformedCoseKey)?;
    let Value::Map(map) = item.value() else {
        return Err(PasskeyError::MalformedCoseKey);
    };
    let (mut kty, mut alg, mut public_key, mut other) = (None, None, None, false);
    for (label, value) in map.entries() {
        match label.value().integer() {
            Some(KTY) => kty = Some(value.value()),
            Some(ALG) => alg = Some(value.value()),
            Some(PUB) => public_key = Some(value.value()),
            _ => other = true,
        }
    }
    let alg = alg
        .and_then(|alg| alg.integer())
        .ok_or(PasskeyError::MalformedCoseKey)?;
    let algorithm = match alg {
        -48 => Algorithm::MlDsa44,
        -49 => Algorithm::MlDsa65,
        -50 => Algorithm::MlDsa87,
        _ => return Err(PasskeyError::UnsupportedAlgorithm),
    };
    let kty = kty
        .and_then(|kty| kty.integer())
        .ok_or(PasskeyError::MalformedCoseKey)?;
    if kty != AKP {
        return Err(PasskeyError::UnsupportedKeyType);
    }
    if other {
        return Err(PasskeyError::UnexpectedCoseKeyParameter);
    }
    let Some(Value::Bytes(public_key)) = public_key else {
        return Err(PasskeyError::MalformedCoseKey);
    };
    if public_key.len() != algorithm.public_key_len() {
        return Err(PasskeyError::InvalidPublicKeyLength);
    }
    Ok(PublicKey {
        algorithm,
        public_key,
    })
}

/// The label of the key type.
const KTY: i128 = 1;
/// The label of the algorithm.
const ALG: i128 = 3;
/// The label of the public key of an AKP key (RFC 9964, section 8.1.3.1).
const PUB: i128 = -1;
/// The key type AKP (RFC 9964, section 8.1.2.1).
const AKP: i128 = 7;

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes `{1: kty, 3: alg, -1: pub}` with the CBOR head of each item.
    fn key(kty: u8, alg: u8, public_key: &[u8]) -> Vec<u8> {
        let mut key = vec![0xa3, 0x01, kty, 0x03, 0x38, alg, 0x20];
        key.extend(bytes_head(public_key.len()));
        key.extend(public_key);
        key
    }

    fn bytes_head(len: usize) -> Vec<u8> {
        let len = u16::try_from(len).unwrap();
        if len < 24 {
            vec![0x40 | u8::try_from(len).unwrap()]
        } else {
            let mut head = vec![0x59];
            head.extend(len.to_be_bytes());
            head
        }
    }

    #[test]
    fn pky_2_each_ml_dsa_algorithm_has_its_cose_id_and_public_key_length() {
        // RFC 9964, sections 5 and 8.1.1: -48, -49 and -50. FIPS 204, table 2: the lengths.
        for (alg, algorithm, len) in [
            (0x2f, Algorithm::MlDsa44, 1312),
            (0x30, Algorithm::MlDsa65, 1952),
            (0x31, Algorithm::MlDsa87, 2592),
        ] {
            let public_key = vec![0x42; len];
            let bytes = key(0x07, alg, &public_key);
            let parsed = parse(&bytes).unwrap();
            assert_eq!(parsed.algorithm(), algorithm);
            assert_eq!(parsed.algorithm().cose_id(), -1 - i64::from(alg));
            assert_eq!(parsed.algorithm().public_key_len(), len);
            assert_eq!(parsed.public_key(), public_key.as_slice());
        }
    }

    #[test]
    fn pky_1_the_public_key_length_must_agree_with_the_algorithm() {
        for (alg, len) in [(0x2f, 1952), (0x30, 1312), (0x30, 2592), (0x31, 1952)] {
            assert_eq!(
                parse(&key(0x07, alg, &vec![0x42; len])),
                Err(PasskeyError::InvalidPublicKeyLength)
            );
        }
        for len in [0, 1951, 1953] {
            assert_eq!(
                parse(&key(0x07, 0x30, &vec![0x42; len])),
                Err(PasskeyError::InvalidPublicKeyLength),
                "{len}"
            );
        }
    }

    #[test]
    fn pky_2_an_algorithm_that_is_not_ml_dsa_has_its_own_error() {
        // The ES256 key of WebAuthn, section 16.2: {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
        let mut es256 = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        es256.extend([0x11; 32]);
        es256.extend([0x22, 0x58, 0x20]);
        es256.extend([0x33; 32]);
        assert_eq!(parse(&es256), Err(PasskeyError::UnsupportedAlgorithm));
        // Ed25519 (-8) and an unknown id with the AKP layout.
        assert_eq!(
            parse(&[0xa3, 0x01, 0x01, 0x03, 0x27, 0x20, 0x41, 0x00]),
            Err(PasskeyError::UnsupportedAlgorithm)
        );
        assert_eq!(
            parse(&key(0x07, 0x32, &[0; 1952])),
            Err(PasskeyError::UnsupportedAlgorithm)
        );
        // RS256 (-257) has a head of two bytes.
        assert_eq!(
            parse(&[0xa3, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x41, 0x00]),
            Err(PasskeyError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn pky_1_an_ml_dsa_key_must_have_the_key_type_akp() {
        assert_eq!(
            parse(&key(0x02, 0x30, &[0x42; 1952])),
            Err(PasskeyError::UnsupportedKeyType)
        );
    }

    #[test]
    fn pky_1_an_ml_dsa_key_has_no_other_parameter() {
        let mut bytes = vec![0xa4, 0x01, 0x07, 0x02, 0x41, 0x00, 0x03, 0x38, 0x30, 0x20];
        bytes.extend(bytes_head(1952));
        bytes.extend([0x42; 1952]);
        assert_eq!(parse(&bytes), Err(PasskeyError::UnexpectedCoseKeyParameter));
        // The private key, label -2 (RFC 9964, section 8.1.3.2).
        let mut bytes = key(0x07, 0x30, &[0x42; 1952]);
        bytes[0] = 0xa4;
        bytes.extend([0x21, 0x58, 0x20]);
        bytes.extend([0; 32]);
        assert_eq!(parse(&bytes), Err(PasskeyError::UnexpectedCoseKeyParameter));
        // A text label.
        let mut bytes = key(0x07, 0x30, &[0x42; 1952]);
        bytes[0] = 0xa4;
        bytes.extend([0x61, 0x78, 0x00]);
        assert_eq!(parse(&bytes), Err(PasskeyError::UnexpectedCoseKeyParameter));
    }

    #[test]
    fn pky_5_a_key_that_is_not_a_strict_cbor_map_with_the_parameters_is_refused() {
        let good = key(0x07, 0x30, &[0x42; 1952]);
        let mut trailing = good.clone();
        trailing.push(0x00);
        let mut not_canonical = vec![0xa3, 0x03, 0x38, 0x30, 0x01, 0x07, 0x20];
        not_canonical.extend(bytes_head(1952));
        not_canonical.extend([0x42; 1952]);
        let mut pub_as_text = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x79, 0x07, 0xa0];
        pub_as_text.extend([0x41; 1952]);
        for bytes in [
            vec![],
            vec![0x80],
            vec![0xa0],
            good[..good.len() - 1].to_vec(),
            trailing,
            not_canonical,
            pub_as_text,
            // No public key.
            vec![0xa2, 0x01, 0x07, 0x03, 0x38, 0x30],
            // No algorithm.
            vec![0xa2, 0x01, 0x07, 0x20, 0x41, 0x00],
            // The algorithm as a text string.
            vec![0xa3, 0x01, 0x07, 0x03, 0x61, 0x78, 0x20, 0x41, 0x00],
        ] {
            assert_eq!(
                parse(&bytes),
                Err(PasskeyError::MalformedCoseKey),
                "{bytes:02x?}"
            );
        }
        // No key type.
        let mut no_kty = vec![0xa2, 0x03, 0x38, 0x30, 0x20];
        no_kty.extend(bytes_head(1952));
        no_kty.extend([0x42; 1952]);
        assert_eq!(parse(&no_kty), Err(PasskeyError::MalformedCoseKey));
    }
}
