//! The COSE public key of an ML-DSA credential (RFC 9964) (PKY-1, PKY-2).
//!
//! The key is a CBOR map with exactly three parameters: the key type 7 (AKP) with label 1, the
//! algorithm with label 3, and the public key `pub` with label -1.

use pqauth_codec::cbor::{self, Value};
use pqauth_core::ports::{ForeignAlg, ForeignKey};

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

/// A classical public key from a COSE key (PKY-14). Only the interop crate can verify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicalKey<'a> {
    /// ES256: the key type 2 (EC2), the curve 1 (P-256) and the two coordinates.
    Es256 {
        /// The coordinate x, label -2.
        x: &'a [u8; 32],
        /// The coordinate y, label -3.
        y: &'a [u8; 32],
    },
    /// Ed25519: the key type 1 (OKP), the curve 6 (Ed25519) and the key.
    Ed25519 {
        /// The encoded point, label -2.
        x: &'a [u8; 32],
    },
}

impl ClassicalKey<'_> {
    /// The COSE algorithm id: -7 for ES256 and -8 for Ed25519.
    #[must_use]
    pub fn cose_id(&self) -> i64 {
        match self {
            Self::Es256 { .. } => -7,
            Self::Ed25519 { .. } => -8,
        }
    }
}

impl<'a> ClassicalKey<'a> {
    /// Gives the algorithm and the key in the form of the port `ForeignVerifier` (CRY-10).
    #[must_use]
    pub fn foreign(&self) -> (ForeignAlg, ForeignKey<'a>) {
        match *self {
            Self::Es256 { x, y } => (ForeignAlg::Es256, ForeignKey::P256 { x, y }),
            Self::Ed25519 { x } => (ForeignAlg::EdDsa, ForeignKey::Ed25519(x)),
        }
    }
}

/// Parses the exact bytes of a COSE key of ES256 or Ed25519 (PKY-14).
///
/// An ES256 key has only the parameters 1, 3, -1, -2 and -3. An Ed25519 key has only the
/// parameters 1, 3, -1 and -2 (RFC 9053, section 7). This function does not examine if the point
/// is on the curve. The verifier does this check.
///
/// # Errors
///
/// [`PasskeyError::UnsupportedAlgorithm`] if the algorithm is not ES256 or Ed25519. A different
/// [`PasskeyError`] for each other check that fails.
pub fn parse_classical(bytes: &[u8]) -> Result<ClassicalKey<'_>, PasskeyError> {
    let item = cbor::decode(bytes).map_err(|_| PasskeyError::MalformedCoseKey)?;
    let Value::Map(map) = item.value() else {
        return Err(PasskeyError::MalformedCoseKey);
    };
    let (mut kty, mut alg, mut crv, mut x, mut y, mut other) =
        (None, None, None, None, None, false);
    for (label, value) in map.entries() {
        match label.value().integer() {
            Some(KTY) => kty = Some(value.value()),
            Some(ALG) => alg = Some(value.value()),
            Some(CRV) => crv = Some(value.value()),
            Some(X) => x = Some(value.value()),
            Some(Y) => y = Some(value.value()),
            _ => other = true,
        }
    }
    let alg = alg
        .and_then(|alg| alg.integer())
        .ok_or(PasskeyError::MalformedCoseKey)?;
    let (key_type, curve) = match alg {
        ES256 => (EC2, P256),
        EDDSA => (OKP, ED25519),
        _ => return Err(PasskeyError::UnsupportedAlgorithm),
    };
    let kty = kty
        .and_then(|kty| kty.integer())
        .ok_or(PasskeyError::MalformedCoseKey)?;
    if kty != key_type {
        return Err(PasskeyError::UnsupportedKeyType);
    }
    if other || (alg == EDDSA && y.is_some()) {
        return Err(PasskeyError::UnexpectedCoseKeyParameter);
    }
    let crv = crv
        .and_then(|crv| crv.integer())
        .ok_or(PasskeyError::MalformedCoseKey)?;
    if crv != curve {
        return Err(PasskeyError::UnsupportedCurve);
    }
    let x = coordinate(x)?;
    if alg == EDDSA {
        return Ok(ClassicalKey::Ed25519 { x });
    }
    Ok(ClassicalKey::Es256 {
        x,
        y: coordinate(y)?,
    })
}

/// Gives the 32 bytes of a coordinate.
fn coordinate(value: Option<Value<'_>>) -> Result<&[u8; 32], PasskeyError> {
    let Some(Value::Bytes(bytes)) = value else {
        return Err(PasskeyError::MalformedCoseKey);
    };
    bytes
        .try_into()
        .map_err(|_| PasskeyError::InvalidPublicKeyLength)
}

/// The label of the curve of an EC2 key or of an OKP key (RFC 9053, section 7).
const CRV: i128 = -1;
/// The label of the coordinate x of an EC2 key, or of the key of an OKP key.
const X: i128 = -2;
/// The label of the coordinate y of an EC2 key.
const Y: i128 = -3;
/// The algorithm ES256 (RFC 9053, section 2.1).
const ES256: i128 = -7;
/// The algorithm `EdDSA` (RFC 9053, section 2.2).
const EDDSA: i128 = -8;
/// The key type EC2 (RFC 9053, section 7.1).
const EC2: i128 = 2;
/// The key type OKP (RFC 9053, section 7.2).
const OKP: i128 = 1;
/// The curve P-256 (RFC 9053, table 18).
const P256: i128 = 1;
/// The curve Ed25519 (RFC 9053, table 18).
const ED25519: i128 = 6;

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

    /// The canonical CBOR head of a byte string of `len` bytes.
    fn canonical_head(len: usize) -> Vec<u8> {
        match u8::try_from(len).unwrap() {
            short @ 0..24 => vec![0x40 | short],
            byte => vec![0x58, byte],
        }
    }

    /// The ES256 key `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` (WebAuthn, section 16.2).
    fn es256(x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut key = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        key.extend(canonical_head(x.len()));
        key.extend(x);
        key.push(0x22);
        key.extend(canonical_head(y.len()));
        key.extend(y);
        key
    }

    /// The Ed25519 key `{1: 1, 3: -8, -1: 6, -2: x}` (RFC 9053, section 7.2).
    fn ed25519(x: &[u8]) -> Vec<u8> {
        let mut key = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21];
        key.extend(canonical_head(x.len()));
        key.extend(x);
        key
    }

    #[test]
    fn pky_14_an_es256_key_has_the_key_type_ec2_the_curve_p256_and_two_coordinates() {
        let bytes = es256(&[0x11; 32], &[0x22; 32]);
        let key = parse_classical(&bytes).unwrap();
        assert_eq!(
            key,
            ClassicalKey::Es256 {
                x: &[0x11; 32],
                y: &[0x22; 32]
            }
        );
        assert_eq!(key.cose_id(), -7);
        // The ML-DSA parser does not accept it.
        assert_eq!(parse(&bytes), Err(PasskeyError::UnsupportedAlgorithm));
    }

    #[test]
    fn pky_14_an_ed25519_key_has_the_key_type_okp_the_curve_6_and_32_bytes() {
        let bytes = ed25519(&[0x33; 32]);
        let key = parse_classical(&bytes).unwrap();
        assert_eq!(key, ClassicalKey::Ed25519 { x: &[0x33; 32] });
        assert_eq!(key.cose_id(), -8);
        assert_eq!(parse(&bytes), Err(PasskeyError::UnsupportedAlgorithm));
    }

    #[test]
    fn pky_14_a_classical_key_with_a_wrong_type_or_curve_is_refused() {
        // EC2 with Ed25519, OKP with ES256, and the key type AKP.
        let mut kty = es256(&[1; 32], &[2; 32]);
        kty[2] = 0x01;
        assert_eq!(parse_classical(&kty), Err(PasskeyError::UnsupportedKeyType));
        let mut kty = ed25519(&[1; 32]);
        kty[2] = 0x02;
        assert_eq!(parse_classical(&kty), Err(PasskeyError::UnsupportedKeyType));
        kty[2] = 0x07;
        assert_eq!(parse_classical(&kty), Err(PasskeyError::UnsupportedKeyType));
        // P-384 (2) for ES256, and X25519 (4) for Ed25519 (RFC 9053, table 18).
        let mut crv = es256(&[1; 32], &[2; 32]);
        crv[6] = 0x02;
        assert_eq!(parse_classical(&crv), Err(PasskeyError::UnsupportedCurve));
        let mut crv = ed25519(&[1; 32]);
        crv[6] = 0x04;
        assert_eq!(parse_classical(&crv), Err(PasskeyError::UnsupportedCurve));
        // The curve as a text string.
        let mut crv = vec![
            0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x61, 0x45, 0x21, 0x58, 0x20,
        ];
        crv.extend([0; 32]);
        assert_eq!(parse_classical(&crv), Err(PasskeyError::MalformedCoseKey));
    }

    #[test]
    fn pky_14_a_classical_key_with_a_wrong_length_is_refused() {
        for (x, y) in [(31, 32), (33, 32), (32, 31), (32, 33), (0, 32), (65, 32)] {
            assert_eq!(
                parse_classical(&es256(&vec![1; x], &vec![2; y])),
                Err(PasskeyError::InvalidPublicKeyLength),
                "{x} {y}"
            );
        }
        for x in [0, 31, 33, 64] {
            assert_eq!(
                parse_classical(&ed25519(&vec![1; x])),
                Err(PasskeyError::InvalidPublicKeyLength),
                "{x}"
            );
        }
    }

    #[test]
    fn pky_14_a_classical_key_has_no_other_parameter() {
        // An Ed25519 key with y, an ES256 key with the private key d (-4), and a kid (2).
        let mut with_y = ed25519(&[1; 32]);
        with_y[0] = 0xa5;
        with_y.extend([0x22, 0x58, 0x20]);
        with_y.extend([2; 32]);
        let mut with_d = es256(&[1; 32], &[2; 32]);
        with_d[0] = 0xa6;
        with_d.extend([0x23, 0x58, 0x20]);
        with_d.extend([3; 32]);
        let mut with_kid = vec![0xa6, 0x01, 0x02, 0x02, 0x41, 0x00];
        with_kid.extend(&es256(&[1; 32], &[2; 32])[3..]);
        for bytes in [with_y, with_d, with_kid] {
            assert_eq!(
                parse_classical(&bytes),
                Err(PasskeyError::UnexpectedCoseKeyParameter),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn pky_14_a_classical_key_that_is_not_a_strict_cbor_map_with_the_parameters_is_refused() {
        let good = es256(&[1; 32], &[2; 32]);
        let mut trailing = good.clone();
        trailing.push(0);
        // The coordinates in the wrong sequence of the keys: -3 before -2.
        let mut not_canonical = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x22, 0x58, 0x20];
        not_canonical.extend([2; 32]);
        not_canonical.extend([0x21, 0x58, 0x20]);
        not_canonical.extend([1; 32]);
        // No y, no curve, no key type, and x as a text string.
        let no_y = good[..good.len() - 35].to_vec();
        let mut no_y = no_y;
        no_y[0] = 0xa4;
        let mut no_crv = vec![0xa4, 0x01, 0x02, 0x03, 0x26, 0x21, 0x58, 0x20];
        no_crv.extend([1; 32]);
        no_crv.extend([0x22, 0x58, 0x20]);
        no_crv.extend([2; 32]);
        let mut no_kty = vec![0xa3, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        no_kty.extend([1; 32]);
        let mut x_text = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x78, 0x20];
        x_text.extend([0x41; 32]);
        for bytes in [
            Vec::new(),
            vec![0xa0],
            good[..good.len() - 1].to_vec(),
            trailing,
            not_canonical,
            no_y,
            no_crv,
            no_kty,
            x_text,
        ] {
            assert_eq!(
                parse_classical(&bytes),
                Err(PasskeyError::MalformedCoseKey),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn pky_14_an_ml_dsa_key_or_an_rs256_key_is_not_a_classical_key() {
        assert_eq!(
            parse_classical(&key(0x07, 0x30, &[0x42; 1952])),
            Err(PasskeyError::UnsupportedAlgorithm)
        );
        // RS256 (-257): pqauth does not accept it (PKY-2).
        assert_eq!(
            parse_classical(&[0xa3, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x41, 0x00]),
            Err(PasskeyError::UnsupportedAlgorithm)
        );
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
