//! The attestation object of a registration (WebAuthn, section 6.5) (PKY-1).
//!
//! The object is a CBOR map with exactly the members `fmt`, `attStmt` and `authData`. pqauth
//! asks for the attestation conveyance `none`. It ignores the attestation statement after the
//! strict decoder accepted it, and it does not verify the statement. For the same reason, it
//! accepts each format.

use pqauth_codec::cbor::{self, Value};

use crate::PasskeyError;

/// An attestation object after the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationObject<'a> {
    format: &'a str,
    auth_data: &'a [u8],
}

impl<'a> AttestationObject<'a> {
    /// The attestation statement format, for example `none` or `packed`.
    #[must_use]
    pub fn format(&self) -> &'a str {
        self.format
    }

    /// The exact bytes of the authenticator data.
    /// [`crate::authenticator_data::parse_registration`] reads them.
    #[must_use]
    pub fn auth_data(&self) -> &'a [u8] {
        self.auth_data
    }
}

/// Parses the exact bytes of an attestation object.
///
/// # Errors
///
/// [`PasskeyError::MalformedAttestationObject`] if the bytes are not one CBOR map that the strict
/// decoder accepts, with exactly `fmt` (a text string), `attStmt` (a map) and `authData` (a byte
/// string).
pub fn parse(bytes: &[u8]) -> Result<AttestationObject<'_>, PasskeyError> {
    let item = cbor::decode(bytes).map_err(|_| PasskeyError::MalformedAttestationObject)?;
    let Value::Map(map) = item.value() else {
        return Err(PasskeyError::MalformedAttestationObject);
    };
    // The canonical order of CTAP2 sorts the keys by length. Thus the order is fixed (PKY-5).
    let mut entries = map
        .entries()
        .map(|(key, value)| (key.value(), value.value()));
    match (
        entries.next(),
        entries.next(),
        entries.next(),
        entries.next(),
    ) {
        (
            Some((Value::Text("fmt"), Value::Text(format))),
            Some((Value::Text("attStmt"), Value::Map(_))),
            Some((Value::Text("authData"), Value::Bytes(auth_data))),
            None,
        ) => Ok(AttestationObject { format, auth_data }),
        _ => Err(PasskeyError::MalformedAttestationObject),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `{"fmt": "none", "attStmt": {}, "authData": h'0102'}`.
    const NONE: [u8; 31] = [
        0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S',
        b't', b'm', b't', 0xa0, 0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a', 0x42, 0x01,
        0x02,
    ];

    #[test]
    fn pky_1_the_attestation_object_gives_the_format_and_the_authenticator_data() {
        let object = parse(&NONE).unwrap();
        assert_eq!(object.format(), "none");
        assert_eq!(object.auth_data(), &[0x01, 0x02]);
    }

    #[test]
    fn pky_1_the_attestation_statement_and_a_different_format_are_ignored() {
        // {"fmt": "packed", "attStmt": {"alg": -7, "sig": h'00', "x5c": [h'00']}, "authData": h''}
        let mut bytes = vec![0xa3, 0x63, b'f', b'm', b't', 0x66];
        bytes.extend(b"packed");
        bytes.extend([0x67]);
        bytes.extend(b"attStmt");
        bytes.extend([
            0xa3, 0x63, b'a', b'l', b'g', 0x26, 0x63, b's', b'i', b'g', 0x41, 0x00,
        ]);
        bytes.extend([0x63, b'x', b'5', b'c', 0x81, 0x41, 0x00]);
        bytes.extend([0x68]);
        bytes.extend(b"authData");
        bytes.extend([0x40]);
        let object = parse(&bytes).unwrap();
        assert_eq!(object.format(), "packed");
        assert_eq!(object.auth_data(), &[] as &[u8]);
    }

    #[test]
    fn pky_5_an_attestation_object_that_is_not_the_strict_map_is_refused() {
        let mut trailing = NONE.to_vec();
        trailing.push(0x00);
        let mut extra = NONE.to_vec();
        extra[0] = 0xa4;
        extra.extend([0x61, b'x', 0x00]);
        let mut fmt_as_bytes = NONE.to_vec();
        fmt_as_bytes[5] = 0x44;
        let mut statement_as_array = NONE.to_vec();
        statement_as_array[18] = 0x80;
        let mut auth_data_as_text = NONE.to_vec();
        auth_data_as_text[28] = 0x62;
        let mut other_name = NONE.to_vec();
        other_name[3] = b'x';
        // A boolean in the statement: the strict decoder refuses it (PKY-5).
        let mut boolean = NONE[..18].to_vec();
        boolean.extend([0xa1, 0x61, b'x', 0xf5]);
        boolean.extend(&NONE[19..]);
        for bytes in [
            vec![],
            vec![0xa0],
            NONE[..30].to_vec(),
            trailing,
            extra,
            fmt_as_bytes,
            statement_as_array,
            auth_data_as_text,
            other_name,
            boolean,
        ] {
            assert_eq!(
                parse(&bytes),
                Err(PasskeyError::MalformedAttestationObject),
                "{bytes:02x?}"
            );
        }
        let mut two = vec![0xa2];
        two.extend(&NONE[1..10]);
        two.extend(&NONE[19..]);
        assert_eq!(parse(&two), Err(PasskeyError::MalformedAttestationObject));
    }
}
