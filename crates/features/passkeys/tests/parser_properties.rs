//! Property tests of the passkey parsers (PKY-1, PKY-4, PKY-5, QA-2).
//!
//! The workspace has no property-test crate. Thus a small generator with a fixed seed makes the values.
//! The tests use no real entropy, and each run examines the same values.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod oracles;

use oracles::{CHALLENGE, ORIGINS, RP_ID};
use pqauth_codec::base64url;
use pqauth_crypto::digest::sha256;
use pqauth_passkeys::client_data::{self, Expected};
use pqauth_passkeys::{Ceremony, PasskeyError, attestation_object, authenticator_data, cose_key};

/// The number of generated values in each test.
const CASES: usize = 2_000;

/// The ML-DSA algorithms: the second byte of the CBOR head of the COSE id, and the length of `pub`.
const ALGORITHMS: [(u8, usize); 3] = [(0x2f, 1312), (0x30, 1952), (0x31, 2592)];

/// A xorshift64* generator. It is deterministic, and it is not for cryptography.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// A text of lowercase letters.
    fn word(&mut self) -> String {
        let len = 1 + self.below(10);
        (0..len)
            .map(|_| char::from(b'a' + self.below(26) as u8))
            .collect()
    }

    /// The flags of authenticator data with UP, and with BS only if BE is set.
    fn flags(&mut self) -> u8 {
        let mut flags = (self.next() as u8 & 0xaf) | 0x01;
        if flags & 0x08 != 0 && self.below(2) == 0 {
            flags |= 0x10;
        }
        flags
    }

    fn credential_id(&mut self) -> Vec<u8> {
        let len = match self.below(4) {
            0 => 16,
            1 => 1023,
            _ => 16 + self.below(64),
        };
        self.bytes(len)
    }

    fn ml_dsa_key(&mut self) -> Vec<u8> {
        let (alg, len) = ALGORITHMS[self.below(ALGORITHMS.len())];
        let mut key = vec![0xa3, 0x01, 0x07, 0x03, 0x38, alg, 0x20];
        key.extend(head(2, len));
        key.extend(self.bytes(len));
        key
    }

    /// Extension data: a CBOR map with a boolean, which the strict decoder refuses (PKY-5).
    fn extensions(&mut self) -> Vec<u8> {
        let mut out = vec![0xa1];
        out.extend(text(&self.word()));
        out.push(0xf4 + self.below(2) as u8);
        out
    }

    fn registration(&mut self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let flags = self.flags() | 0x40;
        let id = self.credential_id();
        let key = self.ml_dsa_key();
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend(self.bytes(4));
        data.extend(self.bytes(16));
        data.extend((id.len() as u16).to_be_bytes());
        data.extend(&id);
        data.extend(&key);
        if flags & 0x80 != 0 {
            data.extend(self.extensions());
        }
        (data, id, key)
    }

    fn assertion(&mut self) -> Vec<u8> {
        let flags = self.flags();
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend(self.bytes(4));
        if flags & 0x80 != 0 {
            data.extend(self.extensions());
        }
        data
    }

    /// An attestation statement: a map of text keys in the canonical order, with byte strings.
    fn statement(&mut self) -> Vec<u8> {
        let mut keys: Vec<Vec<u8>> = (0..self.below(4)).map(|_| text(&self.word())).collect();
        keys.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
        keys.dedup();
        let mut out = head(5, keys.len());
        for key in keys {
            out.extend(key);
            let len = self.below(80);
            out.extend(head(2, len));
            out.extend(self.bytes(len));
        }
        out
    }

    fn attestation_object(&mut self, auth_data: &[u8]) -> (Vec<u8>, String) {
        let format = self.word();
        let mut out = vec![0xa3];
        out.extend(text("fmt"));
        out.extend(text(&format));
        out.extend(text("attStmt"));
        out.extend(self.statement());
        out.extend(text("authData"));
        out.extend(head(2, auth_data.len()));
        out.extend(auth_data);
        (out, format)
    }

    /// Client data with the known members and unknown members, in a random order.
    fn client_data(&mut self, kind: &str) -> Vec<u8> {
        let mut members = vec![
            format!(r#""type":"{kind}""#),
            format!(r#""challenge":"{}""#, base64url::encode(&CHALLENGE)),
            format!(r#""origin":"{}""#, ORIGINS[self.below(ORIGINS.len())]),
        ];
        if self.below(2) == 0 {
            members.push(r#""crossOrigin":false"#.to_owned());
        }
        for _ in 0..self.below(4) {
            let value = match self.below(4) {
                0 => "null".to_owned(),
                1 => self.next().to_string(),
                2 => format!(r#"{{"{}":[true]}}"#, self.word()),
                _ => format!(r#""{}""#, self.word()),
            };
            members.push(format!(r#""x{}":{value}"#, self.word()));
        }
        for i in (1..members.len()).rev() {
            members.swap(i, self.below(i + 1));
        }
        format!("{{{}}}", members.join(",")).into_bytes()
    }

    /// Changes `bytes` in one random way.
    fn change(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut changed = bytes.to_vec();
        if changed.is_empty() {
            return changed;
        }
        let position = self.below(changed.len());
        match self.below(5) {
            0 => changed[position] ^= 1 << self.below(8),
            1 => changed[position] = self.next() as u8,
            2 => changed.truncate(position),
            3 => changed.insert(position, self.next() as u8),
            _ => {
                changed.remove(position);
            }
        }
        changed
    }
}

/// The head of a CBOR item in its shortest form.
fn head(major: u8, len: usize) -> Vec<u8> {
    let major = major << 5;
    match len {
        0..=23 => vec![major | len as u8],
        24..=0xff => vec![major | 0x18, len as u8],
        0x100..=0xffff => [vec![major | 0x19], (len as u16).to_be_bytes().to_vec()].concat(),
        _ => [vec![major | 0x1a], (len as u32).to_be_bytes().to_vec()].concat(),
    }
}

fn text(text: &str) -> Vec<u8> {
    [head(3, text.len()), text.as_bytes().to_vec()].concat()
}

/// Runs each oracle on `data`.
fn all_oracles(data: &[u8]) {
    oracles::client_data(data);
    oracles::authenticator_data(data);
    oracles::cose_key(data);
    oracles::attestation_object(data);
}

#[test]
fn pky_4_qa_2_generated_registration_data_gives_its_credential() {
    let mut generator = Generator(0x5eed_1001);
    for _ in 0..CASES {
        let (data, id, key) = generator.registration();
        let (_, credential) = authenticator_data::parse_registration(&data, RP_ID)
            .unwrap_or_else(|error| panic!("{error}: {data:02x?}"));
        assert_eq!(credential.credential_id(), id);
        assert_eq!(credential.public_key(), key);
        assert!(cose_key::parse(credential.public_key()).is_ok());
        oracles::authenticator_data(&data);
        oracles::cose_key(&key);
    }
}

#[test]
fn pky_4_qa_2_generated_assertion_data_passes() {
    let mut generator = Generator(0x5eed_1002);
    for _ in 0..CASES {
        let data = generator.assertion();
        assert!(authenticator_data::parse_assertion(&data, RP_ID).is_ok());
        oracles::authenticator_data(&data);
    }
}

#[test]
fn pky_1_qa_2_a_generated_attestation_object_gives_its_format_and_authenticator_data() {
    let mut generator = Generator(0x5eed_1003);
    for _ in 0..CASES / 4 {
        let (auth_data, _, _) = generator.registration();
        let (bytes, format) = generator.attestation_object(&auth_data);
        let object = attestation_object::parse(&bytes)
            .unwrap_or_else(|error| panic!("{error}: {bytes:02x?}"));
        assert_eq!(object.format(), format);
        assert_eq!(object.auth_data(), auth_data);
        oracles::attestation_object(&bytes);
    }
}

#[test]
fn pky_1_qa_2_generated_client_data_with_unknown_members_passes() {
    let mut generator = Generator(0x5eed_1004);
    for _ in 0..CASES {
        for (ceremony, kind) in [
            (Ceremony::Registration, "webauthn.create"),
            (Ceremony::Assertion, "webauthn.get"),
        ] {
            let json = generator.client_data(kind);
            let expected = Expected {
                ceremony,
                challenge_digest: &sha256(&CHALLENGE),
                origins: &ORIGINS,
            };
            let parsed = client_data::verify(&json, &expected)
                .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&json)));
            assert_eq!(parsed.digest(), &sha256(&json));
            oracles::client_data(&json);
        }
    }
}

#[test]
fn qa_2_changed_inputs_never_make_a_panic_and_an_accepted_input_passes_the_oracles() {
    let mut generator = Generator(0x5eed_1005);
    for _ in 0..CASES / 4 {
        let (auth_data, _, key) = generator.registration();
        let (object, _) = generator.attestation_object(&auth_data);
        let inputs = [
            auth_data,
            key,
            object,
            generator.assertion(),
            generator.client_data("webauthn.get"),
        ];
        for input in &inputs {
            for _ in 0..10 {
                all_oracles(&generator.change(input));
            }
        }
    }
}

#[test]
fn qa_2_random_bytes_never_make_a_panic() {
    let mut generator = Generator(0x5eed_1006);
    for _ in 0..CASES * 10 {
        let len = generator.below(64);
        all_oracles(&generator.bytes(len));
    }
}

#[test]
fn pky_5_qa_2_a_length_larger_than_the_input_is_refused() {
    // A credential id length of 1,023 bytes with 1 byte.
    let mut data = sha256(RP_ID.as_bytes()).to_vec();
    data.extend([0x41, 0, 0, 0, 0]);
    data.extend([0; 16]);
    data.extend([0x03, 0xff, 0x00]);
    assert_eq!(
        authenticator_data::parse_registration(&data, RP_ID),
        Err(PasskeyError::TruncatedAuthenticatorData)
    );
    // Byte strings that claim 2^32 - 1 and 2^64 - 1 bytes. The parsers do not allocate for
    // a claimed length: they borrow the bytes from the input.
    for claim in [
        vec![0x5a, 0xff, 0xff, 0xff, 0xff],
        vec![0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ] {
        let mut key = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20];
        key.extend(&claim);
        assert_eq!(cose_key::parse(&key), Err(PasskeyError::MalformedCoseKey));
        let mut object = vec![0xa3];
        object.extend(text("fmt"));
        object.extend(text("none"));
        object.extend(text("attStmt"));
        object.push(0xa0);
        object.extend(text("authData"));
        object.extend(&claim);
        assert_eq!(
            attestation_object::parse(&object),
            Err(PasskeyError::MalformedAttestationObject)
        );
        let mut data = sha256(RP_ID.as_bytes()).to_vec();
        data.extend([0x41, 0, 0, 0, 0]);
        data.extend([0; 16]);
        data.extend([0x00, 0x10]);
        data.extend([0; 16]);
        data.extend(&key);
        assert_eq!(
            authenticator_data::parse_registration(&data, RP_ID),
            Err(PasskeyError::MalformedCredentialPublicKey)
        );
    }
    // A map that claims 2^64 - 1 entries.
    let map = [0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(cose_key::parse(&map), Err(PasskeyError::MalformedCoseKey));
    assert_eq!(
        attestation_object::parse(&map),
        Err(PasskeyError::MalformedAttestationObject)
    );
}
