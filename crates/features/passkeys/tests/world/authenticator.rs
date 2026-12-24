//! A test authenticator that creates an ML-DSA-65 credential (PKY-1, PKY-2). It uses the
//! signing code of the workspace and fixed seeds: no real entropy.

use pqauth_codec::base64url;
use pqauth_crypto::digest::sha256;
use pqauth_crypto::sig::{self, SigContext, SigningKey};
use pqauth_testkit::FakeEntropy;
use serde_json::{Value, json};

/// The flags UP, UV and BE.
pub const UP_UV_BE: u8 = 0x0d;
/// The flag UP only.
pub const UP: u8 = 0x01;
/// The flag AT.
const AT: u8 = 0x40;

pub struct Authenticator {
    key: SigningKey,
    pub rp_id: String,
    pub flags: u8,
    pub credential_id: Vec<u8>,
    pub aaguid: [u8; 16],
    pub origin: String,
    pub count: u32,
    /// A COSE key that the authenticator sends in place of its ML-DSA-65 key.
    pub other_key: Option<Vec<u8>>,
}

impl Authenticator {
    /// The authenticator `n`: its key and its credential identifier come from `n`.
    pub fn new(n: u8) -> Self {
        Self {
            key: sig::generate(&FakeEntropy::with_seed(0x5eed + u64::from(n))).unwrap(),
            rp_id: "app.example".to_owned(),
            flags: UP_UV_BE,
            credential_id: vec![n; 16],
            aaguid: [0x1a; 16],
            origin: "https://app.example".to_owned(),
            count: 0,
            other_key: None,
        }
    }

    /// The COSE key `{1: 7, 3: -49, -1: pub}`.
    pub fn cose_key(&self) -> Vec<u8> {
        if let Some(key) = &self.other_key {
            return key.clone();
        }
        let mut key = vec![0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0];
        key.extend(self.key.verifying_key().as_bytes());
        key
    }

    /// The attestation object `{"fmt": "none", "attStmt": {}, "authData": ...}`.
    pub fn attestation_object(&self) -> Vec<u8> {
        let mut auth_data = sha256(self.rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags | AT);
        auth_data.extend(self.count.to_be_bytes());
        auth_data.extend(self.aaguid);
        auth_data.extend(
            u16::try_from(self.credential_id.len())
                .unwrap()
                .to_be_bytes(),
        );
        auth_data.extend(&self.credential_id);
        auth_data.extend(self.cose_key());
        let mut object = vec![0xa3, 0x63];
        object.extend(b"fmt");
        object.push(0x64);
        object.extend(b"none");
        object.push(0x67);
        object.extend(b"attStmt");
        object.push(0xa0);
        object.push(0x68);
        object.extend(b"authData");
        object.push(0x59);
        object.extend(u16::try_from(auth_data.len()).unwrap().to_be_bytes());
        object.extend(auth_data);
        object
    }

    /// The client data of a registration for the challenge `challenge` (base64url).
    pub fn client_data(&self, challenge: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#,
            self.origin
        )
        .into_bytes()
    }

    /// The response of the browser to the options `options`, in the JSON form of WebAuthn.
    pub fn create(&self, options: &Value) -> Value {
        let challenge = options["challenge"].as_str().unwrap();
        self.response(&self.client_data(challenge))
    }

    /// The response of the browser with the client data `client_data`.
    pub fn response(&self, client_data: &[u8]) -> Value {
        let id = base64url::encode(&self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url::encode(client_data),
                "attestationObject": base64url::encode(&self.attestation_object()),
                "transports": ["internal", "hybrid"],
            },
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {"credProps": {"rk": true}},
        })
    }

    /// The authenticator data of an assertion: the digest of the relying-party id, the flags
    /// and the counter.
    pub fn assertion_data(&self) -> Vec<u8> {
        let mut auth_data = sha256(self.rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags);
        auth_data.extend(self.count.to_be_bytes());
        auth_data
    }

    /// The client data of an assertion for the challenge `challenge` (base64url).
    pub fn get_client_data(&self, challenge: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#,
            self.origin
        )
        .into_bytes()
    }

    /// The assertion of the browser for the sign-in options `options`, with the user handle
    /// `user_handle` (base64url), in the JSON form of WebAuthn (PKY-10).
    pub fn get(&self, options: &Value, user_handle: Option<&str>) -> Value {
        let challenge = options["challenge"].as_str().unwrap();
        self.assertion(&self.get_client_data(challenge), user_handle)
    }

    /// The assertion of the browser with the client data `client_data`. The key of this
    /// authenticator signs it.
    pub fn assertion(&self, client_data: &[u8], user_handle: Option<&str>) -> Value {
        let auth_data = self.assertion_data();
        let message = [auth_data.as_slice(), &sha256(client_data)].concat();
        let signature = sig::sign(
            &self.key,
            SigContext::WebAuthn,
            &message,
            &FakeEntropy::with_seed(9),
        )
        .unwrap();
        let id = base64url::encode(&self.credential_id);
        let mut response = json!({
            "clientDataJSON": base64url::encode(client_data),
            "authenticatorData": base64url::encode(&auth_data),
            "signature": base64url::encode(signature.as_bytes()),
        });
        if let Some(handle) = user_handle {
            response["userHandle"] = json!(handle);
        }
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": response,
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
        })
    }
}
