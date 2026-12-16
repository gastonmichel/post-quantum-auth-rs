//! The fakes for the tests of the signer for AWS KMS.
#![allow(dead_code, unreachable_pub)]

use std::sync::{Arc, Mutex};

use ml_dsa::{Keypair as _, MlDsa65, SignatureEncoding as _, SigningKey};
use pqauth_codec::base64;
use pqauth_core::ports::{
    BoxFuture, Duration, HttpClient, HttpClientError, OutboundMethod, OutboundRequest,
    OutboundResponse,
};
use pqauth_core::signer::VerifyingKey;
use pqauth_signer_aws_kms::{AwsKmsSigner, Credentials, CredentialsError, CredentialsSource};
use pqauth_testkit::{FakeClock, FakeHttpClient};
use pqauth_types::Secret;
use serde_json::{Value, json};

pub const HOST: &str = "kms.eu-west-1.amazonaws.com";
pub const URL: &str = "https://kms.eu-west-1.amazonaws.com/";
pub const KEY_ID: &str = "1234abcd-12ab-34cd-56ef-1234567890ab";
pub const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
pub const SESSION_TOKEN: &str = "test-session-token";

/// The start of each `SubjectPublicKeyInfo` with an ML-DSA-65 key (RFC 9881).
const PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// A source that gives each item of a list one time, and then fails. An item is the
/// optional session token.
pub struct ListedCredentials(Mutex<Vec<Option<&'static str>>>);

impl ListedCredentials {
    pub fn new(tokens: &[Option<&'static str>]) -> Arc<Self> {
        Arc::new(Self(Mutex::new(tokens.to_vec())))
    }
}

impl CredentialsSource for ListedCredentials {
    fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>> {
        let mut tokens = self.0.lock().unwrap();
        let item = (!tokens.is_empty()).then(|| tokens.remove(0));
        Box::pin(async move {
            let token = item.ok_or(CredentialsError)?;
            let credentials =
                Credentials::new("AKIDEXAMPLE", Secret::new(String::from(SECRET_KEY)));
            Ok(match token {
                Some(token) => credentials.with_session_token(Secret::new(token.to_owned())),
                None => credentials,
            })
        })
    }
}

/// An HTTP client that fails with the given error.
pub struct FailingClient(pub HttpClientError);

impl HttpClient for FailingClient {
    fn send(
        &self,
        _req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        Box::pin(async { Err(self.0) })
    }
}

/// 2026-12-05T14:03:11Z.
pub fn clock() -> FakeClock {
    FakeClock::new(Duration::from_secs(1_796_479_391))
}

/// A signer for the region `eu-west-1`, with credentials for one request.
pub fn signer(http: impl HttpClient + 'static, token: Option<&'static str>) -> AwsKmsSigner {
    signer_with(http, ListedCredentials::new(&[token]), "eu-west-1", None)
}

pub fn signer_with(
    http: impl HttpClient + 'static,
    credentials: Arc<ListedCredentials>,
    region: &str,
    host: Option<&str>,
) -> AwsKmsSigner {
    AwsKmsSigner::new(Arc::new(http), Arc::new(clock()), credentials, region, host).unwrap()
}

pub fn answer(status: u16, headers: &[(&str, &str)], body: &Value) -> FakeHttpClient {
    answer_at(URL, status, headers, body)
}

pub fn answer_text(status: u16, headers: &[(&str, &str)], body: &str) -> FakeHttpClient {
    FakeHttpClient::new().answer(OutboundMethod::Post, URL, response(status, headers, body))
}

pub fn answer_at(url: &str, status: u16, headers: &[(&str, &str)], body: &Value) -> FakeHttpClient {
    let response = response(status, headers, &body.to_string());
    FakeHttpClient::new().answer(OutboundMethod::Post, url, response)
}

fn response(status: u16, headers: &[(&str, &str)], body: &str) -> OutboundResponse {
    OutboundResponse {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

/// The private key of the fake KMS. The tests use `ml-dsa` directly, because
/// `pqauth-crypto` signs only a message and not a mu.
fn private_key() -> SigningKey<MlDsa65> {
    SigningKey::from_seed(&[7; 32].into())
}

/// An example of a signature with `length` bytes, in the base64 text of the service.
pub fn signature_text(length: usize) -> String {
    base64::encode(&vec![7; length])
}

/// The public key of the fake KMS.
pub fn public_key() -> VerifyingKey {
    VerifyingKey::from_bytes(private_key().verifying_key().encode().as_slice()).unwrap()
}

/// The answer of `GetPublicKey`, with the fields that the documentation of KMS gives.
pub fn public_key_answer() -> Value {
    let der = [&PREFIX, public_key().as_bytes()].concat();
    json!({
        "KeyId": format!("arn:aws:kms:eu-west-1:111122223333:key/{KEY_ID}"),
        "PublicKey": base64::encode(&der),
        "CustomerMasterKeySpec": "ML_DSA_65",
        "KeySpec": "ML_DSA_65",
        "KeyUsage": "SIGN_VERIFY",
        "SigningAlgorithms": ["ML_DSA_SHAKE_256"],
    })
}

/// A fake KMS that has one ML-DSA-65 key. It signs a raw message and an external mu.
#[derive(Clone, Default)]
pub struct FakeKms {
    /// The `MessageType` of each `Sign` request.
    pub signed: Arc<Mutex<Vec<String>>>,
}

impl FakeKms {
    fn sign(&self, body: &Value) -> Value {
        assert_eq!(body["SigningAlgorithm"], "ML_DSA_SHAKE_256");
        let input = base64::decode(body["Message"].as_str().unwrap()).unwrap();
        let kind = body["MessageType"].as_str().unwrap();
        self.signed.lock().unwrap().push(kind.to_owned());
        let key = private_key();
        let key = key.expanded_key();
        let signature = match kind {
            "RAW" => {
                // The limit of the KMS API.
                assert!(input.len() <= 4_096, "{}", input.len());
                key.sign_deterministic(&input, b"").unwrap()
            }
            "EXTERNAL_MU" => {
                let mu: [u8; 64] = input.try_into().unwrap();
                key.sign_mu_deterministic(&mu.into())
            }
            other => panic!("{other}"),
        };
        json!({
            "KeyId": body["KeyId"],
            "Signature": base64::encode(signature.to_bytes().as_slice()),
            "SigningAlgorithm": "ML_DSA_SHAKE_256",
        })
    }
}

impl HttpClient for FakeKms {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        assert_eq!(req.url, URL);
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["KeyId"], KEY_ID);
        let target = req.headers.iter().find(|(name, _)| name == "x-amz-target");
        let answer = match target.unwrap().1.as_str() {
            "TrentService.GetPublicKey" => public_key_answer(),
            "TrentService.Sign" => self.sign(&body),
            other => panic!("{other}"),
        };
        Box::pin(async move { Ok(response(200, &[], &answer.to_string())) })
    }
}
