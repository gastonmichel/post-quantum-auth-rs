//! The fakes for the tests of the signer for Google Cloud KMS.
#![allow(dead_code, unreachable_pub)]

use std::sync::{Arc, Mutex};

use pqauth_codec::base64;
use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse,
};
use pqauth_core::signer::{SigContext, VerifyingKey};
use pqauth_crypto::sig::{self, SigningKey};
use pqauth_signer_gcp_kms::{AccessTokenError, AccessTokenSource, GcpKmsSigner};
use pqauth_testkit::{FakeEntropy, FakeHttpClient};
use pqauth_types::Secret;
use serde_json::{Value, json};

pub const NAME: &str =
    "projects/app-1/locations/europe-west1/keyRings/auth/cryptoKeys/tokens_A/cryptoKeyVersions/12";
pub const KEY_URL: &str = "https://cloudkms.googleapis.com/v1/projects/app-1/locations/europe-west1/keyRings/auth/cryptoKeys/tokens_A/cryptoKeyVersions/12/publicKey?publicKeyFormat=NIST_PQC";
pub const SIGN_URL: &str = "https://cloudkms.googleapis.com/v1/projects/app-1/locations/europe-west1/keyRings/auth/cryptoKeys/tokens_A/cryptoKeyVersions/12:asymmetricSign";
pub const TOKEN: &str = "ya29.test-access_token~1+/==";

/// A source that gives each token of a list one time, and then fails.
pub struct ListedTokens(Mutex<Vec<&'static str>>);

impl ListedTokens {
    pub fn new(tokens: &[&'static str]) -> Arc<Self> {
        Arc::new(Self(Mutex::new(tokens.to_vec())))
    }
}

impl AccessTokenSource for ListedTokens {
    fn access_token(&self) -> BoxFuture<'_, Result<Secret<String>, AccessTokenError>> {
        let mut tokens = self.0.lock().unwrap();
        let item = (!tokens.is_empty()).then(|| tokens.remove(0));
        Box::pin(async move {
            item.map(|token| Secret::new(token.to_owned()))
                .ok_or(AccessTokenError)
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

/// A signer for the public host, with a token for one request.
pub fn signer(http: impl HttpClient + 'static) -> GcpKmsSigner {
    signer_with(http, &[TOKEN])
}

pub fn signer_with(http: impl HttpClient + 'static, tokens: &[&'static str]) -> GcpKmsSigner {
    GcpKmsSigner::new(Arc::new(http), ListedTokens::new(tokens), None).unwrap()
}

/// A service that gives the same answer to the two calls.
pub fn answer(status: u16, body: &Value) -> FakeHttpClient {
    answer_text(status, &body.to_string())
}

pub fn answer_text(status: u16, body: &str) -> FakeHttpClient {
    FakeHttpClient::new()
        .answer(OutboundMethod::Get, KEY_URL, response(status, body))
        .answer(OutboundMethod::Post, SIGN_URL, response(status, body))
}

pub fn response(status: u16, body: &str) -> OutboundResponse {
    OutboundResponse {
        status,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
    }
}

fn private_key() -> SigningKey {
    sig::generate(&FakeEntropy::with_seed(7)).unwrap()
}

/// An example of a signature with `length` bytes, in the base64 text of the service.
pub fn signature_text(length: usize) -> String {
    base64::encode(&vec![7; length])
}

/// The public key of the fake KMS.
pub fn public_key() -> VerifyingKey {
    private_key().verifying_key()
}

/// The answer of `getPublicKey`, with the fields that the documentation gives.
pub fn public_key_answer() -> Value {
    json!({
        "name": NAME,
        "algorithm": "PQ_SIGN_ML_DSA_65",
        "protectionLevel": "SOFTWARE",
        "publicKey": {"data": base64::encode(public_key().as_bytes()), "crc32cChecksum": "1"},
        "publicKeyFormat": "NIST_PQC",
    })
}

/// A fake KMS that has the ML-DSA-65 key [`NAME`].
#[derive(Clone, Default)]
pub struct FakeKms {
    /// The length of each message that the service signed.
    pub signed: Arc<Mutex<Vec<usize>>>,
}

impl HttpClient for FakeKms {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        let answer = match (req.method, req.url.as_str()) {
            (OutboundMethod::Get, KEY_URL) => public_key_answer(),
            (OutboundMethod::Post, SIGN_URL) => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let message = base64::decode(body["data"].as_str().unwrap()).unwrap();
                self.signed.lock().unwrap().push(message.len());
                let entropy = FakeEntropy::with_seed(9);
                let signature =
                    sig::sign(&private_key(), SigContext::Jws, &message, &entropy).unwrap();
                json!({
                    "signature": base64::encode(signature.as_bytes()),
                    "signatureCrc32c": "1",
                    "name": NAME,
                    "protectionLevel": "SOFTWARE",
                })
            }
            (_, url) => panic!("{url}"),
        };
        Box::pin(async move { Ok(response(200, &answer.to_string())) })
    }
}
