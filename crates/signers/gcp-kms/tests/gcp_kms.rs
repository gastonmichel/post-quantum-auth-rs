//! The requests, the answers and the errors of the signer for Google Cloud KMS (CRY-13).
//!
//! The access token is an example and is not real. No step used the network.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::sync::Arc;

use pqauth_codec::base64;
use pqauth_core::ports::{HttpClientError, OutboundMethod, UrlSource};
use pqauth_core::signer::{
    SigContext, SignInput, Signature, Signer, SignerError, SignerKey, VerifyingKey,
};
use pqauth_crypto::seal::Sealed;
use pqauth_signer_gcp_kms::{AccessTokenError, ConfigError, GcpKmsSigner};
use pqauth_testkit::{FakeHttpClient, now_or_never};
use serde_json::json;

use support::{
    FailingClient, KEY_URL, ListedTokens, NAME, SIGN_URL, TOKEN, answer, answer_text, public_key,
    public_key_answer, response, signature_text, signer, signer_with,
};

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

fn get_with(signer: &GcpKmsSigner, name: &str) -> Result<VerifyingKey, SignerError> {
    now_or_never(signer.public_key(SignerKey::External(name))).unwrap()
}

fn sign_with(signer: &GcpKmsSigner, name: &str, message: &[u8]) -> Result<Signature, SignerError> {
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, message);
    now_or_never(signer.sign(SignerKey::External(name), input)).unwrap()
}

fn get(http: &FakeHttpClient) -> Result<VerifyingKey, SignerError> {
    get_with(&signer(http.clone()), NAME)
}

fn sign(http: &FakeHttpClient, message: &[u8]) -> Result<Signature, SignerError> {
    sign_with(&signer(http.clone()), NAME, message)
}

fn signing() -> FakeHttpClient {
    answer(
        200,
        &json!({"name": NAME, "signature": signature_text(3_309)}),
    )
}

// The requests

#[test]
fn cry_13_google_gets_one_request_for_the_public_key() {
    let http = answer(200, &public_key_answer());
    assert_eq!(get(&http), Ok(public_key()));
    let requests = http.requests();
    let [request] = requests.as_slice() else {
        panic!("the signer sent {} requests", requests.len());
    };
    assert_eq!(request.method, OutboundMethod::Get);
    assert_eq!(request.url, KEY_URL);
    let authorization = header("authorization", "Bearer ya29.test-access_token~1+/==");
    assert_eq!(request.headers, [authorization]);
    assert_eq!(request.body, [] as [u8; 0]);
}

#[test]
fn cry_13_google_gets_one_request_for_a_signature() {
    let http = signing();
    let signature = sign(&http, b"header.payload");
    assert_eq!(signature, Ok(Signature::from_bytes(&[7; 3_309])));
    let requests = http.requests();
    let [request] = requests.as_slice() else {
        panic!("the signer sent {} requests", requests.len());
    };
    assert_eq!(request.method, OutboundMethod::Post);
    assert_eq!(request.url, SIGN_URL);
    assert_eq!(
        request.headers,
        [
            header("authorization", "Bearer ya29.test-access_token~1+/=="),
            header("content-type", "application/json"),
        ]
    );
    assert_eq!(
        core::str::from_utf8(&request.body).unwrap(),
        r#"{"data":"aGVhZGVyLnBheWxvYWQ="}"#
    );
}

#[test]
fn cry_13_google_gets_no_message_of_more_than_64_kib() {
    let http = signing();
    sign(&http, &vec![b'a'; 65_536]).unwrap();
    assert_eq!(http.requests().len(), 1);
    let result = sign(&http, &vec![b'a'; 65_537]);
    assert_eq!(result, Err(SignerError::Refused));
    assert_eq!(http.requests().len(), 1);
}

#[test]
fn cry_13_google_gets_a_new_access_token_for_each_request() {
    let http = signing();
    let signer = signer_with(http.clone(), &["token-1", "token-2"]);
    for _ in 0..2 {
        sign_with(&signer, NAME, b"m").unwrap();
    }
    // The source fails at the third call. The signer sends no request.
    assert_eq!(
        sign_with(&signer, NAME, b"m"),
        Err(SignerError::Unavailable)
    );
    assert_eq!(get_with(&signer, NAME), Err(SignerError::Unavailable));
    let tokens: Vec<String> = http
        .requests()
        .iter()
        .map(|request| request.headers[0].1.clone())
        .collect();
    assert_eq!(tokens, ["Bearer token-1", "Bearer token-2"]);
}

#[test]
fn cry_13_an_access_token_that_is_not_valid_does_not_reach_google() {
    for token in ["", "token\r\nX-Other: 1", "a b", "token\n", "t\u{f6}ken"] {
        let http = signing();
        let signer = signer_with(http.clone(), &[token, token]);
        assert_eq!(
            sign_with(&signer, NAME, b"m"),
            Err(SignerError::Refused),
            "{token:?}"
        );
        assert_eq!(
            get_with(&signer, NAME),
            Err(SignerError::Refused),
            "{token:?}"
        );
        assert_eq!(http.requests(), []);
    }
}

// The configuration

#[test]
fn adp_7_the_url_of_google_cloud_kms_comes_from_the_configuration() {
    let http = answer(200, &public_key_answer());
    get(&http).unwrap();
    assert_eq!(http.requests()[0].url_source, UrlSource::Configuration);
}

fn config_error(host: &str) -> Option<ConfigError> {
    let http = Arc::new(FakeHttpClient::new());
    GcpKmsSigner::new(http, ListedTokens::new(&[]), Some(host)).err()
}

#[test]
fn cry_13_the_configuration_can_give_a_different_host_for_google_cloud_kms() {
    let host = "cloudkms-endpoint1.p.googleapis.com";
    let url = KEY_URL.replace("cloudkms.googleapis.com", host);
    let body = response(200, &public_key_answer().to_string());
    let http = FakeHttpClient::new().answer(OutboundMethod::Get, url, body);
    let tokens = ListedTokens::new(&[TOKEN]);
    let signer = GcpKmsSigner::new(Arc::new(http), tokens, Some(host)).unwrap();
    assert_eq!(get_with(&signer, NAME), Ok(public_key()));
}

#[test]
fn cry_13_a_host_of_google_cloud_kms_is_only_a_dns_name() {
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = format!("{}com", "a.".repeat(126));
    for host in [
        "",
        "https://kms.example",
        "kms.example/",
        "kms.example/path",
        "user@kms.example",
        "user:password@kms.example",
        "kms.example:8443",
        "kms.example?a",
        "kms.example#a",
        "kms.example ",
        " kms.example",
        "kms example",
        "kms.example\n",
        "kms..example",
        ".kms.example",
        "kms.example.",
        "-kms.example",
        "kms-.example",
        "KMS.example",
        "kms_a.example",
        "kms.ex\u{e4}mple",
        "[::1]",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert_eq!(config_error(host), Some(ConfigError::Host), "{host:?}");
    }
    let longest = format!("{}a", "a.".repeat(126));
    assert_eq!(longest.len(), 253);
    assert_eq!(config_error(&longest), None);
}

// The name of the key

#[test]
fn cry_13_google_refuses_each_name_that_is_not_a_key_version_with_no_request() {
    let mut names = vec![
        String::new(),
        String::from("tokens"),
        format!("/{NAME}"),
        format!("{NAME}/"),
        format!("{NAME}/publicKey"),
        format!("{NAME}:asymmetricSign"),
        format!("{NAME} "),
        format!("{NAME}\n"),
        format!("{NAME}a"),
        format!("{NAME}/../11"),
        format!("https://evil.example/{NAME}"),
        NAME.strip_suffix("/cryptoKeyVersions/12")
            .unwrap()
            .to_owned(),
        NAME.strip_suffix("12").unwrap().to_owned(),
        NAME.replace("/12", "/latest"),
        NAME.replace("/12", "/-1"),
        NAME.replace("/12", "/1.2"),
        NAME.replace("projects", "folders"),
        NAME.replace("cryptoKeyVersions", "cryptokeyversions"),
        NAME.replace("/locations/europe-west1", ""),
        NAME.replace("/keyRings/auth", "//keyRings/auth"),
    ];
    // Each of the four names in the middle of the path.
    for part in ["app-1", "europe-west1", "auth", "tokens_A"] {
        for other in [
            "", ".", "..", "a/b", "a?b", "a#b", "a%2Fb", "%2e%2e", "a b", "a\\b", "a:b", "a.b",
            "a@b", "a\r\nb", "\u{e9}",
        ] {
            names.push(NAME.replace(&format!("/{part}/"), &format!("/{other}/")));
        }
        names.push(NAME.replace(&format!("/{part}/"), "/"));
    }
    for name in names {
        let http = answer(200, &public_key_answer());
        let signer = signer_with(http.clone(), &[TOKEN, TOKEN]);
        assert_eq!(
            get_with(&signer, &name),
            Err(SignerError::Refused),
            "{name:?}"
        );
        assert_eq!(
            sign_with(&signer, &name, b"m"),
            Err(SignerError::Refused),
            "{name:?}"
        );
        assert_eq!(http.requests(), [], "{name:?}");
    }
}

#[test]
fn cry_13_google_refuses_a_sealed_key_with_no_request() {
    let seed = Sealed::from_bytes(&[0; 78]);
    let http = answer(200, &public_key_answer());
    let signer = signer_with(http.clone(), &[TOKEN, TOKEN]);
    let sealed = SignerKey::Sealed {
        kid: NAME,
        seed: &seed,
    };
    let result = now_or_never(signer.public_key(sealed)).unwrap();
    assert_eq!(result, Err(SignerError::Refused));
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, b"m");
    let result = now_or_never(signer.sign(sealed, input)).unwrap();
    assert_eq!(result, Err(SignerError::Refused));
    assert_eq!(http.requests(), []);
}

#[test]
fn cry_8_google_refuses_the_webauthn_context_with_no_request() {
    let http = signing();
    let signer = signer_with(http.clone(), &[TOKEN, TOKEN]);
    let key = public_key();
    let input = SignInput::new(&key, SigContext::WebAuthn, b"m");
    let result = now_or_never(signer.sign(SignerKey::External(NAME), input)).unwrap();
    assert_eq!(result, Err(SignerError::Refused));
    assert_eq!(http.requests(), []);
}

// The answers

#[test]
fn cry_13_google_refuses_a_public_key_in_a_different_form() {
    let key = public_key();
    let key = key.as_bytes();
    let long = [key, &[0]].concat();
    let text = base64::encode(key);
    for data in [
        json!(base64::encode(&key[1..])),
        json!(base64::encode(&long)),
        json!(""),
        json!(null),
        json!(7),
        json!("%%%%"),
        json!(format!("{text}\n")),
        json!(format!("{text}=")),
        json!(text.trim_end_matches('=')),
    ] {
        let mut body = public_key_answer();
        body["publicKey"]["data"] = data;
        assert_eq!(get(&answer(200, &body)), Err(SignerError::Refused));
    }
}

#[test]
fn cry_13_google_refuses_a_key_with_a_different_name_algorithm_or_format() {
    for (field, value) in [
        ("algorithm", json!("PQ_SIGN_ML_DSA_65_EXTERNAL_MU")),
        ("algorithm", json!("PQ_SIGN_ML_DSA_44")),
        ("algorithm", json!("EC_SIGN_P256_SHA256")),
        ("algorithm", json!(null)),
        ("publicKeyFormat", json!("PEM")),
        ("publicKeyFormat", json!(null)),
        ("name", json!(NAME.replace("/12", "/11"))),
        ("name", json!(null)),
        ("publicKey", json!(null)),
    ] {
        let mut body = public_key_answer();
        body[field] = value.clone();
        let result = get(&answer(200, &body));
        assert_eq!(result, Err(SignerError::Refused), "{field} {value}");
    }
}

#[test]
fn cry_13_google_refuses_a_signature_for_a_different_key() {
    for name in [json!(NAME.replace("/12", "/11")), json!(null)] {
        let http = answer(
            200,
            &json!({"name": name, "signature": signature_text(3_309)}),
        );
        assert_eq!(sign(&http, b"m"), Err(SignerError::Refused), "{name}");
    }
}

/// Gives the errors of the two calls for an answer with the name `name`.
fn errors_for_name(name: &str) -> [Option<SignerError>; 2] {
    let mut body = public_key_answer();
    body["name"] = json!(name);
    let key = get(&answer(200, &body)).err();
    let body = json!({"name": name, "signature": signature_text(3_309)});
    [key, sign(&answer(200, &body), b"m").err()]
}

#[test]
fn cry_13_google_accepts_the_number_of_the_project_in_the_answer() {
    let name = NAME.replace("/app-1/", "/123456789012/");
    assert_eq!(errors_for_name(&name), [None, None]);
}

#[test]
fn cry_13_google_accepts_the_identifier_of_the_project_for_its_number() {
    let name = NAME.replace("/app-1/", "/123456789012/");
    let http = FakeHttpClient::new().answer(
        OutboundMethod::Get,
        KEY_URL.replace("/app-1/", "/123456789012/"),
        response(200, &public_key_answer().to_string()),
    );
    assert_eq!(get_with(&signer(http), &name), Ok(public_key()));
}

#[test]
fn cry_13_google_refuses_an_answer_with_a_difference_after_the_project() {
    let suffix = NAME.strip_prefix("projects/app-1/").unwrap();
    for name in [
        NAME.replace("europe-west1", "europe-west2"),
        NAME.replace("/auth/", "/other/"),
        NAME.replace("tokens_A", "tokens_B"),
        NAME.replace("/12", "/11"),
        NAME.replace("/12", "/123"),
        NAME.replace("projects/", "folders/"),
        NAME.replace("/app-1/", "//"),
        NAME.replace("/app-1/", "/app-1/app-1/"),
        NAME.replace("/app-1/", "/"),
        format!("/{NAME}"),
        format!("{NAME}/"),
        suffix.to_owned(),
        String::from("projects/app-1"),
        String::new(),
    ] {
        let refused = Some(SignerError::Refused);
        assert_eq!(errors_for_name(&name), [refused, refused], "{name:?}");
    }
}

#[test]
fn cry_13_google_refuses_an_answer_that_is_not_the_json_of_the_call() {
    for body in ["", "{", "[]", "null", "{}", "\u{0}"] {
        let http = answer_text(200, body);
        assert_eq!(get(&http), Err(SignerError::Refused), "{body:?}");
        assert_eq!(sign(&http, b"m"), Err(SignerError::Refused), "{body:?}");
    }
    for signature in [json!(null), json!(1), json!("%"), json!("c2lnbmF0dXJ")] {
        let http = answer(200, &json!({"name": NAME, "signature": signature}));
        assert_eq!(sign(&http, b"m"), Err(SignerError::Refused), "{signature}");
    }
}

#[test]
fn cry_13_google_refuses_a_signature_that_does_not_have_3309_bytes() {
    for (length, expected) in [
        (0, Err(SignerError::Refused)),
        (3_308, Err(SignerError::Refused)),
        (3_309, Ok(Signature::from_bytes(&[7; 3_309]))),
        (3_310, Err(SignerError::Refused)),
    ] {
        let http = answer(
            200,
            &json!({"name": NAME, "signature": signature_text(length)}),
        );
        assert!(sign(&http, b"m") == expected, "{length}");
    }
}

// The errors

#[test]
fn cry_13_the_status_of_google_tells_if_a_later_call_can_succeed() {
    for (status, expected) in [
        (201, SignerError::Refused),
        (302, SignerError::Refused),
        (400, SignerError::Refused),
        (401, SignerError::Unavailable),
        (403, SignerError::Refused),
        (404, SignerError::Refused),
        (408, SignerError::Unavailable),
        (429, SignerError::Unavailable),
        (499, SignerError::Refused),
        (500, SignerError::Unavailable),
        (503, SignerError::Unavailable),
        (599, SignerError::Unavailable),
    ] {
        let http = answer(status, &public_key_answer());
        assert_eq!(get(&http), Err(expected), "{status}");
        let http = answer(
            status,
            &json!({"name": NAME, "signature": signature_text(3_309)}),
        );
        assert_eq!(sign(&http, b"m"), Err(expected), "{status}");
    }
}

#[test]
fn cry_13_an_error_of_the_http_client_becomes_an_error_of_the_google_signer() {
    for (error, expected) in [
        (HttpClientError::Timeout, SignerError::Unavailable),
        (HttpClientError::Transport, SignerError::Unavailable),
        (HttpClientError::NotHttps, SignerError::Refused),
        (HttpClientError::ForbiddenAddress, SignerError::Refused),
        (HttpClientError::ResponseTooLarge, SignerError::Refused),
    ] {
        let signer = signer_with(FailingClient(error), &[TOKEN, TOKEN]);
        assert_eq!(get_with(&signer, NAME), Err(expected), "{error:?}");
        assert_eq!(sign_with(&signer, NAME, b"m"), Err(expected), "{error:?}");
    }
}

#[test]
fn pol_8_no_text_of_the_google_signer_has_a_secret_or_text_of_the_service() {
    let http = answer(400, &json!({"error": {"message": "service-text"}}));
    let signer = signer(http.clone());
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, b"private-claims");
    let error = now_or_never(signer.sign(SignerKey::External(NAME), input))
        .unwrap()
        .unwrap_err();
    let request = &http.requests()[0];
    let text = format!(
        "{signer:?} {input:?} {error:?} {error} {request:?} {AccessTokenError:?} \
         {AccessTokenError} {:?} {}",
        ConfigError::Host,
        ConfigError::Host
    );
    let start = "GcpKmsSigner { host: \"cloudkms.googleapis.com\"";
    assert!(text.contains(start), "{text}");
    for secret in [
        TOKEN,
        "private-claims",
        "cHJpdmF0ZS1jbGFpbXM",
        "service-text",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
}
