//! The requests, the answers and the errors of the signer for AWS KMS (CRY-13).
//!
//! The expected signatures of the requests come from an independent script with the Python
//! modules `hashlib` and `hmac`. The credentials are examples and are not real. No step used
//! the network.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::sync::Arc;

use pqauth_core::ports::{Duration, HttpClientError, OutboundMethod, UrlSource};
use pqauth_core::signer::{
    SigContext, SignInput, Signature, Signer as _, SignerError, SignerKey, VerifyingKey,
};
use pqauth_crypto::seal::Sealed;
use pqauth_signer_aws_kms::{AwsKmsSigner, ConfigError, CredentialsError, CredentialsSource as _};
use pqauth_testkit::{FakeHttpClient, now_or_never};
use serde_json::{Value, json};

use support::{
    FailingClient, HOST, KEY_ID, ListedCredentials, SECRET_KEY, SESSION_TOKEN, answer, clock,
    public_key, public_key_answer, signature_text, signer, signer_with,
};

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

/// Gets the public key of [`KEY_ID`] from a service that gives the answer of `http`.
fn get(http: &FakeHttpClient) -> Result<VerifyingKey, SignerError> {
    get_key(http, KEY_ID)
}

fn get_key(http: &FakeHttpClient, name: &str) -> Result<VerifyingKey, SignerError> {
    let signer = signer(http.clone(), None);
    now_or_never(signer.public_key(SignerKey::External(name))).unwrap()
}

/// Signs `message` with the key `name`.
fn sign(http: &FakeHttpClient, name: &str, message: &[u8]) -> Result<Signature, SignerError> {
    let signer = signer(http.clone(), None);
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, message);
    now_or_never(signer.sign(SignerKey::External(name), input)).unwrap()
}

fn signing() -> FakeHttpClient {
    answer(
        200,
        &[],
        &json!({"KeyId": KEY_ID, "Signature": signature_text(3_309)}),
    )
}

// The requests

#[test]
fn cry_13_aws_gets_one_signed_request_for_the_public_key() {
    let http = answer(200, &[], &public_key_answer());
    assert_eq!(get(&http), Ok(public_key()));
    let requests = http.requests();
    let [request] = requests.as_slice() else {
        panic!("the signer sent {} requests", requests.len());
    };
    assert_eq!(request.method, OutboundMethod::Post);
    assert_eq!(request.url, "https://kms.eu-west-1.amazonaws.com/");
    assert_eq!(
        core::str::from_utf8(&request.body).unwrap(),
        r#"{"KeyId":"1234abcd-12ab-34cd-56ef-1234567890ab"}"#
    );
    assert_eq!(
        request.headers,
        [
            header("host", HOST),
            header("content-type", "application/x-amz-json-1.1"),
            header("x-amz-target", "TrentService.GetPublicKey"),
            header("x-amz-date", "20261205T140311Z"),
            header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261205/eu-west-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=a484f8545955f6d4f68120c263f29dfd54a548891702c98c24ffa7f530fa5963"
            ),
        ]
    );
}

#[test]
fn cry_13_aws_gets_one_signed_request_for_a_signature_with_the_session_token() {
    let http = signing();
    let signer = signer(http.clone(), Some(SESSION_TOKEN));
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, b"header.payload");
    let signature = now_or_never(signer.sign(SignerKey::External(KEY_ID), input)).unwrap();
    assert_eq!(signature, Ok(Signature::from_bytes(&[7; 3_309])));
    let requests = http.requests();
    let [request] = requests.as_slice() else {
        panic!("the signer sent {} requests", requests.len());
    };
    assert_eq!(request.method, OutboundMethod::Post);
    assert_eq!(request.url, "https://kms.eu-west-1.amazonaws.com/");
    assert_eq!(
        core::str::from_utf8(&request.body).unwrap(),
        r#"{"KeyId":"1234abcd-12ab-34cd-56ef-1234567890ab","Message":"aGVhZGVyLnBheWxvYWQ=","MessageType":"RAW","SigningAlgorithm":"ML_DSA_SHAKE_256"}"#
    );
    assert_eq!(
        request.headers,
        [
            header("host", HOST),
            header("content-type", "application/x-amz-json-1.1"),
            header("x-amz-target", "TrentService.Sign"),
            header("x-amz-date", "20261205T140311Z"),
            header("x-amz-security-token", SESSION_TOKEN),
            header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261205/eu-west-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=27105366686688de779136433df6bda3e8bb768d4ae59f56a83f2d3f0d55dc94"
            ),
        ]
    );
}

#[test]
fn cry_13_aws_signs_a_long_message_with_the_external_mu() {
    for (length, kind, sent) in [
        (4_095, "RAW", 4_095),
        (4_096, "RAW", 4_096),
        (4_097, "EXTERNAL_MU", 64),
    ] {
        let http = signing();
        let message = vec![b'a'; length];
        sign(&http, KEY_ID, &message).unwrap();
        let body: Value = serde_json::from_slice(&http.requests()[0].body).unwrap();
        assert_eq!(body["MessageType"], kind, "{length}");
        let input = pqauth_codec::base64::decode(body["Message"].as_str().unwrap()).unwrap();
        assert_eq!(input.len(), sent);
        if kind == "RAW" {
            assert_eq!(input, message);
        } else {
            let mu = public_key().external_mu(SigContext::Jws, &message);
            assert_eq!(input, mu.unwrap());
        }
    }
}

#[test]
fn cry_13_aws_gets_the_credentials_and_the_time_for_each_request() {
    let http = signing();
    let clock = clock();
    let signer = AwsKmsSigner::new(
        Arc::new(http.clone()),
        Arc::new(clock.clone()),
        ListedCredentials::new(&[Some("token-1"), Some("token-2")]),
        "eu-west-1",
        None,
    )
    .unwrap();
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, b"m");
    let call = || now_or_never(signer.sign(SignerKey::External(KEY_ID), input)).unwrap();
    for _ in 0..2 {
        call().unwrap();
        clock.advance(Duration::from_secs(60));
    }
    // The source fails at the third call. The signer sends no request.
    assert_eq!(call(), Err(SignerError::Unavailable));
    let values = |name: &str| -> Vec<String> {
        let headers = http
            .requests()
            .into_iter()
            .flat_map(|request| request.headers);
        headers
            .filter(|(own, _)| own == name)
            .map(|(_, value)| value)
            .collect()
    };
    assert_eq!(values("x-amz-security-token"), ["token-1", "token-2"]);
    assert_eq!(
        values("x-amz-date"),
        ["20261205T140311Z", "20261205T140411Z"]
    );
    assert_eq!(http.requests().len(), 2);
}

#[test]
fn cry_13_a_credential_with_a_line_break_does_not_reach_aws_kms() {
    let http = answer(200, &[], &public_key_answer());
    let signer = signer(http.clone(), Some("token\r\nX-Other: 1"));
    let result = now_or_never(signer.public_key(SignerKey::External(KEY_ID))).unwrap();
    assert_eq!(result, Err(SignerError::Refused));
    assert_eq!(http.requests(), []);
}

// The configuration

#[test]
fn adp_7_the_url_of_aws_kms_comes_from_the_configuration() {
    let http = answer(200, &[], &public_key_answer());
    get(&http).unwrap();
    assert_eq!(http.requests()[0].url_source, UrlSource::Configuration);
}

fn config_error(region: &str, host: Option<&str>) -> Option<ConfigError> {
    AwsKmsSigner::new(
        Arc::new(FakeHttpClient::new()),
        Arc::new(clock()),
        ListedCredentials::new(&[]),
        region,
        host,
    )
    .err()
}

#[test]
fn cry_13_the_configuration_can_give_a_different_host_for_aws_kms() {
    for (region, host) in [
        (
            "eu-west-1",
            "vpce-0a1b-2c3d.kms.eu-west-1.vpce.amazonaws.com",
        ),
        ("us-east-1", "kms-fips.us-east-1.amazonaws.com"),
        ("cn-north-1", "kms.cn-north-1.amazonaws.com.cn"),
    ] {
        let url = format!("https://{host}/");
        let http = support::answer_at(&url, 200, &[], &public_key_answer());
        let signer = signer_with(
            http.clone(),
            ListedCredentials::new(&[None]),
            region,
            Some(host),
        );
        let result = now_or_never(signer.public_key(SignerKey::External(KEY_ID))).unwrap();
        assert_eq!(result, Ok(public_key()), "{host}");
        let request = &http.requests()[0];
        assert_eq!(request.headers[0], header("host", host));
        let scope = format!("/20261205/{region}/kms/aws4_request,");
        assert!(request.headers[4].1.contains(&scope), "{region}");
    }
}

#[test]
fn cry_13_a_host_of_aws_kms_is_only_a_dns_name() {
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
        assert_eq!(
            config_error("eu-west-1", Some(host)),
            Some(ConfigError::Host),
            "{host:?}"
        );
    }
    let longest = format!("{}a", "a.".repeat(126));
    assert_eq!(longest.len(), 253);
    assert_eq!(config_error("eu-west-1", Some(&longest)), None);
}

#[test]
fn cry_13_a_region_of_aws_kms_is_one_dns_label() {
    for region in [
        "",
        "eu-west-1.evil.example/",
        "evil.example#",
        "a@b",
        "a/b",
        "a:1",
        "EU-WEST-1",
        "eu west",
        "eu-west-1\n",
        "-a",
        "a-",
    ] {
        for host in [None, Some("kms.example")] {
            assert_eq!(
                config_error(region, host),
                Some(ConfigError::Region),
                "{region:?}"
            );
        }
    }
    assert_eq!(config_error("us-gov-west-1", None), None);
}

#[test]
fn cry_13_a_region_in_a_different_domain_must_have_a_host_for_aws_kms() {
    for region in [
        "cn-north-1",
        "us-iso-east-1",
        "us-isob-east-1",
        "eu-isoe-west-1",
        "eusc-de-east-1",
    ] {
        assert_eq!(
            config_error(region, None),
            Some(ConfigError::Region),
            "{region}"
        );
        assert_eq!(config_error(region, Some("kms.example")), None, "{region}");
    }
}

// The identifier of the key

#[test]
fn cry_13_aws_accepts_a_key_identifier_and_a_key_arn() {
    for name in [
        KEY_ID,
        "mrk-1234abcd12ab34cd56ef1234567890ab",
        "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab",
    ] {
        let http = answer(200, &[], &public_key_answer());
        assert_eq!(get_key(&http, name), Ok(public_key()), "{name}");
        let body: Value = serde_json::from_slice(&http.requests()[0].body).unwrap();
        assert_eq!(body["KeyId"], name);
    }
}

#[test]
fn cry_13_aws_refuses_an_alias_and_each_other_identifier_with_no_request() {
    for name in [
        "",
        "alias/tokens",
        "alias/aws/kms",
        "arn:aws:kms:eu-west-1:111122223333:alias/tokens",
        "arn:aws:kms:eu-west-1:111122223333:key/",
        "arn:aws:kms:eu-west-1:111122223333:key/a/b",
        "arn:aws:kms:eu-west-1:111122223333:key/a:b",
        "arn:aws:kms:eu-west-1:111122223333:a",
        "arn:aws:kms:eu-west-1:1111:key/a",
        "arn:aws:kms:eu-west-1:11112222333a:key/a",
        "arn:aws:kms::111122223333:key/a",
        "arn:aws:s3:eu-west-1:111122223333:key/a",
        "arn:other:kms:eu-west-1:111122223333:key/a",
        "ARN:aws:kms:eu-west-1:111122223333:key/a",
        "key/1234abcd",
        "1234abcd ",
        "1234\nabcd",
        "1234_abcd",
        "cl\u{e9}",
    ] {
        let http = answer(200, &[], &public_key_answer());
        assert_eq!(get_key(&http, name), Err(SignerError::Refused), "{name:?}");
        assert_eq!(
            sign(&http, name, b"m"),
            Err(SignerError::Refused),
            "{name:?}"
        );
        assert_eq!(http.requests(), [], "{name:?}");
    }
}

#[test]
fn cry_13_aws_refuses_a_sealed_key_with_no_request() {
    let seed = Sealed::from_bytes(&[0; 78]);
    let http = signing();
    let signer = signer(http.clone(), None);
    let sealed = SignerKey::Sealed {
        kid: KEY_ID,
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
fn cry_8_aws_refuses_the_webauthn_context_with_no_request() {
    let http = signing();
    let signer = signer(http.clone(), None);
    let key = public_key();
    let input = SignInput::new(&key, SigContext::WebAuthn, b"m");
    let result = now_or_never(signer.sign(SignerKey::External(KEY_ID), input)).unwrap();
    assert_eq!(result, Err(SignerError::Refused));
    assert_eq!(http.requests(), []);
}

// The answer with the public key

/// Gives the result for the usual answer with the field `name` set to `value`.
fn with_field(name: &str, value: Value) -> Result<VerifyingKey, SignerError> {
    let mut body = public_key_answer();
    body[name] = value;
    get(&answer(200, &[], &body))
}

#[test]
fn cry_13_aws_refuses_a_public_key_in_a_different_form() {
    use pqauth_codec::base64::{decode, encode};
    let answer = public_key_answer();
    let der = decode(answer["PublicKey"].as_str().unwrap()).unwrap();
    assert_eq!(der.len(), 22 + 1_952);
    for index in 0..22 {
        let mut other = der.clone();
        other[index] ^= 1;
        let result = with_field("PublicKey", json!(encode(&other)));
        assert_eq!(result, Err(SignerError::Refused), "{index}");
    }
    let mut long = der.clone();
    long.push(0);
    for other in [&der[..der.len() - 1], &der[22..], &der[..22], &long, &[]] {
        let result = with_field("PublicKey", json!(encode(other)));
        assert_eq!(result, Err(SignerError::Refused), "{}", other.len());
    }
    let text = answer["PublicKey"].as_str().unwrap();
    for other in [
        json!(null),
        json!(7),
        json!("%%%%"),
        json!(format!("{text}\n")),
        json!(text.trim_end_matches('=').replacen('A', "_", 1)),
    ] {
        assert_eq!(with_field("PublicKey", other), Err(SignerError::Refused));
    }
}

#[test]
fn cry_13_aws_refuses_a_key_with_a_different_spec_usage_or_algorithm() {
    for (name, value) in [
        ("KeySpec", json!("ML_DSA_44")),
        ("KeySpec", json!("ML_DSA_87")),
        ("KeySpec", json!("ECC_NIST_P256")),
        ("KeySpec", json!(null)),
        ("KeyUsage", json!("KEY_AGREEMENT")),
        ("KeyUsage", json!(null)),
        ("SigningAlgorithms", json!(["ECDSA_SHA_256"])),
        ("SigningAlgorithms", json!([])),
        ("SigningAlgorithms", json!("ML_DSA_SHAKE_256")),
        ("SigningAlgorithms", json!(null)),
    ] {
        let result = with_field(name, value.clone());
        assert_eq!(result, Err(SignerError::Refused), "{name} {value}");
    }
}

#[test]
fn cry_13_aws_refuses_an_answer_that_is_not_the_json_of_the_call() {
    for body in ["", "{", "[]", "null", "{}", "\u{0}"] {
        let http = support::answer_text(200, &[], body);
        assert_eq!(get(&http), Err(SignerError::Refused), "{body:?}");
        assert_eq!(
            sign(&http, KEY_ID, b"m"),
            Err(SignerError::Refused),
            "{body:?}"
        );
    }
    for signature in [json!(null), json!(1), json!("%"), json!("c2lnbmF0dXJ")] {
        let http = answer(200, &[], &json!({"Signature": signature}));
        assert_eq!(
            sign(&http, KEY_ID, b"m"),
            Err(SignerError::Refused),
            "{signature}"
        );
    }
}

#[test]
fn cry_13_aws_refuses_a_signature_that_does_not_have_3309_bytes() {
    for (length, expected) in [
        (0, Err(SignerError::Refused)),
        (3_308, Err(SignerError::Refused)),
        (3_309, Ok(Signature::from_bytes(&[7; 3_309]))),
        (3_310, Err(SignerError::Refused)),
    ] {
        let http = answer(200, &[], &json!({"Signature": signature_text(length)}));
        assert!(sign(&http, KEY_ID, b"m") == expected, "{length}");
    }
}

// The errors

/// Gives the error of the two calls for the answer of `http`.
fn error_of(http: &FakeHttpClient) -> SignerError {
    let error = get(http).unwrap_err();
    assert_eq!(sign(http, KEY_ID, b"m"), Err(error));
    error
}

#[test]
fn cry_13_the_status_of_aws_kms_tells_if_a_later_call_can_succeed() {
    for (status, expected) in [
        (201, SignerError::Refused),
        (302, SignerError::Refused),
        (400, SignerError::Refused),
        (403, SignerError::Refused),
        (404, SignerError::Refused),
        (408, SignerError::Unavailable),
        (429, SignerError::Unavailable),
        (499, SignerError::Refused),
        (500, SignerError::Unavailable),
        (503, SignerError::Unavailable),
        (599, SignerError::Unavailable),
    ] {
        let http = answer(status, &[], &public_key_answer());
        assert_eq!(error_of(&http), expected, "{status}");
    }
}

#[test]
fn cry_13_a_temporary_error_of_aws_kms_is_unavailable() {
    for name in [
        "ThrottlingException",
        "ExpiredTokenException",
        "ExpiredToken",
        "RequestTimeoutException",
        "DependencyTimeoutException",
        "KeyUnavailableException",
        "KMSInternalException",
    ] {
        let namespace = format!("com.amazonaws.kms#{name}");
        let with_url = format!("{namespace}:http://internal.example/");
        for http in [
            answer(400, &[], &json!({"__type": name})),
            answer(400, &[], &json!({"__type": namespace})),
            answer(400, &[("x-amzn-errortype", name)], &json!({})),
            answer(403, &[("X-Amzn-ErrorType", &with_url)], &json!({})),
        ] {
            assert_eq!(error_of(&http), SignerError::Unavailable, "{name}");
        }
    }
}

#[test]
fn cry_13_aws_reads_the_name_of_an_error_from_the_field_code() {
    for name in [
        "ThrottlingException",
        "com.amazonaws.kms#ThrottlingException",
        "ThrottlingException:http://internal.example/",
        "com.amazonaws.kms#ThrottlingException:http://internal.example/",
    ] {
        let http = answer(400, &[], &json!({"code": name}));
        assert_eq!(error_of(&http), SignerError::Unavailable, "{name}");
    }
    let http = answer(400, &[], &json!({"code": "AccessDeniedException"}));
    assert_eq!(error_of(&http), SignerError::Refused);
}

#[test]
fn cry_13_the_field_type_of_aws_kms_has_priority_over_the_field_code() {
    for (kind, code, expected) in [
        (
            "AccessDeniedException",
            "ThrottlingException",
            SignerError::Refused,
        ),
        (
            "ThrottlingException",
            "AccessDeniedException",
            SignerError::Unavailable,
        ),
    ] {
        let http = answer(400, &[], &json!({"__type": kind, "code": code}));
        assert_eq!(error_of(&http), expected, "{kind}");
    }
}

#[test]
fn cry_13_each_other_error_of_aws_kms_is_refused() {
    for name in [
        "AccessDeniedException",
        "DisabledException",
        "IncompleteSignatureException",
        "InvalidKeyUsageException",
        "KMSInvalidStateException",
        "NotFoundException",
        "UnrecognizedClientException",
        "ValidationException",
        "throttlingexception",
    ] {
        for http in [
            answer(
                400,
                &[],
                &json!({"__type": name, "message": "ThrottlingException"}),
            ),
            answer(400, &[("x-amzn-errortype", name)], &json!({})),
            // The header has priority over the body.
            answer(
                400,
                &[("x-amzn-errortype", name)],
                &json!({"__type": "ThrottlingException"}),
            ),
        ] {
            assert_eq!(error_of(&http), SignerError::Refused, "{name}");
        }
    }
}

#[test]
fn cry_13_an_error_of_the_http_client_becomes_an_error_of_the_aws_signer() {
    for (error, expected) in [
        (HttpClientError::Timeout, SignerError::Unavailable),
        (HttpClientError::Transport, SignerError::Unavailable),
        (HttpClientError::NotHttps, SignerError::Refused),
        (HttpClientError::ForbiddenAddress, SignerError::Refused),
        (HttpClientError::ResponseTooLarge, SignerError::Refused),
    ] {
        let source = ListedCredentials::new(&[None]);
        let signer = signer_with(FailingClient(error), source, "eu-west-1", None);
        let result = now_or_never(signer.public_key(SignerKey::External(KEY_ID))).unwrap();
        assert_eq!(result, Err(expected), "{error:?}");
    }
}

#[test]
fn pol_8_no_text_of_the_aws_signer_has_a_secret_or_text_of_the_service() {
    let http = answer(400, &[], &json!({"__type": "X", "message": "service-text"}));
    let source = ListedCredentials::new(&[Some(SESSION_TOKEN), Some(SESSION_TOKEN)]);
    let credentials = now_or_never(source.credentials()).unwrap().unwrap();
    let signer = signer_with(http.clone(), source, "eu-west-1", None);
    let key = public_key();
    let input = SignInput::new(&key, SigContext::Jws, b"private-claims");
    let error = now_or_never(signer.sign(SignerKey::External(KEY_ID), input))
        .unwrap()
        .unwrap_err();
    let request = &http.requests()[0];
    let text = format!(
        "{signer:?} {credentials:?} {input:?} {error:?} {error} {request:?} \
         {CredentialsError:?} {CredentialsError} {:?} {}",
        ConfigError::Host,
        ConfigError::Region
    );
    assert!(
        text.contains("AwsKmsSigner { region: \"eu-west-1\""),
        "{text}"
    );
    for secret in [
        SECRET_KEY,
        SESSION_TOKEN,
        "private-claims",
        "cHJpdmF0ZS1jbGFpbXM",
        "service-text",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
}
