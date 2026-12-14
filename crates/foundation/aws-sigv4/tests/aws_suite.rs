//! The published test suite of Signature Version 4 (ADP-18).
//!
//! Source: the folder `tests/aws-signing-test-suite/v4` of the repository
//! `awslabs/aws-c-auth`, commit `cfde41cf579fda82a1c51df70650902b56bfc999`.
//! Each case uses the example key `AKIDEXAMPLE`, its example secret, the
//! region `us-east-1`, the service `service` and the time
//! `2015-08-30T12:36:00Z`. Each expected value is a copy of the file
//! `header-signature.txt` or `header-canonical-request.txt` of the case.
//!
//! The suite has 38 cases. These tests use 37 of them:
//!
//! - 24 cases give a signature. The test `adp_18_sigv4_suite_get_space`
//!   covers `get-space-normalized` and `get-space-unnormalized`. These two
//!   cases have the same request and the same signature.
//! - The case `get-header-value-multiline` has a line break in a header
//!   value. The crate refuses this value, thus the test expects the refusal.
//! - The cases `get-relative`, `get-relative-relative`, `get-slash`,
//!   `get-slash-dot-slash`, `get-slash-pointless-dot` and `get-slashes` have
//!   a path that is not normalized. Each case has a `-normalized` folder and
//!   an `-unnormalized` folder with the same request. The crate refuses this
//!   path, thus one test for each pair expects the refusal.
//!
//! The tests do not use the case `post-sts-header-after`. In this case the
//! session token is not in the signed headers. The crate always signs the
//! session token (ADP-18).
#![allow(clippy::unwrap_used)]

use pqauth_aws_sigv4::{Credentials, Payload, Request, SigningError, SigningParams, sign};
use pqauth_types::{Secret, Timestamp};

const ACCESS_KEY_ID: &str = "AKIDEXAMPLE";
const SECRET_ACCESS_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const HOST: (&str, &str) = ("Host", "example.amazonaws.com");

fn credentials() -> Credentials {
    Credentials::new(ACCESS_KEY_ID, Secret::new(SECRET_ACCESS_KEY.to_owned()))
}

fn params() -> SigningParams<'static> {
    SigningParams {
        region: "us-east-1",
        service: "service",
        time: "2015-08-30T12:36:00Z".parse::<Timestamp>().unwrap(),
        content_sha256_header: false,
    }
}

/// Signs a request with an empty body and gives the `Authorization` value.
fn authorization(method: &str, path: &str, query: &str, headers: &[(&str, &str)]) -> String {
    let request = Request {
        method,
        path,
        query,
        headers,
        payload: Payload::Bytes(b""),
    };
    let signed = sign(&request, &params(), &credentials()).unwrap();
    signed.get("authorization").unwrap().to_owned()
}

fn expected(signed_headers: &str, signature: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders={signed_headers}, Signature={signature}"
    )
}

#[test]
fn adp_18_sigv4_suite_get_vanilla() {
    assert_eq!(
        authorization("GET", "/", "", &[HOST]),
        expected(
            "host;x-amz-date",
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_vanilla() {
    assert_eq!(
        authorization("POST", "/", "", &[HOST]),
        expected(
            "host;x-amz-date",
            "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_query_order_key_case() {
    assert_eq!(
        authorization("GET", "/", "Param2=value2&Param1=value1", &[HOST]),
        expected(
            "host;x-amz-date",
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_utf8_query() {
    assert_eq!(
        authorization("GET", "/", "\u{1234}=bar", &[HOST]),
        expected(
            "host;x-amz-date",
            "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_query_order_encoded() {
    assert_eq!(
        authorization(
            "GET",
            "/",
            "Param-3=Value3&Param=Value2&%E1%88%B4=Value1",
            &[HOST]
        ),
        expected(
            "host;x-amz-date",
            "371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_query_unreserved() {
    let unreserved = "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    assert_eq!(
        authorization("GET", "/", &format!("{unreserved}={unreserved}"), &[HOST]),
        expected(
            "host;x-amz-date",
            "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_space() {
    assert_eq!(
        authorization("GET", "/example space/", "", &[HOST]),
        expected(
            "host;x-amz-date",
            "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_utf8() {
    assert_eq!(
        authorization("GET", "/\u{1234}", "", &[HOST]),
        expected(
            "host;x-amz-date",
            "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_unreserved() {
    assert_eq!(
        authorization(
            "GET",
            "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "",
            &[HOST]
        ),
        expected(
            "host;x-amz-date",
            "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_header_value_trim() {
    assert_eq!(
        authorization(
            "GET",
            "/",
            "",
            &[
                HOST,
                ("My-Header1", " value1"),
                ("My-Header2", " \"a   b   c\"")
            ]
        ),
        expected(
            "host;my-header1;my-header2;x-amz-date",
            "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_header_key_duplicate() {
    assert_eq!(
        authorization(
            "GET",
            "/",
            "",
            &[
                HOST,
                ("My-Header1", "value2"),
                ("My-Header1", "value2"),
                ("My-Header1", "value1"),
            ]
        ),
        expected(
            "host;my-header1;x-amz-date",
            "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_header_value_order() {
    assert_eq!(
        authorization(
            "GET",
            "/",
            "",
            &[
                HOST,
                ("My-Header1", "value4"),
                ("My-Header1", "value1"),
                ("My-Header1", "value3"),
                ("My-Header1", "value2"),
            ]
        ),
        expected(
            "host;my-header1;x-amz-date",
            "08c7e5a9acfcfeb3ab6b2185e75ce8b1deb5e634ec47601a50643f830c755c01"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_header_value_case() {
    assert_eq!(
        authorization("POST", "/", "", &[HOST, ("My-Header1", "VALUE1")]),
        expected(
            "host;my-header1;x-amz-date",
            "cdbc9802e29d2942e5e10b5bccfdd67c5f22c7c4e8ae67b53629efa58b974b7d"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_with_session_token() {
    let token = "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267";
    let credentials = credentials().with_session_token(Secret::new(token.to_owned()));
    let request = Request {
        method: "GET",
        path: "/",
        query: "",
        headers: &[HOST],
        payload: Payload::Bytes(b""),
    };
    let signed = sign(&request, &params(), &credentials).unwrap();
    assert_eq!(signed.get("x-amz-security-token"), Some(token));
    assert_eq!(
        signed.get("authorization").unwrap(),
        expected(
            "host;x-amz-date;x-amz-security-token",
            "07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_x_www_form_urlencoded() {
    let request = Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            HOST,
            ("Content-Length", "13"),
        ],
        payload: Payload::Bytes(b"Param1=value1"),
    };
    let params = SigningParams {
        content_sha256_header: true,
        ..params()
    };
    let signed = sign(&request, &params, &credentials()).unwrap();
    assert_eq!(
        signed.get("x-amz-content-sha256"),
        Some("9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e")
    );
    assert_eq!(
        signed.get("authorization").unwrap(),
        expected(
            "content-length;content-type;host;x-amz-content-sha256;x-amz-date",
            "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_header_key_case() {
    assert_eq!(
        authorization("POST", "/", "", &[HOST]),
        expected(
            "host;x-amz-date",
            "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_header_key_sort() {
    assert_eq!(
        authorization("POST", "/", "", &[HOST, ("My-Header1", "value1")]),
        expected(
            "host;my-header1;x-amz-date",
            "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_empty_query_key() {
    assert_eq!(
        authorization("GET", "/", "Param1=value1", &[HOST]),
        expected(
            "host;x-amz-date",
            "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_get_vanilla_query() {
    assert_eq!(
        authorization("GET", "/", "", &[HOST]),
        expected(
            "host;x-amz-date",
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_vanilla_empty_query_value() {
    assert_eq!(
        authorization("POST", "/", "Param1=value1", &[HOST]),
        expected(
            "host;x-amz-date",
            "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_vanilla_query() {
    assert_eq!(
        authorization("POST", "/", "Param1=value1", &[HOST]),
        expected(
            "host;x-amz-date",
            "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_sts_header_before() {
    let token = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
    let credentials = credentials().with_session_token(Secret::new(token.to_owned()));
    let request = Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &[HOST],
        payload: Payload::Bytes(b""),
    };
    let signed = sign(&request, &params(), &credentials).unwrap();
    assert_eq!(signed.get("x-amz-security-token"), Some(token));
    assert_eq!(
        signed.get("authorization").unwrap(),
        expected(
            "host;x-amz-date;x-amz-security-token",
            "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"
        )
    );
}

#[test]
fn adp_18_sigv4_suite_post_x_www_form_urlencoded_parameters() {
    let request = Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &[
            (
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            HOST,
            ("Content-Length", "13"),
        ],
        payload: Payload::Bytes(b"Param1=value1"),
    };
    let params = SigningParams {
        content_sha256_header: true,
        ..params()
    };
    let signed = sign(&request, &params, &credentials()).unwrap();
    assert_eq!(
        signed.get("x-amz-content-sha256"),
        Some("9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e")
    );
    assert_eq!(
        signed.get("authorization").unwrap(),
        expected(
            "content-length;content-type;host;x-amz-content-sha256;x-amz-date",
            "328d1b9eaadca9f5818ef05e8392801e091653bafec24fcab71e7344e7f51422"
        )
    );
}

/// Signs a request with an empty body and gives the error.
fn refusal(path: &str, headers: &[(&str, &str)]) -> SigningError {
    let request = Request {
        method: "GET",
        path,
        query: "",
        headers,
        payload: Payload::Bytes(b""),
    };
    sign(&request, &params(), &credentials()).unwrap_err()
}

/// The suite signs the value with the line breaks changed to spaces. The
/// crate refuses a value with a line break (ADP-18).
#[test]
fn adp_18_sigv4_suite_get_header_value_multiline_is_refused() {
    assert_eq!(
        refusal(
            "/",
            &[HOST, ("My-Header1", "value1\n  value2\n     value3")]
        ),
        SigningError::InvalidHeader
    );
}

#[test]
fn adp_18_sigv4_suite_get_relative_is_refused() {
    assert_eq!(refusal("/example/..", &[HOST]), SigningError::InvalidPath);
}

#[test]
fn adp_18_sigv4_suite_get_relative_relative_is_refused() {
    assert_eq!(
        refusal("/example1/example2/../..", &[HOST]),
        SigningError::InvalidPath
    );
}

#[test]
fn adp_18_sigv4_suite_get_slash_is_refused() {
    assert_eq!(refusal("//", &[HOST]), SigningError::InvalidPath);
}

#[test]
fn adp_18_sigv4_suite_get_slash_dot_slash_is_refused() {
    assert_eq!(refusal("/./", &[HOST]), SigningError::InvalidPath);
}

#[test]
fn adp_18_sigv4_suite_get_slash_pointless_dot_is_refused() {
    assert_eq!(refusal("/./example", &[HOST]), SigningError::InvalidPath);
}

#[test]
fn adp_18_sigv4_suite_get_slashes_is_refused() {
    assert_eq!(refusal("//example//", &[HOST]), SigningError::InvalidPath);
}
