//! The tests of the discovery document, of the key set fetch and of the cache (OAC-11).

use pqauth_codec::origin::Origin;
use pqauth_core::ports::UrlSource;
use serde_json::{Value, json};

use super::*;

const ISSUER: &str = "https://issuer.example";

fn document() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": "https://issuer.example/authorize",
        "token_endpoint": "https://issuer.example/token",
        "jwks_uri": "https://issuer.example/jwks",
        "userinfo_endpoint": "https://issuer.example/userinfo",
        "authorization_response_iss_parameter_supported": true,
    })
}

fn read_with(
    value: &Value,
    issuer: &str,
    origins: &[Origin],
) -> Result<ProviderMetadata, DocumentError> {
    ProviderMetadata::from_json(value.to_string().as_bytes(), issuer, origins)
}

fn read(value: &Value) -> Result<ProviderMetadata, DocumentError> {
    read_with(value, ISSUER, &[])
}

fn with(name: &str, member: Value) -> Value {
    let mut value = document();
    value[name] = member;
    value
}

fn without(name: &str) -> Value {
    let mut value = document();
    value.as_object_mut().unwrap().remove(name);
    value
}

#[test]
fn oac_11_the_issuer_is_an_https_url_with_no_query_and_no_fragment() {
    for issuer in [
        ISSUER,
        "https://issuer.example/",
        "https://issuer.example/tenant",
        "https://issuer.example/tenant/",
        "https://issuer.example:8443/tenant",
    ] {
        assert!(is_issuer(issuer), "{issuer}");
    }
    for issuer in [
        "http://issuer.example",
        "https://issuer.example?x=1",
        "https://issuer.example/tenant?x",
        "https://issuer.example#x",
        "https://issuer.example/#",
        "https://user@issuer.example",
        "https://ISSUER.example",
        "https://issuer.example/a b",
        "issuer.example",
        "",
    ] {
        assert!(!is_issuer(issuer), "{issuer}");
    }
}

#[test]
fn oac_11_the_address_of_the_document_is_the_issuer_with_no_slash_at_its_end() {
    let cases = [
        (
            ISSUER,
            "https://issuer.example/.well-known/openid-configuration",
        ),
        (
            "https://issuer.example/",
            "https://issuer.example/.well-known/openid-configuration",
        ),
        (
            "https://issuer.example/tenant",
            "https://issuer.example/tenant/.well-known/openid-configuration",
        ),
        (
            "https://issuer.example/tenant/",
            "https://issuer.example/tenant/.well-known/openid-configuration",
        ),
    ];
    for (issuer, url) in cases {
        assert_eq!(document_url(issuer), url, "{issuer}");
    }
}

#[test]
fn oac_11_a_correct_document_gives_the_five_values() {
    let metadata = read(&document()).unwrap();
    assert_eq!(
        metadata.authorization_endpoint().url(),
        "https://issuer.example/authorize"
    );
    assert_eq!(
        metadata.token_endpoint().url(),
        "https://issuer.example/token"
    );
    assert_eq!(metadata.jwks_uri().url(), "https://issuer.example/jwks");
    assert_eq!(
        metadata.userinfo_endpoint().unwrap().url(),
        "https://issuer.example/userinfo"
    );
    assert!(metadata.iss_parameter_supported());

    let metadata = read(&without("userinfo_endpoint")).unwrap();
    assert!(metadata.userinfo_endpoint().is_none());
    let metadata = read(&without("authorization_response_iss_parameter_supported")).unwrap();
    assert!(!metadata.iss_parameter_supported());
}

#[test]
fn oac_11_the_issuer_of_the_document_must_be_exactly_the_issuer_of_the_configuration() {
    for issuer in [
        "https://issuer.example/",
        "https://other.example",
        "https://ISSUER.example",
        "https://issuer.example:443",
        "http://issuer.example",
        "",
    ] {
        assert_eq!(
            read(&with("issuer", json!(issuer))),
            Err(DocumentError::Issuer),
            "{issuer}"
        );
    }
    assert_eq!(read(&without("issuer")), Err(DocumentError::Issuer));
    assert_eq!(
        read(&with("issuer", json!(null))),
        Err(DocumentError::Malformed)
    );
    // The configuration with a slash at its end needs the document with the same slash.
    let slash = "https://issuer.example/tenant/";
    let value = with("issuer", json!(slash));
    assert!(read_with(&value, slash, &[]).is_ok());
    assert_eq!(
        read_with(&value, "https://issuer.example/tenant", &[]),
        Err(DocumentError::Issuer)
    );
    // An issuer of the configuration that is not correct gives no document.
    let query = "https://issuer.example?x";
    let value = with("issuer", json!(query));
    assert_eq!(read_with(&value, query, &[]), Err(DocumentError::Issuer));
}

#[test]
fn oac_11_the_first_three_members_are_necessary() {
    for name in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        assert_eq!(
            read(&without(name)),
            Err(DocumentError::MissingMember),
            "{name}"
        );
    }
}

#[test]
fn oac_11_a_member_of_a_different_type_makes_the_document_not_valid() {
    for name in [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
    ] {
        for member in [json!(null), json!(1), json!(["https://issuer.example/x"])] {
            assert_eq!(
                read(&with(name, member)),
                Err(DocumentError::Malformed),
                "{name}"
            );
        }
    }
    for member in [json!(null), json!("true"), json!(1)] {
        let value = with("authorization_response_iss_parameter_supported", member);
        assert_eq!(read(&value), Err(DocumentError::Malformed));
    }
}

#[test]
fn oac_11_each_address_obeys_the_rules_for_an_endpoint() {
    for name in [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
    ] {
        for url in [
            "http://issuer.example/x",
            "https://issuer.example/x#f",
            "https://issuer.example/x#",
            "https://user@issuer.example/x",
            "https://user:pass@issuer.example/x",
            "https://issuer.example/a b",
            "/x",
            "",
        ] {
            assert_eq!(
                read(&with(name, json!(url))),
                Err(DocumentError::Endpoint),
                "{name} {url}"
            );
        }
    }
}

#[test]
fn oac_11_the_document_is_one_json_object_with_no_duplicate_member() {
    let duplicate = r#"{"issuer":"https://issuer.example","issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/a","token_endpoint":"https://issuer.example/t","jwks_uri":"https://issuer.example/j"}"#;
    assert_eq!(
        ProviderMetadata::from_json(duplicate.as_bytes(), ISSUER, &[]),
        Err(DocumentError::Malformed)
    );
    let inner = r#"{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/a","token_endpoint":"https://issuer.example/t","jwks_uri":"https://issuer.example/j","x":{"a":1,"a":2}}"#;
    assert_eq!(
        ProviderMetadata::from_json(inner.as_bytes(), ISSUER, &[]),
        Err(DocumentError::Malformed)
    );
    for text in ["", "[]", "null", "\"x\"", "{", "{} {}"] {
        assert_eq!(
            ProviderMetadata::from_json(text.as_bytes(), ISSUER, &[]),
            Err(DocumentError::Malformed),
            "{text}"
        );
    }
}

#[test]
fn oac_11_the_document_has_256_kib_or_less() {
    let fill = |len: usize| {
        let mut value = document();
        let base = value.to_string().len() + r#","x":"""#.len();
        value["x"] = json!("a".repeat(len - base));
        let text = value.to_string();
        assert_eq!(text.len(), len);
        text
    };
    let text = fill(MAX_DOCUMENT_LEN);
    assert!(ProviderMetadata::from_json(text.as_bytes(), ISSUER, &[]).is_ok());
    let text = fill(MAX_DOCUMENT_LEN + 1);
    assert_eq!(
        ProviderMetadata::from_json(text.as_bytes(), ISSUER, &[]),
        Err(DocumentError::TooLarge)
    );
}

#[test]
fn oac_11_pqauth_ignores_the_members_that_it_does_not_read() {
    let mut value = document();
    value["id_token_signing_alg_values_supported"] = json!(["none", "HS256"]);
    value["code_challenge_methods_supported"] = json!([]);
    value["claims_parameter_supported"] = json!(true);
    // pqauth reads no such member. Thus the values are the same as with no such member.
    assert_eq!(read(&value).unwrap(), read(&document()).unwrap());
}

#[test]
fn oac_11_only_the_origin_of_the_issuer_and_the_named_origins_are_from_the_configuration() {
    let named = [Origin::parse("https://oauth2.example").unwrap()];
    let value = with("issuer", json!("https://issuer.example/tenant"));
    let metadata = read_with(&value, "https://issuer.example/tenant", &named);
    assert_eq!(
        metadata.unwrap().token_endpoint().source(),
        UrlSource::Configuration
    );

    let fixed = |url: &str| {
        let mut value = with("jwks_uri", json!(url));
        value["issuer"] = json!("https://issuer.example/tenant");
        read_with(&value, "https://issuer.example/tenant", &named)
            .map(|metadata| metadata.jwks_uri().source())
    };
    assert_eq!(
        fixed("https://issuer.example/jwks"),
        Ok(UrlSource::Configuration)
    );
    assert_eq!(
        fixed("https://issuer.example/other/jwks"),
        Ok(UrlSource::Configuration)
    );
    assert_eq!(
        fixed("https://oauth2.example/certs"),
        Ok(UrlSource::Configuration)
    );
    for url in [
        "https://issuer.example.attacker.example/jwks",
        "https://issuer.example:8443/jwks",
        "https://oauth2.example:444/certs",
        "https://sub.issuer.example/jwks",
        "https://169.254.169.254/latest",
        "https://localhost/jwks",
        "https://attacker.example/jwks",
    ] {
        assert_eq!(fixed(url), Ok(UrlSource::Outside), "{url}");
    }
}

#[test]
fn oac_11_the_debug_form_of_the_values_shows_no_text_of_the_provider() {
    let value = with(
        "token_endpoint",
        json!("https://issuer.example/text-of-the-idp"),
    );
    let metadata = read(&value).unwrap();
    let text = format!("{metadata:?} {:?}", metadata.token_endpoint());
    assert!(!text.contains("text-of-the-idp"), "{text}");
    assert!(!text.contains("issuer.example"), "{text}");
}

// The requests and the cache.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse,
};
use pqauth_core::{Auth, ErrorCode};
use pqauth_testkit::{TestPorts, now_or_never};

const DOCUMENT_URL: &str = "https://issuer.example/.well-known/openid-configuration";
const JWKS_URL: &str = "https://issuer.example/jwks";
const HOUR: Duration = Duration::from_hours(1);
const SECOND: Duration = Duration::from_secs(1);

#[derive(Default)]
struct IdpState {
    answers: HashMap<String, (u16, Vec<u8>)>,
    requests: Vec<OutboundRequest>,
    held: bool,
    /// A clock that the next request to the address moves forward, as a slow answer does.
    slow: Option<(String, pqauth_testkit::FakeClock, Duration)>,
}

/// A provider for the tests. Its answers can change, and it can hold its answers.
#[derive(Clone, Default)]
struct Idp(Arc<Mutex<IdpState>>);

impl Idp {
    fn raw(&self, url: &str, status: u16, body: impl Into<Vec<u8>>) {
        let mut state = self.0.lock().unwrap();
        state.answers.insert(url.to_owned(), (status, body.into()));
    }

    fn json(&self, url: &str, value: &Value) {
        self.raw(url, 200, value.to_string());
    }

    fn remove(&self, url: &str) {
        self.0.lock().unwrap().answers.remove(url);
    }

    fn hold(&self, held: bool) {
        self.0.lock().unwrap().held = held;
    }

    fn slow(&self, url: &str, clock: &pqauth_testkit::FakeClock, by: Duration) {
        self.0.lock().unwrap().slow = Some((url.to_owned(), clock.clone(), by));
    }

    fn requests(&self) -> Vec<(String, UrlSource)> {
        let state = self.0.lock().unwrap();
        let requests = state.requests.iter();
        requests.map(|r| (r.url.clone(), r.url_source)).collect()
    }

    fn count(&self, url: &str) -> usize {
        self.requests().iter().filter(|(u, _)| u == url).count()
    }

    /// The provider of the tests: the document of [`ISSUER`] and one key.
    fn standard() -> Self {
        let idp = Self::default();
        idp.json(DOCUMENT_URL, &document());
        idp.json(JWKS_URL, &key_set(&["k1"]));
        idp
    }
}

impl HttpClient for Idp {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        assert_eq!(req.method, OutboundMethod::Get);
        let mut state = self.0.lock().unwrap();
        let answer = state.answers.get(&req.url).cloned();
        if state
            .slow
            .as_ref()
            .is_some_and(|(url, _, _)| *url == req.url)
        {
            let (_, clock, by) = state.slow.take().unwrap();
            clock.advance(by);
        }
        state.requests.push(req);
        drop(state);
        let mut result = Some(
            answer.map_or(Err(HttpClientError::Transport), |(status, body)| {
                Ok(OutboundResponse {
                    status,
                    headers: Vec::new(),
                    body,
                })
            }),
        );
        let shared = Arc::clone(&self.0);
        Box::pin(core::future::poll_fn(move |_| {
            if shared.lock().unwrap().held {
                Poll::Pending
            } else {
                Poll::Ready(result.take().unwrap())
            }
        }))
    }
}

/// An EC key with the identifier `kid`. The first byte of `x` comes from the identifier.
fn jwk(kid: &str) -> Value {
    let x = [kid.bytes().last().unwrap_or(1); 32];
    json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "x": pqauth_codec::base64url::encode(&x),
        "y": pqauth_codec::base64url::encode(&[2; 32]),
    })
}

fn key_set(kids: &[&str]) -> Value {
    json!({ "keys": kids.iter().map(|kid| jwk(kid)).collect::<Vec<_>>() })
}

fn auth(ports: &TestPorts, idp: &Idp) -> Auth {
    pqauth_testkit::builder(ports)
        .unwrap()
        .http_client(idp.clone())
        .build()
        .unwrap()
}

fn run<F: Future>(future: F) -> F::Output {
    now_or_never(future).expect("the fakes answer at once")
}

fn provider() -> Discovery<'static> {
    Discovery {
        issuer: ISSUER,
        origins: &[],
    }
}

fn get_document(cache: &ProviderCache, auth: &Auth) -> Result<ProviderMetadata, ErrorCode> {
    run(cache.document(auth, provider())).map_err(|error| error.code())
}

fn get_keys(cache: &ProviderCache, auth: &Auth) -> Result<Arc<ProviderKeys>, ErrorCode> {
    run(cache.keys(auth, provider())).map_err(|error| error.code())
}

#[test]
fn oac_11_the_cache_fetches_the_document_from_the_address_of_the_issuer() {
    for (issuer, url) in [
        (
            "https://issuer.example/tenant",
            "https://issuer.example/tenant/.well-known/openid-configuration",
        ),
        (
            "https://issuer.example/tenant/",
            "https://issuer.example/tenant/.well-known/openid-configuration",
        ),
        ("https://issuer.example/", DOCUMENT_URL),
    ] {
        let idp = Idp::default();
        idp.json(url, &with("issuer", json!(issuer)));
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let provider = Discovery {
            issuer,
            origins: &[],
        };
        assert!(
            run(cache.document(&auth(&ports, &idp), provider)).is_ok(),
            "{issuer}"
        );
        assert_eq!(idp.requests(), [(url.to_owned(), UrlSource::Configuration)]);
    }
}

#[test]
fn oac_11_a_different_issuer_in_the_fetched_document_gives_unavailable() {
    for issuer in ["https://issuer.example/", "https://other.example"] {
        let idp = Idp::default();
        idp.json(DOCUMENT_URL, &with("issuer", json!(issuer)));
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let error = get_document(&cache, &auth(&ports, &idp)).unwrap_err();
        assert_eq!(error, ErrorCode::Unavailable, "{issuer}");
    }
}

#[test]
fn oac_11_the_key_set_request_has_the_source_of_the_origin_of_its_address() {
    let named = [Origin::parse("https://oauth2.example").unwrap()];
    for (jwks, source) in [
        ("https://issuer.example/certs", UrlSource::Configuration),
        ("https://oauth2.example/certs", UrlSource::Configuration),
        ("https://attacker.example/certs", UrlSource::Outside),
        (
            "https://issuer.example.attacker.example/certs",
            UrlSource::Outside,
        ),
        ("https://issuer.example:8443/certs", UrlSource::Outside),
        ("https://oauth2.example:8443/certs", UrlSource::Outside),
    ] {
        let idp = Idp::default();
        idp.json(DOCUMENT_URL, &with("jwks_uri", json!(jwks)));
        idp.json(jwks, &key_set(&["k1"]));
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let provider = Discovery {
            issuer: ISSUER,
            origins: &named,
        };
        let keys = run(cache.keys(&auth(&ports, &idp), provider)).unwrap();
        assert_eq!(keys.len(), 1);
        let expected = [
            (DOCUMENT_URL.to_owned(), UrlSource::Configuration),
            (jwks.to_owned(), source),
        ];
        assert_eq!(idp.requests(), expected, "{jwks}");
    }
}

#[test]
fn oac_11_only_the_status_200_is_an_answer() {
    for status in [201, 204, 302, 304, 400, 404, 500, 503] {
        let idp = Idp::standard();
        idp.raw(DOCUMENT_URL, status, document().to_string());
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let auth = auth(&ports, &idp);
        assert_eq!(
            get_document(&cache, &auth).unwrap_err(),
            ErrorCode::Unavailable,
            "{status}"
        );

        let idp = Idp::standard();
        idp.raw(JWKS_URL, status, key_set(&["k1"]).to_string());
        let auth = self::auth(&ports, &idp);
        assert!(get_document(&cache, &auth).is_ok());
        assert_eq!(
            get_keys(&cache, &auth).unwrap_err(),
            ErrorCode::Unavailable,
            "{status}"
        );
    }
}

#[test]
fn oac_11_a_body_of_more_than_256_kib_gives_unavailable() {
    let fill = |value: &Value, len: usize| {
        let mut value = value.clone();
        let base = value.to_string().len() + r#","x":"""#.len();
        value["x"] = json!("a".repeat(len - base));
        let text = value.to_string();
        assert_eq!(text.len(), len);
        text
    };
    for (len, expected) in [(MAX_DOCUMENT_LEN, true), (MAX_DOCUMENT_LEN + 1, false)] {
        let idp = Idp::standard();
        idp.raw(DOCUMENT_URL, 200, fill(&document(), len));
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        assert_eq!(
            get_document(&cache, &auth(&ports, &idp)).is_ok(),
            expected,
            "{len}"
        );

        let idp = Idp::standard();
        idp.raw(JWKS_URL, 200, fill(&key_set(&["k1"]), len));
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        assert_eq!(
            get_keys(&cache, &auth(&ports, &idp)).is_ok(),
            expected,
            "{len}"
        );
    }
}

#[test]
fn oac_11_a_body_with_a_duplicate_member_gives_unavailable() {
    let idp = Idp::standard();
    let text = document().to_string();
    let duplicate = text.replacen('{', r#"{"jwks_uri":"https://issuer.example/jwks","#, 1);
    idp.raw(DOCUMENT_URL, 200, duplicate);
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    assert_eq!(
        get_document(&cache, &auth(&ports, &idp)).unwrap_err(),
        ErrorCode::Unavailable
    );

    let idp = Idp::standard();
    idp.raw(JWKS_URL, 200, r#"{"keys":[],"keys":[]}"#);
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    assert_eq!(
        get_keys(&cache, &auth(&ports, &idp)).unwrap_err(),
        ErrorCode::Unavailable
    );
}

#[test]
fn oac_11_a_failed_request_gives_unavailable() {
    let idp = Idp::default();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    assert_eq!(
        get_document(&cache, &auth(&ports, &idp)).unwrap_err(),
        ErrorCode::Unavailable
    );
}

#[test]
fn oac_11_no_error_and_no_debug_form_shows_a_text_of_the_provider() {
    let text = "text-of-the-idp";
    let answers = [
        (DOCUMENT_URL, 500, text.to_owned()),
        (
            DOCUMENT_URL,
            200,
            with("issuer", json!(format!("https://{text}.example"))).to_string(),
        ),
        (
            DOCUMENT_URL,
            200,
            with("jwks_uri", json!(format!("http://{text}.example"))).to_string(),
        ),
        (DOCUMENT_URL, 200, format!("{{\"error\":\"{text}\"}}")),
        (JWKS_URL, 200, format!("{{\"error\":\"{text}\"}}")),
        (JWKS_URL, 400, format!("{{\"error\":\"{text}\"}}")),
    ];
    for (url, status, body) in answers {
        let idp = Idp::standard();
        idp.raw(url, status, body);
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let error = run(cache.keys(&auth(&ports, &idp), provider())).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unavailable);
        let shown = format!("{error:?} {error} {cache:?}");
        assert!(!shown.contains(text), "{shown}");
    }
    let idp = Idp::standard();
    idp.json(
        DOCUMENT_URL,
        &with(
            "token_endpoint",
            json!(format!("https://issuer.example/{text}")),
        ),
    );
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let metadata = get_keys(&cache, &auth(&ports, &idp)).map(|_| ());
    assert!(metadata.is_ok());
    let shown = format!("{cache:?} {:?}", get_document(&cache, &auth(&ports, &idp)));
    assert!(
        !shown.contains(text) && !shown.contains("issuer.example"),
        "{shown}"
    );
}

#[test]
fn oac_11_the_cache_sends_a_request_only_when_a_value_is_necessary() {
    let idp = Idp::standard();
    let ports = TestPorts::new();
    let auth = auth(&ports, &idp);
    // A new cache and its clone send no request, also with an `Auth` value with the client.
    let cache = ProviderCache::default();
    let clone = cache.clone();
    assert_eq!(idp.requests(), []);
    // The same client gets the request of the first use.
    assert!(get_document(&clone, &auth).is_ok());
    assert_eq!(
        idp.requests(),
        [(DOCUMENT_URL.to_owned(), UrlSource::Configuration)]
    );
    assert!(get_document(&cache, &auth).is_ok());
    assert_eq!(idp.requests().len(), 1);
}

#[test]
fn oac_11_with_no_cache_of_the_application_each_configuration_makes_its_own() {
    let idp = Idp::standard();
    let ports = TestPorts::new();
    let auth = auth(&ports, &idp);
    let first = crate::OAuthClientConfig::new([]);
    let second = crate::OAuthClientConfig::new([]);
    assert!(get_document(&first.provider_cache, &auth).is_ok());
    assert_eq!(entries(&first.provider_cache), 1);
    assert_eq!(entries(&second.provider_cache), 0);
    // The second configuration fetches its own document.
    assert!(get_document(&second.provider_cache, &auth).is_ok());
    assert_eq!(idp.count(DOCUMENT_URL), 2);
}

#[test]
fn oac_11_the_document_and_the_key_set_are_valid_for_one_hour_after_the_fetch() {
    for (wait, again) in [
        (HOUR.checked_sub(SECOND).unwrap(), 0),
        (HOUR, 1),
        (HOUR + SECOND, 1),
    ] {
        let idp = Idp::standard();
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let auth = auth(&ports, &idp);
        assert!(get_keys(&cache, &auth).is_ok());
        assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (1, 1));
        ports.clock.advance(wait);
        assert!(get_document(&cache, &auth).is_ok());
        assert!(get_keys(&cache, &auth).is_ok());
        let counts = (idp.count(DOCUMENT_URL), idp.count(JWKS_URL));
        assert_eq!(counts, (1 + again, 1 + again), "{wait:?}");
    }
}

#[test]
fn oac_11_the_key_set_has_its_own_time() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_document(&cache, &auth).is_ok());
    ports.clock.advance(HOUR / 2);
    assert!(get_keys(&cache, &auth).is_ok());
    ports.clock.advance(HOUR / 2);
    // The document is one hour old, and the key set is 30 minutes old. pqauth gets a valid
    // document before it uses the key set. The key set stays, because its address is the same.
    assert!(get_keys(&cache, &auth).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (2, 1));
    assert!(get_document(&cache, &auth).is_ok());
    assert_eq!(idp.count(DOCUMENT_URL), 2);
}

#[test]
fn oac_11_pqauth_never_uses_an_older_value_when_the_provider_does_not_answer() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_keys(&cache, &auth).is_ok());
    ports.clock.advance(HOUR);
    idp.remove(JWKS_URL);
    // The document is fetched again, but the key set fails.
    assert_eq!(get_keys(&cache, &auth).unwrap_err(), ErrorCode::Unavailable);
    ports.clock.advance(HOUR);
    idp.remove(DOCUMENT_URL);
    assert_eq!(
        get_document(&cache, &auth).unwrap_err(),
        ErrorCode::Unavailable
    );
    assert_eq!(get_keys(&cache, &auth).unwrap_err(), ErrorCode::Unavailable);
}

#[test]
fn oac_11_an_entry_with_a_time_in_the_future_is_not_valid() {
    let idp = Idp::standard();
    let cache = ProviderCache::new();
    let (late, early) = (TestPorts::new(), TestPorts::new());
    late.clock.advance(HOUR / 2);
    assert!(get_keys(&cache, &auth(&late, &idp)).is_ok());
    // A clock that is one second before the fetch does not use the entry.
    early.clock.advance((HOUR / 2).checked_sub(SECOND).unwrap());
    assert!(get_keys(&cache, &auth(&early, &idp)).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (2, 2));
}

#[test]
fn oac_11_one_cache_serves_two_auth_values() {
    let idp = Idp::standard();
    let ports = TestPorts::new();
    let cache = ProviderCache::new();
    let shared = cache.clone();
    assert!(get_keys(&cache, &auth(&ports, &idp)).is_ok());
    // The application makes `Auth` again for the next request, as on Workers.
    assert!(get_keys(&shared, &auth(&ports, &idp)).is_ok());
    assert!(get_document(&shared, &auth(&ports, &idp)).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (1, 1));
    // A different cache fetches again.
    assert!(get_keys(&ProviderCache::new(), &auth(&ports, &idp)).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (2, 2));
}

#[test]
fn oac_11_the_cache_has_one_entry_for_each_issuer() {
    let idp = Idp::standard();
    let other = "https://other.example";
    let other_url = "https://other.example/.well-known/openid-configuration";
    idp.json(other_url, &with("issuer", json!(other)));
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_document(&cache, &auth).is_ok());
    let provider = Discovery {
        issuer: other,
        origins: &[],
    };
    assert!(run(cache.document(&auth, provider)).is_ok());
    assert!(run(cache.document(&auth, provider)).is_ok());
    assert!(get_document(&cache, &auth).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(other_url)), (1, 1));
}

#[test]
fn oac_11_two_requests_can_fetch_the_same_missing_entry_at_the_same_time() {
    let idp = Idp::default();
    idp.json(
        DOCUMENT_URL,
        &without("authorization_response_iss_parameter_supported"),
    );
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    idp.hold(true);
    let mut first = pin!(cache.document(&auth, provider()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    // The first request is in progress. The cache holds no lock, thus a second call runs. The
    // second request starts one second later, gets a different answer and ends first.
    idp.json(DOCUMENT_URL, &document());
    ports.clock.advance(SECOND);
    idp.hold(false);
    assert!(
        get_document(&cache, &auth)
            .unwrap()
            .iss_parameter_supported()
    );
    let Poll::Ready(result) = first.as_mut().poll(&mut cx) else {
        panic!("the first request must end");
    };
    // Each caller gets the answer of its own request.
    assert!(!result.unwrap().iss_parameter_supported());
    assert_eq!(idp.count(DOCUMENT_URL), 2);
    // The older answer does not replace the newer value.
    assert!(
        get_document(&cache, &auth)
            .unwrap()
            .iss_parameter_supported()
    );
    assert_eq!(idp.count(DOCUMENT_URL), 2);
}

#[test]
fn oac_11_an_older_key_set_answer_does_not_replace_a_newer_key_set() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_document(&cache, &auth).is_ok());
    idp.hold(true);
    let mut first = pin!(cache.keys(&auth, provider()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    idp.json(JWKS_URL, &key_set(&["k2"]));
    ports.clock.advance(SECOND);
    idp.hold(false);
    let k1 = ProviderKeys::from_json(key_set(&["k1"]).to_string().as_bytes()).unwrap();
    let k2 = ProviderKeys::from_json(key_set(&["k2"]).to_string().as_bytes()).unwrap();
    assert_eq!(*get_keys(&cache, &auth).unwrap(), k2);
    let Poll::Ready(result) = first.as_mut().poll(&mut cx) else {
        panic!("the first request must end");
    };
    assert_eq!(*result.unwrap(), k1);
    assert_eq!(*get_keys(&cache, &auth).unwrap(), k2);
    assert_eq!(idp.count(JWKS_URL), 2);
}

#[test]
fn oac_11_a_value_with_a_time_in_the_future_does_not_stop_the_store() {
    let idp = Idp::standard();
    let cache = ProviderCache::new();
    let (late, early) = (TestPorts::new(), TestPorts::new());
    late.clock.advance(HOUR / 2);
    assert!(get_keys(&cache, &auth(&late, &idp)).is_ok());
    let early = auth(&early, &idp);
    assert!(get_keys(&cache, &early).is_ok());
    // The values of `early` replaced the values from the future. Thus `early` uses them.
    assert!(get_keys(&cache, &early).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (2, 2));
}

// The verification of an ID token with the keys of the provider.

use pqauth_core::ports::{ForeignAlg, ForeignKey};
use pqauth_testkit::FakeForeignVerifier;

use crate::id_token::{Expected, IdTokenAlg};

const CLIENT: &str = "client-1";
const NONCE: &str = "n-0S6_WzA2Mj";
const MINUTE: Duration = Duration::from_mins(1);

/// Gives an ES256 token of the key `kid` of [`jwk`], with the fake signature of the testkit.
fn token(ports: &TestPorts, kid: &str) -> String {
    let now = ports.clock.now_secs();
    let header = json!({ "alg": "ES256", "kid": kid, "typ": "JWT" });
    let claims = json!({
        "iss": ISSUER, "aud": CLIENT, "sub": "248289761001", "nonce": NONCE,
        "iat": now, "exp": now + 600,
    });
    let encode = |value: &Value| pqauth_codec::base64url::encode(value.to_string().as_bytes());
    let input = format!("{}.{}", encode(&header), encode(&claims));
    let x = [kid.bytes().last().unwrap_or(1); 32];
    let key = ForeignKey::P256 { x: &x, y: &[2; 32] };
    let signature = FakeForeignVerifier::signature(ForeignAlg::Es256Jose, &key, input.as_bytes());
    format!("{input}.{}", pqauth_codec::base64url::encode(&signature))
}

trait Seconds {
    fn now_secs(&self) -> u64;
}

impl Seconds for pqauth_testkit::FakeClock {
    fn now_secs(&self) -> u64 {
        pqauth_core::ports::Clock::now(self).as_secs()
    }
}

fn verify_for(
    cache: &ProviderCache,
    auth: &Auth,
    provider: Discovery<'_>,
    token: &str,
) -> Result<String, ErrorCode> {
    let now = crate::support::now(auth).unwrap();
    let algorithms = [IdTokenAlg::Es256];
    let expected = Expected::new(
        &algorithms,
        provider.issuer,
        CLIENT,
        NONCE,
        MINUTE * 10,
        now,
    );
    let classical = FakeForeignVerifier::new();
    let verified = run(cache.verify(auth, provider, token, Some(&classical), &expected));
    verified
        .map(|token| token.subject().to_owned())
        .map_err(|error| error.code())
}

fn verify(cache: &ProviderCache, auth: &Auth, token: &str) -> Result<String, ErrorCode> {
    verify_for(cache, auth, provider(), token)
}

#[test]
fn oac_11_a_token_of_a_known_key_needs_no_second_fetch() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    for _ in 0..3 {
        assert_eq!(
            verify(&cache, &auth, &token(&ports, "k1")).unwrap(),
            "248289761001"
        );
    }
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (1, 1));
}

#[test]
fn oac_11_a_rotation_of_keys_fetches_the_key_set_again_one_time() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(verify(&cache, &auth, &token(&ports, "k1")).is_ok());
    // The provider rotates its keys. The first verification of a k2 token finds no key.
    idp.json(JWKS_URL, &key_set(&["k2"]));
    assert!(verify(&cache, &auth, &token(&ports, "k2")).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (1, 2));
    // The new key set is in the cache.
    assert!(verify(&cache, &auth, &token(&ports, "k2")).is_ok());
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k1")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
}

#[test]
fn oac_11_a_token_that_fails_a_different_check_gives_no_second_fetch() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    let good = token(&ports, "k1");
    let (head, _) = good.rsplit_once('.').unwrap();
    let forged = format!("{head}.{}", pqauth_codec::base64url::encode(&[0; 32]));
    assert_eq!(verify(&cache, &auth, &forged), Err(ErrorCode::InvalidToken));
    assert_eq!(
        verify(&cache, &auth, "not-a-token"),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 1);
}

#[test]
fn oac_11_one_hundred_tokens_of_an_unknown_key_in_one_minute_give_one_second_fetch() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(verify(&cache, &auth, &token(&ports, "k1")).is_ok());
    for _ in 0..100 {
        let result = verify(&cache, &auth, &token(&ports, "k9"));
        assert_eq!(result, Err(ErrorCode::InvalidToken));
        ports.clock.advance(Duration::from_millis(500));
    }
    // 50 seconds passed. The first unknown token fetched the key set again, the others not.
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (1, 2));
}

#[test]
fn oac_11_the_second_fetch_starts_at_most_one_time_in_each_minute() {
    for (wait, fetches) in [
        (MINUTE.checked_sub(SECOND).unwrap(), 2),
        (MINUTE, 3),
        (MINUTE + SECOND, 3),
    ] {
        let idp = Idp::standard();
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let auth = auth(&ports, &idp);
        assert_eq!(
            verify(&cache, &auth, &token(&ports, "k9")),
            Err(ErrorCode::InvalidToken)
        );
        assert_eq!(idp.count(JWKS_URL), 2);
        ports.clock.advance(wait);
        // During the minute, the token of a new key also gives invalid_token.
        idp.json(JWKS_URL, &key_set(&["k1", "k9"]));
        let result = verify(&cache, &auth, &token(&ports, "k9"));
        assert_eq!(result.is_ok(), fetches == 3, "{wait:?}");
        assert_eq!(idp.count(JWKS_URL), fetches, "{wait:?}");
    }
}

#[test]
fn oac_11_the_minute_limit_is_for_each_issuer_separately() {
    let other = "https://other.example";
    let other_document = "https://other.example/.well-known/openid-configuration";
    let other_jwks = "https://other.example/jwks";
    let idp = Idp::standard();
    let mut value = with("issuer", json!(other));
    value["jwks_uri"] = json!(other_jwks);
    idp.json(other_document, &value);
    idp.json(other_jwks, &key_set(&["k1"]));
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    let other_provider = Discovery {
        issuer: other,
        origins: &[],
    };
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
    // The limit of the first issuer does not stop the second fetch of a different issuer.
    let result = verify_for(&cache, &auth, other_provider, &token(&ports, "k9"));
    assert_eq!(result, Err(ErrorCode::InvalidToken));
    assert_eq!(idp.count(other_jwks), 2);
    let result = verify_for(&cache, &auth, other_provider, &token(&ports, "k9"));
    assert_eq!(result, Err(ErrorCode::InvalidToken));
    assert_eq!((idp.count(JWKS_URL), idp.count(other_jwks)), (2, 2));
}

#[test]
fn oac_11_a_failed_second_fetch_gives_unavailable_and_the_old_keys_stay() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(verify(&cache, &auth, &token(&ports, "k1")).is_ok());
    idp.raw(JWKS_URL, 500, "text-of-the-idp");
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k2")),
        Err(ErrorCode::Unavailable)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
    // The old key set stays until its time ends.
    ports.clock.advance(HOUR.checked_sub(SECOND).unwrap());
    assert!(verify(&cache, &auth, &token(&ports, "k1")).is_ok());
    assert_eq!(idp.count(JWKS_URL), 2);
    ports.clock.advance(SECOND);
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k1")),
        Err(ErrorCode::Unavailable)
    );
}

#[test]
fn oac_11_the_document_does_not_change_the_algorithms_of_the_definition() {
    let idp = Idp::standard();
    idp.json(
        DOCUMENT_URL,
        &with("id_token_signing_alg_values_supported", json!(["ES256"])),
    );
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    let now = crate::support::now(&auth).unwrap();
    let algorithms = [IdTokenAlg::MlDsa65];
    let expected = Expected::new(&algorithms, ISSUER, CLIENT, NONCE, MINUTE * 10, now);
    let classical = FakeForeignVerifier::new();
    let token = token(&ports, "k1");
    let result = run(cache.verify(&auth, provider(), &token, Some(&classical), &expected));
    assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidToken);
}

#[test]
fn oac_11_a_second_fetch_with_a_time_in_the_future_does_not_stop_a_second_fetch() {
    let idp = Idp::standard();
    let cache = ProviderCache::new();
    let (late, early) = (TestPorts::new(), TestPorts::new());
    late.clock.advance(MINUTE / 2);
    early
        .clock
        .advance((MINUTE / 2).checked_sub(SECOND).unwrap());
    let (late_auth, early_auth) = (auth(&late, &idp), auth(&early, &idp));
    // The two clocks give the same key set time: the fetch of `late` is in the future for
    // `early`. Thus each clock fetches its own key set before the token.
    assert!(verify(&cache, &late_auth, &token(&late, "k1")).is_ok());
    assert_eq!(
        verify(&cache, &late_auth, &token(&late, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
    assert_eq!(
        verify(&cache, &early_auth, &token(&early, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    // The key set of `late` is in the future: `early` fetches it. Then the time of the second
    // fetch of `late` is in the future, and it does not stop the second fetch of `early`.
    assert_eq!(idp.count(JWKS_URL), 4);
}

#[test]
fn oac_11_an_issuer_that_is_not_correct_sends_no_request() {
    for issuer in [
        "http://issuer.example",
        "https://issuer.example?x",
        "https://u@issuer.example",
    ] {
        let idp = Idp::standard();
        let (ports, cache) = (TestPorts::new(), ProviderCache::new());
        let provider = Discovery {
            issuer,
            origins: &[],
        };
        let result = run(cache.document(&auth(&ports, &idp), provider));
        assert_eq!(
            result.unwrap_err().code(),
            ErrorCode::Unavailable,
            "{issuer}"
        );
        assert_eq!(idp.requests(), [], "{issuer}");
    }
}

// The rules of the second review of OAC-11.

#[test]
fn oac_11_the_address_rules_refuse_an_uppercase_host_and_the_default_port() {
    for url in [
        "https://ISSUER.example/jwks",
        "https://Issuer.example/jwks",
        "https://issuer.example:443/jwks",
        "https://[::1]:443/jwks",
    ] {
        assert_eq!(
            read(&with("jwks_uri", json!(url))),
            Err(DocumentError::Endpoint),
            "{url}"
        );
    }
}

#[test]
fn oac_11_an_ip_address_and_a_host_with_a_dot_at_its_end_are_different_origins() {
    let named = [Origin::parse("https://oauth2.example").unwrap()];
    for url in [
        "https://issuer.example./jwks",
        "https://oauth2.example./certs",
        "https://[::1]/jwks",
        "https://[2001:db8::1]/jwks",
        "https://127.0.0.1/jwks",
    ] {
        let metadata = read_with(&with("jwks_uri", json!(url)), ISSUER, &named);
        let source = metadata.map(|metadata| metadata.jwks_uri().source());
        assert!(
            matches!(
                source,
                Ok(UrlSource::Outside) | Err(DocumentError::Endpoint)
            ),
            "{url} {source:?}"
        );
        assert_ne!(source, Ok(UrlSource::Configuration), "{url}");
    }
}

/// Gives the sources of the requests of a cache that two configurations share. Only one of
/// the two configurations names the origin of the key set address. The first configuration
/// fetches the document, and the second uses it and fetches the key set.
fn shared_sources(named_first: bool) -> Vec<(String, UrlSource)> {
    let jwks = "https://oauth2.example/certs";
    let idp = Idp::default();
    idp.json(DOCUMENT_URL, &with("jwks_uri", json!(jwks)));
    idp.json(jwks, &key_set(&["k1"]));
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    let named = [Origin::parse("https://oauth2.example").unwrap()];
    let with_named = Discovery {
        issuer: ISSUER,
        origins: &named,
    };
    let without_named = Discovery {
        issuer: ISSUER,
        origins: &[],
    };
    let (first, second) = if named_first {
        (with_named, without_named)
    } else {
        (without_named, with_named)
    };
    let source = |named: bool| {
        if named {
            UrlSource::Configuration
        } else {
            UrlSource::Outside
        }
    };
    let document = run(cache.document(&auth, first)).unwrap();
    assert_eq!(document.jwks_uri().source(), source(named_first));
    let document = run(cache.document(&auth, second)).unwrap();
    assert_eq!(document.jwks_uri().source(), source(!named_first));
    assert!(run(cache.keys(&auth, second)).is_ok());
    idp.requests()
}

#[test]
fn oac_11_the_source_of_an_address_comes_from_the_configuration_that_uses_the_document() {
    let jwks = String::from("https://oauth2.example/certs");
    let requests = shared_sources(true);
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[1], (jwks.clone(), UrlSource::Outside));
    let requests = shared_sources(false);
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[1], (jwks, UrlSource::Configuration));
}

const NEW_JWKS_URL: &str = "https://issuer.example/jwks2";

#[test]
fn oac_11_a_new_jwks_uri_gives_a_new_fetch_of_the_key_set() {
    let idp = Idp::standard();
    idp.json(NEW_JWKS_URL, &key_set(&["k2"]));
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_document(&cache, &auth).is_ok());
    ports.clock.advance(HOUR / 2);
    assert!(get_keys(&cache, &auth).is_ok());
    // At minute 60, the new document has a different jwks_uri. The key set is 30 minutes old,
    // but it belongs to the earlier address.
    ports.clock.advance(HOUR / 2);
    idp.json(DOCUMENT_URL, &with("jwks_uri", json!(NEW_JWKS_URL)));
    let k2 = ProviderKeys::from_json(key_set(&["k2"]).to_string().as_bytes()).unwrap();
    assert_eq!(*get_keys(&cache, &auth).unwrap(), k2);
    let counts = (
        idp.count(DOCUMENT_URL),
        idp.count(JWKS_URL),
        idp.count(NEW_JWKS_URL),
    );
    assert_eq!(counts, (2, 1, 1));
}

#[test]
fn oac_11_a_key_set_from_the_earlier_address_that_comes_after_the_change_is_not_used() {
    let idp = Idp::standard();
    idp.json(NEW_JWKS_URL, &key_set(&["k2"]));
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_document(&cache, &auth).is_ok());
    // At minute 59, a request for the key set of the earlier address starts and waits.
    ports.clock.advance(HOUR.checked_sub(MINUTE).unwrap());
    idp.hold(true);
    let mut old = pin!(cache.keys(&auth, provider()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(old.as_mut().poll(&mut cx).is_pending());
    // At minute 60, the new document has a different jwks_uri.
    ports.clock.advance(MINUTE);
    idp.hold(false);
    idp.json(DOCUMENT_URL, &with("jwks_uri", json!(NEW_JWKS_URL)));
    assert_eq!(
        get_document(&cache, &auth).unwrap().jwks_uri().url(),
        NEW_JWKS_URL
    );
    // Then the answer of the earlier address comes.
    let Poll::Ready(result) = old.as_mut().poll(&mut cx) else {
        panic!("the request must end");
    };
    assert!(result.is_ok());
    let k2 = ProviderKeys::from_json(key_set(&["k2"]).to_string().as_bytes()).unwrap();
    assert_eq!(*get_keys(&cache, &auth).unwrap(), k2);
    assert_eq!((idp.count(JWKS_URL), idp.count(NEW_JWKS_URL)), (1, 1));
}

#[test]
fn oac_11_the_time_of_the_key_set_is_the_time_immediately_before_its_own_request() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    // The request for the document takes 10 minutes.
    idp.slow(DOCUMENT_URL, &ports.clock, MINUTE * 10);
    assert!(get_keys(&cache, &auth).is_ok());
    // 69:59 after the start, the key set is 59:59 old. The document is fetched again.
    ports.clock.advance(HOUR.checked_sub(SECOND).unwrap());
    assert!(get_keys(&cache, &auth).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (2, 1));
    ports.clock.advance(SECOND);
    assert!(get_keys(&cache, &auth).is_ok());
    assert_eq!((idp.count(DOCUMENT_URL), idp.count(JWKS_URL)), (2, 2));
}

#[test]
fn oac_11_the_minute_starts_immediately_before_the_request_for_the_key_set() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    idp.slow(DOCUMENT_URL, &ports.clock, MINUTE * 10);
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
    // The second fetch started at minute 10, after the request for the document.
    ports.clock.advance(MINUTE.checked_sub(SECOND).unwrap());
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
    ports.clock.advance(SECOND);
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 3);
}

const OTHER: &str = "https://other.example";
const OTHER_DOCUMENT_URL: &str = "https://other.example/.well-known/openid-configuration";
const OTHER_JWKS_URL: &str = "https://other.example/jwks";

fn entries(cache: &ProviderCache) -> usize {
    cache.lock().len()
}

/// Adds the issuer [`OTHER`] with its own document and key set to `idp`.
fn add_other(idp: &Idp) -> Discovery<'static> {
    let mut value = with("issuer", json!(OTHER));
    value["jwks_uri"] = json!(OTHER_JWKS_URL);
    idp.json(OTHER_DOCUMENT_URL, &value);
    idp.json(OTHER_JWKS_URL, &key_set(&["k1"]));
    Discovery {
        issuer: OTHER,
        origins: &[],
    }
}

#[test]
fn oac_11_a_store_deletes_the_entries_with_no_valid_value() {
    let idp = Idp::standard();
    let other = add_other(&idp);
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(get_keys(&cache, &auth).is_ok());
    assert!(run(cache.document(&auth, other)).is_ok());
    assert_eq!(entries(&cache), 2);
    // One hour later, the values of the first issuer are not valid. The next store deletes them.
    ports.clock.advance(HOUR / 2);
    assert!(run(cache.keys(&auth, other)).is_ok());
    assert_eq!(entries(&cache), 2);
    ports.clock.advance(HOUR / 2);
    assert!(run(cache.document(&auth, other)).is_ok());
    assert_eq!(entries(&cache), 1);
    // The entry of the second issuer stays, and the first issuer can come again.
    assert!(get_document(&cache, &auth).is_ok());
    assert_eq!(entries(&cache), 2);
}

#[test]
fn oac_11_a_store_does_not_delete_a_minute_limit_that_is_in_effect() {
    let idp = Idp::standard();
    let other = add_other(&idp);
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let auth = auth(&ports, &idp);
    assert!(verify(&cache, &auth, &token(&ports, "k1")).is_ok());
    // At 59:30, a second fetch starts and fails. The old values stay until minute 60.
    ports.clock.advance(HOUR.checked_sub(SECOND * 30).unwrap());
    idp.raw(JWKS_URL, 500, "");
    assert_eq!(
        verify(&cache, &auth, &token(&ports, "k9")),
        Err(ErrorCode::Unavailable)
    );
    // At 60:10, only the minute limit of the first issuer is in effect. A store keeps it.
    ports.clock.advance(SECOND * 40);
    assert!(run(cache.document(&auth, other)).is_ok());
    assert_eq!(entries(&cache), 2);
    // At 60:30, the minute ended. The next store deletes the entry.
    ports.clock.advance(SECOND * 20);
    assert!(run(cache.keys(&auth, other)).is_ok());
    assert_eq!(entries(&cache), 1);
}

// A different request between the read of the clock and the lock (OAC-11).

use std::sync::TryLockError;

use pqauth_core::Runtime;
use pqauth_core::ports::{Blocking, Clock, Entropy, Spawner, Timer};

type Race = Box<dyn FnOnce() + Send>;

/// A clock that runs a different request `race` at the first read with a free lock of the
/// cache. The different request has its own clock, one second later. Thus the time of this
/// clock is older than each time of the different request.
struct RacingClock {
    cache: ProviderCache,
    inner: pqauth_testkit::FakeClock,
    race: Mutex<Option<Race>>,
}

impl RacingClock {
    /// Runs the race if it did not run. With the lock held at each read, the different
    /// request comes after the request of the test.
    fn finish(&self) {
        let race = self.race.lock().unwrap().take();
        if let Some(race) = race {
            race();
        }
    }
}

impl Clock for RacingClock {
    fn now(&self) -> Duration {
        let value = self.inner.now();
        let free = match self.cache.entries.try_lock() {
            Ok(_) | Err(TryLockError::Poisoned(_)) => true,
            Err(TryLockError::WouldBlock) => false,
        };
        if free {
            self.finish();
        }
        value
    }
}

struct RacingRuntime {
    clock: Arc<RacingClock>,
    inner: pqauth_testkit::FakeRuntime,
}

impl Runtime for RacingRuntime {
    fn clock(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }
    fn timer(&self) -> Arc<dyn Timer> {
        self.inner.timer()
    }
    fn spawner(&self) -> Arc<dyn Spawner> {
        self.inner.spawner()
    }
    fn blocking(&self) -> Arc<dyn Blocking> {
        self.inner.blocking()
    }
    fn entropy(&self) -> Arc<dyn Entropy> {
        self.inner.entropy()
    }
}

/// Gives an `Auth` value whose clock runs `race` at the first read with a free lock.
fn racing_auth(
    ports: &TestPorts,
    idp: &Idp,
    cache: &ProviderCache,
    race: Race,
) -> (Auth, Arc<RacingClock>) {
    let clock = Arc::new(RacingClock {
        cache: cache.clone(),
        inner: ports.clock.clone(),
        race: Mutex::new(Some(race)),
    });
    let runtime = RacingRuntime {
        clock: Arc::clone(&clock),
        inner: ports.runtime(),
    };
    let auth = pqauth_testkit::builder(ports)
        .unwrap()
        .runtime(runtime)
        .http_client(idp.clone())
        .build()
        .unwrap();
    (auth, clock)
}

#[test]
fn oac_11_a_delayed_store_does_not_replace_the_newer_value_of_a_different_request() {
    let idp = Idp::default();
    idp.json(
        DOCUMENT_URL,
        &without("authorization_response_iss_parameter_supported"),
    );
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let later = TestPorts::new();
    later.clock.advance(SECOND);
    let other = auth(&later, &idp);
    let (shared, answers) = (cache.clone(), idp.clone());
    // Request B gets a newer document one second later. Then the provider gives the earlier
    // answer again.
    let race: Race = Box::new(move || {
        answers.json(DOCUMENT_URL, &document());
        assert!(get_document(&shared, &other).is_ok());
        let earlier = without("authorization_response_iss_parameter_supported");
        answers.json(DOCUMENT_URL, &earlier);
    });
    let (auth, clock) = racing_auth(&ports, &idp, &cache, race);
    assert!(get_document(&cache, &auth).is_ok());
    clock.finish();
    // If request B fetched a document, its newer document stays in the cache.
    if idp.count(DOCUMENT_URL) == 2 {
        ports.clock.advance(SECOND);
        let plain = self::auth(&ports, &idp);
        assert!(
            get_document(&cache, &plain)
                .unwrap()
                .iss_parameter_supported()
        );
    }
}

#[test]
fn oac_11_a_delayed_store_does_not_replace_the_newer_key_set_of_a_different_request() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    assert!(get_document(&cache, &auth(&ports, &idp)).is_ok());
    let later = TestPorts::new();
    later.clock.advance(SECOND);
    let other = auth(&later, &idp);
    let (shared, answers) = (cache.clone(), idp.clone());
    // Request B gets a newer key set one second later. Then the provider gives the earlier
    // answer again.
    let race: Race = Box::new(move || {
        answers.json(JWKS_URL, &key_set(&["k2"]));
        assert!(get_keys(&shared, &other).is_ok());
        answers.json(JWKS_URL, &key_set(&["k1"]));
    });
    let (auth, clock) = racing_auth(&ports, &idp, &cache, race);
    assert!(get_keys(&cache, &auth).is_ok());
    clock.finish();
    // If request B fetched a key set, its newer key set stays in the cache.
    if idp.count(JWKS_URL) == 2 {
        ports.clock.advance(SECOND);
        let k2 = ProviderKeys::from_json(key_set(&["k2"]).to_string().as_bytes()).unwrap();
        assert_eq!(*get_keys(&cache, &self::auth(&ports, &idp)).unwrap(), k2);
    }
}

#[test]
fn oac_11_a_delayed_store_does_not_delete_the_minute_limit_of_a_different_issuer() {
    let idp = Idp::standard();
    let other = add_other(&idp);
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let plain = auth(&ports, &idp);
    let later = TestPorts::new();
    later.clock.advance(SECOND);
    let (shared, token_b) = (cache.clone(), token(&later, "k9"));
    let b_auth = auth(&later, &idp);
    // Request B starts a second fetch for the first issuer one second later.
    let race: Race = Box::new(move || {
        assert_eq!(
            verify(&shared, &b_auth, &token_b),
            Err(ErrorCode::InvalidToken)
        );
    });
    let (auth, clock) = racing_auth(&ports, &idp, &cache, race);
    // Request A stores the document of the other issuer.
    assert!(run(cache.document(&auth, other)).is_ok());
    clock.finish();
    assert_eq!(idp.count(JWKS_URL), 2);
    // 30 seconds later, the minute limit of the first issuer is still in effect.
    ports.clock.advance(SECOND * 30);
    assert_eq!(
        verify(&cache, &plain, &token(&ports, "k9")),
        Err(ErrorCode::InvalidToken)
    );
    assert_eq!(idp.count(JWKS_URL), 2);
}

#[test]
fn oac_11_a_delayed_reservation_does_not_start_a_second_fetch_in_the_same_minute() {
    let idp = Idp::standard();
    let (ports, cache) = (TestPorts::new(), ProviderCache::new());
    let plain = auth(&ports, &idp);
    assert!(verify(&cache, &plain, &token(&ports, "k1")).is_ok());
    let later = TestPorts::new();
    later.clock.advance(SECOND);
    let (shared, token_b) = (cache.clone(), token(&later, "k9"));
    let b_auth = auth(&later, &idp);
    // Request B starts a second fetch one second later.
    let race: Race = Box::new(move || {
        assert_eq!(
            verify(&shared, &b_auth, &token_b),
            Err(ErrorCode::InvalidToken)
        );
    });
    let (auth, clock) = racing_auth(&ports, &idp, &cache, race);
    let now = crate::support::now(&plain).unwrap();
    let algorithms = [IdTokenAlg::Es256];
    let expected = Expected::new(&algorithms, ISSUER, CLIENT, NONCE, MINUTE * 10, now);
    let classical = FakeForeignVerifier::new();
    let token_a = token(&ports, "k9");
    let result = run(cache.verify(&auth, provider(), &token_a, Some(&classical), &expected));
    assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidToken);
    clock.finish();
    // The first key set and one second fetch in this minute.
    assert_eq!(idp.count(JWKS_URL), 2);
}
