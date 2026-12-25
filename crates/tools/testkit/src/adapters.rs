//! The scenarios that show that the HTTP adapters are equivalent (QA-4, QA-11 layer 6).
//!
//! The same scenarios run one time for each adapter: axum, actix-web and Workers. An adapter
//! gives a driver, which is an implementation of [`Adapter`]. The native adapters run the
//! scenarios with the macro [`adapter_scenarios!`](crate::adapter_scenarios), and the test Worker
//! runs them in the local Workers runtime.
//!
//! Each scenario compares the full reply with the same expected text. Thus two adapters that pass
//! give equal replies. The scenarios examine what an adapter can change: the path, the headers,
//! the body and the client address. They do not test the features again.
//!
//! The expected text of a flow has the exact identifiers and cookie values, because the fake clock
//! and the fake entropy source set them. No expected value comes from a reply.
//!
//! The passkey scenarios (PKY-10 to PKY-14) are different. They run each passkey flow through the
//! adapter, because a large body and the cookie `__Host-pqauth.passkey` go through it. They compare
//! the status, the cookies, the codes and the names of the WebAuthn members. The signature of an
//! assertion signs the challenge of a reply. Thus these scenarios use values from a reply.
//!
//! The comparison ignores only these details of the host, because they have no effect on a client:
//!
//! - The sequence of two headers with different names, and the letter case of a name. HTTP gives
//!   them no meaning. The sequence of the values of one name stays (RFC 9110, section 5.3).
//! - The header `Content-Length`. The server of the host writes it when it sends the response.
//! - The body of the reply to a `HEAD` request. The server of the host does not send it.
//!
//! The scenarios are test code. Thus a failed scenario panics.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::indexing_slicing
)]

use core::future::Future;
use core::net::IpAddr;
use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{ClientState, Effects, Operation, OperationId};
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::session::SessionStore as _;
use pqauth_core::{Auth, AuthError, Cx};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::Argon2Params;
use pqauth_passkeys::store::PasskeyStore as _;
use pqauth_passkeys::{PasskeysConfig, PasskeysFeature};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{Timestamp, UserId};
use serde_json::{Value as Json, json};

use crate::builder::{TestPorts, builder, fixtures};
use crate::scenarios::{
    assertion, cose_key, es256_assertion, es256_cose_key, response, response_with_id,
};
use crate::{FakeForeignVerifier, now_or_never};

/// The name of each scenario that runs through each adapter. The tests of an adapter must run each
/// one.
pub const SCENARIOS: &[&str] = &[
    "qa_4_adp_1_a_route_below_the_mount_point_gets_the_raw_path_and_the_raw_query",
    "qa_4_adp_1_a_path_outside_the_mount_point_goes_to_the_application",
    "qa_4_adp_1_a_mount_point_with_an_escape_goes_to_the_application",
    "qa_4_adp_1_a_path_that_is_not_a_route_gives_the_problem_not_found",
    "qa_4_adp_1_a_double_slash_after_the_mount_point_is_not_a_route",
    "qa_4_adp_1_a_method_that_the_route_does_not_have_gives_405_with_allow",
    "qa_4_adp_1_a_head_request_gives_the_status_and_the_headers",
    "qa_4_adp_1_a_json_body_arrives_with_no_change",
    "qa_4_adp_1_a_body_at_the_limit_passes_and_a_larger_body_gives_413",
    "qa_4_adp_1_the_checks_of_the_request_come_before_the_read_of_a_large_body",
    "qa_4_adp_1_each_cookie_of_a_response_is_a_separate_header_with_exact_attributes",
    "qa_4_adp_1_the_session_cookie_gives_the_session_and_an_extended_session_sets_it_again",
    "qa_4_adp_1_a_response_with_no_content_has_no_body_and_no_media_type",
    "qa_4_adp_8_the_address_of_the_host_is_the_address_of_the_client",
    "qa_4_adp_8_the_address_of_the_application_applies_only_with_no_address_of_the_host",
    "qa_4_adp_8_with_no_address_the_reply_is_validation_failed",
    "qa_4_adp_8_a_proxy_header_with_more_than_one_value_applies_only_for_a_trusted_proxy",
    "qa_4_adp_1_a_header_value_that_is_not_text_does_not_stop_the_request",
    "qa_4_adp_1_a_path_with_dot_segments_is_not_a_route",
    "qa_4_adp_1_two_cookie_fields_are_one_list_of_cookies",
    "qa_4_adp_1_two_fields_with_one_name_are_one_list",
    "qa_4_adp_1_the_flow_from_sign_up_to_sign_out_and_sign_in",
    "qa_4_pky_10_a_passkey_signs_in_only_in_the_browser_of_the_passkey_cookie",
    "qa_4_pky_12_a_passkey_is_the_second_factor_and_does_a_step_up",
    "qa_4_pky_13_a_passkey_signs_up_and_only_the_same_browser_gets_a_session",
    "qa_4_pky_14_a_classical_passkey_is_only_a_second_factor",
    "qa_4_pky_11_a_deny_after_a_completed_sign_in_deletes_the_new_passkey",
];

/// The name of each scenario that does not run, because the adapters give different replies to it.
/// The user decides the behavior. Then the scenario moves to [`SCENARIOS`]. Each scenario of this
/// list has the reply that we recommend.
pub const WAITING: &[&str] = &[];

/// The mount point of the auth routes in each driver.
pub const MOUNT: &str = "/auth";

/// The body of the application of each driver. The application answers each path outside [`MOUNT`]
/// with the status 200, this body and no header.
pub const APPLICATION: &str = "the application";

/// The driver of one adapter. It sends a request through the code of the adapter.
pub trait Adapter: Sized {
    /// Mounts the routes of `auth` at [`MOUNT`], as the documentation of the adapter shows it.
    ///
    /// `proxies` has the networks of the trusted proxies. If it is empty, the source of the client
    /// address is the socket (ADP-8). Each other setting of the service has its default.
    fn new(auth: Auth, proxies: &[&str]) -> Self;

    /// Sends `request`, and gives the reply that the host gets from the adapter.
    fn send(&self, request: Request) -> impl Future<Output = Reply>;
}

/// A request of a scenario.
#[derive(Debug, Clone)]
pub struct Request {
    /// The method.
    pub method: &'static str,
    /// The raw path, with the query.
    pub path: String,
    /// The header fields, in the sequence of the request. A name can occur more than one time.
    pub headers: Vec<(&'static str, Vec<u8>)>,
    /// The bytes of the body.
    pub body: Vec<u8>,
    /// The address of the client that the host knows: the socket peer, or `CF-Connecting-IP`.
    pub host_address: Option<IpAddr>,
    /// The `PeerAddress` that the application puts in the request extensions (ADP-8).
    pub application_address: Option<IpAddr>,
}

impl Request {
    /// Makes a request with no body, from the client `192.0.2.10`.
    #[must_use]
    pub fn new(method: &'static str, path: &str) -> Self {
        let request = Self {
            method,
            path: path.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            host_address: Some(IpAddr::from([192, 0, 2, 10])),
            application_address: None,
        };
        request.header("x-request-id", "req_1")
    }

    /// Adds a header field.
    #[must_use]
    pub fn header(mut self, name: &'static str, value: impl AsRef<[u8]>) -> Self {
        self.headers.push((name, value.as_ref().to_vec()));
        self
    }

    /// Adds a JSON body with its media type.
    #[must_use]
    pub fn json(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self.header("content-type", "application/json")
    }
}

/// The reply that a client gets. The comparison ignores what the documentation of the module lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The status.
    pub status: u16,
    /// The header fields, with sorted names in lowercase. The values of one name keep their sequence.
    pub headers: Vec<(String, String)>,
    /// The body. Each body of the scenarios is text.
    pub body: String,
}

impl Reply {
    /// Makes a reply from the parts that the host gets.
    pub fn new<N: AsRef<str>, V: AsRef<[u8]>>(
        status: u16,
        headers: impl IntoIterator<Item = (N, V)>,
        body: &[u8],
    ) -> Self {
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let mut headers: Vec<_> = headers
            .into_iter()
            .map(|(name, value)| (name.as_ref().to_ascii_lowercase(), text(value.as_ref())))
            .filter(|(name, _)| name != "content-length")
            .collect();
        // The sort is stable. Thus the values of one name keep their sequence.
        headers.sort_by(|first, second| first.0.cmp(&second.0));
        Self {
            status,
            headers,
            body: text(body),
        }
    }
}

/// A feature with test routes. Its output has the input and the facts of the caller, and each
/// reply sets two cookies.
struct Echo;

impl Operation for Echo {
    const ID: OperationId = OperationId::new("test.echo");
    type Input = ();
    type Output = ();
}

impl Feature for Echo {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthProvider
    }

    fn routes(&self) -> &'static [Route] {
        const fn route(method: Method, input: InputSource) -> Route {
            Route {
                method,
                path: "/v1/echo",
                operation: Echo::ID,
                input,
                requires: Requirement::Anonymous,
                rate_class: RateClass::Default,
                browser_only: false,
                describe: || OperationDoc::of::<Echo>("A test route.", &[]),
            }
        }
        static ROUTES: [Route; 2] = [
            route(Method::Get, InputSource::Query),
            route(Method::Post, InputSource::Json),
        ];
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let caller = cx.caller();
        let input: Option<Json> = serde_json::from_slice(input.body).ok();
        let mut body = json!({
            "input": input,
            "address": caller.client_address.map(|address| address.to_string()),
            "user_agent": caller.user_agent,
        });
        // The key of the header `Authorization` and the value of `X-Pqauth-Challenge`. No scenario
        // sends a real secret to this route.
        for (name, value) in [
            ("api_key", &caller.api_key),
            ("binding", &caller.challenge_binding),
        ] {
            if let Some(value) = value {
                body[name] = json!(value.expose_secret());
            }
        }
        let state = |name, value: Option<&str>| ClientState {
            name,
            value: value.map(str::to_owned),
            max_age: Duration::from_mins(1),
        };
        let effects = Effects {
            client_state: vec![state("second", Some("2")), state("first", None)],
            ..Effects::default()
        };
        Box::pin(async move {
            Ok(RawReply {
                body: body.to_string().into_bytes(),
                effects,
            })
        })
    }
}

/// The adapter of one scenario, with its fake ports.
struct World<A> {
    ports: TestPorts,
    adapter: A,
}

impl<A: Adapter> World<A> {
    fn new(proxies: &[&str]) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        // The smallest parameters that Argon2 accepts.
        config.argon2 = Argon2Params {
            memory_kib: 8,
            iterations: 1,
            lanes: 1,
        };
        let auth = builder(&ports)
            .unwrap()
            .no_breach_check()
            .feature(Credentials::new(config, ports.store.clone()))
            .feature(Echo)
            .build()
            .unwrap();
        let adapter = A::new(auth, proxies);
        Self { ports, adapter }
    }

    /// Sends `request`, and compares the reply with `expected`.
    async fn check(&self, request: Request, expected: &Reply) {
        let name = format!(
            "{} {} {:?}",
            request.method, request.path, request.host_address
        );
        assert_eq!(&self.adapter.send(request).await, expected, "{name}");
    }
}

/// Makes the expected reply with a body of the media type `media`, and the headers `more`.
fn reply(status: u16, media: &str, more: &[(&str, &str)], body: &str) -> Reply {
    let common = [
        ("cache-control", "no-store"),
        ("content-type", media),
        ("x-request-id", "req_1"),
    ];
    let headers = common.iter().chain(more).copied();
    Reply::new(status, headers, body.as_bytes())
}

/// Makes the expected problem document (API-3). `detail` can be empty.
fn problem(status: u16, code: &str, title: &str, detail: &str) -> Reply {
    let detail = match detail {
        "" => String::new(),
        detail => format!(r#""detail":"{detail}","#),
    };
    let body = format!(
        r#"{{"type":"https://app.example/problems/{code}","title":"{title}","status":{status},"code":"{code}",{detail}"request_id":"req_1"}}"#
    );
    reply(status, "application/problem+json", &[], &body)
}

fn not_found() -> Reply {
    problem(404, "not_found", "The item does not exist.", "")
}

fn unauthenticated() -> Reply {
    let title = "The request has no valid credential.";
    problem(401, "unauthenticated", title, "")
}

fn not_well_formed(status: u16, detail: &str) -> Reply {
    let title = "The request is not well formed.";
    problem(status, "malformed_request", title, detail)
}

fn too_large() -> Reply {
    not_well_formed(413, "The body is larger than the limit.")
}

/// The reply of the application of the driver.
fn application() -> Reply {
    Reply::new::<&str, &str>(200, [], APPLICATION.as_bytes())
}

/// The path of the routes of [`Echo`].
const ECHO: &str = "/auth/v1/echo";

/// The cookies that [`Echo`] sets, in their sequence.
const COOKIES: [(&str, &str); 2] = [
    (
        "set-cookie",
        "second=2; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Strict",
    ),
    (
        "set-cookie",
        "first=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict",
    ),
];

/// The expected reply of [`Echo`].
fn echo(input: &Json, address: &str, user_agent: Option<&str>) -> Reply {
    let body = json!({"input": input, "address": address, "user_agent": user_agent});
    reply(200, "application/json", &COOKIES, &body.to_string())
}

/// The address of a request of [`Request::new`].
const CLIENT: &str = "192.0.2.10";

/// The limit of a request body (ADP-1).
const BODY_LIMIT: usize = 64 * 1024;

/// Makes a JSON object of `size` bytes.
fn text_of(size: usize) -> String {
    let start = r#"{"a":1"#;
    format!("{start}{}}}", " ".repeat(size - start.len() - 1))
}

/// A route gets the path after the mount point, and the raw query.
pub async fn qa_4_adp_1_a_route_below_the_mount_point_gets_the_raw_path_and_the_raw_query<
    A: Adapter,
>() {
    let world = World::<A>::new(&[]);
    let get = |path: &str| Request::new("GET", path);
    world
        .check(get("/auth/v1/devices"), &unauthenticated())
        .await;
    for (query, input) in [
        ("", json!({})),
        ("?", json!({})),
        (
            "?a=1&b=%2F%3F%C3%A9+x&a=2",
            json!({"a": ["1", "2"], "b": "/?é x"}),
        ),
    ] {
        let request = get(&format!("{ECHO}{query}"));
        world.check(request, &echo(&input, CLIENT, None)).await;
    }
}

/// The prefix of a path must be the full mount point, with the same letters.
pub async fn qa_4_adp_1_a_path_outside_the_mount_point_goes_to_the_application<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for path in [
        "/",
        "/v1/devices",
        "/authentic/v1/devices",
        "/api/auth/v1/devices",
        "/AUTH/v1/devices",
        "/auth%2Fv1/devices",
        "//auth/v1/devices",
    ] {
        world.check(Request::new("GET", path), &application()).await;
    }
}

/// The mount point is a part of the raw path. The adapter does not decode an escape.
pub async fn qa_4_adp_1_a_mount_point_with_an_escape_goes_to_the_application<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let request = Request::new("GET", "/%61uth/v1/devices");
    world.check(request, &application()).await;
}

/// The service compares the raw path. It does not decode an escape, and it does not remove a slash.
pub async fn qa_4_adp_1_a_path_that_is_not_a_route_gives_the_problem_not_found<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for path in [
        "/auth",
        "/auth/",
        "/auth/v1/none",
        "/auth/v1/devices/",
        "/auth/v1//devices",
        "/auth/v1/%64evices",
        "/auth/v1/devices%3Fa",
        "/auth/auth/v1/devices",
    ] {
        world.check(Request::new("GET", path), &not_found()).await;
    }
}

/// The empty segment stays in the path. The service compares the raw path.
pub async fn qa_4_adp_1_a_double_slash_after_the_mount_point_is_not_a_route<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let request = Request::new("GET", "/auth//v1/devices");
    world.check(request, &not_found()).await;
}

/// The reply to a method that the route does not have (API-3).
fn not_permitted(allow: &str) -> Reply {
    let mut reply = problem(405, "not_found", "The item does not exist.", "");
    reply
        .headers
        .insert(0, ("allow".to_owned(), allow.to_owned()));
    reply
}

/// The reply has the methods of the route in `Allow` (API-3).
pub async fn qa_4_adp_1_a_method_that_the_route_does_not_have_gives_405_with_allow<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for (method, path, allow) in [
        ("DELETE", "/auth/v1/devices", "GET"),
        ("OPTIONS", ECHO, "GET, POST"),
        ("PATCH", ECHO, "GET, POST"),
        ("PUT", ECHO, "GET, POST"),
    ] {
        let request = Request::new(method, path);
        world.check(request, &not_permitted(allow)).await;
    }
}

/// The routes have no `HEAD` method (API-3).
pub async fn qa_4_adp_1_a_head_request_gives_the_status_and_the_headers<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for (path, mut expected) in [
        ("/auth/v1/devices", not_permitted("GET")),
        ("/auth/v1/none", not_found()),
    ] {
        let mut found = world.adapter.send(Request::new("HEAD", path)).await;
        // The server of the host sends no body for this method. See the module documentation.
        found.body.clear();
        expected.body.clear();
        assert_eq!(found, expected, "{path}");
    }
}

/// The body has text that is not ASCII. A body with an error gives the problem of the service.
pub async fn qa_4_adp_1_a_json_body_arrives_with_no_change<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let body = json!({"text": "é \u{0} \r\n 🔑", "list": [1, null]});
    let request = Request::new("POST", ECHO).json(body.to_string());
    world.check(request, &echo(&body, CLIENT, None)).await;
    // ARC-7: an empty body is not JSON, and a body must have its media type.
    let empty = Request::new("POST", ECHO).json("");
    world.check(empty, &not_well_formed(400, "")).await;
    let mut no_media = Request::new("POST", ECHO);
    no_media.body = b"{}".to_vec();
    let expected = not_well_formed(415, "The media type of the body is not permitted.");
    world.check(no_media, &expected).await;
}

/// The limit is 64 KiB. The larger body has one byte more.
pub async fn qa_4_adp_1_a_body_at_the_limit_passes_and_a_larger_body_gives_413<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let post = |size| Request::new("POST", ECHO).json(text_of(size));
    let expected = echo(&json!({"a": 1}), CLIENT, None);
    world.check(post(BODY_LIMIT), &expected).await;
    world.check(post(BODY_LIMIT + 1), &too_large()).await;
}

/// The checks and the rate limit give their replies before the service reads the body (ARC-7).
pub async fn qa_4_adp_1_the_checks_of_the_request_come_before_the_read_of_a_large_body<
    A: Adapter,
>() {
    let world = World::<A>::new(&[]);
    let large = |path: &str| Request::new("POST", path).json(text_of(BODY_LIMIT + 1));
    world.check(large("/auth/v1/none"), &not_found()).await;
    let request = large("/auth/v1/devices");
    world.check(request, &not_permitted("GET")).await;
    let request = large(ECHO).header("origin", "https://evil.example");
    world.check(request, &not_a_trusted_origin()).await;
    let mut request = large(ECHO);
    request.host_address = None;
    world.check(request, &no_address()).await;
    // The limit is 5 requests in a minute for one client address (ARC-7).
    let sign_in = || large("/auth/v1/sign-in/password");
    for _ in 0..5 {
        world.check(sign_in(), &too_large()).await;
    }
    assert_eq!(world.adapter.send(sign_in()).await.status, 429);
}

/// The first comparison shows the cookies and their sequence. The second one examines the full reply.
pub async fn qa_4_adp_1_each_cookie_of_a_response_is_a_separate_header_with_exact_attributes<
    A: Adapter,
>() {
    let world = World::<A>::new(&[]);
    let found = world.adapter.send(Request::new("GET", ECHO)).await;
    let cookies = found
        .headers
        .iter()
        .filter(|(name, _)| name == "set-cookie");
    let cookies: Vec<_> = cookies.map(|(_, value)| value.as_str()).collect();
    assert_eq!(cookies, COOKIES.map(|(_, value)| value));
    assert_eq!(found, echo(&json!({}), CLIENT, None));
}

/// The cookies of one browser: the name and the value of each one.
type Jar = Vec<(String, String)>;

const PASSWORD: &str = "correct horse battery staple";

/// The expiry of a session that starts at the start time of the clock.
const EXPIRY: &str = "2026-12-12T08:43:11.123456Z";

/// The expiry of a session that starts, or that a request extends, 6 minutes later.
const LATER_EXPIRY: &str = "2026-12-12T08:49:11.123456Z";

/// The value of the challenge cookie of the sign-up. See [`SignedIn`].
const CHALLENGE: &str = "pqc_37KBhcwUKeRPno6fdVXh0C1ZuulLQQ7-5WOO-ebdEis";

/// The value of the device cookie. Each sign-in of the known device sets the same value again.
const DEVICE: &str = "pqd_7dV4_bPHjdmd7FL8OQwhVGPsVMy1kjoR93wF_jv2i0g";

/// The user of each flow. The identifier has the start time of the clock. See [`SignedIn`].
const USER: &str = r#""user":{"id":"01a2455f-1d93-72e5-bf08-bc17ca1f0f7e","email":"ada@example.com","email_verified":true,"name":"Ada"}"#;

/// A session of a flow.
///
/// The values of the scenarios are constants, because the fake clock and the seed of the fake
/// entropy source set them. An expected value never comes from a reply. If the service reads its
/// entropy in a different sequence, all the adapters fail with the same new values. Then write the
/// new values here. If only one adapter fails, that adapter is incorrect.
struct SignedIn {
    /// The identifier.
    session: &'static str,
    /// The value of the cookie.
    token: &'static str,
    expires_at: &'static str,
}

/// The session that the link of the sign-up message starts.
const SIGN_UP: SignedIn = SignedIn {
    session: "01a2455f-1d93-7906-853b-cdf058c7fe97",
    token: "pqs_Yt-ZIOWlAiEvOBlDZVcOAmCin4IIsBkp74iYlPv8Xxs",
    expires_at: EXPIRY,
};

/// The session of the first sign-in with the password.
const SIGN_IN: SignedIn = SignedIn {
    session: "01a24564-9bd3-70b5-8764-67e94415a06e",
    token: "pqs_vdT2cXA8MHNiRP8YHFYtMQm3SDVzzmj-ToLnuAZe980",
    expires_at: LATER_EXPIRY,
};

/// The session of the second sign-in with the password.
const NEXT_SIGN_IN: SignedIn = SignedIn {
    session: "01a24564-9bd3-7c15-a364-f842fe3f945a",
    token: "pqs_cxsgEJqIJtYxfr04Jjcj6ryrEGw0eWnfRGDHP088KL4",
    expires_at: LATER_EXPIRY,
};

/// Makes a `Set-Cookie` header value. A cookie with no value has the maximum age 0.
fn cookie(name: &str, value: &str, max_age: u32) -> String {
    format!(
        "__Host-pqauth.{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict"
    )
}

impl SignedIn {
    /// The `Set-Cookie` header value of the session.
    fn cookie(&self) -> String {
        cookie("session", self.token, 604_800)
    }

    /// The expected reply of an operation that signs in with `method`.
    fn complete(&self, method: &str) -> Reply {
        let body = format!(
            r#"{{"status":"complete",{USER},"session":{{"id":"{}","expires_at":"{}","methods":["{method}"],"assurance":1}}}}"#,
            self.session, self.expires_at,
        );
        let cookies = [
            ("set-cookie", &*self.cookie()),
            ("set-cookie", &cookie("challenge", "", 0)),
            ("set-cookie", &cookie("device", DEVICE, 7_776_000)),
        ];
        reply(200, "application/json", &cookies, &body)
    }

    /// The expected reply of the route that reads the session.
    fn read(&self, cookies: &[(&str, &str)]) -> Reply {
        let body = format!(
            r#"{{"session":{{"id":"{}","expires_at":"{}","assurance":1}},{USER}}}"#,
            self.session, self.expires_at,
        );
        reply(200, "application/json", cookies, &body)
    }
}

/// A request that reads the session.
fn read_session() -> Request {
    Request::new("GET", "/auth/v1/session")
}

/// The expected reply of the sign-out. It has no body and no media type.
fn signed_out() -> Reply {
    let cookie = cookie("session", "", 0);
    let headers = [
        ("cache-control", "no-store"),
        ("set-cookie", &*cookie),
        ("x-request-id", "req_1"),
    ];
    Reply::new(204, headers, b"")
}

impl<A: Adapter> World<A> {
    /// Sends `request` with the cookies of `jar`. Then it puts the cookies of the reply in the jar.
    async fn browse(&self, jar: &mut Jar, request: Request) -> Reply {
        let mut request = request.header("origin", fixtures::BASE_URL);
        if !jar.is_empty() {
            let pairs = jar.iter().map(|(name, value)| format!("{name}={value}"));
            request = request.header("cookie", pairs.collect::<Vec<_>>().join("; "));
        }
        let reply = self.adapter.send(request).await;
        let headers = reply.headers.iter();
        for (_, cookie) in headers.filter(|(name, _)| name == "set-cookie") {
            let (pair, _) = cookie.split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            jar.retain(|(known, _)| known != name);
            if !value.is_empty() {
                jar.push((name.to_owned(), value.to_owned()));
            }
        }
        reply
    }

    /// Signs up a user in the browser of `jar`. The link of the message then signs the user in.
    async fn sign_up(&self, jar: &mut Jar) {
        let body = json!({"email": "ada@example.com", "name": "Ada"});
        let request = Request::new("POST", "/auth/v1/sign-up/password").json(body.to_string());
        let cookie = cookie("challenge", CHALLENGE, 3600);
        let expected = reply(
            202,
            "application/json",
            &[("set-cookie", &cookie)],
            r#"{"status":"verification_required"}"#,
        );
        assert_eq!(self.browse(jar, request).await, expected);
        self.ports.spawner.run_until_idle();
        let messages = self.ports.outbox.messages();
        let Some(OutboundEmail::VerifyEmail(message)) = messages.first() else {
            panic!("the sign-up sent no link")
        };
        let token = message.link.split(['=', '#', '/']).next_back().unwrap();
        let body = json!({"token": token, "password": PASSWORD});
        let request = Request::new("POST", "/auth/v1/email/verify").json(body.to_string());
        let found = self.browse(jar, request).await;
        assert_eq!(found, SIGN_UP.complete("email_link"));
    }
}

/// The session cookie goes in the two directions.
pub async fn qa_4_adp_1_the_session_cookie_gives_the_session_and_an_extended_session_sets_it_again<
    A: Adapter,
>() {
    let world = World::<A>::new(&[]);
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let found = world.browse(&mut jar, read_session()).await;
    assert_eq!(found, SIGN_UP.read(&[]));
    // The touch interval is 5 minutes: after 6 minutes, a request extends the session (SES-2).
    world.ports.clock.advance(Duration::from_mins(6));
    let found = world.browse(&mut jar, read_session()).await;
    // The value of the cookie is the same value.
    let extended = SignedIn {
        expires_at: LATER_EXPIRY,
        ..SIGN_UP
    };
    let cookies = [("set-cookie", &*extended.cookie())];
    assert_eq!(found, extended.read(&cookies));
}

/// The sign-out gives `204 No Content` and removes the cookie of the session.
pub async fn qa_4_adp_1_a_response_with_no_content_has_no_body_and_no_media_type<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let sign_out = Request::new("DELETE", "/auth/v1/session");
    assert_eq!(world.browse(&mut jar, sign_out).await, signed_out());
}

/// One browser signs up, reads the session and signs out. Then it signs in two times with the same
/// fake ports. Each sign-in sends the device cookie of the reply before it.
pub async fn qa_4_adp_1_the_flow_from_sign_up_to_sign_out_and_sign_in<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let found = world.browse(&mut jar, read_session()).await;
    assert_eq!(found, SIGN_UP.read(&[]));
    world.ports.clock.advance(Duration::from_mins(6));
    for session in [SIGN_IN, NEXT_SIGN_IN] {
        let sign_out = Request::new("DELETE", "/auth/v1/session");
        assert_eq!(world.browse(&mut jar, sign_out).await, signed_out());
        let none = reply(200, "application/json", &[], r#"{"session":null}"#);
        assert_eq!(world.browse(&mut jar, read_session()).await, none);
        let body = json!({"email": "ada@example.com", "password": PASSWORD});
        let sign_in = Request::new("POST", "/auth/v1/sign-in/password").json(body.to_string());
        // The jar has the cookie of the known device. Thus the password is sufficient (SES-10).
        let found = world.browse(&mut jar, sign_in).await;
        assert_eq!(found, session.complete("password"));
        let found = world.browse(&mut jar, read_session()).await;
        assert_eq!(found, session.read(&[]));
    }
}

/// A request that reads the client address, with the address of the host and of the application.
fn from(host: Option<&str>, application: Option<&str>) -> Request {
    let address = |text: &str| text.parse().unwrap();
    Request {
        host_address: host.map(address),
        application_address: application.map(address),
        ..Request::new("GET", ECHO)
    }
}

/// The source is `ConnectInfo`, the socket peer or `CF-Connecting-IP`.
pub async fn qa_4_adp_8_the_address_of_the_host_is_the_address_of_the_client<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for (host, expected) in [
        ("198.51.100.7", "198.51.100.7"),
        ("2001:db8::7", "2001:db8::7"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
    ] {
        let expected = echo(&json!({}), expected, None);
        let request = from(Some(host), None);
        world.check(request.clone(), &expected).await;
        // The configuration trusts no proxy.
        let forwarded = request.header("x-forwarded-for", "203.0.113.9");
        world.check(forwarded, &expected).await;
    }
}

/// The application can put a `PeerAddress` in the request extensions.
pub async fn qa_4_adp_8_the_address_of_the_application_applies_only_with_no_address_of_the_host<
    A: Adapter,
>() {
    let world = World::<A>::new(&[]);
    let application = Some("198.51.100.7");
    let expected = echo(&json!({}), "198.51.100.7", None);
    world.check(from(None, application), &expected).await;
    let expected = echo(&json!({}), CLIENT, None);
    world
        .check(from(Some(CLIENT), application), &expected)
        .await;
}

/// The service counts nothing for a client that it does not know (ARC-7).
pub async fn qa_4_adp_8_with_no_address_the_reply_is_validation_failed<A: Adapter>() {
    let world = World::<A>::new(&[]);
    world.check(from(None, None), &no_address()).await;
}

fn no_address() -> Reply {
    let detail = "The server does not know the client address.";
    let title = "The request is not valid.";
    problem(400, "validation_failed", title, detail)
}

/// The values of `X-Forwarded-For` arrive in their sequence, from one field or from two fields.
pub async fn qa_4_adp_8_a_proxy_header_with_more_than_one_value_applies_only_for_a_trusted_proxy<
    A: Adapter,
>() {
    let world = World::<A>::new(&["10.0.0.0/8"]);
    let send = |host, values: [&str; 2]| {
        let request = from(Some(host), None);
        let request = request.header("x-forwarded-for", values[0]);
        request.header("x-forwarded-for", values[1])
    };
    let client = |address| echo(&json!({}), address, None);
    // The service reads the chain from the right, and it skips the trusted proxies. If the first
    // field is lost, the address is 10.0.0.2.
    let request = send("10.0.0.1", ["203.0.113.9", "10.0.0.2"]);
    world.check(request, &client("203.0.113.9")).await;
    // If the second field is lost, or the sequence is different, the address is 198.51.100.1.
    let request = send("10.0.0.1", ["198.51.100.1", "203.0.113.9"]);
    world.check(request, &client("203.0.113.9")).await;
    let request = send(CLIENT, ["198.51.100.1", "203.0.113.9"]);
    world.check(request, &client(CLIENT)).await;
    // An entry that is not an address: the check fails closed.
    let request = send("10.0.0.1", ["203.0.113.9", "client"]);
    world.check(request, &no_address()).await;
}

/// HTTP/2 permits a client to send more than one `Cookie` field (RFC 9113, section 8.2.3). The
/// network of Cloudflare joins them before the Worker gets the request (ADP-5).
pub async fn qa_4_adp_1_two_cookie_fields_are_one_list_of_cookies<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let session = jar.iter().find(|(name, _)| name.ends_with(".session"));
    let session = session.map(|(name, value)| format!("{name}={value}"));
    let request = read_session().header("cookie", "theme=dark");
    let request = request.header("cookie", session.unwrap());
    world.check(request, &SIGN_UP.read(&[])).await;
}

/// A proxy that removes the dot segments sees a different path. Thus such a path must not operate.
pub async fn qa_4_adp_1_a_path_with_dot_segments_is_not_a_route<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for path in [
        "/auth/./v1/devices",
        "/auth/none/../v1/devices",
        "/auth/%2e/v1/devices",
        // The position of the parameter in `DELETE /v1/devices/{id}`.
        "/auth/v1/devices/..",
        "/auth/v1/devices/%2E%2E",
    ] {
        for method in ["GET", "DELETE"] {
            world.check(Request::new(method, path), &not_found()).await;
        }
    }
}

/// The service ignores the value, or it gives `malformed_request`.
pub async fn qa_4_adp_1_a_header_value_that_is_not_text_does_not_stop_the_request<A: Adapter>() {
    let world = World::<A>::new(&[]);
    for name in ["user-agent", "accept"] {
        let request = Request::new("GET", ECHO).header(name, b"caf\xe9");
        world.check(request, &echo(&json!({}), CLIENT, None)).await;
    }
    for name in ["cookie", "authorization"] {
        let request = Request::new("GET", ECHO).header(name, b"a=\xe9");
        world.check(request, &not_well_formed(400, "")).await;
    }
}

fn not_a_trusted_origin() -> Reply {
    let title = "The origin of the request is not trusted.";
    problem(403, "origin_not_allowed", title, "")
}

/// If a request has two fields of a header that has one value, the service uses the two fields,
/// joined with a comma (ADP-1). The Workers runtime joins them before the service gets the request.
pub async fn qa_4_adp_1_two_fields_with_one_name_are_one_list<A: Adapter>() {
    let world = World::<A>::new(&[]);
    let two = |name, first: &str, second: &str| {
        let request = Request::new("POST", ECHO).header(name, first);
        request.header(name, second)
    };
    let request = two("origin", fixtures::BASE_URL, "https://evil.example").json("{}");
    world.check(request, &not_a_trusted_origin()).await;
    let request = two("sec-fetch-site", "same-origin", "cross-site").json("{}");
    world.check(request, &not_a_trusted_origin()).await;
    let mut request = two("content-type", "application/json", "text/plain");
    request.body = b"{}".to_vec();
    let expected = not_well_formed(415, "The media type of the body is not permitted.");
    world.check(request, &expected).await;
    let request = two("user-agent", "first", "second").json("{}");
    let expected = echo(&json!({}), CLIENT, Some("first, second"));
    world.check(request, &expected).await;
    // The two values are one incorrect credential and one incorrect binding (API-4, API-7).
    for (name, field, first, second, joined) in [
        (
            "authorization",
            "api_key",
            "Bearer pqk_a",
            "Bearer pqk_b",
            "pqk_a, Bearer pqk_b",
        ),
        ("x-pqauth-challenge", "binding", "a", "b", "a, b"),
    ] {
        let mut body = json!({"input": {}, "address": CLIENT, "user_agent": null});
        body[field] = json!(joined);
        let expected = reply(200, "application/json", &COOKIES, &body.to_string());
        world
            .check(two(name, first, second).json("{}"), &expected)
            .await;
    }
}

/// The user of the flows, from [`USER`].
fn signed_up_user() -> UserId {
    "01a2455f-1d93-72e5-bf08-bc17ca1f0f7e".parse().unwrap()
}

/// Gives the values of the `Set-Cookie` headers of `reply`, in their sequence.
fn set_cookies(reply: &Reply) -> Vec<&str> {
    let headers = reply.headers.iter();
    let cookies = headers.filter(|(name, _)| name == "set-cookie");
    cookies.map(|(_, value)| value.as_str()).collect()
}

/// The `Set-Cookie` header of the passkey sign-in with `value`: it lives five minutes, and a
/// cookie with no value has the maximum age 0 (PKY-10).
fn passkey_cookie(value: &str) -> String {
    cookie("passkey", value, if value.is_empty() { 0 } else { 300 })
}

/// The algorithms of a registration: ML-DSA-65, ML-DSA-87 and ML-DSA-44, then Ed25519 and
/// ES256 for the classical verifier (PKY-2, PKY-14).
const ALL_ALGORITHMS: [i64; 5] = [-49, -50, -48, -8, -7];

/// The algorithms of a sign-up with a passkey: only ML-DSA (PKY-13).
const ML_DSA_ALGORITHMS: [i64; 3] = [-49, -50, -48];

/// The user handle of `ada@example.com` in the creation options: the 16 bytes of the identifier
/// of the user, in base64url.
const ADA_HANDLE: &str = "AaJFXx2TcuW_CLwXyh8Pfg";

/// The creation options of WebAuthn, with all their values (PKY-6, PKY-9, PKY-13). `user` is
/// the handle, the name and the display name. `exclude` is the list of the known credentials.
fn creation_options(challenge: &str, user: [&str; 3], algorithms: &[i64], exclude: &Json) -> Json {
    let parameters: Vec<_> = algorithms
        .iter()
        .map(|alg| json!({"alg": alg, "type": "public-key"}))
        .collect();
    json!({
        "attestation": "none",
        "authenticatorSelection": {
            "requireResidentKey": true,
            "residentKey": "required",
            "userVerification": "preferred",
        },
        "challenge": challenge,
        "excludeCredentials": exclude,
        "extensions": {"credProps": true},
        "pubKeyCredParams": parameters,
        "rp": {"id": "app.example", "name": "Example"},
        "timeout": 300_000,
        "user": {"displayName": user[2], "id": user[0], "name": user[1]},
    })
}

/// The request options of WebAuthn, with all their values (PKY-6, PKY-10, PKY-12). `allow` is
/// the list of the credentials that can answer.
fn request_options(challenge: &str, allow: &Json) -> Json {
    json!({
        "allowCredentials": allow,
        "challenge": challenge,
        "rpId": "app.example",
        "timeout": 300_000,
        "userVerification": "preferred",
    })
}

/// A credential in a list of the options: `id` is the identifier in base64url (PKY-6).
fn descriptor(id: &str) -> Json {
    json!({"id": id, "transports": ["internal", "usb"], "type": "public-key"})
}

/// The identifier `[0xc7; 16]` in base64url.
const C7_ID: &str = "x8fHx8fHx8fHx8fHx8fHxw";

impl<A: Adapter> World<A> {
    /// Makes the adapter of the passkey scenarios: the credentials feature, the two-factor
    /// feature and the passkeys feature. The sign-up with a passkey is on, and the fake
    /// verifier accepts classical passkeys (PKY-13, PKY-14).
    fn passkeys() -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        // The smallest parameters that Argon2 accepts.
        config.argon2 = Argon2Params {
            memory_kib: 8,
            iterations: 1,
            lanes: 1,
        };
        let builder = builder(&ports).unwrap().no_breach_check();
        let mut passkeys = PasskeysConfig::new("Example");
        passkeys.sign_up_with_passkey = true;
        passkeys.classical_verifier = Some(Arc::new(FakeForeignVerifier::new()));
        let store = ports.store.clone();
        let passkeys = PasskeysFeature::new(passkeys, builder.base_url_value(), store.clone());
        let auth = builder
            .feature(Credentials::new(config, store.clone()))
            .feature(TwoFactor::new(TwoFactorConfig::default(), store))
            .feature(passkeys)
            .build()
            .unwrap();
        let adapter = A::new(auth, &[]);
        Self { ports, adapter }
    }

    /// Sends the JSON `body` to `path` from the browser of `jar`. Gives the reply and its body
    /// as JSON. A body that is empty is `null`.
    async fn post(&self, jar: &mut Jar, path: &str, body: &Json) -> (Reply, Json) {
        let request = Request::new("POST", path).json(body.to_string());
        let reply = self.browse(jar, request).await;
        let json = serde_json::from_str(&reply.body).unwrap_or(Json::Null);
        (reply, json)
    }

    /// Reads the session of the browser of `jar`.
    async fn session(&self, jar: &mut Jar) -> Json {
        let reply = self.browse(jar, read_session()).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        serde_json::from_str(&reply.body).unwrap()
    }

    /// Registers a passkey with the COSE key `cose` and the credential `id` from the browser of
    /// `jar`. The creation options must have the known credentials `exclude`. Gives the creation
    /// options and the passkey record.
    async fn register(
        &self,
        jar: &mut Jar,
        cose: &[u8],
        id: [u8; 16],
        exclude: &Json,
    ) -> (Json, Json) {
        let path = "/auth/v1/passkeys/registration/options";
        let (reply, options) = self.post(jar, path, &json!({})).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        let challenge = options["challenge"].as_str().unwrap();
        let ada = [ADA_HANDLE, "ada@example.com", "Ada"];
        let expected = creation_options(challenge, ada, &ALL_ALGORITHMS, exclude);
        assert_eq!(options, expected);
        let body = json!({"credential": response_with_id(&options, cose, id)});
        let path = "/auth/v1/passkeys/registration/verify";
        let (reply, created) = self.post(jar, path, &body).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        (options, created)
    }

    /// Signs the browser of `jar` out.
    async fn sign_out(&self, jar: &mut Jar) {
        let sign_out = Request::new("DELETE", "/auth/v1/session");
        assert_eq!(self.browse(jar, sign_out).await, signed_out());
    }

    /// Gives the last message of the outbox, after the spawned tasks.
    fn last_message(&self) -> OutboundEmail {
        self.ports.spawner.run_until_idle();
        self.ports.outbox.messages().pop().unwrap()
    }

    /// Gives the time of the fake clock.
    fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }
}

/// Gives the status and the code of the problem `reply`.
fn code_of(reply: &Reply) -> (u16, String) {
    let body: Json = serde_json::from_str(&reply.body).unwrap();
    (reply.status, body["code"].as_str().unwrap().to_owned())
}

/// PKY-9, PKY-10, PKY-6: a user registers an ML-DSA-65 passkey and lists it. The sign-in sets the
/// cookie `__Host-pqauth.passkey`, and only the browser with that cookie signs in, at assurance 2.
/// The verify reply deletes the cookie, and a replay fails. The bodies have the ML-DSA-65 key and
/// signature, and they are below the body limit.
pub async fn qa_4_pky_10_a_passkey_signs_in_only_in_the_browser_of_the_passkey_cookie<
    A: Adapter,
>() {
    let world = World::<A>::passkeys();
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let user = signed_up_user();
    let (options, created) = world
        .register(&mut jar, &cose_key(), [0xc7; 16], &json!([]))
        .await;
    assert_eq!(
        options["challenge"],
        "vdT2cXA8MHNiRP8YHFYtMQm3SDVzzmj-ToLnuAZe980"
    );
    // The key of ML-DSA-65 has 1,952 bytes (PKY-2).
    let body = json!({"credential": response(&options, &cose_key())}).to_string();
    assert!(
        body.len() > 2_600 && body.len() < BODY_LIMIT,
        "{}",
        body.len()
    );
    assert_eq!(created["strength"], "post_quantum", "{created}");
    assert_eq!(created["name"], "Passkey");
    let list = world
        .browse(&mut jar, Request::new("GET", "/auth/v1/passkeys"))
        .await;
    let list: Json = serde_json::from_str(&list.body).unwrap();
    assert_eq!(list, json!({"passkeys": [created]}));

    world.sign_out(&mut jar).await;
    let path = "/auth/v1/sign-in/passkey/options";
    let (reply, options) = world.post(&mut jar, path, &json!({})).await;
    let challenge = "rBUjZPhC_j-UWqiElUL8YL8j2tvP3m-rNep_a8eS-8M";
    assert_eq!(options, request_options(challenge, &json!([])));
    assert_eq!(set_cookies(&reply), [passkey_cookie(challenge)]);
    let mut other = Jar::new();
    let (other_reply, other_options) = world.post(&mut other, path, &json!({})).await;
    assert_eq!(other_reply.status, 200, "{}", other_reply.body);
    let other_challenge = other_options["challenge"].as_str().unwrap();
    assert_ne!(other_challenge, challenge);
    assert_eq!(set_cookies(&other_reply), [passkey_cookie(other_challenge)]);

    // The signature of ML-DSA-65 has 3,309 bytes.
    let body = json!({"credential": assertion(&options, user, 2)});
    assert!(body.to_string().len() > 4_400 && body.to_string().len() < BODY_LIMIT);
    let verify = "/auth/v1/sign-in/passkey/verify";
    for mut wrong in [Jar::new(), other] {
        let (reply, _) = world.post(&mut wrong, verify, &body).await;
        assert_eq!(code_of(&reply), (403, "wrong_browser".to_owned()));
        assert_eq!(set_cookies(&reply), Vec::<&str>::new());
    }
    let (reply, signed_in) = world.post(&mut jar, verify, &body).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(signed_in["status"], "complete");
    assert_eq!(signed_in["session"]["methods"], json!(["passkey"]));
    assert_eq!(signed_in["session"]["assurance"], 2);
    assert!(set_cookies(&reply).contains(&&*passkey_cookie("")));
    assert!(!jar.iter().any(|(name, _)| name.ends_with(".passkey")));
    assert_eq!(world.session(&mut jar).await["session"]["assurance"], 2);

    let mut again = vec![("__Host-pqauth.passkey".to_owned(), challenge.to_owned())];
    let (reply, _) = world.post(&mut again, verify, &body).await;
    assert_eq!(code_of(&reply), (401, "invalid_token".to_owned()));
}

/// PKY-12, SES-5: the user turns on the passkey as the second factor. A password sign-in then
/// asks for the passkey, and the answer gives assurance 2. The same passkey does a step-up.
pub async fn qa_4_pky_12_a_passkey_is_the_second_factor_and_does_a_step_up<A: Adapter>() {
    let world = World::<A>::passkeys();
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let user = signed_up_user();
    world
        .register(&mut jar, &cose_key(), [0xc7; 16], &json!([]))
        .await;
    let (reply, codes) = world
        .post(&mut jar, "/auth/v1/two-factor/passkey", &json!({}))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(codes["recovery_codes"].as_array().unwrap().len(), 10);

    world.sign_out(&mut jar).await;
    let body = json!({"email": "ada@example.com", "password": PASSWORD});
    let (_, reply) = world
        .post(&mut jar, "/auth/v1/sign-in/password", &body)
        .await;
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    assert_eq!(
        reply["challenge"]["methods"],
        json!(["passkey", "recovery_code"])
    );
    let id = reply["challenge"]["id"].as_str().unwrap();
    let path = format!("/auth/v1/challenges/{id}/passkey-options");
    let (reply, options) = world.post(&mut jar, &path, &json!({})).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let challenge = "MDFhMjQ1NWYtMWQ5My03YTViLWI3ZGMtMDJjYzJjNjQzNDViA8svvWKkYQZJfoCjD50g-y7zRA0aXMgUjYfJKeuD5I0";
    let allow = json!([descriptor(C7_ID)]);
    assert_eq!(options, request_options(challenge, &allow));
    assert_eq!(set_cookies(&reply), Vec::<&str>::new());
    let body = json!({"method": "passkey", "credential": assertion(&options, user, 2)});
    let path = format!("/auth/v1/challenges/{id}/verify");
    let (reply, signed_in) = world.post(&mut jar, &path, &body).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        signed_in["session"]["methods"],
        json!(["password", "passkey"])
    );
    assert_eq!(signed_in["session"]["assurance"], 2);

    // A step-up later than the sign-in: it writes the time of the fresh proof and rotates the
    // token, and the old token stops (SES-3, SES-5).
    world.ports.clock.advance(Duration::from_mins(1));
    let old = jar.clone();
    let path = "/auth/v1/reauthenticate/passkey/options";
    let (reply, options) = world.post(&mut jar, path, &json!({})).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let challenge = "MDFhMjQ1NWYtMWQ5My03MTE5LWFhMTctYzdjZDE4MmMyMTFhujlnLyGTi0CZVYa36Mh0-3CW2gI-czRMpDzmtVXNN-k";
    assert_eq!(options, request_options(challenge, &allow));
    let body = json!({"method": "passkey", "credential": assertion(&options, user, 3)});
    let (reply, stepped_up) = world.post(&mut jar, "/auth/v1/reauthenticate", &body).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(stepped_up["session"]["assurance"], 2, "{stepped_up}");
    let token = |jar: &Jar| {
        let found = jar.iter().find(|(name, _)| name.ends_with(".session"));
        found.unwrap().1.clone()
    };
    assert_eq!(
        world.session(&mut old.clone()).await,
        json!({"session": null})
    );
    assert_ne!(token(&jar), token(&old));
    let session = signed_in["session"]["id"].as_str().unwrap();
    let sessions = now_or_never(world.ports.store.list_sessions(user, world.now()));
    let sessions = sessions.unwrap().unwrap();
    let found = sessions.iter().find(|(s, _)| s.id.to_string() == session);
    let found = &found.unwrap().0;
    assert_eq!(found.authenticated_at, world.now());
    assert_eq!(found.fresh_assurance, 2);
    assert_eq!(world.session(&mut jar).await["session"]["id"], session);
    let (reply, _) = world.post(&mut jar, "/auth/v1/reauthenticate", &body).await;
    assert_eq!(code_of(&reply), (401, "invalid_credentials".to_owned()));
}

/// PKY-13, CRD-4: the person starts the sign-up, and the link of the message gives the creation
/// options. The browser that signed up gets a session. A different browser gets the user with no
/// session.
pub async fn qa_4_pky_13_a_passkey_signs_up_and_only_the_same_browser_gets_a_session<A: Adapter>() {
    let world = World::<A>::passkeys();
    for (n, same_browser) in [(1_u8, true), (2, false)] {
        let mut jar = Jar::new();
        let email = format!("user{n}@example.com");
        let body = json!({"email": email, "name": "Ada"});
        let (reply, _) = world
            .post(&mut jar, "/auth/v1/sign-up/password", &body)
            .await;
        assert_eq!(reply.status, 202, "{}", reply.body);
        let OutboundEmail::VerifyEmail(message) = world.last_message() else {
            panic!("the sign-up sent no link")
        };
        let token = message.link.split(['=', '#', '/']).next_back().unwrap();
        let path = "/auth/v1/sign-up/passkey/options";
        let (reply, options) = world.post(&mut jar, path, &json!({"token": token})).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        let (challenge, handle) = if same_browser {
            (
                "wuW_CLwXyh8Pfrfh54zG2GLfmSDlpQIhLzgZQ2VXDgIBokVfHZNzqJbMQK3DKfUkAaJFXx2TdyOr70LvWm0BcA",
                "AaJFXx2Tc6iWzECtwyn1JA",
            )
        } else {
            (
                "jUewgYh75OqjB-GWlEgqBrq2hnRMhiNovlhlFJfWfv4BokVfHZN9i5DBhPIWzlEXAaJFXx2Tceyd67bsPuQU9g",
                "AaJFXx2TfYuQwYTyFs5RFw",
            )
        };
        let user = [handle, email.as_str(), "Ada"];
        let expected = creation_options(challenge, user, &ML_DSA_ALGORITHMS, &json!([]));
        assert_eq!(options, expected);
        let credential = response_with_id(&options, &cose_key(), [n; 16]);
        let mut browser = if same_browser { jar } else { Jar::new() };
        let body = json!({"token": token, "credential": credential});
        let path = "/auth/v1/sign-up/passkey/verify";
        let (reply, signed_up) = world.post(&mut browser, path, &body).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(signed_up["user"]["email"], email.as_str());
        let session = set_cookies(&reply)
            .into_iter()
            .any(|value| value.starts_with("__Host-pqauth.session=pqs_"));
        let read = world.session(&mut browser).await;
        if same_browser {
            assert_eq!(signed_up["status"], "complete", "{signed_up}");
            assert_eq!(signed_up["session"]["methods"], json!(["passkey"]));
            assert!(session);
            assert_eq!(read["session"]["assurance"], 2);
        } else {
            assert_eq!(signed_up["status"], "verified", "{signed_up}");
            assert!(signed_up.get("session").is_none(), "{signed_up}");
            assert!(signed_up.get("challenge").is_none(), "{signed_up}");
            assert!(!session);
            assert_eq!(read, json!({"session": null}));
        }
    }
}

/// PKY-14, PKY-8, SES-4: a classical passkey is only a second factor. Alone, its correct answer
/// gives `second_factor_only`. After the password, it completes the sign-in, and the session has
/// the classical mark.
pub async fn qa_4_pky_14_a_classical_passkey_is_only_a_second_factor<A: Adapter>() {
    let world = World::<A>::passkeys();
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let user = signed_up_user();
    let (options, created) = world
        .register(&mut jar, &es256_cose_key(), [0xc7; 16], &json!([]))
        .await;
    let algorithms: Vec<_> = options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| parameter["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(algorithms, [-49, -50, -48, -8, -7]);
    assert_eq!(created["strength"], "classical", "{created}");
    let (reply, _) = world
        .post(&mut jar, "/auth/v1/two-factor/passkey", &json!({}))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);

    let mut other = Jar::new();
    let path = "/auth/v1/sign-in/passkey/options";
    let (_, options) = world.post(&mut other, path, &json!({})).await;
    let body = json!({"credential": es256_assertion(&options, user, 2, [0xc7; 16])});
    let path = "/auth/v1/sign-in/passkey/verify";
    let (reply, _) = world.post(&mut other, path, &body).await;
    assert_eq!(code_of(&reply), (403, "second_factor_only".to_owned()));
    assert!(!other.iter().any(|(name, _)| name.ends_with(".session")));

    world.sign_out(&mut jar).await;
    let body = json!({"email": "ada@example.com", "password": PASSWORD});
    let (_, reply) = world
        .post(&mut jar, "/auth/v1/sign-in/password", &body)
        .await;
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    let id = reply["challenge"]["id"].as_str().unwrap();
    let path = format!("/auth/v1/challenges/{id}/passkey-options");
    let (_, options) = world.post(&mut jar, &path, &json!({})).await;
    let credential = es256_assertion(&options, user, 3, [0xc7; 16]);
    let body = json!({"method": "passkey", "credential": credential});
    let path = format!("/auth/v1/challenges/{id}/verify");
    let (reply, signed_in) = world.post(&mut jar, &path, &body).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        signed_in["session"]["methods"],
        json!(["password", "passkey"])
    );
    let session = signed_in["session"]["id"].as_str().unwrap();
    let sessions = now_or_never(world.ports.store.list_sessions(user, world.now()));
    let sessions = sessions.unwrap().unwrap();
    let found = sessions.iter().find(|(s, _)| s.id.to_string() == session);
    assert!(found.unwrap().0.classical);
}

/// PKY-11, SES-11: an attacker with the password confirms a new browser, and registers a passkey.
/// The "this was not me" link of that completed sign-in deletes the new passkey and the session.
/// The passkey from before the sign-in stays.
pub async fn qa_4_pky_11_a_deny_after_a_completed_sign_in_deletes_the_new_passkey<A: Adapter>() {
    let world = World::<A>::passkeys();
    let mut jar = Jar::new();
    world.sign_up(&mut jar).await;
    let user = signed_up_user();
    world
        .register(&mut jar, &cose_key(), [1; 16], &json!([]))
        .await;
    world.ports.clock.advance(Duration::from_mins(1));

    let mut attacker = Jar::new();
    let body = json!({"email": "ada@example.com", "password": PASSWORD});
    let (_, reply) = world
        .post(&mut attacker, "/auth/v1/sign-in/password", &body)
        .await;
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    let OutboundEmail::DeviceConfirmation(message) = world.last_message() else {
        panic!("the sign-in sent no confirmation link")
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        let prefix = format!("{name}=");
        let found = query.split('&').find_map(|pair| pair.strip_prefix(&prefix));
        found.unwrap().to_owned()
    };
    let (id, token) = (value("challenge"), value("token"));
    let body = json!({"method": "device_confirmation", "token": token});
    let path = format!("/auth/v1/challenges/{id}/verify");
    let (reply, _) = world.post(&mut attacker, &path, &body).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let known = json!([descriptor("AQEBAQEBAQEBAQEBAQEBAQ")]);
    world
        .register(&mut attacker, &cose_key(), [2; 16], &known)
        .await;

    let path = format!("/auth/v1/challenges/{id}/deny");
    let (reply, _) = world
        .post(&mut Jar::new(), &path, &json!({"token": token}))
        .await;
    assert_eq!(reply.status, 204, "{}", reply.body);
    let stored = now_or_never(world.ports.store.list_passkeys(user));
    let kept: Vec<_> = stored.unwrap().unwrap();
    let kept: Vec<_> = kept.iter().map(|p| p.credential_id.clone()).collect();
    assert_eq!(kept, [vec![1; 16]]);
    assert_eq!(world.session(&mut attacker).await, json!({"session": null}));
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{SCENARIOS, WAITING};

    #[test]
    fn qa_4_each_scenario_is_in_exactly_one_list() {
        // The name of each scenario in this file. A name that is two times in the lists, or that
        // has no function, makes a difference.
        let lines = include_str!("adapters.rs").lines();
        let functions = lines.filter_map(|line| line.strip_prefix("pub async fn "));
        let mut functions: Vec<_> = functions
            .map(|line| line.split(['<', '(']).next().unwrap())
            .collect();
        let mut listed = [SCENARIOS, WAITING].concat();
        functions.sort_unstable();
        listed.sort_unstable();
        assert_eq!(listed, functions);
    }

    /// The list changes only with a decision of the user. Then change this test also.
    #[test]
    fn qa_4_the_scenarios_that_wait_are_known() {
        // The test runner does not capture this output. Thus each test run shows the names.
        let mut output = std::io::stdout().lock();
        for name in WAITING {
            writeln!(output, "this scenario waits for a decision: {name}").unwrap();
        }
        let none: [&str; 0] = [];
        assert_eq!(WAITING, none);
    }
}
