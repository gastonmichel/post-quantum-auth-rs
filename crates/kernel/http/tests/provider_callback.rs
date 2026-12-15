//! The parts of the binding that the callback of an OAuth provider uses: the path parameters,
//! the flow cookies, the origin of the provider and the redirect (OAC-1, API-4, API-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::origin::Origin;
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{ClientState, Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::sign_in::{OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use serde_json::{Value, json};

struct Start;

impl Operation for Start {
    const ID: OperationId = OperationId::new("oauth_client.test_start");
    type Input = ();
    type Output = ();
}

struct Callback;

impl Operation for Callback {
    const ID: OperationId = OperationId::new("oauth_client.test_callback");
    type Input = ();
    type Output = ();
}

struct PostCallback;

impl Operation for PostCallback {
    const ID: OperationId = OperationId::new("oauth_client.test_post_callback");
    type Input = ();
    type Output = ();
}

static ROUTES: [Route; 3] = [
    Route {
        method: RouteMethod::Post,
        path: "/v1/test/{provider}",
        operation: Start::ID,
        input: InputSource::Json,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || OperationDoc::of::<Start>("Sets the flow cookies.", &[]),
    },
    Route {
        method: RouteMethod::Get,
        path: "/v1/callback/{provider}",
        operation: Callback::ID,
        input: InputSource::Query,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: true,
        describe: || OperationDoc::of::<Callback>("Gives the input.", &[]).redirects(),
    },
    Route {
        method: RouteMethod::Post,
        path: "/v1/callback/{provider}",
        operation: PostCallback::ID,
        input: InputSource::Form,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: true,
        describe: || OperationDoc::of::<PostCallback>("Gives the input.", &[]).redirects(),
    },
];

/// A feature that gives its input and the flow secrets of the caller.
struct Echo;

impl Feature for Echo {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn trusts_origin(
        &self,
        op: OperationId,
        params: &[(&'static str, String)],
        origin: &Origin,
    ) -> bool {
        op == PostCallback::ID
            && params
                .iter()
                .any(|(name, value)| *name == "provider" && value == "forms")
            && origin.as_str() == "https://idp.example"
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async move {
            let input: Value = serde_json::from_slice(input.body)
                .map_err(|_| AuthError::new(ErrorCode::ValidationFailed))?;
            let secret = |value: &Option<pqauth_types::Secret<String>>| {
                value.as_ref().map(|value| value.expose_secret().clone())
            };
            let body = json!({
                "input": input,
                "flow": secret(&cx.caller().oauth_flow),
                "flow_post": secret(&cx.caller().oauth_flow_post),
            });
            let mut effects = Effects::default();
            if op == Start::ID {
                for name in [OAUTH_FLOW_COOKIE, OAUTH_FLOW_POST_COOKIE] {
                    effects.client_state.push(ClientState {
                        name,
                        value: Some(String::from("pqc_flow")),
                        max_age: Duration::from_mins(10),
                    });
                }
            }
            Ok(RawReply {
                body: body.to_string().into_bytes(),
                effects,
            })
        })
    }
}

fn auth() -> Auth {
    pqauth_testkit::builder(&TestPorts::new())
        .unwrap()
        .feature(Echo)
        .build()
        .unwrap()
}

fn send(mut request: Request<Buffered>) -> Response<Buffered> {
    let service = AuthService::builder(auth())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    request
        .extensions_mut()
        .insert(PeerAddress("192.0.2.10".parse().unwrap()));
    now_or_never(service.handle(request)).unwrap()
}

fn body(response: &Response<Buffered>) -> Value {
    serde_json::from_slice(response.body().bytes()).unwrap()
}

fn post(path: &str, media_type: &str, text: &str) -> Request<Buffered> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, media_type)
        .body(Buffered::from(text.as_bytes().to_vec()))
        .unwrap()
}

fn get(path: &str) -> Request<Buffered> {
    Request::builder()
        .uri(path)
        .body(Buffered::empty())
        .unwrap()
}

const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn oac_1_a_path_parameter_goes_to_the_feature_and_wins_over_the_client_input() {
    let response = send(get("/v1/callback/github?state=s&provider=discord"));
    assert_eq!(
        body(&response)["input"],
        json!({ "state": "s", "provider": "github" })
    );
    let response = send(post(
        "/v1/callback/github",
        FORM,
        "state=s&provider=discord",
    ));
    assert_eq!(
        body(&response)["input"],
        json!({ "state": "s", "provider": "github" })
    );
    let text = r#"{"redirect_to":"/","provider":"discord"}"#;
    let response = send(post("/v1/test/github", "application/json", text));
    assert_eq!(
        body(&response)["input"],
        json!({ "redirect_to": "/", "provider": "github" })
    );
}

#[test]
fn oac_1_a_repeated_parameter_is_a_list_that_a_feature_does_not_read_as_text() {
    let expected = json!({ "state": ["a", "b"], "code": "c", "provider": "github" });
    let response = send(get("/v1/callback/github?state=a&code=c&state=b"));
    assert_eq!(body(&response)["input"], expected);
    let response = send(post("/v1/callback/github", FORM, "state=a&code=c&state=b"));
    assert_eq!(body(&response)["input"], expected);
}

#[test]
fn api_4_the_flow_cookie_is_lax_or_none_for_a_provider_that_answers_with_a_form() {
    let response = send(post("/v1/test/github", "application/json", "{}"));
    let cookies: Vec<&str> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(
        cookies,
        [
            "__Host-pqauth.oauth=pqc_flow; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax",
            "__Host-pqauth.oauth-post=pqc_flow; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=None",
        ]
    );
}

#[test]
fn oac_1_the_binding_gives_each_flow_cookie_to_the_feature() {
    let mut request = get("/v1/callback/github");
    let jar = "__Host-pqauth.oauth=pqc_lax; __Host-pqauth.oauth-post=pqc_none";
    request.headers_mut().insert(COOKIE, jar.parse().unwrap());
    let response = send(request);
    assert_eq!(body(&response)["flow"], "pqc_lax");
    assert_eq!(body(&response)["flow_post"], "pqc_none");
    let response = send(get("/v1/callback/github"));
    assert_eq!(body(&response)["flow"], Value::Null);
    assert_eq!(body(&response)["flow_post"], Value::Null);
}

#[test]
fn api_5_only_the_callback_of_a_provider_accepts_a_post_from_the_origin_of_that_provider() {
    let cross_site = |path: &str, media_type: &str, text: &str, origin: &str| {
        let mut request = post(path, media_type, text);
        let headers = request.headers_mut();
        headers.insert(ORIGIN, origin.parse().unwrap());
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        send(request).status().as_u16()
    };
    let idp = "https://idp.example";
    assert_eq!(cross_site("/v1/callback/forms", FORM, "state=s", idp), 200);
    // A different provider, a different origin and a different route.
    assert_eq!(cross_site("/v1/callback/github", FORM, "state=s", idp), 403);
    assert_eq!(
        cross_site(
            "/v1/callback/forms",
            FORM,
            "state=s",
            "https://evil.example"
        ),
        403
    );
    assert_eq!(
        cross_site("/v1/callback/forms", FORM, "state=s", "null"),
        403
    );
    assert_eq!(
        cross_site("/v1/test/forms", "application/json", "{}", idp),
        403
    );
    assert_eq!(fixtures::BASE_URL, "https://app.example");
}

#[test]
fn api_10_the_document_shows_the_redirect_of_a_browser_flow() {
    let text = pqauth_http::openapi::for_auth(&auth()).unwrap();
    let document: Value = serde_json::from_str(&text).unwrap();
    for method in ["get", "post"] {
        let responses = &document["paths"]["/v1/callback/{provider}"][method]["responses"];
        assert!(
            responses["303"]["headers"]["Location"].is_object(),
            "{responses}"
        );
        assert_eq!(responses["204"], Value::Null);
    }
}
