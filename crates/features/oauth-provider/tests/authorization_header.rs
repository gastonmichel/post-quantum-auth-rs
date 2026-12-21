//! Two `Authorization` fields at each endpoint that reads this header (ADP-1, OAP-12, OAP-13).
//!
//! The axum and actix-web adapters give the two fields to the service. The Workers runtime joins
//! them with a comma. The reply must be the same.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use pqauth_http::Buffered;
use serde_json::json;
use world::endpoints::{INTROSPECT, REVOKE, USERINFO};
use world::flow::{Client, Params};
use world::tokens::*;
use world::{World, with};

/// Sends a request with a field `Authorization` for each of `fields`.
fn send(
    world: &World,
    method: &Method,
    path: &str,
    fields: &[&str],
    form: Option<&Params>,
) -> Tokens {
    let mut request = Request::builder().method(method).uri(path);
    for field in fields {
        request = request.header(AUTHORIZATION, *field);
    }
    if form.is_some() {
        request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let body = form.map_or_default(Params::encode);
    let mut answer = world.send_token(request.body(Buffered::from(body.into_bytes())).unwrap());
    // Each request has its own identifier.
    answer.headers.remove("x-request-id");
    answer
}

/// Makes a client that authenticates with a form.
fn post_client(world: &World) -> Client {
    world.client_with(|body| {
        let name = "token_endpoint_auth_method";
        with(body, name, json!("client_secret_post"))
    })
}

/// Adds the credentials of `client` to a form.
fn credentials(client: &Client, params: &Params) -> Params {
    let params = params.clone().set("client_id", &client.id);
    params.set("client_secret", &client.secret)
}

/// Sends each pair of `pairs` as two fields and as one joined field. Gives the description of each
/// request that does not get `invalid_request`, or that gets a different reply for the two forms.
fn incorrect(
    world: &World,
    method: &Method,
    path: &str,
    pairs: &[(&str, &str)],
    form: Option<&Params>,
) -> Vec<String> {
    let mut incorrect = Vec::new();
    for (first, second) in pairs {
        let two = send(world, method, path, &[first, second], form);
        assert_eq!(two.error(), INVALID_REQUEST, "{path}: {first}, {second}");
        let joined = format!("{first}, {second}");
        let one = send(world, method, path, &[&joined], form);
        if (one.status, &one.headers, &one.text) != (two.status, &two.headers, &two.text) {
            let scheme = |field: &str| field.split(' ').next().unwrap().to_owned();
            incorrect.push(format!(
                "{method} {path} {}, {}, form {}: {} {}",
                scheme(first),
                scheme(second),
                form.is_some_and(|form| {
                    let secret = ["client_secret", "access_token"];
                    form.0.iter().any(|(name, _)| secret.contains(&&**name))
                }),
                one.status,
                one.body["error"]
            ));
        }
    }
    incorrect
}

#[test]
fn oap_12_adp_1_a_joined_authorization_value_with_a_form_that_authenticates_is_an_invalid_request()
{
    let world = World::new();
    let client = post_client(&world);
    let basic = basic(&client.id, &client.secret);
    let bearer = "Bearer pqa_a";
    let pairs = [
        (basic.as_str(), basic.as_str()),
        (&basic, bearer),
        (bearer, &basic),
    ];
    // Each form is correct with no header. Thus only the header refuses the requests.
    let code = world.new_code(&client, world.user(2, &[]), SCOPES);
    let mut refused = Vec::new();
    for (path, form) in [
        (INTROSPECT, form(&[("token", "x")])),
        (REVOKE, form(&[("token", "x")])),
        (TOKEN, code_form(&code)),
    ] {
        let form = credentials(&client, &form);
        refused.extend(incorrect(&world, &Method::POST, path, &pairs, Some(&form)));
        if refused.is_empty() {
            send(&world, &Method::POST, path, &[], Some(&form)).ok();
        }
    }
    assert_eq!(refused, [""; 0]);
}

#[test]
fn oap_12_adp_1_a_joined_authorization_value_with_no_other_credential_is_an_invalid_request() {
    let world = World::new();
    let client = world.client();
    let basic = basic(&client.id, &client.secret);
    let bearer = "Bearer pqa_a";
    let pairs = [
        (basic.as_str(), basic.as_str()),
        (&basic, bearer),
        (bearer, &basic),
    ];
    let mut refused = Vec::new();
    for path in [TOKEN, INTROSPECT, REVOKE] {
        let form = credentials_form().set("token", "x");
        refused.extend(incorrect(&world, &Method::POST, path, &pairs, Some(&form)));
        send(&world, &Method::POST, path, &[&basic], Some(&form)).ok();
    }
    assert_eq!(refused, [""; 0]);
}

#[test]
fn oap_12_adp_1_a_joined_authorization_value_is_an_invalid_request_at_userinfo() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid");
    let bearer = format!("Bearer {}", tokens.access());
    let basic = basic(&client.id, &client.secret);
    let pairs = [
        (bearer.as_str(), bearer.as_str()),
        (&bearer, &basic),
        (&basic, &bearer),
    ];
    let form = form(&[("access_token", tokens.access())]);
    let mut refused = Vec::new();
    for (method, form) in [
        (Method::GET, None),
        (Method::POST, None),
        (Method::POST, Some(&form)),
    ] {
        refused.extend(incorrect(&world, &method, USERINFO, &pairs, form));
    }
    assert_eq!(refused, [""; 0]);
    // The form alone and the header alone give the claims.
    send(&world, &Method::POST, USERINFO, &[], Some(&form)).ok();
    send(&world, &Method::GET, USERINFO, &[&bearer], None).ok();
}
