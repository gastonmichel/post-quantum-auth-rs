//! The requests to the endpoints after the token endpoint: userinfo, discovery, introspection and
//! revocation (OAP-13).

use http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{Method, Request};
use pqauth_core::events::AuditEvent;
use pqauth_http::Buffered;
use serde_json::{Value, json};

use super::flow::{Client, Params};
use super::tokens::{SCOPES, Tokens, basic, code_form, form, request};
use super::{Browser, World};

pub const USERINFO: &str = "/oauth2/userinfo";
/// The challenge with no code of RFC 6750.
pub const NO_TOKEN: &str = "Bearer realm=\"pqauth\"";
pub const INVALID_TOKEN: &str = "Bearer realm=\"pqauth\", error=\"invalid_token\"";
pub const INSUFFICIENT_SCOPE: &str = "Bearer realm=\"pqauth\", error=\"insufficient_scope\"";

impl Tokens {
    /// Gives the status, the header `WWW-Authenticate` and the code of the body.
    pub fn challenge(&self) -> (u16, &str, &str) {
        let header = self.headers.get(WWW_AUTHENTICATE);
        let header = header.map_or("", |value| value.to_str().unwrap());
        let code = self.body["error"].as_str().unwrap_or_default();
        (self.status, header, code)
    }
}

/// The scopes of the client of [`World::client`], with `profile`.
pub fn with_profile(mut body: Value) -> Value {
    let scopes = body["scopes"].as_array_mut().unwrap();
    scopes.push(json!("profile"));
    body
}

impl World {
    /// Gives an access token of a new session of the user 2 for the issuer.
    pub fn issuer_token(&self, client: &Client, scope: &str) -> Tokens {
        let user = self.user(2, &[]);
        let params = request(client, scope).without("resource");
        let code = self.visitor(user).code(self, &params);
        self.token(client, &code_form(&code)).ok()
    }

    /// Gives a token for userinfo with the scopes of the default client.
    pub fn userinfo_token(&self, client: &Client) -> Tokens {
        let scope: Vec<&str> = SCOPES.split(' ').filter(|s| !s.contains(':')).collect();
        self.issuer_token(client, &scope.join(" "))
    }

    /// Sends the token in the header with `GET`.
    pub fn userinfo(&self, token: &str) -> Tokens {
        self.userinfo_with(
            &Method::GET,
            USERINFO,
            Some(&format!("Bearer {token}")),
            None,
        )
    }

    pub fn userinfo_with(
        &self,
        method: &Method,
        path: &str,
        authorization: Option<&str>,
        form: Option<&Params>,
    ) -> Tokens {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(value) = authorization {
            request = request.header(AUTHORIZATION, value);
        }
        if form.is_some() {
            request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        let body = form.map_or_default(Params::encode);
        self.send_token(request.body(Buffered::from(body.into_bytes())).unwrap())
    }
}

pub const INTROSPECT: &str = "/oauth2/introspect";
pub const REVOKE: &str = "/oauth2/revoke";

impl World {
    /// Sends the form to `path` as `client` does: with its secret, or with its `client_id`.
    pub fn post_as(&self, client: &Client, path: &str, params: &Params) -> Tokens {
        if client.secret.is_empty() {
            let params = params.clone().set("client_id", &client.id);
            return self.userinfo_with(&Method::POST, path, None, Some(&params));
        }
        let header = basic(&client.id, &client.secret);
        self.userinfo_with(&Method::POST, path, Some(&header), Some(params))
    }

    /// Makes a resource server: a confidential client with the client credentials grant and the
    /// resources `resources`.
    pub fn resource_server(&self, admin: &Browser, resources: &[&str]) -> Client {
        let body = json!({
            "name": "Server",
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["client_credentials"],
            "resources": resources,
            "scopes": ["project:read"],
        });
        let (path, created) = admin.client(self, &body);
        Client {
            id: created["client"]["client_id"].as_str().unwrap().to_owned(),
            secret: created["client_secret"].as_str().unwrap().to_owned(),
            path,
            resource: String::new(),
            resource_path: String::new(),
            admin: self.session(admin.user, true),
        }
    }

    pub fn revoke(&self, client: &Client, token: &str) -> Tokens {
        self.post_as(client, REVOKE, &form(&[("token", token)]))
    }

    /// Gives the events of a revoked grant.
    pub fn revoke_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| {
            let kind = serde_json::to_value(&event.kind).unwrap();
            kind.get("oauth_grant_revoked").is_some()
        });
        events
    }

    pub fn introspect(&self, client: &Client, token: &str) -> Tokens {
        self.post_as(client, INTROSPECT, &form(&[("token", token)]))
    }
}
