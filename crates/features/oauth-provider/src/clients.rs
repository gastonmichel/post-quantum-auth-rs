//! The operations of the clients (OAP-11).

use pqauth_core::events::{Event, EventKind, OAuthClientChange, Outcome, record};
use pqauth_core::{AuthError, Cx};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_types::{OAuthClientId, Secret};

use crate::feature::Service;
use crate::page::Page;
use crate::store::{
    ClientAuthMethod, ConsentPolicy, GrantType, Grants, StoredClient, SubjectType, Written,
};
use crate::support::{
    ATTEMPTS, busy, conflict, id, internal, invalid, new_id, not_found, now, now_after,
};
use crate::types::{
    Change, ChangeClientInput, ClientList, ClientOutput, ClientSecret, CreateClientInput,
    CreatedClient, Given, IdInput, ListInput, RotatedSecret,
};
use crate::uri::{ParsedUri, UriForm, sector};
use crate::values::{
    MAX_SCOPES, Problems, checked_list, checked_name, checked_scope, is_lifetime, known, seconds,
    uri_problem,
};

/// The maximum count of redirect URIs, and of post-logout URIs.
const MAX_URIS: usize = 20;
/// The parameters that the server adds to a redirect URI (OAP-7, RFC 9207).
const REDIRECT_PARAMETERS: [&str; 5] = ["code", "state", "iss", "error", "error_description"];
/// The parameters that the server adds to a post-logout URI (OAP-11).
const LOGOUT_PARAMETERS: [&str; 1] = ["state"];
/// The maximum count of resources of one client.
const MAX_RESOURCES: usize = 100;

impl Service {
    /// Lists the clients, without their secrets (API-8).
    pub(crate) async fn list_clients(&self, input: &ListInput) -> Result<ClientList, AuthError> {
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let mut clients = self.store.list_clients(page.after, page.rows()).await?;
        let next_cursor = page.cut(&mut clients, |client| client.id);
        Ok(ClientList {
            clients: clients.into_iter().map(ClientOutput::from).collect(),
            next_cursor,
        })
    }

    /// Gives one client, without its secret.
    pub(crate) async fn get_client(&self, input: &IdInput) -> Result<ClientOutput, AuthError> {
        Ok(self.client(id(&input.id)?).await?.into())
    }

    async fn client(&self, id: OAuthClientId) -> Result<StoredClient, AuthError> {
        self.store.find_client(id).await?.ok_or_else(not_found)
    }

    /// Creates a client. The output is the only place of the secret.
    pub(crate) async fn create_client(
        &self,
        cx: &Cx<'_>,
        input: CreateClientInput,
    ) -> Result<CreatedClient, AuthError> {
        let auth = cx.auth();
        let at = now(auth)?;
        let mut problems = Problems::default();
        let subject_type = input
            .subject_type
            .as_deref()
            .map_or(Ok(SubjectType::Public), known);
        let subject_type = problems.take("subject_type", subject_type);
        // OAP-11: without the key, the server cannot make a subject for this client.
        if subject_type == Some(SubjectType::Pairwise) && self.config.subject_key_version.is_none()
        {
            problems.add("subject_type", "not_configured");
        }
        let empty = StoredClient {
            id: new_id(auth, at, OAuthClientId::new)?,
            name: String::new(),
            auth_method: ClientAuthMethod::SecretBasic,
            grants: Grants::default(),
            consent_policy: ConsentPolicy::Required,
            subject_type: subject_type.unwrap_or(SubjectType::Public),
            token_format: None,
            token_lifetime: None,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            scopes: Vec::new(),
            resources: Vec::new(),
            created_at: at,
            updated_at: at,
        };
        let client = merged(&empty, input.into(), &mut problems);
        examine(&client, &mut problems);
        problems.check()?;

        let secret = if client.auth_method.is_confidential() {
            Some(new_secret(cx)?)
        } else {
            None
        };
        let digest = secret.as_ref().map(token::digest);
        if !self.store.create_client(&client, digest.as_ref()).await? {
            return Err(invalid("resources", "unknown"));
        }
        emit(cx, EventKind::OAuthClientCreated, client.id, Vec::new()).await;
        Ok(CreatedClient {
            client: client.into(),
            client_secret: secret.as_ref().map(shown),
        })
    }

    /// Changes a client, and gives the new values.
    pub(crate) async fn change_client(
        &self,
        cx: &Cx<'_>,
        input: ChangeClientInput,
    ) -> Result<ClientOutput, AuthError> {
        let id = id(&input.id)?;
        for _ in 0..ATTEMPTS {
            let seen = self.client(id).await?;
            let mut problems = Problems::default();
            let mut new = merged(&seen, input.clone(), &mut problems);
            examine_fixed(&seen, &input, &mut new, &mut problems);
            examine(&new, &mut problems);
            problems.check()?;
            if seen.subject_type == SubjectType::Pairwise && sector_of(&seen) != sector_of(&new) {
                return Err(conflict(
                    "a different sector changes the subject of each user",
                ));
            }
            let fields = changed(&seen, &new);
            if fields.is_empty() {
                return Ok(seen.into());
            }
            new.updated_at = now_after(cx.auth(), seen.updated_at)?;
            match self.store.update_client(&seen, &new).await? {
                Written::Done => {
                    emit(cx, EventKind::OAuthClientChanged, id, fields).await;
                    return Ok(new.into());
                }
                Written::UnknownResource => return Err(invalid("resources", "unknown")),
                Written::Stale => {}
            }
        }
        Err(busy())
    }

    /// Deletes a client. The cascade of the store deletes its rows.
    pub(crate) async fn delete_client(
        &self,
        cx: &Cx<'_>,
        input: &IdInput,
    ) -> Result<(), AuthError> {
        let id = id(&input.id)?;
        if !self.store.delete_client(id).await? {
            return Err(not_found());
        }
        emit(cx, EventKind::OAuthClientDeleted, id, Vec::new()).await;
        Ok(())
    }

    /// Replaces the secret of a confidential client. The old secret stops at once.
    ///
    /// After a different change at the same time, the request gives `conflict` and does not try
    /// again. Thus two rotations never give two secrets of which only one operates.
    pub(crate) async fn rotate_secret(
        &self,
        cx: &Cx<'_>,
        input: &IdInput,
    ) -> Result<RotatedSecret, AuthError> {
        let id = id(&input.id)?;
        let seen = self.client(id).await?;
        if !seen.auth_method.is_confidential() {
            return Err(conflict("a public client has no secret"));
        }
        let secret = new_secret(cx)?;
        let at = now_after(cx.auth(), seen.updated_at)?;
        let digest = token::digest(&secret);
        if !self.store.rotate_client_secret(&seen, &digest, at).await? {
            self.client(id).await?;
            return Err(busy());
        }
        emit(cx, EventKind::OAuthClientSecretRotated, id, Vec::new()).await;
        Ok(RotatedSecret {
            client_secret: shown(&secret),
        })
    }
}

fn new_secret(cx: &Cx<'_>) -> Result<SecretToken, AuthError> {
    token::generate(TokenKind::OAuthClientSecret, cx.auth().entropy()).map_err(|_| internal())
}

fn shown(secret: &SecretToken) -> ClientSecret {
    ClientSecret(Secret::new(secret.expose_secret().to_owned()))
}

/// Emits an event with no subject and no secret (PLT-2).
async fn emit(
    cx: &Cx<'_>,
    kind: fn(OAuthClientChange) -> EventKind,
    client_id: OAuthClientId,
    fields: Vec<&'static str>,
) {
    let change = OAuthClientChange { client_id, fields };
    record(cx, Event::new(kind(change), Outcome::Success)).await;
}

impl From<CreateClientInput> for ChangeClientInput {
    /// Gives each value as a change of an empty client.
    fn from(input: CreateClientInput) -> Self {
        let given = |value: Option<_>| value.map_or(Given(None), |value| Given(Some(value)));
        Self {
            id: String::new(),
            name: Given(Some(input.name)),
            token_endpoint_auth_method: Given(Some(input.token_endpoint_auth_method)),
            grant_types: Given(Some(input.grant_types)),
            redirect_uris: Given(Some(input.redirect_uris)),
            post_logout_redirect_uris: Given(Some(input.post_logout_redirect_uris)),
            scopes: Given(Some(input.scopes)),
            resources: Given(Some(input.resources)),
            consent_policy: given(input.consent_policy),
            subject_type: Given(None),
            token_format: input.token_format.into(),
            token_lifetime: input.token_lifetime.into(),
        }
    }
}

/// Gives `base` with the values of `input` (OAP-11).
///
/// The values with an error keep the value of `base`. The function does not read `subject_type`.
fn merged(base: &StoredClient, input: ChangeClientInput, problems: &mut Problems) -> StoredClient {
    let mut client = base.clone();
    if let Given(Some(name)) = input.name {
        set(&mut client.name, problems.take("name", checked_name(name)));
    }
    if let Given(Some(method)) = input.token_endpoint_auth_method {
        let method = problems.take("token_endpoint_auth_method", known(&method));
        set(&mut client.auth_method, method);
    }
    if let Given(Some(grants)) = input.grant_types {
        let parsed: Result<Grants, _> = grants
            .iter()
            .map(|grant| known::<GrantType>(grant))
            .collect();
        set(&mut client.grants, problems.take("grant_types", parsed));
    }
    if let Given(Some(uris)) = input.redirect_uris {
        let uris = checked_list(uris, MAX_URIS, |uri| checked_uri(uri, &REDIRECT_PARAMETERS));
        set(
            &mut client.redirect_uris,
            problems.take("redirect_uris", uris),
        );
    }
    if let Given(Some(uris)) = input.post_logout_redirect_uris {
        let uris = checked_list(uris, MAX_URIS, |uri| checked_uri(uri, &LOGOUT_PARAMETERS));
        let uris = problems.take("post_logout_redirect_uris", uris);
        set(&mut client.post_logout_redirect_uris, uris);
    }
    if let Given(Some(scopes)) = input.scopes {
        let scopes = checked_list(scopes, MAX_SCOPES, checked_scope);
        set(&mut client.scopes, problems.take("scopes", scopes));
    }
    if let Given(Some(resources)) = input.resources {
        let resources = checked_list(resources, MAX_RESOURCES, |id| known(&id));
        set(&mut client.resources, problems.take("resources", resources));
    }
    if let Given(Some(policy)) = input.consent_policy {
        let policy = problems.take("consent_policy", known(&policy));
        set(&mut client.consent_policy, policy);
    }
    match input.token_format {
        Change::Keep => {}
        Change::Clear => client.token_format = None,
        Change::Set(format) => {
            let format = problems.take("token_format", known(&format));
            set(&mut client.token_format, format.map(Some));
        }
    }
    match input.token_lifetime {
        Change::Keep => {}
        Change::Clear => client.token_lifetime = None,
        Change::Set(life) => {
            let life = problems.take("token_lifetime", seconds(life));
            set(&mut client.token_lifetime, life.map(Some));
        }
    }
    client
}

fn set<T>(target: &mut T, value: Option<T>) {
    if let Some(value) = value {
        *target = value;
    }
}

/// Examines the form of a URI. The query cannot have a parameter that the server adds to the
/// redirect, because a parameter occurs one time only (OAP-11, RFC 6749, section 3.1).
fn checked_uri(uri: String, added: &[&str]) -> Result<String, &'static str> {
    match ParsedUri::parse(&uri) {
        Some(parsed) if parsed.has_parameter(added) => Err("not_permitted"),
        Some(_) => Ok(uri),
        None => Err(uri_problem(&uri)),
    }
}

/// Examines the rules that connect two values of a client (OAP-11).
fn examine(client: &StoredClient, problems: &mut Problems) {
    let confidential = client.auth_method.is_confidential();
    let grants = client.grants;
    if grants.is_empty() {
        problems.add("grant_types", "required");
    }
    if (grants.client_credentials && !confidential)
        || (grants.refresh_token && !grants.authorization_code)
    {
        problems.add("grant_types", "not_permitted");
    }
    let pairwise = client.subject_type == SubjectType::Pairwise;
    if client.redirect_uris.is_empty() && (grants.authorization_code || pairwise) {
        problems.add("redirect_uris", "required");
    }
    if pairwise && sector_of(client).is_none() {
        problems.add("redirect_uris", "not_permitted");
    }
    if confidential {
        for (field, uris) in [
            ("redirect_uris", &client.redirect_uris),
            (
                "post_logout_redirect_uris",
                &client.post_logout_redirect_uris,
            ),
        ] {
            if uris.iter().any(|uri| is_private_use(uri)) {
                problems.add(field, "not_permitted");
            }
        }
    }
    if let Some(life) = client.token_lifetime
        && !is_lifetime(life, client.token_format)
    {
        problems.add("token_lifetime", "out_of_range");
    }
}

/// Examines the values that no update can change: the subject type, and public or confidential
/// (OAP-11). After an error, `new` keeps the old method. Thus the method causes no second error.
fn examine_fixed(
    seen: &StoredClient,
    input: &ChangeClientInput,
    new: &mut StoredClient,
    problems: &mut Problems,
) {
    if let Given(Some(subject_type)) = &input.subject_type {
        match known(subject_type) {
            Ok(subject_type) if seen.subject_type == subject_type => {}
            Ok(_) => problems.add("subject_type", "not_permitted"),
            Err(code) => problems.add("subject_type", code),
        }
    }
    if seen.auth_method.is_confidential() != new.auth_method.is_confidential() {
        new.auth_method = seen.auth_method;
        problems.add("token_endpoint_auth_method", "not_permitted");
    }
}

fn is_private_use(uri: &str) -> bool {
    ParsedUri::parse(uri).is_some_and(|uri| uri.form() == UriForm::PrivateUse)
}

pub(crate) fn sector_of(client: &StoredClient) -> Option<&str> {
    sector(client.redirect_uris.iter().map(String::as_str))
}

/// Gives the name of each field that is different (PLT-2).
fn changed(old: &StoredClient, new: &StoredClient) -> Vec<&'static str> {
    let fields = [
        ("name", old.name != new.name),
        (
            "token_endpoint_auth_method",
            old.auth_method != new.auth_method,
        ),
        ("grant_types", old.grants != new.grants),
        ("redirect_uris", old.redirect_uris != new.redirect_uris),
        (
            "post_logout_redirect_uris",
            old.post_logout_redirect_uris != new.post_logout_redirect_uris,
        ),
        ("scopes", old.scopes != new.scopes),
        ("resources", old.resources != new.resources),
        ("consent_policy", old.consent_policy != new.consent_policy),
        ("token_format", old.token_format != new.token_format),
        ("token_lifetime", old.token_lifetime != new.token_lifetime),
    ];
    let changed = fields.into_iter().filter(|(_, changed)| *changed);
    changed.map(|(field, _)| field).collect()
}
