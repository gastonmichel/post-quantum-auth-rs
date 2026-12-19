//! The lists of the requests, the codes and the consents of `OAuthProviderStore` for SQLite and D1
//! (OAP-7, STO-3, STO-12, STO-18).
//!
//! No function reads before its list. A statement finds a consent with its user, its client and
//! its resource. Thus a different change at the same time cannot come between a check and a write.

use pqauth_core::challenge::Challenge;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_oauth_provider::store::{
    Approval, Approved, AuthorizationCode, AuthorizationRequest, ConsentStep, ListedConsent,
    RequestPrompt, StoredClient, StoredConsent, StoredResource,
};
use pqauth_store_sql::rules::purpose_from_text;
use pqauth_types::{
    ChallengeId, OAuthClientId, OAuthConsentId, OAuthResourceId, SessionId, Timestamp, UserId,
};

use crate::challenges::{claim, insert_challenge};
use crate::convert::{count, digest, flag, id, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, Rows, Statement, row, statement};

row! { RequestRow {
    id: String,
    purpose: String,
    user_id: Option<String>,
    secret_digest: Option<Vec<u8>>,
    attempts: i64,
    max_attempts: i64,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    denied_after_sign_in: Option<i64>,
    client_id: String,
    redirect_uri: String,
    resource_id: Option<String>,
    state: Option<String>,
    code_challenge: Vec<u8>,
    nonce: Option<String>,
    prompt: Option<String>,
    max_age: Option<i64>,
    hint_subject: Option<String>,
    binding_digest: Vec<u8>,
    scope: Option<String>,
} }
row! { CodeRow {
    id: String,
    purpose: String,
    user_id: Option<String>,
    secret_digest: Option<Vec<u8>>,
    attempts: i64,
    max_attempts: i64,
    created_at: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
    denied_after_sign_in: Option<i64>,
    client_id: String,
    session_id: String,
    redirect_uri: String,
    resource_id: Option<String>,
    code_challenge: Vec<u8>,
    nonce: Option<String>,
    authenticated_at: i64,
    scope: Option<String>,
} }
row! {
    /// The columns of the statements that give a consent. Each row has one scope.
    ConsentRow {
        id: String,
        user_id: String,
        client_id: String,
        resource_id: Option<String>,
        created_at: i64,
        updated_at: i64,
        scope: Option<String>,
    }
}
row! { ListedRow {
    id: String,
    user_id: String,
    client_id: String,
    resource_id: Option<String>,
    created_at: i64,
    updated_at: i64,
    scope: Option<String>,
    client_name: String,
    resource_identifier: Option<String>,
    resource_name: Option<String>,
} }
row! {
    /// The row of a consent that a statement wrote. The list uses only the presence of the row.
    #[expect(dead_code, reason = "the macro of sqlx examines the column")]
    WrittenRow { id: String }
}

/// Makes the challenge from a row that has the columns of a challenge.
macro_rules! challenge_from_row {
    ($row:expr) => {
        Challenge {
            id: id(&$row.id)?,
            purpose: purpose_from_text(&$row.purpose)?,
            user_id: $row.user_id.as_deref().map(id).transpose()?,
            secret_digest: $row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count($row.attempts)?,
            max_attempts: count($row.max_attempts)?,
            created_at: timestamp($row.created_at)?,
            expires_at: timestamp($row.expires_at)?,
            consumed_at: optional_timestamp($row.consumed_at)?,
            denied_after_sign_in: $row.denied_after_sign_in.map(flag).transpose()?,
        }
    };
}
pub(crate) use challenge_from_row;

/// Makes the consent from a row. The consent has only the scope of this row.
macro_rules! consent_from_row {
    ($row:expr) => {
        StoredConsent {
            id: id(&$row.id)?,
            user_id: id(&$row.user_id)?,
            client_id: id(&$row.client_id)?,
            resource_id: $row.resource_id.as_deref().map(id).transpose()?,
            scopes: $row.scope.into_iter().collect(),
            created_at: timestamp($row.created_at)?,
            updated_at: timestamp($row.updated_at)?,
        }
    };
}

/// Gives the consent of `rows`. Each row is of the same consent.
fn consent(rows: Vec<ConsentRow>) -> Result<Option<StoredConsent>, StoreError> {
    let mut found: Option<StoredConsent> = None;
    for row in rows {
        match &mut found {
            Some(consent) => consent.scopes.extend(row.scope),
            None => found = Some(consent_from_row!(row)),
        }
    }
    Ok(found)
}

/// Gives the 32 bytes of a PKCE challenge.
fn pkce(value: &[u8]) -> Result<[u8; 32], StoreError> {
    value.try_into().map_err(|_| StoreError::InvalidRow)
}

pub async fn create_request(
    store: &impl ListStore,
    challenge: &Challenge,
    request: &AuthorizationRequest,
) -> Result<(), StoreError> {
    // The challenge, the flow row, then the scopes (STO-3). After a constraint violation, no row
    // stays.
    let mut list = List::default();
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/oauth_provider/request_create.sql",
        text(challenge.id),
        text(request.client_id),
        request.redirect_uri.as_str(),
        request.resource_id.map(text),
        request.state.as_deref(),
        request.code_challenge.as_slice(),
        request.nonce.as_deref(),
        request.prompt.map(RequestPrompt::as_str),
        request.max_age.map(i64::from),
        request.hint_subject.as_deref(),
        request.binding_digest.as_bytes().as_slice(),
    ));
    for scope in &request.scopes {
        list.write(statement!(
            "sql/oauth_provider/request_scope_create.sql",
            text(challenge.id),
            scope.as_str()
        ));
    }
    list.run(store, |_| Ok(())).await
}

pub async fn find_request(
    store: &impl ListStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, AuthorizationRequest)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/request_find.sql" => RequestRow,
        text(challenge)
    ));
    list.run(store, |mut results| {
        let mut rows = results.all(&rows)?;
        // Each row has the same request and one scope.
        let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let challenge = challenge_from_row!(row);
        let prompt = row.prompt.map(|text| text.parse()).transpose();
        let request = AuthorizationRequest {
            client_id: id(&row.client_id)?,
            redirect_uri: row.redirect_uri,
            resource_id: row.resource_id.as_deref().map(id).transpose()?,
            scopes,
            state: row.state,
            code_challenge: pkce(&row.code_challenge)?,
            nonce: row.nonce,
            prompt: prompt.map_err(|_| StoreError::InvalidRow)?,
            max_age: row.max_age.map(count).transpose()?,
            hint_subject: row.hint_subject,
            binding_digest: digest(&row.binding_digest)?,
        };
        Ok(Some((challenge, request)))
    })
    .await
}

pub async fn find_code(
    store: &impl ListStore,
    code: &TokenDigest,
) -> Result<Option<(Challenge, AuthorizationCode)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/code_find.sql" => CodeRow,
        code.as_bytes().as_slice()
    ));
    list.run(store, |mut results| {
        let mut rows = results.all(&rows)?;
        // Each row has the same code and one scope.
        let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let challenge = challenge_from_row!(row);
        let code = AuthorizationCode {
            client_id: id(&row.client_id)?,
            session_id: id(&row.session_id)?,
            redirect_uri: row.redirect_uri,
            resource_id: row.resource_id.as_deref().map(id).transpose()?,
            scopes,
            code_challenge: pkce(&row.code_challenge)?,
            nonce: row.nonce,
            authenticated_at: timestamp(row.authenticated_at)?,
        };
        Ok(Some((challenge, code)))
    })
    .await
}

pub async fn find_consent(
    store: &impl ListStore,
    user: UserId,
    client: OAuthClientId,
    resource: Option<OAuthResourceId>,
) -> Result<Option<StoredConsent>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/consent_find.sql" => ConsentRow,
        text(user),
        text(client),
        resource.map(text),
    ));
    list.run(store, |mut results| consent(results.all(&rows)?))
        .await
}

/// Finds a user that is not deleted.
pub(crate) fn find_user(user: UserId) -> Statement {
    statement!("sql/oauth_provider/approval_user_find.sql" => exists, text(user))
}

/// Finds the session, only if it is a valid session of the user.
pub(crate) fn find_session(session: SessionId, user: UserId, now: Timestamp) -> Statement {
    statement!(
        "sql/oauth_provider/approval_session_find.sql" => exists,
        text(session),
        text(user),
        now.unix_micros(),
        now.unix_micros(),
    )
}

/// Examines the client and the resource. The function gives `otherwise` if one of them is not the
/// row that the feature read.
pub(crate) fn examine_parents<T: Clone>(
    list: &mut List<T>,
    client: &StoredClient,
    resource: Option<&StoredResource>,
    otherwise: &T,
) {
    list.must_exist(
        statement!(
            "sql/oauth_provider/approval_client_find.sql" => exists,
            text(client.id),
            client.updated_at.unix_micros(),
        ),
        Ok(otherwise.clone()),
    );
    if let Some(resource) = resource {
        list.must_exist(
            statement!(
                "sql/oauth_provider/approval_resource_find.sql" => exists,
                text(resource.id),
                resource.updated_at.unix_micros(),
            ),
            Ok(otherwise.clone()),
        );
    }
}

/// The columns that a consent is unique on.
#[derive(Clone, Copy)]
pub(crate) struct ConsentKey {
    pub(crate) user: UserId,
    pub(crate) client: OAuthClientId,
    /// `None` is the issuer.
    pub(crate) resource: Option<OAuthResourceId>,
}

/// Examines the consent. The function gives `otherwise` if the consent does not exist, or if it does
/// not have each scope of `scopes`.
pub(crate) fn examine_consent<T: Clone>(
    list: &mut List<T>,
    key: ConsentKey,
    scopes: &[String],
    otherwise: &T,
) {
    list.must_exist(
        statement!(
            "sql/oauth_provider/approval_consent_find.sql" => exists,
            text(key.user),
            text(key.client),
            key.resource.map(text),
        ),
        Ok(otherwise.clone()),
    );
    for scope in scopes {
        list.must_exist(
            statement!(
                "sql/oauth_provider/approval_scope_find.sql" => exists,
                text(key.user),
                text(key.client),
                key.resource.map(text),
                scope.as_str(),
            ),
            Ok(otherwise.clone()),
        );
    }
}

/// Writes the consent `new` if there is none, then adds `scopes` to the consent. The consent changed
/// if one of the results has a row.
fn write_consent<T>(
    list: &mut List<T>,
    key: ConsentKey,
    new: OAuthConsentId,
    scopes: &[String],
    now: Timestamp,
) -> Vec<Rows<WrittenRow>> {
    let now = now.unix_micros();
    let mut written = vec![list.read(statement!(
        "sql/oauth_provider/consent_create.sql" => WrittenRow,
        text(new),
        text(key.user),
        text(key.client),
        key.resource.map(text),
        now,
        now,
    ))];
    for scope in scopes {
        written.push(list.read(statement!(
            "sql/oauth_provider/consent_touch.sql" => WrittenRow,
            now,
            text(key.user),
            text(key.client),
            key.resource.map(text),
            scope.as_str(),
        )));
        list.write(statement!(
            "sql/oauth_provider/consent_scope_create.sql",
            scope.as_str(),
            text(key.user),
            text(key.client),
            key.resource.map(text),
        ));
    }
    written
}

fn insert_code<T>(list: &mut List<T>, challenge: &Challenge, code: &AuthorizationCode) {
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/oauth_provider/code_create.sql",
        text(challenge.id),
        text(code.client_id),
        text(code.session_id),
        code.redirect_uri.as_str(),
        code.resource_id.map(text),
        code.code_challenge.as_slice(),
        code.nonce.as_deref(),
        code.authenticated_at.unix_micros(),
    ));
    for scope in &code.scopes {
        list.write(statement!(
            "sql/oauth_provider/code_scope_create.sql",
            text(challenge.id),
            scope.as_str()
        ));
    }
}

pub async fn approve(
    store: &impl ListStore,
    approval: Approval<'_>,
) -> Result<Approved, StoreError> {
    let (challenge, code) = (approval.challenge, approval.code);
    let user = challenge.user_id.ok_or(StoreError::Constraint)?;
    let now = challenge.created_at;
    // The user, the claim of the request, the session, the client, the resource, the consent, then
    // the code (STO-3).
    let mut list = List::default();
    list.must_exist(find_user(user), Ok(Approved::Gone));
    list.write_one(claim(approval.request, now), Ok(Approved::Gone));
    let session = find_session(code.session_id, user, now);
    list.must_exist(session, Ok(Approved::Gone));
    examine_parents(
        &mut list,
        approval.client,
        approval.resource,
        &Approved::Stale,
    );
    let key = ConsentKey {
        user,
        client: code.client_id,
        resource: code.resource_id,
    };
    let written = match approval.consent {
        ConsentStep::Ignore => Vec::new(),
        ConsentStep::Examine => {
            examine_consent(&mut list, key, &code.scopes, &Approved::Stale);
            Vec::new()
        }
        ConsentStep::Write(new) => write_consent(&mut list, key, new, &code.scopes, now),
    };
    insert_code(&mut list, challenge, code);
    list.run(store, |mut results| {
        let mut consent_changed = false;
        for rows in &written {
            consent_changed |= results.first(rows)?.is_some();
        }
        Ok(Approved::Done { consent_changed })
    })
    .await
}

pub async fn list_consents(
    store: &impl ListStore,
    user: UserId,
    after: Option<OAuthConsentId>,
    limit: u32,
) -> Result<Vec<ListedConsent>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_provider/consents_list.sql" => ListedRow,
        text(user),
        after.map_or_else(String::new, text),
        i64::from(limit),
    ));
    list.run(store, |mut results| {
        // The rows of one consent are together.
        let mut found: Vec<ListedConsent> = Vec::new();
        for row in results.all(&rows)? {
            let key: OAuthConsentId = id(&row.id)?;
            match found.last_mut() {
                Some(previous) if previous.consent.id == key => {
                    previous.consent.scopes.extend(row.scope);
                }
                _ => found.push(ListedConsent {
                    consent: consent_from_row!(row),
                    client_name: row.client_name,
                    resource: row.resource_identifier.zip(row.resource_name),
                }),
            }
        }
        Ok(found)
    })
    .await
}

pub async fn delete_consent(
    store: &impl ListStore,
    user: UserId,
    consent_id: OAuthConsentId,
) -> Result<Option<StoredConsent>, StoreError> {
    let (key, owner) = (text(consent_id), text(user));
    // The user, the consent for the result, the open codes, the grants, then the consent (STO-3).
    // Each statement also compares the user. Thus a consent of a different user stays.
    let mut list = List::default();
    list.must_exist(find_user(user), Ok(None));
    let rows = list.read(statement!(
        "sql/oauth_provider/consent_find_by_id.sql" => ConsentRow,
        key.as_str(),
        owner.as_str()
    ));
    list.write(statement!(
        "sql/oauth_provider/codes_delete_open.sql",
        owner.as_str(),
        key.as_str(),
        owner.as_str()
    ));
    list.write(statement!(
        "sql/oauth_provider/grants_delete_consented.sql",
        key.as_str(),
        owner.as_str()
    ));
    list.write(statement!(
        "sql/oauth_provider/consent_delete.sql",
        key,
        owner
    ));
    list.run(store, |mut results| consent(results.all(&rows)?))
        .await
}
