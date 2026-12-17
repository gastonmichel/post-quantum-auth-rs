//! The requests, the codes and the consents of `OAuthProviderStore` on SQLite (OAP-7, STO-12).
//!
//! Each batch has the write lock of the database from its start. Thus no different change can
//! occur between a check and the write.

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
use sqlx::{SqliteConnection, SqliteExecutor};

use crate::challenges::{claim, insert_challenge};
use crate::convert::{count, digest, flag, id, optional_timestamp, text, timestamp};
use crate::error::store_error;
use crate::store::SqliteStore;

/// The columns of the statements that give a consent. Each row has one scope.
struct ConsentRow {
    id: String,
    user_id: String,
    client_id: String,
    resource_id: Option<String>,
    created_at: i64,
    updated_at: i64,
    scope: Option<String>,
}

/// Gives the consent of `rows`. Each row is of the same consent.
fn consent(rows: Vec<ConsentRow>) -> Result<Option<StoredConsent>, StoreError> {
    let mut found: Option<StoredConsent> = None;
    for row in rows {
        match &mut found {
            Some(consent) => consent.scopes.extend(row.scope),
            None => {
                found = Some(StoredConsent {
                    id: id(&row.id)?,
                    user_id: id(&row.user_id)?,
                    client_id: id(&row.client_id)?,
                    resource_id: row.resource_id.as_deref().map(id).transpose()?,
                    scopes: row.scope.into_iter().collect(),
                    created_at: timestamp(row.created_at)?,
                    updated_at: timestamp(row.updated_at)?,
                });
            }
        }
    }
    Ok(found)
}

/// Gives the 32 bytes of a PKCE challenge.
fn pkce(value: &[u8]) -> Result<[u8; 32], StoreError> {
    value.try_into().map_err(|_| StoreError::InvalidRow)
}

pub(crate) async fn create_request(
    store: &SqliteStore,
    challenge: &Challenge,
    request: &AuthorizationRequest,
) -> Result<(), StoreError> {
    // One batch: the challenge, the flow row, then the scopes (STO-3). A constraint violation
    // drops the transaction, and no row stays.
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    insert_challenge(&mut *transaction, challenge).await?;
    let key = text(challenge.id);
    sqlx::query_file!(
        "sql/oauth_provider/request_create.sql",
        key,
        text(request.client_id),
        request.redirect_uri,
        request.resource_id.map(text),
        request.state,
        request.code_challenge.as_slice(),
        request.nonce,
        request.prompt.map(RequestPrompt::as_str),
        request.max_age.map(i64::from),
        request.hint_subject,
        request.binding_digest.as_bytes().as_slice(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    for scope in &request.scopes {
        sqlx::query_file!("sql/oauth_provider/request_scope_create.sql", key, scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    transaction.commit().await.map_err(|e| store_error(&e))
}

pub(crate) async fn find_request(
    store: &SqliteStore,
    challenge: ChallengeId,
) -> Result<Option<(Challenge, AuthorizationRequest)>, StoreError> {
    let mut rows = sqlx::query_file!("sql/oauth_provider/request_find.sql", text(challenge))
        .fetch_all(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    // Each row has the same request and one scope.
    let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let challenge = Challenge {
        id: id(&row.id)?,
        purpose: purpose_from_text(&row.purpose)?,
        user_id: row.user_id.as_deref().map(id).transpose()?,
        secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
        attempts: count(row.attempts)?,
        max_attempts: count(row.max_attempts)?,
        created_at: timestamp(row.created_at)?,
        expires_at: timestamp(row.expires_at)?,
        consumed_at: optional_timestamp(row.consumed_at)?,
        denied_after_sign_in: row.denied_after_sign_in.map(flag).transpose()?,
    };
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
}

pub(crate) async fn find_code(
    store: &SqliteStore,
    code: &TokenDigest,
) -> Result<Option<(Challenge, AuthorizationCode)>, StoreError> {
    let mut rows = sqlx::query_file!(
        "sql/oauth_provider/code_find.sql",
        code.as_bytes().as_slice()
    )
    .fetch_all(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    // Each row has the same code and one scope.
    let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let challenge = Challenge {
        id: id(&row.id)?,
        purpose: purpose_from_text(&row.purpose)?,
        user_id: row.user_id.as_deref().map(id).transpose()?,
        secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
        attempts: count(row.attempts)?,
        max_attempts: count(row.max_attempts)?,
        created_at: timestamp(row.created_at)?,
        expires_at: timestamp(row.expires_at)?,
        consumed_at: optional_timestamp(row.consumed_at)?,
        denied_after_sign_in: row.denied_after_sign_in.map(flag).transpose()?,
    };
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
}

pub(crate) async fn find_consent(
    executor: impl SqliteExecutor<'_>,
    user: UserId,
    client: OAuthClientId,
    resource: Option<OAuthResourceId>,
) -> Result<Option<StoredConsent>, StoreError> {
    let rows = sqlx::query_file_as!(
        ConsentRow,
        "sql/oauth_provider/consent_find.sql",
        text(user),
        text(client),
        resource.map(text),
    )
    .fetch_all(executor)
    .await
    .map_err(|e| store_error(&e))?;
    consent(rows)
}

/// Gives `false` for a deleted user.
pub(crate) async fn user_exists(
    transaction: &mut SqliteConnection,
    user: UserId,
) -> Result<bool, StoreError> {
    let row = sqlx::query_file!("sql/oauth_provider/approval_user_find.sql", text(user))
        .fetch_optional(transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(row.is_some())
}

/// Gives `false` if the session is not a valid session of the user.
pub(crate) async fn session_is_live(
    transaction: &mut SqliteConnection,
    session: SessionId,
    user: UserId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let row = sqlx::query_file!(
        "sql/oauth_provider/approval_session_find.sql",
        text(session),
        text(user),
        now.unix_micros(),
        now.unix_micros(),
    )
    .fetch_optional(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(row.is_some())
}

/// Gives `false` if one of them is not the row that the
/// feature read.
pub(crate) async fn parents_are_same(
    transaction: &mut SqliteConnection,
    client: &StoredClient,
    resource: Option<&StoredResource>,
) -> Result<bool, StoreError> {
    let client = sqlx::query_file!(
        "sql/oauth_provider/approval_client_find.sql",
        text(client.id),
        client.updated_at.unix_micros(),
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    if client.is_none() {
        return Ok(false);
    }
    let Some(resource) = resource else {
        return Ok(true);
    };
    let resource = sqlx::query_file!(
        "sql/oauth_provider/approval_resource_find.sql",
        text(resource.id),
        resource.updated_at.unix_micros(),
    )
    .fetch_optional(transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(resource.is_some())
}

/// Writes the consent `new`, or adds the scopes of `code` to the consent `found`. Gives `true`
/// if a row changed.
async fn write_consent(
    transaction: &mut SqliteConnection,
    found: Option<&StoredConsent>,
    new: OAuthConsentId,
    challenge: &Challenge,
    code: &AuthorizationCode,
) -> Result<bool, StoreError> {
    let key = text(found.map_or(new, |consent| consent.id));
    let now = challenge.created_at.unix_micros();
    if found.is_none() {
        sqlx::query_file!(
            "sql/oauth_provider/consent_create.sql",
            key,
            challenge.user_id.map(text),
            text(code.client_id),
            code.resource_id.map(text),
            now,
            now,
        )
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    }
    let mut changed = false;
    for scope in &code.scopes {
        let added = sqlx::query_file!("sql/oauth_provider/consent_scope_create.sql", key, scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
        changed |= added.rows_affected() > 0;
    }
    if found.is_some() && changed {
        sqlx::query_file!("sql/oauth_provider/consent_touch.sql", now, key)
            .execute(transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    Ok(found.is_none() || changed)
}

async fn insert_code(
    transaction: &mut SqliteConnection,
    challenge: &Challenge,
    code: &AuthorizationCode,
) -> Result<(), StoreError> {
    insert_challenge(&mut *transaction, challenge).await?;
    let key = text(challenge.id);
    sqlx::query_file!(
        "sql/oauth_provider/code_create.sql",
        key,
        text(code.client_id),
        text(code.session_id),
        code.redirect_uri,
        code.resource_id.map(text),
        code.code_challenge.as_slice(),
        code.nonce,
        code.authenticated_at.unix_micros(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    for scope in &code.scopes {
        sqlx::query_file!("sql/oauth_provider/code_scope_create.sql", key, scope)
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

pub(crate) async fn approve(
    store: &SqliteStore,
    approval: Approval<'_>,
) -> Result<Approved, StoreError> {
    let (challenge, code) = (approval.challenge, approval.code);
    let user = challenge.user_id.ok_or(StoreError::Constraint)?;
    let now = challenge.created_at;
    // One batch: the user, the claim of the request, the session, the client, the resource, the
    // consent, then the code (STO-3). An early return drops the transaction.
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    if !user_exists(&mut transaction, user).await?
        || !claim(&mut *transaction, approval.request, now).await?
    {
        return Ok(Approved::Gone);
    }
    if !session_is_live(&mut transaction, code.session_id, user, now).await? {
        return Ok(Approved::Gone);
    }
    if !parents_are_same(&mut transaction, approval.client, approval.resource).await? {
        return Ok(Approved::Stale);
    }
    let mut consent_changed = false;
    if approval.consent != ConsentStep::Ignore {
        let (client, resource) = (code.client_id, code.resource_id);
        let found = find_consent(&mut *transaction, user, client, resource).await?;
        match approval.consent {
            ConsentStep::Write(new) => {
                consent_changed =
                    write_consent(&mut transaction, found.as_ref(), new, challenge, code).await?;
            }
            _ if !found.is_some_and(|consent| consent.has_scopes(&code.scopes)) => {
                return Ok(Approved::Stale);
            }
            _ => {}
        }
    }
    insert_code(&mut transaction, challenge, code).await?;
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(Approved::Done { consent_changed })
}

pub(crate) async fn list_consents(
    store: &SqliteStore,
    user: UserId,
    after: Option<OAuthConsentId>,
    limit: u32,
) -> Result<Vec<ListedConsent>, StoreError> {
    let rows = sqlx::query_file!(
        "sql/oauth_provider/consents_list.sql",
        text(user),
        after.map_or_else(String::new, text),
        i64::from(limit),
    )
    .fetch_all(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    // The rows of one consent are together.
    let mut found: Vec<ListedConsent> = Vec::new();
    for row in rows {
        let key: OAuthConsentId = id(&row.id)?;
        match found.last_mut() {
            Some(last) if last.consent.id == key => last.consent.scopes.extend(row.scope),
            _ => found.push(ListedConsent {
                consent: StoredConsent {
                    id: key,
                    user_id: id(&row.user_id)?,
                    client_id: id(&row.client_id)?,
                    resource_id: row.resource_id.as_deref().map(id).transpose()?,
                    scopes: row.scope.into_iter().collect(),
                    created_at: timestamp(row.created_at)?,
                    updated_at: timestamp(row.updated_at)?,
                },
                client_name: row.client_name,
                resource: row.resource_identifier.zip(row.resource_name),
            }),
        }
    }
    Ok(found)
}

pub(crate) async fn delete_consent(
    store: &SqliteStore,
    user: UserId,
    consent_id: OAuthConsentId,
) -> Result<Option<StoredConsent>, StoreError> {
    let (key, owner) = (text(consent_id), text(user));
    // One batch: the user, the open codes, the grants, then the consent (STO-3). An early return drops the
    // transaction.
    let mut transaction = store.begin().await.map_err(|e| store_error(&e))?;
    if !user_exists(&mut transaction, user).await? {
        return Ok(None);
    }
    let rows = sqlx::query_file_as!(
        ConsentRow,
        "sql/oauth_provider/consent_find_by_id.sql",
        key,
        owner
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    let Some(consent) = consent(rows)? else {
        return Ok(None);
    };
    sqlx::query_file!(
        "sql/oauth_provider/codes_delete_open.sql",
        owner,
        text(consent.client_id),
        consent.resource_id.map(text),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    sqlx::query_file!(
        "sql/oauth_provider/grants_delete_consented.sql",
        owner,
        text(consent.client_id),
        consent.resource_id.map(text),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    let deleted = sqlx::query_file!("sql/oauth_provider/consent_delete.sql", key, owner)
        .execute(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    // A deletion of the client or of the resource at the same time removes the consent first.
    if deleted.rows_affected() != 1 {
        return Ok(None);
    }
    transaction.commit().await.map_err(|e| store_error(&e))?;
    Ok(Some(consent))
}

/// Counts the codes, their scopes, the consents and their scopes that a purge of `user` removes
/// (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &SqliteStore,
    user: UserId,
) -> Result<(i64, i64, i64, i64), StoreError> {
    let row = sqlx::query_file!(
        "sql/oauth_provider/authorizations_count_purge.sql",
        text(user),
        text(user),
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    Ok((row.codes, row.code_scopes, row.consents, row.consent_scopes))
}
