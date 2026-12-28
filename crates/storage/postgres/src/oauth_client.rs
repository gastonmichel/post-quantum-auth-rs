//! `OAuthClientStore` on Postgres (OAC-1, OAC-5, OAC-6, STO-3, STO-12).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::seal::Sealed;
use pqauth_oauth_client::store::{
    Identity, IdentityWithScopes, LinkGuard, LinkStart, OAuthClientStore, OAuthFlow, SealedTokens,
};
use pqauth_store_sql::rules::{normalized_email, purpose_from_text};
use pqauth_types::{Email, IdentityId, Timestamp, UserId};

use crate::challenges::insert_challenge;
use crate::convert::{count, digest, id, optional_time, optional_timestamp, time, timestamp, uuid};
use crate::error::store_error;
use crate::store::PgStore;
use crate::users::insert_user;

/// Makes the identity from a row of `identity_find.sql` or of `identities_list.sql`. The two
/// files give the same columns.
macro_rules! identity_from_row {
    ($row:expr) => {{
        let row = $row;
        Identity {
            id: id(row.id)?,
            user_id: id(row.user_id)?,
            provider: row.provider,
            subject: row.subject,
            email: row.email.map(Email::new),
            email_verified: row.email_verified,
            tokens: match row.access_token_sealed {
                Some(access) => Some(SealedTokens {
                    access: Sealed::from_bytes(&access),
                    refresh: row.refresh_token_sealed.as_deref().map(Sealed::from_bytes),
                    access_expires_at: optional_timestamp(row.access_expires_at)?,
                }),
                None => None,
            },
            created_at: timestamp(row.created_at)?,
            updated_at: timestamp(row.updated_at)?,
        }
    }};
}

/// The columns of the sealed tokens of an identity.
struct TokenColumns<'a> {
    access: Option<&'a [u8]>,
    refresh: Option<&'a [u8]>,
    key_version: Option<i64>,
    access_expires_at: Option<time::OffsetDateTime>,
}

impl<'a> TokenColumns<'a> {
    fn new(tokens: Option<&'a SealedTokens>) -> Result<Self, StoreError> {
        Ok(Self {
            access: tokens.map(|tokens| tokens.access.as_bytes()),
            refresh: tokens
                .and_then(|tokens| tokens.refresh.as_ref())
                .map(Sealed::as_bytes),
            key_version: tokens
                .map(|tokens| key_version(&tokens.access))
                .transpose()?,
            access_expires_at: optional_time(tokens.and_then(|tokens| tokens.access_expires_at))?,
        })
    }
}

fn key_version(sealed: &Sealed) -> Result<i64, StoreError> {
    sealed
        .key_version()
        .map(i64::from)
        .ok_or(StoreError::InvalidRow)
}

impl OAuthClientStore for PgStore {
    fn create_flow<'a>(
        &'a self,
        challenge: &'a Challenge,
        flow: &'a OAuthFlow,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch: the challenge row, its flow row, then its scopes (STO-3, STO-12).
            // SES-5: the flow of a step-up has a session and no user.
            let session = flow.link.map(|link| link.session_id).or(flow.step_up);
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            insert_challenge(&mut *transaction, challenge).await?;
            sqlx::query_file!(
                "sql/oauth_client/state_create.sql",
                uuid(challenge.id)?,
                flow.provider,
                flow.verifier.as_bytes(),
                key_version(&flow.verifier)?,
                flow.binding_digest.as_bytes().as_slice(),
                flow.redirect_to,
                flow.error_redirect_to,
                flow.link.map(|link| uuid(link.user_id)).transpose()?,
                session.map(uuid).transpose()?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            sqlx::query_file!(
                "sql/oauth_client/state_scopes_create.sql",
                uuid(challenge.id)?,
                &flow.scopes,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn find_flow<'a>(
        &'a self,
        state: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, OAuthFlow)>, StoreError>> {
        Box::pin(async move {
            let mut rows = sqlx::query_file!(
                "sql/oauth_client/state_find.sql",
                state.as_bytes().as_slice()
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            // Each row has the same flow and one scope.
            let scopes = rows.iter_mut().filter_map(|row| row.scope.take()).collect();
            let Some(row) = rows.into_iter().next() else {
                return Ok(None);
            };
            let challenge = Challenge {
                id: id(row.id)?,
                purpose: purpose_from_text(&row.purpose)?,
                user_id: row.user_id.map(id).transpose()?,
                secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                attempts: count(row.attempts)?,
                max_attempts: count(row.max_attempts)?,
                created_at: timestamp(row.created_at)?,
                expires_at: timestamp(row.expires_at)?,
                consumed_at: optional_timestamp(row.consumed_at)?,
                denied_after_sign_in: row.denied_after_sign_in,
            };
            let (link, step_up) = match (row.link_user_id, row.link_session_id) {
                (Some(user), Some(session)) => {
                    let link = LinkStart {
                        user_id: id(user)?,
                        session_id: id(session)?,
                    };
                    (Some(link), None)
                }
                // SES-5: the flow of a step-up has only the session.
                (None, Some(session)) => (None, Some(id(session)?)),
                (None, None) => (None, None),
                (Some(_), None) => return Err(StoreError::InvalidRow),
            };
            let flow = OAuthFlow {
                provider: row.provider,
                verifier: Sealed::from_bytes(&row.verifier_sealed),
                binding_digest: digest(&row.binding_digest)?,
                redirect_to: row.redirect_to,
                error_redirect_to: row.error_redirect_to,
                link,
                step_up,
                scopes,
            };
            Ok(Some((challenge, flow)))
        })
    }

    fn find_id_token_challenge<'a>(
        &'a self,
        secret: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        Box::pin(async move {
            let secret = secret.as_bytes().as_slice();
            let row = sqlx::query_file!("sql/oauth_client/id_token_challenge_find.sql", secret)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(Challenge {
                    id: id(row.id)?,
                    purpose: purpose_from_text(&row.purpose)?,
                    user_id: row.user_id.map(id).transpose()?,
                    secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
                    attempts: count(row.attempts)?,
                    max_attempts: count(row.max_attempts)?,
                    created_at: timestamp(row.created_at)?,
                    expires_at: timestamp(row.expires_at)?,
                    consumed_at: optional_timestamp(row.consumed_at)?,
                    denied_after_sign_in: row.denied_after_sign_in,
                })
            })
            .transpose()
        })
    }

    fn find_identity<'a>(
        &'a self,
        provider: &'a str,
        subject: &'a str,
    ) -> BoxFuture<'a, Result<Option<Identity>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/oauth_client/identity_find.sql", provider, subject)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| Ok(identity_from_row!(row))).transpose()
        })
    }

    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            let normalized = normalized_email(email);
            let row = sqlx::query_file!("sql/oauth_client/user_find_by_email.sql", normalized)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(User {
                    id: id(row.id)?,
                    email: row.email.map(Email::new),
                    email_verified_at: optional_timestamp(row.email_verified_at)?,
                    name: row.name,
                })
            })
            .transpose()
        })
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        Box::pin(async move {
            let normalized = normalized_email(email);
            let row = sqlx::query_file!(
                "sql/oauth_client/user_find_deleted_by_email.sql",
                normalized
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            row.map(|row| id(row.id)).transpose()
        })
    }

    fn create_user_with_identity<'a>(
        &'a self,
        user: &'a User,
        identity: &'a Identity,
        scopes: &'a [String],
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            // One batch: the principal, the user, the identity and its scopes (STO-3,
            // STO-20). A constraint violation drops the transaction, and no row stays.
            let tokens = TokenColumns::new(identity.tokens.as_ref())?;
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            insert_user(&mut *transaction, user, created_at).await?;
            sqlx::query_file!(
                "sql/oauth_client/identity_create.sql",
                uuid(identity.id)?,
                uuid(identity.user_id)?,
                identity.provider,
                identity.subject,
                identity.email.as_ref().map(Email::as_str),
                identity.email_verified,
                tokens.access,
                tokens.refresh,
                tokens.key_version,
                tokens.access_expires_at,
                time(identity.created_at)?,
                time(identity.updated_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            write_scopes(&mut transaction, identity.id, scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))
        })
    }

    fn link_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
        guard: LinkGuard<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the identity, if the guard is true, then its scopes (STO-3).
            let tokens = TokenColumns::new(identity.tokens.as_ref())?;
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let result = match guard {
                LinkGuard::Session(session) => {
                    sqlx::query_file!(
                        "sql/oauth_client/identity_link_session.sql",
                        uuid(identity.id)?,
                        uuid(identity.user_id)?,
                        identity.provider,
                        identity.subject,
                        identity.email.as_ref().map(Email::as_str),
                        identity.email_verified,
                        tokens.access,
                        tokens.refresh,
                        tokens.key_version,
                        tokens.access_expires_at,
                        time(identity.created_at)?,
                        time(identity.updated_at)?,
                        uuid(session)?,
                    )
                    .execute(&mut *transaction)
                    .await
                }
                LinkGuard::VerifiedEmail(email) => {
                    sqlx::query_file!(
                        "sql/oauth_client/identity_link_address.sql",
                        uuid(identity.id)?,
                        uuid(identity.user_id)?,
                        identity.provider,
                        identity.subject,
                        identity.email.as_ref().map(Email::as_str),
                        identity.email_verified,
                        tokens.access,
                        tokens.refresh,
                        tokens.key_version,
                        tokens.access_expires_at,
                        time(identity.created_at)?,
                        time(identity.updated_at)?,
                        normalized_email(email),
                    )
                    .execute(&mut *transaction)
                    .await
                }
            };
            if result.map_err(|e| store_error(&e))?.rows_affected() != 1 {
                return Ok(false);
            }
            write_scopes(&mut transaction, identity.id, scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn update_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the identity, then its new scopes (STO-3).
            let tokens = TokenColumns::new(identity.tokens.as_ref())?;
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/oauth_client/identity_update.sql",
                uuid(identity.id)?,
                identity.email.as_ref().map(Email::as_str),
                identity.email_verified,
                tokens.access,
                tokens.refresh,
                tokens.key_version,
                tokens.access_expires_at,
                time(identity.updated_at)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            replace_scopes(&mut transaction, identity.id, scopes).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn list_identities(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Vec<IdentityWithScopes>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file!("sql/oauth_client/identities_list.sql", uuid(user)?)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            let mut identities: Vec<IdentityWithScopes> = Vec::new();
            for mut row in rows {
                let scope = row.scope.take();
                let identity = identity_from_row!(row);
                // The rows of one identity are together.
                match identities.last_mut() {
                    Some((last, scopes)) if last.id == identity.id => scopes.extend(scope),
                    _ => identities.push((identity, scope.into_iter().collect())),
                }
            }
            Ok(identities)
        })
    }

    fn delete_identity(
        &self,
        user: UserId,
        identity: IdentityId,
        other: Option<IdentityId>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (OAC-5, STO-3). The batch locks the user row first. Thus the second
            // of two batches examines the identities that the first batch left.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let owner = sqlx::query_file_scalar!("sql/oauth_client/user_lock.sql", uuid(user)?)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if owner.is_none() {
                return Ok(false);
            }
            let result = sqlx::query_file!(
                "sql/oauth_client/identity_delete.sql",
                uuid(identity)?,
                uuid(user)?,
                other.map(uuid).transpose()?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn claim_refresh<'a>(
        &'a self,
        identity: IdentityId,
        refresh: &'a Sealed,
        now: Timestamp,
        until: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/oauth_client/refresh_claim.sql",
                uuid(identity)?,
                refresh.as_bytes(),
                time(now)?,
                time(until)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn finish_refresh<'a>(
        &'a self,
        identity: IdentityId,
        refresh: &'a Sealed,
        tokens: &'a SealedTokens,
        scopes: Option<&'a [String]>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the tokens, then the new scopes (OAC-6, STO-3).
            let tokens = TokenColumns::new(Some(tokens))?;
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/oauth_client/refresh_finish.sql",
                uuid(identity)?,
                refresh.as_bytes(),
                tokens.access,
                tokens.refresh,
                tokens.key_version,
                tokens.access_expires_at,
                time(now)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            if let Some(scopes) = scopes {
                replace_scopes(&mut transaction, identity, scopes).await?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn release_refresh<'a>(
        &'a self,
        identity: IdentityId,
        refresh: &'a Sealed,
        until: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/oauth_client/refresh_release.sql",
                uuid(identity)?,
                refresh.as_bytes(),
                time(until)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn count_sealed_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let version = i64::from(version);
            let rows =
                sqlx::query_file_scalar!("sql/oauth_client/sealed_count_key_version.sql", version,)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            u64::try_from(rows).map_err(|_| StoreError::InvalidRow)
        })
    }
}

/// Replaces the scopes of `identity`, in the transaction of the caller (OAC-6).
async fn replace_scopes(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    identity: IdentityId,
    scopes: &[String],
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/oauth_client/identity_scopes_delete.sql",
        uuid(identity)?
    )
    .execute(&mut **transaction)
    .await
    .map_err(|e| store_error(&e))?;
    write_scopes(transaction, identity, scopes).await
}

/// Writes the scopes of `identity`, in the transaction of the caller (STO-11).
async fn write_scopes(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    identity: IdentityId,
    scopes: &[String],
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/oauth_client/identity_scopes_create.sql",
        uuid(identity)?,
        scopes,
    )
    .execute(&mut **transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Erases the sealed tokens of `user`, in the transaction of `delete_user` (OAC-6, STO-19).
pub(crate) async fn erase_tokens(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/oauth_client/identities_erase_tokens.sql", uuid(user)?)
        .execute(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Counts the rows of `pqauth_identities`, `pqauth_identity_scopes`, `pqauth_oauth_states` and
/// `pqauth_oauth_state_scopes` that a purge of `user` removes (STO-2, STO-19).
pub(crate) async fn count_purge(
    store: &PgStore,
    user: UserId,
) -> Result<(i64, i64, i64, i64), StoreError> {
    let identities =
        sqlx::query_file_scalar!("sql/oauth_client/identities_count_purge.sql", uuid(user)?)
            .fetch_one(&store.pool)
            .await
            .map_err(|e| store_error(&e))?;
    let scopes = sqlx::query_file_scalar!(
        "sql/oauth_client/identity_scopes_count_purge.sql",
        uuid(user)?
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))?;
    let states = sqlx::query_file_scalar!("sql/oauth_client/states_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))?;
    let state_scopes =
        sqlx::query_file_scalar!("sql/oauth_client/state_scopes_count_purge.sql", uuid(user)?)
            .fetch_one(&store.pool)
            .await
            .map_err(|e| store_error(&e))?;
    Ok((identities, scopes, states, state_scopes))
}
