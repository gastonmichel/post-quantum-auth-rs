//! `UserStore` on Postgres (ARC-13, CRD-6, STO-19).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{ProfileChange, ProfileUpdate, TableRows, User, UserProfile, UserStore};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, Timestamp, UserId};
use sqlx::PgExecutor;

use crate::challenges::deny_user_sign_ins;
use crate::convert::{id, optional_time, optional_timestamp, time, uuid};
use crate::devices::delete_user_devices;
use crate::error::store_error;
use crate::sessions::{delete_user_sessions, lock_user_sessions};
use crate::store::PgStore;

impl UserStore for PgStore {
    fn find_user_profile(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
        Box::pin(read_profile(&self.pool, user))
    }

    fn change_user_profile<'a>(
        &'a self,
        user: UserId,
        update: ProfileUpdate<'a>,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<ProfileChange>, StoreError>> {
        Box::pin(async move {
            // One batch (API-9, PLT-2, STO-3): lock the user row, compare the given values with
            // the row, then write the fields that changed. The lock comes before the read. Thus
            // the read gives the write of a concurrent change.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let Some(current) = read_profile(&mut *transaction, user).await? else {
                return Ok(None);
            };
            let update = update.changes_of(&current);
            let fields = update.fields();
            if fields.is_empty() {
                let profile = current;
                return Ok(Some(ProfileChange { profile, fields }));
            }
            let row = sqlx::query_file!(
                "sql/kernel/user_profile_update.sql",
                update.name.is_some(),
                update.name.flatten(),
                update.image_url.is_some(),
                update.image_url.flatten(),
                time(at)?,
                uuid(user)?,
            )
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            row.map(|row| {
                let profile = UserProfile {
                    user: User {
                        id: id(row.id)?,
                        email: row.email.map(Email::new),
                        email_verified_at: optional_timestamp(row.email_verified_at)?,
                        name: row.name,
                    },
                    image_url: row.image_url,
                };
                Ok(ProfileChange { profile, fields })
            })
            .transpose()
        })
    }

    fn find_user(&self, user: UserId) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/kernel/user_find.sql", uuid(user)?)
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

    fn create_user<'a>(
        &'a self,
        user: &'a User,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(insert_user(&self.pool, user, created_at))
    }

    fn delete_user(&self, user: UserId, at: Timestamp) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch: the mark on the principal, then the deletes (STO-3, STO-19). Each
            // delete is a new statement. Thus it sees a session or a device that a write
            // committed while the update waited for the lock of the principal row. The first
            // statement also locks the user row, before a session or a challenge.
            let user_id = user;
            let user = uuid(user)?;
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let marked = sqlx::query_file!("sql/kernel/user_delete.sql", user, time(at)?)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            if marked.is_none() {
                return Ok(false);
            }
            // SES-11, PWL-1: a restore does not open a sign-in again. The mark comes before the
            // deletes, because a skip locks the challenge and then the device (TFA-5).
            deny_user_sign_ins(&mut *transaction, user_id, at).await?;
            sqlx::query_file!("sql/kernel/user_delete_sessions.sql", user)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            sqlx::query_file!("sql/kernel/user_delete_devices.sql", user)
                .execute(&mut *transaction)
                .await
                .map_err(|e| store_error(&e))?;
            // OAC-6: the delete erases the tokens of each provider.
            #[cfg(feature = "oauth-client")]
            crate::oauth_client::erase_tokens(&mut transaction, user_id).await?;
            // ORG-4: an active organization keeps an active owner.
            #[cfg(feature = "organizations")]
            crate::organizations::remove_owner(&mut transaction, user_id).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn restore_user(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // ORG-4: the user counts as an owner again, in the same batch (STO-3).
            #[cfg(feature = "organizations")]
            {
                let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
                let restored = clear_mark(&mut *transaction, user).await?;
                if restored {
                    crate::organizations::add_owner(&mut transaction, user).await?;
                    transaction.commit().await.map_err(|e| store_error(&e))?;
                }
                Ok(restored)
            }
            #[cfg(not(feature = "organizations"))]
            clear_mark(&self.pool, user).await
        })
    }
    // Each feature adds its own tables to one list (STO-2).
    #[allow(clippy::too_many_lines)]
    fn count_purge(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/kernel/user_count_purge.sql", uuid(user)?)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            // A feature counts its own tables when the kernel statement finds the
            // deleted user (STO-2).
            #[cfg(feature = "credentials")]
            let passwords = match row {
                Some(_) => crate::credentials::count_purge_passwords(self, user).await?,
                None => 0,
            };
            #[cfg(feature = "passwordless")]
            let email_sign_ins = match row {
                Some(_) => crate::passwordless::count_purge_email_sign_ins(self, user).await?,
                None => 0,
            };
            #[cfg(feature = "passwordless")]
            let handoffs = match row {
                Some(_) => crate::passwordless::count_purge_handoffs(self, user).await?,
                None => 0,
            };
            #[cfg(feature = "passwordless")]
            let step_ups = match row {
                Some(_) => crate::passwordless::count_purge_step_ups(self, user).await?,
                None => 0,
            };
            #[cfg(feature = "passwordless")]
            let codes = match row {
                Some(_) => crate::passwordless::count_purge_codes(self, user).await?,
                None => 0,
            };
            #[cfg(feature = "credentials")]
            let email_changes = match row {
                Some(_) => crate::credentials::count_purge_email_changes(self, user).await?,
                None => 0,
            };
            #[cfg(feature = "two-factor")]
            let (totp, recovery_codes, passkey_factors) = match row {
                Some(_) => (
                    crate::two_factor::count_purge_totp(self, user).await?,
                    crate::two_factor::count_purge_recovery_codes(self, user).await?,
                    crate::two_factor::count_purge_passkey_factors(self, user).await?,
                ),
                None => (0, 0, 0),
            };
            #[cfg(feature = "oauth-client")]
            let (identities, identity_scopes, oauth_states, oauth_state_scopes) = match row {
                Some(_) => crate::oauth_client::count_purge(self, user).await?,
                None => (0, 0, 0, 0),
            };
            #[cfg(feature = "api-keys")]
            let (api_keys, api_key_scopes) = match row {
                Some(_) => crate::api_keys::count_purge(self, user).await?,
                None => (0, 0),
            };
            #[cfg(feature = "organizations")]
            let (memberships, membership_roles, session_organizations) = match row {
                Some(_) => crate::organizations::count_purge(self, user).await?,
                None => (0, 0, 0),
            };
            #[cfg(feature = "admin")]
            let (global_roles, bans) = match row {
                Some(_) => crate::admin::count_purge(self, user).await?,
                None => (0, 0),
            };
            #[cfg(feature = "oauth-provider")]
            let (auth_codes, auth_code_scopes, consents, consent_scopes) = match row {
                Some(_) => crate::oauth_authorization::count_purge(self, user).await?,
                None => (0, 0, 0, 0),
            };
            #[cfg(feature = "oauth-provider")]
            let [
                grants,
                grant_scopes,
                refresh_tokens,
                access_tokens,
                access_scopes,
            ] = match row {
                Some(_) => crate::oauth_token::count_purge(self, user).await?,
                None => [0; 5],
            };
            #[cfg(feature = "passkeys")]
            let (passkeys, passkey_transports) = match row {
                Some(_) => crate::passkeys::count_purge(self, user).await?,
                None => (0, 0),
            };
            row.map(|row| {
                let rows = [
                    ("pqauth_principals", 1),
                    ("pqauth_users", row.users),
                    ("pqauth_sessions", row.sessions),
                    ("pqauth_session_methods", row.session_methods),
                    ("pqauth_challenges", row.challenges),
                    ("pqauth_pending_sign_ins", row.pending_sign_ins),
                    ("pqauth_devices", row.devices),
                    #[cfg(feature = "credentials")]
                    ("pqauth_passwords", passwords),
                    #[cfg(feature = "passwordless")]
                    ("pqauth_pending_email_sign_ins", email_sign_ins),
                    #[cfg(feature = "passwordless")]
                    ("pqauth_handoffs", handoffs),
                    #[cfg(feature = "passwordless")]
                    ("pqauth_pending_step_ups", step_ups),
                    #[cfg(feature = "passwordless")]
                    ("pqauth_second_factor_codes", codes),
                    #[cfg(feature = "credentials")]
                    ("pqauth_pending_email_changes", email_changes),
                    #[cfg(feature = "two-factor")]
                    ("pqauth_totp", totp),
                    #[cfg(feature = "two-factor")]
                    ("pqauth_recovery_codes", recovery_codes),
                    #[cfg(feature = "two-factor")]
                    ("pqauth_passkey_factors", passkey_factors),
                    #[cfg(feature = "oauth-client")]
                    ("pqauth_identities", identities),
                    #[cfg(feature = "oauth-client")]
                    ("pqauth_identity_scopes", identity_scopes),
                    #[cfg(feature = "oauth-client")]
                    ("pqauth_oauth_states", oauth_states),
                    #[cfg(feature = "oauth-client")]
                    ("pqauth_oauth_state_scopes", oauth_state_scopes),
                    #[cfg(feature = "api-keys")]
                    ("pqauth_api_keys", api_keys),
                    #[cfg(feature = "api-keys")]
                    ("pqauth_api_key_scopes", api_key_scopes),
                    #[cfg(feature = "organizations")]
                    ("pqauth_memberships", memberships),
                    #[cfg(feature = "organizations")]
                    ("pqauth_membership_roles", membership_roles),
                    #[cfg(feature = "organizations")]
                    ("pqauth_session_organizations", session_organizations),
                    // The purge keeps the invitations of the user, with no inviter (ORG-3).
                    #[cfg(feature = "organizations")]
                    ("pqauth_invitations", 0),
                    #[cfg(feature = "organizations")]
                    ("pqauth_invitation_roles", 0),
                    #[cfg(feature = "admin")]
                    ("pqauth_global_roles", global_roles),
                    #[cfg(feature = "admin")]
                    ("pqauth_bans", bans),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_authorization_codes", auth_codes),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_authorization_code_scopes", auth_code_scopes),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_consents", consents),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_consent_scopes", consent_scopes),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_grants", grants),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_grant_scopes", grant_scopes),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_refresh_tokens", refresh_tokens),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_access_tokens", access_tokens),
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_access_token_scopes", access_scopes),
                    // The purge keeps the logout requests, with no session (OAP-14).
                    #[cfg(feature = "oauth-provider")]
                    ("pqauth_oauth_logout_requests", 0),
                    #[cfg(feature = "passkeys")]
                    ("pqauth_passkeys", passkeys),
                    #[cfg(feature = "passkeys")]
                    ("pqauth_passkey_transports", passkey_transports),
                ];
                rows.into_iter()
                    .map(|(table, rows)| {
                        let rows = u64::try_from(rows).map_err(|_| StoreError::InvalidRow)?;
                        Ok(TableRows { table, rows })
                    })
                    .collect()
            })
            .transpose()
        })
    }
    fn purge_user(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!("sql/kernel/user_purge.sql", uuid(user)?)
                .execute(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn set_user_email<'a>(
        &'a self,
        user: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<Option<pqauth_core::user::EmailReplaced>, StoreError>> {
        Box::pin(async move {
            // One batch (CRD-5, CRD-6, STO-3): write the address, end the links of an email
            // change and the reset links, then delete the sessions and the devices. An error or a write that does not
            // apply drops the transaction. Then no row changes.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let written = replace_user_email(&mut transaction, user, email, at).await?;
            if written.is_some() {
                transaction.commit().await.map_err(|e| store_error(&e))?;
            }
            Ok(written)
        })
    }
}

/// Does the statements of `set_user_email` in the transaction of the caller (CRD-5, CRD-6). A
/// batch of a feature that also writes the address calls it (STO-2).
///
/// For `None`, the caller must not commit the transaction.
pub(crate) async fn replace_user_email(
    transaction: &mut sqlx::PgConnection,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<Option<pqauth_core::user::EmailReplaced>, StoreError> {
    // CRD-6: the address that the write replaces. On Postgres the read locks the user
    // row. Thus a second batch at the same time waits, and then reads this write.
    let current = sqlx::query_file_scalar!("sql/kernel/user_email_current.sql", uuid(user)?)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|e| store_error(&e))?;
    let Some(replaced) = current else {
        return Ok(None);
    };
    if !write_user_email(&mut *transaction, user, email, at).await? {
        return Ok(None);
    }
    sqlx::query_file!(
        "sql/kernel/user_email_links_expire.sql",
        time(at)?,
        uuid(user)?
    )
    .execute(&mut *transaction)
    .await
    .map_err(|e| store_error(&e))?;
    // SES-11: a pending sign-in or device confirmation stops in the same batch.
    deny_user_sign_ins(&mut *transaction, user, at).await?;
    let revoked = delete_user_sessions(&mut *transaction, user, None).await?;
    delete_user_devices(&mut *transaction, user).await?;
    Ok(Some((replaced.map(Email::new), revoked)))
}

/// Reads the user `user` with its image, in the executor of the caller (API-9).
async fn read_profile<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
) -> Result<Option<UserProfile>, StoreError> {
    let row = sqlx::query_file!("sql/kernel/user_profile_find.sql", uuid(user)?)
        .fetch_optional(executor)
        .await
        .map_err(|e| store_error(&e))?;
    row.map(|row| {
        Ok(UserProfile {
            user: User {
                id: id(row.id)?,
                email: row.email.map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name,
            },
            image_url: row.image_url,
        })
    })
    .transpose()
}

/// Clears the soft delete of `user`. Gives `false` if no deleted user `user` exists (STO-19).
async fn clear_mark<'e>(executor: impl PgExecutor<'e>, user: UserId) -> Result<bool, StoreError> {
    let result = sqlx::query_file!("sql/kernel/user_restore.sql", uuid(user)?)
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}

/// Writes the principal and the user row of `user` (ARC-13, STO-20).
///
/// This is the one helper that writes the user rows. A batch of a feature that also
/// writes a user calls it in its transaction (STO-2).
pub(crate) async fn insert_user<'e>(
    executor: impl PgExecutor<'e>,
    user: &User,
    created_at: Timestamp,
) -> Result<(), StoreError> {
    sqlx::query_file!(
        "sql/kernel/user_create.sql",
        uuid(user.id)?,
        user.email.as_ref().map(Email::as_str),
        user.email.as_ref().map(normalized_email),
        optional_time(user.email_verified_at)?,
        user.name.as_deref(),
        time(created_at)?,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Writes `email` as the address of `user`, verified at `at`, in the executor of the caller
/// (CRD-6). Gives `false` if no user `user` that is not deleted exists.
pub(crate) async fn write_user_email<'e>(
    executor: impl PgExecutor<'e>,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!(
        "sql/kernel/user_email_set.sql",
        email.as_str(),
        normalized_email(email),
        time(at)?,
        uuid(user)?,
    )
    .execute(executor)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}
