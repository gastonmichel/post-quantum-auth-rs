//! The lists of `OAuthClientStore` for SQLite and D1 (OAC-1, OAC-5, OAC-6, STO-3, STO-12,
//! STO-18).
//!
//! The macro [`oauth_client_store!`](crate::oauth_client_store) makes the implementation of the
//! trait for a store that runs lists.

use pqauth_core::challenge::Challenge;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::seal::Sealed;
#[doc(hidden)]
pub use pqauth_oauth_client::store as types;
use pqauth_oauth_client::store::{
    Identity, IdentityWithScopes, LinkGuard, LinkStart, OAuthFlow, SealedTokens,
};
use pqauth_store_sql::rules::{normalized_email, purpose_from_text};
use pqauth_types::{Email, IdentityId, Timestamp, UserId};

use crate::challenges::insert_challenge;
use crate::convert::{
    count, deny_mark, digest, flag, id, optional_micros, optional_timestamp, text, timestamp,
};
use crate::list::{List, ListStore, changes_one, row, statement, write};
use crate::users::insert_user;

row! { FlowRow {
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
    provider: String,
    verifier_sealed: Vec<u8>,
    binding_digest: Vec<u8>,
    redirect_to: String,
    error_redirect_to: String,
    link_user_id: Option<String>,
    link_session_id: Option<String>,
    scope: Option<String>,
} }
row! { ChallengeRow {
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
} }
row! { IdentityRow {
    id: String,
    user_id: String,
    provider: String,
    subject: String,
    email: Option<String>,
    email_verified: i64,
    access_token_sealed: Option<Vec<u8>>,
    refresh_token_sealed: Option<Vec<u8>>,
    access_expires_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
} }
row! { ListedRow {
    id: String,
    user_id: String,
    provider: String,
    subject: String,
    email: Option<String>,
    email_verified: i64,
    access_token_sealed: Option<Vec<u8>>,
    refresh_token_sealed: Option<Vec<u8>>,
    access_expires_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
    scope: Option<String>,
} }
row! { UserRow {
    id: String,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
} }
row! { IdRow { id: String } }
row! { CountRow { rows: i64 } }

/// Makes the identity from a row of `identity_find.sql` or of `identities_list.sql`. The two
/// files give the same columns.
macro_rules! identity_from_row {
    ($row:expr) => {{
        let row = $row;
        Identity {
            id: id(&row.id)?,
            user_id: id(&row.user_id)?,
            provider: row.provider,
            subject: row.subject,
            email: row.email.map(Email::new),
            email_verified: flag(row.email_verified)?,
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
    access_expires_at: Option<i64>,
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
            access_expires_at: optional_micros(tokens.and_then(|tokens| tokens.access_expires_at)),
        })
    }
}

fn key_version(sealed: &Sealed) -> Result<i64, StoreError> {
    sealed
        .key_version()
        .map(i64::from)
        .ok_or(StoreError::InvalidRow)
}

pub async fn create_flow(
    store: &impl ListStore,
    challenge: &Challenge,
    flow: &OAuthFlow,
) -> Result<(), StoreError> {
    // The challenge row, its flow row, then its scopes (STO-3, STO-12).
    // SES-5: the flow of a step-up has a session and no user.
    let session = flow.link.map(|link| link.session_id).or(flow.step_up);
    let version = key_version(&flow.verifier)?;
    let mut list = List::default();
    list.write(insert_challenge(challenge));
    list.write(statement!(
        "sql/oauth_client/state_create.sql",
        text(challenge.id),
        flow.provider.as_str(),
        flow.verifier.as_bytes(),
        version,
        flow.binding_digest.as_bytes().as_slice(),
        flow.redirect_to.as_str(),
        flow.error_redirect_to.as_str(),
        flow.link.map(|link| text(link.user_id)),
        session.map(text),
    ));
    for scope in &flow.scopes {
        list.write(statement!(
            "sql/oauth_client/state_scope_create.sql",
            text(challenge.id),
            scope.as_str(),
        ));
    }
    list.run(store, |_| Ok(())).await
}

pub async fn find_id_token_challenge(
    store: &impl ListStore,
    secret: &TokenDigest,
) -> Result<Option<Challenge>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_client/id_token_challenge_find.sql" => ChallengeRow,
        secret.as_bytes().as_slice()
    ));
    list.run(store, |mut results| {
        let Some(row) = results.first(&rows)? else {
            return Ok(None);
        };
        Ok(Some(Challenge {
            id: id(&row.id)?,
            purpose: purpose_from_text(&row.purpose)?,
            user_id: row.user_id.as_deref().map(id).transpose()?,
            secret_digest: row.secret_digest.as_deref().map(digest).transpose()?,
            attempts: count(row.attempts)?,
            max_attempts: count(row.max_attempts)?,
            created_at: timestamp(row.created_at)?,
            expires_at: timestamp(row.expires_at)?,
            consumed_at: optional_timestamp(row.consumed_at)?,
            denied_after_sign_in: row.denied_after_sign_in.map(deny_mark),
        }))
    })
    .await
}

pub async fn find_flow(
    store: &impl ListStore,
    state: &TokenDigest,
) -> Result<Option<(Challenge, OAuthFlow)>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_client/state_find.sql" => FlowRow,
        state.as_bytes().as_slice()
    ));
    list.run(store, |mut results| {
        let mut rows = results.all(&rows)?;
        // Each row has the same flow and one scope.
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
            denied_after_sign_in: row.denied_after_sign_in.map(deny_mark),
        };
        let (link, step_up) = match (row.link_user_id, row.link_session_id) {
            (Some(user), Some(session)) => {
                let link = LinkStart {
                    user_id: id(&user)?,
                    session_id: id(&session)?,
                };
                (Some(link), None)
            }
            // SES-5: the flow of a step-up has only the session.
            (None, Some(session)) => (None, Some(id(&session)?)),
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
    .await
}

pub async fn find_identity(
    store: &impl ListStore,
    provider: &str,
    subject: &str,
) -> Result<Option<Identity>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_client/identity_find.sql" => IdentityRow,
        provider,
        subject
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| Ok(identity_from_row!(row))).transpose()
    })
    .await
}

pub async fn find_user_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<User>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_client/user_find_by_email.sql" => UserRow,
        normalized_email(email)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(User {
                id: id(&row.id)?,
                email: row.email.map(Email::new),
                email_verified_at: optional_timestamp(row.email_verified_at)?,
                name: row.name,
            })
        })
        .transpose()
    })
    .await
}

pub async fn find_deleted_user_by_email(
    store: &impl ListStore,
    email: &Email,
) -> Result<Option<UserId>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_client/user_find_deleted_by_email.sql" => IdRow,
        normalized_email(email)
    ));
    list.run(store, |mut results| {
        results.first(&rows)?.map(|row| id(&row.id)).transpose()
    })
    .await
}

pub async fn create_user_with_identity(
    store: &impl ListStore,
    user: &User,
    identity: &Identity,
    scopes: &[String],
    created_at: Timestamp,
) -> Result<(), StoreError> {
    // The principal, the user, the identity and its scopes (STO-3, STO-20). After a constraint
    // violation, no row stays.
    let tokens = TokenColumns::new(identity.tokens.as_ref())?;
    let mut list = List::default();
    insert_user(&mut list, user, created_at);
    list.write(statement!(
        "sql/oauth_client/identity_create.sql",
        text(identity.id),
        text(identity.user_id),
        identity.provider.as_str(),
        identity.subject.as_str(),
        identity.email.as_ref().map(Email::as_str),
        i64::from(identity.email_verified),
        tokens.access,
        tokens.refresh,
        tokens.key_version,
        tokens.access_expires_at,
        identity.created_at.unix_micros(),
        identity.updated_at.unix_micros(),
    ));
    write_scopes(&mut list, identity.id, scopes);
    list.run(store, |_| Ok(())).await
}

pub async fn link_identity(
    store: &impl ListStore,
    identity: &Identity,
    scopes: &[String],
    guard: LinkGuard<'_>,
) -> Result<bool, StoreError> {
    // The identity, then its scopes (STO-3). The condition of the link is in the SQL. The guard
    // of the list is false if the statement wrote no identity.
    let tokens = TokenColumns::new(identity.tokens.as_ref())?;
    let link = match guard {
        LinkGuard::Session(session) => statement!(
            "sql/oauth_client/identity_link_session.sql",
            text(identity.id),
            text(identity.user_id),
            identity.provider.as_str(),
            identity.subject.as_str(),
            identity.email.as_ref().map(Email::as_str),
            i64::from(identity.email_verified),
            tokens.access,
            tokens.refresh,
            tokens.key_version,
            tokens.access_expires_at,
            identity.created_at.unix_micros(),
            identity.updated_at.unix_micros(),
            text(session),
            text(identity.user_id),
        ),
        LinkGuard::VerifiedEmail(email) => statement!(
            "sql/oauth_client/identity_link_address.sql",
            text(identity.id),
            text(identity.user_id),
            identity.provider.as_str(),
            identity.subject.as_str(),
            identity.email.as_ref().map(Email::as_str),
            i64::from(identity.email_verified),
            tokens.access,
            tokens.refresh,
            tokens.key_version,
            tokens.access_expires_at,
            identity.created_at.unix_micros(),
            identity.updated_at.unix_micros(),
            text(identity.user_id),
            normalized_email(email),
        ),
    };
    let mut list = List::default();
    list.write_one(link, Ok(false));
    write_scopes(&mut list, identity.id, scopes);
    list.run(store, |_| Ok(true)).await
}

pub async fn update_identity(
    store: &impl ListStore,
    identity: &Identity,
    scopes: &[String],
) -> Result<bool, StoreError> {
    // The identity, then its new scopes (STO-3). The guard is false for an unknown identity and
    // for a deleted user (STO-19).
    let tokens = TokenColumns::new(identity.tokens.as_ref())?;
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/oauth_client/identity_update.sql",
            identity.email.as_ref().map(Email::as_str),
            i64::from(identity.email_verified),
            tokens.access,
            tokens.refresh,
            tokens.key_version,
            tokens.access_expires_at,
            identity.updated_at.unix_micros(),
            text(identity.id),
        ),
        Ok(false),
    );
    replace_scopes(&mut list, identity.id, scopes);
    list.run(store, |_| Ok(true)).await
}

pub async fn list_identities(
    store: &impl ListStore,
    user: UserId,
) -> Result<Vec<IdentityWithScopes>, StoreError> {
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/oauth_client/identities_list.sql" => ListedRow, text(user)));
    list.run(store, |mut results| {
        let mut identities: Vec<IdentityWithScopes> = Vec::new();
        for mut row in results.all(&rows)? {
            let scope = row.scope.take();
            let identity = identity_from_row!(row);
            // The rows of one identity are together.
            match identities.last_mut() {
                Some((found, scopes)) if found.id == identity.id => scopes.extend(scope),
                _ => identities.push((identity, scope.into_iter().collect())),
            }
        }
        Ok(identities)
    })
    .await
}

pub async fn delete_identity(
    store: &impl ListStore,
    user: UserId,
    identity: IdentityId,
    other: Option<IdentityId>,
) -> Result<bool, StoreError> {
    let delete = statement!(
        "sql/oauth_client/identity_delete.sql",
        text(identity),
        text(user),
        other.map(text),
        other.map(text),
    );
    changes_one(store, delete).await
}

pub async fn claim_refresh(
    store: &impl ListStore,
    identity: IdentityId,
    refresh: &Sealed,
    now: Timestamp,
    until: Timestamp,
) -> Result<bool, StoreError> {
    let claim = statement!(
        "sql/oauth_client/refresh_claim.sql",
        until.unix_micros(),
        text(identity),
        refresh.as_bytes(),
        now.unix_micros(),
    );
    changes_one(store, claim).await
}

pub async fn finish_refresh(
    store: &impl ListStore,
    identity: IdentityId,
    refresh: &Sealed,
    tokens: &SealedTokens,
    scopes: Option<&[String]>,
    now: Timestamp,
) -> Result<bool, StoreError> {
    // The tokens, then the new scopes (OAC-6, STO-3). The guard is false if the stored refresh
    // token is not `refresh`.
    let tokens = TokenColumns::new(Some(tokens))?;
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/oauth_client/refresh_finish.sql",
            tokens.access,
            tokens.refresh,
            tokens.key_version,
            tokens.access_expires_at,
            now.unix_micros(),
            text(identity),
            refresh.as_bytes(),
        ),
        Ok(false),
    );
    if let Some(scopes) = scopes {
        replace_scopes(&mut list, identity, scopes);
    }
    list.run(store, |_| Ok(true)).await
}

pub async fn release_refresh(
    store: &impl ListStore,
    identity: IdentityId,
    refresh: &Sealed,
    until: Timestamp,
) -> Result<(), StoreError> {
    let release = statement!(
        "sql/oauth_client/refresh_release.sql",
        text(identity),
        refresh.as_bytes(),
        until.unix_micros(),
    );
    write(store, release).await
}

pub async fn count_sealed_with_key_version(
    store: &impl ListStore,
    version: u32,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/oauth_client/sealed_count_key_version.sql" => CountRow,
        i64::from(version),
        i64::from(version)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.rows).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

/// Deletes the scopes of `identity`, then writes `scopes` (OAC-6).
fn replace_scopes<T>(list: &mut List<T>, identity: IdentityId, scopes: &[String]) {
    list.write(statement!(
        "sql/oauth_client/identity_scopes_delete.sql",
        text(identity)
    ));
    write_scopes(list, identity, scopes);
}

/// Writes the scopes of `identity` (STO-11).
fn write_scopes<T>(list: &mut List<T>, identity: IdentityId, scopes: &[String]) {
    for scope in scopes {
        list.write(statement!(
            "sql/oauth_client/identity_scope_create.sql",
            text(identity),
            scope.as_str(),
        ));
    }
}

/// Implements `OAuthClientStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! oauth_client_store {
    ($store:ty) => {
        const _: () = {
            use $crate::oauth_client as lists;
            use $crate::oauth_client::reexport::{
                BoxFuture, Challenge, Email, IdentityId, Sealed, StoreError, Timestamp,
                TokenDigest, User, UserId,
            };
            use $crate::oauth_client::types::{
                Identity, IdentityWithScopes, LinkGuard, OAuthClientStore, OAuthFlow, SealedTokens,
            };

            impl OAuthClientStore for $store {
                fn create_flow<'a>(
                    &'a self,
                    challenge: &'a Challenge,
                    flow: &'a OAuthFlow,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_flow(self, challenge, flow))
                }

                fn find_flow<'a>(
                    &'a self,
                    state: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<(Challenge, OAuthFlow)>, StoreError>> {
                    Box::pin(lists::find_flow(self, state))
                }

                fn find_id_token_challenge<'a>(
                    &'a self,
                    secret: &'a TokenDigest,
                ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
                    Box::pin(lists::find_id_token_challenge(self, secret))
                }

                fn find_identity<'a>(
                    &'a self,
                    provider: &'a str,
                    subject: &'a str,
                ) -> BoxFuture<'a, Result<Option<Identity>, StoreError>> {
                    Box::pin(lists::find_identity(self, provider, subject))
                }

                fn find_user_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
                    Box::pin(lists::find_user_by_email(self, email))
                }

                fn find_deleted_user_by_email<'a>(
                    &'a self,
                    email: &'a Email,
                ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
                    Box::pin(lists::find_deleted_user_by_email(self, email))
                }

                fn create_user_with_identity<'a>(
                    &'a self,
                    user: &'a User,
                    identity: &'a Identity,
                    scopes: &'a [String],
                    created_at: Timestamp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_user_with_identity(
                        self, user, identity, scopes, created_at,
                    ))
                }

                fn link_identity<'a>(
                    &'a self,
                    identity: &'a Identity,
                    scopes: &'a [String],
                    guard: LinkGuard<'a>,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::link_identity(self, identity, scopes, guard))
                }

                fn update_identity<'a>(
                    &'a self,
                    identity: &'a Identity,
                    scopes: &'a [String],
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::update_identity(self, identity, scopes))
                }

                fn list_identities(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Vec<IdentityWithScopes>, StoreError>> {
                    Box::pin(lists::list_identities(self, user))
                }

                fn delete_identity(
                    &self,
                    user: UserId,
                    identity: IdentityId,
                    other: Option<IdentityId>,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_identity(self, user, identity, other))
                }

                fn claim_refresh<'a>(
                    &'a self,
                    identity: IdentityId,
                    refresh: &'a Sealed,
                    now: Timestamp,
                    until: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::claim_refresh(self, identity, refresh, now, until))
                }

                fn finish_refresh<'a>(
                    &'a self,
                    identity: IdentityId,
                    refresh: &'a Sealed,
                    tokens: &'a SealedTokens,
                    scopes: Option<&'a [String]>,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::finish_refresh(
                        self, identity, refresh, tokens, scopes, now,
                    ))
                }

                fn release_refresh<'a>(
                    &'a self,
                    identity: IdentityId,
                    refresh: &'a Sealed,
                    until: Timestamp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::release_refresh(self, identity, refresh, until))
                }

                fn count_sealed_with_key_version(
                    &self,
                    version: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_sealed_with_key_version(self, version))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `oauth_client_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::challenge::Challenge;
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{StoreError, TokenDigest};
    pub use pqauth_core::user::User;
    pub use pqauth_crypto::seal::Sealed;
    pub use pqauth_types::{Email, IdentityId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
oauth_client_store!(crate::SqliteStore);
