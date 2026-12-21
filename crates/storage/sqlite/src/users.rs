//! The lists of `UserStore` for SQLite and D1 (ARC-13, STO-3, STO-18, STO-19, STO-20).
//!
//! The macro [`user_store!`](crate::user_store) makes the implementation of the trait for a store
//! that runs lists.

use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::{
    EmailReplaced, ProfileChange, ProfileChanged, ProfileUpdate, User, UserProfile,
};
use pqauth_store_sql::rules::normalized_email;
use pqauth_types::{Email, Timestamp, UserId};

use crate::challenges::deny_user_sign_ins;
use crate::convert::{id, optional_micros, optional_timestamp, text};
use crate::devices::delete_user_devices;
use crate::list::{List, ListStore, Query, Results, Rows, Statement, changes_one, row, statement};
pub use crate::purge_plan::count_purge;
use crate::sessions::{DeletedRow, delete_user_sessions, deleted_ids};

row! { UserRow {
    id: String,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
} }
row! { ProfileRow {
    id: String,
    email: Option<String>,
    email_verified_at: Option<i64>,
    name: Option<String>,
    image_url: Option<String>,
} }
row! { pub(crate) EmailRow { email: Option<String> } }
row! { FieldsRow { name: i64, image_url: i64 } }

impl ProfileRow {
    fn profile(self) -> Result<UserProfile, StoreError> {
        Ok(UserProfile {
            user: User {
                id: id(&self.id)?,
                email: self.email.map(Email::new),
                email_verified_at: optional_timestamp(self.email_verified_at)?,
                name: self.name,
            },
            image_url: self.image_url,
        })
    }
}

pub async fn find_user(store: &impl ListStore, user: UserId) -> Result<Option<User>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!("sql/kernel/user_find.sql" => UserRow, text(user)));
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

pub async fn find_user_profile(
    store: &impl ListStore,
    user: UserId,
) -> Result<Option<UserProfile>, StoreError> {
    let mut list = List::default();
    let rows = list.read(read_profile(user));
    list.run(store, |mut results| {
        results.first(&rows)?.map(ProfileRow::profile).transpose()
    })
    .await
}

pub async fn change_user_profile(
    store: &impl ListStore,
    user: UserId,
    update: ProfileUpdate<'_>,
    at: Timestamp,
) -> Result<Option<ProfileChange>, StoreError> {
    let changed = change_user_profile_committed(store, user, update, at);
    let Some((profile, fields)) = changed.await?.into_result()? else {
        return Ok(None);
    };
    let profile = profile.ok_or(StoreError::InvalidRow)?;
    Ok(Some(ProfileChange { profile, fields }))
}

pub async fn change_user_profile_committed(
    store: &impl ListStore,
    user: UserId,
    update: ProfileUpdate<'_>,
    at: Timestamp,
) -> Result<Committed<Option<ProfileChanged>>, StoreError> {
    // Read the row, then write the given values if one of them is different (API-9, PLT-2). The
    // condition is in the SQL. No other write is between the statements. Thus the reads give the
    // row that the update compared, and the first read gives the names of the changed fields.
    let (name, image) = (update.name.flatten(), update.image_url.flatten());
    let has_name = i64::from(update.name.is_some());
    let has_image = i64::from(update.image_url.is_some());
    let mut list = List::default();
    // STO-3: the changed fields are integers. Thus they are readable also when a stored text is
    // not readable, and the caller can record the change.
    let fields = list.read(statement!(
        "sql/kernel/user_profile_changes.sql" => FieldsRow,
        has_name,
        name,
        has_image,
        image,
        text(user),
    ));
    let current = list.read(read_profile(user));
    let changed = list.read(statement!(
        "sql/kernel/user_profile_update.sql" => ProfileRow,
        has_name,
        name,
        has_image,
        image,
        at.unix_micros(),
        text(user),
        has_name,
        name,
        has_image,
        image,
    ));
    list.run_committed(store, |results| {
        let found = results.readable(&fields).pop()?;
        let fields = [("name", found.name), ("image_url", found.image_url)];
        let fields = fields.into_iter().filter(|(_, changed)| *changed != 0);
        let fields = fields.map(|(field, _)| field).collect();
        let current = results.readable(&current).pop();
        let changed = results.readable(&changed).pop();
        let profile = changed.or(current).map(ProfileRow::profile);
        let profile = profile.and_then(|profile| results.keep(profile));
        Some((profile, fields))
    })
    .await
}

pub async fn create_user(
    store: &impl ListStore,
    user: &User,
    created_at: Timestamp,
) -> Result<(), StoreError> {
    let mut list = List::default();
    insert_user(&mut list, user, created_at);
    list.run(store, |_| Ok(())).await
}

pub async fn delete_user(
    store: &impl ListStore,
    user: UserId,
    at: Timestamp,
) -> Result<bool, StoreError> {
    // The mark on the principal, then the deletes (STO-19). The guard is false for an unknown
    // user and for a deleted user.
    let mut list = List::default();
    list.write_one(
        statement!("sql/kernel/user_delete.sql", at.unix_micros(), text(user)),
        Ok(false),
    );
    list.write(statement!(
        "sql/kernel/user_delete_sessions.sql",
        text(user)
    ));
    list.write(statement!("sql/kernel/user_delete_devices.sql", text(user)));
    // SES-11, PWL-1: a restore does not open a sign-in again.
    list.write(deny_user_sign_ins(user, at));
    // OAC-6: the delete erases the tokens of each provider.
    #[cfg(feature = "oauth-client")]
    list.write(statement!(
        "sql/oauth_client/identities_erase_tokens.sql",
        text(user)
    ));
    // ORG-4: an active organization keeps an active owner.
    #[cfg(feature = "organizations")]
    {
        list.must_exist(
            statement!("sql/organizations/user_is_not_last_owner.sql" => exists, text(user)),
            Err(StoreError::LastOwner),
        );
        list.write(statement!(
            "sql/organizations/user_owned_decrease.sql",
            text(user)
        ));
    }
    list.run(store, |_| Ok(true)).await
}

pub async fn restore_user(store: &impl ListStore, user: UserId) -> Result<bool, StoreError> {
    // Clear the mark. The guard is false if no deleted user `user` exists (STO-19).
    let mut list = List::default();
    list.write_one(
        statement!("sql/kernel/user_restore.sql", text(user)),
        Ok(false),
    );
    // ORG-4: the user counts as an owner again.
    #[cfg(feature = "organizations")]
    list.write(statement!(
        "sql/organizations/user_owned_increase.sql",
        text(user)
    ));
    list.run(store, |_| Ok(true)).await
}

pub async fn purge_user(store: &impl ListStore, user: UserId) -> Result<bool, StoreError> {
    let purge = statement!("sql/kernel/user_purge.sql", text(user));
    changes_one(store, purge).await
}

pub async fn set_user_email(
    store: &impl ListStore,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<Option<EmailReplaced>, StoreError> {
    let written = set_user_email_committed(store, user, email, at);
    written.await?.into_result()
}

pub async fn set_user_email_committed(
    store: &impl ListStore,
    user: UserId,
    email: &Email,
    at: Timestamp,
) -> Result<Committed<Option<EmailReplaced>>, StoreError> {
    let mut list = List::default();
    let rows = replace_user_email(&mut list, user, email, at, Ok(None));
    list.run_committed(store, |results| Some(rows.replaced(results)))
        .await
}

/// The rows of [`replace_user_email`].
pub(crate) struct EmailRows {
    current: Rows<EmailRow>,
    sessions: Rows<DeletedRow>,
}

impl EmailRows {
    /// Reads the address that the write replaced, and the identifiers of the deleted sessions. The
    /// results keep the error of a row that pqauth cannot read (STO-3).
    pub(crate) fn replaced(&self, results: &mut Results) -> EmailReplaced {
        let current = results.readable(&self.current).pop();
        let current = results.keep(current.ok_or(StoreError::InvalidRow));
        let current = current.and_then(|row| row.email).map(Email::new);
        (current, deleted_ids(results, &self.sessions))
    }
}

/// Reads the address, writes the new one, ends the links of an email change and the reset links,
/// then deletes the sessions and the devices (CRD-5, CRD-6). If no user `user` that is not
/// deleted exists, the function gives `otherwise`.
pub(crate) fn replace_user_email<T>(
    list: &mut List<T>,
    user: UserId,
    email: &Email,
    at: Timestamp,
    otherwise: Result<T, StoreError>,
) -> EmailRows {
    // CRD-6: the address that the write replaces.
    let current =
        list.read(statement!("sql/kernel/user_email_current.sql" => EmailRow, text(user)));
    list.write_one(write_user_email(user, email, at), otherwise);
    let now = at.unix_micros();
    list.write(statement!(
        "sql/kernel/user_email_links_expire.sql",
        now,
        text(user),
        now
    ));
    // SES-11: a pending sign-in or device confirmation stops in the same batch.
    list.write(deny_user_sign_ins(user, at));
    let sessions = list.read(delete_user_sessions(user, None));
    list.write(delete_user_devices(user));
    EmailRows { current, sessions }
}

/// Reads the user `user` with its image (API-9).
fn read_profile(user: UserId) -> Query<ProfileRow> {
    statement!("sql/kernel/user_profile_find.sql" => ProfileRow, text(user))
}

/// Writes the principal row and then the user row of `user` (ARC-13, STO-20).
pub(crate) fn insert_user<T>(list: &mut List<T>, user: &User, created_at: Timestamp) {
    let created_at = created_at.unix_micros();
    list.write(statement!(
        "sql/kernel/principal_create.sql",
        text(user.id),
        created_at
    ));
    list.write(statement!(
        "sql/kernel/user_create.sql",
        text(user.id),
        user.email.as_ref().map(Email::as_str),
        user.email.as_ref().map(normalized_email),
        optional_micros(user.email_verified_at),
        user.name.as_deref(),
        created_at,
        created_at,
    ));
}

/// Writes `email` as the address of `user`, verified at `at` (CRD-6). The statement changes one
/// row if a user `user` that is not deleted exists.
pub(crate) fn write_user_email(user: UserId, email: &Email, at: Timestamp) -> Statement {
    let at = at.unix_micros();
    statement!(
        "sql/kernel/user_email_set.sql",
        email.as_str(),
        normalized_email(email),
        at,
        at,
        text(user),
    )
}

/// Implements `UserStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! user_store {
    ($store:ty) => {
        const _: () = {
            use $crate::users as lists;
            use $crate::users::reexport::{
                BoxFuture, Committed, Email, EmailReplaced, ProfileChange, ProfileChanged,
                ProfileUpdate, StoreError, TableRows, Timestamp, User, UserId, UserProfile,
                UserStore,
            };

            impl UserStore for $store {
                fn find_user(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<User>, StoreError>> {
                    Box::pin(lists::find_user(self, user))
                }

                fn find_user_profile(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<UserProfile>, StoreError>> {
                    Box::pin(lists::find_user_profile(self, user))
                }

                fn change_user_profile<'a>(
                    &'a self,
                    user: UserId,
                    update: ProfileUpdate<'a>,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Option<ProfileChange>, StoreError>> {
                    Box::pin(lists::change_user_profile(self, user, update, at))
                }

                fn change_user_profile_committed<'a>(
                    &'a self,
                    user: UserId,
                    update: ProfileUpdate<'a>,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Committed<Option<ProfileChanged>>, StoreError>> {
                    Box::pin(lists::change_user_profile_committed(self, user, update, at))
                }

                fn create_user<'a>(
                    &'a self,
                    user: &'a User,
                    created_at: Timestamp,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_user(self, user, created_at))
                }

                fn delete_user(
                    &self,
                    user: UserId,
                    at: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_user(self, user, at))
                }

                fn restore_user(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::restore_user(self, user))
                }

                fn count_purge(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<Vec<TableRows>>, StoreError>> {
                    Box::pin(lists::count_purge(self, user))
                }

                fn purge_user(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::purge_user(self, user))
                }

                fn set_user_email<'a>(
                    &'a self,
                    user: UserId,
                    email: &'a Email,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Option<EmailReplaced>, StoreError>> {
                    Box::pin(lists::set_user_email(self, user, email, at))
                }

                fn set_user_email_committed<'a>(
                    &'a self,
                    user: UserId,
                    email: &'a Email,
                    at: Timestamp,
                ) -> BoxFuture<'a, Result<Committed<Option<EmailReplaced>>, StoreError>> {
                    Box::pin(lists::set_user_email_committed(self, user, email, at))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `user_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{Committed, StoreError};
    pub use pqauth_core::user::{
        EmailReplaced, ProfileChange, ProfileChanged, ProfileUpdate, TableRows, User, UserProfile,
        UserStore,
    };
    pub use pqauth_types::{Email, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
user_store!(crate::SqliteStore);
