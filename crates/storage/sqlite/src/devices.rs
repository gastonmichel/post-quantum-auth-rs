//! The lists of `DeviceStore` for SQLite and D1 (SES-10, SES-11, STO-3, STO-18).
//!
//! The macro [`device_store!`](crate::device_store) makes the implementation of the trait for a
//! store that runs lists.

use core::net::IpAddr;

use pqauth_core::device::KnownDevice;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ChallengeId, DeviceId, Timestamp, UserId};

use crate::convert::{
    digest, id, ip, ip_text, optional_micros, optional_timestamp, text, timestamp,
};
use crate::list::{List, ListStore, Statement, changes_one, row, statement, write};

row! { DeviceRow {
    id: String,
    user_id: String,
    token_digest: Vec<u8>,
    label: Option<String>,
    ip: Option<String>,
    created_at: i64,
    last_used_at: i64,
    expires_at: i64,
    skip_second_factor_until: Option<i64>,
} }

impl DeviceRow {
    fn device(self) -> Result<KnownDevice, StoreError> {
        Ok(KnownDevice {
            id: id(&self.id)?,
            user_id: id(&self.user_id)?,
            token_digest: digest(&self.token_digest)?,
            label: self.label,
            ip: ip(self.ip)?,
            created_at: timestamp(self.created_at)?,
            last_used_at: timestamp(self.last_used_at)?,
            expires_at: timestamp(self.expires_at)?,
            skip_second_factor_until: optional_timestamp(self.skip_second_factor_until)?,
        })
    }
}

pub async fn find_device(
    store: &impl ListStore,
    user: UserId,
    token: &TokenDigest,
    now: Timestamp,
) -> Result<Option<KnownDevice>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/kernel/device_find.sql" => DeviceRow,
        text(user),
        token.as_bytes().as_slice(),
        now.unix_micros(),
    ));
    list.run(store, |mut results| {
        results.first(&rows)?.map(DeviceRow::device).transpose()
    })
    .await
}

pub async fn create_device(store: &impl ListStore, device: &KnownDevice) -> Result<(), StoreError> {
    // The statement writes no row for a deleted user (STO-19).
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/kernel/device_create.sql",
            text(device.id),
            text(device.user_id),
            device.token_digest.as_bytes().as_slice(),
            device.label.as_deref(),
            ip_text(device.ip),
            device.created_at.unix_micros(),
            device.last_used_at.unix_micros(),
            device.expires_at.unix_micros(),
            optional_micros(device.skip_second_factor_until),
            text(device.user_id),
        ),
        Err(StoreError::Deleted),
    );
    list.run(store, |_| Ok(())).await
}

pub async fn touch_device(
    store: &impl ListStore,
    device: DeviceId,
    used_at: Timestamp,
    expires_at: Timestamp,
    address: Option<IpAddr>,
) -> Result<(), StoreError> {
    let touch = statement!(
        "sql/kernel/device_touch.sql",
        used_at.unix_micros(),
        expires_at.unix_micros(),
        ip_text(address),
        text(device),
    );
    write(store, touch).await
}

pub async fn list_devices(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<Vec<KnownDevice>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/kernel/devices_list.sql" => DeviceRow,
        text(user),
        now.unix_micros()
    ));
    list.run(store, |mut results| {
        let rows = results.all(&rows)?;
        rows.into_iter().map(DeviceRow::device).collect()
    })
    .await
}

pub async fn delete_device(
    store: &impl ListStore,
    user: UserId,
    device: DeviceId,
) -> Result<bool, StoreError> {
    let delete = statement!("sql/kernel/device_delete.sql", text(user), text(device));
    changes_one(store, delete).await
}

pub async fn delete_devices(store: &impl ListStore, user: UserId) -> Result<(), StoreError> {
    write(store, delete_user_devices(user)).await
}

pub async fn set_device_skip(
    store: &impl ListStore,
    user: UserId,
    device: DeviceId,
    sign_in: ChallengeId,
    until: Timestamp,
) -> Result<bool, StoreError> {
    let set = statement!(
        "sql/kernel/device_skip_set.sql",
        until.unix_micros(),
        text(user),
        text(device),
        text(sign_in),
    );
    changes_one(store, set).await
}

pub async fn clear_device_skip(
    store: &impl ListStore,
    user: UserId,
    device: DeviceId,
) -> Result<bool, StoreError> {
    let clear = statement!("sql/kernel/device_skip_clear.sql", text(user), text(device));
    changes_one(store, clear).await
}

/// Deletes each known device of `user` (SES-11).
pub(crate) fn delete_user_devices(user: UserId) -> Statement {
    statement!("sql/kernel/devices_delete.sql", text(user))
}

/// Implements `DeviceStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! device_store {
    ($store:ty) => {
        const _: () = {
            use $crate::devices as lists;
            use $crate::devices::reexport::{
                BoxFuture, ChallengeId, DeviceId, DeviceStore, IpAddr, KnownDevice, StoreError,
                Timestamp, TokenDigest, UserId,
            };

            impl DeviceStore for $store {
                fn find_device<'a>(
                    &'a self,
                    user: UserId,
                    token: &'a TokenDigest,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
                    Box::pin(lists::find_device(self, user, token, now))
                }

                fn create_device<'a>(
                    &'a self,
                    device: &'a KnownDevice,
                ) -> BoxFuture<'a, Result<(), StoreError>> {
                    Box::pin(lists::create_device(self, device))
                }

                fn touch_device(
                    &self,
                    device: DeviceId,
                    used_at: Timestamp,
                    expires_at: Timestamp,
                    address: Option<IpAddr>,
                ) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::touch_device(
                        self, device, used_at, expires_at, address,
                    ))
                }

                fn list_devices(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
                    Box::pin(lists::list_devices(self, user, now))
                }

                fn delete_device(
                    &self,
                    user: UserId,
                    device: DeviceId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_device(self, user, device))
                }

                fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
                    Box::pin(lists::delete_devices(self, user))
                }

                fn set_device_skip(
                    &self,
                    user: UserId,
                    device: DeviceId,
                    sign_in: ChallengeId,
                    until: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::set_device_skip(self, user, device, sign_in, until))
                }

                fn clear_device_skip(
                    &self,
                    user: UserId,
                    device: DeviceId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::clear_device_skip(self, user, device))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `device_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use core::net::IpAddr;

    pub use pqauth_core::device::{DeviceStore, KnownDevice};
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{StoreError, TokenDigest};
    pub use pqauth_types::{ChallengeId, DeviceId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
device_store!(crate::SqliteStore);
