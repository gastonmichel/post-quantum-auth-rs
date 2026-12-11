//! The known-device record and its repository trait (SES-10, SES-11).

use core::net::IpAddr;

use pqauth_types::{DeviceId, Timestamp, UserId};

use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::store::{StoreError, TokenDigest};

/// The name of the known-device cookie (SES-10, API-4).
pub const DEVICE_COOKIE: &str = "__Host-pqauth.device";

/// A known browser of a user (the table `pqauth_devices`).
#[derive(Debug, Clone)]
pub struct KnownDevice {
    /// The identifier.
    pub id: DeviceId,
    /// The user.
    pub user_id: UserId,
    /// The digest of the `pqd_` token (CRY-5).
    pub token_digest: TokenDigest,
    /// A label from the `User-Agent` text.
    pub label: Option<String>,
    /// The client address at the last use.
    pub ip: Option<IpAddr>,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The time of the last use.
    pub last_used_at: Timestamp,
    /// The expiry: 90 days after the last use (SES-11).
    pub expires_at: Timestamp,
    /// The "skip second factor until" time of TFA-5, if it is set.
    pub skip_second_factor_until: Option<Timestamp>,
}

/// The repository trait of the known devices (STO-2).
///
/// Each method is one SQL statement.
pub trait DeviceStore: MaybeSend + MaybeSync {
    /// Finds the device of `user` with `digest` that does not expire before `now`.
    fn find_device<'a>(
        &'a self,
        user: UserId,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>>;

    /// Writes a new device.
    fn create_device<'a>(
        &'a self,
        device: &'a KnownDevice,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Writes a use of the device `id`: the time, the expiry and the address.
    fn touch_device(
        &self,
        id: DeviceId,
        used_at: Timestamp,
        expires_at: Timestamp,
        ip: Option<IpAddr>,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Lists the devices of `user` that do not expire before `now`.
    fn list_devices(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>>;

    /// Deletes the device `id` of `user`. Gives `true` if a row was deleted.
    fn delete_device(&self, user: UserId, id: DeviceId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes each device of `user` (SES-11).
    fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>>;
}
