//! `DeviceStore` on SQLite (SES-10, SES-11).

use core::net::IpAddr;

use pqauth_core::device::{DeviceStore, KnownDevice};
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_types::{ChallengeId, DeviceId, Timestamp, UserId};

use sqlx::SqliteExecutor;

use crate::convert::{
    digest, id, ip, ip_text, optional_micros, optional_timestamp, text, timestamp,
};
use crate::error::store_error;
use crate::store::SqliteStore;

/// The columns of a device row, as a statement gives them.
struct DeviceColumns {
    id: String,
    user_id: String,
    token_digest: Vec<u8>,
    label: Option<String>,
    ip: Option<String>,
    created_at: i64,
    last_used_at: i64,
    expires_at: i64,
    skip_second_factor_until: Option<i64>,
}

impl DeviceColumns {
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

/// Copies a row of the macros into [`DeviceColumns`].
macro_rules! device_columns {
    ($row:expr) => {
        DeviceColumns {
            id: $row.id,
            user_id: $row.user_id,
            token_digest: $row.token_digest,
            label: $row.label,
            ip: $row.ip,
            created_at: $row.created_at,
            last_used_at: $row.last_used_at,
            expires_at: $row.expires_at,
            skip_second_factor_until: $row.skip_second_factor_until,
        }
    };
}

impl DeviceStore for SqliteStore {
    fn find_device<'a>(
        &'a self,
        user: UserId,
        token: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<KnownDevice>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!(
                "sql/kernel/device_find.sql",
                text(user),
                token.as_bytes().as_slice(),
                now.unix_micros(),
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            row.map(|row| device_columns!(row).device()).transpose()
        })
    }

    fn create_device<'a>(
        &'a self,
        device: &'a KnownDevice,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let written = sqlx::query_file!(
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
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            if written.rows_affected() == 0 {
                return Err(StoreError::Deleted);
            }
            Ok(())
        })
    }

    fn touch_device(
        &self,
        device: DeviceId,
        used_at: Timestamp,
        expires_at: Timestamp,
        address: Option<IpAddr>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query_file!(
                "sql/kernel/device_touch.sql",
                used_at.unix_micros(),
                expires_at.unix_micros(),
                ip_text(address),
                text(device),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(())
        })
    }

    fn list_devices(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Vec<KnownDevice>, StoreError>> {
        Box::pin(async move {
            let rows =
                sqlx::query_file!("sql/kernel/devices_list.sql", text(user), now.unix_micros())
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            rows.into_iter()
                .map(|row| device_columns!(row).device())
                .collect()
        })
    }

    fn delete_device(
        &self,
        user: UserId,
        device: DeviceId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result =
                sqlx::query_file!("sql/kernel/device_delete.sql", text(user), text(device))
                    .execute(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() > 0)
        })
    }

    fn delete_devices(&self, user: UserId) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(delete_user_devices(&self.pool, user))
    }

    fn set_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
        sign_in: ChallengeId,
        until: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/kernel/device_skip_set.sql",
                until.unix_micros(),
                text(user),
                text(device),
                text(sign_in),
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn clear_device_skip(
        &self,
        user: UserId,
        device: DeviceId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let result =
                sqlx::query_file!("sql/kernel/device_skip_clear.sql", text(user), text(device),)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }
}

/// Deletes each known device of `user`, in the executor of the caller (SES-11).
pub(crate) async fn delete_user_devices<'c>(
    executor: impl SqliteExecutor<'c>,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/kernel/devices_delete.sql", text(user))
        .execute(executor)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}
