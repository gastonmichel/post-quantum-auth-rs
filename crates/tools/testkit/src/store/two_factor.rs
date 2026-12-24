//! `TwoFactorStore` in memory (TFA-3, TFA-4, TFA-8).

use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_crypto::mac::Tag;
use pqauth_two_factor::store::{
    FactorRemoval, NewRecoveryCode, PasskeyFactorEnabled, StoredTotp, TotpStatus, TwoFactorStore,
};
use pqauth_types::{EnrollmentId, Timestamp, UserId};

use super::{MemoryStore, State, deniable, deny, ready};
use crate::conformance::RecoveryCodeRow;

/// A row of the table `pqauth_recovery_codes`.
#[derive(Debug)]
pub(super) struct RecoveryRow {
    pub(super) user_id: UserId,
    mac_version: u32,
    mac: [u8; 32],
    created_at: Timestamp,
    used_at: Option<Timestamp>,
}

/// Gives the code rows of `user` for the conformance suite (TFA-4).
pub(super) fn code_rows(state: &State, user: UserId) -> Vec<RecoveryCodeRow> {
    let rows = state.recovery_codes.iter();
    rows.filter(|(_, row)| row.user_id == user)
        .map(|(id, row)| (*id, row.mac_version, row.mac, row.created_at, row.used_at))
        .collect()
}

/// Replaces the codes of `user` with `codes`, or writes nothing for a duplicate MAC or
/// identifier (STO-3).
fn replace_codes(
    state: &mut State,
    user: UserId,
    codes: &[NewRecoveryCode],
) -> Result<(), StoreError> {
    let mut kept: Vec<_> = state
        .recovery_codes
        .iter()
        .filter(|(_, row)| row.user_id != user)
        .map(|(id, row)| (*id, (row.mac_version, row.mac)))
        .collect();
    for code in codes {
        let key = (code.mac.version(), *code.mac.as_bytes());
        if kept.iter().any(|(id, mac)| *id == code.id || *mac == key) {
            return Err(StoreError::Constraint);
        }
        kept.push((code.id, key));
    }
    state.recovery_codes.retain(|_, row| row.user_id != user);
    for code in codes {
        state.recovery_codes.insert(
            code.id,
            RecoveryRow {
                user_id: user,
                mac_version: code.mac.version(),
                mac: *code.mac.as_bytes(),
                created_at: code.created_at,
                used_at: None,
            },
        );
    }
    Ok(())
}

/// Clears the skips of `user`, and refuses the skip of each sign-in that started (TFA-5).
fn end_skips(state: &mut State, user: UserId) {
    let started: Vec<_> = state
        .challenges
        .values()
        .filter(|c| c.user_id == Some(user) && c.purpose == ChallengePurpose::SignInPending)
        .map(|c| c.id)
        .collect();
    state.skip_refused.extend(started);
    for device in state.devices.values_mut().filter(|d| d.user_id == user) {
        device.skip_second_factor_until = None;
    }
}

fn unused(state: &State, user: UserId) -> u32 {
    let count = state
        .recovery_codes
        .values()
        .filter(|row| row.user_id == user && row.used_at.is_none())
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn active(state: &State, user: UserId) -> bool {
    state
        .totp
        .get(&user)
        .is_some_and(|totp| totp.status == TotpStatus::Active)
}

impl TwoFactorStore for MemoryStore {
    fn find_totp(&self, user: UserId) -> BoxFuture<'_, Result<Option<StoredTotp>, StoreError>> {
        let state = self.lock();
        let found = state
            .live_user(user)
            .and_then(|_| state.totp.get(&user).cloned());
        ready(Ok(found))
    }

    fn write_pending_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        if !state.users.contains_key(&totp.user_id) {
            return ready(Err(StoreError::Constraint));
        }
        if active(&state, totp.user_id) {
            return ready(Ok(false));
        }
        state.totp.insert(totp.user_id, totp.clone());
        ready(Ok(true))
    }

    fn activate_totp<'a>(
        &'a self,
        examined: &'a StoredTotp,
        step: u64,
        now: Timestamp,
        created_after: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let user = examined.user_id;
        let mut state = self.lock();
        let pending = state.totp.get(&user).is_some_and(|totp| {
            totp.status == TotpStatus::Pending
                && totp.enrollment == examined.enrollment
                && totp.created_at > created_after
        });
        if !pending {
            return ready(Ok(false));
        }
        if let Err(error) = replace_codes(&mut state, user, codes) {
            return ready(Err(error));
        }
        if let Some(totp) = state.totp.get_mut(&user) {
            totp.secret = examined.secret.clone();
            totp.status = TotpStatus::Active;
            totp.last_step = Some(step);
            totp.confirmed_at = Some(now);
        }
        end_skips(&mut state, user);
        ready(Ok(true))
    }

    fn import_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let user = totp.user_id;
        let mut state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        if active(&state, user) {
            return ready(Ok(false));
        }
        if let Err(error) = replace_codes(&mut state, user, codes) {
            return ready(Err(error));
        }
        state.totp.insert(user, totp.clone());
        end_skips(&mut state, user);
        ready(Ok(true))
    }

    fn accept_totp_step<'a>(
        &'a self,
        examined: &'a StoredTotp,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let user = examined.user_id;
        let mut state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Ok(false));
        }
        let Some(totp) = state.totp.get_mut(&user) else {
            return ready(Ok(false));
        };
        let accepted = totp.status == TotpStatus::Active
            && totp.enrollment == examined.enrollment
            && totp.last_step.is_none_or(|last| last < step);
        if accepted {
            // CRY-3: a secret under a newer key version stays.
            if totp.secret.key_version() <= examined.secret.key_version() {
                totp.secret = examined.secret.clone();
            }
            totp.last_step = Some(step);
        }
        ready(Ok(accepted))
    }

    fn delete_totp(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let was_active = active(&state, user);
        state.totp.remove(&user);
        // PKY-12: the codes stay while the user has the choice.
        if !state.passkey_factors.contains_key(&user) {
            state.recovery_codes.retain(|_, row| row.user_id != user);
        }
        if was_active {
            end_skips(&mut state, user);
        }
        ready(Ok(was_active))
    }

    fn delete_enrollment(
        &self,
        user: UserId,
        enrollment: EnrollmentId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        let matches = active(&state, user)
            && state
                .totp
                .get(&user)
                .is_some_and(|totp| totp.enrollment == enrollment);
        if matches {
            state.totp.remove(&user);
            if !state.passkey_factors.contains_key(&user) {
                state.recovery_codes.retain(|_, row| row.user_id != user);
            }
            end_skips(&mut state, user);
        }
        ready(Ok(matches))
    }

    fn remove_factors(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        let was_active = active(&state, user) | state.passkey_factors.remove(&user).is_some();
        state.totp.remove(&user);
        state.recovery_codes.retain(|_, row| row.user_id != user);
        if was_active {
            for challenge in state.challenges.values_mut().filter(|c| {
                c.user_id == Some(user)
                    && c.purpose == ChallengePurpose::SignInPending
                    && deniable(c, now)
            }) {
                deny(challenge, now);
            }
            end_skips(&mut state, user);
        }
        ready(Ok(was_active))
    }

    fn replace_recovery_codes<'a>(
        &'a self,
        user: UserId,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut state = self.lock();
        if !active(&state, user) && !state.passkey_factors.contains_key(&user) {
            return ready(Ok(false));
        }
        if let Err(error) = replace_codes(&mut state, user, codes) {
            return ready(Err(error));
        }
        end_skips(&mut state, user);
        ready(Ok(true))
    }

    fn use_recovery_code<'a>(
        &'a self,
        user: UserId,
        mac: &'a Tag,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<u32>, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Ok(None));
        }
        let row = state.recovery_codes.values_mut().find(|row| {
            row.user_id == user
                && row.used_at.is_none()
                && row.mac_version == mac.version()
                && row.mac == *mac.as_bytes()
        });
        let Some(row) = row else {
            return ready(Ok(None));
        };
        row.used_at = Some(now);
        ready(Ok(Some(unused(&state, user))))
    }

    fn has_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let state = self.lock();
        let on = state.live_user(user).is_some() && state.passkey_factors.contains_key(&user);
        ready(Ok(on))
    }

    fn enable_passkey_factor<'a>(
        &'a self,
        user: UserId,
        now: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<PasskeyFactorEnabled, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_none() {
            return ready(Err(StoreError::Deleted));
        }
        if state.passkey_factors.contains_key(&user) {
            return ready(Ok(PasskeyFactorEnabled::AlreadyOn));
        }
        let kept = active(&state, user);
        if !kept && let Err(error) = replace_codes(&mut state, user, codes) {
            return ready(Err(error));
        }
        state.passkey_factors.insert(user, now);
        end_skips(&mut state, user);
        ready(Ok(if kept {
            PasskeyFactorEnabled::WithKeptCodes
        } else {
            PasskeyFactorEnabled::WithNewCodes
        }))
    }

    fn disable_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_none() || state.passkey_factors.remove(&user).is_none() {
            return ready(Ok(false));
        }
        if !active(&state, user) {
            state.recovery_codes.retain(|_, row| row.user_id != user);
        }
        end_skips(&mut state, user);
        ready(Ok(true))
    }

    fn delete_totp_if_passkey_factor(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_none() || !active(&state, user) {
            return ready(Ok(FactorRemoval::NotFound));
        }
        if !state.passkey_factors.contains_key(&user) {
            return ready(Ok(FactorRemoval::LastFactor));
        }
        // PKY-12: the codes stay, because the user has the choice.
        state.totp.remove(&user);
        end_skips(&mut state, user);
        ready(Ok(FactorRemoval::Removed))
    }

    fn disable_passkey_factor_if_totp(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
        let mut state = self.lock();
        if state.live_user(user).is_none() || !state.passkey_factors.contains_key(&user) {
            return ready(Ok(FactorRemoval::NotFound));
        }
        if !active(&state, user) {
            return ready(Ok(FactorRemoval::LastFactor));
        }
        // PKY-12: the codes stay, because the user has the active TOTP factor.
        state.passkey_factors.remove(&user);
        end_skips(&mut state, user);
        ready(Ok(FactorRemoval::Removed))
    }

    fn count_recovery_codes(&self, user: UserId) -> BoxFuture<'_, Result<u32, StoreError>> {
        let state = self.lock();
        let count = if state.live_user(user).is_some() {
            unused(&state, user)
        } else {
            0
        };
        ready(Ok(count))
    }

    fn count_totp_with_key_version(&self, version: u32) -> BoxFuture<'_, Result<u64, StoreError>> {
        let state = self.lock();
        let count = state
            .totp
            .values()
            .filter(|totp| totp.secret.key_version() == Some(version))
            .count();
        ready(Ok(u64::try_from(count).unwrap_or(u64::MAX)))
    }

    fn count_recovery_codes_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        let state = self.lock();
        let count = state
            .recovery_codes
            .values()
            .filter(|row| row.mac_version == version && row.used_at.is_none())
            .count();
        ready(Ok(u64::try_from(count).unwrap_or(u64::MAX)))
    }
}
