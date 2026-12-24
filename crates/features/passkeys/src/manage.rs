//! The list, the new name and the deletion of the passkeys of the user (PKY-9).

use pqauth_core::contracts::{
    SecondFactorRule, has_first_factor_outside, has_second_factor,
    has_second_factor_without_passkey, second_factor_rule,
};
use pqauth_core::feature::FeatureId;
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::PasskeyId;

use crate::feature::PasskeysFeature;
use crate::registration::{checked_name, fresh_user};
use crate::store::{ML_DSA_ALGORITHMS, StoredPasskey};
use crate::support::{malformed, not_found};
use crate::types::{PasskeyList, PasskeyOutput, RenameInput};

/// Gives the user of the session of the request.
fn session_user<'a>(cx: &'a Cx<'a>) -> Result<&'a User, AuthError> {
    require(cx, Requirement::Session)?;
    match cx.session() {
        Some(resolved) => Ok(&resolved.user),
        None => Err(AuthError::new(ErrorCode::Unauthenticated)),
    }
}

fn passkey_id(text: &str) -> Result<PasskeyId, AuthError> {
    text.parse().map_err(|_| malformed())
}

impl PasskeysFeature {
    /// `GET /v1/passkeys` (PKY-9).
    pub(crate) async fn list(&self, cx: &Cx<'_>) -> Result<PasskeyList, AuthError> {
        let user = session_user(cx)?;
        let passkeys = self.store.list_passkeys(user.id).await?;
        Ok(PasskeyList {
            passkeys: passkeys.into_iter().map(PasskeyOutput::from).collect(),
        })
    }

    /// Gives the passkey `id` of `user`, or `not_found`.
    async fn passkey_of(&self, user: &User, id: PasskeyId) -> Result<StoredPasskey, AuthError> {
        let passkeys = self.store.list_passkeys(user.id).await?;
        let found = passkeys.into_iter().find(|passkey| passkey.id == id);
        found.ok_or_else(not_found)
    }

    /// `PATCH /v1/passkeys/{id}` (PKY-9). A change of the name sends no message.
    pub(crate) async fn rename(
        &self,
        cx: &Cx<'_>,
        input: RenameInput,
    ) -> Result<StoredPasskey, AuthError> {
        let user = session_user(cx)?;
        let id = passkey_id(&input.id)?;
        // A passkey that the user does not have gives `not_found` before a problem of the name.
        let passkey = self.passkey_of(user, id).await?;
        let name = checked_name(Some(input.name))?;
        if !self.store.rename_passkey(user.id, id, &name).await? {
            return Err(not_found());
        }
        // The answer is the record of the first read with the accepted name. A read after the
        // write can see a request at the same time.
        Ok(StoredPasskey { name, ..passkey })
    }

    /// `DELETE /v1/passkeys/{id}` (PKY-9). Gives the deleted passkey.
    ///
    /// The server refuses the deletion of the last sign-in method with `last_sign_in_method`
    /// (PKY-10, OAC-5). The statement that deletes the passkey examines the other passkeys of
    /// the user.
    pub(crate) async fn delete(&self, cx: &Cx<'_>, id: &str) -> Result<StoredPasskey, AuthError> {
        let user = fresh_user(cx)?;
        let id = passkey_id(id)?;
        let passkey = self.passkey_of(user, id).await?;
        self.check_last_factor(cx, user, &passkey).await?;
        let free = !ML_DSA_ALGORITHMS.contains(&passkey.algorithm)
            || has_first_factor_outside(cx, user.id, FeatureId::Passkeys).await?;
        let deleted = if free {
            self.store.delete_passkey(user.id, id).await?
        } else {
            self.store.delete_passkey_if_other(user.id, id).await?
        };
        if !deleted {
            // The passkey is gone, or it is the last ML-DSA passkey of the user.
            self.passkey_of(user, id).await?;
            return Err(AuthError::new(ErrorCode::LastSignInMethod));
        }
        Ok(passkey)
    }

    /// Refuses with `conflict` the deletion of the last ML-DSA passkey of `user` while a rule of
    /// TFA-8 applies and the passkey is the only second factor of the user (PKY-12).
    ///
    /// A different second factor, for example TOTP, permits the deletion. A deletion at the same
    /// time as the removal of the different factor can leave the user with no factor. Then the
    /// next sign-in asks for the enrollment, as after a removal by the application (TFA-4).
    async fn check_last_factor(
        &self,
        cx: &Cx<'_>,
        user: &User,
        passkey: &StoredPasskey,
    ) -> Result<(), AuthError> {
        if !ML_DSA_ALGORITHMS.contains(&passkey.algorithm)
            || second_factor_rule(cx, user.id).await? == SecondFactorRule::NotNecessary
        {
            return Ok(());
        }
        let passkeys = self.store.list_passkeys(user.id).await?;
        let other = passkeys
            .iter()
            .any(|row| row.id != passkey.id && ML_DSA_ALGORITHMS.contains(&row.algorithm));
        if other
            || !has_second_factor(cx, user.id).await?
            || has_second_factor_without_passkey(cx, user.id).await?
        {
            return Ok(());
        }
        Err(AuthError::new(ErrorCode::Conflict))
    }
}
