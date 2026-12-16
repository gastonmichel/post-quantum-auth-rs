//! The rules for a user with a global role (TFA-5, TFA-8), and the first administrator (ADM-4).
//!
//! Each row in the table of the global roles counts, also a role that is not in the
//! configuration.

use pqauth_core::contracts::{
    AddedAdministrator, Administrators, SecondFactorRequirement, SecondFactorRule,
    SecondFactorSkipPolicy,
};
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Cx};
use pqauth_types::{Email, UserId};

use crate::access::By;
use crate::feature::Service;
use crate::store::ADMIN;

impl Service {
    async fn is_administrator(&self, user: UserId) -> Result<bool, AuthError> {
        Ok(!self.store.find_global_roles(user).await?.is_empty())
    }
}

impl SecondFactorSkipPolicy for Service {
    fn never_skips<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(self.is_administrator(user))
    }
}

impl SecondFactorRequirement for Service {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async move {
            Ok(if !self.is_administrator(user).await? {
                SecondFactorRule::NotNecessary
            } else if self.config.accept_email_code {
                SecondFactorRule::Necessary
            } else {
                SecondFactorRule::NecessaryNotMailbox
            })
        })
    }
}

impl Administrators for Service {
    fn add<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<AddedAdministrator, AuthError>> {
        Box::pin(async move {
            let Some(user) = self.store.find_user_id_by_email(email).await? else {
                return Ok(AddedAdministrator::NoAccount);
            };
            if self
                .active(cx, user)
                .await?
                .user
                .email_verified_at
                .is_none()
            {
                return Ok(AddedAdministrator::NotVerified);
            }
            let with_admin = |roles: &[String]| {
                let mut roles = roles.to_vec();
                roles.push(ADMIN.to_owned());
                roles.sort_unstable();
                roles.dedup();
                roles
            };
            self.replace_roles(cx, By::System, user, with_admin).await?;
            Ok(AddedAdministrator::Done)
        })
    }
}
