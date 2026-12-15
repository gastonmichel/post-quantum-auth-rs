//! A feature that makes a second factor necessary for each user (TFA-8), as the admin
//! feature does for an administrator.

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, SecondFactorRequirement, SecondFactorRule};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::UserId;

#[derive(Clone, Copy)]
pub struct Mandatory(pub SecondFactorRule);

impl SecondFactorRequirement for Mandatory {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async { Ok(self.0) })
    }
}

impl Feature for Mandatory {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_requirement(Arc::new(*self));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}
