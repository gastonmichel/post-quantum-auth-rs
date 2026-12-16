//! A feature that says if the account of a user is disabled (ADM-2), as the admin feature does
//! for a ban.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{AccountStatus, Contracts, Disabled};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::UserId;

/// The answer to one read.
#[derive(Clone, Copy)]
pub enum Read {
    Active,
    Disabled,
    Failed,
}

/// The answers to the next reads. After the last one, each account is active.
#[derive(Clone, Default)]
pub struct Accounts(Arc<Mutex<VecDeque<Read>>>);

impl Accounts {
    pub fn next(&self, reads: &[Read]) {
        *self.0.lock().unwrap() = reads.iter().copied().collect();
    }
}

impl AccountStatus for Accounts {
    fn disabled<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<Disabled>, AuthError>> {
        let read = self.0.lock().unwrap().pop_front().unwrap_or(Read::Active);
        Box::pin(async move {
            match read {
                Read::Active => Ok(None),
                Read::Disabled => Ok(Some(Disabled { until: None })),
                Read::Failed => Err(AuthError::new(ErrorCode::Unavailable)),
            }
        })
    }
}

impl Feature for Accounts {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.account_status(Arc::new(self.clone()));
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
