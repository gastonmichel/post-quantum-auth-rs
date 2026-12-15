//! The list of the methods that complete a step-up, and the account check of the two
//! weak methods (SES-5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

use std::sync::Arc;

use pqauth_core::contracts::{
    Contracts, FactorKind, FactorVerifier, FirstFactorStatus, SecondFactorStatus, StepUpMethod,
    StepUpOffer,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{Requirement, Route};
use pqauth_core::step_up::{check_weak_step_up, step_up_methods, with_step_up_methods};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::{ChallengeId, UserId};
use world::World;

/// The methods of the test account.
#[derive(Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
struct Account {
    /// `Some(false)` for a password that cannot be used at this time.
    password: Option<bool>,
    email: bool,
    provider: bool,
    second_factor: bool,
    no_recovery_codes: bool,
    broken: bool,
}

struct Offer(StepUpMethod, bool);

impl FirstFactorStatus for Offer {
    fn feature(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }

    fn step_up<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        Box::pin(async {
            Ok(Some(StepUpOffer {
                method: self.0,
                usable: self.1,
            }))
        })
    }
}

impl SecondFactorStatus for Account {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async {
            if self.broken {
                return Err(AuthError::new(ErrorCode::Internal));
            }
            Ok(self.second_factor)
        })
    }
}

struct Verifier(FactorKind, bool);

impl FactorVerifier for Verifier {
    fn kind(&self) -> FactorKind {
        self.0
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        _answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }

    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(self.1) })
    }
}

impl Feature for Account {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        // The sequence of the registration is not the sequence of the list.
        if self.provider {
            reg.first_factor_status(Arc::new(Offer(StepUpMethod::Provider, true)));
        }
        if self.email {
            reg.first_factor_status(Arc::new(Offer(StepUpMethod::EmailLink, true)));
        }
        if let Some(usable) = self.password {
            reg.first_factor_status(Arc::new(Offer(StepUpMethod::Password, usable)));
        }
        reg.second_factor_status(Arc::new(*self));
        let recovery = Verifier(FactorKind::RecoveryCode, !self.no_recovery_codes);
        reg.factor_verifier(Arc::new(recovery));
        reg.factor_verifier(Arc::new(Verifier(FactorKind::Totp, true)));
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

fn methods(account: Account, requirement: Requirement) -> Vec<&'static str> {
    let world = World::with(|builder| builder.feature(account));
    let cx = world.cx(Caller::default());
    now_or_never(step_up_methods(&cx, fixtures::user_id(1), requirement))
        .unwrap()
        .unwrap()
        .into_iter()
        .map(StepUpMethod::as_str)
        .collect()
}

#[test]
fn ses_5_an_account_with_no_password_and_no_second_factor_has_the_two_weak_methods() {
    let account = Account {
        email: true,
        provider: true,
        ..Account::default()
    };
    assert_eq!(
        methods(account, Requirement::FreshSession),
        ["email_link", "provider"]
    );
    let account = Account {
        provider: false,
        ..account
    };
    assert_eq!(methods(account, Requirement::FreshSession), ["email_link"]);
    assert_eq!(
        methods(Account::default(), Requirement::FreshSession),
        [""; 0]
    );
}

#[test]
fn ses_5_a_password_or_a_second_factor_removes_the_two_weak_methods() {
    let weak = Account {
        email: true,
        provider: true,
        ..Account::default()
    };
    let password = Account {
        password: Some(true),
        ..weak
    };
    assert_eq!(methods(password, Requirement::FreshSession), ["password"]);
    let factor = Account {
        second_factor: true,
        ..weak
    };
    assert_eq!(
        methods(factor, Requirement::FreshSession),
        ["totp", "recovery_code"]
    );
    let both = Account {
        second_factor: true,
        ..password
    };
    assert_eq!(
        methods(both, Requirement::FreshSession),
        ["password", "totp", "recovery_code"]
    );
}

#[test]
fn ses_5_the_list_has_only_the_methods_that_the_account_can_use_at_this_time() {
    let account = Account {
        password: Some(false),
        email: true,
        second_factor: true,
        no_recovery_codes: true,
        ..Account::default()
    };
    assert_eq!(methods(account, Requirement::FreshSession), ["totp"]);
    // A password that waits for a reset is still a password of the account.
    let account = Account {
        second_factor: false,
        ..account
    };
    assert_eq!(methods(account, Requirement::FreshSession), [""; 0]);
}

#[test]
fn ses_5_a_route_with_a_fresh_second_factor_lists_only_second_factors() {
    let account = Account {
        password: Some(true),
        second_factor: true,
        ..Account::default()
    };
    assert_eq!(
        methods(account, Requirement::FreshSecondFactor),
        ["totp", "recovery_code"]
    );
    let account = Account {
        email: true,
        provider: true,
        ..Account::default()
    };
    assert_eq!(methods(account, Requirement::FreshSecondFactor), [""; 0]);
}

#[test]
fn ses_5_the_account_check_refuses_a_weak_step_up_with_the_correct_list() {
    let check = |account: Account| {
        let world = World::with(|builder| builder.feature(account));
        let cx = world.cx(Caller::default());
        now_or_never(check_weak_step_up(&cx, fixtures::user_id(1))).unwrap()
    };
    let weak = Account {
        email: true,
        ..Account::default()
    };
    assert!(check(weak).is_ok());
    let password = Account {
        password: Some(true),
        ..weak
    };
    let error = check(password).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
    assert_eq!(error.methods(), Some(&[StepUpMethod::Password][..]));
    // A password that waits for a reset also refuses the weak methods.
    let waiting = Account {
        password: Some(false),
        ..weak
    };
    let error = check(waiting).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
    assert_eq!(error.methods(), Some(&[][..]));
    // The check fails closed.
    let broken = Account {
        broken: true,
        ..weak
    };
    assert_eq!(check(broken).unwrap_err().code(), ErrorCode::Internal);
}

#[test]
fn ses_5_the_error_stays_with_no_list_when_the_list_cannot_be_read() {
    let add = |account: Account, code| {
        let world = World::with(|builder| builder.feature(account));
        let token = world
            .sign_in(world.user(1))
            .token
            .expose_secret()
            .to_owned();
        let cx = world.cx_with_token(&token);
        let error = AuthError::new(code);
        now_or_never(with_step_up_methods(&cx, error, Requirement::FreshSession)).unwrap()
    };
    let weak = Account {
        email: true,
        ..Account::default()
    };
    let error = add(weak, ErrorCode::ReauthenticationRequired);
    assert_eq!(error.methods(), Some(&[StepUpMethod::EmailLink][..]));
    assert_eq!(add(weak, ErrorCode::NotFound).methods(), None);
    let broken = Account {
        broken: true,
        ..weak
    };
    let error = add(broken, ErrorCode::ReauthenticationRequired);
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
    assert_eq!(error.methods(), None);
}
