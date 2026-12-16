//! The contract of the invitations and the invitation-only mode (ORG-3, ARC-5, ARC-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use pqauth_core::contracts::{
    Contracts, Invitations, accept_invitation, invitation_operates, sign_up_source,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::store::TokenDigest;
use pqauth_core::user::User;
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_core::{AuthError, Caller, ConfigWarning, Cx, ErrorCode};
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::{Email, OrganizationId, Timestamp};
use world::World;

/// A feature with one invitation: for `ada@example.com`, with the digest `[7; 32]`.
#[derive(Clone)]
struct OneInvitation;

impl Invitations for OneInvitation {
    fn operates<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        email: &'a Email,
        token: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let correct = token.is_none_or(|token| *token.as_bytes() == [7; 32]);
        let found = correct && email.as_str() == "ada@example.com";
        Box::pin(async move { Ok(found) })
    }

    fn accept<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: &'a User,
        token: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<OrganizationId, AuthError>> {
        Box::pin(async move {
            if *token.as_bytes() == [7; 32] {
                Ok(organization())
            } else {
                Err(AuthError::new(ErrorCode::InvalidToken))
            }
        })
    }
}

impl Feature for OneInvitation {
    fn id(&self) -> FeatureId {
        FeatureId::Organizations
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.manage_invitations(Arc::new(self.clone()));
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

fn organization() -> OrganizationId {
    OrganizationId::new(Timestamp::from_unix_micros(0).unwrap(), [7; 10]).unwrap()
}

fn ada() -> User {
    User {
        id: fixtures::user_id(1),
        email: Some(Email::new("ada@example.com")),
        email_verified_at: None,
        name: None,
    }
}

fn source(world: &World, email: &str) -> SignUpSource {
    let cx = world.cx(Caller::default());
    now_or_never(sign_up_source(&cx, &Email::new(email)))
        .unwrap()
        .unwrap()
}

#[test]
fn org_3_with_no_contract_no_invitation_exists() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    let email = Email::new("ada@example.com");
    let digest = TokenDigest::from_bytes([7; 32]);
    for token in [None, Some(&digest)] {
        let found = now_or_never(invitation_operates(&cx, &email, token))
            .unwrap()
            .unwrap();
        assert!(!found);
    }
    let accepted = now_or_never(accept_invitation(&cx, &ada(), &digest)).unwrap();
    assert_eq!(accepted.unwrap(), None);
}

#[test]
fn org_3_the_kernel_asks_the_registered_contract() {
    let world = World::with(|builder| builder.feature(OneInvitation));
    let cx = world.cx(Caller::default());
    let email = Email::new("ada@example.com");
    let (correct, wrong) = (
        TokenDigest::from_bytes([7; 32]),
        TokenDigest::from_bytes([8; 32]),
    );
    for (token, expected) in [(None, true), (Some(&correct), true), (Some(&wrong), false)] {
        let found = now_or_never(invitation_operates(&cx, &email, token))
            .unwrap()
            .unwrap();
        assert_eq!(found, expected, "{token:?}");
    }
    let accepted = now_or_never(accept_invitation(&cx, &ada(), &correct)).unwrap();
    assert_eq!(accepted.unwrap(), Some(organization()));
    let refused = now_or_never(accept_invitation(&cx, &ada(), &wrong)).unwrap();
    assert_eq!(refused.unwrap_err().code(), ErrorCode::InvalidToken);
}

#[test]
fn arc_13_an_open_invitation_gives_the_source_only_in_the_invitation_only_mode() {
    for (mode, expected) in [
        (SignUpMode::Open, SignUpSource::SignUp),
        (SignUpMode::InvitationOnly, SignUpSource::Invitation),
        (SignUpMode::Closed, SignUpSource::SignUp),
    ] {
        let world = World::with(|builder| builder.sign_up_mode(mode).feature(OneInvitation));
        assert_eq!(source(&world, "ada@example.com"), expected, "{mode:?}");
        assert_eq!(source(&world, "eve@example.com"), SignUpSource::SignUp);
    }
}

#[test]
fn arc_13_arc_10_the_invitation_only_mode_with_no_invitations_gives_a_warning() {
    let warning = ConfigWarning::NoInvitations;
    let warns = |mode, invitations| {
        let world = World::with(|builder| {
            let builder = builder.sign_up_mode(mode);
            if invitations {
                builder.feature(OneInvitation)
            } else {
                builder
            }
        });
        world.auth.warnings().contains(&warning)
    };
    assert!(warns(SignUpMode::InvitationOnly, false));
    assert!(!warns(SignUpMode::InvitationOnly, true));
    assert!(!warns(SignUpMode::Open, false));
    assert!(!warns(SignUpMode::Closed, false));
    let text = warning.to_string();
    assert!(text.contains("server-side API"), "{text}");
}
