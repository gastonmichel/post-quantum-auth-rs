//! The data of the current user: `GET /v1/user`, `PATCH /v1/user` and
//! `GET /v1/user/sign-in-methods` (API-9, OAC-5).

use core::net::Ipv6Addr;

use pqauth_types::UserId;
use serde::{Deserialize, Deserializer, Serialize};

use crate::context::Cx;
use crate::contracts::{
    FactorKind, ProviderView, StepUpMethod, has_second_factor, linked_providers, passkey_count,
    step_up_offers,
};
use crate::describe::{Describe, Schema};
use crate::error::{AuthError, ErrorCode, FieldError};
use crate::events::{Event, EventKind, Outcome, UserChange, record};
use crate::kernel::now;
use crate::operation::Reply;
use crate::route::Requirement;
use crate::sessions::session_for;
use crate::store::StoreError;
use crate::user::{ProfileUpdate, UserProfile};

/// The maximum length of a name, in characters. It is the limit of the admin feature (ADM-1).
const MAX_NAME_LEN: usize = 100;

/// The maximum length of the address of an image, in bytes. It is the limit of a logo (ORG-1).
const MAX_IMAGE_LEN: usize = 2048;

/// A field of a change that the client can omit, set or clear. The value null clears the
/// field (API-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Change<T> {
    /// The client omitted the field. The value stays.
    #[default]
    Keep,
    /// The client sent null.
    Clear,
    /// The client sent a value.
    Set(T),
}

impl<T> Change<T> {
    /// Gives the new value of the field, or `None` if the value stays.
    #[expect(
        clippy::option_option,
        reason = "the store function takes this form: keep, remove or write"
    )]
    fn given(self) -> Option<Option<T>> {
        match self {
            Self::Keep => None,
            Self::Clear => Some(None),
            Self::Set(value) => Some(Some(value)),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Change<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::deserialize(deserializer).map(|value| value.map_or(Self::Clear, Self::Set))
    }
}

impl<T: Describe> Describe for Change<T> {
    fn describe() -> Schema {
        Schema::Optional(Box::new(T::describe()))
    }
}

crate::described! {
    /// The current user in the responses of `GET /v1/user` and `PATCH /v1/user`.
    #[derive(Debug, Serialize)]
    pub struct UserOutput {
        /// The identifier.
        pub id: UserId,
        /// The email address, if the user has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub email: Option<String>,
        /// `true` if the address is verified.
        pub email_verified: bool,
        /// The display name, if the user has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The address of the image, if the user has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub image_url: Option<String>,
    }
}

impl From<UserProfile> for UserOutput {
    fn from(profile: UserProfile) -> Self {
        Self {
            id: profile.user.id,
            email: profile.user.email.map(|email| email.as_str().to_owned()),
            email_verified: profile.user.email_verified_at.is_some(),
            name: profile.user.name,
            image_url: profile.image_url,
        }
    }
}

crate::described! {
    /// The input of `PATCH /v1/user`. The route does not read a different field. Thus it cannot
    /// change the address or a role.
    #[derive(Debug, Clone, Default, Deserialize)]
    pub struct ChangeUserInput {
        /// The new name. Null removes the name.
        #[serde(default)]
        pub name: Change<String>,
        /// The new address of the image. Null removes the image.
        #[serde(default)]
        pub image_url: Change<String>,
    }
}

fn invalid(field: &'static str, code: &'static str) -> AuthError {
    AuthError::new(ErrorCode::ValidationFailed).with_field(FieldError::new(field, code))
}

/// Examines a name with the rules of the admin feature (ADM-1).
fn examine_name(name: &str) -> Result<(), AuthError> {
    if name.trim().is_empty() {
        return Err(invalid("name", "required"));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(invalid("name", "too_long"));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid("name", "invalid"));
    }
    Ok(())
}

/// Examines if the authority of a URL has a host: a name, or an IPv6 address in brackets
/// (API-9, ORG-1). A port can follow the host.
fn has_host(authority: &str) -> bool {
    match authority.strip_prefix('[') {
        Some(rest) => rest.split_once(']').is_some_and(|(address, port)| {
            address.parse::<Ipv6Addr>().is_ok() && (port.is_empty() || port.starts_with(':'))
        }),
        None => authority
            .split(':')
            .next()
            .is_some_and(|host| !host.is_empty() && !host.contains(['[', ']'])),
    }
}

/// Examines the address of an image with the rules of the logo of an organization (ORG-1).
///
/// The server does not fetch the address. A page shows it as the source of an image.
fn examine_image(url: &str) -> Result<(), AuthError> {
    if url.len() > MAX_IMAGE_LEN {
        return Err(invalid("image_url", "too_long"));
    }
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next());
    // A URL has only visible ASCII characters (RFC 3986). These marks could end an attribute of
    // a page.
    let is_visible = url
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`'));
    // A user name in the address can show a false host.
    if !is_visible || host.is_none_or(|host| !has_host(host) || host.contains('@')) {
        return Err(invalid("image_url", "invalid"));
    }
    Ok(())
}

/// Gives the current user: `GET /v1/user` (API-9).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `permission_denied` for an API key (AKY-1), or
/// an internal error.
pub async fn get_user(cx: &Cx<'_>) -> Result<Reply<UserOutput>, AuthError> {
    let user = session_for(cx, Requirement::Session)?.user.id;
    let found = cx.auth().store().find_user_profile(user).await?;
    let profile = found.ok_or_else(|| AuthError::new(ErrorCode::Unauthenticated))?;
    Ok(Reply::new(UserOutput::from(profile)))
}

/// Changes the name and the image of the current user: `PATCH /v1/user` (API-9).
///
/// It emits `user_changed` with the names of the changed fields (PLT-2). A value that is equal
/// to the present value is no change.
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `permission_denied` for an API key (AKY-1),
/// `validation_failed` for a value that the rules do not permit, or an internal error.
pub async fn change_user(
    cx: &Cx<'_>,
    input: ChangeUserInput,
) -> Result<Reply<UserOutput>, AuthError> {
    let gone = || AuthError::new(ErrorCode::Unauthenticated);
    let user = session_for(cx, Requirement::Session)?.user.id;
    let store = cx.auth().store();
    let (name, image_url) = (input.name.given(), input.image_url.given());
    if let Some(Some(name)) = &name {
        examine_name(name)?;
    }
    if let Some(Some(url)) = &image_url {
        examine_image(url)?;
    }
    let update = ProfileUpdate {
        name: name.as_ref().map(Option::as_deref),
        image_url: image_url.as_ref().map(Option::as_deref),
    };
    // PLT-2: the store compares the values in the batch of the write. A read before the batch can
    // be old, because a different request can change the user after it.
    let changed = store.change_user_profile_committed(user, update, now(cx.auth())?);
    // STO-3: the batch is committed also if a row is not readable. Thus the event comes first.
    let (changed, rows) = changed.await?.into_parts();
    let (profile, fields) = changed.ok_or_else(gone)?;
    if !fields.is_empty() {
        let change = EventKind::UserChanged(UserChange { fields });
        record(cx, Event::new(change, Outcome::Success).subject(user)).await;
    }
    rows?;
    let profile = profile.ok_or(StoreError::InvalidRow)?;
    Ok(Reply::new(UserOutput::from(profile)))
}

crate::described! {
    /// The methods that the current user has for a sign-in. It has no secret and no subject of
    /// a provider.
    #[derive(Debug, Serialize)]
    pub struct SignInMethods {
        /// `true` if the account has a password, also if the password waits for a reset (SES-11).
        pub password: bool,
        /// The linked providers, each one time (OAC-5).
        pub providers: Vec<ProviderView>,
        /// The second factors that the user enrolled, for example `totp` and `recovery_code`.
        pub factors: Vec<FactorKind>,
        /// The count of the passkeys that can sign in (PKY-10). It is 0 without the feature.
        pub passkeys: u64,
    }
}

/// Gives the sign-in methods of the current user: `GET /v1/user/sign-in-methods` (OAC-5).
///
/// The kernel gets each value from the contracts of the features. Thus it reads no table of a
/// feature (ARC-5).
///
/// # Errors
///
/// Returns `unauthenticated` with no session, `permission_denied` for an API key (AKY-1), or
/// the error of a feature.
pub async fn sign_in_methods(cx: &Cx<'_>) -> Result<Reply<SignInMethods>, AuthError> {
    let user = session_for(cx, Requirement::Session)?.user.id;
    let offers = step_up_offers(cx, user).await?;
    let mut factors = Vec::new();
    if has_second_factor(cx, user).await? {
        for verifier in cx.auth().contracts().factor_verifiers() {
            // TFA-6: an email code is not a factor that the user enrolls.
            let enrolled = matches!(verifier.kind(), FactorKind::Totp | FactorKind::RecoveryCode);
            if enrolled && verifier.available(cx, user).await? {
                factors.push(verifier.kind());
            }
        }
    }
    Ok(Reply::new(SignInMethods {
        password: offers
            .iter()
            .any(|offer| offer.method == StepUpMethod::Password),
        providers: linked_providers(cx, user).await?,
        factors,
        passkeys: passkey_count(cx, user).await?.unwrap_or(0),
    }))
}
