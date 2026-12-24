//! The default plain text in English for each message type (ADP-16).
//!
//! The text does not use the display name of the user, the client address of
//! the request or the text of the `User-Agent` header (decided on
//! 2026-12-12). A message contains no secret other than the link or the code
//! of its type.

use core::fmt::Write as _;

use pqauth_core::mail::{
    AccountExists, AdminPasswordReset, ApiKeyCreated, ApiKeyExpiring, DeviceConfirmation,
    EmailChangeApprove, EmailChangeCause, EmailChangeVerify, EmailChanged, ForcedPasswordReset,
    LinkedProviderChange, LinkedProviderChanged, OrganizationInvitation, PasskeyAction,
    PasskeyChanged, PasswordChangeCause, PasswordChanged, PasswordReset, PasswordResetUnavailable,
    ReauthenticationLink, RecoveryCodeUsed, SecondFactorAttempts, SecondFactorChange,
    SecondFactorChanged, SecondFactorCode, SetPasswordInvitation, SignInLink, SignInLocked,
    Timestamp, VerifyEmail,
};

use crate::RenderedEmail;

/// Makes a [`RenderedEmail`] with only plain text.
fn plain(subject: &str, text: String) -> RenderedEmail {
    RenderedEmail {
        subject: subject.to_owned(),
        text,
        html: None,
    }
}

/// The paragraph with a link and the expiry time of the link.
fn link_paragraph(intro: &str, link: &str, expires_at: Timestamp) -> String {
    format!("{intro}\n\n{link}\n\nThe link expires at {expires_at} (UTC).\n")
}

/// The default text of a [`VerifyEmail`] message.
#[must_use]
pub fn verify_email(m: &VerifyEmail) -> RenderedEmail {
    let mut text = link_paragraph(
        "Use this link to verify your email address:",
        &m.link,
        m.expires_at,
    );
    text.push_str("\nIf you did not sign up, you can ignore this message.\n");
    plain("Verify your email address", text)
}

/// The default text of an [`AccountExists`] message.
#[must_use]
pub fn account_exists(m: &AccountExists) -> RenderedEmail {
    let text = format!(
        "A person tried to sign up with this email address. \
         An account with this address exists.\n\n\
         Use this link to sign in:\n\n{}\n\n\
         If you do not know your password, you can reset it on the sign-in page.\n\n\
         If you did not try to sign up, you can ignore this message.\n",
        m.link
    );
    plain("An account with your email address exists", text)
}

/// The default text of a [`PasswordReset`] message.
#[must_use]
pub fn password_reset(m: &PasswordReset) -> RenderedEmail {
    let mut text = link_paragraph(
        "Use this link to set a new password:",
        &m.link,
        m.expires_at,
    );
    text.push_str(
        "\nIf you did not ask for a new password, you can ignore this message. \
         Your password does not change.\n",
    );
    plain("Reset your password", text)
}

/// The default text of a [`PasswordResetUnavailable`] message.
#[must_use]
pub fn password_reset_unavailable(m: &PasswordResetUnavailable) -> RenderedEmail {
    let text = format!(
        "A person asked for a new password for this email address. \
         The account of this address has no password.\n\n\
         You can sign in with a different method, for example a provider that you linked \
         to the account. Use this link to sign in:\n\n{}\n\n\
         If you did not ask for a new password, you can ignore this message.\n",
        m.link
    );
    plain("Your account has no password", text)
}

/// The default text of an [`AdminPasswordReset`] message.
#[must_use]
pub fn admin_password_reset(m: &AdminPasswordReset) -> RenderedEmail {
    let text = link_paragraph(
        "An administrator asked for a new password for your account. \
         Use this link to set a new password:",
        &m.link,
        m.expires_at,
    );
    plain("An administrator asked for a new password", text)
}

/// The default text of a [`ForcedPasswordReset`] message.
#[must_use]
pub fn forced_password_reset(m: &ForcedPasswordReset) -> RenderedEmail {
    let text = link_paragraph(
        "You told us that a sign-in to your account was not yours. \
         Thus your password does not operate now. \
         Use this link to set a new password:",
        &m.link,
        m.expires_at,
    );
    plain("Set a new password for your account", text)
}

/// The default text of a [`PasswordChanged`] message.
#[must_use]
pub fn password_changed(m: &PasswordChanged) -> RenderedEmail {
    let how = match m.cause {
        PasswordChangeCause::Reset => " with a reset link",
        PasswordChangeCause::Change => " in a session",
        _ => "",
    };
    let mut text = format!(
        "The password of your account changed{how} at {} (UTC).\n",
        m.occurred_at
    );
    text.push_str("\nIf you did not change your password, reset it immediately.\n");
    // AKY-1: a new password keeps the API keys. Thus the user must examine them.
    if let Some(count) = m.active_api_keys.filter(|count| *count > 0) {
        let keys = if count == 1 { "key" } else { "keys" };
        let _ = write!(
            text,
            "\nYour account has {count} active API {keys}. A new password does not stop an API \
             key. Revoke each key that you do not know.\n"
        );
    }
    // PKY-11: a new password keeps the passkeys. Thus the user must examine them.
    if let Some(count) = m.passkeys.filter(|count| *count > 0) {
        let passkeys = if count == 1 { "passkey" } else { "passkeys" };
        let _ = write!(
            text,
            "\nYour account has {count} {passkeys}. A new password does not stop a passkey. \
             Delete each passkey that you do not know.\n"
        );
    }
    plain("Your password changed", text)
}

/// The default text of an [`EmailChangeVerify`] message.
#[must_use]
pub fn email_change_verify(m: &EmailChangeVerify) -> RenderedEmail {
    let mut text = link_paragraph(
        "Use this link to verify this address as the new email address of your account:",
        &m.link,
        m.expires_at,
    );
    text.push_str("\nIf you did not ask for this change, you can ignore this message.\n");
    plain("Verify your new email address", text)
}

/// The default text of an [`EmailChangeApprove`] message.
#[must_use]
pub fn email_change_approve(m: &EmailChangeApprove) -> RenderedEmail {
    let mut text = link_paragraph(
        &format!(
            "A person asked to change the email address of your account to {}. \
             Use this link to approve the change:",
            m.new_address
        ),
        &m.link,
        m.expires_at,
    );
    text.push_str(
        "\nIf you do not answer this message, your account stays the same.\n\
         \nIf you did not ask for this change, do not use the link. \
         We recommend that you change your password.\n",
    );
    plain("Approve the change of your email address", text)
}

/// The default text of an [`EmailChanged`] message.
#[must_use]
pub fn email_changed(m: &EmailChanged) -> RenderedEmail {
    let mut text = format!(
        "The email address of your account changed from {} to {} at {} (UTC).\n",
        m.old_address, m.new_address, m.occurred_at
    );
    match m.cause {
        EmailChangeCause::User => text.push_str("\nThe change was made in your account.\n"),
        EmailChangeCause::Administrator => {
            text.push_str("\nAn administrator made the change.\n");
        }
        _ => {}
    }
    text.push_str("\nIf you did not ask for this change, speak to the administrator.\n");
    plain("The email address of your account changed", text)
}

/// The default text of a [`DeviceConfirmation`] message.
#[must_use]
pub fn device_confirmation(m: &DeviceConfirmation) -> RenderedEmail {
    let mut text = link_paragraph(
        "A sign-in to your account started on a browser that we do not know. \
         Use this link to confirm the sign-in:",
        &m.link,
        m.expires_at,
    );
    text.push_str("\nIf this sign-in is not yours, do not use the link to confirm it.\n");
    plain("Confirm a sign-in on a new browser", text)
}

/// The default text of a [`SignInLink`] message.
#[must_use]
pub fn sign_in_link(m: &SignInLink) -> RenderedEmail {
    // PWL-2: by default the message has no code. Then `code` is empty.
    if m.code.is_empty() {
        let mut text = format!(
            "Use this link to sign in:\n\n{}\n\nThe link expires at {} (UTC).\n",
            m.link, m.expires_at
        );
        text.push_str("\nIf you did not ask to sign in, you can ignore this message.\n");
        return plain("Your sign-in link", text);
    }
    let mut text = format!(
        "Use this link to sign in:\n\n{}\n\nOr enter this code:\n\n{}\n\n\
         The link and the code expire at {} (UTC).\n",
        m.link, m.code, m.expires_at
    );
    text.push_str("\nIf you did not ask to sign in, you can ignore this message.\n");
    plain("Your sign-in link and code", text)
}

/// The default text of a [`ReauthenticationLink`] message.
#[must_use]
pub fn reauthentication_link(m: &ReauthenticationLink) -> RenderedEmail {
    let mut text = link_paragraph(
        "Use this link to confirm that it is you. Open it in the browser that asked for it:",
        &m.link,
        m.expires_at,
    );
    text.push_str(
        "\nIf you did not ask for this link, do not use it. A person possibly uses your \
         account. Sign in and end the sessions that you do not know.\n",
    );
    plain("Confirm that it is you", text)
}

/// The default text of a [`SecondFactorCode`] message.
#[must_use]
pub fn second_factor_code(m: &SecondFactorCode) -> RenderedEmail {
    let mut text = format!(
        "Enter this code to confirm that it is you:\n\n{}\n\nThe code expires at {} (UTC).\n",
        m.code, m.expires_at
    );
    text.push_str(
        "\nEnter the code only on the page that asked for it. Do not give it to a person.\n\
         \nIf you did not ask for this code, a different person possibly knows your password. \
         Change your password immediately.\n",
    );
    plain("Your security code", text)
}

/// The default text of a [`SecondFactorChanged`] message.
#[must_use]
pub fn second_factor_changed(m: &SecondFactorChanged) -> RenderedEmail {
    let what = match m.change {
        SecondFactorChange::Added => "A second factor was added to your account.",
        SecondFactorChange::Removed => "A second factor was removed from your account.",
        SecondFactorChange::RecoveryCodesReplaced => {
            "Your account got a new set of recovery codes. The old recovery codes do not operate now."
        }
        _ => "The second factors of your account changed.",
    };
    let mut text = format!(
        "{what}\n\nThe change occurred at {} (UTC).\n",
        m.occurred_at
    );
    text.push_str("\nIf you did not make this change, reset your password immediately.\n");
    plain("The second factors of your account changed", text)
}

/// The default text of a [`RecoveryCodeUsed`] message.
#[must_use]
pub fn recovery_code_used(m: &RecoveryCodeUsed) -> RenderedEmail {
    let mut text = format!(
        "A recovery code of your account was used at {} (UTC).\n\n\
         Recovery codes that remain: {}.\n",
        m.occurred_at, m.remaining
    );
    text.push_str("\nIf you did not use the code, reset your password immediately.\n");
    plain("A recovery code was used", text)
}

/// The default text of a [`SecondFactorAttempts`] message.
#[must_use]
pub fn second_factor_attempts(m: &SecondFactorAttempts) -> RenderedEmail {
    let mut text = format!(
        "At {} (UTC), many attempts to enter the second factor of your account failed. \
         The password of each attempt was correct.\n",
        m.occurred_at
    );
    text.push_str("\nIf you did not try to sign in, change your password immediately.\n");
    plain("Failed attempts at your second factor", text)
}

/// The default text of a [`SignInLocked`] message.
#[must_use]
pub fn sign_in_locked(m: &SignInLocked) -> RenderedEmail {
    let mut text = format!(
        "Too many password sign-ins to your account failed. \
         At {} (UTC), we locked password sign-in on unknown browsers until {} (UTC).\n\n\
         These items continue to operate:\n\n\
         - Password sign-in on a browser that you used before.\n\
         - Sign-in with an email link.\n\
         - Password reset.\n",
        m.occurred_at, m.locked_until
    );
    text.push_str("\nIf you did not try to sign in, we recommend that you change your password.\n");
    plain("Password sign-in to your account is locked", text)
}

/// The default text of an [`OrganizationInvitation`] message.
#[must_use]
pub fn organization_invitation(m: &OrganizationInvitation) -> RenderedEmail {
    let mut intro = String::new();
    match &m.inviter_name {
        Some(name) => {
            let _ = write!(intro, "{name} sent you an invitation");
        }
        None => intro.push_str("You got an invitation"),
    }
    let _ = write!(
        intro,
        " to the organization {}. Use this link to accept the invitation:",
        m.organization_name
    );
    let mut text = link_paragraph(&intro, &m.link, m.expires_at);
    text.push_str("\nIf you do not know this organization, you can ignore this message.\n");
    plain("An invitation to an organization", text)
}

/// The default text of a [`SetPasswordInvitation`] message.
#[must_use]
pub fn set_password_invitation(m: &SetPasswordInvitation) -> RenderedEmail {
    let text = link_paragraph(
        "An administrator made an account for you. Use this link to set your password:",
        &m.link,
        m.expires_at,
    );
    plain("Set the password of your new account", text)
}

/// The default text of an [`ApiKeyExpiring`] message.
#[must_use]
pub fn api_key_expiring(m: &ApiKeyExpiring) -> RenderedEmail {
    let text = format!(
        "Your API key {} ({}) expires at {} (UTC).\n\n\
         Make a new key before this time, and use it in place of the old key.\n",
        m.key_name, m.key_prefix, m.expires_at
    );
    plain("Your API key expires soon", text)
}

/// The default text of an [`ApiKeyCreated`] message.
#[must_use]
pub fn api_key_created(m: &ApiKeyCreated) -> RenderedEmail {
    let expiry = m.expires_at.map_or_else(
        || String::from("The key does not expire."),
        |at| format!("The key expires at {at} (UTC)."),
    );
    let text = format!(
        "A person created the API key {} ({}) in your account at {} (UTC).\n\n{expiry}\n\n\
         If you did not create this key, revoke it immediately and reset your password. \
         A new password does not stop an API key.\n",
        m.key_name, m.key_prefix, m.occurred_at
    );
    plain("An API key was created in your account", text)
}

/// The default text of a [`LinkedProviderChanged`] message.
#[must_use]
pub fn linked_provider_changed(m: &LinkedProviderChanged) -> RenderedEmail {
    let provider = &m.provider_name;
    let what = match m.change {
        LinkedProviderChange::Linked => format!(
            "The provider {provider} was linked to your account. \
             A sign-in with this provider now gives access to your account."
        ),
        LinkedProviderChange::Unlinked => {
            format!("The provider {provider} was unlinked from your account.")
        }
        _ => format!("The link of your account with the provider {provider} changed."),
    };
    let mut text = format!(
        "{what}\n\nThe change occurred at {} (UTC).\n",
        m.occurred_at
    );
    // OAC-5: a password reset does not unlink a provider. Thus the user must do the two steps.
    text.push_str(match m.change {
        LinkedProviderChange::Linked => {
            "\nIf you did not make this change, unlink the provider in your account and \
             reset your password immediately. A password reset does not unlink the provider.\n"
        }
        _ => {
            "\nIf you did not make this change, unlink each provider that you do not know and \
             reset your password immediately. A password reset does not unlink a provider.\n"
        }
    });
    plain("The linked providers of your account changed", text)
}

/// The default text of a [`PasskeyChanged`] message (PKY-9).
#[must_use]
pub fn passkey_changed(m: &PasskeyChanged) -> RenderedEmail {
    let passkey = &m.passkey_name;
    let what = match m.change {
        PasskeyAction::Added => format!(
            "The passkey \"{passkey}\" was added to your account. \
             The device of this passkey can now give access to your account."
        ),
        PasskeyAction::Deleted => {
            format!("The passkey \"{passkey}\" was deleted from your account.")
        }
        _ => format!("The passkey \"{passkey}\" of your account changed."),
    };
    let text = format!(
        "{what}\n\nThe change occurred at {} (UTC).\n\n\
         If you did not make this change, delete each passkey that you do not know and reset \
         your password immediately.\n",
        m.occurred_at
    );
    plain("The passkeys of your account changed", text)
}
