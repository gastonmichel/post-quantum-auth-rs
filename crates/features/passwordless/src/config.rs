//! The configuration of the passwordless feature (PWL-1, PWL-2, PWL-3).

use core::time::Duration;

/// The default lifetime of a challenge: 10 minutes (PWL-1).
pub(crate) const DEFAULT_LIFETIME: Duration = Duration::from_mins(10);

/// The shortest lifetime that the application can set: 5 minutes (PWL-1).
pub(crate) const MIN_LIFETIME: Duration = Duration::from_mins(5);

/// The longest lifetime that the application can set: 30 minutes (PWL-1).
pub(crate) const MAX_LIFETIME: Duration = Duration::from_mins(30);

/// The configuration of the passwordless feature.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PasswordlessConfig {
    /// The lifetime of the link and of the code (PWL-1). The default is 10 minutes. The
    /// builder refuses a value under 5 minutes or over 30 minutes.
    pub lifetime: Duration,
    /// `true` to send only a link (PWL-2). The default is `true`.
    ///
    /// The link completes the sign-in only in the browser that asked for it. With `false`,
    /// the message also has a six-digit code. The user types the code in the browser that
    /// asked for it. Then the builder gives a warning, because a phishing page can relay a
    /// typed code (SES-10).
    pub same_device: bool,
    /// `true` to create a user when an unknown address completes the challenge (PWL-3).
    /// The default is `false`: the server then sends no message to an unknown address.
    pub allow_sign_up: bool,
    /// The path of the application page that opens the sign-in link (PWL-2, API-6). The
    /// link adds the query `?token=`. The default is `/sign-in/email`.
    pub sign_in_page: String,
    /// The path of the application page that opens the step-up link (SES-5, API-6). The link
    /// adds the query `?token=`. The default is `/reauthenticate/email`.
    pub reauthentication_page: String,
    /// `true` to use an email code as the second factor of each user with no TOTP (TFA-6).
    /// The default is `false`.
    ///
    /// The sign-in gate then asks for the code after a password or a provider. The confirmation
    /// link of an unknown browser is also sufficient as the second factor. The code is weaker
    /// than TOTP, because a person who controls the mailbox gets it.
    pub second_factor: bool,
}

impl Default for PasswordlessConfig {
    fn default() -> Self {
        Self {
            lifetime: DEFAULT_LIFETIME,
            same_device: true,
            allow_sign_up: false,
            sign_in_page: String::from("/sign-in/email"),
            reauthentication_page: String::from("/reauthenticate/email"),
            second_factor: false,
        }
    }
}
