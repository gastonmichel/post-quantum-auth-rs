//! The configuration of the two-factor feature (TFA-3, TFA-8, PKY-12).

/// The configuration of the two-factor feature.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TwoFactorConfig {
    /// The name of the service in the `otpauth://` URI: the `issuer` parameter and the
    /// start of the label (TFA-3). An authenticator application shows it.
    pub issuer: String,
    /// `true` if a second factor is necessary for each user (TFA-8). The default is `false`.
    ///
    /// A user with no second factor must then enroll TOTP at the next sign-in, before the server
    /// gives a session. If the application enabled the email code (TFA-6), an email code or a
    /// confirmation link satisfies the rule after a password or a provider. The setting does
    /// not end a session that exists.
    pub required_for_all: bool,
    /// `true` if a TOTP code and an email code are not a second factor for a user who has a
    /// passkey and an active second factor (PKY-8, PKY-12). The default is `false`.
    ///
    /// The gate then offers only the passkey and a recovery code, and the step-up list has no
    /// code. A recovery code always operates. The setting does not apply after a sign-in with a
    /// passkey. It needs the verifier of the passkeys feature, else `build` fails.
    pub refuse_codes_with_passkey: bool,
}

impl Default for TwoFactorConfig {
    fn default() -> Self {
        Self {
            issuer: String::from("pqauth"),
            required_for_all: false,
            refuse_codes_with_passkey: false,
        }
    }
}
