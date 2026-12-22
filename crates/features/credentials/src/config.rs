//! The configuration of the credentials feature (CRD-1, CRD-2, CRD-4, CRD-6, CRD-7).

use pqauth_crypto::password::Argon2Params;

use crate::policy::PasswordPolicy;

/// The configuration of the credentials feature.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CredentialsConfig {
    /// The password policy (CRD-2).
    pub policy: PasswordPolicy,
    /// The Argon2id parameters of a new password hash (CRY-9).
    pub argon2: Argon2Params,
    /// The path of the application page that opens the verification link (CRD-4, API-6).
    /// The link adds the query `?token=`.
    pub verify_page: String,
    /// The path of the sign-in page of the application. The messages `AccountExists`
    /// (CRD-1) and `PasswordResetUnavailable` (CRD-5) link to it.
    pub sign_in_page: String,
    /// The path of the application page that opens a link of an email change (CRD-6,
    /// API-6). The link adds the query `?token=`.
    pub email_change_page: String,
    /// `true` to sign the user in after the verification, in the browser that signed
    /// up (CRD-4). The default is `true`.
    pub auto_sign_in: bool,
    /// `true` to reject a password when the breach checker fails (CRD-7). The default
    /// is `false`: a failure of the checker does not reject a password.
    pub reject_on_breach_check_failure: bool,
}

impl Default for CredentialsConfig {
    fn default() -> Self {
        Self {
            policy: PasswordPolicy::default(),
            argon2: Argon2Params::default(),
            verify_page: String::from("/verify-email"),
            sign_in_page: String::from("/sign-in"),
            email_change_page: String::from("/email-change"),
            auto_sign_in: true,
            reject_on_breach_check_failure: false,
        }
    }
}
