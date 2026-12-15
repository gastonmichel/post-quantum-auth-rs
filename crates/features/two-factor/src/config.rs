//! The configuration of the two-factor feature (TFA-3).

/// The configuration of the two-factor feature.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TwoFactorConfig {
    /// The name of the service in the `otpauth://` URI: the `issuer` parameter and the
    /// start of the label (TFA-3). An authenticator application shows it.
    pub issuer: String,
}

impl Default for TwoFactorConfig {
    fn default() -> Self {
        Self {
            issuer: String::from("pqauth"),
        }
    }
}
