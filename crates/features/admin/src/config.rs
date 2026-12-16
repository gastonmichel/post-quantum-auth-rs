//! The configuration of the admin feature (ADM-1, ARC-10, TFA-8).

use pqauth_access::AccessControl;
use pqauth_core::contracts::FactorKind;
use pqauth_core::feature::FeatureId;
use pqauth_core::{ConfigProblem, ConfigWarning};

use crate::store::ADMIN;

/// The configuration of the admin feature.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AdminConfig {
    /// The resources and the global roles (ACC-1). The role `admin` must exist.
    ///
    /// The default is [`AccessControl::for_administrators`]: one role, `admin`, with each
    /// permission. Do not use the value of the organizations here.
    pub access: AccessControl,
    /// Permits a session with a classical method, for example a provider sign-in (SES-4). The
    /// default is `false`.
    pub accept_classical: bool,
    /// Makes a second factor necessary for each user with a global role (TFA-8). The default is
    /// `true`. With `false`, the builder gives a warning, and one stolen factor opens the admin
    /// routes.
    pub require_second_factor: bool,
    /// Accepts an email code as the second factor of an administrator (TFA-8). The default is
    /// `false`. With `true`, the builder gives a warning: a person who controls the mailbox can
    /// also reset the password.
    pub accept_email_code: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            access: AccessControl::for_administrators(),
            accept_classical: false,
            require_second_factor: true,
            accept_email_code: false,
        }
    }
}

impl AdminConfig {
    /// Gives each problem of the values (ARC-10).
    pub(crate) fn problems(&self) -> Vec<ConfigProblem> {
        // ADM-4: the command `admin create` gives this role.
        if self.access.grant_permissions([ADMIN]).is_ok() {
            return Vec::new();
        }
        vec![ConfigProblem::SettingOutOfRange {
            feature: FeatureId::Admin,
            setting: "access",
        }]
    }

    /// Gives each factor that a feature of the builder must verify (TFA-8).
    pub(crate) fn factors(&self) -> Vec<FactorKind> {
        let mut factors = Vec::new();
        if self.require_second_factor {
            factors.push(FactorKind::Totp);
        }
        if self.accept_email_code {
            factors.push(FactorKind::EmailCode);
        }
        factors
    }

    /// Gives each warning of TFA-8.
    pub(crate) fn warnings(&self) -> Vec<ConfigWarning> {
        let mut warnings = Vec::new();
        if !self.require_second_factor {
            warnings.push(ConfigWarning::AdministratorsWithoutSecondFactor);
        }
        if self.accept_email_code {
            warnings.push(ConfigWarning::AdministratorEmailCode);
        }
        warnings
    }
}
