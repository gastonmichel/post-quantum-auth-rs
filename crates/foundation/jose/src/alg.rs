//! The closed set of JWS algorithms (CRY-8).

/// A JWS algorithm that this crate accepts.
///
/// The enum is closed and has only ML-DSA variants (CRY-8). The crate cannot
/// parse `none`, `HS*`, `RS*`, `PS*`, `ES*` or `EdDSA`. Thus an
/// algorithm-confusion attack has no target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    /// Pure ML-DSA-65 with the empty context string (RFC 9964).
    MlDsa65,
}

impl Alg {
    /// Gives the registered name of the algorithm (RFC 9964).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    /// Gives the algorithm of a registered name. The comparison is exact.
    ///
    /// Returns `None` for each other name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-65" => Some(Self::MlDsa65),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Alg;

    #[test]
    fn cry_8_the_name_of_ml_dsa_65_is_the_registered_name() {
        assert_eq!(Alg::MlDsa65.name(), "ML-DSA-65");
        assert_eq!(Alg::from_name("ML-DSA-65"), Some(Alg::MlDsa65));
    }

    #[test]
    fn cry_8_the_parser_refuses_classical_and_other_algorithms() {
        for name in [
            "none",
            "None",
            "NONE",
            "HS256",
            "HS384",
            "HS512",
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
            "ES256",
            "ES256K",
            "ES384",
            "ES512",
            "EdDSA",
            "Ed25519",
            "Ed448",
            "ML-DSA-44",
            "ML-DSA-87",
            "ml-dsa-65",
            "ML-DSA-65 ",
            " ML-DSA-65",
            "ML_DSA_65",
            "ML-DSA-65\0",
            "",
        ] {
            assert_eq!(Alg::from_name(name), None, "{name:?}");
        }
    }
}
