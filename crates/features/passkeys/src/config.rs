//! The configuration of the passkeys and its check at the start (PKY-9).

use std::sync::Arc;

use pqauth_codec::base64url;
use pqauth_codec::origin::Origin;
use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_core::ports::ForeignVerifier;

use crate::store::DEFAULT_MAX_PASSKEYS;

/// The prefix of the origin of an Android application (PKY-9).
const ANDROID_PREFIX: &str = "android:apk-key-hash:";

/// The setting for user verification (PKY-4, PKY-9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserVerification {
    /// The authenticator verifies the user if it can. This is the default.
    #[default]
    Preferred,
    /// The server refuses a registration with no user verification.
    Required,
}

impl UserVerification {
    /// The value of `userVerification` in the options of WebAuthn.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preferred => "preferred",
            Self::Required => "required",
        }
    }
}

/// The configuration of the passkeys (PKY-9).
///
/// Make it with [`PasskeysConfig::new`]. The relying-party id and the origins have defaults
/// from the base URL of the application.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PasskeysConfig {
    /// The name of the relying party, which the authenticator shows. It is necessary.
    pub rp_name: String,
    /// The relying-party id: a domain name in lowercase letters. The default is the host of the
    /// base URL.
    ///
    /// If the pages of the application have a different host, set this value and
    /// [`PasskeysConfig::origins`].
    pub rp_id: Option<String>,
    /// The permitted origins, each one in its exact text form. The default list has only the
    /// origin of the base URL.
    ///
    /// An origin has `https`, and its host is the relying-party id or a subdomain of it. An
    /// origin with `http` is permitted only for `localhost`. The origin of an Android
    /// application is `android:apk-key-hash:` and the base64url SHA-256 digest of its key.
    pub origins: Option<Vec<String>>,
    /// The setting for user verification. The default is preferred.
    pub user_verification: UserVerification,
    /// The maximum count of passkeys of one user. The default is 50 (PKY-4).
    pub max_passkeys: u32,
    /// `true` to let a sign-in continue when the signature counter goes backward (PKY-10). The
    /// server then keeps the stored counter. The default is `false`: the sign-in fails with
    /// `invalid_credentials`. In both cases, the server emits `passkey_clone_suspected`.
    ///
    /// Do not enable this setting without a reason. A counter that goes backward can show a
    /// copy of the passkey.
    pub permit_backward_counter: bool,
    /// `true` to let a person sign up with a passkey and no password (PKY-13). The default is
    /// `false`: the routes below `/v1/sign-up/passkey` give `404`.
    ///
    /// The setting must have the credentials feature, because that feature sends the link of the
    /// sign-up. Without it, the server does not start.
    pub sign_up_with_passkey: bool,
    /// The verifier of the classical passkeys, ES256 and Ed25519 (PKY-14). The default is
    /// `None`: the server accepts only ML-DSA passkeys.
    ///
    /// The cargo feature `interop-classical-webauthn` of the facade supplies the verifier. The
    /// application must also set it here. Thus a cargo feature that a different crate enables
    /// changes nothing. With the verifier, the server gives a warning at the start.
    ///
    /// A classical passkey is only a second factor. It never signs in alone (PKY-8).
    pub classical_verifier: Option<Arc<dyn ForeignVerifier>>,
}

impl PasskeysConfig {
    /// Makes a configuration with the name of the relying party and the defaults.
    pub fn new(rp_name: impl Into<String>) -> Self {
        Self {
            rp_name: rp_name.into(),
            rp_id: None,
            origins: None,
            user_verification: UserVerification::default(),
            max_passkeys: DEFAULT_MAX_PASSKEYS,
            permit_backward_counter: false,
            sign_up_with_passkey: false,
            classical_verifier: None,
        }
    }
}

/// The relying party after the defaults from the base URL.
#[derive(Debug, Clone)]
pub(crate) struct RelyingParty {
    pub(crate) name: String,
    pub(crate) id: String,
    pub(crate) origins: Vec<String>,
}

impl RelyingParty {
    /// Applies the defaults of `config` from `base_url`.
    pub(crate) fn of(config: &PasskeysConfig, base_url: &Origin) -> Self {
        let id = config
            .rp_id
            .clone()
            .unwrap_or_else(|| host(base_url.as_str()).unwrap_or_default().to_owned());
        let origins = config
            .origins
            .clone()
            .unwrap_or_else(|| vec![base_url.as_str().to_owned()]);
        Self {
            name: config.rp_name.clone(),
            id,
            origins,
        }
    }
}

/// Gives each problem of the configuration (ARC-10, PKY-9).
pub(crate) fn problems(config: &PasskeysConfig, party: &RelyingParty) -> Vec<ConfigProblem> {
    let mut settings = Vec::new();
    let name = &config.rp_name;
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        settings.push("rp_name");
    }
    let id_fits = is_domain_name(&party.id);
    if !id_fits {
        settings.push("rp_id");
    }
    let origins = &party.origins;
    if origins.is_empty() || !origins.iter().all(|o| origin_fits(o, &party.id)) {
        settings.push("origins");
    }
    if config.max_passkeys == 0 {
        settings.push("max_passkeys");
    }
    settings
        .into_iter()
        .map(|setting| ConfigProblem::SettingOutOfRange {
            feature: FeatureId::Passkeys,
            setting,
        })
        .collect()
}

/// Gives the host of the text of an origin, without the scheme and the port.
fn host(origin: &str) -> Option<&str> {
    let (_, authority) = origin.split_once("://")?;
    Some(authority.split(':').next().unwrap_or(authority))
}

/// Gives `true` if `id` is a domain name in lowercase letters. An IP address is not a domain
/// name: the last label of a domain name is not only digits.
fn is_domain_name(id: &str) -> bool {
    let labels: Vec<&str> = id.split('.').collect();
    let label_fits = |label: &&str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let numeric = labels
        .last()
        .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()));
    id.len() <= 253 && labels.iter().all(label_fits) && !numeric
}

/// Gives `true` if `text` is a permitted origin for the relying-party id `id` (PKY-9).
fn origin_fits(text: &str, id: &str) -> bool {
    if let Some(digest) = text.strip_prefix(ANDROID_PREFIX) {
        return base64url::decode(digest).is_ok_and(|bytes| bytes.len() == 32);
    }
    if Origin::parse(text).is_err() {
        return false;
    }
    let Some(host) = host(text) else {
        return false;
    };
    let under_id = host == id
        || host
            .strip_suffix(id)
            .is_some_and(|rest| rest.ends_with('.'));
    let secure = text.starts_with("https://") || host == "localhost";
    under_id && secure
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_URL: &str = "https://app.example";

    fn settings(config: &PasskeysConfig) -> Vec<&'static str> {
        let base = Origin::parse(BASE_URL).unwrap();
        settings_at(config, &base)
    }

    fn settings_at(config: &PasskeysConfig, base: &Origin) -> Vec<&'static str> {
        let party = RelyingParty::of(config, base);
        problems(config, &party)
            .into_iter()
            .map(|problem| match problem {
                ConfigProblem::SettingOutOfRange {
                    feature: FeatureId::Passkeys,
                    setting,
                } => setting,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn with(change: impl FnOnce(&mut PasskeysConfig)) -> Vec<&'static str> {
        let mut config = PasskeysConfig::new("Example");
        change(&mut config);
        settings(&config)
    }

    #[test]
    fn pky_9_the_defaults_come_from_the_base_url() {
        let config = PasskeysConfig::new("Example");
        let party = RelyingParty::of(&config, &Origin::parse(BASE_URL).unwrap());
        assert_eq!(party.id, "app.example");
        assert_eq!(party.origins, ["https://app.example"]);
        assert_eq!(party.name, "Example");
        assert_eq!(config.user_verification, UserVerification::Preferred);
        assert_eq!(config.max_passkeys, 50);
        assert_eq!(settings(&config), [""; 0]);
        let port = Origin::parse("https://app.example:8443").unwrap();
        let party = RelyingParty::of(&config, &port);
        assert_eq!(party.id, "app.example");
        assert_eq!(party.origins, ["https://app.example:8443"]);
    }

    #[test]
    fn pky_9_the_application_gives_the_relying_party_name() {
        assert_eq!(with(|c| c.rp_name = String::new()), ["rp_name"]);
        assert_eq!(with(|c| c.rp_name = " ".to_owned()), ["rp_name"]);
        assert_eq!(with(|c| c.rp_name = "A\nB".to_owned()), ["rp_name"]);
    }

    #[test]
    fn pky_9_the_id_must_be_a_domain_name_in_lowercase_letters() {
        let id = |id: &str| {
            let id = id.to_owned();
            with(move |c| {
                c.rp_id = Some(id);
                c.origins = Some(vec!["https://example.org".to_owned()]);
            })
        };
        assert_eq!(id("example.org"), [""; 0]);
        for wrong in [
            "",
            "Example.org",
            "example.org.",
            ".example.org",
            "exa mple.org",
            "-a.example.org",
            "a-.example.org",
            "example..org",
            "192.0.2.1",
            "1",
            "[::1]",
            "::1",
            "example.org:443",
            "https://example.org",
            "exämple.org",
        ] {
            assert!(id(wrong).contains(&"rp_id"), "{wrong}");
        }
        let long = format!("{}.org", "a".repeat(64));
        assert!(id(&long).contains(&"rp_id"));
    }

    #[test]
    fn pky_9_a_base_url_with_an_ip_address_gives_no_default_id() {
        let config = PasskeysConfig::new("Example");
        let base = Origin::parse("https://192.0.2.1").unwrap();
        assert_eq!(settings_at(&config, &base), ["rp_id"]);
    }

    #[test]
    fn pky_9_the_server_does_not_start_with_an_empty_list_of_origins() {
        assert_eq!(with(|c| c.origins = Some(Vec::new())), ["origins"]);
    }

    #[test]
    fn pky_9_each_origin_has_https_and_a_host_under_the_id() {
        let origins = |origins: &[&str]| {
            let origins = origins.iter().map(|o| (*o).to_owned()).collect();
            with(move |c| {
                c.rp_id = Some("example.org".to_owned());
                c.origins = Some(origins);
            })
        };
        assert_eq!(
            origins(&[
                "https://example.org",
                "https://login.example.org",
                "https://a.b.example.org:8443",
            ]),
            [""; 0]
        );
        for wrong in [
            "http://example.org",
            "https://badexample.org",
            "https://example.org.evil.test",
            "https://example.com",
            "https://example.org/",
            "https://EXAMPLE.org",
            "https://example.org:443",
            "example.org",
            "",
        ] {
            assert_eq!(origins(&[wrong]), ["origins"], "{wrong}");
        }
    }

    #[test]
    fn pky_9_an_origin_with_http_is_permitted_only_for_localhost() {
        let local = with(|c| {
            c.rp_id = Some("localhost".to_owned());
            c.origins = Some(vec!["http://localhost:3000".to_owned()]);
        });
        assert_eq!(local, [""; 0]);
        let base = Origin::parse("http://localhost:3000").unwrap();
        assert_eq!(settings_at(&PasskeysConfig::new("Example"), &base), [""; 0]);
        let other = with(|c| {
            c.rp_id = Some("example.localhost".to_owned());
            c.origins = Some(vec!["http://a.example.localhost".to_owned()]);
        });
        assert_eq!(other, ["origins"]);
    }

    #[test]
    fn pky_9_the_origin_of_an_android_application_is_permitted() {
        let digest = base64url::encode(&[7; 32]);
        let android = format!("android:apk-key-hash:{digest}");
        let origins = vec!["https://app.example".to_owned(), android];
        assert_eq!(with(|c| c.origins = Some(origins)), [""; 0]);
        for wrong in [
            "android:apk-key-hash:".to_owned(),
            format!("android:apk-key-hash:{}", base64url::encode(&[7; 31])),
            format!("android:apk-key-hash:{digest}="),
            format!("android:apk-key-hash: {digest}"),
        ] {
            assert_eq!(with(|c| c.origins = Some(vec![wrong])), ["origins"]);
        }
    }

    #[test]
    fn pky_4_the_maximum_count_of_passkeys_is_not_zero() {
        assert_eq!(with(|c| c.max_passkeys = 0), ["max_passkeys"]);
        assert_eq!(with(|c| c.max_passkeys = 1), [""; 0]);
    }

    #[test]
    fn pky_9_user_verification_is_preferred_or_required() {
        assert_eq!(UserVerification::Preferred.as_str(), "preferred");
        assert_eq!(UserVerification::Required.as_str(), "required");
    }
}
