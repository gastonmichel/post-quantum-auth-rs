//! The command `admin create` on the memory store, with the fake ports (PLT-3, ADM-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_admin::{AdminConfig, AdminFeature, AuthAdmin as _};
use pqauth_cli::{CliError, Command};
use pqauth_core::Auth;
use pqauth_core::user::{User, UserStore as _};
use pqauth_testkit::{TestPorts, builder, fixtures, now_or_never};
use pqauth_types::{Email, Timestamp, UserId};

/// An `Auth` value on the memory store with the admin feature and one user.
fn auth(ports: &TestPorts) -> (Auth, UserId, Email) {
    let email = Email::new("ada@example.com");
    let at = Timestamp::from_unix_micros(1).unwrap();
    let user = User {
        id: fixtures::user_id(1),
        email: Some(email.clone()),
        email_verified_at: Some(at),
        name: None,
    };
    now_or_never(ports.store.create_user(&user, at))
        .unwrap()
        .unwrap();
    // The test has no two-factor feature. Thus the second factor of TFA-8 is off.
    let mut config = AdminConfig::default();
    config.require_second_factor = false;
    let auth = builder(ports)
        .unwrap()
        .feature(AdminFeature::new(config, ports.store.clone()))
        .build()
        .unwrap();
    (auth, user.id, email)
}

/// Runs `auth admin create <email>` and gives its output.
fn create(auth: &Auth, email: &str) -> Result<String, CliError> {
    let command = Command::parse(["auth", "admin", "create", email])
        .unwrap()
        .unwrap();
    let mut out = Vec::new();
    now_or_never(pqauth_cli::run_with(command, auth, None, &mut out)).unwrap()?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn plt_3_adm_4_admin_create_adds_the_role_admin_to_an_account_that_exists() {
    let ports = TestPorts::new();
    let (auth, user, email) = auth(&ports);
    for _ in 0..2 {
        let text = create(&auth, email.as_str()).unwrap();
        assert_eq!(text, "the account has the role admin\n");
        let shown = now_or_never(auth.admin().get(user)).unwrap().unwrap();
        assert_eq!(shown.user.roles, ["admin"]);
    }
}

#[test]
fn adm_4_admin_create_refuses_an_address_that_is_not_verified() {
    let ports = TestPorts::new();
    let (auth, _, _) = auth(&ports);
    let user = fixtures::user_id(2);
    ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("eve@example.com")),
        email_verified_at: None,
        name: None,
    });
    let error = create(&auth, "eve@example.com").unwrap_err();
    assert!(matches!(error, CliError::AddressNotVerified), "{error:?}");
    let text = error.to_string();
    assert!(text.contains("the address is not verified"), "{text}");
    assert!(!text.contains("eve@example.com"), "{text}");
    let shown = now_or_never(auth.admin().get(user)).unwrap().unwrap();
    assert_eq!(shown.user.roles, Vec::<String>::new());
}

#[test]
fn plt_3_adm_4_admin_create_for_an_unknown_address_is_not_available_yet() {
    let ports = TestPorts::new();
    let (auth, user, _) = auth(&ports);
    let error = create(&auth, "unknown@example.com").unwrap_err();
    assert!(
        matches!(error, CliError::NotAvailable("admin create")),
        "{error:?}"
    );
    let text = error.to_string();
    assert!(text.contains("not available"), "{text}");
    assert!(text.contains("no account has this address"), "{text}");
    assert!(!text.contains("unknown@example.com"), "{text}");
    let shown = now_or_never(auth.admin().get(user)).unwrap().unwrap();
    assert_eq!(shown.user.roles, Vec::<String>::new());
}

#[test]
fn plt_3_adm_4_admin_create_is_not_available_with_no_admin_feature() {
    let ports = TestPorts::new();
    let auth = builder(&ports).unwrap().build().unwrap();
    let error = create(&auth, "ada@example.com").unwrap_err();
    assert!(matches!(error, CliError::NoAdministrators), "{error:?}");
    assert!(error.to_string().contains("no admin feature"), "{error}");
}
