//! The command `admin create` on the memory store, with the fake ports (PLT-3, ADM-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_admin::{AdminConfig, AdminFeature, AuthAdmin as _, UserQuery};
use pqauth_cli::{CliError, Command};
use pqauth_core::Auth;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::users::SignUpMode;
use pqauth_credentials::{Credentials, CredentialsConfig};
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
fn plt_3_adm_4_admin_create_for_an_unknown_address_creates_the_user() {
    let ports = TestPorts::new();
    // The test has no credentials feature. Thus the output must say that no message was sent.
    let (auth, _, _) = auth(&ports);
    let text = create(&auth, "unknown@example.com").unwrap();
    assert!(text.contains("created the account"), "{text}");
    assert!(text.contains("no message was sent"), "{text}");
    assert!(!text.contains("unknown@example.com"), "{text}");
    assert_eq!(administrators(&auth), 1);
    assert_eq!(ports.outbox.messages().len(), 0);
}

#[test]
fn adm_4_arc_13_admin_create_sends_the_link_also_with_a_closed_sign_up_mode() {
    let ports = TestPorts::new();
    let mut config = AdminConfig::default();
    config.require_second_factor = false;
    let auth = builder(&ports)
        .unwrap()
        .sign_up_mode(SignUpMode::Closed)
        .no_breach_check()
        .feature(AdminFeature::new(config, ports.store.clone()))
        .feature(Credentials::new(
            CredentialsConfig::default(),
            ports.store.clone(),
        ))
        .build()
        .unwrap();
    let text = create(&auth, "first@example.com").unwrap();
    assert!(text.contains("sent the link"), "{text}");
    assert!(!text.contains("no message"), "{text}");
    assert_eq!(administrators(&auth), 1);
    // The command waits for the mailer. No task stays for a process that stops.
    let messages = ports.outbox.messages();
    let [OutboundEmail::SetPasswordInvitation(mail)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(mail.to.as_str(), "first@example.com");
    let (_, token) = mail.link.split_once("?token=").unwrap();
    assert!(!text.contains(token));
}

#[test]
fn plt_3_adm_4_admin_create_run_again_says_that_it_sent_the_link_again() {
    let ports = TestPorts::new();
    let mut config = AdminConfig::default();
    config.require_second_factor = false;
    let auth = builder(&ports)
        .unwrap()
        .no_breach_check()
        .feature(AdminFeature::new(config, ports.store.clone()))
        .feature(Credentials::new(
            CredentialsConfig::default(),
            ports.store.clone(),
        ))
        .build()
        .unwrap();
    create(&auth, "first@example.com").unwrap();
    let text = create(&auth, "first@example.com").unwrap();
    assert!(text.contains("the account has the role admin"), "{text}");
    assert!(text.contains("sent the link"), "{text}");
    assert!(text.contains("again"), "{text}");
    assert!(!text.contains("first@example.com"), "{text}");
    assert_eq!(administrators(&auth), 1);
    assert_eq!(ports.outbox.messages().len(), 2);
}

/// Gives the count of the users with the role `admin`.
fn administrators(auth: &Auth) -> u64 {
    let query = UserQuery {
        role: Some(String::from("admin")),
        ..UserQuery::default()
    };
    now_or_never(auth.admin().count(&query)).unwrap().unwrap()
}

#[test]
fn adm_4_admin_create_refuses_the_address_of_a_deleted_account() {
    let ports = TestPorts::new();
    let (auth, user, email) = auth(&ports);
    now_or_never(auth.users().delete(user)).unwrap().unwrap();
    let error = create(&auth, email.as_str()).unwrap_err();
    assert!(matches!(error, CliError::AccountDeleted), "{error:?}");
    let text = error.to_string();
    assert!(
        text.contains("a deleted account has this address"),
        "{text}"
    );
    assert!(!text.contains("ada@example.com"), "{text}");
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
