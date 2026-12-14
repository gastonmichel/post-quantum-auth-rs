//! The keys commands on the memory store, with the fake clock and the fake entropy
//! source (PLT-3, CRY-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io;
use std::sync::Arc;

use pqauth_cli::{CliError, Command};
use pqauth_core::contracts::{Contracts, KeyUse};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::{BoxFuture, Entropy, EntropyError};
use pqauth_core::route::Route;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode, Keyring, RootKey};
use pqauth_testkit::{FakeEntropy, TestPorts, builder, fixtures, now_or_never};

/// The text of the root key that the fake entropy source with `seed` makes.
fn expected_key(seed: u64) -> String {
    pqauth_crypto::generate_root_key(&FakeEntropy::with_seed(seed))
        .unwrap()
        .expose_secret()
        .clone()
}

#[test]
fn plt_3_cry_3_keys_generate_root_prints_a_new_root_key_that_the_key_ring_accepts() {
    let mut out = Vec::new();
    pqauth_cli::generate_root_key_to(&FakeEntropy::with_seed(fixtures::SEED), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text, format!("{}\n", expected_key(fixtures::SEED)));
    let key = text.trim_end();
    assert!(Keyring::new([RootKey::from_base64url(1, key).unwrap()]).is_ok());
}

/// An `Auth` value on the memory store with the root key versions 1, 2 and 4.
fn auth(ports: &TestPorts) -> Auth {
    let keyring =
        Keyring::new([1_u8, 2, 4].map(|v| (u32::from(v), pqauth_types::Secret::new(vec![v; 32]))))
            .unwrap();
    builder(ports).unwrap().keyring(keyring).build().unwrap()
}

/// Runs `command` and gives its output.
fn run(auth: &Auth, command: Command) -> Result<String, CliError> {
    let mut out = Vec::new();
    now_or_never(pqauth_cli::run_with(command, auth, None, &mut out)).unwrap()?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn plt_3_cry_3_keys_list_prints_each_root_key_version_and_the_current_version() {
    let ports = TestPorts::new();
    let text = run(&auth(&ports), Command::ListKeys).unwrap();
    assert_eq!(text, "version 1\nversion 2\nversion 4 (current)\n");
}

#[test]
fn plt_3_cry_3_keys_status_prints_the_count_of_rows_for_each_root_key_version() {
    let ports = TestPorts::new();
    let text = run(&auth(&ports), Command::KeyStatus).unwrap();
    assert_eq!(
        text,
        "version 1: 0 rows\nversion 2: 0 rows\nversion 4 (current): 0 rows\n"
    );
}

#[test]
fn plt_3_cry_3_the_keys_commands_print_no_key_bytes() {
    let ports = TestPorts::new();
    let auth = auth(&ports);
    for command in [Command::ListKeys, Command::KeyStatus] {
        let text = run(&auth, command).unwrap();
        // The root keys are 32 bytes of 0x01, 0x02 and 0x04: "AQEB", "AgIC" and "BAQE" in base64url.
        for key in ["AQEB", "AgIC", "BAQE", "0101", "0202", "0404"] {
            assert!(!text.contains(key), "{text}");
        }
    }
}

#[test]
fn plt_3_keys_generate_root_through_run_uses_the_entropy_port_of_auth() {
    let ports = TestPorts::new();
    let text = run(&auth(&ports), Command::GenerateRootKey).unwrap();
    assert_eq!(text, format!("{}\n", expected_key(fixtures::SEED)));
}

#[test]
fn plt_3_sto_7_migrate_without_the_migrations_of_a_store_is_an_error() {
    let ports = TestPorts::new();
    for plan in [false, true] {
        let error = run(&auth(&ports), Command::Migrate { plan }).unwrap_err();
        assert!(matches!(error, CliError::NoMigrations), "{error:?}");
    }
}

/// An entropy source that always fails.
struct FailingEntropy;

impl Entropy for FailingEntropy {
    fn fill(&self, _dest: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError)
    }
}

/// A writer that accepts no byte.
struct FailingWriter;

impl io::Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("the output is closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("the output is closed"))
    }
}

#[test]
fn plt_3_cry_3_keys_generate_root_fails_and_prints_nothing_when_the_entropy_source_fails() {
    let mut out = Vec::new();
    let error = pqauth_cli::generate_root_key_to(&FailingEntropy, &mut out).unwrap_err();
    assert!(matches!(error, CliError::Entropy), "{error:?}");
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn plt_3_cry_3_keys_generate_root_fails_without_the_key_when_the_output_fails() {
    let key = expected_key(fixtures::SEED);
    let entropy = FakeEntropy::with_seed(fixtures::SEED);
    let error = pqauth_cli::generate_root_key_to(&entropy, &mut FailingWriter).unwrap_err();
    assert!(matches!(error, CliError::Output(_)), "{error:?}");
    assert!(!error.to_string().contains(&key), "{error}");
    assert!(!format!("{error:?}").contains(&key), "{error:?}");
}

#[test]
fn plt_3_cry_3_the_keys_commands_fail_when_the_output_fails() {
    let ports = TestPorts::new();
    let auth = auth(&ports);
    for command in [Command::ListKeys, Command::KeyStatus] {
        let result = now_or_never(pqauth_cli::run_with(
            command,
            &auth,
            None,
            &mut FailingWriter,
        ));
        let error = result.unwrap().unwrap_err();
        assert!(matches!(error, CliError::Output(_)), "{error:?}");
    }
}

/// A key use that always fails.
struct FailingKeyUse;

impl KeyUse for FailingKeyUse {
    fn count<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _version: u32,
    ) -> BoxFuture<'a, Result<u64, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::Internal)) })
    }
}

/// A feature that registers a key use that always fails.
struct FailingFeature;

impl Feature for FailingFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.key_use(Arc::new(FailingKeyUse));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn plt_3_cry_3_keys_status_fails_and_prints_no_row_when_a_key_use_fails() {
    let ports = TestPorts::new();
    let auth = builder(&ports)
        .unwrap()
        .keyring(fixtures::keyring())
        .feature(FailingFeature)
        .build()
        .unwrap();
    let mut out = Vec::new();
    let result = now_or_never(pqauth_cli::run_with(
        Command::KeyStatus,
        &auth,
        None,
        &mut out,
    ));
    let error = result.unwrap().unwrap_err();
    assert!(matches!(error, CliError::Auth(_)), "{error:?}");
    assert!(out.is_empty(), "{out:?}");
}
