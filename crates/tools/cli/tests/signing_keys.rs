//! The commands of the signing keys on the memory store, with the fake ports (PLT-3, TOK-2,
//! TOK-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_cli::{CliError, Command};
use pqauth_core::{Auth, ErrorCode};
use pqauth_testkit::{TestPorts, builder, now_or_never};
use pqauth_tokens::{
    Audience, AuthTokens as _, SigningKeyInfo, SigningKeyState, TokensConfig, TokensFeature,
};

/// An `Auth` value on the memory store with the tokens feature.
fn auth(ports: &TestPorts) -> Auth {
    let config = TokensConfig::new([Audience::new("https://api.example.com")]);
    builder(ports)
        .unwrap()
        .feature(TokensFeature::new(config, ports.store.clone()))
        .build()
        .unwrap()
}

/// Parses `words` after the prefix, runs the command, and gives its output.
fn run(auth: &Auth, words: &[&str]) -> Result<String, CliError> {
    let args = ["auth", "keys"].iter().chain(words);
    let command = Command::parse(args.copied()).unwrap().unwrap();
    let mut out = Vec::new();
    now_or_never(pqauth_cli::run_with(command, auth, None, &mut out)).unwrap()?;
    Ok(String::from_utf8(out).unwrap())
}

fn keys(auth: &Auth) -> Vec<SigningKeyInfo> {
    now_or_never(auth.tokens().keys()).unwrap().unwrap()
}

#[test]
fn plt_3_tok_2_keys_rotate_prints_the_new_key_and_the_time_of_its_start() {
    let ports = TestPorts::new();
    let auth = auth(&ports);
    let text = run(&auth, &["rotate"]).unwrap();
    let first = &keys(&auth)[0];
    assert_eq!(first.state, SigningKeyState::Active);
    let expected = format!(
        "signing key {}: active, signs from {}\n",
        first.kid, first.activate_at
    );
    assert_eq!(text, expected);

    ports.clock.advance(Duration::from_secs(1));
    let text = run(&auth, &["rotate"]).unwrap();
    let next = &keys(&auth)[1];
    assert_eq!(next.state, SigningKeyState::Published);
    let expected = format!(
        "signing key {}: published, signs from {}\n",
        next.kid, next.activate_at
    );
    assert_eq!(text, expected);
}

#[test]
fn plt_3_tok_5_keys_list_prints_the_signing_keys_and_the_size_of_a_sample_token() {
    let ports = TestPorts::new();
    let auth = auth(&ports);
    run(&auth, &["rotate"]).unwrap();
    let key = &keys(&auth)[0];
    let size = now_or_never(auth.tokens().sample_token_len())
        .unwrap()
        .unwrap();
    assert!(size > 4_800, "{size}");
    let text = run(&auth, &["list"]).unwrap();
    let expected = format!(
        "version 1 (current)\nsigning key {}: active, signs from {}\n\
         sample access token: {size} bytes\n",
        key.kid, key.activate_at
    );
    assert_eq!(text, expected);
}

#[test]
fn plt_3_tok_2_keys_revoke_retires_the_key_at_once() {
    let ports = TestPorts::new();
    let auth = auth(&ports);
    run(&auth, &["rotate"]).unwrap();
    let kid = keys(&auth)[0].kid.clone();
    let text = run(&auth, &["revoke", &kid]).unwrap();
    assert_eq!(text, format!("revoked signing key {kid}\n"));
    assert_eq!(keys(&auth)[0].state, SigningKeyState::Retired);
    let text = run(&auth, &["list"]).unwrap();
    let revoked = format!("signing key {kid}: retired, stopped at ");
    assert!(text.contains(&revoked), "{text}");

    let unknown = "A".repeat(43);
    let error = run(&auth, &["revoke", &unknown]).unwrap_err();
    let CliError::Auth(error) = error else {
        panic!("{error:?}");
    };
    assert_eq!(error.code(), ErrorCode::NotFound);
}

#[test]
fn plt_3_tok_2_the_signing_key_commands_are_not_available_with_no_tokens_feature() {
    let ports = TestPorts::new();
    let auth = builder(&ports).unwrap().build().unwrap();
    let kid = "A".repeat(43);
    for words in [&["rotate"][..], &["revoke", &kid][..]] {
        let error = run(&auth, words).unwrap_err();
        assert!(matches!(error, CliError::NoSigningKeys), "{error:?}");
        assert!(error.to_string().contains("not available"), "{error}");
    }
}

#[test]
fn plt_3_cry_3_keys_status_counts_the_sealed_seeds() {
    let ports = TestPorts::new();
    let auth = auth(&ports);
    run(&auth, &["rotate"]).unwrap();
    let text = run(&auth, &["status"]).unwrap();
    assert_eq!(text, "version 1 (current): 1 row\n");
}
