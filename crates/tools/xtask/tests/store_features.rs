//! The workspace tests run each store crate with the SQL of each feature on (STO-2).
//!
//! The dev-dependencies of this crate enable the cargo features. Thus `cargo xtask test
//! --workspace` tests the SQL of each feature. `cargo xtask test -p pqauth-store-postgres`
//! tests the store crate with the cargo features off.

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_credentials_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "credentials"));
    assert!(sqlite.iter().any(|m| m.namespace == "credentials"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_passwordless_and_two_factor_features() {
    for namespace in ["passwordless", "two_factor"] {
        let postgres = pqauth_store_postgres::MIGRATIONS;
        let sqlite = pqauth_store_sqlite::MIGRATIONS;
        assert!(postgres.iter().any(|m| m.namespace == namespace));
        assert!(sqlite.iter().any(|m| m.namespace == namespace));
    }
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_oauth_client_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "oauth_client"));
    assert!(sqlite.iter().any(|m| m.namespace == "oauth_client"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_tokens_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "tokens"));
    assert!(sqlite.iter().any(|m| m.namespace == "tokens"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_api_keys_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "api_keys"));
    assert!(sqlite.iter().any(|m| m.namespace == "api_keys"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_organizations_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "organizations"));
    assert!(sqlite.iter().any(|m| m.namespace == "organizations"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_admin_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "admin"));
    assert!(sqlite.iter().any(|m| m.namespace == "admin"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_oauth_provider_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "oauth_provider"));
    assert!(sqlite.iter().any(|m| m.namespace == "oauth_provider"));
}

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_passkeys_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "passkeys"));
    assert!(sqlite.iter().any(|m| m.namespace == "passkeys"));
}
