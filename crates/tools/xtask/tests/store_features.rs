//! The workspace tests run each store crate with the credentials feature on (STO-2).
//!
//! The dev-dependencies of this crate enable the cargo feature. Thus `cargo xtask test
//! --workspace` tests the credentials SQL. `cargo xtask test -p pqauth-store-postgres`
//! tests the store crate with the cargo feature off.

#[test]
fn sto_2_the_workspace_tests_run_the_store_crates_with_the_credentials_feature() {
    let postgres = pqauth_store_postgres::MIGRATIONS;
    let sqlite = pqauth_store_sqlite::MIGRATIONS;
    assert!(postgres.iter().any(|m| m.namespace == "credentials"));
    assert!(sqlite.iter().any(|m| m.namespace == "credentials"));
}
