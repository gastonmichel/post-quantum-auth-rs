//! The state of the store in memory as values that a test can compare (API-6, OAP-4).
//!
//! The `Debug` form of some rows hides values: a sealed seed, a MAC, a PKCE challenge, a
//! digest. A comparison of the `Debug` text thus does not see a change of these values. The
//! snapshot gives the text of each table with each value. The `Debug` form of a
//! [`TableState`] shows only the name of the table. Thus a failure message shows no secret.
//!
//! The function [`MemoryStore::snapshot`] names each field of the state. Thus a new table does
//! not compile until the snapshot has it. The lint `unused_variables` is an error here. Thus a
//! field that has a name but no table in the snapshot also does not compile. If the `Debug` text
//! of a table hides a value, the snapshot panics: add a [`Reveal`] for the row of that table.
#![deny(unused_variables)]

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use pqauth_admin::store::StoredBan;
use pqauth_crypto::mac::Tag;
use pqauth_oauth_provider::store::{AuthorizationCode, AuthorizationRequest, LogoutRequest};
use pqauth_passwordless::store::{PendingEmailSignIn, StoredCode};
use pqauth_tokens::store::{PrivateKey, StoredSigningKey};
use pqauth_two_factor::store::StoredTotp;

use super::{MemoryStore, State};

/// The state of one table: the text of each row, with each value.
///
/// The `Debug` form shows only the name of the table.
#[derive(Clone, PartialEq, Eq)]
pub struct TableState {
    name: &'static str,
    rows: Vec<String>,
}

impl TableState {
    /// Gives the count of the rows that are only in `self`, if each row of `before` is also in
    /// `self` with no change. Gives `None` if a row of `before` changed or is not in `self`.
    #[must_use]
    pub fn added_since(&self, before: &Self) -> Option<usize> {
        let mut rows = self.rows.clone();
        for row in &before.rows {
            let index = rows.iter().position(|other| other == row)?;
            rows.remove(index);
        }
        Some(rows.len())
    }

    /// Gives this table with one change: the text `to` is in the place of the text `from`, in the
    /// row that contains the text `row`.
    ///
    /// A test can compare the result with a later snapshot. Thus a change of a different value or
    /// of a different row makes the test fail.
    ///
    /// # Panics
    ///
    /// If `row` is not in exactly one row, or if `from` is not exactly one time in that row. The
    /// message shows no value.
    #[must_use]
    pub fn with_one_change(&self, row: &str, from: &str, to: &str) -> Self {
        let name = self.name;
        let mut rows = self.rows.clone();
        let found = rows.iter().filter(|text| text.contains(row)).count();
        assert_eq!(
            found, 1,
            "the table {name} has {found} rows with the text of the row"
        );
        let mut count = 0;
        for text in rows.iter_mut().filter(|text| text.contains(row)) {
            count += text.matches(from).count();
            *text = text.replace(from, to);
        }
        assert_eq!(
            count, 1,
            "the row of the table {name} has the earlier text {count} times"
        );
        Self { name, rows }
    }
}

impl fmt::Debug for TableState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TableState").field(&self.name).finish()
    }
}

/// The state of each table of the store, by the name of the table.
pub type StoreSnapshot = BTreeMap<&'static str, TableState>;

/// Gives the names of the tables that are different in `before` and in `after`.
#[must_use]
pub fn changed_tables(before: &StoreSnapshot, after: &StoreSnapshot) -> Vec<&'static str> {
    let names: BTreeSet<&'static str> = before.keys().chain(after.keys()).copied().collect();
    let changed = names.into_iter();
    changed
        .filter(|name| before.get(name) != after.get(name))
        .collect()
}

/// Gives `true` if the `Debug` text of a row hides a value.
///
/// The marks of a hidden value are `REDACTED` and `.. }` out of a string literal, and a string
/// literal that is exactly `"[REDACTED]"`. A stored text is always in a string literal. Thus a
/// name such as `REDACTED` is not a mark. Only the stored text `[REDACTED]` is the same as a mark.
fn hides_value(text: &str) -> bool {
    // With no escape sequence, each quote starts or ends a literal.
    let text = text.replace(r"\\", "_").replace(r#"\""#, "_");
    let mut parts = text.split('"').enumerate();
    parts.any(|(index, part)| {
        if index % 2 == 0 {
            part.contains("REDACTED") || part.contains(".. }")
        } else {
            part == "[REDACTED]"
        }
    })
}

/// The text of a [`Reveal`]. Its `Debug` form is the text with no quotes. Thus the snapshot can
/// see in it a `Debug` form that hides a value.
struct Revealed(String);

impl fmt::Debug for Revealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Collects the tables of a snapshot.
#[derive(Default)]
pub(super) struct Builder(StoreSnapshot);

impl Builder {
    /// Adds the table `name` with the `Debug` text of each row of `rows`.
    ///
    /// # Panics
    ///
    /// If the `Debug` text of a row hides a value, or if a table has the name `name`.
    pub(super) fn table<I>(&mut self, name: &'static str, rows: I)
    where
        I: IntoIterator,
        I::Item: fmt::Debug,
    {
        let rows: Vec<String> = rows.into_iter().map(|row| format!("{row:?}")).collect();
        assert!(
            !rows.iter().any(|row| hides_value(row)),
            "the Debug form of the table {name} hides a value: add a Reveal to the snapshot"
        );
        let old = self.0.insert(name, TableState { name, rows });
        assert!(old.is_none(), "the snapshot has two tables {name}");
    }

    /// Adds the table `name` with the text of each row that [`Reveal`] gives.
    pub(super) fn revealed<K: fmt::Debug, V: Reveal>(
        &mut self,
        name: &'static str,
        rows: &BTreeMap<K, V>,
    ) {
        self.table(name, rows.iter().map(|(k, v)| (k, Revealed(v.reveal()))));
    }
}

/// Gives the text of a row with each value, also the values that its `Debug` form hides.
///
/// Each implementation names each field. Thus a new field does not compile until the text has it.
pub(super) trait Reveal {
    /// Gives the text.
    fn reveal(&self) -> String;
}

impl Reveal for Tag {
    fn reveal(&self) -> String {
        format!("Tag({}, {:?})", self.version(), self.as_bytes())
    }
}

impl<T: Reveal> Reveal for Option<T> {
    fn reveal(&self) -> String {
        self.as_ref()
            .map_or_else(|| "None".to_owned(), Reveal::reveal)
    }
}

impl Reveal for StoredBan {
    fn reveal(&self) -> String {
        let Self {
            reason,
            banned_by,
            created_at,
            expires_at,
        } = self;
        format!("{:?}", (reason, banned_by, created_at, expires_at))
    }
}

impl Reveal for StoredTotp {
    fn reveal(&self) -> String {
        let Self {
            user_id,
            enrollment,
            secret,
            algorithm,
            status,
            last_step,
            created_at,
            confirmed_at,
        } = self;
        let fields = (user_id, enrollment, secret, algorithm, status);
        format!("{fields:?} {:?}", (last_step, created_at, confirmed_at))
    }
}

impl Reveal for StoredSigningKey {
    fn reveal(&self) -> String {
        let Self {
            kid,
            public_key,
            private_key,
            state,
            created_at,
            activate_at,
            retire_at,
            remove_at,
        } = self;
        let private_key = match private_key {
            PrivateKey::Sealed(sealed) => format!("Sealed({sealed:?})"),
            PrivateKey::External(name) => format!("External({name:?})"),
            PrivateKey::Erased => "Erased".to_owned(),
        };
        let times = (created_at, activate_at, retire_at, remove_at);
        format!("{:?} {times:?}", (kid, public_key, private_key, state))
    }
}

impl Reveal for PendingEmailSignIn {
    fn reveal(&self) -> String {
        let Self {
            email,
            name,
            persistent,
            binding_digest,
            code,
        } = self;
        let fields = (
            email,
            name,
            persistent,
            binding_digest,
            Revealed(code.reveal()),
        );
        format!("{fields:?}")
    }
}

impl<S: fmt::Debug> Reveal for (S, StoredCode) {
    fn reveal(&self) -> String {
        let (
            session,
            StoredCode {
                email,
                code,
                expires_at,
            },
        ) = self;
        format!(
            "{:?}",
            (session, email, Revealed(code.reveal()), expires_at)
        )
    }
}

impl Reveal for AuthorizationRequest {
    fn reveal(&self) -> String {
        let Self {
            client_id,
            redirect_uri,
            resource_id,
            scopes,
            state,
            code_challenge,
            nonce,
            prompt,
            max_age,
            hint_subject,
            binding_digest,
        } = self;
        let fields = (
            client_id,
            redirect_uri,
            resource_id,
            scopes,
            state,
            code_challenge,
        );
        let more = (nonce, prompt, max_age, hint_subject, binding_digest);
        format!("{fields:?} {more:?}")
    }
}

impl Reveal for AuthorizationCode {
    fn reveal(&self) -> String {
        let Self {
            client_id,
            session_id,
            redirect_uri,
            resource_id,
            scopes,
            code_challenge,
            nonce,
            authenticated_at,
        } = self;
        let fields = (client_id, session_id, redirect_uri, resource_id, scopes);
        format!("{fields:?} {:?}", (code_challenge, nonce, authenticated_at))
    }
}

impl Reveal for LogoutRequest {
    fn reveal(&self) -> String {
        let Self {
            has_hint,
            session_id,
            client_id,
            post_logout_redirect_uri,
            state,
            binding_digest,
        } = self;
        let fields = (has_hint, session_id, client_id, post_logout_redirect_uri);
        format!("{fields:?} {:?}", (state, binding_digest))
    }
}

impl MemoryStore {
    /// Gives the state of each table, with each value of each row (API-6, OAP-4).
    ///
    /// # Panics
    ///
    /// If the `Debug` form of a table hides a value that the snapshot does not reveal.
    #[must_use]
    pub fn snapshot(&self) -> StoreSnapshot {
        let state = self.lock();
        let State {
            before_profile_write: _,
            principals,
            users,
            user_created_at,
            user_updated_at,
            user_images,
            global_roles,
            bans,
            sessions,
            challenges,
            pending,
            devices,
            skip_refused,
            sign_ups,
            newest_sign_ups,
            passwords,
            email_sign_ins,
            handoffs,
            step_ups,
            second_factor_codes,
            email_changes,
            restricting,
            unavailable_purges,
            unavailable_device_deletions: _,
            unavailable_session_deletions: _,
            counters,
            totp,
            recovery_codes,
            passkey_factors,
            oauth_flows,
            identities,
            signing_keys,
            api_keys,
            organizations,
            members,
            invitations,
            session_organizations,
            oauth_provider,
            passkeys,
        } = &*state;
        let mut out = Builder::default();
        out.table("principals", principals);
        out.table("users", users);
        out.table("user_created_at", user_created_at);
        out.table("user_updated_at", user_updated_at);
        out.table("user_images", user_images);
        out.table("global_roles", global_roles);
        out.revealed("bans", bans);
        out.table("sessions", sessions);
        out.table("challenges", challenges);
        out.table("pending", pending);
        out.table("devices", devices);
        out.table("skip_refused", skip_refused);
        out.table("sign_ups", sign_ups);
        out.table("newest_sign_ups", newest_sign_ups);
        out.table("passwords", passwords);
        out.revealed("email_sign_ins", email_sign_ins);
        out.table("handoffs", handoffs);
        out.table("step_ups", step_ups);
        out.revealed("second_factor_codes", second_factor_codes);
        out.table("email_changes", email_changes);
        out.table("restricting", restricting);
        out.table("unavailable_purges", unavailable_purges);
        out.table("counters", counters);
        out.revealed("totp", totp);
        out.table("recovery_codes", recovery_codes);
        out.table("passkey_factors", passkey_factors);
        out.table("oauth_flows", oauth_flows);
        out.table("identities", identities);
        out.revealed("signing_keys", signing_keys);
        out.table("api_keys", api_keys);
        out.table("organizations", organizations);
        out.table("members", members);
        out.table("invitations", invitations);
        out.table("session_organizations", session_organizations);
        oauth_provider.snapshot(&mut out);
        out.table("passkeys", passkeys);
        out.0
    }
}

#[cfg(test)]
mod tests {
    use pqauth_core::challenge::{Challenge, ChallengePurpose};
    use pqauth_core::keys::SigningKeyState;
    use pqauth_core::store::TokenDigest;
    use pqauth_crypto::seal::Sealed;
    use pqauth_crypto::sig::VerifyingKey;
    use pqauth_oauth_provider::store::{
        AuthorizationRequest, ClientAuthMethod, ConsentPolicy, Grants, OAuthProviderStore as _,
        StoredClient, SubjectType,
    };
    use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore as _};
    use pqauth_types::{ChallengeId, OAuthClientId, Secret, Timestamp};

    use super::{
        BTreeMap, Builder, MemoryStore, Reveal, StoreSnapshot, TableState, Tag, changed_tables,
    };
    use crate::now_or_never;

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
    }

    fn digest(n: u8) -> TokenDigest {
        TokenDigest::from_bytes([n; 32])
    }

    fn client() -> StoredClient {
        StoredClient {
            id: OAuthClientId::new(at(0), [1; 10]).unwrap(),
            name: String::from("Client"),
            auth_method: ClientAuthMethod::SecretBasic,
            grants: Grants {
                authorization_code: true,
                refresh_token: false,
                client_credentials: false,
            },
            consent_policy: ConsentPolicy::Required,
            subject_type: SubjectType::Public,
            token_format: None,
            token_lifetime: None,
            redirect_uris: vec![String::from("https://app.example.com/a")],
            post_logout_redirect_uris: Vec::new(),
            scopes: vec![String::from("openid")],
            resources: Vec::new(),
            created_at: at(0),
            updated_at: at(0),
        }
    }

    fn request(code_challenge: [u8; 32]) -> AuthorizationRequest {
        AuthorizationRequest {
            client_id: client().id,
            redirect_uri: String::from("https://app.example.com/a"),
            resource_id: None,
            scopes: vec![String::from("openid")],
            state: None,
            code_challenge,
            nonce: None,
            prompt: None,
            max_age: None,
            hint_subject: None,
            binding_digest: digest(9),
        }
    }

    fn key(seed: u8) -> StoredSigningKey {
        let mut blob = vec![1, 1, 0, 0, 0, 7];
        blob.extend_from_slice(&[seed; 72]);
        StoredSigningKey {
            kid: String::from("kid-1"),
            public_key: VerifyingKey::from_bytes(&[1; 1952]).unwrap(),
            private_key: PrivateKey::Sealed(Sealed::from_bytes(&blob)),
            state: SigningKeyState::Active,
            created_at: at(0),
            activate_at: at(0),
            retire_at: None,
            remove_at: None,
        }
    }

    /// A store with a client of the secret digest `secret`, a request with the PKCE challenge
    /// `pkce`, and a signing key with the sealed seed `seed`.
    fn store(secret: u8, pkce: u8, seed: u8) -> StoreSnapshot {
        let store = MemoryStore::new();
        let written = now_or_never(store.create_client(&client(), Some(&digest(secret))));
        assert_eq!(written.unwrap(), Ok(true));
        let challenge = Challenge {
            id: ChallengeId::new(at(0), [2; 10]).unwrap(),
            purpose: ChallengePurpose::OAuthAuthorizationRequest,
            user_id: None,
            secret_digest: None,
            attempts: 0,
            max_attempts: 1,
            created_at: at(0),
            expires_at: at(600),
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let request = request([pkce; 32]);
        let created = store.create_authorization_request(&challenge, &request);
        assert_eq!(now_or_never(created).unwrap(), Ok(()));
        let inserted = now_or_never(store.insert_active_signing_key(&key(seed)));
        assert_eq!(inserted.unwrap(), Ok(true));
        store.snapshot()
    }

    #[test]
    fn api_6_the_same_rows_give_the_same_snapshot() {
        assert_eq!(changed_tables(&store(1, 1, 1), &store(1, 1, 1)), [""; 0]);
    }

    #[test]
    fn api_6_a_change_of_the_pkce_challenge_changes_only_the_table_of_the_requests() {
        let changed = changed_tables(&store(1, 1, 1), &store(1, 2, 1));
        assert_eq!(changed, ["oauth_requests"]);
    }

    #[test]
    fn api_6_a_change_of_the_sealed_seed_changes_only_the_table_of_the_signing_keys() {
        let changed = changed_tables(&store(1, 1, 1), &store(1, 1, 2));
        assert_eq!(changed, ["signing_keys"]);
    }

    #[test]
    fn oap_4_a_change_of_the_secret_digest_changes_only_the_table_of_the_clients() {
        let changed = changed_tables(&store(1, 1, 1), &store(2, 1, 1));
        assert_eq!(changed, ["oauth_clients"]);
    }

    fn rows(rows: &[&str]) -> TableState {
        let rows = rows.iter().map(|row| (*row).to_owned()).collect();
        TableState { name: "t", rows }
    }

    #[test]
    fn api_6_added_since_counts_the_new_rows_when_each_earlier_row_stays() {
        assert_eq!(rows(&["a", "b"]).added_since(&rows(&["a", "b"])), Some(0));
        assert_eq!(
            rows(&["a", "c", "b"]).added_since(&rows(&["a", "b"])),
            Some(1)
        );
    }

    #[test]
    fn api_6_added_since_refuses_a_change_or_a_removal_of_an_earlier_row() {
        assert_eq!(rows(&["a", "c", "x"]).added_since(&rows(&["a", "b"])), None);
        assert_eq!(rows(&["a"]).added_since(&rows(&["a", "b"])), None);
    }

    #[test]
    fn api_6_with_one_change_changes_one_value_of_one_row() {
        let before = rows(&["a: at: None", "b: at: None"]);
        let after = before.with_one_change("b", "at: None", "at: Some(1)");
        assert_eq!(after, rows(&["a: at: None", "b: at: Some(1)"]));
    }

    #[test]
    #[should_panic(expected = "the table t has 2 rows with the text of the row")]
    fn api_6_with_one_change_refuses_a_text_that_is_in_two_rows() {
        let _ = rows(&["a: at: None", "b: at: None"]).with_one_change("at", "None", "1");
    }

    #[test]
    #[should_panic(expected = "the row of the table t has the earlier text 2 times")]
    fn api_6_with_one_change_refuses_an_earlier_text_that_is_two_times_in_the_row() {
        let _ = rows(&["a: None None"]).with_one_change("a", "None", "1");
    }

    #[test]
    fn api_6_a_change_of_the_pkce_challenge_changes_one_row_of_the_requests() {
        let (before, after) = (store(1, 1, 1), store(1, 2, 1));
        let requests = after["oauth_requests"].added_since(&before["oauth_requests"]);
        assert_eq!(requests, None);
        let empty = MemoryStore::new().snapshot();
        let requests = after["oauth_requests"].added_since(&empty["oauth_requests"]);
        assert_eq!(requests, Some(1));
    }

    #[test]
    fn api_6_a_table_that_is_only_in_one_snapshot_is_a_change() {
        let empty = MemoryStore::new().snapshot();
        let mut fewer = empty.clone();
        fewer.remove("oauth_requests");
        assert_eq!(changed_tables(&empty, &fewer), ["oauth_requests"]);
    }

    #[test]
    fn api_6_the_debug_form_of_a_snapshot_shows_only_the_names_of_the_tables() {
        let snapshot = store(0xAB, 0xCD, 0xEF);
        let text = format!("{:?}", snapshot["oauth_requests"]);
        assert_eq!(text, r#"TableState("oauth_requests")"#);
        let all = format!("{snapshot:?}");
        for secret in ["171", "205", "239"] {
            assert!(
                !all.contains(secret),
                "the Debug form shows the value {secret}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "the Debug form of the table hidden hides a value")]
    fn api_6_the_snapshot_refuses_a_table_whose_debug_form_hides_a_value() {
        let mut out = Builder::default();
        out.table("hidden", [Secret::new(String::from("value"))]);
    }

    #[test]
    #[should_panic(expected = "the Debug form of the table hidden hides a value")]
    fn api_6_the_snapshot_refuses_a_debug_form_that_is_not_exhaustive() {
        let mut out = Builder::default();
        out.table("hidden", [request([1; 32])]);
    }

    /// The text of a user can have the marks of a hidden value.
    #[test]
    fn api_6_the_snapshot_accepts_a_stored_text_with_the_marks_of_a_hidden_value() {
        for name in [
            "REDACTED",
            "the [REDACTED] text",
            "{ a, .. }",
            r#"\"REDACTED\"#,
        ] {
            let snapshot = |name: &str| {
                let store = MemoryStore::new();
                let client = StoredClient {
                    name: name.to_owned(),
                    ..client()
                };
                let written = now_or_never(store.create_client(&client, Some(&digest(1))));
                assert_eq!(written.unwrap(), Ok(true));
                store.snapshot()
            };
            let changed = changed_tables(&snapshot("Client"), &snapshot(name));
            assert_eq!(changed, ["oauth_clients"]);
        }
    }

    #[test]
    #[should_panic(expected = "the Debug form of the table hidden hides a value")]
    fn api_6_the_snapshot_refuses_a_field_with_the_text_of_a_hidden_value() {
        let mut out = Builder::default();
        let tag = Tag::new(1, [1; 32]);
        out.table("hidden", [("a \" quote", tag)]);
    }

    /// A row with a [`Reveal`] that shows one field only with its `Debug` form.
    struct Incomplete(Secret<String>);

    impl Reveal for Incomplete {
        fn reveal(&self) -> String {
            format!("{:?}", self.0)
        }
    }

    #[test]
    #[should_panic(expected = "the Debug form of the table hidden hides a value")]
    fn api_6_the_snapshot_refuses_a_reveal_that_hides_a_value() {
        let rows = BTreeMap::from([(1, Incomplete(Secret::new(String::from("value"))))]);
        Builder::default().revealed("hidden", &rows);
    }
}
