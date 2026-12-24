//! The plan of a purge: the count of the rows in each table (STO-2, STO-18, STO-19).
//!
//! Each feature counts its own tables with its own SQL files. One list has the counts of all the
//! enabled features. Thus all of them are from one moment.

use pqauth_core::store::StoreError;
use pqauth_core::user::TableRows;
#[cfg(feature = "api-keys")]
use pqauth_types::PrincipalId;
use pqauth_types::UserId;

use crate::convert::text;
use crate::list::{List, ListStore, Results, Row, Rows, row, statement};

row! { KernelRow {
    users: i64,
    sessions: i64,
    session_methods: i64,
    challenges: i64,
    pending_sign_ins: i64,
    devices: i64,
} }
#[cfg(feature = "credentials")]
row! { PasswordsRow { passwords: i64 } }
#[cfg(feature = "credentials")]
row! { EmailChangesRow { email_changes: i64 } }
#[cfg(feature = "passwordless")]
row! { EmailSignInsRow { email_sign_ins: i64 } }
#[cfg(feature = "passwordless")]
row! { HandoffsRow { handoffs: i64 } }
#[cfg(feature = "passwordless")]
row! { StepUpsRow { step_ups: i64 } }
#[cfg(any(feature = "passwordless", feature = "two-factor"))]
row! { CodesRow { codes: i64 } }
#[cfg(feature = "two-factor")]
row! { TotpRow { totp: i64 } }
#[cfg(feature = "two-factor")]
row! { ChoicesRow { choices: i64 } }
#[cfg(feature = "oauth-client")]
row! { IdentitiesRow { identities: i64 } }
#[cfg(feature = "oauth-client")]
row! { StatesRow { states: i64 } }
#[cfg(any(feature = "oauth-client", feature = "api-keys"))]
row! { ScopesRow { scopes: i64 } }
#[cfg(feature = "api-keys")]
row! { KeysRow { keys: i64 } }
#[cfg(feature = "organizations")]
row! { MembershipsRow {
    memberships: i64,
    membership_roles: i64,
    session_organizations: i64,
} }
#[cfg(feature = "admin")]
row! { AdminRow { global_roles: i64, bans: i64 } }
#[cfg(feature = "passkeys")]
row! { PasskeysRow { passkeys: i64 } }
#[cfg(feature = "passkeys")]
row! { TransportsRow { transports: i64 } }
#[cfg(feature = "oauth-provider")]
row! { AuthorizationsRow {
    codes: i64,
    code_scopes: i64,
    consents: i64,
    consent_scopes: i64,
} }
#[cfg(feature = "oauth-provider")]
row! { GrantsRow {
    grants: i64,
    grant_scopes: i64,
    refresh_tokens: i64,
    access_tokens: i64,
    access_token_scopes: i64,
} }

/// Reads the one row of a statement that counts. With no feature, no statement uses it.
#[allow(dead_code)]
fn one<R: Row>(results: &mut Results, rows: &Rows<R>) -> Result<R, StoreError> {
    results.first(rows)?.ok_or(StoreError::InvalidRow)
}

/// Gives `None` if no deleted user `user` exists.
// Each feature adds its own tables to one list (STO-2).
#[allow(clippy::too_many_lines)]
pub async fn count_purge(
    store: &impl ListStore,
    user: UserId,
) -> Result<Option<Vec<TableRows>>, StoreError> {
    let mut list = List::default();
    let kernel = list.read(statement!("sql/kernel/user_count_purge.sql" => KernelRow, text(user)));
    #[cfg(feature = "credentials")]
    let passwords = list
        .read(statement!("sql/credentials/password_count_purge.sql" => PasswordsRow, text(user)));
    #[cfg(feature = "credentials")]
    let email_changes = list.read(
        statement!("sql/credentials/email_change_count_purge.sql" => EmailChangesRow, text(user)),
    );
    #[cfg(feature = "passwordless")]
    let email_sign_ins = list.read(
        statement!("sql/passwordless/email_sign_in_count_purge.sql" => EmailSignInsRow, text(user)),
    );
    #[cfg(feature = "passwordless")]
    let handoffs = list
        .read(statement!("sql/passwordless/handoff_count_purge.sql" => HandoffsRow, text(user)));
    #[cfg(feature = "passwordless")]
    let step_ups =
        list.read(statement!("sql/passwordless/step_up_count_purge.sql" => StepUpsRow, text(user)));
    #[cfg(feature = "passwordless")]
    let email_codes = list.read(
        statement!("sql/passwordless/second_factor_code_count_purge.sql" => CodesRow, text(user)),
    );
    #[cfg(feature = "two-factor")]
    let totp = list.read(statement!("sql/two_factor/totp_count_purge.sql" => TotpRow, text(user)));
    #[cfg(feature = "two-factor")]
    let recovery_codes = list
        .read(statement!("sql/two_factor/recovery_codes_count_purge.sql" => CodesRow, text(user)));
    #[cfg(feature = "two-factor")]
    let passkey_factors = list.read(statement!(
        "sql/two_factor/passkey_factors_count_purge.sql" => ChoicesRow,
        text(user)
    ));
    #[cfg(feature = "oauth-client")]
    let identities = list.read(
        statement!("sql/oauth_client/identities_count_purge.sql" => IdentitiesRow, text(user)),
    );
    #[cfg(feature = "oauth-client")]
    let identity_scopes = list.read(
        statement!("sql/oauth_client/identity_scopes_count_purge.sql" => ScopesRow, text(user)),
    );
    #[cfg(feature = "oauth-client")]
    let states =
        list.read(statement!("sql/oauth_client/states_count_purge.sql" => StatesRow, text(user)));
    #[cfg(feature = "oauth-client")]
    let state_scopes = list
        .read(statement!("sql/oauth_client/state_scopes_count_purge.sql" => ScopesRow, text(user)));
    #[cfg(feature = "api-keys")]
    let api_keys = ApiKeyCounts::read(&mut list, user.into());
    #[cfg(feature = "organizations")]
    let memberships = list.read(statement!(
        "sql/organizations/memberships_count_purge.sql" => MembershipsRow,
        text(user),
        text(user),
        text(user)
    ));
    #[cfg(feature = "admin")]
    let admin =
        list.read(statement!("sql/admin/user_count_purge.sql" => AdminRow, text(user), text(user)));
    #[cfg(feature = "oauth-provider")]
    let authorizations = list.read(statement!(
        "sql/oauth_provider/authorizations_count_purge.sql" => AuthorizationsRow,
        text(user),
        text(user)
    ));
    #[cfg(feature = "oauth-provider")]
    let grants =
        list.read(statement!("sql/oauth_provider/grants_count_purge.sql" => GrantsRow, text(user)));
    #[cfg(feature = "passkeys")]
    let passkeys =
        list.read(statement!("sql/passkeys/passkeys_count_purge.sql" => PasskeysRow, text(user)));
    #[cfg(feature = "passkeys")]
    let transports = list.read(statement!(
        "sql/passkeys/passkey_transports_count_purge.sql" => TransportsRow,
        text(user)
    ));
    list.run(store, |mut results| {
        let Some(kernel) = results.first(&kernel)? else {
            return Ok(None);
        };
        #[cfg(feature = "api-keys")]
        let (api_keys, api_key_scopes) = api_keys.counts(&mut results)?;
        #[cfg(feature = "organizations")]
        let memberships = one(&mut results, &memberships)?;
        #[cfg(feature = "admin")]
        let admin = one(&mut results, &admin)?;
        #[cfg(feature = "oauth-provider")]
        let authorizations = one(&mut results, &authorizations)?;
        #[cfg(feature = "oauth-provider")]
        let grants = one(&mut results, &grants)?;
        let rows = [
            ("pqauth_principals", 1),
            ("pqauth_users", kernel.users),
            ("pqauth_sessions", kernel.sessions),
            ("pqauth_session_methods", kernel.session_methods),
            ("pqauth_challenges", kernel.challenges),
            ("pqauth_pending_sign_ins", kernel.pending_sign_ins),
            ("pqauth_devices", kernel.devices),
            #[cfg(feature = "credentials")]
            ("pqauth_passwords", one(&mut results, &passwords)?.passwords),
            #[cfg(feature = "passwordless")]
            (
                "pqauth_pending_email_sign_ins",
                one(&mut results, &email_sign_ins)?.email_sign_ins,
            ),
            #[cfg(feature = "passwordless")]
            ("pqauth_handoffs", one(&mut results, &handoffs)?.handoffs),
            #[cfg(feature = "passwordless")]
            (
                "pqauth_pending_step_ups",
                one(&mut results, &step_ups)?.step_ups,
            ),
            #[cfg(feature = "passwordless")]
            (
                "pqauth_second_factor_codes",
                one(&mut results, &email_codes)?.codes,
            ),
            #[cfg(feature = "credentials")]
            (
                "pqauth_pending_email_changes",
                one(&mut results, &email_changes)?.email_changes,
            ),
            #[cfg(feature = "two-factor")]
            ("pqauth_totp", one(&mut results, &totp)?.totp),
            #[cfg(feature = "two-factor")]
            (
                "pqauth_recovery_codes",
                one(&mut results, &recovery_codes)?.codes,
            ),
            #[cfg(feature = "two-factor")]
            (
                "pqauth_passkey_factors",
                one(&mut results, &passkey_factors)?.choices,
            ),
            #[cfg(feature = "oauth-client")]
            (
                "pqauth_identities",
                one(&mut results, &identities)?.identities,
            ),
            #[cfg(feature = "oauth-client")]
            (
                "pqauth_identity_scopes",
                one(&mut results, &identity_scopes)?.scopes,
            ),
            #[cfg(feature = "oauth-client")]
            ("pqauth_oauth_states", one(&mut results, &states)?.states),
            #[cfg(feature = "oauth-client")]
            (
                "pqauth_oauth_state_scopes",
                one(&mut results, &state_scopes)?.scopes,
            ),
            #[cfg(feature = "api-keys")]
            ("pqauth_api_keys", api_keys),
            #[cfg(feature = "api-keys")]
            ("pqauth_api_key_scopes", api_key_scopes),
            #[cfg(feature = "organizations")]
            ("pqauth_memberships", memberships.memberships),
            #[cfg(feature = "organizations")]
            ("pqauth_membership_roles", memberships.membership_roles),
            #[cfg(feature = "organizations")]
            (
                "pqauth_session_organizations",
                memberships.session_organizations,
            ),
            // The purge keeps the invitations of the user, with no inviter (ORG-3).
            #[cfg(feature = "organizations")]
            ("pqauth_invitations", 0),
            #[cfg(feature = "organizations")]
            ("pqauth_invitation_roles", 0),
            #[cfg(feature = "admin")]
            ("pqauth_global_roles", admin.global_roles),
            #[cfg(feature = "admin")]
            ("pqauth_bans", admin.bans),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_authorization_codes", authorizations.codes),
            #[cfg(feature = "oauth-provider")]
            (
                "pqauth_oauth_authorization_code_scopes",
                authorizations.code_scopes,
            ),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_consents", authorizations.consents),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_consent_scopes", authorizations.consent_scopes),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_grants", grants.grants),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_grant_scopes", grants.grant_scopes),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_refresh_tokens", grants.refresh_tokens),
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_access_tokens", grants.access_tokens),
            #[cfg(feature = "oauth-provider")]
            (
                "pqauth_oauth_access_token_scopes",
                grants.access_token_scopes,
            ),
            // The purge keeps the logout requests, with no session (OAP-14).
            #[cfg(feature = "oauth-provider")]
            ("pqauth_oauth_logout_requests", 0),
            #[cfg(feature = "passkeys")]
            ("pqauth_passkeys", one(&mut results, &passkeys)?.passkeys),
            #[cfg(feature = "passkeys")]
            (
                "pqauth_passkey_transports",
                one(&mut results, &transports)?.transports,
            ),
        ];
        rows.into_iter()
            .map(|(table, rows)| {
                let rows = u64::try_from(rows).map_err(|_| StoreError::InvalidRow)?;
                Ok(TableRows { table, rows })
            })
            .collect::<Result<_, _>>()
            .map(Some)
    })
    .await
}

/// The counts of the API keys of one owner: a user or an organization (AKY-3).
#[cfg(feature = "api-keys")]
pub(crate) struct ApiKeyCounts {
    keys: Rows<KeysRow>,
    scopes: Rows<ScopesRow>,
}

#[cfg(feature = "api-keys")]
impl ApiKeyCounts {
    pub(crate) fn read<T>(list: &mut List<T>, owner: PrincipalId) -> Self {
        Self {
            keys: list
                .read(statement!("sql/api_keys/keys_count_purge.sql" => KeysRow, text(owner))),
            scopes: list.read(
                statement!("sql/api_keys/key_scopes_count_purge.sql" => ScopesRow, text(owner)),
            ),
        }
    }

    /// Gives the rows of `pqauth_api_keys` and of `pqauth_api_key_scopes`.
    pub(crate) fn counts(&self, results: &mut Results) -> Result<(i64, i64), StoreError> {
        Ok((
            one(results, &self.keys)?.keys,
            one(results, &self.scopes)?.scopes,
        ))
    }
}
