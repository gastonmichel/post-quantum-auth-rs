//! The repository trait of the feature (STO-2, STO-12).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL
//! files. Each method is one statement or one batch (STO-3).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::seal::Sealed;
use pqauth_types::{Email, IdentityId, SessionId, Timestamp, UserId};

/// The user and the session that started a link flow (OAC-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkStart {
    /// The user that links the provider.
    pub user_id: UserId,
    /// The session of the user. A delete of the session deletes the flow row (STO-14).
    pub session_id: SessionId,
}

/// The flow row of an authorization request (OAC-1, STO-12, the table
/// `pqauth_oauth_states`). The digest of `state` is the secret digest of the challenge.
#[derive(Debug, Clone)]
pub struct OAuthFlow {
    /// The identifier of the provider that the flow uses.
    pub provider: String,
    /// The sealed PKCE verifier. The challenge identifier and the name of the column are its
    /// associated data (CRY-6).
    pub verifier: Sealed,
    /// The digest of the secret that binds the flow to its browser (OAC-1).
    pub binding_digest: TokenDigest,
    /// The validated target of a successful flow (API-5).
    pub redirect_to: String,
    /// The validated target of a failed flow (API-5).
    pub error_redirect_to: String,
    /// The user and the session, for a link flow (OAC-5). `None` for a sign-in.
    pub link: Option<LinkStart>,
    /// The session that asked for a step-up (SES-5). `None` for a sign-in and for a link. A
    /// flow has a link or a step-up, and not the two together.
    pub step_up: Option<SessionId>,
    /// The scopes of the request, one time each (STO-11, the table
    /// `pqauth_oauth_state_scopes`). They are the granted scopes when the provider gives no
    /// list (OAC-6).
    pub scopes: Vec<String>,
}

/// The sealed tokens of an identity (OAC-6). The associated data of each blob is the
/// identifier of the identity and the name of the column of the blob (CRY-6). The two blobs
/// have the same root key version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedTokens {
    /// The sealed access token.
    pub access: Sealed,
    /// The sealed refresh token, if the provider gave one.
    pub refresh: Option<Sealed>,
    /// The expiry of the access token, if the provider gave one.
    pub access_expires_at: Option<Timestamp>,
}

/// An identity of a user at a provider (OAC-5, the table `pqauth_identities`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The identifier.
    pub id: IdentityId,
    /// The user of the identity.
    pub user_id: UserId,
    /// The identifier of the provider.
    pub provider: String,
    /// The subject at the provider. It is unique with `provider`.
    pub subject: String,
    /// The address at the provider, if the provider gave one.
    pub email: Option<Email>,
    /// `true` if the provider stated that the address is verified.
    pub email_verified: bool,
    /// The sealed tokens, if the server stores them (OAC-6).
    pub tokens: Option<SealedTokens>,
    /// The time of the link.
    pub created_at: Timestamp,
    /// The time of the last sign-in or refresh.
    pub updated_at: Timestamp,
}

/// An identity and its scopes in alphabetical sequence.
pub type IdentityWithScopes = (Identity, Vec<String>);

/// The condition of a new identity of a user that exists (OAC-5). The store examines it in
/// the statement that writes the row.
#[derive(Debug, Clone, Copy)]
pub enum LinkGuard<'a> {
    /// An explicit link: the session of the user must exist.
    Session(SessionId),
    /// An implicit link: the user must have this address, and the address must be verified.
    VerifiedEmail(&'a Email),
}

/// The repository trait of the feature (STO-2).
pub trait OAuthClientStore: MaybeSend + MaybeSync {
    /// Writes the challenge, its flow row and the scopes of the flow. One batch (STO-12).
    ///
    /// Gives [`StoreError::Constraint`] when the challenge exists, or when the user or the
    /// session of the link does not exist. Then the batch writes no row.
    fn create_flow<'a>(
        &'a self,
        challenge: &'a Challenge,
        flow: &'a OAuthFlow,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds the challenge with the secret digest `digest` and its flow row, with the scopes in
    /// alphabetical sequence. One statement with joins (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it.
    fn find_flow<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, OAuthFlow)>, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the purpose `id_token_sign_in`
    /// (OAC-14). One statement. Such a challenge has no user and no flow row.
    ///
    /// Gives the row also if it expired or a caller consumed it. The caller examines the expiry,
    /// and the claim examines the expiry and the consumption again (ARC-6).
    fn find_id_token_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>>;

    /// Finds the identity of `subject` at `provider`. One statement. Gives `None` for the
    /// identity of a deleted user (STO-19).
    fn find_identity<'a>(
        &'a self,
        provider: &'a str,
        subject: &'a str,
    ) -> BoxFuture<'a, Result<Option<Identity>, StoreError>>;

    /// Finds the user with the address `email`. The store compares the lowercase form.
    /// One statement. Gives `None` for a deleted user (STO-19).
    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>>;

    /// Finds the deleted user with the address `email` (CRD-1, STO-19). One statement. The
    /// store compares the lowercase form. Gives `None` when no deleted user has the address.
    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>>;

    /// Writes the principal, the user, the identity and its scopes. One batch (STO-3,
    /// STO-20).
    ///
    /// Gives [`StoreError::Constraint`] when the user, the address or the identity
    /// `(provider, subject)` exists. Then the batch writes no row.
    fn create_user_with_identity<'a>(
        &'a self,
        user: &'a User,
        identity: &'a Identity,
        scopes: &'a [String],
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Writes an identity of a user that exists, with its scopes (OAC-5). One batch (STO-3).
    ///
    /// The batch writes the rows only if `guard` is true and the user is not deleted. Gives
    /// `true` if the batch wrote the rows. Gives [`StoreError::Constraint`] when the identity
    /// `(provider, subject)` exists, also for a deleted user. Then the batch writes no row.
    fn link_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
        guard: LinkGuard<'a>,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Replaces the address, the tokens, the scopes and `updated_at` of the identity
    /// `identity.id` (OAC-6). One batch (STO-3). It also ends a refresh of the tokens that
    /// is in operation: the write of that refresh then changes no row.
    ///
    /// Gives `false`, and writes nothing, if the identity does not exist or its user is
    /// deleted (STO-19).
    fn update_identity<'a>(
        &'a self,
        identity: &'a Identity,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Lists the identities of `user`, each with its scopes in alphabetical sequence. The
    /// first-linked identity is first. One statement with a join (STO-15). Gives an empty
    /// list for a deleted user (STO-19).
    fn list_identities(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Vec<IdentityWithScopes>, StoreError>>;

    /// Deletes the identity `id` of `user`, with its scopes and its tokens (OAC-5, OAC-6).
    /// One batch (STO-3).
    ///
    /// With `other`, the batch deletes the row only if the identity `other` of the same user
    /// exists. Two batches of one user run one after the other. Thus two requests at the same
    /// time cannot delete the two last identities. Gives `true` if the batch deleted the row,
    /// and `false` for a deleted user (STO-19).
    fn delete_identity(
        &self,
        user: UserId,
        id: IdentityId,
        other: Option<IdentityId>,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Claims the refresh of the tokens of the identity `id` until `until` (OAC-6). One
    /// conditional statement.
    ///
    /// The claim succeeds only if the stored sealed refresh token is `refresh`, and no
    /// different claim is valid at `now`. Gives `true` for one caller.
    fn claim_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        now: Timestamp,
        until: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Writes the result of a refresh and ends the claim (OAC-6). One batch (STO-3).
    ///
    /// The batch writes only if the stored sealed refresh token is still `refresh`. Thus the
    /// tokens of a later sign-in stay. `scopes` is `None` when the provider gave no new list.
    /// Gives `true` if the batch wrote the row.
    fn finish_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        tokens: &'a SealedTokens,
        scopes: Option<&'a [String]>,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Ends the claim of a refresh that failed (OAC-6). One conditional statement.
    ///
    /// `until` is the end of the claim of the caller. The statement changes the row only if the
    /// stored sealed refresh token is still `refresh`, and the stored claim ends at `until`.
    /// Thus a caller that was longer than its claim does not end the claim of a later caller.
    fn release_refresh<'a>(
        &'a self,
        id: IdentityId,
        refresh: &'a Sealed,
        until: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Counts the identities and the flows with a blob under the root key `version` (CRY-3).
    /// One statement.
    fn count_sealed_with_key_version(&self, version: u32)
    -> BoxFuture<'_, Result<u64, StoreError>>;
}
