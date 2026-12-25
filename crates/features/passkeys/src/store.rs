//! The repository trait of the passkeys feature (STO-2, STO-11).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL files. Each
//! method is one statement or one batch (STO-3).

use std::collections::BTreeSet;

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_types::{ChallengeId, PasskeyId, SessionId, Timestamp, UserId};

/// The COSE identifiers of the algorithms that a passkey can have (PKY-2): ML-DSA-65, ML-DSA-87,
/// ML-DSA-44, `EdDSA` (Ed25519) and ES256. The column `algorithm` accepts only these values.
pub const ALGORITHMS: [i32; 5] = [-49, -50, -48, -8, -7];

/// The COSE identifiers of the ML-DSA algorithms: ML-DSA-65, ML-DSA-87 and ML-DSA-44. Only a
/// passkey with one of these algorithms can sign in (PKY-10).
pub const ML_DSA_ALGORITHMS: [i32; 3] = [-49, -50, -48];

/// The minimum length of a credential identifier, in bytes (PKY-1). The parser of the
/// authenticator data and the store use this limit.
pub const MIN_CREDENTIAL_ID_LEN: usize = 16;

/// The maximum length of a credential identifier, in bytes (PKY-1). WebAuthn gives this limit.
/// The parser of the authenticator data and the store use this limit.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// The maximum length of a COSE public key, in bytes. An ML-DSA-87 key has 2,592 bytes.
pub const MAX_PUBLIC_KEY_LEN: usize = 4096;

/// The maximum length of the name of a passkey, in characters. The minimum is 1.
pub const MAX_NAME_CHARS: usize = 64;

/// The maximum length of a transport, in characters. The minimum is 1.
pub const MAX_TRANSPORT_CHARS: usize = 32;

/// The maximum count of transports of one passkey (PKY-4).
pub const MAX_TRANSPORTS: usize = 16;

/// The default maximum count of passkeys of one user (PKY-4). The application can change it.
pub const DEFAULT_MAX_PASSKEYS: u32 = 50;

/// A passkey of a user (the tables `pqauth_passkeys` and `pqauth_passkey_transports`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPasskey {
    /// The identifier of the row.
    pub id: PasskeyId,
    /// The user.
    pub user_id: UserId,
    /// The credential identifier that the authenticator gave. It is unique in the table.
    pub credential_id: Vec<u8>,
    /// The COSE public key.
    pub public_key: Vec<u8>,
    /// The COSE identifier of the algorithm (PKY-2). One value of [`ALGORITHMS`].
    pub algorithm: i32,
    /// The last signature counter that the server accepted (PKY-4).
    pub sign_count: u32,
    /// `true` if the authenticator reported user verification at the registration (PKY-4).
    pub user_verified_at_registration: bool,
    /// The backup-eligible flag (PKY-4).
    pub backup_eligible: bool,
    /// The backed-up flag of the last accepted use (PKY-4).
    pub backed_up: bool,
    /// The AAGUID of the authenticator.
    pub aaguid: [u8; 16],
    /// The name that the user gives to the passkey.
    pub name: String,
    /// The transports that the client gave, also the values that pqauth does not know
    /// (STO-11). The set is in alphabetical sequence.
    pub transports: BTreeSet<String>,
    /// The time of the registration.
    pub created_at: Timestamp,
    /// The time of the last accepted use.
    pub last_used_at: Option<Timestamp>,
}

impl StoredPasskey {
    /// Gives `true` if each column of the passkey obeys the limits of the tables: the
    /// algorithm, the lengths of the credential identifier, the public key, the name and each
    /// transport, and the count of the transports. A name and a transport have no NUL
    /// character. A store refuses a different row with [`StoreError::Constraint`].
    #[must_use]
    pub fn fits_the_columns(&self) -> bool {
        let credential = self.credential_id.len();
        ALGORITHMS.contains(&self.algorithm)
            && (MIN_CREDENTIAL_ID_LEN..=MAX_CREDENTIAL_ID_LEN).contains(&credential)
            && (1..=MAX_PUBLIC_KEY_LEN).contains(&self.public_key.len())
            && name_fits(&self.name)
            && self.transports.len() <= MAX_TRANSPORTS
            && self
                .transports
                .iter()
                .all(|transport| text_fits(transport, MAX_TRANSPORT_CHARS))
    }
}

/// Gives `true` if `name` has 1 to [`MAX_NAME_CHARS`] characters and no NUL character.
#[must_use]
pub fn name_fits(name: &str) -> bool {
    text_fits(name, MAX_NAME_CHARS)
}

/// Gives `true` if `text` has 1 to `max` characters and no NUL character. The function
/// `length` of SQLite stops at a NUL character, and PostgreSQL refuses it.
fn text_fits(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.chars().count()) && !text.contains('\0')
}

/// Gives `true` if the server accepts the signature counter `new` after the stored counter
/// `stored` (PKY-4).
///
/// Two counters at zero are a passkey with no counter, for example a synced passkey. A larger
/// counter goes forward. Each other counter goes backward or stays, and it can show a clone.
#[must_use]
pub const fn sign_count_accepted(stored: u32, new: u32) -> bool {
    new > stored || (new == 0 && stored == 0)
}

/// The result of [`PasskeyStore::create_passkey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyCreated {
    /// The store wrote the passkey and its transports.
    Created,
    /// A passkey with the same credential identifier exists. The store wrote nothing.
    CredentialTaken,
    /// The user has the maximum count of passkeys (PKY-4). The store wrote nothing.
    LimitReached,
    /// The batch did not claim the challenge (PKY-9). The challenge is unknown, claimed,
    /// denied or expired, or its user is deleted. The store wrote nothing.
    ChallengeNotClaimed,
}

/// The result of [`PasskeyStore::sign_up_with_passkey`] (PKY-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeySignUp {
    /// The store wrote the principal, the user, the passkey and its transports.
    Created,
    /// The batch did not claim the link. The link is unknown, claimed or expired. The store
    /// wrote nothing.
    LinkNotClaimed,
    /// The batch did not claim the challenge of the passkey. The challenge is unknown, claimed
    /// or expired. The store wrote nothing.
    ChallengeNotClaimed,
    /// A passkey with the same credential identifier exists. The store wrote nothing.
    CredentialTaken,
}

/// The result of [`PasskeyStore::record_passkey_use`] (PKY-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyUse {
    /// The store accepted the counter and wrote the use.
    Accepted,
    /// The counter did not go forward. The passkey can be a clone. The store wrote nothing.
    PossibleClone,
    /// The passkey does not exist, or its user is deleted (STO-19). The store wrote nothing.
    NotFound,
}

/// A passkey that [`PasskeyStore::revoke_passkeys_added_since`] deleted (PKY-11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedPasskey {
    /// The identifier of the row.
    pub id: PasskeyId,
    /// The COSE identifier of the algorithm (PKY-2).
    pub algorithm: i32,
    /// The name that the user gave to the passkey.
    pub name: String,
}

/// The result of [`PasskeyStore::revoke_passkeys_added_since`] (PKY-11).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked {
    /// The deleted passkeys. The first registered passkey is first.
    pub passkeys: Vec<RevokedPasskey>,
    /// The deleted sessions.
    pub sessions: Vec<SessionId>,
}

/// The repository trait of the passkeys feature (STO-2).
///
/// A passkey of a deleted user does not operate (STO-19). No function gives it, and no function
/// changes it. A purge of the user deletes the passkeys and their transports (STO-14).
pub trait PasskeyStore: MaybeSend + MaybeSync {
    /// Writes the passkey `passkey` and its transports if the user has fewer than `max`
    /// passkeys (PKY-4). One batch (STO-3).
    ///
    /// The store examines the results in this sequence. Each result writes nothing:
    ///
    /// 1. A value that does not fit its column ([`StoredPasskey::fits_the_columns`]) gives
    ///    [`StoreError::Constraint`]. The store examines it before the first statement.
    /// 2. An unknown user and a deleted user (STO-19) give [`StoreError::Deleted`].
    /// 3. A credential that exists gives [`PasskeyCreated::CredentialTaken`].
    /// 4. A user with `max` passkeys gives [`PasskeyCreated::LimitReached`].
    ///
    /// Thus a credential that exists gives its own result, also at the maximum. The batch
    /// examines the count of the passkeys of the user, thus two calls at the same time do not
    /// pass the maximum. A duplicate identifier also gives [`StoreError::Constraint`].
    fn create_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>>;

    /// Claims the challenge `challenge` at `now`, and writes the passkey `passkey` and its
    /// transports if the user has fewer than `max` passkeys (PKY-4, PKY-9). One batch (STO-3).
    ///
    /// A route that registers a passkey calls this function. The claim has the rules of
    /// `claim_challenge` of the kernel: the challenge is not consumed, not denied and not
    /// expired at `now`, and its user is not deleted (ARC-6, STO-19).
    ///
    /// The store examines the results in this sequence. Each result writes nothing, and the
    /// challenge stays unclaimed:
    ///
    /// 1. A value that does not fit its column ([`StoredPasskey::fits_the_columns`]) gives
    ///    [`StoreError::Constraint`]. The store examines it before the first statement.
    /// 2. An unknown user and a deleted user (STO-19) give [`StoreError::Deleted`].
    /// 3. A challenge that the batch cannot claim gives [`PasskeyCreated::ChallengeNotClaimed`].
    /// 4. A credential that exists gives [`PasskeyCreated::CredentialTaken`].
    /// 5. A user with `max` passkeys gives [`PasskeyCreated::LimitReached`].
    ///
    /// Thus a deny, a password change, a password reset or a deletion of the user that ends the
    /// challenge before the batch also stops the passkey (SES-11). A batch that ends the
    /// challenge after this batch sees the new passkey. A duplicate identifier also gives
    /// [`StoreError::Constraint`].
    fn register_passkey<'a>(
        &'a self,
        passkey: &'a StoredPasskey,
        max: u32,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeyCreated, StoreError>>;

    /// Claims the link `link` and the challenge `challenge` at `now`, and writes the user `user`
    /// with its principal and the passkey `passkey` with its transports (PKY-13). One batch
    /// (STO-3). The user of `passkey` is `user`, and `now` is the time of creation of the user.
    ///
    /// The two claims have the rules of `claim_challenge` of the kernel: the challenge is not
    /// consumed and not expired at `now` (ARC-6). Thus a password and a passkey cannot use one
    /// link together.
    ///
    /// The store examines the results in this sequence. Each result writes nothing, and the two
    /// challenges stay unclaimed:
    ///
    /// 1. A value that does not fit its column ([`StoredPasskey::fits_the_columns`]) gives
    ///    [`StoreError::Constraint`]. The store examines it before the first statement.
    /// 2. A link that the batch cannot claim gives [`PasskeySignUp::LinkNotClaimed`].
    /// 3. A challenge that the batch cannot claim gives [`PasskeySignUp::ChallengeNotClaimed`].
    /// 4. A user with the identifier or the address of an existing user gives
    ///    [`StoreError::Constraint`] (STO-20).
    /// 5. A credential that exists gives [`PasskeySignUp::CredentialTaken`].
    fn sign_up_with_passkey<'a>(
        &'a self,
        user: &'a User,
        passkey: &'a StoredPasskey,
        link: ChallengeId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasskeySignUp, StoreError>>;

    /// Finds the passkey with the credential identifier `credential_id`, with its transports.
    /// One statement with a join (STO-15). Gives `None` for a passkey of a deleted user
    /// (STO-19).
    fn find_passkey<'a>(
        &'a self,
        credential_id: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<StoredPasskey>, StoreError>>;

    /// Lists the passkeys of `user`, each one with its transports. The first registered passkey
    /// is first. One statement with a join (STO-15). Gives an empty list for a deleted user
    /// (STO-19).
    fn list_passkeys(&self, user: UserId) -> BoxFuture<'_, Result<Vec<StoredPasskey>, StoreError>>;

    /// Writes `name` as the name of the passkey `id` of `user`. One statement.
    ///
    /// Gives [`StoreError::Constraint`] for a name that does not fit the column ([`name_fits`]).
    /// The store examines the name before the first statement, thus this result comes before
    /// each other result. Gives `false`, and writes nothing, for a passkey of a different user
    /// and for a deleted user (STO-19).
    fn rename_passkey<'a>(
        &'a self,
        user: UserId,
        id: PasskeyId,
        name: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Deletes the passkey `id` of `user` with its transports (STO-14). One statement.
    ///
    /// Gives `false`, and deletes nothing, for a passkey of a different user and for a deleted
    /// user (STO-19).
    fn delete_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Records a use of the passkey `id` with the signature counter `sign_count` and the
    /// backed-up flag `backed_up` at `now` (PKY-4). One batch (STO-3).
    ///
    /// The batch writes `sign_count`, `backed_up` and `now` as `last_used_at` only if
    /// [`sign_count_accepted`] accepts the counter against the stored counter. The comparison
    /// and the write are atomic. Thus of two uses with the same counter above zero, the store
    /// accepts one.
    fn record_passkey_use(
        &self,
        id: PasskeyId,
        sign_count: u32,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<PasskeyUse, StoreError>>;

    /// Records a use of the passkey `id` at `now` with the backed-up flag `backed_up`, and keeps
    /// the stored signature counter (PKY-4, PKY-10). One batch (STO-3).
    ///
    /// The sign-in calls it when the application permits a counter that goes backward. The user
    /// sees the time of the use and the flag in the list of the passkeys. Gives `false`, and
    /// writes nothing, for a passkey that does not exist and for a deleted user (STO-19).
    fn record_passkey_use_keeping_counter(
        &self,
        id: PasskeyId,
        backed_up: bool,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the purpose
    /// `passkey_registration`, for a user that is not deleted (PKY-9, STO-19). One statement.
    ///
    /// Gives the row also if it expired or a caller consumed it. The caller examines the user
    /// and the expiry, and the claim examines the expiry and the consumption again (ARC-6).
    fn find_registration_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the purpose `passkey_sign_in`
    /// (PKY-10). One statement. Such a challenge has no user.
    ///
    /// Gives the row also if it expired or a caller consumed it. The caller examines the expiry,
    /// and the claim examines the expiry and the consumption again (ARC-6).
    fn find_sign_in_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the purpose `passkey_sign_up`
    /// (PKY-13). One statement. Such a challenge has no user.
    ///
    /// Gives the row also if it expired or a caller consumed it. The caller examines the expiry,
    /// and the batch of the sign-up examines the expiry and the consumption again (ARC-6).
    fn find_sign_up_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the purpose
    /// `passkey_second_factor` or `passkey_step_up`, for a user that is not deleted (PKY-12,
    /// STO-19). One statement.
    ///
    /// Gives the row also if it expired or a caller consumed it. The caller examines the purpose,
    /// the user and the expiry, and the claim examines the expiry and the consumption again
    /// (ARC-6).
    fn find_factor_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>>;

    /// Deletes the passkey `id` of `user` with its transports, only if the user has a different
    /// passkey with an algorithm of [`ML_DSA_ALGORITHMS`] (PKY-10, STO-14). One statement, or one
    /// batch that locks the user first (STO-3).
    ///
    /// Thus of two deletions of the last two ML-DSA passkeys at the same time, one stays.
    /// Gives `false`, and deletes nothing, for the last ML-DSA passkey, for a passkey of a
    /// different user and for a deleted user (STO-19).
    fn delete_passkey_if_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes the passkey `id` of `user` with its transports, only if the user has a different
    /// passkey of any algorithm (PKY-12, PKY-14, STO-14). One statement, or one batch that
    /// locks the user first (STO-3).
    ///
    /// Thus the last passkey stays as a second factor. Gives `false`, and deletes nothing, for
    /// the last passkey, for a passkey of a different user and for a deleted user (STO-19).
    fn delete_passkey_if_any_other(
        &self,
        user: UserId,
        id: PasskeyId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Removes what a person got from a denied sign-in that completed (PKY-11, SES-11). One
    /// batch that locks the user first (STO-3):
    ///
    /// 1. It ends at `now` each open sign-in and each open registration of `user`
    ///    (`challenges_deny_user.sql`).
    /// 2. It deletes each passkey of `user` with `created_at` at or after `since`, also the last
    ///    sign-in method, with its transports (STO-14).
    /// 3. It deletes all sessions of `user`.
    ///
    /// Gives the deleted passkeys and the deleted sessions. A repeat gives two empty lists. For
    /// a deleted user (STO-19), the batch changes nothing and gives two empty lists.
    ///
    /// A registration and a write of a session lock the same user row. A registration that
    /// writes before the batch gives a passkey that the batch deletes. A registration after the
    /// batch finds its challenge ended, and it writes nothing. A session that a sign-in writes
    /// after the batch stays: the sign-in reads its passkey again (PKY-10).
    ///
    /// A store that reads the rows after its commit gives the error of a row that pqauth cannot
    /// read in the [`Committed`] value, and the batch stays committed (STO-3).
    fn revoke_passkeys_added_since(
        &self,
        user: UserId,
        since: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Committed<Revoked>, StoreError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pky_4_a_user_has_a_maximum_of_50_passkeys_by_default() {
        assert_eq!(DEFAULT_MAX_PASSKEYS, 50);
    }

    #[test]
    fn pky_4_two_counters_at_zero_are_accepted() {
        assert!(sign_count_accepted(0, 0));
    }

    #[test]
    fn pky_4_a_counter_that_goes_forward_is_accepted() {
        assert!(sign_count_accepted(0, 1));
        assert!(sign_count_accepted(7, 8));
        assert!(sign_count_accepted(7, u32::MAX));
    }

    #[test]
    fn pky_4_a_counter_that_goes_back_or_stays_is_a_possible_clone() {
        assert!(!sign_count_accepted(7, 7));
        assert!(!sign_count_accepted(7, 6));
        assert!(!sign_count_accepted(7, 0));
        assert!(!sign_count_accepted(u32::MAX, u32::MAX));
    }

    fn passkey() -> StoredPasskey {
        let at = Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
        StoredPasskey {
            id: PasskeyId::new(at, [1; 10]).unwrap(),
            user_id: UserId::new(at, [2; 10]).unwrap(),
            credential_id: vec![3; MIN_CREDENTIAL_ID_LEN],
            public_key: vec![4; 1952],
            algorithm: -49,
            sign_count: 0,
            user_verified_at_registration: true,
            backup_eligible: false,
            backed_up: false,
            aaguid: [5; 16],
            name: "Laptop".to_owned(),
            transports: BTreeSet::from(["internal".to_owned()]),
            created_at: at,
            last_used_at: None,
        }
    }

    #[test]
    fn pky_4_a_passkey_has_a_maximum_of_16_transports() {
        let transports = |count: usize| (0..count).map(|n| format!("t{n}")).collect();
        let mut most = passkey();
        most.transports = transports(16);
        assert!(most.fits_the_columns());
        let mut more = passkey();
        more.transports = transports(17);
        assert!(!more.fits_the_columns());
    }

    #[test]
    fn pky_4_a_name_or_a_transport_with_a_nul_character_does_not_fit() {
        assert!(!name_fits("a\0b"));
        assert!(!name_fits(&format!("a\0{}", "n".repeat(MAX_NAME_CHARS))));
        let mut transport = passkey();
        transport.transports = BTreeSet::from(["usb\0".to_owned()]);
        assert!(!transport.fits_the_columns());
        let mut name = passkey();
        name.name = "Lap\0top".to_owned();
        assert!(!name.fits_the_columns());
    }

    #[test]
    fn pky_2_sto_13_a_passkey_fits_the_columns_only_with_the_limits() {
        assert!(passkey().fits_the_columns());
        let cases: [fn(&mut StoredPasskey); 9] = [
            |p| p.algorithm = -257,
            |p| p.credential_id = vec![3; MIN_CREDENTIAL_ID_LEN - 1],
            |p| p.credential_id = vec![3; MAX_CREDENTIAL_ID_LEN + 1],
            |p| p.public_key = Vec::new(),
            |p| p.public_key = vec![4; MAX_PUBLIC_KEY_LEN + 1],
            |p| p.name = String::new(),
            |p| p.name = "é".repeat(MAX_NAME_CHARS + 1),
            |p| p.transports = BTreeSet::from([String::new()]),
            |p| p.transports = BTreeSet::from(["x".repeat(MAX_TRANSPORT_CHARS + 1)]),
        ];
        for change in cases {
            let mut changed = passkey();
            change(&mut changed);
            assert!(!changed.fits_the_columns(), "{changed:?}");
        }
        let mut longest = passkey();
        longest.name = "é".repeat(MAX_NAME_CHARS);
        longest.credential_id = vec![3; MAX_CREDENTIAL_ID_LEN];
        longest.public_key = vec![4; MAX_PUBLIC_KEY_LEN];
        assert!(longest.fits_the_columns());
    }
}
