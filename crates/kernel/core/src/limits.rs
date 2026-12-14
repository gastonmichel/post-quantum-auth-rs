//! The rate limits of the kernel (ARC-7).
//!
//! The kernel counts requests in fixed windows over the `KeyValue` port, with
//! the fallback of STO-8. A refused request gets `rate_limited` and the time
//! for the `Retry-After` header.

use core::net::{IpAddr, Ipv6Addr};
use core::time::Duration;

use pqauth_types::{ChallengeId, MessageId, Timestamp, UserId};
use serde::Serialize;

use crate::context::Cx;
use crate::counters::Counted;
use crate::error::{AuthError, ErrorCategory, ErrorCode};
use crate::events::{Actor, Event, EventKind, Outcome, record};
use crate::kernel::{after, new_id, now, until};
use crate::mail::{OutboundEmail, RequestData, SecondFactorAttempts, SignInLocked};
use crate::route::RateClass;
use crate::sign_in::{known_device, send_mail};

/// A maximum count of requests in a fixed window (ARC-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// The maximum count of requests in one window.
    pub max: u64,
    /// The length of the window. The window starts at the first request.
    pub window: Duration,
}

impl Limit {
    /// Makes a limit of `max` requests in `window`.
    #[must_use]
    pub const fn new(max: u64, window: Duration) -> Self {
        Self { max, window }
    }
}

/// The settings of the rate limits (ARC-7). You can configure each value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimits {
    /// The limit by client address for the operations that verify a credential.
    pub credential: Limit,
    /// The limit by client address for the operations that send mail or SMS.
    pub send: Limit,
    /// The limit by client address for the operations that issue or refresh tokens.
    pub token: Limit,
    /// The limit by client address for all other operations.
    pub default: Limit,
    /// The limit by target identifier on sign-in and code verification.
    pub identifier: Limit,
    /// The limit of messages for one recipient address (CRD-1).
    pub recipient: Limit,
    /// The lock of password sign-in for unknown browsers.
    pub lock: LockPolicy,
}

/// The lock of password sign-in for unknown browsers (ARC-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    /// The count of wrong passwords for one identifier that starts the lock.
    pub failures: u64,
    /// The window in which the kernel counts the wrong passwords.
    pub window: Duration,
    /// The time of the lock.
    pub duration: Duration,
}

impl Default for RateLimits {
    /// The values of ARC-7: 5 credential requests and 3 send requests in a
    /// minute, and 100 other requests in 10 seconds. A lock after 10 wrong
    /// passwords in 15 minutes, for 15 minutes. ARC-7 gives no value for the
    /// token class and for the identifier. The kernel uses 30 token requests
    /// and 10 requests for one identifier in a minute. CRD-1 gives 3 messages
    /// for one recipient in an hour.
    fn default() -> Self {
        const MINUTE: Duration = Duration::from_mins(1);
        Self {
            credential: Limit::new(5, MINUTE),
            send: Limit::new(3, MINUTE),
            token: Limit::new(30, MINUTE),
            default: Limit::new(100, Duration::from_secs(10)),
            identifier: Limit::new(10, MINUTE),
            recipient: Limit::new(3, Duration::from_hours(1)),
            lock: LockPolicy {
                failures: 10,
                window: Duration::from_mins(15),
                duration: Duration::from_mins(15),
            },
        }
    }
}

/// The limit that stopped a request, in an audit event (PLT-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LimitScope {
    /// The limit by client address of the credential class.
    Credential,
    /// The limit by client address of the send class.
    Send,
    /// The limit by client address of the token class.
    Token,
    /// The limit by client address of the default class.
    Default,
    /// The limit by target identifier.
    Identifier,
    /// The lock of password sign-in for unknown browsers.
    PasswordLock,
    /// The lock of second-factor verification for a user (TFA-7).
    SecondFactorLock,
}

impl RateLimits {
    /// Gives the name of each limit with a maximum of 0 or a window of 0 (ARC-7). A lock with
    /// a duration of 0 also has no effect. Thus it is the same problem of the lock.
    pub(crate) fn zero_limits(&self) -> impl Iterator<Item = &'static str> {
        let limits = [
            ("credential", self.credential),
            ("send", self.send),
            ("token", self.token),
            ("default", self.default),
            ("identifier", self.identifier),
            ("recipient", self.recipient),
            // The shorter of the window and the duration is 0 if one of them is 0.
            (
                "lock",
                Limit::new(self.lock.failures, self.lock.window.min(self.lock.duration)),
            ),
        ];
        limits
            .into_iter()
            .filter(|(_, limit)| limit.max == 0 || limit.window.is_zero())
            .map(|(name, _)| name)
    }

    fn of(&self, class: RateClass) -> (Limit, &'static str, LimitScope) {
        match class {
            RateClass::Credential => (self.credential, "credential", LimitScope::Credential),
            RateClass::Send => (self.send, "send", LimitScope::Send),
            RateClass::Token => (self.token, "token", LimitScope::Token),
            RateClass::Default => (self.default, "default", LimitScope::Default),
        }
    }
}

/// Counts one request of the class `class` from the client address of the caller (ARC-7).
///
/// The binding calls this function before it parses the body. The binding
/// refuses an HTTP request with no client address before this call.
///
/// A call from the code of the application has no client address. Thus it
/// has no limit by address, and the kernel counts nothing. The other limits
/// still apply. If the application gives a client address, this limit also
/// applies (ARC-7).
///
/// # Errors
///
/// Returns `rate_limited` with the time for `Retry-After` when the count is
/// over the limit of the class.
pub async fn limit_address(cx: &Cx<'_>, class: RateClass) -> Result<(), AuthError> {
    let (limit, name, scope) = cx.auth().rate_limits().of(class);
    let Some(address) = cx.caller().client_address else {
        return Ok(());
    };
    let address = group(address);
    count(cx, &format!("pqauth:rate:{name}:{address}"), limit, scope).await
}

/// Gives the text of the group of `address` for the limit (ADP-8).
///
/// An IPv4-mapped address is its plain IPv4 address. An IPv6 address is its /64 network.
fn group(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let network = Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX));
            format!("{network}/64")
        }
    }
}

/// Counts one request on `key`, and refuses it when the count is over `limit`.
async fn count(cx: &Cx<'_>, key: &str, limit: Limit, scope: LimitScope) -> Result<(), AuthError> {
    let counted = cx.auth().counters().increment(key, limit.window).await;
    let counted = alert(cx, counted).await;
    if counted.count > limit.max {
        // ARC-7: Retry-After is the time that remains in the window, with a minimum of 1 second.
        let retry_after = counted.remaining.max(Duration::from_secs(1));
        return Err(refuse(cx, scope, retry_after).await);
    }
    Ok(())
}

/// Emits the alert event of STO-8 when the key-value store stops, and gives the value.
async fn alert<T>(cx: &Cx<'_>, counted: Counted<T>) -> T {
    if counted.outage {
        let event =
            Event::new(EventKind::KeyValueUnavailable, Outcome::Failure).actor(Actor::System);
        record(cx, event).await;
    }
    counted.value
}

/// Emits the event of a stopped request (PLT-2), and gives the error with `Retry-After`.
async fn refuse(cx: &Cx<'_>, scope: LimitScope, retry_after: Duration) -> AuthError {
    record(
        cx,
        Event::new(EventKind::RateLimited(scope), Outcome::Failure),
    )
    .await;
    AuthError::new(ErrorCode::RateLimited).with_retry_after(retry_after)
}

/// Gives the identifier in the form that the keys of the counters use.
fn normalized(identifier: &str) -> String {
    identifier.trim().to_lowercase()
}

/// Counts one request for the target identifier `identifier` (ARC-7).
///
/// The identifier is an email, a username or a user id. A feature calls this
/// function on sign-in and on code verification. Thus the kernel limits a
/// distributed attack on one account, also when each address stays below
/// its limit. The kernel counts an identifier that has no account in the
/// same way.
///
/// # Errors
///
/// Returns `rate_limited` with the time for `Retry-After` when the count is
/// over the limit.
pub async fn limit_identifier(cx: &Cx<'_>, identifier: &str) -> Result<(), AuthError> {
    let limit = cx.auth().rate_limits().identifier;
    let key = format!("pqauth:rate:identifier:{}", normalized(identifier));
    count(cx, &key, limit, LimitScope::Identifier).await
}

/// Counts one message to the recipient `address` (ARC-7, CRD-1).
///
/// A route that sends a message to an address that the caller gives calls
/// this function before it sends the message. The function gives `true` when
/// the message is in the limit. When it gives `false`, the route sends no
/// message. The route must not show this result to the caller.
pub async fn limit_recipient(cx: &Cx<'_>, address: &str) -> bool {
    let limit = cx.auth().rate_limits().recipient;
    let key = format!("pqauth:rate:recipient:{}", normalized(address));
    let counted = cx.auth().counters().increment(&key, limit.window).await;
    alert(cx, counted).await.count <= limit.max
}

/// Counts one wrong password for `identifier` (ARC-7).
///
/// When the count gets to the limit in the window, the kernel locks password
/// sign-in for `identifier`. The kernel counts an identifier that has no
/// account in the same way. Thus the lock does not show if an account exists.
///
/// `user` is the account of `identifier`, or `None` when no account exists.
/// For each new lock, the kernel emits one `sign_in_locked` event with
/// `user` as the subject. If the address of `user` is verified, the kernel
/// also sends one `SignInLocked` message (ADP-20).
///
/// The kernel emits the event before it sends the message. If the kernel
/// cannot send the message, it continues and sends nothing (ARC-11).
///
/// # Errors
///
/// Returns an internal error if the clock fails.
pub async fn count_password_failure(
    cx: &Cx<'_>,
    identifier: &str,
    user: Option<UserId>,
) -> Result<(), AuthError> {
    let policy = cx.auth().rate_limits().lock;
    let identifier = normalized(identifier);
    let failures = cx
        .auth()
        .counters()
        .increment(&format!("pqauth:failures:{identifier}"), policy.window)
        .await;
    if alert(cx, failures).await.count >= policy.failures {
        let now = now(cx.auth())?;
        let key = format!("pqauth:lock:{identifier}");
        if lock_end(cx, &key, now).await.is_some() {
            return Ok(());
        }
        // ARC-7: one notice for each new lock. Many callers can read "no
        // lock" at the same time. Only the caller that gets the count 1 of
        // the claim starts the lock. The claim ends with the lock.
        let claim = cx
            .auth()
            .counters()
            .increment(&format!("pqauth:lock-claim:{identifier}"), policy.duration)
            .await;
        if alert(cx, claim).await.count != 1 {
            return Ok(());
        }
        let end = after(now, policy.duration)?;
        let value = end.unix_micros().to_be_bytes();
        let set = cx
            .auth()
            .counters()
            .set(&key, &value, policy.duration)
            .await;
        alert(cx, set).await;
        let mut locked = Event::new(EventKind::SignInLocked, Outcome::Success).actor(Actor::System);
        if let Some(user) = user {
            locked = locked.subject(user);
        }
        record(cx, locked).await;
        if let Some(user) = user {
            // ARC-11: a notification has no delivery guarantee. A failed
            // notice does not hide the result of the wrong password.
            let _ = notify_lock(cx, user, now, end).await;
        }
    }
    Ok(())
}

/// Sends the `SignInLocked` message to `user`, if the address of `user` is verified (ARC-7, ADP-20).
///
/// With no mailer, the kernel sends nothing.
async fn notify_lock(
    cx: &Cx<'_>,
    user: UserId,
    now: Timestamp,
    end: Timestamp,
) -> Result<(), AuthError> {
    let auth = cx.auth();
    if auth.mailer().is_none() {
        return Ok(());
    }
    let Some(user) = auth.store().find_user(user).await? else {
        return Ok(());
    };
    let (Some(email), Some(_)) = (user.email, user.email_verified_at) else {
        return Ok(());
    };
    let message = SignInLocked {
        to: email,
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        display_name: user.name,
        occurred_at: now,
        locked_until: end,
        request: RequestData {
            client_address: cx.caller().client_address,
            user_agent: cx.caller().user_agent.clone(),
        },
    };
    send_mail(cx, OutboundEmail::SignInLocked(message))
}

/// Refuses password sign-in for a locked `identifier` on an unknown browser (ARC-7, SES-10).
///
/// `user` is the account of `identifier`, or `None` when no account exists.
/// A browser with a valid known-device token for `user` is exempt. A browser
/// for an identifier with no account is never known. Thus the response is
/// the same for a known and an unknown identifier.
///
/// # Errors
///
/// Returns `rate_limited` with the time to the end of the lock, or an
/// internal error if a port fails.
pub async fn check_password_lock(
    cx: &Cx<'_>,
    identifier: &str,
    user: Option<UserId>,
) -> Result<(), AuthError> {
    let key = format!("pqauth:lock:{}", normalized(identifier));
    let stored = alert(cx, cx.auth().counters().get(&key).await).await;
    let now = now(cx.auth())?;
    let Some(end) = stored
        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
        .and_then(|bytes| Timestamp::from_unix_micros(i64::from_be_bytes(bytes)).ok())
        .filter(|end| *end > now)
    else {
        return Ok(());
    };
    let known = match user {
        Some(user) => known_device(cx, user, now).await?.is_some(),
        None => false,
    };
    if known {
        return Ok(());
    }
    Err(refuse(cx, LimitScope::PasswordLock, until(now, end)).await)
}

/// Refuses second-factor verification for `user` while the lock of TFA-7 applies.
///
/// The kernel calls this function before it calls a factor verifier, for a pending
/// challenge and for a step-up. A known device gives no exemption (TFA-7).
///
/// # Errors
///
/// Returns `rate_limited` with the time to the end of the lock, or an internal error if
/// the clock fails.
pub async fn check_second_factor_lock(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    let now = now(cx.auth())?;
    let key = format!("pqauth:second-factor-lock:{user}");
    match lock_end(cx, &key, now).await {
        Some(end) => Err(refuse(cx, LimitScope::SecondFactorLock, until(now, end)).await),
        None => Ok(()),
    }
}

/// The values of TFA-7: 10 wrong answers of one user in 15 minutes give a lock of 15
/// minutes. The values are fixed. The lock of password sign-in (ARC-7) does not change them.
const SECOND_FACTOR_LOCK: LockPolicy = LockPolicy {
    failures: 10,
    window: Duration::from_mins(15),
    duration: Duration::from_mins(15),
};

/// The time before the end of a window at which the kernel stops giving attempts back.
///
/// The count of the given-back attempts must end before the count of the reserved
/// attempts. Thus a count of an old window never gives more attempts in a new window.
const GIVE_BACK_MARGIN: Duration = Duration::from_secs(1);

/// One attempt in one counter, reserved before a verifier examines an answer (TFA-7).
struct Slot {
    /// The key of the counter of the reserved attempts.
    key: String,
    /// The count of the reserved attempts after this reservation.
    count: u64,
    /// The end of the window of the counter.
    end: Timestamp,
}

/// The attempts that the kernel reserved for one answer: one attempt of the challenge, if
/// one, and one attempt of the user (TFA-7).
///
/// A wrong answer keeps the attempts: call [`Reservation::wrong_answer`]. A correct
/// answer and an error of the server give them back: call [`Reservation::give_back`].
pub(crate) struct Reservation {
    user: UserId,
    challenge: Option<Slot>,
    for_user: Slot,
}

/// Reserves one attempt in the counter `key`, if the attempts that are not given back stay
/// at `limit` or lower. Gives the slot, or `None` and the time that remains in the window.
async fn reserve(
    cx: &Cx<'_>,
    key: String,
    limit: u64,
    window: Duration,
) -> Result<Result<Slot, Duration>, AuthError> {
    let now = now(cx.auth())?;
    let counted = alert(cx, cx.auth().counters().increment(&key, window).await).await;
    let slot = Slot {
        end: after(now, counted.remaining)?,
        count: counted.count,
        key,
    };
    if counted
        .count
        .saturating_sub(given_back(cx, &slot.key).await)
        > limit
    {
        give_back(cx, &slot).await;
        return Ok(Err(counted.remaining));
    }
    Ok(Ok(slot))
}

/// Gives the count of the attempts of the counter `key` that the kernel gave back.
///
/// A counter of the `KeyValue` port has no value that the kernel can read. Thus each give-back
/// also writes the count to a second key. A write that comes late can write a lower count.
/// A lower count gives fewer attempts, never more.
async fn given_back(cx: &Cx<'_>, key: &str) -> u64 {
    let value = alert(
        cx,
        cx.auth().counters().get(&format!("{key}:given-back")).await,
    )
    .await;
    value
        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
        .map_or(0, u64::from_be_bytes)
}

/// Gives the attempt of `slot` back. The kernel does nothing in the last second of the
/// window, because the window of the reserved attempts ends soon after.
async fn give_back(cx: &Cx<'_>, slot: &Slot) {
    let Ok(now) = now(cx.auth()) else {
        return;
    };
    let ttl = until(now, slot.end).saturating_sub(GIVE_BACK_MARGIN);
    if ttl.is_zero() {
        return;
    }
    let counters = cx.auth().counters();
    let returned = counters
        .increment(&format!("{}:returned", slot.key), ttl)
        .await;
    let returned = alert(cx, returned).await.count;
    let value = returned.to_be_bytes();
    let written = counters
        .set(&format!("{}:given-back", slot.key), &value, ttl)
        .await;
    alert(cx, written).await;
}

/// Reserves one attempt of `user`, and one attempt of the challenge `challenge` if one,
/// before a verifier examines an answer (TFA-7).
///
/// The challenge has `max_attempts` attempts until `expires_at`. Thus answers at the same
/// time cannot examine more answers than the two limits permit.
///
/// # Errors
///
/// Returns `challenge_consumed` when no attempt of the challenge remains, `rate_limited`
/// when no attempt of the user remains, or an internal error if the clock fails.
pub(crate) async fn reserve_second_factor_attempt(
    cx: &Cx<'_>,
    user: UserId,
    challenge: Option<(ChallengeId, u32, Timestamp)>,
) -> Result<Reservation, AuthError> {
    let policy = SECOND_FACTOR_LOCK;
    let mut challenge_slot = None;
    if let Some((id, max_attempts, expires_at)) = challenge {
        let window = until(now(cx.auth())?, expires_at);
        let key = format!("pqauth:challenge-answers:{id}");
        // The answers that the verifiers examine now use each attempt that remains. Thus
        // the challenge ends after them, as for a winner of the claim (ARC-6).
        match reserve(cx, key, u64::from(max_attempts), window).await? {
            Ok(slot) => challenge_slot = Some(slot),
            Err(_) => return Err(AuthError::new(ErrorCode::ChallengeConsumed)),
        }
    }
    let key = format!("pqauth:second-factor-failures:{user}");
    match reserve(cx, key, policy.failures, policy.window).await? {
        Ok(for_user) => Ok(Reservation {
            user,
            challenge: challenge_slot,
            for_user,
        }),
        Err(remaining) => {
            if let Some(slot) = &challenge_slot {
                give_back(cx, slot).await;
            }
            Err(refuse(cx, LimitScope::SecondFactorLock, remaining).await)
        }
    }
}

impl Reservation {
    /// Gives the attempts back, after a correct answer or an error of the server (TFA-7).
    pub(crate) async fn give_back(self, cx: &Cx<'_>) {
        if let Some(slot) = &self.challenge {
            give_back(cx, slot).await;
        }
        give_back(cx, &self.for_user).await;
    }

    /// Keeps the attempts if `error` is a wrong answer, and gives `true`. Gives the attempts
    /// back for an error of the server, and gives `false` (TFA-7): only a wrong answer counts.
    ///
    /// # Errors
    ///
    /// Returns an internal error if the clock fails.
    pub(crate) async fn after_error(
        self,
        cx: &Cx<'_>,
        error: &AuthError,
    ) -> Result<bool, AuthError> {
        if error.code().category() == ErrorCategory::Internal {
            self.give_back(cx).await;
            return Ok(false);
        }
        self.wrong_answer(cx).await?;
        Ok(true)
    }

    /// Keeps the attempts of a wrong answer (TFA-7).
    ///
    /// When the wrong answers of the user get to the limit in the window, the kernel stops
    /// second-factor verification for the user. The values are fixed (TFA-7): 10 failures in
    /// 15 minutes give a lock of 15 minutes. For each new lock,
    /// the kernel emits one `second_factor_locked` event and sends one `SecondFactorAttempts`
    /// message to a verified address (ADP-20). If it cannot send the message, it continues
    /// (ARC-11).
    ///
    /// # Errors
    ///
    /// Returns an internal error if the clock fails.
    async fn wrong_answer(self, cx: &Cx<'_>) -> Result<(), AuthError> {
        let failures = self
            .for_user
            .count
            .saturating_sub(given_back(cx, &self.for_user.key).await);
        count_second_factor_failure(cx, self.user, failures).await
    }
}

/// Starts the lock of TFA-7 for `user` when `failures` wrong answers get to the limit.
async fn count_second_factor_failure(
    cx: &Cx<'_>,
    user: UserId,
    failures: u64,
) -> Result<(), AuthError> {
    let policy = SECOND_FACTOR_LOCK;
    if failures < policy.failures {
        return Ok(());
    }
    let now = now(cx.auth())?;
    let key = format!("pqauth:second-factor-lock:{user}");
    if lock_end(cx, &key, now).await.is_some() {
        return Ok(());
    }
    // TFA-7: one notice for each new lock, as for the password lock (ARC-7).
    let claim = cx
        .auth()
        .counters()
        .increment(
            &format!("pqauth:second-factor-lock-claim:{user}"),
            policy.duration,
        )
        .await;
    if alert(cx, claim).await.count != 1 {
        return Ok(());
    }
    let end = after(now, policy.duration)?;
    let value = end.unix_micros().to_be_bytes();
    let set = cx
        .auth()
        .counters()
        .set(&key, &value, policy.duration)
        .await;
    alert(cx, set).await;
    let locked = Event::new(EventKind::SecondFactorLocked, Outcome::Success)
        .actor(Actor::System)
        .subject(user);
    record(cx, locked).await;
    // ARC-11: a notification has no delivery guarantee.
    let _ = notify_second_factor_lock(cx, user, now).await;
    Ok(())
}

/// Sends the `SecondFactorAttempts` message to `user`, if the address of `user` is verified
/// (TFA-7, ADP-20). With no mailer, the kernel sends nothing.
async fn notify_second_factor_lock(
    cx: &Cx<'_>,
    user: UserId,
    now: Timestamp,
) -> Result<(), AuthError> {
    let auth = cx.auth();
    if auth.mailer().is_none() {
        return Ok(());
    }
    let Some(user) = auth.store().find_user(user).await? else {
        return Ok(());
    };
    let (Some(email), Some(_)) = (user.email, user.email_verified_at) else {
        return Ok(());
    };
    let message = SecondFactorAttempts {
        to: email,
        locale: cx.caller().locale.clone(),
        message_id: new_id(auth, now, MessageId::new)?,
        display_name: user.name,
        occurred_at: now,
        request: RequestData {
            client_address: cx.caller().client_address,
            user_agent: cx.caller().user_agent.clone(),
        },
    };
    send_mail(cx, OutboundEmail::SecondFactorAttempts(message))
}

/// Gives the end of the lock in `key`, if the lock did not end at `now`.
async fn lock_end(cx: &Cx<'_>, key: &str, now: Timestamp) -> Option<Timestamp> {
    alert(cx, cx.auth().counters().get(key).await)
        .await
        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
        .and_then(|bytes| Timestamp::from_unix_micros(i64::from_be_bytes(bytes)).ok())
        .filter(|end| *end > now)
}
