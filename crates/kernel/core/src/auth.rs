//! The `Auth` handle and its builder (ARC-3, ARC-10, POL-7).
//!
//! The builder reads no environment variable. Typestate makes sure at
//! compile time that the application gives the base URL and the store.
//! `build` validates all other items, and it returns all problems together.
//!
//! The compiler refuses `build` without the base URL and the store:
//!
//! ```compile_fail
//! let _ = pqauth_core::Auth::builder().build();
//! ```

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pqauth_codec::origin::Origin;
use pqauth_crypto::Keyring;
use pqauth_types::PrincipalKind;

use crate::breach::BreachChecker;
use crate::challenge::ChallengeStore;
use crate::contracts::{Contracts, FactorKind};
use crate::counters::Counters;
use crate::device::DeviceStore;
use crate::events::EventSink;
use crate::feature::{Feature, FeatureId, RequiredPort};
use crate::hooks::{DEFAULT_TIME_LIMIT, Hooks};
use crate::kernel_routes::{GetCapabilities, GetOpenApi, KERNEL_ROUTES};
use crate::limits::RateLimits;
use crate::mail::Mailer;
use crate::maintenance::MaintenanceStore;
use crate::operation::Operation as _;
use crate::ports::{
    Blocking, Clock, Duration, Entropy, HttpClient, KeyValue, MaybeSend, MaybeSync, Spawner, Timer,
};
use crate::route::{Route, RouteProblem, check_routes};
use crate::session::{SessionConfig, SessionStore};
use crate::user::UserStore;
use crate::users::SignUpMode;

/// The kernel repository traits, together (ARC-3, STO-2).
///
/// A store crate implements each kernel repository trait. Then this trait
/// applies automatically.
pub trait Store:
    UserStore
    + SessionStore
    + ChallengeStore
    + DeviceStore
    + MaintenanceStore
    + MaybeSend
    + MaybeSync
    + 'static
{
}

impl<T> Store for T where
    T: UserStore
        + SessionStore
        + ChallengeStore
        + DeviceStore
        + MaintenanceStore
        + MaybeSend
        + MaybeSync
        + 'static
{
}

/// The ports that a runtime crate gives: `Clock`, `Timer`, `Spawner`,
/// `Blocking` and the entropy source (ARC-10).
pub trait Runtime {
    /// Gives the clock.
    fn clock(&self) -> Arc<dyn Clock>;
    /// Gives the timer.
    fn timer(&self) -> Arc<dyn Timer>;
    /// Gives the spawner.
    fn spawner(&self) -> Arc<dyn Spawner>;
    /// Gives the blocking port.
    fn blocking(&self) -> Arc<dyn Blocking>;
    /// Gives the entropy source. A runtime crate uses the source of the
    /// operating system through `pqauth-crypto`.
    fn entropy(&self) -> Arc<dyn Entropy>;
}

/// The SQL counter store of a store crate, before the build (STO-8).
///
/// A store crate implements this trait. The builder gives the clock and the
/// entropy source of the runtime to the store at build. The store uses the
/// entropy source to select the writes that also delete expired rows. Thus a
/// test controls that selection.
pub trait SqlCounters: MaybeSend + MaybeSync + 'static {
    /// Gives the `KeyValue` port of the store, with the clock and the entropy source.
    fn into_key_value(
        self: Box<Self>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Arc<dyn KeyValue>;
}

struct RuntimePorts {
    clock: Arc<dyn Clock>,
    timer: Arc<dyn Timer>,
    spawner: Arc<dyn Spawner>,
    blocking: Arc<dyn Blocking>,
    entropy: Arc<dyn Entropy>,
}

struct Inner {
    base_url: Origin,
    keyring: Keyring,
    store: Arc<dyn Store>,
    runtime: RuntimePorts,
    entropy: Arc<dyn Entropy>,
    mailer: Option<Arc<dyn Mailer>>,
    http_client: Option<Arc<dyn HttpClient>>,
    key_value: Option<Arc<dyn KeyValue>>,
    features: Vec<Arc<dyn Feature>>,
    contracts: Contracts,
    sessions: SessionConfig,
    rate_limits: RateLimits,
    counters: Counters,
    sign_up_mode: SignUpMode,
    event_sink: Option<Arc<dyn EventSink>>,
    sink_failures: AtomicU64,
    warnings: Vec<ConfigWarning>,
    hooks: Option<Arc<dyn Hooks>>,
    hook_time_limit: Duration,
    breach_checker: Option<Arc<dyn BreachChecker>>,
    retention_time: Option<Duration>,
    openapi_document: bool,
    capabilities_document: bool,
}

/// The handle of pqauth. It has no type parameters, and a clone of it costs little (ARC-3).
#[derive(Clone)]
pub struct Auth(Arc<Inner>);

impl Auth {
    /// Starts a builder.
    ///
    /// If no feature gives a sign-in method, `build` gives
    /// [`ConfigProblem::NoSignInMethod`] with the names of [`SIGN_IN_FEATURES`] (WS-3).
    #[must_use]
    pub fn builder() -> AuthBuilder<NoBaseUrl, NoStore> {
        AuthBuilder {
            sign_in_features: Some(SIGN_IN_FEATURES),
            ..Self::builder_unchecked()
        }
    }

    /// Starts a builder that does not do the sign-in method check (WS-3).
    ///
    /// A test that makes an `Auth` value with no feature uses this constructor. It is
    /// not part of the supported API.
    #[doc(hidden)]
    #[must_use]
    pub fn builder_unchecked() -> AuthBuilder<NoBaseUrl, NoStore> {
        AuthBuilder {
            base_url: NoBaseUrl,
            store: NoStore,
            keyring: None,
            runtime: None,
            entropy: None,
            mailer: None,
            http_client: None,
            key_value: None,
            counters_sql: None,
            features: Vec::new(),
            sessions: SessionConfig::default(),
            rate_limits: RateLimits::default(),
            sign_up_mode: SignUpMode::default(),
            event_sink: None,
            hooks: None,
            hook_time_limit: DEFAULT_TIME_LIMIT,
            breach_checker: None,
            no_breach_check: false,
            retention_time: None,
            openapi_document: true,
            capabilities_document: false,
            sign_in_features: None,
        }
    }

    /// Gives the base URL of the application.
    #[must_use]
    pub fn base_url(&self) -> &Origin {
        &self.0.base_url
    }

    /// Gives the root key ring.
    #[must_use]
    pub fn keyring(&self) -> &Keyring {
        &self.0.keyring
    }

    /// Gives the store.
    #[must_use]
    pub fn store(&self) -> &dyn Store {
        &*self.0.store
    }

    /// Gives the clock.
    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        &*self.0.runtime.clock
    }

    /// Gives the timer.
    #[must_use]
    pub fn timer(&self) -> &dyn Timer {
        &*self.0.runtime.timer
    }

    /// Gives the spawner.
    #[must_use]
    pub fn spawner(&self) -> &dyn Spawner {
        &*self.0.runtime.spawner
    }

    /// Gives the blocking port.
    #[must_use]
    pub fn blocking(&self) -> &dyn Blocking {
        &*self.0.runtime.blocking
    }

    /// Gives the entropy source.
    #[must_use]
    pub fn entropy(&self) -> &dyn Entropy {
        &*self.0.entropy
    }

    /// Gives the mailer, if the application configured one.
    #[must_use]
    pub fn mailer(&self) -> Option<&dyn Mailer> {
        self.0.mailer.as_deref()
    }

    /// Gives the HTTP client, if the application configured one.
    #[must_use]
    pub fn http_client(&self) -> Option<&dyn HttpClient> {
        self.0.http_client.as_deref()
    }

    /// Gives the key-value store, if the application configured one.
    #[must_use]
    pub fn key_value(&self) -> Option<&dyn KeyValue> {
        self.0.key_value.as_deref()
    }

    /// Gives the route table: the routes of each feature.
    pub fn routes(&self) -> impl Iterator<Item = &Route> {
        self.0.features.iter().flat_map(|feature| feature.routes())
    }

    /// Gives the kernel routes that the configuration enables (API-9, API-10).
    #[doc(hidden)]
    pub fn kernel_routes(&self) -> impl Iterator<Item = &'static Route> + use<> {
        let openapi = self.0.openapi_document;
        let capabilities = self.0.capabilities_document;
        KERNEL_ROUTES
            .iter()
            .filter(move |route| match route.operation {
                GetOpenApi::ID => openapi,
                GetCapabilities::ID => capabilities,
                _ => true,
            })
    }

    /// Gives the features, in the sequence of registration.
    #[doc(hidden)]
    pub fn features(&self) -> impl Iterator<Item = &dyn Feature> {
        self.0.features.iter().map(|feature| &**feature)
    }

    /// Gives the contracts that the features registered.
    #[doc(hidden)]
    #[must_use]
    pub fn contracts(&self) -> &Contracts {
        &self.0.contracts
    }

    /// Gives the settings of the sessions (SES-2).
    #[must_use]
    pub fn session_config(&self) -> &SessionConfig {
        &self.0.sessions
    }

    /// Gives the settings of the rate limits (ARC-7).
    #[must_use]
    pub fn rate_limits(&self) -> &RateLimits {
        &self.0.rate_limits
    }

    /// Gives the sign-up mode (ARC-13).
    #[must_use]
    pub fn sign_up_mode(&self) -> SignUpMode {
        self.0.sign_up_mode
    }

    /// Gives the event sink, if the application configured one (PLT-2).
    #[must_use]
    pub fn event_sink(&self) -> Option<&dyn EventSink> {
        self.0.event_sink.as_deref()
    }

    /// Gives the count of events that the sink did not keep (PLT-2).
    #[must_use]
    pub fn sink_failures(&self) -> u64 {
        self.0.sink_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn count_sink_failure(&self) {
        self.0.sink_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Gives the warnings of the builder (PLT-2).
    #[must_use]
    pub fn warnings(&self) -> &[ConfigWarning] {
        &self.0.warnings
    }

    /// Gives the hooks, if the application configured them (ARC-8).
    #[must_use]
    pub fn hooks(&self) -> Option<&dyn Hooks> {
        self.0.hooks.as_deref()
    }

    /// Gives the time limit of a hook (ARC-8).
    #[must_use]
    pub fn hook_time_limit(&self) -> Duration {
        self.0.hook_time_limit
    }

    /// Gives the breach checker, if the application configured one (CRD-7).
    #[must_use]
    pub fn breach_checker(&self) -> Option<&dyn BreachChecker> {
        self.0.breach_checker.as_deref()
    }

    /// Gives the retention time of a deleted user, if the application set one (STO-9, STO-19).
    #[must_use]
    pub fn retention_time(&self) -> Option<Duration> {
        self.0.retention_time
    }

    /// Gives the counters over the key-value port (STO-8).
    pub(crate) fn counters(&self) -> &Counters {
        &self.0.counters
    }
}

/// The typestate of a builder with no base URL.
#[derive(Debug)]
pub struct NoBaseUrl;

/// The typestate of a builder with a base URL.
#[derive(Debug)]
pub struct BaseUrl(Origin);

/// The names of the facade features that give a sign-in method (WS-3).
pub const SIGN_IN_FEATURES: &[&str] = &["credentials", "passwordless", "oauth-client"];

/// The typestate of a builder with no store.
#[derive(Debug)]
pub struct NoStore;

/// The typestate of a builder with a store of the type `T`.
///
/// The builder keeps the type of the store. Thus the facade method of a feature can
/// require that the store implements the repository trait of that feature (STO-2).
pub struct WithStore<T>(T);

/// The builder of [`Auth`] (ARC-10).
pub struct AuthBuilder<U, S> {
    base_url: U,
    store: S,
    keyring: Option<Keyring>,
    runtime: Option<RuntimePorts>,
    entropy: Option<Arc<dyn Entropy>>,
    mailer: Option<Arc<dyn Mailer>>,
    http_client: Option<Arc<dyn HttpClient>>,
    key_value: Option<Arc<dyn KeyValue>>,
    counters_sql: Option<Box<dyn SqlCounters>>,
    features: Vec<Arc<dyn Feature>>,
    sessions: SessionConfig,
    rate_limits: RateLimits,
    sign_up_mode: SignUpMode,
    event_sink: Option<Arc<dyn EventSink>>,
    hooks: Option<Arc<dyn Hooks>>,
    hook_time_limit: Duration,
    breach_checker: Option<Arc<dyn BreachChecker>>,
    no_breach_check: bool,
    retention_time: Option<Duration>,
    openapi_document: bool,
    capabilities_document: bool,
    sign_in_features: Option<&'static [&'static str]>,
}

impl<U, S> AuthBuilder<U, S> {
    fn with<U2, S2>(self, state: impl FnOnce(U, S) -> (U2, S2)) -> AuthBuilder<U2, S2> {
        let (base_url, store) = state(self.base_url, self.store);
        AuthBuilder {
            base_url,
            store,
            keyring: self.keyring,
            runtime: self.runtime,
            entropy: self.entropy,
            mailer: self.mailer,
            http_client: self.http_client,
            key_value: self.key_value,
            counters_sql: self.counters_sql,
            features: self.features,
            sessions: self.sessions,
            rate_limits: self.rate_limits,
            sign_up_mode: self.sign_up_mode,
            event_sink: self.event_sink,
            hooks: self.hooks,
            hook_time_limit: self.hook_time_limit,
            breach_checker: self.breach_checker,
            no_breach_check: self.no_breach_check,
            retention_time: self.retention_time,
            openapi_document: self.openapi_document,
            capabilities_document: self.capabilities_document,
            sign_in_features: self.sign_in_features,
        }
    }

    /// Sets the root key ring. The highest version is the current key.
    ///
    /// [`Keyring::new`] and [`crate::RootKey::from_base64url`] validate the
    /// keys (CRY-3). There is no default key (POL-7).
    #[must_use]
    pub fn keyring(mut self, keyring: Keyring) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Sets the clock, the timer, the spawner, the blocking port and the entropy source.
    #[must_use]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "ARC-10 passes the runtime by value"
    )]
    pub fn runtime(mut self, runtime: impl Runtime) -> Self {
        self.runtime = Some(RuntimePorts {
            clock: runtime.clock(),
            timer: runtime.timer(),
            spawner: runtime.spawner(),
            blocking: runtime.blocking(),
            entropy: runtime.entropy(),
        });
        self
    }

    /// Sets the entropy source. It replaces the source of the runtime (for tests).
    #[must_use]
    pub fn entropy(mut self, entropy: impl Entropy + 'static) -> Self {
        self.entropy = Some(Arc::new(entropy));
        self
    }

    /// Sets the mailer.
    #[must_use]
    pub fn mailer(mut self, mailer: impl Mailer + 'static) -> Self {
        self.mailer = Some(Arc::new(mailer));
        self
    }

    /// Sets the HTTP client.
    #[must_use]
    pub fn http_client(mut self, client: impl HttpClient + 'static) -> Self {
        self.http_client = Some(Arc::new(client));
        self
    }

    /// Selects the counter store: an implementation of the `KeyValue` port
    /// from the application (STO-8).
    ///
    /// The builder has no default counter store. Without a selection, `build`
    /// gives [`ConfigProblem::NoCounterStore`].
    #[must_use]
    pub fn key_value(mut self, store: impl KeyValue + 'static) -> Self {
        self.key_value = Some(Arc::new(store));
        self.counters_sql = None;
        self
    }

    /// Selects the SQL counter store of a store crate (STO-8).
    ///
    /// The store uses the table `pqauth_counters`. Its pool can point at a
    /// database that is not the primary database. The last selection of a
    /// counter store applies.
    #[must_use]
    pub fn counters_sql(mut self, counters: impl SqlCounters) -> Self {
        self.counters_sql = Some(Box::new(counters));
        self.key_value = None;
        self
    }

    /// Sets the settings of the sessions (SES-2). The default is [`SessionConfig::default`].
    #[must_use]
    pub fn sessions(mut self, config: SessionConfig) -> Self {
        self.sessions = config;
        self
    }

    /// Sets the rate limits (ARC-7). The default is [`RateLimits::default`].
    #[must_use]
    pub fn rate_limits(mut self, limits: RateLimits) -> Self {
        self.rate_limits = limits;
        self
    }

    /// Sets the sign-up mode (ARC-13). The default is [`SignUpMode::Open`].
    #[must_use]
    pub fn sign_up_mode(mut self, mode: SignUpMode) -> Self {
        self.sign_up_mode = mode;
        self
    }

    /// Sets the sink of the audit events (PLT-2).
    ///
    /// Without a sink, `build` gives the warning [`ConfigWarning::NoEventSink`].
    #[must_use]
    pub fn event_sink(mut self, sink: impl EventSink + 'static) -> Self {
        self.event_sink = Some(Arc::new(sink));
        self
    }

    /// Sets the lifecycle hooks of the application (ARC-8).
    #[must_use]
    pub fn hooks(mut self, hooks: impl Hooks + 'static) -> Self {
        self.hooks = Some(Arc::new(hooks));
        self
    }

    /// Sets the time limit of each hook (ARC-8). The default is 2 seconds.
    #[must_use]
    pub fn hook_time_limit(mut self, limit: Duration) -> Self {
        self.hook_time_limit = limit;
        self
    }

    /// Sets the breach checker (CRD-7).
    ///
    /// Without a checker, `build` gives the warning
    /// [`ConfigWarning::NoBreachChecker`] when a feature sets passwords.
    #[must_use]
    pub fn breach_checker(mut self, checker: impl BreachChecker + 'static) -> Self {
        self.breach_checker = Some(Arc::new(checker));
        self
    }

    /// Stops the warning [`ConfigWarning::NoBreachChecker`] (CRD-7).
    ///
    /// Use this setting only when the deployment compares passwords against
    /// a blocklist by a different means, or when it accepts the risk.
    #[must_use]
    pub fn no_breach_check(mut self) -> Self {
        self.no_breach_check = true;
        self
    }

    /// Enables the route `GET /v1/config`: the capabilities document (API-9). By default, the
    /// route does not exist.
    ///
    /// The route has no authentication. Thus each person can read the features, the password
    /// policy and the role definitions of the deployment.
    #[must_use]
    pub fn capabilities_document(mut self) -> Self {
        self.capabilities_document = true;
        self
    }

    /// Disables the route `GET /v1/openapi.json` (API-10). By default, the route exists.
    #[must_use]
    pub fn no_openapi_document(mut self) -> Self {
        self.openapi_document = false;
        self
    }

    /// Sets the retention time of a deleted user (STO-9, STO-19).
    ///
    /// [`Auth::maintenance`] then purges each user that was deleted before the time now
    /// minus `time`. Without a retention time, the maintenance call purges no user. A
    /// soft delete is not erasure under data-protection law. Only a purge removes the
    /// personal data.
    #[must_use]
    pub fn retention_time(mut self, time: Duration) -> Self {
        self.retention_time = Some(time);
        self
    }

    /// Adds a first-party feature. The facade calls this method from its specific method for each feature (ARC-4).
    #[doc(hidden)]
    #[must_use]
    pub fn feature(mut self, feature: impl Feature) -> Self {
        self.features.push(Arc::new(feature));
        self
    }
}

impl<S> AuthBuilder<NoBaseUrl, S> {
    /// Sets the base URL of the application: an origin such as `https://app.example.com`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigProblem::MalformedBaseUrl`] if the text is not an origin in its canonical form.
    pub fn base_url(self, url: &str) -> Result<AuthBuilder<BaseUrl, S>, ConfigError> {
        let origin = Origin::parse(url).map_err(|_| ConfigError {
            problems: vec![ConfigProblem::MalformedBaseUrl],
        })?;
        Ok(self.with(|NoBaseUrl, store| (BaseUrl(origin), store)))
    }
}

impl<S> AuthBuilder<BaseUrl, S> {
    /// Gives the base URL. The facade method of a feature gives it to a feature whose settings
    /// have defaults from the base URL (PKY-9).
    #[doc(hidden)]
    #[must_use]
    pub fn base_url_value(&self) -> &Origin {
        &self.base_url.0
    }
}

impl<U> AuthBuilder<U, NoStore> {
    /// Sets the store: the implementation of the kernel repository traits.
    #[must_use]
    pub fn store<T: Store>(self, store: T) -> AuthBuilder<U, WithStore<T>> {
        self.with(|base_url, NoStore| (base_url, WithStore(store)))
    }
}

impl<U, T> AuthBuilder<U, WithStore<T>> {
    /// Gives the store. The facade method of a feature gives this store to the feature (STO-2).
    #[doc(hidden)]
    #[must_use]
    pub fn store_value(&self) -> &T {
        &self.store.0
    }
}

impl<T: Store> AuthBuilder<BaseUrl, WithStore<T>> {
    /// Validates the configuration and makes the [`Auth`] handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] with each problem that the builder found, not only the first.
    // The function has one step for each check of the configuration.
    #[allow(clippy::too_many_lines)]
    pub fn build(self) -> Result<Auth, ConfigError> {
        let mut problems = Vec::new();
        if self.keyring.is_none() {
            problems.push(ConfigProblem::NoRootKey);
        }
        if is_insecure(&self.base_url.0) {
            problems.push(ConfigProblem::InsecureBaseUrl);
        }
        if self.runtime.is_none() {
            problems.push(ConfigProblem::MissingRuntime);
        }
        let entropy = self.entropy.or_else(|| {
            self.runtime
                .as_ref()
                .map(|runtime| Arc::clone(&runtime.entropy))
        });
        if entropy.is_none() {
            problems.push(ConfigProblem::MissingEntropy);
        }
        if self.key_value.is_none() && self.counters_sql.is_none() {
            problems.push(ConfigProblem::NoCounterStore);
        }
        for feature in &self.features {
            let needs_mailer = feature.required_ports().contains(&RequiredPort::Mailer);
            if needs_mailer && self.mailer.is_none() {
                problems.push(ConfigProblem::MissingMailer {
                    feature: feature.id(),
                });
            }
            let needs_client = feature.required_ports().contains(&RequiredPort::HttpClient);
            if needs_client && self.http_client.is_none() {
                problems.push(ConfigProblem::MissingHttpClient {
                    feature: feature.id(),
                });
            }
            problems.extend(feature.config_problems());
        }
        problems.extend(missing_features(&self.features));
        if let Some(keyring) = &self.keyring {
            problems.extend(missing_key_versions(&self.features, keyring));
        }
        if let Some(features) = self.sign_in_features
            && !self.features.iter().any(|f| f.holds_first_factor())
        {
            problems.push(ConfigProblem::NoSignInMethod { features });
        }
        problems.extend(
            self.rate_limits
                .zero_limits()
                .map(|limit| ConfigProblem::ZeroLimit { limit }),
        );
        let routes = self.features.iter().flat_map(|feature| feature.routes());
        problems.extend(check_routes(routes).into_iter().map(ConfigProblem::Route));
        let contracts = registered(&self.features);
        // ARC-5, AKY-3: a second policy must not replace the rules of a kind with no message.
        let duplicates = contracts.duplicate_policy_kinds().into_iter();
        problems.extend(duplicates.map(|kind| ConfigProblem::DuplicateKeyOwnerPolicy { kind }));
        problems.extend(missing_factors(&self.features, &contracts));
        let (Some(runtime), Some(entropy), Some(keyring), true) =
            (self.runtime, entropy, self.keyring, problems.is_empty())
        else {
            return Err(ConfigError { problems });
        };
        let mut warnings = Vec::new();
        if self.event_sink.is_none() {
            warnings.push(ConfigWarning::NoEventSink);
        }
        let sets_passwords = self.features.iter().any(|feature| feature.sets_passwords());
        if sets_passwords && self.breach_checker.is_none() && !self.no_breach_check {
            warnings.push(ConfigWarning::NoBreachChecker);
        }
        warnings.extend(no_invitations(self.sign_up_mode, &contracts));
        warnings.extend(self.features.iter().flat_map(|f| f.config_warnings()));
        let key_value = self.key_value.or_else(|| {
            self.counters_sql
                .map(|sql| sql.into_key_value(Arc::clone(&runtime.clock), Arc::clone(&entropy)))
        });
        let counters = Counters::new(key_value.clone(), Arc::clone(&runtime.clock));
        // ARC-5, SES-11: a deny must be able to lock each first factor.
        let first_factor = self.features.iter().any(|f| f.holds_first_factor());
        if first_factor && contracts.credential_locks().is_empty() {
            return Err(ConfigError {
                problems: vec![ConfigProblem::NoCredentialLock],
            });
        }
        Ok(Auth(Arc::new(Inner {
            base_url: self.base_url.0,
            keyring,
            store: Arc::new(self.store.0),
            runtime,
            entropy,
            mailer: self.mailer,
            http_client: self.http_client,
            key_value,
            features: self.features,
            contracts,
            sessions: self.sessions,
            rate_limits: self.rate_limits,
            counters,
            sign_up_mode: self.sign_up_mode,
            event_sink: self.event_sink,
            sink_failures: AtomicU64::new(0),
            warnings,
            hooks: self.hooks,
            hook_time_limit: self.hook_time_limit,
            breach_checker: self.breach_checker,
            retention_time: self.retention_time,
            openapi_document: self.openapi_document,
            capabilities_document: self.capabilities_document,
        })))
    }
}

/// Gives the contracts that `features` register (ARC-5).
fn registered(features: &[Arc<dyn Feature>]) -> Contracts {
    let mut contracts = Contracts::default();
    for feature in features {
        feature.contracts(&mut contracts);
    }
    contracts
}

/// Gives a problem for each factor that a feature must have and no feature verifies (TFA-8).
fn missing_factors(features: &[Arc<dyn Feature>], contracts: &Contracts) -> Vec<ConfigProblem> {
    let verifies = |factor| {
        let mut verifiers = contracts.factor_verifiers().iter();
        verifiers.any(|verifier| verifier.kind() == factor)
    };
    let necessary = features.iter().flat_map(|feature| {
        let factors = feature.required_factors().into_iter();
        factors.map(|factor| (feature.id(), factor))
    });
    necessary
        .filter(|(_, factor)| !verifies(*factor))
        .map(|(feature, factor)| ConfigProblem::MissingFactor { feature, factor })
        .collect()
}

/// Gives a problem for each feature that a different feature must have (ARC-10).
fn missing_features(features: &[Arc<dyn Feature>]) -> Vec<ConfigProblem> {
    let necessary = features.iter().flat_map(|feature| {
        let others = feature.required_features().iter();
        others.map(|other| (feature.id(), *other))
    });
    necessary
        .filter(|(_, other)| !features.iter().any(|feature| feature.id() == *other))
        .map(|(feature, necessary)| ConfigProblem::MissingFeature { feature, necessary })
        .collect()
}

/// Gives a problem for each setting with a key version that `keyring` does not have (CRY-3).
fn missing_key_versions(features: &[Arc<dyn Feature>], keyring: &Keyring) -> Vec<ConfigProblem> {
    let named = features.iter().flat_map(|feature| {
        let versions = feature.key_versions().into_iter();
        versions.map(|(setting, version)| (feature.id(), setting, version))
    });
    named
        .filter(|(_, _, version)| keyring.require(*version).is_err())
        .map(
            |(feature, setting, version)| ConfigProblem::MissingKeyVersion {
                feature,
                setting,
                version,
            },
        )
        .collect()
}

/// Gives a warning if only a person with an invitation can sign up, but no feature has
/// invitations (ARC-10, ARC-13).
fn no_invitations(mode: SignUpMode, contracts: &Contracts) -> Option<ConfigWarning> {
    let missing = mode == SignUpMode::InvitationOnly && contracts.invitations().is_none();
    missing.then_some(ConfigWarning::NoInvitations)
}

/// Returns `true` for an HTTP base URL that is not localhost (ARC-10, API-4).
fn is_insecure(base_url: &Origin) -> bool {
    let Some(authority) = base_url.as_str().strip_prefix("http://") else {
        return false;
    };
    let host = authority.split(':').next().unwrap_or(authority);
    host != "localhost"
}

/// A problem in the configuration of the builder (ARC-10).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigProblem {
    /// The base URL is not an origin in its canonical form.
    MalformedBaseUrl,
    /// The base URL uses HTTP, and its host is not `localhost`.
    InsecureBaseUrl,
    /// The application gave no root key (POL-7).
    NoRootKey,
    /// The application gave no runtime.
    MissingRuntime,
    /// The application gave no entropy source.
    MissingEntropy,
    /// The application selected no counter store (STO-8).
    NoCounterStore,
    /// The feature sends mail, but the application configured no mailer.
    MissingMailer {
        /// The feature that must have a mailer.
        feature: FeatureId,
    },
    /// The feature sends HTTP requests, but the application configured no HTTP client.
    MissingHttpClient {
        /// The feature that must have an HTTP client.
        feature: FeatureId,
    },
    /// The route table has a problem (API-10).
    Route(RouteProblem),
    /// A feature holds a first factor, but no feature registers a `CredentialLock` (ARC-5, SES-11).
    NoCredentialLock,
    /// No feature gives a sign-in method (WS-3).
    NoSignInMethod {
        /// The names of the facade features that give a sign-in method.
        features: &'static [&'static str],
    },
    /// A setting of a feature is out of its permitted range. For example, the lifetime of
    /// an email sign-in must be from 5 minutes to 30 minutes (PWL-1).
    SettingOutOfRange {
        /// The feature of the setting.
        feature: FeatureId,
        /// The name of the setting in the configuration of the feature.
        setting: &'static str,
    },
    /// A limit has a maximum of 0 or a window of 0, or the lock has a duration of 0 (ARC-7).
    ZeroLimit {
        /// The name of the limit.
        limit: &'static str,
    },
    /// A feature must have a second factor, but no feature verifies this factor (TFA-8).
    MissingFactor {
        /// The feature that must have the factor.
        feature: FeatureId,
        /// The factor.
        factor: FactorKind,
    },
    /// A feature must have a different feature, but the configuration does not have it (OAP-11).
    MissingFeature {
        /// The feature that must have the other feature.
        feature: FeatureId,
        /// The feature that is missing.
        necessary: FeatureId,
    },
    /// A setting names a version that the root key ring does not have (CRY-3).
    MissingKeyVersion {
        /// The feature of the setting.
        feature: FeatureId,
        /// The name of the setting in the configuration of the feature.
        setting: &'static str,
        /// The version.
        version: u32,
    },
    /// Two features register a `KeyOwnerPolicy` for the same kind of principal (ARC-5, AKY-3).
    DuplicateKeyOwnerPolicy {
        /// The kind of principal.
        kind: PrincipalKind,
    },
}

impl fmt::Display for ConfigProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedBaseUrl => f.write_str("the base URL is not an origin"),
            Self::InsecureBaseUrl => {
                f.write_str("the base URL uses HTTP, and its host is not localhost")
            }
            Self::NoRootKey => f.write_str("the configuration has no root key"),
            Self::MissingRuntime => f.write_str("the configuration has no runtime"),
            Self::MissingEntropy => f.write_str("the configuration has no entropy source"),
            Self::NoCounterStore => f.write_str(
                "the configuration has no counter store: call counters_sql or key_value",
            ),
            Self::MissingMailer { feature } => write!(
                f,
                "the feature {} sends mail, but the configuration has no mailer",
                feature.as_str()
            ),
            Self::MissingHttpClient { feature } => write!(
                f,
                "the feature {} sends HTTP requests, but the configuration has no HTTP client",
                feature.as_str()
            ),
            Self::ZeroLimit { limit } => {
                write!(
                    f,
                    "the limit {limit} has a maximum of 0, a window of 0 or a lock duration of 0"
                )
            }
            Self::MissingFactor { feature, factor } => write!(
                f,
                "the feature {} must have the second factor {}, but no feature verifies it",
                feature.as_str(),
                factor.as_str()
            ),
            Self::MissingFeature { feature, necessary } => write!(
                f,
                "the feature {} must have the feature {}, but the configuration does not have it",
                feature.as_str(),
                necessary.as_str()
            ),
            Self::MissingKeyVersion {
                feature,
                setting,
                version,
            } => write!(
                f,
                "the setting {setting} of the feature {} names the root key version {version}, \
                 but the key ring does not have it",
                feature.as_str()
            ),
            Self::DuplicateKeyOwnerPolicy { kind } => write!(
                f,
                "two policies have the rules for the API keys of the kind {kind}"
            ),
            Self::NoCredentialLock => f.write_str(
                "a feature holds a first factor, but no feature registers a credential lock",
            ),
            Self::NoSignInMethod { features } => write!(
                f,
                "no sign-in method is enabled: enable one of the features {}",
                features.join(", ")
            ),
            Self::SettingOutOfRange { feature, setting } => write!(
                f,
                "the setting {setting} of the feature {} is out of its range",
                feature.as_str()
            ),
            Self::Route(RouteProblem::NoDescription { method, path }) => {
                write!(f, "the route {method:?} {path} has no description")
            }
            Self::Route(RouteProblem::Duplicate { method, path }) => {
                write!(
                    f,
                    "two routes have the method {method:?} and the path {path}"
                )
            }
        }
    }
}

/// A configuration that works, but that we do not recommend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigWarning {
    /// The application configured no event sink. Thus the deployment has no
    /// sign-in history to examine after an incident (PLT-2).
    NoEventSink,
    /// A feature sets passwords, but the application configured no breach
    /// checker. Thus the deployment does not compare passwords against a
    /// blocklist (CRD-7).
    NoBreachChecker,
    /// A feature accepts a code that the user types. A phishing page can relay a typed
    /// code (SES-10, PWL-2, PWL-4).
    RelayableCode {
        /// The feature that accepts the code.
        feature: FeatureId,
    },
    /// The sign-up mode is [`SignUpMode::InvitationOnly`], but no feature has invitations. Thus
    /// only the server-side API can create an account (ARC-13).
    NoInvitations,
    /// A second factor is not necessary for an administrator (ADM-1, TFA-8).
    AdministratorsWithoutSecondFactor,
    /// An email code is sufficient as the second factor of an administrator. A person who
    /// controls the mailbox can also reset the password (TFA-8).
    AdministratorEmailCode,
    /// The server accepts classical passkeys as a second factor (PKY-14). A future quantum
    /// attacker can forge such a passkey, but the attacker must still have the first factor.
    ClassicalPasskeys,
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEventSink => {
                f.write_str("the configuration has no event sink, thus there is no sign-in history")
            }
            Self::NoBreachChecker => f.write_str(
                "the configuration has no breach checker, thus the deployment does not compare passwords against a blocklist",
            ),
            Self::RelayableCode { feature } => write!(
                f,
                "the feature {} accepts a typed code, and a phishing page can relay a typed code",
                feature.as_str()
            ),
            Self::AdministratorsWithoutSecondFactor => f.write_str(
                "a second factor is not necessary for an administrator, thus one stolen factor opens the admin routes",
            ),
            Self::AdministratorEmailCode => f.write_str(
                "an email code is sufficient as the second factor of an administrator, and a person who controls the mailbox can also reset the password",
            ),
            Self::NoInvitations => f.write_str(
                "the sign-up mode is invitation only, but no feature has invitations, thus only the server-side API can create an account",
            ),
            Self::ClassicalPasskeys => f.write_str(
                "the server accepts classical passkeys as a second factor, and these signatures are not quantum-safe",
            ),
        }
    }
}

/// The builder found one or more problems in the configuration (ARC-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    problems: Vec<ConfigProblem>,
}

impl ConfigError {
    /// Gives each problem that the builder found.
    #[must_use]
    pub fn problems(&self) -> &[ConfigProblem] {
        &self.problems
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the configuration of pqauth is not valid:")?;
        for problem in &self.problems {
            write!(f, "\n- {problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}
