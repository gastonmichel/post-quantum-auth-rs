//! The feature of the passkeys: its routes, its operations and its contracts (ARC-4, PKY-9).

use std::sync::Arc;

use pqauth_codec::origin::Origin;
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};

use crate::config::{PasskeysConfig, RelyingParty, problems};
use crate::store::PasskeyStore;

/// The feature of the passkeys (PKY-9).
pub struct PasskeysFeature {
    pub(crate) store: Arc<dyn PasskeyStore>,
    pub(crate) config: Arc<PasskeysConfig>,
    pub(crate) party: Arc<RelyingParty>,
}

impl PasskeysFeature {
    /// Makes the feature with its configuration, the base URL of the application and its store
    /// (STO-2). The relying-party id and the origins have defaults from `base_url` (PKY-9).
    pub fn new(
        config: PasskeysConfig,
        base_url: &Origin,
        store: impl PasskeyStore + 'static,
    ) -> Self {
        let party = RelyingParty::of(&config, base_url);
        Self {
            store: Arc::new(store),
            config: Arc::new(config),
            party: Arc::new(party),
        }
    }
}

impl Feature for PasskeysFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn required_ports(&self) -> &'static [RequiredPort] {
        // PKY-9: the notice of an added or deleted passkey.
        &[RequiredPort::Mailer]
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        problems(&self.config, &self.party)
    }
}
