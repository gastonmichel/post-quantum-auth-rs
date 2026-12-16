//! The admin feature: its routes, its operations and its contracts (ARC-4, ARC-5).

use std::sync::Arc;

use pqauth_core::contracts::{Contracts, FactorKind};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, ConfigWarning, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::access::Rule;
use crate::config::AdminConfig;
use crate::store::AdminStore;
use crate::support::internal;
use crate::types::{
    BanUserInput, ChangeUserInput, CountUsersInput, ListUsersInput, SetRolesInput, UserCount,
    UserDetails, UserInput, UserList,
};

/// The store and the configuration of the feature. A clone shares them.
#[derive(Clone)]
pub(crate) struct Service {
    pub(crate) store: Arc<dyn AdminStore>,
    pub(crate) config: Arc<AdminConfig>,
}

/// The admin feature (ADM-1, ADM-2).
pub struct AdminFeature {
    service: Service,
}

impl AdminFeature {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: AdminConfig, store: impl AdminStore + 'static) -> Self {
        Self {
            service: Service {
                store: Arc::new(store),
                config: Arc::new(config),
            },
        }
    }
}

/// Defines an operation from its identifier and its types (ARC-1).
macro_rules! operation {
    ($(#[$doc:meta])* $name:ident = $id:literal: $input:ty => $output:ty) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name;

        impl Operation for $name {
            const ID: OperationId = OperationId::new($id);
            type Input = $input;
            type Output = $output;
        }
    };
}

operation! {
    /// The operation of `GET /v1/admin/users`.
    ListUsers = "admin.list_users": ListUsersInput => UserList
}
operation! {
    /// The operation of `GET /v1/admin/users/count`.
    CountUsers = "admin.count_users": CountUsersInput => UserCount
}
operation! {
    /// The operation of `GET /v1/admin/users/{id}`.
    GetUser = "admin.get_user": UserInput => UserDetails
}
operation! {
    /// The operation of `PATCH /v1/admin/users/{id}`.
    ChangeUser = "admin.change_user": ChangeUserInput => ()
}
operation! {
    /// The operation of `PUT /v1/admin/users/{id}/roles`.
    SetGlobalRoles = "admin.set_global_roles": SetRolesInput => ()
}
operation! {
    /// The operation of `POST /v1/admin/users/{id}/ban`.
    BanUser = "admin.ban_user": BanUserInput => ()
}
operation! {
    /// The operation of `DELETE /v1/admin/users/{id}/ban`.
    UnbanUser = "admin.unban_user": UserInput => ()
}

/// Gives what each operation must have (ADM-1). An operation that is not in the list has no
/// access.
fn rule(op: OperationId) -> Option<Rule> {
    let (permission, changes) = match op {
        ListUsers::ID | CountUsers::ID => ("user:list", false),
        GetUser::ID => ("user:get", false),
        ChangeUser::ID => ("user:update", true),
        SetGlobalRoles::ID => ("user:set_role", true),
        BanUser::ID | UnbanUser::ID => ("user:ban", true),
        _ => return None,
    };
    Some(Rule {
        permission,
        changes,
    })
}

/// Makes an admin route. The function `Service::access` examines the permission and the second
/// factor (ADM-1). Thus the route itself only must have a session.
const fn route(
    method: Method,
    path: &'static str,
    operation: OperationId,
    input: InputSource,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        method,
        path,
        operation,
        input,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe,
    }
}

static ROUTES: [Route; 7] = [
    route(
        Method::Get,
        "/v1/admin/users",
        ListUsers::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<ListUsers>(
                "Lists the users. The caller must have user:list.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::ValidationFailed,
                ],
            )
        },
    ),
    route(
        Method::Get,
        "/v1/admin/users/count",
        CountUsers::ID,
        InputSource::Query,
        || {
            OperationDoc::of::<CountUsers>(
                "Counts the users with the same filters as the list. The caller must have user:list.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::ValidationFailed,
                ],
            )
        },
    ),
    route(
        Method::Get,
        "/v1/admin/users/{id}",
        GetUser::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<GetUser>(
                "Gives one user, also a deleted user. The caller must have user:get.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::MalformedRequest,
                    ErrorCode::NotFound,
                ],
            )
        },
    ),
    route(
        Method::Patch,
        "/v1/admin/users/{id}",
        ChangeUser::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<ChangeUser>(
                "Changes the name and the address of a user. The caller must have user:update, and also user:set_email for the address.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::AccountDisabled,
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    ),
    route(
        Method::Put,
        "/v1/admin/users/{id}/roles",
        SetGlobalRoles::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<SetGlobalRoles>(
                "Replaces the global roles of a user. The caller must have user:set_role and each permission of the two lists of roles.",
                CHANGE,
            )
        },
    ),
    route(
        Method::Post,
        "/v1/admin/users/{id}/ban",
        BanUser::ID,
        InputSource::Json,
        || {
            OperationDoc::of::<BanUser>(
                "Bans a user and revokes the sessions. The caller must have user:ban.",
                CHANGE,
            )
        },
    ),
    route(
        Method::Delete,
        "/v1/admin/users/{id}/ban",
        UnbanUser::ID,
        InputSource::Path,
        || {
            OperationDoc::of::<UnbanUser>(
                "Ends the ban of a user. The caller must have user:ban.",
                &[
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::AccountDisabled,
                    ErrorCode::MalformedRequest,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    ),
];

/// The errors of a change with a JSON body.
const CHANGE: &[ErrorCode] = &[
    ErrorCode::ReauthenticationRequired,
    ErrorCode::AccountDisabled,
    ErrorCode::MalformedRequest,
    ErrorCode::ValidationFailed,
    ErrorCode::NotFound,
    ErrorCode::Conflict,
];

impl Feature for AdminFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        let service = Arc::new(self.service.clone());
        reg.sign_in_gate(service.clone());
        reg.account_status(service.clone());
        reg.second_factor_skip_policy(service.clone());
        if self.service.config.require_second_factor {
            reg.second_factor_requirement(service.clone());
        }
        reg.manage_administrators(service);
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(self.run(cx, op, input))
    }

    fn required_factors(&self) -> Vec<FactorKind> {
        self.service.config.factors()
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        self.service.config.problems()
    }

    fn config_warnings(&self) -> Vec<ConfigWarning> {
        self.service.config.warnings()
    }
}

impl AdminFeature {
    async fn run(
        &self,
        cx: &Cx<'_>,
        op: OperationId,
        input: RawInput<'_>,
    ) -> Result<RawReply, AuthError> {
        let service = &self.service;
        let rule = rule(op).ok_or_else(|| AuthError::new(ErrorCode::NotFound))?;
        // ADM-1: the access comes before the input. Thus a person with no permission gets the same
        // answer for each target.
        let by = service.access(cx, rule).await?;
        match op {
            ListUsers::ID => reply(&service.list_users(cx, decode(input)?).await?),
            CountUsers::ID => reply(&service.count_users(cx, decode(input)?).await?),
            GetUser::ID => reply(&service.get_user(cx, &decode(input)?).await?),
            ChangeUser::ID => reply(&service.change_user(cx, by, decode(input)?).await?),
            SetGlobalRoles::ID => reply(&service.set_roles(cx, by, decode(input)?).await?),
            BanUser::ID => reply(&service.ban_user(cx, by, decode(input)?).await?),
            UnbanUser::ID => reply(&service.unban_user(cx, by, &decode(input)?).await?),
            _ => Err(AuthError::new(ErrorCode::NotFound)),
        }
    }
}

fn decode<T: DeserializeOwned>(input: RawInput<'_>) -> Result<T, AuthError> {
    serde_json::from_slice(input.body).map_err(|error| {
        // API-3: JSON of a different shape is not the same error as text that is not JSON.
        AuthError::new(if error.is_data() {
            ErrorCode::ValidationFailed
        } else {
            ErrorCode::MalformedRequest
        })
    })
}

fn reply(value: &impl Serialize) -> Result<RawReply, AuthError> {
    Ok(RawReply {
        body: serde_json::to_vec(value).map_err(|_| internal())?,
        effects: Effects::default(),
    })
}
