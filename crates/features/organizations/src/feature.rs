//! The organizations feature: its routes, its operations and its contracts (ARC-4, ARC-5).

use std::sync::Arc;

use pqauth_core::contracts::Contracts;
use pqauth_core::deployment::{Capabilities, RoleView};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply, RequiredPort};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{InputSource, Method, OperationDoc, RateClass, Requirement, Route};
use pqauth_core::{AuthError, ConfigProblem, Cx, ErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::api::{DELETE, PLAN_PURGE, PREFERRED, PURGE, RESTORE};
use crate::config::OrganizationsConfig;
use crate::invitations::ExpiredInvitations;
use crate::organizations::Service;
use crate::store::OrganizationStore;
use crate::support::internal;
use crate::types::{
    AnswerInvitationInput, ChangeMemberInput, ChangeOrganizationInput, CreateInvitationInput,
    CreateOrganizationInput, InvitationInput, InvitationList, InvitationListInput,
    InvitationOutput, ListInput, MemberCount, MemberInput, MemberList, MemberListInput,
    MemberOutput, OrganizationInput, OrganizationList, OrganizationOutput, PermissionsInput,
    PermissionsOutput, PreferredOrganizationInput, ReceivedInvitationList, SlugCheckInput,
    SlugCheckOutput,
};

/// The organizations feature (ORG-1, ORG-2, ORG-4).
pub struct OrganizationsFeature {
    service: Service,
}

impl OrganizationsFeature {
    /// Makes the feature with its configuration and its store (STO-2).
    pub fn new(config: OrganizationsConfig, store: impl OrganizationStore + 'static) -> Self {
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
    /// The operation of `POST /v1/organizations`.
    CreateOrganization = "organizations.create": CreateOrganizationInput => OrganizationOutput
}
operation! {
    /// The operation of `GET /v1/organizations`.
    ListOrganizations = "organizations.list": ListInput => OrganizationList
}
operation! {
    /// The operation of `POST /v1/organizations/slug-check`.
    CheckSlug = "organizations.check_slug": SlugCheckInput => SlugCheckOutput
}
operation! {
    /// The operation of `GET /v1/organizations/{org}`.
    GetOrganization = "organizations.get": OrganizationInput => OrganizationOutput
}
operation! {
    /// The operation of `PATCH /v1/organizations/{org}`.
    ChangeOrganization = "organizations.change": ChangeOrganizationInput => OrganizationOutput
}
operation! {
    /// The operation of `DELETE /v1/organizations/{org}`.
    DeleteOrganization = "organizations.delete": OrganizationInput => ()
}
operation! {
    /// The operation of `GET /v1/organizations/{org}/members`.
    ListMembers = "organizations.list_members": MemberListInput => MemberList
}
operation! {
    /// The operation of `GET /v1/organizations/{org}/members/count`.
    CountMembers = "organizations.count_members": OrganizationInput => MemberCount
}
operation! {
    /// The operation of `GET /v1/organizations/{org}/members/{user}`.
    GetMember = "organizations.get_member": MemberInput => MemberOutput
}
operation! {
    /// The operation of `PATCH /v1/organizations/{org}/members/{user}`.
    ChangeMember = "organizations.change_member": ChangeMemberInput => MemberOutput
}
operation! {
    /// The operation of `DELETE /v1/organizations/{org}/members/{user}`.
    RemoveMember = "organizations.remove_member": MemberInput => ()
}
operation! {
    /// The operation of `POST /v1/organizations/{org}/leave`.
    LeaveOrganization = "organizations.leave": OrganizationInput => ()
}
operation! {
    /// The operation of `POST /v1/organizations/{org}/permissions/check`.
    CheckPermissions = "organizations.check_permissions": PermissionsInput => PermissionsOutput
}
operation! {
    /// The operation of `PUT /v1/session/organization`.
    SetPreferredOrganization = "organizations.prefer": PreferredOrganizationInput => ()
}
operation! {
    /// The operation of `DELETE /v1/session/organization`.
    ClearPreferredOrganization = "organizations.prefer_none": () => ()
}

operation! {
    /// The operation of `POST /v1/organizations/{org}/invitations`.
    CreateInvitation = "organizations.create_invitation": CreateInvitationInput => InvitationOutput
}
operation! {
    /// The operation of `GET /v1/organizations/{org}/invitations`.
    ListInvitations = "organizations.list_invitations": InvitationListInput => InvitationList
}
operation! {
    /// The operation of `GET /v1/organizations/{org}/invitations/{id}`.
    GetInvitation = "organizations.get_invitation": InvitationInput => InvitationOutput
}
operation! {
    /// The operation of `DELETE /v1/organizations/{org}/invitations/{id}`.
    CancelInvitation = "organizations.cancel_invitation": InvitationInput => ()
}
operation! {
    /// The operation of `GET /v1/invitations`.
    ListReceivedInvitations = "organizations.list_received_invitations": ListInput => ReceivedInvitationList
}
operation! {
    /// The operation of `POST /v1/invitations/accept`.
    AcceptInvitation = "organizations.accept_invitation": AnswerInvitationInput => OrganizationOutput
}
operation! {
    /// The operation of `POST /v1/invitations/reject`.
    RejectInvitation = "organizations.reject_invitation": AnswerInvitationInput => ()
}

/// A route with a fixed name comes before a route with a parameter at the same place, because
/// the first route that agrees gets the request.
static ROUTES: [Route; 22] = [
    Route {
        method: Method::Post,
        path: "/v1/organizations",
        operation: CreateOrganization::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CreateOrganization>(
                "Creates an organization. The caller is its first owner.",
                &[
                    ErrorCode::ValidationFailed,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations",
        operation: ListOrganizations::ID,
        input: InputSource::Query,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListOrganizations>(
                "Lists the organizations of the caller.",
                &[ErrorCode::ValidationFailed],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/organizations/slug-check",
        operation: CheckSlug::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CheckSlug>(
                "Tells if a slug is free. It does not tell who has the slug.",
                &[ErrorCode::ValidationFailed],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations/{org}",
        operation: GetOrganization::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetOrganization>(
                "Gives one organization of the caller.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Patch,
        path: "/v1/organizations/{org}",
        operation: ChangeOrganization::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ChangeOrganization>(
                "Changes the name, the slug or the logo of an organization. The caller must have organization:update.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/organizations/{org}",
        operation: DeleteOrganization::ID,
        input: InputSource::Path,
        requires: Requirement::FreshSession,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<DeleteOrganization>(
                "Deletes an organization. The caller must have organization:delete.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations/{org}/members",
        operation: ListMembers::ID,
        input: InputSource::Query,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListMembers>(
                "Lists the members. The caller must have member:read.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations/{org}/members/count",
        operation: CountMembers::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CountMembers>(
                "Gives the number of the members. The caller must have member:read.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations/{org}/members/{user}",
        operation: GetMember::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetMember>(
                "Gives one member. The caller must have member:read for the row of a different user.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Patch,
        path: "/v1/organizations/{org}/members/{user}",
        operation: ChangeMember::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ChangeMember>(
                "Changes the roles of a member. The caller must have member:update and each permission of the roles, and also member:read for a different member. Only an owner can give or remove the role owner, or change an owner. A change of the role owner must have a fresh session.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/organizations/{org}/members/{user}",
        operation: RemoveMember::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RemoveMember>(
                "Removes a member. The caller must have member:delete and each permission of the roles of the member. Only an owner can remove an owner, and with a fresh session.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/organizations/{org}/leave",
        operation: LeaveOrganization::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<LeaveOrganization>(
                "Ends the membership of the caller. The last owner cannot leave. An owner must have a fresh session.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/organizations/{org}/permissions/check",
        operation: CheckPermissions::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CheckPermissions>(
                "Shows which of the permissions the caller has in the organization. The answer is only advice for a user interface.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
    Route {
        method: Method::Put,
        path: "/v1/session/organization",
        operation: SetPreferredOrganization::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<SetPreferredOrganization>(
                "Selects the preferred organization of the session. Only a member can select it. No permission check uses it.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/session/organization",
        operation: ClearPreferredOrganization::ID,
        input: InputSource::None,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ClearPreferredOrganization>(
                "Removes the preferred organization of the session.",
                &[],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/organizations/{org}/invitations",
        operation: CreateInvitation::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Send,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CreateInvitation>(
                "Invites a person to the organization and sends a message to the address. The caller must have invitation:create and each permission of the roles. Only an owner can invite an owner, and with a fresh session. The invitation replaces the pending invitation to the same address.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::ReauthenticationRequired,
                    ErrorCode::NotFound,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Conflict,
                    ErrorCode::Unavailable,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations/{org}/invitations",
        operation: ListInvitations::ID,
        input: InputSource::Query,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListInvitations>(
                "Lists the invitations of the organization with each state. The caller must have invitation:read.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/organizations/{org}/invitations/{id}",
        operation: GetInvitation::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<GetInvitation>(
                "Gives one invitation. The caller must have invitation:read.",
                &[ErrorCode::MalformedRequest, ErrorCode::NotFound],
            )
        },
    },
    Route {
        method: Method::Delete,
        path: "/v1/organizations/{org}/invitations/{id}",
        operation: CancelInvitation::ID,
        input: InputSource::Path,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<CancelInvitation>(
                "Cancels a pending invitation. The caller must have invitation:cancel.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::NotFound,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Get,
        path: "/v1/invitations",
        operation: ListReceivedInvitations::ID,
        input: InputSource::Query,
        requires: Requirement::Session,
        rate_class: RateClass::Default,
        browser_only: false,
        describe: || {
            OperationDoc::of::<ListReceivedInvitations>(
                "Lists the open invitations to the verified address of the caller.",
                &[ErrorCode::ValidationFailed],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/invitations/accept",
        operation: AcceptInvitation::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<AcceptInvitation>(
                "Accepts an invitation with the token of the link or with the identifier. The verified address of the caller must be the invited address. Gives the organization.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::NotFound,
                    ErrorCode::AlreadyExists,
                    ErrorCode::Conflict,
                ],
            )
        },
    },
    Route {
        method: Method::Post,
        path: "/v1/invitations/reject",
        operation: RejectInvitation::ID,
        input: InputSource::Json,
        requires: Requirement::Session,
        rate_class: RateClass::Token,
        browser_only: false,
        describe: || {
            OperationDoc::of::<RejectInvitation>(
                "Rejects an invitation with the token of the link or with the identifier. The verified address of the caller must be the invited address.",
                &[
                    ErrorCode::MalformedRequest,
                    ErrorCode::ValidationFailed,
                    ErrorCode::InvalidToken,
                    ErrorCode::EmailNotVerified,
                    ErrorCode::NotFound,
                ],
            )
        },
    },
];

impl Feature for OrganizationsFeature {
    fn capabilities(&self, document: &mut Capabilities) {
        let roles = self.service.config.access.roles().into_iter();
        document
            .organization_roles
            .extend(roles.map(|role| RoleView {
                name: role.name().to_owned(),
                permissions: role.permissions(),
            }));
    }

    fn id(&self) -> FeatureId {
        FeatureId::Organizations
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        let service = Arc::new(self.service.clone());
        reg.session_enricher(service.clone());
        reg.maintenance_task(service.clone());
        reg.maintenance_task(Arc::new(ExpiredInvitations(self.service.clone())));
        // ORG-3: a sign-up with an invitation.
        reg.manage_invitations(service.clone());
        // ADM-4: the restore and the purge by an administrator.
        reg.manage_deleted_organizations(service.clone());
        // AKY-3: the policy of the kind `organization`.
        reg.key_owner_policy(service);
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(self.run(cx, op, input))
    }

    // ORG-3: the message of an invitation.
    fn required_ports(&self) -> &'static [RequiredPort] {
        &[RequiredPort::Mailer]
    }

    fn config_problems(&self) -> Vec<ConfigProblem> {
        self.service.config.problems()
    }
}

impl OrganizationsFeature {
    async fn run(
        &self,
        cx: &Cx<'_>,
        op: OperationId,
        input: RawInput<'_>,
    ) -> Result<RawReply, AuthError> {
        let service = &self.service;
        match op {
            CreateOrganization::ID => reply(&service.create(cx, decode(input)?).await?),
            ListOrganizations::ID => reply(&service.list(cx, &decode(input)?).await?),
            CheckSlug::ID => reply(&service.check_slug(cx, &decode(input)?).await?),
            GetOrganization::ID => {
                let OrganizationInput { org } = decode(input)?;
                reply(&service.get(cx, &org).await?)
            }
            ChangeOrganization::ID => reply(&service.change(cx, decode(input)?).await?),
            DeleteOrganization::ID => {
                let OrganizationInput { org } = decode(input)?;
                reply(&service.delete(cx, &org).await?)
            }
            ListMembers::ID => reply(&service.list_members(cx, &decode(input)?).await?),
            CountMembers::ID => {
                let OrganizationInput { org } = decode(input)?;
                reply(&service.count_members(cx, &org).await?)
            }
            GetMember::ID => reply(&service.get_member(cx, &decode(input)?).await?),
            ChangeMember::ID => reply(&service.change_member(cx, &decode(input)?).await?),
            RemoveMember::ID => reply(&service.remove_member(cx, &decode(input)?).await?),
            LeaveOrganization::ID => {
                let OrganizationInput { org } = decode(input)?;
                reply(&service.leave(cx, org).await?)
            }
            CheckPermissions::ID => reply(&service.check_permissions(cx, &decode(input)?).await?),
            SetPreferredOrganization::ID => reply(&service.prefer(cx, &decode(input)?).await?),
            ClearPreferredOrganization::ID => reply(&service.prefer_none(cx).await?),
            CreateInvitation::ID => reply(&service.invite(cx, &decode(input)?).await?),
            ListInvitations::ID => reply(&service.list_invitations(cx, &decode(input)?).await?),
            GetInvitation::ID => reply(&service.get_invitation(cx, &decode(input)?).await?),
            CancelInvitation::ID => reply(&service.cancel_invitation(cx, &decode(input)?).await?),
            ListReceivedInvitations::ID => {
                reply(&service.list_received(cx, &decode(input)?).await?)
            }
            AcceptInvitation::ID => reply(&service.accept(cx, &decode(input)?).await?),
            RejectInvitation::ID => reply(&service.reject(cx, &decode(input)?).await?),
            // No route has these operations. Only the server-side functions call them.
            DELETE if cx.is_system() => {
                let id = decode(input)?;
                reply(&service.delete_for_application(cx, id).await?)
            }
            RESTORE if cx.is_system() => reply(&service.restore(cx, decode(input)?).await?),
            PLAN_PURGE if cx.is_system() => reply(&service.plan_purge(cx, decode(input)?).await?),
            PURGE if cx.is_system() => reply(&service.purge(cx, &decode(input)?).await?),
            PREFERRED if cx.is_system() => reply(&service.preferred(decode(input)?).await?),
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
