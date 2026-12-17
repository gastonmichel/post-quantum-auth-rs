//! The operations of the resources (OAP-11).

use pqauth_core::events::{Event, EventKind, OAuthResourceChange, Outcome, record};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_tokens::SignToken as _;
use pqauth_types::OAuthResourceId;

use crate::feature::Service;
use crate::page::Page;
use crate::store::{StoredResource, TokenFormat, Written};
use crate::support::{ATTEMPTS, busy, id, new_id, not_found, now, now_after};
use crate::types::{
    Change, ChangeResourceInput, CreateResourceInput, Given, IdInput, ListInput, ResourceList,
    ResourceOutput,
};
use crate::uri::{ParsedUri, UriForm};
use crate::values::{
    MAX_SCOPES, Problems, checked_list, checked_name, checked_scope, is_lifetime, known, seconds,
    uri_problem,
};

/// The scopes of the provider. A resource cannot define them (OAP-11).
pub(crate) const PROVIDER_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

impl Service {
    /// Lists the resources (API-8).
    pub(crate) async fn list_resources(
        &self,
        input: &ListInput,
    ) -> Result<ResourceList, AuthError> {
        let page = Page::new(input.limit.as_ref(), input.cursor.as_deref())?;
        let mut resources = self.store.list_resources(page.after, page.rows()).await?;
        let next_cursor = page.cut(&mut resources, |resource| resource.id);
        Ok(ResourceList {
            resources: resources.into_iter().map(ResourceOutput::from).collect(),
            next_cursor,
        })
    }

    /// Gives one resource.
    pub(crate) async fn get_resource(&self, input: &IdInput) -> Result<ResourceOutput, AuthError> {
        Ok(self.resource(id(&input.id)?).await?.into())
    }

    async fn resource(&self, id: OAuthResourceId) -> Result<StoredResource, AuthError> {
        self.store.find_resource(id).await?.ok_or_else(not_found)
    }

    /// Creates a resource.
    pub(crate) async fn create_resource(
        &self,
        cx: &Cx<'_>,
        input: CreateResourceInput,
    ) -> Result<ResourceOutput, AuthError> {
        let auth = cx.auth();
        let at = now(auth)?;
        let mut problems = Problems::default();
        if let Err(code) = examine_identifier(&input.identifier) {
            problems.add("identifier", code);
        }
        // OAP-11: the issuer is always a resource, and it has no row.
        if input.identifier == auth.issuer().await? {
            problems.add("identifier", "reserved");
        }
        let empty = StoredResource {
            id: new_id(auth, at, OAuthResourceId::new)?,
            identifier: input.identifier,
            name: String::new(),
            token_format: TokenFormat::Jwt,
            token_lifetime: None,
            scopes: Vec::new(),
            created_at: at,
            updated_at: at,
        };
        let values = ChangeResourceInput {
            id: String::new(),
            identifier: Given(None),
            name: Given(Some(input.name)),
            scopes: Given(Some(input.scopes)),
            token_format: Given(input.token_format),
            token_lifetime: input.token_lifetime.into(),
        };
        let resource = merged(&empty, values, &mut problems);
        problems.check()?;
        if !self.store.create_resource(&resource).await? {
            return Err(AuthError::new(ErrorCode::AlreadyExists));
        }
        emit(cx, EventKind::OAuthResourceCreated, resource.id, Vec::new()).await;
        Ok(resource.into())
    }

    /// Changes a resource, and gives the new values.
    pub(crate) async fn change_resource(
        &self,
        cx: &Cx<'_>,
        input: ChangeResourceInput,
    ) -> Result<ResourceOutput, AuthError> {
        let id = id(&input.id)?;
        for _ in 0..ATTEMPTS {
            let seen = self.resource(id).await?;
            let mut problems = Problems::default();
            let mut new = merged(&seen, input.clone(), &mut problems);
            problems.check()?;
            let fields = changed(&seen, &new);
            if fields.is_empty() {
                return Ok(seen.into());
            }
            new.updated_at = now_after(cx.auth(), seen.updated_at)?;
            if self.store.update_resource(&seen, &new).await? == Written::Done {
                emit(cx, EventKind::OAuthResourceChanged, id, fields).await;
                return Ok(new.into());
            }
        }
        Err(busy())
    }

    /// Creates the resource of the application, or gives the resource with the same identifier the
    /// values of `input` (OAP-15).
    ///
    /// A different instance can do the same at the same time. Thus the function reads the resource
    /// again after such a change. Only the instance that writes emits an event.
    pub(crate) async fn declare_resource(
        &self,
        cx: &Cx<'_>,
        input: CreateResourceInput,
    ) -> Result<ResourceOutput, AuthError> {
        let identifier = &input.identifier;
        // The creation gives the error of such an identifier. The database does not accept each text.
        let can_exist =
            examine_identifier(identifier).is_ok() && *identifier != cx.auth().issuer().await?;
        for _ in 0..ATTEMPTS {
            let found = if can_exist {
                self.store.find_resource_by_identifier(identifier).await?
            } else {
                None
            };
            let (result, retry) = if let Some(found) = found {
                let values = ChangeResourceInput {
                    id: found.id.to_string(),
                    identifier: Given(None),
                    name: Given(Some(input.name.clone())),
                    scopes: Given(Some(input.scopes.clone())),
                    token_format: Given(input.token_format.clone()),
                    token_lifetime: input.token_lifetime.into(),
                };
                let result = self.change_resource(cx, values).await;
                // A different request deleted the resource.
                (result, ErrorCode::NotFound)
            } else {
                let result = self.create_resource(cx, input.clone()).await;
                // A different request created the resource.
                (result, ErrorCode::AlreadyExists)
            };
            match result {
                Err(error) if error.code() == retry => {}
                result => return result,
            }
        }
        Err(busy())
    }

    /// Deletes a resource. The cascade of the store deletes its scopes and its links.
    pub(crate) async fn delete_resource(
        &self,
        cx: &Cx<'_>,
        input: &IdInput,
    ) -> Result<(), AuthError> {
        let id = id(&input.id)?;
        if !self.store.delete_resource(id).await? {
            return Err(not_found());
        }
        emit(cx, EventKind::OAuthResourceDeleted, id, Vec::new()).await;
        Ok(())
    }
}

/// Emits an event with no subject (PLT-2).
async fn emit(
    cx: &Cx<'_>,
    kind: fn(OAuthResourceChange) -> EventKind,
    resource_id: OAuthResourceId,
    fields: Vec<&'static str>,
) {
    let change = OAuthResourceChange {
        resource_id,
        fields,
    };
    record(cx, Event::new(kind(change), Outcome::Success)).await;
}

/// Examines the identifier of a resource: an absolute `https` URI, or an `http` URI with a
/// loopback host (RFC 8707, OAP-11).
fn examine_identifier(identifier: &str) -> Result<(), &'static str> {
    match ParsedUri::parse(identifier).map(|uri| uri.form()) {
        Some(UriForm::Https | UriForm::Loopback) => Ok(()),
        Some(UriForm::PrivateUse) | None => Err(uri_problem(identifier)),
    }
}

/// Gives `base` with the values of `input`, and examines each rule for the result (OAP-11).
fn merged(
    base: &StoredResource,
    input: ChangeResourceInput,
    problems: &mut Problems,
) -> StoredResource {
    let mut resource = base.clone();
    if let Given(Some(identifier)) = input.identifier
        && identifier != base.identifier
    {
        problems.add("identifier", "not_permitted");
    }
    if let Given(Some(name)) = input.name
        && let Some(name) = problems.take("name", checked_name(name))
    {
        resource.name = name;
    }
    if let Given(Some(scopes)) = input.scopes {
        let scopes = checked_list(scopes, MAX_SCOPES, own_scope);
        if let Some(scopes) = problems.take("scopes", scopes) {
            resource.scopes = scopes;
        }
    }
    if let Given(Some(format)) = input.token_format
        && let Some(format) = problems.take("token_format", known(&format))
    {
        resource.token_format = format;
    }
    match input.token_lifetime {
        Change::Keep => {}
        Change::Clear => resource.token_lifetime = None,
        Change::Set(life) => {
            if let Some(life) = problems.take("token_lifetime", seconds(life)) {
                resource.token_lifetime = Some(life);
            }
        }
    }
    if let Some(life) = resource.token_lifetime
        && !is_lifetime(life, Some(resource.token_format))
    {
        problems.add("token_lifetime", "out_of_range");
    }
    resource
}

fn own_scope(scope: String) -> Result<String, &'static str> {
    if PROVIDER_SCOPES.contains(&scope.as_str()) {
        return Err("reserved");
    }
    checked_scope(scope)
}

/// Gives the name of each field that is different (PLT-2).
fn changed(old: &StoredResource, new: &StoredResource) -> Vec<&'static str> {
    let fields = [
        ("name", old.name != new.name),
        ("scopes", old.scopes != new.scopes),
        ("token_format", old.token_format != new.token_format),
        ("token_lifetime", old.token_lifetime != new.token_lifetime),
    ];
    let changed = fields.into_iter().filter(|(_, changed)| *changed);
    changed.map(|(field, _)| field).collect()
}
