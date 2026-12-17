//! `GET` and `POST /oauth2/userinfo` (OAP-13, RFC 6750).

use pqauth_core::{AuthError, Cx, ErrorCode, OAuthError};

use crate::authenticate::value;
use crate::feature::Service;
use crate::support::now;
use crate::types::{OAuthUserInfoInput, OAuthUserInfoOutput};

impl Service {
    /// Gives the claims of the user of an access token (OAP-13).
    pub(crate) async fn userinfo(
        &self,
        cx: &Cx<'_>,
        input: &OAuthUserInfoInput,
    ) -> Result<OAuthUserInfoOutput, AuthError> {
        let refused = || AuthError::from(OAuthError::InvalidToken);
        let header = cx.caller().access_token.as_ref();
        let token = match (header, value(input.access_token.as_ref())?) {
            (Some(token), None) => token.expose_secret(),
            (None, Some(token)) => token,
            (None, None) => return Err(AuthError::new(ErrorCode::Unauthenticated)),
            // RFC 6750, section 2: a client uses one method.
            (Some(_), Some(_)) => return Err(OAuthError::InvalidRequest.into()),
        };
        let found = self.access(cx, token, now(cx.auth())?).await?;
        // A token for a resource is not for this endpoint.
        let access = found.filter(|access| access.resource.is_none());
        let access = access.ok_or_else(refused)?;
        let has = |scope: &str| access.scopes.iter().any(|item| item == scope);
        if !has("openid") {
            return Err(OAuthError::InsufficientScope.into());
        }
        let grant = access.token.grant.ok_or_else(refused)?;
        let user = grant.user_id;
        let mut output = OAuthUserInfoOutput {
            sub: self.subject(cx, &access.client, user)?,
            name: None,
            picture: None,
            updated_at: None,
            email: None,
            email_verified: None,
        };
        if !has("profile") && !has("email") {
            return Ok(output);
        }
        let profile = self.store.find_user_profile(user).await?;
        let profile = profile.ok_or_else(refused)?;
        if has("profile") {
            let updated_at = profile.updated_at.unix_micros().div_euclid(1_000_000);
            output.name = profile.name;
            output.picture = profile.image_url;
            output.updated_at = u64::try_from(updated_at).ok();
        }
        if has("email") {
            output.email_verified = profile.email.is_some().then_some(profile.email_verified);
            output.email = profile.email.map(|email| email.as_str().to_owned());
        }
        Ok(output)
    }
}
