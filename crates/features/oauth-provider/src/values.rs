//! The rules for the values that a client and a resource have in common (OAP-11, OAP-2).

use core::time::Duration;

use pqauth_core::{AuthError, ErrorCode, FieldError};
use pqauth_tokens::{MAX_LIFETIME, MIN_LIFETIME};

use crate::store::TokenFormat;
use crate::uri::MAX_URI_LEN;

/// The maximum count of characters in a name.
const MAX_NAME_LEN: usize = 100;
/// The maximum count of bytes in a scope.
const MAX_SCOPE_LEN: usize = 128;
/// The maximum count of scopes of one client or of one resource.
pub(crate) const MAX_SCOPES: usize = 100;
/// The maximum life of an opaque token. The server can revoke it, thus it can live longer than a
/// JWT.
const MAX_OPAQUE_LIFETIME: Duration = Duration::from_hours(24);

/// The errors of the fields of one input. Each field has a maximum of one error.
#[derive(Debug, Default)]
pub(crate) struct Problems(Vec<FieldError>);

impl Problems {
    /// Adds the error `code` of `field`, if the field has no error.
    pub(crate) fn add(&mut self, field: &'static str, code: &'static str) {
        if !self.0.iter().any(|error| error.field() == field) {
            self.0.push(FieldError::new(field, code));
        }
    }

    /// Keeps the value of `result`, or adds its error.
    pub(crate) fn take<T>(
        &mut self,
        field: &'static str,
        result: Result<T, &'static str>,
    ) -> Option<T> {
        result.map_err(|code| self.add(field, code)).ok()
    }

    /// Gives `validation_failed` with each error, if there is one.
    pub(crate) fn check(self) -> Result<(), AuthError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let error = AuthError::new(ErrorCode::ValidationFailed);
        Err(self.0.into_iter().fold(error, AuthError::with_field))
    }
}

/// Examines a name: 1 to 100 characters, not only spaces, and no control character.
pub(crate) fn checked_name(name: String) -> Result<String, &'static str> {
    if name.trim().is_empty() {
        return Err("required");
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err("too_long");
    }
    if name.chars().any(char::is_control) {
        return Err("invalid");
    }
    Ok(name)
}

/// Examines a list, and gives it sorted and with no duplicate. A list with a duplicate also
/// counts each item.
pub(crate) fn checked_list<T: Ord>(
    values: Vec<String>,
    max: usize,
    parse: impl Fn(String) -> Result<T, &'static str>,
) -> Result<Vec<T>, &'static str> {
    if values.len() > max {
        return Err("too_many");
    }
    let mut values: Vec<T> = values.into_iter().map(parse).collect::<Result<_, _>>()?;
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

/// Examines a scope: 1 to 128 bytes with the characters of RFC 6749, section 3.3.
pub(crate) fn checked_scope(scope: String) -> Result<String, &'static str> {
    if scope.len() > MAX_SCOPE_LEN {
        return Err("too_long");
    }
    let permitted = |byte: u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\');
    if scope.is_empty() || !scope.bytes().all(permitted) {
        return Err("invalid");
    }
    Ok(scope)
}

/// Gives the code of the error of a URI with no permitted form.
pub(crate) fn uri_problem(uri: &str) -> &'static str {
    if uri.len() > MAX_URI_LEN {
        "too_long"
    } else {
        "invalid"
    }
}

/// Parses the text of a known value.
pub(crate) fn known<T: core::str::FromStr>(text: &str) -> Result<T, &'static str> {
    text.parse().map_err(|_| "invalid")
}

/// Parses a life in seconds. [`is_lifetime`] examines the limits.
pub(crate) fn seconds(life: u64) -> Result<u32, &'static str> {
    u32::try_from(life).map_err(|_| "out_of_range")
}

/// Gives `true` for a life in the limits of the format (OAP-2).
///
/// With no format, the resource of the token gives the format. It can be a JWT. Thus the limit
/// of a JWT applies.
pub(crate) fn is_lifetime(life: u32, format: Option<TokenFormat>) -> bool {
    let max = match format {
        Some(TokenFormat::Opaque) => MAX_OPAQUE_LIFETIME,
        Some(TokenFormat::Jwt) | None => MAX_LIFETIME,
    };
    (MIN_LIFETIME..=max).contains(&Duration::from_secs(life.into()))
}
