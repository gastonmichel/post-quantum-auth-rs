//! The protection against cross-site requests (API-5).

use pqauth_codec::origin::Origin;
use pqauth_core::{AuthError, ErrorCode};

/// The `Origin` header of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OriginHeader {
    /// The request has no `Origin` header.
    Absent,
    /// The header has an origin in its canonical form.
    Valid(Origin),
    /// The header has a different value, for example `null`.
    Other,
}

impl OriginHeader {
    pub(crate) fn origin(&self) -> Option<&Origin> {
        match self {
            Self::Valid(origin) => Some(origin),
            Self::Absent | Self::Other => None,
        }
    }
}

/// Examines a request with an unsafe method that does not use bearer authentication (API-5).
///
/// - If `Sec-Fetch-Site` is present, it must be `same-origin`, or `same-site`
///   or `cross-site` with a trusted `Origin`.
/// - If `Sec-Fetch-Site` is not present, a present `Origin` must be trusted.
/// - A request with neither header and no cookie passes. A request with
///   neither header and a cookie fails.
///
/// # Errors
///
/// Returns `403 origin_not_allowed` when the request fails the check.
pub(crate) fn check(
    sec_fetch_site: Option<&str>,
    origin: &OriginHeader,
    has_cookie: bool,
    trusts: impl Fn(&Origin) -> bool,
) -> Result<(), AuthError> {
    let trusted_origin = || origin.origin().is_some_and(&trusts);
    let passes = match (sec_fetch_site, origin) {
        (Some("same-origin"), _) => true,
        (Some("same-site" | "cross-site"), _) => trusted_origin(),
        (Some(_), _) => false,
        (None, OriginHeader::Absent) => !has_cookie,
        (None, _) => trusted_origin(),
    };
    if passes {
        Ok(())
    } else {
        Err(AuthError::new(ErrorCode::OriginNotAllowed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> Origin {
        Origin::parse("https://app.example").unwrap()
    }

    fn evil() -> OriginHeader {
        OriginHeader::Valid(Origin::parse("https://evil.example").unwrap())
    }

    fn run(site: Option<&str>, origin: &OriginHeader, cookie: bool) -> Option<ErrorCode> {
        check(site, origin, cookie, |origin| *origin == app())
            .err()
            .map(|error| error.code())
    }

    const REFUSED: Option<ErrorCode> = Some(ErrorCode::OriginNotAllowed);

    #[test]
    fn api_5_same_origin_fetch_metadata_passes() {
        assert_eq!(run(Some("same-origin"), &OriginHeader::Absent, true), None);
    }

    #[test]
    fn api_5_same_site_or_cross_site_passes_only_with_a_trusted_origin() {
        let trusted = OriginHeader::Valid(app());
        assert_eq!(run(Some("same-site"), &trusted, true), None);
        assert_eq!(run(Some("cross-site"), &trusted, true), None);
        assert_eq!(run(Some("cross-site"), &evil(), true), REFUSED);
        assert_eq!(
            run(Some("cross-site"), &OriginHeader::Absent, true),
            REFUSED
        );
        assert_eq!(run(Some("none"), &trusted, true), REFUSED);
    }

    #[test]
    fn api_5_with_no_fetch_metadata_the_origin_must_be_trusted() {
        assert_eq!(run(None, &OriginHeader::Valid(app()), true), None);
        assert_eq!(run(None, &evil(), false), REFUSED);
        assert_eq!(run(None, &OriginHeader::Other, false), REFUSED);
    }

    #[test]
    fn api_5_a_request_with_neither_header_passes_only_with_no_cookie() {
        assert_eq!(run(None, &OriginHeader::Absent, false), None);
        assert_eq!(run(None, &OriginHeader::Absent, true), REFUSED);
    }
}
