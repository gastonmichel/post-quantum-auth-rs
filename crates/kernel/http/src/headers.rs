//! The names of the headers that the service reads and writes (API-2, API-5, API-7).

use http::HeaderName;

/// The identifier of the request (API-2).
pub const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The binding secret of a bearer client (API-7).
pub const CHALLENGE_BINDING: HeaderName = HeaderName::from_static("x-pqauth-challenge");

/// The fetch metadata header of the browser (API-5).
pub const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
