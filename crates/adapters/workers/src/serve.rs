//! The function that gives a request to the service (ADP-5).

use core::fmt;

use http::HeaderValue;
use pqauth_core::{AuthError, ErrorCode};
use pqauth_http::{AuthBody, AuthService};
use worker::{Body, HttpRequest, HttpResponse};

use crate::address::set_peer;

/// The error of a request that the `http` crate cannot hold (ADP-1).
///
/// Examples are a header value with a control character and a URL that is longer than 65,534 bytes.
/// Refuse such a request. We recommend the status 400. [`serve`] gives the problem
/// `malformed_request`.
#[derive(Debug)]
pub struct UnreadableRequest {
    /// The header `X-Request-Id` of the request, if its value is valid.
    request_id: Option<HeaderValue>,
}

impl fmt::Display for UnreadableRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the method, the URL or a header of the request is not valid")
    }
}

impl core::error::Error for UnreadableRequest {}

impl From<UnreadableRequest> for worker::Error {
    fn from(error: UnreadableRequest) -> Self {
        Self::RustError(error.to_string())
    }
}

/// A request that [`serve`] accepts: [`worker::Request`] or [`HttpRequest`].
///
/// Use [`worker::Request`] in the fetch handler of the application. The `worker` crate makes an
/// [`HttpRequest`] before it calls the handler, and it gives the status 500 if a header value has a
/// byte that is not ASCII (ADP-1). This trait converts such a request.
pub trait IntoHttpRequest {
    /// Converts the request to the type that the layers and the service use.
    ///
    /// The path keeps its dot segments. A [`worker::Request`] gives no request extensions. Thus read
    /// [`worker::Request::cf`] before the conversion.
    ///
    /// # Errors
    ///
    /// Gives an error if the `http` crate refuses the method, the URL or a header. The conversion
    /// does not leave out a header, because a security check can use it (ADP-1).
    fn into_http_request(self) -> Result<HttpRequest, UnreadableRequest>;
}

impl IntoHttpRequest for HttpRequest {
    fn into_http_request(self) -> Result<HttpRequest, UnreadableRequest> {
        Ok(self)
    }
}

impl IntoHttpRequest for worker::Request {
    fn into_http_request(self) -> Result<HttpRequest, UnreadableRequest> {
        let request = self.inner();
        let mut builder = http::Request::builder()
            .method(request.method().as_str())
            // The raw text. `Request::url` removes the dot segments, and this function does not.
            .uri(request.url());
        for (name, value) in self.headers().entries() {
            // The runtime decodes the bytes of the field as UTF-8. Thus the UTF-8 bytes of the
            // text are the bytes of the field. A byte that was not valid is now U+FFFD, which is
            // also not ASCII. `HeaderValue::from_str` refuses these bytes.
            // The builder keeps the first error until the call of `body`.
            builder = builder.header(name, value.as_bytes());
        }
        let body = request.body().map_or_else(Body::empty, Body::new);
        builder.body(body).map_err(|_| {
            let id = self.headers().get("x-request-id").ok().flatten();
            UnreadableRequest {
                request_id: id.and_then(|id| HeaderValue::from_bytes(id.as_bytes()).ok()),
            }
        })
    }
}

/// Gives `request` to `service`, and gives the response.
///
/// If the `http` crate cannot hold the request, the response is the problem `malformed_request`
/// with the status 400, and the service does not get the request (ADP-1).
///
/// The service gets the raw path, with the mount point. Thus
/// [`mount`](pqauth_http::AuthServiceBuilder::mount) must have the path at which the application
/// calls this function. The metadata paths at the root of the host are the only exception
/// (OAP-13). The service answers them with each mount point.
///
/// The client address is the address of the header `CF-Connecting-IP` (ADP-8). The platform sets
/// this header only for a request that comes from the internet to this Worker. Code that forwards a
/// request to this Worker must remove the header or set it to the address of the client. An
/// example is a Worker with a service binding. If the code does not do this, a client can write
/// its own address.
///
/// # Errors
///
/// Gives an error if the runtime does not make the body of the response. Each error of pqauth is a
/// problem document in the response.
pub async fn serve(
    service: AuthService,
    request: impl IntoHttpRequest,
) -> worker::Result<HttpResponse> {
    let response = match request.into_http_request() {
        Ok(request) => {
            let (mut parts, body) = request.into_parts();
            set_peer(&mut parts);
            service.handle(http::Request::from_parts(parts, body)).await
        }
        Err(error) => unreadable(&service, error),
    };
    // The conversion does not change the headers. Thus the value of a cookie stays sensitive in
    // the `Debug` form (CRY-5).
    let (parts, body) = response.into_parts();
    Ok(http::Response::from_parts(parts, body_of(&body)?))
}

/// Gives the `400 malformed_request` problem of a request that the adapter cannot convert (ADP-1).
fn unreadable(service: &AuthService, error: UnreadableRequest) -> http::Response<AuthBody> {
    let (mut parts, ()) = http::Request::new(()).into_parts();
    if let Some(id) = error.request_id {
        parts.headers.insert("x-request-id", id);
    }
    service.problem(&parts, &AuthError::new(ErrorCode::MalformedRequest))
}

/// Makes a body of the runtime from the bytes of `body`.
fn body_of(body: &AuthBody) -> worker::Result<Body> {
    if body.bytes().is_empty() {
        return Ok(Body::empty());
    }
    let response = worker::Response::from_bytes(body.bytes().to_vec())?;
    Ok(HttpResponse::try_from(response)?.into_body())
}
