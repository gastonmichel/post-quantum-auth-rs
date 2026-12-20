//! The function that gives a request to the service (ADP-5).

use pqauth_http::{AuthBody, AuthService};
use worker::{Body, HttpRequest, HttpResponse};

use crate::address::set_peer;

/// Gives `request` to `service`, and gives the response.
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
/// Gives an error if the runtime does not make the body of the response. Each error of pqauth is
/// a problem document in the response.
pub async fn serve(service: AuthService, request: HttpRequest) -> worker::Result<HttpResponse> {
    let (mut parts, body) = request.into_parts();
    set_peer(&mut parts);
    let response = service.handle(http::Request::from_parts(parts, body)).await;
    // The conversion does not change the headers. Thus the value of a cookie stays sensitive in
    // the `Debug` form (CRY-5).
    let (parts, body) = response.into_parts();
    Ok(http::Response::from_parts(parts, body_of(&body)?))
}

/// Makes a body of the runtime from the bytes of `body`.
fn body_of(body: &AuthBody) -> worker::Result<Body> {
    if body.bytes().is_empty() {
        return Ok(Body::empty());
    }
    let response = worker::Response::from_bytes(body.bytes().to_vec())?;
    Ok(HttpResponse::try_from(response)?.into_body())
}
