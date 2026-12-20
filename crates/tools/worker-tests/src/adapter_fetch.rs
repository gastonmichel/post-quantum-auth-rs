//! The HTTP client of the Workers adapter, over a fake of `fetch` (ADP-5, ADP-7).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use pqauth_core::ports::{
    HttpClient as _, HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse, UrlSource,
};
use pqauth_workers::FetchClient;
use worker::js_sys::Promise;
use worker::wasm_bindgen::{JsCast as _, JsValue};
use worker::{Headers, Request, Response, ResponseBuilder, web_sys};

use crate::adapter_ports::completes;
use crate::check::{Check, equal};
use crate::database::message;
use crate::serve::Context;
use crate::stub::{End, Fake, Timers, chunks, property, text_of};

/// A fake of the function `fetch`. It keeps each request and its abort signal.
pub(crate) struct FakeFetch {
    calls: Rc<RefCell<Vec<(web_sys::Request, JsValue)>>>,
    _fake: Fake,
}

impl FakeFetch {
    /// Makes a `fetch` that gives the result of `answer`.
    fn new(mut answer: impl FnMut() -> Result<JsValue, JsValue> + 'static) -> Check<Self> {
        let calls = Rc::<RefCell<Vec<_>>>::default();
        let found = Rc::clone(&calls);
        let fake = Fake::global("fetch", move |request, init| {
            let signal = property(&init, "signal")?;
            found.borrow_mut().push((request.dyn_into()?, signal));
            answer()
        })?;
        Ok(Self { calls, _fake: fake })
    }

    /// Makes a `fetch` that gives `response`.
    pub(crate) fn with(response: Response) -> Check<Self> {
        let response = web_sys::Response::from(response);
        Self::new(move || Ok(Promise::resolve(&response).into()))
    }

    /// Gives the only request.
    pub(crate) fn request(&self) -> Check<Request> {
        match self.calls.borrow().as_slice() {
            [(request, _)] => Ok(Request::from(
                web_sys::Request::clone(request).map_err(text_of)?,
            )),
            calls => Err(format!("fetch got {} calls", calls.len())),
        }
    }

    /// Gives the count of the requests.
    pub(crate) fn count(&self) -> usize {
        self.calls.borrow().len()
    }

    /// Gives `true` if the client stopped the only request.
    fn aborted(&self) -> Check<bool> {
        match self.calls.borrow().as_slice() {
            [(_, signal)] => Ok(property(signal, "aborted")?.is_truthy()),
            calls => Err(format!("fetch got {} calls", calls.len())),
        }
    }
}

/// Gives a `POST` request to `url`, which the configuration contains.
fn request(url: &str) -> OutboundRequest {
    OutboundRequest {
        method: OutboundMethod::Post,
        url: url.to_owned(),
        headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
        body: b"code=1".to_vec(),
        url_source: UrlSource::Configuration,
    }
}

const URL: &str = "https://idp.example:8443/token?a=%3F";

/// Makes a response with the stream `body`.
fn streamed(body: &JsValue) -> Check<Response> {
    let body: web_sys::ReadableStream = body.clone().dyn_into().map_err(text_of)?;
    let response = web_sys::Response::new_with_opt_readable_stream(Some(&body));
    Ok(Response::from(response.map_err(text_of)?))
}

type Sent = Result<OutboundResponse, HttpClientError>;

pub(crate) async fn adp_7_fetch_gets_the_method_the_headers_and_the_body_of_the_request(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let fetch = FakeFetch::with(Response::empty().map_err(message)?)?;
    let mut outbound = request(URL);
    let host = ("Host".to_owned(), "idp.example:8443".to_owned());
    outbound.headers.push(host);
    FetchClient::new()
        .send(outbound)
        .await
        .map_err(|error| error.to_string())?;
    let mut sent = fetch.request()?;
    equal(&sent.method(), &worker::Method::Post)?;
    equal(&sent.url().map_err(message)?.to_string(), &URL.to_owned())?;
    let headers: Vec<_> = sent.headers().entries().collect();
    let expected = [("content-type".to_owned(), "text/plain".to_owned())];
    equal(&headers, &expected.to_vec())?;
    equal(&sent.bytes().await.map_err(message)?, &b"code=1".to_vec())
}

pub(crate) async fn adp_7_fetch_gets_a_get_request_with_no_body(_: Context) -> Check {
    let _timers = Timers::new()?;
    let fetch = FakeFetch::with(Response::empty().map_err(message)?)?;
    let outbound = OutboundRequest {
        method: OutboundMethod::Get,
        headers: Vec::new(),
        body: Vec::new(),
        ..request(URL)
    };
    FetchClient::new()
        .send(outbound)
        .await
        .map_err(|error| error.to_string())?;
    let sent = fetch.request()?;
    equal(&sent.method(), &worker::Method::Get)?;
    equal(&sent.inner().body().is_none(), &true)
}

pub(crate) async fn adp_7_the_fetch_client_gives_a_redirect_as_it_is(_: Context) -> Check {
    let _timers = Timers::new()?;
    let headers = Headers::new();
    for (name, value) in [
        ("location", "https://other.example/"),
        ("set-cookie", "a=1"),
        ("set-cookie", "b=2"),
    ] {
        headers.append(name, value).map_err(message)?;
    }
    let builder = ResponseBuilder::new()
        .with_status(302)
        .with_headers(headers);
    let fetch = FakeFetch::with(builder.fixed(b"moved".to_vec()))?;
    let response = FetchClient::new().send(request(URL)).await;
    let response = response.map_err(|error| error.to_string())?;
    equal(&response.status, &302)?;
    equal(&response.body, &b"moved".to_vec())?;
    let cookies = response
        .headers
        .iter()
        .filter(|(name, _)| name == "set-cookie");
    equal(&cookies.count(), &2)?;
    let location = ("location".to_owned(), "https://other.example/".to_owned());
    equal(&response.headers.contains(&location), &true)?;
    let redirect = property(fetch.request()?.inner(), "redirect")?;
    equal(&redirect, &"manual".into())?;
    equal(&fetch.aborted()?, &false)
}

pub(crate) async fn adp_7_the_fetch_client_stops_at_the_cap_on_the_response_size(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let client = FetchClient::new().with_max_response_size(100);
    let four = chunks(4, 25, End::Close)?;
    let fetch = FakeFetch::with(streamed(&four.stream)?)?;
    let response = client.send(request(URL)).await;
    equal(&response.map(|response| response.body.len()), &Ok(100))?;
    drop(fetch);
    let many = chunks(100, 25, End::Close)?;
    let fetch = FakeFetch::with(streamed(&many.stream)?)?;
    let response: Sent = client.send(request(URL)).await;
    equal(&response, &Err(HttpClientError::ResponseTooLarge))?;
    equal(&(many.count() < 10), &true)?;
    equal(&fetch.aborted()?, &true)
}

pub(crate) async fn adp_7_the_default_cap_of_the_fetch_client_is_one_mebibyte(_: Context) -> Check {
    let _timers = Timers::new()?;
    for (size, expected) in [
        (1024 * 1024, Ok(1024 * 1024)),
        (1024 * 1024 + 1, Err(HttpClientError::ResponseTooLarge)),
    ] {
        let _fetch = FakeFetch::with(Response::from_bytes(vec![b' '; size]).map_err(message)?)?;
        let response = FetchClient::new().send(request(URL)).await;
        equal(&response.map(|response| response.body.len()), &expected)?;
    }
    Ok(())
}

pub(crate) async fn adp_7_a_fetch_that_does_not_complete_gives_a_timeout(_: Context) -> Check {
    let timers = Timers::new()?;
    let fire = timers.fire();
    let fetch = FakeFetch::new(move || {
        fire();
        Ok(Promise::new(&mut |_, _| ()).into())
    })?;
    let client = FetchClient::new().with_timeout(Duration::from_secs(3));
    let response = client.send(request(URL)).await;
    equal(&response, &Err(HttpClientError::Timeout))?;
    equal(&timers.started(), &vec![3000.0])?;
    equal(&fetch.aborted()?, &true)
}

pub(crate) async fn adp_7_a_slow_body_gives_a_timeout_of_the_fetch_client(_: Context) -> Check {
    let timers = Timers::new()?;
    let slow = chunks(1, 10, End::Wait(Box::new(timers.fire())))?;
    let fetch = FakeFetch::with(streamed(&slow.stream)?)?;
    let response = FetchClient::new().send(request(URL)).await;
    equal(&response, &Err(HttpClientError::Timeout))?;
    // One timer is for the request and the body. The default is 10 seconds.
    equal(&timers.started(), &vec![10_000.0])?;
    equal(&fetch.aborted()?, &true)
}

pub(crate) async fn adp_7_a_fetch_or_a_body_that_fails_gives_a_transport_error(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let failed = FakeFetch::new(|| Ok(Promise::reject(&"no connection".into()).into()))?;
    let response = FetchClient::new().send(request(URL)).await;
    equal(&response, &Err(HttpClientError::Transport))?;
    drop(failed);
    let broken = chunks(1, 10, End::Break)?;
    let _fetch = FakeFetch::with(streamed(&broken.stream)?)?;
    let response = FetchClient::new().send(request(URL)).await;
    equal(&response, &Err(HttpClientError::Transport))
}

pub(crate) async fn adp_7_a_dropped_request_stops_the_fetch(_: Context) -> Check {
    let _timers = Timers::new()?;
    let fetch = FakeFetch::new(|| Ok(Promise::new(&mut |_, _| ()).into()))?;
    let client = FetchClient::new();
    let mut sent = client.send(request(URL));
    equal(&completes(&mut sent).await, &false)?;
    equal(&fetch.aborted()?, &false)?;
    drop(sent);
    equal(&fetch.aborted()?, &true)
}

/// The runtime does not give the address of the host. Thus the client cannot examine it, and it
/// refuses each URL from outside the configuration.
pub(crate) async fn adp_7_the_fetch_client_refuses_a_url_from_outside_the_configuration(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let fetch = FakeFetch::with(Response::empty().map_err(message)?)?;
    let outside = OutboundRequest {
        url_source: UrlSource::Outside,
        ..request(URL)
    };
    let response = FetchClient::new().send(outside).await;
    equal(&response, &Err(HttpClientError::ForbiddenAddress))?;
    equal(&fetch.calls.borrow().len(), &0)
}

pub(crate) async fn adp_7_the_limits_of_the_fetch_client_apply_to_a_trusted_host(
    _: Context,
) -> Check {
    let timers = Timers::new()?;
    let client = FetchClient::new()
        .with_trusted_hosts(["idp.example"])
        .with_timeout(Duration::from_secs(3))
        .with_max_response_size(10);
    let outside = || OutboundRequest {
        url_source: UrlSource::Outside,
        ..request(URL)
    };
    let large = Response::from_bytes(vec![b' '; 11]).map_err(message)?;
    let fetch = FakeFetch::with(large)?;
    let response = client.send(outside()).await;
    equal(&response, &Err(HttpClientError::ResponseTooLarge))?;
    equal(&timers.started(), &vec![3000.0])?;
    let redirect = property(fetch.request()?.inner(), "redirect")?;
    equal(&redirect, &"manual".into())?;
    let other = OutboundRequest {
        url: "https://idp.example.evil.example/".to_owned(),
        ..outside()
    };
    let response = client.send(other).await;
    equal(&response, &Err(HttpClientError::ForbiddenAddress))?;
    equal(&fetch.count(), &1)
}

pub(crate) async fn adp_7_the_fetch_client_refuses_a_url_or_a_header_before_fetch(
    _: Context,
) -> Check {
    let _timers = Timers::new()?;
    let fetch = FakeFetch::with(Response::empty().map_err(message)?)?;
    let length = OutboundRequest {
        headers: vec![("Content-Length".to_owned(), "6".to_owned())],
        ..request(URL)
    };
    for (outbound, expected) in [
        (request("http://idp.example/"), HttpClientError::NotHttps),
        (
            request("https://a@idp.example/"),
            HttpClientError::Transport,
        ),
        (length, HttpClientError::Transport),
    ] {
        equal(&FetchClient::new().send(outbound).await, &Err(expected))?;
    }
    equal(&fetch.calls.borrow().len(), &0)
}
