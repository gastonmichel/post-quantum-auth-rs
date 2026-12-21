//! The outbound HTTPS client over `fetch` (ADP-5, ADP-7).

use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use http::header::HOST;
use http_body::Body as _;
use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse,
};
use worker::js_sys::Uint8Array;
use worker::{
    AbortController, AbortSignal, Body, Fetch, Headers, HttpResponse, Method, Request, RequestInit,
    RequestRedirect,
};

use crate::outbound::check;
use crate::runtime::delay;

/// The default total timeout of one request.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// The default cap on the size of the response body: 1 MiB.
const DEFAULT_MAX_RESPONSE_SIZE: usize = 1024 * 1024;

/// The outbound HTTPS client over the function `fetch` of the runtime (ADP-7).
///
/// The client obeys the contract of the port:
///
/// - HTTPS only.
/// - The client does not follow redirects. A `3xx` response comes back as it is.
/// - A cap on the response size. The default is 1 MiB. The runtime decompresses a body, and the
///   cap applies to the decompressed bytes.
/// - A total timeout over the request and the body. The default is 10 seconds.
/// - No requests to a URL from outside the configuration
///   ([`UrlSource::Outside`](pqauth_core::ports::UrlSource::Outside), the default). `fetch` does
///   not give the address of the host. Thus the client cannot examine it, and it refuses the
///   request with [`HttpClientError::ForbiddenAddress`]. The only exception is a host that the
///   application gives to [`with_trusted_hosts`](Self::with_trusted_hosts).
///
/// The client refuses the same headers as the native client: `Content-Length`,
/// `Transfer-Encoding`, and a `Host` header that is not equal to the authority of the URL.
#[derive(Debug, Clone)]
pub struct FetchClient {
    timeout: Duration,
    max_response_size: usize,
    trusted_hosts: Vec<String>,
}

impl FetchClient {
    /// Makes a client with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
            trusted_hosts: Vec::new(),
        }
    }

    /// Sets the total timeout of one request.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the cap on the size of the response body, in bytes.
    #[must_use]
    pub fn with_max_response_size(mut self, bytes: usize) -> Self {
        self.max_response_size = bytes;
        self
    }

    /// Sets the hosts that the client trusts (ADP-7). The default list is empty.
    ///
    /// The client sends a request to a URL from outside the configuration only if the host of the
    /// URL is exactly one of `hosts`. Give each full host name, for example `api.resend.com`, with
    /// no scheme, port or path. The case of the letters has no effect. The list has no wildcards:
    /// a subdomain is a different host. An IP address in the list has no effect. The other rules
    /// of the client also apply to a trusted host.
    ///
    /// Give only the host of a provider that you trust. The client cannot find if the name points
    /// to an internal address.
    ///
    /// We recommend a separate client for each email connector. The client of the `Auth` value then
    /// keeps its empty list, and it refuses each URL of a client metadata document.
    ///
    /// ```text
    /// let http = FetchClient::new().with_trusted_hosts(["api.resend.com"]);
    /// let transport = ResendTransport::new(Arc::new(http), api_key, sender)?;
    /// ```
    #[must_use]
    pub fn with_trusted_hosts<H: Into<String>>(
        mut self,
        hosts: impl IntoIterator<Item = H>,
    ) -> Self {
        self.trusted_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }
}

impl Default for FetchClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient for FetchClient {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        Box::pin(async move {
            check(&req, &self.trusted_hosts)?;
            let mut operation = Operation(Some(AbortController::default()));
            let signal = operation.0.as_ref().map(AbortController::signal);
            let signal = signal.ok_or(HttpClientError::Transport)?;
            let exchange = exchange(&req, &signal, self.max_response_size);
            let response = limited(exchange, self.timeout).await?;
            operation.0 = None;
            Ok(response)
        })
    }
}

/// A `fetch` in operation. The drop stops it, because `fetch` continues when Rust drops its
/// future. A complete operation has no controller.
struct Operation(Option<AbortController>);

impl Drop for Operation {
    fn drop(&mut self) {
        if let Some(controller) = self.0.take() {
            controller.abort();
        }
    }
}

/// Runs `work` for a maximum of `timeout`.
pub(crate) async fn limited<T>(
    work: impl Future<Output = Result<T, HttpClientError>>,
    timeout: Duration,
) -> Result<T, HttpClientError> {
    let mut work = pin!(work);
    let mut end = pin!(delay(timeout));
    poll_fn(|cx| {
        if let Poll::Ready(result) = work.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        end.as_mut()
            .poll(cx)
            .map(|()| Err(HttpClientError::Timeout))
    })
    .await
}

/// Sends the request, and reads the response.
async fn exchange(
    req: &OutboundRequest,
    signal: &AbortSignal,
    cap: usize,
) -> Result<OutboundResponse, HttpClientError> {
    let request = request(req)?;
    let response = Fetch::Request(request).send_with_signal(signal).await;
    let response = response.and_then(HttpResponse::try_from);
    let (parts, body) = response
        .map_err(|_| HttpClientError::Transport)?
        .into_parts();
    let headers = parts.headers.iter().map(|(name, value)| {
        let value = String::from_utf8_lossy(value.as_bytes());
        (name.as_str().to_owned(), value.into_owned())
    });
    Ok(OutboundResponse {
        status: parts.status.as_u16(),
        headers: headers.collect(),
        body: read(body, cap).await?,
    })
}

/// Makes the request of the runtime. The runtime makes the `Host` header from the URL.
fn request(req: &OutboundRequest) -> Result<Request, HttpClientError> {
    let method = match req.method {
        OutboundMethod::Get => Method::Get,
        OutboundMethod::Post => Method::Post,
        _ => return Err(HttpClientError::Transport),
    };
    let headers = Headers::new();
    for (name, value) in &req.headers {
        if !name.eq_ignore_ascii_case(HOST.as_str()) {
            headers
                .append(name, value)
                .map_err(|_| HttpClientError::Transport)?;
        }
    }
    let body = (!req.body.is_empty()).then(|| Uint8Array::from(req.body.as_slice()).into());
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(body);
    Request::new_with_init(&req.url, &init).map_err(|_| HttpClientError::Transport)
}

/// Reads all of `body`, and stops when it is larger than `cap` bytes.
async fn read(body: Body, cap: usize) -> Result<Vec<u8>, HttpClientError> {
    let mut body = pin!(body);
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
        let frame = frame.map_err(|_| HttpClientError::Transport)?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        if chunk.len() > cap.saturating_sub(bytes.len()) {
            return Err(HttpClientError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
