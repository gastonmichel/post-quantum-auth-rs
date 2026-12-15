//! The future alias, `MaybeSend`, `MaybeSync`, and the `Entropy`, `Clock` and
//! `HttpClient` port traits of pqauth (ARC-3).
//!
//! This crate is the only place that knows about the `Send` split. On native
//! targets, a port future is `Send`. On wasm32, a port future is not `Send`,
//! because a Workers future holds JavaScript values.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use core::future::Future;
use core::pin::Pin;

/// The future that a port method returns. On native targets, it is `Send`.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The future that a port method returns. On wasm32, it is not `Send`.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// A bound that is equal to `Send` on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// A bound that is empty on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// A bound that is equal to `Sync` on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}

/// A bound that is empty on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

/// The port for cryptographic random bytes.
///
/// The system source can fail. Thus `fill` returns a `Result`, and an
/// implementation must not panic (POL-8).
pub trait Entropy: MaybeSend + MaybeSync {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns `EntropyError` if the source cannot supply the bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError>;
}

/// The entropy source cannot supply random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyError;

impl core::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the entropy source cannot supply random bytes")
    }
}

impl std::error::Error for EntropyError {}

/// The port for the current time.
///
/// `SystemTime::now` panics on wasm32. Thus pqauth reads the time only from
/// this port.
pub trait Clock: MaybeSend + MaybeSync {
    /// Returns the current time as the duration since the Unix epoch.
    fn now(&self) -> core::time::Duration;
}

/// The port for outbound HTTPS (ADP-7).
///
/// Each implementation must obey this contract:
///
/// - HTTPS only.
/// - The client does not follow redirects.
/// - A cap on the response size.
/// - A total timeout.
/// - If the URL came from outside the configuration, no requests to private,
///   loopback or link-local addresses. The check applies to the address that
///   the client connects to, after the DNS lookup.
pub trait HttpClient: MaybeSend + MaybeSync {
    /// Sends one request and returns the response.
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>>;
}

/// The method of an outbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundMethod {
    /// The GET method.
    Get,
    /// The POST method.
    Post,
}

/// An outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRequest {
    /// The method.
    pub method: OutboundMethod,
    /// The absolute URL.
    pub url: String,
    /// The header names and values, in sequence.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// The source of the URL. The default is [`UrlSource::Outside`].
    pub url_source: UrlSource,
}

/// The source of the URL of an outbound request (ADP-7).
///
/// The client does the address check for each value other than
/// [`UrlSource::Configuration`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UrlSource {
    /// The URL came from outside the configuration, for example from a client
    /// metadata document. The client refuses an address that is not public.
    #[default]
    Outside,
    /// The URL came from the configuration of the operator, for example a
    /// provider endpoint. The client does not do the address check.
    Configuration,
}

/// The response to an outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundResponse {
    /// The status code.
    pub status: u16,
    /// The header names and values, in sequence.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// The reason why an outbound request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpClientError {
    /// The URL does not use HTTPS.
    NotHttps,
    /// The address is private, loopback or link-local.
    ForbiddenAddress,
    /// The response is larger than the cap.
    ResponseTooLarge,
    /// The request did not complete before the timeout.
    Timeout,
    /// The connection, the TLS handshake or the HTTP exchange failed.
    Transport,
}

impl core::fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotHttps => "the URL does not use HTTPS",
            Self::ForbiddenAddress => "the address is private, loopback or link-local",
            Self::ResponseTooLarge => "the response is larger than the cap",
            Self::Timeout => "the request did not complete before the timeout",
            Self::Transport => "the outbound request failed",
        })
    }
}

impl std::error::Error for HttpClientError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    fn is_send<T: Send + ?Sized>() {}

    #[cfg(not(target_arch = "wasm32"))]
    fn is_sync<T: Sync + ?Sized>() {}

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_a_box_future_is_send_on_native_targets() {
        is_send::<BoxFuture<'static, ()>>();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_maybe_send_and_maybe_sync_mean_send_and_sync_on_native_targets() {
        fn is_send_and_sync<T: MaybeSend + MaybeSync + ?Sized>() {
            is_send::<T>();
            is_sync::<T>();
        }
        is_send_and_sync::<u8>();
    }

    struct FixedEntropy(u8);

    impl Entropy for FixedEntropy {
        fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            dest.fill(self.0);
            Ok(())
        }
    }

    struct FailedEntropy;

    impl Entropy for FailedEntropy {
        fn fill(&self, _dest: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError)
        }
    }

    #[test]
    fn arc_3_entropy_is_an_object_safe_port() {
        let entropy: std::sync::Arc<dyn Entropy> = std::sync::Arc::new(FixedEntropy(9));
        let mut bytes = [0_u8; 4];
        entropy.fill(&mut bytes).unwrap();
        assert_eq!(bytes, [9, 9, 9, 9]);
    }

    #[test]
    fn arc_3_entropy_returns_its_error_and_does_not_panic() {
        let entropy: &dyn Entropy = &FailedEntropy;
        assert_eq!(entropy.fill(&mut [0_u8; 4]), Err(EntropyError));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_an_entropy_port_is_send_and_sync_on_native_targets() {
        is_send::<dyn Entropy>();
        is_sync::<dyn Entropy>();
    }

    struct FixedClock(core::time::Duration);

    impl Clock for FixedClock {
        fn now(&self) -> core::time::Duration {
            self.0
        }
    }

    #[test]
    fn arc_3_clock_is_an_object_safe_port() {
        let since_epoch = core::time::Duration::from_micros(1_796_479_391_123_456);
        let clock: std::sync::Arc<dyn Clock> = std::sync::Arc::new(FixedClock(since_epoch));
        assert_eq!(clock.now(), since_epoch);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_a_clock_port_is_send_and_sync_on_native_targets() {
        is_send::<dyn Clock>();
        is_sync::<dyn Clock>();
    }

    fn ready<T>(mut future: BoxFuture<'_, T>) -> T {
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match future.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(value) => value,
            core::task::Poll::Pending => panic!("the future of the fake port is not ready"),
        }
    }

    struct RecordedHttpClient;

    impl HttpClient for RecordedHttpClient {
        fn send(
            &self,
            req: OutboundRequest,
        ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
            Box::pin(async move {
                if !req.url.starts_with("https://") {
                    return Err(HttpClientError::NotHttps);
                }
                Ok(OutboundResponse {
                    status: 200,
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body: req.body,
                })
            })
        }
    }

    fn token_request(url: &str) -> OutboundRequest {
        OutboundRequest {
            method: OutboundMethod::Post,
            url: url.to_owned(),
            headers: Vec::new(),
            body: b"grant_type=authorization_code".to_vec(),
            url_source: UrlSource::default(),
        }
    }

    #[test]
    fn adp_7_http_client_is_an_object_safe_port() {
        let client: std::sync::Arc<dyn HttpClient> = std::sync::Arc::new(RecordedHttpClient);
        let response = ready(client.send(token_request("https://idp.example/token"))).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"grant_type=authorization_code");
    }

    #[test]
    fn adp_7_http_client_returns_an_error_value_for_a_url_that_is_not_https() {
        let client: &dyn HttpClient = &RecordedHttpClient;
        let result = ready(client.send(token_request("http://idp.example/token")));
        assert_eq!(result, Err(HttpClientError::NotHttps));
    }

    #[test]
    fn adp_7_a_request_that_sets_no_source_gets_the_source_from_outside() {
        let request = OutboundRequest {
            url_source: UrlSource::default(),
            ..token_request("https://idp.example/token")
        };
        assert_eq!(request.url_source, UrlSource::Outside);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn adp_7_an_http_client_port_is_send_and_sync_on_native_targets() {
        is_send::<dyn HttpClient>();
        is_sync::<dyn HttpClient>();
    }

    #[cfg(target_arch = "wasm32")]
    struct WorkersHttpClient(std::rc::Rc<u16>);

    #[cfg(target_arch = "wasm32")]
    impl HttpClient for WorkersHttpClient {
        fn send(
            &self,
            req: OutboundRequest,
        ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
            let status = std::rc::Rc::clone(&self.0);
            Box::pin(async move {
                Ok(OutboundResponse {
                    status: *status,
                    headers: Vec::new(),
                    body: req.body,
                })
            })
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn adp_7_an_http_client_with_a_value_that_is_not_send_is_a_port_on_wasm32() {
        let client: std::rc::Rc<dyn HttpClient> =
            std::rc::Rc::new(WorkersHttpClient(std::rc::Rc::new(204)));
        let response = ready(client.send(token_request("https://idp.example/token"))).unwrap();
        assert_eq!(response.status, 204);
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn arc_3_maybe_send_and_maybe_sync_are_empty_on_wasm32() {
        fn is_maybe_send_and_maybe_sync<T: MaybeSend + MaybeSync + ?Sized>() {}
        is_maybe_send_and_maybe_sync::<std::rc::Rc<u8>>();
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn arc_3_a_box_future_can_hold_a_value_that_is_not_send_on_wasm32() {
        let shared = std::rc::Rc::new(7_u8);
        let future: BoxFuture<'static, u8> = Box::pin(async move { *shared });
        drop(future);
    }
}
