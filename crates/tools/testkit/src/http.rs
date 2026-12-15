//! The fake HTTP client with recorded answers.

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse,
    UrlSource,
};

/// An HTTP client that gives recorded answers and never uses the network.
///
/// It keeps each request. Like a real client, it refuses a URL that is not
/// HTTPS (ADP-7). A request with no recorded answer fails with
/// [`HttpClientError::Transport`].
#[derive(Debug, Clone, Default)]
pub struct FakeHttpClient {
    answers: Vec<(OutboundMethod, String, OutboundResponse)>,
    requests: Arc<Mutex<Vec<OutboundRequest>>>,
}

impl FakeHttpClient {
    /// Makes a client with no recorded answer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `response` as the answer to `method` on `url`.
    #[must_use]
    pub fn answer(
        mut self,
        method: OutboundMethod,
        url: impl Into<String>,
        response: OutboundResponse,
    ) -> Self {
        self.answers.push((method, url.into(), response));
        self
    }

    /// Gives a copy of each request, in the sequence of sending.
    #[must_use]
    pub fn requests(&self) -> Vec<OutboundRequest> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl HttpClient for FakeHttpClient {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        let result = if req.url.starts_with("https://") {
            self.answers
                .iter()
                .find(|(method, url, _)| *method == req.method && *url == req.url)
                .map(|(_, _, response)| response.clone())
                .ok_or(HttpClientError::Transport)
        } else {
            Err(HttpClientError::NotHttps)
        };
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(req);
        Box::pin(async move { result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use pqauth_core::ports::HttpClient;

    fn request(url: &str) -> OutboundRequest {
        OutboundRequest {
            method: OutboundMethod::Get,
            url: url.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            url_source: UrlSource::default(),
        }
    }

    fn ok(body: &[u8]) -> OutboundResponse {
        OutboundResponse {
            status: 200,
            headers: Vec::new(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn qa_11_the_fake_http_client_gives_the_recorded_answer() {
        let client = FakeHttpClient::new().answer(
            OutboundMethod::Get,
            "https://idp.example/jwks",
            ok(b"{}"),
        );
        let response = now_or_never(client.send(request("https://idp.example/jwks")))
            .unwrap()
            .unwrap();
        assert_eq!(response, ok(b"{}"));
        assert_eq!(client.requests(), [request("https://idp.example/jwks")]);
    }

    #[test]
    fn qa_11_the_fake_http_client_fails_for_a_request_with_no_recorded_answer() {
        let client = FakeHttpClient::new();
        let result = now_or_never(client.send(request("https://idp.example/other"))).unwrap();
        assert_eq!(result, Err(HttpClientError::Transport));
    }

    #[test]
    fn qa_11_the_fake_http_client_refuses_a_url_that_is_not_https() {
        let client =
            FakeHttpClient::new().answer(OutboundMethod::Get, "http://idp.example/jwks", ok(b""));
        let result = now_or_never(client.send(request("http://idp.example/jwks"))).unwrap();
        assert_eq!(result, Err(HttpClientError::NotHttps));
    }
}
