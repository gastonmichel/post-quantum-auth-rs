//! A provider for the tests: an HTTP client that gives the answers of the test, keeps each
//! request and never uses the network.

use core::future::poll_fn;
use core::task::Poll;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, OutboundRequest, OutboundResponse,
};
use serde_json::Value;

type Answer = Result<OutboundResponse, HttpClientError>;

/// A step of the test that runs one time, when the server sends a request to a URL.
type Step = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct State {
    queued: BTreeMap<String, VecDeque<Answer>>,
    fixed: BTreeMap<String, Answer>,
    steps: BTreeMap<String, Step>,
    requests: Vec<OutboundRequest>,
}

#[derive(Clone, Default)]
pub struct Idp(Arc<Mutex<State>>);

/// Makes an answer with the status `status` and a JSON body.
pub fn answer(status: u16, body: &Value) -> OutboundResponse {
    OutboundResponse {
        status,
        headers: vec![(
            String::from("content-type"),
            String::from("application/json"),
        )],
        body: body.to_string().into_bytes(),
    }
}

impl Idp {
    /// Gives `body` with the status 200 for each request to `url`.
    pub fn always(&self, url: &str, body: &Value) {
        self.always_raw(url, Ok(answer(200, body)));
    }

    pub fn always_raw(&self, url: &str, answer: Answer) {
        self.0.lock().unwrap().fixed.insert(url.to_owned(), answer);
    }

    /// Gives `answer` for the next request to `url`, before the fixed answer.
    pub fn next(&self, url: &str, answer: Answer) {
        let mut state = self.0.lock().unwrap();
        state
            .queued
            .entry(url.to_owned())
            .or_default()
            .push_back(answer);
    }

    /// Runs `step` when the server sends the next request to `url`.
    pub fn during(&self, url: &str, step: impl FnOnce() + Send + 'static) {
        let mut state = self.0.lock().unwrap();
        state.steps.insert(url.to_owned(), Box::new(step));
    }

    /// Gives the requests, and removes them from the list.
    pub fn take_requests(&self) -> Vec<OutboundRequest> {
        std::mem::take(&mut self.0.lock().unwrap().requests)
    }
}

impl HttpClient for Idp {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        assert!(req.url.starts_with("https://"), "{req:?}");
        let (answer, step) = {
            let mut state = self.0.lock().unwrap();
            let queued = state.queued.get_mut(&req.url).and_then(VecDeque::pop_front);
            let answer = queued
                .or_else(|| state.fixed.get(&req.url).cloned())
                .unwrap_or(Err(HttpClientError::Transport));
            let step = state.steps.remove(&req.url);
            state.requests.push(req);
            (answer, step)
        };
        if let Some(step) = step {
            step();
        }
        // The answer comes at the second poll. Thus a second operation can run first.
        let mut polled = false;
        Box::pin(async move {
            poll_fn(|cx| {
                if polled {
                    return Poll::Ready(());
                }
                polled = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
            answer
        })
    }
}
