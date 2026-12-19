//! The Durable Object of the counters (STO-8).

// The macro `durable_object` uses the name `wasm_bindgen`.
use worker::wasm_bindgen;
use worker::{DurableObject, Env, Request, Response, Result, State, durable_object};

/// The Durable Object that holds the counters and the locks (STO-8).
#[durable_object(fetch)]
#[derive(Debug)]
pub struct CounterObject {}

impl DurableObject for CounterObject {
    fn new(_state: State, _env: Env) -> Self {
        Self {}
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait has an async function"
    )]
    async fn fetch(&self, _request: Request) -> Result<Response> {
        Response::error("no command", 500)
    }
}
