//! The future alias, `MaybeSend`, `MaybeSync`, and the `Entropy`, `Clock` and
//! `HttpClient` port traits of pqauth (ARC-3).
//!
//! This crate is the only place that knows about the `Send` split. On native
//! targets, a port future is `Send`. On wasm32, a port future is not `Send`,
//! because a Workers future holds JavaScript values.
