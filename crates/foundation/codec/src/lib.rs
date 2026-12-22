//! Strict rules for the wire formats of pqauth.
//!
//! This crate parses and encodes these formats:
//!
//! - The `Cookie` header and the `Set-Cookie` header (RFC 6265).
//! - Form bodies (`application/x-www-form-urlencoded`) and percent-decoding.
//! - Origins and redirect targets (API-5).
//! - Base64url without padding, for JOSE (CRY-8).
//! - Standard base64 with padding, for the KMS services (CRY-13).
//! - Email addresses (CRD-1).
//! - A strict subset of CBOR, for WebAuthn (PKY-5).
//!
//! Each parser refuses input that is ambiguous. No parser panics on any input.
//! The established crates `url`, `form_urlencoded`, `percent-encoding` and `base64ct` do the standard formats (DEP-2).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod base64;
pub mod base64url;
pub mod cbor;
pub mod cookie;
pub mod email;
mod error;
pub mod form;
pub mod origin;
pub mod percent;

pub use error::CodecError;
