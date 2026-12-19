# pqauth-tokens

This crate makes ML-DSA tokens that a service verifies offline. It also gives the public key set at `GET /v1/jwks` (TOK-1, TOK-2).

The documentation of the crate gives the claims, the assurance and the size of a token.

## The software that can verify the tokens

A service must have a library that verifies ML-DSA JWTs. This table comes from our research on 2026-12-05 (TOK-4). Examine the support again before you select a library.

| Verifier | Support for ML-DSA JWTs |
|---|---|
| `jose` (npm) | Yes, from version 6.1.0. |
| Node.js WebCrypto | Yes, from version 24.7. Node.js labels this support "under active development". |
| Go | The standard library has ML-DSA in 1.27. We did not confirm support in the common JWT libraries. |
| Rust | `pqauth-jose`. Also, `jwt-simple` 0.13 lists ML-DSA. |
| Java (Nimbus) | On the roadmap, no release. |
| Python (PyJWT, Authlib) | We did not find support. |
| Browsers | Chrome has experimental support. This support is not generally available. |

The key set contains only ML-DSA keys. Thus a library without support stops clearly with the error "no usable key".

## If a service cannot verify ML-DSA

We support two alternatives:

- The service uses an opaque token and checks it with introspection. The OAuth provider (`pqauth-oauth-provider`) gives this token and the introspection endpoint.
- The service calls `GET /v1/session`.

pqauth does not give a classical signing algorithm as a fallback.
