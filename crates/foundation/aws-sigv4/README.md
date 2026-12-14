# pqauth-aws-sigv4

This crate signs an HTTP request for AWS with Signature Version 4 (SigV4). It uses the header form, which the SES API v2 and KMS use (ADP-18, CRY-13).

The KMS signer and the SES connector use this crate.

## What the crate does

The caller gives these values:

- The method, the path and the query of the request, as they go on the wire.
- The headers to sign. Include exactly one `host` header.
- The body, or the SHA-256 digest of the body.
- The region and the signing name of the service.
- The access key identifier, the secret access key, and an optional session token.
- The time of the signature. The caller reads it from the `Clock` port.

The crate gives the headers to add to the request:

- `authorization`
- `x-amz-date`
- `x-amz-content-sha256`, if the caller sets `content_sha256_header`
- `x-amz-security-token`, if the credentials have a session token

## What the crate does not do

- It does not send the request. It has no HTTP client.
- It does not read the clock or find credentials.
- It does not normalize the path. Give a normalized path.
- It does not select the signing name of a service. The signing name of SES is not confirmed (ADP-18). Thus the caller gives it.

## Requests that the crate refuses

The function `sign` refuses these requests with a `SigningError`:

- `HostHeader`: the request does not have exactly one `host` header with a value that is not empty. The name of the header can have any case.
- `InvalidHeader`: a header name is not an HTTP field name (a token of RFC 9110), or a header value has a control character. The horizontal tab is permitted. A UTF-8 byte is permitted.
- `ReservedHeader`: the caller gives a header that the signer adds: `authorization`, `x-amz-date`, `x-amz-content-sha256` or `x-amz-security-token`.
- `InvalidPath`: the path is not empty and does not start with `/`, or the path has a segment `.`, a segment `..` or an empty segment (`//`). An empty path becomes `/`. A trailing `/` is permitted.
- `MalformedQuery`: the query has a `%` that two hexadecimal digits do not follow.

The crate does these checks before it signs. Thus the server and the signature see the same headers and the same path.

## Secrets

The secret access key and the session token are in `Secret` values (POL-8). The `Debug` form of `Credentials` and of `SignedHeaders` shows no secret. The derived keys are zeroized on drop.

The canonical headers and the canonical request can contain the session token. The crate calculates the size of each of these buffers first and allocates it one time. Thus no copy of the token stays in memory that was freed. The crate zeroizes each buffer that contains the token.

## Cryptography

The crate uses SHA-256 and HMAC-SHA-256 from `pqauth-crypto`. It names no algorithm crate (CRY-1). It compiles for `wasm32-unknown-unknown`.

## Tests

The tests use cases of the published SigV4 test suite of AWS. The source is the folder `tests/aws-signing-test-suite/v4` of `awslabs/aws-c-auth`, commit `cfde41cf579fda82a1c51df70650902b56bfc999`.

The tests use 37 of the 38 cases. 13 cases are tests of a refusal, because their header value or path is not valid for this crate. The file `tests/aws_suite.rs` gives the list of the cases, and the reason for the case that the tests do not use.
