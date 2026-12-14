# pqauth-aws-sigv4

This crate signs an HTTP request for AWS with Signature Version 4 (SigV4). It uses the header form, which the SES API v2 and KMS use (ADP-18, CRY-13).

The KMS signer and the SES connector use this crate.

## What the crate does

The caller gives these values:

- The method, the path and the query of the request, as they go on the wire.
- The headers to sign. Include `host`.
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
- It does not remove dot segments or double slashes from the path. Give a normalized path.
- It does not select the signing name of a service. The signing name of SES is not confirmed (ADP-18). Thus the caller gives it.

## Secrets

The secret access key and the session token are in `Secret` values (POL-8). The `Debug` form of `Credentials` and of `SignedHeaders` shows no secret. The derived keys are zeroized on drop.

## Cryptography

The crate uses SHA-256 and HMAC-SHA-256 from `pqauth-crypto`. It names no algorithm crate (CRY-1). It compiles for `wasm32-unknown-unknown`.

## Tests

The tests use cases of the published SigV4 test suite of AWS. The source is the folder `tests/aws-signing-test-suite/v4` of `awslabs/aws-c-auth`, commit `cfde41cf579fda82a1c51df70650902b56bfc999`.
