# Test vectors

`webauthn3_section16.json` contains the ES256 and Ed25519 assertions of [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), section 16. The values come from `crates/features/passkeys/tests/vectors/webauthn3_section16.json`. A small script made this file on 2026-12-24 with these steps for each vector:

1. Find the COSE key in the attestation object. An ES256 key gives `x` and `y`. An Ed25519 key gives `key`.
2. Make the signed message: the authenticator data of the assertion and the SHA-256 digest of its `clientDataJSON` (WebAuthn, section 7.2, step 20).
3. Copy the signature without change.

Section 16 has no other ES256 or Ed25519 credential. The tests in `verification.rs` also use the vectors of RFC 8032 (section 7.1) and of RFC 6979 (appendix A.2.5). They also use case 2 of [ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck), file `cases.json`, commit `65519336fda78a3d016e947df6d82848aca0c9da`, with no change. Its license is Apache-2.0, in the file `LICENSE-ed25519-speccheck`. pqauth never signs with a classical algorithm (POL-5). Thus each correct signature comes from a published source.
