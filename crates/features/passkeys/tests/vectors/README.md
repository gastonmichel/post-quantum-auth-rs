# Test vectors

`webauthn3_section16.json` contains the test vectors of [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), section 16. We copied the values on 2026-12-22 without change. We kept only the values that a relying party reads.

All vectors of section 16 use the relying-party id `example.org` and the origin `https://example.org`. No vector of section 16 uses ML-DSA. Thus the tests expect the error for an unknown algorithm when they parse the COSE key.

`ml_dsa_44_87_assertions.json` contains one assertion of an ML-DSA-44 passkey and one assertion of an ML-DSA-87 passkey. pqauth never signs with these two sets (CRY-2). Thus we made the assertions on 2026-12-22 with a small program outside the repository. The program used `ml-dsa` 0.1.2, the version that `pqauth-crypto` used on that date (CRY-1), and did these steps for each set:

1. Make the key from the seed of the vector (32 bytes of `0x44` or of `0x87`).
2. Make the authenticator data: the SHA-256 digest of `example.org`, the flags `0x1d` and the signature counter 2.
3. Sign the authenticator data and the SHA-256 digest of `clientDataJSON` with the deterministic variant of pure ML-DSA and the empty context string (RFC 9964).

The challenge is 32 bytes of `0x02`. `pqauth-crypto` verifies ML-DSA-44 and ML-DSA-87 with the Wycheproof and NIST ACVP vectors (QA-1). Thus an incorrect assertion in this file makes the test fail.
