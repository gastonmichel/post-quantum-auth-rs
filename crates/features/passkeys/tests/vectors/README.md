# Test vectors

`webauthn3_section16.json` contains the test vectors of [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), section 16. We copied the values on 2026-12-22 without change. We kept only the values that a relying party reads.

All vectors use the relying-party id `example.org` and the origin `https://example.org`. No vector uses ML-DSA. Thus the tests expect the error for an unknown algorithm when they parse the COSE key.
