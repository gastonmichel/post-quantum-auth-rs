# Test vectors of pqauth-jose

The tests of `pqauth-jose` read these files (QA-1). Each test embeds its file with `include_str!`. Thus the tests read no file at run time, and they can also run on wasm32.

These files are data. Do not change a file by hand. To get a new version, download the source again, and apply the same filter.

## Sources

| File | Source | License |
|---|---|---|
| `rfc9964_appendix_a1.json` | RFC 9964, Appendix A.1 "JOSE", from <https://www.rfc-editor.org/rfc/rfc9964.txt> (SHA-256 of the text file: `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`) | IETF Trust Legal Provisions. The file contains only the examples of the document. |

We downloaded the source on 2026-12-09.

## Filter

Appendix A.1 has three JSON examples: Figure 3 (ML-DSA-44), Figure 4 (ML-DSA-65) and Figure 5 (ML-DSA-87). We removed the page headers and the page footers, and we joined the lines of each example. The file is one JSON object. Its members are the names of the algorithms, and each value is one example, with no other change.

We examined the file with a second program before we added it. For each example, the base64url parts of `jws` agree with `raw_to_be_signed` and `raw_signature`, `pub` agrees with `raw_public_key`, and the SHA-256 digest of the thumbprint input (RFC 7638) is the `kid`.
