# Test vectors of pqauth-crypto

The tests of `pqauth-crypto` read these files (QA-1). Each test embeds its file with `include_str!`. Thus the tests read no file at run time, and they can also run on wasm32.

These files are data. Do not change a file by hand. To get a new version, download the file from its source again, and apply the same filter.

## Sources

| Folder | Source | Commit | License |
|---|---|---|---|
| `acvp/` | <https://github.com/usnistgov/ACVP-Server>, folder `gen-val/json-files` | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) | NIST software notice, in the README of the source repository. The National Institute of Standards and Technology is the source of these files. |
| `wycheproof/` | <https://github.com/C2SP/wycheproof>, folder `testvectors_v1` | `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29) | Apache-2.0 |
| `rfc/` | RFC 4231, RFC 5869 and draft-irtf-cfrg-xchacha-03, from <https://www.rfc-editor.org> and <https://www.ietf.org/archive/id/> | Not applicable | IETF Trust Legal Provisions. The files contain only the test vectors of the documents. |

We downloaded all files on 2026-12-09. We downloaded the files of ML-DSA-44 and ML-DSA-87 on 2026-12-22, from the same commits. pqauth uses these two sets only to verify a passkey (PKY-2).

We wrote each JSON file again with an indent of one space. The data did not change.

The file `wycheproof/LICENSE-wycheproof` is the license file of Wycheproof at the commit in the table, with no change. Wycheproof has no NOTICE file at that commit.

## Files and filters

| File | Source file | What we kept |
|---|---|---|
| `acvp/ML-DSA-keyGen-FIPS204.json` | `ML-DSA-keyGen-FIPS204/internalProjection.json` | Only the group of ML-DSA-65 |
| `acvp/ML-DSA-sigGen-FIPS204.json` | `ML-DSA-sigGen-FIPS204/internalProjection.json` | Only the groups of ML-DSA-65 with `signatureInterface` `external`, `preHash` `pure` and `externalMu` false. One group is deterministic, and one group is hedged. |
| `acvp/ML-DSA-sigVer-FIPS204.json` | `ML-DSA-sigVer-FIPS204/internalProjection.json` | Only the group of ML-DSA-65 with `signatureInterface` `external`, `preHash` `pure` and `externalMu` false |
| `acvp/ML-DSA-44-sigVer-FIPS204.json` | `ML-DSA-sigVer-FIPS204/internalProjection.json` | Only the group of ML-DSA-44 with `signatureInterface` `external`, `preHash` `pure` and `externalMu` false |
| `acvp/ML-DSA-87-sigVer-FIPS204.json` | `ML-DSA-sigVer-FIPS204/internalProjection.json` | Only the group of ML-DSA-87 with `signatureInterface` `external`, `preHash` `pure` and `externalMu` false |
| `acvp/SHA2-256-1.0.json` | `SHA2-256-1.0/internalProjection.json` | Only the AFT group. We removed the MCT group and the LDT group. |
| `wycheproof/mldsa_65_sign_seed_test.json` | Same name | The full file |
| `wycheproof/mldsa_65_verify_test.json` | Same name | The full file |
| `wycheproof/mldsa_44_verify_test.json` | Same name | The full file |
| `wycheproof/mldsa_87_verify_test.json` | Same name | The full file |
| `wycheproof/hmac_sha256_test.json` | Same name | The full file |
| `wycheproof/hkdf_sha256_test.json` | Same name | The full file |
| `wycheproof/xchacha20_poly1305_test.json` | Same name | The full file |
| `rfc/rfc4231_hmac_sha256.json` | RFC 4231, section 4 | The key, the data and the HMAC-SHA-256 result of test cases 1 to 7. Test case 5 gives a tag of 128 bits. |
| `rfc/rfc5869_hkdf_sha256.json` | RFC 5869, appendix A | Test cases 1 to 3, the SHA-256 test cases |
| `rfc/draft_irtf_cfrg_xchacha_03_aead.json` | draft-irtf-cfrg-xchacha-03, appendix A.3.1 | The AEAD test vector |

The NIST notice tells you to record changes. We changed the ACVP files on 2026-12-09 and on 2026-12-22: we removed the test groups that the table above does not name. We did not change a test case.

pqauth does not use HashML-DSA, the internal interface of ML-DSA, or external mu (CRY-8). Thus we did not keep these groups.
