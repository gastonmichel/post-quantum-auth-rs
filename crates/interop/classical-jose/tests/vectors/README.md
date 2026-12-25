# Test vectors

The three JSON files contain cases of [Project Wycheproof](https://github.com/C2SP/wycheproof), folder `testvectors_v1`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`. The license of Wycheproof is Apache-2.0. The file `LICENSE-wycheproof` is the license file of Wycheproof at that commit, with no change. Wycheproof has no NOTICE file at that commit.

**We changed these files.** They are not the files of Wycheproof (Apache-2.0, section 4(b)). We removed groups, cases and fields, and we wrote the keys in a different form. A small script made the files on 2026-12-25 with these steps:

1. Read these source files:
   - `wycheproof_rs256.json`: `rsa_signature_2048_sha256_test.json`, `rsa_signature_4096_sha256_test.json`, `rsa_signature_8192_sha256_test.json` and `rsa_pkcs1_1024_sig_gen_test.json` (only the group with SHA-256 and the exponent 65537).
   - `wycheproof_ps256.json`: `rsa_pss_2048_sha256_mgf1_32_test.json`, `rsa_pss_4096_sha256_mgf1_32_test.json` and `rsa_pss_2048_sha256_mgf1_0_test.json`.
   - `wycheproof_es256.json`: `ecdsa_secp256r1_sha256_p1363_test.json` (the form r || s of JOSE), and the first group of `ecdsa_secp256r1_sha256_test.json` (the DER form).
2. In each source file, keep the first cases of each pair of result and flags: two cases in `rsa_signature_2048_sha256_test.json`, `rsa_pss_2048_sha256_mgf1_32_test.json` and the ECDSA file of JOSE, one case in the other files. Also keep the cases with these comments: "appending garbage to digest", "prepending garbage to digest", "appending garbage to digestInfo", "prepending garbage to digestInfo", "wrong oid" and "Missing NULL in the ASN encoding".
3. In the files of 4,096 and 8,192 bits, of 1,024 bits and of PSS with no salt, keep only the first two cases that are `valid` or `acceptable`, or that have the flag `InvalidSignature`. In the DER file, keep only the first `valid` case.
4. For each RSA group, write the modulus and the exponent without the leading zero byte. The JWK of the group, where it has one, gives the same bytes. For each ECDSA group, write x and y of the uncompressed point.
5. Copy `tcId`, `comment`, `flags`, `msg`, `sig` and `result` of each case without change. Do not copy the private key of a group.

The tests in `verification.rs` use these sources:

- RFC 7515, appendix A.2 (RS256) and appendix A.3 (ES256).
- RFC 7520, section 6 (PS256).
- RFC 8037, appendix A.4 (Ed25519).
- RFC 6979, appendix A.2.5 (ES256 with a high s).
- ed25519-speccheck, file `cases.json`, case 2, commit `65519336fda78a3d016e947df6d82848aca0c9da` (Ed25519 with an R of small order). We copied the values with no change. The license is Apache-2.0, in the file `LICENSE-ed25519-speccheck`. That project has no NOTICE file at that commit.

pqauth never signs with a classical algorithm (POL-5). Thus each correct signature comes from a published source. A refused case changes a correct vector in one place, or uses a key that no signature needs.
