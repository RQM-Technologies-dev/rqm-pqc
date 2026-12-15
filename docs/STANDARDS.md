# Standards traceability for 0.3.1

Reviewed December 13, 2026. The release uses Go 1.27.5 for TLS and OpenSSL 3.5.10 EVP through cgo for primitive operations. The OpenSSL default provider is used. Neither library configuration nor this product has been established here as a validated cryptographic module.

| Requirement | Implementation | Evidence and limits |
|---|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-512, 768 and 1024. Default 768. | Compare both raw keys, encapsulation ciphertext and shared secret, decapsulation outputs including implicit rejection. Reject wrong-length ciphertext. |
| [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) | TLS handles the protocol and key schedule. The optional low-level adapter requires authenticated public keys and a protocol KDF. | No bespoke encryption format. Clear caller-held shared-secret buffers after use. Equality in the fixture does not authenticate the recipient. |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | Pure ML-DSA-44, 65 and 87. Default 65. | Key generation, deterministic and randomized signing, verification with context. Test altered context, keys, signatures and messages. |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | Pure SLH-DSA with SHA2 and SHAKE, each with 128s, 128f, 192s, 192f, 256s and 256f. Optional default SHA2-128s. | Same external pure signature checks. The primitive fixtures do not replace application credentials. |
| [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024) | Go server and separate OpenSSL client use X25519MLKEM768 in TLS 1.3. | Check fresh group, hostname, temporary public certificate, AEAD data delivery and classical policy. The [application suite](APPLICATIONS.md) additionally verifies authenticated HTTP responses. No P-256 or P-384 hybrid test, session resumption, deployed hop or post-quantum authentication claim. |

## Vector provenance

Use [NIST ACVP sample files at c719d09](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files). The SHA-256 list in scripts/vectors.sha256 covers the 16 prompt and expected-results files. No vector keys are bundled. The acvp build tag isolates generation with supplied entropy. The plugin exposes no deterministic randomness controls.

| Selected sample operation | ML-KEM | ML-DSA | SLH-DSA |
|---|---:|---:|---:|
| Key generation | 75 | 75 | 120 |
| Encapsulation | 75 | — | — |
| Decapsulation | 30 | — | — |
| Pure external signature generation | — | 90 | 168 |
| Pure external signature verification | — | 45 | 168 |

The expected selection is 846 cases. Each run prints group IDs and pass counts. Excluded operations are the separate ML-KEM key-check groups, internal signature interfaces, external mu, prehash modes and alternate -tr1 files. The harness checks the pinned base suites only. It does not test every implementation requirement, timing, fault resistance, entropy certification or key custody. A self-test is separate from [CAVP testing](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) and [CMVP validation](https://csrc.nist.gov/projects/cryptographic-module-validation-program).

## Errata and maintenance

- [FIPS 203 proposed updates](https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx) clarify the Appendix A indexing convention and the variable in Algorithm 15's explanatory comment.
- [FIPS 204 proposed updates](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx) address notation, pseudocode, verification failure behavior, hints, sampling and signing repetition bounds. This integration delegates the internals to EVP and treats non-success as failure. Internal iteration limits have no separate validation here.
- No potential-updates sheet was listed on the FIPS 205 page at review. Recheck all three publication pages, the provider release notes and advisories before updating. Treat proposed corrections as tracking items until formally adopted. Refresh archive hashes from the publishers and rerun the complete suite when a pin changes.
