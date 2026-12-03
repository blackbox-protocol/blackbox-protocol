This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# NIST SP 800-131A — Capability mapping

## Disclaimer

This document is a capability-to-control mapping only. It is not:

- a certification claim
- a compliance guarantee
- legal advice
- an endorsement claim
- a conformity assessment
- an implementation claim beyond what the source tree in this repository demonstrates

It does not replace framework-specific assessment, certification, legal review, or implementation validation. It does not assert NIST compliance, FIPS validation, NIST certification, NIST approval, or NIST endorsement of blackbox.

NIST SP 800-131A Revision 3 exists only as an Initial Public Draft and is not treated as final guidance in this mapping.

## Pinned source

- Official name: NIST SP 800-131A Rev. 2 — Transitioning the Use of Cryptographic Algorithms and Key Lengths
- Publisher: NIST / CSRC
- Version / revision / date: Revision 2; Final; March 2019; final date 03/21/2019
- Reviewed date: 2026-06-08
- Official URL: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
- Source status: final; Rev. 3 is an Initial Public Draft only

## Capability-to-control mapping

The themes below are paraphrased high-level topics covered by the pinned source. Each row records a public blackbox capability that supports inspection or review of the corresponding theme. None of these rows asserts conformance to the pinned source.

| Source theme | blackbox capability mapping | Boundary / limitation |
|---|---|---|
| Cryptographic algorithm identification | Every signed receipt carries an explicit algorithm label in its COSE_Sign1 or COSE_Sign protected-headers map. The wire-format specification at `SCHEMA.cddl` records the COSE algorithm label as the integer 1 in the protected headers, carrying the EdDSA value -8, the ES256 value -7 or the ESP256 value -9 per the COSE algorithm registry. | Identifies the algorithm explicitly; does not assert that the algorithm is NIST-approved. |
| Signature algorithm choice | The Ed25519 signing path per RFC 8032 is exercised by RFC 8032 test vectors and by a pinned Wycheproof Ed25519 corpus inside the evidence harness (in the wider codebase; not distributed in v1.0). The optional ECDSA P-256 with SHA-256 path (ES256 and ESP256, RFC 9053) is exercised by a pinned Wycheproof P-256 corpus in the same harness (not distributed in v1.0). | Algorithm choice is documented and tested; no FIPS validation claim. |
| Hash algorithm choice | The SHA-256 hashing path is exercised by FIPS 180-4 SHA-256 test vectors inside the evidence harness (in the wider codebase; not distributed in v1.0). The `receiptContentHash` and `receiptEnvelopeHash` helpers expose hash usage at module boundaries. | Hash function is documented and tested; no FIPS validation claim. |
| Algorithm-transition reviewability | The COSE algorithm label, the issuer key identifier, the key version, and the trust-anchor bundle version all travel in protected headers on every receipt. A reviewer can inventory algorithm and key-version usage from receipts alone. | Inventory aid for transition review; not a transition assessment. |
| Reviewable cryptographic evidence | The evidence harness (in the wider codebase; not distributed in v1.0) reproduces 24,000 randomized property evaluations, 20,000 parser-fuzz cases, 31 RFC and FIPS test vectors, 150 Wycheproof cases, 50 differential reference cases, and 1,000 roundtrip checks directly from source. | Reproducible from source; not a NIST-conducted evaluation. |

## Known limitations

- The pinned source covers algorithm transitions across multiple cryptographic primitives, including DSA, RSA, elliptic-curve digital signatures, key derivation, MAC, key agreement, and key wrapping. blackbox implements only Ed25519 and ECDSA P-256 (ES256, ESP256) signing, SHA-256 hashing, and deterministic CBOR serialization inside COSE_Sign1 and COSE_Sign envelopes. The P-256 verifier is plain BigInt arithmetic over public data and makes no constant-time claim; P-256 signing is supplied by the caller or by the node:crypto helper, which is not a FIPS-validated module. Topics outside that primitive set are out of scope for this mapping.
- The mapping does not assert that any blackbox algorithm choice is NIST-approved, FIPS-validated, or otherwise endorsed by the publisher.
- The mapping is not a transition plan, a key-rotation plan, or a migration roadmap. It records only what the public source tree documents.
- The mapping does not assert that blackbox meets any specific cryptographic transition deadline named in the pinned source.
- NIST SP 800-131A Rev. 3 is an Initial Public Draft and is not treated as final guidance here. A future revision of this document will reassess this mapping once the publisher marks Rev. 3 as final.
- This document is not an audit report. blackbox is not externally audited yet.
