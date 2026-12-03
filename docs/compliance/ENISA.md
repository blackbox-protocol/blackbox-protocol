This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# ENISA / EUCC cryptographic guidance — Capability mapping

## Disclaimer

This document is a capability-to-control mapping to ENISA and EUCC cryptographic guidance themes only. It is not:

- a certification claim
- a compliance guarantee
- legal advice
- an endorsement claim
- a conformity assessment
- an implementation claim beyond what the source tree in this repository demonstrates

It does not replace framework-specific assessment, certification, legal review, or implementation validation. It does not assert ENISA approval, ENISA endorsement, EUCC certification, evaluator assessment, or that blackbox has been evaluated under EUCC.

The ECCG Agreed Cryptographic Mechanisms version 3 document is currently a public-review draft and is not treated as final guidance in this mapping.

## Pinned source

- Official name: EUCC Guidelines on Cryptography / ECCG Agreed Cryptographic Mechanisms — version 2
- Publisher: European Union Agency for Cybersecurity / European Union Cybersecurity Certification
- Version / revision / date: applicable v2 files dated 6 May 2025; source page publication date 17 July 2024
- Reviewed date: 2026-06-08
- Official URL: https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en
- Source status: applicable version; v3 is a public-review draft and is not treated as final

## Capability-to-control mapping

The themes below are paraphrased high-level topics covered by the pinned source. Each row records a public blackbox capability that supports inspection or review of the corresponding theme. None of these rows asserts conformance to the pinned source.

| Source theme | blackbox capability mapping | Boundary / limitation |
|---|---|---|
| Modern cryptographic primitive selection | blackbox signs with Ed25519 per RFC 8032 by default, or with ECDSA over P-256 and SHA-256 (ES256 and ESP256) as an option, and hashes with SHA-256 per FIPS 180-4. The Ed25519 and SHA-256 paths are exercised by RFC test vectors, and the Ed25519 and P-256 signature paths by pinned Wycheproof corpora, inside the evidence harness (in the wider codebase; not distributed in v1.0). | Documents the primitive choice; no EUCC evaluation claim. |
| Explicit algorithm identification on the wire | The wire-format specification at `SCHEMA.cddl` records the COSE algorithm label in the protected headers of every receipt: the EdDSA value -8, or the ES256 value -7 or ESP256 value -9 per the COSE algorithm registry. The verifier requires a bundle key of the form that matches the label. | Wire-format identification of the algorithm; no EUCC manifest claim. |
| Reviewable cryptographic-mechanism documentation | The COSE_Sign1 single-signer envelope per RFC 9052 and the COSE_Sign multi-signer envelope per RFC 9052 are described in a public CDDL specification per RFC 8610 at the repository root. | Public specification of the wire format; not an EUCC-evaluated document. |
| Cryptographic migration reviewability | The COSE algorithm label, issuer key identifier, key version, and trust-anchor bundle version travel in protected headers on every receipt, supporting inventory-style migration review from receipts alone. | Aids review; not a migration plan. |
| Deterministic and inspectable encoding | Receipts are encoded using deterministic CBOR per RFC 8949 §4.2.1 and are exercised by RFC 8949 test vectors plus 1,000 roundtrip invariant checks inside the evidence harness (in the wider codebase; not distributed in v1.0). | Encoding is deterministic and inspectable; not an EUCC determinism claim. |
| Multi-signer evidence | The COSE_Sign multi-signer envelope and the public `verifyMultiSignerReceipt` API expose a per-signer verdict array, so cosignatures can be evaluated independently. | Multi-signer evidence is exposed; not a cross-signer authority assertion. |

## Known limitations

- The pinned source documents a broader range of cryptographic mechanisms than blackbox implements. blackbox covers only Ed25519 and ECDSA P-256 (ES256, ESP256) signing, SHA-256 hashing, deterministic CBOR encoding, and COSE_Sign1 and COSE_Sign envelopes. The P-256 verifier is plain BigInt arithmetic over public data and makes no constant-time claim; P-256 signing is supplied by the caller. Other mechanisms named in the pinned source are out of scope for this mapping.
- The mapping does not assert that blackbox has been evaluated under EUCC, listed on any EUCC trust list, or endorsed by ENISA or any EUCC body.
- The mapping is not an evaluator's assessment and is not part of a Common Criteria evaluation.
- The mapping does not assert post-quantum readiness. Post-quantum signature support is out of scope for this revision of blackbox.
- ECCG Agreed Cryptographic Mechanisms v3 is a public-review draft. A future revision of this document will reassess this mapping once v3 is treated as final by the publisher.
- This document is not an audit report. blackbox is not externally audited yet.
