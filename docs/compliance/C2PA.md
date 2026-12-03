This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# C2PA — Positioning reference

## Disclaimer

This document is a positioning reference, not an implementation claim. It is not:

- a certification claim
- a compliance guarantee
- legal advice
- an endorsement claim
- a conformity assessment
- an implementation claim

It does not replace framework-specific assessment, certification, legal review, or implementation validation.

**blackbox does not claim to implement the C2PA specification. blackbox does not produce Content Credentials. blackbox does not validate C2PA manifests. blackbox is not listed on any C2PA trust list. blackbox does not conform to the C2PA specification.**

C2PA is cited here only as a public provenance-standard reference point that readers may already be familiar with. Citing it does not establish interoperability, dependency, or conformance.

## Pinned source

- Official name: Content Credentials: C2PA Technical Specification
- Publisher: Coalition for Content Provenance and Authenticity
- Version / revision / date: C2PA Specifications 2.4; version history 2.4 — April 2026
- Reviewed date: 2026-06-08
- Official URL: https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html
- Source status: current official C2PA web specification as reviewed; not recorded as a PDF-published or GitHub-tagged final artifact

## Capability-to-control mapping (positioning only — conceptual adjacency)

The rows below describe conceptual adjacency between public blackbox capabilities and provenance themes that the pinned C2PA specification addresses. They do not establish interoperability with any C2PA tooling, C2PA manifest, Content Credential, or C2PA validator.

| Source theme | Adjacent blackbox capability | Boundary / limitation |
|---|---|---|
| Signed structured records about events or artifacts | blackbox issues signed, tamper-evident receipts over caller-supplied structured records using Ed25519 signatures per RFC 8032 (default) or ECDSA P-256 signatures (ES256 and ESP256, RFC 9053; single-signer and multi-signer receipts) and deterministic CBOR per RFC 8949 §4.2.1. | Signs blackbox receipts only; does not produce C2PA assertions, claims, or manifests. |
| Tamper-evident records | Signature failure, format failure, and chain failure each report independently. A modified receipt is detectable without trusting the issuer. | Detects tampering on blackbox receipts only; does not validate C2PA manifests. |
| Verifiable structured assertions about actions | The seven failure causes reported by the verifier — signature, format, authorization, timing, revocation, replay, and chain — separate distinct causes of failure. | Verifies blackbox receipts only; not a C2PA validator. |
| Independent verification | The verifier runs entirely on a receipt and a small trust-anchor bundle and does not call the issuer or any external service. | Verifier is offline; not a C2PA trust-list participant. |
| Public schema for signed records | The wire-format specification at `SCHEMA.cddl` describes the envelope layout per RFC 8610. | Defines the blackbox wire format only; does not define C2PA manifest structure. |

## Known limitations

- C2PA is a separate ecosystem with its own claim model, manifest format, signer trust list, validator behavior, and lifecycle. None of those are produced, consumed, validated, or referenced by blackbox at the wire-format layer.
- The mapping above is conceptual adjacency only. Reading the rows as interoperability would be incorrect.
- blackbox does not produce Content Credentials, does not write C2PA manifests, does not validate C2PA manifests, does not appear on any C2PA trust list, and does not declare conformance to any C2PA specification version.
- The pinned source is the current official C2PA web specification as reviewed on the reviewed date above. It is not recorded as a PDF-published or GitHub-tagged final artifact. A future revision of this document will reassess this mapping if the publisher's lifecycle wording changes.
- This document is not an audit report. blackbox is not externally audited yet.
