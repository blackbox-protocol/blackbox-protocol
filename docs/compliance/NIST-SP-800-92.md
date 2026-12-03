This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# NIST SP 800-92 — Log-management capability mapping

## Disclaimer

This document is a capability-to-control mapping only. It is not:

- a certification claim
- a compliance guarantee
- legal advice
- an endorsement claim
- a conformity assessment
- an implementation claim beyond what the source tree in this repository demonstrates

It does not replace framework-specific assessment, certification, legal review, or implementation validation. It does not assert that blackbox satisfies NIST log-management requirements, replaces an enterprise log-management program, or provides a complete log-management solution.

NIST SP 800-92 is a 2006 final publication. NIST SP 800-92 Revision 1 exists only as an Initial Public Draft and is not treated as final guidance in this mapping.

## Pinned source

- Official name: NIST SP 800-92 — Guide to Computer Security Log Management
- Publisher: NIST / CSRC
- Version / revision / date: Final; September 2006; final date 09/13/2006
- Reviewed date: 2026-06-08
- Official URL: https://csrc.nist.gov/pubs/sp/800/92/final
- Source status: final; dated publication; Rev. 1 is an Initial Public Draft only

## Capability-to-control mapping

The themes below are paraphrased high-level log-management topics from the pinned source. Each row records a public blackbox capability that supports the corresponding theme. None of these rows asserts a complete log-management program.

| Source theme | blackbox capability mapping | Boundary / limitation |
|---|---|---|
| Structured, machine-readable records | Receipts are encoded using deterministic CBOR per RFC 8949 §4.2.1 inside COSE_Sign1 or COSE_Sign envelopes per RFC 9052. The wire-format specification at `SCHEMA.cddl` describes the envelope layout per RFC 8610. | Defines a record envelope; does not define a log file format, rotation strategy, or storage backend. |
| Record integrity | Each receipt carries a signature (Ed25519 per RFC 8032 by default, or ECDSA P-256 per RFC 9053) over a deterministically encoded envelope. Tampering with a record is detectable by signature failure. | Detects tampering on individual receipts; does not protect log storage media. |
| Sequence integrity | The chain verifier checks an ordered receipt sequence using a previous-content-hash linkage and reports failures via four explicit error causes: orphan receipt, previous-hash mismatch, chain broken, and stream mismatch. | Detects sequence tampering inside a chain; does not detect tampering on records outside its scope. |
| Replay-attempt awareness | The replay tracker primitive reports replay attempts via four explicit error causes: nonce replayed, counter rollback, legacy stream identifier missing, and replay tracker unavailable. The default tracker is in-memory and single-process; the interface allows replacement. | Reports replay attempts within scope; does not centralize multi-host log analysis. |
| Independent record inspection | Public parsing primitives expose protected headers, payload bytes, and signature bytes for inspection without re-signing. | Inspection surface for individual receipts; not a log-analysis pipeline. |
| Reproducible record generation | The evidence harness (in the wider codebase; not distributed in v1.0) reproduces 24,000 randomized property evaluations, 20,000 parser-fuzz cases, RFC and Wycheproof test vectors, 50 differential reference cases, and 1,000 roundtrip checks directly from source. | Reproducible record generation; not a long-term archival strategy. |

## Known limitations

- The pinned source covers an enterprise log-management program: log generation, transmission, storage, analysis, retention, disposal, infrastructure, and roles. blackbox covers only the structured-record-generation surface and its verifier — not transmission, storage, analysis, retention, disposal, infrastructure, or roles.
- The mapping does not assert that blackbox is a complete log-management solution, a SIEM, a log-collection pipeline, or a long-term archival system.
- The mapping does not address log storage media, access control on log storage, log retention windows, or log disposal procedures.
- The mapping is not a procurement decision aid and is not an architectural recommendation for any enterprise log-management program.
- NIST SP 800-92 is a 2006 final publication. NIST SP 800-92 Revision 1 is an Initial Public Draft only. A future revision of this document will reassess this mapping if and when Rev. 1 is treated as final by the publisher.
- This document is not an audit report. blackbox is not externally audited yet.
