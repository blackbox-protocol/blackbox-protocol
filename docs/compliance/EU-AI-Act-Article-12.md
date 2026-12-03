This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# EU AI Act Article 12 — Record-keeping capability mapping

## Disclaimer

This document is a capability-to-control mapping only. It is not:

- a certification claim
- a compliance guarantee
- legal advice
- an endorsement claim
- a conformity assessment
- an implementation claim beyond what the source tree in this repository demonstrates

It does not replace framework-specific assessment, certification, legal review, or implementation validation. It is not a determination that any system is or is not a high-risk AI system.

**blackbox does not make a high-risk AI system Article 12 compliant by itself.**

The mapping below addresses only the technical record-keeping themes named in Article 12. Legal sufficiency under the regulation, including the determination of high-risk systems, conformity-assessment routes, and the obligations attached to providers, deployers, importers, and distributors, is outside the scope of this document.

## Pinned source

- Official name: Regulation (EU) 2024/1689 — Artificial Intelligence Act, Article 12 — Record-keeping
- Publisher: European Parliament and Council / EUR-Lex
- Regulation / date: Regulation (EU) 2024/1689; adopted 13 June 2024; OJ L, 2024/1689, 12.7.2024
- Reviewed date: 2026-06-08
- Official URL: https://data.europa.eu/eli/reg/2024/1689/oj
- Source status: final regulation text / in force

## Capability-to-control mapping

The themes below are paraphrased high-level record-keeping topics from the pinned regulation text. Each row records a public blackbox capability that may support a record-keeping design. None of these rows asserts legal sufficiency.

| Source theme | blackbox capability mapping | Boundary / limitation |
|---|---|---|
| Automatic event records | blackbox issues a signed, tamper-evident receipt per caller-supplied action record. Each receipt carries action payload bytes plus an issuer key identifier, a key version, a timestamp, a nonce, a counter, and a trust-anchor bundle version inside protected headers. | Records what the caller submits; does not capture system events the caller does not submit. The timestamp is asserted by the issuer: it is not independently trusted time (blackbox is not a trusted time authority, and the transparency log is not distributed in v1.0). |
| Event identification | Each receipt carries an issuer key identifier and a monotonically advanced counter scoped by issuer key and stream identifier. The chain linkage allows a reviewer to detect missing or reordered receipts within a sequence. | Identifies receipts within their issuance scope; not a system-wide event taxonomy. |
| Traceable sequencing | The chain verifier checks an ordered sequence of receipts using a previous-content-hash linkage. Three sequence modes are exposed: ordered-sequence mode, strict single-receipt mode, and a genesis mode for the first receipt in a chain. | Sequence integrity is verifiable; not a regulator-defined audit trail. |
| Independent inspection of records | The wire-format specification at `SCHEMA.cddl` describes the envelope layout. Public parsing primitives expose protected headers, payload bytes, and signature bytes for inspection without re-signing. | Inspection surface is public; not a regulator-defined logging interface. |
| Offline verification of records | The verifier runs entirely on a receipt and a small trust-anchor bundle and does not call the issuer or any external service. | Verifier is offline; not a record-retention or storage system. |
| Tamper evidence on records | Signature, format, authorization, timing, revocation, replay, and chain failure causes are each reported independently. Tampering with a single receipt is detectable by signature failure; sequence tampering is detectable by chain failure. | Detects tampering; does not prevent it at the storage layer. |

## Known limitations

- The pinned regulation attaches record-keeping obligations to high-risk AI systems and to specific actors involved with those systems. blackbox is a general-purpose signing and verification library and does not classify the systems that consume it.
- The mapping does not address record retention, storage, access control, lifecycle traceability, post-market monitoring, or any other obligation in the regulation beyond the record-keeping themes named above.
- The mapping does not assert that any record format produced by blackbox satisfies any legal record-keeping obligation under any regulation. Receipt timestamps are issuer-asserted, not independently trusted time.
- The mapping is not legal advice and does not opine on provider liability, deployer liability, importer liability, distributor liability, or any conformity-assessment route under the regulation.
- A subset of the regulation's Article 12 themes can only be satisfied at the system-design layer above blackbox. This document does not propose such a system design.
- This document is not an audit report. blackbox is not externally audited yet.
