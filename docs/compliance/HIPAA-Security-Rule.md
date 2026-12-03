This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# HIPAA Security Rule — Capability mapping

## Disclaimer

This document is a technical capability mapping only. It is NOT legal advice, NOT a compliance determination, NOT a certification, and NOT a representation that any artifact is sufficient audit evidence on its own. Using Blackbox Protocol does not make any organization, system, or deployment HIPAA compliant and does not satisfy any provision of 45 CFR Part 164. It does not replace required HIPAA risk analysis, policies and procedures, workforce training, access controls, business associate agreements, encryption decisions, or administrative/physical/technical safeguards. Blackbox provides only technical receipt/logging/verification capabilities that MAY support an organization's own evidence workflows. Organizations must consult qualified compliance, legal, and audit professionals. This mapping maps the HIPAA Security Rule in force: 45 CFR Part 164, Subpart C. The amendment proposed in the Federal Register on January 6, 2025 (90 FR 898) is PROPOSED only and is not in effect.

Blackbox Protocol does not handle, store, transmit, or process ePHI by virtue of this mapping. The HHS Office for Civil Rights enforces the HIPAA Security Rule against regulated covered entities and business associates; it does not assess Blackbox artifacts in isolation. Blackbox Protocol is not OCR-approved, HHS-approved, HHS-certified, or accepted by any HIPAA enforcement authority.

## Pinned source

- Official name: HIPAA Security Rule — Security Standards for the Protection of Electronic Protected Health Information
- Body: U.S. Department of Health and Human Services, Office for Civil Rights (HHS OCR)
- Codified text: 45 CFR Part 164, Subpart C
- Key sections cited: §164.308(a)(1)(ii)(D), §164.312(b), §164.312(c), §164.312(d), §164.316
- Reviewed dates: 2026-06-12 – 2026-06-13
- Official URL: https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C
- Source status: current, codified, in force as of the reviewed dates
- Proposed amendment (PROPOSED, not in effect): the Notice of Proposed Rulemaking published in the Federal Register on January 6, 2025 (90 FR 898). Status as of December 2, 2026: in the Fall 2026 Unified Agenda, HHS moved RIN 0945-AA22 to Long-Term Actions, with July 2027 as the anticipated final action. This mapping cites only the Security Rule in force and does not treat any proposed provision as a current obligation.

## Capability-to-control mapping

The rows below paraphrase technical-safeguard themes from the cited sections of the current Security Rule and pair each with a public Blackbox capability that MAY support a covered entity's or business associate's own workflow under that section. No row asserts that any Blackbox capability satisfies, fulfills, or completes any provision of 45 CFR Part 164. The covered entity or business associate is the only party regulated under the Security Rule; HHS OCR enforces against the regulated party, not Blackbox artifacts in isolation.

| Provision (paraphrased theme) | Blackbox Protocol capability mapping | Boundary / limitation |
|---|---|---|
| §164.312(b) — Audit controls | Blackbox Protocol can produce signed, independently verifiable receipts of software actions that an organization MAY use as part of the records it records and examines under its audit-controls implementation. | Receipts are one input among many; the organization owns audit-control design, scope, and review. |
| §164.312(c) — Integrity | Blackbox Protocol MAY help preserve verifiable records whose integrity can be checked, which an organization COULD use as one input when corroborating that records were not altered. | Receipts attest integrity of records the caller submits under its keys; they do not implement the organization's broader integrity program. |
| §164.308(a)(1)(ii)(D) — Information system activity review | Blackbox Protocol receipts MAY support evidence collection for the activity records an organization reviews. | The organization owns review scope, cadence, and follow-up. |
| §164.312(d) — Person or entity authentication | Signed and cosigned receipts MAY help attribute recorded actions to an issuer key, supporting accountability the organization must establish independently. | Receipts do not perform identity proofing or authenticate humans; they bind actions to keys the organization manages. |
| §164.316 — Policies, procedures, documentation | Receipts MAY be one input the organization retains alongside its written policies, procedures, and documentation under the Security Rule. | Does not author, adopt, or maintain policies; documentation obligations remain with the organization. |

## Row removed for v1.0

An earlier version of this mapping had a row for §164.312(a) (access control, audit-supporting records). That row presented receipts as evidence of two things v1.0 does not provide:

- **Authorized-key enforcement.** v1.0 does not enforce which keys may act. The Gate, which would do that, is held and not distributed. A receipt shows which key signed it, not that the key was authorized to act.
- **Trusted time.** The transparency log is held and not distributed, and [THREAT-MODEL.md](../../THREAT-MODEL.md) states that blackbox is not a trusted time authority. A receipt's timestamp is asserted by its signer.

The row was therefore removed. No remaining row relies on either property.

## Known limitations

- Blackbox Protocol is a signing-and-verification substrate. It does not handle, store, transmit, or process ePHI by virtue of this mapping. The covered entity or business associate owns its risk analysis, policies and procedures, workforce training, access controls, business associate agreements, encryption decisions, and administrative/physical/technical safeguards.
- The mapping does not assert that any Blackbox Protocol receipt, capability, configuration, or deployment is, by itself, sufficient evidence for any HIPAA enforcement action or audit.
- The mapping cites only the HIPAA Security Rule in force (45 CFR Part 164, Subpart C). The proposed amendment (90 FR 898, January 6, 2025) is PROPOSED and is not treated as a current obligation in this mapping.
- The mapping does not address the HIPAA Privacy Rule, the HIPAA Breach Notification Rule, or HIPAA Enforcement Rule provisions outside the rows above.
- The mapping does not address required HIPAA risk analysis, workforce training, business associate agreements, encryption-at-rest decisions, multi-factor authentication, contingency planning, or physical safeguards, except as paraphrased per row above.
- The mapping paraphrases the regulation text. Readers should consult the eCFR URL above for the current operative text.
- This document is not an audit report. blackbox is not externally audited yet.
