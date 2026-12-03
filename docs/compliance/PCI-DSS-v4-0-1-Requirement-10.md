This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# PCI DSS v4.0.1 — Requirement 10 capability mapping

## Disclaimer

This is a technical capability mapping only — not legal advice, not a compliance determination, not a certification, and not a representation of audit-evidence sufficiency. Blackbox Protocol does not store, process, or transmit cardholder data by virtue of this mapping, does not satisfy PCI DSS v4.0.1 or any part of Requirement 10, does not replace SIEM/log-management/file-integrity tooling, and does not make any cardholder data environment compliant. PCI DSS compliance is assessed by a Qualified Security Assessor or Internal Security Assessor against the organization's actual environment. Blackbox provides only technical receipt/logging/verification capabilities that MAY support an organization's own evidence workflows. Consult your QSA and qualified legal/compliance professionals.

Blackbox Protocol is not PCI SSC-approved, QSA-approved, or accepted by any payment-brand or acquirer authority. The PCI Security Standards Council does not assess Blackbox artifacts in isolation; QSAs and ISAs assess the organization's actual cardholder data environment.

## Pinned source

- Official name: Payment Card Industry Data Security Standard: Requirements and Testing Procedures, v4.0.1
- Body: PCI Security Standards Council (PCI SSC)
- Release date: June 2024
- Reviewed dates: 2026-06-12 – 2026-06-13
- Official URL: https://www.pcisecuritystandards.org/document_library/
- Source status: PCI DSS v4.0.1 is the current version. PCI DSS v4.0 was retired December 31, 2024. Future-dated requirements introduced in v4.x became mandatory March 31, 2025. PCI DSS v3.2.1 is not the current version. This mapping cites only PCI DSS v4.0.1.
- Requirement scope: Requirement 10 — "Log and Monitor All Access to System Components and Cardholder Data"
- Subrequirements cited: 10.2 and 10.2.1.x (audit log content), 10.3 (log protection / integrity), 10.4 (log review), 10.5.1 (retention), 10.7 (failure detection / response); 10.6 (time synchronization) is not mapped (see "Row removed for v1.0")
- Citation posture: PCI DSS is copyrighted and access-controlled. This mapping paraphrases the numbered subrequirements at theme level and does not reproduce long passages. Direct quotation, where used at all, is kept brief and attributed.

## Capability-to-control mapping

The rows below paraphrase theme-level subrequirements of PCI DSS v4.0.1 Requirement 10 and pair each with a public Blackbox capability that MAY support an organization's own workflow under that subrequirement. No row asserts that any Blackbox capability satisfies, fulfills, or completes any part of Requirement 10. The organization is the assessed party; a QSA or ISA assesses the organization's actual cardholder data environment against PCI DSS v4.0.1.

| Subrequirement (paraphrased theme) | Blackbox Protocol capability mapping | Boundary / limitation |
|---|---|---|
| 10.2 / 10.2.1.x — Audit log contents | Blackbox MAY produce signed receipts of software actions that an organization COULD include among the records it logs, alongside its own log-management tooling. | Receipts are one input among many; the organization owns audit-log scope, fields, and coverage of system components and cardholder data access. |
| 10.3 — Log protection / integrity | Blackbox receipts MAY help preserve verifiable, tamper-evident records that COULD support an organization's log-integrity controls. | The organization owns log-protection controls end-to-end, including access restriction, write-once handling, and backup integrity. |
| 10.4 — Log review | Receipts MAY be one source the organization references inside its own log-review workflow. | Receipts do not perform log review, anomaly detection, or alerting; the organization owns review scope and cadence. |
| 10.5.1 — Retention | Receipts MAY be retained as part of evidence an organization keeps; retention periods remain the organization's responsibility under the subrequirement. | Blackbox Protocol does not enforce retention duration, retention media, or retention scope. |
| 10.7 — Failure detection / response | Verification failures MAY surface gaps an organization investigates inside its own failure-response workflow. | Does not perform incident response; the organization owns detection scope, escalation, and remediation. |

**This mapping is thin.** With 10.6 removed, five Requirement 10 themes remain, and each row says only that receipts MAY be one input. The rows are not coverage of Requirement 10 and must not be read as coverage: every Requirement 10 control, including log content, log protection, log review, retention, time synchronization and failure response, stays with the organization's own log-management and time-synchronization tooling.

## Row removed for v1.0

An earlier version of this mapping had a row for 10.6 (time synchronization). That row presented receipts as evidence of something v1.0 does not provide:

- **Trusted time.** The transparency log is held and not distributed, and [THREAT-MODEL.md](../../THREAT-MODEL.md) states that blackbox is not a trusted time authority. A receipt's timestamp is asserted by its signer.

The row was therefore removed. No remaining row relies on trusted time.

## Known limitations

- Blackbox Protocol is a signing-and-verification substrate. It does not store, process, or transmit cardholder data by virtue of this mapping. The organization owns its cardholder data environment, including scoping, segmentation, access control, and PCI DSS testing.
- The mapping does not assert that any Blackbox Protocol receipt, capability, configuration, or deployment is, by itself, sufficient evidence for any QSA or ISA assessment.
- The mapping does not replace SIEM, log-management, file-integrity monitoring, intrusion detection, vulnerability scanning, penetration testing, or any other tooling required for PCI DSS assessment.
- The mapping addresses only Requirement 10 themes. Other PCI DSS v4.0.1 requirements — including but not limited to Requirements 1–9 and 11–12 — are out of scope for this mapping.
- The mapping cites PCI DSS v4.0.1 only. PCI DSS v4.0 was retired December 31, 2024 and is not cited as current. PCI DSS v3.2.1 is not cited as current.
- The mapping paraphrases the numbered subrequirements at theme level. Readers must consult the PCI SSC document library directly for the controlled v4.0.1 text.
- This document is not an audit report. blackbox is not externally audited yet.
