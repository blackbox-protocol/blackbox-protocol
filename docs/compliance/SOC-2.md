This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# SOC 2 Trust Services Criteria — Capability mapping

## Disclaimer

This document is a technical capability mapping only. It describes how technical capabilities of Blackbox Protocol — producing and verifying tamper-evident, signed receipts of software actions — MAY support an organization's own evidence, logging, and verification workflows. It is NOT legal advice, NOT a compliance determination, NOT a certification, and NOT a representation that any Blackbox artifact is, by itself, sufficient evidence for any audit, examination, or regulatory requirement. Using Blackbox Protocol does not make any organization, system, or deployment compliant with any law, rule, standard, or framework, and does not satisfy any specific control, requirement, criterion, or article. Any capability must be selected, configured, operated, and evaluated within the organization's own control environment. Organizations must consult qualified compliance, legal, and audit professionals. Source citations reflect officially published text as of the stated research date and may be superseded.

SOC 2 is an examination performed by an independent CPA firm under AICPA attestation standards, including AT-C section 105 and AT-C section 205. It is a report on a service organization, not a statutory certification a vendor can grant. A tool cannot be SOC 2 certified and cannot grant or guarantee a SOC 2 report. The service organization owns control design, operation, evidence collection, and auditor evaluation. Nothing in this document changes that.

## Pinned source

- Official name: TSP Section 100, "2017 Trust Services Criteria for Security, Availability, Processing Integrity, Confidentiality, and Privacy (With Revised Points of Focus — 2022)"
- Publisher: AICPA / ASEC
- Version / posted date: 2017 Trust Services Criteria with 2022 Revised Points of Focus; posted Sep. 30, 2023
- Source filename: `Trust-services-criteria.pdf`
- Reviewed dates: 2026-06-12 – 2026-06-13
- Official URL: https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022
- Source status: current as of the reviewed dates; account-gated; copyrighted by AICPA — paraphrased throughout

## Capability-to-control mapping

The rows below paraphrase criterion themes from the pinned source and pair each with a public Blackbox capability that MAY support a service organization's own workflow under that criterion. No row asserts that any Blackbox capability satisfies, fulfills, or completes any criterion. The service organization is the only party that can design, operate, and evaluate controls under AICPA attestation standards. Citations refer to criterion numbers only; the AICPA's full criterion text is account-gated and copyrighted.

| Criterion (paraphrased theme) | Blackbox Protocol capability mapping | Boundary / limitation |
|---|---|---|
| CC4.1 / CC4.2 — Monitoring of controls; communication of deficiencies | Blackbox Protocol receipts MAY provide verifiable records that a service organization COULD incorporate into the monitoring activities and deficiency communications its own controls perform. | Receipts are one input; the service organization owns the monitoring program, the deficiency-evaluation process, and the communication channels. |
| CC7.1 — Identification and management of configuration changes | Blackbox Protocol receipts MAY provide verifiable records that a service organization COULD reference when documenting configuration-state evidence inside its own change-management workflow. | One input among many; the service organization owns configuration baselines and change controls. |
| CC7.2 — Monitoring of system components for anomalies indicative of security events | Blackbox Protocol receipts MAY provide verifiable records that a service organization COULD incorporate into the monitoring and analysis activities its controls perform under CC7.2. | Receipts are one source of evidence; the service organization owns anomaly detection, monitoring tooling, and analysis. |
| CC7.3 — Evaluation of security events to determine response | Records produced by Blackbox Protocol MAY support evidence used when the service organization evaluates security events. | Evaluation is the service organization's responsibility; receipts do not determine event severity or response. |
| CC7.4 / CC7.5 — Response to identified security incidents; recovery from identified security incidents | Blackbox Protocol receipts MAY provide verifiable records that a service organization COULD reference inside its own incident-response and recovery workflows. | Response and recovery are owned by the service organization; receipts are evidence inputs only. |
| CC8.1 — Authorization, tracking, and approval of changes to infrastructure, data, software, and procedures | Blackbox Protocol can produce signed receipts that MAY be useful when a service organization documents that changes were authorized and tracked inside its own change-management workflow. | Receipts document caller-submitted change records; they do not authorize or approve changes, and they do not replace change-management control activities. |

## Row removed for v1.0

An earlier version of this mapping had a row for CC6.1 / CC6.6 / CC6.7 / CC6.8 (logical access protections). That row presented receipts as evidence of two things v1.0 does not provide:

- **Authorized-key enforcement.** v1.0 does not enforce which keys may act. The Gate, which would do that, is held and not distributed. A receipt shows which key signed it, not that the key was authorized to act.
- **Trusted time.** The transparency log is held and not distributed, and [THREAT-MODEL.md](../../THREAT-MODEL.md) states that blackbox is not a trusted time authority. A receipt's timestamp is asserted by its signer.

The row was therefore removed. No remaining row relies on either property.

## Known limitations

- The Trust Services Criteria address service organization controls across security, availability, processing integrity, confidentiality, and privacy categories. Blackbox Protocol implements only a signing-and-verification substrate. Topics outside that substrate — including but not limited to availability monitoring, capacity planning, processing integrity reconciliation, confidentiality tagging, and privacy notice management — are out of scope for this mapping.
- A SOC 2 report is produced by an independent CPA firm under AICPA attestation standards (including AT-C section 105 and AT-C section 205). A tool cannot be SOC 2 certified. No row in this mapping asserts that Blackbox Protocol is SOC 2 certified, accepted by any CPA firm, approved by any auditor, or sufficient for any auditor's evaluation.
- The mapping does not assert that any Blackbox Protocol receipt, capability, configuration, or deployment is, by itself, sufficient audit evidence for any criterion. The service organization and its auditor decide what evidence is sufficient.
- The mapping does not address the system description, complementary user-entity controls, complementary subservice-organization controls, carve-out / inclusive methods, or any other element of a SOC 2 examination.
- The mapping does not address operational matters such as evidence retention, sampling, walkthroughs, period-of-coverage selection, or auditor independence.
- The mapping is paraphrased throughout. Citations refer to criterion numbers only; the AICPA's full criterion text is account-gated and copyrighted. Readers should consult the pinned source directly for current criterion language.
- This document is not an audit report. blackbox is not externally audited yet.
