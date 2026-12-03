This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# 23 NYCRR Part 500 — Capability mapping

## Disclaimer

This document is a technical capability mapping only. It describes how technical capabilities of Blackbox Protocol — producing and verifying tamper-evident, signed receipts of software actions — MAY support an organization's own evidence, logging, and verification workflows. It is NOT legal advice, NOT a compliance determination, NOT a certification, and NOT a representation that any Blackbox artifact is, by itself, sufficient evidence for any audit, examination, or regulatory requirement. Using Blackbox Protocol does not make any organization, system, or deployment compliant with any law, rule, standard, or framework, and does not satisfy any specific control, requirement, criterion, or article. Any capability must be selected, configured, operated, and evaluated within the organization's own control environment. Organizations must consult qualified compliance, legal, and audit professionals. Source citations reflect officially published text as of the stated research date and may be superseded.

23 NYCRR Part 500 imposes cybersecurity obligations on covered entities defined by the regulation. A vendor tool is not the regulated party. Blackbox Protocol does not satisfy 23 NYCRR Part 500 and does not replace a covered entity's cybersecurity program, CISO functions, risk assessment, monitoring, or required certification. Nothing in this document asserts that Blackbox Protocol, by itself, satisfies any section of 23 NYCRR Part 500.

## Pinned source

- Official name: 23 NYCRR Part 500 — Cybersecurity Requirements for Financial Services Companies (as amended by the Second Amendment)
- Publisher: New York State Department of Financial Services (NYDFS)
- Version / dates: Original effective March 1, 2017; Second Amendment effective November 1, 2023; phased dates concluded November 1, 2025
- Annual filing under the regulation: covered entities make an annual filing with NYDFS by April 15 of each year; the operative filing language is in the regulation itself.
- Reviewed dates: 2026-06-12 – 2026-06-13
- Official URL: https://www.dfs.ny.gov/system/files/documents/2023/10/rf_fs_2amend23NYCRR500_text_20231101.pdf
- Source status: regulation in force; phased dates concluded as of the reviewed dates

## Capability-to-control mapping

The rows below paraphrase section themes from the pinned regulation text and pair each with a public Blackbox capability that MAY support a covered entity's own workflow under that section. No row asserts that any Blackbox capability satisfies, fulfills, or completes any obligation under the regulation. The covered entity is the only party regulated under 23 NYCRR Part 500.

| Section (paraphrased theme) | Blackbox Protocol capability mapping | Boundary / limitation |
|---|---|---|
| §500.06 — Audit trail | Blackbox Protocol MAY help preserve verifiable records that a covered entity COULD use within audit trails it maintains to detect and respond to cybersecurity events. | Receipts are one source of evidence; the covered entity owns the audit-trail program, including scope, format, controls, and reconstruction obligations. |
| §500.06(b) — Retention | Receipts MAY be retained as part of the evidence a covered entity keeps; the covered entity sets retention periods needed under the regulation. | Blackbox Protocol does not enforce retention duration, retention media, or retention scope. |
| §500.13 — Asset management and data retention requirements | Receipts MAY be one input a covered entity uses inside its own asset and data-retention workflow. | Blackbox Protocol does not inventory assets, classify data, or enforce data-retention schedules. |
| §500.14 — Monitoring and training | Receipts MAY support the activity-monitoring a covered entity performs as part of its cybersecurity program. | The covered entity owns monitoring scope, anomaly detection, and personnel training. |
| §500.16 — Incident response and business continuity plan | Blackbox Protocol receipts MAY provide verifiable records that a covered entity COULD reference inside its own incident-response and business-continuity workflows. | Plans, exercises, communications, and recovery actions are owned by the covered entity. |
| §500.17 — Notices to the superintendent | Receipts MAY be one source of evidence a covered entity references when preparing required notices to the superintendent within the regulation's timelines. | Blackbox Protocol does not submit notices, determine reportability, or set timing. |

## Row removed for v1.0

An earlier version of this mapping had a row for §500.07 (user access privileges and management). That row presented receipts as evidence of two things v1.0 does not provide:

- **Authorized-key enforcement.** v1.0 does not enforce which keys may act. The Gate, which would do that, is held and not distributed. A receipt shows which key signed it, not that the key was authorized to act.
- **Trusted time.** The transparency log is held and not distributed, and [THREAT-MODEL.md](../../THREAT-MODEL.md) states that blackbox is not a trusted time authority. A receipt's timestamp is asserted by its signer.

The row was therefore removed. No remaining row relies on either property.

## Known limitations

- Blackbox Protocol is a signing-and-verification substrate, not a regulated cybersecurity program. The covered entity is the only party regulated under 23 NYCRR Part 500. Nothing in this mapping asserts that Blackbox Protocol replaces a covered entity's cybersecurity program, governance, CISO function, risk assessment, monitoring, training, multi-factor authentication, encryption, incident response, business continuity, or required regulatory filing.
- The mapping does not address sections of the regulation outside the rows above — including but not limited to multi-factor authentication, encryption of non-public information, penetration testing, vulnerability assessments, third-party service-provider security, or training and monitoring of personnel.
- The mapping does not assert that any Blackbox Protocol receipt, capability, configuration, or deployment is, by itself, sufficient evidence for any examination by the superintendent.
- The mapping does not address what is or is not a "cybersecurity event" under the regulation. That determination is the covered entity's responsibility.
- The mapping paraphrases the regulation text. Readers should consult the pinned regulation text directly for the current language.
- This document is not an audit report. blackbox is not externally audited yet.
