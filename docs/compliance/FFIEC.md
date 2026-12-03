This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# FFIEC IT Examination Handbook — Capability mapping

## Disclaimer

This document is a technical capability mapping only. It describes how technical capabilities of Blackbox Protocol — producing and verifying tamper-evident, signed receipts of software actions — MAY support an organization's own evidence, logging, and verification workflows. It is NOT legal advice, NOT a compliance determination, NOT a certification, and NOT a representation that any Blackbox artifact is, by itself, sufficient evidence for any audit, examination, or regulatory requirement. Using Blackbox Protocol does not make any organization, system, or deployment compliant with any law, rule, standard, or framework, and does not satisfy any specific control, requirement, criterion, or article. Any capability must be selected, configured, operated, and evaluated within the organization's own control environment. Organizations must consult qualified compliance, legal, and audit professionals. Source citations reflect officially published text as of the stated research date and may be superseded.

The FFIEC IT Examination Handbook is supervisory and examination guidance, not a statute. Examiners apply the handbook using a risk-based approach scoped to each examined institution. No tool is FFIEC-approved or FFIEC-certified. Blackbox Protocol does not make an institution compliant, does not guarantee examination outcomes, and is not an FFIEC-approved control.

## Pinned source

- Official name: FFIEC IT Examination Handbook (document set)
- Publisher: Federal Financial Institutions Examination Council (FFIEC)
- Relevant booklets reviewed for this mapping:
  - Information Security Booklet (September 2016)
  - Audit Booklet
  - Architecture, Infrastructure, and Operations Booklet (June 2021; supersedes the 2004 Operations Booklet)
  - Management Booklet (November 2015)
  - Development, Acquisition, and Maintenance Booklet (August 2024; supersedes the April 2004 Development and Acquisition Booklet)
- Reviewed dates: 2026-06-12 – 2026-06-13
- Official URL: https://ithandbook.ffiec.gov/
- Source status: current supervisory and examination guidance; not a statute
- Out of scope as a source: the FFIEC Cybersecurity Assessment Tool (CAT) was sunset and removed from the FFIEC website on August 31, 2025; it is not cited as a current source in this mapping.

## Capability-to-control mapping

The rows below paraphrase examination themes from the pinned handbook booklets and pair each with a public Blackbox capability that MAY support an institution's own workflow under that theme. No row asserts that any Blackbox capability satisfies, fulfills, or completes any examination requirement. The institution is the party examined; examiners scope each examination using a risk-based approach.

| Booklet theme (paraphrased) | Blackbox Protocol capability mapping | Boundary / limitation |
|---|---|---|
| Information Security — detective controls and logging | Blackbox Protocol receipts MAY provide verifiable records that an institution COULD present as part of the detective controls and logging that examiners review. | Receipts are one input among many; the institution owns the design and operation of detective controls. |
| Audit — IT audit evidence | Receipts MAY support evidence an institution's IT audit function uses inside its own audit workflow. | Blackbox Protocol does not perform IT audit functions, does not scope audit work, and does not evaluate audit results. |
| Architecture, Infrastructure, and Operations — integrity of operational records | Blackbox Protocol MAY help preserve verifiable records of operational actions that the caller submits under its keys. | Records what the caller submits; does not run, monitor, or operate infrastructure on the institution's behalf. |
| Management — record-keeping and reporting to the board | Receipts MAY be one input an institution uses inside its own record-keeping and board-reporting workflow. | Reporting decisions, board materials, and management actions are owned by the institution. |
| Development, Acquisition, and Maintenance — evidence of change authorization | Blackbox Protocol can produce signed receipts that MAY be useful when an institution documents that a change was authorized and tracked inside its own development and acquisition workflow. | Receipts document caller-submitted change records; they do not authorize or approve changes. |

## Known limitations

- The FFIEC IT Examination Handbook is supervisory and examination guidance applied by examiners using a risk-based approach. No row in this mapping asserts that Blackbox Protocol is FFIEC-approved, FFIEC-certified, accepted by any examiner, or sufficient for any examination outcome.
- Blackbox Protocol is a signing-and-verification substrate. Topics outside that substrate — including but not limited to governance, risk management, third-party risk, business continuity, capacity management, vendor management, board oversight, change-management policy, and personnel — are out of scope for this mapping.
- The mapping does not assert that any Blackbox Protocol receipt, capability, configuration, or deployment is, by itself, sufficient evidence for any FFIEC examination.
- The mapping does not cite the FFIEC Cybersecurity Assessment Tool (CAT) as a current source. The CAT was sunset and removed from the FFIEC website on August 31, 2025.
- The mapping paraphrases the handbook booklets. Readers should consult the pinned handbook directly for current text.
- This document is not an audit report. blackbox is not externally audited yet.
