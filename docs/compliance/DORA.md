This document maps what the Black Box software can provide as technical evidence against the named framework's control text. It is not an assessment, an attestation, or a statement that any control is met.

<!-- SPDX-License-Identifier: Apache-2.0 -->

# DORA — Digital Operational Resilience Act capability mapping

## Disclaimer

This document is a technical capability mapping only. It describes how technical capabilities of Blackbox Protocol — producing and verifying tamper-evident, signed receipts of software actions — MAY support an organization's own evidence, logging, and verification workflows. It is NOT legal advice, NOT a compliance determination, NOT a certification, and NOT a representation that any Blackbox artifact is, by itself, sufficient evidence for any audit, examination, or regulatory requirement. Using Blackbox Protocol does not make any organization, system, or deployment compliant with any law, rule, standard, or framework, and does not satisfy any specific control, requirement, criterion, or article. Any capability must be selected, configured, operated, and evaluated within the organization's own control environment. Organizations must consult qualified compliance, legal, and audit professionals. Source citations reflect officially published text as of the stated research date and may be superseded.

DORA places ICT risk-management obligations on financial entities defined by the regulation. Competent authorities under DORA — the European Supervisory Authorities (ESAs) and national competent authorities — assess regulated financial entities, not Blackbox artifacts in isolation. Blackbox Protocol does not by itself satisfy DORA, does not make any financial entity DORA-compliant, and does not replace the financial entity's ICT risk-management framework. The financial entity remains fully responsible for its ICT risk-management framework. DORA spans Level 1 regulation text and additional RTS / ITS instruments; this document maps only the cited provisions.

## Pinned source

- Level 1 instrument: Regulation (EU) 2022/2554 of the European Parliament and of the Council of 14 December 2022 on digital operational resilience for the financial sector (DORA)
- Publisher: European Parliament and Council; supervised by the European Supervisory Authorities (ESAs) and national competent authorities
- Level 2 instrument cited: Commission Delegated Regulation (EU) 2024/1774 of 13 March 2024 supplementing Regulation (EU) 2022/2554 with regard to RTS specifying ICT risk-management tools, methods, processes and policies and the simplified ICT risk-management framework
- Dates: Regulation (EU) 2022/2554 entered into force 16 January 2023 and applies from 17 January 2025
- Reviewed dates: 2026-06-12 – 2026-06-13
- Official URLs:
  - Regulation (EU) 2022/2554 — https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng
  - Commission Delegated Regulation (EU) 2024/1774 — https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj/eng
- Source status: current and in application as of the reviewed dates
- Citation posture: specific-instrument and article-level citations only, against EUR-Lex ELI URLs; no aggregator, vendor, or summary sources

## Capability-to-control mapping

The rows below paraphrase article themes from the pinned Level 1 regulation text and the pinned Level 2 delegated regulation, and pair each with a public Blackbox capability that MAY support a financial entity's own workflow under that article. No row asserts that any Blackbox capability satisfies, fulfills, or completes any provision under DORA. The financial entity is the only party regulated under DORA; competent authorities — the ESAs and the national competent authorities — assess financial entities under their supervision.

| Provision (paraphrased theme) | Blackbox Protocol capability mapping | Boundary / limitation |
|---|---|---|
| Regulation (EU) 2022/2554, Article 9 — ICT protection and prevention; integrity, authenticity, monitoring | Blackbox Protocol MAY help preserve records whose integrity and authenticity can be checked against an issuer key and a deterministic encoding. | Receipts attest integrity and authenticity of records the caller submits; they do not implement an ICT protection and prevention programme. |
| Regulation (EU) 2022/2554, Article 10 — Detection of anomalous activities, ICT anomalies, ICT-related incidents, user activity | Blackbox Protocol receipts MAY provide verifiable records a financial entity COULD feed into the detection and monitoring mechanisms it operates. | Receipts are one input among many; the financial entity owns detection-mechanism design, monitoring scope, and anomaly evaluation. |
| Regulation (EU) 2022/2554, Articles 17–19 — ICT-related incident management process, classification, and reporting | Blackbox Protocol receipts MAY support evidence used inside the financial entity's own ICT-incident management workflow. | Blackbox Protocol does not perform incident classification, does not determine reportability, and does not submit reports to competent authorities. The financial entity owns classification, reporting, and response. |
| Commission Delegated Regulation (EU) 2024/1774 — logging provisions built on DORA Article 9(2) (event recording and retention tied to ICT risk assessment) | Receipts MAY support the event-recording an entity must define under the delegated regulation; retention remains the entity's decision and is set against its ICT risk assessment. | Blackbox Protocol does not enforce retention duration, retention media, retention scope, or risk-assessment outputs. |

## Known limitations

- DORA is a Level 1 regulation supplemented by multiple Level 2 RTS and ITS instruments. This mapping cites only Regulation (EU) 2022/2554 and Commission Delegated Regulation (EU) 2024/1774. Other RTS, ITS, joint guidelines, and supervisory instruments under DORA — including but not limited to instruments covering Articles 5–6 (ICT risk-management framework governance), Articles 24–27 (digital operational resilience testing), and Articles 28–30 (ICT third-party risk) — are out of scope for this mapping.
- DORA places ICT risk-management obligations on financial entities defined by the regulation. Blackbox Protocol is a signing-and-verification substrate and is not a regulated financial entity. Nothing in this mapping asserts that Blackbox Protocol replaces a financial entity's ICT risk-management framework, governance, third-party-risk management, digital operational resilience testing, incident classification, reporting to competent authorities, or threat-led penetration testing.
- The mapping does not assert that any Blackbox Protocol receipt, capability, configuration, or deployment is, by itself, sufficient evidence for any supervisory assessment under DORA. Competent authorities — the European Supervisory Authorities and national competent authorities — assess regulated financial entities under their supervision, not Blackbox artifacts in isolation.
- The mapping does not classify ICT-related incidents, define materiality thresholds, set incident-reporting timelines, or otherwise determine reportability. Those determinations are the financial entity's responsibility under the cited articles.
- The mapping paraphrases the cited instruments. Readers should consult the EUR-Lex ELI URLs above for the current operative text.
- This document is not an audit report. blackbox is not externally audited yet.
