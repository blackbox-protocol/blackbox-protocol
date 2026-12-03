# LF7 results, Amendment 1: LF7-R01, LF7-R02, LF7-R03 (Chair ruling on d69518b; reporting and normalization only; no rerun)

Copyright Black Box Protocol. This amendment supplements RESULTS.md.
- **Unchanged:** RESULTS.md, run-1/ (raw outputs, adapter lines, evidence, receipts), the frozen corpus, LF7-CASE-CHECKS.json and the registration.
- **Precedence:** where this text differs from RESULTS.md, this text is authoritative.
- **Objective (Chair):** "to establish exactly what the three arms demonstrated, including where the registered methodology failed".

## LF7-R02: F2 applied (authoritative): Kotlin D04 and D07 are ERROR; the Kotlin arm is INCOMPLETE
| Case | Native exception (preserved, run-1/jvm-eudi-kotlin/adapter-lines.json) | Stage | Runner classification (d69518b) | Authoritative (Chair) |
|---|---|---|---|---|
| CF2-D04 | java.lang.IllegalStateException "Found array element disclosure ... within _sd claim" | NATIVE_VERIFY | REJECT (W1E-NORM-1, any exception at NATIVE_VERIFY) | **ERROR** |
| CF2-D07 | java.lang.IllegalArgumentException "Failed to embed disclosure with key family_name. Already present" | NATIVE_VERIFY | REJECT | **ERROR** |

- **Why.** The comparator-specific frozen registration (A1 item 6) names SdJwtVerificationException as Kotlin's only native rejection class and lists no JVM-class rejection. The general rule does not widen that after execution.
- **What this does not say.** It does not find that either exception is an adapter malfunction. These may be intentional library rejections. They were not registered as gradeable REJECTs.
- **Non-authoritative sensitivity analysis** (the runner's W1E-NORM-1 reading, kept for transparency only): D04 and D07 as REJECT would give Kotlin 8/11 agreement and 8/8 ordinary grading, COMPLETE. **This reading is not the result.**
- **Not done:** IllegalStateException and IllegalArgumentException are not classified as library REJECTs, globally or for Kotlin.
- **A future Kotlin run** needs its own prospective registration first:
  - the exact classes and source paths;
  - conditions that tell an intentional rejection from a programming error;
  - stage, origin and stack attribution;
  - fresh characterization controls for both paths.
- **This run stays INCOMPLETE** regardless of any later run.

**Corrected accounting (authoritative):**

| Comparator | Gradeable outcome agreement | Ordinary REJECT grading | ACCEPT-case failures | ERROR | Status |
|---|---|---|---|---|---|
| EUDI Kotlin | 6/9 | 6/6 (**with 2 ERROR; INCOMPLETE**) | 3/3 (F1) | 2 | **INCOMPLETE** |
| waltid | 5/10 | 3/7 | 1/3 | 0 | COMPLETE |
| an SD-JWT library (held for disclosure) | 8/9 | 5/6 | 0/3 | 0 | COMPLETE |
| **Total** | **19/28 gradeable; 19 of 30 initially eligible** | **14/19** | 4/9 | 2 | 2 COMPLETE, 1 INCOMPLETE |

**Envelope:** 45 planned dispositions; 36 invocations; 30 initially eligible; 28 gradeable; 6 NOT_SUPPORTED (native verdicts kept); 9 NOT_EXECUTABLE; 2 ERROR.

**Binding presentation rule.** Kotlin's 6/6 never appears without "2 ERROR, INCOMPLETE" beside it. No figure here is a complete performance score.

## LF7-R03: F1 recorded as `LF7-F1: UNCONTROLLED_HOST_CLOCK_DEPENDENCY` (material registration defect)
| Item | Record |
|---|---|
| Observed library behaviour | The EUDI Kotlin verification path applies a KB-JWT `iat` acceptance window against the host system clock (NimbusVerifier `Clock.System`, NimbusIntegration.kt 314, as read at registration; the window width is NOT SHOWN) |
| Native diagnostic (exact) | `'iat' is not withing the acceptable time window` (KeyBindingFailed / InvalidKeyBindingJwt) |
| Fixture time | corpus v2.3 context kbIat 1767311940 = 2026-01-01T23:59:00Z (referenceTimeUtc 2026-01-02T00:00:00Z) |
| Host execution time | 2026-11-29T22:11Z (run-1/run.log timestamps) |
| Affected | CF2-D03 (ACCEPT expected, native REJECT); CF2-D05 (ACCEPT expected, native REJECT); CF2-H02 (ACCEPT expected, native REJECT); CF2-V01 (NOT_SUPPORTED, native REJECT, same diagnostic) |
| Capability-mapping defect | KB_IAT_WINDOW was registered UNAVAILABLE for Kotlin because there was "no window option". Under the responsibility-based method the criterion is whether the invoked operation owns and performs the check. It does, so the registered reasoning was wrong. The frozen mapping is **not** changed after the run |
| Registration defect | Base sections 2 and 6 said "No v2.x case is time-based". That is false for this arm: the fixtures are time-dependent through the library's own clock |
| What the affected observations show | The Kotlin path rejected these fixtures during the 29 Nov execution, for a temporal reason. They do **not** show that its disclosure or algorithm mechanisms rejected them, and they are **not** attributed to disclosure handling |
| What is kept | The mismatches stay in the record. No ACCEPT case becomes NOT_SUPPORTED. No mapping is changed |

**H01/H02 pair.** Without changing the observed result, it reads:

| Comparator | Observed discrimination | Algorithm-enforcement interpretation |
|---|---|---|
| EUDI Kotlin | NO (H01 REJECT UnsupportedHashingAlgorithm; H02 REJECT temporal) | **CONFOUNDED BY TEMPORAL VALIDATION**. Not evidence of incorrect algorithm enforcement |
| waltid | NO | consistent with the prospective prediction (ignores `_sd_alg`) |
| an SD-JWT library (held for disclosure) | YES | observed discrimination |

Overall observed pair discrimination is **1/3**; one pair is temporally confounded.

**Future Kotlin characterization (separate amendment and clearance; not done here):**
- First establish whether the invoked path accepts an injected clock. At registration, NimbusIntegration.kt 314 uses `Clock.System`, so no injection point was found.
- If none exists, register an isolated, reproducible temporal environment or a separately versioned fixture strategy.
- The frozen corpus is not modified, and its timestamps are not regenerated.

## LF7-R01: receipt reconciliation
**What the Kotlin receipt signs.**
- The receipt is run-1/jvm-eudi-kotlin/receipt.cbor, sha256 49E53098…6873.
- Its signed evidence (evidence.json, BB-RECEIPT-1 payload: planHash, recorderOutputHash, judgeVerdict and the checker hash) records CF2-D04 and CF2-D07 as **observed REJECT, judged MATCH**. The checker result is AGREE.
- The run summary records the Kotlin arm as COMPLETE.
- **These signed classifications are superseded by the Chair's normalization ruling.** The receipt itself is kept unchanged, and it still verifies cryptographically. That shows what was signed, not that it agrees with this ruling.

**No linked corrective receipt is possible.**
- BB-RECEIPT-1 (packages/referee/src/receipt.ts lines 28-49) has no field that references an earlier receipt or a superseding ruling.
- `issueReceipt` (lines 231-248) passes no predecessor or chain link to the attestation.
- A new receipt would be an unlinked second statement about the same plan. **No corrective receipt is issued.**

**Discrepancy published here and in the receipt-debt register.** New debt **R5** in items/launch/RECEIPT-NEXT-VERSION-OWES.md: "a receipt cannot reference a superseded receipt or carry a reviewer's normalization correction".
- waltid (EC729B86…BBA3) and an SD-JWT library (held for disclosure) (05169212…0CE7) receipts: no classification is superseded.

## Receipt debts as they apply to LF7
| Debt | LF7 consequence |
|---|---|
| R1 | TEST receipts; existing receipt-kind limits remain |
| R2 | F1's temporal cause appears only as native diagnostic detail |
| R3 | existing delegation limits remain |
| R4 | the 9 NOT_EXECUTABLE dispositions are absent from signed entries |
| R5 (new) | the Kotlin receipt's D04/D07 REJECT and the arm's completeness are superseded; no linked correction is possible |

F1 itself is not R2. R2 concerns representation; F1 concerns the validity of the registered execution conditions.

## Controls statement (corrected wording)
- The registered A1/A2 control runners were run fresh before execution: Kotlin holder 4, waltid 6, an SD-JWT library (held for disclosure) 7.
- The base C1-C3 controls were **not** freshly run. Their prospective historical result (A2, LF7-07) is incorporated.
- **Not all controls were freshly executed.**

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `af3458bd4135b55e70ebf8ad3c35074266a911c2a45d8f7c77efaa14760fec10`. No receipt or evidence file is altered.
