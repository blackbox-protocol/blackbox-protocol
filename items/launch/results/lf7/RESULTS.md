# LF7 results: three JVM SD-JWT comparators on BBP-SDJWT-CORPUS-v2.3 (run-1; for results ratification)

Copyright Black Box Protocol. This is a results submission, not a ratification.

**Authority and method**
- Authorized by the Chair's ruling CLEAR FOR COMPARATOR EXECUTION (29 Nov), under LF7-JVM-ADAPTERS-PREREG.md: the base text plus A1, the A1 addendum and A2. File sha256 8B0B9C09…1D1D; it was unchanged from 1e87d96 at run time.
- Frozen mapping: items/launch/LF7-CASE-CHECKS.json, sha256 D6939A8B…6226.
- Runner: packages/referee/tools/lf7-run.ts, committed before the run (5987e1f, sha256 db6100fd…0d89).
- Evidence: items/launch/results/lf7/run-1/ in the private repository. In this release that folder publishes only summary.json (see the note at the end). The private folder holds:
  - provenance.json and artifacts-after.json;
  - controls/ and controls.*.stdout.txt;
  - views/ (public keys only);
  - for each arm: raw stdout/stderr, adapter-lines.json, evidence.json and receipt.cbor;
  - summary.json and run.log.
- No frozen expectation, mapping or capability was changed after the run. Every unexpected outcome is reported as observed.

## 1. Execution integrity
| Item | Result |
|---|---|
| Provenance gate (registration, case checks, 14 pinned artifacts) | passed before the run |
| Controls first (the registered A1/A2 runners, run fresh) | Kotlin holder 4: the decision was "Ed25519 cnf holder keys supported (R1 shown)". waltid 6/6 as registered. an SD-JWT library (held for disclosure) 7/7 as registered. No arm was stopped |
| Base-section controls C1-C3 (JVM-ED25519 run-controls.mjs) | **not rerun.** The runner has a fixed output folder that already exists, and it was not modified. Its prospective result is cited in A2 (LF7-07). A1 governs the control set |
| Artifact drift (every classpath entry hashed before and after) | none, on all 3 arms |
| Invocations | 36 (12 v2.3 cases × 3 arms). Every invoked case was conclusive. 0 ERROR, 0 TIMEOUT |
| NOT_EXECUTABLE | 9: CF2-V02, V03 and V04 (v2.1) × 3 arms. These were never invoked and have no native observation (LF7-06) |
| Run status | COMPLETE on all 3 arms |
| Memory | lowest observed free memory: 4,226 MB |
| TEST receipts (one per arm) | all three reverify (recheck valid). Kotlin 49E53098…6873, waltid EC729B86…BBA3, an SD-JWT library (held for disclosure) 05169212…0CE7 |

## 2. Per-case outcomes (expected / observed; native verdict in brackets where not graded)
| Case | Exp. | Kotlin | waltid | an SD-JWT library (held for disclosure) |
|---|---|---|---|---|
| CF2-D01 | REJECT | REJECT | **ACCEPT** | REJECT |
| CF2-D02 | REJECT | REJECT | **ACCEPT** | REJECT |
| CF2-D03 | ACCEPT | **REJECT** | **REJECT** | ACCEPT |
| CF2-D04 | REJECT | REJECT ‡ | REJECT | REJECT |
| CF2-D05 | ACCEPT | **REJECT** | ACCEPT | ACCEPT |
| CF2-D06 | REJECT | REJECT | REJECT | REJECT |
| CF2-D07 | REJECT | REJECT ‡ | **ACCEPT** | **ACCEPT** |
| CF2-H01 | REJECT | REJECT | **ACCEPT** (predicted) | REJECT |
| CF2-H02 | ACCEPT | **REJECT** | ACCEPT | ACCEPT |
| CF2-J01 | REJECT | REJECT † | REJECT † | NOT_SUPPORTED (ACCEPT) |
| CF2-K01 | REJECT | REJECT | NOT_SUPPORTED (ACCEPT) | NOT_SUPPORTED (ACCEPT) |
| CF2-V01 | REJECT | NOT_SUPPORTED (REJECT) | NOT_SUPPORTED (ACCEPT) | NOT_SUPPORTED (ACCEPT) |
| CF2-V02/V03/V04 (v2.1) | – | NOT_EXECUTABLE | NOT_EXECUTABLE | NOT_EXECUTABLE |

- † **CF2-J01:** outcome credit only (LF7-04). Kotlin's reason is InvalidJwt (a parse failure). waltid's is "Invalid SD-JWT format" at NATIVE_PARSE. Neither is evidence of an alg-none rule.
- ‡ See finding F2.

## 3. Accounting (the denominators are as registered)
| Measure | Kotlin | waltid | an SD-JWT library (held for disclosure) | Total |
|---|---|---|---|---|
| Eligible observations | 11 | 10 | 9 | 30 |
| Observed outcome agreement | 8 | 5 | 8 | **21/30** |
| Ordinary REJECT grading (matching / denominator) | 8/8 | 3/7 | 5/6 | **16/21** |
| ACCEPT cases (D03, D05, H02): failures | 3 (all) | 1 (D03) | 0 | 4/9 |
| H01/H02 pair | does not discriminate (H02 failed) | does not discriminate (as predicted) | **discriminates** | 1/3 |
| NOT_SUPPORTED (native kept) | 1 | 2 | 3 | 6 |
| NOT_EXECUTABLE | 3 | 3 | 3 | 9 |
| ERROR / TIMEOUT | 0 | 0 | 0 | 0 |

Pair discrimination is reported separately and is not added to any grading numerator. D03 and D05 are unpaired ACCEPT cases and earn no standalone enforcement credit.

## 4. Findings (reported, not reclassified)

**F1. Kotlin enforces a Key Binding `iat` window against the host system clock. This caused every Kotlin ACCEPT-case failure.**
- **What happened:**
  - D03, D05 and H02 were rejected with KeyBindingFailed / InvalidKeyBindingJwt "'iat' is not withing the acceptable time window" (library text).
  - V01 (NOT_SUPPORTED) shows the same native reason.
  - The corpus KB-JWT `iat` is 2026-01-01T23:59 (context kbIat 1767311940). The run took place on 2026-11-29, by the library's own `Clock.System`.
- **The registration was wrong on two points:**
  - Section 2 and section 6 say "No v2.x case is time-based". That is false for this arm.
  - KB_IAT_WINDOW was registered UNAVAILABLE ("system clock, no window option"). The library has no configurable window, but it does enforce one on the invoked path.
- **What is kept:** these outcomes are preserved as observed. The frozen mapping is not changed after the run, and the H02 failure means the Kotlin pair does not discriminate.
- **What it means for the Kotlin REJECTs:** the REJECT outcomes carry other native reasons (see F3), so they do not show the window. But this run cannot show what Kotlin would decide on those cases inside the window.
- **Not shown:** the width of the window.

**F2. Kotlin D04 and D07: rejection through JVM exception classes (attribution flagged for review).**
- **What happened:**
  - D04 was rejected with java.lang.IllegalStateException "Found array element disclosure … within _sd claim".
  - D07 was rejected with java.lang.IllegalArgumentException "Failed to embed disclosure with key family_name. Already present".
  - Both were raised at NATIVE_VERIFY. The adapter labels the reason NotASdJwtVerificationException.
- **Why they count as REJECT here:** the run maps them to REJECT by the cleared control runner's W1E-NORM-1 rule (an exception at NATIVE_VERIFY).
- **Why that is open:** A1 item 6 names `SdJwtVerificationException` as Kotlin's only native rejection class and lists no JVM-class rejection for Kotlin.
- **If the reviewers read A1 item 6 strictly:**
  - D04 and D07 become ERROR, and the Kotlin arm becomes INCOMPLETE;
  - Kotlin REJECT grading becomes 6/6 over 9 eligible observations.
- I have not applied either reading. It needs a ruling.

**F3. Diagnostic corroboration (messages are read, not graded).**
- **Kotlin:**
  - D01 and D02: InvalidDisclosures (a reserved `_sd` / `...` claim name);
  - D06: a disclosure array that is not 2 or 3 elements;
  - H01: UnsupportedHashingAlgorithm (bbp-test-unknown-alg);
  - K01: "JOSE header typ (type) JWT not allowed" (KB_TYP);
  - D04 and D07 as F2.
- **waltid:**
  - D04 and D06: "Invalid selective disclosure" at NATIVE_PARSE;
  - J01 as †;
  - D03 (an ACCEPT case) rejected with "Invalid selective disclosure". This is consistent with SDisclosure.parse accepting only 3-element disclosures (base section 4: "3 elements").
- **an SD-JWT library (held for disclosure):**
  - D01 and D02: the reserved claim name, via SDJWT.parse;
  - D04: "The digest of a disclosure for an array element is found in the '_sd' array";
  - D06: "Not a JSON array having 2 or 3 elements";
  - H01: "The hash algorithm 'bbp-test-unknown-alg' is not supported".

**F4. waltid graded mismatches.**
- **What happened:** D01, D02, D07 and H01 were ACCEPTed (REJECT expected).
  - waltid has no rule for reserved claim names (D01, D02) or duplicate claims (D07). The registration already said: "no claim-name rules: a wrong decision is graded".
  - **H01 ACCEPT confirms the registered prediction** (waltid ignores `_sd_alg`; A1 addendum). This is a characterization of wrong enforcement. Eligibility is unchanged.

**F5. an SD-JWT library (held for disclosure).**
- **D07 was ACCEPTed:** a duplicate claim name was not rejected.
- **The H01/H02 pair discriminates,** consistent with the SD_ALG characterization controls.
- **Scope:** an ACCEPT by an SD-JWT library (held for disclosure) means only "parsed and decoded" (R3).

## 5. Receipt debts
- **R4:** the 9 NOT_EXECUTABLE entries are absent from the receipts' plans. Their classification exists only in this record and in summary.json, never as signed evidence.
- **R2:** F1's temporal cause (the library's KB `iat` window) appears only as the native reason in evidence detail. No receipt field names a temporal reason.
- **R1 and R3:** these are TEST receipts, not authoritative ones. Nothing was delegated to the caller.

## 6. Scope
- Each arm is one library's path. The arms are not a comparison, and no ranking is drawn.
- Black Box wrote the corpus, using TEST keys. The receipts are signed with the labelled TEST key.
- A matching REJECT is not shown to be for the registered reason. The binary-to-source correspondence is NOT SHOWN.
- No public claim follows from this run.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `462149c09f5bbb84cb04793831e91699eac77a475c627881da654ad6945d2d00`. No receipt or evidence file is altered. **Release v1.0 note (Chair ruling GAP-AUDIT G1, 2 Dec 2026):** the walt.id arm of this run is outside the v1.0 published totals. Its signed evidence pins components by local file paths (local environment identifiers), so neither its receipt nor its evidence can be published unchanged, and the walt.id rows above cannot be verified from this release. No arm's receipt or evidence from this run is published.
