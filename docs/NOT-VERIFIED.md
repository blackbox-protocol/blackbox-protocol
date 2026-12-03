# What we have not verified

Copyright Black Box Protocol. These figures are not a conformance rating. Each run is one library's path, at one version, in one configuration. Black Box wrote every corpus. Receipts are signed with a labelled TEST key. A matching REJECT is not shown to be for the registered reason; library messages are read, not graded.

## 1. Cases not graded, per run (from each run's summary.json; reasons in that run's RESULTS.md)
| Run | Library | Corpus | NOT_SUPPORTED | NOT EXECUTABLE / inconclusive |
|---|---|---|---|---|
| kb1/python-sd-jwt | sd-jwt 0.10.4 (Python) | KB-v1 | all 16 (KB-C01, C02, KB-01 to KB-14) | |
| kb1/a Rust SD-JWT library (held for disclosure) | a Rust SD-JWT library (held for disclosure) (Rust) | KB-v1 | all 16 | |
| kb1/sd-jwt-js | @sd-jwt/core 0.19.0 | KB-v1 | KB-07, KB-08, KB-10 | |
| kb1/sd-jwt-js-latest | @sd-jwt/core 0.25.1 | KB-v1 | none | |
| lf2/* v2.1 (js, js-latest, python) | | SD-JWT v2.1 | | 3 each: CF2-V02, V03, V04 NOT EXECUTABLE (the issuer key is expected from issuer metadata; the registered configuration supplies it out of band) |
| lf2/a Rust SD-JWT library (held for disclosure)-v2.1 | | SD-JWT v2.1 | CF2-V02, V03, V04 | |
| lf2/python-sd-jwt-v2.3 | | SD-JWT v2.3 | CF2-K01, CF2-V01 | |
| lf2/a Rust SD-JWT library (held for disclosure)-v2.3 | | SD-JWT v2.3 | CF2-J01, CF2-K01, CF2-V01 | |
| lf2/sd-jwt-js-v2.3 | | SD-JWT v2.3 | CF2-V01 | 1 inconclusive (see RESULTS) |
| lf2/sd-jwt-js-latest-v2.3 | | SD-JWT v2.3 | CF2-V01 | |
| lf3/oid4vp-dcql | dcql 5.0.1 | OID4VP DCQL v1 | RESP-17 | |
| lf3/oid4vp-openid4vc | @openid4vc/openid4vp 0.11.0 | OID4VP DCQL v1 | 28: Q-C01, Q-01 to Q-12, RESP-C01, RESP-03 to RESP-16 | |
| lf4/tsl-sdjwt-vc | @sd-jwt/sd-jwt-vc 0.25.1 | TSL-JWT v1 | TSL-12 | |
| lf5/tsl-owf-cwt | @owf/token-status-list 0.9.0 | TSL-CWT v1 | none | |
| lf6/vci-openid4vc | @openid4vc/openid4vci 0.11.0 | OID4VCI proofs v1 | P-12 (the invoked operation does not consume the issuer's algorithm restriction) | |
| lf7/run-1 (JVM; results NOT CLEAR, amendment 1 submitted) | EUDI Kotlin 0.20.1 | SD-JWT v2.3 / v2.1 | CF2-V01 | **INCOMPLETE**: D04, D07 are ERROR (JVM-class rejections not registered for Kotlin); v2.1: CF2-V02-V04 NOT EXECUTABLE; **D03, D05, H02 rejected by the library's own KB-JWT iat window against the host clock (LF7-F1, UNCONTROLLED_HOST_CLOCK_DEPENDENCY)** |
| lf7/run-1 | waltid (3167007f) | SD-JWT v2.3 / v2.1 | CF2-K01, CF2-V01 | v2.1: 3 NOT EXECUTABLE |
| lf7/run-1 | an SD-JWT library (held for disclosure) | SD-JWT v2.3 / v2.1 | CF2-J01, CF2-K01, CF2-V01 | v2.1: 3 NOT EXECUTABLE |

- **Not on the list:** a case graded with a mismatch is not "not verified". It is a graded result, shown in RESULTS.md.
- **R3, until closed:** DELEGATED_TO_CALLER appears as NOT_SUPPORTED in the receipt; see rule=NORM-PROC-1.4c.

## 2. Receipt debts (items/launch/RECEIPT-NEXT-VERSION-OWES.md)
- **R1:** authoritative versus non-authoritative receipt; `receipt_kind` has no defined values.
- **R2:** the specific temporal reason behind a denial is reported as VERIFICATION_FAILED.
- **R3:** DELEGATED_TO_CALLER is recorded as NOT_SUPPORTED (rule NORM-PROC-1.4c in the signed detail).
- **R4:** NOT_EXECUTABLE entries have no receipt test entry; their classification lives only in the execution record.
- **R5:** a receipt cannot reference a superseded receipt. The LF7 Kotlin receipt signs D04/D07 as REJECT; the Chair ruled them ERROR (unsigned correction in results/lf7/RESULTS-AMENDMENT-1.md).

## 3. Blocked or limited
- **mdoc:**
  - ISO/IEC 18013-5 issuer data authentication corpus registered (13 cases). Its expectations come from the public law.resource.org copy; **equivalence with ISO's own text (ANSI IBR copy) is not confirmed**.
  - ISO/IEC 18013-7 (internet retrieval, wallet invocation) is BLOCKED: no case.
- **Corpora built but not yet run by any comparator:** HAIP v2, PID, QEAA, PuB-EAA, EAA, RP access certificates (all variants), WRPRC, WRP identifiers, LoTE v2, mdoc, OpenID4VP KB binding, KB-v2.
- **Gate (not the referee):**
  - durability of the trust-state store is SHOWN only as process-crash consistency on a Linux host; power-loss durability is NOT SHOWN;
  - evaluate_gate is held (Owner ruling of 25 Nov).

## 4. Per-arm limits printed with every figure
- **Adapter-performed parts are not credited to the library:**
  - signature computation in injected callbacks (LF4, LF5, LF6);
  - the status-list retrieval and status-issuer trust (LF5);
  - the proof loop over proofs.jwt (LF6);
  - payload glue (an SD-JWT library (held for disclosure)).
- **Profile-policy cases** (Black Box profiles, not the specification): an outcome on them is a disagreement with the profile, never a defect.
- **Time windows** differ between libraries and profiles where stated (for example LF6: 360 s library, 300 s profile). No graded case exercises the difference.
- **Re-check status** (RECHECK-1): 4 LF2 JS runs FAIL the component re-hash in this clone, and 6 runs are INCOMPLETE because a Linux-built venv or binary is not on the Windows host (docs/RECHECK.md).

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `f8b46cffdff594dc92254cbca938c46337f4f5c5e30b547d70156f756539d005`. No receipt or evidence file is altered.
