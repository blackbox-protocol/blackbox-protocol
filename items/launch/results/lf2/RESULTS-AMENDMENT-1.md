# LF2 results, amendment 1 (after the Chair's review of d41cd26)

Copyright Black Box Protocol. The original observations, summaries, evidence and TEST receipts in this directory are unchanged. RESULTS.md is unchanged too. This file adds two classification checks the Chair asked for and the wording the Chair asked to tighten. Where a figure changes, both the recorded and the corrected figure are shown.

## F1: Rust the disclosure-decoding function does not check `_sd_alg` (classification correction)
Evidence: a Rust SD-JWT library (held for disclosure) (registry checksum withheld), source as installed:
- the library's main source file (identifying hash withheld), lines 174-185: the disclosure-decoding function hashes each Disclosure with the given hasher and calls the decoder. It never reads `_sd_alg`.
- The same file, lines 164-170 and 217-224: the `_sd_alg`-to-hasher check exists, but only in the library's presentation-building operation (a hasher error). The LF2 adapter does not call that operation (A4: native operation the library's parse function, then its disclosure-decoding function).
- the library's decoder source file (identifying hash withheld), lines 30-41: the decoder removes `_sd_alg` from the output and does not compare it.
So the frozen A6 mapping wrongly listed SD_ALG as AVAILABLE for a Rust SD-JWT library (held for disclosure). The check exists in the crate, but in an operation this adapter does not call. That is the NOT_SUPPORTED case: the check is not exercised. It is not an enforcement failure.
The correction covers **both** cases that require SD_ALG, not only the one the Chair named. CF2-H01 (REJECT) and CF2-H02 (ACCEPT) both list SD_ALG in LF2-CASE-CHECKS.json.

| a Rust SD-JWT library (held for disclosure), v2.3 | recorded (signed) | corrected |
|---|---|---|
| CF2-H01 | ACCEPT (graded, mismatch) | NOT_SUPPORTED (native ACCEPT; check:SD_ALG not exercised by the disclosure-decoding function) |
| CF2-H02 | ACCEPT (graded, match) | NOT_SUPPORTED (native ACCEPT; same reason) |
| totals | graded 9, matching 7, not supported 3 | graded 7, matching 6, not supported 5 |

The Chair's estimate (7 of 8) counted only H01. H02 needs the same check, so it moves too.
The same question was asked of the other three adapters, because all of them list SD_ALG as AVAILABLE. Each is a full VERIFIER whose native operation is the library's verify call, and processing `_sd_alg` is part of that verification step (RFC 9901 Section 7.1). So under the A6 rule ("needs nothing beyond the verification step being enabled"), it stays AVAILABLE, and a library that does not refuse an unknown value fails the case. No change for sd-jwt-js, sd-jwt-js-latest or python-sd-jwt.
The mapping file stays frozen. The correction is recorded here, and the runner rule is unchanged. Before any further run, LF2-CASE-CHECKS.json will be replaced by a new version (v2), with its own hash, that moves SD_ALG to UNAVAILABLE for a Rust SD-JWT library (held for disclosure) and gives the reason above.

## F2: issuer-side faults are classified by ROLE first (confirmed; regression test added)
The rule that produced the v2.1 results checks the role before the reason label. A fault is NOT_SUPPORTED (4b) only when **every** fault has role `holder` and reason HOLDER_KEY_ABSENT or KEY_TYPE_OUTSIDE_PROFILE. Anything with role `issuer` is 5b ERROR. The rule is now a pure function, packages/referee/src/lf2-faults.ts, used by the runner with identical behaviour. tests/lf2-faults.test.ts adds two regression tests. LF2-F2-01: identical labels in issuer and holder roles classify differently (5b vs 4b), and so do mixed sets. LF2-F2-02: the committed v2.1 adapter lines carry only issuer-role faults, the function gives 5b, and the signed summaries record ERROR by NORM-PROC-1.5b. So the v2.1 ERROR classifications stand. The label is still a naming slip: an issuer-side absent key is reported as HOLDER_KEY_ABSENT. Before KB-v1, the adapters will report KEY_ABSENT with the role carrying the meaning (A9, to be registered).

## Wording, as the Chair tightened it (replaces the plain-words section of RESULTS.md for any public use)
- @sd-jwt/core 0.25.1: all 11 eligible v2.3 cases matched their expectations; one more case (CF2-V01) was NOT_SUPPORTED.
- @sd-jwt/core 0.19.0 vs 0.25.1: the two versions differed on four registered Disclosure-structure cases (CF2-D01, D02, D04, D07): 0.19.0 returned ACCEPT and 0.25.1 returned REJECT. That the GHSA-f9j6-8p6x-r9j6 fix caused the difference is NOT established.
- 0.19.0 on CF2-H01: the call produced a Node cryptographic-backend error ("Digest method not supported"), not a classified library-native rejection. INCONCLUSIVE.
- Python sd-jwt 0.10.4: returned ACCEPT on six cases registered REJECT (CF2-D01, D02, D04, D06, D07, H01) and REJECT on CF2-J01. A Python REJECT is weaker evidence than a typed JS exception.
- a Rust SD-JWT library (held for disclosure): its limited parse-and-disclose operation returned REJECT on CF2-D01, D04, D06 and D07 and ACCEPT on D02. Issuer signature verification and `_sd_alg` checking were not exercised (corrected figures: 6 of 7 graded cases matched).
- v2.1: all three cases were ineligible for every adapter before the run. The JS and Python runs also hit adapter/configuration errors, because the corpus carries no out-of-band issuer key. No v2.1 grade, positive or negative, exists.
- TEST receipts show the signed integrity of the recorded run evidence under the test key. They do not show that any library correctly implements RFC 9901.
- Publication of comparative grades: HOLD (Chair), pending review of this amendment.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `2fa304334f3fbd6a1a2b2770ca820d6b48866999f4d30a2123c191740a590657`. No receipt or evidence file is altered.
