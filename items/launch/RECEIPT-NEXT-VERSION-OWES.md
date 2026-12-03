# What the next receipt version owes

Copyright Black Box Protocol. One list, kept at 45's request (review of LF2 A9), so the next receipt schema version closes these together. Each entry is a distinction the signed receipt bytes cannot express today, with the workaround now in force. Nothing here changes a current receipt. Adding a line here is not a schema change; only a new SCHEMA.cddl version with tests closes one.

| # | Distinction the signed bytes cannot express | Where it was found | Workaround in force now | What a reader of the top-level outcome alone sees |
|---|---|---|---|---|
| R1 | Authoritative versus non-authoritative receipt | items/REPORT-OVERNIGHT-1.md B1: `receipt_kind` is a free `tstr` with no enumerated values (SCHEMA.cddl:135) | Non-authoritative decisions are not issued as authoritative receipts (see the options in that report) | A `receipt_kind` string with no defined meaning |
| R2 | The specific temporal reason behind a denial | packages/gate/tests/gate.test.ts:630: a temporal denial (counter regression against context) is reported as `VERIFICATION_FAILED` | The specific reason is visible in tests and logs, not in the signed outcome | `VERIFICATION_FAILED`, the same as any other verification failure |
| R3 | A fifth corpus-case outcome, DELEGATED_TO_CALLER | items/launch/LF2-PROCESS-ADAPTERS-PREREG.md, amendment A9 | Recorded as `NOT_SUPPORTED` with `rule=NORM-PROC-1.4c` in the signed detail; counted apart in summary.json | `NOT_SUPPORTED`; only the signed detail tells the two apart |
| R4 | NOT_EXECUTABLE (a case never invoked because the registered configuration cannot supply its input) | items/launch/LF7-JVM-ADAPTERS-PREREG.md A2, LF7-06 | NOT_EXECUTABLE cases are left out of the run's plan and listed in summary.json `notExecutable`; the receipt carries no entry for them | nothing: the receipt cannot distinguish "not executable" from "not in scope" |

Rule for every figure derived from receipts while any row is open: name the row next to the figure (for example, "R3: DELEGATED_TO_CALLER appears as NOT_SUPPORTED in the receipt; see rule=NORM-PROC-1.4c").

## R5: a receipt cannot reference a superseded receipt or carry a reviewer's normalization correction (LF7, Chair LF7-R01, 29 Nov)
**The gap.** BB-RECEIPT-1 (packages/referee/src/receipt.ts lines 28-49) has no field that links to an earlier receipt or to a ruling that supersedes its classifications, and `issueReceipt` passes no chain link.

**The case that exposed it.** The LF7 Kotlin receipt (run-1, 49E53098…6873) signs CF2-D04 and CF2-D07 as REJECT/MATCH. The Chair ruled both ERROR and the arm INCOMPLETE. The correction lives only in items/launch/results/lf7/RESULTS-AMENDMENT-1.md and is not signed.

**What the next version owes:** a linked corrective receipt, referencing the superseded receipt's hash and the ruling, or an equivalent signed supersession record.

## R6: a receipt that pins an absolute or host-specific interpreter path cannot be rechecked on a host lacking that path (45 condition 3, 30 Nov)
**Numbering note:** 45 asked for this entry as "R4". R4 and R5 are already taken (NOT_EXECUTABLE; superseded-receipt link), so it is entered as R6. The content is 45's.

**The gap:**
- The LF2 Python receipts pin plan components inside the run's interpreter environment, `py/venv/lib/python3.13/site-packages/sd_jwt/verifier.py` (and the venv layout around it).
- That path exists only in a POSIX python3.13 venv laid out exactly so.
- On any host without it (Windows, macOS with another Python, or an outsider's machine) the recheck can verify:
  - the signature;
  - every binding;
  - the derived judgment;
  - the corpus roots;
  - the remaining components.
- It cannot show those pinned files.
- It reports **INCOMPLETE** (exit 3), never PASS.
- **This is a receipt-FORMAT limitation, not a verification failure.** Cryptographic verification and environment-dependent component rechecking are different properties.

**Where it was found:**
- B8 and the public recheck: python-sd-jwt v2.1 and v2.3 are INCOMPLETE on the Windows host.
- The final Linux CI recheck in python3.13 (B12, step `recheck-linux-strict`) is the environment-matched check. Its result is recorded in the final packet.

**Workaround in force:**
- The INCOMPLETE status is recorded and accepted for this release (45).
- REPRODUCTION.md states the required layout.

**What the next version owes:** components pinned by content (package name, version and file hash inside the distribution), independent of the interpreter path. The alternative is a portable environment descriptor the recheck can reconstruct.

## R7: the original Python run's packages were not hash-pinned (45, B12 fix Amendment A1, 30 Nov)
**The gap:**
- The LF2 Python receipts pin `py/requirements.lock`, which holds exact versions but **no hashes**.
- The original run's packages were therefore never hash-verified.
- A receipt that pins a hash-less lock cannot show which distribution bytes were installed.

**Workaround in force:**
- The public kit installs from `requirements-hashed.lock`: the same versions, with every PyPI file hash, read from PyPI's index on 30 Nov.
- It asserts that each installed version equals the receipt-pinned one.
- It checks the receipt-pinned `sd_jwt/verifier.py` by sha256.
- **Public line:** "reproduction installs hash-verified packages at the versions the receipts pin; the original run's packages were not hash-pinned, recorded as debt."

**What the next version owes:** a hashed lock pinned by the receipt itself, recording the exact distribution file used per package.

## R8: string labels in the protected header need a COSE library's "unknown attributes" switch (interoperability finding; pycose check, 1 Dec)
45 asked for this to be recorded as R5. R5 was already in use (LF7, above), so it is numbered R8.
- **The finding:** every receipt's COSE_Sign1 protected header carries label `1` (alg) and seven **string** labels: `bundle_version`, `counter`, `issuer_id`, `key_version`, `nonce`, `stream_id`, `timestamp`. pycose 1.1.0 decodes the receipts only with `allow_unknown_attributes=True`; a strict COSE library needs that switch or an equivalent.
- **Evidence:** `items/launch/pycose-check/RESULT-1.md`. All 5 published receipts verify with the switch; a one-bit payload change and a wrong key are refused. The Owner's cloud run is kept as exploratory evidence.
- **Status:** an interoperability finding, not a verification failure. No receipt was changed.
- **What the next version owes:** registered or private-use integer labels (COSE allows negative private-use labels), or a documented header profile that independent verifiers can load.
