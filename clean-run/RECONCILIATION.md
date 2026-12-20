# Receipt-by-receipt reconciliation — all 34 published rows, per OS, after `kit:install`

Source: `recheck` over all published receipts. Result lines:
**Linux and macOS "34 receipt(s) checked: 8 PASS, 26 INCOMPLETE, 0 FAIL"** (exit 3);
**Windows "34 receipt(s) checked: 4 PASS, 30 INCOMPLETE, 0 FAIL"** (exit 3). The release
publishes **34 rows = 29 distinct receipts** (5 receipts appear in two folders). macOS shares
the Linux POSIX `python3.13` layout, so it matches Linux at 8 PASS; the 8-vs-4 split is
Windows-only, a filesystem-path artifact of the two Python receipts — not a defect. In the table, the "Windows" column notes
the four rows (3, 4, 7, 8 — the Python receipts) that are PASS on Linux/macOS but INCOMPLETE
on Windows; every other row has the same status on all three OSes.

| # | run | status | reason category | note |
|---|---|---|---|---|
| 1 | repro/results/sd-jwt-js-v2.1 | PASS | all 4 components match | dup of row 18 |
| 2 | repro/results/sd-jwt-js-v2.3 | PASS | all 4 components match | worked-example receipt `0c50c7c8…` |
| 3 | repro/results/python-sd-jwt-v2.1 | PASS (Linux/macOS) · **INCOMPLETE on Windows** | all 3 components match on POSIX; python3.13 path not on host on Windows | Python; dup |
| 4 | repro/results/python-sd-jwt-v2.3 | PASS (Linux/macOS) · **INCOMPLETE on Windows** | all 3 components match on POSIX; python3.13 path not on host on Windows | Python; dup |
| 5 | lf2/sd-jwt-js-v2.1 | PASS | all 4 components match | distinct |
| 6 | lf2/sd-jwt-js-v2.3 | PASS | all 4 components match | distinct |
| 7 | lf2/python-sd-jwt-v2.1 | PASS (Linux/macOS) · **INCOMPLETE on Windows** | all 3 components match on POSIX; python3.13 path not on host on Windows | Python; distinct |
| 8 | lf2/python-sd-jwt-v2.3 | PASS (Linux/macOS) · **INCOMPLETE on Windows** | all 3 components match on POSIX; python3.13 path not on host on Windows | Python; distinct |
| 9 | repro/results/auth0-mdl-run-2 | INCOMPLETE | CORPUS_ARTIFACTS_WITHHELD (all 9 components MATCH) | adapter present; dup of row 10 |
| 10 | lf8/auth0-mdl-run-2 | INCOMPLETE | CORPUS_ARTIFACTS_WITHHELD (all 9 components MATCH) | adapter present; same receipt `a154465d…` |
| 11 | kb1/python-sd-jwt | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/3) | adapter not public |
| 12 | kb1/sd-jwt-js | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/4) | adapter not public |
| 13 | kb1/sd-jwt-js-latest | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/4) | adapter not public |
| 14 | lf2/sd-jwt-js-latest-v2.1 | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/4) | "latest" adapter not public |
| 15 | lf2/sd-jwt-js-latest-v2.3 | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/4) | "latest" adapter not public |
| 16 | lf3/oid4vp-dcql | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/4) | adapter not public |
| 17 | lf3/oid4vp-openid4vc | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/4) | adapter not public |
| 18 | lf4/tsl-sdjwt-vc | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/7) | adapter not public |
| 19 | lf5/tsl-owf-cwt | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/7) | adapter not public |
| 20 | lf6/vci-openid4vc | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/8) | adapter not public |
| 21 | lf7-route-c/run-1 | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/22) | adapter not public |
| 22 | lf10/run-2 | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/3) | VC-K (Kotlin) adapter not public |
| 23 | lf11/run-2 | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/3) | Multipaz (Kotlin) adapter not public |
| 24 | lf12/run-3 | INCOMPLETE | COMPONENTS_NOT_ON_HOST (0/1) | Rust adapter not public |
| 25 | lf8/isomdl | INCOMPLETE | COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD (0/3) | adapter not public |
| 26 | lf8/isomdl-v2 | INCOMPLETE | COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD (0/3) | adapter not public |
| 27 | lf8/owf-mdoc | INCOMPLETE | COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD (0/7) | adapter not public |
| 28 | lf8/py-mdoc-cbor | INCOMPLETE | COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD (0/2) | adapter not public |
| 29 | lf9/run-2 | INCOMPLETE | COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD (0/1) | EUDI REST adapter not public |
| 30 | dss-launch/run-1 | INCOMPLETE | COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD (0/32) | EU DSS adapter not public |
| 31 | w1e-v1/sd-jwt-js-latest | INCOMPLETE | CORPUS_NOT_IN_RELEASE (+components 0/3) | corpus W1e-SDJWT-CORPUS-v1 not shipped |
| 32 | w1e-v1-am1/python-sd-jwt | INCOMPLETE | CORPUS_NOT_IN_RELEASE (+components 0/15) | corpus not shipped |
| 33 | w1e-v1-am1/sd-jwt-js | INCOMPLETE | CORPUS_NOT_IN_RELEASE (+components 0/14) | corpus not shipped |
| 34 | w1e-v1-am1/sd-jwt-js-latest | INCOMPLETE | CORPUS_NOT_IN_RELEASE (+components 0/15) | corpus not shipped |

## Reconciliation of the 26 INCOMPLETE (Linux) = 22 + 4

- **22 rows cannot be completed from the published files:**
  - 14 rows pure `COMPONENTS_NOT_ON_HOST` (rows 11–24) — adapter not public;
  - 6 rows `COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD` (rows 25–30) — adapter not public *and* corpus withheld;
  - 2 rows `CORPUS_ARTIFACTS_WITHHELD` only, all components matched (rows 9–10, the Auth0 pair = 1 distinct receipt) — the closest to passable: it would complete if the withheld corpus shipped.
  - (14 + 6 = 20 rows whose adapter is not public; + 2 Auth0 corpus-only rows = 22.)
- **The other 4 rows** are rows 31–34, the four W1e runs, reason `CORPUS_NOT_IN_RELEASE`.
- **8 PASS (rows 1–8) = 4 distinct receipts**, each in two folders.

## Reconciliation of Windows: 4 PASS / 30 INCOMPLETE = 4 + 4 + 22 + 4

On Windows the same two Python receipts (rows 3, 4, 7, 8) are INCOMPLETE, not PASS,
because they pin a POSIX `python3.13` path that the Windows venv layout
(`Lib\site-packages`) does not have — `COMPONENTS_NOT_ON_HOST`. Nothing else changes.

- **4 PASS (rows 1, 2, 5, 6) = 2 distinct JS receipts**, each in two folders (the
  `@sd-jwt/core` 0.19.0 receipts; they PASS on all three OSes).
- **30 INCOMPLETE** =
  - **4 rows** (3, 4, 7, 8) Python, `COMPONENTS_NOT_ON_HOST` — PASS on Linux/macOS only;
  - **20 rows** (11–30) whose adapter is not public (14 pure `COMPONENTS_NOT_ON_HOST`,
    rows 11–24; 6 `COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD`, rows 25–30);
  - **2 rows** (9–10, the Auth0 pair = 1 distinct receipt) `CORPUS_ARTIFACTS_WITHHELD`,
    all components matched;
  - **4 rows** (31–34, the W1e v1 runs) `CORPUS_NOT_IN_RELEASE`.
  - (4 + 20 + 2 + 4 = 30.)

Every one of the 34 rows is accounted for on every OS, and every INCOMPLETE group carries
a registered reason: `COMPONENTS_NOT_ON_HOST`, `CORPUS_ARTIFACTS_WITHHELD`,
`COMPONENTS_NOT_ON_HOST + CORPUS_ARTIFACTS_WITHHELD`, or `CORPUS_NOT_IN_RELEASE` (the four
W1e rows). No row is unexplained, and there is no FAIL on any OS.
