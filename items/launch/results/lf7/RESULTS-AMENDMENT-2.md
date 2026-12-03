# LF7 results, Amendment 2: the cause of LF7-F1 is corrected (Chair ruling, 1 Dec 2026)

Copyright Black Box Protocol. Amendment 1 (`RESULTS-AMENDMENT-1.md`) is **preserved unchanged**. This amendment supersedes only its stated **cause** for LF7-F1 / LF7-R03. Basis: `CORRECTION-NOTE-F1-FOR-THE-CHAIR.md` (commit 05aad6f0).

## Superseding text (the Chair's wording)
> "The temporal rejection arose from the comparator's default ±5-second acceptance window against the adapter-supplied reference time. The fixture's KB-JWT was issued 60 seconds earlier. The previously reported uncontrolled host-clock dependency was an incorrect causal attribution."

- **Cause, as recorded from today:** `LF7-F1: REGISTERED_WINDOW_CONFIGURATION_MISMATCH` (previously `UNCONTROLLED_HOST_CLOCK_DEPENDENCY`).
- **Status of the cause:** **source-derived, not experimentally reconfirmed.** No rerun was made. Route C's registered controls CTRL-KT-DEFAULT and CTRL-KT-HOSTCLOCK would reconfirm it once cleared and run.

## Source lines (45: every recorded cause cites its source line)
| # | What | Where |
|---|---|---|
| 1 | The KB-JWT `iat` check compares with the caller's range; no clock is read on that line | `eu/europa/ec/eudi/sdjwt/SdJwtVerifier.kt:263` (eudi-lib-jvm-sdjwt-kt 0.20.1 sources, SHA-256 `6ad26073a0585a7eff5dab6f432148c32903a4f1fc9de018867929ce61656ed2`) |
| 2 | The range is the caller's `issuedAt` ± `skew`, default 5 seconds | `SdJwtVerifier.kt:543-562` (default at `:547`) |
| 3 | The runner passed the corpus reference time (2026-01-02T00:00:00Z) as `fixtureClock` | `packages/referee/tools/lf7-run.ts:166` at commit 36e14f1e (the `fixture-manifest.json` line; `:169` since the process-isolation change of 1 Dec) |
| 4 | The adapter used it as the expected issue time, with no skew | `P1KotlinAdapterEd.kt:107` and `:118` (SHA-256 `ef3ff8ca24c631c6b6cd02ba0805a36d963b68c47783b9b6786b346861b2c24f`) |
| 5 | The fixtures' KB-JWT `iat` is 2026-01-01T23:59:00Z, 60 s earlier | `packages/referee/corpus/sdjwt-v2.3/context.json`, `kbIat` 1767311940 |
| 6 | `Clock.System` exists, but feeds the issuer-JWT `nbf`/`exp` check, not the KB `iat` check | `NimbusIntegration.kt:314`; `SdJwtVerifier.kt:631-646` |

## What stays exactly as recorded
All outcomes, the accounting, the receipt discrepancies, the INCOMPLETE status of run 1, the Chair's F2 ruling, every figure and every receipt. Only the stated cause changes.

## Carried-forward wording withdrawn
- The "host clock" attribution was repeated in `prereg-eu-comparators/COMPARATOR-PACKETS-DRAFT.md`, `KOTLIN-RERUN-ROUTE-A-PREREG.md` and `KOTLIN-RERUN-ROUTE-B-PREREG.md`.
- Those files are not edited. **This amendment supersedes that wording wherever it appears.**
- Route A's purpose (a guest clock) does not address the actual cause, as `KOTLIN-SOURCE-FINDINGS.md` already says.

## Count
45 notes this is the third wrong cause found by opening the source (after Rust F1 and Python C3-1). The rule extension in `items/launch/results/lf2/C3-4-EXTENSION-1.md` follows from it.
