# SD-JWT example — clean-machine (fresh-computer) verification bundle

This folder is a self-contained, independent-reader test of the SD-JWT example.
It carries only public-derived example files and a CI workflow that re-runs the
example on fresh, empty machines.

## What the workflow does

`.github/workflows/fresh-computer-test.yml` runs on a fresh **ubuntu** runner
(Python 3.13) and a fresh **windows** runner. On each it:

1. Clones the PUBLIC repo at tag **v1.0.2** (commit `<v1.0.2 tag commit — set at publish>`) from
   `https://github.com/blackbox-protocol/blackbox-protocol` and verifies the commit.
2. Installs the workspace, then applies the supplement exactly as `EXAMPLE-README.md`
   describes (`npm run kit:install`, a public download — no secrets, no tokens).
3. Runs the documented commands exactly and captures each output + exit code,
   including the CF2-K01 value-edit tamper (must FAIL for the named reason) and the
   whitespace-only control (must PASS by design).
4. Compares every result to the expected values with `verify-clean-run.mjs`
   (OS-aware: Linux/Python 3.13 reaches more PASS than Windows), and asserts the tamper's
   named reason (`plan hash … does not match pin`).
5. Uploads all captured logs as a build artifact.

A mismatch makes the job fail. Failures are reported, never hidden.

## Results (the workflow runs 18 checks on each runner; the results on the final v1.0.2 bytes are to be captured by the v1.0.2 qualification run and the Owner's clean run)

| Check | Linux (Py 3.13) | Windows |
|---|---|---|
| published-files-only single recheck | INCOMPLETE, exit 3 | INCOMPLETE, exit 3 |
| full recheck, published files only | 0 PASS / 34 INCOMPLETE, exit 3 | 0 / 34, exit 3 |
| single recheck after the supplement | PASS, exit 0 | PASS, exit 0 |
| full recheck after the supplement | 8 PASS / 26 INCOMPLETE, exit 3 | 4 PASS / 30 INCOMPLETE, exit 3 |
| value-edit tamper (case CF2-K01 REJECT→ACCEPT) | FAIL, exit 1, `plan hash … does not match pin` | FAIL, exit 1, `plan hash … does not match pin` |
| whitespace-only control (append a space) | PASS, exit 0 (by design) | PASS, exit 0 (by design) |
| case CF2-K01 (REJECT) / CF2-D05 (ACCEPT case) | match / match | match / match |

The Linux/Windows difference (8 vs 4) is two Python receipts whose recorded location is a
`python3.13` path; they complete on Linux and macOS (which share the POSIX
`lib/python3.13/site-packages` layout) but not on Windows (`Lib\site-packages`). macOS
therefore groups with Linux at 8 PASS; this workflow runs only the ubuntu and windows
runners. The Linux and macOS figure was observed in an earlier test and was not re-measured on the published files of this release.

## Files

- `EXAMPLE-README.md` — the worked example (start here).
- `COUNTS.md` — the full-set counts and what the supplement can and cannot change.
- `supplement/` — what the supplement is, and the hashes to check `@sd-jwt/core` 0.19.0
  against (in v1.0.2 the supplement record is signed with the release; the library bytes
  are fetched from npm, not bundled, and are not covered by the signature).
- `verify-clean-run.mjs` — the OS-aware checker the workflow runs.
