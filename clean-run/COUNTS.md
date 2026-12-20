# Recheck counts over all 34 published receipts

Command (from `packages/verify`):
`node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts` (no arguments → every
published receipt). Exit codes: `0` = all PASS; `3` = no FAIL but some INCOMPLETE;
`1` = any FAIL.

The release publishes 34 receipt rows. They are not 34 distinct receipts: five are
published in two folders each, so **34 rows = 29 distinct receipts**.

## Counts

| Stage | PASS | INCOMPLETE | FAIL | exit |
|---|---|---|---|---|
| Published files only (no comparison libraries present) | 0 | 34 | 0 | 3 |
| After the supplement — Windows | 4 | 30 | 0 | 3 |
| After the supplement — Linux and macOS with Python 3.13 | 8 | 26 | 0 | 3 |

Every row verifies its **signature** and **bindings** at every stage. Nothing is a
FAIL; the only thing absent from the published files is the comparison libraries, which
makes the affected rows INCOMPLETE (reason `COMPONENTS_NOT_ON_HOST`), never PASS.

These counts were observed in clean-environment tests using the stated configurations. The
Windows figure was re-measured on the published files of this release; the Linux and macOS
figure was observed in an earlier test and was not re-measured on these files. They are
reference observations, not outcomes promised on every machine, and are separate from
release-qualification evidence.

## What the supplement changes, and what it cannot (the whole picture, not shrunk)

The supplement provides three reference comparison libraries. Tracing all 34 rows:

- **Reach PASS once the supplement is present — 4 rows (2 distinct receipts):** the
  receipts whose library is the one this example uses (`@sd-jwt/core` 0.19.0). They PASS
  on Windows, Linux and macOS.
- **Reach PASS only on the POSIX python3.13 layout — 4 more rows (2 distinct receipts):**
  the receipts whose library is a Python package. The supplement installs it everywhere,
  but these receipts record its location as a **`python3.13`** path, so they complete
  (PASS) on Linux and macOS (which share that POSIX `lib/python3.13/site-packages`
  layout) and stay INCOMPLETE on Windows (`Lib\site-packages`, no `python3.13` dir). This
  is the whole reason the count is 8 on Linux and macOS and 4 on Windows.
- **One distinct receipt** has all its libraries present after the supplement but still
  stays INCOMPLETE, because part of its test input was deliberately withheld from the
  release — no comparison library can change that.
- **The large remainder cannot be completed from what v1.0.2 publishes.** Of the 34 rows,
  22 point at adapters (or, for two of them, a corpus) that this release does not publish:
  **20 rows** whose adapter is not public (rows 11–30; six of those also have a withheld
  corpus) **+ 2 rows** (the Auth0 mDL pair, 1 distinct receipt) whose adapter is present
  but whose corpus artifacts are withheld. A further **4 rows** are the W1e v1 runs, whose
  corpus is not shipped (reason `CORPUS_NOT_IN_RELEASE`). None of these can be completed
  from the published files; the supplement adds only the three reference adapters, not the
  unpublished ones.

### Does the supplement "fix" the result? Only a small part of it.

- By itself the supplement turns **2 of the 29 distinct receipts** green on Windows
  (4 of 34 rows) and **4 distinct receipts** green on Linux and macOS with Python 3.13
  (8 of 34 rows).
- It leaves one receipt INCOMPLETE for a withheld input even though its libraries then
  match, and it **cannot touch the receipts whose libraries are not published**.
- So most of the INCOMPLETE result is **not** a missing-tool problem, and the supplement
  does not make it go away. That is the honest state of the published release.

## Why "provisioned" is not the same as "PASS"

The supplement's install step self-checks that the three reference libraries install and
match their recorded versions — and it does. That is about the libraries installing
cleanly, not about receipts reaching PASS. Installing the libraries is necessary but far
from sufficient: afterwards only 2 distinct receipts PASS on Windows (4 on Linux and
macOS). Both statements are true at once and describe different steps.
