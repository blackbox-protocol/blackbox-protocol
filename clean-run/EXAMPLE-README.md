Prerequisites: a fresh checkout of the release at tag v1.0.2 (commit `<v1.0.2 tag commit — set at publish>`); Node.js 22.x and pnpm 9 (via `corepack`); for the supplement step also npm and Python 3 (the reference platforms are Linux and macOS with Python 3.13).
Expected exit codes: published files alone `3` (nothing conclusive); after the supplement `0` for the one example receipt and `3` for the full set; tampered evidence `1`; whitespace-only change `0` (by design — see section 3).

# One worked SD-JWT example an independent reader can check today

**The question this answers:** opening only the published v1.0.2 release, which
claims can an independent reader verify today, which can they not, and why?

**Scope of this example.** These capabilities were exercised in private tests. Their
implementations and supporting evidence are not included in this release and cannot be
independently checked from it:

| Capability | In this public release? |
|---|---|
| Signed append-only transparency log with an independent witness | private — not in this release |
| Hash-chained decisions | private — not in this release |
| A verifier that re-derives verdicts | private — not in this release |
| Three checker implementations on two signature libraries agreeing | private — not in this release |
| Replay refusal | private — not in this release |
| Reproducible build | private — not in this release |
| A single command that runs green on three operating systems | private — not in this release |

Being exercised in a private test is **not** the same as being demonstrated here, and this release does
not let you check any of the above. What an independent reader **can** check today, from the
published files alone, is public: each receipt's **signature**, its **hash bindings**, the
**frozen inputs and their registered expectations**, and the receipt recheck's **recorded
verdict**. The transparency log is **not in this release**, so tampering with one of its
entries or a chain link is a private-system check this example does not cover; the tamper
check here (section 3) covers a receipt's own evidence only.

**Short answer, in numbers you can reproduce (see the commands below):**

| Running the release's own `recheck` tool over all 34 published receipts | PASS | INCOMPLETE | FAIL |
|---|---|---|---|
| From the published files alone | **0** | 34 | 0 |
| After adding the supplement, on Windows | **4** | 30 | 0 |
| After adding the supplement, on Linux and macOS with Python 3.13 | **8** | 26 | 0 |

- **0 of 34** reach PASS from the published files alone — not because anything is
  wrong, but because the libraries the receipts point at are not shipped, so the tool
  cannot finish the check and reports INCOMPLETE (never a silent PASS).
- The supplement (fetched by the release's own `kit:install` step) raises that to **4 on
  Windows and 8 on Linux and macOS with Python 3.13**. The difference is two Python
  receipts whose recorded location is a `python3.13` path; they complete on Linux and
  macOS (which share that POSIX layout) but not on Windows.
- The **large remainder cannot reach PASS using currently published materials**, because
  the adapters those receipts point at are not in this release.

So an independent reader can check, today, from the published files: the signatures,
the internal bindings, and the frozen test inputs and their recorded expectations.
What they cannot check from the published files alone is any receipt whose comparison
library is absent. The rest of this page shows exactly that, on one receipt.

### What needs a download, and what does not

- **Section 1 is the read-only, public-files-only check.** It is a single `recheck`
  command that needs **no download**: it checks each receipt's signature, that every
  signed binding re-derives from `evidence.json`, which pinned components are available
  on the host, and the recorded verdict — all from the published files alone. This is the
  honest answer to "what can a reader with only the published files check?": the four
  things above, and nothing that requires the absent libraries.
- **Sections 2 and 5 need a download.** `kit:install` fetches the three reference
  comparison libraries from public package registries. Only after that can the component
  re-hash run for the receipts whose library is one of those three. Anything shown after
  section 1 that reaches PASS required that download, and the text says so where it does.

### Terms used here (defined once)

- **Receipt** — a signed record (`receipt.cbor`) of one test run: what was tested, the
  inputs, and the outcome.
- **Binding** — a value inside the receipt that is the hash of another file, so the
  receipt is tied to that exact file.
- **Corpus** — the frozen set of test inputs and their registered expected outcomes.
- **recheck** — the release's tool that re-verifies a receipt offline.
- **PASS / INCOMPLETE / FAIL** — recheck's three results: everything re-verified; a
  needed input was absent so the check could not finish; or something that was present
  did not match (a real mismatch).
- **Component** — a library file a receipt points at; recheck re-hashes it and compares
  to the receipt's recorded hash.
- **TEST keys** — demonstration signing keys published with the release; anyone has them.
- **Supplement** — the three reference comparison libraries, fetched from public package
  registries by the release's own `kit:install` step. In v1.0.2 the supplement **record**
  (`packages/repro/SUPPLEMENT.md`, with the pinned fingerprints) is part of the signed
  release; only the fetched third-party **library bytes** stay outside the signature,
  trusted through each public package's own integrity.

## The receipt and the two cases

The published run under `packages/repro/results/sd-jwt-js-v2.3` is a single signed
receipt (`receipt.cbor`, sha256 `0c50c7c8…`) that **covers the whole 12-case run, not
one case**. Library under test: `@sd-jwt/core` 0.19.0. Its `summary.json` records
`runStatus: INCOMPLETE`, 10 graded, 6 matching their registered expectation, 1
inconclusive (CF2-H01) and 1 not-supported (CF2-V01). Two cases are easy to read:

- **CF2-K01 — a REJECT whose recorded outcome matched its registered expectation.**
  Registered `expected: REJECT` (single ground: the key-binding JWT's `typ` header is
  not `kb+jwt`, RFC 9901 §7.3 step 5.d). Recorded `observed: REJECT`. A match. This is
  the case the tamper check in section 3 edits.
- **CF2-D05 — an ACCEPT case (a positive case), not a control.** Registered
  `expected: ACCEPT` (a valid recursive Disclosure, RFC 9901 §7.1 step 3.c.ii.5).
  Recorded `observed: ACCEPT`. Present in both
  `packages/referee/corpus/sdjwt-v2.3/EXPECTATIONS.json` and the run's `summary.json`.

Why a positive case matters: with only REJECT cases, a broken library that rejects
everything would look identical to a correct one. CF2-D05 is the kind of case such a
reject-everything library would get wrong. CF2-D05 is a normal graded corpus case — a
positive example — **not** a matched control and **not** the control-gate case that
explains why any case is rejected. The runner's control-gate cases are the separate
`CTRL-*` cases under `results/*/controls/` — `CTRL-GOOD`, `CTRL-BAD-SIG`,
`CTRL-BAD-PARSE`, `CTRL-ADAPTER-FAULT`, `CTRL-KEY-OUTSIDE-PROFILE`.

## 1) Verify from the published files ALONE  → INCOMPLETE, exit 3

This is the read-only, no-download check (one command):

```
corepack pnpm install --frozen-lockfile
cd packages/verify
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts ../repro/results/sd-jwt-js-v2.3
```

Prints (paths shown with forward slashes; separators differ by OS):

```
repro/results/sd-jwt-js-v2.3 | INCOMPLETE | COMPONENTS_NOT_ON_HOST: signature + bindings + derived judgment ok; adapter components not on this host: 2/4 MATCH; NOT SHOWN: js/node_modules/@sd-jwt/core/dist/index.mjs, js/node_modules/@sd-jwt/core/package.json; ... 12 tests; receipt sha256 0c50c7c8d22a2695
1 receipt(s) checked: 0 PASS, 1 INCOMPLETE, 0 FAIL
```

From the published files a reader CAN check, with no extra downloads: the receipt's
**signature** under the published TEST keys; that every **binding** re-derives from
`evidence.json`; the **recorded verdict** (the derived judgment); and that the **corpus**
inputs and registered expectations re-derive from their frozen files (so CF2-K01 is
registered REJECT and CF2-D05 is registered ACCEPT). What a reader CANNOT check here: the
comparison library (`@sd-jwt/core`) is not in the release, so the component re-hash cannot
run and the status is INCOMPLETE. (`pnpm install --frozen-lockfile` installs the
workspace's own dev tooling from the committed lockfile; it does **not** fetch any
comparison library — that is the separate `kit:install` download in section 2.)

## 2) Add the supplement, then verify  → PASS, exit 0  (needs a download)

The supplement (see `supplement/`; in v1.0.2 its record is signed with the release,
while the fetched library bytes are not) is the release's own step fetching the pinned
`@sd-jwt/core` 0.19.0 from the public registry:

```
cd packages/repro
npm run kit:install
cd ../verify
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts ../repro/results/sd-jwt-js-v2.3
```

Prints:

```
repro/results/sd-jwt-js-v2.3 | PASS | signature + bindings + derived judgment + all 4 components MATCH; ... 12 tests; receipt sha256 0c50c7c8d22a2695
1 receipt(s) checked: 1 PASS, 0 INCOMPLETE, 0 FAIL
```

Now the component re-hash also runs and the four pinned library files match their
recorded hashes. That is the only added step that turns this one receipt green, and it
required the `kit:install` download.

## 3) Tamper check — change case CF2-K01's recorded value  → FAIL, exit 1

Run this from `packages/verify`. Copy the run folder to a throwaway location **outside the
repository**, change the recorded value of **case CF2-K01** inside its `evidence.json` (its
recorded `REJECT` becomes `ACCEPT`), then recheck the copy against the release's own trust,
corpus and component folders. The edit is anchored to the string `"id": "CF2-K01"` so it
changes that case specifically, not merely the earliest `REJECT` string in the file.

> **Why a whitespace change does not work, and a value change does.** `recheck` compares the
> evidence's **canonical parsed content** against the receipt's pinned **plan hash**, not the
> raw file bytes. So an insignificant change — a trailing space or other whitespace — is
> invisible to the recheck and the receipt still PASSes **by design** (this is the recheck's
> documented limit, not a miss; the publication **export** hash, by contrast, covers the exact
> file bytes). Only a change to a recorded value changes the canonical content and the plan
> hash. The control below shows both.

POSIX (Linux / macOS — or Git Bash):

```
cp -r ../repro/results/sd-jwt-js-v2.3 /tmp/bb-tamper-copy
node -e 'const fs=require("fs");const p="/tmp/bb-tamper-copy/evidence.json";let t=fs.readFileSync(p,"utf8");const i=t.indexOf("\"id\": \"CF2-K01\"");t=t.slice(0,i)+t.slice(i).replace("REJECT","ACCEPT");fs.writeFileSync(p,t);JSON.parse(t)'
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts /tmp/bb-tamper-copy \
  --components ../repro/configs --corpora ../referee/corpus \
  --trust ../referee/trust --trust ../repro/trust
echo "exit=$?"
```

(`t.slice(i)` starts at CF2-K01's entry, so the earliest `REJECT` replaced from there is
CF2-K01's own; `JSON.parse` confirms the file is still valid JSON.)

Windows PowerShell (from `packages\verify`):

```
Copy-Item -Recurse ..\repro\results\sd-jwt-js-v2.3 $env:TEMP\bb-tamper-copy
$p = "$env:TEMP\bb-tamper-copy\evidence.json"
$t = Get-Content $p -Raw
$i = $t.IndexOf('"id": "CF2-K01"')
$t = $t.Substring(0,$i) + ([regex]'REJECT').Replace($t.Substring($i), 'ACCEPT', 1)
Set-Content -Path $p -Value $t -NoNewline
node ..\..\node_modules\tsx\dist\cli.mjs src/recheck.ts $env:TEMP\bb-tamper-copy `
  --components ..\repro\configs --corpora ..\referee\corpus `
  --trust ..\referee\trust --trust ..\repro\trust
$LASTEXITCODE
```

Prints (the path shown is your copy's path):

```
<copy> | FAIL | receipt: signature true, bindings false; evidence rejected: plan hash <new> does not match pin <pinned>
1 receipt(s) checked: 0 PASS, 0 INCOMPLETE, 1 FAIL
```

Exit code **1**, and the reason is **named**: `plan hash <new> does not match pin
<pinned>`. The receipt's own bytes were untouched, so its **signature still verifies**;
but the receipt pins a hash of the evidence's recorded plan, and CF2-K01's changed value
no longer matches that **plan-hash pin** — so the check FAILS and says why. A clean run of
this example asserts both the exit code **and** that named reason.

### Whitespace control — change only whitespace  → PASS, exit 0

To show the canonical-content limit above is real, make a whitespace-only change to a
second copy and recheck it; it must still PASS:

POSIX:

```
cp -r ../repro/results/sd-jwt-js-v2.3 /tmp/bb-ws-copy
printf ' ' >> /tmp/bb-ws-copy/evidence.json
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts /tmp/bb-ws-copy \
  --components ../repro/configs --corpora ../referee/corpus \
  --trust ../referee/trust --trust ../repro/trust
echo "exit=$?"
```

Prints `... | PASS | ...` and `1 receipt(s) checked: 1 PASS, 0 INCOMPLETE, 0 FAIL`, exit
**0**. This is the recheck behaving as documented: it verifies recorded content, not
insignificant bytes. (The exact file bytes are what the release's publication **export**
hash covers, checked separately by `verify-publication`.)

Delete both throwaway copies when done (`rm -rf /tmp/bb-tamper-copy /tmp/bb-ws-copy`, or
`Remove-Item -Recurse $env:TEMP\bb-tamper-copy,$env:TEMP\bb-ws-copy`); they live outside
the repository and are not part of the release.

## 4) Honest limits (one sentence each)

- **The supplement record is signed with v1.0.2; the fetched library bytes are not** —
  `SUPPLEMENT.md` and its pinned fingerprints are inside the release signature, but the
  third-party library bytes `kit:install` downloads are trusted through each public
  package's own integrity, not the release signature.
- **Test-key receipt integrity is not publisher identity** — the TEST keys are public, so
  a valid receipt signature shows the receipt's data has not changed, not who produced it.
  Publisher identity is a separate thing: the Owner's publication signature over
  `publication-manifest.json` (section "Check the publication signature" in the top-level
  README), checked against the independently published key fingerprint.
- **Neither establishes that the experiment was scientifically correct** — a valid TEST-key
  receipt signature and a valid publisher publication signature together show only that the
  recorded bytes are intact and who published them; neither establishes that the original
  experiment, its expectations, or its observed outcomes were scientifically correct.
- **One matching case is not the library passing** — CF2-K01 matching shows only that
  the library rejected that one input, not that it is correct in general (the same run
  is INCOMPLETE overall: 10 graded, 6 matching, 1 inconclusive, 1 not-supported).

(`@sd-jwt/core` 0.19.0 is a version the release records as known-vulnerable; it appears
here only as the subject under test, never as a trusted reference.)

## 5) Reproduce from zero (browser + terminal only)

A reader starting from nothing can run the whole thing:

1. Install Node.js 22.x and enable pnpm: `corepack enable`. For the supplement step also
   install npm (comes with Node) and Python 3.13.
2. Clone the release at the tag and confirm the commit:
   `git clone --branch v1.0.2 https://github.com/blackbox-protocol/blackbox-protocol`
   then `cd blackbox-protocol && git rev-parse HEAD` → `<v1.0.2 tag commit — set at publish>`.
3. `corepack pnpm install --frozen-lockfile`.
4. Full set, published files only (read-only, no download): from `packages/verify`,
   `node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts` → `0 PASS, 34 INCOMPLETE, 0 FAIL`, exit 3.
5. One receipt, published files only (section 1 above) → INCOMPLETE, exit 3.
6. Add the supplement (download): from `packages/repro`, `npm run kit:install`.
7. One receipt again (section 2) → PASS, exit 0.
8. Full set again → `4 PASS` on Windows, `8 PASS` on Linux and macOS (Python 3.13), exit 3.
9. Tamper CF2-K01 (section 3) → FAIL, exit 1, reason `plan hash … does not match pin`.
10. Whitespace control (section 3) → PASS, exit 0.

Every step here is exercised on fresh Linux and Windows machines by the workflow in
`.github/workflows/`, which checks each result — including the named tamper reason and the
whitespace-control PASS — against these expectations.
