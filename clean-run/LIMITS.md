# What v1.0.2 does and does not let an independent reader check

This page states, in plain terms, the limits of what the published v1.0.2 release lets
an outside reader verify. It adds no new claim; it scopes the existing ones.

## Checkable today, from the published files alone

- **Each receipt's signature** under the published TEST trust material.
- **Each internal binding** — every signed value re-derives from the receipt's own
  `evidence.json`.
- **The recorded verdict** — the derived judgment the receipt records.
- **The frozen corpus inputs and their registered expectations** — they re-derive from
  their files.

## Checkable after `kit:install` (fetching the three reference adapters)

- The **component re-hash** for the receipts whose adapter is one of the three published
  reference adapters: **8 receipts reach PASS on Linux and macOS, 4 on Windows** (the
  4-vs-8 difference is a filesystem-path artifact of two Python receipts, not a defect).

## How `recheck` treats the evidence bytes (a limit stated plainly)

`recheck` compares the evidence's **canonical parsed content** against the receipt's pinned
**plan hash** — not the raw file bytes. Two consequences, both by design:

- **A whitespace-only change passes.** Adding a trailing space or reformatting
  `evidence.json` does not change its canonical content, so the receipt still rechecks as
  PASS. This is the recheck's documented behaviour, not a missed tamper. The worked example
  ships a **whitespace control** that must PASS, next to the value-edit tamper that must FAIL.
- **A changed recorded value fails, and names why.** Changing a recorded value (the example
  edits case CF2-K01's `REJECT` to `ACCEPT`) changes the canonical content, so the plan hash
  no longer matches the pin and the recheck FAILs with the reason `plan hash … does not match
  pin`.
- **Exact bytes are covered elsewhere.** The release's **publication export hash** (checked by
  `verify-publication`) does cover the exact file bytes of every published file, so a
  byte-level change to a published file is caught there, by a different check.

## NOT checkable from this release

- Any receipt whose **adapter is not published** (most runs) or whose **corpus is
  withheld or not shipped** — 24 of the 29 distinct receipts cannot reach PASS using
  currently published materials.
- **Authorship, and scientific correctness.** The TEST keys are public, so a valid receipt
  signature proves the bytes have not changed, not who produced them. The Owner's separate
  **publication signature** adds publisher identity (and additionally requires the
  publication-key fingerprint fetched independently from the project website). Neither a
  TEST-key receipt signature nor the publisher's publication signature establishes that the
  original experiment, its expectations or its observed outcomes were **scientifically
  correct**.
- **The larger private system.** These capabilities were exercised in private tests. Their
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

  Being exercised in a private test is **not** the same as being demonstrated here. An independent
  reader cannot check any of the above from the published files. The transparency log is **not in this release**;
  tampering with one of its entries or a chain link is a private-system check this example does
  not cover; the tamper check here covers a receipt's own evidence only.

## How the release's own pass/fail signal is decided

The pass signal for qualification is an independent judge check — the **E07 judge** —
applied to the run's captured outputs, not a CI badge or a GitHub run conclusion.

## Not in this release (explicit)

No Protocol-2 / Gate features, no withheld private components (referee engine,
multi-library orchestration, full adapter fleet, corpus generators, hosted service), no
new cryptographic schemes. v1.0.2 is documentation plus the signed `SUPPLEMENT.md` and
the worked example only; the `recheck` / `kit:install` tools and their exit codes are
unchanged from v1.0.1.
