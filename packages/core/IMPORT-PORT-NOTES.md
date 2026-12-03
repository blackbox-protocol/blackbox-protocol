# Pieces ported from import/blackbox-public-1

Each piece is ported with its tests and run here. Nothing on this list was merged without its tests.

## signer-trust (from ultra1/launcher, see import/blackbox-public/SOURCES.tsv)

- `src/signer-trust.ts`: copied unchanged. Not exported from the package yet (export list is a separate step).
- `tests/w1g-signer-trust.test.ts`: copied unchanged. 17/17 pass.
- `tests/w1-trust-regression.test.ts`: copied unchanged. 16/19 pass.

### W1-REVOKE-NEG: fixed here

Before this port, bad revocation data was handled badly in both verifiers:

- multi-signer: every bad shape (array, plain object, null, string, number, a has() that throws) THREW out of
  `verifyMultiSignerReceipt` (`bundle.revokedKeyIds.has is not a function`).
- single-signer: null, a string or a number was reported as `KEY_REVOKED` (failed closed, wrong reason).

Now both go through `src/revocation-evidence.ts` and fail closed with `REVOCATION_EVIDENCE_INVALID`, never throwing and
never reported as a revoked key. Core suite before and after: 651 tests, 648 pass, the same 1 failure, 2 skipped.

### 3 rows still red: a conflict between two sets of tests (needs a ruling)

| Row | W1 test wants | Existing staging test pins |
|---|---|---|
| single-signer, `revokedKeyIds: []` | returns `REVOCATION_EVIDENCE_INVALID`, no throw | C2-26: refused by throwing ("array as a Set") |
| single-signer, `revokedKeyIds: {}` | fails closed, `REVOCATION_EVIDENCE_INVALID` | C1-21, C2-27: an empty ordinary object IS an empty set, verdict identical to `new Set()` (accepted) |
| single-signer, an object whose has() throws | returns `REVOCATION_EVIDENCE_INVALID`, no throw | snapshot refuses a duck-typed set by throwing (C2-26 family) |

Both sides fail closed for the array and the throwing has() (one throws, one returns a failure). The plain-object row is
the real difference: staging accepts `{}` as "nothing revoked"; W1 refuses it. Neither test was changed. The three rows
stay red until the ruling.

## pinned-components and the replay contract (from the public import)

- `src/pinned-components.ts`: copied unchanged (internal; not exported, as its own header says).
- `tests/w1-pinned-components.test.ts`: copied unchanged. 14/14 pass.
- `tests/w1-replay-contract.test.ts`: 12/12 pass after one change. W1-REPLAY-GUARD matched `Date.now(`, `Math.random(`,
  `randomBytes(`, `Atomics.wait(` only as calls. Staging's tracker captures them once (`const DATE_NOW = Date.now;`), so
  the "documented use in the tracker" check missed it. The four patterns now match the name (call or captured reference).
  This is stricter: the "no other core source file" check now also catches a captured reference. Checked: the four names
  appear only in `replay-tracker-file.ts`.

## Referee: CORE-FIX R1, LF1 and the SD-JWT / mdoc corpus (import1 + import2)

- `packages/referee/src/receipt.ts`: MERGED, not replaced. The public file's checks are added: the recorder-output hash
  is recomputed from the observations (CORE-FIX R1), the judge verdict and checker result must be derived again (LF1),
  BB-PLAN-2 required component pins. Staging's S8-28 rule is kept: `issueReceipt` always gives a stream (the caller's
  `streamId`, else the derived `runStreamId`); there is no stream-less referee receipt.
- `src/plan.ts`: BB-PLAN-2 (components) added; staging's `planStreamId` and plan signing in its stream are kept.
- `src/index.ts`: run-verifier exports added; staging's `cose-es` and `observe` exports kept (the public file drops them).
- `package.json`: the `eu-adapters`, `corpus`, `mdoc` export paths added; the new tests appended to staging's test list
  (the public file's shorter list is not taken).
- New, unchanged: `src/corpus.ts`, `src/eu-adapters.ts`, `src/mdoc-harness.ts`, `src/run-verifier.ts`, the corpus
  under `corpus/`, the cf-* tests, the fixtures and the two frozen oracles.
- `.gitattributes`: `*.cbor binary`, so the receipt fixtures keep their exact bytes.

Test changes (each keeps its check):
- `tests/c6-referee-replay.test.ts` C6-REF: the exact field list of `verifyReceipt`'s result now includes the two new
  fields (`errorCode`, `componentPins`); the list is still exact, plus an explicit "no replay field" check.
- `tests/lf1-referee-wiring.test.ts` LF1-REPLAY-01 and `tests/lf1close-replay-binding.test.ts` RB-01 / RB-05: the
  "legacy receipt" (no stream_id) is made by `tests/helpers/legacy-receipt.ts` on core's internal legacy entry, because
  staging's `issueReceipt` always streams. LF1-REF-03's direct signing gains a stream ID.

Waiting on import3 (missing test files): `tests/fixtures/SHA256SUMS` (core-fix-referee, LF1-HIST-02 fail
FIXTURE_MANIFEST_MISSING) and `tests/lf2-portability.test.ts`. The two frozen oracles still mint stream-less receipts
through the public core entry (tsc errors there); their stated, hash-recorded change is made with import3.

Referee suite: every failure from before is unchanged; the only new failures are the two FIXTURE_MANIFEST_MISSING ones.

## Correction to commit 4c5abd6's message

It said browser-smoke "was already failing". Wrong: it failed only because I had removed core's `dist/` (gitignored)
after a scratch API-manifest build, which also removed the browser bundle that core's "test" script builds first.
After `node browser-build.config.mjs`, browser-smoke passes 4/4. The orphan-guard failure in the earlier
before/after comparison was caused by the ported W1 test files themselves (present but not listed); 4c5abd6 fixed it.
Core suite at 4c5abd6: the only failures are the three W1-REVOKE-NEG rows waiting on the owner's ruling.

## Owner ruling 29 (28 Nov 2026, "refuse it"): W1-REVOKE-NEG conflict resolved

- `src/identity-binding.ts`: the revocation set alone has its own copier. A plain data object (`{}`, null-prototype) is no
  longer read as an empty set; it becomes a marker the verifiers report as `REVOCATION_EVIDENCE_INVALID`. Every hostile
  shape (Proxy, getter, duck-typed set, array) is still refused by exception, as C2-22/24/26 and C3-T01 pin.
- C1-21 and C2-27 now require that refusal (authorized by ruling 29); they still check that nothing else changes.
- `packages/gate/tests/r29-revocation-gate-deny.test.ts` (asked for by Blackbox 45): every bad shape, the thrown ones
  included, ends in a gate DENY. Run against the code before the ruling, the plain-object rows got ALLOW at the gate.
- W1 rows still red (2): array and "object whose has() throws" in single-signer verification. W1 asks for a returned
  `REVOCATION_EVIDENCE_INVALID`; staging refuses them by exception at entry (C2-26). Both fail closed, and the R29 gate
  rows show the exception ends in a DENY.
