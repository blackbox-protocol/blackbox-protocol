# Callers of the internal legacy issuance entry (S8-28 step 5)

The declared, visible gap of S8-28 step 5. Core's public issuance requires a stream ID. Every file below imports the issuance functions
from the internal legacy entry `packages/core/src/legacy-issuance.ts` instead, where the stream ID is optional. That entry is not
reachable through the package exports (row S828-S5 (iii)), and the verifier gives its stream-less bytes no replay pass (S828-S5 (iv),
S828-1). A file here produces the same bytes as before (no pinned byte moved).

Each file is one of two kinds:

- LEGACY BYTES: its purpose IS a receipt with no stream_id. It stays on the internal entry.
- NOT YET MIGRATED: it passes no stream ID to exercise something else. It moves to public issuance with a stream ID named for
  its sequence, no assertion changed; until then it is listed here.

Found at fe43aae by tsc in every package with streamId made required (the lines are the tsc error sites, one per call or input
object); a scan of packages/ and tools/ found no caller outside tsc's reach.

Count: 22 files (22 legacy bytes, 0 not yet migrated). No shipped source file is on this list.

Migration status (staging, 28 Nov): every "not yet migrated" caller is done. What remains is LEGACY BYTES only: each file
here either pins bytes recorded from a stream-less receipt or checks how a stream-less receipt is treated, and routes only
those inputs to the internal entry. Cross-checked against the code: every file outside core/src that imports
legacy-issuance is on this list; the two other files that name it (gate c7-s828-d-killproof, c7-s828-s5) are the guards
that keep the entry internal (both pass).

| File | Lines (at fe43aae) | Names imported from the internal entry | Kind |
|---|---|---|---|
| `packages/cli/tests/c7-s828-stream-required.test.ts` | 50 | issueMultiSignerAttestation | LEGACY BYTES: S828-B3 needs a stream-less multi-signer input for CLI cosign to refuse |
| `packages/referee/tests/oracles/core-fix-referee-port/plan.ts` | (import port) | issueAttestation | LEGACY BYTES: frozen pre-LF1 oracle copy (SHA256SUMS); signs stream-less receipts; recorded change in its README |
| `packages/referee/tests/oracles/core-fix-referee-port/receipt.ts` | (import port) | issueAttestation | LEGACY BYTES: frozen pre-LF1 oracle copy (SHA256SUMS); signs stream-less receipts; recorded change in its README |
| `packages/referee/tests/oracles/w1e-referee-port/plan.ts` | (import port) | issueAttestation | LEGACY BYTES: frozen pre-LF1 oracle copy (SHA256SUMS); signs stream-less receipts; recorded change in its README |
| `packages/referee/tests/oracles/w1e-referee-port/receipt.ts` | (import port) | issueAttestation | LEGACY BYTES: frozen pre-LF1 oracle copy (SHA256SUMS); signs stream-less receipts; recorded change in its README |
| `packages/referee/tests/helpers/legacy-receipt.ts` | (new, import port) | issueAttestation | LEGACY BYTES: the imported LF1 tests' "legacy receipt" (no stream_id) cases; staging's issueReceipt always streams |
| `packages/core/tests/cddl-fixtures.ts` | 92 96 97 100 103 104 112 117 | issueAttestation, issueEs256Attestation, issueMixedMultiSignerAttestation, issueMultiSignerAttestation | LEGACY BYTES: builds the committed CDDL .cbor fixtures (v01 minimal and others are stream-less on purpose); their bytes are validated by the pinned CDDL validator (Docker), so they are not rebuilt here |
| `packages/core/tests/chain-adversarial.test.ts` | 92 | issueAttestation | LEGACY BYTES: #11 mixes legacy and new receipts in one sequence; only its stream-less inputs use the internal entry, every input with a stream ID goes through public issuance |
| `packages/core/tests/chain-modes.test.ts` | 64 | issueAttestation | LEGACY BYTES: the deliberate no-stream_id call (`nonceSeed: 10`) uses the internal entry; every input with a stream ID goes through public issuance |
| `packages/core/tests/green12-snapshot-depth.test.ts` | 25 | issueAttestation | LEGACY BYTES: P7 and P8 pin transcript and adjudication digests recorded at 5bad4ae from a stream-less receipt; a stream ID changes those bytes |
| `packages/core/tests/input-validation.test.ts` | 97 137 208 | cosignAttestation, issueAttestation, issueMultiSignerAttestation | LEGACY BYTES: buildEnv() with no stream ID (legacy-receipt replay case) and the two "empty streamId supplied" branch checks use the internal entry; every other input carries a stream ID and goes through public issuance |
| `packages/core/tests/receipt-hashes.test.ts` | 46 | issueAttestation | LEGACY BYTES: "legacy receipt (no streamId) still hashes" uses the internal entry; every input with a stream ID goes through public issuance |
| `packages/core/tests/replay-adversarial.test.ts` | 263 | issueAttestation | LEGACY BYTES: the stream-less receipt that must get LEGACY_STREAM_ID_MISSING uses the internal entry; the stream-poison receipts go through public issuance |
| `packages/core/tests/replay-axis.test.ts` | 65 | issueAttestation | LEGACY BYTES: the legacy-receipt replay cases (LEGACY_STREAM_ID_MISSING) use the internal entry; every input with a stream ID goes through public issuance |
| `packages/core/tests/smoke.test.ts` | 34 176 198 231 264 295 326 386 411 | issueAttestation, issueAttestationWithSecretKeyCleanup, issueMultiSignerAttestation, issueMultiSignerAttestationWithSecretKeyCleanup, cosignAttestationWithSecretKeyCleanup | LEGACY BYTES: the first smoke test checks a stream-less receipt (replay not_evaluated); every other input carries a stream ID and goes through public issuance |
| `packages/gate/tests/c7-s828.test.ts` | 55 | issueAttestation | LEGACY BYTES: S828-1 checks the verifier never gives a stream-less receipt a replay pass |
| `packages/gate/tests/gap1-a-replay-fail-open.test.ts` | 46 149 | issueAttestation | LEGACY BYTES: route D3 needs a receipt with no stream_id (the gate must still refuse it) |
| `packages/gate/tests/green10-gate-replay.test.ts` | 32 | issueAttestation | LEGACY BYTES: the "legacy receipt" gate cases use the internal entry; every intent with a stream ID goes through public issuance |
| `packages/gate/tests/green11-gate-authority.test.ts` | 31 | issueAttestation | LEGACY BYTES: the "legacy receipt" gate cases use the internal entry; every intent with a stream ID goes through public issuance |
| `packages/mcp-server/tests/helpers.ts` | 79 | issueAttestation | LEGACY BYTES: issueTestReceipt keeps stream-less receipts for callers that pass no stream ID; every receipt with one goes through public issuance |
| `packages/pqsig/tests/c1-pin-cases.ts` | 55 58 59 60 | issueAttestation, issueEs256Attestation | LEGACY BYTES: fixed issuance inputs for the outputs pinned at fa3c0aa (fixtures/c1-issuance-pins-fa3c0aa.json); a stream ID changes those bytes |
| `packages/referee/tests/c7-s828-a-stream.test.ts` | 128 | issueMultiSignerAttestation | LEGACY BYTES: S828-A7, the K26 negative, needs a stream-less multi-signer input for the CLI to refuse |

Moved to public issuance with a stream ID in the same commit (no longer here): packages/core/tests/browser-smoke.test.ts :61 :154,
packages/lab/tests/ultra1-lab.test.ts :145, packages/referee/tests/c7-batch3.test.ts :56, packages/referee/tests/receipt.test.ts :76.
Moved to public issuance with a stream derived as in Part A (referee-<stage>:<planHash>:<nonceHex>), in their own commit:
packages/referee/src/c7.ts (K05, K32) and packages/referee/src/c7-3.ts (buildCoseCases, K43); shipped source never imports the
internal entry (operator, S8-28 step 5).

Moved to public issuance on blackbox-staging (no assertion changed; a file that passed no stream ID now passes one named for its
sequence; test counts identical before and after):
packages/core/tests/chain-axis.test.ts, packages/core/tests/green11-key-version-range.test.ts,
packages/core/tests/green2-blind4-registry.test.ts, packages/core/tests/ultra1-i29-direct.test.ts, packages/core/tests/c8-signer-set.test.ts, packages/core/tests/green10-required-authority.test.ts.
packages/core/tests/green12-version-range.test.ts, packages/cli/tests/c7-verify-wording.test.ts.
packages/gate/tests/c7-hole8-timestamp.test.ts, packages/mcp-server/tests/ultra1-es256.test.ts, packages/evidence/vectors/differential/roundtrip-invariant.test.ts.
packages/gate/tests/gate.test.ts.
packages/core/tests/multi-signer.test.ts, packages/core/tests/r-repair-core.test.ts.
packages/core/tests/es256.test.ts.
packages/core/tests/es256-multisigner.test.ts.
packages/pqsig/tests/green2-mldsa-receipts.test.ts.
