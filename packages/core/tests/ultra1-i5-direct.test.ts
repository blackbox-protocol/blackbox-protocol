// SPDX-License-Identifier: Apache-2.0
// Direct tests added for ULTRA-1 Phase 2 (item 5). The two nonces below differ, but their hex text is the same when bytes below 0x10 are written
// without a leading zero ("1" + "23" and "12" + "3"). A tracker that builds its nonce key that way would treat the second as a replay.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { createInMemoryReplayTracker } from "../src/index.ts";
import { createFileBackedReplayTracker } from "../src/replay-tracker-file.ts";
import type { ReplayScope, ReplayTracker } from "../src/index.ts";

const rest = [0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d];
const A = Uint8Array.from([0x01, 0x23, ...rest]);
const B = Uint8Array.from([0x12, 0x03, ...rest]);
const scope: ReplayScope = { issuerKeyId: { issuerId: "u5", keyVersion: 0 }, streamId: "u5-stream" };

function check(t: ReplayTracker): void {
  assert.equal(A.length, 16);
  assert.equal(B.length, 16);
  assert.deepEqual(t.recordReplayAttempt(scope, A, 1n), { accepted: true });
  assert.deepEqual(t.recordReplayAttempt(scope, B, 2n), { accepted: true }, "a different nonce is not a replay");
  assert.deepEqual(t.recordReplayAttempt(scope, A, 3n), { accepted: false, reason: "NONCE_REPLAYED" });
  assert.deepEqual(t.recordReplayAttempt(scope, B, 4n), { accepted: false, reason: "NONCE_REPLAYED" });
}

test("U-I5-1 in-memory tracker: nonces whose unpadded hex would coincide are kept apart", () => {
  check(createInMemoryReplayTracker());
});

test("U-I5-2 file-backed tracker: nonces whose unpadded hex would coincide are kept apart, also after a restart", () => {
  const dir = mkdtempSync(join(tmpdir(), "bb-u5-"));
  try {
    const path = join(dir, "state.json");
    const t = createFileBackedReplayTracker(path);
    assert.deepEqual(t.recordReplayAttempt(scope, A, 1n), { accepted: true });
    const again = createFileBackedReplayTracker(path);
    assert.deepEqual(again.recordReplayAttempt(scope, B, 2n), { accepted: true }, "a different nonce is not a replay");
    assert.deepEqual(createFileBackedReplayTracker(path).recordReplayAttempt(scope, A, 3n), { accepted: false, reason: "NONCE_REPLAYED" });
    assert.deepEqual(createFileBackedReplayTracker(path).recordReplayAttempt(scope, B, 4n), { accepted: false, reason: "NONCE_REPLAYED" });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("U-I5-3 file-backed tracker: the highest accepted counter survives a restart (a lower counter after restart is a rollback)", () => {
  const dir = mkdtempSync(join(tmpdir(), "bb-u5-"));
  try {
    const path = join(dir, "state.json");
    assert.deepEqual(createFileBackedReplayTracker(path).recordReplayAttempt(scope, A, 10n), { accepted: true });
    assert.deepEqual(createFileBackedReplayTracker(path).recordReplayAttempt(scope, B, 9n), { accepted: false, reason: "COUNTER_ROLLBACK" });
    // R30 NINTH, change of demand by operator ruling (27 Nov): the same counter (10) after the restart is REFUSED (was: accepted);
    // the next counter (11) is accepted, so the restored highest counter is still shown to be exactly 10.
    assert.deepEqual(createFileBackedReplayTracker(path).recordReplayAttempt(scope, B, 10n), { accepted: false, reason: "COUNTER_ROLLBACK" });
    assert.deepEqual(createFileBackedReplayTracker(path).recordReplayAttempt(scope, B, 11n), { accepted: true });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
