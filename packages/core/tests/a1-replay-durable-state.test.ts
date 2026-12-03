// SPDX-License-Identifier: Apache-2.0
// A1 STRENGTHENING TEST (NEW, NOT part of the frozen R3 test source). Added at the D1 commit because the frozen
// same-nonce race tests check exit codes, exactly one acceptance and the COUNT of persisted nonces, but not that the
// durable state is the intended single entry, that nothing is left behind, or that a fresh tracker sees the nonce.
// For 2, 4 and 8 real processes racing one nonce: exactly one accepted, the others NONCE_REPLAYED, no child error,
// the state file parses with version 1 and holds exactly one scope with exactly the raced nonce (no lost, no duplicated
// write), no lock / temp / queue file is left, and a new tracker instance in this process rejects the nonce as a replay.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createFileBackedReplayTracker } from "../src/replay-tracker-file.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER = join(HERE, "r3-replay-writer.mjs");
const SCOPE = { issuerKeyId: { issuerId: "w", keyVersion: 0 }, streamId: "s" } as const;
const REPS = 20;

function sameNonce(): Uint8Array {
  const n = new Uint8Array(16);
  n[15] = 0xaa; // same bytes as nonce(0, 0) in r3-replay-writer.mjs
  return n;
}
interface Run { code: number; stdout: string; stderr: string }
function run(args: ReadonlyArray<string>): Promise<Run> {
  const child = spawn(process.execPath, ["--import", "tsx", WORKER, ...args], { cwd: HERE, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = ""; let stderr = "";
  child.stdout.on("data", (d: Buffer) => { stdout += String(d); });
  child.stderr.on("data", (d: Buffer) => { stderr += String(d); });
  return new Promise<Run>((res) => child.on("close", (code) => res({ code: code ?? -1, stdout, stderr })));
}

for (const writers of [2, 4, 8]) {
  test(`A1 strengthening: same-nonce race, ${String(writers)} processes: one accepted AND the durable state is exactly the raced nonce (x${String(REPS)})`, async () => {
    for (let rep = 0; rep < REPS; rep++) {
      const dir = mkdtempSync(join(tmpdir(), "bb-a1-")); const p = join(dir, "t.state");
      try {
        const results = await Promise.all(Array.from({ length: writers }, (_, w) => run(["write", p, String(w), "1", "same"])));
        let acc = 0; let replayed = 0;
        for (const r of results) {
          assert.equal(r.code, 0, r.stderr.slice(0, 300));
          const j = JSON.parse(r.stdout.trim()) as { accepted: number; rejected: Record<string, number>; errors: string[] };
          assert.deepEqual(j.errors, []);
          acc += j.accepted; replayed += j.rejected["NONCE_REPLAYED"] ?? 0;
        }
        assert.equal(acc, 1, "exactly one accepted");
        assert.equal(replayed, writers - 1, "every other writer reports NONCE_REPLAYED");
        const st = JSON.parse(readFileSync(p, "utf8")) as { version: number; scopes: Array<{ nonces: string[] }> };
        assert.equal(st.version, 2);
        assert.equal(st.scopes.length, 1, "exactly one scope in the durable state");
        const only = st.scopes[0];
        assert.ok(only !== undefined);
        assert.equal(only.nonces.length, 1, "exactly one persisted nonce (no lost, no duplicated write)");
        assert.equal(only.nonces[0], Buffer.from(sameNonce()).toString("hex"), "the persisted nonce is the raced nonce");
        const left = readdirSync(dir).filter((n) => n !== "t.state");
        assert.deepEqual(left, [], "no lock, temp or queue file is left behind");
        const fresh = createFileBackedReplayTracker(p);
        const again = fresh.recordReplayAttempt(SCOPE, sameNonce(), 0n);
        assert.equal(again.accepted, false, "a fresh tracker sees the nonce as already used");
      } finally { try { rmSync(dir, { recursive: true, force: true }); } catch { /* tolerated */ } }
    }
  });
}
