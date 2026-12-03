// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol
// W1 replay-tracker contract tests.
//
// Contract under test:
//   (1) Receipt bytes and the verifier's verdict are deterministic: no randomness or clock-derived lock value enters a
//       receipt, a verdict, or the committed tracker state bytes.
//   (2) Local lock management is explicitly bounded nondeterminism (random lock/ticket tokens, poll jitter, a wall-clock
//       deadline). It is confined to replay-tracker-file.ts, which nothing in the verifier path imports.
//   (3) Unavailable or corrupt replay state fails closed: the receipt is never accepted.
//   (4) Concurrent writers never lose or double-accept a nonce.
// Not claimed: determinism of scheduling, lock acquisition order or timing outcomes beyond the cases exercised here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  createInMemoryReplayTracker,
  ed25519PublicKey,
  issueAttestation,
  serializeKeyId,
  verifyAttestation,
} from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import { createFileBackedReplayTracker } from "../src/replay-tracker-file.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, "..", "src");
const WORKER = join(HERE, "r3-replay-writer.mjs");

const secretKey = new Uint8Array(32).map((_, i) => (i * 5 + 11) & 0xff);
const publicKey = ed25519PublicKey(secretKey);
const keyId: KeyId = { issuerId: "w1-replay", keyVersion: 0 };
const NONCE = new Uint8Array(16).map((_, i) => (200 + i) & 0xff);
const bundle: TrustAnchorBundle = {
  bundleVersion: 0, authorizedIssuers: [keyId], publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]), revokedKeyIds: new Set<string>(),
};
function receipt(counter = 1n, nonce: Uint8Array = NONCE): Uint8Array {
  return issueAttestation({ issuerId: keyId.issuerId, keyVersion: 0, secretKey, publicKey, nonce, counter,
    timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([9, 9]), streamId: "w1" });
}
const mk = (): string => mkdtempSync(join(tmpdir(), "bb-w1-"));
const SCOPE = { issuerKeyId: keyId, streamId: "w1" } as const;

// (1) determinism ------------------------------------------------------------------------------------------------------
test("W1-REPLAY receipt bytes are identical across issuances and are not changed by verification", () => {
  const a = receipt(); const b = receipt();
  assert.deepEqual(a, b);
  const before = Uint8Array.from(a);
  verifyAttestation(a, keyId, bundle, { replayTracker: createInMemoryReplayTracker(), replayMode: "strict" });
  assert.deepEqual(a, before);
});

test("W1-REPLAY the verdict is identical whether the tracker is in-memory or file-backed (stable verification output)", () => {
  const mem = verifyAttestation(receipt(), keyId, bundle, { replayTracker: createInMemoryReplayTracker(), replayMode: "strict" });
  const file = verifyAttestation(receipt(), keyId, bundle, { replayTracker: createFileBackedReplayTracker(join(mk(), "t.state")), replayMode: "strict" });
  assert.equal(mem.composite, true);
  assert.deepEqual(file.axes, mem.axes);
  assert.deepEqual(file.perAxisErrors, mem.perAxisErrors);
  assert.equal(file.composite, mem.composite);
});

test("W1-REPLAY committed tracker state bytes carry no lock token, pid or clock value (same input => same bytes)", () => {
  const dirA = mk(); const dirB = mk();
  let t = 1_000;
  const a = createFileBackedReplayTracker(join(dirA, "t.state"), { _now: () => 111 });
  const b = createFileBackedReplayTracker(join(dirB, "t.state"), { _now: () => (t += 77_777) });
  for (const tr of [a, b]) {
    assert.equal(tr.recordReplayAttempt(SCOPE, NONCE, 1n).accepted, true);
    assert.equal(tr.recordReplayAttempt(SCOPE, new Uint8Array(16).fill(3), 2n).accepted, true);
  }
  const bytesA = readFileSync(join(dirA, "t.state")); const bytesB = readFileSync(join(dirB, "t.state"));
  assert.deepEqual(bytesA, bytesB);
  const text = bytesA.toString("utf8");
  assert.ok(!text.includes(String(process.pid)), "pid must not appear in committed state");
  assert.ok(!/token|lock|\.q\./i.test(text), "lock or ticket vocabulary must not appear in committed state");
});

// replay detection -----------------------------------------------------------------------------------------------------
test("W1-REPLAY file-backed: first use accepted, second use is a replay failure, and a lower counter is a rollback", () => {
  const p = join(mk(), "t.state"); const tracker = createFileBackedReplayTracker(p);
  const ctx = { replayTracker: tracker, replayMode: "strict" as const };
  const first = verifyAttestation(receipt(5n), keyId, bundle, ctx);
  assert.equal(first.axes.replay, true); assert.equal(first.composite, true);
  const second = verifyAttestation(receipt(5n), keyId, bundle, ctx);
  assert.equal(second.axes.replay, false); assert.equal(second.composite, false);
  assert.ok(second.perAxisErrors.some((e) => e.code === "NONCE_REPLAYED"), JSON.stringify(second.perAxisErrors));
  const lower = verifyAttestation(receipt(2n, new Uint8Array(16).fill(8)), keyId, bundle, ctx);
  assert.equal(lower.axes.replay, false); assert.ok(lower.perAxisErrors.some((e) => e.code === "COUNTER_ROLLBACK"));
  // a fresh tracker instance on the same path still sees the persisted nonce
  const restarted = verifyAttestation(receipt(5n), keyId, bundle, { replayTracker: createFileBackedReplayTracker(p), replayMode: "strict" });
  assert.equal(restarted.axes.replay, false);
});

// (3) unavailable / corrupt state fails closed ---------------------------------------------------------------------------
test("W1-REPLAY-NEG corrupt state file => REPLAY_TRACKER_UNAVAILABLE, never accepted", () => {
  const p = join(mk(), "t.state"); writeFileSync(p, "{ not json");
  const res = verifyAttestation(receipt(), keyId, bundle, { replayTracker: createFileBackedReplayTracker(p), replayMode: "strict" });
  assert.equal(res.axes.replay, false); assert.equal(res.composite, false);
  assert.ok(res.perAxisErrors.some((e) => e.code === "REPLAY_TRACKER_UNAVAILABLE"), JSON.stringify(res.perAxisErrors));
  assert.equal(readFileSync(p, "utf8"), "{ not json", "corrupt state is left as found, not replaced by an empty tracker");
});

test("W1-REPLAY-NEG live lock holder + deadline => REPLAY_TRACKER_UNAVAILABLE within a bound, never accepted, lock untouched", () => {
  const dir = mk(); const p = join(dir, "t.state");
  const lock = `${p}.lock`; const content = `${String(process.pid)}\n${String(Date.now())}\nfeedfacefeedface\n`;
  writeFileSync(lock, content); // a live holder (this process)
  const tracker = createFileBackedReplayTracker(p, { lockDeadlineMs: 150, lockRetryDelayMs: 2 });
  const t0 = Date.now();
  const direct = tracker.recordReplayAttempt(SCOPE, NONCE, 1n);
  const elapsed = Date.now() - t0;
  assert.equal(direct.accepted, false); assert.equal((direct as { reason?: string }).reason, "REPLAY_TRACKER_UNAVAILABLE");
  assert.ok(elapsed >= 100 && elapsed < 5000, `deadline outcome took ${String(elapsed)} ms`);
  const res = verifyAttestation(receipt(), keyId, bundle, { replayTracker: tracker, replayMode: "strict" });
  assert.equal(res.composite, false); assert.equal(res.axes.replay, false);
  assert.equal(readFileSync(lock, "utf8"), content, "a live holder's lock is never modified or reclaimed");
  assert.equal(existsSync(p), false, "no state was published");
});

test("W1-REPLAY-NEG an unwritable state location is a clean failure, never an accept", () => {
  const dir = mk(); const blocker = join(dir, "file-not-dir"); writeFileSync(blocker, "x");
  const tracker = createFileBackedReplayTracker(join(blocker, "sub", "t.state"), { lockDeadlineMs: 200 });
  const res = verifyAttestation(receipt(), keyId, bundle, { replayTracker: tracker, replayMode: "strict" });
  assert.equal(res.composite, false); assert.equal(res.axes.replay, false);
});

// (4) concurrent lock behaviour (real processes) -------------------------------------------------------------------------
function runWorker(args: string[]): Promise<{ code: number; out: string; err: string }> {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, ["--import", "tsx", WORKER, ...args], { cwd: HERE, stdio: ["ignore", "pipe", "pipe"] });
    let out = ""; let err = "";
    c.stdout.on("data", (d: Buffer) => { out += String(d); });
    c.stderr.on("data", (d: Buffer) => { err += String(d); });
    c.on("close", (code) => resolve({ code: code ?? -1, out, err }));
  });
}
function persistedCount(p: string): number {
  const st = JSON.parse(readFileSync(p, "utf8")) as { scopes: Array<{ nonces: string[] }> };
  return st.scopes.reduce((a, s) => a + s.nonces.length, 0);
}

test("W1-REPLAY concurrent: 4 writer processes x 15 distinct nonces: none lost, none rejected, no lock or temp leftovers", async () => {
  const dir = mk(); const p = join(dir, "t.state");
  const results = await Promise.all([0, 1, 2, 3].map((w) => runWorker(["write", p, String(w), "15", "distinct"])));
  let accepted = 0;
  for (const r of results) {
    assert.equal(r.code, 0, r.err.slice(0, 300));
    const j = JSON.parse(r.out.trim()) as { accepted: number; errors: string[]; rejected: Record<string, number> };
    assert.deepEqual(j.errors, []); assert.deepEqual(j.rejected, {}); accepted += j.accepted;
  }
  assert.equal(accepted, 60); assert.equal(persistedCount(p), 60);
  assert.deepEqual(readdirSync(dir).filter((n) => n !== "t.state"), []);
});

test("W1-REPLAY concurrent: 6 processes race one nonce: exactly one accepted, five NONCE_REPLAYED (x5)", async () => {
  for (let rep = 0; rep < 5; rep++) {
    const dir = mk(); const p = join(dir, "t.state");
    const results = await Promise.all(Array.from({ length: 6 }, (_, w) => runWorker(["write", p, String(w), "1", "same"])));
    let acc = 0; let rejected = 0;
    for (const r of results) {
      assert.equal(r.code, 0, r.err.slice(0, 300));
      const j = JSON.parse(r.out.trim()) as { accepted: number; errors: string[]; rejected: Record<string, number> };
      assert.deepEqual(j.errors, []); acc += j.accepted; rejected += j.rejected["NONCE_REPLAYED"] ?? 0;
    }
    assert.equal(acc, 1); assert.equal(rejected, 5); assert.equal(persistedCount(p), 1);
  }
});

// (2) the nondeterminism guard that applies to the tracker --------------------------------------------------------------
function srcFiles(): Array<{ name: string; text: string }> {
  return readdirSync(SRC).filter((n) => n.endsWith(".ts") && statSync(join(SRC, n)).isFile())
    .map((n) => ({ name: n, text: readFileSync(join(SRC, n), "utf8").replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "") }));
}
const TRACKER = "replay-tracker-file.ts";

test("W1-REPLAY-GUARD the tracker's clock, random and sleep use appears in no other core source file", () => {
  const tokens: Array<[string, RegExp]> = [
    // Staging port: matched as a name, not only as a call. Staging's tracker captures these once (`const DATE_NOW = Date.now;`)
    // and calls the captured reference, so a call-only pattern missed its documented use. A name match is stricter for the
    // "no other file" check: a captured reference anywhere else is now caught too.
    ["Date.now", /\bDate\.now\b/], ["Math.random", /\bMath\.random\b/], ["randomBytes", /\brandomBytes\b/], ["Atomics.wait", /\bAtomics\.wait\b/],
  ];
  const files = srcFiles();
  for (const [label, re] of tokens) {
    const hits = files.filter((f) => re.test(f.text)).map((f) => f.name);
    assert.ok(hits.every((n) => n === TRACKER), `${label} found outside ${TRACKER}: ${hits.join(", ")}`);
  }
  const tracker = files.find((f) => f.name === TRACKER);
  assert.ok(tracker, "tracker source present");
  for (const [label, re] of tokens.slice(0, 3)) assert.ok(re.test(tracker.text), `${label} is the documented use in the tracker`);
});

test("W1-REPLAY-GUARD the exempt tracker file uses no other nondeterminism source (the exemption is not a blanket)", () => {
  const tracker = srcFiles().find((f) => f.name === TRACKER);
  assert.ok(tracker);
  const forbidden: Array<[string, RegExp]> = [
    ["crypto.randomUUID", /\brandomUUID\b/], ["performance.now", /\bperformance\.now\s*\(/], ["process.hrtime", /\bprocess\.hrtime\b/],
    ["new Date()", /\bnew\s+Date\s*\(/], ["fetch", /\bfetch\s*\(/], ["http(s)", /\bhttps?\./], ["WebSocket", /\bWebSocket\b/],
    ["setTimeout", /\bsetTimeout\s*\(/], ["setInterval", /\bsetInterval\s*\(/], ["worker_threads", /\bworker_threads\b/],
  ];
  for (const [label, re] of forbidden) assert.ok(!re.test(tracker.text), `${label} must not appear in ${TRACKER}`);
});

test("W1-REPLAY-GUARD no verifier-path source imports the file-backed tracker, and the public index does not export it", () => {
  for (const f of srcFiles()) {
    if (f.name === TRACKER || f.name === "replay-tracker-file-internals.ts") continue;
    assert.ok(!/replay-tracker-file/.test(f.text), `${f.name} must not import the file-backed tracker`);
  }
  const idx = srcFiles().find((f) => f.name === "index.ts");
  assert.ok(idx && !/createFileBackedReplayTracker/.test(idx.text));
});
