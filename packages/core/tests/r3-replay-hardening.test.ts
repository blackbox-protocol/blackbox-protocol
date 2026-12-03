// SPDX-License-Identifier: Apache-2.0
// R3 regression tests for the file-backed replay tracker (D1). Real processes, real filesystem, offline.
// Invariants: (I1) accepted only after the nonce is durably persisted; (I2) never accepted twice across processes,
// restarts or crashes; (I3) a writer that cannot persist or cannot get its turn gets a clean REJECT / error, never accept;
// (I4) zero lost nonces and zero child errors at 1, 2, 4, 6 and 8 writers.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  closeSync, existsSync, fsyncSync, linkSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync,
  renameSync, rmSync, unlinkSync, writeFileSync, writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createFileBackedReplayTracker, FileBackedReplayTrackerError } from "../src/replay-tracker-file.ts";
import type { FsLike } from "../src/replay-tracker-file.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER = join(HERE, "r3-replay-writer.mjs");
const SCOPE = { issuerKeyId: { issuerId: "w", keyVersion: 0 }, streamId: "s" } as const;

function nonce(a: number, b: number): Uint8Array {
  const n = new Uint8Array(16);
  n[0] = a & 255; n[1] = (a >> 8) & 255; n[2] = b & 255; n[3] = (b >> 8) & 255; n[15] = 0xaa;
  return n;
}
function tmpDir(): string { return mkdtempSync(join(tmpdir(), "bb-r3-")); }
function rm(p: string): void { try { rmSync(p, { recursive: true, force: true }); } catch { /* tolerated */ } }

interface Run { code: number; stdout: string; stderr: string }
function run(args: ReadonlyArray<string>): { done: Promise<Run>; pid: number | undefined } {
  const child = spawn(process.execPath, ["--import", "tsx", WORKER, ...args], { cwd: HERE, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = ""; let stderr = "";
  child.stdout.on("data", (d: Buffer) => { stdout += String(d); });
  child.stderr.on("data", (d: Buffer) => { stderr += String(d); });
  const done = new Promise<Run>((res) => child.on("close", (code) => res({ code: code ?? -1, stdout, stderr })));
  return { done, pid: child.pid };
}
async function waitFor(cond: () => boolean, ms = 8000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) { if (Date.now() > end) throw new Error("waitFor timed out"); await new Promise((r) => setTimeout(r, 25)); }
}
function leftovers(statePath: string): string[] {
  const base = statePath.split(/[\\/]/).pop() as string;
  return readdirSync(dirname(statePath)).filter((n) => n !== base);
}
function persistedNonces(statePath: string): number {
  const st = JSON.parse(readFileSync(statePath, "utf8")) as { scopes: Array<{ nonces: string[] }> };
  return st.scopes.reduce((a, s) => a + s.nonces.length, 0);
}
const real: FsLike = {
  existsSync, readFileSync: (p, e) => readFileSync(p, e), writeFileSync: (p, d) => writeFileSync(p, d),
  openSync: (p, f) => openSync(p, f), writeSync: (fd, d) => writeSync(fd, d), fsyncSync, closeSync, unlinkSync, renameSync,
  mkdirSync: (p, o) => mkdirSync(p, o), linkSync, readdirSync: (p) => readdirSync(p),
};

// ---- I4: zero loss, zero child errors, 1/2/4/6/8 writers x 20 reps -----------------------------------------------------
const REPS = 20; const PER = 40;
for (const writers of [1, 2, 4, 6, 8]) {
  test(`R3 stress: ${String(writers)} writers x ${String(REPS)} reps x ${String(PER)} distinct nonces: zero lost, zero errors, no leftovers`, async () => {
    for (let rep = 0; rep < REPS; rep++) {
      const dir = tmpDir(); const p = join(dir, "t.state");
      try {
        const runs = Array.from({ length: writers }, (_, w) => run(["write", p, String(w), String(PER), "distinct"]));
        const results = await Promise.all(runs.map((r) => r.done));
        let accepted = 0;
        for (const r of results) {
          assert.equal(r.code, 0, `writer exit ${String(r.code)} rep ${String(rep)}: ${r.stderr.slice(0, 300)}`);
          const j = JSON.parse(r.stdout.trim()) as { accepted: number; rejected: Record<string, number>; errors: string[] };
          assert.deepEqual(j.errors, [], `rep ${String(rep)} child errors`);
          assert.deepEqual(j.rejected, {}, `rep ${String(rep)} unexpected rejects`);
          accepted += j.accepted;
        }
        assert.equal(accepted, writers * PER, `rep ${String(rep)} accepted`);
        assert.equal(persistedNonces(p), writers * PER, `rep ${String(rep)} persisted == accepted`);
        assert.deepEqual(leftovers(p), [], `rep ${String(rep)} leftover files`);
      } finally { rm(dir); }
    }
  });
}

// ---- I2: same nonce raced by N processes: exactly one accepted ---------------------------------------------------------
for (const writers of [2, 4, 8]) {
  test(`R3 same-nonce race: ${String(writers)} processes, exactly one accepted, rest NONCE_REPLAYED (x${String(REPS)})`, async () => {
    for (let rep = 0; rep < REPS; rep++) {
      const dir = tmpDir(); const p = join(dir, "t.state");
      try {
        const results = await Promise.all(Array.from({ length: writers }, (_, w) => run(["write", p, String(w), "1", "same"]).done));
        let acc = 0; let rep2 = 0;
        for (const r of results) {
          assert.equal(r.code, 0, r.stderr.slice(0, 300));
          const j = JSON.parse(r.stdout.trim()) as { accepted: number; rejected: Record<string, number>; errors: string[] };
          assert.deepEqual(j.errors, []); acc += j.accepted; rep2 += j.rejected["NONCE_REPLAYED"] ?? 0;
        }
        assert.equal(acc, 1); assert.equal(rep2, writers - 1); assert.equal(persistedNonces(p), 1);
      } finally { rm(dir); }
    }
  });
}

// ---- crash safety at every step ---------------------------------------------------------------------------------------
const CRASH_POINTS: ReadonlyArray<readonly [string, boolean]> = [
  ["before-tmp-write", false], ["mid-tmp-write", false], ["after-tmp-fsync", false], ["before-rename", false],
  ["after-rename", true], ["before-lock-release", true], ["after-lock-temp-write", false],
];
for (const [point, persisted] of CRASH_POINTS) {
  test(`R3 crash at "${point}": state consistent, dead holder recovered, nonce ${persisted ? "was persisted (replay)" : "was not persisted (accepted later)"}`, async () => {
    const dir = tmpDir(); const p = join(dir, "t.state");
    try {
      const r = await run(["crash", p, point]).done;
      assert.equal(r.code, 87, `crash worker must exit 87, got ${String(r.code)}: ${r.stderr.slice(0, 300)}`);
      if (point === "after-lock-temp-write") {
        assert.equal(existsSync(`${p}.lock`), false, "a crash between lock-temp write and link must NOT leave a lock (atomic create-with-content)");
      }
      const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 20000, lockRetryDelayMs: 1 });
      const first = t.recordReplayAttempt(SCOPE, nonce(7, 7), 0n);
      assert.deepEqual(first, persisted ? { accepted: false, reason: "NONCE_REPLAYED" } : { accepted: true });
      assert.deepEqual(t.recordReplayAttempt(SCOPE, nonce(7, 7), 0n), { accepted: false, reason: "NONCE_REPLAYED" }, "never accepted twice");
      assert.deepEqual(leftovers(p), [], "no leftover lock/tmp/ticket/temp after recovery");
      assert.equal(persistedNonces(p), 1);
    } finally { rm(dir); }
  });
}

// ---- queue: dead tickets, crash while holding a ticket, crash mid-queue, FIFO --------------------------------------------
test("R3 queue: a ticket left by a crashed process (dead pid) is pruned and does not block", async () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    const r = await run(["crash", p, "after-ticket"]).done;
    assert.equal(r.code, 87);
    assert.ok(leftovers(p).some((n) => n.includes(".q.")), "the crashed process left its ticket");
    const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 20000, lockRetryDelayMs: 1 });
    assert.deepEqual(t.recordReplayAttempt(SCOPE, nonce(1, 1), 0n), { accepted: true });
    assert.deepEqual(leftovers(p), []);
  } finally { rm(dir); }
});
// R30 NINTH (Blackbox 45, 27 Nov): the stress rows above put each writer on its own stream; this row keeps SAME-STREAM concurrency
// covered, where the race is the read-modify-write of the stream's recorded counter. Writers interleave non-colliding counters
// (writer i takes i, i+N, i+2N, ...). Arrival order is not counter order, so some submissions are legitimately refused.
test("R3 same-stream: 4 writers interleave non-colliding counters on ONE stream: no errors, every submission accepted or COUNTER_ROLLBACK, the recorded counter is the maximum accepted, every accepted nonce persisted", async () => {
  const N = 4, PER_W = 30;
  for (let rep = 0; rep < 5; rep++) {
    const dir = tmpDir(); const p = join(dir, "t.state");
    try {
      const results = await Promise.all(Array.from({ length: N }, (_, w) => run(["interleave", p, String(w), String(N), String(PER_W)]).done));
      let accepted = 0; let maxAccepted = -1n;
      for (const r of results) {
        assert.equal(r.code, 0, `writer exit ${String(r.code)} rep ${String(rep)}: ${r.stderr.slice(0, 300)}`);
        const j = JSON.parse(r.stdout.trim()) as { accepted: number; acceptedCounters: string[]; rejected: Record<string, number>; errors: string[] };
        assert.deepEqual(j.errors, [], `rep ${String(rep)} child errors`);
        for (const reason of Object.keys(j.rejected)) assert.equal(reason, "COUNTER_ROLLBACK", `rep ${String(rep)} unexpected reject reason ${reason}`);
        accepted += j.accepted;
        for (const c of j.acceptedCounters) if (BigInt(c) > maxAccepted) maxAccepted = BigInt(c);
      }
      const st = JSON.parse(readFileSync(p, "utf8")) as { scopes: Array<{ key: string; nonces: string[]; maxCounter: string | null }> };
      assert.equal(st.scopes.length, 1, `rep ${String(rep)}: one stream`);
      assert.ok(accepted >= 1, `rep ${String(rep)}: nothing accepted`);
      assert.equal(st.scopes[0]!.maxCounter, String(maxAccepted), `rep ${String(rep)}: the recorded counter is not the maximum accepted (a lost update)`);
      assert.equal(st.scopes[0]!.nonces.length, accepted, `rep ${String(rep)}: persisted nonces != accepted`);
      assert.deepEqual(leftovers(p), [], `rep ${String(rep)} leftover files`);
    } finally { rm(dir); }
  }
});

test("R3 queue: crash mid-queue (waiter dies after taking a ticket) does not strand the queue", async () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    const holder = run(["hold", p, "2500"]);
    await waitFor(() => existsSync(`${p}.lock`));
    const waiter = await run(["queuecrash", p]).done;
    assert.equal(waiter.code, 87, `waiter must die mid-queue: ${waiter.stderr.slice(0, 300)}`);
    const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 20000, lockRetryDelayMs: 1 });
    // R30 NINTH (kind F): the survivor follows the holder's counter 0 on the same stream with counter 1 (strictly increasing)
    assert.deepEqual(t.recordReplayAttempt(SCOPE, nonce(99, 1), 1n), { accepted: true });
    const h = JSON.parse((await holder.done).stdout.trim()) as { accepted: boolean };
    assert.equal(h.accepted, true);
    assert.deepEqual(leftovers(p), [], "dead waiter ticket pruned, no leftovers");
    assert.equal(persistedNonces(p), 2, "holder nonce + survivor nonce; the dead waiter persisted nothing");
  } finally { rm(dir); }
});
test("R3 queue: waiters are served in arrival order (FIFO) behind a live holder", async () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    const holder = run(["hold", p, "6000"]);
    await waitFor(() => existsSync(`${p}.lock`));
    const waiters: Array<Promise<Run>> = [];
    for (let w = 1; w <= 3; w++) {
      waiters.push(run(["write", p, String(w), "1", "distinct"]).done);
      await waitFor(() => readdirSync(dir).filter((n) => n.includes(".q.")).length >= w, 8000);
    }
    const res = await Promise.all(waiters);
    await holder.done;
    const done = res.map((r) => JSON.parse(r.stdout.trim()) as { writer: number; accepted: number; t1: number });
    assert.deepEqual(done.map((d) => d.accepted), [1, 1, 1]);
    // writers 1, 2, 3 took their tickets in that order (the test waited for each ticket): completion must follow that order
    assert.ok(done[0]!.t1 < done[1]!.t1 && done[1]!.t1 < done[2]!.t1, `completion order ${JSON.stringify(done.map((d) => d.t1))}`);
    assert.equal(persistedNonces(p), 4);
  } finally { rm(dir); }
});

// ---- no waiter blocks past lockDeadlineMs: clean REJECT, never accept, never throw ----------------------------------------
test("R3 deadline: live holder + deadline => REPLAY_TRACKER_UNAVAILABLE within bound, no throw, holder untouched", async () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    const holder = run(["hold", p, "4000"]);
    await waitFor(() => existsSync(`${p}.lock`));
    const before = readFileSync(`${p}.lock`, "utf8");
    const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 400, lockRetryDelayMs: 2 });
    const t0 = Date.now();
    const r = t.recordReplayAttempt(SCOPE, nonce(5, 5), 0n);
    const dt = Date.now() - t0;
    assert.deepEqual(r, { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" });
    assert.ok(dt >= 350 && dt < 2500, `returned after ${String(dt)} ms`);
    assert.equal(readFileSync(`${p}.lock`, "utf8"), before, "live holder's lock is untouched");
    assert.equal(JSON.parse((await holder.done).stdout.trim()).accepted, true);
  } finally { rm(dir); }
});
for (const [label, text] of [["empty", ""], ["partial", "12345"], ["garbage", "not a lock\nxx\n"]] as const) {
  test(`R3 deadline: ${label} lock file is NEVER reclaimed (not by age either): clean REJECT at the deadline`, () => {
    const dir = tmpDir(); const p = join(dir, "t.state");
    try {
      writeFileSync(`${p}.lock`, text);
      const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 300, lockRetryDelayMs: 2, staleLockThresholdMs: 1, _now: () => 9e15 });
      const t0 = Date.now();
      assert.deepEqual(t.recordReplayAttempt(SCOPE, nonce(5, 6), 0n), { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" });
      assert.ok(Date.now() - t0 < 2500);
      assert.equal(readFileSync(`${p}.lock`, "utf8"), text, "lock left exactly as found");
      assert.equal(existsSync(p), false, "no state written");
    } finally { rm(dir); }
  });
}
test("R3 deadline: a live-but-hung queue head blocks no longer than the deadline (clean REJECT)", () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    writeFileSync(join(dir, `t.state.q.000000000001.${String(process.pid)}.hung`), "");
    const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 300, lockRetryDelayMs: 2 });
    const t0 = Date.now();
    assert.deepEqual(t.recordReplayAttempt(SCOPE, nonce(5, 7), 0n), { accepted: false, reason: "REPLAY_TRACKER_UNAVAILABLE" });
    assert.ok(Date.now() - t0 < 2500);
    assert.deepEqual(readdirSync(dir).filter((n) => !n.includes(".hung")), [], "own ticket removed");
  } finally { rm(dir); }
});

// ---- dead-holder recovery uses a REAL dead pid ---------------------------------------------------------------------------
test("R3 stale lock: a lock held by a really-dead pid is reclaimed (atomic rename takeover) and the nonce is accepted", async () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    const child = run(["write", p, "0", "0", "distinct"]); const dead = await child.done; assert.equal(dead.code, 0);
    writeFileSync(`${p}.lock`, `${String(child.pid)}\n${String(Date.now() - 1000)}\ntoken-of-dead-holder\n`);
    const t = createFileBackedReplayTracker(p, { lockDeadlineMs: 20000, lockRetryDelayMs: 1 });
    assert.deepEqual(t.recordReplayAttempt(SCOPE, nonce(3, 3), 0n), { accepted: true });
    assert.deepEqual(leftovers(p), []);
  } finally { rm(dir); }
});

// ---- fencing: a holder whose lock was taken away must abort without publishing ------------------------------------------
test("R3 fencing: lock replaced before publish => FileBackedReplayTrackerError, nothing published, nonce still free", () => {
  const dir = tmpDir(); const p = join(dir, "t.state");
  try {
    let tmpFd = -1;
    const fsx: FsLike = {
      ...real,
      openSync: (path, f) => { const fd = real.openSync(path, f); if (path.endsWith(".tmp")) tmpFd = fd; return fd; },
      fsyncSync: (fd) => {
        real.fsyncSync(fd);
        if (fd === tmpFd) writeFileSync(`${p}.lock`, `${String(process.pid)}\n${String(Date.now())}\nSOMEONE-ELSE\n`); // lock taken over
      },
    };
    const t = createFileBackedReplayTracker(p, { _fs: fsx, lockDeadlineMs: 2000 });
    assert.throws(() => t.recordReplayAttempt(SCOPE, nonce(2, 2), 0n), (e: unknown) => e instanceof FileBackedReplayTrackerError && /lost before publish/.test((e as Error).message));
    assert.equal(existsSync(p), false, "state must not be published");
    assert.equal(existsSync(`${p}.tmp`), false, "temp removed");
    assert.equal(readFileSync(`${p}.lock`, "utf8").includes("SOMEONE-ELSE"), true, "the other holder's lock is not deleted by us");
    rmSync(`${p}.lock`);
    const t2 = createFileBackedReplayTracker(p, { lockDeadlineMs: 2000 });
    assert.deepEqual(t2.recordReplayAttempt(SCOPE, nonce(2, 2), 0n), { accepted: true }, "nonce was not consumed");
  } finally { rm(dir); }
});

// ---- I1: accepted only after durable persist ----------------------------------------------------------------------------
test("R3 durability: a failed persist is never reported as accepted; the nonce stays free", () => {
  for (const failOp of ["writeSync", "fsyncSync", "renameSync"] as const) {
    const dir = tmpDir(); const p = join(dir, "t.state");
    try {
      let tmpFd = -1;
      const fsx: FsLike = { ...real };
      fsx.openSync = (path, f) => { const fd = real.openSync(path, f); if (path.endsWith(".tmp")) tmpFd = fd; return fd; };
      if (failOp === "writeSync") fsx.writeSync = (fd, d) => { if (fd === tmpFd) throw Object.assign(new Error("EIO write"), { code: "EIO" }); return real.writeSync(fd, d); };
      if (failOp === "fsyncSync") fsx.fsyncSync = (fd) => { if (fd === tmpFd) throw Object.assign(new Error("EIO fsync"), { code: "EIO" }); real.fsyncSync(fd); };
      if (failOp === "renameSync") fsx.renameSync = (a, b) => { if (a.endsWith(".tmp")) throw Object.assign(new Error("EIO rename"), { code: "EIO" }); real.renameSync(a, b); };
      const t = createFileBackedReplayTracker(p, { _fs: fsx, lockDeadlineMs: 2000 });
      assert.throws(() => t.recordReplayAttempt(SCOPE, nonce(4, 4), 0n), /EIO/);
      const t2 = createFileBackedReplayTracker(p, { lockDeadlineMs: 2000 });
      assert.deepEqual(t2.recordReplayAttempt(SCOPE, nonce(4, 4), 0n), { accepted: true }, `after ${failOp} failure the nonce is still free`);
    } finally { rm(dir); }
  }
});
