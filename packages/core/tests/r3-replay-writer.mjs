// SPDX-License-Identifier: Apache-2.0
// R3 worker for the file-backed replay tracker hardening tests. Imports the REAL tracker module (run with `node --import tsx`).
//   write <path> <writerId> <per> <distinct|same>        accept <per> nonces, print one JSON line of counts
//   crash <path> <point>                                  accept one nonce, exit(87) at the named crash point
//   hold  <path> <ms>                                     accept one nonce but sleep <ms> inside the critical section (live holder)
//   queuecrash <path>                                     take a queue ticket, then exit(87) while still waiting
import {
  closeSync, existsSync, fsyncSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync,
  renameSync, unlinkSync, writeFileSync, writeSync,
} from "node:fs";
import { createFileBackedReplayTracker } from "../src/replay-tracker-file.ts";

const [mode, path, ...args] = process.argv.slice(2);
const SCOPE = { issuerKeyId: { issuerId: "w", keyVersion: 0 }, streamId: "s" };

function nonce(writer, i) {
  const b = new Uint8Array(16);
  b[0] = writer & 255; b[1] = (writer >> 8) & 255; b[2] = i & 255; b[3] = (i >> 8) & 255; b[15] = 0xaa;
  return b;
}
function die(point) { process.exit(87); }
function sleep(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }

const real = {
  existsSync, readFileSync: (p, e) => readFileSync(p, e), writeFileSync: (p, d) => writeFileSync(p, d),
  openSync: (p, f) => openSync(p, f), writeSync: (fd, d) => writeSync(fd, d), fsyncSync, closeSync, unlinkSync,
  renameSync, mkdirSync: (p, o) => mkdirSync(p, o), linkSync, readdirSync: (p) => readdirSync(p),
};

if (mode === "write") {
  const writer = Number(args[0]); const per = Number(args[1]); const kind = args[2];
  const t = createFileBackedReplayTracker(path);
  const out = { writer, accepted: 0, rejected: {}, errors: [] };
  // R30 NINTH (kind F, operator ruling; Blackbox 45 verdict 27 Nov): "distinct" writers each use their OWN stream with strictly
  // increasing counters 0..per-1 (several concurrent writers on one stream cannot keep counters in arrival order); the file lock
  // under test is per file, so the contention is unchanged. "same" stays one nonce on one stream (NONCE_REPLAYED contention).
  const scope = kind === "same" ? SCOPE : { issuerKeyId: SCOPE.issuerKeyId, streamId: `s-w${String(writer)}` };
  for (let i = 0; i < per; i++) {
    try {
      const r = t.recordReplayAttempt(scope, kind === "same" ? nonce(0, 0) : nonce(writer, i), kind === "same" ? 0n : BigInt(i));
      if (r.accepted) out.accepted++; else out.rejected[r.reason] = (out.rejected[r.reason] ?? 0) + 1;
    } catch (e) { out.errors.push(String(e?.message ?? e).slice(0, 160)); }
  }
  out.t1 = Date.now();
  console.log(JSON.stringify(out));
} else if (mode === "interleave") {
  // R30 NINTH (Blackbox 45's added row): writer <writerId> of <writers> on ONE stream "s", counters writerId, writerId + writers,
  // writerId + 2*writers, ... (non-colliding, interleaved). Prints the counts and the counters it had accepted.
  const writer = Number(args[0]); const writers = Number(args[1]); const per = Number(args[2]);
  const t = createFileBackedReplayTracker(path);
  const out = { writer, accepted: 0, acceptedCounters: [], rejected: {}, errors: [] };
  for (let k = 0; k < per; k++) {
    const c = BigInt(writer + k * writers);
    try {
      const r = t.recordReplayAttempt(SCOPE, nonce(writer, k), c);
      if (r.accepted) { out.accepted++; out.acceptedCounters.push(String(c)); } else out.rejected[r.reason] = (out.rejected[r.reason] ?? 0) + 1;
    } catch (e) { out.errors.push(String(e?.message ?? e).slice(0, 160)); }
  }
  console.log(JSON.stringify(out));
} else if (mode === "crash" || mode === "hold" || mode === "queuecrash") {
  const point = mode === "crash" ? args[0] : mode;
  const holdMs = mode === "hold" ? Number(args[0]) : 0;
  let fds = new Map(); let readdirCalls = 0; let ticketMade = false;
  const fsx = { ...real };
  fsx.openSync = (p, f) => { const fd = real.openSync(p, f); fds.set(fd, p); return fd; };
  fsx.writeSync = (fd, d) => {
    const p = fds.get(fd) ?? "";
    if (point === "before-tmp-write" && p.endsWith(".tmp")) die();
    if (point === "after-lock-temp-write" && p.includes(".lock.new.")) { const n = real.writeSync(fd, d); die(); return n; }
    if (point === "mid-tmp-write" && p.endsWith(".tmp")) { const n = real.writeSync(fd, d.slice(0, 5)); die(); return n; }
    if (point === "hold" && p.endsWith(".tmp")) sleep(holdMs);
    return real.writeSync(fd, d);
  };
  fsx.fsyncSync = (fd) => { real.fsyncSync(fd); const p = fds.get(fd) ?? ""; if (point === "after-tmp-fsync" && p.endsWith(".tmp")) die(); };
  fsx.closeSync = (fd) => { const p = fds.get(fd) ?? ""; real.closeSync(fd); fds.delete(fd); if (point === "after-ticket" && p.includes(".q.")) die(); if (point === "queuecrash" && p.includes(".q.")) ticketMade = true; };
  fsx.renameSync = (a, b) => { if (point === "before-rename" && a.endsWith(".tmp")) die(); real.renameSync(a, b); if (point === "after-rename" && a.endsWith(".tmp")) die(); };
  fsx.unlinkSync = (p) => { if (point === "before-lock-release" && p.endsWith(".lock")) die(); real.unlinkSync(p); };
  fsx.readdirSync = (p) => { const r = real.readdirSync(p); if (point === "queuecrash" && ticketMade && ++readdirCalls >= 3) die(); return r; };
  const t = createFileBackedReplayTracker(path, { _fs: fsx, lockDeadlineMs: 20000 });
  try { const r = t.recordReplayAttempt(SCOPE, nonce(7, 7), 0n); console.log(JSON.stringify(r)); } catch (e) { console.log(JSON.stringify({ error: String(e?.message ?? e).slice(0, 160) })); }
}
